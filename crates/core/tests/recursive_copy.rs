#![cfg(any(target_os = "linux", target_os = "macos", windows))]

use std::fs::{self, File};
use std::num::NonZeroUsize;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use storirelay_core::destination_namespace::{
    NamespaceDirectoryState, NamespaceError, NamespaceLimits, NamespaceObservation,
    NamespaceReport, inspect_destination_namespace,
};
use storirelay_core::directory::{DirectoryError, DirectoryParent};
use storirelay_core::directory_reconciliation::{
    DirectoryInspectionError, DirectoryInspectionLimits, DirectoryInspectionReport,
    DirectoryObservation, inspect_directory_checkpoints,
};
#[cfg(target_os = "linux")]
use storirelay_core::interrupted_report::{
    InspectionError, InspectionLimits, InterruptedReport, PublishedObservation, StageObservation,
    inspect_interrupted_migration,
};
use storirelay_core::journal::{CheckpointState, Journal, JournalError, RootCheckpoint};
use storirelay_core::local_copy::{CopyFailure, LocalSource};
use storirelay_core::local_manifest::LocalManifest;
use storirelay_core::manifest::ManifestLimits;
use storirelay_core::provider::{OpaqueId, ProviderInstanceId};
use storirelay_core::provider_io::{CommitEvidence, DestinationName, ProviderError};
use storirelay_core::published::PublicationError;
use storirelay_core::receipt_reconciliation::{
    ReceiptAudit, ReceiptAuditError, ReceiptAuditLimits, ReceiptInspectionError,
    ReceiptObservation, audit_published_receipts, inspect_published_receipt,
};
#[cfg(target_os = "linux")]
use storirelay_core::recovery_assessment::{
    AssessmentFinding, AssessmentReason, RecoveryAssessment, RecoveryAssessmentError,
    RecoveryAssessmentLimits, inspect_recovery_assessment,
};
#[cfg(target_os = "linux")]
use storirelay_core::recovery_review::ReviewReason;
use storirelay_core::recovery_roots::{
    AuthorizedRoot, RecoveryRootError, RecoveryRoots, inspect_recovery_roots,
    inspect_reviewed_recovery_roots,
};
use storirelay_core::recursive_copy::{
    Completion, TreeFailure, TreeReport, TreeStartError, TreeTarget, execute_tree,
    execute_tree_journaled,
};
use storirelay_core::root_identity::{RootError, directory_evidence};
use storirelay_core::source_reconciliation::{
    SourceInspectionError, SourceInspectionLimits, SourceInspectionReport, SourceObservation,
    inspect_source_receipts,
};

static NEXT: AtomicU64 = AtomicU64::new(0);

struct Fixture {
    root: PathBuf,
    source: PathBuf,
    target: PathBuf,
    #[cfg(any(target_os = "macos", windows))]
    staging: PathBuf,
}

fn mkdir(path: &Path) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        fs::DirBuilder::new().mode(0o700).create(path)
    }
    #[cfg(windows)]
    {
        fs::create_dir(path)
    }
}

impl Fixture {
    fn new() -> Self {
        loop {
            let root = std::env::temp_dir().join(format!(
                "storirelay-recursive-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            match mkdir(&root) {
                Ok(()) => {
                    let source = root.join("source");
                    let target = root.join("target");
                    mkdir(&source).unwrap();
                    mkdir(&target).unwrap();
                    #[cfg(any(target_os = "macos", windows))]
                    let staging = {
                        let path = root.join("private");
                        #[cfg(target_os = "macos")]
                        mkdir(&path).unwrap();
                        #[cfg(windows)]
                        drop(
                            storirelay_windows_fs::create_private_directory(
                                &open_directory(&root),
                                "private",
                            )
                            .unwrap(),
                        );
                        path
                    };
                    return Self {
                        root,
                        source,
                        target,
                        #[cfg(any(target_os = "macos", windows))]
                        staging,
                    };
                }
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(e) => panic!("fixture: {e}"),
            }
        }
    }

    fn manifest(&self) -> LocalManifest {
        self.manifest_in("source")
    }

    fn manifest_in(&self, instance: &str) -> LocalManifest {
        LocalManifest::snapshot(
            &self.source,
            namespace(instance),
            NonZeroUsize::new(100).unwrap(),
            ManifestLimits {
                entries: 100,
                pages: 200,
                page_size: NonZeroUsize::new(2).unwrap(),
                bytes: 1_000_000,
            },
        )
        .unwrap()
    }

    fn execute(
        &self,
        manifest: &LocalManifest,
        cancel: bool,
    ) -> Result<TreeReport, TreeStartError> {
        self.execute_with_journal(manifest, cancel, None)
    }

    fn execute_with_journal(
        &self,
        manifest: &LocalManifest,
        cancel: bool,
        journal: Option<&mut Journal>,
    ) -> Result<TreeReport, TreeStartError> {
        let source = LocalSource::from_directory(open_directory(&self.source)).unwrap();
        let parent = DirectoryParent::from_directory(open_directory(&self.target)).unwrap();
        #[cfg(any(target_os = "macos", windows))]
        let staging = open_directory(&self.staging);
        let target = TreeTarget {
            parent: &parent,
            parent_path: &self.target,
            instance: namespace("destination"),
            #[cfg(any(target_os = "macos", windows))]
            staging: &staging,
            #[cfg(any(target_os = "macos", windows))]
            staging_path: &self.staging,
        };
        let folder = DestinationName::new("copy").unwrap();
        let cancel = AtomicBool::new(cancel);
        match journal {
            Some(journal) => {
                execute_tree_journaled(&source, &target, &folder, manifest, &cancel, journal)
            }
            None => execute_tree(&source, &target, &folder, manifest, &cancel),
        }
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

#[cfg(unix)]
fn open_directory(path: &Path) -> File {
    File::open(path).unwrap()
}

#[cfg(windows)]
fn open_directory(path: &Path) -> File {
    use std::os::windows::fs::OpenOptionsExt;
    fs::OpenOptions::new()
        .read(true)
        .write(true)
        .share_mode(3)
        .custom_flags(0x02000000 | 0x00200000)
        .open(path)
        .unwrap()
}

fn namespace(name: &str) -> ProviderInstanceId {
    ProviderInstanceId(OpaqueId::new(name).unwrap())
}

#[test]
fn copies_nested_siblings_empty_directories_and_files() {
    let fixture = Fixture::new();
    for path in ["a", "a/deep", "a/deep/empty", "b", "b/empty"] {
        mkdir(&fixture.source.join(path)).unwrap();
    }
    let bytes = vec![37; 150_001];
    fs::write(fixture.source.join("a/deep/file"), &bytes).unwrap();
    fs::write(fixture.source.join("b/file"), b"other").unwrap();
    fs::write(fixture.source.join("zero"), []).unwrap();
    let manifest = fixture.manifest();
    let report = fixture.execute(&manifest, false).unwrap();
    assert_eq!(report.stopped, None);
    assert_eq!(report.completed.len(), manifest.manifest().entries().len());
    assert_eq!(report.completed_bytes, manifest.manifest().total_bytes());
    assert_eq!(
        report
            .completed
            .iter()
            .filter(|c| matches!(c, Completion::Directory))
            .count(),
        5
    );
    assert_eq!(
        report
            .completed
            .iter()
            .filter(|c| matches!(c, Completion::File(r) if r.transfer().evidence == CommitEvidence::LocalOnly))
            .count(),
        3
    );
    let copy = fixture.target.join("copy");
    assert_eq!(fs::read(copy.join("a/deep/file")).unwrap(), bytes);
    assert_eq!(fs::read(copy.join("b/file")).unwrap(), b"other");
    assert_eq!(fs::metadata(copy.join("zero")).unwrap().len(), 0);
    assert!(copy.join("a/deep/empty").is_dir());
    assert!(copy.join("b/empty").is_dir());
    assert_eq!(fs::read(fixture.source.join("a/deep/file")).unwrap(), bytes);
    #[cfg(any(target_os = "macos", windows))]
    assert!(fs::read_dir(&fixture.staging).unwrap().next().is_none());
}

#[test]
fn refuses_existing_tree_without_reusing_or_overwriting() {
    let fixture = Fixture::new();
    fs::write(fixture.source.join("file"), b"new").unwrap();
    let copy = fixture.target.join("copy");
    mkdir(&copy).unwrap();
    fs::write(copy.join("file"), b"existing").unwrap();
    let manifest = fixture.manifest();
    assert!(matches!(
        fixture.execute(&manifest, false),
        Err(TreeStartError::Target(TreeFailure::Directory(_)))
    ));
    assert_eq!(fs::read(copy.join("file")).unwrap(), b"existing");
    assert_eq!(fs::read_dir(copy).unwrap().count(), 1);
}

#[test]
fn stale_size_fails_before_any_destination_mutation() {
    let fixture = Fixture::new();
    fs::write(fixture.source.join("a"), b"valid").unwrap();
    fs::write(fixture.source.join("z"), b"old").unwrap();
    let manifest = fixture.manifest();
    fs::write(fixture.source.join("z"), b"changed").unwrap();
    assert_eq!(
        fixture.execute(&manifest, false),
        Err(TreeStartError::Preflight {
            index: 1,
            failure: TreeFailure::Copy(CopyFailure::SourceSizeChanged),
        })
    );
    assert!(fs::read_dir(&fixture.target).unwrap().next().is_none());
}

#[test]
fn missing_source_fails_before_any_destination_mutation() {
    let fixture = Fixture::new();
    fs::write(fixture.source.join("file"), b"data").unwrap();
    let manifest = fixture.manifest();
    fs::remove_file(fixture.source.join("file")).unwrap();
    assert!(matches!(
        fixture.execute(&manifest, false),
        Err(TreeStartError::Preflight {
            index: 0,
            failure: TreeFailure::Copy(CopyFailure::Source(_)),
        })
    ));
    assert!(fs::read_dir(&fixture.target).unwrap().next().is_none());
}

#[test]
fn cancellation_before_start_creates_nothing_even_for_empty_manifest() {
    let fixture = Fixture::new();
    let manifest = fixture.manifest();
    assert_eq!(
        fixture.execute(&manifest, true),
        Err(TreeStartError::Target(TreeFailure::Cancelled))
    );
    fs::write(fixture.source.join("file"), b"data").unwrap();
    let manifest = fixture.manifest();
    assert_eq!(
        fixture.execute(&manifest, true),
        Err(TreeStartError::Preflight {
            index: 0,
            failure: TreeFailure::Cancelled,
        })
    );
    assert!(fs::read_dir(&fixture.target).unwrap().next().is_none());
}

#[test]
fn empty_manifest_creates_one_empty_root_and_repeat_conflicts() {
    let fixture = Fixture::new();
    let manifest = fixture.manifest();
    let report = fixture.execute(&manifest, false).unwrap();
    assert_eq!(report.stopped, None);
    assert!(report.completed.is_empty());
    assert_eq!(report.completed_bytes, 0);
    assert!(
        fs::read_dir(fixture.target.join("copy"))
            .unwrap()
            .next()
            .is_none()
    );
    assert!(matches!(
        fixture.execute(&manifest, false),
        Err(TreeStartError::Target(TreeFailure::Directory(
            DirectoryError::Conflict | DirectoryError::OutcomeUncertain(_)
        )))
    ));
}

fn execute_with_roots(
    manifest: &LocalManifest,
    source_path: &Path,
    target_path: &Path,
    target_witness: &Path,
    #[cfg(any(target_os = "macos", windows))] staging_path: &Path,
) -> Result<TreeReport, TreeStartError> {
    let source = LocalSource::from_directory(open_directory(source_path)).unwrap();
    let parent = DirectoryParent::from_directory(open_directory(target_path)).unwrap();
    #[cfg(any(target_os = "macos", windows))]
    let staging = open_directory(staging_path);
    let target = TreeTarget {
        parent: &parent,
        parent_path: target_witness,
        instance: namespace("destination"),
        #[cfg(any(target_os = "macos", windows))]
        staging: &staging,
        #[cfg(any(target_os = "macos", windows))]
        staging_path,
    };
    execute_tree(
        &source,
        &target,
        &DestinationName::new("copy").unwrap(),
        manifest,
        &AtomicBool::new(false),
    )
}

#[test]
fn rejects_equal_and_nested_source_destination_roots() {
    let fixture = Fixture::new();
    let child = fixture.source.join("child");
    mkdir(&child).unwrap();
    let manifest = fixture.manifest();
    for target in [&fixture.source, &child, &fixture.root] {
        assert_eq!(
            execute_with_roots(
                &manifest,
                &fixture.source,
                target,
                target,
                #[cfg(any(target_os = "macos", windows))]
                &fixture.staging,
            ),
            Err(TreeStartError::Target(TreeFailure::Root(
                RootError::Overlap
            )))
        );
        assert!(!target.join("copy").exists());
    }
}

#[test]
fn rejects_manifest_from_different_root_even_with_equal_file_size() {
    let fixture = Fixture::new();
    let other = fixture.root.join("other");
    mkdir(&other).unwrap();
    fs::write(fixture.source.join("file"), b"abc").unwrap();
    fs::write(other.join("file"), b"xyz").unwrap();
    let manifest = fixture.manifest();
    assert_eq!(
        execute_with_roots(
            &manifest,
            &other,
            &fixture.target,
            &fixture.target,
            #[cfg(any(target_os = "macos", windows))]
            &fixture.staging,
        ),
        Err(TreeStartError::Target(TreeFailure::Root(
            RootError::Mismatch
        )))
    );
    assert!(!fixture.target.join("copy").exists());
}

#[test]
fn rejects_destination_path_witness_for_wrong_handle() {
    let fixture = Fixture::new();
    let other = fixture.root.join("other");
    mkdir(&other).unwrap();
    let manifest = fixture.manifest();
    assert_eq!(
        execute_with_roots(
            &manifest,
            &fixture.source,
            &fixture.target,
            &other,
            #[cfg(any(target_os = "macos", windows))]
            &fixture.staging,
        ),
        Err(TreeStartError::Target(TreeFailure::Root(
            RootError::Mismatch
        )))
    );
    assert!(!fixture.target.join("copy").exists());
    assert!(!other.join("copy").exists());
}

#[cfg(any(target_os = "macos", windows))]
#[test]
fn rejects_staging_inside_either_tree_or_equal_to_root() {
    let fixture = Fixture::new();
    let source_child = fixture.source.join("private");
    let target_child = fixture.target.join("private");
    mkdir(&source_child).unwrap();
    mkdir(&target_child).unwrap();
    let manifest = fixture.manifest();
    for staging in [
        &fixture.source,
        &fixture.target,
        &source_child,
        &target_child,
        &fixture.root,
    ] {
        assert_eq!(
            execute_with_roots(
                &manifest,
                &fixture.source,
                &fixture.target,
                &fixture.target,
                staging,
            ),
            Err(TreeStartError::Target(TreeFailure::Root(
                RootError::Overlap
            )))
        );
        assert!(!fixture.target.join("copy").exists());
    }
}

#[cfg(unix)]
#[test]
fn rejects_alias_witness_and_replaced_source_root() {
    use std::os::unix::fs::symlink;
    let fixture = Fixture::new();
    let alias = fixture.root.join("alias");
    symlink(&fixture.source, &alias).unwrap();
    let manifest = fixture.manifest();
    assert_eq!(
        execute_with_roots(
            &manifest,
            &fixture.source,
            &fixture.source,
            &alias,
            #[cfg(target_os = "macos")]
            &fixture.staging,
        ),
        Err(TreeStartError::Target(TreeFailure::Root(
            RootError::Overlap
        )))
    );
    fs::rename(&fixture.source, fixture.root.join("moved")).unwrap();
    mkdir(&fixture.source).unwrap();
    assert_eq!(
        fixture.execute(&manifest, false),
        Err(TreeStartError::Target(TreeFailure::Root(
            RootError::Mismatch
        )))
    );
    assert!(!fixture.target.join("copy").exists());
}

#[test]
fn copies_international_tree_without_rewriting_discovered_paths() {
    let fixture = Fixture::new();
    let dir = fixture.source.join("資料");
    mkdir(&dir).unwrap();
    let filename = "re\u{301}sume\u{301}.txt";
    fs::write(dir.join(filename), b"unicode").unwrap();
    fs::write(fixture.source.join("नमस्ते.txt"), b"hello").unwrap();
    mkdir(&dir.join("空")).unwrap();
    let manifest = fixture.manifest();
    let report = fixture.execute(&manifest, false).unwrap();
    assert_eq!(report.stopped, None);
    assert_eq!(report.completed_bytes, 12);
    assert_eq!(report.completed.len(), 4);
    let copy = fixture.target.join("copy");
    assert_eq!(
        fs::read(copy.join("資料").join(filename)).unwrap(),
        b"unicode"
    );
    assert_eq!(fs::read(copy.join("नमस्ते.txt")).unwrap(), b"hello");
    assert!(copy.join("資料/空").is_dir());
    assert_eq!(fs::read(dir.join(filename)).unwrap(), b"unicode");
}

#[test]
fn journaled_tree_records_root_and_verified_entries() {
    let fixture = Fixture::new();
    mkdir(&fixture.source.join("a")).unwrap();
    fs::write(fixture.source.join("a/file"), b"abc").unwrap();
    let manifest = fixture.manifest();
    let path = fixture.root.join("job.sqlite");
    let mut journal = Journal::create(
        &path,
        manifest.manifest(),
        &DestinationName::new("copy").unwrap(),
    )
    .unwrap();
    let report = fixture
        .execute_with_journal(&manifest, false, Some(&mut journal))
        .unwrap();
    assert_eq!(report.stopped, None);
    assert_eq!(report.completed.len(), 2);
    drop(journal);
    let mut journal = Journal::open(&path).unwrap();
    assert_eq!(journal.root_checkpoint().unwrap(), RootCheckpoint::Created);
    let evidence = journal.root_evidence().unwrap().unwrap();
    assert_eq!(
        evidence.roots.source,
        directory_evidence(&open_directory(&fixture.source)).unwrap()
    );
    assert_eq!(
        evidence.roots.destination_parent,
        directory_evidence(&open_directory(&fixture.target)).unwrap()
    );
    assert_eq!(
        evidence.created,
        Some(directory_evidence(&open_directory(&fixture.target.join("copy"))).unwrap())
    );
    #[cfg(target_os = "linux")]
    assert_eq!(evidence.roots.staging, None);
    #[cfg(any(target_os = "macos", windows))]
    assert_eq!(
        evidence.roots.staging,
        Some(directory_evidence(&open_directory(&fixture.staging)).unwrap())
    );
    let bindings = journal.stage_bindings().unwrap();
    assert_eq!(bindings.len(), 1);
    let binding = &bindings[0];
    assert_eq!(binding.index, 1);
    assert_eq!(
        binding.destination_parent,
        directory_evidence(&open_directory(&fixture.target.join("copy/a"))).unwrap()
    );
    #[cfg(target_os = "linux")]
    {
        assert_eq!(binding.stage.directory(), binding.destination_parent);
        assert_eq!(binding.stage.name(), None);
    }
    #[cfg(any(target_os = "macos", windows))]
    {
        assert_eq!(Some(binding.stage.directory()), evidence.roots.staging);
        assert!(binding.stage.name().unwrap().starts_with(".storirelay-"));
        assert!(!fixture.staging.join(binding.stage.name().unwrap()).exists());
    }
    let rows = journal.checkpoints().unwrap();
    assert_eq!(rows[0].state, CheckpointState::DirectoryRecorded);
    assert_eq!(rows[1].state, CheckpointState::LocalVerified);
    let Completion::File(receipt) = report.completed[1] else {
        panic!("expected file receipt");
    };
    assert_eq!(rows[1].checksum, Some(receipt.transfer().sha256));
    assert_eq!(
        fixture.execute_with_journal(&manifest, false, Some(&mut journal)),
        Err(TreeStartError::Target(TreeFailure::Journal(
            JournalError::InvalidTransition
        )))
    );
    assert_eq!(
        fs::read(fixture.target.join("copy/a/file")).unwrap(),
        b"abc"
    );
}

#[test]
fn journaled_root_conflict_preserves_uncertain_intent_without_overwrite() {
    let fixture = Fixture::new();
    let manifest = fixture.manifest();
    let copy = fixture.target.join("copy");
    mkdir(&copy).unwrap();
    fs::write(copy.join("existing"), b"keep").unwrap();
    let path = fixture.root.join("job.sqlite");
    let mut journal = Journal::create(
        &path,
        manifest.manifest(),
        &DestinationName::new("copy").unwrap(),
    )
    .unwrap();
    assert!(matches!(
        fixture.execute_with_journal(&manifest, false, Some(&mut journal)),
        Err(TreeStartError::Target(TreeFailure::Directory(_)))
    ));
    drop(journal);
    let mut journal = Journal::open(&path).unwrap();
    assert_eq!(journal.root_checkpoint().unwrap(), RootCheckpoint::Started);
    let evidence = journal.root_evidence().unwrap().unwrap();
    assert_eq!(evidence.created, None);
    assert_eq!(
        evidence.roots.destination_parent,
        directory_evidence(&open_directory(&fixture.target)).unwrap()
    );
    assert_eq!(journal.record_root(), Err(JournalError::InvalidTransition));
    assert_eq!(
        fixture.execute_with_journal(&manifest, false, Some(&mut journal)),
        Err(TreeStartError::Target(TreeFailure::Journal(
            JournalError::InvalidTransition
        )))
    );
    assert_eq!(fs::read(copy.join("existing")).unwrap(), b"keep");
}

#[test]
fn journaled_preflight_failures_leave_root_pending() {
    let fixture = Fixture::new();
    fs::write(fixture.source.join("file"), b"abc").unwrap();
    let manifest = fixture.manifest();
    let mut journal = Journal::create(
        &fixture.root.join("job.sqlite"),
        manifest.manifest(),
        &DestinationName::new("copy").unwrap(),
    )
    .unwrap();
    assert!(matches!(
        fixture.execute_with_journal(&manifest, true, Some(&mut journal)),
        Err(TreeStartError::Preflight {
            failure: TreeFailure::Cancelled,
            ..
        })
    ));
    fs::write(fixture.source.join("file"), b"changed").unwrap();
    assert!(matches!(
        fixture.execute_with_journal(&manifest, false, Some(&mut journal)),
        Err(TreeStartError::Preflight {
            failure: TreeFailure::Copy(CopyFailure::SourceSizeChanged),
            ..
        })
    ));
    assert_eq!(journal.root_checkpoint().unwrap(), RootCheckpoint::Pending);
    assert_eq!(journal.root_evidence().unwrap(), None);
    assert_eq!(
        journal.checkpoints().unwrap()[0].state,
        CheckpointState::Pending
    );
    assert!(!fixture.target.join("copy").exists());
}

#[test]
fn journaled_tree_rejects_different_folder_mapping() {
    let fixture = Fixture::new();
    let manifest = fixture.manifest();
    let mut journal = Journal::create(
        &fixture.root.join("job.sqlite"),
        manifest.manifest(),
        &DestinationName::new("other").unwrap(),
    )
    .unwrap();
    assert_eq!(
        fixture.execute_with_journal(&manifest, false, Some(&mut journal)),
        Err(TreeStartError::Target(TreeFailure::InvalidManifest))
    );
    assert_eq!(journal.root_checkpoint().unwrap(), RootCheckpoint::Pending);
    assert!(!fixture.target.join("copy").exists());
}

#[test]
fn native_evidence_distinguishes_replacement_directory() {
    let fixture = Fixture::new();
    let original = open_directory(&fixture.target);
    let evidence = directory_evidence(&original).unwrap();
    let other = fixture.root.join("other");
    mkdir(&other).unwrap();
    assert_ne!(
        directory_evidence(&open_directory(&other)).unwrap(),
        evidence
    );
    let file = fixture.root.join("ordinary-file");
    fs::write(&file, b"not a directory").unwrap();
    assert!(directory_evidence(&File::open(file).unwrap()).is_err());
}

fn inspect_fixture(
    journal: &Journal,
    folder: &str,
    source_path: &Path,
    parent_path: &Path,
    #[cfg(any(target_os = "macos", windows))] staging_path: &Path,
) -> Result<(), RecoveryRootError> {
    let source = open_directory(source_path);
    let parent = open_directory(parent_path);
    #[cfg(any(target_os = "macos", windows))]
    let staging = open_directory(staging_path);
    let roots = RecoveryRoots {
        source: AuthorizedRoot {
            handle: &source,
            path: source_path,
        },
        destination_parent: AuthorizedRoot {
            handle: &parent,
            path: parent_path,
        },
        #[cfg(target_os = "linux")]
        staging: None,
        #[cfg(any(target_os = "macos", windows))]
        staging: Some(AuthorizedRoot {
            handle: &staging,
            path: staging_path,
        }),
    };
    inspect_recovery_roots(journal, &DestinationName::new(folder).unwrap(), &roots)
}

fn inspect_original(fixture: &Fixture, journal: &Journal) -> Result<(), RecoveryRootError> {
    inspect_fixture(
        journal,
        "copy",
        &fixture.source,
        &fixture.target,
        #[cfg(any(target_os = "macos", windows))]
        &fixture.staging,
    )
}

fn completed_journal(fixture: &Fixture) -> Journal {
    fs::write(fixture.source.join("file"), b"abc").unwrap();
    let manifest = fixture.manifest();
    let path = fixture.root.join("recovery.sqlite");
    let mut journal = Journal::create(
        &path,
        manifest.manifest(),
        &DestinationName::new("copy").unwrap(),
    )
    .unwrap();
    assert_eq!(
        fixture
            .execute_with_journal(&manifest, false, Some(&mut journal))
            .unwrap()
            .stopped,
        None
    );
    drop(journal);
    Journal::open(&path).unwrap()
}

#[test]
fn recovery_observes_matching_reopened_roots_without_mutation() {
    let fixture = Fixture::new();
    let journal = completed_journal(&fixture);
    let before = journal.checkpoints().unwrap();
    let evidence = journal.root_evidence().unwrap();
    assert_eq!(inspect_original(&fixture, &journal), Ok(()));
    assert_eq!(journal.checkpoints().unwrap(), before);
    assert_eq!(journal.root_evidence().unwrap(), evidence);
    assert_eq!(fs::read(fixture.target.join("copy/file")).unwrap(), b"abc");
    assert_eq!(
        inspect_fixture(
            &journal,
            "other",
            &fixture.source,
            &fixture.target,
            #[cfg(any(target_os = "macos", windows))]
            &fixture.staging,
        ),
        Err(RecoveryRootError::InvalidFolder)
    );
}

#[test]
fn recovery_rejects_other_authorized_source_and_parent() {
    let fixture = Fixture::new();
    let journal = completed_journal(&fixture);
    let other = fixture.root.join("other");
    mkdir(&other).unwrap();
    for (source, parent) in [
        (other.as_path(), fixture.target.as_path()),
        (fixture.source.as_path(), other.as_path()),
    ] {
        assert_eq!(
            inspect_fixture(
                &journal,
                "copy",
                source,
                parent,
                #[cfg(any(target_os = "macos", windows))]
                &fixture.staging,
            ),
            Err(RecoveryRootError::IdentityMismatch)
        );
    }
    assert!(fs::read_dir(other).unwrap().next().is_none());
}

#[test]
fn recovery_rejects_missing_and_replaced_destination_child() {
    let fixture = Fixture::new();
    let journal = completed_journal(&fixture);
    let copy = fixture.target.join("copy");
    let moved = fixture.target.join("moved");
    fs::rename(&copy, &moved).unwrap();
    assert!(matches!(
        inspect_original(&fixture, &journal),
        Err(RecoveryRootError::Root(_))
    ));
    mkdir(&copy).unwrap();
    assert_eq!(
        inspect_original(&fixture, &journal),
        Err(RecoveryRootError::IdentityMismatch)
    );
    assert_eq!(fs::read(moved.join("file")).unwrap(), b"abc");
    assert!(fs::read_dir(copy).unwrap().next().is_none());
}

#[cfg(unix)]
#[test]
fn recovery_rejects_symlink_even_to_original_child() {
    let fixture = Fixture::new();
    let journal = completed_journal(&fixture);
    let copy = fixture.target.join("copy");
    let moved = fixture.target.join("moved");
    fs::rename(&copy, &moved).unwrap();
    std::os::unix::fs::symlink(&moved, &copy).unwrap();
    assert!(matches!(
        inspect_original(&fixture, &journal),
        Err(RecoveryRootError::Root(_))
    ));
    assert_eq!(fs::read(moved.join("file")).unwrap(), b"abc");
}

#[cfg(any(target_os = "macos", windows))]
#[test]
fn recovery_rejects_other_staging_directory() {
    let fixture = Fixture::new();
    let journal = completed_journal(&fixture);
    let other = fixture.root.join("other");
    mkdir(&other).unwrap();
    assert_eq!(
        inspect_fixture(&journal, "copy", &fixture.source, &fixture.target, &other,),
        Err(RecoveryRootError::IdentityMismatch)
    );
}

#[test]
fn recovery_rejects_pending_unbound_and_uncertain_creation() {
    let fixture = Fixture::new();
    let manifest = fixture.manifest();
    let path = fixture.root.join("recovery.sqlite");
    let mut journal = Journal::create(
        &path,
        manifest.manifest(),
        &DestinationName::new("copy").unwrap(),
    )
    .unwrap();
    assert_eq!(
        inspect_original(&fixture, &journal),
        Err(RecoveryRootError::Unbound)
    );
    mkdir(&fixture.target.join("copy")).unwrap();
    assert!(
        fixture
            .execute_with_journal(&manifest, false, Some(&mut journal))
            .is_err()
    );
    assert_eq!(
        inspect_original(&fixture, &journal),
        Err(RecoveryRootError::UncertainCreation)
    );
    assert_eq!(journal.root_checkpoint().unwrap(), RootCheckpoint::Started);

    let mut unbound = Journal::create(
        &fixture.root.join("unbound.sqlite"),
        manifest.manifest(),
        &DestinationName::new("copy").unwrap(),
    )
    .unwrap();
    unbound.begin_root().unwrap();
    unbound.record_root().unwrap();
    assert_eq!(
        inspect_original(&fixture, &unbound),
        Err(RecoveryRootError::Unbound)
    );
}

#[test]
fn recovery_rejects_non_directory_at_recorded_child_name() {
    let fixture = Fixture::new();
    let journal = completed_journal(&fixture);
    let copy = fixture.target.join("copy");
    let moved = fixture.target.join("moved");
    fs::rename(&copy, &moved).unwrap();
    fs::write(&copy, b"keep").unwrap();
    assert!(matches!(
        inspect_original(&fixture, &journal),
        Err(RecoveryRootError::Root(_))
    ));
    assert_eq!(fs::read(&copy).unwrap(), b"keep");
    assert_eq!(fs::read(moved.join("file")).unwrap(), b"abc");
}

#[test]
fn recovery_rejects_path_witness_for_different_parent_handle() {
    let fixture = Fixture::new();
    let journal = completed_journal(&fixture);
    let source = open_directory(&fixture.source);
    let other = fixture.root.join("other");
    mkdir(&other).unwrap();
    let parent = open_directory(&other);
    #[cfg(any(target_os = "macos", windows))]
    let staging = open_directory(&fixture.staging);
    let roots = RecoveryRoots {
        source: AuthorizedRoot {
            handle: &source,
            path: &fixture.source,
        },
        destination_parent: AuthorizedRoot {
            handle: &parent,
            path: &fixture.target,
        },
        #[cfg(target_os = "linux")]
        staging: None,
        #[cfg(any(target_os = "macos", windows))]
        staging: Some(AuthorizedRoot {
            handle: &staging,
            path: &fixture.staging,
        }),
    };
    assert_eq!(
        inspect_recovery_roots(&journal, &DestinationName::new("copy").unwrap(), &roots),
        Err(RecoveryRootError::Root(RootError::Mismatch))
    );
    assert!(fs::read_dir(other).unwrap().next().is_none());
}

fn inspect_reviewed(
    fixture: &Fixture,
    journal: &Journal,
    reviewed: &LocalManifest,
) -> Result<(), RecoveryRootError> {
    let source = open_directory(&fixture.source);
    let parent = open_directory(&fixture.target);
    #[cfg(any(target_os = "macos", windows))]
    let staging = open_directory(&fixture.staging);
    let roots = RecoveryRoots {
        source: AuthorizedRoot {
            handle: &source,
            path: &fixture.source,
        },
        destination_parent: AuthorizedRoot {
            handle: &parent,
            path: &fixture.target,
        },
        #[cfg(target_os = "linux")]
        staging: None,
        #[cfg(any(target_os = "macos", windows))]
        staging: Some(AuthorizedRoot {
            handle: &staging,
            path: &fixture.staging,
        }),
    };
    inspect_reviewed_recovery_roots(
        journal,
        &DestinationName::new("copy").unwrap(),
        &roots,
        reviewed,
    )
}

#[test]
fn recovery_review_accepts_new_snapshot_ids_but_not_changed_mapping() {
    let fixture = Fixture::new();
    let journal = completed_journal(&fixture);
    let before = journal.checkpoints().unwrap();
    let evidence = journal.root_evidence().unwrap();
    let fresh = fixture.manifest_in("fresh-review");
    assert!(
        !journal
            .matches_manifest(fresh.manifest(), &DestinationName::new("copy").unwrap())
            .unwrap()
    );
    assert_eq!(inspect_reviewed(&fixture, &journal, &fresh), Ok(()));
    fs::write(fixture.source.join("file"), b"longer").unwrap();
    assert_eq!(
        inspect_reviewed(&fixture, &journal, &fixture.manifest()),
        Err(RecoveryRootError::MappingMismatch)
    );
    fs::write(fixture.source.join("file"), b"abc").unwrap();
    fs::rename(fixture.source.join("file"), fixture.source.join("renamed")).unwrap();
    assert_eq!(
        inspect_reviewed(&fixture, &journal, &fixture.manifest()),
        Err(RecoveryRootError::MappingMismatch)
    );
    assert_eq!(journal.checkpoints().unwrap(), before);
    assert_eq!(journal.root_evidence().unwrap(), evidence);
    assert_eq!(fs::read(fixture.target.join("copy/file")).unwrap(), b"abc");
}

#[test]
fn recovery_review_rejects_manifest_from_another_root() {
    let fixture = Fixture::new();
    let journal = completed_journal(&fixture);
    let other = Fixture::new();
    fs::write(other.source.join("file"), b"abc").unwrap();
    assert_eq!(
        inspect_reviewed(&fixture, &journal, &other.manifest()),
        Err(RecoveryRootError::Root(RootError::Mismatch))
    );
}

#[test]
fn recovery_review_rejects_added_entries_and_changed_kind() {
    let fixture = Fixture::new();
    let journal = completed_journal(&fixture);
    mkdir(&fixture.source.join("extra")).unwrap();
    assert_eq!(
        inspect_reviewed(&fixture, &journal, &fixture.manifest()),
        Err(RecoveryRootError::MappingMismatch)
    );
    fs::remove_dir(fixture.source.join("extra")).unwrap();
    fs::remove_file(fixture.source.join("file")).unwrap();
    mkdir(&fixture.source.join("file")).unwrap();
    assert_eq!(
        inspect_reviewed(&fixture, &journal, &fixture.manifest()),
        Err(RecoveryRootError::MappingMismatch)
    );
}

fn inspect_receipt(
    fixture: &Fixture,
    journal: &Journal,
    index: usize,
    budget: u64,
    cancelled: bool,
) -> Result<ReceiptObservation, ReceiptInspectionError> {
    let source = open_directory(&fixture.source);
    let parent = open_directory(&fixture.target);
    #[cfg(any(target_os = "macos", windows))]
    let staging = open_directory(&fixture.staging);
    let roots = RecoveryRoots {
        source: AuthorizedRoot {
            handle: &source,
            path: &fixture.source,
        },
        destination_parent: AuthorizedRoot {
            handle: &parent,
            path: &fixture.target,
        },
        #[cfg(target_os = "linux")]
        staging: None,
        #[cfg(any(target_os = "macos", windows))]
        staging: Some(AuthorizedRoot {
            handle: &staging,
            path: &fixture.staging,
        }),
    };
    inspect_published_receipt(
        journal,
        &DestinationName::new("copy").unwrap(),
        &roots,
        &fixture.manifest_in("receipt-review"),
        index,
        budget,
        &AtomicBool::new(cancelled),
    )
}

#[test]
fn receipt_inspection_matches_reopened_record_without_mutating_it() {
    let fixture = Fixture::new();
    let journal = completed_journal(&fixture);
    let before = journal.checkpoints().unwrap();
    let stages = journal.stage_bindings().unwrap();
    assert_eq!(
        inspect_receipt(&fixture, &journal, 0, 3, false),
        Ok(ReceiptObservation::Match)
    );
    assert_eq!(
        inspect_receipt(&fixture, &journal, 0, 2, false),
        Err(ReceiptInspectionError::BudgetExceeded)
    );
    assert_eq!(
        inspect_receipt(&fixture, &journal, 0, 3, true),
        Err(ReceiptInspectionError::Cancelled)
    );
    assert_eq!(
        inspect_receipt(&fixture, &journal, 1, 3, false),
        Err(ReceiptInspectionError::InvalidEntry)
    );
    assert_eq!(journal.checkpoints().unwrap(), before);
    assert_eq!(journal.stage_bindings().unwrap(), stages);
    assert_eq!(fs::read(fixture.target.join("copy/file")).unwrap(), b"abc");
}

#[test]
fn receipt_inspection_rejects_same_size_corruption_and_size_change() {
    let fixture = Fixture::new();
    let journal = completed_journal(&fixture);
    let path = fixture.target.join("copy/file");
    fs::write(&path, b"xyz").unwrap();
    assert_eq!(
        inspect_receipt(&fixture, &journal, 0, 3, false),
        Err(ReceiptInspectionError::Content(
            PublicationError::ChecksumMismatch
        ))
    );
    fs::write(&path, b"ab").unwrap();
    assert_eq!(
        inspect_receipt(&fixture, &journal, 0, 3, false),
        Err(ReceiptInspectionError::Content(
            PublicationError::SizeMismatch
        ))
    );
    assert_eq!(fs::read(path).unwrap(), b"ab");
}

#[test]
fn receipt_inspection_rejects_missing_and_identical_content_replacement() {
    let fixture = Fixture::new();
    let journal = completed_journal(&fixture);
    let path = fixture.target.join("copy/file");
    let original = fixture.target.join("copy/original");
    fs::rename(&path, &original).unwrap();
    assert_eq!(
        inspect_receipt(&fixture, &journal, 0, 3, false),
        Err(ReceiptInspectionError::Open(ProviderError::NotFound))
    );
    fs::write(&path, b"abc").unwrap();
    assert_eq!(
        inspect_receipt(&fixture, &journal, 0, 3, false),
        Err(ReceiptInspectionError::IdentityMismatch)
    );
    assert_eq!(fs::read(path).unwrap(), b"abc");
    assert_eq!(fs::read(original).unwrap(), b"abc");
}

#[test]
fn receipt_inspection_checks_nested_parent_and_skips_directory_receipts() {
    let fixture = Fixture::new();
    mkdir(&fixture.source.join("nested")).unwrap();
    fs::write(fixture.source.join("nested/file"), b"abc").unwrap();
    let manifest = fixture.manifest();
    let mut journal = Journal::create(
        &fixture.root.join("nested.sqlite"),
        manifest.manifest(),
        &DestinationName::new("copy").unwrap(),
    )
    .unwrap();
    assert_eq!(
        fixture
            .execute_with_journal(&manifest, false, Some(&mut journal))
            .unwrap()
            .stopped,
        None
    );
    assert_eq!(
        inspect_receipt(&fixture, &journal, 0, 0, false),
        Ok(ReceiptObservation::NotVerified)
    );
    assert_eq!(
        inspect_receipt(&fixture, &journal, 1, 3, false),
        Ok(ReceiptObservation::Match)
    );
    let nested = fixture.target.join("copy/nested");
    fs::rename(&nested, fixture.target.join("copy/original")).unwrap();
    mkdir(&nested).unwrap();
    fs::write(nested.join("file"), b"abc").unwrap();
    assert_eq!(
        inspect_receipt(&fixture, &journal, 1, 3, false),
        Err(ReceiptInspectionError::IdentityMismatch)
    );
}

fn audit_receipts(
    fixture: &Fixture,
    journal: &Journal,
    limits: ReceiptAuditLimits,
    cancelled: bool,
) -> Result<ReceiptAudit, ReceiptAuditError> {
    let source = open_directory(&fixture.source);
    let parent = open_directory(&fixture.target);
    #[cfg(any(target_os = "macos", windows))]
    let staging = open_directory(&fixture.staging);
    let roots = RecoveryRoots {
        source: AuthorizedRoot {
            handle: &source,
            path: &fixture.source,
        },
        destination_parent: AuthorizedRoot {
            handle: &parent,
            path: &fixture.target,
        },
        #[cfg(target_os = "linux")]
        staging: None,
        #[cfg(any(target_os = "macos", windows))]
        staging: Some(AuthorizedRoot {
            handle: &staging,
            path: &fixture.staging,
        }),
    };
    audit_published_receipts(
        journal,
        &DestinationName::new("copy").unwrap(),
        &roots,
        &fixture.manifest_in("audit-review"),
        limits,
        &AtomicBool::new(cancelled),
    )
}

#[test]
fn receipt_audit_checks_multiple_files_and_skips_directories() {
    let fixture = Fixture::new();
    mkdir(&fixture.source.join("nested")).unwrap();
    fs::write(fixture.source.join("nested/file"), b"abc").unwrap();
    fs::write(fixture.source.join("zero"), []).unwrap();
    let manifest = fixture.manifest();
    let path = fixture.root.join("audit.sqlite");
    let mut journal = Journal::create(
        &path,
        manifest.manifest(),
        &DestinationName::new("copy").unwrap(),
    )
    .unwrap();
    assert_eq!(
        fixture
            .execute_with_journal(&manifest, false, Some(&mut journal))
            .unwrap()
            .stopped,
        None
    );
    drop(journal);
    let journal = Journal::open(&path).unwrap();
    let before = journal.checkpoints().unwrap();
    let bindings = journal.stage_bindings().unwrap();
    let limits = ReceiptAuditLimits {
        max_entries: 3,
        max_bytes: 3,
    };
    assert_eq!(
        audit_receipts(&fixture, &journal, limits, false),
        Ok(ReceiptAudit {
            matched_files: 2,
            matched_bytes: 3,
            skipped_entries: 1,
        })
    );
    assert_eq!(journal.checkpoints().unwrap(), before);
    assert_eq!(journal.stage_bindings().unwrap(), bindings);
    assert_eq!(
        fs::read(fixture.target.join("copy/nested/file")).unwrap(),
        b"abc"
    );
}

#[test]
fn receipt_audit_preflights_total_budget_and_reports_first_bad_index() {
    let fixture = Fixture::new();
    fs::write(fixture.source.join("a"), b"abc").unwrap();
    fs::write(fixture.source.join("b"), b"def").unwrap();
    let manifest = fixture.manifest();
    let mut journal = Journal::create(
        &fixture.root.join("audit.sqlite"),
        manifest.manifest(),
        &DestinationName::new("copy").unwrap(),
    )
    .unwrap();
    assert_eq!(
        fixture
            .execute_with_journal(&manifest, false, Some(&mut journal))
            .unwrap()
            .stopped,
        None
    );
    let before = journal.checkpoints().unwrap();
    let limits = ReceiptAuditLimits {
        max_entries: 2,
        max_bytes: 6,
    };
    fs::write(fixture.target.join("copy/b"), b"xyz").unwrap();
    for limit in [
        ReceiptAuditLimits {
            max_entries: 1,
            ..limits
        },
        ReceiptAuditLimits {
            max_bytes: 5,
            ..limits
        },
    ] {
        assert_eq!(
            audit_receipts(&fixture, &journal, limit, false),
            Err(ReceiptAuditError {
                index: None,
                failure: ReceiptInspectionError::BudgetExceeded,
            })
        );
    }
    assert_eq!(
        audit_receipts(&fixture, &journal, limits, true),
        Err(ReceiptAuditError {
            index: None,
            failure: ReceiptInspectionError::Cancelled,
        })
    );
    assert_eq!(
        audit_receipts(&fixture, &journal, limits, false),
        Err(ReceiptAuditError {
            index: Some(1),
            failure: ReceiptInspectionError::Content(PublicationError::ChecksumMismatch),
        })
    );
    assert_eq!(journal.checkpoints().unwrap(), before);
    assert_eq!(fs::read(fixture.target.join("copy/b")).unwrap(), b"xyz");
}

#[cfg(target_os = "linux")]
fn interrupted_report(
    fixture: &Fixture,
    journal: &Journal,
    limits: InspectionLimits,
    cancelled: bool,
) -> Result<InterruptedReport, InspectionError> {
    let source = open_directory(&fixture.source);
    let parent = open_directory(&fixture.target);
    let roots = RecoveryRoots {
        source: AuthorizedRoot {
            handle: &source,
            path: &fixture.source,
        },
        destination_parent: AuthorizedRoot {
            handle: &parent,
            path: &fixture.target,
        },
        staging: None,
    };
    inspect_interrupted_migration(
        journal,
        &DestinationName::new("copy").unwrap(),
        &roots,
        &fixture.manifest_in("report-review"),
        limits,
        &AtomicBool::new(cancelled),
    )
}

#[cfg(target_os = "linux")]
#[test]
fn interrupted_report_preserves_all_rows_and_reserves_shared_read_budget() {
    let fixture = Fixture::new();
    fs::write(fixture.source.join("a"), b"abc").unwrap();
    fs::write(fixture.source.join("b"), b"def").unwrap();
    let manifest = fixture.manifest();
    let path = fixture.root.join("report.sqlite");
    let mut journal = Journal::create(
        &path,
        manifest.manifest(),
        &DestinationName::new("copy").unwrap(),
    )
    .unwrap();
    assert_eq!(
        fixture
            .execute_with_journal(&manifest, false, Some(&mut journal))
            .unwrap()
            .stopped,
        None
    );
    drop(journal);
    let journal = Journal::open(&path).unwrap();
    let before = journal.checkpoints().unwrap();
    let bindings = journal.stage_bindings().unwrap();
    fs::write(fixture.target.join("copy/a"), b"xyz").unwrap();
    let limits = InspectionLimits {
        receipt_start_index: 0,
        receipt_checks: 2,
        read_bytes: 4,
    };
    let report = interrupted_report(&fixture, &journal, limits, false).unwrap();
    assert_eq!(report.entries.len(), 2);
    assert_eq!(report.attempted_receipts, 1);
    assert_eq!(report.reserved_read_bytes, 4);
    assert_eq!(report.unassociated_staging_entries, None);
    assert_eq!(report.entries[0].stage, StageObservation::Unnamed);
    assert_eq!(
        report.entries[0].published,
        PublishedObservation::MismatchOrUnavailable(ReceiptInspectionError::Content(
            PublicationError::ChecksumMismatch
        ))
    );
    assert_eq!(report.entries[1].published, PublishedObservation::Deferred);
    let next = interrupted_report(
        &fixture,
        &journal,
        InspectionLimits {
            receipt_start_index: 1,
            ..limits
        },
        false,
    )
    .unwrap();
    assert_eq!(next.entries[0].published, PublishedObservation::Deferred);
    assert_eq!(next.entries[1].published, PublishedObservation::Match);
    assert_eq!(journal.checkpoints().unwrap(), before);
    assert_eq!(journal.stage_bindings().unwrap(), bindings);
    assert_eq!(fs::read(fixture.target.join("copy/a")).unwrap(), b"xyz");
}

#[cfg(target_os = "linux")]
#[test]
fn interrupted_report_refuses_invalid_limits_cancellation_and_changed_review() {
    let fixture = Fixture::new();
    let journal = completed_journal(&fixture);
    let limits = InspectionLimits {
        receipt_start_index: 0,
        receipt_checks: 1,
        read_bytes: 4,
    };
    assert_eq!(
        interrupted_report(&fixture, &journal, limits, true),
        Err(InspectionError::Cancelled)
    );
    assert_eq!(
        interrupted_report(
            &fixture,
            &journal,
            InspectionLimits {
                receipt_checks: 129,
                ..limits
            },
            false
        ),
        Err(InspectionError::InvalidLimits)
    );
    fs::write(fixture.source.join("file"), b"longer").unwrap();
    assert_eq!(
        interrupted_report(&fixture, &journal, limits, false),
        Err(InspectionError::Roots(RecoveryRootError::MappingMismatch))
    );
}

#[cfg(target_os = "linux")]
#[test]
fn interrupted_report_bounds_empty_receipts_and_continues_after_file_failure() {
    let fixture = Fixture::new();
    mkdir(&fixture.source.join("a")).unwrap();
    fs::write(fixture.source.join("b"), []).unwrap();
    fs::write(fixture.source.join("c"), b"abc").unwrap();
    fs::write(fixture.source.join("d"), []).unwrap();
    let manifest = fixture.manifest();
    let mut journal = Journal::create(
        &fixture.root.join("window.sqlite"),
        manifest.manifest(),
        &DestinationName::new("copy").unwrap(),
    )
    .unwrap();
    assert_eq!(
        fixture
            .execute_with_journal(&manifest, false, Some(&mut journal))
            .unwrap()
            .stopped,
        None
    );
    let before = journal.checkpoints().unwrap();
    fs::write(fixture.target.join("copy/c"), b"xyz").unwrap();
    let limits = InspectionLimits {
        receipt_start_index: 0,
        receipt_checks: 3,
        read_bytes: 6,
    };
    let report = interrupted_report(&fixture, &journal, limits, false).unwrap();
    assert_eq!(report.entries.len(), 4);
    assert_eq!(report.attempted_receipts, 3);
    assert_eq!(report.reserved_read_bytes, 6);
    assert_eq!(
        report.entries[0].published,
        PublishedObservation::NotVerified
    );
    assert_eq!(report.entries[1].published, PublishedObservation::Match);
    assert_eq!(
        report.entries[2].published,
        PublishedObservation::MismatchOrUnavailable(ReceiptInspectionError::Content(
            PublicationError::ChecksumMismatch
        ))
    );
    assert_eq!(report.entries[3].published, PublishedObservation::Match);
    let limited = interrupted_report(
        &fixture,
        &journal,
        InspectionLimits {
            receipt_checks: 1,
            ..limits
        },
        false,
    )
    .unwrap();
    assert_eq!(limited.attempted_receipts, 1);
    assert_eq!(limited.reserved_read_bytes, 1);
    assert_eq!(limited.entries[1].published, PublishedObservation::Match);
    assert_eq!(limited.entries[2].published, PublishedObservation::Deferred);
    assert_eq!(limited.entries[3].published, PublishedObservation::Deferred);
    let deferred = interrupted_report(
        &fixture,
        &journal,
        InspectionLimits {
            read_bytes: 0,
            ..limits
        },
        false,
    )
    .unwrap();
    assert_eq!(deferred.attempted_receipts, 0);
    assert_eq!(deferred.reserved_read_bytes, 0);
    assert_eq!(
        deferred.entries[1].published,
        PublishedObservation::Deferred
    );
    assert_eq!(journal.checkpoints().unwrap(), before);
    assert_eq!(fs::read(fixture.target.join("copy/c")).unwrap(), b"xyz");
}

fn inspect_source_report(
    fixture: &Fixture,
    journal: &Journal,
    reviewed: &LocalManifest,
    limits: SourceInspectionLimits,
    cancelled: bool,
) -> Result<SourceInspectionReport, SourceInspectionError> {
    let source = open_directory(&fixture.source);
    let parent = open_directory(&fixture.target);
    #[cfg(any(target_os = "macos", windows))]
    let staging = open_directory(&fixture.staging);
    let roots = RecoveryRoots {
        source: AuthorizedRoot {
            handle: &source,
            path: &fixture.source,
        },
        destination_parent: AuthorizedRoot {
            handle: &parent,
            path: &fixture.target,
        },
        #[cfg(target_os = "linux")]
        staging: None,
        #[cfg(any(target_os = "macos", windows))]
        staging: Some(AuthorizedRoot {
            handle: &staging,
            path: &fixture.staging,
        }),
    };
    inspect_source_receipts(
        journal,
        &DestinationName::new("copy").unwrap(),
        &roots,
        reviewed,
        limits,
        &AtomicBool::new(cancelled),
    )
}

#[test]
fn source_receipt_report_detects_same_size_edit_independently_of_destination() {
    let fixture = Fixture::new();
    fs::write(fixture.source.join("a"), b"abc").unwrap();
    mkdir(&fixture.source.join("b")).unwrap();
    fs::write(fixture.source.join("b/file"), b"def").unwrap();
    fs::write(fixture.source.join("c"), []).unwrap();
    let manifest = fixture.manifest();
    let path = fixture.root.join("source-review.sqlite");
    let mut journal = Journal::create(
        &path,
        manifest.manifest(),
        &DestinationName::new("copy").unwrap(),
    )
    .unwrap();
    assert_eq!(
        fixture
            .execute_with_journal(&manifest, false, Some(&mut journal))
            .unwrap()
            .stopped,
        None
    );
    drop(journal);
    let journal = Journal::open(&path).unwrap();
    let before = journal.checkpoints().unwrap();
    let bindings = journal.stage_bindings().unwrap();
    fs::write(fixture.source.join("a"), b"xyz").unwrap();
    let reviewed = fixture.manifest_in("source-review");
    let limits = SourceInspectionLimits {
        start_index: 0,
        max_checks: 3,
        read_bytes: 9,
    };
    let report = inspect_source_report(&fixture, &journal, &reviewed, limits, false).unwrap();
    assert_eq!(report.attempted_checks, 3);
    assert_eq!(report.reserved_read_bytes, 9);
    assert_eq!(report.entries.len(), 4);
    assert_eq!(
        report.entries[0].source,
        SourceObservation::MismatchOrUnavailable(PublicationError::ChecksumMismatch)
    );
    assert_eq!(report.entries[1].source, SourceObservation::NotVerified);
    assert_eq!(report.entries[2].source, SourceObservation::Match);
    assert_eq!(report.entries[3].source, SourceObservation::Match);
    assert_eq!(
        inspect_receipt(&fixture, &journal, 0, 3, false),
        Ok(ReceiptObservation::Match)
    );
    let limited = inspect_source_report(
        &fixture,
        &journal,
        &reviewed,
        SourceInspectionLimits {
            start_index: 1,
            max_checks: 1,
            read_bytes: 4,
        },
        false,
    )
    .unwrap();
    assert_eq!(limited.attempted_checks, 1);
    assert_eq!(limited.reserved_read_bytes, 4);
    assert_eq!(limited.entries[0].source, SourceObservation::Deferred);
    assert_eq!(limited.entries[2].source, SourceObservation::Match);
    assert_eq!(limited.entries[3].source, SourceObservation::Deferred);
    let empty = inspect_source_report(
        &fixture,
        &journal,
        &reviewed,
        SourceInspectionLimits {
            read_bytes: 1,
            ..limits
        },
        false,
    )
    .unwrap();
    assert_eq!(empty.attempted_checks, 1);
    assert_eq!(empty.reserved_read_bytes, 1);
    assert_eq!(empty.entries[0].source, SourceObservation::Deferred);
    assert_eq!(empty.entries[2].source, SourceObservation::Deferred);
    assert_eq!(empty.entries[3].source, SourceObservation::Match);
    assert_eq!(journal.checkpoints().unwrap(), before);
    assert_eq!(journal.stage_bindings().unwrap(), bindings);
    assert_eq!(fs::read(fixture.source.join("a")).unwrap(), b"xyz");
    assert_eq!(fs::read(fixture.target.join("copy/a")).unwrap(), b"abc");
}

#[test]
fn source_receipt_report_rejects_limits_cancellation_and_mapping_change() {
    let fixture = Fixture::new();
    let journal = completed_journal(&fixture);
    let reviewed = fixture.manifest_in("source-review");
    let before = journal.checkpoints().unwrap();
    let limits = SourceInspectionLimits {
        start_index: 0,
        max_checks: 1,
        read_bytes: 4,
    };
    assert_eq!(
        inspect_source_report(&fixture, &journal, &reviewed, limits, true),
        Err(SourceInspectionError::Cancelled)
    );
    for invalid in [
        SourceInspectionLimits {
            max_checks: 129,
            ..limits
        },
        SourceInspectionLimits {
            start_index: 2,
            ..limits
        },
    ] {
        assert_eq!(
            inspect_source_report(&fixture, &journal, &reviewed, invalid, false),
            Err(SourceInspectionError::InvalidLimits)
        );
    }
    fs::write(fixture.source.join("file"), b"longer").unwrap();
    let stale = inspect_source_report(&fixture, &journal, &reviewed, limits, false).unwrap();
    assert_eq!(
        stale.entries[0].source,
        SourceObservation::MismatchOrUnavailable(PublicationError::SizeMismatch)
    );
    assert_eq!(stale.reserved_read_bytes, 4);
    assert_eq!(
        inspect_source_report(
            &fixture,
            &journal,
            &fixture.manifest_in("changed-review"),
            limits,
            false,
        ),
        Err(SourceInspectionError::Roots(
            RecoveryRootError::MappingMismatch
        ))
    );
    fs::remove_file(fixture.source.join("file")).unwrap();
    let missing = inspect_source_report(&fixture, &journal, &reviewed, limits, false).unwrap();
    assert_eq!(
        missing.entries[0].source,
        SourceObservation::MismatchOrUnavailable(PublicationError::Open(ProviderError::NotFound))
    );
    assert_eq!(missing.reserved_read_bytes, 4);
    assert_eq!(journal.checkpoints().unwrap(), before);
    assert_eq!(fs::read(fixture.target.join("copy/file")).unwrap(), b"abc");
}

#[test]
fn source_receipt_report_does_not_open_uncertain_or_pending_files() {
    let fixture = Fixture::new();
    fs::write(fixture.source.join("a"), b"abc").unwrap();
    fs::write(fixture.source.join("b"), b"def").unwrap();
    let manifest = fixture.manifest();
    let path = fixture.root.join("uncertain-source.sqlite");
    let mut journal = Journal::create(
        &path,
        manifest.manifest(),
        &DestinationName::new("copy").unwrap(),
    )
    .unwrap();
    assert_eq!(
        fixture
            .execute_with_journal(&manifest, false, Some(&mut journal))
            .unwrap()
            .stopped,
        None
    );
    drop(journal);
    let db = rusqlite::Connection::open(&path).unwrap();
    db.execute("DELETE FROM stage_binding WHERE ordinal=1", [])
        .unwrap();
    db.execute(
        "UPDATE entry SET state=CASE ordinal WHEN 0 THEN 1 ELSE 0 END,digest=NULL",
        [],
    )
    .unwrap();
    drop(db);
    let journal = Journal::open(&path).unwrap();
    let before = journal.checkpoints().unwrap();
    let reviewed = fixture.manifest_in("source-review");
    let report = inspect_source_report(
        &fixture,
        &journal,
        &reviewed,
        SourceInspectionLimits {
            start_index: 0,
            max_checks: 2,
            read_bytes: 8,
        },
        false,
    )
    .unwrap();
    assert_eq!(report.attempted_checks, 0);
    assert_eq!(report.reserved_read_bytes, 0);
    assert_eq!(report.entries[0].checkpoint.state, CheckpointState::Started);
    assert_eq!(report.entries[1].checkpoint.state, CheckpointState::Pending);
    assert!(
        report
            .entries
            .iter()
            .all(|row| row.source == SourceObservation::NotVerified)
    );
    assert_eq!(journal.checkpoints().unwrap(), before);
    assert_eq!(fs::read(fixture.source.join("a")).unwrap(), b"abc");
    assert_eq!(fs::read(fixture.target.join("copy/b")).unwrap(), b"def");
}

fn inspect_directory_report(
    fixture: &Fixture,
    journal: &Journal,
    limits: DirectoryInspectionLimits,
    cancelled: bool,
) -> Result<DirectoryInspectionReport, DirectoryInspectionError> {
    let source = open_directory(&fixture.source);
    let parent = open_directory(&fixture.target);
    #[cfg(any(target_os = "macos", windows))]
    let staging = open_directory(&fixture.staging);
    let roots = RecoveryRoots {
        source: AuthorizedRoot {
            handle: &source,
            path: &fixture.source,
        },
        destination_parent: AuthorizedRoot {
            handle: &parent,
            path: &fixture.target,
        },
        #[cfg(target_os = "linux")]
        staging: None,
        #[cfg(any(target_os = "macos", windows))]
        staging: Some(AuthorizedRoot {
            handle: &staging,
            path: &fixture.staging,
        }),
    };
    inspect_directory_checkpoints(
        journal,
        &DestinationName::new("copy").unwrap(),
        &roots,
        &fixture.manifest_in("directory-review"),
        limits,
        &AtomicBool::new(cancelled),
    )
}

fn directory_job(fixture: &Fixture) -> Journal {
    for path in ["a", "a/deep", "b"] {
        mkdir(&fixture.source.join(path)).unwrap();
    }
    fs::write(fixture.source.join("c"), b"abc").unwrap();
    let manifest = fixture.manifest();
    let path = fixture.root.join("directory-review.sqlite");
    let mut journal = Journal::create(
        &path,
        manifest.manifest(),
        &DestinationName::new("copy").unwrap(),
    )
    .unwrap();
    assert_eq!(
        fixture
            .execute_with_journal(&manifest, false, Some(&mut journal))
            .unwrap()
            .stopped,
        None
    );
    drop(journal);
    Journal::open(&path).unwrap()
}

#[test]
fn directory_report_preserves_ordinals_and_bounds_component_reservations() {
    let fixture = Fixture::new();
    let journal = directory_job(&fixture);
    let before = journal.checkpoints().unwrap();
    let bindings = journal.stage_bindings().unwrap();
    fs::write(fixture.target.join("copy/b/unexpected"), b"keep").unwrap();
    let limits = DirectoryInspectionLimits {
        start_index: 0,
        max_checks: 3,
        max_component_opens: 4,
    };
    let report = inspect_directory_report(&fixture, &journal, limits, false).unwrap();
    assert_eq!(report.entries.len(), 4);
    assert_eq!(report.attempted_checks, 3);
    assert_eq!(report.reserved_component_opens, 4);
    assert_eq!(report.entries[0].destination, DirectoryObservation::Present);
    assert_eq!(report.entries[1].destination, DirectoryObservation::Present);
    assert_eq!(report.entries[2].destination, DirectoryObservation::Present);
    assert_eq!(
        report.entries[3].destination,
        DirectoryObservation::NotRecorded
    );
    let limited = inspect_directory_report(
        &fixture,
        &journal,
        DirectoryInspectionLimits {
            start_index: 1,
            max_checks: 1,
            max_component_opens: 2,
        },
        false,
    )
    .unwrap();
    assert_eq!(limited.attempted_checks, 1);
    assert_eq!(limited.reserved_component_opens, 2);
    assert_eq!(
        limited.entries[0].destination,
        DirectoryObservation::Deferred
    );
    assert_eq!(
        limited.entries[1].destination,
        DirectoryObservation::Present
    );
    assert_eq!(
        limited.entries[2].destination,
        DirectoryObservation::Deferred
    );
    let shallow = inspect_directory_report(
        &fixture,
        &journal,
        DirectoryInspectionLimits {
            start_index: 1,
            max_component_opens: 1,
            ..limits
        },
        false,
    )
    .unwrap();
    assert_eq!(shallow.attempted_checks, 1);
    assert_eq!(shallow.reserved_component_opens, 1);
    assert_eq!(
        shallow.entries[1].destination,
        DirectoryObservation::Deferred
    );
    assert_eq!(
        shallow.entries[2].destination,
        DirectoryObservation::Present
    );
    let zero = inspect_directory_report(
        &fixture,
        &journal,
        DirectoryInspectionLimits {
            max_component_opens: 0,
            ..limits
        },
        false,
    )
    .unwrap();
    assert_eq!(zero.attempted_checks, 0);
    assert_eq!(zero.reserved_component_opens, 0);
    assert_eq!(zero.entries[1].destination, DirectoryObservation::Deferred);
    assert_eq!(journal.checkpoints().unwrap(), before);
    assert_eq!(journal.stage_bindings().unwrap(), bindings);
    assert_eq!(
        fs::read(fixture.target.join("copy/b/unexpected")).unwrap(),
        b"keep"
    );
    assert_eq!(fs::read(fixture.target.join("copy/c")).unwrap(), b"abc");
}

#[test]
fn directory_report_detects_missing_and_wrong_kind_ancestors_without_adopting_replacement() {
    let fixture = Fixture::new();
    let journal = directory_job(&fixture);
    let before = journal.checkpoints().unwrap();
    let target = fixture.target.join("copy");
    fs::rename(target.join("a"), target.join("original-a")).unwrap();
    let limits = DirectoryInspectionLimits {
        start_index: 0,
        max_checks: 3,
        max_component_opens: 4,
    };
    let check_unavailable = |report: DirectoryInspectionReport| {
        assert_eq!(report.attempted_checks, 3);
        assert_eq!(report.reserved_component_opens, 4);
        assert!(matches!(
            report.entries[0].destination,
            DirectoryObservation::Unavailable(_)
        ));
        assert!(matches!(
            report.entries[1].destination,
            DirectoryObservation::Unavailable(_)
        ));
        assert_eq!(report.entries[2].destination, DirectoryObservation::Present);
    };
    check_unavailable(inspect_directory_report(&fixture, &journal, limits, false).unwrap());
    fs::write(target.join("a"), b"wrong kind").unwrap();
    check_unavailable(inspect_directory_report(&fixture, &journal, limits, false).unwrap());
    assert_eq!(fs::read(target.join("a")).unwrap(), b"wrong kind");
    fs::remove_file(target.join("a")).unwrap();
    mkdir(&target.join("a")).unwrap();
    let replacement = inspect_directory_report(&fixture, &journal, limits, false).unwrap();
    // Present only observes current directory type, never historical identity.
    assert_eq!(
        replacement.entries[0].destination,
        DirectoryObservation::Present
    );
    assert!(matches!(
        replacement.entries[1].destination,
        DirectoryObservation::Unavailable(_)
    ));
    assert!(target.join("original-a/deep").is_dir());
    assert_eq!(journal.checkpoints().unwrap(), before);
}

#[test]
fn directory_report_rejects_limits_cancellation_mapping_and_created_root_changes() {
    let fixture = Fixture::new();
    let journal = directory_job(&fixture);
    let limits = DirectoryInspectionLimits {
        start_index: 0,
        max_checks: 3,
        max_component_opens: 4,
    };
    assert_eq!(
        inspect_directory_report(&fixture, &journal, limits, true),
        Err(DirectoryInspectionError::Cancelled)
    );
    for invalid in [
        DirectoryInspectionLimits {
            max_checks: 129,
            ..limits
        },
        DirectoryInspectionLimits {
            start_index: 5,
            ..limits
        },
    ] {
        assert_eq!(
            inspect_directory_report(&fixture, &journal, invalid, false),
            Err(DirectoryInspectionError::InvalidLimits)
        );
    }
    mkdir(&fixture.source.join("extra")).unwrap();
    assert_eq!(
        inspect_directory_report(&fixture, &journal, limits, false),
        Err(DirectoryInspectionError::Roots(
            RecoveryRootError::MappingMismatch
        ))
    );
    fs::remove_dir(fixture.source.join("extra")).unwrap();
    fs::rename(
        fixture.target.join("copy"),
        fixture.target.join("original-copy"),
    )
    .unwrap();
    mkdir(&fixture.target.join("copy")).unwrap();
    assert_eq!(
        inspect_directory_report(&fixture, &journal, limits, false),
        Err(DirectoryInspectionError::Roots(
            RecoveryRootError::IdentityMismatch
        ))
    );
    assert!(fixture.target.join("original-copy/a/deep").is_dir());
}

#[test]
fn directory_report_skips_started_and_pending_checkpoints() {
    let fixture = Fixture::new();
    let journal = directory_job(&fixture);
    drop(journal);
    let path = fixture.root.join("directory-review.sqlite");
    let db = rusqlite::Connection::open(&path).unwrap();
    db.execute("DELETE FROM stage_binding", []).unwrap();
    db.execute(
        "UPDATE entry SET state=CASE ordinal WHEN 0 THEN 2 WHEN 1 THEN 1 ELSE 0 END,digest=NULL",
        [],
    )
    .unwrap();
    drop(db);
    let journal = Journal::open(&path).unwrap();
    let before = journal.checkpoints().unwrap();
    let report = inspect_directory_report(
        &fixture,
        &journal,
        DirectoryInspectionLimits {
            start_index: 0,
            max_checks: 4,
            max_component_opens: 10,
        },
        false,
    )
    .unwrap();
    assert_eq!(report.attempted_checks, 1);
    assert_eq!(report.reserved_component_opens, 1);
    assert_eq!(report.entries[0].destination, DirectoryObservation::Present);
    assert_eq!(report.entries[1].checkpoint.state, CheckpointState::Started);
    assert_eq!(report.entries[2].checkpoint.state, CheckpointState::Pending);
    assert!(
        report.entries[1..]
            .iter()
            .all(|row| row.destination == DirectoryObservation::NotRecorded)
    );
    assert!(fixture.target.join("copy/a/deep").is_dir());
    assert!(fixture.target.join("copy/b").is_dir());
    assert_eq!(journal.checkpoints().unwrap(), before);
}

#[cfg(unix)]
#[test]
fn directory_report_refuses_symlinked_ancestor_and_preserves_outside_directory() {
    use std::os::unix::fs::symlink;
    let fixture = Fixture::new();
    let journal = directory_job(&fixture);
    let target = fixture.target.join("copy");
    fs::rename(target.join("a"), fixture.root.join("outside")).unwrap();
    symlink(fixture.root.join("outside"), target.join("a")).unwrap();
    let report = inspect_directory_report(
        &fixture,
        &journal,
        DirectoryInspectionLimits {
            start_index: 0,
            max_checks: 3,
            max_component_opens: 4,
        },
        false,
    )
    .unwrap();
    assert!(matches!(
        report.entries[0].destination,
        DirectoryObservation::Unavailable(_)
    ));
    assert!(matches!(
        report.entries[1].destination,
        DirectoryObservation::Unavailable(_)
    ));
    assert_eq!(report.entries[2].destination, DirectoryObservation::Present);
    assert!(fs::symlink_metadata(target.join("a")).unwrap().is_symlink());
    assert!(fixture.root.join("outside/deep").is_dir());
}

fn namespace_report(
    fixture: &Fixture,
    journal: &Journal,
    limits: NamespaceLimits,
    cancelled: bool,
) -> Result<NamespaceReport, NamespaceError> {
    let source = open_directory(&fixture.source);
    let parent = open_directory(&fixture.target);
    #[cfg(any(target_os = "macos", windows))]
    let staging = open_directory(&fixture.staging);
    let roots = RecoveryRoots {
        source: AuthorizedRoot {
            handle: &source,
            path: &fixture.source,
        },
        destination_parent: AuthorizedRoot {
            handle: &parent,
            path: &fixture.target,
        },
        #[cfg(target_os = "linux")]
        staging: None,
        #[cfg(any(target_os = "macos", windows))]
        staging: Some(AuthorizedRoot {
            handle: &staging,
            path: &fixture.staging,
        }),
    };
    inspect_destination_namespace(
        journal,
        &DestinationName::new("copy").unwrap(),
        &roots,
        &fixture.manifest_in("namespace-review"),
        limits,
        &AtomicBool::new(cancelled),
    )
}

#[test]
fn namespace_inventory_counts_unknown_names_but_does_not_descend_into_them() {
    let fixture = Fixture::new();
    let journal = directory_job(&fixture);
    let before = journal.checkpoints().unwrap();
    let bindings = journal.stage_bindings().unwrap();
    let target = fixture.target.join("copy");
    fs::write(target.join("unknown"), b"keep").unwrap();
    fs::write(target.join("a/extra"), b"extra").unwrap();
    mkdir(&target.join("b/new-folder")).unwrap();
    fs::write(target.join("b/new-folder/nested"), b"unread").unwrap();
    let report = namespace_report(
        &fixture,
        &journal,
        NamespaceLimits {
            max_directories: 4,
            max_entries: 7,
        },
        false,
    )
    .unwrap();
    assert_eq!(report.observed_names, 7);
    assert_eq!(report.entries.len(), 4);
    assert_eq!(report.directories.len(), 4);
    assert_eq!(
        report
            .entries
            .iter()
            .map(|row| row.observation)
            .collect::<Vec<_>>(),
        vec![
            NamespaceObservation::DirectoryPresent,
            NamespaceObservation::DirectoryPresent,
            NamespaceObservation::DirectoryPresent,
            NamespaceObservation::FilePresent,
        ]
    );
    assert_eq!(
        report
            .directories
            .iter()
            .map(|row| (row.parent_index, row.state, row.unexpected_names))
            .collect::<Vec<_>>(),
        vec![
            (None, NamespaceDirectoryState::Scanned, 1),
            (Some(0), NamespaceDirectoryState::Scanned, 1),
            (Some(1), NamespaceDirectoryState::Scanned, 0),
            (Some(2), NamespaceDirectoryState::Scanned, 1),
        ]
    );
    assert_eq!(journal.checkpoints().unwrap(), before);
    assert_eq!(journal.stage_bindings().unwrap(), bindings);
    assert_eq!(fs::read(target.join("unknown")).unwrap(), b"keep");
    assert_eq!(
        fs::read(target.join("b/new-folder/nested")).unwrap(),
        b"unread"
    );
}

#[test]
fn namespace_inventory_distinguishes_exact_names_from_case_equivalent_aliases() {
    let fixture = Fixture::new();
    let journal = directory_job(&fixture);
    let target = fixture.target.join("copy");
    // Two-step rename works on case-insensitive filesystems too.
    fs::rename(target.join("a"), target.join("tmp-a")).unwrap();
    fs::rename(target.join("tmp-a"), target.join("A")).unwrap();
    fs::rename(target.join("c"), target.join("tmp-c")).unwrap();
    fs::rename(target.join("tmp-c"), target.join("C")).unwrap();
    let report = namespace_report(
        &fixture,
        &journal,
        NamespaceLimits {
            max_directories: 4,
            max_entries: 3,
        },
        false,
    )
    .unwrap();
    assert_eq!(report.observed_names, 3);
    assert_eq!(report.directories[0].unexpected_names, 2);
    assert_eq!(report.directories[0].equivalent_names, 2);
    assert_eq!(report.entries[0].observation, NamespaceObservation::Missing);
    assert_eq!(report.entries[0].equivalent_names, 1);
    assert_eq!(report.entries[3].observation, NamespaceObservation::Missing);
    assert_eq!(report.entries[3].equivalent_names, 1);
    assert_eq!(
        report.entries[1].observation,
        NamespaceObservation::ParentNotScanned
    );
    assert_eq!(
        report.directories[1].state,
        NamespaceDirectoryState::NotPresentDirectory
    );
    assert_eq!(
        report.directories[2].state,
        NamespaceDirectoryState::ParentNotScanned
    );
    assert!(target.join("A/deep").is_dir());
    assert_eq!(fs::read(target.join("C")).unwrap(), b"abc");
}

#[test]
fn namespace_inventory_distinguishes_missing_wrong_kind_and_unscanned_parents() {
    let fixture = Fixture::new();
    let journal = directory_job(&fixture);
    let target = fixture.target.join("copy");
    fs::rename(target.join("a"), fixture.root.join("outside-a")).unwrap();
    fs::write(target.join("a"), b"wrong type").unwrap();
    fs::remove_file(target.join("c")).unwrap();
    let report = namespace_report(
        &fixture,
        &journal,
        NamespaceLimits {
            max_directories: 4,
            max_entries: 2,
        },
        false,
    )
    .unwrap();
    assert_eq!(report.observed_names, 2);
    assert_eq!(
        report.entries[0].observation,
        NamespaceObservation::WrongKind
    );
    assert_eq!(
        report.entries[1].observation,
        NamespaceObservation::ParentNotScanned
    );
    assert_eq!(
        report.entries[2].observation,
        NamespaceObservation::DirectoryPresent
    );
    assert_eq!(report.entries[3].observation, NamespaceObservation::Missing);
    assert_eq!(
        report.directories[1].state,
        NamespaceDirectoryState::NotPresentDirectory
    );
    assert_eq!(
        report.directories[3].state,
        NamespaceDirectoryState::Scanned
    );
    assert!(fixture.root.join("outside-a/deep").is_dir());
    assert_eq!(fs::read(target.join("a")).unwrap(), b"wrong type");
}

#[test]
fn namespace_inventory_preflights_limits_and_aborts_partial_or_cancelled_scan() {
    let fixture = Fixture::new();
    let journal = directory_job(&fixture);
    let before = journal.checkpoints().unwrap();
    let limits = NamespaceLimits {
        max_directories: 4,
        max_entries: 4,
    };
    assert_eq!(
        namespace_report(&fixture, &journal, limits, true),
        Err(NamespaceError::Cancelled)
    );
    assert_eq!(
        namespace_report(
            &fixture,
            &journal,
            NamespaceLimits {
                max_directories: 3,
                ..limits
            },
            false,
        ),
        Err(NamespaceError::DirectoryLimit)
    );
    assert_eq!(
        namespace_report(
            &fixture,
            &journal,
            NamespaceLimits {
                max_entries: 3,
                ..limits
            },
            false,
        ),
        Err(NamespaceError::EntryLimit)
    );
    for invalid in [
        NamespaceLimits {
            max_directories: 0,
            ..limits
        },
        NamespaceLimits {
            max_entries: 100_001,
            ..limits
        },
    ] {
        assert_eq!(
            namespace_report(&fixture, &journal, invalid, false),
            Err(NamespaceError::InvalidLimits)
        );
    }
    assert_eq!(
        namespace_report(&fixture, &journal, limits, false)
            .unwrap()
            .observed_names,
        4
    );
    mkdir(&fixture.source.join("extra")).unwrap();
    assert_eq!(
        namespace_report(&fixture, &journal, limits, false),
        Err(NamespaceError::Roots(RecoveryRootError::MappingMismatch))
    );
    fs::remove_dir(fixture.source.join("extra")).unwrap();
    fs::rename(
        fixture.target.join("copy"),
        fixture.target.join("original-copy"),
    )
    .unwrap();
    mkdir(&fixture.target.join("copy")).unwrap();
    assert_eq!(
        namespace_report(&fixture, &journal, limits, false),
        Err(NamespaceError::Roots(RecoveryRootError::IdentityMismatch))
    );
    assert_eq!(journal.checkpoints().unwrap(), before);
    assert!(fixture.target.join("original-copy/a/deep").is_dir());
}

#[test]
fn namespace_inventory_never_traverses_started_or_pending_directory_checkpoints() {
    let fixture = Fixture::new();
    let journal = directory_job(&fixture);
    drop(journal);
    let path = fixture.root.join("directory-review.sqlite");
    let db = rusqlite::Connection::open(&path).unwrap();
    db.execute("DELETE FROM stage_binding", []).unwrap();
    db.execute(
        "UPDATE entry SET state=CASE ordinal WHEN 0 THEN 2 WHEN 1 THEN 1 ELSE 0 END,digest=NULL",
        [],
    )
    .unwrap();
    drop(db);
    let journal = Journal::open(&path).unwrap();
    let before = journal.checkpoints().unwrap();
    let target = fixture.target.join("copy");
    fs::write(target.join("a/deep/unknown"), b"preserve").unwrap();
    fs::write(target.join("b/unknown"), b"preserve").unwrap();
    let report = namespace_report(
        &fixture,
        &journal,
        NamespaceLimits {
            max_directories: 2,
            max_entries: 4,
        },
        false,
    )
    .unwrap();
    assert_eq!(report.observed_names, 4);
    assert_eq!(
        report.directories[1].state,
        NamespaceDirectoryState::Scanned
    );
    assert_eq!(
        report.directories[2].state,
        NamespaceDirectoryState::NotRecorded
    );
    assert_eq!(
        report.directories[3].state,
        NamespaceDirectoryState::NotRecorded
    );
    assert_eq!(report.entries[1].checkpoint.state, CheckpointState::Started);
    assert_eq!(
        report.entries[1].observation,
        NamespaceObservation::DirectoryPresent
    );
    assert_eq!(report.entries[3].checkpoint.state, CheckpointState::Pending);
    assert_eq!(
        report.entries[3].observation,
        NamespaceObservation::FilePresent
    );
    assert_eq!(journal.checkpoints().unwrap(), before);
    assert_eq!(fs::read(target.join("b/unknown")).unwrap(), b"preserve");
}

#[cfg(unix)]
#[test]
fn namespace_inventory_does_not_follow_links_or_open_non_utf8_unknown_names() {
    use std::ffi::OsString;
    use std::os::unix::ffi::OsStringExt;
    use std::os::unix::fs::symlink;
    let fixture = Fixture::new();
    let journal = directory_job(&fixture);
    let target = fixture.target.join("copy");
    fs::rename(target.join("a"), fixture.root.join("outside")).unwrap();
    symlink(fixture.root.join("outside"), target.join("a")).unwrap();
    // APFS may reject invalid UTF-8 filenames; a portable-policy rejected
    // name gives the same classification there without relying on raw bytes.
    #[cfg(target_os = "linux")]
    let unknown = OsString::from_vec(vec![b'x', 0xff]);
    #[cfg(target_os = "macos")]
    let unknown = OsString::from_vec(b"unclassified~name".to_vec());
    fs::write(target.join(&unknown), b"unknown").unwrap();
    let report = namespace_report(
        &fixture,
        &journal,
        NamespaceLimits {
            max_directories: 4,
            max_entries: 4,
        },
        false,
    )
    .unwrap();
    assert_eq!(report.observed_names, 4);
    assert_eq!(
        report.entries[0].observation,
        NamespaceObservation::Unsupported
    );
    assert_eq!(
        report.entries[1].observation,
        NamespaceObservation::ParentNotScanned
    );
    assert_eq!(report.directories[0].unexpected_names, 1);
    assert_eq!(report.directories[0].unclassifiable_names, 1);
    assert!(fs::symlink_metadata(target.join("a")).unwrap().is_symlink());
    assert!(fixture.root.join("outside/deep").is_dir());
    assert_eq!(fs::read(target.join(&unknown)).unwrap(), b"unknown");
}

#[cfg(target_os = "linux")]
fn assessment_limits() -> RecoveryAssessmentLimits {
    RecoveryAssessmentLimits {
        published: InspectionLimits {
            receipt_start_index: 0,
            receipt_checks: 1,
            read_bytes: 4,
        },
        source: SourceInspectionLimits {
            start_index: 0,
            max_checks: 1,
            read_bytes: 4,
        },
        namespace: NamespaceLimits {
            max_directories: 4,
            max_entries: 8,
        },
    }
}

#[cfg(target_os = "linux")]
fn inspect_assessment(
    fixture: &Fixture,
    journal: &Journal,
    limits: RecoveryAssessmentLimits,
    cancelled: bool,
) -> Result<RecoveryAssessment, RecoveryAssessmentError> {
    let source = open_directory(&fixture.source);
    let parent = open_directory(&fixture.target);
    let roots = RecoveryRoots {
        source: AuthorizedRoot {
            handle: &source,
            path: &fixture.source,
        },
        destination_parent: AuthorizedRoot {
            handle: &parent,
            path: &fixture.target,
        },
        staging: None,
    };
    inspect_recovery_assessment(
        journal,
        &DestinationName::new("copy").unwrap(),
        &roots,
        &fixture.manifest_in("assessment-review"),
        limits,
        &AtomicBool::new(cancelled),
    )
}

#[cfg(target_os = "linux")]
#[test]
fn assessment_combines_receipts_and_namespace_without_certifying_directories() {
    let fixture = Fixture::new();
    let journal = directory_job(&fixture);
    let before = journal.checkpoints().unwrap();
    let bindings = journal.stage_bindings().unwrap();
    let target = fixture.target.join("copy");
    let clean = inspect_assessment(&fixture, &journal, assessment_limits(), false).unwrap();
    assert_eq!(clean.matching_file_pairs, 1);
    assert_eq!(clean.reserved_read_bytes, 8);
    assert_eq!(clean.findings.len(), 3);
    assert!(clean.findings.iter().all(|finding| {
        finding.reason == AssessmentReason::Interrupted(ReviewReason::DirectoryNotVerified)
    }));

    fs::write(fixture.source.join("c"), b"xyz").unwrap();
    fs::write(target.join("b/extra"), b"keep").unwrap();
    let report = inspect_assessment(&fixture, &journal, assessment_limits(), false).unwrap();
    assert_eq!(report.matching_file_pairs, 0);
    assert_eq!(report.reserved_read_bytes, 8);
    assert_eq!(
        report.interrupted.entries[3].published,
        PublishedObservation::Match
    );
    assert!(matches!(
        report.source.entries[3].source,
        SourceObservation::MismatchOrUnavailable(_)
    ));
    assert_eq!(report.findings.len(), 5);
    assert_eq!(
        report.findings[3],
        AssessmentFinding {
            index: Some(2),
            reason: AssessmentReason::UnexpectedDestinationNames { count: 1 },
        }
    );
    assert_eq!(
        report.findings[4],
        AssessmentFinding {
            index: Some(3),
            reason: AssessmentReason::SourceMismatchOrUnavailable,
        }
    );
    assert_eq!(journal.checkpoints().unwrap(), before);
    assert_eq!(journal.stage_bindings().unwrap(), bindings);
    assert_eq!(fs::read(target.join("c")).unwrap(), b"abc");
    assert_eq!(fs::read(target.join("b/extra")).unwrap(), b"keep");
}

#[cfg(target_os = "linux")]
#[test]
fn assessment_preserves_deferred_reads_and_rejects_exhausted_or_invalid_limits() {
    let fixture = Fixture::new();
    let journal = completed_journal(&fixture);
    let base = assessment_limits();
    let mut limits = base;
    limits.source.read_bytes = 0;
    let report = inspect_assessment(&fixture, &journal, limits, false).unwrap();
    assert_eq!(
        report.interrupted.entries[0].published,
        PublishedObservation::Match
    );
    assert_eq!(report.source.entries[0].source, SourceObservation::Deferred);
    assert_eq!(report.matching_file_pairs, 0);
    assert_eq!(report.reserved_read_bytes, 4);
    assert_eq!(
        report.findings,
        vec![AssessmentFinding {
            index: Some(0),
            reason: AssessmentReason::SourceDeferred,
        }]
    );

    assert_eq!(
        inspect_assessment(&fixture, &journal, base, true),
        Err(RecoveryAssessmentError::Cancelled)
    );
    limits = base;
    limits.namespace.max_entries = 0;
    assert_eq!(
        inspect_assessment(&fixture, &journal, limits, false),
        Err(RecoveryAssessmentError::Namespace(
            NamespaceError::EntryLimit
        ))
    );
    limits = base;
    limits.published.read_bytes = u64::MAX;
    assert_eq!(
        inspect_assessment(&fixture, &journal, limits, false),
        Err(RecoveryAssessmentError::InvalidLimits)
    );
    limits = base;
    limits.source.start_index = 2;
    assert_eq!(
        inspect_assessment(&fixture, &journal, limits, false),
        Err(RecoveryAssessmentError::InvalidLimits)
    );
    let target = fixture.target.join("copy/file");
    fs::remove_file(&target).unwrap();
    let missing = inspect_assessment(&fixture, &journal, base, false).unwrap();
    assert!(missing.findings.contains(&AssessmentFinding {
        index: Some(0),
        reason: AssessmentReason::DestinationNameMissing,
    }));
    assert!(missing.findings.contains(&AssessmentFinding {
        index: Some(0),
        reason: AssessmentReason::Interrupted(ReviewReason::ReceiptMismatchOrUnavailable),
    }));
    assert_eq!(missing.matching_file_pairs, 0);
    assert!(!target.exists());
}

#[cfg(target_os = "linux")]
#[test]
fn assessment_does_not_adopt_present_started_or_pending_names() {
    let fixture = Fixture::new();
    let journal = directory_job(&fixture);
    drop(journal);
    let path = fixture.root.join("directory-review.sqlite");
    let db = rusqlite::Connection::open(&path).unwrap();
    db.execute("DELETE FROM stage_binding", []).unwrap();
    db.execute(
        "UPDATE entry SET state=CASE ordinal WHEN 0 THEN 2 WHEN 1 THEN 1 ELSE 0 END,digest=NULL",
        [],
    )
    .unwrap();
    drop(db);
    let journal = Journal::open(&path).unwrap();
    let before = journal.checkpoints().unwrap();
    let report = inspect_assessment(&fixture, &journal, assessment_limits(), false).unwrap();
    assert_eq!(report.reserved_read_bytes, 0);
    assert_eq!(report.matching_file_pairs, 0);
    for index in 1..=3 {
        assert!(report.findings.contains(&AssessmentFinding {
            index: Some(index),
            reason: AssessmentReason::UnverifiedDestinationPresent,
        }));
    }
    assert!(report.findings.contains(&AssessmentFinding {
        index: Some(1),
        reason: AssessmentReason::Interrupted(ReviewReason::InterruptedOutcomeUnknown),
    }));
    assert!(report.findings.contains(&AssessmentFinding {
        index: Some(3),
        reason: AssessmentReason::Interrupted(ReviewReason::PendingNotInspected),
    }));
    assert_eq!(journal.checkpoints().unwrap(), before);
    assert_eq!(fs::read(fixture.target.join("copy/c")).unwrap(), b"abc");
}

#[cfg(target_os = "linux")]
#[test]
fn clean_assessment_cannot_authorize_any_recovery_mutation() {
    use storirelay_core::recovery_policy::{
        RecoveryDenialReason, RecoveryIntent, authorize_recovery,
    };
    let fixture = Fixture::new();
    let journal = completed_journal(&fixture);
    let checkpoints = journal.checkpoints().unwrap();
    let bindings = journal.stage_bindings().unwrap();
    let roots = journal.root_evidence().unwrap();
    let report = inspect_assessment(&fixture, &journal, assessment_limits(), false).unwrap();
    assert!(report.findings.is_empty());
    assert_eq!(report.matching_file_pairs, 1);
    for intent in [
        RecoveryIntent::ResumeJob,
        RecoveryIntent::RetryInterruptedEntry,
        RecoveryIntent::AdoptPublishedEntry,
    ] {
        assert!(matches!(
            authorize_recovery(intent).unwrap_err().reason,
            RecoveryDenialReason::RequirementsUnimplemented(_)
        ));
    }
    assert_eq!(
        authorize_recovery(RecoveryIntent::RemoveNamedStage)
            .unwrap_err()
            .reason,
        RecoveryDenialReason::NamedStageUnavailable
    );
    assert_eq!(journal.checkpoints().unwrap(), checkpoints);
    assert_eq!(journal.stage_bindings().unwrap(), bindings);
    assert_eq!(journal.root_evidence().unwrap(), roots);
    assert_eq!(fs::read(fixture.target.join("copy/file")).unwrap(), b"abc");
}
