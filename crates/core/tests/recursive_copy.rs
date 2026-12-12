#![cfg(any(target_os = "linux", target_os = "macos", windows))]

use std::fs::{self, File};
use std::num::NonZeroUsize;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use storirelay_core::directory::{DirectoryError, DirectoryParent};
use storirelay_core::journal::{CheckpointState, Journal, JournalError, RootCheckpoint};
use storirelay_core::local_copy::{CopyFailure, LocalSource};
use storirelay_core::local_manifest::LocalManifest;
use storirelay_core::manifest::ManifestLimits;
use storirelay_core::provider::{OpaqueId, ProviderInstanceId};
use storirelay_core::provider_io::{CommitEvidence, DestinationName};
use storirelay_core::recursive_copy::{
    Completion, RootComparison, TreeFailure, TreeReport, TreeStartError, TreeTarget,
    compare_journal_roots, execute_tree, execute_tree_journaled,
};
use storirelay_core::root_identity::{RootError, directory_evidence};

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

    fn compare(
        &self,
        manifest: &LocalManifest,
        journal: &Journal,
        folder: &str,
        created: Option<&DirectoryParent>,
    ) -> Result<RootComparison, TreeFailure> {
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
        compare_journal_roots(
            &source,
            &target,
            &DestinationName::new(folder).unwrap(),
            manifest,
            journal,
            created,
        )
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

#[test]
fn reopened_root_comparison_is_advisory_and_read_only() {
    let fixture = Fixture::new();
    fs::write(fixture.source.join("file"), b"abc").unwrap();
    let manifest = fixture.manifest();
    let path = fixture.root.join("inspect.sqlite");
    let folder = DestinationName::new("copy").unwrap();
    let mut journal = Journal::create(&path, manifest.manifest(), &folder).unwrap();
    assert_eq!(
        fixture.compare(&manifest, &journal, "copy", None),
        Err(TreeFailure::Journal(JournalError::InvalidTransition))
    );
    fixture
        .execute_with_journal(&manifest, false, Some(&mut journal))
        .unwrap();
    drop(journal);
    drop(manifest);
    let journal = Journal::open(&path).unwrap();
    let reviewed = fixture.manifest_in("fresh-snapshot");
    assert!(
        !journal
            .matches_manifest(reviewed.manifest(), &folder)
            .unwrap()
    );
    let before = journal.checkpoints().unwrap();
    let roots = journal.root_evidence().unwrap();
    let child =
        DirectoryParent::from_directory(open_directory(&fixture.target.join("copy"))).unwrap();
    assert_eq!(
        fixture.compare(&reviewed, &journal, "copy", Some(&child)),
        Ok(RootComparison::CreatedIdentityMatch)
    );
    assert_eq!(
        fixture.compare(&reviewed, &journal, "other", Some(&child)),
        Err(TreeFailure::InvalidManifest)
    );
    assert_eq!(
        fixture.compare(&reviewed, &journal, "copy", None),
        Err(TreeFailure::Journal(JournalError::InvalidTransition))
    );
    let other_path = fixture.target.join("other");
    mkdir(&other_path).unwrap();
    let other = DirectoryParent::from_directory(open_directory(&other_path)).unwrap();
    assert_eq!(
        fixture.compare(&reviewed, &journal, "copy", Some(&other)),
        Err(TreeFailure::Root(RootError::Mismatch))
    );
    fs::rename(fixture.source.join("file"), fixture.source.join("renamed")).unwrap();
    let changed = fixture.manifest_in("changed-snapshot");
    assert_eq!(
        fixture.compare(&changed, &journal, "copy", Some(&child)),
        Err(TreeFailure::InvalidManifest)
    );
    assert_eq!(journal.checkpoints().unwrap(), before);
    assert_eq!(journal.root_evidence().unwrap(), roots);
    assert_eq!(fs::read(fixture.target.join("copy/file")).unwrap(), b"abc");
}

#[test]
fn comparison_never_adopts_a_started_or_unbound_root() {
    let fixture = Fixture::new();
    let manifest = fixture.manifest();
    let folder = DestinationName::new("copy").unwrap();
    let mut journal = Journal::create(
        &fixture.root.join("inspect.sqlite"),
        manifest.manifest(),
        &folder,
    )
    .unwrap();
    let copy = fixture.target.join("copy");
    mkdir(&copy).unwrap();
    fs::write(copy.join("keep"), b"existing").unwrap();
    assert!(
        fixture
            .execute_with_journal(&manifest, false, Some(&mut journal))
            .is_err()
    );
    assert_eq!(
        fixture.compare(&manifest, &journal, "copy", None),
        Ok(RootComparison::StartedUncertain)
    );
    let child = DirectoryParent::from_directory(open_directory(&copy)).unwrap();
    assert_eq!(
        fixture.compare(&manifest, &journal, "copy", Some(&child)),
        Err(TreeFailure::Journal(JournalError::InvalidTransition))
    );
    assert_eq!(journal.root_checkpoint().unwrap(), RootCheckpoint::Started);
    assert_eq!(fs::read(copy.join("keep")).unwrap(), b"existing");
    let mut unbound = Journal::create(
        &fixture.root.join("unbound.sqlite"),
        manifest.manifest(),
        &folder,
    )
    .unwrap();
    unbound.begin_root().unwrap();
    unbound.record_root().unwrap();
    assert_eq!(
        fixture.compare(&manifest, &unbound, "copy", Some(&child)),
        Err(TreeFailure::Journal(JournalError::InvalidTransition))
    );
}

#[test]
fn comparison_rejects_replaced_created_root() {
    let fixture = Fixture::new();
    let manifest = fixture.manifest();
    let folder = DestinationName::new("copy").unwrap();
    let mut journal = Journal::create(
        &fixture.root.join("inspect.sqlite"),
        manifest.manifest(),
        &folder,
    )
    .unwrap();
    fixture
        .execute_with_journal(&manifest, false, Some(&mut journal))
        .unwrap();
    let copy = fixture.target.join("copy");
    fs::rename(&copy, fixture.target.join("original")).unwrap();
    mkdir(&copy).unwrap();
    let replacement = DirectoryParent::from_directory(open_directory(&copy)).unwrap();
    assert_eq!(
        fixture.compare(&manifest, &journal, "copy", Some(&replacement)),
        Err(TreeFailure::Root(RootError::Mismatch))
    );
    assert_eq!(journal.root_checkpoint().unwrap(), RootCheckpoint::Created);
    assert!(fixture.target.join("original").is_dir());
}

#[cfg(unix)]
#[test]
fn comparison_rejects_link_to_original_created_root() {
    use std::os::unix::fs::symlink;
    let fixture = Fixture::new();
    let manifest = fixture.manifest();
    let folder = DestinationName::new("copy").unwrap();
    let mut journal = Journal::create(
        &fixture.root.join("inspect.sqlite"),
        manifest.manifest(),
        &folder,
    )
    .unwrap();
    fixture
        .execute_with_journal(&manifest, false, Some(&mut journal))
        .unwrap();
    let copy = fixture.target.join("copy");
    let original = fixture.target.join("original");
    fs::rename(&copy, &original).unwrap();
    symlink(&original, &copy).unwrap();
    let child = DirectoryParent::from_directory(open_directory(&original)).unwrap();
    assert_eq!(
        fixture.compare(&manifest, &journal, "copy", Some(&child)),
        Err(TreeFailure::Root(RootError::Mismatch))
    );
    assert!(
        fs::symlink_metadata(&copy)
            .unwrap()
            .file_type()
            .is_symlink()
    );
    assert_eq!(journal.root_checkpoint().unwrap(), RootCheckpoint::Created);
}
