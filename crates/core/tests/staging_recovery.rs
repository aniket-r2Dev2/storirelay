#![cfg(any(target_os = "macos", windows))]

use std::fs::{self, File};
use std::io::Write;
use std::num::NonZeroUsize;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use storirelay_core::destination_namespace::NamespaceLimits;
use storirelay_core::directory::DirectoryParent;
use storirelay_core::interrupted_report::{
    InspectionError, InspectionLimits, InterruptedReport, PublishedObservation, StageObservation,
    inspect_interrupted_migration,
};
use storirelay_core::journal::{CheckpointState, Journal};
use storirelay_core::local_copy::LocalSource;
use storirelay_core::local_manifest::LocalManifest;
use storirelay_core::manifest::ManifestLimits;
use storirelay_core::private_staging::{PrivateStaging, provision};
use storirelay_core::provider::{OpaqueId, ProviderInstanceId};
use storirelay_core::provider_io::DestinationName;
use storirelay_core::recovery_assessment::{
    AssessmentFinding, AssessmentReason, RecoveryAssessment, RecoveryAssessmentError,
    RecoveryAssessmentLimits, inspect_recovery_assessment,
};
use storirelay_core::recovery_roots::{AuthorizedRoot, RecoveryRoots};
use storirelay_core::recursive_copy::{
    TreeTarget, execute_tree_journaled, execute_tree_journaled_with_session,
};
use storirelay_core::source_reconciliation::{SourceInspectionLimits, SourceObservation};
use storirelay_core::staging_recovery::{
    BoundLeaseError, BoundStagingLease, RecoveryError, RemnantInspectionError, RemnantObservation,
    SessionState, acquire_bound_staging_lease, inventory,
};

static NEXT: AtomicU64 = AtomicU64::new(0);
const LEASE: &str = ".storirelay-lease-v1";
const REMNANT: &str = ".storirelay-123-0000000000000001";

struct Fixture {
    root: PathBuf,
    source: PathBuf,
    target: PathBuf,
    parent: PathBuf,
}

#[cfg(target_os = "macos")]
fn mkdir_private(path: &Path) {
    use std::os::unix::fs::DirBuilderExt;
    fs::DirBuilder::new().mode(0o700).create(path).unwrap();
}

#[cfg(windows)]
fn mkdir_private(path: &Path) {
    drop(
        storirelay_windows_fs::create_private_directory(
            &open_directory(path.parent().unwrap()),
            path.file_name().unwrap().to_str().unwrap(),
        )
        .unwrap(),
    );
}

#[cfg(target_os = "macos")]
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

fn parent(path: &Path) -> DirectoryParent {
    DirectoryParent::from_directory(open_directory(path)).unwrap()
}

fn remnant(path: &Path, name: &str, data: &[u8]) {
    #[cfg(target_os = "macos")]
    let mut file = {
        use std::os::unix::fs::OpenOptionsExt;
        fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .open(path.join(name))
            .unwrap()
    };
    #[cfg(windows)]
    let mut file = storirelay_windows_fs::create_stage(&open_directory(path), name).unwrap();
    file.write_all(data).unwrap();
    file.sync_all().unwrap();
}

impl Fixture {
    fn new() -> Self {
        loop {
            let root = std::env::temp_dir().join(format!(
                "storirelay-recovery-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            match fs::create_dir(&root) {
                Ok(()) => {
                    let source = root.join("source");
                    let target = root.join("target");
                    let parent = root.join("private");
                    mkdir_private(&source);
                    mkdir_private(&target);
                    mkdir_private(&parent);
                    return Self {
                        root,
                        source,
                        target,
                        parent,
                    };
                }
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(e) => panic!("fixture: {e}"),
            }
        }
    }

    fn manifest(&self) -> LocalManifest {
        LocalManifest::snapshot(
            &self.source,
            ProviderInstanceId(OpaqueId::new("source").unwrap()),
            NonZeroUsize::new(10).unwrap(),
            ManifestLimits {
                entries: 10,
                pages: 10,
                page_size: NonZeroUsize::new(10).unwrap(),
                bytes: 1000,
            },
        )
        .unwrap()
    }

    fn session(&self) -> PrivateStaging {
        let manifest = self.manifest();
        provision(
            &parent(&self.parent),
            &self.parent,
            &manifest,
            &parent(&self.target),
            &self.target,
        )
        .unwrap()
    }

    fn journal(&self, session: &PrivateStaging, conflict: bool) -> Journal {
        let manifest = self.manifest();
        let folder = DestinationName::new("copy").unwrap();
        let mut journal =
            Journal::create(&self.root.join("job.sqlite"), manifest.manifest(), &folder).unwrap();
        let source = LocalSource::from_directory(open_directory(&self.source)).unwrap();
        let destination = parent(&self.target);
        let staging = session.try_clone_handle().unwrap();
        let target = TreeTarget {
            parent: &destination,
            parent_path: &self.target,
            instance: ProviderInstanceId(OpaqueId::new("destination").unwrap()),
            staging: &staging,
            staging_path: session.path(),
        };
        if conflict {
            mkdir_private(&self.target.join("copy"));
        }
        let result = execute_tree_journaled_with_session(
            &source,
            &target,
            &folder,
            &manifest,
            &AtomicBool::new(false),
            &mut journal,
            session,
        );
        if conflict {
            assert!(result.is_err());
        } else {
            assert_eq!(result.unwrap().stopped, None);
        }
        drop(journal);
        Journal::open(&self.root.join("job.sqlite")).unwrap()
    }

    fn scan(
        &self,
        max: usize,
    ) -> Result<storirelay_core::staging_recovery::RecoveryReport, RecoveryError> {
        inventory(&parent(&self.parent), &self.parent, max)
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

#[test]
fn active_lease_is_busy_then_unlocked_session_is_only_candidate() {
    let fixture = Fixture::new();
    let session = fixture.session();
    let path = session.path().to_owned();
    remnant(&path, REMNANT, b"partial");
    let report = fixture.scan(20).unwrap();
    assert_eq!(report.sessions.len(), 1);
    assert_eq!(report.sessions[0].state, SessionState::Busy);
    assert_eq!(report.sessions[0].private_files, 0);
    drop(session);
    let report = fixture.scan(20).unwrap();
    assert_eq!(report.sessions[0].state, SessionState::Candidate);
    assert_eq!(report.sessions[0].private_files, 1);
    assert_eq!(report.sessions[0].private_bytes, 7);
    assert_eq!(report.sessions[0].unclassified_entries, 0);
    assert_eq!(fs::read(path.join(REMNANT)).unwrap(), b"partial");
    assert_eq!(fs::metadata(path.join(LEASE)).unwrap().len(), 0);
    assert!(!fixture.target.join(REMNANT).exists());
}

#[test]
fn legacy_missing_marker_and_unknown_contents_remain_unclassified() {
    let fixture = Fixture::new();
    let legacy = fixture
        .parent
        .join(".storirelay-session-123-0000000000000001");
    mkdir_private(&legacy);
    remnant(&legacy, REMNANT, b"old");
    fs::write(fixture.parent.join("unrelated"), b"keep").unwrap();
    let session = fixture.session();
    let path = session.path().to_owned();
    drop(session);
    fs::write(path.join("unknown"), b"keep").unwrap();
    let report = fixture.scan(20).unwrap();
    assert_eq!(report.unrelated_entries, 1);
    assert_eq!(report.sessions.len(), 2);
    assert!(
        report
            .sessions
            .iter()
            .all(|s| s.state == SessionState::Unclassified)
    );
    assert_eq!(
        report
            .sessions
            .iter()
            .map(|s| s.unclassified_entries)
            .sum::<usize>(),
        1
    );
    assert_eq!(fs::read(legacy.join(REMNANT)).unwrap(), b"old");
    assert_eq!(fs::read(path.join("unknown")).unwrap(), b"keep");
}

#[test]
fn invalid_marker_and_nonregular_stage_are_never_candidates() {
    let fixture = Fixture::new();
    let bad = fixture
        .parent
        .join(".storirelay-session-123-0000000000000002");
    mkdir_private(&bad);
    remnant(&bad, LEASE, b"not a valid marker");
    let session = fixture.session();
    let path = session.path().to_owned();
    drop(session);
    mkdir_private(&path.join(REMNANT));
    let report = fixture.scan(20).unwrap();
    assert_eq!(report.sessions.len(), 2);
    assert!(
        report
            .sessions
            .iter()
            .all(|s| s.state == SessionState::Unclassified)
    );
    assert!(path.join(REMNANT).is_dir());
    assert_eq!(fs::read(bad.join(LEASE)).unwrap(), b"not a valid marker");
}

#[test]
fn entry_budget_bounds_parent_and_session_inventory() {
    let fixture = Fixture::new();
    let session = fixture.session();
    let path = session.path().to_owned();
    drop(session);
    remnant(&path, REMNANT, b"data");
    assert_eq!(fixture.scan(0), Err(RecoveryError::InvalidLimit));
    assert_eq!(fixture.scan(2), Err(RecoveryError::LimitExceeded));
    assert_eq!(fixture.scan(3).unwrap().sessions[0].private_bytes, 4);
    fs::write(fixture.parent.join("unrelated"), b"keep").unwrap();
    assert_eq!(fixture.scan(3), Err(RecoveryError::LimitExceeded));
    assert_eq!(fixture.scan(4).unwrap().unrelated_entries, 1);
    assert_eq!(fs::read(path.join(REMNANT)).unwrap(), b"data");
}

#[test]
fn wrong_parent_witness_and_nonprivate_parent_fail_closed() {
    let fixture = Fixture::new();
    assert!(matches!(
        inventory(&parent(&fixture.parent), &fixture.target, 20),
        Err(RecoveryError::Root(_))
    ));
    #[cfg(target_os = "macos")]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&fixture.parent, fs::Permissions::from_mode(0o755)).unwrap();
    }
    #[cfg(windows)]
    assert!(
        std::process::Command::new("icacls.exe")
            .arg(&fixture.parent)
            .args(["/grant", "*S-1-1-0:(RX)"])
            .output()
            .unwrap()
            .status
            .success()
    );
    assert_eq!(fixture.scan(20), Err(RecoveryError::Unauthorized));
}

#[cfg(target_os = "macos")]
#[test]
fn link_substitution_and_hardlinked_remnant_are_unclassified() {
    use std::os::unix::fs::symlink;
    let fixture = Fixture::new();
    let session = fixture.session();
    let path = session.path().to_owned();
    drop(session);
    let outside = fixture.source.join("data");
    remnant(&fixture.source, "data", b"keep");
    symlink(&outside, path.join(REMNANT)).unwrap();
    assert_eq!(
        fixture.scan(20).unwrap().sessions[0].state,
        SessionState::Unclassified
    );
    fs::remove_file(path.join(REMNANT)).unwrap();
    fs::hard_link(&outside, path.join(REMNANT)).unwrap();
    assert_eq!(
        fixture.scan(20).unwrap().sessions[0].state,
        SessionState::Unclassified
    );
    assert_eq!(fs::read(outside).unwrap(), b"keep");
}

#[cfg(windows)]
#[test]
fn junction_session_is_never_traversed() {
    let fixture = Fixture::new();
    let link = fixture
        .parent
        .join(".storirelay-session-123-0000000000000003");
    assert!(
        std::process::Command::new("cmd.exe")
            .args(["/C", "mklink", "/J"])
            .arg(&link)
            .arg(&fixture.source)
            .output()
            .unwrap()
            .status
            .success()
    );
    remnant(&fixture.source, LEASE, b"");
    assert_eq!(
        fixture.scan(20).unwrap().sessions[0].state,
        SessionState::Unclassified
    );
    assert!(fixture.source.join(LEASE).is_file());
    fs::remove_dir(link).unwrap();
}

#[test]
fn journal_bound_lease_excludes_cooperative_inspectors_until_drop() {
    let fixture = Fixture::new();
    let session = fixture.session();
    let path = session.path().to_owned();
    let journal = fixture.journal(&session, false);
    let before = journal.checkpoints().unwrap();
    let roots = journal.root_evidence().unwrap();
    let marker = journal.session_marker().unwrap().unwrap();
    let directory = parent(&path);
    remnant(&path, REMNANT, b"partial");
    assert!(matches!(
        acquire_bound_staging_lease(&journal, &directory, &path),
        Err(BoundLeaseError::Busy)
    ));
    drop(session);
    let guard = acquire_bound_staging_lease(&journal, &directory, &path).unwrap();
    assert!(matches!(
        acquire_bound_staging_lease(&journal, &directory, &path),
        Err(BoundLeaseError::Busy)
    ));
    assert_eq!(
        fixture.scan(20).unwrap().sessions[0].state,
        SessionState::Busy
    );
    drop(guard);
    assert_eq!(
        fixture.scan(20).unwrap().sessions[0].state,
        SessionState::Candidate
    );
    assert_eq!(journal.checkpoints().unwrap(), before);
    assert_eq!(journal.root_evidence().unwrap(), roots);
    assert_eq!(journal.session_marker().unwrap(), Some(marker));
    assert_eq!(fs::read(path.join(REMNANT)).unwrap(), b"partial");
    assert_eq!(fs::metadata(path.join(LEASE)).unwrap().len(), 0);
}

#[test]
fn journal_bound_lease_refuses_unrelated_and_missing_markers() {
    let fixture = Fixture::new();
    let session = fixture.session();
    let path = session.path().to_owned();
    let journal = fixture.journal(&session, false);
    let other = fixture.session();
    assert!(matches!(
        acquire_bound_staging_lease(&journal, &parent(other.path()), other.path()),
        Err(BoundLeaseError::IdentityMismatch)
    ));
    assert!(matches!(
        acquire_bound_staging_lease(&journal, &parent(&path), other.path()),
        Err(BoundLeaseError::Root(_))
    ));
    drop(session);
    fs::remove_file(path.join(LEASE)).unwrap();
    assert!(matches!(
        acquire_bound_staging_lease(&journal, &parent(&path), &path),
        Err(BoundLeaseError::InvalidSession)
    ));
    assert!(!path.join(LEASE).exists());
    remnant(&path, LEASE, b"invalid");
    assert!(matches!(
        acquire_bound_staging_lease(&journal, &parent(&path), &path),
        Err(BoundLeaseError::InvalidSession)
    ));
    assert_eq!(fs::read(path.join(LEASE)).unwrap(), b"invalid");
}

#[test]
fn journal_bound_lease_never_certifies_uncertain_or_unbound_roots() {
    let fixture = Fixture::new();
    let session = fixture.session();
    let path = session.path().to_owned();
    let journal = fixture.journal(&session, true);
    drop(session);
    assert!(matches!(
        acquire_bound_staging_lease(&journal, &parent(&path), &path),
        Err(BoundLeaseError::UncertainCreation)
    ));
    let manifest = fixture.manifest();
    let mut unbound = Journal::create(
        &fixture.root.join("unbound.sqlite"),
        manifest.manifest(),
        &DestinationName::new("copy").unwrap(),
    )
    .unwrap();
    assert!(matches!(
        acquire_bound_staging_lease(&unbound, &parent(&path), &path),
        Err(BoundLeaseError::Unbound)
    ));
    unbound.begin_root().unwrap();
    unbound.record_root().unwrap();
    assert!(matches!(
        acquire_bound_staging_lease(&unbound, &parent(&path), &path),
        Err(BoundLeaseError::Unbound)
    ));
    assert_eq!(
        fixture.scan(20).unwrap().sessions[0].state,
        SessionState::Candidate
    );
}

#[test]
fn journal_bound_lease_rejects_replaced_empty_marker() {
    let fixture = Fixture::new();
    let session = fixture.session();
    let path = session.path().to_owned();
    let journal = fixture.journal(&session, false);
    let marker = journal.session_marker().unwrap().unwrap();
    let before = journal.checkpoints().unwrap();
    drop(session);
    // Keep the old inode alive, preventing identity reuse in this test.
    fs::rename(path.join(LEASE), path.join("original-marker")).unwrap();
    remnant(&path, LEASE, b"");
    assert!(matches!(
        acquire_bound_staging_lease(&journal, &parent(&path), &path),
        Err(BoundLeaseError::IdentityMismatch)
    ));
    assert_eq!(journal.session_marker().unwrap(), Some(marker));
    assert_eq!(journal.checkpoints().unwrap(), before);
    assert_eq!(fs::metadata(path.join(LEASE)).unwrap().len(), 0);
    assert_eq!(fs::metadata(path.join("original-marker")).unwrap().len(), 0);
}

#[test]
fn raw_handle_journal_cannot_acquire_marker_bound_lease() {
    let fixture = Fixture::new();
    let session = fixture.session();
    let path = session.path().to_owned();
    let manifest = fixture.manifest();
    let folder = DestinationName::new("copy").unwrap();
    let mut journal = Journal::create(
        &fixture.root.join("raw.sqlite"),
        manifest.manifest(),
        &folder,
    )
    .unwrap();
    let source = LocalSource::from_directory(open_directory(&fixture.source)).unwrap();
    let destination = parent(&fixture.target);
    let staging = session.try_clone_handle().unwrap();
    let target = TreeTarget {
        parent: &destination,
        parent_path: &fixture.target,
        instance: ProviderInstanceId(OpaqueId::new("destination").unwrap()),
        staging: &staging,
        staging_path: &path,
    };
    assert_eq!(
        execute_tree_journaled(
            &source,
            &target,
            &folder,
            &manifest,
            &AtomicBool::new(false),
            &mut journal,
        )
        .unwrap()
        .stopped,
        None
    );
    drop(staging);
    drop(session);
    assert_eq!(journal.session_marker().unwrap(), None);
    assert!(matches!(
        acquire_bound_staging_lease(&journal, &parent(&path), &path),
        Err(BoundLeaseError::Unbound)
    ));
}

#[test]
fn journaled_execution_rejects_guard_for_another_session_before_mutation() {
    let fixture = Fixture::new();
    let session = fixture.session();
    let other = fixture.session();
    let manifest = fixture.manifest();
    let folder = DestinationName::new("copy").unwrap();
    let mut journal = Journal::create(
        &fixture.root.join("wrong.sqlite"),
        manifest.manifest(),
        &folder,
    )
    .unwrap();
    let source = LocalSource::from_directory(open_directory(&fixture.source)).unwrap();
    let destination = parent(&fixture.target);
    let staging = other.try_clone_handle().unwrap();
    let target = TreeTarget {
        parent: &destination,
        parent_path: &fixture.target,
        instance: ProviderInstanceId(OpaqueId::new("destination").unwrap()),
        staging: &staging,
        staging_path: other.path(),
    };
    assert!(
        execute_tree_journaled_with_session(
            &source,
            &target,
            &folder,
            &manifest,
            &AtomicBool::new(false),
            &mut journal,
            &session,
        )
        .is_err()
    );
    assert_eq!(journal.root_evidence().unwrap(), None);
    assert_eq!(journal.session_marker().unwrap(), None);
    assert!(!fixture.target.join("copy").exists());
}

#[test]
fn bound_remnant_scan_observes_absence_and_unknown_names_without_mutation() {
    let fixture = Fixture::new();
    fs::write(fixture.source.join("file"), b"abc").unwrap();
    let session = fixture.session();
    let path = session.path().to_owned();
    let journal = fixture.journal(&session, false);
    let before = journal.checkpoints().unwrap();
    let bindings = journal.stage_bindings().unwrap();
    drop(session);
    remnant(&path, REMNANT, b"unassociated");
    let guard = acquire_bound_staging_lease(&journal, &parent(&path), &path).unwrap();
    let cancel = AtomicBool::new(false);
    let report = guard.inspect_remnants(&journal, 2, &cancel).unwrap();
    assert_eq!(report.entries.len(), 1);
    assert_eq!(report.entries[0].index, 0);
    assert_eq!(report.entries[0].checkpoint, CheckpointState::LocalVerified);
    assert_eq!(
        report.entries[0].observation,
        RemnantObservation::NotObserved
    );
    assert_eq!(report.unassociated_entries, 1);
    assert_eq!(
        guard.inspect_remnants(&journal, 1, &cancel),
        Err(RemnantInspectionError::LimitExceeded)
    );
    assert_eq!(
        guard.inspect_remnants(&journal, 0, &cancel),
        Err(RemnantInspectionError::InvalidLimit)
    );
    assert_eq!(
        guard.inspect_remnants(&journal, 2, &AtomicBool::new(true)),
        Err(RemnantInspectionError::Cancelled)
    );
    assert_eq!(journal.checkpoints().unwrap(), before);
    assert_eq!(journal.stage_bindings().unwrap(), bindings);
    assert_eq!(fs::read(path.join(REMNANT)).unwrap(), b"unassociated");
    assert_eq!(fs::read(fixture.target.join("copy/file")).unwrap(), b"abc");
}

#[test]
fn bound_remnant_scan_distinguishes_same_identity_and_replacement() {
    let fixture = Fixture::new();
    fs::write(fixture.source.join("file"), b"abc").unwrap();
    let session = fixture.session();
    let path = session.path().to_owned();
    let journal = fixture.journal(&session, false);
    let bindings = journal.stage_bindings().unwrap();
    let name = bindings[0].stage.name().unwrap();
    let stage = path.join(name);
    drop(session);
    // Simulate a historical inode still present at the recorded private name.
    // This does not imply the verified checkpoint can be undone or adopted.
    fs::rename(fixture.target.join("copy/file"), &stage).unwrap();
    let guard = acquire_bound_staging_lease(&journal, &parent(&path), &path).unwrap();
    let cancel = AtomicBool::new(false);
    let report = guard.inspect_remnants(&journal, 2, &cancel).unwrap();
    assert_eq!(
        report.entries[0].observation,
        RemnantObservation::IdentityMatch { bytes: 3 }
    );
    assert_eq!(report.entries[0].checkpoint, CheckpointState::LocalVerified);
    fs::rename(&stage, path.join("original-stage")).unwrap();
    remnant(&path, name, b"abc");
    let report = guard.inspect_remnants(&journal, 3, &cancel).unwrap();
    assert_eq!(
        report.entries[0].observation,
        RemnantObservation::IdentityMismatch
    );
    assert_eq!(report.unassociated_entries, 1);
    fs::remove_file(&stage).unwrap();
    mkdir_private(&stage);
    let report = guard.inspect_remnants(&journal, 3, &cancel).unwrap();
    assert_eq!(
        report.entries[0].observation,
        RemnantObservation::Unclassified
    );
    assert!(stage.is_dir());
    assert_eq!(fs::read(path.join("original-stage")).unwrap(), b"abc");
    assert_eq!(journal.stage_bindings().unwrap(), bindings);
}

#[test]
fn bound_remnant_scan_preserves_started_checkpoint_and_partial_size() {
    let fixture = Fixture::new();
    fs::write(fixture.source.join("file"), b"abc").unwrap();
    let session = fixture.session();
    let path = session.path().to_owned();
    let journal = fixture.journal(&session, false);
    let bindings = journal.stage_bindings().unwrap();
    let name = bindings[0].stage.name().unwrap();
    let stage = path.join(name);
    drop(session);
    drop(journal);
    // Construct an interrupted-state fixture with the real recorded identity.
    let db_path = fixture.root.join("job.sqlite");
    let db = rusqlite::Connection::open(&db_path).unwrap();
    db.execute("UPDATE entry SET state=1,digest=NULL WHERE ordinal=0", [])
        .unwrap();
    drop(db);
    fs::rename(fixture.target.join("copy/file"), &stage).unwrap();
    fs::write(&stage, b"a").unwrap();
    let journal = Journal::open(&db_path).unwrap();
    let guard = acquire_bound_staging_lease(&journal, &parent(&path), &path).unwrap();
    let report = guard
        .inspect_remnants(&journal, 2, &AtomicBool::new(false))
        .unwrap();
    assert_eq!(report.entries[0].checkpoint, CheckpointState::Started);
    assert_eq!(
        report.entries[0].observation,
        RemnantObservation::IdentityMatch { bytes: 1 }
    );
    assert_eq!(
        journal.checkpoints().unwrap()[0].state,
        CheckpointState::Started
    );
    assert_eq!(journal.stage_bindings().unwrap(), bindings);
    assert_eq!(fs::read(stage).unwrap(), b"a");
}

#[test]
fn bound_remnant_scan_marks_reused_historical_names_ambiguous() {
    let fixture = Fixture::new();
    fs::write(fixture.source.join("a"), b"abc").unwrap();
    fs::write(fixture.source.join("b"), b"abc").unwrap();
    let session = fixture.session();
    let path = session.path().to_owned();
    let journal = fixture.journal(&session, false);
    let bindings = journal.stage_bindings().unwrap();
    let name = bindings[0].stage.name().unwrap();
    drop(session);
    drop(journal);
    let db_path = fixture.root.join("job.sqlite");
    let db = rusqlite::Connection::open(&db_path).unwrap();
    db.execute(
        "UPDATE stage_binding SET stage_name=?1 WHERE ordinal=1",
        [name],
    )
    .unwrap();
    drop(db);
    fs::rename(fixture.target.join("copy/a"), path.join(name)).unwrap();
    let journal = Journal::open(&db_path).unwrap();
    let guard = acquire_bound_staging_lease(&journal, &parent(&path), &path).unwrap();
    let report = guard
        .inspect_remnants(&journal, 2, &AtomicBool::new(false))
        .unwrap();
    assert_eq!(report.entries.len(), 2);
    assert!(
        report
            .entries
            .iter()
            .all(|entry| { entry.observation == RemnantObservation::Ambiguous })
    );
    assert_eq!(fs::read(path.join(name)).unwrap(), b"abc");
}

#[cfg(target_os = "macos")]
#[test]
fn bound_remnant_scan_never_follows_link_to_original_stage() {
    use std::os::unix::fs::symlink;
    let fixture = Fixture::new();
    fs::write(fixture.source.join("file"), b"abc").unwrap();
    let session = fixture.session();
    let path = session.path().to_owned();
    let journal = fixture.journal(&session, false);
    let bindings = journal.stage_bindings().unwrap();
    let name = bindings[0].stage.name().unwrap();
    drop(session);
    let original = fixture.target.join("copy/file");
    symlink(&original, path.join(name)).unwrap();
    let guard = acquire_bound_staging_lease(&journal, &parent(&path), &path).unwrap();
    let report = guard
        .inspect_remnants(&journal, 2, &AtomicBool::new(false))
        .unwrap();
    assert_eq!(
        report.entries[0].observation,
        RemnantObservation::Unclassified
    );
    assert_eq!(fs::read(original).unwrap(), b"abc");
    assert!(fs::symlink_metadata(path.join(name)).unwrap().is_symlink());
}

fn inspect_report(
    fixture: &Fixture,
    journal: &Journal,
    path: &Path,
    lease: &BoundStagingLease,
    limits: InspectionLimits,
) -> Result<InterruptedReport, InspectionError> {
    let source = open_directory(&fixture.source);
    let destination = open_directory(&fixture.target);
    let staging = open_directory(path);
    let roots = RecoveryRoots {
        source: AuthorizedRoot {
            handle: &source,
            path: &fixture.source,
        },
        destination_parent: AuthorizedRoot {
            handle: &destination,
            path: &fixture.target,
        },
        staging: Some(AuthorizedRoot {
            handle: &staging,
            path,
        }),
    };
    inspect_interrupted_migration(
        journal,
        &DestinationName::new("copy").unwrap(),
        &roots,
        &fixture.manifest(),
        limits,
        &AtomicBool::new(false),
        lease,
    )
}

#[test]
fn interrupted_report_combines_verified_receipt_and_unassociated_staging_names() {
    let fixture = Fixture::new();
    fs::write(fixture.source.join("file"), b"abc").unwrap();
    let session = fixture.session();
    let path = session.path().to_owned();
    let journal = fixture.journal(&session, false);
    let before = journal.checkpoints().unwrap();
    drop(session);
    remnant(&path, REMNANT, b"unknown");
    let guard = acquire_bound_staging_lease(&journal, &parent(&path), &path).unwrap();
    let limits = InspectionLimits {
        receipt_start_index: 0,
        receipt_checks: 1,
        read_bytes: 4,
        staging_entries: 2,
    };
    let report = inspect_report(&fixture, &journal, &path, &guard, limits).unwrap();
    assert_eq!(report.entries.len(), 1);
    assert_eq!(report.entries[0].published, PublishedObservation::Match);
    assert_eq!(
        report.entries[0].stage,
        StageObservation::Named(RemnantObservation::NotObserved)
    );
    assert_eq!(report.unassociated_staging_entries, Some(1));
    assert_eq!(report.reserved_read_bytes, 4);
    assert_eq!(
        inspect_report(
            &fixture,
            &journal,
            &path,
            &guard,
            InspectionLimits {
                staging_entries: 1,
                ..limits
            }
        ),
        Err(InspectionError::Remnants(
            RemnantInspectionError::LimitExceeded
        ))
    );
    assert_eq!(journal.checkpoints().unwrap(), before);
    assert_eq!(fs::read(path.join(REMNANT)).unwrap(), b"unknown");
}

#[test]
fn interrupted_report_keeps_started_partial_and_pending_entries_unresolved() {
    let fixture = Fixture::new();
    fs::write(fixture.source.join("a"), b"abc").unwrap();
    fs::write(fixture.source.join("b"), b"def").unwrap();
    let session = fixture.session();
    let path = session.path().to_owned();
    let journal = fixture.journal(&session, false);
    let bindings = journal.stage_bindings().unwrap();
    let stage = path.join(bindings[0].stage.name().unwrap());
    drop(session);
    drop(journal);
    let db_path = fixture.root.join("job.sqlite");
    let db = rusqlite::Connection::open(&db_path).unwrap();
    db.execute("DELETE FROM stage_binding WHERE ordinal=1", [])
        .unwrap();
    db.execute(
        "UPDATE entry SET state=CASE ordinal WHEN 0 THEN 1 ELSE 0 END,digest=NULL",
        [],
    )
    .unwrap();
    drop(db);
    fs::rename(fixture.target.join("copy/a"), &stage).unwrap();
    fs::write(&stage, b"a").unwrap();
    // A pending entry may have a destination name; never adopt it.
    let journal = Journal::open(&db_path).unwrap();
    let before = journal.checkpoints().unwrap();
    let guard = acquire_bound_staging_lease(&journal, &parent(&path), &path).unwrap();
    let report = inspect_report(
        &fixture,
        &journal,
        &path,
        &guard,
        InspectionLimits {
            receipt_start_index: 0,
            receipt_checks: 2,
            read_bytes: 8,
            staging_entries: 2,
        },
    )
    .unwrap();
    assert_eq!(report.attempted_receipts, 0);
    assert_eq!(report.reserved_read_bytes, 0);
    assert_eq!(report.entries[0].checkpoint.state, CheckpointState::Started);
    assert_eq!(
        report.entries[0].published,
        PublishedObservation::NotVerified
    );
    assert_eq!(
        report.entries[0].stage,
        StageObservation::Named(RemnantObservation::IdentityMatch { bytes: 1 })
    );
    assert_eq!(report.entries[1].checkpoint.state, CheckpointState::Pending);
    assert_eq!(
        report.entries[1].published,
        PublishedObservation::NotVerified
    );
    assert_eq!(report.entries[1].stage, StageObservation::NoAssociation);
    assert_eq!(journal.checkpoints().unwrap(), before);
    assert_eq!(fs::read(stage).unwrap(), b"a");
    assert_eq!(fs::read(fixture.target.join("copy/b")).unwrap(), b"def");
}

fn inspect_assessment(
    fixture: &Fixture,
    journal: &Journal,
    path: &Path,
    lease: &BoundStagingLease,
    limits: RecoveryAssessmentLimits,
) -> Result<RecoveryAssessment, RecoveryAssessmentError> {
    let source = open_directory(&fixture.source);
    let destination = open_directory(&fixture.target);
    let staging = open_directory(path);
    let roots = RecoveryRoots {
        source: AuthorizedRoot {
            handle: &source,
            path: &fixture.source,
        },
        destination_parent: AuthorizedRoot {
            handle: &destination,
            path: &fixture.target,
        },
        staging: Some(AuthorizedRoot {
            handle: &staging,
            path,
        }),
    };
    inspect_recovery_assessment(
        journal,
        &DestinationName::new("copy").unwrap(),
        &roots,
        &fixture.manifest(),
        limits,
        &AtomicBool::new(false),
        lease,
    )
}

#[test]
fn assessment_rechecks_named_stage_source_and_destination_on_every_invocation() {
    let fixture = Fixture::new();
    fs::write(fixture.source.join("file"), b"abc").unwrap();
    let session = fixture.session();
    let path = session.path().to_owned();
    let journal = fixture.journal(&session, false);
    let before = journal.checkpoints().unwrap();
    let bindings = journal.stage_bindings().unwrap();
    drop(session);
    let lease = acquire_bound_staging_lease(&journal, &parent(&path), &path).unwrap();
    let limits = RecoveryAssessmentLimits {
        published: InspectionLimits {
            receipt_start_index: 0,
            receipt_checks: 1,
            read_bytes: 4,
            staging_entries: 2,
        },
        source: SourceInspectionLimits {
            start_index: 0,
            max_checks: 1,
            read_bytes: 4,
        },
        namespace: NamespaceLimits {
            max_directories: 1,
            max_entries: 2,
        },
    };
    let clean = inspect_assessment(&fixture, &journal, &path, &lease, limits).unwrap();
    assert!(clean.findings.is_empty());
    assert_eq!(clean.matching_file_pairs, 1);
    assert_eq!(clean.reserved_read_bytes, 8);
    assert_eq!(clean.interrupted.unassociated_staging_entries, Some(0));
    // Even clean observations with a live bound lease cannot authorize mutation.
    use storirelay_core::recovery_policy::{
        RecoveryDenialReason, RecoveryIntent, authorize_recovery,
    };
    for intent in [
        RecoveryIntent::ResumeJob,
        RecoveryIntent::RetryInterruptedEntry,
        RecoveryIntent::AdoptPublishedEntry,
        RecoveryIntent::RemoveNamedStage,
    ] {
        assert!(matches!(
            authorize_recovery(intent).unwrap_err().reason,
            RecoveryDenialReason::RequirementsUnimplemented(_)
        ));
    }

    remnant(&path, REMNANT, b"unknown stage");
    fs::write(fixture.source.join("file"), b"xyz").unwrap();
    fs::write(fixture.target.join("copy/extra"), b"unknown target").unwrap();
    let changed = inspect_assessment(&fixture, &journal, &path, &lease, limits).unwrap();
    assert_eq!(
        changed.interrupted.entries[0].published,
        PublishedObservation::Match
    );
    assert!(matches!(
        changed.source.entries[0].source,
        SourceObservation::MismatchOrUnavailable(_)
    ));
    assert_eq!(changed.matching_file_pairs, 0);
    assert_eq!(changed.reserved_read_bytes, 8);
    assert_eq!(
        changed.findings,
        vec![
            AssessmentFinding {
                index: None,
                reason: AssessmentReason::UnassociatedStagingNames { count: 1 },
            },
            AssessmentFinding {
                index: None,
                reason: AssessmentReason::UnexpectedDestinationNames { count: 1 },
            },
            AssessmentFinding {
                index: Some(0),
                reason: AssessmentReason::SourceMismatchOrUnavailable,
            },
        ]
    );
    let mut limited = limits;
    limited.published.staging_entries = 1;
    assert_eq!(
        inspect_assessment(&fixture, &journal, &path, &lease, limited),
        Err(RecoveryAssessmentError::Published(
            InspectionError::Remnants(RemnantInspectionError::LimitExceeded)
        ))
    );
    limited.published.staging_entries = 0;
    assert_eq!(
        inspect_assessment(&fixture, &journal, &path, &lease, limited),
        Err(RecoveryAssessmentError::InvalidLimits)
    );
    assert_eq!(journal.checkpoints().unwrap(), before);
    assert_eq!(journal.stage_bindings().unwrap(), bindings);
    assert_eq!(fs::read(path.join(REMNANT)).unwrap(), b"unknown stage");
    assert_eq!(fs::read(fixture.target.join("copy/file")).unwrap(), b"abc");
    assert_eq!(
        fs::read(fixture.target.join("copy/extra")).unwrap(),
        b"unknown target"
    );
}
