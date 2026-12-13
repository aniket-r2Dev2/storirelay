#![cfg(target_os = "macos")]

use std::fs::{self, File};
use std::io::{Cursor, Read, Write};
use std::os::unix::fs::{DirBuilderExt, PermissionsExt, symlink};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Barrier};
use storirelay_core::destination_macos::MacDestination;
use storirelay_core::provider::{ObjectKey, OpaqueId, ProviderInstanceId};
use storirelay_core::provider_io::{CommitEvidence, Destination, DestinationName, ProviderError};
use storirelay_core::transfer::{Failure, TransferError, TransferLimits, transfer_staged};

static NEXT: AtomicU64 = AtomicU64::new(0);

struct Fixture {
    root: PathBuf,
    target: PathBuf,
    stage: PathBuf,
}

impl Fixture {
    fn new() -> Self {
        loop {
            let root = std::env::temp_dir().join(format!(
                "storirelay-mac-stage-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            match fs::DirBuilder::new().mode(0o700).create(&root) {
                Ok(()) => {
                    let target = root.join("target");
                    let stage = root.join("private");
                    fs::create_dir(&target).unwrap();
                    fs::DirBuilder::new().mode(0o700).create(&stage).unwrap();
                    return Self {
                        root,
                        target,
                        stage,
                    };
                }
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(e) => panic!("fixture: {e}"),
            }
        }
    }

    fn adapter(&self) -> MacDestination {
        MacDestination::from_directories(
            File::open(&self.target).unwrap(),
            File::open(&self.stage).unwrap(),
            key("a"),
        )
        .unwrap()
    }

    fn empty_stage(&self) -> bool {
        fs::read_dir(&self.stage).unwrap().next().is_none()
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

fn key(account: &str) -> ObjectKey {
    ObjectKey {
        provider: ProviderInstanceId(OpaqueId::new(account).unwrap()),
        object: OpaqueId::new("root").unwrap(),
    }
}

fn name(value: &str) -> DestinationName {
    DestinationName::new(value).unwrap()
}

fn limits(size: u64) -> TransferLimits {
    TransferLimits {
        expected_bytes: Some(size),
        max_bytes: size,
        expected_sha256: None,
    }
}

#[test]
fn verifies_and_publishes_bytes_only_after_commit() {
    let fixture = Fixture::new();
    let adapter = fixture.adapter();
    let data = vec![42; 140_001];
    let stage = adapter.begin_create(&key("a"), &name("copy")).unwrap();
    assert!(!fixture.target.join("copy").exists());
    let receipt = transfer_staged(
        &mut Cursor::new(&data),
        stage,
        limits(data.len() as u64),
        &AtomicBool::new(false),
    )
    .unwrap();
    assert_eq!(receipt.evidence, CommitEvidence::LocalOnly);
    assert_eq!(fs::read(fixture.target.join("copy")).unwrap(), data);
    assert!(fixture.empty_stage());
}

#[test]
fn rejects_existing_file_directory_and_symlink_without_replacement() {
    let fixture = Fixture::new();
    let adapter = fixture.adapter();
    let file = fixture.target.join("existing");
    fs::write(&file, b"keep").unwrap();
    fs::create_dir(fixture.target.join("folder")).unwrap();
    symlink(&file, fixture.target.join("link")).unwrap();
    for target in ["existing", "folder", "link"] {
        let stage = adapter.begin_create(&key("a"), &name(target)).unwrap();
        assert_eq!(
            transfer_staged(
                &mut Cursor::new(b"abc"),
                stage,
                limits(3),
                &AtomicBool::new(false)
            ),
            Err(TransferError::CommitUncertain(ProviderError::Conflict))
        );
        assert!(fixture.empty_stage());
    }
    assert_eq!(fs::read(&file).unwrap(), b"keep");
    assert!(fixture.target.join("folder").is_dir());
    assert!(fixture.target.join("link").is_symlink());
}

#[test]
fn abort_drop_cancel_and_size_failure_clean_private_stage() {
    let fixture = Fixture::new();
    let adapter = fixture.adapter();
    let mut stage = adapter.begin_create(&key("a"), &name("abort")).unwrap();
    stage.write_all(b"private").unwrap();
    stage.abort().unwrap();
    assert!(fixture.empty_stage());
    let mut stage = adapter.begin_create(&key("a"), &name("drop")).unwrap();
    stage.write_all(b"private").unwrap();
    drop(stage);
    assert!(fixture.empty_stage());
    for (cancel, expected) in [(true, Failure::Cancelled), (false, Failure::SizeMismatch)] {
        let stage = adapter.begin_create(&key("a"), &name("failed")).unwrap();
        assert_eq!(
            transfer_staged(
                &mut Cursor::new(b"abc"),
                stage,
                limits(4),
                &AtomicBool::new(cancel)
            ),
            Err(TransferError::BeforeCommit {
                failure: expected,
                abort_error: None,
            })
        );
        assert!(fixture.empty_stage());
        assert!(!fixture.target.join("failed").exists());
    }
}

#[test]
fn seals_stage_and_requires_readback_before_publication() {
    let fixture = Fixture::new();
    let adapter = fixture.adapter();
    let mut stage = adapter.begin_create(&key("a"), &name("unsealed")).unwrap();
    stage.write_all(b"abc").unwrap();
    assert_eq!(stage.commit(), Err(ProviderError::InvalidRequest));
    assert!(fixture.empty_stage());
    let mut stage = adapter.begin_create(&key("a"), &name("sealed")).unwrap();
    stage.write_all(b"abc").unwrap();
    let mut bytes = Vec::new();
    stage
        .open_verification_read()
        .unwrap()
        .read_to_end(&mut bytes)
        .unwrap();
    assert_eq!(bytes, b"abc");
    assert!(stage.write_all(b"bad").is_err());
    assert_eq!(stage.commit(), Ok(CommitEvidence::LocalOnly));
    assert!(fixture.empty_stage());
}

#[test]
fn rejects_wrong_scope_and_nonprivate_or_same_directory() {
    let fixture = Fixture::new();
    let adapter = fixture.adapter();
    assert!(matches!(
        adapter.begin_create(&key("b"), &name("copy")),
        Err(ProviderError::Unauthorized)
    ));
    assert!(
        MacDestination::from_directories(
            File::open(&fixture.stage).unwrap(),
            File::open(&fixture.stage).unwrap(),
            key("a")
        )
        .is_err()
    );
    fs::set_permissions(&fixture.stage, fs::Permissions::from_mode(0o755)).unwrap();
    assert!(matches!(
        adapter.begin_create(&key("a"), &name("copy")),
        Err(ProviderError::Unauthorized)
    ));
}

#[test]
fn racing_publications_have_exactly_one_winner() {
    let fixture = Fixture::new();
    let adapter = fixture.adapter();
    let barrier = Arc::new(Barrier::new(2));
    let mut workers = Vec::new();
    for bytes in [b"abc", b"def"] {
        let stage = adapter.begin_create(&key("a"), &name("race")).unwrap();
        let barrier = Arc::clone(&barrier);
        workers.push(std::thread::spawn(move || {
            barrier.wait();
            transfer_staged(
                &mut Cursor::new(bytes),
                stage,
                limits(3),
                &AtomicBool::new(false),
            )
        }));
    }
    let results: Vec<_> = workers
        .into_iter()
        .map(|worker| worker.join().unwrap())
        .collect();
    assert_eq!(results.iter().filter(|r| r.is_ok()).count(), 1);
    assert_eq!(
        results
            .iter()
            .filter(|r| **r == Err(TransferError::CommitUncertain(ProviderError::Conflict)))
            .count(),
        1
    );
    assert!(fixture.empty_stage());
    let bytes = fs::read(fixture.target.join("race")).unwrap();
    assert!(bytes == b"abc" || bytes == b"def");
}

#[test]
fn destination_path_replacement_does_not_redirect_publication() {
    let fixture = Fixture::new();
    let adapter = fixture.adapter();
    let moved = fixture.root.join("moved");
    fs::rename(&fixture.target, &moved).unwrap();
    fs::create_dir(&fixture.target).unwrap();
    let stage = adapter.begin_create(&key("a"), &name("copy")).unwrap();
    transfer_staged(
        &mut Cursor::new(b"abc"),
        stage,
        limits(3),
        &AtomicBool::new(false),
    )
    .unwrap();
    assert_eq!(fs::read(moved.join("copy")).unwrap(), b"abc");
    assert!(!fixture.target.join("copy").exists());
}

fn manifest_for(path: &std::path::Path) -> storirelay_core::local_manifest::LocalManifest {
    use std::num::NonZeroUsize;
    use storirelay_core::local_manifest::LocalManifest;
    use storirelay_core::manifest::ManifestLimits;
    LocalManifest::snapshot(
        path,
        key("source").provider,
        NonZeroUsize::new(100).unwrap(),
        ManifestLimits {
            entries: 100,
            pages: 100,
            page_size: NonZeroUsize::new(10).unwrap(),
            bytes: 1000,
        },
    )
    .unwrap()
}

fn parent_for(path: &std::path::Path) -> storirelay_core::directory::DirectoryParent {
    storirelay_core::directory::DirectoryParent::from_directory(File::open(path).unwrap()).unwrap()
}

fn add_acl(path: &std::path::Path, rule: &str) {
    let status = std::process::Command::new("/bin/chmod")
        .args(["+a", rule])
        .arg(path)
        .status()
        .unwrap();
    assert!(status.success(), "ACL fixture setup failed");
}

fn remove_acl(path: &std::path::Path) {
    assert!(
        std::process::Command::new("/bin/chmod")
            .arg("-N")
            .arg(path)
            .status()
            .unwrap()
            .success()
    );
}

#[test]
fn provisions_fresh_isolated_sessions_and_uses_them_for_transfer() {
    use storirelay_core::private_staging::provision;
    let fixture = Fixture::new();
    let source = fixture.root.join("source");
    fs::DirBuilder::new().mode(0o700).create(&source).unwrap();
    let manifest = manifest_for(&source);
    let parent = parent_for(&fixture.stage);
    let target = parent_for(&fixture.target);
    let create =
        || provision(&parent, &fixture.stage, &manifest, &target, &fixture.target).unwrap();
    let first = create();
    let second = create();
    assert_ne!(first.path(), second.path());
    assert!(
        first
            .path()
            .starts_with(fixture.stage.canonicalize().unwrap())
    );
    assert_eq!(
        fs::metadata(first.path()).unwrap().permissions().mode() & 0o777,
        0o700
    );
    let adapter = MacDestination::from_directories(
        File::open(&fixture.target).unwrap(),
        first.try_clone_handle().unwrap(),
        key("a"),
    )
    .unwrap();
    let stage = adapter.begin_create(&key("a"), &name("copy")).unwrap();
    transfer_staged(
        &mut Cursor::new(b"abc"),
        stage,
        limits(3),
        &AtomicBool::new(false),
    )
    .unwrap();
    assert_eq!(fs::read(fixture.target.join("copy")).unwrap(), b"abc");
    assert_eq!(fs::read_dir(first.path()).unwrap().count(), 1);
    assert!(first.path().join(".storirelay-lease-v1").is_file());
    assert_eq!(fs::read_dir(second.path()).unwrap().count(), 1);
    assert!(second.path().join(".storirelay-lease-v1").is_file());
}

#[test]
fn provisioning_rejects_overlaps_wrong_handles_and_public_parent() {
    use storirelay_core::private_staging::{StagingError, provision};
    use storirelay_core::root_identity::RootError;
    let fixture = Fixture::new();
    let source = fixture.root.join("source");
    fs::DirBuilder::new().mode(0o700).create(&source).unwrap();
    let manifest = manifest_for(&source);
    let parent = parent_for(&fixture.stage);
    let target = parent_for(&fixture.target);
    assert!(matches!(
        provision(&parent, &source, &manifest, &target, &fixture.target),
        Err(StagingError::Root(RootError::Mismatch))
    ));
    assert!(matches!(
        provision(
            &parent_for(&source),
            &source,
            &manifest,
            &target,
            &fixture.target
        ),
        Err(StagingError::Root(RootError::Overlap))
    ));
    assert!(matches!(
        provision(
            &target,
            &fixture.target,
            &manifest,
            &target,
            &fixture.target
        ),
        Err(StagingError::Root(RootError::Overlap))
    ));
    fs::set_permissions(&fixture.stage, fs::Permissions::from_mode(0o755)).unwrap();
    assert!(matches!(
        provision(&parent, &fixture.stage, &manifest, &target, &fixture.target),
        Err(StagingError::Permissions(ProviderError::Unauthorized))
    ));
    assert!(fixture.empty_stage());
}

#[test]
fn rejects_extended_acl_even_with_owner_only_mode_and_rechecks_before_staging() {
    let fixture = Fixture::new();
    let adapter = fixture.adapter();
    add_acl(&fixture.stage, "everyone allow list,search");
    assert_eq!(
        fs::metadata(&fixture.stage).unwrap().permissions().mode() & 0o777,
        0o700
    );
    assert!(matches!(
        MacDestination::from_directories(
            File::open(&fixture.target).unwrap(),
            File::open(&fixture.stage).unwrap(),
            key("a")
        ),
        Err(ProviderError::Unauthorized)
    ));
    assert!(matches!(
        adapter.begin_create(&key("a"), &name("copy")),
        Err(ProviderError::Unauthorized)
    ));
    assert!(fixture.empty_stage());
    remove_acl(&fixture.stage);
    let stage = adapter.begin_create(&key("a"), &name("copy")).unwrap();
    stage.abort().unwrap();
}

#[test]
fn refuses_stage_file_acl_changed_after_creation_without_publishing() {
    let fixture = Fixture::new();
    let adapter = fixture.adapter();
    let mut stage = adapter.begin_create(&key("a"), &name("copy")).unwrap();
    stage.write_all(b"abc").unwrap();
    let path = fs::read_dir(&fixture.stage)
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path();
    add_acl(&path, "everyone allow read");
    assert!(matches!(
        stage.open_verification_read(),
        Err(ProviderError::Unauthorized)
    ));
    assert_eq!(stage.commit(), Err(ProviderError::InvalidRequest));
    assert!(!fixture.target.join("copy").exists());
    // Cleanup is intentionally refused while the stage identity/privacy check fails.
    assert!(path.exists());
    remove_acl(&path);
}

#[test]
fn provisioned_handle_rejects_permission_change_and_path_replacement() {
    use storirelay_core::private_staging::{StagingError, provision};
    let fixture = Fixture::new();
    let source = fixture.root.join("source");
    fs::DirBuilder::new().mode(0o700).create(&source).unwrap();
    let manifest = manifest_for(&source);
    let session = provision(
        &parent_for(&fixture.stage),
        &fixture.stage,
        &manifest,
        &parent_for(&fixture.target),
        &fixture.target,
    )
    .unwrap();
    add_acl(session.path(), "everyone allow list,search");
    assert!(matches!(
        session.try_clone_handle(),
        Err(StagingError::Permissions(ProviderError::Unauthorized))
    ));
    remove_acl(session.path());
    assert!(session.try_clone_handle().is_ok());
    let moved = fixture.stage.join("moved");
    fs::rename(session.path(), &moved).unwrap();
    fs::DirBuilder::new()
        .mode(0o700)
        .create(session.path())
        .unwrap();
    assert!(matches!(
        session.try_clone_handle(),
        Err(StagingError::Root(_))
    ));
    assert!(moved.is_dir());
}

#[test]
fn live_native_stage_evidence_distinguishes_concurrent_stages() {
    let fixture = Fixture::new();
    let adapter = fixture.adapter();
    let key = key("a");
    let mut first = adapter.begin_create(&key, &name("first")).unwrap();
    let second = adapter.begin_create(&key, &name("second")).unwrap();
    let evidence = first.native_stage_evidence().unwrap();
    let other = second.native_stage_evidence().unwrap();
    assert_eq!(evidence.directory(), other.directory());
    assert_ne!(evidence.file(), other.file());
    assert_ne!(evidence.directory(), evidence.file());
    let temporary = evidence.name().unwrap();
    assert!(temporary.starts_with(".storirelay-"));
    assert_ne!(evidence.name(), other.name());
    assert!(fixture.stage.join(temporary).exists());
    first.write_all(b"abc").unwrap();
    assert_eq!(first.native_stage_evidence().unwrap(), evidence);
    {
        let mut reader = first.open_verification_read().unwrap();
        let mut data = Vec::new();
        reader.read_to_end(&mut data).unwrap();
        assert_eq!(data, b"abc");
    }
    assert_eq!(first.native_stage_evidence().unwrap(), evidence);
    first.abort().unwrap();
    second.abort().unwrap();
    assert!(fixture.empty_stage());
}
