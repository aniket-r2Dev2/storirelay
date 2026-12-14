#![cfg(windows)]

use std::fs::{self, File};
use std::io::{Cursor, Read, Write};
use std::os::windows::fs::OpenOptionsExt;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Barrier};
use storirelay_core::destination_windows::WindowsDestination;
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
                "storirelay-win-stage-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            match fs::create_dir(&root) {
                Ok(()) => {
                    let target = root.join("target");
                    let stage = root.join("private");
                    fs::create_dir(&target).unwrap();
                    drop(
                        storirelay_windows_fs::create_private_directory(
                            &open_directory(&root),
                            "private",
                        )
                        .unwrap(),
                    );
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

    fn adapter(&self) -> WindowsDestination {
        WindowsDestination::from_directories(
            open_directory(&self.target),
            open_directory(&self.stage),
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

fn open_directory(path: &std::path::Path) -> File {
    fs::OpenOptions::new()
        .read(true)
        .write(true)
        .share_mode(3)
        .custom_flags(0x02000000 | 0x00200000)
        .open(path)
        .unwrap()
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
fn rejects_existing_file_and_directory_without_replacement() {
    let fixture = Fixture::new();
    let adapter = fixture.adapter();
    let file = fixture.target.join("existing");
    fs::write(&file, b"keep").unwrap();
    fs::create_dir(fixture.target.join("folder")).unwrap();
    for target in ["existing", "folder"] {
        let stage = adapter.begin_create(&key("a"), &name(target)).unwrap();
        assert!(
            transfer_staged(
                &mut Cursor::new(b"abc"),
                stage,
                limits(3),
                &AtomicBool::new(false)
            )
            .is_err()
        );
        assert!(fixture.empty_stage());
    }
    assert_eq!(fs::read(&file).unwrap(), b"keep");
    assert!(fixture.target.join("folder").is_dir());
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
fn rejects_wrong_scope_and_same_directory() {
    let fixture = Fixture::new();
    let adapter = fixture.adapter();
    assert!(matches!(
        adapter.begin_create(&key("b"), &name("copy")),
        Err(ProviderError::Unauthorized)
    ));
    assert!(
        WindowsDestination::from_directories(
            open_directory(&fixture.stage),
            open_directory(&fixture.stage),
            key("a")
        )
        .is_err()
    );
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
fn open_destination_handle_blocks_path_replacement() {
    let fixture = Fixture::new();
    let adapter = fixture.adapter();
    let moved = fixture.root.join("moved");
    assert!(fs::rename(&fixture.target, &moved).is_err());
    let stage = adapter.begin_create(&key("a"), &name("copy")).unwrap();
    transfer_staged(
        &mut Cursor::new(b"abc"),
        stage,
        limits(3),
        &AtomicBool::new(false),
    )
    .unwrap();
    assert_eq!(fs::read(fixture.target.join("copy")).unwrap(), b"abc");
    assert!(!moved.exists());
}

#[test]
fn rejects_reparse_directory_handles_and_preserves_junction() {
    let fixture = Fixture::new();
    let junction = fixture.root.join("junction");
    let result = std::process::Command::new("cmd.exe")
        .args(["/C", "mklink", "/J"])
        .arg(&junction)
        .arg(&fixture.target)
        .output()
        .unwrap();
    assert!(result.status.success(), "junction fixture creation failed");
    assert!(
        WindowsDestination::from_directories(
            open_directory(&junction),
            open_directory(&fixture.stage),
            key("a")
        )
        .is_err()
    );
    let adapter = fixture.adapter();
    drop(adapter);
    fs::remove_dir(&junction).unwrap();
    assert!(fixture.target.is_dir());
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
    storirelay_core::directory::DirectoryParent::from_directory(open_directory(path)).unwrap()
}

fn grant_everyone(path: &std::path::Path) {
    let result = std::process::Command::new("icacls.exe")
        .arg(path)
        .args(["/grant", "*S-1-1-0:(RX)"])
        .output()
        .unwrap();
    assert!(result.status.success(), "DACL fixture setup failed");
}

#[test]
fn provisions_fresh_windows_sessions_and_transfers() {
    use storirelay_core::private_staging::provision;
    let fixture = Fixture::new();
    let source = fixture.root.join("source");
    fs::create_dir(&source).unwrap();
    let manifest = manifest_for(&source);
    let parent = parent_for(&fixture.stage);
    let target = parent_for(&fixture.target);
    let create =
        || provision(&parent, &fixture.stage, &manifest, &target, &fixture.target).unwrap();
    let first = create();
    let second = create();
    assert_ne!(first.path(), second.path());
    let handle = first.try_clone_handle().unwrap();
    storirelay_windows_fs::validate_private_directory(&handle).unwrap();
    let adapter =
        WindowsDestination::from_directories(open_directory(&fixture.target), handle, key("a"))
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
fn rejects_inherited_and_broadened_dacls_before_staging() {
    let fixture = Fixture::new();
    let adapter = fixture.adapter();
    let broad = fixture.root.join("ordinary");
    fs::create_dir(&broad).unwrap();
    grant_everyone(&broad);
    assert!(
        WindowsDestination::from_directories(
            open_directory(&fixture.target),
            open_directory(&broad),
            key("a")
        )
        .is_err()
    );
    grant_everyone(&fixture.stage);
    assert!(adapter.begin_create(&key("a"), &name("copy")).is_err());
    assert!(fixture.empty_stage());
}

#[test]
fn rejects_parent_dacl_change_between_staging_and_publication() {
    let fixture = Fixture::new();
    let adapter = fixture.adapter();
    let mut stage = adapter.begin_create(&key("a"), &name("copy")).unwrap();
    stage.write_all(b"abc").unwrap();
    stage.open_verification_read().unwrap();
    grant_everyone(&fixture.stage);
    assert!(stage.commit().is_err());
    assert!(!fixture.target.join("copy").exists());
    assert!(fixture.empty_stage());
}

#[test]
fn provisioning_rejects_wrong_handles_overlap_and_broad_parent() {
    use storirelay_core::private_staging::{StagingError, provision};
    use storirelay_core::root_identity::RootError;
    let fixture = Fixture::new();
    let source = fixture.root.join("source");
    fs::create_dir(&source).unwrap();
    let manifest = manifest_for(&source);
    let parent = parent_for(&fixture.stage);
    let target = parent_for(&fixture.target);
    assert!(matches!(
        provision(&parent, &source, &manifest, &target, &fixture.target),
        Err(StagingError::Root(RootError::Mismatch))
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
    grant_everyone(&fixture.stage);
    assert!(matches!(
        provision(&parent, &fixture.stage, &manifest, &target, &fixture.target),
        Err(StagingError::Permissions(ProviderError::Unauthorized))
    ));
    assert!(fixture.empty_stage());
}

#[test]
fn session_handle_handoff_detects_broadened_dacl_and_exclusive_conflict() {
    use storirelay_core::private_staging::provision;
    let fixture = Fixture::new();
    let source = fixture.root.join("source");
    fs::create_dir(&source).unwrap();
    let manifest = manifest_for(&source);
    let session = provision(
        &parent_for(&fixture.stage),
        &fixture.stage,
        &manifest,
        &parent_for(&fixture.target),
        &fixture.target,
    )
    .unwrap();
    let name = session.path().file_name().unwrap().to_str().unwrap();
    assert!(
        storirelay_windows_fs::create_private_directory(&open_directory(&fixture.stage), name)
            .is_err()
    );
    assert!(session.try_clone_handle().is_ok());
    grant_everyone(session.path());
    assert!(session.try_clone_handle().is_err());
    assert!(session.path().is_dir());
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
