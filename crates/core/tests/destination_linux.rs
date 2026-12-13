#![cfg(target_os = "linux")]

use std::fs::{self, File};
use std::io::{Cursor, Read, Write};
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Barrier};
use storirelay_core::confined_linux::ConfinedRoot;
use storirelay_core::destination_linux::LinuxDestination;
use storirelay_core::provider::{ObjectKey, OpaqueId, Provider, ProviderInstanceId};
use storirelay_core::provider_io::{CommitEvidence, Destination, DestinationName, ProviderError};
use storirelay_core::relative_path::RelativeFilePath;
use storirelay_core::transfer::{
    Failure, Sha256Digest, TransferError, TransferLimits, transfer_staged,
};

static NEXT: AtomicU64 = AtomicU64::new(0);

struct Fixture(PathBuf);

impl Fixture {
    fn new() -> Self {
        loop {
            let path = std::env::temp_dir().join(format!(
                "storirelay-destination-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            match fs::create_dir(&path) {
                Ok(()) => return Self(path),
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(e) => panic!("fixture: {e}"),
            }
        }
    }

    fn destination(&self) -> LinuxDestination {
        LinuxDestination::from_directory(File::open(&self.0).unwrap(), root("a", "root")).unwrap()
    }

    fn empty(&self) -> bool {
        fs::read_dir(&self.0).unwrap().next().is_none()
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn root(account: &str, object: &str) -> ObjectKey {
    ObjectKey {
        provider: ProviderInstanceId(OpaqueId::new(account).unwrap()),
        object: OpaqueId::new(object).unwrap(),
    }
}

fn name(value: &str) -> DestinationName {
    DestinationName::new(value).unwrap()
}

fn limits(bytes: u64) -> TransferLimits {
    TransferLimits {
        expected_bytes: Some(bytes),
        max_bytes: bytes,
        expected_sha256: None,
    }
}

#[test]
fn verified_real_file_copy_publishes_only_local_evidence() {
    let source = Fixture::new();
    let destination = Fixture::new();
    let data = vec![42; 160_003];
    fs::write(source.0.join("file"), &data).unwrap();
    let input = ConfinedRoot::from_directory(File::open(&source.0).unwrap()).unwrap();
    let mut input = input
        .open_checked(&RelativeFilePath::new(&["file"]).unwrap())
        .unwrap();
    let output = destination.destination();
    assert!(output.capabilities().create_exclusive);
    assert!(!output.capabilities().remote_confirmation);
    let stage = output
        .begin_create(&root("a", "root"), &name("copy"))
        .unwrap();
    assert!(destination.empty());
    let bytes = input.expected_bytes();
    let receipt =
        transfer_staged(&mut input, stage, limits(bytes), &AtomicBool::new(false)).unwrap();
    assert_eq!(receipt.evidence, CommitEvidence::LocalOnly);
    assert_eq!(receipt.bytes, bytes);
    assert_eq!(fs::read(destination.0.join("copy")).unwrap(), data);
    assert_eq!(fs::read(source.0.join("file")).unwrap(), data);
    assert_eq!(
        fs::metadata(destination.0.join("copy"))
            .unwrap()
            .permissions()
            .mode()
            & 0o077,
        0
    );
}

#[test]
fn abort_drop_and_checksum_failure_leave_no_named_file() {
    let fixture = Fixture::new();
    let dest = fixture.destination();
    let key = root("a", "root");
    let mut stage = dest.begin_create(&key, &name("abort")).unwrap();
    stage.write_all(b"private").unwrap();
    assert!(fixture.empty());
    stage.abort().unwrap();
    assert!(fixture.empty());
    let mut stage = dest.begin_create(&key, &name("drop")).unwrap();
    stage.write_all(b"private").unwrap();
    drop(stage);
    assert!(fixture.empty());
    let stage = dest.begin_create(&key, &name("checksum")).unwrap();
    let policy = TransferLimits {
        expected_sha256: Some(Sha256Digest::from_bytes([0; 32])),
        ..limits(3)
    };
    assert_eq!(
        transfer_staged(
            &mut Cursor::new(b"abc"),
            stage,
            policy,
            &AtomicBool::new(false)
        ),
        Err(TransferError::BeforeCommit {
            failure: Failure::SourceChecksumMismatch,
            abort_error: None,
        })
    );
    assert!(fixture.empty());
    let stage = dest.begin_create(&key, &name("cancel")).unwrap();
    assert_eq!(
        transfer_staged(
            &mut Cursor::new(b"abc"),
            stage,
            limits(3),
            &AtomicBool::new(true)
        ),
        Err(TransferError::BeforeCommit {
            failure: Failure::Cancelled,
            abort_error: None,
        })
    );
    assert!(fixture.empty());
}

#[test]
fn commit_requires_readback_and_readback_seals_writes() {
    let fixture = Fixture::new();
    let dest = fixture.destination();
    let key = root("a", "root");
    let mut stage = dest.begin_create(&key, &name("unverified")).unwrap();
    stage.write_all(b"abc").unwrap();
    assert_eq!(stage.commit(), Err(ProviderError::InvalidRequest));
    assert!(fixture.empty());
    let mut stage = dest.begin_create(&key, &name("verified")).unwrap();
    stage.write_all(b"abc").unwrap();
    stage.flush().unwrap();
    let mut bytes = Vec::new();
    stage
        .open_verification_read()
        .unwrap()
        .read_to_end(&mut bytes)
        .unwrap();
    assert_eq!(bytes, b"abc");
    assert!(stage.write_all(b"corrupt").is_err());
    assert_eq!(stage.commit(), Ok(CommitEvidence::LocalOnly));
    assert_eq!(fs::read(fixture.0.join("verified")).unwrap(), b"abc");
}

#[test]
fn never_overwrites_existing_files_directories_or_symlinks() {
    let fixture = Fixture::new();
    let outside = Fixture::new();
    fs::write(fixture.0.join("file"), b"existing").unwrap();
    fs::create_dir(fixture.0.join("directory")).unwrap();
    fs::write(outside.0.join("secret"), b"outside").unwrap();
    symlink(outside.0.join("secret"), fixture.0.join("link")).unwrap();
    let dest = fixture.destination();
    for target in ["file", "directory", "link"] {
        let stage = dest
            .begin_create(&root("a", "root"), &name(target))
            .unwrap();
        assert_eq!(
            transfer_staged(
                &mut Cursor::new(b"abc"),
                stage,
                limits(3),
                &AtomicBool::new(false)
            ),
            Err(TransferError::CommitUncertain(ProviderError::Conflict))
        );
    }
    assert_eq!(fs::read(fixture.0.join("file")).unwrap(), b"existing");
    assert!(fixture.0.join("directory").is_dir());
    assert!(
        fs::symlink_metadata(fixture.0.join("link"))
            .unwrap()
            .file_type()
            .is_symlink()
    );
    assert_eq!(fs::read(outside.0.join("secret")).unwrap(), b"outside");
    assert_eq!(fs::read_dir(&fixture.0).unwrap().count(), 3);
}

#[test]
fn two_competing_commits_publish_exactly_one_file() {
    let fixture = Fixture::new();
    let dest = fixture.destination();
    let barrier = Arc::new(Barrier::new(2));
    let mut workers = Vec::new();
    for bytes in [b"first".as_slice(), b"other".as_slice()] {
        let stage = dest
            .begin_create(&root("a", "root"), &name("race"))
            .unwrap();
        let barrier = barrier.clone();
        workers.push(std::thread::spawn(move || {
            barrier.wait();
            transfer_staged(
                &mut Cursor::new(bytes),
                stage,
                limits(5),
                &AtomicBool::new(false),
            )
        }));
    }
    let results: Vec<_> = workers
        .into_iter()
        .map(|worker| worker.join().unwrap())
        .collect();
    assert_eq!(results.iter().filter(|result| result.is_ok()).count(), 1);
    assert_eq!(
        results
            .iter()
            .filter(
                |result| **result == Err(TransferError::CommitUncertain(ProviderError::Conflict))
            )
            .count(),
        1
    );
    let winner = fs::read(fixture.0.join("race")).unwrap();
    assert!(winner == b"first" || winner == b"other");
    assert_eq!(fs::read_dir(&fixture.0).unwrap().count(), 1);
}

#[test]
fn scope_and_directory_identity_survive_path_replacement() {
    let fixture = Fixture::new();
    let original = fixture.0.join("root");
    let moved = fixture.0.join("moved");
    fs::create_dir(&original).unwrap();
    let dest = LinuxDestination::from_directory(File::open(&original).unwrap(), root("a", "root"))
        .unwrap();
    for key in [root("b", "root"), root("a", "other")] {
        assert!(matches!(
            dest.begin_create(&key, &name("copy")),
            Err(ProviderError::Unauthorized)
        ));
    }
    assert!(matches!(
        dest.begin_create(&root("a", "root"), &name(&"a".repeat(256))),
        Err(ProviderError::InvalidRequest)
    ));
    fs::rename(&original, &moved).unwrap();
    fs::create_dir(&original).unwrap();
    let stage = dest
        .begin_create(&root("a", "root"), &name("copy"))
        .unwrap();
    transfer_staged(
        &mut Cursor::new(b"abc"),
        stage,
        limits(3),
        &AtomicBool::new(false),
    )
    .unwrap();
    assert_eq!(fs::read(moved.join("copy")).unwrap(), b"abc");
    assert!(!original.join("copy").exists());
    assert!(matches!(
        LinuxDestination::from_directory(
            File::open(moved.join("copy")).unwrap(),
            root("a", "root")
        ),
        Err(ProviderError::InvalidRequest)
    ));
}

#[test]
fn empty_file_publishes_and_existing_file_is_not_replaced() {
    let fixture = Fixture::new();
    let dest = fixture.destination();
    let stage = dest
        .begin_create(&root("a", "root"), &name("empty"))
        .unwrap();
    let receipt = transfer_staged(
        &mut Cursor::new([]),
        stage,
        limits(0),
        &AtomicBool::new(false),
    )
    .unwrap();
    assert_eq!(receipt.bytes, 0);
    assert_eq!(fs::metadata(fixture.0.join("empty")).unwrap().len(), 0);
}

#[test]
fn live_native_stage_evidence_distinguishes_concurrent_stages() {
    let fixture = Fixture::new();
    let adapter = fixture.destination();
    let key = root("a", "root");
    let mut first = adapter.begin_create(&key, &name("first")).unwrap();
    let second = adapter.begin_create(&key, &name("second")).unwrap();
    let evidence = first.native_stage_evidence().unwrap();
    let other = second.native_stage_evidence().unwrap();
    assert_eq!(evidence.directory(), other.directory());
    assert_ne!(evidence.file(), other.file());
    assert_ne!(evidence.directory(), evidence.file());
    assert_eq!(evidence.name(), None);
    assert_eq!(other.name(), None);
    assert!(fixture.empty());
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
    assert!(fixture.empty());
}
