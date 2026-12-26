//! Experimental, live-only Linux export-handle observations.
//!
//! No persisted identity, reopening, authorization, or recovery decision is
//! provided. All observations use already-open file descriptors.
#![cfg(target_os = "linux")]
#![deny(unsafe_op_in_unsafe_fn)]

mod ext4;
pub use ext4::Ext4CandidateError;
mod volume;
pub use volume::{
    Ext4VolumeError, Ext4VolumeObservation, LiveVolumeComparison, observe_ext4_volume,
};

use std::fs::File;
use std::io;
use std::os::fd::AsRawFd;
use std::os::unix::fs::MetadataExt;

const MAX_HANDLE_BYTES: usize = 128;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ExportHandleError {
    Unsupported,
    AccessDenied,
    HandleTooLarge,
    Unavailable,
    IneligibleObject,
    Changed,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LiveComparison {
    MatchingLiveHandle,
    DifferentMount,
    DifferentHandle,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Kind {
    RegularFile,
    Directory,
}

#[derive(Clone, Copy, Eq, PartialEq)]
struct Object {
    device: u64,
    inode: u64,
    kind: Kind,
    links: u64,
}

fn object(file: &File) -> Result<Object, ExportHandleError> {
    let metadata = file
        .metadata()
        .map_err(|_| ExportHandleError::Unavailable)?;
    let links = metadata.nlink();
    let kind = if metadata.is_file() && links == 1 {
        Kind::RegularFile
    } else if metadata.is_dir() && links > 0 {
        Kind::Directory
    } else {
        return Err(ExportHandleError::IneligibleObject);
    };
    if metadata.ino() == 0 {
        return Err(ExportHandleError::IneligibleObject);
    }
    Ok(Object {
        device: metadata.dev(),
        inode: metadata.ino(),
        kind,
        links,
    })
}

// Linux UAPI struct file_handle has a flexible byte array following these
// two fields. Allocate the documented MAX_HANDLE_SZ payload in one object.
#[repr(C)]
struct HandleBuffer {
    handle_bytes: libc::c_uint,
    handle_type: libc::c_int,
    payload: [u8; MAX_HANDLE_BYTES],
}

#[derive(Clone, Copy, Eq, PartialEq)]
struct NativeHandle {
    mount_id: libc::c_int,
    handle_type: libc::c_int,
    len: libc::c_uint,
    payload: [u8; MAX_HANDLE_BYTES],
}

fn validate_return(
    mut buffer: HandleBuffer,
    mount_id: libc::c_int,
) -> Result<NativeHandle, ExportHandleError> {
    let len = buffer.handle_bytes as usize;
    if len > MAX_HANDLE_BYTES {
        return Err(ExportHandleError::HandleTooLarge);
    }
    if len == 0 || mount_id <= 0 || buffer.handle_type <= 0 || buffer.handle_type == 0xff {
        return Err(ExportHandleError::Unavailable);
    }
    buffer.payload[len..].fill(0);
    Ok(NativeHandle {
        mount_id,
        handle_type: buffer.handle_type,
        len: buffer.handle_bytes,
        payload: buffer.payload,
    })
}

fn classify_error(errno: Option<i32>, returned_len: libc::c_uint) -> ExportHandleError {
    match errno {
        Some(libc::EOVERFLOW) if returned_len as usize > MAX_HANDLE_BYTES => {
            ExportHandleError::HandleTooLarge
        }
        Some(libc::ENOSYS | libc::EOPNOTSUPP | libc::EINVAL) => ExportHandleError::Unsupported,
        Some(libc::EACCES | libc::EPERM) => ExportHandleError::AccessDenied,
        Some(libc::ESTALE | libc::ENOENT) => ExportHandleError::Changed,
        _ => ExportHandleError::Unavailable,
    }
}

fn native_handle(file: &File) -> Result<NativeHandle, ExportHandleError> {
    let mut buffer = HandleBuffer {
        handle_bytes: MAX_HANDLE_BYTES as libc::c_uint,
        handle_type: 0,
        payload: [0; MAX_HANDLE_BYTES],
    };
    let mut mount_id: libc::c_int = 0;
    // SAFETY: the borrowed File keeps the descriptor alive. The pathname is
    // NUL-terminated, and both writable pointers refer to initialized,
    // correctly aligned C-layout objects valid for the synchronous syscall.
    // The payload has exactly the capacity advertised to the kernel.
    let result = unsafe {
        libc::syscall(
            libc::SYS_name_to_handle_at,
            file.as_raw_fd(),
            c"".as_ptr(),
            &mut buffer as *mut HandleBuffer,
            &mut mount_id as *mut libc::c_int,
            libc::AT_EMPTY_PATH,
        )
    };
    if result == 0 {
        validate_return(buffer, mount_id)
    } else if result == -1 {
        Err(classify_error(
            io::Error::last_os_error().raw_os_error(),
            buffer.handle_bytes,
        ))
    } else {
        Err(ExportHandleError::Unavailable)
    }
}

#[derive(Clone, Copy, Eq, PartialEq)]
struct Snapshot {
    object: Object,
    handle: NativeHandle,
}

fn capture(file: &File) -> Result<Snapshot, ExportHandleError> {
    let first = object(file)?;
    let handle = native_handle(file)?;
    let second = object(file)?;
    let repeated_handle = native_handle(file)?;
    let third = object(file)?;
    if first != second || second != third || handle != repeated_handle {
        return Err(ExportHandleError::Changed);
    }
    Ok(Snapshot {
        object: first,
        handle,
    })
}

fn compare(first: Snapshot, second: Snapshot) -> Result<LiveComparison, ExportHandleError> {
    if first.object.device != second.object.device
        || first.handle.mount_id != second.handle.mount_id
    {
        return Ok(LiveComparison::DifferentMount);
    }
    if first.handle != second.handle {
        return Ok(LiveComparison::DifferentHandle);
    }
    if first.object != second.object {
        return Err(ExportHandleError::Changed);
    }
    Ok(LiveComparison::MatchingLiveHandle)
}

/// A live observation anchored to a borrowed descriptor. The opaque handle
/// cannot be read, serialized, or used to reopen an object through this API.
pub struct LiveExportHandle<'a> {
    file: &'a File,
    snapshot: Snapshot,
}

impl std::fmt::Debug for LiveExportHandle<'_> {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("LiveExportHandle")
            .field("kind", &self.snapshot.object.kind)
            .finish_non_exhaustive()
    }
}

/// Observe an already-open single-link regular file or linked directory.
/// A successful observation is not a filesystem support certification.
pub fn observe_export_handle(file: &File) -> Result<LiveExportHandle<'_>, ExportHandleError> {
    Ok(LiveExportHandle {
        file,
        snapshot: capture(file)?,
    })
}

impl LiveExportHandle<'_> {
    /// Compare live kernel observations without opening a path or a historical
    /// handle. A match is neither proof of durable identity nor authorization.
    /// A different mount may also be a mount alias of the same filesystem.
    pub fn compare_current(&self, other: &File) -> Result<LiveComparison, ExportHandleError> {
        if capture(self.file)? != self.snapshot {
            return Err(ExportHandleError::Changed);
        }
        let candidate = capture(other)?;
        if capture(self.file)? != self.snapshot {
            return Err(ExportHandleError::Changed);
        }
        compare(self.snapshot, candidate)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs::{self, OpenOptions};
    use std::os::unix::fs::{OpenOptionsExt, symlink};
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::{SystemTime, UNIX_EPOCH};

    fn buffer(len: libc::c_uint, handle_type: libc::c_int) -> HandleBuffer {
        HandleBuffer {
            handle_bytes: len,
            handle_type,
            payload: [5; MAX_HANDLE_BYTES],
        }
    }

    fn snapshot() -> Snapshot {
        Snapshot {
            object: Object {
                device: 1,
                inode: 2,
                kind: Kind::RegularFile,
                links: 1,
            },
            handle: validate_return(buffer(8, 1), 3).unwrap(),
        }
    }

    #[test]
    fn linux_uapi_buffer_layout() {
        assert_eq!(std::mem::offset_of!(HandleBuffer, payload), 8);
        assert_eq!(std::mem::size_of::<HandleBuffer>(), 136);
        assert_eq!(std::mem::align_of::<HandleBuffer>(), 4);
    }

    #[test]
    fn validates_lengths_types_and_mount_and_canonicalizes_tail() {
        let handle = validate_return(buffer(8, 1), 3).unwrap();
        assert_eq!(handle.payload[..8], [5; 8]);
        assert!(handle.payload[8..].iter().all(|byte| *byte == 0));
        assert!(validate_return(buffer(128, 1), 3).is_ok());
        for (len, ty, mount) in [(0, 1, 3), (8, 0, 3), (8, 255, 3), (8, -1, 3), (8, 1, 0)] {
            assert!(matches!(
                validate_return(buffer(len, ty), mount),
                Err(ExportHandleError::Unavailable)
            ));
        }
        assert!(matches!(
            validate_return(buffer(129, 1), 3),
            Err(ExportHandleError::HandleTooLarge)
        ));
    }

    #[test]
    fn syscall_errors_fail_closed() {
        for (errno, len, expected) in [
            (libc::EOVERFLOW, 129, ExportHandleError::HandleTooLarge),
            (libc::EOVERFLOW, 128, ExportHandleError::Unavailable),
            (libc::ENOSYS, 128, ExportHandleError::Unsupported),
            (libc::EOPNOTSUPP, 128, ExportHandleError::Unsupported),
            (libc::EINVAL, 128, ExportHandleError::Unsupported),
            (libc::EPERM, 128, ExportHandleError::AccessDenied),
            (libc::EACCES, 128, ExportHandleError::AccessDenied),
            (libc::ESTALE, 128, ExportHandleError::Changed),
            (libc::ENOENT, 128, ExportHandleError::Changed),
            (libc::EIO, 128, ExportHandleError::Unavailable),
        ] {
            assert_eq!(classify_error(Some(errno), len), expected);
        }
    }

    #[test]
    fn comparison_requires_mount_device_and_handle_agreement() {
        let first = snapshot();
        assert_eq!(
            compare(first, first),
            Ok(LiveComparison::MatchingLiveHandle)
        );
        let mut second = first;
        second.handle.mount_id += 1;
        assert_eq!(compare(first, second), Ok(LiveComparison::DifferentMount));
        second = first;
        second.object.device += 1;
        assert_eq!(compare(first, second), Ok(LiveComparison::DifferentMount));
        second = first;
        second.handle.payload[0] ^= 1;
        assert_eq!(compare(first, second), Ok(LiveComparison::DifferentHandle));
        second = first;
        second.handle.handle_type += 1;
        assert_eq!(compare(first, second), Ok(LiveComparison::DifferentHandle));
        second = first;
        second.object.inode += 1;
        assert_eq!(compare(first, second), Err(ExportHandleError::Changed));
    }

    struct Fixture(PathBuf);

    impl Fixture {
        fn new() -> Self {
            static SEQUENCE: AtomicU64 = AtomicU64::new(0);
            let nonce = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos();
            let root = std::env::var_os("STORIRELAY_EXPORT_HANDLE_TEST_DIR")
                .or_else(|| std::env::var_os("GITHUB_WORKSPACE"))
                .map_or_else(std::env::temp_dir, PathBuf::from);
            let path = root.join(format!(
                "storirelay-export-{}-{nonce}-{}",
                std::process::id(),
                SEQUENCE.fetch_add(1, Ordering::Relaxed)
            ));
            fs::create_dir(&path).unwrap();
            Self(path)
        }
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn native_probe_matches_live_descriptor_and_rejects_replacement() {
        let fixture = Fixture::new();
        let path = fixture.0.join("original");
        fs::write(&path, b"same contents").unwrap();
        let original = File::open(&path).unwrap();
        let observed = match observe_export_handle(&original) {
            Ok(observed) => observed,
            Err(
                error @ (ExportHandleError::Unsupported
                | ExportHandleError::AccessDenied
                | ExportHandleError::HandleTooLarge
                | ExportHandleError::Unavailable),
            ) if std::env::var_os("GITHUB_ACTIONS").is_none()
                && std::env::var_os("STORIRELAY_REQUIRE_EXPORT_HANDLES").is_none() =>
            {
                eprintln!("Native export handles unavailable: {error:?}");
                return;
            }
            Err(error) => panic!("Native export handle observation failed: {error:?}"),
        };
        assert_eq!(
            observed.compare_current(&original.try_clone().unwrap()),
            Ok(LiveComparison::MatchingLiveHandle)
        );
        assert_eq!(
            observed.compare_current(&File::open(&path).unwrap()),
            Ok(LiveComparison::MatchingLiveHandle)
        );
        let directory = File::open(&fixture.0).unwrap();
        let observed_dir = observe_export_handle(&directory).unwrap();
        assert_eq!(
            observed_dir.compare_current(&directory),
            Ok(LiveComparison::MatchingLiveHandle)
        );
        assert!(!format!("{observed:?}").contains("payload"));

        let moved = fixture.0.join("moved");
        fs::rename(&path, &moved).unwrap();
        assert_eq!(
            observed.compare_current(&File::open(&moved).unwrap()),
            Ok(LiveComparison::MatchingLiveHandle)
        );
        fs::write(&path, b"same contents").unwrap();
        assert_eq!(
            observed.compare_current(&File::open(&path).unwrap()),
            Ok(LiveComparison::DifferentHandle)
        );
        fs::remove_file(moved).unwrap();
        assert_eq!(
            observed.compare_current(&File::open(path).unwrap()),
            Err(ExportHandleError::IneligibleObject)
        );
    }

    #[test]
    fn rejects_hard_links_unlinked_files_and_symlink_descriptors() {
        let fixture = Fixture::new();
        let path = fixture.0.join("original");
        let alias = fixture.0.join("alias");
        fs::write(&path, b"file").unwrap();
        let file = File::open(&path).unwrap();
        fs::hard_link(&path, &alias).unwrap();
        assert_eq!(
            observe_export_handle(&file).unwrap_err(),
            ExportHandleError::IneligibleObject
        );
        fs::remove_file(alias).unwrap();
        let link = fixture.0.join("symlink");
        symlink(&path, &link).unwrap();
        let link_descriptor = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_PATH | libc::O_NOFOLLOW)
            .open(link)
            .unwrap();
        assert_eq!(
            observe_export_handle(&link_descriptor).unwrap_err(),
            ExportHandleError::IneligibleObject
        );
        fs::remove_file(path).unwrap();
        assert_eq!(
            observe_export_handle(&file).unwrap_err(),
            ExportHandleError::IneligibleObject
        );
    }
    #[test]
    fn native_ext4_candidate_checks_lifecycle_and_bounded_inode_reuse() {
        let fixture = Fixture::new();
        let path = fixture.0.join("ext4-original");
        let strict = std::env::var_os("STORIRELAY_REQUIRE_EXT4").is_some()
            || std::env::var_os("STORIRELAY_REQUIRE_INODE_REUSE").is_some();
        fs::write(&path, b"same contents").unwrap();
        let first = {
            let file = File::open(&path).unwrap();
            let observed = match observe_export_handle(&file) {
                Ok(observed) => observed,
                Err(
                    error @ (ExportHandleError::Unsupported
                    | ExportHandleError::AccessDenied
                    | ExportHandleError::HandleTooLarge
                    | ExportHandleError::Unavailable),
                ) if !strict && std::env::var_os("GITHUB_ACTIONS").is_none() => {
                    eprintln!("Export-handle probe unavailable: {error:?}");
                    return;
                }
                Err(error) => panic!("Export-handle probe failed: {error:?}"),
            };
            match observed.check_ext4_candidate() {
                Ok(()) => {}
                Err(error @ (Ext4CandidateError::NotExt4 | Ext4CandidateError::AmbiguousMount))
                    if !strict =>
                {
                    eprintln!("Narrow ext4 candidate profile unavailable: {error:?}");
                    return;
                }
                Err(error) => panic!("Ext4 candidate validation failed: {error:?}"),
            }
            let moved = fixture.0.join("ext4-renamed");
            fs::rename(&path, &moved).unwrap();
            observed.check_ext4_candidate().unwrap();
            let replacement = File::open(&moved).unwrap();
            assert_eq!(
                observed.compare_current(&replacement),
                Ok(LiveComparison::MatchingLiveHandle)
            );
            fs::remove_file(moved).unwrap();
            assert_eq!(
                observed.check_ext4_candidate(),
                Err(Ext4CandidateError::Export(
                    ExportHandleError::IneligibleObject
                ))
            );
            // Test-only copy; the production interface exposes no raw handle.
            observed.snapshot
        };

        // Once all original descriptors are closed, inode reuse is possible.
        // On a large or busy filesystem it is not guaranteed within the bound.
        let mut reused = false;
        for _ in 0..256 {
            fs::write(&path, b"same contents").unwrap();
            let file = File::open(&path).unwrap();
            let observed = observe_export_handle(&file).unwrap();
            observed.check_ext4_candidate().unwrap();
            if observed.snapshot.object.inode == first.object.inode {
                assert_ne!(
                    observed.snapshot.handle.payload[4..8],
                    first.handle.payload[4..8]
                );
                reused = true;
                break;
            }
            fs::remove_file(&path).unwrap();
        }
        if !reused {
            assert!(
                std::env::var_os("STORIRELAY_REQUIRE_INODE_REUSE").is_none(),
                "No inode reuse observed within 256 attempts"
            );
            eprintln!("No inode reuse observed within 256 attempts; not validated");
        }
    }
    #[test]
    fn native_ext4_volume_candidate_matches_file_and_directory_and_rejects_deletion() {
        let fixture = Fixture::new();
        let path = fixture.0.join("volume-original");
        let strict = std::env::var_os("STORIRELAY_REQUIRE_EXT4_UUID").is_some();
        fs::write(&path, b"volume test").unwrap();
        let file = File::open(&path).unwrap();
        let volume = match observe_ext4_volume(&file) {
            Ok(volume) => volume,
            Err(
                error @ (Ext4VolumeError::Unsupported
                | Ext4VolumeError::Candidate(
                    Ext4CandidateError::NotExt4 | Ext4CandidateError::AmbiguousMount,
                )),
            ) if !strict => {
                eprintln!("Narrow ext4 UUID profile unavailable: {error:?}");
                return;
            }
            Err(
                error @ Ext4VolumeError::Candidate(Ext4CandidateError::Export(
                    ExportHandleError::Unsupported
                    | ExportHandleError::AccessDenied
                    | ExportHandleError::HandleTooLarge
                    | ExportHandleError::Unavailable,
                )),
            ) if !strict && std::env::var_os("GITHUB_ACTIONS").is_none() => {
                eprintln!("Native export handles unavailable: {error:?}");
                return;
            }
            Err(error) => panic!("Ext4 volume UUID observation failed: {error:?}"),
        };
        let directory = File::open(&fixture.0).unwrap();
        assert_eq!(
            volume.compare_current(&directory),
            Ok(LiveVolumeComparison::MatchingLiveMountAndUuid)
        );
        assert_eq!(
            volume.compare_current(&file.try_clone().unwrap()),
            Ok(LiveVolumeComparison::MatchingLiveMountAndUuid)
        );
        let moved = fixture.0.join("volume-renamed");
        fs::rename(&path, &moved).unwrap();
        assert_eq!(
            volume.compare_current(&File::open(&moved).unwrap()),
            Ok(LiveVolumeComparison::MatchingLiveMountAndUuid)
        );
        assert_eq!(format!("{volume:?}"), "Ext4VolumeObservation { .. }");
        fs::remove_file(moved).unwrap();
        assert_eq!(
            volume.compare_current(&directory),
            Err(Ext4VolumeError::Candidate(Ext4CandidateError::Export(
                ExportHandleError::IneligibleObject
            )))
        );
        eprintln!("Native ext4 UUID: file/directory, clone descriptor, rename and deletion passed");
    }
}
