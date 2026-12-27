//! Live filesystem UUID observations; UUID equality is not durable identity.

use super::{Ext4CandidateError, LiveExportHandle, Snapshot, observe_export_handle};
use std::fs::File;
use std::io;
use std::os::fd::AsRawFd;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Ext4VolumeError {
    Candidate(Ext4CandidateError),
    Unsupported,
    AccessDenied,
    Unavailable,
    InvalidUuid,
    Changed,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LiveVolumeComparison {
    MatchingLiveMountAndUuid,
    SameUuidDifferentLiveMount,
    DifferentUuid,
}

#[derive(Clone, Copy, Eq, PartialEq)]
struct VolumeUuid([u8; 16]);

// Linux UAPI struct fsuuid2; the ioctl size is architecture-specific,
// so use libc's _IOR builder instead of a hard-coded request number.
#[repr(C)]
struct UuidResponse {
    len: u8,
    uuid: [u8; 16],
}

fn validate(response: UuidResponse) -> Result<VolumeUuid, Ext4VolumeError> {
    if response.len != 16 || response.uuid == [0; 16] {
        return Err(Ext4VolumeError::InvalidUuid);
    }
    Ok(VolumeUuid(response.uuid))
}

fn classify_error(errno: Option<i32>) -> Ext4VolumeError {
    match errno {
        Some(libc::ENOTTY | libc::EOPNOTSUPP | libc::ENOSYS) => Ext4VolumeError::Unsupported,
        Some(libc::EACCES | libc::EPERM) => Ext4VolumeError::AccessDenied,
        _ => Ext4VolumeError::Unavailable,
    }
}

fn read_uuid(file: &File) -> Result<VolumeUuid, Ext4VolumeError> {
    let mut response = UuidResponse {
        len: 0,
        uuid: [0; 16],
    };
    // SAFETY: File keeps the descriptor alive. FS_IOC_GETFSUUID is a
    // read-only ioctl writing the fixed-size fsuuid2 structure; the pointer
    // is correctly aligned and initialized for the synchronous call.
    let result = unsafe {
        libc::ioctl(
            file.as_raw_fd(),
            libc::_IOR::<UuidResponse>(0x15, 0),
            &mut response as *mut UuidResponse,
        )
    };
    if result == 0 {
        validate(response)
    } else if result == -1 {
        Err(classify_error(io::Error::last_os_error().raw_os_error()))
    } else {
        Err(Ext4VolumeError::Unavailable)
    }
}

#[derive(Eq, PartialEq)]
struct VolumeSample {
    object: Snapshot,
    mount: Vec<u8>,
    uuid: VolumeUuid,
}

fn sample(file: &File) -> Result<VolumeSample, Ext4VolumeError> {
    let observed = observe_export_handle(file)
        .map_err(|error| Ext4VolumeError::Candidate(Ext4CandidateError::Export(error)))?;
    let mount = checked_mount(&observed)?;
    let uuid = read_uuid(file)?;
    if checked_mount(&observed)? != mount || read_uuid(file)? != uuid {
        return Err(Ext4VolumeError::Changed);
    }
    if checked_mount(&observed)? != mount {
        return Err(Ext4VolumeError::Changed);
    }
    Ok(VolumeSample {
        object: observed.snapshot,
        mount,
        uuid,
    })
}

fn checked_mount(observed: &LiveExportHandle<'_>) -> Result<Vec<u8>, Ext4VolumeError> {
    observed
        .checked_ext4_mount()
        .map_err(Ext4VolumeError::Candidate)
}

fn compare(
    first: &VolumeSample,
    second: &VolumeSample,
) -> Result<LiveVolumeComparison, Ext4VolumeError> {
    let same_mount = first.object.object.device == second.object.object.device
        && first.object.handle.mount_id == second.object.handle.mount_id;
    if same_mount {
        if first.mount != second.mount || first.uuid != second.uuid {
            return Err(Ext4VolumeError::Changed);
        }
        return Ok(LiveVolumeComparison::MatchingLiveMountAndUuid);
    }
    if first.uuid == second.uuid {
        Ok(LiveVolumeComparison::SameUuidDifferentLiveMount)
    } else {
        Ok(LiveVolumeComparison::DifferentUuid)
    }
}

/// Read-only, descriptor-bound candidate observation. The UUID and mount
/// metadata are deliberately neither exposed nor serializable.
pub struct Ext4VolumeObservation<'a> {
    file: &'a File,
    sample: VolumeSample,
}

impl std::fmt::Debug for Ext4VolumeObservation<'_> {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Ext4VolumeObservation")
            .finish_non_exhaustive()
    }
}

/// Observe the external ext4 filesystem UUID with the modern read-only
/// FS_IOC_GETFSUUID ioctl. Older kernels may report unsupported; there is
/// no raw-device fallback. A UUID can be copied or deliberately changed.
pub fn observe_ext4_volume(file: &File) -> Result<Ext4VolumeObservation<'_>, Ext4VolumeError> {
    Ok(Ext4VolumeObservation {
        file,
        sample: sample(file)?,
    })
}

impl Ext4VolumeObservation<'_> {
    /// Compare live volume observations, revalidating the original descriptor
    /// before and after the other one. No result grants historical identity,
    /// proof of stable volume ownership, or recovery authority.
    pub fn compare_current(&self, other: &File) -> Result<LiveVolumeComparison, Ext4VolumeError> {
        if sample(self.file)? != self.sample {
            return Err(Ext4VolumeError::Changed);
        }
        let candidate = sample(other)?;
        if sample(self.file)? != self.sample {
            return Err(Ext4VolumeError::Changed);
        }
        compare(&self.sample, &candidate)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Kind, NativeHandle, Object};

    fn candidate(dev: u64, mount: i32, inode: u64, uuid: u8) -> VolumeSample {
        VolumeSample {
            object: Snapshot {
                object: Object {
                    device: dev,
                    inode,
                    kind: Kind::RegularFile,
                    links: 1,
                },
                handle: NativeHandle {
                    mount_id: mount,
                    handle_type: 1,
                    len: 8,
                    payload: [0; crate::MAX_HANDLE_BYTES],
                },
            },
            mount: vec![5],
            uuid: VolumeUuid([uuid; 16]),
        }
    }

    #[test]
    fn uuid_response_layout_and_encoding() {
        assert_eq!(std::mem::size_of::<UuidResponse>(), 17);
        assert_eq!(std::mem::offset_of!(UuidResponse, uuid), 1);
        assert_eq!(std::mem::align_of::<UuidResponse>(), 1);
        #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
        assert_eq!(libc::_IOR::<UuidResponse>(0x15, 0) as u32, 0x80111500);
        assert!(
            validate(UuidResponse {
                len: 16,
                uuid: [9; 16]
            })
            .unwrap()
                == VolumeUuid([9; 16])
        );
        for len in [0, 8, 15, 17, 255] {
            assert!(matches!(
                validate(UuidResponse { len, uuid: [9; 16] }),
                Err(Ext4VolumeError::InvalidUuid)
            ));
        }
        assert!(matches!(
            validate(UuidResponse {
                len: 16,
                uuid: [0; 16]
            }),
            Err(Ext4VolumeError::InvalidUuid)
        ));
    }

    #[test]
    fn uuid_ioctl_errors_fail_closed() {
        for errno in [libc::ENOTTY, libc::EOPNOTSUPP, libc::ENOSYS] {
            assert_eq!(classify_error(Some(errno)), Ext4VolumeError::Unsupported);
        }
        for errno in [libc::EACCES, libc::EPERM] {
            assert_eq!(classify_error(Some(errno)), Ext4VolumeError::AccessDenied);
        }
        for errno in [libc::EBADF, libc::EINVAL, libc::EIO] {
            assert_eq!(classify_error(Some(errno)), Ext4VolumeError::Unavailable);
        }
        assert_eq!(classify_error(None), Ext4VolumeError::Unavailable);
    }

    #[test]
    fn clone_like_uuid_equality_across_live_mounts_is_not_a_match() {
        let first = candidate(1, 2, 3, 9);
        let same_mount = candidate(1, 2, 4, 9);
        assert_eq!(
            compare(&first, &same_mount),
            Ok(LiveVolumeComparison::MatchingLiveMountAndUuid)
        );
        let different_device = candidate(5, 6, 3, 9);
        assert_eq!(
            compare(&first, &different_device),
            Ok(LiveVolumeComparison::SameUuidDifferentLiveMount)
        );
        let alias = candidate(1, 6, 3, 9);
        assert_eq!(
            compare(&first, &alias),
            Ok(LiveVolumeComparison::SameUuidDifferentLiveMount)
        );
        let different_uuid = candidate(5, 6, 3, 7);
        assert_eq!(
            compare(&first, &different_uuid),
            Ok(LiveVolumeComparison::DifferentUuid)
        );
    }

    #[test]
    fn same_live_mount_with_conflicting_observations_fails_closed() {
        let first = candidate(1, 2, 3, 9);
        let different_uuid = candidate(1, 2, 3, 8);
        assert_eq!(
            compare(&first, &different_uuid),
            Err(Ext4VolumeError::Changed)
        );
        let mut different_mount_record = candidate(1, 2, 3, 9);
        different_mount_record.mount.push(7);
        assert_eq!(
            compare(&first, &different_mount_record),
            Err(Ext4VolumeError::Changed)
        );
    }

    // These are test-only bytes from freshly generated, disposable images.
    // No production API exposes or persists the UUID or handle.
    fn test_fingerprint(observed: &Ext4VolumeObservation<'_>) -> Vec<u8> {
        let snapshot = observed.sample.object;
        let mut bytes = Vec::new();
        bytes.extend_from_slice(&observed.sample.uuid.0);
        bytes.extend_from_slice(&snapshot.object.inode.to_ne_bytes());
        bytes.extend_from_slice(&snapshot.handle.handle_type.to_ne_bytes());
        bytes.extend_from_slice(&snapshot.handle.len.to_ne_bytes());
        bytes.extend_from_slice(&snapshot.handle.payload[..snapshot.handle.len as usize]);
        bytes
    }

    #[test]
    #[ignore = "requires disposable hosted Linux loopback mounts"]
    fn controlled_mounted_volume_experiment() {
        use crate::{LiveComparison, observe_export_handle};
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;

        let mode = std::env::var("STORIRELAY_MOUNT_TEST_MODE").unwrap();
        let source = File::open(std::env::var_os("STORIRELAY_MOUNT_TEST_SOURCE").unwrap()).unwrap();
        if mode == "before-remount" || mode == "after-remount" {
            let observed = observe_ext4_volume(&source).unwrap();
            let bytes = test_fingerprint(&observed);
            let record = std::env::var_os("STORIRELAY_MOUNT_TEST_RECORD").unwrap();
            if mode == "before-remount" {
                std::fs::OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .mode(0o600)
                    .open(record)
                    .unwrap()
                    .write_all(&bytes)
                    .unwrap();
                eprintln!("PASS: captured test-only fingerprint before unmount");
            } else {
                let previous = std::fs::read(record).unwrap();
                assert!(previous == bytes, "remounted fixture fingerprint changed");
                eprintln!("PASS: UUID and object handle survived an unmount/remount");
            }
            return;
        }

        let peer = File::open(std::env::var_os("STORIRELAY_MOUNT_TEST_PEER").unwrap()).unwrap();
        if mode == "alias" || mode == "subtree-alias" {
            let source_handle = observe_export_handle(&source).unwrap();
            let peer_handle = observe_export_handle(&peer).unwrap();
            assert!(source_handle.snapshot.object.device == peer_handle.snapshot.object.device);
            assert!(source_handle.snapshot.object.inode == peer_handle.snapshot.object.inode);
            assert_eq!(
                source_handle.compare_current(&peer),
                Ok(LiveComparison::DifferentMount)
            );
            assert_eq!(
                source_handle.check_ext4_candidate(),
                Err(Ext4CandidateError::AmbiguousMount)
            );
            assert_eq!(
                peer_handle.check_ext4_candidate(),
                Err(Ext4CandidateError::AmbiguousMount)
            );
            for file in [&source, &peer] {
                assert_eq!(
                    observe_ext4_volume(file).unwrap_err(),
                    Ext4VolumeError::Candidate(Ext4CandidateError::AmbiguousMount)
                );
            }
            eprintln!("PASS: visible {mode} rejected from both descriptors");
            return;
        }

        let observed = observe_ext4_volume(&source).unwrap();
        let other = observe_ext4_volume(&peer).unwrap();
        assert!(
            observed.sample.object.object.device != other.sample.object.object.device,
            "disposable images must have distinct block devices"
        );
        assert_ne!(
            observed.sample.object.handle.mount_id,
            other.sample.object.handle.mount_id
        );
        assert_eq!(
            observed.compare_current(&source),
            Ok(LiveVolumeComparison::MatchingLiveMountAndUuid)
        );
        match mode.as_str() {
            "byte-clone" => {
                assert!(
                    test_fingerprint(&observed) == test_fingerprint(&other),
                    "byte clone should preserve UUID, inode and opaque handle"
                );
                assert_eq!(
                    observed.compare_current(&peer),
                    Ok(LiveVolumeComparison::SameUuidDifferentLiveMount)
                );
                eprintln!(
                    "PASS: mounted byte clone duplicates UUID and object handle but is not a match"
                );
            }
            "same-uuid-reformat" => {
                assert_eq!(
                    observed.compare_current(&peer),
                    Ok(LiveVolumeComparison::SameUuidDifferentLiveMount)
                );
                eprintln!("PASS: mounted reformatted image with reused UUID is not a match");
            }
            "different-uuid" => {
                assert_eq!(
                    observed.compare_current(&peer),
                    Ok(LiveVolumeComparison::DifferentUuid)
                );
                eprintln!("PASS: independently reformatted mounted image has a different UUID");
            }
            _ => panic!("unknown controlled mount test mode"),
        }
    }
}
