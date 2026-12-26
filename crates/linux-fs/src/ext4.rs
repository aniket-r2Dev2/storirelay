//! Conservative ext4 candidate-format experiment; not durable evidence.

use super::{ExportHandleError, LiveExportHandle, Snapshot, capture};
use std::fs::File;
use std::io::Read;
use std::mem::MaybeUninit;
use std::os::fd::AsRawFd;

const FILEID_INO32_GEN: libc::c_int = 1;
const MAX_MOUNTINFO_BYTES: usize = 1024 * 1024;
const MAX_MOUNTS: usize = 8192;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Ext4CandidateError {
    Export(ExportHandleError),
    NotExt4,
    MountInfoUnavailable,
    AmbiguousMount,
    UnsupportedEncoding,
    InconsistentInode,
    Changed,
}

#[derive(Clone, Copy, Eq, PartialEq)]
struct InodeGeneration {
    inode: u32,
    generation: u32,
}

fn decode(snapshot: Snapshot) -> Result<InodeGeneration, Ext4CandidateError> {
    // Linux generic_encode_ino32_fh uses two native-endian u32 words
    // for a non-connectable FILEID_INO32_GEN. Reject every other format.
    if snapshot.handle.handle_type != FILEID_INO32_GEN || snapshot.handle.len != 8 {
        return Err(Ext4CandidateError::UnsupportedEncoding);
    }
    let bytes = &snapshot.handle.payload;
    let inode = u32::from_ne_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
    let generation = u32::from_ne_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]);
    if inode == 0 || u64::from(inode) != snapshot.object.inode {
        return Err(Ext4CandidateError::InconsistentInode);
    }
    // Generation zero is not assumed to be invalid or historically unique.
    Ok(InodeGeneration { inode, generation })
}

fn decimal(bytes: &[u8]) -> Option<u32> {
    if bytes.is_empty() || !bytes.iter().all(u8::is_ascii_digit) {
        return None;
    }
    std::str::from_utf8(bytes).ok()?.parse().ok()
}

fn device(bytes: &[u8]) -> Option<(u32, u32)> {
    let separator = bytes.iter().position(|byte| *byte == b':')?;
    Some((
        decimal(&bytes[..separator])?,
        decimal(&bytes[separator + 1..])?,
    ))
}

fn mount_record(
    contents: &[u8],
    mount_id: u32,
    expected_device: (u32, u32),
) -> Result<Vec<u8>, Ext4CandidateError> {
    let unavailable = Ext4CandidateError::MountInfoUnavailable;
    if contents.is_empty() || contents.len() > MAX_MOUNTINFO_BYTES || !contents.ends_with(b"\n") {
        return Err(unavailable);
    }
    let mut matching = None;
    let mut aliases = 0;
    for (index, row) in contents[..contents.len() - 1]
        .split(|byte| *byte == b'\n')
        .enumerate()
    {
        if index >= MAX_MOUNTS {
            return Err(unavailable);
        }
        let fields: Vec<_> = row.split(|byte| *byte == b' ').collect();
        if fields.len() < 10 || fields.iter().any(|field| field.is_empty()) {
            return Err(unavailable);
        }
        let id = decimal(fields[0]).filter(|id| *id > 0).ok_or(unavailable)?;
        decimal(fields[1]).ok_or(unavailable)?;
        let dev = device(fields[2]).ok_or(unavailable)?;
        let separator = fields[6..]
            .iter()
            .position(|field| *field == b"-")
            .map(|position| position + 6)
            .ok_or(unavailable)?;
        if fields.len() != separator + 4 || !fields[3].starts_with(b"/") {
            return Err(unavailable);
        }
        if dev == expected_device {
            aliases += 1;
        }
        if id == mount_id {
            if matching.is_some() || dev != expected_device {
                return Err(unavailable);
            }
            matching = Some((row, fields[3], fields[separator + 1]));
        }
    }
    let (row, root, filesystem) = matching.ok_or(unavailable)?;
    if filesystem != b"ext4" {
        return Err(Ext4CandidateError::NotExt4);
    }
    // A visible same-device alias or subtree mount is outside this initial
    // narrow candidate profile. Absence is not proof that no aliases exist.
    if aliases != 1 || root != b"/" {
        return Err(Ext4CandidateError::AmbiguousMount);
    }
    Ok(row.to_vec())
}

fn verify_magic(file: &File) -> Result<(), Ext4CandidateError> {
    let mut stat = MaybeUninit::<libc::statfs>::uninit();
    // SAFETY: File keeps the descriptor live; fstatfs writes to a correctly
    // aligned statfs allocation. Only read it after a successful call.
    let result = unsafe { libc::fstatfs(file.as_raw_fd(), stat.as_mut_ptr()) };
    if result != 0 {
        return Err(Ext4CandidateError::MountInfoUnavailable);
    }
    // SAFETY: a successful fstatfs initialized the structure.
    let stat = unsafe { stat.assume_init() };
    if stat.f_type != 0xef53 {
        return Err(Ext4CandidateError::NotExt4);
    }
    Ok(())
}

fn mount_sample(file: &File, snapshot: Snapshot) -> Result<Vec<u8>, Ext4CandidateError> {
    // The magic alone is shared by ext2/ext3/ext4; also require the matching
    // mountinfo entry to report ext4 and the descriptor's device.
    verify_magic(file)?;
    let mut contents = Vec::new();
    File::open("/proc/self/mountinfo")
        .and_then(|file| {
            file.take((MAX_MOUNTINFO_BYTES + 1) as u64)
                .read_to_end(&mut contents)
        })
        .map_err(|_| Ext4CandidateError::MountInfoUnavailable)?;
    let dev = snapshot.object.device;
    mount_record(
        &contents,
        snapshot.handle.mount_id as u32,
        (libc::major(dev), libc::minor(dev)),
    )
}

impl LiveExportHandle<'_> {
    /// Check whether this still-live observation fits the narrowly scoped
    /// ext4 FILEID_INO32_GEN research profile. Success is not a volume ID,
    /// historical proof, filesystem support certificate or authorization.
    pub fn check_ext4_candidate(&self) -> Result<(), Ext4CandidateError> {
        self.checked_ext4_mount().map(|_| ())
    }

    pub(super) fn checked_ext4_mount(&self) -> Result<Vec<u8>, Ext4CandidateError> {
        let first = capture(self.file).map_err(Ext4CandidateError::Export)?;
        if first != self.snapshot {
            return Err(Ext4CandidateError::Changed);
        }
        let mount = mount_sample(self.file, first)?;
        let id = decode(first)?;
        let second = capture(self.file).map_err(Ext4CandidateError::Export)?;
        if second != first || decode(second)? != id {
            return Err(Ext4CandidateError::Changed);
        }
        if mount_sample(self.file, second)? != mount {
            return Err(Ext4CandidateError::Changed);
        }
        if capture(self.file).map_err(Ext4CandidateError::Export)? != first {
            return Err(Ext4CandidateError::Changed);
        }
        Ok(mount)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Kind, NativeHandle, Object};

    fn snapshot(inode: u32, generation: u32) -> Snapshot {
        let mut payload = [0; crate::MAX_HANDLE_BYTES];
        payload[..4].copy_from_slice(&inode.to_ne_bytes());
        payload[4..8].copy_from_slice(&generation.to_ne_bytes());
        Snapshot {
            object: Object {
                inode: u64::from(inode),
                device: 1,
                kind: Kind::RegularFile,
                links: 1,
            },
            handle: NativeHandle {
                mount_id: 42,
                handle_type: FILEID_INO32_GEN,
                len: 8,
                payload,
            },
        }
    }

    #[test]
    fn ext4_encoding_requires_exact_type_length_and_inode() {
        let first = snapshot(17, 0);
        let id = decode(first).unwrap();
        assert_eq!(id.inode, 17);
        assert_eq!(id.generation, 0);
        let mut changed = first;
        changed.handle.handle_type = 2;
        assert!(matches!(
            decode(changed),
            Err(Ext4CandidateError::UnsupportedEncoding)
        ));
        changed = first;
        changed.handle.len = 16;
        assert!(matches!(
            decode(changed),
            Err(Ext4CandidateError::UnsupportedEncoding)
        ));
        changed = first;
        changed.object.inode = u64::from(u32::MAX) + 1;
        assert!(matches!(
            decode(changed),
            Err(Ext4CandidateError::InconsistentInode)
        ));
        assert!(matches!(
            decode(snapshot(0, 9)),
            Err(Ext4CandidateError::InconsistentInode)
        ));
    }

    #[test]
    fn ext4_generation_distinguishes_synthetic_inode_reuse() {
        let first = decode(snapshot(17, 8)).unwrap();
        let reused = decode(snapshot(17, 9)).unwrap();
        assert!(first != reused);
        assert_eq!(first.inode, reused.inode);
    }

    const EXT4: &[u8] = b"42 12 8:1 / /mnt rw shared:7 - ext4 /dev/sda1 rw\n";

    #[test]
    fn mountinfo_requires_exact_id_device_and_ext4() {
        assert_eq!(
            mount_record(EXT4, 42, (8, 1)).unwrap().as_slice(),
            &EXT4[..EXT4.len() - 1]
        );
        assert_eq!(
            mount_record(EXT4, 43, (8, 1)),
            Err(Ext4CandidateError::MountInfoUnavailable)
        );
        assert_eq!(
            mount_record(EXT4, 42, (8, 2)),
            Err(Ext4CandidateError::MountInfoUnavailable)
        );
        assert_eq!(
            mount_record(b"42 12 8:1 / /mnt rw - ext3 /dev/sda1 rw\n", 42, (8, 1)),
            Err(Ext4CandidateError::NotExt4)
        );
        assert!(mount_record(b"42 12 8:1 / /mnt\xff rw - ext4 /dev/sda1 rw\n", 42, (8, 1)).is_ok());
    }

    #[test]
    fn mountinfo_rejects_visible_aliases_subtrees_and_duplicate_ids() {
        let mut aliases = EXT4.to_vec();
        aliases.extend_from_slice(b"43 12 8:1 / /alias rw - ext4 /dev/sda1 rw\n");
        assert_eq!(
            mount_record(&aliases, 42, (8, 1)),
            Err(Ext4CandidateError::AmbiguousMount)
        );
        assert_eq!(
            mount_record(
                b"42 12 8:1 /subtree /mnt rw - ext4 /dev/sda1 rw\n",
                42,
                (8, 1)
            ),
            Err(Ext4CandidateError::AmbiguousMount)
        );
        let duplicate = [EXT4, EXT4].concat();
        assert_eq!(
            mount_record(&duplicate, 42, (8, 1)),
            Err(Ext4CandidateError::MountInfoUnavailable)
        );
    }

    #[test]
    fn mountinfo_rejects_malformed_truncated_and_oversized_input() {
        for contents in [
            &EXT4[..EXT4.len() - 1],
            &b"42 12 8:1 / /mnt rw ext4 /dev/sda1 rw\n"[..],
            &b"42 12 8:x / /mnt rw - ext4 /dev/sda1 rw\n"[..],
            &b"42 12 8:1 / /mnt rw - ext4 /dev/sda1 rw extra\n"[..],
            &b"42 12 8:1 / /mnt rw - ext4 /dev/sda1 rw\n\n"[..],
        ] {
            assert_eq!(
                mount_record(contents, 42, (8, 1)),
                Err(Ext4CandidateError::MountInfoUnavailable)
            );
        }
        assert_eq!(
            mount_record(&vec![b' '; MAX_MOUNTINFO_BYTES + 1], 42, (8, 1)),
            Err(Ext4CandidateError::MountInfoUnavailable)
        );
        let too_many = EXT4.repeat(MAX_MOUNTS + 1);
        assert_eq!(
            mount_record(&too_many, 999, (8, 1)),
            Err(Ext4CandidateError::MountInfoUnavailable)
        );
    }
}
