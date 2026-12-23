//! Experimental Linux live identity observation. Never a durable proof or grant.
//! Assumes a trusted procfs, stable mount namespace and caller-authorized handles.

use crate::recovery_evidence::RecoveryFilesystem;
use rustix::fs::{AtFlags, FileType, Statx, StatxFlags, fstatfs, statx};
use rustix::io::Errno;
use std::fmt;
use std::fs::File;
use std::io::Read;

const MAX_MOUNTINFO_BYTES: usize = 4 * 1024 * 1024;
const PROC_MAGIC: u32 = 0x9fa0;
const EXT_MAGIC: u32 = 0xef53;
const XFS_MAGIC: u32 = 0x58465342;
const BTRFS_MAGIC: u32 = 0x9123683e;
// Linux UAPI STATX_MNT_ID_UNIQUE, not yet named by our pinned rustix.
const UNIQUE_MOUNT: StatxFlags = StatxFlags::from_bits_retain(0x4000);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LinuxIdentityError {
    Unavailable,
    MissingMetadata,
    UnsupportedObject,
    MountInfoLimit,
    InvalidMountInfo,
    MountNotObserved,
    Changed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LinuxObjectKind {
    Directory,
    RegularFile,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LinuxIdentityProfile {
    /// Exact mountinfo filesystem type cross-checked with fstatfs magic.
    /// Unlisted types are Unknown; even listed types are unvalidated.
    pub filesystem: RecoveryFilesystem,
    /// A non-root mount subtree is unresolved, not presumed safe.
    pub mounted_subtree: bool,
    pub unique_mount_observed: bool,
    pub birth_time_observed: bool,
    pub kind: LinuxObjectKind,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LinuxIdentityComparison {
    DifferentMount,
    DifferentObject,
    Inconclusive,
    /// Live same-mount metadata agrees under pinned handles only.
    MatchingLiveObservation,
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct Object {
    device: (u32, u32),
    inode: u64,
    kind: LinuxObjectKind,
    links: u32,
    birth_time: Option<(i64, u32)>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct Mount {
    filesystem: RecoveryFilesystem,
    subtree: bool,
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct Snapshot {
    object: Object,
    mount_id: u64,
    unique_mount: Option<u64>,
    mount: Mount,
    magic: u32,
}

/// Borrows the original pinned handle; no serialized identity or conversion
/// to a recovery envelope is provided. Debug deliberately redacts native IDs.
pub struct LinuxIdentityObservation<'a> {
    handle: &'a File,
    snapshot: Snapshot,
}

impl fmt::Debug for LinuxIdentityObservation<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LinuxIdentityObservation")
            .field("profile", &self.profile())
            .finish_non_exhaustive()
    }
}

fn map_error(error: Errno) -> LinuxIdentityError {
    match error {
        Errno::NOSYS | Errno::INVAL | Errno::OPNOTSUPP => LinuxIdentityError::MissingMetadata,
        _ => LinuxIdentityError::Unavailable,
    }
}

fn object_flags() -> StatxFlags {
    StatxFlags::TYPE | StatxFlags::INO | StatxFlags::NLINK | StatxFlags::BTIME
}

fn read_stat(handle: &File, flags: StatxFlags) -> Result<Statx, Errno> {
    statx(
        handle,
        "",
        AtFlags::EMPTY_PATH | AtFlags::NO_AUTOMOUNT | AtFlags::SYMLINK_NOFOLLOW,
        object_flags() | flags,
    )
}

fn object(stat: &Statx) -> Result<Object, LinuxIdentityError> {
    use LinuxIdentityError as Error;
    let needed = StatxFlags::TYPE | StatxFlags::INO | StatxFlags::NLINK;
    if stat.stx_mask & needed.bits() != needed.bits() || stat.stx_ino == 0 {
        return Err(Error::MissingMetadata);
    }
    let kind = match FileType::from_raw_mode(u32::from(stat.stx_mode)) {
        FileType::Directory if stat.stx_nlink > 0 => LinuxObjectKind::Directory,
        FileType::RegularFile if stat.stx_nlink == 1 => LinuxObjectKind::RegularFile,
        _ => return Err(Error::UnsupportedObject),
    };
    let birth_time = if stat.stx_mask & StatxFlags::BTIME.bits() != 0 {
        if stat.stx_btime.tv_nsec >= 1_000_000_000 {
            return Err(Error::Changed);
        }
        Some((stat.stx_btime.tv_sec, stat.stx_btime.tv_nsec))
    } else {
        None
    };
    Ok(Object {
        device: (stat.stx_dev_major, stat.stx_dev_minor),
        inode: stat.stx_ino,
        kind,
        links: stat.stx_nlink,
        birth_time,
    })
}

fn basic(handle: &File) -> Result<(Object, u64), LinuxIdentityError> {
    let stat = read_stat(handle, StatxFlags::MNT_ID).map_err(map_error)?;
    if stat.stx_mask & StatxFlags::MNT_ID.bits() == 0 || stat.stx_mnt_id == 0 {
        return Err(LinuxIdentityError::MissingMetadata);
    }
    Ok((object(&stat)?, stat.stx_mnt_id))
}

fn unique_mount(handle: &File, expected: Object) -> Result<Option<u64>, LinuxIdentityError> {
    let stat = match read_stat(handle, UNIQUE_MOUNT) {
        Ok(stat) => stat,
        Err(Errno::NOSYS | Errno::INVAL | Errno::OPNOTSUPP) => return Ok(None),
        Err(error) => return Err(map_error(error)),
    };
    if object(&stat)? != expected {
        return Err(LinuxIdentityError::Changed);
    }
    if stat.stx_mask & UNIQUE_MOUNT.bits() == 0 {
        return Ok(None);
    }
    if stat.stx_mnt_id == 0 {
        return Err(LinuxIdentityError::Changed);
    }
    Ok(Some(stat.stx_mnt_id))
}

fn decimal(bytes: &[u8]) -> Option<u64> {
    if bytes.is_empty() || !bytes.iter().all(u8::is_ascii_digit) {
        return None;
    }
    std::str::from_utf8(bytes).ok()?.parse().ok()
}

fn device(bytes: &[u8]) -> Option<(u32, u32)> {
    let mut parts = bytes.split(|&byte| byte == b':');
    let major = u32::try_from(decimal(parts.next()?)?).ok()?;
    let minor = u32::try_from(decimal(parts.next()?)?).ok()?;
    if parts.next().is_some() {
        return None;
    }
    Some((major, minor))
}

fn filesystem(name: &[u8], magic: u32) -> Result<RecoveryFilesystem, LinuxIdentityError> {
    use RecoveryFilesystem as Fs;
    let (kind, expected_magic) = match name {
        b"ext4" => (Fs::Ext4, EXT_MAGIC),
        b"xfs" => (Fs::Xfs, XFS_MAGIC),
        b"btrfs" => (Fs::Btrfs, BTRFS_MAGIC),
        _ => return Ok(Fs::Unknown),
    };
    if expected_magic != magic {
        return Err(LinuxIdentityError::Changed);
    }
    Ok(kind)
}

/// Parse only the selected live mount ID; names and paths never escape this
/// function. Mountinfo is bytes because escaped path names need not be UTF-8.
fn mountinfo(
    bytes: &[u8],
    mount_id: u64,
    expected_device: (u32, u32),
    magic: u32,
) -> Result<Mount, LinuxIdentityError> {
    use LinuxIdentityError as Error;
    if bytes.len() > MAX_MOUNTINFO_BYTES {
        return Err(Error::MountInfoLimit);
    }
    if !bytes.ends_with(b"\n") {
        return Err(Error::InvalidMountInfo);
    }
    let mut found = None;
    for line in bytes[..bytes.len() - 1].split(|&byte| byte == b'\n') {
        let mut fields = line.split(|&byte| byte == b' ');
        let id = decimal(fields.next().ok_or(Error::InvalidMountInfo)?)
            .ok_or(Error::InvalidMountInfo)?;
        if id != mount_id {
            continue;
        }
        if found.is_some() {
            return Err(Error::InvalidMountInfo);
        }
        decimal(fields.next().ok_or(Error::InvalidMountInfo)?).ok_or(Error::InvalidMountInfo)?;
        let actual_device =
            device(fields.next().ok_or(Error::InvalidMountInfo)?).ok_or(Error::InvalidMountInfo)?;
        if actual_device != expected_device {
            return Err(Error::Changed);
        }
        let root = fields.next().ok_or(Error::InvalidMountInfo)?;
        let mountpoint = fields.next().ok_or(Error::InvalidMountInfo)?;
        let options = fields.next().ok_or(Error::InvalidMountInfo)?;
        if !root.starts_with(b"/") || !mountpoint.starts_with(b"/") || options.is_empty() {
            return Err(Error::InvalidMountInfo);
        }
        loop {
            match fields.next() {
                Some(b"-") => break,
                Some(field) if !field.is_empty() => {}
                _ => return Err(Error::InvalidMountInfo),
            }
        }
        let name = fields.next().ok_or(Error::InvalidMountInfo)?;
        let source = fields.next().ok_or(Error::InvalidMountInfo)?;
        let super_options = fields.next().ok_or(Error::InvalidMountInfo)?;
        if name.is_empty()
            || source.is_empty()
            || super_options.is_empty()
            || fields.next().is_some()
        {
            return Err(Error::InvalidMountInfo);
        }
        found = Some(Mount {
            filesystem: filesystem(name, magic)?,
            subtree: root != b"/",
        });
    }
    found.ok_or(Error::MountNotObserved)
}

fn inspect_mount(
    mount_id: u64,
    device: (u32, u32),
    magic: u32,
) -> Result<Mount, LinuxIdentityError> {
    use LinuxIdentityError as Error;
    let file = File::open("/proc/self/mountinfo").map_err(|_| Error::Unavailable)?;
    if fstatfs(&file).map_err(map_error)?.f_type as u32 != PROC_MAGIC {
        return Err(Error::Unavailable);
    }
    let mut bytes = Vec::new();
    file.take(MAX_MOUNTINFO_BYTES as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| Error::Unavailable)?;
    mountinfo(&bytes, mount_id, device, magic)
}

fn snapshot(handle: &File) -> Result<Snapshot, LinuxIdentityError> {
    let (object, mount_id) = basic(handle)?;
    let unique = unique_mount(handle, object)?;
    let magic = fstatfs(handle).map_err(map_error)?.f_type as u32;
    let mount = inspect_mount(mount_id, object.device, magic)?;
    if basic(handle)? != (object, mount_id)
        || unique_mount(handle, object)? != unique
        || fstatfs(handle).map_err(map_error)?.f_type as u32 != magic
        || inspect_mount(mount_id, object.device, magic)? != mount
    {
        return Err(LinuxIdentityError::Changed);
    }
    Ok(Snapshot {
        object,
        mount_id,
        unique_mount: unique,
        mount,
        magic,
    })
}

fn compare(left: Snapshot, right: Snapshot) -> LinuxIdentityComparison {
    use LinuxIdentityComparison as Result;
    if left.mount_id != right.mount_id
        || left.object.device != right.object.device
        || matches!((left.unique_mount, right.unique_mount), (Some(a), Some(b)) if a != b)
    {
        return Result::DifferentMount;
    }
    if left.object.inode != right.object.inode
        || left.object.kind != right.object.kind
        || matches!((left.object.birth_time, right.object.birth_time), (Some(a), Some(b)) if a != b)
    {
        return Result::DifferentObject;
    }
    if left != right
        || left.unique_mount.is_none()
        || left.object.birth_time.is_none()
        || left.mount.subtree
        || left.mount.filesystem == RecoveryFilesystem::Unknown
    {
        return Result::Inconclusive;
    }
    Result::MatchingLiveObservation
}

/// Observe an already-open authorized regular file (single-link) or directory.
/// Never opens the object's pathname, reads its bytes, follows links or writes.
/// Reads bounded trusted procfs mountinfo and rechecks all native observations.
/// Does not resolve durable volume identity, reused inodes, mount aliases,
/// revisions, or authorization after restart. Not a prerequisite waiver.
pub fn observe_linux_identity(
    handle: &File,
) -> Result<LinuxIdentityObservation<'_>, LinuxIdentityError> {
    Ok(LinuxIdentityObservation {
        handle,
        snapshot: snapshot(handle)?,
    })
}

impl LinuxIdentityObservation<'_> {
    pub fn profile(&self) -> LinuxIdentityProfile {
        LinuxIdentityProfile {
            filesystem: self.snapshot.mount.filesystem,
            mounted_subtree: self.snapshot.mount.subtree,
            unique_mount_observed: self.snapshot.unique_mount.is_some(),
            birth_time_observed: self.snapshot.object.birth_time.is_some(),
            kind: self.snapshot.object.kind,
        }
    }

    /// Reobserve the original held handle around the other authorized handle.
    /// Neither matches nor differences grant any recovery authority.
    pub fn compare_current(
        &self,
        other: &File,
    ) -> Result<LinuxIdentityComparison, LinuxIdentityError> {
        if snapshot(self.handle)? != self.snapshot {
            return Err(LinuxIdentityError::Changed);
        }
        let other = snapshot(other)?;
        if snapshot(self.handle)? != self.snapshot {
            return Err(LinuxIdentityError::Changed);
        }
        Ok(compare(self.snapshot, other))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    #[test]
    fn exact_mount_type_and_magic_are_required() {
        for (name, magic, expected) in [
            (b"ext4".as_slice(), EXT_MAGIC, RecoveryFilesystem::Ext4),
            (b"xfs".as_slice(), XFS_MAGIC, RecoveryFilesystem::Xfs),
            (b"btrfs".as_slice(), BTRFS_MAGIC, RecoveryFilesystem::Btrfs),
            (b"ext3".as_slice(), EXT_MAGIC, RecoveryFilesystem::Unknown),
            (
                b"overlay".as_slice(),
                EXT_MAGIC,
                RecoveryFilesystem::Unknown,
            ),
        ] {
            assert_eq!(filesystem(name, magic), Ok(expected));
        }
        assert_eq!(
            filesystem(b"ext4", XFS_MAGIC),
            Err(LinuxIdentityError::Changed)
        );
    }

    #[test]
    fn mountinfo_selects_exact_id_and_preserves_subtree_uncertainty() {
        let input = b"5 1 8:1 / / rw - ext4 /dev/a rw\n6 1 8:1 /some\\040dir /mnt rw shared:2 - ext4 /dev/a rw\n";
        let root = mountinfo(input, 5, (8, 1), EXT_MAGIC).unwrap();
        assert_eq!(root.filesystem, RecoveryFilesystem::Ext4);
        assert!(!root.subtree);
        assert!(mountinfo(input, 6, (8, 1), EXT_MAGIC).unwrap().subtree);
        assert!(matches!(
            mountinfo(input, 7, (8, 1), EXT_MAGIC),
            Err(LinuxIdentityError::MountNotObserved)
        ));
        assert!(matches!(
            mountinfo(input, 5, (8, 2), EXT_MAGIC),
            Err(LinuxIdentityError::Changed)
        ));
    }

    #[test]
    fn mountinfo_rejects_partial_duplicate_malformed_and_oversized_input() {
        for bytes in [
            b"5 1 8:1 / / rw - ext4 /dev/a rw".as_slice(),
            b"5 1 8:1 / / rw - ext4 /dev/a rw\n5 1 8:1 / / rw - ext4 /dev/a rw\n",
            b"5 1 8:1 / / rw ext4 /dev/a rw\n",
            b"5 1 8:1 / / rw - ext4 /dev/a\n",
            b"5 1 8:1:2 / / rw - ext4 /dev/a rw\n",
        ] {
            assert!(matches!(
                mountinfo(bytes, 5, (8, 1), EXT_MAGIC),
                Err(LinuxIdentityError::InvalidMountInfo)
            ));
        }
        assert!(matches!(
            mountinfo(&vec![0; MAX_MOUNTINFO_BYTES + 1], 5, (8, 1), EXT_MAGIC),
            Err(LinuxIdentityError::MountInfoLimit)
        ));
    }

    fn example() -> Snapshot {
        Snapshot {
            object: Object {
                device: (8, 1),
                inode: 12,
                kind: LinuxObjectKind::RegularFile,
                links: 1,
                birth_time: Some((7, 8)),
            },
            mount_id: 5,
            unique_mount: Some(100),
            mount: Mount {
                filesystem: RecoveryFilesystem::Ext4,
                subtree: false,
            },
            magic: EXT_MAGIC,
        }
    }

    #[test]
    fn comparison_distinguishes_reused_inode_and_mount_alias_observations() {
        use LinuxIdentityComparison as Result;
        let original = example();
        assert_eq!(compare(original, original), Result::MatchingLiveObservation);
        let mut other = original;
        other.unique_mount = Some(101);
        assert_eq!(compare(original, other), Result::DifferentMount);
        other = original;
        other.mount_id = 6;
        assert_eq!(compare(original, other), Result::DifferentMount);
        other = original;
        other.object.birth_time = Some((7, 9));
        assert_eq!(compare(original, other), Result::DifferentObject);
        other = original;
        other.object.inode += 1;
        assert_eq!(compare(original, other), Result::DifferentObject);
    }

    #[test]
    fn comparison_without_complete_live_metadata_is_inconclusive() {
        let original = example();
        for partial in [
            Snapshot {
                unique_mount: None,
                ..original
            },
            Snapshot {
                object: Object {
                    birth_time: None,
                    ..original.object
                },
                ..original
            },
            Snapshot {
                mount: Mount {
                    subtree: true,
                    ..original.mount
                },
                ..original
            },
            Snapshot {
                mount: Mount {
                    filesystem: RecoveryFilesystem::Unknown,
                    ..original.mount
                },
                ..original
            },
        ] {
            assert_eq!(
                compare(partial, partial),
                LinuxIdentityComparison::Inconclusive
            );
        }
    }

    struct Fixture(PathBuf);
    impl Fixture {
        fn new() -> Self {
            static NEXT: AtomicU64 = AtomicU64::new(0);
            loop {
                let path = std::env::temp_dir().join(format!(
                    "storirelay-probe-{}-{}",
                    std::process::id(),
                    NEXT.fetch_add(1, Ordering::Relaxed)
                ));
                match fs::create_dir(&path) {
                    Ok(()) => return Self(path),
                    Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
                    Err(error) => panic!("fixture: {error}"),
                }
            }
        }
    }
    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn native_pinned_file_comparison_rejects_same_content_replacement() {
        let fixture = Fixture::new();
        let path = fixture.0.join("file");
        fs::write(&path, b"abc").unwrap();
        let file = File::open(&path).unwrap();
        let observation = observe_linux_identity(&file).unwrap();
        let profile = observation.profile();
        assert_eq!(profile.kind, LinuxObjectKind::RegularFile);
        let clone = file.try_clone().unwrap();
        let expected = if profile.unique_mount_observed
            && profile.birth_time_observed
            && !profile.mounted_subtree
            && profile.filesystem != RecoveryFilesystem::Unknown
        {
            LinuxIdentityComparison::MatchingLiveObservation
        } else {
            LinuxIdentityComparison::Inconclusive
        };
        assert_eq!(observation.compare_current(&clone), Ok(expected));
        fs::rename(&path, fixture.0.join("original")).unwrap();
        fs::write(&path, b"abc").unwrap();
        let replacement = File::open(&path).unwrap();
        assert_eq!(
            observation.compare_current(&replacement),
            Ok(LinuxIdentityComparison::DifferentObject)
        );
        assert_eq!(fs::read(&path).unwrap(), b"abc");
        assert_eq!(fs::read(fixture.0.join("original")).unwrap(), b"abc");
        assert!(observation.compare_current(&file).is_ok());
    }

    #[test]
    fn native_probe_rejects_hardlinks_symlinks_and_deleted_handles() {
        use rustix::fs::{Mode, OFlags, open};
        use std::os::unix::fs::symlink;
        let fixture = Fixture::new();
        let directory = File::open(&fixture.0).unwrap();
        assert_eq!(
            observe_linux_identity(&directory).unwrap().profile().kind,
            LinuxObjectKind::Directory
        );
        let path = fixture.0.join("file");
        fs::write(&path, b"abc").unwrap();
        let file = File::open(&path).unwrap();
        let alias = fixture.0.join("alias");
        fs::hard_link(&path, &alias).unwrap();
        assert!(matches!(
            observe_linux_identity(&file),
            Err(LinuxIdentityError::UnsupportedObject)
        ));
        fs::remove_file(&alias).unwrap();
        symlink(&path, &alias).unwrap();
        let link =
            File::from(open(&alias, OFlags::PATH | OFlags::NOFOLLOW, Mode::empty()).unwrap());
        assert!(matches!(
            observe_linux_identity(&link),
            Err(LinuxIdentityError::UnsupportedObject)
        ));
        fs::remove_file(&path).unwrap();
        assert!(matches!(
            observe_linux_identity(&file),
            Err(LinuxIdentityError::UnsupportedObject)
        ));
    }
}
