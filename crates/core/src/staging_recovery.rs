//! Read-only, bounded staging inventory. No recovery action is authorized.
//! Cooperative lease observations are not evidence of a crash or publication.

use crate::directory::DirectoryParent;
use crate::journal::{CheckpointState, Journal, JournalError, RootCheckpoint, RootEvidence};
use crate::provider_io::ProviderError;
use crate::root_identity::{RootError, RootWitness, directory_evidence};
use std::collections::HashMap;
use std::fs::{self, File};
use std::io;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};

pub(crate) const LEASE_NAME: &str = ".storirelay-lease-v1";
pub const MAX_INVENTORY_ENTRIES: usize = 20_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecoveryError {
    InvalidLimit,
    LimitExceeded,
    Root(RootError),
    Unauthorized,
    Io,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionState {
    /// A lease or another incompatible handle prevented an exclusive probe.
    Busy,
    /// Valid lease was obtainable; session may be finished or interrupted.
    Candidate,
    /// No reliable lease/permissions/identity evidence. Do not recover.
    Unclassified,
}

#[derive(Debug, PartialEq, Eq)]
pub struct SessionReport {
    /// Strictly validated generated session name, not an arbitrary path.
    pub name: String,
    pub state: SessionState,
    pub private_files: usize,
    pub private_bytes: u64,
    pub unclassified_entries: usize,
}

#[derive(Debug, PartialEq, Eq)]
pub struct RecoveryReport {
    pub sessions: Vec<SessionReport>,
    pub unrelated_entries: usize,
}

/// Errors acquiring an existing cooperative lease for a recorded staging root.
/// None of these observations establishes that a prior process crashed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BoundLeaseError {
    Journal(JournalError),
    Unbound,
    UncertainCreation,
    Root(RootError),
    IdentityMismatch,
    InvalidSession,
    Busy,
}

/// Holds the existing native marker lease and the checked directory handles.
/// Keep this guard alive throughout advisory inspection. It is not authority
/// to recover or delete a stage and does not exclude uncooperative clients.
#[must_use = "retain the cooperative lease during inspection"]
pub struct BoundStagingLease {
    lease: File,
    directory: File,
    witness: RootWitness,
    root: RootEvidence,
    marker: [u8; 17],
}

/// Acquire an existing marker for the exact staging directory recorded in a
/// created, native-bound journal with a recorded live marker identity.
/// The caller must separately authorize roots
/// and hold exclusive job ownership, exclude namespace/ACL mutation, and
/// ensure the directory is private and nonsynced. Never create a marker or
/// open stage contents, modify checkpoints, or authorize resume/cleanup.
/// Native IDs can be reused; this is cooperative exclusion and historical
/// identity comparison, not proof of continuity or of an inactive process.
pub fn acquire_bound_staging_lease(
    journal: &Journal,
    session: &DirectoryParent,
    session_path: &Path,
) -> Result<BoundStagingLease, BoundLeaseError> {
    let state = journal
        .root_checkpoint()
        .map_err(BoundLeaseError::Journal)?;
    let evidence = journal
        .root_evidence()
        .map_err(BoundLeaseError::Journal)?
        .ok_or(BoundLeaseError::Unbound)?;
    if state != RootCheckpoint::Created || evidence.created.is_none() {
        return Err(BoundLeaseError::UncertainCreation);
    }
    let expected = evidence.roots.staging.ok_or(BoundLeaseError::Unbound)?;
    let marker = journal
        .session_marker()
        .map_err(BoundLeaseError::Journal)?
        .ok_or(BoundLeaseError::Unbound)?;
    let witness = RootWitness::capture(session_path).map_err(BoundLeaseError::Root)?;
    let directory = session
        .try_clone_handle()
        .map_err(|_| BoundLeaseError::InvalidSession)?;
    witness
        .check_handle(&directory)
        .map_err(BoundLeaseError::Root)?;
    if directory_evidence(&directory).map_err(BoundLeaseError::Root)? != expected {
        return Err(BoundLeaseError::IdentityMismatch);
    }
    if !witness
        .path()
        .file_name()
        .and_then(|name| name.to_str())
        .is_some_and(|name| generated(name, ".storirelay-session-"))
    {
        return Err(BoundLeaseError::InvalidSession);
    }
    native::private_directory(&directory).map_err(|_| BoundLeaseError::InvalidSession)?;
    let lease = native::probe_lease(&directory).map_err(|error| {
        if error.kind() == io::ErrorKind::WouldBlock {
            BoundLeaseError::Busy
        } else {
            BoundLeaseError::InvalidSession
        }
    })?;
    if lease
        .metadata()
        .map_err(|_| BoundLeaseError::InvalidSession)?
        .len()
        != 0
    {
        return Err(BoundLeaseError::InvalidSession);
    }
    if marker_identity(&directory, &lease).map_err(|_| BoundLeaseError::InvalidSession)? != marker {
        return Err(BoundLeaseError::IdentityMismatch);
    }
    witness
        .check_handle(&directory)
        .map_err(BoundLeaseError::Root)?;
    native::private_directory(&directory).map_err(|_| BoundLeaseError::InvalidSession)?;
    if directory_evidence(&directory).map_err(BoundLeaseError::Root)? != expected
        || journal.root_evidence().map_err(BoundLeaseError::Journal)? != Some(evidence)
        || journal.session_marker().map_err(BoundLeaseError::Journal)? != Some(marker)
    {
        return Err(BoundLeaseError::IdentityMismatch);
    }
    Ok(BoundStagingLease {
        lease,
        directory,
        witness,
        root: evidence,
        marker,
    })
}

/// Observations of historical named stage associations; never recovery decisions.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RemnantObservation {
    /// No entry with the exact recorded spelling was observed.
    NotObserved,
    /// The exact name and native identity match; size is metadata only.
    IdentityMatch { bytes: u64 },
    /// A private regular file at the recorded name has a different identity.
    IdentityMismatch,
    /// The name cannot be inspected safely (including sharing conflicts).
    Unclassified,
    /// More than one historical association uses this name.
    Ambiguous,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RemnantEntry {
    pub index: usize,
    pub checkpoint: CheckpointState,
    pub observation: RemnantObservation,
}

#[derive(Debug, PartialEq, Eq)]
pub struct RemnantReport {
    pub entries: Vec<RemnantEntry>,
    /// Observed names other than the marker with no exact historical association.
    /// These objects are not opened and may include unrelated files.
    pub unassociated_entries: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RemnantInspectionError {
    Lease(BoundLeaseError),
    Journal(JournalError),
    InvalidLimit,
    LimitExceeded,
    Cancelled,
    Changed,
    Io,
}

impl BoundStagingLease {
    pub(crate) fn recheck(&self, journal: &Journal) -> Result<(), BoundLeaseError> {
        if journal.root_evidence().map_err(BoundLeaseError::Journal)? != Some(self.root)
            || journal.session_marker().map_err(BoundLeaseError::Journal)? != Some(self.marker)
            || journal
                .root_checkpoint()
                .map_err(BoundLeaseError::Journal)?
                != RootCheckpoint::Created
        {
            return Err(BoundLeaseError::IdentityMismatch);
        }
        self.witness
            .check_handle(&self.directory)
            .map_err(BoundLeaseError::Root)?;
        let directory = directory_evidence(&self.directory).map_err(BoundLeaseError::Root)?;
        let marker = marker_identity(&self.directory, &self.lease)
            .map_err(|_| BoundLeaseError::InvalidSession)?;
        if Some(directory) != self.root.roots.staging || marker != self.marker {
            return Err(BoundLeaseError::IdentityMismatch);
        }
        Ok(())
    }

    /// Scan only the held private session, using exact historical names and
    /// native relative opens. Requires exclusive job ownership and a trusted
    /// quiescent namespace, including during path-based name enumeration.
    /// The entry limit includes the marker and unrelated names. No data reads,
    /// writes, deletion, adoption or checkpoint transitions. IDs can be reused;
    /// even a match does not establish completeness or publication.
    pub fn inspect_remnants(
        &self,
        journal: &Journal,
        max_entries: usize,
        cancel: &AtomicBool,
    ) -> Result<RemnantReport, RemnantInspectionError> {
        use RemnantInspectionError as Error;
        let check_cancel = || {
            if cancel.load(Ordering::Acquire) {
                Err(Error::Cancelled)
            } else {
                Ok(())
            }
        };
        if max_entries == 0 || max_entries > MAX_INVENTORY_ENTRIES {
            return Err(Error::InvalidLimit);
        }
        check_cancel()?;
        self.recheck(journal).map_err(Error::Lease)?;
        let bindings = journal.stage_bindings().map_err(Error::Journal)?;
        let checkpoints = journal.checkpoints().map_err(Error::Journal)?;
        let mut names: HashMap<&str, Vec<usize>> = HashMap::new();
        let mut report = RemnantReport {
            entries: Vec::with_capacity(bindings.len()),
            unassociated_entries: 0,
        };
        for (position, binding) in bindings.iter().enumerate() {
            check_cancel()?;
            let name = binding.stage.name().ok_or(Error::Changed)?;
            let checkpoint = checkpoints.get(binding.index).ok_or(Error::Changed)?;
            names.entry(name).or_default().push(position);
            report.entries.push(RemnantEntry {
                index: binding.index,
                checkpoint: checkpoint.state,
                observation: RemnantObservation::NotObserved,
            });
        }
        let mut remaining = max_entries;
        for item in fs::read_dir(self.witness.path()).map_err(|_| Error::Io)? {
            check_cancel()?;
            spend(&mut remaining).map_err(|_| Error::LimitExceeded)?;
            let name = item.map_err(|_| Error::Io)?.file_name();
            if name == LEASE_NAME {
                continue;
            }
            let Some((name, positions)) = name
                .to_str()
                .and_then(|name| names.get(name).map(|positions| (name, positions)))
            else {
                report.unassociated_entries += 1;
                continue;
            };
            if positions.len() != 1 {
                for &position in positions {
                    report.entries[position].observation = RemnantObservation::Ambiguous;
                }
                continue;
            }
            let position = positions[0];
            let expected = &bindings[position].stage;
            let observed = native::open_remnant(&self.directory, name)
                .ok()
                .and_then(|file| {
                    let evidence =
                        crate::root_identity::stage_evidence(&self.directory, &file, Some(name))
                            .ok()?;
                    let bytes = file.metadata().ok()?.len();
                    Some((evidence, bytes))
                });
            report.entries[position].observation = match observed {
                Some((actual, bytes)) if actual == *expected => {
                    RemnantObservation::IdentityMatch { bytes }
                }
                Some(_) => RemnantObservation::IdentityMismatch,
                None => RemnantObservation::Unclassified,
            };
        }
        self.recheck(journal).map_err(Error::Lease)?;
        if journal.stage_bindings().map_err(Error::Journal)? != bindings
            || journal.checkpoints().map_err(Error::Journal)? != checkpoints
        {
            return Err(Error::Changed);
        }
        check_cancel()?;
        Ok(report)
    }
}

fn generated(name: &str, prefix: &str) -> bool {
    let Some(suffix) = name.strip_prefix(prefix) else {
        return false;
    };
    let Some((pid, counter)) = suffix.split_once('-') else {
        return false;
    };
    !pid.is_empty()
        && pid
            .parse::<u32>()
            .is_ok_and(|p| p > 0 && p.to_string() == pid)
        && counter.len() == 16
        && counter
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn spend(remaining: &mut usize) -> Result<(), RecoveryError> {
    *remaining = remaining
        .checked_sub(1)
        .ok_or(RecoveryError::LimitExceeded)?;
    Ok(())
}

/// Inspect the already-held marker; never open a second lease or repair it.
pub(crate) fn marker_identity(directory: &File, lease: &File) -> Result<[u8; 17], ProviderError> {
    native::private_directory(directory).map_err(|_| ProviderError::Unauthorized)?;
    #[cfg(target_os = "macos")]
    native::validate_file(directory, LEASE_NAME, lease).map_err(|_| ProviderError::Changed)?;
    if lease.metadata().map_err(|_| ProviderError::Io)?.len() != 0 {
        return Err(ProviderError::Changed);
    }
    crate::root_identity::stage_evidence(directory, lease, Some(LEASE_NAME))
        .map(|evidence| evidence.file())
}

pub(crate) fn create_lease(directory: &File) -> Result<File, ProviderError> {
    native::create_lease(directory).map_err(|_| ProviderError::Io)
}

/// Inventory only the immediate children of a caller-authorized private parent.
/// Keep each successful lease probe open during its scan. Missing or invalid
/// markers, unknown entries and failed identity checks never imply abandonment.
/// No content reads, writes, deletion, PID liveness guesses or recursive scan.
/// Caller excludes hostile namespace/ACL changes and unsupported mount aliases.
pub fn inventory(
    parent: &DirectoryParent,
    parent_path: &Path,
    max_entries: usize,
) -> Result<RecoveryReport, RecoveryError> {
    if max_entries == 0 || max_entries > MAX_INVENTORY_ENTRIES {
        return Err(RecoveryError::InvalidLimit);
    }
    let root = RootWitness::capture(parent_path).map_err(RecoveryError::Root)?;
    let handle = parent.try_clone_handle().map_err(|_| RecoveryError::Io)?;
    root.check_handle(&handle).map_err(RecoveryError::Root)?;
    native::private_directory(&handle).map_err(|_| RecoveryError::Unauthorized)?;
    let mut remaining = max_entries;
    let mut report = RecoveryReport {
        sessions: Vec::new(),
        unrelated_entries: 0,
    };
    for item in fs::read_dir(root.path()).map_err(|_| RecoveryError::Io)? {
        spend(&mut remaining)?;
        let item = item.map_err(|_| RecoveryError::Io)?;
        let name = item.file_name();
        let Some(name) = name
            .to_str()
            .filter(|n| generated(n, ".storirelay-session-"))
        else {
            report.unrelated_entries += 1;
            continue;
        };
        let mut session = SessionReport {
            name: name.to_owned(),
            state: SessionState::Unclassified,
            private_files: 0,
            private_bytes: 0,
            unclassified_entries: 0,
        };
        let scan = inspect(&handle, root.path(), &mut session, &mut remaining);
        match scan {
            Ok(()) => {}
            Err(RecoveryError::LimitExceeded) => return Err(RecoveryError::LimitExceeded),
            Err(_) => {
                session.state = SessionState::Unclassified;
                session.private_files = 0;
                session.private_bytes = 0;
                session.unclassified_entries = 0;
            }
        }
        report.sessions.push(session);
    }
    root.check_handle(&handle).map_err(RecoveryError::Root)?;
    native::private_directory(&handle).map_err(|_| RecoveryError::Unauthorized)?;
    report.sessions.sort_by(|a, b| a.name.cmp(&b.name));
    Ok(report)
}

fn inspect(
    parent: &File,
    root: &Path,
    session: &mut SessionReport,
    remaining: &mut usize,
) -> Result<(), RecoveryError> {
    let dir = native::open_session(parent, &session.name).map_err(|_| RecoveryError::Io)?;
    let witness = RootWitness::capture(&root.join(&session.name)).map_err(RecoveryError::Root)?;
    witness.check_handle(&dir).map_err(RecoveryError::Root)?;
    let lease = match native::probe_lease(&dir) {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
            session.state = SessionState::Busy;
            return Ok(());
        }
        Err(_) => return Ok(()),
    };
    if lease.metadata().map_err(|_| RecoveryError::Io)?.len() != 0 {
        return Ok(());
    }
    session.state = SessionState::Candidate;
    for item in fs::read_dir(witness.path()).map_err(|_| RecoveryError::Io)? {
        spend(remaining)?;
        let item = item.map_err(|_| RecoveryError::Io)?;
        let name = item.file_name();
        if name == LEASE_NAME {
            continue;
        }
        let Some(name) = name.to_str().filter(|n| generated(n, ".storirelay-")) else {
            session.unclassified_entries += 1;
            continue;
        };
        let size =
            native::open_remnant(&dir, name).and_then(|file| file.metadata().map(|m| m.len()));
        match size {
            Ok(bytes) => {
                session.private_files += 1;
                session.private_bytes = session
                    .private_bytes
                    .checked_add(bytes)
                    .ok_or(RecoveryError::LimitExceeded)?;
            }
            Err(_) => session.unclassified_entries += 1,
        }
    }
    witness.check_handle(&dir).map_err(RecoveryError::Root)?;
    native::private_directory(&dir).map_err(|_| RecoveryError::Unauthorized)?;
    if session.unclassified_entries != 0 {
        session.state = SessionState::Unclassified;
    }
    drop(lease);
    Ok(())
}

#[cfg(target_os = "macos")]
mod native {
    use super::{File, LEASE_NAME, io};
    use rustix::fs::{
        AtFlags, FileType, FlockOperation, Mode, OFlags, flock, fstat, openat, statat,
    };
    fn denied() -> io::Error {
        io::ErrorKind::PermissionDenied.into()
    }

    pub(super) fn private_directory(file: &File) -> io::Result<()> {
        crate::destination_macos::private_directory(file)
            .map(|_| ())
            .map_err(|_| denied())
    }

    pub(super) fn open_session(parent: &File, name: &str) -> io::Result<File> {
        let file = File::from(openat(
            parent,
            name,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )?);
        private_directory(&file)?;
        if fstat(parent)?.st_dev != fstat(&file)?.st_dev {
            return Err(denied());
        }
        Ok(file)
    }

    pub(super) fn validate_file(parent: &File, name: &str, file: &File) -> io::Result<()> {
        let named = statat(parent, name, AtFlags::SYMLINK_NOFOLLOW)?;
        let opened = fstat(file)?;
        if FileType::from_raw_mode(opened.st_mode) != FileType::RegularFile
            || opened.st_nlink != 1
            || opened.st_mode & 0o777 != 0o600
            || opened.st_uid != rustix::process::geteuid().as_raw()
            || opened.st_dev != fstat(parent)?.st_dev
            || (opened.st_dev, opened.st_ino) != (named.st_dev, named.st_ino)
        {
            return Err(denied());
        }
        storirelay_macos_fs::require_no_acl(file)?;
        Ok(())
    }

    pub(super) fn open_remnant(parent: &File, name: &str) -> io::Result<File> {
        let stat = statat(parent, name, AtFlags::SYMLINK_NOFOLLOW)?;
        if FileType::from_raw_mode(stat.st_mode) != FileType::RegularFile {
            return Err(denied());
        }
        let file = File::from(openat(
            parent,
            name,
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::NOCTTY | OFlags::CLOEXEC,
            Mode::empty(),
        )?);
        validate_file(parent, name, &file)?;
        Ok(file)
    }

    pub(super) fn create_lease(parent: &File) -> io::Result<File> {
        private_directory(parent)?;
        let file = File::from(openat(
            parent,
            LEASE_NAME,
            OFlags::CREATE | OFlags::EXCL | OFlags::RDWR | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::RUSR | Mode::WUSR,
        )?);
        validate_file(parent, LEASE_NAME, &file)?;
        flock(&file, FlockOperation::NonBlockingLockExclusive)?;
        file.sync_all()?;
        parent.sync_all()?;
        Ok(file)
    }

    pub(super) fn probe_lease(parent: &File) -> io::Result<File> {
        let file = open_remnant(parent, LEASE_NAME)?;
        flock(&file, FlockOperation::NonBlockingLockExclusive)?;
        Ok(file)
    }
}

#[cfg(windows)]
mod native {
    use super::{File, LEASE_NAME, io};

    pub(super) fn private_directory(file: &File) -> io::Result<()> {
        storirelay_windows_fs::validate_private_directory(file)
    }
    pub(super) fn open_session(parent: &File, name: &str) -> io::Result<File> {
        storirelay_windows_fs::open_private_session(parent, name)
    }
    pub(super) fn open_remnant(parent: &File, name: &str) -> io::Result<File> {
        storirelay_windows_fs::open_private_remnant(parent, name)
    }
    pub(super) fn create_lease(parent: &File) -> io::Result<File> {
        let file = storirelay_windows_fs::create_stage(parent, LEASE_NAME)?;
        file.sync_all()?;
        Ok(file)
    }
    pub(super) fn probe_lease(parent: &File) -> io::Result<File> {
        open_remnant(parent, LEASE_NAME)
    }
}
