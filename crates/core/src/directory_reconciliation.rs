//! Read-only observations of historical destination directory checkpoints.
//! A directory opened today is not proof of historical identity or completeness.

use crate::journal::{Checkpoint, CheckpointState, Journal, JournalError};
use crate::local_manifest::LocalManifest;
use crate::manifest::{ManifestEntry, ManifestKind};
use crate::provider_io::DestinationName;
use crate::recovery_roots::{RecoveryRootError, RecoveryRoots, inspect_reviewed_recovery_roots};
use crate::root_identity::{RootError, directory_evidence, open_child_directory};
use std::fs::File;
use std::sync::atomic::{AtomicBool, Ordering};

pub const MAX_DIRECTORY_CHECKS: usize = 128;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DirectoryInspectionLimits {
    /// Only recorded directories at or after this manifest ordinal are checked.
    pub start_index: usize,
    pub max_checks: usize,
    /// Shared budget for manifest path components, reserved in full even if
    /// an ancestor cannot be opened. Root validation I/O is separate.
    pub max_component_opens: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DirectoryObservation {
    /// A file checkpoint or directory without a DirectoryRecorded checkpoint.
    NotRecorded,
    /// Historical directory outside the requested window or budget.
    Deferred,
    /// A directory was opened at the reviewed relative path. Its historical
    /// identity, contents, exact on-disk spelling and durability are unknown.
    Present,
    /// The reviewed directory or an ancestor could not be safely opened.
    Unavailable(RootError),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DirectoryEntryInspection {
    pub checkpoint: Checkpoint,
    pub destination: DirectoryObservation,
}

#[derive(Debug, PartialEq, Eq)]
pub struct DirectoryInspectionReport {
    pub entries: Vec<DirectoryEntryInspection>,
    pub attempted_checks: usize,
    pub reserved_component_opens: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DirectoryInspectionError {
    InvalidLimits,
    Cancelled,
    Changed,
    Roots(RecoveryRootError),
    Journal(JournalError),
    Root(RootError),
}

fn check_cancel(cancel: &AtomicBool) -> Result<(), DirectoryInspectionError> {
    if cancel.load(Ordering::Acquire) {
        Err(DirectoryInspectionError::Cancelled)
    } else {
        Ok(())
    }
}

fn observe_path(
    root: &File,
    entry: &ManifestEntry,
    cancel: &AtomicBool,
) -> Result<DirectoryObservation, DirectoryInspectionError> {
    use DirectoryInspectionError as Error;
    let mut parent = root
        .try_clone()
        .map_err(|_| Error::Root(RootError::Unavailable))?;
    for part in entry.path.as_path().iter() {
        check_cancel(cancel)?;
        let name = DestinationName::new(part.to_str().ok_or(Error::Changed)?)
            .map_err(|_| Error::Changed)?;
        parent = match open_child_directory(&parent, &name) {
            Ok(child) => child,
            Err(error) => return Ok(DirectoryObservation::Unavailable(error)),
        };
    }
    check_cancel(cancel)?;
    Ok(DirectoryObservation::Present)
}

/// Observe only historically recorded directories under a checked created root.
/// Requires authorized handles, a freshly reviewed mapping, exclusive job
/// ownership and trusted quiescent local namespaces. Every path component is
/// opened natively relative to its parent without following final-component
/// links/reparse points, and same-volume identity is checked. This does not
/// rule out same-volume mount aliases or case-insensitive name aliases.
/// No file or directory contents are enumerated/read, and nothing is mutated.
/// Presence does not prove historic identity, completeness or recovery authority.
pub fn inspect_directory_checkpoints(
    journal: &Journal,
    folder: &DestinationName,
    roots: &RecoveryRoots<'_>,
    reviewed: &LocalManifest,
    limits: DirectoryInspectionLimits,
    cancel: &AtomicBool,
) -> Result<DirectoryInspectionReport, DirectoryInspectionError> {
    use DirectoryInspectionError as Error;
    let entries = reviewed.manifest().entries();
    if limits.max_checks > MAX_DIRECTORY_CHECKS || limits.start_index > entries.len() {
        return Err(Error::InvalidLimits);
    }
    check_cancel(cancel)?;
    inspect_reviewed_recovery_roots(journal, folder, roots, reviewed).map_err(Error::Roots)?;
    let evidence = journal
        .root_evidence()
        .map_err(Error::Journal)?
        .ok_or(Error::Changed)?;
    let marker = journal.session_marker().map_err(Error::Journal)?;
    let checkpoints = journal.checkpoints().map_err(Error::Journal)?;
    if checkpoints.len() != entries.len()
        || checkpoints
            .iter()
            .zip(entries)
            .enumerate()
            .any(|(index, (checkpoint, entry))| {
                checkpoint.index != index || checkpoint.kind != entry.kind
            })
    {
        return Err(Error::Changed);
    }
    let root =
        open_child_directory(roots.destination_parent.handle, folder).map_err(Error::Root)?;
    if Some(directory_evidence(&root).map_err(Error::Root)?) != evidence.created {
        return Err(Error::Changed);
    }
    let mut report = DirectoryInspectionReport {
        entries: Vec::with_capacity(entries.len()),
        attempted_checks: 0,
        reserved_component_opens: 0,
    };
    let mut remaining = limits.max_component_opens;
    for (checkpoint, entry) in checkpoints.iter().zip(entries) {
        check_cancel(cancel)?;
        let mut observation = DirectoryObservation::NotRecorded;
        if checkpoint.state == CheckpointState::DirectoryRecorded {
            if checkpoint.kind != ManifestKind::Directory {
                return Err(Error::Changed);
            }
            observation = DirectoryObservation::Deferred;
            let depth = entry.path.as_path().iter().count();
            if depth == 0 {
                return Err(Error::Changed);
            }
            if checkpoint.index >= limits.start_index
                && report.attempted_checks < limits.max_checks
                && depth <= remaining
            {
                remaining -= depth;
                report.attempted_checks += 1;
                observation = observe_path(&root, entry, cancel)?;
            }
        }
        report.entries.push(DirectoryEntryInspection {
            checkpoint: *checkpoint,
            destination: observation,
        });
    }
    report.reserved_component_opens = limits.max_component_opens - remaining;
    check_cancel(cancel)?;
    inspect_reviewed_recovery_roots(journal, folder, roots, reviewed).map_err(Error::Roots)?;
    if Some(directory_evidence(&root).map_err(Error::Root)?) != evidence.created
        || journal.root_evidence().map_err(Error::Journal)? != Some(evidence)
        || journal.session_marker().map_err(Error::Journal)? != marker
        || journal.checkpoints().map_err(Error::Journal)? != checkpoints
    {
        return Err(Error::Changed);
    }
    check_cancel(cancel)?;
    Ok(report)
}
