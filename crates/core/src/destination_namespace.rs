//! Bounded advisory inventory of names under a created destination root.
//! The caller must exclude concurrent namespace changes; no recovery authority.

use crate::journal::{Checkpoint, CheckpointState, Journal, JournalError};
use crate::local_manifest::LocalManifest;
use crate::manifest::{MAX_MANIFEST_ENTRIES, ManifestEntry, ManifestKind};
use crate::name_policy::collision_key;
use crate::provider_io::DestinationName;
use crate::recovery_roots::{RecoveryRootError, RecoveryRoots, inspect_reviewed_recovery_roots};
use crate::root_identity::{RootError, RootWitness, directory_evidence, open_child_directory};
use std::collections::HashMap;
use std::fs::{self, File, Metadata};
use std::sync::atomic::{AtomicBool, Ordering};

pub const MAX_NAMESPACE_DIRECTORIES: usize = MAX_MANIFEST_ENTRIES + 1;
pub const MAX_NAMESPACE_ENTRIES: usize = 100_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NamespaceLimits {
    /// Root plus all recorded directories, even if some cannot be opened.
    pub max_directories: usize,
    /// All observed immediate names, including unknown and unsupported names.
    pub max_entries: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NamespaceObservation {
    ParentNotScanned,
    Missing,
    FilePresent,
    DirectoryPresent,
    WrongKind,
    Unsupported,
    Unavailable,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NamespaceEntryInspection {
    pub checkpoint: Checkpoint,
    pub observation: NamespaceObservation,
    /// Nonexact observed names sharing the conservative comparison key.
    /// They are unexpected, never treated as the reviewed spelling.
    pub equivalent_names: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NamespaceDirectoryState {
    Scanned,
    NotRecorded,
    ParentNotScanned,
    NotPresentDirectory,
    Unavailable(RootError),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NamespaceDirectoryInspection {
    /// None denotes the created destination root; otherwise manifest ordinal.
    pub parent_index: Option<usize>,
    pub state: NamespaceDirectoryState,
    /// Unassociated immediate names, including the two subsets below.
    pub unexpected_names: usize,
    pub equivalent_names: usize,
    pub unclassifiable_names: usize,
}

impl NamespaceDirectoryInspection {
    fn new(parent_index: Option<usize>, state: NamespaceDirectoryState) -> Self {
        Self {
            parent_index,
            state,
            unexpected_names: 0,
            equivalent_names: 0,
            unclassifiable_names: 0,
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
pub struct NamespaceReport {
    /// All manifest ordinals, including unresolved checkpoints.
    pub entries: Vec<NamespaceEntryInspection>,
    /// Created root first, followed by every manifest directory in order.
    pub directories: Vec<NamespaceDirectoryInspection>,
    pub observed_names: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NamespaceError {
    InvalidLimits,
    DirectoryLimit,
    EntryLimit,
    Cancelled,
    Changed,
    Io,
    Roots(RecoveryRootError),
    Journal(JournalError),
    Root(RootError),
}

fn check_cancel(cancel: &AtomicBool) -> Result<(), NamespaceError> {
    if cancel.load(Ordering::Acquire) {
        Err(NamespaceError::Cancelled)
    } else {
        Ok(())
    }
}

fn classify(metadata: &Metadata, kind: ManifestKind) -> NamespaceObservation {
    use NamespaceObservation as Observation;
    if metadata.file_type().is_symlink() {
        return Observation::Unsupported;
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        if metadata.file_attributes() & 0x400 != 0 {
            return Observation::Unsupported;
        }
    }
    match kind {
        ManifestKind::Directory if metadata.is_dir() => Observation::DirectoryPresent,
        ManifestKind::File { .. } if metadata.is_file() => Observation::FilePresent,
        _ if metadata.is_dir() || metadata.is_file() => Observation::WrongKind,
        _ => Observation::Unsupported,
    }
}

/// Index immediate manifest children once, with slot zero denoting the root.
fn group_children(entries: &[ManifestEntry]) -> Result<Vec<Vec<usize>>, NamespaceError> {
    let mut directories = HashMap::new();
    let mut children = vec![Vec::new(); entries.len() + 1];
    for (index, entry) in entries.iter().enumerate() {
        let path = entry.path.as_path();
        let parent = path.parent().ok_or(NamespaceError::Changed)?;
        let slot = if parent.as_os_str().is_empty() {
            0
        } else {
            *directories.get(parent).ok_or(NamespaceError::Changed)? + 1
        };
        children[slot].push(index);
        if entry.kind == ManifestKind::Directory && directories.insert(path, index).is_some() {
            return Err(NamespaceError::Changed);
        }
    }
    Ok(children)
}

struct ScanContext<'a> {
    entries: &'a [ManifestEntry],
    limits: NamespaceLimits,
    cancel: &'a AtomicBool,
}

impl ScanContext<'_> {
    fn scan(
        &self,
        witness: &RootWitness,
        handle: &File,
        children: &[usize],
        report: &mut NamespaceReport,
        summary: &mut NamespaceDirectoryInspection,
    ) -> Result<(), NamespaceError> {
        use NamespaceError as Error;
        use NamespaceObservation as Observation;
        check_cancel(self.cancel)?;
        witness.check_handle(handle).map_err(Error::Root)?;
        let mut exact = HashMap::new();
        let mut equivalent = HashMap::new();
        for &index in children {
            check_cancel(self.cancel)?;
            let name = self.entries[index]
                .path
                .as_path()
                .file_name()
                .and_then(|name| name.to_str())
                .ok_or(Error::Changed)?;
            let key = collision_key(name).map_err(|_| Error::Changed)?;
            if exact.insert(name, index).is_some() || equivalent.insert(key, index).is_some() {
                return Err(Error::Changed);
            }
            report.entries[index].observation = Observation::Missing;
        }
        for child in fs::read_dir(witness.path()).map_err(|_| Error::Io)? {
            check_cancel(self.cancel)?;
            let child = child.map_err(|_| Error::Io)?;
            if report.observed_names == self.limits.max_entries {
                return Err(Error::EntryLimit);
            }
            report.observed_names += 1;
            let name = child.file_name();
            if let Some(name) = name.to_str() {
                if let Some(&index) = exact.get(name) {
                    let entry = &mut report.entries[index];
                    if entry.observation != Observation::Missing {
                        return Err(Error::Changed);
                    }
                    entry.observation = match child.metadata() {
                        Ok(metadata) => classify(&metadata, entry.checkpoint.kind),
                        Err(_) => Observation::Unavailable,
                    };
                    continue;
                }
                summary.unexpected_names += 1;
                match collision_key(name) {
                    Ok(key) => {
                        if let Some(&index) = equivalent.get(&key) {
                            summary.equivalent_names += 1;
                            report.entries[index].equivalent_names += 1;
                        }
                    }
                    Err(_) => summary.unclassifiable_names += 1,
                }
            } else {
                summary.unexpected_names += 1;
                summary.unclassifiable_names += 1;
            }
        }
        check_cancel(self.cancel)?;
        witness.check_handle(handle).map_err(Error::Root)?;
        summary.state = NamespaceDirectoryState::Scanned;
        Ok(())
    }
}

fn open_recorded(
    root: &File,
    entry: &ManifestEntry,
    cancel: &AtomicBool,
) -> Result<File, NamespaceError> {
    use NamespaceError as Error;
    let mut parent = root
        .try_clone()
        .map_err(|_| Error::Root(RootError::Unavailable))?;
    for part in entry.path.as_path().iter() {
        check_cancel(cancel)?;
        let name = DestinationName::new(part.to_str().ok_or(Error::Changed)?)
            .map_err(|_| Error::Changed)?;
        parent = open_child_directory(&parent, &name).map_err(Error::Root)?;
    }
    check_cancel(cancel)?;
    Ok(parent)
}

/// Inventory immediate names of the created root and exact-spelling observed
/// DirectoryRecorded descendants. Unknown, unsupported, aliased, missing and
/// unrecorded directories are never traversed. No unknown metadata is opened;
/// exact expected names are classified by no-follow directory-entry metadata.
/// The caller must authorize roots, retain exclusive job ownership and exclude
/// concurrent namespace changes and mount aliases. Native child directory opens
/// reject links/reparse points and cross-volume children; the directory name
/// enumeration uses a checked path, not a race-safe native directory iterator.
/// All observed names count against the shared budget. Errors or cancellation
/// abort rather than returning a partially scanned directory as complete.
/// Presence is type-only evidence, not content, identity or recovery clearance.
/// The raw names of unexpected objects are deliberately not returned.
pub fn inspect_destination_namespace(
    journal: &Journal,
    folder: &DestinationName,
    roots: &RecoveryRoots<'_>,
    reviewed: &LocalManifest,
    limits: NamespaceLimits,
    cancel: &AtomicBool,
) -> Result<NamespaceReport, NamespaceError> {
    use NamespaceDirectoryState as State;
    use NamespaceError as Error;
    use NamespaceObservation as Observation;
    if limits.max_directories == 0
        || limits.max_directories > MAX_NAMESPACE_DIRECTORIES
        || limits.max_entries > MAX_NAMESPACE_ENTRIES
    {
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
    let entries = reviewed.manifest().entries();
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
    let directory_count = 1 + checkpoints
        .iter()
        .filter(|checkpoint| checkpoint.state == CheckpointState::DirectoryRecorded)
        .count();
    if directory_count > limits.max_directories {
        return Err(Error::DirectoryLimit);
    }
    let children = group_children(entries)?;
    let root =
        open_child_directory(roots.destination_parent.handle, folder).map_err(Error::Root)?;
    if Some(directory_evidence(&root).map_err(Error::Root)?) != evidence.created {
        return Err(Error::Changed);
    }
    let root_witness = RootWitness::capture(&roots.destination_parent.path.join(folder.as_str()))
        .map_err(Error::Root)?;
    let mut report = NamespaceReport {
        entries: checkpoints
            .iter()
            .map(|checkpoint| NamespaceEntryInspection {
                checkpoint: *checkpoint,
                observation: Observation::ParentNotScanned,
                equivalent_names: 0,
            })
            .collect(),
        directories: Vec::with_capacity(reviewed.manifest().directories() + 1),
        observed_names: 0,
    };
    let context = ScanContext {
        entries,
        limits,
        cancel,
    };
    let mut summary = NamespaceDirectoryInspection::new(None, State::ParentNotScanned);
    context.scan(
        &root_witness,
        &root,
        &children[0],
        &mut report,
        &mut summary,
    )?;
    report.directories.push(summary);
    for (index, entry) in entries.iter().enumerate() {
        check_cancel(cancel)?;
        if entry.kind != ManifestKind::Directory {
            continue;
        }
        let observed = report.entries[index];
        let state = if observed.checkpoint.state != CheckpointState::DirectoryRecorded {
            State::NotRecorded
        } else if observed.observation == Observation::ParentNotScanned {
            State::ParentNotScanned
        } else if observed.observation != Observation::DirectoryPresent {
            State::NotPresentDirectory
        } else {
            let mut summary =
                NamespaceDirectoryInspection::new(Some(index), State::ParentNotScanned);
            match open_recorded(&root, entry, cancel) {
                Ok(handle) => {
                    let path = root_witness.path().join(entry.path.as_path());
                    let witness = RootWitness::capture(&path).map_err(Error::Root)?;
                    context.scan(
                        &witness,
                        &handle,
                        &children[index + 1],
                        &mut report,
                        &mut summary,
                    )?;
                    report.directories.push(summary);
                    continue;
                }
                Err(Error::Root(error)) => State::Unavailable(error),
                Err(error) => return Err(error),
            }
        };
        report
            .directories
            .push(NamespaceDirectoryInspection::new(Some(index), state));
    }
    check_cancel(cancel)?;
    root_witness.check_handle(&root).map_err(Error::Root)?;
    inspect_reviewed_recovery_roots(journal, folder, roots, reviewed).map_err(Error::Roots)?;
    if journal.root_evidence().map_err(Error::Journal)? != Some(evidence)
        || journal.session_marker().map_err(Error::Journal)? != marker
        || journal.checkpoints().map_err(Error::Journal)? != checkpoints
    {
        return Err(Error::Changed);
    }
    check_cancel(cancel)?;
    Ok(report)
}
