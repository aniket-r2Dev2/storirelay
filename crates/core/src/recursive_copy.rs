//! Internal recursive copy into an exclusively created destination subtree.
//! Caller must authorize roots and exclude hostile namespace mutations.

use crate::directory::{DirectoryError, DirectoryParent};
use crate::journal::{Journal, JournalError, NativeRoots};
use crate::local_copy::{
    CopyBatch, CopyFailure, CopyItem, LocalDestination, LocalSource, PlanError, copy_one,
    execute_batch,
};
use crate::local_manifest::LocalManifest;
use crate::manifest::{Manifest, ManifestKind};
#[cfg(any(target_os = "macos", windows))]
use crate::private_staging::{PrivateStaging, StagingError};
use crate::provider::{ObjectKey, OpaqueId, ProviderInstanceId};
use crate::provider_io::{DestinationName, ProviderError};
use crate::published::PublishedReceipt;
use crate::root_identity::{RootError, RootWitness, directory_evidence, validate_disjoint};
#[cfg(any(target_os = "macos", windows))]
use std::fs::File;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};

/// Authorized destination context. The namespace must be fresh for this run.
/// Paths are identity witnesses for the authorized handles, not authorization.
/// Require trusted local filesystems, private staging ACLs and quiescent namespaces.
pub struct TreeTarget<'a> {
    pub parent: &'a DirectoryParent,
    pub parent_path: &'a Path,
    pub instance: ProviderInstanceId,
    #[cfg(any(target_os = "macos", windows))]
    pub staging: &'a File,
    #[cfg(any(target_os = "macos", windows))]
    pub staging_path: &'a Path,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TreeFailure {
    Cancelled,
    InvalidManifest,
    UnsupportedRevision,
    Root(RootError),
    Directory(DirectoryError),
    Adapter(ProviderError),
    Copy(CopyFailure),
    Plan(PlanError),
    Journal(JournalError),
    #[cfg(any(target_os = "macos", windows))]
    Session(StagingError),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TreeStartError {
    Preflight { index: usize, failure: TreeFailure },
    Target(TreeFailure),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Completion {
    Directory,
    File(PublishedReceipt),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TreeStop {
    pub index: usize,
    pub failure: TreeFailure,
}

/// A contiguous prefix of manifest entries, in manifest order.
/// The new top-level directory exists if this report is returned.
/// No automatic rollback or retry, even on an uncertain outcome.
#[derive(Debug, PartialEq, Eq)]
pub struct TreeReport {
    pub completed: Vec<Completion>,
    pub completed_bytes: u64,
    pub stopped: Option<TreeStop>,
}

fn key(target: &TreeTarget<'_>, index: usize) -> ObjectKey {
    ObjectKey {
        provider: target.instance.clone(),
        object: OpaqueId::new(format!("tree-directory-{index}")).expect("generated identifier"),
    }
}

fn adapter(
    target: &TreeTarget<'_>,
    parent: &DirectoryParent,
    key: ObjectKey,
) -> Result<LocalDestination, TreeFailure> {
    let handle = parent.try_clone_handle().map_err(TreeFailure::Directory)?;
    #[cfg(target_os = "linux")]
    let result = {
        let _ = target;
        LocalDestination::from_directory(handle, key)
    };
    #[cfg(any(target_os = "macos", windows))]
    let result = LocalDestination::from_directories(
        handle,
        target
            .staging
            .try_clone()
            .map_err(|_| TreeFailure::Adapter(ProviderError::Io))?,
        key,
    );
    result.map_err(TreeFailure::Adapter)
}

fn preflight(
    source: &LocalSource,
    manifest: &Manifest,
    cancel: &AtomicBool,
) -> Result<(), TreeStartError> {
    for (index, entry) in manifest.entries().iter().enumerate() {
        let failed = |failure| TreeStartError::Preflight { index, failure };
        if cancel.load(Ordering::Acquire) {
            return Err(failed(TreeFailure::Cancelled));
        }
        // Local discovery has no durable revision. Do not silently ignore a
        // version from another provider that cannot be enforced by this route.
        if entry.revision.version.is_some() {
            return Err(failed(TreeFailure::UnsupportedRevision));
        }
        if let ManifestKind::File { bytes } = entry.kind {
            let input = source
                .open_checked(&entry.path)
                .map_err(|e| failed(TreeFailure::Copy(CopyFailure::Source(e))))?;
            if input.expected_bytes() != bytes {
                return Err(failed(TreeFailure::Copy(CopyFailure::SourceSizeChanged)));
            }
        }
    }
    Ok(())
}

fn check_roots(
    source: &LocalSource,
    target: &TreeTarget<'_>,
    manifest: &LocalManifest,
) -> Result<NativeRoots, TreeFailure> {
    let source_root = &manifest.root;
    source_root
        .check_handle(source.root_handle())
        .map_err(TreeFailure::Root)?;
    let destination = RootWitness::capture(target.parent_path).map_err(TreeFailure::Root)?;
    let handle = target
        .parent
        .try_clone_handle()
        .map_err(TreeFailure::Directory)?;
    destination
        .check_handle(&handle)
        .map_err(TreeFailure::Root)?;
    #[cfg(target_os = "linux")]
    let roots = [&manifest.root, &destination];
    #[cfg(any(target_os = "macos", windows))]
    let staging = RootWitness::capture(target.staging_path).map_err(TreeFailure::Root)?;
    #[cfg(any(target_os = "macos", windows))]
    staging
        .check_handle(target.staging)
        .map_err(TreeFailure::Root)?;
    #[cfg(any(target_os = "macos", windows))]
    let roots = [&manifest.root, &destination, &staging];
    validate_disjoint(&roots).map_err(TreeFailure::Root)?;
    Ok(NativeRoots {
        source: directory_evidence(source.root_handle()).map_err(TreeFailure::Root)?,
        destination_parent: directory_evidence(&handle).map_err(TreeFailure::Root)?,
        #[cfg(target_os = "linux")]
        staging: None,
        #[cfg(any(target_os = "macos", windows))]
        staging: Some(directory_evidence(target.staging).map_err(TreeFailure::Root)?),
    })
}

/// Copy a reviewed local manifest into a fresh child folder. Never merge into
/// an existing tree. Validate every file size before the first destination
/// mutation, then recheck on transfer. This is not a frozen source snapshot:
/// root identity and overlap checks are advisory in a quiescent namespace.
/// Empty-directory entries are advisory; content and remote durability
/// are not established. Staged and published local bytes are verified, not remote persistence.
pub fn execute_tree(
    source: &LocalSource,
    target: &TreeTarget<'_>,
    folder: &DestinationName,
    local: &LocalManifest,
    cancel: &AtomicBool,
) -> Result<TreeReport, TreeStartError> {
    execute_tree_inner(
        source,
        target,
        folder,
        local,
        cancel,
        None,
        #[cfg(any(target_os = "macos", windows))]
        None,
    )
}

/// Fresh execution only. Caller must hold exclusive job ownership, secure the
/// private journal and staging storage, and authorize all native handles.
/// Any interrupted or previously started root is refused, never retried.
/// A journal failure after mutation may leave an unrecorded root or entry.
pub fn execute_tree_journaled(
    source: &LocalSource,
    target: &TreeTarget<'_>,
    folder: &DestinationName,
    local: &LocalManifest,
    cancel: &AtomicBool,
    journal: &mut Journal,
) -> Result<TreeReport, TreeStartError> {
    execute_tree_inner(
        source,
        target,
        folder,
        local,
        cancel,
        Some(journal),
        #[cfg(any(target_os = "macos", windows))]
        None,
    )
}

/// Fresh journaled execution retaining the live private staging guard.
/// Unlike the raw-handle route, this binds the held marker before root
/// creation. The marker remains historical evidence, not authorization.
#[cfg(any(target_os = "macos", windows))]
pub fn execute_tree_journaled_with_session(
    source: &LocalSource,
    target: &TreeTarget<'_>,
    folder: &DestinationName,
    local: &LocalManifest,
    cancel: &AtomicBool,
    journal: &mut Journal,
    session: &PrivateStaging,
) -> Result<TreeReport, TreeStartError> {
    execute_tree_inner(
        source,
        target,
        folder,
        local,
        cancel,
        Some(journal),
        Some(session),
    )
}

fn execute_tree_inner(
    source: &LocalSource,
    target: &TreeTarget<'_>,
    folder: &DestinationName,
    local: &LocalManifest,
    cancel: &AtomicBool,
    mut journal: Option<&mut Journal>,
    #[cfg(any(target_os = "macos", windows))] session: Option<&PrivateStaging>,
) -> Result<TreeReport, TreeStartError> {
    check_roots(source, target, local).map_err(TreeStartError::Target)?;
    let manifest = local.manifest();
    if let Some(journal) = journal.as_deref_mut() {
        let matches = journal
            .matches_manifest(manifest, folder)
            .map_err(|e| TreeStartError::Target(TreeFailure::Journal(e)))?;
        if !matches {
            return Err(TreeStartError::Target(TreeFailure::InvalidManifest));
        }
    }
    preflight(source, manifest, cancel)?;
    if cancel.load(Ordering::Acquire) {
        return Err(TreeStartError::Target(TreeFailure::Cancelled));
    }
    // Validate the native staging context before creating any directory.
    adapter(target, target.parent, key(target, 0)).map_err(TreeStartError::Target)?;
    if cancel.load(Ordering::Acquire) {
        return Err(TreeStartError::Target(TreeFailure::Cancelled));
    }
    let roots = check_roots(source, target, local).map_err(TreeStartError::Target)?;
    if let Some(journal) = journal.as_deref_mut() {
        #[cfg(any(target_os = "macos", windows))]
        let marker = session
            .map(|session| session.marker_for(target.staging))
            .transpose()
            .map_err(|e| TreeStartError::Target(TreeFailure::Session(e)))?;
        #[cfg(target_os = "linux")]
        let marker = None;
        match marker {
            Some(marker) => journal.begin_bound_root_with_marker(roots, Some(marker)),
            None => journal.begin_bound_root(roots),
        }
        .map_err(|e| TreeStartError::Target(TreeFailure::Journal(e)))?;
    }
    let root = target
        .parent
        .create_child(folder)
        .map_err(|e| TreeStartError::Target(TreeFailure::Directory(e)))?;
    if let Some(journal) = journal.as_deref_mut() {
        let handle = root
            .try_clone_handle()
            .map_err(|e| TreeStartError::Target(TreeFailure::Directory(e)))?;
        let created = directory_evidence(&handle)
            .map_err(|e| TreeStartError::Target(TreeFailure::Root(e)))?;
        journal
            .record_bound_root(roots, created)
            .map_err(|e| TreeStartError::Target(TreeFailure::Journal(e)))?;
    }
    let mut stack = vec![(PathBuf::new(), root, 0usize)];
    let mut report = TreeReport {
        completed: Vec::with_capacity(manifest.entries().len()),
        completed_bytes: 0,
        stopped: None,
    };
    for (index, entry) in manifest.entries().iter().enumerate() {
        let result = (|| {
            if cancel.load(Ordering::Acquire) {
                return Err(TreeFailure::Cancelled);
            }
            let path = entry.path.as_path();
            let parent_path = path.parent().ok_or(TreeFailure::InvalidManifest)?;
            // Retain only the active ancestor chain, not one handle per entry.
            while stack.last().is_some_and(|(p, _, _)| p != parent_path) {
                stack.pop();
            }
            let (_, parent, parent_index) = stack.last().ok_or(TreeFailure::InvalidManifest)?;
            let name = path
                .file_name()
                .and_then(|v| v.to_str())
                .ok_or(TreeFailure::InvalidManifest)?;
            let name = DestinationName::new(name).map_err(|_| TreeFailure::InvalidManifest)?;
            if let Some(journal) = journal.as_deref_mut() {
                journal.begin(index).map_err(TreeFailure::Journal)?;
            }
            match entry.kind {
                ManifestKind::Directory => {
                    let child = parent.create_child(&name).map_err(TreeFailure::Directory)?;
                    stack.push((path.to_path_buf(), child, index + 1));
                    Ok(Completion::Directory)
                }
                ManifestKind::File { bytes } => {
                    let parent_key = key(target, *parent_index);
                    let destination = adapter(target, parent, parent_key.clone())?;
                    let item = CopyItem {
                        source: entry.path.clone(),
                        destination: name,
                        expected_bytes: bytes,
                        expected_sha256: None,
                    };
                    let batch =
                        CopyBatch::new(vec![item.clone()], bytes).map_err(TreeFailure::Plan)?;
                    if let Some(journal) = journal.as_deref_mut() {
                        let handle = parent.try_clone_handle().map_err(TreeFailure::Directory)?;
                        let parent_id = directory_evidence(&handle).map_err(TreeFailure::Root)?;
                        return copy_one(
                            source,
                            &destination,
                            &parent_key,
                            &item,
                            cancel,
                            Some((journal, index, parent_id)),
                        )
                        .map(Completion::File)
                        .map_err(TreeFailure::Copy);
                    }
                    let mut result =
                        execute_batch(source, &destination, &parent_key, &batch, cancel);
                    if let Some(stopped) = result.stopped {
                        return Err(TreeFailure::Copy(stopped.failure));
                    }
                    result
                        .completed
                        .pop()
                        .map(Completion::File)
                        .ok_or(TreeFailure::InvalidManifest)
                }
            }
        })();
        match result {
            Ok(completion) => {
                if let Some(journal) = journal.as_deref_mut() {
                    let recorded = match &completion {
                        Completion::Directory => journal.record_directory(index),
                        Completion::File(receipt) => journal.record_verified(index, receipt),
                    };
                    if let Err(error) = recorded {
                        report.stopped = Some(TreeStop {
                            index,
                            failure: TreeFailure::Journal(error),
                        });
                        break;
                    }
                }
                if let Completion::File(receipt) = completion {
                    report.completed_bytes += receipt.transfer().bytes;
                }
                report.completed.push(completion);
            }
            Err(failure) => {
                report.stopped = Some(TreeStop { index, failure });
                break;
            }
        }
    }
    Ok(report)
}
