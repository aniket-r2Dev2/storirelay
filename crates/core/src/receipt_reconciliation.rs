//! Read-only observation and bounded audit of historical published receipts.
//! Never adopts uncertain files, modifies checkpoints, or authorizes recovery.

use crate::journal::{
    Checkpoint, CheckpointState, Journal, JournalError, RootEvidence, StageBinding,
};
use crate::local_copy::LocalSource;
use crate::local_manifest::LocalManifest;
use crate::manifest::{ManifestEntry, ManifestKind};
use crate::provider_io::{CommitEvidence, DestinationName, ProviderError};
use crate::published::{PublicationError, verify_reader};
use crate::recovery_roots::{RecoveryRootError, RecoveryRoots, inspect_reviewed_recovery_roots};
use crate::relative_path::RelativeFilePath;
use crate::root_identity::{RootError, directory_evidence, open_child_directory};
use crate::transfer::TransferReceipt;
use std::sync::atomic::{AtomicBool, Ordering};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReceiptObservation {
    /// Observed the recorded native stage identity and exact receipt bytes.
    /// Not proof of identity continuity, source revision, or remote durability.
    Match,
    /// No verified file receipt. No published file is opened.
    NotVerified,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReceiptInspectionError {
    Roots(RecoveryRootError),
    Journal(JournalError),
    Root(RootError),
    InvalidEntry,
    BudgetExceeded,
    JournalChanged,
    Cancelled,
    IdentityMismatch,
    Open(ProviderError),
    Content(PublicationError),
}

/// Inspect a single reviewed file entry with a caller-supplied byte budget.
/// Requires exclusive job ownership and stable, trusted local namespaces.
/// Revalidates reviewed roots, opens the recorded parent by native relative
/// components, and checks identity and exact length/SHA-256 on the same
/// opened file. Does not inspect private stage remnants or update state.
/// Even matching identity and bytes are only point-in-time observations.
pub fn inspect_published_receipt(
    journal: &Journal,
    folder: &DestinationName,
    roots: &RecoveryRoots<'_>,
    reviewed: &LocalManifest,
    index: usize,
    max_bytes: u64,
    cancel: &AtomicBool,
) -> Result<ReceiptObservation, ReceiptInspectionError> {
    use ReceiptInspectionError as Error;
    if cancel.load(Ordering::Acquire) {
        return Err(Error::Cancelled);
    }
    inspect_reviewed_recovery_roots(journal, folder, roots, reviewed).map_err(Error::Roots)?;
    let entries = reviewed.manifest().entries();
    let entry = entries.get(index).ok_or(Error::InvalidEntry)?;
    let checkpoints = journal.checkpoints().map_err(Error::Journal)?;
    let checkpoint = checkpoints.get(index).ok_or(Error::InvalidEntry)?;
    if checkpoint.state != CheckpointState::LocalVerified {
        return Ok(ReceiptObservation::NotVerified);
    }
    let ManifestKind::File { bytes } = checkpoint.kind else {
        return Err(Error::InvalidEntry);
    };
    if entry.kind != checkpoint.kind {
        return Err(Error::InvalidEntry);
    }
    if bytes > max_bytes {
        return Err(Error::BudgetExceeded);
    }
    let binding = journal
        .stage_bindings()
        .map_err(Error::Journal)?
        .into_iter()
        .find(|binding| binding.index == index)
        .ok_or(Error::InvalidEntry)?;
    let evidence = journal
        .root_evidence()
        .map_err(Error::Journal)?
        .ok_or(Error::InvalidEntry)?;
    inspect_bound_receipt(folder, roots, entry, checkpoint, &binding, evidence, cancel)?;
    inspect_reviewed_recovery_roots(journal, folder, roots, reviewed).map_err(Error::Roots)?;
    if cancel.load(Ordering::Acquire) {
        return Err(Error::Cancelled);
    }
    Ok(ReceiptObservation::Match)
}

/// Inspect one historical association without rereading the full journal.
pub(crate) fn inspect_bound_receipt(
    folder: &DestinationName,
    roots: &RecoveryRoots<'_>,
    entry: &ManifestEntry,
    checkpoint: &Checkpoint,
    binding: &StageBinding,
    evidence: RootEvidence,
    cancel: &AtomicBool,
) -> Result<(), ReceiptInspectionError> {
    use ReceiptInspectionError as Error;
    if cancel.load(Ordering::Acquire) {
        return Err(Error::Cancelled);
    }
    let ManifestKind::File { bytes } = checkpoint.kind else {
        return Err(Error::InvalidEntry);
    };
    if checkpoint.state != CheckpointState::LocalVerified
        || entry.kind != checkpoint.kind
        || checkpoint.index != binding.index
    {
        return Err(Error::InvalidEntry);
    }
    let sha256 = checkpoint.checksum.ok_or(Error::InvalidEntry)?;
    let parts: Vec<&str> = entry
        .path
        .as_path()
        .iter()
        .map(|part| part.to_str().ok_or(Error::InvalidEntry))
        .collect::<Result<_, _>>()?;
    let (name, directories) = parts.split_last().ok_or(Error::InvalidEntry)?;
    let open_parent = || {
        let mut parent =
            open_child_directory(roots.destination_parent.handle, folder).map_err(Error::Root)?;
        if Some(directory_evidence(&parent).map_err(Error::Root)?) != evidence.created {
            return Err(Error::IdentityMismatch);
        }
        for component in directories {
            if cancel.load(Ordering::Acquire) {
                return Err(Error::Cancelled);
            }
            let name = DestinationName::new(*component).map_err(Error::Open)?;
            parent = open_child_directory(&parent, &name).map_err(Error::Root)?;
        }
        if directory_evidence(&parent).map_err(Error::Root)? != binding.destination_parent {
            return Err(Error::IdentityMismatch);
        }
        Ok(parent)
    };
    let parent = open_parent()?;
    let path = RelativeFilePath::new(&[*name]).map_err(Error::Open)?;
    let local = LocalSource::from_directory(
        parent
            .try_clone()
            .map_err(|_| Error::Root(RootError::Unavailable))?,
    )
    .map_err(Error::Open)?;
    let mut reader = local.open_checked(&path).map_err(Error::Open)?;
    if reader.published_identity(&parent).map_err(Error::Root)? != binding.stage.file() {
        return Err(Error::IdentityMismatch);
    }
    if reader.expected_bytes() != bytes {
        return Err(Error::Content(PublicationError::SizeMismatch));
    }
    let receipt = TransferReceipt {
        bytes,
        sha256,
        expected_size_matched: true,
        expected_checksum_matched: false,
        evidence: CommitEvidence::LocalOnly,
    };
    verify_reader(&mut reader, &receipt, cancel).map_err(Error::Content)?;
    if reader.published_identity(&parent).map_err(Error::Root)? != binding.stage.file() {
        return Err(Error::IdentityMismatch);
    }
    // Reopen the name while retaining the first handle, then recheck roots.
    let rechecked_parent = open_parent()?;
    let rechecked = LocalSource::from_directory(rechecked_parent).map_err(Error::Open)?;
    let reopened = rechecked.open_checked(&path).map_err(Error::Open)?;
    if reopened.published_identity(&parent).map_err(Error::Root)? != binding.stage.file() {
        return Err(Error::IdentityMismatch);
    }
    if cancel.load(Ordering::Acquire) {
        return Err(Error::Cancelled);
    }
    Ok(())
}

/// Limits for one complete advisory audit. The byte budget counts the sum
/// of recorded lengths of verified files, not metadata I/O or EOF probes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReceiptAuditLimits {
    pub max_entries: usize,
    pub max_bytes: u64,
}

/// Summary of a completed audit, not a certification of the entire tree.
/// Directories and unresolved entries are counted, never adopted or opened.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReceiptAudit {
    pub matched_files: usize,
    pub matched_bytes: u64,
    pub skipped_entries: usize,
}

/// A failed audit returns the first failing manifest index, when applicable.
/// No successful whole-job report is returned for a partial observation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReceiptAuditError {
    pub index: Option<usize>,
    pub failure: ReceiptInspectionError,
}

impl From<ReceiptInspectionError> for ReceiptAuditError {
    fn from(failure: ReceiptInspectionError) -> Self {
        Self {
            index: None,
            failure,
        }
    }
}

/// Audit all LocalVerified file receipts in manifest order. Preflight the
/// entire entry and recorded-byte budget before opening any published file.
/// Load checkpoint and stage records once; use native handle-relative
/// inspection for each verified entry. Recheck journal evidence and roots
/// before reporting success. Requires exclusive job ownership and a trusted
/// quiescent namespace throughout; this is not a filesystem or DB snapshot.
/// No retry, checkpoint transition, stage inspection or recovery authority.
pub fn audit_published_receipts(
    journal: &Journal,
    folder: &DestinationName,
    roots: &RecoveryRoots<'_>,
    reviewed: &LocalManifest,
    limits: ReceiptAuditLimits,
    cancel: &AtomicBool,
) -> Result<ReceiptAudit, ReceiptAuditError> {
    use ReceiptInspectionError as Error;
    let check_cancel = || {
        if cancel.load(Ordering::Acquire) {
            Err(Error::Cancelled)
        } else {
            Ok(())
        }
    };
    check_cancel()?;
    let entries = reviewed.manifest().entries();
    if entries.len() > limits.max_entries {
        return Err(Error::BudgetExceeded.into());
    }
    inspect_reviewed_recovery_roots(journal, folder, roots, reviewed).map_err(Error::Roots)?;
    let checkpoints = journal.checkpoints().map_err(Error::Journal)?;
    let bindings = journal.stage_bindings().map_err(Error::Journal)?;
    let evidence = journal
        .root_evidence()
        .map_err(Error::Journal)?
        .ok_or(Error::InvalidEntry)?;
    let marker = journal.session_marker().map_err(Error::Journal)?;
    if checkpoints.len() != entries.len() {
        return Err(Error::InvalidEntry.into());
    }
    let mut report = ReceiptAudit {
        matched_files: 0,
        matched_bytes: 0,
        skipped_entries: 0,
    };
    for (entry, checkpoint) in entries.iter().zip(&checkpoints) {
        check_cancel()?;
        if entry.kind != checkpoint.kind {
            return Err(Error::InvalidEntry.into());
        }
        if checkpoint.state == CheckpointState::LocalVerified {
            let ManifestKind::File { bytes } = checkpoint.kind else {
                return Err(Error::InvalidEntry.into());
            };
            report.matched_bytes = report
                .matched_bytes
                .checked_add(bytes)
                .filter(|&total| total <= limits.max_bytes)
                .ok_or(Error::BudgetExceeded)?;
            report.matched_files += 1;
        } else {
            report.skipped_entries += 1;
        }
    }
    for (entry, checkpoint) in entries.iter().zip(&checkpoints) {
        check_cancel()?;
        if checkpoint.state != CheckpointState::LocalVerified {
            continue;
        }
        let at = |failure| ReceiptAuditError {
            index: Some(checkpoint.index),
            failure,
        };
        let binding = bindings
            .binary_search_by_key(&checkpoint.index, |binding| binding.index)
            .map(|index| &bindings[index])
            .map_err(|_| at(Error::InvalidEntry))?;
        inspect_bound_receipt(folder, roots, entry, checkpoint, binding, evidence, cancel)
            .map_err(at)?;
    }
    inspect_reviewed_recovery_roots(journal, folder, roots, reviewed).map_err(Error::Roots)?;
    if journal.checkpoints().map_err(Error::Journal)? != checkpoints
        || journal.stage_bindings().map_err(Error::Journal)? != bindings
        || journal.root_evidence().map_err(Error::Journal)? != Some(evidence)
        || journal.session_marker().map_err(Error::Journal)? != marker
    {
        return Err(Error::JournalChanged.into());
    }
    check_cancel()?;
    Ok(report)
}
