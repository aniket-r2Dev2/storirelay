//! Bounded advisory observations of an interrupted local migration.
//! No recovery eligibility decision or mutation is made.

use crate::journal::{Checkpoint, CheckpointState, Journal, JournalError};
use crate::local_manifest::LocalManifest;
use crate::manifest::ManifestKind;
use crate::provider_io::DestinationName;
use crate::published::PublicationError;
use crate::receipt_reconciliation::{ReceiptInspectionError, inspect_bound_receipt};
use crate::recovery_roots::{RecoveryRootError, RecoveryRoots, inspect_reviewed_recovery_roots};
#[cfg(any(target_os = "macos", windows))]
use crate::staging_recovery::{BoundStagingLease, RemnantInspectionError, RemnantObservation};
use std::sync::atomic::{AtomicBool, Ordering};

/// Bound repeated receipt inspections even when receipts describe empty files.
pub const MAX_RECEIPT_CHECKS: usize = 128;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InspectionLimits {
    /// Only verified receipts at or after this manifest ordinal are attempted.
    pub receipt_start_index: usize,
    pub receipt_checks: usize,
    /// Shared reservation budget: expected bytes plus one EOF/overflow probe
    /// per attempted receipt, charged even if the attempt fails early.
    pub read_bytes: u64,
    #[cfg(any(target_os = "macos", windows))]
    pub staging_entries: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PublishedObservation {
    /// Pending, started, reconciliation-needed or directory checkpoint.
    NotVerified,
    /// Verified receipt was outside the requested inspection window or budget.
    Deferred,
    Match,
    /// Failure to observe the recorded identity/content, not a recovery decision.
    MismatchOrUnavailable(ReceiptInspectionError),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StageObservation {
    NoAssociation,
    /// Linux unnamed stage: no recoverable private filename to inspect.
    Unnamed,
    #[cfg(any(target_os = "macos", windows))]
    Named(RemnantObservation),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EntryInspection {
    pub checkpoint: Checkpoint,
    pub published: PublishedObservation,
    pub stage: StageObservation,
}

#[derive(Debug, PartialEq, Eq)]
pub struct InterruptedReport {
    /// Manifest order; no entry is omitted by receipt budgets.
    pub entries: Vec<EntryInspection>,
    pub attempted_receipts: usize,
    pub reserved_read_bytes: u64,
    /// None on Linux, where staging is unnamed.
    pub unassociated_staging_entries: Option<usize>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InspectionError {
    InvalidLimits,
    Cancelled,
    Changed,
    Journal(JournalError),
    Roots(RecoveryRootError),
    #[cfg(any(target_os = "macos", windows))]
    Remnants(RemnantInspectionError),
}

/// Requires a created native-bound root, freshly reviewed mapping, exclusive
/// job ownership and stable trusted local namespaces. On named-stage platforms
/// the matching marker lease must be held throughout. Root or journal failures
/// abort the report; individual destination file failures remain observations.
/// Pending and uncertain entries are never opened as published files. Directory
/// checkpoints are historical only. A report is not proof of completeness,
/// continuity, remote durability or permission to resume/delete/adopt anything.
pub fn inspect_interrupted_migration(
    journal: &Journal,
    folder: &DestinationName,
    roots: &RecoveryRoots<'_>,
    reviewed: &LocalManifest,
    limits: InspectionLimits,
    cancel: &AtomicBool,
    #[cfg(any(target_os = "macos", windows))] lease: &BoundStagingLease,
) -> Result<InterruptedReport, InspectionError> {
    use InspectionError as Error;
    let check_cancel = || {
        if cancel.load(Ordering::Acquire) {
            Err(Error::Cancelled)
        } else {
            Ok(())
        }
    };
    if limits.receipt_checks > MAX_RECEIPT_CHECKS
        || limits.receipt_start_index > reviewed.manifest().entries().len()
    {
        return Err(Error::InvalidLimits);
    }
    check_cancel()?;
    inspect_reviewed_recovery_roots(journal, folder, roots, reviewed).map_err(Error::Roots)?;
    let root = journal
        .root_evidence()
        .map_err(Error::Journal)?
        .ok_or(Error::Changed)?;
    let marker = journal.session_marker().map_err(Error::Journal)?;
    let checkpoints = journal.checkpoints().map_err(Error::Journal)?;
    let bindings = journal.stage_bindings().map_err(Error::Journal)?;
    let entries = reviewed.manifest().entries();
    if checkpoints.len() != entries.len()
        || checkpoints
            .iter()
            .zip(entries)
            .any(|(checkpoint, entry)| checkpoint.kind != entry.kind)
    {
        return Err(Error::Changed);
    }
    let mut report = InterruptedReport {
        entries: checkpoints
            .iter()
            .map(|checkpoint| EntryInspection {
                checkpoint: *checkpoint,
                published: if checkpoint.state == CheckpointState::LocalVerified {
                    PublishedObservation::Deferred
                } else {
                    PublishedObservation::NotVerified
                },
                stage: StageObservation::NoAssociation,
            })
            .collect(),
        attempted_receipts: 0,
        reserved_read_bytes: 0,
        unassociated_staging_entries: None,
    };
    #[cfg(target_os = "linux")]
    for binding in &bindings {
        if binding.stage.name().is_some() {
            return Err(Error::Changed);
        }
        report
            .entries
            .get_mut(binding.index)
            .ok_or(Error::Changed)?
            .stage = StageObservation::Unnamed;
    }
    #[cfg(any(target_os = "macos", windows))]
    {
        let remnants = lease
            .inspect_remnants(journal, limits.staging_entries, cancel)
            .map_err(|error| match error {
                RemnantInspectionError::Cancelled => Error::Cancelled,
                other => Error::Remnants(other),
            })?;
        if remnants.entries.len() != bindings.len() {
            return Err(Error::Changed);
        }
        report.unassociated_staging_entries = Some(remnants.unassociated_entries);
        for (remnant, binding) in remnants.entries.iter().zip(&bindings) {
            let entry = report
                .entries
                .get_mut(remnant.index)
                .ok_or(Error::Changed)?;
            if binding.index != remnant.index || entry.checkpoint.state != remnant.checkpoint {
                return Err(Error::Changed);
            }
            entry.stage = StageObservation::Named(remnant.observation);
        }
    }
    let mut remaining = limits.read_bytes;
    for entry in &mut report.entries {
        check_cancel()?;
        let checkpoint = entry.checkpoint;
        if checkpoint.state != CheckpointState::LocalVerified
            || checkpoint.index < limits.receipt_start_index
            || report.attempted_receipts == limits.receipt_checks
        {
            continue;
        }
        let ManifestKind::File { bytes } = checkpoint.kind else {
            return Err(Error::Changed);
        };
        let reservation = bytes.checked_add(1).ok_or(Error::Changed)?;
        if reservation > remaining {
            continue;
        }
        remaining -= reservation;
        report.attempted_receipts += 1;
        let binding = bindings
            .binary_search_by_key(&checkpoint.index, |binding| binding.index)
            .map(|index| &bindings[index])
            .map_err(|_| Error::Changed)?;
        let manifest_entry = entries.get(checkpoint.index).ok_or(Error::Changed)?;
        entry.published = match inspect_bound_receipt(
            folder,
            roots,
            manifest_entry,
            &checkpoint,
            binding,
            root,
            cancel,
        ) {
            Ok(()) => PublishedObservation::Match,
            Err(ReceiptInspectionError::Cancelled)
            | Err(ReceiptInspectionError::Content(PublicationError::Cancelled)) => {
                return Err(Error::Cancelled);
            }
            Err(ReceiptInspectionError::Roots(error)) => return Err(Error::Roots(error)),
            Err(ReceiptInspectionError::Journal(error)) => return Err(Error::Journal(error)),
            Err(
                ReceiptInspectionError::InvalidEntry
                | ReceiptInspectionError::BudgetExceeded
                | ReceiptInspectionError::JournalChanged,
            ) => {
                return Err(Error::Changed);
            }
            Err(error) => PublishedObservation::MismatchOrUnavailable(error),
        };
    }
    report.reserved_read_bytes = limits.read_bytes - remaining;
    check_cancel()?;
    inspect_reviewed_recovery_roots(journal, folder, roots, reviewed).map_err(Error::Roots)?;
    #[cfg(any(target_os = "macos", windows))]
    lease
        .recheck(journal)
        .map_err(|error| Error::Remnants(RemnantInspectionError::Lease(error)))?;
    if journal.root_evidence().map_err(Error::Journal)? != Some(root)
        || journal.session_marker().map_err(Error::Journal)? != marker
        || journal.checkpoints().map_err(Error::Journal)? != checkpoints
        || journal.stage_bindings().map_err(Error::Journal)? != bindings
    {
        return Err(Error::Changed);
    }
    check_cancel()?;
    Ok(report)
}
