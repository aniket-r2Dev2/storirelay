//! Advisory triage of a completed inspection report. Never authorizes recovery.
//! Input observations may be stale or caller-constructed; no filesystem access.

use crate::interrupted_report::{
    InterruptedReport, MAX_RECEIPT_CHECKS, PublishedObservation, StageObservation,
};
use crate::journal::CheckpointState;
use crate::manifest::{MAX_MANIFEST_ENTRIES, ManifestKind};
#[cfg(any(target_os = "macos", windows))]
use crate::staging_recovery::RemnantObservation;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReviewReason {
    PendingNotInspected,
    InterruptedOutcomeUnknown,
    DirectoryNotVerified,
    ReceiptDeferred,
    ReceiptMismatchOrUnavailable,
    StageAssociationMissing,
    UnnamedStageNotInspectable,
    NamedStageNotObserved,
    NamedStagePresent,
    NamedStageMismatchOrUnavailable,
    NamedStageAmbiguous,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReviewFinding {
    pub index: usize,
    pub reason: ReviewReason,
}

/// Only prioritizes follow-up inspection and human review. Even an empty
/// findings list does not establish completeness, continuity, source revision,
/// cloud durability or permission to retry, resume, adopt or delete anything.
#[derive(Debug, PartialEq, Eq)]
pub struct RecoveryReview {
    pub findings: Vec<ReviewFinding>,
    pub matching_published_receipts: usize,
    pub unassociated_staging_entries: Option<usize>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReviewError {
    InconsistentReport,
}

/// Validate basic report structure and surface all unresolved observations.
/// Findings are ordered by manifest ordinal, with checkpoint/receipt reason
/// before staging reason. This is a pure diagnostic, not a trusted capability.
pub fn assess_recovery_review(report: &InterruptedReport) -> Result<RecoveryReview, ReviewError> {
    use ReviewError::InconsistentReport as Invalid;
    if report.entries.len() > MAX_MANIFEST_ENTRIES
        || report.attempted_receipts > MAX_RECEIPT_CHECKS
        || report.unassociated_staging_entries.is_some() == cfg!(target_os = "linux")
    {
        return Err(Invalid);
    }
    let mut review = RecoveryReview {
        findings: Vec::new(),
        matching_published_receipts: 0,
        unassociated_staging_entries: report.unassociated_staging_entries,
    };
    let mut attempts = 0usize;
    let mut reserved = 0u64;
    let mut blocked = false;
    for (index, row) in report.entries.iter().enumerate() {
        let checkpoint = row.checkpoint;
        if checkpoint.index != index
            || (blocked && checkpoint.state != CheckpointState::Pending)
            || (checkpoint.checksum.is_some() != (checkpoint.state == CheckpointState::LocalVerified))
        {
            return Err(Invalid);
        }
        let uncertain = matches!(
            checkpoint.state,
            CheckpointState::Started | CheckpointState::NeedsReconciliation
        );
        let mut add = |reason| review.findings.push(ReviewFinding { index, reason });
        match (checkpoint.state, checkpoint.kind, row.published) {
            (CheckpointState::Pending, _, PublishedObservation::NotVerified) => {
                add(ReviewReason::PendingNotInspected);
            }
            (
                CheckpointState::Started | CheckpointState::NeedsReconciliation,
                _,
                PublishedObservation::NotVerified,
            ) => add(ReviewReason::InterruptedOutcomeUnknown),
            (
                CheckpointState::DirectoryRecorded,
                ManifestKind::Directory,
                PublishedObservation::NotVerified,
            ) => add(ReviewReason::DirectoryNotVerified),
            (
                CheckpointState::LocalVerified,
                ManifestKind::File { .. },
                PublishedObservation::Deferred,
            ) => add(ReviewReason::ReceiptDeferred),
            (
                CheckpointState::LocalVerified,
                ManifestKind::File { bytes },
                PublishedObservation::Match | PublishedObservation::MismatchOrUnavailable(_),
            ) => {
                attempts += 1;
                reserved = reserved
                    .checked_add(bytes.checked_add(1).ok_or(Invalid)?)
                    .ok_or(Invalid)?;
                if row.published == PublishedObservation::Match {
                    review.matching_published_receipts += 1;
                } else {
                    add(ReviewReason::ReceiptMismatchOrUnavailable);
                }
            }
            _ => return Err(Invalid),
        }
        if !matches!(
            checkpoint.state,
            CheckpointState::DirectoryRecorded | CheckpointState::LocalVerified
        ) {
            blocked = true;
        }
        if (checkpoint.kind == ManifestKind::Directory
            || checkpoint.state == CheckpointState::Pending)
            && row.stage != StageObservation::NoAssociation
        {
            return Err(Invalid);
        }
        match row.stage {
            StageObservation::NoAssociation => {
                if checkpoint.state == CheckpointState::LocalVerified {
                    return Err(Invalid);
                }
                if uncertain && matches!(checkpoint.kind, ManifestKind::File { .. }) {
                    add(ReviewReason::StageAssociationMissing);
                }
            }
            StageObservation::Unnamed => {
                if !cfg!(target_os = "linux") {
                    return Err(Invalid);
                }
                if uncertain {
                    add(ReviewReason::UnnamedStageNotInspectable);
                }
            }
            #[cfg(any(target_os = "macos", windows))]
            StageObservation::Named(observation) => match observation {
                RemnantObservation::NotObserved if uncertain => {
                    add(ReviewReason::NamedStageNotObserved);
                }
                RemnantObservation::NotObserved => {}
                RemnantObservation::IdentityMatch { .. } => add(ReviewReason::NamedStagePresent),
                RemnantObservation::IdentityMismatch | RemnantObservation::Unclassified => {
                    add(ReviewReason::NamedStageMismatchOrUnavailable);
                }
                RemnantObservation::Ambiguous => add(ReviewReason::NamedStageAmbiguous),
            },
        }
    }
    if attempts != report.attempted_receipts || reserved != report.reserved_read_bytes {
        return Err(Invalid);
    }
    Ok(review)
}
