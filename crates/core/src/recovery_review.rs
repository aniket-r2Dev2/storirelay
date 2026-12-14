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
            || (checkpoint.checksum.is_some()
                != (checkpoint.state == CheckpointState::LocalVerified))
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::interrupted_report::EntryInspection;
    use crate::journal::Checkpoint;
    use crate::published::PublicationError;
    use crate::receipt_reconciliation::ReceiptInspectionError;
    use crate::transfer::Sha256Digest;

    fn stage() -> StageObservation {
        #[cfg(target_os = "linux")]
        {
            StageObservation::Unnamed
        }
        #[cfg(any(target_os = "macos", windows))]
        {
            StageObservation::Named(RemnantObservation::NotObserved)
        }
    }

    fn row(index: usize, state: CheckpointState, kind: ManifestKind) -> EntryInspection {
        let verified = state == CheckpointState::LocalVerified;
        EntryInspection {
            checkpoint: Checkpoint {
                index,
                kind,
                state,
                checksum: verified.then(|| Sha256Digest::from_bytes([0; 32])),
            },
            published: if verified {
                PublishedObservation::Match
            } else {
                PublishedObservation::NotVerified
            },
            stage: if verified {
                stage()
            } else {
                StageObservation::NoAssociation
            },
        }
    }

    fn report(entries: Vec<EntryInspection>, attempts: usize, bytes: u64) -> InterruptedReport {
        InterruptedReport {
            entries,
            attempted_receipts: attempts,
            reserved_read_bytes: bytes,
            unassociated_staging_entries: if cfg!(target_os = "linux") {
                None
            } else {
                Some(0)
            },
        }
    }

    #[test]
    fn review_preserves_uninspected_and_interrupted_outcomes() {
        let file = ManifestKind::File { bytes: 3 };
        let input = report(
            vec![
                row(
                    0,
                    CheckpointState::DirectoryRecorded,
                    ManifestKind::Directory,
                ),
                row(1, CheckpointState::LocalVerified, file),
                row(2, CheckpointState::Started, file),
                row(3, CheckpointState::Pending, file),
            ],
            1,
            4,
        );
        let review = assess_recovery_review(&input).unwrap();
        assert_eq!(review.matching_published_receipts, 1);
        assert_eq!(
            review.findings,
            vec![
                ReviewFinding {
                    index: 0,
                    reason: ReviewReason::DirectoryNotVerified,
                },
                ReviewFinding {
                    index: 2,
                    reason: ReviewReason::InterruptedOutcomeUnknown,
                },
                ReviewFinding {
                    index: 2,
                    reason: ReviewReason::StageAssociationMissing,
                },
                ReviewFinding {
                    index: 3,
                    reason: ReviewReason::PendingNotInspected,
                },
            ]
        );
    }

    #[test]
    fn review_separates_deferred_receipts_and_failed_attempts() {
        let file = ManifestKind::File { bytes: 0 };
        let mut input = report(
            vec![
                row(0, CheckpointState::LocalVerified, file),
                row(1, CheckpointState::LocalVerified, file),
            ],
            1,
            1,
        );
        input.entries[0].published = PublishedObservation::Deferred;
        input.entries[1].published = PublishedObservation::MismatchOrUnavailable(
            ReceiptInspectionError::Content(PublicationError::ChecksumMismatch),
        );
        let review = assess_recovery_review(&input).unwrap();
        assert_eq!(review.matching_published_receipts, 0);
        assert_eq!(
            review.findings,
            vec![
                ReviewFinding {
                    index: 0,
                    reason: ReviewReason::ReceiptDeferred,
                },
                ReviewFinding {
                    index: 1,
                    reason: ReviewReason::ReceiptMismatchOrUnavailable,
                },
            ]
        );
        input.reserved_read_bytes = 0;
        assert_eq!(
            assess_recovery_review(&input),
            Err(ReviewError::InconsistentReport)
        );
    }

    #[test]
    fn review_rejects_inconsistent_ordinals_progress_and_receipt_evidence() {
        let file = ManifestKind::File { bytes: 1 };
        let mut input = report(vec![row(1, CheckpointState::Pending, file)], 0, 0);
        assert_eq!(
            assess_recovery_review(&input),
            Err(ReviewError::InconsistentReport)
        );
        input.entries = vec![
            row(0, CheckpointState::Started, file),
            row(1, CheckpointState::LocalVerified, file),
        ];
        input.attempted_receipts = 1;
        input.reserved_read_bytes = 2;
        assert_eq!(
            assess_recovery_review(&input),
            Err(ReviewError::InconsistentReport)
        );
        input.entries = vec![row(0, CheckpointState::LocalVerified, file)];
        input.entries[0].stage = StageObservation::NoAssociation;
        assert_eq!(
            assess_recovery_review(&input),
            Err(ReviewError::InconsistentReport)
        );
        input.entries[0].stage = stage();
        input.entries[0].checkpoint.checksum = None;
        assert_eq!(
            assess_recovery_review(&input),
            Err(ReviewError::InconsistentReport)
        );
    }

    #[cfg(any(target_os = "macos", windows))]
    #[test]
    fn review_retains_named_stage_anomalies_even_for_matching_receipts() {
        let file = ManifestKind::File { bytes: 3 };
        let mut input = report(
            vec![
                row(0, CheckpointState::LocalVerified, file),
                row(1, CheckpointState::LocalVerified, file),
                row(2, CheckpointState::LocalVerified, file),
                row(3, CheckpointState::NeedsReconciliation, file),
            ],
            3,
            12,
        );
        input.entries[0].stage =
            StageObservation::Named(RemnantObservation::IdentityMatch { bytes: 1 });
        input.entries[1].stage = StageObservation::Named(RemnantObservation::IdentityMismatch);
        input.entries[2].stage = StageObservation::Named(RemnantObservation::Ambiguous);
        input.entries[3].stage = StageObservation::Named(RemnantObservation::NotObserved);
        input.unassociated_staging_entries = Some(2);
        let review = assess_recovery_review(&input).unwrap();
        assert_eq!(review.matching_published_receipts, 3);
        assert_eq!(review.unassociated_staging_entries, Some(2));
        assert_eq!(
            review.findings.iter().map(|f| f.reason).collect::<Vec<_>>(),
            vec![
                ReviewReason::NamedStagePresent,
                ReviewReason::NamedStageMismatchOrUnavailable,
                ReviewReason::NamedStageAmbiguous,
                ReviewReason::InterruptedOutcomeUnknown,
                ReviewReason::NamedStageNotObserved,
            ]
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn review_unnamed_interrupted_stage_remains_uninspectable() {
        let mut entry = row(
            0,
            CheckpointState::NeedsReconciliation,
            ManifestKind::File { bytes: 1 },
        );
        entry.stage = StageObservation::Unnamed;
        let review = assess_recovery_review(&report(vec![entry], 0, 0)).unwrap();
        assert_eq!(
            review.findings.iter().map(|f| f.reason).collect::<Vec<_>>(),
            vec![
                ReviewReason::InterruptedOutcomeUnknown,
                ReviewReason::UnnamedStageNotInspectable,
            ]
        );
    }
}
