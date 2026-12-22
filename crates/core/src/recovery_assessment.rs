//! Fresh, combined advisory recovery observations, never recovery authorization.

use crate::destination_namespace::{
    MAX_NAMESPACE_DIRECTORIES, MAX_NAMESPACE_ENTRIES, NamespaceDirectoryState, NamespaceError,
    NamespaceLimits, NamespaceObservation, NamespaceReport, inspect_destination_namespace,
};
use crate::interrupted_report::{
    InspectionError, InspectionLimits, InterruptedReport, MAX_RECEIPT_CHECKS, PublishedObservation,
    inspect_interrupted_migration,
};
use crate::journal::{CheckpointState, Journal, JournalError};
use crate::local_manifest::LocalManifest;
use crate::provider_io::DestinationName;
use crate::recovery_review::{ReviewError, ReviewReason, assess_recovery_review};
use crate::recovery_roots::{RecoveryRootError, RecoveryRoots, inspect_reviewed_recovery_roots};
use crate::source_reconciliation::{
    MAX_SOURCE_CHECKS, SourceInspectionError, SourceInspectionLimits, SourceInspectionReport,
    SourceObservation, inspect_source_receipts,
};
#[cfg(any(target_os = "macos", windows))]
use crate::staging_recovery::{BoundLeaseError, BoundStagingLease, MAX_INVENTORY_ENTRIES};
use std::sync::atomic::{AtomicBool, Ordering};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RecoveryAssessmentLimits {
    pub published: InspectionLimits,
    pub source: SourceInspectionLimits,
    pub namespace: NamespaceLimits,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AssessmentReason {
    Interrupted(ReviewReason),
    SourceDeferred,
    SourceMismatchOrUnavailable,
    DestinationNameMissing,
    DestinationWrongKind,
    DestinationUnsupported,
    DestinationUnavailable,
    DestinationParentNotScanned,
    UnverifiedDestinationPresent,
    EquivalentDestinationNames { count: usize },
    DirectoryNotScanned,
    UnexpectedDestinationNames { count: usize },
    UnassociatedStagingNames { count: usize },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AssessmentFinding {
    /// None denotes a root-level namespace or staging finding.
    pub index: Option<usize>,
    pub reason: AssessmentReason,
}

#[derive(Debug, PartialEq, Eq)]
pub struct RecoveryAssessment {
    pub interrupted: InterruptedReport,
    pub source: SourceInspectionReport,
    pub namespace: NamespaceReport,
    /// Root-level findings first, then manifest ordinal. Multiple findings
    /// for a single entry are retained, including historical uncertainty.
    pub findings: Vec<AssessmentFinding>,
    /// Both receipt comparisons matched. This does not attest exact spelling,
    /// original object identity, durable revisions, or future immutability.
    pub matching_file_pairs: usize,
    /// Sum of the two content-read reservations (including failed attempts).
    pub reserved_read_bytes: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecoveryAssessmentError {
    InvalidLimits,
    Cancelled,
    Changed,
    Roots(RecoveryRootError),
    Journal(JournalError),
    Published(InspectionError),
    Source(SourceInspectionError),
    Namespace(NamespaceError),
    Review(ReviewError),
    #[cfg(any(target_os = "macos", windows))]
    Lease(BoundLeaseError),
}

fn check_cancel(cancel: &AtomicBool) -> Result<(), RecoveryAssessmentError> {
    if cancel.load(Ordering::Acquire) {
        Err(RecoveryAssessmentError::Cancelled)
    } else {
        Ok(())
    }
}

fn validate_limits(
    limits: RecoveryAssessmentLimits,
    entries: usize,
) -> Result<(), RecoveryAssessmentError> {
    use RecoveryAssessmentError::InvalidLimits;
    if limits.published.receipt_checks > MAX_RECEIPT_CHECKS
        || limits.published.receipt_start_index > entries
        || limits.source.max_checks > MAX_SOURCE_CHECKS
        || limits.source.start_index > entries
        || limits.namespace.max_directories == 0
        || limits.namespace.max_directories > MAX_NAMESPACE_DIRECTORIES
        || limits.namespace.max_entries > MAX_NAMESPACE_ENTRIES
        || limits
            .published
            .read_bytes
            .checked_add(limits.source.read_bytes)
            .is_none()
    {
        return Err(InvalidLimits);
    }
    #[cfg(any(target_os = "macos", windows))]
    if limits.published.staging_entries == 0
        || limits.published.staging_entries > MAX_INVENTORY_ENTRIES
    {
        return Err(InvalidLimits);
    }
    Ok(())
}

fn collect_findings(
    interrupted: &InterruptedReport,
    source: &SourceInspectionReport,
    namespace: &NamespaceReport,
    cancel: &AtomicBool,
) -> Result<(Vec<AssessmentFinding>, usize), RecoveryAssessmentError> {
    use AssessmentReason as Reason;
    use NamespaceObservation as Observation;
    let review = assess_recovery_review(interrupted).map_err(RecoveryAssessmentError::Review)?;
    let mut findings: Vec<_> = review
        .findings
        .into_iter()
        .map(|finding| AssessmentFinding {
            index: Some(finding.index),
            reason: Reason::Interrupted(finding.reason),
        })
        .collect();
    let mut add = |index, reason| findings.push(AssessmentFinding { index, reason });
    if let Some(count) = review
        .unassociated_staging_entries
        .filter(|count| *count > 0)
    {
        add(None, Reason::UnassociatedStagingNames { count });
    }
    let mut matching_file_pairs = 0;
    for ((published, source), destination) in interrupted
        .entries
        .iter()
        .zip(&source.entries)
        .zip(&namespace.entries)
    {
        check_cancel(cancel)?;
        let checkpoint = published.checkpoint;
        let index = Some(checkpoint.index);
        match source.source {
            SourceObservation::Deferred => add(index, Reason::SourceDeferred),
            SourceObservation::MismatchOrUnavailable(_) => {
                add(index, Reason::SourceMismatchOrUnavailable);
            }
            SourceObservation::Match if published.published == PublishedObservation::Match => {
                matching_file_pairs += 1;
            }
            _ => {}
        }
        let recorded = matches!(
            checkpoint.state,
            CheckpointState::LocalVerified | CheckpointState::DirectoryRecorded
        );
        let namespace_reason = match destination.observation {
            Observation::Missing if recorded => Some(Reason::DestinationNameMissing),
            Observation::WrongKind => Some(Reason::DestinationWrongKind),
            Observation::Unsupported => Some(Reason::DestinationUnsupported),
            Observation::Unavailable => Some(Reason::DestinationUnavailable),
            Observation::ParentNotScanned => Some(Reason::DestinationParentNotScanned),
            Observation::FilePresent | Observation::DirectoryPresent if !recorded => {
                Some(Reason::UnverifiedDestinationPresent)
            }
            _ => None,
        };
        if let Some(reason) = namespace_reason {
            add(index, reason);
        }
        if destination.equivalent_names > 0 {
            add(
                index,
                Reason::EquivalentDestinationNames {
                    count: destination.equivalent_names,
                },
            );
        }
    }
    for directory in &namespace.directories {
        check_cancel(cancel)?;
        if !matches!(
            directory.state,
            NamespaceDirectoryState::Scanned | NamespaceDirectoryState::NotRecorded
        ) {
            add(directory.parent_index, Reason::DirectoryNotScanned);
        }
        if directory.unexpected_names > 0 {
            add(
                directory.parent_index,
                Reason::UnexpectedDestinationNames {
                    count: directory.unexpected_names,
                },
            );
        }
    }
    findings.sort_by_key(|finding| finding.index);
    check_cancel(cancel)?;
    Ok((findings, matching_file_pairs))
}

/// Compose fresh namespace, published/staging and source inspections in one
/// invocation; never accept caller-supplied reports. The caller retains
/// exclusive job ownership, authorized pinned roots and trusted quiescent
/// namespaces, and on named-stage platforms the matching marker lease.
/// The content reservation ceilings are independent; their sum must fit u64.
/// Namespace budget failures abort before any receipt content is inspected.
/// All constituent rows must agree with the initial checkpoint snapshot;
/// root, marker, checkpoint and stage bindings must still match at completion.
/// These are sequential observations, not an atomic filesystem snapshot.
/// Even no findings cannot prove durable root/directory/source identity,
/// provider persistence, exclusive ownership after restart, or authorize
/// adoption, retry, resume or cleanup. Nothing here mutates a journal or file.
pub fn inspect_recovery_assessment(
    journal: &Journal,
    folder: &DestinationName,
    roots: &RecoveryRoots<'_>,
    reviewed: &LocalManifest,
    limits: RecoveryAssessmentLimits,
    cancel: &AtomicBool,
    #[cfg(any(target_os = "macos", windows))] lease: &BoundStagingLease,
) -> Result<RecoveryAssessment, RecoveryAssessmentError> {
    use RecoveryAssessmentError as Error;
    validate_limits(limits, reviewed.manifest().entries().len())?;
    check_cancel(cancel)?;
    inspect_reviewed_recovery_roots(journal, folder, roots, reviewed).map_err(Error::Roots)?;
    #[cfg(any(target_os = "macos", windows))]
    lease.recheck(journal).map_err(Error::Lease)?;
    let evidence = journal
        .root_evidence()
        .map_err(Error::Journal)?
        .ok_or(Error::Changed)?;
    let marker = journal.session_marker().map_err(Error::Journal)?;
    let checkpoints = journal.checkpoints().map_err(Error::Journal)?;
    let bindings = journal.stage_bindings().map_err(Error::Journal)?;

    let namespace = inspect_destination_namespace(
        journal,
        folder,
        roots,
        reviewed,
        limits.namespace,
        cancel,
    )
    .map_err(|error| match error {
        NamespaceError::Cancelled => Error::Cancelled,
        NamespaceError::Changed => Error::Changed,
        other => Error::Namespace(other),
    })?;
    let interrupted = inspect_interrupted_migration(
        journal,
        folder,
        roots,
        reviewed,
        limits.published,
        cancel,
        #[cfg(any(target_os = "macos", windows))]
        lease,
    )
    .map_err(|error| match error {
        InspectionError::Cancelled => Error::Cancelled,
        InspectionError::Changed => Error::Changed,
        other => Error::Published(other),
    })?;
    let source = inspect_source_receipts(journal, folder, roots, reviewed, limits.source, cancel)
        .map_err(|error| match error {
            SourceInspectionError::Cancelled => Error::Cancelled,
            SourceInspectionError::Changed => Error::Changed,
            other => Error::Source(other),
        })?;
    if !interrupted
        .entries
        .iter()
        .map(|row| row.checkpoint)
        .eq(checkpoints.iter().copied())
        || !source
            .entries
            .iter()
            .map(|row| row.checkpoint)
            .eq(checkpoints.iter().copied())
        || !namespace
            .entries
            .iter()
            .map(|row| row.checkpoint)
            .eq(checkpoints.iter().copied())
    {
        return Err(Error::Changed);
    }
    let reserved_read_bytes = interrupted
        .reserved_read_bytes
        .checked_add(source.reserved_read_bytes)
        .ok_or(Error::Changed)?;
    let (findings, matching_file_pairs) =
        collect_findings(&interrupted, &source, &namespace, cancel)?;

    inspect_reviewed_recovery_roots(journal, folder, roots, reviewed).map_err(Error::Roots)?;
    #[cfg(any(target_os = "macos", windows))]
    lease.recheck(journal).map_err(Error::Lease)?;
    if journal.root_evidence().map_err(Error::Journal)? != Some(evidence)
        || journal.session_marker().map_err(Error::Journal)? != marker
        || journal.checkpoints().map_err(Error::Journal)? != checkpoints
        || journal.stage_bindings().map_err(Error::Journal)? != bindings
    {
        return Err(Error::Changed);
    }
    check_cancel(cancel)?;
    Ok(RecoveryAssessment {
        interrupted,
        source,
        namespace,
        findings,
        matching_file_pairs,
        reserved_read_bytes,
    })
}
