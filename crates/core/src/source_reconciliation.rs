//! Advisory source-content observations against historical local receipts.
//! Matching bytes are not durable source revisions or recovery authorization.

use crate::journal::{Checkpoint, CheckpointState, Journal, JournalError};
use crate::local_copy::LocalSource;
use crate::local_manifest::LocalManifest;
use crate::manifest::{ManifestEntry, ManifestKind};
use crate::provider_io::{CommitEvidence, DestinationName, ProviderError};
use crate::published::{PublicationError, verify_reader};
use crate::recovery_roots::{RecoveryRootError, RecoveryRoots, inspect_reviewed_recovery_roots};
use crate::root_identity::RootError;
use crate::transfer::TransferReceipt;
use std::sync::atomic::{AtomicBool, Ordering};

pub const MAX_SOURCE_CHECKS: usize = 128;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SourceInspectionLimits {
    /// Only verified receipts at or after this manifest ordinal are checked.
    pub start_index: usize,
    pub max_checks: usize,
    /// Expected bytes plus one EOF/overflow probe, including failed attempts.
    pub read_bytes: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SourceObservation {
    /// No historical verified file receipt; no source file was opened.
    NotVerified,
    /// A verified receipt was outside the requested window or budget.
    Deferred,
    /// Current observed source bytes match the historical receipt.
    Match,
    MismatchOrUnavailable(PublicationError),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SourceEntryInspection {
    pub checkpoint: Checkpoint,
    pub source: SourceObservation,
}

#[derive(Debug, PartialEq, Eq)]
pub struct SourceInspectionReport {
    pub entries: Vec<SourceEntryInspection>,
    pub attempted_checks: usize,
    pub reserved_read_bytes: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SourceInspectionError {
    InvalidLimits,
    Cancelled,
    Changed,
    Roots(RecoveryRootError),
    Journal(JournalError),
    Root(RootError),
    Source(ProviderError),
}

fn inspect_source(
    source: &LocalSource,
    entry: &ManifestEntry,
    receipt: &TransferReceipt,
    cancel: &AtomicBool,
) -> Result<(), PublicationError> {
    let mut reader = source
        .open_checked(&entry.path)
        .map_err(PublicationError::Open)?;
    if reader.expected_bytes() != receipt.bytes {
        return Err(PublicationError::SizeMismatch);
    }
    verify_reader(&mut reader, receipt, cancel)
}

/// Inspect current source content for historical LocalVerified file receipts.
/// Requires caller-authorized handles, a freshly reviewed local mapping,
/// exclusive job ownership and trusted, quiescent namespaces. No stage or
/// destination file content is read. Each attempt is bounded and failures
/// remain observations; root/journal failures and cancellation abort the report.
/// Matching bytes do not establish source identity continuity, durable revision,
/// destination contents or cloud persistence. No journal or file mutation,
/// eligibility decision, adoption, retry, cleanup or resume is performed.
pub fn inspect_source_receipts(
    journal: &Journal,
    folder: &DestinationName,
    roots: &RecoveryRoots<'_>,
    reviewed: &LocalManifest,
    limits: SourceInspectionLimits,
    cancel: &AtomicBool,
) -> Result<SourceInspectionReport, SourceInspectionError> {
    use SourceInspectionError as Error;
    let entries = reviewed.manifest().entries();
    if limits.max_checks > MAX_SOURCE_CHECKS || limits.start_index > entries.len() {
        return Err(Error::InvalidLimits);
    }
    let check_cancel = || {
        if cancel.load(Ordering::Acquire) {
            Err(Error::Cancelled)
        } else {
            Ok(())
        }
    };
    check_cancel()?;
    inspect_reviewed_recovery_roots(journal, folder, roots, reviewed).map_err(Error::Roots)?;
    let root = journal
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
                checkpoint.index != index
                    || checkpoint.kind != entry.kind
                    || (checkpoint.checksum.is_some()
                        != (checkpoint.state == CheckpointState::LocalVerified))
            })
    {
        return Err(Error::Changed);
    }
    let source = LocalSource::from_directory(
        roots
            .source
            .handle
            .try_clone()
            .map_err(|_| Error::Root(RootError::Unavailable))?,
    )
    .map_err(Error::Source)?;
    let mut report = SourceInspectionReport {
        entries: Vec::with_capacity(entries.len()),
        attempted_checks: 0,
        reserved_read_bytes: 0,
    };
    let mut remaining = limits.read_bytes;
    for (checkpoint, entry) in checkpoints.iter().zip(entries) {
        check_cancel()?;
        let mut observation = SourceObservation::NotVerified;
        if checkpoint.state == CheckpointState::LocalVerified {
            observation = SourceObservation::Deferred;
            let ManifestKind::File { bytes } = checkpoint.kind else {
                return Err(Error::Changed);
            };
            let sha256 = checkpoint.checksum.ok_or(Error::Changed)?;
            let reservation = bytes.checked_add(1).ok_or(Error::Changed)?;
            if checkpoint.index >= limits.start_index
                && report.attempted_checks < limits.max_checks
                && reservation <= remaining
            {
                remaining -= reservation;
                report.attempted_checks += 1;
                let receipt = TransferReceipt {
                    bytes,
                    sha256,
                    expected_size_matched: true,
                    expected_checksum_matched: false,
                    evidence: CommitEvidence::LocalOnly,
                };
                observation = match inspect_source(&source, entry, &receipt, cancel) {
                    Ok(()) => SourceObservation::Match,
                    Err(PublicationError::Cancelled) => return Err(Error::Cancelled),
                    Err(error) => SourceObservation::MismatchOrUnavailable(error),
                };
            }
        }
        report.entries.push(SourceEntryInspection {
            checkpoint: *checkpoint,
            source: observation,
        });
    }
    report.reserved_read_bytes = limits.read_bytes - remaining;
    check_cancel()?;
    inspect_reviewed_recovery_roots(journal, folder, roots, reviewed).map_err(Error::Roots)?;
    if journal.root_evidence().map_err(Error::Journal)? != Some(root)
        || journal.session_marker().map_err(Error::Journal)? != marker
        || journal.checkpoints().map_err(Error::Journal)? != checkpoints
    {
        return Err(Error::Changed);
    }
    check_cancel()?;
    Ok(report)
}
