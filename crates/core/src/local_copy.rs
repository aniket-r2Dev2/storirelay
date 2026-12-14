//! Explicit bounded local copy batches over preauthorized native adapters.
//! No discovery, root acquisition, directory creation or durable resume here.

use crate::journal::{Journal, JournalError};
use crate::name_policy::collision_key;
use crate::provider::ObjectKey;
use crate::provider_io::{Destination, DestinationName, ProviderError};
use crate::published::{PublicationError, PublishedReceipt, verify_published};
use crate::relative_path::RelativeFilePath;
use crate::transfer::{
    Sha256Digest, TransferError, TransferLimits, TransferReceipt, transfer_staged,
};
use std::collections::HashSet;
use std::sync::atomic::{AtomicBool, Ordering};

#[cfg(target_os = "linux")]
pub use crate::confined_linux::ConfinedRoot as LocalSource;
#[cfg(target_os = "macos")]
pub use crate::confined_macos::ConfinedRoot as LocalSource;
#[cfg(windows)]
pub use crate::confined_windows::ConfinedRoot as LocalSource;

#[cfg(target_os = "linux")]
pub use crate::destination_linux::LinuxDestination as LocalDestination;
#[cfg(target_os = "macos")]
pub use crate::destination_macos::MacDestination as LocalDestination;
#[cfg(windows)]
pub use crate::destination_windows::WindowsDestination as LocalDestination;

pub const MAX_BATCH_FILES: usize = 10_000;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CopyItem {
    pub source: RelativeFilePath,
    pub destination: DestinationName,
    /// Expected source length from the caller's reviewed manifest.
    pub expected_bytes: u64,
    pub expected_sha256: Option<Sha256Digest>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PlanError {
    TooManyFiles,
    UnsafeDestinationName { index: usize },
    DestinationCollision { index: usize },
    ByteBudgetExceeded { index: usize },
}

/// A reviewed, immutable, single-destination-directory batch.
/// Compare Unicode names conservatively without changing their spelling.
#[derive(Debug)]
pub struct CopyBatch {
    items: Vec<CopyItem>,
    bytes: u64,
}

impl CopyBatch {
    pub fn new(items: Vec<CopyItem>, max_bytes: u64) -> Result<Self, PlanError> {
        if items.len() > MAX_BATCH_FILES {
            return Err(PlanError::TooManyFiles);
        }
        let mut names = HashSet::new();
        let mut bytes = 0u64;
        for (index, item) in items.iter().enumerate() {
            let name = item.destination.as_str();
            let key =
                collision_key(name).map_err(|_| PlanError::UnsafeDestinationName { index })?;
            if !names.insert(key) {
                return Err(PlanError::DestinationCollision { index });
            }
            bytes = bytes
                .checked_add(item.expected_bytes)
                .filter(|total| *total <= max_bytes)
                .ok_or(PlanError::ByteBudgetExceeded { index })?;
        }
        Ok(Self { items, bytes })
    }

    pub fn total_bytes(&self) -> u64 {
        self.bytes
    }

    pub fn len(&self) -> usize {
        self.items.len()
    }

    pub fn is_empty(&self) -> bool {
        self.items.is_empty()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CopyFailure {
    Cancelled,
    Source(ProviderError),
    SourceSizeChanged,
    Destination(ProviderError),
    Transfer(TransferError),
    StageEvidence {
        failure: ProviderError,
        abort_error: Option<ProviderError>,
    },
    StageJournal {
        failure: JournalError,
        abort_error: Option<ProviderError>,
    },
    /// Commit succeeded; the published name remains and needs reconciliation.
    AfterCommit {
        receipt: TransferReceipt,
        failure: PublicationError,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Stopped {
    pub index: usize,
    pub failure: CopyFailure,
}

/// Receipts refer to a contiguous published-readback-verified prefix of the reviewed plan.
/// A stopped batch is not rolled back and must never be blindly retried.
#[derive(Debug, PartialEq, Eq)]
pub struct BatchReport {
    pub completed: Vec<PublishedReceipt>,
    pub completed_bytes: u64,
    pub stopped: Option<Stopped>,
}

pub(crate) fn copy_one(
    source: &LocalSource,
    destination: &LocalDestination,
    parent: &ObjectKey,
    item: &CopyItem,
    cancel: &AtomicBool,
    binding: Option<(&mut Journal, usize, [u8; 17])>,
) -> Result<PublishedReceipt, CopyFailure> {
    if cancel.load(Ordering::Acquire) {
        return Err(CopyFailure::Cancelled);
    }
    let mut input = source
        .open_checked(&item.source)
        .map_err(CopyFailure::Source)?;
    if input.expected_bytes() != item.expected_bytes {
        return Err(CopyFailure::SourceSizeChanged);
    }
    if cancel.load(Ordering::Acquire) {
        return Err(CopyFailure::Cancelled);
    }
    let stage = destination
        .begin_create(parent, &item.destination)
        .map_err(CopyFailure::Destination)?;
    if let Some((journal, index, destination_parent)) = binding {
        let evidence = match stage.native_stage_evidence() {
            Ok(evidence) => evidence,
            Err(failure) => {
                return Err(CopyFailure::StageEvidence {
                    failure,
                    abort_error: stage.abort().err(),
                });
            }
        };
        if let Err(failure) = journal.record_stage(index, destination_parent, evidence) {
            return Err(CopyFailure::StageJournal {
                failure,
                abort_error: stage.abort().err(),
            });
        }
    }
    let receipt = transfer_staged(
        &mut input,
        stage,
        TransferLimits {
            expected_bytes: Some(item.expected_bytes),
            max_bytes: item.expected_bytes,
            expected_sha256: item.expected_sha256,
        },
        cancel,
    )
    .map_err(CopyFailure::Transfer)?;
    verify_published(destination, parent, &item.destination, receipt, cancel)
        .map_err(|failure| CopyFailure::AfterCommit { receipt, failure })
}

/// Sequential local-only copy. Source and destination handles must already be
/// authorized and satisfy the native adapter trust requirements. No automatic
/// root selection, recursive mapping, rollback or retry. The caller must
/// reconcile an uncertain commit before executing any further plan.
pub fn execute_batch(
    source: &LocalSource,
    destination: &LocalDestination,
    parent: &ObjectKey,
    batch: &CopyBatch,
    cancel: &AtomicBool,
) -> BatchReport {
    let mut report = BatchReport {
        completed: Vec::with_capacity(batch.len()),
        completed_bytes: 0,
        stopped: None,
    };
    for (index, item) in batch.items.iter().enumerate() {
        match copy_one(source, destination, parent, item, cancel, None) {
            Ok(receipt) => {
                // The immutable plan bounds total bytes and each transfer
                // enforces its exact length.
                report.completed_bytes += receipt.transfer().bytes;
                report.completed.push(receipt);
            }
            Err(failure) => {
                report.stopped = Some(Stopped { index, failure });
                break;
            }
        }
    }
    report
}
