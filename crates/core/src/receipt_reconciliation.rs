//! Read-only observation of one historical published file receipt.
//! Never adopts uncertain files, modifies checkpoints, or authorizes recovery.

use crate::journal::{CheckpointState, Journal, JournalError};
use crate::local_copy::LocalSource;
use crate::local_manifest::LocalManifest;
use crate::manifest::ManifestKind;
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
    let sha256 = checkpoint.checksum.ok_or(Error::InvalidEntry)?;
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
    inspect_reviewed_recovery_roots(journal, folder, roots, reviewed).map_err(Error::Roots)?;
    if cancel.load(Ordering::Acquire) {
        return Err(Error::Cancelled);
    }
    Ok(ReceiptObservation::Match)
}
