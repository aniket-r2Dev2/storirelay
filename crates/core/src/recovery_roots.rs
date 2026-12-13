//! Compare freshly authorized directory handles with recorded native evidence.
//! This is not a recovery authorization token. The caller must hold exclusive
//! job ownership and exclude concurrent namespace changes throughout inspection.

use crate::journal::{Journal, JournalError, NativeRoots};
use crate::local_manifest::LocalManifest;
use crate::provider_io::DestinationName;
use crate::root_identity::{
    RootError, RootWitness, directory_evidence, open_child_directory, validate_disjoint,
};
use std::fs::File;
use std::path::Path;

pub struct AuthorizedRoot<'a> {
    pub handle: &'a File,
    pub path: &'a Path,
}

pub struct RecoveryRoots<'a> {
    pub source: AuthorizedRoot<'a>,
    pub destination_parent: AuthorizedRoot<'a>,
    pub staging: Option<AuthorizedRoot<'a>>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecoveryRootError {
    Journal(JournalError),
    InvalidFolder,
    MappingMismatch,
    Unbound,
    UncertainCreation,
    Root(RootError),
    IdentityMismatch,
}

fn checked(root: &AuthorizedRoot<'_>) -> Result<RootWitness, RootError> {
    let witness = RootWitness::capture(root.path)?;
    witness.check_handle(root.handle)?;
    Ok(witness)
}

/// Compare a freshly reviewed local metadata manifest and its pinned source
/// against the journal before checking the authorized recovery roots.
/// Snapshot-scoped IDs are intentionally ignored; paths, kinds and sizes
/// must match exactly, and durable provider revisions are not supported.
/// This does not verify source content or authorize resume.
pub fn inspect_reviewed_recovery_roots(
    journal: &Journal,
    folder: &DestinationName,
    roots: &RecoveryRoots<'_>,
    reviewed: &LocalManifest,
) -> Result<(), RecoveryRootError> {
    reviewed
        .root
        .check_handle(roots.source.handle)
        .map_err(RecoveryRootError::Root)?;
    if !journal
        .matches_local_mapping(reviewed.manifest(), folder)
        .map_err(RecoveryRootError::Journal)?
    {
        return Err(RecoveryRootError::MappingMismatch);
    }
    inspect_recovery_roots(journal, folder, roots)
}

/// Inspect the recorded root binding and the exact destination child name.
/// This lower-level check does not compare the reviewed manifest.
/// Requires caller-authorized handles and stable, trusted local namespaces.
/// A successful observation is not proof of identity continuity, durability,
/// file contents, or lease ownership. Does not modify files or checkpoints.
/// Pending, unbound and uncertain root creation cannot be certified.
/// Child lookup is handle-relative and rejects final-component links and
/// cross-volume children; hostile namespace changes remain outside this contract.
pub fn inspect_recovery_roots(
    journal: &Journal,
    folder: &DestinationName,
    roots: &RecoveryRoots<'_>,
) -> Result<(), RecoveryRootError> {
    if crate::name_policy::collision_key(folder.as_str()).is_err()
        || !journal
            .matches_destination_folder(folder)
            .map_err(RecoveryRootError::Journal)?
    {
        return Err(RecoveryRootError::InvalidFolder);
    }
    let evidence = journal
        .root_evidence()
        .map_err(RecoveryRootError::Journal)?
        .ok_or(RecoveryRootError::Unbound)?;
    let expected_child = evidence
        .created
        .ok_or(RecoveryRootError::UncertainCreation)?;

    let source = checked(&roots.source).map_err(RecoveryRootError::Root)?;
    let parent = checked(&roots.destination_parent).map_err(RecoveryRootError::Root)?;
    let staging = roots
        .staging
        .as_ref()
        .map(checked)
        .transpose()
        .map_err(RecoveryRootError::Root)?;
    let mut witnesses = vec![&source, &parent];
    if let Some(staging) = &staging {
        witnesses.push(staging);
    }
    validate_disjoint(&witnesses).map_err(RecoveryRootError::Root)?;

    let actual = NativeRoots {
        source: directory_evidence(roots.source.handle).map_err(RecoveryRootError::Root)?,
        destination_parent: directory_evidence(roots.destination_parent.handle)
            .map_err(RecoveryRootError::Root)?,
        staging: roots
            .staging
            .as_ref()
            .map(|root| directory_evidence(root.handle))
            .transpose()
            .map_err(RecoveryRootError::Root)?,
    };
    if actual != evidence.roots {
        return Err(RecoveryRootError::IdentityMismatch);
    }

    // The last component is opened without following a link or reparse point.
    let child = open_child_directory(roots.destination_parent.handle, folder)
        .map_err(RecoveryRootError::Root)?;
    if directory_evidence(&child).map_err(RecoveryRootError::Root)? != expected_child {
        return Err(RecoveryRootError::IdentityMismatch);
    }
    // Recheck the parent chain and exact child name after the observation.
    validate_disjoint(&witnesses).map_err(RecoveryRootError::Root)?;
    let reopened = open_child_directory(roots.destination_parent.handle, folder)
        .map_err(RecoveryRootError::Root)?;
    if directory_evidence(&reopened).map_err(RecoveryRootError::Root)? != expected_child {
        return Err(RecoveryRootError::IdentityMismatch);
    }
    Ok(())
}
