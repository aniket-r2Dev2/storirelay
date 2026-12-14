//! Provision a fresh private staging directory on macOS and Windows.
//! The caller authorizes a non-synced parent on a trusted local filesystem.
//! No path-based deletion or crash-remnant scavenging.

#[cfg(target_os = "macos")]
use crate::destination_macos::private_directory;
#[cfg(windows)]
fn private_directory(file: &File) -> Result<(), ProviderError> {
    storirelay_windows_fs::validate_private_directory(file).map_err(|_| ProviderError::Unauthorized)
}
use crate::directory::{DirectoryError, DirectoryParent};
use crate::local_manifest::LocalManifest;
use crate::provider_io::{DestinationName, ProviderError};
use crate::root_identity::{RootError, RootWitness, validate_disjoint};
use std::fs::File;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

static NEXT: AtomicU64 = AtomicU64::new(0);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StagingError {
    Root(RootError),
    Permissions(ProviderError),
    Directory(DirectoryError),
    DifferentFilesystem,
    Exhausted,
    /// A new empty directory may remain. Do not delete by name.
    AfterCreate,
}

pub struct PrivateStaging {
    directory: File,
    witness: RootWitness,
    // Keep the cooperative lease alive while using any cloned directory handle.
    _lease: File,
}

impl PrivateStaging {
    pub fn path(&self) -> &Path {
        self.witness.path()
    }

    /// Observe the identity of the held marker against the supplied stage handle.
    /// The session guard remains borrowed throughout journaled execution.
    pub(crate) fn marker_for(
        &self,
        directory: &File,
    ) -> Result<[u8; 17], StagingError> {
        self.witness
            .check_handle(directory)
            .map_err(StagingError::Root)?;
        crate::staging_recovery::marker_identity(directory, &self._lease)
            .map_err(StagingError::Permissions)
    }

    /// Revalidate the pinned path and privacy before handing off a duplicate.
    /// Keep this session alive until every clone and adapter has finished.
    /// An unlocked lease is only a recovery candidate, not proof of inactivity.
    pub fn try_clone_handle(&self) -> Result<File, StagingError> {
        self.witness
            .check_handle(&self.directory)
            .map_err(StagingError::Root)?;
        private_directory(&self.directory).map_err(StagingError::Permissions)?;
        self.directory
            .try_clone()
            .map_err(|_| StagingError::Permissions(ProviderError::Io))
    }
}

/// Create an exclusive owner-only child in an already authorized private
/// staging parent, outside both migration trees and on the destination volume.
/// The caller must ensure the staging parent is not cloud-synced, and exclude
/// hostile namespace/mount/permission changes throughout use. No auto-cleanup.
pub fn provision(
    parent: &DirectoryParent,
    parent_path: &Path,
    source: &LocalManifest,
    target: &DirectoryParent,
    target_path: &Path,
) -> Result<PrivateStaging, StagingError> {
    let parent_witness = RootWitness::capture(parent_path).map_err(StagingError::Root)?;
    let parent_handle = parent.try_clone_handle().map_err(StagingError::Directory)?;
    parent_witness
        .check_handle(&parent_handle)
        .map_err(StagingError::Root)?;
    let target_witness = RootWitness::capture(target_path).map_err(StagingError::Root)?;
    let target_handle = target.try_clone_handle().map_err(StagingError::Directory)?;
    target_witness
        .check_handle(&target_handle)
        .map_err(StagingError::Root)?;
    validate_disjoint(&[&source.root, &parent_witness, &target_witness])
        .map_err(StagingError::Root)?;
    #[cfg(windows)]
    private_directory(&parent_handle).map_err(StagingError::Permissions)?;
    #[cfg(target_os = "macos")]
    let private = private_directory(&parent_handle).map_err(StagingError::Permissions)?;
    #[cfg(target_os = "macos")]
    let target_stat = rustix::fs::fstat(&target_handle)
        .map_err(|_| StagingError::Permissions(ProviderError::Io))?;
    #[cfg(target_os = "macos")]
    if private.st_dev != target_stat.st_dev {
        return Err(StagingError::DifferentFilesystem);
    }
    #[cfg(windows)]
    {
        let volume = |file: &File| {
            storirelay_windows_fs::directory_identity(file)
                .map(|v| v.0)
                .map_err(|_| StagingError::Permissions(ProviderError::Io))
        };
        if volume(&parent_handle)? != volume(&target_handle)? {
            return Err(StagingError::DifferentFilesystem);
        }
    }
    for _ in 0..64 {
        let name = format!(
            ".storirelay-session-{}-{:016x}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        );
        let name = DestinationName::new(name).map_err(|_| StagingError::Exhausted)?;
        parent_witness
            .check_handle(&parent_handle)
            .map_err(StagingError::Root)?;
        private_directory(&parent_handle).map_err(StagingError::Permissions)?;
        #[cfg(target_os = "macos")]
        let child = match parent.create_child(&name) {
            Ok(child) => child,
            Err(DirectoryError::Conflict) => continue,
            Err(error) => return Err(StagingError::Directory(error)),
        };
        #[cfg(target_os = "macos")]
        let directory = child
            .try_clone_handle()
            .map_err(|_| StagingError::AfterCreate)?;
        #[cfg(windows)]
        let directory =
            match storirelay_windows_fs::create_private_directory(&parent_handle, name.as_str()) {
                Ok(file) => file,
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(_) => return Err(StagingError::AfterCreate),
            };
        let path: PathBuf = parent_witness.path().join(name.as_str());
        let witness = RootWitness::capture(&path).map_err(|_| StagingError::AfterCreate)?;
        witness
            .check_handle(&directory)
            .map_err(|_| StagingError::AfterCreate)?;
        private_directory(&directory).map_err(|_| StagingError::AfterCreate)?;
        validate_disjoint(&[&source.root, &witness, &target_witness])
            .map_err(|_| StagingError::AfterCreate)?;
        let lease = crate::staging_recovery::create_lease(&directory)
            .map_err(|_| StagingError::AfterCreate)?;
        return Ok(PrivateStaging {
            directory,
            witness,
            _lease: lease,
        });
    }
    Err(StagingError::Exhausted)
}
