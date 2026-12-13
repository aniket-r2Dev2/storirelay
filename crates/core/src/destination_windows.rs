//! Windows private-directory destination staging. Local filesystem only.
//! Private protected DACLs are checked on native handles.

use crate::provider::{Capabilities, ObjectKey, Provider, ProviderInstanceId};
use crate::provider_io::{
    CommitEvidence, Destination, DestinationName, ProviderError, StagedWrite,
};
use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::sync::atomic::{AtomicU64, Ordering};

static NEXT: AtomicU64 = AtomicU64::new(0);

pub struct WindowsDestination {
    directory: File,
    staging: File,
    root: ObjectKey,
}

struct WindowsStage {
    directory: File,
    staging: File,
    file: File,
    temporary: String,
    name: DestinationName,
    sealed: bool,
    pending: bool,
}

fn map_error(error: io::Error) -> ProviderError {
    match error.kind() {
        io::ErrorKind::AlreadyExists | io::ErrorKind::WouldBlock => ProviderError::Conflict,
        io::ErrorKind::PermissionDenied => ProviderError::Unauthorized,
        io::ErrorKind::InvalidInput => ProviderError::InvalidRequest,
        io::ErrorKind::NotFound => ProviderError::NotFound,
        _ => ProviderError::Io,
    }
}

impl WindowsDestination {
    pub(crate) fn open_published(
        &self,
        parent: &ObjectKey,
        name: &DestinationName,
    ) -> Result<crate::checked_source::CheckedSource, ProviderError> {
        if parent != &self.root {
            return Err(ProviderError::Unauthorized);
        }
        crate::name_policy::collision_key(name.as_str())
            .map_err(|_| ProviderError::InvalidRequest)?;
        let root = crate::confined_windows::ConfinedRoot::from_directory(
            self.directory.try_clone().map_err(|_| ProviderError::Io)?,
        )?;
        let path = crate::relative_path::RelativeFilePath::new(&[name.as_str()])?;
        root.open_checked(&path)
    }

    /// The staging directory must be non-synced, private by ACL, distinct
    /// from the destination, and on the same trusted local filesystem.
    /// Handles must permit creation, security inspection and rename.
    pub fn from_directories(
        directory: File,
        staging: File,
        root: ObjectKey,
    ) -> Result<Self, ProviderError> {
        storirelay_windows_fs::validate_destination(&directory, &staging).map_err(map_error)?;
        Ok(Self {
            directory,
            staging,
            root,
        })
    }
}

impl Provider for WindowsDestination {
    fn instance_id(&self) -> &ProviderInstanceId {
        &self.root.provider
    }

    fn capabilities(&self) -> Capabilities {
        Capabilities {
            create_exclusive: true,
            ..Capabilities::default()
        }
    }
}

impl Destination for WindowsDestination {
    fn begin_create(
        &self,
        parent: &ObjectKey,
        name: &DestinationName,
    ) -> Result<Box<dyn StagedWrite>, ProviderError> {
        if parent != &self.root {
            return Err(ProviderError::Unauthorized);
        }
        if crate::name_policy::collision_key(name.as_str()).is_err() {
            return Err(ProviderError::InvalidRequest);
        }
        storirelay_windows_fs::validate_private_directory(&self.staging).map_err(map_error)?;
        let directory = self.directory.try_clone().map_err(|_| ProviderError::Io)?;
        let staging = self.staging.try_clone().map_err(|_| ProviderError::Io)?;
        for _ in 0..64 {
            let temporary = format!(
                ".storirelay-{}-{:016x}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            );
            let file = match storirelay_windows_fs::create_stage(&self.staging, &temporary) {
                Ok(file) => file,
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(e) => return Err(map_error(e)),
            };
            return Ok(Box::new(WindowsStage {
                directory,
                staging,
                file,
                temporary,
                name: name.clone(),
                sealed: false,
                pending: true,
            }));
        }
        Err(ProviderError::Conflict)
    }
}

impl WindowsStage {
    fn check_privacy(&self) -> Result<(), ProviderError> {
        storirelay_windows_fs::validate_private_directory(&self.staging).map_err(map_error)?;
        storirelay_windows_fs::validate_private_stage(&self.file).map_err(map_error)
    }

    fn cleanup(&mut self) -> Result<(), ProviderError> {
        if self.pending {
            storirelay_windows_fs::delete_stage(&self.file).map_err(map_error)?;
            self.pending = false;
        }
        Ok(())
    }
}

impl Drop for WindowsStage {
    fn drop(&mut self) {
        let _ = self.cleanup();
    }
}

impl Write for WindowsStage {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        if self.sealed {
            return Err(io::Error::from(io::ErrorKind::PermissionDenied));
        }
        self.file.write(data)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.file.flush()
    }
}

impl StagedWrite for WindowsStage {
    fn native_stage_evidence(
        &self,
    ) -> Result<crate::provider_io::NativeStageEvidence, ProviderError> {
        self.check_privacy()?;
        crate::root_identity::stage_evidence(&self.staging, &self.file, Some(&self.temporary))
    }

    fn open_verification_read(&mut self) -> Result<Box<dyn Read + Send + '_>, ProviderError> {
        self.check_privacy()?;
        self.file
            .seek(SeekFrom::Start(0))
            .map_err(|_| ProviderError::Io)?;
        self.sealed = true;
        Ok(Box::new(&mut self.file))
    }

    fn commit(mut self: Box<Self>) -> Result<CommitEvidence, ProviderError> {
        if !self.sealed {
            return Err(ProviderError::InvalidRequest);
        }
        self.check_privacy()?;
        self.file.sync_all().map_err(|_| ProviderError::Io)?;
        storirelay_windows_fs::publish_stage(&self.file, &self.directory, self.name.as_str())
            .map_err(map_error)?;
        // Never mark the published file for deletion. Namespace crash
        // durability is not established by syncing the data handle alone.
        self.pending = false;
        Ok(CommitEvidence::LocalOnly)
    }

    fn abort(mut self: Box<Self>) -> Result<(), ProviderError> {
        self.cleanup()
    }
}
