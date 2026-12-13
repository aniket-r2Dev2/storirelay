//! Linux private, unnamed destination stages on supported local filesystems.
//! Requires a trusted /proc mount and an already authorized directory handle.

use crate::provider::{Capabilities, ObjectKey, Provider, ProviderInstanceId};
use crate::provider_io::{
    CommitEvidence, Destination, DestinationName, ProviderError, StagedWrite,
};
use rustix::fs::{AtFlags, CWD, FileType, Mode, OFlags, fstat, linkat, openat};
use rustix::io::Errno;
use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::os::fd::AsRawFd;

pub struct LinuxDestination {
    directory: File,
    root: ObjectKey,
}

struct LinuxStage {
    directory: File,
    file: File,
    name: DestinationName,
    sealed: bool,
}

fn map_error(error: Errno) -> ProviderError {
    match error {
        Errno::EXIST => ProviderError::Conflict,
        Errno::NOENT => ProviderError::NotFound,
        Errno::ACCESS | Errno::PERM | Errno::LOOP | Errno::XDEV => ProviderError::Unauthorized,
        Errno::NOSYS | Errno::INVAL | Errno::NOTSUP | Errno::ISDIR => ProviderError::Unsupported,
        _ => ProviderError::Io,
    }
}

impl LinuxDestination {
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
        let root = crate::confined_linux::ConfinedRoot::from_directory(
            self.directory.try_clone().map_err(|_| ProviderError::Io)?,
        )?;
        let path = crate::relative_path::RelativeFilePath::new(&[name.as_str()])?;
        root.open_checked(&path)
    }

    /// The caller is responsible for authorizing the directory and assigning
    /// a fresh connection identity. This adapter accepts only its root key.
    pub fn from_directory(directory: File, root: ObjectKey) -> Result<Self, ProviderError> {
        let stat = fstat(&directory).map_err(map_error)?;
        if FileType::from_raw_mode(stat.st_mode) != FileType::Directory {
            return Err(ProviderError::InvalidRequest);
        }
        // Acquire a readable directory descriptor for the final directory sync.
        // "." is relative to the pinned handle, not the original path.
        let directory = openat(
            &directory,
            ".",
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC | OFlags::NOFOLLOW,
            Mode::empty(),
        )
        .map_err(map_error)?;
        Ok(Self {
            directory: File::from(directory),
            root,
        })
    }
}

impl Provider for LinuxDestination {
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

impl Destination for LinuxDestination {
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
        // No named temporary path exists. Unsupported filesystems fail closed;
        // never substitute a predictable filename or overwrite-based rename.
        let file = openat(
            &self.directory,
            ".",
            OFlags::TMPFILE | OFlags::RDWR | OFlags::CLOEXEC,
            Mode::RUSR | Mode::WUSR,
        )
        .map_err(map_error)?;
        let stat = fstat(&file).map_err(map_error)?;
        if FileType::from_raw_mode(stat.st_mode) != FileType::RegularFile
            || stat.st_nlink != 0
            || stat.st_mode & 0o077 != 0
        {
            return Err(ProviderError::Unsupported);
        }
        Ok(Box::new(LinuxStage {
            directory: self.directory.try_clone().map_err(|_| ProviderError::Io)?,
            file: File::from(file),
            name: name.clone(),
            sealed: false,
        }))
    }
}

impl Write for LinuxStage {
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

impl StagedWrite for LinuxStage {
    fn native_stage_evidence(
        &self,
    ) -> Result<crate::provider_io::NativeStageEvidence, ProviderError> {
        crate::root_identity::stage_evidence(&self.directory, &self.file, None)
    }

    fn open_verification_read(&mut self) -> Result<Box<dyn Read + Send + '_>, ProviderError> {
        self.file
            .seek(SeekFrom::Start(0))
            .map_err(|_| ProviderError::Io)?;
        self.sealed = true;
        Ok(Box::new(&mut self.file))
    }

    fn commit(self: Box<Self>) -> Result<CommitEvidence, ProviderError> {
        if !self.sealed {
            return Err(ProviderError::InvalidRequest);
        }
        // The transfer executor owns checksum comparison; sealed only means
        // readback was opened and this stage accepts no further writes.
        self.file.sync_all().map_err(|_| ProviderError::Io)?;
        let stat = fstat(&self.file).map_err(map_error)?;
        if stat.st_nlink != 0 || stat.st_mode & 0o077 != 0 {
            return Err(ProviderError::Changed);
        }
        // Publish the pinned inode into the authorized directory. linkat
        // fails if ANY object already occupies the requested destination.
        // The only followed magic link is to our own live file descriptor.
        let fd_path = format!("/proc/self/fd/{}", self.file.as_raw_fd());
        linkat(
            CWD,
            fd_path.as_str(),
            &self.directory,
            self.name.as_str(),
            AtFlags::SYMLINK_FOLLOW,
        )
        .map_err(map_error)?;
        // A sync failure after publication is indeterminate to the caller;
        // never delete or retry the published name automatically.
        self.directory.sync_all().map_err(|_| ProviderError::Io)?;
        Ok(CommitEvidence::LocalOnly)
    }

    fn abort(self: Box<Self>) -> Result<(), ProviderError> {
        // Closing an unnamed inode drops the uncommitted contents. No path
        // cleanup can accidentally remove another process's file.
        drop(self);
        Ok(())
    }
}
