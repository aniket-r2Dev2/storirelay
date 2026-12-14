//! macOS destination staging in a preauthorized, private directory.
//! The caller must establish owner-only ACLs and local filesystem semantics.

use crate::provider::{Capabilities, ObjectKey, Provider, ProviderInstanceId};
use crate::provider_io::{
    CommitEvidence, Destination, DestinationName, ProviderError, StagedWrite,
};
use rustix::fs::{
    AtFlags, FileType, Mode, OFlags, RenameFlags, fstat, openat, renameat_with, statat, unlinkat,
};
use rustix::io::Errno;
use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::sync::atomic::{AtomicU64, Ordering};

static NEXT: AtomicU64 = AtomicU64::new(0);

pub struct MacDestination {
    directory: File,
    staging: File,
    root: ObjectKey,
}

struct MacStage {
    directory: File,
    staging: File,
    file: File,
    temporary: String,
    name: DestinationName,
    sealed: bool,
    pending: bool,
}

fn map_error(error: Errno) -> ProviderError {
    match error {
        Errno::EXIST => ProviderError::Conflict,
        Errno::ACCESS | Errno::PERM | Errno::LOOP | Errno::XDEV => ProviderError::Unauthorized,
        Errno::NOSYS | Errno::INVAL | Errno::NOTSUP => ProviderError::Unsupported,
        _ => ProviderError::Io,
    }
}

fn directory_handle(file: &File) -> Result<File, ProviderError> {
    let fd = openat(
        file,
        ".",
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(map_error)?;
    Ok(File::from(fd))
}

pub(crate) fn private_directory(file: &File) -> Result<rustix::fs::Stat, ProviderError> {
    let stat = fstat(file).map_err(map_error)?;
    if FileType::from_raw_mode(stat.st_mode) != FileType::Directory
        || stat.st_uid != rustix::process::geteuid().as_raw()
        || stat.st_mode & 0o777 != 0o700
    {
        return Err(ProviderError::Unauthorized);
    }
    storirelay_macos_fs::require_no_acl(file).map_err(|_| ProviderError::Unauthorized)?;
    Ok(stat)
}

impl MacDestination {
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
        let root = crate::confined_macos::ConfinedRoot::from_directory(
            self.directory.try_clone().map_err(|_| ProviderError::Io)?,
        )?;
        let path = crate::relative_path::RelativeFilePath::new(&[name.as_str()])?;
        root.open_checked(&path)
    }

    /// Both handles must be explicitly authorized. The staging directory must
    /// be distinct, on the same filesystem, owned by this effective user and
    /// free of extended ACLs. The caller must exclude concurrent permission
    /// or namespace changes and ensure trusted local filesystem semantics.
    /// Do not use a cloud-synced directory for private staging.
    pub fn from_directories(
        directory: File,
        staging: File,
        root: ObjectKey,
    ) -> Result<Self, ProviderError> {
        let target = fstat(&directory).map_err(map_error)?;
        let private = private_directory(&staging)?;
        if FileType::from_raw_mode(target.st_mode) != FileType::Directory
            || target.st_dev != private.st_dev
            || target.st_ino == private.st_ino
        {
            return Err(ProviderError::InvalidRequest);
        }
        Ok(Self {
            directory: directory_handle(&directory)?,
            staging: directory_handle(&staging)?,
            root,
        })
    }
}

impl Provider for MacDestination {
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

impl Destination for MacDestination {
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
        private_directory(&self.staging)?;
        let directory = self.directory.try_clone().map_err(|_| ProviderError::Io)?;
        let staging = self.staging.try_clone().map_err(|_| ProviderError::Io)?;
        // Exclusivity, not the predictability of the name, prevents collision.
        // The private directory is a required trust boundary.
        for _ in 0..64 {
            let temporary = format!(
                ".storirelay-{}-{:016x}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            );
            let fd = match openat(
                &staging,
                temporary.as_str(),
                OFlags::CREATE | OFlags::EXCL | OFlags::RDWR | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                Mode::RUSR | Mode::WUSR,
            ) {
                Ok(fd) => fd,
                Err(Errno::EXIST) => continue,
                Err(error) => return Err(map_error(error)),
            };
            let stage = MacStage {
                directory,
                staging,
                file: File::from(fd),
                temporary,
                name: name.clone(),
                sealed: false,
                pending: true,
            };
            stage.check_identity()?;
            return Ok(Box::new(stage));
        }
        Err(ProviderError::Conflict)
    }
}

impl MacStage {
    fn check_identity(&self) -> Result<(), ProviderError> {
        private_directory(&self.staging)?;
        let opened = fstat(&self.file).map_err(map_error)?;
        let named = statat(
            &self.staging,
            self.temporary.as_str(),
            AtFlags::SYMLINK_NOFOLLOW,
        )
        .map_err(map_error)?;
        if FileType::from_raw_mode(opened.st_mode) != FileType::RegularFile
            || opened.st_nlink != 1
            || opened.st_uid != rustix::process::geteuid().as_raw()
            || opened.st_mode & 0o777 != 0o600
            || opened.st_dev != named.st_dev
            || opened.st_ino != named.st_ino
        {
            return Err(ProviderError::Changed);
        }
        storirelay_macos_fs::require_no_acl(&self.file).map_err(|_| ProviderError::Unauthorized)?;
        Ok(())
    }

    fn cleanup(&mut self) -> Result<(), ProviderError> {
        if self.pending {
            // Never unlink a substituted name. The private-directory contract
            // excludes concurrent hostile mutations between check and unlink.
            self.check_identity()?;
            unlinkat(&self.staging, self.temporary.as_str(), AtFlags::empty())
                .map_err(map_error)?;
            self.pending = false;
        }
        Ok(())
    }
}

impl Drop for MacStage {
    fn drop(&mut self) {
        let _ = self.cleanup();
    }
}

impl Write for MacStage {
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

impl StagedWrite for MacStage {
    fn native_stage_evidence(
        &self,
    ) -> Result<crate::provider_io::NativeStageEvidence, ProviderError> {
        self.check_identity()?;
        crate::root_identity::stage_evidence(&self.staging, &self.file, Some(&self.temporary))
    }

    fn open_verification_read(&mut self) -> Result<Box<dyn Read + Send + '_>, ProviderError> {
        self.check_identity()?;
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
        self.file.sync_all().map_err(|_| ProviderError::Io)?;
        self.check_identity()?;
        // Darwin renameatx_np with RENAME_EXCL, never replacement rename.
        renameat_with(
            &self.staging,
            self.temporary.as_str(),
            &self.directory,
            self.name.as_str(),
            RenameFlags::NOREPLACE,
        )
        .map_err(map_error)?;
        self.pending = false;
        // Once published, errors require reconciliation; never delete the
        // destination on a directory-sync failure.
        self.directory.sync_all().map_err(|_| ProviderError::Io)?;
        self.staging.sync_all().map_err(|_| ProviderError::Io)?;
        Ok(CommitEvidence::LocalOnly)
    }

    fn abort(mut self: Box<Self>) -> Result<(), ProviderError> {
        self.cleanup()
    }
}
