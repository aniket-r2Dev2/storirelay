//! Root identity witnesses for trusted, quiescent local namespaces.
//! Not a mount-topology or concurrent namespace confinement mechanism.

use std::fs::{self, File};
use std::path::{Path, PathBuf};

const MAX_ANCESTORS: usize = 256;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RootError {
    Unavailable,
    Mismatch,
    Overlap,
    Unsupported,
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct Identity(u64, u64);

#[cfg(unix)]
fn identity(file: &File) -> Result<Identity, RootError> {
    use std::os::unix::fs::MetadataExt;
    let metadata = file.metadata().map_err(|_| RootError::Unavailable)?;
    if !metadata.is_dir() || metadata.ino() == 0 {
        return Err(RootError::Unsupported);
    }
    Ok(Identity(metadata.dev(), metadata.ino()))
}

#[cfg(windows)]
fn identity(file: &File) -> Result<Identity, RootError> {
    let (volume, index) =
        storirelay_windows_fs::directory_identity(file).map_err(|_| RootError::Unavailable)?;
    if index == 0 {
        return Err(RootError::Unsupported);
    }
    Ok(Identity(u64::from(volume), index))
}

/// Platform-tagged native directory identity for advisory journal comparison.
/// The identifier can be reused after deletion or across volume changes.
/// It does not authorize access, prove durability, or identify file content.
pub fn directory_evidence(handle: &File) -> Result<[u8; 17], RootError> {
    let Identity(volume, index) = identity(handle)?;
    let mut bytes = [0; 17];
    #[cfg(target_os = "linux")]
    {
        bytes[0] = 1;
    }
    #[cfg(target_os = "macos")]
    {
        bytes[0] = 2;
    }
    #[cfg(windows)]
    {
        bytes[0] = 3;
    }
    bytes[1..9].copy_from_slice(&volume.to_le_bytes());
    bytes[9..].copy_from_slice(&index.to_le_bytes());
    Ok(bytes)
}

/// Observe a published regular file through its already-open read handle.
/// Require single-link identity and the same volume as the authorized parent.
pub(crate) fn published_file_evidence(
    parent: &File,
    file: &File,
) -> Result<[u8; 17], RootError> {
    let mut id = directory_evidence(parent)?;
    #[cfg(unix)]
    let (volume, index) = {
        use std::os::unix::fs::MetadataExt;
        let metadata = file.metadata().map_err(|_| RootError::Unavailable)?;
        if !metadata.is_file() || metadata.nlink() != 1 {
            return Err(RootError::Mismatch);
        }
        (metadata.dev(), metadata.ino())
    };
    #[cfg(windows)]
    let (volume, index) = {
        let (volume, index) = storirelay_windows_fs::regular_file_identity(file)
            .map_err(|_| RootError::Unavailable)?;
        (u64::from(volume), index)
    };
    if index == 0 || id[1..9] != volume.to_le_bytes() || id[9..] == index.to_le_bytes() {
        return Err(RootError::Mismatch);
    }
    id[9..].copy_from_slice(&index.to_le_bytes());
    Ok(id)
}

/// Observe an already-open private stage. Native adapters must additionally
/// validate their stage namespace and privacy before calling this function.
pub(crate) fn stage_evidence(
    directory: &File,
    file: &File,
    name: Option<&str>,
) -> Result<crate::provider_io::NativeStageEvidence, crate::provider_io::ProviderError> {
    use crate::provider_io::{NativeStageEvidence, ProviderError};
    let directory = directory_evidence(directory).map_err(|_| ProviderError::Changed)?;
    #[cfg(unix)]
    let (volume, index) = {
        use std::os::unix::fs::MetadataExt;
        let metadata = file.metadata().map_err(|_| ProviderError::Io)?;
        #[cfg(target_os = "linux")]
        let expected_links = 0;
        #[cfg(target_os = "macos")]
        let expected_links = 1;
        if !metadata.is_file()
            || metadata.nlink() != expected_links
            || metadata.uid() != rustix::process::geteuid().as_raw()
            || metadata.mode() & 0o077 != 0
        {
            return Err(ProviderError::Changed);
        }
        (metadata.dev(), metadata.ino())
    };
    #[cfg(windows)]
    let (volume, index) = {
        let (volume, index) = storirelay_windows_fs::private_stage_identity(file)
            .map_err(|_| ProviderError::Changed)?;
        (u64::from(volume), index)
    };
    if index == 0
        || directory[1..9] != volume.to_le_bytes()
        || directory[9..] == index.to_le_bytes()
        || (name.is_none() != cfg!(target_os = "linux"))
    {
        return Err(ProviderError::Changed);
    }
    let mut identity = directory;
    identity[9..].copy_from_slice(&index.to_le_bytes());
    Ok(NativeStageEvidence {
        directory,
        file: identity,
        name: name.map(str::to_owned),
    })
}

#[cfg(unix)]
pub(crate) fn open_directory(path: &Path) -> Result<File, RootError> {
    let fd = rustix::fs::open(
        path,
        rustix::fs::OFlags::RDONLY
            | rustix::fs::OFlags::DIRECTORY
            | rustix::fs::OFlags::NOFOLLOW
            | rustix::fs::OFlags::CLOEXEC,
        rustix::fs::Mode::empty(),
    )
    .map_err(|_| RootError::Unavailable)?;
    Ok(File::from(fd))
}

#[cfg(windows)]
pub(crate) fn open_directory(path: &Path) -> Result<File, RootError> {
    use std::os::windows::fs::OpenOptionsExt;
    fs::OpenOptions::new()
        .access_mode(0x80)
        .share_mode(7)
        .custom_flags(0x02000000 | 0x00200000)
        .open(path)
        .map_err(|_| RootError::Unavailable)
}

/// Read-only lookup of a single existing child relative to a checked parent.
pub(crate) fn open_child_directory(
    parent: &File,
    name: &crate::provider_io::DestinationName,
) -> Result<File, RootError> {
    if crate::name_policy::collision_key(name.as_str()).is_err() {
        return Err(RootError::Unsupported);
    }
    let parent_id = identity(parent)?;
    #[cfg(unix)]
    let child = File::from(
        rustix::fs::openat(
            parent,
            name.as_str(),
            rustix::fs::OFlags::RDONLY
                | rustix::fs::OFlags::DIRECTORY
                | rustix::fs::OFlags::NOFOLLOW
                | rustix::fs::OFlags::CLOEXEC,
            rustix::fs::Mode::empty(),
        )
        .map_err(|_| RootError::Unavailable)?,
    );
    #[cfg(windows)]
    let child = storirelay_windows_fs::open_child_directory(parent, name.as_str())
        .map_err(|_| RootError::Unavailable)?;
    let child_id = identity(&child)?;
    if child_id.0 != parent_id.0 || child_id == parent_id {
        return Err(RootError::Mismatch);
    }
    Ok(child)
}

fn canonical(path: &Path) -> Result<PathBuf, RootError> {
    let path = fs::canonicalize(path).map_err(|_| RootError::Unavailable)?;
    if !path.is_absolute() {
        return Err(RootError::Unsupported);
    }
    #[cfg(windows)]
    {
        use std::path::{Component, Prefix};
        if !matches!(
            path.components().next(),
            Some(Component::Prefix(p)) if matches!(p.kind(), Prefix::VerbatimDisk(_) | Prefix::Disk(_))
        ) {
            return Err(RootError::Unsupported);
        }
    }
    Ok(path)
}

pub(crate) struct RootWitness {
    path: PathBuf,
    pin: File,
    id: Identity,
}

impl RootWitness {
    pub(crate) fn capture(path: &Path) -> Result<Self, RootError> {
        let path = canonical(path)?;
        let pin = open_directory(&path)?;
        let id = identity(&pin)?;
        let witness = Self { path, pin, id };
        witness.verify()?;
        Ok(witness)
    }

    pub(crate) fn path(&self) -> &Path {
        &self.path
    }

    pub(crate) fn verify(&self) -> Result<(), RootError> {
        if identity(&self.pin)? != self.id
            || canonical(&self.path)? != self.path
            || identity(&open_directory(&self.path)?)? != self.id
        {
            return Err(RootError::Mismatch);
        }
        Ok(())
    }

    pub(crate) fn check_handle(&self, handle: &File) -> Result<(), RootError> {
        self.verify()?;
        if identity(handle)? != self.id {
            return Err(RootError::Mismatch);
        }
        Ok(())
    }

    fn ancestors(&self) -> Result<Vec<Identity>, RootError> {
        self.verify()?;
        let mut ids = Vec::new();
        for path in self.path.ancestors() {
            if ids.len() == MAX_ANCESTORS || path.as_os_str().is_empty() {
                return Err(RootError::Unsupported);
            }
            let id = identity(&open_directory(path)?)?;
            if ids.contains(&id) {
                return Err(RootError::Unsupported);
            }
            ids.push(id);
        }
        if ids.first() != Some(&self.id) {
            return Err(RootError::Mismatch);
        }
        self.verify()?;
        Ok(ids)
    }
}

/// Compare opened root identities with every canonical ancestor of each root.
/// Common ancestors are allowed; one root being an ancestor of another is not.
pub(crate) fn validate_disjoint(roots: &[&RootWitness]) -> Result<(), RootError> {
    let chains = roots
        .iter()
        .map(|root| root.ancestors())
        .collect::<Result<Vec<_>, _>>()?;
    for (i, root) in roots.iter().enumerate() {
        for (j, chain) in chains.iter().enumerate() {
            if i != j && chain.contains(&root.id) {
                return Err(RootError::Overlap);
            }
        }
    }
    Ok(())
}
