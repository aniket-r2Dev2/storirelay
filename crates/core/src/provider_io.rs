//! Blocking adapter contracts; run on dedicated workers, not UI/async threads.
//! No concrete I/O adapter or transfer executor is enabled by this module.

use crate::provider::{ObjectKey, ObjectRevision, OpaqueId, Provider};
use std::collections::HashSet;
use std::fmt;
use std::io::{Read, Write};
use std::num::NonZeroUsize;

pub const MAX_PAGE_SIZE: usize = 1000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProviderError {
    Unsupported,
    Unauthorized,
    NotFound,
    Conflict,
    Changed,
    RateLimited,
    Unavailable,
    InvalidResponse,
    InvalidRequest,
    Io,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EntryKind {
    Directory,
    Binary,
    Document,
    Shortcut,
    Other,
}

/// Original display name, never a trusted destination path.
#[derive(Clone, PartialEq, Eq)]
pub struct DisplayName(String);

impl DisplayName {
    pub fn new(name: impl Into<String>) -> Self {
        Self(name.into())
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for DisplayName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("DisplayName([redacted])")
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    pub revision: ObjectRevision,
    pub name: DisplayName,
    pub kind: EntryKind,
    /// Unknown size is not zero; exports may differ from source size.
    pub size: Option<u64>,
}

/// Opaque continuation bound to its original parent and provider.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Cursor {
    parent: ObjectKey,
    token: OpaqueId,
}

impl Cursor {
    pub fn new(parent: ObjectKey, token: OpaqueId) -> Self {
        Self { parent, token }
    }

    pub fn token(&self) -> &OpaqueId {
        &self.token
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ListRequest {
    parent: ObjectKey,
    limit: NonZeroUsize,
    cursor: Option<Cursor>,
}

impl ListRequest {
    pub fn new(
        parent: ObjectKey,
        limit: NonZeroUsize,
        cursor: Option<Cursor>,
    ) -> Result<Self, ProviderError> {
        if limit.get() > MAX_PAGE_SIZE || cursor.as_ref().is_some_and(|c| c.parent != parent) {
            return Err(ProviderError::InvalidRequest);
        }
        Ok(Self {
            parent,
            limit,
            cursor,
        })
    }

    pub fn parent(&self) -> &ObjectKey {
        &self.parent
    }

    pub fn limit(&self) -> NonZeroUsize {
        self.limit
    }

    pub fn cursor(&self) -> Option<&Cursor> {
        self.cursor.as_ref()
    }
}

#[derive(Debug)]
pub struct Page {
    pub entries: Vec<Entry>,
    pub next: Option<Cursor>,
}

impl Page {
    /// Validate one page. Callers must additionally bound page count and
    /// detect cursor cycles and duplicate IDs across multiple pages.
    pub fn validate(&self, request: &ListRequest) -> Result<(), ProviderError> {
        if self.entries.len() > request.limit.get() {
            return Err(ProviderError::InvalidResponse);
        }
        if self.next.as_ref().is_some_and(|next| {
            next.parent != request.parent || Some(next) == request.cursor.as_ref()
        }) {
            return Err(ProviderError::InvalidResponse);
        }
        let mut seen = HashSet::new();
        for entry in &self.entries {
            let key = &entry.revision.key;
            if key.provider != request.parent.provider
                || key == &request.parent
                || !seen.insert(key)
            {
                return Err(ProviderError::InvalidResponse);
            }
        }
        Ok(())
    }
}

/// Implementations must enforce connection scope, permissions, and page size.
/// Returned pages must be validated before consumption.
pub trait Discovery: Provider {
    fn list_children(&self, request: &ListRequest) -> Result<Page, ProviderError>;
}

/// Explicit distinction between binary reads and document conversion.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReadKind {
    Binary,
    Export { mime_type: String },
}

/// Reads are pull-based; adapters must not buffer an entire object.
/// Known revisions must be enforced or rejected, never silently ignored.
pub trait Source: Provider {
    fn open_read(
        &self,
        revision: &ObjectRevision,
        kind: &ReadKind,
    ) -> Result<Box<dyn Read + Send>, ProviderError>;
}

/// A single portable destination name, not a path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DestinationName(DisplayName);

impl DestinationName {
    pub fn new(name: impl Into<String>) -> Result<Self, ProviderError> {
        let name = name.into();
        if !crate::portable_segment(&name) {
            return Err(ProviderError::InvalidRequest);
        }
        Ok(Self(DisplayName::new(name)))
    }

    pub fn as_str(&self) -> &str {
        self.0.as_str()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CommitEvidence {
    LocalOnly,
    RemoteConfirmed,
}

/// Point-in-time native identity of a live private stage, not a receipt.
/// No absolute paths are stored. The optional generated name is sensitive
/// local metadata. An unnamed Linux inode has no recoverable staging name.
#[derive(Clone, PartialEq, Eq)]
pub struct NativeStageEvidence {
    pub(crate) directory: [u8; 17],
    pub(crate) file: [u8; 17],
    pub(crate) name: Option<String>,
}

impl NativeStageEvidence {
    pub fn directory(&self) -> [u8; 17] {
        self.directory
    }

    pub fn file(&self) -> [u8; 17] {
        self.file
    }

    pub fn name(&self) -> Option<&str> {
        self.name.as_deref()
    }
}

impl fmt::Debug for NativeStageEvidence {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("NativeStageEvidence([redacted])")
    }
}

/// Implementations must stage privately, never overwrite, and clean up
/// uncommitted data on abort/drop where possible. Commit must verify any
/// provider-specific evidence; it must not imply post-publication hash verification.
pub trait StagedWrite: Write + Send {
    /// Optional native stage evidence. Remote and synthetic adapters do not
    /// provide it by default. It does not prove durable identity or content.
    fn native_stage_evidence(&self) -> Result<NativeStageEvidence, ProviderError> {
        Err(ProviderError::Unsupported)
    }

    /// Open a fresh read of the actual flushed private stage, starting at byte zero.
    /// Never return cached source bytes or a digest in place of staged bytes.
    /// The stage must remain unchanged from readback through exclusive publication.
    /// Unsupported adapters fail closed in the transfer executor.
    fn open_verification_read(&mut self) -> Result<Box<dyn Read + Send + '_>, ProviderError> {
        Err(ProviderError::Unsupported)
    }

    fn commit(self: Box<Self>) -> Result<CommitEvidence, ProviderError>;
    fn abort(self: Box<Self>) -> Result<(), ProviderError>;
}

/// Adapters must enforce parent scope, permissions and atomic exclusive
/// publication even if another process creates the destination concurrently.
pub trait Destination: Provider {
    fn begin_create(
        &self,
        parent: &ObjectKey,
        name: &DestinationName,
    ) -> Result<Box<dyn StagedWrite>, ProviderError>;
}
