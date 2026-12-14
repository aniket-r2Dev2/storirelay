//! Persistent migration intent and checkpoint records, not execution authority.
//! Only open databases created by this module in trusted private local storage.
//! Caller must secure the database and SQLite sidecars, exclude hostile path
//! changes and coordinate session ownership. No automatic retry or cleanup.

use crate::manifest::{MAX_MANIFEST_ENTRIES, Manifest, ManifestKind};
use crate::provider_io::{DestinationName, NativeStageEvidence};
use crate::transfer::Sha256Digest;
#[cfg(any(target_os = "linux", target_os = "macos", windows, test))]
use crate::{provider_io::CommitEvidence, transfer::TransferReceipt};
use rusqlite::{Connection, OpenFlags, TransactionBehavior, params};
use std::fs::OpenOptions;
use std::path::Path;
use std::time::Duration;

const APPLICATION_ID: i32 = 0x5354524c;
const SCHEMA_VERSION: i32 = 5;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JournalError {
    Io,
    Database,
    InvalidManifest,
    UnsupportedSchema,
    InvalidRecord,
    InvalidTransition,
    ReceiptMismatch,
}

impl From<rusqlite::Error> for JournalError {
    fn from(_: rusqlite::Error) -> Self {
        Self::Database
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CheckpointState {
    Pending,
    Started,
    DirectoryRecorded,
    LocalVerified,
    NeedsReconciliation,
}

/// Durable intent for exclusive creation of the top-level destination folder.
/// Started is uncertain after interruption; it never authorizes a retry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RootCheckpoint {
    Pending,
    Started,
    Created,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Checkpoint {
    pub index: usize,
    pub kind: ManifestKind,
    pub state: CheckpointState,
    pub checksum: Option<Sha256Digest>,
}

/// Native identifier bytes are comparison evidence only, not authorization.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NativeRoots {
    pub source: [u8; 17],
    pub destination_parent: [u8; 17],
    pub staging: Option<[u8; 17]>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RootEvidence {
    pub roots: NativeRoots,
    pub created: Option<[u8; 17]>,
}

fn valid_identity(id: &[u8; 17], platform: u8) -> bool {
    id[0] == platform && matches!(platform, 1..=3) && id[9..].iter().any(|&b| b != 0)
}

impl NativeRoots {
    fn valid(self) -> bool {
        let platform = self.source[0];
        valid_identity(&self.source, platform)
            && valid_identity(&self.destination_parent, platform)
            && self.source != self.destination_parent
            && match self.staging {
                None => platform == 1,
                Some(id) => {
                    platform != 1
                        && valid_identity(&id, platform)
                        && id != self.source
                        && id != self.destination_parent
                }
            }
    }

    #[cfg(any(target_os = "linux", target_os = "macos", windows))]
    fn encode(self) -> Vec<u8> {
        let mut bytes = self.source.to_vec();
        bytes.extend_from_slice(&self.destination_parent);
        if let Some(staging) = self.staging {
            bytes.extend_from_slice(&staging);
        }
        bytes
    }

    fn decode(bytes: &[u8]) -> Result<Self, JournalError> {
        if !matches!(bytes.len(), 34 | 51) {
            return Err(JournalError::InvalidRecord);
        }
        let roots = Self {
            source: bytes[..17]
                .try_into()
                .map_err(|_| JournalError::InvalidRecord)?,
            destination_parent: bytes[17..34]
                .try_into()
                .map_err(|_| JournalError::InvalidRecord)?,
            staging: if bytes.len() == 51 {
                Some(
                    bytes[34..]
                        .try_into()
                        .map_err(|_| JournalError::InvalidRecord)?,
                )
            } else {
                None
            },
        };
        if !roots.valid() {
            return Err(JournalError::InvalidRecord);
        }
        Ok(roots)
    }

    fn valid_created(self, id: [u8; 17]) -> bool {
        valid_identity(&id, self.source[0])
            && id != self.source
            && id != self.destination_parent
            && self.staging != Some(id)
            && id[1..9] == self.destination_parent[1..9]
    }
}

/// Historical association of one started file entry with its live stage.
/// It does not assert that the stage still exists or has matching content.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StageBinding {
    pub index: usize,
    pub destination_parent: [u8; 17],
    pub stage: NativeStageEvidence,
}

fn valid_stage_name(name: &str) -> bool {
    let Some((pid, counter)) = name
        .strip_prefix(".storirelay-")
        .and_then(|suffix| suffix.split_once('-'))
    else {
        return false;
    };
    pid.parse::<u32>()
        .is_ok_and(|p| p > 0 && p.to_string() == pid)
        && counter.len() == 16
        && counter
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn valid_stage_binding(root: RootEvidence, binding: &StageBinding) -> bool {
    let parent = binding.destination_parent;
    let stage = &binding.stage;
    let platform = root.roots.source[0];
    root.created.is_some()
        && root.roots.valid_created(parent)
        && valid_identity(&stage.directory, platform)
        && valid_identity(&stage.file, platform)
        && stage.file[1..9] == parent[1..9]
        && stage.directory[1..9] == parent[1..9]
        && stage.file != stage.directory
        && stage.file != parent
        && stage.file != root.roots.source
        && stage.file != root.roots.destination_parent
        && root.created != Some(stage.file)
        && match root.roots.staging {
            None => stage.directory == parent && stage.name.is_none(),
            Some(id) => stage.directory == id && stage.name().is_some_and(valid_stage_name),
        }
}

fn valid_marker(roots: NativeRoots, marker: [u8; 17]) -> bool {
    roots.staging.is_some_and(|staging| {
        valid_identity(&marker, staging[0])
            && marker[1..9] == staging[1..9]
            && marker != staging
            && marker != roots.source
            && marker != roots.destination_parent
    })
}

pub struct Journal {
    db: Connection,
}

const SCHEMA: &str = "
CREATE TABLE job (
    id INTEGER PRIMARY KEY CHECK(id = 1),
    source_provider TEXT NOT NULL,
    source_root TEXT NOT NULL,
    destination_folder TEXT NOT NULL,
    entry_count INTEGER NOT NULL CHECK(entry_count BETWEEN 0 AND 10000),
    root_state INTEGER NOT NULL DEFAULT 0 CHECK(root_state BETWEEN 0 AND 2),
    native_roots BLOB CHECK(native_roots IS NULL OR length(native_roots) IN (34,51)),
    created_root BLOB CHECK(created_root IS NULL OR length(created_root) = 17),
    session_marker BLOB CHECK(session_marker IS NULL OR length(session_marker) = 17),
    CHECK(session_marker IS NULL OR (native_roots IS NOT NULL AND root_state IN (1,2))),
    CHECK(native_roots IS NULL OR root_state IN (1,2)),
    CHECK(created_root IS NULL OR (native_roots IS NOT NULL AND root_state = 2)),
    CHECK(native_roots IS NULL OR root_state <> 2 OR created_root IS NOT NULL)
) STRICT;
CREATE TABLE entry (
    ordinal INTEGER PRIMARY KEY CHECK(ordinal BETWEEN 0 AND 9999),
    relative_path TEXT NOT NULL UNIQUE,
    source_object TEXT NOT NULL UNIQUE,
    source_version TEXT,
    kind INTEGER NOT NULL CHECK(kind IN (0,1)),
    expected_bytes INTEGER,
    state INTEGER NOT NULL DEFAULT 0 CHECK(state BETWEEN 0 AND 4),
    digest BLOB,
    CHECK((kind = 0 AND expected_bytes IS NULL) OR
          (kind = 1 AND expected_bytes IS NOT NULL AND expected_bytes >= 0)),
    CHECK((state = 2 AND kind = 0) OR (state = 3 AND kind = 1) OR state IN (0,1,4)),
    CHECK((state = 3 AND digest IS NOT NULL AND length(digest) = 32) OR
          (state <> 3 AND digest IS NULL))
) STRICT;
CREATE TABLE stage_binding (
    ordinal INTEGER PRIMARY KEY REFERENCES entry(ordinal),
    destination_parent BLOB NOT NULL CHECK(length(destination_parent) = 17),
    stage_directory BLOB NOT NULL CHECK(length(stage_directory) = 17),
    stage_file BLOB NOT NULL CHECK(length(stage_file) = 17),
    stage_name TEXT
) STRICT;
";

fn configure(db: &Connection) -> Result<(), JournalError> {
    db.busy_timeout(Duration::from_millis(250))?;
    db.execute_batch(
        "PRAGMA trusted_schema=OFF; PRAGMA foreign_keys=ON; PRAGMA synchronous=FULL;",
    )?;
    let mode: String = db.query_row("PRAGMA journal_mode=DELETE", [], |r| r.get(0))?;
    if mode != "delete" {
        return Err(JournalError::Database);
    }
    Ok(())
}

fn connect(path: &Path) -> Result<Connection, JournalError> {
    // No CREATE or URI flag: reopening must never silently create a new job.
    let db = Connection::open_with_flags(
        path,
        OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )?;
    db.busy_timeout(Duration::from_millis(250))?;
    db.execute_batch("PRAGMA trusted_schema=OFF;")?;
    Ok(db)
}

fn relative_text(path: &Path) -> Result<String, JournalError> {
    path.iter()
        .map(|p| p.to_str().ok_or(JournalError::InvalidManifest))
        .collect::<Result<Vec<_>, _>>()
        .map(|parts| parts.join("/"))
}

impl Journal {
    /// Create one new database for a reviewed manifest. Never overwrite an
    /// existing database. Store relative spellings and scoped source IDs, not
    /// credentials or absolute roots. The caller must protect DB and sidecars.
    /// A creation failure can leave an empty or incomplete file; never reuse it.
    pub fn create(
        path: &Path,
        manifest: &Manifest,
        folder: &DestinationName,
    ) -> Result<Self, JournalError> {
        if manifest.entries().len() > MAX_MANIFEST_ENTRIES
            || crate::name_policy::collision_key(folder.as_str()).is_err()
            || manifest.entries().iter().any(|entry| matches!(entry.kind, ManifestKind::File { bytes } if bytes > i64::MAX as u64))
        { return Err(JournalError::InvalidManifest); }
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        drop(options.open(path).map_err(|_| JournalError::Io)?);
        let mut db = connect(path)?;
        configure(&db)?;
        let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute_batch(SCHEMA)?;
        tx.pragma_update(None, "application_id", APPLICATION_ID)?;
        tx.pragma_update(None, "user_version", SCHEMA_VERSION)?;
        tx.execute(
            "INSERT INTO job(id,source_provider,source_root,destination_folder,entry_count) VALUES (1,?1,?2,?3,?4)",
            params![
                manifest.root().provider.0.as_str(),
                manifest.root().object.as_str(),
                folder.as_str(),
                manifest.entries().len() as i64,
            ],
        )?;
        {
            let mut insert = tx.prepare("INSERT INTO entry(ordinal,relative_path,source_object,source_version,kind,expected_bytes) VALUES (?1,?2,?3,?4,?5,?6)")?;
            for (index, entry) in manifest.entries().iter().enumerate() {
                let (kind, bytes) = match entry.kind {
                    ManifestKind::Directory => (0, None),
                    ManifestKind::File { bytes } => (1, Some(bytes as i64)),
                };
                insert.execute(params![
                    index as i64,
                    relative_text(entry.path.as_path())?,
                    entry.revision.key.object.as_str(),
                    entry.revision.version.as_ref().map(|v| v.as_str()),
                    kind,
                    bytes
                ])?;
            }
        }
        tx.commit()?;
        Ok(Self { db })
    }

    /// Only trusted StoriRelay databases, not arbitrary imported SQLite files.
    /// Opening may perform SQLite rollback-journal recovery. No checkpoint
    /// transitions are inferred from an open, and Started stays unresolved.
    pub fn open(path: &Path) -> Result<Self, JournalError> {
        let db = connect(path)?;
        let app: i32 = db.pragma_query_value(None, "application_id", |r| r.get(0))?;
        let version: i32 = db.pragma_query_value(None, "user_version", |r| r.get(0))?;
        if app != APPLICATION_ID || version != SCHEMA_VERSION {
            return Err(JournalError::UnsupportedSchema);
        }
        configure(&db)?;
        let journal = Self { db };
        journal.root_checkpoint()?;
        journal.root_evidence()?;
        journal.session_marker()?;
        journal.checkpoints()?;
        journal.stage_bindings()?;
        Ok(journal)
    }

    /// Compare only the recorded destination spelling, not a filesystem path.
    #[cfg(any(target_os = "linux", target_os = "macos", windows))]
    pub(crate) fn matches_destination_folder(
        &self,
        folder: &DestinationName,
    ) -> Result<bool, JournalError> {
        let recorded: String =
            self.db
                .query_row("SELECT destination_folder FROM job WHERE id=1", [], |row| {
                    row.get(0)
                })?;
        Ok(recorded == folder.as_str())
    }

    /// Compare the complete persisted mapping before any future reconciliation.
    /// Opaque IDs are snapshot scoped, not durable filesystem authorization.
    pub fn matches_manifest(
        &self,
        manifest: &Manifest,
        folder: &DestinationName,
    ) -> Result<bool, JournalError> {
        let job: (String, String, String, i64) = self.db.query_row(
            "SELECT source_provider,source_root,destination_folder,entry_count FROM job WHERE id=1",
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        )?;
        if job.0 != manifest.root().provider.0.as_str()
            || job.1 != manifest.root().object.as_str()
            || job.2 != folder.as_str()
            || job.3 != manifest.entries().len() as i64
        {
            return Ok(false);
        }
        let mut stmt = self.db.prepare("SELECT relative_path,source_object,source_version,kind,expected_bytes FROM entry ORDER BY ordinal")?;
        let mut rows = stmt.query([])?;
        for entry in manifest.entries() {
            let Some(row) = rows.next()? else {
                return Ok(false);
            };
            let (kind, bytes) = match entry.kind {
                ManifestKind::Directory => (0, None),
                ManifestKind::File { bytes } => (1, i64::try_from(bytes).ok()),
            };
            if row.get::<_, String>(0)? != relative_text(entry.path.as_path())?
                || row.get::<_, String>(1)? != entry.revision.key.object.as_str()
                || row.get::<_, Option<String>>(2)?.as_deref()
                    != entry.revision.version.as_ref().map(|v| v.as_str())
                || row.get::<_, i64>(3)? != kind
                || row.get::<_, Option<i64>>(4)? != bytes
            {
                return Ok(false);
            }
        }
        Ok(rows.next()?.is_none())
    }

    /// Compare only a local metadata mapping across discovery snapshots.
    /// Snapshot IDs must not be reused as durable object identities.
    /// This is advisory and must be paired with native root evidence.
    #[cfg(any(target_os = "linux", target_os = "macos", windows))]
    pub(crate) fn matches_local_mapping(
        &self,
        manifest: &Manifest,
        folder: &DestinationName,
    ) -> Result<bool, JournalError> {
        let job: (String, i64) = self.db.query_row(
            "SELECT destination_folder,entry_count FROM job WHERE id=1",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )?;
        if job.0 != folder.as_str() || job.1 != manifest.entries().len() as i64 {
            return Ok(false);
        }
        let mut stmt = self.db.prepare(
            "SELECT relative_path,source_version,kind,expected_bytes FROM entry ORDER BY ordinal",
        )?;
        let mut rows = stmt.query([])?;
        for entry in manifest.entries() {
            let Some(row) = rows.next()? else {
                return Ok(false);
            };
            let (kind, bytes) = match entry.kind {
                ManifestKind::Directory => (0, None),
                ManifestKind::File { bytes } => {
                    let Ok(bytes) = i64::try_from(bytes) else {
                        return Ok(false);
                    };
                    (1, Some(bytes))
                }
            };
            if entry.revision.version.is_some()
                || row.get::<_, Option<String>>(1)?.is_some()
                || row.get::<_, String>(0)? != relative_text(entry.path.as_path())?
                || row.get::<_, i64>(2)? != kind
                || row.get::<_, Option<i64>>(3)? != bytes
            {
                return Ok(false);
            }
        }
        Ok(rows.next()?.is_none())
    }

    pub fn checkpoints(&self) -> Result<Vec<Checkpoint>, JournalError> {
        let count: i64 = self
            .db
            .query_row("SELECT entry_count FROM job WHERE id=1", [], |r| r.get(0))?;
        if !(0..=MAX_MANIFEST_ENTRIES as i64).contains(&count) {
            return Err(JournalError::InvalidRecord);
        }
        let mut stmt = self.db.prepare("SELECT ordinal,kind,expected_bytes,state,digest FROM entry ORDER BY ordinal LIMIT 10001")?;
        let mut rows = stmt.query([])?;
        let mut result = Vec::with_capacity(count as usize);
        let mut blocked = false;
        while let Some(row) = rows.next()? {
            let index: i64 = row.get(0)?;
            if index != result.len() as i64 || index >= count {
                return Err(JournalError::InvalidRecord);
            }
            let kind = match (row.get::<_, i64>(1)?, row.get::<_, Option<i64>>(2)?) {
                (0, None) => ManifestKind::Directory,
                (1, Some(bytes)) if bytes >= 0 => ManifestKind::File {
                    bytes: bytes as u64,
                },
                _ => return Err(JournalError::InvalidRecord),
            };
            let state = match row.get::<_, i64>(3)? {
                0 => CheckpointState::Pending,
                1 => CheckpointState::Started,
                2 if kind == ManifestKind::Directory => CheckpointState::DirectoryRecorded,
                3 if matches!(kind, ManifestKind::File { .. }) => CheckpointState::LocalVerified,
                4 => CheckpointState::NeedsReconciliation,
                _ => return Err(JournalError::InvalidRecord),
            };
            let checksum = match (state, row.get::<_, Option<Vec<u8>>>(4)?) {
                (CheckpointState::LocalVerified, Some(bytes)) => Some(Sha256Digest::from_bytes(
                    bytes.try_into().map_err(|_| JournalError::InvalidRecord)?,
                )),
                (CheckpointState::LocalVerified, None) | (_, Some(_)) => {
                    return Err(JournalError::InvalidRecord);
                }
                (_, None) => None,
            };
            if blocked && state != CheckpointState::Pending {
                return Err(JournalError::InvalidRecord);
            }
            if !matches!(
                state,
                CheckpointState::DirectoryRecorded | CheckpointState::LocalVerified
            ) {
                blocked = true;
            }
            result.push(Checkpoint {
                index: index as usize,
                kind,
                state,
                checksum,
            });
        }
        if result.len() != count as usize {
            return Err(JournalError::InvalidRecord);
        }
        Ok(result)
    }

    /// Read root intent and reject impossible entry progress before creation.
    pub fn root_checkpoint(&self) -> Result<RootCheckpoint, JournalError> {
        let (state, progressed): (i64, bool) = self.db.query_row(
            "SELECT root_state, EXISTS(SELECT 1 FROM entry WHERE state<>0) FROM job WHERE id=1",
            [],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )?;
        match (state, progressed) {
            (0, false) => Ok(RootCheckpoint::Pending),
            (1, false) => Ok(RootCheckpoint::Started),
            (2, _) => Ok(RootCheckpoint::Created),
            _ => Err(JournalError::InvalidRecord),
        }
    }

    /// Read persisted native IDs, never proof that a filesystem object still exists.
    /// None denotes a pending or explicitly unbound low-level journal.
    pub fn root_evidence(&self) -> Result<Option<RootEvidence>, JournalError> {
        let (state, roots, created): (i64, Option<Vec<u8>>, Option<Vec<u8>>) = self.db.query_row(
            "SELECT root_state,native_roots,created_root FROM job WHERE id=1",
            [],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )?;
        let Some(roots) = roots else {
            return if created.is_none() {
                Ok(None)
            } else {
                Err(JournalError::InvalidRecord)
            };
        };
        let roots = NativeRoots::decode(&roots)?;
        let created = match (state, created) {
            (1, None) => None,
            (2, Some(bytes)) => {
                let id = bytes.try_into().map_err(|_| JournalError::InvalidRecord)?;
                if !roots.valid_created(id) {
                    return Err(JournalError::InvalidRecord);
                }
                Some(id)
            }
            _ => return Err(JournalError::InvalidRecord),
        };
        Ok(Some(RootEvidence { roots, created }))
    }

    /// Atomically bind authorized root evidence and record creation intent.
    #[cfg(any(target_os = "linux", target_os = "macos", windows))]
    pub(crate) fn begin_bound_root(&mut self, roots: NativeRoots) -> Result<(), JournalError> {
        self.begin_bound_root_with_marker(roots, None)
    }

    /// Persist the live session marker in the same transaction as root intent.
    #[cfg(any(target_os = "linux", target_os = "macos", windows))]
    pub(crate) fn begin_bound_root_with_marker(
        &mut self,
        roots: NativeRoots,
        marker: Option<[u8; 17]>,
    ) -> Result<(), JournalError> {
        if !roots.valid() || marker.is_some_and(|id| !valid_marker(roots, id)) {
            return Err(JournalError::InvalidRecord);
        }
        let tx = self
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let changed = tx.execute(
            "UPDATE job SET root_state=1,native_roots=?1,session_marker=?2 WHERE id=1 AND root_state=0 AND native_roots IS NULL AND session_marker IS NULL AND NOT EXISTS (SELECT 1 FROM entry WHERE state<>0)",
            params![roots.encode(), marker.as_ref().map(|id| id.as_slice())],
        )?;
        if changed != 1 {
            return Err(JournalError::InvalidTransition);
        }
        tx.commit()?;
        Ok(())
    }

    /// Historical marker identity, not proof of continuity or lease ownership.
    /// None means that execution did not bind a live private session guard.
    pub fn session_marker(&self) -> Result<Option<[u8; 17]>, JournalError> {
        let bytes: Option<Vec<u8>> =
            self.db
                .query_row("SELECT session_marker FROM job WHERE id=1", [], |row| {
                    row.get(0)
                })?;
        let Some(bytes) = bytes else {
            return Ok(None);
        };
        let marker = bytes.try_into().map_err(|_| JournalError::InvalidRecord)?;
        let root = self.root_evidence()?.ok_or(JournalError::InvalidRecord)?;
        if !valid_marker(root.roots, marker) || root.created == Some(marker) {
            return Err(JournalError::InvalidRecord);
        }
        Ok(Some(marker))
    }

    /// Record the identity of the exclusively created child and its completion.
    #[cfg(any(target_os = "linux", target_os = "macos", windows))]
    pub(crate) fn record_bound_root(
        &mut self,
        roots: NativeRoots,
        created: [u8; 17],
    ) -> Result<(), JournalError> {
        if !roots.valid()
            || !roots.valid_created(created)
            || self.session_marker()? == Some(created)
        {
            return Err(JournalError::InvalidRecord);
        }
        let tx = self
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let changed = tx.execute(
            "UPDATE job SET root_state=2,created_root=?2 WHERE id=1 AND root_state=1 AND native_roots=?1 AND created_root IS NULL AND NOT EXISTS (SELECT 1 FROM entry WHERE state<>0)",
            params![roots.encode(), created.as_slice()],
        )?;
        if changed != 1 {
            return Err(JournalError::InvalidTransition);
        }
        tx.commit()?;
        Ok(())
    }

    /// Unbound low-level intent, not eligible for native identity reconciliation.
    /// Commit root creation intent before attempting exclusive mkdir.
    pub fn begin_root(&mut self) -> Result<(), JournalError> {
        self.transition_root(0, 1)
    }

    /// Unbound low-level completion; cannot complete a native-bound root.
    pub fn record_root(&mut self) -> Result<(), JournalError> {
        self.transition_root(1, 2)
    }

    fn transition_root(&mut self, from: i64, to: i64) -> Result<(), JournalError> {
        let tx = self
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let changed = tx.execute(
            "UPDATE job SET root_state=?2 WHERE id=1 AND root_state=?1 AND native_roots IS NULL AND NOT EXISTS (SELECT 1 FROM entry WHERE state<>0)",
            params![from, to],
        )?;
        if changed != 1 {
            return Err(JournalError::InvalidTransition);
        }
        tx.commit()?;
        Ok(())
    }

    /// Record exactly one live stage after entry intent and before byte writes.
    /// A failure or crash before this transaction may leave unbound remnants.
    #[cfg(any(target_os = "linux", target_os = "macos", windows))]
    pub(crate) fn record_stage(
        &mut self,
        index: usize,
        destination_parent: [u8; 17],
        stage: NativeStageEvidence,
    ) -> Result<(), JournalError> {
        let ordinal = i64::try_from(index).map_err(|_| JournalError::InvalidTransition)?;
        let root = self
            .root_evidence()?
            .ok_or(JournalError::InvalidTransition)?;
        let binding = StageBinding {
            index,
            destination_parent,
            stage,
        };
        if !valid_stage_binding(root, &binding)
            || self.session_marker()? == Some(binding.stage.file)
        {
            return Err(JournalError::InvalidRecord);
        }
        let tx = self
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let changed = tx.execute(
            "INSERT INTO stage_binding(ordinal,destination_parent,stage_directory,stage_file,stage_name) SELECT ordinal,?2,?3,?4,?5 FROM entry WHERE ordinal=?1 AND kind=1 AND state=1 ON CONFLICT(ordinal) DO NOTHING",
            params![
                ordinal,
                destination_parent.as_slice(),
                binding.stage.directory.as_slice(),
                binding.stage.file.as_slice(),
                binding.stage.name(),
            ],
        )?;
        if changed != 1 {
            return Err(JournalError::InvalidTransition);
        }
        tx.commit()?;
        Ok(())
    }

    /// Read historical stage associations. Absence does not prove that no
    /// stage was created; presence does not prove that a stage still exists.
    pub fn stage_bindings(&self) -> Result<Vec<StageBinding>, JournalError> {
        let root = self.root_evidence()?;
        let marker = self.session_marker()?;
        let mut stmt = self.db.prepare("SELECT s.ordinal,s.destination_parent,s.stage_directory,s.stage_file,s.stage_name,e.kind,e.state FROM stage_binding s LEFT JOIN entry e ON e.ordinal=s.ordinal ORDER BY s.ordinal LIMIT 10001")?;
        let mut rows = stmt.query([])?;
        let mut result = Vec::new();
        while let Some(row) = rows.next()? {
            let index =
                usize::try_from(row.get::<_, i64>(0)?).map_err(|_| JournalError::InvalidRecord)?;
            let read_id = |column| -> Result<[u8; 17], JournalError> {
                row.get::<_, Vec<u8>>(column)?
                    .try_into()
                    .map_err(|_| JournalError::InvalidRecord)
            };
            let binding = StageBinding {
                index,
                destination_parent: read_id(1)?,
                stage: NativeStageEvidence {
                    directory: read_id(2)?,
                    file: read_id(3)?,
                    name: row.get(4)?,
                },
            };
            if index >= MAX_MANIFEST_ENTRIES
                || row.get::<_, Option<i64>>(5)? != Some(1)
                || !matches!(row.get::<_, Option<i64>>(6)?, Some(1 | 3 | 4))
                || marker == Some(binding.stage.file)
                || !root.is_some_and(|root| valid_stage_binding(root, &binding))
            {
                return Err(JournalError::InvalidRecord);
            }
            result.push(binding);
        }
        let missing: bool = self.db.query_row(
            "SELECT EXISTS(SELECT 1 FROM entry WHERE state=3 AND EXISTS(SELECT 1 FROM job WHERE native_roots IS NOT NULL) AND NOT EXISTS(SELECT 1 FROM stage_binding WHERE ordinal=entry.ordinal))",
            [],
            |row| row.get(0),
        )?;
        if missing {
            return Err(JournalError::InvalidRecord);
        }
        Ok(result)
    }

    /// Persist intent before an external mutation. Sequential prefix only.
    /// A second writer cannot begin the same or a later entry.
    pub fn begin(&mut self, index: usize) -> Result<(), JournalError> {
        let index = i64::try_from(index).map_err(|_| JournalError::InvalidTransition)?;
        let tx = self
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let changed = tx.execute("UPDATE entry SET state=1 WHERE ordinal=?1 AND state=0 AND EXISTS (SELECT 1 FROM job WHERE id=1 AND root_state=2) AND NOT EXISTS (SELECT 1 FROM entry WHERE ordinal<?1 AND state NOT IN (2,3))", [index])?;
        if changed != 1 {
            return Err(JournalError::InvalidTransition);
        }
        tx.commit()?;
        Ok(())
    }

    fn finish(
        &mut self,
        index: usize,
        state: i64,
        kind: i64,
        bytes: Option<i64>,
        digest: Option<&[u8]>,
    ) -> Result<(), JournalError> {
        let index = i64::try_from(index).map_err(|_| JournalError::InvalidTransition)?;
        let tx = self
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let changed = tx.execute("UPDATE entry SET state=?2,digest=?5 WHERE ordinal=?1 AND state=1 AND kind=?3 AND expected_bytes IS ?4 AND (?2<>3 OR NOT EXISTS(SELECT 1 FROM job WHERE native_roots IS NOT NULL) OR EXISTS(SELECT 1 FROM stage_binding WHERE ordinal=?1))", params![index,state,kind,bytes,digest])?;
        if changed != 1 {
            return Err(JournalError::InvalidTransition);
        }
        tx.commit()?;
        Ok(())
    }

    /// Caller has observed exclusive directory creation; not remote evidence.
    pub fn record_directory(&mut self, index: usize) -> Result<(), JournalError> {
        self.finish(index, 2, 0, None, None)
    }

    /// Record only a trusted published-readback receipt, never staged-only
    /// evidence. The caller binds the receipt to the exact started mapping.
    #[cfg(any(target_os = "linux", target_os = "macos", windows))]
    pub fn record_verified(
        &mut self,
        index: usize,
        receipt: &crate::published::PublishedReceipt,
    ) -> Result<(), JournalError> {
        self.record_receipt(index, receipt.transfer())
    }

    #[cfg(any(target_os = "linux", target_os = "macos", windows, test))]
    fn record_receipt(
        &mut self,
        index: usize,
        receipt: &TransferReceipt,
    ) -> Result<(), JournalError> {
        if receipt.evidence != CommitEvidence::LocalOnly || !receipt.expected_size_matched {
            return Err(JournalError::ReceiptMismatch);
        }
        let bytes = i64::try_from(receipt.bytes).map_err(|_| JournalError::ReceiptMismatch)?;
        self.finish(index, 3, 1, Some(bytes), Some(receipt.sha256.as_bytes()))
    }

    /// Explicitly mark a started entry uncertain. Never reset to pending.
    pub fn require_reconciliation(&mut self, index: usize) -> Result<(), JournalError> {
        let index = i64::try_from(index).map_err(|_| JournalError::InvalidTransition)?;
        let tx = self
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        if tx.execute(
            "UPDATE entry SET state=4 WHERE ordinal=?1 AND state=1",
            [index],
        )? != 1
        {
            return Err(JournalError::InvalidTransition);
        }
        tx.commit()?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::local_discovery::LocalDiscovery;
    use crate::manifest::{ManifestLimits, build_manifest};
    use crate::provider::{OpaqueId, ProviderInstanceId};
    use std::fs;
    use std::num::NonZeroUsize;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    static NEXT: AtomicU64 = AtomicU64::new(0);

    struct Fixture(PathBuf);

    impl Fixture {
        fn new() -> Self {
            loop {
                let path = std::env::temp_dir().join(format!(
                    "storirelay-journal-{}-{}",
                    std::process::id(),
                    NEXT.fetch_add(1, Ordering::Relaxed)
                ));
                match fs::create_dir(&path) {
                    Ok(()) => return Self(path),
                    Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
                    Err(e) => panic!("fixture: {e}"),
                }
            }
        }

        fn manifest(&self, instance: &str) -> Manifest {
            let source = self.0.join("source");
            if !source.exists() {
                fs::create_dir(&source).unwrap();
                fs::create_dir(source.join("a")).unwrap();
                fs::write(source.join("a/資料.txt"), b"abc").unwrap();
                fs::write(source.join("z"), b"").unwrap();
            }
            let discovery = LocalDiscovery::snapshot(
                &source,
                ProviderInstanceId(OpaqueId::new(instance).unwrap()),
                NonZeroUsize::new(20).unwrap(),
            )
            .unwrap();
            build_manifest(
                &discovery,
                discovery.root(),
                ManifestLimits {
                    entries: 20,
                    pages: 20,
                    page_size: NonZeroUsize::new(2).unwrap(),
                    bytes: 1000,
                },
            )
            .unwrap()
        }

        fn path(&self) -> PathBuf {
            self.0.join("job.sqlite")
        }
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn folder() -> DestinationName {
        DestinationName::new("migration").unwrap()
    }

    fn receipt(bytes: u64) -> TransferReceipt {
        TransferReceipt {
            bytes,
            expected_size_matched: true,
            sha256: Sha256Digest::from_bytes([17; 32]),
            expected_checksum_matched: false,
            evidence: CommitEvidence::LocalOnly,
        }
    }

    #[cfg(any(target_os = "linux", target_os = "macos", windows))]
    fn synthetic_id(index: u8) -> [u8; 17] {
        let mut id = [0; 17];
        id[0] = 1;
        id[1] = 9;
        id[9] = index;
        id
    }

    #[cfg(any(target_os = "linux", target_os = "macos", windows))]
    #[test]
    fn stage_binding_requires_started_file_and_cannot_be_replaced() {
        let fixture = Fixture::new();
        let mut journal =
            Journal::create(&fixture.path(), &fixture.manifest("source"), &folder()).unwrap();
        let roots = NativeRoots {
            source: synthetic_id(1),
            destination_parent: synthetic_id(2),
            staging: None,
        };
        let parent = synthetic_id(3);
        let stage = NativeStageEvidence {
            directory: parent,
            file: synthetic_id(4),
            name: None,
        };
        journal.begin_bound_root(roots).unwrap();
        journal.record_bound_root(roots, parent).unwrap();
        assert_eq!(
            journal.record_stage(1, parent, stage.clone()),
            Err(JournalError::InvalidTransition)
        );
        journal.begin(0).unwrap();
        assert_eq!(
            journal.record_stage(0, parent, stage.clone()),
            Err(JournalError::InvalidTransition)
        );
        journal.record_directory(0).unwrap();
        journal.begin(1).unwrap();
        assert_eq!(
            journal.record_receipt(1, &receipt(3)),
            Err(JournalError::InvalidTransition)
        );
        let mut wrong = stage.clone();
        wrong.directory = synthetic_id(5);
        assert_eq!(
            journal.record_stage(1, parent, wrong),
            Err(JournalError::InvalidRecord)
        );
        journal.record_stage(1, parent, stage.clone()).unwrap();
        assert_eq!(
            journal.record_stage(1, parent, stage.clone()),
            Err(JournalError::InvalidTransition)
        );
        drop(journal);
        let mut journal = Journal::open(&fixture.path()).unwrap();
        let expected = vec![StageBinding {
            index: 1,
            destination_parent: parent,
            stage,
        }];
        assert_eq!(journal.stage_bindings().unwrap(), expected);
        assert_eq!(
            journal.checkpoints().unwrap()[1].state,
            CheckpointState::Started
        );
        journal.record_receipt(1, &receipt(3)).unwrap();
        drop(journal);
        let journal = Journal::open(&fixture.path()).unwrap();
        assert_eq!(journal.stage_bindings().unwrap(), expected);
        assert_eq!(
            journal.checkpoints().unwrap()[1].state,
            CheckpointState::LocalVerified
        );
    }

    #[cfg(any(target_os = "linux", target_os = "macos", windows))]
    #[test]
    fn marker_intent_is_atomic_and_malformed_evidence_is_refused() {
        let fixture = Fixture::new();
        let mut journal =
            Journal::create(&fixture.path(), &fixture.manifest("source"), &folder()).unwrap();
        let id = |index| {
            let mut id = [0; 17];
            id[0] = 2;
            id[1] = 9;
            id[9] = index;
            id
        };
        let roots = NativeRoots {
            source: id(1),
            destination_parent: id(2),
            staging: Some(id(3)),
        };
        assert_eq!(
            journal.begin_bound_root_with_marker(roots, Some(id(3))),
            Err(JournalError::InvalidRecord)
        );
        assert_eq!(journal.root_checkpoint().unwrap(), RootCheckpoint::Pending);
        assert_eq!(journal.session_marker().unwrap(), None);
        journal
            .begin_bound_root_with_marker(roots, Some(id(4)))
            .unwrap();
        drop(journal);
        let mut journal = Journal::open(&fixture.path()).unwrap();
        assert_eq!(journal.root_checkpoint().unwrap(), RootCheckpoint::Started);
        assert_eq!(journal.session_marker().unwrap(), Some(id(4)));
        assert_eq!(
            journal.begin_bound_root_with_marker(roots, Some(id(5))),
            Err(JournalError::InvalidTransition)
        );
        journal.record_bound_root(roots, id(5)).unwrap();
        journal
            .db
            .execute("UPDATE job SET session_marker=zeroblob(17)", [])
            .unwrap();
        drop(journal);
        assert!(matches!(
            Journal::open(&fixture.path()),
            Err(JournalError::InvalidRecord)
        ));
    }

    #[test]
    fn named_stage_binding_requires_exact_session_and_safe_generated_name() {
        let id = |index| {
            let mut id = [0; 17];
            id[0] = 2;
            id[1] = 9;
            id[9] = index;
            id
        };
        let root = RootEvidence {
            roots: NativeRoots {
                source: id(1),
                destination_parent: id(2),
                staging: Some(id(3)),
            },
            created: Some(id(4)),
        };
        let mut binding = StageBinding {
            index: 0,
            destination_parent: id(4),
            stage: NativeStageEvidence {
                directory: id(3),
                file: id(5),
                name: Some(".storirelay-123-0000000000000001".to_owned()),
            },
        };
        assert!(valid_stage_binding(root, &binding));
        for invalid in [None, Some("../file"), Some(".storirelay-lease-v1")] {
            binding.stage.name = invalid.map(str::to_owned);
            assert!(!valid_stage_binding(root, &binding));
        }
        binding.stage.name = Some(".storirelay-123-0000000000000001".to_owned());
        binding.stage.directory = id(6);
        assert!(!valid_stage_binding(root, &binding));
        binding.stage.directory = id(3);
        binding.stage.file[1] = 10;
        assert!(!valid_stage_binding(root, &binding));
    }

    #[cfg(any(target_os = "linux", target_os = "macos", windows))]
    #[test]
    fn malformed_stage_binding_is_rejected_on_reopen() {
        let fixture = Fixture::new();
        let mut journal =
            Journal::create(&fixture.path(), &fixture.manifest("source"), &folder()).unwrap();
        let roots = NativeRoots {
            source: synthetic_id(1),
            destination_parent: synthetic_id(2),
            staging: None,
        };
        let parent = synthetic_id(3);
        journal.begin_bound_root(roots).unwrap();
        journal.record_bound_root(roots, parent).unwrap();
        journal.begin(0).unwrap();
        journal.record_directory(0).unwrap();
        journal.begin(1).unwrap();
        journal
            .record_stage(
                1,
                parent,
                NativeStageEvidence {
                    directory: parent,
                    file: synthetic_id(4),
                    name: None,
                },
            )
            .unwrap();
        journal
            .db
            .execute("UPDATE stage_binding SET stage_file=zeroblob(17)", [])
            .unwrap();
        drop(journal);
        assert!(matches!(
            Journal::open(&fixture.path()),
            Err(JournalError::InvalidRecord)
        ));
    }

    #[cfg(any(target_os = "linux", target_os = "macos", windows))]
    #[test]
    fn bound_root_rejects_mismatch_and_preserves_evidence() {
        let fixture = Fixture::new();
        let mut journal =
            Journal::create(&fixture.path(), &fixture.manifest("source"), &folder()).unwrap();
        let roots = NativeRoots {
            source: synthetic_id(1),
            destination_parent: synthetic_id(2),
            staging: None,
        };
        let mut other = roots;
        other.destination_parent = synthetic_id(4);
        assert_eq!(journal.root_evidence().unwrap(), None);
        journal.begin_bound_root(roots).unwrap();
        assert_eq!(
            journal.begin_bound_root(other),
            Err(JournalError::InvalidTransition)
        );
        assert_eq!(
            journal.record_bound_root(other, synthetic_id(3)),
            Err(JournalError::InvalidTransition)
        );
        assert_eq!(
            journal.record_bound_root(roots, roots.source),
            Err(JournalError::InvalidRecord)
        );
        assert_eq!(journal.record_root(), Err(JournalError::InvalidTransition));
        drop(journal);
        let mut journal = Journal::open(&fixture.path()).unwrap();
        assert_eq!(
            journal.root_evidence().unwrap(),
            Some(RootEvidence {
                roots,
                created: None,
            })
        );
        journal.record_bound_root(roots, synthetic_id(3)).unwrap();
        drop(journal);
        let journal = Journal::open(&fixture.path()).unwrap();
        assert_eq!(
            journal.root_evidence().unwrap(),
            Some(RootEvidence {
                roots,
                created: Some(synthetic_id(3)),
            })
        );
    }

    #[cfg(any(target_os = "linux", target_os = "macos", windows))]
    #[test]
    fn malformed_native_evidence_is_rejected_on_reopen() {
        let fixture = Fixture::new();
        let mut journal =
            Journal::create(&fixture.path(), &fixture.manifest("source"), &folder()).unwrap();
        let roots = NativeRoots {
            source: synthetic_id(1),
            destination_parent: synthetic_id(2),
            staging: None,
        };
        journal.begin_bound_root(roots).unwrap();
        journal
            .db
            .execute("UPDATE job SET native_roots=zeroblob(34)", [])
            .unwrap();
        drop(journal);
        assert!(matches!(
            Journal::open(&fixture.path()),
            Err(JournalError::InvalidRecord)
        ));
    }

    #[test]
    fn root_intent_is_exclusive_and_survives_reopen() {
        let fixture = Fixture::new();
        let mut first =
            Journal::create(&fixture.path(), &fixture.manifest("source"), &folder()).unwrap();
        let mut second = Journal::open(&fixture.path()).unwrap();
        assert_eq!(first.root_checkpoint().unwrap(), RootCheckpoint::Pending);
        assert_eq!(first.begin(0), Err(JournalError::InvalidTransition));
        assert_eq!(first.record_root(), Err(JournalError::InvalidTransition));
        first.begin_root().unwrap();
        assert_eq!(second.begin_root(), Err(JournalError::InvalidTransition));
        assert_eq!(second.begin(0), Err(JournalError::InvalidTransition));
        drop(first);
        drop(second);
        let journal = Journal::open(&fixture.path()).unwrap();
        assert_eq!(journal.root_checkpoint().unwrap(), RootCheckpoint::Started);
    }

    #[test]
    fn root_completion_allows_entries_but_not_recreation() {
        let fixture = Fixture::new();
        let mut journal =
            Journal::create(&fixture.path(), &fixture.manifest("source"), &folder()).unwrap();
        journal.begin_root().unwrap();
        journal.record_root().unwrap();
        drop(journal);
        let mut journal = Journal::open(&fixture.path()).unwrap();
        assert_eq!(journal.root_checkpoint().unwrap(), RootCheckpoint::Created);
        assert_eq!(journal.begin_root(), Err(JournalError::InvalidTransition));
        assert_eq!(journal.record_root(), Err(JournalError::InvalidTransition));
        journal.begin(0).unwrap();
    }

    #[test]
    fn journal_persists_mapping_and_verified_checkpoints_across_reopen() {
        let fixture = Fixture::new();
        let manifest = fixture.manifest("source");
        let mut journal = Journal::create(&fixture.path(), &manifest, &folder()).unwrap();
        assert!(journal.matches_manifest(&manifest, &folder()).unwrap());
        assert!(
            journal
                .checkpoints()
                .unwrap()
                .iter()
                .all(|x| x.state == CheckpointState::Pending)
        );
        journal.begin_root().unwrap();
        journal.record_root().unwrap();
        journal.begin(0).unwrap();
        journal.record_directory(0).unwrap();
        journal.begin(1).unwrap();
        journal.record_receipt(1, &receipt(3)).unwrap();
        journal.begin(2).unwrap();
        drop(journal);
        let mut journal = Journal::open(&fixture.path()).unwrap();
        let rows = journal.checkpoints().unwrap();
        assert_eq!(rows[0].state, CheckpointState::DirectoryRecorded);
        assert_eq!(rows[1].state, CheckpointState::LocalVerified);
        assert_eq!(rows[1].checksum, Some(receipt(3).sha256));
        assert_eq!(rows[2].state, CheckpointState::Started);
        assert_eq!(journal.begin(2), Err(JournalError::InvalidTransition));
        journal.require_reconciliation(2).unwrap();
        drop(journal);
        let journal = Journal::open(&fixture.path()).unwrap();
        assert_eq!(
            journal.checkpoints().unwrap()[2].state,
            CheckpointState::NeedsReconciliation
        );
        assert!(journal.matches_manifest(&manifest, &folder()).unwrap());
        assert!(
            !journal
                .matches_manifest(&manifest, &DestinationName::new("other").unwrap())
                .unwrap()
        );
        assert!(
            !journal
                .matches_manifest(&fixture.manifest("different"), &folder())
                .unwrap()
        );
    }

    #[test]
    fn journal_rejects_out_of_order_and_wrong_kind_or_size_receipts() {
        let fixture = Fixture::new();
        let mut journal =
            Journal::create(&fixture.path(), &fixture.manifest("source"), &folder()).unwrap();
        assert_eq!(journal.begin(1), Err(JournalError::InvalidTransition));
        assert_eq!(
            journal.record_directory(0),
            Err(JournalError::InvalidTransition)
        );
        journal.begin_root().unwrap();
        journal.record_root().unwrap();
        journal.begin(0).unwrap();
        assert_eq!(
            journal.record_receipt(0, &receipt(0)),
            Err(JournalError::InvalidTransition)
        );
        journal.record_directory(0).unwrap();
        journal.begin(1).unwrap();
        assert_eq!(
            journal.record_receipt(1, &receipt(4)),
            Err(JournalError::InvalidTransition)
        );
        assert_eq!(
            journal.record_directory(1),
            Err(JournalError::InvalidTransition)
        );
        let mut remote = receipt(3);
        remote.evidence = CommitEvidence::RemoteConfirmed;
        assert_eq!(
            journal.record_receipt(1, &remote),
            Err(JournalError::ReceiptMismatch)
        );
        assert_eq!(journal.begin(2), Err(JournalError::InvalidTransition));
        journal.require_reconciliation(1).unwrap();
        assert_eq!(
            journal.record_receipt(1, &receipt(3)),
            Err(JournalError::InvalidTransition)
        );
        assert_eq!(journal.begin(1), Err(JournalError::InvalidTransition));
        assert_eq!(journal.begin(2), Err(JournalError::InvalidTransition));
    }

    #[test]
    fn journal_refuses_missing_existing_and_incompatible_database() {
        let fixture = Fixture::new();
        let path = fixture.path();
        assert!(Journal::open(&path).is_err());
        assert!(!path.exists());
        fs::write(&path, b"existing").unwrap();
        assert!(matches!(
            Journal::create(&path, &fixture.manifest("source"), &folder()),
            Err(JournalError::Io)
        ));
        assert_eq!(fs::read(&path).unwrap(), b"existing");
        fs::remove_file(&path).unwrap();
        let db = Connection::open(&path).unwrap();
        db.pragma_update(None, "application_id", APPLICATION_ID)
            .unwrap();
        db.pragma_update(None, "user_version", SCHEMA_VERSION + 1)
            .unwrap();
        drop(db);
        assert!(matches!(
            Journal::open(&path),
            Err(JournalError::UnsupportedSchema)
        ));
    }

    #[test]
    fn journal_second_connection_cannot_claim_started_entry() {
        let fixture = Fixture::new();
        let mut first =
            Journal::create(&fixture.path(), &fixture.manifest("source"), &folder()).unwrap();
        let mut second = Journal::open(&fixture.path()).unwrap();
        first.begin_root().unwrap();
        first.record_root().unwrap();
        first.begin(0).unwrap();
        assert_eq!(second.begin(0), Err(JournalError::InvalidTransition));
        assert_eq!(second.begin(1), Err(JournalError::InvalidTransition));
        assert_eq!(
            second.checkpoints().unwrap()[0].state,
            CheckpointState::Started
        );
    }

    #[test]
    fn journal_rolled_back_transaction_does_not_advance_checkpoint() {
        let fixture = Fixture::new();
        let mut journal =
            Journal::create(&fixture.path(), &fixture.manifest("source"), &folder()).unwrap();
        {
            let tx = journal
                .db
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .unwrap();
            tx.execute("UPDATE entry SET state=1 WHERE ordinal=0", [])
                .unwrap();
        }
        assert_eq!(
            journal.checkpoints().unwrap()[0].state,
            CheckpointState::Pending
        );
        journal.begin_root().unwrap();
        journal.record_root().unwrap();
        journal.begin(0).unwrap();
        assert_eq!(
            journal.checkpoints().unwrap()[0].state,
            CheckpointState::Started
        );
    }

    #[test]
    #[ignore = "only invoked as a subprocess by the crash recovery test"]
    fn journal_crash_worker() {
        let path = PathBuf::from(
            std::env::var_os("STORIRELAY_TEST_CRASH_DB").expect("test fixture database"),
        );
        let mut journal = Journal::open(&path).unwrap();
        journal.begin(0).unwrap();
        let tx = journal
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .unwrap();
        tx.execute("UPDATE entry SET state=2 WHERE ordinal=0", [])
            .unwrap();
        // Terminate without dropping the transaction or connection.
        std::process::exit(77);
    }

    #[test]
    fn journal_process_exit_preserves_committed_intent_not_uncommitted_completion() {
        let fixture = Fixture::new();
        let mut journal =
            Journal::create(&fixture.path(), &fixture.manifest("source"), &folder()).unwrap();
        journal.begin_root().unwrap();
        journal.record_root().unwrap();
        drop(journal);
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "journal::tests::journal_crash_worker",
                "--ignored",
            ])
            .env("STORIRELAY_TEST_CRASH_DB", fixture.path())
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(77));
        let journal = Journal::open(&fixture.path()).unwrap();
        let rows = journal.checkpoints().unwrap();
        assert_eq!(rows[0].state, CheckpointState::Started);
        assert_eq!(rows[1].state, CheckpointState::Pending);
    }
}
