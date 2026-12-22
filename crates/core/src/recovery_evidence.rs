//! Versioned recovery evidence envelope, not authenticated native proof.
//!
//! No filesystem is validated for recovery execution. The codec accepts only
//! structurally valid, untrusted records for explicitly listed candidates.

use crate::manifest::MAX_MANIFEST_ENTRIES;
use crate::recovery_policy::RecoveryPlatform;
use std::fmt;

const MAGIC: &[u8; 4] = b"SRED";
pub const EVIDENCE_VERSION: u8 = 1;
const HEADER_BYTES: usize = 12;
const VALUE_BYTES: usize = 32;
pub const EVIDENCE_BYTES: usize = HEADER_BYTES + 8 * VALUE_BYTES;
const NO_ORDINAL: u32 = u32::MAX;
const ZERO: [u8; VALUE_BYTES] = [0; VALUE_BYTES];

/// Design candidates, not a detected filesystem or a supported recovery route.
/// Remote, virtual, synced-placeholder and ambiguous mounts need independent
/// rejection even on a candidate filesystem.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum RecoveryFilesystem {
    Ext4 = 1,
    Xfs = 2,
    Btrfs = 3,
    Apfs = 4,
    Ntfs = 5,
    Refs = 6,
    OtherLocal = 7,
    RemoteOrVirtual = 8,
    Unknown = 9,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FilesystemRecoverySupport {
    CandidateUnvalidated,
    Unsupported,
}

/// Pure design matrix. No result constitutes a positive support decision.
pub fn filesystem_recovery_support(
    platform: RecoveryPlatform,
    filesystem: RecoveryFilesystem,
) -> FilesystemRecoverySupport {
    use RecoveryFilesystem as Fs;
    use RecoveryPlatform as Os;
    if matches!(
        (platform, filesystem),
        (Os::Linux, Fs::Ext4 | Fs::Xfs | Fs::Btrfs)
            | (Os::MacOs, Fs::Apfs)
            | (Os::Windows, Fs::Ntfs | Fs::Refs)
    ) {
        FilesystemRecoverySupport::CandidateUnvalidated
    } else {
        FilesystemRecoverySupport::Unsupported
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EvidenceRole {
    SourceRoot,
    DestinationParent,
    CreatedDestinationRoot,
    NamedStageDirectory,
    SessionMarker,
    SourceFile(u32),
    SourceDirectory(u32),
    DestinationDirectory(u32),
    NamedStageFile(u32),
    PublishedFile(u32),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthorizationScope {
    ReadSource,
    DestinationParent,
    PrivateStaging,
}

impl EvidenceRole {
    /// Required future root reauthorization scope. This represents intent,
    /// not an access grant; descendant roles use their root's authorization.
    pub fn authorization_scope(self) -> Option<AuthorizationScope> {
        match self {
            Self::SourceRoot => Some(AuthorizationScope::ReadSource),
            Self::DestinationParent => Some(AuthorizationScope::DestinationParent),
            Self::NamedStageDirectory => Some(AuthorizationScope::PrivateStaging),
            _ => None,
        }
    }

    fn named_stage(self) -> bool {
        matches!(
            self,
            Self::NamedStageDirectory | Self::SessionMarker | Self::NamedStageFile(_)
        )
    }

    fn tag_and_ordinal(self) -> (u8, u32) {
        match self {
            Self::SourceRoot => (1, NO_ORDINAL),
            Self::DestinationParent => (2, NO_ORDINAL),
            Self::CreatedDestinationRoot => (3, NO_ORDINAL),
            Self::NamedStageDirectory => (4, NO_ORDINAL),
            Self::SessionMarker => (5, NO_ORDINAL),
            Self::SourceFile(index) => (6, index),
            Self::SourceDirectory(index) => (7, index),
            Self::DestinationDirectory(index) => (8, index),
            Self::NamedStageFile(index) => (9, index),
            Self::PublishedFile(index) => (10, index),
        }
    }

    fn from_tag(tag: u8, ordinal: u32) -> Result<Self, EvidenceFormatError> {
        use EvidenceFormatError as Error;
        let role = match tag {
            1 => Self::SourceRoot,
            2 => Self::DestinationParent,
            3 => Self::CreatedDestinationRoot,
            4 => Self::NamedStageDirectory,
            5 => Self::SessionMarker,
            6 => Self::SourceFile(ordinal),
            7 => Self::SourceDirectory(ordinal),
            8 => Self::DestinationDirectory(ordinal),
            9 => Self::NamedStageFile(ordinal),
            10 => Self::PublishedFile(ordinal),
            _ => return Err(Error::Role),
        };
        if role.tag_and_ordinal().1 != ordinal {
            return Err(Error::Ordinal);
        }
        Ok(role)
    }
}

/// Proposed fields supplied by an untrusted decoder or a future native
/// producer. The proof scheme identifies separately specified canonical native
/// evidence encoding; no such scheme is approved in the current build.
/// All commitments and opaque references are nonzero 32-byte values.
/// Authorization references locate records in a protected store, not raw
/// bookmarks, paths, tokens, native handles, or access grants.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct EvidenceFields {
    pub platform: RecoveryPlatform,
    pub filesystem: RecoveryFilesystem,
    pub role: EvidenceRole,
    pub job_id: [u8; VALUE_BYTES],
    pub manifest_commitment: [u8; VALUE_BYTES],
    pub proof_scheme: [u8; VALUE_BYTES],
    pub volume_commitment: [u8; VALUE_BYTES],
    pub object_commitment: [u8; VALUE_BYTES],
    pub incarnation_commitment: [u8; VALUE_BYTES],
    /// Required only for a source-file slot. Not established by path/size.
    pub source_revision: Option<[u8; VALUE_BYTES]>,
    pub authorization_ref: Option<[u8; VALUE_BYTES]>,
}

impl fmt::Debug for EvidenceFields {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EvidenceFields")
            .field("platform", &self.platform)
            .field("filesystem", &self.filesystem)
            .field("role", &self.role)
            .finish_non_exhaustive()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EvidenceFormatError {
    Length,
    Magic,
    Version,
    Platform,
    Filesystem,
    UnsupportedPair,
    Role,
    Ordinal,
    NamedStageUnavailable,
    MissingRequiredValue,
    MissingSourceRevision,
    UnexpectedSourceRevision,
    MissingAuthorizationReference,
    UnexpectedAuthorizationReference,
}

/// A structurally validated envelope only. Decoding, equality and context
/// comparison do not establish identity continuity or authorize recovery.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RecoveryEvidence {
    fields: EvidenceFields,
}

impl RecoveryEvidence {
    pub fn new(fields: EvidenceFields) -> Result<Self, EvidenceFormatError> {
        use EvidenceFormatError as Error;
        if filesystem_recovery_support(fields.platform, fields.filesystem)
            != FilesystemRecoverySupport::CandidateUnvalidated
        {
            return Err(Error::UnsupportedPair);
        }
        if fields.role.named_stage() && fields.platform == RecoveryPlatform::Linux {
            return Err(Error::NamedStageUnavailable);
        }
        let (tag, ordinal) = fields.role.tag_and_ordinal();
        if tag >= 6
            && !usize::try_from(ordinal).is_ok_and(|index| index < MAX_MANIFEST_ENTRIES)
        {
            return Err(Error::Ordinal);
        }
        if [
            fields.job_id,
            fields.manifest_commitment,
            fields.proof_scheme,
            fields.volume_commitment,
            fields.object_commitment,
            fields.incarnation_commitment,
        ]
        .contains(&ZERO)
        {
            return Err(Error::MissingRequiredValue);
        }
        match (fields.role, fields.source_revision) {
            (EvidenceRole::SourceFile(_), Some(value)) if value != ZERO => {}
            (EvidenceRole::SourceFile(_), _) => return Err(Error::MissingSourceRevision),
            (_, Some(_)) => return Err(Error::UnexpectedSourceRevision),
            (_, None) => {}
        }
        match (fields.role.authorization_scope(), fields.authorization_ref) {
            (Some(_), Some(value)) if value != ZERO => {}
            (Some(_), _) => return Err(Error::MissingAuthorizationReference),
            (None, Some(_)) => return Err(Error::UnexpectedAuthorizationReference),
            (None, None) => {}
        }
        Ok(Self { fields })
    }

    pub fn fields(&self) -> &EvidenceFields {
        &self.fields
    }

    /// Compare only the encoded context, not the native evidence. A matching
    /// record is still potentially fabricated or stale.
    pub fn matches_binding(
        &self,
        job_id: &[u8; VALUE_BYTES],
        manifest_commitment: &[u8; VALUE_BYTES],
        role: EvidenceRole,
    ) -> bool {
        &self.fields.job_id == job_id
            && &self.fields.manifest_commitment == manifest_commitment
            && self.fields.role == role
    }

    /// Canonical fixed-width v1 encoding. Keep the bytes in private storage;
    /// opaque values may still correlate objects and jobs.
    pub fn encode(&self) -> [u8; EVIDENCE_BYTES] {
        let mut bytes = [0; EVIDENCE_BYTES];
        bytes[..4].copy_from_slice(MAGIC);
        bytes[4] = EVIDENCE_VERSION;
        bytes[5] = match self.fields.platform {
            RecoveryPlatform::Linux => 1,
            RecoveryPlatform::MacOs => 2,
            RecoveryPlatform::Windows => 3,
            RecoveryPlatform::Unsupported => 0,
        };
        bytes[6] = self.fields.filesystem as u8;
        let (tag, ordinal) = self.fields.role.tag_and_ordinal();
        bytes[7] = tag;
        bytes[8..HEADER_BYTES].copy_from_slice(&ordinal.to_le_bytes());
        for (chunk, value) in bytes[HEADER_BYTES..].chunks_exact_mut(VALUE_BYTES).zip([
            self.fields.job_id,
            self.fields.manifest_commitment,
            self.fields.proof_scheme,
            self.fields.volume_commitment,
            self.fields.object_commitment,
            self.fields.incarnation_commitment,
            self.fields.source_revision.unwrap_or(ZERO),
            self.fields.authorization_ref.unwrap_or(ZERO),
        ]) {
            chunk.copy_from_slice(&value);
        }
        bytes
    }

    /// Reject unknown versions, malformed lengths, invalid slots and
    /// inconsistent scope. No allocation, filesystem access or authentication.
    pub fn decode(bytes: &[u8]) -> Result<Self, EvidenceFormatError> {
        use EvidenceFormatError as Error;
        if bytes.len() != EVIDENCE_BYTES {
            return Err(Error::Length);
        }
        if &bytes[..4] != MAGIC {
            return Err(Error::Magic);
        }
        if bytes[4] != EVIDENCE_VERSION {
            return Err(Error::Version);
        }
        let platform = match bytes[5] {
            1 => RecoveryPlatform::Linux,
            2 => RecoveryPlatform::MacOs,
            3 => RecoveryPlatform::Windows,
            _ => return Err(Error::Platform),
        };
        let filesystem = match bytes[6] {
            1 => RecoveryFilesystem::Ext4,
            2 => RecoveryFilesystem::Xfs,
            3 => RecoveryFilesystem::Btrfs,
            4 => RecoveryFilesystem::Apfs,
            5 => RecoveryFilesystem::Ntfs,
            6 => RecoveryFilesystem::Refs,
            7 => RecoveryFilesystem::OtherLocal,
            8 => RecoveryFilesystem::RemoteOrVirtual,
            9 => RecoveryFilesystem::Unknown,
            _ => return Err(Error::Filesystem),
        };
        let ordinal = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
        let role = EvidenceRole::from_tag(bytes[7], ordinal)?;
        let mut values = bytes[HEADER_BYTES..].chunks_exact(VALUE_BYTES);
        let mut next = || -> Result<[u8; VALUE_BYTES], EvidenceFormatError> {
            values
                .next()
                .ok_or(Error::Length)?
                .try_into()
                .map_err(|_| Error::Length)
        };
        let optional = |value| (value != ZERO).then_some(value);
        Self::new(EvidenceFields {
            platform,
            filesystem,
            role,
            job_id: next()?,
            manifest_commitment: next()?,
            proof_scheme: next()?,
            volume_commitment: next()?,
            object_commitment: next()?,
            incarnation_commitment: next()?,
            source_revision: optional(next()?),
            authorization_ref: optional(next()?),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::recovery_policy::{RecoveryIntent, authorize_recovery};

    fn fields(role: EvidenceRole) -> EvidenceFields {
        EvidenceFields {
            platform: RecoveryPlatform::MacOs,
            filesystem: RecoveryFilesystem::Apfs,
            role,
            job_id: [1; VALUE_BYTES],
            manifest_commitment: [2; VALUE_BYTES],
            proof_scheme: [3; VALUE_BYTES],
            volume_commitment: [4; VALUE_BYTES],
            object_commitment: [5; VALUE_BYTES],
            incarnation_commitment: [6; VALUE_BYTES],
            source_revision: matches!(role, EvidenceRole::SourceFile(_))
                .then_some([7; VALUE_BYTES]),
            authorization_ref: role.authorization_scope().map(|_| [8; VALUE_BYTES]),
        }
    }

    #[test]
    fn matrix_lists_only_unvalidated_native_candidates() {
        use FilesystemRecoverySupport as Support;
        use RecoveryFilesystem as Fs;
        use RecoveryPlatform as Os;
        for os in [Os::Linux, Os::MacOs, Os::Windows, Os::Unsupported] {
            for fs in [
                Fs::Ext4,
                Fs::Xfs,
                Fs::Btrfs,
                Fs::Apfs,
                Fs::Ntfs,
                Fs::Refs,
                Fs::OtherLocal,
                Fs::RemoteOrVirtual,
                Fs::Unknown,
            ] {
                let expected = match os {
                    Os::Linux if [Fs::Ext4, Fs::Xfs, Fs::Btrfs].contains(&fs) => {
                        Support::CandidateUnvalidated
                    }
                    Os::MacOs if fs == Fs::Apfs => Support::CandidateUnvalidated,
                    Os::Windows if [Fs::Ntfs, Fs::Refs].contains(&fs) => {
                        Support::CandidateUnvalidated
                    }
                    _ => Support::Unsupported,
                };
                assert_eq!(filesystem_recovery_support(os, fs), expected);
            }
        }
    }

    #[test]
    fn canonical_roundtrip_preserves_every_role_and_exact_binding() {
        let roles = [
            EvidenceRole::SourceRoot,
            EvidenceRole::DestinationParent,
            EvidenceRole::CreatedDestinationRoot,
            EvidenceRole::NamedStageDirectory,
            EvidenceRole::SessionMarker,
            EvidenceRole::SourceFile(0),
            EvidenceRole::SourceDirectory(1),
            EvidenceRole::DestinationDirectory(2),
            EvidenceRole::NamedStageFile(3),
            EvidenceRole::PublishedFile(4),
        ];
        for role in roles {
            let original = RecoveryEvidence::new(fields(role)).unwrap();
            let encoded = original.encode();
            assert_eq!(encoded.len(), EVIDENCE_BYTES);
            assert_eq!(&encoded[..7], b"SRED\x01\x02\x04");
            let decoded = RecoveryEvidence::decode(&encoded).unwrap();
            assert_eq!(decoded, original);
            assert_eq!(decoded.encode(), encoded);
            assert!(decoded.matches_binding(&[1; VALUE_BYTES], &[2; VALUE_BYTES], role));
            assert!(!decoded.matches_binding(&[9; VALUE_BYTES], &[2; VALUE_BYTES], role));
            assert!(!decoded.matches_binding(&[1; VALUE_BYTES], &[9; VALUE_BYTES], role));
            let different_role = if role == EvidenceRole::SourceRoot {
                EvidenceRole::DestinationParent
            } else {
                EvidenceRole::SourceRoot
            };
            assert!(!decoded.matches_binding(
                &[1; VALUE_BYTES],
                &[2; VALUE_BYTES],
                different_role
            ));
        }
        let source = RecoveryEvidence::new(fields(EvidenceRole::SourceFile(0))).unwrap();
        assert!(!source.matches_binding(
            &[1; VALUE_BYTES],
            &[2; VALUE_BYTES],
            EvidenceRole::SourceFile(1)
        ));
        assert_eq!(&source.encode()[7..12], &[6, 0, 0, 0, 0]);
        assert_eq!(
            &RecoveryEvidence::new(fields(EvidenceRole::SourceRoot))
                .unwrap()
                .encode()[7..12],
            &[1, 255, 255, 255, 255]
        );
    }

    #[test]
    fn decode_rejects_truncation_trailing_bytes_and_legacy_ids() {
        let record = RecoveryEvidence::new(fields(EvidenceRole::SourceRoot)).unwrap();
        let bytes = record.encode();
        for length in 0..EVIDENCE_BYTES {
            assert_eq!(
                RecoveryEvidence::decode(&bytes[..length]),
                Err(EvidenceFormatError::Length)
            );
        }
        let mut extra = bytes.to_vec();
        extra.push(0);
        assert_eq!(
            RecoveryEvidence::decode(&extra),
            Err(EvidenceFormatError::Length)
        );
        // Historical root identity uses a platform tag and two native u64s.
        assert_eq!(
            RecoveryEvidence::decode(&[1; 17]),
            Err(EvidenceFormatError::Length)
        );
    }

    #[test]
    fn rejects_bad_tags_ordinals_and_unlisted_pairs() {
        use EvidenceFormatError as Error;
        let record = RecoveryEvidence::new(fields(EvidenceRole::SourceRoot)).unwrap();
        let original = record.encode();
        for (offset, value, error) in [
            (0, 0, Error::Magic),
            (4, 2, Error::Version),
            (5, 0, Error::Platform),
            (6, 0, Error::Filesystem),
            (6, RecoveryFilesystem::Ntfs as u8, Error::UnsupportedPair),
            (7, 0, Error::Role),
            (8, 0, Error::Ordinal),
        ] {
            let mut modified = original;
            modified[offset] = value;
            assert_eq!(RecoveryEvidence::decode(&modified), Err(error));
        }
        let invalid = fields(EvidenceRole::PublishedFile(MAX_MANIFEST_ENTRIES as u32));
        assert_eq!(RecoveryEvidence::new(invalid), Err(Error::Ordinal));
        let valid = fields(EvidenceRole::PublishedFile(MAX_MANIFEST_ENTRIES as u32 - 1));
        assert!(RecoveryEvidence::new(valid).is_ok());
        let mut invalid = fields(EvidenceRole::SourceFile(u32::MAX));
        assert_eq!(RecoveryEvidence::new(invalid), Err(Error::Ordinal));
        invalid.platform = RecoveryPlatform::Unsupported;
        assert_eq!(RecoveryEvidence::new(invalid), Err(Error::UnsupportedPair));
    }

    #[test]
    fn required_commitments_and_role_specific_fields_fail_closed() {
        use EvidenceFormatError as Error;
        let source = RecoveryEvidence::new(fields(EvidenceRole::SourceFile(0))).unwrap();
        for slot in 0..6 {
            let mut bytes = source.encode();
            let start = HEADER_BYTES + slot * VALUE_BYTES;
            bytes[start..start + VALUE_BYTES].fill(0);
            assert_eq!(
                RecoveryEvidence::decode(&bytes),
                Err(Error::MissingRequiredValue)
            );
        }
        let mut bytes = source.encode();
        bytes[HEADER_BYTES + 6 * VALUE_BYTES..HEADER_BYTES + 7 * VALUE_BYTES].fill(0);
        assert_eq!(
            RecoveryEvidence::decode(&bytes),
            Err(Error::MissingSourceRevision)
        );
        let mut candidate = fields(EvidenceRole::SourceFile(0));
        candidate.authorization_ref = Some([8; VALUE_BYTES]);
        assert_eq!(
            RecoveryEvidence::new(candidate),
            Err(Error::UnexpectedAuthorizationReference)
        );
        candidate = fields(EvidenceRole::SourceRoot);
        candidate.source_revision = Some([7; VALUE_BYTES]);
        assert_eq!(
            RecoveryEvidence::new(candidate),
            Err(Error::UnexpectedSourceRevision)
        );
        candidate = fields(EvidenceRole::SourceRoot);
        candidate.authorization_ref = Some(ZERO);
        assert_eq!(
            RecoveryEvidence::new(candidate),
            Err(Error::MissingAuthorizationReference)
        );
    }

    #[test]
    fn scopes_are_derived_from_root_roles_not_caller_permissions() {
        assert_eq!(
            EvidenceRole::SourceRoot.authorization_scope(),
            Some(AuthorizationScope::ReadSource)
        );
        assert_eq!(
            EvidenceRole::DestinationParent.authorization_scope(),
            Some(AuthorizationScope::DestinationParent)
        );
        assert_eq!(
            EvidenceRole::NamedStageDirectory.authorization_scope(),
            Some(AuthorizationScope::PrivateStaging)
        );
        assert_eq!(
            EvidenceRole::CreatedDestinationRoot.authorization_scope(),
            None
        );
        assert_eq!(EvidenceRole::PublishedFile(0).authorization_scope(), None);
    }

    #[test]
    fn linux_records_cannot_describe_named_staging_and_windows_roundtrips() {
        for role in [
            EvidenceRole::NamedStageDirectory,
            EvidenceRole::SessionMarker,
            EvidenceRole::NamedStageFile(0),
        ] {
            let mut candidate = fields(role);
            candidate.platform = RecoveryPlatform::Linux;
            candidate.filesystem = RecoveryFilesystem::Ext4;
            assert_eq!(
                RecoveryEvidence::new(candidate),
                Err(EvidenceFormatError::NamedStageUnavailable)
            );
        }
        for (platform, filesystem) in [
            (RecoveryPlatform::Linux, RecoveryFilesystem::Xfs),
            (RecoveryPlatform::Windows, RecoveryFilesystem::Ntfs),
            (RecoveryPlatform::Windows, RecoveryFilesystem::Refs),
        ] {
            let mut candidate = fields(EvidenceRole::SourceRoot);
            candidate.platform = platform;
            candidate.filesystem = filesystem;
            let record = RecoveryEvidence::new(candidate).unwrap();
            assert_eq!(RecoveryEvidence::decode(&record.encode()), Ok(record));
        }
    }

    #[test]
    fn diagnostics_redact_values_and_valid_encoding_never_grants_authority() {
        let record = RecoveryEvidence::new(fields(EvidenceRole::SourceRoot)).unwrap();
        let decoded = RecoveryEvidence::decode(&record.encode()).unwrap();
        let debug = format!("{decoded:?}");
        assert!(debug.contains("SourceRoot"));
        for sensitive in [
            "job_id",
            "manifest_commitment",
            "proof_scheme",
            "authorization_ref",
            "object_commitment",
        ] {
            assert!(!debug.contains(sensitive));
        }
        assert!(authorize_recovery(RecoveryIntent::ResumeJob).is_err());
        assert!(authorize_recovery(RecoveryIntent::RetryInterruptedEntry).is_err());
        assert!(authorize_recovery(RecoveryIntent::AdoptPublishedEntry).is_err());
        assert!(authorize_recovery(RecoveryIntent::RemoveNamedStage).is_err());
    }
}
