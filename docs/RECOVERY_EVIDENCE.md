# Proposed recovery evidence envelope (v1)

This is a structural format and candidate matrix, not durable native identity proof. `recovery_evidence::RecoveryEvidence` has an allocation-free, strict encoder and decoder. No current adapter captures or authenticates these records and no filesystem is approved for recovery. The existing journal schema remains unchanged; there is no import, migration, authorization issuance or recovery execution path. See [recovery policy](RECOVERY_POLICY.md).

## Fixed-width record

An encoded v1 record contains exactly 268 bytes. Integer tags below are wire values, not implicit Rust enum discriminants except the explicitly represented filesystem enum. Multi-byte integers are little-endian. Reject wrong magic, wrong length (including trailing bytes), unknown versions or tags, unlisted platform/filesystem combinations, invalid role/ordinal pairs, absent required values and incorrect optional fields.

| Byte offset | Width | Value |
| --- | --- | --- |
| 0 | 4 | ASCII magic SRED |
| 4 | 1 | Envelope version 1 |
| 5 | 1 | Platform: 1 Linux, 2 macOS, 3 Windows |
| 6 | 1 | Filesystem: 1 ext4, 2 XFS, 3 Btrfs, 4 APFS, 5 NTFS, 6 ReFS, 7 other local, 8 remote/virtual, 9 unknown; only candidate pairs parse |
| 7 | 1 | Role tag below |
| 8 | 4 | Manifest ordinal for entry roles, all ones for root/session roles |
| 12 | 32 | Opaque, nonzero job identifier |
| 44 | 32 | Commitment to the exact original canonical reviewed manifest |
| 76 | 32 | Proof-scheme identifier (future versioned native encoding/profile) |
| 108 | 32 | Volume identity commitment |
| 140 | 32 | Native object identity commitment |
| 172 | 32 | Independent object incarnation/continuity evidence commitment |
| 204 | 32 | Source-file revision commitment; zero for other roles |
| 236 | 32 | Opaque authorization-store record reference; zero for non-root-access roles |

Each required value must be nonzero. All-zero optional slots are the canonical absent encoding. There are no variable lengths, names, arbitrary permission bits, paths, raw native handles, bookmarks, credential bytes or access tokens in the format. Authorization references are opaque identifiers, never credentials; a future store must validate the retrieved record's job, role, exact root and scope and must reauthorize the live handle. The codec cannot authenticate what an arbitrary caller places in any opaque field, so encoded bytes are private metadata even though ordinary Debug output redacts all values.

The job identifier and manifest commitment are context bindings, not proofs of provenance or integrity. A future scheme must specify domain-separated canonical commitment inputs (including native proof version, platform and filesystem profile), original capture lifecycle, revision semantics, and a trusted validation mechanism. Hashing a path, inode, timestamp, legacy identifier or fabricated generation does not create durable evidence. The proposed format stores commitments, not sufficient native proof to reopen an object; if a validated scheme needs additional protected proof material, its storage and access protocol require separate review. There is no approved proof scheme today. Existing 17-byte advisory native identifiers cannot be decoded as v1 records, and no constructor upgrades them.

### Role tags and scope

| Tag | Role | Ordinal | Authorization reference |
| --- | --- | --- | --- |
| 1 | Source root | Absent | Required, read-only source |
| 2 | Destination parent | Absent | Required, scoped destination parent |
| 3 | Created destination root | Absent | None; derived from parent |
| 4 | Named staging directory | Absent | Required, private staging |
| 5 | Session marker | Absent | None; derived from staging |
| 6 | Source file | Required | None; source-file revision mandatory |
| 7 | Source directory | Required | None |
| 8 | Destination directory | Required | None |
| 9 | Named stage file | Required | None |
| 10 | Published file | Required | None |

Entry ordinals are strictly below the existing manifest entry bound (10,000 in the current schema), not a claim that the actual manifest contains that index. The record's role dictates which authorization scope may be referenced, never a caller-selected permission mask. Linux rejects named staging directory, marker and named stage file roles because the current Linux engine uses unnamed stages. A later trusted job-level verifier must check actual manifest kind, ordinal, parent lineage, role cardinality, coverage, duplicate bindings, publication and stage relationships. Single-record structural validation does not imply a consistent or complete job.

## Filesystem matrix

| Platform | Candidate native local filesystems | Recovery support today |
| --- | --- | --- |
| Linux | ext4, XFS, Btrfs | Unvalidated; denied |
| macOS | APFS | Unvalidated; denied |
| Windows | NTFS, ReFS | Unvalidated; denied |
| All others, cross-platform combinations, unknown, remote or virtual | None | Unsupported; denied |

The list prioritizes future evaluation; it is not native filesystem detection. The decoder rejects unlisted pairs; the policy still refuses every candidate, including when a fresh inspection matches. The actual filesystem and mount semantics must be observed with authorized handles rather than inferred from a caller's enum or path. A local filesystem label alone cannot establish that a cloud placeholder is resident or that a mount alias is safe. Each eventual support profile must independently validate volume continuity, object incarnation/reuse, cloned/restored volumes and mounts, reauthorization, exclusive ownership, confinement, crash durability and object-role semantics on that native filesystem.

References motivating the pending platform-specific design:

- [Linux file handles and mount IDs](https://man7.org/linux/man-pages/man2/open_by_handle_at.2.html): assess stale handles, filesystem support, privileges and nonpersistent mount IDs; do not assume inode or mount equality is sufficient.
- [Apple App Sandbox file access](https://developer.apple.com/documentation/security/accessing-files-from-the-macos-app-sandbox): separately validate resolved bookmark staleness and live security-scope acquisition/lifetime; a stored reference cannot supply either.
- [Windows FILE_ID_INFO](https://learn.microsoft.com/en-us/windows/win32/api/winbase/ns-winbase-file_id_info) and [BY_HANDLE_FILE_INFORMATION](https://learn.microsoft.com/en-us/windows/win32/api/fileapi/ns-fileapi-by_handle_file_information): evaluate full-width identities and native volume evidence, particularly ReFS; equality of open-handle identifiers is not itself proof of historical continuity.

## Integration sequence

First review concrete native proof schemes and filesystem profiles, including reproducible replacement, reuse, reformat, mount/alias, restart and revoked-access tests. Then design original lifecycle capture and a private persisted evidence-set schema with trusted provenance, cross-record bindings and transactional consistency. Only a separately reviewed trusted producer under live authorization and exclusive ownership may authenticate evidence. Until then even a byte-perfect roundtrip cannot enable a recovery intent. No legacy journal data is backfilled or reinterpreted.

The first [Linux native identity experiment](LINUX_IDENTITY_PROBE.md) observes live mount and object metadata and detects replacement while a handle is held. It deliberately has no conversion to this envelope and does not approve a proof scheme or filesystem.
