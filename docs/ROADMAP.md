# Roadmap
Versions are sequencing, not dates. Every milestone needs tests and review; unchecked tasks are not implemented.

## 0.1 Foundation
- [x] Publish docs, Apache-2.0 license, Rust workspace, read-only planner, CI; verify checks.
- [x] Protect main with squash-only pull requests, one approving review, required cross-platform CI, and automatic branch cleanup.
- [ ] Verify private reporting, secret scanning/push protection where available; establish dependency and release policy.

## 0.2 Local migration engine
- [x] Provider capability negotiation, scoped object IDs and known-revision comparisons.
- [x] Paginated provider discovery, pull-based source streams, staged destination contracts and synthetic contract tests.
- [x] Concrete local metadata discovery adapter with bounded snapshots and scoped pagination for trusted directories.
- [x] Provider-independent bounded staged byte streaming, exact-size and maximum-size checks, cooperative cancellation and failure cleanup tests.
- [x] Incremental SHA-256 source hashing, optional expected checksum, mandatory staged readback verification and corruption fault tests.
- [x] Portable relative path validation and Linux handle-relative source opens using openat2, with adversarial filesystem tests.
- [x] Windows handle-relative read primitive with reparse-point rejection and write/delete sharing restrictions; Linux and Windows best-effort source change detection.
- [x] macOS 15.4+ handle-relative source-read primitive with native beneath-root and no-symlink resolution and shared checked reader tests.
- [ ] Review macOS special-file races and mount semantics, durable source revision validation, concrete source/destination streaming adapters, manifest and SQLite journal.
- [ ] Streaming local copy with no-overwrite commit, safe path confinement, Unicode/case collisions, source mutation, bounded disk and memory; broader filesystem and provider validation.
- [ ] Retry, pause, cancel, resume, crash recovery and fault tests.
- [ ] Native macOS sandbox folder authorization, bookmark persistence, iCloud sync evidence and two-device test.

- [x] Linux unnamed private destination staging, atomic exclusive publication and failure-cleanup tests.
- [x] macOS same-filesystem private-directory staging and exclusive publication primitive for trusted local filesystems.
- [x] Windows same-filesystem private-directory staging, handle-relative exclusive publication and abort cleanup primitive for trusted local filesystems.
- [x] Shared native local copy batch executor with explicit reviewed mappings, bounded file and byte totals, conservative name collision preflight, verified staged transfers and stop-on-first-failure reports.
- [x] Read-only recursive migration manifest from paginated discovery, preserving empty directories and bounding entries, pages, paths and bytes; reject duplicate identities, cursor cycles and conservative name collisions.
- [x] Exclusive native child-directory creation over authorized handles, preserving existing entries and reporting ambiguous outcomes; trusted local namespaces only.
- [x] Internal recursive execution into a fresh exclusive destination subtree, source-size preflight, bounded ancestor handles, verified batch transfers and prefix reports.
- [x] Pinned local manifest root identity and pre-write source/destination/staging handle and canonical ancestor overlap checks for trusted quiescent local namespaces.
- [x] Shared Unicode compatibility normalization and caseless filename comparison across manifest, batch, advisory planner and native destination validation; preserve original names and reject selected ambiguous characters.
- [x] Independent local published-file readback through the authorized native destination, exact size and SHA-256 verification, distinct completed receipts and post-commit failure reconciliation.
- [ ] Mount alias and concurrent namespace threat review; review Unix mkdir/open races and Windows ACL inheritance; expand filesystem-specific Unicode equivalence testing.
- [x] macOS fresh private staging session provisioning from an authorized non-synced parent, disjoint root and same-volume checks, native extended ACL rejection on directories and stages.
- [x] Windows exclusive staging session provisioning and explicit protected process-user DACLs on session directories and stages; descriptor validation before use and publication.
- [x] Cooperative native session leases and bounded read-only abandoned staging inventory on macOS and Windows; classify busy, unlocked candidate and unclassified sessions without deleting or resuming.
- [x] Versioned per-job SQLite journal with atomic manifest registration, sequential transactional entry intent and completion, published checksum receipts and interrupted-process rollback tests.
- [x] Fresh recursive execution with transactional top-level creation and per-entry intent/completion checkpoints, refusal of previously started roots and manifest mismatch checks.
- [x] Persist native source, destination-parent, private staging-directory and exclusively created child identity evidence atomically with root checkpoints; reject malformed and mismatched bindings.
- [x] Advisory read-only recovery root inspection using newly authorized handles, journal folder spelling and recorded native IDs; reject unbound or uncertain creation, missing/replaced child and root mismatch; native handle-relative child lookup rejects links/reparses and cross-volume children.
- [x] Advisory reviewed local manifest comparison across discovery snapshots; compare relative paths, entry kinds and lengths, reject unsupported revisions and mismatched pinned source roots without trusting snapshot IDs.
- [x] Acquire and retain an existing cooperative staging lease for a matching created native-bound journal on macOS and Windows; reject uncertain/unbound roots, busy markers and invalid or substituted sessions without mutation.
- [x] Capture point-in-time native identity and generated name evidence from live private stages on all three platforms; unnamed Linux stages explicitly have no name. No recovery authority.
- [x] Persist per-file native stage and destination-parent evidence before streaming, reject mismatched or replaced associations, and require a recorded association before completing native-bound file checkpoints.
- [x] Persist held native session marker identity atomically with root creation intent for guarded macOS/Windows execution; reject missing or substituted marker evidence during bound lease acquisition.
- [x] Advisory single-entry published receipt inspection: compare historical stage and destination-parent identity, exact bytes and SHA-256 through checked native readers with cancellation and byte limits; skip nonverified entries.
- [x] Bounded read-only named stage reconciliation under the held journal-bound marker lease on macOS and Windows; report per-entry native identity observations, historical checkpoint state and unassociated names; refuse ambiguity and preserve all files.
- [x] Bounded job-wide published receipt audit with aggregate entry and recorded-byte preflight, ordered native receipt inspection, indexed failure, cancellation, and final journal/root rechecks; nonverified entries remain unadopted.
- [x] Unified advisory interrupted migration report over created native-bound roots and reviewed metadata, with held marker lease on named-stage platforms, per-entry checkpoint/receipt/remnant evidence, shared receipt budgets and explicit deferred results.
- [x] Advisory recovery review findings over structurally consistent interrupted reports: distinguish unresolved checkpoints, unchecked directories, deferred/mismatched receipts and staging anomalies without granting recovery eligibility.
- [x] Bounded advisory source-content receipt inspection across reviewed local roots using native checked readers, exact SHA-256 comparison, explicit deferred/nonverified observations, shared byte budget, and no recovery mutation.
- [x] Bounded advisory destination directory checkpoint inspection through native handle-relative, no-follow, same-volume opens; report presence, unavailable paths and deferred or nonrecorded entries without claiming historical directory identity or contents.
- [x] Bounded read-only destination namespace inventory of the created root and exact-spelling recorded directory paths, classifying missing, wrong-kind, unsupported, unexpected and equivalent names; never traverse unrecorded or unexpected directories.
- [x] Unified advisory recovery assessment of freshly collected source, published receipt, destination namespace and staging observations with bounded independent budgets and final root/journal/lease checks; never confer recovery authority.
- [x] Evaluate durable identity and reauthorization prerequisites and implement a separate fail-closed recovery policy with intent-specific and native-platform requirements; all recovery mutations remain denied (see [recovery policy](RECOVERY_POLICY.md)).
- [x] Define and structurally validate a proposed versioned recovery identity/authorization evidence envelope and explicit deny-only filesystem candidate matrix; reject legacy advisory identifiers (see [evidence format](RECOVERY_EVIDENCE.md)).
- [x] Investigate Linux live mount and object metadata with bounded handle-based statx/fstatfs/mountinfo probes, explicit incomplete observations and native replacement tests (see [Linux identity probe](LINUX_IDENTITY_PROBE.md)); no durable identity claim.
- [x] Evaluate live Linux export handles from already-open descriptors, with conservative validation, native replacement/deletion tests and no history, reopening or authorization; see [export-handle experiment](LINUX_EXPORT_HANDLE.md).
- [x] Check the narrow ext4 inode/generation candidate format against the pinned descriptor, filesystem magic and bounded mountinfo; reject visible aliases and subtree mounts; exercise deletion and bounded reuse attempts without granting authority.
- [x] Capture the external ext4 filesystem UUID using a read-only descriptor ioctl, compare repeated live mount/UUID observations without exposing raw values, and use disposable regular-file images to test clone and reformat ambiguity.
- [x] Validate actual mounted ext4 byte clones, root/subtree bind aliases, remount continuity and mounted reformat with reused/random UUID using disposable hosted Linux loopback images; no historical identity or recovery authorization.
- [ ] Establish durable ext4 volume provenance beyond UUID equality; validate reboot, namespace visibility, repeated inode reuse and later reauthorization on controlled disposable filesystems.
- [ ] Select and validate concrete durable native proof schemes and filesystem support profiles, including original capture and trusted evidence-set storage; do not promote any candidate until native replacement, reuse, mount and reauthorization tests pass.
- [ ] Platform reauthorization and bookmark persistence across restart, assess native ID reuse and volume identity, durable session ownership, receipt-to-stage reconciliation, crash cleanup and Windows namespace durability review.

## 0.3 Google Drive to iCloud MVP
- [ ] BYO OAuth desktop client, PKCE, Keychain, revocation and scoped access.
- [ ] Pagination, tree mapping, downloads, Docs/Sheets/Slides exports, empty folders, unsupported files and shortcuts.
- [ ] SwiftUI connection, selection, preflight, progress and report; local versus remote completion.
- [ ] Real synthetic-account end-to-end migration with no source writes.

## 0.4 Reliability and reverse migration
- [ ] Incremental changes, checkpoint reconciliation, resumable transfers, conflict policy, source/destination capability tests and CLI parity.
- [ ] iCloud source and Google destination scopes independently reviewed.

## 0.5 macOS beta
- [ ] Shared drives, shared files, Google Takeout import; metadata limitations.
- [ ] Google OAuth public policy review, signing/notarization, installer and Homebrew distribution.

## 0.6 Mainstream providers
- [ ] OneDrive personal/business, SharePoint, Dropbox; quotas, admin consent, contract and fault tests.

## 0.7 Cross-platform
- [ ] Box; Tauri Windows/Linux UI, native vaults, installer, accessibility; iCloud Windows feasibility.

## 0.8 Object storage
- [ ] AWS S3 and compatible R2/B2/Wasabi/Spaces/MinIO/IBM/Oracle; GCS and Azure Blob; multipart, generation/conditional writes, regions, encryption and egress estimates.

## 0.9 Self-hosted and hardening
- [ ] Nextcloud, ownCloud, WebDAV, SFTP, SMB/NFS; TLS/host-key validation.
- [ ] SBOM, dependency audit, security review, signed artifacts, performance and recovery drills.

## 1.0 Stable release
- [ ] Tested support matrix, reproducible build guidance, signed downloads, website, migration receipts and opt-in incremental backup profiles. No destructive mirrors by default.

## 1.x Extended providers
- [ ] Evaluate Proton Drive, MEGA, pCloud, Sync.com, Tresorit, Internxt, Koofr, Icedrive, IDrive, Jottacloud, Yandex Disk, Baidu Netdisk, TeraBox, Zoho WorkDrive, Egnyte, HiDrive, kDrive and Filen independently using official APIs and terms.
- [ ] Research isolated signed adapters only after credential isolation and security review.

## 2.x Research
- [ ] Mobile, photo libraries, Google Photos, iCloud Photos, Amazon Photos; platform limits and metadata fidelity.

No provider marketed as supported until real-account and synthetic tests pass. See [provider matrix](PROVIDERS.md).
