# Changelog

## Unreleased
- Add advisory read-only recovery root inspection with fresh handle checks, handle-relative child lookup, exact folder matching and conservative refusal of missing, substituted or uncertain roots.
- Persist platform-tagged native directory identity evidence with root intent and exclusive child completion; no automatic recovery or authorization.
- Fresh journaled recursive execution with durable root creation intent and ordered entry checkpoints; refuse interrupted roots rather than retrying.
- Persistent versioned SQLite migration journal with transactional manifest and entry checkpoints, published checksum records and conservative interrupted-job states.
- Cooperative native staging-session leases and bounded read-only recovery inventory on macOS and Windows.
- Windows private staging sessions with explicit protected user-only DACLs and native descriptor validation.
- Provision fresh isolated macOS staging sessions and enforce native extended ACL absence on private directories and stage files.
- Require independent published-file size and SHA-256 readback for completed local migration receipts; preserve commit evidence on readback failure.
- International filename support with conservative Unicode normalization and collision checks; preserve discovered spelling.
- Bind recursive local manifests to pinned source roots and reject mismatched or overlapping root witnesses before mutation.
- Internal recursive copy execution into a fresh exclusive destination subtree with source preflight and prefix reports.
- Native exclusive child-directory creation with authorized handles and conservative failure reporting.
- Bounded recursive read-only migration manifests with empty directory preservation and malformed-tree rejection.
- Unified native local copy batch execution with bounded reviewed mappings and stop-on-failure reports.
- Windows handle-relative private destination staging and no-replace publication primitive.
- macOS private-directory destination staging and exclusive publication primitive.
- macOS native handle-relative source-read primitive and shared Unix metadata-change detection tests.
- Linux private unnamed destination staging, exclusive no-overwrite publication, and real filesystem transfer tests.
- Windows native confined source opens and Linux/Windows checked readers with filesystem integration tests.
- Portable relative path validation and Linux handle-relative read-only file opens with adversarial filesystem tests.
- Incremental SHA-256 and mandatory private-stage readback verification before publication; fail closed on corruption or unavailable verification.
- Bounded staged streaming core, length checks, cancellation and explicit cleanup/commit failure handling.
- Bounded read-only local filesystem metadata adapter with scoped snapshot pagination and filesystem integration tests.
- Paginated discovery, scoped cursors, redacted metadata and staged streaming I/O contracts with synthetic tests.
- Provider capability negotiation, redacted scoped identities and conservative revision matching.
- Project policies, roadmap, Rust workspace and read-only local inventory planner.
- Cloud providers and actual copy execution are not implemented.
