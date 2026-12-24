# Linux export-handle experiment (live only)

The Linux live-identity roadmap calls for evaluating export handles before
introducing a trusted recovery evidence producer. The isolated
`storirelay-linux-fs` workspace crate probes the kernel via
`name_to_handle_at(fd, "", ..., AT_EMPTY_PATH)` using only a borrowed,
already-open file descriptor. No path is opened by its production API, no
`open_by_handle_at` call is made, and no privileges are requested.

The probe checks metadata and repeated opaque kernel handles, accepts linked
directories and single-link regular files only, and compares the mount ID,
device and opaque handle type/bytes. Unexpected lengths, unsupported filesystems,
denials, mismatched metadata and malformed responses fail closed. Handles and
numeric identifiers are private and excluded from debug output. The matching
result means that repeated **live** observations agree; it does not authorize
a recovery operation. A different mount ID can indicate an alias, not
necessarily a different volume. The crate is intentionally not wired into
the recovery journal, manifest, CLI or mutation paths.

## Validation

```sh
cargo test -p storirelay-linux-fs --locked -- --show-output
STORIRELAY_REQUIRE_EXPORT_HANDLES=1 cargo test -p storirelay-linux-fs --locked
```

The native probe tests use new disposable files and directories, validate
independent descriptors, rename, replacement with identical contents and
deletion, and reject hard-linked and symlink descriptors. By default a
Linux developer environment without export-handle support may report the
capability unavailable; the strict environment variable and GitHub Actions
require a successful native observation. The optional
`STORIRELAY_EXPORT_HANDLE_TEST_DIR` selects a directory on a disposable
filesystem for the test fixture. GitHub Actions uses the checked-out workspace
rather than relying on the runner's temporary filesystem. The pure tests exercise ABI layout,
length/type/mount validation, syscall error classification and synthetic
comparison disagreement.

## Not established by this experiment

- The filesystem is not classified as ext4; a successful syscall is not an
  ext4 support certificate, and handle formats are not decoded.
- The mount ID and device number are live kernel observations, not stable
  volume identities. Mount aliases, namespaces, reboot, reformat and clone
  behavior must be tested separately.
- Handle reuse after deletion, stale/reused objects, lifecycle races and
  durable volume identity remain unqualified. Repeated observation does not
  rule out changes between syscalls.
- A live match is not a persisted identity, proof of historical authorization,
  proof of path binding, or a safe recovery decision.

The next experiment should exercise these cases on controlled disposable
ext4 filesystems without reopening historical handles or requiring elevated
privileges for the production probe. Only after this work should a specific
filesystem scheme and a trusted evidence producer be considered.

ABI reference: [name_to_handle_at(2)](https://man7.org/linux/man-pages/man2/open_by_handle_at.2.html).
