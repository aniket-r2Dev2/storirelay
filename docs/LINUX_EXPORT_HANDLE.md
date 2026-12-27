# Linux export-handle experiment (live only)

The Linux live-identity roadmap calls for evaluating export handles before
introducing a trusted recovery evidence producer. The isolated
`storirelay-linux-fs` workspace crate probes the kernel via
`name_to_handle_at(fd, "", ..., AT_EMPTY_PATH)` using only a borrowed,
already-open file descriptor. No object path is opened by its production API;
only bounded process mount information is read for the ext4 candidate check. No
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

## Narrow ext4 candidate profile

`LiveExportHandle::check_ext4_candidate` requires agreement between the
descriptor's filesystem magic, its device and mount ID, and the matching
`ext4` mountinfo row. It rejects a visible same-device alias, a subtree mount,
duplicate IDs, malformed or oversized mount metadata, and all formats other
than the two native-endian 32-bit inode/generation words of
`FILEID_INO32_GEN`. The decoded inode must equal the descriptor inode.
Generation zero is not promoted to a special proof. Repeated capture and
mount observations must agree. Numeric values remain private.

This is deliberately only a candidate format check. The mounted filesystem
may have ext-family compatibility features, and even an apparently unique
root mount does not rule out aliases outside the visible namespace. A
successful check never certifies an ext4 volume or grants recovery authority.

## External filesystem UUID candidate

`observe_ext4_volume` obtains the external filesystem UUID with the read-only
Linux `FS_IOC_GETFSUUID` ioctl on an already-open eligible file or directory.
It requires the narrow ext4 candidate profile above, precisely 16
UUID bytes (the UUID must not be all zero), and agreement across repeated
descriptor, mount and UUID observations. Other ioctl responses are refused;
there is no raw block-device lookup, path reopening, ioctl write, or fallback
for older kernels. An `O_PATH` descriptor may not support the ioctl.

The borrowing observation exposes only comparison outcomes:

- `MatchingLiveMountAndUuid`: current mount ID, device, mount record and UUID
  agree, not proof of historical volume identity.
- `SameUuidDifferentLiveMount`: possible clone, alias or mount change,
  explicitly not a match.
- `DifferentUuid`: observed filesystem UUIDs differ, not proof of prior identity.

Inconsistent mount/UUID observations on the same live mount fail closed. Raw
UUIDs and mount rows are not exposed or serialized. This is not connected to
the recovery journal or mutation paths.

## Validation

```sh
cargo test -p storirelay-linux-fs --locked -- --show-output
STORIRELAY_REQUIRE_EXPORT_HANDLES=1 cargo test -p storirelay-linux-fs --locked
STORIRELAY_REQUIRE_EXT4=1 STORIRELAY_EXPORT_HANDLE_TEST_DIR=/path/to/disposable/ext4 cargo test -p storirelay-linux-fs --locked -- --show-output
```

For strict UUID validation on a supported ext4 fixture:

```sh
STORIRELAY_REQUIRE_EXT4_UUID=1 STORIRELAY_EXPORT_HANDLE_TEST_DIR=/path/to/disposable/ext4 cargo test -p storirelay-linux-fs --locked native_ext4_volume_candidate -- --show-output
bash scripts/test-ext4-volume-images.sh
```

Linux CI requires the strict UUID test and executes the image experiment with
e2fsprogs and blkid. The script creates its own temporary regular-file images,
never mounts them, and demonstrates identical UUIDs after a byte clone, a new
UUID after random reformat, and deliberate reuse of the old UUID by reformat.
This validates UUID ambiguity without mounting the images.

Linux CI also runs `scripts/test-ext4-mounted-volumes.sh` on a disposable
GitHub-hosted Linux VM. Only that fixture script uses noninteractive sudo to
mount and unmount its own temporary regular-file images, read-only with
nosuid/nodev/noexec, including a full-root bind mount and a subtree bind
mount. All Rust probes are executed as the ordinary runner user. The script
refuses local or self-hosted execution and never accepts a device or image
path. Cleanup unmounts aliases before images and never recursively removes
mountpoints.

The controlled probes require an actual mounted byte clone to duplicate the
UUID, inode and opaque handle while reporting a different live mount; both
sides of visible aliases must fail closed. They also compare test-only
fingerprints before unmount and after reopening the known fixture on remount,
and check mounted reformat with reused and random UUIDs. The private test
record is removed with the fixtures; no production API exposes or persists
these bytes. An unmount/remount is not a reboot or a reauthorization test.

The native probe tests use new disposable files and directories, validate
independent descriptors, rename, replacement with identical contents and
deletion, and reject hard-linked and symlink descriptors. By default a
Linux developer environment without export-handle support may report the
capability unavailable; the strict environment variable and GitHub Actions
require a successful native observation. The optional
`STORIRELAY_EXPORT_HANDLE_TEST_DIR` selects a directory on a disposable
filesystem for the test fixture. GitHub Actions uses the checked-out workspace
rather than relying on the runner's temporary filesystem. The pure tests
exercise ABI layout, length/type/mount validation, syscall error classification,
synthetic comparison disagreement, ext4 encoding and mountinfo alias and
malformation rejection.

The ext4 lifecycle test checks independent descriptors after rename, deletion
refusal, and at most 256 create/delete attempts after the old descriptor is
closed. If the same inode is reused, the generation must differ. A non-ext4 or
visibly aliased mount may report the narrow profile unavailable in generic CI;
strict ext4 mode requires it. No observed reuse is explicitly reported and is
not a successful reuse validation. Set `STORIRELAY_REQUIRE_INODE_REUSE=1` on a
controlled filesystem to require observed reuse as well. The test never opens
historical handles or changes mounts.

## Not established by this experiment

- The ext4 candidate classification and format are not a support certificate.
  The external UUID is a useful candidate attribute, not a durable unique
  volume identity: raw clones and intentional UUID reuse can duplicate it.
- The mount ID and device number are live kernel observations, not stable
  volume identities. Visible alias, mounted clone, reformat and remount
  behavior are covered on disposable images; cross-namespace, reboot and
  durable provenance remain separate questions.
- A bounded reuse experiment cannot establish historical uniqueness or cover
  all stale/reused objects, lifecycle races and durable volume identity.
  Repeated observation does not rule out changes between syscalls.
- A live match is not a persisted identity, proof of historical authorization,
  proof of path binding, or a safe recovery decision.

The next experiment should address reboot, repeated reuse and durable
provenance on controlled disposable ext4 filesystems without reopening
historical handles or requiring elevated privileges for the production probe. Only after this work should a specific
filesystem scheme and a trusted evidence producer be considered.

Native references:
- [name_to_handle_at(2)](https://man7.org/linux/man-pages/man2/open_by_handle_at.2.html)
- [Linux generic inode/generation encoding](https://github.com/torvalds/linux/blob/master/fs/libfs.c)
- [mountinfo(5)](https://man7.org/linux/man-pages/man5/proc_pid_mountinfo.5.html)
- [statfs(2)](https://man7.org/linux/man-pages/man2/statfs.2.html)
- [Linux filesystem UUID ioctl UAPI](https://github.com/torvalds/linux/blob/master/include/uapi/linux/fs.h)
- [ext4 superblock documentation](https://docs.kernel.org/filesystems/ext4/super.html)
