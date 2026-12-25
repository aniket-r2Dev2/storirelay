# Linux native identity experiment

This read-only experiment is the first native validation step for the proposed [recovery evidence envelope](RECOVERY_EVIDENCE.md). It is not a durable proof scheme and does not change the recovery support matrix or deny-only [policy](RECOVERY_POLICY.md).

## Live handle observation

The new Linux-only API accepts an already authorized open directory or single-link regular file. It never opens an object by its original path, reads its content, creates files or changes permissions. It captures native metadata with `statx(AT_EMPTY_PATH)`; missing required type, inode, link or ordinary mount ID is an explicit error. Unlinked objects, multiply linked files, symlinks and special files are rejected. Birth time and boot-lifetime unique mount ID are optional observations and unavailable evidence stays unavailable. The ordinary and unique mount IDs are requested separately; the returned mask must explicitly advertise the requested field. The latter request uses the Linux UAPI flag because the pinned Rustix version does not yet name it.

To distinguish native candidate filesystem types, it queries `fstatfs` on the held handle and matches the ordinary mount ID and device numbers against a bounded (4 MiB) trusted procfs `/proc/self/mountinfo` read. Only exact ext4, XFS and Btrfs type tokens with corresponding filesystem magic are recognized; ext2/ext3 share the ext-family magic and are not promoted. Unrecognized filesystems remain unknown, conflicting or missing mount records fail, and non-root mount subtrees remain inconclusive. Mount names, sources and native identifiers are never returned in Debug output. The implementation rechecks the object, mount ID, unique mount ID, magic and selected mount classification after inspection.

The observation borrows the live original file handle. Comparing another authorized handle reobserves the original around the other handle observation and distinguishes different mounts, different objects, incomplete observations, and matching live observations. Differences in the observed unique mount ID, inode or available birth time are not silently treated as matches. A matching live observation needs both unique mount ID and birth time, an exact candidate filesystem classification and a root mount rather than an unresolved subtree. It is still only metadata equality under the stated trusted, quiescent namespace assumption. No snapshot or native ID is serialized or converted to the proposed durable evidence envelope.

## Limitations and native validation backlog

- Ordinary mount IDs can be reused; even the unique mount ID is a running-system identifier, not durable volume identity after reboot.
- Birth time is optional and is not guaranteed to identify an object incarnation. Do not treat inode plus birth time, or identical content, as proof of historical continuity.
- Mountinfo classification does not establish the absence of bind mounts, cloned or restored volumes, filesystem-specific aliases, concurrent mount changes, cloud placeholders or durable provider revisions. A root-mounted bind can still report a root field of slash. Procfs and the mount namespace must be trusted.
- This step is Linux-only. macOS and Windows native proof schemes remain independent milestones. No filesystem candidate has been certified.

The [live export-handle experiment](LINUX_EXPORT_HANDLE.md) probes opaque kernel handles using borrowed descriptors, without certifying ext4 support. The experiment also checks the narrow live ext4 inode/generation format against pinned descriptor and mount information; it does not establish durable volume identity. Next: validate native volume identity, lifecycle capture and stale/reused object behavior on controlled disposable filesystems. Do not request elevated privileges or reopen arbitrary historical handles. Validate replacement, deletion, reuse, mount aliases, reformat/clone/reboot and reauthorization on controlled disposable filesystems before proposing a trusted producer or a persisted scheme. The other candidate filesystems need separate validation. Generic CI exercises real pinned-handle replacement and unsupported objects on its runner filesystem, plus synthetic parser and comparison failure cases; it is not a dedicated filesystem/reboot test matrix.

Native API references:
- [statx(2)](https://man7.org/linux/man-pages/man2/statx.2.html)
- [Linux UAPI stat flags](https://github.com/torvalds/linux/blob/master/include/uapi/linux/stat.h)
- [proc_pid_mountinfo(5)](https://man7.org/linux/man-pages/man5/proc_pid_mountinfo.5.html)
- [statfs(2)](https://man7.org/linux/man-pages/man2/statfs.2.html)
- [Linux file handle APIs](https://man7.org/linux/man-pages/man2/open_by_handle_at.2.html)
