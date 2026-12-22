# Recovery policy: no mutation authority yet

The 0.2 local engine can make fresh migrations and collect read-only interrupted-job observations. It cannot safely execute a recovered job. `recovery_policy::authorize_recovery` is a deliberately fail-closed boundary: all proposed recovery mutations return a typed denial; its success type is `Infallible`. It selects the actual compiled platform, accepts only an intent, and accepts no journal, report, native ID, path, token or caller-set authorization flag. The prerequisite groups in a denial are a diagnostic checklist of missing validated capabilities, **not** a set of switches or a capability that another function can consume.

This policy is an initial executable design, not platform reauthorization, a durable identity implementation, or a recovery executor. Fresh migrations remain supported; their existing refusal to execute previously started journal roots is unchanged.

## Evidence review

| Existing evidence | What it can establish now | What remains unproved for a recovery mutation |
| --- | --- | --- |
| Journal schema, root checkpoint and transactional entry state | Validated historical local state and sequencing | Trusted job provenance, exclusive writer/fencing after restart, crash-safe mutation intent and outcome protocol, cross-resource consistency |
| Pinned root handles, canonical path and native volume/object IDs | Point-in-time comparison under the existing trusted namespace contract | Reauthorization for the intended access, durable volume and historical root continuity despite replacement, identifier reuse and mount changes |
| Reviewed manifest path, kind and size | Comparable local metadata mapping across discovery snapshots | Durable source object identity and revision, including pending files; snapshot-scoped IDs and matching sizes are insufficient |
| Historical directory checkpoint and current namespace observation | Recorded checkpoint and observed exact name/type under a scanned parent | Historical directory identity, durable continuity, confinement against aliases or concurrent changes |
| Published file receipt and checked source/destination reads | Historical receipt and current byte comparison (and recorded native destination association where supported) | Authoritative publication provenance, durable revision/identity, evidence for previously unverified entries and durable outcome classification |
| Named-stage journal binding and live marker lease | Point-in-time native comparison and cooperative lease during inspection | Durable session ownership, fencing, exact stage-to-entry continuity, safe proof that a stage is no longer needed |
| Unified recovery assessment | Bounded sequential diagnostic observations for follow-up | A complete atomic snapshot, authorized operation scope or permission to mutate; an empty findings list is not clearance |

The current journal format does not persist original directory identities or durable provider revisions for the local mapping. Later evidence must be captured at the correct original lifecycle boundary, not manufactured from a matching path after interruption. Missing, ambiguous, stale, unsupported or untrusted evidence cannot be upgraded automatically.

## Platform prerequisites

These are requirements for future validated support, not promises about native APIs or filesystems.

- **Linux:** obtain newly authorized root handles and establish supported mount, volume and object continuity, including same-volume alias and identifier-reuse behavior. Unnamed private stages have no historical filename available for recovery removal. The supported action model therefore rejects named-stage removal outright; an observed destination name does not resolve an interrupted publication.
- **macOS:** design and test security-scoped authorization persistence, stale or revoked authorization rejection, scope lifetime, durable volume/object continuity, and private named-session ownership and marker continuity. A bookmark or native ID alone must not imply recovery authorization.
- **Windows:** design and test fresh authorized-root acquisition, durable volume/object continuity, reparse/alias rejection, private session ownership and namespace/rename durability under interruption. A matching volume/index pair is only comparison evidence in the existing engine.
- **Other platforms:** deny every recovery operation until there is an independently validated implementation.

Each future action requires fresh authorization and explicit action consent, trusted job provenance, durable root/volume identity, exclusive ownership, confined action scope, new action-bound evidence and a crash-safe state transition. Current caller-held handles and cooperative leases are useful partial observations but not a cross-restart ownership protocol.

## Intent-specific requirements

| Intent | Additional mandatory proof |
| --- | --- |
| Resume job | Durable source revisions, historical directory continuity, verified prefix/receipt continuity, resolved interrupted outcome, pending-entry preconditions and exclusive destination creation |
| Retry interrupted entry | Durable source revisions, historical directory and prefix continuity, resolved outcome showing no overwrite or duplicate publication risk, exclusive destination creation |
| Adopt published entry | Durable source revisions, historical directory and prefix continuity, resolved outcome, authoritative publication provenance linked to the original intent, exact content/receipt reconciliation |
| Remove named stage | Resolved interrupted outcome, unique exact owned association, proof the remainder is no longer needed (including recovery of any uncertain publication), and identity-bound removal limited to that owned file |

No action permits arbitrary adoption of a present destination name, deleting unassociated or ambiguous stage names, deleting published/source objects, overwriting entries, or recursively removing a session directory. A pending entry with no prior publication association remains unadopted. A matching receipt without provenance is insufficient. Cleanup remains separate from resume and requires its own consent and proof.

## Future authorization boundary and validation

1. Define the supported native/filesystem matrix and durable evidence format, including rejection of ID/volume reuse and unsupported or missing historical bindings. Do not reinterpret legacy advisory IDs as durable proof; any schema migration needs its own review.
2. Reauthorize the exact roots and acquire exclusive, fenced job ownership; validate job provenance and scope against the persisted identity and the intended action.
3. Gather bounded fresh action-specific evidence under that ownership and pinned native handles, not from serialized or caller-provided reports. Resolve every relevant uncertain checkpoint and receipt. Abort on cancellation, changed mappings, incomplete reads, aliases or unmatched identities.
4. Only a separately reviewed trusted producer may issue a non-forgeable, action-scoped, short-lived authority; tie it to the job, checkpoint/version, exact object/parent identities, authorized handles and live ownership. Do not expose setters or deserialization for such authority. Revalidate preconditions immediately at the mutating native operation; reject stale or replayed authority.
5. Define persist-before-mutation intent, exclusive publication/removal, verified outcome, durability and idempotent reconciliation across each crash boundary. Test failures between journal and filesystem operations; leave uncertain outcomes blocked, never silently reset or delete them.
6. Test replacement/reuse, volume/remount and alias cases; stale/revoked access and busy/substituted leases; incomplete/cancelled observations; adversarial names, uncertain prior publication and crash/replay paths on supported native filesystems. Verify no source writes or destructive defaults. Require cross-platform CI and separate platform-specific tests before enabling any capability.

The [proposed evidence envelope and candidate matrix](RECOVERY_EVIDENCE.md) are structurally implemented. No proof scheme or filesystem is validated for recovery; platform-specific proof mechanisms, trusted evidence-set storage, trusted producer, transaction protocol and mutation implementation are still unchecked roadmap items.
