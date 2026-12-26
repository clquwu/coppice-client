# Integration lifecycle additions

The primitive suite is unchanged: NTRU-HPS-2048-677, Falcon-padded-512,
SHAKE256 and ChaCha20-Poly1305. These are research candidate formats.

## Compact evidence and endpoint persistence

Private owner RPC kind 5 carries a roster delta against a finalized checkpoint
and omits readiness already established by the owner's own finalized covers.
The owner reconstructs the complete request **before** `ApprovalPolicy`, verifies
the resulting roster/root/signature, and independently establishes omitted
readiness. A remote adapter's readiness cache is only an optimization. Cold
adapters may send more evidence; they never acquire authority by claiming a hit.
A stale or missing base fails closed. Initial inventory/public KEM material still
has to be provisioned and verified; it is not eliminated by delta encoding.

Contribution common records (D2 kind 22) refer to immutable encrypted catalog
and readiness objects (kind 23). Their capabilities travel inside the encrypted
common record. Receivers authenticate the producer and exact referenced catalog
set, fetch/authenticate the evidence, and validate complete disjoint coverage
before consuming a receiving key. Missing/corrupt evidence preserves the key and
durable retry state. Legacy inline contribution records remain readable.

Endpoint snapshots are version 8 and migrate versions 2–7 without resetting
ratchets or reservations. Copy-on-write maps/sets make candidate state cloning
share unchanged tables. `Store::state_stamp` optionally supplies an independently
verified revision/commitment for a decoded-state cache; absence disables caching.
Every read checks it. Errors and changed witnesses invalidate cached keys.
Superseded decoded state is dropped before persistence/witness advancement,
including uncertain commits.

`Store::section_layout` and `commit_sections` optionally support field-aligned
opaque persistence. Unchanged COW tables reuse sections only at the exact preceding
revision/layout. The fallback receives all sections and concatenates them into
the existing snapshot contract. `SqliteStore` seals a revision-bound section
manifest and independently keyed 64 KiB chunks. Changed chunks get fresh keys; identical chunks within changed fields reuse keys
through private fingerprints inside the authenticated encrypted format-3 root. The
fingerprints are not public equality tags. Changing a field length does not shift/rewrite later fields. It reads old flat/block
formats and upgrades on a section commit. Ordinary whole-snapshot commits remain
supported. Restart loads authenticate every referenced chunk; reused immutable
chunks need not be decrypted on every write. Root/witness authentication and
atomic application-message visibility are unchanged.

This reduces repeated deserialization, candidate cloning, serialization of
unchanged tables and old-chunk decryption on writes. Mutated fields, session
serialization and resource-limit scans still cost CPU; this is not constant-time
or constant-space endpoint operation.

## Owner succession

Owner replacement requires the **current owner's** authorization. There is no
server escrow, separate recovery key or recovery path after losing that authority.

1. On the successor device, call `OwnerGovernance::prepare_successor(keys, name)`.
   Keep that candidate namespace and its independently stored private keys.
2. Current members call `Client::endorse_owner_candidate`. The predecessor verifies
   exact current-era membership for every group in its owner log. Forward these
   private bytes through authenticated enrollment; they are not gossip records.
3. The predecessor calls `handoff(candidate, endorsements)`. `ApprovalPolicy` must
   approve `OwnerReplacement`. The encrypted packet contains the signing log and
   frozen public authorizations, **no predecessor signing or RPC-decryption key**.
   Retirement commits before a packet is returned. After an uncertain commit,
   `OwnerHandoff::resume` recovers its exact bytes from the retired store.
4. Call `retire_governance_key(keys, old_key_name)` to check durable retirement and
   delete the old sealed-RPC key. Retry cleanup failures. The in-memory RPC key is
   cleared on successful or observably committed retirement.
5. On the successor, call `accept_handoff(new_store, keys, name, packet,
   preceding_anchor, policy)`. A witnessed activation reservation plus an atomic
   keystore claim binds the candidate to one destination. Retry with that same
   destination after errors. Committed activation retries finish candidate-key
   cleanup. `open_successor` reopens and completes cleanup after restart.
6. A member driver calls `publish_owner_transition`. D2 kind 24 contains the
   predecessor-signed public succession proof and successor contact. It exposes
   opaque checkpoint/catalog commitments, not member identities or private keys.

New owner anchors (`CoppAu02`) retain a locally verified compact historical-key
checkpoint and latest signed edge, rather than all predecessor signatures. Retired keys
verify only the exact frozen finality bodies and approved catalog commitments;
they cannot answer fresh heads, introduce new scopes, replace contacts or
finalize additional checkpoints. Current/future signing uses only the active key.
Clients persist the new anchor before changing routing. Driver construction and
sync restore authenticated routing after restart. Application approval records
bind the owner change to the current log context, not just the candidate key.

Relays accept configuration advancement only along a valid signed owner chain,
with the same group/control capability. Legacy owner-update RPC kind 7 remains readable; new RPC kind 8 pages an independently
retained public signed edge log, including after original ciphertexts are collected.
After a failed/stale owner exchange, `Driver::sync` can apply a bounded unordered
proof set and retry with a **fresh** successor head challenge. Hostile relays may
censor proofs; they cannot manufacture successors or force downgrade.

The libp2p endpoint adapter changes its opaque route automatically. Operators
update the untrusted forwarding hint through `RelayHandle::set_owner_forward`
and dial the successor host. Contact verification remains independent of this
hint. Concealed-origin providers can implement their own private route resolution.

New `CoppTr02` transitions are verified against the exact independently pinned
preceding anchor. Clients deterministically fold its frozen historical verifier data
into the next complete checkpoint, then pin those complete bytes. Standalone parsing
of a compact checkpoint is not proof of arbitrary ancestry. Retired keys retain only
exact frozen finality-body hashes/catalog scopes; new signatures under them confer no
authority. A compact checkpoint still has an 8 MiB byte bound; there is no new fixed
16-replacement cap. Legacy `CoppAu01` chains/format-1 edges retain their old 16-step
reader bound and may advance to the compact format. Retired keys cannot be reactivated.

Inline transfers remain bounded to 8 MiB and reject excess before retirement.
`handoff_paged(candidate, endorsements, objects)` encrypts the public owner log in
64 KiB padded pages and authenticates an encrypted page manifest with the current
owner's signature. Pages become durable before predecessor retirement. Keep a member-controlled
durable copy of the opaque pages through successor activation; an adversarial
remote acknowledgment is not proof of durability. The returned
`PagedOwnerHandoff` root is opaque/private and resumable after an uncertain retirement;
`accept_paged_handoff` authenticates the root, all page hashes/AEAD/order/length/padding
and the complete signed log digest before claiming the candidate. Failed downloads
or tampering cannot reserve a candidate. The same pre-claim validation now applies
to inline handoffs. No predecessor signing/RPC private key is transferred.

Paged logs are bounded to 127 MiB and the resulting complete owner snapshot must
fit the existing 128 MiB store budget. Roots remain bounded to 8 MiB. Public proof
history on reference SQLite relays has a separate 64 MiB/group quota and pages at
most 16 updates per response, within the RPC byte bound. Missing proofs fail closed;
servers can withhold them. Exact original pins can resume through retained history
on restart via `configure_from_pin`. A real >8 MiB approved-log transfer and an
offline member crossing 20 owner changes, relay GC and restart are regression-tested.

The mechanism relies on independently witnessed stores and cooperative atomic
keystore claims; copying/rolling back a live owner database defeats that contract.

## Explicit directory compaction

`begin_directory_compaction(capacity, tickets)` prepares a durable signed private
plan. Retained devices are ordered canonically by identity and assigned dense
slots only in the new layout. A fresh private inventory generation binds its
new checkpoint nonce, cover, directory proofs and sender/contribution contexts.
Normal membership operations still preserve stable slots and cannot shrink.

Use `dispatch_directory_compaction(exchange)` to forward durable publisher work,
then the existing `execute_inventory_work` / private enrollment flow. Repeated
work IDs lease the same offers and forward identical ciphertext. Missing/offline
holder imports defer readiness. `finish_directory_compaction` waits for every
required publisher/audience/purpose in the issuer's fresh inventory, obtains
independent owner approval, publishes and installs the new entry. A crash after
finalization resumes the pending head before attempting another proposal.

Other producers can `accept_directory_plan` and provision their own independent
fresh inventory before the issuer finalizes. The finalization condition requires
the issuer's complete fresh covers. A producer without replacement inventory can
continue established sender lanes but must replenish before producing fresh
entropy/membership entries. Never spend another producer's receiving tickets.

Old unread sessions/frontiers remain under their old full checkpoint identities,
proofs and layout. Explicit forgetting still controls their erasure. No consumed
receiving ticket is restored by reassignment. A stale plan fails after an unrelated
membership change. `forget_directory_plan` clears the local job after completion
or explicit cancellation, without resetting inventory/replay markers.

## Embedded attachment retention

An attachment is a capability embedded inside the signed/encrypted message body.
Separate bounded jobs stream its encrypted bytes; they are not separate message
permissions. Explicit history grants preserve the original body and automatically
carry attachment access. Deleting an upload job cannot revoke retained recipients.

`ContentCohort::new(delivery_config)` creates a shared opaque retention bucket.
Distribute it privately to participating uploaders and call
`ContentJobs::set_retention_cohort`. Rotate on a deliberate shared window/era
schedule. Existing uploads keep their original cohort through restart and rotation.
`send_content` / `send_content_archived` preserve exactly the cohorts referenced
by embedded attachment capabilities. Public dependencies name shared buckets,
never exact manifest/chunk IDs. Retaining a message preserves its entire cohort;
other expired cohorts can be collected independently. A one-attachment cohort
has a smaller anonymity set: cohort size and traffic timing remain visible.

New message content is `CoppMsg2`, job snapshots `CoppJob2`. Legacy `CoppMsg1` and
`CoppJob1` capabilities migrate with the conservative group-wide retention bucket.
New raw messages have no attachment dependencies unless their bytes contain valid
embedded `MessageContent`, in which case those capabilities' shared cohorts are
recognized automatically. Existing legacy records preserve their saved conservative
dependencies. New source archives share source-era retention buckets; new history
index pages share a group/admission-checkpoint cohort. A grant preserves required
source-era buckets through its encrypted pages, and those sources retain their
embedded attachments. Unrelated new eras/cohorts can be collected. Retaining a page
cohort can retain other grants and source eras selected during that same admission
epoch; it intentionally does not expose exact segment/file dependency edges.

New capabilities use `CoppAC02`; old capability readers and endpoint v2–7 migrations
default to the conservative legacy bucket. Paged grants also preserve that bucket
for partially prepared legacy exports. Thus old group-wide data may remain broad;
new era/page data is never placed in that legacy bucket. Forgetting a local grant
or collecting server ciphertext does not revoke copied capabilities.

Unidentified legacy source objects have an explicit **preserve and charge to
quota** policy. Only authenticated reachable nodes may be adopted into a vault
namespace. No global sweep deletes unidentified rows. Monitor
`legacy_ciphertext_bytes`, move independently verified vault data to a dedicated
store if necessary, and retain the old store under application policy. Logical
collection and physical page compaction are separate bounded operations.

Replay/alias/consumed-ticket markers, forgotten-era tombstones, metadata caches,
private receiving bytes, retained unread sessions, skipped keys, archive rows/jobs,
repair staging and replica tombstones all retain explicit bounds. Exhaustion
fails/defer; it does not erase replay protection, skip recipients or restore keys.
Use explicit era/history forgetting, retirement, cache pruning and collection.

## Bootstrap, approval and transport deployment

`BootstrapRequest::prepare(keys, name)` gives a new endpoint a recipient key
before it has group configuration. Authenticate that request identity independently.
`OwnerGovernance::issue_bootstrap` requires `Approval::Bootstrap`, signs the exact
group/recipient/expiry/config/contact and encrypts to that recipient using NTRU.
`BootstrapInvite::accept` checks an independently pinned owner anchor, expected
group, recipient and trusted-clock expiry. It imports bootstrap capabilities only;
membership, receiving inventory and history still require their normal grants.
A relay-supplied key is never a trust anchor.

`StoredApprovals<S>` is a concrete separate witnessed approval database. It durably
queues complete typed pending intents and denies unapproved mutations until a trusted
application calls `permit(Approval::commitment(),
expires)`. Exact retries reuse a permit; different intents fail. `revoke` removes
it and `tick` advances trusted local time and expires old records. If the time steps
back by more than a minute, `tick` revokes all permits.
The application must still perform its identity/authorization decision; possession
of a signing key is not approval. `OwnerGovernance::approval_policy_mut` gives the
trusted local UI access to its policy; it is never a public relay RPC.
`BootstrapRequest::approval` constructs a typed intent before issuing an invite. Keep this database off adversarial servers.

`ReplicaLimits` now atomically bounds per-group objects/bytes and simultaneous
metadata variants per ciphertext as well as global storage. These limits use
indexed incremental counters and survive restart/collection. They limit resources,
not Sybil power or censorship: attackers can still exhaust a permitted group's
budget. Host queues, repair chunks, timeouts and connections remain bounded.

`ConcealedOrigin::exchange` is a pluggable protected transport boundary.
`ConcealedRoute` binds the provider's opaque route to an independently authenticated
infrastructure identity. `ConcealedChannel` implements both ready-byte RPC traits,
checks the reply identity/response budget and fails without direct fallback.
The provider must actually hide the source and enforce limits while receiving;
this interface is not a built-in Tor/I2P implementation or an anonymity guarantee.

Durable enrollment leases/queues, typed UI intents, provider IPC, operator controls
and the runnable independent-process fixture are described in [deployment composition](deployment.md).

Native qualification is executable through `tools/qualify_keystore.py` and
`.github/workflows/native-keystores.yml`. The local ad-hoc macOS signed probe was
killed before the native test; the earlier unsigned probe reported missing
entitlements. Use a provisioned entitled signing identity. Linux/Windows native
CI sessions and the entitled macOS workflow have **not** run from this workspace.
See [keystore qualification](keystore.md).

## Measurements and verification

`examples/lifecycle.rs` provisions three producers with SQLite endpoint/owner/two
replica storage, exercises owner-offline sends/contributions, reserved enrollment
for an absent holder, idempotent maintenance, readiness/retirement, reconciliation,
replica-bound failover, a forged RPC response, removal/re-admission and restart.
It uses real primitives and sealed owner RPC. Witnesses/KEM storage are volatile
synthetic providers; network calls are in process, with actual padded RPC and
repair byte accounting. Separate swarm tests cover actual libp2p connections.

```sh
cargo build --release --features sqlite --example lifecycle --locked
python3 tools/measure_lifecycle.py 8 --output docs/results/lifecycle-8.json
```

The Python wrapper records child user/system CPU and peak RSS separately from
per-phase wall time, snapshot sizes and database/WAL lengths. RSS is for the whole
fixture process (all endpoints/owner/replicas), not per-device memory. Disk lengths
are not physical allocation/erasure. There is no claim of demonstrated 4,096 or
65,536 active-device scale. See the recorded artifacts and [verification](verification.md).

Recorded lifecycle results: [8 devices](results/lifecycle-8.json) and
[16 devices](results/lifecycle-16.json). The [verification receipt](results/lifecycle-verification.json)
and [native probe result](results/native-keystore-macos-probe.json) distinguish
protocol regression/fuzz success from native qualification.

The subsequent CPU/owner/retention/testing/deployment follow-up is complete.
Fresh 8/16/32-device lifecycle measurements and the independent-process deployment
fixture are recorded in [scale status](scaling.md); the current
[follow-up receipt](results/followup-verification.json) records 148/116 Rust tests
and fresh parser/stateful ASan runs. See [deployment composition](deployment.md)
for concrete enrollment, approval UI, protected-provider and operator integration.
