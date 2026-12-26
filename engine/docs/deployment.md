# Deployment composition

The high-level entry point is `connect_protected(client, delivery_provider,
delivery_route, owner_provider, owner_route, contact, options)`. It returns a
`ProtectedDriver`: use the ordinary `send`, `poll`, `sync`, membership, history and
attachment methods. `DriverReport::mailbox_more` reports that a poll filled its bounded mailbox page,
either by records or because large records reached the wire limit.
Schedule another poll when it is true, including when `events` is empty because
all records were already seen after failover. False is not a promise that an
adversarial server has no more data; hosts still schedule future polling. Explicit
`forget_delivery_stream` resets only that replica cursor, including the legacy
zero stream, and preserves ratchet/replay markers.

The host supplies independently witnessed storage, independent
identity/approval policy, and its chosen protected routing provider. It never
constructs receiving pools, decrypts protocol records, or translates wire messages.
Run blocking Driver operations on a dedicated worker, away from the libp2p event loop.

Servers are untrusted ciphertext relays. Their PeerIds, gossip participation and
number confer no membership authority. The governance log and approval database
live on the owner's trusted member device; `spawn_member_owner` serves sealed RPCs
there. The relay binary has no owner-key loading option. Established sender lanes
work while the owner is offline; new governance/fresh-head operations can wait.

## Durable private enrollment

Create `StoredEnrollment::create(separate_store, group, EnrollmentLimits::default())`
on a trusted private coordinator. `publish_offer` validates the signed group-bound
one-use offers returned by `reserve_enrollment`. `claim_offer(member, work)` commits
an exclusive permanent lease before returning it; an exact retry returns identical
bytes. Re-signing or republishing an enrollment key cannot make it available again.
Missing offers return `Inventory` so work can wait for replenishment.

The adapter implements `EnrollmentExchange`: pass it directly to
`execute_inventory_work` and the directory-maintenance methods. `deliver_work` and
`deliver` durably queue ready messages. Page `pending(recipient, after, limit)` over
an independently authenticated private channel, then dispatch the typed
`PrivateEnrollment` to `execute_inventory_work` or `accept_inventory` at the recipient.
`to_private_bytes`/`from_private_bytes` support opaque transport forwarding.
Acknowledge only after the recipient's successful durable processing. A crash before
acknowledgment retries the same bytes; an acknowledged retry cannot resurrect a queue
item. Start a new paging round at `None` so new lower-sorting IDs are not missed.
No member routing identity or private enrollment payload belongs in public gossip.

This adapter is local trusted state, not an encrypted mailbox protocol for arbitrary
servers. An application using a remote coordinator must provide authenticated private
transport and protect its contents independently. Protocol receivers still verify
publisher work and imports. Do not interpret an offer signature as admission approval.

Defaults bound retained offers to 1,024, accepted queue identities to 4,096 and the
private snapshot to 8 MiB. `EnrollmentLimits` permits explicit bounded adjustments.
Leases and acknowledgment tombstones are never aged out to free a consumed key.
Exhaustion fails before a partial mutation; provision a deliberately new scoped
coordinator and fresh offers rather than clearing replay protection. Each independent
store needs its own witness/namespace. `open` resumes it without resetting leases.

## Approval UI integration

`StoredApprovals` denies unapproved operations and durably queues a complete typed
`ApprovalIntent`. `pending(after, limit)` pages the local UI's requests; start each new poll round
at `None`. Match:

- `Inventory`: group, publisher, and `receiving_scopes()` with fixed holders, assigned
  producer, entry/entropy purpose and one-use ticket count.
- `Membership`: `proposal()` exposes complete roster, author, policy, sequence and
  directory capacity; `is_directory_compaction()` preserves the reconstructed intent
  across restart even though authoring caches are absent from canonical proposals.
- `OwnerReplacement`: successor commitment and current group/member authorizations.
- `Bootstrap`: exact group, recipient request commitment and absolute expiry.

The owner resolves exactly the referenced catalogs from its approved log and checks
that roster, cover and author match the signed checkpoint before invoking policy.
This also derives compaction intent for raw RPCs whose wire form lacks authoring
caches. `StoredApprovals` independently checks membership display bindings before
queueing or accepting a permit: misleading roster details cannot acquire an
approval for a different roster behind the same root commitment. Custom owner
services wrapped by `AuthorityServer` must implement/delegate `review_proposal`;
its default fails closed.

After independent application identity/authorization checks, call `permit(commitment,
expires)` or `reject(commitment)` locally. Rejections suppress repeated queueing;
permits authorize only the same exact semantic commitment, including immutable retries.
`revoke` removes a permit. `tick` uses trusted local time, expires permits and revokes
all of them if the time steps back by more than a minute. Neither peers nor relays can record approval decisions. Pending requests
are proposals; applications must authenticate identities independently before approval.

Use `OwnerGovernance::approval_policy_mut` on its trusted worker, or wrap the policy
in a synchronized closure when a UI and owner worker share a process. Propagate storage
errors; do not turn them into approval. The reference fixture shows an explicit fixed
roster application policy; it is not a general automatic-admission policy.

`CoppAp02` preserves old `CoppAp01` permits on migration. Approval state has a combined
4,096-entry and 8 MiB bound; it fails closed on exhaustion. It contains private
membership information and belongs in a separate encrypted witnessed store.

## Protected provider IPC

`ConcealedOrigin` remains the portable provider contract. On Unix, `SocketOrigin`
connects to a trusted local routing daemon, with bounded frames, read/write deadlines,
an independently pinned infrastructure identity and authenticated owner-route updates.
`ProtectedProxyRequest::read_from`/`write_reply` implement the daemon side without
protocol parsing. Requests expose only opaque RPC bytes and provider routing metadata.
The daemon must enforce `max_response_bytes` while receiving and report the actual
infrastructure identity it authenticated, rather than echoing an unverified claim.
`ConcealedChannel` checks that identity against the endpoint pin.
`SealedAuthorityTransport` initializes the owner route only after verifying the
contact, then applies authenticated changes automatically; hosts need not copy
owner routing details into the provider.

The local IPC frame is `CoppPr01`, server Id, optional owner route (0 or 1 + Id),
length-prefixed handle (max 4 KiB), response bound (u32), then length-prefixed request
(max 8 MiB). Integers are big endian. Replies are status 0 + actual server Id +
length-prefixed bounded response, or status 1 alone for failure. One connection
handles one exchange. Missing providers, wrong identities, unsupported frames and
oversized responses fail without fallback. Protect the socket and its parent directory
against other users, set deadlines on accepted streams, and bound daemon concurrency.

The selected daemon must actually provide source concealment and destination
authentication. Unix IPC and anonymous gossipsub fields do not establish anonymity.
No Tor/I2P implementation or transport choice is imposed by this library.

## Runnable reference composition and process regression

```sh
cargo build --features libp2p --bin coppice-relay --example deployment --locked
cargo run --features libp2p --example deployment --locked -- target/debug/coppice-relay 4
```

On Unix this launches two independent relay processes, a trusted member-owner worker,
SQLite endpoint/owner/approval/enrollment stores, and a local provider daemon. It
provisions receiving inventory through durable offer leases and recipient queues,
applies an independently supplied fixed-roster approval policy, exchanges real-suite
messages through provider IPC/libp2p, waits for independent replica repair, abruptly
restarts a relay, stops the owner, and switches reopened endpoints to the surviving
relay after the original relay stops. Each recipient must commit exactly three messages.
Failures exit nonzero and temporary child processes are cleaned up. The JSON receipt
reports each tested boundary. The population argument accepts 2–64; running it at a
large bound is a workload choice, not a demonstrated supported group size.

**The fixture provider uses direct loopback libp2p and does not conceal origins.**
Its witnesses and owner KEM provider are volatile synthetic providers. It tests
composition, independent process storage/repair and asynchronous behavior; it does
not qualify a native keystore, cross-process endpoint recovery or a real anonymity
network. Production hosts supply their chosen provider and native storage through
the same interfaces. `SqliteStore::open_with_key_store` supports separately named
native witness/application keys; platform qualification remains a separate task.

## Operator controls

`coppice-relay DATABASE IDENTITY` defaults to loopback, no discovery, no groups and
no collection. Additional options:

| Option | Purpose |
|---|---|
| `--listen MULTIADDR` | Explicit server listener; repeat up to eight |
| `--peer MULTIADDR` | Bootstrap server address; repeat up to 64, preferably with PeerId |
| `--group SERVICE_CONFIG` | Private ready service configuration, bounded to 8 MiB |
| `--mdns` | Explicit LAN server discovery |
| `--owner-peer PEER_ID` | Untrusted forwarding hint to the member-held owner |
| `--maintenance-seconds N` | Anti-entropy, gossip retry and optional collection interval |
| `--max-objects N`, `--max-bytes N` | Global ciphertext quotas |
| `--max-group-objects N`, `--max-group-bytes N` | Per-group quotas |
| `--max-variants N` | Alternative metadata placements per ciphertext |
| `--collect-group GROUP_HEX` | Enable local collection for an explicitly selected group |
| `--keep-root GROUP_HEX:ROOT_HEX` | Preserve a ciphertext/selector/shared-cohort dependency closure |
| `--minimum-age SECONDS` | First-acceptance horizon for enabled collection; default one day |

`--keep-root` also enables collection for that group. Select roots and horizons to
cover promised offline/history access; no automatic collection runs without explicit
policy. A policy with zero roots eventually deletes all sufficiently old ciphertext
for that group. Collection is local and cannot revoke copied capabilities. Public
owner ancestry has separate durable retention; ciphertext collection does not erase it.
Collection currently scans the bounded group inventory during maintenance; scale its
interval/quotas accordingly. Repeated peer submissions do not refresh object age.

`RelayOptions` exposes equivalent typed configuration, including `RelayRetention`.
Invalid sizes, zero quotas and invalid scheduling intervals fail on startup. A
service config contains shared access metadata: distribute it privately to operators.
Keep member configuration and native keys off relays. Server identity keys persist
independently of protocol member identities.

After rotation, a server can restart from its original service pin:
`SqliteReplicaStore::configure_from_pin` replays retained predecessor-signed edges
from that exact pin to the persisted current anchor. It never trusts a standalone
compact checkpoint as proof of ancestry, silently downgrades, or overwrites conflicting
access metadata. Missing/corrupt ancestry fails closed. Operators still dial the
successor and update forwarding hints; neither hint grants governance authority.
