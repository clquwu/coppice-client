# Native account, client and owner SDK, ABI version 1

Web and Electron clients can run these same handles in a dedicated worker: `coppice-client.wasm` serves the desktop host's request language over browser storage and transport, with weaker key storage than the native keystores. A separate verifier checks public device statements from a known Falcon root. [WebAssembly binding](../browser/README.md) · [Browser client](browser-sdk.md)

`coppice-mobile` supplies application-independent protected endpoints, member-held
owners, recipient bootstrap requests, application account identities and witnessed
application records over a C ABI,
with Swift and Kotlin bindings. It links the same pinned engine as the Rust API.
The host supplies device-only key storage and bounded opaque byte transport.
Application payloads remain bytes; there is no Quorum dependency.

Individual publisher-job recovery and exact enrollment imports are bound below.
Advanced attachment/archive jobs, owner succession and complete enrollment scheduling
remain; browser qualification beyond Chromium and the browser key-storage decisions
are tracked in the [browser client](browser-sdk.md#remaining-work-in-priority-order). Lower-level engine operations are available
through Rust; hosts supply application scheduling and consent. Quorum's account
adapter is separate.
Linking this SDK does not connect Quorum's
onboarding, conversation services or UI, or activate a production migration.

## Owner-managed enrollment for Spaces

Set `owner_managed` to `true` in the enrollment configuration when creating a journaled owner with a single founding account. Open that owner later with the same configuration. The founding account stays on the list for the lifetime of the owner. Every other permitted account and the current list revision live in the owner's witnessed authorization store. Fixed two-account DMs keep their existing account pair.

The owner calls `{"op":"enrollment","command":{"action":"accounts"}}` locally to read the revision and sorted account IDs. To edit, send `replace_accounts` with `expected` set to the reviewed revision and `accounts` set to the complete sorted replacement. An exact retry after an uncertain commit returns the successor. A conflicting revision requires a fresh review. The public owner RPC accepts neither operation.

Removing an account withdraws its devices’ enrollment-mailbox access, retires their offers and cancels unfinished work for the affected membership set. Readmission requires a fresh endpoint and owner approval. Applications must separately commit an actual membership change and new receiving keys before sending to the new audience. Account admission grants no past history. The local owner allows up to 128 permitted accounts and 128 active device bindings. It retains at most 4,096 device records, including retired entries.

### Authorizing the first channel and later membership changes

The local owner can read `managed_roster` after refreshing the signed statements of all allowed accounts. Each row contains one admitted member, its account and its currently authorized device. An expired account observation stops the operation. An enrolled participant can use `confirm_roster` over the sealed owner channel to confirm that every member in a non-empty sorted list of signed member IDs (which must include the caller) belongs to the current admissions. The response discloses a boolean: an established roster may trail while a newly admitted device awaits receiving keys, while any removed, paused or revoked device in the list fails confirmation. The participant can fetch the original signed credential of an individual member through `member_record` and verify it against that account’s independently fetched statement.

Every admitted device takes part in each receiving-key round, so one unreachable device holds the round for everyone. The owner can leave such a device out with `{"action":"pause_member","author":<the owner's own member ID>,"member":<member ID>}`. The device's account stays allowed, and the device keeps its member record and private mailbox, but `managed_roster` (and so `confirm_roster`) leaves it out. Unfinished work that includes it is cancelled in the same commit. A device left out of a round can't rejoin later rounds with its old endpoint, so `{"action":"readmit_member","member":<member ID>}` retires the paused record (the old endpoint loses its mailbox, like a removed account's devices) while the account stays allowed; the same account device then enrolls a fresh endpoint through the ordinary `admit` and `share_member_record`. The owner's author device cannot be paused, and removing the account clears a pause. `{"action":"paused_members"}` lists the paused devices; all three reply `{"paused":[{"member","account","device"}]}`. While paused, the device receives no new channel keys and cannot read what is posted; after rejoining as a fresh endpoint it reads new messages, and earlier ones only through a history grant. `{"action":"pending_cohorts","after":null,"limit":1}` shows the unfinished round: before its current job is forwarded it waits on that job's `publisher`, afterwards on the members listed in `waiting`.

An established managed group can open its endpoint with `"sync_before_send":false` to allow asynchronous sends. Use `{"op":"observed_membership"}` to obtain the signed checkpoint ID and sorted device roster. Delivery operation 9 accepts the group's retrieval capability and returns the owner's signed certificate. The live upload capability and private membership records stay out of that response. The client verifies the group and owner signature and saves newer checkpoints before retrieving their keys. It also learns about changes from authenticated key updates. When any required key or credential is missing, a new post waits. Restarts, absent relay records and replay of an older signed checkpoint preserve this boundary.

Quorum refreshes the account statements for the selected roster before a new send. When a participant learns directly from the owner that its roster has been withdrawn, it records that decision in protected storage and pauses sending on that checkpoint. A relay can conceal a newer change from a sender that has yet to learn of it. The sender can continue using its last verified roster during that interval. The founder still approves admissions and membership changes. A retry of an already committed send keeps its original ciphertext.

A founder endpoint calls the local owner’s `advance_managed_channel` with its member ID as `author`, the current signed era ID as `base`, and a ticket count. Supply a null base for the first era. The owner saves the operation before scheduling any receiving keys. Subsequent calls resume the same work, including after an uncertain storage commit. An account withdrawal invalidates the previous selection.

The native owner commands `review_managed_inventory` and `review_managed_membership` take the founder member ID and the current cohort ID. The first matches an outstanding request to its assigned publisher, producer and ticket count. The second also requires the exact proposal ID and sequence. It checks the group, author, complete current roster and absence of a history grant or compaction. After approval, resume the endpoint’s existing membership intent. The sealed remote mailbox exposes neither approval command. [Owner decisions](../ffi/src/owner_approvals.rs) [Enrollment scheduling](../src/enrollment/access.rs)

Quorum’s native Space flow uses the general account introduction, owner, bootstrap and endpoint APIs. The signed invitation covers the original Space, server, owner route, founding account, invited account, channel, display metadata and account-list revision. The invited installation returns its signed bootstrap request. The owner grants it to that device, verifies the returned endpoint credential against the same request and explicitly enrolls it. The guest retires the bootstrap key once its protected endpoint and signed offer are durable. Transport retries preserve the sealed payload.

An enrolled guest and a registered founder can save an application-level Space locator through the recovery directory. A replacement installation derives the same recovery key from the seed, verifies the original owner and requests admission with a new device. The locator holds public group and owner identifiers. Channel keys, message history and the Space owner signing key require their own protected state.

## Private first contact

An account handle accepts `{"op":"introductions","statement":…,"command":…}`. The statement must match the installation’s witnessed account head and authorize its device. Each installation keeps its own introduction database alongside the account lease. Hosts provide two additional device-only key names under `<account namespace>/introductions/`, named `anchor` and `messages`. Once initialization completes, reopening requires both witnesses and the original database.

The receiver publishes a device-signed, one-use NTRU-HPS-2048-677 public key. Its signature binds the slot, issuance, validity, device, root revision and deployment. The sender verifies this offer against the selected account, encrypts up to 64 KiB with the pinned Coppice suite and signs the addressing and ciphertext with its authorized Falcon device. This framing is part of the SDK integration. It precedes group enrollment.

| Application operation | Account command |
| --- | --- |
| Maintain receiving keys | `offers_to_publish` takes a count from 1 to 16. Publish each returned offer with its predecessor and record the exact successful reply with `published`. A retry returns the original signed offer. |
| Send or resume | `send` takes the recipient statement, offer, operation ID, expiry and hex body. It commits the immutable envelope before returning it. `outgoing` recovers the envelope and receipt by operation ID. `forget_outgoing` removes the exact expired operation. |
| Follow a peer’s history | `peer_checkpoint` reads the witnessed revision and digest. `observe_peer` accepts the same head or its signed successor. Hosts reconcile intermediate revisions with independently retained account history. |
| Collect a delivery | `receive` takes the sender statement and envelope. Supply the relay’s expected `receipt` to bind collection to the item selected. One witnessed commit erases the receiving key and stores the authenticated bytes and attribution. |
| Recover and review | `slots` and `pending` reopen the accepted message after a crash. Record relay deletion with `acknowledged`. After handling the application payload, `retire` erases it against its receipt. An explicit `discard_unopened` rejects a packet against its exact offer and receipt. |

The relay sees both account and device addresses. Membership still requires application consent and the group’s owner. Restoring a seed creates a new installation with fresh receiving keys. For Quorum, a mailbox owner advertisement can be accepted for up to seven days. Interactive owner proofs retain their five-minute limit. Each delivery mode has a distinct signed scope, and the verifier requires the mode expected by the receiving operation. Quorum encodes the scope as UTF-8 lines joined with LF. The first line is `quorum.fixed-owner/1` for interactive proofs or `quorum.fixed-owner/2` for mailbox delivery, followed by the pinned server identity and each sorted account identifier. There is no trailing LF. The outer JSON `version` selects that same mode.

`prune_outgoing` removes a bounded batch of expired sender records after the host’s requested reconciliation interval. Quorum retains a further day after the envelope deadline.

## Refreshing from delivery while the owner is offline

Use the endpoint command `poll_delivery` to fetch mailbox pages and resolve dependencies through delivery with existing local keys. The driver verifies published heads and roster evidence before applying them. Records that need additional keys stay in the protected pending queue for a later sync. The separate `poll` command can also contact the owner while resolving dependencies.

Both commands also upload queued ciphertext. If that fails, `poll_delivery` still succeeds, and its report has the error code in `upload_error`. The ciphertext stays queued. `poll` returns the error, after it has stored the page and its cursor.

## Signing application documents

An account device can sign a value that another group member will forward. Call `sign_device_document` on the protected account handle with its current root-signed `statement` and a `document` containing `group`, `scope`, `revision` and `digest`. Use 32-byte lowercase hexadecimal identifiers and a positive revision. The application defines the canonical encoding of the value and the scope of each field.

Call the public identity operation `verify_device_document` with the original statement in the expected account, application and deployment `context`, the signing `device`, the same `document` and its hexadecimal `signature`. Verification authenticates the value under that statement. Check the intended audience and its membership separately. A device that learns its revocation can still verify previously signed documents and cannot issue new ones under the old statement.

Use `sign_group_document` on a local owner handle with a 32-byte `scope` and `digest` in hexadecimal and a positive integer `revision`. The returned Falcon signature binds these values to the owner's group. The stateless identity operation `verify_group_document` also takes the independently pinned `group` identifier and `owner` public key.

Choose a scope that binds the application, deployment, and document type. Define a canonical encoding before hashing the full document. Persist the highest verified revision and digest in protected application state, and treat a different digest at the same revision as a conflict. Quorum uses this operation to authenticate the shared Space channel list inside encrypted group messages and enrollment receipts. Browser and Electron workers can verify the same commitment with `verifyGroupDocument`. [WebAssembly binding](../browser/README.md)

## Binding an independently governed child group

A local owner handle can certify a child group with `bind_child_group`. Supply the child's 32-byte `child` identifier, its complete `child_authority` public key and a 32-byte application `context` digest, all in hexadecimal. The handle takes the parent identity from its own protected group configuration. Parent and child must have distinct identifiers and distinct active authority keys. The operation returns a Falcon `signature`. Store the first accepted signature with the channel record. A repeated signature can differ while authenticating the same description.

Use the stateless identity operation `verify_child_group` with the independently pinned `parent`, `parent_authority`, the same child fields and the signature. Applications should bind the deployment, stable channel identity, displayed description and routing information in the context. Quorum uses a typed Rust encoding for this digest. Distribute private channel metadata inside a private invitation. The transport relay needs only the ordinary registration for the child group.

The certificate identifies the child. Each endpoint still enrolls separately in that group. Before sending, Quorum compares the account and device of every child recipient with the current verified parent roster. Child membership has its own send sequence, keys, revocation checkpoints and history policy.

Browser and Electron workers can use `verifyChildGroup` with the independently pinned parent group and authority, child group and authority, context digest and signature. [WebAssembly binding](../browser/README.md)

## Ownership and scheduling

Use [coppice_mobile.h](../include/coppice_mobile.h),
[CoppiceEndpoint.swift](../mobile/apple/CoppiceEndpoint.swift) or
[CoppiceEndpoint.kt](../mobile/android/src/main/kotlin/org/coppice/client/CoppiceEndpoint.kt).
Every method blocks; call it off the UI thread. Each handle owns one Rust worker
and exclusive file lease. Client, owner and records handles also own SQLite connections and
independent protected witnesses. Account and bootstrap handles store their state in the key
provider. There are at most eight live handles of all kinds combined, and two queued
operations per handle. Close idle handles and reopen their existing protected state.

The C client/owner `open` functions consume both callback contexts even on an
operation error; account/bootstrap/records open consumes its one key-provider context.
Null table/output-handle pointers are the only exception: they leave ownership with
the caller. Functions must be valid, must not unwind, and contexts must never be
reused for another open. Ordinary callbacks execute on the worker; release can run
on any thread. Rust releases each adopted context once, including failed opens.

Callbacks must not reenter any engine API, directly or through a waiting task on
another thread. Direct worker reentry returns status 5. Transport and key providers
must finish within their own finite deadlines. Close invalidates the handle, drains
accepted work and joins the worker; it cannot safely interrupt a storage commit or
an indefinitely blocked host callback. Release platform objects after explicit close.
Kotlin callers must close all handle types; garbage collection does not close Rust handles.
Do not retain an owner wrapper strongly in its own approval policy.

Command metadata is UTF-8 JSON, at most 4 MiB. The account request byte API additionally
accepts a separate body of at most 8 MiB. Replies are at most 8 MiB. Unknown fields and
commands fail closed. IDs are 64 lowercase hexadecimal characters; opaque bytes are
hexadecimal strings. Preserve integers exactly, especially send sequences and cursors.
Success is `{"ok": ...}` and failure is `{"error":"sanitized_code"}`. C response
status is 0 for success, 1 for an operation/input error, 2 for a closed handle, 3 for
capacity refusal, 4 for worker failure and 5 for forbidden reentry. A panic retires the
worker. Always close its handle before reopening; do not reuse uncertain cached state.

Every C reply must be freed once with its exact pointer/length, using
`coppice_mobile_free`. Swift/Kotlin do this automatically and return their own copies.
Rust erases owned request/reply buffers. The host must protect and erase its own
private setup and plaintext copies; managed-language/OS copies require qualification.
Never log command bodies, callback payloads or replies.

### Exchange with another device on the same account

The caller selects a specific, different device ID from its current signed account statement. The relay’s `reserve_device` command takes `device` and `operation` and derives the destination account from the authenticated request. To seal the payload, use the SDK’s `send_to_device` command with that device ID, its signed offer, the operation ID, an expiry and the application bytes. The recipient uses `receive_from_device` with the sender device ID, envelope and expected receipt. Both operations use the local witnessed account head. Removing either device prevents a new exchange.

Device exchange uses a distinct authenticated encryption context. The sender stores the original sealed bytes before delivery. The recipient erases the one-use key and retains the authenticated body and receipt in one transaction. An ambiguous response can be retried across a restart. The application still verifies a saved sender against its current account head before acting on a pending request.

### Recover the conversation list from the account seed

The Rust `RecoveryDirectory` seals the information a restored installation needs to request admission. A conversation entry contains the group ID, server ID, original owner account and owner verification key. A fixed two-account conversation also includes the other account ID. Forgetting a conversation produces an encrypted tombstone of the same length. Each application, deployment and account has its own key and opaque slot names. The seed and directory key stay local. [Rust SDK](../src/identity/recovery.rs)

Swift and Kotlin can use `recovery_directory` on a protected account handle. Supply the 64-byte account seed, current witnessed account statement and a `command`. The handle checks that the seed matches its account and its device remains authorized.

| Action | Input and result |
| --- | --- |
| `slot` | Supply a group ID to look up its opaque slot. |
| `settings_slot` | Look up the account’s opaque settings slot before learning its group ID. |
| `read_settings` | Pass the single-slot `remote` read, `known_head` and any witnessed `known` revision and digest. It returns the original typed locator or an empty slot. Omission or replacement of a witnessed locator fails verification. |
| `seal` | Supply an `entry`, its next revision and the digest of the verified preceding ciphertext. Use revision 1 and a zero digest for a new entry. The result contains the slot, revision, predecessor, digest and ciphertext for one conditional write. Save that result before upload and reuse it after a lost reply. |
| `open` | Supply up to 32 distinct sealed `entries` from storage. The result contains authenticated locators or tombstones with their revisions, slots and digests. An invalid entry fails the entire batch. |
| `verify_page` | Pass the service’s `page`, the last witnessed `known_head` and, for a continuation, its original `at` and `after`. The SDK authenticates all rows and checks the revision, slot order and continuation. Persist the resulting head with the local records you accept. |
| `reconcile` | Pass the intended `entry`, the service’s single-slot `remote` read, `known_head`, and any locally retained `known` revision and digest or `pending` sealed write. A settled result contains the authenticated entry. A pending result contains the exact bytes to journal before the conditional write. |

If two devices publish the same conversation concurrently, they derive the same slot and independently generate different ciphertext. On a write conflict, read and authenticate the winning entry before comparing its locator with the pending one. A verified removal supersedes a pending addition. If another device wins the first write while a removal is pending, authenticate both competing records and journal a successor removal against the winning digest. Further retries use that successor ciphertext.

An `account_settings` entry contains `group`, `server`, `owner_device`, and `owner_public_key`. It occupies the same fixed-length ciphertext envelope and a separately derived slot. It is valid at revision 1. Persist the first verified locator and digest. A later device can use those coordinates to request fresh admission from the original owner.

On restore, compare a locator with a fresh owner attestation and the release-trusted server identity. Then request admission with a fresh device. Membership, access to previous messages and possession of an owner key each have their own requirements. A device with a saved directory revision can detect an older service response. A device that has lost every previous witness depends on the service returning a complete, current list. [Quorum storage contract](../../quorum-api/coppice/README.md#private-conversation-recovery-directory)

## Public identity and protected accounts

`coppice_mobile_identity`, or `CoppiceIdentity.call`, provides stateless public
identity derivation and verification. It executes on the calling thread, has no
handle or callbacks, and shares the bounded JSON/result/free contract. Call it off
the UI thread. It also refuses worker callback reentry.

| Identity `op` | Input and result |
| --- | --- |
| `derive` | `application`, `seed` → `version:1`, application, `account`, `public_key`. The seed is exactly 64 bytes of BIP39 derivation output, encoded as hex. The host validates/normalizes the mnemonic and passphrase first. No private key is returned. |
| `verify_statement` | `context`, optional `previous` → valid signature, account, revision, digest and `devices` containing verified `id`/`public_key` pairs. If present, previous must be the immediate predecessor. Device IDs are derived by Rust. |
| `verify_binding` | `context`, `group`, exact private `offer`, `binding` → verified account/member/device and the current statement's revision/digest. The offer is parsed to obtain the member; no caller-supplied member ID replaces it. Group/offer authentication remains a host responsibility. |
| `verify_bootstrap` | `context`, independently pinned `group` and `owner_public_key`, public recipient `request`, application `scope` bytes, `binding`, `now` → verified account/device/recipient, group, exclusive expiry, exact engine `approval_id` and current statement revision/digest. All byte fields are hex. The device must still be authorized. |
| `verify_owner` | `context`, proposed `group` and `owner_public_key`, independently selected application `scope` bytes, `binding`, `now` → verified account/device/group, exclusive expiry and current root revision/digest. This authenticates an initial owner assertion; it does not replace an existing anchor or prove possession of the owner secret. |
| `verify_request` | `context`, `proof`, exact `method`, `target`, hex `body`, `now` → verified account/device/nonce/timestamp. This checks the signature and clock window only. |

Verification `context` is
`{"application":"app.id","deployment":"HEX","account":"EXPECTED_ROOT","statement":SIGNED_STATEMENT}`.
Obtain these pins independently. A valid signature does not establish that a
statement is the latest, that a peer is the intended contact, or that a proof nonce
has not been used. Request verifiers must additionally require the current root
statement and durably consume nonces. None of these public operations persists pins.

`BootstrapDeviceBinding` is a separate signature purpose from HTTP request proofs
and enrollment bindings. It contains no one-use HTTP nonce: retrying the same
recipient/context does not authorize another recipient, membership or history.
The opaque, nonempty `scope` is limited to 4096 bytes; the host must canonically
bind its intended audience and any transport pins. Verification requires current
device authorization and `now < expires`; the application must also bound the
requested lifetime. A newer signed root statement can verify an older binding
only while its signing device remains authorized. Never treat an incoming owner
key, audience or statement as its own trust anchor.

Use `coppice_mobile_account_open`, or `CoppiceAccount.open`, for a protected account
device. Its configuration has `version:1`, `path`, `namespace`, `application`,
`deployment`, and one of:

- `mode:{"kind":"create","seed":"HEX"}` for explicit fresh-device enrollment.
- `mode:{"kind":"existing","account":"EXPECTED_ROOT"}` to reopen without a seed.

The application identity domain is permanent, 1–64 ASCII letters/digits/`.`/`_`/`-`;
deployment is a nonzero ID. As with bootstrap, `path` identifies an exclusive
`.coppice-lock` file, with no data file at that path. Use a separate private path
and key namespace for each installation/account. Protected records hold immutable
context, an independently generated device credential and its revision/digest pin.
The seed/root private key is never stored. No credential export/import operation
crosses the account ABI.

| Account `op` | Input and result |
| --- | --- |
| `status` | Public application/deployment/account/root key/device authorization/device ID, revision, digest and retired flag. Revision zero means no statement has been pinned. A retired record omits the device authorization and revision/digest. |
| `observe` | Signed `statement` → committed revision/digest. Initial pinning accepts a verified current statement for the seed-owned root. Later updates require consecutive revisions or an identical retry; rollback, forks and skips are refused. |
| `enrollment` | `seed`, optional `previous` → root-signed statement adding this device while retaining the prior list. Previous must exactly match the protected pin; omit it only before first enrollment. |
| `change_devices` | `seed`, optional `previous`, complete `devices` list → root-signed replacement. An empty list revokes all devices. This is an explicit root-authorized action, including reauthorizing a revoked device. |
| `request` | Exact pinned `statement`, `method`, `target`, hex `body`, `timestamp` → public `proof` object. Revoked devices are refused. Each retry generates a fresh nonce. |
| `bind_group` | Exact pinned `statement`, independently selected `group`, private `offer` → signed `binding` for the parsed offer's member. Revoked devices are refused. |
| `bind_bootstrap` | Exact pinned `statement`, `group`, `owner_public_key`, public recipient `request`, opaque application `scope` bytes and positive exclusive `expires` → signed `binding`. The SDK parses the request and signs its engine commitment, the owner-key and scope digests, account/device and expiry. All byte fields are hex. |
| `bind_owner` | Exact pinned `statement`, `group`, `owner_public_key`, opaque application `scope` bytes and positive exclusive `expires` → `OwnerDeviceBinding`. A separate signature purpose binds this account device to the chosen initial authority. Hosts must preserve accepted anchors and reject replacements. |
| `retire` | Permanently mark this local account device retired and delete its credential. An uncertain delete can be retried after reopening. This does not publish remote revocation. |

For full-sized product bodies, use `coppice_mobile_account_request(handle, metadata,
metadata_length, body, body_length)`, Swift `CoppiceAccount.request(metadata:body:)`,
or Kotlin `CoppiceAccount.request(metadata, body)`. Metadata contains only
`statement`, `method`, `target` and `timestamp`; the body is an independent byte
buffer of 0–8 MiB, including arbitrary binary data. C allows a null body pointer
only when its length is zero. The result is the same `{"ok":{"proof":...}}`
envelope as the JSON `request` command. The worker owns an erased copy, preserves
normal queue/close/reentry limits, and applies the same protected account checks.
Caller-supplied body hashes are refused. The original hex-body JSON command remains
available within the total 4 MiB command limit.

Preparing enrollment/device changes does **not** advance the pin. Serialize account
publication, obtain the current independently authenticated root statement, prepare
the next list, publish it, then observe the accepted statement. After a lost response,
read the accepted state before preparing another change. Repeating enrollment from
the same device/pin produces the same statement digest; randomized signatures may
differ. Supply consecutive history when an established pin is behind. The SDK does
not implement discovery, HTTP, publication journals or freshness decisions.

Every operation reloads the credential/pin. Changed pins commit with protected CAS;
failed or uncertain writes never authorize a cached replacement. Signing also
rechecks record versions before returning a proof/binding/statement. Missing keys
are refused, including after close/reopen. Creation reserves a namespace before
publishing the device; incomplete creation fails closed. A complete-but-uncertain
creation may reopen its committed device. Recovery deliberately creates a new
namespace/device with the same seed-derived account root; it never reconstructs a
group sender or lost owner.

Local retirement commits a protected tombstone before deleting the device key.
Publish a root statement removing a device, and apply the relevant group membership
changes, to revoke it remotely. Retiring one local key does not perform those steps.
Proofs and account identifiers belong on deliberate application account APIs, never
on credential-free Coppice delivery routes.

For fixed DMs/account sync, observe current peer statements on each endpoint,
request `bind_group` signatures over exact private join offers, and supply those
bindings/offers plus current statements as send/history `authorization`. The engine
checks the full encryption-era roster. A previously committed send retry retains
its original ciphertext even after a later device revocation.

### Quorum legacy identity continuity

The Quorum adapter (outside this application-independent SDK) now provides
`CoppiceAccountClient.preserveLegacyIdentity` and
`CoppiceLegacyIdentity.resolve` / `resolveAccount` on Swift/Kotlin. Publication explicitly names the
selected old address and its local Ed448 key. It requires an enrolled Coppice
device, uses the normal exact-body request proof, and verifies the returned
evidence before exposing an identity. Seed-only recovery keeps the account root;
a private-key-only legacy account needs a separately chosen recovery phrase.
No legacy key becomes a Coppice device credential or sender state.

`PUT /v2/identity/legacy/:address` accepts only the strict six-field binding:
`version:1`, `deployment`, `account`, `legacy_address`, `legacy_public_key`,
`signature`. Identifiers, keys and signatures use canonical lowercase hex. The
legacy address is the existing base58 SHA-256 multihash of the 57-byte Ed448 key.
The signed Ed448 message is the literal UTF-8 domain
`quorum:identity-continuity:v1\0quorum.account.v2\0`, then the raw 32-byte deployment,
32-byte Coppice account ID and 57-byte legacy public key. The version/domain and
fixed-width fields prevent alternate transcript interpretations. The enclosing
current-device request proves possession of the new root's enrolled authority.
An old signature alone never passes the v2 authentication middleware.
Publication requires the exact canonical PUT URL, with no query string or
percent-encoded aliases, so the retained proof always verifies independently.

The backend synchronously commits both indexes and its product-owner selection in one batch. An old address and
an account root can each participate in only one binding. Conflicting claims
return 409; there is no update/delete/reassignment route. A retry with the same
binding returns the first stored evidence even when the device, nonce or JSON
formatting changes. Corrupt or incomplete indexes fail closed. Public GET at that
path, or `/v2/identity/accounts/:account`, returns `version:1`, `publication` (the
original exact JSON bytes as hex), and `account_proof`.

Shared Quorum-core operations `quorum_coppice_continuity_sign`, `_inspect` and
`_verify` implement the cryptographic boundary. Inspection validates the legacy
signature and returns only a bounded candidate account/revision for historical
statement lookup. Verification additionally validates the root-signed statement
and the original device proof for the exact PUT target/body, at its recorded
timestamp. Native lookup freezes the receipt before fetching that revision.
Only verified results become `CoppiceLegacyIdentity`. This is historical consent,
so later device revocation does not erase the identity link. It grants no current
device authority, membership, owner rights, import permission or history access.
Peers must still refresh and pin current account/device authorization.

Lookup must be anchored to a known legacy address and/or a known account root;
every supplied anchor must match. Account-root lookup finds an existing linked
public address after seed recovery without requiring the old private key again.
It cannot create a missing binding or recover an external wallet/QNS key.

The legacy signature supplies continuity under its original classical trust
assumptions; independently verified Coppice fingerprints remain the stronger
trust anchor. This implementation supplies publication and verification services.
Onboarding/contact UI activation and frozen history/config imports remain
unfinished. Production activation is still one coordinated cutover.

### Quorum product ownership after continuity

Authenticated product requests now resolve the verified immutable address binding
before applying ownership checks. `GET /v2/account/session` returns the unchanged
current `account`, `device`, `revision` and root `public_key`, plus `root_address`
(the root key's base58 SHA-256 multihash) and `address` (the legacy address when
linked, otherwise that root address). Profiles, skin authorship and Apex records
remain at the existing address; their mutation still requires a fresh Coppice
proof. Wallet/QNS/Farcaster proofs continue to control only their external assets.

Per-account serialization spans namespace resolution and product handlers; the
global write lock covers local cross-account indexes rather than external identity
HTTP. `v2/product-owner/<account>` commits in the same synchronous batch as a
successful profile publication/deletion, skin publication or Apex subscription.
Continuity publication commits the same marker with both public indexes. Ordinary
session reads and failed writes do not select an address. Once native-root products
exist, an attempted legacy link returns `409 account_product_import_required`;
there is no automatic rekeying or data merge. Pre-marker profiles, tombstones,
skin-author indexes and Apex records are also checked. Missing/inconsistent
continuity after an alias was pinned fails closed. This prevents two concurrent
requests choosing different namespaces, including after restart.
The explicit offline import needed to reconcile already split preparation data
is not implemented; onboarding must select its address before publishing products.

Skin install receipts use `v2/skin-install/<account>/<skin>` and lazily recognize
old receipts under either verified address without incrementing the count again.
Installs do not prematurely select an address. Report receipts already use the
account root; their original historical publication remains intact.

Swift/Kotlin `CoppiceAccountClient.productIdentity(expectedAddress:)` independently
checks session claims against the local SDK's root, device and revision, then
verifies the immutable dual-proof account lookup. Only a 404 for that binding
lookup means no link; a missing historical statement or invalid evidence is a
failure. Pass the protected/displayed address when reopening or migrating. The
returned redacted identity is scoped to the current native client instance;
`publishProfile`, `deleteProfile`, `submitCastReport`, `apexSubscription` and `registerApexSubscription` use its address
and still sign each exact request with the current device. Recovery obtains a
new verified selection; cached selections do not authorize a replacement session.
Quorum's app-owned `CoppiceSetup` uses this identity during enrollment and explicit legacy migration. The profile editor, QNS selection, Apex claims and cast reports now consume it. Skin publishing/install accounting, other contact/account consumers and frozen imports remain application work.

The app-owned `CoppiceProducts` captures the current installation scope and verified
product address, deep-copies submitted JSON before awaiting authorization, and checks
scope/reset both before and after each operation. It verifies identity before an
Apex payment begins, and refreshes it again before claiming the saved confirmed
transaction. Wallet transaction encoding and signing remain unchanged. New payment
journals pin `coppice:<account>`; an old journal is only eligible under its preserved
alias and original available external identity. Importing an external wallet cannot
change ownership of a new journal. The payment worker retains its installation
capability across every network/signing boundary.

Cast reports carry only the explicitly disclosed cast/reason fields, reporter,
timestamp and stable operation ID. They do not carry the old Ed448 signature or
messaging key material. The form retains an unchanged draft after a lost reply;
editing its content creates a new ID. The adapter requires `status: success` and
the original ID in the response. Apex requires `status: ok`; this acknowledges the
pending claim, while the background chain verifier decides activation.
An HTTP success with an unexpected body does not finish a saved payment. Report drafts are scoped to
the open form and are not a persistent background outbox. Live payment/report
testing, AppStore runtime hosting and rendered/device acceptance remain separate.

Before signing a new Apex payment, the adapter reads
`GET /v2/apex/subscriptions/<verified product address>` with current device proof.
The exact envelope contains `subscription`, either the owned record or explicit
JSON null. A 404, malformed envelope, foreign address or unavailable service is an
error, never evidence of absence. Reads do not pin a new account's product namespace.
Pending or unverified membership prevents another payment; a saved confirmed payment
can still retry its original registration. Native gold-ring status requires an active
version-2 verification and a bounded thirty-day term. Pending status can be refreshed
manually and is polled while the app is in the foreground.

## Quorum application account setup

`CoppiceSetup` is Quorum application code, not part of the reusable SDK. It uses
a deployment-scoped Records registry for a separate `setup` key containing the
protected recovery phrase, original external credential and onboarding/profile
progress (at most 512 KiB). The existing `active` key retains only public device
selection. The account SDK itself still stores no seed/root private key. Setup
never contains device credentials, ratchets, sender snapshots or owner logs.
Writes compare exact previous bytes and use the registry's current witnessed
revision; lost receipts require reconciliation, never replacement storage.

Passive startup only reopens local handles. Explicit creation authenticates first;
retained database fragments or witnesses force an existing-store open. Creation,
backup confirmation, enrollment/product identity, external wallet installation
and finished progress are independently durable. A failed enrollment or immutable
identity publication reuses the same device and publication. Recovery on a new
installation derives the same root while creating fresh device credentials.

Private-key migrations keep the old wallet/QNS key and generate a new account
phrase that must be backed up. Phrase-only recovery of that root cannot regenerate
the old external key. The application refuses a substitute wallet and accepts an
explicit original credential only if it derives the verified product address.
The returned wallet material is scoped to the active account/installation and
reset fence; it exposes credentials only to a protected-store callback. External
wallet derivation remains compatible with the source mobile app.

Both native entry flows now use this coordinator and the existing onboarding
components. Release trust comes only from the bundled protocol-2 configuration;
missing configuration preserves local data and refuses enrollment. This does not
activate production. Live messaging/Space presentation, other identity/product
consumers, explicit replacement-device recovery UI, trusted peer/bootstrap routes,
frozen imports and full device/OS lifecycle qualification remain unfinished.

## Quorum application profiles

The app-owned `CoppiceProfile` uses the same witnessed registry for a separate
`profile` record, bound to the account root. It accepts only bounded presentation
fields, visibility, timestamp and public linked-account metadata; protocol state
and external credentials are rejected. Missing profiles seed from the protected
onboarding record. Reads stay local, edits compare exact saved bytes, and a lost
commit acknowledgement is reconciled by reopening the existing store.

The existing profile editor uses these capabilities without an old messaging lease.
It persists first, then attempts explicit public disclosure. A failed publication
leaves the local edit and warning intact. Editor reloads reread the witnessed store,
including uncertain commits, and concurrent loads share their result. Publication requires saved public visibility
and fields matching the current local snapshot. Current Coppice device proofs bind
exact HTTP bodies. A primary QNS name includes `qns: {public_key: <hex>}`; that
resolution key must derive the verified product address and be the current QNS
resolution key. Root accounts use the seed-derived Coppice root public key; an
immutable alias uses the public key from its verified continuity receipt. The
root key is 897-byte padded-Falcon-512; aliases remain 57-byte Ed448. QNS needs
the [compatibility patch](../../quorum-api/coppice/qns-compat/README.md) in the same
production cutover. No
external wallet signature or secret is needed to select a delegated name or
retain a primary name after phrase-only recovery. External wallet credentials
still control QNS ownership scans, visibility changes, transfers and listings.
Farcaster linking retains
its custody signature and omits the old Quorum Ed448 link signature. Deletion uses
a later persisted timestamp. These best-effort profile requests are not the durable
message-send outbox: retry by saving again supplies a fresh timestamp within the
backend's acceptance window. The backend can reject a repeated publication timestamp.

Space/DM profile announcements, synchronized settings, background profile loading,
frozen imports and remaining product consumers remain application integration work. These Quorum
schemas do not change the reusable SDK's generic Records or account contracts.

## Open an endpoint

The configuration has these fields:

| Field | Meaning |
| --- | --- |
| `version` | `1`. |
| `path` | Absolute SQLite file path in a canonical, private directory. Parent directory permissions must exclude group/other access on Unix. Symlink databases and parent aliases are rejected. |
| `namespace` | Stable protected-key namespace, 1–128 ASCII letters/digits/`.`/`_`/`-`. Use a different namespace and path for each independently enrolled device/group. |
| `mode` | Fresh: `{"kind":"create","bootstrap":"HEX","audience":...}`. Reopen: `{"kind":"existing"}`. |
| `server` | Independently pinned, nonzero 32-byte delivery server ID. |
| `owner_contact` | Public contact encoded by `GovernanceContact::to_public_bytes`; checked against the bootstrap's independently authenticated owner anchor. Persisted authenticated owner succession takes precedence on reopen. |
| `sync_before_send` | Optional boolean. Managed groups default to `true`, which requires a fresh governance response before a new send. Set `false` explicitly for asynchronous managed-group sends. Other audiences default to `false`. |
| `local_owner` | Optional process-local owner handle. Rust verifies its role, group, anchor and route, then sends sealed RPC internally. Swift/Kotlin `CoppiceOwner.openEndpoint` adds this field. Never persist a handle ID. |

Create accepts private `GroupConfig::to_secret_bytes()` bootstrap material, obtained
over an independently authenticated encrypted enrollment channel. It never accepts a
sender snapshot. Use supported limits (message size at most 1 MiB, mobile cohort at
most 128); a failed partial creation is not permission to recreate missing witnesses.
Existing mode requires the original database, protected endpoint metadata and keys.
Missing keys/data or rollback are errors, never automatic fresh enrollment. Creation
rejects an existing database or previously enrolled namespace, even if one is missing.
Keep the exclusive `.coppice-lock` file; never unlink it while a writer may use it.

The endpoint keeps its audience in protected metadata.

- `{"kind":"group"}` uses the member-held owner's membership policy.
- `{"kind":"managed_group","application":"app.id","deployment":"HEX"}` requires an owner-authenticated roster and independent account authorization for every device in it. Fresh sends synchronize with the owner.
- `{"kind":"direct","application":"app.id","deployment":"HEX","accounts":["ROOT_A","ROOT_B"]}` fixes two distinct account roots.
- `{"kind":"account_sync","application":"app.id","deployment":"HEX","account":"ROOT"}` fixes one root.

The chosen peer roots and owner anchor must be authenticated independently of the
delivery service. A self-consistent signature alone does not establish the intended
peer. Restoring a seed authorizes a fresh device; it does not restore this endpoint.

An approved group grant can open an endpoint with `{"kind":"enroll_managed_group","application":"app.id","deployment":"HEX","bootstrap":"HEX"}`. Persist the local endpoint location before opening it. A retry of first enrollment verifies the original bootstrap commitment, resumes interrupted key writes, and keeps any committed member credential. After activation the original device database and protected witnesses are required on every open.

An installation that previously enrolled a generic endpoint can open it with `{"kind":"adopt_managed_group","application":"app.id","deployment":"HEX","group":"HEX","member":"HEX"}`. This binds the original unused member to the managed policy under the existing writer lock. An installed or prepared era, a foreign group or member, and a conflicting account policy each prevent conversion. Later opens enforce the saved policy.

## Commands

An endpoint can read its authenticated local era with `local_membership`. It returns
the checkpoint identifier and complete member list from one protected snapshot.
When a full view is needed, `current_membership` obtains it through the configured
transport. `pending_membership_intent` returns the local proposal's approval ID,
group, author, sequence, target membership, history choice and compaction flag.
The application can compare these fields with the user's saved decision on restart.
To withdraw a staged proposal, first reconcile the owner decision and the current
membership, then pass its exact `approval_id` to `abandon_membership_intent`.
A different pending proposal causes a conflict. Repeating the operation after
the pending proposal is gone succeeds.

| `op` | Input and result |
| --- | --- |
| `status` | Version, group, verified member ID, current era, immutable audience and public `reopen` configuration. The latter contains existing mode, the pinned server, authenticated owner contact and `sync_before_send`; it contains no bootstrap secret or sender state. Accepted owner succession takes precedence over the initial contact. |
| `join_request` | Returns a private `offer` for authenticated enrollment. |
| `enrollment_target` | Independently verified `group`, this endpoint's `member`, current `owner_route`, `method:"POST"` and domain-separated proof `target`. |
| `enrollment_exchange` | Account-device `proof` and exact signed private JSON `request` as hex bytes → validated private JSON `response` as hex bytes. Only this endpoint's member may be addressed. Rust seals the operation over the existing owner route; no new handle is allocated. See the mailbox contract below. |
| `publication_task` | Private owner-authenticated task JSON as hex `bytes` → validated `task`, cohort `members` and `required` offer holders. Checks the protected endpoint's group and publisher identity. This is inspection, not assignment authentication or setup approval. |
| `observe_account` | Verify and persist an account statement in its application and deployment, enforcing its protected revision pin. Fixed audiences also require the chosen root. |
| `account_status` | Read a root’s protected revision and canonical digest. An unseen root in a managed group or an unobserved fixed root returns null. Missing or corrupt protected storage raises an error. |
| `account_pins` | Read a bounded page of the owner-managed endpoint’s witnessed account pins, including roots that left the group. |
| `plan_inventory` | `members` → one private `plan` plus its `publishers`. Persist/distribute this exact plan; do not generate a different one per publisher. |
| `inventory_required_offers` | Exact private `plan`, `publisher`, `producer` → the required `members`. Lease only these members’ fresh offers; leasing unused offers strands their one-use keys. |
| `provision_inventory` | `plan`, fresh `offers`, `producer`, `tickets` (1–32) → private recipient `deliveries` plus report. Each delivery has `recipient`, raw retrieval `request`, stable private queue `id` and opaque `private_item` for local mailbox forwarding. Each publisher participates for each producer. |
| `resume_inventory` | Resume the already prepared immutable ceremony after an interruption. |
| `provision_inventory_once` | Stable `operation` ID, shared `plan`, exact required leased `offers`, `producer`, `tickets` (1–32) → protected `operation` and report. Preparation records the job identity with its pool material; changed recipes or offers conflict. |
| `inventory_operation` | `operation`, expected `plan`, `producer`, `tickets` → matching protected operation or null. Query before leasing offers or adopting a saved receipt; a different recipe conflicts. This performs no I/O or key generation. |
| `resume_inventory_operation` | Existing `operation` → its original setup/authorization/publication progress. A completed job flushes its original outbox without another owner approval. It never adopts an unrelated pending setup. |
| `pending_inventory_operations` | `after` operation ID or null, `limit` (1–16) → ordered `operations` still needing approval, publication or forwarding. Start another scan at null after changes; pages are not snapshots. |
| `acknowledge_inventory_operation` | Existing `operation` → empty success, only after its ciphertext is fully uploaded and the trusted host has durably queued every returned private delivery. Retains a permanent tombstone; exact retries cannot generate replacement pools. |
| `retire_inventory_operation` | Authenticated original `task` JSON as hex bytes and exact leased `offer` bytes or null → `id`, `retired:true`. Checks protected group/member and atomically retires this job and receiving key. Only invoke for an owner-authenticated cancellation. Retries must retain the identical task and offer. |
| `accept_inventory` | Private `requests` array → bounded import/readiness report. The report alone does not confirm an exact private queue item; use `accept_enrollment` for delivery acknowledgments. |
| `accept_enrollment` | One opaque delivery's `private_item` as hex `bytes` → exact queue `id`, Boolean `accepted`, and `report`. True requires a durable authenticated import receipt; false leaves the item queued. Retrying a committed import skips fetching and flushes the saved readiness outbox. Publisher-work items are refused. |
| `enrollment_received` | The same private delivery `bytes` → queue `id` and Boolean `accepted`, checked against witnessed endpoint state without network I/O. Foreign recipients/capabilities and publisher-work items are refused. |
| `change_members` | `members`, `policy` → authorized era transition/report. Policy is `{"kind":"none"}`, `{"kind":"all_retained"}`, or `{"kind":"window","eras":N}` with positive N. |
| `resume_change` | Finish a prepared membership change. |
| `current_membership` | Authenticated members and synchronization report. |
| `observed_membership` | Reads the relay’s published certificate, verifies it and obtains the keys and roster for the highest observed checkpoint. Returns `checkpoint`, sorted `members` and `report`. A missing dependency defers new sends. |
| `send` | Positive `sequence`, immutable `bytes`, and account/device `authorization` for fixed-account DMs or managed groups → operation receipt plus separate upload result. |
| `stage_attachment` | Supply a positive send `sequence`, stable `reference` (1–128 UTF-8 bytes), application `bytes` in hex and an `attachment` object with `name`, `media_type` and standard base64 `data`. The SDK prepares up to 2 MiB offline and returns private message `bytes`. Repeating the same proposal and input returns identical bytes. |
| `staged_attachment` | Look up the protected `reference` and message `bytes` for a sequence under `staged`. A free sequence returns null. Use this to recover an interruption between staging and the host draft transaction. |
| `read_staged_attachment` | Supply the sequence, reference and exact message bytes to preview a pending file on this installation. |
| `publish_attachment` | Supply the sequence, reference and exact message bytes to publish the saved encrypted chunks and manifest. Retry after an uncertain acknowledgment. Then use the regular authorized `send` with the same sequence and bytes. |
| `read_attachment` | Supply the authenticated message `bytes`, zero-based `index` and `max_bytes` (1–2,097,152). The result contains the verified file as base64 `data`, its display `name` and `media_type`. |
| `send_operation` | `sequence` and optional expected `bytes` → persisted receipt, or null if absent. When reconciling a draft, always supply its exact bytes: an existing intent with different content conflicts. This read never prepares, uploads or advances counters. Retired sequences are refused. |
| `abandon_send` | Permanently abandon a `sequence` only before ciphertext commitment. |
| `retire_sends` | Inclusive `through` watermark after the host durably resolves every earlier draft, including host-only cancellations with no SDK intent. Pending preparations/uploads refuse retirement. Unused covered sequences are permanently burned; repeating an earlier watermark is idempotent. |
| `tick` | Pass `seconds` from a clock that only goes forward, also across restarts. Keys kept for messages that never arrived are deleted after 30 minutes. Keys from before the first `tick` count as kept since 0. An earlier time than before is refused. |
| `sync`, `poll`, `retry`, `flush`, `refresh_keys` | Bounded driver work/report. Schedule more work when reported; every network callback has a host deadline. |
| `retained_eras`, `forget_era` | List past eras, oldest first, with the `limit`, and permanently abandon one by `era` ID. At the limit neither entering nor creating another era is possible, so poll until `mailbox_more` is false and then forget the oldest one in time. |
| `skip_missing` | Give up on messages that never arrived, so that later ones from the same senders can be read → report. A sender may be at most 256 missing messages ahead; anything later waits, and nothing else ends that wait if a replica deleted the missing ones. Call it when all replicas answered and none had more, or when a poll fails with `limit`. It never contacts the owner. |
| `receive` | Opaque network `bytes` → verified engine processing/report. |
| `messages` | Durable `after` cursor and `limit` (1–32) → verified messages and next `after`. Pages contain at most 2 MiB of plaintext. Newly saved rows include a verified `era_sequence` and `retained` flag. Linked historical rows also carry `original_id`, the authenticated live ciphertext ID. |
| `live_message` | Message `id` (32-byte hex) → `message`, with the same fields as a paged row, or `null`. Returns a verified row committed in the local live conversation. History-grant rows and unanchored writes are excluded. |
| `grant_history` | Private `recipient` offer, `first_era`, `last_era`, plus fixed-audience `authorization` when required → private random retrieval `request` and publication report. Forward the request privately to that recipient. |
| `accept_history`, `read_history` | Import an existing inline grant or read its granted `first_era`/`last_era` range. |
| `grant_paged_history` | Supply a positive endpoint-local `sequence`, the exact private `recipient` offer, inclusive `first_era` and `last_era`, and current `authorization` for account-bound groups. A source-vault job can return `preparing:true` plus its stable `grant`, optional progress and report. Invoke the same command to continue. The settled reply provides `object`, `issuer`, both era bounds and the private `request` after durable upload. |
| `accept_paged_history` | Supply the exact six invitation fields `grant`, `object`, `issuer`, `first_era`, `last_era` and `request`. Returns `import` progress or `null` if the relay lacks the root. A valid root advances the single-use history ticket and commits an import receipt in the same transaction. |
| `paged_history_imports`, `read_paged_history` | List saved progress or advance the given `grant` through at most one encrypted leaf, within the driver's operation and byte budgets. Progress reports `grant`, `read`, `total` and `complete`. Recover verified historical rows through `messages`. |
| `forget_paged_history` | Drop the import capability for `grant`, including its retry receipt. Previously stored plaintext remains accessible in the local history. |
| `stage_history_supplement`, `publish_history_supplement` | A managed source-archive endpoint can stage and publish private attachment data using its history-export sequence, page `0` or `1`, and immutable reference. A repeat publishes the same ciphertext. Read the capability using `read_attachment`. The application authenticates the capability and binds it to the recipient and grant before forwarding. |
| `retire_paged_history_exports` | Permanently retire application export sequences through `through` once the host durably settles their forwarding. This also retires their local supplement staging. Unconfirmed uploads conflict unless the host explicitly supplies `abandon:true` to discard those pending records. |
| `history_policy` | Read the installed signed era's history policy. Before the first era, `policy` is null. |
| `past_history_window` | Read the signed policy's inclusive `first_era` and `last_era` for eras before the current one. The `range` is null when the policy authorizes no earlier era. Individual source records still have to qualify for export. |
| `archive_source` | Run one bounded source-archive handoff. Optional `collect:true` starts or resumes local collection. An open vault reports `enabled:true`, `moved`, `remaining` and `stored`. |

Attachment staging uses a companion file beside the endpoint named `<endpoint-file>.attachments.sqlite`. Providers must allow `<namespace>.attachments/anchor` and `<namespace>.attachments/messages` for that endpoint. Hold the same endpoint lifecycle and reset fences for these protected records. Keep the returned message bytes private. Only the final encrypted message conveys the file capability to members. After the containing send is resolved and recorded in the host, `retire_sends` also prunes staged objects through its watermark. The complete JSON command must fit the ABI’s 4 MiB input limit, including the encoded application body and attachment. The engine also exposes streaming content jobs.

Roster/offer/request arrays are bounded to 128. Reports contain event descriptors,
I/O counts, unavailable dependency count and mailbox continuation, not plaintext.
Read committed plaintext from `messages`, including after a crash or lost report.
Its `sender` is an authenticated **Coppice member ID**, not yet an application account
claim. The host must verify the member/account binding before displaying an author.
Each message row includes its own durable `cursor`; the page `after` equals the last returned cursor (or the input cursor for an empty page). Persist each UI projection and its cursor together in encrypted application storage.

### Explicit paged history

Obtain separate user or application consent for the exact recipient and inclusive era range. Use a fresh single-use history ticket from the recipient's current `join_request`. For account-bound groups, verify the selected account/device and its proof over that exact offer. Persist the sequence, authenticated offer and approved range before calling `grant_paged_history`. A committed operation retries its saved ciphertext after restart, and any change to the offer or era range conflicts. Every call checks current authorization and the observed membership before an upload. Regular send, polling and flush work holds pending checked grants for their own authorized retry. A grant can contain only archive capabilities retained with a compatible policy in the relevant eras.

Forward the exact invitation fields on a private authenticated route scoped to the chosen device. The host verifies the issuer's application identity and the conversation before handing the invitation to the endpoint. The endpoint checks the encrypted root, member proof, signed range and single-use ticket. Checked roots use an encryption domain that requires the explicit invitation path. Exact import retries return saved progress after ticket rotation. Download pages separately when the user requests history. A page cursor and its authenticated plaintext commit together. Historical rows have `historical:true`, and their member IDs require original author attribution before display. Enrollment, sending and live projection proceed independently of the grant.

If the original signed message includes a group device binding and its account statement, call `GroupDeviceBinding::verify_content_author` with the pinned application and deployment, the conversation group, and the authenticated sender from that same historic SDK row. This verifies account attribution for the archived content. Current enrollment and send authority still use their own offer and roster checks.

New retained segments carry an encrypted recipe for reconstructing the original live record. It contains the encrypted sender envelope, the one-message body key and the original sender's signature over the segment and exact live ID. The live record commits to the body key and authenticated header. The reader checks that commitment, reconstructs the record, and authenticates its ID before returning `original_id`. The archive row keeps its own segment ID. Older segments carry only that segment ID.

An endpoint can set `source_archive:true` in its open configuration. Once a retaining policy is installed or locally proposed, the endpoint creates or reopens a separate witnessed vault. Permit only `<namespace>.history-source/anchor` and `<namespace>.history-source/messages` in addition to the ordinary endpoint keys. Keep the `<endpoint-file>.history-source.sqlite` root database, the `<endpoint-file>.history-objects.sqlite` encrypted object store, and their sidecars in the endpoint's protected directory. A bound vault must reopen with the endpoint. Its missing or rolled-back root cannot be replaced with an empty vault. Ordinary sends and receives hand off bounded batches of source capabilities and service local ciphertext collection. The object quota is 512 MiB, and the source index supports up to 100,000 records subject to that quota.

Without a bound vault, the native commands use the inline source-capability store. With a vault, the host saves the same sequence and approval and repeats the bounded command until the private invitation is available. Each step checks current membership and authorization before it publishes a page or root. Each endpoint keeps up to 16 outgoing exports and 16 imported cursors. Retire settled outgoing sequences and forget consumed imports as the application no longer needs their capabilities. Sequence retirement and local forgetting cannot recall previously forwarded data.

Publisher operation results contain `id`, `completed`, `forwarded`, `cancelled`,
`upload_pending` and exact private `deliveries`. A prepared job has
`completed:false`; awaiting independent owner approval is not permission to
replace its plan or offers. Once completed, its ciphertext and delivery receipt
commit together. An upload error may occur after that commit: enumerate unfinished
operations, match the saved recipe and resume the same ID. Forward deliveries only
after `completed:true` and `upload_pending:false`. Keep their exact `private_item`
bytes through partial forwarding and lost replies, then acknowledge the operation
after all destinations have been durably queued. Recipient import/acknowledgment
remains a separate operation. A cancelled operation reports `cancelled:true`,
`completed:false`, `forwarded:false`, no pending uploads and no private deliveries.
It is omitted from pending scans and cannot resume, prepare or acknowledge again.
The flags describe the terminal job, not erasure of previously imported material.

The publisher journal lives in the endpoint's existing encrypted, witnessed
snapshot. It retains up to 1024 job IDs within a 4 MiB extension budget, including
forwarded tombstones, with no automatic eviction. Private delivery copies survive
older bulk enrollment acknowledgments until explicit job acknowledgment. Seeds and
account synchronization never restore this journal. The private mailbox below
authenticates owner-assigned jobs and leases exactly their required offers under
the same stable operation ID. The owner coordinator atomically persists the shared
cohort plan and every job ID, then advances only after each job's exact recipient
acknowledgments. Explicit cohort cancellation retires publisher work and leased
receiving keys. Automatic lifecycle scheduling remains application integration work.
The retirement journal uses snapshot extension 7 (1024 permanent receipts, no
eviction); publisher extension 6 adds a terminal cancelled phase. Pin all writers
to this implementation; older writers are not a supported downgrade.
Incoming message pages do not contain the sender's own sent plaintext; project that
from the host's durable draft and operation receipt.

For account-bound audiences, `authorization` contains current root `statements` and
`members: [{"binding": GROUP_DEVICE_BINDING, "offer":"EXACT_BOUND_OFFER"}, ...]`.
Bindings are signed by an authorized account device and cover the exact group/offer.
The host must fetch current root statements from its authenticated discovery service
and supply consecutive updates when catching up. Pins reject rollback/forks/skips;
they cannot prove an unseen newer revocation does not exist. The engine checks the
complete encryption-era roster, so owner approval cannot enlarge a two-account DM.
For a managed group, supply exactly one bound offer per roster member and one current statement per represented root. The protected endpoint retains known account revocations when their devices leave the group. A new send or history grant can establish additional pins only for verified members of the installed era. Use `account_pins` with a `limit` between 1 and 128 to reconcile the private pin inventory. Pass the returned `revision` and `next` as the next request’s `revision` and `after`. The endpoint’s private companion database uses the suffix `.account-pins.sqlite` and two protected key names under `<namespace>.account-pins/` called `anchor` and `messages`.
The same check gates new history grants. No raw encrypt, audience mutation or live
state export operation is exposed.

Each fixed root gets a protected empty pin record during endpoint creation, before
its first observation. `account_status` reads that record directly; null means the
reserved slot has not observed a statement. After observation, it reports the
persisted revision/digest, including after an uncertain write. Missing/corrupt slots
refuse reads, observations and reopen. Never initialize a missing slot in an existing
endpoint or substitute an application cache: that would forget revocation history.

Persist the draft bytes and monotonically allocated sequence before `send`. After
any ambiguous result, retry exactly the same sequence/bytes. Once ciphertext is
prepared, retries use it without requiring a new audience discovery or re-encryption.
Changing the body returns `conflict`. `upload_ok` and `upload_error` are separate
from the durable receipt; inspect `operation.upload_pending` even after a successful
bounded flush. Server acknowledgment is not a recipient/read receipt. A
`storage_uncertain` error requires recovery of the same operation, not a new sequence.

## Witnessed application records

`coppice_mobile_records_open` / `CoppiceRecords.open` exposes the Rust
`records::Records` store for private coordination data: conversation descriptors,
approval intents and exact pending draft bytes. It uses the engine's encrypted
SQLite store with an independent protected witness; it is not an attachment or
bulk-history database. There are no application schemas or network callbacks.

Open with `version: 1`, a private canonical `path`, a unique `namespace`, an
independently authenticated nonzero 32-byte `context` and
`mode: {"kind":"create"}` or `{"kind":"existing"}`. Creation reserves
`namespace/records-v1` before creating the database; the witness and message key
use that namespace too. Reopen requires the original reservation, database, keys
and context. Every command rechecks the reservation. Interrupted creation, a
missing reservation/key, or stale database restoration is an error, never license
to recreate the namespace. Seed recovery cannot recover this store.

| `op` | Input and result |
| --- | --- |
| `status` | `kind: "records"`, `context`, current `revision` and record `count`. |
| `read` | `key` → current `revision`, the same `key`, and hex `value` or null if absent. Empty bytes are a value, not deletion. |
| `scan` | `prefix`, optional exclusive `after` key, optional expected `revision`, and `limit` (1–128) → `revision`, ordered `records: [{key,value}]`, and `next` or null. Continuation requires the returned revision; a changed store conflicts. Each page contains at most 2 MiB of values. |
| `apply` | Expected global `revision` and `changes` → committed new `revision`. Each change is explicitly `{"kind":"put","key":"...","value":"HEX"}` or `{"kind":"delete","key":"..."}`. The complete transaction validates and commits atomically. |

Keys are application-generated ASCII identifiers, 1–256 bytes, using letters,
digits or `._-/:`. Limits are 4,096 live records, 1 MiB per value, a 16 MiB complete
snapshot and 128 unique changes per transaction. The 4 MiB native command bound
also applies after hexadecimal encoding. Capacity errors never evict records.
Use an explicit retention policy. A lost commit reply requires rereading the same
stable record IDs and revision; do not allocate a replacement send. These handles
share the SDK worker/queue limits and require explicit close.

## Member-held owner hosting

Use `coppice_mobile_owner_open`, or `CoppiceOwner.open`. Configuration is
`{"version":1,"path":"ABSOLUTE_FILE","namespace":"owner.name","mode":{"kind":"create"}}`;
reopen with `{"kind":"existing"}`. Use a separate database and namespace from every
client. Creation generates one owner and one group using the engine's default
limits. Status returns `version`, `kind:"owner"`, `group`, `owner_public_key`,
`owner_contact`, `route`, `approval_mode` and `enrollment_enabled`; these are public metadata. The signed contact may have
different bytes after reopening, while its key and route remain stable.

Set `approval_mode:"journal"` to require both the host callback and the SDK's
independently witnessed `StoredApprovals` journal. The default `"external"` mode
is for clients implementing their own independent protected consent policy.
Protected owner metadata pins this choice: reopening cannot switch modes. Older
or incomplete owner metadata is refused, without an implicit upgrade, recreation
or callback-only fallback. Quorum's managed native owners always select journal
mode and reject caller-supplied overrides.

| Owner `op` | Input and result |
| --- | --- |
| `status` | Public metadata described above. |
| `group_setup` | Private `bootstrap` for the owner's fresh endpoint, plus `delivery` encoded with `DeliveryConfig::to_service_bytes` for service provisioning. This is not live sender state. Use recipient-bound invites for other devices. |
| `handle` | Sealed RPC `bytes` → sealed response `bytes`. An external host supplies the bounded listener/forwarding route. |
| `issue_bootstrap` | Public recipient `request`, positive absolute `expires` → recipient-encrypted `invite`, after independent policy approval. |
| `pending_approvals` | Journal mode only: optional exclusive `after` approval ID and `limit` 1–16 → private typed `intents` and optional `next` cursor. Pages also obey a total byte bound. Restart enumeration to discover newly queued IDs preceding a cursor. |
| `decide_approval` | Journal mode only: exact `approval_id`, Boolean `allow`, and future absolute Unix-second `expires` when allowing. Denial forbids an expiry. Optional `pending_only:true` atomically requires the captured intent to remain pending; the generic default permits independently verified preapprovals and explicit reversal of a rejection. |
| `revoke_approval` | Journal mode only: exact `approval_id` → revoke its permit. A subsequent requester retry may queue that intent again. |
| `tick_approvals` | Journal mode only: no input fields beyond `op` → advance trusted local time and remove expired permits. |
| `enrollment` | Optional mailbox only: local trusted `command` with an `action` from the mailbox table below. These operations are never exposed by sealed RPC. |

An approval callback is mandatory. C returns 1 to allow, 0 to deny, any other value
to fail closed; Swift/Kotlin return false or throw on refusal/unavailability. It
runs synchronously on the owner worker. Authenticate device/account bindings and
record consent independently **before** starting an operation; the callback checks
that protected decision without waiting for UI. In journal mode a callback may
instead enforce scope/availability while the separate journal supplies exact
consent. Callback denial or failure never queues or grants an operation. Callback
success alone cannot authorize it. Approval JSON has `version:1`, a `kind`, the
owner's `group`, `approval_mode` and an exact `approval_id`:

- `inventory`: `commitment`, `publisher`, complete `members` and `producers`,
  `scopes` containing producer/holders/purpose/ticket count, and the exact private
  setup `request`. These fields are untrusted proposals; engine cryptographic
  validation follows approval. A recognized signer alone does not authorize them.
- `membership`: reviewed `checkpoint`, `sequence`, `author`, full `members`,
  `policy`, `directory_capacity`, `compaction`, and the exact private proposal.
- `bootstrap`: independently authenticated recipient request commitment `recipient`
  and absolute `expires`. This permits setup only, not membership or history.

`approval_id` is the engine's domain-separated approval commitment, not an
inventory commitment or membership checkpoint ID. Missing permission captures
the complete private intent and refuses the request. Read it through the local
pending API, independently verify identity and product policy, save a decision,
then resume the original immutable endpoint operation. Permits apply only to
exact retries. Rejection is durable and suppresses requeueing; peer retries
cannot reverse it. Local decision commands are not part of sealed governance RPC.

The SDK reads the host wall clock before every journal authorization and decision;
it never accepts a clock supplied by a peer or command. The journal witnesses the last
time, also across reopen. A step back of up to a minute is ignored; a larger one, such as
a corrected clock, revokes all permits, so approve again. Expiry therefore does not
depend on the application remembering to tick. This is local device time, not a
network freshness guarantee. An already issued certificate is not revoked by
revoking its approval; subsequent device removal requires a new membership era.

The journal has its own encrypted SQLite file, exclusive lease and protected
witnesses: `<owner filename>.approvals.sqlite`, namespace `<owner namespace>.approvals`,
and key names `approvals-v1`, `anchor`, `messages` under that namespace. Keep these
beside the owner's device-local protected files and include them in reset fencing.
Missing metadata/witnesses, stale database restoration and interrupted creation
fail closed. A grant with a lost commit receipt may already be saved: inspect the
pending queue and resume the exact original request rather than inventing a new
operation. `pending_only` deliberately refuses a second decision once that first
commit removed the pending intent.

The binding refuses foreign groups, owner replacement, more than 128 members or
producers, more than 512 receiving scopes, unsupported purposes, more than 128
holders, or ticket counts outside 1–32. Membership directory capacity is capped at
128. The request/reply JSON limits still apply; hexadecimal encoding leaves less
than 2 MiB for an external sealed `handle` request. These are bounded mobile
ceremonies, not a production-scale qualification.

For a co-located client, use `CoppiceOwner.openEndpoint`; do not reenter `handle`
from a transport callback. Internal routing is one-way from client worker to owner
worker, and all public callback reentry remains prohibited. Close clients before
their owner when retiring both. After owner close, its clients cannot do new owner
RPC; reopen them with the replacement process-local handle. Their retained owner
reference counts against the shared handle limit until they close. Existing
owner-offline send behavior still follows `sync_before_send` and verified inventory.

Creation reserves the namespace before generating keys or exposing metadata.
Interrupted creation with an incomplete reservation fails closed. It may require
a fresh namespace for a never-exposed new group; it is not recovery of the prior
group. Reopening requires the original witnessed database, protected metadata and
RPC key. Missing or stale state is refused. No signing-log export, adoption,
handoff or seed-recovery command is exposed. Loss of the current owner is final.
Quorum's native fixed-account reviewer requires fresh root proofs, saved private
enrollment, the complete eligible membership, explicit history/directory policy
and a selected approval lifetime of at most 300 seconds. Inventory approval checks
publisher, producers, holders and a selected ticket bound. Its captured review is
scoped to the owned local conversation and becomes unusable when that lifetime
closes. Space admission, authenticated bootstrap/enrollment transport, review UI
and background owner availability remain separate application work. Provisioning
must obtain fresh one-use offers for every inventory ceremony; the retained account
binding is identity evidence, not a reusable receiving key.

## Account-authenticated private enrollment mailbox

The reusable Rust `enrollment::EnrollmentMailbox` and optional native binding use
the existing `SealedAuthorityTransport`. The relay receives the same opaque owner
RPC envelope, with no account header, offer, queue identity or roster attached.
`OwnerGovernance::handle_with` dispatches this distinct private protocol after
decryption and seals its response with the existing engine implementation.
Ordinary governance and its approval policy remain separate. The default `handle`
does not expose the mailbox. No new encryption construction is introduced.

Sealing authenticates the owner, not the caller. Each mailbox operation additionally
requires a current account-device `RequestProof` over `POST`,
`/coppice/private-enrollment/1/<group hex>/<owner route hex>` and the exact JSON body.
The application/deployment and current root revision are bound by that proof.
The owner accepts only independently refreshed, locally pinned root statements
and previously admitted device/member bindings. The same account's other device
cannot read or acknowledge a device's queue. Once a revocation is pinned, that
device is refused for remote operations, local offer claims and local deliveries.
Discovery freshness is bounded below; it does not promise knowledge of a root
revision that the owner has not yet discovered.

At native owner creation, optionally supply:

```json
{"enrollment":{"application":"app.id","deployment":"HEX","accounts":["SORTED_ROOT_A","SORTED_ROOT_B"]}}
```

The native binding accepts one or two distinct, sorted, nonzero roots; the Rust
service supports up to 128 fixed roots. This is for account synchronization and
fixed two-account DMs, not dynamic Space admission. Group and owner route come
from the created owner, never from this configuration. Protected owner metadata
version 3 pins whether a mailbox exists and its complete configuration. Reopen
with exactly the same configuration; removing, adding or substituting it is
refused. Older/incomplete owner metadata is refused without migration or recovery.

Only trusted local code can invoke these owner commands:

| `enrollment.command.action` | Input and effect |
| --- | --- |
| `status` | Exact local mailbox `application`, `deployment`, `group`, `owner_route` and sorted `accounts`, after checking its protected marker, authorization state and queue. This is a local command, never a remote discovery endpoint. |
| `account_status` | Allowed `account` → protected `pin` with `revision`, canonical `digest` and `fresh_until`, or null before its first observation. Missing authorization state never appears as an unobserved root. |
| `observe` | Current root `statement` from independent authenticated discovery and absolute Unix-second `fresh_until`. Verify the intended peer before first observation. Later updates must be identical or consecutive. |
| `observe_chain` | 1–128 consecutive `statements` → atomically pin only the final statement. Set `fresh_until` only when that final head was independently confirmed current. Use null/absent freshness for partial catch-up: access remains blocked, including after restart, until current discovery is confirmed. Overlap with the protected pin makes exact retries safe after an uncertain commit. |
| `admit` | Explicitly reviewed device `binding` and exact private `offer` as hex. Verify account identity and enrollment consent before calling. Checks the current root/device, signed offer and group. It permanently binds one account device to one member; it does not grant Coppice membership or history. |
| `claim` | Admitted `member` and stable nonzero `work` ID → private `offer` as hex. Atomically leases one fresh offer to that work. An uncertain result must retry the same pair. |
| `deliver` | Typed `PrivateEnrollment::to_private_bytes()` as hex `bytes`. Durably queues exact work/delivery to its current admitted recipient. The recipient still validates and processes it with Coppice. |
| `schedule_publication` | Caller-persisted `operation`, exact private `plan`, explicitly reviewed `members`, `publisher`, `producer`, `tickets` (1–32) → `task` and `forwarded`. The full plan must exactly match the selection and every member must be currently admitted. Persisted assignment precedes all leases. A changed recipe or second unfinished job conflicts; this does not grant setup approval. |
| `publication_status` | `operation` → `publication:{task,forwarded}` or null, including completed tombstones. Reconcile an uncertain assignment using this protected state. |
| `publication_tasks` | `after` ID or null, `limit` (1–16) → ordered unfinished `tasks` for the trusted local coordinator. Remote scans are restricted to the authenticated publisher. |
| `begin_cohort` | Caller-persisted `operation`, explicitly reviewed `members` and `tickets` (1–32) → protected cohort progress. Atomically creates one shared plan and every publisher/producer job ID before issuing work. Retry the same ID, members and tickets; changed selections conflict. |
| `cohort_status` | `operation` → `cohort:PROGRESS` or null, including completed plans. Local recovery remains readable after device revocation; reading does not authorize progress. |
| `pending_cohorts` | Optional exclusive `after` ID and `limit` (1–16) → ordered unfinished `cohorts`. Pages are not snapshots. |
| `advance_cohort` | `operation` → progress. Rechecks every selected device, resumes any already-captured output, and issues at most one next job after exact queued deliveries have been acknowledged. Supplies no setup or membership approval. |
| `cancel_cohort` | `operation` → permanently cancelled progress. Trusted local owner decision, available with selected devices revoked or offline. Retries resume exact queue cleanup; a completed cohort cannot be cancelled. |

Cohort progress contains `id`, private `plan`, sorted `members`, `tickets`, `total`,
`completed`, `cancelled`, `current:TASK|null` and sorted `waiting` recipient IDs. `waiting` is
populated only after forwarding; an empty list alone does not mean completion.
Completion is `completed == total`. Before the first advance, `current` is null.
All producers and publishers come from the same saved plan, in sorted producer
order then sorted publisher order. Never generate a replacement plan after an
uncertain result. `cohort_status` and `pending_cohorts` recover the original private
plan and IDs from protected local storage, not from a seed or another device.

Only one unfinished cohort can run. Its entire job allocation counts toward the
shared 1024-job limit before any assignment. New standalone publication/offer claims
are refused while it is active. Known offer-lease and queue-record capacity is
checked before recording the cohort, including previously retained records and
already available unleased offers. This preflight does not reserve queue space
against other activity or guarantee the later snapshot byte bound. A 128-member
selection limit is not a claim that a full cohort of that size fits these quotas.

After forwarding, the owner requires every exact queue ID to exist in the witnessed
accepted set and to have been acknowledged. Missing queue identities are errors,
not acknowledgments. Recipients must use their exact durable import receipts before
acknowledging. The owner observes authenticated recipient assertions, not independent
proof of their hardware storage. Already captured output can finish forwarding when
the publisher is offline, provided the complete selected roster remains authorized.
Membership/history approval is still required after inventory completion.

Cancellation commits an owner tombstone before discarding any captured queued
deliveries. Interrupted cleanup is resumed by the original cancellation, a new
cohort request, or the next authenticated mailbox request. New cohorts require
completed queue cleanup and a newly reviewed selection, fresh plan and fresh job
IDs. Completed prefix jobs remain valid for late exact retries. Cancelled current
jobs and all unissued reserved IDs stay retired; neither their old plan nor their
leases can be recycled. Pending cohorts omit cancelled plans; status preserves them.
Queue cancellation is distinct from recipient acknowledgment. Existing successful
acknowledgments remain true, while discarded pending IDs can never count as imports.
Previously imported material and issued setup/membership certificates remain real.
Cancellation does not revoke certificates or approve/remove conversation members.
Independent pending approval intents remain separately reviewable/rejectable.

The binding obtains time from the local host clock, never a command/peer field.
`fresh_until` must be after now and at most 300 seconds ahead. Preserve the
original discovery freshness deadline when handing off a result; do not renew a
cached statement's freshness. Missing/expired discovery blocks that account's
operations. The authorization store witnesses its clock high-water mark and
consecutive root pins, so reopen cannot forget revocation or permit clock rewind.
For a revision gap, read the protected pin and fetch/verify the missing chain.
Do not label intermediate history revisions as current with separate `observe`
calls. Batch them atomically, using inactive intermediate batches when more than
128 revisions are needed. A failed or uncertain refresh is not permission to serve
using a host cache; reconcile the protected pin and confirm current discovery.
Root refresh and account proof signing must happen outside SDK callbacks; callback
reentry remains forbidden.

Remote private request bodies have exactly one of these forms:

```json
{"kind":"publish","member":"HEX","offer":"PRIVATE_OFFER_HEX"}
{"kind":"member_record","member":"REQUESTING_MEMBER_HEX","subject":"ENROLLED_MEMBER_HEX"}
{"kind":"pending","member":"HEX","after":null,"limit":16}
{"kind":"acknowledge","member":"HEX","id":"QUEUE_ITEM_HEX"}
{"kind":"publication_tasks","member":"HEX","after":null,"limit":16}
{"kind":"publication_offers","member":"HEX","id":"OPERATION_HEX","after":null,"limit":8}
{"kind":"complete_publication","member":"HEX","id":"OPERATION_HEX","deliveries":["PRIVATE_DELIVERY_HEX"]}
{"kind":"retirements","member":"HEX","after":null,"limit":16}
{"kind":"acknowledge_retirement","member":"HEX","id":"OPERATION_HEX"}
```

Applications that distribute device identity evidence can explicitly select each
participating member with the local owner command `share_member_record`, supplying
the original signed `binding` and its matching `offer` after `admit`. The mailbox
retains that exact offer across later inventory rotations. A signed `member_record`
request returns one original record through the sealed owner channel when both
the requester and the subject have been selected and their devices remain current.
The receiver verifies the binding against its own pinned account statement and
group before using it for sender attribution. Membership and history continue to
require their respective owner decisions.

Sign the exact body with the account worker, then pass the same bytes and proof
to the endpoint's `enrollment_exchange`. Rust checks the endpoint identity, seals
the frame, and validates the response's kind, item IDs, destination, ordering,
cursor and task group against protected endpoint metadata. Private
responses have `kind:"published"`, `kind:"acknowledged"`, or
`kind:"pending",items:[{"id":"HEX","bytes":"PRIVATE_ITEM_HEX"}],next:HEX|null`.
Publication responses are `kind:"publication_tasks",tasks:[TASK]`,
`kind:"publication_offers",task:TASK,offers:[{member:HEX,offer:HEX}],next:HEX|null`,
or `kind:"publication_completed",id:HEX`. A task contains nonzero `id`, `group`,
`publisher`, `producer`, exact private `plan` bytes and `tickets`. Only its assigned
publisher can lease offers or submit completion. Offer pages must be contiguous
in the task's exact required-holder order, with valid signatures and group. Compare
the complete task on every page; never combine offers from changed recipes.
The generic Rust API supplies typed builders, `exchange` and validated response
decoding. Call `MailboxResponse::verify_group` with the independently protected
group before exposing an assignment, and `PublicationTask::verify_endpoint` before
executing it. The native `enrollment_exchange` performs the group check itself.

Retirement responses are `kind:"retirements",retirements:[{task:TASK,
offer:{member:HEX,offer:HEX}|null}],next:HEX|null`, bounded to 16 rows and the frame
byte limit. They expose only this holder's original signed lease. Generic clients
must also call `PublicationTask::verify_member` with their protected group/member.
Process them before polling, publishing offers or resuming jobs. Commit the exact
local retirement before `acknowledge_retirement`; its response is
`kind:"retirement_acknowledged",id:HEX`. Retrying a lost acknowledgment does not
rotate another key. Local retirement clears only the matching prepared setup or
pending publication uploads/deliveries, rotates a still-current leased key, removes
an exact reserved key, and records the task/offer commitment even if preparation
never began. Already consumed keys and live message state stay unchanged. A holder
owing retirement cannot lease new work; other selected holders also wait for it
before leasing its offer. An excluded offline/revoked holder need not acknowledge
for an independently selected replacement cohort to proceed.

`complete_publication` accepts exactly one typed delivery per required holder,
ordered by recipient. Its exact queue-item commitments and private bytes commit
before the first enqueue. Retry after any partial/lost result with the same job
and delivery set, using a fresh proof. Forwarding finishes only after every queue
write succeeds; the owner then retains commitments and removes its pending copies.
An exact completed retry performs no queue writes, even if a recipient later
revokes its device. The requesting publisher must still be currently authorized.
Incomplete forwarding and new offer leases require the entire cohort to remain
authorized. This acknowledgment proves durable forwarding, not recipient import.
Native publishers clear their local job copies only after this exact response.

The owner retains at most 1024 job records within its 8 MiB authorization snapshot,
including completed tombstones, and permits one unfinished assignment at a time.
It never evicts a job to make room. Authorization schemas 1 and 2 reopen with an
empty cohort journal; schema 2 preserves its publication jobs, and schema 1 gains
none. Schema 3 preserves cohorts and gains no cancellations. The next mutation
writes schema version 4. Queue schema `CoppEn02` reads `CoppEn01` with no invented
cancellations. No leases, jobs or authority are reconstructed. All retired IDs,
leases and receipts still consume their bounded quotas; safe scaling/retention
requires further work, not automatic eviction or clearing these journals.

Proof consumption commits before any queue operation. A lost response or storage
error may already have consumed the proof and completed the operation. Retry the
same body with a **fresh proof**, not the old nonce. Published offers, local leases,
deliveries and acknowledgments are independently idempotent. Re-signing an old
offer cannot release its lease. Acknowledgment removes only the queued payload;
its retry tombstone and all offer leases remain. Acknowledge only after the local
client durably processes the item. If inventory approval is pending, resume the
saved inventory operation after consent; do not prepare a replacement ceremony.

New enrollment deliveries use the ciphertext ID in the existing fetch selector
field. Delivery stores already support retrieval by that ID; the private envelope
and cryptographic formats are unchanged. The engine records successful enrollment
imports in its encrypted snapshot, atomically with received inventory, one-use key
erasure and readiness outbox preparation. `accept_enrollment` confirms only this
receipt for the exact recipient, capability, fetch kind and ciphertext ID. Generic
processed events, a successful fetch, unrelated records or legacy lookup aliases
cannot confirm it. Missing dependencies return `accepted:false`; failures leave
the item unacknowledged. After restart, a committed receipt permits retry without
fetching or reimporting consumed keys. Receipts are bounded to 65,536, with no
automatic eviction or reconstruction from seeds or generic replay markers.

Pages contain 1–16 requested items within a 1 MiB private response budget; restart
the scan to discover new items before an earlier cursor. Private offers are at
most 64 KiB. Durable authentication state is bounded to 8 MiB, 128 admitted
members and 4,096 live replay nonces. A two-account DM allows each root to use
up to 2,048 slots across its devices. For other audiences, the per-account limit
is the larger of 256 and the total capacity divided by the number of approved
roots, rounded down. The global limit also applies. A full log refuses new
requests until a slot expires. It retains a nonce through the proof’s inclusive
validity deadline and uses its witnessed clock when pruning. Coordinate polling
and retry backoff with these limits.

The owner uses two extra protected files and exclusive leases:
`<owner filename>.enrollment-auth.sqlite` and `<owner filename>.enrollment.sqlite`.
Their key namespaces append `.enrollment-auth` and `.enrollment`. The first permits
`enrollment-v1`, `anchor`, `messages`; the second permits `anchor`, `messages`.
Both native storage adapters restrict these names to that exact owner's scope.
Initialization reserves protected metadata before creating either store. Missing
files/markers/witnesses, rollback or partial initialization cannot create a new
mailbox on reopen. A lost final initialization reply may reopen only if the complete
state and witnesses were committed. These are private device-local stores, never
relay stores, backups or account-sync content.

Quorum's Swift/Kotlin runtime now exposes `live.mailbox()` and
`runtime.ownerMailbox(conversation, ownerInstance)`. The owner factory takes the
immutable `mailboxAccounts` at explicit creation and the same set at reopen. The
owner facade checks the actual owner namespace and exact saved audience against
SDK mailbox scope; a two-account mailbox cannot serve a one-account descriptor.
It reads independent owner pins, verifies discovery/history and atomically catches
up to the latest head, using a 120-second deadline captured before current lookup.
A batch of 128 historical revisions remains inactive until a later lookup confirms
the current head. Explicit admission selects only saved ledger bindings, verifies
them against current roots, and refuses a changed ledger. Partial admission is
idempotently reconciled with the same selection. Local claims require a caller's
persisted work ID; deliveries forward exact opaque SDK bytes. Neither operation
supplies scheduling or membership consent.

The owner facade's `schedulePublication` refreshes both roots and verifies the
entire selected plan against unchanged protected enrollment evidence before saving
its assignment. The caller persists the operation ID and shared plan first and
reuses them on retry. Assignment does not replace independent inventory consent.

For a complete selected device set, persist the caller's cohort ID and call
`beginCohort(operation,members,tickets)` instead. The SDK owns the plan and every
job ID. `cohortStatus` and `pendingCohorts` return redacted typed progress from the
protected journal; they do not require a still-authorized selected device merely
to inspect the saved plan. `advanceCohort` rechecks saved enrollment evidence and
fresh root authorization, resumes captured forwarding and waits for all exact
recipient acknowledgments before issuing the next predefined job. It never
supplies inventory or membership consent.

The account service signs each exact private body, then uses the endpoint's sealed
channel; only public account discovery reaches product HTTP. The client publishes
current offers, reads bounded private pages and exposes `acceptDelivery(item)`.
Items are scoped to that live facade. This method invokes the SDK importer and
checks the exact queue ID and durable receipt before acknowledging. A false result
leaves deferred deliveries queued. Errors or cancellation before acknowledgment
leave the same item retryable, including when its keys were already imported.
The facade checks conversation lifetime again before acknowledgment and signs a
new proof on every retry. A lost acknowledgment reply retries idempotently; no
callback can bypass the import receipt. Publisher-work items require a separate
scheduler and are never acknowledged by this method.

`publicationTasks` returns authenticated recipes scoped to the live facade.
`processPublication` verifies the protected endpoint, checks for an existing exact
recipe before leasing, and uses the durable SDK operation to prepare/resume and
forward its immutable output. `resumePublications` scans local pending jobs first,
including jobs already absent from the owner's pending page after a lost completion
reply. Both retain progress across errors/cancellation; neither grants setup consent.
Resume local jobs before scanning for new tasks. A closed or foreign facade cannot
adopt another facade's task. Reopened clients recover from protected SDK journals.

Quorum's runtime now exposes `processEnrollment(conversation,limit:8)` for an
already-open fixed-account conversation. The local owner, if any, comes from the
runtime's existing endpoint dependency. It refreshes that owner's account pins,
polls one encrypted delivery page, processes one private inbox page, publishes the
current offer, and resumes saved publisher operations before checking assignments.
It then advances at most one already-saved local cohort. It never admits a device,
creates a plan, grants consent, opens a replacement endpoint or recovers owner state.
The mailbox facade exposes the client-only pass as `process(limit:8)`.

Each pass first processes an authenticated cancellation page and commits local
retirement receipts before acknowledging them. `retireCancelled(limit:16)` also
exposes this bounded step directly; manual mailbox actions check it first. If more
retirements remain, the pass returns `retirementsMore:true` without polling or
starting other enrollment work. Other counts/hints in that early return describe
no work attempted. An incomplete/failed retirement stops the pass. This ensures
unused old leased keys are gone before a fresh offer can enter replacement work.

The limit is 1–16, independently bounding retirements, private inbox items and publisher jobs
per pass. Existing SDK transport/download/offer bounds also apply; this is not a
wall-clock deadline. Scans rotate through IDs using memory-only cursors and restart
at the beginning after reaching the end. Cursors are scheduling hints, never
durable import/authorization evidence. Restart safely scans again. A scan from the
beginning must find no local unfinished publisher jobs before starting another
assignment, including jobs missing from the owner's pending page after a lost reply.

Deferred or refused private items remain queued, including failures fetching or
forwarding one item's data. A bounded result reports counts, continuation hints,
fixed SDK error codes and optional cohort progress; its string representation is
redacted. A false continuation hint means the end of this scan, not an empty queue
or a completed cohort. Resume scans after consent, connectivity changes or scheduled
wakeups; do not loop indefinitely on a refused item. Global polling/discovery/offer failures, uncertain storage, conflicts,
cancellation, close and reset stop the pass. None of these paths acknowledge an
item without its exact durable import receipt or substitute a new publisher job.
Encrypted message data discovered by the delivery poll stays in the SDK message
store for the separately verified product projection; the pass is not a message
author/schema verifier.

The runtime releases its lifecycle lock before network waits, while serializing
activity for the conversation. Close/suspend can invalidate a waiting pass and
drain accepted native calls. Late HTTP results cannot resume work on that facade.
Recurring OS scheduling, background resumption, bounded-journal scaling,
authenticated bootstrap transport, Space policy, consent screens and
background owner availability remain release dependencies. These native service
APIs are not yet the live onboarding or messaging UI. The production switch remains
a single coordinated cutover.

## Recipient-bound bootstrap

The stateless identity command `bootstrap_request_hint` takes the original hex `request`, its `group` and the integer `expires`. It returns the recipient commitment and the owner journal's `approval_id`. A client can use these identifiers to find an earlier decision in protected storage after restart. The holder still checks the original signed request, the selected device and the digest of the capsule it actually issued.

A client coordinating a fixed cohort can call `verify_inventory_assignment` with its protected `plan`, `group`, `publisher`, `producer`, `tickets` and the private setup `request` from the owner's pending journal. The verifier checks the plan generation, operator credentials, both ticket purposes and each holder set. It returns the approval identifier of that exact request. The endpoint command `pending_membership_approval` returns the identifier of its locally prepared membership proposal, or a null identifier when it has none. These identifiers let an application apply its own consent policy to a specific pending decision across retries.

The stateless identity command `bootstrap_invite_recipient` takes hex `invite`
bytes and returns the public `recipient` commitment from a parsed SDK capsule.
A host can use it to find a pending bootstrap in its device-local storage.
The bootstrap’s `accept` operation authenticates the capsule against the
expected group and independently pinned owner key.

Quorum’s private mailbox carries three messages. The recipient accepts the
owner advertisement and sends its signed bootstrap request to the initiating
device. The owner reviews the requesting device and grants setup for that exact
recipient, group, fixed account pair, selected server and expiry. Quorum returns
the raw SDK capsule to the requesting device. On successful acceptance, one
protected transaction records the capsule digest and advances the local
creation. A repeated receipt resumes that same endpoint. Granting membership
or history requires its own owner decision.

Mailbox bootstrap requests sign `quorum.fixed-bootstrap/2`, the server pin and
the sorted account IDs, joined with line feeds. The mailbox domain permits an
expiry up to seven days. Interactive requests retain `quorum.fixed-bootstrap/1`
and a five-minute maximum. A recipient device checks the expected domain on
receipt. Changing the wire version invalidates the original signature.

Quorum's `CoppiceAccountClient.ownerInvitation` signs the group and public key
read from this installation's actual protected owner handle. It binds at most
300 seconds, one or two fixed account roots and a selected release-server pin.
`CoppiceLocalStore.acceptOwnerInvitation` takes an independently resolved
`CoppiceContact`, requires the audience to be exactly that root and the local
account, and refreshes signed device authorization before explicit acceptance.
Initial peer statements are held in witnessed Records before an endpoint exists.
The signed head already seen during contact resolution is retained as an initial
checkpoint; later discovery cannot silently go behind that observation.
After first observation, every revision must follow consecutively; bounded
catch-up persists progress and asks for retry rather than skipping history.

The invitation scope is UTF-8 `quorum.fixed-owner/1`, a newline, server ID, a
newline, then distinct sorted account IDs separated by newlines without a
trailing newline. It uses a different signature purpose from bootstrap,
enrollment and HTTP proofs. The SDK is application-independent; Quorum's
envelope and this scope encoding live in the native apps.

Acceptance stores the original invitation, verified statement and acceptance
time atomically. An uncertain commit is read back under the original group.
The saved group, creator, owner key, audience and server cannot be overwritten,
even by another valid device signature. Reopen verifies the retained evidence
at its original acceptance time and requires the protected peer history to
remain present. Invitation expiry or device revocation does not rewrite an
already accepted owner anchor. Fresh acceptance still requires current device
authorization. `initialOwner` supplies that saved key/group to bootstrap
creation; it grants no membership, receiving inventory, history or owner recovery.

Quorum's installation-owned `CoppiceConversationRuntime` now journals creation
through witnessed Records. The caller retains a creation UUID before the first
call; the journal reserves separate endpoint and owner/bootstrap instance UUIDs
before opening either SDK handle. `createOwner` starts a fixed-account group;
`prepareRecipient` accepts a selected contact's owner invitation and prepares a
protected recipient; `resumeCreation` reopens the same namespaces. A committed
start without completed SDK state refuses continuation. Explicit abandonment
retains the old namespaces and requires a new creation ID; it never regenerates
owner, recipient or endpoint keys under an existing reference.

Owner setup and accepted recipient setup capabilities remain encrypted in Records
only until the endpoint and its descriptor are durable. Recipient acceptance
returns the verified `owner_route` alongside `owner_contact`, so host code does
not decode or invent routing from an opaque contact. The runtime carries both
roots' highest checkpoints saved during contact/creation discovery into the
endpoint's independent SDK pins and the owner mailbox before exposing its facade.
Historical owner-mailbox pins remain inactive until a fresh independent lookup. Existing pins can only advance consecutively;
new endpoints cannot forget a previously observed revocation. Temporary setup
capabilities are removed at completion; recipient keys retire only after endpoint
capture. A retry after retirement reopens the completed endpoint and finishes
cleanup. Resume of a completed creation does not require a new signed invitation.

A Quorum owner creation submits its journaled service configuration to the identifying application API at `PUT /v2/messaging/groups/{group}`. The account device signs the exact body containing version 1, the selected server identity and the initial delivery bytes. The client checks its protected owner handle and shared account history before dispatch. It verifies the receipt against the account, deployment, server, group and SHA-256 of the service bytes, and saves that receipt in witnessed Records before creating the endpoint. A missing response leaves the owner in setup. A retry keeps the original group, capability and owner and signs with a fresh request nonce. Completed creations reuse the protected receipt on reopen. An older owner journal goes through the same admission check before releasing invitations. Recipients do not provision groups.

`ownerInvitation`, `bootstrapRequest` and `bootstrapInvite` save exact outgoing
bytes under caller-retained output IDs before returning them for transport. Retry
requires the same creation, kind and context and returns those saved bytes;
changed expiry/request and settled IDs are refused. Current device authorization
is checked before returning pending output. Bootstrap issuance still requires
independent owner consent. The witnessed outbox supports pagination and explicit
acceptance/cancellation tombstones. Transport acceptance is not a read receipt,
membership grant or proof that a remote endpoint was created. Quorum Messages uses the protected outbox for private grant delivery and the later signed member exchange.

Both native clients now share account observations across fixed-account
conversations. `CoppicePeerAccounts` requires the installation's witnessed Records
store; owner-mailbox refreshes use that same store. A signed head is retained in
`initial-peer.<root>` before an endpoint or owner mailbox can advance its own
independent SDK pin. The selected contact, ongoing peer verification, local
creation authorization and owner-mailbox discovery all respect this history.
The shared record does not replace the SDK's continuity checks.

`peer-required.<root>` retains revision/digest constraints before catch-up or
reconciliation. These constraints grant no device authorization or freshness.
Each consecutive successor must satisfy every checkpoint at its revision; the
accepted head and removal of satisfied requirements commit atomically. Catch-up
persists at most 128 intermediate successors per store/pass and requires retry
when incomplete. A pending newer requirement prevents an intermediate head,
a lower lookup, or a 404 from appearing current in a fresh conversation. At most
128 unresolved constraints are retained per root; reaching that limit refuses
another observation until history is reconciled. Forks and missing evidence fail
closed. The host and SDK may each require a bounded catch-up pass.

A new conversation runtime first takes an inventory of saved descriptors and
creation journals at one Records revision. It witnesses existing owner-mailbox
and endpoint pins, including closed scopes, before new discovery. Temporary
readers reopen existing state only, cannot exchange network frames, count against
the runtime's handle capacity and remain owned until close succeeds. Reconciliation
can retain a requirement before the corresponding signed statement is available;
subsequent lookup must recover and verify that exact historical digest. Missing
protected state is an error, never a reason to regenerate keys or reset history.
Opening standalone peer, mailbox and approval adapters also witnesses their
current SDK pins. A completed creation with pending history must reconcile it
before inheriting checkpoints into its endpoint.

New ciphertext requires complete shared account heads matching its signed roster
while the Records writer is held. Owner approval grants, bootstrap issuance,
mailbox admission, publication/cohort scheduling, offer claims and delivery use
the same writer through their local SDK decision. Another conversation cannot
advance the shared history between this check and that decision. A stale decision
fails before invoking the SDK. Exact ciphertext already committed remains
retryable through the original send operation. Historical bindings are retained;
these checks do not grant membership or recover owner authority. Cached and new
creation outputs also recheck the local device against shared history.

Quorum's `CoppiceAccountClient.bootstrapRequest` obtains the recipient key and
group/owner pins from this installation's actual protected bootstrap handle. It
binds a lifetime of at most 300 seconds and an exact fixed account audience/server
context. `CoppicePeerAccounts.verifyBootstrap` refreshes the requesting root through
the conversation's protected history pins. `CoppiceOwnerApprovals.bootstrapRecipient`
provides identity for review; `issueBootstrap` refuses and queues an exact SDK
intent until `allowBootstrap` explicitly permits that same recipient, expiry and
approval commitment. Both approval and issuance verify current device authority.
A lost approval reply is recovered by inspecting the journal and retrying the
same request; it cannot grant another recipient or silently extend expiry.

The native scope is UTF-8 `quorum.fixed-bootstrap/1`, a newline, the pinned server
ID, another newline, and one or two distinct sorted account IDs separated by
newlines, with no trailing newline. The binding carries only its domain-separated
digest. These public identity associations must still be forwarded privately.
Recipient acceptance and key retirement use the generic protected bootstrap
operations below. Network invitation distribution/delivery,
owner networking and consent UI remain application integration work;
this service does not itself create a live chat or authorize membership.

Quorum's native `CoppiceContact.resolve` can first obtain a peer root from a
public Quorum address. Its application API returns the signed root statement at
`/v2/identity/roots/{address}`. The adapter uses the shared SDK's statement verifier
and independently derives the address from the Falcon key; an optional expected
account rejects identity substitution. Only a root-address 404 permits lookup of
an immutable dual-proof historical alias. Revoking every device does not erase
the root identity. This discovery result grants no device authorization,
membership or bootstrap approval. Protected conversation pins and current root
history remain separate. The initial-owner acceptance above supplies protected
group/owner anchors. These application adapters are not part of the generic
SDK's wire format.

Use `coppice_mobile_bootstrap_open`, or `CoppiceBootstrap.open`, with only a key
provider. Create configuration has `version`, `path`, `namespace`, and
`mode:{"kind":"create","group":"HEX","owner_public_key":"HEX"}`. Independently
authenticate both pins before creating this request. Existing mode contains only
`{"kind":"existing"}`; it loads the original protected pins and recipient key.
The path identifies a private exclusive `.coppice-lock` file and must have no
existing data file. Bootstrap state lives in protected key records, not SQLite.
Use a dedicated path and namespace for each enrollment request.

`status` returns the public group/owner pin, exact public `request`, its `recipient`
commitment, and `retired`. Send the request to the owner over an authenticated
enrollment channel; the owner approves its exact commitment and returns an encrypted
invite. `accept` takes `invite` and `now`, checking the original group/owner pins,
recipient, signature, ciphertext and exclusive expiry. The host supplies a trusted
clock in the same units as the owner's `expires`. Its private `bootstrap` and
`owner_contact` result can create a **fresh** endpoint. Acceptance grants no
membership, receiving inventory or history. Complete enrollment separately.

An interrupted request reopens without generating a new key. Acceptance can be
retried with the same invite while valid. After durably creating the endpoint,
call `retire`: it first commits a permanent protected tombstone, then deletes the
recipient key. Retry uncertain retirement, including after reopen, to finish key
deletion. Retired handles return status with a null request and reject acceptance;
the namespace can never create another request. `close` preserves enrollment.
Missing keys or incomplete creation are refused without regeneration, and never
authorize restoring an old device's live state. Retain/erase private setup copies
under the same rules as other ABI outputs.

## Platform integration

Swift hosts compile the three files under `mobile/apple`, include `include` as a
Clang module search path, and link a Rust `coppice-mobile` archive. Construct
`CoppiceKeychain(service:)` and place databases beneath
`CoppiceStorage.directory(namespace:)`. The helper uses filesystem `realpath`,
complete file protection and backup exclusion. Its optional `within:` root lets an app place SDK state beneath its own private reset-managed directory. Keychain uses device-only,
non-synchronizing CAS with interaction disabled. Device lock defers operations.

Android hosts compile all Kotlin sources under `mobile/android/src/main/kotlin`,
apply `consumer-rules.pro`, and use `CoppiceKeyStore` plus `CoppiceStorage.directory`.
Cross-build `coppice-mobile` for the desired ABI using the supplied NDK CMake
toolchain, then run `tools/build_android_jni.py --abi ABI --engine LIBRARY.so
--output libcoppice_mobile_jni.so`. Package both libraries. Alternatively set
`COPPICE_ENGINE_LIBRARY` when configuring the JNI CMake project. The provider
requires API 28; Quorum's application minimum is higher.

An application embedding another Rust library should aggregate dependencies into
one Rust link unit. Quorum's [runtime crate](../../quorum-native/runtime/Cargo.toml)
does this while leaving `core` stateless. Android's JNI bridge links that runtime;
iOS links its archive alongside the separately prefixed SQLCipher library.

A reusable owner can authorize an outbound relay host with `OwnerGovernance::issue_host_lease`. It binds the deployment, server, account, installation, group and owner route to a digest of a new random bearer. The registration verifier supplies the independently pinned group authority and checks expiration. Native callers use the local `host_lease` command on a protected owner handle. Only the digest and signed lease travel across the identifying account API. The bearer belongs in memory on the hosting installation.

Swift and Kotlin expose `CoppiceOwner.handleSealed` and the C ABI exposes `coppice_mobile_owner_rpc`. They take one sealed request of up to 8 MiB and return the owner's sealed response. The dedicated entry point dispatches on the serialized owner worker and enforces the approval journal and mailbox policy. Local commands, including issuance of host credentials and membership decisions, use the trusted command API. [Quorum relay protocol](../../quorum-api/coppice/README.md#outbound-member-hosts)

Kind 0 transport receives credential-free delivery RPC and the pinned server ID.
Kind 1 receives already sealed governance RPC and the verified owner route. Resolve
routes through trusted configuration, enforce finite deadlines and response bounds,
and never attach account headers/cookies/tokens to delivery. The transport callback
does not implement HTTPS, peer discovery, the owner's network listener or push notifications.

Quorum now supplies application-specific `CoppiceHTTPTransport` adapters in
[`CoppiceNetwork.swift`](../../quorum-native/ios/QuorumNative/CoppiceNetwork.swift)
and [`CoppiceNetwork.kt`](../../quorum-native/android/app/src/main/java/com/quilibrium/quorum/nativeapp/CoppiceNetwork.kt).
They map verified route IDs to trusted HTTPS origins, send binary v2 RPC without
product credentials, check protocol/server response pins, bound each frame to
8 MiB and each exchange to 25 seconds, reject redirects and coordinate close/reset.
The HTTP server pin is checked inside the configured HTTPS origin; sealed owner
responses and delivery objects are still authenticated by the engine. The routing
table is not inferred from packet data or a discovery response. Unknown owner
succession routes stop until the host supplies an independently verified mapping.
These adapters do not claim source concealment or provide an owner listener.
`quorum-native/scripts/test-coppice-network.py` exercises the actual callback code
with intercepted HTTP and the isolated Rust service, including encrypted enrollment,
immutable send retry across restart, bounds, deadlines, close and late reset.
It does not open a socket or qualify deployment TLS.


`tools/check_bindings.py` runs real Swift/C and JVM/JNI encrypted enrollment,
send/receive and restart tests against an isolated in-process Rust fixture service.
It also creates protected native owners, checks independent approval/exception and
reentry behavior, performs recipient-bound bootstrap with expiry/retirement, routes
local sealed RPC, reopens owner/client state and refuses lost owner keys.
Generic account cases check the independent identity vector, enrollment restart,
exact Unicode/binary request proofs and the 8 MiB byte-body boundary, full fixed two-account DM sends using protected
account bindings, revocation, immutable retry, fresh-device recovery and retirement.
It also typechecks all shared Swift sources for physical iOS. Fake native key
providers are used; these results do not qualify Keychain/Keystore hardware,
background execution, backup/restore, real networking or the complete applications.

Quorum's account services now use these protected handles directly through the
aggregate runtime. Their stateless core only adapts the Quorum mnemonic/address
convention and supplies a transient 64-byte seed for explicit root operations;
there is no production device-credential export/import adapter. The public
account ID and randomly generated installation ID must be retained for reopening.
Recovery creates another installation with a fresh device. Hosts must explicitly
close handles, including after cancelled opens. Key callbacks are fenced against
pending/completed app reset; iOS reset also deletes the SDK's data-protection
Keychain service. Product bodies use the separate byte API and retain the backend's
8 MiB limit without hexadecimal expansion. Swift/JVM managed
strings cannot promise erasure of all transient mnemonic/seed copies. These
account services still need integration into native onboarding and live messaging.

Quorum's `CoppiceInstallationController` owns a deployment-scoped witnessed
registry, an account handle, its `CoppiceLocalStore` and a conversation runtime. This is a Quorum adapter;
the reusable SDK still knows only opaque records. Explicit fresh registry creation
uses its own namespace and witness, without deriving an installation from a seed.
`prepare(mnemonic)` verifies the root, reserves random installation/store UUIDs,
journals account creation and local-store creation, enrolls the device, then marks
the selection ready. It stores no mnemonic, seed, private device export or group
snapshot. These three handles count toward the shared eight-handle limit.

`resume()` reopens only a completed selection and makes no account HTTP request.
Pending setup requires an explicit continuation with the phrase. A lost write or
publication reply keeps the selected IDs. If a creation-start marker committed
but its SDK state did not finish creation, continuation fails; it never recreates
that namespace. `recover(mnemonic, expectedInstallation)` is the explicit
fresh-device action: it checks the same root and selection, closes the owned
conversation endpoints and local owners before account/store handles, archives the previous selection and chooses fresh UUIDs.
Old files remain for later history handling. Published device revocation is a
separate explicit action, and lost owner authority is never reconstructed.
Missing or rolled-back registry state is refused; `createRegistry` is not a
fallback from failed reopen or a way to repair a witness. The first-run/recovery
UI and root foreground/background lifecycle wiring still need integration.

The controller serializes setup operations, refuses concurrent/stale results and
waits for in-flight setup cleanup before close. Both real SDK host suites inject
failures before/after every journal transition and verify lost enrollment,
stable reopen, explicit fresh recovery, missing-device refusal, cancellation,
full reset and stale registry restoration. Native key providers are fake in
those tests; OS storage qualification remains separate.

Quorum also supplies role-scoped key adapters for endpoints, owners, recipient
bootstrap and application records. Their namespaces bind the deployment, root account, installation, role
and fresh instance UUID. Only each role's SDK record names are allowed; each key
operation holds the app reset fence. Its vault factories place state beneath the
private reset-managed directory on iOS and no-backup directory on Android. Actual
SDK create/reopen and missing-key tests use fake providers through those adapters.

Quorum's managed account and group sessions register opening handles under the
reset admission fence, run SDK work off UI and check lifetime/storage fences
before and after operations. The app registry bounds handles and admitted calls,
retains failed closes for retry, and drains endpoints before local owners. Group
sessions own their transport close callback even when opening fails; owner sessions
require an explicit policy. Cancelled opens finish cleanup without exposing a
handle. Full app reset now drains all registered handles before platform cleanup
and key/database erasure. A failed close preserves the journal and protected data
for retry. Host tests exercise managed encrypted send/restart/retry, reset during
a blocked poll, and the actual reset coordinator's close/erase ordering. Quorum uses these owners to serve the pinned relay while the app is in the foreground. Background scheduling remains open.

Each ready installation now owns a `CoppiceConversationRuntime`. It admits up to
five endpoint/owner handles in addition to the installation's three handles;
the global eight-handle limit remains authoritative. Capacity never evicts active
handles. Enrollment can adopt an independently authenticated endpoint and its
independently authorized local owner. Scope, duplicate and capacity preflight
rejections leave ownership with the caller. After insertion, the runtime owns the
candidate even if descriptor capture fails; cleanup closes it and retains any
failed close for retry. An uncertain descriptor commit can be reopened from the
same saved ID. `reopen` opens only the saved existing instance and checks its group,
member and immutable audience against the protected descriptor. Its synchronous
transport factory must supply independently trusted routes; cached opens do not
invoke it. It never recreates a missing endpoint or derives one from a phrase.

`CoppiceLiveConversation` exposes binding, durable send/retry, poll, sync and
bounded message pages. Its send/retry methods no longer take a caller-selected
roster. New fixed-account sends load protected enrollment, refresh and verify all
fixed roots against protected pins, exclude revoked devices, and verify the exact
private member offers. The SDK still requires the installed encryption era's full
roster to satisfy this authorization. Retrying
an already committed send first proves the original draft bytes against the SDK
intent and retries that immutable message without new discovery, including after
device revocation. It cannot turn a stale roster into a new authorized send.
The low-level `messages` method still returns SDK-authenticated member IDs and opaque bytes. Quorum now supplies the separately verified application projection described below; the general SDK remains application-independent.

`suspend` fences admissions and late operation results, cancels transports and
drains endpoints before local owners. `resume` succeeds only after all drains
finish and every handle closes; callers then explicitly reopen wanted conversations.
`close` is terminal. Concurrent drain calls serialize, failed closes remain owned,
and the installation controller cannot close account/records or replace selection
until its runtime drains. These are lifecycle APIs, not yet mounted OS foreground
or background scheduling. Owner persistence/hosting, private enrollment coordination,
concrete DM/Space consent policies and actual UI adoption are still pending.

Quorum's `CoppiceLocalStore` now captures immutable conversation descriptors from
actual scoped SDK endpoints, including the public reopen configuration. An endpoint
instance can belong to only one local conversation/counter identity. It atomically
commits a sequence with an endpoint-bound send reference and exact draft bytes,
refusing reuse with different bytes. `newSendReference` is a read-only proposal
`qsend1.<endpoint-instance>.<next-sequence>.<random-nonce>`. Retain the complete
reference before `send`/`sendMessage`/`sendReceipt` or `prepareSend`; every uncertain
retry keeps it and the exact body/date. Two proposals for the same next sequence
have different nonces; the first committed draft wins, and the other fails even
when its bytes are identical. Only a definitely unprepared proposal conflict
permits a new reference for that intent. Generating a proposal never reserves a
counter or leaves a sequence hole. Existing protected legacy UUID drafts remain
retryable until retired; an absent opaque UUID cannot create a new draft. `send` and `reconcileSend` check the actual endpoint against
the saved descriptor and retain the immutable SDK message ID and upload state.
Reconciliation also checks the saved exact bytes against the SDK's committed
intent; a matching sequence alone cannot attach another message's receipt.
Uncertain record writes and lost upload replies recover through the same IDs;
conversation/draft enumeration provides bounded, revision-bound recovery pages.
Close/reset and foreign installation/endpoint checks apply to these operations.
Bulk message projections/cursors now live in a separate encrypted SQLCipher store, described below. Completed-send retirement is described below. The conversation runtime allocates sends through these witnessed coordination records. The installation
controller now owns its protected initial account/store selection.
It does not authenticate intended peers or supply membership consent. A server
upload acknowledgment is not a read receipt.
Controllers must retain one protected records-store identity per installation and
allocate every endpoint send through it; capture does not import an earlier
application's counter/draft journal or authorize discarding a missing store.

`CoppiceEnrollment` is the private ledger for a fixed DM/account-sync audience.
Capturing a new conversation atomically reserves an empty ledger with its descriptor
and endpoint index. The ledger holds exact bound offers and deduplicated signed
account certificates, scoped to the protected group and fixed roots. It is bounded
to 128 retained member bindings and just under 2 MiB, split across two always-present
records in one revision-checked transaction. Missing chunks fail closed; reopening
or accepting another offer never recreates them. Reopening verifies every original
certificate and exact binding again through the shared SDK. The ledger is local
coordination state, not a transferable sender snapshot or account backup.

`bindAccount` persists the current endpoint's verified binding before returning.
`acceptEnrollments` freezes a bounded incoming private batch, verifies every offer
against fresh protected root pins, and adds the verified bindings atomically.
One account can arrive before the other. An incoming batch cannot remove entries,
substitute an existing member's account/device/offer or assign a second member to
the same account device. Exact repeats retain the original proof without another
write. Failures before/after the store commit and cancellation recover through
the same protected ledger. These methods do not change cryptographic membership,
grant history, authenticate an invitation or supply an enrollment transport.

Revoked-device evidence stays available for later historical message projection.
`authorizeEnrolled` refreshes every fixed root, filters that evidence to currently
authorized devices, rechecks the exact offers and protected pins, and requires
both DM roots (or the account-sync root) to remain represented. An already committed
send retry does not reread enrollment or rediscover recipients. Safe evidence
retirement and explicit membership/owner consent remain separate work; there is no automatic eviction when the ledger fills.

### Quorum application message projection

SDK message pages now include the sender's own application messages, committed
atomically with ciphertext/outbox/send-operation state. They retain the original
member, era and canonical message ID across upload loss, restart and exact retries.
The SDK does not parse Quorum content. Retained plaintext remains outside live
forward secrecy.

Swift/Kotlin `CoppiceMessageIndex` projects already authenticated live messages from
fixed-account endpoints. `projectMessages` loads the signature-verified protected
enrollment ledger, reads one SDK page, and commits exact source bytes, each row's
disposition, and the page cursor in one SQLCipher transaction. An uncertain receipt
can be retried with the exact page; changed source metadata or bytes are refused.
The shared Quorum core owns the strict `quorum.message.v2` application codec. It
checks group/channel scope and content shapes and rejects author claims, local
status fields, duplicate fields, malformed dates and oversized data. The SDK's
message ID remains the canonical identity. `sendMessage` builds this payload before
using the existing exact durable draft/send path.

Only a retained, verified member binding supplies the account root and device ID.
Current device revocation does not rewrite an already authenticated historical
sender's identity. Unknown senders remain encrypted and unattributed; a separate
bounded `repairMessageAuthors` scan can project them when signed evidence arrives.
Malformed payloads and archive segments have separate durable dispositions, so
neither becomes a live post or blocks subsequent cursor progress. This is live
message projection, not archive decoding or legacy identity continuity.

`messagePage` returns source-shaped posts/embeds and canonical author metadata,
with stable timestamp/message-ID pagination. Edits and deletion require the target's
authenticated account; controls may arrive before their target. Reactions fold by
account and emoji, including removal and exact replay, in deterministic claimed-date
and protocol-ID order. Dates are application assertions, not authenticated wall-clock
time. Rendering is bounded to 32 messages and 2 MiB, with at most 256 reaction
members per post and an explicit truncation flag. The index preserves all source
rows, including unsupported content, for a future deliberate projection upgrade.

`pendingMessages` separately pages optimistic drafts by their durable sequence;
`localId` joins reconciled drafts to canonical rows without duplicate entries or
a fabricated era. Startup/UI orchestration must reconcile saved drafts before
merging the pending and canonical pages. `sendStatus` reports pending upload versus acknowledged upload only.
`recoverSend` reconciles a protected exact draft and repairs its derived projection
without transmitting or allocating a new sequence. `abandonSend` explicitly
cancels only drafts with no committed ciphertext, including a native draft with
no SDK intent. Interrupted SDK cancellation reconciles the same bytes. It cannot
cancel an already committed outbox message. Cancelled rows disappear from pending
projections; neither Records nor an existing cancelled cache row permits their revival.
An unsent draft cancelled before local enrollment needs no invented author when
no cached row exists; a cached row with missing author evidence still fails closed.

After `projectMessages`, `retireSends(limit:16)` selects a resolved prefix with at
most 16 drafts and 2 MiB of body bytes, stopping at the first unresolved draft.
The encrypted index persists each outcome and requires the exact canonical local
SDK message ID, sender and bytes for every sent draft. Missing history defers
cleanup. Records then commits a protected retirement intent fencing that prefix,
the SDK permanently retires its inclusive sequence range, and one Records
transaction deletes its draft/body rows, drops the queue prefix and advances the
protected retirement watermark. Newer appends are preserved. An interrupted
retirement resumes its saved batch before selecting more work; it never queries
already retired SDK operations. Lost replies at any boundary retain a retryable
intent or an advanced permanent watermark, never a new send allocation.

This cleanup removes bounded coordination entries, not the SDK's canonical
message history. The derived SQL cache can retain local IDs/statuses and can be
rebuilt if lost; it never authorizes retries. Endpoint/sequence-bound references
and the witnessed Records watermark reject retired IDs even with no cached row.
A legacy descriptor upgrades its complete draft metadata into a bounded protected
queue before mutation; missing or conflicting metadata fails closed. Fresh-device
recovery creates a new endpoint instance, so old references cannot become new
intents there. Retirement scheduling and active UI adoption remain integration
work; unresolved drafts are never automatically cancelled to make space.

Protected per-conversation receipt settings default off; read requires delivery.
The codec bounds explicit receipt targets to 128 unique canonical IDs. Only the
other account's verified live receipts can affect local posts. A named valid read
receipt proves arrival; a watermark alone does not. A prior delivery can acquire
read status when a covering watermark arrives, including out-of-order delivery.
Future read timestamps are checked against a local observation, and receipt facts,
source disposition and inbox cursor commit atomically. Own-account echoes, archive
segments, disabled controls and unbound authors grant no receipt status. The
current policy controls display; historical consent is captured at observation.

`projectMessages` first witnesses one bounded observation span (cursor range,
local time and policy) in Records. A lost native/SQL reply reuses that span even if
settings, wall time or page size change; it consumes the span before advancing.
Late author repair retains the original observation. On index loss/rollback,
older spans whose observations are no longer retained rebuild with receipts
suppressed, preserving truth at the cost of unavailable old status. Their messages
remain readable. The observation record is constant-size and is never reconstructed
from the phrase or from receipt timestamps supplied by a peer.

`sendReceipt` requires explicit selected, persisted, verified peer posts and
current consent. A read watermark is derived from those posts. New receipt sends
recheck policy and targets before encryption; a committed retry keeps
its exact ciphertext. Polling, projection and upload acknowledgments emit no read
receipts. Automatic delivery batching/piggybacking, viewport-triggered read
scheduling, global/synced settings and their UI integration remain release work.

A distinct `projection` scope binds deployment/account/installation/endpoint, with a
random SQLCipher key stored by the protected provider. It does not consume an SDK
handle or place bulk history in bounded coordination records. Each worker owns a
short-lived SQL connection entirely inside both the conversation activity fence and
the vault reset fence; close/reset waits for admitted work before erasure. Missing
keys with existing files and mismatched database contexts fail without replacing
those files. A lost initialization receipt reuses the original key. A missing
*derived index file* may rebuild from cursor zero using the existing key and retained
SDK messages; this rule never applies to protocol databases, witnesses or ratchets.

Both native clients use this projection for replies, reactions, author edits and
author deletions in fixed DMs and the default Space channel. They compare the
authenticated account on a change with the original author. An edit must carry an
application timestamp between the original post time and 15 minutes later. New edits
and committed retries use the same durable send records as posts. On refresh, the
clients rebuild the visible window so that an edit or deletion on an older loaded
page reaches the screen.

The single production activation still requires opt-in edit history, receipt
scheduling and settings, profile and moderation events, attachments, history grants,
identity continuity, background hosting and paired-device UI checks.

Quorum's `CoppicePeerAccounts` adapters read the immutable fixed audience from a
managed endpoint, require its local account/deployment scope, and fetch bounded
signed account history from the configured application API. Stateless SDK checks
verify the exact intended root; consecutive observations advance the protected SDK
pin. Catch-up admits at most 128 intermediate revisions per attempt and resumes
from `account_status`, including after restart or a lost write receipt. Missing
history, signed forks, rollback, foreign contexts and cancelled/closed/reset results
are refused. These adapters do not authenticate the user's intended peer selection,
publish enrollment metadata or assign account identities to received messages;
those require the protected conversation controller.

Native account services expose `currentAuthorization`, `bind` and `revokeDevices`.
Binding requires the endpoint's account, deployment and installation to match the
account handle, and its actual group to match an independently authenticated
descriptor. The service signs the SDK's current exact enrollment offer and verifies
the result without exporting credentials. Revocation removes selected stable device
IDs from a freshly verified statement and requires the root phrase for any change.
A lost publication response can be retried without creating another revision;
concurrent additions survive a refresh/retry. Quorum's Device Keys screen
uses the installation runtime to reconcile closed conversation and owner pins
before reading the signed roster. The local SDK identifies the current device.
Removal requires a different device ID, explicit confirmation, local credential
authentication and a fresh signed roster. Both the root publication and the
protected account selection are checked again before upload. A revoked
installation can inspect the current signed roster. Only an authorized
installation can remove a device from this screen.

`CoppicePeerAccounts.verifyMember` verifies a private binding/offer against the
expected fixed root and current protected pin. `authorize` refreshes every fixed
root, verifies a roster of at most 128 records, rejects duplicate members and
account/device pairs, requires every fixed account to be represented, and rechecks
the pins. The returned `CoppiceConversationAuthorization` captures immutable proof
bytes; getters return fresh JSON copies. Its JSON is bounded below 2 MiB to leave
room for a maximum-size hex message in the SDK's 4 MiB command. Pass its
`authorization` field to SDK send/history commands; the SDK independently validates
the installed encryption-era roster and pins. Private offers belong in protected
conversation storage/coordination, never message sender labels or public discovery.

These proofs establish account-device authorization, not consent to a membership
change. A valid proposed roster alone does not authorize removing another account's
still-authorized device. DM/Space approval policy, authenticated private transport,
membership/inventory coordination and message-author projection remain application integration
work. The offline native membership tests use a deliberately permissive fixture
owner; they do not qualify the application's governance policy.
