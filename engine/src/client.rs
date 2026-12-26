mod enrollment_receipts;
mod inventory_operations;
pub use inventory_operations::InventoryOperation;
mod evidence;
mod send_operations;
pub use send_operations::SendOperation;
mod layout;
pub use layout::{DirectoryPlan, DirectoryProgress};
pub(crate) mod pages;
mod roster;
use crate::shared::{Map as BTreeMap, Set as BTreeSet};
use crate::{
    authority::*,
    codec::{args, Wire, MAX_WIRE},
    crypto::{self, Secret},
    directory::{self, CredentialProof, DirectoryNode, RosterProof, RosterTree},
    history::*,
    model::*,
    ratchet::{Contribution, Frontier, Session},
    storage::*,
    Error, Id, Result,
};
use bincode::Options;
#[cfg(feature = "fuzzing")]
pub(crate) use evidence::fuzz_decode as fuzz_evidence_decode;
pub use pages::{HistoryGrantId, HistoryInvitation, HistoryProgress};
#[cfg(feature = "fuzzing")]
pub(crate) use roster::fuzz_decode as fuzz_roster_decode;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;
#[cfg(feature = "fuzzing")]
mod stateful;
#[cfg(feature = "fuzzing")]
pub(crate) use stateful::export_seed as export_fuzz_seed;
#[cfg(feature = "fuzzing")]
pub(crate) use stateful::run as fuzz_stateful;

/// Delivery streams whose scan cursors are kept, including the unscoped one.
const MAX_DELIVERY_STREAMS: usize = 64;
/// Endpoint resource budgets. Exceeding a budget defers work without weakening delivery.
#[derive(Clone, Serialize, Deserialize)]
pub struct Limits {
    /// Maximum padded application plaintext size.
    pub message_bytes: usize,
    /// Maximum aggregate pending and cached dependency bytes.
    pub pending_bytes: usize,
    /// Maximum queued records and cached dependency records together.
    pub pending_objects: usize,
    /// Maximum validation work units per receive/retry_pending, including worst-case
    /// enrollment-offer trials when recipient hints are concealed.
    pub work_per_receive: usize,
    /// Maximum aggregate immutable outbox bytes.
    pub outbox_bytes: usize,
    /// Maximum raw private receiving key bytes.
    pub private_ticket_bytes: usize,
    /// Maximum receiving-ticket references and consumption markers.
    pub ticket_references: usize,
    /// Maximum cached catalogs.
    pub catalogs: usize,
    /// Maximum wrapper selectors per return.
    pub lookups: usize,
    /// Maximum skipped keys across all lanes.
    pub skipped_global: usize,
    /// Maximum skipped keys in one sender lane.
    pub skipped_per_sender: usize,
    /// Maximum raw entropy-frontier bytes.
    pub frontier_bytes: usize,
    /// Initial power-of-two stable-slot capacity. Growth requires a finalized era boundary.
    pub roster_capacity: u64,
    /// Maximum previously installed live eras retained for delayed unread delivery.
    pub retained_eras: usize,
    /// Maximum independently keyed archive capabilities retained locally.
    pub archive_records: usize,
}
impl Default for Limits {
    fn default() -> Self {
        Self {
            message_bytes: 1024 * 1024,
            pending_bytes: 8 * 1024 * 1024,
            pending_objects: 256,
            work_per_receive: 256,
            outbox_bytes: 32 * 1024 * 1024,
            private_ticket_bytes: 16 * 1024 * 1024,
            ticket_references: 100_000,
            catalogs: 256,
            lookups: 256,
            skipped_global: 2000,
            skipped_per_sender: 256,
            frontier_bytes: 16 * 1024 * 1024,
            roster_capacity: 128,
            retained_eras: 8,
            archive_records: 2048,
        }
    }
}
/// Secret group bootstrap configuration, exchanged through an authenticated private setup channel.
/// It supplies lookup and delivery authorization only; it cannot derive any live payload secrets.
#[derive(Clone, Serialize, Deserialize)]
pub struct GroupConfig {
    group: Id,
    authority: Vec<u8>,
    lookup: Secret,
    control: Secret,
    limits: Limits,
}
impl GroupConfig {
    /// Create a fresh opaque group and pin the independently trusted membership authority.
    pub fn new(authority_key: &[u8], limits: Limits) -> Result<Self> {
        if crate::authority::rotation::valid_anchor(authority_key).is_err()
            || limits.roster_capacity == 0
            || !limits.roster_capacity.is_power_of_two()
            || limits.roster_capacity > crate::MAX_DIRECTORY_CAPACITY
        {
            return Err(Error::Malformed);
        }
        let config = Self {
            group: crypto::random(),
            authority: authority_key.to_vec(),
            lookup: Secret::random(),
            control: Secret::random(),
            limits,
        };
        config.validate()?;
        Ok(config)
    }
    fn validate(&self) -> Result<()> {
        let l = &self.limits;
        if crate::authority::rotation::valid_anchor(&self.authority).is_err()
            || self.lookup.0.len() != 32
            || self.control.0.len() != 32
            || !l.roster_capacity.is_power_of_two()
            || l.roster_capacity > crate::MAX_DIRECTORY_CAPACITY
            || l.retained_eras == 0
            || l.retained_eras > 256
            || l.message_bytes > MAX_WIRE / 4
            || l.work_per_receive == 0
            || l.work_per_receive > 4096
            || l.pending_objects == 0
            || l.pending_objects > 4096
            || l.lookups == 0
            || l.lookups > 4096
            || l.skipped_per_sender > l.skipped_global
            || l.skipped_global > 100_000
        {
            return Err(Error::Malformed);
        }
        Ok(())
    }
    /// Service bootstrap material; contains neither payload/metadata keys nor member identity.
    pub fn delivery_config(&self) -> crate::DeliveryConfig {
        crate::DeliveryConfig {
            group: self.group,
            control_capability: self.control.0.as_slice().try_into().unwrap(),
            authority_key: self.authority.clone(),
        }
    }
    /// Opaque routing identifier. This is safe for the delivery service to see.
    pub fn group_id(&self) -> Id {
        self.group
    }
    /// Resource limits configured for this group.
    pub fn limits(&self) -> &Limits {
        &self.limits
    }
    /// Export sensitive bootstrap bytes for authenticated, encrypted initial enrollment.
    pub fn to_secret_bytes(&self) -> Result<Zeroizing<Vec<u8>>> {
        state_codec()
            .serialize(self)
            .map(Zeroizing::new)
            .map_err(|e| Error::Storage(e.to_string()))
    }
    /// Import bootstrap bytes obtained through the application's authenticated setup channel.
    pub fn from_secret_bytes(bytes: &[u8]) -> Result<Self> {
        let config: Self = state_codec()
            .deserialize(bytes)
            .map_err(|_| Error::Malformed)?;
        config.validate()?;
        Ok(config)
    }
}
/// Individual signed enrollment offer. Author-bearing bytes require private initial setup transport.
#[derive(Clone)]
pub struct JoinRequest {
    pub(crate) offer: Offer,
}
impl JoinRequest {
    /// Authenticate the signing credential, one-use receiving key and expected group.
    /// This does not authorize account membership or access to history.
    pub fn verify(&self, group: &Id) -> Result<()> {
        self.offer.validate(group)
    }
    /// Identity to authorize in group membership decisions.
    pub fn device_id(&self) -> Id {
        self.offer.credential.id
    }
    /// Serialize for private enrollment exchange, never plaintext anonymous-delivery storage.
    pub fn to_private_bytes(&self) -> Vec<u8> {
        self.offer.encode()
    }
    /// Parse a bounded private enrollment offer; group binding is checked during setup.
    pub fn from_private_bytes(bytes: &[u8]) -> Result<Self> {
        Ok(Self {
            offer: Offer::decode(bytes)?,
        })
    }
}
/// Results from automatic protocol processing.
#[derive(Debug)]
pub enum Event {
    /// A current-owner-signed succession changed the owner contact and active trust anchor.
    OwnerChanged {
        /// Authenticated successor governance routing contact.
        contact: crate::GovernanceContact,
        /// Verified owner anchor, including frozen historical verification permissions.
        anchor: Vec<u8>,
    },

    /// Authenticated application content, ready for application message storage.
    Message {
        /// Authenticated device identity.
        sender: Id,
        /// Era containing the message.
        era: Id,
        /// Verified membership checkpoint sequence of that era.
        era_sequence: u64,
        /// Whether the authenticated message has a retained archive segment.
        retained: bool,
        /// Immutable ciphertext identifier for application deduplication.
        id: Id,
        /// Application bytes. Persist according to the application's history policy.
        plaintext: Zeroizing<Vec<u8>>,
    },
    /// Optional archived content with its original authenticated author and era.
    HistoryMessage {
        /// Original sender identity.
        sender: Id,
        /// Original authenticated era.
        era: Id,
        /// Verified original membership checkpoint sequence.
        era_sequence: u64,
        /// Independent archive segment selector.
        segment: Id,
        /// Exact live ciphertext identifier, when the segment carries its original link.
        original_id: Option<Id>,
        /// Archived application bytes.
        plaintext: Zeroizing<Vec<u8>>,
    },
    /// A recipient-bound grant was consumed; archive fetches are available separately.
    HistoryGranted {
        /// Number of available archived segments.
        records: usize,
    },
    /// An explicitly granted encrypted archive index is ready for bounded reads.
    HistoryAvailable {
        /// Opaque durable import cursor.
        grant: HistoryGrantId,
        /// Immutable number of authorized segments.
        records: u64,
    },
    /// A fresh era was installed and the selected private ticket was consumed.
    EraInstalled {
        /// Installed checkpoint.
        era: Id,
        /// Monotonic era sequence.
        sequence: u64,
    },
    /// Receiving inventory was atomically installed. Readiness is already in the outbox.
    InventoryInstalled {
        /// Authorized catalog identifier.
        catalog: Id,
    },
    /// A fresh entropy contribution was installed without changing the era.
    ContributionInstalled {
        /// Full contribution identifier.
        contribution: Id,
    },
    /// Validated ciphertext remains pending until a local resource budget is available.
    BudgetLimited,
    /// Local replay reached its work budget. Call `retry_pending` to continue.
    WorkRemaining,
    /// The record references an unknown era. Run begin_sync/finish_sync; the ciphertext is queued.
    SyncRequired,
    /// Global membership metadata is required for an authoring/cover-validation operation.
    MembershipRequired {
        /// Authenticated era whose private view is needed.
        era: Id,
    },
    /// An authenticated control object was processed (possibly an immutable retry).
    Processed {
        /// Ciphertext object identifier.
        id: Id,
    },
    /// Processing is deferred and the original ciphertext remains in the bounded pending queue.
    Fetch(Fetch),
    /// A queued object failed authentication or limits; other pending work can still proceed.
    Rejected {
        /// Failed ciphertext object.
        id: Id,
        /// Nonsecret reason.
        reason: String,
    },
}
#[derive(Clone, Serialize, Deserialize)]
struct State {
    version: u32,
    directory_nodes: BTreeMap<Id, DirectoryNode>,
    directory_proofs: BTreeMap<Id, RosterProof>,
    credential_records: BTreeMap<Id, Record>,
    bootstrap_requests: BTreeMap<Id, (Id, u64)>,
    membership_views: BTreeMap<Id, crate::shared::Value<Vec<Credential>>>,
    published_nodes: BTreeSet<Id>,
    published_credentials: BTreeSet<Id>,
    known_identities: BTreeMap<Id, Credential>,
    mailbox_cursor: u64,
    enrollment_deliveries: BTreeMap<Id, crate::EnrollmentDelivery>,
    config: GroupConfig,
    identity: Credential,
    signing: Secret,
    enrollment: Secret,
    history_key: Secret,
    archives: BTreeMap<Id, ArchiveCapability>,
    offer: Offer,
    catalogs: BTreeMap<Id, CatalogState>,
    keys: BTreeMap<Id, Secret>,
    aliases: BTreeSet<Id>,
    consumed: BTreeSet<Id>,
    reserved: BTreeSet<Id>,
    setup: Option<Setup>,
    prepared: Option<Prepared>,
    session: Option<Session>,
    past_sessions: BTreeMap<Id, Session>,
    forgotten_eras: BTreeSet<Id>,
    target: Option<FinalityCertificate>,
    challenge: Option<Id>,
    outbox: BTreeMap<Id, Outbound>,
    objects: BTreeMap<Id, Record>,
    pending: BTreeMap<Id, Record>,
    seen: BTreeSet<Id>,
    produced: BTreeMap<Id, (u64, Id)>,
    now: u64,
    enrollment_reserves: BTreeMap<Id, (Offer, Secret)>,
    mailbox_cursors: BTreeMap<Id, u64>,
    retired_catalogs: BTreeSet<Id>,
    retirement_commitments: BTreeMap<Id, Id>,
    maintenance_plan: Option<crate::InventoryPlan>,
    maintenance_base: Option<Id>,
    maintenance_tickets: Option<u32>,
    pending_inventory_work: Option<Id>,
    completed_inventory_work: BTreeMap<Id, Vec<Id>>,
    public_key_catalogs: BTreeMap<Id, Id>,
    bootstrap_salts: BTreeMap<Id, Id>,
    control_keys: BTreeMap<Id, Secret>,
    node_metadata: BTreeMap<Id, Secret>,
    catalog_metadata: BTreeMap<Id, Secret>,
    setup_envelope_keys: BTreeMap<Id, Secret>,
    archive_order: BTreeMap<Id, pages::ArchiveOrder>,
    history_exports: BTreeMap<Id, pages::HistoryExport>,
    history_imports: BTreeMap<Id, pages::HistoryImport>,
    archive_vault: Option<Id>,
    extensions: BTreeMap<u8, Secret>,
}
#[derive(Clone, Serialize, Deserialize)]
struct StateV7 {
    version: u32,
    directory_nodes: BTreeMap<Id, DirectoryNode>,
    directory_proofs: BTreeMap<Id, RosterProof>,
    credential_records: BTreeMap<Id, Record>,
    bootstrap_requests: BTreeMap<Id, (Id, u64)>,
    membership_views: BTreeMap<Id, crate::shared::Value<Vec<Credential>>>,
    published_nodes: BTreeSet<Id>,
    published_credentials: BTreeSet<Id>,
    known_identities: BTreeMap<Id, Credential>,
    mailbox_cursor: u64,
    enrollment_deliveries: BTreeMap<Id, crate::EnrollmentDelivery>,
    config: GroupConfig,
    identity: Credential,
    signing: Secret,
    enrollment: Secret,
    history_key: Secret,
    archives: BTreeMap<Id, crate::history::ArchiveCapabilityV1>,
    offer: Offer,
    catalogs: BTreeMap<Id, CatalogState>,
    keys: BTreeMap<Id, Secret>,
    aliases: BTreeSet<Id>,
    consumed: BTreeSet<Id>,
    reserved: BTreeSet<Id>,
    setup: Option<Setup>,
    prepared: Option<Prepared>,
    session: Option<Session>,
    past_sessions: BTreeMap<Id, Session>,
    forgotten_eras: BTreeSet<Id>,
    target: Option<FinalityCertificate>,
    challenge: Option<Id>,
    outbox: BTreeMap<Id, Outbound>,
    objects: BTreeMap<Id, Record>,
    pending: BTreeMap<Id, Record>,
    seen: BTreeSet<Id>,
    produced: BTreeMap<Id, (u64, Id)>,
    now: u64,
    enrollment_reserves: BTreeMap<Id, (Offer, Secret)>,
    mailbox_cursors: BTreeMap<Id, u64>,
    retired_catalogs: BTreeSet<Id>,
    retirement_commitments: BTreeMap<Id, Id>,
    maintenance_plan: Option<crate::InventoryPlan>,
    maintenance_base: Option<Id>,
    maintenance_tickets: Option<u32>,
    pending_inventory_work: Option<Id>,
    completed_inventory_work: BTreeMap<Id, Vec<Id>>,
    public_key_catalogs: BTreeMap<Id, Id>,
    bootstrap_salts: BTreeMap<Id, Id>,
    control_keys: BTreeMap<Id, Secret>,
    node_metadata: BTreeMap<Id, Secret>,
    catalog_metadata: BTreeMap<Id, Secret>,
    setup_envelope_keys: BTreeMap<Id, Secret>,
    archive_order: BTreeMap<Id, pages::ArchiveOrder>,
    history_exports: BTreeMap<Id, pages::HistoryExport>,
    history_imports: BTreeMap<Id, pages::HistoryImportV1>,
    archive_vault: Option<Id>,
    extensions: BTreeMap<u8, Secret>,
}
impl StateV7 {
    fn upgrade(self) -> State {
        State {
            version: 8,
            directory_nodes: self.directory_nodes,
            directory_proofs: self.directory_proofs,
            credential_records: self.credential_records,
            bootstrap_requests: self.bootstrap_requests,
            membership_views: self.membership_views,
            published_nodes: self.published_nodes,
            published_credentials: self.published_credentials,
            known_identities: self.known_identities,
            mailbox_cursor: self.mailbox_cursor,
            enrollment_deliveries: self.enrollment_deliveries,
            config: self.config,
            identity: self.identity,
            signing: self.signing,
            enrollment: self.enrollment,
            history_key: self.history_key,
            archives: self
                .archives
                .into_iter()
                .map(|(id, c)| (id, c.upgrade()))
                .collect(),
            offer: self.offer,
            catalogs: self.catalogs,
            keys: self.keys,
            aliases: self.aliases,
            consumed: self.consumed,
            reserved: self.reserved,
            setup: self.setup,
            prepared: self.prepared,
            session: self.session,
            past_sessions: self.past_sessions,
            forgotten_eras: self.forgotten_eras,
            target: self.target,
            challenge: self.challenge,
            outbox: self.outbox,
            objects: self.objects,
            pending: self.pending,
            seen: self.seen,
            produced: self.produced,
            now: self.now,
            enrollment_reserves: self.enrollment_reserves,
            mailbox_cursors: self.mailbox_cursors,
            retired_catalogs: self.retired_catalogs,
            retirement_commitments: self.retirement_commitments,
            maintenance_plan: self.maintenance_plan,
            maintenance_base: self.maintenance_base,
            maintenance_tickets: self.maintenance_tickets,
            pending_inventory_work: self.pending_inventory_work,
            completed_inventory_work: self.completed_inventory_work,
            public_key_catalogs: self.public_key_catalogs,
            bootstrap_salts: self.bootstrap_salts,
            control_keys: self.control_keys,
            node_metadata: self.node_metadata,
            catalog_metadata: self.catalog_metadata,
            setup_envelope_keys: self.setup_envelope_keys,
            archive_order: self.archive_order,
            history_exports: self.history_exports,
            history_imports: self
                .history_imports
                .into_iter()
                .map(|(id, c)| (id, c.upgrade()))
                .collect(),
            archive_vault: self.archive_vault,
            extensions: self.extensions,
        }
    }
}

#[cfg(test)]
fn legacy_v7(state: &State) -> StateV7 {
    StateV7 {
        version: state.version,
        directory_nodes: state.directory_nodes.clone(),
        directory_proofs: state.directory_proofs.clone(),
        credential_records: state.credential_records.clone(),
        bootstrap_requests: state.bootstrap_requests.clone(),
        membership_views: state.membership_views.clone(),
        published_nodes: state.published_nodes.clone(),
        published_credentials: state.published_credentials.clone(),
        known_identities: state.known_identities.clone(),
        mailbox_cursor: state.mailbox_cursor,
        enrollment_deliveries: state.enrollment_deliveries.clone(),
        config: state.config.clone(),
        identity: state.identity.clone(),
        signing: state.signing.clone(),
        enrollment: state.enrollment.clone(),
        history_key: state.history_key.clone(),
        archives: state
            .archives
            .iter()
            .map(|(id, c)| (*id, c.into()))
            .collect(),
        offer: state.offer.clone(),
        catalogs: state.catalogs.clone(),
        keys: state.keys.clone(),
        aliases: state.aliases.clone(),
        consumed: state.consumed.clone(),
        reserved: state.reserved.clone(),
        setup: state.setup.clone(),
        prepared: state.prepared.clone(),
        session: state.session.clone(),
        past_sessions: state.past_sessions.clone(),
        forgotten_eras: state.forgotten_eras.clone(),
        target: state.target.clone(),
        challenge: state.challenge,
        outbox: state.outbox.clone(),
        objects: state.objects.clone(),
        pending: state.pending.clone(),
        seen: state.seen.clone(),
        produced: state.produced.clone(),
        now: state.now,
        enrollment_reserves: state.enrollment_reserves.clone(),
        mailbox_cursors: state.mailbox_cursors.clone(),
        retired_catalogs: state.retired_catalogs.clone(),
        retirement_commitments: state.retirement_commitments.clone(),
        maintenance_plan: state.maintenance_plan.clone(),
        maintenance_base: state.maintenance_base,
        maintenance_tickets: state.maintenance_tickets,
        pending_inventory_work: state.pending_inventory_work,
        completed_inventory_work: state.completed_inventory_work.clone(),
        public_key_catalogs: state.public_key_catalogs.clone(),
        bootstrap_salts: state.bootstrap_salts.clone(),
        control_keys: state.control_keys.clone(),
        node_metadata: state.node_metadata.clone(),
        catalog_metadata: state.catalog_metadata.clone(),
        setup_envelope_keys: state.setup_envelope_keys.clone(),
        archive_order: state.archive_order.clone(),
        history_exports: state.history_exports.clone(),
        history_imports: state
            .history_imports
            .iter()
            .map(|(id, c)| (*id, c.legacy()))
            .collect(),
        archive_vault: state.archive_vault,
        extensions: state.extensions.clone(),
    }
}

#[derive(Clone, Serialize, Deserialize)]
struct StateV6 {
    version: u32,
    directory_nodes: BTreeMap<Id, DirectoryNode>,
    directory_proofs: BTreeMap<Id, RosterProof>,
    credential_records: BTreeMap<Id, Record>,
    bootstrap_requests: BTreeMap<Id, (Id, u64)>,
    membership_views: BTreeMap<Id, crate::shared::Value<Vec<Credential>>>,
    published_nodes: BTreeSet<Id>,
    published_credentials: BTreeSet<Id>,
    known_identities: BTreeMap<Id, Credential>,
    mailbox_cursor: u64,
    enrollment_deliveries: BTreeMap<Id, crate::EnrollmentDelivery>,
    config: GroupConfig,
    identity: Credential,
    signing: Secret,
    enrollment: Secret,
    history_key: Secret,
    archives: BTreeMap<Id, crate::history::ArchiveCapabilityV1>,
    offer: Offer,
    catalogs: BTreeMap<Id, CatalogState>,
    keys: BTreeMap<Id, Secret>,
    aliases: BTreeSet<Id>,
    consumed: BTreeSet<Id>,
    reserved: BTreeSet<Id>,
    setup: Option<Setup>,
    prepared: Option<Prepared>,
    session: Option<Session>,
    past_sessions: BTreeMap<Id, Session>,
    forgotten_eras: BTreeSet<Id>,
    target: Option<FinalityCertificate>,
    challenge: Option<Id>,
    outbox: BTreeMap<Id, Outbound>,
    objects: BTreeMap<Id, Record>,
    pending: BTreeMap<Id, Record>,
    seen: BTreeSet<Id>,
    produced: BTreeMap<Id, (u64, Id)>,
    now: u64,
    enrollment_reserves: BTreeMap<Id, (Offer, Secret)>,
    mailbox_cursors: BTreeMap<Id, u64>,
    retired_catalogs: BTreeSet<Id>,
    retirement_commitments: BTreeMap<Id, Id>,
    maintenance_plan: Option<crate::InventoryPlan>,
    maintenance_base: Option<Id>,
    maintenance_tickets: Option<u32>,
    pending_inventory_work: Option<Id>,
    completed_inventory_work: BTreeMap<Id, Vec<Id>>,
    public_key_catalogs: BTreeMap<Id, Id>,
    bootstrap_salts: BTreeMap<Id, Id>,
    control_keys: BTreeMap<Id, Secret>,
    node_metadata: BTreeMap<Id, Secret>,
    catalog_metadata: BTreeMap<Id, Secret>,
    setup_envelope_keys: BTreeMap<Id, Secret>,
    archive_order: BTreeMap<Id, pages::ArchiveOrder>,
    history_exports: BTreeMap<Id, pages::HistoryExport>,
    history_imports: BTreeMap<Id, pages::HistoryImportV1>,
    archive_vault: Option<Id>,
}

impl StateV6 {
    fn upgrade(self) -> State {
        State {
            version: 8,
            directory_nodes: self.directory_nodes,
            directory_proofs: self.directory_proofs,
            credential_records: self.credential_records,
            bootstrap_requests: self.bootstrap_requests,
            membership_views: self.membership_views,
            published_nodes: self.published_nodes,
            published_credentials: self.published_credentials,
            known_identities: self.known_identities,
            mailbox_cursor: self.mailbox_cursor,
            enrollment_deliveries: self.enrollment_deliveries,
            config: self.config,
            identity: self.identity,
            signing: self.signing,
            enrollment: self.enrollment,
            history_key: self.history_key,
            archives: self
                .archives
                .into_iter()
                .map(|(id, c)| (id, c.upgrade()))
                .collect(),
            offer: self.offer,
            catalogs: self.catalogs,
            keys: self.keys,
            aliases: self.aliases,
            consumed: self.consumed,
            reserved: self.reserved,
            setup: self.setup,
            prepared: self.prepared,
            session: self.session,
            past_sessions: self.past_sessions,
            forgotten_eras: self.forgotten_eras,
            target: self.target,
            challenge: self.challenge,
            outbox: self.outbox,
            objects: self.objects,
            pending: self.pending,
            seen: self.seen,
            produced: self.produced,
            now: self.now,
            enrollment_reserves: self.enrollment_reserves,
            mailbox_cursors: self.mailbox_cursors,
            retired_catalogs: self.retired_catalogs,
            retirement_commitments: self.retirement_commitments,
            maintenance_plan: self.maintenance_plan,
            maintenance_base: self.maintenance_base,
            maintenance_tickets: self.maintenance_tickets,
            pending_inventory_work: self.pending_inventory_work,
            completed_inventory_work: self.completed_inventory_work,
            public_key_catalogs: self.public_key_catalogs,
            bootstrap_salts: self.bootstrap_salts,
            control_keys: self.control_keys,
            node_metadata: self.node_metadata,
            catalog_metadata: self.catalog_metadata,
            setup_envelope_keys: self.setup_envelope_keys,
            archive_order: self.archive_order,
            history_exports: self.history_exports,
            history_imports: self
                .history_imports
                .into_iter()
                .map(|(id, c)| (id, c.upgrade()))
                .collect(),
            archive_vault: self.archive_vault,
            extensions: BTreeMap::new(),
        }
    }
}
#[derive(Clone, Serialize, Deserialize)]
struct StateV5 {
    version: u32,
    directory_nodes: BTreeMap<Id, DirectoryNode>,
    directory_proofs: BTreeMap<Id, RosterProof>,
    credential_records: BTreeMap<Id, Record>,
    bootstrap_requests: BTreeMap<Id, (Id, u64)>,
    membership_views: BTreeMap<Id, crate::shared::Value<Vec<Credential>>>,
    published_nodes: BTreeSet<Id>,
    published_credentials: BTreeSet<Id>,
    known_identities: BTreeMap<Id, Credential>,
    mailbox_cursor: u64,
    enrollment_deliveries: BTreeMap<Id, crate::EnrollmentDelivery>,
    config: GroupConfig,
    identity: Credential,
    signing: Secret,
    enrollment: Secret,
    history_key: Secret,
    archives: BTreeMap<Id, crate::history::ArchiveCapabilityV1>,
    offer: Offer,
    catalogs: BTreeMap<Id, CatalogState>,
    keys: BTreeMap<Id, Secret>,
    aliases: BTreeSet<Id>,
    consumed: BTreeSet<Id>,
    reserved: BTreeSet<Id>,
    setup: Option<Setup>,
    prepared: Option<Prepared>,
    session: Option<Session>,
    past_sessions: BTreeMap<Id, Session>,
    forgotten_eras: BTreeSet<Id>,
    target: Option<FinalityCertificate>,
    challenge: Option<Id>,
    outbox: BTreeMap<Id, Outbound>,
    objects: BTreeMap<Id, Record>,
    pending: BTreeMap<Id, Record>,
    seen: BTreeSet<Id>,
    produced: BTreeMap<Id, (u64, Id)>,
    now: u64,
    enrollment_reserves: BTreeMap<Id, (Offer, Secret)>,
    mailbox_cursors: BTreeMap<Id, u64>,
    retired_catalogs: BTreeSet<Id>,
    retirement_commitments: BTreeMap<Id, Id>,
    maintenance_plan: Option<crate::InventoryPlan>,
    maintenance_base: Option<Id>,
    maintenance_tickets: Option<u32>,
    pending_inventory_work: Option<Id>,
    completed_inventory_work: BTreeMap<Id, Vec<Id>>,
    public_key_catalogs: BTreeMap<Id, Id>,
    bootstrap_salts: BTreeMap<Id, Id>,
    control_keys: BTreeMap<Id, Secret>,
    node_metadata: BTreeMap<Id, Secret>,
    catalog_metadata: BTreeMap<Id, Secret>,
    setup_envelope_keys: BTreeMap<Id, Secret>,
    archive_order: BTreeMap<Id, pages::ArchiveOrder>,
    history_exports: BTreeMap<Id, pages::HistoryExport>,
    history_imports: BTreeMap<Id, pages::HistoryImportV1>,
}
impl StateV5 {
    fn upgrade(self) -> State {
        State {
            version: 8,
            directory_nodes: self.directory_nodes,
            directory_proofs: self.directory_proofs,
            credential_records: self.credential_records,
            bootstrap_requests: self.bootstrap_requests,
            membership_views: self.membership_views,
            published_nodes: self.published_nodes,
            published_credentials: self.published_credentials,
            known_identities: self.known_identities,
            mailbox_cursor: self.mailbox_cursor,
            enrollment_deliveries: self.enrollment_deliveries,
            config: self.config,
            identity: self.identity,
            signing: self.signing,
            enrollment: self.enrollment,
            history_key: self.history_key,
            archives: self
                .archives
                .into_iter()
                .map(|(id, c)| (id, c.upgrade()))
                .collect(),
            offer: self.offer,
            catalogs: self.catalogs,
            keys: self.keys,
            aliases: self.aliases,
            consumed: self.consumed,
            reserved: self.reserved,
            setup: self.setup,
            prepared: self.prepared,
            session: self.session,
            past_sessions: self.past_sessions,
            forgotten_eras: self.forgotten_eras,
            target: self.target,
            challenge: self.challenge,
            outbox: self.outbox,
            objects: self.objects,
            pending: self.pending,
            seen: self.seen,
            produced: self.produced,
            now: self.now,
            enrollment_reserves: self.enrollment_reserves,
            mailbox_cursors: self.mailbox_cursors,
            retired_catalogs: self.retired_catalogs,
            retirement_commitments: self.retirement_commitments,
            maintenance_plan: self.maintenance_plan,
            maintenance_base: self.maintenance_base,
            maintenance_tickets: self.maintenance_tickets,
            pending_inventory_work: self.pending_inventory_work,
            completed_inventory_work: self.completed_inventory_work,
            public_key_catalogs: self.public_key_catalogs,
            bootstrap_salts: self.bootstrap_salts,
            control_keys: self.control_keys,
            node_metadata: self.node_metadata,
            catalog_metadata: self.catalog_metadata,
            setup_envelope_keys: self.setup_envelope_keys,
            archive_order: self.archive_order,
            history_exports: self.history_exports,
            history_imports: self
                .history_imports
                .into_iter()
                .map(|(id, c)| (id, c.upgrade()))
                .collect(),
            archive_vault: None,
            extensions: BTreeMap::new(),
        }
    }
}
#[derive(Clone, Serialize, Deserialize)]
struct StateV4 {
    version: u32,
    directory_nodes: BTreeMap<Id, DirectoryNode>,
    directory_proofs: BTreeMap<Id, RosterProof>,
    credential_records: BTreeMap<Id, Record>,
    bootstrap_requests: BTreeMap<Id, (Id, u64)>,
    membership_views: BTreeMap<Id, crate::shared::Value<Vec<Credential>>>,
    published_nodes: BTreeSet<Id>,
    published_credentials: BTreeSet<Id>,
    known_identities: BTreeMap<Id, Credential>,
    mailbox_cursor: u64,
    enrollment_deliveries: BTreeMap<Id, crate::EnrollmentDelivery>,
    config: GroupConfig,
    identity: Credential,
    signing: Secret,
    enrollment: Secret,
    history_key: Secret,
    archives: BTreeMap<Id, crate::history::ArchiveCapabilityV1>,
    offer: Offer,
    catalogs: BTreeMap<Id, CatalogState>,
    keys: BTreeMap<Id, Secret>,
    aliases: BTreeSet<Id>,
    consumed: BTreeSet<Id>,
    reserved: BTreeSet<Id>,
    setup: Option<Setup>,
    prepared: Option<Prepared>,
    session: Option<Session>,
    past_sessions: BTreeMap<Id, Session>,
    forgotten_eras: BTreeSet<Id>,
    target: Option<FinalityCertificate>,
    challenge: Option<Id>,
    outbox: BTreeMap<Id, Outbound>,
    objects: BTreeMap<Id, Record>,
    pending: BTreeMap<Id, Record>,
    seen: BTreeSet<Id>,
    produced: BTreeMap<Id, (u64, Id)>,
    now: u64,
    enrollment_reserves: BTreeMap<Id, (Offer, Secret)>,
    mailbox_cursors: BTreeMap<Id, u64>,
    retired_catalogs: BTreeSet<Id>,
    retirement_commitments: BTreeMap<Id, Id>,
    maintenance_plan: Option<crate::InventoryPlan>,
    maintenance_base: Option<Id>,
    maintenance_tickets: Option<u32>,
    pending_inventory_work: Option<Id>,
    completed_inventory_work: BTreeMap<Id, Vec<Id>>,
    public_key_catalogs: BTreeMap<Id, Id>,
    bootstrap_salts: BTreeMap<Id, Id>,
    control_keys: BTreeMap<Id, Secret>,
    node_metadata: BTreeMap<Id, Secret>,
    catalog_metadata: BTreeMap<Id, Secret>,
    setup_envelope_keys: BTreeMap<Id, Secret>,
}
impl StateV4 {
    fn upgrade(self) -> State {
        State {
            version: 8,
            directory_nodes: self.directory_nodes,
            directory_proofs: self.directory_proofs,
            credential_records: self.credential_records,
            bootstrap_requests: self.bootstrap_requests,
            membership_views: self.membership_views,
            published_nodes: self.published_nodes,
            published_credentials: self.published_credentials,
            known_identities: self.known_identities,
            mailbox_cursor: self.mailbox_cursor,
            enrollment_deliveries: self.enrollment_deliveries,
            config: self.config,
            identity: self.identity,
            signing: self.signing,
            enrollment: self.enrollment,
            history_key: self.history_key,
            archives: self
                .archives
                .into_iter()
                .map(|(id, c)| (id, c.upgrade()))
                .collect(),
            offer: self.offer,
            catalogs: self.catalogs,
            keys: self.keys,
            aliases: self.aliases,
            consumed: self.consumed,
            reserved: self.reserved,
            setup: self.setup,
            prepared: self.prepared,
            session: self.session,
            past_sessions: self.past_sessions,
            forgotten_eras: self.forgotten_eras,
            target: self.target,
            challenge: self.challenge,
            outbox: self.outbox,
            objects: self.objects,
            pending: self.pending,
            seen: self.seen,
            produced: self.produced,
            now: self.now,
            enrollment_reserves: self.enrollment_reserves,
            mailbox_cursors: self.mailbox_cursors,
            retired_catalogs: self.retired_catalogs,
            retirement_commitments: self.retirement_commitments,
            maintenance_plan: self.maintenance_plan,
            maintenance_base: self.maintenance_base,
            maintenance_tickets: self.maintenance_tickets,
            pending_inventory_work: self.pending_inventory_work,
            completed_inventory_work: self.completed_inventory_work,
            public_key_catalogs: self.public_key_catalogs,
            bootstrap_salts: self.bootstrap_salts,
            control_keys: self.control_keys,
            node_metadata: self.node_metadata,
            catalog_metadata: self.catalog_metadata,
            setup_envelope_keys: self.setup_envelope_keys,
            archive_order: BTreeMap::new(),
            history_exports: BTreeMap::new(),
            history_imports: BTreeMap::new(),
            archive_vault: None,
            extensions: BTreeMap::new(),
        }
    }
}
#[derive(Serialize, Deserialize)]
struct StateV3 {
    version: u32,
    directory_nodes: BTreeMap<Id, DirectoryNode>,
    directory_proofs: BTreeMap<Id, RosterProof>,
    credential_records: BTreeMap<Id, Record>,
    bootstrap_requests: BTreeMap<Id, (Id, u64)>,
    membership_views: BTreeMap<Id, crate::shared::Value<Vec<Credential>>>,
    published_nodes: BTreeSet<Id>,
    published_credentials: BTreeSet<Id>,
    known_identities: BTreeMap<Id, Credential>,
    mailbox_cursor: u64,
    enrollment_deliveries: BTreeMap<Id, crate::EnrollmentDelivery>,
    config: GroupConfig,
    identity: Credential,
    signing: Secret,
    enrollment: Secret,
    history_key: Secret,
    archives: BTreeMap<Id, crate::history::ArchiveCapabilityV1>,
    offer: Offer,
    catalogs: BTreeMap<Id, CatalogState>,
    keys: BTreeMap<Id, Secret>,
    aliases: BTreeSet<Id>,
    consumed: BTreeSet<Id>,
    reserved: BTreeSet<Id>,
    setup: Option<Setup>,
    prepared: Option<Prepared>,
    session: Option<Session>,
    past_sessions: BTreeMap<Id, Session>,
    forgotten_eras: BTreeSet<Id>,
    target: Option<FinalityCertificate>,
    challenge: Option<Id>,
    outbox: BTreeMap<Id, Outbound>,
    objects: BTreeMap<Id, Record>,
    pending: BTreeMap<Id, Record>,
    seen: BTreeSet<Id>,
    produced: BTreeMap<Id, (u64, Id)>,
    now: u64,
    enrollment_reserves: BTreeMap<Id, (Offer, Secret)>,
    mailbox_cursors: BTreeMap<Id, u64>,
    retired_catalogs: BTreeSet<Id>,
    retirement_commitments: BTreeMap<Id, Id>,
    maintenance_plan: Option<crate::InventoryPlan>,
    maintenance_base: Option<Id>,
    maintenance_tickets: Option<u32>,
    pending_inventory_work: Option<Id>,
    completed_inventory_work: BTreeMap<Id, Vec<Id>>,
    public_key_catalogs: BTreeMap<Id, Id>,
}
impl StateV3 {
    fn upgrade(self) -> State {
        State {
            version: 8,
            directory_nodes: self.directory_nodes,
            directory_proofs: self.directory_proofs,
            credential_records: self.credential_records,
            bootstrap_requests: self.bootstrap_requests,
            membership_views: self.membership_views,
            published_nodes: self.published_nodes,
            published_credentials: self.published_credentials,
            known_identities: self.known_identities,
            mailbox_cursor: self.mailbox_cursor,
            enrollment_deliveries: self.enrollment_deliveries,
            config: self.config,
            identity: self.identity,
            signing: self.signing,
            enrollment: self.enrollment,
            history_key: self.history_key,
            archives: self
                .archives
                .into_iter()
                .map(|(id, c)| (id, c.upgrade()))
                .collect(),
            offer: self.offer,
            catalogs: self.catalogs,
            keys: self.keys,
            aliases: self.aliases,
            consumed: self.consumed,
            reserved: self.reserved,
            setup: self.setup,
            prepared: self.prepared,
            session: self.session,
            past_sessions: self.past_sessions,
            forgotten_eras: self.forgotten_eras,
            target: self.target,
            challenge: self.challenge,
            outbox: self.outbox,
            objects: self.objects,
            pending: self.pending,
            seen: self.seen,
            produced: self.produced,
            now: self.now,
            enrollment_reserves: self.enrollment_reserves,
            mailbox_cursors: self.mailbox_cursors,
            retired_catalogs: self.retired_catalogs,
            retirement_commitments: self.retirement_commitments,
            maintenance_plan: self.maintenance_plan,
            maintenance_base: self.maintenance_base,
            maintenance_tickets: self.maintenance_tickets,
            pending_inventory_work: self.pending_inventory_work,
            completed_inventory_work: self.completed_inventory_work,
            public_key_catalogs: self.public_key_catalogs,
            bootstrap_salts: BTreeMap::new(),
            control_keys: BTreeMap::new(),
            node_metadata: BTreeMap::new(),
            catalog_metadata: BTreeMap::new(),
            setup_envelope_keys: BTreeMap::new(),
            archive_order: BTreeMap::new(),
            history_exports: BTreeMap::new(),
            history_imports: BTreeMap::new(),
            archive_vault: None,
            extensions: BTreeMap::new(),
        }
    }
}

#[derive(Serialize, Deserialize)]
struct StateV2 {
    version: u32,
    directory_nodes: BTreeMap<Id, DirectoryNode>,
    directory_proofs: BTreeMap<Id, RosterProof>,
    credential_records: BTreeMap<Id, Record>,
    bootstrap_requests: BTreeMap<Id, (Id, u64)>,
    membership_views: BTreeMap<Id, crate::shared::Value<Vec<Credential>>>,
    published_nodes: BTreeSet<Id>,
    published_credentials: BTreeSet<Id>,
    known_identities: BTreeMap<Id, Credential>,
    mailbox_cursor: u64,
    enrollment_deliveries: BTreeMap<Id, crate::EnrollmentDelivery>,
    config: GroupConfig,
    identity: Credential,
    signing: Secret,
    enrollment: Secret,
    history_key: Secret,
    archives: BTreeMap<Id, crate::history::ArchiveCapabilityV1>,
    offer: Offer,
    catalogs: BTreeMap<Id, CatalogState>,
    keys: BTreeMap<Id, Secret>,
    aliases: BTreeSet<Id>,
    consumed: BTreeSet<Id>,
    reserved: BTreeSet<Id>,
    setup: Option<Setup>,
    prepared: Option<Prepared>,
    session: Option<Session>,
    past_sessions: BTreeMap<Id, Session>,
    forgotten_eras: BTreeSet<Id>,
    target: Option<FinalityCertificate>,
    challenge: Option<Id>,
    outbox: BTreeMap<Id, Outbound>,
    objects: BTreeMap<Id, Record>,
    pending: BTreeMap<Id, Record>,
    seen: BTreeSet<Id>,
    produced: BTreeMap<Id, (u64, Id)>,
    now: u64,
}
impl StateV2 {
    fn upgrade(self) -> State {
        let public_key_catalogs = self
            .catalogs
            .iter()
            .flat_map(|(catalog, state)| {
                state.catalog.nodes.iter().flat_map(move |n| {
                    n.tickets
                        .iter()
                        .map(move |t| (crypto::hash(b"public key alias", &[&t.pk]), *catalog))
                })
            })
            .collect();
        State {
            version: 8,
            directory_nodes: self.directory_nodes,
            directory_proofs: self.directory_proofs,
            credential_records: self.credential_records,
            bootstrap_requests: self.bootstrap_requests,
            membership_views: self.membership_views,
            published_nodes: self.published_nodes,
            published_credentials: self.published_credentials,
            known_identities: self.known_identities,
            mailbox_cursor: self.mailbox_cursor,
            enrollment_deliveries: self.enrollment_deliveries,
            config: self.config,
            identity: self.identity,
            signing: self.signing,
            enrollment: self.enrollment,
            history_key: self.history_key,
            archives: self
                .archives
                .into_iter()
                .map(|(id, c)| (id, c.upgrade()))
                .collect(),
            offer: self.offer,
            catalogs: self.catalogs,
            keys: self.keys,
            aliases: self.aliases,
            consumed: self.consumed,
            reserved: self.reserved,
            setup: self.setup,
            prepared: self.prepared,
            session: self.session,
            past_sessions: self.past_sessions,
            forgotten_eras: self.forgotten_eras,
            target: self.target,
            challenge: self.challenge,
            outbox: self.outbox,
            objects: self.objects,
            pending: self.pending,
            seen: self.seen,
            produced: self.produced,
            now: self.now,
            enrollment_reserves: BTreeMap::new(),
            mailbox_cursors: BTreeMap::new(),
            retired_catalogs: BTreeSet::new(),
            retirement_commitments: BTreeMap::new(),
            maintenance_plan: None,
            maintenance_base: None,
            maintenance_tickets: None,
            pending_inventory_work: None,
            completed_inventory_work: BTreeMap::new(),
            public_key_catalogs,
            bootstrap_salts: BTreeMap::new(),
            control_keys: BTreeMap::new(),
            node_metadata: BTreeMap::new(),
            catalog_metadata: BTreeMap::new(),
            setup_envelope_keys: BTreeMap::new(),
            archive_order: BTreeMap::new(),
            history_exports: BTreeMap::new(),
            history_imports: BTreeMap::new(),
            archive_vault: None,
            extensions: BTreeMap::new(),
        }
    }
}

fn state_codec() -> impl Options {
    bincode::DefaultOptions::new()
        .with_fixint_encoding()
        .with_big_endian()
        .with_limit(128 * 1024 * 1024)
        .reject_trailing_bytes()
}
/// One group-specific device. Every operation loads and atomically commits opaque state.
/// The library generates all protocol messages; the application transports the outbox and feeds
/// fetched/delivered bytes to `receive`. Use a separate store and identity for every device.
pub struct Client<S: Store> {
    store: S,
    cache: std::cell::RefCell<Option<(SnapshotStamp, State)>>,
}
impl<S: Store> Client<S> {
    /// Initialize a new device; refuses to overwrite an existing identity or database.
    pub fn create(mut store: S, config: GroupConfig) -> Result<Self> {
        config.validate()?;
        if store.load()?.is_some() {
            return Err(Error::State);
        }
        let (pk, signing) = crypto::signing_keypair();
        let id = crypto::hash(b"device", &[&config.group, &pk]);
        let identity = Credential {
            id,
            pk,
            blind: crypto::random(),
            slot: u64::MAX,
        };
        let (enrollment_pk, enrollment) = crypto::kem_keypair();
        let (history_pk, history_key) = crypto::kem_keypair();
        let mut offer = Offer {
            credential: identity.clone(),
            enrollment: enrollment_pk,
            nonce: crypto::random(),
            history: history_pk,
            history_nonce: crypto::random(),
            signature: Vec::new(),
        };
        offer.signature = crypto::sign(&signing, &config.group, b"enrollment", &offer.body())?;
        let state = State {
            version: 8,
            directory_nodes: BTreeMap::new(),
            directory_proofs: BTreeMap::new(),
            credential_records: BTreeMap::new(),
            bootstrap_requests: BTreeMap::new(),
            membership_views: BTreeMap::new(),
            published_nodes: BTreeSet::new(),
            published_credentials: BTreeSet::new(),
            known_identities: BTreeMap::new(),
            mailbox_cursor: 0,
            enrollment_deliveries: BTreeMap::new(),
            config,
            identity,
            signing,
            enrollment,
            history_key,
            archives: BTreeMap::new(),
            offer,
            catalogs: BTreeMap::new(),
            keys: BTreeMap::new(),
            aliases: BTreeSet::new(),
            consumed: BTreeSet::new(),
            reserved: BTreeSet::new(),
            setup: None,
            prepared: None,
            session: None,
            past_sessions: BTreeMap::new(),
            forgotten_eras: BTreeSet::new(),
            target: None,
            challenge: None,
            outbox: BTreeMap::new(),
            objects: BTreeMap::new(),
            pending: BTreeMap::new(),
            seen: BTreeSet::new(),
            produced: BTreeMap::new(),
            now: 0,
            enrollment_reserves: BTreeMap::new(),
            mailbox_cursors: BTreeMap::new(),
            retired_catalogs: BTreeSet::new(),
            retirement_commitments: BTreeMap::new(),
            maintenance_plan: None,
            maintenance_base: None,
            maintenance_tickets: None,
            pending_inventory_work: None,
            completed_inventory_work: BTreeMap::new(),
            public_key_catalogs: BTreeMap::new(),
            bootstrap_salts: BTreeMap::new(),
            control_keys: BTreeMap::new(),
            node_metadata: BTreeMap::new(),
            catalog_metadata: BTreeMap::new(),
            setup_envelope_keys: BTreeMap::new(),
            archive_order: BTreeMap::new(),
            history_exports: BTreeMap::new(),
            history_imports: BTreeMap::new(),
            archive_vault: None,
            extensions: BTreeMap::new(),
        };
        let bytes = Zeroizing::new(
            state_codec()
                .serialize(&state)
                .map_err(|e| Error::Storage(e.to_string()))?,
        );
        store.commit(None, Snapshot { revision: 1, bytes }, &[])?;
        Ok(Self {
            store,
            cache: Default::default(),
        })
    }
    /// The backing store, for operation brackets (see `Store::begin_operation`).
    pub fn store(&self) -> &S {
        &self.store
    }
    /// Open an existing device after the storage adapter verifies its rollback witness.
    pub fn open(store: S) -> Result<Self> {
        let mut client = Self {
            store,
            cache: Default::default(),
        };
        let legacy = client
            .store
            .load()?
            .ok_or(Error::State)?
            .bytes
            .get(..4)
            .is_some_and(|v| {
                v == 2u32.to_be_bytes()
                    || v == 3u32.to_be_bytes()
                    || v == 4u32.to_be_bytes()
                    || v == 5u32.to_be_bytes()
                    || v == 6u32.to_be_bytes()
                    || v == 7u32.to_be_bytes()
            });
        let (rev, state) = client.load()?;
        if legacy {
            client.save(rev, &state)?;
        }
        Ok(client)
    }
    /// Recover ownership of the storage adapter, for application shutdown or restart.
    pub fn into_store(self) -> S {
        self.store
    }
    fn load(&self) -> Result<(u64, State)> {
        let _metric = crate::metrics::Span::new("client.load");
        let stamp = match self.store.state_stamp() {
            Ok(stamp) => stamp,
            Err(error) => {
                self.cache.borrow_mut().take();
                return Err(error);
            }
        };
        if let Some(stamp) = stamp {
            if let Some((cached, state)) = &*self.cache.borrow() {
                if *cached == stamp {
                    return Ok((stamp.revision, state.clone()));
                }
            }
        }
        // Retire a stale cached identity/key view before loading a changed or failed witness.
        self.cache.borrow_mut().take();

        let snapshot = self.store.load()?.ok_or(Error::State)?;
        let state = match snapshot.bytes.get(..4) {
            Some(v) if v == 2u32.to_be_bytes() => state_codec()
                .deserialize::<StateV2>(&snapshot.bytes)
                .map(StateV2::upgrade),
            Some(v) if v == 3u32.to_be_bytes() => state_codec()
                .deserialize::<StateV3>(&snapshot.bytes)
                .map(StateV3::upgrade),
            Some(v) if v == 4u32.to_be_bytes() => state_codec()
                .deserialize::<StateV4>(&snapshot.bytes)
                .map(StateV4::upgrade),
            Some(v) if v == 5u32.to_be_bytes() => state_codec()
                .deserialize::<StateV5>(&snapshot.bytes)
                .map(StateV5::upgrade),
            Some(v) if v == 6u32.to_be_bytes() => state_codec()
                .deserialize::<StateV6>(&snapshot.bytes)
                .map(StateV6::upgrade),
            Some(v) if v == 7u32.to_be_bytes() => state_codec()
                .deserialize::<StateV7>(&snapshot.bytes)
                .map(StateV7::upgrade),
            Some(v) if v == 8u32.to_be_bytes() => {
                state_codec().deserialize::<State>(&snapshot.bytes)
            }
            _ => return Err(Error::Storage("unsupported snapshot version".into())),
        }
        .map_err(|_| Error::Storage("invalid snapshot".into()))?;
        state.config.validate()?;
        if let Some(stamp) = stamp.filter(|stamp| stamp.revision == snapshot.revision) {
            *self.cache.borrow_mut() = Some((stamp, state.clone()));
        }
        Ok((snapshot.revision, state))
    }
    fn load_reserved(&self, expected: u64) -> Result<(u64, State)> {
        let current = self.load()?;
        if current.0 != expected {
            return Err(Error::Storage(
                "concurrent operation interrupted reservation".into(),
            ));
        }
        Ok(current)
    }
    fn save(&mut self, revision: u64, state: &State) -> Result<()> {
        self.save_messages(revision, state, &[])
    }
    fn save_messages(
        &mut self,
        revision: u64,
        state: &State,
        messages: &[ReceivedMessage<'_>],
    ) -> Result<()> {
        let _metric = crate::metrics::Span::new("client.save");
        let previous = self.cache.borrow_mut().take();
        state.check_limits()?;
        let reuse = self.store.section_layout()? == Some(State::section_layout());
        let sections = state.sections(
            previous
                .as_ref()
                .filter(|(stamp, _)| reuse && stamp.revision == revision)
                .map(|(_, s)| s),
        )?;
        // No superseded decoded secret may survive the storage/witness boundary.
        drop(previous);
        self.store.commit_sections(
            Some(revision),
            revision.checked_add(1).ok_or(Error::Limit)?,
            State::section_layout(),
            sections,
            messages,
        )?;
        if let Ok(Some(stamp)) = self.store.state_stamp() {
            if stamp.revision == revision + 1 {
                *self.cache.borrow_mut() = Some((stamp, state.clone()));
            }
        }
        Ok(())
    }

    fn save_events(&mut self, revision: u64, state: &State, events: &[Event]) -> Result<()> {
        let messages: Vec<_> = events
            .iter()
            .filter_map(|event| match event {
                Event::Message {
                    sender,
                    era,
                    era_sequence,
                    retained,
                    id,
                    plaintext,
                } => Some(ReceivedMessage {
                    id: *id,
                    sender: *sender,
                    era: *era,
                    era_sequence: Some(*era_sequence),
                    retained: *retained,
                    historical: false,
                    original_id: None,
                    plaintext,
                }),
                Event::HistoryMessage {
                    sender,
                    era,
                    era_sequence,
                    segment,
                    original_id,
                    plaintext,
                } => Some(ReceivedMessage {
                    id: *segment,
                    sender: *sender,
                    era: *era,
                    era_sequence: Some(*era_sequence),
                    retained: true,
                    historical: true,
                    original_id: *original_id,
                    plaintext,
                }),
                _ => None,
            })
            .collect();
        self.save_messages(revision, state, &messages)
    }
    /// Current local resource budgets, independent of authenticated history policy.
    pub fn limits(&self) -> Result<Limits> {
        Ok(self.load()?.1.config.limits)
    }
    /// Service bootstrap for a separately stored attachment job engine. Contains no endpoint
    /// signing, receiving or attachment decryption keys.
    pub fn delivery_config(&self) -> Result<crate::DeliveryConfig> {
        Ok(self.load()?.1.config.delivery_config())
    }
    /// Change local resource budgets without resetting ratchets or weakening authorization.
    /// Existing state must fit the new budgets. Fixed roster capacity cannot be changed here.
    pub fn set_limits(&mut self, limits: Limits) -> Result<()> {
        let (rev, mut s) = self.load()?;
        if limits.roster_capacity != s.config.limits.roster_capacity {
            return Err(Error::Unauthorized);
        }
        s.config.limits = limits;
        s.config.validate()?;
        self.save(rev, &s)
    }
    /// Current secret bootstrap for an independently authorized private invitation. It carries
    /// metadata lookup access and resource settings, never a live message/archive root.
    pub fn invitation_config(&self) -> Result<GroupConfig> {
        Ok(self.load()?.1.config)
    }
    /// Read application storage/query methods without exposing protocol internals.
    pub fn storage(&self) -> &S {
        &self.store
    }
    /// Permanently delete one locally retained application message `(id, historical)` without
    /// altering protocol state, replay markers, ratchet counters, or pagination monotonicity.
    pub fn purge_message(&mut self, id: Id, historical: bool) -> Result<bool> {
        self.store.purge_message(id, historical)
    }
    /// Permanently delete locally retained application messages with cursor `<= through` without
    /// altering protocol state, replay markers, ratchet counters, or pagination monotonicity.
    pub fn purge_messages_through(&mut self, through: i64) -> Result<u64> {
        self.store.purge_messages_through(through)
    }
    pub(crate) fn defer_record(&mut self, bytes: &[u8]) -> Result<()> {
        let (rev, mut s) = self.load()?;
        let record = Record::decode(bytes)?;
        record.validate(&s.config.group)?;
        s.pending.insert(record.id(), record);
        self.save(rev, &s)
    }
    /// This device's authenticated group identity.
    pub fn device_id(&self) -> Result<Id> {
        Ok(self.load()?.1.identity.id)
    }
    /// Current single-use enrollment offer. Every holder needs a fresh offer for each pool ceremony.
    pub fn join_request(&self) -> Result<JoinRequest> {
        Ok(JoinRequest {
            offer: self.load()?.1.offer,
        })
    }
    /// Create member-authenticated private roster access for an installed era. Servers know
    /// delivery tokens but cannot construct this request without a member's signing key.
    pub fn membership_request(&self, era: Option<Id>) -> Result<MembershipRequest> {
        let s = self.load()?.1;
        let session = match era {
            Some(id) => s
                .session
                .as_ref()
                .filter(|v| v.checkpoint.id() == id)
                .or_else(|| s.past_sessions.get(&id)),
            None => s.session.as_ref(),
        }
        .ok_or(Error::State)?;
        let mut request = MembershipRequest {
            group: s.config.group,
            capability: session
                .delivery
                .0
                .as_slice()
                .try_into()
                .map_err(|_| Error::State)?,
            era: session.checkpoint.id(),
            member: s.identity.id,
            nonce: crypto::random(),
            signature: Vec::new(),
        };
        request.signature = crypto::sign(
            &s.signing,
            &s.config.group,
            b"private membership request/1",
            &request.body(),
        )?;
        Ok(request)
    }
    /// Shared opaque mailbox to poll or subscribe to. Notifications contain full encrypted records.
    /// Setup packages and return wrappers are obtained through the separate fetch selectors.
    pub fn inbox(&self) -> Result<Fetch> {
        let (_, s) = self.load()?;
        Ok(s.fetch(s.inbox()))
    }
    /// Return immutable records already committed to storage. Upload using anonymous transport.
    pub fn outbox(&self) -> Result<Vec<Outbound>> {
        Ok(self.load()?.1.outbox.into_values().collect())
    }
    /// Acknowledge a durably stored service record; lost acknowledgments cause identical retries.
    pub fn acknowledge(&mut self, id: Id) -> Result<()> {
        let (rev, mut s) = self.load()?;
        s.outbox.remove(&id);
        self.save(rev, &s)
    }
    /// Acknowledge a completed immutable upload batch in one storage transaction. If a crash
    /// precedes this acknowledgement, retry the same already committed ciphertexts unchanged.
    pub fn acknowledge_many(&mut self, ids: &[Id]) -> Result<()> {
        let (rev, mut s) = self.load()?;
        for id in ids {
            s.outbox.remove(id);
        }
        self.save(rev, &s)
    }
    /// Advance local monotonic seconds and expire unused skipped keys after 30 minutes.
    /// Supply a monotonic application clock, including persisted elapsed time across restart.
    pub fn tick(&mut self, seconds: u64) -> Result<()> {
        let (rev, mut s) = self.load()?;
        if seconds < s.now {
            return Err(Error::State);
        }
        s.now = seconds;
        for session in s.session.iter_mut().chain(s.past_sessions.values_mut()) {
            for lane in session.lanes.values_mut() {
                lane.skipped
                    .retain(|_, (_, t)| seconds.saturating_sub(*t) < 1800);
            }
        }
        self.save(rev, &s)
    }
    /// Prepare independently generated node pools along this publisher's receiving-tree path.
    /// Every member prepares its own path for singleton fallback; all affected holders must be
    /// online to import pools. `producer` gets exclusive ticket assignment. Separate entry and
    /// entropy pools are created automatically. This commits encrypted setup artifacts only.
    pub fn prepare_cohort(
        &mut self,
        members: &[JoinRequest],
        producer: Id,
        tickets: u32,
    ) -> Result<SetupRequest> {
        self.prepare_scopes(members, producer, tickets, None, None)
    }
    /// Prepare only this publisher's assigned scopes in a shared immutable plan, avoiding
    /// duplicate ancestor pools. Every assigned publisher participates once per producer.
    pub fn prepare_inventory(
        &mut self,
        plan: &crate::InventoryPlan,
        offers: &[JoinRequest],
        producer: Id,
        tickets: u32,
    ) -> Result<SetupRequest> {
        let (_, state) = self.load()?;
        if plan.members().len() > state.config.limits.roster_capacity as usize {
            return Err(Error::Limit);
        }
        let required = plan.required_offers(state.identity.id, producer)?;
        let mut supplied: Vec<_> = offers.iter().map(JoinRequest::device_id).collect();
        supplied.sort();
        if !sorted(&supplied)
            || supplied
                .iter()
                .any(|id| plan.members().binary_search(id).is_err())
        {
            return Err(Error::Unauthorized);
        }
        let filtered: Vec<_> = offers
            .iter()
            .filter(|o| required.binary_search(&o.device_id()).is_ok())
            .cloned()
            .collect();
        if filtered.len() != required.len() {
            return Err(Error::Unauthorized);
        }
        self.prepare_scopes(&filtered, producer, tickets, Some(plan), None)
    }

    fn prepare_scopes(
        &mut self,
        members: &[JoinRequest],
        producer: Id,
        tickets: u32,
        plan: Option<&crate::InventoryPlan>,
        operation: Option<(Id, Id, Id)>,
    ) -> Result<SetupRequest> {
        let (rev, mut s) = self.load()?;
        if let Some((id, _, _)) = operation {
            s.check_inventory_operation_capacity(id)?;
        } else if s.has_prepared_inventory_operation()? {
            return Err(Error::Conflict);
        }
        if s.setup.is_some()
            || tickets == 0
            || tickets > 256
            || members.len() > s.config.limits.roster_capacity as usize
        {
            return Err(Error::Limit);
        }
        let mut offers: Vec<_> = members.iter().map(|m| m.offer.clone()).collect();
        offers.sort_by_key(|o| o.credential.id);
        let ids: Vec<_> = offers.iter().map(|o| o.credential.id).collect();
        if !sorted(&ids) || !ids.contains(&s.identity.id) || !ids.contains(&producer) {
            return Err(Error::Unauthorized);
        }
        for o in &offers {
            o.validate(&s.config.group)?;
        }
        for offer in &offers {
            s.known_identities
                .insert(offer.credential.id, offer.credential.clone());
        }
        let (generation, audiences) = if let Some(plan) = plan {
            (plan.generation, plan.scopes_for(s.identity.id))
        } else {
            let own = ids
                .iter()
                .position(|id| *id == s.identity.id)
                .ok_or(Error::Unauthorized)?;
            let mut audiences = BTreeSet::new();
            let mut block = 1;
            while block <= ids.len().next_power_of_two() {
                let start = (own / block) * block;
                let end = (start + block).min(ids.len());
                audiences.insert(ids[start..end].to_vec());
                block *= 2;
            }
            (crypto::random(), audiences.into_iter().collect())
        };
        if audiences.is_empty() {
            return Err(Error::Unauthorized);
        }
        let mut nodes = Vec::new();
        let mut private: BTreeMap<Id, Secret> = BTreeMap::new();
        let catalog_metadata = Secret::random();
        for audience in audiences {
            for purpose in 0..=1 {
                let mut n = Node {
                    id: [0; 32],
                    audience: audience.clone(),
                    producer,
                    purpose,
                    nonce: crypto::random(),
                    tickets: Vec::new(),
                };
                let metadata = Secret::random();
                n.nonce = crypto::hash(b"node metadata commitment/2", &[&metadata.0]);
                n.id = crypto::hash(b"receiving node", &[&n.scope(&s.config.group, &generation)]);
                s.control_keys
                    .insert(control_key_id(&metadata), metadata.clone());
                s.node_metadata.insert(n.id, metadata);
                for index in 0..tickets as u64 {
                    let (pk, key) = crypto::kem_keypair();
                    let id = crypto::hash(b"ticket", &[&n.id, &index.to_be_bytes(), &pk]);
                    private.insert(id, key);
                    n.tickets.push(Ticket { id, index, pk });
                }
                nodes.push(n);
            }
        }
        nodes.sort_by_key(|n| n.id);
        let catalog = Catalog {
            group: s.config.group,
            generation,
            publisher: s.identity.id,
            members: offers
                .iter()
                .filter(|o| o.credential.id == s.identity.id || o.credential.id == producer)
                .cloned()
                .collect(),
            nodes,
        };
        catalog.validate()?;
        let mut boxes = Vec::new();
        let mut refs: BTreeMap<Id, PoolRef> = BTreeMap::new();
        let catalog_id = catalog.id();
        s.control_keys
            .insert(control_key_id(&catalog_metadata), catalog_metadata.clone());
        s.catalog_metadata
            .insert(catalog_id, catalog_metadata.clone());
        for node in &catalog.nodes {
            let private_pool = PoolPrivate {
                catalog: catalog_id,
                node: node.id,
                keys: node
                    .tickets
                    .iter()
                    .map(|t| PrivateTicket {
                        id: t.id,
                        key: private[&t.id].clone(),
                    })
                    .collect(),
            };
            let key = Secret::random();
            let mut record = Record::new(s.config.group, 14, catalog_id, node.id);
            record.first = crypto::seal_derived(
                &key,
                b"private pool box",
                &record.public(),
                &Zeroizing::new(private_pool.encode()),
            )?;
            let out = s.outbound(record.clone(), record.id(), false)?;
            refs.insert(
                node.id,
                PoolRef {
                    node: node.id,
                    object: out.id,
                    key,
                },
            );
            boxes.push(out);
        }
        let mut records = Vec::new();
        for o in &offers {
            let boxes: Vec<_> = catalog
                .nodes
                .iter()
                .filter(|n| n.audience.contains(&o.credential.id))
                .map(|n| refs[&n.id].clone())
                .collect();
            if boxes.is_empty() && o.credential.id != producer {
                continue;
            }
            let p = Provision {
                catalog: catalog_id,
                recipient: o.credential.id,
                enrollment_nonce: o.nonce,
                boxes,
            };
            let scoped = ScopedProvision {
                provision: p,
                catalog_key: catalog_metadata.clone(),
                nodes: catalog
                    .nodes
                    .iter()
                    .filter(|n| {
                        n.audience.contains(&o.credential.id) || n.producer == o.credential.id
                    })
                    .map(|n| NodeMetadata {
                        node: n.id,
                        key: s.node_metadata[&n.id].clone(),
                    })
                    .collect(),
            };
            let (kem, shared) = crypto::encapsulate(&o.enrollment)?;
            let ctx = args(&[
                &s.config.group,
                &catalog_id,
                &o.credential.id,
                &o.nonce,
                &kem,
            ]);
            let cipher = crypto::seal_derived(
                &shared,
                b"pool enrollment/2",
                &ctx,
                &Zeroizing::new(scoped.encode()),
            )?;
            s.setup_envelope_keys.insert(o.nonce, shared);
            records.push(PreparedEnrollment {
                recipient: o.credential.id,
                nonce: o.nonce,
                kem,
                cipher,
            });
        }
        let request = SetupRequest {
            catalog: catalog.clone(),
        };
        if let Some(operation) = operation {
            s.start_inventory_operation(operation, catalog.id())?;
        }
        s.setup = Some(Setup {
            catalog,
            records,
            boxes,
        });
        self.save(rev, &s)?;
        Ok(request)
    }
    /// Private setup messages retained until the application confirms recipient acceptance.
    /// These survive a crash after service publication but before private forwarding.
    pub fn pending_enrollments(&self) -> Result<Vec<crate::EnrollmentDelivery>> {
        Ok(self.load()?.1.enrollment_deliveries.into_values().collect())
    }
    /// Acknowledge a batch of durably queued private deliveries atomically.
    pub fn acknowledge_enrollments(&mut self, selectors: &[Id]) -> Result<()> {
        let (rev, mut s) = self.load()?;
        for id in selectors {
            s.enrollment_deliveries.remove(id);
        }
        self.save(rev, &s)
    }
    /// Forget a private enrollment delivery only after its recipient durably accepts it.
    pub fn acknowledge_enrollment(&mut self, selector: Id) -> Result<()> {
        let (rev, mut s) = self.load()?;
        s.enrollment_deliveries.remove(&selector);
        self.save(rev, &s)
    }
    /// Abandon a proposal after independent rejection. Reserved tickets remain burned.
    /// If finality already accepted it, sync before attempting another membership change.
    pub fn abandon_proposal(&mut self) -> Result<()> {
        let (rev, mut s) = self.load()?;
        s.prepared = None;
        self.save(rev, &s)
    }
    /// Recover a prepared setup request after interruption without generating new pools.
    pub fn setup_request(&self) -> Result<SetupRequest> {
        Ok(SetupRequest {
            catalog: self.load()?.1.setup.ok_or(Error::State)?.catalog,
        })
    }
    /// Complete a ceremony and return recipient-addressed private setup messages.
    pub fn complete_inventory(
        &mut self,
        approval: SetupApproval,
    ) -> Result<Vec<crate::EnrollmentDelivery>> {
        let s = self.load()?.1;
        let setup = s.setup.as_ref().ok_or(Error::State)?;
        let recipients: Vec<_> = setup.records.iter().map(|r| r.recipient).collect();
        Ok(self
            .complete_cohort(approval)?
            .into_iter()
            .zip(recipients)
            .map(|(request, recipient)| crate::EnrollmentDelivery { recipient, request })
            .collect())
    }

    /// Publish the already encrypted pool ceremony after independent scope authorization.
    /// Returns opaque selectors to distribute to holders through the private setup channel.
    pub fn complete_cohort(&mut self, approval: SetupApproval) -> Result<Vec<Fetch>> {
        let (rev, mut s) = self.load()?;
        let prior = s.outbox.keys().copied().collect();
        let setup = s.setup.take().ok_or(Error::State)?;
        if approval.catalog != setup.catalog.id() {
            return Err(Error::Conflict);
        }
        crypto::verify(
            &s.config.authority,
            &s.config.group,
            b"pool authorization",
            &approval.catalog,
            &approval.signature,
        )?;
        let public = CatalogState {
            catalog: setup.catalog.clone().into(),
            approval: approval.signature.clone(),
            ready: BTreeMap::new(),
        };
        let metadata = s.control_record(10, [0; 32], approval.catalog, &public.encode())?;
        s.emit_dependencies(
            metadata,
            approval.catalog,
            false,
            vec![crypto::hash(b"catalog readiness", &[&approval.catalog])],
        )?;
        let mut fetches = Vec::new();
        let boxes: BTreeMap<_, _> = setup
            .boxes
            .iter()
            .map(|out| Ok((Record::decode(&out.bytes)?.key, out.id)))
            .collect::<Result<_>>()?;
        for out in setup.boxes {
            s.outbox.insert(out.id, out);
        }
        for enrollment in setup.records {
            let PreparedEnrollment {
                recipient,
                nonce,
                kem,
                cipher,
            } = enrollment;
            let mut package = Package {
                catalog_id: approval.catalog,
                recipient,
                enrollment_nonce: nonce,
                kem,
                cipher,
                approval: approval.signature.clone(),
                signature: Vec::new(),
            };
            package.signature = crypto::sign(
                &s.signing,
                &s.config.group,
                b"pool package",
                &package.signed_body(&s.config.group),
            )?;
            let body = package.encode();
            let scoped = s.setup_envelope_keys.contains_key(&nonce);
            let record = if let Some(key) = s.setup_envelope_keys.remove(&nonce) {
                s.recipient_control(
                    Record::new(s.config.group, 0, [0; 32], [0; 32]),
                    &package.kem,
                    &key,
                    &body,
                )?
            } else {
                s.control_record(0, [0; 32], [0; 32], &body)?
            };
            let selector = if scoped {
                crypto::random()
            } else {
                crypto::hash(b"enrollment selector", &[&s.config.lookup.0, &nonce])
            };
            let mut dependencies = vec![approval.catalog];
            dependencies.extend(
                setup
                    .catalog
                    .nodes
                    .iter()
                    .filter(|n| n.audience.contains(&recipient))
                    .map(|n| boxes[&n.id]),
            );
            let outbound = s.emit_dependencies(record, selector, false, dependencies)?;
            // Private enrollment names the exact ciphertext, not a lookup alias.
            // Delivery stores already index both. This lets recipients prove the
            // requested package was imported before acknowledging its queue item.
            let request = s.fetch(outbound.id);
            s.enrollment_deliveries.insert(
                request.selector,
                crate::EnrollmentDelivery {
                    recipient,
                    request: request.clone(),
                },
            );
            fetches.push(request);
        }
        if let Some(work) = s.pending_inventory_work.take() {
            s.completed_inventory_work
                .insert(work, fetches.iter().map(|f| f.selector).collect::<Vec<_>>());
        }
        s.finish_inventory_operation(approval.catalog, &fetches, &prior)?;
        self.save(rev, &s)?;
        Ok(fetches)
    }
    /// Prepare an exact-cover membership change or unchanged-membership renewal.
    /// Reservations are durable before encapsulation. Failed reservations are never reused.
    /// The complete ciphertext outbox is stored before a finality request is returned.
    pub fn prepare_era(&mut self, members: &[Id], policy: Policy) -> Result<FinalizationRequest> {
        self.prepare_era_capacity(members, policy, None, None)
    }
    /// Prepare explicit stable-slot directory growth with fresh independent era secrets.
    /// Retained slots are preserved; shrinking/reindexing and silent slot reuse are rejected.
    pub fn prepare_era_with_capacity(
        &mut self,
        members: &[Id],
        policy: Policy,
        capacity: u64,
    ) -> Result<FinalizationRequest> {
        self.prepare_era_capacity(members, policy, Some(capacity), None)
    }
    fn prepare_era_capacity(
        &mut self,
        members: &[Id],
        policy: Policy,
        requested: Option<u64>,
        layout: Option<Id>,
    ) -> Result<FinalizationRequest> {
        let (rev, mut s) = self.load()?;
        if s.prepared.is_some() {
            return Err(Error::State);
        }
        if s.session.is_some() {
            s.ensure_current()?;
            if s.past_sessions.len() >= s.config.limits.retained_eras {
                return Err(Error::Limit);
            }
        }
        let mut ids = members.to_vec();
        ids.sort();
        if !sorted(&ids) || !ids.contains(&s.identity.id) {
            return Err(Error::Unauthorized);
        }
        let cover = if let Some(generation) = layout {
            let mut fresh = s.clone();
            fresh
                .catalogs
                .retain(|_, c| c.catalog.generation == generation);
            fresh.select_cover(&ids, 0)?
        } else {
            s.select_cover(&ids, 0)?
        };
        let old = s.session.as_ref().map(|session| session.checkpoint.clone());
        if let Some(cp) = &old {
            if cp.roster.len() as u64 != cp.active_count {
                return Err(Error::MembershipRequired(cp.id()));
            }
        }
        let mut next = old.as_ref().map_or(0, |c| c.next_slot);
        let mut roster = Vec::new();
        for id in &ids {
            if let Some(c) = old
                .as_ref()
                .and_then(|cp| cp.roster.iter().find(|c| &c.id == id))
            {
                let mut credential = c.clone();
                if layout.is_some() {
                    credential.slot = roster.len() as u64;
                }
                roster.push(credential);
            } else {
                let mut c = s
                    .known_identities
                    .get(id)
                    .cloned()
                    .or_else(|| {
                        s.catalogs
                            .values()
                            .flat_map(|c| &c.catalog.members)
                            .find(|m| &m.credential.id == id)
                            .map(|o| o.credential.clone())
                    })
                    .ok_or(Error::Unauthorized)?;
                c.slot = next;
                next = next.checked_add(1).ok_or(Error::Limit)?;
                roster.push(c);
            }
        }
        if layout.is_some() {
            next = roster.len() as u64;
        }
        let capacity = requested.unwrap_or(s.config.limits.roster_capacity);
        if !directory::capacity_valid(capacity)
            || capacity < roster.len() as u64
            || (layout.is_none() && capacity < s.config.limits.roster_capacity)
        {
            return Err(Error::Unauthorized);
        }
        // Membership changes reblind active and empty slots. Ordinary renewals reuse the
        // hidden salt, preserving incremental publication without exposing removals.
        let nonce = if let Some(generation) = layout {
            if old.as_ref().is_none_or(|cp| cp.nonce == generation) {
                return Err(Error::Conflict);
            }
            generation
        } else if let Some(cp) = &old {
            if cp.capacity == capacity
                && cp
                    .roster
                    .iter()
                    .map(|c| c.id)
                    .eq(roster.iter().map(|c| c.id))
                && RosterTree::new_salted(cp.group, cp.capacity, &cp.roster, &cp.nonce)?.root()
                    == cp.roster_root
            {
                cp.nonce
            } else {
                crypto::random()
            }
        } else {
            crypto::random()
        };
        let tree = RosterTree::new_salted(s.config.group, capacity, &roster, &nonce)?;
        let root = tree.root();
        let mut checkpoint = Checkpoint {
            group: s.config.group,
            sequence: old
                .as_ref()
                .map_or(Ok(0), |c| c.sequence.checked_add(1).ok_or(Error::Limit))?,
            prior: old.as_ref().map_or([0; 32], |c| c.id()),
            active_count: roster.len() as u64,
            cover_root: directory::cover_root(&s.config.group, &cover)?,
            cover_count: cover.len() as u64,
            roster: roster.into(),
            capacity,
            next_slot: next,
            roster_root: root,
            policy,
            nonce,
            state: [0; 32],
            delivery_commit: [0; 32],
            cover: cover.clone().into(),
            author: s.identity.id,
        };

        // The prior finalized directory already published these content-addressed nodes,
        // including when this author did not prepare that era.
        if let Some(prior) = &old {
            for node in directory::checkpoint_tree(prior)?.nodes() {
                s.published_nodes.insert(node.id(&s.config.group)?);
            }
        }
        let mut common = Common {
            author: tree.credential_proof(&s.identity.id)?,
            directory: Secret::random(),
            checkpoint: checkpoint.clone(),
            sender: Secret::random(),
            metadata: Secret::random(),
            delivery: Secret::random(),
            signature: Vec::new(),
        };
        checkpoint.state = common.commitment();
        checkpoint.delivery_commit =
            crypto::hash(b"live delivery capability", &[&common.delivery.0]);
        common.checkpoint = checkpoint.clone();
        let catalogs: Vec<_> = s
            .catalogs
            .iter()
            .filter(|(id, _)| cover.iter().any(|c| c.catalog == **id))
            .map(|(_, state)| state.clone())
            .collect();
        validate_checkpoint(&checkpoint, &catalogs, &s.config.authority)?;
        for c in &cover {
            s.reserved.insert(c.ticket);
        }
        self.save(rev, &s)?;
        let (rev, mut s) = self.load_reserved(rev + 1)?;
        s.membership_views
            .insert(checkpoint.id(), checkpoint.roster.clone());
        for node in tree.nodes() {
            let id = node.id(&s.config.group)?;
            if s.published_nodes.insert(id) {
                let mut record = Record::new(s.config.group, 11, [0; 32], id);
                record.salt = [0; 32];
                record.first = node.encode();
                let deps = if node.depth > 0 {
                    vec![node.left, node.right]
                } else {
                    Vec::new()
                };
                s.emit_dependencies(record, id, false, deps)?;
            }
        }
        for c in &checkpoint.roster {
            if layout.is_some()
                || old
                    .as_ref()
                    .is_none_or(|prior| !prior.roster.iter().any(|p| p.id == c.id))
            {
                s.publish_credential(
                    &checkpoint,
                    &common.directory,
                    &tree.credential_proof(&c.id)?,
                )?;
            }
        }
        common.signature =
            crypto::sign(&s.signing, &s.config.group, b"common entry", &common.body())?;
        s.publish_roster(&checkpoint, &common.directory)?;
        let capsule = Secret::random();
        let plain = Zeroizing::new(common.encode());
        let record = s.common_record(checkpoint.id(), &capsule, &plain)?;
        let mut common_out = s.outbound(record, checkpoint.id(), false)?;
        common_out.dependencies = if checkpoint.capacity > 1 {
            vec![checkpoint.roster_root]
        } else {
            Vec::new()
        };
        common_out
            .dependencies
            .push(crypto::hash(b"inventory retention", &[&s.config.group]));
        common_out.dependencies.push(crypto::hash(
            b"era control retention",
            &[&s.config.group, &checkpoint.id()],
        ));
        common_out.dependencies.push(crypto::hash(
            b"owner succession retention",
            &[&s.config.group],
        ));
        common_out.dependencies.sort();
        common_out.dependencies.dedup();
        let wrappers = s.wrap(&cover, checkpoint.id(), common_out.id, &capsule)?;
        let request = FinalizationRequest {
            base: old.clone(),
            confirmed: std::collections::BTreeSet::new(),
            evidence: Vec::new(),
            checkpoint: checkpoint.clone(),
            catalogs,
            signature: crypto::sign(
                &s.signing,
                &s.config.group,
                b"proposal",
                &checkpoint.encode(),
            )?,
        };
        s.prepared = Some(Prepared {
            checkpoint,
            common: common_out,
            wrappers,
        });
        self.save(rev, &s)?;
        Ok(request)
    }
    /// Retry a lost authorization request from already durable ciphertexts and reservations.
    pub fn finalization_request(&self) -> Result<FinalizationRequest> {
        let (_, s) = self.load()?;
        let p = s.prepared.as_ref().ok_or(Error::State)?;
        Ok(FinalizationRequest {
            base: s.session.as_ref().map(|x| x.checkpoint.clone()),
            confirmed: std::collections::BTreeSet::new(),
            evidence: Vec::new(),
            checkpoint: p.checkpoint.clone(),
            catalogs: s
                .catalogs
                .iter()
                .filter(|(id, _)| p.checkpoint.cover.iter().any(|c| c.catalog == **id))
                .map(|(_, state)| state.clone())
                .collect(),
            signature: crypto::sign(
                &s.signing,
                &s.config.group,
                b"proposal",
                &p.checkpoint.encode(),
            )?,
        })
    }
    /// Attach finality and publish the immutable common entry and selected wrappers.
    /// The author must receive its own wrapper before it can use the new era.
    pub fn complete_era(&mut self, certificate: FinalityCertificate) -> Result<Vec<Fetch>> {
        let (rev, mut s) = self.load()?;
        certificate.verify(&s.config.authority, &s.config.group)?;
        if s.compare_head(&certificate)?.is_lt() {
            return Err(Error::Conflict);
        }
        let p = s.prepared.take().ok_or(Error::State)?;
        if certificate.checkpoint != p.checkpoint.id()
            || certificate.sequence != p.checkpoint.sequence
        {
            return Err(Error::Conflict);
        }
        s.outbox.insert(p.common.id, p.common);
        let mut fetches = Vec::new();
        for mut w in p.wrappers {
            w.certificate = certificate.encode();
            let selector = s.wrapper_selector(&w.checkpoint, &w.node);
            let r = s.control_record(2, w.checkpoint, [0; 32], &w.encode())?;
            s.emit_dependencies(r, selector, false, vec![w.common, w.catalog])?;
            fetches.push(s.fetch(selector));
        }
        s.target = Some(certificate);
        self.save(rev, &s)?;
        Ok(fetches)
    }
    /// Begin a challenge-bound current-head query without disclosing a sender identity.
    pub fn begin_sync(&mut self) -> Result<HeadRequest> {
        let (rev, mut s) = self.load()?;
        let challenge = crypto::random();
        s.challenge = Some(challenge);
        let request = HeadRequest {
            group: s.config.group,
            challenge,
        };
        self.save(rev, &s)?;
        Ok(request)
    }
    /// Verify freshness, preserve an unchanged era, or request the latest prepared wrappers.
    pub fn finish_sync(&mut self, response: HeadResponse) -> Result<Vec<Fetch>> {
        let (rev, mut s) = self.load()?;
        if s.challenge != Some(response.challenge) {
            return Err(Error::Conflict);
        }
        response
            .certificate
            .verify(&s.config.authority, &s.config.group)?;
        crypto::verify(
            &s.config.authority,
            &s.config.group,
            b"fresh head",
            &args(&[&response.challenge, &response.certificate.encode()]),
            &response.signature,
        )?;
        if s.compare_head(&response.certificate)?.is_lt() {
            return Err(Error::Conflict);
        }
        s.challenge = None;
        s.target = Some(response.certificate);
        self.save(rev, &s)?;
        s.target_fetches()
    }

    /// Capability for the delivery replica's published certificate. It carries no
    /// member credential and the response contains no live upload capability.
    pub fn delivery_head_request(&self) -> Result<Fetch> {
        let (_, state) = self.load()?;
        Ok(state.fetch(state.config.group))
    }

    /// Learn an owner-signed head from asynchronous delivery. Only a newer
    /// certificate advances the independent witness. A missing or older reply
    /// can still resume retrieval of keys for an already observed head.
    pub fn observe_published_head(
        &mut self,
        head: Option<FinalityCertificate>,
    ) -> Result<Vec<Fetch>> {
        let (revision, mut state) = self.load()?;
        if let Some(head) = head {
            head.verify(&state.config.authority, &state.config.group)?;
            if state.compare_head(&head)?.is_gt() {
                state.target = Some(head);
                self.save(revision, &state)?;
            }
        }
        state.target_fetches()
    }
    /// Encrypt and sign an application message, reserve its counter durably, and queue the
    /// complete immutable frame. Returning bytes means storage has already committed them.
    pub fn encrypt(&mut self, plaintext: &[u8]) -> Result<Outbound> {
        let roots = if let Ok(content) = crate::MessageContent::from_message_bytes(plaintext) {
            content.check_group(self.group_id()?)?;
            content.retention()
        } else {
            Vec::new()
        };
        self.encrypt_retained(plaintext, Some(&roots))
    }
    pub(crate) fn encrypt_retained(
        &mut self,
        plaintext: &[u8],
        retention: Option<&[Id]>,
    ) -> Result<Outbound> {
        self.encrypt_retained_operation(plaintext, retention, None)
    }
    fn encrypt_retained_operation(
        &mut self,
        plaintext: &[u8],
        retention: Option<&[Id]>,
        operation: Option<u64>,
    ) -> Result<Outbound> {
        self.encrypt_retained_operation_in_era(plaintext, retention, operation, None)
    }
    fn encrypt_retained_operation_in_era(
        &mut self,
        plaintext: &[u8],
        retention: Option<&[Id]>,
        operation: Option<u64>,
        authorized_era: Option<Id>,
    ) -> Result<Outbound> {
        // Normal callers never need to construct a SenderUpdate or select its leaf inputs.
        let (_, state) = self.load()?;
        if authorized_era
            .is_some_and(|era| state.session.as_ref().map(|s| s.checkpoint.id()) != Some(era))
        {
            return Err(Error::Conflict);
        }
        let available: Vec<_> = state
            .session
            .as_ref()
            .into_iter()
            .flat_map(|s| s.contributions.iter())
            .filter(|(_, c)| !c.used.contains(&state.identity.id))
            .map(|(id, _)| *id)
            .collect();
        drop(state);
        if !available.is_empty() {
            self.update_sender(&available)?;
        }

        let (rev, mut s) = self.load()?;
        if authorized_era
            .is_some_and(|era| s.session.as_ref().map(|s| s.checkpoint.id()) != Some(era))
        {
            return Err(Error::Conflict);
        }
        if plaintext.len() > s.config.limits.message_bytes {
            return Err(Error::Limit);
        }
        s.ensure_current()?;
        s.ensure_own_directory_record()?;
        let sender = s.identity.id;
        let session = s.session.as_mut().ok_or(Error::State)?;
        let era = session.checkpoint.id();
        let ctx = session.context(&sender);
        let header_key = session.header_key;
        let metadata = if header_key == era {
            session.metadata.clone()
        } else {
            session
                .contributions
                .get(&header_key)
                .ok_or(Error::State)?
                .metadata
                .clone()
        };
        let lane = session.lane(sender)?;
        let generation = lane.generation;
        let update = lane.update;
        let (counter, key) = lane.step(&ctx)?;
        let header = Header {
            sender,
            update,
            generation,
            counter,
        };
        self.save(rev, &s)?; // A crash now abandons this counter.
        let (rev, mut s) = self.load_reserved(rev + 1)?;
        let mut r = Record::new(s.config.group, 3, era, header_key);
        r.magic = *b"CoppR4D2";
        r.metadata = header_key;
        let session = s.session.as_ref().unwrap();
        let era_sequence = session.checkpoint.sequence;
        let archive = if session.checkpoint.policy != Policy::None {
            Some(ArchiveCapability {
                segment: crypto::random(),
                retention: 1,
                source: session.checkpoint.compact(),
                certificate: session.certificate.clone(),
                key: Secret::random(),
            })
        } else {
            None
        };
        let retained = archive.is_some();
        if archive.is_some() {
            r.salt = archive_body_commitment(&r, &header, &key);
        }
        let pointer = archive.as_ref().map_or_else(Vec::new, |c| {
            ArchivePointer {
                segment: c.segment,
                key: c.key.clone(),
            }
            .encode()
        });
        let transcript = content_transcript(&r, &header, plaintext, &pointer);
        let content = Content {
            message: plaintext.to_vec(),
            archive: pointer,
            signature: crypto::sign(&s.signing, &s.config.group, b"content", &transcript)?,
        };
        let archived_frame = archive.map(|cap| (cap, r.clone()));
        r.second = seal_message_body(&r, &header, &key, &content)?;
        let digest = crypto::hash(b"body ciphertext", &[&r.second]);
        let header_ad = args(&[&r.public(), &digest]);
        r.first =
            crypto::seal_derived(&metadata, b"sender envelope", &header_ad, &header.encode())?;
        let mut archive_record_id = None;
        let mut archive_segment_id = None;
        if let Some((cap, frame)) = archived_frame {
            let archive_plain = ArchivePlain {
                author: session
                    .proofs
                    .get(&s.identity.id)
                    .ok_or(Error::State)?
                    .clone(),
                source: cap.source.clone(),
                certificate: cap.certificate.clone(),
                frame,
                header: header.clone(),
                content,
            };
            let linked = LinkedArchive {
                archive: archive_plain,
                sender_envelope: r.first.clone(),
                body_key: key,
                signature: crypto::sign(
                    &s.signing,
                    &s.config.group,
                    b"archive original record/1",
                    &args(&[&cap.segment, &r.id()]),
                )?,
            };
            let mut record = Record::new(s.config.group, 8, era, cap.segment);
            record.magic = *b"CoppR4D2";
            record.first = crypto::seal_derived(
                &cap.key,
                b"archive segment",
                &record.public(),
                &Zeroizing::new(linked.encode()),
            )?;
            let mut archived = s.outbound(record, cap.segment, false)?;
            if let Some(roots) = retention {
                archived.dependencies = roots.to_vec();
            }
            archive_record_id = Some(archived.id);
            archive_segment_id = Some(cap.segment);
            s.outbox.insert(archived.id, archived);
            s.archive_order
                .insert(cap.segment, pages::ArchiveOrder::new(&cap, &header));
            s.archives.insert(cap.segment, cap);
        } else {
            drop(key);
        }
        let selector = crypto::hash(b"live messages", &[&s.config.group, &era]);
        let mut dependencies = vec![header.update];
        if header_key != era {
            dependencies.push(header_key);
        }
        let mut out = s.emit_dependencies(r, selector, true, dependencies)?;
        if let Some(roots) = retention {
            out.dependencies
                .retain(|id| *id != crate::content::content_bucket(s.config.group));
            out.dependencies.extend_from_slice(roots);
            out.dependencies.sort();
            out.dependencies.dedup();
            s.outbox.insert(out.id, out.clone());
        }
        if let Some(sequence) = operation {
            s.finish_send_operation(sequence, out.id, era, archive_record_id, archive_segment_id)?;
        }
        // Local history and the immutable ciphertext share the same commitment.
        // A crash must never leave a committed send without its original author,
        // era and plaintext, or expose plaintext for an uncommitted ciphertext.
        self.save_messages(
            rev,
            &s,
            &[ReceivedMessage {
                id: out.id,
                sender,
                era,
                era_sequence: Some(era_sequence),
                retained,
                historical: false,
                original_id: None,
                plaintext,
            }],
        )?;
        Ok(out)
    }
    /// Deliver fresh same-era entropy through separate producer-assigned single-use tree pools.
    /// The producer consumes its own wrapper through `receive`, just like every other holder.
    pub fn contribute(&mut self) -> Result<Id> {
        let (rev, mut s) = self.load()?;
        s.ensure_current()?;
        let session = s.session.as_ref().ok_or(Error::State)?;
        if session.checkpoint.roster.len() as u64 != session.checkpoint.active_count {
            return Err(Error::MembershipRequired(session.checkpoint.id()));
        }
        let era = session.checkpoint.id();
        let members: Vec<_> = session.checkpoint.roster.iter().map(|c| c.id).collect();
        let cover = s.select_cover(&members, 1)?;
        let (sequence, predecessor) =
            s.produced.get(&era).map_or(Ok((0, [0; 32])), |(seq, id)| {
                Ok((seq.checked_add(1).ok_or(Error::Limit)?, *id))
            })?;
        let mut e = Entropy {
            era,
            producer: s.identity.id,
            sequence,
            predecessor,
            nonce: crypto::random(),
            cover: cover.clone(),
            delta: Secret::random(),
            signature: Vec::new(),
        };
        let id = e.id();
        for c in &cover {
            s.reserved.insert(c.ticket);
        }
        self.save(rev, &s)?;
        let (rev, mut s) = self.load_reserved(rev + 1)?;
        e.signature = crypto::sign(&s.signing, &s.config.group, b"contribution", &e.body())?;
        let capsule = Secret::random();
        let evidence: Vec<_> = s
            .catalogs
            .iter()
            .filter(|(id, _)| cover.iter().any(|c| c.catalog == **id))
            .map(|(_, s)| s.clone())
            .collect();
        let common = s.evidence_common(&e, &capsule, &evidence)?;
        let wrappers = s.wrap(&cover, id, common.id, &capsule)?;
        let mut delivery_dependencies = vec![common.id, e.predecessor];
        for w in wrappers {
            let selector = s.wrapper_selector(&id, &w.node);
            let r = s.control_record(5, era, id, &w.encode())?;
            let out = s.emit_dependencies(r, selector, false, vec![common.id])?;
            delivery_dependencies.push(out.id);
        }
        s.produced.insert(era, (sequence, id));
        let announce = s.session_control(7, era, id, &id)?;
        s.emit_dependencies(announce, id, true, delivery_dependencies)?;
        self.save(rev, &s)?;
        Ok(id)
    }
    /// Advance only this device's sender lane using the explicit contribution set.
    /// Independent senders commute; successors in a lane retain their predecessor dependency.
    pub fn update_sender(&mut self, contributions: &[Id]) -> Result<Outbound> {
        let (rev, mut s) = self.load()?;
        s.ensure_current()?;
        let sender = s.identity.id;
        let session = s.session.as_mut().ok_or(Error::State)?;
        let era = session.checkpoint.id();
        let mut ids = contributions.to_vec();
        ids.sort();
        if ids.is_empty() || !sorted(&ids) {
            return Err(Error::Malformed);
        }
        let lane = session.lane(sender)?;
        let mut update = Update {
            era,
            sender,
            generation: lane.generation.checked_add(1).ok_or(Error::Limit)?,
            predecessor: lane.update,
            final_counter: lane.next.saturating_sub(1),
            empty: u8::from(lane.next == 0),
            contributions: ids,
            nonce: crypto::random(),
            signature: Vec::new(),
        };
        update.signature = crypto::sign(
            &s.signing,
            &s.config.group,
            b"sender update",
            &update.body(),
        )?;
        session.apply_update(&update, s.now, s.config.limits.skipped_per_sender)?;
        let selector = update.id();
        let r = s.session_control(4, era, selector, &update.encode())?;
        let mut dependencies = update.contributions.clone();
        dependencies.push(update.predecessor);
        if r.metadata != era {
            dependencies.push(r.metadata);
        }
        let out = s.emit_dependencies(r, selector, true, dependencies)?;
        self.save(rev, &s)?;
        Ok(out)
    }
    /// Authenticate and process a service record. Missing dependencies are queued automatically;
    /// returned `Fetch` requests contain no sender identity. Deliver fetched bytes back here.
    /// Once a dependency arrives, queued work is retried within bounded passes.
    pub fn receive(&mut self, bytes: &[u8]) -> Result<Vec<Event>> {
        self.receive_records(&[bytes], false)
    }
    /// Authenticate a bounded delivery batch and commit all verified plaintexts atomically.
    /// Invalid individual records produce `Rejected`; authentic limited work remains pending.
    /// This amortizes snapshot persistence across mailbox pages without advancing their cursor.
    pub fn receive_batch(&mut self, records: &[Vec<u8>]) -> Result<Vec<Event>> {
        if records.len() > 4096 || records.iter().map(Vec::len).sum::<usize>() > MAX_WIRE {
            return Err(Error::Limit);
        }
        let records: Vec<_> = records.iter().map(Vec::as_slice).collect();
        self.receive_records(&records, true)
    }
    fn receive_records(&mut self, records: &[&[u8]], reject_bad: bool) -> Result<Vec<Event>> {
        let _metric = crate::metrics::Span::new("client.receive");
        let (mut rev, mut s) = self.load()?;
        let mut events = Vec::new();
        let mut attempted = 0usize;
        for bytes in records {
            let record = match Record::decode(bytes).and_then(|r| {
                r.validate(&s.config.group)?;
                Ok(r)
            }) {
                Ok(record) => record,
                // `Limit` here means a length that doesn't fit in the record. The batch itself is
                // already bounded.
                Err(
                    Error::Crypto
                    | Error::Malformed
                    | Error::Unauthorized
                    | Error::Conflict
                    | Error::Limit,
                ) if reject_bad => {
                    events.push(Event::Rejected {
                        id: crypto::hash(b"rejected delivery", &[bytes]),
                        reason: "record authentication/context rejected".into(),
                    });
                    continue;
                }
                Err(e) => return Err(e),
            };
            let cost = s.record_work(&record);
            if cost > s.config.limits.work_per_receive.saturating_sub(attempted) {
                if !reject_bad {
                    return Err(Error::Limit);
                }
                s.pending.insert(record.id(), record);
                events.push(Event::BudgetLimited);
                continue;
            }
            attempted += cost;
            let mut candidate = s.clone();
            let result = candidate.process(&record).and_then(|e| {
                candidate.pending.remove(&record.id());
                candidate.make_room(Some(record.id()));
                candidate.check_limits()?;
                Ok(e)
            });
            match result {
                Ok(e) => {
                    s = candidate;
                    events.extend(e);
                }
                Err(Error::Dependency(fetch)) => {
                    s.pending.insert(record.id(), record);
                    events.push(Event::Fetch(*fetch));
                }
                Err(Error::MembershipRequired(era)) => {
                    s.pending.insert(record.id(), record);
                    events.push(Event::MembershipRequired { era });
                }
                Err(Error::NeedsSync) => {
                    if record.kind == 2 && s.adopt_wrapper_head(&candidate)? {
                        // Witness the signed change even if subsequent input exceeds a
                        // limit or fails. Earlier plaintexts in this batch still belong
                        // to its final atomic message commit.
                        let (current, mut durable) = self.load()?;
                        if current != rev {
                            return Err(Error::Conflict);
                        }
                        durable.target = s.target.clone();
                        self.save(rev, &durable)?;
                        rev = rev.checked_add(1).ok_or(Error::Limit)?;
                    }
                    s.pending.insert(record.id(), record);
                    events.push(Event::SyncRequired);
                }
                Err(Error::Missing(id)) => {
                    if record.kind == 0 && record.magic == *b"CoppR4D2" {
                        s.control_keys = candidate.control_keys;
                    }
                    if let Some(context) = candidate.bootstrap_requests.get(&id) {
                        s.bootstrap_requests.insert(id, *context);
                        s.bootstrap_salts = candidate.bootstrap_salts.clone();
                    }
                    s.pending.insert(record.id(), record);
                    events.push(Event::Fetch(s.fetch(id)));
                }
                Err(Error::Replay) if reject_bad => (),
                Err(Error::Limit) if reject_bad => {
                    s.pending.insert(record.id(), record);
                    events.push(Event::BudgetLimited);
                }
                Err(Error::Crypto | Error::Malformed | Error::Unauthorized | Error::Conflict)
                    if reject_bad =>
                {
                    events.push(Event::Rejected {
                        id: record.id(),
                        reason: "record authentication/context rejected".into(),
                    });
                }
                Err(e) => return Err(e),
            }
        }
        s.make_room(None);
        s.retry_queue_budget(
            &mut events,
            s.config.limits.work_per_receive.saturating_sub(attempted),
        );
        normalize_events(&mut events, s.config.limits.lookups)?;
        self.save_events(rev, &s, &events)?;
        Ok(events)
    }
    /// Obtain an optional blinded cold-bootstrap lookup after a requested object was absent.
    /// `Driver` handles this automatically. No credential or directory key reaches the service.
    pub fn fetch_fallback(&self, missing: &Fetch) -> Result<Option<Fetch>> {
        let s = self.load()?.1;
        if s.identity.slot != u64::MAX {
            return Ok(None);
        }
        let Some(&(root, capacity)) = s.bootstrap_requests.get(&missing.selector) else {
            return Ok(None);
        };
        let candidates: Vec<_> = (0..capacity)
            .map(|slot| {
                let mut c = s.identity.clone();
                c.slot = slot;
                let original = directory::leaf(&s.config.group, capacity, &c);
                s.bootstrap_salts
                    .get(&root)
                    .map_or(original, |salt| directory::salted_leaf(salt, &original))
            })
            .collect();
        let mut request = s.fetch(directory::search_selector(
            &s.config.group,
            &root,
            capacity,
            &candidates,
        ));
        request.kind = FetchKind::RosterSearch {
            group: s.config.group,
            root,
            capacity,
            candidates,
        };
        Ok(Some(request))
    }
    /// Continue queued work after `WorkRemaining`, without downloading or re-encrypting anything.
    pub fn retry_pending(&mut self) -> Result<Vec<Event>> {
        let (rev, mut s) = self.load()?;
        let mut events = Vec::new();
        s.retry_queue(&mut events);
        normalize_events(&mut events, s.config.limits.lookups)?;
        self.save_events(rev, &s, &events)?;
        Ok(events)
    }
    /// Give up on messages that never arrived, so that later ones from the same senders can be read.
    ///
    /// A sender lane keeps keys for at most `Limits::skipped_per_sender` missing messages. Beyond
    /// that, later messages wait in the queue, because the missing ones may still come. If they are
    /// gone for good, for example because a replica deleted them during a long absence, nothing
    /// else ever ends that wait, and a full queue also stops all others. Call this once every
    /// replica has been read to its end, or when receiving fails with `Limit`. The newest
    /// missing messages can still be read if they arrive after all, but older ones can't.
    pub fn skip_missing(&mut self) -> Result<Vec<Event>> {
        let (rev, mut s) = self.load()?;
        let mut waiting: Vec<_> = s
            .pending
            .iter()
            .filter_map(|(id, r)| {
                let (_, generation, counter) = s.lane_position(r).ok()?;
                Some((generation, counter, *id))
            })
            .collect();
        if waiting.is_empty() {
            return Ok(Vec::new());
        }
        // In each lane, the earliest first gives up the fewest.
        waiting.sort();
        let mut events = Vec::new();
        for (_, _, id) in waiting {
            s.skip_to_pending(id, &mut events);
        }
        s.retry_queue(&mut events);
        normalize_events(&mut events, s.config.limits.lookups)?;
        self.save_events(rev, &s, &events)?;
        Ok(events)
    }
    /// Explicitly abandon unread queued ciphertext and unused cached dependencies.
    /// This does not restore erased secrets or consumed counters.
    pub fn abandon_pending(&mut self) -> Result<()> {
        let (rev, mut s) = self.load()?;
        s.pending.clear();
        s.bootstrap_requests.clear();
        s.bootstrap_salts.clear();
        s.objects.clear();
        self.save(rev, &s)
    }
    /// Previously installed eras whose unread-live capabilities remain available. New-era
    /// entry defers at `Limits::retained_eras` until the application explicitly forgets one.
    pub fn retained_eras(&self) -> Result<Vec<(Id, u64)>> {
        Ok(self
            .load()?
            .1
            .past_sessions
            .into_iter()
            .map(|(id, s)| (id, s.checkpoint.sequence))
            .collect())
    }
    /// Permanently abandon unread live delivery in one past era and erase its session keys.
    /// Application plaintext and independently authorized archive capabilities remain retained.
    pub fn forget_era(&mut self, era: Id) -> Result<()> {
        let (rev, mut s) = self.load()?;
        let past = s.past_sessions.remove(&era).ok_or(Error::State)?;
        let mut related: BTreeSet<_> = past.contributions.keys().copied().collect();
        related.insert(era);
        s.pending.retain(|_, r| !related.contains(&r.era));
        s.objects.retain(|_, r| !related.contains(&r.era));
        s.credential_records.retain(|_, r| r.era != era);
        s.membership_views.remove(&era);
        s.forgotten_eras.insert(era);
        self.save(rev, &s)
    }
    /// Current authenticated era identifier and sequence, when installed.
    pub fn current_era(&self) -> Result<Option<(Id, u64)>> {
        Ok(self
            .load()?
            .1
            .session
            .map(|s| (s.checkpoint.id(), s.checkpoint.sequence)))
    }
    pub(crate) fn require_current_session(&self) -> Result<()> {
        self.load()?.1.ensure_current()
    }
}
fn content_transcript(
    r: &Record,
    h: &Header,
    message: &[u8],
    archive: &[u8],
) -> Zeroizing<Vec<u8>> {
    Zeroizing::new(args(&[
        crypto::SUITE,
        &r.public(),
        &h.encode(),
        message,
        archive,
    ]))
}
fn archive_body_commitment(frame: &Record, header: &Header, key: &Secret) -> Id {
    crypto::hash(
        b"archive live message body key/1",
        &[&frame.group, &frame.era, &header.encode(), &key.0],
    )
}
fn seal_message_body(
    frame: &Record,
    header: &Header,
    key: &Secret,
    content: &Content,
) -> Result<Vec<u8>> {
    if key.0.len() != 44 {
        return Err(Error::Crypto);
    }
    let mut plain = Zeroizing::new(content.encode());
    let target = padding_size(plain.len())?;
    plain.resize(target, 0);
    let associated = args(&[&frame.public(), &header.encode()]);
    crypto::seal(&key.0[..32], &key.0[32..], &plain, &associated)
}
fn padding_size(n: usize) -> Result<usize> {
    if n <= 2048 {
        n.checked_add(127)
            .map(|n| n / 128 * 128)
            .ok_or(Error::Limit)
    } else {
        n.checked_next_power_of_two().ok_or(Error::Limit)
    }
}
fn control_key_id(key: &Secret) -> Id {
    crypto::hash(b"control key identifier/2", &[&key.0])
}
fn normalize_events(events: &mut Vec<Event>, limit: usize) -> Result<()> {
    let mut requests = BTreeSet::new();
    let mut sync = false;
    events.retain(|e| match e {
        Event::Fetch(f) => requests.insert(f.selector),
        Event::SyncRequired => {
            let keep = !sync;
            sync = true;
            keep
        }
        _ => true,
    });
    if requests.len() > limit {
        return Err(Error::Limit);
    }
    Ok(())
}
impl State {
    fn record_work(&self, r: &Record) -> usize {
        if r.magic == *b"CoppR4D2" && r.kind == 0 {
            1 + self.enrollment_reserves.len()
        } else {
            1
        }
    }
    fn retry_queue(&mut self, events: &mut Vec<Event>) {
        self.retry_queue_budget(events, self.config.limits.work_per_receive);
    }
    fn retry_queue_budget(&mut self, events: &mut Vec<Event>, budget: usize) {
        // Each successful pass removes at least one queued object. Work is bounded by queue size.
        let bound = self.pending.len();
        let mut attempts = 0;
        for _ in 0..bound {
            let mut progress = false;
            let pending: Vec<_> = self.pending.keys().copied().collect();
            for id in pending {
                // One at a time, because the queue can hold megabytes.
                let Some(r) = self.pending.get(&id).cloned() else {
                    continue;
                };
                let cost = self.record_work(&r);
                if cost > budget.saturating_sub(attempts) {
                    events.push(Event::WorkRemaining);
                    return;
                }
                attempts += cost;
                let mut tentative = self.clone();
                match tentative.process(&r) {
                    Ok(e) => {
                        tentative.pending.remove(&id);
                        match tentative.check_limits() {
                            Ok(()) => {
                                *self = tentative;
                                events.extend(e);
                                progress = true;
                            }
                            Err(Error::Limit) => {
                                events.push(Event::BudgetLimited);
                            }
                            Err(e) => {
                                self.pending.remove(&id);
                                events.push(Event::Rejected {
                                    id,
                                    reason: e.to_string(),
                                });
                            }
                        }
                    }
                    Err(Error::Dependency(fetch)) => events.push(Event::Fetch(*fetch)),
                    Err(Error::MembershipRequired(era)) => {
                        events.push(Event::MembershipRequired { era })
                    }
                    Err(Error::Limit) => events.push(Event::BudgetLimited),
                    Err(Error::NeedsSync) => {
                        if r.kind == 2 {
                            // The candidate advances this field only after verification.
                            self.target = tentative.target;
                        }
                        events.push(Event::SyncRequired);
                    }
                    Err(Error::Missing(dependency)) => {
                        if r.kind == 0 && r.magic == *b"CoppR4D2" {
                            self.control_keys = tentative.control_keys;
                        }
                        if let Some(context) = tentative.bootstrap_requests.get(&dependency) {
                            self.bootstrap_requests.insert(dependency, *context);
                            self.bootstrap_salts = tentative.bootstrap_salts.clone();
                        }
                        events.push(Event::Fetch(self.fetch(dependency)));
                    }
                    Err(e) => {
                        self.pending.remove(&id);
                        events.push(Event::Rejected {
                            id,
                            reason: e.to_string(),
                        });
                        progress = true;
                    }
                }
            }
            if !progress {
                break;
            }
        }
    }

    /// The sender, generation and first counter that a queued message or update needs its lane at.
    fn lane_position(&self, r: &Record) -> Result<(Id, u64, u64)> {
        let session = self.lane_session(&r.era).ok_or(Error::NeedsSync)?;
        match r.kind {
            3 => session
                .open_header(r)
                .map(|h| (h.sender, h.generation, h.counter)),
            4 => {
                let u = session.open_update(r)?;
                let end = if u.empty == 1 {
                    0
                } else {
                    u.final_counter.checked_add(1).ok_or(Error::Malformed)?
                };
                let generation = u.generation.checked_sub(1).ok_or(Error::Malformed)?;
                Ok((u.sender, generation, end))
            }
            _ => Err(Error::Malformed),
        }
    }
    fn lane_session(&self, era: &Id) -> Option<&Session> {
        self.session
            .as_ref()
            .filter(|s| s.checkpoint.id() == *era)
            .or_else(|| self.past_sessions.get(era))
    }
    fn skip_lane(&mut self, r: &Record) -> Result<()> {
        let (sender, generation, counter) = self.lane_position(r)?;
        let all: usize = self
            .session
            .iter()
            .chain(self.past_sessions.values())
            .flat_map(|s| s.lanes.values())
            .map(|l| l.skipped.len())
            .sum();
        let (now, limits) = (self.now, &self.config.limits);
        let (most, most_global) = (limits.skipped_per_sender, limits.skipped_global);
        let session = match self.session.as_mut() {
            Some(s) if s.checkpoint.id() == r.era => s,
            _ => self.past_sessions.get_mut(&r.era).ok_or(Error::NeedsSync)?,
        };
        let ctx = session.context(&sender);
        let lane = session.lane(sender)?;
        if lane.generation != generation {
            return Ok(());
        }
        let others = all - lane.skipped.len();
        lane.skip_to(
            counter,
            &ctx,
            now,
            most.min(most_global.saturating_sub(others)),
        )
    }
    /// Process a queued record after giving up on what is missing before it. The lane only moves
    /// when the record turns out to be authentic.
    fn skip_to_pending(&mut self, id: Id, events: &mut Vec<Event>) {
        let Some(r) = self.pending.get(&id).cloned() else {
            return;
        };
        let mut tentative = self.clone();
        let result = tentative.skip_lane(&r).and_then(|_| {
            let e = tentative.process(&r)?;
            tentative.pending.remove(&id);
            tentative.check_limits()?;
            Ok(e)
        });
        match result {
            Ok(e) => {
                *self = tentative;
                events.extend(e);
            }
            Err(
                e @ (Error::Crypto
                | Error::Malformed
                | Error::Unauthorized
                | Error::Conflict
                | Error::Replay),
            ) => {
                self.pending.remove(&id);
                events.push(Event::Rejected {
                    id,
                    reason: e.to_string(),
                });
            }
            // It waits for something else.
            Err(_) => (),
        }
    }

    fn adopt_wrapper_head(&mut self, candidate: &Self) -> Result<bool> {
        if let Some(head) = &candidate.target {
            if self.compare_head(head)?.is_gt() {
                self.target = Some(head.clone());
                return Ok(true);
            }
        }
        Ok(false)
    }
    fn compare_head(&self, head: &FinalityCertificate) -> Result<std::cmp::Ordering> {
        let installed = self
            .session
            .as_ref()
            .map(|s| (s.checkpoint.sequence, s.checkpoint.id()));
        let witnessed = self.target.as_ref().map(|t| (t.sequence, t.checkpoint));
        let mut order = std::cmp::Ordering::Greater;
        for (sequence, id) in [installed, witnessed].into_iter().flatten() {
            let comparison = head.sequence.cmp(&sequence);
            if comparison.is_eq() && head.checkpoint != id {
                return Err(Error::Conflict);
            }
            order = order.min(comparison);
        }
        Ok(order)
    }

    fn target_fetches(&self) -> Result<Vec<Fetch>> {
        let Some(head) = self.target.as_ref() else {
            return Ok(Vec::new());
        };
        if self
            .session
            .as_ref()
            .is_some_and(|s| s.checkpoint.id() == head.checkpoint)
        {
            return Ok(Vec::new());
        }
        let mut fetches = Vec::new();
        for node in self
            .catalogs
            .values()
            .flat_map(|c| &c.catalog.nodes)
            .filter(|n| n.purpose == 0 && n.audience.contains(&self.identity.id))
        {
            if fetches.len() == self.config.limits.lookups {
                return Err(Error::Limit);
            }
            fetches.push(self.discovery(self.wrapper_selector(&head.checkpoint, &node.id)));
        }
        Ok(fetches)
    }

    fn ensure_current(&self) -> Result<()> {
        let current = self.session.as_ref().ok_or(Error::State)?.checkpoint.id();
        if self
            .target
            .as_ref()
            .is_some_and(|t| t.checkpoint != current)
        {
            return Err(Error::Missing(self.target.as_ref().unwrap().checkpoint));
        }
        Ok(())
    }
    /// Cached dependencies are stored before anything vouches for them, so a service can fill
    /// the cache with objects that nobody asked for. They can all be fetched again: when they no
    /// longer fit, the cache starts over with `keep` instead of refusing everything from now on.
    fn make_room(&mut self, keep: Option<Id>) {
        let l = &self.config.limits;
        let records = || self.pending.values().chain(self.objects.values());
        if self.pending.len() + self.objects.len() <= l.pending_objects
            && records().map(|r| r.encode().len()).sum::<usize>() <= l.pending_bytes
        {
            return;
        }
        // Roster references were opened with this era's keys and are read again later.
        self.objects
            .retain(|id, r| r.kind == roster::REFERENCE || Some(*id) == keep);
    }
    fn check_limits(&self) -> Result<()> {
        let _metric = crate::metrics::Span::new("client.limits");
        if self.extensions.len() > 16
            || self.extensions.values().map(|s| s.0.len()).sum::<usize>() > crate::codec::MAX_WIRE
        {
            return Err(Error::Limit);
        }
        if self.control_keys.len()
            + self.node_metadata.len()
            + self.catalog_metadata.len()
            + self.setup_envelope_keys.len()
            > self.config.limits.ticket_references
        {
            return Err(Error::Limit);
        }
        pages::check_state(self)?;
        let l = &self.config.limits;
        if self
            .catalogs
            .values()
            .flat_map(|s| &s.catalog.nodes)
            .map(|n| n.tickets.len())
            .sum::<usize>()
            > l.ticket_references
            || self
                .catalogs
                .values()
                .map(|s| s.catalog.wire_bytes())
                .sum::<usize>()
                > 32 * 1024 * 1024
        {
            return Err(Error::Limit);
        }
        if self.setup.as_ref().is_some_and(|s| {
            s.records
                .iter()
                .map(|r| r.kem.len() + r.cipher.len())
                .sum::<usize>()
                > l.outbox_bytes
        }) {
            return Err(Error::Limit);
        }
        if self
            .archives
            .values()
            .map(|c| c.encode().len())
            .sum::<usize>()
            > 32 * 1024 * 1024
        {
            return Err(Error::Limit);
        }
        let directory_bytes = self
            .directory_nodes
            .values()
            .map(|n| n.encode().len())
            .sum::<usize>()
            + self
                .directory_proofs
                .values()
                .map(|p| p.encode().len())
                .sum::<usize>()
            + self
                .credential_records
                .values()
                .map(|r| r.encode().len())
                .sum::<usize>()
            + self
                .membership_views
                .values()
                .flat_map(|v| v.iter())
                .map(|c| c.encode().len())
                .sum::<usize>();
        if directory_bytes > 32 * 1024 * 1024
            || self.published_nodes.len() > l.ticket_references
            || self.directory_proofs.len() > l.ticket_references
        {
            return Err(Error::Limit);
        }
        if self.archives.len() > l.archive_records {
            return Err(Error::Limit);
        }
        if self.keys.values().map(|s| s.0.len()).sum::<usize>() > l.private_ticket_bytes
            || self.keys.len() + self.consumed.len() + self.reserved.len() > l.ticket_references
            || self.aliases.len() > l.ticket_references
            || self.seen.len() > l.ticket_references
            || self.catalogs.len() > l.catalogs
        {
            return Err(Error::Limit);
        }
        if self.pending.len() + self.objects.len() > l.pending_objects
            || self
                .pending
                .values()
                .chain(self.objects.values())
                .map(|r| r.encode().len())
                .sum::<usize>()
                > l.pending_bytes
        {
            return Err(Error::Limit);
        }
        if self.outbox.values().map(|o| o.bytes.len()).sum::<usize>() > l.outbox_bytes {
            return Err(Error::Limit);
        }
        let sessions = || self.session.iter().chain(self.past_sessions.values());
        if sessions()
            .flat_map(|s| s.lanes.values())
            .map(|l| l.skipped.len())
            .sum::<usize>()
            > l.skipped_global
            || sessions()
                .map(|s| {
                    s.frontier.nodes.len()
                        + s.contributions
                            .values()
                            .map(|c| c.frontier.nodes.len())
                            .sum::<usize>()
                })
                .sum::<usize>()
                * 32
                > l.frontier_bytes
            || self.enrollment_deliveries.len() > l.ticket_references
        {
            return Err(Error::Limit);
        }
        if self.public_key_catalogs.len() > l.ticket_references {
            return Err(Error::Limit);
        }
        if self.retired_catalogs.len() + self.completed_inventory_work.len() > l.ticket_references {
            return Err(Error::Limit);
        }
        if self.mailbox_cursors.len() + usize::from(self.mailbox_cursor != 0) > MAX_DELIVERY_STREAMS
        {
            return Err(Error::Limit);
        }
        if self.enrollment_reserves.len() > 256
            || self.enrollment_reserves.len() * 1234
                + self.keys.values().map(|k| k.0.len()).sum::<usize>()
                > l.private_ticket_bytes
        {
            return Err(Error::Limit);
        }
        if self.bootstrap_requests.len() > l.pending_objects
            || self.bootstrap_salts.len() > l.pending_objects
        {
            return Err(Error::Limit);
        }
        if self.past_sessions.len() > l.retained_eras
            || self.forgotten_eras.len() > l.ticket_references
        {
            return Err(Error::Limit);
        }
        for s in self.session.iter().chain(self.past_sessions.values()) {
            if s.lanes.values().map(|l| l.skipped.len()).sum::<usize>() > l.skipped_global
                || s.lanes
                    .values()
                    .any(|lane| lane.skipped.len() > l.skipped_per_sender)
            {
                return Err(Error::Limit);
            }
            if (s.frontier.nodes.len()
                + s.contributions
                    .values()
                    .map(|e| e.frontier.nodes.len())
                    .sum::<usize>())
                * 32
                > l.frontier_bytes
                || s.updates.len() + s.contributions.len() > l.ticket_references
            {
                return Err(Error::Limit);
            }
        }
        Ok(())
    }
    fn control_record(&self, kind: u8, era: Id, key: Id, plain: &[u8]) -> Result<Record> {
        let mut r = Record::new(self.config.group, kind, era, key);
        let scoped = match kind {
            10 | 6 | 15 => self.catalog_metadata.get(&key),
            2 | 5 => {
                let wrapper = Wrapper::decode(plain)?;
                self.node_metadata.get(&wrapper.node)
            }
            _ => None,
        };
        if let Some(base) = scoped {
            r.magic = *b"CoppR4D2";
            r.metadata = control_key_id(base);
            r.first = crypto::seal_derived(base, b"scoped control/2", &r.public(), plain)?;
        } else {
            r.first =
                crypto::seal_derived(&self.config.lookup, b"private control", &r.public(), plain)?;
        }
        Ok(r)
    }
    fn recipient_control(
        &self,
        mut r: Record,
        kem: &[u8],
        base: &Secret,
        plain: &[u8],
    ) -> Result<Record> {
        r.magic = *b"CoppR4D2";
        r.metadata = crypto::random();
        r.first = kem.to_vec();
        r.first.extend(crypto::seal_derived(
            base,
            b"recipient control/2",
            &args(&[&r.public(), kem]),
            plain,
        )?);
        Ok(r)
    }
    fn open_control(&self, r: &Record) -> Result<Secret> {
        if r.magic == *b"CoppR4D1" {
            return crypto::open_derived(
                &self.config.lookup,
                b"private control",
                &r.public(),
                &r.first,
            );
        }
        if r.kind == 0 || r.kind == 9 || r.kind == 19 {
            if r.first.len() < 946 {
                return Err(Error::Malformed);
            }
            let kem = &r.first[..930];
            let keys: Vec<_> = if r.kind == 9 || r.kind == 19 {
                vec![&self.history_key]
            } else {
                std::iter::once(&self.enrollment)
                    .chain(self.enrollment_reserves.values().map(|(_, k)| k))
                    .collect()
            };
            for key in keys {
                if let Ok(base) = crypto::decapsulate(key, kem) {
                    if let Ok(plain) = crypto::open_derived(
                        &base,
                        b"recipient control/2",
                        &args(&[&r.public(), kem]),
                        &r.first[930..],
                    ) {
                        return Ok(plain);
                    }
                }
            }
            return Err(Error::Unauthorized);
        }
        let base = self
            .control_keys
            .get(&r.metadata)
            .ok_or(Error::Missing(r.key))?;
        crypto::open_derived(base, b"scoped control/2", &r.public(), &r.first)
    }
    fn session_control(&self, kind: u8, era: Id, key: Id, plain: &[u8]) -> Result<Record> {
        let mut r = Record::new(self.config.group, kind, era, key);
        let session = self.session.as_ref().ok_or(Error::State)?;
        r.metadata = session.header_key;
        let base = if r.metadata == era {
            &session.metadata
        } else {
            &session
                .contributions
                .get(&r.metadata)
                .ok_or(Error::State)?
                .metadata
        };
        r.first = crypto::seal_derived(base, b"control envelope", &r.public(), plain)?;
        Ok(r)
    }
    fn common_record(&self, id: Id, key: &Secret, plain: &[u8]) -> Result<Record> {
        let mut r = Record::new(self.config.group, 1, id, [0; 32]);
        r.first = crypto::seal_derived(key, b"common capsule", &r.public(), plain)?;
        Ok(r)
    }
    fn discovery(&self, selector: Id) -> Fetch {
        let mut fetch = self.fetch(selector);
        fetch.kind = FetchKind::Discovery;
        fetch
    }
    fn fetch(&self, selector: Id) -> Fetch {
        Fetch {
            kind: FetchKind::Object,
            selector,
            authorization: self
                .config
                .control
                .0
                .as_slice()
                .try_into()
                .expect("validated control capability"),
        }
    }
    fn inbox(&self) -> Id {
        crypto::hash(b"shared inbox", &[&self.config.control.0])
    }
    fn outbound(&self, r: Record, selector: Id, live: bool) -> Result<Outbound> {
        let auth = if live {
            &self.session.as_ref().ok_or(Error::State)?.delivery
        } else {
            &self.config.control
        };
        if r.encode().len() > MAX_WIRE {
            return Err(Error::Limit);
        }
        Ok(Outbound {
            id: r.id(),
            selector,
            dependencies: if r.kind == 8 {
                vec![crate::content::content_bucket(r.group)]
            } else {
                Vec::new()
            },
            retention: match r.kind {
                24 => Some(crypto::hash(b"owner succession retention", &[&r.group])),
                10 | 15 => Some(crypto::hash(b"inventory retention", &[&r.group])),
                4 | 5 | 7 | 12 | 1 | 2 | 16 | roster::REFERENCE => {
                    Some(crypto::hash(b"era control retention", &[&r.group, &r.era]))
                }
                8 => Some(crate::history::archive_cohort(r.group, r.era)),
                18 => Some(crate::history::archive_legacy(r.group)),
                _ => None,
            },
            mailbox: if [3, 4, 6, 7, 15, 24].contains(&r.kind) {
                Some(self.inbox())
            } else {
                None
            },
            authorization: auth.0.as_slice().try_into().map_err(|_| Error::State)?,
            bytes: r.encode(),
        })
    }
    fn emit(&mut self, r: Record, selector: Id, live: bool) -> Result<Outbound> {
        let out = self.outbound(r, selector, live)?;
        self.outbox.insert(out.id, out.clone());
        Ok(out)
    }
    fn emit_dependencies(
        &mut self,
        r: Record,
        selector: Id,
        live: bool,
        mut dependencies: Vec<Id>,
    ) -> Result<Outbound> {
        match r.kind {
            3 => {
                dependencies = vec![
                    crypto::hash(b"era control retention", &[&r.group, &r.era]),
                    crate::content::content_bucket(r.group),
                ]
            }
            4 | 7 => dependencies.clear(),
            9 | 19 => (),
            _ => (),
        }
        dependencies.retain(|id| *id != [0; 32]);
        dependencies.sort();
        dependencies.dedup();
        let mut out = self.outbound(r, selector, live)?;
        out.dependencies = dependencies;
        self.outbox.insert(out.id, out.clone());
        Ok(out)
    }
    fn wrapper_selector(&self, checkpoint: &Id, node: &Id) -> Id {
        if let Some(key) = self.node_metadata.get(node) {
            return crypto::hash(b"scoped wrapper selector/2", &[&key.0, checkpoint, node]);
        }
        crypto::hash(
            b"wrapper selector",
            &[&self.config.lookup.0, checkpoint, node],
        )
    }
    fn select_cover(&self, members: &[Id], purpose: u8) -> Result<Vec<Cover>> {
        self.select_cover_reserved(members, purpose, &self.reserved)
    }
    fn select_cover_reserved(
        &self,
        members: &[Id],
        purpose: u8,
        reserved: &BTreeSet<Id>,
    ) -> Result<Vec<Cover>> {
        let mut candidates = Vec::new();
        for (catalog, state) in &self.catalogs {
            if self.retired_catalogs.contains(catalog) {
                continue;
            }
            for n in &state.catalog.nodes {
                if n.producer == self.identity.id
                    && self.node_metadata.get(&n.id).is_some_and(|k| {
                        crypto::hash(b"node metadata commitment/2", &[&k.0]) == n.nonce
                    })
                    && n.purpose == purpose
                    && n.audience
                        .iter()
                        .all(|id| members.binary_search(id).is_ok() && state.ready.contains_key(id))
                {
                    if let Some(ticket) = n
                        .tickets
                        .iter()
                        .find(|t| !reserved.contains(&t.id) && !self.consumed.contains(&t.id))
                    {
                        candidates.push((
                            n.audience.len(),
                            n.id,
                            *catalog,
                            ticket.id,
                            n.audience.clone(),
                        ));
                    }
                }
            }
        }
        candidates.sort_by(|a, b| b.0.cmp(&a.0).then(a.1.cmp(&b.1)));
        let mut used = BTreeSet::new();
        let mut cover = Vec::new();
        for (_, node, catalog, ticket, audience) in candidates {
            if audience.iter().all(|id| !used.contains(id)) {
                used.extend(audience);
                cover.push(Cover {
                    catalog,
                    node,
                    ticket,
                });
            }
        }
        if used.len() != members.len() {
            return Err(Error::Inventory);
        }
        cover.sort_by_key(|c| c.node);
        Ok(cover)
    }
    fn wrap(
        &self,
        cover: &[Cover],
        checkpoint: Id,
        common: Id,
        capsule: &Secret,
    ) -> Result<Vec<Wrapper>> {
        let max_workers = {
            #[cfg(not(target_arch = "wasm32"))]
            {
                std::thread::available_parallelism()
                    .map(|n| n.get())
                    .unwrap_or(1)
            }
            #[cfg(target_arch = "wasm32")]
            {
                1
            }
        };
        let (wrappers, _) =
            self.wrap_with_workers(cover, checkpoint, common, capsule, max_workers)?;
        Ok(wrappers)
    }
    fn wrap_with_workers(
        &self,
        cover: &[Cover],
        checkpoint: Id,
        common: Id,
        capsule: &Secret,
        max_workers: usize,
    ) -> Result<(Vec<Wrapper>, usize)> {
        if cover.is_empty() {
            return Ok((Vec::new(), 0));
        }
        // Pre-resolve every cover target and validate KEM key lengths in index order so
        // missing-target, malformed-key, and cover-limit errors remain deterministic before
        // any parallel KEM work begins.
        let mut targets: Vec<(usize, &Cover, &[u8])> = Vec::with_capacity(cover.len());
        for (index, c) in cover.iter().enumerate() {
            let n = self
                .catalogs
                .get(&c.catalog)
                .and_then(|cata| cata.catalog.nodes.iter().find(|n| n.id == c.node))
                .ok_or(Error::State)?;
            let ticket = n
                .tickets
                .iter()
                .find(|t| t.id == c.ticket)
                .ok_or(Error::State)?;
            if ticket.pk.len() != 930 {
                return Err(Error::Crypto);
            }
            if index == 0 && cover.len() > 4096 {
                return Err(Error::Limit);
            }
            targets.push((index, c, ticket.pk.as_slice()));
        }
        // Build the cover Merkle tree once (O(C)) instead of rebuilding it on every wrapper (O(C^2)).
        let tree = directory::CoverTree::build(&self.config.group, cover)?;
        let group = &self.config.group;
        let wrap_one = |index: usize, c: &Cover, pk: &[u8]| -> Result<Wrapper> {
            let (kem, shared) = crypto::encapsulate(pk)?;
            let mut w = Wrapper {
                checkpoint,
                certificate: Vec::new(),
                catalog: c.catalog,
                node: c.node,
                ticket: c.ticket,
                common,
                kem,
                capsule: Vec::new(),
                proof: tree.proof(index)?,
            };
            w.capsule =
                crypto::seal_derived(&shared, b"entry wrapper", &w.context(group), &capsule.0)?;
            Ok(w)
        };
        let wrap_chunk = |chunk: &[(usize, &Cover, &[u8])]| -> Result<Vec<Wrapper>> {
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                let mut out = Vec::with_capacity(chunk.len());
                for &(index, c, pk) in chunk {
                    out.push(wrap_one(index, c, pk)?);
                }
                Ok(out)
            }))
            .unwrap_or(Err(Error::State))
        };

        #[cfg(not(target_arch = "wasm32"))]
        {
            const MAX_WRAP_WORKERS: usize = 8;
            const WRAP_THREAD_STACK_BYTES: usize = 256 * 1024;
            let workers = max_workers.min(MAX_WRAP_WORKERS).min(targets.len() / 8);
            if workers > 1 {
                let chunk_size = targets.len().div_ceil(workers);
                let mut chunks = targets.chunks(chunk_size);
                let first_chunk = chunks.next().unwrap_or(&[]);
                let rest_chunks: Vec<&[(usize, &Cover, &[u8])]> = chunks.collect();
                enum ChunkSlot<'scope> {
                    Spawned(std::thread::ScopedJoinHandle<'scope, Result<Vec<Wrapper>>>),
                    Inline(Result<Vec<Wrapper>>),
                }
                let mut spawned = 0usize;
                let chunk_results: Vec<Result<Vec<Wrapper>>> = std::thread::scope(|scope| {
                    let mut slots: Vec<ChunkSlot<'_>> = Vec::with_capacity(rest_chunks.len());
                    for chunk in rest_chunks {
                        match std::thread::Builder::new()
                            .name("coppice-wrap".to_string())
                            .stack_size(WRAP_THREAD_STACK_BYTES)
                            .spawn_scoped(scope, move || wrap_chunk(chunk))
                        {
                            Ok(handle) => {
                                spawned += 1;
                                slots.push(ChunkSlot::Spawned(handle));
                            }
                            Err(_) => slots.push(ChunkSlot::Inline(wrap_chunk(chunk))),
                        }
                    }
                    let mut out = Vec::with_capacity(slots.len() + 1);
                    out.push(wrap_chunk(first_chunk));
                    for slot in slots {
                        let res = match slot {
                            ChunkSlot::Spawned(h) => h.join().unwrap_or(Err(Error::State)),
                            ChunkSlot::Inline(r) => r,
                        };
                        out.push(res);
                    }
                    out
                });
                let mut wrappers = Vec::with_capacity(targets.len());
                for part in chunk_results {
                    wrappers.extend(part?);
                }
                return Ok((wrappers, spawned));
            }
        }
        #[cfg(target_arch = "wasm32")]
        let _ = max_workers;

        Ok((wrap_chunk(&targets)?, 0))
    }
    fn process(&mut self, r: &Record) -> Result<Vec<Event>> {
        if [3, 4, 5, 7, 12, 16, roster::REFERENCE].contains(&r.kind)
            && self.forgotten_eras.contains(&r.era)
        {
            return Err(Error::Replay);
        }
        if [3, 4, 5, 7, 12, 16, roster::REFERENCE].contains(&r.kind) {
            if let Some(past) = self.past_sessions.remove(&r.era) {
                let current = self.session.replace(past);
                let result = self.process_current(r);
                let past = self.session.take().ok_or(Error::State)?;
                self.past_sessions.insert(r.era, past);
                self.session = current;
                return result;
            }
        }
        self.process_current(r)
    }
    fn process_current(&mut self, r: &Record) -> Result<Vec<Event>> {
        let record_id = r.id();
        if self.seen.contains(&record_id) {
            return Ok(vec![Event::Processed { id: record_id }]);
        }
        match r.kind {
            0 => self.import_pool(r),
            1 | 14 | roster::OBJECT | evidence::COMMON | evidence::OBJECT => {
                self.objects.insert(record_id, r.clone());
                Ok(vec![Event::Processed { id: record_id }])
            }
            2 | 5 => self.open_wrapper(r),
            3 => self.open_message(r),
            4 => {
                let session = self.session.as_ref().ok_or(Error::NeedsSync)?;
                let update = session.open_update(r)?;
                self.session.as_mut().unwrap().apply_update(
                    &update,
                    self.now,
                    self.config.limits.skipped_per_sender,
                )?;
                self.seen.insert(record_id);
                Ok(vec![Event::Processed { id: record_id }])
            }
            6 => {
                if r.magic == *b"CoppR4D2" && !self.control_keys.contains_key(&r.metadata) {
                    return Ok(vec![Event::Processed { id: record_id }]);
                }
                let plain = self.open_control(r)?;
                let ready = Ready::decode(&plain.0)?;
                let state = self
                    .catalogs
                    .get_mut(&ready.catalog)
                    .ok_or(Error::Missing(ready.catalog))?;
                if r.key != ready.catalog {
                    return Err(Error::Crypto);
                }
                if ready.public.len() != 897
                    || crypto::hash(b"device", &[&self.config.group, &ready.public]) != ready.member
                    || !state
                        .catalog
                        .nodes
                        .iter()
                        .any(|n| n.audience.contains(&ready.member))
                {
                    return Err(Error::Unauthorized);
                }
                crypto::verify(
                    &ready.public,
                    &self.config.group,
                    b"pool ready",
                    &ready.body(),
                    &ready.signature,
                )?;
                state.ready.insert(ready.member, ready.signature);
                self.seen.insert(record_id);
                Ok(vec![Event::Processed { id: record_id }])
            }
            7 => {
                let session = self.session.as_ref().ok_or(Error::NeedsSync)?;
                if session.checkpoint.id() != r.era {
                    return Err(Error::NeedsSync);
                }
                let base = if r.metadata == r.era {
                    &session.metadata
                } else {
                    &session
                        .contributions
                        .get(&r.metadata)
                        .ok_or(Error::Missing(r.metadata))?
                        .metadata
                };
                let plain = crypto::open_derived(base, b"control envelope", &r.public(), &r.first)?;
                if plain.0.as_slice() != r.key {
                    return Err(Error::Crypto);
                }
                // This announcement is only a hint; wrapper and producer authentication follow.
                let mut result = Vec::new();
                for n in self
                    .catalogs
                    .values()
                    .flat_map(|c| &c.catalog.nodes)
                    .filter(|n| n.purpose == 1 && n.audience.contains(&self.identity.id))
                {
                    result.push(Event::Fetch(
                        self.discovery(self.wrapper_selector(&r.key, &n.id)),
                    ));
                }
                if result.len() > self.config.limits.lookups {
                    return Err(Error::Limit);
                }
                self.seen.insert(record_id);
                Ok(result)
            }
            10 => {
                if r.magic == *b"CoppR4D2" && !self.control_keys.contains_key(&r.metadata) {
                    self.objects.insert(record_id, r.clone());
                    return Ok(vec![Event::Processed { id: record_id }]);
                }
                let plain = self.open_control(r)?;
                let public = CatalogState::decode(&plain.0)?;
                public.catalog.validate()?;
                if public.catalog.group != self.config.group
                    || public.catalog.id() != r.key
                    || !public.ready.is_empty()
                {
                    return Err(Error::Crypto);
                }
                crypto::verify(
                    &self.config.authority,
                    &self.config.group,
                    b"pool authorization",
                    &r.key,
                    &public.approval,
                )?;
                self.check_catalog_aliases(&public.catalog)?;
                self.catalogs.entry(r.key).or_insert(public);
                self.seen.insert(r.id());
                Ok(vec![Event::Processed { id: record_id }])
            }
            11 => {
                let node = DirectoryNode::decode(&r.first)?;
                if node.id(&self.config.group)? != r.key {
                    return Err(Error::Crypto);
                }
                self.directory_nodes.insert(r.key, node);
                Ok(vec![Event::Processed { id: record_id }])
            }
            12 => {
                if let Some(session) = self.session.as_mut().filter(|s| s.checkpoint.id() == r.era)
                {
                    let plain = crypto::open_derived(
                        &session.directory,
                        b"credential directory",
                        &r.public(),
                        &r.first,
                    )?;
                    let proof = CredentialProof::decode(&plain.0)?;
                    proof.verify_checkpoint(&session.checkpoint)?;
                    if directory::credential_selector(
                        &session.directory.0,
                        &r.era,
                        &proof.credential.id,
                    ) != r.key
                    {
                        return Err(Error::Unauthorized);
                    }
                    session.cache_credential(proof)?;
                    self.seen.insert(record_id);
                } else {
                    self.credential_records.insert(r.key, r.clone());
                }
                Ok(vec![Event::Processed { id: record_id }])
            }
            13 => {
                let proof = RosterProof::decode(&r.first)?;
                proof.verify(&self.config.group)?;
                if proof.selector(&self.config.group) != r.key {
                    return Err(Error::Crypto);
                }
                self.directory_proofs.insert(r.key, proof);
                Ok(vec![Event::Processed { id: record_id }])
            }
            15 => {
                if r.magic == *b"CoppR4D2" && !self.control_keys.contains_key(&r.metadata) {
                    return Ok(vec![Event::Processed { id: record_id }]);
                }
                let plain = self.open_control(r)?;
                let notice = RetirementNotice::decode(&plain.0)?;
                if notice.catalog != r.key {
                    return Err(Error::Crypto);
                }
                self.apply_retirement(&notice)?;
                self.seen.insert(record_id);
                Ok(vec![Event::Processed { id: record_id }])
            }
            roster::REFERENCE => self.open_roster_reference(r),
            24 => {
                let transition = OwnerTransition::decode(&r.first)?;
                if r.magic != *b"CoppR4D2" || r.key != transition.id() {
                    return Err(Error::Crypto);
                }
                if crate::authority::rotation::known_transition(
                    &self.config.authority,
                    transition.id(),
                )? {
                    self.seen.insert(record_id);
                    return Ok(vec![Event::Processed { id: record_id }]);
                }
                for checkpoint in self
                    .session
                    .as_ref()
                    .map(|s| s.checkpoint.clone())
                    .into_iter()
                {
                    if !transition.allows_checkpoint(
                        self.config.group,
                        checkpoint.id(),
                        checkpoint.sequence,
                    ) {
                        return Err(Error::Conflict);
                    }
                }
                if let Some(target) = &self.target {
                    if !transition.allows_checkpoint(
                        self.config.group,
                        target.checkpoint,
                        target.sequence,
                    ) {
                        return Err(Error::Conflict);
                    }
                }
                let anchor = transition.next_anchor(&self.config.authority)?;
                let contact = transition.contact()?;
                self.config.authority = anchor.clone();
                self.seen.insert(record_id);
                Ok(vec![Event::OwnerChanged { contact, anchor }])
            }
            16 => {
                let session = self
                    .session
                    .as_mut()
                    .filter(|s| s.checkpoint.id() == r.era)
                    .ok_or(Error::NeedsSync)?;
                let selector = crypto::hash(
                    b"private roster selector/1",
                    &[&session.directory.0, &r.era],
                );
                if r.key != selector || r.magic != *b"CoppR4D2" {
                    return Err(Error::Crypto);
                }
                let plain = crypto::open_derived(
                    &session.directory,
                    b"private roster evidence/1",
                    &r.public(),
                    &r.first,
                )?;
                let roster = Vec::<Credential>::decode(&plain.0)?;
                if roster.len() as u64 != session.checkpoint.active_count
                    || !sorted(&roster.iter().map(|c| c.id).collect::<Vec<_>>())
                {
                    return Err(Error::Unauthorized);
                }
                let mut checkpoint = session.checkpoint.clone();
                checkpoint.roster = roster.clone().into();
                directory::checkpoint_tree(&checkpoint)?;
                session.checkpoint.roster = roster.clone().into();
                self.membership_views.insert(r.era, roster);
                self.seen.insert(record_id);
                Ok(vec![Event::Processed { id: record_id }])
            }
            8 => self.open_archive(r),
            9 => self.import_grant(r),
            19 => self.import_paged_grant(r),
            _ => Err(Error::Malformed),
        }
    }
    fn check_catalog_aliases(&mut self, catalog: &Catalog) -> Result<()> {
        let id = catalog.id();
        let aliases: Vec<_> = catalog
            .nodes
            .iter()
            .flat_map(|n| {
                n.tickets
                    .iter()
                    .map(|t| crypto::hash(b"public key alias", &[&t.pk]))
            })
            .collect();
        if aliases.iter().any(|alias| {
            self.public_key_catalogs
                .get(alias)
                .is_some_and(|prior| *prior != id)
        }) {
            return Err(Error::Conflict);
        }
        for alias in aliases {
            self.public_key_catalogs.insert(alias, id);
        }
        Ok(())
    }
    fn import_pool(&mut self, r: &Record) -> Result<Vec<Event>> {
        let plain = self.open_control(r)?;
        let p = Package::decode(&plain.0)?;
        if r.magic == *b"CoppR4D2" && p.kem.as_slice() != &r.first[..930] {
            return Err(Error::Crypto);
        }
        let reserved = self.enrollment_reserves.get(&p.enrollment_nonce);
        let enrollment = if p.enrollment_nonce == self.offer.nonce {
            &self.enrollment
        } else {
            &reserved.ok_or(Error::Unauthorized)?.1
        };
        if p.recipient != self.identity.id || enrollment.0.is_empty() {
            return Err(Error::Unauthorized);
        }
        let scoped = if r.magic == *b"CoppR4D2" {
            crypto::verify(
                &self.config.authority,
                &self.config.group,
                b"pool authorization",
                &p.catalog_id,
                &p.approval,
            )?;
            let ctx = args(&[
                &self.config.group,
                &p.catalog_id,
                &p.recipient,
                &p.enrollment_nonce,
                &p.kem,
            ]);
            let shared = crypto::decapsulate(enrollment, &p.kem)?;
            let inner = crypto::open_derived(&shared, b"pool enrollment/2", &ctx, &p.cipher)?;
            let scoped = ScopedProvision::decode(&inner.0)?;
            if scoped.catalog_key.0.len() != 32
                || scoped.provision.catalog != p.catalog_id
                || scoped.provision.recipient != p.recipient
                || scoped.provision.enrollment_nonce != p.enrollment_nonce
                || scoped.nodes.iter().any(|n| n.key.0.len() != 32)
            {
                return Err(Error::Crypto);
            }
            self.control_keys.insert(
                control_key_id(&scoped.catalog_key),
                scoped.catalog_key.clone(),
            );
            if !self.catalogs.contains_key(&p.catalog_id) {
                if let Some(record) = self
                    .objects
                    .values()
                    .find(|v| v.kind == 10 && v.key == p.catalog_id)
                    .cloned()
                {
                    self.process(&record)?;
                    self.objects.remove(&record.id());
                }
            }
            Some(scoped)
        } else {
            None
        };
        let state = self
            .catalogs
            .get(&p.catalog_id)
            .ok_or(Error::Missing(p.catalog_id))?;
        let catalog = state.catalog.clone();
        catalog.validate()?;
        if catalog.group != self.config.group {
            return Err(Error::Unauthorized);
        }
        crypto::verify(
            &self.config.authority,
            &self.config.group,
            b"pool authorization",
            &p.catalog_id,
            &p.approval,
        )?;
        let publisher = catalog
            .members
            .iter()
            .find(|o| o.credential.id == catalog.publisher)
            .ok_or(Error::Unauthorized)?;
        crypto::verify(
            &publisher.credential.pk,
            &self.config.group,
            b"pool package",
            &p.signed_body(&self.config.group),
            &p.signature,
        )?;
        let ctx = args(&[
            &self.config.group,
            &p.catalog_id,
            &p.recipient,
            &p.enrollment_nonce,
            &p.kem,
        ]);
        let provision = if let Some(scoped) = &scoped {
            scoped.provision.clone()
        } else {
            let enrollment = if p.enrollment_nonce == self.offer.nonce {
                &self.enrollment
            } else {
                &self
                    .enrollment_reserves
                    .get(&p.enrollment_nonce)
                    .ok_or(Error::Unauthorized)?
                    .1
            };
            let shared = crypto::decapsulate(enrollment, &p.kem)?;
            let inner = crypto::open_derived(&shared, b"pool enrollment", &ctx, &p.cipher)?;
            Provision::decode(&inner.0)?
        };
        if provision.catalog != p.catalog_id
            || provision.recipient != self.identity.id
            || provision.enrollment_nonce != p.enrollment_nonce
        {
            return Err(Error::Crypto);
        }
        let expected_nodes: BTreeSet<_> = catalog
            .nodes
            .iter()
            .filter(|n| n.audience.contains(&self.identity.id))
            .map(|n| n.id)
            .collect();
        if provision.boxes.len() != expected_nodes.len() {
            return Err(Error::Unauthorized);
        }
        if let Some(scoped) = &scoped {
            let expected: BTreeSet<_> = catalog
                .nodes
                .iter()
                .filter(|n| {
                    n.audience.contains(&self.identity.id) || n.producer == self.identity.id
                })
                .map(|n| n.id)
                .collect();
            let supplied: BTreeSet<_> = scoped.nodes.iter().map(|n| n.node).collect();
            if supplied != expected || supplied.len() != scoped.nodes.len() {
                return Err(Error::Unauthorized);
            }
            for metadata in &scoped.nodes {
                let node = catalog
                    .nodes
                    .iter()
                    .find(|n| n.id == metadata.node)
                    .ok_or(Error::Unauthorized)?;
                if crypto::hash(b"node metadata commitment/2", &[&metadata.key.0]) != node.nonce {
                    return Err(Error::Crypto);
                }
            }
        }
        let mut found = BTreeSet::new();
        let mut imported = BTreeSet::new();
        let mut staged = Vec::new();
        for reference in &provision.boxes {
            if !expected_nodes.contains(&reference.node)
                || !found.insert(reference.node)
                || reference.key.0.len() != 32
            {
                return Err(Error::Unauthorized);
            }
            let record = self
                .objects
                .get(&reference.object)
                .ok_or(Error::Missing(reference.object))?;
            if record.kind != 14 || record.era != p.catalog_id || record.key != reference.node {
                return Err(Error::Crypto);
            }
            let plain = crypto::open_derived(
                &reference.key,
                b"private pool box",
                &record.public(),
                &record.first,
            )?;
            let pool = PoolPrivate::decode(&plain.0)?;
            let node = catalog
                .nodes
                .iter()
                .find(|n| n.id == reference.node)
                .ok_or(Error::Unauthorized)?;
            if pool.catalog != p.catalog_id
                || pool.node != node.id
                || pool.keys.len() != node.tickets.len()
            {
                return Err(Error::Crypto);
            }
            for (ticket, key) in node.tickets.iter().zip(&pool.keys) {
                if ticket.id != key.id || key.key.0.len() != 1234 || !imported.insert(key.id) {
                    return Err(Error::Malformed);
                }
                let alias = crypto::hash(b"key alias", &[&ticket.pk]);
                if self.aliases.contains(&alias)
                    || self.keys.contains_key(&key.id)
                    || self.consumed.contains(&key.id)
                {
                    return Err(Error::Conflict);
                }
                let (ct, test) = crypto::encapsulate(&ticket.pk)?;
                if crypto::decapsulate(&key.key, &ct)?.0 != test.0 {
                    return Err(Error::Crypto);
                }
                staged.push((key.id, alias, key.key.clone()));
            }
        }
        if self.keys.values().map(|k| k.0.len()).sum::<usize>() + staged.len() * 1234
            > self.config.limits.private_ticket_bytes
        {
            return Err(Error::Limit);
        }
        for (id, alias, key) in staged {
            self.aliases.insert(alias);
            self.keys.insert(id, key);
        }
        if let Some(scoped) = scoped {
            self.catalog_metadata
                .insert(p.catalog_id, scoped.catalog_key);
            for n in scoped.nodes {
                self.control_keys
                    .insert(control_key_id(&n.key), n.key.clone());
                self.node_metadata.insert(n.node, n.key);
            }
        }
        for reference in &provision.boxes {
            self.objects.remove(&reference.object);
            self.seen.insert(reference.object);
        }
        let mut ready = Ready {
            public: self.identity.pk.clone(),
            catalog: p.catalog_id,
            member: self.identity.id,
            signature: Vec::new(),
        };
        ready.signature = crypto::sign(
            &self.signing,
            &self.config.group,
            b"pool ready",
            &ready.body(),
        )?;
        let ready_state = self
            .catalogs
            .entry(p.catalog_id)
            .or_insert_with(|| CatalogState {
                catalog,
                approval: p.approval,
                ready: BTreeMap::new(),
            });
        ready_state
            .ready
            .insert(ready.member, ready.signature.clone());
        if p.enrollment_nonce == self.offer.nonce {
            // Consume the old enrollment capability and issue a fresh independent offer atomically.
            let (pk, key) = crypto::kem_keypair();
            self.enrollment = key;
            self.offer.enrollment = pk;
            self.offer.nonce = crypto::random();
            self.offer.signature = crypto::sign(
                &self.signing,
                &self.config.group,
                b"enrollment",
                &self.offer.body(),
            )?;
        } else {
            self.enrollment_reserves.remove(&p.enrollment_nonce);
        }
        if !expected_nodes.is_empty() {
            let notification = self.control_record(6, [0; 32], p.catalog_id, &ready.encode())?;
            self.emit(
                notification,
                crypto::hash(b"catalog readiness", &[&p.catalog_id]),
                false,
            )?;
        }
        self.record_enrollment_import(r.id())?;
        self.seen.insert(r.id());
        let mut events = vec![Event::InventoryInstalled {
            catalog: p.catalog_id,
        }];
        if self.catalogs[&p.catalog_id]
            .catalog
            .nodes
            .iter()
            .any(|n| n.producer == self.identity.id)
        {
            events.push(Event::Fetch(
                self.fetch(crypto::hash(b"catalog readiness", &[&p.catalog_id])),
            ));
        }
        Ok(events)
    }
    fn open_wrapper(&mut self, r: &Record) -> Result<Vec<Event>> {
        let plain = self.open_control(r)?;
        let w = Wrapper::decode(&plain.0)?;
        if r.kind == 2 {
            if r.era != w.checkpoint || r.key != [0; 32] {
                return Err(Error::Crypto);
            }
            let cert = FinalityCertificate::decode(&w.certificate)?;
            cert.verify(&self.config.authority, &self.config.group)?;
            if cert.checkpoint != w.checkpoint {
                return Err(Error::Crypto);
            }
            if let Some(old) = self.session.as_ref() {
                if cert.sequence < old.checkpoint.sequence
                    || (cert.sequence == old.checkpoint.sequence
                        && cert.checkpoint != old.checkpoint.id())
                {
                    return Err(Error::Conflict);
                }
                if cert.checkpoint == old.checkpoint.id() {
                    return Err(Error::Replay);
                }
            }
            if self.compare_head(&cert)?.is_gt() {
                // An established member can learn an authentic later decision in a
                // wrapper even when a replica withholds its published certificate.
                if self.session.is_some() {
                    self.target = Some(cert);
                }
                return Err(Error::NeedsSync);
            }
            let target = self.target.as_ref().ok_or(Error::NeedsSync)?;
            if target.checkpoint != cert.checkpoint || target.sequence != cert.sequence {
                return Err(Error::Conflict);
            }
        } else if r.key != w.checkpoint || !w.certificate.is_empty() {
            return Err(Error::Crypto);
        }
        let catalog = self
            .catalogs
            .get(&w.catalog)
            .ok_or(Error::Missing(w.catalog))?;
        let n = catalog
            .catalog
            .nodes
            .iter()
            .find(|n| n.id == w.node)
            .ok_or(Error::Unauthorized)?;
        if !n.audience.contains(&self.identity.id)
            || n.purpose != u8::from(r.kind == 5)
            || !n.tickets.iter().any(|t| t.id == w.ticket)
        {
            return Err(Error::Unauthorized);
        }
        if self.consumed.contains(&w.ticket) {
            return Err(Error::Replay);
        }
        let key = self.keys.get(&w.ticket).ok_or(Error::Inventory)?;
        let common = self
            .objects
            .get(&w.common)
            .ok_or(Error::Missing(w.common))?
            .clone();
        if (common.kind != 1 && !(r.kind == 5 && common.kind == evidence::COMMON))
            || common.era != w.checkpoint
            || common.id() != w.common
        {
            return Err(Error::Crypto);
        }
        let shared = crypto::decapsulate(key, &w.kem)?;
        let capsule = crypto::open_derived(
            &shared,
            b"entry wrapper",
            &w.context(&self.config.group),
            &w.capsule,
        )?;
        if capsule.0.len() != 32 {
            return Err(Error::Crypto);
        }
        let entry =
            crypto::open_derived(&capsule, b"common capsule", &common.public(), &common.first)?;
        let event = if r.kind == 2 {
            let common = Common::decode(&entry.0)?;
            let mut cp = common.checkpoint.clone();
            let cert = FinalityCertificate::decode(&w.certificate)?;
            if cp.id() != w.checkpoint
                || cp.group != self.config.group
                || cp.sequence != cert.sequence
                || cp.state != common.commitment()
                || cp.delivery_commit
                    != crypto::hash(b"live delivery capability", &[&common.delivery.0])
                || cp.delivery_commit != cert.delivery_commit
                || common.sender.0.len() != 32
                || common.metadata.0.len() != 32
                || common.delivery.0.len() != 32
                || common.directory.0.len() != 32
            {
                return Err(Error::Crypto);
            }
            let compact_layout = n.producer == cp.author
                && catalog.catalog.generation == cp.nonce
                && cp.next_slot == cp.active_count;
            if !directory::capacity_valid(cp.capacity)
                || (cp.capacity < self.config.limits.roster_capacity && !compact_layout)
                || cp.active_count == 0
                || cp.active_count > cp.capacity
                || cp.next_slot > cp.capacity
                || cp.cover_count == 0
            {
                return Err(Error::Unauthorized);
            }
            common.author.verify_checkpoint(&cp)?;
            if common.author.credential.id != cp.author || n.producer != cp.author {
                return Err(Error::Unauthorized);
            }
            let selected = Cover {
                catalog: w.catalog,
                node: w.node,
                ticket: w.ticket,
            };
            directory::verify_cover(
                &self.config.group,
                &cp.cover_root,
                cp.cover_count,
                &selected,
                &w.proof,
            )?;
            crypto::verify(
                &common.author.credential.pk,
                &self.config.group,
                b"common entry",
                &common.body(),
                &common.signature,
            )?;
            if compact_layout {
                self.identity.slot = u64::MAX;
            }
            let own = self.own_entry_proof(&cp, &common.directory, r.magic == *b"CoppR4D2")?;
            let mut proofs = BTreeMap::from([
                (common.author.credential.id, common.author.clone()),
                (own.credential.id, own.clone()),
            ]);
            cp.roster = if let Some(view) = self.membership_views.get(&cp.id()) {
                view.clone()
            } else {
                proofs.values().map(|p| p.credential.clone()).collect()
            };
            cp.roster.sort_by_key(|c| c.id);
            if compact_layout {
                self.retired_catalogs.extend(
                    self.catalogs
                        .iter()
                        .filter(|(_, c)| c.catalog.generation != cp.nonce)
                        .map(|(id, _)| *id),
                );
            }
            self.config.limits.roster_capacity = cp.capacity;
            self.bootstrap_requests.clear();
            self.bootstrap_salts.clear();
            self.identity.slot = own.credential.slot;
            self.offer.credential.slot = own.credential.slot;
            self.offer.signature = crypto::sign(
                &self.signing,
                &self.config.group,
                b"enrollment",
                &self.offer.body(),
            )?;
            if self.session.is_some()
                && self.past_sessions.len() >= self.config.limits.retained_eras
            {
                return Err(Error::Limit);
            }
            if let Some(prior) = self.session.take() {
                self.past_sessions.insert(prior.checkpoint.id(), prior);
            }
            self.session = Some(Session {
                checkpoint: cp.clone(),
                certificate: w.certificate.clone(),
                directory: common.directory,
                proofs: std::mem::take(&mut proofs),
                metadata: common.metadata,
                header_key: cp.id(),
                delivery: common.delivery,
                frontier: Frontier::new(common.sender, cp.capacity, cp.id(), b"application"),
                lanes: BTreeMap::new(),
                contributions: BTreeMap::new(),
                updates: BTreeMap::new(),
                event_heads: BTreeMap::new(),
            });
            if self
                .prepared
                .as_ref()
                .is_some_and(|p| p.checkpoint.sequence <= cp.sequence)
            {
                self.prepared = None;
            }
            Event::EraInstalled {
                era: cp.id(),
                sequence: cp.sequence,
            }
        } else {
            let (e, scoped_catalogs) = if common.kind == evidence::COMMON {
                let (entropy, catalogs) = self.open_evidence(&entry.0)?;
                (entropy, Some(catalogs))
            } else if r.magic == *b"CoppR4D2" {
                let scoped = ScopedEntropy::decode(&entry.0)?;
                (scoped.entropy, Some(scoped.catalogs))
            } else {
                (Entropy::decode(&entry.0)?, None)
            };
            let session = self.session.as_ref().ok_or(Error::NeedsSync)?;
            if e.era != session.checkpoint.id()
                || r.era != e.era
                || e.id() != w.checkpoint
                || e.delta.0.len() != 32
            {
                return Err(Error::Crypto);
            }
            if session.checkpoint.roster.len() as u64 != session.checkpoint.active_count {
                return Err(Error::MembershipRequired(e.era));
            }
            let author = session
                .checkpoint
                .roster
                .iter()
                .find(|c| c.id == e.producer)
                .ok_or(Error::Unauthorized)?;
            crypto::verify(
                &author.pk,
                &self.config.group,
                b"contribution",
                &e.body(),
                &e.signature,
            )?;
            let catalogs: Vec<_> =
                scoped_catalogs.unwrap_or_else(|| self.catalogs.values().cloned().collect());
            validate_cover(
                &self.config.group,
                &session.checkpoint.roster,
                e.producer,
                &e.cover,
                &catalogs,
                &self.config.authority,
                1,
            )
            .map_err(|error| match error {
                Error::Missing(catalog) if self.catalogs.contains_key(&catalog) => {
                    Error::Dependency(Box::new(
                        self.fetch(crypto::hash(b"catalog readiness", &[&catalog])),
                    ))
                }
                other => other,
            })?;
            if !e
                .cover
                .iter()
                .any(|c| c.catalog == w.catalog && c.node == w.node && c.ticket == w.ticket)
            {
                return Err(Error::Unauthorized);
            }
            let expected = session
                .event_heads
                .get(&e.producer)
                .map_or(Ok((0, [0; 32])), |(seq, id)| {
                    Ok((seq.checked_add(1).ok_or(Error::Limit)?, *id))
                })?;
            if e.sequence < expected.0 {
                return Err(Error::Conflict);
            }
            if e.sequence > expected.0 || e.predecessor != expected.1 {
                return Err(Error::Missing(e.predecessor));
            }
            let id = e.id();
            let metadata = crypto::kdf(&e.delta.0, b"contribution metadata", &id, 32);
            let root = crypto::kdf(&e.delta.0, b"contribution tree", &id, 32);
            let session = self.session.as_mut().unwrap();
            let frontier = Frontier::new(root, session.checkpoint.capacity, e.era, &id);
            if session.contributions.contains_key(&id) {
                return Err(Error::Replay);
            }
            session.contributions.insert(
                id,
                Contribution {
                    frontier,
                    metadata,
                    used: BTreeSet::new(),
                },
            );
            session.header_key = id;
            session.event_heads.insert(e.producer, (e.sequence, id));
            Event::ContributionInstalled { contribution: id }
        };
        self.keys.remove(&w.ticket);
        self.consumed.insert(w.ticket);
        self.objects.remove(&w.common);
        self.seen.insert(w.common);
        self.seen.insert(r.id());
        Ok(vec![event])
    }
    fn open_message(&mut self, r: &Record) -> Result<Vec<Event>> {
        let session = self.session.as_ref().ok_or(Error::NeedsSync)?;
        let h = session.open_header(r)?;
        let pk = session.credential(&h.sender)?.pk.clone();
        if h.update != [0; 32] && !session.updates.contains_key(&h.update) {
            return Err(Error::Missing(h.update));
        }
        let session = self.session.as_mut().unwrap();
        let ctx = session.context(&h.sender);
        let key = session.lane(h.sender)?.receive_key(
            &h,
            &ctx,
            self.now,
            self.config.limits.skipped_per_sender,
        )?;
        let ad = args(&[&r.public(), &h.encode()]);
        let plain = crypto::open(&key.0[..32], &key.0[32..], &r.second, &ad)?;
        if plain.0.len() > padding_size(self.config.limits.message_bytes + 1024)? {
            return Err(Error::Limit);
        }
        let mut content = Content::decode_padded(&plain.0)?;
        if content.message.len() > self.config.limits.message_bytes {
            return Err(Error::Limit);
        }
        crypto::verify(
            &pk,
            &self.config.group,
            b"content",
            &content_transcript(r, &h, &content.message, &content.archive),
            &content.signature,
        )?;
        let session = self.session.as_ref().unwrap();
        match (&session.checkpoint.policy, content.archive.is_empty()) {
            (Policy::None, true) => (),
            (Policy::None, false) | (_, true) => return Err(Error::Unauthorized),
            (_, false) => {
                let pointer = ArchivePointer::decode(&content.archive)?;
                if pointer.key.0.len() != 32 {
                    return Err(Error::Crypto);
                }
                let cap = ArchiveCapability {
                    segment: pointer.segment,
                    retention: u8::from(r.magic == *b"CoppR4D2"),
                    key: pointer.key,
                    source: session.checkpoint.compact(),
                    certificate: session.certificate.clone(),
                };
                self.archive_order
                    .insert(cap.segment, pages::ArchiveOrder::new(&cap, &h));
                self.archives.insert(cap.segment, cap);
            }
        }
        Ok(vec![Event::Message {
            sender: h.sender,
            era: r.era,
            era_sequence: session.checkpoint.sequence,
            retained: !content.archive.is_empty(),
            id: r.id(),
            plaintext: Zeroizing::new(std::mem::take(&mut content.message)),
        }])
    }
}

impl<S: Store> Client<S> {
    /// Prepare a history grant for a current member using its separate single-use grant ticket.
    /// The current checkpoint is the admission context. Both its policy and every source era's
    /// policy constrain the exact inclusive range. This exports archive keys only.
    pub fn grant_history(
        &mut self,
        recipient: &JoinRequest,
        range: HistoryRange,
    ) -> Result<Outbound> {
        let (rev, mut s) = self.load()?;
        if s.archive_vault.is_some() {
            return Err(Error::State);
        }
        s.ensure_current()?;
        let session = s.session.as_ref().ok_or(Error::State)?;
        let admission = &session.checkpoint;
        range_valid(&admission.policy, admission.sequence, range)?;
        recipient.offer.validate(&s.config.group)?;
        let issuer_proof = s.member_proof(session, &s.identity.id)?;
        let recipient_proof = s.member_proof(session, &recipient.device_id())?;
        if recipient_proof.credential.pk != recipient.offer.credential.pk
            || recipient_proof.credential.blind != recipient.offer.credential.blind
        {
            return Err(Error::Unauthorized);
        }
        let capabilities: Vec<_> = s
            .archives
            .values()
            .filter(|cap| {
                cap.source.sequence >= range.first_era
                    && cap.source.sequence <= range.last_era
                    && permitted(&cap.source.policy, admission.sequence, cap.source.sequence)
            })
            .cloned()
            .collect();
        if capabilities.len() > 2048 {
            return Err(Error::Limit);
        }
        let mut grant = Grant {
            issuer_proof,
            recipient_proof,
            admission: admission.clone(),
            certificate: session.certificate.clone(),
            issuer: s.identity.id,
            recipient: recipient.device_id(),
            enrollment: recipient.offer.history_nonce,
            range,
            capabilities,
            nonce: crypto::random(),
            signature: Vec::new(),
        };
        grant.signature =
            crypto::sign(&s.signing, &s.config.group, b"history grant", &grant.body())?;
        let id = grant.id();
        let (kem, shared) = crypto::encapsulate(&recipient.offer.history)?;
        let ctx = args(&[
            &s.config.group,
            &id,
            &grant.recipient,
            &grant.enrollment,
            &kem,
        ]);
        let cipher = crypto::seal_derived(
            &shared,
            b"history enrollment",
            &ctx,
            &Zeroizing::new(grant.encode()),
        )?;
        let envelope = GrantEnvelope {
            recipient: grant.recipient,
            enrollment: grant.enrollment,
            kem,
            cipher,
        };
        let r = s.recipient_control(
            Record::new(s.config.group, 9, admission.id(), id),
            &envelope.kem,
            &shared,
            &envelope.encode(),
        )?;
        let selector = crypto::random();
        let dependencies = grant
            .capabilities
            .iter()
            .map(ArchiveCapability::retention_root)
            .collect();
        let out = s.emit_dependencies(r, selector, false, dependencies)?;
        self.save(rev, &s)?;
        Ok(out)
    }
    /// Selector for a separately prepared history grant. Polling it never blocks live entry.
    /// This is the legacy discovery path. New grants use privately forwarded random selectors;
    /// use the issuer's `Outbound::retrieval_request()` with Driver's explicit import method.
    pub fn history_grant_request(&self) -> Result<Fetch> {
        let (_, s) = self.load()?;
        Ok(s.fetch(crypto::hash(
            b"history grant selector",
            &[&s.config.lookup.0, &s.offer.history_nonce],
        )))
    }
    /// Retrieve inline authorized archives independently of live reception, in any order.
    /// A bound source vault uses Driver::begin_archive_read / read_archive_page instead.
    pub fn history_requests(&self, range: HistoryRange) -> Result<Vec<Fetch>> {
        if range.first_era > range.last_era {
            return Err(Error::Malformed);
        }
        let (_, s) = self.load()?;
        if s.archive_vault.is_some() {
            return Err(Error::State);
        }

        Ok(s.archives
            .values()
            .filter(|c| c.source.sequence >= range.first_era && c.source.sequence <= range.last_era)
            .map(|c| s.fetch(c.segment))
            .collect())
    }
    /// Deliberately erase local archive capabilities in a range. Existing grants or copied
    /// plaintext at other endpoints cannot be revoked by this operation. For a bound source
    /// vault use Driver::forget_archived_history to retire both copies. An overlapping paged
    /// import is forgotten in full, because its parent key also authorizes the forgotten range.
    pub fn forget_history(&mut self, range: HistoryRange) -> Result<()> {
        if self.load()?.1.archive_vault.is_some() {
            return Err(Error::State);
        }
        self.forget_local_history(range)
    }
    pub(crate) fn forget_local_history(&mut self, range: HistoryRange) -> Result<()> {
        if range.first_era > range.last_era {
            return Err(Error::Malformed);
        }
        let (rev, mut s) = self.load()?;
        s.archives.retain(|_, c| {
            c.source.sequence < range.first_era || c.source.sequence > range.last_era
        });
        s.archive_order.retain(|id, _| s.archives.contains_key(id));
        pages::forget_range(&mut s, range)?;
        self.save(rev, &s)
    }
}
impl State {
    fn verify_archive_capability(&self, cap: &ArchiveCapability) -> Result<()> {
        let cert = FinalityCertificate::decode(&cap.certificate)?;
        cert.verify(&self.config.authority, &self.config.group)?;
        if cap.retention > 1
            || cap.key.0.len() != 32
            || cap.source.group != self.config.group
            || cert.checkpoint != cap.source.id()
            || cert.sequence != cap.source.sequence
            || cap.source.policy == Policy::None
            || !directory::capacity_valid(cap.source.capacity)
            || cap.source.active_count == 0
            || cap.source.active_count > cap.source.capacity
        {
            return Err(Error::Unauthorized);
        }
        Ok(())
    }
    fn open_archive(&mut self, r: &Record) -> Result<Vec<Event>> {
        let cap = self.archives.get(&r.key).ok_or(Error::Unauthorized)?;
        let cap = cap.clone();
        self.open_archive_capability(r, &cap)
    }
    fn open_archive_capability(
        &mut self,
        r: &Record,
        cap: &ArchiveCapability,
    ) -> Result<Vec<Event>> {
        self.verify_archive_capability(cap)?;
        if r.kind != 8 || r.key != cap.segment || r.group != self.config.group {
            return Err(Error::Crypto);
        }
        if r.era != cap.source.id() {
            return Err(Error::Crypto);
        }
        let plain = crypto::open_derived(&cap.key, b"archive segment", &r.public(), &r.first)?;
        let (mut archive, link) = if r.magic == *b"CoppR4D2" {
            let linked = LinkedArchive::decode(&plain.0)?;
            (
                linked.archive,
                Some((linked.sender_envelope, linked.body_key, linked.signature)),
            )
        } else {
            (ArchivePlain::decode(&plain.0)?, None)
        };
        if archive.source.encode() != cap.source.encode()
            || archive.certificate != cap.certificate
            || archive.frame.group != self.config.group
            || archive.frame.era != cap.source.id()
            || archive.frame.kind != 3
            || !archive.frame.first.is_empty()
            || !archive.frame.second.is_empty()
            || archive.content.message.len() > self.config.limits.message_bytes
        {
            return Err(Error::Crypto);
        }
        let pointer = ArchivePointer::decode(&archive.content.archive)?;
        if pointer.segment != cap.segment || pointer.key.0 != cap.key.0 {
            return Err(Error::Crypto);
        }
        archive.author.verify_checkpoint(&archive.source)?;
        let author = &archive.author.credential;
        if author.id != archive.header.sender {
            return Err(Error::Unauthorized);
        }
        crypto::verify(
            &author.pk,
            &self.config.group,
            b"content",
            &content_transcript(
                &archive.frame,
                &archive.header,
                &archive.content.message,
                &archive.content.archive,
            ),
            &archive.content.signature,
        )?;
        let original_id = if let Some((envelope, key, signature)) = link {
            if archive.frame.magic != *b"CoppR4D2"
                || envelope.len() != archive.header.encode().len() + 16
                || archive.frame.salt
                    != archive_body_commitment(&archive.frame, &archive.header, &key)
            {
                return Err(Error::Crypto);
            }
            archive.frame.second =
                seal_message_body(&archive.frame, &archive.header, &key, &archive.content)?;
            archive.frame.first = envelope;
            archive.frame.validate(&self.config.group)?;
            let id = archive.frame.id();
            crypto::verify(
                &author.pk,
                &self.config.group,
                b"archive original record/1",
                &args(&[&cap.segment, &id]),
                &signature,
            )?;
            Some(id)
        } else {
            None
        };
        self.archive_order
            .insert(cap.segment, pages::ArchiveOrder::new(cap, &archive.header));
        self.seen.insert(r.id());
        Ok(vec![Event::HistoryMessage {
            sender: author.id,
            era: cap.source.id(),
            era_sequence: cap.source.sequence,
            segment: cap.segment,
            original_id,
            plaintext: Zeroizing::new(std::mem::take(&mut archive.content.message)),
        }])
    }
    fn import_grant(&mut self, r: &Record) -> Result<Vec<Event>> {
        let outer = self.open_control(r)?;
        let envelope = GrantEnvelope::decode(&outer.0)?;
        if r.magic == *b"CoppR4D2" && envelope.kem.as_slice() != &r.first[..930] {
            return Err(Error::Crypto);
        }
        if envelope.recipient != self.identity.id || envelope.enrollment != self.offer.history_nonce
        {
            return Err(Error::Unauthorized);
        }
        let ctx = args(&[
            &self.config.group,
            &r.key,
            &envelope.recipient,
            &envelope.enrollment,
            &envelope.kem,
        ]);
        let shared = crypto::decapsulate(&self.history_key, &envelope.kem)?;
        let plain = crypto::open_derived(&shared, b"history enrollment", &ctx, &envelope.cipher)?;
        let grant = Grant::decode(&plain.0)?;
        if grant.id() != r.key
            || grant.admission.id() != r.era
            || grant.admission.group != self.config.group
            || grant.recipient != self.identity.id
            || grant.enrollment != envelope.enrollment
            || grant.capabilities.len() > 2048
        {
            return Err(Error::Crypto);
        }
        let current = self.session.as_ref().ok_or(Error::NeedsSync)?;
        if current.checkpoint.id() != grant.admission.id() {
            return Err(Error::Unauthorized);
        }
        let cert = FinalityCertificate::decode(&grant.certificate)?;
        cert.verify(&self.config.authority, &self.config.group)?;
        if cert.checkpoint != grant.admission.id() || cert.sequence != grant.admission.sequence {
            return Err(Error::Crypto);
        }
        grant.issuer_proof.verify_checkpoint(&grant.admission)?;
        grant.recipient_proof.verify_checkpoint(&grant.admission)?;
        if grant.issuer_proof.credential.id != grant.issuer
            || grant.recipient_proof.credential.id != self.identity.id
            || grant.recipient_proof.credential.pk != self.identity.pk
            || grant.recipient_proof.credential.blind != self.identity.blind
        {
            return Err(Error::Unauthorized);
        }
        let issuer = &grant.issuer_proof.credential;
        crypto::verify(
            &issuer.pk,
            &self.config.group,
            b"history grant",
            &grant.body(),
            &grant.signature,
        )?;
        range_valid(
            &grant.admission.policy,
            grant.admission.sequence,
            grant.range,
        )?;
        let mut ids = BTreeSet::new();
        for cap in &grant.capabilities {
            self.verify_archive_capability(cap)?;
            if !ids.insert(cap.segment)
                || cap.source.sequence < grant.range.first_era
                || cap.source.sequence > grant.range.last_era
                || !permitted(
                    &grant.admission.policy,
                    grant.admission.sequence,
                    cap.source.sequence,
                )
                || !permitted(
                    &cap.source.policy,
                    grant.admission.sequence,
                    cap.source.sequence,
                )
            {
                return Err(Error::Unauthorized);
            }
            if let Some(existing) = self.archives.get(&cap.segment) {
                if existing.encode() != cap.encode() {
                    return Err(Error::Conflict);
                }
            }
        }
        for cap in &grant.capabilities {
            self.archives.insert(cap.segment, cap.clone());
        }
        let (pk, key) = crypto::kem_keypair();
        self.history_key = key;
        self.offer.history = pk;
        self.offer.history_nonce = crypto::random();
        self.offer.signature = crypto::sign(
            &self.signing,
            &self.config.group,
            b"enrollment",
            &self.offer.body(),
        )?;
        self.seen.insert(r.id());
        Ok(vec![Event::HistoryGranted {
            records: grant.capabilities.len(),
        }])
    }
}

#[cfg(test)]
mod tests;

impl<S: Store> Client<S> {
    pub(crate) fn has_membership_evidence(&self, era: Option<Id>) -> Result<bool> {
        let s = self.load()?.1;
        let session = match era {
            Some(id) => s
                .session
                .as_ref()
                .filter(|v| v.checkpoint.id() == id)
                .or_else(|| s.past_sessions.get(&id)),
            None => s.session.as_ref(),
        }
        .ok_or(Error::State)?;
        Ok(session.checkpoint.roster.len() as u64 == session.checkpoint.active_count)
    }
    pub(crate) fn membership_evidence_request(&self, era: Option<Id>) -> Result<Fetch> {
        let s = self.load()?.1;
        let session = match era {
            Some(id) => s
                .session
                .as_ref()
                .filter(|v| v.checkpoint.id() == id)
                .or_else(|| s.past_sessions.get(&id)),
            None => s.session.as_ref(),
        }
        .ok_or(Error::State)?;
        Ok(s.fetch(crypto::hash(
            b"private roster selector/1",
            &[&session.directory.0, &session.checkpoint.id()],
        )))
    }
    /// Verified full roster of the current era, for independent application audience checks.
    /// Fails until authenticated full membership evidence has been installed.
    pub fn verified_members(&self) -> Result<Vec<Id>> {
        Ok(self.verified_audience()?.1)
    }
    /// Verified checkpoint and its complete roster, read from one committed snapshot.
    pub fn verified_audience(&self) -> Result<(Id, Vec<Id>)> {
        let state = self.load()?.1;
        let session = state.session.as_ref().ok_or(Error::State)?;
        if session.checkpoint.roster.len() as u64 != session.checkpoint.active_count {
            return Err(Error::MembershipRequired(session.checkpoint.id()));
        }
        Ok((
            session.checkpoint.id(),
            session.checkpoint.roster.iter().map(|c| c.id).collect(),
        ))
    }
    /// Import finalized private governance metadata when planning or validating a complete cover.
    /// Normal latest-entry return never requires downloading this full view.
    pub fn install_membership_view(&mut self, view: MembershipView) -> Result<()> {
        let (rev, mut s) = self.load()?;
        let cp = &view.checkpoint;
        view.certificate
            .verify(&s.config.authority, &s.config.group)?;
        if cp.id() != view.certificate.checkpoint
            || cp.sequence != view.certificate.sequence
            || cp.group != s.config.group
            || cp.roster.len() as u64 != cp.active_count
            || !sorted(&cp.roster.iter().map(|c| c.id).collect::<Vec<_>>())
            || directory::checkpoint_tree(cp).is_err()
        {
            return Err(Error::Unauthorized);
        }
        let session = if s
            .session
            .as_ref()
            .is_some_and(|x| x.checkpoint.id() == cp.id())
        {
            s.session.as_mut().unwrap()
        } else {
            s.past_sessions.get_mut(&cp.id()).ok_or(Error::State)?
        };
        if session.checkpoint.id() != cp.id() {
            return Err(Error::Conflict);
        }
        session.checkpoint.roster = cp.roster.clone();
        s.membership_views.insert(cp.id(), cp.roster.clone());
        self.save(rev, &s)
    }
    /// Ready-to-send live capability registration, authenticated by the pinned authority.
    pub fn delivery_registration(&self) -> Result<Option<crate::DeliveryRegistration>> {
        let (_, s) = self.load()?;
        s.session
            .as_ref()
            .map(|session| {
                Ok(crate::DeliveryRegistration {
                    certificate: FinalityCertificate::decode(&session.certificate)?,
                    capability: session
                        .delivery
                        .0
                        .as_slice()
                        .try_into()
                        .map_err(|_| Error::State)?,
                })
            })
            .transpose()
    }
    /// Export only the wake scope for the installed era. An observed successor without
    /// installed receiving keys withdraws the old scope from the endpoint's subscription.
    pub fn delivery_wake_scope(&self) -> Result<Option<Id>> {
        let (_, state) = self.load()?;
        if state.ensure_current().is_err() {
            return Ok(None);
        }
        let session = state.session.as_ref().ok_or(Error::State)?;
        let capability: &Id = session
            .delivery
            .0
            .as_slice()
            .try_into()
            .map_err(|_| Error::State)?;
        Ok(Some(crate::transport::wake_scope(
            &session.checkpoint.id(),
            capability,
        )))
    }
    /// Forget a delivery replica's scan cursor. Replay/key-consumption markers are retained.
    pub fn forget_delivery_stream(&mut self, stream: Id) -> Result<()> {
        let (rev, mut s) = self.load()?;
        s.mailbox_cursors.remove(&stream);
        if stream == [0; 32] {
            s.mailbox_cursor = 0;
        }
        self.save(rev, &s)
    }
    pub(crate) fn delivery_cursors(&self) -> Result<BTreeMap<Id, u64>> {
        let s = self.load()?.1;
        let mut cursors = s.mailbox_cursors;
        if s.mailbox_cursor != 0 {
            cursors.insert([0; 32], s.mailbox_cursor);
        }
        Ok(cursors)
    }
    pub(crate) fn acknowledge_stream(&mut self, stream: Id, cursor: u64) -> Result<()> {
        if stream == [0; 32] {
            return self.acknowledge_mailbox(cursor);
        }
        let (rev, mut s) = self.load()?;
        let known = *s.mailbox_cursors.get(&stream).unwrap_or(&0);
        if cursor < known {
            return Err(Error::Conflict);
        }
        // Most polls find nothing new, and a save also moves the rollback witness.
        if cursor == known {
            return Ok(());
        }
        s.mailbox_cursors.insert(stream, cursor);
        // A replica names its own stream, so one that keeps changing the name must not use up the
        // room for all others. Reading a forgotten stream again is safe: replay markers are kept.
        while s.mailbox_cursors.len() + usize::from(s.mailbox_cursor != 0) > MAX_DELIVERY_STREAMS {
            let least = s
                .mailbox_cursors
                .iter()
                .filter(|(other, _)| **other != stream)
                .min_by_key(|(_, cursor)| **cursor)
                .map(|(other, _)| *other)
                .ok_or(Error::Limit)?;
            s.mailbox_cursors.remove(&least);
        }
        self.save(rev, &s)
    }
    pub(crate) fn acknowledge_mailbox(&mut self, cursor: u64) -> Result<()> {
        let (rev, mut s) = self.load()?;
        if cursor < s.mailbox_cursor {
            return Err(Error::Conflict);
        }
        if cursor == s.mailbox_cursor {
            return Ok(());
        }
        s.mailbox_cursor = cursor;
        self.save(rev, &s)
    }
    /// Opaque group identifier for adapter routing.
    pub fn group_id(&self) -> Result<Id> {
        Ok(self.load()?.1.config.group)
    }
    /// Register privately authenticated enrollment offers without exposing key management internals.
    pub fn register_join_requests(&mut self, offers: &[JoinRequest]) -> Result<()> {
        let (rev, mut s) = self.load()?;
        for offer in offers {
            offer.offer.validate(&s.config.group)?;
            s.known_identities
                .insert(offer.device_id(), offer.offer.credential.clone());
        }
        self.save(rev, &s)
    }
}
impl State {
    fn publish_credential(
        &mut self,
        cp: &Checkpoint,
        directory: &Secret,
        proof: &CredentialProof,
    ) -> Result<()> {
        let selector = directory::credential_selector(&directory.0, &cp.id(), &proof.credential.id);
        if !self.published_credentials.insert(selector) {
            return Ok(());
        }
        let mut r = Record::new(self.config.group, 12, cp.id(), selector);
        r.first = crypto::seal_derived(
            directory,
            b"credential directory",
            &r.public(),
            &proof.encode(),
        )?;
        self.emit_dependencies(
            r,
            selector,
            false,
            if cp.capacity > 1 {
                vec![cp.roster_root]
            } else {
                Vec::new()
            },
        )?;
        Ok(())
    }
    fn ensure_own_directory_record(&mut self) -> Result<()> {
        let session = self.session.as_ref().ok_or(Error::State)?;
        let cp = session.checkpoint.clone();
        let directory = session.directory.clone();
        let proof = session
            .proofs
            .get(&self.identity.id)
            .ok_or(Error::State)?
            .clone();
        self.publish_credential(&cp, &directory, &proof)
    }
    fn own_entry_proof(
        &mut self,
        cp: &Checkpoint,
        directory: &Secret,
        scoped: bool,
    ) -> Result<CredentialProof> {
        let proof = if self.identity.slot == u64::MAX {
            let selector =
                directory::credential_selector(&directory.0, &cp.id(), &self.identity.id);
            let found = self.directory_proofs.values().find(|p| {
                let mut credential = self.identity.clone();
                credential.slot = p.proof.index;
                p.root == cp.roster_root
                    && p.capacity == cp.capacity
                    && (p.leaf == directory::leaf(&self.config.group, cp.capacity, &credential)
                        || p.leaf
                            == directory::salted_leaf(
                                &cp.nonce,
                                &directory::leaf(&self.config.group, cp.capacity, &credential),
                            ))
            });
            if let Some(proof) = found {
                let mut credential = self.identity.clone();
                credential.slot = proof.proof.index;
                CredentialProof {
                    credential,
                    proof: proof.proof.clone(),
                }
            } else {
                if !self.credential_records.contains_key(&selector) {
                    self.bootstrap_requests
                        .insert(selector, (cp.roster_root, cp.capacity));
                    if scoped {
                        self.bootstrap_salts.insert(cp.roster_root, cp.nonce);
                    }
                }
                let r = self
                    .credential_records
                    .get(&selector)
                    .ok_or(Error::Missing(selector))?;
                if r.kind != 12 || r.era != cp.id() || r.key != selector {
                    return Err(Error::Crypto);
                }
                let plain = crypto::open_derived(
                    directory,
                    b"credential directory",
                    &r.public(),
                    &r.first,
                )?;
                CredentialProof::decode(&plain.0)?
            }
        } else {
            let selector = directory::proof_selector(
                &self.config.group,
                &cp.roster_root,
                cp.capacity,
                self.identity.slot,
            );
            let proof = self.directory_proofs.get(&selector).ok_or_else(|| {
                Error::Dependency(Box::new(Fetch {
                    selector,
                    authorization: self.config.control.0.as_slice().try_into().unwrap(),
                    kind: FetchKind::RosterProof {
                        group: self.config.group,
                        root: cp.roster_root,
                        capacity: cp.capacity,
                        slot: self.identity.slot,
                    },
                }))
            })?;
            CredentialProof {
                credential: self.identity.clone(),
                proof: proof.proof.clone(),
            }
        };
        proof.verify_checkpoint(cp)?;
        if proof.credential.id != self.identity.id
            || proof.credential.pk != self.identity.pk
            || proof.credential.blind != self.identity.blind
        {
            return Err(Error::Unauthorized);
        }
        Ok(proof)
    }
    fn member_proof(&self, session: &Session, id: &Id) -> Result<CredentialProof> {
        if let Some(proof) = session.proofs.get(id) {
            return Ok(proof.clone());
        }
        if session.checkpoint.roster.len() as u64 == session.checkpoint.active_count {
            return directory::checkpoint_tree(&session.checkpoint)?.credential_proof(id);
        }
        Err(Error::Missing(directory::credential_selector(
            &session.directory.0,
            &session.checkpoint.id(),
            id,
        )))
    }
}

impl<S: Store> Client<S> {
    /// Prepublish bounded, independently keyed enrollment offers before going offline.
    /// Imported replacement pools remain unready until this device validates them and emits
    /// readiness; prepublication never makes an unimported receiving pool usable.
    pub fn reserve_enrollment(&mut self, count: u32) -> Result<Vec<JoinRequest>> {
        let (rev, mut s) = self.load()?;
        if count == 0 || count > 256 || s.enrollment_reserves.len() + count as usize > 256 {
            return Err(Error::Limit);
        }
        let mut offers = Vec::new();
        for _ in 0..count {
            let (pk, key) = crypto::kem_keypair();
            let mut offer = s.offer.clone();
            offer.enrollment = pk;
            offer.nonce = crypto::random();
            offer.signature =
                crypto::sign(&s.signing, &s.config.group, b"enrollment", &offer.body())?;
            s.enrollment_reserves
                .insert(offer.nonce, (offer.clone(), key));
            offers.push(JoinRequest { offer });
        }
        self.save(rev, &s)?;
        Ok(offers)
    }
    /// Return retained prepublished offers after restart without generating or reusing keys.
    pub fn enrollment_reserves(&self) -> Result<Vec<JoinRequest>> {
        Ok(self
            .load()?
            .1
            .enrollment_reserves
            .values()
            .map(|(offer, _)| JoinRequest {
                offer: offer.clone(),
            })
            .collect())
    }
    /// Forecast this producer's locally usable complete covers without reserving any ticket.
    pub fn inventory_status(&self, forecast: u32) -> Result<crate::InventoryStatus> {
        let s = self.load()?.1;
        s.inventory_status(forecast)
    }
    /// Create/recover signed replenishment work only at the low-water threshold. The same
    /// durable plan is retried after a crash; generation is not regenerated on each poll.
    pub fn inventory_maintenance(
        &mut self,
        policy: crate::InventoryPolicy,
    ) -> Result<Vec<crate::InventoryWork>> {
        if policy.target_tickets <= policy.low_water
            || policy.target_tickets > 256
            || policy.low_water >= policy.forecast
        {
            return Err(Error::Limit);
        }
        let (rev, mut s) = self.load()?;
        s.ensure_current()?;
        if s.maintenance_plan.is_some() && s.maintenance_tickets != Some(policy.target_tickets) {
            return Err(Error::Conflict);
        }
        let status = s.inventory_status(policy.forecast)?;
        if s.maintenance_plan.is_none()
            && status.entry_rounds > policy.low_water
            && status.contribution_rounds > policy.low_water
        {
            self.save(rev, &s)?;
            return Ok(Vec::new());
        }
        let members = s
            .session
            .as_ref()
            .ok_or(Error::State)?
            .checkpoint
            .roster
            .iter()
            .map(|c| c.id)
            .collect::<Vec<_>>();
        if s.maintenance_plan
            .as_ref()
            .is_none_or(|p| p.members() != members)
        {
            s.maintenance_plan = Some(crate::InventoryPlan::new(&members)?);
            s.maintenance_base = Some(s.session.as_ref().unwrap().checkpoint.id());
            s.maintenance_tickets = Some(policy.target_tickets)
        }
        let plan = s.maintenance_plan.as_ref().unwrap();
        let base = s.maintenance_base.ok_or(Error::State)?;
        let mut work = Vec::new();
        for publisher in plan.publishers() {
            let mut w = crate::InventoryWork {
                plan: plan.clone(),
                producer: s.identity.id,
                publisher,
                base,
                tickets: policy.target_tickets,
                signature: Vec::new(),
            };
            w.signature = crypto::sign(&s.signing, &s.config.group, b"inventory work", &w.body())?;
            work.push(w)
        }
        self.save(rev, &s)?;
        Ok(work)
    }
    /// Validate a current member's signed replenishment instruction before leasing prekeys.
    /// Its cohort must still match current membership; unrelated era renewals may occur.
    pub fn validate_inventory_work(&self, work: &crate::InventoryWork) -> Result<()> {
        let s = self.load()?.1;
        s.ensure_current()?;
        let session = s.session.as_ref().ok_or(Error::State)?;
        if session.checkpoint.roster.len() as u64 != session.checkpoint.active_count {
            return Err(Error::MembershipRequired(session.checkpoint.id()));
        }
        let members: Vec<_> = session.checkpoint.roster.iter().map(|c| c.id).collect();
        if work.publisher != s.identity.id
            || work.plan.members() != members
            || work.tickets == 0
            || work.tickets > 256
        {
            return Err(Error::Unauthorized);
        }
        let producer = session
            .checkpoint
            .roster
            .iter()
            .find(|c| c.id == work.producer)
            .ok_or(Error::Unauthorized)?;
        crypto::verify(
            &producer.pk,
            &s.config.group,
            b"inventory work",
            &work.body(),
            &work.signature,
        )?;
        Ok(())
    }
    /// Verify and prepare one privately delivered publisher instruction, reusing a durable
    /// prepared ceremony on retry. Only a current member's signed work is accepted.
    pub fn prepare_inventory_work(
        &mut self,
        work: &crate::InventoryWork,
        offers: &[JoinRequest],
    ) -> Result<Option<SetupRequest>> {
        self.validate_inventory_work(work)?;
        let (rev, mut s) = self.load()?;
        if s.has_prepared_inventory_operation()? {
            return Err(Error::Conflict);
        }
        if s.completed_inventory_work.contains_key(&work.id()) {
            return Ok(None);
        }
        if let Some(setup) = &s.setup {
            if setup.catalog.generation != work.plan.generation
                || setup.catalog.nodes.iter().any(|n| {
                    n.producer != work.producer || n.tickets.len() != work.tickets as usize
                })
            {
                return Err(Error::Conflict);
            }
            let request = SetupRequest {
                catalog: setup.catalog.clone(),
            };
            s.pending_inventory_work = Some(work.id());
            self.save(rev, &s)?;
            return Ok(Some(request));
        }
        let request = self.prepare_inventory(&work.plan, offers, work.producer, work.tickets)?;
        let (rev, mut s) = self.load()?;
        s.pending_inventory_work = Some(work.id());
        self.save(rev, &s)?;
        Ok(Some(request))
    }
    /// Pending private forwarding records for an already published work item.
    pub fn inventory_work_deliveries(&self, work: Id) -> Result<Vec<crate::EnrollmentDelivery>> {
        let s = self.load()?.1;
        let selectors = s.completed_inventory_work.get(&work).ok_or(Error::State)?;
        Ok(selectors
            .iter()
            .filter_map(|id| s.enrollment_deliveries.get(id).cloned())
            .collect())
    }
    /// Retire a cohort from future cover selection. By default unread receiving keys survive.
    /// Explicit abandonment erases unused keys; replay/alias markers are never reset.
    pub fn retire_inventory(&mut self, catalog: Id, mode: crate::Retirement) -> Result<()> {
        let (rev, mut s) = self.load()?;
        s.retire_catalog(catalog, mode)?;
        self.save(rev, &s)
    }
    /// Finalize replenishment only after every planned scope/publisher has complete readiness.
    /// Old cohorts then stop new use; reserved unread tickets remain available asynchronously.
    pub fn finish_inventory_maintenance(&mut self) -> Result<bool> {
        let (rev, mut s) = self.load()?;
        let Some(plan) = s.maintenance_plan.clone() else {
            return Ok(false);
        };
        let cp = &s.session.as_ref().ok_or(Error::State)?.checkpoint;
        if cp.roster.len() as u64 != cp.active_count {
            return Ok(false);
        }
        let members: Vec<_> = cp.roster.iter().map(|c| c.id).collect();
        if plan.members() != members {
            return Ok(false);
        }
        for publisher in plan.publishers() {
            let expected: BTreeSet<_> = plan
                .scopes_for(publisher)
                .into_iter()
                .flat_map(|audience| {
                    [0u8, 1]
                        .into_iter()
                        .map(move |purpose| (audience.clone(), purpose))
                })
                .collect();
            if !s.catalogs.values().any(|c| {
                c.catalog.generation == plan.generation
                    && c.catalog.publisher == publisher
                    && c.catalog.nodes.iter().all(|n| {
                        n.producer == s.identity.id
                            && n.tickets.len() >= s.maintenance_tickets.unwrap_or(u32::MAX) as usize
                            && n.audience.iter().all(|m| c.ready.contains_key(m))
                    })
                    && c.catalog
                        .nodes
                        .iter()
                        .map(|n| (n.audience.clone(), n.purpose))
                        .collect::<BTreeSet<_>>()
                        == expected
            }) {
                return Ok(false);
            }
        }
        let old: Vec<_> = s
            .catalogs
            .iter()
            .filter(|(id, c)| {
                !s.retired_catalogs.contains(*id)
                    && c.catalog.generation != plan.generation
                    && c.catalog.nodes.iter().all(|n| n.producer == s.identity.id)
            })
            .map(|(id, _)| *id)
            .collect();
        for catalog in old {
            s.retire_catalog(catalog, crate::Retirement::PreserveUnread)?;
        }
        s.maintenance_plan = None;
        s.maintenance_base = None;
        s.maintenance_tickets = None;
        self.save(rev, &s)?;
        Ok(true)
    }
    /// Prune retired public catalog caches only when no private ticket remains. Required old
    /// public proofs may be fetched again; retired catalogs never re-enter new cover selection.
    pub fn prune_retired_inventory(&mut self) -> Result<usize> {
        let (rev, mut s) = self.load()?;
        let before = s.catalogs.len();
        s.catalogs.retain(|id, c| {
            !s.retired_catalogs.contains(id)
                || c.catalog
                    .nodes
                    .iter()
                    .flat_map(|n| &n.tickets)
                    .any(|t| s.keys.contains_key(&t.id))
        });
        let removed = before - s.catalogs.len();
        self.save(rev, &s)?;
        Ok(removed)
    }
}
impl State {
    fn inventory_status(&self, forecast: u32) -> Result<crate::InventoryStatus> {
        if forecast == 0 || forecast > 256 {
            return Err(Error::Limit);
        }
        let cp = &self.session.as_ref().ok_or(Error::State)?.checkpoint;
        if cp.roster.len() as u64 != cp.active_count {
            return Err(Error::MembershipRequired(cp.id()));
        }
        let members: Vec<_> = cp.roster.iter().map(|c| c.id).collect();
        let rounds = |purpose| -> Result<u32> {
            let mut reserved = self.reserved.clone();
            let mut rounds = 0;
            while rounds < forecast {
                match self.select_cover_reserved(&members, purpose, &reserved) {
                    Ok(cover) => {
                        reserved.extend(cover.iter().map(|c| c.ticket));
                        rounds += 1
                    }
                    Err(Error::Inventory) => break,
                    Err(e) => return Err(e),
                }
            }
            Ok(rounds)
        };
        Ok(crate::InventoryStatus {
            producer: self.identity.id,
            entry_rounds: rounds(0)?,
            contribution_rounds: rounds(1)?,
            private_tickets: self.keys.len(),
            enrollment_reserves: self.enrollment_reserves.len(),
            retired_catalogs: self.retired_catalogs.len(),
            free_slots: cp.capacity - cp.next_slot,
        })
    }
}
impl State {
    fn apply_retirement(&mut self, notice: &RetirementNotice) -> Result<()> {
        let state = self
            .catalogs
            .get(&notice.catalog)
            .ok_or(Error::Missing(notice.catalog))?;
        if !notice.reserved.windows(2).all(|p| p[0] < p[1])
            || state
                .catalog
                .nodes
                .iter()
                .any(|n| n.producer != notice.producer)
        {
            return Err(Error::Unauthorized);
        }
        let producer = state
            .catalog
            .members
            .iter()
            .find(|m| m.credential.id == notice.producer)
            .ok_or(Error::Unauthorized)?;
        crypto::verify(
            &producer.credential.pk,
            &self.config.group,
            b"inventory retirement",
            &notice.body(),
            &notice.signature,
        )?;
        let tickets: BTreeSet<_> = state
            .catalog
            .nodes
            .iter()
            .flat_map(|n| n.tickets.iter().map(|t| t.id))
            .collect();
        if notice.reserved.iter().any(|t| !tickets.contains(t)) {
            return Err(Error::Unauthorized);
        }
        let commitment = crypto::hash(b"inventory retirement", &[&notice.body()]);
        if self
            .retirement_commitments
            .get(&notice.catalog)
            .is_some_and(|old| *old != commitment)
        {
            return Err(Error::Conflict);
        }
        self.retirement_commitments
            .insert(notice.catalog, commitment);
        self.retired_catalogs.insert(notice.catalog);
        for ticket in tickets {
            if notice.reserved.binary_search(&ticket).is_err()
                && self.keys.remove(&ticket).is_some()
            {
                self.consumed.insert(ticket);
            }
        }
        Ok(())
    }
    fn retire_catalog(&mut self, catalog: Id, mode: crate::Retirement) -> Result<()> {
        if self.retired_catalogs.contains(&catalog) {
            return Err(Error::Replay);
        }
        if self
            .prepared
            .as_ref()
            .is_some_and(|p| p.checkpoint.cover.iter().any(|c| c.catalog == catalog))
            || self
                .setup
                .as_ref()
                .is_some_and(|c| c.catalog.id() == catalog)
        {
            return Err(Error::State);
        }
        let c = &self
            .catalogs
            .get(&catalog)
            .ok_or(Error::Missing(catalog))?
            .catalog;
        if c.nodes.iter().any(|n| n.producer != self.identity.id) {
            return Err(Error::Unauthorized);
        }
        let tickets: BTreeSet<_> = c
            .nodes
            .iter()
            .flat_map(|n| n.tickets.iter().map(|t| t.id))
            .collect();
        let mut notice = RetirementNotice {
            catalog,
            producer: self.identity.id,
            reserved: tickets.intersection(&self.reserved).copied().collect(),
            signature: Vec::new(),
        };
        notice.signature = crypto::sign(
            &self.signing,
            &self.config.group,
            b"inventory retirement",
            &notice.body(),
        )?;
        self.apply_retirement(&notice)?;
        if mode == crate::Retirement::AbandonUnread {
            for ticket in &tickets {
                if self.keys.remove(ticket).is_some() {
                    self.consumed.insert(*ticket);
                }
            }
        }
        let record = self.control_record(15, [0; 32], catalog, &notice.encode())?;
        let selector = crypto::hash(
            b"inventory retirement selector",
            &[&self.config.lookup.0, &catalog],
        );
        self.emit_dependencies(record, selector, false, vec![catalog])?;
        Ok(())
    }
}

#[cfg(feature = "fuzzing")]
pub(crate) fn fuzz_history_decode(bytes: &[u8]) {
    pages::fuzz_decode(bytes);
}

impl<S: Store> Client<S> {
    /// Bind this current group member to successor keys, without disclosing message keys.
    /// The current owner independently verifies this exact-era endorsement before handoff.
    pub fn endorse_owner_candidate(
        &mut self,
        candidate: &OwnerCandidate,
    ) -> Result<OwnerEndorsement> {
        OwnerCandidate::from_private_bytes(&candidate.to_private_bytes())?;
        let s = self.load()?.1;
        s.ensure_current()?;
        let mut proof = OwnerEndorsement {
            group: s.config.group,
            era: s.session.as_ref().ok_or(Error::State)?.checkpoint.id(),
            member: s.identity.id,
            candidate: candidate.id(),
            signature: Vec::new(),
        };
        proof.signature = crypto::sign(
            &s.signing,
            &s.config.group,
            b"owner candidate endorsement/1",
            &proof.body(),
        )?;
        Ok(proof)
    }
    /// Prepare the current owner's authenticated succession proof for delivery/gossip.
    /// It is public governance metadata, not a member credential or secret capability.
    pub fn publish_owner_transition(
        &mut self,
        transition: &OwnerTransition,
    ) -> Result<Option<Outbound>> {
        let (rev, mut s) = self.load()?;
        if crate::authority::rotation::known_transition(&s.config.authority, transition.id())? {
            return Ok(None);
        }
        transition.next_anchor(&s.config.authority)?;
        if let Some(existing) = s.outbox.values().find(|o| {
            Record::decode(&o.bytes).is_ok_and(|r| r.kind == 24 && r.key == transition.id())
        }) {
            return Ok(Some(existing.clone()));
        }
        let mut record = Record::new(
            s.config.group,
            24,
            s.session.as_ref().map_or([0; 32], |v| v.checkpoint.id()),
            transition.id(),
        );
        record.magic = *b"CoppR4D2";
        record.first = transition.to_bytes();
        let out = s.emit(record, transition.id(), false)?;
        self.save(rev, &s)?;
        Ok(Some(out))
    }
}

impl<S: Store> Client<S> {
    /// Shared request for public owner updates. It reveals no endpoint identity.
    pub fn owner_updates_request(&self) -> Result<Fetch> {
        let s = self.load()?.1;
        Ok(Fetch {
            kind: FetchKind::Object,
            selector: crypto::hash(b"owner succession retention", &[&s.config.group]),
            authorization: s
                .config
                .control
                .0
                .as_slice()
                .try_into()
                .map_err(|_| Error::State)?,
        })
    }
    /// Current authenticated owner contact and anchor, if a succession has been accepted.
    /// Reapply this to routing adapters after restarting a driver.
    pub fn owner_contact(&self) -> Result<Option<(crate::GovernanceContact, Vec<u8>)>> {
        let s = self.load()?.1;
        let steps = crate::authority::rotation::transitions(&s.config.authority)?;
        steps
            .last()
            .map(|b| {
                Ok((
                    OwnerTransition::from_bytes(b)?.contact()?,
                    s.config.authority.clone(),
                ))
            })
            .transpose()
    }
    /// Accept a public signed owner update recovered outside the mailbox.
    pub fn accept_owner_transition(&mut self, bytes: &[u8]) -> Result<Vec<Event>> {
        let proof = OwnerTransition::from_bytes(bytes)?;
        let (rev, mut s) = self.load()?;
        if crate::authority::rotation::known_transition(&s.config.authority, proof.id())? {
            return Ok(Vec::new());
        }
        let mut r = Record::new(s.config.group, 24, [0; 32], proof.id());
        r.magic = *b"CoppR4D2";
        r.first = proof.to_bytes();
        let events = s.process_current(&r)?;
        self.save(rev, &s)?;
        Ok(events)
    }
}

impl State {
    fn section_layout() -> Id {
        crypto::hash(b"endpoint snapshot sections/1", &[b"v8/version,directory_nodes,directory_proofs,credential_records,bootstrap_requests,membership_views,published_nodes,published_credentials,known_identities,mailbox_cursor,enrollment_deliveries,config,identity,signing,enrollment,history_key,archives,offer,catalogs,keys,aliases,consumed,reserved,setup,prepared,session,past_sessions,forgotten_eras,target,challenge,outbox,objects,pending,seen,produced,now,enrollment_reserves,mailbox_cursors,retired_catalogs,retirement_commitments,maintenance_plan,maintenance_base,maintenance_tickets,pending_inventory_work,completed_inventory_work,public_key_catalogs,bootstrap_salts,control_keys,node_metadata,catalog_metadata,setup_envelope_keys,archive_order,history_exports,history_imports,archive_vault,extensions"])
    }
    fn sections(&self, previous: Option<&Self>) -> Result<Vec<crate::storage::SnapshotSection>> {
        let _metric = crate::metrics::Span::new("client.serialize_sections");
        let mut parts = Vec::new();
        parts.push(if false {
            None
        } else {
            Some(Zeroizing::new(
                state_codec()
                    .serialize(&self.version)
                    .map_err(|e| Error::Storage(e.to_string()))?,
            ))
        });
        parts.push(
            if previous.is_some_and(|s| self.directory_nodes.same_allocation(&s.directory_nodes)) {
                None
            } else {
                Some(Zeroizing::new(
                    state_codec()
                        .serialize(&self.directory_nodes)
                        .map_err(|e| Error::Storage(e.to_string()))?,
                ))
            },
        );
        parts.push(
            if previous.is_some_and(|s| self.directory_proofs.same_allocation(&s.directory_proofs))
            {
                None
            } else {
                Some(Zeroizing::new(
                    state_codec()
                        .serialize(&self.directory_proofs)
                        .map_err(|e| Error::Storage(e.to_string()))?,
                ))
            },
        );
        parts.push(
            if previous.is_some_and(|s| {
                self.credential_records
                    .same_allocation(&s.credential_records)
            }) {
                None
            } else {
                Some(Zeroizing::new(
                    state_codec()
                        .serialize(&self.credential_records)
                        .map_err(|e| Error::Storage(e.to_string()))?,
                ))
            },
        );
        parts.push(
            if previous.is_some_and(|s| {
                self.bootstrap_requests
                    .same_allocation(&s.bootstrap_requests)
            }) {
                None
            } else {
                Some(Zeroizing::new(
                    state_codec()
                        .serialize(&self.bootstrap_requests)
                        .map_err(|e| Error::Storage(e.to_string()))?,
                ))
            },
        );
        parts.push(
            if previous.is_some_and(|s| self.membership_views.same_allocation(&s.membership_views))
            {
                None
            } else {
                Some(Zeroizing::new(
                    state_codec()
                        .serialize(&self.membership_views)
                        .map_err(|e| Error::Storage(e.to_string()))?,
                ))
            },
        );
        parts.push(
            if previous.is_some_and(|s| self.published_nodes.same_allocation(&s.published_nodes)) {
                None
            } else {
                Some(Zeroizing::new(
                    state_codec()
                        .serialize(&self.published_nodes)
                        .map_err(|e| Error::Storage(e.to_string()))?,
                ))
            },
        );
        parts.push(
            if previous.is_some_and(|s| {
                self.published_credentials
                    .same_allocation(&s.published_credentials)
            }) {
                None
            } else {
                Some(Zeroizing::new(
                    state_codec()
                        .serialize(&self.published_credentials)
                        .map_err(|e| Error::Storage(e.to_string()))?,
                ))
            },
        );
        parts.push(
            if previous.is_some_and(|s| self.known_identities.same_allocation(&s.known_identities))
            {
                None
            } else {
                Some(Zeroizing::new(
                    state_codec()
                        .serialize(&self.known_identities)
                        .map_err(|e| Error::Storage(e.to_string()))?,
                ))
            },
        );
        parts.push(if false {
            None
        } else {
            Some(Zeroizing::new(
                state_codec()
                    .serialize(&self.mailbox_cursor)
                    .map_err(|e| Error::Storage(e.to_string()))?,
            ))
        });
        parts.push(
            if previous.is_some_and(|s| {
                self.enrollment_deliveries
                    .same_allocation(&s.enrollment_deliveries)
            }) {
                None
            } else {
                Some(Zeroizing::new(
                    state_codec()
                        .serialize(&self.enrollment_deliveries)
                        .map_err(|e| Error::Storage(e.to_string()))?,
                ))
            },
        );
        parts.push(if false {
            None
        } else {
            Some(Zeroizing::new(
                state_codec()
                    .serialize(&self.config)
                    .map_err(|e| Error::Storage(e.to_string()))?,
            ))
        });
        parts.push(if false {
            None
        } else {
            Some(Zeroizing::new(
                state_codec()
                    .serialize(&self.identity)
                    .map_err(|e| Error::Storage(e.to_string()))?,
            ))
        });
        parts.push(if false {
            None
        } else {
            Some(Zeroizing::new(
                state_codec()
                    .serialize(&self.signing)
                    .map_err(|e| Error::Storage(e.to_string()))?,
            ))
        });
        parts.push(if false {
            None
        } else {
            Some(Zeroizing::new(
                state_codec()
                    .serialize(&self.enrollment)
                    .map_err(|e| Error::Storage(e.to_string()))?,
            ))
        });
        parts.push(if false {
            None
        } else {
            Some(Zeroizing::new(
                state_codec()
                    .serialize(&self.history_key)
                    .map_err(|e| Error::Storage(e.to_string()))?,
            ))
        });
        parts.push(
            if previous.is_some_and(|s| self.archives.same_allocation(&s.archives)) {
                None
            } else {
                Some(Zeroizing::new(
                    state_codec()
                        .serialize(&self.archives)
                        .map_err(|e| Error::Storage(e.to_string()))?,
                ))
            },
        );
        parts.push(if false {
            None
        } else {
            Some(Zeroizing::new(
                state_codec()
                    .serialize(&self.offer)
                    .map_err(|e| Error::Storage(e.to_string()))?,
            ))
        });
        parts.push(
            if previous.is_some_and(|s| self.catalogs.same_allocation(&s.catalogs)) {
                None
            } else {
                Some(Zeroizing::new(
                    state_codec()
                        .serialize(&self.catalogs)
                        .map_err(|e| Error::Storage(e.to_string()))?,
                ))
            },
        );
        parts.push(
            if previous.is_some_and(|s| self.keys.same_allocation(&s.keys)) {
                None
            } else {
                Some(Zeroizing::new(
                    state_codec()
                        .serialize(&self.keys)
                        .map_err(|e| Error::Storage(e.to_string()))?,
                ))
            },
        );
        parts.push(
            if previous.is_some_and(|s| self.aliases.same_allocation(&s.aliases)) {
                None
            } else {
                Some(Zeroizing::new(
                    state_codec()
                        .serialize(&self.aliases)
                        .map_err(|e| Error::Storage(e.to_string()))?,
                ))
            },
        );
        parts.push(
            if previous.is_some_and(|s| self.consumed.same_allocation(&s.consumed)) {
                None
            } else {
                Some(Zeroizing::new(
                    state_codec()
                        .serialize(&self.consumed)
                        .map_err(|e| Error::Storage(e.to_string()))?,
                ))
            },
        );
        parts.push(
            if previous.is_some_and(|s| self.reserved.same_allocation(&s.reserved)) {
                None
            } else {
                Some(Zeroizing::new(
                    state_codec()
                        .serialize(&self.reserved)
                        .map_err(|e| Error::Storage(e.to_string()))?,
                ))
            },
        );
        parts.push(if false {
            None
        } else {
            Some(Zeroizing::new(
                state_codec()
                    .serialize(&self.setup)
                    .map_err(|e| Error::Storage(e.to_string()))?,
            ))
        });
        parts.push(if false {
            None
        } else {
            Some(Zeroizing::new(
                state_codec()
                    .serialize(&self.prepared)
                    .map_err(|e| Error::Storage(e.to_string()))?,
            ))
        });
        parts.push(if false {
            None
        } else {
            Some(Zeroizing::new(
                state_codec()
                    .serialize(&self.session)
                    .map_err(|e| Error::Storage(e.to_string()))?,
            ))
        });
        parts.push(
            if previous.is_some_and(|s| self.past_sessions.same_allocation(&s.past_sessions)) {
                None
            } else {
                Some(Zeroizing::new(
                    state_codec()
                        .serialize(&self.past_sessions)
                        .map_err(|e| Error::Storage(e.to_string()))?,
                ))
            },
        );
        parts.push(
            if previous.is_some_and(|s| self.forgotten_eras.same_allocation(&s.forgotten_eras)) {
                None
            } else {
                Some(Zeroizing::new(
                    state_codec()
                        .serialize(&self.forgotten_eras)
                        .map_err(|e| Error::Storage(e.to_string()))?,
                ))
            },
        );
        parts.push(if false {
            None
        } else {
            Some(Zeroizing::new(
                state_codec()
                    .serialize(&self.target)
                    .map_err(|e| Error::Storage(e.to_string()))?,
            ))
        });
        parts.push(if false {
            None
        } else {
            Some(Zeroizing::new(
                state_codec()
                    .serialize(&self.challenge)
                    .map_err(|e| Error::Storage(e.to_string()))?,
            ))
        });
        parts.push(
            if previous.is_some_and(|s| self.outbox.same_allocation(&s.outbox)) {
                None
            } else {
                Some(Zeroizing::new(
                    state_codec()
                        .serialize(&self.outbox)
                        .map_err(|e| Error::Storage(e.to_string()))?,
                ))
            },
        );
        parts.push(
            if previous.is_some_and(|s| self.objects.same_allocation(&s.objects)) {
                None
            } else {
                Some(Zeroizing::new(
                    state_codec()
                        .serialize(&self.objects)
                        .map_err(|e| Error::Storage(e.to_string()))?,
                ))
            },
        );
        parts.push(
            if previous.is_some_and(|s| self.pending.same_allocation(&s.pending)) {
                None
            } else {
                Some(Zeroizing::new(
                    state_codec()
                        .serialize(&self.pending)
                        .map_err(|e| Error::Storage(e.to_string()))?,
                ))
            },
        );
        parts.push(
            if previous.is_some_and(|s| self.seen.same_allocation(&s.seen)) {
                None
            } else {
                Some(Zeroizing::new(
                    state_codec()
                        .serialize(&self.seen)
                        .map_err(|e| Error::Storage(e.to_string()))?,
                ))
            },
        );
        parts.push(
            if previous.is_some_and(|s| self.produced.same_allocation(&s.produced)) {
                None
            } else {
                Some(Zeroizing::new(
                    state_codec()
                        .serialize(&self.produced)
                        .map_err(|e| Error::Storage(e.to_string()))?,
                ))
            },
        );
        parts.push(if false {
            None
        } else {
            Some(Zeroizing::new(
                state_codec()
                    .serialize(&self.now)
                    .map_err(|e| Error::Storage(e.to_string()))?,
            ))
        });
        parts.push(
            if previous.is_some_and(|s| {
                self.enrollment_reserves
                    .same_allocation(&s.enrollment_reserves)
            }) {
                None
            } else {
                Some(Zeroizing::new(
                    state_codec()
                        .serialize(&self.enrollment_reserves)
                        .map_err(|e| Error::Storage(e.to_string()))?,
                ))
            },
        );
        parts.push(
            if previous.is_some_and(|s| self.mailbox_cursors.same_allocation(&s.mailbox_cursors)) {
                None
            } else {
                Some(Zeroizing::new(
                    state_codec()
                        .serialize(&self.mailbox_cursors)
                        .map_err(|e| Error::Storage(e.to_string()))?,
                ))
            },
        );
        parts.push(
            if previous.is_some_and(|s| self.retired_catalogs.same_allocation(&s.retired_catalogs))
            {
                None
            } else {
                Some(Zeroizing::new(
                    state_codec()
                        .serialize(&self.retired_catalogs)
                        .map_err(|e| Error::Storage(e.to_string()))?,
                ))
            },
        );
        parts.push(
            if previous.is_some_and(|s| {
                self.retirement_commitments
                    .same_allocation(&s.retirement_commitments)
            }) {
                None
            } else {
                Some(Zeroizing::new(
                    state_codec()
                        .serialize(&self.retirement_commitments)
                        .map_err(|e| Error::Storage(e.to_string()))?,
                ))
            },
        );
        parts.push(if false {
            None
        } else {
            Some(Zeroizing::new(
                state_codec()
                    .serialize(&self.maintenance_plan)
                    .map_err(|e| Error::Storage(e.to_string()))?,
            ))
        });
        parts.push(if false {
            None
        } else {
            Some(Zeroizing::new(
                state_codec()
                    .serialize(&self.maintenance_base)
                    .map_err(|e| Error::Storage(e.to_string()))?,
            ))
        });
        parts.push(if false {
            None
        } else {
            Some(Zeroizing::new(
                state_codec()
                    .serialize(&self.maintenance_tickets)
                    .map_err(|e| Error::Storage(e.to_string()))?,
            ))
        });
        parts.push(if false {
            None
        } else {
            Some(Zeroizing::new(
                state_codec()
                    .serialize(&self.pending_inventory_work)
                    .map_err(|e| Error::Storage(e.to_string()))?,
            ))
        });
        parts.push(
            if previous.is_some_and(|s| {
                self.completed_inventory_work
                    .same_allocation(&s.completed_inventory_work)
            }) {
                None
            } else {
                Some(Zeroizing::new(
                    state_codec()
                        .serialize(&self.completed_inventory_work)
                        .map_err(|e| Error::Storage(e.to_string()))?,
                ))
            },
        );
        parts.push(
            if previous.is_some_and(|s| {
                self.public_key_catalogs
                    .same_allocation(&s.public_key_catalogs)
            }) {
                None
            } else {
                Some(Zeroizing::new(
                    state_codec()
                        .serialize(&self.public_key_catalogs)
                        .map_err(|e| Error::Storage(e.to_string()))?,
                ))
            },
        );
        parts.push(
            if previous.is_some_and(|s| self.bootstrap_salts.same_allocation(&s.bootstrap_salts)) {
                None
            } else {
                Some(Zeroizing::new(
                    state_codec()
                        .serialize(&self.bootstrap_salts)
                        .map_err(|e| Error::Storage(e.to_string()))?,
                ))
            },
        );
        parts.push(
            if previous.is_some_and(|s| self.control_keys.same_allocation(&s.control_keys)) {
                None
            } else {
                Some(Zeroizing::new(
                    state_codec()
                        .serialize(&self.control_keys)
                        .map_err(|e| Error::Storage(e.to_string()))?,
                ))
            },
        );
        parts.push(
            if previous.is_some_and(|s| self.node_metadata.same_allocation(&s.node_metadata)) {
                None
            } else {
                Some(Zeroizing::new(
                    state_codec()
                        .serialize(&self.node_metadata)
                        .map_err(|e| Error::Storage(e.to_string()))?,
                ))
            },
        );
        parts.push(
            if previous.is_some_and(|s| self.catalog_metadata.same_allocation(&s.catalog_metadata))
            {
                None
            } else {
                Some(Zeroizing::new(
                    state_codec()
                        .serialize(&self.catalog_metadata)
                        .map_err(|e| Error::Storage(e.to_string()))?,
                ))
            },
        );
        parts.push(
            if previous.is_some_and(|s| {
                self.setup_envelope_keys
                    .same_allocation(&s.setup_envelope_keys)
            }) {
                None
            } else {
                Some(Zeroizing::new(
                    state_codec()
                        .serialize(&self.setup_envelope_keys)
                        .map_err(|e| Error::Storage(e.to_string()))?,
                ))
            },
        );
        parts.push(
            if previous.is_some_and(|s| self.archive_order.same_allocation(&s.archive_order)) {
                None
            } else {
                Some(Zeroizing::new(
                    state_codec()
                        .serialize(&self.archive_order)
                        .map_err(|e| Error::Storage(e.to_string()))?,
                ))
            },
        );
        parts.push(
            if previous.is_some_and(|s| self.history_exports.same_allocation(&s.history_exports)) {
                None
            } else {
                Some(Zeroizing::new(
                    state_codec()
                        .serialize(&self.history_exports)
                        .map_err(|e| Error::Storage(e.to_string()))?,
                ))
            },
        );
        parts.push(
            if previous.is_some_and(|s| self.history_imports.same_allocation(&s.history_imports)) {
                None
            } else {
                Some(Zeroizing::new(
                    state_codec()
                        .serialize(&self.history_imports)
                        .map_err(|e| Error::Storage(e.to_string()))?,
                ))
            },
        );
        parts.push(if false {
            None
        } else {
            Some(Zeroizing::new(
                state_codec()
                    .serialize(&self.archive_vault)
                    .map_err(|e| Error::Storage(e.to_string()))?,
            ))
        });
        parts.push(
            if previous.is_some_and(|s| self.extensions.same_allocation(&s.extensions)) {
                None
            } else {
                Some(Zeroizing::new(
                    state_codec()
                        .serialize(&self.extensions)
                        .map_err(|e| Error::Storage(e.to_string()))?,
                ))
            },
        );
        Ok(parts)
    }
}

impl<S: Store> Client<S> {
    /// Fingerprint of this endpoint's independently verified current owner trust checkpoint.
    pub fn owner_anchor_fingerprint(&self) -> Result<Id> {
        Ok(crate::authority::rotation::current_anchor_id(
            &self.load()?.1.config.authority,
        ))
    }
}
