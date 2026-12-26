use crate::{
    archive::SourceArchive,
    attachments::{self, AttachmentInput, Attachments},
    endpoint_pins::{ManagedPins, Pin},
    storage::{companion_location, validate_location, Lease, SharedKeys},
    wire::{code, Bytes, Identifier, Reply},
};
use coppice_client::{
    audience::{AccountAudience, AccountMember, FixedAccounts},
    enrollment::{request_frame, signing_target, MailboxRequest, MailboxResponse, PublicationTask},
    identity::{AccountStatement, GroupDeviceBinding, RequestProof},
    AuthorityTransport, Client, Driver, DriverOptions, DriverReport, Error, Event, Fetch,
    GovernanceContact, GroupConfig, HistoryGrantId, HistoryInvitation, HistoryProgress,
    HistoryRange, Id, InventoryPlan, JoinRequest, KeyStore, KeyStoreWitness, MembershipService,
    Policy, Result, SealedAuthorityTransport, SendOperation, SqliteStore, Store, Transport,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha3::{Digest, Sha3_256};
use std::{collections::BTreeSet, path::PathBuf};
use zeroize::Zeroizing;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Open {
    pub version: u32,
    pub path: PathBuf,
    pub namespace: String,
    pub mode: Mode,
    pub server: Identifier,
    pub owner_contact: Bytes,
    #[serde(default)]
    pub sync_before_send: Option<bool>,
    #[serde(default)]
    pub source_archive: bool,
    #[serde(default)]
    pub local_owner: Option<u64>,
}
#[derive(Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum Mode {
    Create {
        bootstrap: Bytes,
        audience: Audience,
        #[serde(default)]
        creation_id: Option<Identifier>,
    },
    ResumeCreate {
        creation_id: Identifier,
        bootstrap: Bytes,
        audience: Audience,
    },
    Existing,
    EnrollManagedGroup {
        application: String,
        deployment: Identifier,
        bootstrap: Bytes,
    },
    AdoptManagedGroup {
        application: String,
        deployment: Identifier,
        group: Identifier,
        member: Option<Identifier>,
    },
}
#[derive(Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum Audience {
    Group,
    ManagedGroup {
        application: String,
        deployment: Identifier,
    },
    Direct {
        application: String,
        deployment: Identifier,
        accounts: [Identifier; 2],
    },
    AccountSync {
        application: String,
        deployment: Identifier,
        account: Identifier,
    },
}
impl Audience {
    fn accounts(&self) -> Vec<Id> {
        match self {
            Self::Group | Self::ManagedGroup { .. } => Vec::new(),
            Self::Direct { accounts, .. } => accounts.iter().map(|id| id.0).collect(),
            Self::AccountSync { account, .. } => vec![account.0],
        }
    }
    fn policy(&self, group: Id) -> Result<Option<AccountAudience>> {
        let application = match self {
            Self::Group => None,
            Self::ManagedGroup { application, .. }
            | Self::Direct { application, .. }
            | Self::AccountSync { application, .. } => Some(application),
        };
        if application.is_some_and(|a| {
            !a.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
        }) {
            return Err(Error::Malformed);
        }
        Ok(match self {
            Self::Group => None,
            Self::ManagedGroup {
                application,
                deployment,
            } => Some(AccountAudience::managed_group(
                application,
                deployment.0,
                group,
            )?),
            Self::Direct {
                application,
                deployment,
                accounts,
            } => Some(
                FixedAccounts::direct(
                    application,
                    deployment.0,
                    group,
                    [accounts[0].0, accounts[1].0],
                )?
                .into(),
            ),
            Self::AccountSync {
                application,
                deployment,
                account,
            } => Some(
                FixedAccounts::account_sync(application, deployment.0, group, account.0)?.into(),
            ),
        })
    }
    fn context(&self, account: Id) -> Result<(&str, Id)> {
        match self {
            Self::ManagedGroup {
                application,
                deployment,
            } if account != [0; 32] => Ok((application, deployment.0)),
            Self::Direct {
                application,
                deployment,
                accounts,
            } if accounts.iter().any(|id| id.0 == account) => Ok((application, deployment.0)),
            Self::AccountSync {
                application,
                deployment,
                account: root,
            } if root.0 == account => Ok((application, deployment.0)),
            _ => Err(Error::Unauthorized),
        }
    }
    fn is_managed(&self) -> bool {
        matches!(self, Self::ManagedGroup { .. })
    }
}
#[derive(PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Metadata {
    version: u32,
    group: Identifier,
    audience: Audience,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    initializing_pins: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pending_bootstrap: Option<Identifier>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    initializing: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    creation_id: Option<Identifier>,
}
impl Metadata {
    fn decode(bytes: &[u8]) -> Result<Self> {
        let meta: Self = serde_json::from_slice(bytes).map_err(|_| Error::Malformed)?;
        if meta.version != (if meta.audience.is_managed() { 2 } else { 1 })
            || (meta.initializing_pins && !meta.audience.is_managed())
            || (meta.pending_bootstrap.is_some() && !meta.initializing_pins)
            || (meta.initializing && meta.creation_id.is_none())
            || meta.creation_id.is_some_and(|id| id.0 == [0; 32])
        {
            return Err(Error::Malformed);
        }
        meta.audience.policy(meta.group.0)?;
        Ok(meta)
    }
    fn version_in(&self, keys: &impl KeyStore, name: &str) -> Result<Id> {
        let prior = keys.read(name)?.ok_or(Error::Unauthorized)?;
        if &Self::decode(&prior.secret)? != self {
            return Err(Error::Conflict);
        }
        Ok(prior.version)
    }
    fn persist(&self, keys: &mut impl KeyStore, name: &str, expected: Option<Id>) -> Result<()> {
        let bytes = Zeroizing::new(serde_json::to_vec(self).map_err(|_| Error::State)?);
        if bytes.len() > 4096 || !keys.compare_exchange(name, expected, &bytes)? {
            return Err(Error::Conflict);
        }
        Ok(())
    }
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Member {
    binding: GroupDeviceBinding,
    offer: Bytes,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Authorization {
    statements: Vec<AccountStatement>,
    members: Vec<Member>,
}
impl Authorization {
    fn members(&self, max_roots: usize) -> Result<Vec<AccountMember>> {
        if self.members.len() > 128 || self.statements.len() > max_roots {
            return Err(Error::Limit);
        }
        self.members
            .iter()
            .map(|m| {
                Ok(AccountMember {
                    binding: m.binding.clone(),
                    offer: JoinRequest::from_private_bytes(&m.offer.0)?,
                })
            })
            .collect()
    }
}
#[derive(Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
pub enum Command {
    Status,
    WakeScope,
    HistoryPolicy,
    PastHistoryWindow,
    EnrollmentTarget,
    EnrollmentExchange {
        proof: RequestProof,
        request: Bytes,
    },
    PublicationTask {
        bytes: Bytes,
    },
    JoinRequest,
    ObserveAccount {
        statement: AccountStatement,
    },
    AccountStatus {
        account: Identifier,
    },
    AccountPins {
        after: Option<Identifier>,
        revision: Option<u64>,
        limit: usize,
    },
    Send {
        sequence: u64,
        bytes: Bytes,
        authorization: Option<Authorization>,
    },
    StagedAttachment {
        sequence: u64,
    },
    StageAttachment {
        sequence: u64,
        reference: String,
        bytes: Bytes,
        attachment: AttachmentInput,
    },
    PublishAttachment {
        sequence: u64,
        reference: String,
        bytes: Bytes,
    },
    ReadStagedAttachment {
        sequence: u64,
        reference: String,
        bytes: Bytes,
    },
    ReadAttachment {
        bytes: Bytes,
        index: usize,
        max_bytes: usize,
    },
    StageHistorySupplement {
        sequence: u64,
        page: u8,
        reference: String,
        bytes: Bytes,
        attachment: AttachmentInput,
    },
    PublishHistorySupplement {
        sequence: u64,
        page: u8,
        reference: String,
        bytes: Bytes,
    },
    SendOperation {
        sequence: u64,
        bytes: Option<Bytes>,
    },
    AbandonSend {
        sequence: u64,
    },
    CancelPreparedSend {
        sequence: u64,
    },
    RetireSends {
        through: u64,
    },
    Messages {
        after: i64,
        limit: usize,
    },
    LiveMessage {
        id: Identifier,
    },
    PurgeMessage {
        id: Identifier,
        #[serde(default)]
        historical: bool,
    },
    PurgeMessagesThrough {
        through: i64,
    },
    Sync,
    Poll,
    PollDelivery,
    Receive {
        bytes: Bytes,
    },
    Retry,
    RetainedEras,
    ForgetEra {
        era: Identifier,
    },
    SkipMissing,
    Flush,
    Tick {
        seconds: u64,
    },
    RefreshKeys,
    LocalMembership,
    ObservedMembership,
    CurrentMembership,
    PendingMembershipApproval,
    PendingMembershipIntent,
    AbandonMembershipIntent {
        approval_id: Identifier,
    },
    PlanInventory {
        members: Vec<Identifier>,
    },
    InventoryRequiredOffers {
        plan: Bytes,
        publisher: Identifier,
        producer: Identifier,
    },
    ProvisionInventory {
        plan: Bytes,
        offers: Vec<Bytes>,
        producer: Identifier,
        tickets: u32,
    },
    ResumeInventory,
    ProvisionInventoryOnce {
        operation: Identifier,
        plan: Bytes,
        offers: Vec<Bytes>,
        producer: Identifier,
        tickets: u32,
    },
    ResumeInventoryOperation {
        operation: Identifier,
    },
    InventoryOperation {
        operation: Identifier,
        plan: Bytes,
        producer: Identifier,
        tickets: u32,
    },
    PendingInventoryOperations {
        after: Option<Identifier>,
        limit: usize,
    },
    AcknowledgeInventoryOperation {
        operation: Identifier,
    },
    RetireInventoryOperation {
        task: Bytes,
        offer: Option<Bytes>,
    },
    AcceptInventory {
        requests: Vec<Bytes>,
    },
    AcceptEnrollment {
        bytes: Bytes,
    },
    EnrollmentReceived {
        bytes: Bytes,
    },
    ChangeMembers {
        members: Vec<Identifier>,
        policy: Retention,
    },
    ResumeChange,
    GrantHistory {
        recipient: Bytes,
        first_era: u64,
        last_era: u64,
        authorization: Option<Authorization>,
    },
    AcceptHistory {
        request: Bytes,
    },
    ReadHistory {
        first_era: u64,
        last_era: u64,
    },
    GrantPagedHistory {
        sequence: u64,
        recipient: Bytes,
        first_era: u64,
        last_era: u64,
        authorization: Option<Authorization>,
    },
    AcceptPagedHistory {
        grant: Identifier,
        object: Identifier,
        issuer: Identifier,
        first_era: u64,
        last_era: u64,
        request: Bytes,
    },
    PagedHistoryImports,
    ArchiveSource {
        #[serde(default)]
        collect: bool,
    },
    ReadPagedHistory {
        grant: Identifier,
    },
    ForgetPagedHistory {
        grant: Identifier,
    },
    RetirePagedHistoryExports {
        through: u64,
        #[serde(default)]
        abandon: bool,
    },
}
#[derive(Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum Retention {
    None,
    AllRetained,
    Window { eras: u64 },
}
impl Retention {
    pub(crate) fn policy(&self) -> Policy {
        match self {
            Self::None => Policy::None,
            Self::AllRetained => Policy::AllRetained,
            Self::Window { eras } => Policy::Window { eras: *eras },
        }
    }
}
pub(crate) fn history_policy(policy: &Policy) -> Value {
    match policy {
        Policy::None => json!({"kind":"none"}),
        Policy::AllRetained => json!({"kind":"all_retained"}),
        Policy::Window { eras } => json!({"kind":"window","eras":eras}),
    }
}
type Database<K> = SqliteStore<KeyStoreWitness<SharedKeys<K>>>;
pub struct Endpoint<K: KeyStore, T: Transport, A: MembershipService> {
    driver: Driver<Database<K>, T, A>,
    content_transport: T,
    attachments: Option<Attachments<K>>,
    history_supplements: Option<Attachments<K>>,
    archive: Option<SourceArchive<K>>,
    source_archive: bool,
    path: PathBuf,
    keys: SharedKeys<K>,
    managed_pins: Option<ManagedPins<K>>,
    metadata: Metadata,
    namespace: String,
    initial_contact: Vec<u8>,
    server: Identifier,
    sync_before_send: bool,
    enrollment: Box<dyn AuthorityTransport>,
    _lease: Lease,
}
impl<K: KeyStore, T: Transport, A: MembershipService> Endpoint<K, T, A> {
    /// Only an explicitly authorized local enrollment may complete an interrupted
    /// first device write. An active enrollment always requires its original store.
    fn enroll(
        spec: &Open,
        keys: &mut SharedKeys<K>,
        name: &str,
        bootstrap: &Bytes,
        audience: Audience,
    ) -> Result<(Metadata, Client<Database<K>>)> {
        let config = GroupConfig::from_secret_bytes(&bootstrap.0)?;
        let group = Identifier(config.group_id());
        audience.policy(group.0)?;
        if bootstrap.0.len() > 64 * 1024 {
            return Err(Error::Limit);
        }
        GovernanceContact::from_public_bytes(
            &spec.owner_contact.0,
            &config.delivery_config().authority_key,
        )?;
        let digest = Identifier(Sha3_256::digest(&*bootstrap.0).into());
        let meta = if let Some(prior) = keys.read(name)? {
            let meta = Metadata::decode(&prior.secret)?;
            if meta.group != group
                || (meta.audience != audience && meta.audience != Audience::Group)
                || meta.pending_bootstrap.is_some_and(|d| d != digest)
            {
                return Err(Error::Unauthorized);
            }
            meta
        } else {
            let (pin_path, pin_namespace) =
                companion_location(&spec.path, &spec.namespace, "account-pins")?;
            for (path, namespace) in [(&spec.path, &spec.namespace), (&pin_path, &pin_namespace)] {
                if crate::platform::try_exists(path).map_err(|_| Error::State)?
                    || keys.read(&format!("{namespace}/anchor"))?.is_some()
                    || keys.read(&format!("{namespace}/messages"))?.is_some()
                {
                    return Err(Error::Conflict);
                }
            }
            let meta = Metadata {
                version: 2,
                group,
                audience,
                initializing_pins: true,
                pending_bootstrap: Some(digest),
                initializing: false,
                creation_id: None,
            };
            meta.persist(keys, name, None)?;
            meta
        };
        if meta.pending_bootstrap.is_none() && !crate::platform::is_file(&spec.path) {
            return Err(Error::Unauthorized);
        }
        let db = SqliteStore::open_with_key_store(&spec.path, keys.clone(), &spec.namespace)?;
        let expected_delivery = config.delivery_config().to_service_bytes();
        let client = if meta.pending_bootstrap.is_some() && db.load()?.is_none() {
            Client::create(db, config)?
        } else {
            Client::open(db)?
        };
        if client.delivery_config()?.to_service_bytes() != expected_delivery {
            return Err(Error::Unauthorized);
        }
        Ok((meta, client))
    }
    pub fn open<M: AuthorityTransport + 'static>(
        spec: &Open,
        keys: K,
        adapters: impl FnOnce(&Client<Database<K>>) -> Result<((T, T), A, SealedAuthorityTransport<M>)>,
    ) -> Result<Self> {
        validate_location(&spec.namespace, &spec.path)?;
        if spec.version != 1 || spec.server.0 == [0; 32] {
            return Err(Error::Malformed);
        }
        let lease = Lease::acquire(&spec.path)?;
        let mut keys = SharedKeys::new(keys);
        let name = format!("{}/endpoint-v1", spec.namespace);
        let prior = keys.read(&name)?;
        let mut adoption = None;
        let (mut metadata, client) = match &spec.mode {
            Mode::EnrollManagedGroup {
                application,
                deployment,
                bootstrap,
            } => {
                let audience = Audience::ManagedGroup {
                    application: application.clone(),
                    deployment: *deployment,
                };
                let (metadata, client) =
                    Self::enroll(spec, &mut keys, &name, bootstrap, audience.clone())?;
                adoption = Some((audience, metadata.group, None));
                (metadata, client)
            }
            Mode::Create {
                bootstrap,
                audience,
                creation_id,
            } if audience.is_managed() => {
                // Resumable creation exists for fixed audiences only (`ResumeCreate` rejects a
                // managed audience). Refuse an id here instead of accepting and ignoring it: the
                // caller would believe an interrupted create can be resumed.
                if creation_id.is_some() {
                    return Err(Error::Malformed);
                }
                if prior.is_some() {
                    return Err(Error::Conflict);
                }
                Self::enroll(spec, &mut keys, &name, bootstrap, audience.clone())?
            }
            Mode::Create {
                bootstrap,
                audience,
                creation_id,
            } => {
                if creation_id.is_some_and(|id| id.0 == [0; 32]) {
                    return Err(Error::Malformed);
                }
                if prior.is_some() || crate::platform::try_exists(&spec.path).map_err(|_| Error::State)? {
                    return Err(Error::Conflict);
                }
                let config = GroupConfig::from_secret_bytes(&bootstrap.0)?;
                // Preflight mobile limits and owner contact BEFORE writing any protected metadata (UPSTREAM-L01).
                if config.to_secret_bytes()?.len() > 64 * 1024
                    || config.limits().message_bytes > 1024 * 1024
                {
                    return Err(Error::Limit);
                }
                GovernanceContact::from_public_bytes(
                    &spec.owner_contact.0,
                    &config.delivery_config().authority_key,
                )?;
                audience.policy(config.group_id())?;
                let mut metadata = Metadata {
                    version: if audience.is_managed() { 2 } else { 1 },
                    group: Identifier(config.group_id()),
                    audience: audience.clone(),
                    initializing_pins: audience.is_managed(),
                    pending_bootstrap: None,
                    initializing: creation_id.is_some(),
                    creation_id: *creation_id,
                };
                metadata.persist(&mut keys, &name, None)?;
                let reserved_ver = if metadata.initializing {
                    Some(metadata.version_in(&keys, &name)?)
                } else {
                    None
                };
                // Reserve even unobserved roots. An absent record after creation
                // is lost protected state, never permission to forget a revocation.
                let empty = serde_json::to_vec(&Pin {
                    revision: 0,
                    digest: Identifier([0; 32]),
                })
                .map_err(|_| Error::State)?;
                for account in audience.accounts() {
                    let pin_name = format!("{}/account-{}", spec.namespace, hex::encode(account));
                    if !keys.compare_exchange(&pin_name, None, &empty)? {
                        return Err(Error::Conflict);
                    }
                }
                let store =
                    SqliteStore::open_with_key_store(&spec.path, keys.clone(), &spec.namespace)?;
                let client = Client::create(store, config)?;
                if let Some(ver) = reserved_ver {
                    metadata.initializing = false;
                    metadata.persist(&mut keys, &name, Some(ver))?;
                }
                (metadata, client)
            }
            Mode::ResumeCreate {
                creation_id,
                bootstrap,
                audience,
            } => {
                if creation_id.0 == [0; 32] || audience.is_managed() {
                    return Err(Error::Malformed);
                }
                let config = GroupConfig::from_secret_bytes(&bootstrap.0)?;
                if config.to_secret_bytes()?.len() > 64 * 1024
                    || config.limits().message_bytes > 1024 * 1024
                {
                    return Err(Error::Limit);
                }
                GovernanceContact::from_public_bytes(
                    &spec.owner_contact.0,
                    &config.delivery_config().authority_key,
                )?;
                audience.policy(config.group_id())?;
                let prior = prior.ok_or(Error::Unauthorized)?;
                let mut metadata = Metadata::decode(&prior.secret)?;
                if metadata.creation_id != Some(*creation_id)
                    || metadata.group != Identifier(config.group_id())
                    || metadata.audience != *audience
                {
                    return Err(Error::Conflict);
                }
                let client = if !metadata.initializing {
                    if !crate::platform::is_file(&spec.path) {
                        return Err(Error::Unauthorized);
                    }
                    for account in metadata.audience.accounts() {
                        let pin_name = format!("{}/account-{}", spec.namespace, hex::encode(account));
                        Pin::decode(&keys.read(&pin_name)?.ok_or(Error::Unauthorized)?.secret)?;
                    }
                    let store =
                        SqliteStore::open_with_key_store(&spec.path, keys.clone(), &spec.namespace)?;
                    Client::open(store)?
                } else {
                    let empty = serde_json::to_vec(&Pin {
                        revision: 0,
                        digest: Identifier([0; 32]),
                    })
                    .map_err(|_| Error::State)?;
                    for account in audience.accounts() {
                        let pin_name = format!("{}/account-{}", spec.namespace, hex::encode(account));
                        match keys.read(&pin_name)? {
                            None => {
                                if !keys.compare_exchange(&pin_name, None, &empty)? {
                                    return Err(Error::Conflict);
                                }
                            }
                            Some(existing) => {
                                let pin = Pin::decode(&existing.secret)?;
                                if pin.revision != 0 || pin.digest.0 != [0; 32] {
                                    return Err(Error::Conflict);
                                }
                            }
                        }
                    }
                    let store =
                        SqliteStore::open_with_key_store(&spec.path, keys.clone(), &spec.namespace)?;
                    let client = if store.load()?.is_none() {
                        Client::create(store, config)?
                    } else {
                        let reopened = Client::open(store)?;
                        if reopened.delivery_config()?.to_service_bytes()
                            != config.delivery_config().to_service_bytes()
                        {
                            return Err(Error::Conflict);
                        }
                        reopened
                    };
                    metadata.initializing = false;
                    metadata.persist(&mut keys, &name, Some(prior.version))?;
                    client
                };
                (metadata, client)
            }
            Mode::Existing | Mode::AdoptManagedGroup { .. } => {
                let prior = prior.ok_or(Error::Unauthorized)?;
                if !crate::platform::is_file(&spec.path) {
                    return Err(Error::Unauthorized);
                }
                let metadata = Metadata::decode(&prior.secret)?;
                if metadata.initializing {
                    return Err(Error::Unauthorized);
                }
                for account in metadata.audience.accounts() {
                    let name = format!("{}/account-{}", spec.namespace, hex::encode(account));
                    Pin::decode(&keys.read(&name)?.ok_or(Error::Unauthorized)?.secret)?;
                }
                let store =
                    SqliteStore::open_with_key_store(&spec.path, keys.clone(), &spec.namespace)?;
                (metadata, Client::open(store)?)
            }
        };
        if client.group_id()? != metadata.group.0 || client.limits()?.message_bytes > 1024 * 1024 {
            return Err(Error::Unauthorized);
        }
        let ((transport, content_transport), authority, enrollment) = adapters(&client)?;
        let contact = match client.owner_contact()? {
            Some((contact, _)) => contact,
            None => GovernanceContact::from_public_bytes(
                &spec.owner_contact.0,
                &client.delivery_config()?.authority_key,
            )?,
        };
        if let Mode::AdoptManagedGroup {
            application,
            deployment,
            group,
            member,
        } = &spec.mode
        {
            adoption = Some((
                Audience::ManagedGroup {
                    application: application.clone(),
                    deployment: *deployment,
                },
                *group,
                *member,
            ));
        }
        if let Some((audience, group, member)) = adoption {
            audience.policy(group.0)?;
            let local_member = client.device_id()?;
            if group != metadata.group || member.is_some_and(|id| id.0 != local_member) {
                return Err(Error::Unauthorized);
            }
            if metadata.audience != audience {
                // A read-only bootstrap consumer still has Client::create's initial
                // witnessed snapshot, even after exposing its signed join offer.
                if metadata.audience != Audience::Group
                    || client.storage().load()?.ok_or(Error::State)?.revision != 1
                {
                    return Err(Error::Unauthorized);
                }
                companion_location(&spec.path, &spec.namespace, "account-pins")?;
                let version = metadata.version_in(&keys, &name)?;
                metadata.version = 2;
                metadata.audience = audience;
                metadata.initializing_pins = true;
                metadata.persist(&mut keys, &name, Some(version))?;
            }
        }
        let managed_pins = if metadata.audience.is_managed() {
            let pins = ManagedPins::open(
                &spec.path,
                &spec.namespace,
                metadata.group.0,
                keys.clone(),
                metadata.initializing_pins,
            )?;
            if metadata.initializing_pins {
                let version = metadata.version_in(&keys, &name)?;
                metadata.initializing_pins = false;
                metadata.pending_bootstrap = None;
                metadata.persist(&mut keys, &name, Some(version))?;
            }
            Some(pins)
        } else {
            None
        };
        let sync_before_send = spec
            .sync_before_send
            .unwrap_or(metadata.audience.is_managed());
        let driver = Driver::new(
            client,
            transport,
            authority,
            DriverOptions {
                operations: 256,
                mailbox_page: 32,
                upload_records: 256,
                sync_before_send,
                ..DriverOptions::default()
            },
        )?;
        let mut endpoint = Self {
            driver,
            content_transport,
            attachments: None,
            history_supplements: None,
            archive: None,
            source_archive: spec.source_archive,
            path: spec.path.clone(),
            keys,
            managed_pins,
            metadata,
            namespace: spec.namespace.clone(),
            initial_contact: contact.to_public_bytes(),
            server: spec.server,
            sync_before_send,
            enrollment: Box::new(enrollment),
            _lease: lease,
        };
        endpoint.open_archive(false)?;
        Ok(endpoint)
    }

    fn open_archive(&mut self, force: bool) -> Result<()> {
        if self.archive.is_none()
            && (self.driver.client().archive_vault_id()?.is_some()
                || (self.source_archive && (force || self.driver.client().retains_history()?)))
        {
            self.archive = Some(SourceArchive::open(
                &mut self.driver,
                &self.path,
                &self.namespace,
                self.keys.clone(),
            )?);
        }
        Ok(())
    }

    fn drain_archive(&mut self) -> Result<()> {
        self.open_archive(false)?;
        if let Some(archive) = &mut self.archive {
            archive.handoff(&mut self.driver, false)?;
        }
        Ok(())
    }
    fn has_attachments(&self) -> Result<bool> {
        if self.attachments.is_some() {
            return Ok(true);
        }
        let (path, namespace) = companion_location(&self.path, &self.namespace, "attachments")?;
        if crate::platform::try_exists(&path).map_err(|_| Error::State)? {
            return Ok(true);
        }
        if self.keys.read(&format!("{namespace}/anchor"))?.is_some() {
            return Err(Error::State);
        }
        Ok(false)
    }
    fn open_attachments(&mut self) -> Result<()> {
        if self.attachments.is_none() {
            let mut scope = Sha3_256::new();
            scope.update(b"Coppice mobile endpoint attachment outbox/1");
            scope.update(self.metadata.group.0);
            scope.update(self.driver.client().device_id()?);
            self.attachments = Some(Attachments::open(
                &self.path,
                &self.namespace,
                scope.finalize().into(),
                self.keys.clone(),
            )?);
        }
        Ok(())
    }
    fn history_supplement_slot(&self, sequence: u64, page: u8) -> Result<u64> {
        if !self.source_archive || !self.metadata.audience.is_managed() {
            return Err(Error::Unauthorized);
        }
        if sequence == 0 || page > 1 {
            return Err(Error::Limit);
        }
        sequence
            .checked_mul(2)
            .and_then(|slot| slot.checked_add(u64::from(page)))
            .ok_or(Error::Limit)
    }
    fn open_history_supplements(&mut self, create: bool) -> Result<()> {
        if self.history_supplements.is_none() {
            let suffix = "history-supplements";
            let (path, namespace) = companion_location(&self.path, &self.namespace, suffix)?;
            if !crate::platform::try_exists(&path).map_err(|_| Error::State)? {
                if self.keys.read(&format!("{namespace}/anchor"))?.is_some() {
                    return Err(Error::State);
                }
                if !create {
                    return Ok(());
                }
            }
            let mut scope = Sha3_256::new();
            scope.update(b"Coppice mobile history supplements/1");
            scope.update(self.metadata.group.0);
            scope.update(self.driver.client().device_id()?);
            self.history_supplements = Some(Attachments::open_named(
                &self.path,
                &self.namespace,
                suffix,
                scope.finalize().into(),
                self.keys.clone(),
            )?);
        }
        Ok(())
    }
    fn observe(&mut self, statement: &AccountStatement) -> Result<()> {
        let id = statement.account_id();
        let (application, deployment) = self.metadata.audience.context(id)?;
        statement.verify(application, &deployment)?;
        if let Some(pins) = &mut self.managed_pins {
            return pins.observe(std::slice::from_ref(statement), true);
        }
        let name = format!("{}/account-{}", self.namespace, hex::encode(id));
        let prior = self.keys.read(&name)?.ok_or(Error::Unauthorized)?;
        let pin = Pin::decode(&prior.secret)?;
        let Some(next) = pin.advance(statement)? else {
            return Ok(());
        };
        if !self
            .keys
            .compare_exchange(&name, Some(prior.version), &next)?
        {
            return Err(Error::Conflict);
        }
        Ok(())
    }
    fn authorize(
        &mut self,
        authorization: Option<Authorization>,
    ) -> Result<Option<(AccountAudience, Authorization, Vec<AccountMember>)>> {
        let Some(policy) = self.metadata.audience.policy(self.metadata.group.0)? else {
            if authorization.is_some() {
                return Err(Error::Malformed);
            }
            return Ok(None);
        };
        let authorization = authorization.ok_or(Error::Unauthorized)?;
        let members = authorization.members(if self.managed_pins.is_some() { 128 } else { 2 })?;
        let mut roots = BTreeSet::new();
        for s in &authorization.statements {
            if !roots.insert(s.account_id()) {
                return Err(Error::Conflict);
            }
            if self.managed_pins.is_some() {
                let (application, deployment) = self.metadata.audience.context(s.account_id())?;
                s.verify(application, &deployment)?;
            } else {
                self.observe(s)?;
            }
        }
        // Retain a newer known revocation even when this roster is rejected.
        // A send can introduce additional roots only inside the checked era.
        if let Some(pins) = &mut self.managed_pins {
            pins.observe(&authorization.statements, false)?;
        }
        Ok(Some((policy, authorization, members)))
    }
    /// One command is one store operation: verified state is reused within it only.
    pub fn execute(&mut self, command: Command) -> Result<Reply> {
        coppice_client::Store::begin_operation(self.driver.client().store());
        let reply = self.execute_command(command);
        coppice_client::Store::end_operation(self.driver.client().store());
        reply
    }
    fn execute_command(&mut self, command: Command) -> Result<Reply> {
        let moves_source = matches!(
            &command,
            Command::Send { .. }
                | Command::Sync
                | Command::Poll
                | Command::PollDelivery
                | Command::Receive { .. }
                | Command::Retry
                | Command::SkipMissing
                | Command::ObservedMembership
                | Command::CurrentMembership
                | Command::ResumeChange
                | Command::ChangeMembers { .. }
        );
        if moves_source && (self.source_archive || self.archive.is_some()) {
            self.drain_archive()?;
        }
        let result = match command {
            Command::WakeScope => json!({
                "server":self.server,
                "scope":self.driver.client().delivery_wake_scope()?.map(Identifier),
            }),
            Command::HistoryPolicy => {
                json!({"policy":self.driver.client().current_history_policy()?.as_ref().map(history_policy)})
            }
            Command::PastHistoryWindow => {
                let range = self.driver.client().past_history_window()?;
                json!({"range":range.map(|range|json!({"first_era":range.first_era,"last_era":range.last_era}))})
            }
            Command::Status => {
                let contact = self
                    .driver
                    .client()
                    .owner_contact()?
                    .map(|(c, _)| c.to_public_bytes())
                    .unwrap_or_else(|| self.initial_contact.clone());
                json!({"version":1,"group":Identifier(self.metadata.group.0),"member":Identifier(self.driver.client().device_id()?),"era":self.driver.client().current_era()?.map(|(id,n)|json!({"id":Identifier(id),"sequence":n})),"audience":self.metadata.audience,
                    "reopen":{"mode":{"kind":"existing"},"server":self.server,"owner_contact":Bytes(Zeroizing::new(contact)),"sync_before_send":self.sync_before_send}})
            }
            Command::EnrollmentTarget => {
                let (contact, _) = self.enrollment_contact()?;
                json!({"method":"POST", "target":signing_target(self.metadata.group.0, contact.route())?,
                    "group":self.metadata.group,"member":Identifier(self.driver.client().device_id()?),
                    "owner_route":Identifier(contact.route())})
            }
            Command::EnrollmentExchange { proof, request } => {
                let command = MailboxRequest::from_bytes(&request.0)?;
                if command.member() != self.driver.client().device_id()? {
                    return Err(Error::Unauthorized);
                }
                let (contact, anchor) = self.enrollment_contact()?;
                self.enrollment.owner_changed(&contact, &anchor)?;
                let frame = request_frame(&proof, &request.0)?;
                let response = Zeroizing::new(self.enrollment.exchange(&frame)?);
                MailboxResponse::from_bytes(&command, &response)?
                    .verify_group(self.metadata.group.0)?;
                json!({"response":Bytes(response)})
            }
            Command::PublicationTask { bytes } => {
                let task = PublicationTask::from_private_bytes(&bytes.0)?;
                task.verify_endpoint(self.metadata.group.0, self.driver.client().device_id()?)?;
                json!({"task":task,"members":task.plan()?.members().iter().copied().map(Identifier).collect::<Vec<_>>(),"required":task.required_offers()?.into_iter().map(Identifier).collect::<Vec<_>>()})
            }
            Command::JoinRequest => {
                json!({"offer":Bytes(Zeroizing::new(self.driver.join_request()?.to_private_bytes()))})
            }
            Command::ObserveAccount { statement } => {
                self.observe(&statement)?;
                json!({})
            }
            Command::AccountStatus { account } => {
                // Inspect only independently pinned audience roots. Never expose
                // arbitrary key-provider records or infer a pin from a host cache.
                self.metadata.audience.context(account.0)?;
                let pin = if let Some(pins) = &self.managed_pins {
                    pins.get(account.0)?
                } else {
                    let name = format!("{}/account-{}", self.namespace, hex::encode(account.0));
                    Some(Pin::decode(
                        &self.keys.read(&name)?.ok_or(Error::Unauthorized)?.secret,
                    )?)
                };
                json!({"account":account,"pin":pin.filter(|p| p.revision != 0)})
            }
            Command::AccountPins {
                after,
                revision,
                limit,
            } => self
                .managed_pins
                .as_ref()
                .ok_or(Error::Unauthorized)?
                .page(after, revision, limit)?,
            Command::Send {
                sequence,
                bytes,
                authorization,
            } => {
                let existing = self.driver.client().send_operation(sequence)?;
                let prepared = existing.is_some_and(|o| o.message_id.is_some());
                let attempt = if prepared {
                    if self.driver.client().send_operation_cancelled(sequence)? {
                        return Err(Error::Replay);
                    }
                    let op = self
                        .driver
                        .client()
                        .send_operation_for(sequence, &bytes.0)?
                        .ok_or(Error::State)?;
                    // When the caller provides authorization on retry, enforce statement
                    // verification, monotonic pin observation, era continuity, and audience
                    // authorization before this command flushes the queued ciphertext.
                    // This guards this retry only. The ciphertext stays in the outbox, and any
                    // command that flushes the outbox (a sync, for example) uploads it
                    // unchecked. A host that learns of a revocation must cancel the prepared
                    // send (`cancel_prepared_send`) to keep it from being uploaded.
                    if authorization.is_some() {
                        let auth_checked = self.authorize(authorization)?;
                        if op.upload_pending {
                            if let Some(prep_era) =
                                self.driver.client().send_operation_era(sequence)?
                            {
                                if self.driver.client().current_era()?.map(|(era, _)| era)
                                    != Some(prep_era)
                                {
                                    return Err(Error::Conflict);
                                }
                            }
                            if let Some((policy, auth, members)) = auth_checked {
                                let (_, roster) = self.driver.client().verified_audience()?;
                                policy.check(
                                    self.driver.client().group_id()?,
                                    &roster,
                                    &auth.statements,
                                    &members,
                                )?;
                                if let Some(pins) = &mut self.managed_pins {
                                    pins.observe(&auth.statements, true)?;
                                }
                            }
                        } else if let Some((_, auth, _)) = auth_checked {
                            if let Some(pins) = &mut self.managed_pins {
                                pins.observe(&auth.statements, true)?;
                            }
                        }
                    }
                    // Only recover already validated immutable ciphertext. prepare_send
                    // still rejects any different body under this operation sequence.
                    self.driver.send_once(sequence, &bytes.0)?
                } else {
                    match self.authorize(authorization)? {
                        Some((policy, auth, members)) => {
                            let check = |group, roster: &[Id]| {
                                policy.check(group, roster, &auth.statements, &members)?;
                                if let Some(pins) = &mut self.managed_pins {
                                    pins.observe(&auth.statements, true)?;
                                }
                                Ok(())
                            };
                            if self.metadata.audience.is_managed() {
                                self.driver
                                    .send_once_checked_observed(sequence, &bytes.0, check)?
                            } else {
                                self.driver.send_once_checked(sequence, &bytes.0, check)?
                            }
                        }
                        None => self.driver.send_once(sequence, &bytes.0)?,
                    }
                };
                let (uploaded, report, error) = match attempt.upload {
                    Ok(r) => (true, Some(report(r)), None),
                    Err(e) => (false, None, Some(code(&e))),
                };
                json!({"operation":operation(attempt.operation),"upload_ok":uploaded,"report":report,"upload_error":error})
            }
            Command::StagedAttachment { sequence } => {
                self.driver.client().send_operation(sequence)?;
                let staged = if self.has_attachments()? {
                    self.open_attachments()?;
                    self.attachments
                        .as_ref()
                        .ok_or(Error::State)?
                        .staged(sequence)?
                } else {
                    Value::Null
                };
                json!({"staged":staged})
            }
            Command::StageAttachment {
                sequence,
                reference,
                bytes,
                attachment,
            } => {
                // Retired sequences fail at the same SDK boundary as prepare_send.
                self.driver.client().send_operation(sequence)?;
                let config = self.driver.client().delivery_config()?;
                self.open_attachments()?;
                self.attachments.as_mut().ok_or(Error::State)?.stage(
                    config,
                    sequence,
                    &reference,
                    &bytes.0,
                    &attachment,
                )?
            }
            Command::PublishAttachment {
                sequence,
                reference,
                bytes,
            } => {
                self.driver
                    .client()
                    .send_operation_for(sequence, &bytes.0)?;
                self.open_attachments()?;
                self.attachments.as_ref().ok_or(Error::State)?.publish(
                    &mut self.content_transport,
                    sequence,
                    &reference,
                    &bytes.0,
                )?;
                json!({})
            }
            Command::ReadStagedAttachment {
                sequence,
                reference,
                bytes,
            } => {
                self.driver
                    .client()
                    .send_operation_for(sequence, &bytes.0)?;
                let config = self.driver.client().delivery_config()?;
                self.open_attachments()?;
                self.attachments
                    .as_ref()
                    .ok_or(Error::State)?
                    .read_staged(config, sequence, &reference, &bytes.0)?
            }
            Command::ReadAttachment {
                bytes,
                index,
                max_bytes,
            } => attachments::read(&mut self.driver, &bytes.0, index, max_bytes)?,
            Command::StageHistorySupplement {
                sequence,
                page,
                reference,
                bytes,
                attachment,
            } => {
                let slot = self.history_supplement_slot(sequence, page)?;
                let config = self.driver.client().delivery_config()?;
                self.open_history_supplements(true)?;
                self.history_supplements
                    .as_mut()
                    .ok_or(Error::State)?
                    .stage(config, slot, &reference, &bytes.0, &attachment)?
            }
            Command::PublishHistorySupplement {
                sequence,
                page,
                reference,
                bytes,
            } => {
                let slot = self.history_supplement_slot(sequence, page)?;
                self.open_history_supplements(false)?;
                self.history_supplements
                    .as_ref()
                    .ok_or(Error::State)?
                    .publish(&mut self.content_transport, slot, &reference, &bytes.0)?;
                json!({})
            }
            Command::SendOperation { sequence, bytes } => {
                let saved = match bytes {
                    Some(bytes) => self
                        .driver
                        .client()
                        .send_operation_for(sequence, &bytes.0)?,
                    None => self.driver.client().send_operation(sequence)?,
                };
                json!({"operation":saved.map(operation)})
            }
            Command::AbandonSend { sequence } => {
                self.driver.client_mut().abandon_send(sequence)?;
                json!({})
            }
            Command::CancelPreparedSend { sequence } => {
                let id = self.driver.client_mut().cancel_unuploaded_send(sequence)?;
                json!({"cancelled": true, "message_id": id.map(Identifier)})
            }
            Command::RetireSends { through } => {
                self.driver.client_mut().retire_sends_through(through)?;
                if self.has_attachments()? {
                    self.open_attachments()?;
                    self.attachments
                        .as_mut()
                        .ok_or(Error::State)?
                        .retire(through)?;
                }
                json!({})
            }
            Command::Messages { after, limit } => {
                if limit == 0 || limit > 32 {
                    return Err(Error::Limit);
                }
                let mut cursor = after;
                let mut messages = Reply(json!([]));
                let mut size = 0;
                for _ in 0..limit {
                    let (next, page) = self.driver.client().storage().message_page(cursor, 1)?;
                    let Some(m) = page.into_iter().next() else {
                        break;
                    };
                    if size + m.plaintext.len() > 2 * 1024 * 1024 {
                        break;
                    }
                    size += m.plaintext.len();
                    cursor = next;
                    messages
                        .0
                        .as_array_mut()
                        .ok_or(Error::State)?
                        .push(message_row(cursor, m));
                }
                json!({"after":cursor,"messages":messages.0.take()})
            }
            Command::LiveMessage { id } => {
                json!({"message":self.driver.client().storage().live_message(id.0)?
                .map(|(cursor, message)| message_row(cursor, message))})
            }
            Command::PurgeMessage { id, historical } => {
                let purged = self.driver.client_mut().purge_message(id.0, historical)?;
                json!({"purged": purged})
            }
            Command::PurgeMessagesThrough { through } => {
                let purged = self.driver.client_mut().purge_messages_through(through)?;
                json!({"purged": purged})
            }
            Command::Sync => report(self.driver.sync()?),
            Command::Poll => report(self.driver.poll()?),
            Command::PollDelivery => report(self.driver.poll_delivery()?),
            Command::Receive { bytes } => report(self.driver.receive(&bytes.0)?),
            Command::Retry => report(self.driver.retry()?),
            Command::RetainedEras => {
                let client = self.driver.client();
                let mut eras = client.retained_eras()?;
                eras.sort_by_key(|(_, sequence)| *sequence);
                let eras: Vec<_> = eras
                    .into_iter()
                    .map(|(id, sequence)| json!({"id":Identifier(id),"sequence":sequence}))
                    .collect();
                json!({"limit":client.limits()?.retained_eras,"eras":eras})
            }
            Command::ForgetEra { era } => {
                self.driver.client_mut().forget_era(era.0)?;
                json!({})
            }
            Command::SkipMissing => report(self.driver.skip_missing()?),
            Command::Flush => report(self.driver.flush()?),
            Command::Tick { seconds } => {
                self.driver.client_mut().tick(seconds)?;
                json!({})
            }
            Command::RefreshKeys => {
                let (id, r) = self.driver.refresh_keys()?;
                json!({"id":Identifier(id),"report":report(r)})
            }
            Command::AbandonMembershipIntent { approval_id } => {
                let pending = self.driver.client().finalization_request();
                match pending {
                    Ok(request)
                        if coppice_client::Approval::Membership(&request).commitment()
                            == approval_id.0 =>
                    {
                        self.driver.client_mut().abandon_proposal()?;
                    }
                    Ok(_) => return Err(Error::Conflict),
                    Err(Error::State) => {}
                    Err(error) => return Err(error),
                }
                json!({"abandoned":approval_id})
            }
            Command::PendingMembershipIntent => {
                let intent = match self.driver.client().finalization_request() {
                    Ok(request) => Some(json!({
                        "approval_id":Identifier(coppice_client::Approval::Membership(&request).commitment()),
                        "group":Identifier(request.group_id()), "author":Identifier(request.author()),
                        "members":request.members().into_iter().map(Identifier).collect::<Vec<_>>(),
                        "sequence":request.sequence(), "history_none":matches!(request.policy(),Policy::None),
                        "history":history_policy(request.policy()),
                        "compaction":request.is_directory_compaction()
                    })),
                    Err(Error::State) => None,
                    Err(error) => return Err(error),
                };
                json!({"intent":intent})
            }
            Command::PendingMembershipApproval => {
                let id = match self.driver.client().finalization_request() {
                    Ok(request) => Some(Identifier(
                        coppice_client::Approval::Membership(&request).commitment(),
                    )),
                    Err(Error::State) => None,
                    Err(error) => return Err(error),
                };
                json!({"approval_id":id})
            }
            Command::LocalMembership => {
                let (checkpoint, members) = self.driver.client().verified_audience()?;
                json!({"checkpoint":Identifier(checkpoint),"members":members.into_iter().map(Identifier).collect::<Vec<_>>()})
            }
            Command::CurrentMembership => {
                let (ids, r) = self.driver.current_membership()?;
                json!({"members":ids.into_iter().map(Identifier).collect::<Vec<_>>(),"report":report(r)})
            }
            Command::ObservedMembership => {
                let (checkpoint, members, r) = self.driver.observed_membership()?;
                json!({"checkpoint":Identifier(checkpoint),"members":members.into_iter().map(Identifier).collect::<Vec<_>>(),"report":report(r)})
            }
            Command::PlanInventory { members } => {
                if members.len() > 128 {
                    return Err(Error::Limit);
                }
                let ids = members.into_iter().map(|id| id.0).collect::<Vec<_>>();
                let plan = InventoryPlan::new(&ids)?;
                json!({"plan":Bytes(Zeroizing::new(plan.to_private_bytes())),"publishers":plan.publishers().into_iter().map(Identifier).collect::<Vec<_>>()})
            }
            Command::InventoryRequiredOffers {
                plan,
                publisher,
                producer,
            } => {
                let plan = InventoryPlan::from_private_bytes(&plan.0)?;
                if plan.members().len() > 128 {
                    return Err(Error::Limit);
                }
                json!({"members":plan.required_offers(publisher.0,producer.0)?.into_iter().map(Identifier).collect::<Vec<_>>()})
            }
            Command::ProvisionInventory {
                plan,
                offers,
                producer,
                tickets,
            } => {
                let plan = InventoryPlan::from_private_bytes(&plan.0)?;
                if plan.members().len() > 128 || offers.len() > 128 || tickets == 0 || tickets > 32
                {
                    return Err(Error::Limit);
                }
                let offers = offers
                    .into_iter()
                    .map(|b| JoinRequest::from_private_bytes(&b.0))
                    .collect::<Result<Vec<_>>>()?;
                let (deliveries, r) = self
                    .driver
                    .provision_inventory(&plan, &offers, producer.0, tickets)?;
                delivery_result(deliveries, r)
            }
            Command::ResumeInventory => {
                let (deliveries, r) = self.driver.resume_inventory()?;
                delivery_result(deliveries, r)
            }
            Command::ProvisionInventoryOnce {
                operation,
                plan,
                offers,
                producer,
                tickets,
            } => {
                let plan = publication_plan(plan, tickets)?;
                if offers.len() > 128 {
                    return Err(Error::Limit);
                }
                let offers = offers
                    .into_iter()
                    .map(|b| JoinRequest::from_private_bytes(&b.0))
                    .collect::<Result<Vec<_>>>()?;
                let (op, r) = self.driver.provision_inventory_once(
                    operation.0,
                    &plan,
                    &offers,
                    producer.0,
                    tickets,
                )?;
                json!({"operation":inventory_operation(op),"report":report(r)})
            }
            Command::ResumeInventoryOperation { operation } => {
                let (op, r) = self.driver.resume_inventory_operation(operation.0)?;
                json!({"operation":inventory_operation(op),"report":report(r)})
            }
            Command::InventoryOperation {
                operation,
                plan,
                producer,
                tickets,
            } => {
                let plan = publication_plan(plan, tickets)?;
                json!({"operation":self.driver.client().inventory_operation_for(operation.0, &plan, producer.0, tickets)?.map(inventory_operation)})
            }
            Command::PendingInventoryOperations { after, limit } => {
                if limit == 0 || limit > 16 {
                    return Err(Error::Limit);
                }
                json!({"operations":self.driver.client().pending_inventory_operations(after.map(|v|v.0),limit)?.into_iter().map(inventory_operation).collect::<Vec<_>>()})
            }
            Command::AcknowledgeInventoryOperation { operation } => {
                self.driver
                    .client_mut()
                    .acknowledge_inventory_operation(operation.0)?;
                json!({})
            }
            Command::RetireInventoryOperation { task, offer } => {
                let task = PublicationTask::from_private_bytes(&task.0)?;
                task.verify_member(self.metadata.group.0, self.driver.client().device_id()?)?;
                let offer = offer
                    .map(|o| JoinRequest::from_private_bytes(&o.0))
                    .transpose()?;
                self.driver.client_mut().retire_inventory_operation(
                    task.id(),
                    &task.plan()?,
                    task.publisher(),
                    task.producer(),
                    task.tickets(),
                    offer.as_ref(),
                )?;
                json!({"id":Identifier(task.id()),"retired":true})
            }
            Command::AcceptInventory { requests } => {
                if requests.len() > 128 {
                    return Err(Error::Limit);
                }
                let requests = requests
                    .into_iter()
                    .map(|b| Fetch::from_bytes(&b.0))
                    .collect::<Result<Vec<_>>>()?;
                report(self.driver.accept_inventory(&requests)?)
            }
            Command::AcceptEnrollment { bytes } => {
                let (id, delivery) = enrollment_delivery(bytes)?;
                let result = self.driver.accept_enrollment(&delivery)?;
                json!({"id":id,"accepted":result.accepted,"report":report(result.report)})
            }
            Command::EnrollmentReceived { bytes } => {
                let (id, delivery) = enrollment_delivery(bytes)?;
                json!({"id":id,"accepted":self.driver.client().enrollment_received(&delivery)?})
            }
            Command::ChangeMembers { members, policy } => {
                if members.len() > 128 {
                    return Err(Error::Limit);
                }
                if matches!(policy, Retention::Window { eras: 0 }) {
                    return Err(Error::Malformed);
                }
                self.open_archive(!matches!(policy, Retention::None))?;
                report(self.driver.change_members(
                    &members.into_iter().map(|m| m.0).collect::<Vec<_>>(),
                    policy.policy(),
                )?)
            }
            Command::ResumeChange => report(self.driver.resume_change()?),
            Command::GrantHistory {
                recipient,
                first_era,
                last_era,
                authorization,
            } => {
                let recipient = JoinRequest::from_private_bytes(&recipient.0)?;
                let range = HistoryRange {
                    first_era,
                    last_era,
                };
                if let Some((policy, auth, members)) = self.authorize(authorization)? {
                    let (roster, _) = self.driver.current_membership()?;
                    policy.check_history_recipient(
                        self.metadata.group.0,
                        &roster,
                        &recipient,
                        &auth.statements,
                        &members,
                    )?;
                    if let Some(pins) = &mut self.managed_pins {
                        pins.observe(&auth.statements, true)?;
                    }
                }
                let (out, r) = self.driver.grant_history(&recipient, range)?;
                json!({"id":Identifier(out.id),"request":Bytes(Zeroizing::new(out.retrieval_request().to_bytes())),"report":report(r)})
            }
            Command::AcceptHistory { request } => report(
                self.driver
                    .accept_history_grant_from(&Fetch::from_bytes(&request.0)?)?,
            ),
            Command::ReadHistory {
                first_era,
                last_era,
            } => report(self.driver.read_history(HistoryRange {
                first_era,
                last_era,
            })?),
            Command::GrantPagedHistory {
                sequence,
                recipient,
                first_era,
                last_era,
                authorization,
            } => {
                let recipient = JoinRequest::from_private_bytes(&recipient.0)?;
                let range = HistoryRange {
                    first_era,
                    last_era,
                };
                let authorization = self.authorize(authorization)?;
                let pins = &mut self.managed_pins;
                let authorize = |group, roster: &[Id]| {
                    if let Some((policy, auth, members)) = authorization {
                        policy.check_history_recipient(
                            group,
                            roster,
                            &recipient,
                            &auth.statements,
                            &members,
                        )?;
                        if let Some(pins) = pins {
                            pins.observe(&auth.statements, true)?;
                        }
                    }
                    Ok(())
                };
                let (grant, out, publication) = if let Some(archive) = &mut self.archive {
                    let work = self.driver.checked_archive_export_step(
                        &mut archive.vault,
                        sequence,
                        &recipient,
                        range,
                        authorize,
                    )?;
                    let Some(root) = work.root else {
                        return Ok(Reply(
                            json!({"grant":Identifier(work.grant.id()),"preparing":true,
                            "progress":work.progress.map(|p|json!({"scanned":p.scanned,"selected":p.selected})),
                            "report":report(work.report)}),
                        ));
                    };
                    (work.grant, root, work.report)
                } else {
                    self.driver
                        .grant_paged_history_once(sequence, &recipient, range, authorize)?
                };
                json!({
                    "grant":Identifier(grant.id()), "object":Identifier(out.id),
                    "issuer":Identifier(self.driver.client().device_id()?),
                    "first_era":first_era, "last_era":last_era,
                    "request":Bytes(Zeroizing::new(out.retrieval_request().to_bytes())),
                    "report":report(publication)
                })
            }
            Command::AcceptPagedHistory {
                grant,
                object,
                issuer,
                first_era,
                last_era,
                request,
            } => {
                let invite = HistoryInvitation {
                    grant: HistoryGrantId::from_id(grant.0),
                    object: object.0,
                    issuer: issuer.0,
                    range: HistoryRange {
                        first_era,
                        last_era,
                    },
                };
                let (progress, received) = self
                    .driver
                    .accept_paged_history(&Fetch::from_bytes(&request.0)?, &invite)?;
                json!({"import": progress.map(history_progress), "report": report(received)})
            }
            Command::PagedHistoryImports => json!({
                "imports":self.driver.client().history_imports()?.into_iter().map(history_progress).collect::<Vec<_>>()
            }),
            Command::ArchiveSource { collect } => {
                self.open_archive(false)?;
                if let Some(archive) = &mut self.archive {
                    let handoff = archive.handoff(&mut self.driver, collect)?;
                    json!({"enabled":true,"moved":handoff.moved,"remaining":handoff.remaining,"stored":archive.vault.records()?})
                } else {
                    json!({"enabled":false})
                }
            }
            Command::ReadPagedHistory { grant } => {
                let grant = HistoryGrantId::from_id(grant.0);
                let read = self.driver.read_history_page(grant)?;
                json!({"import":history_progress(self.driver.client().history_progress(grant)?), "report":report(read)})
            }
            Command::ForgetPagedHistory { grant } => {
                self.driver
                    .client_mut()
                    .forget_history_import(HistoryGrantId::from_id(grant.0))?;
                json!({})
            }
            Command::RetirePagedHistoryExports { through, abandon } => {
                if let Some(archive) = &mut self.archive {
                    self.driver.retire_checked_archive_exports(
                        &mut archive.vault,
                        through,
                        abandon,
                    )?;
                } else {
                    self.driver
                        .client_mut()
                        .retire_history_exports(through, abandon)?;
                }
                if through != 0 && self.source_archive && self.metadata.audience.is_managed() {
                    let slot = self.history_supplement_slot(through, 1)?;
                    self.open_history_supplements(false)?;
                    if let Some(supplements) = &mut self.history_supplements {
                        supplements.retire(slot)?;
                    }
                }
                json!({})
            }
        };
        if moves_source && (self.source_archive || self.archive.is_some()) {
            self.drain_archive()?;
        }
        Ok(Reply(result))
    }
    fn enrollment_contact(&self) -> Result<(GovernanceContact, Vec<u8>)> {
        match self.driver.client().owner_contact()? {
            Some(value) => Ok(value),
            None => {
                let anchor = self.driver.client().delivery_config()?.authority_key;
                Ok((
                    GovernanceContact::from_public_bytes(&self.initial_contact, &anchor)?,
                    anchor,
                ))
            }
        }
    }
}
fn message_row(cursor: i64, message: coppice_client::StoredMessage) -> Value {
    let mut row = json!({"cursor":cursor,"id":Identifier(message.id),"sender":Identifier(message.sender),"era":Identifier(message.era),
        "historical":message.historical,"bytes":Bytes(message.plaintext)});
    if let Some(id) = message.original_id {
        row["original_id"] = json!(Identifier(id));
    }
    if let Some(sequence) = message.era_sequence {
        row["era_sequence"] = json!(sequence);
        row["retained"] = json!(message.retained);
    }
    row
}

fn operation(o: SendOperation) -> Value {
    json!({"sequence":o.sequence,"message_id":o.message_id.map(Identifier),"abandoned":o.abandoned,"upload_pending":o.upload_pending})
}
fn enrollment_delivery(bytes: Bytes) -> Result<(Identifier, coppice_client::EnrollmentDelivery)> {
    if bytes.0.len() > (coppice_client::enrollment::MAX_FRAME_BYTES - 4096) / 2 {
        return Err(Error::Limit);
    }
    let item = coppice_client::PrivateEnrollment::from_private_bytes(&bytes.0)?;
    let id = Identifier(item.id());
    match item {
        coppice_client::PrivateEnrollment::Delivery(delivery) => Ok((id, delivery)),
        coppice_client::PrivateEnrollment::Work(_) => Err(Error::Unauthorized),
    }
}
fn publication_plan(plan: Bytes, tickets: u32) -> Result<InventoryPlan> {
    let plan = InventoryPlan::from_private_bytes(&plan.0)?;
    if plan.members().len() > 128 || tickets == 0 || tickets > 32 {
        return Err(Error::Limit);
    }
    Ok(plan)
}
fn inventory_operation(op: coppice_client::InventoryOperation) -> Value {
    json!({"id":Identifier(op.id),"completed":op.completed,"forwarded":op.forwarded,"cancelled":op.cancelled,"upload_pending":op.upload_pending,"deliveries":delivery_values(op.deliveries)})
}
fn delivery_values(deliveries: Vec<coppice_client::EnrollmentDelivery>) -> Vec<Value> {
    deliveries.into_iter().map(|d| {
        let item = coppice_client::PrivateEnrollment::Delivery(d.clone());
        json!({"recipient":Identifier(d.recipient),"request":Bytes(Zeroizing::new(d.request.to_bytes())),"id":Identifier(item.id()),"private_item":Bytes(Zeroizing::new(item.to_private_bytes()))})
    }).collect()
}
fn delivery_result(deliveries: Vec<coppice_client::EnrollmentDelivery>, r: DriverReport) -> Value {
    json!({"deliveries":delivery_values(deliveries),"report":report(r)})
}
fn history_progress(progress: HistoryProgress) -> Value {
    json!({"grant":Identifier(progress.grant.id()),"read":progress.read,"total":progress.total,"complete":progress.complete})
}
fn report(r: DriverReport) -> Value {
    let events=r.events.into_iter().map(|e|match e {
        Event::Message{sender,era,id,..}=>json!({"kind":"message","id":Identifier(id),"sender":Identifier(sender),"era":Identifier(era)}),
        Event::HistoryMessage{sender,era,segment,..}=>json!({"kind":"history_message","id":Identifier(segment),"sender":Identifier(sender),"era":Identifier(era)}),
        Event::EraInstalled{era,sequence}=>json!({"kind":"era","era":Identifier(era),"sequence":sequence}),
        Event::OwnerChanged{..}=>json!({"kind":"owner_changed"}),
        Event::HistoryGranted{records}=>json!({"kind":"history_granted","records":records}),
        Event::HistoryAvailable{grant,records}=>json!({"kind":"history_available","grant":Identifier(grant.id()),"records":records}),
        Event::InventoryInstalled{catalog}=>json!({"kind":"inventory","catalog":Identifier(catalog)}),
        Event::ContributionInstalled{contribution}=>json!({"kind":"contribution","id":Identifier(contribution)}),
        Event::BudgetLimited=>json!({"kind":"budget_limited"}), Event::WorkRemaining=>json!({"kind":"work_remaining"}),
        Event::SyncRequired=>json!({"kind":"sync_required"}), Event::MembershipRequired{era}=>json!({"kind":"membership_required","era":Identifier(era)}),
        Event::Processed{id}=>json!({"kind":"processed","id":Identifier(id)}), Event::Fetch(_)=>json!({"kind":"dependency_required"}),
        Event::Rejected{id,..}=>json!({"kind":"rejected","id":Identifier(id)}),
    }).collect::<Vec<_>>();
    json!({"events":events,"unavailable":r.unavailable.len(),"mailbox_more":r.mailbox_more,"upload_error":r.upload_error.as_ref().map(code),"io":{"uploaded":r.io.uploaded,"downloaded":r.io.downloaded,"requests":r.io.requests}})
}
