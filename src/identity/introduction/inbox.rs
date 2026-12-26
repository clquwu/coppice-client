use super::{
    hash, AccountStatement, IntroductionAccount, IntroductionEnvelope, IntroductionMessage,
    IntroductionOffer, OfferReservation, INTRODUCTION_SLOTS, MAX_OFFER_LIFETIME,
};
use crate::{
    records::{Change, Records},
    seal_introduction, Error, Id, IntroductionKey, Result, Store, MAX_INTRODUCTION_BYTES,
};
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use zeroize::Zeroizing;

/// How far time can step back without being taken for a corrected clock, in seconds.
const MAX_HELD_TIME: u64 = 300;

/// Durable receiving state. An accepted envelope can be recovered until the
/// application commits its own review or rejection and finishes the receipt.
#[derive(Clone, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case", deny_unknown_fields)]
pub enum IntroductionState {
    /// The receiving key exists only in the witnessed inbox.
    Offered,
    /// One authenticated plaintext has replaced the private key.
    Received {
        /// Exact envelope commitment.
        #[serde(with = "super::super::hex_id")]
        receipt: Id,
        /// Verified originating account.
        #[serde(with = "super::super::hex_id")]
        sender: Id,
        /// Verified originating device.
        #[serde(with = "super::super::hex_id")]
        device: Id,
        /// Durable sender operation.
        #[serde(with = "super::super::hex_id")]
        operation: Id,
        /// Local time of first authenticated consumption.
        accepted_at: u64,
    },
    /// The plaintext was handled and erased, or an unused offer became unusable.
    Retired {
        /// Original envelope receipt, or None for an unused offer.
        #[serde(with = "optional_id")]
        receipt: Option<Id>,
    },
}

/// Public metadata safe to return to the owning application.
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IntroductionSlot {
    /// Immutable signed receiving offer.
    pub offer: IntroductionOffer,
    /// Current witnessed state.
    pub state: IntroductionState,
    /// Exact predecessor required to retry publication of a replacement.
    #[serde(with = "optional_id")]
    pub previous: Option<Id>,
    /// The application confirmed publication of these exact signed bytes.
    #[serde(default)]
    pub published: bool,
    /// The relay confirmed that it no longer holds this slot's ciphertext.
    #[serde(default)]
    pub acknowledged: bool,
}

mod optional_id {
    use crate::Id;
    use serde::{Deserialize, Deserializer, Serializer};
    #[derive(Deserialize)]
    struct HexId(#[serde(with = "super::super::super::hex_id")] Id);
    pub(super) fn serialize<S: Serializer>(id: &Option<Id>, s: S) -> Result<S::Ok, S::Error> {
        match id {
            Some(id) => s.serialize_some(&hex::encode(id)),
            None => s.serialize_none(),
        }
    }
    pub(super) fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Option<Id>, D::Error> {
        Ok(Option::<HexId>::deserialize(d)?.map(|x| x.0))
    }
}

/// Private inbox payload returned only after its durable receipt and key
/// erasure have committed. Acceptance at this layer grants no group rights.
pub struct OpenedIntroduction {
    /// Verified originating account and device, operation, acceptance time and receipt.
    pub state: IntroductionState,
    /// The recipient's exact authenticated application bytes.
    pub body: Zeroizing<Vec<u8>>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Outbound {
    intent: Id,
    envelope: IntroductionEnvelope,
}

fn encode<T: Serialize>(v: &T) -> Result<Zeroizing<Vec<u8>>> {
    serde_json::to_vec(v)
        .map(Zeroizing::new)
        .map_err(|_| Error::State)
}
fn decode<T: DeserializeOwned>(v: &[u8]) -> Result<T> {
    serde_json::from_slice(v).map_err(|_| Error::State)
}
fn put(key: String, value: Option<Zeroizing<Vec<u8>>>) -> Change {
    Change { key, value }
}

fn put_seconds(key: &str, value: u64) -> Change {
    let bytes = Zeroizing::new(value.to_be_bytes().to_vec());
    put(key.into(), Some(bytes))
}
/// Expired, or issued while this device's clock was far ahead, so that others refuse it.
fn unusable(offer: &IntroductionOffer, now: u64) -> bool {
    now >= offer.expires || offer.issued > now.saturating_add(MAX_HELD_TIME)
}

/// An account-device-scoped inbox over an independent witnessed store. A
/// single commit replaces a consumed private key with the accepted plaintext.
pub struct IntroductionInbox<S: Store> {
    records: Records<S>,
    scope: Id,
}
impl<S: Store> IntroductionInbox<S> {
    /// Create in a previously unused device-local store.
    pub fn create(store: S, local: IntroductionAccount<'_>) -> Result<Self> {
        let scope = local.scope();
        Ok(Self {
            records: Records::create(store, scope)?,
            scope,
        })
    }
    /// Recover the same device's existing witnessed inbox.
    pub fn open(store: S, local: IntroductionAccount<'_>) -> Result<Self> {
        let scope = local.scope();
        Ok(Self {
            records: Records::open(store, scope)?,
            scope,
        })
    }
    fn local(&self, local: IntroductionAccount<'_>) -> Result<()> {
        if self.scope != local.scope() {
            return Err(Error::Unauthorized);
        }
        Ok(())
    }
    /// Time never runs backwards by a small step. A larger one means that the device's clock was
    /// wrong before and has been corrected. Holding on to the wrong time would refuse every offer
    /// until that date. One-use keys, not time, keep an introduction from being opened twice.
    fn time(&mut self, now: u64) -> Result<u64> {
        let (revision, prior) = self.seconds("clock")?;
        if now <= prior && prior - now <= MAX_HELD_TIME {
            return Ok(prior);
        }
        self.records
            .apply(revision, vec![put_seconds("clock", now)])?;
        Ok(now)
    }
    fn seconds(&self, key: &str) -> Result<(u64, u64)> {
        let (revision, bytes) = self.records.read(key)?;
        let value = match bytes {
            None => 0,
            Some(v) => u64::from_be_bytes(v.as_slice().try_into().map_err(|_| Error::State)?),
        };
        Ok((revision, value))
    }
    /// Retain each independently observed peer revision, including removals.
    /// Recover deleted devices, gaps or forks only through verified account history.
    pub fn observe_peer(
        &mut self,
        local: IntroductionAccount<'_>,
        peer: &AccountStatement,
    ) -> Result<()> {
        self.local(local)?;
        peer.verify(&local.statement.application, &local.statement.deployment)?;
        if peer.account_id() == local.session.account_id() {
            return Err(Error::Unauthorized);
        }
        let key = format!("peer.{}", hex::encode(peer.account_id()));
        let (revision, previous) = self.records.read(&key)?;
        let digest = peer.digest()?;
        if let Some(bytes) = previous {
            let (prior, previous_digest): (u64, Id) = decode(&bytes)?;
            if prior == peer.revision && previous_digest == digest {
                return Ok(());
            }
            if prior.checked_add(1) != Some(peer.revision) || peer.previous != previous_digest {
                return Err(Error::Conflict);
            }
        }
        self.records.apply(
            revision,
            vec![put(key, Some(encode(&(peer.revision, digest))?))],
        )?;
        Ok(())
    }
    /// Last verified peer head, used to fetch missing consecutive revisions.
    pub fn peer_checkpoint(
        &self,
        local: IntroductionAccount<'_>,
        peer: Id,
    ) -> Result<Option<(u64, Id)>> {
        self.local(local)?;
        let (_, bytes) = self.records.read(&format!("peer.{}", hex::encode(peer)))?;
        bytes.as_deref().map(|bytes| decode(bytes)).transpose()
    }
    fn slot_record(
        &self,
        local: IntroductionAccount<'_>,
        slot: u8,
    ) -> Result<(u64, Option<IntroductionSlot>)> {
        self.local(local)?;
        if slot >= INTRODUCTION_SLOTS {
            return Err(Error::Malformed);
        }
        let (revision, raw) = self.records.read(&format!("offer.{slot}"))?;
        let row = raw
            .as_deref()
            .map(|bytes| decode::<IntroductionSlot>(bytes))
            .transpose()?;
        if let Some(record) = &row {
            if record.offer.account != local.session.account_id()
                || record.offer.device != local.session.authorization().id()
                || record.offer.slot != slot
            {
                return Err(Error::Unauthorized);
            }
        }
        Ok((revision, row))
    }
    fn read_at(&self, key: &str, expected: u64) -> Result<Zeroizing<Vec<u8>>> {
        let (revision, bytes) = self.records.read(key)?;
        if revision != expected {
            return Err(Error::Conflict);
        }
        bytes.ok_or(Error::State)
    }
    /// Inspect a slot without exposing either a secret key or pending plaintext.
    pub fn slot(
        &self,
        local: IntroductionAccount<'_>,
        slot: u8,
    ) -> Result<Option<IntroductionSlot>> {
        Ok(self.slot_record(local, slot)?.1)
    }
    /// Reserve a key exactly once. Duplicate calls must have identical issuance,
    /// previous offer and validity. Only a retired slot can be reused.
    pub fn prepare(
        &mut self,
        local: IntroductionAccount<'_>,
        request: OfferReservation,
        now: u64,
    ) -> Result<IntroductionOffer> {
        self.local(local)?;
        let now = self.time(now)?;
        let (revision, old) = self.slot_record(local, request.slot)?;
        if request.issuance == [0; 32]
            || request.issued == 0
            || request.issued > now
            || request.expires <= now
            || request.expires - request.issued > MAX_OFFER_LIFETIME
        {
            return Err(Error::Malformed);
        }
        if let Some(row) = &old {
            if row.offer.issuance == request.issuance {
                if row.previous != request.previous
                    || row.offer.issued != request.issued
                    || row.offer.expires != request.expires
                    || !matches!(row.state, IntroductionState::Offered)
                {
                    return Err(Error::Conflict);
                }
                row.offer.verify(local.statement, now)?;
                let key = IntroductionKey::from_protected_bytes(
                    &self.read_at(&format!("key.{}", request.slot), revision)?,
                )?;
                if key.public_key() != row.offer.public_key {
                    return Err(Error::State);
                }
                return Ok(row.offer.clone());
            }
            if !matches!(row.state, IntroductionState::Retired { .. }) {
                return Err(Error::Conflict);
            }
        }
        if old.as_ref().map(|r| r.offer.id(local.statement)) != request.previous {
            return Err(Error::Conflict);
        }
        let key = IntroductionKey::generate()?;
        let mut offer = IntroductionOffer {
            account: local.session.account_id(),
            device: local.session.authorization().id(),
            revision: local.statement.revision,
            slot: request.slot,
            issuance: request.issuance,
            issued: request.issued,
            expires: request.expires,
            public_key: key.public_key().to_vec(),
            signature: Vec::new(),
        };
        offer.signature = local.device()?.0.sign(&offer.id(local.statement))?;
        let row = IntroductionSlot {
            offer: offer.clone(),
            previous: request.previous,
            state: IntroductionState::Offered,
            published: false,
            acknowledged: false,
        };
        self.records.apply(
            revision,
            vec![
                put(format!("offer.{}", request.slot), Some(encode(&row)?)),
                put(
                    format!("key.{}", request.slot),
                    Some(key.to_protected_bytes()),
                ),
            ],
        )?;
        Ok(offer)
    }
    /// Maintain a bounded pool. Return only offers that still need a relay
    /// acknowledgment. Pending receipts stay available for the user's decision.
    pub fn offers_to_publish(
        &mut self,
        local: IntroductionAccount<'_>,
        count: u8,
        now: u64,
    ) -> Result<Vec<IntroductionSlot>> {
        self.local(local)?;
        if count == 0 || count > INTRODUCTION_SLOTS {
            return Err(Error::Limit);
        }
        let now = self.time(now)?;
        let expires = now.checked_add(MAX_OFFER_LIFETIME).ok_or(Error::Limit)?;
        let mut due = Vec::new();
        for slot in 0..count {
            let row = self.slot(local, slot)?;
            if let Some(active) = &row {
                match active.state {
                    IntroductionState::Received { .. } => continue,
                    IntroductionState::Offered if !unusable(&active.offer, now) => {
                        if !active.published {
                            due.push(active.clone());
                        }
                        continue;
                    }
                    IntroductionState::Offered => {
                        self.retire(local, slot, active.offer.id(local.statement), None, now)?
                    }
                    IntroductionState::Retired { receipt: Some(_) }
                        if !active.acknowledged && now < active.offer.expires =>
                    {
                        continue
                    }
                    IntroductionState::Retired { .. } => {}
                }
            }
            let previous = row.as_ref().map(|r| r.offer.id(local.statement));
            self.prepare(
                local,
                OfferReservation {
                    slot,
                    previous,
                    issuance: rand::random(),
                    issued: now,
                    expires,
                },
                now,
            )?;
            due.push(self.slot(local, slot)?.ok_or(Error::State)?);
        }
        Ok(due)
    }
    /// Record an exact relay publication acknowledgment. A stale acknowledgment
    /// cannot suppress publication of the replacement offer.
    pub fn published(&mut self, local: IntroductionAccount<'_>, slot: u8, id: Id) -> Result<()> {
        let (revision, row) = self.slot_record(local, slot)?;
        let mut row = row.ok_or(Error::State)?;
        if row.offer.id(local.statement) != id {
            return Err(Error::Conflict);
        }
        if !row.published {
            row.published = true;
            self.records.apply(
                revision,
                vec![put(format!("offer.{slot}"), Some(encode(&row)?))],
            )?;
        }
        Ok(())
    }
    /// Confirm deletion of an already handled ciphertext at the relay. Until
    /// this succeeds, the receiver retains the slot and can resend the receipt.
    pub fn acknowledged(
        &mut self,
        local: IntroductionAccount<'_>,
        slot: u8,
        offer: Id,
        receipt: Id,
    ) -> Result<()> {
        let (revision, row) = self.slot_record(local, slot)?;
        let mut row = row.ok_or(Error::State)?;
        let saved = match row.state {
            IntroductionState::Received { receipt, .. }
            | IntroductionState::Retired {
                receipt: Some(receipt),
            } => receipt,
            _ => return Err(Error::Conflict),
        };
        if row.offer.id(local.statement) != offer || saved != receipt {
            return Err(Error::Conflict);
        }
        if !row.acknowledged {
            row.acknowledged = true;
            self.records.apply(
                revision,
                vec![put(format!("offer.{slot}"), Some(encode(&row)?))],
            )?;
        }
        Ok(())
    }
    /// Recover a sender's immutable envelope for a delivery receipt, including
    /// after expiration. This method does not authorize a new send.
    pub fn outgoing(
        &self,
        local: IntroductionAccount<'_>,
        operation: Id,
    ) -> Result<Option<IntroductionEnvelope>> {
        self.local(local)?;
        let (_, raw) = self
            .records
            .read(&format!("out.{}", hex::encode(operation)))?;
        raw.as_deref()
            .map(|bytes| decode::<Outbound>(bytes).map(|out| out.envelope))
            .transpose()
    }
    /// Seal and save the original ciphertext before giving it to transport.
    /// Exact retries reuse the saved sender signature and KEM encapsulation.
    pub fn send(
        &mut self,
        local: IntroductionAccount<'_>,
        recipient: &AccountStatement,
        offer: &IntroductionOffer,
        message: IntroductionMessage<'_>,
        now: u64,
    ) -> Result<IntroductionEnvelope> {
        self.observe_peer(local, recipient)?;
        self.seal(local, recipient, offer, message, now)
    }
    /// Seal to an explicitly named second device on the pinned local account.
    /// Contact offers and offers for this installation cannot be used here.
    pub fn send_to_device(
        &mut self,
        local: IntroductionAccount<'_>,
        device: Id,
        offer: &IntroductionOffer,
        message: IntroductionMessage<'_>,
        now: u64,
    ) -> Result<IntroductionEnvelope> {
        self.local(local)?;
        if device != offer.device || device == local.session.authorization().id() {
            return Err(Error::Unauthorized);
        }
        self.seal(local, local.statement, offer, message, now)
    }
    fn seal(
        &mut self,
        local: IntroductionAccount<'_>,
        recipient: &AccountStatement,
        offer: &IntroductionOffer,
        message: IntroductionMessage<'_>,
        now: u64,
    ) -> Result<IntroductionEnvelope> {
        let now = self.time(now)?;
        offer.verify(recipient, now)?;
        if message.operation == [0; 32]
            || message.expires <= now
            || message.expires > offer.expires
            || message.body.is_empty()
        {
            return Err(Error::Unauthorized);
        }
        if message.body.len() > MAX_INTRODUCTION_BYTES {
            return Err(Error::Limit);
        }
        let offer_id = offer.id(recipient);
        let intent = hash(
            b"initial contact outgoing intent/v1",
            &[
                &self.scope,
                &offer_id,
                &message.operation,
                &message.expires.to_be_bytes(),
                message.body,
            ],
        );
        let key = format!("out.{}", hex::encode(message.operation));
        let (revision, prior) = self.records.read(&key)?;
        if let Some(bytes) = prior {
            let saved: Outbound = decode(&bytes)?;
            if saved.intent != intent {
                return Err(Error::Conflict);
            }
            saved
                .envelope
                .verify_authorities(local.statement, recipient, offer, now)?;
            return Ok(saved.envelope);
        }
        // Its journal entry may be gone, even if the clock has been set back since.
        if message.expires <= self.seconds("forgotten")?.1 {
            return Err(Error::Unauthorized);
        }
        let mut envelope = IntroductionEnvelope {
            sender: local.session.account_id(),
            device: local.session.authorization().id(),
            revision: local.statement.revision,
            recipient: offer.account,
            recipient_device: offer.device,
            slot: offer.slot,
            offer: offer_id,
            operation: message.operation,
            expires: message.expires,
            ciphertext: Vec::new(),
            signature: Vec::new(),
        };
        envelope.ciphertext = seal_introduction(
            &offer.public_key,
            &envelope.context(local.statement),
            message.body,
        )?;
        envelope.signature = local
            .device()?
            .0
            .sign(&envelope.commitment(local.statement))?;
        let saved = Outbound { intent, envelope };
        self.records
            .apply(revision, vec![put(key, Some(encode(&saved)?))])?;
        Ok(saved.envelope)
    }
    /// Authenticate both devices before decryption. Erase the receiving key and
    /// save the verified plaintext in the same witnessed transition. A duplicate
    /// returns only the original receipt. It cannot consume a second envelope.
    pub fn receive(
        &mut self,
        local: IntroductionAccount<'_>,
        sender: &AccountStatement,
        envelope: &IntroductionEnvelope,
        now: u64,
    ) -> Result<OpenedIntroduction> {
        if sender.account_id() == local.session.account_id() {
            return Err(Error::Unauthorized);
        }
        self.open_envelope(local, sender, envelope, now)
    }
    /// Open an envelope from the named other installation of this account.
    /// The current local root pin supplies both sides' authorizations.
    pub fn receive_from_device(
        &mut self,
        local: IntroductionAccount<'_>,
        device: Id,
        envelope: &IntroductionEnvelope,
        now: u64,
    ) -> Result<OpenedIntroduction> {
        if envelope.device != device || device == local.session.authorization().id() {
            return Err(Error::Unauthorized);
        }
        self.open_envelope(local, local.statement, envelope, now)
    }
    fn open_envelope(
        &mut self,
        local: IntroductionAccount<'_>,
        sender: &AccountStatement,
        envelope: &IntroductionEnvelope,
        now: u64,
    ) -> Result<OpenedIntroduction> {
        if envelope.recipient != local.session.account_id()
            || envelope.recipient_device != local.session.authorization().id()
            || envelope.sender != sender.account_id()
            || envelope.ciphertext.len() > crate::MAX_INTRODUCTION_WIRE
        {
            return Err(Error::Unauthorized);
        }
        let slot = envelope.slot;
        let active = self.slot(local, slot)?.ok_or(Error::Unauthorized)?;
        if active.offer.id(local.statement) != envelope.offer {
            return Err(Error::Conflict);
        }
        if envelope.sender != envelope.recipient {
            self.observe_peer(local, sender)?;
        }
        let now = self.time(now)?;
        let (revision, row) = self.slot_record(local, slot)?;
        let mut row = row.ok_or(Error::Unauthorized)?;
        let receipt = envelope.receipt(sender);
        if let IntroductionState::Received {
            receipt: saved,
            accepted_at,
            ..
        } = &row.state
        {
            if *saved != receipt {
                return Err(Error::Conflict);
            }
            envelope.verify_authorities(sender, local.statement, &row.offer, *accepted_at)?;
            return Ok(OpenedIntroduction {
                body: self.read_at(&format!("body.{slot}"), revision)?,
                state: row.state,
            });
        }
        if !matches!(row.state, IntroductionState::Offered) {
            return Err(Error::Replay);
        }
        envelope.verify_authorities(sender, local.statement, &row.offer, now)?;
        let key = IntroductionKey::from_protected_bytes(
            &self.read_at(&format!("key.{slot}"), revision)?,
        )?;
        if key.public_key() != row.offer.public_key {
            return Err(Error::State);
        }
        let body = key.open(&envelope.context(sender), &envelope.ciphertext)?;
        row.state = IntroductionState::Received {
            receipt,
            sender: envelope.sender,
            device: envelope.device,
            operation: envelope.operation,
            accepted_at: now,
        };
        self.records.apply(
            revision,
            vec![
                put(format!("offer.{slot}"), Some(encode(&row)?)),
                put(format!("key.{slot}"), None),
                put(format!("body.{slot}"), Some(body.clone())),
            ],
        )?;
        Ok(OpenedIntroduction {
            state: row.state,
            body,
        })
    }
    /// Reopen a previously accepted payload for local review after restart or
    /// network acknowledgment. The original sender attribution is retained.
    pub fn pending(
        &self,
        local: IntroductionAccount<'_>,
        slot: u8,
        receipt: Id,
    ) -> Result<OpenedIntroduction> {
        let (revision, row) = self.slot_record(local, slot)?;
        let row = row.ok_or(Error::State)?;
        if !matches!(row.state, IntroductionState::Received { receipt: saved,.. } if saved == receipt)
        {
            return Err(Error::Conflict);
        }
        Ok(OpenedIntroduction {
            body: self.read_at(&format!("body.{slot}"), revision)?,
            state: row.state,
        })
    }
    /// Finish an exact handled receipt, or explicitly retire an unused offer with
    /// no receipt that expired or was issued while the clock was far ahead. A late
    /// acknowledgment cannot erase a newer offer.
    pub fn retire(
        &mut self,
        local: IntroductionAccount<'_>,
        slot: u8,
        offer: Id,
        receipt: Option<Id>,
        now: u64,
    ) -> Result<()> {
        self.local(local)?;
        let now = self.time(now)?;
        let (revision, row) = self.slot_record(local, slot)?;
        let mut row = row.ok_or(Error::State)?;
        if row.offer.id(local.statement) != offer {
            return Err(Error::Conflict);
        }
        let erase = match row.state {
            IntroductionState::Offered if receipt.is_none() && unusable(&row.offer, now) => {
                format!("key.{slot}")
            }
            IntroductionState::Received { receipt: saved, .. } if receipt == Some(saved) => {
                format!("body.{slot}")
            }
            IntroductionState::Retired { receipt: saved } if receipt == saved => return Ok(()),
            _ => return Err(Error::Conflict),
        };
        row.state = IntroductionState::Retired { receipt };
        self.records.apply(
            revision,
            vec![
                put(format!("offer.{slot}"), Some(encode(&row)?)),
                put(erase, None),
            ],
        )?;
        Ok(())
    }
    /// Explicit recipient rejection of a delivered packet before decryption.
    /// Erase only the key for its exact offer and retain the receipt for a
    /// retry of the remote acknowledgment. Never discard an accepted plaintext.
    pub fn discard_unopened(
        &mut self,
        local: IntroductionAccount<'_>,
        slot: u8,
        offer: Id,
        receipt: Id,
    ) -> Result<()> {
        let (revision, row) = self.slot_record(local, slot)?;
        let mut row = row.ok_or(Error::State)?;
        if row.offer.id(local.statement) != offer || receipt == [0; 32] {
            return Err(Error::Conflict);
        }
        match row.state {
            IntroductionState::Retired {
                receipt: Some(saved),
            } if saved == receipt => return Ok(()),
            IntroductionState::Offered => {}
            _ => return Err(Error::Conflict),
        }
        row.state = IntroductionState::Retired {
            receipt: Some(receipt),
        };
        self.records.apply(
            revision,
            vec![
                put(format!("offer.{slot}"), Some(encode(&row)?)),
                put(format!("key.{slot}"), None),
            ],
        )?;
        Ok(())
    }
    /// Prune an exact outbound receipt after its delivery deadline. The original
    /// delayed send is permanently expired, including after journal cleanup.
    pub fn forget_outgoing(
        &mut self,
        local: IntroductionAccount<'_>,
        operation: Id,
        receipt: Id,
        now: u64,
    ) -> Result<()> {
        self.local(local)?;
        let now = self.time(now)?;
        let key = format!("out.{}", hex::encode(operation));
        let (revision, prior) = self.records.read(&key)?;
        if let Some(bytes) = prior {
            let saved: Outbound = decode(&bytes)?;
            if saved.envelope.receipt(local.statement) != receipt || saved.envelope.expires > now {
                return Err(Error::Conflict);
            }
            let forgotten = saved.envelope.expires.max(self.seconds("forgotten")?.1);
            self.records.apply(
                revision,
                vec![put(key, None), put_seconds("forgotten", forgotten)],
            )?;
        }
        Ok(())
    }

    /// Remove one bounded batch of expired sender records, retaining the
    /// caller's chosen reconciliation interval after each acceptance deadline.
    pub fn prune_outgoing(
        &mut self,
        local: IntroductionAccount<'_>,
        retain_seconds: u64,
        now: u64,
    ) -> Result<usize> {
        self.local(local)?;
        let cutoff = self.time(now)?.saturating_sub(retain_seconds);
        let mut cursor = None;
        let mut revision = None;
        let mut changes = vec![];
        let mut forgotten = self.seconds("forgotten")?.1;
        // One change is for the latest deadline.
        const BATCH: usize = crate::records::MAX_CHANGES - 1;
        loop {
            let page = self
                .records
                .scan("out.", cursor.as_deref(), revision, 128)?;
            revision = Some(page.revision);
            for entry in page.records {
                let saved: Outbound = decode(&entry.value)?;
                if saved.envelope.expires <= cutoff {
                    forgotten = forgotten.max(saved.envelope.expires);
                    changes.push(put(entry.key, None));
                }
                if changes.len() == BATCH {
                    break;
                }
            }
            cursor = page.next;
            if cursor.is_none() || changes.len() == BATCH {
                break;
            }
        }
        let count = changes.len();
        if count > 0 {
            changes.push(put_seconds("forgotten", forgotten));
            self.records.apply(revision.ok_or(Error::State)?, changes)?;
        }
        Ok(count)
    }
}
