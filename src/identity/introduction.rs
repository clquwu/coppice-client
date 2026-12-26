//! Private first contact between independently resolved account devices.
//! Signing authority and the one-use NTRU receiving key have independent lifecycles.
use super::{hash, verify, AccountStatement, DeviceIdentity};
use crate::{account::DeviceAccount, Error, Id, Result, MAX_INTRODUCTION_WIRE};
use serde::{Deserialize, Serialize};

mod inbox;
pub use inbox::{IntroductionInbox, IntroductionSlot, IntroductionState, OpenedIntroduction};

/// Maximum simultaneously advertised receiving keys for one device.
pub const INTRODUCTION_SLOTS: u8 = 16;
/// A receiving offer can remain valid for up to seven days.
pub const MAX_OFFER_LIFETIME: u64 = 7 * 24 * 60 * 60;
/// Clock difference tolerated between two devices, the same as for signed requests.
const MAX_CLOCK_SKEW: u64 = 300;

/// Public, device-signed offer for a single encrypted introduction.
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IntroductionOffer {
    /// Root account and authorized recipient device.
    #[serde(with = "super::hex_id")]
    pub account: Id,
    /// Recipient device identifier.
    #[serde(with = "super::hex_id")]
    pub device: Id,
    /// Root revision at issue time.
    pub revision: u64,
    /// Bounded local receiving slot.
    pub slot: u8,
    /// Independently chosen issuance identifier for crash recovery.
    #[serde(with = "super::hex_id")]
    pub issuance: Id,
    /// Inclusive issuance time in Unix seconds.
    pub issued: u64,
    /// Exclusive acceptance deadline.
    pub expires: u64,
    /// NTRU-HPS-2048-677 public receiving key.
    #[serde(with = "super::hex_bytes")]
    pub public_key: Vec<u8>,
    /// Issuing device's padded Falcon signature.
    #[serde(with = "super::hex_bytes")]
    pub signature: Vec<u8>,
}
impl IntroductionOffer {
    /// Stable commitment, independent of Falcon signing randomness. Use verify()
    /// with the selected account's current authorization before trusting it.
    pub fn id(&self, account: &AccountStatement) -> Id {
        hash(
            b"initial contact receiving offer/v1",
            &[
                account.application.as_bytes(),
                &account.deployment,
                &self.account,
                &self.device,
                &self.revision.to_be_bytes(),
                &[self.slot],
                &self.issuance,
                &self.issued.to_be_bytes(),
                &self.expires.to_be_bytes(),
                &self.public_key,
            ],
        )
    }
    fn check(&self, account: &AccountStatement, now: u64) -> Result<()> {
        if self.slot >= INTRODUCTION_SLOTS
            || self.issuance == [0; 32]
            || self.public_key.len() != 930
            || self.issued == 0
            || self.expires <= self.issued
            || self.expires - self.issued > MAX_OFFER_LIFETIME
        {
            return Err(Error::Malformed);
        }
        if self.account != account.account_id()
            || self.revision == 0
            || self.revision > account.revision
            || now.saturating_add(MAX_CLOCK_SKEW) < self.issued
            || now >= self.expires
        {
            return Err(Error::Unauthorized);
        }
        Ok(())
    }
    /// Verify the target account statement, current device authorization and expiry.
    /// The caller independently pins and refreshes the expected account and deployment.
    pub fn verify(&self, account: &AccountStatement, now: u64) -> Result<()> {
        account.verify(&account.application, &account.deployment)?;
        self.check(account, now)?;
        let device = account.device(&self.device).ok_or(Error::Unauthorized)?;
        verify(&device.public_key, &self.id(account), &self.signature)
    }
}

/// Authenticated addressing on a sealed introduction. The relay can route the
/// ciphertext. Group, owner, contact payload and any bootstrap bytes stay encrypted.
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IntroductionEnvelope {
    /// Sender account.
    #[serde(with = "super::hex_id")]
    pub sender: Id,
    /// Sender device.
    #[serde(with = "super::hex_id")]
    pub device: Id,
    /// Sender root revision at sealing.
    pub revision: u64,
    /// Destination account.
    #[serde(with = "super::hex_id")]
    pub recipient: Id,
    /// Destination device.
    #[serde(with = "super::hex_id")]
    pub recipient_device: Id,
    /// Destination one-use slot.
    pub slot: u8,
    /// Exact recipient offer commitment.
    #[serde(with = "super::hex_id")]
    pub offer: Id,
    /// Sender's durable application operation identifier.
    #[serde(with = "super::hex_id")]
    pub operation: Id,
    /// Exclusive acceptance deadline, bounded by the receiving offer.
    pub expires: u64,
    /// Domain-separated NTRU and AEAD envelope.
    #[serde(with = "ciphertext_hex")]
    pub ciphertext: Vec<u8>,
    /// Sender device signature over all addressing and ciphertext bytes.
    #[serde(with = "super::hex_bytes")]
    pub signature: Vec<u8>,
}
mod ciphertext_hex {
    use super::MAX_INTRODUCTION_WIRE;
    use serde::{Deserialize, Deserializer, Serializer};
    pub fn serialize<S: Serializer>(bytes: &[u8], serializer: S) -> Result<S::Ok, S::Error> {
        super::super::hex_bytes::serialize(bytes, serializer)
    }
    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<u8>, D::Error> {
        let s = String::deserialize(d)?;
        if s.len() > 2 * MAX_INTRODUCTION_WIRE
            || s.bytes()
                .any(|b| !b.is_ascii_digit() && !(b'a'..=b'f').contains(&b))
        {
            return Err(serde::de::Error::custom("invalid introduction ciphertext"));
        }
        hex::decode(s).map_err(serde::de::Error::custom)
    }
}
impl IntroductionEnvelope {
    fn context(&self, account: &AccountStatement) -> Id {
        hash(
            if self.sender == self.recipient {
                b"account device envelope/v1"
            } else {
                b"initial contact envelope/v1"
            },
            &[
                account.application.as_bytes(),
                &account.deployment,
                &self.sender,
                &self.device,
                &self.revision.to_be_bytes(),
                &self.recipient,
                &self.recipient_device,
                &[self.slot],
                &self.offer,
                &self.operation,
                &self.expires.to_be_bytes(),
            ],
        )
    }
    fn commitment(&self, account: &AccountStatement) -> Id {
        hash(
            b"initial contact ciphertext/v1",
            &[&self.context(account), &self.ciphertext],
        )
    }
    /// Exact authenticated envelope identifier for delivery and consumption receipts.
    pub fn receipt(&self, account: &AccountStatement) -> Id {
        hash(
            b"initial contact receipt/v1",
            &[&self.commitment(account), &self.signature],
        )
    }
    /// Check the two independently refreshed roots, exact recipient offer, current
    /// devices, deadline and sender signature. This supplies no group membership.
    pub fn verify(
        &self,
        sender: &AccountStatement,
        recipient: &AccountStatement,
        offer: &IntroductionOffer,
        now: u64,
    ) -> Result<()> {
        if self.sender == self.recipient {
            return Err(Error::Unauthorized);
        }
        self.verify_authorities(sender, recipient, offer, now)
    }
    /// Verify a private exchange between two different devices on one current
    /// account statement. Both devices must still be authorized by that root.
    pub fn verify_device(
        &self,
        account: &AccountStatement,
        offer: &IntroductionOffer,
        now: u64,
    ) -> Result<()> {
        self.verify_authorities(account, account, offer, now)
    }
    fn verify_authorities(
        &self,
        sender: &AccountStatement,
        recipient: &AccountStatement,
        offer: &IntroductionOffer,
        now: u64,
    ) -> Result<()> {
        sender.verify(&recipient.application, &recipient.deployment)?;
        offer.verify(recipient, now)?;
        crate::validate_introduction_wire(&self.ciphertext)?;
        if self.sender != sender.account_id()
            || (self.sender == self.recipient && self.device == self.recipient_device)
            || self.recipient != offer.account
            || self.recipient_device != offer.device
            || self.slot != offer.slot
            || self.offer != offer.id(recipient)
            || self.operation == [0; 32]
            || self.revision == 0
            || self.revision > sender.revision
            || self.expires > offer.expires
            || now >= self.expires
        {
            return Err(Error::Unauthorized);
        }
        let device = sender.device(&self.device).ok_or(Error::Unauthorized)?;
        verify(
            &device.public_key,
            &self.commitment(sender),
            &self.signature,
        )
    }
}

/// A pinned local device and its current root statement for an inbox operation.
#[derive(Clone, Copy)]
pub struct IntroductionAccount<'a> {
    session: &'a DeviceAccount,
    statement: &'a AccountStatement,
}
impl<'a> IntroductionAccount<'a> {
    /// Revoked devices and stale local account pins cannot operate an inbox.
    pub fn new(session: &'a DeviceAccount, statement: &'a AccountStatement) -> Result<Self> {
        session.active_device(statement)?;
        Ok(Self { session, statement })
    }
    fn device(self) -> Result<&'a DeviceIdentity> {
        self.session.active_device(self.statement)
    }
    fn scope(self) -> Id {
        hash(
            b"initial contact device store/v1",
            &[
                self.statement.application.as_bytes(),
                &self.statement.deployment,
                &self.session.account_id(),
                &self.session.authorization().id(),
            ],
        )
    }
}

/// Stable fields of a receiving offer reservation. Retry with the original values.
#[derive(Clone, Copy)]
pub struct OfferReservation {
    /// Receiving device's bounded slot.
    pub slot: u8,
    /// Fresh, caller-retained identifier for this issuance.
    pub issuance: Id,
    /// Retired offer being replaced, or None for an unused slot.
    pub previous: Option<Id>,
    /// Inclusive issue time.
    pub issued: u64,
    /// Exclusive expiry.
    pub expires: u64,
}

/// One private outbound operation. Retain its identifier and contents across retries.
pub struct IntroductionMessage<'a> {
    /// Unique application operation ID.
    pub operation: Id,
    /// Exclusive acceptance deadline.
    pub expires: u64,
    /// Opaque application payload such as a signed initial owner invitation.
    pub body: &'a [u8],
}
