//! Exact-intent durable approval records, independent of requester credentials.
use super::*;
use crate::{Snapshot, Store};
use zeroize::Zeroizing;
impl Approval<'_> {
    /// Stable exact-intent identity for an independent application approval UI/store.
    /// Signature randomness and performance hints do not change this commitment.
    pub fn commitment(&self) -> Id {
        match self {
            Self::Inventory(r) => {
                crypto::hash(b"approve inventory/1", &[&r.group_id(), &r.commitment()])
            }
            Self::Membership(r) => {
                crypto::hash(b"approve membership/1", &[&r.group_id(), &r.checkpoint()])
            }
            Self::OwnerReplacement(r) => r.commitment(),
            Self::Bootstrap(r) => r.commitment(),
        }
    }
}
/// Durable membership decision details, including the independently reconstructed layout
/// intent which is absent from the canonical proposal's performance caches.
#[derive(Clone)]
pub struct MembershipIntent {
    proposal: Box<FinalizationRequest>,
    compaction: u8,
}
impl MembershipIntent {
    /// Complete proposed roster, policy, author, sequence and capacity.
    pub fn proposal(&self) -> &FinalizationRequest {
        &self.proposal
    }
    /// Whether authorization explicitly requests fresh receiving scopes and dense slot reassignment.
    pub fn is_directory_compaction(&self) -> bool {
        self.compaction == 1
    }
}
impl Wire for MembershipIntent {
    fn put(&self, w: &mut Vec<u8>) {
        self.proposal.put(w);
        self.compaction.put(w);
    }
    fn get(r: &mut crate::codec::Reader<'_>) -> Result<Self> {
        let proposal = Box::new(Wire::get(r)?);
        let compaction = u8::get(r)?;
        if compaction > 1 {
            return Err(Error::Malformed);
        }
        Ok(Self {
            proposal,
            compaction,
        })
    }
}
/// Complete private operation presented to the application's approval UI. No protocol
/// parsing is required: match a variant and use its typed policy/identity accessors.
#[derive(Clone)]
pub enum ApprovalIntent {
    /// Recipient-bound encrypted bootstrap.
    Bootstrap(crate::BootstrapApproval),
    /// Immutable receiving-scope ceremony.
    Inventory(SetupRequest),
    /// Complete roster, policy and directory proposal.
    Membership(MembershipIntent),
    /// Current-owner-authorized successor and its group membership proofs.
    OwnerReplacement(OwnerChange),
}
impl ApprovalIntent {
    /// Exact policy commitment used for a trusted decision and immutable retries.
    pub fn commitment(&self) -> Id {
        self.as_approval().commitment()
    }
    /// Borrow the typed decision without duplicating any private data.
    pub fn as_approval(&self) -> Approval<'_> {
        match self {
            Self::Bootstrap(r) => Approval::Bootstrap(r),
            Self::Inventory(r) => Approval::Inventory(r),
            Self::Membership(r) => Approval::Membership(r.proposal()),
            Self::OwnerReplacement(r) => Approval::OwnerReplacement(r),
        }
    }
    fn capture(d: &Approval<'_>) -> Self {
        match d {
            Approval::Bootstrap(r) => Self::Bootstrap((*r).clone()),
            Approval::Inventory(r) => Self::Inventory((*r).clone()),
            Approval::Membership(r) => Self::Membership(MembershipIntent {
                proposal: Box::new((*r).clone()),
                compaction: u8::from(r.is_directory_compaction()),
            }),
            Approval::OwnerReplacement(r) => Self::OwnerReplacement((*r).clone()),
        }
    }
}
impl Wire for ApprovalIntent {
    fn put(&self, w: &mut Vec<u8>) {
        match self {
            Self::Bootstrap(r) => {
                0u8.put(w);
                r.put(w)
            }
            Self::Inventory(r) => {
                1u8.put(w);
                r.put(w)
            }
            Self::Membership(r) => {
                2u8.put(w);
                r.put(w)
            }
            Self::OwnerReplacement(r) => {
                3u8.put(w);
                r.put(w)
            }
        }
    }
    fn get(r: &mut crate::codec::Reader<'_>) -> Result<Self> {
        match u8::get(r)? {
            0 => Ok(Self::Bootstrap(Wire::get(r)?)),
            1 => Ok(Self::Inventory(Wire::get(r)?)),
            2 => Ok(Self::Membership(Wire::get(r)?)),
            3 => Ok(Self::OwnerReplacement(Wire::get(r)?)),
            _ => Err(Error::Malformed),
        }
    }
}
/// How far time can step back without costing the permits, in seconds.
const MAX_HELD_TIME: u64 = 60;
struct RecordsV1 {
    magic: [u8; 8],
    now: u64,
    permits: BTreeMap<Id, u64>,
}
wire_struct!(RecordsV1 {
    magic,
    now,
    permits
});
struct Records {
    magic: [u8; 8],
    now: u64,
    permits: BTreeMap<Id, u64>,
    pending: BTreeMap<Id, ApprovalIntent>,
    rejected: BTreeSet<Id>,
}
wire_struct!(Records {
    magic,
    now,
    permits,
    pending,
    rejected
});
/// Durable deny-by-default approval policy. A trusted application explicitly records exact
/// intents after its identity/authorization checks. Permits are reusable only for exact retries.
/// Use a separate witnessed Store and namespace; clocks never advance from peer claims.
pub struct StoredApprovals<S: Store> {
    store: S,
}
impl<S: Store> StoredApprovals<S> {
    /// Initialize an empty approval store. No remote operation is implicitly authorized.
    pub fn create(mut store: S) -> Result<Self> {
        if store.load()?.is_some() {
            return Err(Error::State);
        }
        store.commit(
            None,
            Snapshot {
                revision: 1,
                bytes: Zeroizing::new(
                    Records {
                        magic: *b"CoppAp02",
                        now: 0,
                        permits: BTreeMap::new(),
                        pending: BTreeMap::new(),
                        rejected: BTreeSet::new(),
                    }
                    .encode(),
                ),
            },
            &[],
        )?;
        Ok(Self { store })
    }
    /// Reopen the same independently witnessed approval store.
    pub fn open(store: S) -> Result<Self> {
        let s = Self { store };
        s.load()?;
        Ok(s)
    }
    fn load(&self) -> Result<(u64, Records)> {
        let s = self.store.load()?.ok_or(Error::State)?;
        let r = if s.bytes.starts_with(b"CoppAp01") {
            let old = RecordsV1::decode(&s.bytes)?;
            Records {
                magic: *b"CoppAp02",
                now: old.now,
                permits: old.permits,
                pending: BTreeMap::new(),
                rejected: BTreeSet::new(),
            }
        } else {
            Records::decode(&s.bytes)?
        };
        if r.magic != *b"CoppAp02" || r.permits.len() + r.pending.len() + r.rejected.len() > 4096 {
            return Err(Error::Limit);
        }
        Ok((s.revision, r))
    }
    fn save(&mut self, rev: u64, r: Records) -> Result<()> {
        let bytes = Zeroizing::new(r.encode());
        if bytes.len() > crate::codec::MAX_WIRE
            || r.permits.len() + r.pending.len() + r.rejected.len() > 4096
        {
            return Err(Error::Limit);
        }
        self.store.commit(
            Some(rev),
            Snapshot {
                revision: rev.checked_add(1).ok_or(Error::Limit)?,
                bytes,
            },
            &[],
        )
    }
    /// Explicit trusted application decision for an exact intent, expiring exclusively.
    pub fn permit(&mut self, commitment: Id, expires: u64) -> Result<()> {
        let (rev, mut r) = self.load()?;
        if expires <= r.now {
            return Err(Error::Unauthorized);
        }
        if r.permits.len() >= 4096 && !r.permits.contains_key(&commitment) {
            return Err(Error::Limit);
        }
        r.pending.remove(&commitment);
        r.rejected.remove(&commitment);
        r.permits.insert(commitment, expires);
        self.save(rev, r)
    }
    /// Page complete pending intents from a local trusted UI. These contain private roster
    /// identities; expose them only through the application's authenticated local boundary.
    pub fn pending(&self, after: Option<Id>, limit: usize) -> Result<Vec<ApprovalIntent>> {
        if limit == 0 || limit > 64 {
            return Err(Error::Limit);
        }
        Ok(self
            .load()?
            .1
            .pending
            .into_iter()
            .filter(|(id, _)| after.is_none_or(|a| *id > a))
            .take(limit)
            .map(|(_, intent)| intent)
            .collect())
    }
    /// Explicitly reject an exact intent. The durable decision suppresses requeueing; a
    /// later trusted permit can reverse it. Peer retries cannot reverse the decision.
    pub fn reject(&mut self, commitment: Id) -> Result<()> {
        let (rev, mut r) = self.load()?;
        r.pending.remove(&commitment);
        r.permits.remove(&commitment);
        r.rejected.insert(commitment);
        self.save(rev, r)
    }
    /// Revoke an intent without affecting approvals for other operations.
    pub fn revoke(&mut self, commitment: Id) -> Result<()> {
        let (rev, mut r) = self.load()?;
        r.permits.remove(&commitment);
        self.save(rev, r)
    }
    /// Advance trusted local time and remove expired permits. A step back of up to a minute is
    /// ignored. A larger one means that the clock was wrong before, or is wrong now, so it
    /// revokes every permit instead of making one valid for longer. Intents and rejections stay.
    pub fn tick(&mut self, now: u64) -> Result<()> {
        let (rev, mut r) = self.load()?;
        if now < r.now {
            if r.now - now <= MAX_HELD_TIME {
                return Ok(());
            }
            r.permits.clear();
        }
        r.now = now;
        r.permits.retain(|_, e| *e > now);
        self.save(rev, r)
    }
    /// Recover the private approval database for shutdown/restart.
    pub fn into_store(self) -> S {
        self.store
    }
}
impl<S: Store> ApprovalPolicy for StoredApprovals<S> {
    fn authorize(&mut self, d: Approval<'_>) -> Result<()> {
        if let Approval::Membership(request) = &d {
            request.validate_intent()?;
        }
        let (rev, mut r) = self.load()?;
        let id = d.commitment();
        if r.permits.get(&id).is_some_and(|e| *e > r.now) {
            return Ok(());
        }
        if !r.rejected.contains(&id) && !r.pending.contains_key(&id) {
            r.pending.insert(id, ApprovalIntent::capture(&d));
            self.save(rev, r)?;
        }
        Err(Error::Unauthorized)
    }
}

#[cfg(feature = "fuzzing")]
pub(super) fn fuzz_decode(bytes: &[u8]) {
    let _ = Records::decode(bytes);
    let _ = RecordsV1::decode(bytes);
    let _ = ApprovalIntent::decode(bytes);
}
#[cfg(feature = "fuzzing")]
pub(super) fn fuzz_stateful(input: &[u8]) {
    use std::sync::OnceLock;
    static REQUEST: OnceLock<crate::BootstrapRequest> = OnceLock::new();
    let request = REQUEST.get_or_init(|| {
        crate::BootstrapRequest::prepare(
            &mut crate::MemoryKeyStore::default(),
            "synthetic-approval",
        )
        .unwrap()
    });
    let mut policy = StoredApprovals::create(crate::MemoryStore::default()).unwrap();
    let mut now = 0u64;
    let mut permits = BTreeMap::new();
    let mut rejected = BTreeSet::new();
    let mut pending = BTreeSet::new();
    for a in input.chunks_exact(3).take(64) {
        let intent = request.approval([a[1]; 32], u64::from(a[2]) + 1);
        let id = intent.commitment();
        match a[0] % 7 {
            0 => {
                let result = policy.authorize(Approval::Bootstrap(&intent));
                if permits.get(&id).is_some_and(|e| *e > now) {
                    result.unwrap();
                } else {
                    assert!(matches!(result, Err(Error::Unauthorized)));
                    if !rejected.contains(&id) {
                        pending.insert(id);
                    }
                }
            }
            1 => {
                let expires = now + u64::from(a[2]) + 1;
                policy.permit(id, expires).unwrap();
                permits.insert(id, expires);
                pending.remove(&id);
                rejected.remove(&id);
            }
            2 => {
                policy.reject(id).unwrap();
                permits.remove(&id);
                pending.remove(&id);
                rejected.insert(id);
            }
            3 => {
                now += u64::from(a[2] % 3);
                policy.tick(now).unwrap();
                permits.retain(|_, e| *e > now);
            }
            4 => {
                policy = StoredApprovals::open(policy.into_store()).unwrap();
            }
            5 => {
                policy.revoke(id).unwrap();
                permits.remove(&id);
            }
            _ => {
                if now > 0 {
                    policy.tick(now - 1).unwrap();
                }
            }
        }
        assert_eq!(
            policy
                .pending(None, 64)
                .unwrap()
                .into_iter()
                .map(|p| p.commitment())
                .collect::<BTreeSet<_>>(),
            pending
        );
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn a_corrected_clock_revokes_permits_and_allows_new_ones() {
        let mut policy = StoredApprovals::create(crate::MemoryStore::default()).unwrap();
        let time = |policy: &StoredApprovals<_>| policy.load().unwrap().1.now;
        // The clock is far ahead.
        policy.tick(1_000_000).unwrap();
        policy.permit([1; 32], 1_000_120).unwrap();
        policy.reject([2; 32]).unwrap();
        // A small step back neither fails nor extends the permit.
        policy.tick(1_000_000 - 60).unwrap();
        assert_eq!(time(&policy), 1_000_000);
        // The correction ends it, also after a restart.
        policy.tick(1_000).unwrap();
        let mut policy = StoredApprovals::open(policy.into_store()).unwrap();
        assert_eq!(time(&policy), 1_000);
        let records = policy.load().unwrap().1;
        assert!(records.permits.is_empty());
        assert!(records.rejected.contains(&[2; 32]));
        policy.permit([1; 32], 1_120).unwrap();
        policy.tick(1_119).unwrap();
        assert_eq!(policy.load().unwrap().1.permits.len(), 1);
        policy.tick(1_120).unwrap();
        assert!(policy.load().unwrap().1.permits.is_empty());
    }
    #[test]
    fn legacy_permits_migrate_without_implicitly_approving_new_intents() {
        let mut store = crate::MemoryStore::default();
        let old = RecordsV1 {
            magic: *b"CoppAp01",
            now: 2,
            permits: BTreeMap::from([([1; 32], 10)]),
        };
        store
            .commit(
                None,
                Snapshot {
                    revision: 1,
                    bytes: old.encode().into(),
                },
                &[],
            )
            .unwrap();
        let mut policy = StoredApprovals::open(store).unwrap();
        assert!(policy.pending(None, 64).unwrap().is_empty());
        policy.tick(3).unwrap();
        let (_, records) = policy.load().unwrap();
        assert_eq!(records.permits.get(&[1; 32]), Some(&10));
        assert_eq!(
            &policy.store.load().unwrap().unwrap().bytes[..8],
            b"CoppAp02"
        );
    }
}
