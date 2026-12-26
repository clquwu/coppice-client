use crate::shared::{Map as BTreeMap, Set as BTreeSet};
use crate::{
    codec::{args, Wire},
    crypto::{self, Secret},
    model::{Checkpoint, Header, Record, Update},
    Error, Id, Result,
};
use serde::{Deserialize, Serialize};
use zeroize::Zeroize;
#[derive(Clone, Serialize, Deserialize)]
pub(crate) struct Frontier {
    pub nodes: BTreeMap<(u32, u64), Secret>,
    pub height: u32,
    pub era: Id,
    pub role: Vec<u8>,
}
impl Frontier {
    pub fn new(root: Secret, capacity: u64, era: Id, role: &[u8]) -> Self {
        Self {
            nodes: BTreeMap::from([((0, 0), root)]),
            height: capacity.trailing_zeros(),
            era,
            role: role.to_vec(),
        }
    }
    pub fn take(&mut self, slot: u64) -> Result<Secret> {
        if slot >= 1u64.checked_shl(self.height).ok_or(Error::Limit)? {
            return Err(Error::Malformed);
        }
        let mut found = None;
        for depth in (0..=self.height).rev() {
            let index = slot >> (self.height - depth);
            if let Some(s) = self.nodes.remove(&(depth, index)) {
                found = Some((depth, index, s));
                break;
            }
        }
        let (mut depth, mut index, mut secret) = found.ok_or(Error::Replay)?;
        while depth < self.height {
            let mut children = Vec::new();
            for b in 0u8..2 {
                let ctx = args(&[
                    &self.era,
                    &self.role,
                    &depth.to_be_bytes(),
                    &index.to_be_bytes(),
                    &[b],
                ]);
                children.push(crypto::kdf(&secret.0, b"tree child", &ctx, 32));
            }
            let bit = (slot >> (self.height - depth - 1)) & 1;
            let sibling = children.remove((1 - bit) as usize);
            secret = children.remove(0);
            self.nodes.insert((depth + 1, index * 2 + 1 - bit), sibling);
            depth += 1;
            index = index * 2 + bit;
        }
        Ok(secret)
    }
}
/// Most messages of one sender that can be given up at once.
const MAX_SKIP: u64 = 65_536;
#[derive(Clone, Serialize, Deserialize)]
pub(crate) struct Lane {
    pub init: Secret,
    pub chain: Secret,
    pub generation: u64,
    pub next: u64,
    pub update: Id,
    pub skipped: BTreeMap<(u64, u64), (Secret, u64)>,
}
impl Lane {
    pub fn new(leaf: Secret, ctx: &[u8]) -> Self {
        Self {
            init: crypto::kdf(&leaf.0, b"lane init", ctx, 32),
            chain: crypto::kdf(&leaf.0, b"message chain", ctx, 32),
            generation: 0,
            next: 0,
            update: [0; 32],
            skipped: BTreeMap::new(),
        }
    }
    pub fn step(&mut self, ctx: &[u8]) -> Result<(u64, Secret)> {
        let c = self.next;
        self.next = c.checked_add(1).ok_or(Error::Limit)?;
        let scope = args(&[ctx, &self.generation.to_be_bytes(), &c.to_be_bytes()]);
        let key = crypto::kdf(&self.chain.0, b"message key", &scope, 44);
        self.chain = crypto::kdf(&self.chain.0, b"chain step", &scope, 32);
        Ok((c, key))
    }
    pub fn receive_key(
        &mut self,
        header: &Header,
        ctx: &[u8],
        now: u64,
        limit: usize,
    ) -> Result<Secret> {
        self.skipped
            .retain(|_, (_, time)| now.saturating_sub(*time) < 1800);
        if let Some((key, _)) = self.skipped.remove(&(header.generation, header.counter)) {
            return Ok(key);
        }
        if header.generation != self.generation || header.update != self.update {
            return Err(Error::Missing(header.update));
        }
        if header.counter < self.next {
            return Err(Error::Replay);
        }
        if header.counter == u64::MAX {
            return Err(Error::Malformed);
        }
        let gap = header.counter - self.next;
        if gap > limit as u64 || self.skipped.len() + gap as usize > limit {
            return Err(Error::Limit);
        }
        while self.next < header.counter {
            let (c, k) = self.step(ctx)?;
            self.skipped.insert((self.generation, c), (k, now));
        }
        Ok(self.step(ctx)?.1)
    }
    /// Move past everything before `counter` that never arrived. Unlike `receive_key`, this keeps
    /// only the keys of the newest `keep` missing messages, and gives up on older ones.
    pub fn skip_to(&mut self, counter: u64, ctx: &[u8], now: u64, keep: usize) -> Result<()> {
        // Another member can name any counter, so the work needs a bound.
        if counter.saturating_sub(self.next) > MAX_SKIP {
            return Err(Error::Malformed);
        }
        while self.next < counter {
            let (c, k) = self.step(ctx)?;
            if counter - c <= keep as u64 {
                self.skipped.insert((self.generation, c), (k, now));
            }
        }
        while self.skipped.len() > keep {
            self.skipped.pop_first();
        }
        Ok(())
    }
}
#[derive(Clone, Serialize, Deserialize)]
pub(crate) struct Contribution {
    pub frontier: Frontier,
    pub metadata: Secret,
    pub used: BTreeSet<Id>,
}
#[derive(Clone, Serialize, Deserialize)]
pub(crate) struct Session {
    pub checkpoint: Checkpoint,
    pub directory: Secret,
    pub proofs: BTreeMap<Id, crate::directory::CredentialProof>,
    pub certificate: Vec<u8>,
    pub metadata: Secret,
    pub header_key: Id,
    pub delivery: Secret,
    pub frontier: Frontier,
    pub lanes: BTreeMap<Id, Lane>,
    pub contributions: BTreeMap<Id, Contribution>,
    pub updates: BTreeMap<Id, Update>,
    pub event_heads: BTreeMap<Id, (u64, Id)>,
}
impl Session {
    pub fn context(&self, sender: &Id) -> Vec<u8> {
        args(&[
            &self.checkpoint.group,
            &self.checkpoint.id(),
            sender,
            b"application",
        ])
    }
    fn metadata_key(&self, id: &Id) -> Result<&Secret> {
        if *id == self.checkpoint.id() {
            return Ok(&self.metadata);
        }
        let contribution = self.contributions.get(id).ok_or(Error::Missing(*id))?;
        Ok(&contribution.metadata)
    }
    /// The header of a message. Any member can write one, so it proves nothing about its sender.
    pub fn open_header(&self, r: &Record) -> Result<Header> {
        if self.checkpoint.id() != r.era {
            return Err(Error::NeedsSync);
        }
        if r.metadata != r.key {
            return Err(Error::Crypto);
        }
        let digest = crypto::hash(b"body ciphertext", &[&r.second]);
        let header_ad = args(&[&r.public(), &digest]);
        let plain = crypto::open_derived(
            self.metadata_key(&r.key)?,
            b"sender envelope",
            &header_ad,
            &r.first,
        )?;
        Header::decode(&plain.0)
    }
    /// A sender update whose signature `apply_update` still has to check.
    pub fn open_update(&self, r: &Record) -> Result<Update> {
        if self.checkpoint.id() != r.era {
            return Err(Error::NeedsSync);
        }
        let plain = crypto::open_derived(
            self.metadata_key(&r.metadata)?,
            b"control envelope",
            &r.public(),
            &r.first,
        )?;
        let update = Update::decode(&plain.0)?;
        if update.id() != r.key {
            return Err(Error::Crypto);
        }
        Ok(update)
    }
    pub fn credential(&self, sender: &Id) -> Result<&crate::model::Credential> {
        self.checkpoint
            .roster
            .iter()
            .find(|c| &c.id == sender)
            .ok_or(Error::Missing(crate::directory::credential_selector(
                &self.directory.0,
                &self.checkpoint.id(),
                sender,
            )))
    }
    pub fn cache_credential(&mut self, proof: crate::directory::CredentialProof) -> Result<()> {
        proof.verify_checkpoint(&self.checkpoint)?;
        if let Some(old) = self
            .checkpoint
            .roster
            .iter()
            .find(|c| c.id == proof.credential.id)
        {
            if old.encode() != proof.credential.encode() {
                return Err(Error::Conflict);
            }
        } else {
            self.checkpoint.roster.push(proof.credential.clone());
            self.checkpoint.roster.sort_by_key(|c| c.id);
        }
        self.proofs.insert(proof.credential.id, proof);
        Ok(())
    }
    pub fn slot(&self, sender: &Id) -> Result<u64> {
        Ok(self.credential(sender)?.slot)
    }
    pub fn lane(&mut self, sender: Id) -> Result<&mut Lane> {
        if !self.lanes.contains_key(&sender) {
            let leaf = self.frontier.take(self.slot(&sender)?)?;
            let lane = Lane::new(leaf, &self.context(&sender));
            self.lanes.insert(sender, lane);
        }
        Ok(self.lanes.get_mut(&sender).unwrap())
    }
    pub fn apply_update(&mut self, u: &Update, now: u64, limit: usize) -> Result<()> {
        if self.updates.contains_key(&u.id()) {
            return Ok(());
        }
        let member = self.credential(&u.sender)?;
        if u.era != self.checkpoint.id()
            || u.empty > 1
            || u.contributions.is_empty()
            || !crate::model::sorted(&u.contributions)
        {
            return Err(Error::Malformed);
        }
        crypto::verify(
            &member.pk,
            &self.checkpoint.group,
            b"sender update",
            &u.body(),
            &u.signature,
        )?;
        let ctx = self.context(&u.sender);
        let slot = self.slot(&u.sender)?;
        let lane = self.lane(u.sender)?;
        if u.generation != lane.generation.checked_add(1).ok_or(Error::Limit)?
            || u.predecessor != lane.update
        {
            if u.generation <= lane.generation {
                return Err(Error::Conflict);
            }
            return Err(Error::Missing(u.predecessor));
        }
        if u.empty == 1 {
            if lane.next != 0 || u.final_counter != 0 {
                return Err(Error::Conflict);
            }
        } else {
            // Waiting for more messages can't make either of these valid.
            let end = u.final_counter.checked_add(1).ok_or(Error::Malformed)?;
            if end < lane.next {
                return Err(Error::Conflict);
            }
            if end - lane.next > limit as u64
                || lane.skipped.len() + (end - lane.next) as usize > limit
            {
                return Err(Error::Limit);
            }
            while lane.next < end {
                let (c, k) = lane.step(&ctx)?;
                lane.skipped.insert((lane.generation, c), (k, now));
            }
        }
        let mut inputs = zeroize::Zeroizing::new(Vec::new());
        for id in &u.contributions {
            let event = self.contributions.get_mut(id).ok_or(Error::Missing(*id))?;
            if !event.used.insert(u.sender) {
                return Err(Error::Replay);
            }
            let leaf = event.frontier.take(slot)?;
            id.put(&mut inputs);
            leaf.put(&mut inputs);
        }
        let mut mix = crypto::hash(b"entropy mix", &[&inputs]);
        let lane = self.lanes.get_mut(&u.sender).unwrap();
        let combined = zeroize::Zeroizing::new(args(&[&lane.init.0, &mix]));
        mix.zeroize();
        let root = crypto::kdf(&combined, b"lane update", &u.body(), 32);
        let next = args(&[&ctx, &u.generation.to_be_bytes()]);
        lane.init = crypto::kdf(&root.0, b"lane init", &next, 32);
        lane.chain = crypto::kdf(&root.0, b"message chain", &next, 32);
        lane.generation = u.generation;
        lane.next = 0;
        lane.update = u.id();
        self.updates.insert(u.id(), u.clone());
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn puncturing_removes_every_ancestor_of_the_consumed_leaf() {
        let root = Secret(vec![7; 32]);
        let mut frontier = Frontier::new(root, 16, [1; 32], b"test");
        for slot in [3u64, 9, 0, 15, 4, 6, 1, 2, 5, 7, 8, 10, 11, 12, 13, 14] {
            frontier.take(slot).unwrap();
            assert!(matches!(frontier.take(slot), Err(Error::Replay)));
            for (depth, index) in frontier.nodes.keys() {
                assert_ne!(slot >> (frontier.height - depth), *index);
            }
        }
        assert!(frontier.nodes.is_empty());
    }
    #[test]
    fn skipped_key_bounds_and_expiry_do_not_reconstruct_a_consumed_key() {
        let mut lane = Lane::new(Secret(vec![4; 32]), b"ctx");
        let h = Header {
            sender: [1; 32],
            update: [0; 32],
            generation: 0,
            counter: 3,
        };
        assert!(matches!(
            lane.receive_key(&h, b"ctx", 0, 2),
            Err(Error::Limit)
        ));
        assert_eq!(lane.next, 0);
        lane.receive_key(&h, b"ctx", 0, 3).unwrap();
        assert_eq!(lane.skipped.len(), 3);
        assert!(matches!(
            lane.receive_key(&h, b"ctx", 1, 3),
            Err(Error::Replay)
        ));
        let old = Header { counter: 0, ..h };
        assert!(matches!(
            lane.receive_key(&old, b"ctx", 1800, 3),
            Err(Error::Replay)
        ));
        assert!(lane.skipped.is_empty());
    }
    #[test]
    fn consuming_one_entropy_leaf_preserves_only_other_lanes() {
        let mut frontier = Frontier::new(Secret(vec![9; 32]), 4, [1; 32], b"entropy");
        let consumed = frontier.take(0).unwrap();
        let later = frontier.clone();
        assert!(later
            .nodes
            .keys()
            .all(|(d, i)| 0 >> (later.height - d) != *i));
        assert_ne!(frontier.take(1).unwrap().0, consumed.0);
        assert_ne!(frontier.take(2).unwrap().0, consumed.0);
        assert!(matches!(frontier.take(0), Err(Error::Replay)));
    }
}
