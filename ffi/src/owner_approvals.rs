//! Independently witnessed exact-intent approvals for a native owner worker.
use crate::{
    owner::{decision, ApprovalMode},
    storage::{validate_location, Lease, SharedKeys},
    wire::{Identifier, Reply, MAX_INPUT},
};
use coppice_client::{
    Approval, ApprovalPolicy, Error, Id, KeyStore, KeyStoreWitness, Result, SqliteStore,
    StoredApprovals,
};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::path::{Path, PathBuf};
use zeroize::Zeroizing;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Metadata {
    version: u32,
    group: Identifier,
}

pub struct Journal<K: KeyStore> {
    policy: StoredApprovals<SqliteStore<KeyStoreWitness<SharedKeys<K>>>>,
    keys: SharedKeys<K>,
    name: String,
    group: Id,
    _lease: Lease,
    clock: fn() -> Result<u64>,
}
impl<K: KeyStore> Journal<K> {
    pub fn location(path: &Path, namespace: &str) -> Result<(PathBuf, String)> {
        let mut name = path.file_name().ok_or(Error::Malformed)?.to_os_string();
        name.push(".approvals.sqlite");
        let path = path.with_file_name(name);
        let namespace = format!("{namespace}.approvals");
        validate_location(&namespace, &path)?;
        Ok((path, namespace))
    }
    pub fn open(
        path: &Path,
        namespace: &str,
        mut keys: SharedKeys<K>,
        group: Id,
        create: bool,
    ) -> Result<Self> {
        let (path, namespace) = Self::location(path, namespace)?;
        let lease = Lease::acquire(&path)?;
        let name = format!("{namespace}/approvals-v1");
        let prior = keys.read(&name)?;
        if create {
            if prior.is_some() || crate::platform::try_exists(&path).map_err(|_| Error::State)? {
                return Err(Error::Conflict);
            }
            let bytes = Zeroizing::new(
                serde_json::to_vec(&Metadata {
                    version: 1,
                    group: Identifier(group),
                })
                .map_err(|_| Error::State)?,
            );
            if !keys.compare_exchange(&name, None, &bytes)? {
                return Err(Error::Conflict);
            }
        } else {
            if !crate::platform::is_file(&path) {
                return Err(Error::Unauthorized);
            }
            Self::metadata(&prior.ok_or(Error::Unauthorized)?.secret, group)?;
        }
        let store = SqliteStore::open_with_key_store(&path, keys.clone(), &namespace)?;
        let policy = if create {
            StoredApprovals::create(store)?
        } else {
            StoredApprovals::open(store)?
        };
        let result = Self {
            policy,
            keys,
            name,
            group,
            _lease: lease,
            clock: trusted_now,
        };
        result.check()?;
        Ok(result)
    }
    fn metadata(bytes: &[u8], group: Id) -> Result<()> {
        let value: Metadata = serde_json::from_slice(bytes).map_err(|_| Error::State)?;
        if value.version != 1 || value.group.0 != group {
            return Err(Error::Unauthorized);
        }
        Ok(())
    }
    pub fn check(&self) -> Result<()> {
        Self::metadata(
            &self
                .keys
                .read(&self.name)?
                .ok_or(Error::Unauthorized)?
                .secret,
            self.group,
        )
    }
    pub fn authorize(&mut self, approval: Approval<'_>) -> Result<()> {
        self.check()?;
        self.policy.tick((self.clock)()?)?;
        self.policy.authorize(approval)
    }
    /// Cursor pagination is local and bounded; newly queued earlier IDs require
    /// restarting the scan. Pending intents carry no automatic permission.
    pub fn pending(&self, after: Option<Id>, limit: usize) -> Result<Reply> {
        self.check()?;
        if limit == 0 || limit > 16 {
            return Err(Error::Limit);
        }
        let pending = self.policy.pending(after, limit + 1)?;
        let mut rows = Vec::new();
        let mut bytes = 0usize;
        let mut last = None;
        let mut more = false;
        for intent in pending {
            let mut item = decision(self.group, &intent.as_approval(), ApprovalMode::Journal)?;
            // Canonical proposal bytes omit the reconstructed directory-layout
            // hint. The independently witnessed intent preserves that decision.
            if let coppice_client::ApprovalIntent::Membership(ref membership) = intent {
                item.0["compaction"] = json!(membership.is_directory_compaction());
            }
            let size = item.encode()?.len();
            if rows.len() == limit || bytes + size > MAX_INPUT - 1024 {
                more = true;
                break;
            }
            bytes += size;
            last = Some(Identifier(intent.commitment()));
            rows.push(item.0.take());
        }
        if more && rows.is_empty() {
            return Err(Error::Limit);
        }
        Ok(Reply(
            json!({"intents":rows,"next":if more {last} else {None}}),
        ))
    }
    /// Inspect the typed, witnessed intents without sending private proposals
    /// across the ABI. A queued intent never grants permission by itself.
    pub fn find_pending(
        &self,
        mut matches: impl FnMut(&coppice_client::ApprovalIntent) -> Result<bool>,
    ) -> Result<Option<Id>> {
        self.check()?;
        let mut after = None;
        loop {
            let rows = self.policy.pending(after, 16)?;
            for row in &rows {
                if matches(row)? {
                    return Ok(Some(row.commitment()));
                }
                after = Some(row.commitment());
            }
            if rows.len() < 16 {
                return Ok(None);
            }
        }
    }
    /// Trusted local clock and independent consent only. Calling code must verify
    /// identity, the complete intent and product policy before selecting allow.
    pub fn decide(
        &mut self,
        id: Id,
        allow: bool,
        expires: Option<u64>,
        pending_only: bool,
    ) -> Result<Reply> {
        self.check()?;
        let now = (self.clock)()?;
        if id == [0; 32]
            || (allow && expires.is_none_or(|n| n <= now || n > 9_007_199_254_740_991))
            || (!allow && expires.is_some())
        {
            return Err(Error::Malformed);
        }
        if pending_only {
            // Check on the same serialized worker as authorize/reject, immediately
            // before committing the decision for this exact captured intent.
            let mut before = id;
            for byte in before.iter_mut().rev() {
                let (next, borrow) = byte.overflowing_sub(1);
                *byte = next;
                if !borrow {
                    break;
                }
            }
            if self
                .policy
                .pending(Some(before), 1)?
                .first()
                .is_none_or(|v| v.commitment() != id)
            {
                return Err(Error::Conflict);
            }
        }
        self.policy.tick(now)?;
        if allow {
            self.policy.permit(id, expires.ok_or(Error::Malformed)?)?;
        } else {
            self.policy.reject(id)?;
        }
        Ok(Reply(json!({"approval_id":Identifier(id),"allowed":allow})))
    }
    pub fn revoke(&mut self, id: Id) -> Result<Reply> {
        self.check()?;
        let now = (self.clock)()?;
        if id == [0; 32] {
            return Err(Error::Malformed);
        }
        self.policy.tick(now)?;
        self.policy.revoke(id)?;
        Ok(Reply(json!({"approval_id":Identifier(id),"allowed":false})))
    }
    pub fn tick(&mut self) -> Result<Reply> {
        self.check()?;
        let now = (self.clock)()?;
        self.policy.tick(now)?;
        Ok(Reply(json!({"now":now})))
    }
}

/// Host wall clock, never a timestamp supplied by a peer or command. StoredApprovals
/// keeps the last one, so that a rewind can't make a permit valid for longer.
fn trusted_now() -> Result<u64> {
    let now = crate::platform::since_epoch()?.as_secs();
    if now > 9_007_199_254_740_991 {
        return Err(Error::Limit);
    }
    Ok(now)
}

#[cfg(test)]
mod tests {
    use super::*;
    use coppice_client::{BootstrapRequest, MemoryKeyStore};

    fn directory() -> tempfile::TempDir {
        let dir = tempfile::tempdir().unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        dir
    }

    #[test]
    fn journal_exact_intents_expire_from_local_clock_and_clock_rewind_survives_restart() {
        let dir = directory();
        let path = dir.path().canonicalize().unwrap().join("owner.sqlite");
        let keys = SharedKeys::new(MemoryKeyStore::default());
        let group = [3; 32];
        let request =
            BootstrapRequest::prepare(&mut MemoryKeyStore::default(), "recipient").unwrap();
        let intent = request.approval(group, 500);
        let id = Approval::Bootstrap(&intent).commitment();
        let other = request.approval(group, 501);
        let mut journal = Journal::open(&path, "owner", keys.clone(), group, true).unwrap();
        journal.clock = || Ok(100);
        assert!(matches!(
            journal.authorize(Approval::Bootstrap(&intent)),
            Err(Error::Unauthorized)
        ));
        let pending = journal.pending(None, 1).unwrap();
        assert_eq!(
            pending.0["intents"][0]["approval_id"],
            json!(Identifier(id))
        );
        assert_eq!(pending.0["intents"][0]["expires"], 500);
        assert!(journal.decide(id, true, Some(100), true).is_err());
        journal.decide(id, true, Some(101), true).unwrap();
        journal.authorize(Approval::Bootstrap(&intent)).unwrap();
        assert!(journal.authorize(Approval::Bootstrap(&other)).is_err());
        drop(journal);
        let mut journal = Journal::open(&path, "owner", keys.clone(), group, false).unwrap();
        journal.clock = || Ok(100);
        journal.authorize(Approval::Bootstrap(&intent)).unwrap();
        // No tick command is needed: authorization observes the trusted clock.
        journal.clock = || Ok(101);
        assert!(matches!(
            journal.authorize(Approval::Bootstrap(&intent)),
            Err(Error::Unauthorized)
        ));
        let page = journal.pending(None, 1).unwrap();
        let cursor: Identifier = serde_json::from_value(page.0["next"].clone()).unwrap();
        let next = journal.pending(Some(cursor.0), 1).unwrap();
        assert_ne!(
            page.0["intents"][0]["approval_id"],
            next.0["intents"][0]["approval_id"]
        );
        assert!(next.0["next"].is_null());
        journal.decide(id, false, None, true).unwrap();
        assert!(journal.authorize(Approval::Bootstrap(&intent)).is_err());
        assert_eq!(
            journal.pending(None, 16).unwrap().0["intents"]
                .as_array()
                .unwrap()
                .len(),
            1
        );
        drop(journal);
        let mut journal = Journal::open(&path, "owner", keys, group, false).unwrap();
        journal.clock = || Ok(100);
        assert!(matches!(
            journal.authorize(Approval::Bootstrap(&intent)),
            Err(Error::Unauthorized)
        ));
        // The permit would be over already.
        assert!(journal.decide(id, true, Some(101), false).is_err());
        journal.decide(id, true, Some(102), false).unwrap();
        journal.authorize(Approval::Bootstrap(&intent)).unwrap();
        // A corrected clock revokes it, and allows new decisions.
        journal.clock = || Ok(30);
        assert!(journal.authorize(Approval::Bootstrap(&intent)).is_err());
        journal.decide(id, true, Some(102), false).unwrap();
        journal.authorize(Approval::Bootstrap(&intent)).unwrap();
        journal.revoke(id).unwrap();
        assert!(journal.authorize(Approval::Bootstrap(&intent)).is_err());
    }

    #[test]
    fn journal_rollback_and_missing_or_foreign_marker_fail_closed() {
        let dir = directory();
        let path = dir.path().canonicalize().unwrap().join("owner.sqlite");
        let mut keys = SharedKeys::new(MemoryKeyStore::default());
        let group = [3; 32];
        let request =
            BootstrapRequest::prepare(&mut MemoryKeyStore::default(), "recipient").unwrap();
        let intent = request.approval(group, 500);
        let mut journal = Journal::open(&path, "owner", keys.clone(), group, true).unwrap();
        journal.clock = || Ok(100);
        assert!(journal.authorize(Approval::Bootstrap(&intent)).is_err());
        drop(journal);
        let (db, _) = Journal::<MemoryKeyStore>::location(&path, "owner").unwrap();
        let stale = std::fs::read(&db).unwrap();
        let mut journal = Journal::open(&path, "owner", keys.clone(), group, false).unwrap();
        journal.clock = || Ok(100);
        journal
            .decide(
                Approval::Bootstrap(&intent).commitment(),
                true,
                Some(200),
                true,
            )
            .unwrap();
        drop(journal);
        let current = std::fs::read(&db).unwrap();
        std::fs::write(&db, stale).unwrap();
        assert!(Journal::open(&path, "owner", keys.clone(), group, false).is_err());
        std::fs::write(&db, current).unwrap();
        assert!(Journal::open(&path, "owner", keys.clone(), [4; 32], false).is_err());
        let mut journal = Journal::open(&path, "owner", keys.clone(), group, false).unwrap();
        journal.clock = || Ok(100);
        let name = "owner.approvals/approvals-v1";
        let marker = keys.read(name).unwrap().unwrap();
        keys.delete(name, marker.version).unwrap();
        assert!(journal.pending(None, 16).is_err());
        assert!(journal.authorize(Approval::Bootstrap(&intent)).is_err());
        assert!(journal
            .decide(
                Approval::Bootstrap(&intent).commitment(),
                true,
                Some(200),
                true
            )
            .is_err());
        assert!(journal
            .revoke(Approval::Bootstrap(&intent).commitment())
            .is_err());
        assert!(journal.tick().is_err());
        drop(journal);
        assert!(Journal::open(&path, "owner", keys.clone(), group, false).is_err());
        assert!(Journal::open(&path, "owner", keys, group, true).is_err());
    }
}
