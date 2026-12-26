use super::*;
use crate::DeliveryItem;
use rusqlite::{params, Connection, OptionalExtension, TransactionBehavior};
use std::{
    fs::{File, OpenOptions},
    path::{Path, PathBuf},
};
// Two selective index probes. A LEFT JOIN plus an OR here causes a group-wide
// objects × indexes scan for every enrollment/object fetch as inventories grow.
const WAKE_RETENTION_SECONDS: u64 = 86400;
/// Tombstones kept before the longest-retired ones are forgotten.
const MAX_TOMBSTONES: u64 = 1_000_000;
const CLOCK: &str = "SELECT stamp FROM replica_clock WHERE singleton=1";
/// Oldest first: whoever sees a selector can only add claims to it afterwards.
const LOOKUP_IDS: &str = "SELECT id,accepted,rowid FROM replica_objects WHERE grp=?1 AND id=?2 UNION SELECT o.id,o.accepted,o.rowid FROM replica_indexes i JOIN replica_objects o ON o.id=i.id WHERE i.grp=?1 AND i.selector=?2 AND o.grp=?1 ORDER BY 2,3";
fn storage(e: impl std::fmt::Display) -> Error {
    Error::Storage(e.to_string())
}
fn number(n: u64) -> Result<i64> {
    n.try_into().map_err(|_| Error::Limit)
}
fn id(bytes: Vec<u8>) -> Result<Id> {
    bytes.as_slice().try_into().map_err(|_| Error::Malformed)
}
fn unsigned(row: &rusqlite::Row<'_>, index: usize) -> rusqlite::Result<u64> {
    let value: i64 = row.get(index)?;
    value
        .try_into()
        .map_err(|_| rusqlite::Error::IntegralValueOutOfRange(index, value))
}

fn write_wake(tx: &rusqlite::Transaction<'_>, scope: Id, now: u64) -> Result<()> {
    tx.execute(
        "DELETE FROM replica_wakes WHERE scope IN
         (SELECT scope FROM replica_wakes WHERE stamp<?1 ORDER BY stamp LIMIT 64)",
        [number(now.saturating_sub(WAKE_RETENTION_SECONDS))?],
    )
    .map_err(storage)?;
    let sequence: i64 = tx
        .query_row(
            "UPDATE replica_wake_sequence SET sequence=sequence+1 WHERE singleton=1 RETURNING sequence",
            [],
            |r| r.get(0),
        )
        .map_err(storage)?;
    tx.execute(
        "INSERT INTO replica_wakes(scope,sequence,stamp) VALUES(?1,?2,?3)
         ON CONFLICT(scope) DO UPDATE SET sequence=excluded.sequence,stamp=excluded.stamp",
        params![scope.as_slice(), sequence, number(now)?],
    )
    .map_err(storage)?;
    Ok(())
}
/// Indexed persistent ciphertext replica. Inserts update object, lookup, mailbox and gossip
/// outbox tables in one SQLite transaction; no whole-service snapshot is rewritten.
/// Server storage has no message/archive/live keys and needs no endpoint rollback witness.
pub struct SqliteReplicaStore {
    db: Connection,
    _lock: Option<File>,
    tombstone_limit: u64,
}
impl SqliteReplicaStore {
    /// Open a single-writer server database with durable indexes, tombstones and stream ID.
    pub fn open(path: impl AsRef<Path>) -> Result<Self> {
        let path = path.as_ref();
        let mut lock_name = path.as_os_str().to_os_string();
        lock_name.push(".replica-lock");
        let mut options = OpenOptions::new();
        options.create(true).truncate(false).read(true).write(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let lock = options.open(PathBuf::from(lock_name)).map_err(storage)?;
        crate::storage::try_lock_file(&lock)?;
        let db = Connection::open(path).map_err(storage)?;
        db.execute_batch("PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL;
        CREATE TABLE IF NOT EXISTS replica_meta(name TEXT PRIMARY KEY,value BLOB NOT NULL);
        CREATE TABLE IF NOT EXISTS replica_groups(id BLOB PRIMARY KEY,cap BLOB UNIQUE NOT NULL,body BLOB NOT NULL);
        CREATE TABLE IF NOT EXISTS replica_owner_edges(grp BLOB NOT NULL,previous BLOB NOT NULL,next BLOB NOT NULL,body BLOB NOT NULL,PRIMARY KEY(grp,previous));
        CREATE TABLE IF NOT EXISTS replica_heads(id BLOB PRIMARY KEY,body BLOB NOT NULL);
        CREATE TABLE IF NOT EXISTS replica_objects(id BLOB PRIMARY KEY,grp BLOB NOT NULL,cipher BLOB NOT NULL,body BLOB NOT NULL,accepted INTEGER NOT NULL);
        CREATE INDEX IF NOT EXISTS replica_object_group ON replica_objects(grp,id);
        CREATE TABLE IF NOT EXISTS replica_indexes(grp BLOB NOT NULL,selector BLOB NOT NULL,id BLOB NOT NULL,PRIMARY KEY(grp,selector,id));
        CREATE TABLE IF NOT EXISTS replica_mail(sequence INTEGER PRIMARY KEY AUTOINCREMENT,grp BLOB NOT NULL,mailbox BLOB NOT NULL,id BLOB NOT NULL,UNIQUE(grp,mailbox,id));
        CREATE INDEX IF NOT EXISTS replica_mail_lookup ON replica_mail(grp,mailbox,sequence);
        CREATE INDEX IF NOT EXISTS replica_mail_object ON replica_mail(id);
        CREATE TABLE IF NOT EXISTS replica_wakes(scope BLOB PRIMARY KEY,sequence INTEGER NOT NULL,stamp INTEGER NOT NULL);
        CREATE INDEX IF NOT EXISTS replica_wake_expiry ON replica_wakes(stamp);
        CREATE TABLE IF NOT EXISTS replica_wake_sequence(singleton INTEGER PRIMARY KEY CHECK(singleton=1),sequence INTEGER NOT NULL);
        INSERT OR IGNORE INTO replica_wake_sequence VALUES(1,0);
        CREATE TABLE IF NOT EXISTS replica_gossip(id BLOB PRIMARY KEY);
        CREATE TABLE IF NOT EXISTS replica_tombstones(id BLOB PRIMARY KEY,retired_at INTEGER NOT NULL DEFAULT 0);
        CREATE TABLE IF NOT EXISTS replica_clock(singleton INTEGER PRIMARY KEY CHECK(singleton=1),stamp INTEGER NOT NULL);
        INSERT OR IGNORE INTO replica_clock VALUES(1,0);
        CREATE TABLE IF NOT EXISTS replica_usage(singleton INTEGER PRIMARY KEY CHECK(singleton=1),objects INTEGER NOT NULL,bytes INTEGER NOT NULL);
        CREATE TRIGGER IF NOT EXISTS replica_usage_insert AFTER INSERT ON replica_objects BEGIN
          UPDATE replica_usage SET objects=objects+1,bytes=bytes+length(NEW.body) WHERE singleton=1; END;
        CREATE TRIGGER IF NOT EXISTS replica_usage_delete AFTER DELETE ON replica_objects BEGIN
          UPDATE replica_usage SET objects=objects-1,bytes=bytes-length(OLD.body) WHERE singleton=1; END;").map_err(storage)?;
        let counted: bool = db
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM replica_usage WHERE singleton=1)",
                [],
                |r| r.get(0),
            )
            .map_err(storage)?;
        if !counted {
            db.execute("INSERT INTO replica_usage SELECT 1,count(*),COALESCE(sum(length(body)),0) FROM replica_objects",[]).map_err(storage)?;
        }
        db.execute_batch("CREATE INDEX IF NOT EXISTS replica_cipher_variants ON replica_objects(grp,cipher);
        CREATE TABLE IF NOT EXISTS replica_group_usage(grp BLOB PRIMARY KEY,objects INTEGER NOT NULL,bytes INTEGER NOT NULL);
        INSERT OR IGNORE INTO replica_group_usage SELECT grp,count(*),sum(length(body)) FROM replica_objects GROUP BY grp;
        CREATE TRIGGER IF NOT EXISTS replica_group_usage_insert AFTER INSERT ON replica_objects BEGIN
          INSERT INTO replica_group_usage VALUES(NEW.grp,1,length(NEW.body)) ON CONFLICT(grp) DO UPDATE SET objects=objects+1,bytes=bytes+length(NEW.body); END;
        CREATE TRIGGER IF NOT EXISTS replica_group_usage_delete AFTER DELETE ON replica_objects BEGIN
          UPDATE replica_group_usage SET objects=objects-1,bytes=bytes-length(OLD.body) WHERE grp=OLD.grp; END;").map_err(storage)?;
        let stream: Id = crypto::random();
        let has_retired_at = {
            let mut stmt = db
                .prepare("PRAGMA table_info(replica_tombstones)")
                .map_err(storage)?;
            let mut rows = stmt.query([]).map_err(storage)?;
            let mut found = false;
            while let Some(r) = rows.next().map_err(storage)? {
                if r.get::<_, String>(1).map_err(storage)? == "retired_at" {
                    found = true;
                    break;
                }
            }
            found
        };
        if !has_retired_at {
            db.execute(
                "ALTER TABLE replica_tombstones ADD COLUMN retired_at INTEGER NOT NULL DEFAULT 0",
                [],
            )
            .map_err(storage)?;
        }
        db.execute(
            "CREATE INDEX IF NOT EXISTS replica_tombstones_age ON replica_tombstones(retired_at)",
            [],
        )
        .map_err(storage)?;
        db.execute(
            "INSERT OR IGNORE INTO replica_meta(name,value) VALUES('stream',?1)",
            [stream.as_slice()],
        )
        .map_err(storage)?;
        Ok(Self {
            db,
            _lock: Some(lock),
            tombstone_limit: MAX_TOMBSTONES,
        })
    }
    /// Resume from a stable, independently provisioned service pin after owner changes.
    /// A newer persisted anchor is accepted only by replaying retained predecessor-signed
    /// edges from that exact pin. Missing ancestry or conflicting access metadata fails closed.
    pub fn configure_from_pin(&mut self, pin: &DeliveryConfig) -> Result<()> {
        let Some(current) = self.group(pin.group)? else {
            return self.configure(pin);
        };
        if current.control_capability != pin.control_capability {
            return Err(Error::Conflict);
        }
        if crate::authority::rotation::extends(&pin.authority_key, &current.authority_key) {
            return self.configure(pin);
        }
        let mut anchor = pin.authority_key.clone();
        let mut seen = std::collections::BTreeSet::new();
        let mut bytes = 0usize;
        while anchor != current.authority_key {
            let at = crate::authority::rotation::current_anchor_id(&anchor);
            if !seen.insert(at) {
                return Err(Error::Conflict);
            }
            let page = self.owner_update_page(pin.group, at, 1)?;
            let edge = page.updates.first().ok_or(Error::Conflict)?;
            bytes = bytes.checked_add(edge.len()).ok_or(Error::Limit)?;
            if bytes > 64 * 1024 * 1024 {
                return Err(Error::Limit);
            }
            anchor = crate::OwnerTransition::from_bytes(edge)?.next_anchor(&anchor)?;
        }
        Ok(())
    }
    /// Open a read-only connection beside the writer for serving inventory/chunk requests.
    /// This avoids network repair blocking reciprocal requests. SQLite rejects mutations;
    /// initialize the database with `open` first. It does not acquire the writer lock.
    pub fn open_read_only(path: impl AsRef<Path>) -> Result<Self> {
        let db = Connection::open_with_flags(
            path,
            rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )
        .map_err(storage)?;
        db.busy_timeout(std::time::Duration::from_secs(2))
            .map_err(storage)?;
        Ok(Self {
            db,
            _lock: None,
            tombstone_limit: MAX_TOMBSTONES,
        })
    }
    /// Change arrival-stream identity after restoring/cloning a server backup. Clients rescan
    /// safely using their retained endpoint replay markers instead of carrying stale offsets.
    pub fn rotate_stream(&mut self) -> Result<Id> {
        let stream: Id = crypto::random();
        self.db
            .execute(
                "UPDATE replica_meta SET value=?1 WHERE name='stream'",
                [stream.as_slice()],
            )
            .map_err(storage)?;
        Ok(stream)
    }
    /// Current canonical object count/bytes, excluding SQL indexes and tombstones.
    pub fn usage(&self) -> Result<(u64, u64)> {
        self.db
            .query_row(
                "SELECT objects,bytes FROM replica_usage WHERE singleton=1",
                [],
                |r| Ok((unsigned(r, 0)?, unsigned(r, 1)?)),
            )
            .map_err(storage)
    }

    /// Read wake cursors for a bounded batch of opaque scopes in a single snapshot.
    /// Order matches the request. An absent or expired scope has no cursor.
    pub fn wake_cursors(&self, scopes: &[Id]) -> Result<(Id, Vec<Option<u64>>)> {
        if scopes.is_empty() || scopes.len() > 256 {
            return Err(Error::Limit);
        }
        let tx = self.db.unchecked_transaction().map_err(storage)?;
        let stream = id(tx
            .query_row(
                "SELECT value FROM replica_meta WHERE name='stream'",
                [],
                |r| r.get(0),
            )
            .map_err(storage)?)?;
        let cutoff = tx
            .query_row(CLOCK, [], |r| unsigned(r, 0))
            .map_err(storage)?
            .saturating_sub(WAKE_RETENTION_SECONDS);
        let cutoff = number(cutoff)?;
        let cursors = {
            let mut query = tx
                .prepare("SELECT sequence FROM replica_wakes WHERE scope=?1 AND stamp>=?2")
                .map_err(storage)?;
            scopes
                .iter()
                .map(|scope| {
                    query
                        .query_row(params![scope.as_slice(), cutoff], |r| unsigned(r, 0))
                        .optional()
                        .map_err(storage)
                })
                .collect::<Result<Vec<_>>>()?
        };
        tx.commit().map_err(storage)?;
        Ok((stream, cursors))
    }
    fn insert_publication(
        &mut self,
        p: &Publication,
        now: u64,
        limits: &ReplicaLimits,
        wake: Option<Id>,
    ) -> Result<bool> {
        if wake.is_some() && p.mailbox.is_none() {
            return Err(Error::Malformed);
        }
        p.validate()?;
        let key = p.id();
        let body = p.to_bytes()?;
        let tx = self
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(storage)?;
        let exists: bool = tx
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM replica_objects WHERE id=?1)",
                [key.as_slice()],
                |r| r.get(0),
            )
            .map_err(storage)?;
        if exists {
            return Ok(false);
        }
        let retired: bool = tx
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM replica_tombstones WHERE id=?1)",
                [key.as_slice()],
                |r| r.get(0),
            )
            .map_err(storage)?;
        if retired {
            return Err(Error::Replay);
        }
        let (count, bytes): (u64, u64) = tx
            .query_row(
                "SELECT objects,bytes FROM replica_usage WHERE singleton=1",
                [],
                |r| Ok((unsigned(r, 0)?, unsigned(r, 1)?)),
            )
            .map_err(storage)?;
        if count >= limits.objects as u64
            || bytes.checked_add(body.len() as u64).ok_or(Error::Limit)? > limits.bytes
        {
            return Err(Error::Limit);
        }
        let (group_count, group_bytes): (u64, u64) = tx
            .query_row(
                "SELECT objects,bytes FROM replica_group_usage WHERE grp=?1",
                [p.group.as_slice()],
                |r| Ok((unsigned(r, 0)?, unsigned(r, 1)?)),
            )
            .optional()
            .map_err(storage)?
            .unwrap_or((0, 0));
        let variants: u64 = tx
            .query_row(
                "SELECT count(*) FROM replica_objects WHERE grp=?1 AND cipher=?2",
                params![p.group.as_slice(), p.ciphertext.as_slice()],
                |r| unsigned(r, 0),
            )
            .map_err(storage)?;
        if group_count >= limits.objects_per_group as u64
            || group_bytes
                .checked_add(body.len() as u64)
                .ok_or(Error::Limit)?
                > limits.bytes_per_group
            || variants >= limits.variants_per_ciphertext as u64
        {
            return Err(Error::Limit);
        }
        tx.execute(
            "INSERT INTO replica_objects(id,grp,cipher,body,accepted) VALUES(?1,?2,?3,?4,?5)",
            params![
                key.as_slice(),
                p.group.as_slice(),
                p.ciphertext.as_slice(),
                body,
                number(now)?
            ],
        )
        .map_err(storage)?;
        for selector in [Some(p.ciphertext), Some(p.selector), p.retention]
            .into_iter()
            .flatten()
        {
            tx.execute(
                "INSERT OR IGNORE INTO replica_indexes(grp,selector,id) VALUES(?1,?2,?3)",
                params![p.group.as_slice(), selector.as_slice(), key.as_slice()],
            )
            .map_err(storage)?;
        }
        if let Some(mailbox) = p.mailbox {
            tx.execute(
                "INSERT INTO replica_mail(grp,mailbox,id) VALUES(?1,?2,?3)",
                params![p.group.as_slice(), mailbox.as_slice(), key.as_slice()],
            )
            .map_err(storage)?;
            if let Some(scope) = wake {
                write_wake(&tx, scope, now)?;
            }
        }
        tx.execute(
            "INSERT INTO replica_gossip(id) VALUES(?1)",
            [key.as_slice()],
        )
        .map_err(storage)?;
        tx.commit().map_err(storage)?;
        Ok(true)
    }
}
impl ReplicaStore for SqliteReplicaStore {
    fn retention_clock(&self) -> Result<u64> {
        self.db
            .query_row(CLOCK, [], |r| unsigned(r, 0))
            .map_err(storage)
    }
    fn advance_retention_clock(&mut self, now: u64) -> Result<()> {
        let changed = self
            .db
            .execute(
                "UPDATE replica_clock SET stamp=?1 WHERE singleton=1 AND stamp<=?1",
                [number(now)?],
            )
            .map_err(storage)?;
        if changed != 1 {
            return Err(Error::Conflict);
        }
        Ok(())
    }
    fn stream_id(&self) -> Result<Id> {
        id(self
            .db
            .query_row(
                "SELECT value FROM replica_meta WHERE name='stream'",
                [],
                |r| r.get(0),
            )
            .map_err(storage)?)
    }
    fn configure(&mut self, c: &DeliveryConfig) -> Result<()> {
        crate::authority::rotation::valid_anchor(&c.authority_key)?;
        let old = self.group(c.group)?;
        let edges = if let Some(old) = &old {
            if old.control_capability != c.control_capability
                || !crate::authority::rotation::extends(&c.authority_key, &old.authority_key)
            {
                return Err(Error::Conflict);
            }
            crate::authority::OwnerEdge::between(&old.authority_key, &c.authority_key)?
        } else {
            crate::authority::OwnerEdge::initial(&c.authority_key)?
        };
        let tx = self
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(storage)?;
        for edge in edges {
            let existing: Option<(Vec<u8>, Vec<u8>)> = tx
                .query_row(
                    "SELECT next,body FROM replica_owner_edges WHERE grp=?1 AND previous=?2",
                    params![c.group.as_slice(), edge.previous.as_slice()],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .optional()
                .map_err(storage)?;
            if let Some((next, body)) = existing {
                if next.as_slice() != edge.next || body != edge.bytes {
                    return Err(Error::Conflict);
                }
                continue;
            }
            let used: u64 = tx
                .query_row(
                    "SELECT COALESCE(sum(length(body)),0) FROM replica_owner_edges WHERE grp=?1",
                    [c.group.as_slice()],
                    |r| unsigned(r, 0),
                )
                .map_err(storage)?;
            if used
                .checked_add(edge.bytes.len() as u64)
                .ok_or(Error::Limit)?
                > 64 * 1024 * 1024
            {
                return Err(Error::Limit);
            }
            tx.execute(
                "INSERT INTO replica_owner_edges VALUES(?1,?2,?3,?4)",
                params![
                    c.group.as_slice(),
                    edge.previous.as_slice(),
                    edge.next.as_slice(),
                    edge.bytes
                ],
            )
            .map_err(storage)?;
        }
        if let Some(old) = old {
            let changed = tx
                .execute(
                    "UPDATE replica_groups SET body=?1 WHERE id=?2 AND body=?3",
                    params![c.encode(), c.group.as_slice(), old.encode()],
                )
                .map_err(storage)?;
            if changed != 1 {
                return Err(Error::Conflict);
            }
        } else {
            tx.execute(
                "INSERT INTO replica_groups(id,cap,body) VALUES(?1,?2,?3)",
                params![
                    c.group.as_slice(),
                    c.control_capability.as_slice(),
                    c.encode()
                ],
            )
            .map_err(storage)?;
        }
        tx.commit().map_err(storage)
    }
    fn owner_update_page(
        &self,
        group: Id,
        previous: Id,
        limit: usize,
    ) -> Result<crate::OwnerUpdatePage> {
        crate::authority::owner_edge_page(
            |at| {
                let row:Option<(Vec<u8>,Vec<u8>)>=self.db.query_row("SELECT next,body FROM replica_owner_edges WHERE grp=?1 AND previous=?2 AND length(body)<=8388608",params![group.as_slice(),at.as_slice()],|r|Ok((r.get(0)?,r.get(1)?))).optional().map_err(storage)?;
                row.map(|(next, bytes)| {
                    Ok(crate::authority::OwnerEdge {
                        previous: at,
                        next: id(next)?,
                        bytes,
                    })
                })
                .transpose()
            },
            previous,
            limit,
        )
    }
    fn group(&self, group: Id) -> Result<Option<DeliveryConfig>> {
        let body: Option<Vec<u8>> = self
            .db
            .query_row(
                "SELECT body FROM replica_groups WHERE id=?1",
                [group.as_slice()],
                |r| r.get(0),
            )
            .optional()
            .map_err(storage)?;
        body.map(|b| DeliveryConfig::decode(&b)).transpose()
    }
    fn group_for_capability(&self, cap: Id) -> Result<Option<DeliveryConfig>> {
        let body: Option<Vec<u8>> = self
            .db
            .query_row(
                "SELECT body FROM replica_groups WHERE cap=?1",
                [cap.as_slice()],
                |r| r.get(0),
            )
            .optional()
            .map_err(storage)?;
        body.map(|b| DeliveryConfig::decode(&b)).transpose()
    }
    fn registration(&self, group: Id) -> Result<Option<DeliveryRegistration>> {
        let body: Option<Vec<u8>> = self
            .db
            .query_row(
                "SELECT body FROM replica_heads WHERE id=?1",
                [group.as_slice()],
                |r| r.get(0),
            )
            .optional()
            .map_err(storage)?;
        body.map(|b| DeliveryRegistration::from_bytes(&b))
            .transpose()
    }
    fn register(&mut self, r: &DeliveryRegistration) -> Result<()> {
        let tx = self
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(storage)?;
        let old: Option<Vec<u8>> = tx
            .query_row(
                "SELECT body FROM replica_heads WHERE id=?1",
                [r.certificate.group.as_slice()],
                |r| r.get(0),
            )
            .optional()
            .map_err(storage)?;
        if let Some(old) = old {
            let old = DeliveryRegistration::from_bytes(&old)?;
            if r.certificate.sequence < old.certificate.sequence
                || r.certificate.sequence == old.certificate.sequence
                    && r.certificate.checkpoint != old.certificate.checkpoint
            {
                return Err(Error::Conflict);
            }
            // One final wake lets still-authorized subscribers fetch the new era. Later
            // live messages advance only the new scope, even if old tokens have not expired.
            if r.certificate.sequence > old.certificate.sequence {
                let now = tx
                    .query_row(CLOCK, [], |r| unsigned(r, 0))
                    .map_err(storage)?;
                write_wake(&tx, old.wake_scope(), now)?;
            }
        }
        tx.execute("INSERT INTO replica_heads(id,body) VALUES(?1,?2) ON CONFLICT(id) DO UPDATE SET body=excluded.body",params![r.certificate.group.as_slice(),r.to_bytes()]).map_err(storage)?;
        tx.commit().map_err(storage)
    }
    fn insert(&mut self, p: &Publication, now: u64, limits: &ReplicaLimits) -> Result<bool> {
        self.insert_publication(p, now, limits, None)
    }
    fn insert_with_wake(
        &mut self,
        p: &Publication,
        now: u64,
        limits: &ReplicaLimits,
        scope: Id,
    ) -> Result<bool> {
        self.insert_publication(p, now, limits, Some(scope))
    }
    fn is_retired(&self, id: Id) -> Result<bool> {
        self.db
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM replica_tombstones WHERE id=?1)",
                [id.as_slice()],
                |r| r.get(0),
            )
            .map_err(storage)
    }
    fn transfer_chunk(&self, id: Id, index: u32) -> Result<ReplicaChunk> {
        let start = (index as usize)
            .checked_mul(CHUNK_BYTES)
            .ok_or(Error::Limit)?;
        let row:Option<(i64,Vec<u8>)>=self.db.query_row("SELECT length(body),substr(body,?2,?3) FROM replica_objects WHERE id=?1 AND length(body)<=8388608",params![id.as_slice(),start as i64+1,CHUNK_BYTES as i64],|r|Ok((r.get(0)?,r.get(1)?))).optional().map_err(storage)?;
        let (total, bytes) = row.ok_or(Error::Missing(id))?;
        let chunk = ReplicaChunk {
            publication: id,
            total: total.try_into().map_err(|_| Error::Limit)?,
            index,
            bytes,
        };
        chunk.validate()?;
        Ok(chunk)
    }
    fn object(&self, key: Id) -> Result<Option<RetainedPublication>> {
        let row: Option<(Vec<u8>, u64)> = self
            .db
            .query_row(
                "SELECT body,accepted FROM replica_objects WHERE id=?1 AND length(body)<=8388608",
                [key.as_slice()],
                |r| Ok((r.get(0)?, unsigned(r, 1)?)),
            )
            .optional()
            .map_err(storage)?;
        row.map(|(body, accepted_at)| {
            let publication = Publication::from_bytes(&body)?;
            if publication.id() != key {
                return Err(Error::Crypto);
            }
            Ok(RetainedPublication {
                publication,
                accepted_at,
            })
        })
        .transpose()
    }
    fn lookup(&self, group: Id, selector: Id) -> Result<Vec<Vec<u8>>> {
        // A record's own ID is a hash of its bytes, so nothing else can be the answer to it.
        let exact: Option<Vec<u8>> = self
            .db
            .query_row(
                "SELECT id FROM replica_objects WHERE grp=?1 AND cipher=?2 LIMIT 1",
                params![group.as_slice(), selector.as_slice()],
                |r| r.get(0),
            )
            .optional()
            .map_err(storage)?;
        if let Some(key) = exact {
            let found = self.object(id(key)?)?.ok_or(Error::State)?;
            return Ok(vec![found.publication.bytes]);
        }
        let mut statement = self.db.prepare(LOOKUP_IDS).map_err(storage)?;
        let ids = statement
            .query_map(params![group.as_slice(), selector.as_slice()], |r| {
                r.get::<_, Vec<u8>>(0)
            })
            .map_err(storage)?;
        let mut result = Vec::new();
        let mut seen = BTreeSet::new();
        let mut bytes = 0usize;
        for key in ids {
            let p = self
                .object(id(key.map_err(storage)?)?)?
                .ok_or(Error::State)?
                .publication;
            if seen.insert(p.ciphertext) {
                bytes += p.bytes.len() + 4;
                // Anybody with the group's capability can add matches. Too many of them must not
                // hide the ones that were there before.
                if result.len() >= 4096 || bytes > MAX_WIRE - 4 {
                    break;
                }
                result.push(p.bytes)
            }
        }
        Ok(result)
    }
    fn mailbox(&self, group: Id, mailbox: Id, after: u64, limit: usize) -> Result<DeliveryPage> {
        if limit == 0 || limit > 256 {
            return Err(Error::Limit);
        }
        let mut statement = self
            .db
            .prepare(
                "SELECT m.sequence, m.id FROM replica_mail m \
                 INNER JOIN replica_objects o ON o.id = m.id \
                 WHERE m.grp=?1 AND m.mailbox=?2 AND m.sequence>?3 \
                 ORDER BY m.sequence LIMIT ?4",
            )
            .map_err(storage)?;
        let rows = statement
            .query_map(
                params![
                    group.as_slice(),
                    mailbox.as_slice(),
                    number(after)?,
                    limit as i64
                ],
                |r| Ok((unsigned(r, 0)?, r.get::<_, Vec<u8>>(1)?)),
            )
            .map_err(storage)?;
        let mut items = Vec::new();
        let mut next = after;
        let mut bytes = 12usize;
        for row in rows {
            let (cursor, key) = row.map_err(storage)?;
            if let Some(p) = self.object(id(key)?)? {
                if bytes + 12 + p.publication.bytes.len() > MAX_WIRE {
                    break;
                }
                bytes += 12 + p.publication.bytes.len();
                items.push(DeliveryItem {
                    cursor,
                    bytes: p.publication.bytes,
                });
            }
            next = cursor;
            if items.len() == limit {
                break;
            }
        }
        Ok(DeliveryPage {
            items,
            next_cursor: next,
        })
    }
    fn inventory(&self, group: Id, after: Option<Id>, limit: usize) -> Result<InventoryPage> {
        if limit == 0 || limit > 256 {
            return Err(Error::Limit);
        }
        let mut statement=self.db.prepare("SELECT id FROM replica_objects WHERE grp=?1 AND (?2 IS NULL OR id>?2) ORDER BY id LIMIT ?3").map_err(storage)?;
        let rows = statement
            .query_map(
                params![
                    group.as_slice(),
                    after.as_ref().map(Id::as_slice),
                    limit as i64
                ],
                |r| r.get::<_, Vec<u8>>(0),
            )
            .map_err(storage)?;
        let ids = rows
            .map(|r| id(r.map_err(storage)?))
            .collect::<Result<Vec<_>>>()?;
        let next = (ids.len() == limit).then(|| *ids.last().unwrap());
        Ok(InventoryPage { ids, next })
    }
    fn announcements(&self, limit: usize) -> Result<Vec<Announcement>> {
        if limit == 0 || limit > 256 {
            return Err(Error::Limit);
        }
        let mut statement = self
            .db
            .prepare("SELECT id FROM replica_gossip ORDER BY id LIMIT ?1")
            .map_err(storage)?;
        let rows = statement
            .query_map([limit as i64], |r| r.get::<_, Vec<u8>>(0))
            .map_err(storage)?;
        rows.map(|r| {
            Ok(self
                .object(id(r.map_err(storage)?)?)?
                .ok_or(Error::State)?
                .publication
                .announcement())
        })
        .collect()
    }
    fn acknowledge_announcement(&mut self, key: Id) -> Result<()> {
        self.db
            .execute("DELETE FROM replica_gossip WHERE id=?1", [key.as_slice()])
            .map_err(storage)?;
        Ok(())
    }
    /// Tombstones are bounded: beyond the limit the longest-retired ones are forgotten, so a
    /// peer that still holds such an object can repair it here until the next collection
    /// retires it again. Retirement itself never fails at the limit.
    fn retire(&mut self, ids: &[Id]) -> Result<usize> {
        let limit = self.tombstone_limit;
        let tx = self
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(storage)?;
        let now: i64 = tx
            .query_row(
                "SELECT stamp FROM replica_clock WHERE singleton=1",
                [],
                |r| r.get(0),
            )
            .map_err(storage)?;
        let mut removed = 0;
        for id in ids {
            let count = tx
                .execute("DELETE FROM replica_objects WHERE id=?1", [id.as_slice()])
                .map_err(storage)?;
            if count == 0 {
                continue;
            }
            removed += count;
            tx.execute(
                "INSERT OR REPLACE INTO replica_tombstones(id, retired_at) VALUES(?1, ?2)",
                params![id.as_slice(), now],
            )
            .map_err(storage)?;
            tx.execute("DELETE FROM replica_indexes WHERE id=?1", [id.as_slice()])
                .map_err(storage)?;
            tx.execute("DELETE FROM replica_mail WHERE id=?1", [id.as_slice()])
                .map_err(storage)?;
            tx.execute("DELETE FROM replica_gossip WHERE id=?1", [id.as_slice()])
                .map_err(storage)?;
        }
        let tombstones: u64 = tx
            .query_row("SELECT count(*) FROM replica_tombstones", [], |r| {
                unsigned(r, 0)
            })
            .map_err(storage)?;
        if tombstones > limit {
            let excess = tombstones.saturating_sub(limit);
            // Insertion order breaks ties. Ordering equal stamps by id would let a tombstone
            // written by this very call be forgotten before older ones whenever the retention
            // clock has not advanced between collections.
            tx.execute(
                "DELETE FROM replica_tombstones WHERE rowid IN (\
                     SELECT rowid FROM replica_tombstones ORDER BY retired_at ASC, rowid ASC LIMIT ?1\
                 )",
                [number(excess)?],
            )
            .map_err(storage)?;
        }
        tx.commit().map_err(storage)?;
        Ok(removed)
    }
}

#[cfg(test)]
mod query_tests {
    use super::*;
    #[test]
    fn selector_lookup_uses_index_probes_without_scanning_the_group() {
        let dir = tempfile::tempdir().unwrap();
        let store = SqliteReplicaStore::open(dir.path().join("lookup-plan")).unwrap();
        let mut q = store
            .db
            .prepare(&format!("EXPLAIN QUERY PLAN {LOOKUP_IDS}"))
            .unwrap();
        let details = q
            .query_map(params![[1u8; 32].as_slice(), [2u8; 32].as_slice()], |r| {
                r.get::<_, String>(3)
            })
            .unwrap()
            .collect::<std::result::Result<Vec<_>, _>>()
            .unwrap();
        assert!(
            details
                .iter()
                .any(|s| s.contains("SEARCH i") && s.contains("selector")),
            "{details:?}"
        );
        assert!(
            !details.iter().any(|s| s.contains("SCAN o")
                || s.contains("SCAN i")
                || s.contains("SCAN replica_objects")),
            "{details:?}"
        );
    }

    #[test]
    fn a_flood_of_matches_does_not_hide_a_record() {
        let group = [1; 32];
        let publication = |selector: Id| {
            let mut r = crate::model::Record::new(group, 1, [0; 32], crypto::random());
            r.first = vec![0; 16];
            Publication {
                group,
                ciphertext: r.id(),
                selector,
                mailbox: None,
                dependencies: Vec::new(),
                retention: None,
                bytes: r.encode(),
            }
        };
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("flood");
        let store = SqliteReplicaStore::open(&path).unwrap();
        let insert = |p: &Publication, accepted: i64| {
            let key = p.id();
            store
                .db
                .execute(
                    "INSERT INTO replica_objects(id,grp,cipher,body,accepted) VALUES(?1,?2,?3,?4,?5)",
                    params![key.as_slice(), group.as_slice(), p.ciphertext.as_slice(), p.encode(), accepted],
                )
                .unwrap();
            for selector in [p.ciphertext, p.selector] {
                store
                    .db
                    .execute(
                        "INSERT OR IGNORE INTO replica_indexes(grp,selector,id) VALUES(?1,?2,?3)",
                        params![group.as_slice(), selector.as_slice(), key.as_slice()],
                    )
                    .unwrap();
            }
        };
        let discovery = [7; 32];
        let genuine = publication(discovery);
        store.db.execute_batch("BEGIN").unwrap();
        insert(&genuine, 5);
        for n in 0..4097 {
            // Half of them in the same second.
            insert(&publication(discovery), 5 + n % 2);
            insert(&publication(genuine.ciphertext), 5);
        }
        store.db.execute_batch("COMMIT").unwrap();
        drop(store);
        let store = SqliteReplicaStore::open(&path).unwrap();
        // By its own ID there is only one answer.
        let exact = store.lookup(group, genuine.ciphertext).unwrap();
        assert!(exact == [genuine.bytes.clone()]);
        // By a selector it comes before everything that was added later.
        let found = store.lookup(group, discovery).unwrap();
        assert_eq!(found.len(), 4096);
        assert!(found[0] == genuine.bytes);
    }

    #[test]
    fn mailbox_query_uses_index_and_retire_cleans_mail_rows() {
        let dir = tempfile::tempdir().unwrap();
        let mut store = SqliteReplicaStore::open(dir.path().join("mail-plan")).unwrap();
        let details = {
            let mut q = store
                .db
                .prepare(
                    "EXPLAIN QUERY PLAN \
                     SELECT m.sequence, m.id FROM replica_mail m \
                     INNER JOIN replica_objects o ON o.id = m.id \
                     WHERE m.grp=?1 AND m.mailbox=?2 AND m.sequence>?3 \
                     ORDER BY m.sequence LIMIT ?4",
                )
                .unwrap();
            let rows = q
                .query_map(
                    params![[1u8; 32].as_slice(), [2u8; 32].as_slice(), 0i64, 16i64],
                    |r| r.get::<_, String>(3),
                )
                .unwrap()
                .collect::<std::result::Result<Vec<_>, _>>()
                .unwrap();
            rows
        };
        assert!(
            details
                .iter()
                .any(|s| s.contains("SEARCH m") && s.contains("replica_mail_lookup")),
            "{details:?}"
        );
        assert!(
            details
                .iter()
                .any(|s| s.contains("SEARCH o") && (s.contains("INDEX") || s.contains("PRIMARY KEY"))),
            "{details:?}"
        );
        assert!(
            !details.iter().any(|s| s.contains("SCAN ")),
            "{details:?}"
        );

        // Insert a synthetic object + mail row, retire it, and assert replica_mail is cleaned up.
        let gid = [3u8; 32];
        let mbox = [4u8; 32];
        let oid = [5u8; 32];
        store
            .db
            .execute(
                "INSERT INTO replica_objects(id, grp, cipher, body, accepted) VALUES(?1, ?2, ?3, ?4, 1)",
                params![oid.as_slice(), gid.as_slice(), oid.as_slice(), b"x".as_slice()],
            )
            .unwrap();
        store
            .db
            .execute(
                "INSERT INTO replica_mail(grp, mailbox, id) VALUES(?1, ?2, ?3)",
                params![gid.as_slice(), mbox.as_slice(), oid.as_slice()],
            )
            .unwrap();
        assert_eq!(store.retire(&[oid]).unwrap(), 1);
        let remaining: i64 = store
            .db
            .query_row("SELECT count(*) FROM replica_mail WHERE id=?1", [oid.as_slice()], |r| {
                r.get(0)
            })
            .unwrap();
        assert_eq!(remaining, 0);
    }

    #[test]
    fn tombstone_limit_forgets_the_longest_retired_first() {
        let dir = tempfile::tempdir().unwrap();
        let mut store = SqliteReplicaStore::open(dir.path().join("tombstones")).unwrap();
        store.tombstone_limit = 3;
        // Only an object that is actually deleted leaves a tombstone, so store one per id first.
        let retire = |store: &mut SqliteReplicaStore, ids: &[u8]| {
            let ids = ids.iter().map(|id| [*id; 32]).collect::<Vec<Id>>();
            for id in &ids {
                store
                    .db
                    .execute(
                        "INSERT INTO replica_objects(id, grp, cipher, body, accepted) VALUES(?1, ?2, ?1, ?3, 1)",
                        params![id.as_slice(), [0xAAu8; 32].as_slice(), b"x".as_slice()],
                    )
                    .unwrap();
            }
            assert_eq!(store.retire(&ids).unwrap(), ids.len());
        };
        let retired = |store: &SqliteReplicaStore, ids: &[u8]| {
            ids.iter()
                .map(|id| store.is_retired([*id; 32]).unwrap())
                .collect::<Vec<_>>()
        };
        // The retention clock never advances here, so every tombstone carries the same stamp
        // and only insertion order can tell old from new.
        for id in [9u8, 1, 5] {
            retire(&mut store, &[id]);
        }
        assert_eq!(retired(&store, &[9, 1, 5]), [true, true, true]);
        retire(&mut store, &[7]);
        assert_eq!(retired(&store, &[9, 1, 5, 7]), [false, true, true, true]);
        // An object that came back and is retired again refreshes its tombstone.
        retire(&mut store, &[1]);
        retire(&mut store, &[8]);
        assert_eq!(retired(&store, &[1, 5, 7, 8]), [true, false, true, true]);
        // One oversized batch keeps its own most recent ids, whatever their byte order.
        retire(&mut store, &[6, 4, 3, 2]);
        assert_eq!(
            retired(&store, &[1, 7, 8, 6, 4, 3, 2]),
            [false, false, false, false, true, true, true]
        );
        // Refreshing a tombstone under a later clock stamp keeps it just the same.
        store.advance_retention_clock(50).unwrap();
        retire(&mut store, &[4]);
        retire(&mut store, &[10]);
        assert_eq!(retired(&store, &[4, 3, 2, 10]), [true, false, true, true]);
    }
}
