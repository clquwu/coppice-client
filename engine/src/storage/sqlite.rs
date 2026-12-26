//! Encrypted SQLite snapshots with independent, compare-and-swap key rotation.
use crate::{
    codec::{args, wire_struct, Wire},
    crypto::{self, Secret},
    storage::keys::{RollbackWitness, StoreAnchor},
    Error, Id, ReceivedMessage, Result, Snapshot, Store, StoredMessage,
};
use rusqlite::{params, Connection, OptionalExtension, Transaction, TransactionBehavior};
use std::{
    fs::{self, File, OpenOptions},
    path::{Path, PathBuf},
};
use zeroize::Zeroizing;

/// Filesystem witness for integration deployments with an independently protected key directory.
/// It provides locking, atomic replacement and fsync, but ordinary files cannot promise physical
/// erasure or protection if this directory is backed up/rolled back with the SQLite database.
/// Use a platform keystore/hardware provider for stronger endpoint-erasure requirements.
pub struct FileWitness {
    path: PathBuf,
    _lock: File,
}
impl FileWitness {
    /// Open an owner-private key directory and exclusively lock its current anchor.
    pub fn open(directory: impl AsRef<Path>) -> Result<Self> {
        let directory = directory.as_ref();
        if !directory.exists() {
            fs::create_dir_all(directory).map_err(storage)?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                fs::set_permissions(directory, fs::Permissions::from_mode(0o700))
                    .map_err(storage)?;
            }
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            if fs::metadata(directory)
                .map_err(storage)?
                .permissions()
                .mode()
                & 0o077
                != 0
            {
                return Err(Error::Storage(
                    "witness directory must be owner-private".into(),
                ));
            }
        }
        let mut options = OpenOptions::new();
        options.create(true).truncate(false).read(true).write(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let lock = options
            .open(directory.join("anchor.lock"))
            .map_err(storage)?;
        try_lock_file(&lock)?;
        Ok(Self {
            path: directory.join("current.anchor"),
            _lock: lock,
        })
    }
}
impl RollbackWitness for FileWitness {
    fn load(&self) -> Result<Option<StoreAnchor>> {
        match fs::symlink_metadata(&self.path) {
            Ok(meta) => {
                if !meta.is_file() || meta.file_type().is_symlink() || meta.len() > 256 {
                    return Err(Error::Storage("invalid witness file".into()));
                }
                let bytes = Zeroizing::new(fs::read(&self.path).map_err(storage)?);
                Ok(Some(StoreAnchor::from_secret_bytes(&bytes)?))
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(storage(e)),
        }
    }
    fn compare_exchange(&mut self, expected: Option<u64>, next: StoreAnchor) -> Result<()> {
        if self.load()?.as_ref().map(|a| a.revision) != expected {
            return Err(Error::Storage("rollback-witness revision conflict".into()));
        }
        let temporary = self.path.with_file_name(format!(
            "anchor-{:x}.tmp",
            u64::from_be_bytes(crypto::random())
        ));
        let mut options = OpenOptions::new();
        options.create_new(true).write(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut file = options.open(&temporary).map_err(storage)?;
        use std::io::Write;
        file.write_all(&next.to_secret_bytes()).map_err(storage)?;
        file.sync_all().map_err(storage)?;
        fs::rename(&temporary, &self.path).map_err(storage)?;
        #[cfg(unix)]
        File::open(self.path.parent().ok_or(Error::State)?)
            .map_err(storage)?
            .sync_all()
            .map_err(storage)?;
        Ok(())
    }
}
/// Take an exclusive, non-blocking advisory lock on `file`. std's
/// `File::try_lock` returns Unsupported on Android, so Android takes the same
/// `flock` directly; every other target keeps the std implementation.
pub(crate) fn try_lock_file(file: &std::fs::File) -> Result<()> {
    #[cfg(target_os = "android")]
    {
        use std::os::{fd::AsRawFd, raw::c_int};
        extern "C" {
            fn flock(fd: c_int, operation: c_int) -> c_int;
        }
        const LOCK_EX: c_int = 2;
        const LOCK_NB: c_int = 4;
        // SAFETY: `file` owns a valid descriptor for the duration of the call.
        if unsafe { flock(file.as_raw_fd(), LOCK_EX | LOCK_NB) } != 0 {
            return Err(storage(std::io::Error::last_os_error()));
        }
        Ok(())
    }
    #[cfg(not(target_os = "android"))]
    file.try_lock().map_err(storage)
}

fn storage(e: impl std::fmt::Display) -> Error {
    Error::Storage(e.to_string())
}
fn revision(value: u64) -> Result<i64> {
    value.try_into().map_err(|_| Error::Limit)
}
fn state_ad(database: &Id, revision: u64) -> Vec<u8> {
    args(&[
        b"Coppice SQLite snapshot/2",
        database,
        &revision.to_be_bytes(),
    ])
}
fn message_ad(database: &Id, id: &Id, historical: bool, revision: u64) -> Vec<u8> {
    args(&[
        b"Coppice SQLite application message/2",
        database,
        id,
        &[u8::from(historical)],
        &revision.to_be_bytes(),
    ])
}
#[derive(Clone)]
struct Message {
    id: Id,
    sender: Id,
    era: Id,
    historical: u8,
    plaintext: Vec<u8>,
}
const LINKED_HISTORY: u8 = 2;
const WITH_ERA_SEQUENCE: u8 = 4;
const RETAINED: u8 = 8;
wire_struct!(Message {
    id,
    sender,
    era,
    historical,
    plaintext
});
impl Drop for Message {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        self.plaintext.zeroize();
    }
}

fn current_message_seq(transaction: &Transaction<'_>) -> Result<i64> {
    let stored: i64 = match transaction
        .query_row(
            "SELECT value FROM metadata WHERE name='message_seq'",
            [],
            |row| row.get::<_, Vec<u8>>(0),
        )
        .optional()
        .map_err(storage)?
    {
        Some(bytes) => i64::from_be_bytes(bytes.as_slice().try_into().map_err(|_| Error::State)?),
        None => 0,
    };
    let max_rowid: i64 = transaction
        .query_row("SELECT COALESCE(MAX(rowid), 0) FROM messages", [], |row| {
            row.get(0)
        })
        .map_err(storage)?;
    Ok(stored.max(max_rowid))
}

fn store_message_seq(transaction: &Transaction<'_>, seq: i64) -> Result<()> {
    transaction
        .execute(
            "INSERT OR REPLACE INTO metadata(name,value) VALUES('message_seq',?1)",
            [seq.to_be_bytes().as_slice()],
        )
        .map_err(storage)?;
    Ok(())
}

fn write_messages(
    transaction: &Transaction<'_>,
    database: &Id,
    message_key: &Secret,
    next: u64,
    messages: &[ReceivedMessage<'_>],
) -> Result<()> {
    if messages.is_empty() {
        return Ok(());
    }
    let mut seq = current_message_seq(transaction)?;
    let mut wrote = false;
    for message in messages {
        let exists: bool = transaction
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM messages WHERE id=?1 AND historical=?2)",
                params![message.id.as_slice(), message.historical],
                |row| row.get(0),
            )
            .map_err(storage)?;
        if exists {
            continue;
        }
        let id_bytes = if message.original_id.is_some() { 32 } else { 0 };
        let sequence_bytes = if message.era_sequence.is_some() { 8 } else { 0 };
        let metadata_bytes = id_bytes + sequence_bytes;
        if message.plaintext.len() > crate::codec::MAX_WIRE - metadata_bytes {
            return Err(Error::Limit);
        }
        let mut plaintext = Vec::with_capacity(metadata_bytes + message.plaintext.len());
        if let Some(era_sequence) = message.era_sequence {
            plaintext.extend_from_slice(&era_sequence.to_be_bytes());
        }
        let mut historical = match message.original_id {
            Some(id) if message.historical => {
                plaintext.extend_from_slice(&id);
                LINKED_HISTORY
            }
            Some(_) => return Err(Error::Malformed),
            None => u8::from(message.historical),
        };
        if message.era_sequence.is_some() {
            historical |= WITH_ERA_SEQUENCE;
        }
        if message.retained {
            historical |= RETAINED;
        }
        plaintext.extend_from_slice(message.plaintext);
        let value = Message {
            id: message.id,
            sender: message.sender,
            era: message.era,
            historical,
            plaintext,
        };
        let nonce: [u8; 12] = crypto::random();
        let cipher = crypto::seal(
            &message_key.0,
            &nonce,
            &Zeroizing::new(value.encode()),
            &message_ad(database, &message.id, message.historical, next),
        )?;
        seq = seq.checked_add(1).ok_or(Error::Limit)?;
        transaction
            .execute(
                "INSERT INTO messages(rowid,id,historical,revision,nonce,ciphertext) VALUES(?1,?2,?3,?4,?5,?6)",
                params![
                    seq,
                    message.id.as_slice(),
                    message.historical,
                    revision(next)?,
                    nonce.as_slice(),
                    cipher
                ],
            )
            .map_err(storage)?;
        wrote = true;
    }
    if wrote {
        store_message_seq(transaction, seq)?;
    }
    Ok(())
}

mod sections;

const BLOCK_BYTES: usize = 64 * 1024;
#[derive(Clone)]
struct SnapshotBlock {
    id: Id,
    key: Secret,
}
wire_struct!(SnapshotBlock { id, key });
struct BlockManifest {
    length: u64,
    blocks: Vec<SnapshotBlock>,
}
type SnapshotRow = (i64, Vec<u8>, Vec<u8>, Vec<u8>);
wire_struct!(BlockManifest { length, blocks });
fn manifest_ad(database: &Id, revision: u64) -> Vec<u8> {
    args(&[
        b"Coppice SQLite block manifest/1",
        database,
        &revision.to_be_bytes(),
    ])
}
fn block_ad(database: &Id, index: usize) -> Vec<u8> {
    args(&[
        b"Coppice SQLite state block/1",
        database,
        &(index as u64).to_be_bytes(),
    ])
}
/// Durable encrypted key/message store. A fresh random snapshot key is written only to the
/// independent witness at each commit. Old database pages/backups cannot decrypt consumed
/// ratchet state once the external witness has correctly retired the corresponding old key.
/// Application messages use the separate supplied message key and remain intentionally retained.
pub struct SqliteStore<W: RollbackWitness> {
    connection: Connection,
    witness: W,
    database: Id,
    message_key: Secret,
    /// The current anchor, kept only between `begin_operation` and `end_operation`. The
    /// exclusive file lock makes this store the witness's only writer while open, so within an
    /// operation the anchor changes only through a commit here, which empties this before its
    /// witness update and refills it only after a successful one. Reading it back from the
    /// independent key store on every access cost a platform keystore round trip each time (15
    /// per endpoint poll on Android). Each operation still starts from the witness.
    anchor: std::cell::RefCell<Option<StoreAnchor>>,
    in_operation: std::cell::Cell<bool>,
    #[cfg(not(target_arch = "wasm32"))]
    _lock: File,
    #[cfg(target_arch = "wasm32")]
    _lock: wasm::FileLock,
}
impl<W: RollbackWitness> SqliteStore<W> {
    /// Open a database with an independent witness and a retained application-message key.
    /// The same message key must be supplied after restart. Only one process may open the store.
    pub fn open(path: impl AsRef<Path>, mut witness: W, message_key: [u8; 32]) -> Result<Self> {
        let path = path.as_ref();
        let mut lock_name = path.as_os_str().to_os_string();
        lock_name.push(".sqlite-lock");
        let lock_path = PathBuf::from(lock_name);
        #[cfg(not(target_arch = "wasm32"))]
        let lock = {
            let mut options = OpenOptions::new();
            options.create(true).truncate(false).read(true).write(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                options.mode(0o600);
            }
            options.open(&lock_path).map_err(storage)?
        };
        #[cfg(not(target_arch = "wasm32"))]
        try_lock_file(&lock)?;
        #[cfg(target_arch = "wasm32")]
        let lock = wasm::FileLock::acquire(&lock_path)?;
        let connection = Connection::open(path).map_err(storage)?;
        connection.execute_batch("PRAGMA journal_mode=DELETE; PRAGMA synchronous=FULL; PRAGMA secure_delete=ON; CREATE TABLE IF NOT EXISTS metadata(name TEXT PRIMARY KEY,value BLOB NOT NULL); CREATE TABLE IF NOT EXISTS snapshots(revision INTEGER PRIMARY KEY,nonce BLOB NOT NULL,ciphertext BLOB NOT NULL,digest BLOB NOT NULL); CREATE TABLE IF NOT EXISTS messages(id BLOB NOT NULL,historical INTEGER NOT NULL,revision INTEGER NOT NULL,nonce BLOB NOT NULL,ciphertext BLOB NOT NULL,PRIMARY KEY(id,historical));").map_err(storage)?;
        connection.execute_batch("CREATE TABLE IF NOT EXISTS snapshot_blocks(id BLOB PRIMARY KEY,nonce BLOB NOT NULL,ciphertext BLOB NOT NULL); CREATE INDEX IF NOT EXISTS messages_revision ON messages(revision);").map_err(storage)?;
        let has_format = {
            let mut statement = connection
                .prepare("PRAGMA table_info(snapshots)")
                .map_err(storage)?;
            let names = statement
                .query_map([], |row| row.get::<_, String>(1))
                .map_err(storage)?;
            let mut found = false;
            for name in names {
                if name.map_err(storage)? == "format" {
                    found = true
                }
            }
            found
        };
        if !has_format {
            connection
                .execute(
                    "ALTER TABLE snapshots ADD COLUMN format INTEGER NOT NULL DEFAULT 0",
                    [],
                )
                .map_err(storage)?;
        }
        let db: Option<Vec<u8>> = connection
            .query_row(
                "SELECT value FROM metadata WHERE name='database'",
                [],
                |r| r.get(0),
            )
            .optional()
            .map_err(storage)?;
        let database = if let Some(db) = db {
            db.as_slice()
                .try_into()
                .map_err(|_| Error::Storage("invalid database identity".into()))?
        } else {
            if witness.load()?.is_some() {
                return Err(Error::Storage(
                    "database missing for existing rollback witness".into(),
                ));
            }
            let id: Id = crypto::random();
            connection
                .execute(
                    "INSERT INTO metadata(name,value) VALUES('database',?1)",
                    [id.as_slice()],
                )
                .map_err(storage)?;
            id
        };
        if let Some(anchor) = witness.load()? {
            if anchor.database != database {
                return Err(Error::Storage("database/witness identity mismatch".into()));
            }
        } else {
            let count: i64 = connection
                .query_row("SELECT count(*) FROM snapshots", [], |r| r.get(0))
                .map_err(storage)?;
            if count != 0 {
                return Err(Error::Storage("rollback witness is missing".into()));
            }
            witness.compare_exchange(
                None,
                StoreAnchor {
                    database,
                    revision: 0,
                    key: Secret::random(),
                    digest: [0; 32],
                },
            )?;
        }
        let store = Self {
            connection,
            witness,
            database,
            message_key: Secret(message_key.to_vec()),
            anchor: std::cell::RefCell::new(None),
            in_operation: std::cell::Cell::new(false),
            _lock: lock,
        };
        store.load()?;
        Ok(store)
    }
    /// The witnessed anchor; see the `anchor` field for why it is kept while the store is open.
    fn current_anchor(&self) -> Result<Option<StoreAnchor>> {
        if !self.in_operation.get() {
            return self.witness.load();
        }
        if let Some(anchor) = self.anchor.borrow().as_ref() {
            return Ok(Some(anchor.clone()));
        }
        let anchor = self.witness.load()?;
        self.anchor.borrow_mut().clone_from(&anchor);
        Ok(anchor)
    }
    /// Keep an anchor this store just committed, only while an operation is open.
    fn keep_anchor(&self, anchor: StoreAnchor) {
        if self.in_operation.get() {
            *self.anchor.borrow_mut() = Some(anchor);
        }
    }
    /// Encrypted snapshot block count and bytes, useful for checking write amplification.
    /// This excludes sealed manifests, SQL indexes and retained application messages.
    pub fn snapshot_block_usage(&self) -> Result<(usize, u64)> {
        let (count, bytes): (i64, i64) = self
            .connection
            .query_row(
                "SELECT count(*),COALESCE(sum(length(ciphertext)),0) FROM snapshot_blocks",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .map_err(storage)?;
        Ok((
            count.try_into().map_err(|_| Error::State)?,
            bytes.try_into().map_err(|_| Error::State)?,
        ))
    }
    fn read_snapshot(
        &self,
        anchor: &StoreAnchor,
    ) -> Result<(Option<Snapshot>, Vec<SnapshotBlock>)> {
        if anchor.database != self.database {
            return Err(Error::Storage("database/witness identity mismatch".into()));
        }
        if anchor.revision == 0 {
            return Ok((None, Vec::new()));
        }
        let row:Option<SnapshotRow>=self.connection.query_row("SELECT format,nonce,ciphertext,digest FROM snapshots WHERE revision=?1 AND length(ciphertext)<=134217744",[revision(anchor.revision)?],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?))).optional().map_err(storage)?;
        let (format, nonce, cipher, digest) =
            row.ok_or_else(|| Error::Storage("database rollback or incomplete snapshot".into()))?;
        if digest.as_slice() != anchor.digest
            || crypto::hash(b"sealed SQLite snapshot", &[&nonce, &cipher]) != anchor.digest
        {
            return Err(Error::Storage("snapshot/witness digest mismatch".into()));
        }
        if [2, 3].contains(&format) {
            return self.read_sections(anchor);
        }
        let ad = match format {
            0 => state_ad(&self.database, anchor.revision),
            1 => manifest_ad(&self.database, anchor.revision),
            _ => return Err(Error::Malformed),
        };
        let root = crypto::open(&anchor.key.0, &nonce, &cipher, &ad)?;
        if format == 0 {
            return Ok((
                Some(Snapshot {
                    revision: anchor.revision,
                    bytes: Zeroizing::new(root.0.clone()),
                }),
                Vec::new(),
            ));
        }
        let manifest = BlockManifest::decode(&root.0)?;
        if manifest.length > 128 * 1024 * 1024
            || manifest.blocks.len() != (manifest.length as usize).div_ceil(BLOCK_BYTES)
        {
            return Err(Error::Limit);
        }
        let mut bytes = Zeroizing::new(Vec::with_capacity(manifest.length as usize));
        for (index, block) in manifest.blocks.iter().enumerate() {
            if block.key.0.len() != 32 {
                return Err(Error::Malformed);
            }
            let row:Option<(Vec<u8>,Vec<u8>)>=self.connection.query_row("SELECT nonce,ciphertext FROM snapshot_blocks WHERE id=?1 AND length(ciphertext)<=65552",[block.id.as_slice()],|r|Ok((r.get(0)?,r.get(1)?))).optional().map_err(storage)?;
            let (nonce, cipher) =
                row.ok_or_else(|| Error::Storage("snapshot block missing".into()))?;
            if crypto::hash(b"sealed SQLite block", &[&nonce, &cipher]) != block.id {
                return Err(Error::Crypto);
            }
            let plain = crypto::open(
                &block.key.0,
                &nonce,
                &cipher,
                &block_ad(&self.database, index),
            )?;
            if plain.0.len() != BLOCK_BYTES.min(manifest.length as usize - bytes.len()) {
                return Err(Error::Malformed);
            }
            bytes.extend_from_slice(&plain.0);
        }
        Ok((
            Some(Snapshot {
                revision: anchor.revision,
                bytes,
            }),
            manifest.blocks,
        ))
    }
    /// Read the first 2048 committed application messages. Use `message_page` to retrieve
    /// subsequent pages, including multiple messages saved in one transaction.
    pub fn messages(&self) -> Result<Vec<StoredMessage>> {
        self.message_page(0, 2048).map(|(_, m)| m)
    }
    /// Read application messages by stable SQLite row cursor; unanchored crash candidates are
    /// invisible. Returned cursor advances only across this page's committed message rows.
    pub fn message_page(&self, after: i64, limit: usize) -> Result<(i64, Vec<StoredMessage>)> {
        if after < 0 || limit == 0 || limit > 2048 {
            return Err(Error::Limit);
        }
        let anchor = self.current_anchor()?.ok_or(Error::State)?;
        let mut statement = self.connection.prepare(MESSAGE_PAGE).map_err(storage)?;
        let mut rows = statement
            .query(params![after, revision(anchor.revision)?, limit as i64])
            .map_err(storage)?;
        let mut cursor = after;
        let mut result = Vec::new();
        while let Some(row) = rows.next().map_err(storage)? {
            let (next, message) = self.read_message(row)?;
            cursor = next;
            result.push(message);
        }
        Ok((cursor, result))
    }

    /// Find one witnessed live message without returning a historical grant or
    /// an unanchored row. The cursor can be used to inspect later events.
    pub fn live_message(&self, id: Id) -> Result<Option<(i64, StoredMessage)>> {
        let anchor = self.current_anchor()?.ok_or(Error::State)?;
        let mut statement = self.connection.prepare(
            "SELECT rowid,id,historical,revision,nonce,ciphertext FROM messages WHERE id=?1 AND historical=0 AND revision<=?2"
        ).map_err(storage)?;
        let mut rows = statement
            .query(params![&id[..], revision(anchor.revision)?])
            .map_err(storage)?;
        rows.next()
            .map_err(storage)?
            .map(|row| self.read_message(row))
            .transpose()
    }

    /// Permanently delete one locally retained witnessed application message `(id, historical)`
    /// while preserving monotonic `message_page` cursors and leaving protocol snapshots untouched.
    pub fn purge_message(&mut self, id: Id, historical: bool) -> Result<bool> {
        let anchor = self.current_anchor()?.ok_or(Error::State)?;
        let anchored_rev = revision(anchor.revision)?;
        let tx = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(storage)?;
        let seq = current_message_seq(&tx)?;
        store_message_seq(&tx, seq)?;
        let removed = tx
            .execute(
                "DELETE FROM messages WHERE id=?1 AND historical=?2 AND revision<=?3",
                params![id.as_slice(), historical, anchored_rev],
            )
            .map_err(storage)?;
        tx.commit().map_err(storage)?;
        Ok(removed > 0)
    }

    /// Permanently delete locally retained witnessed application messages with cursor `<= through`
    /// while preserving monotonic `message_page` cursors and leaving protocol snapshots untouched.
    pub fn purge_messages_through(&mut self, through: i64) -> Result<u64> {
        if through <= 0 {
            return Err(Error::Limit);
        }
        let anchor = self.current_anchor()?.ok_or(Error::State)?;
        let anchored_rev = revision(anchor.revision)?;
        let tx = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(storage)?;
        let seq = current_message_seq(&tx)?;
        store_message_seq(&tx, seq)?;
        let removed = tx
            .execute(
                "DELETE FROM messages WHERE rowid<=?1 AND revision<=?2",
                params![through, anchored_rev],
            )
            .map_err(storage)?;
        tx.commit().map_err(storage)?;
        Ok(removed as u64)
    }

    fn read_message(&self, row: &rusqlite::Row<'_>) -> Result<(i64, StoredMessage)> {
        let cursor = row.get(0).map_err(storage)?;
        let id: Vec<u8> = row.get(1).map_err(storage)?;
        let id: Id = id.as_slice().try_into().map_err(|_| Error::Malformed)?;
        let historical: bool = row.get(2).map_err(storage)?;
        let rev: i64 = row.get(3).map_err(storage)?;
        let nonce: Vec<u8> = row.get(4).map_err(storage)?;
        let cipher: Vec<u8> = row.get(5).map_err(storage)?;
        let plain = crypto::open(
            &self.message_key.0,
            &nonce,
            &cipher,
            &message_ad(&self.database, &id, historical, rev as u64),
        )?;
        let mut message = Message::decode(&plain.0)?;
        let kind = message.historical & !(WITH_ERA_SEQUENCE | RETAINED);
        if message.id != id || kind > LINKED_HISTORY || (kind != 0) != historical {
            return Err(Error::Crypto);
        }
        let mut offset = 0;
        let era_sequence = if message.historical & WITH_ERA_SEQUENCE != 0 {
            offset = 8;
            Some(u64::from_be_bytes(
                message
                    .plaintext
                    .get(..offset)
                    .ok_or(Error::Malformed)?
                    .try_into()
                    .map_err(|_| Error::Malformed)?,
            ))
        } else {
            None
        };
        let original_id = if kind == LINKED_HISTORY {
            let start = offset;
            offset += 32;
            Some(
                message
                    .plaintext
                    .get(start..offset)
                    .ok_or(Error::Malformed)?
                    .try_into()
                    .map_err(|_| Error::Malformed)?,
            )
        } else {
            None
        };
        let plaintext = if offset != 0 {
            Zeroizing::new(message.plaintext[offset..].to_vec())
        } else {
            Zeroizing::new(std::mem::take(&mut message.plaintext))
        };
        Ok((
            cursor,
            StoredMessage {
                id,
                sender: message.sender,
                era: message.era,
                era_sequence,
                retained: message.historical & RETAINED != 0,
                historical,
                original_id,
                plaintext,
            },
        ))
    }
}
impl<W: RollbackWitness> Store for SqliteStore<W> {
    fn begin_operation(&self) {
        self.anchor.borrow_mut().take();
        self.in_operation.set(true);
    }
    fn end_operation(&self) {
        self.in_operation.set(false);
        self.anchor.borrow_mut().take();
    }
    fn section_layout(&self) -> Result<Option<Id>> {
        self.current_section_layout()
    }
    fn commit_sections(
        &mut self,
        expected: Option<u64>,
        revision: u64,
        layout: Id,
        sections: Vec<crate::storage::SnapshotSection>,
        messages: &[ReceivedMessage<'_>],
    ) -> Result<()> {
        self.write_sections(expected, revision, layout, sections, messages)
    }
    fn state_stamp(&self) -> Result<Option<crate::SnapshotStamp>> {
        let anchor = self.current_anchor()?.ok_or(Error::State)?;
        if anchor.database != self.database {
            return Err(Error::Storage("database/witness identity mismatch".into()));
        }
        if anchor.revision == 0 {
            return Ok(None);
        }
        let row:Option<(Vec<u8>,Vec<u8>,Vec<u8>)>=self.connection.query_row("SELECT nonce,ciphertext,digest FROM snapshots WHERE revision=?1 AND length(ciphertext)<=134217744",[revision(anchor.revision)?],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?))).optional().map_err(storage)?;
        let (nonce, cipher, digest) =
            row.ok_or_else(|| Error::Storage("anchored snapshot missing".into()))?;
        if digest.as_slice() != anchor.digest
            || crypto::hash(b"sealed SQLite snapshot", &[&nonce, &cipher]) != anchor.digest
        {
            return Err(Error::Crypto);
        }
        Ok(Some(crate::SnapshotStamp::new(
            anchor.revision,
            crypto::hash(b"local snapshot stamp/1", &[&anchor.to_secret_bytes()]),
        )))
    }

    fn load(&self) -> Result<Option<Snapshot>> {
        let anchor = self
            .current_anchor()?
            .ok_or_else(|| Error::Storage("rollback witness missing".into()))?;
        self.read_snapshot(&anchor).map(|(snapshot, _)| snapshot)
    }
    fn commit(
        &mut self,
        expected: Option<u64>,
        next: Snapshot,
        messages: &[ReceivedMessage<'_>],
    ) -> Result<()> {
        let anchor = self.current_anchor()?.ok_or(Error::State)?;
        if anchor.database != self.database
            || (if anchor.revision == 0 {
                None
            } else {
                Some(anchor.revision)
            }) != expected
            || next.revision != anchor.revision.checked_add(1).ok_or(Error::Limit)?
        {
            return Err(Error::Storage("snapshot revision conflict".into()));
        }
        if next.bytes.len() > 128 * 1024 * 1024 || messages.len() > 4096 {
            return Err(Error::Limit);
        }
        let old_revision = anchor.revision;
        let (old_snapshot, old_blocks) = self.read_snapshot(&anchor)?;
        let mut blocks = Vec::new();
        let mut written = Vec::new();
        for (index, plain) in next.bytes.chunks(BLOCK_BYTES).enumerate() {
            if let Some(old) = old_blocks.get(index).filter(|_| {
                old_snapshot.as_ref().is_some_and(|snapshot| {
                    snapshot.bytes.get(
                        index * BLOCK_BYTES..((index + 1) * BLOCK_BYTES).min(snapshot.bytes.len()),
                    ) == Some(plain)
                })
            }) {
                blocks.push(old.clone());
                continue;
            }
            let key = Secret::random();
            let nonce: [u8; 12] = crypto::random();
            let cipher = crypto::seal(&key.0, &nonce, plain, &block_ad(&self.database, index))?;
            let id = crypto::hash(b"sealed SQLite block", &[&nonce, &cipher]);
            written.push((id, nonce, cipher));
            blocks.push(SnapshotBlock { id, key });
        }
        let manifest = BlockManifest {
            length: next.bytes.len() as u64,
            blocks,
        };
        let key = Secret::random();
        let nonce: [u8; 12] = crypto::random();
        let cipher = crypto::seal(
            &key.0,
            &nonce,
            &Zeroizing::new(manifest.encode()),
            &manifest_ad(&self.database, next.revision),
        )?;
        let digest = crypto::hash(b"sealed SQLite snapshot", &[&nonce, &cipher]);
        let transaction = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(storage)?;
        for (id, nonce, cipher) in written {
            transaction
                .execute(
                    "INSERT INTO snapshot_blocks(id,nonce,ciphertext) VALUES(?1,?2,?3)",
                    params![id.as_slice(), nonce.as_slice(), cipher],
                )
                .map_err(storage)?;
        }
        transaction.execute_batch("CREATE TEMP TABLE IF NOT EXISTS snapshot_keep(id BLOB PRIMARY KEY);DELETE FROM snapshot_keep;").map_err(storage)?;
        for block in old_blocks.iter().chain(manifest.blocks.iter()) {
            transaction
                .execute(
                    "INSERT OR IGNORE INTO snapshot_keep(id) VALUES(?1)",
                    [block.id.as_slice()],
                )
                .map_err(storage)?;
        }
        transaction
            .execute(
                "DELETE FROM snapshot_blocks WHERE id NOT IN (SELECT id FROM snapshot_keep)",
                [],
            )
            .map_err(storage)?;
        transaction
            .execute(
                "DELETE FROM snapshots WHERE revision>?1 OR revision<?1",
                [revision(anchor.revision)?],
            )
            .map_err(storage)?;
        transaction
            .execute(
                "DELETE FROM messages WHERE revision>?1",
                [revision(anchor.revision)?],
            )
            .map_err(storage)?;
        transaction
            .execute(
                "INSERT INTO snapshots(revision,nonce,ciphertext,digest,format) VALUES(?1,?2,?3,?4,1)",
                params![
                    revision(next.revision)?,
                    nonce.as_slice(),
                    cipher,
                    digest.as_slice()
                ],
            )
            .map_err(storage)?;
        write_messages(
            &transaction,
            &self.database,
            &self.message_key,
            next.revision,
            messages,
        )?;
        transaction.commit().map_err(storage)?;
        // The DB candidate and messages are fully durable before the sole active state key
        // changes. A crash before this CAS selects the prior snapshot and hides candidate rows.
        // Never retain old plaintext or changed-block keys after an uncertain witness result.
        drop(old_snapshot);
        drop(old_blocks);
        drop(anchor);
        // The kept anchor goes too: after an uncertain result it is re-read from the witness.
        self.anchor.borrow_mut().take();
        let next_anchor = StoreAnchor {
            database: self.database,
            revision: next.revision,
            key,
            digest,
        };
        self.witness
            .compare_exchange(Some(old_revision), next_anchor.clone())?;
        self.keep_anchor(next_anchor);
        Ok(())
    }
    fn purge_message(&mut self, id: Id, historical: bool) -> Result<bool> {
        SqliteStore::purge_message(self, id, historical)
    }
    fn purge_messages_through(&mut self, through: i64) -> Result<u64> {
        SqliteStore::purge_messages_through(self, through)
    }
}

impl<K: crate::KeyStore> SqliteStore<crate::KeyStoreWitness<K>> {
    /// Open an endpoint database with both its rotating witness and retained application key
    /// managed by the independent key store. Missing keys for an existing database fail closed.
    pub fn open_with_key_store(
        path: impl AsRef<Path>,
        mut keys: K,
        namespace: &str,
    ) -> Result<Self> {
        if namespace.is_empty() || namespace.len() > 980 {
            return Err(Error::Limit);
        }
        let anchor_name = format!("{namespace}/anchor");
        let message_name = format!("{namespace}/messages");
        let key = match keys.read(&message_name)? {
            Some(key) => key.secret,
            None => {
                if keys.read(&anchor_name)?.is_some() || nonempty(path.as_ref()) {
                    return Err(Error::Storage(
                        "independent application key is missing for an existing database".into(),
                    ));
                }
                let key = Secret::random();
                if keys.compare_exchange(&message_name, None, &key.0)? {
                    Zeroizing::new(key.0.clone())
                } else {
                    keys.read(&message_name)?.ok_or(Error::State)?.secret
                }
            }
        };
        let message_key: [u8; 32] = key
            .as_slice()
            .try_into()
            .map_err(|_| Error::Storage("invalid independent application key".into()))?;
        Self::open(
            path,
            crate::KeyStoreWitness::new(keys, anchor_name)?,
            message_key,
        )
    }
}

/// Whether a database file already holds data, which forbids creating its message key.
#[cfg(not(target_arch = "wasm32"))]
fn nonempty(path: &Path) -> bool {
    path.metadata().is_ok_and(|m| m.len() > 0)
}
#[cfg(target_arch = "wasm32")]
fn nonempty(path: &Path) -> bool {
    wasm::size(path).is_ok_and(|n| n.is_some_and(|n| n > 0))
}

#[cfg(target_arch = "wasm32")]
pub(crate) use wasm::size as host_file_size;

/// wasm32-unknown-unknown has no std filesystem. The embedding host links these symbols over
/// the same private storage that backs the SQLite VFS it registers: an exclusive lease per
/// path, held until release, and the length of a named file. Every failure is an error.
#[cfg(target_arch = "wasm32")]
mod wasm {
    use super::{storage, Error, Path, Result};
    extern "C" {
        fn coppice_wasm_stat(path: *const u8, len: usize, size: *mut u64) -> i32;
        fn coppice_wasm_lease_acquire(path: *const u8, len: usize, token: *mut u64) -> i32;
        fn coppice_wasm_lease_release(token: u64);
    }
    fn name(path: &Path) -> Result<&str> {
        path.to_str().ok_or_else(|| storage("non-UTF-8 path"))
    }
    /// Held for the store's lifetime, like the native advisory lock file.
    pub struct FileLock(u64);
    impl FileLock {
        pub fn acquire(path: &Path) -> Result<Self> {
            let path = name(path)?;
            let mut token = 0;
            // SAFETY: the path is readable for its length and the token is writable.
            match unsafe { coppice_wasm_lease_acquire(path.as_ptr(), path.len(), &mut token) } {
                1 => Ok(Self(token)),
                0 => Err(storage("store is locked by another handle")),
                _ => Err(Error::Storage("host lease failed".into())),
            }
        }
    }
    impl Drop for FileLock {
        fn drop(&mut self) {
            // SAFETY: the token came from a successful acquire and is released once.
            unsafe { coppice_wasm_lease_release(self.0) }
        }
    }
    /// `None` when the file is absent.
    pub fn size(path: &Path) -> Result<Option<u64>> {
        let path = name(path)?;
        let mut size = 0;
        // SAFETY: the path is readable for its length and the size is writable.
        match unsafe { coppice_wasm_stat(path.as_ptr(), path.len(), &mut size) } {
            0 => Ok(None),
            1 => Ok(Some(size)),
            _ => Err(Error::Storage("host file status failed".into())),
        }
    }
}

/// The `+` keeps paging on the row ID instead of the revision index.
const MESSAGE_PAGE: &str = "SELECT rowid,id,historical,revision,nonce,ciphertext FROM messages WHERE rowid>?1 AND +revision<=?2 ORDER BY rowid LIMIT ?3";

#[cfg(test)]
mod tests {
    use super::*;
    use crate::MemoryWitness;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::sync::Arc;

    /// Counts witness loads. `uncertain` makes the next compare-exchange commit and then report
    /// failure, like a mobile key store whose write result is unknown.
    #[derive(Clone, Default)]
    struct CountingWitness {
        inner: MemoryWitness,
        loads: Arc<AtomicUsize>,
        uncertain: Arc<AtomicBool>,
    }
    impl RollbackWitness for CountingWitness {
        fn load(&self) -> Result<Option<StoreAnchor>> {
            self.loads.fetch_add(1, Ordering::SeqCst);
            self.inner.load()
        }
        fn compare_exchange(&mut self, expected: Option<u64>, next: StoreAnchor) -> Result<()> {
            self.inner.compare_exchange(expected, next)?;
            if self.uncertain.swap(false, Ordering::SeqCst) {
                return Err(Error::Storage("uncertain witness result".into()));
            }
            Ok(())
        }
    }

    #[test]
    fn an_operation_reads_its_witness_once_until_an_uncertain_commit() {
        let dir = tempfile::tempdir().unwrap();
        let witness = CountingWitness::default();
        let mut store = SqliteStore::open(dir.path().join("db"), witness.clone(), [7; 32]).unwrap();
        let loads = || witness.loads.load(Ordering::SeqCst);
        // Outside an operation every access asks the witness, as before.
        let start = loads();
        store.load().unwrap();
        store.load().unwrap();
        assert_eq!(loads(), start + 2);
        let state = |revision, bytes: &[u8]| Snapshot {
            revision,
            bytes: bytes.to_vec().into(),
        };
        // Within one, the first access asks and the rest reuse it, across its own commits.
        store.begin_operation();
        let start = loads();
        for _ in 0..5 {
            assert!(store.load().unwrap().is_none());
        }
        store.message_page(0, 16).unwrap();
        assert_eq!(loads(), start + 1);
        store.commit(None, state(1, b"first"), &[]).unwrap();
        assert_eq!(store.load().unwrap().unwrap().bytes.as_slice(), b"first");
        assert_eq!(loads(), start + 1);
        // An uncertain witness result drops the kept anchor; the next access asks again.
        witness.uncertain.store(true, Ordering::SeqCst);
        assert!(store.commit(Some(1), state(2, b"second"), &[]).is_err());
        assert!(store.anchor.borrow().is_none());
        assert_eq!(store.load().unwrap().unwrap().bytes.as_slice(), b"second");
        assert_eq!(loads(), start + 2);
        store.end_operation();
        assert!(store.anchor.borrow().is_none());
        // The next operation starts from the witness again.
        store.begin_operation();
        store.commit(Some(2), state(3, b"third"), &[]).unwrap();
        assert_eq!(store.load().unwrap().unwrap().bytes.as_slice(), b"third");
        assert_eq!(loads(), start + 3);
        store.end_operation();
    }

    #[test]
    fn legacy_full_snapshot_opens_and_migrates_to_blocks_on_commit() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("legacy");
        let database: Id = crypto::random();
        let key = Secret::random();
        let nonce: [u8; 12] = crypto::random();
        let cipher = crypto::seal(
            &key.0,
            &nonce,
            b"legacy private state",
            &state_ad(&database, 1),
        )
        .unwrap();
        let digest = crypto::hash(b"sealed SQLite snapshot", &[&nonce, &cipher]);
        let db = Connection::open(&path).unwrap();
        // Actual preceding schema: no format column or block table.
        db.execute_batch("CREATE TABLE metadata(name TEXT PRIMARY KEY,value BLOB NOT NULL); CREATE TABLE snapshots(revision INTEGER PRIMARY KEY,nonce BLOB NOT NULL,ciphertext BLOB NOT NULL,digest BLOB NOT NULL);").unwrap();
        db.execute(
            "INSERT INTO metadata VALUES('database',?1)",
            [database.as_slice()],
        )
        .unwrap();
        db.execute(
            "INSERT INTO snapshots VALUES(1,?1,?2,?3)",
            params![nonce.as_slice(), cipher, digest.as_slice()],
        )
        .unwrap();
        drop(db);
        let mut witness = MemoryWitness::default();
        witness
            .compare_exchange(
                None,
                StoreAnchor {
                    database,
                    revision: 1,
                    key,
                    digest,
                },
            )
            .unwrap();
        let mut store = SqliteStore::open(&path, witness.clone(), [7; 32]).unwrap();
        assert_eq!(
            store.load().unwrap().unwrap().bytes.as_slice(),
            b"legacy private state"
        );
        store
            .commit(
                Some(1),
                Snapshot {
                    revision: 2,
                    bytes: b"changed private state".to_vec().into(),
                },
                &[],
            )
            .unwrap();
        assert_eq!(store.snapshot_block_usage().unwrap().0, 1);
        drop(store);
        let store = SqliteStore::open(&path, witness, [7; 32]).unwrap();
        assert_eq!(
            store.load().unwrap().unwrap().bytes.as_slice(),
            b"changed private state"
        );
    }

    #[test]
    fn commits_and_paging_never_scan_the_message_table() {
        let dir = tempfile::tempdir().unwrap();
        let store =
            SqliteStore::open(dir.path().join("plan"), MemoryWitness::default(), [9; 32]).unwrap();
        let plan = |sql: &str, values: &[i64]| -> String {
            let mut statement = store
                .connection
                .prepare(&format!("EXPLAIN QUERY PLAN {sql}"))
                .unwrap();
            let mut rows = statement.query(rusqlite::params_from_iter(values)).unwrap();
            let mut details = String::new();
            while let Some(row) = rows.next().unwrap() {
                details.push_str(&row.get::<_, String>(3).unwrap());
            }
            details
        };
        let cleanup = plan("DELETE FROM messages WHERE revision>?1", &[1]);
        assert!(cleanup.contains("messages_revision"), "{cleanup}");
        let page = plan(MESSAGE_PAGE, &[0, 1, 16]);
        assert!(page.contains("INTEGER PRIMARY KEY"), "{page}");
    }
}
