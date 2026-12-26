use coppice::*;
use std::sync::{Arc, Mutex};

#[derive(Default)]
struct FaultState {
    store: MemoryStore,
    commits: usize,
    fail: Option<(usize, bool)>,
}
#[derive(Clone, Default)]
struct FaultStore(Arc<Mutex<FaultState>>);
impl Store for FaultStore {
    fn load(&self) -> Result<Option<Snapshot>> {
        self.0.lock().unwrap().store.load()
    }
    fn commit(
        &mut self,
        expected: Option<u64>,
        next: Snapshot,
        messages: &[ReceivedMessage<'_>],
    ) -> Result<()> {
        let mut state = self.0.lock().unwrap();
        state.commits += 1;
        let fault = state.fail.filter(|(at, _)| *at == state.commits);
        if let Some((_, false)) = fault {
            return Err(Error::Storage("injected before commit".into()));
        }
        state.store.commit(expected, next, messages)?;
        if let Some((_, true)) = fault {
            return Err(Error::Storage("injected after commit".into()));
        }
        Ok(())
    }
}
#[derive(Clone)]
struct Delivery {
    inner: MemoryDelivery,
    fail: Arc<Mutex<bool>>,
    sent: Arc<Mutex<Vec<Vec<u8>>>>,
    /// The name that the replica gives its stream, if any.
    stream: Arc<Mutex<Id>>,
}
impl Transport for Delivery {
    fn register(&mut self, r: &DeliveryRegistration) -> Result<()> {
        self.inner.register(r)
    }
    fn put(&mut self, out: &Outbound) -> Result<()> {
        self.inner.put(out)?;
        self.sent.lock().unwrap().push(out.to_bytes());
        if *self.fail.lock().unwrap() {
            Err(Error::Storage("lost upload response".into()))
        } else {
            Ok(())
        }
    }
    fn fetch(&mut self, f: &Fetch) -> Result<Vec<Vec<u8>>> {
        self.inner.fetch(f)
    }
    fn poll(&mut self, f: &Fetch, cursor: u64, limit: usize) -> Result<DeliveryPage> {
        self.inner.poll(f, cursor, limit)
    }
    fn poll_scoped(
        &mut self,
        mailbox: &Fetch,
        cursors: &std::collections::BTreeMap<Id, u64>,
        limit: usize,
    ) -> Result<ScopedDeliveryPage> {
        let stream = *self.stream.lock().unwrap();
        let after = *cursors.get(&stream).unwrap_or(&0);
        Ok(ScopedDeliveryPage {
            stream,
            page: self.inner.poll(mailbox, after, limit)?,
        })
    }
}
type Device = Driver<FaultStore, Delivery, Arc<Mutex<TrustedAuthority>>>;
fn fixture() -> (Device, Device, FaultStore, Delivery) {
    let owner = Arc::new(Mutex::new(TrustedAuthority::new()));
    let config = GroupConfig::new(owner.lock().unwrap().public_key(), Limits::default()).unwrap();
    let delivery = Delivery {
        inner: MemoryDelivery::default(),
        fail: Arc::default(),
        sent: Arc::default(),
        stream: Arc::default(),
    };
    delivery
        .inner
        .register_group(config.delivery_config())
        .unwrap();
    let storage = FaultStore::default();
    let mut ds: Vec<_> = [storage.clone(), FaultStore::default()]
        .into_iter()
        .map(|s| {
            Driver::new(
                Client::create(s, config.clone()).unwrap(),
                delivery.clone(),
                owner.clone(),
                DriverOptions::default(),
            )
            .unwrap()
        })
        .collect();
    let ids: Vec<_> = ds.iter().map(|d| d.client().device_id().unwrap()).collect();
    let plan = InventoryPlan::new(&ids).unwrap();
    for publisher in plan.publishers() {
        let i = ids.iter().position(|id| *id == publisher).unwrap();
        let offers = ds
            .iter()
            .map(|d| d.join_request().unwrap())
            .collect::<Vec<_>>();
        let (deliveries, _) = ds[i]
            .provision_inventory(&plan, &offers, ids[0], 2)
            .unwrap();
        for item in deliveries {
            let i = ids.iter().position(|id| *id == item.recipient).unwrap();
            ds[i].accept_inventory(&[item.request]).unwrap();
        }
        for d in &mut ds {
            d.poll().unwrap();
        }
    }
    ds[0].change_members(&ids, Policy::None).unwrap();
    ds[1].sync().unwrap();
    delivery.sent.lock().unwrap().clear();
    let b = ds.pop().unwrap();
    let a = ds.pop().unwrap();
    (a, b, storage, delivery)
}
fn reopen(d: Device) -> Device {
    let (c, t, a) = d.into_parts();
    Driver::new(
        Client::open(c.into_store()).unwrap(),
        t,
        a,
        DriverOptions::default(),
    )
    .unwrap()
}
#[test]
fn an_outbox_longer_than_one_flush_is_uploaded_over_several() {
    let (a, mut b, _, delivery) = fixture();
    let (client, transport, authority) = a.into_parts();
    let options = DriverOptions {
        upload_records: 2,
        ..DriverOptions::default()
    };
    let mut a = Driver::new(client, transport, authority, options).unwrap();
    *delivery.fail.lock().unwrap() = true;
    for sequence in 1..=5 {
        let attempt = a.send_once(sequence, &[sequence as u8]).unwrap();
        assert!(attempt.upload.is_err());
    }
    let waiting = a.client().outbox().unwrap().len();
    assert!(waiting >= 5);

    *delivery.fail.lock().unwrap() = false;
    for left in (0..waiting).rev().skip(1).step_by(2) {
        a.flush().unwrap();
        assert_eq!(a.client().outbox().unwrap().len(), left);
    }
    a.poll().unwrap();
    assert!(a.client().outbox().unwrap().is_empty());
    let mut read: Vec<_> = b
        .poll()
        .unwrap()
        .events
        .into_iter()
        .filter_map(|event| match event {
            Event::Message { plaintext, .. } => Some(plaintext[0]),
            _ => None,
        })
        .collect();
    read.sort();
    assert_eq!(read, [1, 2, 3, 4, 5]);
}
#[test]
fn a_replica_that_keeps_renaming_its_stream_does_not_end_receiving() {
    let (mut a, mut b, _, delivery) = fixture();
    let mut read = Vec::new();
    for n in 1..=100u8 {
        *delivery.stream.lock().unwrap() = [n; 32];
        if n % 40 == 0 {
            a.send(&[n]).unwrap();
        }
        // Reopening shows that the saved state is valid too.
        if n == 70 {
            b = reopen(b);
        }
        for event in b.poll().unwrap().events {
            if let Event::Message { plaintext, .. } = event {
                read.push(plaintext[0]);
            }
        }
    }
    assert_eq!(read, [40, 80], "each message is read once");
}
#[test]
fn interrupted_preparation_never_reencrypts_committed_operation() {
    // Intent, counter reservation, then atomic operation/outbox/history commitment.
    for at in 1..=3 {
        for after in [false, true] {
            let (mut a, mut b, storage, _) = fixture();
            {
                let mut s = storage.0.lock().unwrap();
                s.fail = Some((s.commits + at, after));
            }
            assert!(a.client_mut().prepare_send(1, b"once").is_err());
            let committed = a
                .client()
                .send_operation(1)
                .unwrap()
                .and_then(|r| r.message_id);
            if at == 3 && after {
                assert!(committed.is_some());
            }
            {
                let s = storage.0.lock().unwrap();
                let history = s.store.messages();
                assert_eq!(history.len(), usize::from(committed.is_some()));
                if let Some(message) = history.first() {
                    assert_eq!(Some(message.id), committed);
                    assert_eq!(message.plaintext.as_slice(), b"once");
                }
            }
            storage.0.lock().unwrap().fail = None;
            a = reopen(a);
            let result = a.send_once(1, b"once").unwrap();
            assert!(result.upload.is_ok());
            if let Some(id) = committed {
                assert_eq!(Some(id), result.operation.message_id);
            }
            let revision = storage.load().unwrap().unwrap().revision;
            assert_eq!(result.operation, a.send_once(1, b"once").unwrap().operation);
            assert_eq!(revision, storage.load().unwrap().unwrap().revision);
            let sender = a.client().device_id().unwrap();
            let era = a.client().current_era().unwrap().unwrap().0;
            {
                let s = storage.0.lock().unwrap();
                let history = s.store.messages();
                assert_eq!(history.len(), 1);
                assert_eq!(Some(history[0].id), result.operation.message_id);
                assert_eq!(history[0].sender, sender);
                assert_eq!(history[0].era, era);
                assert!(!history[0].historical);
                assert_eq!(history[0].plaintext.as_slice(), b"once");
            }
            b.poll().unwrap();
            assert_eq!(
                b.client()
                    .storage()
                    .0
                    .lock()
                    .unwrap()
                    .store
                    .messages()
                    .len(),
                1
            );
        }
    }
}
#[test]
fn lost_response_retries_identical_records_and_preserves_receipt_after_restart() {
    let (mut a, mut b, storage, transport) = fixture();
    *transport.fail.lock().unwrap() = true;
    let first = a.send_once(19, b"payload").unwrap();
    assert!(first.upload.is_err());
    assert!(first.operation.upload_pending);
    let prior = transport.sent.lock().unwrap().clone();
    let revision = storage.load().unwrap().unwrap().revision;
    assert_eq!(
        a.client().send_operation_for(19, b"payload").unwrap(),
        Some(first.operation)
    );
    assert!(matches!(
        a.client().send_operation_for(19, b"changed"),
        Err(Error::Conflict)
    ));
    assert_eq!(a.client().send_operation_for(20, b"next").unwrap(), None);
    assert!(matches!(
        a.client().send_operation_for(0, b"payload"),
        Err(Error::Replay)
    ));
    assert!(matches!(
        a.client()
            .send_operation_for(19, &vec![0; Limits::default().message_bytes + 1]),
        Err(Error::Limit)
    ));
    assert_eq!(revision, storage.load().unwrap().unwrap().revision);
    assert_eq!(prior, *transport.sent.lock().unwrap());
    *transport.fail.lock().unwrap() = false;
    a = reopen(a);
    let second = a.send_once(19, b"payload").unwrap();
    assert!(second.upload.is_ok());
    assert_eq!(first.operation.message_id, second.operation.message_id);
    assert!(!second.operation.upload_pending);
    assert!(transport
        .sent
        .lock()
        .unwrap()
        .iter()
        .any(|bytes| *bytes == prior[0]));
    b.poll().unwrap();
    assert_eq!(
        b.client()
            .storage()
            .0
            .lock()
            .unwrap()
            .store
            .messages()
            .len(),
        1
    );
    a = reopen(a);
    assert_eq!(
        a.client().send_operation_for(19, b"payload").unwrap(),
        Some(second.operation)
    );
    assert_eq!(
        second.operation,
        a.send_once(19, b"payload").unwrap().operation
    );
    assert!(matches!(a.send_once(19, b"changed"), Err(Error::Conflict)));
    a.client_mut().retire_sends_through(19).unwrap();
    a = reopen(a);
    assert!(matches!(
        a.client().send_operation_for(19, b"payload"),
        Err(Error::Replay)
    ));
    assert!(matches!(a.send_once(19, b"payload"), Err(Error::Replay)));
    assert!(matches!(a.send_once(1, b"earlier"), Err(Error::Replay)));
    assert!(a.send_once(20, b"next").unwrap().upload.is_ok());
}
#[test]
fn unfinished_intent_binds_content_and_prevents_retirement() {
    let (mut a, _, storage, _) = fixture();
    {
        let mut s = storage.0.lock().unwrap();
        s.fail = Some((s.commits + 2, false));
    }
    assert!(a.client_mut().prepare_send(7, b"original").is_err());
    storage.0.lock().unwrap().fail = None;
    a = reopen(a);
    let revision = storage.load().unwrap().unwrap().revision;
    assert!(a
        .client()
        .send_operation_for(7, b"original")
        .unwrap()
        .unwrap()
        .message_id
        .is_none());
    assert!(matches!(
        a.client().send_operation_for(7, b"different"),
        Err(Error::Conflict)
    ));
    assert_eq!(revision, storage.load().unwrap().unwrap().revision);
    assert!(matches!(
        a.client_mut().prepare_send(7, b"different"),
        Err(Error::Conflict)
    ));
    assert!(a.client_mut().retire_sends_through(7).is_err());
    a.client_mut().prepare_send(7, b"original").unwrap();
    assert!(a.client_mut().retire_sends_through(7).is_err());
    a.flush().unwrap();
    a.client_mut().retire_sends_through(7).unwrap();
    a.client_mut().retire_sends_through(8).unwrap();
    assert!(matches!(
        a.send_once(8, b"host cancelled"),
        Err(Error::Replay)
    ));
}

#[test]
fn abandoning_an_unprepared_intent_survives_uncertain_commit_and_allows_retirement() {
    for after in [false, true] {
        let (mut a, _, storage, _) = fixture();
        {
            let mut s = storage.0.lock().unwrap();
            s.fail = Some((s.commits + 2, false));
        }
        assert!(a.client_mut().prepare_send(1, b"cancel me").is_err());
        {
            let mut s = storage.0.lock().unwrap();
            s.fail = Some((s.commits + 1, after));
        }
        assert!(a.client_mut().abandon_send(1).is_err());
        storage.0.lock().unwrap().fail = None;
        a = reopen(a);
        a.client_mut().abandon_send(1).unwrap();
        let abandoned = a.client().send_operation(1).unwrap().unwrap();
        assert!(abandoned.abandoned);
        assert!(!abandoned.upload_pending);
        assert!(abandoned.message_id.is_none());
        assert!(matches!(a.send_once(1, b"cancel me"), Err(Error::Replay)));
        assert!(matches!(a.send_once(1, b"replacement"), Err(Error::Replay)));
        assert!(a.send_once(2, b"new operation").unwrap().upload.is_ok());
        a.client_mut().retire_sends_through(2).unwrap();
        a = reopen(a);
        assert!(matches!(a.send_once(1, b"cancel me"), Err(Error::Replay)));
    }
}

#[test]
fn prepared_messages_cannot_be_abandoned_even_before_upload() {
    let (mut a, _, _, _) = fixture();
    let prepared = a.client_mut().prepare_send(1, b"committed").unwrap();
    assert!(matches!(
        a.client_mut().abandon_send(1),
        Err(Error::Conflict)
    ));
    assert_eq!(prepared, a.client().send_operation(1).unwrap().unwrap());
    a.flush().unwrap();
    assert!(matches!(
        a.client_mut().abandon_send(1),
        Err(Error::Conflict)
    ));
}

#[test]
fn send_once_preserves_events_from_required_membership_sync() {
    let (mut a, b, _, _) = fixture();
    let ids = [
        a.client().device_id().unwrap(),
        b.client().device_id().unwrap(),
    ];
    a.change_members(&ids, Policy::None).unwrap();
    let (client, transport, owner) = b.into_parts();
    let mut b = Driver::new(
        client,
        transport,
        owner,
        DriverOptions {
            sync_before_send: true,
            ..DriverOptions::default()
        },
    )
    .unwrap();
    let result = b.send_once(1, b"fresh membership").unwrap();
    let report = result.upload.unwrap();
    assert!(report
        .events
        .iter()
        .any(|event| matches!(event, Event::EraInstalled { sequence: 1, .. })));
}

#[cfg(feature = "sqlite")]
#[test]
fn sqlite_reopen_recovers_exact_send_and_current_witness_rejects_old_database() {
    let dir = tempfile::tempdir().unwrap();
    let keys = MemoryKeyStore::default();
    let owner = Arc::new(Mutex::new(TrustedAuthority::new()));
    let config = GroupConfig::new(owner.lock().unwrap().public_key(), Limits::default()).unwrap();
    let delivery = Delivery {
        inner: MemoryDelivery::default(),
        fail: Arc::default(),
        sent: Arc::default(),
        stream: Arc::default(),
    };
    delivery
        .inner
        .register_group(config.delivery_config())
        .unwrap();
    let open = |i: usize| {
        SqliteStore::open_with_key_store(
            dir.path().join(format!("device{i}.db")),
            keys.clone(),
            &format!("device{i}"),
        )
    };
    let mut ds: Vec<_> = (0..2)
        .map(|i| {
            Driver::new(
                Client::create(open(i).unwrap(), config.clone()).unwrap(),
                delivery.clone(),
                owner.clone(),
                DriverOptions::default(),
            )
            .unwrap()
        })
        .collect();
    let ids: Vec<_> = ds.iter().map(|d| d.client().device_id().unwrap()).collect();
    let plan = InventoryPlan::new(&ids).unwrap();
    for publisher in plan.publishers() {
        let i = ids.iter().position(|id| *id == publisher).unwrap();
        let offers: Vec<_> = ds.iter().map(|d| d.join_request().unwrap()).collect();
        let (deliveries, _) = ds[i]
            .provision_inventory(&plan, &offers, ids[0], 2)
            .unwrap();
        for item in deliveries {
            let i = ids.iter().position(|id| *id == item.recipient).unwrap();
            ds[i].accept_inventory(&[item.request]).unwrap();
        }
        for d in &mut ds {
            d.poll().unwrap();
        }
    }
    ds[0].change_members(&ids, Policy::None).unwrap();
    ds[1].sync().unwrap();
    let mut b = ds.pop().unwrap();
    let mut a = ds.pop().unwrap();
    *delivery.fail.lock().unwrap() = true;
    let prepared = a.send_once(1, b"durable").unwrap();
    assert!(prepared.upload.is_err());
    let sent = a.client().storage().messages().unwrap();
    assert_eq!(sent.len(), 1);
    assert_eq!(Some(sent[0].id), prepared.operation.message_id);
    assert_eq!(sent[0].sender, ids[0]);
    assert_eq!(sent[0].plaintext.as_slice(), b"durable");
    drop(a);
    let backup = dir.path().join("backup.db");
    std::fs::copy(dir.path().join("device0.db"), &backup).unwrap();
    *delivery.fail.lock().unwrap() = false;
    let mut a = Driver::new(
        Client::open(open(0).unwrap()).unwrap(),
        delivery.clone(),
        owner.clone(),
        DriverOptions::default(),
    )
    .unwrap();
    let retried = a.send_once(1, b"durable").unwrap();
    assert!(retried.upload.is_ok());
    assert_eq!(retried.operation.message_id, prepared.operation.message_id);
    let (cursor, sent) = a.client().storage().message_page(0, 32).unwrap();
    assert_eq!(sent.len(), 1);
    assert_eq!(sent[0].plaintext.as_slice(), b"durable");
    assert!(a
        .client()
        .storage()
        .message_page(cursor, 32)
        .unwrap()
        .1
        .is_empty());
    b.poll().unwrap();
    assert_eq!(b.client().storage().messages().unwrap().len(), 1);
    drop(a);
    let mut a = Driver::new(
        Client::open(open(0).unwrap()).unwrap(),
        delivery,
        owner,
        DriverOptions::default(),
    )
    .unwrap();
    assert_eq!(
        retried.operation,
        a.send_once(1, b"durable").unwrap().operation
    );
    a.client_mut().retire_sends_through(1).unwrap();
    assert_eq!(a.client().storage().messages().unwrap().len(), 1);
    drop(a);
    assert!(SqliteStore::open_with_key_store(&backup, keys, "device0").is_err());
}

#[test]
fn host_only_retirement_survives_uncertain_commits_and_preserves_future_operations() {
    for after in [false, true] {
        let (mut a, _, storage, _) = fixture();
        // No SDK intent exists for drafts cancelled in the native coordinator.
        {
            let mut state = storage.0.lock().unwrap();
            state.fail = Some((state.commits + 1, after));
        }
        assert!(a.client_mut().retire_sends_through(16).is_err());
        storage.0.lock().unwrap().fail = None;
        a = reopen(a);
        assert_eq!(a.client().send_operation(16).is_err(), after);
        a.client_mut().retire_sends_through(16).unwrap();
        let revision = storage.load().unwrap().unwrap().revision;
        a.client_mut().retire_sends_through(16).unwrap();
        a.client_mut().retire_sends_through(1).unwrap();
        assert_eq!(storage.load().unwrap().unwrap().revision, revision);
        assert!(matches!(a.send_once(16, b"cancelled"), Err(Error::Replay)));
        let later = a.client_mut().prepare_send(32, b"future").unwrap();
        a.client_mut().retire_sends_through(31).unwrap();
        assert_eq!(a.client().send_operation(32).unwrap(), Some(later));
        assert!(a.client_mut().retire_sends_through(40).is_err());
        a.flush().unwrap();
        a.client_mut().retire_sends_through(40).unwrap();
        a = reopen(a);
        assert!(matches!(a.send_once(32, b"future"), Err(Error::Replay)));
        assert!(a.send_once(41, b"still usable").unwrap().upload.is_ok());
    }
}

#[test]
fn retirement_keeps_a_sender_usable_beyond_the_journal_capacity() {
    let (mut a, _, storage, _) = fixture();
    // Real immutable ciphertexts are created and uploaded; bounded retirement
    // makes the 4096-operation limit a live-window limit, not a lifetime limit.
    for sequence in 1..=4097 {
        assert!(a
            .send_once(sequence, b"long conversation")
            .unwrap()
            .upload
            .is_ok());
        if sequence % 16 == 0 {
            a.client_mut().retire_sends_through(sequence).unwrap();
        }
    }
    a.client_mut().retire_sends_through(4097).unwrap();
    a = reopen(a);
    for sequence in [1, 16, 4096, 4097] {
        assert!(matches!(
            a.send_once(sequence, b"long conversation"),
            Err(Error::Replay)
        ));
    }
    assert!(a.send_once(4098, b"next message").unwrap().upload.is_ok());
    assert!(storage.load().unwrap().is_some());
}

#[test]
fn cancel_unuploaded_send_clears_live_and_archive_outbox_and_preserves_ratchet() {
    let (mut a, mut b, _, _) = fixture();
    let ids = [
        a.client().device_id().unwrap(),
        b.client().device_id().unwrap(),
    ];
    // Switch to Policy::AllRetained so prepare_send creates BOTH live (kind 3) and archive (kind 8) outbox records!
    a.change_members(&ids, Policy::AllRetained).unwrap();
    b.sync().unwrap();

    let prepared = a.client_mut().prepare_send(1, b"do not upload").unwrap();
    let msg_id = prepared.message_id.unwrap();
    assert!(prepared.upload_pending);
    let outbox_before = a.client().outbox().unwrap().len();
    assert!(
        outbox_before >= 2,
        "retained send must stage both live and archive outbox records"
    );
    assert!(a.client().send_operation_era(1).unwrap().is_some());

    // Cancel before upload -> removes BOTH live (kind 3) and archive (kind 8) records while preserving
    // any shared control records (e.g. sender updates / directory records), leaves ratchet intact, allows retirement!
    assert_eq!(a.client_mut().cancel_unuploaded_send(1).unwrap(), Some(msg_id));
    assert_eq!(a.client_mut().cancel_unuploaded_send(1).unwrap(), Some(msg_id)); // idempotent
    assert!(a.client().send_operation_cancelled(1).unwrap());
    let remaining_outbox = a.client().outbox().unwrap();
    assert!(!remaining_outbox.iter().any(|o| o.id == msg_id));
    assert_eq!(
        remaining_outbox.len(),
        outbox_before - 2,
        "cancelling retained send must remove exactly both live and paired archive records"
    );
    assert!(!a.client().send_operation(1).unwrap().unwrap().upload_pending);
    assert!(matches!(a.send_once(1, b"do not upload"), Err(Error::Replay)));
    a.client_mut().retire_sends_through(1).unwrap();
    // Flushing shared control records succeeds and delivers ZERO messages to Bob!
    a.flush().unwrap();
    b.poll().unwrap();
    assert!(b.client().storage().0.lock().unwrap().store.messages().is_empty());

    // Next send uses the next ratchet counter cleanly and recipient b decrypts it without desync!
    let sent2 = a.send_once(2, b"second after cancel").unwrap();
    assert!(sent2.upload.is_ok());
    // Already-uploaded send CANNOT be cancelled!
    assert!(matches!(
        a.client_mut().cancel_unuploaded_send(2),
        Err(Error::Conflict)
    ));
    b.poll().unwrap();
    let b_guard = b.client().storage().0.lock().unwrap();
    let received: Vec<&[u8]> = b_guard
        .store
        .messages()
        .iter()
        .map(|m| m.plaintext.as_slice())
        .collect();
    assert_eq!(received, vec![b"second after cancel".as_slice()]);
}

#[test]
fn a_failing_upload_does_not_hold_back_what_others_sent() {
    let (alice, mut bob, _, delivery) = fixture();
    let (client, transport, authority) = alice.into_parts();
    let one_by_one = DriverOptions {
        mailbox_page: 1,
        ..DriverOptions::default()
    };
    let mut alice = Driver::new(client, transport, authority, one_by_one.clone()).unwrap();
    for _ in 0..32 {
        if !alice.poll().unwrap().mailbox_more {
            break;
        }
    }
    let received = |d: &Device| d.client().storage().0.lock().unwrap().store.messages().len();
    for n in 1..=4 {
        bob.send(&[n]).unwrap();
    }
    *delivery.fail.lock().unwrap() = true;
    assert!(alice.send_once(100, b"queued").unwrap().upload.is_err());
    let before = received(&alice);
    // Each poll reads one more, also after a restart.
    for n in 1..=2 {
        let report = alice.poll_delivery().unwrap();
        assert!(matches!(report.upload_error, Some(Error::Storage(_))));
        assert_eq!(received(&alice), before + n);
    }
    let (client, transport, authority) = alice.into_parts();
    let client = Client::open(client.into_store()).unwrap();
    let mut alice = Driver::new(client, transport, authority, one_by_one).unwrap();
    // `poll` returns the error, but has kept the page and its place.
    for n in 3..=4 {
        assert!(alice.poll().is_err());
        assert_eq!(received(&alice), before + n);
    }
    assert!(alice.client().send_operation(100).unwrap().unwrap().upload_pending);
    *delivery.fail.lock().unwrap() = false;
    assert!(alice.poll_delivery().unwrap().upload_error.is_none());
    assert!(!alice.client().send_operation(100).unwrap().unwrap().upload_pending);
}
