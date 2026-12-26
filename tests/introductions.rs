use coppice_client::{
    account::DeviceAccount,
    identity::{introduction::*, AccountIdentity, AccountStatement},
    Error, MemoryStore, ReceivedMessage, Result, Snapshot, Store, MAX_INTRODUCTION_BYTES,
};
use std::sync::{Arc, Mutex};

#[test]
fn offer_pool_resumes_publication_and_preserves_rejections_until_acknowledged() {
    let (_, device, statement) = user(5);
    let local = IntroductionAccount::new(&device, &statement).unwrap();
    let store = FaultStore::default();
    let mut inbox = IntroductionInbox::create(store.clone(), local).unwrap();
    let rows = inbox.offers_to_publish(local, 2, 1000).unwrap();
    assert_eq!(rows.len(), 2);
    let first = rows[0].offer.id(&statement);
    let second = rows[1].offer.id(&statement);
    inbox.published(local, 0, first).unwrap();
    drop(inbox);
    let mut inbox = IntroductionInbox::open(store, local).unwrap();
    let missing = inbox.offers_to_publish(local, 2, 1001).unwrap();
    assert_eq!(missing.len(), 1);
    assert_eq!(missing[0].offer.signature, rows[1].offer.signature);
    inbox.published(local, 1, second).unwrap();
    let receipt = [55; 32];
    assert!(inbox.discard_unopened(local, 0, second, receipt).is_err());
    inbox.discard_unopened(local, 0, first, receipt).unwrap();
    assert!(inbox.offers_to_publish(local, 2, 1002).unwrap().is_empty());
    assert!(inbox.acknowledged(local, 0, first, [1; 32]).is_err());
    inbox.acknowledged(local, 0, first, receipt).unwrap();
    let renewed = inbox.offers_to_publish(local, 2, 1003).unwrap();
    assert_eq!(renewed.len(), 1);
    assert_eq!(renewed[0].previous, Some(first));
    assert!(inbox.published(local, 0, first).is_err());
    assert!(inbox.acknowledged(local, 0, first, receipt).is_err());
}

#[derive(Clone, Default)]
struct FaultStore(Arc<Mutex<(MemoryStore, bool)>>);
impl Store for FaultStore {
    fn load(&self) -> Result<Option<Snapshot>> {
        self.0.lock().unwrap().0.load()
    }
    fn commit(
        &mut self,
        expected: Option<u64>,
        next: Snapshot,
        messages: &[ReceivedMessage<'_>],
    ) -> Result<()> {
        let mut state = self.0.lock().unwrap();
        state.0.commit(expected, next, messages)?;
        if std::mem::take(&mut state.1) {
            return Err(Error::Storage("lost commit reply".into()));
        }
        Ok(())
    }
}
fn user(seed: u8) -> (AccountIdentity, DeviceAccount, AccountStatement) {
    let root = AccountIdentity::from_seed("private.contacts", &[seed; 64]).unwrap();
    let mut device = DeviceAccount::create(&root, [13; 32]).unwrap();
    let statement = device.enrollment(&root, None).unwrap();
    device.observe(&statement).unwrap();
    (root, device, statement)
}
fn reservation() -> OfferReservation {
    OfferReservation {
        slot: 3,
        issuance: [44; 32],
        previous: None,
        issued: 1000,
        expires: 2000,
    }
}

#[test]
fn addressed_account_devices_exchange_once_and_recheck_current_authorization() {
    let (root, mut first, original) = user(10);
    let mut second = DeviceAccount::create(&root, original.deployment).unwrap();
    second.observe(&original).unwrap();
    let current = second.enrollment(&root, Some(&original)).unwrap();
    first.observe(&current).unwrap();
    second.observe(&current).unwrap();
    let sender = IntroductionAccount::new(&first, &current).unwrap();
    let receiver = IntroductionAccount::new(&second, &current).unwrap();
    let first_id = first.authorization().id();
    let second_id = second.authorization().id();
    let out_store = FaultStore::default();
    let in_store = FaultStore::default();
    let mut out = IntroductionInbox::create(out_store.clone(), sender).unwrap();
    let mut inbox = IntroductionInbox::create(in_store.clone(), receiver).unwrap();
    let offer = inbox.prepare(receiver, reservation(), 1000).unwrap();
    let message = || IntroductionMessage {
        operation: [32; 32],
        expires: 1250,
        body: b"private application record",
    };
    assert!(out.send(sender, &current, &offer, message(), 1000).is_err());
    assert!(out
        .send_to_device(sender, first_id, &offer, message(), 1000)
        .is_err());
    let (_, third, foreign) = user(11);
    let third_local = IntroductionAccount::new(&third, &foreign).unwrap();
    let mut foreign_inbox = IntroductionInbox::create(FaultStore::default(), third_local).unwrap();
    let foreign_offer = foreign_inbox
        .prepare(third_local, reservation(), 1000)
        .unwrap();
    assert!(out
        .send_to_device(
            sender,
            third.authorization().id(),
            &foreign_offer,
            message(),
            1000
        )
        .is_err());

    let packet = out
        .send_to_device(sender, second_id, &offer, message(), 1000)
        .unwrap();
    let receipt = packet.receipt(&current);
    packet.verify_device(&current, &offer, 1000).unwrap();
    assert!(packet.verify(&current, &current, &offer, 1000).is_err());
    assert!(packet.verify_device(&original, &offer, 1000).is_err());
    assert!(inbox.receive(receiver, &current, &packet, 1000).is_err());
    assert!(inbox
        .receive_from_device(receiver, second_id, &packet, 1000)
        .is_err());
    assert!(inbox
        .receive_from_device(receiver, third.authorization().id(), &packet, 1000)
        .is_err());
    let mut changed = packet.clone();
    changed.ciphertext[30] ^= 1;
    assert!(inbox
        .receive_from_device(receiver, first_id, &changed, 1000)
        .is_err());

    drop(out);
    let mut out = IntroductionInbox::open(out_store, sender).unwrap();
    let retry = out
        .send_to_device(sender, second_id, &offer, message(), 1001)
        .unwrap();
    assert_eq!(retry.signature, packet.signature);
    assert_eq!(retry.ciphertext, packet.ciphertext);
    assert!(out
        .send_to_device(
            sender,
            second_id,
            &offer,
            IntroductionMessage {
                body: b"changed operation",
                ..message()
            },
            1001
        )
        .is_err());
    assert!(out
        .send(sender, &foreign, &foreign_offer, message(), 1001)
        .is_err());

    // The invalid envelope above advanced the clock to 1000 before checking
    // its signature. The next uncertain commit consumes the one-use key.
    in_store.0.lock().unwrap().1 = true;
    assert!(inbox
        .receive_from_device(receiver, first_id, &retry, 1000)
        .is_err());
    drop(inbox);
    let mut inbox = IntroductionInbox::open(in_store, receiver).unwrap();
    let opened = inbox.pending(receiver, offer.slot, receipt).unwrap();
    assert_eq!(opened.body.as_slice(), message().body);
    assert!(
        matches!(opened.state, IntroductionState::Received {sender, device, ..}
        if sender == current.account_id() && device == first_id)
    );
    assert_eq!(
        inbox
            .receive_from_device(receiver, first_id, &retry, 1300)
            .unwrap()
            .body
            .as_slice(),
        message().body
    );
    let revoked = root
        .statement(
            current.deployment,
            Some(&current),
            vec![second.authorization()],
        )
        .unwrap();
    second.observe(&revoked).unwrap();
    let receiver = IntroductionAccount::new(&second, &revoked).unwrap();
    assert!(inbox
        .receive_from_device(receiver, first_id, &retry, 1300)
        .is_err());
    assert!(packet.verify_device(&revoked, &offer, 1001).is_err());
}

#[test]
fn one_use_key_receipt_immutable_retry_and_expiry_survive_reopen() {
    let (_, alice, a) = user(1);
    let (_, bob, b) = user(2);
    let me = IntroductionAccount::new(&alice, &a).unwrap();
    let peer = IntroductionAccount::new(&bob, &b).unwrap();
    let s = FaultStore::default();
    let r = FaultStore::default();
    let mut out = IntroductionInbox::create(s.clone(), me).unwrap();
    let mut inbox = IntroductionInbox::create(r.clone(), peer).unwrap();
    let offer = inbox.prepare(peer, reservation(), 1000).unwrap();
    let id = offer.id(&b);
    assert_eq!(
        offer.signature,
        inbox.prepare(peer, reservation(), 1000).unwrap().signature
    );
    assert!(inbox
        .prepare(
            peer,
            OfferReservation {
                issuance: [22; 32],
                ..reservation()
            },
            1000
        )
        .is_err());
    let body = vec![0xab; MAX_INTRODUCTION_BYTES];
    let message = || IntroductionMessage {
        operation: [9; 32],
        expires: 1300,
        body: &body,
    };
    let packet = out.send(me, &b, &offer, message(), 1001).unwrap();
    let receipt = packet.receipt(&a);
    drop(out);
    let mut out = IntroductionInbox::open(s, me).unwrap();
    let duplicate = out.send(me, &b, &offer, message(), 1010).unwrap();
    assert_eq!(
        serde_json::to_vec(&packet).unwrap(),
        serde_json::to_vec(&duplicate).unwrap()
    );
    assert!(out
        .send(
            me,
            &b,
            &offer,
            IntroductionMessage {
                body: b"changed",
                ..message()
            },
            1010
        )
        .is_err());
    let other = out
        .send(
            me,
            &b,
            &offer,
            IntroductionMessage {
                operation: [8; 32],
                ..message()
            },
            1010,
        )
        .unwrap();
    let mut broken = packet.clone();
    broken.ciphertext[12] ^= 1;
    assert!(inbox.receive(peer, &a, &broken, 1010).is_err());
    // Make the clock current before injecting an uncertain key-erasure commit.
    r.0.lock().unwrap().1 = true;
    assert!(inbox.receive(peer, &a, &packet, 1010).is_err());
    drop(inbox);
    let mut inbox = IntroductionInbox::open(r.clone(), peer).unwrap();
    assert_eq!(
        inbox.pending(peer, 3, receipt).unwrap().body.as_slice(),
        body
    );
    assert!(inbox.receive(peer, &a, &other, 1011).is_err());
    assert_eq!(
        inbox
            .receive(peer, &a, &packet, 2001)
            .unwrap()
            .body
            .as_slice(),
        body
    );
    assert!(inbox.retire(peer, 3, id, None, 2001).is_err());
    assert!(inbox.retire(peer, 3, id, Some([1; 32]), 2001).is_err());
    inbox.retire(peer, 3, id, Some(receipt), 2001).unwrap();
    inbox.retire(peer, 3, id, Some(receipt), 2001).unwrap();
    assert!(inbox.pending(peer, 3, receipt).is_err());
    assert!(inbox.prepare(peer, reservation(), 1000).is_err());
    let next = inbox
        .prepare(
            peer,
            OfferReservation {
                slot: 3,
                previous: Some(id),
                issuance: [45; 32],
                issued: 2001,
                expires: 2300,
            },
            2001,
        )
        .unwrap();
    assert_ne!(next.public_key, offer.public_key);
    assert!(inbox.retire(peer, 3, id, Some(receipt), 2001).is_err());
    assert!(inbox.receive(peer, &a, &packet, 2002).is_err());
    assert!(out.forget_outgoing(me, [9; 32], receipt, 1200).is_err());
    out.forget_outgoing(me, [9; 32], receipt, 2002).unwrap();
    assert!(out.send(me, &b, &offer, message(), 1001).is_err());
    assert_eq!(out.prune_outgoing(me, 1000, 2002).unwrap(), 0);
    assert_eq!(out.prune_outgoing(me, 1000, 2300).unwrap(), 1);
    assert!(out.outgoing(me, [8; 32]).unwrap().is_none());
}

#[test]
fn both_current_account_devices_authorize_introductions_and_peer_pins_survive_removal() {
    let (ar, alice, a) = user(3);
    let (br, bob, b) = user(4);
    let me = IntroductionAccount::new(&alice, &a).unwrap();
    let peer = IntroductionAccount::new(&bob, &b).unwrap();
    let mut out = IntroductionInbox::create(MemoryStore::default(), me).unwrap();
    let mut inbox = IntroductionInbox::create(MemoryStore::default(), peer).unwrap();
    let offer = inbox.prepare(peer, reservation(), 1000).unwrap();
    let message = || IntroductionMessage {
        operation: [2; 32],
        expires: 1200,
        body: b"initial signed owner anchor",
    };
    let packet = out.send(me, &b, &offer, message(), 1001).unwrap();
    let mut substituted = offer.clone();
    substituted.public_key[0] ^= 1;
    assert!(out.send(me, &b, &substituted, message(), 1001).is_err());
    let rap = ar.statement([13; 32], Some(&a), vec![]).unwrap();
    let rbp = br.statement([13; 32], Some(&b), vec![]).unwrap();
    assert!(out.send(me, &rbp, &offer, message(), 1002).is_err());
    assert!(out.send(me, &b, &offer, message(), 1002).is_err());
    assert!(inbox.receive(peer, &rap, &packet, 1002).is_err());
    assert!(inbox.receive(peer, &a, &packet, 1002).is_err());
    assert!(inbox.receive(me, &a, &packet, 1002).is_err());
    assert!(IntroductionAccount::new(&alice, &rap).is_err());
    assert!(inbox.retire(peer, 3, offer.id(&b), None, 1002).is_err());
    inbox.retire(peer, 3, offer.id(&b), None, 2001).unwrap();
}

#[test]
fn an_offer_from_a_slightly_fast_clock_is_accepted() {
    let (_, device, statement) = user(30);
    let local = IntroductionAccount::new(&device, &statement).unwrap();
    let mut inbox = IntroductionInbox::create(FaultStore::default(), local).unwrap();
    let offer = inbox.prepare(local, reservation(), 1000).unwrap();
    offer.verify(&statement, 1000 - 300).unwrap();
    assert!(offer.verify(&statement, 1000 - 301).is_err());
    offer.verify(&statement, 1999).unwrap();
    assert!(offer.verify(&statement, 2000).is_err());
}

#[test]
fn a_corrected_clock_allows_introductions_again() {
    let (_, alice, a) = user(40);
    let (_, bob, b) = user(41);
    let me = IntroductionAccount::new(&alice, &a).unwrap();
    let peer = IntroductionAccount::new(&bob, &b).unwrap();
    let mut out = IntroductionInbox::create(FaultStore::default(), me).unwrap();
    let store = FaultStore::default();
    let mut inbox = IntroductionInbox::create(store.clone(), peer).unwrap();
    const NOW: u64 = 1_000_000;
    let year = 365 * 86_400;

    // Bob's clock is a year ahead, and so is the offer that he makes.
    let ahead = inbox.offers_to_publish(peer, 1, NOW + year).unwrap();
    inbox.published(peer, 0, ahead[0].offer.id(&b)).unwrap();
    assert!(ahead[0].offer.verify(&b, NOW).is_err());
    drop(inbox);

    // A small step back changes nothing.
    let mut inbox = IntroductionInbox::open(store, peer).unwrap();
    assert!(inbox
        .offers_to_publish(peer, 1, NOW + year - 300)
        .unwrap()
        .is_empty());

    // Once the clock is right, a usable offer takes the place of the other.
    let offers = inbox.offers_to_publish(peer, 1, NOW).unwrap();
    assert_eq!(offers.len(), 1);
    assert_eq!(offers[0].previous, Some(ahead[0].offer.id(&b)));
    assert_eq!(offers[0].offer.issued, NOW);

    // The same holds for the clock of the one who writes.
    let message = || IntroductionMessage {
        operation: [32; 32],
        expires: NOW + 1000,
        body: b"private application record",
    };
    let offer = &offers[0].offer;
    assert!(out.send(me, &b, offer, message(), NOW + year).is_err());
    let packet = out.send(me, &b, offer, message(), NOW).unwrap();
    let opened = inbox.receive(peer, &a, &packet, NOW + 1).unwrap();
    assert_eq!(opened.body.as_slice(), message().body);

    // The time does not decide whether an introduction can be opened twice.
    let receipt = packet.receipt(&a);
    inbox
        .retire(peer, 0, offer.id(&b), Some(receipt), NOW + 2)
        .unwrap();
    assert!(inbox.receive(peer, &a, &packet, NOW - 1000).is_err());
}
