use coppice::*;
use std::collections::BTreeMap;

type Device = Client<MemoryStore>;
#[derive(Default)]
struct Network {
    objects: BTreeMap<Id, Vec<u8>>,
    selectors: BTreeMap<Id, Vec<Id>>,
    notifications: Vec<(Id, Id)>,
    positions: BTreeMap<Id, usize>,
}
impl Network {
    fn upload(&mut self, d: &mut Device) {
        for o in d.outbox().unwrap() {
            self.objects.insert(o.id, o.bytes);
            let ids = self.selectors.entry(o.selector).or_default();
            if !ids.contains(&o.id) {
                ids.push(o.id);
                if let Some(mailbox) = o.mailbox {
                    self.notifications.push((mailbox, o.id));
                }
            }
            d.acknowledge(o.id).unwrap();
        }
    }
    fn fetch(&self, f: &Fetch) -> Vec<Vec<u8>> {
        answer_fetch(f, |selector| {
            Ok(if let Some(b) = self.objects.get(&selector) {
                vec![b.clone()]
            } else {
                self.selectors
                    .get(&selector)
                    .into_iter()
                    .flatten()
                    .map(|id| self.objects[id].clone())
                    .collect()
            })
        })
        .unwrap()
    }
    fn ingest(&self, d: &mut Device, b: &[u8]) -> Vec<Event> {
        let events = d.receive(b).unwrap();
        self.resolve(d, events)
    }
    fn resolve(&self, d: &mut Device, mut events: Vec<Event>) -> Vec<Event> {
        let mut cursor = 0;
        while cursor < events.len() && cursor < 1000 {
            if let Event::Fetch(ref f) = events[cursor] {
                for b in self.fetch(f) {
                    match d.receive(&b) {
                        Ok(e) => events.extend(e),
                        Err(Error::Replay) => (),
                        Err(e) => panic!("dependency: {e:?}"),
                    }
                }
            }
            cursor += 1;
        }
        assert!(cursor < 1000);
        events
    }
    fn poll(&mut self, d: &mut Device) -> Vec<Event> {
        let id = d.device_id().unwrap();
        let pos = *self.positions.get(&id).unwrap_or(&0);
        let inbox = d.inbox().unwrap().selector;
        let mut result = Vec::new();
        for (mailbox, obj) in &self.notifications[pos..] {
            if *mailbox == inbox {
                match d.receive(&self.objects[obj]) {
                    Ok(e) => {
                        for event in e {
                            if let Event::Fetch(ref f) = event {
                                for b in self.fetch(f) {
                                    result.extend(self.ingest(d, &b));
                                }
                            }
                            result.push(event);
                        }
                    }
                    Err(Error::Replay) => (),
                    Err(e) => panic!("poll: {e:?}"),
                }
            }
        }
        self.positions.insert(id, self.notifications.len());
        result
    }
    fn setup(
        &mut self,
        devices: &mut [Device],
        authority: &mut TrustedAuthority,
        publisher: usize,
        producer: Id,
        tickets: u32,
    ) {
        let offers: Vec<_> = devices.iter().map(|d| d.join_request().unwrap()).collect();
        let req = devices[publisher]
            .prepare_cohort(&offers, producer, tickets)
            .unwrap();
        let approval = authority.approve_setup(&req).unwrap();
        let fetches = devices[publisher].complete_cohort(approval).unwrap();
        self.upload(&mut devices[publisher]);
        for d in devices.iter_mut() {
            let mut imported = false;
            for f in &fetches {
                for b in self.fetch(f) {
                    match d.receive(&b) {
                        Ok(events) => {
                            let events = self.resolve(d, events);
                            imported |= events
                                .iter()
                                .any(|e| matches!(e, Event::InventoryInstalled { .. }));
                        }
                        Err(Error::Unauthorized) => (),
                        Err(e) => panic!("setup: {e:?}"),
                    }
                }
            }
            assert!(imported);
            self.upload(d);
        }
        for d in devices {
            self.poll(d);
        }
    }
    fn era(
        &mut self,
        devices: &mut [Device],
        authority: &mut TrustedAuthority,
        author: usize,
        members: &[Id],
    ) {
        self.era_policy(devices, authority, author, members, Policy::None)
    }
    fn era_policy(
        &mut self,
        devices: &mut [Device],
        authority: &mut TrustedAuthority,
        author: usize,
        members: &[Id],
        policy: Policy,
    ) {
        let req = devices[author].prepare_era(members, policy).unwrap();
        let cert = authority.approve(&req).unwrap();
        devices[author].complete_era(cert).unwrap();
        self.upload(&mut devices[author]);
        for d in devices {
            if !members.contains(&d.device_id().unwrap()) {
                continue;
            }
            let request = d.begin_sync().unwrap();
            let head = authority.latest(&request).unwrap();
            let fetches = d.finish_sync(head).unwrap();
            let mut installed = false;
            for f in fetches {
                for b in self.fetch(&f) {
                    let events = self.ingest(d, &b);
                    installed |= events
                        .iter()
                        .any(|e| matches!(e, Event::EraInstalled { .. }));
                }
            }
            assert!(installed);
        }
    }
}
fn group(n: usize) -> (TrustedAuthority, Vec<Device>, Network) {
    let auth = TrustedAuthority::new();
    let config = GroupConfig::new(auth.public_key(), Limits::default()).unwrap();
    let devices = (0..n)
        .map(|_| Client::create(MemoryStore::default(), config.clone()).unwrap())
        .collect();
    (auth, devices, Network::default())
}
fn ids(ds: &[Device]) -> Vec<Id> {
    ds.iter().map(|d| d.device_id().unwrap()).collect()
}
#[test]
fn group_send_reorder_restart_and_immutable_retry() {
    let (mut auth, mut ds, mut net) = group(3);
    let members = ids(&ds);
    net.setup(&mut ds, &mut auth, 0, members[0], 8);
    net.era(&mut ds, &mut auth, 0, &members);
    let a = ds[0].encrypt(b"first").unwrap();
    let b = ds[0].encrypt(b"second").unwrap();
    let out = ds[0].outbox().unwrap();
    assert!(out.iter().any(|o| o.id == a.id && o.bytes == a.bytes));
    let events = net.ingest(&mut ds[1], &b.bytes);
    assert!(events
        .iter()
        .any(|e| matches!(e,Event::Message{plaintext,..} if plaintext.as_slice()==b"second")));
    let state = std::mem::replace(
        &mut ds[1],
        Client::create(
            MemoryStore::default(),
            GroupConfig::new(auth.public_key(), Limits::default()).unwrap(),
        )
        .unwrap(),
    )
    .into_store();
    ds[1] = Client::open(state).unwrap();
    let events = net.ingest(&mut ds[1], &a.bytes);
    assert!(events
        .iter()
        .any(|e| matches!(e,Event::Message{plaintext,..} if plaintext.as_slice()==b"first")));
    assert!(matches!(ds[1].receive(&a.bytes), Err(Error::Replay)));
    let req = ds[1].begin_sync().unwrap();
    assert!(ds[1]
        .finish_sync(auth.latest(&req).unwrap())
        .unwrap()
        .is_empty());
    let c = ds[0].encrypt(b"third").unwrap();
    net.ingest(&mut ds[1], &c.bytes);
}
#[test]
fn removal_latest_entry_and_inventory_exhaustion() {
    let (mut auth, mut ds, mut net) = group(3);
    let members = ids(&ds);
    for i in 0..3 {
        net.setup(&mut ds, &mut auth, i, members[0], 3);
    }
    net.era(&mut ds, &mut auth, 0, &members);
    let survivors = members[..2].to_vec();
    net.era(&mut ds, &mut auth, 0, &survivors);
    let msg = ds[0].encrypt(b"after removal").unwrap();
    net.ingest(&mut ds[1], &msg.bytes);
    assert!(
        !matches!(ds[2].receive(&msg.bytes),Ok(ref e) if e.iter().any(|e|matches!(e,Event::Message{..})))
    );
    let mut successful = 0;
    loop {
        match ds[0].prepare_era(&survivors, Policy::None) {
            Ok(req) => {
                let cert = auth.approve(&req).unwrap();
                let fetches = ds[0].complete_era(cert).unwrap();
                net.upload(&mut ds[0]);
                for f in fetches {
                    for b in net.fetch(&f) {
                        match ds[0].receive(&b) {
                            Ok(events) => {
                                for e in events {
                                    if let Event::Fetch(f) = e {
                                        for b in net.fetch(&f) {
                                            net.ingest(&mut ds[0], &b);
                                        }
                                    }
                                }
                            }
                            Err(Error::Unauthorized | Error::Replay) => (),
                            Err(e) => panic!("{e:?}"),
                        }
                    }
                }
                for (era, _) in ds[0].retained_eras().unwrap() {
                    ds[0].forget_era(era).unwrap();
                }
                successful += 1;
            }
            Err(Error::Inventory) => break,
            Err(e) => panic!("{e:?}"),
        }
    }
    assert!(successful > 0);
    assert!(ds[0].encrypt(b"current lane still works").is_ok());
    // Offline survivor skips intermediate eras and opens only the latest prepared entry.
    let req = ds[1].begin_sync().unwrap();
    let fetches = ds[1].finish_sync(auth.latest(&req).unwrap()).unwrap();
    let mut installed = false;
    for f in fetches {
        for b in net.fetch(&f) {
            let e = net.ingest(&mut ds[1], &b);
            installed |= e.iter().any(|e| matches!(e, Event::EraInstalled { .. }));
        }
    }
    assert!(installed);
    let now = ds[1].encrypt(b"back online").unwrap();
    net.ingest(&mut ds[0], &now.bytes);
}
#[test]
fn tree_entropy_and_reordered_sender_dependencies() {
    let (mut auth, mut ds, mut net) = group(2);
    let members = ids(&ds);
    net.setup(&mut ds, &mut auth, 0, members[0], 5);
    net.era(&mut ds, &mut auth, 0, &members);
    let contribution = ds[0].contribute().unwrap();
    net.upload(&mut ds[0]);
    for d in &mut ds {
        let e = net.poll(d);
        assert!(e.iter().any(
            |e| matches!(e,Event::ContributionInstalled{contribution:id} if *id==contribution)
        ));
    }
    let update = ds[0].update_sender(&[contribution]).unwrap();
    let message = ds[0].encrypt(b"recovered lane").unwrap();
    let events = ds[1].receive(&message.bytes).unwrap();
    assert!(events.iter().any(|e| matches!(e, Event::Fetch(_))));
    let events = net.ingest(&mut ds[1], &update.bytes);
    assert!(events.iter().any(
        |e| matches!(e,Event::Message{plaintext,..} if plaintext.as_slice()==b"recovered lane")
    ));
    assert!(matches!(
        ds[0].update_sender(&[contribution]),
        Err(Error::Replay)
    ));
    // Bob independently consumes the same event's different leaf.
    let b = ds[1].update_sender(&[contribution]).unwrap();
    net.ingest(&mut ds[0], &b.bytes);
    let message = ds[1].encrypt(b"independent lane").unwrap();
    net.ingest(&mut ds[0], &message.bytes);
}
#[test]
fn tampered_payload_does_not_advance_receive_ratchet() {
    let (mut auth, mut ds, mut net) = group(2);
    let members = ids(&ds);
    net.setup(&mut ds, &mut auth, 0, members[0], 3);
    net.era(&mut ds, &mut auth, 0, &members);
    let msg = ds[0].encrypt(b"authentic").unwrap();
    let mut bad = msg.bytes.clone();
    *bad.last_mut().unwrap() ^= 1;
    assert!(ds[1].receive(&bad).is_err());
    let events = net.ingest(&mut ds[1], &msg.bytes);
    assert!(events.iter().any(|e| matches!(e, Event::Message { .. })));
}

#[test]
fn separate_recipient_bound_history_preserves_original_authorship() {
    let (mut auth, mut ds, mut net) = group(3);
    let members = ids(&ds);
    net.setup(&mut ds[..2], &mut auth, 0, members[0], 6);
    net.era_policy(
        &mut ds[..2],
        &mut auth,
        0,
        &members[..2],
        Policy::AllRetained,
    );
    let msg = ds[1].encrypt(b"Bob's old message").unwrap();
    net.ingest(&mut ds[0], &msg.bytes);
    net.upload(&mut ds[1]);
    net.setup(&mut ds, &mut auth, 2, members[0], 6);
    net.era_policy(&mut ds, &mut auth, 0, &members, Policy::AllRetained);
    assert!(ds[2]
        .history_requests(HistoryRange {
            first_era: 0,
            last_era: 1
        })
        .unwrap()
        .is_empty());
    let fresh = ds[2].encrypt(b"live before history").unwrap();
    net.ingest(&mut ds[0], &fresh.bytes);
    let recipient = ds[2].join_request().unwrap();
    let grant = ds[0]
        .grant_history(
            &recipient,
            HistoryRange {
                first_era: 0,
                last_era: 0,
            },
        )
        .unwrap();
    net.upload(&mut ds[0]);
    assert!(matches!(
        ds[1].receive(&grant.bytes),
        Err(Error::Unauthorized)
    ));
    let events = net.ingest(&mut ds[2], &grant.bytes);
    assert!(events
        .iter()
        .any(|e| matches!(e, Event::HistoryGranted { records: 1 })));
    let requests = ds[2]
        .history_requests(HistoryRange {
            first_era: 0,
            last_era: 0,
        })
        .unwrap();
    assert_eq!(requests.len(), 1);
    let mut imported = false;
    for request in requests {
        for bytes in net.fetch(&request) {
            let events = net.ingest(&mut ds[2], &bytes);
            imported|=events.iter().any(|e|matches!(e,Event::HistoryMessage{sender,plaintext,..} if *sender==members[1]&&plaintext.as_slice()==b"Bob's old message"));
        }
    }
    assert!(imported);
    assert!(ds[2].encrypt(b"live after history").is_ok());
}
#[test]
fn history_windows_use_authenticated_eras_and_none_cannot_be_exported() {
    let (mut auth, mut ds, mut net) = group(2);
    let members = ids(&ds);
    net.setup(&mut ds, &mut auth, 0, members[0], 8);
    net.era_policy(&mut ds, &mut auth, 0, &members, Policy::Window { eras: 1 });
    let old = ds[0].encrypt(b"too old later").unwrap();
    net.ingest(&mut ds[1], &old.bytes);
    net.era_policy(&mut ds, &mut auth, 0, &members, Policy::Window { eras: 1 });
    let recent = ds[0].encrypt(b"recent").unwrap();
    net.ingest(&mut ds[1], &recent.bytes);
    net.era_policy(&mut ds, &mut auth, 0, &members, Policy::Window { eras: 1 });
    let offer = ds[1].join_request().unwrap();
    assert!(matches!(
        ds[0].grant_history(
            &offer,
            HistoryRange {
                first_era: 0,
                last_era: 1
            }
        ),
        Err(Error::Unauthorized)
    ));
    assert!(ds[0]
        .grant_history(
            &offer,
            HistoryRange {
                first_era: 1,
                last_era: 1
            }
        )
        .is_ok());
    net.era(&mut ds, &mut auth, 0, &members);
    let offer = ds[1].join_request().unwrap();
    assert!(matches!(
        ds[0].grant_history(
            &offer,
            HistoryRange {
                first_era: 0,
                last_era: 3
            }
        ),
        Err(Error::Unauthorized)
    ));
}

#[test]
fn concurrent_producers_and_normal_sends_automatically_update_independent_lanes() {
    let (mut auth, mut ds, mut net) = group(2);
    let members = ids(&ds);
    for producer in &members {
        net.setup(&mut ds, &mut auth, 0, *producer, 4);
    }
    net.era(&mut ds, &mut auth, 0, &members);
    let old = ds[0].current_era().unwrap();
    ds[0].contribute().unwrap();
    ds[1].contribute().unwrap();
    for d in &mut ds {
        net.upload(d);
    }
    for d in &mut ds {
        net.poll(d);
    }
    let a = ds[0].encrypt(b"automatic Alice update").unwrap();
    let b = ds[1].encrypt(b"automatic Bob update").unwrap();
    assert!(!a.dependencies.is_empty());
    assert!(!b.dependencies.is_empty());
    for d in &mut ds {
        net.upload(d);
    }
    let events = net.ingest(&mut ds[1], &a.bytes);
    assert!(events.iter().any(|e|matches!(e,Event::Message{plaintext,..} if plaintext.as_slice()==b"automatic Alice update")));
    let events = net.ingest(&mut ds[0], &b.bytes);
    assert!(events.iter().any(|e|matches!(e,Event::Message{plaintext,..} if plaintext.as_slice()==b"automatic Bob update")));
    assert_eq!(old, ds[0].current_era().unwrap());
}
#[test]
fn rotating_authors_resolve_membership_races_through_finality() {
    let (mut auth, mut ds, mut net) = group(2);
    let members = ids(&ds);
    for producer in &members {
        net.setup(&mut ds, &mut auth, 0, *producer, 5);
    }
    net.era(&mut ds, &mut auth, 0, &members);
    let alice = ds[0].prepare_era(&members, Policy::None).unwrap();
    let bob = ds[1].prepare_era(&members, Policy::None).unwrap();
    let cert = auth.approve(&alice).unwrap();
    assert!(matches!(auth.approve(&bob), Err(Error::Conflict)));
    ds[0].complete_era(cert).unwrap();
    net.upload(&mut ds[0]);
    for d in &mut ds {
        let request = d.begin_sync().unwrap();
        for f in d.finish_sync(auth.latest(&request).unwrap()).unwrap() {
            for bytes in net.fetch(&f) {
                net.ingest(d, &bytes);
            }
        }
    }
    net.era(&mut ds, &mut auth, 1, &members);
    assert!(ds[1].encrypt(b"replacement author").is_ok());
}
#[test]
fn skipped_key_limit_failure_keeps_authentic_messages_receivable() {
    let mut auth = TrustedAuthority::new();
    let limits = Limits {
        skipped_global: 1,
        skipped_per_sender: 1,
        ..Limits::default()
    };
    let cfg = GroupConfig::new(auth.public_key(), limits).unwrap();
    let mut ds: Vec<_> = (0..2)
        .map(|_| Client::create(MemoryStore::default(), cfg.clone()).unwrap())
        .collect();
    let mut net = Network::default();
    let members = ids(&ds);
    net.setup(&mut ds, &mut auth, 0, members[0], 3);
    net.era(&mut ds, &mut auth, 0, &members);
    let first = ds[0].encrypt(b"zero").unwrap();
    let middle = ds[0].encrypt(b"one").unwrap();
    let last = ds[0].encrypt(b"two").unwrap();
    assert!(matches!(ds[1].receive(&last.bytes), Err(Error::Limit)));
    net.ingest(&mut ds[1], &first.bytes);
    net.ingest(&mut ds[1], &last.bytes);
    net.ingest(&mut ds[1], &middle.bytes);
}

/// Two devices, and messages of the first one that the second one has not received.
fn unread(n: usize) -> (Vec<Device>, Vec<Outbound>) {
    let (mut auth, mut ds, mut net) = group(2);
    let members = ids(&ds);
    net.setup(&mut ds, &mut auth, 0, members[0], 3);
    net.era(&mut ds, &mut auth, 0, &members);
    let sent = (0..n)
        .map(|i| {
            let out = ds[0].encrypt(&(i as u32).to_be_bytes()).unwrap();
            ds[0].acknowledge(out.id).unwrap();
            out
        })
        .collect();
    (ds, sent)
}
fn read(events: &[Event]) -> Vec<u32> {
    events
        .iter()
        .filter_map(|e| match e {
            Event::Message { plaintext, .. } => {
                Some(u32::from_be_bytes(plaintext.as_slice().try_into().unwrap()))
            }
            _ => None,
        })
        .collect()
}
#[test]
fn a_long_absence_does_not_silence_a_sender_for_good() {
    let (mut ds, sent) = unread(700);
    let bob = &mut ds[1];
    // The replica has deleted the first 400 by the time Bob is back.
    let mut got = Vec::new();
    let mut full = 0;
    for page in sent[400..].chunks(64) {
        let page: Vec<_> = page.iter().map(|o| o.bytes.clone()).collect();
        let events = match bob.receive_batch(&page) {
            Err(Error::Limit) => {
                full += 1;
                got.extend(read(&bob.skip_missing().unwrap()));
                bob.receive_batch(&page).unwrap()
            }
            events => events.unwrap(),
        };
        got.extend(read(&events));
    }
    assert_eq!(full, 1);
    assert_eq!(got, (400..700).collect::<Vec<_>>());
    assert!(bob.skip_missing().unwrap().is_empty());
    // The newest missing ones can still come late. For the others it is too late.
    let late: Vec<_> = [143, 144, 399].map(|i: usize| sent[i].bytes.clone()).into();
    assert_eq!(read(&bob.receive_batch(&late).unwrap()), [144, 399]);
    assert!(bob.skip_missing().unwrap().is_empty());
}
#[test]
fn many_single_losses_do_not_silence_a_sender_for_good() {
    let (mut ds, sent) = unread(600);
    let bob = &mut ds[1];
    let kept: Vec<_> = sent.iter().skip(1).step_by(2).collect();
    let mut got = Vec::new();
    for page in kept.chunks(50) {
        let page: Vec<_> = page.iter().map(|o| o.bytes.clone()).collect();
        got.extend(read(&bob.receive_batch(&page).unwrap()));
    }
    // One key for each lost message, and no room for more.
    assert_eq!(got.len(), 256);
    got.extend(read(&bob.skip_missing().unwrap()));
    assert_eq!(got, (0..600).skip(1).step_by(2).collect::<Vec<_>>());
}

#[test]
fn a_joiner_fetches_old_public_cover_evidence_without_old_private_pools() {
    let (mut auth, mut ds, mut net) = group(3);
    let members = ids(&ds);
    // Only Alice and Bob participate in the original cohort ceremony.
    for publisher in 0..2 {
        net.setup(&mut ds[..2], &mut auth, publisher, members[0], 5);
    }
    net.era(&mut ds[..2], &mut auth, 0, &members[..2]);
    let old = ds[0].encrypt(b"before admission").unwrap();
    // Carol supplies a fresh path, including her singleton, for the admission era.
    net.setup(&mut ds, &mut auth, 2, members[0], 5);
    net.era(&mut ds, &mut auth, 0, &members);
    assert!(!ds[2]
        .receive(&old.bytes)
        .unwrap()
        .iter()
        .any(|e| matches!(e, Event::Message { .. })));
    // Removing Bob excludes Carol's whole-group node. Alice's original singleton plus
    // Carol's fresh singleton form the cover. Carol must fetch Alice's old public catalog,
    // but no operation exports that old audience's private receiving pool to her.
    let survivors = [members[0], members[2]];
    net.era(&mut ds, &mut auth, 0, &survivors);
    let out = ds[0].encrypt(b"mixed-cohort cover").unwrap();
    let events = net.ingest(&mut ds[2], &out.bytes);
    assert!(events.iter().any(
        |e| matches!(e,Event::Message{plaintext,..} if plaintext.as_slice()==b"mixed-cohort cover")
    ));
}
