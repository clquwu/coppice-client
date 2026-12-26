use super::*;

#[derive(Default)]
struct FaultStore {
    inner: MemoryStore,
    fail_at: Option<u64>,
}
impl Store for FaultStore {
    fn load(&self) -> Result<Option<Snapshot>> {
        self.inner.load()
    }
    fn commit(
        &mut self,
        expected: Option<u64>,
        next: Snapshot,
        messages: &[ReceivedMessage<'_>],
    ) -> Result<()> {
        if self.fail_at == Some(next.revision) {
            return Err(Error::Storage("injected crash".into()));
        }
        self.inner.commit(expected, next, messages)
    }
}
fn pending_genesis<S: Store>(store: S) -> (Client<S>, TrustedAuthority, Vec<Outbound>) {
    pending_genesis_policy(store, Policy::None)
}
pub(super) fn pending_genesis_policy<S: Store>(
    store: S,
    policy: Policy,
) -> (Client<S>, TrustedAuthority, Vec<Outbound>) {
    let mut authority = TrustedAuthority::new();
    let cfg = GroupConfig::new(authority.public_key(), Limits::default()).unwrap();
    let mut client = Client::create(store, cfg).unwrap();
    let offer = client.join_request().unwrap();
    let setup = client
        .prepare_cohort(std::slice::from_ref(&offer), offer.device_id(), 3)
        .unwrap();
    client
        .complete_cohort(authority.approve_setup(&setup).unwrap())
        .unwrap();
    let packages = client.outbox().unwrap();
    for p in packages {
        client.receive(&p.bytes).unwrap();
        client.acknowledge(p.id).unwrap();
    }
    for ready in client.outbox().unwrap() {
        client.receive(&ready.bytes).unwrap();
        client.acknowledge(ready.id).unwrap();
    }
    let request = client.prepare_era(&[offer.device_id()], policy).unwrap();
    let certificate = authority.approve(&request).unwrap();
    client.complete_era(certificate).unwrap();
    let outbox = client.outbox().unwrap();
    (client, authority, outbox)
}
pub(super) fn install<S: Store>(client: &mut Client<S>, outbox: &[Outbound]) {
    for kind in [11, 12, 1, 2] {
        for out in outbox {
            if Record::decode(&out.bytes).unwrap().kind == kind {
                client.receive(&out.bytes).unwrap();
            }
        }
    }
    assert!(client.current_era().unwrap().is_some());
    for out in client.outbox().unwrap() {
        client.acknowledge(out.id).unwrap();
    }
}
#[test]
fn failed_entry_authentication_preserves_ticket_and_previous_state() {
    let (mut client, _, out) = pending_genesis(MemoryStore::default());
    let common = out
        .iter()
        .find(|o| Record::decode(&o.bytes).unwrap().kind == 1)
        .unwrap();
    client.receive(&common.bytes).unwrap();
    for metadata in &out {
        if Record::decode(&metadata.bytes).unwrap().kind == 12 {
            client.receive(&metadata.bytes).unwrap();
        }
    }
    let (_, s) = client.load().unwrap();
    let original = out
        .iter()
        .find(|o| Record::decode(&o.bytes).unwrap().kind == 2)
        .unwrap();
    let r = Record::decode(&original.bytes).unwrap();
    let plain = s.open_control(&r).unwrap();
    let mut w = Wrapper::decode(&plain.0).unwrap();
    w.capsule[0] ^= 1;
    let forged = s.control_record(2, r.era, r.key, &w.encode()).unwrap();
    let before = client.store.load().unwrap().unwrap();
    assert!(matches!(
        client.receive(&forged.encode()),
        Err(Error::Crypto)
    ));
    let after = client.store.load().unwrap().unwrap();
    assert_eq!(before.revision, after.revision);
    assert_eq!(before.bytes, after.bytes);
    client.receive(&original.bytes).unwrap();
    let (_, s) = client.load().unwrap();
    assert!(!s.keys.contains_key(&w.ticket));
    assert!(s.consumed.contains(&w.ticket));
}
#[test]
fn sender_crash_after_reservation_never_reuses_a_counter() {
    let (mut client, _, out) = pending_genesis(FaultStore::default());
    install(&mut client, &out);
    let revision = client.load().unwrap().0;
    client.store.fail_at = Some(revision + 2);
    assert!(matches!(
        client.encrypt(b"never published"),
        Err(Error::Storage(_))
    ));
    assert!(!client
        .outbox()
        .unwrap()
        .iter()
        .any(|o| Record::decode(&o.bytes).unwrap().kind == 3));
    client.store.fail_at = None;
    let mut client = Client::open(client.into_store()).unwrap();
    let out = client.encrypt(b"after restart").unwrap();
    let (_, s) = client.load().unwrap();
    let r = Record::decode(&out.bytes).unwrap();
    let digest = crypto::hash(b"body ciphertext", &[&r.second]);
    let ad = args(&[&r.public(), &digest]);
    let plain = crypto::open_derived(
        &s.session.as_ref().unwrap().metadata,
        b"sender envelope",
        &ad,
        &r.first,
    )
    .unwrap();
    let h = Header::decode(&plain.0).unwrap();
    assert_eq!(h.counter, 1);
    assert_eq!(client.outbox().unwrap()[0].bytes, out.bytes);
}
#[test]
fn sender_failure_before_reservation_preserves_frontier() {
    let (mut client, _, out) = pending_genesis(FaultStore::default());
    install(&mut client, &out);
    let before = client.store.load().unwrap().unwrap();
    client.store.fail_at = Some(before.revision + 1);
    assert!(client.encrypt(b"fails").is_err());
    let after = client.store.load().unwrap().unwrap();
    assert_eq!(before.revision, after.revision);
    assert_eq!(before.bytes, after.bytes);
}
#[test]
fn stale_and_replayed_freshness_responses_cannot_reset_state() {
    let (mut client, authority, out) = pending_genesis(MemoryStore::default());
    install(&mut client, &out);
    let request = client.begin_sync().unwrap();
    let response = authority.latest(&request).unwrap();
    let copied = response.clone();
    assert!(client.finish_sync(response).unwrap().is_empty());
    assert!(matches!(client.finish_sync(copied), Err(Error::Conflict)));
    let request = client.begin_sync().unwrap();
    let mut bad = authority.latest(&request).unwrap();
    bad.certificate.checkpoint[0] ^= 1;
    assert!(client.finish_sync(bad).is_err());
}
#[test]
fn setup_scope_cannot_be_signed_by_the_publisher_alone() {
    let authority = TrustedAuthority::new();
    let cfg = GroupConfig::new(authority.public_key(), Limits::default()).unwrap();
    let mut client = Client::create(MemoryStore::default(), cfg).unwrap();
    let offer = client.join_request().unwrap();
    let req = client
        .prepare_cohort(&[offer], client.device_id().unwrap(), 1)
        .unwrap();
    let (_, s) = client.load().unwrap();
    let approval = SetupApproval {
        catalog: req.catalog.id(),
        signature: crypto::sign(
            &s.signing,
            &s.config.group,
            b"pool authorization",
            &req.catalog.id(),
        )
        .unwrap(),
    };
    assert!(matches!(
        client.complete_cohort(approval),
        Err(Error::Crypto)
    ));
}
#[test]
fn insider_aead_is_not_enough_to_forge_a_payload_signature() {
    let (mut client, _, out) = pending_genesis(MemoryStore::default());
    install(&mut client, &out);
    let (_, mut s) = client.load().unwrap();
    let session = s.session.as_mut().unwrap();
    let era = session.checkpoint.id();
    let sender = s.identity.id;
    let ctx = session.context(&sender);
    let (c, key) = session.lane(sender).unwrap().step(&ctx).unwrap();
    let metadata = session.metadata.clone();
    let h = Header {
        sender,
        update: [0; 32],
        generation: 0,
        counter: c,
    };
    let mut r = Record::new(s.config.group, 3, era, era);
    let content = Content {
        message: b"forged insider content".to_vec(),
        archive: Vec::new(),
        signature: vec![0; 666],
    };
    let mut plain = Zeroizing::new(content.encode());
    let padded = padding_size(plain.len()).unwrap();
    plain.resize(padded, 0);
    r.second = crypto::seal(
        &key.0[..32],
        &key.0[32..],
        &plain,
        &args(&[&r.public(), &h.encode()]),
    )
    .unwrap();
    let digest = crypto::hash(b"body ciphertext", &[&r.second]);
    r.first = crypto::seal_derived(
        &metadata,
        b"sender envelope",
        &args(&[&r.public(), &digest]),
        &h.encode(),
    )
    .unwrap();
    let before = client.store.load().unwrap().unwrap();
    assert!(matches!(client.receive(&r.encode()), Err(Error::Crypto)));
    let after = client.store.load().unwrap().unwrap();
    assert_eq!(before.bytes, after.bytes);
}
#[test]
fn service_records_do_not_contain_plaintext_credentials_or_signatures() {
    let (mut client, _, out) = pending_genesis(MemoryStore::default());
    install(&mut client, &out);
    let message = client.encrypt(b"sensitive content").unwrap();
    let (_, s) = client.load().unwrap();
    for out in out.into_iter().chain(std::iter::once(message)) {
        assert!(!out
            .bytes
            .windows(s.identity.pk.len())
            .any(|b| b == s.identity.pk));
        assert!(!out.bytes.windows(17).any(|b| b == b"sensitive content"));
    }
    assert!(s.setup.is_none());
    assert!(s.prepared.is_none());
}
#[test]
fn unknown_suite_and_oversized_counts_are_rejected_without_mutation() {
    let (mut client, _, out) = pending_genesis(MemoryStore::default());
    let before = client.store.load().unwrap().unwrap();
    let mut record = Record::decode(&out[0].bytes).unwrap();
    record.suite[0] ^= 1;
    assert!(matches!(
        client.receive(&record.encode()),
        Err(Error::Malformed)
    ));
    let mut bytes = out[0].bytes.clone();
    bytes.extend([0]);
    assert!(matches!(client.receive(&bytes), Err(Error::Malformed)));
    let after = client.store.load().unwrap().unwrap();
    assert_eq!(before.bytes, after.bytes);
    assert!(Vec::<Vec<u8>>::decode(&u32::MAX.to_be_bytes()).is_err());
}

#[test]
fn plaintext_storage_and_key_consumption_commit_atomically() {
    let (mut client, _, out) = pending_genesis(FaultStore::default());
    install(&mut client, &out);
    // Construct a valid fixture frame without advancing the receiving endpoint.
    let (_, mut state) = client.load().unwrap();
    let session = state.session.as_mut().unwrap();
    let sender = state.identity.id;
    let era = session.checkpoint.id();
    let ctx = session.context(&sender);
    let (counter, key) = session.lane(sender).unwrap().step(&ctx).unwrap();
    let metadata = session.metadata.clone();
    let h = Header {
        sender,
        update: [0; 32],
        generation: 0,
        counter,
    };
    let mut r = Record::new(state.config.group, 3, era, era);
    let message = b"survives a crash after receive";
    let signature = crypto::sign(
        &state.signing,
        &state.config.group,
        b"content",
        &content_transcript(&r, &h, message, &[]),
    )
    .unwrap();
    let content = Content {
        message: message.to_vec(),
        archive: Vec::new(),
        signature,
    };
    let mut plain = Zeroizing::new(content.encode());
    let padded = padding_size(plain.len()).unwrap();
    plain.resize(padded, 0);
    r.second = crypto::seal(
        &key.0[..32],
        &key.0[32..],
        &plain,
        &args(&[&r.public(), &h.encode()]),
    )
    .unwrap();
    let digest = crypto::hash(b"body ciphertext", &[&r.second]);
    r.first = crypto::seal_derived(
        &metadata,
        b"sender envelope",
        &args(&[&r.public(), &digest]),
        &h.encode(),
    )
    .unwrap();
    let before = client.store.load().unwrap().unwrap();
    client.store.fail_at = Some(before.revision + 1);
    assert!(matches!(
        client.receive(&r.encode()),
        Err(Error::Storage(_))
    ));
    assert!(client.store.inner.messages().is_empty());
    assert_eq!(client.store.load().unwrap().unwrap().bytes, before.bytes);
    client.store.fail_at = None;
    client.receive(&r.encode()).unwrap();
    let mut client = Client::open(client.into_store()).unwrap();
    assert!(matches!(client.receive(&r.encode()), Err(Error::Replay)));
    assert_eq!(client.store.inner.messages().len(), 1);
    assert_eq!(
        client.store.inner.messages()[0].plaintext.as_slice(),
        message
    );
}

#[test]
fn an_entry_received_before_a_fresh_head_requests_sync_instead_of_a_ciphertext_loop() {
    let (mut client, authority, out) = pending_genesis(MemoryStore::default());
    let (rev, mut state) = client.load().unwrap();
    state.target = None;
    client.save(rev, &state).unwrap();
    let wrapper = out
        .iter()
        .find(|o| Record::decode(&o.bytes).unwrap().kind == 2)
        .unwrap();
    let events = client.receive(&wrapper.bytes).unwrap();
    assert!(events.iter().any(|e| matches!(e, Event::SyncRequired)));
    assert!(!events.iter().any(|e| matches!(e, Event::Fetch(_))));
    let request = client.begin_sync().unwrap();
    client
        .finish_sync(authority.latest(&request).unwrap())
        .unwrap();
    for metadata in &out {
        if Record::decode(&metadata.bytes).unwrap().kind == 12 {
            client.receive(&metadata.bytes).unwrap();
        }
    }
    let common = out
        .iter()
        .find(|o| Record::decode(&o.bytes).unwrap().kind == 1)
        .unwrap();
    let events = client.receive(&common.bytes).unwrap();
    assert!(events
        .iter()
        .any(|e| matches!(e, Event::EraInstalled { .. })));
}
#[test]
fn compact_checkpoint_encoding_excludes_authoring_caches() {
    let (client, _, _) = pending_genesis(MemoryStore::default());
    let (_, state) = client.load().unwrap();
    let mut cp = state
        .membership_views
        .iter()
        .next()
        .map(|(_, _)| state.target.as_ref().unwrap())
        .unwrap()
        .checkpoint;
    // The finalized compact checkpoint is available by decrypting the immutable common entry.
    let r = client
        .outbox()
        .unwrap()
        .into_iter()
        .find(|r| Record::decode(&r.bytes).unwrap().kind == 2)
        .unwrap();
    let record = Record::decode(&r.bytes).unwrap();
    let wrapper = Wrapper::decode(&state.open_control(&record).unwrap().0).unwrap();
    assert_eq!(cp, wrapper.checkpoint);
    let secret = crypto::decapsulate(&state.keys[&wrapper.ticket], &wrapper.kem).unwrap();
    let capsule = crypto::open_derived(
        &secret,
        b"entry wrapper",
        &wrapper.context(&state.config.group),
        &wrapper.capsule,
    )
    .unwrap();
    let common = client
        .outbox()
        .unwrap()
        .into_iter()
        .find(|r| r.id == wrapper.common)
        .unwrap();
    let r = Record::decode(&common.bytes).unwrap();
    let mut checkpoint = Common::decode(
        &crypto::open_derived(&capsule, b"common capsule", &r.public(), &r.first)
            .unwrap()
            .0,
    )
    .unwrap()
    .checkpoint;
    let bytes = checkpoint.encode();
    cp = checkpoint.id();
    checkpoint.roster = vec![state.identity; 1000].into();
    *checkpoint.cover = vec![
        Cover {
            catalog: [0; 32],
            node: [1; 32],
            ticket: [2; 32]
        };
        1000
    ];
    assert_eq!(checkpoint.encode(), bytes);
    assert_eq!(checkpoint.id(), cp);
    assert!(bytes.len() < 400);
}
#[test]
fn invalid_cover_inclusion_proof_preserves_the_entry_ticket() {
    let (mut client, _, out) = pending_genesis(MemoryStore::default());
    for o in &out {
        if [1, 12].contains(&Record::decode(&o.bytes).unwrap().kind) {
            client.receive(&o.bytes).unwrap();
        }
    }
    let original = out
        .iter()
        .find(|o| Record::decode(&o.bytes).unwrap().kind == 2)
        .unwrap();
    let (_, state) = client.load().unwrap();
    let record = Record::decode(&original.bytes).unwrap();
    let mut wrapper = Wrapper::decode(&state.open_control(&record).unwrap().0).unwrap();
    wrapper.proof.count = 2;
    let forged = state
        .control_record(2, record.era, record.key, &wrapper.encode())
        .unwrap();
    let before = client.storage().load().unwrap().unwrap();
    assert!(client.receive(&forged.encode()).is_err());
    assert_eq!(
        before.bytes,
        client.storage().load().unwrap().unwrap().bytes
    );
    assert!(client.load().unwrap().1.keys.contains_key(&wrapper.ticket));
    client.receive(&original.bytes).unwrap();
    assert!(client.load().unwrap().1.consumed.contains(&wrapper.ticket));
}
#[test]
fn version_two_upgrade_preserves_immutable_records_ratchets_and_replay_markers() {
    let (mut client, _, out) = pending_genesis(MemoryStore::default());
    install(&mut client, &out);
    client.encrypt(b"reserved before upgrade").unwrap();
    let (rev, mut state) = client.load().unwrap();
    let imported = state.enrollment_deliveries.values().next().unwrap().clone();
    assert!(client.enrollment_received(&imported).unwrap());
    // V2 predates extensions, including exact enrollment import receipts.
    state.extensions.clear();
    // Older snapshots have no scoped metadata capabilities; migration preserves all old fields.
    state.control_keys.clear();
    state.node_metadata.clear();
    state.catalog_metadata.clear();
    state.setup_envelope_keys.clear();
    state.archive_order.clear();
    let original = state_codec()
        .serialize(&legacy_v7(&state).upgrade())
        .unwrap();
    // V2 is the exact prefix of V3: the new fields are appended after `now`.
    let legacy = StateV2 {
        version: 2,
        directory_nodes: state.directory_nodes.clone(),
        directory_proofs: state.directory_proofs.clone(),
        credential_records: state.credential_records.clone(),
        bootstrap_requests: state.bootstrap_requests.clone(),
        membership_views: state.membership_views.clone(),
        published_nodes: state.published_nodes.clone(),
        published_credentials: state.published_credentials.clone(),
        known_identities: state.known_identities.clone(),
        mailbox_cursor: state.mailbox_cursor,
        enrollment_deliveries: state.enrollment_deliveries.clone(),
        config: state.config.clone(),
        identity: state.identity.clone(),
        signing: state.signing.clone(),
        enrollment: state.enrollment.clone(),
        history_key: state.history_key.clone(),
        archives: state
            .archives
            .iter()
            .map(|(id, c)| (*id, c.into()))
            .collect(),
        offer: state.offer.clone(),
        catalogs: state.catalogs.clone(),
        keys: state.keys.clone(),
        aliases: state.aliases.clone(),
        consumed: state.consumed.clone(),
        reserved: state.reserved.clone(),
        setup: state.setup.clone(),
        prepared: state.prepared.clone(),
        session: state.session.clone(),
        past_sessions: state.past_sessions.clone(),
        forgotten_eras: state.forgotten_eras.clone(),
        target: state.target.clone(),
        challenge: state.challenge,
        outbox: state.outbox.clone(),
        objects: state.objects.clone(),
        pending: state.pending.clone(),
        seen: state.seen.clone(),
        produced: state.produced.clone(),
        now: state.now,
    };
    let bytes = Zeroizing::new(state_codec().serialize(&legacy).unwrap());
    client
        .store
        .commit(
            Some(rev),
            Snapshot {
                revision: rev + 1,
                bytes,
            },
            &[],
        )
        .unwrap();
    let client = Client::open(client.into_store()).unwrap();
    let (next, upgraded) = client.load().unwrap();
    assert_eq!(next, rev + 2);
    assert!(
        state_codec().serialize(&upgraded).unwrap() == original,
        "legacy state fields must remain byte-identical after version conversion"
    );
    assert!(!client.enrollment_received(&imported).unwrap());
}
#[test]
fn signed_retirement_erases_unused_keys_but_preserves_an_unread_published_contribution() {
    let (mut client, _, out) = pending_genesis(MemoryStore::default());
    install(&mut client, &out);
    client.contribute().unwrap();
    let pending = client.outbox().unwrap();
    let (_, s) = client.load().unwrap();
    let catalog = *s.catalogs.keys().next().unwrap();
    client
        .retire_inventory(catalog, crate::Retirement::PreserveUnread)
        .unwrap();
    let (_, s) = client.load().unwrap();
    assert!(s.retired_catalogs.contains(&catalog));
    for kind in [23, 22, 1, 5] {
        for out in &pending {
            if Record::decode(&out.bytes).unwrap().kind == kind {
                client.receive(&out.bytes).unwrap();
            }
        }
    }
    assert_eq!(
        client
            .load()
            .unwrap()
            .1
            .session
            .unwrap()
            .contributions
            .len(),
        1
    );
    assert!(matches!(client.contribute(), Err(Error::Inventory)));
}

#[test]
fn removal_revokes_new_control_discovery_and_reblinds_active_and_empty_directory_slots() {
    use crate::{Driver, DriverOptions, InventoryPlan, MemoryDelivery};
    use std::sync::{Arc, Mutex};
    let authority = Arc::new(Mutex::new(TrustedAuthority::new()));
    let cfg = GroupConfig::new(
        authority.lock().unwrap().public_key(),
        Limits {
            roster_capacity: 8,
            ..Limits::default()
        },
    )
    .unwrap();
    let delivery = MemoryDelivery::default();
    delivery.register_group(cfg.delivery_config()).unwrap();
    let mut devices: Vec<_> = (0..3)
        .map(|_| {
            Driver::new(
                Client::create(MemoryStore::default(), cfg.clone()).unwrap(),
                delivery.clone(),
                authority.clone(),
                DriverOptions::default(),
            )
            .unwrap()
        })
        .collect();
    let ids: Vec<_> = devices
        .iter()
        .map(|d| d.client().device_id().unwrap())
        .collect();
    let plan = InventoryPlan::new(&ids).unwrap();
    for publisher in plan.publishers() {
        let offers: Vec<_> = devices.iter().map(|d| d.join_request().unwrap()).collect();
        let index = ids.iter().position(|id| *id == publisher).unwrap();
        let (messages, _) = devices[index]
            .provision_inventory(&plan, &offers, ids[0], 4)
            .unwrap();
        for message in messages {
            let index = ids.iter().position(|id| *id == message.recipient).unwrap();
            devices[index].accept_inventory(&[message.request]).unwrap();
        }
        for d in &mut devices {
            d.poll().unwrap();
        }
    }
    devices[0]
        .change_members(&ids, Policy::AllRetained)
        .unwrap();
    for device in &mut devices[1..] {
        device.sync().unwrap();
    }
    let revoked = devices[2].client().load().unwrap().1;
    let old_salt = revoked.session.as_ref().unwrap().checkpoint.nonce;
    let kept = vec![ids[0], ids[1]];
    let request = devices[0]
        .client_mut()
        .prepare_era(&kept, Policy::AllRetained)
        .unwrap();
    assert_ne!(old_salt, request.checkpoint.nonce);
    let with_old_salt =
        RosterTree::new_salted(cfg.group, 8, &request.checkpoint.roster, &old_salt).unwrap();
    assert_ne!(with_old_salt.root(), request.checkpoint.roster_root);
    let new_salt = request.checkpoint.nonce;
    let certificate = authority.lock().unwrap().approve(&request).unwrap();
    devices[0].client_mut().complete_era(certificate).unwrap();
    let outgoing = devices[0].client().outbox().unwrap();
    let mut wrappers = 0;
    let mut branches = 0;
    for out in &outgoing {
        let record = Record::decode(&out.bytes).unwrap();
        assert!(
            !out.bytes.windows(32).any(|w| w == new_salt),
            "private directory salt leaked to delivery storage"
        );
        if record.kind == 11 {
            branches += 1;
        }
        if record.kind == 2 {
            wrappers += 1;
            assert_eq!(record.magic, *b"CoppR4D2");
            assert!(!revoked.control_keys.contains_key(&record.metadata));
            assert!(revoked.open_control(&record).is_err());
            assert!(crypto::open_derived(
                &cfg.lookup,
                b"private control",
                &record.public(),
                &record.first
            )
            .is_err());
            let producer = devices[0].client().load().unwrap().1;
            let plain = producer.open_control(&record).unwrap();
            let wrapper = Wrapper::decode(&plain.0).unwrap();
            assert_ne!(
                out.selector,
                crypto::hash(
                    b"wrapper selector",
                    &[&cfg.lookup.0, &wrapper.checkpoint, &wrapper.node]
                )
            );
        }
    }
    assert!(wrappers > 0);
    assert_eq!(
        branches, 7,
        "membership change must publish the completely reblinded directory"
    );
    devices[0].flush().unwrap();
    devices[0].sync().unwrap();
    devices[1].sync().unwrap();
    devices[0].send(b"only retained members").unwrap();
    let recipient = devices[1].join_request().unwrap();
    let sequence = devices[0].client().current_era().unwrap().unwrap().1;
    let grant = devices[0]
        .client_mut()
        .grant_history(
            &recipient,
            HistoryRange {
                first_era: sequence,
                last_era: sequence,
            },
        )
        .unwrap();
    let grant = Record::decode(&grant.bytes).unwrap();
    assert_eq!(grant.magic, *b"CoppR4D2");
    assert!(revoked.open_control(&grant).is_err());
}

#[test]
fn version_three_upgrade_preserves_ratchets_and_burned_capabilities() {
    let (mut client, _, out) = pending_genesis(MemoryStore::default());
    install(&mut client, &out);
    client.encrypt(b"before v3 upgrade").unwrap();
    let (rev, mut state) = client.load().unwrap();
    let imported = state.enrollment_deliveries.values().next().unwrap().clone();
    assert!(client.enrollment_received(&imported).unwrap());
    // The frozen V3 fixture has no extensions; its trailing lengths are empty.
    state.extensions.clear();
    state.bootstrap_salts.clear();
    state.control_keys.clear();
    state.node_metadata.clear();
    state.catalog_metadata.clear();
    state.setup_envelope_keys.clear();
    state.archive_order.clear();
    let original = state_codec()
        .serialize(&legacy_v7(&state).upgrade())
        .unwrap();
    // Eight empty map lengths were appended after the frozen V3 layout.
    let frozen = state_codec().serialize(&legacy_v7(&state)).unwrap();
    let mut legacy = frozen[..frozen.len() - 73].to_vec();
    legacy[..4].copy_from_slice(&3u32.to_be_bytes());
    client
        .store
        .commit(
            Some(rev),
            Snapshot {
                revision: rev + 1,
                bytes: legacy.into(),
            },
            &[],
        )
        .unwrap();
    let mut client = Client::open(client.into_store()).unwrap();
    let (next, upgraded) = client.load().unwrap();
    assert_eq!(next, rev + 2);
    assert!(
        state_codec().serialize(&upgraded).unwrap() == original,
        "v3 migration changed protected state"
    );
    assert!(!client.enrollment_received(&imported).unwrap());
    client.encrypt(b"after v3 upgrade").unwrap();
    let after = client.load().unwrap().1;
    assert_eq!(
        after.session.as_ref().unwrap().lanes[&after.identity.id].next,
        2
    );
    assert!(state.consumed.is_subset(&after.consumed));
    assert!(state.reserved.is_subset(&after.reserved));
}
#[test]
fn concealed_enrollment_key_trials_are_bounded_before_untrusted_crypto_work() {
    let authority = TrustedAuthority::new();
    let config = GroupConfig::new(authority.public_key(), Limits::default()).unwrap();
    let mut client = Client::create(MemoryStore::default(), config.clone()).unwrap();
    client.reserve_enrollment(2).unwrap();
    let mut limits = client.limits().unwrap();
    limits.work_per_receive = 2;
    client.set_limits(limits).unwrap();
    let mut forged = Record::new(config.group, 0, [0; 32], [0; 32]);
    forged.magic = *b"CoppR4D2";
    forged.first = vec![0; 946];
    let before = client.storage().load().unwrap().unwrap();
    assert!(matches!(
        client.receive(&forged.encode()),
        Err(Error::Limit)
    ));
    assert!(
        before.bytes == client.storage().load().unwrap().unwrap().bytes,
        "budget failure consumed state"
    );
    let events = client.receive_batch(&[forged.encode()]).unwrap();
    assert!(events.iter().any(|e| matches!(e, Event::BudgetLimited)));
    assert_eq!(client.enrollment_reserves().unwrap().len(), 2);
}

#[test]
fn version_four_upgrade_keeps_live_state_and_adds_empty_archive_jobs() {
    let (mut client, _, out) = pending_genesis(MemoryStore::default());
    install(&mut client, &out);
    client.encrypt(b"before v4 upgrade").unwrap();
    let (rev, mut s) = client.load().unwrap();
    let imported = s.enrollment_deliveries.values().next().unwrap().clone();
    assert!(client.enrollment_received(&imported).unwrap());
    s.extensions.clear(); // V4 predates the extension map.
    s.archive_order.clear();
    let expected = state_codec().serialize(&legacy_v7(&s).upgrade()).unwrap();
    let frozen = state_codec().serialize(&legacy_v7(&s)).unwrap();
    let mut legacy = frozen[..frozen.len() - 33].to_vec();
    legacy[..4].copy_from_slice(&4u32.to_be_bytes());
    client
        .store
        .commit(
            Some(rev),
            Snapshot {
                revision: rev + 1,
                bytes: legacy.into(),
            },
            &[],
        )
        .unwrap();
    let mut client = Client::open(client.into_store()).unwrap();
    assert!(
        state_codec().serialize(&client.load().unwrap().1).unwrap() == expected,
        "migration changed protected v4 state"
    );
    assert!(!client.enrollment_received(&imported).unwrap());
    client.encrypt(b"after v4 upgrade").unwrap();
    let s = client.load().unwrap().1;
    assert_eq!(s.session.as_ref().unwrap().lanes[&s.identity.id].next, 2);
}

#[test]
fn paged_grant_and_plaintext_cursors_are_atomic_and_empty_exports_complete() {
    let (mut client, _, out) = pending_genesis_policy(FaultStore::default(), Policy::AllRetained);
    install(&mut client, &out);
    client.encrypt(b"archive transaction").unwrap();
    assert_eq!(client.store.inner.messages().len(), 1);
    assert!(!client.store.inner.messages()[0].historical);
    let recipient = client.join_request().unwrap();
    let range = HistoryRange {
        first_era: 0,
        last_era: 0,
    };
    let rev = client.store.load().unwrap().unwrap().revision;
    client.store.fail_at = Some(rev + 1);
    assert!(matches!(
        client.prepare_history_grant(&recipient, range),
        Err(Error::Storage(_))
    ));
    assert!(client.history_exports().unwrap().is_empty());
    client.store.fail_at = None;
    let (grant, root) = client.prepare_history_grant(&recipient, range).unwrap();
    let outbox = client.outbox().unwrap();
    let page = outbox
        .iter()
        .find(|o| Record::decode(&o.bytes).unwrap().kind == 18)
        .unwrap();
    let segment = outbox
        .iter()
        .find(|o| Record::decode(&o.bytes).unwrap().kind == 8)
        .unwrap();
    let rev = client.store.load().unwrap().unwrap().revision;
    client.store.fail_at = Some(rev + 1);
    assert!(matches!(
        client.receive(&root.bytes),
        Err(Error::Storage(_))
    ));
    assert!(client.history_imports().unwrap().is_empty());
    assert_eq!(
        client.join_request().unwrap().offer.history_nonce,
        recipient.offer.history_nonce
    );
    client.store.fail_at = None;
    client.receive(&root.bytes).unwrap();
    assert_ne!(
        client.join_request().unwrap().offer.history_nonce,
        recipient.offer.history_nonce
    );
    client
        .receive_history_page_record(grant, &page.bytes)
        .unwrap();
    let rev = client.store.load().unwrap().unwrap().revision;
    client.store.fail_at = Some(rev + 1);
    assert!(matches!(
        client.receive_history_page_record(grant, &segment.bytes),
        Err(Error::Storage(_))
    ));
    assert_eq!(client.history_progress(grant).unwrap().read, 0);
    assert_eq!(client.store.inner.messages().len(), 1);
    assert!(!client.store.inner.messages()[0].historical);
    client.store.fail_at = None;
    client
        .receive_history_page_record(grant, &segment.bytes)
        .unwrap();
    assert!(client.history_progress(grant).unwrap().complete);
    assert_eq!(client.store.inner.messages().len(), 2);
    assert!(client.store.inner.messages()[1].historical);
    client.forget_history(range).unwrap();
    assert!(client.history_imports().unwrap().is_empty());
    assert!(client.history_page_request(grant).is_err());
    let recipient = client.join_request().unwrap();
    let (empty, root) = client.prepare_history_grant(&recipient, range).unwrap();
    client.receive(&root.bytes).unwrap();
    assert!(client.history_progress(empty).unwrap().complete);
    assert!(client.history_page_request(empty).unwrap().is_none());
}

#[test]
fn version_five_upgrade_preserves_archives_ratchets_and_exports() {
    let (mut client, _, out) = pending_genesis_policy(MemoryStore::default(), Policy::AllRetained);
    install(&mut client, &out);
    client.encrypt(b"before v5 upgrade").unwrap();
    let offer = client.join_request().unwrap();
    let (grant, outbound) = client
        .prepare_history_grant(
            &offer,
            HistoryRange {
                first_era: 0,
                last_era: 0,
            },
        )
        .unwrap();
    let (rev, mut s) = client.load().unwrap();
    let imported = s.enrollment_deliveries.values().next().unwrap().clone();
    assert!(client.enrollment_received(&imported).unwrap());
    s.extensions.clear(); // V5 predates the extension map.
    let expected = state_codec().serialize(&legacy_v7(&s).upgrade()).unwrap();
    let frozen = state_codec().serialize(&legacy_v7(&s)).unwrap();
    let mut legacy = frozen[..frozen.len() - 9].to_vec();
    legacy[..4].copy_from_slice(&5u32.to_be_bytes());
    client
        .store
        .commit(
            Some(rev),
            Snapshot {
                revision: rev + 1,
                bytes: legacy.into(),
            },
            &[],
        )
        .unwrap();
    let mut client = Client::open(client.into_store()).unwrap();
    assert!(state_codec().serialize(&client.load().unwrap().1).unwrap() == expected);
    assert!(!client.enrollment_received(&imported).unwrap());
    assert_eq!(
        client.resume_history_grant(grant).unwrap().to_bytes(),
        outbound.to_bytes()
    );
    client.encrypt(b"after v5 upgrade").unwrap();
    assert_eq!(client.load().unwrap().1.archives.len(), 2);
}
#[test]
fn source_handoff_commits_copy_before_erasure_and_retry_does_not_duplicate() {
    let (mut client, authority, out) =
        pending_genesis_policy(FaultStore::default(), Policy::AllRetained);
    install(&mut client, &out);
    client.encrypt(b"staged archive").unwrap();
    let mut driver = crate::Driver::new(
        client,
        crate::MemoryDelivery::default(),
        authority,
        crate::DriverOptions::default(),
    )
    .unwrap();
    let mut vault = driver
        .create_archive_vault(
            FaultStore::default(),
            crate::MemoryArchiveObjects::default(),
        )
        .unwrap();
    let (mut store, objects) = vault.into_parts();
    store.fail_at = Some(store.load().unwrap().unwrap().revision + 1);
    vault = driver.open_archive_vault(store, objects).unwrap();
    assert!(driver.archive_history(&mut vault, 64).is_err());
    assert_eq!(driver.client().load().unwrap().1.archives.len(), 1);
    assert_eq!(vault.records().unwrap(), 0);
    let (mut store, objects) = vault.into_parts();
    store.fail_at = None;
    vault = driver.open_archive_vault(store, objects).unwrap();
    driver.client_mut().store.fail_at =
        Some(driver.client().store.load().unwrap().unwrap().revision + 1);
    assert!(driver.archive_history(&mut vault, 64).is_err());
    assert_eq!(vault.records().unwrap(), 1);
    assert_eq!(driver.client().load().unwrap().1.archives.len(), 1);
    driver.client_mut().store.fail_at = None;
    let (transfer, _) = driver.archive_history(&mut vault, 64).unwrap();
    assert_eq!(transfer.moved, 1);
    assert_eq!(transfer.remaining, 0);
    assert_eq!(vault.records().unwrap(), 1);
    assert!(driver.client().load().unwrap().1.archive_order.is_empty());
}

#[test]
fn forgotten_source_ranges_cancel_frozen_keys_and_block_stale_handoffs() {
    let (mut client, authority, out) =
        pending_genesis_policy(FaultStore::default(), Policy::AllRetained);
    install(&mut client, &out);
    client.encrypt(b"source to forget").unwrap();
    let mut driver = crate::Driver::new(
        client,
        crate::MemoryDelivery::default(),
        authority,
        crate::DriverOptions::default(),
    )
    .unwrap();
    let mut vault = driver
        .create_archive_vault(
            MemoryStore::default(),
            crate::MemoryArchiveObjects::default(),
        )
        .unwrap();
    driver.archive_history(&mut vault, 64).unwrap();
    let offer = driver.join_request().unwrap();
    let range = HistoryRange {
        first_era: 0,
        last_era: 0,
    };
    let (grant, _) = driver
        .begin_history_export(&mut vault, &offer, range)
        .unwrap();
    assert_eq!(vault.exports().unwrap().len(), 1);
    driver
        .client_mut()
        .encrypt(b"unacknowledged handoff")
        .unwrap();
    driver.client_mut().store.fail_at =
        Some(driver.client().store.load().unwrap().unwrap().revision + 1);
    assert!(driver.forget_archived_history(&mut vault, range).is_err());
    assert!(vault.exports().unwrap().is_empty());
    assert!(vault.advance_export(grant).is_err());
    driver.client_mut().store.fail_at = None;
    // Deliberately retry the stale handoff after external deletion, before local cleanup.
    while !vault.continue_forgetting().unwrap() {}
    driver.archive_history(&mut vault, 64).unwrap();
    assert_eq!(vault.records().unwrap(), 0);
    assert!(driver.client().load().unwrap().1.archives.is_empty());
    assert!(matches!(
        driver.client_mut().grant_history(&offer, range),
        Err(Error::State)
    ));
}

#[test]
fn archive_link_reconstructs_exact_live_record_and_rejects_modified_recipes() {
    let (mut client, _, genesis) =
        pending_genesis_policy(MemoryStore::default(), Policy::AllRetained);
    install(&mut client, &genesis);
    let sent = client.encrypt(b"retained with an exact origin").unwrap();
    let (_, mut state) = client.load().unwrap();
    let cap = state.archives.values().next().unwrap().clone();
    let record = state
        .outbox
        .values()
        .filter_map(|out| Record::decode(&out.bytes).ok())
        .find(|record| record.kind == 8 && record.key == cap.segment)
        .unwrap();
    let opened = state.open_archive_capability(&record, &cap).unwrap();
    assert!(matches!(&opened[..], [Event::HistoryMessage {
        original_id: Some(id), segment, .. }] if *id == sent.id && *segment == cap.segment));

    let plain = crypto::open_derived(
        &cap.key,
        b"archive segment",
        &record.public(),
        &record.first,
    )
    .unwrap();
    for alter_envelope in [false, true] {
        let mut linked = LinkedArchive::decode(&plain.0).unwrap();
        if alter_envelope {
            linked.sender_envelope[0] ^= 1;
        } else {
            linked.body_key.0[0] ^= 1;
        }
        let mut forgery = record.clone();
        forgery.first = crypto::seal_derived(
            &cap.key,
            b"archive segment",
            &forgery.public(),
            &Zeroizing::new(linked.encode()),
        )
        .unwrap();
        assert!(matches!(
            state.open_archive_capability(&forgery, &cap),
            Err(Error::Crypto)
        ));
    }
    let mut older = record;
    older.magic = *b"CoppR4D1";
    let linked = LinkedArchive::decode(&plain.0).unwrap();
    older.first = crypto::seal_derived(
        &cap.key,
        b"archive segment",
        &older.public(),
        &Zeroizing::new(linked.archive.encode()),
    )
    .unwrap();
    let opened = state.open_archive_capability(&older, &cap).unwrap();
    assert!(matches!(
        &opened[..],
        [Event::HistoryMessage {
            original_id: None,
            ..
        }]
    ));
}

#[test]
fn local_archive_read_commits_plaintext_before_cursor_and_retries_without_duplicates() {
    let (mut client, authority, out) =
        pending_genesis_policy(MemoryStore::default(), Policy::AllRetained);
    install(&mut client, &out);
    client.encrypt(b"durable local history").unwrap();
    let delivery = crate::MemoryDelivery::default();
    delivery
        .register_group(client.delivery_config().unwrap())
        .unwrap();
    let mut driver =
        crate::Driver::new(client, delivery, authority, crate::DriverOptions::default()).unwrap();
    let mut vault = driver
        .create_archive_vault(
            FaultStore::default(),
            crate::MemoryArchiveObjects::default(),
        )
        .unwrap();
    driver.archive_history(&mut vault, 64).unwrap();
    driver.flush().unwrap();
    let reader = driver
        .begin_archive_read(
            &mut vault,
            HistoryRange {
                first_era: 0,
                last_era: 0,
            },
        )
        .unwrap();
    let (mut store, objects) = vault.into_parts();
    store.fail_at = Some(store.load().unwrap().unwrap().revision + 1);
    vault = driver.open_archive_vault(store, objects).unwrap();
    assert!(driver.read_archive_page(&mut vault, reader).is_err());
    assert_eq!(driver.client().storage().messages().len(), 2);
    assert_eq!(
        driver
            .client()
            .storage()
            .messages()
            .iter()
            .filter(|m| m.historical)
            .count(),
        1
    );
    assert_eq!(vault.read_progress(reader).unwrap().read, 0);
    let (mut store, objects) = vault.into_parts();
    store.fail_at = None;
    vault = driver.open_archive_vault(store, objects).unwrap();
    driver.read_archive_page(&mut vault, reader).unwrap();
    assert_eq!(driver.client().storage().messages().len(), 2);
    assert_eq!(vault.read_progress(reader).unwrap().read, 1);
    driver.read_archive_page(&mut vault, reader).unwrap();
    assert!(vault.read_progress(reader).unwrap().complete);
}

#[derive(Default)]
struct CacheStore {
    inner: MemoryStore,
    old_frontier: Option<std::sync::Weak<std::collections::BTreeMap<(u32, u64), Secret>>>,
    fail_after: bool,
    stamp_error: bool,
    loads: std::cell::Cell<usize>,
}
impl Store for CacheStore {
    fn state_stamp(&self) -> Result<Option<SnapshotStamp>> {
        if self.stamp_error {
            return Err(Error::Storage("witness unavailable".into()));
        }
        self.inner.state_stamp()
    }
    fn load(&self) -> Result<Option<Snapshot>> {
        self.loads.set(self.loads.get() + 1);
        self.inner.load()
    }
    fn commit(
        &mut self,
        expected: Option<u64>,
        next: Snapshot,
        messages: &[ReceivedMessage<'_>],
    ) -> Result<()> {
        if let Some(old) = self.old_frontier.take() {
            assert!(
                old.upgrade().is_none(),
                "superseded frontier survived the witness boundary"
            );
        }
        self.inner.commit(expected, next, messages)?;
        if std::mem::take(&mut self.fail_after) {
            return Err(Error::Storage("uncertain commit".into()));
        }
        Ok(())
    }
}
#[test]
fn decoded_cache_checks_witness_and_retires_changed_keys_before_uncertain_commit() {
    let (mut client, _, out) = pending_genesis(CacheStore::default());
    install(&mut client, &out);
    client.current_era().unwrap();
    let loads = client.store.loads.get();
    client.current_era().unwrap();
    client.limits().unwrap();
    assert_eq!(
        client.store.loads.get(),
        loads,
        "unchanged verified state was deserialized again"
    );
    let weak = client
        .cache
        .borrow()
        .as_ref()
        .unwrap()
        .1
        .session
        .as_ref()
        .unwrap()
        .frontier
        .nodes
        .weak();
    client.store.old_frontier = Some(weak);
    client.store.fail_after = true;
    assert!(matches!(
        client.encrypt(b"uncertain reservation"),
        Err(Error::Storage(_))
    ));
    assert!(client.cache.borrow().is_none());
    let s = client.load().unwrap().1;
    assert_eq!(s.session.as_ref().unwrap().lanes[&s.identity.id].next, 1);
    drop(s);
    client.encrypt(b"after uncertain reservation").unwrap();
    assert_eq!(
        client.load().unwrap().1.session.as_ref().unwrap().lanes[&client.device_id().unwrap()].next,
        2
    );
    client.store.stamp_error = true;
    assert!(client.current_era().is_err());
    assert!(
        client.cache.borrow().is_none(),
        "an invalid witness left cached keys accessible"
    );
}

#[test]
fn version_six_upgrade_preserves_committed_ratchets_outbox_and_replay_markers() {
    let (mut client, _, out) = pending_genesis(MemoryStore::default());
    install(&mut client, &out);
    client.encrypt(b"reserved before v6 migration").unwrap();
    let (rev, mut before) = client.load().unwrap();
    before.extensions.clear();
    before.version = 6;
    let mut frozen = legacy_v7(&before);
    frozen.version = 6;
    let mut bytes = state_codec().serialize(&frozen).unwrap();
    bytes.truncate(bytes.len() - 8);
    client
        .store
        .commit(
            Some(rev),
            Snapshot {
                revision: rev + 1,
                bytes: bytes.into(),
            },
            &[],
        )
        .unwrap();
    let client = Client::open(client.into_store()).unwrap();
    let (_, after) = client.load().unwrap();
    assert_eq!(after.version, 8);
    assert_eq!(before.identity.id, after.identity.id);
    assert_eq!(before.consumed, after.consumed);
    assert_eq!(before.reserved, after.reserved);
    assert_eq!(
        state_codec().serialize(&before.session).unwrap(),
        state_codec().serialize(&after.session).unwrap()
    );
    assert_eq!(
        state_codec().serialize(&before.outbox).unwrap(),
        state_codec().serialize(&after.outbox).unwrap()
    );
    assert_eq!(
        &client.storage().load().unwrap().unwrap().bytes[..4],
        &8u32.to_be_bytes()
    );
}

#[test]
fn immutable_catalog_memoization_never_survives_mutation_or_deserialization() {
    let (client, _, _) = pending_genesis(MemoryStore::default());
    let catalog = client
        .load()
        .unwrap()
        .1
        .catalogs
        .values()
        .next()
        .unwrap()
        .catalog
        .clone();
    catalog.validate().unwrap();
    let id = catalog.id();
    let size = catalog.wire_bytes();
    let mut modified = catalog.clone();
    modified.nodes[0].tickets[0].pk[0] ^= 1;
    assert_ne!(modified.id(), id);
    assert!(modified.validate().is_err());
    assert_eq!(modified.wire_bytes(), size);
    catalog.validate().unwrap();
    assert_eq!(catalog.id(), id);
    let encoded = state_codec().serialize(&modified).unwrap();
    let restored: crate::shared::Value<Catalog> = state_codec().deserialize(&encoded).unwrap();
    assert!(restored.validate().is_err());
    assert_ne!(restored.id(), id);
    let encoded = state_codec().serialize(&catalog).unwrap();
    assert_eq!(
        encoded,
        state_codec().serialize(&*catalog).unwrap(),
        "memo fields must not alter stored state"
    );
}

#[test]
fn version_seven_migration_keeps_partial_imports_and_defaults_legacy_retention_conservatively() {
    let (mut client, _, out) = pending_genesis_policy(MemoryStore::default(), Policy::AllRetained);
    install(&mut client, &out);
    client.encrypt(b"v7 archive").unwrap();
    let recipient = client.join_request().unwrap();
    let (grant, root) = client
        .prepare_history_grant(
            &recipient,
            HistoryRange {
                first_era: 0,
                last_era: 0,
            },
        )
        .unwrap();
    client.receive(&root.bytes).unwrap();
    let page = client
        .outbox()
        .unwrap()
        .into_iter()
        .find(|o| Record::decode(&o.bytes).unwrap().kind == 18)
        .unwrap();
    client
        .receive_history_page_record(grant, &page.bytes)
        .unwrap();
    let (rev, state) = client.load().unwrap();
    let mut frozen = legacy_v7(&state);
    frozen.version = 7;
    let expected = state_codec()
        .serialize(&legacy_v7(&state).upgrade())
        .unwrap();
    client
        .store
        .commit(
            Some(rev),
            Snapshot {
                revision: rev + 1,
                bytes: state_codec().serialize(&frozen).unwrap().into(),
            },
            &[],
        )
        .unwrap();
    let client = Client::open(client.into_store()).unwrap();
    let upgraded = client.load().unwrap().1;
    assert_eq!(state_codec().serialize(&upgraded).unwrap(), expected);
    assert!(upgraded.archives.values().all(|c| c.retention == 0));
    assert_eq!(client.history_progress(grant).unwrap().read, 0);
}

#[test]
fn wrap_parallel_cover_preserves_order_proofs_decryption_and_errors() {
    let (client, _, out) = pending_genesis(MemoryStore::default());
    let mut client = client;
    install(&mut client, &out);
    let (_, mut state) = client.load().unwrap();

    // Empty cover returns an empty wrapper list without error.
    let checkpoint = [0x11; 32];
    let common = [0x22; 32];
    let capsule = Secret(vec![0x5Au8; 64]);
    assert!(state
        .wrap(&[], checkpoint, common, &capsule)
        .unwrap()
        .is_empty());

    // Build 36 distinct cover targets (exceeds parallel threshold of 16 so multi-thread wrap runs).
    let catalog_id = [0x33; 32];
    let mut nodes = Vec::with_capacity(36);
    let mut cover = Vec::with_capacity(36);
    let mut secrets = Vec::with_capacity(36);
    for i in 0..36usize {
        let (pk, sk) = crypto::kem_keypair();
        let mut node_id = [0u8; 32];
        node_id[..4].copy_from_slice(&(i as u32).to_be_bytes());
        let mut ticket_id = [0x80u8; 32];
        ticket_id[..4].copy_from_slice(&(i as u32).to_be_bytes());
        nodes.push(Node {
            id: node_id,
            audience: vec![state.identity.id],
            producer: state.identity.id,
            purpose: 0,
            nonce: [i as u8; 32],
            tickets: vec![Ticket {
                id: ticket_id,
                index: i as u64,
                pk,
            }],
        });
        cover.push(Cover {
            catalog: catalog_id,
            node: node_id,
            ticket: ticket_id,
        });
        secrets.push(sk);
    }
    state.catalogs.insert(
        catalog_id,
        CatalogState {
            catalog: Catalog {
                group: state.config.group,
                generation: [0x44; 32],
                publisher: state.identity.id,
                members: Vec::new(),
                nodes,
            }
            .into(),
            approval: Vec::new(),
            ready: Default::default(),
        },
    );

    let root = directory::cover_root(&state.config.group, &cover).unwrap();
    let (seq_wrappers, seq_spawned) = state
        .wrap_with_workers(&cover, checkpoint, common, &capsule, 1)
        .unwrap();
    assert_eq!(seq_spawned, 0);
    let (wrappers, par_spawned) = state
        .wrap_with_workers(&cover, checkpoint, common, &capsule, 4)
        .unwrap();
    #[cfg(not(target_arch = "wasm32"))]
    assert!(
        par_spawned >= 1,
        "expected parallel wrap to spawn at least one worker thread"
    );
    #[cfg(target_arch = "wasm32")]
    assert_eq!(par_spawned, 0);
    assert_eq!(seq_wrappers.len(), cover.len());
    assert_eq!(wrappers.len(), cover.len());
    for (i, (w, sw)) in wrappers.iter().zip(seq_wrappers.iter()).enumerate() {
        assert_eq!(w.catalog, cover[i].catalog);
        assert_eq!(w.node, cover[i].node);
        assert_eq!(w.ticket, cover[i].ticket);
        assert_eq!(w.proof.index, i as u64);
        assert_eq!(w.proof.count, sw.proof.count);
        assert_eq!(w.proof.siblings, sw.proof.siblings);
        for candidate in [w, sw] {
            directory::verify_cover(
                &state.config.group,
                &root,
                cover.len() as u64,
                &cover[i],
                &candidate.proof,
            )
            .unwrap();
            let shared = crypto::decapsulate(&secrets[i], &candidate.kem).unwrap();
            let opened = crypto::open_derived(
                &shared,
                b"entry wrapper",
                &candidate.context(&state.config.group),
                &candidate.capsule,
            )
            .unwrap();
            assert_eq!(opened.0, capsule.0);
        }
    }

    // Error precedence: invalid public key at index 0 returns Error::Crypto even if index 1 is missing.
    let mut bad_state = state.clone();
    let mut bad_catalog = (*bad_state.catalogs.get(&catalog_id).unwrap().catalog).clone();
    bad_catalog.nodes[0].tickets[0].pk = vec![0u8; 10];
    bad_state.catalogs.get_mut(&catalog_id).unwrap().catalog = bad_catalog.into();
    let mut bad_cover = cover.clone();
    bad_cover[1].ticket = [0xFF; 32];
    assert!(matches!(
        bad_state.wrap(&bad_cover, checkpoint, common, &capsule),
        Err(Error::Crypto)
    ));

    // Missing ticket returns Error::State.
    assert!(matches!(
        state.wrap(&bad_cover, checkpoint, common, &capsule),
        Err(Error::State)
    ));
}

#[test]
fn updates_that_can_never_apply_do_not_fill_the_queue() {
    let (mut client, _, out) = pending_genesis(MemoryStore::default());
    install(&mut client, &out);
    for text in [b"first", b"other"] {
        client.encrypt(text).unwrap();
    }
    let s = client.load().unwrap().1;
    let session = s.session.as_ref().unwrap();
    let era = session.checkpoint.id();
    let lane = &session.lanes[&s.identity.id];
    assert_eq!(lane.next, 2);
    // Correctly signed by a member. The first counter overflows, the second one is in the past.
    let forged = |final_counter| {
        let mut update = Update {
            era,
            sender: s.identity.id,
            generation: lane.generation + 1,
            predecessor: lane.update,
            final_counter,
            empty: 0,
            contributions: vec![[1; 32]],
            nonce: crypto::random(),
            signature: Vec::new(),
        };
        update.signature = crypto::sign(
            &s.signing,
            &s.config.group,
            b"sender update",
            &update.body(),
        )
        .unwrap();
        s.session_control(4, era, update.id(), &update.encode())
            .unwrap()
            .encode()
    };
    let count = s.config.limits.pending_objects + 1;
    let records: Vec<_> = (0..count)
        .map(|n| forged(if n % 2 == 0 { u64::MAX } else { 0 }))
        .collect();
    for batch in records.chunks(64) {
        let events = client.receive_batch(batch).unwrap();
        let rejected = |e: &&Event| matches!(e, Event::Rejected { .. });
        assert_eq!(events.iter().filter(rejected).count(), batch.len());
    }
    assert!(client.load().unwrap().1.pending.is_empty());
}

#[test]
fn a_record_with_an_impossible_length_does_not_hold_up_its_batch() {
    let (mut client, _, out) = pending_genesis(MemoryStore::default());
    install(&mut client, &out);
    let group = client.load().unwrap().1.config.group;
    let good = |salt| {
        let mut r = Record::new(group, 1, [0; 32], [salt; 32]);
        r.first = vec![0; 16];
        r
    };
    let mut bad = good(9).encode();
    let end = bad.len();
    bad[end - 4..].copy_from_slice(&u32::MAX.to_be_bytes());
    assert!(matches!(Record::decode(&bad), Err(Error::Limit)));
    let (first, second) = (good(1), good(2));
    let events = client
        .receive_batch(&[first.encode(), bad, second.encode()])
        .unwrap();
    let rejected = |e: &&Event| matches!(e, Event::Rejected { .. });
    assert_eq!(events.iter().filter(rejected).count(), 1);
    let objects = client.load().unwrap().1.objects;
    assert!(objects.contains_key(&first.id()) && objects.contains_key(&second.id()));
}

#[test]
fn unrequested_objects_cannot_block_a_client_for_good() {
    let (mut client, _, out) = pending_genesis(MemoryStore::default());
    let (group, most) = {
        let s = client.load().unwrap().1;
        (s.config.group, s.config.limits.pending_objects)
    };
    let junk: Vec<_> = (0..most + 40)
        .map(|n| {
            let mut r = Record::new(group, 1, [0; 32], crypto::hash(b"junk", &[&n.to_be_bytes()]));
            r.first = vec![0; 16];
            r.encode()
        })
        .collect();
    for batch in junk.chunks(64) {
        client.receive_batch(batch).unwrap();
    }
    assert!(client.load().unwrap().1.objects.len() <= most);
    // Full to the last place, just before the client needs its first real dependencies.
    let room = most - client.load().unwrap().1.objects.len();
    client.receive_batch(&junk[..room.min(junk.len())]).unwrap();
    install(&mut client, &out);
    client.encrypt(b"still works").unwrap();
}
