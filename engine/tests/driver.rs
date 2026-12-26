use coppice::*;
use std::sync::{Arc, Mutex};
type Device = Driver<MemoryStore, MemoryDelivery, Arc<Mutex<TrustedAuthority>>>;
fn devices(n: usize) -> (Vec<Device>, MemoryDelivery, Arc<Mutex<TrustedAuthority>>) {
    devices_with_limits(n, Limits::default())
}
fn devices_with_limits(
    n: usize,
    limits: Limits,
) -> (Vec<Device>, MemoryDelivery, Arc<Mutex<TrustedAuthority>>) {
    let authority = Arc::new(Mutex::new(TrustedAuthority::new()));
    let config = GroupConfig::new(authority.lock().unwrap().public_key(), limits).unwrap();
    let delivery = MemoryDelivery::default();
    delivery.register_group(config.delivery_config()).unwrap();
    let devices = (0..n)
        .map(|_| {
            Driver::new(
                Client::create(MemoryStore::default(), config.clone()).unwrap(),
                delivery.clone(),
                authority.clone(),
                DriverOptions::default(),
            )
            .unwrap()
        })
        .collect();
    (devices, delivery, authority)
}
fn provision(ds: &mut [Device], producer: Id) {
    let ids: Vec<_> = ds
        .iter()
        .map(|d| d.join_request().unwrap().device_id())
        .collect();
    let plan = InventoryPlan::new(&ids).unwrap();
    for publisher in plan.publishers() {
        let offers = ds
            .iter()
            .map(|d| d.join_request().unwrap())
            .collect::<Vec<_>>();
        let index = ids.iter().position(|id| *id == publisher).unwrap();
        let required = plan.required_offers(publisher, producer).unwrap();
        let offers: Vec<_> = offers
            .into_iter()
            .filter(|o| required.binary_search(&o.device_id()).is_ok())
            .collect();
        let (deliveries, _) = ds[index]
            .provision_inventory(&plan, &offers, producer, 8)
            .unwrap();
        for delivery in deliveries {
            let recipient = ids.iter().position(|id| *id == delivery.recipient).unwrap();
            ds[recipient].accept_inventory(&[delivery.request]).unwrap();
        }
        for d in ds.iter_mut() {
            d.poll().unwrap();
        }
    }
}
#[test]
fn observed_removal_survives_withheld_keys_stale_relay_and_restart() {
    let (mut ds, mut delivery, mut authority) = devices(3);
    let ids: Vec<_> = ds.iter().map(|d| d.client().device_id().unwrap()).collect();
    let query = ds[0].client().delivery_head_request().unwrap();
    assert!(delivery.published_head(&query).unwrap().is_none());
    provision(&mut ds, ids[0]);
    ds[0].change_members(&ids, Policy::None).unwrap();
    for member in &mut ds[1..] {
        member.sync().unwrap();
    }
    let old = delivery.published_head(&query).unwrap().unwrap();
    let registration = ds[0]
        .client()
        .delivery_registration()
        .unwrap()
        .unwrap()
        .to_bytes();
    let write_capability = &registration[registration.len() - 32..];
    assert!(!old
        .to_bytes()
        .windows(32)
        .any(|window| window == write_capability));
    for wrong in [
        Fetch {
            authorization: [0; 32],
            ..query.clone()
        },
        Fetch {
            selector: [0; 32],
            ..query.clone()
        },
        Fetch {
            kind: FetchKind::Discovery,
            ..query.clone()
        },
    ] {
        assert!(matches!(
            delivery.published_head(&wrong),
            Err(Error::Unauthorized)
        ));
    }
    let prior = ds[2]
        .send_once_checked_observed(1, b"prior", |_, _| Ok(()))
        .unwrap();
    assert!(prior.upload.is_ok());

    // Publish only wrappers. This replica still advertises the genuine earlier head.
    ds[0].current_membership().unwrap();
    let proposal = ds[0]
        .client_mut()
        .prepare_era(&ids[..2], Policy::None)
        .unwrap();
    let removal = authority.finalize(&proposal).unwrap();
    let lookups = ds[0].client_mut().complete_era(removal.clone()).unwrap();
    ds[0].flush().unwrap();
    assert_eq!(
        delivery.published_head(&query).unwrap().unwrap().to_bytes(),
        old.to_bytes()
    );
    let mut saw_wrapper = false;
    for query in lookups {
        for bytes in delivery.fetch(&query).unwrap() {
            if let Ok(events) = ds[1].client_mut().receive(&bytes) {
                saw_wrapper |= events.iter().any(|e| matches!(e, Event::SyncRequired));
            }
        }
    }
    assert!(saw_wrapper);
    assert!(matches!(
        ds[1].client_mut().encrypt(b"withheld keys"),
        Err(Error::Missing(_))
    ));
    let (surviving_checkpoint, mut surviving, _) = ds[1].observed_membership().unwrap();
    surviving.sort();
    let mut expected = ids[..2].to_vec();
    expected.sort();
    assert_eq!(surviving, expected);
    assert_eq!(surviving_checkpoint, proposal.checkpoint());

    let mut corrupt = removal.to_bytes();
    corrupt[40] ^= 1;
    let corrupt = FinalityCertificate::from_bytes(&corrupt).unwrap();
    assert!(ds[2]
        .client_mut()
        .observe_published_head(Some(corrupt))
        .is_err());
    ds[2]
        .client_mut()
        .observe_published_head(Some(removal))
        .unwrap();
    let (client, transport, owner) = ds.pop().unwrap().into_parts();
    let mut removed = Driver::new(
        Client::open(client.into_store()).unwrap(),
        transport,
        owner,
        DriverOptions::default(),
    )
    .unwrap();
    for replay in [None, Some(old)] {
        removed.client_mut().observe_published_head(replay).unwrap();
        assert!(matches!(
            removed.client_mut().encrypt(b"excluded"),
            Err(Error::Missing(_))
        ));
    }
    assert!(removed
        .send_once_checked_observed(2, b"excluded", |_, _| panic!("stale roster"))
        .is_err());
    assert!(removed.client().send_operation(2).unwrap().is_none());
    let retry = removed
        .send_once_checked_observed(1, b"prior", |_, _| panic!("committed retry"))
        .unwrap();
    assert_eq!(retry.operation.message_id, prior.operation.message_id);
    assert!(retry.upload.is_ok());
}

#[test]
fn driver_handles_setup_proofs_updates_restart_removal_and_retention() {
    let (mut ds, delivery, _) = devices(3);
    let ids: Vec<_> = ds
        .iter()
        .map(|d| d.join_request().unwrap().device_id())
        .collect();
    provision(&mut ds, ids[0]);
    ds[0].change_members(&ids, Policy::AllRetained).unwrap();
    for d in &mut ds[1..] {
        let r = d.sync().unwrap();
        assert_eq!(r.io.membership_reads, 0);
        assert!(d.client().current_era().unwrap().is_some());
    }
    let (message, _) = ds[0].send(b"integrated").unwrap();
    let r = ds[1].poll().unwrap();
    assert!(r.events.iter().any(
        |e| matches!(e, Event::Message { plaintext, .. } if plaintext.as_slice() == b"integrated")
    ));
    assert_eq!(ds[1].client().storage().messages().len(), 1);
    ds[1].poll().unwrap();
    assert_eq!(ds[1].client().storage().messages().len(), 1);
    let d = ds.remove(1);
    let (client, transport, authority) = d.into_parts();
    let client = Client::open(client.into_store()).unwrap();
    ds.insert(
        1,
        Driver::new(client, transport, authority, DriverOptions::default()).unwrap(),
    );
    ds[0].refresh_keys().unwrap();
    ds[1].poll().unwrap();
    ds[0].send(b"after refresh").unwrap();
    ds[1].poll().unwrap();
    assert_eq!(ds[1].client().storage().messages().len(), 2);
    ds[0]
        .change_members(&ids[..2], Policy::AllRetained)
        .unwrap();
    let report = ds[1].sync().unwrap();
    assert_eq!(report.io.membership_reads, 0);
    assert!(report.io.downloaded < 64_000);
    assert!(report.io.requests <= 5, "{}", report.io.requests);
    assert!(ds[2]
        .sync()
        .unwrap()
        .events
        .iter()
        .all(|e| !matches!(e, Event::EraInstalled { sequence: 1, .. })));
    let before = delivery.object_count().unwrap();
    delivery.retain(&[message]).unwrap();
    assert!(delivery.object_count().unwrap() < before);
}
#[test]
fn delayed_messages_and_contributions_work_after_new_entry_without_resetting_current() {
    let (mut ds, _, _) = devices(2);
    let ids: Vec<_> = ds
        .iter()
        .map(|d| d.join_request().unwrap().device_id())
        .collect();
    provision(&mut ds, ids[0]);
    ds[0].change_members(&ids, Policy::None).unwrap();
    ds[1].sync().unwrap();
    let old = ds[0].client().current_era().unwrap().unwrap().0;
    ds[0].refresh_keys().unwrap();
    ds[0].send(b"delayed old era").unwrap();
    ds[0].change_members(&ids, Policy::None).unwrap();
    ds[1].sync().unwrap();
    let current = ds[1].client().current_era().unwrap();
    let r = ds[1].poll().unwrap();
    assert!(r.events.iter().any(|e|matches!(e,Event::Message {plaintext,era,..} if plaintext.as_slice()==b"delayed old era" && *era==old)));
    assert_eq!(ds[1].client().current_era().unwrap(), current);
    ds[1].client_mut().forget_era(old).unwrap();
    assert!(ds[1].client().retained_eras().unwrap().is_empty());
    ds[0].send(b"current era").unwrap();
    ds[1].poll().unwrap();
    assert_eq!(ds[1].client().storage().messages().len(), 2);
}
#[test]
fn entry_defers_at_backlog_limit_until_the_host_explicitly_forgets_an_era() {
    let (mut ds, _, _) = devices_with_limits(
        2,
        Limits {
            retained_eras: 1,
            ..Limits::default()
        },
    );
    let ids: Vec<_> = ds
        .iter()
        .map(|d| d.join_request().unwrap().device_id())
        .collect();
    provision(&mut ds, ids[0]);
    ds[0].change_members(&ids, Policy::None).unwrap();
    ds[1].sync().unwrap();
    let first = ds[0].client().current_era().unwrap().unwrap().0;
    ds[0].change_members(&ids, Policy::None).unwrap();
    ds[1].sync().unwrap();
    assert!(matches!(
        ds[0].change_members(&ids, Policy::None),
        Err(Error::Limit)
    ));
    ds[0].client_mut().forget_era(first).unwrap();
    ds[0].change_members(&ids, Policy::None).unwrap();
    let before = ds[1].client().current_era().unwrap();
    let report = ds[1].sync().unwrap();
    assert!(report
        .events
        .iter()
        .any(|e| matches!(e, Event::BudgetLimited)));
    assert_eq!(ds[1].client().current_era().unwrap(), before);
    let mut limits = ds[1].client().limits().unwrap();
    let mut resized = limits.clone();
    resized.roster_capacity *= 2;
    assert!(matches!(
        ds[1].client_mut().set_limits(resized),
        Err(Error::Unauthorized)
    ));
    limits.retained_eras = 2;
    ds[1].client_mut().set_limits(limits).unwrap();
    ds[1].retry().unwrap();
    assert_eq!(
        ds[1].client().current_era().unwrap(),
        ds[0].client().current_era().unwrap()
    );
}
#[test]
fn retained_message_resolves_its_entire_control_closure_without_mailbox_replay() {
    let (mut ds, delivery, _) = devices(3);
    let ids: Vec<_> = ds
        .iter()
        .map(|d| d.join_request().unwrap().device_id())
        .collect();
    provision(&mut ds, ids[0]);
    ds[0].change_members(&ids, Policy::None).unwrap();
    ds[1].sync().unwrap();
    ds[0].refresh_keys().unwrap();
    let frame = ds[0]
        .client_mut()
        .encrypt(b"retained dependency closure")
        .unwrap();
    ds[0].flush().unwrap();
    delivery.retain(&[frame.id]).unwrap();
    let report = ds[1].receive(&frame.bytes).unwrap();
    assert!(report.events.iter().any(|e|matches!(e,Event::Message{plaintext,..} if plaintext.as_slice()==b"retained dependency closure")));
    assert!(report.unavailable.is_empty());
}
#[test]
fn delivery_batch_rejects_a_forgery_without_losing_either_authentic_message() {
    let (mut ds, _, _) = devices(2);
    let ids: Vec<_> = ds
        .iter()
        .map(|d| d.join_request().unwrap().device_id())
        .collect();
    provision(&mut ds, ids[0]);
    ds[0].change_members(&ids, Policy::None).unwrap();
    ds[1].sync().unwrap();
    let first = ds[0].client_mut().encrypt(b"first").unwrap();
    let second = ds[0].client_mut().encrypt(b"second").unwrap();
    let mut bad = second.bytes.clone();
    *bad.last_mut().unwrap() ^= 1;
    let events = ds[1]
        .client_mut()
        .receive_batch(&[first.bytes, bad, second.bytes])
        .unwrap();
    assert_eq!(
        events
            .iter()
            .filter(|e| matches!(e, Event::Message { .. }))
            .count(),
        2
    );
    assert_eq!(
        events
            .iter()
            .filter(|e| matches!(e, Event::Rejected { .. }))
            .count(),
        1
    );
    assert_eq!(ds[1].client().storage().messages().len(), 2);
}
#[test]
fn old_upload_retries_are_idempotent_but_new_stale_uploads_fail_after_rotation() {
    let (mut ds, mut delivery, _) = devices(2);
    let ids: Vec<_> = ds
        .iter()
        .map(|d| d.join_request().unwrap().device_id())
        .collect();
    provision(&mut ds, ids[0]);
    ds[0].change_members(&ids, Policy::None).unwrap();
    ds[1].sync().unwrap();
    let published = ds[0]
        .client_mut()
        .encrypt(b"accepted before rotation")
        .unwrap();
    ds[0].flush().unwrap();
    let stale = ds[1].client_mut().encrypt(b"not uploaded").unwrap();
    ds[0].change_members(&ids[..1], Policy::None).unwrap();
    delivery.put(&published).unwrap();
    assert!(matches!(delivery.put(&stale), Err(Error::Unauthorized)));
}
#[test]
fn current_entry_retains_a_first_time_recipients_directory_record() {
    let (mut ds, delivery, _) = devices(2);
    let ids: Vec<_> = ds
        .iter()
        .map(|d| d.join_request().unwrap().device_id())
        .collect();
    provision(&mut ds, ids[0]);
    ds[0].change_members(&ids, Policy::None).unwrap();
    let head = ds[0].client().current_era().unwrap().unwrap().0;
    delivery.retain(&[head]).unwrap();
    ds[1].sync().unwrap();
    assert_eq!(
        ds[0].client().current_era().unwrap(),
        ds[1].client().current_era().unwrap()
    );
}
#[test]
fn a_new_author_reuses_finalized_directory_nodes_after_one_private_management_read() {
    let (mut ds, delivery, _) = devices(3);
    let ids: Vec<_> = ds
        .iter()
        .map(|d| d.join_request().unwrap().device_id())
        .collect();
    provision(&mut ds, ids[0]);
    provision(&mut ds, ids[1]);
    ds[0].change_members(&ids, Policy::None).unwrap();
    ds[1].sync().unwrap();
    let before = delivery.object_count().unwrap();
    let report = ds[1].change_members(&ids, Policy::None).unwrap();
    assert_eq!(report.io.membership_reads, 1);
    assert_eq!(
        delivery.object_count().unwrap() - before,
        3,
        "small roster capability, common and wrapper; no unchanged hash nodes or roster object"
    );
    // Retaining just the newer era must preserve the reused roster object even though
    // the era that first published it and its capability envelope can be discarded.
    let head = ds[1].client().current_era().unwrap().unwrap().0;
    delivery.retain(&[head]).unwrap();
    ds[2].sync().unwrap();
    assert_eq!(
        ds[2].client().current_era().unwrap(),
        ds[1].client().current_era().unwrap()
    );
    ds[1].refresh_keys().unwrap();
    let report = ds[2].poll().unwrap();
    assert_eq!(report.io.membership_reads, 1);
    assert!(report
        .events
        .iter()
        .any(|e| matches!(e, Event::ContributionInstalled { .. })));
}
#[test]
fn independently_reserved_enrollment_keys_can_import_delayed_pools_without_reusing_the_current_offer(
) {
    let (mut ds, _, _) = devices(2);
    let ids: Vec<_> = ds
        .iter()
        .map(|d| d.join_request().unwrap().device_id())
        .collect();
    let reserves = ds[1].client_mut().reserve_enrollment(2).unwrap();
    let current = ds[1].join_request().unwrap().to_private_bytes();
    let offers = [ds[0].join_request().unwrap(), reserves[0].clone()];
    let (deliveries, _) = ds[0].provision_path(&offers, ids[0], 2).unwrap();
    ds[0].accept_inventory(&deliveries).unwrap();
    ds[0].poll().unwrap();
    assert!(matches!(
        ds[0].change_members(&ids, Policy::None),
        Err(Error::Inventory)
    ));
    let (client, transport, authority) = ds.remove(1).into_parts();
    let client = Client::open(client.into_store()).unwrap();
    ds.push(Driver::new(client, transport, authority, DriverOptions::default()).unwrap());
    ds[1].accept_inventory(&deliveries).unwrap();
    assert_eq!(ds[1].client().enrollment_reserves().unwrap().len(), 1);
    assert_eq!(ds[1].join_request().unwrap().to_private_bytes(), current);
    for d in &mut ds {
        d.poll().unwrap();
    }
    ds[0].change_members(&ids, Policy::None).unwrap();
    ds[1].sync().unwrap();
    let offers = [ds[0].join_request().unwrap(), reserves[0].clone()];
    let (stale, _) = ds[0].provision_path(&offers, ids[0], 1).unwrap();
    let report = ds[1].accept_inventory(&stale).unwrap();
    assert!(!report
        .events
        .iter()
        .any(|e| matches!(e, Event::InventoryInstalled { .. })));
    assert_eq!(ds[1].client().enrollment_reserves().unwrap().len(), 1);
}
struct PrivateExchange {
    work: Vec<InventoryWork>,
    offers: std::collections::BTreeMap<Id, std::collections::VecDeque<JoinRequest>>,
    leases: std::collections::BTreeMap<(Id, Id), JoinRequest>,
    queued: Vec<EnrollmentDelivery>,
}
impl EnrollmentExchange for PrivateExchange {
    fn deliver_work(&mut self, work: &InventoryWork) -> Result<()> {
        if !self.work.iter().any(|w| w.id() == work.id()) {
            self.work.push(work.clone());
        }
        Ok(())
    }
    fn claim_offer(&mut self, member: Id, work: Id) -> Result<JoinRequest> {
        if let Some(offer) = self.leases.get(&(member, work)) {
            return Ok(offer.clone());
        }
        let offer = self
            .offers
            .get_mut(&member)
            .and_then(|q| q.pop_front())
            .ok_or(Error::Inventory)?;
        self.leases.insert((member, work), offer.clone());
        Ok(offer)
    }
    fn deliver(&mut self, delivery: &EnrollmentDelivery) -> Result<()> {
        if !self
            .queued
            .iter()
            .any(|d| d.request.selector == delivery.request.selector)
        {
            self.queued.push(delivery.clone())
        }
        Ok(())
    }
}
#[test]
fn maintenance_waits_for_all_ready_scopes_retries_the_same_work_and_retires_previous_cohorts() {
    let (mut ds, _, _) = devices(2);
    let ids: Vec<_> = ds
        .iter()
        .map(|d| d.join_request().unwrap().device_id())
        .collect();
    provision(&mut ds, ids[0]);
    ds[0].change_members(&ids, Policy::None).unwrap();
    ds[1].sync().unwrap();
    let mut exchange = PrivateExchange {
        work: Vec::new(),
        offers: Default::default(),
        leases: Default::default(),
        queued: Vec::new(),
    };
    for d in &mut ds {
        exchange.offers.insert(
            d.join_request().unwrap().device_id(),
            d.client_mut().reserve_enrollment(4).unwrap().into(),
        );
    }
    let policy = InventoryPolicy {
        low_water: 16,
        target_tickets: 20,
        forecast: 32,
    };
    let (work, _) = ds[0].maintain_inventory(policy.clone()).unwrap();
    assert_eq!(work.len(), 2);
    let again = ds[0].maintain_inventory(policy.clone()).unwrap().0;
    assert_eq!(work[0].id(), again[0].id());
    let mut forged = work[0].to_private_bytes();
    *forged.last_mut().unwrap() ^= 1;
    let forged = InventoryWork::from_private_bytes(&forged).unwrap();
    let recipient = ids.iter().position(|id| *id == forged.recipient()).unwrap();
    assert!(ds[recipient]
        .execute_inventory_work(&forged, &mut exchange)
        .is_err());
    assert!(exchange.leases.is_empty());
    for (step, item) in work.iter().enumerate() {
        let publisher = ids.iter().position(|id| *id == item.recipient()).unwrap();
        ds[publisher]
            .execute_inventory_work(item, &mut exchange)
            .unwrap();
        let leased = exchange.leases.len();
        ds[publisher]
            .execute_inventory_work(item, &mut exchange)
            .unwrap();
        assert_eq!(exchange.leases.len(), leased);
        for delivery in std::mem::take(&mut exchange.queued) {
            let recipient = ids.iter().position(|id| *id == delivery.recipient).unwrap();
            ds[recipient].accept_inventory(&[delivery.request]).unwrap();
        }
        for d in &mut ds {
            d.poll().unwrap();
        }
        if step == 0 {
            assert_eq!(
                ds[0]
                    .client()
                    .inventory_status(32)
                    .unwrap()
                    .retired_catalogs,
                0
            )
        }
    }
    let status = ds[0].client().inventory_status(32).unwrap();
    assert!(status.retired_catalogs > 0);
    assert!(status.entry_rounds > policy.low_water);
    assert!(ds[0].maintain_inventory(policy).unwrap().0.is_empty());
    ds[0].send(b"after replenishment").unwrap();
    assert!(ds[1].poll().unwrap().events.iter().any(
        |e| matches!(e,Event::Message{plaintext,..} if plaintext.as_slice()==b"after replenishment")
    ));
}
#[test]
fn explicit_directory_growth_preserves_delayed_era_state_and_rejects_shrinking() {
    let (mut ds, _, _) = devices_with_limits(
        2,
        Limits {
            roster_capacity: 2,
            ..Limits::default()
        },
    );
    let ids: Vec<_> = ds
        .iter()
        .map(|d| d.join_request().unwrap().device_id())
        .collect();
    provision(&mut ds, ids[0]);
    ds[0].change_members(&ids, Policy::None).unwrap();
    ds[1].sync().unwrap();
    let old = ds[0].client_mut().encrypt(b"before growth").unwrap();
    ds[0].flush().unwrap();
    ds[0]
        .change_members_with_capacity(&ids, Policy::None, 8)
        .unwrap();
    ds[1].sync().unwrap();
    assert_eq!(ds[1].client().limits().unwrap().roster_capacity, 8);
    assert!(ds[1].receive(&old.bytes).unwrap().events.iter().any(
        |e| matches!(e,Event::Message{plaintext,..} if plaintext.as_slice()==b"before growth")
    ));
    assert!(matches!(
        ds[0].change_members_with_capacity(&ids, Policy::None, 2),
        Err(Error::Unauthorized)
    ));
    assert_eq!(
        ds[0].client().invitation_config().unwrap().group_id(),
        ds[1].client().group_id().unwrap()
    );
}

#[derive(Clone)]
struct OwnerOnline {
    inner: Arc<Mutex<TrustedAuthority>>,
    online: Arc<std::sync::atomic::AtomicBool>,
}
impl OwnerOnline {
    fn require(&self) -> Result<()> {
        if self.online.load(std::sync::atomic::Ordering::SeqCst) {
            Ok(())
        } else {
            Err(Error::Storage("synthetic owner offline".into()))
        }
    }
}
impl MembershipService for OwnerOnline {
    fn authorize_setup(&mut self, r: &SetupRequest) -> Result<SetupApproval> {
        self.require()?;
        self.inner.authorize_setup(r)
    }
    fn finalize(&mut self, r: &FinalizationRequest) -> Result<FinalityCertificate> {
        self.require()?;
        self.inner.finalize(r)
    }
    fn head(&mut self, r: &HeadRequest) -> Result<HeadResponse> {
        self.require()?;
        self.inner.head(r)
    }
    fn membership(&mut self, g: Id, c: Id) -> Result<MembershipView> {
        self.require()?;
        self.inner.membership(g, c)
    }
    fn authenticated_membership(&mut self, r: &MembershipRequest) -> Result<MembershipView> {
        self.require()?;
        self.inner.authenticated_membership(r)
    }
}
#[test]
fn returned_members_can_author_and_receive_entropy_without_online_owner_or_cached_full_roster() {
    use std::sync::atomic::{AtomicBool, Ordering};
    let authority = Arc::new(Mutex::new(TrustedAuthority::new()));
    let online = Arc::new(AtomicBool::new(true));
    let config =
        GroupConfig::new(authority.lock().unwrap().public_key(), Limits::default()).unwrap();
    let delivery = MemoryDelivery::default();
    delivery.register_group(config.delivery_config()).unwrap();
    let mut devices: Vec<_> = (0..3)
        .map(|_| {
            Driver::new(
                Client::create(MemoryStore::default(), config.clone()).unwrap(),
                delivery.clone(),
                OwnerOnline {
                    inner: authority.clone(),
                    online: online.clone(),
                },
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
    for producer in &ids[..2] {
        for publisher in plan.publishers() {
            let offers: Vec<_> = devices.iter().map(|d| d.join_request().unwrap()).collect();
            let index = ids.iter().position(|id| *id == publisher).unwrap();
            let (messages, _) = devices[index]
                .provision_inventory(&plan, &offers, *producer, 4)
                .unwrap();
            for message in messages {
                let index = ids.iter().position(|id| *id == message.recipient).unwrap();
                devices[index].accept_inventory(&[message.request]).unwrap();
            }
            for d in &mut devices {
                d.poll().unwrap();
            }
        }
    }
    devices[0].change_members(&ids, Policy::None).unwrap();
    devices[1].sync().unwrap();
    devices[2].sync().unwrap();
    online.store(false, Ordering::SeqCst);
    let (_, authored) = devices[1].refresh_keys().unwrap();
    assert_eq!(authored.io.membership_reads, 1);
    let received = devices[2].poll().unwrap();
    assert_eq!(received.io.membership_reads, 1);
    assert!(received
        .events
        .iter()
        .any(|e| matches!(e, Event::ContributionInstalled { .. })));
    devices[2].send(b"refreshed while owner offline").unwrap();
    assert!(devices[0].poll().unwrap().events.iter().any(|e|matches!(e,Event::Message{plaintext,..} if plaintext.as_slice()==b"refreshed while owner offline")));
}

#[test]
fn paged_history_freezes_selection_resumes_and_carries_embedded_attachment_access() {
    let (mut ds, delivery, _) = devices(3);
    let ids: Vec<_> = ds
        .iter()
        .map(|d| d.join_request().unwrap().device_id())
        .collect();
    provision(&mut ds[..2], ids[0]);
    ds[0]
        .change_members(&ids[..2], Policy::AllRetained)
        .unwrap();
    ds[1].sync().unwrap();
    let mut jobs = ContentJobs::create(
        MemoryStore::default(),
        ds[0].client().delivery_config().unwrap(),
    )
    .unwrap();
    let upload = jobs
        .prepare_attachment(3, "hello.txt", "text/plain")
        .unwrap();
    ds[0]
        .write_attachment_chunk(&mut jobs, upload, b"abc")
        .unwrap();
    let (attachment, _) = ds[0].finish_attachment(&mut jobs, upload).unwrap();
    let content = MessageContent::new(b"attached", &[attachment]).unwrap();
    ds[0].send_content(&content).unwrap();
    for i in 0..64u32 {
        ds[0].send(&i.to_be_bytes()).unwrap();
    }
    provision(&mut ds, ids[0]);
    ds[0].change_members(&ids, Policy::AllRetained).unwrap();
    ds[2].sync().unwrap();
    let recipient = ds[2].join_request().unwrap();
    let range = HistoryRange {
        first_era: 0,
        last_era: 1,
    };
    let (grant, root, _) = ds[0].prepare_history_grant(&recipient, range).unwrap();
    ds[0].send(b"outside frozen selection").unwrap();
    assert_eq!(
        ds[0].resume_history_grant(grant).unwrap().0.to_bytes(),
        root.to_bytes()
    );
    // A queued explicit grant remains valid after the recipient advances past admission.
    ds[0].change_members(&ids, Policy::AllRetained).unwrap();
    ds[2].sync().unwrap();
    assert!(ds[1].client_mut().receive(&root.bytes).is_err());
    delivery.retain(&[root.id]).unwrap();
    let accepted = ds[2]
        .accept_history_grant_from(&root.retrieval_request())
        .unwrap();
    assert!(accepted
        .events
        .iter()
        .any(|e| matches!(e,Event::HistoryAvailable{grant:g,records:65} if *g==grant)));
    let first = ds[2].client().history_page_request(grant).unwrap().unwrap();
    let mut transport = delivery.clone();
    let index = transport.fetch(&first).unwrap().pop().unwrap();
    let before = ds[2].client().history_progress(grant).unwrap();
    let mut tampered = index.clone();
    let n = tampered.len();
    tampered[n - 1] ^= 1;
    assert!(ds[2]
        .client_mut()
        .receive_history_page_record(grant, &tampered)
        .is_err());
    assert_eq!(
        ds[2]
            .client()
            .history_page_request(grant)
            .unwrap()
            .unwrap()
            .selector,
        first.selector
    );
    assert_eq!(before.read, 0);
    let r = ds[2].read_history_page(grant).unwrap();
    assert_eq!(
        r.events
            .iter()
            .filter(|e| matches!(e, Event::HistoryMessage { .. }))
            .count(),
        64
    );
    assert_eq!(ds[2].client().history_progress(grant).unwrap().read, 64);
    assert!(
        ds[2].client().history_requests(range).unwrap().is_empty(),
        "paged import must not retain all capabilities in the live archive map"
    );
    let (client, t, a) = ds.remove(2).into_parts();
    ds.push(
        Driver::new(
            Client::open(client.into_store()).unwrap(),
            t,
            a,
            DriverOptions::default(),
        )
        .unwrap(),
    );
    let r = ds[2].read_history_page(grant).unwrap();
    assert_eq!(r.events.len(), 1);
    assert!(ds[2].client().history_progress(grant).unwrap().complete);
    assert_eq!(
        ds[2]
            .client()
            .storage()
            .messages()
            .iter()
            .filter(|m| m.historical)
            .count(),
        65
    );
    let archived = ds[2]
        .client()
        .storage()
        .messages()
        .iter()
        .find_map(|m| MessageContent::from_message_bytes(&m.plaintext).ok())
        .unwrap();
    assert_eq!(archived.body(), b"attached");
    let mut recipient_jobs = ContentJobs::create(
        MemoryStore::default(),
        ds[2].client().delivery_config().unwrap(),
    )
    .unwrap();
    let download = recipient_jobs
        .prepare_download(&archived.attachments()[0])
        .unwrap();
    let (chunk, _) = ds[2]
        .read_attachment_chunk(&mut recipient_jobs, download)
        .unwrap();
    assert_eq!(chunk.unwrap().bytes.as_slice(), b"abc");
    recipient_jobs.acknowledge_chunk(download, 0).unwrap();
    let old = ds[2].client().history_progress(grant).unwrap().read;
    ds[2]
        .accept_history_grant_from(&root.retrieval_request())
        .unwrap();
    assert_eq!(ds[2].client().history_progress(grant).unwrap().read, old);
    ds[2].send(b"live after paged history").unwrap();
}

#[test]
fn external_source_archive_and_incremental_export_exceed_live_staging_limit() {
    let (mut ds, _, _) = devices_with_limits(
        2,
        Limits {
            archive_records: 2,
            ..Limits::default()
        },
    );
    let ids: Vec<_> = ds
        .iter()
        .map(|d| d.join_request().unwrap().device_id())
        .collect();
    provision(&mut ds, ids[0]);
    ds[0].change_members(&ids, Policy::AllRetained).unwrap();
    ds[1].sync().unwrap();
    let mut vault = ds[0]
        .create_archive_vault(MemoryStore::default(), MemoryArchiveObjects::default())
        .unwrap();
    let baseline = ds[0]
        .client()
        .storage()
        .load()
        .unwrap()
        .unwrap()
        .bytes
        .len();
    for i in 0..130u32 {
        ds[0].send_archived(&mut vault, &i.to_be_bytes()).unwrap();
    }
    assert_eq!(vault.records().unwrap(), 130);
    assert!(
        ds[0]
            .client()
            .storage()
            .load()
            .unwrap()
            .unwrap()
            .bytes
            .len()
            < baseline + 8192,
        "archive keys grew inside live snapshot"
    );
    let offer = ds[1].join_request().unwrap();
    let range = HistoryRange {
        first_era: 0,
        last_era: 0,
    };
    assert!(matches!(
        ds[0].prepare_history_grant(&offer, range),
        Err(Error::State)
    ));
    let reader = ds[0].begin_archive_read(&mut vault, range).unwrap();
    let (grant, _) = ds[0]
        .begin_history_export(&mut vault, &offer, range)
        .unwrap();
    assert!(ds[0].finish_history_export(&mut vault, grant).is_err());
    ds[0]
        .send_archived(&mut vault, b"outside frozen index")
        .unwrap();
    vault.advance_export(grant).unwrap();
    let first = vault.export_outbox(grant).unwrap().unwrap();
    let (store, objects) = vault.into_parts();
    vault = ds[0].open_archive_vault(store, objects).unwrap();
    vault.advance_export(grant).unwrap();
    assert_eq!(
        first.to_bytes(),
        vault.export_outbox(grant).unwrap().unwrap().to_bytes()
    );
    for _ in 0..32 {
        if vault.export_progress(grant).unwrap().root_ready {
            break;
        }
        ds[0].advance_history_export(&mut vault, grant).unwrap();
    }
    assert!(vault.export_progress(grant).unwrap().root_ready);
    assert_eq!(vault.export_progress(grant).unwrap().selected, 130);
    let (root, _) = ds[0].finish_history_export(&mut vault, grant).unwrap();
    assert!(vault.exports().unwrap().is_empty());
    assert_eq!(
        ds[0]
            .finish_history_export(&mut vault, grant)
            .unwrap()
            .0
            .to_bytes(),
        root.to_bytes()
    );
    let mut received_vault = ds[1]
        .create_archive_vault(MemoryStore::default(), MemoryArchiveObjects::default())
        .unwrap();
    for _ in 0..8 {
        ds[1].poll_archived(&mut received_vault).unwrap();
        if received_vault.records().unwrap() >= 4 {
            break;
        }
    }
    assert!(
        received_vault.records().unwrap() >= 4,
        "small live staging prevented normal polling"
    );
    ds[1]
        .accept_history_grant_from(&root.retrieval_request())
        .unwrap();
    while !ds[1].client().history_progress(grant).unwrap().complete {
        ds[1].read_history_page(grant).unwrap();
    }
    assert_eq!(
        ds[1]
            .client()
            .storage()
            .messages()
            .iter()
            .filter(|m| m.historical)
            .count(),
        130
    );
    while !vault.read_progress(reader).unwrap().complete {
        ds[0].read_archive_page(&mut vault, reader).unwrap();
    }
    assert_eq!(vault.read_progress(reader).unwrap().read, 130);
    assert_eq!(
        ds[0]
            .client()
            .storage()
            .messages()
            .iter()
            .filter(|m| m.historical)
            .count(),
        130
    );
    let mut done = ds[0].forget_archived_history(&mut vault, range).unwrap();
    assert!(!done);
    while !done {
        done = ds[0].continue_archive_forget(&mut vault).unwrap();
    }
    assert!(vault.readers().unwrap().is_empty());
    assert_eq!(vault.records().unwrap(), 0);
    ds[0]
        .send_archived(&mut vault, b"permanently forgotten era")
        .unwrap();
    assert_eq!(vault.records().unwrap(), 0);
    assert!(matches!(
        ds[0].client_mut().forget_history(range),
        Err(Error::State)
    ));
    let replacement = ArchiveVault::create(
        MemoryStore::default(),
        MemoryArchiveObjects::default(),
        ds[0].client().delivery_config().unwrap(),
        ids[0],
    )
    .unwrap();
    let (s, o) = replacement.into_parts();
    assert!(ds[0].open_archive_vault(s, o).is_err());
}

#[cfg(feature = "sqlite")]
#[test]
fn persistent_source_archive_restarts_rejects_rollback_and_preserves_staging_on_corruption() {
    let (mut ds, _, _) = devices(2);
    let ids: Vec<_> = ds
        .iter()
        .map(|d| d.join_request().unwrap().device_id())
        .collect();
    provision(&mut ds, ids[0]);
    ds[0].change_members(&ids, Policy::AllRetained).unwrap();
    ds[1].sync().unwrap();
    let dir = tempfile::tempdir().unwrap();
    let roots = dir.path().join("roots.sqlite");
    let data = dir.path().join("objects.sqlite");
    let backup = dir.path().join("old-roots.sqlite");
    let witness = MemoryWitness::default();
    let vault = ds[0]
        .create_archive_vault(
            SqliteStore::open(&roots, witness.clone(), [9; 32]).unwrap(),
            SqliteArchiveObjects::open(&data, 16 * 1024 * 1024).unwrap(),
        )
        .unwrap();
    let (s, o) = vault.into_parts();
    drop(s);
    drop(o);
    std::fs::copy(&roots, &backup).unwrap();
    let mut vault = ds[0]
        .open_archive_vault(
            SqliteStore::open(&roots, witness.clone(), [9; 32]).unwrap(),
            SqliteArchiveObjects::open(&data, 16 * 1024 * 1024).unwrap(),
        )
        .unwrap();
    ds[0]
        .send_archived(&mut vault, b"persistent source archive payload")
        .unwrap();
    let offer = ds[1].join_request().unwrap();
    let range = HistoryRange {
        first_era: 0,
        last_era: 0,
    };
    let (grant, _) = ds[0]
        .begin_history_export(&mut vault, &offer, range)
        .unwrap();
    vault.advance_export(grant).unwrap();
    vault.advance_export(grant).unwrap();
    let pending = vault.export_outbox(grant).unwrap().unwrap();
    let (s, o) = vault.into_parts();
    drop(s);
    drop(o);
    assert!(SqliteStore::open(&backup, witness.clone(), [9; 32]).is_err());
    let mut vault = ds[0]
        .open_archive_vault(
            SqliteStore::open(&roots, witness, [9; 32]).unwrap(),
            SqliteArchiveObjects::open(&data, 16 * 1024 * 1024).unwrap(),
        )
        .unwrap();
    assert_eq!(
        pending.to_bytes(),
        vault.export_outbox(grant).unwrap().unwrap().to_bytes()
    );
    let db = rusqlite::Connection::open(&data).unwrap();
    db.execute(
        "UPDATE archive_objects SET bytes=zeroblob(length(bytes))",
        [],
    )
    .unwrap();
    ds[0].send(b"must stay in live staging").unwrap();
    assert!(ds[0].archive_history(&mut vault, 64).is_err());
    assert_eq!(ds[0].client().staged_archive_records().unwrap(), 1);
}

#[test]
fn archive_collection_preserves_frozen_exports_readers_and_concurrent_source_writes() {
    let (mut ds, _, _) = devices(2);
    let ids: Vec<_> = ds
        .iter()
        .map(|d| d.join_request().unwrap().device_id())
        .collect();
    provision(&mut ds, ids[0]);
    ds[0].change_members(&ids, Policy::AllRetained).unwrap();
    ds[1].sync().unwrap();
    let mut vault = ds[0]
        .create_archive_vault(MemoryStore::default(), MemoryArchiveObjects::default())
        .unwrap();
    for i in 0..96u32 {
        ds[0].send_archived(&mut vault, &i.to_be_bytes()).unwrap();
    }
    let range = HistoryRange {
        first_era: 0,
        last_era: 0,
    };
    let reader = ds[0].begin_archive_read(&mut vault, range).unwrap();
    let offer = ds[1].join_request().unwrap();
    let (grant, _) = ds[0]
        .begin_history_export(&mut vault, &offer, range)
        .unwrap();
    let (s, o) = vault.into_parts();
    let before = o.ciphertext_bytes();
    vault = ds[0].open_archive_vault(s, o).unwrap();
    ds[0].start_archive_collection(&mut vault).unwrap();
    ds[0].collect_archive_step(&mut vault, 8).unwrap();
    for _ in 0..8 {
        ds[0]
            .send_archived(&mut vault, b"new after cutoff")
            .unwrap();
    }
    let (s, o) = vault.into_parts();
    vault = ds[0].open_archive_vault(s, o).unwrap();
    while !ds[0]
        .collect_archive_step(&mut vault, 64)
        .unwrap()
        .finished()
    {}
    assert_eq!(vault.records().unwrap(), 104);
    assert!(
        vault
            .collection_progress()
            .unwrap()
            .unwrap()
            .reclaimed_bytes
            > 0
    );
    let (s, o) = vault.into_parts();
    assert!(o.ciphertext_bytes() < before);
    vault = ds[0].open_archive_vault(s, o).unwrap();
    while !vault.read_progress(reader).unwrap().complete {
        ds[0].read_archive_page(&mut vault, reader).unwrap();
    }
    assert_eq!(vault.read_progress(reader).unwrap().read, 96);
    while !vault.export_progress(grant).unwrap().root_ready {
        ds[0].advance_history_export(&mut vault, grant).unwrap();
    }
    let (root, _) = ds[0].finish_history_export(&mut vault, grant).unwrap();
    ds[1]
        .accept_history_grant_from(&root.retrieval_request())
        .unwrap();
    while !ds[1].client().history_progress(grant).unwrap().complete {
        ds[1].read_history_page(grant).unwrap();
    }
    assert_eq!(
        ds[1]
            .client()
            .storage()
            .messages()
            .iter()
            .filter(|m| m.historical)
            .count(),
        96
    );
}
#[cfg(feature = "sqlite")]
#[test]
fn collection_restarts_from_witnessed_root_and_sqlite_marks() {
    let (mut ds, _, _) = devices(2);
    let ids: Vec<_> = ds
        .iter()
        .map(|d| d.join_request().unwrap().device_id())
        .collect();
    provision(&mut ds, ids[0]);
    ds[0].change_members(&ids, Policy::AllRetained).unwrap();
    ds[1].sync().unwrap();
    let dir = tempfile::tempdir().unwrap();
    let roots = dir.path().join("gc-roots.sqlite");
    let objects = dir.path().join("gc-objects.sqlite");
    let witness = MemoryWitness::default();
    let mut vault = ds[0]
        .create_archive_vault(
            SqliteStore::open(&roots, witness.clone(), [9; 32]).unwrap(),
            SqliteArchiveObjects::open(&objects, 16 * 1024 * 1024).unwrap(),
        )
        .unwrap();
    for i in 0..32u32 {
        ds[0].send_archived(&mut vault, &i.to_be_bytes()).unwrap();
    }
    let reader = ds[0]
        .begin_archive_read(
            &mut vault,
            HistoryRange {
                first_era: 0,
                last_era: 0,
            },
        )
        .unwrap();
    ds[0].start_archive_collection(&mut vault).unwrap();
    ds[0].collect_archive_step(&mut vault, 1).unwrap();
    ds[0].collect_archive_step(&mut vault, 1).unwrap();
    let (s, o) = vault.into_parts();
    let before = o.ciphertext_bytes().unwrap();
    drop(s);
    drop(o);
    let mut vault = ds[0]
        .open_archive_vault(
            SqliteStore::open(&roots, witness, [9; 32]).unwrap(),
            SqliteArchiveObjects::open(&objects, 16 * 1024 * 1024).unwrap(),
        )
        .unwrap();
    while !ds[0]
        .collect_archive_step(&mut vault, 16)
        .unwrap()
        .finished()
    {}
    assert!(
        vault
            .collection_progress()
            .unwrap()
            .unwrap()
            .reclaimed_bytes
            > 0
    );
    while !vault.read_progress(reader).unwrap().complete {
        ds[0].read_archive_page(&mut vault, reader).unwrap();
    }
    assert_eq!(vault.read_progress(reader).unwrap().read, 32);
    let (s, o) = vault.into_parts();
    assert!(o.ciphertext_bytes().unwrap() < before);
    drop(s);
}

#[test]
fn compacted_directory_reassigns_slots_only_after_new_inventory_and_preserves_unread_eras() {
    let (mut ds, _, _) = devices_with_limits(
        3,
        Limits {
            roster_capacity: 8,
            ..Limits::default()
        },
    );
    let ids: Vec<_> = ds
        .iter()
        .map(|d| d.join_request().unwrap().device_id())
        .collect();
    provision(&mut ds, ids[0]);
    ds[0].change_members(&ids, Policy::AllRetained).unwrap();
    ds[1].sync().unwrap();
    let delayed = ds[0]
        .client_mut()
        .encrypt(b"unread before slot reassignment")
        .unwrap();
    // Model ciphertext durably queued by a delayed external transport, not this mailbox.
    ds[0].client_mut().acknowledge(delayed.id).unwrap();
    ds[0].flush().unwrap();
    ds[0]
        .change_members(&ids[..2], Policy::AllRetained)
        .unwrap();
    ds[1].sync().unwrap();
    let mut exchange = PrivateExchange {
        work: Vec::new(),
        offers: Default::default(),
        leases: Default::default(),
        queued: Vec::new(),
    };
    for d in &mut ds[..2] {
        exchange.offers.insert(
            d.join_request().unwrap().device_id(),
            d.client_mut().reserve_enrollment(4).unwrap().into(),
        );
    }
    let (plan, _) = ds[0].begin_directory_compaction(2, 4).unwrap();
    assert_eq!(plan.capacity(), 2);
    assert!(matches!(
        ds[0].finish_directory_compaction(),
        Err(Error::Inventory)
    ));
    ds[0]
        .dispatch_directory_compaction(&mut exchange, 1)
        .unwrap();
    let d = ds.remove(0);
    let (client, transport, authority) = d.into_parts();
    ds.insert(
        0,
        Driver::new(
            Client::open(client.into_store()).unwrap(),
            transport,
            authority,
            DriverOptions::default(),
        )
        .unwrap(),
    );
    let resumed = ds[0].begin_directory_compaction(2, 4).unwrap().0;
    assert_eq!(resumed.to_private_bytes(), plan.to_private_bytes());
    ds[0]
        .dispatch_directory_compaction(&mut exchange, 64)
        .unwrap();
    for work in std::mem::take(&mut exchange.work) {
        let i = ids.iter().position(|id| *id == work.recipient()).unwrap();
        ds[i].execute_inventory_work(&work, &mut exchange).unwrap();
        for message in std::mem::take(&mut exchange.queued) {
            let i = ids.iter().position(|id| *id == message.recipient).unwrap();
            ds[i].accept_inventory(&[message.request]).unwrap();
        }
        for d in &mut ds[..2] {
            d.poll().unwrap();
        }
    }
    assert!(
        ds[0]
            .client()
            .directory_compaction_progress()
            .unwrap()
            .inventory_ready
    );
    ds[0].finish_directory_compaction().unwrap();
    ds[1].sync().unwrap();
    assert!(
        ds[0]
            .client()
            .directory_compaction_progress()
            .unwrap()
            .installed
    );
    assert_eq!(ds[0].client().limits().unwrap().roster_capacity, 2);
    assert_eq!(ds[1].client().limits().unwrap().roster_capacity, 2);
    assert!(ds[1].receive(&delayed.bytes).unwrap().events.iter().any(|e|matches!(e,Event::Message{plaintext,..} if plaintext.as_slice()==b"unread before slot reassignment")));
    ds[0].send(b"fresh compacted directory").unwrap();
    assert!(ds[1].poll().unwrap().events.iter().any(|e|matches!(e,Event::Message{plaintext,..} if plaintext.as_slice()==b"fresh compacted directory")));
}

#[test]
fn shared_content_cohorts_collect_independently_without_exposing_exact_attachment_edges() {
    let (mut ds, mut delivery, _) = devices(2);
    let ids = ds
        .iter()
        .map(|d| d.join_request().unwrap().device_id())
        .collect::<Vec<_>>();
    provision(&mut ds, ids[0]);
    ds[0].change_members(&ids, Policy::None).unwrap();
    ds[1].sync().unwrap();
    let config = ds[0].client().delivery_config().unwrap();
    let first = ContentCohort::new(&config);
    let second = ContentCohort::new(&config);
    let mut jobs = ds[0].create_content_jobs(MemoryStore::default()).unwrap();
    jobs.set_retention_cohort(&first).unwrap();
    let mut refs = Vec::new();
    let mut records = Vec::new();
    for i in 0..3 {
        if i == 2 {
            jobs.set_retention_cohort(&second).unwrap();
        }
        let job = jobs
            .prepare_attachment(3, "x", "application/octet-stream")
            .unwrap();
        let chunk = jobs.write_attachment_chunk(job, b"abc").unwrap();
        records.push(chunk.clone());
        ds[0].flush_content(&mut jobs).unwrap();
        refs.push(ds[0].finish_attachment(&mut jobs, job).unwrap().0);
        jobs.forget(job).unwrap();
    }
    let first_message = ds[0]
        .send_content(&MessageContent::new(b"first", &refs[..1]).unwrap())
        .unwrap()
        .0;
    ds[0]
        .send_content(&MessageContent::new(b"other cohort", &refs[2..]).unwrap())
        .unwrap();
    delivery.retain(&[first_message]).unwrap();
    for chunk in &records[..2] {
        assert_eq!(
            delivery.fetch(&chunk.retrieval_request()).unwrap().len(),
            1,
            "one message preserves its shared cohort"
        );
    }
    assert!(
        delivery
            .fetch(&records[2].retrieval_request())
            .unwrap()
            .is_empty(),
        "an unrelated cohort must be collectible"
    );
    let r = ds[1].poll().unwrap();
    let plain = r
        .events
        .iter()
        .find_map(|e| {
            if let Event::Message { id, plaintext, .. } = e {
                (*id == first_message).then_some(plaintext)
            } else {
                None
            }
        })
        .unwrap();
    let content = MessageContent::from_message_bytes(plain).unwrap();
    let mut recipient = ds[1].create_content_jobs(MemoryStore::default()).unwrap();
    let job = recipient
        .prepare_download(&content.attachments()[0])
        .unwrap();
    assert_eq!(
        ds[1]
            .read_attachment_chunk(&mut recipient, job)
            .unwrap()
            .0
            .unwrap()
            .bytes
            .as_slice(),
        b"abc"
    );
    // Public placement contains the common cohort, never an individual attachment's ID.
    let frame = delivery
        .fetch(&Fetch {
            kind: FetchKind::Object,
            selector: first_message,
            authorization: config.control_capability,
        })
        .unwrap()
        .remove(0);
    assert!(!frame.windows(32).any(|w| w == records[0].id));
}

#[test]
fn retained_history_preserves_selected_era_and_embedded_attachments_without_pinning_other_eras() {
    for paged in [false, true] {
        let (mut ds, mut delivery, _) = devices(2);
        let ids: Vec<_> = ds
            .iter()
            .map(|d| d.join_request().unwrap().device_id())
            .collect();
        provision(&mut ds, ids[0]);
        ds[0].change_members(&ids, Policy::AllRetained).unwrap();
        ds[1].sync().unwrap();
        let config = ds[0].client().delivery_config().unwrap();
        let mut jobs = ds[0].create_content_jobs(MemoryStore::default()).unwrap();
        let mut chunks = Vec::new();
        for era in 0..2 {
            if era != 0 {
                ds[0].change_members(&ids, Policy::AllRetained).unwrap();
                ds[1].sync().unwrap();
            }
            jobs.set_retention_cohort(&ContentCohort::new(&config))
                .unwrap();
            let job = jobs
                .prepare_attachment(3, "attached.txt", "text/plain")
                .unwrap();
            chunks.push(jobs.write_attachment_chunk(job, b"abc").unwrap());
            ds[0].flush_content(&mut jobs).unwrap();
            let attachment = ds[0].finish_attachment(&mut jobs, job).unwrap().0;
            // Raw API recognizes typed embedded content and preserves precisely its cohorts too.
            ds[0]
                .send(
                    &MessageContent::new(b"caption", &[attachment])
                        .unwrap()
                        .to_message_bytes(),
                )
                .unwrap();
        }
        let recipient = ds[1].join_request().unwrap();
        let range = HistoryRange {
            first_era: 0,
            last_era: 0,
        };
        let (grant, root) = if paged {
            let (grant, root, _) = ds[0].prepare_history_grant(&recipient, range).unwrap();
            (Some(grant), root)
        } else {
            let root = ds[0].client_mut().grant_history(&recipient, range).unwrap();
            ds[0].flush().unwrap();
            (None, root)
        };
        delivery.retain(&[root.id]).unwrap();
        assert_eq!(
            delivery
                .fetch(&chunks[0].retrieval_request())
                .unwrap()
                .len(),
            1
        );
        assert!(delivery
            .fetch(&chunks[1].retrieval_request())
            .unwrap()
            .is_empty());
        if let Some(grant) = grant {
            ds[1]
                .accept_history_grant_from(&root.retrieval_request())
                .unwrap();
            while !ds[1].client().history_progress(grant).unwrap().complete {
                ds[1].read_history_page(grant).unwrap();
            }
        } else {
            ds[1]
                .accept_history_grant_from(&root.retrieval_request())
                .unwrap();
            ds[1].read_history(range).unwrap();
        }
        let messages = ds[1].client().storage().messages();
        let content = messages
            .iter()
            .find_map(|m| MessageContent::from_message_bytes(&m.plaintext).ok())
            .unwrap();
        let mut downloads = ds[1].create_content_jobs(MemoryStore::default()).unwrap();
        let job = downloads
            .prepare_download(&content.attachments()[0])
            .unwrap();
        assert_eq!(
            ds[1]
                .read_attachment_chunk(&mut downloads, job)
                .unwrap()
                .0
                .unwrap()
                .bytes
                .as_slice(),
            b"abc"
        );
    }
}

#[test]
fn forty_membership_epochs_keep_offline_return_restarts_and_explicit_retirement_consistent() {
    let (mut ds, _, _) = devices(4);
    let ids = ds
        .iter()
        .map(|d| d.client().device_id().unwrap())
        .collect::<Vec<_>>();
    for epoch in 0..40 {
        if epoch % 6 == 0 {
            provision(&mut ds, ids[0]);
        }
        for d in &mut ds {
            let current = d.client().current_era().unwrap().map(|v| v.0);
            for (era, _) in d.client().retained_eras().unwrap() {
                if Some(era) != current {
                    d.client_mut().forget_era(era).unwrap();
                }
            }
        }
        // One member is repeatedly removed/re-admitted; another returns only every fourth epoch.
        let members = if epoch % 2 == 0 { &ids[..] } else { &ids[..3] };
        ds[0].change_members(members, Policy::None).unwrap();
        ds[1].sync().unwrap();
        if epoch % 4 == 0 {
            ds[2].sync().unwrap();
        }
        if epoch % 2 == 0 {
            ds[3].sync().unwrap();
        }
        let body = format!("epoch {epoch}");
        ds[0].send(body.as_bytes()).unwrap();
        let report = ds[1].poll().unwrap();
        assert!(report.events.iter().any(
            |e| matches!(e,Event::Message{plaintext,..} if plaintext.as_slice()==body.as_bytes())
        ));
        if epoch % 5 == 0 {
            let device = ds.remove(1);
            let (c, t, a) = device.into_parts();
            ds.insert(
                1,
                Driver::new(
                    Client::open(c.into_store()).unwrap(),
                    t,
                    a,
                    DriverOptions::default(),
                )
                .unwrap(),
            );
        }
    }
    assert_eq!(ds[1].client().storage().messages().len(), 40);
    assert_eq!(ds[1].client().current_era().unwrap().unwrap().1, 39);
}

#[test]
fn a_full_page_of_seen_records_still_reports_more_mailbox_work() {
    let (mut ds, _, _) = devices(2);
    let ids = ds
        .iter()
        .map(|d| d.client().device_id().unwrap())
        .collect::<Vec<_>>();
    provision(&mut ds, ids[0]);
    ds[0].change_members(&ids, Policy::None).unwrap();
    ds[1].sync().unwrap();
    let d = ds.remove(1);
    let (c, t, a) = d.into_parts();
    ds.push(
        Driver::new(
            c,
            t,
            a,
            DriverOptions {
                mailbox_page: 1,
                ..DriverOptions::default()
            },
        )
        .unwrap(),
    );
    ds[0].send(b"one").unwrap();
    for _ in 0..32 {
        if !ds[1].poll().unwrap().mailbox_more {
            break;
        }
    }
    assert_eq!(ds[1].client().storage().messages().len(), 1);
    // Explicit cursor forgetting/recovery replays old pages without restoring ratchet keys.
    ds[1].client_mut().forget_delivery_stream([0; 32]).unwrap();
    ds[0].send(b"two").unwrap();
    let mut empty_full = false;
    let mut drained = false;
    for _ in 0..32 {
        let report = ds[1].poll().unwrap();
        empty_full |= report.mailbox_more && report.events.is_empty();
        if !report.mailbox_more {
            drained = true;
            break;
        }
    }
    assert!(empty_full, "the already-seen message is an empty full page");
    assert!(drained);
    assert_eq!(ds[1].client().storage().messages().len(), 2);
}
#[test]
fn a_poll_that_finds_nothing_saves_nothing() {
    let (mut ds, _, _) = devices(2);
    let ids = ds
        .iter()
        .map(|d| d.client().device_id().unwrap())
        .collect::<Vec<_>>();
    provision(&mut ds, ids[0]);
    ds[0].change_members(&ids, Policy::None).unwrap();
    ds[1].sync().unwrap();
    ds[0].send(b"one").unwrap();
    for _ in 0..4 {
        ds[1].poll().unwrap();
    }
    assert_eq!(ds[1].client().storage().messages().len(), 1);
    let revision = |d: &Device| d.client().storage().load().unwrap().unwrap().revision;
    let before = revision(&ds[1]);
    for _ in 0..3 {
        ds[1].poll().unwrap();
    }
    assert_eq!(revision(&ds[1]), before);
    ds[0].send(b"two").unwrap();
    ds[1].poll().unwrap();
    assert!(revision(&ds[1]) > before);
    assert_eq!(ds[1].client().storage().messages().len(), 2);
}

#[test]
fn a_page_that_large_records_end_early_reports_more_mailbox_work() {
    let (mut ds, _, _) = devices(2);
    let ids = ds
        .iter()
        .map(|d| d.client().device_id().unwrap())
        .collect::<Vec<_>>();
    provision(&mut ds, ids[0]);
    ds[0].change_members(&ids, Policy::None).unwrap();
    ds[1].sync().unwrap();
    for n in 0..12 {
        ds[0].send(&vec![n; 1_000_000]).unwrap();
    }
    let first = ds[1].poll().unwrap();
    assert!(ds[1].client().storage().messages().len() < 12);
    assert!(first.mailbox_more);
    for _ in 0..12 {
        if !ds[1].poll().unwrap().mailbox_more {
            break;
        }
    }
    assert_eq!(ds[1].client().storage().messages().len(), 12);
}
