use coppice::*;
#[test]
fn recipient_bound_bootstrap_authenticates_owner_group_expiry_and_contact() {
    let mut owner_keys = MemoryKeyStore::default();
    let policy = |_: Approval<'_>| Ok(());
    let mut owner =
        OwnerGovernance::create(MemoryStore::default(), &mut owner_keys, "owner", policy).unwrap();
    let config = GroupConfig::new(owner.public_key(), Limits::default()).unwrap();
    let mut recipient_keys = MemoryKeyStore::default();
    let request = BootstrapRequest::prepare(&mut recipient_keys, "recipient").unwrap();
    let repeated = BootstrapRequest::prepare(&mut recipient_keys, "recipient").unwrap();
    assert_eq!(request.id(), repeated.id());
    let request = BootstrapRequest::from_bytes(&request.to_bytes()).unwrap();
    let invite = owner.issue_bootstrap(&config, &request, 100).unwrap();
    let invite = BootstrapInvite::from_bytes(&invite.to_bytes()).unwrap();
    let (received, contact) = invite
        .accept(
            &recipient_keys,
            "recipient",
            owner.public_key(),
            config.group_id(),
            99,
        )
        .unwrap();
    assert_eq!(
        received.to_secret_bytes().unwrap(),
        config.to_secret_bytes().unwrap()
    );
    assert_eq!(contact.route(), owner.contact().route());
    let client = Client::create(MemoryStore::default(), received).unwrap();
    assert!(
        client.current_era().unwrap().is_none(),
        "bootstrap must not grant membership or live payload keys"
    );
    assert!(invite
        .accept(
            &recipient_keys,
            "recipient",
            owner.public_key(),
            config.group_id(),
            100
        )
        .is_err());
    assert!(invite
        .accept(&recipient_keys, "recipient", owner.public_key(), [9; 32], 0)
        .is_err());
    let outsider = TrustedAuthority::new();
    assert!(invite
        .accept(
            &recipient_keys,
            "recipient",
            outsider.public_key(),
            config.group_id(),
            0
        )
        .is_err());
    BootstrapRequest::prepare(&mut recipient_keys, "other").unwrap();
    assert!(invite
        .accept(
            &recipient_keys,
            "other",
            owner.public_key(),
            config.group_id(),
            0
        )
        .is_err());
    let mut altered = invite.to_bytes();
    let index = altered.len() - 1;
    altered[index] ^= 1;
    assert!(BootstrapInvite::from_bytes(&altered)
        .unwrap()
        .accept(
            &recipient_keys,
            "recipient",
            owner.public_key(),
            config.group_id(),
            0
        )
        .is_err());
}
#[test]
fn durable_approvals_bind_exact_intents_and_trusted_time_across_restart() {
    let authority = TrustedAuthority::new();
    let config = GroupConfig::new(authority.public_key(), Limits::default()).unwrap();
    let mut client = Client::create(MemoryStore::default(), config).unwrap();
    let offer = client.join_request().unwrap();
    let setup = client
        .prepare_cohort(std::slice::from_ref(&offer), offer.device_id(), 1)
        .unwrap();
    let commitment = Approval::Inventory(&setup).commitment();
    let mut approvals = StoredApprovals::create(MemoryStore::default()).unwrap();
    assert!(matches!(
        approvals.authorize(Approval::Inventory(&setup)),
        Err(Error::Unauthorized)
    ));
    approvals.permit(commitment, 10).unwrap();
    approvals.authorize(Approval::Inventory(&setup)).unwrap();
    let mut approvals = StoredApprovals::open(approvals.into_store()).unwrap();
    approvals.authorize(Approval::Inventory(&setup)).unwrap();
    approvals.tick(9).unwrap();
    approvals.authorize(Approval::Inventory(&setup)).unwrap();
    // A small step back does not extend the permit.
    approvals.tick(8).unwrap();
    approvals.permit([9; 32], 9).unwrap_err();
    approvals.tick(10).unwrap();
    assert!(approvals.authorize(Approval::Inventory(&setup)).is_err());
    approvals.permit(commitment, 20).unwrap();
    approvals.revoke(commitment).unwrap();
    assert!(approvals.authorize(Approval::Inventory(&setup)).is_err());
}

#[test]
fn complete_approval_intents_are_durable_typed_and_deny_by_default() {
    let authority = TrustedAuthority::new();
    let config = GroupConfig::new(authority.public_key(), Limits::default()).unwrap();
    let mut client = Client::create(MemoryStore::default(), config.clone()).unwrap();
    let offer = client.join_request().unwrap();
    let setup = client
        .prepare_cohort(std::slice::from_ref(&offer), offer.device_id(), 1)
        .unwrap();
    let mut approvals = StoredApprovals::create(MemoryStore::default()).unwrap();
    assert!(approvals.authorize(Approval::Inventory(&setup)).is_err());
    assert!(approvals.authorize(Approval::Inventory(&setup)).is_err());
    let mut approvals = StoredApprovals::open(approvals.into_store()).unwrap();
    let pending = approvals.pending(None, 64).unwrap();
    assert_eq!(pending.len(), 1);
    let ApprovalIntent::Inventory(r) = &pending[0] else {
        panic!("wrong intent")
    };
    assert_eq!(r.group_id(), config.group_id());
    assert_eq!(r.members(), setup.members());
    assert_eq!(r.producers(), setup.producers());
    assert_eq!(r.to_private_bytes(), setup.to_private_bytes());
    let id = pending[0].commitment();
    approvals.reject(id).unwrap();
    assert!(approvals.authorize(Approval::Inventory(&setup)).is_err());
    assert!(approvals.pending(None, 64).unwrap().is_empty());
    let mut approvals = StoredApprovals::open(approvals.into_store()).unwrap();
    approvals.permit(id, 10).unwrap();
    approvals.authorize(Approval::Inventory(&setup)).unwrap();
    approvals.tick(10).unwrap();
    assert!(approvals.authorize(Approval::Inventory(&setup)).is_err());
    assert_eq!(approvals.pending(None, 1).unwrap()[0].commitment(), id);
}
