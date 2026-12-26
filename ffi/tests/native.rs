use coppice_client::{
    identity::{AccountIdentity, DeviceIdentity},
    mobile::KeyStoreCallbacks,
    *,
};
use coppice_mobile::*;
use serde_json::{json, Value};
use std::{
    collections::BTreeSet,
    ffi::c_void,
    path::PathBuf,
    sync::{
        atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
        Arc, Condvar, Mutex,
    },
    thread,
    time::Duration,
};

static SERIAL: Mutex<()> = Mutex::new(());
struct AllowFixture;
impl ApprovalPolicy for AllowFixture {
    fn authorize(&mut self, _: Approval<'_>) -> Result<()> {
        Ok(())
    }
}

#[derive(Default)]
struct OwnerControl {
    allow: AtomicBool,
    fault: AtomicBool,
    group: Mutex<String>,
    members: Mutex<BTreeSet<String>>,
    recipient: Mutex<Option<String>>,
    decisions: Mutex<Vec<Value>>,
    releases: AtomicUsize,
    reenter: AtomicU64,
}
unsafe extern "C" fn authorize_owner(ctx: *mut c_void, bytes: *const u8, length: usize) -> i32 {
    let p = &*(ctx as *const Arc<OwnerControl>);
    let v: Value = serde_json::from_slice(std::slice::from_raw_parts(bytes, length)).unwrap();
    p.decisions.lock().unwrap().push(v.clone());
    let reenter = p.reenter.swap(0, Ordering::SeqCst);
    if reenter > 0 {
        assert_eq!(call(reenter, json!({"op":"status"})).0, 5);
        assert_eq!(response(coppice_mobile_close(reenter)).0, 5);
        assert_eq!(account_request(reenter, json!({}), &[]).0, 5);
        assert_eq!(
            identity(json!({"op":"derive","application":"test.identity","seed":"00".repeat(64)})).0,
            5
        );
    }
    if p.fault.load(Ordering::SeqCst) {
        return 2;
    }
    if !p.allow.load(Ordering::SeqCst)
        || v["version"] != 1
        || v["group"] != *p.group.lock().unwrap()
    {
        return 0;
    }
    let members = p.members.lock().unwrap();
    let all = |v: &Value| {
        v.as_array().is_some_and(|a| {
            !a.is_empty() && a.iter().all(|m| members.contains(m.as_str().unwrap()))
        })
    };
    match v["kind"].as_str().unwrap() {
        "inventory" => i32::from(
            all(&v["members"])
                && all(&v["producers"])
                && members.contains(v["publisher"].as_str().unwrap())
                && v["scopes"].as_array().unwrap().iter().all(|s| {
                    all(&s["holders"])
                        && s["tickets"].as_u64().unwrap() <= 4
                        && (s["purpose"] == "entry" || s["purpose"] == "entropy")
                }),
        ),
        "membership" => i32::from(
            all(&v["members"])
                && v["members"].as_array().unwrap().len() == members.len()
                && members.contains(v["author"].as_str().unwrap())
                && v["policy"]["kind"] == "all_retained",
        ),
        "bootstrap" => i32::from(
            p.recipient.lock().unwrap().as_deref() == v["recipient"].as_str()
                && v["expires"] == 100,
        ),
        _ => 0,
    }
}
unsafe extern "C" fn release_approval(ctx: *mut c_void) {
    let policy = Box::from_raw(ctx as *mut Arc<OwnerControl>);
    policy.releases.fetch_add(1, Ordering::SeqCst);
}
fn open_owner(f: &Fixture, policy: &Arc<OwnerControl>, existing: bool) -> (u64, i32, Value) {
    open_owner_mode(f, policy, existing, "external")
}
fn open_owner_mode(
    f: &Fixture,
    policy: &Arc<OwnerControl>,
    existing: bool,
    mode: &str,
) -> (u64, i32, Value) {
    let spec = json!({"version":1,"path":f.path.join("owner.sqlite"),"namespace":"fixture-owner",
        "mode":{"kind":if existing{"existing"}else{"create"}},"approval_mode":mode});
    open_owner_spec(f, policy, spec)
}
fn open_owner_spec(f: &Fixture, policy: &Arc<OwnerControl>, spec: Value) -> (u64, i32, Value) {
    let bytes = serde_json::to_vec(&spec).unwrap();
    let (keys, unused) = f.callbacks();
    unsafe { (unused.release)(unused.context) };
    let policy = ApprovalCallbacks {
        context: Box::into_raw(Box::new(policy.clone())).cast(),
        authorize: authorize_owner,
        release: release_approval,
    };
    let mut h = 0;
    let (s, v) = response(unsafe {
        coppice_mobile_owner_open(bytes.as_ptr(), bytes.len(), &keys, &policy, &mut h)
    });
    (h, s, v)
}

#[test]
fn private_mailbox_uses_native_owner_worker_and_fences_replay_revocation_and_scope() {
    use coppice_client::enrollment::{MailboxRequest, MailboxResponse};
    let _serial = SERIAL.lock().unwrap();
    let f = Fixture::new();
    let policy = Arc::new(OwnerControl::default());
    let roots: Vec<_> = (1..=2)
        .map(|n| AccountIdentity::from_seed("native.mailbox", &[n; 64]).unwrap())
        .collect();
    let devices: Vec<_> = (0..2)
        .map(|_| DeviceIdentity::generate().unwrap())
        .collect();
    let statements: Vec<_> = roots
        .iter()
        .zip(&devices)
        .map(|(r, d)| r.statement([1; 32], None, vec![d.authorization()]).unwrap())
        .collect();
    let mut accounts: Vec<_> = roots.iter().map(|r| hex::encode(r.account_id())).collect();
    accounts.sort();
    let config =
        json!({"application":"native.mailbox","deployment":"01".repeat(32),"accounts":accounts});
    let spec = |existing| json!({"version":1,"path":f.path.join("owner.sqlite"),"namespace":"fixture-owner","mode":{"kind":if existing{"existing"}else{"create"}},"approval_mode":"journal","enrollment":config});
    let (mut owner, status, initial) = open_owner_spec(&f, &policy, spec(false));
    assert_eq!(status, 0, "{initial}");
    assert_eq!(initial["ok"]["enrollment_enabled"], true);
    let local_command = br#"{"op":"group_setup"}"#;
    let (status, _) = response(unsafe {
        coppice_mobile_owner_rpc(owner, local_command.as_ptr(), local_command.len())
    });
    assert_eq!(
        status, 1,
        "the network interface must reject local owner commands"
    );
    let (status, _) =
        response(unsafe { coppice_mobile_owner_rpc(owner, std::ptr::null(), 8 * 1024 * 1024 + 1) });
    assert_eq!(status, 1);
    let mailbox = ok(
        owner,
        json!({"op":"enrollment","command":{"action":"status"}}),
    );
    assert_eq!(mailbox["accounts"], config["accounts"]);
    assert_eq!(mailbox["application"], config["application"]);
    assert_eq!(mailbox["deployment"], config["deployment"]);
    assert_eq!(mailbox["group"], initial["ok"]["group"]);
    let group: Id = hex::decode(initial["ok"]["group"].as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap();
    let setup = ok(owner, json!({"op":"group_setup"}));
    let client_spec = |i, existing, owner| {
        let mode = if existing {
            json!({"kind":"existing"})
        } else {
            json!({"kind":"create","bootstrap":setup["bootstrap"],"audience":{"kind":"direct","application":"native.mailbox","deployment":"01".repeat(32),"accounts":accounts}})
        };
        let mut s = f.spec(i, mode);
        s["owner_contact"] = initial["ok"]["owner_contact"].clone();
        s["local_owner"] = json!(owner);
        s
    };
    let mut clients: Vec<_> = (0..2)
        .map(|i| f.opened(client_spec(i, false, owner)))
        .collect();
    let offers: Vec<_> = clients
        .iter()
        .map(|h| JoinRequest::from_private_bytes(&hex::decode(offer(*h)).unwrap()).unwrap())
        .collect();
    let target = ok(clients[0], json!({"op":"enrollment_target"}));
    assert_eq!(mailbox["owner_route"], target["owner_route"]);
    assert_eq!(target["owner_route"], initial["ok"]["route"]);
    assert_eq!(target["member"], hex::encode(offers[0].device_id()));
    let now = || {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs()
    };
    let request = |i: usize, command: &MailboxRequest| {
        let bytes = command.to_bytes().unwrap();
        let proof = devices[i]
            .request(
                &statements[i],
                "POST",
                target["target"].as_str().unwrap(),
                &bytes,
                now(),
            )
            .unwrap();
        json!({"op":"enrollment_exchange","proof":proof,"request":hex::encode(bytes.as_slice())})
    };
    let publish = MailboxRequest::publish(&offers[0]);
    assert_ne!(call(clients[0], request(0, &publish)).0, 0);
    for i in 0..2 {
        ok(
            owner,
            json!({"op":"enrollment","command":{"action":"observe","statement":statements[i],"fresh_until":now()+300}}),
        );
        let binding = devices[i]
            .bind_group(
                &statements[i],
                group,
                offers[i].device_id(),
                &offers[i].to_private_bytes(),
            )
            .unwrap();
        ok(
            owner,
            json!({"op":"enrollment","command":{"action":"admit","binding":binding,"offer":hex::encode(offers[i].to_private_bytes())}}),
        );
    }
    assert_ne!(call(owner, json!({"op":"enrollment","command":{"action":"observe","statement":statements[0],"fresh_until":now()+300,"now":now()-1}})).0, 0);
    let once = request(0, &publish);
    let response = ok(clients[0], once.clone());
    assert!(matches!(
        MailboxResponse::from_bytes(
            &publish,
            &hex::decode(response["response"].as_str().unwrap()).unwrap()
        )
        .unwrap(),
        MailboxResponse::Published
    ));
    assert_ne!(call(clients[0], once.clone()).0, 0);
    // A different account cannot use the first endpoint's admitted mailbox.
    assert_ne!(call(clients[0], request(1, &publish)).0, 0);
    assert_ne!(call(clients[1], request(0, &publish)).0, 0);
    let lease = json!({"op":"enrollment","command":{"action":"claim","member":hex::encode(offers[0].device_id()),"work":"03".repeat(32)}});
    assert_eq!(
        ok(owner, lease.clone())["offer"],
        hex::encode(offers[0].to_private_bytes())
    );
    let item = PrivateEnrollment::Delivery(EnrollmentDelivery {
        recipient: offers[0].device_id(),
        request: Fetch {
            selector: [5; 32],
            authorization: [6; 32],
            kind: FetchKind::Object,
        },
    });
    let deliver = json!({"op":"enrollment","command":{"action":"deliver","bytes":hex::encode(item.to_private_bytes())}});
    ok(owner, deliver.clone());
    let pending = MailboxRequest::Pending {
        member: offers[0].device_id(),
        after: None,
        limit: 16,
    };
    let bytes = ok(clients[0], request(0, &pending));
    match MailboxResponse::from_bytes(
        &pending,
        &hex::decode(bytes["response"].as_str().unwrap()).unwrap(),
    )
    .unwrap()
    {
        MailboxResponse::Pending { items, .. } => assert_eq!(items[0].id(), item.id()),
        _ => panic!("pending expected"),
    }
    let ack = MailboxRequest::Acknowledge {
        member: offers[0].device_id(),
        id: item.id(),
    };
    ok(clients[0], request(0, &ack));
    for h in clients.drain(..) {
        close(h);
    }
    close(owner);
    let mut downgrade = spec(true);
    downgrade.as_object_mut().unwrap().remove("enrollment");
    assert_ne!(open_owner_spec(&f, &policy, downgrade).1, 0);
    let mut foreign = spec(true);
    foreign["enrollment"]["accounts"] = json!(["99".repeat(32)]);
    assert_ne!(open_owner_spec(&f, &policy, foreign).1, 0);
    let (handle, status, value) = open_owner_spec(&f, &policy, spec(true));
    assert_eq!(status, 0, "{value}");
    owner = handle;
    clients = (0..2)
        .map(|i| f.opened(client_spec(i, true, owner)))
        .collect();
    assert_ne!(call(clients[0], once).0, 0);
    assert_eq!(
        ok(owner, lease.clone())["offer"],
        hex::encode(offers[0].to_private_bytes())
    );
    ok(owner, deliver);
    let bytes = ok(clients[0], request(0, &pending));
    match MailboxResponse::from_bytes(
        &pending,
        &hex::decode(bytes["response"].as_str().unwrap()).unwrap(),
    )
    .unwrap()
    {
        MailboxResponse::Pending { items, .. } => assert!(items.is_empty()),
        _ => panic!("pending expected"),
    }
    let revoked = roots[0]
        .statement([1; 32], Some(&statements[0]), vec![])
        .unwrap();
    let current = roots[0].statement([1; 32], Some(&revoked), vec![]).unwrap();
    ok(
        owner,
        json!({"op":"enrollment","command":{"action":"observe_chain","statements":[revoked,current],"fresh_until":now()+300}}),
    );
    assert_ne!(call(clients[0], request(0, &pending)).0, 0);
    assert_ne!(call(owner, lease).0, 0);
    let pin = ok(
        owner,
        json!({"op":"enrollment","command":{"action":"account_status","account":hex::encode(roots[0].account_id())}}),
    );
    assert_eq!(pin["pin"]["revision"], 3);
    let peer = MailboxRequest::Pending {
        member: offers[1].device_id(),
        after: None,
        limit: 16,
    };
    ok(
        owner,
        json!({"op":"enrollment","command":{"action":"observe_chain","statements":[statements[1]],"fresh_until":null}}),
    );
    assert_ne!(call(clients[1], request(1, &peer)).0, 0);
    ok(
        owner,
        json!({"op":"enrollment","command":{"action":"observe","statement":statements[1],"fresh_until":now()+300}}),
    );
    ok(clients[1], request(1, &peer));
    // A lost independently protected marker disables both local and sealed dispatch.
    let name = "fixture-owner.enrollment-auth/enrollment-v1";
    let record = f.keys.read(name).unwrap().unwrap();
    let mut keys = f.keys.clone();
    assert!(keys.delete(name, record.version).unwrap());
    assert_ne!(
        call(
            owner,
            json!({"op":"enrollment","command":{"action":"status"}})
        )
        .0,
        0
    );
    let peer = MailboxRequest::Pending {
        member: offers[1].device_id(),
        after: None,
        limit: 16,
    };
    assert_ne!(call(clients[1], request(1, &peer)).0, 0);
    for h in clients {
        close(h);
    }
    close(owner);
    assert_ne!(open_owner_spec(&f, &policy, spec(true)).1, 0);
    assert_ne!(open_owner_spec(&f, &policy, spec(false)).1, 0);
}

#[test]
fn mailbox_creation_faults_never_recreate_missing_private_state() {
    let _serial = SERIAL.lock().unwrap();
    for name in [
        "enrollment-auth/enrollment-v1",
        "enrollment-auth/anchor",
        "enrollment-auth/messages",
        "enrollment/anchor",
        "enrollment/messages",
    ] {
        for after in [false, true] {
            let f = Fixture::new();
            let policy = Arc::new(OwnerControl::default());
            let spec = |existing| json!({"version":1,"path":f.path.join("owner.sqlite"),"namespace":"fixture-owner","mode":{"kind":if existing{"existing"}else{"create"}},"enrollment":{"application":"test.mailbox","deployment":"01".repeat(32),"accounts":["02".repeat(32)]}});
            *f.control.fail_cas.lock().unwrap() = Some((format!("fixture-owner.{name}"), after));
            let (h, status, _) = open_owner_spec(&f, &policy, spec(false));
            assert_eq!(h, 0);
            assert_ne!(status, 0, "{name}/{after}");
            assert!(f.control.fail_cas.lock().unwrap().is_none());
            assert_ne!(open_owner_spec(&f, &policy, spec(true)).1, 0);
            assert_ne!(open_owner_spec(&f, &policy, spec(false)).1, 0);
        }
    }
}

#[test]
fn journal_owner_requires_exact_durable_consent_for_inventory_and_membership() {
    let _serial = SERIAL.lock().unwrap();
    let f = Fixture::new();
    let policy = Arc::new(OwnerControl::default());
    let (mut owner, status, initial) = open_owner_mode(&f, &policy, false, "journal");
    assert_eq!(status, 0, "{initial}");
    assert_eq!(initial["ok"]["approval_mode"], "journal");
    *policy.group.lock().unwrap() = initial["ok"]["group"].as_str().unwrap().into();
    policy.allow.store(true, Ordering::SeqCst);
    let setup = ok(owner, json!({"op":"group_setup"}));
    f.delivery
        .register_group(
            DeliveryConfig::from_service_bytes(
                &hex::decode(setup["delivery"].as_str().unwrap()).unwrap(),
            )
            .unwrap(),
        )
        .unwrap();
    let spec = |i, existing, owner| {
        let mut s = f.spec(
            i,
            if existing {
                json!({"kind":"existing"})
            } else {
                json!({"kind":"create","bootstrap":setup["bootstrap"],"audience":{"kind":"group"}})
            },
        );
        s["owner_contact"] = initial["ok"]["owner_contact"].clone();
        s["local_owner"] = json!(owner);
        s
    };
    let mut clients = (0..2)
        .map(|i| f.opened(spec(i, false, owner)))
        .collect::<Vec<_>>();
    let members = clients.iter().map(|h| member(*h)).collect::<Vec<_>>();
    *policy.members.lock().unwrap() = members.iter().cloned().collect();
    let plan = ok(clients[0], json!({"op":"plan_inventory","members":members}));
    let expires = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
        + 600;
    let mut first = true;
    for producer in &members {
        for publisher in plan["publishers"].as_array().unwrap() {
            let i = members
                .iter()
                .position(|m| m == publisher.as_str().unwrap())
                .unwrap();
            assert_ne!(call(clients[i], json!({"op":"provision_inventory","plan":plan["plan"],
                "offers":clients.iter().map(|h|offer(*h)).collect::<Vec<_>>(),"producer":producer,"tickets":4})).0,0);
            let pending = ok(owner, json!({"op":"pending_approvals","limit":1}));
            assert_eq!(pending["intents"].as_array().unwrap().len(), 1);
            assert!(pending["next"].is_null());
            let intent = pending["intents"][0].clone();
            assert_eq!(intent["kind"], "inventory");
            assert_eq!(intent["approval_mode"], "journal");
            let check = json!({"op":"verify_inventory_assignment","group":initial["ok"]["group"],
                "plan":plan["plan"],"producer":producer,"publisher":publisher,"tickets":4,"request":intent["request"]});
            let (status, verified) = identity(check.clone());
            assert_eq!(status, 0, "{verified}");
            assert_eq!(verified["ok"]["approval_id"], intent["approval_id"]);
            if first {
                let other = ok(clients[0], json!({"op":"plan_inventory","members":members}));
                for (key, value) in [
                    ("plan", other["plan"].clone()),
                    ("tickets", json!(3)),
                    ("group", json!("11".repeat(32))),
                ] {
                    let mut mismatched = check.clone();
                    mismatched[key] = value;
                    assert_ne!(identity(mismatched).0, 0);
                }
            }
            assert_eq!(&intent, policy.decisions.lock().unwrap().last().unwrap());
            assert_ne!(intent["approval_id"], intent["commitment"]);
            if first {
                // A callback allow and an authentic request still cannot approve
                // itself. Reopen both workers and retry the durable exact intent.
                assert_ne!(call(clients[i], json!({"op":"resume_inventory"})).0, 0);
                for h in clients.drain(..) {
                    close(h)
                }
                close(owner);
                assert_ne!(open_owner(&f, &policy, true).1, 0); // no policy downgrade
                let (h, s, v) = open_owner_mode(&f, &policy, true, "journal");
                assert_eq!(s, 0, "{v}");
                owner = h;
                clients = (0..2).map(|i| f.opened(spec(i, true, owner))).collect();
                assert_eq!(
                    ok(owner, json!({"op":"pending_approvals","limit":1})),
                    pending
                );
                // Expired, malformed, remote and unexpected command fields fail.
                for bad in [
                    json!({"op":"decide_approval","approval_id":intent["approval_id"],"allow":true,"expires":1}),
                    json!({"op":"decide_approval","approval_id":intent["approval_id"],"allow":false,"expires":expires}),
                    json!({"op":"decide_approval","approval_id":"00".repeat(32),"allow":true,"expires":expires}),
                    json!({"op":"tick_approvals","now":0}),
                    json!({"op":"pending_approvals","limit":0}),
                    json!({"op":"pending_approvals","limit":17}),
                ] {
                    assert_ne!(
                        call(owner, bad.clone()).0,
                        0,
                        "accepted invalid command: {bad}"
                    );
                }
                let forged=serde_json::to_vec(&json!({"op":"decide_approval","approval_id":intent["approval_id"],"allow":true,"expires":expires})).unwrap();
                assert_ne!(
                    call(owner, json!({"op":"handle","bytes":hex::encode(forged)})).0,
                    0
                );
                assert_ne!(call(clients[i], json!({"op":"resume_inventory"})).0, 0);
                // A durable rejection survives requester retries and can only
                // be reversed by a later explicit trusted local decision.
                ok(
                    owner,
                    json!({"op":"decide_approval","approval_id":intent["approval_id"],"allow":false}),
                );
                assert_ne!(call(clients[i], json!({"op":"resume_inventory"})).0, 0);
                assert!(
                    ok(owner, json!({"op":"pending_approvals","limit":1}))["intents"]
                        .as_array()
                        .unwrap()
                        .is_empty()
                );
            }
            ok(
                owner,
                json!({"op":"decide_approval","approval_id":intent["approval_id"],"allow":true,"expires":expires}),
            );
            if first {
                policy.fault.store(true, Ordering::SeqCst);
                assert_ne!(call(clients[i], json!({"op":"resume_inventory"})).0, 0);
                policy.fault.store(false, Ordering::SeqCst);
                ok(
                    owner,
                    json!({"op":"revoke_approval","approval_id":intent["approval_id"]}),
                );
                assert_ne!(call(clients[i], json!({"op":"resume_inventory"})).0, 0);
                assert_eq!(
                    ok(owner, json!({"op":"pending_approvals","limit":1}))["intents"][0],
                    intent
                );
                ok(
                    owner,
                    json!({"op":"decide_approval","approval_id":intent["approval_id"],"allow":true,"expires":expires}),
                );
                first = false;
            }
            let result = ok(clients[i], json!({"op":"resume_inventory"}));
            for d in result["deliveries"].as_array().unwrap() {
                let i = members
                    .iter()
                    .position(|m| m == d["recipient"].as_str().unwrap())
                    .unwrap();
                ok(
                    clients[i],
                    json!({"op":"accept_inventory","requests":[d["request"]]}),
                );
            }
            for h in &clients {
                ok(*h, json!({"op":"poll"}));
            }
        }
    }
    assert_ne!(
        call(
            clients[0],
            json!({"op":"change_members","members":members,"policy":{"kind":"all_retained"}})
        )
        .0,
        0
    );
    let pending = ok(owner, json!({"op":"pending_approvals","limit":16}));
    let intent = &pending["intents"][0];
    assert_eq!(intent["kind"], "membership");
    assert_eq!(
        ok(clients[0], json!({"op":"pending_membership_approval"}))["approval_id"],
        intent["approval_id"]
    );
    assert!(ok(clients[1], json!({"op":"pending_membership_approval"}))["approval_id"].is_null());
    let local = ok(clients[0], json!({"op":"pending_membership_intent"}));
    for field in [
        "group",
        "author",
        "approval_id",
        "members",
        "sequence",
        "compaction",
    ] {
        assert_eq!(local["intent"][field], intent[field]);
    }
    assert_eq!(local["intent"]["history_none"], false);
    assert_ne!(
        call(
            clients[0],
            json!({"op":"abandon_membership_intent","approval_id":hex::encode([0x31;32])})
        )
        .0,
        0
    );
    assert_eq!(
        ok(clients[0], json!({"op":"pending_membership_intent"})),
        local
    );
    let mut sorted_members = members.clone();
    sorted_members.sort();
    assert_eq!(intent["members"], json!(sorted_members));
    assert_ne!(intent["approval_id"], intent["checkpoint"]);
    // An already-approved inventory never approves a different membership.
    ok(
        owner,
        json!({"op":"decide_approval","approval_id":intent["approval_id"],"allow":true,"expires":expires}),
    );
    ok(clients[0], json!({"op":"resume_change"}));
    ok(clients[1], json!({"op":"sync"}));
    ok(
        clients[0],
        json!({"op":"send","sequence":1,"bytes":"616c696365"}),
    );
    ok(clients[1], json!({"op":"poll"}));
    assert!(
        ok(clients[1], json!({"op":"messages","after":0,"limit":32}))["messages"]
            .as_array()
            .unwrap()
            .iter()
            .any(|m| m["bytes"] == "616c696365")
    );
    for h in clients {
        close(h)
    }
    close(owner);
    // Losing only the independent approval witness cannot become a fresh journal.
    let mut keys = f.keys.clone();
    let name = "fixture-owner.approvals/anchor";
    let record = keys.read(name).unwrap().unwrap();
    keys.delete(name, record.version).unwrap();
    assert_ne!(open_owner_mode(&f, &policy, true, "journal").1, 0);
    assert_ne!(open_owner_mode(&f, &policy, false, "journal").1, 0);
    assert_ne!(open_owner(&f, &policy, true).1, 0);
}
struct NativeOwnerTransport {
    owner: u64,
    tamper: bool,
}

#[test]
fn journal_owner_creation_uncertainty_never_recreates_or_downgrades() {
    let _serial = SERIAL.lock().unwrap();
    for suffix in ["approvals-v1", "anchor", "messages"] {
        for after in [false, true] {
            let f = Fixture::new();
            let policy = Arc::new(OwnerControl::default());
            *f.control.fail_cas.lock().unwrap() =
                Some((format!("fixture-owner.approvals/{suffix}"), after));
            let (h, s, _) = open_owner_mode(&f, &policy, false, "journal");
            assert_eq!(h, 0);
            assert_ne!(s, 0, "fault not reached: {suffix}/{after}");
            assert!(f.control.fail_cas.lock().unwrap().is_none());
            assert_eq!(policy.releases.load(Ordering::SeqCst), 1);
            assert_ne!(open_owner_mode(&f, &policy, true, "journal").1, 0);
            assert_ne!(open_owner_mode(&f, &policy, false, "journal").1, 0);
            assert_ne!(open_owner(&f, &policy, true).1, 0);
            assert_ne!(open_owner(&f, &policy, false).1, 0);
        }
    }
}
impl AuthorityTransport for NativeOwnerTransport {
    fn exchange(&mut self, bytes: &[u8]) -> Result<Vec<u8>> {
        let mut bytes = bytes.to_vec();
        if self.tamper {
            let last = bytes.len() - 1;
            bytes[last] ^= 1;
        }
        let (status, value) = call(
            self.owner,
            json!({"op":"handle","bytes":hex::encode(bytes)}),
        );
        if status != 0 {
            return Err(Error::Unauthorized);
        }
        hex::decode(value["ok"]["bytes"].as_str().unwrap()).map_err(|_| Error::State)
    }
}

#[test]
fn member_held_owner_requires_policy_and_survives_restart_without_recovery() {
    let _serial = SERIAL.lock().unwrap();
    let f = Fixture::new();
    let policy = Arc::new(OwnerControl::default());
    let (mut owner, status, initial) = open_owner(&f, &policy, false);
    assert_eq!(status, 0, "{initial}");
    let initial = initial["ok"].clone();
    *policy.group.lock().unwrap() = initial["group"].as_str().unwrap().into();
    let setup = ok(owner, json!({"op":"group_setup"}));
    let config =
        GroupConfig::from_secret_bytes(&hex::decode(setup["bootstrap"].as_str().unwrap()).unwrap())
            .unwrap();
    f.delivery
        .register_group(
            DeliveryConfig::from_service_bytes(
                &hex::decode(setup["delivery"].as_str().unwrap()).unwrap(),
            )
            .unwrap(),
        )
        .unwrap();
    let client_spec = |i, existing, owner| {
        let mut spec = f.spec(
            i,
            if existing {
                json!({"kind":"existing"})
            } else {
                json!({"kind":"create","bootstrap":setup["bootstrap"],"audience":{"kind":"group"}})
            },
        );
        spec["owner_contact"] = initial["owner_contact"].clone();
        spec["local_owner"] = json!(owner);
        spec
    };
    // A foreign group cannot be attached to this owner, even with its real anchor.
    let foreign = GroupConfig::new(
        config.delivery_config().authority_key.as_slice(),
        Limits::default(),
    )
    .unwrap();
    let mut foreign_spec = client_spec(8, false, owner);
    foreign_spec["mode"]["bootstrap"] =
        json!(hex::encode(foreign.to_secret_bytes().unwrap().as_slice()));
    assert_ne!(f.open(foreign_spec).1, 0);
    assert!(!f.path.join("8.sqlite").exists());
    let mut clients = (0..2)
        .map(|i| f.opened(client_spec(i, false, owner)))
        .collect::<Vec<_>>();
    let members = clients.iter().map(|h| member(*h)).collect::<Vec<_>>();
    *policy.members.lock().unwrap() = members.iter().cloned().collect();
    let plan = ok(clients[0], json!({"op":"plan_inventory","members":members}));
    let mut first = true;
    for producer in &members {
        for publisher in plan["publishers"].as_array().unwrap() {
            let index = members
                .iter()
                .position(|m| m == publisher.as_str().unwrap())
                .unwrap();
            let command = json!({"op":"provision_inventory","plan":plan["plan"],"offers":clients.iter().map(|h|offer(*h)).collect::<Vec<_>>(),"producer":producer,"tickets":4});
            let result = if first {
                policy.reenter.store(owner, Ordering::SeqCst);
                assert_ne!(call(clients[index], command).0, 0);
                let denied = policy.decisions.lock().unwrap().last().unwrap()["commitment"].clone();
                policy.allow.store(true, Ordering::SeqCst);
                let result = ok(clients[index], json!({"op":"resume_inventory"}));
                assert_eq!(
                    denied,
                    policy.decisions.lock().unwrap().last().unwrap()["commitment"]
                );
                first = false;
                result
            } else {
                ok(clients[index], command)
            };
            for d in result["deliveries"].as_array().unwrap() {
                let i = members
                    .iter()
                    .position(|m| m == d["recipient"].as_str().unwrap())
                    .unwrap();
                ok(
                    clients[i],
                    json!({"op":"accept_inventory","requests":[d["request"]]}),
                );
            }
            for h in &clients {
                ok(*h, json!({"op":"poll"}));
            }
        }
    }
    close(owner);
    assert_ne!(call(clients[0], json!({"op":"current_membership"})).0, 0);
    for h in clients.drain(..) {
        close(h);
    }
    let stale = std::fs::read(f.path.join("owner.sqlite")).unwrap();
    let (next, status, v) = open_owner(&f, &policy, true);
    assert_eq!(status, 0, "{v}");
    owner = next;
    assert_eq!(v["ok"]["owner_public_key"], initial["owner_public_key"]);
    assert_eq!(v["ok"]["route"], initial["route"]);
    assert_eq!(ok(owner, json!({"op":"group_setup"})), setup);
    clients = (0..2)
        .map(|i| f.opened(client_spec(i, true, owner)))
        .collect();
    // Membership changes also require an independent decision; callback failures
    // are denials. No owner signing material is exported to "make recovery work".
    policy.fault.store(true, Ordering::SeqCst);
    assert_ne!(
        call(
            clients[0],
            json!({"op":"change_members","members":members,"policy":{"kind":"all_retained"}})
        )
        .0,
        0
    );
    policy.fault.store(false, Ordering::SeqCst);
    ok(clients[0], json!({"op":"resume_change"}));
    ok(clients[1], json!({"op":"sync"}));
    for (i, h) in clients.iter().enumerate() {
        ok(
            *h,
            json!({"op":"send","sequence":1,"bytes":if i==0{"616c696365"}else{"626f62"}}),
        );
    }
    for (index, h) in clients.iter().enumerate() {
        ok(*h, json!({"op":"poll"}));
        let msgs = ok(*h, json!({"op":"messages","after":0,"limit":32}));
        assert!(msgs["messages"]
            .as_array()
            .unwrap()
            .iter()
            .any(|m| m["bytes"] == if index == 0 { "626f62" } else { "616c696365" }));
    }
    let current = ok(owner, json!({"op":"status"}));
    let anchor = hex::decode(current["owner_public_key"].as_str().unwrap()).unwrap();
    let contact = GovernanceContact::from_public_bytes(
        &hex::decode(current["owner_contact"].as_str().unwrap()).unwrap(),
        &anchor,
    )
    .unwrap();
    let setup_request = policy
        .decisions
        .lock()
        .unwrap()
        .iter()
        .find(|v| v["kind"] == "inventory")
        .unwrap()["request"]
        .as_str()
        .unwrap()
        .to_string();
    let setup_request =
        SetupRequest::from_private_bytes(&hex::decode(setup_request).unwrap()).unwrap();
    let mut remote = RemoteMembership::new(
        SealedAuthorityTransport::new(
            NativeOwnerTransport {
                owner,
                tamper: false,
            },
            contact.clone(),
            &anchor,
        )
        .unwrap(),
    );
    remote.authorize_setup(&setup_request).unwrap();
    let mut tampered = RemoteMembership::new(
        SealedAuthorityTransport::new(
            NativeOwnerTransport {
                owner,
                tamper: true,
            },
            contact,
            &anchor,
        )
        .unwrap(),
    );
    assert!(tampered.authorize_setup(&setup_request).is_err());
    let mut recipient_keys = MemoryKeyStore::default();
    let recipient = BootstrapRequest::prepare(&mut recipient_keys, "recipient").unwrap();
    let request =
        json!({"op":"issue_bootstrap","request":hex::encode(recipient.to_bytes()),"expires":100});
    assert_ne!(call(owner, request.clone()).0, 0);
    *policy.recipient.lock().unwrap() = Some(hex::encode(recipient.id()));
    let invite = ok(owner, request);
    let invite =
        BootstrapInvite::from_bytes(&hex::decode(invite["invite"].as_str().unwrap()).unwrap())
            .unwrap();
    assert_eq!(
        invite
            .accept(&recipient_keys, "recipient", &anchor, config.group_id(), 99)
            .unwrap()
            .0
            .group_id(),
        config.group_id()
    );
    assert!(invite
        .accept(
            &recipient_keys,
            "recipient",
            &anchor,
            config.group_id(),
            100
        )
        .is_err());
    for op in ["export_snapshot", "adopt", "recover", "handoff"] {
        assert_ne!(call(owner, json!({"op":op})).0, 0);
    }
    for h in clients {
        close(h);
    }
    close(owner);
    let path = f.path.join("owner.sqlite");
    let current = std::fs::read(&path).unwrap();
    std::fs::write(&path, stale).unwrap();
    assert_ne!(open_owner(&f, &policy, true).1, 0);
    std::fs::write(&path, current).unwrap();
    let (h, s, _) = open_owner(&f, &policy, true);
    assert_eq!(s, 0);
    close(h);
    let mut keys = f.keys.clone();
    let kem = keys.read("fixture-owner/owner-kem").unwrap().unwrap();
    keys.delete("fixture-owner/owner-kem", kem.version).unwrap();
    assert_ne!(open_owner(&f, &policy, true).1, 0);
    assert_ne!(open_owner(&f, &policy, false).1, 0);
    assert!(keys.read("fixture-owner/owner-kem").unwrap().is_none());
    assert_eq!(policy.releases.load(Ordering::SeqCst), 6);
}
#[test]
fn recipient_bootstrap_pins_context_and_retires_through_uncertain_storage() {
    let _serial = SERIAL.lock().unwrap();
    let f = Fixture::new();
    let policy = Arc::new(OwnerControl::default());
    let (owner, status, initial) = open_owner(&f, &policy, false);
    assert_eq!(status, 0);
    let initial = &initial["ok"];
    *policy.group.lock().unwrap() = initial["group"].as_str().unwrap().into();
    policy.allow.store(true, Ordering::SeqCst);
    let spec = |name: &str, existing: bool| {
        json!({"version":1,"path":f.path.join(name),"namespace":name,
        "mode":if existing {json!({"kind":"existing"})} else {json!({"kind":"create","group":initial["group"],"owner_public_key":initial["owner_public_key"]})}})
    };
    let open = |spec: Value| {
        let bytes = serde_json::to_vec(&spec).unwrap();
        let (keys, unused) = f.callbacks();
        unsafe { (unused.release)(unused.context) };
        let mut handle = 0;
        let (status, value) = response(unsafe {
            coppice_mobile_bootstrap_open(bytes.as_ptr(), bytes.len(), &keys, &mut handle)
        });
        (handle, status, value)
    };
    let (mut recipient, status, first) = open(spec("recipient", false));
    assert_eq!(status, 0, "{first}");
    assert_ne!(open(spec("recipient", true)).1, 0); // Exclusive private lease.
    let request = first["ok"]["request"].clone();
    assert_ne!(
        call(
            owner,
            json!({"op":"issue_bootstrap","request":request,"expires":100})
        )
        .0,
        0
    );
    *policy.recipient.lock().unwrap() = first["ok"]["recipient"].as_str().map(String::from);
    let invite = ok(
        owner,
        json!({"op":"issue_bootstrap","request":request,"expires":100}),
    )["invite"]
        .clone();
    let hint = identity(json!({"op":"bootstrap_invite_recipient","invite":invite}));
    assert_eq!(hint.0, 0);
    assert_eq!(hint.1["ok"]["recipient"], first["ok"]["recipient"]);
    let lookup = identity(
        json!({"op":"bootstrap_request_hint","request":request,"group":initial["group"],"expires":100}),
    );
    assert_eq!(lookup.0, 0);
    assert_eq!(lookup.1["ok"]["recipient"], first["ok"]["recipient"]);
    let expected = policy.decisions.lock().unwrap().last().unwrap().clone();
    assert_eq!(lookup.1["ok"]["approval_id"], expected["approval_id"]);
    assert_ne!(
        identity(json!({"op":"bootstrap_invite_recipient","invite":"01"})).0,
        0
    );
    close(recipient);
    let opened = open(spec("recipient", true));
    assert_eq!(opened.1, 0);
    recipient = opened.0;
    assert_eq!(opened.2["ok"]["request"], request);
    assert_ne!(
        call(recipient, json!({"op":"accept","invite":invite,"now":100})).0,
        0
    );
    let mut tampered = hex::decode(invite.as_str().unwrap()).unwrap();
    let last = tampered.len() - 1;
    tampered[last] ^= 1;
    assert_ne!(
        call(
            recipient,
            json!({"op":"accept","invite":hex::encode(tampered),"now":99})
        )
        .0,
        0
    );
    let accepted = ok(recipient, json!({"op":"accept","invite":invite,"now":99}));
    assert_eq!(accepted["owner_route"], initial["route"]);
    assert_eq!(accepted["group"], initial["group"]);
    // The stored pin cannot be replaced in an accept request or existing open.
    assert_ne!(call(recipient, json!({"op":"accept","invite":invite,"now":99,"owner_public_key":initial["owner_public_key"]})).0, 0);
    for (name, field, value) in [
        ("wrong-group", "group", json!("07".repeat(32))),
        (
            "wrong-owner",
            "owner_public_key",
            json!(hex::encode(f.config.delivery_config().authority_key)),
        ),
    ] {
        let mut wrong = spec(name, false);
        wrong["mode"][field] = value;
        let (h, status, v) = open(wrong);
        assert_eq!(status, 0);
        assert_ne!(
            call(h, json!({"op":"accept","invite":invite,"now":99})).0,
            0
        ); // Wrong recipient.
        *policy.recipient.lock().unwrap() = v["ok"]["recipient"].as_str().map(String::from);
        let own_invite = ok(
            owner,
            json!({"op":"issue_bootstrap","request":v["ok"]["request"],"expires":100}),
        )["invite"]
            .clone();
        assert_ne!(
            call(h, json!({"op":"accept","invite":own_invite,"now":99})).0,
            0
        ); // Own request, wrong pin.
        close(h);
    }
    let setup = ok(owner, json!({"op":"group_setup"}));
    f.delivery
        .register_group(
            DeliveryConfig::from_service_bytes(
                &hex::decode(setup["delivery"].as_str().unwrap()).unwrap(),
            )
            .unwrap(),
        )
        .unwrap();
    let mut endpoint = f.spec(
        0,
        json!({"kind":"create","bootstrap":accepted["bootstrap"],"audience":{"kind":"group"}}),
    );
    endpoint["owner_contact"] = accepted["owner_contact"].clone();
    endpoint["local_owner"] = json!(owner);
    let client = f.opened(endpoint);
    assert_ne!(
        call(client, json!({"op":"send","sequence":1,"bytes":"61"})).0,
        0
    ); // Setup is not membership.
    close(client);
    *f.control.fail_cas.lock().unwrap() = Some(("recipient/bootstrap-v1".into(), true));
    assert_ne!(call(recipient, json!({"op":"retire"})).0, 0);
    assert_eq!(ok(recipient, json!({"op":"status"}))["retired"], true);
    assert_ne!(
        call(recipient, json!({"op":"accept","invite":invite,"now":99})).0,
        0
    );
    assert!(f.keys.read("recipient/bootstrap-kem").unwrap().is_some());
    close(recipient);
    let (recipient, status, _) = open(spec("recipient", true));
    assert_eq!(status, 0);
    for after in [false, true] {
        *f.control.fail_delete.lock().unwrap() = Some(("recipient/bootstrap-kem".into(), after));
        assert_ne!(call(recipient, json!({"op":"retire"})).0, 0);
        assert_eq!(
            f.keys.read("recipient/bootstrap-kem").unwrap().is_none(),
            after
        );
    }
    ok(recipient, json!({"op":"retire"}));
    close(recipient);
    assert_ne!(open(spec("recipient", false)).1, 0);
    let (lost, status, _) = open(spec("lost", false));
    assert_eq!(status, 0);
    close(lost);
    let mut keys = f.keys.clone();
    let key = keys.read("lost/bootstrap-kem").unwrap().unwrap();
    keys.delete("lost/bootstrap-kem", key.version).unwrap();
    assert_ne!(open(spec("lost", true)).1, 0);
    assert_ne!(open(spec("lost", false)).1, 0);
    assert!(keys.read("lost/bootstrap-kem").unwrap().is_none());
    for (i, suffix, after) in [
        (0, "bootstrap-v1", true),
        (1, "bootstrap-kem", false),
        (2, "bootstrap-kem", true),
    ] {
        let name = format!("interrupted-{i}");
        *f.control.fail_cas.lock().unwrap() = Some((format!("{name}/{suffix}"), after));
        assert_ne!(open(spec(&name, false)).1, 0);
        assert_ne!(open(spec(&name, true)).1, 0);
        assert_ne!(open(spec(&name, false)).1, 0);
    }
    close(owner);
}

fn identity(value: Value) -> (i32, Value) {
    let bytes = serde_json::to_vec(&value).unwrap();
    response(unsafe { coppice_mobile_identity(bytes.as_ptr(), bytes.len()) })
}
fn account_request(handle: u64, metadata: Value, body: &[u8]) -> (i32, Value) {
    let metadata = serde_json::to_vec(&metadata).unwrap();
    response(unsafe {
        coppice_mobile_account_request(
            handle,
            metadata.as_ptr(),
            metadata.len(),
            body.as_ptr(),
            body.len(),
        )
    })
}

#[test]
fn native_account_pins_survive_faults_and_never_export_device_credentials() {
    let _serial = SERIAL.lock().unwrap();
    let f = Fixture::new();
    let vector: Value =
        serde_json::from_str(include_str!("../../tests/fixtures/identity-v1.json")).unwrap();
    let seed = vector["bip39_seed"].clone();
    let app = vector["application"].as_str().unwrap();
    let account = vector["account_id"].clone();
    let deployment = "11".repeat(32);
    let (s, public) = identity(json!({"op":"derive","application":app,"seed":seed}));
    assert_eq!(s, 0);
    assert_eq!(public["ok"]["account"], account);
    assert_eq!(public["ok"]["public_key"], vector["public_key"]);
    assert_ne!(
        identity(json!({"op":"derive","application":"other.application","seed":seed})).1["ok"]
            ["account"],
        account
    );
    for bad in [
        json!({"op":"derive","application":"bad domain","seed":seed}),
        json!({"op":"derive","application":app,"seed":"00"}),
    ] {
        assert_eq!(identity(bad).0, 1);
    }
    let spec = |name: &str, existing: bool| {
        json!({"version":1,"path":f.path.join(name),"namespace":name,"application":app,"deployment":deployment,
        "mode":if existing {json!({"kind":"existing","account":account})} else {json!({"kind":"create","seed":seed})}})
    };
    let open = |spec: Value| f.open_account(spec);
    let (mut h, s, first) = open(spec("account", false));
    assert_eq!(s, 0, "{first}");
    assert_eq!(first["ok"]["account"], account);
    assert_eq!(first["ok"]["public_key"], vector["public_key"]);
    assert_eq!(first["ok"]["revision"], 0);
    assert!(!first.to_string().contains("protected"));
    assert!(!first.to_string().contains(seed.as_str().unwrap()));
    assert_ne!(open(spec("account", true)).1, 0); // Exclusive lease.
    assert_ne!(
        call(h, json!({"op":"enrollment","seed":"99".repeat(64)})).0,
        0
    );
    let statement = ok(h, json!({"op":"enrollment","seed":seed}))["statement"].clone();
    let retry = ok(h, json!({"op":"enrollment","seed":seed}))["statement"].clone();
    let context = |statement: &Value| json!({"application":app,"deployment":deployment,"account":account,"statement":statement});
    let verified = identity(json!({"op":"verify_statement","context":context(&statement)}));
    assert_eq!(verified.0, 0);
    assert_eq!(verified.1["ok"]["devices"].as_array().unwrap().len(), 1);
    assert_eq!(
        verified.1["ok"]["devices"][0]["id"],
        first["ok"]["device_id"]
    );
    assert_eq!(
        verified.1["ok"]["devices"][0]["public_key"],
        first["ok"]["device"]["public_key"]
    );
    assert_eq!(
        identity(json!({"op":"verify_statement","context":context(&retry)})).1["ok"]["digest"],
        verified.1["ok"]["digest"]
    );
    for field in ["application", "deployment", "account"] {
        let mut wrong = context(&statement);
        wrong[field] = json!(if field == "application" {
            "another.app".into()
        } else {
            "ff".repeat(32)
        });
        assert_ne!(
            identity(json!({"op":"verify_statement","context":wrong})).0,
            0
        );
    }
    let body = hex::encode("{\"text\":\"café 🌳\"}".as_bytes());
    let request = |statement: &Value| json!({"op":"request","statement":statement,"method":"POST","target":"/v2/profile?q=a%2Fb","body":body,"timestamp":1000});
    let metadata = |statement: &Value| json!({"statement":statement,"method":"POST","target":"/v2/profile?q=a%2Fb","timestamp":1000});
    assert_ne!(call(h, request(&statement)).0, 0); // Cannot sign before pin commitment.
    assert_ne!(account_request(h, metadata(&statement), b"unobserved").0, 0);
    let old = f.keys.read("account/account-device").unwrap().unwrap();
    *f.control.fail_cas.lock().unwrap() = Some(("account/account-device".into(), false));
    assert_ne!(call(h, json!({"op":"observe","statement":statement})).0, 0);
    assert_eq!(ok(h, json!({"op":"status"}))["revision"], 0);
    assert_ne!(call(h, request(&statement)).0, 0);
    assert_ne!(
        account_request(h, metadata(&statement), b"uncommitted").0,
        0
    );
    *f.control.fail_cas.lock().unwrap() = Some(("account/account-device".into(), true));
    assert_ne!(call(h, json!({"op":"observe","statement":statement})).0, 0);
    assert_eq!(ok(h, json!({"op":"status"}))["revision"], 1);
    ok(h, json!({"op":"observe","statement":statement}));
    assert!(!f
        .keys
        .clone()
        .compare_exchange("account/account-device", Some(old.version), &old.secret)
        .unwrap());
    let owner_command = json!({"op":"bind_owner","statement":statement,"group":"22".repeat(32),"owner_public_key":vector["public_key"],"scope":hex::encode(b"independent application scope"),"expires":1100});
    let owner_binding = ok(h, owner_command.clone())["binding"].clone();
    let owner_verification = json!({"op":"verify_owner","context":context(&statement),"group":owner_command["group"],"owner_public_key":owner_command["owner_public_key"],"scope":owner_command["scope"],"binding":owner_binding,"now":1000});
    let verified_owner = identity(owner_verification.clone());
    assert_eq!(verified_owner.0, 0);
    assert_eq!(verified_owner.1["ok"]["account"], account);
    assert_eq!(verified_owner.1["ok"]["group"], "22".repeat(32));
    for (field, value) in [
        ("group", json!("33".repeat(32))),
        ("owner_public_key", json!("00")),
        ("scope", json!(hex::encode(b"other context"))),
        ("now", json!(1100)),
    ] {
        let mut bad = owner_verification.clone();
        bad[field] = value;
        assert_ne!(identity(bad).0, 0);
    }
    let mut malformed = owner_command;
    malformed["expires"] = json!(0);
    assert_ne!(call(h, malformed).0, 0);
    let recipient =
        BootstrapRequest::prepare(&mut MemoryKeyStore::default(), "identity-recipient").unwrap();
    let bootstrap_command = json!({"op":"bind_bootstrap","statement":statement,"group":"22".repeat(32),"owner_public_key":vector["public_key"],"request":hex::encode(recipient.to_bytes()),"scope":hex::encode(b"fixture.fixed.audience"),"expires":1100});
    let bootstrap_binding = ok(h, bootstrap_command.clone())["binding"].clone();
    let bootstrap_verification = json!({"op":"verify_bootstrap","context":context(&statement),"group":bootstrap_command["group"],"owner_public_key":bootstrap_command["owner_public_key"],"request":bootstrap_command["request"],"scope":bootstrap_command["scope"],"binding":bootstrap_binding,"now":1000});
    let verified_bootstrap = identity(bootstrap_verification.clone());
    assert_eq!(verified_bootstrap.0, 0);
    assert_eq!(verified_bootstrap.1["ok"]["account"], account);
    assert_eq!(
        verified_bootstrap.1["ok"]["recipient"],
        hex::encode(recipient.id())
    );
    assert_eq!(
        verified_bootstrap.1["ok"]["approval_id"],
        hex::encode(Approval::Bootstrap(&recipient.approval([0x22; 32], 1100)).commitment())
    );
    for (field, value) in [
        ("request", json!("00")),
        ("scope", json!(hex::encode(b"substituted audience"))),
        ("group", json!("33".repeat(32))),
        ("now", json!(1100)),
    ] {
        let mut bad = bootstrap_verification.clone();
        bad[field] = value;
        assert_ne!(identity(bad).0, 0);
    }
    let mut bad = bootstrap_command;
    bad["expires"] = json!(0);
    assert_ne!(call(h, bad).0, 0);
    let proof = ok(h, request(&statement))["proof"].clone();
    let another = ok(h, request(&statement))["proof"].clone();
    assert_ne!(proof["nonce"], another["nonce"]);
    let verify_request = json!({"op":"verify_request","context":context(&statement),"proof":proof,"method":"POST","target":"/v2/profile?q=a%2Fb","body":body,"now":1000});
    assert_eq!(identity(verify_request.clone()).0, 0);
    // The byte ABI signs the entire body, including embedded NUL and non-UTF8.
    // Verify through the underlying protocol implementation, outside JSON limits.
    let parsed: coppice_client::identity::AccountStatement =
        serde_json::from_value(statement.clone()).unwrap();
    let mut nonces = BTreeSet::new();
    for mut bytes in [
        vec![],
        hex::decode(&body).unwrap(),
        vec![0, 0xff, 0x80, 1],
        (0..coppice_client::identity::MAX_REQUEST_BYTES)
            .map(|i| (i % 251) as u8)
            .collect(),
    ] {
        let original = bytes.clone();
        let (status, signed) = account_request(h, metadata(&statement), &bytes);
        assert_eq!(status, 0, "{signed}");
        assert_eq!(bytes, original); // ABI never mutates the caller's range.
        let proof: coppice_client::identity::RequestProof =
            serde_json::from_value(signed["ok"]["proof"].clone()).unwrap();
        assert!(nonces.insert(proof.nonce));
        proof
            .verify(&parsed, "POST", "/v2/profile?q=a%2Fb", &bytes, 1000)
            .unwrap();
        if let Some(last) = bytes.last_mut() {
            *last ^= 1;
        } else {
            bytes.push(0);
        }
        assert!(proof
            .verify(&parsed, "POST", "/v2/profile?q=a%2Fb", &bytes, 1000)
            .is_err());
    }
    let meta_bytes = serde_json::to_vec(&metadata(&statement)).unwrap();
    assert_eq!(
        response(unsafe {
            coppice_mobile_account_request(
                h,
                meta_bytes.as_ptr(),
                meta_bytes.len(),
                std::ptr::null(),
                0,
            )
        })
        .0,
        0
    );
    assert_eq!(
        response(unsafe {
            coppice_mobile_account_request(
                h,
                meta_bytes.as_ptr(),
                meta_bytes.len(),
                std::ptr::null(),
                1,
            )
        })
        .0,
        1
    );
    assert_eq!(
        account_request(
            h,
            metadata(&statement),
            &vec![0; coppice_client::identity::MAX_REQUEST_BYTES + 1]
        )
        .0,
        1
    );
    for length in [0, 4 * 1024 * 1024 + 1] {
        assert_eq!(
            response(unsafe {
                coppice_mobile_account_request(h, std::ptr::null(), length, std::ptr::null(), 0)
            })
            .0,
            1
        );
    }
    for field in ["op", "body", "body_hash"] {
        let mut wrong = metadata(&statement);
        wrong[field] = json!("unexpected");
        assert_eq!(account_request(h, wrong, &[]).0, 1);
    }
    for (field, value) in [
        ("body", json!("7b7d")),
        ("method", json!("PUT")),
        ("target", json!("/v2/profile?q=a/b")),
        ("now", json!(1301)),
    ] {
        let mut wrong = verify_request.clone();
        wrong[field] = value;
        assert_ne!(identity(wrong).0, 0);
    }
    let client = f.opened(f.create(0, json!({"kind":"group"})));
    assert_eq!(
        account_request(client, metadata(&statement), &[]).1["error"],
        "unauthorized"
    );
    let offer = ok(client, json!({"op":"join_request"}))["offer"].clone();
    let group = hex::encode(f.config.group_id());
    let bind = |statement: &Value| json!({"op":"bind_group","statement":statement,"group":group,"offer":offer});
    let binding = ok(h, bind(&statement))["binding"].clone();
    let verify_binding = json!({"op":"verify_binding","context":context(&statement),"group":group,"offer":offer,"binding":binding});
    let bound = identity(verify_binding.clone());
    assert_eq!(bound.0, 0);
    assert_eq!(
        bound.1["ok"]["device"],
        verified.1["ok"]["devices"][0]["id"]
    );
    assert_eq!(bound.1["ok"]["member"], binding["member"]);
    assert_eq!(bound.1["ok"]["revision"], verified.1["ok"]["revision"]);
    assert_eq!(bound.1["ok"]["digest"], verified.1["ok"]["digest"]);
    let mut wrong = verify_binding.clone();
    wrong["group"] = json!("ee".repeat(32));
    assert_ne!(identity(wrong).0, 0);
    close(client);
    let second = ok(
        h,
        json!({"op":"change_devices","seed":seed,"previous":statement,"devices":[]}),
    )["statement"]
        .clone();
    assert_eq!(ok(h, json!({"op":"status"}))["revision"], 1); // Publication must be explicit.
    assert_eq!(
        identity(json!({"op":"verify_statement","context":context(&second),"previous":statement}))
            .0,
        0
    );
    let root = AccountIdentity::from_seed(
        app,
        &hex::decode(seed.as_str().unwrap())
            .unwrap()
            .try_into()
            .unwrap(),
    )
    .unwrap();
    let parsed_second: coppice_client::identity::AccountStatement =
        serde_json::from_value(second.clone()).unwrap();
    let third = serde_json::to_value(
        root.statement([0x11; 32], Some(&parsed_second), vec![])
            .unwrap(),
    )
    .unwrap();
    assert_ne!(call(h, json!({"op":"observe","statement":third})).0, 0);
    ok(h, json!({"op":"observe","statement":second}));
    assert_ne!(call(h, request(&statement)).0, 0);
    assert_ne!(call(h, request(&second)).0, 0);
    assert_ne!(account_request(h, metadata(&statement), &[]).0, 0);
    assert_ne!(account_request(h, metadata(&second), &[]).0, 0);
    assert_ne!(call(h, bind(&second)).0, 0);
    assert_ne!(
        call(
            h,
            json!({"op":"change_devices","seed":seed,"previous":statement,"devices":[]})
        )
        .0,
        0
    );
    let mut revoked = verify_binding;
    revoked["context"] = context(&second);
    assert_ne!(identity(revoked).0, 0);
    close(h);
    assert_eq!(account_request(h, metadata(&second), &[]).0, 2);
    let opened = open(spec("account", true));
    assert_eq!(opened.1, 0);
    h = opened.0;
    assert_eq!(opened.2["ok"]["device_id"], first["ok"]["device_id"]);
    assert_eq!(opened.2["ok"]["revision"], 2);
    assert_ne!(call(h, json!({"op":"observe","statement":statement})).0, 0);
    for op in ["export", "protected_bytes", "restore", "private_key"] {
        assert_ne!(call(h, json!({"op":op})).0, 0);
    }
    close(h);
    let mut wrong = spec("account", true);
    wrong["application"] = json!("other.application");
    assert_ne!(open(wrong).1, 0);
    let mut wrong = spec("account", true);
    wrong["deployment"] = json!("ee".repeat(32));
    assert_ne!(open(wrong).1, 0);
    let mut wrong = spec("account", true);
    wrong["mode"]["account"] = json!("ee".repeat(32));
    assert_ne!(open(wrong).1, 0);
    let key = f.keys.read("account/account-device").unwrap().unwrap();
    f.keys
        .clone()
        .delete("account/account-device", key.version)
        .unwrap();
    assert_ne!(open(spec("account", true)).1, 0);
    assert_ne!(open(spec("account", false)).1, 0);
    assert!(f.keys.read("account/account-device").unwrap().is_none());
    // Recovery derives the same root but explicitly creates a different device.
    let (mut recovery, s, recovered) = open(spec("recovered", false));
    assert_eq!(s, 0);
    assert_eq!(recovered["ok"]["account"], account);
    assert_ne!(recovered["ok"]["device_id"], first["ok"]["device_id"]);
    ok(recovery, json!({"op":"observe","statement":second}));
    let enrolled = ok(
        recovery,
        json!({"op":"enrollment","seed":seed,"previous":second}),
    )["statement"]
        .clone();
    assert_eq!(enrolled["revision"], 3);
    ok(recovery, json!({"op":"observe","statement":enrolled}));
    ok(recovery, request(&enrolled));
    *f.control.fail_cas.lock().unwrap() = Some(("recovered/account-v1".into(), true));
    assert_ne!(call(recovery, json!({"op":"retire"})).0, 0);
    assert_eq!(ok(recovery, json!({"op":"status"}))["retired"], true);
    assert_ne!(call(recovery, request(&enrolled)).0, 0);
    assert_ne!(account_request(recovery, metadata(&enrolled), &[]).0, 0);
    close(recovery);
    let opened = open(spec("recovered", true));
    assert_eq!(opened.1, 0);
    recovery = opened.0;
    for after in [false, true] {
        *f.control.fail_delete.lock().unwrap() = Some(("recovered/account-device".into(), after));
        assert_ne!(call(recovery, json!({"op":"retire"})).0, 0);
        assert_eq!(
            f.keys.read("recovered/account-device").unwrap().is_none(),
            after
        );
    }
    ok(recovery, json!({"op":"retire"}));
    close(recovery);
    assert_ne!(open(spec("recovered", false)).1, 0);
    for (i, suffix, after) in [
        (0, "account-v1", true),
        (1, "account-device", false),
        (2, "account-device", true),
    ] {
        let name = format!("account-interrupted-{i}");
        *f.control.fail_cas.lock().unwrap() = Some((format!("{name}/{suffix}"), after));
        assert_ne!(open(spec(&name, false)).1, 0);
        assert_ne!(open(spec(&name, true)).1, 0);
        assert_ne!(open(spec(&name, false)).1, 0);
    }
}

#[test]
fn native_application_records_pin_context_and_reconcile_uncertain_commits() {
    let _serial = SERIAL.lock().unwrap();
    let f = Fixture::new();
    let spec = |existing: bool| json!({"version":1,"path":f.path.join("records.sqlite"),"namespace":"records","context":"11".repeat(32),"mode":{"kind":if existing{"existing"}else{"create"}}});
    let open = |spec: Value| {
        let bytes = serde_json::to_vec(&spec).unwrap();
        let (keys, unused) = f.callbacks();
        unsafe { (unused.release)(unused.context) };
        let mut h = 0;
        let (status, reply) = response(unsafe {
            coppice_mobile_records_open(bytes.as_ptr(), bytes.len(), &keys, &mut h)
        });
        (h, status, reply)
    };
    assert_ne!(open(spec(true)).1, 0);
    let (mut h, status, initial) = open(spec(false));
    assert_eq!(status, 0, "{initial}");
    assert_eq!(initial["ok"]["revision"], 1);
    assert_ne!(open(spec(true)).1, 0);
    let change = |revision, value: &str| json!({"op":"apply","revision":revision,"changes":[{"kind":"put","key":"send/one","value":hex::encode(value)},{"kind":"put","key":"sequence","value":"31"}]});
    *f.control.fail_cas.lock().unwrap() = Some(("records/anchor".into(), false));
    assert_ne!(call(h, change(1, "draft")).0, 0);
    assert_eq!(ok(h, json!({"op":"status"}))["revision"], 1);
    *f.control.fail_cas.lock().unwrap() = Some(("records/anchor".into(), true));
    assert_ne!(call(h, change(1, "draft")).0, 0);
    assert_eq!(ok(h, json!({"op":"status"}))["revision"], 2);
    assert_ne!(call(h, change(1, "wrong retry")).0, 0);
    assert_eq!(
        ok(h, json!({"op":"read","key":"send/one"}))["value"],
        hex::encode("draft")
    );
    for bad in [
        json!({"op":"apply","revision":2,"changes":[{"kind":"put","key":"send/one"}]}),
        json!({"op":"apply","revision":2,"changes":[{"kind":"delete","key":"send/one","value":""}]}),
        json!({"op":"send","sequence":1,"bytes":"00"}),
    ] {
        assert_ne!(call(h, bad).0, 0);
    }
    assert_ne!(account_request(h, json!({}), &[]).0, 0);
    close(h);
    let mut wrong = spec(true);
    wrong["context"] = json!("22".repeat(32));
    assert_ne!(open(wrong).1, 0);
    let reopened = open(spec(true));
    assert_eq!(reopened.1, 0);
    h = reopened.0;
    let page = ok(h, json!({"op":"scan","prefix":"send/","limit":1}));
    assert_eq!(page["records"].as_array().unwrap().len(), 1);
    ok(
        h,
        json!({"op":"apply","revision":2,"changes":[{"kind":"delete","key":"send/one"}]}),
    );
    assert!(ok(h, json!({"op":"read","key":"send/one"}))["value"].is_null());
    let marker = f.keys.read("records/records-v1").unwrap().unwrap();
    f.keys
        .clone()
        .delete("records/records-v1", marker.version)
        .unwrap();
    assert_ne!(call(h, json!({"op":"status"})).0, 0);
    close(h);
    assert_ne!(open(spec(true)).1, 0);
    assert_ne!(open(spec(false)).1, 0);
}

type Owner = OwnerGovernance<MemoryStore, AllowFixture>;
#[derive(Default)]
struct Control {
    releases: AtomicUsize,
    lose: AtomicBool,
    lose_put: AtomicBool,
    delivery_offline: AtomicBool,
    owner_offline: AtomicBool,
    reenter: AtomicU64,
    reentered: AtomicBool,
    block: Mutex<(bool, bool)>,
    wake: Condvar,
    calls: Mutex<Vec<Vec<u8>>>,
    fail_cas: Mutex<Option<(String, bool)>>,
    fail_delete: Mutex<Option<(String, bool)>>,
}
struct Host {
    delivery: MemoryDelivery,
    owner: Arc<Mutex<Owner>>,
    control: Arc<Control>,
}
struct Keys {
    inner: MemoryKeyStore,
    control: Arc<Control>,
}
unsafe fn key<'a>(p: *const u8, n: usize) -> &'a str {
    std::str::from_utf8(std::slice::from_raw_parts(p, n)).unwrap()
}
unsafe extern "C" fn read(
    ctx: *mut c_void,
    p: *const u8,
    n: usize,
    out: *mut u8,
    cap: usize,
    len: *mut usize,
) -> i32 {
    let keys = &*(ctx as *const Keys);
    match keys.inner.read(key(p, n)) {
        Ok(Some(v)) if v.secret.len() + 32 <= cap => {
            std::ptr::copy_nonoverlapping(v.version.as_ptr(), out, 32);
            std::ptr::copy_nonoverlapping(v.secret.as_ptr(), out.add(32), v.secret.len());
            *len = v.secret.len() + 32;
            1
        }
        Ok(None) => {
            *len = 0;
            0
        }
        _ => -1,
    }
}
unsafe extern "C" fn cas(
    ctx: *mut c_void,
    p: *const u8,
    n: usize,
    expected: *const u8,
    next: *const u8,
    len: usize,
) -> i32 {
    let keys = &mut *(ctx as *mut Keys);
    let name = key(p, n);
    let fault = take_key_fault(&keys.control.fail_cas, name);
    if fault == Some(false) {
        return -1;
    }
    let expected = if expected.is_null() {
        None
    } else {
        Some(std::slice::from_raw_parts(expected, 32).try_into().unwrap())
    };
    let result = keys
        .inner
        .compare_exchange(name, expected, std::slice::from_raw_parts(next, len))
        .map(i32::from)
        .unwrap_or(-1);
    if fault == Some(true) {
        -1
    } else {
        result
    }
}
fn take_key_fault(fault: &Mutex<Option<(String, bool)>>, name: &str) -> Option<bool> {
    let mut fault = fault.lock().unwrap();
    if fault.as_ref().is_some_and(|(n, _)| n == name) {
        fault.take().map(|(_, after)| after)
    } else {
        None
    }
}
unsafe extern "C" fn delete(ctx: *mut c_void, p: *const u8, n: usize, expected: *const u8) -> i32 {
    let keys = &mut *(ctx as *mut Keys);
    let name = key(p, n);
    let fault = take_key_fault(&keys.control.fail_delete, name);
    if fault == Some(false) {
        return -1;
    }
    let result = keys
        .inner
        .delete(
            name,
            std::slice::from_raw_parts(expected, 32).try_into().unwrap(),
        )
        .map(i32::from)
        .unwrap_or(-1);
    if fault == Some(true) {
        -1
    } else {
        result
    }
}
unsafe extern "C" fn release_keys(ctx: *mut c_void) {
    let keys = Box::from_raw(ctx as *mut Keys);
    keys.control.releases.fetch_add(1, Ordering::SeqCst);
}
unsafe extern "C" fn release_host(ctx: *mut c_void) {
    let host = Box::from_raw(ctx as *mut Host);
    host.control.releases.fetch_add(1, Ordering::SeqCst);
}
fn response(r: Response) -> (i32, Value) {
    let value =
        unsafe { serde_json::from_slice(std::slice::from_raw_parts(r.data, r.length)).unwrap() };
    unsafe { coppice_mobile_free(r.data, r.length) };
    (r.status, value)
}
fn call(handle: u64, value: Value) -> (i32, Value) {
    let bytes = serde_json::to_vec(&value).unwrap();
    response(unsafe { coppice_mobile_call(handle, bytes.as_ptr(), bytes.len()) })
}
fn ok(handle: u64, value: Value) -> Value {
    let (status, value) = call(handle, value);
    assert_eq!(status, 0, "{}", value["error"]);
    value["ok"].clone()
}
unsafe extern "C" fn exchange(
    ctx: *mut c_void,
    kind: u32,
    route: *const u8,
    p: *const u8,
    n: usize,
    out: *mut u8,
    cap: usize,
    len: *mut usize,
) -> i32 {
    let host = &mut *(ctx as *mut Host);
    if kind == 0 && host.control.delivery_offline.load(Ordering::SeqCst) {
        return -1;
    }
    if kind == 1 && host.control.owner_offline.load(Ordering::SeqCst) {
        return -1;
    }
    let route = std::slice::from_raw_parts(route, 32);
    let request = std::slice::from_raw_parts(p, n);
    let handle = host.control.reenter.swap(0, Ordering::SeqCst);
    if handle > 0 {
        assert_eq!(call(handle, json!({"op":"status"})).0, 5);
        assert_eq!(response(coppice_mobile_close(handle)).0, 5);
        host.control.reentered.store(true, Ordering::SeqCst);
    }
    {
        let mut block = host.control.block.lock().unwrap();
        if block.0 {
            block.1 = true;
            host.control.wake.notify_all();
            while block.0 {
                block = host.control.wake.wait(block).unwrap();
            }
        }
    }
    let result = match kind {
        0 => {
            assert_eq!(route, [8; 32]);
            host.control.calls.lock().unwrap().push(request.to_vec());
            host.delivery.handle(request)
        }
        1 => {
            let mut owner = host.owner.lock().unwrap();
            assert_eq!(route, owner.contact().route());
            owner.handle(request)
        }
        _ => return -1,
    };
    match result {
        Ok(bytes) if bytes.len() <= cap => {
            if kind == 0
                && (host.control.lose.swap(false, Ordering::SeqCst)
                    || (request.get(4) == Some(&1)
                        && host.control.lose_put.swap(false, Ordering::SeqCst)))
            {
                return -1;
            }
            std::ptr::copy_nonoverlapping(bytes.as_ptr(), out, bytes.len());
            *len = bytes.len();
            1
        }
        _ => -1,
    }
}
struct Fixture {
    _dir: tempfile::TempDir,
    path: PathBuf,
    config: GroupConfig,
    owner: Arc<Mutex<Owner>>,
    delivery: MemoryDelivery,
    control: Arc<Control>,
    keys: MemoryKeyStore,
}
impl Fixture {
    fn open_account(&self, spec: Value) -> (u64, i32, Value) {
        let bytes = serde_json::to_vec(&spec).unwrap();
        let (keys, unused) = self.callbacks();
        unsafe { (unused.release)(unused.context) };
        let mut handle = 0;
        let (s, v) = response(unsafe {
            coppice_mobile_account_open(bytes.as_ptr(), bytes.len(), &keys, &mut handle)
        });
        (handle, s, v)
    }
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().canonicalize().unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        let owner = Owner::create(
            MemoryStore::default(),
            &mut MemoryKeyStore::default(),
            "fixture-owner",
            AllowFixture,
        )
        .unwrap();
        let config = GroupConfig::new(owner.public_key(), Limits::default()).unwrap();
        let delivery = MemoryDelivery::default();
        delivery.register_group(config.delivery_config()).unwrap();
        Self {
            _dir: dir,
            path,
            config,
            owner: Arc::new(Mutex::new(owner)),
            delivery,
            control: Arc::default(),
            keys: MemoryKeyStore::default(),
        }
    }
    fn spec(&self, index: usize, mode: Value) -> Value {
        json!({"version":1,"path":self.path.join(format!("{index}.sqlite")),"namespace":format!("native-{index}"),"mode":mode,"server":"08".repeat(32),"owner_contact":hex::encode(self.owner.lock().unwrap().contact().to_public_bytes())})
    }
    fn create(&self, index: usize, audience: Value) -> Value {
        self.spec(index,json!({"kind":"create","bootstrap":hex::encode(self.config.to_secret_bytes().unwrap().as_slice()),"audience":audience}))
    }
    fn callbacks(&self) -> (KeyStoreCallbacks, TransportCallbacks) {
        (
            KeyStoreCallbacks {
                context: Box::into_raw(Box::new(Keys {
                    inner: self.keys.clone(),
                    control: self.control.clone(),
                }))
                .cast(),
                read,
                compare_exchange: cas,
                delete,
                release: release_keys,
            },
            TransportCallbacks {
                context: Box::into_raw(Box::new(Host {
                    delivery: self.delivery.clone(),
                    owner: self.owner.clone(),
                    control: self.control.clone(),
                }))
                .cast(),
                exchange,
                release: release_host,
            },
        )
    }
    fn open(&self, spec: Value) -> (u64, i32, Value) {
        let bytes = serde_json::to_vec(&spec).unwrap();
        let (keys, host) = self.callbacks();
        let mut handle = 0;
        let (status, value) = response(unsafe {
            coppice_mobile_open(bytes.as_ptr(), bytes.len(), &keys, &host, &mut handle)
        });
        (handle, status, value)
    }
    fn opened(&self, spec: Value) -> u64 {
        let (h, s, v) = self.open(spec);
        assert_eq!(s, 0, "{}", v["error"]);
        assert_ne!(h, 0);
        h
    }
}
fn close(h: u64) {
    assert_eq!(response(coppice_mobile_close(h)).0, 0);
}

#[test]
fn recovery_directory_uses_a_current_account_handle_and_returns_only_locators() {
    let _serial = SERIAL.lock().unwrap();
    let f = Fixture::new();
    let seed = "38".repeat(64);
    let fresh = |name: &str| {
        let (h,code,v) = f.open_account(json!({"version":1,"path":f.path.join(name),"namespace":name,
            "application":"native.fixture","deployment":"11".repeat(32),"mode":{"kind":"create","seed":seed}}));
        assert_eq!(code, 0);
        (h, v["ok"]["account"].clone(), v["ok"]["device"].clone())
    };
    let (first, account, _) = fresh("directory-first");
    let head = ok(first, json!({"op":"enrollment","seed":seed}))["statement"].clone();
    ok(first, json!({"op":"observe","statement":head}));
    let cmd = |s: &Value, action: Value| json!({"op":"recovery_directory","seed":seed,"statement":s,"command":action});
    let group = "71".repeat(32);
    let listing = json!({"kind":"conversation","group":group,"server":"4c".repeat(32),
        "owner_account":account,"owner_public_key":head["public_key"],"peer":"11".repeat(32)});
    let seal = cmd(
        &head,
        json!({"action":"seal","revision":1,"previous":"00".repeat(32),"entry":listing}),
    );
    let record = ok(first, seal.clone());
    assert_eq!(
        record["slot"],
        ok(first, cmd(&head, json!({"action":"slot","group":group})))["slot"]
    );
    let mut wrong_seed = seal.clone();
    wrong_seed["seed"] = json!("ab".repeat(64));
    assert_ne!(call(first, wrong_seed).0, 0);
    let mut extra = seal;
    extra["command"]["entry"]["history"] = json!("unrelated data");
    assert_ne!(call(first, extra).0, 0);
    let (second, restored, device) = fresh("directory-new");
    assert_eq!(restored, account);
    ok(second, json!({"op":"observe","statement":head}));
    let replacement = ok(
        second,
        json!({"op":"change_devices","seed":seed,"previous":head,"devices":[device]}),
    )["statement"]
        .clone();
    ok(second, json!({"op":"observe","statement":replacement}));
    let open = cmd(&replacement, json!({"action":"open","entries":[record]}));
    assert_eq!(ok(second, open.clone())["entries"][0]["entry"], listing);
    ok(first, json!({"op":"observe","statement":replacement}));
    assert_ne!(call(first, open).0, 0);
    assert_ne!(
        call(
            second,
            cmd(
                &replacement,
                json!({"action":"open","entries":[record,record]})
            )
        )
        .0,
        0
    );
    close(first);
    close(second);
}

#[test]
fn account_introductions_reopen_after_delivery_and_refuse_a_missing_anchor() {
    let _serial = SERIAL.lock().unwrap();
    let f = Fixture::new();
    let spec = |name: &str, mode: Value| json!({"version":1,"path":f.path.join(name),"namespace":name,"application":"native.fixture","deployment":"11".repeat(32),"mode":mode});
    let enroll = |name: &str, seed: &str| {
        let (h, code, reply) = f.open_account(spec(name, json!({"kind":"create","seed":seed})));
        assert_eq!(code, 0, "{reply}");
        let statement = ok(h, json!({"op":"enrollment","seed":seed}))["statement"].clone();
        ok(h, json!({"op":"observe","statement":statement}));
        (h, statement, reply["ok"]["account"].clone())
    };
    let (alice, a, _) = enroll("alice-intro", &"01".repeat(64));
    let (bob, b, id) = enroll("bob-intro", &"02".repeat(64));
    let cmd = |stmt: &Value, action: Value| json!({"op":"introductions","statement":stmt,"command":action});
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    assert_eq!(
        ok(bob, cmd(&b, json!({"action":"slots"})))["slots"],
        json!([])
    );
    let offer = ok(
        bob,
        cmd(
            &b,
            json!({"action":"prepare","slot":1,"issuance":"88".repeat(32),"issued":now,"expires":now+600}),
        ),
    );
    let send = cmd(
        &a,
        json!({"action":"send","recipient":b,"offer":offer["offer"],"operation":"77".repeat(32),"expires":now+300,"body":"aabb"}),
    );
    let sealed = ok(alice, send.clone());
    assert_eq!(ok(alice, send), sealed);
    let receive = cmd(
        &b,
        json!({"action":"receive","sender":a,"envelope":sealed["envelope"]}),
    );
    let mut other_receipt = receive.clone();
    other_receipt["command"]["receipt"] = json!("ff".repeat(32));
    assert_ne!(call(bob, other_receipt).0, 0);
    assert_ne!(call(alice, receive.clone()).0, 0);
    assert_eq!(ok(bob, receive)["body"], "aabb");
    close(bob);
    let (bob, s, v) = f.open_account(spec("bob-intro", json!({"kind":"existing","account":id})));
    assert_eq!(s, 0, "{v}");
    let pending = cmd(
        &b,
        json!({"action":"pending","slot":1,"receipt":sealed["receipt"]}),
    );
    assert_eq!(ok(bob, pending.clone())["body"], "aabb");
    ok(
        bob,
        cmd(
            &b,
            json!({"action":"retire","slot":1,"offer":offer["id"],"receipt":sealed["receipt"]}),
        ),
    );
    assert_ne!(call(bob, pending).0, 0);
    let new = ok(
        bob,
        cmd(
            &b,
            json!({"action":"prepare","slot":1,"issuance":"99".repeat(32),"previous":offer["id"],"issued":now,"expires":now+600}),
        ),
    );
    let slots = cmd(&b, json!({"action":"slots"}));
    let row = ok(bob, slots.clone())["slots"][0].clone();
    assert_eq!(row["id"], new["id"]);
    assert_eq!(row["previous"], offer["id"]);
    let anchor = "bob-intro/introductions/anchor";
    let version = f.keys.read(anchor).unwrap().unwrap().version;
    assert!(f.keys.clone().delete(anchor, version).unwrap());
    assert_ne!(call(bob, slots).0, 0);
    assert!(f.keys.read(anchor).unwrap().is_none());
    close(bob);
    close(alice);
}
fn member(h: u64) -> String {
    ok(h, json!({"op":"status"}))["member"]
        .as_str()
        .unwrap()
        .into()
}
fn offer(h: u64) -> String {
    ok(h, json!({"op":"join_request"}))["offer"]
        .as_str()
        .unwrap()
        .into()
}
fn provision(handles: &[u64], members: &[String]) {
    let plan = ok(handles[0], json!({"op":"plan_inventory","members":members}));
    for publisher in plan["publishers"].as_array().unwrap() {
        let i = members
            .iter()
            .position(|m| *m == publisher.as_str().unwrap())
            .unwrap();
        let offers = handles.iter().map(|h| offer(*h)).collect::<Vec<_>>();
        let result = ok(
            handles[i],
            json!({"op":"provision_inventory","plan":plan["plan"],"offers":offers,"producer":members[0],"tickets":4}),
        );
        for d in result["deliveries"].as_array().unwrap() {
            let i = members
                .iter()
                .position(|m| m == d["recipient"].as_str().unwrap())
                .unwrap();
            let query = json!({"op":"enrollment_received","bytes":d["private_item"]});
            assert_eq!(
                ok(handles[i], query.clone()),
                json!({"id":d["id"],"accepted":false})
            );
            let mut foreign = match PrivateEnrollment::from_private_bytes(
                &hex::decode(d["private_item"].as_str().unwrap()).unwrap(),
            )
            .unwrap()
            {
                PrivateEnrollment::Delivery(delivery) => delivery,
                PrivateEnrollment::Work(_) => panic!("expected delivery"),
            };
            foreign.recipient = [255; 32];
            let foreign = hex::encode(PrivateEnrollment::Delivery(foreign).to_private_bytes());
            for op in ["enrollment_received", "accept_enrollment"] {
                assert_ne!(call(handles[i], json!({"op":op,"bytes":foreign})).0, 0);
                assert_ne!(call(handles[i], json!({"op":op,"bytes":"ff"})).0, 0);
            }
            let command = json!({"op":"accept_enrollment","bytes":d["private_item"]});
            let accepted = ok(handles[i], command.clone());
            assert_eq!(accepted["id"], d["id"]);
            assert_eq!(accepted["accepted"], true);
            assert_eq!(ok(handles[i], query), json!({"id":d["id"],"accepted":true}));
            let retry = ok(handles[i], command);
            assert_eq!(retry["accepted"], true);
            assert_eq!(retry["report"]["io"]["downloaded"], 0);
        }
        for h in handles {
            ok(*h, json!({"op":"poll"}));
        }
    }
}

#[test]
fn managed_enrollment_resumes_first_writes_and_retains_witnessed_revocations() {
    let _serial = SERIAL.lock().unwrap();
    let f = Fixture::new();
    let mode = json!({"kind":"enroll_managed_group","application":"native.test","deployment":"01".repeat(32),
        "bootstrap":hex::encode(f.config.to_secret_bytes().unwrap().as_slice())});
    let mut original = f.create(12, json!({"kind":"group"}));
    original["namespace"] = json!("a".repeat(128));
    let h = f.opened(original.clone());
    let old_member = member(h);
    close(h);
    original["mode"] = mode.clone();
    let h = f.opened(original);
    assert_eq!(member(h), old_member);
    close(h);
    for (i, (suffix, after)) in [
        ("/endpoint-v1", false),
        ("/endpoint-v1", true),
        ("/messages", false),
        ("/messages", true),
        ("/anchor", false),
        ("/anchor", true),
        (".account-pins/messages", false),
        (".account-pins/anchor", true),
    ]
    .into_iter()
    .enumerate()
    {
        let spec = f.spec(i, mode.clone());
        *f.control.fail_cas.lock().unwrap() = Some((format!("native-{i}{suffix}"), after));
        assert_ne!(f.open(spec.clone()).1, 0, "initial fault {suffix} {after}");
        let (h, s, reason) = f.open(spec.clone());
        assert_eq!(s, 0, "retry of {suffix} {after}: {}", reason["error"]);
        let id = member(h);
        close(h);
        let h = f.opened(spec);
        assert_eq!(member(h), id);
        close(h);
    }
    let path = f.path.join("0.sqlite.account-pins.sqlite");
    let stale = std::fs::read(&path).unwrap();
    let h = f.opened(f.spec(0, mode.clone()));
    let root = AccountIdentity::from_seed("native.test", &[3; 64]).unwrap();
    let device = DeviceIdentity::generate().unwrap();
    let first = root
        .statement([1; 32], None, vec![device.authorization()])
        .unwrap();
    let revoked = root.statement([1; 32], Some(&first), vec![]).unwrap();
    ok(h, json!({"op":"observe_account","statement":first}));
    ok(h, json!({"op":"observe_account","statement":revoked}));
    close(h);
    let latest = std::fs::read(&path).unwrap();
    std::fs::write(&path, stale).unwrap();
    assert_ne!(f.open(f.spec(0, mode.clone())).1, 0);
    std::fs::write(&path, latest).unwrap();
    let h = f.opened(f.spec(0, mode.clone()));
    assert_ne!(
        call(h, json!({"op":"observe_account","statement":first})).0,
        0
    );
    let mut keys = f.keys.clone();
    let name = "native-0.account-pins/anchor";
    let witness = keys.read(name).unwrap().unwrap();
    keys.delete(name, witness.version).unwrap();
    assert_ne!(call(h, json!({"op":"account_pins","limit":16})).0, 0);
    close(h);
    assert_ne!(f.open(f.spec(0, mode.clone())).1, 0);
    std::fs::remove_file(f.path.join("1.sqlite")).unwrap();
    assert_ne!(f.open(f.spec(1, mode.clone())).1, 0);
    assert!(!f.path.join("1.sqlite").exists());
    let old = "native-2/endpoint-v1";
    let value = keys.read(old).unwrap().unwrap();
    keys.delete(old, value.version).unwrap();
    assert_ne!(f.open(f.spec(2, mode)).1, 0);
}

#[test]
fn managed_create_refuses_a_creation_id_it_cannot_resume() {
    let _serial = SERIAL.lock().unwrap();
    let f = Fixture::new();
    let scope =
        json!({"kind":"managed_group","application":"native.test","deployment":"01".repeat(32)});
    let managed = |creation_id: Option<String>| {
        let mut spec = f.create(1, scope.clone());
        spec["sync_before_send"] = json!(false);
        if let Some(id) = creation_id {
            spec["mode"]["creation_id"] = json!(id);
        }
        spec
    };
    // Accepting the id and ignoring it would promise a resumable create that does not exist.
    assert_ne!(f.open(managed(Some("41".repeat(32)))).1, 0);
    assert_ne!(f.open(managed(Some("00".repeat(32)))).1, 0);
    // The refusal wrote nothing: the same slot still creates normally without an id.
    close(f.opened(managed(None)));
}

#[test]
fn managed_group_reopens_three_members_and_excludes_an_offline_guest_from_new_ciphertext() {
    let _serial = SERIAL.lock().unwrap();
    let mut f = Fixture::new();
    let scope =
        json!({"kind":"managed_group","application":"native.test","deployment":"01".repeat(32)});
    let original = f.opened(f.create(0, json!({"kind":"group"})));
    let original_member = member(original);
    close(original);
    let adopt = json!({"kind":"adopt_managed_group","application":"native.test","deployment":"01".repeat(32),
        "group":hex::encode(f.config.group_id()),"member":original_member});
    for field in ["group", "member"] {
        let mut wrong = adopt.clone();
        wrong[field] = json!("0f".repeat(32));
        assert_ne!(f.open(f.spec(0, wrong)).1, 0);
    }
    *f.control.fail_cas.lock().unwrap() = Some(("native-0.account-pins/messages".into(), false));
    assert_ne!(f.open(f.spec(0, adopt.clone())).1, 0);
    let asynchronous = |mut spec: Value| {
        spec["sync_before_send"] = json!(false);
        spec
    };
    let mut handles = [
        f.opened(f.spec(0, adopt.clone())),
        f.opened(asynchronous(f.create(1, scope.clone()))),
        f.opened(asynchronous(f.create(2, scope.clone()))),
    ];
    let roster: Vec<_> = handles.iter().map(|h| member(*h)).collect();
    assert_eq!(roster[0], original_member);
    assert_eq!(ok(handles[0], json!({"op":"status"}))["audience"], scope);
    assert_eq!(
        ok(handles[0], json!({"op":"status"}))["reopen"]["sync_before_send"],
        true
    );
    let roots: Vec<_> = (1..=3)
        .map(|i| AccountIdentity::from_seed("native.test", &[i; 64]).unwrap())
        .collect();
    let devices: Vec<_> = (0..3)
        .map(|_| DeviceIdentity::generate().unwrap())
        .collect();
    let statements: Vec<_> = roots
        .iter()
        .zip(&devices)
        .map(|(r, d)| r.statement([1; 32], None, vec![d.authorization()]).unwrap())
        .collect();
    let bound: Vec<_> = handles.iter().enumerate().map(|(i,h)| {
        let offer = offer(*h);
        let bytes = hex::decode(&offer).unwrap();
        let member = JoinRequest::from_private_bytes(&bytes).unwrap().device_id();
        json!({"offer":offer,"binding":devices[i].bind_group(&statements[i],f.config.group_id(),member,&bytes).unwrap()})
    }).collect();
    let all = json!({"statements":statements,"members":bound});
    let survivors = json!({"statements":statements[..2],"members":bound[..2]});
    let send = |sequence, bytes: &[u8], authorization: &Value| json!({"op":"send","sequence":sequence,"bytes":hex::encode(bytes),"authorization":authorization});
    let messages = |h| {
        ok(h, json!({"op":"messages","after":0,"limit":32}))["messages"]
            .as_array()
            .unwrap()
            .clone()
    };
    let pins = json!({"op":"account_pins","limit":2});
    provision(&handles, &roster);
    ok(
        handles[0],
        json!({"op":"change_members","members":roster,"policy":{"kind":"none"}}),
    );
    for h in &handles {
        ok(*h, json!({"op":"sync"}));
    }
    for bad in [
        Value::Null,
        survivors.clone(),
        json!({"statements":statements,"members":bound[..2]}),
        json!({"statements":statements,"members":[bound[0],bound[1],bound[1]]}),
    ] {
        assert_ne!(call(handles[0], send(1, b"first", &bad)).0, 0);
    }
    assert!(ok(handles[0], json!({"op":"send_operation","sequence":1}))["operation"].is_null());
    assert_eq!(ok(handles[0], pins.clone())["pins"], json!([]));
    let mut receipts = Vec::new();
    for (i, h) in handles.iter().enumerate() {
        f.control.owner_offline.store(i != 0, Ordering::SeqCst);
        let body = format!("message from member {i}");
        let result = ok(*h, send(1, body.as_bytes(), &all));
        assert_eq!(result["upload_ok"], true);
        receipts.push(result["operation"]["message_id"].clone());
    }
    f.control.owner_offline.store(false, Ordering::SeqCst);
    for (i, h) in handles.iter_mut().enumerate() {
        ok(*h, json!({"op":"poll"}));
        let page = messages(*h);
        assert_eq!(page.len(), 3);
        for id in &receipts {
            assert_eq!(page.iter().filter(|m| &m["id"] == id).count(), 1);
        }
        close(*h);
        let spec = f.spec(i, json!({"kind":"existing"}));
        *h = f.opened(if i == 0 { spec } else { asynchronous(spec) });
        assert_eq!(
            ok(*h, json!({"op":"status"}))["reopen"]["sync_before_send"],
            i == 0
        );
        assert_eq!(member(*h), roster[i]);
        assert_eq!(
            ok(*h, json!({"op":"send_operation","sequence":1}))["operation"]["message_id"],
            receipts[i]
        );
    }
    let first = ok(handles[0], pins.clone());
    assert_eq!(first["pins"].as_array().unwrap().len(), 2);
    let rest = ok(
        handles[0],
        json!({"op":"account_pins","after":first["next"],"revision":first["revision"],"limit":2}),
    );
    assert_eq!(rest["pins"].as_array().unwrap().len(), 1);
    assert!(rest["next"].is_null());
    close(handles[2]);
    let revocation = roots[2]
        .statement([1; 32], Some(&statements[2]), vec![])
        .unwrap();
    let revoked = json!({"statements":[statements[0],statements[1],revocation],"members":bound});
    assert_ne!(call(handles[0], send(2, b"after removal", &revoked)).0, 0);
    assert_ne!(call(handles[0], send(2, b"stale revocation", &all)).0, 0);
    let pin = json!({"op":"account_status","account":hex::encode(roots[2].account_id())});
    assert_eq!(ok(handles[0], pin.clone())["pin"]["revision"], 2);
    assert!(ok(handles[0], json!({"op":"send_operation","sequence":2}))["operation"].is_null());
    ok(
        handles[0],
        json!({"op":"change_members","members":roster[..2],"policy":{"kind":"none"}}),
    );
    f.control.owner_offline.store(true, Ordering::SeqCst);
    let observed = ok(handles[1], json!({"op":"observed_membership"}));
    let mut expected = roster[..2].to_vec();
    expected.sort();
    assert_eq!(observed["members"], json!(expected));
    f.control.owner_offline.store(false, Ordering::SeqCst);
    let era = ok(handles[0], json!({"op":"status"}))["era"]["sequence"].clone();
    assert_ne!(
        call(
            handles[0],
            json!({"op":"grant_history","first_era":era,"last_era":era,
        "recipient":bound[2]["offer"],"authorization":survivors})
        )
        .0,
        0
    );
    let result = ok(handles[0], send(2, b"after removal", &survivors));
    assert_eq!(result["upload_ok"], true);
    let id = &result["operation"]["message_id"];
    ok(handles[1], json!({"op":"poll"}));
    assert_eq!(
        messages(handles[1])
            .iter()
            .filter(|m| &m["id"] == id && m["bytes"] == hex::encode(b"after removal"))
            .count(),
        1
    );
    handles[2] = f.opened(asynchronous(f.spec(2, json!({"kind":"existing"}))));
    let request = Fetch {
        selector: hex::decode(id.as_str().unwrap())
            .unwrap()
            .try_into()
            .unwrap(),
        authorization: f.config.delivery_config().control_capability,
        kind: FetchKind::Object,
    };
    let ciphertext = f.delivery.fetch(&request).unwrap();
    assert_eq!(ciphertext.len(), 1);
    // Deliver the actual surviving members' ciphertext directly to the excluded device.
    let (_, reply) = call(
        handles[2],
        json!({"op":"receive","bytes":hex::encode(&ciphertext[0])}),
    );
    assert!(!reply.to_string().contains(&hex::encode(b"after removal")));
    let _ = call(handles[2], json!({"op":"poll"}));
    assert_eq!(messages(handles[2]).len(), 3);
    assert_ne!(call(handles[2], send(2, b"removed sender", &all)).0, 0);
    assert_eq!(
        ok(
            handles[0],
            json!({"op":"send","sequence":1,"bytes":hex::encode(b"message from member 0")})
        )["operation"]["message_id"],
        receipts[0]
    );
    for h in handles {
        close(h);
    }
    let active = f.opened(f.spec(0, adopt.clone()));
    assert_eq!(ok(active, pin)["pin"]["revision"], 2);
    close(active);
    let mut wrong = adopt.clone();
    wrong["deployment"] = json!("ab".repeat(32));
    assert_ne!(f.open(f.spec(0, wrong)).1, 0);
    let companion = f.path.join("0.sqlite.account-pins.sqlite");
    std::fs::remove_file(&companion).unwrap();
    for mode in [json!({"kind":"existing"}), adopt] {
        assert_ne!(f.open(f.spec(0, mode)).1, 0);
        assert!(!companion.exists());
    }
}

#[test]
fn native_paged_history_requires_explicit_consent_and_replays_exactly_after_restart() {
    exercise_paged_history(false);
}

#[test]
fn native_source_vault_exports_survive_restart_and_refuse_missing_storage() {
    exercise_paged_history(true);
}

fn exercise_paged_history(use_source: bool) {
    let _serial = SERIAL.lock().unwrap();
    let f = Fixture::new();
    let roots = [1, 2].map(|n| AccountIdentity::from_seed("native.test", &[n; 64]).unwrap());
    let devices = [(); 3].map(|_| DeviceIdentity::generate().unwrap());
    let statements = [
        roots[0]
            .statement([1; 32], None, vec![devices[0].authorization()])
            .unwrap(),
        roots[1]
            .statement(
                [1; 32],
                None,
                vec![devices[1].authorization(), devices[2].authorization()],
            )
            .unwrap(),
    ];
    let audience = json!({"kind":"direct","application":"native.test","deployment":"01".repeat(32),
        "accounts":roots.iter().map(|r|hex::encode(r.account_id())).collect::<Vec<_>>()});
    let mut hs = [0, 1, 2].map(|i| {
        let mut config = f.create(i, audience.clone());
        config["source_archive"] = json!(use_source);
        f.opened(config)
    });
    let members = hs.map(member);
    provision(&hs, &members);
    let bound: Vec<_> = hs.iter().enumerate().map(|(i,h)| {
        let offer=offer(*h);
        let bytes=hex::decode(&offer).unwrap();
        let member=JoinRequest::from_private_bytes(&bytes).unwrap().device_id();
        json!({"offer":offer,"binding":devices[i].bind_group(&statements[usize::from(i!=0)],f.config.group_id(),member,&bytes).unwrap()})
    }).collect();
    let change = |roster: &[String], policy| json!({"op":"change_members","members":roster,"policy":{"kind":policy}});
    let send = |sequence, body: &[u8]| {
        assert_eq!(
            ok(
                hs[0],
                json!({"op":"send","sequence":sequence,"bytes":hex::encode(body),
            "authorization":{"statements":statements,"members":bound[..2]}})
            )["upload_ok"],
            true
        );
    };
    ok(hs[0], change(&members[..2], "none"));
    assert!(ok(hs[0], json!({"op":"past_history_window"}))["range"].is_null());
    send(1, b"before retention was enabled");
    assert_eq!(ok(hs[0], json!({"op":"archive_source"}))["enabled"], false);
    ok(hs[0], change(&members[..2], "all_retained"));
    let retained_body = b"retained before admission";
    let attachment = "cHJpdmF0ZSBhcmNoaXZlIGZpeHR1cmU=";
    let prepared = ok(
        hs[0],
        json!({"op":"stage_attachment","sequence":2,"reference":"history-fixture",
        "bytes":hex::encode(retained_body),"attachment":{"name":"archive.txt","media_type":"text/plain","data":attachment}}),
    );
    ok(
        hs[0],
        json!({"op":"publish_attachment","sequence":2,"reference":"history-fixture","bytes":prepared["bytes"]}),
    );
    send(
        2,
        &hex::decode(prepared["bytes"].as_str().unwrap()).unwrap(),
    );
    let status = ok(hs[0], json!({"op":"send_operation","sequence":2}));
    let live_id = status["operation"]["message_id"].as_str().unwrap();
    if use_source {
        let archive = ok(hs[0], json!({"op":"archive_source","collect":true}));
        assert_eq!(archive["stored"], 1);
        assert_eq!(archive["remaining"], 0);
    }
    let era = ok(hs[0], json!({"op":"status"}))["era"]["sequence"].clone();
    ok(hs[0], change(&members, "all_retained"));
    ok(hs[2], json!({"op":"sync"}));
    for handle in [hs[0], hs[2]] {
        assert_eq!(
            ok(handle, json!({"op":"past_history_window"}))["range"],
            json!({"first_era":0,"last_era":era})
        );
    }
    let rows = |h| ok(h, json!({"op":"messages","after":0,"limit":32}))["messages"].clone();
    assert_eq!(rows(hs[2]), json!([]));
    let command = json!({"op":"grant_paged_history","sequence":1,"recipient":bound[2]["offer"],
        "first_era":0,"last_era":era,"authorization":{"statements":statements,"members":bound}});
    let mut unauthorized = command.clone();
    unauthorized
        .as_object_mut()
        .unwrap()
        .remove("authorization");
    assert_ne!(call(hs[0], unauthorized).0, 0);
    let lose_upload = |handle, request: &Value| {
        f.control.lose_put.store(true, Ordering::SeqCst);
        for _ in 0..12 {
            let (status, reply) = call(handle, request.clone());
            if status != 0 {
                assert!(!f.control.lose_put.load(Ordering::SeqCst), "{reply}");
                return;
            }
            assert_eq!(reply["ok"]["preparing"], true);
            assert!(reply["ok"].get("request").is_none());
        }
        panic!("The checked grant never attempted an upload");
    };

    let uploads = || {
        f.control
            .calls
            .lock()
            .unwrap()
            .iter()
            .filter(|r| r.get(4) == Some(&1))
            .cloned()
            .collect::<Vec<_>>()
    };
    f.control.calls.lock().unwrap().clear();
    lose_upload(hs[0], &command);
    let sent = uploads();
    assert_eq!(sent.len(), 1);
    assert_ne!(
        call(
            hs[0],
            json!({"op":"retire_paged_history_exports","through":1})
        )
        .0,
        0
    );
    close(hs[0]);
    hs[0] = f.opened(f.spec(0, json!({"kind":"existing"})));
    f.control.calls.lock().unwrap().clear();
    ok(hs[0], json!({"op":"flush"}));
    assert!(uploads().is_empty());
    let mut shifted = command.clone();
    shifted["last_era"] = json!(0);
    assert_ne!(call(hs[0], shifted).0, 0);
    assert!(uploads().is_empty());

    let publish = || {
        let mut stable = None;
        for _ in 0..12 {
            let work = ok(hs[0], command.clone());
            if let Some(ref id) = stable {
                assert_eq!(id, &work["grant"]);
            }
            if work["preparing"] == true {
                assert!(work.get("request").is_none());
                stable = Some(work["grant"].clone());
            } else {
                return work;
            }
        }
        panic!("Checked archive export exceeded the fixture's bounded steps");
    };
    let published = publish();
    assert!(uploads().contains(&sent[0]));
    let retry = ok(hs[0], command.clone());
    for field in ["grant", "object", "request"] {
        assert_eq!(published[field], retry[field]);
    }
    assert_eq!(rows(hs[2]), json!([]));
    let mut invite = published.clone();
    let fields = invite.as_object_mut().unwrap();
    fields.remove("report");
    fields.insert("op".into(), json!("accept_paged_history"));
    let original_ticket = offer(hs[2]);
    let request =
        Fetch::from_bytes(&hex::decode(invite["request"].as_str().unwrap()).unwrap()).unwrap();
    let root_records = f.delivery.clone().fetch(&request).unwrap();
    assert_eq!(root_records.len(), 1);
    ok(
        hs[2],
        json!({"op":"receive","bytes":hex::encode(&root_records[0])}),
    );
    ok(
        hs[2],
        json!({"op":"accept_history","request":invite["request"]}),
    );
    assert_eq!(
        ok(hs[2], json!({"op":"paged_history_imports"}))["imports"],
        json!([])
    );
    assert_eq!(offer(hs[2]), original_ticket);
    for field in ["grant", "object", "issuer", "last_era"] {
        let mut wrong = invite.clone();
        wrong[field] = if field == "last_era" {
            json!(0)
        } else {
            json!("ab".repeat(32))
        };
        assert_ne!(call(hs[2], wrong).0, 0);
    }
    assert_ne!(call(hs[1], invite.clone()).0, 0);
    assert_eq!(
        ok(hs[2], json!({"op":"paged_history_imports"}))["imports"],
        json!([])
    );
    let mut missing = invite.clone();
    let mut alternate = request;
    alternate.selector = [51; 32];
    missing["request"] = json!(hex::encode(alternate.to_bytes()));
    assert!(ok(hs[2], missing.clone())["import"].is_null());
    let accepted = ok(hs[2], invite.clone());
    assert_eq!(accepted["import"]["total"], 1);
    assert_eq!(accepted["import"]["read"], 0);
    assert_eq!(rows(hs[2]), json!([]));
    close(hs[2]);
    hs[2] = f.opened(f.spec(2, json!({"kind":"existing"})));
    assert_eq!(ok(hs[2], invite.clone())["import"], accepted["import"]);
    assert_ne!(call(hs[2], missing).0, 0);
    let read = json!({"op":"read_paged_history","grant":published["grant"]});
    let page = ok(hs[2], read.clone());
    assert_eq!(page["import"]["read"], 1);
    assert_eq!(page["import"]["complete"], true);
    assert_eq!(ok(hs[2], read)["import"], page["import"]);
    let history = rows(hs[2]);
    assert_eq!(history.as_array().unwrap().len(), 1);
    assert_eq!(history[0]["historical"], true);
    assert_eq!(history[0]["era_sequence"], era);
    assert_eq!(history[0]["retained"], true);
    assert_eq!(history[0]["original_id"].as_str(), Some(live_id));
    assert_eq!(history[0]["bytes"], prepared["bytes"]);
    let content = MessageContent::from_message_bytes(
        &hex::decode(history[0]["bytes"].as_str().unwrap()).unwrap(),
    )
    .unwrap();
    assert_eq!(content.body(), retained_body);
    let archived_file = ok(
        hs[2],
        json!({"op":"read_attachment","index":0,"max_bytes":32,"bytes":history[0]["bytes"]}),
    );
    assert_eq!(archived_file["data"], attachment);
    assert_eq!(history[0]["sender"], members[0]);
    let id = history[0]["id"].clone();
    assert!(ok(hs[2], json!({"op":"live_message","id":id}))["message"].is_null());
    ok(
        hs[2],
        json!({"op":"forget_paged_history","grant":published["grant"]}),
    );
    assert_ne!(call(hs[2], invite).0, 0);
    assert_eq!(rows(hs[2]), history);
    close(hs[2]);
    hs[2] = f.opened(f.spec(2, json!({"kind":"existing"})));
    assert_eq!(
        ok(hs[2], json!({"op":"paged_history_imports"}))["imports"],
        json!([])
    );
    assert_eq!(rows(hs[2]), history);

    let fresh_offer = offer(hs[2]);
    let bytes = hex::decode(&fresh_offer).unwrap();
    let recipient = JoinRequest::from_private_bytes(&bytes).unwrap().device_id();
    let binding = devices[2]
        .bind_group(&statements[1], f.config.group_id(), recipient, &bytes)
        .unwrap();
    let mut pending = command.clone();
    pending["sequence"] = json!(2);
    pending["recipient"] = json!(fresh_offer);
    pending["authorization"]["members"][2] = json!({"offer":fresh_offer,"binding":binding});
    lose_upload(hs[0], &pending);

    let retired = statements[1].clone();
    let surviving = roots[1]
        .statement([1; 32], Some(&retired), vec![devices[1].authorization()])
        .unwrap();
    let mut revoked = pending.clone();
    revoked["authorization"]["statements"][1] = serde_json::to_value(surviving).unwrap();
    assert_ne!(call(hs[0], revoked).0, 0);
    assert_ne!(call(hs[0], command.clone()).0, 0);
    f.control.calls.lock().unwrap().clear();
    assert_ne!(call(hs[0], pending).0, 0);
    ok(hs[0], json!({"op":"flush"}));
    assert!(uploads().is_empty());
    ok(
        hs[0],
        json!({"op":"retire_paged_history_exports","through":1}),
    );
    assert_ne!(
        call(
            hs[0],
            json!({"op":"retire_paged_history_exports","through":2})
        )
        .0,
        0
    );
    ok(
        hs[0],
        json!({"op":"retire_paged_history_exports","through":2,"abandon":true}),
    );
    assert_ne!(call(hs[0], command).0, 0);
    for handle in hs {
        close(handle);
    }
    if use_source {
        for suffix in ["history-objects", "history-source"] {
            let expected = f.path.join(format!("0.sqlite.{suffix}.sqlite"));
            let moved = f.path.join(format!("{suffix}.backup"));
            std::fs::rename(&expected, &moved).unwrap();
            assert_ne!(f.open(f.spec(0, json!({"kind":"existing"}))).1, 0);
            assert!(!expected.exists());
            std::fs::rename(moved, expected).unwrap();
        }
        let again = f.opened(f.spec(0, json!({"kind":"existing"})));
        assert_eq!(ok(again, json!({"op":"archive_source"}))["stored"], 1);
        close(again);
    }
}

#[test]
fn native_dm_boundary_survives_restart_revocation_and_ambiguous_uploads() {
    let _serial = SERIAL.lock().unwrap();
    let f = Fixture::new();
    let roots = (1..=3)
        .map(|n| AccountIdentity::from_seed("native.test", &[n; 64]).unwrap())
        .collect::<Vec<_>>();
    let devices = (0..3)
        .map(|_| DeviceIdentity::generate().unwrap())
        .collect::<Vec<_>>();
    let mut statements = roots
        .iter()
        .zip(&devices)
        .map(|(r, d)| r.statement([1; 32], None, vec![d.authorization()]).unwrap())
        .collect::<Vec<_>>();
    let pair = json!({"kind":"direct","application":"native.test","deployment":"01".repeat(32),"accounts":[hex::encode(roots[0].account_id()),hex::encode(roots[1].account_id())]});
    let mut hs = vec![
        f.opened(f.create(0, pair.clone())),
        f.opened(f.create(1, pair)),
        f.opened(f.create(2, json!({"kind":"group"}))),
    ];
    let members = hs.iter().map(|h| member(*h)).collect::<Vec<_>>();
    let first_pin = json!({"op":"account_status","account":hex::encode(roots[0].account_id())});
    let second_pin = json!({"op":"account_status","account":hex::encode(roots[1].account_id())});
    assert_eq!(ok(hs[0], first_pin.clone())["pin"], Value::Null);
    assert_eq!(ok(hs[0], second_pin.clone())["pin"], Value::Null);
    assert_ne!(call(hs[2], first_pin.clone()).0, 0);
    assert_ne!(
        call(
            hs[0],
            json!({"op":"account_status","account":hex::encode(roots[2].account_id())})
        )
        .0,
        0
    );
    assert_ne!(
        call(
            hs[0],
            json!({"op":"account_status","account":"00".repeat(32)})
        )
        .0,
        0
    );
    // A second writer cannot acquire the database, even with the correct keys.
    let (_, status, _) = f.open(f.spec(0, json!({"kind":"existing"})));
    assert_ne!(status, 0);
    provision(&hs, &members);
    // An old raw endpoint that has already consumed inventory cannot be relabelled.
    close(hs[2]);
    let adopt = json!({"kind":"adopt_managed_group","application":"native.test","deployment":"01".repeat(32),
        "group":hex::encode(f.config.group_id()),"member":members[2]});
    assert_ne!(f.open(f.spec(2, adopt)).1, 0);
    hs[2] = f.opened(f.spec(2, json!({"kind":"existing"})));
    ok(
        hs[0],
        json!({"op":"change_members","members":members[..2],"policy":{"kind":"all_retained"}}),
    );
    ok(hs[1], json!({"op":"sync"}));
    let bound=hs.iter().enumerate().map(|(i,h)|{
        let offer=offer(*h);let bytes=hex::decode(&offer).unwrap();let member=JoinRequest::from_private_bytes(&bytes).unwrap().device_id();
        json!({"offer":offer,"binding":devices[i].bind_group(&statements[i],f.config.group_id(),member,&bytes).unwrap()})
    }).collect::<Vec<_>>();
    let authorization = json!({"statements":statements[..2],"members":bound});
    close(hs[0]);
    let stale_database = std::fs::read(f.path.join("0.sqlite")).unwrap();
    hs[0] = f.opened(f.spec(0, json!({"kind":"existing"})));
    assert_ne!(
        call(
            hs[0],
            json!({"op":"send","sequence":1,"bytes":"68656c6c6f"})
        )
        .0,
        0
    );
    f.control.calls.lock().unwrap().clear();
    f.control.lose.store(true, Ordering::SeqCst);
    let sent = ok(
        hs[0],
        json!({"op":"send","sequence":1,"bytes":"68656c6c6f","authorization":authorization}),
    );
    assert_eq!(sent["upload_ok"], false);
    assert_eq!(sent["operation"]["upload_pending"], true);
    let sent_calls = f.control.calls.lock().unwrap().clone();
    assert_eq!(
        ok(
            hs[0],
            json!({"op":"send_operation","sequence":1,"bytes":"68656c6c6f"})
        )["operation"],
        sent["operation"]
    );
    assert_ne!(
        call(
            hs[0],
            json!({"op":"send_operation","sequence":1,"bytes":"00"})
        )
        .0,
        0
    );
    assert_eq!(
        ok(
            hs[0],
            json!({"op":"send_operation","sequence":2,"bytes":"00"})
        )["operation"],
        Value::Null
    );
    assert_eq!(sent_calls, *f.control.calls.lock().unwrap());
    assert_eq!(
        ok(hs[0], first_pin.clone())["pin"],
        json!({"revision":1,"digest":hex::encode(statements[0].digest().unwrap())})
    );
    let original = f.control.calls.lock().unwrap()[0].clone();
    let old = hs[0];
    close(old);
    assert_eq!(call(old, json!({"op":"status"})).0, 2);
    hs[0] = f.opened(f.spec(0, json!({"kind":"existing"})));
    assert_ne!(hs[0], old);
    assert_eq!(member(hs[0]), members[0]);
    assert_eq!(
        ok(hs[0], second_pin.clone())["pin"],
        json!({"revision":1,"digest":hex::encode(statements[1].digest().unwrap())})
    );
    // Immutable retry does not require new audience discovery and cannot change bytes.
    let retry = ok(
        hs[0],
        json!({"op":"send","sequence":1,"bytes":"68656c6c6f"}),
    );
    assert_eq!(
        retry["operation"]["message_id"],
        sent["operation"]["message_id"]
    );
    assert_eq!(retry["operation"]["upload_pending"], false);
    assert!(
        f.control
            .calls
            .lock()
            .unwrap()
            .iter()
            .filter(|b| **b == original)
            .count()
            >= 2
    );
    assert_ne!(
        call(hs[0], json!({"op":"send","sequence":1,"bytes":"00"})).0,
        0
    );
    ok(hs[1], json!({"op":"poll"}));
    let messages = ok(hs[1], json!({"op":"messages","after":0,"limit":32}));
    assert_eq!(messages["messages"].as_array().unwrap().len(), 1);
    assert_eq!(messages["messages"][0]["bytes"], "68656c6c6f");
    assert_eq!(messages["messages"][0]["sender"], members[0]);
    assert_eq!(messages["messages"][0]["cursor"], messages["after"]);
    assert!(messages["after"].as_i64().unwrap() > 0);
    close(hs[1]);
    hs[1] = f.opened(f.spec(1, json!({"kind":"existing"})));
    assert_eq!(
        ok(hs[1], json!({"op":"messages","after":0,"limit":1})),
        messages
    );
    let last = messages["after"].clone();
    assert_eq!(
        ok(hs[1], json!({"op":"messages","after":last,"limit":1}))["messages"],
        json!([])
    );
    // Explicit history consent returns the private random selector required by
    // the recipient; a message ID or the obsolete deterministic selector cannot
    // retrieve a new grant. Import and archive reads commit verified plaintext.
    let era = ok(hs[0], json!({"op":"status"}))["era"]["sequence"].clone();
    let grant = ok(
        hs[0],
        json!({"op":"grant_history","recipient":bound[1]["offer"],"first_era":era,"last_era":era,"authorization":authorization}),
    );
    let accepted = ok(
        hs[1],
        json!({"op":"accept_history","request":grant["request"]}),
    );
    assert!(accepted["events"]
        .as_array()
        .unwrap()
        .iter()
        .any(|e| e["kind"] == "history_granted"));
    ok(
        hs[1],
        json!({"op":"read_history","first_era":era,"last_era":era}),
    );
    let history = ok(hs[1], json!({"op":"messages","after":0,"limit":32}));
    assert!(history["messages"]
        .as_array()
        .unwrap()
        .iter()
        .any(|m| m["historical"] == true && m["bytes"] == "68656c6c6f"));
    // The owner may admit an outsider, but the fixed audience may neither send
    // new content nor grant history to that third account.
    ok(
        hs[0],
        json!({"op":"change_members","members":members,"policy":{"kind":"all_retained"}}),
    );
    assert_ne!(
        call(
            hs[0],
            json!({"op":"send","sequence":2,"bytes":"00","authorization":authorization})
        )
        .0,
        0
    );
    assert_eq!(
        ok(hs[0], json!({"op":"send_operation","sequence":2}))["operation"],
        Value::Null
    );
    assert_ne!(call(hs[0],json!({"op":"grant_history","recipient":bound[2]["offer"],"first_era":1,"last_era":1,"authorization":authorization})).0,0);
    ok(
        hs[0],
        json!({"op":"change_members","members":members[..2],"policy":{"kind":"all_retained"}}),
    );
    statements[1] = roots[1]
        .statement([1; 32], Some(&statements[1]), vec![])
        .unwrap();
    ok(
        hs[0],
        json!({"op":"observe_account","statement":statements[1]}),
    );
    close(hs[0]);
    hs[0] = f.opened(f.spec(0, json!({"kind":"existing"})));
    assert_eq!(
        ok(hs[0], second_pin)["pin"],
        json!({"revision":2,"digest":hex::encode(statements[1].digest().unwrap())})
    );
    assert_ne!(
        call(
            hs[0],
            json!({"op":"send","sequence":2,"bytes":"00","authorization":authorization})
        )
        .0,
        0
    );
    assert_ne!(call(hs[0],json!({"op":"send","sequence":2,"bytes":"00","authorization":{"statements":statements[..2],"members":bound}})).0,0);
    // The readonly API contains no sender snapshot, key export or unguarded send.
    for op in ["export_snapshot", "encrypt", "send_raw", "set_audience"] {
        assert_ne!(call(hs[0], json!({"op":op})).0, 0);
    }
    ok(hs[0], json!({"op":"retire_sends","through":1}));
    close(hs[0]);
    hs[0] = f.opened(f.spec(0, json!({"kind":"existing"})));
    assert_ne!(
        call(
            hs[0],
            json!({"op":"send","sequence":1,"bytes":"68656c6c6f"})
        )
        .0,
        0
    );
    for h in hs {
        close(h);
    }
    // Losing an authorization slot is not a fresh first observation. The live
    // handle and a subsequent open must both refuse it, including an empty slot.
    let pinned = f.opened(f.spec(1, json!({"kind":"existing"})));
    let name = format!("native-1/account-{}", hex::encode(roots[1].account_id()));
    let mut keys = f.keys.clone();
    let prior = keys.read(&name).unwrap().unwrap();
    assert!(keys.delete(&name, prior.version).unwrap());
    assert_ne!(
        call(
            pinned,
            json!({"op":"account_status","account":hex::encode(roots[1].account_id())})
        )
        .0,
        0
    );
    assert_ne!(
        call(
            pinned,
            json!({"op":"observe_account","statement":statements[1]})
        )
        .0,
        0
    );
    close(pinned);
    assert_ne!(f.open(f.spec(1, json!({"kind":"existing"}))).1, 0);
    let malformed = serde_json::to_vec(&json!({"revision":0,"digest":"11".repeat(32)})).unwrap();
    assert!(keys.compare_exchange(&name, None, &malformed).unwrap());
    assert_ne!(f.open(f.spec(1, json!({"kind":"existing"}))).1, 0);
    // Restoring an old database cannot roll back the independent current witness.
    let path = f.path.join("0.sqlite");
    let current_database = std::fs::read(&path).unwrap();
    std::fs::write(&path, stale_database).unwrap();
    assert_ne!(f.open(f.spec(0, json!({"kind":"existing"}))).1, 0);
    std::fs::write(&path, &current_database).unwrap();
    close(f.opened(f.spec(0, json!({"kind":"existing"}))));
    // A missing database cannot be recreated under an already enrolled namespace.
    std::fs::remove_file(&path).unwrap();
    assert_ne!(f.open(f.spec(0, json!({"kind":"existing"}))).1, 0);
    assert_ne!(f.open(f.create(0, json!({"kind":"group"}))).1, 0);
    assert!(!path.exists());
    std::fs::write(&path, current_database).unwrap();
    // Deleting protected keys cannot silently recreate this existing device.
    let mut missing = f.keys.clone();
    let key = missing.read("native-0/messages").unwrap().unwrap();
    missing.delete("native-0/messages", key.version).unwrap();
    assert_ne!(f.open(f.spec(0, json!({"kind":"existing"}))).1, 0);
}

#[test]
fn handle_lifecycle_rejects_reentry_bounds_queue_and_releases_contexts() {
    let _serial = SERIAL.lock().unwrap();
    let f = Fixture::new();
    let h = f.opened(f.create(0, json!({"kind":"group"})));
    f.control.reenter.store(h, Ordering::SeqCst);
    ok(h, json!({"op":"poll"}));
    assert!(f.control.reentered.load(Ordering::SeqCst));
    {
        let mut block = f.control.block.lock().unwrap();
        *block = (true, false);
    }
    let running = thread::spawn(move || call(h, json!({"op":"poll"})));
    {
        let mut block = f.control.block.lock().unwrap();
        while !block.1 {
            let waited = f
                .control
                .wake
                .wait_timeout(block, Duration::from_secs(5))
                .unwrap();
            assert!(!waited.1.timed_out(), "worker did not enter transport");
            block = waited.0;
        }
    }
    let (sender, receiver) = std::sync::mpsc::channel();
    let mut pending = Vec::new();
    for _ in 0..3 {
        let sender = sender.clone();
        pending.push(thread::spawn(move || {
            sender.send(call(h, json!({"op":"status"})).0).unwrap();
        }));
    }
    assert_eq!(receiver.recv_timeout(Duration::from_secs(5)).unwrap(), 3);
    let closing = thread::spawn(move || response(coppice_mobile_close(h)).0);
    for _ in 0..100 {
        if call(h, json!({"op":"status"})).0 == 2 {
            break;
        }
        thread::sleep(Duration::from_millis(1));
    }
    assert_eq!(call(h, json!({"op":"status"})).0, 2);
    {
        let mut block = f.control.block.lock().unwrap();
        block.0 = false;
        f.control.wake.notify_all();
    }
    assert_eq!(running.join().unwrap().0, 0);
    for t in pending {
        t.join().unwrap();
    }
    assert_eq!(closing.join().unwrap(), 0);
    assert_eq!(f.control.releases.load(Ordering::SeqCst), 2);
    assert_eq!(response(coppice_mobile_close(h)).0, 2);
    // A syntactically invalid open also owns and releases both valid contexts.
    assert_ne!(f.open(json!({"unexpected":true})).1, 0);
    assert_eq!(f.control.releases.load(Ordering::SeqCst), 4);
    let (keys, host) = f.callbacks();
    let mut handle = 99;
    assert_eq!(
        response(unsafe {
            coppice_mobile_open(
                b"x".as_ptr(),
                4 * 1024 * 1024 + 1,
                &keys,
                &host,
                &mut handle,
            )
        })
        .0,
        1
    );
    assert_eq!(handle, 0);
    assert_eq!(f.control.releases.load(Ordering::SeqCst), 6);
    let h = f.opened(f.spec(0, json!({"kind":"existing"})));
    assert_eq!(
        response(unsafe { coppice_mobile_call(h, std::ptr::null(), 1) }).0,
        1
    );
    close(h);
    assert_eq!(f.control.releases.load(Ordering::SeqCst), 8);
}

#[test]
fn open_validates_before_enrollment_and_bounds_live_handles() {
    let _serial = SERIAL.lock().unwrap();
    let f = Fixture::new();
    let mut spec = f.create(0, json!({"kind":"group"}));
    spec["owner_contact"] = json!("00");
    assert_ne!(f.open(spec).1, 0);
    assert!(!f.path.join("0.sqlite").exists());
    assert!(f.keys.read("native-0/endpoint-v1").unwrap().is_none());
    let mut spec = f.create(0, json!({"kind":"group"}));
    spec["namespace"] = json!("invalid/namespace");
    assert_ne!(f.open(spec).1, 0);
    assert!(!f.path.join("0.sqlite").exists());
    #[cfg(unix)]
    {
        let path = f.path.join("0.sqlite");
        std::os::unix::fs::symlink(f.path.join("outside.sqlite"), &path).unwrap();
        assert_ne!(f.open(f.create(0, json!({"kind":"group"}))).1, 0);
        std::fs::remove_file(path).unwrap();
    }
    let handles = (0..8)
        .map(|i| f.opened(f.create(i, json!({"kind":"group"}))))
        .collect::<Vec<_>>();
    let released = f.control.releases.load(Ordering::SeqCst);
    assert_eq!(f.open(f.create(8, json!({"kind":"group"}))).1, 3);
    assert_eq!(f.control.releases.load(Ordering::SeqCst), released + 2);
    assert!(!f.path.join("8.sqlite").exists());
    for handle in handles {
        close(handle);
    }
    close(f.opened(f.create(8, json!({"kind":"group"}))));
}

#[test]
fn owner_managed_admissions_stay_local_and_cannot_reopen_as_fixed() {
    let _serial = SERIAL.lock().unwrap();
    let fixture = Fixture::new();
    let policy = Arc::new(OwnerControl::default());
    let founder = "02".repeat(32);
    let guest = "03".repeat(32);
    let config = |managed: bool| json!({"application":"native.spaces","deployment":"01".repeat(32),"accounts":[founder],"owner_managed":managed});
    let spec = |existing: bool, managed: bool, mode: &str| {
        json!({
            "version":1,"path":fixture.path.join("owner.sqlite"),"namespace":"fixture-owner",
            "mode":{"kind":if existing{"existing"}else{"create"}},"approval_mode":mode,"enrollment":config(managed)
        })
    };
    let command = |value: Value| json!({"op":"enrollment","command":value});
    assert_ne!(
        open_owner_spec(&fixture, &policy, spec(false, true, "callback")).1,
        0
    );
    let (owner, status, result) = open_owner_spec(&fixture, &policy, spec(false, true, "journal"));
    assert_eq!(status, 0, "{result}");
    let edit =
        command(json!({"action":"replace_accounts","expected":1,"accounts":[founder,guest]}));
    let roster = command(json!({"action":"managed_roster"}));
    assert_eq!(
        ok(owner, roster.clone()),
        json!({"revision":1,"members":[]})
    );
    let encoded = serde_json::to_vec(&roster).unwrap();
    assert_ne!(
        response(unsafe { coppice_mobile_owner_rpc(owner, encoded.as_ptr(), encoded.len()) }).0,
        0
    );
    let bytes = serde_json::to_vec(&edit).unwrap();
    assert_ne!(
        response(unsafe { coppice_mobile_owner_rpc(owner, bytes.as_ptr(), bytes.len()) }).0,
        0
    );
    assert_eq!(
        ok(owner, command(json!({"action":"accounts"})))["revision"],
        1
    );
    assert_eq!(ok(owner, edit.clone())["accounts"], json!([founder, guest]));
    close(owner);
    assert_ne!(
        open_owner_spec(&fixture, &policy, spec(true, false, "journal")).1,
        0
    );
    let (owner, status, result) = open_owner_spec(&fixture, &policy, spec(true, true, "journal"));
    assert_eq!(status, 0, "{result}");
    assert_eq!(ok(owner, edit)["revision"], 2);
    assert_eq!(ok(owner, roster), json!({"revision":2,"members":[]}));
    let status = ok(owner, command(json!({"action":"status"})));
    assert_eq!(status["accounts"], json!([founder, guest]));
    assert_eq!(status["revision"], 2);
    assert_eq!(status["owner_managed"], true);
    close(owner);
}

#[test]
fn bounded_attachments_reopen_publish_identical_ciphertext_and_verify_before_release() {
    use base64::{engine::general_purpose::STANDARD, Engine};
    let _serial = SERIAL.lock().unwrap();
    let f = Fixture::new();
    let bytes = vec![0x43; 2 * 1024 * 1024];
    let mut stage = json!({"op":"stage_attachment","sequence":1,"reference":"first-image","bytes":"0102",
        "attachment":{"name":"private photograph","media_type":"image/gif","data":STANDARD.encode(&bytes)}});
    let mut sender = f.opened(f.create(0, json!({"kind":"group"})));
    let prepared = ok(sender, stage.clone());
    assert!(f.control.calls.lock().unwrap().is_empty());
    close(sender);
    sender = f.opened(f.spec(0, json!({"kind":"existing"})));
    let adoption = ok(sender, json!({"op":"staged_attachment","sequence":1}));
    assert_eq!(adoption["staged"]["bytes"], prepared["bytes"]);
    assert_eq!(adoption["staged"]["reference"], "first-image");
    let mut competing = stage.clone();
    competing["reference"] = json!("second proposal");
    assert_ne!(call(sender, competing).0, 0);
    assert_eq!(ok(sender, stage.clone()), prepared);
    stage["bytes"] = json!("0103");
    assert_ne!(call(sender, stage.clone()).0, 0);
    let wire = prepared["bytes"].as_str().unwrap();
    let read = json!({"op":"read_attachment","bytes":wire,"index":0,"max_bytes":bytes.len()});
    let publish =
        json!({"op":"publish_attachment","bytes":wire,"reference":"first-image","sequence":1});
    let local =
        json!({"op":"read_staged_attachment","bytes":wire,"reference":"first-image","sequence":1});
    assert_eq!(ok(sender, local.clone())["data"], STANDARD.encode(&bytes));
    let peer = f.opened(f.create(1, json!({"kind":"group"})));
    let foreign = Fixture::new();
    let outside = foreign.opened(foreign.create(0, json!({"kind":"group"})));
    assert_ne!(call(outside, read.clone()).0, 0);
    assert!(foreign.control.calls.lock().unwrap().is_empty());
    close(outside);
    assert_ne!(call(peer, read.clone()).0, 0);
    f.control.calls.lock().unwrap().clear();
    ok(sender, publish.clone());
    let first = std::mem::take(&mut *f.control.calls.lock().unwrap());
    assert_eq!(first.len(), 9);
    ok(sender, publish);
    assert_eq!(first, *f.control.calls.lock().unwrap());
    for frame in &first {
        assert!(!frame.windows(16).any(|bytes| bytes == [0x43; 16]));
        assert!(!frame.windows(18).any(|part| part == b"private photograph"));
    }
    let received = ok(peer, read.clone());
    assert_eq!(received["data"], STANDARD.encode(&bytes));
    assert_eq!(received["media_type"], "image/gif");
    let mut small = read.clone();
    small["max_bytes"] = json!(bytes.len() - 1);
    assert_ne!(call(peer, small).0, 0);
    ok(sender, json!({"op":"retire_sends","through":1}));
    assert_ne!(call(sender, local).0, 0);
    stage["sequence"] = json!(2);
    stage["attachment"]["data"] = json!(STANDARD.encode(vec![7u8; bytes.len() + 1]));
    assert_ne!(call(sender, stage).0, 0);
    stage = json!({"op":"stage_attachment","sequence":2,"reference":"large-body","bytes":"61".repeat(600_000),
        "attachment":{"name":"file","media_type":"application/octet-stream","data":"YQ=="}});
    let large = ok(sender, stage);
    assert_eq!(
        ok(sender, json!({"op":"staged_attachment","sequence":2}))["staged"]["bytes"],
        large["bytes"]
    );
    close(peer);
    close(sender);
}

#[test]
fn child_group_requires_the_original_parent_owner_and_the_exact_application_context() {
    let _serial = SERIAL.lock().unwrap();
    let a = Fixture::new();
    let b = Fixture::new();
    let policy = Arc::new(OwnerControl::default());
    let (parent, code, parent_status) = open_owner(&a, &policy, false);
    assert_eq!(code, 0);
    let (child, code, child_status) = open_owner(&b, &policy, false);
    assert_eq!(code, 0);
    let parent_info = &parent_status["ok"];
    let child_info = &child_status["ok"];
    let sign = json!({"op":"bind_child_group","child":child_info["group"],
        "child_authority":child_info["owner_public_key"],"context":"67".repeat(32)});
    let signature = ok(parent, sign.clone())["signature"].clone();
    let verify = json!({"op":"verify_child_group","parent":parent_info["group"],
        "parent_authority":parent_info["owner_public_key"],"child":child_info["group"],
        "child_authority":child_info["owner_public_key"],"context":"67".repeat(32),"signature":signature});
    assert_eq!(identity(verify.clone()).1["ok"]["valid"], true);
    for (field, replacement) in [
        ("context", json!("68".repeat(32))),
        ("child", json!("69".repeat(32))),
        ("parent", json!("65".repeat(32))),
        ("child_authority", parent_info["owner_public_key"].clone()),
        ("parent_authority", child_info["owner_public_key"].clone()),
        ("signature", json!("00".repeat(666))),
    ] {
        let mut changed = verify.clone();
        changed[field] = replacement;
        assert_ne!(identity(changed).0, 0, "{field}");
    }
    let raw = serde_json::to_vec(&sign).unwrap();
    assert_ne!(
        response(unsafe { coppice_mobile_owner_rpc(parent, raw.as_ptr(), raw.len()) }).0,
        0
    );
    assert_ne!(call(child, sign.clone()).0, 0);
    close(parent);
    let (reopened, code, _) = open_owner(&a, &policy, true);
    assert_eq!(code, 0);
    let mut retry = verify;
    retry["signature"] = ok(reopened, sign)["signature"].clone();
    assert_eq!(identity(retry).1["ok"]["valid"], true);
    close(reopened);
    close(child);
}

#[test]
fn group_documents_bind_the_original_authority_and_every_commitment_field() {
    let _serial = SERIAL.lock().unwrap();
    let fixture = Fixture::new();
    let second = Fixture::new();
    let policy = Arc::new(OwnerControl::default());
    let (owner, code, status) = open_owner(&fixture, &policy, false);
    assert_eq!(code, 0);
    let (other, code, other_status) = open_owner(&second, &policy, false);
    assert_eq!(code, 0);

    let sign = json!({"op":"sign_group_document","scope":"21".repeat(32),
        "revision":2,"digest":"42".repeat(32)});
    let signature = ok(owner, sign.clone())["signature"].clone();
    let verify = json!({"op":"verify_group_document","group":status["ok"]["group"],
        "owner":status["ok"]["owner_public_key"],"scope":sign["scope"],
        "revision":sign["revision"],"digest":sign["digest"],"signature":signature});
    assert_eq!(identity(verify.clone()).1["ok"]["valid"], true);
    for (field, replacement) in [
        ("group", other_status["ok"]["group"].clone()),
        ("owner", other_status["ok"]["owner_public_key"].clone()),
        ("scope", json!("22".repeat(32))),
        ("revision", json!(3)),
        ("digest", json!("43".repeat(32))),
        ("signature", ok(other, sign.clone())["signature"].clone()),
    ] {
        let mut changed = verify.clone();
        changed[field] = replacement;
        assert_ne!(identity(changed).0, 0, "{field}");
    }
    let raw = serde_json::to_vec(&sign).unwrap();
    assert_ne!(
        response(unsafe { coppice_mobile_owner_rpc(owner, raw.as_ptr(), raw.len()) }).0,
        0
    );
    let mut zero_revision = sign;
    zero_revision["revision"] = json!(0);
    assert_ne!(call(owner, zero_revision).0, 0);
    close(other);
    close(owner);
}

#[test]
fn ffi_resume_create_recovers_every_interrupted_store_and_preflights_limits() {
    let _serial = SERIAL.lock().unwrap();
    let f = Fixture::new();

    // 1. UPSTREAM-L01: Endpoint::open(Create) rejects oversized message_bytes (1 MiB + 1)
    //    BEFORE writing any KeyStore metadata or SQLite DB!
    let big_limits = Limits {
        message_bytes: 1024 * 1024 + 1,
        ..Limits::default()
    };
    let big_cfg = GroupConfig::new(f.owner.lock().unwrap().public_key(), big_limits).unwrap();
    let mut bad_ep = f.create(0, json!({"kind":"group"}));
    bad_ep["mode"]["bootstrap"] = json!(hex::encode(big_cfg.to_secret_bytes().unwrap().as_slice()));
    assert_ne!(f.open(bad_ep).1, 0);
    assert!(f.keys.read("native-0/endpoint-v1").unwrap().is_none());
    assert!(!f.path.join("0.sqlite").exists());

    // 2. Bootstrap::open(Create + ResumeCreate) across faults before/after KEM write!
    let owner_pk = hex::encode(f.owner.lock().unwrap().public_key());
    let group_hex = hex::encode(f.config.group_id());
    for (i, suffix, after) in [
        (0, "bootstrap-v1", true),
        (1, "bootstrap-kem", false),
        (2, "bootstrap-kem", true),
    ] {
        let ns = format!("bs-resumable-{i}");
        let cid = format!("{:02x}", i + 0x10).repeat(32);
        let wrong_cid = "ff".repeat(32);
        let mk_bs = |mode: Value| {
            let spec = json!({
                "version": 1,
                "path": f.path.join(format!("{ns}.lease")),
                "namespace": ns,
                "mode": mode
            });
            let bytes = serde_json::to_vec(&spec).unwrap();
            let (keys, _) = f.callbacks();
            let mut h = 0u64;
            let (st, val) = response(unsafe {
                coppice_mobile_bootstrap_open(bytes.as_ptr(), bytes.len(), &keys, &mut h)
            });
            (h, st, val)
        };
        *f.control.fail_cas.lock().unwrap() = Some((format!("{ns}/{suffix}"), after));
        assert_ne!(
            mk_bs(json!({"kind":"create","group":group_hex,"owner_public_key":owner_pk,"creation_id":cid})).1,
            0
        );
        // Existing & wrong creation_id MUST fail closed!
        assert_ne!(mk_bs(json!({"kind":"existing"})).1, 0);
        assert_ne!(
            mk_bs(json!({"kind":"resume_create","creation_id":wrong_cid,"group":group_hex,"owner_public_key":owner_pk})).1,
            0
        );
        // Matching ResumeCreate recovers cleanly and preserves any already-committed KEM!
        let (h, st, res) = mk_bs(json!({"kind":"resume_create","creation_id":cid,"group":group_hex,"owner_public_key":owner_pk}));
        assert_eq!(st, 0, "bootstrap resume {i} failed: {res}");
        let req1 = ok(h, json!({"op":"status"}))["request"].clone();
        close(h);
        // Idempotent lost-reply retry of ResumeCreate returns exact same recipient!
        let (h2, st2, _) = mk_bs(json!({"kind":"resume_create","creation_id":cid,"group":group_hex,"owner_public_key":owner_pk}));
        assert_eq!(st2, 0);
        assert_eq!(ok(h2, json!({"op":"status"}))["request"], req1);
        close(h2);
    }

    // 3. Account::open(Create + ResumeCreate) across faults before/after credential write!
    let seed = "55".repeat(64);
    let deployment = "33".repeat(32);
    for (i, suffix, after) in [
        (0, "account-v1", true),
        (1, "account-device", false),
        (2, "account-device", true),
    ] {
        let ns = format!("acct-resumable-{i}");
        let cid = format!("{:02x}", i + 0x20).repeat(32);
        let mk_acct = |mode: Value| {
            f.open_account(json!({
                "version": 1,
                "path": f.path.join(format!("{ns}.lease")),
                "namespace": ns,
                "application": "haydn.resume.test",
                "deployment": deployment,
                "mode": mode
            }))
        };
        *f.control.fail_cas.lock().unwrap() = Some((format!("{ns}/{suffix}"), after));
        assert_ne!(mk_acct(json!({"kind":"create","seed":seed,"creation_id":cid})).1, 0);
        let (h, st, info) = mk_acct(json!({"kind":"resume_create","creation_id":cid,"seed":seed}));
        assert_eq!(st, 0, "account resume {i} failed: {info}");
        let dev1 = ok(h, json!({"op":"status"}))["device_id"].clone();
        close(h);
        let (h2, st2, _) = mk_acct(json!({"kind":"resume_create","creation_id":cid,"seed":seed}));
        assert_eq!(st2, 0);
        assert_eq!(ok(h2, json!({"op":"status"}))["device_id"], dev1);
        close(h2);
    }

    // 4. Endpoint::open(Create + ResumeCreate) across faults on pin/messages/anchor!
    let acct_a = "aa".repeat(32);
    let acct_b = "bb".repeat(32);
    let direct_aud = json!({
        "kind": "direct",
        "application": "haydn.resume.test",
        "deployment": deployment,
        "accounts": [acct_a, acct_b]
    });
    for (idx, suffix, after) in [
        (1, "endpoint-v1", true),
        (2, "messages", false),
        (3, "anchor", false),
        (4, "anchor", true),
    ] {
        let cid = format!("{:02x}", idx + 0x40).repeat(32);
        let mut create_spec = f.create(idx, direct_aud.clone());
        create_spec["mode"]["creation_id"] = json!(cid);
        *f.control.fail_cas.lock().unwrap() = Some((format!("native-{idx}/{suffix}"), after));
        assert_ne!(f.open(create_spec.clone()).1, 0);
        // Existing MUST fail closed while initializing!
        assert_ne!(f.open(f.spec(idx, json!({"kind":"existing"}))).1, 0);
        let mut resume_spec = create_spec;
        resume_spec["mode"]["kind"] = json!("resume_create");
        let (h, st, res) = f.open(resume_spec.clone());
        assert_eq!(st, 0, "endpoint resume {idx} failed: {res}");
        let mem1 = member(h);
        close(h);
        // Idempotent lost-reply retry of ResumeCreate opens the exact same device!
        let (h2, st2, _) = f.open(resume_spec);
        assert_eq!(st2, 0);
        assert_eq!(member(h2), mem1);
        close(h2);
    }

    // 5. RecordStore::open(Create + ResumeCreate) across fault on messages/anchor!
    let ctx_hex = "77".repeat(32);
    let rec_cid = "88".repeat(32);
    let mk_rec = |mode: Value| {
        let spec = json!({
            "version": 1,
            "path": f.path.join("rec-resumable.sqlite"),
            "namespace": "rec-resumable",
            "context": ctx_hex,
            "mode": mode
        });
        let bytes = serde_json::to_vec(&spec).unwrap();
        let (keys, _) = f.callbacks();
        let mut h = 0u64;
        let (st, val) = response(unsafe {
            coppice_mobile_records_open(bytes.as_ptr(), bytes.len(), &keys, &mut h)
        });
        (h, st, val)
    };
    *f.control.fail_cas.lock().unwrap() = Some(("rec-resumable/anchor".into(), false));
    assert_ne!(mk_rec(json!({"kind":"create","creation_id":rec_cid})).1, 0);
    assert_ne!(mk_rec(json!({"kind":"existing"})).1, 0);
    let (rh, rst, rres) = mk_rec(json!({"kind":"resume_create","creation_id":rec_cid}));
    assert_eq!(rst, 0, "records resume failed: {rres}");
    close(rh);
}

#[test]
fn ffi_seed_free_create_device_authorizes_and_revokes_without_touching_seed() {
    let _serial = SERIAL.lock().unwrap();
    let f = Fixture::new();
    let seed = "42".repeat(64);
    let deployment = "11".repeat(32);

    // 1. Primary device creates account with seed and enrolls revision 1.
    let (primary, s1, p_info) = f.open_account(json!({
        "version": 1,
        "path": f.path.join("primary_acct"),
        "namespace": "acct-primary",
        "application": "haydn.test.accounts",
        "deployment": deployment,
        "mode": {"kind": "create", "seed": seed}
    }));
    assert_eq!(s1, 0, "{p_info}");
    let root_pk = p_info["ok"]["public_key"].as_str().unwrap().to_string();
    let acct_id = p_info["ok"]["account"].as_str().unwrap().to_string();
    let primary_auth = ok(primary, json!({"op":"status"}))["device"].clone();
    let rev1 = ok(primary, json!({"op":"enrollment","seed":seed,"previous":null}))["statement"].clone();
    ok(primary, json!({"op":"observe","statement":rev1}));

    // Malformed public_key MUST fail closed.
    let (_, bad_s, _) = f.open_account(json!({
        "version": 1,
        "path": f.path.join("bad_secondary"),
        "namespace": "acct-bad-sec",
        "application": "haydn.test.accounts",
        "deployment": deployment,
        "mode": {"kind": "create_device", "public_key": "001122"}
    }));
    assert_ne!(bad_s, 0);

    // 2. Secondary device opens with ONLY `public_key` (NO seed!)
    let (secondary, s2, sec_info) = f.open_account(json!({
        "version": 1,
        "path": f.path.join("secondary_acct"),
        "namespace": "acct-secondary",
        "application": "haydn.test.accounts",
        "deployment": deployment,
        "mode": {"kind": "create_device", "public_key": root_pk}
    }));
    assert_eq!(s2, 0, "{sec_info}");
    assert_eq!(sec_info["ok"]["account"], acct_id);
    let sec_status = ok(secondary, json!({"op":"status"}));
    let sec_auth = sec_status["device"].clone();

    // Secondary fails closed before being authorized in an observed statement.
    assert_ne!(
        call(secondary, json!({
            "op":"request","statement":rev1,"method":"GET","target":"/v1/ping","body":"","timestamp":1000
        })).0,
        0
    );

    // 3. Primary approves secondary's AuthorizedDevice in revision 2.
    let rev2 = ok(primary, json!({
        "op":"change_devices",
        "seed": seed,
        "previous": rev1,
        "devices": [primary_auth, sec_auth]
    }))["statement"].clone();
    ok(primary, json!({"op":"observe","statement":rev2}));

    // 4. Secondary observes rev 2 -> can now sign authenticated requests and reopen via `existing`!
    ok(secondary, json!({"op":"observe","statement":rev2}));
    ok(secondary, json!({
        "op":"request","statement":rev2,"method":"GET","target":"/v1/ping","body":"","timestamp":1000
    }));
    close(secondary);

    let (sec_reopened, s3, _) = f.open_account(json!({
        "version": 1,
        "path": f.path.join("secondary_acct"),
        "namespace": "acct-secondary",
        "application": "haydn.test.accounts",
        "deployment": deployment,
        "mode": {"kind": "existing", "account": acct_id}
    }));
    assert_eq!(s3, 0);

    // 5. Primary revokes secondary in rev 3 -> secondary observes rev 3 and fails closed!
    let rev3 = ok(primary, json!({
        "op":"change_devices",
        "seed": seed,
        "previous": rev2,
        "devices": [primary_auth]
    }))["statement"].clone();
    ok(sec_reopened, json!({"op":"observe","statement":rev3}));
    assert_ne!(
        call(sec_reopened, json!({
            "op":"request","statement":rev3,"method":"GET","target":"/v1/ping","body":"","timestamp":1001
        })).0,
        0
    );

    close(sec_reopened);
    close(primary);
}

#[test]
fn ffi_cancel_prepared_send_and_checked_retry_blocks_revoked_peer() {
    let _serial = SERIAL.lock().unwrap();
    let f = Fixture::new();
    let roots = [
        AccountIdentity::from_seed("native.chat", &[0xA1; 64]).unwrap(),
        AccountIdentity::from_seed("native.chat", &[0xB2; 64]).unwrap(),
    ];
    let devices = [
        DeviceIdentity::generate().unwrap(),
        DeviceIdentity::generate().unwrap(),
    ];
    let deployment = [0x22; 32];
    let stmts: Vec<_> = (0..2)
        .map(|i| {
            roots[i]
                .statement(deployment, None, vec![devices[i].authorization()])
                .unwrap()
        })
        .collect();
    let audience = json!({
        "kind": "direct",
        "application": "native.chat",
        "deployment": hex::encode(deployment),
        "accounts": [hex::encode(roots[0].account_id()), hex::encode(roots[1].account_id())]
    });
    let a = f.opened(f.create(0, audience.clone()));
    let b = f.opened(f.create(1, audience));
    let clients = [a, b];
    let ids: Vec<String> = clients.iter().map(|h| member(*h)).collect();
    let plan = ok(a, json!({"op":"plan_inventory","members":ids}));
    for producer in &ids {
        for publisher in plan["publishers"].as_array().unwrap() {
            let p_idx = ids
                .iter()
                .position(|m| m == publisher.as_str().unwrap())
                .unwrap();
            let offers: Vec<_> = clients.iter().map(|h| offer(*h)).collect();
            let prov = ok(
                clients[p_idx],
                json!({
                    "op":"provision_inventory",
                    "plan":plan["plan"],
                    "offers":offers,
                    "producer":producer,
                    "tickets":4
                }),
            );
            for item in prov["deliveries"].as_array().unwrap() {
                let r_idx = ids
                    .iter()
                    .position(|m| m == item["recipient"].as_str().unwrap())
                    .unwrap();
                ok(
                    clients[r_idx],
                    json!({"op":"accept_inventory","requests":[item["request"]]}),
                );
            }
            for h in clients {
                ok(h, json!({"op":"poll"}));
            }
        }
    }
    ok(a, json!({"op":"change_members","members":ids,"policy":{"kind":"none"}}));
    ok(b, json!({"op":"sync"}));

    let group_id = f.config.group_id();
    let bindings: Vec<_> = (0..2)
        .map(|i| {
            let off_hex = offer(clients[i]);
            let off_bytes = hex::decode(&off_hex).unwrap();
            let off = JoinRequest::from_private_bytes(&off_bytes).unwrap();
            let binding = devices[i]
                .bind_group(&stmts[i], group_id, off.device_id(), &off_bytes)
                .unwrap();
            json!({"binding": binding, "offer": off_hex})
        })
        .collect();

    // Prepare send 1 while delivery is offline (upload fails BEFORE reaching relay; ciphertext stays in outbox).
    f.control.delivery_offline.store(true, Ordering::SeqCst);
    let prepared = ok(
        a,
        json!({
            "op":"send",
            "sequence": 1,
            "bytes": hex::encode(b"offline-prepared"),
            "authorization": {"statements": stmts, "members": bindings}
        }),
    );
    assert_eq!(prepared["upload_ok"], false);
    assert_eq!(prepared["operation"]["upload_pending"], true);
    let msg1_id = prepared["operation"]["message_id"].as_str().unwrap().to_string();

    // Now delivery returns, BUT Bob revoked his device in revision 2!
    f.control.delivery_offline.store(false, Ordering::SeqCst);
    let bob_revoked = roots[1]
        .statement(deployment, Some(&stmts[1]), vec![])
        .unwrap();
    let retry_revoked = call(
        a,
        json!({
            "op":"send",
            "sequence": 1,
            "bytes": hex::encode(b"offline-prepared"),
            "authorization": {"statements": [stmts[0].clone(), bob_revoked], "members": bindings}
        }),
    );
    assert_ne!(
        retry_revoked.0, 0,
        "retry with revoking statement MUST fail closed without uploading!"
    );

    // Bob polls -> MUST NOT have received the blocked offline-prepared message!
    ok(b, json!({"op":"poll"}));
    assert!(ok(b, json!({"op":"messages","after":0,"limit":16}))["messages"]
        .as_array()
        .unwrap()
        .is_empty());

    // Alice cancels the unuploaded prepared send via FFI -> clears outbox, unblocks retirement!
    let cancelled = ok(a, json!({"op":"cancel_prepared_send","sequence":1}));
    assert_eq!(cancelled["cancelled"], true);
    assert_eq!(cancelled["message_id"], msg1_id);
    assert_ne!(
        call(a, json!({"op":"send","sequence":1,"bytes":hex::encode(b"offline-prepared")})).0,
        0
    );
    ok(a, json!({"op":"retire_sends","through":1}));

    close(b);
    close(a);
}

#[test]
fn ffi_purge_message_and_through_preserve_cursors_and_protocol_state() {
    let _serial = SERIAL.lock().unwrap();
    let f = Fixture::new();
    let a = f.opened(f.create(0, json!({"kind":"group"})));
    let b = f.opened(f.create(1, json!({"kind":"group"})));
    let clients = [a, b];
    let ids: Vec<String> = clients.iter().map(|h| member(*h)).collect();
    let plan = ok(a, json!({"op":"plan_inventory","members":ids}));
    for producer in &ids {
        for publisher in plan["publishers"].as_array().unwrap() {
            let p_idx = ids
                .iter()
                .position(|m| m == publisher.as_str().unwrap())
                .unwrap();
            let offers: Vec<_> = clients.iter().map(|h| offer(*h)).collect();
            let prov = ok(
                clients[p_idx],
                json!({
                    "op":"provision_inventory",
                    "plan":plan["plan"],
                    "offers":offers,
                    "producer":producer,
                    "tickets":4
                }),
            );
            for item in prov["deliveries"].as_array().unwrap() {
                let r_idx = ids
                    .iter()
                    .position(|m| m == item["recipient"].as_str().unwrap())
                    .unwrap();
                ok(
                    clients[r_idx],
                    json!({"op":"accept_inventory","requests":[item["request"]]}),
                );
            }
            for h in clients {
                ok(h, json!({"op":"poll"}));
            }
        }
    }
    ok(a, json!({"op":"change_members","members":ids,"policy":{"kind":"none"}}));
    ok(b, json!({"op":"sync"}));

    let s1 = ok(a, json!({"op":"send","sequence":1,"bytes":hex::encode(b"secret-1")}));
    let id1 = s1["operation"]["message_id"].as_str().unwrap().to_string();
    let s2 = ok(a, json!({"op":"send","sequence":2,"bytes":hex::encode(b"secret-2")}));
    let id2 = s2["operation"]["message_id"].as_str().unwrap().to_string();
    ok(b, json!({"op":"poll"}));

    let page = ok(b, json!({"op":"messages","after":0,"limit":16}));
    assert_eq!(page["messages"].as_array().unwrap().len(), 2);
    let cursor1 = page["after"].as_i64().unwrap();

    // Purge single message via FFI
    assert_eq!(ok(b, json!({"op":"purge_message","id":id1,"historical":false}))["purged"], true);
    assert_eq!(ok(b, json!({"op":"purge_message","id":id1,"historical":false}))["purged"], false);
    assert!(ok(b, json!({"op":"live_message","id":id1}))["message"].is_null());
    assert!(!ok(b, json!({"op":"live_message","id":id2}))["message"].is_null());

    // Purge remaining through cursor1
    assert_eq!(ok(b, json!({"op":"purge_messages_through","through":cursor1}))["purged"], 1);
    assert!(ok(b, json!({"op":"messages","after":0,"limit":16}))["messages"].as_array().unwrap().is_empty());

    // Send a third message -> must arrive with cursor > cursor1!
    let s3 = ok(a, json!({"op":"send","sequence":3,"bytes":hex::encode(b"after-purge-3")}));
    let id3 = s3["operation"]["message_id"].as_str().unwrap().to_string();
    ok(b, json!({"op":"poll"}));
    let page2 = ok(b, json!({"op":"messages","after":cursor1,"limit":16}));
    let msgs2 = page2["messages"].as_array().unwrap();
    assert_eq!(msgs2.len(), 1);
    assert_eq!(msgs2[0]["id"], id3);
    assert!(page2["after"].as_i64().unwrap() > cursor1);

    close(b);
    close(a);
}

#[test]
fn ffi_tick_only_goes_forward() {
    let _serial = SERIAL.lock().unwrap();
    let f = Fixture::new();
    let a = f.opened(f.create(0, json!({"kind":"group"})));
    ok(a, json!({"op":"tick","seconds":100}));
    ok(a, json!({"op":"tick","seconds":100}));
    assert_ne!(call(a, json!({"op":"tick","seconds":99})).0, 0);
    ok(a, json!({"op":"tick","seconds":2_000}));
    close(a);
}

#[test]
fn extensionless_database_paths_do_not_self_lock_against_lease() {
    let _serial = SERIAL.lock().unwrap();
    let f = Fixture::new();
    let mut spec = f.create(0, json!({"kind":"group"}));
    spec["path"] = json!(f.path.join("endpoint_no_ext"));
    let (h, status, result) = f.open(spec);
    assert_eq!(status, 0, "extensionless endpoint path must not self-lock: {result}");
    close(h);

    let policy = Arc::new(OwnerControl::default());
    let owner_spec = json!({
        "version": 1,
        "path": f.path.join("owner_no_ext"),
        "namespace": "owner-no-ext",
        "mode": {"kind": "create"},
        "approval_mode": "journal"
    });
    let (oh, ostatus, oresult) = open_owner_spec(&f, &policy, owner_spec);
    assert_eq!(ostatus, 0, "extensionless owner path must not self-lock: {oresult}");
    close(oh);
}

#[test]
fn ffi_past_eras_can_be_listed_and_forgotten() {
    let _serial = SERIAL.lock().unwrap();
    let f = Fixture::new();
    let a = f.opened(f.create(0, json!({"kind":"group"})));
    let b = f.opened(f.create(1, json!({"kind":"group"})));
    let clients = [a, b];
    let ids: Vec<String> = clients.iter().map(|h| member(*h)).collect();
    let plan = ok(a, json!({"op":"plan_inventory","members":ids}));
    for producer in &ids {
        for publisher in plan["publishers"].as_array().unwrap() {
            let p_idx = ids
                .iter()
                .position(|m| m == publisher.as_str().unwrap())
                .unwrap();
            let offers: Vec<_> = clients.iter().map(|h| offer(*h)).collect();
            let prov = ok(
                clients[p_idx],
                json!({
                    "op":"provision_inventory",
                    "plan":plan["plan"],
                    "offers":offers,
                    "producer":producer,
                    "tickets":4
                }),
            );
            for item in prov["deliveries"].as_array().unwrap() {
                let r_idx = ids
                    .iter()
                    .position(|m| m == item["recipient"].as_str().unwrap())
                    .unwrap();
                ok(
                    clients[r_idx],
                    json!({"op":"accept_inventory","requests":[item["request"]]}),
                );
            }
            for h in clients {
                ok(h, json!({"op":"poll"}));
            }
        }
    }
    let retained = || ok(a, json!({"op":"retained_eras"}))["eras"].clone();
    for _ in 0..3 {
        ok(
            a,
            json!({"op":"change_members","members":ids,"policy":{"kind":"none"}}),
        );
        ok(b, json!({"op":"sync"}));
    }
    assert_eq!(ok(a, json!({"op":"retained_eras"}))["limit"], 8);
    let before = retained();
    let eras = before.as_array().unwrap();
    assert!(eras.len() >= 2, "{before}");
    assert!(eras
        .windows(2)
        .all(|w| w[0]["sequence"].as_u64() < w[1]["sequence"].as_u64()));

    let oldest = eras[0]["id"].clone();
    ok(a, json!({"op":"forget_era","era":oldest}));
    assert_eq!(retained().as_array().unwrap(), &eras[1..]);
    assert_ne!(call(a, json!({"op":"forget_era","era":oldest})).0, 0);

    // The current era is untouched.
    let sent = ok(
        a,
        json!({"op":"send","sequence":1,"bytes":hex::encode(b"after forgetting")}),
    );
    ok(b, json!({"op":"poll"}));
    let page = ok(b, json!({"op":"messages","after":0,"limit":16}));
    assert_eq!(page["messages"][0]["id"], sent["operation"]["message_id"]);
    close(b);
    close(a);
}
