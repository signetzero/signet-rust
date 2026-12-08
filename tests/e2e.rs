//! The SDK against a running server (scripts/sdk_e2e_server.py), through its built-in ureq
//! transport: the sandbox test keys, then a live license through update, download and
//! revocation. Skipped unless SIGNET_E2E names that server's data folder.
#![cfg(feature = "ureq")]

use serde_json::Value;
use signet_license::*;

const BASE: &str = "http://127.0.0.1:5191/t/demo";

fn get(url: &str) -> Vec<u8> {
    ureq::get(url)
        .call()
        .unwrap()
        .body_mut()
        .read_to_vec()
        .unwrap()
}

fn refused(r: Result<Claims, LicenseError>, status: u16, words: &str) -> bool {
    matches!(r, Err(e) if e.status == Some(status) && e.detail.contains(words))
}

#[test]
fn against_a_running_server() {
    let Ok(dir) = std::env::var("SIGNET_E2E") else {
        eprintln!("skipped: set SIGNET_E2E to the data folder of scripts/sdk_e2e_server.py");
        return;
    };
    let ids: Value =
        serde_json::from_str(&std::fs::read_to_string(format!("{dir}/ids.json")).unwrap()).unwrap();
    let keys: Value = serde_json::from_slice(&get(&format!("{BASE}/kit/keys.json"))).unwrap();
    let (sandbox_key, live_key) = (
        keys["sandbox"]["hex"].as_str().unwrap(),
        keys["live"]["hex"].as_str().unwrap(),
    );
    let machine = Instance::machine(format!("{dir}/rust-client/install-id"))
        .unwrap()
        .with_label("Test laptop");
    let sandbox = format!("{BASE}/sandbox");
    let client = |url: &str, key: &str, instance: Instance, storage: MemoryStorage| {
        LicenseClient::new(url, "cli-tool", key, instance, storage).unwrap()
    };
    let mem = |key: &str| {
        MemoryStorage::new(Some(Stored {
            key: key.into(),
            token: "x".into(),
            checked_at: 0,
            tried_at: 0,
        }))
    };

    // sandbox
    let sb = client(
        &sandbox,
        sandbox_key,
        machine.clone(),
        MemoryStorage::default(),
    );
    let claims = sb.activate("TEST-VALID", None).unwrap();
    let mut ents = claims.entitlements.clone();
    ents.sort();
    assert!(claims.plan == "pro" && ents == ["export", "pro"] && claims.instance == machine.id());
    assert!(sb.status().state == State::Active && sb.has_entitlement("export"));
    assert_eq!(sb.revalidate(), Recheck::Replace);
    let sandbox_token = sb.storage().get().unwrap().token;
    sb.deactivate().unwrap();
    assert_eq!(sb.status().state, State::Unlicensed);
    assert!(sb.activate("TEST-LIFETIME", None).unwrap().exp.is_none());
    assert!(refused(sb.activate("TEST-SEATS-FULL", None), 409, "3 of 3"));
    assert!(refused(sb.activate("TEST-EXPIRED", None), 403, "expired"));
    assert!(refused(
        sb.activate("TEST-SERVER-DOWN", None),
        503,
        "having trouble"
    ));
    assert!(refused(
        sb.activate("NOPE", None),
        404,
        "Unknown license key"
    ));
    let revoked = client(&sandbox, sandbox_key, machine.clone(), mem("TEST-REVOKED"));
    assert!(revoked.revalidate() == Recheck::Drop && revoked.status().state == State::Unlicensed);
    let down = client(
        &sandbox,
        sandbox_key,
        machine.clone(),
        mem("TEST-SERVER-DOWN"),
    );
    assert!(
        down.revalidate() == Recheck::Keep
            && down.storage().get().unwrap().key == "TEST-SERVER-DOWN"
    );
    assert_ne!(sandbox_key, live_key);

    // live
    let file = format!("{dir}/rust-client/license.json");
    let live = LicenseClient::new(
        BASE,
        "cli-tool",
        live_key,
        machine.clone(),
        FileStorage::new(&file),
    )
    .unwrap();
    assert!(
        live.activate("DEMO-SDK-0001", None).unwrap().plan == "pro"
            && live.status().state == State::Active
    );
    let sneaky = MemoryStorage::new(Some(Stored {
        key: "K".into(),
        token: sandbox_token,
        checked_at: 0,
        tried_at: 0,
    }));
    assert_eq!(
        client(BASE, live_key, machine.clone(), sneaky)
            .status()
            .reason,
        Some(Reason::Signature),
        "a sandbox token never unlocks live"
    );
    let on_disk: Value = serde_json::from_str(&std::fs::read_to_string(&file).unwrap()).unwrap();
    assert_eq!(on_disk["key"], "DEMO-SDK-0001");
    assert_eq!(live.revalidate(), Recheck::Replace);
    assert_eq!(live.revalidate_if_due(5), Recheck::NotDue);

    let u = live
        .check_for_update("1.0.0", "stable", None)
        .unwrap()
        .unwrap();
    assert!(u.latest == "1.2.0" && u.download_url.starts_with(&format!("{BASE}/v1/download/")));
    assert_eq!(get(&u.download_url), b"zip bytes 1.2.0");
    let w = live
        .check_for_update("1.0.0", "stable", Some("windows-x86_64"))
        .unwrap()
        .unwrap();
    assert_eq!(w.signature.as_deref(), Some("sig-abc"));
    assert_eq!(get(&w.download_url), b"msi bytes 1.2.0");
    assert!(live
        .check_for_update("1.2.0", "stable", None)
        .unwrap()
        .is_none());

    let seat = |c: char| {
        client(
            BASE,
            live_key,
            Instance::new("machine", &c.to_string().repeat(64)).unwrap(),
            MemoryStorage::default(),
        )
    };
    let (other, third) = (seat('a'), seat('b'));
    other.activate("DEMO-SDK-0001", None).unwrap();
    assert!(
        refused(third.activate("DEMO-SDK-0001", None), 409, ""),
        "the plan's 2 seats are enforced"
    );
    other.deactivate().unwrap();
    assert_eq!(
        third.activate("DEMO-SDK-0001", None).unwrap().plan,
        "pro",
        "freeing a seat lets another machine in"
    );

    let revoke = ureq::post(&format!(
        "http://127.0.0.1:5191/admin/api/licenses/{}/revoke",
        ids["license_id"]
    ))
    .header(
        "Authorization",
        &format!("Bearer {}", ids["console_token"].as_str().unwrap()),
    )
    .send_empty()
    .unwrap();
    assert_eq!(revoke.status(), 200);
    assert!(live.revalidate() == Recheck::Drop && live.status().state == State::Unlicensed);
    assert!(!std::path::Path::new(&file).exists());
    assert!(refused(
        live.activate("DEMO-SDK-0001", None),
        403,
        "revoked"
    ));
}
