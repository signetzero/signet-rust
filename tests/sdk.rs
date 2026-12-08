//! Every case in the kit's test vectors (testdata/test-vectors.json), as the spec requires
//! of any client, then tokens signed here for the edges, then the client against a
//! scripted server.

use std::cmp::Ordering;
use std::collections::HashMap;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use ed25519_dalek::{Signer, SigningKey};
use serde_json::{json, Value};
use signet_license::*;

const BASE: &str = "https://api.example.com/t/acme";

fn v() -> &'static Value {
    static V: OnceLock<Value> = OnceLock::new();
    V.get_or_init(|| {
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/testdata/test-vectors.json"
        );
        serde_json::from_str(&std::fs::read_to_string(path).expect("the kit's test vectors"))
            .unwrap()
    })
}

fn key_hex() -> &'static str {
    v()["public_key"]["hex"].as_str().unwrap()
}

fn product() -> &'static str {
    v()["expect"]["product"].as_str().unwrap()
}

fn instance() -> &'static str {
    v()["expect"]["instance"].as_str().unwrap()
}

fn token(name: &str) -> &'static str {
    let case = v()["tokens"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["name"] == name)
        .unwrap();
    case["token"].as_str().unwrap()
}

fn kit_verify(t: &str) -> Result<Verified, Reason> {
    verify_token(
        t,
        &PublicKey::from_hex(key_hex()).unwrap(),
        product(),
        instance(),
    )
}

fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64
}

// --- the kit's vectors ------------------------------------------------------------------

#[test]
fn token_vectors() {
    for c in v()["tokens"].as_array().unwrap() {
        let name = c["name"].as_str().unwrap();
        let r = kit_verify(c["token"].as_str().unwrap());
        assert_eq!(r.is_ok(), c["valid"].as_bool().unwrap(), "{name}");
        if let Err(reason) = r {
            assert_eq!(reason.as_str(), c["error"].as_str().unwrap(), "{name}");
        }
    }
    assert!(kit_verify(token("in-grace")).unwrap().in_grace);
    let valid = kit_verify(token("valid")).unwrap();
    assert!(!valid.in_grace);
    assert_eq!(valid.claims.entitlements, ["pro"]);
    assert_eq!(valid.claims.product, product());
    assert!(kit_verify(token("lifetime")).unwrap().claims.exp.is_none());
}

#[test]
fn validate_vectors() {
    for c in v()["validate_responses"].as_array().unwrap() {
        let status = c["status_code"].as_u64().map(|s| s as u16);
        let action = decide_validate(status, &c["body"], kit_verify);
        assert_eq!(
            format!("{action:?}").to_lowercase(),
            c["action"].as_str().unwrap(),
            "{}",
            c["name"]
        );
    }
}

// --- tokens signed here, for the edges ---------------------------------------------------

fn b64(bytes: &[u8]) -> String {
    const A: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::new();
    for chunk in bytes.chunks(3) {
        let n = chunk
            .iter()
            .enumerate()
            .fold(0u32, |n, (i, b)| n | u32::from(*b) << (16 - 8 * i));
        for i in 0..=chunk.len() {
            out.push(char::from(A[(n >> (18 - 6 * i) & 63) as usize]));
        }
    }
    out
}

fn signer() -> SigningKey {
    SigningKey::from_bytes(&[7u8; 32])
}

fn own_key() -> PublicKey {
    let raw = signer().verifying_key().to_bytes();
    PublicKey::from_hex(&raw.iter().map(|b| format!("{b:02x}")).collect::<String>()).unwrap()
}

fn sign(header: &str, claims: Value) -> String {
    let signed = format!(
        "{}.{}",
        b64(header.as_bytes()),
        b64(claims.to_string().as_bytes())
    );
    let sig = signer().sign(signed.as_bytes());
    format!("{signed}.{}", b64(&sig.to_bytes()))
}

fn own(claims: Value) -> Result<Verified, Reason> {
    let t = sign(r#"{"alg":"EdDSA","kid":"t","typ":"JWT"}"#, claims);
    verify_token(&t, &own_key(), "p", "m")
}

#[test]
fn own_tokens() {
    let t = now();
    let base = |extra: Value| {
        let mut c = json!({"key": "K", "product": "p", "instance": "m", "plan": "pro",
                           "entitlements": ["pro", "export"], "iat": t});
        c.as_object_mut()
            .unwrap()
            .extend(extra.as_object().unwrap().clone());
        c
    };
    let grace = own(base(json!({"expires_at": t - 10, "exp": t + 1000}))).unwrap();
    assert!(grace.in_grace);
    assert_eq!(grace.claims.expires_at, Some(t - 10));
    assert_eq!(grace.claims.entitlements, ["pro", "export"]);
    assert_eq!(grace.claims.plan, "pro");
    let lifetime = own(base(json!({"expires_at": null}))).unwrap();
    assert!(
        !lifetime.in_grace && lifetime.claims.exp.is_none() && lifetime.claims.expires_at.is_none()
    );
    assert_eq!(own(base(json!({"exp": t - 1}))), Err(Reason::Expired));
    assert_eq!(
        own(base(json!({"exp": (t - 1) as f64 + 0.5}))),
        Err(Reason::Expired)
    );
    assert_eq!(own(base(json!({"product": "other"}))), Err(Reason::Product));
    assert_eq!(
        own(base(json!({"instance": "other"}))),
        Err(Reason::Instance)
    );
    // The signature is checked before the claims are read.
    let wrong_key = sign(r#"{"alg":"EdDSA"}"#, base(json!({})));
    assert_eq!(kit_verify(&wrong_key), Err(Reason::Signature));
    // A header that isn't JSON, a part that isn't base64url, four parts.
    assert_eq!(
        verify_token("e30.e30", &own_key(), "p", "m"),
        Err(Reason::Malformed)
    );
    assert_eq!(
        verify_token("bm90IGpzb24.e30.AA", &own_key(), "p", "m"),
        Err(Reason::Malformed)
    );
    assert_eq!(
        verify_token("a.b.c.d", &own_key(), "p", "m"),
        Err(Reason::Malformed)
    );
    let good = sign(r#"{"alg":"EdDSA"}"#, base(json!({})));
    assert_eq!(
        verify_token(&format!("{good}="), &own_key(), "p", "m"),
        Err(Reason::Signature)
    );
    assert_eq!(own(json!(["not", "an", "object"])), Err(Reason::Malformed));
}

#[test]
fn altered_signature_is_refused() {
    let t = sign(
        r#"{"alg":"EdDSA"}"#,
        json!({"product": "p", "instance": "m"}),
    );
    let (signed, sig) = t.rsplit_once('.').unwrap();
    assert!(verify_token(&t, &own_key(), "p", "m").is_ok());
    let mut raw = signer().sign(signed.as_bytes()).to_bytes();
    // S + L satisfies the same equation: malleable, so it must be refused.
    const L: [u8; 32] = [
        0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde,
        0x14, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x10,
    ];
    let mut carry = 0u16;
    for i in 0..32 {
        let s = u16::from(raw[32 + i]) + u16::from(L[i]) + carry;
        raw[32 + i] = s as u8;
        carry = s >> 8;
    }
    assert_eq!(carry, 0);
    assert_ne!(b64(&raw), sig);
    let malleable = format!("{signed}.{}", b64(&raw));
    assert_eq!(
        verify_token(&malleable, &own_key(), "p", "m"),
        Err(Reason::Signature)
    );
}

// --- the client against a scripted server ------------------------------------------------

#[derive(Debug, Clone)]
struct Call {
    method: String,
    url: String,
    body: Option<Value>,
    headers: Vec<(String, String)>,
}

type Answer = Option<(u16, String)>; // None: a network error

fn json_answer(status: u16, body: Value) -> Answer {
    Some((status, body.to_string()))
}

fn client(
    routes: Vec<(&str, Answer)>,
    stored: Option<Stored>,
) -> (LicenseClient, Arc<Mutex<Vec<Call>>>) {
    client_for(
        Instance::new("machine", instance()).unwrap(),
        routes,
        stored,
    )
}

fn client_for(
    inst: Instance,
    routes: Vec<(&str, Answer)>,
    stored: Option<Stored>,
) -> (LicenseClient, Arc<Mutex<Vec<Call>>>) {
    let routes: HashMap<String, Answer> = routes
        .into_iter()
        .map(|(p, a)| (p.to_string(), a))
        .collect();
    let calls = Arc::new(Mutex::new(Vec::new()));
    let log = Arc::clone(&calls);
    let http = move |method: &str,
                     url: &str,
                     body: Option<&str>,
                     headers: &[(&str, &str)],
                     _timeout: Duration|
          -> Answer {
        log.lock().unwrap().push(Call {
            method: method.into(),
            url: url.into(),
            body: body.map(|b| serde_json::from_str(b).unwrap()),
            headers: headers
                .iter()
                .map(|(n, v)| (n.to_string(), v.to_string()))
                .collect(),
        });
        let path = url.strip_prefix(BASE).unwrap().split('?').next().unwrap();
        routes
            .get(path)
            .cloned()
            .unwrap_or(json_answer(404, json!({"detail": "Not Found"})))
    };
    let c = LicenseClient::with_http(
        "https://api.example.com/t/acme/",
        product(),
        key_hex(),
        inst,
        MemoryStorage::new(stored),
        http,
    )
    .unwrap();
    (c, calls)
}

fn stored(name: &str, checked_at: i64, tried_at: i64) -> Option<Stored> {
    Some(Stored {
        key: "K".into(),
        token: token(name).into(),
        checked_at,
        tried_at,
    })
}

#[test]
fn activate_and_status() {
    let ok = json_answer(200, json!({"status": "ok", "token": token("valid")}));
    let (c, calls) = client(vec![("/v1/activate", ok.clone())], None);
    assert_eq!(c.activate(" TEST-VALID ", None).unwrap().product, product());
    let call = calls.lock().unwrap()[0].clone();
    assert_eq!(
        (call.method.as_str(), call.url.as_str()),
        ("POST", "https://api.example.com/t/acme/v1/activate")
    );
    let body = call.body.unwrap();
    assert_eq!(body["license_key"], "TEST-VALID");
    assert_eq!(
        body["instance"],
        json!({"type": "machine", "id": instance()})
    );
    assert!(body.get("email").is_none());
    assert_eq!(c.storage().get().unwrap().key, "TEST-VALID");
    assert_eq!(c.status().state, State::Active);
    assert!(c.has_entitlement("pro") && !c.has_entitlement("agency"));

    let (c, calls) = client(vec![("/v1/activate", ok)], None);
    c.activate("K", Some("buyer@example.com")).unwrap();
    assert_eq!(
        calls.lock().unwrap()[0].body.as_ref().unwrap()["email"],
        "buyer@example.com"
    );

    let full = json!({"detail": "Activation limit reached (3 of 3 seats in use)"});
    let (c, _) = client(vec![("/v1/activate", json_answer(409, full))], None);
    let e = c.activate("TEST-SEATS-FULL", None).unwrap_err();
    assert!(e.status == Some(409) && e.detail.contains("3 of 3"));
    assert!(c.storage().get().is_none());

    let tampered = json_answer(
        200,
        json!({"status": "ok", "token": token("tampered-signature")}),
    );
    let (c, _) = client(vec![("/v1/activate", tampered)], None);
    assert_eq!(
        c.activate("TEST-VALID", None).unwrap_err().status,
        Some(200)
    );
    assert!(c.storage().get().is_none());
    let (c, _) = client(vec![("/v1/activate", None)], None);
    assert_eq!(c.activate("K", None).unwrap_err().status, None);
    let (c, _) = client(
        vec![("/v1/activate", json_answer(500, json!({"detail": "boom"})))],
        None,
    );
    let e = c.activate("K", None).unwrap_err();
    assert!(e.status == Some(500) && e.detail.contains("having trouble"));
    let (c, _) = client(
        vec![("/v1/activate", Some((429, "slow down".into())))],
        None,
    );
    assert!(c
        .activate("K", None)
        .unwrap_err()
        .detail
        .contains("Wait a minute"));

    let state = |name: &str| client(vec![], stored(name, 0, 0)).0.status();
    assert_eq!(state("in-grace").state, State::Grace);
    assert_eq!(state("expired").state, State::Expired);
    let wrong = state("wrong-instance");
    assert_eq!(
        (wrong.state, wrong.reason, wrong.claims),
        (State::Unlicensed, Some(Reason::Instance), None)
    );
    assert_eq!(client(vec![], None).0.status().state, State::Unlicensed);
    assert!(!client(vec![], stored("expired", 0, 0))
        .0
        .has_entitlement("pro"));

    let site = Instance::domain("shop.example.com")
        .unwrap()
        .with_label("Main store");
    let (c, calls) = client_for(site, vec![], None);
    let _ = c.activate("K", None);
    assert_eq!(
        calls.lock().unwrap()[0].body.as_ref().unwrap()["instance"],
        json!({"type": "domain", "id": "shop.example.com", "label": "Main store"})
    );
}

#[test]
fn revalidate() {
    let lifetime = json_answer(200, json!({"status": "ok", "token": token("lifetime")}));
    let (c, calls) = client(vec![("/v1/validate", lifetime)], stored("valid", 0, 0));
    assert_eq!(c.revalidate(), Recheck::Replace);
    let s = c.storage().get().unwrap();
    assert!(s.token == token("lifetime") && s.checked_at > 0 && s.key == "K");
    assert_eq!(
        calls.lock().unwrap()[0].body.as_ref().unwrap()["license_key"],
        "K"
    );

    let untrusted = [
        json_answer(503, json!({"detail": "down"})),
        Some((200, "<html>hotel wifi</html>".into())),
        None,
        json_answer(200, json!({"status": "ok", "token": token("wrong-key")})),
        json_answer(404, json!({"detail": "Not Found"})),
    ];
    for answer in untrusted {
        let (c, _) = client(
            vec![("/v1/validate", answer.clone())],
            stored("valid", 0, 0),
        );
        assert_eq!(c.revalidate(), Recheck::Keep, "{answer:?}");
        let s = c.storage().get().unwrap();
        assert!(
            s.token == token("valid") && s.checked_at == 0 && s.tried_at > 0,
            "{answer:?}"
        );
    }
    for verdict in [
        json_answer(200, json!({"status": "revoked"})),
        json_answer(404, json!({"detail": "Instance not activated"})),
    ] {
        let (c, _) = client(vec![("/v1/validate", verdict)], stored("valid", 0, 0));
        assert_eq!(c.revalidate(), Recheck::Drop);
        assert!(c.storage().get().is_none());
    }

    let t = now();
    let due = |checked: i64, tried: i64| {
        client(
            vec![("/v1/validate", json_answer(503, json!({})))],
            stored("valid", checked, tried),
        )
        .0
        .revalidate_if_due(5)
    };
    assert_eq!(due(t - 3600, 0), Recheck::NotDue);
    assert_eq!(due(t - 6 * 86400, t - 60), Recheck::NotDue); // a failed try waits 6 hours
    assert_eq!(due(t - 6 * 86400, t - 7 * 3600), Recheck::Keep);
    assert_eq!(
        client(vec![], None).0.revalidate_if_due(5),
        Recheck::NoLicense
    );
    assert_eq!(client(vec![], None).0.revalidate(), Recheck::NoLicense);
}

#[test]
fn deactivate() {
    let gone = json_answer(404, json!({"detail": "Instance not activated"}));
    let (c, _) = client(vec![("/v1/deactivate", gone)], stored("valid", 0, 0));
    c.deactivate().unwrap();
    assert!(c.storage().get().is_none());
    let (c, _) = client(
        vec![("/v1/deactivate", json_answer(200, json!({"status": "ok"})))],
        stored("valid", 0, 0),
    );
    c.deactivate().unwrap();
    assert!(c.storage().get().is_none());
    let (c, _) = client(vec![("/v1/deactivate", None)], stored("valid", 0, 0));
    assert!(c.deactivate().is_err() && c.storage().get().is_some());
    let (c, calls) = client(vec![], None);
    c.deactivate().unwrap();
    assert!(calls.lock().unwrap().is_empty());
}

#[test]
fn updates() {
    let answer = json!({"latest": "1.10.0", "changelog": null, "download_url": "/v1/download/3?lic=1&exp=9&sig=x"});
    let (c, calls) = client(
        vec![("/v1/update", json_answer(200, answer.clone()))],
        stored("valid", 0, 0),
    );
    let u = c
        .check_for_update("1.9.2", "stable", None)
        .unwrap()
        .unwrap();
    assert_eq!(
        u.download_url,
        "https://api.example.com/t/acme/v1/download/3?lic=1&exp=9&sig=x"
    );
    assert_eq!(u.raw["download_url"], u.download_url.as_str());
    assert_eq!(
        (u.latest.as_str(), u.changelog, u.signature),
        ("1.10.0", None, None)
    );
    let url = calls.lock().unwrap()[0].url.clone();
    assert!(
        !url.contains("license_key") && url.contains("version=1.9.2") && !url.contains("target=")
    );
    // The key travels in a header, never in the URL (query strings reach logs).
    assert_eq!(
        calls.lock().unwrap()[0].headers,
        vec![("X-License-Key".to_string(), "K".to_string())]
    );
    assert_eq!(c.check_for_update("1.10.0", "stable", None).unwrap(), None); // up to date
    assert_eq!(
        c.check_for_update("1.11.0-beta", "stable", None).unwrap(),
        None
    );

    let none = json_answer(404, json!({"detail": "No releases"}));
    assert_eq!(
        client(vec![("/v1/update", none)], stored("valid", 0, 0))
            .0
            .check_for_update("1.0.0", "stable", None),
        Ok(None)
    );
    let refused = json_answer(403, json!({"detail": "License expired"}));
    let (c, _) = client(vec![("/v1/update", refused)], stored("valid", 0, 0));
    assert_eq!(
        c.check_for_update("1.0.0", "stable", None)
            .unwrap_err()
            .detail,
        "License expired"
    );

    let mut signed = answer.clone();
    signed["signature"] = json!("sig-win");
    let (c, calls) = client(
        vec![("/v1/update", json_answer(200, signed))],
        stored("valid", 0, 0),
    );
    let u = c
        .check_for_update("1.0.0", "stable", Some("windows-x86_64"))
        .unwrap()
        .unwrap();
    assert_eq!(u.signature.as_deref(), Some("sig-win"));
    assert!(calls.lock().unwrap()[0]
        .url
        .contains("&target=windows-x86_64"));

    let mut absolute = answer;
    absolute["download_url"] = json!("HTTPS://cdn.example.com/f.zip");
    let (c, _) = client(
        vec![("/v1/update", json_answer(200, absolute))],
        stored("valid", 0, 0),
    );
    assert_eq!(
        c.check_for_update("1.0.0", "stable", None)
            .unwrap()
            .unwrap()
            .download_url,
        "HTTPS://cdn.example.com/f.zip"
    );

    let odd = Some(Stored {
        key: "A B&C=D".into(),
        token: "x".into(),
        checked_at: 0,
        tried_at: 0,
    });
    let (c, calls) = client(vec![], odd);
    let _ = c.check_for_update("1.0.0", "stable", None);
    let call = calls.lock().unwrap()[0].clone();
    assert!(!call.url.contains("license_key") && !call.url.contains("A%20B"));
    assert_eq!(call.headers[0].1, "A B&C=D");
    assert_eq!(
        client(vec![], None)
            .0
            .check_for_update("1.0.0", "stable", None),
        Ok(None)
    );
}

#[test]
fn versions() {
    assert_eq!(compare_versions("1.10.0", "1.9.2"), Ordering::Greater);
    assert_eq!(compare_versions("1.2", "1.2.0"), Ordering::Equal);
    assert_eq!(compare_versions("v2.0.0", "2.0.0+build.7"), Ordering::Equal);
    assert_eq!(compare_versions("2.0.0-beta", "2.0.0"), Ordering::Less);
    assert_eq!(
        compare_versions("2.0.0-alpha", "2.0.0-beta"),
        Ordering::Less
    );
    assert_eq!(
        compare_versions("2.0.0-rc.2", "2.0.0-rc.10"),
        Ordering::Less
    );
    assert_eq!(compare_versions("2.0.0", "1.99"), Ordering::Greater);
    assert_eq!(compare_versions(" 1.0.1 ", "1.0.0"), Ordering::Greater);
}

// --- setup ------------------------------------------------------------------------------

#[test]
fn setup() {
    let make = |url: &str, key: &str| {
        let http =
            |_: &str, _: &str, _: Option<&str>, _: &[(&str, &str)], _: Duration| -> Answer { None };
        LicenseClient::with_http(
            url,
            "p",
            key,
            Instance::new("machine", "m").unwrap(),
            MemoryStorage::default(),
            http,
        )
        .map(|_| ())
    };
    let k = key_hex();
    assert!(make("http://api.example.com/t/acme", k).is_err()); // plain http only for localhost
    assert!(make("http://localhost.example.com", k).is_err());
    assert!(make("http://localhost@example.com", k).is_err());
    assert!(make("https://", k).is_err());
    assert!(make("ftp://api.example.com", k).is_err());
    assert!(make("api.example.com", k).is_err());
    assert!(make("http://127.0.0.1:5180/t/demo/sandbox", k).is_ok());
    assert!(make("http://localhost:5180", k).is_ok());
    assert!(make("http://[::1]:5180", k).is_ok());
    assert!(make("HTTPS://api.example.com/t/acme", k).is_ok());
    assert!(make("https://api.example.com", "abc123").is_err()); // a malformed key fails at setup
    assert!(make("https://api.example.com", &"g".repeat(64)).is_err());

    assert_eq!(
        Instance::domain("  HTTPS://www.Shop.Example.com:8443/store?x=1 ")
            .unwrap()
            .id(),
        "shop.example.com"
    );
    assert_eq!(Instance::new("machine", "  abc  ").unwrap().id(), "abc");
    assert!(Instance::new("server", "x").is_err() && Instance::new("machine", "  ").is_err());
    assert!(Instance::domain("https://").is_err());

    fn shared<T: Send + Sync>() {}
    shared::<LicenseClient>(); // fits in an Arc in a Tauri or web app's state
}

#[test]
fn files() {
    let dir = std::env::temp_dir().join(format!("signet-rust-{}-{}", std::process::id(), now()));
    let m1 = Instance::machine(dir.join("install-id")).unwrap();
    assert!(m1.id().len() == 64 && m1.id().bytes().all(|b| b"0123456789abcdef".contains(&b)));
    assert_eq!(Instance::machine(dir.join("install-id")).unwrap(), m1); // the same on the next run
    let fs = FileStorage::new(dir.join("data").join("license.json"));
    assert!(fs.get().is_none());
    let s = Stored {
        key: "K".into(),
        token: "T".into(),
        checked_at: 1,
        tried_at: 2,
    };
    fs.set(&s).unwrap();
    assert_eq!(fs.get(), Some(s.clone()));
    let names: Vec<_> = std::fs::read_dir(dir.join("data"))
        .unwrap()
        .map(|e| e.unwrap().file_name())
        .collect();
    assert_eq!(names, ["license.json"]); // no temp files left
    fs.set(&Stored {
        key: "K2".into(),
        ..s
    })
    .unwrap(); // replaces the file
    assert_eq!(fs.get().unwrap().key, "K2");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(dir.join("data").join("license.json"))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600);
    }
    // The Python SDK's file reads the same.
    std::fs::write(
        dir.join("data").join("license.json"),
        r#"{"key":"K","token":"T","checked_at":1,"tried_at":2}"#,
    )
    .unwrap();
    assert_eq!(fs.get().unwrap().tried_at, 2);
    std::fs::write(dir.join("data").join("license.json"), "{not json").unwrap();
    assert!(fs.get().is_none()); // a damaged file reads as no license
    fs.clear().unwrap();
    fs.clear().unwrap(); // twice is fine
    assert!(fs.get().is_none());
    std::fs::remove_dir_all(&dir).unwrap();
}
