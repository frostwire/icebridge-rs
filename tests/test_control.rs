//! The control API: every endpoint, its refusals, the token rules, the queue limits and the HTTP
//! layer, against a scripted backend and against a real node.

use icebridge::b64::{decode_url, encode_url};
use icebridge::control::http::{ControlServer, Timeouts, MAX_CONNECTIONS};
use icebridge::control::queue::{InboundQueue, MAX_CONSUMERS, MAX_MESSAGES, MAX_PAYLOAD_BYTES};
use icebridge::control::runtime_backend::{QueueApp, RuntimeBackend};
use icebridge::control::tokens::{Tokens, MAX_TOKENS, MAX_TOKEN_LENGTH};
use icebridge::control::{Api, Backend, BackendStatus, MAX_BODY_BYTES};
use icebridge::identity::Identity;
use icebridge::json::{parse, Value};
use icebridge::node::{Config, ProbeState};
use icebridge::registry::{PeerRecord, Role};
use icebridge::runtime::spawn;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// A backend that records what it is asked.
#[derive(Default)]
struct Script {
    registered: Mutex<Vec<PeerRecord>>,
    sent: Mutex<Vec<([u8; 32], Vec<u8>)>>,
    accept: AtomicBool,
    probe_state: Mutex<Option<ProbeState>>,
}

/// The backend handed to the API; the tests keep their own handle on the script.
struct Shared(Arc<Script>);

impl Backend for Shared {
    fn register(&self, record: PeerRecord) -> bool {
        self.0.registered.lock().unwrap().push(record);
        self.0.accept.load(Ordering::Relaxed)
    }
    fn lookup(&self, public: [u8; 32]) -> Option<PeerRecord> {
        self.0
            .registered
            .lock()
            .unwrap()
            .iter()
            .find(|r| r.public == public)
            .cloned()
    }
    fn peers(&self, count: usize, forwarders_only: bool) -> Vec<PeerRecord> {
        self.0
            .registered
            .lock()
            .unwrap()
            .iter()
            .filter(|r| !forwarders_only || r.role != Role::Client)
            .take(count)
            .cloned()
            .collect()
    }
    fn probe(&self, _: SocketAddr, cancel: bool) -> ProbeState {
        if cancel {
            return ProbeState::None;
        }
        self.0
            .probe_state
            .lock()
            .unwrap()
            .unwrap_or(ProbeState::Pending)
    }
    fn send(&self, target: [u8; 32], wire: Vec<u8>) -> bool {
        self.0.sent.lock().unwrap().push((target, wire));
        self.0.accept.load(Ordering::Relaxed)
    }
    fn status(&self) -> BackendStatus {
        BackendStatus {
            rudp_port: 6889,
            packets_in: 5,
            registry_size: self.0.registered.lock().unwrap().len(),
            ..BackendStatus::default()
        }
    }
}

fn api(difficulty: u32) -> (Api<Shared>, Arc<Script>, Arc<InboundQueue>) {
    let script = Arc::new(Script::default());
    script.accept.store(true, Ordering::Relaxed);
    let tokens = Arc::new(Tokens::in_memory());
    tokens.add_runtime_token("tok").unwrap();
    let queue = Arc::new(InboundQueue::new());
    (
        Api::new(
            Shared(Arc::clone(&script)),
            tokens,
            Arc::clone(&queue),
            difficulty,
        ),
        script,
        queue,
    )
}

fn call(api: &Api<Shared>, method: &str, target: &str, body: &str) -> (u16, Value) {
    let (status, text) = api.handle(method, target, Some("tok"), body.as_bytes());
    (
        status,
        parse(text.as_bytes()).unwrap_or_else(|| panic!("not json: {text}")),
    )
}

fn error_of(v: &Value) -> &str {
    assert_eq!(v.get("ok").and_then(Value::as_bool), Some(false));
    v.get("error").and_then(Value::as_str).unwrap()
}

fn data_of(v: &Value) -> &Value {
    assert_eq!(v.get("ok").and_then(Value::as_bool), Some(true), "{v:?}");
    v.get("data").unwrap()
}

fn pub_b64(i: u8) -> String {
    encode_url(&[i; 32])
}

#[test]
fn test_every_endpoint_but_health_needs_a_token() {
    let (api, _, _) = api(0);
    assert_eq!(api.handle("GET", "/health", None, b"").0, 200);
    for (method, path) in [
        ("GET", "/metrics"),
        ("GET", "/lookup"),
        ("POST", "/send"),
        ("GET", "/poll"),
        ("GET", "/nothing"),
    ] {
        let (status, body) = api.handle(method, path, None, b"");
        assert_eq!(
            (status, body.as_str()),
            (401, r#"{"ok":false,"error":"unauthorized"}"#)
        );
        assert_eq!(api.handle(method, path, Some("wrong"), b"").0, 401);
    }
    let (status, v) = call(&api, "DELETE", "/nothing", "");
    assert_eq!(status, 400);
    assert_eq!(error_of(&v), "unknown endpoint: DELETE /nothing");
    assert_eq!(
        error_of(&call(&api, "GET", "/register", "").1),
        "unknown endpoint: GET /register"
    );
    let big = vec![b' '; 70_000];
    assert_eq!(api.handle("POST", "/send", Some("tok"), &big).0, 413);
}

#[test]
fn test_register_checks_signature_proof_of_work_and_clock() {
    let (api, script, _) = api(20);
    let id = Identity::from_seed(&[1; 32]);
    // A key mined for 20 bits is needed; use a fixture that has it.
    let mined = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/rust-peer.seed"
    ))
    .unwrap();
    let seed: Vec<u8> = (0..32)
        .map(|i| u8::from_str_radix(&mined.trim()[2 * i..2 * i + 2], 16).unwrap())
        .collect();
    let miner = Identity::from_seed(&seed.try_into().unwrap());
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    let sign = |who: &Identity,
                host: &str,
                port: i64,
                role: Option<&str>,
                ts: i64,
                version: Option<&str>| {
        let p = encode_url(who.public());
        let mut canonical = format!(
            "{}:{p}|{}:{host}|{port}|{}|{ts}",
            p.len(),
            host.len(),
            role.unwrap_or("null")
        );
        if let Some(v) = version.map(str::trim).filter(|v| !v.is_empty()) {
            canonical.push_str(&format!("|{}:{v}", v.len()));
        }
        let sig = encode_url(&who.sign(canonical.as_bytes()));
        let role_json = role.map_or(String::new(), |r| format!(r#""role":"{r}","#));
        let version_json =
            version.map_or(String::new(), |v| format!(r#","icebridgeVersion":"{v}""#));
        format!(
            r#"{{"pub":"{p}","host":"{host}","rudpPort":{port},{role_json}"timestamp":{ts},"signature":"{sig}"{version_json}}}"#
        )
    };
    // Good registration, with and without a version and a role.
    for (role, version) in [
        (Some("BOTH"), Some("7.1.6")),
        (None, None),
        (Some("FORWARDER"), Some("  ")),
    ] {
        let (status, v) = call(
            &api,
            "POST",
            "/register",
            &sign(&miner, "10.0.0.1", 6889, role, now, version),
        );
        assert_eq!(
            (status, data_of(&v).as_str()),
            (200, Some("registered")),
            "{role:?}"
        );
    }
    let records = script.registered.lock().unwrap().clone();
    assert_eq!(records[0].role, Role::Both);
    assert_eq!(records[1].role, Role::Client, "no role registers a client");
    assert_eq!(records[0].version, "7.1.6");
    // Refusals.
    assert_eq!(
        error_of(
            &call(
                &api,
                "POST",
                "/register",
                &sign(&id, "h", 1, None, now, None)
            )
            .1
        ),
        "identity below the 20-bit proof of work"
    );
    assert_eq!(
        error_of(
            &call(
                &api,
                "POST",
                "/register",
                &sign(&miner, "h", 1, None, now - 120, None)
            )
            .1
        ),
        "timestamp skew too large"
    );
    let mut tampered = sign(&miner, "10.0.0.1", 6889, None, now, None);
    tampered = tampered.replace("10.0.0.1", "10.0.0.2");
    assert_eq!(
        error_of(&call(&api, "POST", "/register", &tampered).1),
        "invalid signature"
    );
    assert_eq!(
        error_of(&call(&api, "POST", "/register", "").1),
        "missing request body"
    );
    assert_eq!(
        error_of(&call(&api, "POST", "/register", "null").1),
        "missing request body"
    );
    assert_eq!(
        error_of(&call(&api, "POST", "/register", "[1]").1),
        "invalid request"
    );
    assert_eq!(
        error_of(&call(&api, "POST", "/register", "{not json").1),
        "invalid request"
    );
    assert_eq!(
        error_of(&call(&api, "POST", "/register", r#"{"pub":5}"#).1),
        "invalid request"
    );
    assert_eq!(
        error_of(&call(&api, "POST", "/register", r#"{"host":"h"}"#).1),
        "pub and signature are required"
    );
    assert_eq!(
        error_of(
            &call(
                &api,
                "POST",
                "/register",
                r#"{"pub":"!!","signature":"!!","host":"h"}"#
            )
            .1
        ),
        "invalid base64: Illegal base64 character 21"
    );
    let short = encode_url(&[1; 31]);
    assert_eq!(
        error_of(
            &call(
                &api,
                "POST",
                "/register",
                &format!(
                    r#"{{"pub":"{short}","signature":"{}","host":"h"}}"#,
                    encode_url(&[1; 64])
                )
            )
            .1
        ),
        "pub must be 32 bytes"
    );
    assert_eq!(
        error_of(
            &call(
                &api,
                "POST",
                "/register",
                &format!(
                    r#"{{"pub":"{}","signature":"{short}","host":"h"}}"#,
                    pub_b64(1)
                )
            )
            .1
        ),
        "signature must be 64 bytes"
    );
    // Without a host the Java handler fails inside; so does this one (status 500).
    let (status, v) = call(
        &api,
        "POST",
        "/register",
        &format!(
            r#"{{"pub":"{}","signature":"{}"}}"#,
            pub_b64(1),
            encode_url(&[1; 64])
        ),
    );
    assert_eq!((status, error_of(&v)), (500, "internal error"));
    // A registry that refuses is reported.
    script.accept.store(false, Ordering::Relaxed);
    assert_eq!(
        error_of(
            &call(
                &api,
                "POST",
                "/register",
                &sign(&miner, "10.0.0.1", 6889, None, now, None)
            )
            .1
        ),
        "rate limited or at capacity"
    );
    // Numbers may arrive as strings, as Gson reads them.
    script.accept.store(true, Ordering::Relaxed);
    let as_string = sign(&miner, "10.0.0.1", 6889, None, now, None)
        .replace(r#""rudpPort":6889"#, r#""rudpPort":"6889""#);
    assert_eq!(call(&api, "POST", "/register", &as_string).0, 200);
    let bad_number = sign(&miner, "10.0.0.1", 6889, None, now, None)
        .replace(r#""rudpPort":6889"#, r#""rudpPort":"x""#);
    assert_eq!(
        error_of(&call(&api, "POST", "/register", &bad_number).1),
        "invalid request"
    );
}

#[test]
fn test_route_lookup_and_probe() {
    let (api, script, _) = api(0);
    let body = |i: u8, extra: &str| {
        format!(
            r#"{{"pub":"{}","host":"10.0.0.{i}","rudpPort":6889{extra}}}"#,
            pub_b64(i)
        )
    };
    assert_eq!(
        data_of(&call(&api, "POST", "/route", &body(1, "")).1).as_str(),
        Some("routed")
    );
    assert_eq!(
        data_of(&call(&api, "POST", "/route", &body(2, r#","role":"CLIENT""#)).1).as_str(),
        Some("routed")
    );
    assert_eq!(
        data_of(&call(&api, "POST", "/route", &body(1, r#","ifAbsent":true"#)).1).as_str(),
        Some("known")
    );
    assert_eq!(script.registered.lock().unwrap().len(), 2);
    assert_eq!(
        script.registered.lock().unwrap()[0].role,
        Role::Both,
        "route defaults to both"
    );
    for (b, want) in [
        (String::new(), "pub and host are required"),
        (r#"{"pub":"x"}"#.into(), "pub and host are required"),
        (
            r#"{"pub":"!!","host":"h"}"#.into(),
            "invalid base64: Illegal base64 character 21",
        ),
        (
            format!(
                r#"{{"pub":"{}","host":"h","rudpPort":6889}}"#,
                encode_url(&[1; 5])
            ),
            "pub must be 32 bytes",
        ),
        (
            format!(r#"{{"pub":"{}","host":"h","rudpPort":0}}"#, pub_b64(1)),
            "rudpPort must be in [1, 65535]",
        ),
        (
            format!(r#"{{"pub":"{}","host":"h","rudpPort":70000}}"#, pub_b64(1)),
            "rudpPort must be in [1, 65535]",
        ),
        ("[]".into(), "invalid request"),
        (r#"{"pub":1,"host":"h"}"#.into(), "invalid request"),
    ] {
        assert_eq!(error_of(&call(&api, "POST", "/route", &b).1), want, "{b}");
    }
    script.accept.store(false, Ordering::Relaxed);
    assert_eq!(
        error_of(&call(&api, "POST", "/route", &body(3, "")).1),
        "rate limited or at capacity"
    );

    let (_, v) = call(&api, "GET", "/lookup?count=1", "");
    let list = data_of(&v).as_arr().unwrap();
    assert_eq!(list.len(), 1);
    assert_eq!(
        list[0].get("pub").and_then(Value::as_str),
        Some(pub_b64(1).as_str())
    );
    assert_eq!(list[0].get("role").and_then(Value::as_str), Some("BOTH"));
    assert_eq!(
        list[0].get("icebridgeVersion").and_then(Value::as_str),
        Some("")
    );
    let all = call(&api, "GET", "/lookup", "").1;
    assert_eq!(
        data_of(&all).as_arr().unwrap().len(),
        3,
        "the scripted registry also kept the refused route"
    );
    let forwarders = call(&api, "GET", "/lookup?forwarders=true", "").1;
    assert_eq!(data_of(&forwarders).as_arr().unwrap().len(), 2);
    assert_eq!(
        data_of(&call(&api, "GET", "/lookup?count=0&forwarders=1", "").1)
            .as_arr()
            .unwrap()
            .len(),
        1,
        "count is clamped to at least 1"
    );
    assert_eq!(
        data_of(&call(&api, "GET", "/lookup?count=abc", "").1)
            .as_arr()
            .unwrap()
            .len(),
        3
    );

    let probe = |b: &str| call(&api, "POST", "/probe", b).1;
    let pending = probe(r#"{"host":"127.0.0.1","port":6889}"#);
    assert_eq!(
        data_of(&pending).get("state").and_then(Value::as_str),
        Some("pending")
    );
    *script.probe_state.lock().unwrap() = Some(ProbeState::Established([7; 32]));
    let found = probe(r#"{"host":"127.0.0.1","port":6889}"#);
    assert_eq!(
        data_of(&found).get("pub").and_then(Value::as_str),
        Some(encode_url(&[7; 32]).as_str())
    );
    let cancelled = probe(r#"{"host":"127.0.0.1","port":6889,"cancel":true}"#);
    assert_eq!(
        data_of(&cancelled).get("state").and_then(Value::as_str),
        Some("none")
    );
    assert_eq!(
        data_of(&probe(r#"{"host":"no.such.host.invalid","port":1}"#))
            .get("state")
            .and_then(Value::as_str),
        Some("none")
    );
    assert_eq!(error_of(&probe("")), "host is required");
    assert_eq!(error_of(&probe(r#"{"host":""}"#)), "host is required");
    assert_eq!(
        error_of(&probe(r#"{"host":"h","port":0}"#)),
        "port must be in [1, 65535]"
    );
    assert_eq!(
        error_of(&probe(r#"{"host":"h","port":70000}"#)),
        "port must be in [1, 65535]"
    );
    assert_eq!(error_of(&probe("{bad")), "invalid request");
}

#[test]
fn test_send_wraps_the_payload_in_an_ibp1_envelope() {
    let (api, script, _) = api(0);
    let send = |b: &str| call(&api, "POST", "/send", b).1;
    let payload = encode_url(b"hello");
    assert_eq!(
        data_of(&send(&format!(
            r#"{{"targetPub":"{}","payload":"{payload}"}}"#,
            pub_b64(9)
        )))
        .as_str(),
        Some("queued")
    );
    assert_eq!(
        data_of(&send(&format!(
            r#"{{"targetPub":"{}","payload":"{payload}","protocolId":3}}"#,
            pub_b64(9)
        )))
        .as_str(),
        Some("queued")
    );
    assert_eq!(
        data_of(&send(&format!(
            r#"{{"targetPub":"{}","payload":"{payload}","protocolId":0}}"#,
            pub_b64(9)
        )))
        .as_str(),
        Some("queued")
    );
    let sent = script.sent.lock().unwrap().clone();
    assert_eq!(sent[0].1, b"IBP1\0\x01hello");
    assert_eq!(sent[1].1, b"IBP1\0\x03hello");
    assert_eq!(sent[2].1, b"IBP1\0\x01hello", "protocol 0 means search");
    for (b, want) in [
        (String::new(), "targetPub and payload are required"),
        (
            format!(r#"{{"targetPub":"{}"}}"#, pub_b64(9)),
            "targetPub and payload are required",
        ),
        (
            format!(r#"{{"targetPub":"!!","payload":"{payload}"}}"#),
            "invalid base64: Illegal base64 character 21",
        ),
        (
            format!(
                r#"{{"targetPub":"{}","payload":"{payload}"}}"#,
                encode_url(&[1; 5])
            ),
            "targetPub must be 32 bytes",
        ),
        (
            format!(r#"{{"targetPub":"{}","payload":""}}"#, pub_b64(9)),
            "payload must not be empty",
        ),
        (
            format!(
                r#"{{"targetPub":"{}","payload":"{payload}","protocolId":70000}}"#,
                pub_b64(9)
            ),
            "invalid envelope: protocolId out of u16 range",
        ),
        (
            format!(
                r#"{{"targetPub":"{}","payload":"{payload}","protocolId":-1}}"#,
                pub_b64(9)
            ),
            "invalid envelope: protocolId out of u16 range",
        ),
        (
            format!(
                r#"{{"targetPub":"{}","payload":"{payload}","protocolId":"x"}}"#,
                pub_b64(9)
            ),
            "invalid request",
        ),
        ("[]".into(), "invalid request"),
    ] {
        assert_eq!(error_of(&send(&b)), want, "{b}");
    }
    script.accept.store(false, Ordering::Relaxed);
    assert_eq!(
        error_of(&send(&format!(
            r#"{{"targetPub":"{}","payload":"{payload}"}}"#,
            pub_b64(9)
        ))),
        "target queue full or no route"
    );
}

#[test]
fn test_poll_and_consumers_use_the_queue() {
    let (api, _, queue) = api(0);
    queue.offer_shared(&[3; 32], b"IBP1\0\x0bshared");
    let polled = call(&api, "GET", "/poll?count=5", "").1;
    let list = data_of(&polled).as_arr().unwrap();
    assert_eq!(list.len(), 1);
    assert_eq!(list[0].get("protocolId").and_then(Value::as_i64), Some(11));
    assert_eq!(
        decode_url(list[0].get("payload").and_then(Value::as_str).unwrap()).unwrap(),
        b"shared"
    );
    assert_eq!(
        decode_url(list[0].get("sourcePub").and_then(Value::as_str).unwrap()).unwrap(),
        vec![3u8; 32]
    );
    assert!(list[0].get("receivedMs").and_then(Value::as_i64).unwrap() > 0);
    assert!(data_of(&call(&api, "GET", "/poll", "").1)
        .as_arr()
        .unwrap()
        .is_empty());
    // A consumer has its own queue.
    let register = |enabled: bool| {
        call(
            &api,
            "POST",
            "/consumer",
            &format!(r#"{{"pub":"{}","enabled":{enabled}}}"#, pub_b64(8)),
        )
        .1
    };
    assert_eq!(data_of(&register(true)).as_str(), Some("consumer updated"));
    assert!(queue.offer_from_rudp(Some(&[8; 32]), &[3; 32], b"private"));
    assert_eq!(
        error_of(&register(false)),
        "invalid identity, capacity, or pending work"
    );
    let mine = call(&api, "GET", &format!("/poll?pub={}", pub_b64(8)), "").1;
    assert_eq!(data_of(&mine).as_arr().unwrap().len(), 1);
    assert_eq!(data_of(&register(false)).as_str(), Some("consumer updated"));
    for (target, want) in [
        ("/poll?pub=", "invalid pub"),
        ("/poll?pub=!!", "invalid pub"),
        ("/poll?pub=a&pub=b", "invalid pub"),
    ] {
        assert_eq!(error_of(&call(&api, "GET", target, "").1), want, "{target}");
    }
    let short = format!("/poll?pub={}", encode_url(&[1; 5]));
    assert_eq!(error_of(&call(&api, "GET", &short, "").1), "invalid pub");
    for (b, want) in [
        ("", "pub and enabled required"),
        (r#"{"pub":"x"}"#, "pub and enabled required"),
        (r#"{"enabled":true}"#, "pub and enabled required"),
        (r#"{"pub":"!!","enabled":true}"#, "invalid pub"),
        ("{bad", "invalid request"),
    ] {
        assert_eq!(error_of(&call(&api, "POST", "/consumer", b).1), want, "{b}");
    }
}

#[test]
fn test_metrics_events_and_the_unattached_fetchers() {
    let (api, _, _) = api(0);
    call(&api, "GET", "/lookup", "");
    let m = call(&api, "GET", "/metrics", "").1;
    let m = data_of(&m);
    assert_eq!(m.get("rudpPort").and_then(Value::as_i64), Some(6889));
    assert_eq!(m.get("rudpPacketsIn").and_then(Value::as_i64), Some(5));
    assert_eq!(m.get("lookups").and_then(Value::as_i64), Some(1));
    assert!(m.get("controlRequests").and_then(Value::as_i64).unwrap() >= 2);
    for field in [
        "verifyFailures",
        "requestWorkQueueDepth",
        "transportPollRuns",
        "powRejected",
    ] {
        assert_eq!(m.get(field).and_then(Value::as_i64), Some(0), "{field}");
    }
    assert!(
        data_of(&call(&api, "GET", "/events?level=info&limit=5", "").1)
            .as_arr()
            .unwrap()
            .is_empty()
    );
    let key = pub_b64(4);
    assert_eq!(
        error_of(&call(&api, "GET", &format!("/catalog?pub={key}"), "").1),
        "catalog fetch not available"
    );
    assert_eq!(
        error_of(&call(&api, "GET", "/catalog", "").1),
        "invalid pub"
    );
    assert_eq!(
        error_of(&call(&api, "GET", "/catalog?pub=abc", "").1),
        "invalid pub"
    );
    let ih = "ab".repeat(20);
    assert_eq!(
        error_of(&call(&api, "GET", &format!("/torrent?ih={ih}&pub={key}"), "").1),
        "torrent fetch not available"
    );
    assert_eq!(
        error_of(&call(&api, "GET", &format!("/torrent?ih=zz&pub={key}"), "").1),
        "invalid ih"
    );
    assert_eq!(
        error_of(
            &call(
                &api,
                "GET",
                &format!("/torrent?ih={}&pub={key}", "g".repeat(40)),
                ""
            )
            .1
        ),
        "invalid ih"
    );
    assert_eq!(
        error_of(&call(&api, "GET", &format!("/torrent?ih={ih}"), "").1),
        "invalid pub"
    );
    // Percent escapes and plus signs in paths and parameters.
    assert_eq!(call(&api, "GET", "/%68ealth", "").0, 200);
    assert_eq!(
        data_of(&call(&api, "GET", "/lookup?cou%6Et=1&forwarders=%31", "").1)
            .as_arr()
            .unwrap()
            .len(),
        0
    );
    assert_eq!(
        call(&api, "GET", "/lookup?count=%zz", "").0,
        400,
        "Netty rejects malformed query escapes"
    );
}

#[test]
fn test_the_queue_is_bounded_and_unwraps_envelopes() {
    let q = InboundQueue::with_max_size(3);
    let me = [1u8; 32];
    assert!(q.is_empty());
    assert!(!q.offer_shared(&me, b""), "empty");
    assert!(
        !q.offer_shared(&me, &vec![1u8; MAX_PAYLOAD_BYTES + 1]),
        "too large"
    );
    assert!(q.offer_shared(&me, &vec![1u8; MAX_PAYLOAD_BYTES]));
    // An envelope is unwrapped; anything else is a search message as it is.
    assert!(q.offer_shared(&me, b"IBP1\0\x09\x01"));
    assert!(
        q.offer_shared(&me, b"IBP1\0\x09"),
        "a header with no payload is not an envelope: kept whole"
    );
    assert!(!q.offer_shared(&me, b"fourth"), "the queue holds three");
    assert_eq!(q.len(), 3);
    // The payload cap limits a batch.
    let first = q.poll(None, 10);
    assert_eq!(first.len(), 1, "the big message fills the batch");
    let rest = q.poll(None, 10);
    assert_eq!(
        rest.iter()
            .map(|m| (m.protocol_id, m.payload.len()))
            .collect::<Vec<_>>(),
        [(9, 1), (1, 6)]
    );
    assert!(q.is_empty());
    // Consumers: limit, and routing.
    let q = InboundQueue::new();
    for i in 0..MAX_CONSUMERS {
        assert!(q.register_consumer(&[
            (i % 250) as u8,
            (i / 250) as u8,
            1,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0
        ]));
    }
    assert!(!q.register_consumer(&[255; 32]), "too many consumers");
    assert!(
        q.register_consumer(&[
            0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            0, 0, 0
        ]),
        "re-registering is fine"
    );
    assert!(!q.offer_for_target(&[200; 32], &me, b"x"));
    assert!(q.set_shared_enabled(false));
    assert!(
        !q.offer_from_rudp(None, &me, b"x"),
        "the shared queue is off"
    );
    assert!(q.set_shared_enabled(true));
    assert!(q.offer_from_rudp(None, &me, b"x"));
    assert!(!q.set_shared_enabled(false), "not while it holds messages");
    // The total message limit.
    let big = InboundQueue::with_max_size(MAX_MESSAGES + 1);
    let mut accepted = 0;
    for _ in 0..MAX_MESSAGES + 5 {
        if big.offer_shared(&me, b"x") {
            accepted += 1;
        }
    }
    assert_eq!(accepted, MAX_MESSAGES);
    assert_eq!(
        big.poll(None, 1000).len(),
        256,
        "a poll returns at most 256"
    );
    assert_eq!(big.len(), MAX_MESSAGES - 256);
}

#[test]
fn test_tokens_come_from_a_file_that_is_reread_when_it_changes() {
    let dir = std::env::temp_dir().join(format!("icebridge-tokens-test-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("tokens.txt");
    std::fs::write(&path, "# comment\n\nfirst-token\r\n  second-token  \n").unwrap();
    let t = Tokens::from_file(path.clone());
    assert!(t.is_valid("first-token") && t.is_valid("second-token"));
    assert_eq!(t.client_token().as_deref(), Some("first-token"));
    assert!(
        !t.is_valid("third") && !t.is_valid("") && !t.is_valid(&"x".repeat(MAX_TOKEN_LENGTH + 1))
    );
    // A runtime token survives a reload; a changed file is picked up.
    t.add_runtime_token("runtime").unwrap();
    t.add_runtime_token("runtime").unwrap();
    std::thread::sleep(std::time::Duration::from_millis(1100));
    std::fs::write(&path, "third-token\n").unwrap();
    assert!(t.is_valid("third-token") && t.is_valid("runtime") && !t.is_valid("first-token"));
    // A file with an invalid line is ignored whole: only runtime tokens remain.
    std::thread::sleep(std::time::Duration::from_millis(1100));
    std::fs::write(&path, "good\nbad token with spaces\n").unwrap();
    assert!(!t.is_valid("good") && t.is_valid("runtime"));
    // Generated tokens are appended with owner-only permissions.
    std::thread::sleep(std::time::Duration::from_millis(1100));
    std::fs::write(&path, "kept\n").unwrap();
    let made = t.generate_and_add().unwrap();
    assert_eq!(made.len(), 64);
    assert!(t.is_valid(&made) && t.is_valid("kept"));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }
    // Limits.
    assert!(t.add_runtime_token("has space").is_err());
    assert!(t.add_runtime_token("").is_err());
    assert!(t
        .add_runtime_token(&"x".repeat(MAX_TOKEN_LENGTH + 1))
        .is_err());
    assert!(
        Tokens::in_memory().generate_and_add().is_err(),
        "no file to write"
    );
    let many = Tokens::in_memory();
    for i in 0..MAX_TOKENS {
        many.add_runtime_token(&format!("t{i}")).unwrap();
    }
    assert!(many.add_runtime_token("one-too-many").is_err());
    assert!(!many.is_empty());
    let big = dir.join("big.txt");
    std::fs::write(&big, "x\n".repeat(40_000)).unwrap();
    assert!(
        Tokens::from_file(big).is_empty(),
        "a file over 64 KiB is refused"
    );
    std::fs::remove_dir_all(&dir).unwrap();
}

fn http(addr: SocketAddr, request: &str) -> String {
    let mut s = std::net::TcpStream::connect(addr).unwrap();
    s.set_read_timeout(Some(std::time::Duration::from_secs(5)))
        .unwrap();
    s.write_all(request.as_bytes()).unwrap();
    let mut out = String::new();
    let _ = s.read_to_string(&mut out);
    out
}

/// Fresh connections should not wait for a periodic accept check.
#[test]
fn health_on_new_connections_is_prompt() {
    let server = ControlServer::start("127.0.0.1:0".parse().unwrap(), api(0).0, false).unwrap();
    let mut times = [Duration::ZERO; 21];
    for time in &mut times {
        let start = Instant::now();
        let reply = http(server.local_addr(), "GET /health HTTP/1.0\r\n\r\n");
        *time = start.elapsed();
        assert!(reply.starts_with("HTTP/1.1 200 OK"), "{reply}");
    }
    times.sort_unstable();
    let median = times[times.len() / 2];
    assert!(
        median < Duration::from_millis(10),
        "median round trip for 21 /health requests on fresh connections was {median:?}, expected under 10 ms"
    );
}

/// Shutdown wakes an idle listener even when bound to a wildcard address.
#[test]
fn idle_control_server_stops_promptly() {
    for bind in ["127.0.0.1:0", "0.0.0.0:0", "[::1]:0", "[::]:0"] {
        let addr: SocketAddr = bind.parse().unwrap();
        if addr.is_ipv6() && std::net::TcpListener::bind(addr).is_err() {
            continue;
        }
        let server = ControlServer::start(addr, api(0).0, true).unwrap();
        // Complete a request so shutdown cannot race thread startup.
        let host = if addr.is_ipv4() { "127.0.0.1" } else { "::1" };
        let local = SocketAddr::new(host.parse().unwrap(), server.local_addr().port());
        assert!(http(local, "GET /health HTTP/1.0\r\n\r\n").contains("200 OK"));
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            drop(server);
            tx.send(()).unwrap();
        });
        rx.recv_timeout(Duration::from_secs(1))
            .unwrap_or_else(|e| panic!("dropping idle server on {bind}: {e}"));
    }
}

fn start_poll(server: &ControlServer, query: &str) -> TcpStream {
    let mut client = TcpStream::connect(server.local_addr()).unwrap();
    write!(
        client,
        "GET /poll?{query} HTTP/1.0\r\nX-IceBridge-Token: tok\r\n\r\n"
    )
    .unwrap();
    client
}

fn poll_reply(mut client: TcpStream) -> Vec<Value> {
    client
        .set_read_timeout(Some(Duration::from_secs(8)))
        .unwrap();
    let mut reply = String::new();
    client.read_to_string(&mut reply).unwrap();
    assert!(reply.starts_with("HTTP/1.1 200"), "{reply}");
    let body = reply.split_once("\r\n\r\n").unwrap().1;
    data_of(&parse(body.as_bytes()).unwrap())
        .as_arr()
        .unwrap()
        .to_vec()
}

/// A message offered during a long poll arrives in that same response.
#[test]
fn poll_waits_for_a_message() {
    let (api, _, queue) = api(0);
    queue.register_consumer(&[8; 32]);
    let server = ControlServer::start("127.0.0.1:0".parse().unwrap(), api, false).unwrap();
    let client = start_poll(&server, &format!("pub={}&waitMs=5000", pub_b64(8)));
    std::thread::sleep(Duration::from_millis(100));
    assert!(queue.offer_for_target(&[8; 32], &[3; 32], b"hello"));
    let messages = poll_reply(client);
    assert_eq!(
        messages.len(),
        1,
        "expected the offered message, got {messages:?}"
    );
    assert_eq!(
        messages[0].get("payload").unwrap().as_str(),
        Some("aGVsbG8")
    );
}

/// Check the response is still pending before triggering a wakeup.
fn pending_poll(server: &ControlServer, query: &str) -> TcpStream {
    let client = start_poll(server, query);
    client
        .set_read_timeout(Some(Duration::from_millis(100)))
        .unwrap();
    let error = client.peek(&mut [0]).unwrap_err();
    assert!(matches!(
        error.kind(),
        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
    ));
    client
}

/// Only the newest poll can collect messages, and removed queues release their waiters.
#[test]
fn poll_ends_on_replacement_or_removal() {
    let (api, _, queue) = api(0);
    queue.register_consumer(&[8; 32]);
    let server = ControlServer::start("127.0.0.1:0".parse().unwrap(), api, false).unwrap();
    let query = format!("pub={}&waitMs=25000", pub_b64(8));
    let first = pending_poll(&server, &query);
    let second = start_poll(&server, &query);
    assert!(poll_reply(first).is_empty());
    assert!(queue.unregister_consumer(&[8; 32]));
    assert!(poll_reply(second).is_empty());
    assert!(poll_reply(start_poll(&server, &query)).is_empty());

    let shared = pending_poll(&server, "waitMs=25000");
    assert!(queue.set_shared_enabled(false));
    assert!(poll_reply(shared).is_empty());
}

/// An abandoned request cannot drain a message, and shutdown releases a sleeping connection.
#[test]
fn poll_preserves_messages_after_disconnect() {
    let (api, _, queue) = api(0);
    let server = ControlServer::start("127.0.0.1:0".parse().unwrap(), api, false).unwrap();
    let client = pending_poll(&server, "waitMs=25000");
    // Keep the read half to observe the reply. Allow the FIN to reach the server before offering.
    client.shutdown(std::net::Shutdown::Write).unwrap();
    std::thread::sleep(Duration::from_millis(100));
    assert!(queue.offer_shared(&[3; 32], b"hello"));
    assert!(poll_reply(client).is_empty());
    assert_eq!(poll_reply(start_poll(&server, "waitMs=25000")).len(), 1);

    let client = pending_poll(&server, "waitMs=25000");
    drop(server);
    assert!(poll_reply(client).is_empty());
}

/// A short HTTP wait expires empty. Direct calls ignore even a full-length wait.
#[test]
fn poll_timeout_is_http_only() {
    let (api, _, _) = api(0);
    let start = Instant::now();
    assert!(data_of(&call(&api, "GET", "/poll?waitMs=25000", "").1)
        .as_arr()
        .unwrap()
        .is_empty());
    assert!(start.elapsed() < Duration::from_secs(8));

    let server = ControlServer::start("127.0.0.1:0".parse().unwrap(), api, false).unwrap();
    let start = Instant::now();
    assert!(poll_reply(start_poll(&server, "waitMs=200")).is_empty());
    assert!(start.elapsed() >= Duration::from_millis(180));
    for query in ["", "waitMs=0", "waitMs=-1", "waitMs=no"] {
        assert!(poll_reply(start_poll(&server, query)).is_empty());
    }
}

#[test]
fn test_the_http_layer_serves_keeps_alive_and_refuses_what_it_should() {
    let (api, _, _) = api(0);
    let server = ControlServer::start("127.0.0.1:0".parse().unwrap(), api, false).unwrap();
    let addr = server.local_addr();
    // Two requests on one connection, the second asking to close.
    let two = http(addr, "GET /health HTTP/1.1\r\nHost: x\r\n\r\nGET /lookup HTTP/1.1\r\nhost: x\r\nX-IceBridge-Token: tok\r\nConnection: close\r\n\r\n");
    assert_eq!(two.matches("HTTP/1.1 200 OK").count(), 2, "{two}");
    assert!(two.contains("Connection: keep-alive") && two.contains("Connection: close"));
    // HTTP/1.0 closes by default.
    let old = http(addr, "GET /health HTTP/1.0\r\n\r\n");
    assert!(old.contains("Connection: close") && old.ends_with(r#"{"ok":true,"data":"ok"}"#));
    // A POST with a body, case-insensitive headers, a blank line before the request.
    let body = format!(
        r#"{{"targetPub":"{}","payload":"{}"}}"#,
        pub_b64(1),
        encode_url(b"x")
    );
    let post = http(addr, &format!("\r\nPOST /send HTTP/1.1\r\nCONTENT-LENGTH: {}\r\nx-icebridge-token: tok\r\nConnection: close\r\n\r\n{body}", body.len()));
    assert!(post.contains(r#""data":"queued""#), "{post}");
    assert!(
        http(addr, "GET /lookup HTTP/1.1\r\nConnection: close\r\n\r\n")
            .starts_with("HTTP/1.1 401 Unauthorized")
    );
    assert!(http(
        addr,
        "POST /send HTTP/1.1\r\nContent-Length: 70000\r\nX-IceBridge-Token: tok\r\n\r\n"
    )
    .starts_with("HTTP/1.1 413 Payload Too Large"));
    assert!(
        http(addr, "POST /send HTTP/1.1\r\nContent-Length: abc\r\n\r\n")
            .starts_with("HTTP/1.1 400 Bad Request")
    );
    assert!(http(
        addr,
        "POST /send HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n"
    )
    .contains("chunked requests are not supported"));
    assert!(http(addr, "GARBAGE\r\n\r\n").contains("malformed request"));
    assert!(http(
        addr,
        &format!(
            "GET /health HTTP/1.1\r\nX-Big: {}\r\n\r\n",
            "a".repeat(20_000)
        )
    )
    .contains("request head too large"));
    // A closed connection and an idle one do not hurt the server.
    drop(std::net::TcpStream::connect(addr).unwrap());
    assert!(http(addr, "GET /health HTTP/1.1\r\nConnection: close\r\n\r\n").contains("200 OK"));
    drop(server);
}

#[test]
fn test_only_loopback_can_be_bound_unless_allowed() {
    let (a, _, _) = api(0);
    assert!(ControlServer::start("0.0.0.0:0".parse().unwrap(), a, false).is_err());
    let (b, _, _) = api(0);
    let public = ControlServer::start("0.0.0.0:0".parse().unwrap(), b, true).unwrap();
    assert!(public.local_addr().ip().is_unspecified());
}

#[test]
fn test_the_api_drives_a_real_node() {
    let queue = Arc::new(InboundQueue::new());
    let handle = Arc::new(
        spawn(
            Identity::from_seed(&[1; 32]),
            Config {
                identity_difficulty: 0,
                ..Config::default()
            },
            "127.0.0.1:0".parse().unwrap(),
            QueueApp::new(Arc::clone(&queue)),
        )
        .unwrap(),
    );
    let tokens = Arc::new(Tokens::in_memory());
    tokens.add_runtime_token("tok").unwrap();
    let api = Api::new(RuntimeBackend::new(Arc::clone(&handle)), tokens, queue, 0);
    let body = format!(
        r#"{{"pub":"{}","host":"10.0.0.5","rudpPort":6889,"role":"FORWARDER"}}"#,
        pub_b64(5)
    );
    assert_eq!(
        api.handle("POST", "/route", Some("tok"), body.as_bytes()).0,
        200
    );
    let (_, lookup) = api.handle("GET", "/lookup", Some("tok"), b"");
    assert!(
        lookup.contains(&pub_b64(5)) && lookup.contains(r#""role":"FORWARDER""#),
        "{lookup}"
    );
    let (_, metrics) = api.handle("GET", "/metrics", Some("tok"), b"");
    assert!(
        metrics.contains(&format!(r#""rudpPort":{}"#, handle.local_addr().port()))
            && metrics.contains(r#""registrySize":1"#),
        "{metrics}"
    );
    // Sending to the known peer queues a handshake; sending to nobody fails.
    let to_known = format!(
        r#"{{"targetPub":"{}","payload":"{}"}}"#,
        pub_b64(5),
        encode_url(b"hi")
    );
    assert_eq!(
        api.handle("POST", "/send", Some("tok"), to_known.as_bytes())
            .0,
        200
    );
    let to_nobody = format!(
        r#"{{"targetPub":"{}","payload":"{}"}}"#,
        pub_b64(6),
        encode_url(b"hi")
    );
    // A known forwarder can relay to a peer the node has no route to.
    let (status, _) = api.handle("POST", "/send", Some("tok"), to_nobody.as_bytes());
    assert_eq!(status, 200);
    // A node that knows nobody has no route at all.
    let lonely = Arc::new(
        spawn(
            Identity::from_seed(&[2; 32]),
            Config::default(),
            "127.0.0.1:0".parse().unwrap(),
            QueueApp::new(Arc::new(InboundQueue::new())),
        )
        .unwrap(),
    );
    let tokens = Arc::new(Tokens::in_memory());
    tokens.add_runtime_token("tok").unwrap();
    let lonely_api = Api::new(
        RuntimeBackend::new(lonely),
        tokens,
        Arc::new(InboundQueue::new()),
        0,
    );
    let (status, body) = lonely_api.handle("POST", "/send", Some("tok"), to_nobody.as_bytes());
    assert_eq!(status, 400);
    assert!(body.contains("target queue full or no route"), "{body}");
    let probe = r#"{"host":"127.0.0.1","port":9}"#;
    let (_, state) = api.handle("POST", "/probe", Some("tok"), probe.as_bytes());
    assert!(state.contains(r#""state":"pending""#), "{state}");
}

#[test]
fn test_the_runtime_backend_and_queue_app_cover_the_node_surface() {
    use icebridge::runtime::App;
    let queue = Arc::new(InboundQueue::new());
    let handle = Arc::new(
        spawn(
            Identity::from_seed(&[1; 32]),
            Config {
                identity_difficulty: 0,
                ..Config::default()
            },
            "127.0.0.1:0".parse().unwrap(),
            QueueApp::new(Arc::clone(&queue)),
        )
        .unwrap(),
    );
    let backend = RuntimeBackend::new(Arc::clone(&handle));
    let record = PeerRecord::new(
        [7; 32],
        "10.0.0.7".into(),
        6889,
        Role::Forwarder,
        5,
        Some("1.0".into()),
    );
    assert!(backend.register(record.clone()));
    assert_eq!(backend.lookup([7; 32]), Some(record));
    assert_eq!(backend.lookup([8; 32]), None);
    assert_eq!(backend.peers(10, true).len(), 1);
    assert!(backend.peers(10, false).iter().all(|p| p.public == [7; 32]));
    assert_eq!(
        backend.probe("127.0.0.1:9".parse().unwrap(), false),
        ProbeState::Pending
    );
    assert_eq!(
        backend.probe("127.0.0.1:9".parse().unwrap(), true),
        ProbeState::None
    );
    assert!(
        !backend.send([9; 32], b"IBP1\0\x01x".to_vec())
            || backend.send([9; 32], b"IBP1\0\x01x".to_vec())
    );
    let status = backend.status();
    assert_eq!(
        (status.rudp_port, status.registry_size),
        (handle.local_addr().port(), 1)
    );
    // The app keeps messages for the node's own key and for registered consumers.
    let mut app = QueueApp::new(Arc::clone(&queue));
    assert!(app.on_message(&[1; 32], b"IBP1\0\x01own"));
    assert!(queue.register_consumer(&[5; 32]));
    assert!(app.deliver_local(&[5; 32], &[2; 32], b"IBP1\0\x02mine"));
    assert!(
        !app.deliver_local(&[6; 32], &[2; 32], b"IBP1\0\x02shared"),
        "unregistered local targets cannot consume the shared queue"
    );
    assert_eq!(queue.poll(Some(&[5; 32]), 10).len(), 1);
    assert_eq!(queue.poll(None, 10).len(), 1);
}

/// A delayed reader gets the entire rejection and a clean EOF despite queued input.
#[test]
fn early_rejection_reaches_a_delayed_reader() {
    let server = ControlServer::start("127.0.0.1:0".parse().unwrap(), api(0).0, false).unwrap();
    let mut client = TcpStream::connect(server.local_addr()).unwrap();
    client
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    // The second newline triggers rejection. Leave much more than a BufReader can hold.
    client.write_all(&[b'\n'; 48 * 1024]).unwrap();
    std::thread::sleep(Duration::from_millis(50));

    let mut reply = String::new();
    let result = client.read_to_string(&mut reply);
    assert!(
        reply.starts_with("HTTP/1.1 400 Bad Request"),
        "{result:?} {reply:?}"
    );
    let (head, body) = reply.split_once("\r\n\r\n").unwrap();
    let length = head
        .lines()
        .find_map(|line| line.strip_prefix("Content-Length: "))
        .unwrap();
    assert_eq!(body.len(), length.parse::<usize>().unwrap(), "{result:?}");
    result.expect("expected a clean EOF after the rejection");
}

#[path = "../src/control/http/reply.rs"]
mod reply;

/// Check the actual socket timeout without relying on platform-specific buffer sizes.
#[test]
fn early_rejection_caps_the_write_timeout() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let mut client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    let (server, _) = listener.accept().unwrap();
    client
        .set_write_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    client.write_all(&[0; MAX_BODY_BYTES]).unwrap();
    let budget = Duration::from_secs(1);
    let deadline = Instant::now() + budget;
    reply::reject(
        &server,
        &server,
        400,
        "{}",
        Duration::from_secs(5),
        Some(deadline),
    )
    .unwrap();
    let timeout = server.write_timeout().unwrap().unwrap();
    assert!(timeout <= budget, "rejection write timeout was {timeout:?}");
}

/// A trickle below the byte limit cannot renew the request deadline after rejection.
#[test]
fn early_rejection_cuts_off_a_trickling_sender() {
    let timeouts = Timeouts {
        request: Duration::from_millis(300),
        ..Timeouts::default()
    };
    let server = ControlServer::start_with_timeouts(
        "127.0.0.1:0".parse().unwrap(),
        api(0).0,
        false,
        timeouts,
    )
    .unwrap();
    let mut client = TcpStream::connect(server.local_addr()).unwrap();
    client
        .set_write_timeout(Some(Duration::from_secs(1)))
        .unwrap();
    client.write_all(b"\n\n").unwrap();
    let start = Instant::now();
    let limit = timeouts.request + Duration::from_millis(500);
    loop {
        let result = client.write_all(b"x");
        assert!(
            start.elapsed() < limit,
            "sender still connected after {limit:?}"
        );
        if let Err(e) = result {
            use std::io::ErrorKind;
            assert!(
                matches!(
                    e.kind(),
                    ErrorKind::BrokenPipe
                        | ErrorKind::ConnectionReset
                        | ErrorKind::ConnectionAborted
                        | ErrorKind::NotConnected
                ),
                "expected peer closure, got {e}"
            );
            break;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// At most one leading blank line before a request is tolerated; two or more (including a 32 KiB
/// blank-line flood) are refused with 400 Bad Request.
#[test]
fn test_http_rejects_excessive_leading_blank_lines_and_invalid_utf8() {
    let (api, _, _) = api(0);
    let server = ControlServer::start("127.0.0.1:0".parse().unwrap(), api, false).unwrap();
    let addr = server.local_addr();

    // Two leading CRLFs are rejected immediately.
    let two_blanks = http(
        addr,
        "\r\n\r\nGET /health HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n",
    );
    assert!(
        two_blanks.starts_with("HTTP/1.1 400 Bad Request")
            && two_blanks.contains("too many leading blank lines"),
        "{two_blanks}"
    );

    // 32 KiB of leading newlines (2x MAX_HEAD_BYTES) is rejected instead of bypassed.
    let mut flood = "\n".repeat(32 * 1024);
    flood.push_str("GET /health HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n");
    let flood_reply = http(addr, &flood);
    assert!(
        flood_reply.starts_with("HTTP/1.1 400 Bad Request")
            && flood_reply.contains("too many leading blank lines"),
        "{flood_reply}"
    );

    // Non-UTF-8 bytes in a header line return 400 cleanly.
    let mut s = std::net::TcpStream::connect(addr).unwrap();
    s.set_read_timeout(Some(std::time::Duration::from_secs(2)))
        .unwrap();
    s.write_all(b"GET /health HTTP/1.1\r\nX-Bad: \xff\xfe\r\n\r\n")
        .unwrap();
    let mut reply = String::new();
    let _ = s.read_to_string(&mut reply);
    assert!(
        reply.starts_with("HTTP/1.1 400 Bad Request"),
        "expected 400 for invalid UTF-8 header: {reply:?}"
    );
}

/// A single per-request deadline covers headers and body: trickling bytes cannot extend it.
#[test]
fn test_http_whole_request_deadline_stops_trickling_headers_and_body() {
    let (api, _, _) = api(0);
    let timeouts = Timeouts {
        first_request: std::time::Duration::from_millis(500),
        request: std::time::Duration::from_millis(180),
        idle: std::time::Duration::from_secs(2),
        write: std::time::Duration::from_millis(250),
    };
    let server =
        ControlServer::start_with_timeouts("127.0.0.1:0".parse().unwrap(), api, false, timeouts)
            .unwrap();
    let addr = server.local_addr();

    // Trickle a header one byte every 25 ms (far faster than the 180 ms deadline per byte, but
    // slower than 180 ms overall). The server must cut off the connection.
    {
        let mut s = std::net::TcpStream::connect(addr).unwrap();
        s.set_read_timeout(Some(std::time::Duration::from_secs(2)))
            .unwrap();
        let req = b"GET /health HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n";
        let start = std::time::Instant::now();
        let mut closed_early = false;
        for b in req {
            if s.write_all(&[*b]).is_err() {
                closed_early = true;
                break;
            }
            if start.elapsed() > std::time::Duration::from_millis(450) {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(25));
        }
        let mut reply = String::new();
        let _ = s.read_to_string(&mut reply);
        assert!(
            closed_early || reply.is_empty(),
            "trickling header should have timed out, got reply={reply:?}"
        );
    }

    // Send headers immediately, then trickle the body one byte every 25 ms past the 180 ms deadline.
    {
        let mut s = std::net::TcpStream::connect(addr).unwrap();
        s.set_read_timeout(Some(std::time::Duration::from_secs(2)))
            .unwrap();
        let body = format!(
            r#"{{"targetPub":"{}","payload":"{}"}}"#,
            pub_b64(1),
            encode_url(b"hello")
        );
        let head = format!(
            "POST /send HTTP/1.1\r\nHost: 127.0.0.1\r\nX-IceBridge-Token: tok\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        );
        s.write_all(head.as_bytes()).unwrap();
        let start = std::time::Instant::now();
        let mut closed_early = false;
        for b in body.as_bytes() {
            if s.write_all(&[*b]).is_err() {
                closed_early = true;
                break;
            }
            if start.elapsed() > std::time::Duration::from_millis(450) {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(25));
        }
        let mut reply = String::new();
        let _ = s.read_to_string(&mut reply);
        assert!(
            closed_early || reply.is_empty(),
            "trickling body should have timed out, got reply={reply:?}"
        );
    }
}

/// Silent and unauthenticated connections expire after the short `first_request` timeout so they
/// cannot pin all `MAX_CONNECTIONS` slots, while an authenticated keep-alive connection survives
/// pauses longer than `first_request` (up to `idle`).
#[test]
fn test_http_short_first_request_timeout_and_authenticated_keep_alive() {
    let (api, _, _) = api(0);
    let timeouts = Timeouts {
        first_request: std::time::Duration::from_millis(120),
        request: std::time::Duration::from_millis(300),
        idle: std::time::Duration::from_secs(2),
        write: std::time::Duration::from_millis(250),
    };
    let server =
        ControlServer::start_with_timeouts("127.0.0.1:0".parse().unwrap(), api, false, timeouts)
            .unwrap();
    let addr = server.local_addr();

    // 1. Open MAX_CONNECTIONS (64) silent sockets and keep them open on the client side; the
    //    server must reap them after `first_request` (120 ms) so an authenticated client succeeds.
    let mut silent = Vec::with_capacity(MAX_CONNECTIONS);
    for _ in 0..MAX_CONNECTIONS {
        silent.push(std::net::TcpStream::connect(addr).unwrap());
    }
    // Wait long enough for the accept loop (20 ms) + first_request timeout (120 ms).
    std::thread::sleep(std::time::Duration::from_millis(350));
    let metrics = http(
        addr,
        "GET /metrics HTTP/1.1\r\nHost: 127.0.0.1\r\nX-IceBridge-Token: tok\r\nConnection: close\r\n\r\n",
    );
    drop(silent);
    assert!(
        metrics.starts_with("HTTP/1.1 200 OK"),
        "authenticated client should succeed once silent slots expire: {metrics:?}"
    );

    // 2. An unauthenticated `/health` (and percent-escaped `/%68ealth` with bogus token) must not
    //    escalate to the long `idle` timeout.
    for path in ["/health", "/%68ealth"] {
        let mut s = std::net::TcpStream::connect(addr).unwrap();
        s.set_read_timeout(Some(std::time::Duration::from_secs(2)))
            .unwrap();
        write!(
            s,
            "GET {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nX-IceBridge-Token: wrong\r\n\r\n"
        )
        .unwrap();
        let mut buf = [0u8; 256];
        let n = s.read(&mut buf).unwrap();
        assert!(
            std::str::from_utf8(&buf[..n])
                .unwrap()
                .starts_with("HTTP/1.1 200 OK"),
            "{path}"
        );
        // Pause past `first_request` (120 ms) but well under `idle` (2 s); server must close.
        std::thread::sleep(std::time::Duration::from_millis(260));
        let n2 = s.read(&mut buf).unwrap_or(0);
        assert_eq!(n2, 0, "unauthenticated {path} should have timed out");
    }

    // 3. An authenticated keep-alive connection survives a pause longer than `first_request`
    //    (250 ms > 120 ms, still under `idle` = 2 s) and serves a second request on the same socket.
    {
        let mut s = std::net::TcpStream::connect(addr).unwrap();
        s.set_read_timeout(Some(std::time::Duration::from_secs(2)))
            .unwrap();
        s.write_all(b"GET /metrics HTTP/1.1\r\nHost: 127.0.0.1\r\nX-IceBridge-Token: tok\r\n\r\n")
            .unwrap();
        let mut buf = [0u8; 1024];
        let n1 = s.read(&mut buf).unwrap();
        assert!(std::str::from_utf8(&buf[..n1])
            .unwrap()
            .starts_with("HTTP/1.1 200 OK"));

        std::thread::sleep(std::time::Duration::from_millis(250));

        s.write_all(
            b"GET /poll HTTP/1.1\r\nHost: 127.0.0.1\r\nX-IceBridge-Token: tok\r\nConnection: close\r\n\r\n",
        )
        .unwrap();
        let mut second = String::new();
        s.read_to_string(&mut second).unwrap();
        assert!(
            second.starts_with("HTTP/1.1 200 OK") && second.ends_with(r#"{"ok":true,"data":[]}"#),
            "authenticated keep-alive should survive pause > first_request: {second:?}"
        );
    }
}

/// A stalled reader that stops draining responses hits the write timeout instead of pinning a
/// worker thread indefinitely.
#[test]
fn test_http_write_timeout_releases_stalled_reader() {
    let (api, script, _) = api(0);
    // Populate 100 peers so each `GET /lookup?count=100` response is ~13 KiB.
    {
        let mut regs = script.registered.lock().unwrap();
        for i in 0..100u8 {
            regs.push(PeerRecord::new(
                [i; 32],
                format!("198.51.100.{}", i % 250),
                6889,
                Role::Both,
                1_700_000_000_000,
                Some("7.1.6".into()),
            ));
        }
    }
    let timeouts = Timeouts {
        first_request: std::time::Duration::from_millis(500),
        request: std::time::Duration::from_millis(500),
        idle: std::time::Duration::from_secs(2),
        write: std::time::Duration::from_millis(100),
    };
    let server =
        ControlServer::start_with_timeouts("127.0.0.1:0".parse().unwrap(), api, false, timeouts)
            .unwrap();
    let addr = server.local_addr();

    // Pipeline enough large responses (~4 MiB total) to fill the kernel TCP send/receive buffers
    // without reading a single byte back.
    let mut stalled = std::net::TcpStream::connect(addr).unwrap();
    stalled
        .set_write_timeout(Some(std::time::Duration::from_millis(200)))
        .unwrap();
    let req =
        b"GET /lookup?count=100 HTTP/1.1\r\nHost: 127.0.0.1\r\nX-IceBridge-Token: tok\r\n\r\n";
    for _ in 0..320 {
        if stalled.write_all(req).is_err() {
            break;
        }
    }
    // Wait past `write` (100 ms); the server must close the stalled connection cleanly rather than
    // hanging forever, and must continue serving fresh connections.
    std::thread::sleep(std::time::Duration::from_millis(350));
    let health = http(
        addr,
        "GET /health HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n",
    );
    assert!(health.starts_with("HTTP/1.1 200 OK"), "{health:?}");
    drop(stalled);
}

#[test]
fn java_control_errors_and_query_decoding() {
    let (api, _, _) = api(0);
    assert_eq!(api.handle("GET", "/%zz", None, b"").0, 400);
    for (path, body, error) in [
        ("/events?q=%a", "", "invalid request"),
        ("/poll?pub=%", "", "invalid request"),
        (
            "/consumer",
            r#"{"pub":"AQ","enabled":true}"#,
            "invalid identity, capacity, or pending work",
        ),
        (
            "/probe",
            r#"{"host":"localhost","port":"bad"}"#,
            "invalid request",
        ),
        (
            "/route",
            r#"{"pub":"!!","host":"x"}"#,
            "invalid base64: Illegal base64 character 21",
        ),
    ] {
        let (code, v) = call(
            &api,
            if body.is_empty() { "GET" } else { "POST" },
            path,
            body,
        );
        assert_eq!(code, 400);
        assert_eq!(error_of(&v), error);
    }
}

#[test]
fn events_filter_order_and_capacity() {
    let (api, _, _) = api(0);
    let events = |query: &str| {
        data_of(&call(&api, "GET", &format!("/events?{query}"), "").1)
            .as_arr()
            .unwrap()
            .to_vec()
    };
    let route = |i| {
        let body = format!(
            r#"{{"pub":"{}","host":"localhost","rudpPort":1}}"#,
            pub_b64(i)
        );
        assert_eq!(call(&api, "POST", "/route", &body).0, 200);
    };
    route(1);
    route(2);
    let e = events("level=info&category=invalid,REGISTRY&q=ROUT");
    assert_eq!(e.len(), 2);
    assert_eq!(
        e[0].get("peerPub").unwrap().as_str(),
        Some(pub_b64(2).as_str())
    );
    let stamp = e[0].get("timestampMs").unwrap().as_i64().unwrap();
    assert_eq!(events(&format!("since={stamp}&limit=0")), e[..1]);
    assert!(events(&format!("since={}", stamp + 1)).is_empty());
    assert_eq!(events("category=bad&level=bad&peer=aqeb").len(), 1);
    assert!(events("category=peer").is_empty());
    assert!(events("level=warn").is_empty());
    call(&api, "POST", "/send", "{}");
    assert_eq!(events("level=warn").len(), 1);
    for _ in 0..5000 {
        route(3);
    }
    assert!(events("peer=aqeb").is_empty());
    assert_eq!(events("").len(), 100);
    assert_eq!(events("limit=1234").len(), 1000);
}

#[test]
fn local_delivery_requires_a_registered_target() {
    use icebridge::runtime::App;
    let mut app = QueueApp::new(Arc::new(InboundQueue::new()));
    assert!(!app.deliver_local(&[1; 32], &[2; 32], b"data"));
}

#[test]
fn http_uses_first_token_and_checks_auth_before_body_limit() {
    let (api, _, _) = api(0);
    let server = ControlServer::start("127.0.0.1:0".parse().unwrap(), api, false).unwrap();
    for headers in [
        "X-IceBridge-Token: bad\r\nX-IceBridge-Token: tok",
        "Content-Length: 70000",
    ] {
        assert!(http(
            server.local_addr(),
            &format!("POST /send HTTP/1.0\r\n{headers}\r\n\r\n")
        )
        .starts_with("HTTP/1.1 401"));
    }
}

#[test]
fn java_lookup_includes_version_and_route_registration() {
    let (api, _, _) = api(0);
    let body = format!(
        r#"{{"pub":"{}","host":"127.0.0.1","rudpPort":1}}"#,
        pub_b64(1)
    );
    call(&api, "POST", "/route", &body);
    let v = call(&api, "GET", "/lookup", "").1;
    assert_eq!(
        data_of(&v).as_arr().unwrap()[0]
            .get("icebridgeVersion")
            .and_then(Value::as_str),
        Some("")
    );
    let v = call(&api, "GET", "/metrics", "").1;
    assert_eq!(
        data_of(&v).get("registrations").and_then(Value::as_i64),
        Some(1)
    );
}

/// Even a keep-alive client must release its backend before shutdown returns.
#[test]
fn shutdown_joins_keep_alive_workers() {
    let (api, backend, _) = api(0);
    let timeouts = Timeouts {
        request: Duration::from_secs(60),
        ..Timeouts::default()
    };
    let server =
        ControlServer::start_with_timeouts("127.0.0.1:0".parse().unwrap(), api, false, timeouts)
            .unwrap();
    let mut client = TcpStream::connect(server.local_addr()).unwrap();
    client
        .set_read_timeout(Some(Duration::from_secs(30)))
        .unwrap();
    client
        .write_all(b"GET /metrics HTTP/1.1\r\nHost: localhost\r\nX-IceBridge-Token: tok\r\n\r\n")
        .unwrap();
    // A malformed second request makes the worker send EOF and drain input.
    // Keep our write half open so only shutdown can finish that read promptly.
    client.write_all(b"invalid\r\n\r\n").unwrap();
    let mut replies = String::new();
    client.read_to_string(&mut replies).unwrap();
    assert!(replies.starts_with("HTTP/1.1 200") && replies.contains("HTTP/1.1 400"));
    let (done, wait) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        drop(server);
        done.send(()).unwrap();
    });
    wait.recv_timeout(Duration::from_secs(10))
        .expect("worker still reading");
    assert_eq!(Arc::strong_count(&backend), 1, "worker still owns backend");
}

/// Shutdown must wake an idle accept even when no new socket can be opened.
#[cfg(unix)]
#[test]
fn shutdown_without_spare_descriptors() {
    const CHILD: &str = "ICEBRIDGE_LIMIT_DESCRIPTORS";
    if std::env::var_os(CHILD).is_none() {
        let status = std::process::Command::new("sh")
            .args([
                "-c",
                r#"ulimit -n 64 && exec "$1" --exact shutdown_without_spare_descriptors"#,
                "sh",
            ])
            .arg(std::env::current_exe().unwrap())
            .env(CHILD, "1")
            .status()
            .unwrap();
        assert!(status.success());
        return;
    }
    let (api, _, _) = api(0);
    let server = ControlServer::start("127.0.0.1:0".parse().unwrap(), api, false).unwrap();
    assert!(http(server.local_addr(), "GET /health HTTP/1.0\r\n\r\n").starts_with("HTTP/1.1 200"));
    let node = spawn(
        Identity::from_seed(&[1; 32]),
        Config::default(),
        "127.0.0.1:0".parse().unwrap(),
        QueueApp::new(Arc::new(InboundQueue::new())),
    )
    .unwrap();
    let (done, wait) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let mut files = Vec::new();
        while let Ok(file) = std::fs::File::open("/dev/null") {
            files.push(file);
        }
        assert!(TcpStream::connect(server.local_addr()).is_err());
        node.poll();
        drop(server);
        node.shutdown();
        done.send(()).unwrap();
    });
    wait.recv_timeout(Duration::from_secs(10))
        .expect("shutdown blocked with no spare descriptors");
}
