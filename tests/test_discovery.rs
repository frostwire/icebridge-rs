//! LAN beacons, the host cache and the rendezvous names reproduce the Java behaviour.

mod common;

use common::vectors::{list, load, s, unhex};
use icebridge::hostcache::{HostCache, HostEntry};
use icebridge::lan::{decode, encode, is_private_lan_address, LanPeers, ENTRY_TTL_MS, MAX_ENTRIES};
use icebridge::rendezvous::{heartbeat_topic, topic_hash, IDENTITY_SALT};

#[test]
fn test_beacons_encode_and_decode_like_java() {
    let v = load("discovery.json");
    for c in list(&v["lan"], "encode") {
        let port = c["port"].as_u64().unwrap() as u16;
        assert_eq!(encode(port), unhex(s(c, "hex")));
    }
    let cases = list(&v["lan"], "decode");
    assert!(cases.len() > 20);
    for c in cases {
        let want = c["port"].as_i64().unwrap();
        let got = decode(&unhex(s(c, "hex"))).map_or(-1, i64::from);
        assert_eq!(got, want, "{}", s(c, "hex"));
    }
}

#[test]
fn test_private_lan_addresses_agree_with_java() {
    let v = load("discovery.json");
    for c in list(&v["lan"], "private") {
        let addr: std::net::IpAddr = s(c, "address").parse().unwrap();
        assert_eq!(
            is_private_lan_address(addr),
            c["private"].as_bool().unwrap(),
            "{addr}"
        );
    }
}

#[test]
fn test_lan_peers_expire_dedupe_and_stay_bounded() {
    let mut p = LanPeers::new();
    let lan = |n: u8| std::net::IpAddr::from([10, 0, (n / 250), n % 250]);
    p.on_datagram(lan(1), b"FWIB1 6889", 0);
    p.on_datagram(lan(1), b"FWIB1 6889", 5_000); // a repeat moves it to the newest place
    p.on_datagram(lan(2), b"FWIB1 6889", 6_000);
    p.on_datagram(lan(1), b"FWIB1 7000", 7_000); // a different port is a different endpoint
    assert_eq!(
        p.endpoints(7_000),
        vec![
            ("10.0.0.1".to_string(), 6889),
            ("10.0.0.2".to_string(), 6889),
            ("10.0.0.1".to_string(), 7000),
        ]
    );
    assert_eq!(p.endpoints(5_000 + ENTRY_TTL_MS).len(), 3);
    assert_eq!(p.endpoints(5_000 + ENTRY_TTL_MS + 1).len(), 2);
    assert_eq!(p.endpoints(7_000 + ENTRY_TTL_MS + 1).len(), 0);
    for n in 0..200u8 {
        p.on_datagram(lan(n), b"FWIB1 6889", 1_000_000);
    }
    assert_eq!(p.endpoints(1_000_000).len(), MAX_ENTRIES.min(200));
}

fn entries_of(c: &serde_json::Value) -> Vec<HostEntry> {
    list(c, "entries")
        .iter()
        .map(|e| HostEntry {
            host: s(e, "host").to_string(),
            port: e["port"].as_i64().unwrap() as i32,
            role: e["has_role"]
                .as_bool()
                .unwrap()
                .then(|| s(e, "role").to_string()),
            last_success_ms: e["last_success"].as_i64().unwrap(),
            failures: e["failures"].as_u64().unwrap() as u32,
        })
        .collect()
}

#[test]
fn test_host_cache_files_parse_like_java() {
    let v = load("discovery.json");
    for c in list(&v["hostcache"], "parse") {
        assert_eq!(
            HostCache::parse(s(c, "text")).entries(),
            entries_of(c),
            "{:?}",
            s(c, "text")
        );
    }
}

#[test]
fn test_host_cache_operations_and_file_match_java() {
    let v = load("discovery.json");
    let h = &v["hostcache"];
    assert_eq!(
        h["max_failures"].as_u64().unwrap() as u32,
        icebridge::hostcache::MAX_CONSECUTIVE_FAILURES
    );
    let mut cache = HostCache::default();
    let steps = list(h, "steps");
    let results = list(h, "results");
    for (step, expected) in steps.iter().zip(results) {
        let step = step.as_str().unwrap();
        let p: Vec<&str> = step.split(' ').collect();
        let port: i32 = p[2].parse().unwrap();
        if p[0] == "add" {
            let role = p.get(3).copied().filter(|r| !r.is_empty());
            cache.add_or_update(p[1], port, role);
        } else {
            assert_eq!(
                cache.mark_failure(p[1], port),
                expected.as_bool().unwrap(),
                "{step}"
            );
        }
    }
    assert_eq!(cache.to_text(), s(h, "saved"));
}

#[test]
fn test_host_cache_success_tracking_and_file_round_trip() {
    let mut c = HostCache::default();
    c.mark_success("a", 80, Some("BOTH"), 1_000);
    c.mark_success("a", 80, None, 2_000);
    assert_eq!(c.entries()[0].role.as_deref(), Some("BOTH"));
    assert_eq!(c.entries()[0].last_success_ms, 2_000);
    c.mark_success("a", 80, Some("CLIENT"), 3_000);
    assert_eq!(c.entries()[0].role.as_deref(), Some("CLIENT"));
    c.mark_success("", 80, None, 1);
    c.mark_success("z", 0, None, 1);
    c.mark_success_if_known("nope", 1, 5);
    c.add_or_update("b", 81, Some("FORWARDER"));
    c.add_or_update("b", 81, Some("BOTH"));
    c.mark_failure("b", 81);
    c.mark_success_if_known("b", 81, 4_000);
    assert_eq!(
        (c.entries()[1].last_success_ms, c.entries()[1].failures),
        (4_000, 0)
    );
    assert_eq!(c.entries().len(), 2);
    assert_eq!(c.pingable(2_000, 5_000).len(), 1);
    let dir = std::env::temp_dir().join(format!("icebridge-hostcache-test-{}", std::process::id()));
    let path = dir.join("nested/icebridge_host_cache.txt");
    c.save(&path).unwrap();
    assert_eq!(HostCache::load(&path), c);
    // A path that cannot be written is an error and leaves nothing behind.
    let blocked = dir.join("nested/icebridge_host_cache.txt/child");
    assert!(c.save(&blocked).is_err());
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn test_rendezvous_topics_agree_with_java() {
    let v = load("discovery.json");
    let t = &v["topics"];
    assert_eq!(s(t, "salt"), IDENTITY_SALT);
    for c in list(t, "topics") {
        assert_eq!(topic_hash(s(c, "topic")).to_vec(), unhex(s(c, "sha1")));
    }
    for c in list(t, "heartbeats") {
        let name = heartbeat_topic(c["epoch_ms"].as_i64().unwrap());
        assert_eq!(name, s(c, "topic"));
        assert_eq!(topic_hash(&name).to_vec(), unhex(s(c, "sha1")));
    }
}

#[test]
fn test_beacons_find_each_other_over_udp() {
    use icebridge::lan::runner::LanBeacon;
    let listener = LanBeacon::start(7001, 0, vec![], false, |_| true).unwrap();
    let target = std::net::SocketAddr::from(([127, 0, 0, 1], listener.local_port()));
    let announcer = LanBeacon::start(7002, 0, vec![target], false, |_| true).unwrap();
    assert_ne!(announcer.local_port(), listener.local_port());
    let mut heard = Vec::new();
    for _ in 0..60 {
        heard = listener.endpoints();
        if !heard.is_empty() {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    assert_eq!(heard, vec![("127.0.0.1".to_string(), 7002)]);
    // A sender the acceptance rule refuses is not remembered (loopback is not a private LAN).
    let strict = LanBeacon::start(
        7003,
        0,
        vec![],
        false,
        icebridge::lan::is_private_lan_address,
    )
    .unwrap();
    let to_strict = std::net::SocketAddr::from(([127, 0, 0, 1], strict.local_port()));
    let _noise = LanBeacon::start(7004, 0, vec![to_strict], false, |_| true).unwrap();
    std::thread::sleep(std::time::Duration::from_millis(500));
    assert!(strict.endpoints().is_empty());
    // Several beacons can share a port.
    assert!(LanBeacon::start(7005, strict.local_port(), vec![], false, |_| true).is_ok());
}
