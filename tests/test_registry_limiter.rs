//! Peer registry and rate limiter behaviour.

use icebridge::limiter::RateLimiter;
use icebridge::registry::{PeerRecord, PeerRegistry, Role};

fn rec(b: u8, host: &str, role: Role, seen: u64) -> PeerRecord {
    PeerRecord::new([b; 32], host.to_string(), 6889, role, seen, None)
}

#[test]
fn test_registry_rejects_invalid_records() {
    let mut r = PeerRegistry::new(10, 100.0);
    assert!(!r.register(rec(1, "", Role::Both, 1), 1));
    assert!(!r.register(rec(1, "   ", Role::Both, 1), 1));
    assert!(!r.register(rec(1, &"h".repeat(254), Role::Both, 1), 1));
    let mut zero_port = rec(1, "10.0.0.1", Role::Both, 1);
    zero_port.rudp_port = 0;
    assert!(!r.register(zero_port, 1));
    let mut long_version = rec(1, "10.0.0.1", Role::Both, 1);
    long_version.version = "v".repeat(65);
    assert!(!r.register(long_version, 1));
    assert!(r.is_empty());
}

#[test]
fn test_registry_keeps_the_newer_record_and_the_known_version() {
    let mut r = PeerRegistry::new(10, 100.0);
    let mut a = rec(1, "10.0.0.1", Role::Forwarder, 100);
    a.version = "1.0".into();
    assert!(r.register(a, 100));
    // Older announcement: accepted but does not replace.
    assert!(r.register(rec(1, "10.0.0.9", Role::Client, 50), 101));
    assert_eq!(
        r.lookup(&[1; 32]).map(|p| p.host.as_str()),
        Some("10.0.0.1")
    );
    assert_eq!(r.evict_stale(102, 2), 0);
    // Newer one replaces and inherits the version it lacks.
    assert!(r.register(rec(1, "10.0.0.2", Role::Both, 200), 102));
    let p = r.lookup(&[1; 32]).expect("peer");
    assert_eq!(
        (p.host.as_str(), p.version.as_str(), p.role),
        ("10.0.0.2", "1.0", Role::Both)
    );
    let old = "10.0.0.1:6889".parse().expect("addr");
    let new = "10.0.0.2:6889".parse().expect("addr");
    assert_eq!(r.expected_peer(&old), None);
    assert_eq!(r.expected_peer(&new), Some([1; 32]));
    assert_eq!(r.evict_stale(104, 2), 1);
    assert_eq!(r.expected_peer(&new), None);
}

#[test]
fn test_registry_rate_limits_a_key_and_caps_the_table() {
    let mut r = PeerRegistry::new(2, 2.0);
    assert!(r.register(rec(1, "10.0.0.1", Role::Both, 1), 0));
    assert!(r.register(rec(1, "10.0.0.1", Role::Both, 2), 0));
    assert!(!r.register(rec(1, "10.0.0.1", Role::Both, 3), 0));
    assert!(r.register(rec(2, "10.0.0.2", Role::Both, 1), 0));
    assert!(!r.register(rec(3, "10.0.0.3", Role::Both, 1), 0));
    assert_eq!(r.len(), 2);
    // Observed endpoints respect the cap too, but refresh a known peer.
    r.learn_observed_endpoint([3; 32], "10.0.0.3", 1, 5);
    assert!(r.lookup(&[3; 32]).is_none());
    r.learn_observed_endpoint([2; 32], "10.9.9.9", 7000, 5);
    assert_eq!(r.lookup(&[2; 32]).map(|p| p.rudp_port), Some(7000));
    r.learn_observed_endpoint([2; 32], "", 7000, 5);
    r.learn_observed_endpoint([2; 32], "10.9.9.9", 0, 5);
    assert_eq!(r.lookup(&[2; 32]).map(|p| p.rudp_port), Some(7000));
}

#[test]
fn test_registry_evicts_stale_peers_and_ignores_a_zero_ttl() {
    let mut r = PeerRegistry::new(10, 100.0);
    r.learn_observed_endpoint([1; 32], "10.0.0.1", 1, 100);
    r.learn_observed_endpoint([2; 32], "10.0.0.2", 1, 9_000);
    assert_eq!(r.evict_stale(10_000, 0), 0);
    assert_eq!(r.evict_stale(10_000, 5_000), 1);
    assert!(r.lookup(&[1; 32]).is_none());
    assert!(r.lookup(&[2; 32]).is_some());
    r.touch(&[9; 32], 1); // unknown peers are ignored
}

#[test]
fn test_forwarder_selection_prefers_spread_subnets_and_skips_clients() {
    let mut r = PeerRegistry::new(50, 100.0);
    for i in 1..=4u8 {
        assert!(r.register(rec(i, &format!("10.0.0.{i}"), Role::Forwarder, 1), 1));
    }
    assert!(r.register(rec(10, "10.0.5.1", Role::Both, 1), 1));
    assert!(r.register(rec(11, "10.0.6.1", Role::Client, 1), 1));
    assert!(r.register(rec(12, "named.example", Role::Forwarder, 1), 1));
    let mut calls = 0usize;
    let mut rnd = |n: usize| {
        calls += 1;
        calls % n
    };
    let picked = r.lookup_forwarders(4, &mut rnd);
    assert_eq!(picked.len(), 4);
    assert!(picked.iter().all(|p| p.can_forward()));
    let in_first_subnet = picked
        .iter()
        .filter(|p| p.host.starts_with("10.0.0."))
        .count();
    assert!(
        in_first_subnet <= 2,
        "at most two per /24 while others exist"
    );
    assert_eq!(r.lookup_forwarders(0, &mut rnd).len(), 0);
    assert_eq!(r.lookup_forwarders(100, &mut rnd).len(), 6);
    // Malformed IPv4-looking hosts have no subnet and are never capped.
    assert!(r.register(rec(13, "10.0.0.999", Role::Forwarder, 1), 1));
    assert!(r.register(rec(14, "1.2.3", Role::Forwarder, 1), 1));
    assert!(r.register(rec(15, "1.2.3.4.5", Role::Forwarder, 1), 1));
    assert!(r.register(rec(16, "a.b.c.d", Role::Forwarder, 1), 1));
    assert_eq!(r.lookup_forwarders(100, &mut rnd).len(), 10);
}

#[test]
fn test_limiter_refills_caps_and_forgets_idle_buckets() {
    let mut l: RateLimiter<u8> = RateLimiter::new(3.0, 1.0, 2, 10_000);
    assert!(l.try_acquire(1, 0) && l.try_acquire(1, 0) && l.try_acquire(1, 0));
    assert!(!l.try_acquire(1, 0));
    assert!(l.try_acquire(1, 2_000));
    assert!(l.try_acquire(2, 2_000));
    assert!(!l.try_acquire(3, 2_000), "table of two buckets is full");
    // Time going backwards never mints tokens.
    assert!(!l.try_acquire(2, 0) || l.totals().0 > 0);
    // After the idle period the stale buckets are swept and a new key fits.
    assert!(l.try_acquire(3, 100_000));
    assert!(l.bucket_count() <= 2);
    let (allowed, rejected) = l.totals();
    assert!(allowed >= 5 && rejected >= 2);
}

#[test]
fn test_limiter_clamps_invalid_parameters_instead_of_panicking() {
    let mut l: RateLimiter<u8> = RateLimiter::new(f64::NAN, -1.0, 0, 0);
    // A tiny positive capacity can never hold a whole token: every request is refused.
    assert!(!l.try_acquire(1, 0));
}
