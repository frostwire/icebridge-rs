//! The peer directory: who is live, who may be verified, who is chosen to receive a search.

use icebridge::app::digest::{tokenize, IndexDigest};
use icebridge::app::directory::{
    caps, meets_difficulty, Directory, AFFIRM_TTL_MS, CONTACT_TTL_MS, MAX_FAILURES,
};
use icebridge::identity::Identity;
use std::collections::HashSet;

fn key(i: u8) -> [u8; 32] {
    [i; 32]
}

fn rng() -> impl FnMut() -> u64 {
    let mut state = 0x1234_5678_9abc_def1u64;
    move || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state
    }
}

#[test]
fn test_capabilities_compose_and_roles_map_to_defaults() {
    assert!(caps::has(caps::DEFAULT_BOTH, caps::RELAY | caps::SEARCH));
    assert!(!caps::has(caps::DEFAULT_PEER, caps::RELAY));
    assert_eq!(caps::from_role("Forwarder"), caps::DEFAULT_FORWARDER);
    assert_eq!(caps::from_role("client"), caps::DEFAULT_PEER);
    assert_eq!(caps::from_role("both"), caps::DEFAULT_BOTH);
    assert_eq!(caps::from_role("anything else"), caps::DEFAULT_BOTH);
    assert_eq!(caps::PUBLIC_CATALOG, 128);
}

#[test]
fn test_peers_are_live_for_a_while_after_contact_or_announcement() {
    let mut d = Directory::new(8, 0);
    d.apply_peer_meta(&key(1), caps::NONE, 1_000);
    assert_eq!(d.live_count(1_000 + CONTACT_TTL_MS), 1);
    assert_eq!(d.live_count(1_000 + CONTACT_TTL_MS + 1), 0);
    d.mark_contact(&key(1), 50_000);
    assert_eq!(d.live_count(50_000 + CONTACT_TTL_MS), 1);
    d.record_failure(&key(9)); // unknown: nothing happens
    for _ in 0..MAX_FAILURES {
        d.record_failure(&key(1));
    }
    assert_eq!(d.live_count(50_000), 0, "five failures");
    d.mark_contact(&key(1), 60_000);
    assert_eq!(d.live_count(60_000), 1, "contact forgives");
    // An entry that was only announced (never contacted) lives for the shorter time.
    let mut d = Directory::new(8, 0);
    d.set_index_digest(&key(2), &IndexDigest::build(&["alpha"], 64).to_bytes(), 0);
    // A contact stamp of 0 means never contacted: the shorter announcement lifetime applies.
    assert_eq!(d.get(&key(2)).map(|e| e.last_contact_ms), Some(0));
    assert_eq!(d.live_count(AFFIRM_TTL_MS), 1);
    assert_eq!(d.live_count(AFFIRM_TTL_MS + 1), 0);
}

#[test]
fn test_only_keys_that_meet_the_difficulty_become_verified_entries() {
    let id = Identity::from_seed(&[1; 32]);
    let bits = id.difficulty();
    assert!(meets_difficulty(id.public(), bits));
    assert!(!meets_difficulty(id.public(), bits + 1));
    let mut strict = Directory::new(8, bits + 1);
    strict.apply_peer_meta(id.public(), caps::RELAY, 0);
    strict.set_index_digest(
        id.public(),
        &IndexDigest::build(&["alpha"], 64).to_bytes(),
        0,
    );
    strict.set_cluster_digest(
        id.public(),
        &IndexDigest::build(&["alpha"], 64).to_bytes(),
        0,
    );
    assert!(strict.is_empty());
    let mut lax = Directory::new(8, bits);
    lax.apply_peer_meta(id.public(), caps::RELAY, 0);
    assert_eq!(lax.len(), 1);
}

#[test]
fn test_the_oldest_entry_is_evicted_when_the_table_is_full() {
    let mut d = Directory::new(3, 0);
    for (i, t) in [(1u8, 10u64), (2, 20), (3, 30), (4, 40)] {
        d.apply_peer_meta(&key(i), 0, t);
    }
    assert_eq!(d.len(), 3);
    assert!(d.get(&key(1)).is_none() && d.get(&key(4)).is_some());
    // Updating a known peer does not evict anyone.
    d.apply_peer_meta(&key(2), caps::RELAY, 50);
    assert_eq!(d.len(), 3);
    assert_eq!(
        Directory::new(0, 0).len(),
        0,
        "a table of zero is a table of one"
    );
}

/// Recent contact keeps the oldest peer and its digest in a full directory.
#[test]
fn recent_contact_preserves_the_oldest_peer_and_its_digest() {
    let mut d = Directory::new(3, 0);
    for (i, t) in [(1, 10), (2, 20), (3, 30)] {
        d.apply_peer_meta(&key(i), caps::NONE, t);
    }
    let digest = IndexDigest::build(&["alpha"], 64);
    d.set_index_digest(&key(1), &digest.to_bytes(), 35);
    d.mark_contact(&key(1), 40);
    d.apply_peer_meta(&key(4), caps::NONE, 50);

    let peer = d
        .get(&key(1))
        .expect("recently contacted peer 1 was evicted");
    assert_eq!(peer.index_digest, Some(digest));
    assert!(d.get(&key(2)).is_none());
}

#[test]
fn test_digests_are_set_cleared_and_checked() {
    let mut d = Directory::new(8, 0);
    let frame = IndexDigest::build(&["ubuntu desktop"], 4096).to_bytes();
    // A malformed frame creates nothing; an empty frame for an unknown peer is a no-op.
    d.set_index_digest(&key(1), b"junk", 5);
    d.set_index_digest(&key(1), &[], 5);
    assert!(d.is_empty());
    // A valid one creates and verifies the sender.
    d.set_index_digest(&key(1), &frame, 5);
    assert!(d.get(&key(1)).unwrap().verified);
    assert_eq!(d.digest_count(5), 1);
    // Setting it on a known, never-contacted peer stamps the contact.
    d.apply_peer_meta(&key(2), caps::SEARCH, 0);
    d.set_index_digest(&key(2), &frame, 7);
    assert!(d.get(&key(2)).unwrap().last_contact_ms > 0);
    d.set_index_digest(&key(2), &[], 8);
    assert!(d.get(&key(2)).unwrap().index_digest.is_none());
    // Cluster digests: malformed ignored, valid stored on new and known peers.
    d.set_cluster_digest(&key(3), b"junk", 9);
    assert!(d.get(&key(3)).is_none());
    let cluster = IndexDigest::aggregate(&[IndexDigest::build(&["ubuntu"], 4096)]).to_bytes();
    d.set_cluster_digest(&key(3), &cluster, 9);
    d.set_cluster_digest(&key(2), &cluster, 9);
    assert!(d.get(&key(3)).unwrap().cluster_digest.is_some());
    assert!(d.get(&key(2)).unwrap().cluster_digest.is_some());
    assert!(
        d.cluster_allows(&key(1), &["absent".to_string()]),
        "a known peer without a cluster digest is not filtered"
    );
    let tokens = vec!["ubuntu".to_string()];
    assert!(d.cluster_allows(&key(3), &tokens));
    assert!(!d.cluster_allows(&key(3), &["zzzzzzz".to_string()]));
    assert!(
        d.cluster_allows(&key(77), &tokens),
        "an unknown peer is not filtered"
    );
    assert!(
        d.cluster_allows(&key(3), &[]),
        "an empty query is not filtered"
    );
    // Capabilities updates keep the digest and verify.
    d.apply_peer_meta(&key(1), caps::DEFAULT_PEER, 11);
    assert!(d.get(&key(1)).unwrap().index_digest.is_some());
}

#[test]
fn test_leaf_digests_exclude_relays_and_the_dead() {
    let mut d = Directory::new(8, 0);
    let frame = |t: &str| IndexDigest::build(&[t], 64).to_bytes();
    d.set_index_digest(&key(1), &frame("alpha"), 0);
    d.apply_peer_meta(&key(1), caps::SEARCH, 0);
    d.set_index_digest(&key(2), &frame("bravo"), 0);
    d.apply_peer_meta(&key(2), caps::RELAY, 0);
    d.set_index_digest(&key(3), &frame("charlie"), 0);
    d.apply_peer_meta(&key(3), caps::SEARCH, 0);
    d.set_spam(&key(9), true); // unknown: nothing
    d.set_trust(&key(9), 1.0);
    assert_eq!(d.leaf_index_digests(0).len(), 2);
    assert_eq!(d.leaf_index_digests(CONTACT_TTL_MS + 1).len(), 0);
}

#[test]
fn test_holders_are_ranked_by_match_count_then_trust_and_exclusions_apply() {
    let mut d = Directory::new(16, 0);
    let digest = |texts: &[&str]| IndexDigest::build(texts, 4096).to_bytes();
    // Three peers whose digests route "ubuntu desktop image"; 1 has all three tokens, 2 and 3 two
    // of them (two of three are enough to route).
    d.set_index_digest(&key(1), &digest(&["ubuntu desktop image"]), 0);
    d.set_index_digest(&key(2), &digest(&["ubuntu desktop"]), 0);
    d.set_index_digest(&key(3), &digest(&["ubuntu image"]), 0);
    d.set_index_digest(&key(4), &digest(&["fedora"]), 0);
    d.set_trust(&key(3), 5.0);
    let none = HashSet::new();
    let got = d.matching_holders("ubuntu desktop image", 10, &none, 0);
    assert_eq!(
        got,
        vec![key(1), key(3), key(2)],
        "most tokens first, then trust"
    );
    assert_eq!(
        d.matching_holders("ubuntu desktop image", 1, &none, 0),
        vec![key(1)]
    );
    let exclude: HashSet<[u8; 32]> = [key(1)].into();
    assert_eq!(
        d.matching_holders("ubuntu desktop image", 10, &exclude, 0)[0],
        key(3)
    );
    assert!(d.matching_holders("", 10, &none, 0).is_empty());
    assert!(d.matching_holders("ubuntu", 0, &none, 0).is_empty());
    assert!(d.matching_holders("zzzzzzzz", 10, &none, 0).is_empty());
    d.set_spam(&key(1), true);
    assert!(!d
        .matching_holders("ubuntu desktop image", 10, &none, 0)
        .contains(&key(1)));
}

#[test]
fn test_sampling_respects_capabilities_exclusions_limits_and_trust() {
    let mut d = Directory::new(64, 0);
    for i in 1..=10u8 {
        d.apply_peer_meta(&key(i), if i <= 5 { caps::RELAY } else { caps::SEARCH }, 0);
    }
    let none = HashSet::new();
    let mut r = rng();
    let relays = d.sample_verified(20, &none, caps::RELAY, 0, &mut r);
    assert_eq!(relays.len(), 5);
    assert!(relays.iter().all(|k| k[0] <= 5));
    let exclude: HashSet<[u8; 32]> = [key(1), key(2)].into();
    assert_eq!(
        d.sample_verified(20, &exclude, caps::RELAY, 0, &mut r)
            .len(),
        3
    );
    assert_eq!(d.sample_verified(3, &none, caps::NONE, 0, &mut r).len(), 3);
    assert!(d
        .sample_verified(3, &none, caps::NONE, CONTACT_TTL_MS + 1, &mut r)
        .is_empty());
    d.set_spam(&key(3), true);
    assert!(!d
        .sample_verified(20, &none, caps::NONE, 0, &mut r)
        .contains(&key(3)));
    // A heavily trusted peer is picked first far more often than not.
    d.set_trust(&key(7), 1_000.0);
    let mut first = 0;
    for _ in 0..200 {
        if d.sample_verified(1, &none, caps::NONE, 0, &mut r)[0] == key(7) {
            first += 1;
        }
    }
    assert!(first > 150, "trusted peer led {first} of 200 draws");
}

/// Holder selection agrees with separate routing and scoring across mixed filter sizes.
#[test]
fn holders_match_public_digest_checks_in_rank_order() {
    use std::cmp::Reverse;

    let keywords = "Alpha béta gamma alpha";
    let tokens = tokenize(keywords);
    let mut directory = Directory::new(64, 0);
    let mut expected = Vec::new();
    let mut id = 0;
    let noise: Vec<_> = (0..1024).map(|i| format!("other{i}")).collect();
    for power in 6..=14 {
        let bytes = 1 << power;
        let unrelated = IndexDigest::build(&noise, bytes);
        if bytes == 64 {
            assert!(
                unrelated.routes(&tokens),
                "small filter gives a false positive"
            );
        }
        for digest in [
            IndexDigest::build(&["alpha"], bytes),
            IndexDigest::build(&["beta gamma"], bytes),
            IndexDigest::build(&[keywords], bytes),
            unrelated,
        ] {
            id += 1;
            let peer = key(id);
            let trust = id % 3;
            directory.set_index_digest(&peer, &digest.to_bytes(), 1);
            directory.set_trust(&peer, f64::from(trust));
            if digest.routes(&tokens) {
                expected.push((Reverse(digest.match_count(&tokens)), Reverse(trust), peer));
            }
        }
    }
    expected.sort_unstable();
    let ranked: Vec<_> = expected.into_iter().map(|(_, _, peer)| peer).collect();
    assert_eq!(
        directory.matching_holders(keywords, 64, &HashSet::new(), 1),
        ranked
    );
}
