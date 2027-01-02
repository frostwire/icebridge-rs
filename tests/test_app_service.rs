//! The application service: two services wired together in memory answer each other's searches,
//! catalog browses and metadata fetches under the rules FrostWire enforces.

mod common;

use common::{easy, Sim};

use icebridge::app::catalog::BrowseRequest;
use icebridge::app::digest::{tokenize, IndexDigest};
use icebridge::app::directory::caps;
use icebridge::app::metadata::{self, MetadataRequest};
use icebridge::app::search::{Row, SearchRequest, SearchResponse};
use icebridge::app::service::{
    Event, LocalIndex, LocalTorrent, Outbound, Service, ServiceConfig, MAX_HELD_SEARCH_BYTES,
    MAX_HOLDERS, MAX_SEARCH_BYTES,
};
use icebridge::identity::Identity;
use icebridge::registry::{PeerRecord, Role};
use icebridge::wire::{mesh, node_meta, relay};
use std::collections::HashMap;

const NOW_MS: u64 = 1_000_000;
const WALL: i64 = 1_764_806_400;

#[derive(Default)]
struct Index {
    torrents: Vec<LocalTorrent>,
    files: HashMap<[u8; 20], Vec<u8>>,
    private: Vec<[u8; 20]>,
}

impl LocalIndex for Index {
    fn search(&self, keywords: &str, limit: usize) -> Vec<LocalTorrent> {
        let q = tokenize(keywords);
        self.torrents
            .iter()
            .filter(|t| {
                let n = tokenize(&t.name);
                !q.is_empty() && q.iter().all(|x| n.contains(x))
            })
            .take(limit)
            .cloned()
            .collect()
    }
    fn list_all(&self) -> Vec<LocalTorrent> {
        self.torrents.clone()
    }
    fn torrent_bytes(&self, ih: &[u8; 20]) -> Option<Vec<u8>> {
        self.files.get(ih).cloned()
    }
    fn is_publicly_shared(&self, ih: &[u8; 20]) -> bool {
        !self.private.contains(ih)
    }
}

fn torrent(i: u8, name: &str) -> LocalTorrent {
    LocalTorrent {
        info_hash: [i; 20],
        name: name.into(),
        size_bytes: i64::from(i) * 100,
        file_count: 1,
        publisher: [200; 32],
        publisher_node_id: Some([i; 20]),
        matched_file: i.is_multiple_of(2).then(|| "inner/file.bin".to_string()),
    }
}

fn config() -> ServiceConfig {
    ServiceConfig {
        identity_difficulty: 0,
        ..ServiceConfig::default()
    }
}

fn service(seed: u8, index: Index, cfg: ServiceConfig) -> Service<Index> {
    Service::new(
        Identity::from_seed(&[seed; 32]),
        index,
        cfg,
        u64::from(seed),
    )
}

fn big_index() -> Index {
    let mut index = Index::default();
    for i in 0..13u8 {
        index
            .torrents
            .push(torrent(i + 1, &format!("Ubuntu image {i}")));
    }
    index.torrents.push(torrent(50, "Fedora"));
    index
}

/// Deliver what `from` queued to whichever of `a` and `b` it is addressed to.
fn pump(a: &mut Service<Index>, b: &mut Service<Index>) {
    for _ in 0..10 {
        let from_a = a.take_outbound();
        let from_b = b.take_outbound();
        if from_a.is_empty() && from_b.is_empty() {
            return;
        }
        for o in from_a {
            assert_eq!(&o.target, b.public());
            b.on_message(a.public(), &o.payload, NOW_MS, WALL);
        }
        for o in from_b {
            assert_eq!(&o.target, a.public());
            a.on_message(b.public(), &o.payload, NOW_MS, WALL);
        }
    }
}

fn wrap(protocol: u16, payload: &[u8]) -> Vec<u8> {
    let mut out = vec![0u8; mesh::HEADER_LENGTH + payload.len()];
    let n = mesh::encode(&mut out, protocol, payload).unwrap();
    out.truncate(n);
    out
}

fn send_search(
    server: &mut Service<Index>,
    from: &Identity,
    request: &SearchRequest,
) -> Vec<Outbound> {
    server.on_message(
        from.public(),
        &wrap(mesh::SEARCH, request.to_json().as_bytes()),
        NOW_MS,
        WALL,
    );
    server.take_outbound()
}

#[test]
fn test_a_search_is_answered_in_signed_chunks_and_collected_by_the_client() {
    let mut client = service(1, Index::default(), config());
    let mut server = service(2, big_index(), config());
    let target = *server.public();
    let nonce = client
        .search("ubuntu", 25, 1, &[target], NOW_MS, WALL, 10_000)
        .unwrap();
    pump(&mut client, &mut server);
    let events = client.take_events();
    match events.as_slice() {
        [Event::SearchResults {
            nonce: n,
            responder,
            rows,
        }] => {
            assert_eq!((n, responder), (&nonce, &target));
            assert_eq!(rows.len(), 13, "13 Ubuntu rows, not the Fedora one");
            assert_eq!(rows[0].matched_file, None);
            assert_eq!(rows[1].matched_file.as_deref(), Some("inner/file.bin"));
            assert!(rows.iter().all(|r| !r.public_catalog));
        }
        other => panic!("{other:?}"),
    }
    assert!(
        client.directory().get(&target).is_none(),
        "contact is only recorded for known peers"
    );
}

#[test]
fn test_seeder_endpoints_and_the_catalog_flag_ride_along() {
    let mut client = service(1, Index::default(), config());
    let cfg = ServiceConfig {
        seeder_endpoints: vec!["10.0.0.1:6881".into()],
        public_catalog: true,
        ..config()
    };
    let mut server = service(2, big_index(), cfg);
    client
        .search("fedora", 5, 1, &[*server.public()], NOW_MS, WALL, 10_000)
        .unwrap();
    pump(&mut client, &mut server);
    match client.take_events().as_slice() {
        [Event::SearchResults { rows, .. }] => {
            assert_eq!(rows[0].seeder_endpoints, ["10.0.0.1:6881"]);
            assert!(rows[0].public_catalog);
        }
        other => panic!("{other:?}"),
    }
}

#[test]
fn test_private_torrents_are_never_revealed() {
    let mut index = big_index();
    index.private = (1..=13).map(|i| [i; 20]).collect();
    let mut client = service(1, Index::default(), config());
    let mut server = service(2, index, config());
    client
        .search("ubuntu", 25, 1, &[*server.public()], NOW_MS, WALL, 10_000)
        .unwrap();
    pump(&mut client, &mut server);
    match client.take_events().as_slice() {
        [Event::SearchResults { rows, .. }] => assert!(rows.is_empty()),
        other => panic!("{other:?}"),
    }
}

#[test]
fn test_hostile_search_requests_get_no_answer() {
    let requester = Identity::from_seed(&[1; 32]);
    let mut server = service(2, big_index(), config());
    let ok = SearchRequest::sign(&requester, "ubuntu", 25, 1, [1; 32], WALL);
    // Baseline: answered.
    assert!(!send_search(&mut server, &requester, &ok).is_empty());
    // A replay of the same request is not answered twice.
    assert!(send_search(&mut server, &requester, &ok).is_empty());
    // ttl 0, a stale timestamp and a tampered request are dropped.
    let mut stale = SearchRequest::sign(&requester, "ubuntu", 25, 1, [2; 32], WALL - 1000);
    assert!(send_search(&mut server, &requester, &stale).is_empty());
    stale = SearchRequest::sign(&requester, "ubuntu", 25, 1, [3; 32], WALL);
    stale.keywords = "fedora".into();
    assert!(
        send_search(&mut server, &requester, &stale).is_empty(),
        "bad signature"
    );
    let dead = SearchRequest::sign(&requester, "ubuntu", 25, 0, [4; 32], WALL);
    assert!(send_search(&mut server, &requester, &dead).is_empty());
    // A request that already passed through this node is a loop.
    let hopped = SearchRequest::sign(&requester, "ubuntu", 25, 3, [5; 32], WALL)
        .with_next_hop(server.public(), 2)
        .unwrap();
    assert!(send_search(&mut server, &requester, &hopped).is_empty());
    // A known spammer is ignored.
    server
        .directory_mut()
        .apply_peer_meta(requester.public(), 0, NOW_MS);
    server.directory_mut().set_spam(requester.public(), true);
    let spam = SearchRequest::sign(&requester, "ubuntu", 25, 1, [6; 32], WALL);
    assert!(send_search(&mut server, &requester, &spam).is_empty());
    // Garbage and wrong protocols are consumed silently.
    assert!(server.on_message(requester.public(), b"garbage", NOW_MS, WALL));
    assert!(server.on_message(
        requester.public(),
        &wrap(mesh::CHAT, b"hello"),
        NOW_MS,
        WALL
    ));
    assert!(server.on_message(
        requester.public(),
        &wrap(mesh::SEARCH, b"{not json"),
        NOW_MS,
        WALL
    ));
    assert!(server.on_message(requester.public(), &vec![0u8; 200_000], NOW_MS, WALL));
    assert!(server.take_outbound().is_empty());
}

#[test]
fn test_a_requester_is_rate_limited() {
    let requester = Identity::from_seed(&[1; 32]);
    let mut server = service(2, big_index(), config());
    let mut answered = 0;
    for i in 0..8u8 {
        let r = SearchRequest::sign(&requester, "fedora", 5, 1, [i; 32], WALL);
        if !send_search(&mut server, &requester, &r).is_empty() {
            answered += 1;
        }
    }
    assert_eq!(answered, 5, "a bucket of five");
    // Tokens come back with time.
    let r = SearchRequest::sign(&requester, "fedora", 5, 1, [99; 32], WALL);
    server.on_message(
        requester.public(),
        &wrap(mesh::SEARCH, r.to_json().as_bytes()),
        NOW_MS + 2_000,
        WALL,
    );
    assert!(!server.take_outbound().is_empty());
}

fn oversized_matches() -> Index {
    let mut file_match = torrent(2, "Ubuntu");
    file_match.matched_file = Some("x".repeat(8193));
    Index {
        torrents: vec![torrent(1, &format!("{:x<2049}", "Ubuntu ")), file_match],
        ..Index::default()
    }
}

fn signed_answer(index: Index) -> SearchResponse {
    let mut server = service(2, index, config());
    let requester = Identity::from_seed(&[1; 32]);
    let request = SearchRequest::sign(&requester, "ubuntu", 1, 1, [1; 32], WALL);
    let out = send_search(&mut server, &requester, &request);
    assert_eq!(out.len(), 1);
    let view = mesh::MeshView::decode(&out[0].payload).unwrap();
    let response = SearchResponse::from_json(view.payload()).unwrap();
    assert!(response.final_chunk && response.verify(server.public()));
    response
}

/// Oversized matches leave room for a name of exactly 2048 UTF-16 units.
#[test]
fn test_oversized_matches_do_not_count_toward_the_search_limit() {
    let mut index = oversized_matches();
    let name = format!("{:x<2048}", "Ubuntu ");
    index.torrents.push(torrent(3, &name));
    let response = signed_answer(index);
    assert_eq!(response.rows.len(), 1);
    assert_eq!(response.rows[0].info_hash, [3; 20]);
    assert_eq!(response.rows[0].name, name);
}

/// A search with only oversized matches gets a signed empty answer.
#[test]
fn test_oversized_matches_alone_give_an_empty_answer() {
    assert!(signed_answer(oversized_matches()).rows.is_empty());
}

#[test]
fn test_a_pure_forwarder_does_not_send_empty_answers() {
    let requester = Identity::from_seed(&[1; 32]);
    let mut quiet = service(
        2,
        Index::default(),
        ServiceConfig {
            suppress_empty_answers: true,
            ..config()
        },
    );
    let r = SearchRequest::sign(&requester, "ubuntu", 25, 1, [1; 32], WALL);
    assert!(send_search(&mut quiet, &requester, &r).is_empty());
    assert!(signed_answer(Index::default()).rows.is_empty());
}

/// Only a direct single-hop search needs an empty answer.
#[test]
fn empty_answer_requires_a_direct_single_hop() {
    let requester = key(1);
    let direct = SearchRequest::sign(&requester, "ubuntu", 1, 1, [1; 32], WALL);
    let mut from_java = SearchRequest::sign(&requester, "ubuntu", 1, 2, [3; 32], WALL);
    from_java = from_java.with_next_hop(requester.public(), 1).unwrap();
    let multi = SearchRequest::sign(&requester, "ubuntu", 1, 3, [2; 32], WALL);
    let last = multi.with_next_hop(&[9; 32], 1).unwrap();
    let middle = multi.with_next_hop(&[9; 32], 2).unwrap();
    for (request, expects_empty) in [
        (direct, true),
        (from_java, true),
        (multi, false),
        (middle, false),
        (last, false),
    ] {
        for matches in [false, true] {
            let index = if matches {
                big_index()
            } else {
                Index::default()
            };
            let mut node = service(2, index, config());
            node.directory_mut()
                .apply_peer_meta(&[100; 32], caps::DEFAULT_BOTH, NOW_MS);
            let out = send_search(&mut node, &requester, &request);
            assert_eq!(out.iter().any(|o| o.target == [100; 32]), request.ttl > 1);
            let answer = out.iter().find(|o| &o.target == requester.public());
            assert_eq!(
                answer.is_some(),
                matches || expects_empty,
                "ttl {}",
                request.ttl
            );
            if let Some(answer) = answer {
                let view = mesh::MeshView::decode(&answer.payload).unwrap();
                assert_eq!(
                    SearchResponse::from_json(view.payload())
                        .unwrap()
                        .rows
                        .len(),
                    usize::from(matches)
                );
            }
        }
    }
}

fn forwarder_with_peers(count: u8) -> Service<Index> {
    let mut s = service(2, Index::default(), config());
    for i in 0..count {
        let key = [100 + i; 32];
        s.directory_mut()
            .apply_peer_meta(&key, caps::DEFAULT_BOTH, NOW_MS);
    }
    s
}

#[test]
fn test_a_search_with_hops_left_is_forwarded_with_this_node_in_the_path() {
    let requester = Identity::from_seed(&[1; 32]);
    let mut node = forwarder_with_peers(20);
    let request = SearchRequest::sign(&requester, "ubuntu", 25, 3, [1; 32], WALL);
    let out = send_search(&mut node, &requester, &request);
    assert_eq!(out.len(), 8, "only forwards");
    let targets: std::collections::HashSet<_> = out.iter().map(|o| o.target).collect();
    assert_eq!(targets.len(), 8, "distinct peers");
    for f in out {
        let view = mesh::MeshView::decode(&f.payload).unwrap();
        let hop = SearchRequest::from_json(view.payload()).unwrap();
        assert!(
            hop.verify(),
            "the requester's signature survives forwarding"
        );
        assert_eq!(hop.path, vec![*node.public()]);
        assert_eq!(hop.ttl, 2);
    }
}

#[test]
fn test_forwarding_stops_where_the_rules_say() {
    let requester = Identity::from_seed(&[1; 32]);
    // ttl 1: nothing left to forward.
    let mut node = forwarder_with_peers(5);
    let r = SearchRequest::sign(&requester, "ubuntu", 25, 1, [1; 32], WALL);
    assert!(send_search(&mut node, &requester, &r)
        .iter()
        .all(|o| &o.target == requester.public()));
    // A leaf with matches answers but does not forward.
    let mut leaf = service(
        2,
        big_index(),
        ServiceConfig {
            forwarding_enabled: false,
            ..config()
        },
    );
    leaf.directory_mut()
        .apply_peer_meta(&[100; 32], caps::RELAY, NOW_MS);
    let r = SearchRequest::sign(&requester, "ubuntu", 25, 3, [2; 32], WALL);
    let answers = send_search(&mut leaf, &requester, &r);
    assert!(!answers.is_empty());
    assert!(answers.iter().all(|o| &o.target == requester.public()));
    // Seven hops at most, as in Java: a request keeps its hops until it has taken seven of them.
    for (hops, max_ttl, expected) in [
        (0u8, 7, Some(6)),
        (2, 7, Some(4)),
        (3, 6, Some(2)),
        (6, 8, Some(1)),
        (7, 8, None),
    ] {
        let mut deep =
            SearchRequest::sign(&requester, "ubuntu", 25, max_ttl, [30 + hops; 32], WALL);
        for hop in 0..hops {
            deep = deep.with_next_hop(&[50 + hop; 32], deep.ttl - 1).unwrap();
        }
        let mut node = forwarder_with_peers(5);
        let forwarded = send_search(&mut node, &requester, &deep)
            .iter()
            .find(|o| &o.target != requester.public())
            .map(|o| {
                let view = mesh::MeshView::decode(&o.payload).unwrap();
                SearchRequest::from_json(view.payload()).unwrap().ttl
            });
        assert_eq!(forwarded, expected, "after {hops} hops");
    }
    // Peers already on the path, the sender and the requester are never chosen.
    let mut node = service(2, Index::default(), config());
    for key in [[7u8; 32], [8; 32], *requester.public()] {
        node.directory_mut()
            .apply_peer_meta(&key, caps::RELAY, NOW_MS);
    }
    let r = SearchRequest::sign(&requester, "ubuntu", 25, 4, [4; 32], WALL)
        .with_next_hop(&[7; 32], 3)
        .unwrap()
        .with_next_hop(&[8; 32], 2)
        .unwrap();
    assert!(send_search(&mut node, &requester, &r)
        .iter()
        .all(|o| &o.target == requester.public()));
}

#[test]
fn test_digest_matching_peers_are_chosen_first_and_cluster_digests_filter_relays() {
    let requester = Identity::from_seed(&[1; 32]);
    let mut node = service(
        2,
        Index::default(),
        ServiceConfig {
            max_forward_targets: 4,
            ..config()
        },
    );
    let holder = [150u8; 32];
    node.on_message(
        &holder,
        &wrap(mesh::NODE_META, &node_meta::encode(caps::DEFAULT_PEER)),
        NOW_MS,
        WALL,
    );
    let digest = IndexDigest::build(&["ubuntu desktop image"], 4096).to_bytes();
    node.on_message(&holder, &wrap(mesh::INDEX_DIGEST, &digest), NOW_MS, WALL);
    // A relay whose cluster does not hold the query is skipped; one that does is used.
    let (cold, warm) = ([151u8; 32], [152u8; 32]);
    for r in [cold, warm] {
        node.on_message(
            &r,
            &wrap(mesh::NODE_META, &node_meta::encode(caps::DEFAULT_FORWARDER)),
            NOW_MS,
            WALL,
        );
    }
    node.on_message(
        &cold,
        &wrap(
            mesh::CLUSTER_DIGEST,
            &IndexDigest::aggregate(&[IndexDigest::build(&["fedora"], 4096)]).to_bytes(),
        ),
        NOW_MS,
        WALL,
    );
    node.on_message(
        &warm,
        &wrap(
            mesh::CLUSTER_DIGEST,
            &IndexDigest::aggregate(&[IndexDigest::build(&["ubuntu desktop"], 4096)]).to_bytes(),
        ),
        NOW_MS,
        WALL,
    );
    let r = SearchRequest::sign(&requester, "ubuntu desktop", 25, 3, [1; 32], WALL);
    let out = send_search(&mut node, &requester, &r);
    let targets: Vec<[u8; 32]> = out
        .iter()
        .filter(|o| &o.target != requester.public())
        .map(|o| o.target)
        .collect();
    assert!(targets.contains(&holder) && targets.contains(&warm));
    assert!(targets.len() <= 4);
    // `cold` can still be reached as a last resort only if slots remain; here the fill-in takes it.
    assert_eq!(node.directory().digest_count(NOW_MS), 1);
    // Announcements with malformed bodies change nothing.
    node.on_message(&[160; 32], &wrap(mesh::INDEX_DIGEST, b"junk"), NOW_MS, WALL);
    node.on_message(
        &[160; 32],
        &wrap(mesh::CLUSTER_DIGEST, b"junk"),
        NOW_MS,
        WALL,
    );
    node.on_message(&[160; 32], &wrap(mesh::NODE_META, b"junk"), NOW_MS, WALL);
    assert!(node.directory().get(&[160; 32]).is_none());
}

#[test]
fn test_announcements_reach_the_peer_directory() {
    let mut a = service(1, Index::default(), config());
    let mut b = service(2, Index::default(), config());
    a.announce(b.public(), caps::DEFAULT_BOTH, &["ubuntu desktop"]);
    for o in a.take_outbound() {
        b.on_message(a.public(), &o.payload, NOW_MS, WALL);
    }
    let entry = b.directory().get(a.public()).unwrap();
    assert_eq!(entry.capabilities, caps::DEFAULT_BOTH);
    assert!(entry.index_digest.as_ref().unwrap().might_contain("ubuntu"));
    // A leaf's digest feeds the cluster digest an ultrapeer announces.
    b.announce_cluster(a.public(), NOW_MS);
    // `a` is a relay (DEFAULT_BOTH has RELAY) so it is not a leaf: the aggregate is empty.
    let out = b.take_outbound();
    assert_eq!(out.len(), 1);
    for o in out {
        a.on_message(b.public(), &o.payload, NOW_MS, WALL);
    }
    assert!(a
        .directory()
        .get(b.public())
        .unwrap()
        .cluster_digest
        .is_some());
    assert!(a.directory().cluster_allows(b.public(), &[]));
}

fn catalog_index(n: u8) -> Index {
    let mut index = Index::default();
    for i in 0..n {
        index.torrents.push(torrent(
            i + 1,
            &format!("Catalog entry {i} {}", "w".repeat(150)),
        ));
    }
    index
}

#[test]
fn test_a_catalog_is_served_in_pages_and_reassembled() {
    let mut client = service(1, Index::default(), config());
    let mut server = service(
        2,
        catalog_index(40),
        ServiceConfig {
            public_catalog: true,
            ..config()
        },
    );
    client.browse(server.public(), NOW_MS, WALL, 10_000);
    pump(&mut client, &mut server);
    match client.take_events().as_slice() {
        [Event::Catalog { peer, entries }] => {
            assert_eq!(peer, server.public());
            assert_eq!(entries.len(), 40);
            assert_eq!(entries[0].file_count, 1);
        }
        other => panic!("{other:?}"),
    }
}

#[test]
fn test_a_catalog_that_is_not_public_is_not_served_and_odd_pages_are_ignored() {
    let mut client = service(1, Index::default(), config());
    let mut private = service(2, catalog_index(3), config());
    client.browse(private.public(), NOW_MS, WALL, 10_000);
    pump(&mut client, &mut private);
    assert!(client.take_events().is_empty());
    // A request for somebody else's catalog, a stale one and a replay are refused.
    let mut server = service(
        3,
        catalog_index(3),
        ServiceConfig {
            public_catalog: true,
            ..config()
        },
    );
    let me = Identity::from_seed(&[1; 32]);
    let ask = |server: &mut Service<Index>, target: [u8; 32], nonce: u8, ts: i64| {
        let r = BrowseRequest::sign(&me, &target, vec![nonce; 32], ts);
        server.on_message(
            me.public(),
            &wrap(mesh::CATALOG, r.to_json().as_bytes()),
            NOW_MS,
            WALL,
        );
        server.take_outbound().len()
    };
    let own = *server.public();
    assert_eq!(
        ask(&mut server, [9; 32], 1, WALL),
        0,
        "not addressed to this node"
    );
    assert_eq!(ask(&mut server, own, 2, WALL - 1000), 0, "stale");
    assert!(ask(&mut server, own, 3, WALL) > 0);
    assert_eq!(ask(&mut server, own, 3, WALL), 0, "replay");
    // A page nobody asked for is ignored.
    let stray =
        icebridge::app::catalog::build_pages(&Identity::from_seed(&[3; 32]), WALL, &[], &[1; 32]);
    client.on_message(
        &own,
        &wrap(mesh::CATALOG, stray[0].as_bytes()),
        NOW_MS,
        WALL,
    );
    assert!(client.take_events().is_empty());
}

fn real_torrent(len: usize) -> Vec<u8> {
    (0..len).map(|i| (i * 13 + 5) as u8).collect()
}

#[test]
fn test_torrent_metadata_is_served_cached_and_fetched() {
    let mut index = Index::default();
    index.files.insert([5; 20], real_torrent(3_000));
    index
        .files
        .insert([6; 20], vec![1; metadata::MAX_TORRENT_BYTES + 1]);
    index.files.insert([7; 20], real_torrent(100));
    index.private = vec![[7; 20]];
    let mut client = service(1, Index::default(), config());
    let mut server = service(2, index, config());
    let holder = *server.public();
    client.fetch_metadata(&holder, &[5; 20], NOW_MS, WALL, 10_000);
    pump(&mut client, &mut server);
    match client.take_events().as_slice() {
        [Event::Torrent {
            holder: h,
            info_hash,
            bytes,
        }] => {
            assert_eq!((h, info_hash), (&holder, &[5; 20]));
            assert_eq!(bytes, &real_torrent(3_000));
        }
        other => panic!("{other:?}"),
    }
    // A second fetch is served from the signed-chunk cache.
    client.fetch_metadata(&holder, &[5; 20], NOW_MS + 1, WALL, 10_000);
    pump(&mut client, &mut server);
    assert!(matches!(
        client.take_events().as_slice(),
        [Event::Torrent { .. }]
    ));
    for (ih, code) in [
        ([6u8; 20], "TOO_LARGE"),
        ([8; 20], "NOT_FOUND"),
        ([7; 20], "NOT_FOUND"),
    ] {
        client.fetch_metadata(&holder, &ih, NOW_MS, WALL, 10_000);
        pump(&mut client, &mut server);
        match client.take_events().as_slice() {
            [Event::TorrentRefused {
                code: c, info_hash, ..
            }] => assert_eq!((c.as_str(), info_hash), (code, &ih)),
            other => panic!("{other:?}"),
        }
    }
}

#[test]
fn test_a_re_request_skips_the_chunks_already_received() {
    let mut index = Index::default();
    index.files.insert([5; 20], real_torrent(2_000));
    let mut client = service(1, Index::default(), config());
    let mut server = service(2, index, config());
    let holder = *server.public();
    client.fetch_metadata(&holder, &[5; 20], NOW_MS, WALL, 10_000);
    // The first request is served, but the client only hears the first two chunks.
    for o in client.take_outbound() {
        server.on_message(client.public(), &o.payload, NOW_MS, WALL);
    }
    let sent = server.take_outbound();
    assert_eq!(sent.len(), 5);
    for o in &sent[..2] {
        client.on_message(&holder, &o.payload, NOW_MS, WALL);
    }
    assert!(client.take_events().is_empty());
    // The re-request carries a `have` bitmap; the server answers with the other three only.
    client.fetch_metadata(&holder, &[5; 20], NOW_MS + 1, WALL, 10_000);
    let requests = client.take_outbound();
    let body = mesh::MeshView::decode(&requests[0].payload).unwrap();
    let request = MetadataRequest::from_json(body.payload()).unwrap();
    assert!(request.has_chunk(0) && request.has_chunk(1) && !request.has_chunk(2));
    server.on_message(client.public(), &requests[0].payload, NOW_MS + 1, WALL);
    let rest = server.take_outbound();
    assert_eq!(rest.len(), 3);
    for o in rest {
        client.on_message(&holder, &o.payload, NOW_MS + 1, WALL);
    }
    assert!(
        matches!(client.take_events().as_slice(), [Event::Torrent { bytes, .. }] if bytes == &real_torrent(2_000))
    );
}

#[test]
fn test_hostile_metadata_requests_and_answers_are_refused() {
    let mut index = Index::default();
    index.files.insert([5; 20], real_torrent(100));
    let mut server = service(2, index, config());
    let me = Identity::from_seed(&[1; 32]);
    let ask = |server: &mut Service<Index>, nonce: Vec<u8>, ts: i64| {
        let r = MetadataRequest::sign(&me, [5; 20], nonce, ts, None);
        server.on_message(
            me.public(),
            &wrap(mesh::METADATA, r.to_json().as_bytes()),
            NOW_MS,
            WALL,
        );
        server.take_outbound().len()
    };
    assert_eq!(ask(&mut server, vec![1; 32], WALL), 1);
    assert_eq!(ask(&mut server, vec![1; 32], WALL), 0, "replay");
    assert_eq!(ask(&mut server, vec![2; 8], WALL), 0, "short nonce");
    assert_eq!(ask(&mut server, vec![3; 32], WALL + 1000), 0, "stale");
    // A chunk from the wrong holder, or for an unknown fetch, is ignored.
    let mut client = service(3, Index::default(), config());
    client.fetch_metadata(&[77; 32], &[5; 20], NOW_MS, WALL, 10_000);
    let impostor = Identity::from_seed(&[9; 32]);
    let nonce = {
        let o = client.take_outbound();
        let b = mesh::MeshView::decode(&o[0].payload).unwrap();
        MetadataRequest::from_json(b.payload()).unwrap().nonce
    };
    let chunks = metadata::sign_chunks(
        &impostor,
        metadata::build_chunks(&nonce, &[5; 20], WALL, &real_torrent(100)).unwrap(),
    );
    client.on_message(
        &[77; 32],
        &wrap(mesh::METADATA, chunks[0].to_json().as_bytes()),
        NOW_MS,
        WALL,
    );
    assert!(client.take_events().is_empty());
}

#[test]
fn test_search_answers_are_checked_before_they_are_believed() {
    let mut client = service(1, Index::default(), config());
    let server_id = Identity::from_seed(&[2; 32]);
    let nonce = client
        .search(
            "ubuntu",
            25,
            1,
            &[*server_id.public()],
            NOW_MS,
            WALL,
            10_000,
        )
        .unwrap();
    client.take_outbound();
    let answer = |signer: &Identity, nonce: &[u8], ts: i64| {
        SearchResponse::stream(signer, nonce, ts, vec![])[0].to_json()
    };
    let mut feed = |payload: &str, at_ms: u64| {
        client.on_message(
            server_id.public(),
            &wrap(mesh::SEARCH, payload.as_bytes()),
            at_ms,
            WALL,
        );
        client.take_events().len()
    };
    let stranger = Identity::from_seed(&[9; 32]);
    assert_eq!(
        feed(&answer(&stranger, &nonce, WALL), NOW_MS),
        0,
        "wrong signer"
    );
    assert_eq!(
        feed(&answer(&server_id, &[9; 32], WALL), NOW_MS),
        0,
        "unknown nonce"
    );
    assert_eq!(
        feed(&answer(&server_id, &nonce, WALL - 1000), NOW_MS),
        0,
        "stale"
    );
    assert_eq!(feed(&answer(&server_id, &nonce, WALL), NOW_MS), 1);
    // Once a search's deadline passes it is forgotten, and a late answer is ignored.
    let late = client
        .search("late", 25, 1, &[*server_id.public()], NOW_MS, WALL, 1_000)
        .unwrap();
    client.take_outbound();
    client.on_message(
        server_id.public(),
        &wrap(mesh::SEARCH, answer(&server_id, &late, WALL).as_bytes()),
        NOW_MS + 5_000,
        WALL,
    );
    assert!(client.take_events().is_empty(), "after the deadline");
}

#[test]
fn test_invalid_requests_are_rejected_up_front_and_idle_state_is_cleaned() {
    let mut s = service(1, Index::default(), config());
    assert!(s.search("x", 0, 1, &[], NOW_MS, WALL, 100).is_none());
    assert!(s.search("x", 101, 1, &[], NOW_MS, WALL, 100).is_none());
    assert!(s.search("x", 5, 9, &[], NOW_MS, WALL, 100).is_none());
    assert!(s
        .search(&"k".repeat(2000), 5, 1, &[], NOW_MS, WALL, 100)
        .is_none());
    s.search("x y z", 5, 1, &[[2; 32]], NOW_MS, WALL, 100)
        .unwrap();
    s.browse(&[3; 32], NOW_MS, WALL, 100);
    s.fetch_metadata(&[4; 32], &[5; 20], NOW_MS, WALL, 100);
    assert_eq!(s.take_outbound().len(), 3);
    s.evict_idle(NOW_MS + 10_000_000);
    assert_eq!(s.index().torrents.len(), 0);
    assert_eq!(s.directory_mut().len(), 0);
}

/// Start a search and return its id with the nonce each target was asked with.
fn search_nonces(client: &mut Service<Index>, targets: &[[u8; 32]]) -> ([u8; 32], Vec<[u8; 32]>) {
    let id = client
        .search("ubuntu", 100, 2, targets, NOW_MS, WALL, 10_000)
        .unwrap();
    let out = client.take_outbound();
    let nonces = targets
        .iter()
        .map(|t| {
            let o = out.iter().find(|o| &o.target == t).unwrap();
            let view = mesh::MeshView::decode(&o.payload).unwrap();
            SearchRequest::from_json(view.payload()).unwrap().nonce
        })
        .collect();
    (id, nonces)
}

/// A row published by `publisher`, padded with `filler` bytes.
fn result_row(publisher: [u8; 32], filler: usize) -> Row {
    Row {
        info_hash: [3; 20],
        name: "n".into(),
        size_bytes: 1,
        file_count: 1,
        publisher,
        publisher_node_id: None,
        matched_file: (filler > 0).then(|| "m".repeat(filler)),
        seeder_endpoints: vec![],
        public_catalog: false,
    }
}

/// One signed response chunk, wrapped for the wire.
fn chunk(
    who: &Identity,
    nonce: [u8; 32],
    rows: Vec<Row>,
    index: i32,
    final_chunk: bool,
) -> Vec<u8> {
    let r = SearchResponse::sign(who, nonce.to_vec(), WALL, rows, index, final_chunk);
    wrap(mesh::SEARCH, r.to_json().as_bytes())
}

/// Deliver `payload` from `source` and return the responder of each result it produced.
fn responders(client: &mut Service<Index>, source: [u8; 32], payload: &[u8]) -> Vec<[u8; 32]> {
    client.on_message(&source, payload, NOW_MS, WALL);
    client
        .take_events()
        .into_iter()
        .filter_map(|e| match e {
            Event::SearchResults { responder, .. } => Some(responder),
            _ => None,
        })
        .collect()
}

fn key(n: u8) -> Identity {
    Identity::from_seed(&[n; 32])
}

#[test]
fn test_request_nonces_share_one_counter() {
    let target = *key(2).public();
    let after_search = || {
        let mut client = service(1, Index::default(), config());
        search_nonces(&mut client, &[target]);
        client
    };
    let second = search_nonces(&mut after_search(), &[target]).0;
    // SHA-256 of the label, identity seed [1; 32], startup seed 1 and counter 1.
    assert_eq!(
        second.as_slice(),
        common::vectors::unhex("caf845433cace43e4b680c7cb0518d2c610e448d43d585ce6b1c3b8c37abdf0c")
    );
    let mut browser = after_search();
    browser.browse(&target, NOW_MS, WALL, 10_000);
    let out = browser.take_outbound();
    let view = mesh::MeshView::decode(&out[0].payload).unwrap();
    assert_eq!(
        BrowseRequest::from_json(view.payload()).unwrap().nonce,
        second
    );
    assert_ne!(search_nonces(&mut browser, &[target]).0, second);

    let mut fetcher = after_search();
    fetcher.fetch_metadata(&target, &[3; 20], NOW_MS, WALL, 10_000);
    let out = fetcher.take_outbound();
    let view = mesh::MeshView::decode(&out[0].payload).unwrap();
    assert_eq!(
        MetadataRequest::from_json(view.payload()).unwrap().nonce,
        second
    );
    assert_ne!(search_nonces(&mut fetcher, &[target]).0, second);
}

#[test]
fn test_nonce_uses_the_full_startup_seed() {
    let first = |seed| {
        let mut client = Service::new(key(1), Index::default(), config(), seed);
        search_nonces(&mut client, &[*key(2).public()]).0
    };
    assert_ne!(
        first(2),
        first(3),
        "startup seeds must give distinct nonces"
    );
}

#[test]
fn test_nonce_from_another_identity_cannot_authorize_results() {
    let mut client = service(1, Index::default(), config());
    let mut other = Service::new(key(4), Index::default(), config(), 1);
    let holder = key(2);
    let target = *key(3).public();
    for service in [&mut client, &mut other] {
        search_nonces(service, &[*holder.public()]);
    }
    search_nonces(&mut client, &[target]);
    let nonce = search_nonces(&mut other, &[target]).0;
    let answer = chunk(
        &holder,
        nonce,
        vec![result_row(*holder.public(), 0)],
        0,
        true,
    );
    assert!(
        responders(&mut client, *holder.public(), &answer).is_empty(),
        "accepted results for another identity's nonce"
    );
}

#[test]
fn test_each_search_target_is_asked_with_its_own_nonce_and_results_carry_the_search_id() {
    let mut client = service(1, Index::default(), config());
    let (a, b) = (key(2), key(3));
    let (id, nonces) = search_nonces(&mut client, &[*a.public(), *b.public()]);
    assert_eq!(nonces[0], id);
    assert_ne!(nonces[1], id);
    // One target's nonce does not let another answer for it.
    let rows = vec![result_row(*b.public(), 0), result_row(*key(4).public(), 0)];
    let crossed = chunk(&b, nonces[0], rows, 0, true);
    assert!(responders(&mut client, *b.public(), &crossed).is_empty());
    let answer = chunk(&b, nonces[1], vec![], 0, true);
    client.on_message(b.public(), &answer, NOW_MS, WALL);
    assert!(matches!(
        client.take_events().as_slice(),
        [Event::SearchResults { nonce, .. }] if *nonce == id
    ));
    // A target listed twice is asked once.
    client
        .search("ubuntu", 5, 1, &[[7; 32], [7; 32]], NOW_MS, WALL, 100)
        .unwrap();
    assert_eq!(client.take_outbound().len(), 1);
}

#[test]
fn test_a_repeated_answer_is_delivered_once_and_charged_once() {
    let mut client = service(1, Index::default(), config());
    let (bad, good) = (key(2), key(3));
    let (_, nonces) = search_nonces(&mut client, &[*bad.public(), *good.public()]);
    // Enough copies to have used up the whole search budget, were each one charged.
    let copy = chunk(
        &bad,
        nonces[0],
        vec![result_row(*bad.public(), 8_000)],
        0,
        true,
    );
    let copies = MAX_SEARCH_BYTES / copy.len() + 40;
    let delivered: usize = (0..copies)
        .map(|_| responders(&mut client, *bad.public(), &copy).len())
        .sum();
    assert_eq!(delivered, 1);
    let honest = chunk(
        &good,
        nonces[1],
        vec![result_row(*good.public(), 8_000)],
        0,
        true,
    );
    assert_eq!(
        responders(&mut client, *good.public(), &honest),
        [*good.public()]
    );
}

#[test]
fn test_reordered_repeated_and_late_conflicting_chunks() {
    let mut client = service(1, Index::default(), config());
    let (holder, other) = (key(2), key(3));
    let (_, nonces) = search_nonces(&mut client, &[*holder.public(), *other.public()]);
    let part = |index, final_chunk| {
        let rows = vec![result_row(*holder.public(), 8_000)];
        chunk(&holder, nonces[0], rows, index, final_chunk)
    };
    let (first, last) = (part(0, false), part(1, true));
    // The final chunk first, then the same early chunk far more often than the budget holds.
    let from = *holder.public();
    assert!(responders(&mut client, from, &last).is_empty());
    for _ in 0..MAX_SEARCH_BYTES / last.len() + 40 {
        assert!(responders(&mut client, from, &last).is_empty());
    }
    assert_eq!(responders(&mut client, from, &first), [from]);
    // Repeats of either, a chunk past the final one and a different final chunk add nothing,
    // and a failed stream does not start again.
    let past = part(2, false);
    let changed = chunk(&holder, nonces[0], vec![], 1, true);
    for late in [&first, &last, &past, &changed, &first, &last] {
        assert!(responders(&mut client, from, late).is_empty());
    }
    let honest = chunk(&other, nonces[1], vec![], 0, true);
    assert_eq!(
        responders(&mut client, *other.public(), &honest),
        [*other.public()]
    );
}

#[test]
fn test_one_search_holds_a_bounded_number_of_holders_and_bytes() {
    let mut client = service(1, Index::default(), config());
    let asked = key(2);
    // Forwarded answers: each holder publishes its own rows.
    let (_, nonces) = search_nonces(&mut client, &[*asked.public()]);
    let delivered: usize = (0..MAX_HOLDERS as u8 + 3)
        .map(|i| {
            let holder = key(100 + i);
            let answer = chunk(
                &holder,
                nonces[0],
                vec![result_row(*holder.public(), 0)],
                0,
                true,
            );
            responders(&mut client, *asked.public(), &answer).len()
        })
        .sum();
    assert_eq!(delivered, MAX_HOLDERS);

    let (_, nonces) = search_nonces(&mut client, &[*asked.public()]);
    let large = |i: u8| {
        let holder = key(100 + i);
        let rows = (0..30)
            .map(|_| result_row(*holder.public(), 8_000))
            .collect();
        chunk(&holder, nonces[0], rows, 0, true)
    };
    let fits = MAX_SEARCH_BYTES / large(0).len();
    let delivered: usize = (0..fits as u8 + 3)
        .map(|i| responders(&mut client, *asked.public(), &large(i)).len())
        .sum();
    assert_eq!(delivered, fits);
}

#[test]
fn test_all_pending_searches_together_hold_a_bounded_number_of_bytes() {
    let mut client = service(1, Index::default(), config());
    let asked = key(2);
    let from = *asked.public();
    let searches = MAX_HELD_SEARCH_BYTES / MAX_SEARCH_BYTES + 1;
    let (mut offered, mut completed) = (0, 0);
    for _ in 0..searches {
        let (_, nonces) = search_nonces(&mut client, &[from]);
        let large = |i: u8, final_chunk| {
            let holder = key(100 + i);
            let rows = (0..30)
                .map(|_| result_row(*holder.public(), 8_000))
                .collect();
            chunk(&holder, nonces[0], rows, 0, final_chunk)
        };
        // Unfinished streams from seven holders stay held until the search expires; an eighth
        // holder's complete answer is the last that fits one search.
        for i in 0..7 {
            let part = large(i, false);
            assert!(responders(&mut client, from, &part).is_empty());
            offered += part.len();
        }
        let done = large(7, true);
        offered += done.len();
        completed += responders(&mut client, from, &done).len();
    }
    assert!(offered > MAX_HELD_SEARCH_BYTES, "{offered}");
    assert_eq!(completed, searches - 1);
    // Expiry frees the budget.
    client.evict_idle(NOW_MS + 20_000);
    let (_, nonces) = search_nonces(&mut client, &[from]);
    let answer = chunk(&asked, nonces[0], vec![], 0, true);
    assert_eq!(responders(&mut client, from, &answer), [from]);
}

/// A response with no room left, in the node or in its own search, must not take a holder slot:
/// the slots would stay used after the room came back, and the peer asked would be refused.
#[test]
fn test_an_answer_refused_for_lack_of_room_takes_no_holder_slot() {
    let mut client = service(1, Index::default(), config());
    let asked = key(2);
    let from = *asked.public();
    let rows_of = |holder: &Identity, rows: usize, filler: usize| {
        (0..rows)
            .map(|_| result_row(*holder.public(), filler))
            .collect::<Vec<_>>()
    };
    // Leave less than 2 KiB of the node's budget, in unfinished streams of searches that expire.
    let mut left = MAX_HELD_SEARCH_BYTES;
    while left >= 2_048 {
        let (_, nonces) = search_nonces(&mut client, &[from]);
        let mut in_search = MAX_SEARCH_BYTES.min(left);
        for i in 0..MAX_HOLDERS as u8 {
            let holder = key(100 + i);
            let size = in_search.min(240_000);
            if size < 1_024 {
                break;
            }
            // One row of up to 8 000 filler bytes per 8 300 bytes wanted, the last one shorter.
            let mut rows = rows_of(&holder, size / 8_300, 8_000);
            rows.extend(rows_of(&holder, 1, (size % 8_300).saturating_sub(600)));
            let part = chunk(&holder, nonces[0], rows, 0, false);
            assert!(responders(&mut client, from, &part).is_empty());
            in_search -= part.len();
            left -= part.len();
        }
    }
    let id = client
        .search("ubuntu", 100, 2, &[from], NOW_MS, WALL, 60_000)
        .unwrap();
    client.take_outbound();
    for i in 0..MAX_HOLDERS as u8 {
        let holder = key(150 + i);
        let answer = chunk(&holder, id, rows_of(&holder, 1, 4_000), 0, true);
        assert!(responders(&mut client, from, &answer).is_empty());
    }
    // The earlier searches expire and their room comes back.
    let honest = chunk(&asked, id, vec![], 0, true);
    client.on_message(&from, &honest, NOW_MS + 20_000, WALL);
    assert!(matches!(
        client.take_events().as_slice(),
        [Event::SearchResults { responder, .. }] if *responder == from
    ));
}

/// The same within one search: answers larger than what is left of it take no slot, so a smaller
/// one still gets in.
#[test]
fn test_an_answer_too_large_for_the_rest_of_its_search_takes_no_holder_slot() {
    let mut client = service(1, Index::default(), config());
    let asked = key(2);
    let from = *asked.public();
    let (_, nonces) = search_nonces(&mut client, &[from]);
    let large = |i: u8| {
        let holder = key(100 + i);
        let rows = (0..30)
            .map(|_| result_row(*holder.public(), 8_000))
            .collect();
        chunk(&holder, nonces[0], rows, 0, true)
    };
    let fits = (MAX_SEARCH_BYTES / large(0).len()) as u8;
    let delivered: usize = (0..MAX_HOLDERS as u8 + 3)
        .map(|i| responders(&mut client, from, &large(i)).len())
        .sum();
    assert_eq!(delivered, usize::from(fits));
    let honest = chunk(&asked, nonces[0], vec![], 0, true);
    assert_eq!(responders(&mut client, from, &honest), [from]);
}

/// An answer with more rows than the search asked for fails that holder's stream for good, and the
/// failed stream counts as one of the search's holders, as in Java.
#[test]
fn test_a_holder_that_sends_too_many_rows_stays_refused() {
    let mut client = service(1, Index::default(), config());
    let asked = key(2);
    let from = *asked.public();
    let id = client
        .search("ubuntu", 1, 1, &[from], NOW_MS, WALL, 10_000)
        .unwrap();
    client.take_outbound();
    let too_many = chunk(&asked, id, vec![result_row(from, 0); 2], 0, true);
    assert!(responders(&mut client, from, &too_many).is_empty());
    let after = chunk(&asked, id, vec![result_row(from, 0)], 0, true);
    assert!(responders(&mut client, from, &after).is_empty());
}

#[test]
fn test_a_forwarded_answer_counts_only_when_all_its_rows_name_the_signer() {
    let mut client = service(1, Index::default(), config());
    let asked = key(2);
    let (holder, other) = (key(5), key(6));
    let (_, nonces) = search_nonces(&mut client, &[*asked.public()]);
    // Java refuses a signer found in only some of the rows, so no row-by-row search for one.
    let mixed = vec![
        result_row(*holder.public(), 0),
        result_row(*other.public(), 0),
    ];
    let answer = chunk(&holder, nonces[0], mixed.clone(), 0, true);
    assert!(responders(&mut client, *holder.public(), &answer).is_empty());
    // An empty answer from someone not asked names no publisher.
    let empty = chunk(&holder, nonces[0], vec![], 0, true);
    assert!(responders(&mut client, *holder.public(), &empty).is_empty());
    let own = chunk(
        &holder,
        nonces[0],
        vec![result_row(*holder.public(), 0)],
        0,
        true,
    );
    assert_eq!(
        responders(&mut client, *asked.public(), &own),
        [*holder.public()]
    );
    // The peer asked may list other people's torrents.
    let listed = chunk(&asked, nonces[0], mixed, 0, true);
    assert_eq!(
        responders(&mut client, *asked.public(), &listed),
        [*asked.public()]
    );
}

/// Each node knows only the next hop on the way to the client.
fn answer_path(holder: u8, client: u8, forwarders: &[u8]) -> (Sim, usize, usize) {
    let mut sim = Sim::new(31);
    let path: Vec<usize> = std::iter::once(&holder)
        .chain(forwarders)
        .chain([&client])
        .map(|&seed| sim.add(seed, easy()))
        .collect();
    for (i, pair) in path.windows(2).enumerate() {
        let (public, at) = (sim.public(pair[1]), sim.machines[pair[1]].addr);
        let role = if i + 2 == path.len() {
            Role::Client
        } else {
            Role::Forwarder
        };
        sim.with(pair[0], |n, h| {
            let record = PeerRecord::new(public, at.ip().to_string(), at.port(), role, 1, None);
            assert!(n.registry_mut().register(record, h.wall_ms));
        });
    }
    (sim, path[0], path[path.len() - 1])
}

/// Send a signed answer through the mesh and return the source the client sees.
fn relayed_source(holder: u8, client: u8, forwarders: &[u8], payload: &[u8]) -> [u8; 32] {
    let (mut sim, start, end) = answer_path(holder, client, forwarders);
    let target = sim.public(end);
    assert!(sim.with(start, |n, h| n.deliver(h, &target, payload)));
    sim.run_for(3_000);
    let received = sim.received(end);
    assert_eq!(received.len(), 1);
    assert_eq!(received[0].1, payload);
    received[0].0
}

/// A node reports a relayed message as coming from the forwarder that handed it over (the hop it
/// authenticated, as Java does), so the source cannot say who signed an answer. The nonce does.
#[test]
fn test_a_relayed_answer_is_accepted_although_its_source_is_the_last_forwarder() {
    let mut client = service(1, Index::default(), config());
    let (first, target) = (key(2), key(3));
    let rows = vec![
        result_row(*key(5).public(), 0),
        result_row(*key(6).public(), 0),
    ];
    for forwarders in [&[7][..], &[7, 8]] {
        let (_, nonces) = search_nonces(&mut client, &[*first.public(), *target.public()]);
        let answer = chunk(&target, nonces[1], rows.clone(), 0, true);
        let source = relayed_source(3, 1, forwarders, &answer);
        assert_eq!(source, *key(forwarders[forwarders.len() - 1]).public());
        assert_eq!(responders(&mut client, source, &answer), [*target.public()]);
    }
}

fn search_answer(names: &[String]) -> (Service<Index>, Vec<Outbound>) {
    let index = Index {
        torrents: names
            .iter()
            .enumerate()
            .map(|(i, name)| torrent(i as u8, name))
            .collect(),
        ..Index::default()
    };
    let mut client = service(1, Index::default(), config());
    let mut server = service(2, index, config());
    client
        .search("ubuntu", 25, 1, &[*server.public()], NOW_MS, WALL, 10_000)
        .unwrap();
    let request = client.take_outbound().pop().unwrap();
    server.on_message(client.public(), &request.payload, NOW_MS, WALL);
    (client, server.take_outbound())
}

fn assert_answer(client: &mut Service<Index>, names: &[String]) {
    let events = client.take_events();
    let [Event::SearchResults { rows, .. }] = events.as_slice() else {
        panic!("expected one complete answer, got {events:?}");
    };
    assert!(rows.iter().map(|r| &r.name).eq(names));
}

fn long_names(c: char) -> Vec<String> {
    (0..25)
        .map(|i| format!("Ubuntu {i:02} {}", c.to_string().repeat(50)))
        .collect()
}

/// The relay limit applies after JSON escaping and UTF-8 encoding.
#[test]
fn test_search_envelopes_fit_the_relay() {
    for c in ['a', '&', '界'] {
        let names = long_names(c);
        let (mut client, answer) = search_answer(&names);
        for msg in answer {
            let size = msg.payload.len();
            assert!(
                size <= relay::MAX_APP_PAYLOAD,
                "search envelope is {size} bytes"
            );
            client.on_message(key(2).public(), &msg.payload, NOW_MS, WALL);
        }
        assert_answer(&mut client, &names);
    }
}

fn deliver_answer(names: &[String], forwarders: &[u8]) -> usize {
    let (mut client, answer) = search_answer(names);
    let (mut sim, start, end) = answer_path(2, 1, forwarders);
    for msg in &answer {
        sim.with(start, |n, h| n.deliver(h, &msg.target, &msg.payload));
    }
    sim.run_for(3_000);
    for (source, payload) in sim.received(end) {
        client.on_message(source, payload, NOW_MS, WALL);
    }
    assert_answer(&mut client, names);
    answer.len()
}

/// The holder can reach the searcher only through a forwarder.
#[test]
fn test_search_answer_through_a_forwarder() {
    deliver_answer(&long_names('a'), &[7]);
}

/// A row larger than a relay frame still travels over a direct session.
#[test]
fn test_search_answer_with_an_oversized_row() {
    let names = [
        format!("Ubuntu {}", "a".repeat(1000)),
        "Ubuntu short".into(),
    ];
    assert_eq!(
        deliver_answer(&names, &[]),
        2,
        "send the oversized row alone"
    );
}

/// An idle wait lasts until its deadline, even after lock poisoning.
#[test]
fn idle_wait_reaches_its_deadline() {
    use icebridge::app::driver::ServiceApp;
    use std::time::{Duration, Instant};

    let (_, client) = ServiceApp::new(service(1, Index::default(), config()));
    let shared = client.shared().clone();
    assert!(std::thread::spawn(move || {
        let _guard = shared.lock().unwrap();
        panic!("poison the service");
    })
    .join()
    .is_err());
    let timeout = Duration::from_millis(200);
    let start = Instant::now();
    assert!(client.wait_events(timeout).is_empty());
    assert!(start.elapsed() >= timeout);
}

/// Each answer delivered through the shared service wakes one of two waiting clients.
#[test]
fn shared_answers_end_long_waits() {
    use icebridge::app::driver::{lock, ServiceApp};
    use std::time::Duration;

    let (_, client) = ServiceApp::new(service(1, Index::default(), config()));
    let mut peer = service(2, big_index(), config());
    let (ready, started) = std::sync::mpsc::sync_channel(0);
    let (send, recv) = std::sync::mpsc::channel();
    std::thread::scope(|scope| {
        for _ in 0..2 {
            scope.spawn(|| {
                ready.send(()).unwrap();
                send.send(client.wait_events(Duration::from_secs(15)))
                    .unwrap();
            });
            started.recv().unwrap();
        }
        for query in ["ubuntu", "fedora"] {
            let nonce = lock(client.shared())
                .search(query, 10, 1, &[*peer.public()], NOW_MS, WALL, 1000)
                .unwrap();
            pump(&mut lock(client.shared()), &mut peer);
            let events = recv.recv_timeout(Duration::from_secs(5)).unwrap();
            assert!(
                matches!(&events[..], [Event::SearchResults { nonce: id, .. }] if *id == nonce)
            );
        }
    });
}
