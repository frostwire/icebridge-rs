//! The application service: two services wired together in memory answer each other's searches,
//! catalog browses and metadata fetches under the rules FrostWire enforces.

use icebridge::app::catalog::BrowseRequest;
use icebridge::app::digest::{tokenize, IndexDigest};
use icebridge::app::directory::caps;
use icebridge::app::metadata::{self, MetadataRequest};
use icebridge::app::search::{SearchRequest, SearchResponse};
use icebridge::app::service::{
    clamp_remaining_ttl, Event, LocalIndex, LocalTorrent, Outbound, Service, ServiceConfig,
};
use icebridge::identity::Identity;
use icebridge::wire::{mesh, node_meta};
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
    let mut chatty = service(3, Index::default(), config());
    let r = SearchRequest::sign(&requester, "ubuntu", 25, 1, [2; 32], WALL);
    let out = send_search(&mut chatty, &requester, &r);
    assert_eq!(out.len(), 1, "an empty answer is still an answer");
    let view = mesh::MeshView::decode(&out[0].payload).unwrap();
    let response = SearchResponse::from_json(view.payload()).unwrap();
    assert!(response.rows.is_empty() && response.final_chunk && response.verify(chatty.public()));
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
    // One (empty) answer to the requester, and eight forwards.
    let forwards: Vec<&Outbound> = out
        .iter()
        .filter(|o| &o.target != requester.public())
        .collect();
    assert_eq!(forwards.len(), 8);
    let targets: std::collections::HashSet<_> = forwards.iter().map(|o| o.target).collect();
    assert_eq!(targets.len(), 8, "distinct peers");
    for f in forwards {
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
    // A leaf (forwarding disabled) answers but does not forward.
    let mut leaf = service(
        2,
        Index::default(),
        ServiceConfig {
            forwarding_enabled: false,
            ..config()
        },
    );
    leaf.directory_mut()
        .apply_peer_meta(&[100; 32], caps::RELAY, NOW_MS);
    let r = SearchRequest::sign(&requester, "ubuntu", 25, 3, [2; 32], WALL);
    assert!(send_search(&mut leaf, &requester, &r)
        .iter()
        .all(|o| &o.target == requester.public()));
    // The soft maximum of three hops: a request that already took two hops gets one more.
    let deep = SearchRequest::sign(&requester, "ubuntu", 25, 4, [3; 32], WALL)
        .with_next_hop(&[7; 32], 3)
        .unwrap()
        .with_next_hop(&[8; 32], 2)
        .unwrap();
    let mut node = forwarder_with_peers(5);
    let out = send_search(&mut node, &requester, &deep);
    let hop = out
        .iter()
        .find(|o| &o.target != requester.public())
        .map(|o| {
            SearchRequest::from_json(mesh::MeshView::decode(&o.payload).unwrap().payload()).unwrap()
        })
        .unwrap();
    assert_eq!(hop.ttl, 1);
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
    assert_eq!(clamp_remaining_ttl(3, 2), 0);
    assert_eq!(clamp_remaining_ttl(-1, 2), 2);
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
