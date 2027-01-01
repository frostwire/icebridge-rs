//! The service under the real UDP driver, without Java: two Rust nodes searching, browsing and
//! fetching from each other over loopback.

#[path = "common/search.rs"]
mod search;
use icebridge::app::{driver::Client, service::Event};
use icebridge::registry::{PeerRecord, Role};
use icebridge::runtime::Handle;
use search::{node, torrent, Index};
use std::collections::HashMap;
use std::time::Duration;

fn events(client: &Client<Index>, want: usize) -> Vec<Event> {
    let mut got = Vec::new();
    for _ in 0..50 {
        got.extend(client.wait_events(Duration::from_millis(100)));
        if got.len() >= want {
            break;
        }
    }
    got
}

#[test]
fn test_two_rust_nodes_search_browse_and_fetch_over_udp() {
    let mut files = HashMap::new();
    files.insert([2; 20], vec![5u8; 1_500]);
    let (server, _server_client) = node(
        2,
        Index {
            torrents: vec![
                torrent(1, "Ubuntu Desktop"),
                torrent(2, "Ubuntu Server"),
                torrent(3, "Fedora"),
            ],
            files,
        },
    );
    let (asker, client) = node(
        1,
        Index {
            torrents: vec![],
            files: HashMap::new(),
        },
    );
    let record = |h: &Handle| {
        PeerRecord::new(
            *h.public(),
            "127.0.0.1".into(),
            h.local_addr().port(),
            Role::Both,
            0,
            None,
        )
    };
    assert!(asker.register(record(&server)));
    assert!(server.register(record(&asker)));
    let target = *server.public();

    let nonce = client.search("ubuntu", 10, 1, &[target], 10_000).unwrap();
    asker.poll();
    match events(&client, 1).as_slice() {
        [Event::SearchResults {
            nonce: n,
            responder,
            rows,
        }] => {
            assert_eq!((n, responder), (&nonce, &target));
            assert_eq!(rows.len(), 2);
        }
        other => panic!("{other:?}"),
    }
    client.browse(&target, 10_000);
    asker.poll();
    match events(&client, 1).as_slice() {
        [Event::Catalog { entries, .. }] => assert_eq!(entries.len(), 3),
        other => panic!("{other:?}"),
    }
    client.fetch_metadata(&target, &[2; 20], 10_000);
    asker.poll();
    match events(&client, 1).as_slice() {
        [Event::Torrent { bytes, .. }] => assert_eq!(bytes, &vec![5u8; 1_500]),
        other => panic!("{other:?}"),
    }
    client.fetch_metadata(&target, &[3; 20], 10_000);
    asker.poll();
    assert!(matches!(
        events(&client, 1).as_slice(),
        [Event::TorrentRefused { .. }]
    ));
}
