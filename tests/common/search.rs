//! Loopback search nodes with an in-memory index.
use icebridge::app::driver::{Client, ServiceApp};
use icebridge::app::service::{LocalIndex, LocalTorrent, Service, ServiceConfig};
use icebridge::identity::Identity;
use icebridge::node::Config;
use icebridge::runtime::{spawn, Handle};
use std::collections::HashMap;

/// Files shared by a test node.
#[derive(Default)]
pub struct Index {
    /// Entries returned by search and browse.
    pub torrents: Vec<LocalTorrent>,
    /// Metadata by info hash.
    pub files: HashMap<[u8; 20], Vec<u8>>,
}

impl LocalIndex for Index {
    fn search(&self, keywords: &str, limit: usize) -> Vec<LocalTorrent> {
        self.torrents
            .iter()
            .filter(|t| t.name.to_lowercase().contains(&keywords.to_lowercase()))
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
}

/// Start a low-difficulty node on an ephemeral loopback port.
pub fn node(seed: u8, index: Index) -> (Handle, Client<Index>) {
    let identity = Identity::from_seed(&[seed; 32]);
    let service = Service::new(
        identity.clone(),
        index,
        ServiceConfig {
            public_catalog: true,
            identity_difficulty: 0,
            ..ServiceConfig::default()
        },
        u64::from(seed),
    );
    let (app, client) = ServiceApp::new(service);
    let config = Config {
        identity_difficulty: 0,
        ..Config::default()
    };
    let handle = spawn(identity, config, "127.0.0.1:0".parse().unwrap(), app).unwrap();
    (handle, client)
}

/// Make a row with a predictable info hash.
pub fn torrent(i: u8, name: &str) -> LocalTorrent {
    LocalTorrent {
        info_hash: [i; 20],
        name: name.into(),
        size_bytes: 10,
        file_count: 1,
        publisher: [9; 32],
        publisher_node_id: None,
        matched_file: None,
    }
}
