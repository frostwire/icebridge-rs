//! Peers that sign what they like: requests, answers to what the service really asked, repeats and
//! raw bytes. The service never panics, never reveals its private torrent, sends only what decodes,
//! and reports no more rows than it asked for.
#![no_main]
use icebridge::app::catalog::{self, BrowseRequest, Entry};
use icebridge::app::directory::caps;
use icebridge::app::metadata::{self, MetadataChunk, MetadataRequest};
use icebridge::app::search::{Row, SearchRequest, SearchResponse};
use icebridge::app::service::{Event, LocalIndex, LocalTorrent, Service, ServiceConfig};
use icebridge::app::MAX_TIMESTAMP_SKEW_SEC;
use icebridge::identity::Identity;
use icebridge::{b64, wire::mesh};
use libfuzzer_sys::arbitrary::{Arbitrary, Result, Unstructured};
use libfuzzer_sys::fuzz_target;
use sha2::{Digest, Sha256};
use std::collections::HashMap;

const PRIVATE: [u8; 20] = [0xEE; 20];
const PRIVATE_NAME: &str = "only for me";
const WALL: i64 = 1_764_806_400;
const TIMEOUT_MS: u64 = 10_000;
const MAX_STEPS: usize = 32;
/// The answer to one message is at most a whole torrent, and a search goes on to a few peers.
const MAX_SENT: usize = metadata::MAX_CHUNKS + 8;

/// Finds every torrent, the private one first: keeping it back is up to the service.
struct Index(Vec<LocalTorrent>);

impl LocalIndex for Index {
    fn search(&self, _keywords: &str, limit: usize) -> Vec<LocalTorrent> {
        self.0.iter().take(limit).cloned().collect()
    }
    fn list_all(&self) -> Vec<LocalTorrent> {
        self.0.clone()
    }
    fn torrent_bytes(&self, info_hash: &[u8; 20]) -> Option<Vec<u8>> {
        let t = self.0.iter().find(|t| t.info_hash == *info_hash)?;
        Some(vec![
            t.info_hash[0];
            t.size_bytes.unsigned_abs() as usize % 2000
        ])
    }
    fn is_publicly_shared(&self, info_hash: &[u8; 20]) -> bool {
        *info_hash != PRIVATE
    }
}

/// A text whose length is often at a limit: 180 characters of a catalog, 2048 and 8192 of a row.
fn text(u: &mut Unstructured) -> Result<String> {
    let length = *u.choose(&[0, 172, 2040, 8184])? + u.int_in_range(0..=16)?;
    let c = *u.choose(&['a', '"', '\u{e9}', '\u{1f9ca}'])?;
    Ok(std::iter::repeat_n(c, length / c.len_utf16()).collect())
}

fn torrent(u: &mut Unstructured, info_hash: [u8; 20]) -> Result<LocalTorrent> {
    Ok(LocalTorrent {
        info_hash,
        name: text(u)?,
        size_bytes: u.arbitrary()?,
        file_count: u.arbitrary()?,
        publisher: u.arbitrary()?,
        publisher_node_id: u.arbitrary()?,
        matched_file: u.arbitrary::<bool>()?.then(|| text(u)).transpose()?,
    })
}

fn row(u: &mut Unstructured, publisher: [u8; 32]) -> Result<Row> {
    let info_hash = [u.int_in_range(0..=3)?; 20];
    let t = torrent(u, info_hash)?;
    Ok(Row {
        info_hash: t.info_hash,
        name: t.name,
        size_bytes: t.size_bytes,
        file_count: t.file_count,
        publisher,
        publisher_node_id: t.publisher_node_id,
        matched_file: t.matched_file,
        seeder_endpoints: vec!["1.2.3.4:5".into(); u.int_in_range(0..=9)?],
        public_catalog: u.arbitrary()?,
    })
}

/// A short list, so that several fit in one input.
fn few<T>(
    u: &mut Unstructured,
    mut item: impl FnMut(&mut Unstructured) -> Result<T>,
) -> Result<Vec<T>> {
    (0..u.int_in_range(0..=6)?).map(|_| item(u)).collect()
}

fn hex(data: &[u8]) -> String {
    data.iter().map(|b| format!("{b:02x}")).collect()
}

fn wrap(protocol: u16, payload: &[u8]) -> Vec<u8> {
    let mut out = vec![0; mesh::HEADER_LENGTH + payload.len()];
    let n = mesh::encode(&mut out, protocol, payload).unwrap_or(0);
    out.truncate(n);
    out
}

/// A request that the service sent, which its target can answer.
enum Asked {
    Search(SearchRequest),
    Browse(Vec<u8>),
    Fetch([u8; 20], Vec<u8>),
}

struct World {
    service: Service<Index>,
    peers: Vec<Identity>,
    asked: Vec<(usize, Asked)>,
    limits: HashMap<[u8; 32], usize>,
    seen: Vec<(usize, Vec<u8>)>,
    now_ms: u64,
}

impl World {
    fn new(u: &mut Unstructured) -> Result<Self> {
        let mut torrents = vec![LocalTorrent {
            name: PRIVATE_NAME.into(),
            size_bytes: 1000,
            ..torrent(u, PRIVATE)?
        }];
        for i in 0..u.int_in_range(0..=3)? {
            torrents.push(torrent(u, [i; 20])?);
        }
        let config = ServiceConfig {
            public_catalog: u.arbitrary()?,
            suppress_empty_answers: u.arbitrary()?,
            identity_difficulty: 0,
            ..ServiceConfig::default()
        };
        let own = Identity::from_seed(&[9; 32]);
        let mut service = Service::new(own, Index(torrents), config, 1);
        let peers: Vec<Identity> = (1..4).map(|i| Identity::from_seed(&[i; 32])).collect();
        let now_ms = 1_000_000;
        for peer in &peers {
            let directory = service.directory_mut();
            directory.apply_peer_meta(peer.public(), caps::DEFAULT_BOTH, now_ms);
        }
        Ok(Self {
            service,
            peers,
            asked: Vec::new(),
            limits: HashMap::new(),
            seen: Vec::new(),
            now_ms,
        })
    }

    fn wall(&self) -> i64 {
        WALL + (self.now_ms / 1000) as i64
    }

    /// Mostly now, sometimes at the edge of what is accepted.
    fn timestamp(&self, u: &mut Unstructured) -> Result<i64> {
        let edge = MAX_TIMESTAMP_SKEW_SEC;
        Ok(self.wall() + u.choose(&[0, 0, 0, edge, -edge, edge + 1, i64::MAX - 2 * WALL])?)
    }

    fn step(&mut self, u: &mut Unstructured) -> Result<()> {
        let p = u.choose_index(self.peers.len())?;
        let message = match u.int_in_range(0..=6)? {
            0 => wrap(u.arbitrary()?, u.arbitrary()?),
            1 => {
                let protocols = [
                    mesh::SEARCH,
                    mesh::CATALOG,
                    mesh::METADATA,
                    mesh::NODE_META,
                    mesh::INDEX_DIGEST,
                    mesh::CLUSTER_DIGEST,
                ];
                wrap(*u.choose(&protocols)?, u.arbitrary()?)
            }
            2 => self.request(u, p)?,
            3 => {
                self.ask(u, p)?;
                return Ok(());
            }
            4 if !self.asked.is_empty() => {
                let i = u.choose_index(self.asked.len())?;
                let message = self.answer(u, i)?;
                self.deliver(self.asked[i].0, message);
                return Ok(());
            }
            5 if !self.seen.is_empty() => {
                let (p, message) = u.choose(&self.seen)?.clone();
                self.deliver(p, message);
                return Ok(());
            }
            _ => {
                self.now_ms += u64::from(u16::arbitrary(u)?) * 20;
                if u.arbitrary()? {
                    self.service.evict_idle(self.now_ms);
                }
                return Ok(());
            }
        };
        self.deliver(p, message);
        Ok(())
    }

    /// A correctly signed request from a peer.
    fn request(&self, u: &mut Unstructured, p: usize) -> Result<Vec<u8>> {
        let peer = &self.peers[p];
        let timestamp = self.timestamp(u)?;
        let nonce = [u.arbitrary()?; 32];
        Ok(match u.int_in_range(0..=2)? {
            0 => {
                let keywords: String = u.arbitrary::<&str>()?.chars().take(200).collect();
                let (limit, ttl) = (u.int_in_range(1..=100)?, u.int_in_range(0..=8)?);
                let mut r = SearchRequest::sign(peer, &keywords, limit, ttl, nonce, timestamp);
                for hop in 0..u.int_in_range(0..=3)? {
                    r = r.with_next_hop(&[hop; 32], r.ttl - 1).unwrap_or(r);
                }
                wrap(mesh::SEARCH, r.to_json().as_bytes())
            }
            1 => {
                let target = match u.arbitrary()? {
                    true => *self.service.public(),
                    false => u.arbitrary()?,
                };
                let nonce = nonce[..u.int_in_range(0..=32)?].to_vec();
                let r = BrowseRequest::sign(peer, &target, nonce, timestamp);
                wrap(mesh::CATALOG, r.to_json().as_bytes())
            }
            _ => {
                let info_hash = *u.choose(&[PRIVATE, [0; 20], [1; 20], [7; 20]])?;
                let nonce = nonce[..u.int_in_range(0..=32)?].to_vec();
                let r = MetadataRequest::sign(peer, info_hash, nonce, timestamp, u.arbitrary()?);
                wrap(mesh::METADATA, r.to_json().as_bytes())
            }
        })
    }

    /// The service asks a peer. What it queued tells the nonce to answer.
    fn ask(&mut self, u: &mut Unstructured, p: usize) -> Result<()> {
        let (peer, now, wall) = (*self.peers[p].public(), self.now_ms, self.wall());
        match u.int_in_range(0..=2)? {
            0 => {
                let limit = u.int_in_range(1..=100)?;
                let s = &mut self.service;
                if let Some(id) = s.search("x", limit, 1, &[peer], now, wall, TIMEOUT_MS) {
                    self.limits.insert(id, limit as usize);
                }
            }
            1 => self.service.browse(&peer, now, wall, TIMEOUT_MS),
            _ => {
                let info_hash = [u.int_in_range(0..=1)?; 20];
                self.service
                    .fetch_metadata(&peer, &info_hash, now, wall, TIMEOUT_MS);
            }
        }
        for sent in self.service.take_outbound() {
            let view = mesh::MeshView::decode(&sent.payload).expect("a request decodes");
            let body = view.payload();
            let asked = SearchRequest::from_json(body)
                .map(Asked::Search)
                .or_else(|| BrowseRequest::from_json(body).map(|r| Asked::Browse(r.nonce)))
                .or_else(|| {
                    MetadataRequest::from_json(body).map(|r| Asked::Fetch(r.info_hash, r.nonce))
                })
                .expect("a request is one of three");
            self.asked.push((p, asked));
        }
        Ok(())
    }

    /// An answer signed by the peer that was asked, with contents it made up.
    fn answer(&self, u: &mut Unstructured, i: usize) -> Result<Vec<u8>> {
        let (p, asked) = &self.asked[i];
        let peer = &self.peers[*p];
        let timestamp = self.timestamp(u)?;
        Ok(match asked {
            Asked::Search(request) => {
                let mut r = SearchResponse {
                    version: u.int_in_range(3..=5)?,
                    nonce: request.nonce.to_vec(),
                    timestamp,
                    rows: few(u, |u| row(u, *peer.public()))?,
                    signature: [0; 64],
                    chunk_index: u.int_in_range(-1..=4)?,
                    final_chunk: u.arbitrary()?,
                };
                r.signature = peer.sign(&r.canonical_bytes());
                wrap(mesh::SEARCH, r.to_json().as_bytes())
            }
            Asked::Browse(nonce) => {
                let rows = few(u, |u| {
                    Ok(Entry {
                        info_hash_hex: hex(&[u.int_in_range(0..=3)?; 20]),
                        name: text(u)?,
                        size_bytes: u.arbitrary()?,
                        file_count: u.arbitrary()?,
                    })
                })?;
                let key = b64::encode(peer.public());
                let nonce: [u8; 32] = nonce.as_slice().try_into().expect("a browse nonce");
                let (page, pages) = (u.int_in_range(-1..=4)?, u.int_in_range(-1..=4)?);
                let signed =
                    catalog::page_canonical_bytes(&key, timestamp, &rows, &nonce, page, pages);
                let signature = peer.sign(&signed);
                let json = catalog::build_page_json(
                    &key, timestamp, &rows, &nonce, page, pages, &signature,
                );
                wrap(mesh::CATALOG, json.as_bytes())
            }
            Asked::Fetch(info_hash, nonce) => {
                let (data, error): (Vec<u8>, Option<String>) = match u.arbitrary()? {
                    true => (vec![u.int_in_range(0..=1)?; u.int_in_range(0..=450)?], None),
                    false => (vec![], Some(u.choose(&["NOT_FOUND", "x"])?.to_string())),
                };
                let digest = error.as_deref().map_or(&data[..], str::as_bytes);
                let mut c = MetadataChunk {
                    version: metadata::RESPONSE_VERSION,
                    nonce: nonce.clone(),
                    info_hash: *info_hash,
                    payload_digest: Sha256::digest(digest).into(),
                    chunk_index: u.int_in_range(-1..=4)?,
                    final_chunk: u.arbitrary()?,
                    timestamp,
                    data: error.is_none().then_some(data),
                    error,
                    signature: [0; 64],
                };
                c.signature = peer.sign(&c.canonical_bytes());
                wrap(mesh::METADATA, c.to_json().as_bytes())
            }
        })
    }

    fn deliver(&mut self, p: usize, message: Vec<u8>) {
        let (source, wall) = (*self.peers[p].public(), self.wall());
        self.service
            .on_message(&source, &message, self.now_ms, wall);
        self.seen.push((p, message));
        self.check();
    }

    fn check(&mut self) {
        let sent = self.service.take_outbound();
        assert!(sent.len() <= MAX_SENT, "{} messages for one", sent.len());
        for message in sent {
            let view = mesh::MeshView::decode(&message.payload).expect("what is sent decodes");
            let body = view.payload();
            match view.protocol_id() {
                mesh::SEARCH => {
                    if let Some(r) = SearchResponse::from_json(body) {
                        assert!(r.rows.iter().all(|r| r.info_hash != PRIVATE));
                    } else {
                        assert!(SearchRequest::from_json(body).is_some_and(|r| r.verify()));
                    }
                }
                mesh::CATALOG => {
                    let page = std::str::from_utf8(body).expect("a catalog page is text");
                    assert!(!page.contains(&hex(&PRIVATE)) && !page.contains(PRIVATE_NAME));
                }
                mesh::METADATA => {
                    let c = MetadataChunk::from_json(body).expect("a chunk decodes");
                    assert!(c.info_hash != PRIVATE || c.is_error());
                }
                other => panic!("protocol {other} answers nothing"),
            }
        }
        for event in self.service.take_events() {
            if let Event::SearchResults { nonce, rows, .. } = event {
                assert!(rows.len() <= self.limits[&nonce]);
            }
        }
    }
}

fuzz_target!(|data: &[u8]| {
    let u = &mut Unstructured::new(data);
    let Ok(mut world) = World::new(u) else { return };
    for _ in 0..MAX_STEPS {
        if u.is_empty() || world.step(u).is_err() {
            return;
        }
    }
});
