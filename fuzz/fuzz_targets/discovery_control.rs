//! Hostile identity, discovery and control-API input never panics.
#![no_main]
use icebridge::bencode::{decode, encode};
use icebridge::control::queue::InboundQueue;
use icebridge::control::tokens::Tokens;
use icebridge::control::{Api, Backend, BackendStatus};
use icebridge::hostcache::HostCache;
use icebridge::identity_file::IdentityFile;
use icebridge::identity_record::IdentityRecord;
use icebridge::lan::{decode as lan_decode, LanPeers};
use icebridge::node::ProbeState;
use icebridge::registry::PeerRecord;
use icebridge::{b64, bip39};
use libfuzzer_sys::fuzz_target;
use std::net::SocketAddr;
use std::sync::{Arc, OnceLock};

/// A backend that accepts everything.
struct Yes;

impl Backend for Yes {
    fn register(&self, _: PeerRecord) -> bool {
        true
    }
    fn lookup(&self, _: [u8; 32]) -> Option<PeerRecord> {
        None
    }
    fn peers(&self, _: usize, _: bool) -> Vec<PeerRecord> {
        Vec::new()
    }
    fn probe(&self, _: SocketAddr, _: bool) -> ProbeState {
        ProbeState::None
    }
    fn send(&self, _: [u8; 32], _: Vec<u8>) -> bool {
        true
    }
    fn status(&self) -> BackendStatus {
        BackendStatus::default()
    }
}

/// The API under test, built once.
fn api() -> &'static Api<Yes> {
    static API: OnceLock<Api<Yes>> = OnceLock::new();
    API.get_or_init(|| {
        let tokens = Arc::new(Tokens::in_memory());
        tokens.add_runtime_token("t").unwrap();
        Api::new(Yes, tokens, Arc::new(InboundQueue::new()), 0)
    })
}

fuzz_target!(|data: &[u8]| {
    if let Some(v) = decode(data) {
        // A decoded value encodes back to exactly the bytes it came from.
        assert_eq!(encode(&v), data);
    }
    let _ = IdentityRecord::from_bencode(data);
    let _ = IdentityFile::decode(data);
    let _ = lan_decode(data);
    LanPeers::new().on_datagram("10.0.0.1".parse().unwrap(), data, 0);
    if let Ok(text) = std::str::from_utf8(data) {
        let _ = bip39::mnemonic_to_entropy(text);
        let _ = bip39::seed_from_phrase(text);
        let cache = HostCache::parse(text);
        assert_eq!(HostCache::parse(&cache.to_text()), cache);
        let _ = b64::decode_url(text);
        // Arbitrary wait values cannot change a direct poll of the empty queue.
        let _ = api().handle("GET", &format!("/events?{text}"), Some("t"), b"");
        let wait = text.split('&').next().unwrap_or_default().replace('%', "%25");
        assert_eq!(
            api().handle("GET", &format!("/poll?waitMs={wait}"), Some("t"), b""),
            api().handle("GET", "/poll", Some("t"), b"")
        );
        // The first line is the method and target, the rest the body.
        let (head, body) = text.split_once('\n').unwrap_or((text, ""));
        let (method, target) = head.split_once(' ').unwrap_or(("GET", head));
        let _ = api().handle(method, target, Some("t"), body.as_bytes());
        let _ = api().handle(method, target, Some("wrong"), body.as_bytes());
    }
});
