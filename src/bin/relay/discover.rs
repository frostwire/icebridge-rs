//! Meet other nodes on the BitTorrent DHT, unless `--no-dht`.
use super::Failure;
use icebridge::{identity::Identity, runtime::Handle};
use std::sync::Arc;

/// What the command line asked for.
pub(super) struct Request {
    /// Announce as a bootstrap point too.
    #[cfg_attr(not(feature = "dht"), allow(dead_code))]
    bootstrap: bool,
}

/// Read `--no-dht` and `--bootstrap`.
pub(super) fn requested(options: &super::cli::Options<'_>) -> Result<Option<Request>, Failure> {
    match (
        options.contains_key("--no-dht"),
        options.contains_key("--bootstrap"),
    ) {
        (true, true) => Err(Failure::Usage("--bootstrap needs the DHT: drop --no-dht")),
        (true, false) => Ok(None),
        (false, bootstrap) => Ok(Some(Request { bootstrap })),
    }
}

#[cfg(feature = "dht")]
impl Request {
    /// Start discovery for `node`, including its advertised exchange key.
    pub(super) fn start(
        self,
        node: Arc<Handle>,
        identity: Identity,
    ) -> Result<Option<icebridge::discovery::Discovery>, Failure> {
        use icebridge::{dht::Rendezvous, discovery::*};
        let ip = node.local_addr().ip();
        if ip.is_loopback() || ip.is_ipv6() {
            eprintln!("dht: off, since it needs --bind with an IPv4 address others can reach");
            return Ok(None);
        }
        let options = Options {
            bootstrap: self.bootstrap,
            ..Options::default()
        };
        Rendezvous::bind((ip, 0).into())
            .and_then(|dht| {
                Discovery::start(node, dht, identity, options, |event| {
                    eprintln!("dht: {event}");
                })
            })
            .map(Some)
            .map_err(|e| Failure::Runtime(format!("cannot start the DHT: {e}")))
    }
}

#[cfg(not(feature = "dht"))]
impl Request {
    /// Say that this build cannot.
    pub(super) fn start(self, _: Arc<Handle>, _: Identity) -> Result<(), Failure> {
        eprintln!("dht: off, since this build has no DHT (feature dht)");
        Ok(())
    }
}
