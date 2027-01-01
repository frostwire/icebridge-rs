//! The control API's [`Backend`] for a node running under [`crate::runtime`].
//!
//! ```
//! use icebridge::control::runtime_backend::{QueueApp, RuntimeBackend};
//! use icebridge::control::queue::InboundQueue;
//! use icebridge::{identity::Identity, node::Config, runtime::spawn};
//! use std::sync::Arc;
//!
//! let queue = Arc::new(InboundQueue::new());
//! let handle = spawn(Identity::from_seed(&[1; 32]), Config::default(), "127.0.0.1:0".parse()?, QueueApp::new(Arc::clone(&queue)))?;
//! let backend = RuntimeBackend::new(Arc::new(handle));
//! # let _ = backend;
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```

use super::queue::InboundQueue;
use super::{Backend, BackendStatus};
use crate::node::ProbeState;
use crate::registry::PeerRecord;
use crate::runtime::{App, Handle};
use std::net::SocketAddr;
use std::sync::Arc;

/// An [`App`] that keeps every message in an [`InboundQueue`] for local clients to poll.
///
/// ```
/// use icebridge::control::{queue::InboundQueue, runtime_backend::QueueApp};
/// let app = QueueApp::new(std::sync::Arc::new(InboundQueue::new()));
/// # let _ = app;
/// ```
pub struct QueueApp {
    /// Where messages wait.
    queue: Arc<InboundQueue>,
    /// Local identity for a dedicated consumer, if known.
    local: Option<[u8; 32]>,
}

impl QueueApp {
    /// An app feeding `queue`.
    ///
    /// ```
    /// use icebridge::control::{queue::InboundQueue, runtime_backend::QueueApp};
    /// use icebridge::runtime::App;
    /// let q = std::sync::Arc::new(InboundQueue::new());
    /// let mut app = QueueApp::new(q.clone());
    /// assert!(app.on_message(&[1; 32], b"IBP1\0\x01hi"));
    /// assert_eq!(q.len(), 1);
    /// ```
    #[must_use]
    pub fn new(queue: Arc<InboundQueue>) -> Self {
        Self { queue, local: None }
    }

    /// Prefer the registered consumer for the socket identity on direct deliveries.
    ///
    /// ```
    /// use icebridge::control::{queue::InboundQueue, runtime_backend::QueueApp};
    /// let app = QueueApp::new(std::sync::Arc::new(InboundQueue::new())).with_identity([1;32]);
    /// ```
    #[must_use]
    pub fn with_identity(mut self, public: [u8; 32]) -> Self {
        self.local = Some(public);
        self
    }

    /// Offer a direct delivery to the socket identity's registered consumer.
    /// Returns `None` when another application may handle it, or the queue's acceptance.
    ///
    /// ```
    /// use icebridge::control::{queue::InboundQueue, runtime_backend::QueueApp};
    /// let q = std::sync::Arc::new(InboundQueue::new());
    /// let app = QueueApp::new(q.clone()).with_identity([1;32]);
    /// assert_eq!(app.offer_to_consumer(&[2;32], b"x"), None);
    /// q.register_consumer(&[1;32]);
    /// assert_eq!(app.offer_to_consumer(&[2;32], b"x"), Some(true));
    /// ```
    #[must_use]
    pub fn offer_to_consumer(&self, source: &[u8; 32], payload: &[u8]) -> Option<bool> {
        self.queue
            .offer_to_consumer(self.local.as_ref(), source, payload)
    }
}

impl App for QueueApp {
    fn on_message(&mut self, source: &[u8; 32], payload: &[u8]) -> bool {
        self.queue
            .offer_from_rudp(self.local.as_ref(), source, payload)
    }

    fn deliver_local(&mut self, target: &[u8; 32], source: &[u8; 32], payload: &[u8]) -> bool {
        self.queue.offer_for_target(target, source, payload)
    }
}

/// The backend over a node handle.
///
/// ```
/// use icebridge::control::{queue::InboundQueue, runtime_backend::{QueueApp, RuntimeBackend}};
/// use icebridge::{identity::Identity, node::Config, runtime::spawn};
/// use std::sync::Arc;
/// let handle = spawn(Identity::from_seed(&[1; 32]), Config::default(), "127.0.0.1:0".parse()?, QueueApp::new(Arc::new(InboundQueue::new())))?;
/// let backend: RuntimeBackend = RuntimeBackend::new(Arc::new(handle));
/// # let _ = backend;
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub struct RuntimeBackend {
    /// The node.
    handle: Arc<Handle>,
}

impl RuntimeBackend {
    /// A backend for a running node.
    ///
    /// ```
    /// use icebridge::control::runtime_backend::{QueueApp, RuntimeBackend};
    /// use icebridge::control::queue::InboundQueue;
    /// use icebridge::{identity::Identity, node::Config, runtime::spawn};
    /// use std::sync::Arc;
    /// let h = spawn(Identity::from_seed(&[1; 32]), Config::default(), "127.0.0.1:0".parse()?, QueueApp::new(Arc::new(InboundQueue::new())))?;
    /// let _backend = RuntimeBackend::new(Arc::new(h));
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    #[must_use]
    pub fn new(handle: Arc<Handle>) -> Self {
        Self { handle }
    }
}

impl Backend for RuntimeBackend {
    fn register(&self, record: PeerRecord) -> bool {
        self.handle.register(record)
    }

    fn lookup(&self, public: [u8; 32]) -> Option<PeerRecord> {
        self.handle.lookup(public)
    }

    fn peers(&self, count: usize, forwarders_only: bool) -> Vec<PeerRecord> {
        self.handle.peers(count, forwarders_only)
    }

    fn probe(&self, address: SocketAddr, cancel: bool) -> ProbeState {
        self.handle.probe(address, cancel)
    }

    fn send(&self, target: [u8; 32], wire: Vec<u8>) -> bool {
        self.handle.deliver(target, wire)
    }

    fn status(&self) -> BackendStatus {
        let s = self.handle.status();
        BackendStatus {
            rudp_port: self.handle.local_addr().port(),
            packets_in: s.metrics.packets_in,
            packets_out: s.metrics.packets_out,
            bytes_in: s.metrics.bytes_in,
            bytes_out: s.metrics.bytes_out,
            hello_rejected: s.metrics.hello_rejected,
            registry_size: s.registry_size,
        }
    }
}
