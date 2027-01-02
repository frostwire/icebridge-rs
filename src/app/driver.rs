//! Running a [`Service`] under the UDP driver: an [`App`] that feeds payloads to a service shared
//! behind a mutex, and a [`Client`] other threads use to queue searches, catalog browses and
//! metadata fetches and to wait for the results.
//!
//! ```
//! use icebridge::app::driver::ServiceApp;
//! use icebridge::app::service::{LocalIndex, LocalTorrent, Service, ServiceConfig};
//! use icebridge::{identity::Identity, node::Config, runtime::spawn};
//!
//! struct Index;
//! impl LocalIndex for Index {
//!     fn search(&self, _: &str, _: usize) -> Vec<LocalTorrent> { vec![] }
//!     fn list_all(&self) -> Vec<LocalTorrent> { vec![] }
//!     fn torrent_bytes(&self, _: &[u8; 20]) -> Option<Vec<u8>> { None }
//! }
//! let identity = Identity::from_seed(&[1; 32]);
//! let service = Service::new(Identity::from_seed(&[1; 32]), Index, ServiceConfig::default(), 1);
//! let (app, client) = ServiceApp::new(service);
//! let handle = spawn(identity, Config::default(), "127.0.0.1:0".parse()?, app)?;
//! client.search("ubuntu", 10, 1, &[[2; 32]], 1_000);
//! handle.poll(); // the node sends the queued request (or drops it: the peer is unknown)
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```

use super::service::{LocalIndex, Service};
use crate::runtime::App;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

/// A service several threads can use.
///
/// ```
/// use icebridge::app::driver::Shared;
/// use icebridge::app::service::{LocalIndex, LocalTorrent, Service, ServiceConfig};
/// use icebridge::identity::Identity;
/// struct Index;
/// impl LocalIndex for Index {
///     fn search(&self, _: &str, _: usize) -> Vec<LocalTorrent> { vec![] }
///     fn list_all(&self) -> Vec<LocalTorrent> { vec![] }
///     fn torrent_bytes(&self, _: &[u8; 20]) -> Option<Vec<u8>> { None }
/// }
/// let shared: Shared<Index> = std::sync::Arc::new(std::sync::Mutex::new(Service::new(Identity::from_seed(&[1; 32]), Index, ServiceConfig::default(), 1)));
/// assert!(shared.lock().unwrap().directory().is_empty());
/// ```
pub type Shared<I> = Arc<Mutex<Service<I>>>;

/// Lock a shared service, recovering from a panic in another thread (the state is plain data).
///
/// ```
/// use icebridge::app::driver::{lock, ServiceApp};
/// use icebridge::app::service::{LocalIndex, LocalTorrent, Service, ServiceConfig};
/// use icebridge::identity::Identity;
/// struct Index;
/// impl LocalIndex for Index {
///     fn search(&self, _: &str, _: usize) -> Vec<LocalTorrent> { vec![] }
///     fn list_all(&self) -> Vec<LocalTorrent> { vec![] }
///     fn torrent_bytes(&self, _: &[u8; 20]) -> Option<Vec<u8>> { None }
/// }
/// let (_app, client) = ServiceApp::new(Service::new(Identity::from_seed(&[1; 32]), Index, ServiceConfig::default(), 1));
/// assert!(lock(client.shared()).take_events().is_empty());
/// ```
pub fn lock<I: LocalIndex>(shared: &Shared<I>) -> MutexGuard<'_, Service<I>> {
    shared
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// The [`App`] that drives a shared [`Service`].
///
/// ```
/// use icebridge::app::driver::ServiceApp;
/// use icebridge::app::service::{LocalIndex, LocalTorrent, Service, ServiceConfig};
/// use icebridge::identity::Identity;
/// use icebridge::runtime::App;
/// struct Index;
/// impl LocalIndex for Index {
///     fn search(&self, _: &str, _: usize) -> Vec<LocalTorrent> { vec![] }
///     fn list_all(&self) -> Vec<LocalTorrent> { vec![] }
///     fn torrent_bytes(&self, _: &[u8; 20]) -> Option<Vec<u8>> { None }
/// }
/// let (mut app, _client) = ServiceApp::new(Service::new(Identity::from_seed(&[1; 32]), Index, ServiceConfig::default(), 1));
/// assert!(app.take_outbound().is_empty());
/// ```
pub struct ServiceApp<I: LocalIndex + Send + 'static> {
    /// The service.
    shared: Shared<I>,
    /// Monotonic origin for the service's millisecond clock.
    start: Instant,
    /// Last time idle state was cleaned, milliseconds.
    last_evict_ms: u64,
}

impl<I: LocalIndex + Send + 'static> ServiceApp<I> {
    /// Wrap a service; returns the app for the driver and the client for everyone else.
    ///
    /// ```
    /// use icebridge::app::driver::ServiceApp;
    /// use icebridge::app::service::{LocalIndex, LocalTorrent, Service, ServiceConfig};
    /// use icebridge::identity::Identity;
    /// struct Index;
    /// impl LocalIndex for Index {
    ///     fn search(&self, _: &str, _: usize) -> Vec<LocalTorrent> { vec![] }
    ///     fn list_all(&self) -> Vec<LocalTorrent> { vec![] }
    ///     fn torrent_bytes(&self, _: &[u8; 20]) -> Option<Vec<u8>> { None }
    /// }
    /// let (_app, client) = ServiceApp::new(Service::new(Identity::from_seed(&[1; 32]), Index, ServiceConfig::default(), 1));
    /// assert_eq!(std::sync::Arc::strong_count(client.shared()), 2);
    /// ```
    #[must_use]
    pub fn new(service: Service<I>) -> (Self, Client<I>) {
        let shared = Arc::new(Mutex::new(service));
        let start = Instant::now();
        (
            Self {
                shared: Arc::clone(&shared),
                start,
                last_evict_ms: 0,
            },
            Client { shared, start },
        )
    }

    /// Milliseconds since the app was created.
    fn now_ms(&self) -> u64 {
        u64::try_from(self.start.elapsed().as_millis()).unwrap_or(u64::MAX)
    }
}

/// The side of a [`ServiceApp`] that other threads use. After queueing a request call
/// [`Handle::poll`](crate::runtime::Handle::poll) so the driver sends it.
///
/// ```
/// use icebridge::app::driver::{Client, ServiceApp};
/// use icebridge::app::service::{LocalIndex, LocalTorrent, Service, ServiceConfig};
/// use icebridge::identity::Identity;
/// struct Index;
/// impl LocalIndex for Index {
///     fn search(&self, _: &str, _: usize) -> Vec<LocalTorrent> { vec![] }
///     fn list_all(&self) -> Vec<LocalTorrent> { vec![] }
///     fn torrent_bytes(&self, _: &[u8; 20]) -> Option<Vec<u8>> { None }
/// }
/// let (_app, client): (_, Client<Index>) = ServiceApp::new(Service::new(Identity::from_seed(&[1; 32]), Index, ServiceConfig::default(), 1));
/// let again = client.clone();
/// assert!(again.wait_events(std::time::Duration::from_millis(1)).is_empty());
/// ```
pub struct Client<I: LocalIndex + Send + 'static> {
    /// The service.
    shared: Shared<I>,
    /// The app's monotonic origin.
    start: Instant,
}

impl<I: LocalIndex + Send + 'static> Clone for Client<I> {
    fn clone(&self) -> Self {
        Self {
            shared: Arc::clone(&self.shared),
            start: self.start,
        }
    }
}

impl<I: LocalIndex + Send + 'static> Client<I> {
    /// The shared service, for anything the client does not wrap. Change it in place: a thread in
    /// [`Client::wait_events`] is not woken by a service put in its place.
    ///
    /// ```
    /// use icebridge::app::driver::ServiceApp;
    /// use icebridge::app::service::{LocalIndex, LocalTorrent, Service, ServiceConfig};
    /// use icebridge::identity::Identity;
    /// struct Index;
    /// impl LocalIndex for Index {
    ///     fn search(&self, _: &str, _: usize) -> Vec<LocalTorrent> { vec![] }
    ///     fn list_all(&self) -> Vec<LocalTorrent> { vec![] }
    ///     fn torrent_bytes(&self, _: &[u8; 20]) -> Option<Vec<u8>> { None }
    /// }
    /// let (_app, client) = ServiceApp::new(Service::new(Identity::from_seed(&[1; 32]), Index, ServiceConfig::default(), 1));
    /// assert!(icebridge::app::driver::lock(client.shared()).directory().is_empty());
    /// ```
    #[must_use]
    pub fn shared(&self) -> &Shared<I> {
        &self.shared
    }

    /// Milliseconds on the service's clock.
    fn now_ms(&self) -> u64 {
        u64::try_from(self.start.elapsed().as_millis()).unwrap_or(u64::MAX)
    }

    /// Queue a search of `targets`; see [`Service::search`].
    ///
    /// ```
    /// use icebridge::app::driver::ServiceApp;
    /// use icebridge::app::service::{LocalIndex, LocalTorrent, Service, ServiceConfig};
    /// use icebridge::identity::Identity;
    /// struct Index;
    /// impl LocalIndex for Index {
    ///     fn search(&self, _: &str, _: usize) -> Vec<LocalTorrent> { vec![] }
    ///     fn list_all(&self) -> Vec<LocalTorrent> { vec![] }
    ///     fn torrent_bytes(&self, _: &[u8; 20]) -> Option<Vec<u8>> { None }
    /// }
    /// let (_app, client) = ServiceApp::new(Service::new(Identity::from_seed(&[1; 32]), Index, ServiceConfig::default(), 1));
    /// assert!(client.search("ubuntu", 10, 1, &[[2; 32]], 1_000).is_some());
    /// ```
    #[must_use]
    pub fn search(
        &self,
        keywords: &str,
        limit: i32,
        ttl: i32,
        targets: &[[u8; 32]],
        timeout_ms: u64,
    ) -> Option<[u8; 32]> {
        let now = self.now_ms();
        lock(&self.shared).search(keywords, limit, ttl, targets, now, wall_sec(), timeout_ms)
    }

    /// Queue a catalog browse of `target`; see [`Service::browse`].
    ///
    /// ```
    /// use icebridge::app::driver::ServiceApp;
    /// use icebridge::app::service::{LocalIndex, LocalTorrent, Service, ServiceConfig};
    /// use icebridge::identity::Identity;
    /// struct Index;
    /// impl LocalIndex for Index {
    ///     fn search(&self, _: &str, _: usize) -> Vec<LocalTorrent> { vec![] }
    ///     fn list_all(&self) -> Vec<LocalTorrent> { vec![] }
    ///     fn torrent_bytes(&self, _: &[u8; 20]) -> Option<Vec<u8>> { None }
    /// }
    /// let (_app, client) = ServiceApp::new(Service::new(Identity::from_seed(&[1; 32]), Index, ServiceConfig::default(), 1));
    /// client.browse(&[2; 32], 1_000);
    /// ```
    pub fn browse(&self, target: &[u8; 32], timeout_ms: u64) {
        let now = self.now_ms();
        lock(&self.shared).browse(target, now, wall_sec(), timeout_ms);
    }

    /// Queue a metadata fetch; see [`Service::fetch_metadata`].
    ///
    /// ```
    /// use icebridge::app::driver::ServiceApp;
    /// use icebridge::app::service::{LocalIndex, LocalTorrent, Service, ServiceConfig};
    /// use icebridge::identity::Identity;
    /// struct Index;
    /// impl LocalIndex for Index {
    ///     fn search(&self, _: &str, _: usize) -> Vec<LocalTorrent> { vec![] }
    ///     fn list_all(&self) -> Vec<LocalTorrent> { vec![] }
    ///     fn torrent_bytes(&self, _: &[u8; 20]) -> Option<Vec<u8>> { None }
    /// }
    /// let (_app, client) = ServiceApp::new(Service::new(Identity::from_seed(&[1; 32]), Index, ServiceConfig::default(), 1));
    /// client.fetch_metadata(&[2; 32], &[3; 20], 1_000);
    /// ```
    pub fn fetch_metadata(&self, holder: &[u8; 32], info_hash: &[u8; 20], timeout_ms: u64) {
        let now = self.now_ms();
        lock(&self.shared).fetch_metadata(holder, info_hash, now, wall_sec(), timeout_ms);
    }

    /// Wait up to `timeout` for results of this node's requests; whatever arrived, possibly
    /// nothing.
    ///
    /// ```
    /// use icebridge::app::driver::ServiceApp;
    /// use icebridge::app::service::{LocalIndex, LocalTorrent, Service, ServiceConfig};
    /// use icebridge::identity::Identity;
    /// struct Index;
    /// impl LocalIndex for Index {
    ///     fn search(&self, _: &str, _: usize) -> Vec<LocalTorrent> { vec![] }
    ///     fn list_all(&self) -> Vec<LocalTorrent> { vec![] }
    ///     fn torrent_bytes(&self, _: &[u8; 20]) -> Option<Vec<u8>> { None }
    /// }
    /// let (_app, client) = ServiceApp::new(Service::new(Identity::from_seed(&[1; 32]), Index, ServiceConfig::default(), 1));
    /// assert!(client.wait_events(std::time::Duration::from_millis(10)).is_empty());
    /// ```
    #[must_use]
    pub fn wait_events(&self, timeout: std::time::Duration) -> Vec<super::service::Event> {
        let start = Instant::now();
        let mut service = lock(&self.shared);
        let ready = Arc::clone(&service.event_ready);
        loop {
            let events = service.take_events();
            let remaining = timeout.saturating_sub(start.elapsed());
            if !events.is_empty() || remaining.is_zero() {
                return events;
            }
            (service, _) = ready
                .wait_timeout(service, remaining)
                .unwrap_or_else(std::sync::PoisonError::into_inner);
        }
    }
}

/// Unix seconds now.
fn wall_sec() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
}

impl<I: LocalIndex + Send + 'static> App for ServiceApp<I> {
    fn on_message(&mut self, source: &[u8; 32], payload: &[u8]) -> bool {
        let now = self.now_ms();
        lock(&self.shared).on_message(source, payload, now, wall_sec())
    }

    fn take_outbound(&mut self) -> Vec<([u8; 32], Vec<u8>)> {
        let now = self.now_ms();
        let mut service = lock(&self.shared);
        if now.saturating_sub(self.last_evict_ms) > 60_000 {
            self.last_evict_ms = now;
            service.evict_idle(now);
        }
        service
            .take_outbound()
            .into_iter()
            .map(|o| (o.target, o.payload))
            .collect()
    }
}
