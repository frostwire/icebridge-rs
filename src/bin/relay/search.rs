//! Standalone search service and its registry import.
use super::Failure;
use icebridge::{
    app::{
        directory::caps,
        driver::{lock, Client, ServiceApp},
        service::{LocalIndex, LocalTorrent, Service, ServiceConfig},
    },
    identity::Identity,
    runtime::Handle,
    wire::mesh,
};
use std::{
    sync::{mpsc, Arc},
    thread,
    time::{Duration, Instant},
};

/// A relay shares no files.
pub(super) struct Empty;
impl LocalIndex for Empty {
    fn search(&self, _: &str, _: usize) -> Vec<LocalTorrent> {
        vec![]
    }
    fn list_all(&self) -> Vec<LocalTorrent> {
        vec![]
    }
    fn torrent_bytes(&self, _: &[u8; 20]) -> Option<Vec<u8>> {
        None
    }
}

/// Service acknowledges even unknown payloads, so route its protocols explicitly.
pub(super) fn handles(payload: &[u8]) -> bool {
    mesh::MeshView::decode(payload).is_ok_and(|view| {
        matches!(
            mesh::effective(view.protocol_id()),
            mesh::SEARCH
                | mesh::CATALOG
                | mesh::METADATA
                | mesh::NODE_META
                | mesh::INDEX_DIGEST
                | mesh::CLUSTER_DIGEST
        )
    })
}

/// Suppress empty answers so only holders reply.
pub(super) fn service(
    identity: Identity,
    difficulty: u32,
) -> Result<(ServiceApp<Empty>, Client<Empty>), Failure> {
    let config = ServiceConfig {
        identity_difficulty: difficulty,
        max_forward_targets: icebridge::node::FORWARDER_FANOUT,
        suppress_empty_answers: true,
        ..ServiceConfig::default()
    };
    let seed = getrandom::u64().map_err(|e| Failure::Runtime(e.to_string()))?;
    Ok(ServiceApp::new(Service::new(identity, Empty, config, seed)))
}

/// One worker per forwarding relay. Dropping the guard interrupts its wait and joins it.
pub(super) struct Sync {
    /// Interrupt the wait between registry pages.
    stop: mpsc::SyncSender<()>,
    /// Taken once on shutdown.
    worker: Option<thread::JoinHandle<()>>,
}
impl Sync {
    /// Sample a bounded page immediately and on each refresh, outside the service lock.
    pub(super) fn start(node: Arc<Handle>, client: Client<Empty>) -> Result<Self, Failure> {
        let (stop, rx) = mpsc::sync_channel(1);
        let start = Instant::now();
        let worker = thread::Builder::new()
            .spawn(move || loop {
                let peers = node.peers(100, false);
                let now = u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX);
                // Insertion into a full directory may need to select an eviction victim.
                for batch in peers.chunks(10) {
                    let mut service = lock(client.shared());
                    let directory = service.directory_mut();
                    for peer in batch {
                        let key = &peer.public;
                        if key == node.public() {
                            continue;
                        }
                        // Refresh liveness without resetting failures or overwriting NODE_META.
                        match directory.get(key) {
                            None => directory.apply_peer_meta(
                                key,
                                caps::from_role(peer.role.name()),
                                now,
                            ),
                            Some(entry) if entry.failures == 0 => directory.mark_contact(key, now),
                            Some(_) => {}
                        }
                    }
                }
                if rx.recv_timeout(Duration::from_secs(5)) != Err(mpsc::RecvTimeoutError::Timeout) {
                    break;
                }
            })
            .map_err(|e| Failure::Runtime(format!("cannot start registry sync: {e}")))?;
        Ok(Self {
            stop,
            worker: Some(worker),
        })
    }
}
impl Drop for Sync {
    fn drop(&mut self) {
        let _ = self.stop.send(());
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}
