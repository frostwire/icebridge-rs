//! A relay owned by the calling process, with a loopback HTTP control API.

use crate::{
    control::{
        http::ControlServer,
        queue::InboundQueue,
        runtime_backend::{QueueApp, RuntimeBackend},
        tokens::Tokens,
        Api,
    },
    identity::Identity,
    node::Config,
    registry::Role,
    runtime::{spawn, Handle},
};
use std::{fmt, io, net::SocketAddr, sync::Arc};

/// Settings for one relay. Use in-memory tokens for an app or a token file for a launcher.
///
/// ```
/// use icebridge::{control::tokens::Tokens, embedded::Options, identity::Identity, registry::Role};
/// let tokens = Tokens::in_memory();
/// tokens.add_runtime_token("example").unwrap();
/// let options = Options {
///     identity: Identity::from_seed(&[1; 32]),
///     role: Role::Client,
///     bind: ([127, 0, 0, 1], 0).into(),
///     control_port: 0,
///     tokens,
///     shared: false,
/// };
/// ```
pub struct Options {
    /// Signing identity, typically from [`crate::identity_file::load_identity`].
    pub identity: Identity,
    /// Mesh role.
    pub role: Role,
    /// UDP endpoint. Port zero requests an available port.
    pub bind: SocketAddr,
    /// TCP port on 127.0.0.1, or zero to let the OS choose.
    pub control_port: u16,
    /// Credentials for authenticated control requests.
    pub tokens: Tokens,
    /// Accept messages for the shared inbox.
    pub shared: bool,
}

/// The service that could not start and its operating system error.
///
/// ```
/// use icebridge::embedded::StartError;
/// let error = StartError::Udp(std::io::ErrorKind::AddrInUse.into());
/// assert!(error.to_string().contains("UDP"));
/// ```
#[derive(Debug)]
pub enum StartError {
    /// Binding or starting the UDP node failed.
    Udp(io::Error),
    /// Starting loopback HTTP failed. The node has stopped.
    Control(io::Error),
}

impl fmt::Display for StartError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Udp(e) => write!(f, "cannot start UDP node: {e}"),
            Self::Control(e) => write!(f, "cannot start the control API: {e}"),
        }
    }
}

impl std::error::Error for StartError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Udp(e) | Self::Control(e) => Some(e),
        }
    }
}

/// A running relay. Dropping it blocks until the server and node have stopped.
///
/// ```
/// # fn launch(options: icebridge::embedded::Options) -> Result<(), icebridge::embedded::StartError> {
/// let relay = icebridge::embedded::Relay::start(options)?;
/// assert_ne!(relay.udp_port(), 0);
/// Ok(())
/// # }
/// ```
pub struct Relay {
    /// Tuple fields drop in order. Keep the node alive until every HTTP worker exits.
    running: Option<(ControlServer, Arc<Handle>)>,
}

impl Relay {
    /// Start the node and its control server.
    ///
    /// # Errors
    /// Returns the failing service and OS error if binding or thread creation fails.
    ///
    /// ```
    /// # fn launch(options: icebridge::embedded::Options) -> Result<(), icebridge::embedded::StartError> {
    /// let relay = icebridge::embedded::Relay::start(options)?;
    /// assert_ne!(relay.control_port(), 0);
    /// # Ok(()) }
    /// ```
    pub fn start(options: Options) -> Result<Self, StartError> {
        let cfg = Config::embedded(options.role);
        let difficulty = cfg.identity_difficulty;
        let queue = Arc::new(InboundQueue::new());
        queue.set_shared_enabled(options.shared);
        let app = QueueApp::new(Arc::clone(&queue)).with_identity(*options.identity.public());
        let node =
            Arc::new(spawn(options.identity, cfg, options.bind, app).map_err(StartError::Udp)?);
        let api = Api::new(
            RuntimeBackend::new(Arc::clone(&node)),
            Arc::new(options.tokens),
            queue,
            difficulty,
        );
        let control =
            ControlServer::start(([127, 0, 0, 1], options.control_port).into(), api, false)
                .map_err(StartError::Control)?;
        Ok(Self {
            running: Some((control, node)),
        })
    }

    /// Bound UDP port, or zero after stop.
    ///
    /// ```
    /// # fn show(relay: &icebridge::embedded::Relay) {
    /// println!("{}", relay.udp_port());
    /// # }
    /// ```
    pub fn udp_port(&self) -> u16 {
        self.running
            .as_ref()
            .map_or(0, |(_, node)| node.local_addr().port())
    }

    /// Loopback HTTP port, or zero after stop.
    ///
    /// ```
    /// # fn show(relay: &icebridge::embedded::Relay) {
    /// println!("{}", relay.control_port());
    /// # }
    /// ```
    pub fn control_port(&self) -> u16 {
        self.running
            .as_ref()
            .map_or(0, |(server, _)| server.local_addr().port())
    }

    /// Connections to other nodes, those still shaking hands included; zero after stop.
    ///
    /// ```
    /// # fn show(relay: &icebridge::embedded::Relay) {
    /// println!("{}", relay.sessions());
    /// # }
    /// ```
    pub fn sessions(&self) -> usize {
        self.running
            .as_ref()
            .map_or(0, |(_, node)| node.status().sessions)
    }

    /// Join control workers and then the node. Repeated calls have no effect.
    ///
    /// ```
    /// # fn finish(mut relay: icebridge::embedded::Relay) {
    /// relay.stop();
    /// assert_eq!(relay.udp_port(), 0);
    /// # }
    /// ```
    pub fn stop(&mut self) {
        drop(self.running.take());
    }
}
