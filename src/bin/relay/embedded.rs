//! Desktop launcher options, deliberately separate from standalone operator flags.
use super::{hex, parent, Failure};
use icebridge::{
    control::tokens::Tokens,
    embedded::{Options, Relay, StartError},
    identity_file::load_identity,
    registry::Role,
};
use std::{io::Write, net::ToSocketAddrs, path::Path};

/// Options accepted from IceBridgeProcessLauncher.
const USAGE:&str="usage: icebridge-relay embedded [--rudp-port N] [--relay-port N] [--control-http-port N] [--role CLIENT|FORWARDER|BOTH] [--host HOST] [--identity-file FILE] [--no-dht] [--parent-pid PID] [--auth-tokens-file FILE]";

/// Apply the server's CLI defaults. The desktop owns discovery and application protocols.
pub(super) fn start(args: &[String]) -> Result<(), Failure> {
    let mut host = "0.0.0.0";
    let mut udp = 6889;
    let mut relay = 6888;
    let mut http = 8081;
    let mut role = Role::Forwarder;
    let mut identity = "identity.dat";
    let mut tokens = "icebridge-tokens.txt";
    let mut parent_pid = None;
    let mut args = args.iter().map(String::as_str);
    while let Some(flag) = args.next() {
        if flag == "--no-dht" {
            continue;
        }
        let value = args
            .next()
            .filter(|s| !s.is_empty() && !s.starts_with("--"))
            .ok_or(Failure::Usage(USAGE))?;
        let port = || {
            value
                .parse::<u16>()
                .map_err(|_| Failure::Usage("port must be between 0 and 65535"))
        };
        match flag {
            "--host" => host = value,
            "--rudp-port" => udp = port()?,
            "--control-http-port" => http = port()?,
            "--relay-port" => relay = port()?,
            "--identity-file" => identity = value,
            "--auth-tokens-file" => tokens = value,
            "--role" => {
                role = Role::from_name(&value.to_ascii_uppercase())
                    .ok_or(Failure::Usage("--role must be CLIENT, FORWARDER or BOTH"))?;
            }
            "--parent-pid" => {
                parent_pid = Some(
                    value
                        .parse::<u32>()
                        .ok()
                        .filter(|p| *p > 0)
                        .ok_or(Failure::Usage("--parent-pid needs a positive PID"))?,
                )
            }
            _ => return Err(Failure::Usage(USAGE)),
        }
    }
    if let Some(pid) = parent_pid {
        parent::watch(pid).map_err(|e| Failure::Runtime(format!("cannot watch parent: {e}")))?;
    }
    let bind = (host, udp)
        .to_socket_addrs()
        .ok()
        .and_then(|mut a| a.next())
        .ok_or(Failure::Usage("cannot resolve --host"))?;
    let identity =
        load_identity(Path::new(identity)).map_err(|e| Failure::Runtime(e.to_string()))?;
    let tokens = Tokens::from_file(tokens.into());
    if tokens.is_empty() {
        let mut bytes = [0; 32];
        getrandom::fill(&mut bytes).map_err(|e| Failure::Runtime(e.to_string()))?;
        tokens
            .add_runtime_token(&hex(&bytes))
            .map_err(|e| Failure::Runtime(e.into()))?;
    }
    let result = Relay::start(Options {
        identity,
        role,
        bind,
        control_port: http,
        tokens,
        shared: relay != 0 && role != Role::Client,
    });
    // The launcher prints its banner only once the UDP node has started.
    if let Err(StartError::Udp(e)) = result {
        return Err(Failure::Runtime(format!("cannot start: {e}")));
    }
    super::banner();
    let relay = result.map_err(|e| Failure::Runtime(e.to_string()))?;
    let mut stdout = std::io::stdout().lock();
    writeln!(stdout, "ICEBRIDGE_CONTROL_PORT={}", relay.control_port())
        .and_then(|()| stdout.flush())
        .map_err(|e| Failure::Runtime(format!("cannot announce control port: {e}")))?;
    drop(stdout);
    super::park()
}
