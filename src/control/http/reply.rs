//! HTTP response writes and bounded shutdown after early rejection.
use super::MAX_BODY_BYTES;
use std::io::{self, Read, Write};
use std::net::{Shutdown, TcpStream};
use std::time::{Duration, Instant};

/// Floor applied to non-zero timeouts so sub-millisecond durations never truncate to zero on Unix.
pub(super) const MIN_SOCKET_TIMEOUT: Duration = Duration::from_millis(1);

/// The reason phrase of a status code.
fn reason(status: u16) -> &'static str {
    match status {
        200 => "OK",
        400 => "Bad Request",
        401 => "Unauthorized",
        413 => "Payload Too Large",
        _ => "Internal Server Error",
    }
}

/// Remaining budget until `deadline`, or a `TimedOut` error once expired.
pub(super) fn remaining_until(deadline: Instant) -> io::Result<Duration> {
    let rem = deadline.saturating_duration_since(Instant::now());
    if rem.is_zero() {
        return Err(io::Error::new(io::ErrorKind::TimedOut, "deadline exceeded"));
    }
    Ok(rem.max(MIN_SOCKET_TIMEOUT))
}

/// Write one JSON response before the write deadline.
pub(super) fn respond(
    stream: &TcpStream,
    status: u16,
    body: &str,
    keep_alive: bool,
    deadline: Instant,
) -> io::Result<()> {
    let reply = format!(
        "HTTP/1.1 {status} {}\r\nContent-Type: application/json; charset=UTF-8\r\nContent-Length: {}\r\nConnection: {}\r\n\r\n{body}",
        reason(status),
        body.len(),
        if keep_alive { "keep-alive" } else { "close" }
    );
    let bytes = reply.as_bytes();
    let mut written = 0usize;
    let mut out = stream;
    while written < bytes.len() {
        stream.set_write_timeout(Some(remaining_until(deadline)?))?;
        match out.write(&bytes[written..]) {
            Ok(0) => {
                return Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "failed to write response",
                ))
            }
            Ok(n) => written += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    stream.set_write_timeout(Some(remaining_until(deadline)?))?;
    out.flush()
}

/// Closing with unread input can reset the connection and truncate the reply.
/// Send EOF first, then discard queued input within the original request budget.
pub(super) fn reject(
    stream: &TcpStream,
    mut incoming: impl Read,
    status: u16,
    body: &str,
    write_timeout: Duration,
    deadline: Option<Instant>,
) -> io::Result<()> {
    let Some(deadline) = deadline else {
        return Ok(());
    };
    let write_deadline = deadline.min(Instant::now() + write_timeout);
    respond(stream, status, body, false, write_deadline)?;
    stream.shutdown(Shutdown::Write)?;
    let mut buf = [0; 8192];
    let mut left = MAX_BODY_BYTES;
    while left > 0 {
        stream.set_read_timeout(Some(remaining_until(deadline)?))?;
        let limit = left.min(buf.len());
        match incoming.read(&mut buf[..limit]) {
            Ok(0) => break,
            Ok(n) => left -= n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    Ok(())
}
