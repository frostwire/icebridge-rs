//! Arm before mining. A process descriptor remains tied to one lifetime even if a PID is reused.
use std::io;

/// Block one thread in the kernel so parent death also interrupts first-run mining.
pub(super) fn watch(pid: u32) -> io::Result<()> {
    let wait = subscribe(pid)?;
    std::thread::Builder::new()
        .name("parent-exit".into())
        .spawn(move || {
            if let Err(error) = wait() {
                eprintln!("parent wait failed: {error}");
                std::process::exit(1);
            }
            std::process::exit(0);
        })?;
    Ok(())
}

/// Register synchronously so an absent parent prevents readiness.
#[cfg(target_os = "macos")]
fn subscribe(pid: u32) -> io::Result<impl FnOnce() -> io::Result<()>> {
    use nix::sys::event::{EvFlags, EventFilter, FilterFlag, KEvent, Kqueue};
    let queue = Kqueue::new()?;
    let event = KEvent::new(
        pid as usize,
        EventFilter::EVFILT_PROC,
        EvFlags::EV_ADD | EvFlags::EV_ONESHOT,
        FilterFlag::NOTE_EXIT,
        0,
        0,
    );
    queue.kevent(&[event], &mut [], None)?;
    Ok(move || loop {
        match queue.kevent(&[], &mut [event], None) {
            Err(nix::errno::Errno::EINTR) | Ok(0) => continue,
            Err(e) => return Err(e.into()),
            Ok(_) => return Ok(()),
        }
    })
}

/// Linux 5.3+ signals a pidfd when the process exits, even before it is reaped.
#[cfg(target_os = "linux")]
fn subscribe(pid: u32) -> io::Result<impl FnOnce() -> io::Result<()>> {
    use rustix::{
        event::{poll, PollFd, PollFlags},
        process::{pidfd_open, Pid, PidfdFlags},
    };
    let id = i32::try_from(pid)
        .ok()
        .and_then(Pid::from_raw)
        .ok_or(io::ErrorKind::InvalidInput)?;
    let fd = pidfd_open(id, PidfdFlags::empty())?;
    Ok(move || loop {
        match poll(&mut [PollFd::new(&fd, PollFlags::IN)], None) {
            Err(rustix::io::Errno::INTR) | Ok(0) => continue,
            Err(e) => return Err(e.into()),
            Ok(_) => return Ok(()),
        }
    })
}

/// Ask for synchronization rights alone.
#[cfg(windows)]
fn subscribe(pid: u32) -> io::Result<impl FnOnce() -> io::Result<()>> {
    use winsafe::{co, HPROCESS};
    let process = HPROCESS::OpenProcess(co::PROCESS::SYNCHRONIZE, false, pid)
        .map_err(|e| io::Error::other(e.to_string()))?;
    Ok(move || {
        process
            .WaitForSingleObject(None)
            .map(|_| ())
            .map_err(|e| io::Error::other(e.to_string()))
    })
}

/// Other targets can still build and run the standalone relay.
#[cfg(not(any(target_os = "macos", target_os = "linux", windows)))]
fn subscribe(_: u32) -> io::Result<fn() -> io::Result<()>> {
    Err(io::ErrorKind::Unsupported.into())
}
