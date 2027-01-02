//! Private file publication for standalone seeds and desktop identities.
use crate::{hex, identity::Identity, identity_file::IdentityFile, miner::mine};
use std::io::Error;
use std::{
    io::{Read, Write},
    path::Path,
};

/// Create a brand-new file with owner-only permissions (`0o600` on Unix); fails if it exists.
fn open_new_secret(path: &Path) -> std::io::Result<std::fs::File> {
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let file = opts.open(path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        file.set_permissions(std::fs::Permissions::from_mode(0o600))?;
    }
    Ok(file)
}

/// Check that `path` does not already exist (including as a symlink) and that its parent
/// directory exists, before spending CPU mining.
fn preflight_seed_path(path: &Path) -> Result<(), Error> {
    let raw = path.to_string_lossy();
    if path.file_name().is_none() || raw.ends_with('/') || raw.ends_with('\\') {
        return Err(Error::other(format!(
            "cannot write {}: invalid output path",
            path.display()
        )));
    }
    if std::fs::symlink_metadata(path).is_ok() {
        return Err(Error::other(format!(
            "refusing to overwrite existing file: {}",
            path.display()
        )));
    }
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    if !parent.is_dir() {
        return Err(Error::other(format!(
            "cannot write {}: parent directory does not exist",
            path.display()
        )));
    }
    Ok(())
}

/// Write `content` to a new file at `path` with mode `0o600` (on Unix) without overwriting an
/// existing file and without leaving a partial file behind on failure.
fn publish(path: &Path, content: &[u8]) -> std::io::Result<()> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let mut nonce = [0u8; 8];
    getrandom::fill(&mut nonce).map_err(|e| std::io::Error::other(e.to_string()))?;
    let name = path.file_name().unwrap_or_default().to_string_lossy();
    let tmp = parent.join(format!(
        ".{name}.{}.{}.tmp",
        std::process::id(),
        hex::encode(&nonce)
    ));

    let mut file = open_new_secret(&tmp)?;
    if let Err(e) = file.write_all(content).and_then(|()| file.sync_all()) {
        drop(file);
        let _ = std::fs::remove_file(&tmp);
        return Err(e);
    }
    drop(file);

    // `hard_link` atomically publishes the complete 0o600 file and fails with AlreadyExists if
    // `path` (including a symlink) appeared while we were mining.
    let linked = std::fs::hard_link(&tmp, path);
    let _ = std::fs::remove_file(&tmp);
    match linked {
        Ok(()) => Ok(()),
        // No hard links here (FAT answers EPERM on Linux, ENOTSUP on macOS): write in place, still
        // only if the file is new, rather than lose the mined key.
        Err(e) if e.kind() != std::io::ErrorKind::AlreadyExists => {
            let mut file = open_new_secret(path)?;
            if let Err(we) = file.write_all(content).and_then(|()| file.sync_all()) {
                drop(file);
                let _ = std::fs::remove_file(path);
                return Err(we);
            }
            Ok(())
        }
        Err(e) => Err(e),
    }
}

/// Mine a standalone signing seed and publish it without overwriting an existing file.
///
/// # Errors
/// Returns an error if mining or private file creation fails.
///
/// ```no_run
/// let identity = icebridge::identity_file::mine_seed_file("relay.seed".as_ref(), 20)?;
/// # Ok::<(), std::io::Error>(())
/// ```
pub fn mine_seed_file(path: &Path, bits: u32) -> std::io::Result<Identity> {
    preflight_seed_path(path)?;
    let seed = fresh_seed(bits)?;
    publish(path, format!("{}\n", hex::encode(&seed)).as_bytes())
        .map_err(|e| Error::other(format!("cannot write {}: {e}", path.display())))?;
    Ok(Identity::from_seed(&seed))
}

/// Read the standalone signing seed written by [`mine_seed_file`].
/// Accepts 64 hex digits in either case with optional surrounding whitespace.
///
/// # Errors
/// Propagates file errors and returns [`std::io::ErrorKind::InvalidData`] for malformed
/// input or files larger than 4 KiB, including whitespace.
///
/// ```
/// use icebridge::identity_file::{mine_seed_file, read_seed_file};
/// let path = std::env::temp_dir().join(format!("example-{}.seed", std::process::id()));
/// let mined = mine_seed_file(&path, 0)?;
/// let loaded = read_seed_file(&path)?;
/// std::fs::remove_file(path)?;
/// assert_eq!(loaded.public(), mined.public());
/// # Ok::<(), std::io::Error>(())
/// ```
pub fn read_seed_file(path: &Path) -> std::io::Result<Identity> {
    read_seed(std::fs::File::open(path)?)
}

/// Read a standalone signing seed from a stream in the format of [`read_seed_file`].
/// Reads at most 4097 bytes to detect oversized input.
///
/// # Errors
/// Propagates read errors and returns [`std::io::ErrorKind::InvalidData`] for malformed
/// input or more than 4 KiB including whitespace.
///
/// ```
/// use icebridge::identity_file::read_seed;
/// let seed = "ab".repeat(32);
/// assert!(read_seed(seed.as_bytes()).is_ok());
/// ```
pub fn read_seed(reader: impl Read) -> std::io::Result<Identity> {
    /// Maximum seed file size in bytes, including whitespace.
    const LIMIT: usize = 4096;
    // Read one extra byte so a valid prefix cannot hide an oversized file.
    let mut bytes = Vec::new();
    reader.take(LIMIT as u64 + 1).read_to_end(&mut bytes)?;
    let seed = std::str::from_utf8(&bytes)
        .ok()
        .filter(|s| s.len() <= LIMIT)
        .and_then(|s| hex::decode(s.trim()))
        .ok_or_else(|| {
            Error::new(
                std::io::ErrorKind::InvalidData,
                "expected 64 hex digits in a seed file of at most 4 KiB",
            )
        })?;
    Ok(Identity::from_seed(&seed))
}

/// Random starting point shared by both identity formats.
fn fresh_seed(bits: u32) -> Result<[u8; 32], Error> {
    let mut start = [0u8; 32];
    getrandom::fill(&mut start).map_err(|e| Error::other(format!("no OS randomness: {e}")))?;
    let threads = std::thread::available_parallelism().map_or(1, usize::from);
    let seed = mine(bits, threads, &start)
        .ok_or_else(|| Error::other(format!("cannot mine {bits} bits")))?;
    Ok(seed)
}

/// Read an existing identity without writing. An empty placeholder returns `None`.
///
/// # Errors
/// Returns file read errors or invalid data for a damaged identity.
///
/// ```no_run
/// let saved = icebridge::identity_file::read_identity("identity.dat".as_ref())?;
/// # Ok::<(), std::io::Error>(())
/// ```
pub fn read_identity(path: &Path) -> std::io::Result<Option<Identity>> {
    let mut bytes = Vec::new();
    // The longest supported Java encoding is 235 bytes. Detect trailing bytes too.
    std::fs::File::open(path)?
        .take(236)
        .read_to_end(&mut bytes)?;
    if bytes.is_empty() {
        return Ok(None);
    }
    IdentityFile::decode(&bytes)
        .map(|file| Some(file.identity()))
        .ok_or_else(|| {
            std::io::Error::new(std::io::ErrorKind::InvalidData, "invalid identity file")
        })
}

/// Load a FrostWire identity, mining one only for a missing file or empty placeholder.
/// Mining can take minutes. Call this on a background thread.
///
/// # Errors
/// Returns an error if reading, decoding, locking, mining or saving fails.
///
/// ```no_run
/// let identity = icebridge::identity_file::load_identity("identity.dat".as_ref())?;
/// # Ok::<(), std::io::Error>(())
/// ```
pub fn load_identity(path: &Path) -> Result<Identity, Error> {
    let failure = |e: std::io::Error| Error::other(format!("cannot load or create identity: {e}"));
    let placeholder = match read_identity(path) {
        Ok(Some(identity)) => return Ok(identity),
        Ok(None) => {
            // Java reserves a new identity with an empty file. Never truncate a concurrent writer.
            let file = std::fs::OpenOptions::new()
                .read(true)
                .append(true)
                .open(path)
                .map_err(failure)?;
            file.try_lock()
                .map_err(|_| Error::other("identity file is busy"))?;
            Some(file)
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            if let Some(dir) = path.parent() {
                std::fs::create_dir_all(dir).map_err(failure)?;
            }
            preflight_seed_path(path)?;
            None
        }
        Err(e) => return Err(failure(e)),
    };
    eprintln!("Mining first-run IceBridge identity");
    let mut secret = [0; 32];
    getrandom::fill(&mut secret).map_err(|e| Error::other(e.to_string()))?;
    let keys = IdentityFile::new(fresh_seed(20)?, secret);
    let bytes = keys.encode();
    if let Some(mut file) = placeholder {
        if file.metadata().map_err(failure)?.len() != 0 {
            return Err(Error::other("identity changed while mining"));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            file.set_permissions(std::fs::Permissions::from_mode(0o600))
                .map_err(failure)?;
        }
        file.write_all(&bytes)
            .and_then(|()| file.sync_all())
            .map_err(failure)?;
    } else {
        publish(path, &bytes).map_err(failure)?;
    }
    Ok(keys.identity())
}
