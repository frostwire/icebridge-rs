//! The cache of IceBridge hosts a node has met, kept in `icebridge_host_cache.txt`
//! (`IceBridgeHostCache`): one `host:port,ROLE,lastSuccessMs,consecutiveFailures` line per host
//! after a `#` comment header. A host is dropped after five failures in a row.
//!
//! Sans-IO: callers pass the wall-clock time and read and write the file text (or use
//! [`HostCache::load`] and [`HostCache::save`] for the file itself).
//!
//! ```
//! use icebridge::hostcache::HostCache;
//!
//! let mut cache = HostCache::parse("# header\nexample.org:6889,BOTH,1700000000000,0\n");
//! assert_eq!(cache.entries().len(), 1);
//! cache.add_or_update("10.0.0.2", 6889, Some("CLIENT"));
//! assert!(cache.to_text().contains("10.0.0.2:6889,CLIENT,0,0"));
//! ```

use std::path::Path;

/// Consecutive failures after which a host is forgotten.
pub const MAX_CONSECUTIVE_FAILURES: u32 = 5;
/// The comment line a saved file starts with.
const HEADER: &str =
    "# IceBridge host cache - host:port,ROLE,lastSuccessfulPingMs,consecutiveFailures";

/// A host in the cache.
///
/// ```
/// use icebridge::hostcache::HostCache;
/// let cache = HostCache::parse("example.org:6889,BOTH,5,0\n");
/// let host = &cache.entries()[0];
/// assert_eq!((host.host.as_str(), host.port, host.failures), ("example.org", 6889, 0));
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HostEntry {
    /// Host name or address (an IPv6 literal keeps its brackets).
    pub host: String,
    /// Port.
    pub port: i32,
    /// `BOTH`, `FORWARDER`, `CLIENT` or none.
    pub role: Option<String>,
    /// Wall-clock milliseconds of the last successful ping (0 when never).
    pub last_success_ms: i64,
    /// Failures since the last success.
    pub failures: u32,
}

/// The host cache.
///
/// ```
/// use icebridge::hostcache::HostCache;
/// let mut cache = HostCache::default();
/// cache.add_or_update("example.org", 6889, None);
/// assert_eq!(cache.entries().len(), 1);
/// ```
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct HostCache {
    /// Entries in file order.
    entries: Vec<HostEntry>,
}

/// Java's `String.trim()`: removes every character up to U+0020, and nothing else.
fn jtrim(s: &str) -> &str {
    s.trim_matches(|c: char| c <= ' ')
}

/// One line of the file: `None` for anything Java skips.
fn parse_line(line: &str) -> Option<HostEntry> {
    let parts: Vec<&str> = line.split(',').collect();
    if parts.len() < 2 {
        return None;
    }
    let hp = jtrim(parts[0]);
    let colon = hp.rfind(':').filter(|c| *c > 0)?;
    let host = jtrim(&hp[..colon]).to_string();
    let port: i32 = jtrim(&hp[colon + 1..]).parse().ok()?;
    let role = Some(parts[1].trim())
        .filter(|r| !r.is_empty())
        .map(String::from);
    let last_success_ms = parts
        .get(2)
        .and_then(|p| jtrim(p).parse::<i64>().ok())
        .unwrap_or(0);
    let failures = parts
        .get(3)
        .and_then(|p| jtrim(p).parse::<i32>().ok())
        .map_or(0, |f| u32::try_from(f.max(0)).unwrap_or(0));
    Some(HostEntry {
        host,
        port,
        role,
        last_success_ms,
        failures,
    })
}

impl HostCache {
    /// Read a file's text: blank lines and `#` comments are skipped, and so are lines that are
    /// not `host:port,role[,lastSuccess[,failures]]`. A number that does not parse counts as 0
    /// (the port must parse).
    ///
    /// ```
    /// use icebridge::hostcache::HostCache;
    /// let c = HostCache::parse("a:80,,5,x\nbroken\n");
    /// assert_eq!(c.entries()[0].last_success_ms, 5);
    /// assert_eq!(c.entries().len(), 1);
    /// ```
    #[must_use]
    pub fn parse(text: &str) -> Self {
        Self {
            entries: text
                .lines()
                .map(jtrim)
                .filter(|l| !l.is_empty() && !l.starts_with('#'))
                .filter_map(parse_line)
                .collect(),
        }
    }

    /// The file's text.
    ///
    /// ```
    /// use icebridge::hostcache::HostCache;
    /// assert!(HostCache::default().to_text().starts_with("# IceBridge host cache"));
    /// ```
    #[must_use]
    pub fn to_text(&self) -> String {
        let mut out = format!("{HEADER}\n");
        for e in &self.entries {
            out.push_str(&format!(
                "{}:{},{},{},{}\n",
                e.host,
                e.port,
                e.role.as_deref().unwrap_or(""),
                e.last_success_ms,
                e.failures
            ));
        }
        out
    }

    /// The entries.
    ///
    /// ```
    /// assert!(icebridge::hostcache::HostCache::default().entries().is_empty());
    /// ```
    #[must_use]
    pub fn entries(&self) -> &[HostEntry] {
        &self.entries
    }

    /// Position of `host:port`.
    fn find(&self, host: &str, port: i32) -> Option<usize> {
        self.entries
            .iter()
            .position(|e| e.host == host && e.port == port)
    }

    /// Add a host, or update the role of a known one (a missing role keeps the old one; the
    /// success time and failures are kept). Ignored for an empty host or a port that is not
    /// positive.
    ///
    /// ```
    /// use icebridge::hostcache::HostCache;
    /// let mut c = HostCache::default();
    /// c.add_or_update("a", 80, Some("BOTH"));
    /// c.add_or_update("a", 80, None);
    /// c.add_or_update("", 80, None);
    /// c.add_or_update("b", 0, None);
    /// assert_eq!(c.entries().len(), 1);
    /// assert_eq!(c.entries()[0].role.as_deref(), Some("BOTH"));
    /// ```
    pub fn add_or_update(&mut self, host: &str, port: i32, role: Option<&str>) {
        if host.is_empty() || port <= 0 {
            return;
        }
        let role = role.filter(|r| !r.is_empty());
        match self.find(host, port) {
            Some(i) => {
                if let Some(r) = role {
                    self.entries[i].role = Some(r.to_string());
                }
            }
            None => self.entries.push(HostEntry {
                host: host.to_string(),
                port,
                role: role.map(String::from),
                last_success_ms: 0,
                failures: 0,
            }),
        }
    }

    /// Record a successful ping at wall-clock `now_ms`: adds the host if unknown, resets its
    /// failures and keeps its role unless `role` is given.
    ///
    /// ```
    /// use icebridge::hostcache::HostCache;
    /// let mut c = HostCache::default();
    /// c.mark_success("a", 80, Some("CLIENT"), 1_000);
    /// assert_eq!(c.entries()[0].last_success_ms, 1_000);
    /// ```
    pub fn mark_success(&mut self, host: &str, port: i32, role: Option<&str>, now_ms: i64) {
        if host.is_empty() || port <= 0 {
            return;
        }
        let role = role.filter(|r| !r.is_empty());
        match self.find(host, port) {
            Some(i) => {
                let e = &mut self.entries[i];
                if let Some(r) = role {
                    e.role = Some(r.to_string());
                }
                e.last_success_ms = now_ms;
                e.failures = 0;
            }
            None => self.entries.push(HostEntry {
                host: host.to_string(),
                port,
                role: role.map(String::from),
                last_success_ms: now_ms,
                failures: 0,
            }),
        }
    }

    /// Record a successful ping of a host only if it is already cached.
    ///
    /// ```
    /// use icebridge::hostcache::HostCache;
    /// let mut c = HostCache::default();
    /// c.mark_success_if_known("a", 80, 5);
    /// assert!(c.entries().is_empty());
    /// ```
    pub fn mark_success_if_known(&mut self, host: &str, port: i32, now_ms: i64) {
        if let Some(i) = self.find(host, port) {
            self.entries[i].last_success_ms = now_ms;
            self.entries[i].failures = 0;
        }
    }

    /// Record a failed ping. After [`MAX_CONSECUTIVE_FAILURES`] in a row the host is removed and
    /// this returns true.
    ///
    /// ```
    /// use icebridge::hostcache::{HostCache, MAX_CONSECUTIVE_FAILURES};
    /// let mut c = HostCache::default();
    /// c.add_or_update("a", 80, None);
    /// for _ in 1..MAX_CONSECUTIVE_FAILURES { assert!(!c.mark_failure("a", 80)); }
    /// assert!(c.mark_failure("a", 80));
    /// assert!(c.entries().is_empty());
    /// assert!(!c.mark_failure("a", 80));
    /// ```
    pub fn mark_failure(&mut self, host: &str, port: i32) -> bool {
        let Some(i) = self.find(host, port) else {
            return false;
        };
        let failures = self.entries[i].failures + 1;
        if failures >= MAX_CONSECUTIVE_FAILURES {
            self.entries.remove(i);
            true
        } else {
            self.entries[i].failures = failures;
            false
        }
    }

    /// Hosts that answered a ping within `within_ms` of `now_ms` (all with any success when
    /// `within_ms` is not positive).
    ///
    /// ```
    /// use icebridge::hostcache::HostCache;
    /// let mut c = HostCache::default();
    /// c.mark_success("a", 80, None, 1_000);
    /// c.add_or_update("b", 80, None);
    /// assert_eq!(c.pingable(500, 1_200).len(), 1);
    /// assert_eq!(c.pingable(100, 1_200).len(), 0);
    /// assert_eq!(c.pingable(0, 9_999).len(), 1);
    /// ```
    #[must_use]
    pub fn pingable(&self, within_ms: i64, now_ms: i64) -> Vec<&HostEntry> {
        let cutoff = if within_ms > 0 { now_ms - within_ms } else { 0 };
        self.entries
            .iter()
            .filter(|e| e.last_success_ms > cutoff)
            .collect()
    }

    /// Read the cache from `path`; a missing or unreadable file is an empty cache.
    ///
    /// ```
    /// use icebridge::hostcache::HostCache;
    /// assert!(HostCache::load(std::path::Path::new("/nonexistent/hosts.txt")).entries().is_empty());
    /// ```
    #[must_use]
    pub fn load(path: &Path) -> Self {
        std::fs::read(path)
            .map(|b| Self::parse(&String::from_utf8_lossy(&b)))
            .unwrap_or_default()
    }

    /// Write the cache to `path` through a temporary file, creating missing directories.
    ///
    /// # Errors
    ///
    /// Any I/O error; the previous file is left as it was.
    ///
    /// ```
    /// use icebridge::hostcache::HostCache;
    /// let dir = std::env::temp_dir().join(format!("icebridge-doc-{}", std::process::id()));
    /// let path = dir.join("sub/hosts.txt");
    /// let mut c = HostCache::default();
    /// c.add_or_update("a", 80, Some("BOTH"));
    /// c.save(&path)?;
    /// assert_eq!(HostCache::load(&path), c);
    /// # std::fs::remove_dir_all(&dir)?;
    /// # Ok::<(), std::io::Error>(())
    /// ```
    pub fn save(&self, path: &Path) -> std::io::Result<()> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let mut tmp = path.as_os_str().to_owned();
        tmp.push(".tmp");
        let tmp = std::path::PathBuf::from(tmp);
        std::fs::write(&tmp, self.to_text())?;
        std::fs::rename(&tmp, path).inspect_err(|_| {
            let _ = std::fs::remove_file(&tmp);
        })
    }
}
