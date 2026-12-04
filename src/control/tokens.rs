//! The bearer tokens that protect the control API (`IceBridgeTokens`): one token per line in a
//! file (`#` starts a comment), sent by clients in the `X-IceBridge-Token` header.
//!
//! The file is re-read when it changes, holds at most 64 KiB and 128 tokens of at most 256
//! printable characters, and a token is compared in constant time. A node can also hold tokens
//! that live only in memory.
//!
//! ```
//! use icebridge::control::tokens::Tokens;
//!
//! let tokens = Tokens::in_memory();
//! tokens.add_runtime_token("s3cret-token").unwrap();
//! assert!(tokens.is_valid("s3cret-token"));
//! assert!(!tokens.is_valid("wrong"));
//! ```

use std::collections::BTreeSet;
use std::io::Write;
use std::path::PathBuf;
use std::sync::Mutex;
use std::time::SystemTime;

/// Largest tokens file.
pub const MAX_FILE_BYTES: usize = 65_536;
/// Most tokens.
pub const MAX_TOKENS: usize = 128;
/// Longest token.
pub const MAX_TOKEN_LENGTH: usize = 256;

/// The loaded state.
#[derive(Default)]
struct State {
    /// Tokens from the file plus the runtime ones, in order of loading.
    tokens: Vec<String>,
    /// Tokens that exist only in memory.
    runtime: Vec<String>,
    /// Modification time of the file at the last load.
    loaded_mtime: Option<SystemTime>,
}

/// The token set.
///
/// ```
/// use icebridge::control::tokens::Tokens;
/// let t: Tokens = Tokens::in_memory();
/// t.add_runtime_token("abc").unwrap();
/// assert!(t.is_valid("abc"));
/// ```
pub struct Tokens {
    /// The tokens file, if any.
    path: Option<PathBuf>,
    /// State.
    state: Mutex<State>,
}

/// Whether `token` is 1 to 256 printable ASCII characters (no space).
fn valid_token(token: &str) -> bool {
    !token.is_empty()
        && token.len() <= MAX_TOKEN_LENGTH
        && token.bytes().all(|b| b > b' ' && b <= b'~')
}

/// Compare two byte strings in time that does not depend on where they differ.
fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

impl Tokens {
    /// Tokens kept in the file at `path` (it need not exist yet).
    ///
    /// ```
    /// use icebridge::control::tokens::Tokens;
    /// let t = Tokens::from_file("/nonexistent/tokens.txt".into());
    /// assert!(t.is_empty());
    /// ```
    #[must_use]
    pub fn from_file(path: PathBuf) -> Self {
        let t = Self {
            path: Some(path),
            state: Mutex::new(State::default()),
        };
        t.load(true);
        t
    }

    /// Tokens that live only in memory.
    ///
    /// ```
    /// assert!(icebridge::control::tokens::Tokens::in_memory().is_empty());
    /// ```
    #[must_use]
    pub fn in_memory() -> Self {
        Self {
            path: None,
            state: Mutex::new(State::default()),
        }
    }

    /// Lock the state.
    fn lock(&self) -> std::sync::MutexGuard<'_, State> {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Re-read the file when it changed (or when `force`). A bad file leaves only the runtime
    /// tokens.
    fn load(&self, force: bool) {
        let Some(path) = &self.path else { return };
        let mut s = self.lock();
        let mtime = std::fs::metadata(path).and_then(|m| m.modified()).ok();
        if !force && mtime == s.loaded_mtime {
            return;
        }
        let mut loaded = s.runtime.clone();
        let parsed = (|| -> Option<()> {
            let meta = std::fs::metadata(path).ok()?;
            if !meta.is_file() || meta.len() > MAX_FILE_BYTES as u64 {
                return None;
            }
            let text = String::from_utf8_lossy(&std::fs::read(path).ok()?).into_owned();
            for line in text.split('\n') {
                let line = line.trim_matches(|c: char| c <= ' ');
                if line.is_empty() || line.starts_with('#') {
                    continue;
                }
                if !valid_token(line) {
                    return None;
                }
                if !loaded.iter().any(|t| t == line) {
                    loaded.push(line.to_string());
                }
                if loaded.len() > MAX_TOKENS {
                    return None;
                }
            }
            Some(())
        })();
        s.tokens = if parsed.is_some() {
            loaded
        } else {
            s.runtime.clone()
        };
        s.loaded_mtime = mtime;
    }

    /// Whether `provided` is one of the tokens.
    ///
    /// ```
    /// use icebridge::control::tokens::Tokens;
    /// let t = Tokens::in_memory();
    /// t.add_runtime_token("abc").unwrap();
    /// assert!(t.is_valid("abc") && !t.is_valid("abd") && !t.is_valid(""));
    /// assert!(!t.is_valid(&"a".repeat(300)));
    /// ```
    #[must_use]
    pub fn is_valid(&self, provided: &str) -> bool {
        if provided.is_empty() || provided.len() > MAX_TOKEN_LENGTH {
            return false;
        }
        self.load(false);
        let s = self.lock();
        // Every candidate is compared, so the time does not reveal which one matched.
        s.tokens.iter().fold(false, |found, t| {
            constant_time_eq(provided.as_bytes(), t.as_bytes()) | found
        })
    }

    /// Whether there are no tokens (the API then refuses every request but `/health`).
    ///
    /// ```
    /// assert!(icebridge::control::tokens::Tokens::in_memory().is_empty());
    /// ```
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.load(false);
        self.lock().tokens.is_empty()
    }

    /// The first token, for a client of this node to use.
    ///
    /// ```
    /// use icebridge::control::tokens::Tokens;
    /// let t = Tokens::in_memory();
    /// assert_eq!(t.client_token(), None);
    /// t.add_runtime_token("abc").unwrap();
    /// assert_eq!(t.client_token().as_deref(), Some("abc"));
    /// ```
    #[must_use]
    pub fn client_token(&self) -> Option<String> {
        self.load(false);
        self.lock().tokens.first().cloned()
    }

    /// Add a token that exists only in memory.
    ///
    /// # Errors
    ///
    /// The token is not 1 to 256 printable characters, or there are already 128 tokens.
    ///
    /// ```
    /// use icebridge::control::tokens::Tokens;
    /// let t = Tokens::in_memory();
    /// assert!(t.add_runtime_token("with space").is_err());
    /// assert!(t.add_runtime_token("fine").is_ok());
    /// ```
    pub fn add_runtime_token(&self, token: &str) -> Result<(), &'static str> {
        let mut s = self.lock();
        if !valid_token(token) || s.tokens.len() >= MAX_TOKENS {
            return Err("invalid or excessive runtime token");
        }
        if !s.runtime.iter().any(|t| t == token) {
            s.runtime.push(token.to_string());
        }
        if !s.tokens.iter().any(|t| t == token) {
            s.tokens.push(token.to_string());
        }
        Ok(())
    }

    /// Make a new random token (32 bytes, hex), append it to the file with owner-only permissions
    /// and return it.
    ///
    /// # Errors
    ///
    /// There is no file, it is full or too large, or it cannot be written.
    ///
    /// ```
    /// use icebridge::control::tokens::Tokens;
    /// let path = std::env::temp_dir().join(format!("icebridge-tokens-doc-{}.txt", std::process::id()));
    /// let t = Tokens::from_file(path.clone());
    /// let token = t.generate_and_add()?;
    /// assert_eq!(token.len(), 64);
    /// assert!(t.is_valid(&token));
    /// # std::fs::remove_file(path)?;
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    pub fn generate_and_add(&self) -> std::io::Result<String> {
        let path = self
            .path
            .clone()
            .ok_or_else(|| std::io::Error::other("token generation requires a tokens file"))?;
        self.load(false);
        if self.lock().tokens.len() >= MAX_TOKENS {
            return Err(std::io::Error::other("too many configured tokens"));
        }
        let mut bytes = [0u8; 32];
        getrandom::fill(&mut bytes).map_err(|e| std::io::Error::other(e.to_string()))?;
        let token: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        if std::fs::metadata(&path).is_ok_and(|m| m.len() > (MAX_FILE_BYTES - 128) as u64) {
            return Err(std::io::Error::other("token file is full"));
        }
        let mut options = std::fs::OpenOptions::new();
        options.append(true).create(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut file = options.open(&path)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            file.set_permissions(std::fs::Permissions::from_mode(0o600))?;
        }
        write!(file, "\n# generated by icebridge\n{token}\n")?;
        drop(file);
        self.load(true);
        let known: BTreeSet<String> = self.lock().tokens.iter().cloned().collect();
        if known.contains(&token) {
            Ok(token)
        } else {
            Err(std::io::Error::other(
                "the generated token could not be loaded; review the tokens file",
            ))
        }
    }
}
