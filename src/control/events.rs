//! Bounded control-plane history. Only static descriptions and public peer identifiers enter it.
use super::{encode_url, now_ms, param, Value};
use std::{collections::VecDeque, sync::Mutex};

/// Java IceBridgeEventLog.DEFAULT_CAPACITY.
const CAPACITY: usize = 5000;
/// Severity in ascending order.
const LEVELS: [&str; 4] = ["DEBUG", "INFO", "WARN", "ERROR"];
/// Recognized filters, including categories produced only by application protocols.
const CATEGORIES: [&str; 9] = [
    "SEARCH", "FORWARD", "DIGEST", "PEER", "REGISTRY", "RELAY", "METRICS", "ERROR", "GENERAL",
];

/// A single occurrence with a bounded description.
#[derive(Clone)]
struct Event {
    /// Unix milliseconds.
    time: i64,
    /// Index into LEVELS.
    level: usize,
    /// Java event category.
    category: &'static str,
    /// Unpadded base64url or empty.
    peer: String,
    /// Description without request contents.
    message: &'static str,
}

impl Event {
    /// Java field names for the HTTP response.
    fn json(self) -> Value {
        Value::Obj(vec![
            ("timestampMs".into(), Value::Int(self.time)),
            ("level".into(), Value::Str(LEVELS[self.level].into())),
            ("category".into(), Value::Str(self.category.into())),
            ("peerPub".into(), Value::Str(self.peer)),
            ("message".into(), Value::Str(self.message.into())),
        ])
    }
}

/// One history per API instance.
#[derive(Default)]
pub(super) struct Log(Mutex<VecDeque<Event>>);
impl Log {
    /// Successful operation involving a known peer.
    pub(super) fn info(&self, category: &'static str, peer: &[u8; 32], message: &'static str) {
        self.record(1, category, encode_url(peer), message);
    }

    /// Do not retain user input from an error (including arbitrary paths).
    pub(super) fn failure(&self, internal: bool) {
        if internal {
            self.record(3, "ERROR", String::new(), "Control handler failed");
        } else {
            self.record(2, "ERROR", String::new(), "Control request refused");
        }
    }

    /// Keep insertion order even when two threads finish in the same millisecond.
    fn record(&self, level: usize, category: &'static str, peer: String, message: &'static str) {
        let mut events = self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if events.len() == CAPACITY {
            events.pop_front();
        }
        events.push_back(Event {
            time: now_ms(),
            level,
            category,
            peer,
            message,
        });
    }

    /// Snapshot matching entries newest first and serialize after releasing the lock.
    pub(super) fn query(&self, query: &str) -> Value {
        let get = |name| param(query, name).unwrap_or_default();
        let level = get("level");
        let min = LEVELS
            .iter()
            .position(|s| s.eq_ignore_ascii_case(level.trim()))
            .unwrap_or(0);
        let csv = get("category");
        let categories: Vec<_> = CATEGORIES
            .iter()
            .copied()
            .filter(|c| csv.split(',').any(|s| s.trim().eq_ignore_ascii_case(c)))
            .collect();
        let text = get("q").to_lowercase();
        let peer = get("peer").to_ascii_lowercase();
        let since = get("since").parse::<i64>().unwrap_or(0);
        let limit = get("limit").parse::<i32>().unwrap_or(100).clamp(1, 1000) as usize;
        let matches: Vec<_> = self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .iter()
            .rev()
            .filter(|e| {
                e.level >= min
                    && e.time >= since
                    && (categories.is_empty() || categories.contains(&e.category))
                    && (text.is_empty() || e.message.to_lowercase().contains(&text))
                    && (peer.is_empty() || e.peer.to_ascii_lowercase().contains(&peer))
            })
            .take(limit)
            .cloned()
            .collect();
        Value::Arr(matches.into_iter().map(Event::json).collect())
    }
}
