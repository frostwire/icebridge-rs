//! Mining of proof-of-work identities: a seed whose public key's node id (`SHA-1(pub)`) has at
//! least `bits` leading zero bits. FrostWire mints identities at 20 bits and refuses peers below it.
//!
//! ```
//! use icebridge::miner::mine;
//! use icebridge::identity::{leading_zero_bits, node_id_of, Identity};
//!
//! let seed = mine(8, 1, &[0u8; 32]).expect("8 bits take a few hundred tries");
//! let id = Identity::from_seed(&seed);
//! assert!(leading_zero_bits(&node_id_of(id.public())) >= 8);
//! ```

use crate::identity::{leading_zero_bits, node_id_of, Identity};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

/// Mine a seed with `bits` leading zero bits using `threads` threads. The search starts from
/// `start` (a 32-byte counter base), so the result is deterministic for a given `start` and
/// `threads == 1`, and unpredictable only if `start` is random. Returns `None` if `bits` is above
/// 64 (an unreasonable amount of work).
///
/// ```
/// use icebridge::miner::mine;
/// assert!(mine(65, 1, &[0; 32]).is_none());
/// ```
#[must_use]
pub fn mine(bits: u32, threads: usize, start: &[u8; 32]) -> Option<[u8; 32]> {
    if bits > 64 {
        return None;
    }
    let threads = threads.max(1);
    let found = Arc::new(AtomicBool::new(false));
    let handles: Vec<_> = (0..threads)
        .map(|t| {
            let found = Arc::clone(&found);
            let mut seed = *start;
            // Each thread walks its own residue class of the counter in the last 8 bytes.
            let base = u64::from_be_bytes([
                seed[24], seed[25], seed[26], seed[27], seed[28], seed[29], seed[30], seed[31],
            ]);
            std::thread::spawn(move || {
                let mut counter = base.wrapping_add(t as u64);
                let step = threads as u64;
                // At most 64 bits of work were asked for: a hit comes long before the counter wraps.
                loop {
                    if found.load(Ordering::Relaxed) {
                        return None;
                    }
                    seed[24..].copy_from_slice(&counter.to_be_bytes());
                    let id = Identity::from_seed(&seed);
                    if leading_zero_bits(&node_id_of(id.public())) >= bits {
                        found.store(true, Ordering::Relaxed);
                        return Some(seed);
                    }
                    counter = counter.wrapping_add(step);
                }
            })
        })
        .collect();
    let mut result = None;
    for h in handles {
        if let Ok(Some(s)) = h.join() {
            result.get_or_insert(s);
        }
    }
    result
}
