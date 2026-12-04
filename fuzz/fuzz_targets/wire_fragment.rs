//! A stream of fragments: the reassembler never panics and never exceeds its bounds.
#![no_main]
use icebridge::wire::fragment::{Reassembler, MAX_PENDING_GROUPS};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let mut r: Reassembler<u8> = Reassembler::new();
    // Each record: key, index, total, last flag, length, then that many chunk bytes.
    let mut rest = data;
    let mut now = 0u64;
    while rest.len() >= 5 {
        let (key, index, total, last, len) = (rest[0], rest[1], rest[2], rest[3] & 1 == 1, rest[4]);
        let len = usize::from(len).min(rest.len() - 5);
        let chunk = &rest[5..5 + len];
        rest = &rest[5 + len..];
        now += 1_000_000;
        r.accept(key, u32::from(index), u32::from(total), last, chunk, now);
        assert!(r.pending_group_count() <= MAX_PENDING_GROUPS);
        let _ = r.has_expired(now, |_| true);
    }
});
