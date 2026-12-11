//! A packet the reorder buffer keeps must be one that in-order delivery can reach: sequence numbers
//! never wrap past `u32::MAX`, so nothing at or behind `received_through` modulo 2^32 is bufferable.

use icebridge::kernels::{is_bufferable, is_next_in_order, MAX_BUFFERED_INBOUND};

/// Whether advancing one in-order sequence at a time from `received_through` reaches `sequence`.
fn deliverable(received_through: u32, sequence: u32) -> bool {
    let mut through = received_through;
    for _ in 0..MAX_BUFFERED_INBOUND {
        if through == sequence {
            return true;
        }
        let next = through.wrapping_add(1);
        if !is_next_in_order(through, next) {
            return false;
        }
        through = next;
    }
    through == sequence
}

#[test]
fn test_a_sequence_across_the_wrap_is_not_bufferable() {
    // Distance 3 modulo 2^32, but in-order delivery stops at u32::MAX.
    assert!(!is_bufferable(u32::MAX - 1, 1));
    assert!(!is_bufferable(u32::MAX, 1));
    assert!(!is_bufferable(u32::MAX - 30, 0));
    assert!(!is_bufferable(u32::MAX - 30, 1));
}

#[test]
fn test_the_window_still_reaches_u32_max() {
    assert!(is_bufferable(u32::MAX - 2, u32::MAX));
    assert!(is_bufferable(u32::MAX - MAX_BUFFERED_INBOUND, u32::MAX));
    assert!(!is_bufferable(
        u32::MAX - MAX_BUFFERED_INBOUND - 1,
        u32::MAX
    ));
    assert!(!is_bufferable(u32::MAX - 1, u32::MAX)); // next in order, not ahead of a gap
}

#[test]
fn test_every_bufferable_sequence_near_the_wrap_is_deliverable() {
    let edge = MAX_BUFFERED_INBOUND + 2;
    for received_through in (u32::MAX - edge..=u32::MAX).chain(0..edge) {
        for sequence in (u32::MAX - edge..=u32::MAX).chain(0..edge) {
            if is_bufferable(received_through, sequence) {
                assert!(
                    deliverable(received_through, sequence),
                    "{sequence} is buffered after {received_through} but can never be delivered"
                );
            }
        }
    }
}
