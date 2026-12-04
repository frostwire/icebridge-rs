//! `identity.dat`: what Java writes is read, and what is written is what Java reads.

mod common;

use common::vectors::{list, load, s, unhex};
use icebridge::identity_file::IdentityFile;

#[test]
fn test_files_written_by_java_are_read_and_damaged_ones_are_refused() {
    let v = load("identity_record.json");
    let cases = list(&v, "files");
    assert!(cases.len() >= 6);
    for c in cases {
        let name = s(c, "name");
        let got = IdentityFile::decode(&unhex(s(c, "file")));
        if name.starts_with("jdk layout") {
            assert!(
                c["loads"].as_bool().unwrap(),
                "Java loads the form the Rust node writes"
            );
            let file = got.unwrap_or_else(|| panic!("{name}"));
            assert_eq!(file.encode(), unhex(s(c, "file")), "{name}: byte for byte");
        } else if name.starts_with("saved by Java") {
            let file = got.unwrap_or_else(|| panic!("{name}"));
            assert_eq!(
                &file.identity().public()[..],
                &unhex(s(c, "ed25519_pub"))[..],
                "{name}"
            );
            assert_eq!(
                &file.x25519_public()[..],
                &unhex(s(c, "x25519_pub"))[..],
                "{name}"
            );
            // The file we would write for the same keys is the 48-byte (JDK) form, 200 bytes.
            let again = file.encode();
            assert_eq!(again.len(), 200);
            assert_eq!(IdentityFile::decode(&again), Some(file));
        } else {
            // Java reads some of these (trailing bytes, a short or altered X25519 public key);
            // a node that writes keys down should not accept them.
            assert!(got.is_none(), "{name}");
        }
    }
}

#[test]
fn test_malformed_files_are_refused() {
    let good = IdentityFile::new([3; 32], [4; 32]).encode();
    assert!(IdentityFile::decode(&[]).is_none());
    assert!(IdentityFile::decode(&good[..good.len() - 1]).is_none());
    assert!(IdentityFile::decode(&good[..100]).is_none());
    let mut huge = good.clone();
    huge[..4].copy_from_slice(&u32::MAX.to_be_bytes());
    assert!(IdentityFile::decode(&huge).is_none());
    let mut wrong_len = good.clone();
    wrong_len[3] = 47;
    assert!(IdentityFile::decode(&wrong_len).is_none());
    let mut x_header = good.clone();
    x_header[good.len() - 44 - 48 + 5] ^= 1;
    assert!(IdentityFile::decode(&x_header).is_none());
    let mut x_pub = good.clone();
    let last = good.len() - 1;
    x_pub[last] ^= 1;
    assert!(IdentityFile::decode(&x_pub).is_none());
    assert_eq!(
        format!("{:?}", IdentityFile::new([3; 32], [4; 32])),
        "IdentityFile { .. }"
    );
}

#[test]
fn test_x25519_public_keys_follow_rfc_7748() {
    // Alice and Bob's keys from RFC 7748 section 6.1.
    let alice = unhex("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a");
    let alice_pub = unhex("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a");
    let bob = unhex("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb");
    let bob_pub = unhex("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f");
    assert_eq!(
        &IdentityFile::new([0; 32], alice.try_into().unwrap()).x25519_public()[..],
        &alice_pub[..]
    );
    assert_eq!(
        &IdentityFile::new([0; 32], bob.try_into().unwrap()).x25519_public()[..],
        &bob_pub[..]
    );
}
