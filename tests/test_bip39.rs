//! Seed phrases reproduce the Java vectors, including how phrases are normalized.

mod common;

use common::vectors::{list, load, s, unhex};
use icebridge::bip39::{
    entropy_to_mnemonic, mnemonic_to_entropy, normalize, phrase_from_seed, seed_from_phrase,
    Bip39Error,
};
use icebridge::identity::Identity;

#[test]
fn test_entropy_encodes_to_the_same_words_as_java() {
    let v = load("bip39.json");
    let cases = list(&v, "encode");
    assert!(cases.len() >= 10);
    for c in cases {
        let entropy = unhex(s(c, "entropy"));
        assert_eq!(
            entropy_to_mnemonic(&entropy).as_deref(),
            Some(s(c, "mnemonic"))
        );
        assert_eq!(mnemonic_to_entropy(s(c, "mnemonic")), Ok(entropy.clone()));
        if entropy.len() == 32 {
            assert_eq!(
                phrase_from_seed(&entropy.clone().try_into().unwrap()),
                s(c, "mnemonic")
            );
        }
    }
}

#[test]
fn test_phrases_are_normalized_and_decoded_like_java() {
    let v = load("bip39.json");
    for c in list(&v, "decode") {
        let name = s(c, "name");
        let phrase = s(c, "phrase");
        assert_eq!(normalize(phrase), s(c, "normalized"), "{name}");
        let entropy = mnemonic_to_entropy(phrase)
            .ok()
            .map(|e| e.iter().map(|b| format!("{b:02x}")).collect::<String>());
        assert_eq!(entropy.as_deref(), c["entropy"].as_str(), "{name}: entropy");
        let seed = seed_from_phrase(phrase)
            .ok()
            .map(|e| e.iter().map(|b| format!("{b:02x}")).collect::<String>());
        assert_eq!(seed.as_deref(), c["seed"].as_str(), "{name}: seed");
    }
}

#[test]
fn test_errors_say_what_is_wrong() {
    let phrase = phrase_from_seed(&[1; 32]);
    let words: Vec<&str> = phrase.split(' ').collect();
    assert_eq!(seed_from_phrase(""), Err(Bip39Error::Empty));
    assert_eq!(mnemonic_to_entropy("   "), Err(Bip39Error::Empty));
    assert_eq!(seed_from_phrase("a b c"), Err(Bip39Error::WordCount(3)));
    let mut unknown = words.clone();
    unknown[4] = "notaword";
    assert_eq!(
        seed_from_phrase(&unknown.join(" ")),
        Err(Bip39Error::UnknownWord(5))
    );
    let mut bad = words.clone();
    bad[23] = if bad[23] == "zoo" { "abandon" } else { "zoo" };
    assert_eq!(seed_from_phrase(&bad.join(" ")), Err(Bip39Error::Checksum));
    assert!(Bip39Error::UnknownWord(2)
        .to_string()
        .contains("position 2"));
    assert!(Bip39Error::Checksum.to_string().contains("checksum"));
    assert!(Bip39Error::Empty.to_string().contains("empty"));
    assert!(entropy_to_mnemonic(&[0; 15]).is_none() && entropy_to_mnemonic(&[0; 36]).is_none());
}

#[test]
fn test_an_identity_survives_its_seed_phrase() {
    let id = Identity::from_seed(&[42; 32]);
    let restored = Identity::from_seed(&seed_from_phrase(&phrase_from_seed(&id.seed())).unwrap());
    assert_eq!(restored.public(), id.public());
}
