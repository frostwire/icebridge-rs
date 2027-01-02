//! Hostile application payloads never panic, and what decodes re-encodes to something that decodes
//! to the same value.
#![no_main]
use icebridge::app::catalog::{decode_and_verify_page, parse_manifest, BrowseRequest};
use icebridge::app::digest::{tokenize, IndexDigest};
use icebridge::app::metadata::{MetadataChunk, MetadataRequest};
use icebridge::app::search::{SearchRequest, SearchResponse};
use icebridge::{b64, json};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if icebridge::app::search::is_empty_answer(data) {
        let envelope = icebridge::wire::mesh::MeshView::decode(data).unwrap();
        let body = envelope.payload();
        assert!(SearchRequest::from_json(body).is_none());
        let answer = SearchResponse::from_json(body).unwrap();
        assert!(answer.chunk_index == 0 && answer.final_chunk && answer.rows.is_empty());
    }
    if let Some(r) = SearchRequest::from_json(data) {
        assert_eq!(SearchRequest::from_json(r.to_json().as_bytes()), Some(r));
    }
    if let Some(r) = SearchResponse::from_json(data) {
        let again = SearchResponse::from_json(r.to_json().as_bytes());
        assert!(again.is_some());
    }
    if let Some(r) = BrowseRequest::from_json(data) {
        assert_eq!(BrowseRequest::from_json(r.to_json().as_bytes()), Some(r));
    }
    if let Some(r) = MetadataRequest::from_json(data) {
        assert_eq!(MetadataRequest::from_json(r.to_json().as_bytes()), Some(r));
    }
    if let Some(r) = MetadataChunk::from_json(data) {
        assert_eq!(MetadataChunk::from_json(r.to_json().as_bytes()), Some(r));
    }
    let _ = parse_manifest(data);
    let _ = decode_and_verify_page(data, &[vec![0; 32]], &[7; 32]);
    let _ = IndexDigest::from_bytes(data);
    let _ = json::parse(data);
    let mut input = data;
    match icebridge::identity_file::read_seed(&mut input) {
        Ok(_) => {
            assert!(data.len() <= 4096);
            assert!(std::str::from_utf8(data).is_ok());
        }
        Err(error) => assert_eq!(error.kind(), std::io::ErrorKind::InvalidData),
    }
    assert!(data.len() - input.len() <= 4097);
    if let Ok(text) = std::str::from_utf8(data) {
        if let Some(seed) = icebridge::hex::decode::<32>(text) {
            assert_eq!(icebridge::hex::encode(&seed), text.to_ascii_lowercase());
        }
        let _ = tokenize(text);
        let _ = b64::decode(text);
    }
});
