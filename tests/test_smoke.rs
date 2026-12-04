//! The crate builds and links; real tests arrive with the first module and its vectors.

#[test]
fn test_the_crate_links() {
    assert_eq!(env!("CARGO_PKG_NAME"), "icebridge-rs");
}
