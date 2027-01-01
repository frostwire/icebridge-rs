//! A client of the control API.
use serde_json::Value;
use std::{
    io::{Read, Write},
    net::TcpStream,
    time::Duration,
};

/// The data of the answer to one request, which must have this HTTP status. With `auth` it sends
/// the token `fixture`.
pub fn request(port: u16, path: &str, body: Value, auth: bool, status: u16) -> Value {
    let mut stream = TcpStream::connect(("127.0.0.1", port)).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(30)))
        .unwrap();
    let (method, text) = if body.is_null() {
        ("GET", String::new())
    } else {
        ("POST", body.to_string())
    };
    let header = if auth {
        "X-IceBridge-Token: fixture\r\n"
    } else {
        ""
    };
    write!(
        stream,
        "{method} {path} HTTP/1.0\r\n{header}Content-Length: {}\r\n\r\n{text}",
        text.len()
    )
    .unwrap();
    let mut reply = String::new();
    stream.read_to_string(&mut reply).unwrap();
    assert!(reply.starts_with(&format!("HTTP/1.1 {status} ")), "{reply}");
    let v: Value = serde_json::from_str(reply.split_once("\r\n\r\n").unwrap().1).unwrap();
    assert_eq!(v["ok"], status == 200);
    v["data"].clone()
}
