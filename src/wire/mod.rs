//! Byte formats of the IceBridge wire protocol (version 2).
//!
//! Every decoder here takes untrusted bytes, returns a view that borrows them, and never panics or
//! allocates. Every encoder writes into a caller-supplied buffer.

pub mod fragment;
pub mod mesh;
pub mod node_meta;
pub mod packet;
pub mod relay;

/// Protocol version carried in every rUDP header (`IceBridgeConstants.PROTOCOL_VERSION`).
pub const PROTOCOL_VERSION: u8 = 2;
