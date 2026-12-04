#![expect(
    clippy::big_endian_bytes,
    reason = "the STUN magic cookie is in network byte order"
)]

use std::net::SocketAddr;

pub const MAGIC_COOKIE: u32 = 0x2112_a442;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Datagram {
    pub local: SocketAddr,
    pub remote: SocketAddr,
    pub payload: Vec<u8>,
}

pub fn is_stun(payload: &[u8]) -> bool {
    payload.get(4..8) == Some(MAGIC_COOKIE.to_be_bytes().as_slice())
}
