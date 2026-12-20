use std::time::Duration;

use bytes::{Buf as _, BufMut as _, Bytes, BytesMut};

use crate::{NodeId, SignalMessage};

pub const RELAY_PROTOCOL: &str = "compass-relay";
pub const RELAY_KEEPALIVE: Duration = Duration::from_secs(60);
pub const RELAY_TIMEOUT: Duration = Duration::from_secs(150);
pub const MAX_RELAY_PAYLOAD: usize = u16::MAX as usize;
pub const MAX_RELAY_FRAME: usize = HEADER_LEN + MAX_RELAY_PAYLOAD;

const HEADER_LEN: usize = 1 + 8;
const PACKET: u8 = 1;
const KEEPALIVE: u8 = 2;
const SIGNAL: u8 = 3;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RelayFrame {
    Packet {
        peer: NodeId,
        payload: Bytes,
    },
    Signal {
        peer: NodeId,
        message: SignalMessage,
    },
    Keepalive,
}

impl RelayFrame {
    pub fn encode(&self) -> Bytes {
        match self {
            Self::Packet { peer, payload } => {
                let mut frame = BytesMut::with_capacity(HEADER_LEN + payload.len());
                frame.put_u8(PACKET);
                frame.put_u64(peer.0);
                frame.put_slice(payload);
                frame.freeze()
            },
            Self::Signal { peer, message } => {
                let mut frame = BytesMut::with_capacity(HEADER_LEN);
                frame.put_u8(SIGNAL);
                frame.put_u64(peer.0);
                serde_json::to_writer((&mut frame).writer(), message)
                    .expect("a signal always serializes");
                frame.freeze()
            },
            Self::Keepalive => Bytes::from_static(&[KEEPALIVE]),
        }
    }

    pub fn decode(mut frame: BytesMut) -> Option<Self> {
        let kind = *frame.first()?;

        if kind == KEEPALIVE {
            return (frame.len() == 1).then_some(Self::Keepalive);
        }

        if frame.len() < HEADER_LEN || frame.len() > MAX_RELAY_FRAME {
            return None;
        }

        frame.advance(1);
        let peer = NodeId(frame.get_u64());

        match kind {
            PACKET => Some(Self::Packet {
                peer,
                payload: frame.freeze(),
            }),
            SIGNAL => Some(Self::Signal {
                peer,
                message: serde_json::from_slice(&frame).ok()?,
            }),
            _ => None,
        }
    }
}
