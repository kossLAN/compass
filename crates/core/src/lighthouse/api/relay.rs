use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, PoisonError};

use axum::extract::{Request, State};
use axum::http::{StatusCode, header};
use axum::response::{IntoResponse as _, Response};
use bytes::Bytes;
use compass_proto::{
    NodeId, RELAY_KEEPALIVE, RELAY_PROTOCOL, RELAY_TIMEOUT, RelayFrame, SignalMessage,
};
use futures_util::StreamExt as _;
use hyper::upgrade::OnUpgrade;
use hyper_util::rt::TokioIo;
use tokio::io::AsyncRead;
use tokio::sync::mpsc;

use super::auth::authenticate;
use super::{ApiError, AppState};
use crate::link;

const QUEUE: usize = 256;

#[derive(Default)]
pub struct Relays {
    links: Mutex<HashMap<NodeId, Link>>,
    attached: AtomicU64,
}

struct Link {
    generation: u64,
    frames: mpsc::Sender<Bytes>,
}

impl Relays {
    fn attach(&self, id: NodeId) -> (u64, mpsc::Receiver<Bytes>) {
        let generation = self.attached.fetch_add(1, Ordering::Relaxed);
        let (frames, receiver) = mpsc::channel(QUEUE);
        self.links
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(id, Link { generation, frames });
        (generation, receiver)
    }

    fn detach(&self, id: NodeId, generation: u64) {
        let mut links = self.links.lock().unwrap_or_else(PoisonError::into_inner);

        if links
            .get(&id)
            .is_some_and(|link| link.generation == generation)
        {
            links.remove(&id);
        }
    }

    fn forward(&self, to: NodeId, frame: Bytes) {
        let links = self.links.lock().unwrap_or_else(PoisonError::into_inner);

        if let Some(link) = links.get(&to) {
            let _ = link.frames.try_send(frame);
        }
    }
}

pub async fn accept(
    State(state): State<AppState>,
    mut request: Request,
) -> Result<Response, ApiError> {
    let id = authenticate(request.extensions(), &state)?;
    let wants_relay = request
        .headers()
        .get(header::UPGRADE)
        .is_some_and(|protocol| {
            protocol
                .as_bytes()
                .eq_ignore_ascii_case(RELAY_PROTOCOL.as_bytes())
        });
    let upgrade = request
        .extensions_mut()
        .remove::<OnUpgrade>()
        .filter(|_| wants_relay)
        .ok_or_else(|| ApiError::bad_request(format!("expected an upgrade to {RELAY_PROTOCOL}")))?;

    state.tasks.spawn(serve(state.clone(), id, upgrade));
    Ok((
        StatusCode::SWITCHING_PROTOCOLS,
        [
            (header::CONNECTION, "upgrade"),
            (header::UPGRADE, RELAY_PROTOCOL),
        ],
    )
        .into_response())
}

async fn serve(state: AppState, id: NodeId, upgrade: OnUpgrade) {
    let stream = match upgrade.await {
        Ok(stream) => TokioIo::new(stream),
        Err(error) => {
            tracing::debug!(node = %id, %error, "the relay upgrade failed");
            return;
        },
    };

    let (mut reader, writer) = link::split(stream);
    let (generation, outgoing) = state.relays.attach(id);
    let mut worlds = state.registry.subscribe();
    let mut keepalive = tokio::time::interval(RELAY_KEEPALIVE);
    let sending = link::send(writer, outgoing);
    let receiving = receive(&state, id, &mut reader);
    tokio::pin!(sending, receiving);
    tracing::debug!(node = %id, "relay connected");

    let reason = loop {
        tokio::select! {
            () = state.cancel.cancelled() => break "the lighthouse is shutting down",
            changed = worlds.changed() => {
                if changed.is_err() || !worlds.borrow_and_update().lists(id) {
                    break "the node is no longer listed";
                }
            },
            sent = &mut sending => {
                break match sent {
                    Ok(()) => "the node opened another relay connection",
                    Err(_) => "the connection failed",
                };
            },
            reason = &mut receiving => break reason,
            _ = keepalive.tick() => state.relays.forward(id, RelayFrame::Keepalive.encode()),
        }
    };

    state.relays.detach(id, generation);
    tracing::debug!(node = %id, reason, "relay disconnected");
}

async fn receive<S>(state: &AppState, id: NodeId, reader: &mut link::Reader<S>) -> &'static str
where
    S: AsyncRead,
{
    loop {
        let frame = match tokio::time::timeout(RELAY_TIMEOUT, reader.next()).await {
            Ok(Some(Ok(frame))) => frame,
            Ok(_) => return "the node closed the connection",
            Err(_) => return "the node stopped answering",
        };

        match RelayFrame::decode(frame) {
            Some(RelayFrame::Packet { peer, payload }) => {
                if state.registry.sees(id, peer) {
                    let frame = RelayFrame::Packet { peer: id, payload }.encode();
                    state.relays.forward(peer, frame);
                }
            },
            Some(RelayFrame::Signal { peer, message }) => {
                if let Err(reason) = check_signal(state, id, peer, &message) {
                    tracing::debug!(node = %id, %peer, reason, "refused an ICE signal");
                    continue;
                }

                let frame = RelayFrame::Signal { peer: id, message }.encode();
                state.relays.forward(peer, frame);
            },
            Some(RelayFrame::Keepalive) => state.registry.touch(id),
            None => return "the node sent an invalid frame",
        }
    }
}

fn check_signal(
    state: &AppState,
    from: NodeId,
    to: NodeId,
    message: &SignalMessage,
) -> Result<(), &'static str> {
    if state.signals.check_key(&from).is_err() {
        return Err("too many signals");
    }

    if message.session().check().is_err() {
        return Err("the signal is invalid");
    }

    if !state.registry.sees(from, to) {
        return Err("the nodes are not peers");
    }

    Ok(())
}
