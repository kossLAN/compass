use std::collections::{BTreeSet, HashMap};
use std::io;
use std::net::{Ipv4Addr, SocketAddr, UdpSocket as StdUdpSocket};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, Weak};
use std::time::{Duration, Instant};

use bytes::Bytes;
use compass_proto::{
    MAX_RELAY_PAYLOAD, NodeId, RELAY_KEEPALIVE, RELAY_TIMEOUT, RelayFrame, SignalMessage,
};
use futures_util::StreamExt as _;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::UdpSocket;
use tokio::sync::mpsc;
use tokio::task::JoinHandle;

use crate::client::ice::Activity;
use crate::link;

const QUEUE: usize = 256;
const READ_RETRY: Duration = Duration::from_millis(100);
const NOTICE_INTERVAL: Duration = Duration::from_secs(5);

pub struct Relay {
    wireguard: SocketAddr,
    proxies: Mutex<HashMap<NodeId, Proxy>>,
    links: Mutex<HashMap<usize, Link>>,
    attached: AtomicU64,
    activity: Activity,
}

struct Proxy {
    socket: Arc<UdpSocket>,
    address: SocketAddr,
    lighthouse: Option<usize>,
    noticed: Option<Instant>,
    task: JoinHandle<()>,
}

impl Drop for Proxy {
    fn drop(&mut self) {
        self.task.abort();
    }
}

struct Link {
    generation: u64,
    frames: mpsc::Sender<Bytes>,
}

struct Attachment<'a> {
    relay: &'a Relay,
    lighthouse: usize,
    generation: u64,
}

impl Drop for Attachment<'_> {
    fn drop(&mut self) {
        let mut links = lock(&self.relay.links);

        if links
            .get(&self.lighthouse)
            .is_some_and(|link| link.generation == self.generation)
        {
            links.remove(&self.lighthouse);
        }
    }
}

pub struct Attached<'a> {
    attachment: Attachment<'a>,
    outgoing: mpsc::Receiver<Bytes>,
}

impl Attached<'_> {
    pub async fn run<S, F>(self, stream: S, signals: F) -> io::Error
    where
        S: AsyncRead + AsyncWrite + Send + 'static,
        F: Fn(NodeId, SignalMessage),
    {
        let Self {
            attachment,
            outgoing,
        } = self;
        let relay = attachment.relay;
        let (mut reader, writer) = link::split(stream);
        let first_keepalive = tokio::time::Instant::now() + RELAY_KEEPALIVE;
        let mut keepalive = tokio::time::interval_at(first_keepalive, RELAY_KEEPALIVE);
        let sending = link::send(writer, outgoing);
        let receiving = relay.receive(&mut reader, signals);
        tokio::pin!(sending, receiving);

        loop {
            tokio::select! {
                sent = &mut sending => {
                    return match sent {
                        Ok(()) => io::Error::other("another relay connection replaced this one"),
                        Err(error) => error,
                    };
                },
                error = &mut receiving => return error,
                _ = keepalive.tick() => {
                    relay.enqueue(attachment.lighthouse, RelayFrame::Keepalive.encode());
                },
            }
        }
    }
}

impl Relay {
    pub fn new(listen_port: u16, activity: Activity) -> Arc<Self> {
        Arc::new(Self {
            wireguard: SocketAddr::from((Ipv4Addr::LOCALHOST, listen_port)),
            proxies: Mutex::default(),
            links: Mutex::default(),
            attached: AtomicU64::new(0),
            activity,
        })
    }

    pub fn set_peers(self: &Arc<Self>, peers: &BTreeSet<NodeId>) {
        let mut proxies = lock(&self.proxies);
        proxies.retain(|peer, _| peers.contains(peer));

        for peer in peers {
            if proxies.contains_key(peer) {
                continue;
            }

            match self.open(*peer) {
                Ok(proxy) => {
                    proxies.insert(*peer, proxy);
                },
                Err(error) => tracing::warn!(%peer, %error, "failed to open a relay socket"),
            }
        }
    }

    fn open(self: &Arc<Self>, peer: NodeId) -> io::Result<Proxy> {
        let socket = StdUdpSocket::bind((Ipv4Addr::LOCALHOST, 0))?;
        socket.set_nonblocking(true)?;
        let socket = Arc::new(UdpSocket::from_std(socket)?);
        let address = socket.local_addr()?;
        let task = tokio::spawn(forward(
            Arc::downgrade(self),
            peer,
            Arc::clone(&socket),
            self.wireguard,
        ));
        Ok(Proxy {
            socket,
            address,
            lighthouse: None,
            noticed: None,
            task,
        })
    }

    pub fn endpoints(&self) -> HashMap<NodeId, SocketAddr> {
        lock(&self.proxies)
            .iter()
            .map(|(peer, proxy)| (*peer, proxy.address))
            .collect()
    }

    pub fn set_routes(&self, routes: impl IntoIterator<Item = (NodeId, Option<usize>)>) {
        let mut proxies = lock(&self.proxies);

        for (peer, lighthouse) in routes {
            if let Some(proxy) = proxies.get_mut(&peer) {
                proxy.lighthouse = lighthouse;
            }
        }
    }

    pub fn connected(&self) -> BTreeSet<usize> {
        lock(&self.links).keys().copied().collect()
    }

    pub fn attach(&self, lighthouse: usize) -> Attached<'_> {
        let generation = self.attached.fetch_add(1, Ordering::Relaxed);
        let (frames, outgoing) = mpsc::channel(QUEUE);
        lock(&self.links).insert(lighthouse, Link { generation, frames });
        let attachment = Attachment {
            relay: self,
            lighthouse,
            generation,
        };
        Attached {
            attachment,
            outgoing,
        }
    }

    async fn receive<S, F>(&self, reader: &mut link::Reader<S>, signals: F) -> io::Error
    where
        S: AsyncRead,
        F: Fn(NodeId, SignalMessage),
    {
        loop {
            let frame = match tokio::time::timeout(RELAY_TIMEOUT, reader.next()).await {
                Ok(Some(Ok(frame))) => frame,
                Ok(Some(Err(error))) => return error,
                Ok(None) => {
                    return io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "the lighthouse closed the connection",
                    );
                },
                Err(_) => {
                    return io::Error::new(
                        io::ErrorKind::TimedOut,
                        "the lighthouse stopped answering",
                    );
                },
            };

            match RelayFrame::decode(frame) {
                Some(RelayFrame::Packet { peer, payload }) => self.deliver(peer, &payload),
                Some(RelayFrame::Signal { peer, message }) => signals(peer, message),
                Some(RelayFrame::Keepalive) => {},
                None => {
                    return io::Error::new(
                        io::ErrorKind::InvalidData,
                        "the lighthouse sent an invalid frame",
                    );
                },
            }
        }
    }

    fn send(&self, peer: NodeId, payload: Bytes) {
        let lighthouse = {
            let mut proxies = lock(&self.proxies);
            let Some(proxy) = proxies.get_mut(&peer) else {
                return;
            };
            self.note_traffic(peer, proxy);
            proxy.lighthouse
        };

        if let Some(lighthouse) = lighthouse {
            self.enqueue(lighthouse, RelayFrame::Packet { peer, payload }.encode());
        }
    }

    pub fn signal(&self, lighthouse: usize, peer: NodeId, message: SignalMessage) -> bool {
        self.enqueue(lighthouse, RelayFrame::Signal { peer, message }.encode())
    }

    fn enqueue(&self, lighthouse: usize, frame: Bytes) -> bool {
        lock(&self.links)
            .get(&lighthouse)
            .is_some_and(|link| link.frames.try_send(frame).is_ok())
    }

    fn deliver(&self, peer: NodeId, payload: &[u8]) {
        let mut proxies = lock(&self.proxies);

        let Some(proxy) = proxies.get_mut(&peer) else {
            return;
        };

        self.note_traffic(peer, proxy);

        if let Err(error) = proxy.socket.try_send_to(payload, self.wireguard) {
            tracing::debug!(%peer, %error, "dropped a relayed packet");
        }
    }

    fn note_traffic(&self, peer: NodeId, proxy: &mut Proxy) {
        let now = Instant::now();

        if proxy
            .noticed
            .is_none_or(|at| now.duration_since(at) >= NOTICE_INTERVAL)
        {
            proxy.noticed = Some(now);
            self.activity.note(peer);
        }
    }
}

async fn forward(relay: Weak<Relay>, peer: NodeId, socket: Arc<UdpSocket>, wireguard: SocketAddr) {
    let mut buffer = vec![0; MAX_RELAY_PAYLOAD];

    loop {
        let (length, source) = match socket.recv_from(&mut buffer).await {
            Ok(received) => received,
            Err(error) => {
                tracing::debug!(%peer, %error, "failed to read from a relay socket");
                tokio::time::sleep(READ_RETRY).await;
                continue;
            },
        };

        if source != wireguard {
            continue;
        }

        let Some(relay) = relay.upgrade() else {
            return;
        };

        relay.send(peer, Bytes::copy_from_slice(&buffer[..length]));
    }
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}
