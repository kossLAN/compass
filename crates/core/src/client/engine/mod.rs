mod plan;

use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime};

use compass_net::NetError;
use compass_proto::{
    CONTROL_PREFIX, DnsName, NodeId, PathKind, Peer, PeerStatus, PrivateKey, PublicKey,
    SignalMessage,
};
use ipnet::IpNet;
use tokio::sync::mpsc;

use crate::client::dataplane::{
    Backend, DataplaneError, Names, Path, Plan, Platform, Readiness, Stats,
};
use crate::client::dns;
use crate::client::ice::{IceEvent, IceHandle, IcePeer};
use crate::client::meshes::Mesh;
use crate::client::relay::Relay;

const RESOLVE_RETRY: Duration = Duration::from_secs(15);
const RESOLVE_INTERVAL: Duration = Duration::from_secs(300);
const RESYNC: Duration = Duration::from_secs(300);
const SYNC_RETRY: Duration = Duration::from_secs(10);
const WATCH_TICK: Duration = Duration::from_secs(5);
const SESSION_LIFETIME: Duration = Duration::from_secs(180);
const HANDSHAKE_PATIENCE: Duration = Duration::from_secs(10);

#[derive(Debug, Clone, Default)]
pub struct View {
    pub meshes: Vec<Mesh>,
    pub attached: BTreeMap<PublicKey, BTreeSet<usize>>,
    pub connected: BTreeSet<usize>,
    pub serves: BTreeMap<usize, usize>,
}

impl View {
    fn peers(&self) -> impl Iterator<Item = (&Mesh, &Peer)> {
        self.meshes
            .iter()
            .flat_map(|mesh| mesh.netmap.peers.iter().map(move |peer| (mesh, peer)))
    }

    fn compass_peers(&self) -> impl Iterator<Item = &Peer> {
        self.peers()
            .map(|(_, peer)| peer)
            .filter(|peer| !peer.wireguard)
    }

    fn lists(&self, key: &PublicKey) -> bool {
        self.compass_peers().any(|peer| peer.key == *key)
    }
}

pub struct ExitNode {
    pub peer: DnsName,
    /// `None` takes the first mesh that offers `peer` as an exit node.
    pub mesh: Option<usize>,
}

pub struct Engine {
    backend: Box<dyn Backend>,
    relay: Arc<Relay>,
    ice: IceHandle,
    own_key: PublicKey,
    dns_meshes: BTreeSet<usize>,
    hubs: Vec<Hub>,
    exit_node: Option<ExitNode>,
    view: View,
    direct: BTreeMap<PublicKey, SocketAddr>,
    stats: Stats,
    applied: Option<Plan>,
    next_sync: Option<Instant>,
    watched_at: Instant,
}

pub struct Hub {
    key: PublicKey,
    endpoint: String,
    addresses: Vec<SocketAddr>,
    next_resolve: Instant,
    chosen: usize,
    chosen_at: Instant,
}

impl Hub {
    pub fn new(key: PublicKey, endpoint: String) -> Self {
        Self {
            key,
            endpoint,
            addresses: Vec::new(),
            next_resolve: Instant::now(),
            chosen: 0,
            chosen_at: Instant::now(),
        }
    }

    fn address(&self) -> Option<SocketAddr> {
        self.addresses.get(self.chosen).copied()
    }

    async fn resolve(&mut self) {
        let found: io::Result<Vec<SocketAddr>> = tokio::net::lookup_host(self.endpoint.as_str())
            .await
            .map(Iterator::collect);

        match found {
            Ok(addresses) => {
                let current = self.address();
                self.addresses = addresses;
                self.choose(
                    self.addresses
                        .iter()
                        .position(|address| Some(*address) == current)
                        .unwrap_or(0),
                );
            },
            Err(error) => tracing::warn!(hub = self.endpoint, %error, "failed to resolve the hub"),
        }

        let interval = if self.addresses.is_empty() {
            RESOLVE_RETRY
        } else {
            RESOLVE_INTERVAL
        };
        self.next_resolve = Instant::now() + interval;
    }

    fn choose(&mut self, address: usize) {
        if address != self.chosen {
            self.chosen = address;
            self.chosen_at = Instant::now();
        }
    }

    fn searching(&self, last_handshake: Option<SystemTime>) -> bool {
        let answering = last_handshake
            .and_then(|at| at.elapsed().ok())
            .is_some_and(|age| age < SESSION_LIFETIME);
        !answering && self.addresses.len() > 1
    }

    fn next_check(
        &self,
        last_handshake: Option<SystemTime>,
        now: Instant,
        earliest: Instant,
    ) -> Option<Instant> {
        if self.addresses.len() <= 1 {
            return None;
        }

        let remaining = last_handshake
            .and_then(|at| at.elapsed().ok())
            .and_then(|age| SESSION_LIFETIME.checked_sub(age));
        let due = match remaining {
            Some(remaining) => now + remaining,
            None => self.chosen_at + HANDSHAKE_PATIENCE,
        };
        Some(due.max(earliest))
    }

    fn fail_over(&mut self, last_handshake: Option<SystemTime>) {
        if self.searching(last_handshake) && self.chosen_at.elapsed() >= HANDSHAKE_PATIENCE {
            self.choose((self.chosen + 1) % self.addresses.len());
        }
    }
}

pub struct Setup<'a> {
    pub key: &'a PrivateKey,
    pub listen_port: u16,
    pub dns_meshes: BTreeSet<usize>,
    pub hubs: Vec<Hub>,
    pub exit_node: Option<ExitNode>,
    pub local_networks: Vec<IpNet>,
    pub ice_events: mpsc::Sender<(u64, IceEvent)>,
    pub generation: u64,
}

impl Engine {
    pub async fn start<P>(
        platform: &P,
        device: &P::Device,
        setup: Setup<'_>,
    ) -> Result<Self, DataplaneError>
    where
        P: Platform,
    {
        let backend = platform.start(device, setup.key, setup.listen_port).await?;
        let own_key = setup.key.public_key();
        let ice = IceHandle::spawn(
            backend.stun(),
            setup.listen_port,
            own_key,
            setup.local_networks,
            setup.ice_events,
            setup.generation,
        );
        Ok(Self {
            backend,
            relay: Relay::new(setup.listen_port, ice.activity()),
            ice,
            own_key,
            dns_meshes: setup.dns_meshes,
            hubs: setup.hubs,
            exit_node: setup.exit_node,
            view: View::default(),
            direct: BTreeMap::new(),
            stats: Stats::default(),
            applied: None,
            next_sync: None,
            watched_at: Instant::now(),
        })
    }

    pub fn relay(&self) -> Arc<Relay> {
        Arc::clone(&self.relay)
    }

    pub fn readiness(&self) -> Readiness {
        self.backend.readiness()
    }

    pub async fn apply(&mut self, view: View) -> Result<(), DataplaneError> {
        self.backend.check_exit_serving(&view.meshes).await?;

        self.direct.retain(|key, _| view.lists(key));
        self.relay
            .set_peers(&view.compass_peers().map(|peer| peer.id).collect());

        let mut ice_peers: BTreeMap<PublicKey, IcePeer> = BTreeMap::new();

        for peer in view.compass_peers() {
            ice_peers.entry(peer.key).or_insert_with(|| IcePeer {
                id: peer.id,
                key: peer.key,
                online: view.attached.contains_key(&peer.key),
            });
        }

        self.ice.set_peers(
            ice_peers.into_values().collect(),
            view.meshes
                .iter()
                .flat_map(|mesh| mesh.routed.iter().copied())
                .chain([IpNet::V6(CONTROL_PREFIX)])
                .collect(),
        );

        let meshes: Vec<Mesh> = view
            .meshes
            .iter()
            .filter(|mesh| self.dns_meshes.contains(&mesh.index))
            .cloned()
            .collect();
        let mut lighthouses: BTreeMap<usize, String> = BTreeMap::new();

        for (lighthouse, mesh) in &view.serves {
            if let Some(hub) = self.hubs.get(*lighthouse) {
                lighthouses
                    .entry(*mesh)
                    .or_insert_with(|| hub.endpoint.clone());
            }
        }

        self.view = view;
        let names = (!self.dns_meshes.is_empty()).then_some(Names {
            meshes: &meshes,
            lighthouses: &lighthouses,
        });
        self.sync(names).await
    }

    fn plan(&self) -> Plan {
        let view = &self.view;
        let relayed = self.relay.connected();
        let healthy: BTreeSet<usize> = view.connected.intersection(&relayed).copied().collect();
        let proxies = self.relay.endpoints();
        plan::build(&plan::Inputs {
            view,
            own_key: &self.own_key,
            hubs: &self.hubs,
            direct: &self.direct,
            proxies: &proxies,
            healthy: &healthy,
            exit_node: self.exit_node.as_ref(),
            local_dns: dns::stub_address(
                view.meshes
                    .iter()
                    .filter(|mesh| self.dns_meshes.contains(&mesh.index)),
            ),
        })
    }

    async fn sync(&mut self, names: Option<Names<'_>>) -> Result<(), DataplaneError> {
        let plan = self.plan();
        self.next_sync = Some(Instant::now() + SYNC_RETRY);
        self.ice.set_hubs(
            self.hubs
                .iter()
                .flat_map(|hub| hub.addresses.iter().copied())
                .collect(),
        );
        self.relay
            .set_routes(plan.peers.iter().map(|peer| (peer.id, peer.relay)));
        self.backend.apply(&plan, names).await?;
        self.applied = Some(plan);
        self.next_sync = Some(Instant::now() + RESYNC);
        Ok(())
    }

    pub async fn refresh_stats(&mut self) -> Result<(), DataplaneError> {
        self.watched_at = Instant::now();

        if self.applied.is_none() {
            return Ok(());
        }

        match self.backend.stats().await {
            Ok(stats) => {
                self.note_direct_activity(&stats);
                self.stats = stats;
            },
            Err(DataplaneError::Net(NetError::MissingDevice(device))) => {
                tracing::warn!(device, "interface disappeared; recreating it");
                self.applied = None;
                self.next_sync = Some(Instant::now());
            },
            Err(error) => return Err(error),
        }

        Ok(())
    }

    pub fn next_tick(&self) -> Instant {
        let now = Instant::now();
        let next_watch = self.watched_at + WATCH_TICK;
        let hubs = self.hubs.iter().flat_map(|hub| {
            let counters = self.stats.peers.get(&hub.key);
            let check = hub.next_check(
                counters.and_then(|counters| counters.last_handshake),
                now,
                next_watch,
            );
            [Some(hub.next_resolve), check]
        });

        hubs.flatten()
            .chain([self.next_sync.unwrap_or(now)])
            .chain((!self.direct.is_empty()).then_some(next_watch))
            .min()
            .unwrap_or(now)
    }

    pub async fn tick(&mut self) -> Result<(), DataplaneError> {
        self.refresh_stats().await?;
        let now = Instant::now();

        for hub in &mut self.hubs {
            if hub.next_resolve <= now {
                hub.resolve().await;
            }

            let counters = self.stats.peers.get(&hub.key);
            hub.fail_over(counters.and_then(|counters| counters.last_handshake));
        }

        let due = self.next_sync.is_none_or(|at| at <= now);

        if due || self.applied.as_ref() != Some(&self.plan()) {
            self.sync(None).await?;
        }

        Ok(())
    }

    pub async fn relay_changed(&mut self) -> Result<(), DataplaneError> {
        if self.applied.as_ref() == Some(&self.plan()) {
            return Ok(());
        }

        self.sync(None).await
    }

    fn note_direct_activity(&self, stats: &Stats) {
        let activity = self.ice.activity();

        for (_, peer) in self.view.peers() {
            if !self.direct.contains_key(&peer.key) {
                continue;
            }

            let Some(counters) = stats.peers.get(&peer.key) else {
                continue;
            };
            let previous = self.stats.peers.get(&peer.key).copied().unwrap_or_default();

            if counters.rx_bytes != previous.rx_bytes || counters.tx_bytes != previous.tx_bytes {
                activity.note(peer.id);
            }
        }
    }

    pub async fn set_exit_node(
        &mut self,
        exit_node: Option<ExitNode>,
    ) -> Result<(), DataplaneError> {
        self.exit_node = exit_node;
        self.sync(None).await
    }

    pub fn exit_node_active(&self) -> bool {
        self.applied
            .as_ref()
            .and_then(|plan| plan.exit.as_ref())
            .is_some_and(|exit| exit.peer.is_some())
    }

    pub async fn network_changed(
        &mut self,
        local_networks: Vec<IpNet>,
    ) -> Result<(), DataplaneError> {
        self.ice.set_local_networks(local_networks);
        self.sync(None).await
    }

    pub fn signal(&self, from: NodeId, message: SignalMessage) {
        self.ice.signal(from, message);
    }

    pub async fn set_path(
        &mut self,
        key: PublicKey,
        endpoint: Option<SocketAddr>,
    ) -> Result<(), DataplaneError> {
        let known = self.view.lists(&key);

        let previous = match endpoint {
            Some(endpoint) if known => self.direct.insert(key, endpoint),
            _ => self.direct.remove(&key),
        };

        if previous == self.direct.get(&key).copied() {
            return Ok(());
        }

        self.sync(None).await
    }

    pub async fn teardown(&mut self) {
        self.backend.teardown().await;
        self.view = View::default();
        self.applied = None;
        self.direct.clear();
        self.next_sync = None;
    }

    pub fn status(&self) -> Vec<PeerStatus> {
        let Some(plan) = &self.applied else {
            return Vec::new();
        };

        let view = &self.view;
        let now = SystemTime::now();
        view.peers()
            .map(|(mesh, peer)| {
                let path = plan
                    .peers
                    .iter()
                    .find(|planned| planned.key == peer.key)
                    .map_or(PathKind::None, |planned| match planned.path {
                        Path::Direct(endpoint) => PathKind::Direct(endpoint),
                        Path::Relay(lighthouse) => self
                            .hubs
                            .get(lighthouse)
                            .map_or(PathKind::None, |hub| PathKind::Relay(hub.endpoint.clone())),
                        Path::None => PathKind::None,
                    });
                let counters = self.stats.peers.get(&peer.key);
                PeerStatus {
                    hostname: peer.hostname.clone(),
                    fqdn: format!("{}.{}", peer.hostname, mesh.netmap.network.domain),
                    addresses: mesh.peer_addresses(&peer.key).to_vec(),
                    taken: mesh.peer_taken(peer),
                    online: view.attached.contains_key(&peer.key),
                    exit_node: peer.exit_node,
                    os: peer.os.clone(),
                    wireguard: peer.wireguard,
                    path,
                    last_handshake_secs: counters
                        .and_then(|counters| counters.last_handshake)
                        .map(|at| now.duration_since(at).unwrap_or_default().as_secs()),
                    rx_bytes: counters.map_or(0, |counters| counters.rx_bytes),
                    tx_bytes: counters.map_or(0, |counters| counters.tx_bytes),
                }
            })
            .collect()
    }
}
