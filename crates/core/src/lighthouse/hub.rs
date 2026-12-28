use std::collections::{BTreeMap, BTreeSet};
use std::iter;
use std::net::{IpAddr, Ipv6Addr};
use std::sync::Arc;
use std::time::Duration;

use compass_config::LighthouseConfig;
use compass_net::{
    Dataplane, DeviceSpec, Firewall, HubRules, NetError, Owner, PeerSpec, RouteSpec, RuleSpec,
    Stun, Wireguard, WireguardNode, plan_peers,
};
use compass_proto::{CONTROL_PREFIX, Network, NodeId, PrivateKey, PublicKey};
use ipnet::{IpNet, Ipv6Net};
use tokio::time::MissedTickBehavior;

use crate::FWMARK;
use crate::lighthouse::actor::RegistryHandle;
use crate::lighthouse::world::World;

const TABLE: u32 = 5253;
const PRIORITY: u32 = 5250;
const WATCH: Duration = Duration::from_secs(5);

pub struct Hub {
    wireguard: Wireguard,
    dataplane: Dataplane,
    firewall: Option<Firewall>,
    forwarding: Option<HubRules>,
    key: PublicKey,
    interface: String,
    received: BTreeMap<PublicKey, u64>,
    forwarding_checked: bool,
}

impl Hub {
    pub async fn start(config: &LighthouseConfig, key: &PrivateKey) -> Result<Self, NetError> {
        let wireguard = Wireguard::detect(&DeviceSpec {
            name: config.hub.interface.clone(),
            private_key: key.clone(),
            listen_port: config.hub.listen_port,
            fwmark: FWMARK,
        })
        .await?;
        tracing::info!(%wireguard, "using WireGuard for the hub");

        let mut hub = Self {
            wireguard,
            dataplane: Dataplane::new(Owner::Lighthouse)?,
            firewall: None,
            forwarding: None,
            key: key.public_key(),
            interface: config.hub.interface.clone(),
            received: BTreeMap::new(),
            forwarding_checked: false,
        };
        let address = Ipv6Net::new_assert(hub.address(), CONTROL_PREFIX.prefix_len());

        if let Err(error) = hub
            .wireguard
            .ensure(config.network.mtu, &[IpNet::V6(address)])
            .await
        {
            hub.stop().await;
            return Err(error);
        }

        Ok(hub)
    }

    pub const fn key(&self) -> PublicKey {
        self.key
    }

    pub fn address(&self) -> Ipv6Addr {
        NodeId::of(&self.key).control_address()
    }

    pub fn stun(&self) -> Option<Stun> {
        self.wireguard.stun()
    }

    pub async fn run(mut self, registry: RegistryHandle) {
        let mut worlds = registry.subscribe();
        let mut world = Arc::clone(&worlds.borrow_and_update());
        let mut synced = false;
        let mut watch = tokio::time::interval(WATCH);
        watch.set_missed_tick_behavior(MissedTickBehavior::Skip);

        loop {
            if !synced {
                synced = match self.sync(&world).await {
                    Ok(()) => true,
                    Err(error) => {
                        tracing::warn!(%error, "failed to update the hub");
                        false
                    },
                };
            }

            tokio::select! {
                changed = worlds.changed() => {
                    if changed.is_err() {
                        break;
                    }

                    world = Arc::clone(&worlds.borrow_and_update());
                    synced = false;
                },
                _ = watch.tick(), if !synced || !self.received.is_empty() => {
                    if !self.received.is_empty() {
                        self.watch(&registry).await;
                    }
                },
            }
        }

        self.stop().await;
    }

    async fn sync(&mut self, world: &World) -> Result<(), NetError> {
        let ops = plan_peers(&peers(world), &self.wireguard.state().await?);
        self.wireguard.apply(&ops).await?;

        let config = world.config();
        let plain = config
            .nodes
            .iter()
            .filter_map(|(id, node)| Some((*id, node.key, node.wireguard?)));
        self.received = plain
            .clone()
            .map(|(_, key, _)| (key, self.received.get(&key).copied().unwrap_or_default()))
            .collect();
        let rules = HubRules {
            interface: self.interface.clone(),
            wireguard: plain
                .map(|(id, _, addresses)| WireguardNode {
                    addresses: addresses.iter().collect(),
                    inbound: world.inbound(id).to_vec(),
                })
                .collect(),
        };

        if rules.wireguard.is_empty() {
            if self.forwarding.is_some() {
                self.stop_forwarding().await?;
            }

            return Ok(());
        }

        if self.forwarding.as_ref() != Some(&rules) {
            self.forward(&config.network, rules).await?;
        }

        Ok(())
    }

    async fn forward(&mut self, network: &Network, rules: HubRules) -> Result<(), NetError> {
        self.check_forwarding().await;

        let routes: BTreeSet<RouteSpec> = network
            .prefixes()
            .into_iter()
            .map(|destination| RouteSpec {
                destination,
                device: self.interface.clone(),
                source: None,
                table: TABLE,
            })
            .collect();
        let policy: BTreeSet<RuleSpec> = [false, true]
            .into_iter()
            .map(|ipv6| RuleSpec {
                priority: PRIORITY,
                ipv6,
                table: TABLE,
                input: Some(self.interface.clone()),
                destination: None,
                unless_fwmark: None,
                suppress_prefix_length: None,
            })
            .collect();
        self.dataplane.sync_routes(&routes).await?;
        self.dataplane.sync_rules(&policy).await?;

        let firewall = match self.firewall {
            Some(firewall) => firewall,
            None => Firewall::detect().await?,
        };
        self.firewall = Some(firewall);
        firewall.apply_hub(&rules).await?;
        self.forwarding = Some(rules);
        Ok(())
    }

    async fn stop_forwarding(&mut self) -> Result<(), NetError> {
        if let Some(firewall) = self.firewall {
            firewall.remove_hub().await?;
        }

        self.dataplane.remove_rules().await?;
        self.dataplane.sync_routes(&BTreeSet::new()).await?;
        self.forwarding = None;
        Ok(())
    }

    async fn check_forwarding(&mut self) {
        if self.forwarding_checked {
            return;
        }

        self.forwarding_checked = true;

        for (family, key) in [
            ("IPv4", "net/ipv4/conf/all/forwarding"),
            ("IPv6", "net/ipv6/conf/all/forwarding"),
        ] {
            if let Ok(value) = self.dataplane.sysctl(key).await
                && value.as_deref() != Some("1")
            {
                tracing::warn!(
                    "relaying plain WireGuard nodes, but {family} forwarding is disabled"
                );
            }
        }

        // the hub's routes only apply to packets coming in on it, which a strict reverse path
        // check never sees; Linux applies max(all, iface), where 2 (loose) overrides 1 (strict)
        let all = self.rp_filter("net/ipv4/conf/all/rp_filter").await;
        let iface = self
            .rp_filter(&format!("net/ipv4/conf/{}/rp_filter", self.interface))
            .await;

        if all.max(iface) == 1 {
            tracing::warn!(
                interface = self.interface,
                "strict reverse path filtering drops what the hub relays for plain WireGuard nodes; set it to 2"
            );
        }
    }

    async fn rp_filter(&self, key: &str) -> u8 {
        self.dataplane
            .sysctl(key)
            .await
            .ok()
            .flatten()
            .and_then(|value| value.parse().ok())
            .unwrap_or(0)
    }

    async fn watch(&mut self, registry: &RegistryHandle) {
        let state = match self.wireguard.state().await {
            Ok(state) => state,
            Err(error) => {
                tracing::debug!(%error, "failed to read the hub's counters");
                return;
            },
        };

        for (key, received) in &mut self.received {
            let Some(peer) = state.peers.get(key) else {
                continue;
            };

            if peer.rx_bytes > *received {
                registry.touch(NodeId::of(key));
            }

            *received = peer.rx_bytes;
        }
    }

    pub async fn stop(&mut self) {
        if let Err(error) = self.stop_forwarding().await {
            tracing::warn!(%error, "failed to remove the hub's forwarding");
        }

        if let Err(error) = self.wireguard.delete().await {
            tracing::warn!(%error, "failed to delete the hub interface");
        }
    }
}

fn peers(world: &World) -> Vec<PeerSpec> {
    let config = world.config();
    let plain: Vec<NodeId> = config
        .nodes
        .iter()
        .filter(|(_, node)| node.wireguard.is_some())
        .map(|(id, _)| *id)
        .collect();

    config
        .nodes
        .iter()
        .map(|(id, node)| PeerSpec {
            key: node.key,
            endpoint: None,
            allowed_ips: node.wireguard.map_or_else(
                || compass_ips(world, &plain, *id),
                |addresses| addresses.host_nets(),
            ),
        })
        .collect()
}

// a compass node's mesh addresses only go through the hub while it can talk to a plain node
fn compass_ips(world: &World, plain: &[NodeId], id: NodeId) -> Vec<IpNet> {
    let relayed = plain
        .iter()
        .any(|other| world.sees(id, *other) || world.sees(*other, id));
    let mesh = world
        .nodes()
        .get(&id)
        .filter(|_| relayed)
        .map(|node| node.addresses.host_nets());
    iter::once(IpNet::from(IpAddr::V6(id.control_address())))
        .chain(mesh.into_iter().flatten())
        .collect()
}
