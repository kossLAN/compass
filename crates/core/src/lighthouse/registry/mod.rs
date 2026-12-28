mod alloc;
mod names;

use std::collections::BTreeMap;

use compass_config::LighthouseConfig;
use compass_proto::{Addresses, DnsName, MAX_AVOID, MAX_RECORDS, NodeId, NodeInfo, PublicKey};

pub use self::names::Names;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Node {
    pub id: NodeId,
    pub key: PublicKey,
    pub addresses: Addresses,
    pub hostname: DnsName,
    pub info: NodeInfo,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Registry {
    announced: BTreeMap<NodeId, NodeInfo>,
    nodes: BTreeMap<NodeId, Node>,
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum AnnounceError {
    #[error("this node's public key is not listed in lighthouse.nodes")]
    Unlisted,
    #[error("no free addresses are left in the mesh prefix")]
    AddressesExhausted,
    #[error("{0}")]
    Invalid(String),
    #[error("the lighthouse is shutting down")]
    Unavailable,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ReconcileReport {
    pub removed: Vec<NodeId>,
    pub readdressed: Vec<NodeId>,
}

impl Registry {
    pub fn new(config: &LighthouseConfig) -> Self {
        let mut registry = Self::default();
        registry.forget_announced(config);
        registry
    }

    pub const fn nodes(&self) -> &BTreeMap<NodeId, Node> {
        &self.nodes
    }

    pub fn announce(
        &mut self,
        config: &LighthouseConfig,
        id: NodeId,
        info: NodeInfo,
    ) -> Result<bool, AnnounceError> {
        validate(&info)?;

        if config
            .nodes
            .get(&id)
            .is_none_or(|node| node.wireguard.is_some())
        {
            return Err(AnnounceError::Unlisted);
        }

        if self.announced.get(&id) == Some(&info) {
            return Ok(false);
        }

        let mut announced = self.announced.clone();
        announced.insert(id, info);
        self.replace(config, announced)?;
        Ok(true)
    }

    pub fn reconcile(&mut self, config: &LighthouseConfig) -> ReconcileReport {
        let (announced, removed): (BTreeMap<_, _>, BTreeMap<_, _>) =
            self.announced.clone().into_iter().partition(|(id, _)| {
                config
                    .nodes
                    .get(id)
                    .is_some_and(|node| node.wireguard.is_none())
            });
        let previous: BTreeMap<NodeId, Addresses> = self
            .nodes
            .iter()
            .map(|(id, node)| (*id, node.addresses))
            .collect();
        // newly pinned addresses can take the room an announced node had, and such nodes
        // simply announce again and get whatever is left
        if self.replace(config, announced).is_err() {
            self.forget_announced(config);
        }

        let readdressed = self
            .nodes
            .values()
            .filter(|node| {
                previous
                    .get(&node.id)
                    .is_some_and(|addresses| *addresses != node.addresses)
            })
            .map(|node| node.id)
            .collect();
        ReconcileReport {
            removed: removed.into_keys().collect(),
            readdressed,
        }
    }

    fn forget_announced(&mut self, config: &LighthouseConfig) {
        self.replace(config, BTreeMap::new())
            .expect("pinned addresses are distinct and inside the prefix");
    }

    fn replace(
        &mut self,
        config: &LighthouseConfig,
        announced: BTreeMap<NodeId, NodeInfo>,
    ) -> Result<(), AnnounceError> {
        let present: BTreeMap<NodeId, NodeInfo> = announced
            .clone()
            .into_iter()
            .chain(wireguard_nodes(config))
            .collect();
        let addresses = alloc::assign(config, &present).ok_or(AnnounceError::AddressesExhausted)?;
        let hostnames = names::hostnames(config, &present);
        self.nodes = present
            .iter()
            .map(|(id, info)| {
                let node = Node {
                    id: *id,
                    key: config.nodes[id].key,
                    addresses: addresses[id],
                    hostname: hostnames[id].clone(),
                    info: info.clone(),
                };
                (*id, node)
            })
            .collect();
        self.announced = announced;
        Ok(())
    }
}

fn wireguard_nodes(config: &LighthouseConfig) -> impl Iterator<Item = (NodeId, NodeInfo)> {
    config
        .nodes
        .iter()
        .filter(|(_, node)| node.wireguard.is_some())
        .map(|(id, node)| {
            let hostname = DnsName::sanitize_label(&node.name)
                .unwrap_or_else(|| "node".parse().expect("valid label"));
            let info = NodeInfo {
                hostname,
                records: Vec::new(),
                advertise_exit_node: false,
                avoid: Vec::new(),
                os: None,
            };
            (*id, info)
        })
}

fn validate(info: &NodeInfo) -> Result<(), AnnounceError> {
    if !info.hostname.is_label() {
        return Err(AnnounceError::Invalid(
            "hostname must be a single DNS label".into(),
        ));
    }

    if info.records.len() > MAX_RECORDS {
        return Err(AnnounceError::Invalid(format!(
            "at most {MAX_RECORDS} records are allowed"
        )));
    }

    if info.avoid.len() > MAX_AVOID {
        return Err(AnnounceError::Invalid(format!(
            "at most {MAX_AVOID} addresses to avoid are allowed"
        )));
    }

    if let Some(os) = &info.os {
        os.check()
            .map_err(|error| AnnounceError::Invalid(error.to_string()))?;
    }

    Ok(())
}
