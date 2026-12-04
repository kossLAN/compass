use std::collections::BTreeSet;

use crate::{DeviceState, PeerOp, PeerSpec};

pub fn plan_peers(desired: &[PeerSpec], actual: &DeviceState) -> Vec<PeerOp> {
    let changes = desired.iter().filter_map(|spec| {
        let Some(current) = actual.peers.get(&spec.key) else {
            return Some(PeerOp::Upsert(spec.clone()));
        };

        let wanted: BTreeSet<_> = spec.allowed_ips.iter().collect();
        let present: BTreeSet<_> = current.allowed_ips.iter().collect();

        if wanted != present || current.keepalive != spec.keepalive {
            return Some(PeerOp::Upsert(spec.clone()));
        }

        spec.endpoint
            .filter(|endpoint| current.endpoint != Some(*endpoint))
            .map(|endpoint| PeerOp::Move {
                key: spec.key,
                endpoint,
            })
    });

    let wanted: BTreeSet<_> = desired.iter().map(|spec| spec.key).collect();
    let removals = actual
        .peers
        .keys()
        .filter(|key| !wanted.contains(*key))
        .map(|key| PeerOp::Remove(*key));

    changes.chain(removals).collect()
}
