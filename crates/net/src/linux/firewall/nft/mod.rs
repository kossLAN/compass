mod render;

use super::{HubRules, NodeRules, run};
use crate::NetError;

const NFT: &str = "nft";
const NODE_TABLE: &str = "compass";
const HUB_TABLE: &str = "compass-hub";

fn reset(table: &str) -> String {
    format!("table inet {table}\ndelete table inet {table}\n")
}

pub async fn available() -> Result<(), NetError> {
    run(NFT, &["list", "tables"], None).await?;
    Ok(())
}

pub async fn apply(rules: &NodeRules) -> Result<(), NetError> {
    load(&render::node(rules)).await
}

pub async fn remove() -> Result<(), NetError> {
    load(&reset(NODE_TABLE)).await
}

pub async fn apply_hub(rules: &HubRules) -> Result<(), NetError> {
    load(&render::hub(rules)).await
}

pub async fn remove_hub() -> Result<(), NetError> {
    load(&reset(HUB_TABLE)).await
}

async fn load(script: &str) -> Result<(), NetError> {
    run(NFT, &["-f", "-"], Some(script)).await?;
    Ok(())
}
