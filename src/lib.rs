#![forbid(unsafe_code)]

#[cfg(not(target_os = "linux"))]
compile_error!("elo supports Linux only");

mod addr_relay;
mod address;
pub mod addrman;
pub mod anchors;
pub mod asmap;
mod bip324;
mod block;
mod block_decode_pool;
mod block_download;
mod blockfilter;
pub mod chain;
mod chain_owner;
pub mod chainparams;
#[cfg_attr(
    not(test),
    expect(dead_code, reason = "compared by replacement in #380")
)]
mod cluster_linearize;
pub mod config;
mod grid;
mod headerssync;
mod http;
pub mod index;
mod json;
pub mod logging;
mod mempool;
mod mempool_accept;
mod merkle;
pub mod metrics;
mod mining;
mod misbehavior;
pub mod net;
mod net_processing;
pub mod netgroup;
pub mod node;
mod p2p_bounds;
mod peer_file;
pub mod peer_manager;
mod policy;
mod pow;
#[cfg(test)]
mod probes;
mod protocol;
mod rest;
pub mod rpc;
mod script;
pub mod script_pool;
mod script_text;
pub mod seeds;
mod serialize;
mod signet;
#[cfg(any(test, fuzzing))]
mod sim;
mod storage;
pub mod submission;
mod swiftsync;
mod transaction;
mod transport;
#[cfg_attr(
    not(test),
    expect(dead_code, reason = "compared by replacement in #380")
)]
mod txgraph;
mod txindex;
#[cfg(any(test, fuzzing))]
mod utreexo;
#[cfg(any(test, fuzzing))]
mod utreexo_bridge;
#[cfg(test)]
mod utreexo_client;
#[cfg(any(test, fuzzing))]
mod utreexo_forest;
mod utxo;
mod utxo_forest;

#[cfg(test)]
mod fixtures;

#[cfg(fuzzing)]
pub mod fuzz {
    pub use crate::addr_relay::fuzz::addr;
    pub use crate::address::fuzz::address;
    pub use crate::asmap::fuzz::asmap;
    pub use crate::bip324::fuzz::bip324;
    pub use crate::block::fuzz::block;
    pub use crate::blockfilter::fuzz::blockfilter;
    pub use crate::cluster_linearize::fuzz::cluster_linearize;
    pub use crate::config::fuzz::config_toml;
    pub use crate::grid::fuzz::grid;
    pub use crate::mempool::fuzz::mempool;
    pub use crate::mempool_accept::fuzz::mempool_accept;
    pub use crate::net::fuzz::frame;
    pub use crate::net_processing::fuzz::machines;
    pub use crate::policy::fuzz::policy;
    pub use crate::protocol::fuzz::{headers, version};
    pub use crate::rpc::fuzz::rpc;
    pub use crate::serialize::fuzz::compact_size;
    pub use crate::sim::fuzz::simulator;
    pub use crate::storage::fuzz::storage;
    pub use crate::submission::fuzz::submission;
    pub use crate::swiftsync::fuzz::swiftsync;
    pub use crate::transport::fuzz::v2_frame;
    pub use crate::txgraph::fuzz::txgraph;
    pub use crate::utreexo::fuzz::utreexo;
    pub use crate::utreexo_forest::fuzz::utreexo_forest;
    pub use crate::utxo::fuzz::utxo;
    pub use crate::utxo_forest::fuzz::utxo_forest;
}
