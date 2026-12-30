#![forbid(unsafe_code)]

#[cfg(not(target_os = "linux"))]
compile_error!("elo supports Linux only");

mod addr_relay;
mod address;
pub mod addrman;
pub mod anchors;
pub mod asmap;
pub mod ban;
pub mod bip324;
mod block;
mod block_decode_pool;
mod block_download;
mod blockfilter;
pub mod chain;
mod chain_owner;
pub mod chainparams;
mod cluster_linearize;
mod coin_compression;
mod compact_block;
pub mod config;
mod descriptor;
pub mod electrum;
pub mod eviction;
mod fee_estimator;
pub mod fee_persist;
mod grid;
mod headerssync;
mod http;
pub mod index;
mod json;
pub mod logging;
mod mempool;
mod mempool_accept;
mod mempool_desk;
mod mempool_follow;
pub mod mempool_persist;
mod merkle;
pub mod metrics;
mod mining;
mod misbehavior;
pub mod net;
pub mod net_permissions;
mod net_processing;
pub mod netgroup;
pub mod node;
mod p2p_bounds;
pub mod peer_control;
mod peer_file;
pub mod peer_manager;
mod policy;
mod pow;
mod protocol;
mod rest;
mod rolling_set;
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
pub mod swiftsync;
mod swiftsync_download;
mod swiftsync_ingest;
pub mod torcontrol;
mod transaction;
mod transport;
mod tx_relay;
mod txgraph;
mod txindex;
mod undo;
pub mod utreexo;
pub mod utreexo_bridge;
#[cfg(test)]
mod utreexo_client;
mod utreexo_forest;
mod utxo;
mod utxo_forest;
mod utxo_worker;
mod versionbits;
pub mod zmq;

#[cfg(test)]
mod fixtures;

#[cfg(any(test, fuzzing))]
pub mod fuzz {
    pub use crate::addr_relay::fuzz::addr;
    pub use crate::address::fuzz::address;
    pub use crate::asmap::fuzz::asmap;
    pub use crate::bip324::fuzz::bip324;
    pub use crate::block::fuzz::block;
    pub use crate::blockfilter::fuzz::blockfilter;
    pub use crate::cluster_linearize::fuzz::cluster_linearize;
    pub use crate::compact_block::fuzz::compact_block;
    pub use crate::config::fuzz::config_toml;
    pub use crate::electrum::fuzz::electrum;
    pub use crate::fee_persist::fuzz::fee_persist;
    pub use crate::grid::fuzz::grid;
    pub use crate::mempool::fuzz::mempool;
    pub use crate::mempool_accept::fuzz::mempool_accept;
    pub use crate::mempool_persist::fuzz::mempool_persist;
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
    pub use crate::swiftsync::fuzz::swiftsync_check;
    pub use crate::transport::fuzz::v2_frame;
    pub use crate::txgraph::fuzz::txgraph;
    pub use crate::utreexo::fuzz::utreexo;
    pub use crate::utreexo_forest::fuzz::utreexo_forest;
    pub use crate::utxo::fuzz::utxo;
    pub use crate::utxo_forest::fuzz::utxo_forest;
    pub use crate::zmq::fuzz::zmq;
}
