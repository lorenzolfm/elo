const COMMANDS_CAPACITY: usize = 4;

const _: () = assert!(COMMANDS_CAPACITY >= 1);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum AddNodeError {
    AlreadyAdded,
    SlotsFull,
    Banned,
    V2Disabled,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct NotFound;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum GetBlockFromPeerError {
    PeerNotFound,
    PeerNotReady,
    HeaderMissing,
    AlreadyDownloaded,
    AlreadyRequested,
    OutOfWindow,
    TooManyRequests,
    SendFailed,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum AddNodeMode {
    Keep,
    Once,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum PeerSelector {
    Target(crate::node::PeerTarget),
    Id(crate::peer_manager::PeerId),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct AddedNode {
    pub(crate) target: crate::node::PeerTarget,
    pub(crate) address: Option<crate::net::RemoteAddr>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Bans {
    pub(crate) now_secs: u64,
    pub(crate) bans: Vec<crate::ban::Ban>,
}

pub const UPLOAD_TARGET_TIMEFRAME_SECS: u64 = 86_400;
pub const UPLOAD_TARGET_MIN_MIB: u64 = 144;
pub const UPLOAD_TARGET_MAX_MIB: u64 = u64::MAX / crate::storage::MIB_BYTES;
pub const UPLOAD_TARGET_HISTORICAL_BLOCK_AGE_SECS: u64 = 7 * UPLOAD_TARGET_TIMEFRAME_SECS;

const _: () = assert!(UPLOAD_TARGET_TIMEFRAME_SECS == 86_400);
const _: () = assert!(UPLOAD_TARGET_MIN_MIB == 144);
const _: () = assert!(UPLOAD_TARGET_HISTORICAL_BLOCK_AGE_SECS == 604_800);
const _: () = assert!(
    UPLOAD_TARGET_MAX_MIB
        .checked_mul(crate::storage::MIB_BYTES)
        .is_some()
);
const _: () = assert!(UPLOAD_TARGET_MIN_MIB < UPLOAD_TARGET_MAX_MIB);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UploadTargetLimit(u64);

impl UploadTargetLimit {
    pub const fn from_mib(mib: u64) -> Option<Self> {
        if mib < UPLOAD_TARGET_MIN_MIB {
            return None;
        }
        match mib.checked_mul(crate::storage::MIB_BYTES) {
            Some(bytes) => Some(Self(bytes)),
            None => None,
        }
    }

    pub const fn mib(self) -> u64 {
        assert!(self.0.is_multiple_of(crate::storage::MIB_BYTES));
        self.0 / crate::storage::MIB_BYTES
    }

    pub const fn bytes(self) -> u64 {
        assert!(self.0 >= UPLOAD_TARGET_MIN_MIB * crate::storage::MIB_BYTES);
        self.0
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum UploadTarget {
    #[default]
    Unlimited,
    Limited(UploadTargetLimit),
}

impl UploadTarget {
    pub const fn from_mib(mib: u64) -> Option<Self> {
        if mib == 0 {
            return Some(Self::Unlimited);
        }
        match UploadTargetLimit::from_mib(mib) {
            Some(limit) => Some(Self::Limited(limit)),
            None => None,
        }
    }

    pub const fn mib(self) -> u64 {
        match self {
            Self::Unlimited => 0,
            Self::Limited(limit) => limit.mib(),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct UploadTargetStats {
    pub(crate) timeframe: u64,
    pub(crate) target: u64,
    pub(crate) target_reached: bool,
    pub(crate) serve_historical_blocks: bool,
    pub(crate) bytes_left_in_cycle: u64,
    pub(crate) time_left_in_cycle: u64,
}

impl UploadTargetStats {
    pub(crate) const fn unlimited() -> Self {
        Self {
            timeframe: UPLOAD_TARGET_TIMEFRAME_SECS,
            target: 0,
            target_reached: false,
            serve_historical_blocks: true,
            bytes_left_in_cycle: 0,
            time_left_in_cycle: 0,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct NetTotals {
    pub(crate) total_bytes_recv: u64,
    pub(crate) total_bytes_sent: u64,
    pub(crate) time_millis: u64,
    pub(crate) upload_target: UploadTargetStats,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct NetworkCounts {
    pub(crate) new: u32,
    pub(crate) tried: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct AddrManInfo {
    pub(crate) ipv4: NetworkCounts,
    pub(crate) ipv6: NetworkCounts,
    pub(crate) onion: NetworkCounts,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum NodeAddressLimit {
    All,
    Max(std::num::NonZeroU32),
}

#[derive(Debug)]
pub(crate) struct Reply<T>(tokio::sync::oneshot::Sender<T>);

impl<T> Reply<T> {
    #[cfg(test)]
    pub(crate) fn new(tx: tokio::sync::oneshot::Sender<T>) -> Reply<T> {
        Reply(tx)
    }

    pub(crate) fn send(self, value: T) {
        let _ = self.0.send(value);
    }
}

#[derive(Debug)]
pub(crate) enum Command {
    AddNode {
        target: crate::node::PeerTarget,
        mode: AddNodeMode,
        v2: Option<bool>,
        reply: Reply<Result<(), AddNodeError>>,
    },
    RemoveNode {
        target: crate::node::PeerTarget,
        reply: Reply<Result<(), NotFound>>,
    },
    AddedNodes {
        reply: Reply<Vec<AddedNode>>,
    },
    Disconnect {
        peer: PeerSelector,
        reply: Reply<Result<(), NotFound>>,
    },
    Ban {
        target: crate::ban::BanTarget,
        time: crate::ban::BanTime,
        reply: Reply<Result<(), crate::ban::BanError>>,
    },
    Unban {
        target: crate::ban::BanTarget,
        reply: Reply<Result<(), NotFound>>,
    },
    ListBans {
        reply: Reply<Bans>,
    },
    ClearBans {
        reply: Reply<()>,
    },
    OrphanTxs {
        verbosity: crate::tx_relay::OrphanVerbosity,
        reply: Reply<Vec<crate::tx_relay::OrphanInfo>>,
    },
    SetNetworkActive {
        active: bool,
        reply: Reply<bool>,
    },
    NetTotals {
        reply: Reply<NetTotals>,
    },
    NodeAddresses {
        limit: NodeAddressLimit,
        network: Option<crate::addr_relay::AddrNetwork>,
        reply: Reply<Vec<crate::addr_relay::WireAddr>>,
    },
    AddrManInfo {
        reply: Reply<AddrManInfo>,
    },
    Ping {
        reply: Reply<()>,
    },
    GetBlockFromPeer {
        block_hash: bitcoin_hashes::sha256d::Hash,
        peer_id: crate::peer_manager::PeerId,
        reply: Reply<Result<(), GetBlockFromPeerError>>,
    },
    SubmitHeader {
        header: crate::block::BlockHeader,
        clock: u64,
        reply: Reply<Result<(), crate::submission::HeaderSubmitError>>,
    },
    RewindPeers {
        fork_height: usize,
        reply: Reply<()>,
    },
}

#[derive(Clone, Debug)]
pub struct PeerController {
    tx: tokio::sync::mpsc::Sender<Command>,
    network_active: std::sync::Arc<std::sync::atomic::AtomicBool>,
}

#[derive(Debug)]
pub struct PeerCommands {
    rx: tokio::sync::mpsc::Receiver<Command>,
    network_active: std::sync::Arc<std::sync::atomic::AtomicBool>,
}

pub fn channel() -> (PeerController, PeerCommands) {
    let (tx, rx) = tokio::sync::mpsc::channel(COMMANDS_CAPACITY);
    let network_active = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(true));
    (
        PeerController {
            tx,
            network_active: std::sync::Arc::clone(&network_active),
        },
        PeerCommands { rx, network_active },
    )
}

impl PeerController {
    pub(crate) async fn call<T>(&self, command: impl FnOnce(Reply<T>) -> Command) -> Option<T> {
        let (reply, result) = tokio::sync::oneshot::channel();
        self.tx.send(command(Reply(reply))).await.ok()?;
        result.await.ok()
    }

    pub(crate) fn is_available(&self) -> bool {
        !self.tx.is_closed()
    }

    pub(crate) fn is_network_active(&self) -> bool {
        self.network_active
            .load(std::sync::atomic::Ordering::Acquire)
    }
}

impl PeerCommands {
    pub(crate) fn poll_next(
        &mut self,
        context: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Command>> {
        self.rx.poll_recv(context)
    }

    pub(crate) fn set_network_active(&self, active: bool) {
        self.network_active
            .store(active, std::sync::atomic::Ordering::Release);
    }
}
