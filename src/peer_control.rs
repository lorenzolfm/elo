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

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct NetTotals {
    pub(crate) total_bytes_recv: u64,
    pub(crate) total_bytes_sent: u64,
    pub(crate) time_millis: u64,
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
