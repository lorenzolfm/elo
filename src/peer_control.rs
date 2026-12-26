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

#[derive(Debug)]
pub(crate) struct Reply<T>(tokio::sync::oneshot::Sender<T>);

impl<T> Reply<T> {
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
}

#[derive(Clone, Debug)]
pub struct PeerController(tokio::sync::mpsc::Sender<Command>);

#[derive(Debug)]
pub struct PeerCommands(tokio::sync::mpsc::Receiver<Command>);

pub fn channel() -> (PeerController, PeerCommands) {
    let (tx, rx) = tokio::sync::mpsc::channel(COMMANDS_CAPACITY);
    (PeerController(tx), PeerCommands(rx))
}

impl PeerController {
    pub(crate) async fn call<T>(&self, command: impl FnOnce(Reply<T>) -> Command) -> Option<T> {
        let (reply, result) = tokio::sync::oneshot::channel();
        self.0.send(command(Reply(reply))).await.ok()?;
        result.await.ok()
    }
}

impl PeerCommands {
    pub(crate) fn poll_next(
        &mut self,
        context: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Command>> {
        self.0.poll_recv(context)
    }
}
