const _: () = assert!(usize::BITS >= u32::BITS);

pub(crate) const PAYLOAD_LENGTH_MAX: u32 = 4_000_000;

pub(crate) const RECEIVE_BUFFER_BYTES_MAX: usize = 5_000_000;

pub(crate) const SEND_QUEUE_BYTES_MAX: usize = 5_000_000;

pub(crate) const BLOCKS_IN_FLIGHT_MAX: usize = 16;

pub(crate) const BLOCK_DOWNLOAD_WINDOW: usize = 1_024;

pub(crate) const OUT_OF_ORDER_BUFFER_BLOCKS_MAX: usize = BLOCK_DOWNLOAD_WINDOW - 1;

pub(crate) const OUT_OF_ORDER_BUFFER_BYTES_MAX: usize = 64 * 1024 * 1024;

pub(crate) const PENDING_GETDATA_MAX: usize = 1_000;

pub(crate) const ADDR_COUNT_MAX: usize = 1_000;

pub(crate) const UNCONNECTED_HEADERS_MESSAGES_MAX: u8 = 10;
pub(crate) const UNSOLICITED_BLOCKS_MAX: u8 = 16;
pub(crate) const UNSOLICITED_BLOCK_INTERVAL: std::time::Duration =
    std::time::Duration::from_secs(60);

const _: () = assert!(UNCONNECTED_HEADERS_MESSAGES_MAX == 10);
const _: () = assert!(UNSOLICITED_BLOCKS_MAX == 16);
const _: () = assert!(UNSOLICITED_BLOCK_INTERVAL.as_secs() == 60);

pub(crate) const INV_COUNT_MAX: usize = 50_000;

pub(crate) const HEADERS_COUNT_MAX: usize = 2_000;

pub(crate) const PEERS_COUNT_MAX: usize = 135;

pub(crate) const GLOBAL_MEMORY_BYTES_MAX: usize = 128 * 1024 * 1024;

pub(crate) const INV_ENTRY_BYTES: usize = size_of::<u32>() + 32;

pub(crate) const PENDING_GETDATA_BYTES_MAX: usize = PENDING_GETDATA_MAX * INV_ENTRY_BYTES;

pub(crate) const PEER_MEMORY_BYTES_MAX: usize =
    RECEIVE_BUFFER_BYTES_MAX + SEND_QUEUE_BYTES_MAX + PENDING_GETDATA_BYTES_MAX;

const MESSAGE_FRAME_BYTES_MAX: usize =
    crate::transport::MESSAGE_HEADER_SIZE + PAYLOAD_LENGTH_MAX as usize;

const V2_FRAME_BYTES_MAX: usize = PAYLOAD_LENGTH_MAX as usize
    + 1
    + crate::protocol::MESSAGE_TYPE_SIZE
    + crate::bip324::PACKET_EXPANSION;

const ADDR_V1_ENTRY_BYTES: usize = size_of::<u32>() + size_of::<u64>() + 16 + size_of::<u16>();

const ADDR_V2_ENTRY_BYTES_MAX: usize = size_of::<u32>() + 9 + 1 + 3 + 512 + size_of::<u16>();

const HEADER_ENTRY_BYTES: usize = crate::block::BLOCK_HEADER_SIZE + 1;

const _: () = assert!(PAYLOAD_LENGTH_MAX == 4_000_000);
const _: () = assert!(PAYLOAD_LENGTH_MAX as usize == crate::transaction::BLOCK_WEIGHT_MAX);

const _: () = assert!(MESSAGE_FRAME_BYTES_MAX == 4_000_024);
const _: () = assert!(V2_FRAME_BYTES_MAX == 4_000_033);
const _: () = assert!(
    V2_FRAME_BYTES_MAX - crate::bip324::PACKET_EXPANSION <= crate::bip324::PACKET_CONTENTS_MAX
);
const _: () = assert!(PEER_MEMORY_BYTES_MAX == 10_036_000);

const _: () = assert!(RECEIVE_BUFFER_BYTES_MAX == 5_000_000);
const _: () = assert!(RECEIVE_BUFFER_BYTES_MAX >= MESSAGE_FRAME_BYTES_MAX);
const _: () = assert!(RECEIVE_BUFFER_BYTES_MAX >= V2_FRAME_BYTES_MAX);
const _: () = assert!(RECEIVE_BUFFER_BYTES_MAX <= GLOBAL_MEMORY_BYTES_MAX);

const _: () = assert!(SEND_QUEUE_BYTES_MAX == 5_000_000);
const _: () = assert!(SEND_QUEUE_BYTES_MAX >= MESSAGE_FRAME_BYTES_MAX);
const _: () = assert!(SEND_QUEUE_BYTES_MAX >= V2_FRAME_BYTES_MAX);
const _: () = assert!(SEND_QUEUE_BYTES_MAX <= GLOBAL_MEMORY_BYTES_MAX);

const _: () = assert!(BLOCKS_IN_FLIGHT_MAX == 16);
const _: () = assert!(BLOCKS_IN_FLIGHT_MAX >= 1);
const _: () = assert!(BLOCKS_IN_FLIGHT_MAX <= PENDING_GETDATA_MAX);
const _: () = assert!(BLOCKS_IN_FLIGHT_MAX <= INV_COUNT_MAX);

const _: () = assert!(BLOCK_DOWNLOAD_WINDOW == 1_024);
const _: () = assert!(BLOCK_DOWNLOAD_WINDOW >= BLOCKS_IN_FLIGHT_MAX);
const _: () = assert!(BLOCK_DOWNLOAD_WINDOW.is_multiple_of(BLOCKS_IN_FLIGHT_MAX));
const _: () = assert!(OUT_OF_ORDER_BUFFER_BLOCKS_MAX == BLOCK_DOWNLOAD_WINDOW - 1);
const _: () = assert!(OUT_OF_ORDER_BUFFER_BYTES_MAX == 64 * 1024 * 1024);
const _: () =
    assert!(OUT_OF_ORDER_BUFFER_BYTES_MAX >= BLOCKS_IN_FLIGHT_MAX * (PAYLOAD_LENGTH_MAX as usize));
const _: () = assert!(
    OUT_OF_ORDER_BUFFER_BYTES_MAX
        >= OUT_OF_ORDER_BUFFER_BLOCKS_MAX * crate::block::BLOCK_HEADER_SIZE
);
const _: () = assert!(OUT_OF_ORDER_BUFFER_BYTES_MAX <= GLOBAL_MEMORY_BYTES_MAX);

const _: () = assert!(PENDING_GETDATA_MAX == 1_000);
const _: () = assert!(PENDING_GETDATA_MAX >= 1);
const _: () = assert!(PENDING_GETDATA_MAX <= INV_COUNT_MAX);
const _: () = assert!(INV_ENTRY_BYTES == 36);
const _: () = assert!(PENDING_GETDATA_BYTES_MAX == 36_000);
const _: () = assert!(3 + PENDING_GETDATA_BYTES_MAX <= PAYLOAD_LENGTH_MAX as usize);

const _: () = assert!(ADDR_COUNT_MAX == 1_000);
const _: () = assert!(ADDR_COUNT_MAX >= 1);
const _: () = assert!(ADDR_V1_ENTRY_BYTES == 30);
const _: () = assert!(ADDR_V2_ENTRY_BYTES_MAX == 531);
const _: () = assert!(3 + ADDR_COUNT_MAX * ADDR_V1_ENTRY_BYTES <= PAYLOAD_LENGTH_MAX as usize);
const _: () = assert!(3 + ADDR_COUNT_MAX * ADDR_V2_ENTRY_BYTES_MAX <= PAYLOAD_LENGTH_MAX as usize);

const _: () = assert!(INV_COUNT_MAX == 50_000);
const _: () = assert!(INV_COUNT_MAX >= 1);
const _: () = assert!(3 + INV_COUNT_MAX * INV_ENTRY_BYTES <= PAYLOAD_LENGTH_MAX as usize);

const _: () = assert!(HEADERS_COUNT_MAX == 2_000);
const _: () = assert!(HEADERS_COUNT_MAX >= 1);
const _: () = assert!(HEADER_ENTRY_BYTES == 81);
const _: () = assert!(3 + HEADERS_COUNT_MAX * HEADER_ENTRY_BYTES <= PAYLOAD_LENGTH_MAX as usize);

const _: () = assert!(PEERS_COUNT_MAX == 135);
const _: () = assert!(PEERS_COUNT_MAX >= 12);

const _: () = assert!(GLOBAL_MEMORY_BYTES_MAX == 134_217_728);
const _: () = assert!(GLOBAL_MEMORY_BYTES_MAX >= 12 * PEER_MEMORY_BYTES_MAX);
const _: () = assert!(GLOBAL_MEMORY_BYTES_MAX < PEERS_COUNT_MAX * PEER_MEMORY_BYTES_MAX);
const _: () = assert!(
    GLOBAL_MEMORY_BYTES_MAX
        .checked_add(PEER_MEMORY_BYTES_MAX)
        .is_some()
);
const _: () = assert!(PEER_MEMORY_BYTES_MAX.checked_mul(PEERS_COUNT_MAX).is_some());

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PeerId(u64);

impl PeerId {
    pub const fn new(id: u64) -> Self {
        Self(id)
    }

    pub const fn get(self) -> u64 {
        self.0
    }
}

#[cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "wired to peer manager and address relay in follow-up slices of #171"
    )
)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum BoundViolation {
    ReceiveBuffer { used: usize, requested: usize },
    SendQueue { used: usize, requested: usize },
    BlocksInFlight { in_flight: usize, requested: usize },
    PendingGetData { pending: usize, requested: usize },
    AddressesPerMessage { count: usize },
    InventoryPerMessage { count: usize },
    HeadersPerMessage { count: usize },
    GlobalMemory { used: usize, requested: usize },
}

impl std::fmt::Display for BoundViolation {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            BoundViolation::ReceiveBuffer { used, requested } => write!(
                f,
                "receive buffer {used} + {requested} bytes exceeds {RECEIVE_BUFFER_BYTES_MAX}"
            ),
            BoundViolation::SendQueue { used, requested } => write!(
                f,
                "send queue {used} + {requested} bytes exceeds {SEND_QUEUE_BYTES_MAX}"
            ),
            BoundViolation::BlocksInFlight {
                in_flight,
                requested,
            } => write!(
                f,
                "blocks in flight {in_flight} + {requested} exceeds {BLOCKS_IN_FLIGHT_MAX}"
            ),
            BoundViolation::PendingGetData { pending, requested } => write!(
                f,
                "pending getdata {pending} + {requested} exceeds {PENDING_GETDATA_MAX}"
            ),
            BoundViolation::AddressesPerMessage { count } => {
                write!(
                    f,
                    "{count} addresses in one message exceeds {ADDR_COUNT_MAX}"
                )
            }
            BoundViolation::InventoryPerMessage { count } => {
                write!(
                    f,
                    "{count} inv entries in one message exceeds {INV_COUNT_MAX}"
                )
            }
            BoundViolation::HeadersPerMessage { count } => {
                write!(
                    f,
                    "{count} headers in one message exceeds {HEADERS_COUNT_MAX}"
                )
            }
            BoundViolation::GlobalMemory { used, requested } => write!(
                f,
                "global p2p memory {used} + {requested} bytes exceeds {GLOBAL_MEMORY_BYTES_MAX}"
            ),
        }
    }
}

impl std::error::Error for BoundViolation {}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum RegisterError {
    AlreadyTracked(PeerId),
    TooManyPeers,
}

impl std::fmt::Display for RegisterError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            RegisterError::AlreadyTracked(peer) => write!(f, "peer {} is already tracked", peer.0),
            RegisterError::TooManyPeers => {
                write!(f, "tracked peers reached {PEERS_COUNT_MAX}")
            }
        }
    }
}

impl std::error::Error for RegisterError {}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum PeerBoundError {
    UnknownPeer(PeerId),
    Cut(BoundViolation),
}

impl std::fmt::Display for PeerBoundError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            PeerBoundError::UnknownPeer(peer) => write!(f, "peer {} is not tracked", peer.0),
            PeerBoundError::Cut(violation) => write!(f, "peer cut: {violation}"),
        }
    }
}

impl std::error::Error for PeerBoundError {}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ReleaseError {
    UnknownPeer(PeerId),
    Underflow { held: usize, released: usize },
}

impl std::fmt::Display for ReleaseError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ReleaseError::UnknownPeer(peer) => write!(f, "peer {} is not tracked", peer.0),
            ReleaseError::Underflow { held, released } => {
                write!(f, "cannot release {released} when only {held} held")
            }
        }
    }
}

impl std::error::Error for ReleaseError {}

pub(crate) const fn check_addr_count(count: usize) -> Result<(), BoundViolation> {
    if count <= ADDR_COUNT_MAX {
        Ok(())
    } else {
        Err(BoundViolation::AddressesPerMessage { count })
    }
}

pub(crate) const fn check_inv_count(count: usize) -> Result<(), BoundViolation> {
    if count <= INV_COUNT_MAX {
        Ok(())
    } else {
        Err(BoundViolation::InventoryPerMessage { count })
    }
}

pub(crate) const fn check_headers_count(count: usize) -> Result<(), BoundViolation> {
    if count <= HEADERS_COUNT_MAX {
        Ok(())
    } else {
        Err(BoundViolation::HeadersPerMessage { count })
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct PeerUsage {
    receive_buffer_bytes: usize,
    send_queue_bytes: usize,
    blocks_in_flight: usize,
    pending_getdata: usize,
}

impl PeerUsage {
    pub(crate) const fn receive_buffer_bytes(self) -> usize {
        assert!(self.receive_buffer_bytes <= RECEIVE_BUFFER_BYTES_MAX);
        self.receive_buffer_bytes
    }

    #[cfg_attr(
        not(test),
        expect(
            dead_code,
            reason = "wired to peer manager and address relay in follow-up slices of #171"
        )
    )]
    pub(crate) const fn send_queue_bytes(self) -> usize {
        assert!(self.send_queue_bytes <= SEND_QUEUE_BYTES_MAX);
        self.send_queue_bytes
    }

    #[cfg_attr(
        not(test),
        expect(
            dead_code,
            reason = "wired to peer manager and address relay in follow-up slices of #171"
        )
    )]
    pub(crate) const fn blocks_in_flight(self) -> usize {
        assert!(self.blocks_in_flight <= BLOCKS_IN_FLIGHT_MAX);
        self.blocks_in_flight
    }

    #[cfg_attr(
        not(test),
        expect(
            dead_code,
            reason = "wired to peer manager and address relay in follow-up slices of #171"
        )
    )]
    pub(crate) const fn pending_getdata(self) -> usize {
        assert!(self.pending_getdata <= PENDING_GETDATA_MAX);
        self.pending_getdata
    }

    pub(crate) const fn memory_bytes(self) -> usize {
        assert!(self.receive_buffer_bytes <= RECEIVE_BUFFER_BYTES_MAX);
        assert!(self.send_queue_bytes <= SEND_QUEUE_BYTES_MAX);
        assert!(self.blocks_in_flight <= BLOCKS_IN_FLIGHT_MAX);
        assert!(self.pending_getdata <= PENDING_GETDATA_MAX);
        let total = self.receive_buffer_bytes
            + self.send_queue_bytes
            + self.pending_getdata * INV_ENTRY_BYTES;
        assert!(total <= PEER_MEMORY_BYTES_MAX);
        total
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct ResourceTracker {
    peers: std::collections::BTreeMap<PeerId, PeerUsage>,
    global_memory_bytes: usize,
}

impl ResourceTracker {
    pub(crate) fn new() -> Self {
        Self::default()
    }

    #[cfg_attr(false, mutants::skip)]
    fn assert_invariants(&self) {
        assert!(self.peers.len() <= PEERS_COUNT_MAX);
        assert!(self.global_memory_bytes <= GLOBAL_MEMORY_BYTES_MAX);
        if self.peers.is_empty() {
            assert_eq!(self.global_memory_bytes, 0);
        }
        debug_assert_eq!(
            self.global_memory_bytes,
            self.peers
                .values()
                .copied()
                .map(PeerUsage::memory_bytes)
                .sum::<usize>()
        );
    }

    pub(crate) fn register(&mut self, peer: PeerId) -> Result<(), RegisterError> {
        self.assert_invariants();
        if self.peers.contains_key(&peer) {
            return Err(RegisterError::AlreadyTracked(peer));
        }
        if self.peers.len() == PEERS_COUNT_MAX {
            return Err(RegisterError::TooManyPeers);
        }
        let previous = self.peers.insert(peer, PeerUsage::default());
        assert!(previous.is_none());
        assert!(self.peers.contains_key(&peer));
        self.assert_invariants();
        Ok(())
    }

    pub(crate) fn remove(&mut self, peer: PeerId) -> Option<PeerUsage> {
        self.assert_invariants();
        let usage = self.peers.remove(&peer)?;
        let bytes = usage.memory_bytes();
        assert!(self.global_memory_bytes >= bytes);
        self.global_memory_bytes -= bytes;
        assert!(!self.peers.contains_key(&peer));
        self.assert_invariants();
        Some(usage)
    }

    pub(crate) fn peer_usage(&self, peer: PeerId) -> Option<PeerUsage> {
        self.assert_invariants();
        self.peers.get(&peer).copied()
    }

    #[cfg_attr(
        not(test),
        expect(
            dead_code,
            reason = "wired to peer manager and address relay in follow-up slices of #171"
        )
    )]
    pub(crate) fn peer_count(&self) -> usize {
        assert!(self.peers.len() <= PEERS_COUNT_MAX);
        self.peers.len()
    }

    pub(crate) fn global_memory_bytes(&self) -> usize {
        assert!(self.global_memory_bytes <= GLOBAL_MEMORY_BYTES_MAX);
        self.global_memory_bytes
    }

    fn cut(&mut self, peer: PeerId, violation: BoundViolation) -> Result<(), PeerBoundError> {
        let removed = self.remove(peer);
        assert!(removed.is_some());
        assert!(!self.peers.contains_key(&peer));
        Err(PeerBoundError::Cut(violation))
    }

    #[cfg_attr(
        not(test),
        expect(
            dead_code,
            reason = "wired to peer manager and address relay in follow-up slices of #171"
        )
    )]
    fn check_message_bound(
        &mut self,
        peer: PeerId,
        check: Result<(), BoundViolation>,
    ) -> Result<(), PeerBoundError> {
        self.assert_invariants();
        if self.peers.contains_key(&peer) {
            match check {
                Ok(()) => Ok(()),
                Err(violation) => self.cut(peer, violation),
            }
        } else {
            Err(PeerBoundError::UnknownPeer(peer))
        }
    }

    pub(crate) fn charge_receive_buffer(
        &mut self,
        peer: PeerId,
        bytes: usize,
    ) -> Result<(), PeerBoundError> {
        self.assert_invariants();
        let Some(slot) = self.peers.get_mut(&peer) else {
            return Err(PeerBoundError::UnknownPeer(peer));
        };
        let used = slot.receive_buffer_bytes;
        assert!(used <= RECEIVE_BUFFER_BYTES_MAX);
        let Some(next_peer) = used
            .checked_add(bytes)
            .filter(|&total| total <= RECEIVE_BUFFER_BYTES_MAX)
        else {
            return self.cut(
                peer,
                BoundViolation::ReceiveBuffer {
                    used,
                    requested: bytes,
                },
            );
        };
        let global_used = self.global_memory_bytes;
        let next_global = global_used + bytes;
        if next_global > GLOBAL_MEMORY_BYTES_MAX {
            return self.cut(
                peer,
                BoundViolation::GlobalMemory {
                    used: global_used,
                    requested: bytes,
                },
            );
        }
        slot.receive_buffer_bytes = next_peer;
        self.global_memory_bytes = next_global;
        assert!(slot.receive_buffer_bytes <= RECEIVE_BUFFER_BYTES_MAX);
        assert!(self.global_memory_bytes >= slot.memory_bytes());
        self.assert_invariants();
        Ok(())
    }

    pub(crate) fn release_receive_buffer(
        &mut self,
        peer: PeerId,
        bytes: usize,
    ) -> Result<(), ReleaseError> {
        self.assert_invariants();
        let Some(slot) = self.peers.get_mut(&peer) else {
            return Err(ReleaseError::UnknownPeer(peer));
        };
        assert!(slot.receive_buffer_bytes <= RECEIVE_BUFFER_BYTES_MAX);
        let Some(next_peer) = slot.receive_buffer_bytes.checked_sub(bytes) else {
            return Err(ReleaseError::Underflow {
                held: slot.receive_buffer_bytes,
                released: bytes,
            });
        };
        assert!(self.global_memory_bytes >= bytes);
        slot.receive_buffer_bytes = next_peer;
        self.global_memory_bytes -= bytes;
        assert!(self.global_memory_bytes >= slot.memory_bytes());
        self.assert_invariants();
        Ok(())
    }

    #[cfg_attr(
        not(test),
        expect(
            dead_code,
            reason = "wired to peer manager and address relay in follow-up slices of #171"
        )
    )]
    pub(crate) fn charge_send_queue(
        &mut self,
        peer: PeerId,
        bytes: usize,
    ) -> Result<(), PeerBoundError> {
        self.assert_invariants();
        let Some(slot) = self.peers.get_mut(&peer) else {
            return Err(PeerBoundError::UnknownPeer(peer));
        };
        let used = slot.send_queue_bytes;
        assert!(used <= SEND_QUEUE_BYTES_MAX);
        let Some(next_peer) = used
            .checked_add(bytes)
            .filter(|&total| total <= SEND_QUEUE_BYTES_MAX)
        else {
            return self.cut(
                peer,
                BoundViolation::SendQueue {
                    used,
                    requested: bytes,
                },
            );
        };
        let global_used = self.global_memory_bytes;
        let next_global = global_used + bytes;
        if next_global > GLOBAL_MEMORY_BYTES_MAX {
            return self.cut(
                peer,
                BoundViolation::GlobalMemory {
                    used: global_used,
                    requested: bytes,
                },
            );
        }
        slot.send_queue_bytes = next_peer;
        self.global_memory_bytes = next_global;
        assert!(slot.send_queue_bytes <= SEND_QUEUE_BYTES_MAX);
        assert!(self.global_memory_bytes >= slot.memory_bytes());
        self.assert_invariants();
        Ok(())
    }

    #[cfg_attr(
        not(test),
        expect(
            dead_code,
            reason = "wired to peer manager and address relay in follow-up slices of #171"
        )
    )]
    pub(crate) fn release_send_queue(
        &mut self,
        peer: PeerId,
        bytes: usize,
    ) -> Result<(), ReleaseError> {
        self.assert_invariants();
        let Some(slot) = self.peers.get_mut(&peer) else {
            return Err(ReleaseError::UnknownPeer(peer));
        };
        assert!(slot.send_queue_bytes <= SEND_QUEUE_BYTES_MAX);
        let Some(next_peer) = slot.send_queue_bytes.checked_sub(bytes) else {
            return Err(ReleaseError::Underflow {
                held: slot.send_queue_bytes,
                released: bytes,
            });
        };
        assert!(self.global_memory_bytes >= bytes);
        slot.send_queue_bytes = next_peer;
        self.global_memory_bytes -= bytes;
        assert!(self.global_memory_bytes >= slot.memory_bytes());
        self.assert_invariants();
        Ok(())
    }

    #[cfg_attr(
        not(test),
        expect(
            dead_code,
            reason = "wired to peer manager and address relay in follow-up slices of #171"
        )
    )]
    pub(crate) fn add_blocks_in_flight(
        &mut self,
        peer: PeerId,
        count: usize,
    ) -> Result<(), PeerBoundError> {
        self.assert_invariants();
        let Some(slot) = self.peers.get_mut(&peer) else {
            return Err(PeerBoundError::UnknownPeer(peer));
        };
        let in_flight = slot.blocks_in_flight;
        assert!(in_flight <= BLOCKS_IN_FLIGHT_MAX);
        let Some(next) = in_flight
            .checked_add(count)
            .filter(|&total| total <= BLOCKS_IN_FLIGHT_MAX)
        else {
            return self.cut(
                peer,
                BoundViolation::BlocksInFlight {
                    in_flight,
                    requested: count,
                },
            );
        };
        slot.blocks_in_flight = next;
        assert!(slot.blocks_in_flight <= BLOCKS_IN_FLIGHT_MAX);
        self.assert_invariants();
        Ok(())
    }

    #[cfg_attr(
        not(test),
        expect(
            dead_code,
            reason = "wired to peer manager and address relay in follow-up slices of #171"
        )
    )]
    pub(crate) fn release_blocks_in_flight(
        &mut self,
        peer: PeerId,
        count: usize,
    ) -> Result<(), ReleaseError> {
        self.assert_invariants();
        let Some(slot) = self.peers.get_mut(&peer) else {
            return Err(ReleaseError::UnknownPeer(peer));
        };
        assert!(slot.blocks_in_flight <= BLOCKS_IN_FLIGHT_MAX);
        let Some(next) = slot.blocks_in_flight.checked_sub(count) else {
            return Err(ReleaseError::Underflow {
                held: slot.blocks_in_flight,
                released: count,
            });
        };
        slot.blocks_in_flight = next;
        assert!(slot.blocks_in_flight <= BLOCKS_IN_FLIGHT_MAX);
        self.assert_invariants();
        Ok(())
    }

    #[cfg_attr(
        not(test),
        expect(
            dead_code,
            reason = "wired to peer manager and address relay in follow-up slices of #171"
        )
    )]
    pub(crate) fn add_pending_getdata(
        &mut self,
        peer: PeerId,
        count: usize,
    ) -> Result<(), PeerBoundError> {
        self.assert_invariants();
        let Some(slot) = self.peers.get_mut(&peer) else {
            return Err(PeerBoundError::UnknownPeer(peer));
        };
        let pending = slot.pending_getdata;
        assert!(pending <= PENDING_GETDATA_MAX);
        let Some(next_count) = pending
            .checked_add(count)
            .filter(|&total| total <= PENDING_GETDATA_MAX)
        else {
            return self.cut(
                peer,
                BoundViolation::PendingGetData {
                    pending,
                    requested: count,
                },
            );
        };
        let delta_bytes = count * INV_ENTRY_BYTES;
        let global_used = self.global_memory_bytes;
        let next_global = global_used + delta_bytes;
        if next_global > GLOBAL_MEMORY_BYTES_MAX {
            return self.cut(
                peer,
                BoundViolation::GlobalMemory {
                    used: global_used,
                    requested: delta_bytes,
                },
            );
        }
        slot.pending_getdata = next_count;
        self.global_memory_bytes = next_global;
        assert!(slot.pending_getdata <= PENDING_GETDATA_MAX);
        assert!(self.global_memory_bytes >= slot.memory_bytes());
        self.assert_invariants();
        Ok(())
    }

    #[cfg_attr(
        not(test),
        expect(
            dead_code,
            reason = "wired to peer manager and address relay in follow-up slices of #171"
        )
    )]
    pub(crate) fn release_pending_getdata(
        &mut self,
        peer: PeerId,
        count: usize,
    ) -> Result<(), ReleaseError> {
        self.assert_invariants();
        let Some(slot) = self.peers.get_mut(&peer) else {
            return Err(ReleaseError::UnknownPeer(peer));
        };
        assert!(slot.pending_getdata <= PENDING_GETDATA_MAX);
        let Some(next_count) = slot.pending_getdata.checked_sub(count) else {
            return Err(ReleaseError::Underflow {
                held: slot.pending_getdata,
                released: count,
            });
        };
        let delta_bytes = count * INV_ENTRY_BYTES;
        assert!(self.global_memory_bytes >= delta_bytes);
        slot.pending_getdata = next_count;
        self.global_memory_bytes -= delta_bytes;
        assert!(self.global_memory_bytes >= slot.memory_bytes());
        self.assert_invariants();
        Ok(())
    }

    #[cfg_attr(
        not(test),
        expect(
            dead_code,
            reason = "wired to peer manager and address relay in follow-up slices of #171"
        )
    )]
    pub(crate) fn check_message_addrs(
        &mut self,
        peer: PeerId,
        count: usize,
    ) -> Result<(), PeerBoundError> {
        self.check_message_bound(peer, check_addr_count(count))
    }

    #[cfg_attr(
        not(test),
        expect(
            dead_code,
            reason = "wired to peer manager and address relay in follow-up slices of #171"
        )
    )]
    pub(crate) fn check_message_inv(
        &mut self,
        peer: PeerId,
        count: usize,
    ) -> Result<(), PeerBoundError> {
        self.check_message_bound(peer, check_inv_count(count))
    }

    #[cfg_attr(
        not(test),
        expect(
            dead_code,
            reason = "wired to peer manager and address relay in follow-up slices of #171"
        )
    )]
    pub(crate) fn check_message_headers(
        &mut self,
        peer: PeerId,
        count: usize,
    ) -> Result<(), PeerBoundError> {
        self.check_message_bound(peer, check_headers_count(count))
    }
}

#[cfg(test)]
mod tests {
    fn tracker_with(peer: super::PeerId) -> super::ResourceTracker {
        let mut tracker = super::ResourceTracker::new();
        tracker.register(peer).unwrap();
        tracker
    }

    fn seed_peer_resources(tracker: &mut super::ResourceTracker, peer: super::PeerId) {
        tracker.charge_receive_buffer(peer, 1_000).unwrap();
        tracker.charge_send_queue(peer, 2_000).unwrap();
        tracker.add_blocks_in_flight(peer, 3).unwrap();
        tracker.add_pending_getdata(peer, 4).unwrap();
    }

    fn fill_global_leaving(tracker: &mut super::ResourceTracker, remaining: usize) -> u64 {
        let mut target = super::GLOBAL_MEMORY_BYTES_MAX - remaining;
        let mut id = 1_u64;
        while target > 0 {
            let peer = super::PeerId::new(id);
            tracker.register(peer).unwrap();
            let recv = target.min(super::RECEIVE_BUFFER_BYTES_MAX);
            tracker.charge_receive_buffer(peer, recv).unwrap();
            target -= recv;
            if target > 0 {
                let send = target.min(super::SEND_QUEUE_BYTES_MAX);
                tracker.charge_send_queue(peer, send).unwrap();
                target -= send;
            }
            if target > 0 {
                let entries = (target / super::INV_ENTRY_BYTES).min(super::PENDING_GETDATA_MAX);
                if entries > 0 {
                    tracker.add_pending_getdata(peer, entries).unwrap();
                    target -= entries * super::INV_ENTRY_BYTES;
                }
            }
            id += 1;
        }
        assert_eq!(
            tracker.global_memory_bytes(),
            super::GLOBAL_MEMORY_BYTES_MAX - remaining
        );
        id
    }

    #[test]
    fn peer_id_round_trips_distinct_values() {
        assert_eq!(super::PeerId::new(0).get(), 0);
        assert_eq!(super::PeerId::new(1).get(), 1);
        assert_eq!(super::PeerId::new(42).get(), 42);
    }

    #[test]
    fn register_and_remove_enforce_uniqueness_and_capacity() {
        let mut tracker = super::ResourceTracker::new();
        assert_eq!(tracker.peer_count(), 0);
        assert_eq!(tracker.global_memory_bytes(), 0);
        assert_eq!(tracker.remove(super::PeerId::new(999)), None);

        for index in 0..super::PEERS_COUNT_MAX {
            let id = super::PeerId::new(u64::try_from(index).unwrap());
            assert_eq!(tracker.register(id), Ok(()));
        }
        assert_eq!(tracker.peer_count(), super::PEERS_COUNT_MAX);

        assert_eq!(
            tracker.register(super::PeerId::new(0)),
            Err(super::RegisterError::AlreadyTracked(super::PeerId::new(0)))
        );
        assert_eq!(
            tracker.register(super::PeerId::new(
                u64::try_from(super::PEERS_COUNT_MAX).unwrap()
            )),
            Err(super::RegisterError::TooManyPeers)
        );

        let peer = super::PeerId::new(7);
        seed_peer_resources(&mut tracker, peer);
        let expected_bytes = 1_000 + 2_000 + 4 * super::INV_ENTRY_BYTES;
        assert_eq!(tracker.global_memory_bytes(), expected_bytes);

        let removed = tracker.remove(peer).unwrap();
        assert_eq!(removed.receive_buffer_bytes(), 1_000);
        assert_eq!(removed.send_queue_bytes(), 2_000);
        assert_eq!(removed.blocks_in_flight(), 3);
        assert_eq!(removed.pending_getdata(), 4);
        assert_eq!(removed.memory_bytes(), expected_bytes);
        assert_eq!(tracker.peer_usage(peer), None);
        assert_eq!(tracker.peer_count(), super::PEERS_COUNT_MAX - 1);
        assert_eq!(tracker.global_memory_bytes(), 0);

        assert_eq!(
            tracker.register(super::PeerId::new(
                u64::try_from(super::PEERS_COUNT_MAX).unwrap()
            )),
            Ok(())
        );
        assert_eq!(tracker.peer_count(), super::PEERS_COUNT_MAX);
    }

    #[test]
    fn peer_hitting_receive_buffer_bound_is_cut() {
        let peer = super::PeerId::new(1);
        let bystander = super::PeerId::new(2);
        let mut tracker = tracker_with(peer);
        tracker.register(bystander).unwrap();
        tracker.charge_receive_buffer(bystander, 500).unwrap();

        tracker.charge_send_queue(peer, 250).unwrap();
        tracker
            .charge_receive_buffer(peer, super::RECEIVE_BUFFER_BYTES_MAX - 10)
            .unwrap();
        tracker.charge_receive_buffer(peer, 10).unwrap();
        assert_eq!(
            tracker.peer_usage(peer).unwrap().receive_buffer_bytes(),
            super::RECEIVE_BUFFER_BYTES_MAX
        );
        assert_eq!(
            tracker.global_memory_bytes(),
            500 + 250 + super::RECEIVE_BUFFER_BYTES_MAX
        );

        assert_eq!(
            tracker.charge_receive_buffer(peer, 1),
            Err(super::PeerBoundError::Cut(
                super::BoundViolation::ReceiveBuffer {
                    used: super::RECEIVE_BUFFER_BYTES_MAX,
                    requested: 1,
                }
            ))
        );
        assert_eq!(tracker.peer_usage(peer), None);
        assert_eq!(tracker.peer_count(), 1);
        assert_eq!(tracker.global_memory_bytes(), 500);
        assert_eq!(
            tracker.charge_receive_buffer(peer, 1),
            Err(super::PeerBoundError::UnknownPeer(peer))
        );
    }

    #[test]
    fn receive_buffer_overflow_and_release_bounds() {
        let peer = super::PeerId::new(1);
        let mut tracker = tracker_with(peer);
        tracker.charge_receive_buffer(peer, 100).unwrap();
        tracker.release_receive_buffer(peer, 30).unwrap();
        assert_eq!(tracker.peer_usage(peer).unwrap().receive_buffer_bytes(), 70);
        assert_eq!(tracker.global_memory_bytes(), 70);
        assert_eq!(
            tracker.release_receive_buffer(peer, 71),
            Err(super::ReleaseError::Underflow {
                held: 70,
                released: 71,
            })
        );
        assert_eq!(
            tracker.release_receive_buffer(super::PeerId::new(9), 1),
            Err(super::ReleaseError::UnknownPeer(super::PeerId::new(9)))
        );
        assert_eq!(
            tracker.charge_receive_buffer(peer, usize::MAX),
            Err(super::PeerBoundError::Cut(
                super::BoundViolation::ReceiveBuffer {
                    used: 70,
                    requested: usize::MAX,
                }
            ))
        );
        assert_eq!(tracker.peer_usage(peer), None);
        assert_eq!(tracker.global_memory_bytes(), 0);
    }

    #[test]
    fn peer_hitting_send_queue_bound_is_cut() {
        let peer = super::PeerId::new(1);
        let bystander = super::PeerId::new(2);
        let mut tracker = tracker_with(peer);
        tracker.register(bystander).unwrap();
        tracker.charge_send_queue(bystander, 700).unwrap();

        tracker.charge_receive_buffer(peer, 300).unwrap();
        tracker
            .charge_send_queue(peer, super::SEND_QUEUE_BYTES_MAX - 10)
            .unwrap();
        tracker.charge_send_queue(peer, 10).unwrap();
        assert_eq!(
            tracker.peer_usage(peer).unwrap().send_queue_bytes(),
            super::SEND_QUEUE_BYTES_MAX
        );
        assert_eq!(
            tracker.global_memory_bytes(),
            700 + 300 + super::SEND_QUEUE_BYTES_MAX
        );

        assert_eq!(
            tracker.charge_send_queue(peer, 1),
            Err(super::PeerBoundError::Cut(
                super::BoundViolation::SendQueue {
                    used: super::SEND_QUEUE_BYTES_MAX,
                    requested: 1,
                }
            ))
        );
        assert_eq!(tracker.peer_usage(peer), None);
        assert_eq!(tracker.peer_count(), 1);
        assert_eq!(tracker.global_memory_bytes(), 700);
        assert_eq!(
            tracker.charge_send_queue(peer, 1),
            Err(super::PeerBoundError::UnknownPeer(peer))
        );
    }

    #[test]
    fn send_queue_overflow_and_release_bounds() {
        let peer = super::PeerId::new(1);
        let mut tracker = tracker_with(peer);
        tracker.charge_send_queue(peer, 100).unwrap();
        tracker.release_send_queue(peer, 40).unwrap();
        assert_eq!(tracker.peer_usage(peer).unwrap().send_queue_bytes(), 60);
        assert_eq!(tracker.global_memory_bytes(), 60);
        assert_eq!(
            tracker.release_send_queue(peer, 61),
            Err(super::ReleaseError::Underflow {
                held: 60,
                released: 61,
            })
        );
        assert_eq!(
            tracker.release_send_queue(super::PeerId::new(9), 1),
            Err(super::ReleaseError::UnknownPeer(super::PeerId::new(9)))
        );
        assert_eq!(
            tracker.charge_send_queue(peer, usize::MAX),
            Err(super::PeerBoundError::Cut(
                super::BoundViolation::SendQueue {
                    used: 60,
                    requested: usize::MAX,
                }
            ))
        );
        assert_eq!(tracker.peer_usage(peer), None);
        assert_eq!(tracker.global_memory_bytes(), 0);
    }

    #[test]
    fn peer_hitting_blocks_in_flight_bound_is_cut() {
        let peer = super::PeerId::new(1);
        let mut tracker = tracker_with(peer);
        tracker.charge_receive_buffer(peer, 400).unwrap();

        tracker
            .add_blocks_in_flight(peer, super::BLOCKS_IN_FLIGHT_MAX - 3)
            .unwrap();
        tracker.add_blocks_in_flight(peer, 3).unwrap();
        assert_eq!(
            tracker.peer_usage(peer).unwrap().blocks_in_flight(),
            super::BLOCKS_IN_FLIGHT_MAX
        );

        tracker.release_blocks_in_flight(peer, 2).unwrap();
        assert_eq!(
            tracker.peer_usage(peer).unwrap().blocks_in_flight(),
            super::BLOCKS_IN_FLIGHT_MAX - 2
        );
        tracker.add_blocks_in_flight(peer, 2).unwrap();

        assert_eq!(
            tracker.release_blocks_in_flight(peer, super::BLOCKS_IN_FLIGHT_MAX + 1),
            Err(super::ReleaseError::Underflow {
                held: super::BLOCKS_IN_FLIGHT_MAX,
                released: super::BLOCKS_IN_FLIGHT_MAX + 1,
            })
        );
        assert_eq!(
            tracker.release_blocks_in_flight(super::PeerId::new(9), 1),
            Err(super::ReleaseError::UnknownPeer(super::PeerId::new(9)))
        );

        assert_eq!(
            tracker.add_blocks_in_flight(peer, 1),
            Err(super::PeerBoundError::Cut(
                super::BoundViolation::BlocksInFlight {
                    in_flight: super::BLOCKS_IN_FLIGHT_MAX,
                    requested: 1,
                }
            ))
        );
        assert_eq!(tracker.peer_usage(peer), None);
        assert_eq!(tracker.global_memory_bytes(), 0);
        assert_eq!(
            tracker.add_blocks_in_flight(peer, 1),
            Err(super::PeerBoundError::UnknownPeer(peer))
        );

        let peer2 = super::PeerId::new(2);
        tracker.register(peer2).unwrap();
        tracker.add_blocks_in_flight(peer2, 1).unwrap();
        assert_eq!(
            tracker.add_blocks_in_flight(peer2, usize::MAX),
            Err(super::PeerBoundError::Cut(
                super::BoundViolation::BlocksInFlight {
                    in_flight: 1,
                    requested: usize::MAX,
                }
            ))
        );
        assert_eq!(tracker.peer_usage(peer2), None);
    }

    #[test]
    fn peer_hitting_pending_getdata_bound_is_cut() {
        let peer = super::PeerId::new(1);
        let mut tracker = tracker_with(peer);
        tracker.charge_receive_buffer(peer, 500).unwrap();

        tracker
            .add_pending_getdata(peer, super::PENDING_GETDATA_MAX - 5)
            .unwrap();
        tracker.add_pending_getdata(peer, 5).unwrap();
        assert_eq!(
            tracker.peer_usage(peer).unwrap().pending_getdata(),
            super::PENDING_GETDATA_MAX
        );
        assert_eq!(
            tracker.global_memory_bytes(),
            500 + super::PENDING_GETDATA_MAX * super::INV_ENTRY_BYTES
        );

        tracker.release_pending_getdata(peer, 10).unwrap();
        assert_eq!(
            tracker.peer_usage(peer).unwrap().pending_getdata(),
            super::PENDING_GETDATA_MAX - 10
        );
        assert_eq!(
            tracker.global_memory_bytes(),
            500 + (super::PENDING_GETDATA_MAX - 10) * super::INV_ENTRY_BYTES
        );
        assert_eq!(
            tracker.release_pending_getdata(peer, super::PENDING_GETDATA_MAX),
            Err(super::ReleaseError::Underflow {
                held: super::PENDING_GETDATA_MAX - 10,
                released: super::PENDING_GETDATA_MAX,
            })
        );
        assert_eq!(
            tracker.release_pending_getdata(super::PeerId::new(9), 1),
            Err(super::ReleaseError::UnknownPeer(super::PeerId::new(9)))
        );

        tracker.add_pending_getdata(peer, 10).unwrap();
        assert_eq!(
            tracker.add_pending_getdata(peer, 1),
            Err(super::PeerBoundError::Cut(
                super::BoundViolation::PendingGetData {
                    pending: super::PENDING_GETDATA_MAX,
                    requested: 1,
                }
            ))
        );
        assert_eq!(tracker.peer_usage(peer), None);
        assert_eq!(tracker.global_memory_bytes(), 0);
        assert_eq!(
            tracker.add_pending_getdata(peer, 1),
            Err(super::PeerBoundError::UnknownPeer(peer))
        );

        let peer2 = super::PeerId::new(2);
        tracker.register(peer2).unwrap();
        tracker.add_pending_getdata(peer2, 2).unwrap();
        assert_eq!(
            tracker.add_pending_getdata(peer2, usize::MAX),
            Err(super::PeerBoundError::Cut(
                super::BoundViolation::PendingGetData {
                    pending: 2,
                    requested: usize::MAX,
                }
            ))
        );
        assert_eq!(tracker.peer_usage(peer2), None);
        assert_eq!(tracker.global_memory_bytes(), 0);
    }

    #[test]
    fn peer_hitting_addr_count_bound_is_cut() {
        assert_eq!(super::check_addr_count(0), Ok(()));
        assert_eq!(super::check_addr_count(super::ADDR_COUNT_MAX), Ok(()));
        assert_eq!(
            super::check_addr_count(super::ADDR_COUNT_MAX + 1),
            Err(super::BoundViolation::AddressesPerMessage {
                count: super::ADDR_COUNT_MAX + 1,
            })
        );

        let peer = super::PeerId::new(1);
        let mut tracker = tracker_with(peer);
        seed_peer_resources(&mut tracker, peer);

        assert_eq!(
            tracker.check_message_addrs(peer, super::ADDR_COUNT_MAX),
            Ok(())
        );
        assert_eq!(
            tracker.check_message_addrs(peer, super::ADDR_COUNT_MAX + 1),
            Err(super::PeerBoundError::Cut(
                super::BoundViolation::AddressesPerMessage {
                    count: super::ADDR_COUNT_MAX + 1,
                }
            ))
        );
        assert_eq!(tracker.peer_usage(peer), None);
        assert_eq!(tracker.global_memory_bytes(), 0);
        assert_eq!(
            tracker.check_message_addrs(peer, 1),
            Err(super::PeerBoundError::UnknownPeer(peer))
        );
    }

    #[test]
    fn peer_hitting_inv_count_bound_is_cut() {
        assert_eq!(super::check_inv_count(0), Ok(()));
        assert_eq!(super::check_inv_count(super::INV_COUNT_MAX), Ok(()));
        assert_eq!(
            super::check_inv_count(super::INV_COUNT_MAX + 1),
            Err(super::BoundViolation::InventoryPerMessage {
                count: super::INV_COUNT_MAX + 1,
            })
        );

        let peer = super::PeerId::new(1);
        let mut tracker = tracker_with(peer);
        seed_peer_resources(&mut tracker, peer);

        assert_eq!(
            tracker.check_message_inv(peer, super::INV_COUNT_MAX),
            Ok(())
        );
        assert_eq!(
            tracker.check_message_inv(peer, super::INV_COUNT_MAX + 1),
            Err(super::PeerBoundError::Cut(
                super::BoundViolation::InventoryPerMessage {
                    count: super::INV_COUNT_MAX + 1,
                }
            ))
        );
        assert_eq!(tracker.peer_usage(peer), None);
        assert_eq!(tracker.global_memory_bytes(), 0);
        assert_eq!(
            tracker.check_message_inv(peer, 1),
            Err(super::PeerBoundError::UnknownPeer(peer))
        );
    }

    #[test]
    fn peer_hitting_headers_count_bound_is_cut() {
        assert_eq!(super::check_headers_count(0), Ok(()));
        assert_eq!(super::check_headers_count(super::HEADERS_COUNT_MAX), Ok(()));
        assert_eq!(
            super::check_headers_count(super::HEADERS_COUNT_MAX + 1),
            Err(super::BoundViolation::HeadersPerMessage {
                count: super::HEADERS_COUNT_MAX + 1,
            })
        );

        let peer = super::PeerId::new(1);
        let mut tracker = tracker_with(peer);
        seed_peer_resources(&mut tracker, peer);

        assert_eq!(
            tracker.check_message_headers(peer, super::HEADERS_COUNT_MAX),
            Ok(())
        );
        assert_eq!(
            tracker.check_message_headers(peer, super::HEADERS_COUNT_MAX + 1),
            Err(super::PeerBoundError::Cut(
                super::BoundViolation::HeadersPerMessage {
                    count: super::HEADERS_COUNT_MAX + 1,
                }
            ))
        );
        assert_eq!(tracker.peer_usage(peer), None);
        assert_eq!(tracker.global_memory_bytes(), 0);
        assert_eq!(
            tracker.check_message_headers(peer, 1),
            Err(super::PeerBoundError::UnknownPeer(peer))
        );
    }

    #[test]
    fn peer_hitting_global_memory_bound_via_receive_is_cut() {
        let mut tracker = super::ResourceTracker::new();
        let next_id = fill_global_leaving(&mut tracker, 1_000);
        let others_count = tracker.peer_count();
        let others_bytes = tracker.global_memory_bytes();

        let offender = super::PeerId::new(next_id);
        tracker.register(offender).unwrap();
        tracker.charge_receive_buffer(offender, 1_000).unwrap();
        assert_eq!(
            tracker.global_memory_bytes(),
            super::GLOBAL_MEMORY_BYTES_MAX
        );

        assert_eq!(
            tracker.charge_receive_buffer(offender, 1),
            Err(super::PeerBoundError::Cut(
                super::BoundViolation::GlobalMemory {
                    used: super::GLOBAL_MEMORY_BYTES_MAX,
                    requested: 1,
                }
            ))
        );
        assert_eq!(tracker.peer_usage(offender), None);
        assert_eq!(tracker.peer_count(), others_count);
        assert_eq!(tracker.global_memory_bytes(), others_bytes);
    }

    #[test]
    fn peer_hitting_global_memory_bound_via_send_is_cut() {
        let mut tracker = super::ResourceTracker::new();
        let next_id = fill_global_leaving(&mut tracker, 1_000);
        let others_bytes = tracker.global_memory_bytes();

        let offender = super::PeerId::new(next_id);
        tracker.register(offender).unwrap();
        tracker.charge_send_queue(offender, 1_000).unwrap();
        assert_eq!(
            tracker.global_memory_bytes(),
            super::GLOBAL_MEMORY_BYTES_MAX
        );

        assert_eq!(
            tracker.charge_send_queue(offender, 1),
            Err(super::PeerBoundError::Cut(
                super::BoundViolation::GlobalMemory {
                    used: super::GLOBAL_MEMORY_BYTES_MAX,
                    requested: 1,
                }
            ))
        );
        assert_eq!(tracker.peer_usage(offender), None);
        assert_eq!(tracker.global_memory_bytes(), others_bytes);
    }

    #[test]
    fn peer_hitting_global_memory_bound_via_pending_getdata_is_cut() {
        let mut tracker = super::ResourceTracker::new();
        let next_id = fill_global_leaving(&mut tracker, super::INV_ENTRY_BYTES * 2);
        let others_bytes = tracker.global_memory_bytes();

        let offender = super::PeerId::new(next_id);
        tracker.register(offender).unwrap();
        tracker.add_pending_getdata(offender, 2).unwrap();
        assert_eq!(
            tracker.global_memory_bytes(),
            super::GLOBAL_MEMORY_BYTES_MAX
        );

        assert_eq!(
            tracker.add_pending_getdata(offender, 1),
            Err(super::PeerBoundError::Cut(
                super::BoundViolation::GlobalMemory {
                    used: super::GLOBAL_MEMORY_BYTES_MAX,
                    requested: super::INV_ENTRY_BYTES,
                }
            ))
        );
        assert_eq!(tracker.peer_usage(offender), None);
        assert_eq!(tracker.global_memory_bytes(), others_bytes);
    }

    #[test]
    fn zero_delta_charges_and_releases_succeed_at_saturation() {
        let mut tracker = super::ResourceTracker::new();
        let next_id = fill_global_leaving(&mut tracker, super::PEER_MEMORY_BYTES_MAX);
        let peer = super::PeerId::new(next_id);
        tracker.register(peer).unwrap();
        tracker
            .charge_receive_buffer(peer, super::RECEIVE_BUFFER_BYTES_MAX)
            .unwrap();
        tracker
            .charge_send_queue(peer, super::SEND_QUEUE_BYTES_MAX)
            .unwrap();
        tracker
            .add_blocks_in_flight(peer, super::BLOCKS_IN_FLIGHT_MAX)
            .unwrap();
        tracker
            .add_pending_getdata(peer, super::PENDING_GETDATA_MAX)
            .unwrap();
        assert_eq!(
            tracker.global_memory_bytes(),
            super::GLOBAL_MEMORY_BYTES_MAX
        );

        assert_eq!(tracker.charge_receive_buffer(peer, 0), Ok(()));
        assert_eq!(tracker.release_receive_buffer(peer, 0), Ok(()));
        assert_eq!(tracker.charge_send_queue(peer, 0), Ok(()));
        assert_eq!(tracker.release_send_queue(peer, 0), Ok(()));
        assert_eq!(tracker.add_blocks_in_flight(peer, 0), Ok(()));
        assert_eq!(tracker.release_blocks_in_flight(peer, 0), Ok(()));
        assert_eq!(tracker.add_pending_getdata(peer, 0), Ok(()));
        assert_eq!(tracker.release_pending_getdata(peer, 0), Ok(()));
        assert_eq!(
            tracker.peer_usage(peer).unwrap().memory_bytes(),
            super::PEER_MEMORY_BYTES_MAX
        );
        assert_eq!(
            tracker.global_memory_bytes(),
            super::GLOBAL_MEMORY_BYTES_MAX
        );
    }

    #[test]
    fn error_display_messages_include_bounds() {
        assert_eq!(
            super::BoundViolation::ReceiveBuffer {
                used: super::RECEIVE_BUFFER_BYTES_MAX,
                requested: 1,
            }
            .to_string(),
            "receive buffer 5000000 + 1 bytes exceeds 5000000"
        );
        assert_eq!(
            super::BoundViolation::SendQueue {
                used: super::SEND_QUEUE_BYTES_MAX - 5,
                requested: 6,
            }
            .to_string(),
            "send queue 4999995 + 6 bytes exceeds 5000000"
        );
        assert_eq!(
            super::BoundViolation::BlocksInFlight {
                in_flight: 16,
                requested: 1,
            }
            .to_string(),
            "blocks in flight 16 + 1 exceeds 16"
        );
        assert_eq!(
            super::BoundViolation::PendingGetData {
                pending: 1000,
                requested: 1,
            }
            .to_string(),
            "pending getdata 1000 + 1 exceeds 1000"
        );
        assert_eq!(
            super::BoundViolation::AddressesPerMessage { count: 1001 }.to_string(),
            "1001 addresses in one message exceeds 1000"
        );
        assert_eq!(
            super::BoundViolation::InventoryPerMessage { count: 50_001 }.to_string(),
            "50001 inv entries in one message exceeds 50000"
        );
        assert_eq!(
            super::BoundViolation::HeadersPerMessage { count: 2001 }.to_string(),
            "2001 headers in one message exceeds 2000"
        );
        assert_eq!(
            super::BoundViolation::GlobalMemory {
                used: 134_217_728,
                requested: 1,
            }
            .to_string(),
            "global p2p memory 134217728 + 1 bytes exceeds 134217728"
        );
        assert_eq!(
            super::RegisterError::AlreadyTracked(super::PeerId::new(3)).to_string(),
            "peer 3 is already tracked"
        );
        assert_eq!(
            super::RegisterError::TooManyPeers.to_string(),
            "tracked peers reached 135"
        );
        assert_eq!(
            super::PeerBoundError::UnknownPeer(super::PeerId::new(4)).to_string(),
            "peer 4 is not tracked"
        );
        assert_eq!(
            super::PeerBoundError::Cut(super::BoundViolation::HeadersPerMessage { count: 2001 })
                .to_string(),
            "peer cut: 2001 headers in one message exceeds 2000"
        );
        assert_eq!(
            super::ReleaseError::UnknownPeer(super::PeerId::new(5)).to_string(),
            "peer 5 is not tracked"
        );
        assert_eq!(
            super::ReleaseError::Underflow {
                held: 7,
                released: 9,
            }
            .to_string(),
            "cannot release 9 when only 7 held"
        );
    }
}
