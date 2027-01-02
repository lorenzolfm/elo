pub(crate) const DISCOURAGED_MAX: usize = 50_000;

const _: () = assert!(DISCOURAGED_MAX == 50_000);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Penalty {
    Disconnect,
    DisconnectAndDiscourage,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Violation {
    UnconnectedHeaders,
    UnsolicitedBlockFlood,
    OversizedAddrMessage,
    InvalidHeader,
    InvalidBlock,
    MutatedBlock,
    PreHandshakeMessage,
    OversizedMessage,
    OversizedHeadersMessage,
    OversizedInvMessage,
    InvalidCompactBlock,
    OversizedCompactBlockMessage,
    InvalidPackageRelay,
    InvalidBlockFilterRequest,
    InvalidUtreexoProofRequest,
    InvalidBlockSpentRequest,
    InvalidBlockSpentReply,
    InvalidSpentCoins,
    BlockStall,
    HeadersTimeout,
    HeadersSyncTimeout,
    PartialFrameTimeout,
}

impl std::fmt::Display for Violation {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let text = match self {
            Violation::UnconnectedHeaders => "unconnected headers",
            Violation::UnsolicitedBlockFlood => "unsolicited block flood",
            Violation::OversizedAddrMessage => "oversized addr message",
            Violation::InvalidHeader => "invalid header",
            Violation::InvalidBlock => "invalid block",
            Violation::MutatedBlock => "mutated block",
            Violation::PreHandshakeMessage => "pre-handshake message",
            Violation::OversizedMessage => "oversized message",
            Violation::OversizedHeadersMessage => "oversized headers message",
            Violation::OversizedInvMessage => "oversized inv message",
            Violation::InvalidCompactBlock => "invalid compact block",
            Violation::OversizedCompactBlockMessage => "oversized compact block message",
            Violation::InvalidPackageRelay => "invalid package relay",
            Violation::InvalidBlockFilterRequest => "invalid block filter request",
            Violation::InvalidUtreexoProofRequest => "invalid utreexo proof request",
            Violation::InvalidBlockSpentRequest => "invalid block spent request",
            Violation::InvalidBlockSpentReply => "invalid block spent reply",
            Violation::InvalidSpentCoins => "invalid spent coins",
            Violation::BlockStall => "block stall",
            Violation::HeadersTimeout => "headers timeout",
            Violation::HeadersSyncTimeout => "headers sync timeout",
            Violation::PartialFrameTimeout => "partial frame timeout",
        };
        f.write_str(text)
    }
}

impl Violation {
    pub(crate) fn penalty(self) -> Penalty {
        match self {
            Violation::UnconnectedHeaders
            | Violation::UnsolicitedBlockFlood
            | Violation::OversizedAddrMessage
            | Violation::InvalidHeader
            | Violation::InvalidBlock
            | Violation::PreHandshakeMessage
            | Violation::OversizedMessage
            | Violation::OversizedHeadersMessage
            | Violation::OversizedInvMessage
            | Violation::InvalidCompactBlock
            | Violation::OversizedCompactBlockMessage
            | Violation::InvalidPackageRelay
            | Violation::InvalidBlockFilterRequest
            | Violation::InvalidUtreexoProofRequest
            | Violation::InvalidBlockSpentRequest
            | Violation::InvalidBlockSpentReply
            | Violation::InvalidSpentCoins
            | Violation::BlockStall
            | Violation::HeadersTimeout
            | Violation::HeadersSyncTimeout
            | Violation::PartialFrameTimeout => Penalty::DisconnectAndDiscourage,
            Violation::MutatedBlock => Penalty::Disconnect,
        }
    }

    pub(crate) fn of_handshake(error: &crate::net::HandshakeError) -> Option<Violation> {
        match error {
            crate::net::HandshakeError::Transport(error) => Violation::of_transport(*error),
            crate::net::HandshakeError::PartialFrameTimeout => Some(Violation::PartialFrameTimeout),
            crate::net::HandshakeError::NetProcessing(
                crate::net_processing::HandshakeError::PreHandshakeMessage
                | crate::net_processing::HandshakeError::TooManyMessages,
            ) => Some(Violation::PreHandshakeMessage),
            crate::net::HandshakeError::NetProcessing(
                crate::net_processing::HandshakeError::Version(_)
                | crate::net_processing::HandshakeError::Obsolete(_)
                | crate::net_processing::HandshakeError::SelfConnection
                | crate::net_processing::HandshakeError::MissingServices(_),
            )
            | crate::net::HandshakeError::Lookup(_)
            | crate::net::HandshakeError::Connect { .. }
            | crate::net::HandshakeError::HandshakeTimeout
            | crate::net::HandshakeError::Io(_)
            | crate::net::HandshakeError::Closed
            | crate::net::HandshakeError::Salt(_)
            | crate::net::HandshakeError::Entropy(_) => None,
        }
    }

    pub(crate) fn of_run(error: &crate::net::RunError) -> Option<Violation> {
        match error {
            crate::net::RunError::Transport(error) => Violation::of_transport(*error),
            crate::net::RunError::NetProcessing(error) => Violation::of_peer(*error),
            crate::net::RunError::PartialFrameTimeout => Some(Violation::PartialFrameTimeout),
            crate::net::RunError::SendTimeout
            | crate::net::RunError::Io(_)
            | crate::net::RunError::Closed
            | crate::net::RunError::Storage(_)
            | crate::net::RunError::ChainClosed => None,
        }
    }

    pub(crate) fn of_addr(error: crate::addr_relay::AddrError) -> Option<Violation> {
        match error {
            crate::addr_relay::AddrError::TooMany(_) => Some(Violation::OversizedAddrMessage),
            crate::addr_relay::AddrError::AddressLength { .. }
            | crate::addr_relay::AddrError::AddressTooLong(_)
            | crate::addr_relay::AddrError::Payload(_) => None,
        }
    }

    fn of_transport(error: crate::transport::Error) -> Option<Violation> {
        match error {
            crate::transport::Error::TooLarge(_)
            | crate::transport::Error::PacketTooLarge { .. } => Some(Violation::OversizedMessage),
            crate::transport::Error::WrongMagic { .. }
            | crate::transport::Error::InvalidMessageType(_)
            | crate::transport::Error::BadChecksum
            | crate::transport::Error::MissingGarbageTerminator
            | crate::transport::Error::TooManyDecoys
            | crate::transport::Error::DecryptionFailed
            | crate::transport::Error::MalformedV2Message => None,
        }
    }

    fn of_peer(error: crate::net_processing::PeerError) -> Option<Violation> {
        match error {
            crate::net_processing::PeerError::UnconnectedHeaders => {
                Some(Violation::UnconnectedHeaders)
            }
            crate::net_processing::PeerError::UnsolicitedBlockFlood => {
                Some(Violation::UnsolicitedBlockFlood)
            }
            crate::net_processing::PeerError::Headers(crate::protocol::HeadersError::TooMany(
                _,
            )) => Some(Violation::OversizedHeadersMessage),
            crate::net_processing::PeerError::Headers(
                crate::protocol::HeadersError::Payload(_)
                | crate::protocol::HeadersError::TxCount(_),
            )
            | crate::net_processing::PeerError::Extend(
                crate::chain::ExtendError::NotContinuous
                | crate::chain::ExtendError::ProofOfWork
                | crate::chain::ExtendError::WrongBits
                | crate::chain::ExtendError::TimeTooOld
                | crate::chain::ExtendError::TimeTimewarpAttack
                | crate::chain::ExtendError::VersionTooLow,
            )
            | crate::net_processing::PeerError::HeadersSync(
                crate::headerssync::HeadersSyncError::NotContinuous
                | crate::headerssync::HeadersSyncError::ProofOfWork,
            ) => Some(Violation::InvalidHeader),
            crate::net_processing::PeerError::Block(_)
            | crate::net_processing::PeerError::BlockInvalid(_)
            | crate::net_processing::PeerError::BlockConnect(
                crate::utxo::ConnectError::DuplicateTxId
                | crate::utxo::ConnectError::MissingInputs
                | crate::utxo::ConnectError::PrematureCoinbaseSpend
                | crate::utxo::ConnectError::InputsBelowOutputs
                | crate::utxo::ConnectError::NonFinalSequence
                | crate::utxo::ConnectError::SigOpsTooMany
                | crate::utxo::ConnectError::CoinbaseAmount
                | crate::utxo::ConnectError::OutNumOverflow
                | crate::utxo::ConnectError::Script(_),
            ) => Some(Violation::InvalidBlock),
            crate::net_processing::PeerError::BlockMutation(_) => Some(Violation::MutatedBlock),
            crate::net_processing::PeerError::Inv(crate::protocol::InvError::TooMany(_)) => {
                Some(Violation::OversizedInvMessage)
            }
            crate::net_processing::PeerError::CmpctBlock(
                crate::protocol::CmpctBlockError::TooManyShortIds(_)
                | crate::protocol::CmpctBlockError::TooManyPrefilled(_)
                | crate::protocol::CmpctBlockError::TooManyTransactions(_),
            )
            | crate::net_processing::PeerError::GetBlockTxn(
                crate::protocol::GetBlockTxnError::TooManyIndexes(_),
            )
            | crate::net_processing::PeerError::BlockTxn(
                crate::protocol::BlockTxnError::TooManyTransactions(_),
            ) => Some(Violation::OversizedCompactBlockMessage),
            crate::net_processing::PeerError::CmpctBlock(
                crate::protocol::CmpctBlockError::Payload(_)
                | crate::protocol::CmpctBlockError::EmptyBlock
                | crate::protocol::CmpctBlockError::InvalidDiffIndex
                | crate::protocol::CmpctBlockError::TrailingBytes(_),
            )
            | crate::net_processing::PeerError::GetBlockTxn(
                crate::protocol::GetBlockTxnError::Payload(_)
                | crate::protocol::GetBlockTxnError::Empty
                | crate::protocol::GetBlockTxnError::InvalidDiffIndex
                | crate::protocol::GetBlockTxnError::TrailingBytes(_),
            )
            | crate::net_processing::PeerError::BlockTxn(
                crate::protocol::BlockTxnError::Payload(_)
                | crate::protocol::BlockTxnError::CountMismatch { .. }
                | crate::protocol::BlockTxnError::TrailingBytes(_),
            ) => Some(Violation::InvalidCompactBlock),
            crate::net_processing::PeerError::InvalidAncPkgInfo(_) => {
                Some(Violation::InvalidPackageRelay)
            }
            crate::net_processing::PeerError::BlockFilter(_) => {
                Some(Violation::InvalidBlockFilterRequest)
            }
            crate::net_processing::PeerError::GetUtreexoProof(_) => {
                Some(Violation::InvalidUtreexoProofRequest)
            }
            crate::net_processing::PeerError::GetBlockSpent(_) => {
                Some(Violation::InvalidBlockSpentRequest)
            }
            crate::net_processing::PeerError::BlockSpent(_) => {
                Some(Violation::InvalidBlockSpentReply)
            }
            crate::net_processing::PeerError::InvalidSpentCoins => {
                Some(Violation::InvalidSpentCoins)
            }
            crate::net_processing::PeerError::BlockTimeout
            | crate::net_processing::PeerError::BlockStallTimeout(_) => Some(Violation::BlockStall),
            crate::net_processing::PeerError::HeadersTimeout => Some(Violation::HeadersTimeout),
            crate::net_processing::PeerError::HeadersSyncTimeout => {
                Some(Violation::HeadersSyncTimeout)
            }
            crate::net_processing::PeerError::Extend(
                crate::chain::ExtendError::NotOnTip
                | crate::chain::ExtendError::NotOnBranch
                | crate::chain::ExtendError::TimeTooNew
                | crate::chain::ExtendError::Invalidated
                | crate::chain::ExtendError::Storage(_),
            )
            | crate::net_processing::PeerError::HeadersSync(
                crate::headerssync::HeadersSyncError::NotOnLast
                | crate::headerssync::HeadersSyncError::BitsChange
                | crate::headerssync::HeadersSyncError::TooLong
                | crate::headerssync::HeadersSyncError::WorkTooLow
                | crate::headerssync::HeadersSyncError::CommitmentMismatch,
            )
            | crate::net_processing::PeerError::BlockConnect(crate::utxo::ConnectError::Storage(
                _,
            ))
            | crate::net_processing::PeerError::Inv(crate::protocol::InvError::Payload(_))
            | crate::net_processing::PeerError::Ping(_)
            | crate::net_processing::PeerError::Pong(_)
            | crate::net_processing::PeerError::UnsolicitedPong
            | crate::net_processing::PeerError::PongNonce
            | crate::net_processing::PeerError::PingTimeout
            | crate::net_processing::PeerError::UnsolicitedHeaders
            | crate::net_processing::PeerError::ChainSyncTimeout
            | crate::net_processing::PeerError::ChainWorkTooLow
            | crate::net_processing::PeerError::SecondLowWorkSync
            | crate::net_processing::PeerError::TooManyPendingBlockReplies
            | crate::net_processing::PeerError::LateWtxidRelay
            | crate::net_processing::PeerError::LateSendAddrV2
            | crate::net_processing::PeerError::LateSendPackages => None,
        }
    }
}

#[derive(Debug, Default)]
pub struct Discouraged {
    order: std::collections::VecDeque<crate::net::NetAddr>,
    members: std::collections::HashSet<crate::net::NetAddr>,
}

impl Discouraged {
    pub fn new() -> Discouraged {
        Discouraged::default()
    }

    pub fn contains(&self, addr: impl Into<crate::net::NetAddr>) -> bool {
        self.members.contains(&addr.into().to_canonical())
    }

    pub fn len(&self) -> usize {
        assert_eq!(self.order.len(), self.members.len());
        self.members.len()
    }

    #[cfg(test)]
    fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub(crate) fn remove_within(&mut self, subnet: crate::ban::Subnet) -> bool {
        let len_before = self.len();
        self.order.retain(|&addr| !subnet.contains(addr));
        self.members.retain(|&addr| !subnet.contains(addr));
        self.len() < len_before
    }

    pub(crate) fn clear(&mut self) {
        self.order.clear();
        self.members.clear();
    }

    pub(crate) fn punish(
        &mut self,
        addr: impl Into<crate::net::NetAddr>,
        violation: Option<Violation>,
    ) {
        match violation.map(Violation::penalty) {
            Some(Penalty::DisconnectAndDiscourage) => self.discourage(addr),
            Some(Penalty::Disconnect) | None => {}
        }
    }

    pub fn discourage(&mut self, addr: impl Into<crate::net::NetAddr>) {
        assert_eq!(self.order.len(), self.members.len());
        assert!(self.order.len() <= DISCOURAGED_MAX);
        let canonical = addr.into().to_canonical();
        if self.members.contains(&canonical) {
            return;
        }
        if self.order.len() == DISCOURAGED_MAX {
            let oldest = self.order.pop_front().expect("full discouraged set");
            assert!(self.members.remove(&oldest));
        }
        assert!(self.members.insert(canonical));
        self.order.push_back(canonical);
        assert_eq!(self.order.len(), self.members.len());
        assert!(self.order.len() <= DISCOURAGED_MAX);
    }
}

#[cfg(test)]
mod tests {
    fn ip(index: u32) -> std::net::IpAddr {
        std::net::IpAddr::V4(std::net::Ipv4Addr::from(0xc633_6400 + index))
    }

    #[test]
    fn each_violation_but_a_mutated_block_discourages() {
        for (violation, penalty) in [
            (
                super::Violation::UnconnectedHeaders,
                super::Penalty::DisconnectAndDiscourage,
            ),
            (
                super::Violation::UnsolicitedBlockFlood,
                super::Penalty::DisconnectAndDiscourage,
            ),
            (
                super::Violation::OversizedAddrMessage,
                super::Penalty::DisconnectAndDiscourage,
            ),
            (
                super::Violation::InvalidHeader,
                super::Penalty::DisconnectAndDiscourage,
            ),
            (
                super::Violation::InvalidBlock,
                super::Penalty::DisconnectAndDiscourage,
            ),
            (super::Violation::MutatedBlock, super::Penalty::Disconnect),
            (
                super::Violation::PreHandshakeMessage,
                super::Penalty::DisconnectAndDiscourage,
            ),
            (
                super::Violation::OversizedMessage,
                super::Penalty::DisconnectAndDiscourage,
            ),
            (
                super::Violation::OversizedHeadersMessage,
                super::Penalty::DisconnectAndDiscourage,
            ),
            (
                super::Violation::OversizedInvMessage,
                super::Penalty::DisconnectAndDiscourage,
            ),
            (
                super::Violation::InvalidPackageRelay,
                super::Penalty::DisconnectAndDiscourage,
            ),
            (
                super::Violation::HeadersTimeout,
                super::Penalty::DisconnectAndDiscourage,
            ),
            (
                super::Violation::HeadersSyncTimeout,
                super::Penalty::DisconnectAndDiscourage,
            ),
            (
                super::Violation::PartialFrameTimeout,
                super::Penalty::DisconnectAndDiscourage,
            ),
        ] {
            assert_eq!(violation.penalty(), penalty, "{violation:?}");
            let mut discouraged = super::Discouraged::new();
            discouraged.punish(ip(1), Some(violation));
            assert_eq!(
                discouraged.contains(ip(1)),
                penalty == super::Penalty::DisconnectAndDiscourage,
                "{violation:?}"
            );
        }
        let mut discouraged = super::Discouraged::new();
        discouraged.punish(ip(1), None);
        assert!(!discouraged.contains(ip(1)));
    }

    #[test]
    fn a_subnet_or_all_addresses_leave_the_set() {
        let subnet = |text| crate::ban::BanTarget::parse(text).unwrap().subnet();
        let mut discouraged = super::Discouraged::new();
        for index in [0, 1, 256] {
            discouraged.discourage(ip(index));
        }
        assert!(!discouraged.remove_within(subnet("198.51.102.0/24")));
        assert_eq!(discouraged.len(), 3);
        assert!(discouraged.remove_within(subnet("198.51.100.0/24")));
        assert!(!discouraged.contains(ip(0)));
        assert!(!discouraged.contains(ip(1)));
        assert!(discouraged.contains(ip(256)));
        assert_eq!(discouraged.len(), 1);
        discouraged.clear();
        assert!(discouraged.is_empty());
        discouraged.discourage(ip(0));
        assert!(discouraged.contains(ip(0)));
    }

    #[test]
    fn a_full_set_drops_the_oldest_address() {
        let mut discouraged = super::Discouraged::new();
        let max = u32::try_from(super::DISCOURAGED_MAX).unwrap();
        for index in 0..max {
            discouraged.discourage(ip(index));
        }
        assert_eq!(discouraged.order.len(), super::DISCOURAGED_MAX);
        assert!(discouraged.contains(ip(0)));
        discouraged.discourage(ip(0));
        assert_eq!(
            discouraged.order.front().copied(),
            Some(crate::net::NetAddr::from_ip(ip(0)))
        );
        discouraged.discourage(ip(max));
        assert_eq!(discouraged.order.len(), super::DISCOURAGED_MAX);
        assert!(!discouraged.contains(ip(0)));
        assert!(discouraged.contains(ip(1)));
        assert!(discouraged.contains(ip(max)));
    }

    #[test]
    fn a_mapped_address_is_its_ipv4_address() {
        let mut discouraged = super::Discouraged::new();
        let std::net::IpAddr::V4(v4) = ip(7) else {
            unreachable!()
        };
        let mapped = std::net::IpAddr::V6(v4.to_ipv6_mapped());
        discouraged.discourage(mapped);
        assert!(discouraged.contains(ip(7)));
        discouraged.discourage(ip(7));
        assert_eq!(discouraged.order.len(), 1);
    }

    #[test]
    fn a_fault_of_this_host_or_a_timeout_is_no_violation() {
        assert_eq!(
            super::Violation::of_run(&crate::net::RunError::SendTimeout),
            None
        );
        for error in [
            crate::net_processing::PeerError::Extend(crate::chain::ExtendError::TimeTooNew),
            crate::net_processing::PeerError::Extend(crate::chain::ExtendError::NotOnTip),
            crate::net_processing::PeerError::HeadersSync(
                crate::headerssync::HeadersSyncError::WorkTooLow,
            ),
            crate::net_processing::PeerError::TooManyPendingBlockReplies,
            crate::net_processing::PeerError::ChainSyncTimeout,
            crate::net_processing::PeerError::PingTimeout,
        ] {
            assert_eq!(
                super::Violation::of_run(&crate::net::RunError::NetProcessing(error)),
                None,
                "{error:?}"
            );
        }
        assert_eq!(
            super::Violation::of_handshake(&crate::net::HandshakeError::NetProcessing(
                crate::net_processing::HandshakeError::SelfConnection
            )),
            None
        );
        assert_eq!(
            super::Violation::of_handshake(&crate::net::HandshakeError::Transport(
                crate::transport::Error::BadChecksum
            )),
            None
        );
    }

    #[test]
    fn an_answer_off_the_last_header_is_no_violation_but_a_break_in_it_is() {
        for (error, violation) in [
            (
                crate::net_processing::PeerError::Extend(crate::chain::ExtendError::NotOnBranch),
                None,
            ),
            (
                crate::net_processing::PeerError::HeadersSync(
                    crate::headerssync::HeadersSyncError::NotOnLast,
                ),
                None,
            ),
            (
                crate::net_processing::PeerError::Extend(crate::chain::ExtendError::NotContinuous),
                Some(super::Violation::InvalidHeader),
            ),
        ] {
            assert_eq!(
                super::Violation::of_run(&crate::net::RunError::NetProcessing(error)),
                violation,
                "{error:?}"
            );
        }
    }

    #[test]
    fn each_violation_comes_from_its_error() {
        assert_eq!(
            super::Violation::of_addr(crate::addr_relay::AddrError::TooMany(1001)),
            Some(super::Violation::OversizedAddrMessage)
        );
        assert_eq!(
            super::Violation::of_handshake(&crate::net::HandshakeError::NetProcessing(
                crate::net_processing::HandshakeError::PreHandshakeMessage
            )),
            Some(super::Violation::PreHandshakeMessage)
        );
        for (error, violation) in [
            (
                crate::net_processing::PeerError::UnconnectedHeaders,
                super::Violation::UnconnectedHeaders,
            ),
            (
                crate::net_processing::PeerError::UnsolicitedBlockFlood,
                super::Violation::UnsolicitedBlockFlood,
            ),
            (
                crate::net_processing::PeerError::Headers(crate::protocol::HeadersError::TooMany(
                    2_001,
                )),
                super::Violation::OversizedHeadersMessage,
            ),
            (
                crate::net_processing::PeerError::Extend(crate::chain::ExtendError::ProofOfWork),
                super::Violation::InvalidHeader,
            ),
            (
                crate::net_processing::PeerError::HeadersSync(
                    crate::headerssync::HeadersSyncError::NotContinuous,
                ),
                super::Violation::InvalidHeader,
            ),
            (
                crate::net_processing::PeerError::BlockConnect(
                    crate::utxo::ConnectError::CoinbaseAmount,
                ),
                super::Violation::InvalidBlock,
            ),
            (
                crate::net_processing::PeerError::BlockMutation(
                    crate::block::MutationError::MerkleRoot,
                ),
                super::Violation::MutatedBlock,
            ),
            (
                crate::net_processing::PeerError::Inv(crate::protocol::InvError::TooMany(50_001)),
                super::Violation::OversizedInvMessage,
            ),
            (
                crate::net_processing::PeerError::GetBlockTxn(
                    crate::protocol::GetBlockTxnError::TooManyIndexes(
                        crate::p2p_bounds::COMPACT_BLOCK_TXN_MAX + 1,
                    ),
                ),
                super::Violation::OversizedCompactBlockMessage,
            ),
            (
                crate::net_processing::PeerError::GetBlockTxn(
                    crate::protocol::GetBlockTxnError::Empty,
                ),
                super::Violation::InvalidCompactBlock,
            ),
            (
                crate::net_processing::PeerError::GetBlockTxn(
                    crate::protocol::GetBlockTxnError::InvalidDiffIndex,
                ),
                super::Violation::InvalidCompactBlock,
            ),
            (
                crate::net_processing::PeerError::GetBlockTxn(
                    crate::protocol::GetBlockTxnError::Payload(
                        crate::serialize::Error::UnexpectedEnd,
                    ),
                ),
                super::Violation::InvalidCompactBlock,
            ),
            (
                crate::net_processing::PeerError::GetBlockTxn(
                    crate::protocol::GetBlockTxnError::TrailingBytes(1),
                ),
                super::Violation::InvalidCompactBlock,
            ),
            (
                crate::net_processing::PeerError::InvalidAncPkgInfo(
                    crate::serialize::Error::UnexpectedEnd,
                ),
                super::Violation::InvalidPackageRelay,
            ),
            (
                crate::net_processing::PeerError::BlockFilter(
                    crate::protocol::BlockFilterError::UnsupportedFilterType(1),
                ),
                super::Violation::InvalidBlockFilterRequest,
            ),
            (
                crate::net_processing::PeerError::BlockTimeout,
                super::Violation::BlockStall,
            ),
            (
                crate::net_processing::PeerError::BlockStallTimeout(
                    std::time::Duration::from_secs(2),
                ),
                super::Violation::BlockStall,
            ),
            (
                crate::net_processing::PeerError::HeadersTimeout,
                super::Violation::HeadersTimeout,
            ),
            (
                crate::net_processing::PeerError::HeadersSyncTimeout,
                super::Violation::HeadersSyncTimeout,
            ),
        ] {
            assert_eq!(
                super::Violation::of_run(&crate::net::RunError::NetProcessing(error)),
                Some(violation),
                "{error:?}"
            );
        }
        assert_eq!(
            super::Violation::of_run(&crate::net::RunError::Transport(
                crate::transport::Error::TooLarge(4_000_001)
            )),
            Some(super::Violation::OversizedMessage)
        );
        assert_eq!(
            super::Violation::of_handshake(&crate::net::HandshakeError::Transport(
                crate::transport::Error::PacketTooLarge {
                    length: 4_000_014,
                    max: 4_000_013,
                }
            )),
            Some(super::Violation::OversizedMessage)
        );
        assert_eq!(
            super::Violation::of_handshake(&crate::net::HandshakeError::NetProcessing(
                crate::net_processing::HandshakeError::TooManyMessages
            )),
            Some(super::Violation::PreHandshakeMessage)
        );
        assert_eq!(
            super::Violation::of_run(&crate::net::RunError::PartialFrameTimeout),
            Some(super::Violation::PartialFrameTimeout)
        );
        assert_eq!(
            super::Violation::of_handshake(&crate::net::HandshakeError::PartialFrameTimeout),
            Some(super::Violation::PartialFrameTimeout)
        );
    }

    #[test]
    fn discouraged_len_and_violation_display_are_distinct() {
        let mut discouraged = super::Discouraged::new();
        assert!(discouraged.is_empty());
        assert_eq!(discouraged.len(), 0);
        discouraged.discourage(ip(1));
        discouraged.discourage(ip(1));
        assert!(!discouraged.is_empty());
        assert_eq!(discouraged.len(), 1);
        discouraged.discourage(ip(2));
        assert_eq!(discouraged.len(), 2);

        let all = [
            super::Violation::UnconnectedHeaders,
            super::Violation::UnsolicitedBlockFlood,
            super::Violation::OversizedAddrMessage,
            super::Violation::InvalidHeader,
            super::Violation::InvalidBlock,
            super::Violation::MutatedBlock,
            super::Violation::PreHandshakeMessage,
            super::Violation::OversizedMessage,
            super::Violation::OversizedHeadersMessage,
            super::Violation::OversizedInvMessage,
            super::Violation::InvalidPackageRelay,
            super::Violation::InvalidBlockFilterRequest,
            super::Violation::BlockStall,
            super::Violation::HeadersTimeout,
            super::Violation::HeadersSyncTimeout,
            super::Violation::PartialFrameTimeout,
        ];
        let mut texts = std::collections::BTreeSet::new();
        for violation in all {
            let text = violation.to_string();
            assert!(!text.is_empty());
            assert!(texts.insert(text));
        }
    }
}
