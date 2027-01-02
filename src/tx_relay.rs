use crate::serialize::Encode;

type Hash = crate::mempool::Hash;

type PeerId = crate::p2p_bounds::PeerId;

type Instant = std::time::Instant;

const OUTBOUND_INV_INTERVAL_MEAN: std::time::Duration = std::time::Duration::from_secs(2);

const INBOUND_INV_INTERVAL_MEAN: std::time::Duration = std::time::Duration::from_secs(5);

const INV_COUNT_TARGET: usize = 70;

const TXID_REQUEST_DELAY: std::time::Duration = std::time::Duration::from_secs(2);

const NONPREFERRED_REQUEST_DELAY: std::time::Duration = std::time::Duration::from_secs(2);

const FEE_FILTER_INTERVAL_MEAN: std::time::Duration = std::time::Duration::from_mins(10);

const FEE_FILTER_SPACING: f64 = 1.1;

const FEE_FILTER_RATE_MAX: f64 = 1e7;

const ORPHAN_LIFETIME: std::time::Duration = std::time::Duration::from_mins(20);

const SERVE_RETRY: std::time::Duration = std::time::Duration::from_millis(50);

const UNBROADCAST_INTERVAL: std::time::Duration = std::time::Duration::from_mins(12);

const LAG_UNBROADCAST_COOLDOWN: std::time::Duration = std::time::Duration::from_secs(5);

const ORPHAN_LATENCY_INPUTS_DIVISOR: usize = 10;

const PACKAGE_1P1C_ATTEMPTS_MAX: usize = 8;

const TX_COMPLETED_MAX: usize = crate::p2p_bounds::TX_OFFERS_MAX;

const _: () = assert!(INV_COUNT_TARGET <= crate::p2p_bounds::TX_ANNOUNCE_COUNT_MAX);
const _: () = assert!(OUTBOUND_INV_INTERVAL_MEAN.as_secs() >= 1);
const _: () = assert!(OUTBOUND_INV_INTERVAL_MEAN.as_secs() < INBOUND_INV_INTERVAL_MEAN.as_secs());
const _: () = assert!(NONPREFERRED_REQUEST_DELAY.as_secs() >= 1);
const _: () = assert!(
    TXID_REQUEST_DELAY.as_secs() + NONPREFERRED_REQUEST_DELAY.as_secs()
        < crate::p2p_bounds::TX_REQUEST_TIMEOUT.as_secs()
);
const _: () = assert!(LAG_UNBROADCAST_COOLDOWN.as_secs() < UNBROADCAST_INTERVAL.as_secs());
const _: () = assert!(ORPHAN_LATENCY_INPUTS_DIVISOR >= 1);
const _: () = assert!(PACKAGE_1P1C_ATTEMPTS_MAX >= 1);
const _: () = assert!(TX_COMPLETED_MAX >= crate::p2p_bounds::TX_REQUESTS_IN_FLIGHT_MAX);
const _: () = assert!(TX_COMPLETED_MAX <= crate::p2p_bounds::TX_KNOWN_MAX);
const _: () =
    assert!(crate::policy::STANDARD_TX_WEIGHT_MAX < crate::mempool_accept::PACKAGE_WEIGHT_MAX);

#[cfg(test)]
pub(crate) const fn nonpreferred_request_delay() -> std::time::Duration {
    NONPREFERRED_REQUEST_DELAY
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Relay {
    Transactions,
    BlocksOnly,
}

impl Relay {
    pub(crate) const fn from_blocksonly(blocksonly: bool) -> Relay {
        if blocksonly {
            Relay::BlocksOnly
        } else {
            Relay::Transactions
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum IdKind {
    Txid,
    Wtxid,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum PeerDirection {
    Outbound,
    Inbound,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum InvSchedule {
    Outbound(Instant),
    Inbound,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum PeerProtocol {
    Txid,
    Wtxid,
    WtxidPackagesV1,
}

impl PeerProtocol {
    pub(crate) const fn id_kind(self) -> IdKind {
        match self {
            PeerProtocol::Txid => IdKind::Txid,
            PeerProtocol::Wtxid | PeerProtocol::WtxidPackagesV1 => IdKind::Wtxid,
        }
    }

    pub(crate) const fn supports_package_relay(self) -> bool {
        matches!(self, PeerProtocol::WtxidPackagesV1)
    }

    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            PeerProtocol::Txid => "txid",
            PeerProtocol::Wtxid => "wtxid",
            PeerProtocol::WtxidPackagesV1 => "wtxid-packages-v1",
        }
    }

    pub(crate) const fn from_negotiated(id_kind: IdKind, package_relay: bool) -> Self {
        match (id_kind, package_relay) {
            (IdKind::Txid, _) => PeerProtocol::Txid,
            (IdKind::Wtxid, false) => PeerProtocol::Wtxid,
            (IdKind::Wtxid, true) => PeerProtocol::WtxidPackagesV1,
        }
    }
}

fn fee_pays(fee_sats: i64, virtual_size: usize, sat_per_kvb: u64) -> bool {
    assert!(virtual_size > 0);
    let fee = u64::try_from(fee_sats).unwrap_or(0);
    fee >= crate::policy::fee_at_rate(sat_per_kvb, virtual_size)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct PackageParent {
    pub(crate) txid: Hash,
    pub(crate) wtxid: Hash,
    pub(crate) fee_sats: i64,
    pub(crate) virtual_size: usize,
}

impl PackageParent {
    fn pays(self, sat_per_kvb: u64) -> bool {
        fee_pays(self.fee_sats, self.virtual_size, sat_per_kvb)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Announcement {
    pub(crate) txid: Hash,
    pub(crate) wtxid: Hash,
    pub(crate) fee_sats: i64,
    pub(crate) virtual_size: usize,
    pub(crate) package_parent: Option<PackageParent>,
}

impl Announcement {
    pub(crate) fn of(entry: &crate::mempool::Entry) -> Announcement {
        Announcement {
            txid: entry.transaction.txid(),
            wtxid: entry.transaction.wtxid(),
            fee_sats: entry.fee.satoshis(),
            virtual_size: entry.virtual_size(),
            package_parent: None,
        }
    }

    pub(crate) fn with_package_parent(
        entry: &crate::mempool::Entry,
        package_parent: PackageParent,
    ) -> Announcement {
        assert_ne!(package_parent.txid, entry.transaction.txid());
        assert!(package_parent.virtual_size > 0);
        Announcement {
            txid: entry.transaction.txid(),
            wtxid: entry.transaction.wtxid(),
            fee_sats: entry.fee.satoshis(),
            virtual_size: entry.virtual_size(),
            package_parent: Some(package_parent),
        }
    }

    fn hash(self, id_kind: IdKind) -> crate::protocol::TxHash {
        match id_kind {
            IdKind::Txid => crate::protocol::TxHash::Txid(self.txid),
            IdKind::Wtxid => crate::protocol::TxHash::Wtxid(self.wtxid),
        }
    }

    fn pays(self, sat_per_kvb: u64) -> bool {
        fee_pays(self.fee_sats, self.virtual_size, sat_per_kvb)
    }

    fn package_pays(self, parent: PackageParent, sat_per_kvb: u64) -> bool {
        fee_pays(
            parent.fee_sats.saturating_add(self.fee_sats),
            parent.virtual_size.saturating_add(self.virtual_size),
            sat_per_kvb,
        )
    }
}

pub(crate) struct Received {
    pub(crate) from: PeerId,
    pub(crate) transaction: crate::transaction::Transaction,
    txid: Hash,
    wtxid: Hash,
    _permit: Option<crate::net::ReceivePermit>,
}

impl Received {
    fn new(
        from: PeerId,
        transaction: crate::transaction::Transaction,
        permit: Option<crate::net::ReceivePermit>,
    ) -> Received {
        Received {
            from,
            txid: transaction.txid(),
            wtxid: transaction.wtxid(),
            transaction,
            _permit: permit,
        }
    }

    pub(crate) const fn wtxid(&self) -> Hash {
        self.wtxid
    }
}

pub(crate) enum Job {
    FindUnknown {
        peer: PeerId,
        hashes: Vec<crate::protocol::TxHash>,
    },
    Accept(Box<Received>),
    AcceptPackage {
        parent: Box<Received>,
        child: Box<Received>,
        attempts_remaining: usize,
    },
    AnnounceUnbroadcast,
}

impl Job {
    pub(crate) async fn run(
        self,
        chain: crate::chain_owner::ChainHandle,
        clock: u64,
    ) -> Result<JobDone, crate::chain_owner::ChainCallError> {
        Ok(match self {
            Job::FindUnknown { peer, hashes } => {
                let unknown = chain.unknown_transactions(hashes.clone()).await?;
                JobDone::FoundUnknown {
                    peer,
                    hashes,
                    unknown,
                }
            }
            Job::Accept(received) => {
                let transaction = received.transaction.clone();
                let result = chain.accept_transaction(transaction, clock).await?;
                JobDone::Accepted(received, result)
            }
            Job::AcceptPackage {
                parent,
                child,
                attempts_remaining,
            } => {
                let transactions = vec![parent.transaction.clone(), child.transaction.clone()];
                let result = chain.submit_package(transactions, 0, false, clock).await?;
                JobDone::PackageAccepted {
                    parent,
                    child,
                    attempts_remaining,
                    result,
                }
            }
            Job::AnnounceUnbroadcast => {
                JobDone::FoundUnbroadcast(chain.unbroadcast_transactions().await?)
            }
        })
    }
}

pub(crate) struct ServeJob {
    pub(crate) peer: PeerId,
    pub(crate) entries: Vec<crate::protocol::TxEntry>,
    pub(crate) hidden: Vec<crate::protocol::TxEntry>,
}

impl ServeJob {
    pub(crate) async fn run(
        self,
        chain: crate::chain_owner::ChainHandle,
    ) -> Result<ServeDone, crate::chain_owner::ChainCallError> {
        assert!(!self.entries.is_empty() || !self.hidden.is_empty());
        assert!(self.entries.len() + self.hidden.len() <= crate::p2p_bounds::TX_SERVE_BATCH_MAX);
        let mut transactions = chain.serve_transactions(self.entries).await?;
        transactions.extend(self.hidden.into_iter().map(|entry| (entry, None)));
        Ok(ServeDone {
            peer: self.peer,
            transactions,
        })
    }
}

pub(crate) struct ServeDone {
    pub(crate) peer: PeerId,
    pub(crate) transactions: crate::mempool_desk::Served,
}

impl ServeDone {
    pub(crate) fn into_outbounds(self) -> Vec<(PeerId, Outbound)> {
        assert!(!self.transactions.is_empty());
        assert!(self.transactions.len() <= crate::p2p_bounds::TX_SERVE_BATCH_MAX);
        let mut missing = Vec::new();
        let mut outbounds = Vec::with_capacity(self.transactions.len() + 1);
        for (entry, transaction) in self.transactions {
            match transaction {
                Some(bytes) => outbounds.push((self.peer, Outbound::Tx(bytes))),
                None => missing.push(entry),
            }
        }
        if !missing.is_empty() {
            outbounds.push((
                self.peer,
                Outbound::NotFound(crate::protocol::TxEntries::new(missing)),
            ));
        }
        outbounds
    }
}

pub(crate) type AcceptResult = Result<(), crate::mempool_accept::Error>;

pub(crate) type PackageAcceptResult =
    Result<crate::mempool_accept::PackageResult, crate::mempool_accept::Fault>;

pub(crate) enum JobDone {
    FoundUnknown {
        peer: PeerId,
        hashes: Vec<crate::protocol::TxHash>,
        unknown: Vec<crate::protocol::TxHash>,
    },
    Accepted(Box<Received>, AcceptResult),
    PackageAccepted {
        parent: Box<Received>,
        child: Box<Received>,
        attempts_remaining: usize,
        result: PackageAcceptResult,
    },
    FoundUnbroadcast(Vec<Announcement>),
}

impl JobDone {
    pub(crate) fn accepted_peers(&self) -> [Option<PeerId>; 2] {
        match self {
            Self::Accepted(received, Ok(())) => [Some(received.from), None],
            Self::PackageAccepted {
                parent,
                child,
                result: Ok(package),
                ..
            } => {
                let accepted = package.accepted_txids();
                assert_ne!(parent.txid, child.txid);
                assert!(accepted.len() <= 2);
                let first = accepted.contains(&parent.txid).then_some(parent.from);
                let second = accepted.contains(&child.txid).then_some(child.from);
                [first, second.filter(|&peer| Some(peer) != first)]
            }
            Self::Accepted(_, Err(_))
            | Self::PackageAccepted { result: Err(_), .. }
            | Self::FoundUnknown { .. }
            | Self::FoundUnbroadcast(_) => [None, None],
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Outbound {
    Inv(crate::protocol::TxEntries),
    GetData(crate::protocol::TxEntries),
    Tx(Vec<u8>),
    NotFound(crate::protocol::TxEntries),
    FeeFilter(u64),
    AncPkgInfo(crate::protocol::AncPkgInfo),
}

impl Outbound {
    pub(crate) fn budgeted_bytes(&self) -> Option<std::num::NonZeroUsize> {
        let bytes = match self {
            Outbound::Inv(entries) | Outbound::NotFound(entries) => entries.encoded_size(),
            Outbound::Tx(bytes) => bytes.len(),
            Outbound::GetData(_) | Outbound::FeeFilter(_) | Outbound::AncPkgInfo(_) => return None,
        };
        std::num::NonZeroUsize::new(bytes)
    }

    pub(crate) fn payload(&self) -> (crate::protocol::MessageType, Vec<u8>) {
        let mut payload = Vec::new();
        let msg_type = match self {
            Outbound::Inv(entries) => {
                entries.encode(&mut payload);
                crate::protocol::INV
            }
            Outbound::GetData(entries) => {
                entries.encode(&mut payload);
                crate::protocol::GETDATA
            }
            Outbound::NotFound(entries) => {
                entries.encode(&mut payload);
                crate::protocol::NOTFOUND
            }
            Outbound::Tx(bytes) => {
                payload.extend_from_slice(bytes);
                crate::protocol::TX
            }
            Outbound::FeeFilter(sat_per_kvb) => {
                sat_per_kvb.encode(&mut payload);
                crate::protocol::FEEFILTER
            }
            Outbound::AncPkgInfo(info) => {
                info.encode(&mut payload);
                crate::protocol::ANCPKGINFO
            }
        };
        (msg_type, payload)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum OrphanVerbosity {
    Txids,
    Metadata,
    MetadataAndHex,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct OrphanInfo {
    pub(crate) txid: Hash,
    pub(crate) wtxid: Hash,
    pub(crate) bytes: usize,
    pub(crate) vsize: usize,
    pub(crate) weight: usize,
    pub(crate) entry_unix: u64,
    pub(crate) expiration_unix: u64,
    pub(crate) from: Vec<PeerId>,
    pub(crate) raw: Option<Vec<u8>>,
}

struct PendingPackage {
    parent: Box<Received>,
    child: Box<Received>,
    attempts_remaining: usize,
}

fn orphan_latency_score(transaction: &crate::transaction::Transaction) -> usize {
    let score = 1_usize.saturating_add(transaction.inputs().len() / ORPHAN_LATENCY_INPUTS_DIVISOR);
    assert!(score >= 1);
    score
}

fn unique_parent_txids(transaction: &crate::transaction::Transaction) -> Vec<Hash> {
    let mut parents: Vec<Hash> = transaction
        .inputs()
        .iter()
        .map(|input| input.previous_output.txid)
        .collect();
    parents.sort_unstable();
    parents.dedup();
    parents
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct OrphanId(u64);

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct PeerOrphanUsage {
    weight: usize,
    latency_score: usize,
}

struct Orphan {
    received: Received,
    weight: usize,
    latency_score: usize,
    added: Instant,
    expires: Instant,
    announcers: std::collections::BTreeSet<PeerId>,
}

#[derive(Default)]
struct Orphanage {
    next_id: u64,
    by_id: std::collections::BTreeMap<OrphanId, Orphan>,
    by_wtxid: std::collections::BTreeMap<Hash, OrphanId>,
    by_txid: std::collections::BTreeMap<Hash, std::collections::BTreeSet<OrphanId>>,
    by_parent_txid: std::collections::BTreeMap<Hash, std::collections::BTreeSet<OrphanId>>,
    peer_usage: std::collections::BTreeMap<PeerId, PeerOrphanUsage>,
    total_latency_score: usize,
}

impl Orphanage {
    #[cfg_attr(false, mutants::skip)]
    fn assert_invariants(&self) {
        assert!(self.total_latency_score <= crate::p2p_bounds::ORPHAN_LATENCY_SCORE_MAX);
        assert!(self.by_id.len() <= crate::p2p_bounds::ORPHAN_LATENCY_SCORE_MAX);
        assert_eq!(self.by_id.len(), self.by_wtxid.len());
        assert!(self.by_txid.len() <= self.by_id.len());
        if self.by_id.is_empty() {
            assert!(self.by_txid.is_empty());
            assert!(self.by_parent_txid.is_empty());
            assert!(self.peer_usage.is_empty());
            assert_eq!(self.total_latency_score, 0);
        } else {
            let (&last_id, _) = self
                .by_id
                .last_key_value()
                .expect("non-empty orphanage has last id");
            assert!(last_id.0 < self.next_id);
        }
        let mut total_score = 0_usize;
        for usage in self.peer_usage.values() {
            assert!(usage.weight <= crate::p2p_bounds::ORPHAN_RESERVED_WEIGHT_PER_PEER);
            assert!(usage.latency_score >= 1);
            total_score = total_score.saturating_add(usage.latency_score);
        }
        assert_eq!(self.total_latency_score, total_score);
        #[cfg(debug_assertions)]
        {
            let mut expected_parent_edges = 0_usize;
            for (&id, orphan) in &self.by_id {
                debug_assert!(!orphan.announcers.is_empty());
                debug_assert!(orphan.announcers.contains(&orphan.received.from));
                debug_assert_eq!(self.by_wtxid.get(&orphan.received.wtxid), Some(&id));
                debug_assert!(
                    self.by_txid
                        .get(&orphan.received.txid)
                        .is_some_and(|ids| ids.contains(&id))
                );
                let unique_parents = unique_parent_txids(&orphan.received.transaction);
                expected_parent_edges = expected_parent_edges.saturating_add(unique_parents.len());
                for parent_txid in unique_parents {
                    debug_assert!(
                        self.by_parent_txid
                            .get(&parent_txid)
                            .is_some_and(|ids| ids.contains(&id))
                    );
                }
            }
            debug_assert!(self.by_txid.values().all(|ids| !ids.is_empty()));
            debug_assert_eq!(
                self.by_txid
                    .values()
                    .map(std::collections::BTreeSet::len)
                    .sum::<usize>(),
                self.by_id.len()
            );
            debug_assert!(self.by_parent_txid.values().all(|ids| !ids.is_empty()));
            debug_assert_eq!(
                self.by_parent_txid
                    .values()
                    .map(std::collections::BTreeSet::len)
                    .sum::<usize>(),
                expected_parent_edges
            );
        }
    }

    fn insert_orphan(&mut self, orphan: Orphan) -> OrphanId {
        assert!(orphan.weight > 0);
        assert!(orphan.weight <= crate::policy::STANDARD_TX_WEIGHT_MAX);
        assert!(orphan.latency_score >= 1);
        assert!(!orphan.announcers.is_empty());
        assert!(orphan.announcers.contains(&orphan.received.from));
        let id = OrphanId(self.next_id);
        self.next_id = self.next_id.checked_add(1).expect("orphan id overflow");
        let wtxid = orphan.received.wtxid;
        let txid = orphan.received.txid;
        let previous_wtxid = self.by_wtxid.insert(wtxid, id);
        assert!(previous_wtxid.is_none());
        let inserted_txid = self.by_txid.entry(txid).or_default().insert(id);
        assert!(inserted_txid);
        for parent_txid in unique_parent_txids(&orphan.received.transaction) {
            let inserted_parent = self
                .by_parent_txid
                .entry(parent_txid)
                .or_default()
                .insert(id);
            assert!(inserted_parent);
        }
        let previous = self.by_id.insert(id, orphan);
        assert!(previous.is_none());
        id
    }

    fn remove_orphan_by_id(&mut self, id: OrphanId) -> Orphan {
        let orphan = self.by_id.remove(&id).expect("orphan id must exist");
        let removed_wtxid = self.by_wtxid.remove(&orphan.received.wtxid);
        assert_eq!(removed_wtxid, Some(id));
        let txid_ids = self
            .by_txid
            .get_mut(&orphan.received.txid)
            .expect("orphan txid must be indexed");
        assert!(txid_ids.remove(&id));
        if txid_ids.is_empty() {
            self.by_txid.remove(&orphan.received.txid);
        }
        for parent_txid in unique_parent_txids(&orphan.received.transaction) {
            let children = self
                .by_parent_txid
                .get_mut(&parent_txid)
                .expect("orphan parent txid must be indexed");
            assert!(children.remove(&id));
            if children.is_empty() {
                self.by_parent_txid.remove(&parent_txid);
            }
        }
        orphan
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        self.by_id.len()
    }

    #[cfg(test)]
    fn is_empty(&self) -> bool {
        self.by_id.is_empty()
    }

    #[cfg(test)]
    fn clear(&mut self) {
        self.by_id.clear();
        self.by_wtxid.clear();
        self.by_txid.clear();
        self.by_parent_txid.clear();
        self.peer_usage.clear();
        self.total_latency_score = 0;
    }

    fn earliest_expiry(&self) -> Option<Instant> {
        self.by_id
            .first_key_value()
            .map(|(_, orphan)| orphan.expires)
    }

    fn contains(&self, hash: crate::protocol::TxHash) -> bool {
        match hash {
            crate::protocol::TxHash::Txid(txid) => self.by_txid.contains_key(&txid),
            crate::protocol::TxHash::Wtxid(wtxid) => self.by_wtxid.contains_key(&wtxid),
        }
    }

    fn missing_parent_txids(&self, wtxid: Hash) -> Option<std::collections::BTreeSet<Hash>> {
        let id = self.by_wtxid.get(&wtxid)?;
        let orphan = self.by_id.get(id).expect("indexed wtxid must exist");
        assert_eq!(orphan.received.wtxid, wtxid);
        Some(
            orphan
                .received
                .transaction
                .inputs()
                .iter()
                .map(|input| input.previous_output.txid)
                .collect(),
        )
    }

    fn needs_parent(&self, hash: crate::protocol::TxHash) -> bool {
        let crate::protocol::TxHash::Txid(txid) = hash else {
            return false;
        };
        self.by_parent_txid.contains_key(&txid)
    }

    fn peer_weight(&self, peer: PeerId) -> usize {
        self.peer_usage.get(&peer).map_or(0, |usage| usage.weight)
    }

    fn charge_peer(&mut self, peer: PeerId, weight: usize, latency_score: usize) {
        assert!(weight > 0);
        assert!(latency_score >= 1);
        let usage = self.peer_usage.entry(peer).or_default();
        usage.weight = usage.weight.saturating_add(weight);
        usage.latency_score = usage.latency_score.saturating_add(latency_score);
        self.total_latency_score = self.total_latency_score.saturating_add(latency_score);
    }

    fn release_peer(&mut self, peer: PeerId, weight: usize, latency_score: usize) {
        assert!(weight > 0);
        assert!(latency_score >= 1);
        let usage = self
            .peer_usage
            .get_mut(&peer)
            .expect("announcer must have peer orphan usage");
        assert!(usage.weight >= weight);
        assert!(usage.latency_score >= latency_score);
        assert!(self.total_latency_score >= latency_score);
        usage.weight -= weight;
        usage.latency_score -= latency_score;
        self.total_latency_score -= latency_score;
        if usage.latency_score == 0 {
            assert_eq!(usage.weight, 0);
            self.peer_usage.remove(&peer);
        }
    }

    fn evict_oldest_of_peer(&mut self, peer: PeerId) -> bool {
        let Some(&id) = self
            .by_id
            .iter()
            .find_map(|(id, orphan)| orphan.announcers.contains(&peer).then_some(id))
        else {
            return false;
        };
        let (weight, latency_score, is_empty) = {
            let orphan = self.by_id.get_mut(&id).expect("orphan id must exist");
            let removed = orphan.announcers.remove(&peer);
            assert!(removed);
            let is_empty = orphan.announcers.is_empty();
            if !is_empty && orphan.received.from == peer {
                orphan.received.from = *orphan
                    .announcers
                    .first()
                    .expect("non-empty announcers has first peer");
            }
            (orphan.weight, orphan.latency_score, is_empty)
        };
        self.release_peer(peer, weight, latency_score);
        if is_empty {
            self.remove_orphan_by_id(id);
        }
        true
    }

    fn highest_usage_peer(&self) -> Option<PeerId> {
        self.peer_usage
            .iter()
            .max_by_key(|&(&peer, usage)| (usage.latency_score, usage.weight, peer))
            .map(|(&peer, _)| peer)
    }

    fn add(&mut self, received: Received, now: Instant) -> bool {
        let weight = received.transaction.weight();
        if weight == 0 || weight > crate::policy::STANDARD_TX_WEIGHT_MAX {
            return false;
        }
        let latency_score = orphan_latency_score(&received.transaction);
        if latency_score > crate::p2p_bounds::ORPHAN_LATENCY_SCORE_MAX {
            return false;
        }
        let from = received.from;
        let wtxid = received.wtxid;
        let id = if let Some(&id) = self.by_wtxid.get(&wtxid) {
            let existing = self.by_id.get_mut(&id).expect("indexed wtxid must exist");
            if !existing.announcers.insert(from) {
                return false;
            }
            let existing_weight = existing.weight;
            let existing_score = existing.latency_score;
            self.charge_peer(from, existing_weight, existing_score);
            id
        } else {
            let mut announcers = std::collections::BTreeSet::new();
            announcers.insert(from);
            let id = self.insert_orphan(Orphan {
                received: Received {
                    _permit: None,
                    ..received
                },
                weight,
                latency_score,
                added: now,
                expires: now + ORPHAN_LIFETIME,
                announcers,
            });
            self.charge_peer(from, weight, latency_score);
            id
        };

        for _ in 0..=crate::p2p_bounds::ORPHAN_LATENCY_SCORE_MAX {
            if self.peer_weight(from) <= crate::p2p_bounds::ORPHAN_RESERVED_WEIGHT_PER_PEER {
                break;
            }
            assert!(self.evict_oldest_of_peer(from));
        }
        for _ in 0..=crate::p2p_bounds::ORPHAN_LATENCY_SCORE_MAX {
            if self.total_latency_score <= crate::p2p_bounds::ORPHAN_LATENCY_SCORE_MAX {
                break;
            }
            let Some(victim) = self.highest_usage_peer() else {
                break;
            };
            assert!(self.evict_oldest_of_peer(victim));
        }
        self.assert_invariants();
        self.by_id
            .get(&id)
            .is_some_and(|orphan| orphan.announcers.contains(&from))
    }

    fn remove_peer(&mut self, peer: PeerId) {
        let mut to_remove = Vec::new();
        let mut released = Vec::new();
        for (&id, orphan) in &mut self.by_id {
            if orphan.announcers.remove(&peer) {
                released.push((orphan.weight, orphan.latency_score));
                if orphan.announcers.is_empty() {
                    to_remove.push(id);
                } else if orphan.received.from == peer {
                    orphan.received.from = *orphan
                        .announcers
                        .first()
                        .expect("non-empty announcers has first peer");
                }
            }
        }
        for id in to_remove {
            self.remove_orphan_by_id(id);
        }
        for (weight, latency_score) in released {
            self.release_peer(peer, weight, latency_score);
        }
        assert!(!self.peer_usage.contains_key(&peer));
        self.assert_invariants();
    }

    fn take_by_ids(&mut self, ids: Vec<OrphanId>) -> Vec<Orphan> {
        let mut taken = Vec::with_capacity(ids.len());
        for id in ids {
            let orphan = self.remove_orphan_by_id(id);
            for &peer in &orphan.announcers {
                self.release_peer(peer, orphan.weight, orphan.latency_score);
            }
            taken.push(orphan);
        }
        self.assert_invariants();
        taken
    }

    fn take_if(&mut self, mut is_taken: impl FnMut(&Orphan) -> bool) -> Vec<Orphan> {
        let ids: Vec<OrphanId> = self
            .by_id
            .iter()
            .filter_map(|(&id, orphan)| is_taken(orphan).then_some(id))
            .collect();
        self.take_by_ids(ids)
    }

    fn take_children(&mut self, parent: Hash) -> Vec<Orphan> {
        let Some(ids) = self
            .by_parent_txid
            .get(&parent)
            .map(|ids| ids.iter().copied().collect::<Vec<OrphanId>>())
        else {
            return Vec::new();
        };
        let taken = self.take_by_ids(ids);
        assert!(!self.by_parent_txid.contains_key(&parent));
        taken
    }

    fn take_1p1c_child(
        &mut self,
        parent: Hash,
        parent_weight: usize,
        preferred_peer: PeerId,
    ) -> Option<Orphan> {
        assert!(parent_weight > 0);
        let ids = self.by_parent_txid.get(&parent)?;
        let mut chosen = None;
        let mut fallback = None;
        for &id in ids {
            let orphan = self
                .by_id
                .get(&id)
                .expect("indexed parent child must exist");
            if parent_weight.saturating_add(orphan.weight)
                > crate::mempool_accept::PACKAGE_WEIGHT_MAX
            {
                continue;
            }
            if orphan.announcers.contains(&preferred_peer) {
                chosen = Some(id);
                break;
            }
            if fallback.is_none() {
                fallback = Some(id);
            }
        }
        let orphan = self.remove_orphan_by_id(chosen.or(fallback)?);
        assert!(
            parent_weight.saturating_add(orphan.weight)
                <= crate::mempool_accept::PACKAGE_WEIGHT_MAX
        );
        for &peer in &orphan.announcers {
            self.release_peer(peer, orphan.weight, orphan.latency_score);
        }
        self.assert_invariants();
        Some(orphan)
    }

    fn infos(&self, now_secs: u64, now: Instant, verbosity: OrphanVerbosity) -> Vec<OrphanInfo> {
        self.assert_invariants();
        let include_raw = verbosity == OrphanVerbosity::MetadataAndHex;
        self.by_id
            .values()
            .map(|orphan| {
                let bytes = orphan.received.transaction.size_with_witness();
                let raw = include_raw.then(|| {
                    let mut encoded = Vec::with_capacity(bytes);
                    orphan.received.transaction.encode(&mut encoded);
                    assert_eq!(encoded.len(), bytes);
                    encoded
                });
                let age = now.saturating_duration_since(orphan.added).as_secs();
                let entry_unix = now_secs.saturating_sub(age);
                let expiration_unix = entry_unix.saturating_add(ORPHAN_LIFETIME.as_secs());
                let vsize = orphan
                    .weight
                    .div_ceil(crate::transaction::WITNESS_SCALE_FACTOR);
                OrphanInfo {
                    txid: orphan.received.txid,
                    wtxid: orphan.received.wtxid,
                    bytes,
                    vsize,
                    weight: orphan.weight,
                    entry_unix,
                    expiration_unix,
                    from: orphan.announcers.iter().copied().collect(),
                    raw,
                }
            })
            .collect()
    }
}

#[derive(Default)]
struct Offers {
    by_time: std::collections::BTreeMap<(Instant, u64), crate::protocol::TxHash>,
    keys: std::collections::HashMap<crate::protocol::TxHash, (Instant, u64)>,
    next_sequence: u64,
}

impl Offers {
    fn insert(&mut self, hash: crate::protocol::TxHash, ready_at: Instant) -> bool {
        if self.keys.len() >= crate::p2p_bounds::TX_OFFERS_MAX || self.keys.contains_key(&hash) {
            return false;
        }
        let key = (ready_at, self.next_sequence);
        self.next_sequence += 1;
        self.keys.insert(hash, key);
        self.by_time.insert(key, hash);
        assert_eq!(self.keys.len(), self.by_time.len());
        true
    }

    fn remove(&mut self, hash: crate::protocol::TxHash) {
        if let Some(key) = self.keys.remove(&hash) {
            assert_eq!(self.by_time.remove(&key), Some(hash));
        }
    }

    fn make_ready(&mut self, hash: crate::protocol::TxHash, now: Instant) {
        if self
            .keys
            .get(&hash)
            .is_some_and(|&(ready_at, _)| ready_at > now)
        {
            self.remove(hash);
            self.insert(hash, now);
        }
    }

    fn pop_ready(&mut self, now: Instant) -> Option<crate::protocol::TxHash> {
        let (&(ready_at, _), &hash) = self.by_time.first_key_value()?;
        if ready_at > now {
            return None;
        }
        self.remove(hash);
        Some(hash)
    }

    fn next_ready(&self) -> Option<Instant> {
        self.by_time
            .first_key_value()
            .map(|(&(ready_at, _), _)| ready_at)
    }

    fn len(&self) -> usize {
        assert_eq!(self.keys.len(), self.by_time.len());
        self.keys.len()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum CompletionOutcome {
    Final,
    FeeRejected,
}

#[derive(Default)]
struct CompletedRequests {
    by_sequence: std::collections::BTreeMap<u64, crate::protocol::TxHash>,
    entries: std::collections::HashMap<crate::protocol::TxHash, (u64, CompletionOutcome)>,
    next_sequence: u64,
}

impl CompletedRequests {
    fn contains(&self, hash: &crate::protocol::TxHash) -> bool {
        self.entries.contains_key(hash)
    }

    fn is_fee_rejected(&self, hash: &crate::protocol::TxHash) -> bool {
        matches!(
            self.entries.get(hash),
            Some((_, CompletionOutcome::FeeRejected))
        )
    }

    fn insert_final(&mut self, hash: crate::protocol::TxHash) {
        if let Some((_, outcome)) = self.entries.get_mut(&hash) {
            *outcome = CompletionOutcome::Final;
            assert_eq!(self.entries.len(), self.by_sequence.len());
            return;
        }
        let sequence = self.next_sequence;
        self.next_sequence += 1;
        assert!(
            self.entries
                .insert(hash, (sequence, CompletionOutcome::Final))
                .is_none()
        );
        assert!(self.by_sequence.insert(sequence, hash).is_none());
        if self.by_sequence.len() > TX_COMPLETED_MAX {
            let (&oldest_sequence, &oldest_hash) = self
                .by_sequence
                .first_key_value()
                .expect("non-empty completed requests has oldest entry");
            assert_eq!(self.by_sequence.remove(&oldest_sequence), Some(oldest_hash));
            assert!(self.entries.remove(&oldest_hash).is_some());
        }
        assert_eq!(self.entries.len(), self.by_sequence.len());
        assert!(self.entries.len() <= TX_COMPLETED_MAX);
    }

    fn mark_fee_rejected(&mut self, hash: crate::protocol::TxHash) {
        if let Some((_, outcome)) = self.entries.get_mut(&hash) {
            *outcome = CompletionOutcome::FeeRejected;
        }
    }

    fn take_fee_rejected(&mut self, hash: crate::protocol::TxHash) -> bool {
        let Some(&(sequence, CompletionOutcome::FeeRejected)) = self.entries.get(&hash) else {
            return false;
        };
        assert_eq!(
            self.entries.remove(&hash),
            Some((sequence, CompletionOutcome::FeeRejected))
        );
        assert_eq!(self.by_sequence.remove(&sequence), Some(hash));
        assert_eq!(self.entries.len(), self.by_sequence.len());
        true
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RequestedHashes {
    Txid,
    Wtxid,
    Both,
}

struct QueuedAccept {
    received: Box<Received>,
    requested: RequestedHashes,
}

impl QueuedAccept {
    fn requested_hashes(&self) -> [Option<crate::protocol::TxHash>; 2] {
        match self.requested {
            RequestedHashes::Txid => [
                Some(crate::protocol::TxHash::Txid(self.received.txid)),
                None,
            ],
            RequestedHashes::Wtxid => [
                Some(crate::protocol::TxHash::Wtxid(self.received.wtxid)),
                None,
            ],
            RequestedHashes::Both => [
                Some(crate::protocol::TxHash::Txid(self.received.txid)),
                Some(crate::protocol::TxHash::Wtxid(self.received.wtxid)),
            ],
        }
    }
}

struct Peer {
    protocol: PeerProtocol,
    inv_schedule: InvSchedule,
    offers: Offers,
    in_flight: std::collections::BTreeMap<crate::protocol::TxHash, Instant>,
    completed: CompletedRequests,
    next_overloaded_request: Option<Instant>,
    next_rejection_request: Option<Instant>,
    accept_queue: std::collections::VecDeque<QueuedAccept>,
    known: crate::rolling_set::RollingSet<
        crate::protocol::TxHash,
        { crate::p2p_bounds::TX_KNOWN_MAX },
    >,
    announce_queue: std::collections::VecDeque<Announcement>,
    package_info_requests: std::collections::VecDeque<(Hash, Instant)>,
    fee_filter: u64,
    fee_filter_sent: Option<u64>,
    next_fee_filter: Instant,
    serve_queue: std::collections::VecDeque<crate::protocol::TxEntry>,
    permissions: crate::net_permissions::NetPermissions,
}

pub(crate) fn decode_transaction(payload: &[u8]) -> Option<crate::transaction::Transaction> {
    let mut input = payload;
    crate::serialize::Decode::decode(&mut input).ok()
}

pub(crate) struct Conditions {
    pub(crate) now: Instant,
    pub(crate) is_initial_download: bool,
    pub(crate) min_sat_per_kvb: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct ActiveJobs {
    pub(crate) relay: bool,
    pub(crate) serve: bool,
}

impl ActiveJobs {
    #[cfg(test)]
    pub(crate) const NONE: Self = Self {
        relay: false,
        serve: false,
    };
}

pub(crate) struct TxRelay {
    peers: std::collections::BTreeMap<PeerId, Peer>,
    requested: std::collections::HashMap<crate::protocol::TxHash, Instant>,
    rejects: crate::rolling_set::RollingSet<
        crate::protocol::TxHash,
        { crate::p2p_bounds::TX_REJECTS_MAX },
    >,
    fee_rejects: crate::rolling_set::RollingSet<
        crate::protocol::TxHash,
        { crate::p2p_bounds::TX_REJECTS_MAX },
    >,
    orphanage: Orphanage,
    orphan_accept_queue: std::collections::VecDeque<Box<Received>>,
    accept_package_queue: std::collections::VecDeque<PendingPackage>,
    fee_filter_rates: Vec<u64>,
    next_inbound_inv: Instant,
    next_unbroadcast: Instant,
    last_unbroadcast: Option<Instant>,
    last_accepted: Option<PeerId>,
    last_served: Option<PeerId>,
    last_requested: Option<PeerId>,
}

fn delay(mean: std::time::Duration, random: u64) -> std::time::Duration {
    let fraction = (random >> 11) as f64 / (1_u64 << 53) as f64;
    mean.mul_f64(-(1.0 - fraction).ln())
}

fn after<T>(peers: &std::collections::BTreeMap<PeerId, T>, last: Option<PeerId>) -> Vec<PeerId> {
    let mut ids: Vec<PeerId> = peers.keys().copied().collect();
    let served_count = ids.partition_point(|&id| last.is_some_and(|last| id <= last));
    ids.rotate_left(served_count);
    ids
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RejectScope {
    WtxidOnly,
    TxidAndWtxid,
}

impl RejectScope {
    fn for_policy_reject(received: &Received, reject: crate::mempool_accept::Reject) -> Self {
        if received.transaction.has_witness() || received.wtxid != received.txid {
            return Self::WtxidOnly;
        }
        assert_eq!(received.wtxid, received.txid);
        if matches!(
            reject,
            crate::mempool_accept::Reject::PolicyScript(_)
                | crate::mempool_accept::Reject::ConsensusScript(_)
                | crate::mempool_accept::Reject::Rule(
                    crate::mempool_accept::Rule::NonStandardWitness
                )
        ) {
            Self::WtxidOnly
        } else {
            Self::TxidAndWtxid
        }
    }

    fn for_unconditional_reject(received: &Received) -> Self {
        if received.transaction.has_witness() || received.wtxid != received.txid {
            Self::WtxidOnly
        } else {
            assert_eq!(received.wtxid, received.txid);
            Self::TxidAndWtxid
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PackageTxDisposition {
    InMempool,
    MissingInputs,
    FeeOnly,
    Rejected(RejectScope),
}

fn classify_package_outcome(
    received: &Received,
    outcome: Option<&crate::mempool_accept::PackageTxOutcome>,
) -> PackageTxDisposition {
    use crate::mempool_accept::{PackageTxOutcome, PackageTxReject, Reject, Rule};
    match outcome {
        None => PackageTxDisposition::FeeOnly,
        Some(
            PackageTxOutcome::Accepted { .. }
            | PackageTxOutcome::AlreadyInMempool { .. }
            | PackageTxOutcome::AlreadyInMempoolOtherWitness { .. },
        ) => PackageTxDisposition::InMempool,
        Some(PackageTxOutcome::Rejected(PackageTxReject::Policy(Reject::Rule(
            Rule::MissingInputs,
        )))) => PackageTxDisposition::MissingInputs,
        Some(PackageTxOutcome::Rejected(PackageTxReject::Policy(reject)))
            if crate::mempool_accept::is_fee_reject(*reject) =>
        {
            PackageTxDisposition::FeeOnly
        }
        Some(PackageTxOutcome::Rejected(PackageTxReject::Policy(reject))) => {
            PackageTxDisposition::Rejected(RejectScope::for_policy_reject(received, *reject))
        }
        Some(PackageTxOutcome::Rejected(PackageTxReject::FeeTooHigh(_))) => {
            PackageTxDisposition::Rejected(RejectScope::for_unconditional_reject(received))
        }
    }
}

impl TxRelay {
    pub(crate) fn new(now: Instant) -> TxRelay {
        let rate_min = crate::policy::MIN_RELAY_FEE_SAT_PER_KVB;
        let fee_filter_rates: Vec<u64> = std::iter::successors(Some(rate_min as f64), |rate| {
            Some(rate * FEE_FILTER_SPACING)
        })
        .take_while(|&rate| rate <= FEE_FILTER_RATE_MAX)
        .map(|rate| rate as u64)
        .collect();
        assert!(!fee_filter_rates.is_empty());
        assert_eq!(fee_filter_rates[0], rate_min);
        TxRelay {
            peers: std::collections::BTreeMap::new(),
            requested: std::collections::HashMap::new(),
            rejects: crate::rolling_set::RollingSet::default(),
            fee_rejects: crate::rolling_set::RollingSet::default(),
            orphanage: Orphanage::default(),
            orphan_accept_queue: std::collections::VecDeque::new(),
            accept_package_queue: std::collections::VecDeque::new(),
            fee_filter_rates,
            next_inbound_inv: now,
            next_unbroadcast: now + UNBROADCAST_INTERVAL,
            last_unbroadcast: None,
            last_accepted: None,
            last_served: None,
            last_requested: None,
        }
    }

    pub(crate) fn schedule_unbroadcast(&mut self, now: Instant) {
        let earliest = self
            .last_unbroadcast
            .map_or(now, |last| now.max(last + LAG_UNBROADCAST_COOLDOWN));
        self.next_unbroadcast = self.next_unbroadcast.min(earliest);
    }

    #[cfg(any(test, fuzzing))]
    pub(crate) fn add_peer(
        &mut self,
        id: PeerId,
        protocol: PeerProtocol,
        direction: PeerDirection,
        now: Instant,
    ) {
        self.add_peer_with_permissions(
            id,
            protocol,
            direction,
            now,
            crate::net_permissions::NetPermissions::NONE,
        );
    }

    pub(crate) fn add_peer_with_permissions(
        &mut self,
        id: PeerId,
        protocol: PeerProtocol,
        direction: PeerDirection,
        now: Instant,
        permissions: crate::net_permissions::NetPermissions,
    ) {
        let inv_schedule = match direction {
            PeerDirection::Outbound => InvSchedule::Outbound(now),
            PeerDirection::Inbound => InvSchedule::Inbound,
        };
        let peer = Peer {
            protocol,
            inv_schedule,
            offers: Offers::default(),
            in_flight: std::collections::BTreeMap::new(),
            completed: CompletedRequests::default(),
            next_overloaded_request: None,
            next_rejection_request: None,
            accept_queue: std::collections::VecDeque::new(),
            known: crate::rolling_set::RollingSet::default(),
            announce_queue: std::collections::VecDeque::new(),
            package_info_requests: std::collections::VecDeque::new(),
            fee_filter: 0,
            fee_filter_sent: None,
            next_fee_filter: now,
            serve_queue: std::collections::VecDeque::new(),
            permissions,
        };
        assert!(self.peers.insert(id, peer).is_none());
        assert!(self.peers.len() <= crate::p2p_bounds::PEERS_COUNT_MAX);
    }

    pub(crate) fn remove_peer(&mut self, id: PeerId, now: Instant) {
        let Some(peer) = self.peers.remove(&id) else {
            return;
        };
        assert!(peer.in_flight.len() <= crate::p2p_bounds::TX_REQUESTS_IN_FLIGHT_MAX);
        assert!(
            peer.in_flight.len() + peer.accept_queue.len()
                <= crate::p2p_bounds::TX_ACCEPT_QUEUE_PER_PEER_MAX
        );
        for &hash in peer.in_flight.keys() {
            self.release(hash, now);
        }
        for queued in peer.accept_queue {
            for hash in queued.requested_hashes().into_iter().flatten() {
                assert!(
                    !self
                        .peers
                        .values()
                        .any(|other| other.in_flight.contains_key(&hash))
                );
                if self.requested.contains_key(&hash) {
                    self.release(hash, now);
                }
            }
        }
        self.orphanage.remove_peer(id);
    }

    pub(crate) fn orphan_infos(
        &mut self,
        now_secs: u64,
        now: Instant,
        verbosity: OrphanVerbosity,
    ) -> Vec<OrphanInfo> {
        self.expire(now);
        self.orphanage.infos(now_secs, now, verbosity)
    }

    #[cfg(test)]
    pub(crate) fn peer_orphan_weight(&self, peer: PeerId) -> usize {
        self.orphanage.peer_weight(peer)
    }

    #[cfg(test)]
    pub(crate) fn orphan_count(&self) -> usize {
        self.orphanage.len()
    }

    #[cfg(test)]
    pub(crate) fn insert_fee_reject_for_test(&mut self, hash: crate::protocol::TxHash) {
        self.fee_rejects.insert(hash);
    }

    #[cfg(test)]
    pub(crate) fn peer_offer_count(&self, peer: PeerId) -> usize {
        self.peers.get(&peer).map_or(0, |peer| peer.offers.len())
    }

    #[cfg(test)]
    pub(crate) fn peer_package_info_request_count(&self, peer: PeerId) -> usize {
        self.peers
            .get(&peer)
            .map_or(0, |peer| peer.package_info_requests.len())
    }

    #[cfg(test)]
    pub(crate) fn peer_has_in_flight(&self, peer: PeerId, hash: crate::protocol::TxHash) -> bool {
        self.peers
            .get(&peer)
            .is_some_and(|peer| peer.in_flight.contains_key(&hash))
    }

    #[cfg(test)]
    pub(crate) fn keep_orphan_for_test(
        &mut self,
        from: PeerId,
        transaction: crate::transaction::Transaction,
        now: Instant,
    ) {
        self.keep_orphan(Received::new(from, transaction, None), now);
    }

    fn release(&mut self, hash: crate::protocol::TxHash, now: Instant) {
        self.requested.remove(&hash);
        for peer in self.peers.values_mut() {
            peer.offers.make_ready(hash, now);
        }
    }

    pub(crate) fn has_peer(&self, id: PeerId) -> bool {
        self.peers.contains_key(&id)
    }

    pub(crate) fn peer_supports_package_relay(&self, id: PeerId) -> bool {
        self.peers
            .get(&id)
            .is_some_and(|peer| peer.protocol.supports_package_relay())
    }

    pub(crate) fn peer_fee_filter(&self, id: PeerId) -> Option<u64> {
        self.peers.get(&id).map(|peer| peer.fee_filter)
    }

    pub(crate) fn tip_changed(&mut self) {
        self.rejects.clear();
        self.fee_rejects.clear();
    }

    pub(crate) fn receive_inv(
        &mut self,
        from: PeerId,
        entries: &[crate::protocol::TxEntry],
        now: Instant,
    ) {
        assert!(entries.len() <= crate::p2p_bounds::INV_COUNT_MAX);
        let has_wtxid_peer = self
            .peers
            .values()
            .any(|peer| peer.protocol.id_kind() == IdKind::Wtxid);
        let Some(peer) = self.peers.get_mut(&from) else {
            return;
        };
        let is_inbound = peer.is_inbound();
        for entry in entries {
            let mut ready_at = match (peer.protocol.id_kind(), entry.hash()) {
                (IdKind::Wtxid, crate::protocol::TxHash::Wtxid(_)) => now,
                (IdKind::Txid, crate::protocol::TxHash::Txid(_)) if has_wtxid_peer => {
                    now + TXID_REQUEST_DELAY
                }
                (IdKind::Txid, crate::protocol::TxHash::Txid(_)) => now,
                _ => continue,
            };
            if is_inbound {
                ready_at += NONPREFERRED_REQUEST_DELAY;
            }
            assert!(ready_at >= now);
            if is_inbound {
                assert!(ready_at >= now + NONPREFERRED_REQUEST_DELAY);
            }
            peer.known.insert(entry.hash());
            if !self.rejects.contains(&entry.hash())
                && !self.fee_rejects.contains(&entry.hash())
                && !self.orphanage.contains(entry.hash())
            {
                peer.queue_offer(entry.hash(), ready_at);
            }
        }
    }

    pub(crate) fn receive_not_found(
        &mut self,
        from: PeerId,
        entries: &[crate::protocol::TxEntry],
        now: Instant,
    ) {
        assert!(entries.len() <= crate::p2p_bounds::INV_COUNT_MAX);
        if !self.peers.contains_key(&from) {
            return;
        }
        for entry in entries {
            let hash = entry.hash();
            let completed = self
                .peers
                .get_mut(&from)
                .is_some_and(|peer| peer.complete_in_flight(hash).is_some());
            if completed {
                self.release(hash, now);
                assert!(!self.requested.contains_key(&hash));
            }
        }
    }

    pub(crate) fn receive_ancpkginfo(
        &mut self,
        from: PeerId,
        info: crate::protocol::AncPkgInfo,
        now: Instant,
    ) {
        let Some(peer) = self.peers.get_mut(&from) else {
            return;
        };
        if !peer.protocol.supports_package_relay() {
            return;
        }
        assert_eq!(peer.protocol.id_kind(), IdKind::Wtxid);
        peer.expire_package_info_requests(now);
        let hash = crate::protocol::TxHash::Wtxid(info.wtxid);
        peer.known.insert(hash);
        if self.rejects.contains(&hash)
            || self.fee_rejects.contains(&hash)
            || peer.in_flight.contains_key(&hash)
            || peer.completed.contains(&hash)
            || peer.has_package_info_request(info.wtxid)
            || peer.package_info_requests.len() >= crate::p2p_bounds::PACKAGE_INFO_REQUESTS_MAX
        {
            return;
        }
        let ready_at = if peer.is_inbound() {
            now + NONPREFERRED_REQUEST_DELAY
        } else {
            now
        };
        assert!(ready_at >= now);
        if let Some(parents) = self.orphanage.missing_parent_txids(info.wtxid) {
            let mut queued_any = false;
            for parent_txid in parents {
                let parent_hash = crate::protocol::TxHash::Txid(parent_txid);
                if !self.rejects.contains(&parent_hash)
                    && peer.queue_parent_offer(parent_txid, ready_at)
                {
                    queued_any = true;
                }
            }
            if queued_any {
                peer.track_package_info_request(
                    info.wtxid,
                    now + crate::p2p_bounds::TX_REQUEST_TIMEOUT,
                );
            }
            return;
        }
        if peer.queue_offer(hash, ready_at) {
            peer.track_package_info_request(
                info.wtxid,
                now + crate::p2p_bounds::TX_REQUEST_TIMEOUT,
            );
        }
    }

    pub(crate) fn receive_get_data(
        &mut self,
        from: PeerId,
        entries: Vec<crate::protocol::TxEntry>,
    ) {
        if let Some(peer) = self.peers.get_mut(&from) {
            let room = crate::p2p_bounds::TX_SERVE_QUEUE_MAX - peer.serve_queue.len();
            peer.serve_queue.extend(entries.into_iter().take(room));
        }
    }

    pub(crate) fn receive_fee_filter(&mut self, from: PeerId, sat_per_kvb: u64) {
        if let Some(peer) = self.peers.get_mut(&from) {
            peer.fee_filter = sat_per_kvb;
        }
    }

    pub(crate) fn receive_transaction(
        &mut self,
        from: PeerId,
        transaction: crate::transaction::Transaction,
        permit: Option<crate::net::ReceivePermit>,
    ) -> Option<&Received> {
        let received = Received::new(from, transaction, permit);
        let txid_hash = crate::protocol::TxHash::Txid(received.txid);
        let wtxid_hash = crate::protocol::TxHash::Wtxid(received.wtxid);
        let peer = self.peers.get_mut(&from)?;
        let requested_txid = peer.complete_in_flight(txid_hash).is_some();
        let requested_wtxid = peer.complete_in_flight(wtxid_hash).is_some();
        peer.known.insert(txid_hash);
        peer.known.insert(wtxid_hash);
        let requested = match (requested_txid, requested_wtxid) {
            (true, true) => RequestedHashes::Both,
            (true, false) => RequestedHashes::Txid,
            (false, true) => RequestedHashes::Wtxid,
            (false, false) => return None,
        };
        peer.remove_package_info_request(received.wtxid);
        assert!(peer.accept_queue.len() < crate::p2p_bounds::TX_ACCEPT_QUEUE_PER_PEER_MAX);
        peer.accept_queue.push_back(QueuedAccept {
            received: Box::new(received),
            requested,
        });
        assert!(
            peer.in_flight.len() + peer.accept_queue.len()
                <= crate::p2p_bounds::TX_ACCEPT_QUEUE_PER_PEER_MAX
        );
        peer.accept_queue
            .back()
            .map(|queued| queued.received.as_ref())
    }

    pub(crate) fn announce(&mut self, announcement: Announcement) {
        self.forget(announcement.txid, announcement.wtxid);
        for peer in self.peers.values_mut() {
            if peer
                .known
                .contains(&announcement.hash(peer.protocol.id_kind()))
            {
                continue;
            }
            peer.announce_queue.push_back(announcement);
            if peer.announce_queue.len() > crate::p2p_bounds::TX_ANNOUNCE_QUEUE_MAX {
                peer.announce_queue.pop_front();
            }
        }
    }

    fn forget(&mut self, txid: Hash, wtxid: Hash) {
        assert!(self.peers.len() <= crate::p2p_bounds::PEERS_COUNT_MAX);
        self.forget_wtxid(wtxid);
        let hash = crate::protocol::TxHash::Txid(txid);
        self.requested.remove(&hash);
        for peer in self.peers.values_mut() {
            peer.offers.remove(hash);
            peer.remove_in_flight(hash);
        }
        assert!(!self.requested.contains_key(&hash));
        assert!(
            !self
                .requested
                .contains_key(&crate::protocol::TxHash::Wtxid(wtxid))
        );
    }

    fn forget_wtxid(&mut self, wtxid: Hash) {
        assert!(self.peers.len() <= crate::p2p_bounds::PEERS_COUNT_MAX);
        let hash = crate::protocol::TxHash::Wtxid(wtxid);
        self.requested.remove(&hash);
        for peer in self.peers.values_mut() {
            peer.offers.remove(hash);
            peer.remove_in_flight(hash);
            peer.remove_package_info_request(wtxid);
        }
        assert!(!self.requested.contains_key(&hash));
    }

    fn forget_unaccepted(&mut self, received: &Received, now: Instant) {
        assert!(self.peers.len() <= crate::p2p_bounds::PEERS_COUNT_MAX);
        self.forget_wtxid(received.wtxid);
        let txid_hash = crate::protocol::TxHash::Txid(received.txid);
        if let Some(peer) = self.peers.get_mut(&received.from) {
            peer.offers.remove(txid_hash);
            peer.remove_in_flight(txid_hash);
        }
        let still_in_flight = self
            .peers
            .values()
            .any(|peer| peer.in_flight.contains_key(&txid_hash));
        if still_in_flight {
            assert!(self.requested.contains_key(&txid_hash));
        } else if self.requested.contains_key(&txid_hash) {
            self.release(txid_hash, now);
        }
        assert_eq!(self.requested.contains_key(&txid_hash), still_in_flight);
        assert!(
            !self
                .requested
                .contains_key(&crate::protocol::TxHash::Wtxid(received.wtxid))
        );
    }

    fn queue_orphan_accept(&mut self, received: Received) {
        if self.orphan_accept_queue.len() < crate::p2p_bounds::TX_ORPHAN_ACCEPT_QUEUE_MAX {
            self.orphan_accept_queue.push_back(Box::new(received));
        }
        assert!(self.orphan_accept_queue.len() <= crate::p2p_bounds::TX_ORPHAN_ACCEPT_QUEUE_MAX);
    }

    fn next_accept(&mut self) -> Option<Box<Received>> {
        assert!(self.peers.len() <= crate::p2p_bounds::PEERS_COUNT_MAX);
        assert!(self.orphan_accept_queue.len() <= crate::p2p_bounds::TX_ORPHAN_ACCEPT_QUEUE_MAX);
        if let Some(received) = self.orphan_accept_queue.pop_front() {
            return Some(received);
        }
        for id in after(&self.peers, self.last_accepted) {
            let Some(peer) = self.peers.get_mut(&id) else {
                continue;
            };
            if let Some(queued) = peer.accept_queue.pop_front() {
                self.last_accepted = Some(id);
                return Some(queued.received);
            }
        }
        None
    }

    pub(crate) fn next_serve_job(
        &mut self,
        can_serve: impl Fn(PeerId) -> bool,
    ) -> Option<ServeJob> {
        assert!(self.peers.len() <= crate::p2p_bounds::PEERS_COUNT_MAX);
        for id in after(&self.peers, self.last_served) {
            let Some(peer) = self.peers.get_mut(&id) else {
                continue;
            };
            if peer.serve_queue.is_empty() || !can_serve(id) {
                continue;
            }
            self.last_served = Some(id);
            let count = peer
                .serve_queue
                .len()
                .min(crate::p2p_bounds::TX_SERVE_BATCH_MAX);
            assert!(count >= 1);
            assert!(count <= crate::p2p_bounds::TX_SERVE_BATCH_MAX);
            let batch: Vec<crate::protocol::TxEntry> = peer.serve_queue.drain(..count).collect();
            let (hidden, entries): (Vec<_>, Vec<_>) = batch
                .into_iter()
                .partition(|entry| peer.is_queued(entry.hash()));
            assert_eq!(entries.len() + hidden.len(), count);
            return Some(ServeJob {
                peer: id,
                entries,
                hidden,
            });
        }
        None
    }

    pub(crate) fn next_job(&mut self, conditions: &Conditions) -> Option<Job> {
        let now = conditions.now;
        self.expire(now);
        if let Some(PendingPackage {
            parent,
            child,
            attempts_remaining,
        }) = self.accept_package_queue.pop_front()
        {
            return Some(Job::AcceptPackage {
                parent,
                child,
                attempts_remaining,
            });
        }
        if let Some(received) = self.next_accept() {
            return Some(Job::Accept(received));
        }
        if let Some(job) = self.next_request(conditions) {
            return Some(job);
        }
        if now >= self.next_unbroadcast && !self.peers.is_empty() {
            self.last_unbroadcast = Some(now);
            self.next_unbroadcast = now + UNBROADCAST_INTERVAL;
            return Some(Job::AnnounceUnbroadcast);
        }
        None
    }

    fn expire(&mut self, now: Instant) {
        let mut expired = Vec::new();
        for peer in self.peers.values_mut() {
            let peer_expired: Vec<crate::protocol::TxHash> = peer
                .in_flight
                .iter()
                .filter_map(|(&hash, &deadline)| (deadline <= now).then_some(hash))
                .collect();
            assert!(peer_expired.len() <= crate::p2p_bounds::TX_REQUESTS_IN_FLIGHT_MAX);
            for hash in peer_expired {
                assert!(peer.complete_in_flight(hash).is_some());
                expired.push(hash);
            }
            peer.expire_package_info_requests(now);
            if peer
                .next_rejection_request
                .is_some_and(|until| until <= now)
            {
                peer.next_rejection_request = None;
            }
        }
        assert!(expired.len() <= self.peers.len() * crate::p2p_bounds::TX_REQUESTS_IN_FLIGHT_MAX);
        for hash in expired {
            self.release(hash, now);
            assert!(!self.requested.contains_key(&hash));
        }
        self.orphanage.take_if(|orphan| orphan.expires <= now);
    }

    fn next_request(&mut self, conditions: &Conditions) -> Option<Job> {
        let now = conditions.now;
        let ids = after(&self.peers, self.last_requested);
        let mut outbound = Vec::with_capacity(ids.len());
        let mut inbound = Vec::new();
        for id in ids {
            if self.peers.get(&id).is_some_and(Peer::is_inbound) {
                inbound.push(id);
            } else {
                outbound.push(id);
            }
        }
        assert_eq!(outbound.len() + inbound.len(), self.peers.len());
        for id in outbound.into_iter().chain(inbound) {
            let Some(peer) = self.peers.get_mut(&id) else {
                continue;
            };
            let room = peer.request_capacity();
            if room == 0 || peer.is_overloaded(now) {
                continue;
            }
            let bypass_ibd = peer
                .permissions
                .has(crate::net_permissions::NetPermissions::RELAY);
            let offer_count = peer.offers.len();
            assert!(offer_count <= crate::p2p_bounds::TX_OFFERS_MAX);
            let batch_limit = if peer.in_flight.is_empty() {
                crate::p2p_bounds::TX_REQUEST_BATCH_MAX
            } else {
                1
            };
            let capacity = room.min(batch_limit);
            assert!(capacity >= 1);
            assert!(capacity <= batch_limit);
            let mut batch = Vec::with_capacity(capacity);
            let deadline = now + crate::p2p_bounds::TX_REQUEST_TIMEOUT;
            for _ in 0..offer_count {
                if batch.len() >= capacity {
                    break;
                }
                let Some(hash) = peer.offers.pop_ready(now) else {
                    break;
                };
                assert!(!peer.in_flight.contains_key(&hash));
                assert!(!peer.completed.contains(&hash));
                let is_fee_rejected =
                    self.fee_rejects.contains(&hash) && !self.orphanage.needs_parent(hash);
                if (conditions.is_initial_download && !bypass_ibd)
                    || self.rejects.contains(&hash)
                    || is_fee_rejected
                {
                    if let crate::protocol::TxHash::Wtxid(wtxid) = hash {
                        peer.remove_package_info_request(wtxid);
                    }
                    continue;
                }
                if let Some(&existing_deadline) = self.requested.get(&hash) {
                    assert!(existing_deadline > now);
                    assert!(peer.queue_offer(hash, existing_deadline));
                    continue;
                }
                let previous = self.requested.insert(hash, deadline);
                assert!(previous.is_none());
                peer.start_in_flight(hash, now, deadline);
                batch.push(hash);
            }
            assert!(
                peer.in_flight.len() + peer.accept_queue.len()
                    <= crate::p2p_bounds::TX_ACCEPT_QUEUE_PER_PEER_MAX
            );
            if !batch.is_empty() {
                assert!(batch.len() <= capacity);
                assert!(batch.len() <= crate::p2p_bounds::TX_REQUEST_BATCH_MAX);
                self.last_requested = Some(id);
                return Some(Job::FindUnknown {
                    peer: id,
                    hashes: batch,
                });
            }
        }
        None
    }

    pub(crate) fn finish_job(
        &mut self,
        done: JobDone,
        now: Instant,
    ) -> Result<Vec<(PeerId, Outbound)>, crate::mempool_accept::Fault> {
        match done {
            JobDone::FoundUnknown {
                peer: id,
                hashes,
                unknown,
            } => {
                let Some(peer) = self.peers.get_mut(&id) else {
                    return Ok(Vec::new());
                };
                let mut removed_deadline: Option<Instant> = None;
                for hash in hashes {
                    if !unknown.contains(&hash) {
                        if let Some(deadline) = peer.complete_in_flight(hash) {
                            self.requested.remove(&hash);
                            removed_deadline = Some(
                                removed_deadline.map_or(deadline, |current| current.max(deadline)),
                            );
                        } else if let crate::protocol::TxHash::Wtxid(wtxid) = hash {
                            peer.remove_package_info_request(wtxid);
                        }
                    }
                }
                let wanted: Vec<crate::protocol::TxHash> = unknown
                    .into_iter()
                    .filter(|hash| peer.in_flight.contains_key(hash))
                    .collect();
                if wanted.is_empty() {
                    if let Some(deadline) = removed_deadline {
                        peer.clear_overloaded_if_latest(deadline);
                    }
                    return Ok(Vec::new());
                }
                let get_data = crate::protocol::TxEntries::request(wanted.into_iter());
                Ok(vec![(id, Outbound::GetData(get_data))])
            }
            JobDone::Accepted(received, result) => {
                self.finish_accept(*received, result, now)?;
                Ok(Vec::new())
            }
            JobDone::PackageAccepted {
                parent,
                child,
                attempts_remaining,
                result,
            } => {
                self.finish_package_accept(*parent, *child, attempts_remaining, result, now)?;
                Ok(Vec::new())
            }
            JobDone::FoundUnbroadcast(announcements) => {
                assert!(announcements.len() <= crate::p2p_bounds::TX_ANNOUNCE_QUEUE_MAX);
                for announcement in announcements {
                    self.announce(announcement);
                }
                Ok(Vec::new())
            }
        }
    }

    fn finish_accept(
        &mut self,
        received: Received,
        result: AcceptResult,
        now: Instant,
    ) -> Result<(), crate::mempool_accept::Fault> {
        use crate::mempool_accept::{Error, Reject, Rule};
        assert!(self.accept_package_queue.len() <= crate::p2p_bounds::PACKAGE_ACCEPT_QUEUE_MAX);
        match result {
            Ok(()) => {
                self.forget(received.txid, received.wtxid);
                let children = self.orphanage.take_children(received.txid);
                for orphan in children {
                    self.queue_orphan_accept(orphan.received);
                }
            }
            Err(Error::Reject(Reject::Rule(Rule::MissingInputs))) => {
                self.forget_unaccepted(&received, now);
                self.keep_orphan(received, now);
            }
            Err(Error::Reject(Reject::Rule(Rule::Known | Rule::KnownWithOtherWitness))) => {
                self.forget(received.txid, received.wtxid);
            }
            Err(Error::Reject(reject)) => {
                self.forget_unaccepted(&received, now);
                if crate::mempool_accept::is_single_tx_reconsiderable(reject) {
                    if self.accept_package_queue.len() < crate::p2p_bounds::PACKAGE_ACCEPT_QUEUE_MAX
                        && let Some(child) = self.orphanage.take_1p1c_child(
                            received.txid,
                            received.transaction.weight(),
                            received.from,
                        )
                    {
                        self.accept_package_queue.push_back(PendingPackage {
                            parent: Box::new(received),
                            child: Box::new(child.received),
                            attempts_remaining: PACKAGE_1P1C_ATTEMPTS_MAX - 1,
                        });
                        assert!(
                            self.accept_package_queue.len()
                                <= crate::p2p_bounds::PACKAGE_ACCEPT_QUEUE_MAX
                        );
                        return Ok(());
                    }
                    self.pace_peer_rejection(received.from, now);
                    self.reject_fee(&received);
                    return Ok(());
                }
                self.pace_peer_rejection(received.from, now);
                self.record_reject(&received, RejectScope::for_policy_reject(&received, reject));
            }
            Err(Error::Fault(fault)) => {
                self.forget_unaccepted(&received, now);
                return Err(fault);
            }
        }
        Ok(())
    }

    fn finish_package_accept(
        &mut self,
        parent: Received,
        child: Received,
        attempts_remaining: usize,
        result: PackageAcceptResult,
        now: Instant,
    ) -> Result<(), crate::mempool_accept::Fault> {
        assert_ne!(parent.txid, child.txid);
        assert!(self.accept_package_queue.len() <= crate::p2p_bounds::PACKAGE_ACCEPT_QUEUE_MAX);
        let package = match result {
            Ok(package) => package,
            Err(fault) => {
                self.forget_unaccepted(&parent, now);
                self.forget_unaccepted(&child, now);
                return Err(fault);
            }
        };
        for &txid in package.accepted_txids() {
            for orphan in self.orphanage.take_children(txid) {
                self.queue_orphan_accept(orphan.received);
            }
        }
        if package.is_success() {
            self.forget(parent.txid, parent.wtxid);
            self.forget(child.txid, child.wtxid);
            assert!(self.accept_package_queue.len() <= crate::p2p_bounds::PACKAGE_ACCEPT_QUEUE_MAX);
            return Ok(());
        }
        let outcome_of = |wtxid: Hash| {
            package
                .tx_results()
                .iter()
                .find(|entry| entry.wtxid == wtxid)
                .map(|entry| &entry.outcome)
        };
        match classify_package_outcome(&child, outcome_of(child.wtxid)) {
            PackageTxDisposition::InMempool => {
                self.forget(child.txid, child.wtxid);
            }
            PackageTxDisposition::MissingInputs => {
                self.forget_unaccepted(&child, now);
            }
            PackageTxDisposition::FeeOnly => {
                self.forget_unaccepted(&child, now);
                self.pace_peer_rejection(child.from, now);
                self.reject(&child);
            }
            PackageTxDisposition::Rejected(scope) => {
                self.forget_unaccepted(&child, now);
                self.pace_peer_rejection(child.from, now);
                self.record_reject(&child, scope);
            }
        }

        match classify_package_outcome(&parent, outcome_of(parent.wtxid)) {
            PackageTxDisposition::InMempool => {
                self.forget(parent.txid, parent.wtxid);
                assert!(
                    self.accept_package_queue.len() <= crate::p2p_bounds::PACKAGE_ACCEPT_QUEUE_MAX
                );
                return Ok(());
            }
            PackageTxDisposition::FeeOnly => {
                self.forget_unaccepted(&parent, now);
                if attempts_remaining > 0
                    && self.accept_package_queue.len() < crate::p2p_bounds::PACKAGE_ACCEPT_QUEUE_MAX
                    && let Some(next_child) = self.orphanage.take_1p1c_child(
                        parent.txid,
                        parent.transaction.weight(),
                        parent.from,
                    )
                {
                    self.accept_package_queue.push_back(PendingPackage {
                        parent: Box::new(parent),
                        child: Box::new(next_child.received),
                        attempts_remaining: attempts_remaining - 1,
                    });
                    assert!(
                        self.accept_package_queue.len()
                            <= crate::p2p_bounds::PACKAGE_ACCEPT_QUEUE_MAX
                    );
                    return Ok(());
                }
                self.pace_peer_rejection(parent.from, now);
                self.reject_fee(&parent);
            }
            PackageTxDisposition::MissingInputs => {
                self.forget_unaccepted(&parent, now);
                self.pace_peer_rejection(parent.from, now);
                self.reject(&parent);
            }
            PackageTxDisposition::Rejected(scope) => {
                self.forget_unaccepted(&parent, now);
                self.pace_peer_rejection(parent.from, now);
                self.record_reject(&parent, scope);
            }
        }
        assert!(self.accept_package_queue.len() <= crate::p2p_bounds::PACKAGE_ACCEPT_QUEUE_MAX);
        Ok(())
    }

    fn pace_peer_rejection(&mut self, id: PeerId, now: Instant) {
        if let Some(peer) = self.peers.get_mut(&id) {
            peer.pace_rejection(now);
            assert!(peer.is_overloaded(now));
        }
    }

    fn reject(&mut self, received: &Received) {
        self.record_reject(received, RejectScope::for_unconditional_reject(received));
    }

    fn record_reject(&mut self, received: &Received, scope: RejectScope) {
        let wtxid_hash = crate::protocol::TxHash::Wtxid(received.wtxid);
        self.rejects.insert(wtxid_hash);
        assert!(self.rejects.contains(&wtxid_hash));
        match scope {
            RejectScope::WtxidOnly => {}
            RejectScope::TxidAndWtxid => {
                assert!(!received.transaction.has_witness());
                assert_eq!(received.wtxid, received.txid);
                assert!(self.peers.len() <= crate::p2p_bounds::PEERS_COUNT_MAX);
                let txid_hash = crate::protocol::TxHash::Txid(received.txid);
                self.rejects.insert(txid_hash);
                assert!(self.rejects.contains(&txid_hash));
                for peer in self.peers.values_mut() {
                    peer.offers.remove(txid_hash);
                }
            }
        }
    }

    fn reject_fee(&mut self, received: &Received) {
        let wtxid_hash = crate::protocol::TxHash::Wtxid(received.wtxid);
        let txid_hash = crate::protocol::TxHash::Txid(received.txid);
        self.fee_rejects.insert(wtxid_hash);
        assert!(self.fee_rejects.contains(&wtxid_hash));
        if let Some(peer) = self.peers.get_mut(&received.from) {
            peer.completed.mark_fee_rejected(txid_hash);
        }
        if received.wtxid == received.txid {
            assert!(self.peers.len() <= crate::p2p_bounds::PEERS_COUNT_MAX);
            self.fee_rejects.insert(txid_hash);
            assert!(self.fee_rejects.contains(&txid_hash));
            for peer in self.peers.values_mut() {
                peer.offers.remove(txid_hash);
            }
        }
    }

    fn keep_orphan(&mut self, received: Received, now: Instant) {
        let parents: std::collections::BTreeSet<Hash> = received
            .transaction
            .inputs()
            .iter()
            .map(|input| input.previous_output.txid)
            .collect();
        if parents.iter().any(|&parent| {
            self.rejects
                .contains(&crate::protocol::TxHash::Txid(parent))
        }) {
            self.pace_peer_rejection(received.from, now);
            self.reject(&received);
            return;
        }
        let from = received.from;
        if !self.peers.contains_key(&from) {
            return;
        }
        if !self.orphanage.add(received, now) {
            return;
        }
        let fee_rejected_parents = parents
            .iter()
            .filter(|&&parent| {
                self.fee_rejects
                    .contains(&crate::protocol::TxHash::Txid(parent))
            })
            .count();
        let allow_fee_rejected_parent = fee_rejected_parents <= 1;
        let peer = self.peers.get_mut(&from).expect("checked peer must exist");
        let ready_at = if peer.is_inbound() {
            now + NONPREFERRED_REQUEST_DELAY
        } else {
            now
        };
        if peer.is_inbound() {
            assert_eq!(ready_at, now + NONPREFERRED_REQUEST_DELAY);
        } else {
            assert_eq!(ready_at, now);
        }
        for parent in parents {
            if !allow_fee_rejected_parent
                && self
                    .fee_rejects
                    .contains(&crate::protocol::TxHash::Txid(parent))
            {
                continue;
            }
            peer.queue_parent_offer(parent, ready_at);
        }
    }

    fn fee_filter_rate(&self, conditions: &Conditions, random: u64) -> u64 {
        if conditions.is_initial_download {
            return crate::transaction::MONEY_MAX.unsigned_abs();
        }
        let rate = conditions
            .min_sat_per_kvb
            .max(crate::policy::MIN_RELAY_FEE_SAT_PER_KVB);
        let above = self.fee_filter_rates.partition_point(|&step| step < rate);
        let step = if above == self.fee_filter_rates.len() || !random.is_multiple_of(3) {
            above.saturating_sub(1)
        } else {
            above
        };
        self.fee_filter_rates[step]
    }

    pub(crate) fn tick(
        &mut self,
        conditions: &Conditions,
        mut random: impl FnMut() -> u64,
    ) -> Vec<(PeerId, Outbound)> {
        let now = conditions.now;
        let mut outbounds = Vec::new();
        let has_inbound_announcements = self
            .peers
            .values()
            .any(|peer| peer.is_inbound() && !peer.announce_queue.is_empty());
        let flush_inbound = now >= self.next_inbound_inv && has_inbound_announcements;
        if flush_inbound {
            self.next_inbound_inv = now + delay(INBOUND_INV_INTERVAL_MEAN, random());
            assert!(self.next_inbound_inv >= now);
        }
        let ids: Vec<PeerId> = self.peers.keys().copied().collect();
        for id in ids {
            let Some(permissions) = self.peers.get(&id).map(|peer| peer.permissions) else {
                continue;
            };
            let rate = if permissions.has(crate::net_permissions::NetPermissions::FORCE_RELAY) {
                0
            } else if permissions.has(crate::net_permissions::NetPermissions::RELAY) {
                let effective = Conditions {
                    is_initial_download: false,
                    ..*conditions
                };
                self.fee_filter_rate(&effective, random())
            } else {
                self.fee_filter_rate(conditions, random())
            };
            let Some(peer) = self.peers.get_mut(&id) else {
                continue;
            };
            let has_left_initial_download = !conditions.is_initial_download
                && peer.fee_filter_sent == Some(crate::transaction::MONEY_MAX.unsigned_abs());
            if now >= peer.next_fee_filter || has_left_initial_download {
                peer.next_fee_filter = now + delay(FEE_FILTER_INTERVAL_MEAN, random());
                if peer.fee_filter_sent != Some(rate) {
                    peer.fee_filter_sent = Some(rate);
                    outbounds.push((id, Outbound::FeeFilter(rate)));
                }
            }
            let should_flush = if peer.announce_queue.is_empty() {
                false
            } else {
                match &mut peer.inv_schedule {
                    InvSchedule::Outbound(next_inv) => {
                        if now >= *next_inv {
                            *next_inv = now + delay(OUTBOUND_INV_INTERVAL_MEAN, random());
                            assert!(*next_inv >= now);
                            true
                        } else {
                            false
                        }
                    }
                    InvSchedule::Inbound => flush_inbound,
                }
            };
            if should_flush {
                let (inv, package_infos) = peer.next_announcements();
                for info in package_infos {
                    outbounds.push((id, Outbound::AncPkgInfo(info)));
                }
                if let Some(inv) = inv {
                    outbounds.push((id, Outbound::Inv(inv)));
                }
            }
        }
        assert!(
            outbounds.len()
                <= self.peers.len() * (2 + crate::p2p_bounds::PACKAGE_ANNOUNCE_QUEUE_MAX)
        );
        outbounds
    }

    pub(crate) fn next_wake(&self, now: Instant, active_jobs: ActiveJobs) -> Option<Instant> {
        if self.peers.is_empty() {
            return None;
        }
        let ticks = self.peers.values().map(|peer| {
            if peer.announce_queue.is_empty() {
                peer.next_fee_filter
            } else {
                peer.next_fee_filter
                    .min(peer.next_inv(self.next_inbound_inv))
            }
        });
        let mut wake = ticks.min().expect("non-empty peers has tick wake");
        if !active_jobs.serve && self.peers.values().any(|peer| !peer.serve_queue.is_empty()) {
            wake = wake.min(now + SERVE_RETRY);
        }
        if !active_jobs.relay {
            let relay_wake = self
                .peers
                .values()
                .flat_map(|peer| {
                    let next_offer = peer.next_offer_ready();
                    let next_timeout = peer.in_flight.values().min().copied();
                    [next_offer, next_timeout]
                })
                .flatten()
                .chain([self.next_unbroadcast])
                .chain(self.orphanage.earliest_expiry())
                .min();
            if let Some(relay_wake) = relay_wake {
                wake = wake.min(relay_wake);
            }
        }
        Some(wake)
    }
}

impl Peer {
    const fn is_inbound(&self) -> bool {
        matches!(self.inv_schedule, InvSchedule::Inbound)
    }

    const fn next_inv(&self, inbound_next_inv: Instant) -> Instant {
        match self.inv_schedule {
            InvSchedule::Outbound(next_inv) => next_inv,
            InvSchedule::Inbound => inbound_next_inv,
        }
    }

    fn request_capacity(&self) -> usize {
        assert!(self.in_flight.len() <= crate::p2p_bounds::TX_REQUESTS_IN_FLIGHT_MAX);
        assert!(
            self.in_flight.len() + self.accept_queue.len()
                <= crate::p2p_bounds::TX_ACCEPT_QUEUE_PER_PEER_MAX
        );
        let in_flight_room = crate::p2p_bounds::TX_REQUESTS_IN_FLIGHT_MAX - self.in_flight.len();
        let accept_room = crate::p2p_bounds::TX_ACCEPT_QUEUE_PER_PEER_MAX
            - (self.in_flight.len() + self.accept_queue.len());
        in_flight_room.min(accept_room)
    }

    fn overload_deadline(&self) -> Option<Instant> {
        assert!(self.next_overloaded_request.is_none() || !self.in_flight.is_empty());
        match (self.next_overloaded_request, self.next_rejection_request) {
            (Some(a), Some(b)) => Some(a.max(b)),
            (Some(a), None) => Some(a),
            (None, Some(b)) => Some(b),
            (None, None) => None,
        }
    }

    fn pace_rejection(&mut self, now: Instant) {
        let until = now + crate::p2p_bounds::OVERLOADED_PEER_TX_DELAY;
        assert!(until > now);
        self.next_rejection_request = Some(
            self.next_rejection_request
                .map_or(until, |current| current.max(until)),
        );
        assert!(self.is_overloaded(now));
    }

    fn is_overloaded(&self, now: Instant) -> bool {
        self.overload_deadline().is_some_and(|until| now < until)
    }

    fn next_offer_ready(&self) -> Option<Instant> {
        if self.request_capacity() == 0 {
            return None;
        }
        let ready = self.offers.next_ready()?;
        Some(match self.overload_deadline() {
            Some(until) => ready.max(until),
            None => ready,
        })
    }

    fn queue_offer(&mut self, hash: crate::protocol::TxHash, ready_at: Instant) -> bool {
        if self.in_flight.contains_key(&hash) || self.completed.contains(&hash) {
            return false;
        }
        self.offers.insert(hash, ready_at)
    }

    fn queue_parent_offer(&mut self, parent_txid: Hash, ready_at: Instant) -> bool {
        let hash = crate::protocol::TxHash::Txid(parent_txid);
        if self.in_flight.contains_key(&hash) {
            return false;
        }
        if self.completed.contains(&hash) {
            if !self.completed.is_fee_rejected(&hash) {
                return false;
            }
            assert!(!self.offers.keys.contains_key(&hash));
            if !self.offers.insert(hash, ready_at) {
                return false;
            }
            assert!(self.completed.take_fee_rejected(hash));
            assert!(!self.completed.contains(&hash));
            return true;
        }
        self.offers.insert(hash, ready_at)
    }

    fn start_in_flight(&mut self, hash: crate::protocol::TxHash, now: Instant, deadline: Instant) {
        assert!(deadline > now);
        assert!(self.in_flight.len() < crate::p2p_bounds::TX_REQUESTS_IN_FLIGHT_MAX);
        assert!(!self.in_flight.contains_key(&hash));
        assert!(!self.completed.contains(&hash));
        assert!(!self.offers.keys.contains_key(&hash));
        let previous = self.in_flight.insert(hash, deadline);
        assert!(previous.is_none());
        self.next_overloaded_request = Some(now + crate::p2p_bounds::OVERLOADED_PEER_TX_DELAY);
        assert!(self.in_flight.len() <= crate::p2p_bounds::TX_REQUESTS_IN_FLIGHT_MAX);
    }

    fn remove_in_flight(&mut self, hash: crate::protocol::TxHash) -> Option<Instant> {
        let deadline = self.in_flight.remove(&hash)?;
        if self.in_flight.is_empty() {
            self.next_overloaded_request = None;
        }
        assert!(self.next_overloaded_request.is_none() || !self.in_flight.is_empty());
        Some(deadline)
    }

    fn complete_in_flight(&mut self, hash: crate::protocol::TxHash) -> Option<Instant> {
        let deadline = self.remove_in_flight(hash)?;
        assert!(!self.offers.keys.contains_key(&hash));
        assert!(!self.completed.contains(&hash));
        if let crate::protocol::TxHash::Wtxid(wtxid) = hash {
            self.remove_package_info_request(wtxid);
        }
        self.completed.insert_final(hash);
        assert!(self.completed.contains(&hash));
        Some(deadline)
    }

    fn clear_overloaded_if_latest(&mut self, removed_deadline: Instant) {
        let has_newer = self
            .in_flight
            .values()
            .any(|&deadline| deadline > removed_deadline);
        if !has_newer {
            self.next_overloaded_request = None;
        }
        assert!(self.next_overloaded_request.is_none() || !self.in_flight.is_empty());
    }

    fn expire_package_info_requests(&mut self, now: Instant) {
        self.package_info_requests
            .retain(|&(_, deadline)| deadline > now);
        assert!(self.package_info_requests.len() <= crate::p2p_bounds::PACKAGE_INFO_REQUESTS_MAX);
    }

    fn has_package_info_request(&self, wtxid: Hash) -> bool {
        self.package_info_requests
            .iter()
            .any(|&(existing, _)| existing == wtxid)
    }

    fn track_package_info_request(&mut self, wtxid: Hash, deadline: Instant) {
        assert!(!self.has_package_info_request(wtxid));
        assert!(self.package_info_requests.len() < crate::p2p_bounds::PACKAGE_INFO_REQUESTS_MAX);
        self.package_info_requests.push_back((wtxid, deadline));
        assert!(self.package_info_requests.len() <= crate::p2p_bounds::PACKAGE_INFO_REQUESTS_MAX);
    }

    fn remove_package_info_request(&mut self, wtxid: Hash) {
        self.package_info_requests
            .retain(|&(existing, _)| existing != wtxid);
        assert!(self.package_info_requests.len() <= crate::p2p_bounds::PACKAGE_INFO_REQUESTS_MAX);
    }

    fn is_queued(&self, hash: crate::protocol::TxHash) -> bool {
        self.announce_queue.iter().any(|announcement| {
            [
                announcement.hash(IdKind::Txid),
                announcement.hash(IdKind::Wtxid),
            ]
            .contains(&hash)
        })
    }

    fn next_announcements(
        &mut self,
    ) -> (
        Option<crate::protocol::TxEntries>,
        Vec<crate::protocol::AncPkgInfo>,
    ) {
        let count_max = (INV_COUNT_TARGET + self.announce_queue.len() / 1_000 * 5)
            .min(crate::p2p_bounds::TX_ANNOUNCE_COUNT_MAX);
        let mut hashes = Vec::new();
        let mut package_infos = Vec::new();
        let mut package_parent_txids = std::collections::BTreeSet::new();
        let mut package_parent_hashes = std::collections::BTreeSet::new();
        let mut deferred_packages = Vec::new();
        let parent_floor = self
            .fee_filter
            .max(crate::policy::MIN_RELAY_FEE_SAT_PER_KVB);
        let id_kind = self.protocol.id_kind();
        let max_pops = self.announce_queue.len();
        for _ in 0..max_pops {
            if hashes.len() + package_infos.len() >= count_max {
                break;
            }
            let announcement = self
                .announce_queue
                .pop_front()
                .expect("announce_queue has max_pops entries");
            if self.protocol.supports_package_relay()
                && let Some(parent) = announcement.package_parent
                && !parent.pays(parent_floor)
                && announcement.package_pays(parent, parent_floor)
            {
                if package_infos.len() >= crate::p2p_bounds::PACKAGE_ANNOUNCE_QUEUE_MAX {
                    deferred_packages.push(announcement);
                    continue;
                }
                assert_eq!(id_kind, IdKind::Wtxid);
                if self
                    .known
                    .insert(crate::protocol::TxHash::Wtxid(announcement.wtxid))
                {
                    self.known
                        .insert(crate::protocol::TxHash::Wtxid(parent.wtxid));
                    package_infos.push(crate::protocol::AncPkgInfo::new(announcement.wtxid));
                    package_parent_txids.insert(parent.txid);
                    package_parent_hashes.insert(crate::protocol::TxHash::Wtxid(parent.wtxid));
                    package_parent_hashes.insert(crate::protocol::TxHash::Txid(parent.txid));
                }
                continue;
            }
            let hash = announcement.hash(id_kind);
            if !announcement.pays(self.fee_filter) || !self.known.insert(hash) {
                continue;
            }
            hashes.push(hash);
        }
        for deferred in deferred_packages.into_iter().rev() {
            self.announce_queue.push_front(deferred);
        }
        if !package_parent_txids.is_empty() {
            self.announce_queue
                .retain(|entry| !package_parent_txids.contains(&entry.txid));
            hashes.retain(|hash| !package_parent_hashes.contains(hash));
        }
        assert!(hashes.len() <= count_max);
        assert!(package_infos.len() <= crate::p2p_bounds::PACKAGE_ANNOUNCE_QUEUE_MAX);
        assert!(self.announce_queue.len() <= crate::p2p_bounds::TX_ANNOUNCE_QUEUE_MAX);
        let inv =
            (!hashes.is_empty()).then(|| crate::protocol::TxEntries::announce(hashes.into_iter()));
        (inv, package_infos)
    }
}

#[cfg(test)]
mod tests {
    use super::{
        Announcement, Conditions, IdKind, Job, JobDone, Outbound, PeerId, PeerProtocol, TxRelay,
    };
    use crate::mempool_accept::{Error, Fault, Reject, Rule};
    use crate::protocol::{TxEncoding, TxEntries, TxEntry, TxHash};

    type Instant = std::time::Instant;

    type Transaction = crate::transaction::Transaction;

    const A: PeerId = PeerId::new(1);

    const B: PeerId = PeerId::new(2);

    const MINUTE: std::time::Duration = std::time::Duration::from_mins(1);

    fn hash(tag: u32) -> super::Hash {
        let mut bytes = [7; 32];
        bytes[..4].copy_from_slice(&tag.to_le_bytes());
        bitcoin_hashes::sha256d::Hash::from_byte_array(bytes)
    }

    fn wtxid(tag: u32) -> TxEntry {
        TxEntry::Wtxid(hash(tag))
    }

    fn txid(tag: u32) -> TxEntry {
        TxEntry::Txid(hash(tag), TxEncoding::Stripped)
    }

    fn transaction(parent: super::Hash, tag: u32) -> Transaction {
        Transaction::new(
            2,
            vec![crate::transaction::TxIn {
                previous_output: crate::transaction::OutPoint {
                    txid: parent,
                    vout: tag,
                },
                script_sig: Vec::new(),
                sequence: u32::MAX,
                witness: crate::mempool_accept::support::witness(&[vec![1]]),
            }],
            vec![crate::transaction::TxOut {
                value: 1_000,
                script_pubkey: vec![0x51],
            }],
            0,
        )
        .unwrap()
    }

    fn legacy_transaction(parent: super::Hash) -> Transaction {
        let with_witness = transaction(parent, 0);
        let mut stripped_inputs = with_witness.inputs().to_vec();
        stripped_inputs[0].witness = crate::mempool_accept::support::witness(&[]);
        let legacy =
            Transaction::new(2, stripped_inputs, with_witness.outputs().to_vec(), 0).unwrap();
        assert_eq!(legacy.txid(), legacy.wtxid());
        legacy
    }

    fn announcement(tag: u32) -> Announcement {
        Announcement {
            txid: hash(tag),
            wtxid: hash(tag + 1_000_000),
            fee_sats: 1_000,
            virtual_size: 1_000,
            package_parent: None,
        }
    }

    fn conditions(now: Instant) -> Conditions {
        Conditions {
            now,
            is_initial_download: false,
            min_sat_per_kvb: 0,
        }
    }

    fn relay(kinds: &[(PeerId, IdKind)], now: Instant) -> TxRelay {
        let mut relay = TxRelay::new(now);
        for &(id, id_kind) in kinds {
            relay.add_peer(
                id,
                PeerProtocol::from_negotiated(id_kind, false),
                super::PeerDirection::Outbound,
                now,
            );
        }
        relay
    }

    fn two_peers(now: Instant) -> TxRelay {
        relay(&[(A, IdKind::Wtxid), (B, IdKind::Wtxid)], now)
    }

    fn request(relay: &mut TxRelay, now: Instant) -> Option<(PeerId, Vec<TxHash>)> {
        match relay.next_job(&conditions(now)) {
            Some(Job::FindUnknown { peer, hashes }) => {
                let done = JobDone::FoundUnknown {
                    peer,
                    hashes: hashes.clone(),
                    unknown: hashes.clone(),
                };
                let get_data = TxEntries::request(hashes.iter().copied());
                let expected = vec![(peer, Outbound::GetData(get_data))];
                assert_eq!(relay.finish_job(done, now), Ok(expected));
                Some((peer, hashes))
            }
            None => None,
            Some(_) => panic!("another job is first"),
        }
    }

    fn deliver(
        relay: &mut TxRelay,
        from: PeerId,
        transaction: &Transaction,
        result: Result<(), Error>,
        now: Instant,
    ) {
        relay.receive_transaction(from, transaction.clone(), None);
        finish_accept(relay, transaction, result, now);
    }

    fn finish_accept(
        relay: &mut TxRelay,
        transaction: &Transaction,
        result: Result<(), Error>,
        now: Instant,
    ) {
        let Some(Job::Accept(received)) = relay.next_job(&conditions(now)) else {
            panic!("no transaction to accept");
        };
        assert_eq!(received.transaction, *transaction);
        let done = JobDone::Accepted(received, result);
        assert_eq!(relay.finish_job(done, now), Ok(Vec::new()));
    }

    fn rule(rule: Rule) -> Result<(), Error> {
        Err(Error::Reject(Reject::Rule(rule)))
    }

    fn invs(relay: &mut TxRelay, now: Instant) -> Vec<(PeerId, TxEntries)> {
        relay
            .tick(&conditions(now), || u64::MAX)
            .into_iter()
            .filter_map(|(id, outbound)| match outbound {
                Outbound::Inv(entries) => Some((id, entries)),
                _ => None,
            })
            .collect()
    }

    #[test]
    fn one_peer_at_a_time_is_asked_for_a_transaction() {
        let now = Instant::now();
        let c = PeerId::new(3);
        let mut relay = relay(
            &[(A, IdKind::Wtxid), (B, IdKind::Wtxid), (c, IdKind::Wtxid)],
            now,
        );
        relay.receive_inv(A, &[wtxid(1)], now);
        relay.receive_inv(B, &[wtxid(1)], now);
        relay.receive_inv(c, &[wtxid(1)], now);
        assert_eq!(request(&mut relay, now), Some((A, vec![wtxid(1).hash()])));
        assert_eq!(request(&mut relay, now), None);
        let later = now + super::TXID_REQUEST_DELAY;
        relay.receive_not_found(A, &[wtxid(1)], later);
        assert_eq!(request(&mut relay, later), Some((B, vec![wtxid(1).hash()])));
        relay.receive_inv(A, &[wtxid(1)], later);
        assert_eq!(request(&mut relay, later), None);
        let deadline = later + crate::p2p_bounds::TX_REQUEST_TIMEOUT;
        assert_eq!(
            request(&mut relay, deadline),
            Some((c, vec![wtxid(1).hash()]))
        );
        relay.receive_inv(B, &[wtxid(1)], deadline);
        assert_eq!(request(&mut relay, deadline), None);
        relay.remove_peer(c, deadline);
        assert_eq!(request(&mut relay, deadline), None);
    }

    #[test]
    fn known_transactions_are_not_requested() {
        let now = Instant::now();
        let mut relay = two_peers(now);
        relay.receive_inv(A, &[wtxid(1), wtxid(2)], now);
        let Some(Job::FindUnknown { peer, hashes }) = relay.next_job(&conditions(now)) else {
            panic!("no request");
        };
        assert_eq!(
            (peer, &hashes),
            (A, &vec![wtxid(1).hash(), wtxid(2).hash()])
        );
        let done = JobDone::FoundUnknown {
            peer,
            hashes,
            unknown: vec![wtxid(2).hash()],
        };
        let get_data = TxEntries::request([wtxid(2).hash()].into_iter());
        assert_eq!(
            relay.finish_job(done, now),
            Ok(vec![(A, Outbound::GetData(get_data))])
        );
        assert_eq!(relay.requested.len(), 1);
        assert_eq!(relay.peers[&A].in_flight.len(), 1);
        assert!(!relay.requested.contains_key(&wtxid(1).hash()));
        assert!(relay.peers[&A].in_flight.contains_key(&wtxid(2).hash()));
    }

    #[test]
    fn requests_and_offers_of_a_peer_are_bounded() {
        let now = Instant::now();
        let mut relay = two_peers(now);
        let offers_max = u32::try_from(crate::p2p_bounds::TX_OFFERS_MAX).unwrap();
        let entries: Vec<TxEntry> = (0..offers_max + 5).map(wtxid).collect();
        relay.receive_inv(A, &entries, now);
        assert_eq!(
            relay.peers[&A].offers.keys.len(),
            crate::p2p_bounds::TX_OFFERS_MAX
        );
        relay.tick(&conditions(now), || 0);
        for peer in relay.peers.values_mut() {
            peer.next_fee_filter = now + 2 * MINUTE;
        }
        assert_eq!(relay.next_wake(now, super::ActiveJobs::NONE), Some(now));
        let batch_max = u32::try_from(crate::p2p_bounds::TX_REQUEST_BATCH_MAX).unwrap();
        let (_, hashes) = request(&mut relay, now).unwrap();
        let expected_first: Vec<TxHash> = (0..batch_max).map(|i| wtxid(i).hash()).collect();
        assert_eq!(hashes, expected_first);
        assert_eq!(request(&mut relay, now), None);
        let paced = now + crate::p2p_bounds::OVERLOADED_PEER_TX_DELAY;
        assert_eq!(relay.next_wake(now, super::ActiveJobs::NONE), Some(paced));
        let (_, hashes) = request(&mut relay, paced).unwrap();
        assert_eq!(hashes, [wtxid(batch_max).hash()]);
        assert_eq!(request(&mut relay, paced), None);
        let not_found: Vec<TxEntry> = (0..=batch_max).map(wtxid).collect();
        relay.receive_not_found(A, &not_found, paced);
        let (_, hashes) = request(&mut relay, paced).unwrap();
        let expected_next: Vec<TxHash> = (batch_max + 1..=2 * batch_max)
            .map(|i| wtxid(i).hash())
            .collect();
        assert_eq!(hashes, expected_next);
        relay.receive_inv(A, &[wtxid(0)], paced);
        assert!(!relay.peers[&A].offers.keys.contains_key(&wtxid(0).hash()));
    }

    #[test]
    fn a_peer_announces_with_the_kind_of_id_that_it_negotiated() {
        let now = Instant::now();
        let mut relay = relay(&[(A, IdKind::Txid), (B, IdKind::Wtxid)], now);
        relay.receive_inv(A, &[wtxid(1), txid(2)], now);
        relay.receive_inv(B, &[txid(3)], now);
        assert_eq!(request(&mut relay, now), None);
        let later = now + super::TXID_REQUEST_DELAY;
        assert_eq!(request(&mut relay, later), Some((A, vec![txid(2).hash()])));
        relay.remove_peer(B, now);
        relay.receive_inv(A, &[txid(4)], later);
        assert_eq!(request(&mut relay, later), None);
        let paced = later + crate::p2p_bounds::OVERLOADED_PEER_TX_DELAY;
        assert_eq!(request(&mut relay, paced), Some((A, vec![txid(4).hash()])));
    }

    #[test]
    fn nothing_is_requested_during_the_initial_download() {
        let now = Instant::now();
        let mut relay = two_peers(now);
        relay.receive_inv(A, &[wtxid(1)], now);
        let syncing = Conditions {
            is_initial_download: true,
            ..conditions(now)
        };
        assert!(relay.next_job(&syncing).is_none());
        assert_eq!(request(&mut relay, now), None);
        let money_max = crate::transaction::MONEY_MAX.unsigned_abs();
        let filters = relay.tick(&syncing, || 0);
        let expected = [A, B].map(|id| (id, Outbound::FeeFilter(money_max)));
        assert_eq!(filters, expected);
        assert_eq!(relay.tick(&syncing, || 0), []);
        let filters = relay.tick(&conditions(now), || 1);
        assert_eq!(filters, [A, B].map(|id| (id, Outbound::FeeFilter(100))));
        assert_eq!(relay.tick(&conditions(now), || 1), []);
    }

    #[test]
    fn the_fee_filter_is_a_rounded_step_near_the_minimum_fee() {
        let now = Instant::now();
        let relay = TxRelay::new(now);
        let at = |min_sat_per_kvb, random| {
            let conditions = Conditions {
                min_sat_per_kvb,
                ..conditions(now)
            };
            relay.fee_filter_rate(&conditions, random)
        };
        assert_eq!([at(0, 0), at(0, 1)], [100, 100]);
        assert_eq!([at(115, 0), at(115, 1)], [121, 110]);
        let last = *relay.fee_filter_rates.last().unwrap();
        assert!(last <= 10_000_000);
        assert_eq!([at(u64::MAX, 0), at(u64::MAX, 1)], [last, last]);
    }

    #[test]
    fn a_transaction_that_was_not_requested_is_ignored() {
        let now = Instant::now();
        let mut relay = two_peers(now);
        relay.receive_transaction(A, transaction(hash(1), 0), None);
        assert!(relay.orphan_accept_queue.is_empty());
        assert!(
            relay
                .peers
                .values()
                .all(|peer| peer.accept_queue.is_empty())
        );
    }

    #[test]
    fn an_accepted_transaction_goes_to_the_peers_that_do_not_have_it() {
        let now = Instant::now();
        let mut relay = two_peers(now);
        let sent = transaction(hash(1), 0);
        let entry = TxEntry::Wtxid(sent.wtxid());
        relay.receive_inv(A, &[entry], now);
        request(&mut relay, now).unwrap();
        deliver(&mut relay, A, &sent, Ok(()), now);
        let announcement = Announcement {
            txid: sent.txid(),
            wtxid: sent.wtxid(),
            fee_sats: 1_000,
            virtual_size: 100,
            package_parent: None,
        };
        relay.announce(announcement);
        let inv = TxEntries::announce([entry.hash()].into_iter());
        assert_eq!(invs(&mut relay, now), [(B, inv)]);
        relay.announce(announcement);
        assert_eq!(invs(&mut relay, now + MINUTE), []);
        assert!(relay.requested.is_empty());
    }

    #[test]
    fn an_inv_is_bounded_and_skips_what_the_fee_filter_of_the_peer_refuses() {
        let now = Instant::now();
        let mut relay = relay(&[(A, IdKind::Txid)], now);
        relay.receive_fee_filter(A, 1_001);
        relay.announce(announcement(0));
        assert_eq!(invs(&mut relay, now), []);
        relay.receive_fee_filter(A, 1_000);
        let count = crate::p2p_bounds::TX_ANNOUNCE_QUEUE_MAX + 5;
        for tag in 1..=u32::try_from(count).unwrap() {
            relay.announce(announcement(tag));
        }
        assert_eq!(invs(&mut relay, now), []);
        let hashes = (6..6 + 95).map(|tag| TxHash::Txid(hash(tag)));
        let expected = TxEntries::announce(hashes);
        assert_eq!(invs(&mut relay, now + 2 * MINUTE), [(A, expected)]);
    }

    #[test]
    fn a_reject_is_remembered_until_the_tip_changes() {
        let now = Instant::now();
        let mut relay = two_peers(now);
        let refused = transaction(hash(1), 0);
        let entry = TxEntry::Wtxid(refused.wtxid());
        relay.receive_inv(A, &[entry], now);
        request(&mut relay, now).unwrap();
        deliver(&mut relay, A, &refused, rule(Rule::Dust), now);
        relay.receive_inv(B, &[entry], now);
        assert_eq!(request(&mut relay, now), None);
        relay.tip_changed();
        relay.receive_inv(B, &[entry], now);
        assert_eq!(request(&mut relay, now), Some((B, vec![entry.hash()])));
    }

    #[test]
    fn an_orphan_waits_for_its_parent() {
        let now = Instant::now();
        let mut relay = two_peers(now);
        let parent = transaction(hash(1), 0);
        let child = transaction(parent.txid(), 0);
        let entry = TxEntry::Wtxid(child.wtxid());
        relay.receive_inv(A, &[entry], now);
        request(&mut relay, now).unwrap();
        deliver(&mut relay, A, &child, rule(Rule::MissingInputs), now);
        let parent_hash = TxHash::Txid(parent.txid());
        relay.receive_inv(B, &[entry], now);
        assert_eq!(request(&mut relay, now), Some((A, vec![parent_hash])));
        assert_eq!(request(&mut relay, now), None);
        assert!(relay.orphanage.contains(TxHash::Txid(child.txid())));
        assert!(!relay.orphanage.contains(parent_hash));
        deliver(&mut relay, A, &parent, Ok(()), now);
        assert!(relay.orphanage.is_empty());
        finish_accept(&mut relay, &child, Ok(()), now);
    }

    #[test]
    fn the_child_of_a_rejected_parent_is_rejected() {
        let now = Instant::now();
        let mut relay = two_peers(now);
        relay.rejects.insert(TxHash::Txid(hash(1)));
        let child = transaction(hash(1), 0);
        let received = super::Received::new(A, child.clone(), None);
        assert_eq!(
            relay.finish_accept(received, rule(Rule::MissingInputs), now),
            Ok(())
        );
        assert!(relay.orphanage.is_empty());
        assert!(relay.rejects.contains(&TxHash::Wtxid(child.wtxid())));
    }

    #[test]
    fn orphans_are_bounded_for_each_peer_and_expire() {
        let now = Instant::now();
        let mut relay = relay(&[1, 2, 3].map(|id| (PeerId::new(id), IdKind::Wtxid)), now);
        let honest = PeerId::new(1);
        let flooder = PeerId::new(2);
        let bystander = PeerId::new(3);
        let honest_tx = transaction(hash(1), 0);
        relay.keep_orphan(super::Received::new(honest, honest_tx.clone(), None), now);
        let bystander_tx = transaction(hash(3), 0);
        relay.keep_orphan(
            super::Received::new(bystander, bystander_tx.clone(), None),
            now,
        );
        let sized = |tag, script_length| {
            let small = transaction(hash(2), tag);
            let output = crate::transaction::TxOut {
                value: 1_000,
                script_pubkey: vec![0x51; script_length],
            };
            let inputs = small.inputs().to_vec();
            Transaction::new(2, inputs, vec![output], 0).unwrap()
        };
        for tag in 0..20_u32 {
            let orphan = sized(tag, 25_000);
            relay.keep_orphan(super::Received::new(flooder, orphan, None), now);
        }
        assert!(
            relay.peer_orphan_weight(flooder) <= crate::p2p_bounds::ORPHAN_RESERVED_WEIGHT_PER_PEER
        );
        assert!(relay.orphanage.contains(TxHash::Txid(honest_tx.txid())));
        assert!(relay.orphanage.contains(TxHash::Txid(bystander_tx.txid())));
        relay.remove_peer(flooder, now);
        assert_eq!(relay.peer_orphan_weight(flooder), 0);
        assert_eq!(relay.orphanage.len(), 2);
        relay.expire(now + super::ORPHAN_LIFETIME);
        assert!(relay.orphanage.is_empty());
    }

    #[test]
    fn the_oldest_orphans_leave_when_the_weight_is_above_its_limit() {
        let now = Instant::now();
        let mut relay = two_peers(now);
        let sized = |tag, script_length| {
            let small = transaction(hash(tag), 0);
            let output = crate::transaction::TxOut {
                value: 1_000,
                script_pubkey: vec![0x51; script_length],
            };
            let inputs = small.inputs().to_vec();
            Transaction::new(2, inputs, vec![output], 0).unwrap()
        };
        let too_heavy = sized(0, crate::policy::STANDARD_TX_WEIGHT_MAX / 4);
        relay.keep_orphan(super::Received::new(A, too_heavy, None), now);
        assert!(relay.orphanage.is_empty());
        for tag in 1..=10 {
            let orphan = sized(tag, 25_000);
            relay.keep_orphan(super::Received::new(A, orphan, None), now);
        }
        assert!(relay.peer_orphan_weight(A) <= crate::p2p_bounds::ORPHAN_RESERVED_WEIGHT_PER_PEER);
        assert_eq!(relay.orphanage.len(), 4);
        let newest = sized(10, 25_000).txid();
        assert!(relay.orphanage.contains(TxHash::Txid(newest)));
    }

    #[test]
    fn low_fee_parent_pairs_with_waiting_orphan_child_for_1p1c() {
        let now = Instant::now();
        let mut relay = two_peers(now);
        let parent = transaction(hash(1), 0);
        let child = transaction(parent.txid(), 0);
        let child_entry = TxEntry::Wtxid(child.wtxid());
        relay.receive_inv(A, &[child_entry], now);
        request(&mut relay, now).unwrap();
        deliver(&mut relay, A, &child, rule(Rule::MissingInputs), now);
        assert!(relay.orphanage.contains(TxHash::Txid(child.txid())));

        let parent_hash = TxHash::Txid(parent.txid());
        assert_eq!(request(&mut relay, now), Some((A, vec![parent_hash])));
        relay.receive_transaction(A, parent.clone(), None);
        let low_fee = Err(Error::Reject(Reject::Detailed(
            crate::mempool_accept::RejectDetail::BelowMinRelayFee {
                fee_sats: 0,
                fee_sats_min: 100,
            },
        )));
        finish_accept(&mut relay, &parent, low_fee, now);
        assert!(!relay.rejects.contains(&TxHash::Wtxid(parent.wtxid())));
        assert!(relay.orphanage.is_empty());

        let Some(Job::AcceptPackage {
            parent: pkg_parent,
            child: pkg_child,
            attempts_remaining,
        }) = relay.next_job(&conditions(now))
        else {
            panic!("expected 1p1c AcceptPackage job");
        };
        assert_eq!(pkg_parent.transaction, parent);
        assert_eq!(pkg_child.transaction, child);
        let package_ok = crate::mempool_accept::PackageResult::Evaluated {
            tx_results: Vec::new(),
            replaced_transactions: Vec::new(),
            accepted_txids: vec![parent.txid(), child.txid()],
        };
        let done = JobDone::PackageAccepted {
            parent: pkg_parent,
            child: pkg_child,
            attempts_remaining,
            result: Ok(package_ok),
        };
        assert_eq!(relay.finish_job(done, now), Ok(Vec::new()));
        assert!(!relay.rejects.contains(&TxHash::Wtxid(parent.wtxid())));
        assert!(!relay.rejects.contains(&TxHash::Wtxid(child.wtxid())));
    }

    #[test]
    fn mempool_full_parent_pairs_with_waiting_orphan_child_for_1p1c() {
        use crate::mempool_accept::support::{
            OP_TRUE, chain_at, coin, witness, witness_script_hash,
        };
        use crate::mempool_accept::{PackageTxOutcome, PackageTxReject};
        use crate::transaction::{OutPoint, TxIn, TxOut};

        const VALUE: i64 = 1_000_000;
        let script = witness_script_hash(&[OP_TRUE]);
        let output = |txid| OutPoint { txid, vout: 0 };
        let coins = [1, 2, 3].map(|tag| (output(hash(tag)), coin(script.clone(), VALUE, 1, false)));
        let mut chain = chain_at(&[1], coins.into());
        let spend = |txid, value| {
            Transaction::new(
                2,
                vec![TxIn {
                    previous_output: output(txid),
                    script_sig: Vec::new(),
                    sequence: u32::MAX,
                    witness: witness(&[vec![OP_TRUE]]),
                }],
                vec![TxOut {
                    value,
                    script_pubkey: script.clone(),
                }],
                0,
            )
            .unwrap()
        };
        let fillers = [1, 2].map(|tag| spend(hash(tag), VALUE - 10_000));
        let parent = spend(hash(3), VALUE - 2_000);
        let mut measure = crate::mempool::Mempool::new(crate::mempool::DEFAULT_MEMPOOL_BYTES, 7);
        for transaction in [&fillers[0], &fillers[1], &parent] {
            measure.accept(&mut chain, transaction.clone(), 0).unwrap();
        }
        let limit = std::num::NonZeroUsize::new(measure.watch_stats().borrow().bytes - 1).unwrap();

        for (package_fee, should_accept) in [(50_000, true), (8_000, false)] {
            let mut pool = crate::mempool::Mempool::new(limit, 7);
            for filler in &fillers {
                pool.accept(&mut chain, filler.clone(), 0).unwrap();
            }
            let now = Instant::now();
            let mut relay = two_peers(now);
            let child = spend(parent.txid(), VALUE - package_fee);
            relay.receive_inv(A, &[TxEntry::Wtxid(child.wtxid())], now);
            assert_eq!(
                request(&mut relay, now),
                Some((A, vec![TxHash::Wtxid(child.wtxid())]))
            );
            let missing = pool.accept(&mut chain, child.clone(), 0);
            assert_eq!(missing, rule(Rule::MissingInputs));
            deliver(&mut relay, A, &child, missing, now);
            assert!(relay.orphanage.contains(TxHash::Txid(child.txid())));

            assert_eq!(
                request(&mut relay, now),
                Some((A, vec![TxHash::Txid(parent.txid())]))
            );
            let alternative = spend(parent.txid(), VALUE - 60_000);
            relay.keep_orphan(super::Received::new(B, alternative.clone(), None), now);
            let full = pool.accept(&mut chain, parent.clone(), 0);
            assert_eq!(full, rule(Rule::MempoolFull));
            assert!(pool.get(parent.txid()).is_none());
            deliver(&mut relay, A, &parent, full, now);
            assert!(!relay.rejects.contains(&TxHash::Wtxid(parent.wtxid())));
            assert!(!relay.fee_rejects.contains(&TxHash::Wtxid(parent.wtxid())));
            assert!(!relay.orphanage.contains(TxHash::Txid(child.txid())));

            let Some(Job::AcceptPackage {
                parent: queued_parent,
                child: queued_child,
                attempts_remaining,
            }) = relay.next_job(&conditions(now))
            else {
                panic!("expected 1p1c AcceptPackage job");
            };
            assert_eq!(queued_parent.transaction, parent);
            assert_eq!(queued_child.transaction, child);
            assert_eq!(attempts_remaining, super::PACKAGE_1P1C_ATTEMPTS_MAX - 1);
            let transactions = vec![
                queued_parent.transaction.clone(),
                queued_child.transaction.clone(),
            ];
            let package = pool.accept_package(&mut chain, transactions, 0, 0).unwrap();
            assert_eq!(package.tx_results().len(), 2);
            if should_accept {
                assert_eq!(package.accepted_txids(), &[parent.txid(), child.txid()]);
            } else {
                assert!(package.accepted_txids().is_empty());
                for result in package.tx_results() {
                    assert_eq!(
                        result.outcome,
                        PackageTxOutcome::Rejected(PackageTxReject::Policy(Reject::Rule(
                            Rule::MempoolFull
                        )))
                    );
                }
            }
            let done = JobDone::PackageAccepted {
                parent: queued_parent,
                child: queued_child,
                attempts_remaining,
                result: Ok(package),
            };
            assert_eq!(relay.finish_job(done, now), Ok(Vec::new()));
            assert!(relay.accept_package_queue.is_empty());
            for transaction in [&parent, &child] {
                let hash = TxHash::Wtxid(transaction.wtxid());
                assert_eq!(pool.get(transaction.txid()).is_some(), should_accept);
                assert_eq!(relay.rejects.contains(&hash), !should_accept);
                assert!(!relay.fee_rejects.contains(&hash));
            }
            assert_eq!(
                relay.orphanage.contains(TxHash::Txid(alternative.txid())),
                !should_accept
            );
            pool.assert_consistent();
        }
    }

    #[test]
    fn mempool_full_parent_without_orphan_enters_fee_rejects() {
        let now = Instant::now();
        let mut relay = two_peers(now);
        let parent = legacy_transaction(hash(11));
        let parent_txid = TxHash::Txid(parent.txid());
        let parent_wtxid = TxHash::Wtxid(parent.wtxid());
        relay.receive_inv(A, &[TxEntry::Wtxid(parent.wtxid())], now);
        assert_eq!(request(&mut relay, now), Some((A, vec![parent_wtxid])));
        deliver(&mut relay, A, &parent, rule(Rule::MempoolFull), now);

        for hash in [parent_txid, parent_wtxid] {
            assert!(relay.fee_rejects.contains(&hash));
            assert!(!relay.rejects.contains(&hash));
        }
        relay.receive_inv(B, &[TxEntry::Wtxid(parent.wtxid())], now);
        assert_eq!(request(&mut relay, now), None);

        let child = transaction(parent.txid(), 0);
        relay.keep_orphan(super::Received::new(A, child.clone(), None), now);
        assert_eq!(request(&mut relay, now), None);
        let paced = now + crate::p2p_bounds::OVERLOADED_PEER_TX_DELAY;
        assert_eq!(request(&mut relay, paced), Some((A, vec![parent_txid])));
        deliver(&mut relay, A, &parent, rule(Rule::MempoolFull), paced);
        let Some(Job::AcceptPackage {
            parent: queued_parent,
            child: queued_child,
            ..
        }) = relay.next_job(&conditions(paced))
        else {
            panic!("expected 1p1c after fetching the cached parent");
        };
        assert_eq!(queued_parent.transaction, parent);
        assert_eq!(queued_child.transaction, child);
    }

    #[test]
    fn global_latency_limit_evicts_highest_usage_peer_first() {
        let now = Instant::now();
        let peers: Vec<(PeerId, IdKind)> =
            (1..=6).map(|id| (PeerId::new(id), IdKind::Wtxid)).collect();
        let mut relay = relay(&peers, now);
        let honest = PeerId::new(1);
        let honest_tx = transaction(hash(1), 0);
        relay.keep_orphan(super::Received::new(honest, honest_tx.clone(), None), now);
        for id in 2..=6 {
            let peer = PeerId::new(id);
            for tag in 0..800_u32 {
                let orphan = transaction(hash(u32::try_from(id).unwrap()), tag);
                relay.keep_orphan(super::Received::new(peer, orphan, None), now);
            }
        }
        assert!(relay.orphanage.total_latency_score <= crate::p2p_bounds::ORPHAN_LATENCY_SCORE_MAX);
        assert!(relay.orphanage.contains(TxHash::Txid(honest_tx.txid())));
    }

    #[test]
    fn a_script_reject_without_a_witness_remembers_only_its_wtxid() {
        let now = Instant::now();
        let mut relay = two_peers(now);
        let with_witness = transaction(hash(1), 0);
        let mut inputs = with_witness.inputs().to_vec();
        inputs[0].witness = crate::mempool_accept::support::witness(&[]);
        let stripped = Transaction::new(2, inputs, with_witness.outputs().to_vec(), 0).unwrap();
        assert_eq!(stripped.txid(), stripped.wtxid());
        let mut is_remembered = |transaction: &Transaction, reason| {
            relay.tip_changed();
            let received = super::Received::new(A, transaction.clone(), None);
            assert_eq!(relay.finish_accept(received, rule(reason), now), Ok(()));
            [
                TxHash::Txid(transaction.txid()),
                TxHash::Wtxid(transaction.wtxid()),
            ]
            .map(|hash| relay.rejects.contains(&hash))
        };
        let witness_rule = Rule::NonStandardWitness;
        assert_eq!(is_remembered(&stripped, witness_rule), [false, true]);
        assert_eq!(is_remembered(&with_witness, witness_rule), [false, true]);
        assert_eq!(is_remembered(&stripped, Rule::Dust), [true, true]);
        assert_eq!(is_remembered(&with_witness, Rule::Dust), [false, true]);
        assert_eq!(is_remembered(&with_witness, Rule::Known), [false, false]);
    }

    #[test]
    fn peers_take_turns_after_the_last_one() {
        let peers = [1, 2, 3].map(|id| (PeerId::new(id), ())).into();
        let order = |last: Option<u64>| {
            super::after(&peers, last.map(PeerId::new))
                .into_iter()
                .collect::<Vec<_>>()
        };
        let ids = |ids: [u64; 3]| ids.map(PeerId::new).to_vec();
        assert_eq!(order(None), ids([1, 2, 3]));
        assert_eq!(order(Some(1)), ids([2, 3, 1]));
        assert_eq!(order(Some(2)), ids([3, 1, 2]));
        assert_eq!(order(Some(3)), ids([1, 2, 3]));
    }

    #[test]
    fn a_payload_that_is_no_transaction_is_dropped() {
        let transaction = transaction(hash(1), 0);
        let mut payload = Vec::new();
        crate::serialize::Encode::encode(&transaction, &mut payload);
        assert_eq!(super::decode_transaction(&payload), Some(transaction));
        payload.pop();
        assert_eq!(super::decode_transaction(&payload), None);
    }

    #[test]
    fn a_transaction_is_served_in_batches_after_its_announcement() {
        let now = Instant::now();
        let mut relay = two_peers(now);
        relay.announce(announcement(1));
        let batch_max = u32::try_from(crate::p2p_bounds::TX_SERVE_BATCH_MAX).unwrap();
        let hidden = txid(1);
        let mut wanted = vec![hidden];
        wanted.extend((2..=batch_max + 1).map(txid));
        relay.receive_get_data(A, wanted.clone());
        assert!(relay.next_serve_job(|_| false).is_none());
        relay.tick(&conditions(now - MINUTE), || 0);
        assert_eq!(relay.next_wake(now, super::ActiveJobs::NONE), Some(now));
        for peer in relay.peers.values_mut() {
            peer.inv_schedule = super::InvSchedule::Outbound(now + MINUTE);
            peer.next_fee_filter = now + MINUTE;
        }
        assert_eq!(
            relay.next_wake(now, super::ActiveJobs::NONE),
            Some(now + super::SERVE_RETRY)
        );
        assert_eq!(
            relay.next_wake(
                now,
                super::ActiveJobs {
                    relay: true,
                    serve: false,
                },
            ),
            Some(now + super::SERVE_RETRY)
        );
        assert_eq!(
            relay.next_wake(
                now,
                super::ActiveJobs {
                    relay: false,
                    serve: true,
                },
            ),
            Some(now + MINUTE)
        );
        assert_eq!(
            relay.next_wake(
                now,
                super::ActiveJobs {
                    relay: true,
                    serve: true,
                },
            ),
            Some(now + MINUTE)
        );
        let serve = relay.next_serve_job(|_| true).expect("nothing to serve");
        assert_eq!((serve.peer, &serve.hidden), (A, &vec![hidden]));
        assert_eq!(serve.entries, wanted[1..wanted.len() - 1]);
        let transactions = vec![(serve.entries[0], Some(vec![5])), (hidden, None)];
        let done = super::ServeDone {
            peer: serve.peer,
            transactions,
        };
        assert_eq!(
            done.into_outbounds(),
            vec![
                (A, Outbound::Tx(vec![5])),
                (A, Outbound::NotFound(TxEntries::new(vec![hidden]))),
            ]
        );
        invs(&mut relay, now + MINUTE);
        relay.receive_get_data(A, vec![hidden]);
        let serve = relay.next_serve_job(|_| true).expect("nothing to serve");
        assert_eq!(serve.entries, [wanted[wanted.len() - 1], hidden]);
    }

    #[test]
    fn unbroadcast_transactions_are_announced_again_on_a_timer() {
        let now = Instant::now();
        let mut relay = two_peers(now);
        assert!(relay.next_job(&conditions(now)).is_none());
        let due = now + super::UNBROADCAST_INTERVAL;
        for start in [now, due] {
            let due = start + super::UNBROADCAST_INTERVAL;
            let job = relay.next_job(&conditions(due));
            assert!(matches!(job, Some(Job::AnnounceUnbroadcast)));
            assert!(relay.next_job(&conditions(due)).is_none());
        }
    }

    #[test]
    fn lag_schedules_immediate_unbroadcast_and_respects_cooldown() {
        let now = Instant::now();
        let mut relay = two_peers(now);
        relay.tick(&conditions(now), || u64::MAX);
        assert!(relay.next_job(&conditions(now)).is_none());

        relay.schedule_unbroadcast(now);
        assert!(matches!(
            relay.next_job(&conditions(now)),
            Some(Job::AnnounceUnbroadcast)
        ));

        let soon = now + std::time::Duration::from_secs(1);
        relay.schedule_unbroadcast(soon);
        relay.schedule_unbroadcast(soon + std::time::Duration::from_millis(100));
        assert!(relay.next_job(&conditions(soon)).is_none());
        let after_cooldown = now + super::LAG_UNBROADCAST_COOLDOWN;
        assert_eq!(
            relay.next_wake(soon, super::ActiveJobs::NONE),
            Some(after_cooldown)
        );
        assert!(matches!(
            relay.next_job(&conditions(after_cooldown)),
            Some(Job::AnnounceUnbroadcast)
        ));
    }

    #[test]
    fn an_accept_fault_surfaces_without_rejecting_the_transaction() {
        let now = Instant::now();
        let mut relay = two_peers(now);
        let faults = [
            Fault::Storage(crate::storage::StorageError::NeedsRecovery),
            Fault::Mempool(crate::mempool::Error::Oversized),
        ];
        for (tag, fault) in (1..).zip(faults) {
            let transaction = transaction(hash(9), tag);
            let entry = TxEntry::Wtxid(transaction.wtxid());
            relay.receive_inv(A, &[entry], now);
            assert!(request(&mut relay, now).is_some());
            relay.receive_transaction(A, transaction, None);
            let Some(Job::Accept(received)) = relay.next_job(&conditions(now)) else {
                panic!("missing accept job");
            };
            let done = JobDone::Accepted(received, Err(Error::Fault(fault)));
            assert_eq!(relay.finish_job(done, now), Err(fault));
            assert!(!relay.rejects.contains(&entry.hash()));
        }
        assert_eq!(faults.map(Fault::kind), ["storage", "mempool"]);
    }

    #[test]
    fn unbroadcast_transactions_are_announced_to_the_peers_that_lack_them() {
        let now = Instant::now();
        let mut relay = two_peers(now);
        relay.receive_inv(A, &[wtxid(1)], now);
        let unbroadcast = [1, 2].map(|tag| Announcement {
            txid: hash(tag),
            wtxid: hash(tag),
            fee_sats: 1_000,
            virtual_size: 200,
            package_parent: None,
        });
        let done = JobDone::FoundUnbroadcast(unbroadcast.to_vec());
        assert_eq!(relay.finish_job(done, now), Ok(Vec::new()));
        assert_eq!(relay.peers[&A].announce_queue, [unbroadcast[1]]);
        assert_eq!(relay.peers[&B].announce_queue, unbroadcast);
    }

    #[test]
    fn each_message_has_its_type_and_payload() {
        let entries = || TxEntries::new(vec![wtxid(1), txid(2)]);
        for (outbound, msg_type) in [
            (Outbound::Inv(entries()), crate::protocol::INV),
            (Outbound::GetData(entries()), crate::protocol::GETDATA),
            (Outbound::NotFound(entries()), crate::protocol::NOTFOUND),
        ] {
            let (written_type, payload) = outbound.payload();
            assert_eq!(written_type, msg_type);
            assert_eq!(payload.len(), 1 + 2 * 36);
            assert_eq!(payload[..5], [2, 5, 0, 0, 0]);
            assert_eq!(payload[37..41], [1, 0, 0, 0]);
            let decoded = TxEntries::decode(&mut payload.as_slice()).unwrap();
            assert_eq!(decoded, [wtxid(1), txid(2)]);
        }
        let (msg_type, payload) = Outbound::FeeFilter(258).payload();
        assert_eq!(msg_type, crate::protocol::FEEFILTER);
        assert_eq!(payload, [2, 1, 0, 0, 0, 0, 0, 0]);
        let (msg_type, payload) = Outbound::Tx(vec![1, 2]).payload();
        assert_eq!((msg_type, payload), (crate::protocol::TX, vec![1, 2]));
    }

    #[test]
    fn p2p_1p1c_relay_accepts_zero_fee_ephemeral_dust_parent_and_orphan_child() {
        let coin_txid = hash(0x42);
        let coin_value = 10_000_000_i64;
        let witness_script = vec![crate::mempool_accept::support::OP_TRUE];
        let p2wsh = crate::mempool_accept::support::witness_script_hash(&witness_script);
        let chain = crate::chain_owner::test_support::TestChain::from_inner(
            crate::mempool_accept::support::chain_at(
                &[1],
                vec![(
                    crate::transaction::OutPoint {
                        txid: coin_txid,
                        vout: 0,
                    },
                    crate::mempool_accept::support::coin(p2wsh.clone(), coin_value, 1, false),
                )],
            ),
        );
        let handle = chain.handle.clone();
        let now = Instant::now();
        let mut relay = two_peers(now);

        let parent = Transaction::new(
            3,
            vec![crate::transaction::TxIn {
                previous_output: crate::transaction::OutPoint {
                    txid: coin_txid,
                    vout: 0,
                },
                script_sig: Vec::new(),
                sequence: u32::MAX,
                witness: crate::mempool_accept::support::witness(std::slice::from_ref(
                    &witness_script,
                )),
            }],
            vec![
                crate::transaction::TxOut {
                    value: coin_value,
                    script_pubkey: p2wsh.clone(),
                },
                crate::transaction::TxOut {
                    value: 0,
                    script_pubkey: vec![0x51, 0x02, 0x4e, 0x73],
                },
            ],
            0,
        )
        .unwrap();
        let child = Transaction::new(
            3,
            vec![
                crate::transaction::TxIn {
                    previous_output: crate::transaction::OutPoint {
                        txid: parent.txid(),
                        vout: 0,
                    },
                    script_sig: Vec::new(),
                    sequence: u32::MAX,
                    witness: crate::mempool_accept::support::witness(&[witness_script]),
                },
                crate::transaction::TxIn {
                    previous_output: crate::transaction::OutPoint {
                        txid: parent.txid(),
                        vout: 1,
                    },
                    script_sig: Vec::new(),
                    sequence: u32::MAX,
                    witness: crate::mempool_accept::support::witness(&[]),
                },
            ],
            vec![crate::transaction::TxOut {
                value: coin_value - 5_000,
                script_pubkey: p2wsh,
            }],
            0,
        )
        .unwrap();

        let runtime = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        runtime.block_on(async {
            let child_entry = TxEntry::Wtxid(child.wtxid());
            relay.receive_inv(A, &[child_entry], now);
            let job = relay.next_job(&conditions(now)).unwrap();
            let done = job.run(handle.clone(), 0).await.unwrap();
            relay.finish_job(done, now).unwrap();

            relay.receive_transaction(A, child.clone(), None);
            let job = relay.next_job(&conditions(now)).unwrap();
            let done = job.run(handle.clone(), 0).await.unwrap();
            relay.finish_job(done, now).unwrap();
            assert_eq!(relay.orphan_count(), 1);

            let job = relay.next_job(&conditions(now)).unwrap();
            let done = job.run(handle.clone(), 0).await.unwrap();
            relay.finish_job(done, now).unwrap();

            relay.receive_transaction(A, parent.clone(), None);
            let job = relay.next_job(&conditions(now)).unwrap();
            let done = job.run(handle.clone(), 0).await.unwrap();
            relay.finish_job(done, now).unwrap();

            let job = relay.next_job(&conditions(now)).unwrap();
            assert!(matches!(job, Job::AcceptPackage { .. }));
            let done = job.run(handle.clone(), 0).await.unwrap();
            relay.finish_job(done, now).unwrap();

            let txids = handle.mempool_txids().await.unwrap().unwrap();
            assert!(txids.contains(&parent.txid()));
            assert!(txids.contains(&child.txid()));
            assert_eq!(relay.orphan_count(), 0);
        });
    }

    #[test]
    fn p2p_1p1c_retries_next_orphan_after_failed_child_and_prefers_same_peer() {
        let now = Instant::now();
        let mut relay = two_peers(now);
        let parent = transaction(hash(1), 0);
        let bad_child = transaction(parent.txid(), 0);
        let good_child = transaction(parent.txid(), 1);

        relay.keep_orphan(super::Received::new(B, bad_child.clone(), None), now);
        relay.keep_orphan(super::Received::new(A, good_child.clone(), None), now);

        let low_fee_detail = crate::mempool_accept::RejectDetail::BelowMinRelayFee {
            fee_sats: 0,
            fee_sats_min: 100,
        };
        let low_fee = Err(Error::Reject(Reject::Detailed(low_fee_detail)));

        assert_eq!(
            relay.finish_accept(super::Received::new(B, parent.clone(), None), low_fee, now),
            Ok(())
        );
        let Some(Job::AcceptPackage {
            parent: first_parent,
            child: first_child,
            attempts_remaining,
        }) = relay.next_job(&conditions(now))
        else {
            panic!("expected first 1p1c job");
        };
        assert_eq!(first_child.transaction, bad_child);

        let failed_package = crate::mempool_accept::PackageResult::Evaluated {
            tx_results: vec![
                crate::mempool_accept::PackageTxResult {
                    txid: parent.txid(),
                    wtxid: parent.wtxid(),
                    outcome: crate::mempool_accept::PackageTxOutcome::Rejected(
                        crate::mempool_accept::PackageTxReject::Policy(Reject::Detailed(
                            low_fee_detail,
                        )),
                    ),
                },
                crate::mempool_accept::PackageTxResult {
                    txid: bad_child.txid(),
                    wtxid: bad_child.wtxid(),
                    outcome: crate::mempool_accept::PackageTxOutcome::Rejected(
                        crate::mempool_accept::PackageTxReject::Policy(Reject::Detailed(
                            low_fee_detail,
                        )),
                    ),
                },
            ],
            replaced_transactions: Vec::new(),
            accepted_txids: Vec::new(),
        };
        assert_eq!(
            relay.finish_job(
                JobDone::PackageAccepted {
                    parent: first_parent,
                    child: first_child,
                    attempts_remaining,
                    result: Ok(failed_package),
                },
                now,
            ),
            Ok(Vec::new())
        );
        assert!(relay.rejects.contains(&TxHash::Wtxid(bad_child.wtxid())));
        assert!(!relay.rejects.contains(&TxHash::Wtxid(parent.wtxid())));

        let Some(Job::AcceptPackage {
            parent: second_parent,
            child: second_child,
            attempts_remaining: second_remaining,
        }) = relay.next_job(&conditions(now))
        else {
            panic!("expected retry 1p1c job with honest child");
        };
        assert_eq!(second_parent.transaction, parent);
        assert_eq!(second_child.transaction, good_child);
        assert_eq!(second_remaining, attempts_remaining - 1);
    }

    #[test]
    fn orphan_updates_from_peer_on_disconnect_and_expires_in_orphan_infos() {
        let now = Instant::now();
        let mut relay = two_peers(now);
        let orphan = transaction(hash(1), 0);
        relay.keep_orphan(super::Received::new(A, orphan.clone(), None), now);
        relay.keep_orphan(super::Received::new(B, orphan.clone(), None), now);
        relay.remove_peer(A, now);

        let meta = relay.orphan_infos(1_700_000_000, now, super::OrphanVerbosity::Metadata);
        assert_eq!(meta.len(), 1);
        assert_eq!(meta[0].from, vec![B]);
        assert!(meta[0].raw.is_none());

        let with_hex =
            relay.orphan_infos(1_700_000_000, now, super::OrphanVerbosity::MetadataAndHex);
        assert_eq!(with_hex.len(), 1);
        assert_eq!(with_hex[0].raw.as_ref().map(Vec::len), Some(meta[0].bytes));

        let taken = relay.orphanage.take_children(hash(1));
        assert_eq!(taken.len(), 1);
        assert_eq!(taken[0].received.from, B);

        relay.keep_orphan(super::Received::new(B, orphan, None), now);
        let expired = relay.orphan_infos(
            1_700_001_200,
            now + super::ORPHAN_LIFETIME,
            super::OrphanVerbosity::Txids,
        );
        assert!(expired.is_empty());
    }

    #[test]
    fn inbound_peers_share_a_single_five_second_poisson_trickle_timer() {
        let now = Instant::now();
        let mut relay = TxRelay::new(now);
        let inbound_a = PeerId::new(1);
        let inbound_b = PeerId::new(2);
        let inbound_c = PeerId::new(3);
        let outbound = PeerId::new(4);
        relay.add_peer(
            inbound_a,
            PeerProtocol::Wtxid,
            super::PeerDirection::Inbound,
            now,
        );
        relay.add_peer(
            inbound_b,
            PeerProtocol::Txid,
            super::PeerDirection::Inbound,
            now,
        );
        relay.add_peer(
            outbound,
            PeerProtocol::Wtxid,
            super::PeerDirection::Outbound,
            now,
        );

        let first = announcement(1);
        relay.announce(first);
        let half = 1_u64 << 63;
        let expected_inbound_delay = super::delay(super::INBOUND_INV_INTERVAL_MEAN, half);
        let expected_outbound_delay = super::delay(super::OUTBOUND_INV_INTERVAL_MEAN, half);
        assert!(expected_inbound_delay > expected_outbound_delay);

        let outbounds: Vec<(PeerId, TxEntries)> = relay
            .tick(&conditions(now), || half)
            .into_iter()
            .filter_map(|(id, outbound)| match outbound {
                Outbound::Inv(entries) => Some((id, entries)),
                _ => None,
            })
            .collect();
        assert_eq!(
            outbounds,
            vec![
                (
                    inbound_a,
                    TxEntries::announce([TxHash::Wtxid(first.wtxid)].into_iter()),
                ),
                (
                    inbound_b,
                    TxEntries::announce([TxHash::Txid(first.txid)].into_iter()),
                ),
                (
                    outbound,
                    TxEntries::announce([TxHash::Wtxid(first.wtxid)].into_iter()),
                ),
            ]
        );
        assert_eq!(relay.next_inbound_inv, now + expected_inbound_delay);

        let mid = now + expected_outbound_delay;
        relay.add_peer(
            inbound_c,
            PeerProtocol::Wtxid,
            super::PeerDirection::Inbound,
            mid,
        );
        let second = announcement(2);
        relay.announce(second);
        let mid_invs: Vec<(PeerId, TxEntries)> = relay
            .tick(&conditions(mid), || half)
            .into_iter()
            .filter_map(|(id, outbound)| match outbound {
                Outbound::Inv(entries) => Some((id, entries)),
                _ => None,
            })
            .collect();
        assert_eq!(
            mid_invs,
            vec![(
                outbound,
                TxEntries::announce([TxHash::Wtxid(second.wtxid)].into_iter()),
            )]
        );
        assert_eq!(
            relay.next_wake(
                mid,
                super::ActiveJobs {
                    relay: true,
                    serve: true,
                },
            ),
            Some(now + expected_inbound_delay)
        );

        let shared_due = now + expected_inbound_delay;
        let inbound_invs: Vec<(PeerId, TxEntries)> = relay
            .tick(&conditions(shared_due), || half)
            .into_iter()
            .filter_map(|(id, outbound)| match outbound {
                Outbound::Inv(entries) => Some((id, entries)),
                _ => None,
            })
            .collect();
        assert_eq!(
            inbound_invs,
            vec![
                (
                    inbound_a,
                    TxEntries::announce([TxHash::Wtxid(second.wtxid)].into_iter()),
                ),
                (
                    inbound_b,
                    TxEntries::announce([TxHash::Txid(second.txid)].into_iter()),
                ),
                (
                    inbound_c,
                    TxEntries::announce([TxHash::Wtxid(second.wtxid)].into_iter()),
                ),
            ]
        );
        assert_eq!(relay.next_inbound_inv, shared_due + expected_inbound_delay);
    }

    #[test]
    fn outbound_peers_are_preferred_over_inbound_peers_for_tx_requests() {
        let now = Instant::now();
        let mut relay = TxRelay::new(now);
        let inbound = PeerId::new(1);
        let outbound_a = PeerId::new(2);
        let outbound_b = PeerId::new(3);
        relay.add_peer(
            inbound,
            PeerProtocol::Wtxid,
            super::PeerDirection::Inbound,
            now,
        );
        relay.add_peer(
            outbound_a,
            PeerProtocol::Wtxid,
            super::PeerDirection::Outbound,
            now,
        );
        relay.add_peer(
            outbound_b,
            PeerProtocol::Wtxid,
            super::PeerDirection::Outbound,
            now,
        );

        relay.receive_inv(inbound, &[wtxid(1)], now);
        assert_eq!(request(&mut relay, now), None);
        relay.receive_inv(outbound_a, &[wtxid(1)], now);
        relay.receive_inv(outbound_b, &[wtxid(1)], now);
        assert_eq!(
            request(&mut relay, now),
            Some((outbound_a, vec![wtxid(1).hash()]))
        );
        assert_eq!(request(&mut relay, now), None);

        relay.receive_not_found(outbound_a, &[wtxid(1)], now);
        assert_eq!(
            request(&mut relay, now),
            Some((outbound_b, vec![wtxid(1).hash()]))
        );
        relay.receive_not_found(outbound_b, &[wtxid(1)], now);
        assert_eq!(
            request(&mut relay, now),
            Some((inbound, vec![wtxid(1).hash()]))
        );

        relay.receive_inv(inbound, &[wtxid(2)], now);
        assert_eq!(request(&mut relay, now), None);
        let after_delay = now + super::NONPREFERRED_REQUEST_DELAY;
        relay.receive_inv(outbound_a, &[wtxid(2)], after_delay);
        assert_eq!(
            request(&mut relay, after_delay),
            Some((outbound_a, vec![wtxid(2).hash()]))
        );
        relay.receive_not_found(outbound_a, &[wtxid(2)], after_delay);
        assert_eq!(
            request(&mut relay, after_delay),
            Some((inbound, vec![wtxid(2).hash()]))
        );

        relay.receive_inv(inbound, &[wtxid(3)], now);
        assert_eq!(request(&mut relay, now), None);
        assert_eq!(request(&mut relay, after_delay), None);
        let after_overload = after_delay + crate::p2p_bounds::OVERLOADED_PEER_TX_DELAY;
        assert_eq!(
            request(&mut relay, after_overload),
            Some((inbound, vec![wtxid(3).hash()]))
        );

        let inbound_pkg = PeerId::new(4);
        relay.add_peer(
            inbound_pkg,
            PeerProtocol::WtxidPackagesV1,
            super::PeerDirection::Inbound,
            now,
        );
        relay.receive_ancpkginfo(inbound_pkg, crate::protocol::AncPkgInfo::new(hash(4)), now);
        assert_eq!(request(&mut relay, now), None);
        assert_eq!(
            request(&mut relay, after_delay),
            Some((inbound_pkg, vec![TxHash::Wtxid(hash(4))]))
        );
    }

    #[test]
    fn inbound_peers_honor_feefilter_and_suppress_requests_during_ibd() {
        let now = Instant::now();
        let mut relay = TxRelay::new(now);
        let inbound = PeerId::new(1);
        relay.add_peer(
            inbound,
            PeerProtocol::Wtxid,
            super::PeerDirection::Inbound,
            now,
        );

        let syncing = Conditions {
            is_initial_download: true,
            ..conditions(now)
        };
        relay.receive_inv(inbound, &[wtxid(1)], now);
        let after_delay = now + super::NONPREFERRED_REQUEST_DELAY;
        assert!(
            relay
                .next_job(&Conditions {
                    now: after_delay,
                    ..syncing
                })
                .is_none()
        );
        let money_max = crate::transaction::MONEY_MAX.unsigned_abs();
        assert_eq!(
            relay.tick(&syncing, || 0),
            vec![(inbound, Outbound::FeeFilter(money_max))]
        );

        relay.receive_fee_filter(inbound, 2_000);
        let low_fee = Announcement {
            txid: hash(10),
            wtxid: hash(11),
            fee_sats: 1_000,
            virtual_size: 1_000,
            package_parent: None,
        };
        let high_fee = Announcement {
            txid: hash(12),
            wtxid: hash(13),
            fee_sats: 2_000,
            virtual_size: 1_000,
            package_parent: None,
        };
        relay.announce(low_fee);
        relay.announce(high_fee);
        assert_eq!(
            invs(&mut relay, after_delay),
            vec![(
                inbound,
                TxEntries::announce([TxHash::Wtxid(high_fee.wtxid)].into_iter()),
            )]
        );
    }

    #[test]
    fn ancpkginfo_triggers_wtxid_fetch_and_1p1c_package_submission() {
        let now = Instant::now();
        let mut relay = TxRelay::new(now);
        relay.add_peer(
            A,
            PeerProtocol::WtxidPackagesV1,
            super::PeerDirection::Outbound,
            now,
        );
        relay.add_peer(B, PeerProtocol::Wtxid, super::PeerDirection::Outbound, now);

        let parent = transaction(hash(100), 0);
        let child = transaction(parent.txid(), 0);
        let info = crate::protocol::AncPkgInfo::new(child.wtxid());

        relay.receive_ancpkginfo(B, info, now);
        assert_eq!(request(&mut relay, now), None);

        relay.receive_ancpkginfo(A, info, now);
        assert_eq!(
            request(&mut relay, now),
            Some((A, vec![TxHash::Wtxid(child.wtxid())]))
        );

        deliver(
            &mut relay,
            A,
            &child,
            Err(Error::Reject(Reject::Rule(Rule::MissingInputs))),
            now,
        );
        assert_eq!(
            request(&mut relay, now),
            Some((A, vec![TxHash::Txid(parent.txid())]))
        );

        deliver(
            &mut relay,
            A,
            &parent,
            Err(Error::Reject(Reject::Detailed(
                crate::mempool_accept::RejectDetail::BelowMinRelayFee {
                    fee_sats: 0,
                    fee_sats_min: 100,
                },
            ))),
            now,
        );
        let Some(Job::AcceptPackage {
            parent: queued_parent,
            child: queued_child,
            ..
        }) = relay.next_job(&conditions(now))
        else {
            panic!("expected 1p1c AcceptPackage job from ancpkginfo flow");
        };
        assert_eq!(queued_parent.transaction, parent);
        assert_eq!(queued_child.transaction, child);
    }

    #[test]
    fn ancpkginfo_emitted_for_low_fee_parent_1p1c_to_negotiated_peers_only() {
        let now = Instant::now();
        let mut relay = TxRelay::new(now);
        relay.add_peer(
            A,
            PeerProtocol::WtxidPackagesV1,
            super::PeerDirection::Outbound,
            now,
        );
        relay.add_peer(B, PeerProtocol::Wtxid, super::PeerDirection::Outbound, now);
        relay.receive_fee_filter(A, 1_000);
        relay.receive_fee_filter(B, 1_000);

        let parent_ann = Announcement {
            txid: hash(10),
            wtxid: hash(110),
            fee_sats: 0,
            virtual_size: 200,
            package_parent: None,
        };
        let child_ann = Announcement {
            txid: hash(20),
            wtxid: hash(120),
            fee_sats: 1_000,
            virtual_size: 200,
            package_parent: Some(super::PackageParent {
                txid: parent_ann.txid,
                wtxid: parent_ann.wtxid,
                fee_sats: parent_ann.fee_sats,
                virtual_size: parent_ann.virtual_size,
            }),
        };
        relay.announce(parent_ann);
        relay.announce(child_ann);

        let outbounds = relay.tick(&conditions(now), || 0);
        let expected_info = crate::protocol::AncPkgInfo::new(child_ann.wtxid);
        assert!(outbounds.contains(&(A, Outbound::AncPkgInfo(expected_info))));
        assert!(
            !outbounds
                .iter()
                .any(|(peer, out)| { *peer == A && matches!(out, Outbound::Inv(_)) })
        );
        assert!(
            !outbounds
                .iter()
                .any(|(peer, out)| { *peer == B && matches!(out, Outbound::AncPkgInfo(_)) })
        );
        assert!(outbounds.contains(&(
            B,
            Outbound::Inv(TxEntries::announce(
                [TxHash::Wtxid(child_ann.wtxid)].into_iter()
            ))
        )));
    }

    #[test]
    fn ancpkginfo_requests_are_bounded_per_peer() {
        let now = Instant::now();
        let mut relay = TxRelay::new(now);
        relay.add_peer(
            A,
            PeerProtocol::WtxidPackagesV1,
            super::PeerDirection::Outbound,
            now,
        );
        let limit = u32::try_from(crate::p2p_bounds::PACKAGE_INFO_REQUESTS_MAX).unwrap();
        for tag in 0..(limit + 20) {
            relay.receive_ancpkginfo(A, crate::protocol::AncPkgInfo::new(hash(500 + tag)), now);
        }
        assert_eq!(
            relay.peers.get(&A).unwrap().package_info_requests.len(),
            crate::p2p_bounds::PACKAGE_INFO_REQUESTS_MAX
        );
    }

    #[test]
    fn ancpkginfo_releases_quota_for_known_tx_and_deduplicates_in_flight_requests() {
        let now = Instant::now();
        let mut relay = TxRelay::new(now);
        relay.add_peer(
            A,
            PeerProtocol::WtxidPackagesV1,
            super::PeerDirection::Outbound,
            now,
        );

        let known_wtxid = hash(700);
        relay.receive_ancpkginfo(A, crate::protocol::AncPkgInfo::new(known_wtxid), now);
        relay.receive_ancpkginfo(A, crate::protocol::AncPkgInfo::new(known_wtxid), now);
        assert_eq!(relay.peers.get(&A).unwrap().package_info_requests.len(), 1);

        let Some(Job::FindUnknown { peer, hashes }) = relay.next_job(&conditions(now)) else {
            panic!("expected FindUnknown job");
        };
        assert_eq!(peer, A);
        assert_eq!(hashes, vec![TxHash::Wtxid(known_wtxid)]);

        let outbounds = relay
            .finish_job(
                JobDone::FoundUnknown {
                    peer,
                    hashes,
                    unknown: Vec::new(),
                },
                now,
            )
            .unwrap();
        assert!(outbounds.is_empty());
        assert!(
            relay
                .peers
                .get(&A)
                .unwrap()
                .package_info_requests
                .is_empty()
        );
    }

    #[test]
    fn ancpkginfo_defers_excess_packages_and_suppresses_parent_inv_at_zero_feefilter() {
        let now = Instant::now();
        let mut relay = TxRelay::new(now);
        relay.add_peer(
            A,
            PeerProtocol::WtxidPackagesV1,
            super::PeerDirection::Outbound,
            now,
        );

        let parent = Announcement {
            txid: hash(900),
            wtxid: hash(901),
            fee_sats: 0,
            virtual_size: 200,
            package_parent: None,
        };
        let child = Announcement {
            txid: hash(902),
            wtxid: hash(903),
            fee_sats: 1_000,
            virtual_size: 200,
            package_parent: Some(super::PackageParent {
                txid: parent.txid,
                wtxid: parent.wtxid,
                fee_sats: parent.fee_sats,
                virtual_size: parent.virtual_size,
            }),
        };
        relay.announce(parent);
        relay.announce(child);
        let outbounds = relay.tick(&conditions(now), || 0);
        assert!(outbounds.contains(&(
            A,
            Outbound::AncPkgInfo(crate::protocol::AncPkgInfo::new(child.wtxid))
        )));
        assert!(
            !outbounds
                .iter()
                .any(|(peer, out)| *peer == A && matches!(out, Outbound::Inv(_)))
        );

        let cap = u32::try_from(crate::p2p_bounds::PACKAGE_ANNOUNCE_QUEUE_MAX).unwrap();
        let total = cap + 5;
        for index in 0..total {
            let p_txid = hash(1_000 + index * 2);
            let p_wtxid = hash(2_000 + index * 2);
            let c_txid = hash(1_001 + index * 2);
            let c_wtxid = hash(2_001 + index * 2);
            relay.announce(Announcement {
                txid: c_txid,
                wtxid: c_wtxid,
                fee_sats: 1_000,
                virtual_size: 200,
                package_parent: Some(super::PackageParent {
                    txid: p_txid,
                    wtxid: p_wtxid,
                    fee_sats: 0,
                    virtual_size: 200,
                }),
            });
        }
        let first_tick_time = now + std::time::Duration::from_secs(60);
        let first = relay.tick(&conditions(first_tick_time), || 0);
        let first_count = first
            .iter()
            .filter(|(peer, out)| *peer == A && matches!(out, Outbound::AncPkgInfo(_)))
            .count();
        assert_eq!(first_count, crate::p2p_bounds::PACKAGE_ANNOUNCE_QUEUE_MAX);

        let second_tick_time = first_tick_time + std::time::Duration::from_secs(60);
        let second = relay.tick(&conditions(second_tick_time), || 0);
        let second_count = second
            .iter()
            .filter(|(peer, out)| *peer == A && matches!(out, Outbound::AncPkgInfo(_)))
            .count();
        assert_eq!(second_count, 5);
    }

    #[test]
    fn fee_rejected_hash_is_skipped_by_ancpkginfo_and_next_request() {
        let now = Instant::now();
        let mut relay = TxRelay::new(now);
        relay.add_peer(
            A,
            PeerProtocol::WtxidPackagesV1,
            super::PeerDirection::Outbound,
            now,
        );
        relay.add_peer(
            B,
            PeerProtocol::WtxidPackagesV1,
            super::PeerDirection::Outbound,
            now,
        );

        let low_fee_tx = transaction(hash(300), 0);
        let low_fee_wtxid = low_fee_tx.wtxid();
        let info = crate::protocol::AncPkgInfo::new(low_fee_wtxid);
        relay.receive_ancpkginfo(A, info, now);
        relay.receive_ancpkginfo(B, info, now);
        assert_eq!(
            request(&mut relay, now),
            Some((A, vec![TxHash::Wtxid(low_fee_wtxid)]))
        );
        let fee_reject = Err(Error::Reject(Reject::Detailed(
            crate::mempool_accept::RejectDetail::BelowMinRelayFee {
                fee_sats: 0,
                fee_sats_min: 100,
            },
        )));
        deliver(&mut relay, A, &low_fee_tx, fee_reject, now);

        relay.receive_ancpkginfo(A, info, now);
        assert_eq!(request(&mut relay, now), None);
        assert!(relay.peers[&A].package_info_requests.is_empty());

        let queued_wtxid = hash(301);
        relay.receive_ancpkginfo(A, crate::protocol::AncPkgInfo::new(queued_wtxid), now);
        assert_eq!(relay.peers[&A].package_info_requests.len(), 1);
        relay.receive_not_found(A, &[TxEntry::Wtxid(queued_wtxid)], now);
        assert_eq!(relay.peers[&A].package_info_requests.len(), 1);

        relay.fee_rejects.insert(TxHash::Wtxid(queued_wtxid));
        let paced = now + crate::p2p_bounds::OVERLOADED_PEER_TX_DELAY;
        assert_eq!(request(&mut relay, now), None);
        assert_eq!(request(&mut relay, paced), None);
        assert!(relay.peers[&A].package_info_requests.is_empty());
    }

    #[test]
    fn fee_rejected_legacy_parent_is_still_requested_for_orphan_1p1c() {
        let now = Instant::now();
        let mut relay = TxRelay::new(now);
        relay.add_peer(
            A,
            PeerProtocol::WtxidPackagesV1,
            super::PeerDirection::Outbound,
            now,
        );
        relay.add_peer(
            B,
            PeerProtocol::WtxidPackagesV1,
            super::PeerDirection::Outbound,
            now,
        );

        let legacy_parent = legacy_transaction(hash(310));
        let parent_txid_hash = TxHash::Txid(legacy_parent.txid());
        let parent_wtxid_hash = TxHash::Wtxid(legacy_parent.wtxid());
        relay.receive_inv(A, &[TxEntry::Wtxid(legacy_parent.wtxid())], now);
        assert_eq!(request(&mut relay, now), Some((A, vec![parent_wtxid_hash])));
        let fee_reject = Err(Error::Reject(Reject::Detailed(
            crate::mempool_accept::RejectDetail::BelowMinRelayFee {
                fee_sats: 0,
                fee_sats_min: 100,
            },
        )));
        deliver(&mut relay, A, &legacy_parent, fee_reject, now);
        assert!(relay.fee_rejects.contains(&parent_txid_hash));

        let child = transaction(legacy_parent.txid(), 0);
        relay.keep_orphan(super::Received::new(A, child.clone(), None), now);
        assert_eq!(request(&mut relay, now), None);
        let paced = now + crate::p2p_bounds::OVERLOADED_PEER_TX_DELAY;
        assert_eq!(
            request(&mut relay, paced),
            Some((A, vec![parent_txid_hash]))
        );

        relay.receive_not_found(
            A,
            &[TxEntry::Txid(legacy_parent.txid(), TxEncoding::Witness)],
            paced,
        );
        relay.receive_ancpkginfo(B, crate::protocol::AncPkgInfo::new(child.wtxid()), paced);
        assert_eq!(
            request(&mut relay, paced),
            Some((B, vec![parent_txid_hash]))
        );
    }

    #[test]
    fn keep_orphan_does_not_requeue_in_flight_or_completed_parent() {
        let now = Instant::now();
        let mut relay = two_peers(now);
        let parent = transaction(hash(320), 0);
        let parent_hash = TxHash::Txid(parent.txid());
        let child_one = transaction(parent.txid(), 0);
        let child_two = transaction(parent.txid(), 1);

        relay.keep_orphan(super::Received::new(A, child_one, None), now);
        assert_eq!(request(&mut relay, now), Some((A, vec![parent_hash])));
        assert!(relay.peers[&A].in_flight.contains_key(&parent_hash));

        relay.keep_orphan(super::Received::new(A, child_two.clone(), None), now);
        assert!(!relay.peers[&A].offers.keys.contains_key(&parent_hash));

        relay.receive_not_found(A, &[TxEntry::Txid(parent.txid(), TxEncoding::Witness)], now);
        assert!(relay.peers[&A].completed.contains(&parent_hash));
        assert!(!relay.peers[&A].offers.keys.contains_key(&parent_hash));
        assert_eq!(request(&mut relay, now), None);

        let child_three = transaction(parent.txid(), 2);
        relay.keep_orphan(super::Received::new(A, child_three, None), now);
        assert!(!relay.peers[&A].offers.keys.contains_key(&parent_hash));
        assert_eq!(request(&mut relay, now), None);
        assert!(relay.orphanage.contains(TxHash::Txid(child_two.txid())));
    }

    #[test]
    fn unsolicited_transaction_preserves_package_info_request_quota() {
        let now = Instant::now();
        let mut relay = TxRelay::new(now);
        relay.add_peer(
            A,
            PeerProtocol::WtxidPackagesV1,
            super::PeerDirection::Outbound,
            now,
        );
        let tx = transaction(hash(330), 0);
        relay.receive_ancpkginfo(A, crate::protocol::AncPkgInfo::new(tx.wtxid()), now);
        assert_eq!(relay.peers[&A].package_info_requests.len(), 1);

        assert!(relay.receive_transaction(A, tx, None).is_none());
        assert_eq!(relay.peers[&A].package_info_requests.len(), 1);
    }

    #[test]
    fn already_known_find_unknown_does_not_rearm_overloaded_pacing() {
        let now = Instant::now();
        let mut relay = two_peers(now);
        relay.receive_inv(A, &[wtxid(1)], now);

        assert_eq!(request(&mut relay, now), Some((A, vec![wtxid(1).hash()])));
        relay.receive_inv(A, &[wtxid(2), wtxid(3), wtxid(4)], now);
        assert_eq!(request(&mut relay, now), None);

        let paced = now + crate::p2p_bounds::OVERLOADED_PEER_TX_DELAY;
        let Some(Job::FindUnknown { peer, hashes }) = relay.next_job(&conditions(paced)) else {
            panic!("expected FindUnknown after overloaded delay");
        };
        assert_eq!((peer, &hashes), (A, &vec![wtxid(2).hash()]));
        let outbounds = relay
            .finish_job(
                JobDone::FoundUnknown {
                    peer,
                    hashes,
                    unknown: Vec::new(),
                },
                paced,
            )
            .unwrap();
        assert!(outbounds.is_empty());
        assert!(relay.peers[&A].completed.contains(&wtxid(2).hash()));
        relay.receive_inv(A, &[wtxid(2)], paced);
        assert!(!relay.peers[&A].offers.keys.contains_key(&wtxid(2).hash()));

        assert_eq!(request(&mut relay, paced), Some((A, vec![wtxid(3).hash()])));
        assert_eq!(request(&mut relay, paced), None);
        let next_paced = paced + crate::p2p_bounds::OVERLOADED_PEER_TX_DELAY;
        assert_eq!(
            request(&mut relay, next_paced),
            Some((A, vec![wtxid(4).hash()]))
        );
    }

    #[test]
    fn relay_and_forcerelay_permissions_lift_ibd_hold_and_forcerelay_sends_zero_feefilter() {
        const C: PeerId = PeerId::new(3);
        let now = Instant::now();
        let mut relay = TxRelay::new(now);
        relay.add_peer_with_permissions(
            A,
            PeerProtocol::Wtxid,
            super::PeerDirection::Inbound,
            now,
            crate::net_permissions::NetPermissions::NONE,
        );
        relay.add_peer_with_permissions(
            B,
            PeerProtocol::Wtxid,
            super::PeerDirection::Inbound,
            now,
            crate::net_permissions::NetPermissions::RELAY,
        );
        relay.add_peer_with_permissions(
            C,
            PeerProtocol::Wtxid,
            super::PeerDirection::Inbound,
            now,
            crate::net_permissions::NetPermissions::FORCE_RELAY,
        );

        let ibd_conditions = Conditions {
            is_initial_download: true,
            min_sat_per_kvb: 1_000,
            now: now + std::time::Duration::from_secs(600),
        };
        let outbounds = relay.tick(&ibd_conditions, || 0);
        let fee_for = |peer: PeerId| {
            outbounds.iter().find_map(|(p, out)| match out {
                Outbound::FeeFilter(rate) if *p == peer => Some(*rate),
                _ => None,
            })
        };
        let money_max = u64::try_from(crate::transaction::MONEY_MAX).unwrap();
        assert_eq!(fee_for(A), Some(money_max));
        assert!(fee_for(B).unwrap() < money_max);
        assert_eq!(fee_for(C), Some(0));

        let tx_a = wtxid(11);
        let tx_b = wtxid(12);
        let tx_c = wtxid(13);
        relay.receive_inv(A, &[tx_a], ibd_conditions.now);
        relay.receive_inv(B, &[tx_b], ibd_conditions.now);
        relay.receive_inv(C, &[tx_c], ibd_conditions.now);

        let mut requested_peers = Vec::new();
        let req_conditions = Conditions {
            is_initial_download: true,
            min_sat_per_kvb: 1_000,
            now: ibd_conditions.now + std::time::Duration::from_secs(30),
        };
        while let Some(job) = relay.next_job(&req_conditions) {
            if let Job::FindUnknown { peer, .. } = job {
                requested_peers.push(peer);
            }
        }
        assert!(!requested_peers.contains(&A));
        assert!(requested_peers.contains(&B));
        assert!(requested_peers.contains(&C));
    }

    #[test]
    fn finish_accept_scopes_forget_by_outcome_and_preserves_honest_txid_tracking() {
        let now = Instant::now();
        let mut relay = TxRelay::new(now);
        relay.add_peer(
            A,
            PeerProtocol::WtxidPackagesV1,
            super::PeerDirection::Outbound,
            now,
        );
        relay.add_peer(
            B,
            PeerProtocol::WtxidPackagesV1,
            super::PeerDirection::Outbound,
            now,
        );
        let parent = transaction(hash(100), 0);
        let mut bad_inputs = parent.inputs().to_vec();
        bad_inputs[0].witness = crate::mempool_accept::support::witness(&[vec![2]]);
        let parent_bad = Transaction::new(2, bad_inputs, parent.outputs().to_vec(), 0).unwrap();
        assert_eq!(parent_bad.txid(), parent.txid());
        assert_ne!(parent_bad.wtxid(), parent.wtxid());

        let parent_txid = TxHash::Txid(parent.txid());
        let bad_wtxid = TxHash::Wtxid(parent_bad.wtxid());
        let deadline = now + crate::p2p_bounds::TX_REQUEST_TIMEOUT;

        let setup_in_flight = |relay: &mut TxRelay| {
            relay.requested.insert(parent_txid, deadline);
            relay
                .peers
                .get_mut(&A)
                .unwrap()
                .in_flight
                .insert(parent_txid, deadline);
            relay
                .peers
                .get_mut(&A)
                .unwrap()
                .offers
                .insert(bad_wtxid, now);
            relay
                .peers
                .get_mut(&A)
                .unwrap()
                .track_package_info_request(parent_bad.wtxid(), deadline);
            relay
                .peers
                .get_mut(&B)
                .unwrap()
                .offers
                .insert(parent_txid, now);
            relay.requested.insert(bad_wtxid, deadline);
            relay
                .peers
                .get_mut(&B)
                .unwrap()
                .in_flight
                .insert(bad_wtxid, deadline);
        };

        let low_fee = Err(Error::Reject(Reject::Detailed(
            crate::mempool_accept::RejectDetail::BelowMinRelayFee {
                fee_sats: 0,
                fee_sats_min: 100,
            },
        )));
        for outcome in [
            rule(Rule::NonStandardWitness),
            rule(Rule::MissingInputs),
            low_fee,
            Err(Error::Fault(Fault::Mempool(
                crate::mempool::Error::Oversized,
            ))),
        ] {
            relay.tip_changed();
            relay.orphanage.clear();
            relay.peers.get_mut(&A).unwrap().offers = super::Offers::default();
            relay.peers.get_mut(&A).unwrap().in_flight.clear();
            relay
                .peers
                .get_mut(&A)
                .unwrap()
                .package_info_requests
                .clear();
            relay.peers.get_mut(&B).unwrap().offers = super::Offers::default();
            relay.peers.get_mut(&B).unwrap().in_flight.clear();
            relay.requested.clear();

            setup_in_flight(&mut relay);
            let expected_err = matches!(outcome, Err(Error::Fault(_)));
            let received = super::Received::new(B, parent_bad.clone(), None);
            let res = relay.finish_accept(received, outcome, now);
            assert_eq!(res.is_err(), expected_err);

            assert!(!relay.requested.contains_key(&bad_wtxid));
            assert!(!relay.peers[&A].offers.keys.contains_key(&bad_wtxid));
            assert!(!relay.peers[&A].has_package_info_request(parent_bad.wtxid()));
            assert!(!relay.peers[&B].in_flight.contains_key(&bad_wtxid));
            assert!(!relay.peers[&B].offers.keys.contains_key(&parent_txid));
            assert!(!relay.peers[&B].in_flight.contains_key(&parent_txid));
            assert!(relay.requested.contains_key(&parent_txid));
            assert!(relay.peers[&A].in_flight.contains_key(&parent_txid));
        }

        relay.tip_changed();
        relay.peers.get_mut(&A).unwrap().offers = super::Offers::default();
        relay.peers.get_mut(&A).unwrap().in_flight.clear();
        relay.peers.get_mut(&B).unwrap().offers = super::Offers::default();
        relay.peers.get_mut(&B).unwrap().in_flight.clear();
        relay.requested.clear();
        relay.requested.insert(parent_txid, deadline);
        relay
            .peers
            .get_mut(&B)
            .unwrap()
            .in_flight
            .insert(parent_txid, deadline);
        relay
            .peers
            .get_mut(&A)
            .unwrap()
            .offers
            .insert(parent_txid, deadline);
        assert_eq!(
            relay.finish_accept(
                super::Received::new(B, parent_bad.clone(), None),
                rule(Rule::NonStandardWitness),
                now,
            ),
            Ok(())
        );
        assert!(!relay.peers[&B].in_flight.contains_key(&parent_txid));
        assert!(!relay.requested.contains_key(&parent_txid));
        assert_eq!(request(&mut relay, now), Some((A, vec![parent_txid])));

        for known_outcome in [Ok(()), rule(Rule::Known), rule(Rule::KnownWithOtherWitness)] {
            relay.requested.insert(parent_txid, deadline);
            relay
                .peers
                .get_mut(&A)
                .unwrap()
                .in_flight
                .insert(parent_txid, deadline);
            relay
                .peers
                .get_mut(&A)
                .unwrap()
                .offers
                .insert(parent_txid, now);
            let received = super::Received::new(B, parent.clone(), None);
            assert_eq!(relay.finish_accept(received, known_outcome, now), Ok(()));
            assert!(!relay.requested.contains_key(&parent_txid));
            assert!(!relay.peers[&A].in_flight.contains_key(&parent_txid));
            assert!(!relay.peers[&A].offers.keys.contains_key(&parent_txid));
        }
    }

    #[test]
    fn stripped_witness_rejection_releases_sender_txid_for_wtxid_peer_offer() {
        let now = Instant::now();
        let mut relay = relay(&[(A, IdKind::Txid), (B, IdKind::Wtxid)], now);
        let with_witness = transaction(hash(200), 0);
        let mut stripped_inputs = with_witness.inputs().to_vec();
        stripped_inputs[0].witness = crate::mempool_accept::support::witness(&[]);
        let stripped =
            Transaction::new(2, stripped_inputs, with_witness.outputs().to_vec(), 0).unwrap();
        assert_eq!(stripped.txid(), stripped.wtxid());
        assert_eq!(stripped.txid(), with_witness.txid());

        let txid_hash = TxHash::Txid(with_witness.txid());
        let later = now + super::TXID_REQUEST_DELAY;
        relay.receive_inv(
            A,
            &[TxEntry::Txid(with_witness.txid(), TxEncoding::Stripped)],
            now,
        );
        assert_eq!(request(&mut relay, later), Some((A, vec![txid_hash])));

        relay
            .peers
            .get_mut(&B)
            .unwrap()
            .offers
            .insert(txid_hash, later + crate::p2p_bounds::TX_REQUEST_TIMEOUT);
        assert!(
            relay
                .receive_transaction(A, stripped.clone(), None)
                .is_some()
        );
        finish_accept(&mut relay, &stripped, rule(Rule::NonStandardWitness), later);

        assert!(!relay.rejects.contains(&txid_hash));
        assert!(!relay.requested.contains_key(&txid_hash));
        assert_eq!(request(&mut relay, later), Some((B, vec![txid_hash])));
    }

    #[test]
    fn eviction_credits_only_peers_whose_transactions_were_accepted() {
        let parent = transaction(hash(300), 0);
        let child = transaction(parent.txid(), 0);
        let received = || Box::new(super::Received::new(A, parent.clone(), None));
        let single = JobDone::Accepted(received(), Ok(()));
        assert_eq!(single.accepted_peers(), [Some(A), None]);
        let known = JobDone::Accepted(received(), Err(Error::Reject(Reject::Rule(Rule::Known))));
        assert_eq!(known.accepted_peers(), [None, None]);
        let package = |peer, accepted_txids| JobDone::PackageAccepted {
            parent: received(),
            child: Box::new(super::Received::new(peer, child.clone(), None)),
            attempts_remaining: 1,
            result: Ok(crate::mempool_accept::PackageResult::Evaluated {
                tx_results: Vec::new(),
                replaced_transactions: Vec::new(),
                accepted_txids,
            }),
        };
        assert_eq!(package(B, vec![]).accepted_peers(), [None, None]);
        assert_eq!(
            package(B, vec![parent.txid()]).accepted_peers(),
            [Some(A), None]
        );
        assert_eq!(
            package(B, vec![child.txid()]).accepted_peers(),
            [None, Some(B)]
        );
        assert_eq!(
            package(B, vec![parent.txid(), child.txid()]).accepted_peers(),
            [Some(A), Some(B)]
        );
        assert_eq!(
            package(A, vec![parent.txid(), child.txid()]).accepted_peers(),
            [Some(A), None]
        );
    }

    #[test]
    fn finish_package_accept_forgets_only_accepted_transactions() {
        let now = Instant::now();
        let mut relay = two_peers(now);
        let parent = transaction(hash(300), 0);
        let child = transaction(parent.txid(), 0);
        let parent_txid = TxHash::Txid(parent.txid());
        let child_txid = TxHash::Txid(child.txid());
        let deadline = now + crate::p2p_bounds::TX_REQUEST_TIMEOUT;

        let arm_peer_a = |relay: &mut TxRelay| {
            relay.requested.insert(parent_txid, deadline);
            relay.requested.insert(child_txid, deadline);
            relay
                .peers
                .get_mut(&A)
                .unwrap()
                .in_flight
                .insert(parent_txid, deadline);
            relay
                .peers
                .get_mut(&A)
                .unwrap()
                .in_flight
                .insert(child_txid, deadline);
        };

        arm_peer_a(&mut relay);
        let fault = Fault::Mempool(crate::mempool::Error::Oversized);
        assert_eq!(
            relay.finish_package_accept(
                super::Received::new(B, parent.clone(), None),
                super::Received::new(B, child.clone(), None),
                1,
                Err(fault),
                now,
            ),
            Err(fault)
        );
        assert!(relay.peers[&A].in_flight.contains_key(&parent_txid));
        assert!(relay.peers[&A].in_flight.contains_key(&child_txid));

        let fee = crate::transaction::Amount::from_satoshis(100).unwrap();
        let tested = crate::mempool_accept::Tested {
            fee,
            modified_fee_sats: fee.satoshis(),
            virtual_size: 100,
        };
        let parent_only_accepted = crate::mempool_accept::PackageResult::Evaluated {
            tx_results: vec![
                crate::mempool_accept::PackageTxResult {
                    txid: parent.txid(),
                    wtxid: parent.wtxid(),
                    outcome: crate::mempool_accept::PackageTxOutcome::Accepted {
                        tested,
                        effective_fee_sats: fee.satoshis(),
                        effective_vsize: 100,
                        effective_includes: vec![parent.wtxid()],
                    },
                },
                crate::mempool_accept::PackageTxResult {
                    txid: child.txid(),
                    wtxid: child.wtxid(),
                    outcome: crate::mempool_accept::PackageTxOutcome::Rejected(
                        crate::mempool_accept::PackageTxReject::Policy(Reject::Rule(
                            Rule::NonStandardWitness,
                        )),
                    ),
                },
            ],
            replaced_transactions: Vec::new(),
            accepted_txids: vec![parent.txid()],
        };
        assert_eq!(
            relay.finish_package_accept(
                super::Received::new(B, parent.clone(), None),
                super::Received::new(B, child.clone(), None),
                1,
                Ok(parent_only_accepted),
                now,
            ),
            Ok(())
        );
        assert!(!relay.peers[&A].in_flight.contains_key(&parent_txid));
        assert!(!relay.requested.contains_key(&parent_txid));
        assert!(relay.peers[&A].in_flight.contains_key(&child_txid));
        assert!(relay.requested.contains_key(&child_txid));

        arm_peer_a(&mut relay);
        let child_only_accepted = crate::mempool_accept::PackageResult::Evaluated {
            tx_results: vec![
                crate::mempool_accept::PackageTxResult {
                    txid: parent.txid(),
                    wtxid: parent.wtxid(),
                    outcome: crate::mempool_accept::PackageTxOutcome::Rejected(
                        crate::mempool_accept::PackageTxReject::Policy(Reject::Rule(
                            Rule::NonStandardWitness,
                        )),
                    ),
                },
                crate::mempool_accept::PackageTxResult {
                    txid: child.txid(),
                    wtxid: child.wtxid(),
                    outcome: crate::mempool_accept::PackageTxOutcome::AlreadyInMempool { tested },
                },
            ],
            replaced_transactions: Vec::new(),
            accepted_txids: Vec::new(),
        };
        assert_eq!(
            relay.finish_package_accept(
                super::Received::new(B, parent.clone(), None),
                super::Received::new(B, child.clone(), None),
                1,
                Ok(child_only_accepted),
                now,
            ),
            Ok(())
        );
        assert!(relay.peers[&A].in_flight.contains_key(&parent_txid));
        assert!(relay.requested.contains_key(&parent_txid));
        assert!(!relay.peers[&A].in_flight.contains_key(&child_txid));
        assert!(!relay.requested.contains_key(&child_txid));

        arm_peer_a(&mut relay);
        let both_accepted = crate::mempool_accept::PackageResult::Evaluated {
            tx_results: vec![
                crate::mempool_accept::PackageTxResult {
                    txid: parent.txid(),
                    wtxid: parent.wtxid(),
                    outcome: crate::mempool_accept::PackageTxOutcome::Accepted {
                        tested,
                        effective_fee_sats: fee.satoshis(),
                        effective_vsize: 100,
                        effective_includes: vec![parent.wtxid(), child.wtxid()],
                    },
                },
                crate::mempool_accept::PackageTxResult {
                    txid: child.txid(),
                    wtxid: child.wtxid(),
                    outcome: crate::mempool_accept::PackageTxOutcome::Accepted {
                        tested,
                        effective_fee_sats: fee.satoshis(),
                        effective_vsize: 100,
                        effective_includes: vec![parent.wtxid(), child.wtxid()],
                    },
                },
            ],
            replaced_transactions: Vec::new(),
            accepted_txids: vec![parent.txid(), child.txid()],
        };
        assert_eq!(
            relay.finish_package_accept(
                super::Received::new(B, parent, None),
                super::Received::new(B, child, None),
                1,
                Ok(both_accepted),
                now,
            ),
            Ok(())
        );
        assert!(!relay.peers[&A].in_flight.contains_key(&parent_txid));
        assert!(!relay.peers[&A].in_flight.contains_key(&child_txid));
        assert!(relay.requested.is_empty());
    }

    #[test]
    fn finish_package_accept_does_not_reject_txid_for_stripped_witness_script_failure() {
        let now = Instant::now();
        let mut relay = relay(&[(A, IdKind::Txid), (B, IdKind::Wtxid)], now);
        let parent_with_witness = transaction(hash(350), 0);
        let mut stripped_parent_inputs = parent_with_witness.inputs().to_vec();
        stripped_parent_inputs[0].witness = crate::mempool_accept::support::witness(&[]);
        let stripped_parent = Transaction::new(
            2,
            stripped_parent_inputs,
            parent_with_witness.outputs().to_vec(),
            0,
        )
        .unwrap();
        assert_eq!(stripped_parent.txid(), stripped_parent.wtxid());

        let child_with_witness = transaction(stripped_parent.txid(), 0);
        let mut stripped_child_inputs = child_with_witness.inputs().to_vec();
        stripped_child_inputs[0].witness = crate::mempool_accept::support::witness(&[]);
        let stripped_child = Transaction::new(
            2,
            stripped_child_inputs,
            child_with_witness.outputs().to_vec(),
            0,
        )
        .unwrap();
        assert_eq!(stripped_child.txid(), stripped_child.wtxid());

        let parent_txid = TxHash::Txid(stripped_parent.txid());
        let child_txid = TxHash::Txid(stripped_child.txid());
        let deadline = now + crate::p2p_bounds::TX_REQUEST_TIMEOUT;
        relay.requested.insert(parent_txid, deadline);
        relay
            .peers
            .get_mut(&B)
            .unwrap()
            .offers
            .insert(parent_txid, deadline);
        relay
            .peers
            .get_mut(&B)
            .unwrap()
            .offers
            .insert(child_txid, now);

        let failed_parent_script = crate::mempool_accept::PackageResult::Evaluated {
            tx_results: vec![
                crate::mempool_accept::PackageTxResult {
                    txid: stripped_parent.txid(),
                    wtxid: stripped_parent.wtxid(),
                    outcome: crate::mempool_accept::PackageTxOutcome::Rejected(
                        crate::mempool_accept::PackageTxReject::Policy(Reject::Rule(
                            Rule::NonStandardWitness,
                        )),
                    ),
                },
                crate::mempool_accept::PackageTxResult {
                    txid: stripped_child.txid(),
                    wtxid: stripped_child.wtxid(),
                    outcome: crate::mempool_accept::PackageTxOutcome::Rejected(
                        crate::mempool_accept::PackageTxReject::Policy(Reject::Rule(
                            Rule::NonStandardWitness,
                        )),
                    ),
                },
            ],
            replaced_transactions: Vec::new(),
            accepted_txids: Vec::new(),
        };
        assert_eq!(
            relay.finish_package_accept(
                super::Received::new(A, stripped_parent, None),
                super::Received::new(A, stripped_child, None),
                1,
                Ok(failed_parent_script),
                now,
            ),
            Ok(())
        );
        assert!(!relay.rejects.contains(&parent_txid));
        assert!(!relay.rejects.contains(&child_txid));
        assert!(!relay.requested.contains_key(&parent_txid));
        assert_eq!(
            request(&mut relay, now),
            Some((B, vec![child_txid, parent_txid]))
        );
    }

    #[test]
    fn low_fee_non_segwit_rejection_does_not_re_request_from_other_txid_peers() {
        const C: PeerId = PeerId::new(3);
        let now = Instant::now();
        let mut relay = relay(
            &[(A, IdKind::Txid), (B, IdKind::Txid), (C, IdKind::Wtxid)],
            now,
        );
        let with_witness = transaction(hash(400), 0);
        let mut stripped_inputs = with_witness.inputs().to_vec();
        stripped_inputs[0].witness = crate::mempool_accept::support::witness(&[]);
        let low_fee_tx =
            Transaction::new(2, stripped_inputs, with_witness.outputs().to_vec(), 0).unwrap();
        assert_eq!(low_fee_tx.txid(), low_fee_tx.wtxid());

        let txid_hash = TxHash::Txid(low_fee_tx.txid());
        let inv = TxEntry::Txid(low_fee_tx.txid(), TxEncoding::Stripped);
        let later = now + super::TXID_REQUEST_DELAY;
        relay.receive_inv(A, &[inv], now);
        relay.receive_inv(B, &[inv], now);
        assert_eq!(request(&mut relay, later), Some((A, vec![txid_hash])));
        assert_eq!(request(&mut relay, later), None);

        assert!(
            relay
                .receive_transaction(A, low_fee_tx.clone(), None)
                .is_some()
        );
        let low_fee = Err(Error::Reject(Reject::Detailed(
            crate::mempool_accept::RejectDetail::BelowMinRelayFee {
                fee_sats: 0,
                fee_sats_min: 100,
            },
        )));
        finish_accept(&mut relay, &low_fee_tx, low_fee, later);

        assert!(relay.fee_rejects.contains(&txid_hash));
        assert!(!relay.requested.contains_key(&txid_hash));
        assert_eq!(request(&mut relay, later), None);

        let child = transaction(low_fee_tx.txid(), 0);
        relay.keep_orphan(super::Received::new(C, child, None), later);
        assert_eq!(request(&mut relay, later), Some((C, vec![txid_hash])));
    }

    #[test]
    fn keep_orphan_delays_inbound_parents_and_skips_unretained_or_non_1p1c_fee_rejects() {
        let now = Instant::now();
        let mut relay = TxRelay::new(now);
        relay.add_peer(A, PeerProtocol::Wtxid, super::PeerDirection::Inbound, now);
        relay.add_peer(B, PeerProtocol::Wtxid, super::PeerDirection::Outbound, now);

        let inbound_child = transaction(hash(500), 0);
        let inbound_parent = TxHash::Txid(hash(500));
        relay.keep_orphan(super::Received::new(A, inbound_child, None), now);
        assert_eq!(request(&mut relay, now), None);
        assert_eq!(
            request(&mut relay, now + super::NONPREFERRED_REQUEST_DELAY),
            Some((A, vec![inbound_parent]))
        );

        let outbound_child = transaction(hash(501), 0);
        let outbound_parent = TxHash::Txid(hash(501));
        relay.keep_orphan(super::Received::new(B, outbound_child, None), now);
        assert_eq!(request(&mut relay, now), Some((B, vec![outbound_parent])));

        let too_heavy_small = transaction(hash(502), 0);
        let too_heavy = Transaction::new(
            2,
            too_heavy_small.inputs().to_vec(),
            vec![crate::transaction::TxOut {
                value: 1_000,
                script_pubkey: vec![0x51; crate::policy::STANDARD_TX_WEIGHT_MAX / 4],
            }],
            0,
        )
        .unwrap();
        let heavy_parent = TxHash::Txid(hash(502));
        relay.keep_orphan(super::Received::new(B, too_heavy, None), now);
        assert!(!relay.peers[&B].offers.keys.contains_key(&heavy_parent));

        let fee_parent_one = hash(503);
        let fee_parent_two = hash(504);
        let fresh_parent = hash(505);
        relay.fee_rejects.insert(TxHash::Txid(fee_parent_one));
        relay.fee_rejects.insert(TxHash::Txid(fee_parent_two));
        let multi_fee_child = Transaction::new(
            2,
            vec![
                crate::transaction::TxIn {
                    previous_output: crate::transaction::OutPoint {
                        txid: fee_parent_one,
                        vout: 0,
                    },
                    script_sig: Vec::new(),
                    sequence: u32::MAX,
                    witness: crate::mempool_accept::support::witness(&[vec![1]]),
                },
                crate::transaction::TxIn {
                    previous_output: crate::transaction::OutPoint {
                        txid: fee_parent_two,
                        vout: 0,
                    },
                    script_sig: Vec::new(),
                    sequence: u32::MAX,
                    witness: crate::mempool_accept::support::witness(&[vec![2]]),
                },
                crate::transaction::TxIn {
                    previous_output: crate::transaction::OutPoint {
                        txid: fresh_parent,
                        vout: 0,
                    },
                    script_sig: Vec::new(),
                    sequence: u32::MAX,
                    witness: crate::mempool_accept::support::witness(&[vec![3]]),
                },
            ],
            vec![crate::transaction::TxOut {
                value: 1_000,
                script_pubkey: vec![0x51],
            }],
            0,
        )
        .unwrap();
        relay.keep_orphan(super::Received::new(B, multi_fee_child, None), now);
        assert!(
            !relay.peers[&B]
                .offers
                .keys
                .contains_key(&TxHash::Txid(fee_parent_one))
        );
        assert!(
            !relay.peers[&B]
                .offers
                .keys
                .contains_key(&TxHash::Txid(fee_parent_two))
        );
        assert!(
            relay.peers[&B]
                .offers
                .keys
                .contains_key(&TxHash::Txid(fresh_parent))
        );
    }

    #[test]
    fn orphanage_indexes_stay_consistent_across_witness_variants_and_removals() {
        let now = Instant::now();
        let mut relay = two_peers(now);
        let parent_txid = hash(510);
        let variant_one = transaction(parent_txid, 0);
        let mut variant_two_inputs = variant_one.inputs().to_vec();
        variant_two_inputs[0].witness = crate::mempool_accept::support::witness(&[vec![9]]);
        let variant_two =
            Transaction::new(2, variant_two_inputs, variant_one.outputs().to_vec(), 0).unwrap();
        assert_eq!(variant_one.txid(), variant_two.txid());
        assert_ne!(variant_one.wtxid(), variant_two.wtxid());

        relay.keep_orphan(super::Received::new(A, variant_one.clone(), None), now);
        relay.keep_orphan(super::Received::new(B, variant_two.clone(), None), now);
        assert_eq!(relay.orphanage.len(), 2);
        assert!(relay.orphanage.contains(TxHash::Txid(variant_one.txid())));
        assert!(relay.orphanage.contains(TxHash::Wtxid(variant_one.wtxid())));
        assert!(relay.orphanage.contains(TxHash::Wtxid(variant_two.wtxid())));
        assert!(relay.orphanage.needs_parent(TxHash::Txid(parent_txid)));

        relay.remove_peer(A, now);
        assert_eq!(relay.orphanage.len(), 1);
        assert!(relay.orphanage.contains(TxHash::Txid(variant_two.txid())));
        assert!(!relay.orphanage.contains(TxHash::Wtxid(variant_one.wtxid())));
        assert!(relay.orphanage.contains(TxHash::Wtxid(variant_two.wtxid())));
        assert!(relay.orphanage.needs_parent(TxHash::Txid(parent_txid)));

        let taken = relay.orphanage.take_children(parent_txid);
        assert_eq!(taken.len(), 1);
        assert_eq!(taken[0].received.wtxid, variant_two.wtxid());
        assert!(relay.orphanage.is_empty());
        assert!(!relay.orphanage.contains(TxHash::Txid(variant_two.txid())));
        assert!(!relay.orphanage.needs_parent(TxHash::Txid(parent_txid)));

        let duplicate_parent = hash(511);
        let duplicate_inputs_child = Transaction::new(
            2,
            vec![
                crate::transaction::TxIn {
                    previous_output: crate::transaction::OutPoint {
                        txid: duplicate_parent,
                        vout: 0,
                    },
                    script_sig: Vec::new(),
                    sequence: u32::MAX,
                    witness: crate::mempool_accept::support::witness(&[vec![1]]),
                },
                crate::transaction::TxIn {
                    previous_output: crate::transaction::OutPoint {
                        txid: duplicate_parent,
                        vout: 1,
                    },
                    script_sig: Vec::new(),
                    sequence: u32::MAX,
                    witness: crate::mempool_accept::support::witness(&[vec![2]]),
                },
            ],
            vec![crate::transaction::TxOut {
                value: 1_000,
                script_pubkey: vec![0x51],
            }],
            0,
        )
        .unwrap();
        relay.keep_orphan(
            super::Received::new(B, duplicate_inputs_child.clone(), None),
            now,
        );
        assert_eq!(relay.orphanage.len(), 1);
        assert!(relay.orphanage.needs_parent(TxHash::Txid(duplicate_parent)));
        let taken_duplicate = relay.orphanage.take_children(duplicate_parent);
        assert_eq!(taken_duplicate.len(), 1);
        assert_eq!(
            taken_duplicate[0].received.wtxid,
            duplicate_inputs_child.wtxid()
        );
        assert!(relay.orphanage.is_empty());
        assert!(!relay.orphanage.needs_parent(TxHash::Txid(duplicate_parent)));

        let disconnected = PeerId::new(99);
        let disconnected_child = transaction(hash(512), 0);
        relay.keep_orphan(
            super::Received::new(disconnected, disconnected_child, None),
            now,
        );
        assert!(relay.orphanage.is_empty());
    }

    #[test]
    fn receive_transaction_marks_completed_and_blocks_repeat_inv_after_reject_and_orphan_eviction()
    {
        let now = Instant::now();
        let mut relay = two_peers(now);

        let with_witness = transaction(hash(410), 0);
        let mut stripped_inputs = with_witness.inputs().to_vec();
        stripped_inputs[0].witness = crate::mempool_accept::support::witness(&[]);
        let stripped =
            Transaction::new(2, stripped_inputs, with_witness.outputs().to_vec(), 0).unwrap();
        assert_eq!(stripped.txid(), stripped.wtxid());

        let stripped_wtxid = TxHash::Wtxid(stripped.wtxid());
        let stripped_txid = TxHash::Txid(stripped.txid());
        let stripped_inv = [TxEntry::Wtxid(stripped.wtxid())];
        relay.receive_inv(A, &stripped_inv, now);
        assert_eq!(request(&mut relay, now), Some((A, vec![stripped_wtxid])));
        assert!(
            relay
                .receive_transaction(A, stripped.clone(), None)
                .is_some()
        );
        assert!(relay.peers[&A].completed.contains(&stripped_wtxid));
        assert!(!relay.peers[&A].completed.contains(&stripped_txid));

        finish_accept(&mut relay, &stripped, rule(Rule::NonStandardWitness), now);
        assert!(relay.rejects.contains(&stripped_wtxid));
        assert!(!relay.rejects.contains(&stripped_txid));

        let after_backoff = now + crate::p2p_bounds::OVERLOADED_PEER_TX_DELAY;
        relay.receive_inv(A, &stripped_inv, after_backoff);
        assert_eq!(request(&mut relay, after_backoff), None);

        relay.receive_inv(B, &stripped_inv, after_backoff);
        assert_eq!(request(&mut relay, after_backoff), None);

        relay.tip_changed();
        assert!(!relay.rejects.contains(&stripped_wtxid));
        relay.receive_inv(A, &stripped_inv, after_backoff);
        assert_eq!(request(&mut relay, after_backoff), None);

        let make_large_orphan = |seed: u32| {
            let parent = hash(seed);
            Transaction::new(
                2,
                vec![crate::transaction::TxIn {
                    previous_output: crate::transaction::OutPoint {
                        txid: parent,
                        vout: 0,
                    },
                    script_sig: Vec::new(),
                    sequence: u32::MAX,
                    witness: crate::mempool_accept::support::witness(&[vec![1]]),
                }],
                vec![crate::transaction::TxOut {
                    value: 1_000,
                    script_pubkey: vec![0x51; 62_450],
                }],
                0,
            )
            .unwrap()
        };
        let orphan_a = make_large_orphan(411);
        let orphan_b = make_large_orphan(412);
        assert!(
            orphan_a.weight() + orphan_b.weight()
                > crate::p2p_bounds::ORPHAN_RESERVED_WEIGHT_PER_PEER
        );

        let orphan_a_wtxid = TxHash::Wtxid(orphan_a.wtxid());
        let orphan_b_wtxid = TxHash::Wtxid(orphan_b.wtxid());
        relay.receive_inv(A, &[TxEntry::Wtxid(orphan_a.wtxid())], after_backoff);
        assert_eq!(
            request(&mut relay, after_backoff),
            Some((A, vec![orphan_a_wtxid]))
        );
        assert!(
            relay
                .receive_transaction(A, orphan_a.clone(), None)
                .is_some()
        );
        assert!(relay.peers[&A].completed.contains(&orphan_a_wtxid));
        finish_accept(
            &mut relay,
            &orphan_a,
            rule(Rule::MissingInputs),
            after_backoff,
        );
        assert!(relay.orphanage.contains(orphan_a_wtxid));

        let parent_a_txid = orphan_a.inputs()[0].previous_output.txid;
        assert_eq!(
            request(&mut relay, after_backoff),
            Some((A, vec![TxHash::Txid(parent_a_txid)]))
        );
        relay.receive_not_found(
            A,
            &[TxEntry::Txid(parent_a_txid, TxEncoding::Witness)],
            after_backoff,
        );

        relay.receive_inv(A, &[TxEntry::Wtxid(orphan_b.wtxid())], after_backoff);
        assert_eq!(
            request(&mut relay, after_backoff),
            Some((A, vec![orphan_b_wtxid]))
        );
        assert!(
            relay
                .receive_transaction(A, orphan_b.clone(), None)
                .is_some()
        );
        assert!(relay.peers[&A].completed.contains(&orphan_b_wtxid));
        finish_accept(
            &mut relay,
            &orphan_b,
            rule(Rule::MissingInputs),
            after_backoff,
        );
        assert!(!relay.orphanage.contains(orphan_a_wtxid));
        assert!(relay.orphanage.contains(orphan_b_wtxid));

        let parent_b_txid = orphan_b.inputs()[0].previous_output.txid;
        assert_eq!(
            request(&mut relay, after_backoff),
            Some((A, vec![TxHash::Txid(parent_b_txid)]))
        );
        relay.receive_not_found(
            A,
            &[TxEntry::Txid(parent_b_txid, TxEncoding::Witness)],
            after_backoff,
        );

        relay.receive_inv(A, &[TxEntry::Wtxid(orphan_a.wtxid())], after_backoff);
        assert_eq!(request(&mut relay, after_backoff), None);
    }

    #[test]
    fn finish_package_accept_caches_wtxid_for_stripped_witness_script_failure() {
        let now = Instant::now();
        let mut relay = relay(&[(A, IdKind::Txid), (B, IdKind::Wtxid)], now);
        let parent_with_witness = transaction(hash(420), 0);
        let mut stripped_parent_inputs = parent_with_witness.inputs().to_vec();
        stripped_parent_inputs[0].witness = crate::mempool_accept::support::witness(&[]);
        let stripped_parent = Transaction::new(
            2,
            stripped_parent_inputs,
            parent_with_witness.outputs().to_vec(),
            0,
        )
        .unwrap();
        let child_with_witness = transaction(stripped_parent.txid(), 0);
        let mut stripped_child_inputs = child_with_witness.inputs().to_vec();
        stripped_child_inputs[0].witness = crate::mempool_accept::support::witness(&[]);
        let stripped_child = Transaction::new(
            2,
            stripped_child_inputs,
            child_with_witness.outputs().to_vec(),
            0,
        )
        .unwrap();

        let failed_package = crate::mempool_accept::PackageResult::Evaluated {
            tx_results: vec![
                crate::mempool_accept::PackageTxResult {
                    txid: stripped_parent.txid(),
                    wtxid: stripped_parent.wtxid(),
                    outcome: crate::mempool_accept::PackageTxOutcome::Rejected(
                        crate::mempool_accept::PackageTxReject::Policy(Reject::Rule(
                            Rule::NonStandardWitness,
                        )),
                    ),
                },
                crate::mempool_accept::PackageTxResult {
                    txid: stripped_child.txid(),
                    wtxid: stripped_child.wtxid(),
                    outcome: crate::mempool_accept::PackageTxOutcome::Rejected(
                        crate::mempool_accept::PackageTxReject::Policy(Reject::Rule(
                            Rule::NonStandardWitness,
                        )),
                    ),
                },
            ],
            replaced_transactions: Vec::new(),
            accepted_txids: Vec::new(),
        };
        assert_eq!(
            relay.finish_package_accept(
                super::Received::new(A, stripped_parent.clone(), None),
                super::Received::new(A, stripped_child.clone(), None),
                1,
                Ok(failed_package),
                now,
            ),
            Ok(())
        );
        assert!(
            relay
                .rejects
                .contains(&TxHash::Wtxid(stripped_parent.wtxid()))
        );
        assert!(
            relay
                .rejects
                .contains(&TxHash::Wtxid(stripped_child.wtxid()))
        );
        assert!(
            !relay
                .rejects
                .contains(&TxHash::Txid(stripped_parent.txid()))
        );
        assert!(!relay.rejects.contains(&TxHash::Txid(stripped_child.txid())));
    }

    #[test]
    fn txid_peer_fee_rejected_parent_requeues_for_orphan_1p1c_while_blocking_repeat_inv() {
        let now = Instant::now();
        let low_fee = Err(Error::Reject(Reject::Detailed(
            crate::mempool_accept::RejectDetail::BelowMinRelayFee {
                fee_sats: 0,
                fee_sats_min: 100,
            },
        )));

        for parent in [legacy_transaction(hash(430)), transaction(hash(431), 0)] {
            let mut relay = relay(&[(A, IdKind::Txid)], now);
            let parent_txid = TxHash::Txid(parent.txid());
            let parent_inv = [TxEntry::Txid(parent.txid(), TxEncoding::Stripped)];
            relay.receive_inv(A, &parent_inv, now);
            assert_eq!(request(&mut relay, now), Some((A, vec![parent_txid])));
            assert!(relay.receive_transaction(A, parent.clone(), None).is_some());
            assert!(relay.peers[&A].completed.contains(&parent_txid));
            finish_accept(&mut relay, &parent, low_fee, now);
            assert!(relay.peers[&A].completed.is_fee_rejected(&parent_txid));

            let after_backoff = now + crate::p2p_bounds::OVERLOADED_PEER_TX_DELAY;
            relay.receive_inv(A, &parent_inv, after_backoff);
            assert_eq!(request(&mut relay, after_backoff), None);

            let child = transaction(parent.txid(), 0);
            relay.keep_orphan(super::Received::new(A, child.clone(), None), after_backoff);
            assert!(!relay.peers[&A].completed.contains(&parent_txid));
            assert_eq!(
                request(&mut relay, after_backoff),
                Some((A, vec![parent_txid]))
            );

            assert!(relay.receive_transaction(A, parent.clone(), None).is_some());
            assert!(relay.peers[&A].completed.contains(&parent_txid));
            assert!(!relay.peers[&A].completed.is_fee_rejected(&parent_txid));
            finish_accept(&mut relay, &parent, low_fee, after_backoff);

            let Some(Job::AcceptPackage {
                parent: queued_parent,
                child: queued_child,
                ..
            }) = relay.next_job(&conditions(after_backoff))
            else {
                panic!("expected 1p1c package job");
            };
            assert_eq!(queued_parent.transaction, parent);
            assert_eq!(queued_child.transaction, child);
        }
    }

    #[test]
    fn wtxid_peer_requeues_fee_rejected_parent_for_second_child_and_notfound_finalizes() {
        let now = Instant::now();
        let mut relay = TxRelay::new(now);
        relay.add_peer(
            A,
            PeerProtocol::WtxidPackagesV1,
            super::PeerDirection::Outbound,
            now,
        );
        relay.add_peer(
            B,
            PeerProtocol::WtxidPackagesV1,
            super::PeerDirection::Outbound,
            now,
        );

        let parent = transaction(hash(440), 0);
        let parent_txid = TxHash::Txid(parent.txid());
        let child_one = transaction(parent.txid(), 0);
        let child_two = transaction(parent.txid(), 1);
        let child_three = transaction(parent.txid(), 2);
        let low_fee_detail =
            Reject::Detailed(crate::mempool_accept::RejectDetail::BelowMinRelayFee {
                fee_sats: 0,
                fee_sats_min: 100,
            });

        relay.keep_orphan(super::Received::new(A, child_one.clone(), None), now);
        assert_eq!(request(&mut relay, now), Some((A, vec![parent_txid])));
        assert!(relay.receive_transaction(A, parent.clone(), None).is_some());
        finish_accept(&mut relay, &parent, Err(Error::Reject(low_fee_detail)), now);
        let Some(Job::AcceptPackage {
            parent: queued_parent,
            child: queued_child,
            attempts_remaining,
        }) = relay.next_job(&conditions(now))
        else {
            panic!("expected first 1p1c package job");
        };
        let failed_package = crate::mempool_accept::PackageResult::Evaluated {
            tx_results: vec![
                crate::mempool_accept::PackageTxResult {
                    txid: parent.txid(),
                    wtxid: parent.wtxid(),
                    outcome: crate::mempool_accept::PackageTxOutcome::Rejected(
                        crate::mempool_accept::PackageTxReject::Policy(low_fee_detail),
                    ),
                },
                crate::mempool_accept::PackageTxResult {
                    txid: child_one.txid(),
                    wtxid: child_one.wtxid(),
                    outcome: crate::mempool_accept::PackageTxOutcome::Rejected(
                        crate::mempool_accept::PackageTxReject::Policy(Reject::Rule(Rule::Dust)),
                    ),
                },
            ],
            replaced_transactions: Vec::new(),
            accepted_txids: Vec::new(),
        };
        assert_eq!(
            relay.finish_job(
                JobDone::PackageAccepted {
                    parent: queued_parent,
                    child: queued_child,
                    attempts_remaining,
                    result: Ok(failed_package),
                },
                now,
            ),
            Ok(Vec::new())
        );
        assert!(relay.peers[&A].completed.is_fee_rejected(&parent_txid));

        let after_backoff = now + crate::p2p_bounds::OVERLOADED_PEER_TX_DELAY;
        relay.keep_orphan(
            super::Received::new(B, child_two.clone(), None),
            after_backoff,
        );
        assert_eq!(
            request(&mut relay, after_backoff),
            Some((B, vec![parent_txid]))
        );
        relay.receive_not_found(
            B,
            &[TxEntry::Txid(parent.txid(), TxEncoding::Witness)],
            after_backoff,
        );

        relay.receive_ancpkginfo(
            A,
            crate::protocol::AncPkgInfo::new(child_two.wtxid()),
            after_backoff,
        );
        assert_eq!(
            request(&mut relay, after_backoff),
            Some((A, vec![parent_txid]))
        );
        relay.receive_not_found(
            A,
            &[TxEntry::Txid(parent.txid(), TxEncoding::Witness)],
            after_backoff,
        );
        assert!(relay.peers[&A].completed.contains(&parent_txid));
        assert!(!relay.peers[&A].completed.is_fee_rejected(&parent_txid));

        relay.keep_orphan(super::Received::new(A, child_three, None), after_backoff);
        assert_eq!(request(&mut relay, after_backoff), None);
    }

    #[test]
    fn serve_job_runs_independently_of_accept_and_request_queues() {
        let now = Instant::now();
        let mut relay = two_peers(now);
        relay.tick(&conditions(now), || 0);
        for peer in relay.peers.values_mut() {
            peer.next_fee_filter = now + MINUTE;
        }
        let tx = transaction(hash(500), 0);
        relay.receive_inv(A, &[TxEntry::Wtxid(tx.wtxid()), wtxid(501)], now);
        assert!(request(&mut relay, now).is_some());
        assert!(relay.receive_transaction(A, tx, None).is_some());
        relay.receive_get_data(B, vec![wtxid(502)]);

        assert_eq!(
            relay.next_wake(
                now,
                super::ActiveJobs {
                    relay: true,
                    serve: false,
                },
            ),
            Some(now + super::SERVE_RETRY)
        );
        let serve = relay
            .next_serve_job(|_| true)
            .expect("serve job should not wait behind accept or request work");
        assert_eq!(serve.peer, B);
        assert_eq!(serve.entries, vec![wtxid(502)]);
        assert!(matches!(
            relay.next_job(&conditions(now)),
            Some(Job::Accept(_))
        ));
    }

    #[test]
    fn per_peer_accept_queues_drain_round_robin_and_release_on_disconnect() {
        let now = Instant::now();
        let mut relay = two_peers(now);
        let a_txs: Vec<Transaction> = (0..3_u32).map(|i| transaction(hash(600), i)).collect();
        let b_txs: Vec<Transaction> = (0..2_u32).map(|i| transaction(hash(601), i)).collect();
        let a_entries: Vec<TxEntry> = a_txs.iter().map(|tx| TxEntry::Wtxid(tx.wtxid())).collect();
        let b_entries: Vec<TxEntry> = b_txs.iter().map(|tx| TxEntry::Wtxid(tx.wtxid())).collect();
        relay.receive_inv(A, &a_entries, now);
        relay.receive_inv(B, &b_entries, now);
        assert_eq!(
            request(&mut relay, now),
            Some((A, a_entries.iter().copied().map(TxEntry::hash).collect()))
        );
        assert_eq!(
            request(&mut relay, now),
            Some((B, b_entries.iter().copied().map(TxEntry::hash).collect()))
        );
        for tx in &a_txs {
            assert!(relay.receive_transaction(A, tx.clone(), None).is_some());
        }
        for tx in &b_txs {
            assert!(relay.receive_transaction(B, tx.clone(), None).is_some());
        }

        let mut order = Vec::new();
        while let Some(Job::Accept(received)) = relay.next_job(&conditions(now)) {
            order.push(received.from);
            relay
                .finish_job(JobDone::Accepted(received, Ok(())), now)
                .unwrap();
        }
        assert_eq!(order, vec![A, B, A, B, A]);

        let orphan_tx = transaction(hash(602), 0);
        let orphan_entry = TxEntry::Wtxid(orphan_tx.wtxid());
        relay.receive_inv(A, &[orphan_entry], now);
        relay.receive_inv(B, &[orphan_entry], now);
        assert_eq!(
            request(&mut relay, now),
            Some((A, vec![orphan_entry.hash()]))
        );
        assert!(relay.receive_transaction(A, orphan_tx, None).is_some());
        relay.remove_peer(A, now);
        assert!(!relay.requested.contains_key(&orphan_entry.hash()));
        assert_eq!(
            request(&mut relay, now),
            Some((B, vec![orphan_entry.hash()]))
        );
    }

    #[test]
    fn rejection_backoff_persists_across_empty_in_flight_and_excludes_orphans_and_known() {
        let now = Instant::now();
        let mut relay = two_peers(now);
        relay.tick(&conditions(now), || 0);
        for peer in relay.peers.values_mut() {
            peer.next_fee_filter = now + MINUTE;
        }

        let bad_tx = transaction(hash(700), 0);
        let next_a = wtxid(701);
        relay.receive_inv(A, &[TxEntry::Wtxid(bad_tx.wtxid())], now);
        assert_eq!(
            request(&mut relay, now),
            Some((A, vec![TxHash::Wtxid(bad_tx.wtxid())]))
        );
        deliver(&mut relay, A, &bad_tx, rule(Rule::TxSize), now);
        assert!(relay.peers[&A].in_flight.is_empty());
        assert!(relay.peers[&A].is_overloaded(now));

        relay.receive_inv(A, &[next_a], now);
        assert_eq!(request(&mut relay, now), None);
        let paced = now + crate::p2p_bounds::OVERLOADED_PEER_TX_DELAY;
        assert_eq!(relay.next_wake(now, super::ActiveJobs::NONE), Some(paced));
        assert_eq!(request(&mut relay, paced), Some((A, vec![next_a.hash()])));

        let orphan_tx = transaction(hash(702), 0);
        let known_tx = transaction(hash(703), 0);
        let after_known = wtxid(704);
        relay.receive_inv(B, &[TxEntry::Wtxid(orphan_tx.wtxid())], now);
        assert_eq!(
            request(&mut relay, now),
            Some((B, vec![TxHash::Wtxid(orphan_tx.wtxid())]))
        );
        deliver(&mut relay, B, &orphan_tx, rule(Rule::MissingInputs), now);
        assert!(!relay.peers[&B].is_overloaded(now));
        let parent_req = request(&mut relay, now).unwrap();
        assert_eq!(parent_req, (B, vec![TxHash::Txid(hash(702))]));
        relay.receive_not_found(B, &[TxEntry::Txid(hash(702), TxEncoding::Witness)], now);
        assert!(relay.peers[&B].in_flight.is_empty());

        relay.receive_inv(B, &[TxEntry::Wtxid(known_tx.wtxid())], now);
        assert_eq!(
            request(&mut relay, now),
            Some((B, vec![TxHash::Wtxid(known_tx.wtxid())]))
        );
        deliver(&mut relay, B, &known_tx, rule(Rule::Known), now);
        assert!(!relay.peers[&B].is_overloaded(now));

        relay.receive_inv(B, &[after_known], now);
        assert_eq!(
            request(&mut relay, now),
            Some((B, vec![after_known.hash()]))
        );
    }

    #[test]
    fn disconnect_releases_only_hashes_requested_by_disconnected_peer() {
        let now = Instant::now();
        let mut relay = relay(
            &[
                (A, IdKind::Txid),
                (B, IdKind::Wtxid),
                (PeerId::new(3), IdKind::Wtxid),
            ],
            now,
        );
        let c = PeerId::new(3);
        let segwit_tx = transaction(hash(800), 0);
        assert_ne!(segwit_tx.txid(), segwit_tx.wtxid());
        let txid_entry = TxEntry::Txid(segwit_tx.txid(), TxEncoding::Witness);
        let wtxid_entry = TxEntry::Wtxid(segwit_tx.wtxid());

        relay.receive_inv(B, &[wtxid_entry], now);
        relay.receive_inv(c, &[wtxid_entry], now);
        relay.receive_inv(A, &[txid_entry], now);
        assert_eq!(
            request(&mut relay, now),
            Some((B, vec![wtxid_entry.hash()]))
        );
        assert_eq!(request(&mut relay, now), None);
        let after_txid_delay = now + super::TXID_REQUEST_DELAY;
        assert_eq!(
            request(&mut relay, after_txid_delay),
            Some((A, vec![txid_entry.hash()]))
        );

        assert!(
            relay
                .receive_transaction(B, segwit_tx.clone(), None)
                .is_some()
        );
        assert!(relay.receive_transaction(A, segwit_tx, None).is_some());
        assert!(relay.requested.contains_key(&txid_entry.hash()));
        assert!(relay.requested.contains_key(&wtxid_entry.hash()));

        relay.remove_peer(A, after_txid_delay);
        assert!(!relay.requested.contains_key(&txid_entry.hash()));
        assert!(relay.requested.contains_key(&wtxid_entry.hash()));
        assert_eq!(
            relay.peers[&c].offers.next_ready(),
            Some(now + crate::p2p_bounds::TX_REQUEST_TIMEOUT)
        );
    }

    #[test]
    fn package_rejections_and_rejected_parent_orphans_apply_rejection_backoff() {
        let now = Instant::now();
        let mut relay = two_peers(now);
        let low_fee_detail = crate::mempool_accept::RejectDetail::BelowMinRelayFee {
            fee_sats: 0,
            fee_sats_min: 100,
        };
        let low_fee = Err(Error::Reject(Reject::Detailed(low_fee_detail)));

        let parent = transaction(hash(810), 0);
        let bad_child = transaction(parent.txid(), 0);
        let second_child = transaction(parent.txid(), 1);
        relay.keep_orphan(super::Received::new(B, bad_child.clone(), None), now);
        relay.keep_orphan(super::Received::new(A, second_child.clone(), None), now);
        assert_eq!(
            relay.finish_accept(super::Received::new(A, parent.clone(), None), low_fee, now),
            Ok(())
        );
        assert!(!relay.peers[&A].is_overloaded(now));

        let Some(Job::AcceptPackage {
            parent: first_parent,
            child: first_child,
            attempts_remaining,
        }) = relay.next_job(&conditions(now))
        else {
            panic!("expected first 1p1c package job");
        };
        assert_eq!(first_child.from, A);
        let child_rejected = crate::mempool_accept::PackageResult::Evaluated {
            tx_results: vec![
                crate::mempool_accept::PackageTxResult {
                    txid: parent.txid(),
                    wtxid: parent.wtxid(),
                    outcome: crate::mempool_accept::PackageTxOutcome::Rejected(
                        crate::mempool_accept::PackageTxReject::Policy(Reject::Detailed(
                            low_fee_detail,
                        )),
                    ),
                },
                crate::mempool_accept::PackageTxResult {
                    txid: second_child.txid(),
                    wtxid: second_child.wtxid(),
                    outcome: crate::mempool_accept::PackageTxOutcome::Rejected(
                        crate::mempool_accept::PackageTxReject::Policy(Reject::Rule(Rule::TxSize)),
                    ),
                },
            ],
            replaced_transactions: Vec::new(),
            accepted_txids: Vec::new(),
        };
        relay
            .finish_job(
                JobDone::PackageAccepted {
                    parent: first_parent,
                    child: first_child,
                    attempts_remaining,
                    result: Ok(child_rejected),
                },
                now,
            )
            .unwrap();
        assert!(relay.peers[&A].is_overloaded(now));
        assert!(!relay.peers[&B].is_overloaded(now));

        let Some(Job::AcceptPackage {
            parent: second_parent,
            child: remaining_child,
            attempts_remaining,
        }) = relay.next_job(&conditions(now))
        else {
            panic!("expected retry 1p1c package job");
        };
        assert_eq!(remaining_child.from, B);
        let parent_rejected = crate::mempool_accept::PackageResult::Evaluated {
            tx_results: vec![
                crate::mempool_accept::PackageTxResult {
                    txid: parent.txid(),
                    wtxid: parent.wtxid(),
                    outcome: crate::mempool_accept::PackageTxOutcome::Rejected(
                        crate::mempool_accept::PackageTxReject::Policy(Reject::Rule(Rule::TxSize)),
                    ),
                },
                crate::mempool_accept::PackageTxResult {
                    txid: bad_child.txid(),
                    wtxid: bad_child.wtxid(),
                    outcome: crate::mempool_accept::PackageTxOutcome::Rejected(
                        crate::mempool_accept::PackageTxReject::Policy(Reject::Rule(
                            Rule::MissingInputs,
                        )),
                    ),
                },
            ],
            replaced_transactions: Vec::new(),
            accepted_txids: Vec::new(),
        };
        let later = now + crate::p2p_bounds::OVERLOADED_PEER_TX_DELAY;
        relay
            .finish_job(
                JobDone::PackageAccepted {
                    parent: second_parent,
                    child: remaining_child,
                    attempts_remaining,
                    result: Ok(parent_rejected),
                },
                later,
            )
            .unwrap();
        assert!(relay.peers[&A].is_overloaded(later));
        assert!(!relay.peers[&B].is_overloaded(later));

        let rejected_parent_txid = hash(811);
        relay.rejects.insert(TxHash::Txid(rejected_parent_txid));
        let child_of_rejected = transaction(rejected_parent_txid, 0);
        relay.keep_orphan(
            super::Received::new(B, child_of_rejected.clone(), None),
            later,
        );
        assert!(
            relay
                .rejects
                .contains(&TxHash::Wtxid(child_of_rejected.wtxid()))
        );
        assert!(relay.peers[&B].is_overloaded(later));
    }
}
