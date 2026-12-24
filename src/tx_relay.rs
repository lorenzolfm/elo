use crate::serialize::Encode;

type Hash = crate::mempool::Hash;

type PeerId = crate::p2p_bounds::PeerId;

type Instant = std::time::Instant;

const INV_INTERVAL_MEAN: std::time::Duration = std::time::Duration::from_secs(2);

const INV_COUNT_TARGET: usize = 70;

const TXID_REQUEST_DELAY: std::time::Duration = std::time::Duration::from_secs(2);

const FEE_FILTER_INTERVAL_MEAN: std::time::Duration = std::time::Duration::from_mins(10);

const FEE_FILTER_SPACING: f64 = 1.1;

const FEE_FILTER_RATE_MAX: f64 = 1e7;

const ORPHAN_LIFETIME: std::time::Duration = std::time::Duration::from_mins(20);

const SERVE_RETRY: std::time::Duration = std::time::Duration::from_millis(50);

const UNBROADCAST_INTERVAL: std::time::Duration = std::time::Duration::from_mins(12);

const LAG_UNBROADCAST_COOLDOWN: std::time::Duration = std::time::Duration::from_secs(5);

const _: () = assert!(INV_COUNT_TARGET <= crate::p2p_bounds::TX_ANNOUNCE_COUNT_MAX);
const _: () = assert!(LAG_UNBROADCAST_COOLDOWN.as_secs() < UNBROADCAST_INTERVAL.as_secs());

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Relay {
    Transactions,
    BlocksOnly,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum IdKind {
    Txid,
    Wtxid,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Announcement {
    pub(crate) txid: Hash,
    pub(crate) wtxid: Hash,
    pub(crate) fee_sats: i64,
    pub(crate) virtual_size: usize,
}

impl Announcement {
    pub(crate) fn of(entry: &crate::mempool::Entry) -> Announcement {
        Announcement {
            txid: entry.transaction.txid(),
            wtxid: entry.transaction.wtxid(),
            fee_sats: entry.fee.satoshis(),
            virtual_size: entry.virtual_size(),
        }
    }

    fn hash(self, id_kind: IdKind) -> crate::protocol::TxHash {
        match id_kind {
            IdKind::Txid => crate::protocol::TxHash::Txid(self.txid),
            IdKind::Wtxid => crate::protocol::TxHash::Wtxid(self.wtxid),
        }
    }

    fn pays(self, sat_per_kvb: u64) -> bool {
        let fee = u64::try_from(self.fee_sats).unwrap_or(0);
        fee >= crate::policy::fee_at_rate(sat_per_kvb, self.virtual_size)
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
}

pub(crate) enum Job {
    FindUnknown {
        peer: PeerId,
        hashes: Vec<crate::protocol::TxHash>,
    },
    Accept(Box<Received>),
    Serve {
        peer: PeerId,
        entries: Vec<crate::protocol::TxEntry>,
        hidden: Vec<crate::protocol::TxEntry>,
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
            Job::Serve {
                peer,
                entries,
                hidden,
            } => {
                let mut transactions = chain.serve_transactions(entries).await?;
                transactions.extend(hidden.into_iter().map(|entry| (entry, None)));
                JobDone::Served { peer, transactions }
            }
            Job::AnnounceUnbroadcast => {
                chain.announce_unbroadcast().await?;
                JobDone::AnnouncedUnbroadcast
            }
        })
    }
}

pub(crate) type AcceptResult = Result<(), crate::mempool_accept::Error>;

pub(crate) enum JobDone {
    FoundUnknown {
        peer: PeerId,
        hashes: Vec<crate::protocol::TxHash>,
        unknown: Vec<crate::protocol::TxHash>,
    },
    Accepted(Box<Received>, AcceptResult),
    Served {
        peer: PeerId,
        transactions: crate::mempool_desk::Served,
    },
    AnnouncedUnbroadcast,
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Outbound {
    Inv(crate::protocol::TxEntries),
    GetData(crate::protocol::TxEntries),
    Tx(Vec<u8>),
    NotFound(crate::protocol::TxEntries),
    FeeFilter(u64),
}

impl Outbound {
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
        };
        (msg_type, payload)
    }
}

struct Orphan {
    received: Received,
    weight: usize,
    expires: Instant,
}

#[derive(Default)]
struct Orphanage {
    orphans: std::collections::VecDeque<Orphan>,
}

impl Orphanage {
    fn contains(&self, hash: crate::protocol::TxHash) -> bool {
        self.orphans.iter().any(|orphan| match hash {
            crate::protocol::TxHash::Txid(txid) => orphan.received.txid == txid,
            crate::protocol::TxHash::Wtxid(wtxid) => orphan.received.wtxid == wtxid,
        })
    }

    fn weight(&self) -> usize {
        self.orphans.iter().map(|orphan| orphan.weight).sum()
    }

    fn add(&mut self, received: Received, now: Instant) {
        if self.contains(crate::protocol::TxHash::Wtxid(received.wtxid)) {
            return;
        }
        let weight = received.transaction.weight();
        if weight > crate::policy::STANDARD_TX_WEIGHT_MAX {
            return;
        }
        let is_from = |orphan: &Orphan| orphan.received.from == received.from;
        let from_peer = self.orphans.iter().filter(|orphan| is_from(orphan)).count();
        if from_peer >= crate::p2p_bounds::ORPHANS_PER_PEER_MAX
            && let Some(oldest) = self.orphans.iter().position(is_from)
        {
            self.orphans.remove(oldest);
        }
        self.orphans.push_back(Orphan {
            received: Received {
                _permit: None,
                ..received
            },
            weight,
            expires: now + ORPHAN_LIFETIME,
        });
        while self.orphans.len() > crate::p2p_bounds::ORPHANS_MAX
            || self.weight() > crate::p2p_bounds::ORPHANS_WEIGHT_MAX
        {
            self.orphans.pop_front();
        }
    }

    fn take_if(&mut self, mut is_taken: impl FnMut(&Orphan) -> bool) -> Vec<Orphan> {
        let (taken, kept) = std::mem::take(&mut self.orphans)
            .into_iter()
            .partition::<std::collections::VecDeque<Orphan>, _>(|orphan| is_taken(orphan));
        self.orphans = kept;
        taken.into()
    }

    fn take_children(&mut self, parent: Hash) -> Vec<Orphan> {
        self.take_if(|orphan| {
            let inputs = orphan.received.transaction.inputs();
            inputs
                .iter()
                .any(|input| input.previous_output.txid == parent)
        })
    }
}

#[derive(Default)]
struct Offers {
    by_time: std::collections::BTreeMap<(Instant, u64), crate::protocol::TxHash>,
    keys: std::collections::HashMap<crate::protocol::TxHash, (Instant, u64)>,
    next_sequence: u64,
}

impl Offers {
    fn insert(&mut self, hash: crate::protocol::TxHash, ready_at: Instant) {
        if self.keys.len() >= crate::p2p_bounds::TX_OFFERS_MAX || self.keys.contains_key(&hash) {
            return;
        }
        let key = (ready_at, self.next_sequence);
        self.next_sequence += 1;
        self.keys.insert(hash, key);
        self.by_time.insert(key, hash);
        assert_eq!(self.keys.len(), self.by_time.len());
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
}

struct Peer {
    id_kind: IdKind,
    offers: Offers,
    in_flight: std::collections::BTreeMap<crate::protocol::TxHash, Instant>,
    known: crate::rolling_set::RollingSet<
        crate::protocol::TxHash,
        { crate::p2p_bounds::TX_KNOWN_MAX },
    >,
    announce_queue: std::collections::VecDeque<Announcement>,
    next_inv: Instant,
    fee_filter: u64,
    fee_filter_sent: Option<u64>,
    next_fee_filter: Instant,
    serve_queue: std::collections::VecDeque<crate::protocol::TxEntry>,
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
pub(crate) enum AcceptFault {
    Storage(crate::storage::StorageError),
    Mempool(crate::mempool::Error),
}

impl AcceptFault {
    pub(crate) const fn kind(self) -> &'static str {
        match self {
            AcceptFault::Storage(_) => "storage",
            AcceptFault::Mempool(_) => "mempool",
        }
    }
}

impl std::fmt::Display for AcceptFault {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            AcceptFault::Storage(error) => write!(f, "{error}"),
            AcceptFault::Mempool(error) => write!(f, "{error}"),
        }
    }
}

#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct JobOutcome {
    pub(crate) outbounds: Vec<(PeerId, Outbound)>,
    pub(crate) accept_fault: Option<AcceptFault>,
}

pub(crate) struct TxRelay {
    peers: std::collections::BTreeMap<PeerId, Peer>,
    requested: std::collections::HashMap<crate::protocol::TxHash, Instant>,
    rejects: crate::rolling_set::RollingSet<
        crate::protocol::TxHash,
        { crate::p2p_bounds::TX_REJECTS_MAX },
    >,
    orphanage: Orphanage,
    accept_queue: std::collections::VecDeque<Box<Received>>,
    fee_filter_rates: Vec<u64>,
    next_unbroadcast: Instant,
    last_unbroadcast: Option<Instant>,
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

impl TxRelay {
    pub(crate) fn new(now: Instant) -> TxRelay {
        let rate_min = crate::policy::MIN_RELAY_FEE_SAT_PER_KVB;
        let fee_filter_rates = std::iter::successors(Some(rate_min as f64), |rate| {
            Some(rate * FEE_FILTER_SPACING)
        })
        .take_while(|&rate| rate <= FEE_FILTER_RATE_MAX)
        .map(|rate| rate as u64)
        .collect();
        TxRelay {
            peers: std::collections::BTreeMap::new(),
            requested: std::collections::HashMap::new(),
            rejects: crate::rolling_set::RollingSet::default(),
            orphanage: Orphanage::default(),
            accept_queue: std::collections::VecDeque::new(),
            fee_filter_rates,
            next_unbroadcast: now + UNBROADCAST_INTERVAL,
            last_unbroadcast: None,
            last_served: None,
            last_requested: None,
        }
    }

    pub(crate) fn schedule_unbroadcast(&mut self, now: Instant) {
        let earliest = match self.last_unbroadcast {
            Some(last) => last + LAG_UNBROADCAST_COOLDOWN,
            None => now,
        };
        let target = now.max(earliest);
        if target < self.next_unbroadcast {
            self.next_unbroadcast = target;
        }
    }

    pub(crate) fn add_peer(&mut self, id: PeerId, id_kind: IdKind, now: Instant) {
        let peer = Peer {
            id_kind,
            offers: Offers::default(),
            in_flight: std::collections::BTreeMap::new(),
            known: crate::rolling_set::RollingSet::default(),
            announce_queue: std::collections::VecDeque::new(),
            next_inv: now,
            fee_filter: 0,
            fee_filter_sent: None,
            next_fee_filter: now,
            serve_queue: std::collections::VecDeque::new(),
        };
        assert!(self.peers.insert(id, peer).is_none());
    }

    pub(crate) fn remove_peer(&mut self, id: PeerId, now: Instant) {
        let Some(peer) = self.peers.remove(&id) else {
            return;
        };
        for &hash in peer.in_flight.keys() {
            self.release(hash, now);
        }
        self.orphanage.take_if(|orphan| orphan.received.from == id);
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

    pub(crate) fn tip_changed(&mut self) {
        self.rejects.clear();
    }

    pub(crate) fn receive_inv(
        &mut self,
        from: PeerId,
        entries: &[crate::protocol::TxEntry],
        now: Instant,
    ) {
        let has_wtxid_peer = self
            .peers
            .values()
            .any(|peer| peer.id_kind == IdKind::Wtxid);
        let Some(peer) = self.peers.get_mut(&from) else {
            return;
        };
        for entry in entries {
            let ready_at = match (peer.id_kind, entry.hash()) {
                (IdKind::Wtxid, crate::protocol::TxHash::Wtxid(_)) => now,
                (IdKind::Txid, crate::protocol::TxHash::Txid(_)) if has_wtxid_peer => {
                    now + TXID_REQUEST_DELAY
                }
                (IdKind::Txid, crate::protocol::TxHash::Txid(_)) => now,
                _ => continue,
            };
            peer.known.insert(entry.hash());
            if !self.rejects.contains(&entry.hash())
                && !peer.in_flight.contains_key(&entry.hash())
                && !self.orphanage.contains(entry.hash())
            {
                peer.offers.insert(entry.hash(), ready_at);
            }
        }
    }

    pub(crate) fn receive_not_found(
        &mut self,
        from: PeerId,
        entries: &[crate::protocol::TxEntry],
        now: Instant,
    ) {
        for entry in entries {
            let Some(peer) = self.peers.get_mut(&from) else {
                return;
            };
            if peer.in_flight.remove(&entry.hash()).is_some() {
                self.release(entry.hash(), now);
            }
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
    ) {
        let received = Received::new(from, transaction, permit);
        let hashes = [
            crate::protocol::TxHash::Txid(received.txid),
            crate::protocol::TxHash::Wtxid(received.wtxid),
        ];
        let Some(peer) = self.peers.get_mut(&from) else {
            return;
        };
        let mut is_requested = false;
        for hash in hashes {
            is_requested |= peer.in_flight.remove(&hash).is_some();
            peer.known.insert(hash);
        }
        if is_requested {
            self.accept_queue.push_back(Box::new(received));
        }
    }

    pub(crate) fn announce(&mut self, announcement: Announcement) {
        self.forget(announcement.txid, announcement.wtxid);
        for peer in self.peers.values_mut() {
            if peer.known.contains(&announcement.hash(peer.id_kind)) {
                continue;
            }
            peer.announce_queue.push_back(announcement);
            if peer.announce_queue.len() > crate::p2p_bounds::TX_ANNOUNCE_QUEUE_MAX {
                peer.announce_queue.pop_front();
            }
        }
    }

    fn forget(&mut self, txid: Hash, wtxid: Hash) {
        for hash in [
            crate::protocol::TxHash::Txid(txid),
            crate::protocol::TxHash::Wtxid(wtxid),
        ] {
            self.requested.remove(&hash);
            for peer in self.peers.values_mut() {
                peer.offers.remove(hash);
                peer.in_flight.remove(&hash);
            }
        }
    }

    pub(crate) fn next_job(
        &mut self,
        conditions: &Conditions,
        can_serve: impl Fn(PeerId) -> bool,
    ) -> Option<Job> {
        let now = conditions.now;
        self.expire(now);
        if let Some(received) = self.accept_queue.pop_front() {
            return Some(Job::Accept(received));
        }
        if let Some(job) = self.next_request(conditions) {
            return Some(job);
        }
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
            let batch: Vec<crate::protocol::TxEntry> = peer.serve_queue.drain(..count).collect();
            let (hidden, entries) = batch
                .into_iter()
                .partition(|entry| peer.is_queued(entry.hash()));
            return Some(Job::Serve {
                peer: id,
                entries,
                hidden,
            });
        }
        if now >= self.next_unbroadcast && !self.peers.is_empty() {
            self.last_unbroadcast = Some(now);
            self.next_unbroadcast = now + UNBROADCAST_INTERVAL;
            return Some(Job::AnnounceUnbroadcast);
        }
        None
    }

    fn expire(&mut self, now: Instant) {
        for peer in self.peers.values_mut() {
            let requested = &mut self.requested;
            peer.in_flight.retain(|hash, deadline| {
                let is_kept = *deadline > now;
                if !is_kept {
                    requested.remove(hash);
                }
                is_kept
            });
        }
        self.orphanage.take_if(|orphan| orphan.expires <= now);
    }

    fn next_request(&mut self, conditions: &Conditions) -> Option<Job> {
        let now = conditions.now;
        for id in after(&self.peers, self.last_requested) {
            let Some(peer) = self.peers.get_mut(&id) else {
                continue;
            };
            let room =
                crate::p2p_bounds::TX_REQUESTS_IN_FLIGHT_MAX.saturating_sub(peer.in_flight.len());
            let mut hashes = Vec::new();
            while hashes.len() < room
                && let Some(hash) = peer.offers.pop_ready(now)
            {
                if conditions.is_initial_download || self.rejects.contains(&hash) {
                    continue;
                }
                if let Some(&deadline) = self.requested.get(&hash) {
                    assert!(deadline > now);
                    peer.offers.insert(hash, deadline);
                    continue;
                }
                let deadline = now + crate::p2p_bounds::TX_REQUEST_TIMEOUT;
                self.requested.insert(hash, deadline);
                peer.in_flight.insert(hash, deadline);
                hashes.push(hash);
            }
            assert!(peer.in_flight.len() <= crate::p2p_bounds::TX_REQUESTS_IN_FLIGHT_MAX);
            if !hashes.is_empty() {
                self.last_requested = Some(id);
                return Some(Job::FindUnknown { peer: id, hashes });
            }
        }
        None
    }

    pub(crate) fn finish_job(&mut self, done: JobDone, now: Instant) -> JobOutcome {
        match done {
            JobDone::FoundUnknown {
                peer: id,
                hashes,
                unknown,
            } => {
                let Some(peer) = self.peers.get_mut(&id) else {
                    return JobOutcome::default();
                };
                for hash in hashes {
                    if !unknown.contains(&hash) && peer.in_flight.remove(&hash).is_some() {
                        self.requested.remove(&hash);
                    }
                }
                let wanted: Vec<crate::protocol::TxHash> = unknown
                    .into_iter()
                    .filter(|hash| peer.in_flight.contains_key(hash))
                    .collect();
                if wanted.is_empty() {
                    return JobOutcome::default();
                }
                let get_data = crate::protocol::TxEntries::request(wanted.into_iter());
                JobOutcome {
                    outbounds: vec![(id, Outbound::GetData(get_data))],
                    accept_fault: None,
                }
            }
            JobDone::Accepted(received, result) => JobOutcome {
                outbounds: Vec::new(),
                accept_fault: self.finish_accept(*received, result, now),
            },
            JobDone::Served { peer, transactions } => {
                let mut missing = Vec::new();
                let mut outbounds = Vec::with_capacity(transactions.len() + 1);
                for (entry, transaction) in transactions {
                    match transaction {
                        Some(bytes) => outbounds.push((peer, Outbound::Tx(bytes))),
                        None => missing.push(entry),
                    }
                }
                if !missing.is_empty() {
                    outbounds.push((
                        peer,
                        Outbound::NotFound(crate::protocol::TxEntries::new(missing)),
                    ));
                }
                JobOutcome {
                    outbounds,
                    accept_fault: None,
                }
            }
            JobDone::AnnouncedUnbroadcast => JobOutcome::default(),
        }
    }

    fn finish_accept(
        &mut self,
        received: Received,
        result: AcceptResult,
        now: Instant,
    ) -> Option<AcceptFault> {
        use crate::mempool_accept::{Error, Reject, Rule};
        self.forget(received.txid, received.wtxid);
        match result {
            Ok(()) => {
                let children = self.orphanage.take_children(received.txid);
                for orphan in children {
                    self.accept_queue.push_back(Box::new(orphan.received));
                }
                None
            }
            Err(Error::Reject(Reject::Rule(Rule::MissingInputs))) => {
                self.keep_orphan(received, now);
                None
            }
            Err(Error::Reject(Reject::Rule(Rule::Known | Rule::KnownWithOtherWitness))) => None,
            Err(Error::Reject(reject)) => {
                let may_lack_witness = !received.transaction.has_witness()
                    && matches!(
                        reject,
                        Reject::PolicyScript(_)
                            | Reject::ConsensusScript(_)
                            | Reject::Rule(Rule::NonStandardWitness)
                    );
                if !may_lack_witness {
                    self.reject(&received);
                }
                None
            }
            Err(Error::Storage(error)) => Some(AcceptFault::Storage(error)),
            Err(Error::Mempool(error)) => Some(AcceptFault::Mempool(error)),
        }
    }

    fn reject(&mut self, received: &Received) {
        self.rejects
            .insert(crate::protocol::TxHash::Wtxid(received.wtxid));
        if received.wtxid == received.txid {
            self.rejects
                .insert(crate::protocol::TxHash::Txid(received.txid));
        }
    }

    fn keep_orphan(&mut self, received: Received, now: Instant) {
        let parents: std::collections::BTreeSet<crate::protocol::TxHash> = received
            .transaction
            .inputs()
            .iter()
            .map(|input| crate::protocol::TxHash::Txid(input.previous_output.txid))
            .collect();
        if parents.iter().any(|parent| self.rejects.contains(parent)) {
            self.reject(&received);
            return;
        }
        let Some(peer) = self.peers.get_mut(&received.from) else {
            return;
        };
        for parent in parents {
            peer.offers.insert(parent, now);
        }
        self.orphanage.add(received, now);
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
        let ids: Vec<PeerId> = self.peers.keys().copied().collect();
        for id in ids {
            let rate = self.fee_filter_rate(conditions, random());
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
            if now >= peer.next_inv && !peer.announce_queue.is_empty() {
                peer.next_inv = now + delay(INV_INTERVAL_MEAN, random());
                if let Some(inv) = peer.next_inv_entries() {
                    outbounds.push((id, Outbound::Inv(inv)));
                }
            }
        }
        outbounds
    }

    pub(crate) fn next_wake(&self, now: Instant, has_job: bool) -> Option<Instant> {
        if self.peers.is_empty() {
            return None;
        }
        let ticks = self.peers.values().map(|peer| {
            if peer.announce_queue.is_empty() {
                peer.next_fee_filter
            } else {
                peer.next_fee_filter.min(peer.next_inv)
            }
        });
        let next_tick = ticks.min();
        if has_job {
            return next_tick;
        }
        let is_serving = self.peers.values().any(|peer| !peer.serve_queue.is_empty());
        let next_serve = is_serving.then(|| now + SERVE_RETRY);
        let peers = self.peers.values().flat_map(|peer| {
            let has_room = peer.in_flight.len() < crate::p2p_bounds::TX_REQUESTS_IN_FLIGHT_MAX;
            let next_offer = has_room.then(|| peer.offers.next_ready()).flatten();
            let next_timeout = peer.in_flight.values().min().copied();
            [next_offer, next_timeout]
        });
        peers
            .flatten()
            .chain([self.next_unbroadcast])
            .chain(next_tick)
            .chain(next_serve)
            .chain(self.orphanage.orphans.front().map(|orphan| orphan.expires))
            .min()
    }
}

impl Peer {
    fn is_queued(&self, hash: crate::protocol::TxHash) -> bool {
        self.announce_queue.iter().any(|announcement| {
            [
                announcement.hash(IdKind::Txid),
                announcement.hash(IdKind::Wtxid),
            ]
            .contains(&hash)
        })
    }

    fn next_inv_entries(&mut self) -> Option<crate::protocol::TxEntries> {
        let count_max = (INV_COUNT_TARGET + self.announce_queue.len() / 1_000 * 5)
            .min(crate::p2p_bounds::TX_ANNOUNCE_COUNT_MAX);
        let mut hashes = Vec::new();
        while hashes.len() < count_max
            && let Some(announcement) = self.announce_queue.pop_front()
        {
            let hash = announcement.hash(self.id_kind);
            if !announcement.pays(self.fee_filter) || !self.known.insert(hash) {
                continue;
            }
            hashes.push(hash);
        }
        (!hashes.is_empty()).then(|| crate::protocol::TxEntries::announce(hashes.into_iter()))
    }
}

#[cfg(test)]
mod tests {
    use super::{Announcement, Conditions, IdKind, Job, JobDone, Outbound, PeerId, TxRelay};
    use crate::mempool_accept::{Error, Reject, Rule};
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

    fn announcement(tag: u32) -> Announcement {
        Announcement {
            txid: hash(tag),
            wtxid: hash(tag + 1_000_000),
            fee_sats: 1_000,
            virtual_size: 1_000,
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
            relay.add_peer(id, id_kind, now);
        }
        relay
    }

    fn two_peers(now: Instant) -> TxRelay {
        relay(&[(A, IdKind::Wtxid), (B, IdKind::Wtxid)], now)
    }

    fn request(relay: &mut TxRelay, now: Instant) -> Option<(PeerId, Vec<TxHash>)> {
        match relay.next_job(&conditions(now), |_| true) {
            Some(Job::FindUnknown { peer, hashes }) => {
                let done = JobDone::FoundUnknown {
                    peer,
                    hashes: hashes.clone(),
                    unknown: hashes.clone(),
                };
                let get_data = TxEntries::request(hashes.iter().copied());
                let expected = vec![(peer, Outbound::GetData(get_data))];
                assert_eq!(relay.finish_job(done, now).outbounds, expected);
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
        let Some(Job::Accept(received)) = relay.next_job(&conditions(now), |_| true) else {
            panic!("no transaction to accept");
        };
        assert_eq!(received.transaction, *transaction);
        let done = JobDone::Accepted(received, result);
        let outcome = relay.finish_job(done, now);
        assert!(outcome.outbounds.is_empty());
        assert_eq!(outcome.accept_fault, None);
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
        let mut relay = two_peers(now);
        relay.receive_inv(A, &[wtxid(1)], now);
        relay.receive_inv(B, &[wtxid(1)], now);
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
            Some((A, vec![wtxid(1).hash()]))
        );
        relay.receive_inv(B, &[wtxid(1)], deadline);
        assert_eq!(request(&mut relay, deadline), None);
        relay.remove_peer(A, deadline);
        assert_eq!(
            request(&mut relay, deadline),
            Some((B, vec![wtxid(1).hash()]))
        );
    }

    #[test]
    fn known_transactions_are_not_requested() {
        let now = Instant::now();
        let mut relay = two_peers(now);
        relay.receive_inv(A, &[wtxid(1), wtxid(2)], now);
        let Some(Job::FindUnknown { peer, hashes }) = relay.next_job(&conditions(now), |_| true)
        else {
            panic!("no request");
        };
        let done = JobDone::FoundUnknown {
            peer,
            hashes,
            unknown: vec![wtxid(2).hash()],
        };
        let get_data = TxEntries::request([wtxid(2).hash()].into_iter());
        assert_eq!(
            relay.finish_job(done, now).outbounds,
            [(A, Outbound::GetData(get_data))]
        );
        assert_eq!(relay.requested.len(), 1);
        assert_eq!(relay.peers[&A].in_flight.len(), 1);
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
        assert_eq!(relay.next_wake(now, false), Some(now));
        let (_, hashes) = request(&mut relay, now).unwrap();
        assert_eq!(hashes.len(), crate::p2p_bounds::TX_REQUESTS_IN_FLIGHT_MAX);
        assert_eq!(hashes[0], wtxid(0).hash());
        assert_eq!(request(&mut relay, now), None);
        let deadline = now + crate::p2p_bounds::TX_REQUEST_TIMEOUT;
        assert_eq!(relay.next_wake(now, false), Some(deadline));
        relay.receive_not_found(A, &[wtxid(0)], now);
        let (_, hashes) = request(&mut relay, now).unwrap();
        assert_eq!(hashes, [wtxid(100).hash()]);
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
        assert_eq!(request(&mut relay, later), Some((A, vec![txid(4).hash()])));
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
        assert!(relay.next_job(&syncing, |_| true).is_none());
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
        assert!(relay.accept_queue.is_empty());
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
        assert!(relay.orphanage.orphans.is_empty());
        finish_accept(&mut relay, &child, Ok(()), now);
    }

    #[test]
    fn the_child_of_a_rejected_parent_is_rejected() {
        let now = Instant::now();
        let mut relay = two_peers(now);
        relay.rejects.insert(TxHash::Txid(hash(1)));
        let child = transaction(hash(1), 0);
        let received = super::Received::new(A, child.clone(), None);
        relay.finish_accept(received, rule(Rule::MissingInputs), now);
        assert!(relay.orphanage.orphans.is_empty());
        assert!(relay.rejects.contains(&TxHash::Wtxid(child.wtxid())));
    }

    #[test]
    fn orphans_are_bounded_for_each_peer_and_expire() {
        let now = Instant::now();
        let mut relay = relay(
            &[1, 2, 3, 4, 5].map(|id| (PeerId::new(id), IdKind::Wtxid)),
            now,
        );
        let per_peer_max = crate::p2p_bounds::ORPHANS_PER_PEER_MAX;
        let count = u32::try_from(per_peer_max).unwrap() + 1;
        for id in 1..=5 {
            for tag in 0..count {
                let orphan = transaction(hash(u32::try_from(id).unwrap()), tag);
                let received = super::Received::new(PeerId::new(id), orphan, None);
                relay.keep_orphan(received, now);
            }
        }
        let count_of = |relay: &TxRelay, id: u64| {
            let orphans = relay.orphanage.orphans.iter();
            orphans
                .filter(|orphan| orphan.received.from == PeerId::new(id))
                .count()
        };
        let counts = [1, 2, 3, 4, 5].map(|id| count_of(&relay, id));
        assert_eq!(counts, [0, 25, 25, 25, 25]);
        relay.remove_peer(PeerId::new(5), now);
        assert_eq!(relay.orphanage.orphans.len(), 75);
        relay.expire(now + super::ORPHAN_LIFETIME);
        assert!(relay.orphanage.orphans.is_empty());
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
        assert!(relay.orphanage.orphans.is_empty());
        for tag in 1..=22 {
            let orphan = sized(tag, 75_000);
            relay.keep_orphan(super::Received::new(A, orphan, None), now);
        }
        assert_eq!(relay.orphanage.orphans.len(), 13);
        let newest = sized(22, 75_000).txid();
        assert!(relay.orphanage.contains(TxHash::Txid(newest)));
    }

    #[test]
    fn a_script_reject_without_a_witness_is_not_remembered() {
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
            relay.finish_accept(received, rule(reason), now);
            [
                TxHash::Txid(transaction.txid()),
                TxHash::Wtxid(transaction.wtxid()),
            ]
            .map(|hash| relay.rejects.contains(&hash))
        };
        let witness_rule = Rule::NonStandardWitness;
        assert_eq!(is_remembered(&stripped, witness_rule), [false, false]);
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
        assert!(relay.next_job(&conditions(now), |_| false).is_none());
        relay.tick(&conditions(now - MINUTE), || 0);
        assert_eq!(relay.next_wake(now, false), Some(now));
        for peer in relay.peers.values_mut() {
            peer.next_inv = now + MINUTE;
            peer.next_fee_filter = now + MINUTE;
        }
        assert_eq!(relay.next_wake(now, false), Some(now + super::SERVE_RETRY));
        assert_eq!(relay.next_wake(now, true), Some(now + MINUTE));
        let Some(Job::Serve {
            peer,
            entries,
            hidden: refused,
        }) = relay.next_job(&conditions(now), |_| true)
        else {
            panic!("nothing to serve");
        };
        assert_eq!((peer, &refused), (A, &vec![hidden]));
        assert_eq!(entries, wanted[1..wanted.len() - 1]);
        let transactions = vec![(entries[0], Some(vec![5])), (hidden, None)];
        let done = JobDone::Served { peer, transactions };
        assert_eq!(
            relay.finish_job(done, now).outbounds,
            [
                (A, Outbound::Tx(vec![5])),
                (A, Outbound::NotFound(TxEntries::new(vec![hidden]))),
            ]
        );
        invs(&mut relay, now + MINUTE);
        relay.receive_get_data(A, vec![hidden]);
        let Some(Job::Serve { entries, .. }) = relay.next_job(&conditions(now), |_| true) else {
            panic!("nothing to serve");
        };
        assert_eq!(entries, [wanted[wanted.len() - 1], hidden]);
    }

    #[test]
    fn unbroadcast_transactions_are_announced_again_on_a_timer() {
        let now = Instant::now();
        let mut relay = two_peers(now);
        assert!(relay.next_job(&conditions(now), |_| true).is_none());
        let due = now + super::UNBROADCAST_INTERVAL;
        for start in [now, due] {
            let due = start + super::UNBROADCAST_INTERVAL;
            let job = relay.next_job(&conditions(due), |_| true);
            assert!(matches!(job, Some(Job::AnnounceUnbroadcast)));
            assert!(relay.next_job(&conditions(due), |_| true).is_none());
        }
    }

    #[test]
    fn lag_schedules_immediate_unbroadcast_and_respects_cooldown() {
        let now = Instant::now();
        let mut relay = two_peers(now);
        relay.tick(&conditions(now), || u64::MAX);
        assert!(relay.next_job(&conditions(now), |_| true).is_none());

        relay.schedule_unbroadcast(now);
        assert!(matches!(
            relay.next_job(&conditions(now), |_| true),
            Some(Job::AnnounceUnbroadcast)
        ));

        let soon = now + std::time::Duration::from_secs(1);
        relay.schedule_unbroadcast(soon);
        relay.schedule_unbroadcast(soon + std::time::Duration::from_millis(100));
        assert!(relay.next_job(&conditions(soon), |_| true).is_none());
        let after_cooldown = now + super::LAG_UNBROADCAST_COOLDOWN;
        assert_eq!(relay.next_wake(soon, false), Some(after_cooldown));
        assert!(matches!(
            relay.next_job(&conditions(after_cooldown), |_| true),
            Some(Job::AnnounceUnbroadcast)
        ));
    }

    #[test]
    fn internal_accept_errors_surface_fault_without_rejecting_tx() {
        let now = Instant::now();
        let mut relay = two_peers(now);
        let parent = hash(9);
        let first = transaction(parent, 1);
        let second = transaction(parent, 2);
        let storage_err = crate::storage::StorageError::NeedsRecovery;
        let mempool_err = crate::mempool::Error::Oversized;

        let first_wtxid = TxEntry::Wtxid(first.wtxid());
        relay.receive_inv(A, &[first_wtxid], now);
        assert!(request(&mut relay, now).is_some());
        relay.receive_transaction(A, first.clone(), None);
        let Some(Job::Accept(received)) = relay.next_job(&conditions(now), |_| true) else {
            panic!("missing accept job");
        };
        let outcome = relay.finish_job(
            JobDone::Accepted(received, Err(Error::Storage(storage_err))),
            now,
        );
        assert!(outcome.outbounds.is_empty());
        assert_eq!(
            outcome.accept_fault,
            Some(super::AcceptFault::Storage(storage_err))
        );
        assert_eq!(outcome.accept_fault.unwrap().kind(), "storage");
        assert!(!relay.rejects.contains(&first_wtxid.hash()));

        let second_wtxid = TxEntry::Wtxid(second.wtxid());
        relay.receive_inv(A, &[second_wtxid], now);
        assert!(request(&mut relay, now).is_some());
        relay.receive_transaction(A, second.clone(), None);
        let Some(Job::Accept(received)) = relay.next_job(&conditions(now), |_| true) else {
            panic!("missing accept job");
        };
        let outcome = relay.finish_job(
            JobDone::Accepted(received, Err(Error::Mempool(mempool_err))),
            now,
        );
        assert!(outcome.outbounds.is_empty());
        assert_eq!(
            outcome.accept_fault,
            Some(super::AcceptFault::Mempool(mempool_err))
        );
        assert_eq!(outcome.accept_fault.unwrap().kind(), "mempool");
        assert!(!relay.rejects.contains(&second_wtxid.hash()));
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
}
