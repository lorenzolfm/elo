pub(crate) type Hash = bitcoin_hashes::sha256d::Hash;
pub(crate) type ScriptHash = bitcoin_hashes::sha256::Hash;
type TxId = crate::txgraph::TxId;

pub(crate) const DEFAULT_MEMPOOL_BYTES: std::num::NonZeroUsize =
    std::num::NonZeroUsize::new(300_000_000).unwrap();

pub(crate) const EXPIRY_SECS: u64 = 336 * 60 * 60;

pub(crate) const SPENDING_PREVOUTS_MAX: usize = 4_096;

pub(crate) const FEE_DELTAS_MAX: usize = 4_096;

pub(crate) const BLOCK_RESERVED_WEIGHT: usize = 4_000;

const BLOCK_RESERVED_SIGOPS_COST: usize = 400;

pub(crate) const BLOCK_TEMPLATE_WEIGHT_MAX: usize =
    crate::transaction::BLOCK_WEIGHT_MAX - BLOCK_RESERVED_WEIGHT;

pub(crate) const BLOCK_TEMPLATE_SIGOPS_MAX: usize =
    crate::block::SIGOPS_COST_MAX - BLOCK_RESERVED_SIGOPS_COST;

const BLOCK_MIN_FEE_RATE: crate::cluster_linearize::FeeFrac = crate::cluster_linearize::FeeFrac {
    fee: crate::policy::BLOCK_MIN_TX_FEE_SAT_PER_KVB as i64,
    size: (crate::policy::VBYTES_PER_KVB * crate::transaction::WITNESS_SCALE_FACTOR as u64) as i32,
};

const _: () = assert!(FEE_DELTAS_MAX >= 1);
const _: () = assert!(BLOCK_RESERVED_WEIGHT == 4_000);
const _: () = assert!(BLOCK_RESERVED_SIGOPS_COST == 400);
const _: () = assert!(BLOCK_TEMPLATE_WEIGHT_MAX < crate::transaction::BLOCK_WEIGHT_MAX);
const _: () = assert!(BLOCK_TEMPLATE_SIGOPS_MAX < crate::block::SIGOPS_COST_MAX);
const _: () = assert!(crate::policy::BLOCK_MIN_TX_FEE_SAT_PER_KVB <= i64::MAX as u64);
const _: () = assert!(
    crate::policy::VBYTES_PER_KVB * crate::transaction::WITNESS_SCALE_FACTOR as u64
        <= i32::MAX as u64
);
const _: () = assert!(BLOCK_MIN_FEE_RATE.fee > 0);
const _: () = assert!(BLOCK_MIN_FEE_RATE.size == 4_000);

const HALF_LIFE_SECS: u64 = 12 * 60 * 60;

const REPLACED_CLUSTERS_MAX: usize = 100;

const REPLACED_TXS_MAX: usize = 100;

const _: () = assert!(REPLACED_TXS_MAX == 100);

const POST_CHANGE_COST: u64 = 5 * crate::txgraph::ACCEPTABLE_COST;

const RATE_FRACTION_BITS: u32 = 32;

const DECAY_STEPS: u32 = 16;

const HALF_ROOTS: [u128; DECAY_STEPS as usize] = half_roots();

const MIN_FEE_RATE_MIN: Rate =
    Rate(((crate::policy::INCREMENTAL_RELAY_FEE_SAT_PER_KVB as u128) << RATE_FRACTION_BITS) / 2);

const SEQUENCE_REPLACEABLE_MAX: u32 = u32::MAX - 2;

const TREE_SPREAD: usize = 3;

const ENTRY_BYTES: usize = allocation_bytes(size_of::<Entry>())
    + TREE_SPREAD
        * (size_of::<(TxId, Box<Entry>)>()
            + size_of::<(Hash, TxId)>()
            + size_of::<(Hash, TxId)>()
            + size_of::<(u64, TxId)>());

const SPEND_BYTES: usize = TREE_SPREAD * size_of::<(crate::transaction::OutPoint, TxId)>();

const SCRIPT_HASH_ENTRY_BYTES: usize = TREE_SPREAD * size_of::<(ScriptHash, TxId)>();

const INPUT_COIN_BYTES: usize = size_of::<(ScriptHash, crate::transaction::Amount)>();

const MEMPOOL_DELTAS_MAX: usize = 4_096;

const _: () = assert!(MEMPOOL_DELTAS_MAX >= 1);

const CHECKED_ARC_BYTES: usize = allocation_bytes(
    crate::transaction::ARC_HEADER_BYTES
        + size_of::<[crate::transaction::CheckedRegularTransaction; 1]>(),
);

const _: () = assert!(
    crate::transaction::ARC_HEADER_BYTES
        .is_multiple_of(align_of::<[crate::transaction::CheckedRegularTransaction; 1]>())
);

const _: () = assert!(POST_CHANGE_COST == 375_000);
const _: () = assert!(EXPIRY_SECS == 1_209_600);
const _: () = assert!(HALF_LIFE_SECS == 43_200);
const _: () = assert!(HALF_LIFE_SECS.is_multiple_of(4));
const _: () = assert!(HALF_LIFE_SECS <= u64::MAX >> DECAY_STEPS);
const _: () = assert!(u64::BITS + RATE_FRACTION_BITS * 2 <= u128::BITS);
const _: () = assert!(DECAY_STEPS <= RATE_FRACTION_BITS);
const _: () = assert!(SPENDING_PREVOUTS_MAX > 0);
const _: () =
    assert!(crate::cluster_linearize::CLUSTER_COUNT_MAX as u64 <= u64::MAX / u32::MAX as u64);

const fn half_roots() -> [u128; DECAY_STEPS as usize] {
    let mut roots = [0; DECAY_STEPS as usize];
    let mut root = 1 << (RATE_FRACTION_BITS - 1);
    let mut step = 0;
    while step < roots.len() {
        root = u128::isqrt(root << RATE_FRACTION_BITS);
        roots[step] = root;
        step += 1;
    }
    roots
}

const fn allocation_bytes(bytes: usize) -> usize {
    (bytes + 31) / 16 * 16
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Error {
    Known,
    Conflict,
    ParentRemoved,
    Unknown,
    Oversized,
    Graph(crate::txgraph::Error),
}

impl From<crate::txgraph::Error> for Error {
    fn from(error: crate::txgraph::Error) -> Error {
        match error {
            crate::txgraph::Error::Oversized => Error::Oversized,
            error => Error::Graph(error),
        }
    }
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Error::Known => f.write_str("transaction already in mempool"),
            Error::Conflict => f.write_str("transaction conflicts with mempool entry"),
            Error::ParentRemoved => f.write_str("transaction parent removed from mempool"),
            Error::Unknown => f.write_str("unknown transaction in mempool"),
            Error::Oversized => f.write_str("mempool cluster oversized"),
            Error::Graph(error) => write!(f, "mempool graph: {error}"),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct FeeDelta(std::num::NonZeroI64);

impl FeeDelta {
    fn new(value: i64) -> Option<Self> {
        let fee_max = crate::cluster_linearize::FEE_MAX;
        if !(-fee_max..=fee_max).contains(&value) {
            return None;
        }
        std::num::NonZeroI64::new(value).map(Self)
    }

    fn satoshis(self) -> i64 {
        let value = self.0.get();
        let fee_max = crate::cluster_linearize::FEE_MAX;
        assert!((-fee_max..=fee_max).contains(&value));
        value
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum PrioritiseError {
    FeeOutOfRange,
    TooManyDeltas,
    DustOutputs,
    Graph(crate::txgraph::Error),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct PrioritisedTransaction {
    pub(crate) txid: Hash,
    pub(crate) fee_delta: i64,
    pub(crate) modified_fee: Option<i64>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct TemplateTransaction {
    pub(crate) raw: Vec<u8>,
    pub(crate) txid: Hash,
    pub(crate) wtxid: Hash,
    pub(crate) fee_sats: i64,
    pub(crate) sigops_cost: usize,
    pub(crate) weight: usize,
    pub(crate) depends: Vec<usize>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct TemplateSelection {
    pub(crate) transactions: Vec<TemplateTransaction>,
    pub(crate) total_fees: crate::transaction::Amount,
    pub(crate) total_weight: usize,
    pub(crate) updates: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum InvalidTransaction {
    Coinbase,
    Transaction(crate::transaction::TransactionError),
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) struct UnconfirmedTransaction {
    checked: std::sync::Arc<[crate::transaction::CheckedRegularTransaction; 1]>,
    wtxid: Hash,
    weight: usize,
}

impl UnconfirmedTransaction {
    pub(crate) fn new(
        transaction: crate::transaction::Transaction,
    ) -> Result<UnconfirmedTransaction, InvalidTransaction> {
        let weight = transaction.weight();
        let is_coinbase = transaction.coinbase_input().is_some();
        let hashed = crate::transaction::HashedTransaction::new(transaction);
        if is_coinbase {
            return Err(match hashed.into_checked_coinbase() {
                Ok(_) => InvalidTransaction::Coinbase,
                Err(error) => InvalidTransaction::Transaction(error),
            });
        }
        let wtxid = hashed.wtxid();
        let checked = hashed
            .into_checked_regular(&mut std::collections::HashSet::new())
            .map_err(InvalidTransaction::Transaction)?;
        Ok(UnconfirmedTransaction {
            checked: std::sync::Arc::new([checked]),
            wtxid,
            weight,
        })
    }

    pub(crate) fn checked(&self) -> &crate::transaction::CheckedRegularTransaction {
        let [checked] = &*self.checked;
        checked
    }

    pub(crate) fn checked_arc(
        &self,
    ) -> std::sync::Arc<[crate::transaction::CheckedRegularTransaction; 1]> {
        std::sync::Arc::clone(&self.checked)
    }

    pub(crate) fn txid(&self) -> Hash {
        self.checked().txid()
    }

    pub(crate) fn wtxid(&self) -> Hash {
        self.wtxid
    }

    pub(crate) fn weight(&self) -> usize {
        self.weight
    }

    pub(crate) fn encoded(&self, encoding: crate::protocol::TxEncoding) -> Vec<u8> {
        let checked = self.checked();
        let capacity = match encoding {
            crate::protocol::TxEncoding::Stripped => checked.size_without_witness(),
            crate::protocol::TxEncoding::Witness => checked.size_with_witness(),
        };
        let mut bytes = Vec::with_capacity(capacity);
        match encoding {
            crate::protocol::TxEncoding::Stripped => checked.encode_without_witness(&mut bytes),
            crate::protocol::TxEncoding::Witness => {
                crate::serialize::Encode::encode(checked, &mut bytes);
            }
        }
        assert_eq!(bytes.len(), capacity);
        bytes
    }

    fn inputs(&self) -> impl Iterator<Item = crate::transaction::OutPoint> {
        self.checked()
            .inputs()
            .map(|input| input.previous_output().outpoint())
    }

    fn heap_bytes(&self) -> usize {
        CHECKED_ARC_BYTES
            + self
                .checked()
                .allocations()
                .map(allocation_bytes)
                .sum::<usize>()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct InputBlock {
    pub(crate) height: usize,
    pub(crate) hash: Hash,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct LockPoints {
    pub(crate) height_min: usize,
    pub(crate) median_time_past_min: u64,
    pub(crate) highest_input: Option<InputBlock>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum SequenceEventKind {
    Added,
    Removed,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct SequenceEvent {
    pub(crate) kind: SequenceEventKind,
    pub(crate) txid: Hash,
    pub(crate) sequence: std::num::NonZeroU64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RemovalKind {
    Block,
    NonBlock,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum ScriptDelta {
    Affected {
        scripts: std::sync::Arc<[ScriptHash]>,
        txids: std::sync::Arc<[Hash]>,
    },
    Reset,
}

#[derive(Debug, Default)]
enum PendingScriptDeltas {
    #[default]
    Empty,
    Affected {
        scripts: std::collections::BTreeSet<ScriptHash>,
        txids: std::collections::BTreeSet<Hash>,
    },
    Reset,
}

impl PendingScriptDeltas {
    fn record(&mut self, txid: Hash, hashes: EntryScriptHashes) {
        let hashes = hashes.into_set();
        match self {
            Self::Empty => {
                let mut txids = std::collections::BTreeSet::new();
                assert!(txids.insert(txid));
                *self = Self::Affected {
                    scripts: hashes,
                    txids,
                };
            }
            Self::Affected { scripts, txids } => {
                scripts.extend(hashes);
                txids.insert(txid);
                assert!(!scripts.is_empty());
                assert!(!txids.is_empty());
            }
            Self::Reset => {}
        }
    }

    fn reset(&mut self) {
        *self = PendingScriptDeltas::Reset;
    }

    fn take(&mut self) -> Option<ScriptDelta> {
        match std::mem::take(self) {
            PendingScriptDeltas::Empty => None,
            PendingScriptDeltas::Reset => Some(ScriptDelta::Reset),
            PendingScriptDeltas::Affected { scripts, txids } => {
                assert!(!scripts.is_empty());
                assert!(!txids.is_empty());
                Some(ScriptDelta::Affected {
                    scripts: scripts.into_iter().collect(),
                    txids: txids.into_iter().collect(),
                })
            }
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ScriptHashOutput {
    pub(crate) vout: u32,
    pub(crate) value_sats: u64,
    pub(crate) is_spent_in_mempool: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ScriptHashTx {
    pub(crate) txid: Hash,
    pub(crate) fee_sats: u64,
    pub(crate) has_unconfirmed_parent: bool,
    pub(crate) outputs: Vec<ScriptHashOutput>,
    pub(crate) spent_inputs: Vec<(crate::transaction::OutPoint, u64)>,
}

pub(crate) const RECENT_COUNT_MAX: usize = 10;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct RecentTx {
    pub(crate) txid: Hash,
    pub(crate) fee_sats: u64,
    pub(crate) vsize: usize,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct MempoolSpender {
    pub(crate) txid: Hash,
    pub(crate) has_unconfirmed_parent: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum MempoolOutpointStatus {
    MissingOutput,
    Funded {
        script_hash: ScriptHash,
        has_unconfirmed_parent: bool,
        spender: Option<Hash>,
    },
    LookupConfirmed {
        spender: Option<MempoolSpender>,
    },
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Entry {
    pub(crate) transaction: UnconfirmedTransaction,
    pub(crate) fee: crate::transaction::Amount,
    pub(crate) sigops_cost: usize,
    pub(crate) time: u64,
    pub(crate) height: usize,
    pub(crate) spends_coinbase: bool,
    pub(crate) lock_points: LockPoints,
    pub(crate) input_coins: Box<[(ScriptHash, crate::transaction::Amount)]>,
}

impl Entry {
    pub(crate) fn virtual_size(&self) -> usize {
        crate::policy::virtual_size(self.transaction.weight, self.sigops_cost)
    }

    pub(crate) fn sat_per_kvb(&self) -> u64 {
        sat_per_kvb(self.fee.satoshis(), self.virtual_size())
    }

    fn signals_replacement(&self) -> bool {
        self.transaction
            .checked()
            .inputs()
            .any(|input| input.sequence() <= SEQUENCE_REPLACEABLE_MAX)
    }

    #[cfg(test)]
    fn fee_rate(&self) -> crate::cluster_linearize::FeeFrac {
        self.fee_rate_with_delta(0)
    }

    fn modified_fee_sats(&self, delta: i64) -> i64 {
        modified_fee_sats(self.fee, delta)
    }

    fn fee_rate_with_delta(&self, delta: i64) -> crate::cluster_linearize::FeeFrac {
        let weight = crate::policy::adjusted_weight(self.transaction.weight, self.sigops_cost);
        let modified = self.modified_fee_sats(delta);
        crate::cluster_linearize::FeeFrac::new(modified, i32::try_from(weight).unwrap_or(i32::MAX))
    }
}

fn input_coins_bytes(entry: &Entry) -> usize {
    if entry.input_coins.is_empty() {
        0
    } else {
        allocation_bytes(entry.input_coins.len() * INPUT_COIN_BYTES)
    }
}

#[must_use]
struct EntryScriptHashes(std::collections::BTreeSet<ScriptHash>);

impl EntryScriptHashes {
    fn from_entry(entry: &Entry) -> Self {
        let mut hashes = std::collections::BTreeSet::new();
        for output in entry.transaction.checked().outputs().iter() {
            hashes.insert(crate::txindex::script_hash(output.script_pubkey()));
        }
        for &(script_hash, _) in &entry.input_coins {
            hashes.insert(script_hash);
        }
        assert!(!hashes.is_empty());
        Self(hashes)
    }

    fn iter(&self) -> impl Iterator<Item = ScriptHash> + '_ {
        self.0.iter().copied()
    }

    fn into_set(self) -> std::collections::BTreeSet<ScriptHash> {
        assert!(!self.0.is_empty());
        self.0
    }
}

#[derive(Debug, Default, PartialEq, Eq)]
struct Entries {
    by_id: std::collections::BTreeMap<TxId, Box<Entry>>,
    txids: std::collections::BTreeMap<Hash, TxId>,
    wtxids: std::collections::BTreeMap<Hash, TxId>,
    times: std::collections::BTreeSet<(u64, TxId)>,
    spends: std::collections::BTreeMap<crate::transaction::OutPoint, TxId>,
    script_hashes: std::collections::BTreeMap<ScriptHash, std::collections::BTreeSet<TxId>>,
    script_hash_entries: usize,
    heap_bytes: usize,
    total: Total,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Total {
    pub(crate) count: usize,
    pub(crate) virtual_size: usize,
    pub(crate) fee_sats: i64,
}

impl Total {
    fn add(&mut self, entry: &Entry) {
        self.count += 1;
        self.virtual_size += entry.virtual_size();
        self.fee_sats = self.fee_sats.saturating_add(entry.fee.satoshis());
    }

    fn remove(&mut self, entry: &Entry) {
        self.count -= 1;
        self.virtual_size -= entry.virtual_size();
        self.fee_sats = self.fee_sats.saturating_sub(entry.fee.satoshis());
    }
}

impl Entries {
    fn insert(&mut self, id: TxId, entry: Box<Entry>) -> EntryScriptHashes {
        let transaction = &entry.transaction;
        assert_eq!(self.txids.insert(transaction.txid(), id), None);
        assert_eq!(self.wtxids.insert(transaction.wtxid(), id), None);
        assert!(self.times.insert((entry.time, id)));
        if !entry.input_coins.is_empty() {
            assert_eq!(
                entry.input_coins.len(),
                transaction.checked().inputs_count().get()
            );
        }
        for outpoint in transaction.inputs() {
            assert_eq!(self.spends.insert(outpoint, id), None);
        }
        let script_hashes = EntryScriptHashes::from_entry(&entry);
        for script_hash in script_hashes.iter() {
            assert!(
                self.script_hashes
                    .entry(script_hash)
                    .or_default()
                    .insert(id)
            );
            self.script_hash_entries += 1;
        }
        self.heap_bytes += transaction.heap_bytes() + input_coins_bytes(&entry);
        self.total.add(&entry);
        assert!(self.by_id.insert(id, entry).is_none());
        script_hashes
    }

    fn remove(&mut self, id: TxId) -> (Box<Entry>, EntryScriptHashes) {
        let Some(entry) = self.by_id.remove(&id) else {
            unreachable!("{id:?} has no entry");
        };
        let transaction = &entry.transaction;
        assert_eq!(self.txids.remove(&transaction.txid()), Some(id));
        assert_eq!(self.wtxids.remove(&transaction.wtxid()), Some(id));
        assert!(self.times.remove(&(entry.time, id)));
        if !entry.input_coins.is_empty() {
            assert_eq!(
                entry.input_coins.len(),
                transaction.checked().inputs_count().get()
            );
        }
        for outpoint in transaction.inputs() {
            assert_eq!(self.spends.remove(&outpoint), Some(id));
        }
        let script_hashes = EntryScriptHashes::from_entry(&entry);
        for script_hash in script_hashes.iter() {
            let set = self
                .script_hashes
                .get_mut(&script_hash)
                .expect("removed entry script hash must be indexed");
            assert!(set.remove(&id));
            if set.is_empty() {
                self.script_hashes.remove(&script_hash);
            }
            self.script_hash_entries -= 1;
        }
        self.heap_bytes -= transaction.heap_bytes() + input_coins_bytes(&entry);
        self.total.remove(&entry);
        (entry, script_hashes)
    }

    fn id(&self, txid: Hash) -> Option<TxId> {
        self.txids.get(&txid).copied()
    }

    fn spender(&self, outpoint: crate::transaction::OutPoint) -> Option<TxId> {
        self.spends.get(&outpoint).copied()
    }

    fn spenders(&self, txid: Hash) -> impl Iterator<Item = TxId> {
        let [first, last] = [0, u32::MAX].map(|vout| crate::transaction::OutPoint { txid, vout });
        self.spends.range(first..=last).map(|(_, &id)| id)
    }

    fn older_than(&self, time: u64) -> Vec<TxId> {
        self.times
            .iter()
            .take_while(|(entered, _)| *entered < time)
            .map(|&(_, id)| id)
            .collect()
    }

    fn bytes(&self) -> usize {
        self.by_id.len() * ENTRY_BYTES
            + self.spends.len() * SPEND_BYTES
            + self.script_hash_entries * SCRIPT_HASH_ENTRY_BYTES
            + self.heap_bytes
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct Rate(u128);

impl Rate {
    fn from_sat_per_kvb(rate: u64) -> Rate {
        Rate(u128::from(rate) << RATE_FRACTION_BITS)
    }

    fn sat_per_kvb(self) -> u64 {
        let rounded = (self.0 + (1 << (RATE_FRACTION_BITS - 1))) >> RATE_FRACTION_BITS;
        u64::try_from(rounded).unwrap_or(u64::MAX)
    }

    fn after(self, elapsed_secs: u64, half_life: HalfLife) -> Rate {
        let half_life_secs = half_life.secs();
        let halvings = u32::try_from(elapsed_secs / half_life_secs).unwrap_or(u32::MAX);
        let rest = ((elapsed_secs % half_life_secs) << DECAY_STEPS) / half_life_secs;
        let halved = self.0.checked_shr(halvings).unwrap_or(0);
        Rate(
            HALF_ROOTS
                .iter()
                .zip((0..DECAY_STEPS).rev())
                .filter(|&(_, bit)| (rest >> bit) & 1 == 1)
                .fold(halved, |rate, (root, _)| {
                    (rate * root) >> RATE_FRACTION_BITS
                }),
        )
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum HalfLife {
    Hours12,
    Hours6,
    Hours3,
}

impl HalfLife {
    fn secs(self) -> u64 {
        match self {
            HalfLife::Hours12 => HALF_LIFE_SECS,
            HalfLife::Hours6 => HALF_LIFE_SECS / 2,
            HalfLife::Hours3 => HALF_LIFE_SECS / 4,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum MinFee {
    Held(Rate),
    Falling {
        rate: Rate,
        since: u64,
        half_life: HalfLife,
    },
}

impl MinFee {
    pub(crate) const ZERO: MinFee = MinFee::Held(Rate(0));

    fn rate(self, now: u64) -> Rate {
        match self {
            MinFee::Held(rate) => rate,
            MinFee::Falling {
                rate,
                since,
                half_life,
            } => rate.after(now.saturating_sub(since), half_life),
        }
    }

    pub(crate) fn sat_per_kvb(self, now: u64) -> u64 {
        let rate = self.rate(now);
        if rate < MIN_FEE_RATE_MIN {
            return 0;
        }
        rate.sat_per_kvb()
            .max(crate::policy::INCREMENTAL_RELAY_FEE_SAT_PER_KVB)
    }

    pub(crate) fn raise(&mut self, sat_per_kvb: u64, now: u64) {
        let rate = Rate::from_sat_per_kvb(sat_per_kvb);
        if rate > self.rate(now) {
            *self = MinFee::Held(rate);
        }
    }

    pub(crate) fn block_connected(&mut self, half_life: HalfLife, now: u64) {
        if let MinFee::Held(rate) = *self {
            *self = MinFee::Falling {
                rate,
                since: now,
                half_life,
            };
        }
    }

    fn set_half_life(&mut self, half_life: HalfLife, now: u64) {
        if let MinFee::Falling { half_life: old, .. } = *self
            && old != half_life
        {
            *self = MinFee::Falling {
                rate: self.rate(now),
                since: now,
                half_life,
            };
        }
    }
}

fn evicted_sat_per_kvb(chunk: crate::cluster_linearize::FeeFrac) -> u64 {
    let fee = u128::try_from(chunk.fee).unwrap_or(0);
    let weight = usize::try_from(chunk.size).unwrap_or(0);
    let virtual_size = weight
        .div_ceil(crate::transaction::WITNESS_SCALE_FACTOR)
        .max(1);
    const { assert!(usize::BITS <= u128::BITS) };
    let rate = fee * u128::from(crate::policy::VBYTES_PER_KVB) / virtual_size as u128;
    u64::try_from(rate).unwrap_or(u64::MAX)
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Evictions {
    pub(crate) size: u64,
    pub(crate) expiry: u64,
    pub(crate) replaced: u64,
    pub(crate) conflict: u64,
    pub(crate) reorg: u64,
    pub(crate) fault: u64,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Errors {
    pub(crate) sync: u64,
    pub(crate) accept: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Stats {
    pub(crate) transactions: usize,
    pub(crate) bytes: usize,
    pub(crate) min_fee: MinFee,
    pub(crate) evictions: Evictions,
    pub(crate) accepts: u64,
    pub(crate) rejects: crate::mempool_accept::Rejects,
    pub(crate) errors: Errors,
    pub(crate) updates: u64,
}

impl Stats {
    pub(crate) const EMPTY: Stats = Stats {
        transactions: 0,
        bytes: 0,
        min_fee: MinFee::ZERO,
        evictions: Evictions {
            size: 0,
            expiry: 0,
            replaced: 0,
            conflict: 0,
            reorg: 0,
            fault: 0,
        },
        accepts: 0,
        rejects: crate::mempool_accept::Rejects::NONE,
        errors: Errors { sync: 0, accept: 0 },
        updates: 0,
    };
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum UnconfirmedCoin {
    Found(crate::transaction::SpendableOutput),
    Missing,
    NotInMempool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Coin {
    Unconfirmed(crate::transaction::SpendableOutput),
    Confirmed(crate::utxo_forest::ForestCoin),
}

impl Coin {
    pub(crate) fn output(&self) -> &crate::transaction::SpendableOutput {
        match self {
            Coin::Unconfirmed(output) => output,
            Coin::Confirmed(coin) => coin.output(),
        }
    }
}

#[derive(Debug)]
pub(crate) struct Mempool {
    bytes_max: usize,
    graph: crate::txgraph::TxGraph,
    entries: Entries,
    fee_deltas: std::collections::BTreeMap<Hash, FeeDelta>,
    updates: u64,
    min_fee: MinFee,
    evictions: Evictions,
    accepts: u64,
    rejects: crate::mempool_accept::Rejects,
    errors: Errors,
    stats: tokio::sync::watch::Sender<Stats>,
    deltas: tokio::sync::broadcast::Sender<ScriptDelta>,
    pending_deltas: PendingScriptDeltas,
    next_sequence: std::num::NonZeroU64,
    pending_sequence_events: Vec<SequenceEvent>,
    estimator: crate::fee_estimator::FeeEstimator,
    unbroadcast: std::collections::BTreeSet<Hash>,
    #[cfg(test)]
    staging_activity: StagingActivity,
}

#[cfg(test)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct StagingActivity {
    pub(crate) removes: u64,
    pub(crate) adds: u64,
    pub(crate) diagrams: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Info {
    pub(crate) total: Total,
    pub(crate) memory_bytes: usize,
    pub(crate) memory_bytes_max: usize,
    pub(crate) min_sat_per_kvb: u64,
    pub(crate) unbroadcast_count: usize,
    pub(crate) is_optimal: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct EntryInfo {
    pub(crate) txid: Hash,
    pub(crate) wtxid: Hash,
    pub(crate) virtual_size: usize,
    pub(crate) weight: usize,
    pub(crate) time: u64,
    pub(crate) height: usize,
    pub(crate) fee_sats: i64,
    pub(crate) modified_fee_sats: i64,
    pub(crate) ancestors: Total,
    pub(crate) descendants: Total,
    pub(crate) chunk: crate::cluster_linearize::FeeFrac,
    pub(crate) depends: Vec<Hash>,
    pub(crate) spent_by: Vec<Hash>,
    pub(crate) is_replaceable: bool,
    pub(crate) is_unbroadcast: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ClusterChunk {
    fee_sats: i64,
    weight: std::num::NonZeroU32,
    txids: Vec<Hash>,
}

impl ClusterChunk {
    pub(crate) fn new(
        fee_sats: i64,
        weight: std::num::NonZeroU32,
        txids: Vec<Hash>,
    ) -> ClusterChunk {
        assert!(!txids.is_empty());
        assert!(txids.len() <= crate::cluster_linearize::CLUSTER_COUNT_MAX);
        assert!(i64::from(weight.get()) <= crate::txgraph::CLUSTER_WEIGHT_MAX);
        ClusterChunk {
            fee_sats,
            weight,
            txids,
        }
    }

    pub(crate) fn fee_sats(&self) -> i64 {
        self.fee_sats
    }

    pub(crate) fn weight(&self) -> u64 {
        u64::from(self.weight.get())
    }

    pub(crate) fn txids(&self) -> &[Hash] {
        assert!(!self.txids.is_empty());
        &self.txids
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ClusterInfo {
    chunks: Vec<ClusterChunk>,
}

impl ClusterInfo {
    pub(crate) fn new(chunks: Vec<ClusterChunk>) -> ClusterInfo {
        assert!(!chunks.is_empty());
        assert!(chunks.len() <= crate::cluster_linearize::CLUSTER_COUNT_MAX);
        let info = ClusterInfo { chunks };
        let weight_max = u64::try_from(crate::txgraph::CLUSTER_WEIGHT_MAX)
            .expect("cluster weight limit is non-negative");
        assert!(info.weight() > 0);
        assert!(info.weight() <= weight_max);
        assert!(info.tx_count() > 0);
        assert!(info.tx_count() <= crate::cluster_linearize::CLUSTER_COUNT_MAX);
        info
    }

    pub(crate) fn weight(&self) -> u64 {
        assert!(!self.chunks.is_empty());
        self.chunks.iter().map(ClusterChunk::weight).sum()
    }

    pub(crate) fn tx_count(&self) -> usize {
        assert!(!self.chunks.is_empty());
        self.chunks.iter().map(|chunk| chunk.txids().len()).sum()
    }

    pub(crate) fn chunks(&self) -> &[ClusterChunk] {
        assert!(!self.chunks.is_empty());
        &self.chunks
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct DiagramPoint {
    pub(crate) weight: u64,
    pub(crate) fee_sats: i64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct SpendingPrevout {
    pub(crate) outpoint: crate::transaction::OutPoint,
    pub(crate) spending_txid: Option<Hash>,
}

pub(crate) fn modified_fee_sats(fee: crate::transaction::Amount, delta: i64) -> i64 {
    let fee_max = crate::cluster_linearize::FEE_MAX;
    let modified = fee
        .satoshis()
        .saturating_add(delta)
        .clamp(-fee_max, fee_max);
    assert!((-fee_max..=fee_max).contains(&modified));
    modified
}

pub(crate) fn sat_per_kvb(fee_sats: i64, virtual_size: usize) -> u64 {
    const { assert!(usize::BITS <= u128::BITS) };
    let fee = u128::try_from(fee_sats).unwrap_or(0);
    let rate = fee * u128::from(crate::policy::VBYTES_PER_KVB) / virtual_size.max(1) as u128;
    u64::try_from(rate).unwrap_or(u64::MAX)
}

fn output_coin(entry: &Entry, vout: u32) -> UnconfirmedCoin {
    let output = usize::try_from(vout)
        .ok()
        .and_then(|vout| entry.transaction.checked().outputs().iter().nth(vout));
    match output {
        Some(crate::transaction::CheckedOutput::Spendable(output)) => {
            UnconfirmedCoin::Found(output.clone())
        }
        Some(crate::transaction::CheckedOutput::Unspendable(_)) | None => UnconfirmedCoin::Missing,
    }
}

impl Mempool {
    pub(crate) fn new(bytes_max: std::num::NonZeroUsize, seed: u64) -> Mempool {
        Mempool {
            bytes_max: bytes_max.get(),
            graph: crate::txgraph::TxGraph::new(crate::txgraph::LIMITS, seed),
            entries: Entries::default(),
            fee_deltas: std::collections::BTreeMap::new(),
            updates: 0,
            min_fee: MinFee::ZERO,
            evictions: Evictions::default(),
            accepts: 0,
            rejects: crate::mempool_accept::Rejects::NONE,
            errors: Errors::default(),
            stats: tokio::sync::watch::Sender::new(Stats::EMPTY),
            deltas: tokio::sync::broadcast::Sender::new(MEMPOOL_DELTAS_MAX),
            pending_deltas: PendingScriptDeltas::Empty,
            next_sequence: std::num::NonZeroU64::MIN,
            pending_sequence_events: Vec::new(),
            estimator: crate::fee_estimator::FeeEstimator::new(),
            unbroadcast: std::collections::BTreeSet::new(),
            #[cfg(test)]
            staging_activity: StagingActivity::default(),
        }
    }

    #[cfg(test)]
    pub(crate) fn staging_activity(&self) -> StagingActivity {
        self.staging_activity
    }

    pub(crate) fn watch_stats(&self) -> tokio::sync::watch::Receiver<Stats> {
        self.stats.subscribe()
    }

    pub(crate) fn deltas_sender(&self) -> tokio::sync::broadcast::Sender<ScriptDelta> {
        self.deltas.clone()
    }

    pub(crate) fn has_pending_sequence_events(&self) -> bool {
        !self.pending_sequence_events.is_empty()
    }

    pub(crate) fn sequence(&self) -> std::num::NonZeroU64 {
        self.next_sequence
    }

    pub(crate) fn take_sequence_events(&mut self) -> Vec<SequenceEvent> {
        let events = std::mem::take(&mut self.pending_sequence_events);
        assert!(self.pending_sequence_events.is_empty());
        events
    }

    pub(crate) fn reset_sequence(&mut self) {
        self.pending_sequence_events.clear();
        self.next_sequence = std::num::NonZeroU64::MIN;
        assert!(!self.has_pending_sequence_events());
    }

    fn record_sequence_event(&mut self, kind: SequenceEventKind, txid: Hash) {
        let sequence = self.next_sequence;
        self.next_sequence = sequence
            .checked_add(1)
            .expect("mempool sequence number does not overflow u64");
        assert!(self.next_sequence > sequence);
        self.pending_sequence_events.push(SequenceEvent {
            kind,
            txid,
            sequence,
        });
    }

    pub(crate) fn script_hash_txs(&self, script_hash: ScriptHash) -> Vec<ScriptHashTx> {
        let Some(ids) = self.entries.script_hashes.get(&script_hash) else {
            return Vec::new();
        };
        let mut results = Vec::with_capacity(ids.len());
        for &id in ids {
            let entry = self.entry(id).expect("indexed tx id must exist in mempool");
            let txid = entry.transaction.txid();
            let has_unconfirmed_parent = entry
                .transaction
                .inputs()
                .any(|outpoint| self.entries.id(outpoint.txid).is_some());
            let mut outputs = Vec::new();
            for (index, output) in entry.transaction.checked().outputs().iter().enumerate() {
                if crate::txindex::script_hash(output.script_pubkey()) == script_hash {
                    let vout = u32::try_from(index).expect("output index fits in u32");
                    let outpoint = crate::transaction::OutPoint { txid, vout };
                    let value_sats =
                        u64::try_from(output.value().satoshis()).expect("output value is >= 0");
                    outputs.push(ScriptHashOutput {
                        vout,
                        value_sats,
                        is_spent_in_mempool: self.entries.spends.contains_key(&outpoint),
                    });
                }
            }
            let mut spent_inputs = Vec::new();
            for (outpoint, &(input_script_hash, amount)) in
                entry.transaction.inputs().zip(entry.input_coins.iter())
            {
                if input_script_hash == script_hash {
                    let value_sats =
                        u64::try_from(amount.satoshis()).expect("input coin value is >= 0");
                    spent_inputs.push((outpoint, value_sats));
                }
            }
            let fee_sats = u64::try_from(entry.fee.satoshis()).expect("mempool fee is >= 0");
            results.push(ScriptHashTx {
                txid,
                fee_sats,
                has_unconfirmed_parent,
                outputs,
                spent_inputs,
            });
        }
        results
    }

    pub(crate) fn fee_histogram_entries(&self) -> Vec<(u64, usize)> {
        self.entries()
            .map(|entry| {
                let fee_sats = u64::try_from(entry.fee.satoshis()).expect("mempool fee is >= 0");
                (fee_sats, entry.virtual_size())
            })
            .collect()
    }

    pub(crate) fn recent_txs(&self) -> Vec<RecentTx> {
        let limit = RECENT_COUNT_MAX.min(self.entries.times.len());
        let mut recent = Vec::with_capacity(limit);
        for &(_, id) in self.entries.times.iter().rev().take(limit) {
            let entry = self.entry(id).expect("timed tx id must exist in mempool");
            let fee_sats = u64::try_from(entry.fee.satoshis()).expect("mempool fee is >= 0");
            let vsize = entry.virtual_size();
            assert!(vsize > 0);
            recent.push(RecentTx {
                txid: entry.transaction.txid(),
                fee_sats,
                vsize,
            });
        }
        assert_eq!(recent.len(), limit);
        recent
    }

    pub(crate) fn outpoint_status(
        &self,
        outpoint: crate::transaction::OutPoint,
    ) -> MempoolOutpointStatus {
        let has_unconfirmed_parent = |entry: &Entry| {
            entry
                .transaction
                .inputs()
                .any(|input| self.entries.id(input.txid).is_some())
        };
        let spender = self.spender(outpoint);
        let Some(entry) = self.get(outpoint.txid) else {
            return MempoolOutpointStatus::LookupConfirmed {
                spender: spender.map(|entry| MempoolSpender {
                    txid: entry.transaction.txid(),
                    has_unconfirmed_parent: has_unconfirmed_parent(entry),
                }),
            };
        };
        let outputs = entry.transaction.checked().outputs();
        let Some(output) = outputs.iter().nth(outpoint.vout as usize) else {
            assert!(spender.is_none());
            return MempoolOutpointStatus::MissingOutput;
        };
        assert_eq!(entry.transaction.txid(), outpoint.txid);
        MempoolOutpointStatus::Funded {
            script_hash: crate::txindex::script_hash(output.script_pubkey()),
            has_unconfirmed_parent: has_unconfirmed_parent(entry),
            spender: spender.map(|entry| entry.transaction.txid()),
        }
    }

    pub(crate) fn get(&self, txid: Hash) -> Option<&Entry> {
        self.entry(self.entries.id(txid)?)
    }

    pub(crate) fn get_by_wtxid(&self, wtxid: Hash) -> Option<&Entry> {
        self.entry(*self.entries.wtxids.get(&wtxid)?)
    }

    pub(crate) fn spender(&self, outpoint: crate::transaction::OutPoint) -> Option<&Entry> {
        self.entry(self.entries.spender(outpoint)?)
    }

    pub(crate) fn spending_prevouts(
        &self,
        outpoints: Vec<crate::transaction::OutPoint>,
    ) -> Vec<SpendingPrevout> {
        assert!(!outpoints.is_empty());
        assert!(outpoints.len() <= SPENDING_PREVOUTS_MAX);
        let expected_count = outpoints.len();
        let mut spenders = Vec::with_capacity(expected_count);
        for outpoint in outpoints {
            let spending_txid = self.spender(outpoint).map(|entry| entry.transaction.txid());
            spenders.push(SpendingPrevout {
                outpoint,
                spending_txid,
            });
        }
        assert_eq!(spenders.len(), expected_count);
        spenders
    }

    pub(crate) fn is_spent(&self, outpoint: crate::transaction::NonNullOutPoint) -> bool {
        self.entries.spender(outpoint.outpoint()).is_some()
    }

    fn entry(&self, id: TxId) -> Option<&Entry> {
        self.entries.by_id.get(&id).map(Box::as_ref)
    }

    pub(crate) fn unconfirmed_coin(
        &self,
        outpoint: crate::transaction::NonNullOutPoint,
    ) -> UnconfirmedCoin {
        let crate::transaction::OutPoint { txid, vout } = outpoint.outpoint();
        let Some(entry) = self.get(txid) else {
            return UnconfirmedCoin::NotInMempool;
        };
        output_coin(entry, vout)
    }

    #[cfg(any(test, fuzzing))]
    pub(crate) fn coin<E>(
        &self,
        outpoint: crate::transaction::NonNullOutPoint,
        confirmed: impl FnOnce(
            crate::transaction::NonNullOutPoint,
        ) -> Result<Option<crate::utxo_forest::ForestCoin>, E>,
    ) -> Result<Option<Coin>, E> {
        match self.unconfirmed_coin(outpoint) {
            UnconfirmedCoin::Found(output) => Ok(Some(Coin::Unconfirmed(output))),
            UnconfirmedCoin::Missing => Ok(None),
            UnconfirmedCoin::NotInMempool => Ok(confirmed(outpoint)?.map(Coin::Confirmed)),
        }
    }

    pub(crate) fn min_fee_rate(&self, now: u64) -> u64 {
        self.min_fee.sat_per_kvb(now)
    }

    pub(crate) fn change_set(&mut self) -> Result<ChangeSet<'_>, Error> {
        self.graph.start_staging()?;
        Ok(ChangeSet {
            pool: self,
            removed: std::collections::BTreeSet::new(),
            added: StagedEntries::default(),
        })
    }

    pub(crate) fn block_connected(&mut self, now: u64) {
        let half_life = self.half_life();
        self.min_fee.block_connected(half_life, now);
        self.publish();
    }

    pub(crate) fn connect_block(
        &mut self,
        height: usize,
        transactions: &[crate::transaction::CheckedRegularTransaction],
        now: u64,
    ) -> Result<(), Error> {
        let entries = &self.entries;
        let confirmed = transactions
            .iter()
            .map(crate::transaction::CheckedRegularTransaction::txid)
            .filter(|&txid| entries.id(txid).is_some());
        self.estimator.connect_block(height, confirmed);
        let mut changed = false;
        for transaction in transactions {
            let txid = transaction.txid();
            if self.fee_deltas.remove(&txid).is_some() {
                changed = true;
            }
            if let Some(id) = self.entries.id(txid) {
                self.evict([id], RemovalKind::Block);
                changed = true;
                continue;
            }
            for input in transaction.inputs() {
                let Some(id) = self.entries.spender(input.previous_output().outpoint()) else {
                    continue;
                };
                let conflict = self.entry(id).expect("indexed spender exists in mempool");
                let conflict_txid = conflict.transaction.txid();
                let evicted = self.evict_with_descendants(&[id])?;
                assert!(evicted > 0);
                assert!(self.entry(id).is_none());
                self.fee_deltas.remove(&conflict_txid);
                self.evictions.conflict = self.evictions.conflict.saturating_add(evicted);
                changed = true;
            }
        }
        if changed {
            self.updates = self.updates.saturating_add(1);
        }
        self.graph.do_work(POST_CHANGE_COST)?;
        self.block_connected(now);
        Ok(())
    }

    pub(crate) fn evict_unspendable_without_publish(
        &mut self,
        txids: &[Hash],
    ) -> Result<(), Error> {
        let ids: Vec<TxId> = txids
            .iter()
            .filter_map(|&txid| self.entries.id(txid))
            .collect();
        let evicted = self.evict_with_descendants(&ids)?;
        if evicted > 0 {
            self.updates = self.updates.saturating_add(1);
        }
        self.evictions.reorg = self.evictions.reorg.saturating_add(evicted);
        Ok(())
    }

    pub(crate) fn spenders(&self, txid: Hash) -> Vec<Hash> {
        let spenders: std::collections::BTreeSet<TxId> = self.entries.spenders(txid).collect();
        self.txids(spenders)
    }

    fn txids(&self, ids: impl IntoIterator<Item = TxId>) -> Vec<Hash> {
        ids.into_iter()
            .filter_map(|id| self.entry(id))
            .map(|entry| entry.transaction.txid())
            .collect()
    }

    pub(crate) fn entries(&self) -> impl Iterator<Item = &Entry> {
        self.entries.by_id.values().map(Box::as_ref)
    }

    pub(crate) fn set_lock_points(&mut self, txid: Hash, lock_points: LockPoints) {
        if let Some(id) = self.entries.id(txid)
            && let Some(entry) = self.entries.by_id.get_mut(&id)
        {
            entry.lock_points = lock_points;
        }
    }

    pub(crate) fn clear_on_fault(&mut self) -> u64 {
        let ids: Vec<TxId> = self.entries.by_id.keys().copied().collect();
        let evicted = self.evict(ids, RemovalKind::NonBlock);
        if evicted > 0 {
            self.updates = self.updates.saturating_add(1);
        }
        self.evictions.fault = self.evictions.fault.saturating_add(evicted);
        self.errors.sync = self.errors.sync.saturating_add(1);
        self.pending_deltas.reset();
        assert!(self.entries.by_id.is_empty());
        assert_eq!(self.bytes(), 0);
        self.publish();
        evicted
    }

    pub(crate) fn track_fee(&mut self, txid: Hash) {
        let Some(entry) = self.get(txid) else {
            return;
        };
        let has_parent = entry
            .transaction
            .inputs()
            .any(|outpoint| self.entries.id(outpoint.txid).is_some());
        if !has_parent {
            let (height, sat_per_kvb) = (entry.height, entry.sat_per_kvb());
            self.estimator.add(txid, height, sat_per_kvb);
        }
    }

    pub(crate) fn estimate_fee(
        &self,
        target: usize,
        mode: crate::fee_estimator::Mode,
        now: u64,
    ) -> crate::fee_estimator::Estimate {
        let mut estimate = self.estimator.estimate(target, mode);
        let rate_min = self
            .min_fee_rate(now)
            .max(crate::policy::MIN_RELAY_FEE_SAT_PER_KVB);
        estimate.sat_per_kvb = estimate
            .sat_per_kvb
            .and_then(|rate| std::num::NonZeroU64::new(rate.get().max(rate_min)));
        estimate
    }

    pub(crate) fn restore_fee_estimator(
        &mut self,
        saved: crate::fee_estimator::SavedFeeEstimator,
        connected_height: usize,
    ) -> crate::fee_estimator::RestoreOutcome {
        assert_eq!(self.entries.total.count, 0);
        assert!(self.estimator.is_fresh());
        match crate::fee_estimator::FeeEstimator::from_saved(saved, connected_height) {
            crate::fee_estimator::RestoreResult::Loaded { estimator, report } => {
                self.estimator = *estimator;
                assert!(!self.estimator.is_fresh());
                assert_eq!(self.estimator.best_height(), connected_height);
                crate::fee_estimator::RestoreOutcome::Loaded(report)
            }
            crate::fee_estimator::RestoreResult::Empty => {
                assert!(self.estimator.is_fresh());
                crate::fee_estimator::RestoreOutcome::Empty
            }
            crate::fee_estimator::RestoreResult::Stale => {
                assert!(self.estimator.is_fresh());
                crate::fee_estimator::RestoreOutcome::Stale
            }
            crate::fee_estimator::RestoreResult::Rollback => {
                assert!(self.estimator.is_fresh());
                crate::fee_estimator::RestoreOutcome::Rollback
            }
        }
    }

    pub(crate) fn fee_estimator_snapshot(&self) -> crate::fee_estimator::SavedFeeEstimator {
        self.estimator.snapshot()
    }

    pub(crate) fn mark_unbroadcast(&mut self, txid: Hash) {
        assert!(self.get(txid).is_some());
        self.unbroadcast.insert(txid);
    }

    pub(crate) fn mark_broadcast(&mut self, txid: Hash) {
        self.unbroadcast.remove(&txid);
    }

    pub(crate) fn unbroadcast(&self) -> impl Iterator<Item = &Entry> {
        self.unbroadcast.iter().filter_map(|&txid| self.get(txid))
    }

    pub(crate) fn info(&mut self, now: u64) -> Info {
        Info {
            total: self.entries.total,
            memory_bytes: self.bytes(),
            memory_bytes_max: self.bytes_max,
            min_sat_per_kvb: self
                .min_fee_rate(now)
                .max(crate::policy::MIN_RELAY_FEE_SAT_PER_KVB),
            unbroadcast_count: self.unbroadcast.len(),
            is_optimal: self.graph.do_work(0) == Ok(true),
        }
    }

    fn fee_delta_sats(&self, txid: Hash) -> i64 {
        self.fee_deltas
            .get(&txid)
            .copied()
            .map_or(0, FeeDelta::satoshis)
    }

    pub(crate) fn modified_fee_sats(&self, entry: &Entry) -> i64 {
        entry.modified_fee_sats(self.fee_delta_sats(entry.transaction.txid()))
    }

    fn modified_total(&self, ids: &std::collections::BTreeSet<TxId>) -> Total {
        let mut total = Total::default();
        for entry in ids.iter().filter_map(|&id| self.entry(id)) {
            total.count += 1;
            total.virtual_size += entry.virtual_size();
            total.fee_sats = total.fee_sats.saturating_add(self.modified_fee_sats(entry));
        }
        total
    }

    pub(crate) fn prioritise_transaction(
        &mut self,
        txid: Hash,
        fee_delta: i64,
    ) -> Result<(), PrioritiseError> {
        let fee_max = crate::cluster_linearize::FEE_MAX;
        if !(-fee_max..=fee_max).contains(&fee_delta) {
            return Err(PrioritiseError::FeeOutOfRange);
        }
        if let Some(id) = self.entries.id(txid) {
            let entry = self.entry(id).expect("indexed tx id exists in mempool");
            if crate::policy::dust_outputs(entry.transaction.checked())
                .next()
                .is_some()
            {
                return Err(PrioritiseError::DustOutputs);
            }
        }
        if fee_delta == 0 {
            return Ok(());
        }
        let current = self.fee_delta_sats(txid);
        let next = current
            .checked_add(fee_delta)
            .ok_or(PrioritiseError::FeeOutOfRange)?;
        if !(-fee_max..=fee_max).contains(&next) {
            return Err(PrioritiseError::FeeOutOfRange);
        }
        let next_delta = FeeDelta::new(next);
        if next_delta.is_some()
            && !self.fee_deltas.contains_key(&txid)
            && self.fee_deltas.len() >= FEE_DELTAS_MAX
        {
            return Err(PrioritiseError::TooManyDeltas);
        }
        let work_result = if let Some(id) = self.entries.id(txid) {
            let modified = self
                .entry(id)
                .expect("indexed tx id exists in mempool")
                .modified_fee_sats(next);
            self.graph
                .set_fee(id, modified)
                .map_err(PrioritiseError::Graph)?;
            match next_delta {
                Some(delta) => {
                    self.fee_deltas.insert(txid, delta);
                }
                None => {
                    self.fee_deltas.remove(&txid);
                }
            }
            self.graph
                .do_work(POST_CHANGE_COST)
                .map_err(PrioritiseError::Graph)
        } else {
            match next_delta {
                Some(delta) => {
                    self.fee_deltas.insert(txid, delta);
                }
                None => {
                    self.fee_deltas.remove(&txid);
                }
            }
            Ok(true)
        };
        assert!(self.fee_deltas.len() <= FEE_DELTAS_MAX);
        self.updates = self.updates.saturating_add(1);
        self.publish();
        work_result?;
        Ok(())
    }

    pub(crate) fn prioritised_transactions(&self) -> Vec<PrioritisedTransaction> {
        assert!(self.fee_deltas.len() <= FEE_DELTAS_MAX);
        self.fee_deltas
            .iter()
            .map(|(&txid, &delta)| {
                let fee_delta = delta.satoshis();
                let modified_fee = self
                    .get(txid)
                    .map(|entry| entry.modified_fee_sats(fee_delta));
                PrioritisedTransaction {
                    txid,
                    fee_delta,
                    modified_fee,
                }
            })
            .collect()
    }

    pub(crate) fn block_template(
        &mut self,
        height: usize,
        prev_median_time_past: u64,
    ) -> Result<TemplateSelection, Error> {
        let mut selected_ids: Vec<TxId> = Vec::new();
        let mut total_weight = 0usize;
        let mut total_sigops = 0usize;
        let mut total_fees = crate::transaction::Amount::ZERO;
        let lock_time_cutoff = u32::try_from(prev_median_time_past).unwrap_or(u32::MAX);
        let updates = self.updates;
        {
            let mut builder = self.graph.block_builder()?;
            while let Some(chunk) = builder.current() {
                assert!(chunk.feerate.size > 0);
                if chunk.feerate.lower(BLOCK_MIN_FEE_RATE) {
                    break;
                }
                let mut chunk_weight = 0usize;
                let mut chunk_sigops = 0usize;
                let mut chunk_base_fees = crate::transaction::Amount::ZERO;
                let mut fits = true;
                for &id in &chunk.txs {
                    let entry = self
                        .entries
                        .by_id
                        .get(&id)
                        .map(Box::as_ref)
                        .expect("graph tx id exists in mempool");
                    if height < entry.lock_points.height_min
                        || prev_median_time_past < entry.lock_points.median_time_past_min
                        || !entry
                            .transaction
                            .checked()
                            .is_final(height, lock_time_cutoff)
                    {
                        fits = false;
                        break;
                    }
                    chunk_weight = chunk_weight.saturating_add(entry.transaction.weight);
                    chunk_sigops = chunk_sigops.saturating_add(entry.sigops_cost);
                    let Some(next_chunk_fees) = chunk_base_fees.checked_add(entry.fee) else {
                        fits = false;
                        break;
                    };
                    chunk_base_fees = next_chunk_fees;
                }
                let Some(next_total_fees) = total_fees.checked_add(chunk_base_fees) else {
                    builder.skip();
                    continue;
                };
                if !fits
                    || total_weight.saturating_add(chunk_weight) > BLOCK_TEMPLATE_WEIGHT_MAX
                    || total_sigops.saturating_add(chunk_sigops) > BLOCK_TEMPLATE_SIGOPS_MAX
                    || selected_ids.len().saturating_add(chunk.txs.len())
                        >= crate::block::BLOCK_TRANSACTIONS_COUNT_MAX
                {
                    builder.skip();
                    continue;
                }
                selected_ids.extend(chunk.txs);
                total_weight += chunk_weight;
                total_sigops += chunk_sigops;
                total_fees = next_total_fees;
                builder.include();
            }
        }
        assert!(total_weight <= BLOCK_TEMPLATE_WEIGHT_MAX);
        assert!(total_sigops <= BLOCK_TEMPLATE_SIGOPS_MAX);
        assert!(selected_ids.len() < crate::block::BLOCK_TRANSACTIONS_COUNT_MAX);

        let mut index_by_txid = std::collections::BTreeMap::new();
        for (pos, &id) in selected_ids.iter().enumerate() {
            let entry = self.entry(id).expect("selected tx id exists in mempool");
            index_by_txid.insert(entry.transaction.txid(), pos + 1);
        }

        let mut transactions = Vec::with_capacity(selected_ids.len());
        for (pos, &id) in selected_ids.iter().enumerate() {
            let entry = self.entry(id).expect("selected tx id exists in mempool");
            let mut depends: Vec<usize> = entry
                .transaction
                .inputs()
                .filter_map(|outpoint| index_by_txid.get(&outpoint.txid).copied())
                .collect();
            depends.sort_unstable();
            depends.dedup();
            assert!(depends.iter().all(|&dep| (1..=pos).contains(&dep)));
            transactions.push(TemplateTransaction {
                raw: entry
                    .transaction
                    .encoded(crate::protocol::TxEncoding::Witness),
                txid: entry.transaction.txid(),
                wtxid: entry.transaction.wtxid(),
                fee_sats: entry.fee.satoshis(),
                sigops_cost: entry.sigops_cost,
                weight: entry.transaction.weight,
                depends,
            });
        }
        Ok(TemplateSelection {
            transactions,
            total_fees,
            total_weight,
            updates,
        })
    }

    pub(crate) fn describe(&mut self, txid: Hash) -> Result<Option<EntryInfo>, Error> {
        let Some(id) = self.entries.id(txid) else {
            return Ok(None);
        };
        let main = crate::txgraph::Level::Main;
        let ancestors = self.graph.ancestors(&[id], main)?;
        let descendants = self.graph.descendants(&[id], main)?;
        let chunk = self.graph.main_chunk_fee_rate(id)?;
        let Some(entry) = self.entry(id) else {
            return Ok(None);
        };
        let depends: std::collections::BTreeSet<TxId> = entry
            .transaction
            .inputs()
            .filter_map(|outpoint| self.entries.id(outpoint.txid))
            .collect();
        Ok(Some(EntryInfo {
            txid,
            wtxid: entry.transaction.wtxid(),
            virtual_size: entry.virtual_size(),
            weight: entry.transaction.weight,
            time: entry.time,
            height: entry.height,
            fee_sats: entry.fee.satoshis(),
            modified_fee_sats: self.modified_fee_sats(entry),
            ancestors: self.modified_total(&ancestors),
            descendants: self.modified_total(&descendants),
            chunk,
            depends: self.txids(depends),
            spent_by: self.spenders(txid),
            is_replaceable: ancestors
                .iter()
                .filter_map(|&id| self.entry(id))
                .any(Entry::signals_replacement),
            is_unbroadcast: self.unbroadcast.contains(&txid),
        }))
    }

    pub(crate) fn txids_best_first(&mut self) -> Result<Vec<Hash>, Error> {
        let mut ids = Vec::with_capacity(self.entries.by_id.len());
        let mut chunks = self.graph.block_builder()?;
        while let Some(chunk) = chunks.current() {
            ids.extend(chunk.txs);
            chunks.include();
        }
        assert_eq!(ids.len(), self.entries.by_id.len());
        Ok(self.txids(ids))
    }

    pub(crate) fn ancestor_txids(&mut self, txid: Hash) -> Result<Option<Vec<Hash>>, Error> {
        let Some(id) = self.entries.id(txid) else {
            return Ok(None);
        };
        let mut ids = self.graph.ancestors(&[id], crate::txgraph::Level::Main)?;
        let removed = ids.remove(&id);
        assert!(removed);
        let expected_count = ids.len();
        assert!(expected_count < crate::cluster_linearize::CLUSTER_COUNT_MAX);
        let txids = self.txids(ids);
        assert_eq!(txids.len(), expected_count);
        assert!(!txids.contains(&txid));
        Ok(Some(txids))
    }

    pub(crate) fn ancestor_entries(&mut self, txid: Hash) -> Result<Option<Vec<EntryInfo>>, Error> {
        let Some(txids) = self.ancestor_txids(txid)? else {
            return Ok(None);
        };
        self.describe_all(&txids).map(Some)
    }

    pub(crate) fn descendant_txids(&mut self, txid: Hash) -> Result<Option<Vec<Hash>>, Error> {
        let Some(id) = self.entries.id(txid) else {
            return Ok(None);
        };
        let mut ids = self.graph.descendants(&[id], crate::txgraph::Level::Main)?;
        let removed = ids.remove(&id);
        assert!(removed);
        let expected_count = ids.len();
        assert!(expected_count < crate::cluster_linearize::CLUSTER_COUNT_MAX);
        let txids = self.txids(ids);
        assert_eq!(txids.len(), expected_count);
        assert!(!txids.contains(&txid));
        Ok(Some(txids))
    }

    pub(crate) fn descendant_entries(
        &mut self,
        txid: Hash,
    ) -> Result<Option<Vec<EntryInfo>>, Error> {
        let Some(txids) = self.descendant_txids(txid)? else {
            return Ok(None);
        };
        self.describe_all(&txids).map(Some)
    }

    fn describe_all(&mut self, txids: &[Hash]) -> Result<Vec<EntryInfo>, Error> {
        assert!(txids.len() < crate::cluster_linearize::CLUSTER_COUNT_MAX);
        let mut entries = Vec::with_capacity(txids.len());
        for &txid in txids {
            let entry = self
                .describe(txid)?
                .expect("relative txid exists in mempool");
            entries.push(entry);
        }
        assert_eq!(entries.len(), txids.len());
        Ok(entries)
    }

    pub(crate) fn cluster(&mut self, txid: Hash) -> Result<Option<ClusterInfo>, Error> {
        let Some(id) = self.entries.id(txid) else {
            return Ok(None);
        };
        let raw_chunks = self
            .graph
            .main_cluster_chunks(id)?
            .expect("mempool entry exists in main graph");
        assert!(!raw_chunks.is_empty());
        assert!(raw_chunks.len() <= crate::cluster_linearize::CLUSTER_COUNT_MAX);
        let mut chunks = Vec::with_capacity(raw_chunks.len());
        for chunk in raw_chunks {
            let chunk_weight = u32::try_from(chunk.feerate.size)
                .ok()
                .and_then(std::num::NonZeroU32::new)
                .expect("chunk weight is positive");
            let expected_count = chunk.txs.len();
            assert!(expected_count > 0);
            let txids = self.txids(chunk.txs);
            assert_eq!(txids.len(), expected_count);
            chunks.push(ClusterChunk::new(chunk.feerate.fee, chunk_weight, txids));
        }
        Ok(Some(ClusterInfo::new(chunks)))
    }

    pub(crate) fn feerate_diagram(&mut self) -> Result<Vec<DiagramPoint>, Error> {
        let steps_max = self.entries.by_id.len();
        let mut points = Vec::with_capacity(steps_max + 1);
        points.push(DiagramPoint {
            weight: 0,
            fee_sats: 0,
        });
        let mut chunks = self.graph.block_builder()?;
        let mut weight = 0u64;
        let mut fee_sats = 0i64;
        let mut steps = 0usize;
        let mut tx_count = 0usize;
        while let Some(chunk) = chunks.current() {
            steps += 1;
            assert!(steps <= steps_max);
            assert!(!chunk.txs.is_empty());
            tx_count += chunk.txs.len();
            let chunk_weight =
                u64::try_from(chunk.feerate.size).expect("chunk weight is non-negative");
            assert!(chunk_weight > 0);
            let next_weight = weight
                .checked_add(chunk_weight)
                .expect("mempool cumulative weight fits in u64");
            assert!(next_weight > weight);
            weight = next_weight;
            fee_sats = fee_sats
                .checked_add(chunk.feerate.fee)
                .expect("mempool cumulative fee fits in i64");
            points.push(DiagramPoint { weight, fee_sats });
            chunks.include();
        }
        assert_eq!(tx_count, steps_max);
        assert_eq!(points.len(), steps + 1);
        Ok(points)
    }

    pub(crate) fn snapshot_for_persist(
        &mut self,
    ) -> Result<Vec<crate::mempool_persist::SavedEntry>, Error> {
        let txids = self.txids_best_first()?;
        let mut entries = Vec::with_capacity(txids.len());
        for txid in txids {
            let Some(entry) = self.get(txid) else {
                continue;
            };
            entries.push(crate::mempool_persist::SavedEntry {
                transaction: entry.transaction.checked().to_transaction(),
                time: entry.time,
                unbroadcast: self.unbroadcast.contains(&txid),
            });
        }
        Ok(entries)
    }

    pub(crate) fn limit(&mut self, now: u64) -> Result<(), Error> {
        let expired = self.entries.older_than(now.saturating_sub(EXPIRY_SECS));
        let expired = self
            .graph
            .descendants(&expired, crate::txgraph::Level::Main)?;
        let expired_evicted = self.evict(expired, RemovalKind::NonBlock);
        self.evictions.expiry = self.evictions.expiry.saturating_add(expired_evicted);
        let mut size_evicted = 0u64;
        self.graph.do_work(POST_CHANGE_COST)?;
        while self.bytes() > self.bytes_max {
            let Some(worst) = self.graph.worst_main_chunk()? else {
                break;
            };
            assert!(!worst.txs.is_empty());
            let min_fee = evicted_sat_per_kvb(worst.feerate)
                .saturating_add(crate::policy::INCREMENTAL_RELAY_FEE_SAT_PER_KVB);
            self.min_fee.raise(min_fee, now);
            let evicted = self.evict(worst.txs, RemovalKind::NonBlock);
            size_evicted = size_evicted.saturating_add(evicted);
            self.evictions.size = self.evictions.size.saturating_add(evicted);
        }
        if expired_evicted > 0 || size_evicted > 0 {
            self.updates = self.updates.saturating_add(1);
        }
        assert!(self.bytes() <= self.bytes_max);
        let half_life = self.half_life();
        self.min_fee.set_half_life(half_life, now);
        self.publish();
        Ok(())
    }

    fn evict(&mut self, ids: impl IntoIterator<Item = TxId>, kind: RemovalKind) -> u64 {
        let mut evicted = 0;
        for id in ids {
            self.graph.remove_transaction(id);
            self.forget(id, kind);
            evicted += 1;
        }
        evicted
    }

    fn evict_with_descendants(&mut self, ids: &[TxId]) -> Result<u64, Error> {
        if ids.is_empty() {
            return Ok(0);
        }
        let ids = self.graph.descendants(ids, crate::txgraph::Level::Main)?;
        Ok(self.evict(ids, RemovalKind::NonBlock))
    }

    fn forget(&mut self, id: TxId, kind: RemovalKind) {
        let (entry, script_hashes) = self.entries.remove(id);
        let txid = entry.transaction.txid();
        self.pending_deltas.record(txid, script_hashes);
        self.estimator.remove(txid);
        self.unbroadcast.remove(&txid);
        if kind == RemovalKind::NonBlock {
            self.record_sequence_event(SequenceEventKind::Removed, txid);
        }
    }

    fn bytes(&mut self) -> usize {
        self.entries.bytes() + self.graph.main_memory_bytes()
    }

    fn half_life(&mut self) -> HalfLife {
        let bytes = self.bytes();
        if bytes < self.bytes_max / 4 {
            HalfLife::Hours3
        } else if bytes < self.bytes_max / 2 {
            HalfLife::Hours6
        } else {
            HalfLife::Hours12
        }
    }

    fn publish(&mut self) {
        let transactions = self.entries.by_id.len();
        assert_eq!(
            self.graph.tx_count(crate::txgraph::Level::Main),
            transactions
        );
        let stats = Stats {
            transactions,
            bytes: self.bytes(),
            min_fee: self.min_fee,
            evictions: self.evictions,
            accepts: self.accepts,
            rejects: self.rejects,
            errors: self.errors,
            updates: self.updates,
        };
        self.stats.send_replace(stats);
        if let Some(delta) = self.pending_deltas.take() {
            let _ = self.deltas.send(delta);
        }
    }

    pub(crate) fn count_accepts(&mut self, count: usize) {
        assert!(count > 0);
        assert!(count <= crate::mempool_accept::PACKAGE_COUNT_MAX);
        let count = u64::try_from(count).expect("package size fits in u64");
        self.accepts = self.accepts.saturating_add(count);
        self.publish();
    }

    pub(crate) fn count_reject(&mut self, reject: crate::mempool_accept::Reject) {
        self.rejects.count(reject);
        self.publish();
    }

    pub(crate) fn count_accept_error(&mut self) {
        self.errors.accept = self.errors.accept.saturating_add(1);
        self.publish();
    }
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum ConflictTotals {
    TooManyClusters,
    TooManyTransactions,
    Replaced(Replacements),
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Replacements {
    ids: std::collections::BTreeSet<TxId>,
    pub(crate) total: Total,
}

#[derive(Debug, Default)]
struct StagedEntries {
    by_id: std::collections::BTreeMap<TxId, Box<Entry>>,
    txids: std::collections::BTreeMap<Hash, TxId>,
    wtxids: std::collections::BTreeSet<Hash>,
    spends: std::collections::BTreeMap<crate::transaction::OutPoint, TxId>,
}

impl StagedEntries {
    fn insert(&mut self, id: TxId, entry: Box<Entry>) {
        let transaction = &entry.transaction;
        assert_eq!(self.txids.insert(transaction.txid(), id), None);
        assert!(self.wtxids.insert(transaction.wtxid()));
        if !entry.input_coins.is_empty() {
            assert_eq!(
                entry.input_coins.len(),
                transaction.checked().inputs_count().get()
            );
        }
        for outpoint in transaction.inputs() {
            assert_eq!(self.spends.insert(outpoint, id), None);
        }
        assert!(self.by_id.insert(id, entry).is_none());
        assert_eq!(self.by_id.len(), self.txids.len());
        assert_eq!(self.by_id.len(), self.wtxids.len());
    }

    fn id(&self, txid: Hash) -> Option<TxId> {
        self.txids.get(&txid).copied()
    }

    fn get(&self, id: TxId) -> Option<&Entry> {
        self.by_id.get(&id).map(Box::as_ref)
    }

    fn by_txid(&self, txid: Hash) -> Option<&Entry> {
        let id = self.id(txid)?;
        let entry = self
            .get(id)
            .expect("staged txid index entry must exist in by_id");
        assert_eq!(entry.transaction.txid(), txid);
        Some(entry)
    }

    fn contains_wtxid(&self, wtxid: Hash) -> bool {
        self.wtxids.contains(&wtxid)
    }

    fn spender(&self, outpoint: crate::transaction::OutPoint) -> Option<TxId> {
        self.spends.get(&outpoint).copied()
    }

    fn spenders(&self, txid: Hash) -> impl Iterator<Item = TxId> {
        let [first, last] = [0, u32::MAX].map(|vout| crate::transaction::OutPoint { txid, vout });
        self.spends.range(first..=last).map(|(_, &id)| id)
    }

    fn len(&self) -> usize {
        assert_eq!(self.by_id.len(), self.txids.len());
        assert_eq!(self.by_id.len(), self.wtxids.len());
        self.by_id.len()
    }

    fn take_entries(&mut self) -> std::collections::BTreeMap<TxId, Box<Entry>> {
        let taken = std::mem::take(self);
        assert_eq!(taken.by_id.len(), taken.txids.len());
        assert_eq!(taken.by_id.len(), taken.wtxids.len());
        assert!(self.by_id.is_empty());
        assert!(self.txids.is_empty());
        assert!(self.wtxids.is_empty());
        assert!(self.spends.is_empty());
        taken.by_id
    }
}

#[derive(Debug)]
pub(crate) struct ChangeSet<'a> {
    pool: &'a mut Mempool,
    removed: std::collections::BTreeSet<TxId>,
    added: StagedEntries,
}

impl ChangeSet<'_> {
    fn kept(&self, id: Option<TxId>) -> Option<TxId> {
        id.filter(|id| !self.removed.contains(id))
    }

    fn entry(&self, txid: Hash) -> Option<&Entry> {
        self.added
            .by_txid(txid)
            .or_else(|| self.pool.entry(self.kept(self.pool.entries.id(txid))?))
    }

    pub(crate) fn has_txid(&self, txid: Hash) -> bool {
        self.entry(txid).is_some()
    }

    fn child_ids(&self, txid: Hash) -> std::collections::BTreeSet<TxId> {
        self.pool
            .entries
            .spenders(txid)
            .filter(|id| !self.removed.contains(id))
            .chain(self.added.spenders(txid))
            .collect()
    }

    fn entry_with_parents<'a>(
        &'a self,
        txid: Hash,
        extra_parents: &[&'a Entry],
    ) -> Option<&'a Entry> {
        extra_parents
            .iter()
            .copied()
            .find(|entry| entry.transaction.txid() == txid)
            .or_else(|| self.entry(txid))
    }

    pub(crate) fn unconfirmed_parents<'a>(
        &'a self,
        transaction: &crate::transaction::CheckedRegularTransaction,
        extra_parents: &[&'a Entry],
    ) -> Vec<&'a Entry> {
        let txids: std::collections::BTreeSet<Hash> = transaction
            .inputs()
            .map(|input| input.previous_output().outpoint().txid)
            .collect();
        assert!(extra_parents.len() < crate::mempool_accept::PACKAGE_COUNT_MAX);
        for parent in extra_parents {
            let txid = parent.transaction.txid();
            assert_ne!(transaction.txid(), txid);
            assert!(txids.contains(&txid));
        }
        txids
            .into_iter()
            .filter_map(|txid| self.entry_with_parents(txid, extra_parents))
            .collect()
    }

    pub(crate) fn unconfirmed_children(&self, txid: Hash) -> Vec<&Entry> {
        self.child_ids(txid)
            .into_iter()
            .filter_map(|id| self.added.get(id).or_else(|| self.pool.entry(id)))
            .collect()
    }

    pub(crate) fn has_wtxid(&self, wtxid: Hash) -> bool {
        self.added.contains_wtxid(wtxid)
            || self
                .kept(self.pool.entries.wtxids.get(&wtxid).copied())
                .is_some()
    }

    pub(crate) fn unconfirmed_coin(
        &self,
        outpoint: crate::transaction::NonNullOutPoint,
        extra_parents: &[&Entry],
    ) -> UnconfirmedCoin {
        let crate::transaction::OutPoint { txid, vout } = outpoint.outpoint();
        self.entry_with_parents(txid, extra_parents)
            .map_or(UnconfirmedCoin::NotInMempool, |entry| {
                output_coin(entry, vout)
            })
    }

    pub(crate) fn min_fee_rate(&self, now: u64) -> u64 {
        self.pool.min_fee_rate(now)
    }

    pub(crate) fn fee_delta_sats(&self, txid: Hash) -> i64 {
        self.pool.fee_delta_sats(txid)
    }

    pub(crate) fn conflicts(&self, transaction: &UnconfirmedTransaction) -> Option<Vec<Hash>> {
        let mut ids = std::collections::BTreeSet::new();
        for outpoint in transaction.inputs() {
            if let Some(id) = self.kept(self.pool.entries.spender(outpoint)) {
                ids.insert(id);
                if ids.len() > REPLACED_TXS_MAX {
                    return None;
                }
            }
        }
        let conflicts = self.pool.txids(ids.iter().copied());
        assert_eq!(ids.len(), conflicts.len());
        Some(conflicts)
    }

    pub(crate) fn conflict_totals(&mut self, conflicts: &[Hash]) -> Result<ConflictTotals, Error> {
        let main = crate::txgraph::Level::Main;
        let ids: Vec<TxId> = conflicts
            .iter()
            .map(|&txid| self.pool.entries.id(txid).ok_or(Error::Unknown))
            .collect::<Result<_, _>>()?;
        let clusters = self.pool.graph.distinct_cluster_count(&ids, main)?;
        if clusters > REPLACED_CLUSTERS_MAX {
            return Ok(ConflictTotals::TooManyClusters);
        }
        let Some(replaced) = self
            .pool
            .graph
            .descendants_bounded(&ids, main, REPLACED_TXS_MAX)?
        else {
            return Ok(ConflictTotals::TooManyTransactions);
        };
        assert!(replaced.len() <= REPLACED_TXS_MAX);
        let total = self.pool.modified_total(&replaced);
        assert_eq!(total.count, replaced.len());
        Ok(ConflictTotals::Replaced(Replacements {
            ids: replaced,
            total,
        }))
    }

    pub(crate) fn improves_diagram(&mut self) -> Result<bool, Error> {
        #[cfg(test)]
        {
            self.pool.staging_activity.diagrams += 1;
        }
        let diagrams = self.pool.graph.diagrams()?;
        Ok(
            crate::cluster_linearize::compare_chunks(&diagrams.staging, &diagrams.main)
                == Some(std::cmp::Ordering::Greater),
        )
    }

    #[cfg(any(test, fuzzing))]
    fn remove(&mut self, txid: Hash) -> Result<(), Error> {
        let ConflictTotals::Replaced(replacements) = self.conflict_totals(&[txid])? else {
            unreachable!("one cluster fits within the replacement limits")
        };
        self.remove_replacements(replacements)
    }

    pub(crate) fn remove_replacements(&mut self, replacements: Replacements) -> Result<(), Error> {
        let Replacements { ids, total } = replacements;
        assert_eq!(ids.len(), total.count);
        assert!(ids.len() <= REPLACED_TXS_MAX);
        #[cfg(test)]
        {
            self.pool.staging_activity.removes += 1;
        }
        let has_staged_child = ids
            .iter()
            .filter_map(|&id| self.pool.entry(id))
            .any(|entry| {
                let txid = entry.transaction.txid();
                self.added.id(txid).is_none() && self.added.spenders(txid).next().is_some()
            });
        if has_staged_child {
            return Err(Error::ParentRemoved);
        }
        for id in ids {
            self.pool.graph.remove_transaction(id);
            self.removed.insert(id);
        }
        Ok(())
    }

    pub(crate) fn add(&mut self, entry: Entry) -> Result<(), Error> {
        #[cfg(test)]
        {
            self.pool.staging_activity.adds += 1;
        }
        let txid = entry.transaction.txid();
        let pool = &self.pool.entries;
        if self.added.id(txid).is_some() || self.kept(pool.id(txid)).is_some() {
            return Err(Error::Known);
        }
        let mut parents = std::collections::BTreeSet::new();
        for outpoint in entry.transaction.inputs() {
            if self.added.spender(outpoint).is_some() || self.kept(pool.spender(outpoint)).is_some()
            {
                return Err(Error::Conflict);
            }
            match (self.added.id(outpoint.txid), pool.id(outpoint.txid)) {
                (Some(parent), _) => {
                    parents.insert(parent);
                }
                (None, Some(parent)) if self.removed.contains(&parent) => {
                    return Err(Error::ParentRemoved);
                }
                (None, Some(parent)) => {
                    parents.insert(parent);
                }
                (None, None) => {}
            }
        }
        let children = self.child_ids(txid);
        let delta = self.pool.fee_delta_sats(txid);
        let id = self
            .pool
            .graph
            .add_transaction(txid.to_byte_array(), entry.fee_rate_with_delta(delta))?;
        for parent in parents {
            self.pool.graph.add_dependency(parent, id);
        }
        for child in children {
            self.pool.graph.add_dependency(id, child);
        }
        self.added.insert(id, Box::new(entry));
        Ok(())
    }

    pub(crate) fn is_oversized(&mut self) -> bool {
        self.pool.graph.is_oversized(crate::txgraph::Level::Top)
    }

    pub(crate) fn removed_txids(&self) -> Vec<Hash> {
        self.pool.txids(self.removed.iter().copied())
    }

    pub(crate) fn commit(mut self, now: u64) -> Result<(), Error> {
        self.apply()?;
        self.pool.limit(now)
    }

    pub(crate) fn commit_without_limit(mut self) -> Result<(), Error> {
        self.apply()
    }

    fn apply(&mut self) -> Result<(), Error> {
        if self.is_oversized() {
            return Err(Error::Oversized);
        }
        let count_before = self.pool.entries.by_id.len();
        let removed_count = self.removed.len();
        let added_count = self.added.len();
        assert!(removed_count <= count_before);
        assert_eq!(
            self.pool.graph.tx_count(crate::txgraph::Level::Main),
            count_before
        );
        self.pool.graph.commit_staging()?;
        for id in std::mem::take(&mut self.removed) {
            self.pool.forget(id, RemovalKind::NonBlock);
        }
        for (id, entry) in self.added.take_entries() {
            let txid = entry.transaction.txid();
            let script_hashes = self.pool.entries.insert(id, entry);
            self.pool.pending_deltas.record(txid, script_hashes);
            self.pool
                .record_sequence_event(SequenceEventKind::Added, txid);
        }
        let count_after = self.pool.entries.by_id.len();
        assert_eq!(count_after, count_before - removed_count + added_count);
        assert_eq!(
            self.pool.graph.tx_count(crate::txgraph::Level::Main),
            count_after
        );
        let replaced = u64::try_from(removed_count).expect("removed count fits in u64");
        if added_count > 0 || replaced > 0 {
            self.pool.updates = self.pool.updates.saturating_add(1);
        }
        let evictions = &mut self.pool.evictions;
        evictions.replaced = evictions.replaced.saturating_add(replaced);
        Ok(())
    }
}

impl Drop for ChangeSet<'_> {
    fn drop(&mut self) {
        let _ = self.pool.graph.abort_staging();
    }
}

#[cfg(any(test, fuzzing))]
#[cfg_attr(false, mutants::skip)]
pub(crate) mod support {
    use super::{Entry, Error, Evictions, Hash, Mempool, Stats, TxId, UnconfirmedTransaction};
    use crate::serialize::Decode;

    type OutPoint = crate::transaction::OutPoint;

    const STEPS_MAX: usize = 200;

    const MADE_MAX: usize = 128;

    const CONFIRMED_TXIDS: u8 = 16;

    const START: u64 = 1_700_000_000;

    impl Mempool {
        pub(crate) fn with_limits(
            bytes_max: std::num::NonZeroUsize,
            limits: crate::txgraph::Limits,
            seed: u64,
        ) -> Mempool {
            let mut pool = Mempool::new(bytes_max, seed);
            pool.graph = crate::txgraph::TxGraph::new(limits, seed);
            pool
        }

        #[cfg(test)]
        pub(crate) fn link(&mut self, parent: Hash, child: Hash) {
            let [parent, child] = [parent, child].map(|txid| self.entries.id(txid).unwrap());
            self.graph.add_dependency(parent, child);
        }

        pub(crate) fn assert_consistent(&mut self) {
            let entries = &self.entries;
            let by_id = || entries.by_id.iter().map(|(&id, entry)| (id, entry));
            let txids: std::collections::BTreeMap<Hash, TxId> = by_id()
                .map(|(id, entry)| (entry.transaction.txid(), id))
                .collect();
            let wtxids: std::collections::BTreeMap<Hash, TxId> = by_id()
                .map(|(id, entry)| (entry.transaction.wtxid(), id))
                .collect();
            let times: std::collections::BTreeSet<(u64, TxId)> =
                by_id().map(|(id, entry)| (entry.time, id)).collect();
            let spends: std::collections::BTreeMap<OutPoint, TxId> = by_id()
                .flat_map(|(id, entry)| {
                    entry
                        .transaction
                        .inputs()
                        .map(move |outpoint| (outpoint, id))
                })
                .collect();
            let inputs: usize = by_id()
                .map(|(_, entry)| entry.transaction.checked().inputs_count().get())
                .sum();
            let mut script_hashes: std::collections::BTreeMap<
                super::ScriptHash,
                std::collections::BTreeSet<TxId>,
            > = std::collections::BTreeMap::new();
            for (id, entry) in by_id() {
                for hash in super::EntryScriptHashes::from_entry(entry).iter() {
                    script_hashes.entry(hash).or_default().insert(id);
                }
            }
            let script_hash_entries: usize = script_hashes
                .values()
                .map(std::collections::BTreeSet::len)
                .sum();
            let heap_bytes: usize = by_id()
                .map(|(_, entry)| entry.transaction.heap_bytes() + super::input_coins_bytes(entry))
                .sum();
            let count = entries.by_id.len();
            assert_eq!(txids.len(), count);
            assert_eq!(wtxids.len(), count);
            assert_eq!(spends.len(), inputs);
            assert_eq!(entries.txids, txids);
            assert_eq!(entries.wtxids, wtxids);
            assert_eq!(entries.times, times);
            assert_eq!(entries.spends, spends);
            assert_eq!(entries.script_hashes, script_hashes);
            assert_eq!(entries.script_hash_entries, script_hash_entries);
            assert_eq!(entries.heap_bytes, heap_bytes);
            let mut total = super::Total::default();
            for (_, entry) in by_id() {
                total.add(entry);
            }
            assert_eq!(entries.total, total);
            assert!(self.unbroadcast.iter().all(|txid| txids.contains_key(txid)));

            let main = crate::txgraph::Level::Main;
            assert!(!self.graph.has_staging());
            assert!(!self.graph.is_oversized(main));
            assert_eq!(self.graph.tx_count(main), count);
            assert!(self.fee_deltas.len() <= super::FEE_DELTAS_MAX);
            for (&id, entry) in &entries.by_id {
                let delta = self.fee_delta_sats(entry.transaction.txid());
                assert_eq!(
                    self.graph.fee_rate(id),
                    Some(entry.fee_rate_with_delta(delta))
                );
                let mut ancestors = std::collections::BTreeSet::from([id]);
                let mut todo = vec![id];
                while let Some(child) = todo.pop() {
                    let parents = entries.by_id[&child]
                        .transaction
                        .inputs()
                        .filter_map(|outpoint| txids.get(&outpoint.txid));
                    for &parent in parents {
                        if ancestors.insert(parent) {
                            todo.push(parent);
                        }
                    }
                }
                assert_eq!(self.graph.ancestors(&[id], main), Ok(ancestors));
            }

            let bytes = count * super::ENTRY_BYTES
                + inputs * super::SPEND_BYTES
                + script_hash_entries * super::SCRIPT_HASH_ENTRY_BYTES
                + heap_bytes
                + self.graph.main_memory_bytes();
            assert!(bytes <= self.bytes_max, "{bytes}");
            assert_eq!(
                *self.stats.borrow(),
                Stats {
                    transactions: count,
                    bytes,
                    min_fee: self.min_fee,
                    evictions: self.evictions,
                    accepts: self.accepts,
                    rejects: self.rejects,
                    errors: self.errors,
                    updates: self.updates,
                }
            );
        }
    }

    pub(super) fn txid(tag: u8) -> Hash {
        Hash::from_byte_array([tag; 32])
    }

    pub(super) fn outpoint(txid: Hash, vout: u32) -> OutPoint {
        OutPoint { txid, vout }
    }

    pub(super) fn transaction(
        inputs: &[OutPoint],
        outputs: &[Vec<u8>],
        script_sig: usize,
        witness: usize,
        lock_time: u32,
    ) -> crate::transaction::Transaction {
        let witness = if witness == 0 {
            crate::transaction::Witness::default()
        } else {
            let mut stack = vec![1];
            crate::serialize::write_string(&mut stack, &vec![7; witness]);
            crate::transaction::Witness::decode(&mut stack.as_slice()).unwrap()
        };
        crate::transaction::Transaction::new(
            2,
            inputs
                .iter()
                .map(|&previous_output| crate::transaction::TxIn {
                    previous_output,
                    script_sig: vec![0; script_sig],
                    sequence: u32::MAX,
                    witness: witness.clone(),
                })
                .collect(),
            outputs
                .iter()
                .map(|script_pubkey| crate::transaction::TxOut {
                    value: 1_000,
                    script_pubkey: script_pubkey.clone(),
                })
                .collect(),
            lock_time,
        )
        .unwrap()
    }

    pub(super) fn entry(
        transaction: crate::transaction::Transaction,
        fee: i64,
        sigops_cost: usize,
        time: u64,
    ) -> Entry {
        Entry {
            transaction: UnconfirmedTransaction::new(transaction).unwrap(),
            fee: crate::transaction::Amount::from_satoshis(fee).unwrap(),
            sigops_cost,
            time,
            height: 100,
            spends_coinbase: false,
            lock_points: super::LockPoints {
                height_min: 0,
                median_time_past_min: 0,
                highest_input: None,
            },
            input_coins: Box::new([]),
        }
    }

    pub(super) fn coin(value: i64) -> crate::utxo_forest::ForestCoin {
        crate::utxo_forest::ForestCoin::new(
            crate::transaction::Amount::from_satoshis(value).unwrap(),
            crate::transaction::SpendableScript::new(vec![0x51]).unwrap(),
            std::num::NonZeroU32::MIN,
            false,
            crate::utxo_forest::OutNum::new(0).unwrap(),
        )
    }

    pub(crate) struct Input<'a>(pub(crate) &'a [u8]);

    impl Input<'_> {
        pub(crate) fn u8(&mut self) -> u8 {
            match self.0.split_first() {
                Some((&byte, rest)) => {
                    self.0 = rest;
                    byte
                }
                None => 0,
            }
        }

        pub(crate) fn u16(&mut self) -> u16 {
            u16::from_le_bytes([self.u8(), self.u8()])
        }

        pub(crate) fn index(&mut self, count: usize) -> Option<usize> {
            usize::from(self.u8()).checked_rem(count)
        }
    }

    #[derive(Clone)]
    struct Made {
        transaction: crate::transaction::Transaction,
        txid: Hash,
        inputs: Vec<OutPoint>,
        fee: i64,
        sigops_cost: usize,
        weight: i64,
        entered: u64,
    }

    #[derive(Clone, Copy)]
    struct MinFeeModel {
        rate: f64,
        falling: Option<(u64, u32)>,
    }

    impl MinFeeModel {
        fn at(self, now: u64) -> f64 {
            let Some((since, half_life)) = self.falling else {
                return self.rate;
            };
            let elapsed = u32::try_from(now - since).unwrap();
            self.rate * 0.5_f64.powf(f64::from(elapsed) / f64::from(half_life))
        }

        fn set_half_life(&mut self, half_life: u32, now: u64) {
            if self.falling.is_some_and(|(_, old)| old != half_life) {
                self.rate = self.at(now);
                self.falling = Some((now, half_life));
            }
        }
    }

    type Set = std::collections::BTreeSet<usize>;

    struct Run {
        pool: Mempool,
        limits: crate::txgraph::Limits,
        made: Vec<Made>,
        inside: Set,
        evictions: Evictions,
        min_fee: MinFeeModel,
        now: u64,
    }

    fn txid_set(made: &[Made], set: &Set) -> std::collections::BTreeSet<Hash> {
        set.iter().map(|&at| made[at].txid).collect()
    }

    fn with_descendants(made: &[Made], level: &Set, from: Set) -> Set {
        let mut found = from;
        loop {
            let txids = txid_set(made, &found);
            let more: Set = level
                .iter()
                .copied()
                .filter(|&at| {
                    made[at]
                        .inputs
                        .iter()
                        .any(|input| txids.contains(&input.txid))
                })
                .filter(|at| !found.contains(at))
                .collect();
            if more.is_empty() {
                return found;
            }
            found.extend(more);
        }
    }

    fn is_oversized(made: &[Made], level: &Set, limits: crate::txgraph::Limits) -> bool {
        let linked = |a: usize, b: usize| {
            let spends = |child: usize, parent: usize| {
                made[child]
                    .inputs
                    .iter()
                    .any(|input| input.txid == made[parent].txid)
            };
            spends(a, b) || spends(b, a)
        };
        let mut todo = level.clone();
        while let Some(first) = todo.pop_first() {
            let mut cluster = vec![first];
            let mut next = 0;
            while let Some(&at) = cluster.get(next) {
                let found: Set = todo
                    .iter()
                    .copied()
                    .filter(|&other| linked(at, other))
                    .collect();
                todo.retain(|other| !found.contains(other));
                cluster.extend(found);
                next += 1;
            }
            let weight: i64 = cluster.iter().map(|&at| made[at].weight).sum();
            if cluster.len() > limits.tx_count || weight > limits.weight {
                return true;
            }
        }
        false
    }

    impl Run {
        fn any_outpoint(&self, input: &mut Input) -> OutPoint {
            let kind = input.u8();
            let vout = u32::from(kind >> 5);
            let made = (kind & 1 == 1)
                .then(|| input.index(self.made.len()))
                .flatten();
            match made {
                Some(at) => outpoint(self.made[at].txid, vout),
                None => outpoint(txid((kind >> 1) % CONFIRMED_TXIDS), vout),
            }
        }

        fn candidate(&mut self, input: &mut Input) -> Option<usize> {
            let kind = input.u8();
            if kind & 3 == 3 || self.made.len() == MADE_MAX {
                return input.index(self.made.len());
            }
            let inputs: Vec<OutPoint> = (0..1 + (kind >> 2 & 3))
                .map(|_| self.any_outpoint(input))
                .collect();
            let shape = input.u8();
            let outputs: Vec<Vec<u8>> = (0..1 + (shape & 3))
                .map(|at| match (at, shape >> 2 & 1) {
                    (0, 1) => vec![crate::script::OP_RETURN],
                    _ => vec![0x51; usize::from(shape >> 3)],
                })
                .collect();
            let transaction = transaction(
                &inputs,
                &outputs,
                usize::from(kind >> 4),
                usize::from(input.u8()),
                u32::try_from(self.made.len()).unwrap(),
            );
            let distinct: std::collections::BTreeSet<OutPoint> = inputs.iter().copied().collect();
            let checked = UnconfirmedTransaction::new(transaction.clone());
            assert_eq!(checked.is_ok(), distinct.len() == inputs.len());
            let checked = checked.ok()?;
            assert_eq!(checked.txid(), transaction.txid());
            assert_eq!(checked.wtxid(), transaction.wtxid());
            let sigops_cost = usize::from(input.u8());
            let weight = transaction.weight().max(sigops_cost * 20);
            self.made.push(Made {
                txid: transaction.txid(),
                transaction,
                inputs,
                fee: i64::from(input.u16()) << (shape >> 4).min(11),
                sigops_cost,
                weight: i64::try_from(weight).unwrap(),
                entered: self.now,
            });
            Some(self.made.len() - 1)
        }

        fn change(&mut self, input: &mut Input) {
            let plan = input.u8();
            let mut steps = Vec::new();
            for step in 0..1 + (plan & 7) {
                let is_removal = input.u8() & 3 == 0;
                let at = if is_removal {
                    input.index(self.made.len())
                } else {
                    self.candidate(input)
                };
                let Some(at) = at else {
                    continue;
                };
                steps.push((step, is_removal, at));
            }
            let mut removed = Set::new();
            let mut added = Set::new();
            let made = &self.made;
            let mut changes = self.pool.change_set().unwrap();
            for (_, is_removal, at) in steps {
                let kept: Set = self.inside.difference(&removed).copied().collect();
                let result = if is_removal {
                    let expected = if self.inside.contains(&at) {
                        let gone = with_descendants(made, &self.inside, Set::from([at]));
                        let dangling: Set = gone.difference(&added).copied().collect();
                        let dangling = txid_set(made, &dangling);
                        let has_child = added.iter().any(|&at| {
                            made[at]
                                .inputs
                                .iter()
                                .any(|input| dangling.contains(&input.txid))
                        });
                        if has_child {
                            Err(Error::ParentRemoved)
                        } else {
                            removed.extend(gone);
                            Ok(())
                        }
                    } else {
                        Err(Error::Unknown)
                    };
                    (changes.remove(made[at].txid), expected)
                } else {
                    let tx = &made[at];
                    let spent: std::collections::BTreeSet<OutPoint> = kept
                        .union(&added)
                        .flat_map(|&at| made[at].inputs.iter().copied())
                        .collect();
                    let gone: Set = removed.difference(&added).copied().collect();
                    let gone = txid_set(made, &gone);
                    let expected = if kept.contains(&at) || added.contains(&at) {
                        Err(Error::Known)
                    } else {
                        tx.inputs.iter().try_for_each(|input| {
                            if spent.contains(input) {
                                Err(Error::Conflict)
                            } else if gone.contains(&input.txid) {
                                Err(Error::ParentRemoved)
                            } else {
                                Ok(())
                            }
                        })
                    };
                    if expected.is_ok() {
                        added.insert(at);
                    }
                    let entry = entry(tx.transaction.clone(), tx.fee, tx.sigops_cost, self.now);
                    (changes.add(entry), expected)
                };
                assert_eq!(result.0, result.1);
            }
            let next: Set = self
                .inside
                .difference(&removed)
                .chain(&added)
                .copied()
                .collect();
            let oversized = is_oversized(made, &next, self.limits);
            if plan >> 7 == 1 {
                assert_eq!(changes.is_oversized(), oversized);
                drop(changes);
                return;
            }
            let result = changes.commit(self.now);
            if oversized {
                assert_eq!(result, Err(Error::Oversized));
                return;
            }
            assert_eq!(result, Ok(()));
            self.evictions.replaced += u64::try_from(removed.len()).unwrap();
            self.inside = next;
            for at in added {
                self.made[at].entered = self.now;
            }
            self.after_limit();
        }

        fn after_limit(&mut self) {
            let made = &self.made;
            let expired: Set = self
                .inside
                .iter()
                .copied()
                .filter(|&at| made[at].entered + 1_209_600 < self.now)
                .collect();
            let expired = with_descendants(made, &self.inside, expired);
            self.evictions.expiry += u64::try_from(expired.len()).unwrap();
            self.inside.retain(|at| !expired.contains(at));
            let survivors: Set = self
                .inside
                .iter()
                .copied()
                .filter(|&at| self.pool.get(made[at].txid).is_some())
                .collect();
            let evicted: Set = self.inside.difference(&survivors).copied().collect();
            assert_eq!(
                with_descendants(made, &self.inside, evicted.clone()),
                evicted
            );
            self.evictions.size += u64::try_from(evicted.len()).unwrap();
            self.inside = survivors;
            if !evicted.is_empty() {
                let rate = self.pool.min_fee_rate(self.now);
                assert!(rate >= 100);
                let total_fee: i64 = evicted.iter().map(|&at| made[at].fee).sum();
                let total_weight: i64 = evicted.iter().map(|&at| made[at].weight).sum();
                let average = total_fee * 4_000 / (total_weight + 4 * 128);
                assert!(rate >= u64::try_from(average).unwrap(), "{rate} {average}");
                if let super::MinFee::Held(_) = self.pool.min_fee {
                    self.min_fee = MinFeeModel {
                        rate: f64::from(u32::try_from(rate).unwrap()),
                        falling: None,
                    };
                }
            }
            let half_life = self.half_life();
            self.min_fee.set_half_life(half_life, self.now);
        }

        fn half_life(&self) -> u32 {
            let bytes = self.pool.stats.borrow().bytes;
            if bytes < self.pool.bytes_max / 4 {
                10_800
            } else if bytes < self.pool.bytes_max / 2 {
                21_600
            } else {
                43_200
            }
        }

        fn look_up_coin(&self, input: &mut Input) {
            let wanted = self.any_outpoint(input);
            let key = crate::transaction::NonNullOutPoint::new(wanted).unwrap();
            let inside = self
                .inside
                .iter()
                .map(|&at| &self.made[at])
                .find(|made| made.txid == wanted.txid);
            let found = self.pool.coin(key, |asked| {
                assert_eq!(asked, key);
                assert!(inside.is_none());
                if wanted.vout == 0 {
                    return Err(());
                }
                Ok((wanted.vout > 1).then(|| coin(7)))
            });
            let Some(made) = inside else {
                assert_eq!(
                    found,
                    match wanted.vout {
                        0 => Err(()),
                        1 => Ok(None),
                        _ => Ok(Some(super::Coin::Confirmed(coin(7)))),
                    }
                );
                return;
            };
            let script = made
                .transaction
                .outputs()
                .get(usize::try_from(wanted.vout).unwrap())
                .map(|output| output.script_pubkey.as_slice())
                .filter(|script| crate::transaction::is_spendable_script(script));
            let found = found.unwrap();
            assert_eq!(
                found
                    .as_ref()
                    .map(|coin| coin.output().script_pubkey().as_slice()),
                script
            );
            assert!(!matches!(found, Some(super::Coin::Confirmed(_))));
        }

        fn step(&mut self, input: &mut Input) {
            match input.u8() & 7 {
                0..=3 => self.change(input),
                4 => self.now += u64::from(input.u16()) * 16,
                5 => {
                    self.pool.block_connected(self.now);
                    if self.min_fee.falling.is_none() {
                        self.min_fee.falling = Some((self.now, self.half_life()));
                    }
                }
                6 => {
                    assert_eq!(self.pool.limit(self.now), Ok(()));
                    self.after_limit();
                }
                _ => self.look_up_coin(input),
            }
        }

        fn assert_agrees(&mut self) {
            self.pool.assert_consistent();
            assert_eq!(self.pool.evictions, self.evictions);
            assert_eq!(self.pool.entries.by_id.len(), self.inside.len());
            for &at in &self.inside {
                let made = &self.made[at];
                let expected = entry(
                    made.transaction.clone(),
                    made.fee,
                    made.sigops_cost,
                    made.entered,
                );
                assert_eq!(self.pool.get(made.txid), Some(&expected));
                assert_eq!(
                    self.pool.get_by_wtxid(made.transaction.wtxid()),
                    Some(&expected)
                );
                for &input in &made.inputs {
                    assert_eq!(self.pool.spender(input), Some(&expected));
                }
            }
            let exact = self.min_fee.at(self.now);
            let rate = f64::from(u32::try_from(self.pool.min_fee_rate(self.now)).unwrap());
            let slack = 1.0 + exact / 1_000.0;
            if exact < 49.9 {
                assert_eq!(rate, 0.0);
            } else if exact > 50.1 {
                assert!((rate - exact.max(100.0)).abs() <= slack, "{rate} {exact}");
            }
        }
    }

    pub(super) fn mempool(data: &[u8]) {
        let mut input = Input(data);
        let bytes_max = match input.u16() {
            u16::MAX => 100_000_000,
            bytes => usize::from(bytes).max(1),
        };
        let limits = crate::txgraph::Limits {
            tx_count: 1 + usize::from(input.u8() & 15),
            weight: 1_000 + i64::from(input.u8()) * 64,
            acceptable_cost: crate::txgraph::ACCEPTABLE_COST,
        };
        let seed = u64::from(input.u8());
        let pool = Mempool::with_limits(
            std::num::NonZeroUsize::new(bytes_max).unwrap(),
            limits,
            seed,
        );
        let mut run = Run {
            pool,
            limits,
            made: Vec::new(),
            inside: Set::new(),
            evictions: Evictions::default(),
            min_fee: MinFeeModel {
                rate: 0.0,
                falling: None,
            },
            now: START,
        };
        for _ in 0..STEPS_MAX {
            if input.0.is_empty() {
                break;
            }
            run.step(&mut input);
            run.assert_agrees();
        }
    }
}

#[cfg(any(test, fuzzing))]
#[cfg_attr(false, mutants::skip)]
pub(crate) mod fuzz {
    pub fn mempool(data: &[u8]) {
        super::support::mempool(data);
    }
}

#[cfg(test)]
mod tests {
    use super::support::{self, coin, entry, outpoint, transaction, txid};
    use super::{Error, Evictions, HalfLife, MinFee, Rate};

    const ANYONE: u8 = 0x51;

    const HOUR: u64 = 60 * 60;

    fn pool(bytes_max: usize) -> super::Mempool {
        super::Mempool::new(std::num::NonZeroUsize::new(bytes_max).unwrap(), 7)
    }

    fn spend(
        inputs: &[(super::Hash, u32)],
        outputs: usize,
        lock_time: u32,
    ) -> crate::transaction::Transaction {
        let inputs: Vec<crate::transaction::OutPoint> = inputs
            .iter()
            .map(|&(txid, vout)| outpoint(txid, vout))
            .collect();
        transaction(&inputs, &vec![vec![ANYONE, 0x87]; outputs], 1, 0, lock_time)
    }

    fn try_add(
        pool: &mut super::Mempool,
        tx: &crate::transaction::Transaction,
        fee: i64,
        now: u64,
    ) -> Result<(), Error> {
        let mut changes = pool.change_set()?;
        changes.add(entry(tx.clone(), fee, 4, now))?;
        changes.commit(now)
    }

    fn add(pool: &mut super::Mempool, tx: &crate::transaction::Transaction, fee: i64) {
        assert_eq!(try_add(pool, tx, fee, 0), Ok(()));
        pool.assert_consistent();
    }

    fn remove(pool: &mut super::Mempool, tx: &crate::transaction::Transaction) {
        let mut changes = pool.change_set().unwrap();
        assert_eq!(changes.remove(tx.txid()), Ok(()));
        assert_eq!(changes.commit(0), Ok(()));
        pool.assert_consistent();
    }

    fn trim(pool: &mut super::Mempool, bytes_max: usize) {
        let before = std::mem::replace(&mut pool.bytes_max, bytes_max);
        assert_eq!(pool.limit(0), Ok(()));
        pool.assert_consistent();
        pool.bytes_max = before;
    }

    fn has(pool: &super::Mempool, txs: &[&crate::transaction::Transaction]) -> Vec<bool> {
        txs.iter().map(|tx| pool.get(tx.txid()).is_some()).collect()
    }

    #[test]
    fn a_removal_takes_all_descendants() {
        let mut pool = pool(1_000_000);
        let parent = spend(&[(txid(1), 0)], 3, 0);
        let children = [0, 1, 2].map(|vout| spend(&[(parent.txid(), vout)], 1, 0));
        let grandchildren = children.each_ref().map(|tx| spend(&[(tx.txid(), 0)], 1, 0));
        add(&mut pool, &parent, 1);
        remove(&mut pool, &parent);
        assert_eq!(pool.bytes(), 0);
        add(&mut pool, &parent, 1);
        for (child, grandchild) in children.iter().zip(&grandchildren) {
            add(&mut pool, child, 1);
            add(&mut pool, grandchild, 1);
        }
        remove(&mut pool, &children[0]);
        assert_eq!(
            has(&pool, &[&parent, &children[0], &grandchildren[0]]),
            [true, false, false]
        );
        assert_eq!(pool.stats.borrow().transactions, 5);
        remove(&mut pool, &parent);
        assert_eq!(pool.stats.borrow().transactions, 0);
        assert_eq!(pool.bytes(), 0);
        assert_eq!(
            pool.evictions,
            Evictions {
                replaced: 8,
                ..Evictions::default()
            }
        );
    }

    #[test]
    fn the_worst_chunk_leaves_first_and_the_minimum_fee_follows() {
        let mut pool = pool(1_000_000);
        let tx1 = spend(&[(txid(1), 0)], 1, 0);
        let tx2 = spend(&[(txid(2), 0)], 1, 0);
        add(&mut pool, &tx1, 1_000);
        add(&mut pool, &tx2, 500);
        let bytes = pool.bytes();
        trim(&mut pool, bytes);
        assert_eq!(has(&pool, &[&tx1, &tx2]), [true, true]);
        trim(&mut pool, bytes * 3 / 4);
        assert_eq!(has(&pool, &[&tx1, &tx2]), [true, false]);

        add(&mut pool, &tx2, 500);
        let tx3 = spend(&[(tx2.txid(), 0)], 1, 0);
        add(&mut pool, &tx3, 2_000);
        let bytes = pool.bytes();
        trim(&mut pool, bytes * 3 / 4);
        assert_eq!(has(&pool, &[&tx1, &tx2, &tx3]), [false, true, true]);
        trim(&mut pool, 1);
        assert_eq!(has(&pool, &[&tx1, &tx2, &tx3]), [false, false, false]);
        let vsizes = [&tx2, &tx3].map(|tx| tx.weight().div_ceil(4));
        assert_eq!(vsizes, [63, 63]);
        let highest = 2_500 * 1_000 / 126 + 100;
        assert_eq!(pool.min_fee_rate(0), highest);
        assert_eq!(
            pool.evictions,
            Evictions {
                size: 4,
                ..Evictions::default()
            }
        );

        let tx4 = spend(&[(txid(4), 0), (txid(4), 1)], 2, 0);
        let tx5 = spend(&[(tx4.txid(), 0), (txid(5), 0)], 2, 0);
        let tx6 = spend(&[(tx4.txid(), 1), (txid(6), 0)], 2, 0);
        let tx7 = spend(&[(tx5.txid(), 0), (tx6.txid(), 0)], 2, 0);
        add(&mut pool, &tx4, 700);
        let only_tx4 = pool.bytes();
        add(&mut pool, &tx5, 100);
        add(&mut pool, &tx6, 110);
        add(&mut pool, &tx7, 900);
        let bytes = pool.bytes();
        trim(&mut pool, bytes - 1);
        assert_eq!(
            has(&pool, &[&tx4, &tx5, &tx6, &tx7]),
            [true, false, false, false]
        );
        assert_eq!(pool.bytes(), only_tx4);
        assert_eq!(pool.min_fee_rate(0), highest);
    }

    #[test]
    fn the_minimum_fee_halves_after_a_block_and_faster_in_a_small_pool() {
        let mut pool = pool(1);
        let tx = spend(&[(txid(1), 0)], 1, 0);
        pool.bytes_max = 1_000_000;
        add(&mut pool, &tx, 1_000);
        let bytes = pool.bytes();
        pool.bytes_max = bytes;
        pool.min_fee.raise(19_941, 0);
        assert_eq!(pool.min_fee_rate(12 * HOUR), 19_941);
        pool.block_connected(12 * HOUR);
        assert_eq!(pool.min_fee_rate(24 * HOUR), 9_971);
        pool.block_connected(24 * HOUR);
        assert_eq!(pool.min_fee_rate(24 * HOUR), 9_971);
        assert_eq!(pool.limit(24 * HOUR), Ok(()));
        pool.assert_consistent();

        pool.bytes_max = bytes * 5 / 2;
        assert_eq!(pool.limit(24 * HOUR), Ok(()));
        assert_eq!(pool.min_fee_rate(30 * HOUR), 4_985);
        pool.bytes_max = bytes * 9 / 2;
        assert_eq!(pool.limit(30 * HOUR), Ok(()));
        assert_eq!(pool.min_fee_rate(33 * HOUR), 2_493);
        pool.bytes_max = bytes;
        assert_eq!(pool.limit(33 * HOUR), Ok(()));
        assert_eq!(pool.min_fee_rate((33 + 60) * HOUR), 100);
        assert_eq!(pool.min_fee_rate((33 + 72) * HOUR), 0);
        assert_eq!(pool.min_fee_rate(0), 2_493);
    }

    #[test]
    fn the_half_life_changes_at_half_and_at_a_quarter_of_the_bound() {
        let mut pool = pool(1_000_000);
        add(&mut pool, &spend(&[(txid(1), 0)], 1, 0), 1_000);
        let bytes = pool.bytes();
        for (bytes_max, half_life) in [
            (bytes, HalfLife::Hours12),
            (bytes * 2, HalfLife::Hours12),
            (bytes * 2 + 2, HalfLife::Hours6),
            (bytes * 4, HalfLife::Hours6),
            (bytes * 4 + 4, HalfLife::Hours3),
        ] {
            pool.bytes_max = bytes_max;
            assert_eq!(pool.half_life(), half_life, "{bytes_max}");
        }
        assert_eq!(
            [HalfLife::Hours12, HalfLife::Hours6, HalfLife::Hours3].map(HalfLife::secs),
            [12 * HOUR, 6 * HOUR, 3 * HOUR]
        );
    }

    #[test]
    fn a_rate_decays_as_a_power_of_two() {
        let rate = Rate::from_sat_per_kvb(1_000_000);
        for (elapsed, expected) in [
            (0, 1_000_000),
            (1, 999_984),
            (10_800, 840_896),
            (21_600, 707_107),
            (43_199, 500_008),
            (43_200, 500_000),
            (64_800, 353_553),
            (86_400, 250_000),
        ] {
            let decayed = rate.after(elapsed, HalfLife::Hours12).sat_per_kvb();
            assert!(decayed.abs_diff(expected) <= 11, "{elapsed} {decayed}");
        }
        assert_eq!(
            Rate::from_sat_per_kvb(3).after(3 * HOUR, HalfLife::Hours3),
            Rate(3 << 31)
        );
        assert_eq!(Rate(3 << 31).sat_per_kvb(), 2);
        assert_eq!(Rate((3 << 31) - 1).sat_per_kvb(), 1);
        let highest = Rate::from_sat_per_kvb(u64::MAX);
        assert_eq!(highest.sat_per_kvb(), u64::MAX);
        assert!(highest.after(43_199, HalfLife::Hours12) < highest);
        assert_eq!(highest.after(u64::MAX, HalfLife::Hours3), Rate(0));
        assert_eq!(Rate(u128::MAX >> 1).sat_per_kvb(), u64::MAX);
    }

    #[test]
    fn only_a_higher_rate_holds_the_minimum_fee_again() {
        let mut min_fee = MinFee::ZERO;
        assert_eq!(min_fee.sat_per_kvb(0), 0);
        min_fee.raise(1_000, 0);
        min_fee.block_connected(HalfLife::Hours12, 0);
        let falling = min_fee;
        min_fee.raise(500, 43_200);
        assert_eq!(min_fee, falling);
        min_fee.set_half_life(HalfLife::Hours12, 10);
        assert_eq!(min_fee, falling);
        min_fee.raise(501, 43_200);
        assert_eq!(min_fee, MinFee::Held(Rate::from_sat_per_kvb(501)));
        min_fee.set_half_life(HalfLife::Hours3, 43_200);
        assert_eq!(min_fee, MinFee::Held(Rate::from_sat_per_kvb(501)));
        assert_eq!(MinFee::Held(Rate::from_sat_per_kvb(50)).sat_per_kvb(0), 100);
        assert_eq!(MinFee::Held(Rate((50 << 32) - 1)).sat_per_kvb(0), 0);
    }

    #[test]
    fn the_rate_of_an_evicted_chunk_rounds_the_size_up_and_the_rate_down() {
        let rate = |fee, weight| {
            super::evicted_sat_per_kvb(crate::cluster_linearize::FeeFrac::new(fee, weight))
        };
        assert_eq!(rate(1, 4), 1_000);
        assert_eq!(rate(1, 5), 500);
        assert_eq!(rate(2, 12), 666);
        assert_eq!(rate(0, 400), 0);
        assert_eq!(rate(i64::MAX, 4), u64::MAX);
    }

    #[test]
    fn a_transaction_expires_after_two_weeks_with_its_descendants() {
        let mut pool = pool(1_000_000);
        let parent = spend(&[(txid(1), 0)], 1, 0);
        let child = spend(&[(parent.txid(), 0)], 1, 0);
        let other = spend(&[(txid(2), 0)], 1, 0);
        assert_eq!(try_add(&mut pool, &parent, 1, 1_000), Ok(()));
        assert_eq!(try_add(&mut pool, &child, 1, 2_000), Ok(()));
        assert_eq!(try_add(&mut pool, &other, 1, 2_000), Ok(()));
        assert_eq!(pool.limit(1_000 + 336 * HOUR), Ok(()));
        assert_eq!(has(&pool, &[&parent, &child, &other]), [true, true, true]);
        assert_eq!(pool.limit(1_001 + 336 * HOUR), Ok(()));
        assert_eq!(has(&pool, &[&parent, &child, &other]), [false, false, true]);
        assert_eq!(
            pool.evictions,
            Evictions {
                expiry: 2,
                ..Evictions::default()
            }
        );
        assert_eq!(pool.min_fee_rate(0), 0);
        pool.assert_consistent();
    }

    #[test]
    fn a_change_set_refuses_what_the_pool_cannot_hold() {
        let mut pool = pool(1_000_000);
        let parent = spend(&[(txid(1), 0)], 2, 0);
        let child = spend(&[(parent.txid(), 0)], 1, 0);
        let sibling = spend(&[(parent.txid(), 1)], 1, 0);
        let rival = spend(&[(txid(1), 0)], 2, 1);
        add(&mut pool, &parent, 1);
        assert_eq!(try_add(&mut pool, &parent, 1, 0), Err(Error::Known));
        assert_eq!(try_add(&mut pool, &rival, 1, 0), Err(Error::Conflict));

        let mut changes = pool.change_set().unwrap();
        assert_eq!(changes.remove(child.txid()), Err(Error::Unknown));
        assert_eq!(changes.add(entry(child.clone(), 1, 4, 0)), Ok(()));
        assert_eq!(
            changes.add(entry(child.clone(), 1, 4, 0)),
            Err(Error::Known)
        );
        assert_eq!(
            changes.add(entry(spend(&[(parent.txid(), 0)], 1, 1), 1, 4, 0)),
            Err(Error::Conflict)
        );
        assert_eq!(changes.remove(parent.txid()), Err(Error::ParentRemoved));
        drop(changes);
        pool.assert_consistent();
        assert_eq!(has(&pool, &[&parent, &child]), [true, false]);

        let mut changes = pool.change_set().unwrap();
        assert_eq!(changes.remove(parent.txid()), Ok(()));
        assert_eq!(
            changes.add(entry(child.clone(), 1, 4, 0)),
            Err(Error::ParentRemoved)
        );
        assert_eq!(changes.add(entry(rival.clone(), 9, 4, 0)), Ok(()));
        assert!(!changes.is_oversized());
        assert_eq!(changes.commit(0), Ok(()));
        pool.assert_consistent();
        assert_eq!(has(&pool, &[&parent, &rival]), [false, true]);
        assert_eq!(pool.evictions.replaced, 1);

        let mut changes = pool.change_set().unwrap();
        assert_eq!(changes.remove(rival.txid()), Ok(()));
        assert_eq!(changes.add(entry(parent.clone(), 1, 4, 0)), Ok(()));
        assert_eq!(changes.add(entry(child.clone(), 1, 4, 0)), Ok(()));
        assert_eq!(changes.add(entry(sibling.clone(), 1, 4, 0)), Ok(()));
        assert_eq!(changes.commit(0), Ok(()));
        pool.assert_consistent();
        assert_eq!(
            has(&pool, &[&parent, &child, &sibling, &rival]),
            [true, true, true, false]
        );
    }

    #[test]
    fn a_parent_that_comes_after_its_child_joins_its_cluster() {
        let mut pool = pool(1_000_000);
        let parent = spend(&[(txid(1), 0)], 2, 0);
        let first = spend(&[(parent.txid(), 0)], 1, 0);
        let second = spend(&[(parent.txid(), 1)], 1, 0);
        add(&mut pool, &first, 1);
        let mut changes = pool.change_set().unwrap();
        assert_eq!(changes.add(entry(second.clone(), 1, 4, 0)), Ok(()));
        assert_eq!(changes.add(entry(parent.clone(), 1, 4, 0)), Ok(()));
        assert_eq!(changes.commit(0), Ok(()));
        pool.assert_consistent();
        remove(&mut pool, &parent);
        assert_eq!(pool.stats.borrow().transactions, 0);
    }

    #[test]
    fn a_cluster_has_at_most_64_transactions() {
        let mut pool = pool(1_000_000);
        let mut last = (txid(1), 0);
        for _ in 0..64 {
            let tx = spend(&[last], 1, 0);
            add(&mut pool, &tx, 1_000);
            last = (tx.txid(), 0);
        }
        let tx = spend(&[last], 1, 0);
        let mut changes = pool.change_set().unwrap();
        assert_eq!(changes.add(entry(tx.clone(), 1_000, 4, 0)), Ok(()));
        assert!(changes.is_oversized());
        assert_eq!(changes.commit(0), Err(Error::Oversized));
        pool.assert_consistent();
        assert_eq!(has(&pool, &[&tx]), [false]);
        assert_eq!(pool.stats.borrow().transactions, 64);
    }

    #[test]
    fn sigops_count_in_the_size_and_in_the_fee_rate() {
        let tx = spend(&[(txid(1), 0)], 1, 0);
        let weight = tx.weight();
        assert_eq!(weight, 4 * 63);
        let plain = entry(tx.clone(), 1_000, 4, 0);
        assert_eq!(plain.virtual_size(), 63);
        let heavy = entry(tx.clone(), 1_000, 101, 0);
        assert_eq!(heavy.virtual_size(), 505);
        assert_eq!(
            heavy.fee_rate(),
            crate::cluster_linearize::FeeFrac::new(1_000, 2_020)
        );
        let mut pool = pool(1_000_000);
        let mut changes = pool.change_set().unwrap();
        assert_eq!(
            changes.add(entry(tx, 1_000, usize::MAX, 0)),
            Err(Error::Graph(crate::txgraph::Error::Cluster(
                crate::cluster_linearize::Error::SizeOutOfRange
            )))
        );
    }

    #[test]
    fn every_byte_of_a_transaction_counts() {
        assert_eq!(
            [0, 1, 24, 25, 40, 41].map(super::allocation_bytes),
            [16, 32, 48, 48, 64, 64]
        );
        let inputs = [0, 1, 2].map(|vout| outpoint(txid(1), vout));
        let scripts = [vec![ANYONE; 34], vec![0x6a; 9], vec![ANYONE; 22]];
        let tx = transaction(&inputs, &scripts, 100, 72, 0);
        let sizes: Vec<usize> = entry(tx.clone(), 1, 4, 0)
            .transaction
            .checked()
            .allocations()
            .collect();
        let [inputs, rest @ .., outputs, first, second, third] = sizes.as_slice() else {
            panic!("{sizes:?}");
        };
        assert_eq!(*inputs, 2 * size_of::<crate::transaction::RegularTxIn>());
        assert_eq!(rest, [100, 73, 100, 73, 100, 73]);
        assert_eq!(*outputs, 2 * size_of::<crate::transaction::CheckedOutput>());
        assert_eq!([*first, *second, *third], [16 + 34, 9, 16 + 22]);
        let plain = entry(spend(&[(txid(1), 0)], 1, 0), 1, 4, 0);
        let plain: Vec<usize> = plain.transaction.checked().allocations().collect();
        assert_eq!(plain, [1, 16 + 2]);

        let mut pool = pool(1_000_000);
        add(&mut pool, &tx, 1);
        let heap: usize = sizes
            .iter()
            .map(|bytes| super::allocation_bytes(*bytes))
            .sum();
        let mut graph = crate::txgraph::TxGraph::new(crate::txgraph::LIMITS, 1);
        let feerate = crate::cluster_linearize::FeeFrac::new(1, 1);
        assert!(graph.add_transaction([0; 32], feerate).is_ok());
        assert_eq!(
            pool.bytes(),
            super::ENTRY_BYTES
                + 3 * super::SPEND_BYTES
                + 3 * super::SCRIPT_HASH_ENTRY_BYTES
                + super::CHECKED_ARC_BYTES
                + heap
                + graph.main_memory_bytes()
        );
        assert_eq!(super::SPEND_BYTES, 3 * 48);
        assert_eq!(
            super::CHECKED_ARC_BYTES,
            super::allocation_bytes(
                16 + size_of::<crate::transaction::CheckedRegularTransaction>()
            )
        );
        assert_eq!(
            super::ENTRY_BYTES,
            super::allocation_bytes(size_of::<super::Entry>()) + 3 * (16 + 40 + 40 + 16)
        );
    }

    #[test]
    fn outpoint_status_distinguishes_missing_outputs_and_unconfirmed_parents() {
        use super::{MempoolOutpointStatus, MempoolSpender};
        let mut pool = pool(1_000_000);
        let parent = spend(&[(txid(1), 0)], 2, 0);
        let child = spend(&[(parent.txid(), 1)], 1, 0);
        let script_hash = crate::txindex::script_hash(&[ANYONE, 0x87]);
        add(&mut pool, &parent, 1);
        add(&mut pool, &child, 1);
        assert_eq!(
            pool.outpoint_status(outpoint(txid(1), 0)),
            MempoolOutpointStatus::LookupConfirmed {
                spender: Some(MempoolSpender {
                    txid: parent.txid(),
                    has_unconfirmed_parent: false
                })
            }
        );
        assert_eq!(
            pool.outpoint_status(outpoint(parent.txid(), 1)),
            MempoolOutpointStatus::Funded {
                script_hash,
                has_unconfirmed_parent: false,
                spender: Some(child.txid())
            }
        );
        assert_eq!(
            pool.outpoint_status(outpoint(child.txid(), 0)),
            MempoolOutpointStatus::Funded {
                script_hash,
                has_unconfirmed_parent: true,
                spender: None
            }
        );
        assert_eq!(
            pool.outpoint_status(outpoint(child.txid(), 1)),
            MempoolOutpointStatus::MissingOutput
        );
        remove(&mut pool, &child);
        assert_eq!(
            pool.outpoint_status(outpoint(parent.txid(), 1)),
            MempoolOutpointStatus::Funded {
                script_hash,
                has_unconfirmed_parent: false,
                spender: None
            }
        );
    }

    #[test]
    fn a_coin_comes_from_the_pool_first_and_then_from_the_utxo_set() {
        let mut pool = pool(1_000_000);
        let tx = transaction(
            &[outpoint(txid(1), 0)],
            &[vec![ANYONE], vec![crate::script::OP_RETURN]],
            0,
            0,
            0,
        );
        add(&mut pool, &tx, 1);
        let key =
            |txid, vout| crate::transaction::NonNullOutPoint::new(outpoint(txid, vout)).unwrap();
        let pooled = |vout| {
            pool.coin(key(tx.txid(), vout), |_| -> Result<_, ()> {
                panic!("asked the UTXO set")
            })
            .unwrap()
        };
        let found = pooled(0).unwrap();
        assert!(matches!(found, super::Coin::Unconfirmed(_)));
        assert_eq!(found.output().value().satoshis(), 1_000);
        assert_eq!(pooled(1), None);
        assert_eq!(pooled(2), None);
        let confirmed = pool.coin(key(txid(1), 0), |_| Ok::<_, ()>(Some(coin(5))));
        assert_eq!(confirmed, Ok(Some(super::Coin::Confirmed(coin(5)))));
        assert_eq!(confirmed.unwrap().unwrap().output(), coin(5).output());
        assert_eq!(pool.coin(key(txid(1), 0), |_| Err(3)), Err(3));
    }

    #[test]
    fn only_a_valid_regular_transaction_can_enter() {
        let null = crate::transaction::OutPoint {
            txid: txid(0),
            vout: u32::MAX,
        };
        let coinbase = transaction(&[null], &[vec![ANYONE]], 2, 0, 0);
        assert_eq!(
            super::UnconfirmedTransaction::new(coinbase),
            Err(super::InvalidTransaction::Coinbase)
        );
        let twice = spend(&[(txid(1), 0), (txid(1), 0)], 1, 0);
        assert_eq!(
            super::UnconfirmedTransaction::new(twice),
            Err(super::InvalidTransaction::Transaction(
                crate::transaction::TransactionError::DuplicateInputs
            ))
        );
    }

    #[test]
    fn a_change_set_finds_the_parents_and_children_that_it_keeps() {
        let mut pool = pool(1_000_000);
        let root = spend(&[(txid(1), 0)], 2, 0);
        let child = spend(&[(root.txid(), 0)], 1, 0);
        let sibling = spend(&[(root.txid(), 1)], 1, 0);
        let both = entry(spend(&[(child.txid(), 0), (root.txid(), 1)], 1, 0), 0, 0, 0);
        add(&mut pool, &root, 1);
        add(&mut pool, &child, 1);

        let txids = |entries: Vec<&super::Entry>| -> std::collections::BTreeSet<super::Hash> {
            let txids = entries.iter().map(|entry| entry.transaction.txid());
            txids.collect()
        };
        let mut changes = pool.change_set().unwrap();
        let parents = |changes: &super::ChangeSet<'_>| {
            txids(changes.unconfirmed_parents(both.transaction.checked(), &[]))
        };
        let children =
            |changes: &super::ChangeSet<'_>| txids(changes.unconfirmed_children(root.txid()));
        assert_eq!(parents(&changes), [root.txid(), child.txid()].into());
        assert_eq!(children(&changes), [child.txid()].into());

        changes.add(entry(sibling.clone(), 100, 0, 2)).unwrap();
        assert_eq!(children(&changes), [child.txid(), sibling.txid()].into());

        changes.remove(child.txid()).unwrap();
        assert_eq!(parents(&changes), [root.txid()].into());
        assert_eq!(children(&changes), [sibling.txid()].into());
        drop(changes);
        pool.assert_consistent();
    }

    #[test]
    fn random_operations_agree_with_the_model() {
        let mut rng = crate::cluster_linearize::Rng::new(5);
        for run in 0..300 {
            let mut data = Vec::new();
            for _ in 0..60 {
                data.extend(rng.next().to_le_bytes());
            }
            match run % 4 {
                0 => data[..2].fill(0xff),
                1 => data[1] = 0x20,
                _ => {}
            }
            support::mempool(&data);
        }
    }

    #[test]
    fn clear_on_fault_counts_only_fault_evictions() {
        let mut pool = pool(10_000_000);
        let first = spend(&[(txid(1), 0)], 1, 0);
        let second = spend(&[(txid(2), 0)], 1, 0);
        add(&mut pool, &first, 1_000);
        add(&mut pool, &second, 1_000);
        assert_eq!(pool.clear_on_fault(), 2);
        let stats = *pool.watch_stats().borrow();
        assert_eq!(stats.transactions, 0);
        let expected = super::Evictions {
            fault: 2,
            ..super::Evictions::default()
        };
        assert_eq!(stats.evictions, expected);
        assert_eq!(stats.errors.sync, 1);
    }

    #[test]
    fn read_queries_return_relatives_clusters_diagram_and_spenders() {
        let mut pool = pool(10_000_000);
        assert_eq!(
            pool.feerate_diagram().unwrap(),
            vec![super::DiagramPoint {
                weight: 0,
                fee_sats: 0,
            }]
        );
        assert_eq!(pool.ancestor_txids(txid(99)).unwrap(), None);
        assert_eq!(pool.ancestor_entries(txid(99)).unwrap(), None);
        assert_eq!(pool.descendant_txids(txid(99)).unwrap(), None);
        assert_eq!(pool.descendant_entries(txid(99)).unwrap(), None);
        assert_eq!(pool.cluster(txid(99)).unwrap(), None);

        let parent = spend(&[(txid(1), 0)], 1, 0);
        let child = spend(&[(parent.txid(), 0)], 1, 0);
        let solo = spend(&[(txid(2), 0)], 1, 0);
        add(&mut pool, &parent, 1_000);
        add(&mut pool, &child, 5_000);
        add(&mut pool, &solo, 10_000);

        assert_eq!(pool.ancestor_txids(parent.txid()).unwrap(), Some(vec![]));
        assert_eq!(
            pool.ancestor_txids(child.txid()).unwrap(),
            Some(vec![parent.txid()])
        );
        assert_eq!(
            pool.ancestor_entries(child.txid())
                .unwrap()
                .unwrap()
                .iter()
                .map(|entry| entry.txid)
                .collect::<Vec<_>>(),
            vec![parent.txid()]
        );
        assert_eq!(
            pool.descendant_txids(parent.txid()).unwrap(),
            Some(vec![child.txid()])
        );
        assert_eq!(
            pool.descendant_entries(parent.txid())
                .unwrap()
                .unwrap()
                .iter()
                .map(|entry| entry.txid)
                .collect::<Vec<_>>(),
            vec![child.txid()]
        );
        assert_eq!(pool.descendant_txids(child.txid()).unwrap(), Some(vec![]));

        let cluster = pool.cluster(parent.txid()).unwrap().unwrap();
        assert_eq!(pool.cluster(child.txid()).unwrap(), Some(cluster.clone()));
        assert_eq!(cluster.tx_count(), 2);
        assert_eq!(cluster.chunks().len(), 1);
        assert_eq!(cluster.chunks()[0].fee_sats(), 6_000);
        assert_eq!(cluster.chunks()[0].txids(), &[parent.txid(), child.txid()]);
        assert_eq!(cluster.weight(), cluster.chunks()[0].weight());

        let solo_cluster = pool.cluster(solo.txid()).unwrap().unwrap();
        assert_eq!(solo_cluster.tx_count(), 1);
        assert_eq!(solo_cluster.chunks().len(), 1);
        assert_eq!(solo_cluster.chunks()[0].fee_sats(), 10_000);
        assert_eq!(solo_cluster.chunks()[0].txids(), &[solo.txid()]);

        let diagram = pool.feerate_diagram().unwrap();
        assert_eq!(
            diagram,
            vec![
                super::DiagramPoint {
                    weight: 0,
                    fee_sats: 0,
                },
                super::DiagramPoint {
                    weight: solo_cluster.weight(),
                    fee_sats: 10_000,
                },
                super::DiagramPoint {
                    weight: solo_cluster.weight() + cluster.weight(),
                    fee_sats: 16_000,
                },
            ]
        );

        let outpoints = vec![
            crate::transaction::OutPoint {
                txid: txid(1),
                vout: 0,
            },
            crate::transaction::OutPoint {
                txid: parent.txid(),
                vout: 0,
            },
            crate::transaction::OutPoint {
                txid: txid(99),
                vout: 7,
            },
        ];
        assert_eq!(
            pool.spending_prevouts(outpoints.clone()),
            vec![
                super::SpendingPrevout {
                    outpoint: outpoints[0],
                    spending_txid: Some(parent.txid()),
                },
                super::SpendingPrevout {
                    outpoint: outpoints[1],
                    spending_txid: Some(child.txid()),
                },
                super::SpendingPrevout {
                    outpoint: outpoints[2],
                    spending_txid: None,
                },
            ]
        );
        assert_eq!(
            pool.spender(outpoints[0])
                .map(|entry| entry.transaction.txid()),
            Some(parent.txid())
        );
        assert_eq!(pool.spender(outpoints[2]), None);
    }

    #[test]
    fn fuzz_seeds_agree_with_the_model() {
        let directory = concat!(env!("CARGO_MANIFEST_DIR"), "/fuzz/corpus/mempool");
        let mut seeds = 0;
        for entry in std::fs::read_dir(directory).unwrap() {
            support::mempool(&std::fs::read(entry.unwrap().path()).unwrap());
            seeds += 1;
        }
        assert!(seeds >= 8, "{seeds}");
    }

    #[test]
    fn sequence_events_track_all_additions_and_non_block_removals_monotonically() {
        fn seq(value: u64) -> std::num::NonZeroU64 {
            std::num::NonZeroU64::new(value).unwrap()
        }

        let mut mempool = pool(100_000);

        let a = spend(&[(txid(1), 0)], 1, 0);
        let b = spend(&[(txid(2), 0)], 1, 0);
        let c = spend(&[(txid(3), 0)], 1, 0);
        let d = spend(&[(txid(4), 0)], 1, 0);
        let e = spend(&[(txid(5), 0)], 1, 0);
        let a_txid = a.txid();
        let b_txid = b.txid();
        let c_txid = c.txid();
        let d_txid = d.txid();
        let e_txid = e.txid();

        assert_eq!(try_add(&mut mempool, &a, 1_000, 100), Ok(()));
        assert_eq!(try_add(&mut mempool, &b, 2_000, 100), Ok(()));
        assert_eq!(try_add(&mut mempool, &c, 3_000, 100), Ok(()));
        assert_eq!(try_add(&mut mempool, &d, 4_000, 100), Ok(()));
        assert_eq!(try_add(&mut mempool, &e, 5_000, 100), Ok(()));
        assert_eq!(
            mempool.take_sequence_events(),
            vec![
                super::SequenceEvent {
                    kind: super::SequenceEventKind::Added,
                    txid: a_txid,
                    sequence: seq(1),
                },
                super::SequenceEvent {
                    kind: super::SequenceEventKind::Added,
                    txid: b_txid,
                    sequence: seq(2),
                },
                super::SequenceEvent {
                    kind: super::SequenceEventKind::Added,
                    txid: c_txid,
                    sequence: seq(3),
                },
                super::SequenceEvent {
                    kind: super::SequenceEventKind::Added,
                    txid: d_txid,
                    sequence: seq(4),
                },
                super::SequenceEvent {
                    kind: super::SequenceEventKind::Added,
                    txid: e_txid,
                    sequence: seq(5),
                },
            ]
        );
        assert!(mempool.take_sequence_events().is_empty());

        let confirmed_a = super::UnconfirmedTransaction::new(a.clone())
            .unwrap()
            .checked()
            .clone();
        let conflicting_b = super::UnconfirmedTransaction::new(spend(&[(txid(2), 0)], 2, 0))
            .unwrap()
            .checked()
            .clone();
        mempool
            .connect_block(1, &[confirmed_a, conflicting_b], 100)
            .unwrap();
        assert_eq!(
            mempool.take_sequence_events(),
            vec![super::SequenceEvent {
                kind: super::SequenceEventKind::Removed,
                txid: b_txid,
                sequence: seq(6),
            }]
        );

        let replacement_c = spend(&[(txid(3), 0)], 2, 0);
        let replacement_c_txid = replacement_c.txid();
        let mut changes = mempool.change_set().unwrap();
        changes.remove(c_txid).unwrap();
        changes.add(entry(replacement_c, 6_000, 4, 100)).unwrap();
        changes.commit(100).unwrap();
        assert_eq!(
            mempool.take_sequence_events(),
            vec![
                super::SequenceEvent {
                    kind: super::SequenceEventKind::Removed,
                    txid: c_txid,
                    sequence: seq(7),
                },
                super::SequenceEvent {
                    kind: super::SequenceEventKind::Added,
                    txid: replacement_c_txid,
                    sequence: seq(8),
                },
            ]
        );

        mempool
            .evict_unspendable_without_publish(&[d_txid])
            .unwrap();
        assert_eq!(
            mempool.take_sequence_events(),
            vec![super::SequenceEvent {
                kind: super::SequenceEventKind::Removed,
                txid: d_txid,
                sequence: seq(9),
            }]
        );

        let expired_time = 100 + super::EXPIRY_SECS + 1;
        let fresh = spend(&[(txid(6), 0)], 1, 0);
        let fresh_txid = fresh.txid();
        assert_eq!(try_add(&mut mempool, &fresh, 7_000, expired_time), Ok(()));
        let events = mempool.take_sequence_events();
        assert_eq!(events.len(), 3);
        assert_eq!(
            events[0],
            super::SequenceEvent {
                kind: super::SequenceEventKind::Added,
                txid: fresh_txid,
                sequence: seq(10),
            }
        );
        assert_eq!(events[1].kind, super::SequenceEventKind::Removed);
        assert_eq!(events[2].kind, super::SequenceEventKind::Removed);
        assert_eq!(events[1].sequence, seq(11));
        assert_eq!(events[2].sequence, seq(12));
        let expired_txids: std::collections::BTreeSet<_> =
            events[1..].iter().map(|event| event.txid).collect();
        assert_eq!(
            expired_txids,
            std::collections::BTreeSet::from([e_txid, replacement_c_txid])
        );

        assert_eq!(mempool.clear_on_fault(), 1);
        assert_eq!(
            mempool.take_sequence_events(),
            vec![super::SequenceEvent {
                kind: super::SequenceEventKind::Removed,
                txid: fresh_txid,
                sequence: seq(13),
            }]
        );

        let mut small = pool(1);
        let low = spend(&[(txid(10), 0)], 1, 0);
        let low_txid = low.txid();
        assert_eq!(try_add(&mut small, &low, 1_000, 100), Ok(()));
        assert_eq!(
            small.take_sequence_events(),
            vec![
                super::SequenceEvent {
                    kind: super::SequenceEventKind::Added,
                    txid: low_txid,
                    sequence: seq(1),
                },
                super::SequenceEvent {
                    kind: super::SequenceEventKind::Removed,
                    txid: low_txid,
                    sequence: seq(2),
                },
            ]
        );
    }

    #[test]
    fn prioritise_reorders_template_updates_modified_fee_and_clears_on_confirm() {
        let mut pool = pool(10_000_000);
        let low = spend(&[(txid(1), 0)], 1, 0);
        let high = spend(&[(txid(2), 0)], 1, 0);
        let pre_tx = spend(&[(txid(3), 0)], 1, 0);

        pool.prioritise_transaction(pre_tx.txid(), 50_000).unwrap();
        let before_add = pool.prioritised_transactions();
        assert_eq!(before_add.len(), 1);
        assert_eq!(before_add[0].txid, pre_tx.txid());
        assert_eq!(before_add[0].fee_delta, 50_000);
        assert_eq!(before_add[0].modified_fee, None);

        add(&mut pool, &low, 1_000);
        add(&mut pool, &high, 10_000);
        add(&mut pool, &pre_tx, 500);

        let selection = pool.block_template(100, 1_700_000_000).unwrap();
        let order: Vec<_> = selection.transactions.iter().map(|tx| tx.txid).collect();
        assert_eq!(order, vec![pre_tx.txid(), high.txid(), low.txid()]);
        assert_eq!(selection.total_fees.satoshis(), 11_500);

        pool.prioritise_transaction(low.txid(), 100_000).unwrap();
        let selection = pool.block_template(100, 1_700_000_000).unwrap();
        let order: Vec<_> = selection.transactions.iter().map(|tx| tx.txid).collect();
        assert_eq!(order, vec![low.txid(), pre_tx.txid(), high.txid()]);
        assert_eq!(selection.total_fees.satoshis(), 11_500);

        let described = pool.describe(low.txid()).unwrap().unwrap();
        assert_eq!(described.fee_sats, 1_000);
        assert_eq!(described.modified_fee_sats, 101_000);
        assert_eq!(described.ancestors.fee_sats, 101_000);
        assert_eq!(described.descendants.fee_sats, 101_000);

        pool.prioritise_transaction(low.txid(), -100_000).unwrap();
        assert!(
            pool.prioritised_transactions()
                .iter()
                .all(|entry| entry.txid != low.txid())
        );

        let confirmed = vec![
            crate::transaction::HashedTransaction::new(pre_tx.clone())
                .into_checked_regular(&mut std::collections::HashSet::new())
                .unwrap(),
        ];
        pool.connect_block(101, &confirmed, 1_700_000_100).unwrap();
        assert!(pool.prioritised_transactions().is_empty());
    }

    #[test]
    fn connect_block_clears_direct_conflict_deltas_and_keeps_descendant_deltas() {
        let mut pool = pool(10_000_000);
        let parent = spend(&[(txid(1), 0), (txid(2), 0)], 1, 0);
        let child = spend(&[(parent.txid(), 0)], 1, 0);

        add(&mut pool, &parent, 1_000);
        add(&mut pool, &child, 2_000);
        pool.prioritise_transaction(parent.txid(), 50_000).unwrap();
        pool.prioritise_transaction(child.txid(), 25_000).unwrap();

        let conflicting = spend(&[(txid(1), 0), (txid(2), 0)], 2, 0);
        let conflicting = crate::transaction::HashedTransaction::new(conflicting)
            .into_checked_regular(&mut std::collections::HashSet::new())
            .unwrap();
        let updates = pool.updates;
        pool.connect_block(101, &[conflicting], 1_700_000_100)
            .unwrap();

        assert_eq!(has(&pool, &[&parent, &child]), [false, false]);
        assert_eq!(pool.evictions.conflict, 2);
        assert_eq!(pool.updates, updates + 1);
        assert_eq!(
            pool.prioritised_transactions(),
            vec![super::PrioritisedTransaction {
                txid: child.txid(),
                fee_delta: 25_000,
                modified_fee: None,
            }]
        );

        add(&mut pool, &parent, 1_000);
        add(&mut pool, &child, 2_000);

        let described_parent = pool.describe(parent.txid()).unwrap().unwrap();
        assert_eq!(described_parent.fee_sats, 1_000);
        assert_eq!(described_parent.modified_fee_sats, 1_000);

        let described_child = pool.describe(child.txid()).unwrap().unwrap();
        assert_eq!(described_child.fee_sats, 2_000);
        assert_eq!(described_child.modified_fee_sats, 27_000);
    }

    #[test]
    fn block_template_skips_non_final_lock_points_and_records_depends() {
        let mut pool = pool(10_000_000);
        let parent = spend(&[(txid(1), 0)], 1, 0);
        let child = spend(&[(parent.txid(), 0)], 1, 0);
        let locked_height = spend(&[(txid(2), 0)], 1, 0);
        let locked_mtp = spend(&[(txid(3), 0)], 1, 0);
        let negative = spend(&[(txid(4), 0)], 1, 0);

        add(&mut pool, &parent, 2_000);
        add(&mut pool, &child, 8_000);
        add(&mut pool, &locked_height, 5_000);
        add(&mut pool, &locked_mtp, 5_000);
        add(&mut pool, &negative, 1_000);

        pool.set_lock_points(
            locked_height.txid(),
            super::LockPoints {
                height_min: 105,
                median_time_past_min: 0,
                highest_input: None,
            },
        );
        pool.set_lock_points(
            locked_mtp.txid(),
            super::LockPoints {
                height_min: 0,
                median_time_past_min: 2_000_000_000,
                highest_input: None,
            },
        );
        pool.prioritise_transaction(negative.txid(), -5_000)
            .unwrap();

        let selection = pool.block_template(100, 1_700_000_000).unwrap();
        let txids: Vec<_> = selection.transactions.iter().map(|tx| tx.txid).collect();
        assert_eq!(txids, vec![parent.txid(), child.txid()]);
        assert_eq!(selection.transactions[0].depends, Vec::<usize>::new());
        assert_eq!(selection.transactions[1].depends, vec![1]);
        assert_eq!(selection.total_fees.satoshis(), 10_000);
    }

    #[test]
    fn prioritise_enforces_fee_deltas_max_bound() {
        let mut pool = pool(10_000_000);
        for index in 0..super::FEE_DELTAS_MAX {
            let mut bytes = [0u8; 32];
            bytes[..8].copy_from_slice(&(index as u64).to_le_bytes());
            let hash = super::Hash::from_byte_array(bytes);
            pool.prioritise_transaction(hash, 100).unwrap();
        }
        let overflow = super::Hash::from_byte_array([0xff; 32]);
        assert_eq!(
            pool.prioritise_transaction(overflow, 100),
            Err(super::PrioritiseError::TooManyDeltas)
        );
        assert_eq!(
            pool.prioritise_transaction(overflow, crate::cluster_linearize::FEE_MAX + 1),
            Err(super::PrioritiseError::FeeOutOfRange)
        );
    }

    #[test]
    fn pre_prioritised_max_fee_delta_stays_consistent_and_reducible() {
        let mut pool = pool(10_000_000);
        let tx = spend(&[(txid(1), 0)], 1, 0);
        let fee_max = crate::cluster_linearize::FEE_MAX;

        pool.prioritise_transaction(tx.txid(), fee_max).unwrap();
        add(&mut pool, &tx, 1_000);

        let described = pool.describe(tx.txid()).unwrap().unwrap();
        assert_eq!(described.fee_sats, 1_000);
        assert_eq!(described.modified_fee_sats, fee_max);
        assert_eq!(described.chunk.fee, fee_max);
        assert_eq!(described.ancestors.fee_sats, fee_max);
        assert_eq!(described.descendants.fee_sats, fee_max);

        let list = pool.prioritised_transactions();
        assert_eq!(list.len(), 1);
        assert_eq!(list[0].fee_delta, fee_max);
        assert_eq!(list[0].modified_fee, Some(fee_max));

        pool.prioritise_transaction(tx.txid(), -500).unwrap();
        let list = pool.prioritised_transactions();
        assert_eq!(list[0].fee_delta, fee_max - 500);
        assert_eq!(list[0].modified_fee, Some(fee_max));

        pool.prioritise_transaction(tx.txid(), -1_500).unwrap();
        let described = pool.describe(tx.txid()).unwrap().unwrap();
        assert_eq!(described.modified_fee_sats, fee_max - 1_000);
        assert_eq!(described.chunk.fee, fee_max - 1_000);
    }

    #[test]
    fn block_template_skips_non_final_absolute_lock_time() {
        let mut pool = pool(10_000_000);
        let locked = |source, lock_time| {
            crate::transaction::Transaction::new(
                2,
                vec![crate::transaction::TxIn {
                    previous_output: outpoint(source, 0),
                    script_sig: vec![0],
                    sequence: u32::MAX - 1,
                    witness: crate::transaction::Witness::default(),
                }],
                vec![crate::transaction::TxOut {
                    value: 1_000,
                    script_pubkey: vec![ANYONE, 0x87],
                }],
                lock_time,
            )
            .unwrap()
        };
        let final_tx = locked(txid(1), 99);
        let locked_height = locked(txid(2), 100);
        let locked_time = locked(txid(3), 1_700_000_000);
        let final_sequence_tx = spend(&[(txid(4), 0)], 1, 200);

        add(&mut pool, &final_tx, 1_000);
        add(&mut pool, &locked_height, 5_000);
        add(&mut pool, &locked_time, 5_000);
        add(&mut pool, &final_sequence_tx, 2_000);

        let selection = pool.block_template(100, 1_700_000_000).unwrap();
        let txids: Vec<_> = selection.transactions.iter().map(|tx| tx.txid).collect();
        assert_eq!(txids, vec![final_sequence_tx.txid(), final_tx.txid()]);
        assert_eq!(selection.total_fees.satoshis(), 3_000);
    }

    #[test]
    fn block_template_enforces_block_min_tx_fee() {
        let mut pool = pool(10_000_000);
        let outputs = [vec![ANYONE, 0x87]];
        let at_min = transaction(&[outpoint(txid(1), 0)], &outputs, 0, 3_746, 0);
        let below_min = transaction(&[outpoint(txid(2), 0)], &outputs, 0, 3_747, 0);
        assert_eq!(at_min.weight(), 4_000);
        assert_eq!(below_min.weight(), 4_001);
        let zero_fee = spend(&[(txid(3), 0)], 1, 0);

        add(&mut pool, &at_min, 1);
        add(&mut pool, &below_min, 1);
        add(&mut pool, &zero_fee, 0);

        let selection = pool.block_template(100, 1_700_000_000).unwrap();
        let txids: Vec<_> = selection.transactions.iter().map(|tx| tx.txid).collect();
        assert_eq!(txids, vec![at_min.txid()]);
        assert_eq!(selection.total_fees.satoshis(), 1);
    }

    #[test]
    fn block_template_applies_minimum_to_modified_chunk_fee() {
        let mut pool = pool(10_000_000);
        let parent = spend(&[(txid(1), 0)], 1, 0);
        let child = transaction(
            &[outpoint(parent.txid(), 0)],
            &[vec![ANYONE, 0x87]],
            0,
            3_495,
            0,
        );
        assert_eq!(parent.weight() + child.weight(), 4_001);
        add(&mut pool, &parent, 0);
        add(&mut pool, &child, 1_000);

        pool.prioritise_transaction(child.txid(), -999).unwrap();
        let selection = pool.block_template(100, 1_700_000_000).unwrap();
        assert!(selection.transactions.is_empty());
        assert_eq!(selection.total_fees.satoshis(), 0);

        pool.prioritise_transaction(child.txid(), 1).unwrap();
        let selection = pool.block_template(100, 1_700_000_000).unwrap();
        let txids: Vec<_> = selection.transactions.iter().map(|tx| tx.txid).collect();
        assert_eq!(txids, vec![parent.txid(), child.txid()]);
        assert_eq!(selection.total_fees.satoshis(), 1_000);
    }

    #[test]
    fn prioritise_rejects_in_mempool_dust_and_allows_out_of_mempool_txids() {
        let mut pool = pool(10_000_000);
        let dust_tx = crate::transaction::Transaction::new(
            3,
            vec![crate::transaction::TxIn {
                previous_output: outpoint(txid(1), 0),
                script_sig: vec![],
                sequence: u32::MAX,
                witness: crate::transaction::Witness::default(),
            }],
            vec![
                crate::transaction::TxOut {
                    value: 10_000,
                    script_pubkey: vec![
                        0x00, 0x14, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18,
                        19, 20,
                    ],
                },
                crate::transaction::TxOut {
                    value: 0,
                    script_pubkey: vec![0x51, 0x02, 0x4e, 0x73],
                },
            ],
            0,
        )
        .unwrap();
        let unknown_txid = txid(99);
        assert_eq!(pool.prioritise_transaction(unknown_txid, 500), Ok(()));
        add(&mut pool, &dust_tx, 0);
        for delta in [0, 1_000, -1_000] {
            assert_eq!(
                pool.prioritise_transaction(dust_tx.txid(), delta),
                Err(super::PrioritiseError::DustOutputs)
            );
        }
        let prioritised = pool.prioritised_transactions();
        assert_eq!(prioritised.len(), 1);
        assert_eq!(prioritised[0].txid, unknown_txid);
        pool.assert_consistent();
    }

    #[test]
    fn conflict_totals_uses_modified_fees() {
        let mut pool = pool(10_000_000);
        let parent = spend(&[(txid(1), 0)], 1, 0);
        let child = spend(&[(parent.txid(), 0)], 1, 0);
        add(&mut pool, &parent, 1_000);
        add(&mut pool, &child, 2_000);
        pool.prioritise_transaction(parent.txid(), 5_000).unwrap();
        pool.prioritise_transaction(child.txid(), -3_500).unwrap();

        let mut changes = pool.change_set().unwrap();
        let super::ConflictTotals::Replaced(replacements) =
            changes.conflict_totals(&[parent.txid()]).unwrap()
        else {
            panic!("expected replaced totals");
        };
        assert_eq!(replacements.total.count, 2);
        assert_eq!(replacements.total.fee_sats, 4_500);
    }

    #[test]
    fn conflict_totals_bounds_replaced_transactions_and_clusters() {
        let mut two_clusters = pool(100_000_000);
        let mut cluster_a = Vec::with_capacity(64);
        let mut prev = (txid(1), 0);
        for index in 0..64 {
            let tx = spend(&[prev], 1, u32::try_from(index).unwrap());
            add(&mut two_clusters, &tx, 1_000);
            prev = (tx.txid(), 0);
            cluster_a.push(tx.txid());
        }
        let mut cluster_b = Vec::with_capacity(37);
        let mut prev = (txid(2), 0);
        for index in 0..37 {
            let tx = spend(&[prev], 1, u32::try_from(index).unwrap());
            add(&mut two_clusters, &tx, 1_000);
            prev = (tx.txid(), 0);
            cluster_b.push(tx.txid());
        }

        let mut changes = two_clusters.change_set().unwrap();
        assert_eq!(
            changes.conflict_totals(&[cluster_a[0], cluster_b[0]]),
            Ok(super::ConflictTotals::TooManyTransactions)
        );
        let super::ConflictTotals::Replaced(replacements) = changes
            .conflict_totals(&[cluster_a[0], cluster_b[1]])
            .unwrap()
        else {
            panic!("expected 100 replaced transactions to fit");
        };
        assert_eq!(replacements.total.count, super::REPLACED_TXS_MAX);
        drop(changes);

        let mut many_clusters = pool(100_000_000);
        let mut roots = Vec::with_capacity(101);
        for index in 0..101_u8 {
            let tx = spend(&[(txid(index + 10), 0)], 1, 0);
            add(&mut many_clusters, &tx, 1_000);
            roots.push(tx.txid());
        }
        let mut changes = many_clusters.change_set().unwrap();
        assert_eq!(
            changes.conflict_totals(&roots),
            Ok(super::ConflictTotals::TooManyClusters)
        );
        let super::ConflictTotals::Replaced(replacements) =
            changes.conflict_totals(&roots[..100]).unwrap()
        else {
            panic!("expected 100 clusters to fit");
        };
        assert_eq!(replacements.total.count, 100);
    }

    #[test]
    fn encoded_matches_transaction_without_reallocation_or_txid_hashing() {
        let decode_witness = |items: &[&[u8]]| -> crate::transaction::Witness {
            let mut raw = Vec::new();
            crate::serialize::write_compact_size(&mut raw, items.len());
            for item in items {
                crate::serialize::write_string(&mut raw, item);
            }
            <crate::transaction::Witness as crate::serialize::Decode>::decode(&mut raw.as_slice())
                .unwrap()
        };

        let spendable_output = |value: i64, tag: u8| crate::transaction::TxOut {
            value,
            script_pubkey: vec![
                0x00, 0x14, tag, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20,
            ],
        };
        let unspendable_output = |payload: &[u8]| {
            let mut script_pubkey = vec![
                crate::script::OP_RETURN,
                u8::try_from(payload.len()).unwrap(),
            ];
            script_pubkey.extend_from_slice(payload);
            crate::transaction::TxOut {
                value: 0,
                script_pubkey,
            }
        };

        let legacy = crate::transaction::Transaction::new(
            1,
            vec![
                crate::transaction::TxIn {
                    previous_output: outpoint(txid(11), 0),
                    script_sig: vec![0x47, 0x30, 0x44, 0x02, 0x20],
                    sequence: 0xffff_fffe,
                    witness: crate::transaction::Witness::default(),
                },
                crate::transaction::TxIn {
                    previous_output: outpoint(txid(12), 2),
                    script_sig: vec![0x51],
                    sequence: u32::MAX,
                    witness: crate::transaction::Witness::default(),
                },
            ],
            vec![
                spendable_output(50_000, 1),
                unspendable_output(b"elo-legacy"),
            ],
            840_000,
        )
        .unwrap();

        let segwit = crate::transaction::Transaction::new(
            2,
            vec![
                crate::transaction::TxIn {
                    previous_output: outpoint(txid(21), 1),
                    script_sig: Vec::new(),
                    sequence: 0xffff_fffd,
                    witness: decode_witness(&[&[0x30; 72], &[0x02; 33]]),
                },
                crate::transaction::TxIn {
                    previous_output: outpoint(txid(22), 0),
                    script_sig: Vec::new(),
                    sequence: 0xffff_fffd,
                    witness: decode_witness(&[&[0xaa; 64]]),
                },
            ],
            vec![
                spendable_output(120_000, 2),
                unspendable_output(b"elo-segwit"),
                spendable_output(30_000, 3),
            ],
            0,
        )
        .unwrap();

        let mixed = crate::transaction::Transaction::new(
            2,
            vec![
                crate::transaction::TxIn {
                    previous_output: outpoint(txid(31), 0),
                    script_sig: vec![0x01, 0x51],
                    sequence: 0xffff_fffe,
                    witness: crate::transaction::Witness::default(),
                },
                crate::transaction::TxIn {
                    previous_output: outpoint(txid(32), 3),
                    script_sig: Vec::new(),
                    sequence: 0xffff_fffd,
                    witness: decode_witness(&[&[], &[0xbb; 32], &[0xcc; 65]]),
                },
                crate::transaction::TxIn {
                    previous_output: outpoint(txid(33), 1),
                    script_sig: vec![0x52],
                    sequence: u32::MAX,
                    witness: crate::transaction::Witness::default(),
                },
            ],
            vec![
                unspendable_output(b"elo-mixed"),
                spendable_output(75_000, 4),
            ],
            1_700_000_000,
        )
        .unwrap();

        for tx in [legacy, segwit, mixed] {
            let mut expected_stripped = Vec::new();
            tx.encode_without_witness(&mut expected_stripped);
            let mut expected_witness = Vec::new();
            crate::serialize::Encode::encode(&tx, &mut expected_witness);
            let has_witness = tx.has_witness();
            assert_eq!(expected_witness != expected_stripped, has_witness);

            let unconfirmed = super::UnconfirmedTransaction::new(tx).unwrap();
            let checked = unconfirmed.checked();
            assert_eq!(checked.has_witness(), has_witness);
            assert_eq!(checked.size_without_witness(), expected_stripped.len());
            assert_eq!(checked.size_with_witness(), expected_witness.len());

            let hashes_before = crate::transaction::txid_hashes();
            let stripped = unconfirmed.encoded(crate::protocol::TxEncoding::Stripped);
            let witness = unconfirmed.encoded(crate::protocol::TxEncoding::Witness);
            let hashes_after = crate::transaction::txid_hashes();

            assert_eq!(hashes_after, hashes_before);
            assert_eq!(super::Hash::hash(&stripped), unconfirmed.txid());
            assert_eq!(super::Hash::hash(&witness), unconfirmed.wtxid());
            assert_eq!(stripped, expected_stripped);
            assert_eq!(stripped.capacity(), stripped.len());
            assert_eq!(witness, expected_witness);
            assert_eq!(witness.capacity(), witness.len());
        }
    }

    #[test]
    fn script_deltas_on_commit_rbf_block_eviction_and_dropped_change_set() {
        let mut pool = pool(10_000_000);
        let mut deltas = pool.deltas_sender().subscribe();

        let script_in = vec![
            0x00, 0x14, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1,
        ];
        let script_out = vec![
            0x00, 0x14, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2,
        ];
        let script_dry = vec![
            0x00, 0x14, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3,
        ];
        let script_rbf = vec![
            0x00, 0x14, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4,
        ];

        let hash_in = crate::txindex::script_hash(&script_in);
        let hash_out = crate::txindex::script_hash(&script_out);
        let hash_dry = crate::txindex::script_hash(&script_dry);
        let hash_rbf = crate::txindex::script_hash(&script_rbf);

        let input_amount = crate::transaction::Amount::from_satoshis(5_000).unwrap();
        let original_tx = transaction(
            &[outpoint(txid(1), 0)],
            &[script_out.clone(), script_out.clone(), script_in.clone()],
            0,
            0,
            0,
        );
        let mut original_entry = entry(original_tx.clone(), 1_000, 0, 100);
        original_entry.input_coins = Box::new([(hash_in, input_amount)]);

        let mut changes = pool.change_set().unwrap();
        changes.add(original_entry).unwrap();
        changes.commit(100).unwrap();
        pool.assert_consistent();

        let expected_commit: std::collections::BTreeSet<_> =
            [hash_in, hash_out].into_iter().collect();
        assert_eq!(
            deltas.try_recv(),
            Ok(super::ScriptDelta::Affected {
                scripts: expected_commit.into_iter().collect(),
                txids: [original_tx.txid()].into_iter().collect(),
            })
        );
        assert_eq!(
            deltas.try_recv(),
            Err(tokio::sync::broadcast::error::TryRecvError::Empty)
        );

        let dry_tx = transaction(
            &[outpoint(txid(2), 0)],
            std::slice::from_ref(&script_dry),
            0,
            0,
            0,
        );
        let mut dry_entry = entry(dry_tx.clone(), 1_000, 0, 101);
        let dry_wtxid = dry_entry.transaction.wtxid();
        dry_entry.input_coins = Box::new([(hash_dry, input_amount)]);
        {
            let mut changes = pool.change_set().unwrap();
            assert!(!changes.has_wtxid(dry_wtxid));
            changes.add(dry_entry).unwrap();
            assert!(changes.has_txid(dry_tx.txid()));
            assert!(changes.has_wtxid(dry_wtxid));
        }
        pool.block_connected(101);
        pool.assert_consistent();
        assert_eq!(pool.entries.id(dry_tx.txid()), None);
        assert_eq!(
            deltas.try_recv(),
            Err(tokio::sync::broadcast::error::TryRecvError::Empty)
        );

        let replacement_tx = transaction(
            &[outpoint(txid(1), 0)],
            &[script_rbf.clone(), script_rbf.clone()],
            0,
            0,
            0,
        );
        let replacement_txid = replacement_tx.txid();
        let mut replacement_entry = entry(replacement_tx.clone(), 2_000, 0, 102);
        replacement_entry.input_coins = Box::new([(hash_in, input_amount)]);

        let mut changes = pool.change_set().unwrap();
        changes.remove(original_tx.txid()).unwrap();
        changes.add(replacement_entry).unwrap();
        changes.commit(102).unwrap();
        pool.assert_consistent();

        let expected_rbf: std::collections::BTreeSet<_> =
            [hash_in, hash_out, hash_rbf].into_iter().collect();
        let expected_rbf_txids: std::collections::BTreeSet<_> =
            [original_tx.txid(), replacement_txid].into_iter().collect();
        assert_eq!(
            deltas.try_recv(),
            Ok(super::ScriptDelta::Affected {
                scripts: expected_rbf.into_iter().collect(),
                txids: expected_rbf_txids.into_iter().collect(),
            })
        );
        assert_eq!(
            deltas.try_recv(),
            Err(tokio::sync::broadcast::error::TryRecvError::Empty)
        );

        let confirmed = super::UnconfirmedTransaction::new(replacement_tx)
            .unwrap()
            .checked()
            .clone();
        pool.connect_block(101, &[confirmed], 103).unwrap();
        pool.assert_consistent();
        assert_eq!(pool.entries.by_id.len(), 0);

        let expected_block: std::collections::BTreeSet<_> =
            [hash_in, hash_rbf].into_iter().collect();
        assert_eq!(
            deltas.try_recv(),
            Ok(super::ScriptDelta::Affected {
                scripts: expected_block.into_iter().collect(),
                txids: [replacement_txid].into_iter().collect(),
            })
        );
        assert_eq!(
            deltas.try_recv(),
            Err(tokio::sync::broadcast::error::TryRecvError::Empty)
        );
    }
}
