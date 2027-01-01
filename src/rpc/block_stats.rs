const PER_UTXO_OVERHEAD: usize = 41;

const TXOUT_VALUE_BYTES: usize = size_of::<i64>();

const UTXO_SIZE_BYTES_MIN: i64 = (TXOUT_VALUE_BYTES + 1 + PER_UTXO_OVERHEAD) as i64;

const PERCENTILE_COUNT: usize = 5;

const PERCENTILE_FRACTIONS: [(u128, u128); PERCENTILE_COUNT] =
    [(1, 10), (1, 4), (1, 2), (3, 4), (9, 10)];

const _: () = assert!(PER_UTXO_OVERHEAD == 41);
const _: () = assert!(TXOUT_VALUE_BYTES == 8);
const _: () = assert!(UTXO_SIZE_BYTES_MIN == 50);
const _: () = assert!(crate::utxo::BLOCK_SUBSIDY_INITIAL == 5_000_000_000);
const _: () = assert!(crate::utxo::BLOCK_SUBSIDY_INITIAL <= crate::transaction::MONEY_MAX);

const GET_BLOCK_STATS_ARGS: [super::HelpArg; 2] = [
    super::HelpArg {
        name: "hash_or_height",
        aliases: &[],
        arg_type: "string or numeric",
        requirement: super::Requirement::Required,
        description: "The block hash as 64 hexadecimal digits, or the target block height",
    },
    super::HelpArg {
        name: "stats",
        aliases: &[],
        arg_type: "json array",
        requirement: super::Requirement::Optional {
            default: "all values",
        },
        description: "Values to plot (see result below)",
    },
];

pub(super) const GET_BLOCK_STATS_HELP: super::HelpEntry = super::HelpEntry {
    category: super::HelpCategory::Blockchain,
    name: "getblockstats",
    synopsis: "getblockstats hash_or_height ( [\"stats\",...] )",
    description: "Compute per block statistics for a given window. All amounts are in satoshis. Non-header fields on blocks other than genesis require --datadir; fee and UTXO-size fields fail if undo data exceeds 4 MiB.",
    args: &GET_BLOCK_STATS_ARGS,
    result: "\
{
  \"avgfee\": n,                      (numeric, optional) Average fee in the block
  \"avgfeerate\": n,                  (numeric, optional) Average feerate (in satoshis per virtual byte)
  \"avgtxsize\": n,                   (numeric, optional) Average transaction size
  \"blockhash\": \"hex\",               (string, optional) The block hash (to check for potential reorgs)
  \"feerate_percentiles\": [          (json array, optional) Feerates at the 10th, 25th, 50th, 75th, and 90th percentile weight unit (in satoshis per virtual byte)
    n,                              (numeric) The 10th percentile feerate
    n,                              (numeric) The 25th percentile feerate
    n,                              (numeric) The 50th percentile feerate
    n,                              (numeric) The 75th percentile feerate
    n                               (numeric) The 90th percentile feerate
  ],
  \"height\": n,                      (numeric, optional) The height of the block
  \"ins\": n,                         (numeric, optional) The number of inputs (excluding coinbase)
  \"maxfee\": n,                      (numeric, optional) Maximum fee in the block
  \"maxfeerate\": n,                  (numeric, optional) Maximum feerate (in satoshis per virtual byte)
  \"maxtxsize\": n,                   (numeric, optional) Maximum transaction size
  \"medianfee\": n,                   (numeric, optional) Truncated median fee in the block
  \"mediantime\": n,                  (numeric, optional) The block median time past
  \"mediantxsize\": n,                (numeric, optional) Truncated median transaction size
  \"minfee\": n,                      (numeric, optional) Minimum fee in the block
  \"minfeerate\": n,                  (numeric, optional) Minimum feerate (in satoshis per virtual byte)
  \"mintxsize\": n,                   (numeric, optional) Minimum transaction size
  \"outs\": n,                        (numeric, optional) The number of outputs
  \"subsidy\": n,                     (numeric, optional) The block subsidy
  \"swtotal_size\": n,                (numeric, optional) Total size of all segwit transactions
  \"swtotal_weight\": n,              (numeric, optional) Total weight of all segwit transactions
  \"swtxs\": n,                       (numeric, optional) The number of segwit transactions
  \"time\": n,                        (numeric, optional) The block time
  \"total_out\": n,                   (numeric, optional) Total amount in all outputs (excluding coinbase and thus reward [ie subsidy + totalfee])
  \"total_size\": n,                  (numeric, optional) Total size of all non-coinbase transactions
  \"total_weight\": n,                (numeric, optional) Total weight of all non-coinbase transactions
  \"totalfee\": n,                    (numeric, optional) The fee total
  \"txs\": n,                         (numeric, optional) The number of transactions (including coinbase)
  \"utxo_increase\": n,               (numeric, optional) The increase/decrease in the number of unspent outputs (not discounting op_return and similar)
  \"utxo_size_inc\": n,               (numeric, optional) The increase/decrease in size for the utxo index (not discounting op_return and similar)
  \"utxo_increase_actual\": n,        (numeric, optional) The increase/decrease in the number of unspent outputs, not counting unspendables
  \"utxo_size_inc_actual\": n         (numeric, optional) The increase/decrease in size for the utxo index, not counting unspendables
}",
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
enum StatKey {
    AvgFee = 0,
    AvgFeeRate = 1,
    AvgTxSize = 2,
    BlockHash = 3,
    FeeRatePercentiles = 4,
    Height = 5,
    Ins = 6,
    MaxFee = 7,
    MaxFeeRate = 8,
    MaxTxSize = 9,
    MedianFee = 10,
    MedianTime = 11,
    MedianTxSize = 12,
    MinFee = 13,
    MinFeeRate = 14,
    MinTxSize = 15,
    Outs = 16,
    Subsidy = 17,
    SwTotalSize = 18,
    SwTotalWeight = 19,
    SwTxs = 20,
    Time = 21,
    TotalOut = 22,
    TotalSize = 23,
    TotalWeight = 24,
    TotalFee = 25,
    Txs = 26,
    UtxoIncrease = 27,
    UtxoSizeInc = 28,
    UtxoIncreaseActual = 29,
    UtxoSizeIncActual = 30,
}

const STAT_KEY_COUNT: usize = 31;

const STAT_SELECTION_ALL_BITS: u32 = (1_u32 << STAT_KEY_COUNT) - 1;

const HEADER_ONLY_STATS_BITS: u32 = StatKey::BlockHash.mask()
    | StatKey::Height.mask()
    | StatKey::MedianTime.mask()
    | StatKey::Subsidy.mask()
    | StatKey::Time.mask();

const BLOCK_ONLY_STATS_BITS: u32 = StatKey::AvgTxSize.mask()
    | StatKey::Ins.mask()
    | StatKey::MaxTxSize.mask()
    | StatKey::MedianTxSize.mask()
    | StatKey::MinTxSize.mask()
    | StatKey::Outs.mask()
    | StatKey::SwTotalSize.mask()
    | StatKey::SwTotalWeight.mask()
    | StatKey::SwTxs.mask()
    | StatKey::TotalOut.mask()
    | StatKey::TotalSize.mask()
    | StatKey::TotalWeight.mask()
    | StatKey::Txs.mask()
    | StatKey::UtxoIncrease.mask()
    | StatKey::UtxoIncreaseActual.mask();

const UNDO_STATS_BITS: u32 = StatKey::AvgFee.mask()
    | StatKey::AvgFeeRate.mask()
    | StatKey::FeeRatePercentiles.mask()
    | StatKey::MaxFee.mask()
    | StatKey::MaxFeeRate.mask()
    | StatKey::MedianFee.mask()
    | StatKey::MinFee.mask()
    | StatKey::MinFeeRate.mask()
    | StatKey::TotalFee.mask()
    | StatKey::UtxoSizeInc.mask()
    | StatKey::UtxoSizeIncActual.mask();

const NON_UNDO_STATS_BITS: u32 = HEADER_ONLY_STATS_BITS | BLOCK_ONLY_STATS_BITS;

const _: () = assert!(STAT_KEY_COUNT < u32::BITS as usize);
const _: () = assert!(STAT_KEY_COUNT == StatKey::ALL.len());
const _: () = assert!(STAT_SELECTION_ALL_BITS != 0);
const _: () = assert!(STAT_SELECTION_ALL_BITS.count_ones() as usize == STAT_KEY_COUNT);
const _: () = assert!(HEADER_ONLY_STATS_BITS.count_ones() == 5);
const _: () = assert!(BLOCK_ONLY_STATS_BITS.count_ones() == 15);
const _: () = assert!(UNDO_STATS_BITS.count_ones() == 11);
const _: () = assert!((HEADER_ONLY_STATS_BITS & BLOCK_ONLY_STATS_BITS) == 0);
const _: () = assert!((HEADER_ONLY_STATS_BITS & UNDO_STATS_BITS) == 0);
const _: () = assert!((BLOCK_ONLY_STATS_BITS & UNDO_STATS_BITS) == 0);
const _: () = assert!((NON_UNDO_STATS_BITS | UNDO_STATS_BITS) == STAT_SELECTION_ALL_BITS);
const _: () = {
    let mut index = 0;
    while index < STAT_KEY_COUNT {
        assert!(StatKey::ALL[index].bit_index() == index as u32);
        index += 1;
    }
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum HeaderStatKey {
    BlockHash,
    Height,
    MedianTime,
    Subsidy,
    Time,
}

impl HeaderStatKey {
    const ALL: [HeaderStatKey; 5] = [
        HeaderStatKey::BlockHash,
        HeaderStatKey::Height,
        HeaderStatKey::MedianTime,
        HeaderStatKey::Subsidy,
        HeaderStatKey::Time,
    ];

    const fn stat_key(self) -> StatKey {
        match self {
            HeaderStatKey::BlockHash => StatKey::BlockHash,
            HeaderStatKey::Height => StatKey::Height,
            HeaderStatKey::MedianTime => StatKey::MedianTime,
            HeaderStatKey::Subsidy => StatKey::Subsidy,
            HeaderStatKey::Time => StatKey::Time,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum BlockOnlyStatKey {
    AvgTxSize,
    Ins,
    MaxTxSize,
    MedianTxSize,
    MinTxSize,
    Outs,
    SwTotalSize,
    SwTotalWeight,
    SwTxs,
    TotalOut,
    TotalSize,
    TotalWeight,
    Txs,
    UtxoIncrease,
    UtxoIncreaseActual,
}

impl BlockOnlyStatKey {
    const fn stat_key(self) -> StatKey {
        match self {
            BlockOnlyStatKey::AvgTxSize => StatKey::AvgTxSize,
            BlockOnlyStatKey::Ins => StatKey::Ins,
            BlockOnlyStatKey::MaxTxSize => StatKey::MaxTxSize,
            BlockOnlyStatKey::MedianTxSize => StatKey::MedianTxSize,
            BlockOnlyStatKey::MinTxSize => StatKey::MinTxSize,
            BlockOnlyStatKey::Outs => StatKey::Outs,
            BlockOnlyStatKey::SwTotalSize => StatKey::SwTotalSize,
            BlockOnlyStatKey::SwTotalWeight => StatKey::SwTotalWeight,
            BlockOnlyStatKey::SwTxs => StatKey::SwTxs,
            BlockOnlyStatKey::TotalOut => StatKey::TotalOut,
            BlockOnlyStatKey::TotalSize => StatKey::TotalSize,
            BlockOnlyStatKey::TotalWeight => StatKey::TotalWeight,
            BlockOnlyStatKey::Txs => StatKey::Txs,
            BlockOnlyStatKey::UtxoIncrease => StatKey::UtxoIncrease,
            BlockOnlyStatKey::UtxoIncreaseActual => StatKey::UtxoIncreaseActual,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum NonUndoStatKey {
    Header(HeaderStatKey),
    BlockOnly(BlockOnlyStatKey),
}

impl NonUndoStatKey {
    const ALL: [NonUndoStatKey; 20] = [
        NonUndoStatKey::BlockOnly(BlockOnlyStatKey::AvgTxSize),
        NonUndoStatKey::Header(HeaderStatKey::BlockHash),
        NonUndoStatKey::Header(HeaderStatKey::Height),
        NonUndoStatKey::BlockOnly(BlockOnlyStatKey::Ins),
        NonUndoStatKey::BlockOnly(BlockOnlyStatKey::MaxTxSize),
        NonUndoStatKey::Header(HeaderStatKey::MedianTime),
        NonUndoStatKey::BlockOnly(BlockOnlyStatKey::MedianTxSize),
        NonUndoStatKey::BlockOnly(BlockOnlyStatKey::MinTxSize),
        NonUndoStatKey::BlockOnly(BlockOnlyStatKey::Outs),
        NonUndoStatKey::Header(HeaderStatKey::Subsidy),
        NonUndoStatKey::BlockOnly(BlockOnlyStatKey::SwTotalSize),
        NonUndoStatKey::BlockOnly(BlockOnlyStatKey::SwTotalWeight),
        NonUndoStatKey::BlockOnly(BlockOnlyStatKey::SwTxs),
        NonUndoStatKey::Header(HeaderStatKey::Time),
        NonUndoStatKey::BlockOnly(BlockOnlyStatKey::TotalOut),
        NonUndoStatKey::BlockOnly(BlockOnlyStatKey::TotalSize),
        NonUndoStatKey::BlockOnly(BlockOnlyStatKey::TotalWeight),
        NonUndoStatKey::BlockOnly(BlockOnlyStatKey::Txs),
        NonUndoStatKey::BlockOnly(BlockOnlyStatKey::UtxoIncrease),
        NonUndoStatKey::BlockOnly(BlockOnlyStatKey::UtxoIncreaseActual),
    ];

    const fn stat_key(self) -> StatKey {
        match self {
            NonUndoStatKey::Header(key) => key.stat_key(),
            NonUndoStatKey::BlockOnly(key) => key.stat_key(),
        }
    }
}

const _: () = {
    let mut mask = 0_u32;
    let mut index = 0;
    while index < HeaderStatKey::ALL.len() {
        let key = HeaderStatKey::ALL[index].stat_key();
        if index > 0 {
            assert!(HeaderStatKey::ALL[index - 1].stat_key().bit_index() < key.bit_index());
        }
        mask |= key.mask();
        index += 1;
    }
    assert!(mask == HEADER_ONLY_STATS_BITS);
};
const _: () = {
    let mut mask = 0_u32;
    let mut index = 0;
    while index < NonUndoStatKey::ALL.len() {
        let key = NonUndoStatKey::ALL[index].stat_key();
        if index > 0 {
            assert!(NonUndoStatKey::ALL[index - 1].stat_key().bit_index() < key.bit_index());
        }
        mask |= key.mask();
        index += 1;
    }
    assert!(mask == NON_UNDO_STATS_BITS);
};

impl StatKey {
    const ALL: [StatKey; STAT_KEY_COUNT] = [
        StatKey::AvgFee,
        StatKey::AvgFeeRate,
        StatKey::AvgTxSize,
        StatKey::BlockHash,
        StatKey::FeeRatePercentiles,
        StatKey::Height,
        StatKey::Ins,
        StatKey::MaxFee,
        StatKey::MaxFeeRate,
        StatKey::MaxTxSize,
        StatKey::MedianFee,
        StatKey::MedianTime,
        StatKey::MedianTxSize,
        StatKey::MinFee,
        StatKey::MinFeeRate,
        StatKey::MinTxSize,
        StatKey::Outs,
        StatKey::Subsidy,
        StatKey::SwTotalSize,
        StatKey::SwTotalWeight,
        StatKey::SwTxs,
        StatKey::Time,
        StatKey::TotalOut,
        StatKey::TotalSize,
        StatKey::TotalWeight,
        StatKey::TotalFee,
        StatKey::Txs,
        StatKey::UtxoIncrease,
        StatKey::UtxoSizeInc,
        StatKey::UtxoIncreaseActual,
        StatKey::UtxoSizeIncActual,
    ];

    const fn bit_index(self) -> u32 {
        self as u8 as u32
    }

    const fn mask(self) -> u32 {
        let index = self.bit_index();
        assert!((index as usize) < STAT_KEY_COUNT);
        1_u32 << index
    }

    fn parse(name: &str) -> Option<StatKey> {
        let parsed = match name {
            "avgfee" => Some(StatKey::AvgFee),
            "avgfeerate" => Some(StatKey::AvgFeeRate),
            "avgtxsize" => Some(StatKey::AvgTxSize),
            "blockhash" => Some(StatKey::BlockHash),
            "feerate_percentiles" => Some(StatKey::FeeRatePercentiles),
            "height" => Some(StatKey::Height),
            "ins" => Some(StatKey::Ins),
            "maxfee" => Some(StatKey::MaxFee),
            "maxfeerate" => Some(StatKey::MaxFeeRate),
            "maxtxsize" => Some(StatKey::MaxTxSize),
            "medianfee" => Some(StatKey::MedianFee),
            "mediantime" => Some(StatKey::MedianTime),
            "mediantxsize" => Some(StatKey::MedianTxSize),
            "minfee" => Some(StatKey::MinFee),
            "minfeerate" => Some(StatKey::MinFeeRate),
            "mintxsize" => Some(StatKey::MinTxSize),
            "outs" => Some(StatKey::Outs),
            "subsidy" => Some(StatKey::Subsidy),
            "swtotal_size" => Some(StatKey::SwTotalSize),
            "swtotal_weight" => Some(StatKey::SwTotalWeight),
            "swtxs" => Some(StatKey::SwTxs),
            "time" => Some(StatKey::Time),
            "total_out" => Some(StatKey::TotalOut),
            "total_size" => Some(StatKey::TotalSize),
            "total_weight" => Some(StatKey::TotalWeight),
            "totalfee" => Some(StatKey::TotalFee),
            "txs" => Some(StatKey::Txs),
            "utxo_increase" => Some(StatKey::UtxoIncrease),
            "utxo_size_inc" => Some(StatKey::UtxoSizeInc),
            "utxo_increase_actual" => Some(StatKey::UtxoIncreaseActual),
            "utxo_size_inc_actual" => Some(StatKey::UtxoSizeIncActual),
            _ => None,
        };
        if let Some(key) = parsed {
            assert_eq!(key.as_str(), name);
        }
        parsed
    }

    const fn as_str(self) -> &'static str {
        match self {
            StatKey::AvgFee => "avgfee",
            StatKey::AvgFeeRate => "avgfeerate",
            StatKey::AvgTxSize => "avgtxsize",
            StatKey::BlockHash => "blockhash",
            StatKey::FeeRatePercentiles => "feerate_percentiles",
            StatKey::Height => "height",
            StatKey::Ins => "ins",
            StatKey::MaxFee => "maxfee",
            StatKey::MaxFeeRate => "maxfeerate",
            StatKey::MaxTxSize => "maxtxsize",
            StatKey::MedianFee => "medianfee",
            StatKey::MedianTime => "mediantime",
            StatKey::MedianTxSize => "mediantxsize",
            StatKey::MinFee => "minfee",
            StatKey::MinFeeRate => "minfeerate",
            StatKey::MinTxSize => "mintxsize",
            StatKey::Outs => "outs",
            StatKey::Subsidy => "subsidy",
            StatKey::SwTotalSize => "swtotal_size",
            StatKey::SwTotalWeight => "swtotal_weight",
            StatKey::SwTxs => "swtxs",
            StatKey::Time => "time",
            StatKey::TotalOut => "total_out",
            StatKey::TotalSize => "total_size",
            StatKey::TotalWeight => "total_weight",
            StatKey::TotalFee => "totalfee",
            StatKey::Txs => "txs",
            StatKey::UtxoIncrease => "utxo_increase",
            StatKey::UtxoSizeInc => "utxo_size_inc",
            StatKey::UtxoIncreaseActual => "utxo_increase_actual",
            StatKey::UtxoSizeIncActual => "utxo_size_inc_actual",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct HeaderStatSelection(std::num::NonZeroU32);

impl HeaderStatSelection {
    fn contains(self, key: HeaderStatKey) -> bool {
        let bits = self.0.get();
        assert_eq!(bits & !HEADER_ONLY_STATS_BITS, 0);
        (bits & key.stat_key().mask()) != 0
    }

    fn count(self) -> usize {
        let bits = self.0.get();
        assert_eq!(bits & !HEADER_ONLY_STATS_BITS, 0);
        let count = usize::try_from(self.0.count_ones().get()).expect("stat count fits in usize");
        assert!(count >= 1);
        assert!(count <= HeaderStatKey::ALL.len());
        count
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct BlockStatSelection(std::num::NonZeroU32);

impl BlockStatSelection {
    fn contains(self, key: NonUndoStatKey) -> bool {
        let bits = self.0.get();
        assert_eq!(bits & !NON_UNDO_STATS_BITS, 0);
        assert_ne!(bits & BLOCK_ONLY_STATS_BITS, 0);
        (bits & key.stat_key().mask()) != 0
    }

    fn count(self) -> usize {
        let bits = self.0.get();
        assert_eq!(bits & !NON_UNDO_STATS_BITS, 0);
        assert_ne!(bits & BLOCK_ONLY_STATS_BITS, 0);
        let count = usize::try_from(self.0.count_ones().get()).expect("stat count fits in usize");
        assert!(count >= 1);
        assert!(count <= NonUndoStatKey::ALL.len());
        count
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct UndoStatSelection(StatSelection);

impl UndoStatSelection {
    fn as_selection(self) -> StatSelection {
        let bits = self.0.0.get();
        assert_eq!(bits & !STAT_SELECTION_ALL_BITS, 0);
        assert_ne!(bits & UNDO_STATS_BITS, 0);
        self.0
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum BlockReadSelection {
    BlockOnly(BlockStatSelection),
    BlockAndUndo(UndoStatSelection),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum TieredSelection {
    HeaderOnly(HeaderStatSelection),
    Block(BlockReadSelection),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct StatSelection(std::num::NonZeroU32);

impl StatSelection {
    const ALL: StatSelection = StatSelection(
        std::num::NonZeroU32::new(STAT_SELECTION_ALL_BITS).expect("all-stats mask is non-zero"),
    );

    fn parse(value: Option<&crate::json::Value>) -> Result<StatSelection, super::RpcError> {
        let Some(value) = value.filter(|value| !value.is_null()) else {
            return Ok(StatSelection::ALL);
        };
        let crate::json::Value::Array(items) = value else {
            return Err(super::RpcError::new(
                super::RPC_TYPE_ERROR,
                "JSON value is not an array as expected",
            ));
        };
        if items.is_empty() {
            return Ok(StatSelection::ALL);
        }
        assert!(items.len() <= super::BODY_LENGTH_MAX);
        let mut bits = 0_u32;
        for item in items {
            let Some(name) = item.as_str() else {
                return Err(super::RpcError::new(
                    super::RPC_TYPE_ERROR,
                    "JSON value is not a string as expected",
                ));
            };
            let Some(key) = StatKey::parse(name) else {
                return Err(super::RpcError::new(
                    super::RPC_INVALID_PARAMETER,
                    format!("Invalid selected statistic {name}"),
                ));
            };
            bits |= key.mask();
        }
        assert_eq!(bits & !STAT_SELECTION_ALL_BITS, 0);
        let selection = StatSelection(
            std::num::NonZeroU32::new(bits)
                .expect("non-empty stats array selects at least one key"),
        );
        assert!(selection.count() <= items.len());
        Ok(selection)
    }

    fn contains(self, key: StatKey) -> bool {
        assert_eq!(self.0.get() & !STAT_SELECTION_ALL_BITS, 0);
        (self.0.get() & key.mask()) != 0
    }

    fn count(self) -> usize {
        assert_eq!(self.0.get() & !STAT_SELECTION_ALL_BITS, 0);
        let count = usize::try_from(self.0.count_ones().get()).expect("stat count fits in usize");
        assert!(count >= 1);
        assert!(count <= STAT_KEY_COUNT);
        count
    }

    fn into_tiered(self) -> TieredSelection {
        let bits = self.0.get();
        assert_eq!(bits & !STAT_SELECTION_ALL_BITS, 0);
        if (bits & UNDO_STATS_BITS) != 0 {
            TieredSelection::Block(BlockReadSelection::BlockAndUndo(UndoStatSelection(self)))
        } else if (bits & BLOCK_ONLY_STATS_BITS) != 0 {
            TieredSelection::Block(BlockReadSelection::BlockOnly(BlockStatSelection(self.0)))
        } else {
            assert_eq!(bits & !HEADER_ONLY_STATS_BITS, 0);
            TieredSelection::HeaderOnly(HeaderStatSelection(self.0))
        }
    }
}

#[derive(Debug)]
enum HashOrHeight {
    Hash(bitcoin_hashes::sha256d::Hash),
    Height(usize),
}

fn parse_hash_or_height(
    value: Option<&crate::json::Value>,
) -> Result<HashOrHeight, super::RpcError> {
    let value = value.ok_or_else(|| {
        super::RpcError::new(super::RPC_MISC_ERROR, "Missing parameter: hash_or_height")
    })?;
    if let Some(height) = value.as_i64() {
        let Ok(height) = usize::try_from(height) else {
            return Err(super::RpcError::new(
                super::RPC_INVALID_PARAMETER,
                "Block height out of range",
            ));
        };
        return Ok(HashOrHeight::Height(height));
    }
    if let Some(text) = value.as_str() {
        let hash = super::parse_hash_argument("hash_or_height", text)?;
        return Ok(HashOrHeight::Hash(hash));
    }
    Err(super::RpcError::new(
        super::RPC_TYPE_ERROR,
        "JSON value is not a string or integer as expected",
    ))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct MinMax {
    min: i64,
    max: i64,
}

impl MinMax {
    fn single(value: i64) -> MinMax {
        MinMax {
            min: value,
            max: value,
        }
    }

    fn observe(&mut self, value: i64) {
        assert!(self.min <= self.max);
        self.min = self.min.min(value);
        self.max = self.max.max(value);
        assert!(self.min <= self.max);
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct UtxoCountDeltas {
    outs: i64,
    utxo_increase: i64,
    utxo_increase_actual: i64,
}

impl UtxoCountDeltas {
    fn add_output(&mut self, is_spendable: bool) -> Result<(), &'static str> {
        assert!(self.outs >= 0);
        assert!(self.utxo_increase <= self.outs);
        assert!(self.utxo_increase_actual <= self.utxo_increase);
        let next_outs = self.outs.checked_add(1).ok_or("Output count overflow")?;
        let next_increase = self
            .utxo_increase
            .checked_add(1)
            .ok_or("UTXO increase overflow")?;
        let next_increase_actual = if is_spendable {
            self.utxo_increase_actual
                .checked_add(1)
                .ok_or("UTXO actual increase overflow")?
        } else {
            self.utxo_increase_actual
        };
        self.outs = next_outs;
        self.utxo_increase = next_increase;
        self.utxo_increase_actual = next_increase_actual;
        assert!(self.outs >= 1);
        assert!(self.utxo_increase <= self.outs);
        assert!(self.utxo_increase_actual <= self.utxo_increase);
        Ok(())
    }

    fn spend_output(&mut self) -> Result<(), &'static str> {
        assert!(self.outs >= 0);
        assert!(self.utxo_increase <= self.outs);
        assert!(self.utxo_increase_actual <= self.utxo_increase);
        let next_increase = self
            .utxo_increase
            .checked_sub(1)
            .ok_or("UTXO increase underflow")?;
        let next_increase_actual = self
            .utxo_increase_actual
            .checked_sub(1)
            .ok_or("UTXO actual increase underflow")?;
        self.utxo_increase = next_increase;
        self.utxo_increase_actual = next_increase_actual;
        assert!(self.utxo_increase <= self.outs);
        assert!(self.utxo_increase_actual <= self.utxo_increase);
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct UtxoDeltas {
    counts: UtxoCountDeltas,
    utxo_size_inc: i64,
    utxo_size_inc_actual: i64,
}

impl UtxoDeltas {
    fn add_output(&mut self, utxo_size: i64, is_spendable: bool) -> Result<(), &'static str> {
        assert!(utxo_size >= UTXO_SIZE_BYTES_MIN);
        assert!(self.utxo_size_inc_actual <= self.utxo_size_inc);
        let next_size = self
            .utxo_size_inc
            .checked_add(utxo_size)
            .ok_or("UTXO size delta overflow")?;
        let next_size_actual = if is_spendable {
            self.utxo_size_inc_actual
                .checked_add(utxo_size)
                .ok_or("UTXO actual size delta overflow")?
        } else {
            self.utxo_size_inc_actual
        };
        self.counts.add_output(is_spendable)?;
        self.utxo_size_inc = next_size;
        self.utxo_size_inc_actual = next_size_actual;
        assert!(self.utxo_size_inc_actual <= self.utxo_size_inc);
        Ok(())
    }

    fn spend_output(&mut self, utxo_size: i64) -> Result<(), &'static str> {
        assert!(utxo_size >= UTXO_SIZE_BYTES_MIN);
        assert!(self.utxo_size_inc_actual <= self.utxo_size_inc);
        let next_size = self
            .utxo_size_inc
            .checked_sub(utxo_size)
            .ok_or("UTXO size delta underflow")?;
        let next_size_actual = self
            .utxo_size_inc_actual
            .checked_sub(utxo_size)
            .ok_or("UTXO actual size delta underflow")?;
        self.counts.spend_output()?;
        self.utxo_size_inc = next_size;
        self.utxo_size_inc_actual = next_size_actual;
        assert!(self.utxo_size_inc_actual <= self.utxo_size_inc);
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct HeaderStats {
    blockhash: bitcoin_hashes::sha256d::Hash,
    height: u64,
    mediantime: u64,
    subsidy: i64,
    time: u64,
}

impl HeaderStats {
    fn field_value(&self, key: HeaderStatKey) -> crate::json::Value {
        use crate::json::Value;

        match key {
            HeaderStatKey::BlockHash => {
                Value::String(crate::chain::hash_display(self.blockhash).to_string())
            }
            HeaderStatKey::Height => Value::unsigned(self.height),
            HeaderStatKey::MedianTime => Value::unsigned(self.mediantime),
            HeaderStatKey::Subsidy => Value::integer(self.subsidy),
            HeaderStatKey::Time => Value::unsigned(self.time),
        }
    }

    fn to_json_value(&self, selection: HeaderStatSelection) -> crate::json::Value {
        let expected_fields = selection.count();
        let mut fields = Vec::with_capacity(expected_fields);
        for key in HeaderStatKey::ALL {
            if !selection.contains(key) {
                continue;
            }
            fields.push((String::from(key.stat_key().as_str()), self.field_value(key)));
        }
        assert_eq!(fields.len(), expected_fields);
        assert!(!fields.is_empty());
        crate::json::Value::Object(fields)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct BlockOnlyNonCoinbaseStats {
    avgtxsize: i64,
    ins: i64,
    maxtxsize: i64,
    mediantxsize: i64,
    mintxsize: i64,
    swtotal_size: i64,
    swtotal_weight: i64,
    swtxs: i64,
    total_out: i64,
    total_size: i64,
    total_weight: i64,
}

impl BlockOnlyNonCoinbaseStats {
    const ZERO: BlockOnlyNonCoinbaseStats = BlockOnlyNonCoinbaseStats {
        avgtxsize: 0,
        ins: 0,
        maxtxsize: 0,
        mediantxsize: 0,
        mintxsize: 0,
        swtotal_size: 0,
        swtotal_weight: 0,
        swtxs: 0,
        total_out: 0,
        total_size: 0,
        total_weight: 0,
    };
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct BlockOnlyStats {
    header: HeaderStats,
    outs: i64,
    txs: i64,
    utxo_increase: i64,
    utxo_increase_actual: i64,
    non_coinbase: BlockOnlyNonCoinbaseStats,
}

impl BlockOnlyStats {
    fn block_field_value(&self, key: BlockOnlyStatKey) -> crate::json::Value {
        use crate::json::Value;

        match key {
            BlockOnlyStatKey::AvgTxSize => Value::integer(self.non_coinbase.avgtxsize),
            BlockOnlyStatKey::Ins => Value::integer(self.non_coinbase.ins),
            BlockOnlyStatKey::MaxTxSize => Value::integer(self.non_coinbase.maxtxsize),
            BlockOnlyStatKey::MedianTxSize => Value::integer(self.non_coinbase.mediantxsize),
            BlockOnlyStatKey::MinTxSize => Value::integer(self.non_coinbase.mintxsize),
            BlockOnlyStatKey::Outs => Value::integer(self.outs),
            BlockOnlyStatKey::SwTotalSize => Value::integer(self.non_coinbase.swtotal_size),
            BlockOnlyStatKey::SwTotalWeight => Value::integer(self.non_coinbase.swtotal_weight),
            BlockOnlyStatKey::SwTxs => Value::integer(self.non_coinbase.swtxs),
            BlockOnlyStatKey::TotalOut => Value::integer(self.non_coinbase.total_out),
            BlockOnlyStatKey::TotalSize => Value::integer(self.non_coinbase.total_size),
            BlockOnlyStatKey::TotalWeight => Value::integer(self.non_coinbase.total_weight),
            BlockOnlyStatKey::Txs => Value::integer(self.txs),
            BlockOnlyStatKey::UtxoIncrease => Value::integer(self.utxo_increase),
            BlockOnlyStatKey::UtxoIncreaseActual => Value::integer(self.utxo_increase_actual),
        }
    }

    fn to_json_value(&self, selection: BlockStatSelection) -> crate::json::Value {
        let expected_fields = selection.count();
        let mut fields = Vec::with_capacity(expected_fields);
        for key in NonUndoStatKey::ALL {
            if !selection.contains(key) {
                continue;
            }
            let value = match key {
                NonUndoStatKey::Header(header_key) => self.header.field_value(header_key),
                NonUndoStatKey::BlockOnly(block_key) => self.block_field_value(block_key),
            };
            fields.push((String::from(key.stat_key().as_str()), value));
        }
        assert_eq!(fields.len(), expected_fields);
        assert!(!fields.is_empty());
        crate::json::Value::Object(fields)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct UndoNonCoinbaseStats {
    avgfee: i64,
    avgfeerate: i64,
    feerate_percentiles: [i64; PERCENTILE_COUNT],
    maxfee: i64,
    maxfeerate: i64,
    medianfee: i64,
    minfee: i64,
    minfeerate: i64,
    totalfee: i64,
}

impl UndoNonCoinbaseStats {
    const ZERO: UndoNonCoinbaseStats = UndoNonCoinbaseStats {
        avgfee: 0,
        avgfeerate: 0,
        feerate_percentiles: [0; PERCENTILE_COUNT],
        maxfee: 0,
        maxfeerate: 0,
        medianfee: 0,
        minfee: 0,
        minfeerate: 0,
        totalfee: 0,
    };
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct NonCoinbaseStats {
    block_only: BlockOnlyNonCoinbaseStats,
    undo: UndoNonCoinbaseStats,
}

impl NonCoinbaseStats {
    const ZERO: NonCoinbaseStats = NonCoinbaseStats {
        block_only: BlockOnlyNonCoinbaseStats::ZERO,
        undo: UndoNonCoinbaseStats::ZERO,
    };
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct BlockStats {
    block_only: BlockOnlyStats,
    utxo_size_inc: i64,
    utxo_size_inc_actual: i64,
    undo_non_coinbase: UndoNonCoinbaseStats,
}

impl BlockStats {
    fn to_json_value(&self, selection: StatSelection) -> crate::json::Value {
        use crate::json::Value;

        let expected_fields = selection.count();
        let mut fields = Vec::with_capacity(expected_fields);
        for key in StatKey::ALL {
            if !selection.contains(key) {
                continue;
            }
            let value = match key {
                StatKey::AvgFee => Value::integer(self.undo_non_coinbase.avgfee),
                StatKey::AvgFeeRate => Value::integer(self.undo_non_coinbase.avgfeerate),
                StatKey::AvgTxSize => self
                    .block_only
                    .block_field_value(BlockOnlyStatKey::AvgTxSize),
                StatKey::BlockHash => self.block_only.header.field_value(HeaderStatKey::BlockHash),
                StatKey::FeeRatePercentiles => Value::Array(
                    self.undo_non_coinbase
                        .feerate_percentiles
                        .into_iter()
                        .map(Value::integer)
                        .collect(),
                ),
                StatKey::Height => self.block_only.header.field_value(HeaderStatKey::Height),
                StatKey::Ins => self.block_only.block_field_value(BlockOnlyStatKey::Ins),
                StatKey::MaxFee => Value::integer(self.undo_non_coinbase.maxfee),
                StatKey::MaxFeeRate => Value::integer(self.undo_non_coinbase.maxfeerate),
                StatKey::MaxTxSize => self
                    .block_only
                    .block_field_value(BlockOnlyStatKey::MaxTxSize),
                StatKey::MedianFee => Value::integer(self.undo_non_coinbase.medianfee),
                StatKey::MedianTime => self
                    .block_only
                    .header
                    .field_value(HeaderStatKey::MedianTime),
                StatKey::MedianTxSize => self
                    .block_only
                    .block_field_value(BlockOnlyStatKey::MedianTxSize),
                StatKey::MinFee => Value::integer(self.undo_non_coinbase.minfee),
                StatKey::MinFeeRate => Value::integer(self.undo_non_coinbase.minfeerate),
                StatKey::MinTxSize => self
                    .block_only
                    .block_field_value(BlockOnlyStatKey::MinTxSize),
                StatKey::Outs => self.block_only.block_field_value(BlockOnlyStatKey::Outs),
                StatKey::Subsidy => self.block_only.header.field_value(HeaderStatKey::Subsidy),
                StatKey::SwTotalSize => self
                    .block_only
                    .block_field_value(BlockOnlyStatKey::SwTotalSize),
                StatKey::SwTotalWeight => self
                    .block_only
                    .block_field_value(BlockOnlyStatKey::SwTotalWeight),
                StatKey::SwTxs => self.block_only.block_field_value(BlockOnlyStatKey::SwTxs),
                StatKey::Time => self.block_only.header.field_value(HeaderStatKey::Time),
                StatKey::TotalOut => self
                    .block_only
                    .block_field_value(BlockOnlyStatKey::TotalOut),
                StatKey::TotalSize => self
                    .block_only
                    .block_field_value(BlockOnlyStatKey::TotalSize),
                StatKey::TotalWeight => self
                    .block_only
                    .block_field_value(BlockOnlyStatKey::TotalWeight),
                StatKey::TotalFee => Value::integer(self.undo_non_coinbase.totalfee),
                StatKey::Txs => self.block_only.block_field_value(BlockOnlyStatKey::Txs),
                StatKey::UtxoIncrease => self
                    .block_only
                    .block_field_value(BlockOnlyStatKey::UtxoIncrease),
                StatKey::UtxoSizeInc => Value::integer(self.utxo_size_inc),
                StatKey::UtxoIncreaseActual => self
                    .block_only
                    .block_field_value(BlockOnlyStatKey::UtxoIncreaseActual),
                StatKey::UtxoSizeIncActual => Value::integer(self.utxo_size_inc_actual),
            };
            fields.push((String::from(key.as_str()), value));
        }
        assert_eq!(fields.len(), expected_fields);
        assert!(!fields.is_empty());
        Value::Object(fields)
    }
}

#[derive(Clone, Copy, Debug)]
struct SpentOutput {
    value: crate::transaction::Amount,
    utxo_size: i64,
}

type SpentCoins = std::collections::BTreeMap<crate::transaction::OutPoint, SpentOutput>;

struct ScannedRawBlockTransactions<'a> {
    first: crate::transaction::Transaction,
    rest: Vec<crate::transaction::RawTransactionSpan<'a>>,
}

fn txout_utxo_size(script_len: usize) -> Result<i64, &'static str> {
    let serialized = TXOUT_VALUE_BYTES
        .checked_add(crate::serialize::compact_size_length(script_len))
        .and_then(|size| size.checked_add(script_len))
        .and_then(|size| size.checked_add(PER_UTXO_OVERHEAD))
        .ok_or("UTXO size overflow")?;
    let size = i64::try_from(serialized).map_err(|_| "UTXO size overflow")?;
    assert!(size >= UTXO_SIZE_BYTES_MIN);
    Ok(size)
}

fn block_subsidy_satoshis(network: crate::chainparams::Network, height: usize) -> i64 {
    let subsidy = match std::num::NonZeroUsize::new(height) {
        Some(height) => crate::utxo::block_subsidy(network, height).satoshis(),
        None => crate::utxo::BLOCK_SUBSIDY_INITIAL,
    };
    assert!(subsidy >= 0);
    assert!(subsidy <= crate::utxo::BLOCK_SUBSIDY_INITIAL);
    subsidy
}

fn sort_and_calculate_truncated_median(values: &mut [i64]) -> Result<i64, &'static str> {
    if values.is_empty() {
        return Ok(0);
    }
    values.sort_unstable();
    assert!(values.is_sorted());
    let mid = values.len() / 2;
    let median = if values.len().is_multiple_of(2) {
        let sum = i128::from(values[mid - 1])
            .checked_add(i128::from(values[mid]))
            .ok_or("Median sum overflow")?;
        i64::try_from(sum / 2).map_err(|_| "Median overflow")?
    } else {
        values[mid]
    };
    assert!(median >= values[0]);
    assert!(median <= values[values.len() - 1]);
    Ok(median)
}

fn calculate_percentiles_by_weight(
    scores: &mut [(i64, std::num::NonZeroU64)],
) -> Result<[i64; PERCENTILE_COUNT], &'static str> {
    let mut result = [0_i64; PERCENTILE_COUNT];
    if scores.is_empty() {
        return Ok(result);
    }
    assert!(scores.len() <= crate::block::BLOCK_TRANSACTIONS_COUNT_MAX);
    scores.sort_unstable();
    assert!(scores.is_sorted());

    let mut total_weight = 0_u128;
    for &(_, weight) in scores.iter() {
        total_weight = total_weight
            .checked_add(u128::from(weight.get()))
            .ok_or("Total weight overflow")?;
    }
    assert!(total_weight > 0);

    let mut next_percentile = 0_usize;
    let mut cumulative_weight = 0_u128;
    for &(feerate, weight) in scores.iter() {
        cumulative_weight = cumulative_weight
            .checked_add(u128::from(weight.get()))
            .ok_or("Cumulative weight overflow")?;
        while next_percentile < PERCENTILE_FRACTIONS.len() {
            let (num, den) = PERCENTILE_FRACTIONS[next_percentile];
            let lhs = cumulative_weight
                .checked_mul(den)
                .ok_or("Percentile weight overflow")?;
            let rhs = total_weight
                .checked_mul(num)
                .ok_or("Percentile threshold overflow")?;
            if lhs >= rhs {
                result[next_percentile] = feerate;
                next_percentile += 1;
            } else {
                break;
            }
        }
    }
    assert_eq!(cumulative_weight, total_weight);
    let last_feerate = scores.last().expect("non-empty scores").0;
    for slot in &mut result[next_percentile..] {
        *slot = last_feerate;
    }
    assert!(result.is_sorted());
    assert!(result[0] >= scores[0].0);
    assert!(result[PERCENTILE_COUNT - 1] <= last_feerate);
    Ok(result)
}

fn scan_block_transactions_without_undo<'a>(
    raw: &'a [u8],
    info: crate::chain::HeaderInfo,
) -> Result<ScannedRawBlockTransactions<'a>, &'static str> {
    let mut input = raw;
    let header = <crate::block::BlockHeader as crate::serialize::Decode>::decode(&mut input)
        .map_err(|_| "Block data could not be decoded")?;
    let count = crate::serialize::read_compact_size(&mut input)
        .map_err(|_| "Block data could not be decoded")?;
    if count == 0 {
        if !input.is_empty() {
            return Err("Block data could not be decoded");
        }
        if header.hash() != info.hash {
            return Err("Block data hash mismatch");
        }
        return Err("Block data has no transactions");
    }
    if count > crate::block::BLOCK_TRANSACTIONS_COUNT_MAX {
        return Err("Block data has too many transactions");
    }
    assert!(count > 0);
    assert!(count <= crate::block::BLOCK_TRANSACTIONS_COUNT_MAX);
    let capacity = count.min(
        input.len() / <crate::transaction::Transaction as crate::transaction::SizeMin>::SIZE_MIN,
    );
    let first_span =
        crate::transaction::scan_raw(&mut input).map_err(|_| "Block data could not be decoded")?;
    let mut rest = Vec::with_capacity(capacity.saturating_sub(1));
    for _ in 1..count {
        let span = crate::transaction::scan_raw(&mut input)
            .map_err(|_| "Block data could not be decoded")?;
        rest.push(span);
    }
    if !input.is_empty() {
        return Err("Block data could not be decoded");
    }
    assert_eq!(rest.len() + 1, count);
    if header.hash() != info.hash {
        return Err("Block data hash mismatch");
    }
    super::block_details::check_tx_count(info.status, count)?;

    let first = first_span.decode_transaction();
    if first.coinbase_input().is_none() {
        return Err("Block data has no coinbase input");
    }
    assert!(first.coinbase_input().is_some());
    Ok(ScannedRawBlockTransactions { first, rest })
}

fn collect_spent_coins(spent: crate::undo::UndoCoins) -> Result<SpentCoins, &'static str> {
    let expected = spent.len();
    let mut coins = SpentCoins::new();
    for (outpoint, coin) in spent {
        let utxo_size = txout_utxo_size(coin.script_pubkey().as_slice().len())?;
        if coins
            .insert(
                outpoint.outpoint(),
                SpentOutput {
                    value: coin.value(),
                    utxo_size,
                },
            )
            .is_some()
        {
            return Err("Undo data contains a duplicate spent output");
        }
    }
    assert_eq!(coins.len(), expected);
    Ok(coins)
}

fn record_intra_block_spent_output(
    outpoint: crate::transaction::OutPoint,
    output: SpentOutput,
    is_spendable: bool,
    intra_block_spent: &std::collections::HashSet<crate::transaction::OutPoint>,
    coins: &mut SpentCoins,
) -> Result<(), &'static str> {
    assert!(output.utxo_size >= UTXO_SIZE_BYTES_MIN);
    if !is_spendable || !intra_block_spent.contains(&outpoint) {
        return Ok(());
    }
    let std::collections::btree_map::Entry::Vacant(entry) = coins.entry(outpoint) else {
        return Err("Duplicate intra-block spent output");
    };
    entry.insert(output);
    Ok(())
}

fn visit_coinbase_outputs(
    first: &crate::transaction::Transaction,
    is_genesis: bool,
    mut on_output: impl FnMut(
        u32,
        &crate::transaction::TxOut,
        crate::transaction::Amount,
        bool,
    ) -> Result<(), &'static str>,
) -> Result<usize, &'static str> {
    assert!(first.coinbase_input().is_some());
    let outputs = first.outputs();
    for (vout, output) in (0_u32..).zip(outputs) {
        let value = crate::transaction::Amount::from_satoshis(output.value)
            .map_err(|_| "Transaction output amount is out of range")?;
        let is_spendable =
            !is_genesis && crate::transaction::is_spendable_script(&output.script_pubkey);
        on_output(vout, output, value, is_spendable)?;
    }
    Ok(outputs.len())
}

fn apply_coinbase_outputs(
    first: &crate::transaction::HashedTransaction,
    is_genesis: bool,
    intra_block_spent: &std::collections::HashSet<crate::transaction::OutPoint>,
    coins: &mut SpentCoins,
    deltas: &mut UtxoDeltas,
) -> Result<(), &'static str> {
    assert_eq!(deltas.counts.outs, 0);
    let txid = first.txid();
    let output_count = visit_coinbase_outputs(
        first.transaction(),
        is_genesis,
        |vout, output, value, is_spendable| {
            let utxo_size = txout_utxo_size(output.script_pubkey.len())?;
            deltas.add_output(utxo_size, is_spendable)?;
            record_intra_block_spent_output(
                crate::transaction::OutPoint { txid, vout },
                SpentOutput { value, utxo_size },
                is_spendable,
                intra_block_spent,
                coins,
            )
        },
    )?;
    assert_eq!(
        usize::try_from(deltas.counts.outs).expect("coinbase output count fits in usize"),
        output_count
    );
    Ok(())
}

fn apply_coinbase_outputs_without_undo(
    first: &crate::transaction::Transaction,
    is_genesis: bool,
    deltas: &mut UtxoCountDeltas,
) -> Result<(), &'static str> {
    assert_eq!(deltas.outs, 0);
    let output_count =
        visit_coinbase_outputs(first, is_genesis, |_vout, _output, _value, is_spendable| {
            deltas.add_output(is_spendable)
        })?;
    assert_eq!(
        usize::try_from(deltas.outs).expect("coinbase output count fits in usize"),
        output_count
    );
    Ok(())
}

const _: () = assert!(
    crate::transaction::BLOCK_WEIGHT_MAX * crate::transaction::WITNESS_SCALE_FACTOR
        <= u32::MAX as usize
);

struct TxMetrics {
    size_without_witness: usize,
    witness_bytes: usize,
    input_count: usize,
    output_satoshis: i64,
}

struct BlockOnlyAccumulator {
    expected_count: usize,
    ins: i64,
    total_out: i64,
    total_size: i64,
    total_weight: i64,
    swtxs: i64,
    swtotal_size: i64,
    swtotal_weight: i64,
    txsize_array: Vec<i64>,
}

impl BlockOnlyAccumulator {
    fn new(non_coinbase_count: usize) -> BlockOnlyAccumulator {
        assert!(non_coinbase_count > 0);
        assert!(non_coinbase_count < crate::block::BLOCK_TRANSACTIONS_COUNT_MAX);
        BlockOnlyAccumulator {
            expected_count: non_coinbase_count,
            ins: 0,
            total_out: 0,
            total_size: 0,
            total_weight: 0,
            swtxs: 0,
            swtotal_size: 0,
            swtotal_weight: 0,
            txsize_array: Vec::with_capacity(non_coinbase_count),
        }
    }

    fn observe_transaction(&mut self, tx: TxMetrics) -> Result<std::num::NonZeroU32, &'static str> {
        assert!(self.txsize_array.len() < self.expected_count);
        assert!(tx.output_satoshis >= 0);
        let tx_size = tx
            .size_without_witness
            .checked_add(tx.witness_bytes)
            .and_then(|size| i64::try_from(size).ok())
            .ok_or("Transaction size overflow")?;
        let weight = tx
            .size_without_witness
            .checked_mul(crate::transaction::WITNESS_SCALE_FACTOR)
            .and_then(|base| base.checked_add(tx.witness_bytes))
            .and_then(|weight| u32::try_from(weight).ok())
            .ok_or("Transaction weight overflow")?;
        let weight =
            std::num::NonZeroU32::new(weight).ok_or("Transaction weight is non-positive")?;
        let tx_weight = i64::from(weight.get());
        assert!(tx_weight >= tx_size);

        let input_count = i64::try_from(tx.input_count).map_err(|_| "Input count overflow")?;
        self.ins = self
            .ins
            .checked_add(input_count)
            .ok_or("Input count overflow")?;
        self.total_out = self
            .total_out
            .checked_add(tx.output_satoshis)
            .ok_or("Total output sum overflow")?;
        self.total_size = self
            .total_size
            .checked_add(tx_size)
            .ok_or("Total size overflow")?;
        self.total_weight = self
            .total_weight
            .checked_add(tx_weight)
            .ok_or("Total weight overflow")?;

        if tx.witness_bytes > 0 {
            self.swtxs = self
                .swtxs
                .checked_add(1)
                .ok_or("Segwit tx count overflow")?;
            self.swtotal_size = self
                .swtotal_size
                .checked_add(tx_size)
                .ok_or("Segwit total size overflow")?;
            self.swtotal_weight = self
                .swtotal_weight
                .checked_add(tx_weight)
                .ok_or("Segwit total weight overflow")?;
        }

        self.txsize_array.push(tx_size);
        Ok(weight)
    }

    fn finish(mut self) -> Result<BlockOnlyNonCoinbaseStats, &'static str> {
        assert_eq!(self.txsize_array.len(), self.expected_count);
        assert!(self.total_weight > 0);
        assert!(self.swtxs <= i64::try_from(self.expected_count).expect("count fits in i64"));
        assert!(self.swtotal_size <= self.total_size);
        assert!(self.swtotal_weight <= self.total_weight);

        let non_coinbase_i64 =
            i64::try_from(self.expected_count).map_err(|_| "Transaction count overflow")?;
        let avgtxsize = self
            .total_size
            .checked_div(non_coinbase_i64)
            .ok_or("Average tx size overflow")?;
        let mediantxsize = sort_and_calculate_truncated_median(&mut self.txsize_array)?;
        let mintxsize = self.txsize_array[0];
        let maxtxsize = self.txsize_array[self.expected_count - 1];

        assert!(mintxsize <= avgtxsize);
        assert!(avgtxsize <= maxtxsize);
        assert!(mintxsize <= mediantxsize);
        assert!(mediantxsize <= maxtxsize);

        Ok(BlockOnlyNonCoinbaseStats {
            avgtxsize,
            ins: self.ins,
            maxtxsize,
            mediantxsize,
            mintxsize,
            swtotal_size: self.swtotal_size,
            swtotal_weight: self.swtotal_weight,
            swtxs: self.swtxs,
            total_out: self.total_out,
            total_size: self.total_size,
            total_weight: self.total_weight,
        })
    }
}

fn compute_non_coinbase_stats(
    rest: Vec<crate::transaction::IdentifiedRawTransaction<'_>>,
    intra_block_spent: &std::collections::HashSet<crate::transaction::OutPoint>,
    coins: &mut SpentCoins,
    deltas: &mut UtxoDeltas,
) -> Result<NonCoinbaseStats, &'static str> {
    let witness_scale =
        i64::try_from(crate::transaction::WITNESS_SCALE_FACTOR).expect("witness scale fits in i64");
    let non_coinbase_count = rest.len();
    let mut block_only = BlockOnlyAccumulator::new(non_coinbase_count);
    let mut totalfee = 0_i64;
    let mut fee_range: Option<MinMax> = None;
    let mut feerate_range: Option<MinMax> = None;
    let mut fee_array = Vec::with_capacity(non_coinbase_count);
    let mut feerate_array = Vec::with_capacity(non_coinbase_count);

    for raw_tx in rest {
        let hashed = raw_tx.decode();
        assert_eq!(hashed.txid(), raw_tx.txid());
        assert_eq!(
            hashed.size_without_witness() + hashed.witness_bytes(),
            raw_tx.raw().len()
        );
        let tx = hashed.transaction();

        let mut tx_in_total = 0_i64;
        for tx_in in tx.inputs() {
            let spent_coin = coins
                .remove(&tx_in.previous_output)
                .ok_or("Undo data does not have a spent output")?;
            tx_in_total = tx_in_total
                .checked_add(spent_coin.value.satoshis())
                .ok_or("Input value sum overflow")?;
            deltas.spend_output(spent_coin.utxo_size)?;
        }

        let txid = hashed.txid();
        let mut tx_out_total = 0_i64;
        for (vout, output) in (0_u32..).zip(tx.outputs()) {
            let value = crate::transaction::Amount::from_satoshis(output.value)
                .map_err(|_| "Transaction output amount is out of range")?;
            tx_out_total = tx_out_total
                .checked_add(value.satoshis())
                .ok_or("Output value sum overflow")?;
            let utxo_size = txout_utxo_size(output.script_pubkey.len())?;
            let is_spendable = crate::transaction::is_spendable_script(&output.script_pubkey);
            deltas.add_output(utxo_size, is_spendable)?;
            record_intra_block_spent_output(
                crate::transaction::OutPoint { txid, vout },
                SpentOutput { value, utxo_size },
                is_spendable,
                intra_block_spent,
                coins,
            )?;
        }

        let tx_fee = tx_in_total
            .checked_sub(tx_out_total)
            .ok_or("Transaction fee underflow")?;
        if tx_fee < 0 {
            return Err("Transaction fee is negative");
        }
        let weight = block_only.observe_transaction(TxMetrics {
            size_without_witness: hashed.size_without_witness(),
            witness_bytes: hashed.witness_bytes(),
            input_count: tx.inputs().len(),
            output_satoshis: tx_out_total,
        })?;
        totalfee = totalfee
            .checked_add(tx_fee)
            .ok_or("Total fee sum overflow")?;

        let feerate = tx_fee
            .checked_mul(witness_scale)
            .and_then(|scaled| scaled.checked_div(i64::from(weight.get())))
            .ok_or("Transaction feerate overflow")?;

        match &mut fee_range {
            Some(range) => range.observe(tx_fee),
            None => fee_range = Some(MinMax::single(tx_fee)),
        }
        match &mut feerate_range {
            Some(range) => range.observe(feerate),
            None => feerate_range = Some(MinMax::single(feerate)),
        }

        fee_array.push(tx_fee);
        feerate_array.push((feerate, std::num::NonZeroU64::from(weight)));
    }

    assert_eq!(fee_array.len(), non_coinbase_count);
    assert_eq!(feerate_array.len(), non_coinbase_count);
    let block_only = block_only.finish()?;

    let non_coinbase_i64 =
        i64::try_from(non_coinbase_count).map_err(|_| "Transaction count overflow")?;
    let avgfee = totalfee
        .checked_div(non_coinbase_i64)
        .ok_or("Average fee overflow")?;
    let avgfeerate = totalfee
        .checked_mul(witness_scale)
        .and_then(|scaled| scaled.checked_div(block_only.total_weight))
        .ok_or("Average feerate overflow")?;
    let medianfee = sort_and_calculate_truncated_median(&mut fee_array)?;
    let feerate_percentiles = calculate_percentiles_by_weight(&mut feerate_array)?;

    let fee_range = fee_range.expect("non-empty rest populates fee range");
    let feerate_range = feerate_range.expect("non-empty rest populates feerate range");

    assert!(fee_range.min <= avgfee);
    assert!(avgfee <= fee_range.max);
    assert!(fee_range.min <= medianfee);
    assert!(medianfee <= fee_range.max);
    assert!(feerate_range.min <= avgfeerate);
    assert!(avgfeerate <= feerate_range.max);
    assert!(feerate_range.min <= feerate_percentiles[0]);
    assert!(feerate_percentiles[PERCENTILE_COUNT - 1] <= feerate_range.max);

    Ok(NonCoinbaseStats {
        block_only,
        undo: UndoNonCoinbaseStats {
            avgfee,
            avgfeerate,
            feerate_percentiles,
            maxfee: fee_range.max,
            maxfeerate: feerate_range.max,
            medianfee,
            minfee: fee_range.min,
            minfeerate: feerate_range.min,
            totalfee,
        },
    })
}

fn compute_non_coinbase_stats_without_undo(
    rest: Vec<crate::transaction::RawTransactionSpan<'_>>,
    deltas: &mut UtxoCountDeltas,
) -> Result<BlockOnlyNonCoinbaseStats, &'static str> {
    let mut block_only = BlockOnlyAccumulator::new(rest.len());

    for raw_tx in rest {
        let size_without_witness = raw_tx.size_without_witness();
        let witness_bytes = raw_tx.witness_bytes();
        assert_eq!(size_without_witness + witness_bytes, raw_tx.raw().len());
        let tx = raw_tx.decode_transaction();

        for _ in tx.inputs() {
            deltas.spend_output()?;
        }

        let mut tx_out_total = 0_i64;
        for output in tx.outputs() {
            let value = crate::transaction::Amount::from_satoshis(output.value)
                .map_err(|_| "Transaction output amount is out of range")?;
            tx_out_total = tx_out_total
                .checked_add(value.satoshis())
                .ok_or("Output value sum overflow")?;
            let is_spendable = crate::transaction::is_spendable_script(&output.script_pubkey);
            deltas.add_output(is_spendable)?;
        }

        block_only.observe_transaction(TxMetrics {
            size_without_witness,
            witness_bytes,
            input_count: tx.inputs().len(),
            output_satoshis: tx_out_total,
        })?;
    }

    block_only.finish()
}

fn compute_header_block_stats(
    info: crate::chain::HeaderInfo,
    network: crate::chainparams::Network,
) -> HeaderStats {
    assert_eq!(info.header.hash(), info.hash);
    assert!(matches!(
        info.status,
        crate::chain::HeaderStatus::Connected { .. }
    ));
    HeaderStats {
        blockhash: info.hash,
        height: super::usize_to_u64(info.height),
        mediantime: u64::from(info.median_time),
        subsidy: block_subsidy_satoshis(network, info.height),
        time: u64::from(info.header.time),
    }
}

fn compute_block_stats_without_undo(
    raw: &[u8],
    info: crate::chain::HeaderInfo,
    network: crate::chainparams::Network,
) -> Result<BlockOnlyStats, &'static str> {
    let header = compute_header_block_stats(info, network);
    let scanned = scan_block_transactions_without_undo(raw, info)?;
    let count = scanned.rest.len() + 1;
    assert!(count <= crate::block::BLOCK_TRANSACTIONS_COUNT_MAX);
    let txs = i64::try_from(count).map_err(|_| "Transaction count overflow")?;

    let mut deltas = UtxoCountDeltas::default();
    let is_genesis = info.height == 0;
    apply_coinbase_outputs_without_undo(&scanned.first, is_genesis, &mut deltas)?;

    let non_coinbase = if scanned.rest.is_empty() {
        BlockOnlyNonCoinbaseStats::ZERO
    } else {
        compute_non_coinbase_stats_without_undo(scanned.rest, &mut deltas)?
    };

    assert!(txs >= 1);
    assert!(deltas.outs >= 0);
    assert!(deltas.utxo_increase <= deltas.outs);
    assert!(deltas.utxo_increase_actual <= deltas.utxo_increase);

    Ok(BlockOnlyStats {
        header,
        outs: deltas.outs,
        txs,
        utxo_increase: deltas.utxo_increase,
        utxo_increase_actual: deltas.utxo_increase_actual,
        non_coinbase,
    })
}

fn compute_block_stats(
    raw: &[u8],
    spent: crate::undo::UndoCoins,
    info: crate::chain::HeaderInfo,
    network: crate::chainparams::Network,
) -> Result<BlockStats, &'static str> {
    let header = compute_header_block_stats(info, network);
    let scanned = super::block_details::scan_raw_block(raw, info)?;
    let count = scanned.transactions_count();
    let txs = i64::try_from(count.get()).map_err(|_| "Transaction count overflow")?;

    let mut coins = collect_spent_coins(spent)?;
    let mut deltas = UtxoDeltas::default();
    let is_genesis = info.height == 0;
    apply_coinbase_outputs(
        scanned.first(),
        is_genesis,
        scanned.intra_block_spent(),
        &mut coins,
        &mut deltas,
    )?;

    let (rest, intra_block_spent) = scanned.into_rest_and_intra_block_spent();
    let non_coinbase = if rest.is_empty() {
        NonCoinbaseStats::ZERO
    } else {
        compute_non_coinbase_stats(rest, &intra_block_spent, &mut coins, &mut deltas)?
    };

    if !coins.is_empty() {
        return Err("Undo data has unspent outputs");
    }
    assert!(txs >= 1);
    assert!(deltas.counts.utxo_increase_actual <= deltas.counts.utxo_increase);
    assert!(deltas.utxo_size_inc_actual <= deltas.utxo_size_inc);

    Ok(BlockStats {
        block_only: BlockOnlyStats {
            header,
            outs: deltas.counts.outs,
            txs,
            utxo_increase: deltas.counts.utxo_increase,
            utxo_increase_actual: deltas.counts.utxo_increase_actual,
            non_coinbase: non_coinbase.block_only,
        },
        utxo_size_inc: deltas.utxo_size_inc,
        utxo_size_inc_actual: deltas.utxo_size_inc_actual,
        undo_non_coinbase: non_coinbase.undo,
    })
}

fn execute_get_block_stats(
    plan: &crate::chain::BlockReadPlan,
    network: crate::chainparams::Network,
    selection: BlockReadSelection,
    target: super::ReplyTarget,
) -> Result<super::DispatchReply, super::DispatchError> {
    let value = execute_get_block_stats_value(
        plan,
        network,
        selection,
        super::block_details::UNDO_LENGTH_MAX,
    )?;
    super::encode_reply(&value, target)
}

fn execute_get_block_stats_value(
    plan: &crate::chain::BlockReadPlan,
    network: crate::chainparams::Network,
    selection: BlockReadSelection,
    undo_len_max: u32,
) -> Result<crate::json::Value, super::RpcError> {
    let info = plan.info();
    assert_eq!(info.header.hash(), info.hash);
    match selection {
        BlockReadSelection::BlockOnly(selection) => {
            let raw = plan.read_raw().map_err(super::read_stored_block_error)?;
            let stats = compute_block_stats_without_undo(&raw, info, network)
                .map_err(|message| super::RpcError::new(super::RPC_INTERNAL_ERROR, message))?;
            assert_eq!(stats.header.blockhash, info.hash);
            Ok(stats.to_json_value(selection))
        }
        BlockReadSelection::BlockAndUndo(selection) => {
            let Some((raw, spent)) = plan
                .read_raw_and_spent(undo_len_max)
                .map_err(super::read_stored_block_error)?
            else {
                return Err(super::RpcError::new(
                    super::RPC_MISC_ERROR,
                    "The outputs that the block spends exceed the 4 MiB undo limit for getblockstats; retry with stats limited to non-undo fields",
                ));
            };
            let stats = compute_block_stats(&raw, spent, info, network)
                .map_err(|message| super::RpcError::new(super::RPC_INTERNAL_ERROR, message))?;
            assert_eq!(stats.block_only.header.blockhash, info.hash);
            Ok(stats.to_json_value(selection.as_selection()))
        }
    }
}

impl super::Server {
    async fn get_header_block_stats(
        &self,
        hash_or_height: HashOrHeight,
        network: crate::chainparams::Network,
        selection: HeaderStatSelection,
        target: super::ReplyTarget,
    ) -> Result<super::DispatchReply, super::DispatchError> {
        let info = match hash_or_height {
            HashOrHeight::Hash(hash) => {
                let info = self
                    .chain
                    .header_info(hash)
                    .await
                    .map_err(|_| {
                        super::RpcError::new(super::RPC_INTERNAL_ERROR, "Chain service unavailable")
                    })?
                    .ok_or_else(|| {
                        super::RpcError::new(super::RPC_INVALID_ADDRESS_OR_KEY, "Block not found")
                    })?;
                assert_eq!(info.hash, hash);
                match info.status {
                    crate::chain::HeaderStatus::Connected { .. } => info,
                    crate::chain::HeaderStatus::Unconnected => {
                        return Err(super::RpcError::new(
                            super::RPC_MISC_ERROR,
                            "Block not available (not stored)",
                        )
                        .into());
                    }
                }
            }
            HashOrHeight::Height(height) => {
                let info = self
                    .chain
                    .connected_header_info_by_height(height)
                    .await
                    .map_err(|_| {
                        super::RpcError::new(super::RPC_INTERNAL_ERROR, "Chain service unavailable")
                    })?
                    .ok_or_else(|| {
                        super::RpcError::new(
                            super::RPC_INVALID_PARAMETER,
                            "Block height out of range",
                        )
                    })?;
                assert_eq!(info.height, height);
                assert!(matches!(
                    info.status,
                    crate::chain::HeaderStatus::Connected { .. }
                ));
                info
            }
        };
        let stats = compute_header_block_stats(info, network);
        assert_eq!(stats.blockhash, info.hash);
        let value = stats.to_json_value(selection);
        super::encode_reply(&value, target)
    }

    pub(super) async fn get_block_stats(
        &self,
        params: super::Params,
        target: super::ReplyTarget,
    ) -> Result<super::DispatchReply, super::DispatchError> {
        let [hash_or_height_value, stats_value] =
            super::take_params(params, &GET_BLOCK_STATS_ARGS)?;
        let hash_or_height = parse_hash_or_height(hash_or_height_value.as_ref())?;
        let selection = StatSelection::parse(stats_value.as_ref())?;
        let network = self.chain.network();
        match selection.into_tiered() {
            TieredSelection::HeaderOnly(selection) => {
                self.get_header_block_stats(hash_or_height, network, selection, target)
                    .await
            }
            TieredSelection::Block(selection) => match hash_or_height {
                HashOrHeight::Hash(hash) => {
                    self.with_block(hash, move |plan| {
                        execute_get_block_stats(&plan, network, selection, target)
                    })
                    .await
                }
                HashOrHeight::Height(height) => {
                    self.with_block_by_height(height, move |plan| {
                        execute_get_block_stats(&plan, network, selection, target)
                    })
                    .await
                }
            },
        }
    }
}

#[cfg(test)]
mod tests {
    fn outpoint(txid: bitcoin_hashes::sha256d::Hash, vout: u32) -> crate::transaction::OutPoint {
        crate::transaction::OutPoint { txid, vout }
    }

    fn tx_in(previous_output: crate::transaction::OutPoint) -> crate::transaction::TxIn {
        crate::transaction::TxIn {
            previous_output,
            script_sig: vec![0x51],
            sequence: u32::MAX,
            witness: crate::transaction::Witness::default(),
        }
    }

    fn segwit_tx_in(
        previous_output: crate::transaction::OutPoint,
        witness_items: &[&[u8]],
    ) -> crate::transaction::TxIn {
        let mut raw = Vec::new();
        crate::serialize::write_compact_size(&mut raw, witness_items.len());
        for item in witness_items {
            crate::serialize::write_string(&mut raw, item);
        }
        let mut cursor = raw.as_slice();
        let witness =
            <crate::transaction::Witness as crate::serialize::Decode>::decode(&mut cursor).unwrap();
        assert!(cursor.is_empty());
        crate::transaction::TxIn {
            previous_output,
            script_sig: Vec::new(),
            sequence: u32::MAX,
            witness,
        }
    }

    fn tx_out(value: i64, script_pubkey: Vec<u8>) -> crate::transaction::TxOut {
        crate::transaction::TxOut {
            value,
            script_pubkey,
        }
    }

    fn p2pkh_script() -> Vec<u8> {
        let mut script = vec![0x76, 0xa9, 0x14];
        script.extend_from_slice(&[0x11; 20]);
        script.extend_from_slice(&[0x88, 0xac]);
        script
    }

    fn p2wpkh_script() -> Vec<u8> {
        let mut script = vec![0x00, 0x14];
        script.extend_from_slice(&[0x22; 20]);
        script
    }

    fn op_return_script(payload: &[u8]) -> Vec<u8> {
        let mut script = vec![crate::script::OP_RETURN];
        script.extend_from_slice(payload);
        script
    }

    fn coinbase_tx(outputs: Vec<crate::transaction::TxOut>) -> crate::transaction::Transaction {
        crate::transaction::Transaction::new(
            2,
            vec![tx_in(outpoint(
                bitcoin_hashes::sha256d::Hash::from_byte_array([0; 32]),
                u32::MAX,
            ))],
            outputs,
            0,
        )
        .unwrap()
    }

    fn forest_coin(value: i64, script_pubkey: Vec<u8>) -> crate::utxo_forest::ForestCoin {
        crate::utxo_forest::ForestCoin::new(
            crate::transaction::Amount::from_satoshis(value).unwrap(),
            crate::transaction::SpendableScript::new(script_pubkey).unwrap(),
            std::num::NonZeroU32::new(1).unwrap(),
            false,
            crate::utxo_forest::OutNum::new(0).unwrap(),
        )
    }

    fn build_raw_block(
        header: crate::block::BlockHeader,
        txs: &[crate::transaction::Transaction],
    ) -> Vec<u8> {
        let mut raw = header.to_bytes().to_vec();
        crate::serialize::write_compact_size(&mut raw, txs.len());
        for tx in txs {
            crate::serialize::Encode::encode(tx, &mut raw);
        }
        raw
    }

    fn header_info(
        header: crate::block::BlockHeader,
        height: usize,
        median_time: u32,
        tx_count: usize,
    ) -> crate::chain::HeaderInfo {
        crate::chain::HeaderInfo {
            header,
            hash: header.hash(),
            status: crate::chain::HeaderStatus::Connected {
                confirmations: std::num::NonZeroU64::MIN,
                tx_count: Some(
                    std::num::NonZeroU32::new(u32::try_from(tx_count).unwrap()).unwrap(),
                ),
                next_hash: None,
            },
            height,
            median_time,
            target: [0xff; 32],
            chain_work: crate::pow::Work::ZERO,
            prev_hash: None,
        }
    }

    #[test]
    fn genesis_block_matches_bitcoind_reference() {
        let network = crate::chainparams::Network::Mainnet;
        let raw = network.genesis_block_bytes();
        let header = network.genesis();
        let info = header_info(header, 0, header.time, 1);

        let stats = super::compute_block_stats(&raw, Vec::new(), info, network).unwrap();

        assert_eq!(stats.undo_non_coinbase.avgfee, 0);
        assert_eq!(stats.undo_non_coinbase.avgfeerate, 0);
        assert_eq!(stats.block_only.non_coinbase.avgtxsize, 0);
        assert_eq!(
            crate::chain::hash_display(stats.block_only.header.blockhash).to_string(),
            "000000000019d6689c085ae165831e934ff763ae46a2a6c172b3f1b60a8ce26f"
        );
        assert_eq!(stats.undo_non_coinbase.feerate_percentiles, [0, 0, 0, 0, 0]);
        assert_eq!(stats.block_only.header.height, 0);
        assert_eq!(stats.block_only.non_coinbase.ins, 0);
        assert_eq!(stats.undo_non_coinbase.maxfee, 0);
        assert_eq!(stats.undo_non_coinbase.maxfeerate, 0);
        assert_eq!(stats.block_only.non_coinbase.maxtxsize, 0);
        assert_eq!(stats.undo_non_coinbase.medianfee, 0);
        assert_eq!(stats.block_only.header.mediantime, 1_231_006_505);
        assert_eq!(stats.block_only.non_coinbase.mediantxsize, 0);
        assert_eq!(stats.undo_non_coinbase.minfee, 0);
        assert_eq!(stats.undo_non_coinbase.minfeerate, 0);
        assert_eq!(stats.block_only.non_coinbase.mintxsize, 0);
        assert_eq!(stats.block_only.outs, 1);
        assert_eq!(stats.block_only.header.subsidy, 5_000_000_000);
        assert_eq!(stats.block_only.non_coinbase.swtotal_size, 0);
        assert_eq!(stats.block_only.non_coinbase.swtotal_weight, 0);
        assert_eq!(stats.block_only.non_coinbase.swtxs, 0);
        assert_eq!(stats.block_only.header.time, 1_231_006_505);
        assert_eq!(stats.block_only.non_coinbase.total_out, 0);
        assert_eq!(stats.block_only.non_coinbase.total_size, 0);
        assert_eq!(stats.block_only.non_coinbase.total_weight, 0);
        assert_eq!(stats.undo_non_coinbase.totalfee, 0);
        assert_eq!(stats.block_only.txs, 1);
        assert_eq!(stats.block_only.utxo_increase, 1);
        assert_eq!(stats.utxo_size_inc, 117);
        assert_eq!(stats.block_only.utxo_increase_actual, 0);
        assert_eq!(stats.utxo_size_inc_actual, 0);
    }

    #[test]
    fn coinbase_only_block_excludes_op_return_from_actual_utxo_deltas_and_applies_halving() {
        let network = crate::chainparams::Network::Regtest;
        let spendable = p2wpkh_script();
        let unspendable = op_return_script(&[0xaa, 0xbb, 0xcc, 0xdd]);
        let coinbase = coinbase_tx(vec![
            tx_out(2_500_000_000, spendable.clone()),
            tx_out(0, unspendable.clone()),
        ]);
        let header = network.genesis();
        let raw = build_raw_block(header, std::slice::from_ref(&coinbase));
        let info = header_info(header, 150, header.time + 60, 1);

        let stats = super::compute_block_stats(&raw, Vec::new(), info, network).unwrap();

        let spendable_size = super::txout_utxo_size(spendable.len()).unwrap();
        let unspendable_size = super::txout_utxo_size(unspendable.len()).unwrap();
        assert_eq!(stats.block_only.header.height, 150);
        assert_eq!(stats.block_only.header.subsidy, 2_500_000_000);
        assert_eq!(stats.block_only.txs, 1);
        assert_eq!(stats.block_only.non_coinbase.ins, 0);
        assert_eq!(stats.block_only.outs, 2);
        assert_eq!(stats.block_only.non_coinbase.total_out, 0);
        assert_eq!(stats.undo_non_coinbase.totalfee, 0);
        assert_eq!(stats.block_only.utxo_increase, 2);
        assert_eq!(stats.utxo_size_inc, spendable_size + unspendable_size);
        assert_eq!(stats.block_only.utxo_increase_actual, 1);
        assert_eq!(stats.utxo_size_inc_actual, spendable_size);
        assert_eq!(stats.undo_non_coinbase.feerate_percentiles, [0, 0, 0, 0, 0]);
    }

    #[test]
    fn multi_tx_segwit_intra_block_spend_and_op_return_stats() {
        let network = crate::chainparams::Network::Regtest;
        let p2pkh = p2pkh_script();
        let p2wpkh = p2wpkh_script();
        let op_ret = op_return_script(b"hello-elo");

        let coinbase = coinbase_tx(vec![tx_out(5_000_003_500, p2wpkh.clone())]);

        let prev_a = outpoint(bitcoin_hashes::sha256d::Hash::hash(b"prev-a"), 0);
        let prev_b = outpoint(bitcoin_hashes::sha256d::Hash::hash(b"prev-b"), 1);

        let tx1 = crate::transaction::Transaction::new(
            2,
            vec![tx_in(prev_a)],
            vec![
                tx_out(6_000, p2pkh.clone()),
                tx_out(3_000, p2wpkh.clone()),
                tx_out(0, op_ret.clone()),
            ],
            0,
        )
        .unwrap();

        let tx2 = crate::transaction::Transaction::new(
            2,
            vec![
                segwit_tx_in(outpoint(tx1.txid(), 1), &[&[0x30; 72], &[0x02; 33]]),
                segwit_tx_in(prev_b, &[&[0x30; 71], &[0x03; 33]]),
            ],
            vec![tx_out(5_500, p2wpkh.clone())],
            0,
        )
        .unwrap();

        let header = network.genesis();
        let raw = build_raw_block(header, &[coinbase.clone(), tx1.clone(), tx2.clone()]);
        let info = header_info(header, 1, header.time, 3);

        let spent = vec![
            (
                crate::transaction::NonNullOutPoint::new(prev_a).unwrap(),
                forest_coin(10_000, p2pkh.clone()),
            ),
            (
                crate::transaction::NonNullOutPoint::new(prev_b).unwrap(),
                forest_coin(5_000, p2wpkh.clone()),
            ),
        ];

        let stats = super::compute_block_stats(&raw, spent, info, network).unwrap();

        let tx1_size = i64::try_from(tx1.size_with_witness()).unwrap();
        let tx2_size = i64::try_from(tx2.size_with_witness()).unwrap();
        let tx1_weight = i64::try_from(tx1.weight()).unwrap();
        let tx2_weight = i64::try_from(tx2.weight()).unwrap();
        let tx1_fee = 1_000_i64;
        let tx2_fee = 2_500_i64;
        let tx1_feerate = tx1_fee * 4 / tx1_weight;
        let tx2_feerate = tx2_fee * 4 / tx2_weight;

        assert_eq!(stats.block_only.txs, 3);
        assert_eq!(stats.block_only.non_coinbase.ins, 3);
        assert_eq!(stats.block_only.outs, 5);
        assert_eq!(stats.block_only.header.subsidy, 5_000_000_000);
        assert_eq!(stats.block_only.non_coinbase.total_out, 14_500);
        assert_eq!(stats.undo_non_coinbase.totalfee, 3_500);
        assert_eq!(stats.undo_non_coinbase.avgfee, 1_750);
        assert_eq!(stats.undo_non_coinbase.minfee, 1_000);
        assert_eq!(stats.undo_non_coinbase.maxfee, 2_500);
        assert_eq!(stats.undo_non_coinbase.medianfee, 1_750);
        assert_eq!(
            stats.block_only.non_coinbase.total_size,
            tx1_size + tx2_size
        );
        assert_eq!(
            stats.block_only.non_coinbase.total_weight,
            tx1_weight + tx2_weight
        );
        assert_eq!(
            stats.block_only.non_coinbase.avgtxsize,
            (tx1_size + tx2_size) / 2
        );
        assert_eq!(
            stats.block_only.non_coinbase.mintxsize,
            tx1_size.min(tx2_size)
        );
        assert_eq!(
            stats.block_only.non_coinbase.maxtxsize,
            tx1_size.max(tx2_size)
        );
        assert_eq!(
            stats.block_only.non_coinbase.mediantxsize,
            (tx1_size + tx2_size) / 2
        );
        assert_eq!(stats.block_only.non_coinbase.swtxs, 1);
        assert_eq!(stats.block_only.non_coinbase.swtotal_size, tx2_size);
        assert_eq!(stats.block_only.non_coinbase.swtotal_weight, tx2_weight);
        assert_eq!(
            stats.undo_non_coinbase.avgfeerate,
            3_500 * 4 / (tx1_weight + tx2_weight)
        );
        assert_eq!(
            stats.undo_non_coinbase.minfeerate,
            tx1_feerate.min(tx2_feerate)
        );
        assert_eq!(
            stats.undo_non_coinbase.maxfeerate,
            tx1_feerate.max(tx2_feerate)
        );
        assert_eq!(
            stats.undo_non_coinbase.feerate_percentiles,
            [
                tx1_feerate,
                tx1_feerate,
                tx2_feerate,
                tx2_feerate,
                tx2_feerate
            ]
        );

        let p2pkh_utxo = super::txout_utxo_size(p2pkh.len()).unwrap();
        let p2wpkh_utxo = super::txout_utxo_size(p2wpkh.len()).unwrap();
        let op_ret_utxo = super::txout_utxo_size(op_ret.len()).unwrap();
        assert_eq!(stats.block_only.utxo_increase, 2);
        assert_eq!(
            stats.utxo_size_inc,
            p2wpkh_utxo + p2pkh_utxo + p2wpkh_utxo + op_ret_utxo + p2wpkh_utxo
                - p2pkh_utxo
                - p2wpkh_utxo
                - p2wpkh_utxo
        );
        assert_eq!(stats.block_only.utxo_increase_actual, 1);
        assert_eq!(
            stats.utxo_size_inc_actual,
            p2wpkh_utxo + p2pkh_utxo + p2wpkh_utxo + p2wpkh_utxo
                - p2pkh_utxo
                - p2wpkh_utxo
                - p2wpkh_utxo
        );
    }

    #[test]
    fn feerate_percentiles_and_truncated_median_match_bitcoind() {
        let nz = |value: u64| std::num::NonZeroU64::new(value).unwrap();
        let mut scores = vec![(100, nz(100)), (10, nz(400)), (50, nz(300)), (20, nz(200))];
        let percentiles = super::calculate_percentiles_by_weight(&mut scores).unwrap();
        assert_eq!(percentiles, [10, 10, 20, 50, 50]);

        let mut single = vec![(42, nz(333))];
        let single_percentiles = super::calculate_percentiles_by_weight(&mut single).unwrap();
        assert_eq!(single_percentiles, [42, 42, 42, 42, 42]);

        let mut uneven = vec![(5, nz(1)), (15, nz(2))];
        let uneven_percentiles = super::calculate_percentiles_by_weight(&mut uneven).unwrap();
        assert_eq!(uneven_percentiles, [5, 5, 15, 15, 15]);

        let mut empty_scores = Vec::new();
        assert_eq!(
            super::calculate_percentiles_by_weight(&mut empty_scores).unwrap(),
            [0, 0, 0, 0, 0]
        );

        let mut even_vals = vec![10, 1, 2, 100];
        assert_eq!(
            super::sort_and_calculate_truncated_median(&mut even_vals).unwrap(),
            6
        );

        let mut odd_vals = vec![100, 1, 7];
        assert_eq!(
            super::sort_and_calculate_truncated_median(&mut odd_vals).unwrap(),
            7
        );

        let mut empty_vals = Vec::new();
        assert_eq!(
            super::sort_and_calculate_truncated_median(&mut empty_vals).unwrap(),
            0
        );
    }

    #[test]
    fn stat_selection_filtering_and_validation() {
        for key in super::StatKey::ALL {
            assert_eq!(super::StatKey::parse(key.as_str()), Some(key));
        }

        let all = super::StatSelection::parse(None).unwrap();
        assert_eq!(all, super::StatSelection::ALL);
        assert_eq!(all.count(), super::STAT_KEY_COUNT);

        let null_sel = super::StatSelection::parse(Some(&crate::json::Value::Null)).unwrap();
        assert_eq!(null_sel, super::StatSelection::ALL);

        let empty_sel =
            super::StatSelection::parse(Some(&crate::json::Value::Array(Vec::new()))).unwrap();
        assert_eq!(empty_sel, super::StatSelection::ALL);

        let subset = super::StatSelection::parse(Some(&crate::json::Value::Array(vec![
            crate::json::Value::String(String::from("totalfee")),
            crate::json::Value::String(String::from("avgfeerate")),
            crate::json::Value::String(String::from("totalfee")),
        ])))
        .unwrap();
        assert_eq!(subset.count(), 2);
        assert!(subset.contains(super::StatKey::TotalFee));
        assert!(subset.contains(super::StatKey::AvgFeeRate));
        assert!(!subset.contains(super::StatKey::Height));

        let unknown = super::StatSelection::parse(Some(&crate::json::Value::Array(vec![
            crate::json::Value::String(String::from("not_a_stat")),
        ])))
        .unwrap_err();
        assert_eq!(unknown.code, super::super::RPC_INVALID_PARAMETER);

        let bad_type =
            super::StatSelection::parse(Some(&crate::json::Value::integer(1))).unwrap_err();
        assert_eq!(bad_type.code, super::super::RPC_TYPE_ERROR);

        let bad_item = super::StatSelection::parse(Some(&crate::json::Value::Array(vec![
            crate::json::Value::integer(1),
        ])))
        .unwrap_err();
        assert_eq!(bad_item.code, super::super::RPC_TYPE_ERROR);
    }

    #[test]
    fn duplicate_intra_block_spend_preserves_the_original_coin() {
        let point = outpoint(bitcoin_hashes::sha256d::Hash::hash(b"duplicate"), 0);
        let spent = std::collections::HashSet::from([point]);
        let output = super::SpentOutput {
            value: crate::transaction::Amount::from_satoshis(1_000).unwrap(),
            utxo_size: super::txout_utxo_size(0).unwrap(),
        };
        let mut coins = super::SpentCoins::new();
        super::record_intra_block_spent_output(point, output, true, &spent, &mut coins).unwrap();
        let duplicate = super::SpentOutput {
            value: crate::transaction::Amount::from_satoshis(2_000).unwrap(),
            ..output
        };
        assert_eq!(
            super::record_intra_block_spent_output(point, duplicate, true, &spent, &mut coins),
            Err("Duplicate intra-block spent output")
        );
        assert_eq!(coins.len(), 1);
        assert_eq!(coins[&point].value, output.value);
    }

    #[test]
    fn compute_block_stats_rejects_corrupt_undo_amounts_and_unspendable_spends() {
        let network = crate::chainparams::Network::Regtest;
        let p2pkh = p2pkh_script();
        let coinbase = coinbase_tx(vec![tx_out(5_000_000_000, p2pkh.clone())]);
        let prev = outpoint(bitcoin_hashes::sha256d::Hash::hash(b"prev"), 0);
        let extra = outpoint(bitcoin_hashes::sha256d::Hash::hash(b"extra"), 0);
        let tx = crate::transaction::Transaction::new(
            2,
            vec![tx_in(prev)],
            vec![tx_out(2_000, p2pkh.clone())],
            0,
        )
        .unwrap();
        let header = network.genesis();
        let raw = build_raw_block(header, &[coinbase.clone(), tx]);
        let info = header_info(header, 1, header.time, 2);

        let mut too_many_raw = header.to_bytes().to_vec();
        crate::serialize::write_compact_size(
            &mut too_many_raw,
            crate::block::BLOCK_TRANSACTIONS_COUNT_MAX + 1,
        );
        assert_eq!(
            super::compute_block_stats(&too_many_raw, Vec::new(), info, network),
            Err("Block data has too many transactions")
        );

        assert_eq!(
            super::compute_block_stats(&raw, Vec::new(), info, network),
            Err("Undo data does not have a spent output")
        );

        let underfunded = vec![(
            crate::transaction::NonNullOutPoint::new(prev).unwrap(),
            forest_coin(1_000, p2pkh.clone()),
        )];
        assert_eq!(
            super::compute_block_stats(&raw, underfunded, info, network),
            Err("Transaction fee is negative")
        );

        let duplicate_undo = vec![
            (
                crate::transaction::NonNullOutPoint::new(prev).unwrap(),
                forest_coin(3_000, p2pkh.clone()),
            ),
            (
                crate::transaction::NonNullOutPoint::new(prev).unwrap(),
                forest_coin(3_000, p2pkh.clone()),
            ),
        ];
        assert_eq!(
            super::compute_block_stats(&raw, duplicate_undo, info, network),
            Err("Undo data contains a duplicate spent output")
        );

        let leftover_undo = vec![
            (
                crate::transaction::NonNullOutPoint::new(prev).unwrap(),
                forest_coin(3_000, p2pkh.clone()),
            ),
            (
                crate::transaction::NonNullOutPoint::new(extra).unwrap(),
                forest_coin(1_000, p2pkh.clone()),
            ),
        ];
        assert_eq!(
            super::compute_block_stats(&raw, leftover_undo, info, network),
            Err("Undo data has unspent outputs")
        );

        let negative_output_tx = crate::transaction::Transaction::new(
            2,
            vec![tx_in(prev)],
            vec![tx_out(-100, p2pkh.clone()), tx_out(2_000, p2pkh.clone())],
            0,
        )
        .unwrap();
        let neg_raw = build_raw_block(header, &[coinbase.clone(), negative_output_tx]);
        let valid_undo = vec![(
            crate::transaction::NonNullOutPoint::new(prev).unwrap(),
            forest_coin(3_000, p2pkh.clone()),
        )];
        assert_eq!(
            super::compute_block_stats(&neg_raw, valid_undo.clone(), info, network),
            Err("Transaction output amount is out of range")
        );

        let op_ret_tx = crate::transaction::Transaction::new(
            2,
            vec![tx_in(prev)],
            vec![tx_out(1_000, op_return_script(b"burn"))],
            0,
        )
        .unwrap();
        let spend_op_ret = crate::transaction::Transaction::new(
            2,
            vec![tx_in(outpoint(op_ret_tx.txid(), 0))],
            vec![tx_out(500, p2pkh.clone())],
            0,
        )
        .unwrap();
        let burn_raw = build_raw_block(header, &[coinbase, op_ret_tx, spend_op_ret]);
        let burn_info = header_info(header, 1, header.time, 3);
        assert_eq!(
            super::compute_block_stats(&burn_raw, valid_undo, burn_info, network),
            Err("Undo data does not have a spent output")
        );
    }

    #[test]
    fn parse_hash_or_height_validates_inputs() {
        assert!(matches!(
            super::parse_hash_or_height(Some(&crate::json::Value::integer(0))),
            Ok(super::HashOrHeight::Height(0))
        ));
        let neg = super::parse_hash_or_height(Some(&crate::json::Value::integer(-1))).unwrap_err();
        assert_eq!(neg.code, super::super::RPC_INVALID_PARAMETER);

        let missing = super::parse_hash_or_height(None).unwrap_err();
        assert_eq!(missing.code, super::super::RPC_MISC_ERROR);

        let wrong_type =
            super::parse_hash_or_height(Some(&crate::json::Value::Bool(true))).unwrap_err();
        assert_eq!(wrong_type.code, super::super::RPC_TYPE_ERROR);

        let bad_hex =
            super::parse_hash_or_height(Some(&crate::json::Value::String(String::from("abcd"))))
                .unwrap_err();
        assert_eq!(bad_hex.code, super::super::RPC_INVALID_PARAMETER);
    }

    #[test]
    fn getblockstats_rpc_serves_height_hash_stats_filter_errors_and_help() {
        use super::super::tests::{basic_auth, field, ok_json, post};

        let storage = crate::storage::test_support::SharedSimStorage::new(
            crate::storage::test_support::SimDisk::new(),
        );
        let network = crate::submission::support::NETWORK;
        let chain = crate::chain::Chain::open_with_storage(
            network,
            Box::new(storage),
            crate::fixtures::CLOCK,
        )
        .unwrap();
        let chain = crate::chain_owner::test_support::TestChain::from_chain(chain);
        let blocks = super::super::tests::blocks_with_spends(2, 0);
        let _runner = super::super::tests::connect_and_index(&chain, &blocks);

        let multi_height = blocks.len();
        let multi_block = &blocks[multi_height - 1];
        let multi_hash = crate::chain::hash_display(multi_block.header.hash()).to_string();
        let genesis_hash = crate::chain::hash_display(network.genesis().hash()).to_string();

        let unconnected = crate::submission::support::block_on(
            multi_block.header,
            multi_height + 1,
            0,
            0,
            Vec::new(),
        );
        let unconnected_hash = crate::chain::hash_display(unconnected.header.hash()).to_string();
        chain.extend(&[unconnected.header]);
        chain.flush();

        let (server, _indexed) = super::super::tests::servers_with_and_without_txindex(&chain);
        let call = |method: &str, params: &str| {
            let body =
                format!(r#"{{"jsonrpc":"2.0","id":1,"method":"{method}","params":{params}}}"#);
            ok_json(post(&server, Some(&basic_auth(&server)), &body))
        };
        let err_code =
            |reply: &crate::json::Value| field(field(reply, "error"), "code").as_i64().unwrap();

        let genesis_by_height = call("getblockstats", "[0]");
        let genesis_result = field(&genesis_by_height, "result");
        assert_eq!(field(genesis_result, "height").as_i64(), Some(0));
        assert_eq!(
            field(genesis_result, "blockhash").as_str(),
            Some(genesis_hash.as_str())
        );
        assert_eq!(field(genesis_result, "txs").as_i64(), Some(1));
        assert_eq!(field(genesis_result, "outs").as_i64(), Some(1));
        assert_eq!(
            field(genesis_result, "subsidy").as_i64(),
            Some(5_000_000_000)
        );
        assert_eq!(field(genesis_result, "utxo_increase").as_i64(), Some(1));
        assert_eq!(field(genesis_result, "utxo_size_inc").as_i64(), Some(117));
        assert_eq!(
            field(genesis_result, "utxo_increase_actual").as_i64(),
            Some(0)
        );
        assert_eq!(
            field(genesis_result, "utxo_size_inc_actual").as_i64(),
            Some(0)
        );

        let genesis_by_hash = call("getblockstats", &format!(r#"["{genesis_hash}"]"#));
        assert_eq!(
            field(&genesis_by_hash, "result").to_json(),
            genesis_result.to_json()
        );

        let multi_txs = multi_block.transactions.as_ref().unwrap();
        let expected_txs = i64::try_from(multi_txs.rest.len() + 1).unwrap();
        let expected_ins = i64::try_from(
            multi_txs
                .rest
                .iter()
                .map(|tx| tx.inputs().len())
                .sum::<usize>(),
        )
        .unwrap();

        let multi_by_height = call("getblockstats", &format!("[{multi_height}]"));
        let multi_result = field(&multi_by_height, "result");
        assert_eq!(
            field(multi_result, "height").as_i64(),
            Some(i64::try_from(multi_height).unwrap())
        );
        assert_eq!(
            field(multi_result, "blockhash").as_str(),
            Some(multi_hash.as_str())
        );
        assert_eq!(field(multi_result, "txs").as_i64(), Some(expected_txs));
        assert_eq!(field(multi_result, "ins").as_i64(), Some(expected_ins));
        assert!(field(multi_result, "totalfee").as_i64().unwrap() >= 0);
        assert!(field(multi_result, "total_out").as_i64().unwrap() > 0);
        assert!(field(multi_result, "total_weight").as_i64().unwrap() > 0);
        assert!(field(multi_result, "swtxs").as_i64().unwrap() > 0);
        let crate::json::Value::Array(percentiles) = field(multi_result, "feerate_percentiles")
        else {
            panic!("feerate_percentiles must be an array");
        };
        assert_eq!(percentiles.len(), 5);

        let multi_by_hash = call("getblockstats", &format!(r#"["{multi_hash}"]"#));
        assert_eq!(
            field(&multi_by_hash, "result").to_json(),
            multi_result.to_json()
        );

        let filtered = call(
            "getblockstats",
            &format!(r#"{{"hash_or_height":{multi_height},"stats":["totalfee","txs"]}}"#),
        );
        let crate::json::Value::Object(entries) = field(&filtered, "result") else {
            panic!("filtered result must be an object");
        };
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].0, "totalfee");
        assert_eq!(entries[1].0, "txs");
        assert_eq!(entries[1].1.as_i64(), Some(expected_txs));

        let empty_stats = call("getblockstats", "[0,[]]");
        assert_eq!(
            field(&empty_stats, "result").to_json(),
            genesis_result.to_json()
        );

        assert_eq!(
            err_code(&call("getblockstats", r#"[0,["unknown_key"]]"#)),
            super::super::RPC_INVALID_PARAMETER
        );
        assert_eq!(
            err_code(&call("getblockstats", "[-1]")),
            super::super::RPC_INVALID_PARAMETER
        );
        assert_eq!(
            err_code(&call("getblockstats", &format!("[{}]", multi_height + 10))),
            super::super::RPC_INVALID_PARAMETER
        );
        assert_eq!(
            err_code(&call(
                "getblockstats",
                &format!(r#"["{}"]"#, "0".repeat(64))
            )),
            super::super::RPC_INVALID_ADDRESS_OR_KEY
        );
        assert_eq!(
            err_code(&call(
                "getblockstats",
                &format!(r#"["{unconnected_hash}"]"#)
            )),
            super::super::RPC_MISC_ERROR
        );

        let help_list = call("help", "[]");
        let help_text = field(&help_list, "result").as_str().unwrap();
        let blockchain_start = help_text.find("== Blockchain ==").unwrap();
        let control_start = help_text.find("== Control ==").unwrap();
        assert!(help_text[blockchain_start..control_start].contains("getblockstats"));

        let help_detail = call("help", r#"["getblockstats"]"#);
        let detail_text = field(&help_detail, "result").as_str().unwrap();
        assert!(detail_text.starts_with(super::GET_BLOCK_STATS_HELP.synopsis));
        assert!(detail_text.contains("--datadir"));
        assert!(detail_text.contains("4 MiB"));
        assert!(detail_text.contains("feerate_percentiles"));
    }

    #[test]
    fn stat_selection_read_tiers_partition_all_keys() {
        let header_keys = [
            super::StatKey::BlockHash,
            super::StatKey::Height,
            super::StatKey::MedianTime,
            super::StatKey::Subsidy,
            super::StatKey::Time,
        ];
        let block_keys = [
            super::StatKey::AvgTxSize,
            super::StatKey::Ins,
            super::StatKey::MaxTxSize,
            super::StatKey::MedianTxSize,
            super::StatKey::MinTxSize,
            super::StatKey::Outs,
            super::StatKey::SwTotalSize,
            super::StatKey::SwTotalWeight,
            super::StatKey::SwTxs,
            super::StatKey::TotalOut,
            super::StatKey::TotalSize,
            super::StatKey::TotalWeight,
            super::StatKey::Txs,
            super::StatKey::UtxoIncrease,
            super::StatKey::UtxoIncreaseActual,
        ];
        let undo_keys = [
            super::StatKey::AvgFee,
            super::StatKey::AvgFeeRate,
            super::StatKey::FeeRatePercentiles,
            super::StatKey::MaxFee,
            super::StatKey::MaxFeeRate,
            super::StatKey::MedianFee,
            super::StatKey::MinFee,
            super::StatKey::MinFeeRate,
            super::StatKey::TotalFee,
            super::StatKey::UtxoSizeInc,
            super::StatKey::UtxoSizeIncActual,
        ];

        assert_eq!(
            header_keys.len() + block_keys.len() + undo_keys.len(),
            super::STAT_KEY_COUNT
        );

        let select_keys = |keys: &[super::StatKey]| {
            let items: Vec<_> = keys
                .iter()
                .map(|key| crate::json::Value::String(String::from(key.as_str())))
                .collect();
            super::StatSelection::parse(Some(&crate::json::Value::Array(items))).unwrap()
        };

        for key in header_keys {
            assert!(matches!(
                select_keys(&[key]).into_tiered(),
                super::TieredSelection::HeaderOnly(_)
            ));
        }
        for key in block_keys {
            assert!(matches!(
                select_keys(&[key]).into_tiered(),
                super::TieredSelection::Block(super::BlockReadSelection::BlockOnly(_))
            ));
        }
        for key in undo_keys {
            assert!(matches!(
                select_keys(&[key]).into_tiered(),
                super::TieredSelection::Block(super::BlockReadSelection::BlockAndUndo(_))
            ));
        }

        assert!(matches!(
            select_keys(&header_keys).into_tiered(),
            super::TieredSelection::HeaderOnly(_)
        ));
        assert!(matches!(
            select_keys(&block_keys).into_tiered(),
            super::TieredSelection::Block(super::BlockReadSelection::BlockOnly(_))
        ));
        assert!(matches!(
            select_keys(&[super::StatKey::Height, super::StatKey::Txs]).into_tiered(),
            super::TieredSelection::Block(super::BlockReadSelection::BlockOnly(_))
        ));
        assert!(matches!(
            select_keys(&[super::StatKey::Height, super::StatKey::TotalFee]).into_tiered(),
            super::TieredSelection::Block(super::BlockReadSelection::BlockAndUndo(_))
        ));
        assert!(matches!(
            select_keys(&[super::StatKey::Txs, super::StatKey::UtxoSizeInc]).into_tiered(),
            super::TieredSelection::Block(super::BlockReadSelection::BlockAndUndo(_))
        ));
        assert!(matches!(
            super::StatSelection::ALL.into_tiered(),
            super::TieredSelection::Block(super::BlockReadSelection::BlockAndUndo(_))
        ));
    }

    #[test]
    fn header_only_and_block_only_stats_match_full_compute_block_stats() {
        let header_only =
            super::StatSelection(std::num::NonZeroU32::new(super::HEADER_ONLY_STATS_BITS).unwrap());
        let non_undo =
            super::StatSelection(std::num::NonZeroU32::new(super::NON_UNDO_STATS_BITS).unwrap());
        let super::TieredSelection::HeaderOnly(header_selection) = header_only.into_tiered() else {
            panic!("expected header-only selection");
        };
        let super::TieredSelection::Block(super::BlockReadSelection::BlockOnly(block_selection)) =
            non_undo.into_tiered()
        else {
            panic!("expected block-only selection");
        };

        let mainnet = crate::chainparams::Network::Mainnet;
        let genesis_raw = mainnet.genesis_block_bytes();
        let genesis_header = mainnet.genesis();
        let genesis_info = header_info(genesis_header, 0, genesis_header.time, 1);
        let genesis_full =
            super::compute_block_stats(&genesis_raw, Vec::new(), genesis_info, mainnet).unwrap();
        let genesis_header_stats = super::compute_header_block_stats(genesis_info, mainnet);
        let genesis_block_only =
            super::compute_block_stats_without_undo(&genesis_raw, genesis_info, mainnet).unwrap();
        assert_eq!(
            genesis_header_stats
                .to_json_value(header_selection)
                .to_json(),
            genesis_full.to_json_value(header_only).to_json()
        );
        assert_eq!(
            genesis_block_only.to_json_value(block_selection).to_json(),
            genesis_full.to_json_value(non_undo).to_json()
        );

        let regtest = crate::chainparams::Network::Regtest;
        let p2pkh = p2pkh_script();
        let p2wpkh = p2wpkh_script();
        let op_ret = op_return_script(b"hello-elo");
        let coinbase = coinbase_tx(vec![
            tx_out(2_500_003_500, p2wpkh.clone()),
            tx_out(0, op_ret.clone()),
        ]);
        let prev_a = outpoint(bitcoin_hashes::sha256d::Hash::hash(b"prev-a"), 0);
        let prev_b = outpoint(bitcoin_hashes::sha256d::Hash::hash(b"prev-b"), 1);
        let tx1 = crate::transaction::Transaction::new(
            2,
            vec![tx_in(prev_a)],
            vec![
                tx_out(6_000, p2pkh.clone()),
                tx_out(3_000, p2wpkh.clone()),
                tx_out(0, op_ret.clone()),
            ],
            0,
        )
        .unwrap();
        let tx2 = crate::transaction::Transaction::new(
            2,
            vec![
                segwit_tx_in(outpoint(tx1.txid(), 1), &[&[0x30; 72], &[0x02; 33]]),
                segwit_tx_in(prev_b, &[&[0x30; 71], &[0x03; 33]]),
            ],
            vec![tx_out(5_500, p2wpkh.clone())],
            0,
        )
        .unwrap();
        let header = regtest.genesis();
        let raw = build_raw_block(header, &[coinbase, tx1, tx2]);
        let info = header_info(header, 150, header.time + 60, 3);
        let spent = vec![
            (
                crate::transaction::NonNullOutPoint::new(prev_a).unwrap(),
                forest_coin(10_000, p2pkh),
            ),
            (
                crate::transaction::NonNullOutPoint::new(prev_b).unwrap(),
                forest_coin(5_000, p2wpkh),
            ),
        ];

        let full = super::compute_block_stats(&raw, spent, info, regtest).unwrap();
        let header_stats = super::compute_header_block_stats(info, regtest);
        let hashes_before = crate::transaction::txid_hashes();
        let block_only = super::compute_block_stats_without_undo(&raw, info, regtest).unwrap();
        assert_eq!(crate::transaction::txid_hashes(), hashes_before);
        assert_eq!(block_only, full.block_only);
        assert_eq!(
            header_stats.to_json_value(header_selection).to_json(),
            full.to_json_value(header_only).to_json()
        );
        assert_eq!(
            block_only.to_json_value(block_selection).to_json(),
            full.to_json_value(non_undo).to_json()
        );
    }

    #[test]
    fn compute_block_stats_without_undo_rejects_corrupt_blocks() {
        let network = crate::chainparams::Network::Regtest;
        let p2pkh = p2pkh_script();
        let coinbase = coinbase_tx(vec![tx_out(5_000_000_000, p2pkh.clone())]);
        let prev = outpoint(bitcoin_hashes::sha256d::Hash::hash(b"prev"), 0);
        let tx = crate::transaction::Transaction::new(
            2,
            vec![tx_in(prev)],
            vec![tx_out(2_000, p2pkh.clone())],
            0,
        )
        .unwrap();
        let header = network.genesis();
        let info = header_info(header, 1, header.time, 2);

        let mut empty_raw = header.to_bytes().to_vec();
        crate::serialize::write_compact_size(&mut empty_raw, 0);
        assert_eq!(
            super::compute_block_stats_without_undo(&empty_raw, info, network),
            Err("Block data has no transactions")
        );

        let mut empty_trailing = empty_raw.clone();
        empty_trailing.push(0x00);
        assert_eq!(
            super::compute_block_stats_without_undo(&empty_trailing, info, network),
            Err("Block data could not be decoded")
        );

        let mut wrong_header = header;
        wrong_header.nonce = wrong_header.nonce.wrapping_add(1);
        let mut empty_wrong_hash = wrong_header.to_bytes().to_vec();
        crate::serialize::write_compact_size(&mut empty_wrong_hash, 0);
        assert_eq!(
            super::compute_block_stats_without_undo(&empty_wrong_hash, info, network),
            Err("Block data hash mismatch")
        );

        let mut too_many_raw = header.to_bytes().to_vec();
        crate::serialize::write_compact_size(
            &mut too_many_raw,
            crate::block::BLOCK_TRANSACTIONS_COUNT_MAX + 1,
        );
        assert_eq!(
            super::compute_block_stats_without_undo(&too_many_raw, info, network),
            Err("Block data has too many transactions")
        );

        let mut trailing_raw = build_raw_block(header, &[coinbase.clone(), tx.clone()]);
        trailing_raw.push(0x00);
        assert_eq!(
            super::compute_block_stats_without_undo(&trailing_raw, info, network),
            Err("Block data could not be decoded")
        );

        let wrong_hash_raw = build_raw_block(wrong_header, &[coinbase.clone(), tx.clone()]);
        assert_eq!(
            super::compute_block_stats_without_undo(&wrong_hash_raw, info, network),
            Err("Block data hash mismatch")
        );

        let mismatch_count_info = header_info(header, 1, header.time, 3);
        let valid_raw = build_raw_block(header, &[coinbase.clone(), tx.clone()]);
        assert_eq!(
            super::compute_block_stats_without_undo(&valid_raw, mismatch_count_info, network),
            Err("Block data transaction count mismatch")
        );

        let no_coinbase_raw = build_raw_block(header, &[tx.clone(), tx]);
        assert_eq!(
            super::compute_block_stats_without_undo(&no_coinbase_raw, info, network),
            Err("Block data has no coinbase input")
        );

        let neg_coinbase = coinbase_tx(vec![tx_out(-1, p2pkh.clone())]);
        let neg_coinbase_raw = build_raw_block(header, &[neg_coinbase]);
        assert_eq!(
            super::compute_block_stats_without_undo(
                &neg_coinbase_raw,
                header_info(header, 1, header.time, 1),
                network,
            ),
            Err("Transaction output amount is out of range")
        );

        let neg_tx = crate::transaction::Transaction::new(
            2,
            vec![tx_in(prev)],
            vec![tx_out(-100, p2pkh)],
            0,
        )
        .unwrap();
        let neg_tx_raw = build_raw_block(header, &[coinbase, neg_tx]);
        assert_eq!(
            super::compute_block_stats_without_undo(&neg_tx_raw, info, network),
            Err("Transaction output amount is out of range")
        );
    }

    #[test]
    fn getblockstats_header_only_succeeds_without_datadir_and_matches_error_semantics() {
        use super::super::tests::{basic_auth, field, ok_json, post, start_server, temp_cookie};

        let network = crate::submission::support::NETWORK;
        let blocks = super::super::tests::blocks_with_spends(2, 0);
        let target_height = blocks.len();
        let target_block = &blocks[target_height - 1];
        let target_hash = crate::chain::hash_display(target_block.header.hash()).to_string();
        let unconnected = crate::submission::support::block_on(
            target_block.header,
            target_height + 1,
            0,
            0,
            Vec::new(),
        );
        let unconnected_hash = crate::chain::hash_display(unconnected.header.hash()).to_string();

        let storage = crate::storage::test_support::SharedSimStorage::new(
            crate::storage::test_support::SimDisk::new(),
        );
        let stored_chain = crate::chain::Chain::open_with_storage(
            network,
            Box::new(storage),
            crate::fixtures::CLOCK,
        )
        .unwrap();
        let stored_chain = crate::chain_owner::test_support::TestChain::from_chain(stored_chain);
        let _stored_runner = super::super::tests::connect_and_index(&stored_chain, &blocks);
        stored_chain.extend(&[unconnected.header]);
        stored_chain.flush();
        let stored_server =
            start_server(&stored_chain, temp_cookie("blockstats-stored-ref")).unwrap();

        let no_datadir_chain = crate::chain_owner::test_support::TestChain::new(network);
        let headers: Vec<_> = blocks.iter().map(|block| block.header).collect();
        no_datadir_chain.extend(&headers);
        no_datadir_chain.connect_range(1, &blocks);
        no_datadir_chain.extend(&[unconnected.header]);
        let no_datadir_server =
            start_server(&no_datadir_chain, temp_cookie("blockstats-no-datadir")).unwrap();

        let call = |server: &super::super::Server, params: &str| {
            let body =
                format!(r#"{{"jsonrpc":"2.0","id":1,"method":"getblockstats","params":{params}}}"#);
            ok_json(post(server, Some(&basic_auth(server)), &body))
        };
        let err_code =
            |reply: &crate::json::Value| field(field(reply, "error"), "code").as_i64().unwrap();
        let err_msg = |reply: &crate::json::Value| {
            field(field(reply, "error"), "message")
                .as_str()
                .unwrap()
                .to_owned()
        };

        let header_stats_param = r#"["blockhash","height","mediantime","subsidy","time"]"#;
        let full_reply = call(&stored_server, &format!("[{target_height}]"));
        let full_result = field(&full_reply, "result");

        let by_height = call(
            &no_datadir_server,
            &format!("[{target_height},{header_stats_param}]"),
        );
        let by_height_result = field(&by_height, "result");
        for key in ["blockhash", "height", "mediantime", "subsidy", "time"] {
            assert_eq!(
                field(by_height_result, key).to_json(),
                field(full_result, key).to_json()
            );
        }

        let by_hash = call(
            &no_datadir_server,
            &format!(r#"["{target_hash}",{header_stats_param}]"#),
        );
        assert_eq!(
            field(&by_hash, "result").to_json(),
            by_height_result.to_json()
        );

        let block_only_err = call(&no_datadir_server, &format!(r#"[{target_height},["txs"]]"#));
        assert_eq!(err_code(&block_only_err), super::super::RPC_MISC_ERROR);
        assert_eq!(err_msg(&block_only_err), "Block not available (no datadir)");

        let undo_err = call(
            &no_datadir_server,
            &format!(r#"[{target_height},["totalfee"]]"#),
        );
        assert_eq!(err_code(&undo_err), super::super::RPC_MISC_ERROR);
        assert_eq!(err_msg(&undo_err), "Block not available (no datadir)");

        let missing_hash = "0".repeat(64);
        let header_missing = call(
            &no_datadir_server,
            &format!(r#"["{missing_hash}",{header_stats_param}]"#),
        );
        let block_missing = call(&stored_server, &format!(r#"["{missing_hash}",["txs"]]"#));
        assert_eq!(
            err_code(&header_missing),
            super::super::RPC_INVALID_ADDRESS_OR_KEY
        );
        assert_eq!(err_code(&header_missing), err_code(&block_missing));

        let oob_height = target_height + 10;
        let header_oob = call(
            &no_datadir_server,
            &format!("[{oob_height},{header_stats_param}]"),
        );
        let block_oob = call(&stored_server, &format!(r#"[{oob_height},["txs"]]"#));
        assert_eq!(err_code(&header_oob), super::super::RPC_INVALID_PARAMETER);
        assert_eq!(err_code(&header_oob), err_code(&block_oob));

        let header_unconnected = call(
            &no_datadir_server,
            &format!(r#"["{unconnected_hash}",{header_stats_param}]"#),
        );
        let block_unconnected = call(
            &stored_server,
            &format!(r#"["{unconnected_hash}",["txs"]]"#),
        );
        assert_eq!(err_code(&header_unconnected), super::super::RPC_MISC_ERROR);
        assert_eq!(
            err_msg(&header_unconnected),
            "Block not available (not stored)"
        );
        assert_eq!(err_code(&header_unconnected), err_code(&block_unconnected));
        assert_eq!(err_msg(&header_unconnected), err_msg(&block_unconnected));
    }

    #[test]
    fn getblockstats_header_only_succeeds_on_pruned_block() {
        use super::super::tests::{basic_auth, field, ok_json, post, start_server, temp_cookie};

        let network = crate::chainparams::Network::Regtest;
        let total_blocks = crate::storage::PRUNE_KEEP_BLOCKS + 10;
        let mut prev = network.genesis();
        let mut blocks = Vec::with_capacity(total_blocks);
        for height in 1..=total_blocks {
            let block = crate::submission::support::block_on(prev, height, 0, 0, Vec::new());
            prev = block.header;
            blocks.push(block);
        }

        let shared = crate::storage::test_support::SharedSimStorage::new(
            crate::storage::test_support::SimDisk::new(),
        );
        let mut chain =
            crate::chain::Chain::open_with_storage(network, Box::new(shared), 1_700_000_000)
                .unwrap();
        chain.set_segment_sectors_max_for_test(1);
        chain.set_prune_mode_for_test(crate::storage::PruneMode::Manual);
        let chain = crate::chain_owner::test_support::TestChain::from_chain(chain);
        let _runner = super::super::tests::connect_and_index(&chain, &blocks);
        chain.flush();

        let server = start_server(&chain, temp_cookie("blockstats-pruned")).unwrap();
        let call = |method: &str, params: &str| {
            let body =
                format!(r#"{{"jsonrpc":"2.0","id":1,"method":"{method}","params":{params}}}"#);
            ok_json(post(&server, Some(&basic_auth(&server)), &body))
        };
        let err_code =
            |reply: &crate::json::Value| field(field(reply, "error"), "code").as_i64().unwrap();
        let err_msg = |reply: &crate::json::Value| {
            field(field(reply, "error"), "message")
                .as_str()
                .unwrap()
                .to_owned()
        };

        let block1_hash = crate::chain::hash_display(blocks[0].header.hash()).to_string();
        let before_prune = call("getblockstats", "[1]");
        let before_result = field(&before_prune, "result");

        let pruned_reply = call("pruneblockchain", "[10]");
        let pruned_height = field(&pruned_reply, "result").as_i64().unwrap();
        assert!(pruned_height >= 1);

        let header_stats_param = r#"["blockhash","height","mediantime","subsidy","time"]"#;
        let pruned_by_height = call("getblockstats", &format!("[1,{header_stats_param}]"));
        let pruned_by_height_result = field(&pruned_by_height, "result");
        for key in ["blockhash", "height", "mediantime", "subsidy", "time"] {
            assert_eq!(
                field(pruned_by_height_result, key).to_json(),
                field(before_result, key).to_json()
            );
        }

        let pruned_by_hash = call(
            "getblockstats",
            &format!(r#"["{block1_hash}",{header_stats_param}]"#),
        );
        assert_eq!(
            field(&pruned_by_hash, "result").to_json(),
            pruned_by_height_result.to_json()
        );

        let block_only_err = call("getblockstats", r#"[1,["txs"]]"#);
        assert_eq!(err_code(&block_only_err), super::super::RPC_MISC_ERROR);
        assert_eq!(
            err_msg(&block_only_err),
            "Block not available (pruned data)"
        );

        let undo_err = call("getblockstats", r#"[1,["totalfee"]]"#);
        assert_eq!(err_code(&undo_err), super::super::RPC_MISC_ERROR);
        assert_eq!(err_msg(&undo_err), "Block not available (pruned data)");
    }

    #[test]
    fn getblockstats_block_only_succeeds_and_undo_fields_fail_above_undo_limit() {
        let storage = crate::storage::test_support::SharedSimStorage::new(
            crate::storage::test_support::SimDisk::new(),
        );
        let network = crate::submission::support::NETWORK;
        let chain = crate::chain::Chain::open_with_storage(
            network,
            Box::new(storage),
            crate::fixtures::CLOCK,
        )
        .unwrap();
        let chain = crate::chain_owner::test_support::TestChain::from_chain(chain);
        let blocks = super::super::tests::blocks_with_spends(2, 0);
        let _runner = super::super::tests::connect_and_index(&chain, &blocks);
        chain.flush();

        let target_height = blocks.len();
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let plan = rt
            .block_on(chain.handle.block_read_plan_by_height(target_height))
            .unwrap()
            .unwrap();

        let non_undo =
            super::StatSelection(std::num::NonZeroU32::new(super::NON_UNDO_STATS_BITS).unwrap());
        let super::TieredSelection::Block(full_selection) = super::StatSelection::ALL.into_tiered()
        else {
            panic!("expected block read selection");
        };
        let super::TieredSelection::Block(non_undo_selection) = non_undo.into_tiered() else {
            panic!("expected block read selection");
        };
        let full_value = super::execute_get_block_stats_value(
            &plan,
            network,
            full_selection,
            super::super::block_details::UNDO_LENGTH_MAX,
        )
        .unwrap();

        let block_only_value =
            super::execute_get_block_stats_value(&plan, network, non_undo_selection, 0).unwrap();
        let crate::json::Value::Object(entries) = &block_only_value else {
            panic!("expected JSON object");
        };
        assert_eq!(entries.len(), 20);
        for (name, value) in entries {
            assert_eq!(
                value.to_json(),
                super::super::tests::field(&full_value, name).to_json()
            );
        }

        let undo_keys = [
            super::StatKey::AvgFee,
            super::StatKey::AvgFeeRate,
            super::StatKey::FeeRatePercentiles,
            super::StatKey::MaxFee,
            super::StatKey::MaxFeeRate,
            super::StatKey::MedianFee,
            super::StatKey::MinFee,
            super::StatKey::MinFeeRate,
            super::StatKey::TotalFee,
            super::StatKey::UtxoSizeInc,
            super::StatKey::UtxoSizeIncActual,
        ];
        for key in undo_keys {
            let selection = super::StatSelection(std::num::NonZeroU32::new(key.mask()).unwrap());
            let super::TieredSelection::Block(undo_selection) = selection.into_tiered() else {
                panic!("expected block read selection");
            };
            let rpc_err = super::execute_get_block_stats_value(&plan, network, undo_selection, 0)
                .unwrap_err();
            assert_eq!(rpc_err.code, super::super::RPC_MISC_ERROR);
            assert!(rpc_err.message.contains("4 MiB"));
            assert!(rpc_err.message.contains("non-undo"));
        }
    }
}
