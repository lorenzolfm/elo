const UNDO_LENGTH_MAX: u32 = 4 * 1024 * 1024;

const GENESIS_SUBSIDY: i64 = 50 * crate::transaction::COIN;

const PER_UTXO_OVERHEAD: usize = 41;

const TXOUT_VALUE_BYTES: usize = 8;

const PERCENTILE_FRACTIONS: [(u128, u128); 5] = [(1, 10), (1, 4), (1, 2), (3, 4), (9, 10)];

const _: () = assert!(GENESIS_SUBSIDY == 5_000_000_000);
const _: () = assert!(GENESIS_SUBSIDY <= crate::transaction::MONEY_MAX);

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
    description: "Compute per block statistics for a given window. All amounts are in satoshis.",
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
#[repr(usize)]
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

    fn parse(name: &str) -> Option<StatKey> {
        match name {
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
        }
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
struct StatSelection([bool; STAT_KEY_COUNT]);

impl StatSelection {
    const ALL: StatSelection = StatSelection([true; STAT_KEY_COUNT]);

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
        let mut mask = [false; STAT_KEY_COUNT];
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
            mask[key as usize] = true;
        }
        Ok(StatSelection(mask))
    }

    fn contains(self, key: StatKey) -> bool {
        self.0[key as usize]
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

#[derive(Clone, Debug, PartialEq, Eq)]
struct BlockStats {
    avgfee: i64,
    avgfeerate: i64,
    avgtxsize: i64,
    blockhash: String,
    feerate_percentiles: [i64; 5],
    height: u64,
    ins: i64,
    maxfee: i64,
    maxfeerate: i64,
    maxtxsize: i64,
    medianfee: i64,
    mediantime: u64,
    mediantxsize: i64,
    minfee: i64,
    minfeerate: i64,
    mintxsize: i64,
    outs: i64,
    subsidy: i64,
    swtotal_size: i64,
    swtotal_weight: i64,
    swtxs: i64,
    time: u64,
    total_out: i64,
    total_size: i64,
    total_weight: i64,
    totalfee: i64,
    txs: i64,
    utxo_increase: i64,
    utxo_size_inc: i64,
    utxo_increase_actual: i64,
    utxo_size_inc_actual: i64,
}

impl BlockStats {
    fn to_json_value(&self, selection: StatSelection) -> crate::json::Value {
        use crate::json::Value;

        let mut fields = Vec::with_capacity(STAT_KEY_COUNT);
        for key in StatKey::ALL {
            if !selection.contains(key) {
                continue;
            }
            let value = match key {
                StatKey::AvgFee => Value::integer(self.avgfee),
                StatKey::AvgFeeRate => Value::integer(self.avgfeerate),
                StatKey::AvgTxSize => Value::integer(self.avgtxsize),
                StatKey::BlockHash => Value::String(self.blockhash.clone()),
                StatKey::FeeRatePercentiles => Value::Array(
                    self.feerate_percentiles
                        .into_iter()
                        .map(Value::integer)
                        .collect(),
                ),
                StatKey::Height => Value::unsigned(self.height),
                StatKey::Ins => Value::integer(self.ins),
                StatKey::MaxFee => Value::integer(self.maxfee),
                StatKey::MaxFeeRate => Value::integer(self.maxfeerate),
                StatKey::MaxTxSize => Value::integer(self.maxtxsize),
                StatKey::MedianFee => Value::integer(self.medianfee),
                StatKey::MedianTime => Value::unsigned(self.mediantime),
                StatKey::MedianTxSize => Value::integer(self.mediantxsize),
                StatKey::MinFee => Value::integer(self.minfee),
                StatKey::MinFeeRate => Value::integer(self.minfeerate),
                StatKey::MinTxSize => Value::integer(self.mintxsize),
                StatKey::Outs => Value::integer(self.outs),
                StatKey::Subsidy => Value::integer(self.subsidy),
                StatKey::SwTotalSize => Value::integer(self.swtotal_size),
                StatKey::SwTotalWeight => Value::integer(self.swtotal_weight),
                StatKey::SwTxs => Value::integer(self.swtxs),
                StatKey::Time => Value::unsigned(self.time),
                StatKey::TotalOut => Value::integer(self.total_out),
                StatKey::TotalSize => Value::integer(self.total_size),
                StatKey::TotalWeight => Value::integer(self.total_weight),
                StatKey::TotalFee => Value::integer(self.totalfee),
                StatKey::Txs => Value::integer(self.txs),
                StatKey::UtxoIncrease => Value::integer(self.utxo_increase),
                StatKey::UtxoSizeInc => Value::integer(self.utxo_size_inc),
                StatKey::UtxoIncreaseActual => Value::integer(self.utxo_increase_actual),
                StatKey::UtxoSizeIncActual => Value::integer(self.utxo_size_inc_actual),
            };
            fields.push((String::from(key.as_str()), value));
        }
        Value::Object(fields)
    }
}

struct SpentOutput {
    value: i64,
    utxo_size: i64,
}

fn txout_utxo_size(script_len: usize) -> Result<i64, &'static str> {
    let serialized = TXOUT_VALUE_BYTES
        .checked_add(crate::serialize::compact_size_length(script_len))
        .and_then(|size| size.checked_add(script_len))
        .and_then(|size| size.checked_add(PER_UTXO_OVERHEAD))
        .ok_or("UTXO size overflow")?;
    i64::try_from(serialized).map_err(|_| "UTXO size overflow")
}

fn block_subsidy_satoshis(network: crate::chainparams::Network, height: usize) -> i64 {
    match std::num::NonZeroUsize::new(height) {
        Some(height) => crate::utxo::block_subsidy(network, height).satoshis(),
        None => GENESIS_SUBSIDY,
    }
}

fn check_tx_count(status: crate::chain::HeaderStatus, count: usize) -> Result<(), &'static str> {
    if let crate::chain::HeaderStatus::Connected {
        tx_count: Some(tx_count),
        ..
    } = status
        && super::usize_to_u64(count) != u64::from(tx_count.get())
    {
        return Err("Block data transaction count mismatch");
    }
    Ok(())
}

fn calculate_truncated_median(values: &mut [i64]) -> Result<i64, &'static str> {
    if values.is_empty() {
        return Ok(0);
    }
    values.sort_unstable();
    let mid = values.len() / 2;
    if values.len().is_multiple_of(2) {
        let sum = i128::from(values[mid - 1])
            .checked_add(i128::from(values[mid]))
            .ok_or("Median sum overflow")?;
        i64::try_from(sum / 2).map_err(|_| "Median overflow")
    } else {
        Ok(values[mid])
    }
}

fn calculate_percentiles_by_weight(
    scores: &mut [(i64, i64)],
    total_weight: i64,
) -> Result<[i64; 5], &'static str> {
    let mut result = [0_i64; 5];
    if scores.is_empty() {
        return Ok(result);
    }
    let total_weight = u128::try_from(total_weight).map_err(|_| "Invalid total weight")?;
    scores.sort_unstable();

    let mut next_percentile = 0_usize;
    let mut cumulative_weight = 0_u128;
    for &(feerate, weight) in scores.iter() {
        let weight = u128::try_from(weight).map_err(|_| "Invalid transaction weight")?;
        cumulative_weight = cumulative_weight
            .checked_add(weight)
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
    let last_feerate = scores.last().expect("non-empty scores").0;
    for slot in &mut result[next_percentile..] {
        *slot = last_feerate;
    }
    Ok(result)
}

fn compute_block_stats(
    raw: &[u8],
    spent: crate::undo::UndoCoins,
    info: crate::chain::HeaderInfo,
    network: crate::chainparams::Network,
) -> Result<BlockStats, &'static str> {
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
    let capacity = count.min(
        input.len() / <crate::transaction::Transaction as crate::transaction::SizeMin>::SIZE_MIN,
    );
    let first_span =
        crate::transaction::scan_raw(&mut input).map_err(|_| "Block data could not be decoded")?;
    let first_identified = first_span.identify();
    let mut rest = Vec::with_capacity(capacity.saturating_sub(1));
    let mut seen_txids = std::collections::HashSet::with_capacity(capacity);
    seen_txids.insert(first_identified.txid());
    let mut intra_block_spent = std::collections::HashSet::new();
    for _ in 1..count {
        let span = crate::transaction::scan_raw_with_inputs_and_outputs(
            &mut input,
            |outpoint| {
                if seen_txids.contains(&outpoint.txid) {
                    intra_block_spent.insert(outpoint);
                }
            },
            |_| {},
        )
        .map_err(|_| "Block data could not be decoded")?;
        let identified = span.identify();
        seen_txids.insert(identified.txid());
        rest.push(identified);
    }
    if !input.is_empty() {
        return Err("Block data could not be decoded");
    }
    assert_eq!(rest.len() + 1, count);
    if header.hash() != info.hash {
        return Err("Block data hash mismatch");
    }
    check_tx_count(info.status, count)?;

    let first_hashed = first_identified.decode();
    if first_hashed.transaction().coinbase_input().is_none() {
        return Err("Block data has no coinbase input");
    }

    let mut coins: std::collections::BTreeMap<crate::transaction::OutPoint, SpentOutput> =
        std::collections::BTreeMap::new();
    for (outpoint, coin) in spent {
        let utxo_size = txout_utxo_size(coin.script_pubkey().as_slice().len())?;
        coins.insert(
            outpoint.outpoint(),
            SpentOutput {
                value: coin.value().satoshis(),
                utxo_size,
            },
        );
    }

    let is_genesis = info.height == 0;
    let mut ins = 0_i64;
    let mut outs = 0_i64;
    let mut total_out = 0_i64;
    let mut total_size = 0_i64;
    let mut total_weight = 0_i64;
    let mut totalfee = 0_i64;
    let mut swtxs = 0_i64;
    let mut swtotal_size = 0_i64;
    let mut swtotal_weight = 0_i64;
    let mut utxo_increase = 0_i64;
    let mut utxo_size_inc = 0_i64;
    let mut utxo_increase_actual = 0_i64;
    let mut utxo_size_inc_actual = 0_i64;
    let mut minfee: Option<i64> = None;
    let mut maxfee = 0_i64;
    let mut minfeerate: Option<i64> = None;
    let mut maxfeerate = 0_i64;
    let mut mintxsize: Option<i64> = None;
    let mut maxtxsize = 0_i64;

    let first_txid = first_hashed.txid();
    for (vout, output) in (0_u32..).zip(first_hashed.transaction().outputs()) {
        outs = outs.checked_add(1).ok_or("Output count overflow")?;
        let out_utxo_size = txout_utxo_size(output.script_pubkey.len())?;
        utxo_increase = utxo_increase
            .checked_add(1)
            .ok_or("UTXO increase overflow")?;
        utxo_size_inc = utxo_size_inc
            .checked_add(out_utxo_size)
            .ok_or("UTXO size delta overflow")?;
        if !is_genesis && crate::transaction::is_spendable_script(&output.script_pubkey) {
            utxo_increase_actual = utxo_increase_actual
                .checked_add(1)
                .ok_or("UTXO actual increase overflow")?;
            utxo_size_inc_actual = utxo_size_inc_actual
                .checked_add(out_utxo_size)
                .ok_or("UTXO actual size delta overflow")?;
        }
        let outpoint = crate::transaction::OutPoint {
            txid: first_txid,
            vout,
        };
        if intra_block_spent.contains(&outpoint) {
            coins.insert(
                outpoint,
                SpentOutput {
                    value: output.value,
                    utxo_size: out_utxo_size,
                },
            );
        }
    }

    let witness_scale =
        i64::try_from(crate::transaction::WITNESS_SCALE_FACTOR).expect("witness scale fits in i64");
    let non_coinbase_count = rest.len();
    let mut fee_array = Vec::with_capacity(non_coinbase_count);
    let mut txsize_array = Vec::with_capacity(non_coinbase_count);
    let mut feerate_array = Vec::with_capacity(non_coinbase_count);

    for raw_tx in rest {
        let tx_size_usize = raw_tx.raw().len();
        let hashed = raw_tx.decode();
        let tx = hashed.transaction();
        let tx_size = i64::try_from(tx_size_usize).map_err(|_| "Transaction size overflow")?;
        let tx_weight_usize = hashed
            .size_without_witness()
            .checked_mul(crate::transaction::WITNESS_SCALE_FACTOR)
            .and_then(|base| base.checked_add(hashed.witness_bytes()))
            .ok_or("Transaction weight overflow")?;
        let tx_weight =
            i64::try_from(tx_weight_usize).map_err(|_| "Transaction weight overflow")?;
        if tx_weight <= 0 {
            return Err("Transaction weight is non-positive");
        }

        total_size = total_size
            .checked_add(tx_size)
            .ok_or("Total size overflow")?;
        total_weight = total_weight
            .checked_add(tx_weight)
            .ok_or("Total weight overflow")?;

        if tx.has_witness() {
            swtxs = swtxs.checked_add(1).ok_or("Segwit tx count overflow")?;
            swtotal_size = swtotal_size
                .checked_add(tx_size)
                .ok_or("Segwit total size overflow")?;
            swtotal_weight = swtotal_weight
                .checked_add(tx_weight)
                .ok_or("Segwit total weight overflow")?;
        }

        let mut tx_in_total = 0_i64;
        for tx_in in tx.inputs() {
            ins = ins.checked_add(1).ok_or("Input count overflow")?;
            let spent_coin = coins
                .remove(&tx_in.previous_output)
                .ok_or("Undo data does not have a spent output")?;
            tx_in_total = tx_in_total
                .checked_add(spent_coin.value)
                .ok_or("Input value sum overflow")?;
            utxo_increase = utxo_increase
                .checked_sub(1)
                .ok_or("UTXO increase underflow")?;
            utxo_size_inc = utxo_size_inc
                .checked_sub(spent_coin.utxo_size)
                .ok_or("UTXO size delta underflow")?;
            utxo_increase_actual = utxo_increase_actual
                .checked_sub(1)
                .ok_or("UTXO actual increase underflow")?;
            utxo_size_inc_actual = utxo_size_inc_actual
                .checked_sub(spent_coin.utxo_size)
                .ok_or("UTXO actual size delta underflow")?;
        }

        let txid = hashed.txid();
        let mut tx_out_total = 0_i64;
        for (vout, output) in (0_u32..).zip(tx.outputs()) {
            outs = outs.checked_add(1).ok_or("Output count overflow")?;
            tx_out_total = tx_out_total
                .checked_add(output.value)
                .ok_or("Output value sum overflow")?;
            let out_utxo_size = txout_utxo_size(output.script_pubkey.len())?;
            utxo_increase = utxo_increase
                .checked_add(1)
                .ok_or("UTXO increase overflow")?;
            utxo_size_inc = utxo_size_inc
                .checked_add(out_utxo_size)
                .ok_or("UTXO size delta overflow")?;
            if crate::transaction::is_spendable_script(&output.script_pubkey) {
                utxo_increase_actual = utxo_increase_actual
                    .checked_add(1)
                    .ok_or("UTXO actual increase overflow")?;
                utxo_size_inc_actual = utxo_size_inc_actual
                    .checked_add(out_utxo_size)
                    .ok_or("UTXO actual size delta overflow")?;
            }
            let outpoint = crate::transaction::OutPoint { txid, vout };
            if intra_block_spent.contains(&outpoint) {
                coins.insert(
                    outpoint,
                    SpentOutput {
                        value: output.value,
                        utxo_size: out_utxo_size,
                    },
                );
            }
        }

        let tx_fee = tx_in_total
            .checked_sub(tx_out_total)
            .ok_or("Transaction fee underflow")?;
        if tx_fee < 0 {
            return Err("Transaction fee is negative");
        }
        total_out = total_out
            .checked_add(tx_out_total)
            .ok_or("Total output sum overflow")?;
        totalfee = totalfee
            .checked_add(tx_fee)
            .ok_or("Total fee sum overflow")?;

        let feerate = tx_fee
            .checked_mul(witness_scale)
            .and_then(|scaled| scaled.checked_div(tx_weight))
            .ok_or("Transaction feerate overflow")?;

        minfee = Some(minfee.map_or(tx_fee, |current| current.min(tx_fee)));
        maxfee = maxfee.max(tx_fee);
        minfeerate = Some(minfeerate.map_or(feerate, |current| current.min(feerate)));
        maxfeerate = maxfeerate.max(feerate);
        mintxsize = Some(mintxsize.map_or(tx_size, |current| current.min(tx_size)));
        maxtxsize = maxtxsize.max(tx_size);

        fee_array.push(tx_fee);
        txsize_array.push(tx_size);
        feerate_array.push((feerate, tx_weight));
    }

    let txs = i64::try_from(count).map_err(|_| "Transaction count overflow")?;
    let non_coinbase_i64 =
        i64::try_from(non_coinbase_count).map_err(|_| "Transaction count overflow")?;
    let avgfee = if non_coinbase_i64 > 0 {
        totalfee
            .checked_div(non_coinbase_i64)
            .ok_or("Average fee overflow")?
    } else {
        0
    };
    let avgtxsize = if non_coinbase_i64 > 0 {
        total_size
            .checked_div(non_coinbase_i64)
            .ok_or("Average tx size overflow")?
    } else {
        0
    };
    let avgfeerate = if total_weight > 0 {
        totalfee
            .checked_mul(witness_scale)
            .and_then(|scaled| scaled.checked_div(total_weight))
            .ok_or("Average feerate overflow")?
    } else {
        0
    };
    let medianfee = calculate_truncated_median(&mut fee_array)?;
    let mediantxsize = calculate_truncated_median(&mut txsize_array)?;
    let feerate_percentiles = calculate_percentiles_by_weight(&mut feerate_array, total_weight)?;

    Ok(BlockStats {
        avgfee,
        avgfeerate,
        avgtxsize,
        blockhash: crate::chain::hash_display(info.hash).to_string(),
        feerate_percentiles,
        height: super::usize_to_u64(info.height),
        ins,
        maxfee,
        maxfeerate,
        maxtxsize,
        medianfee,
        mediantime: u64::from(info.median_time),
        mediantxsize,
        minfee: minfee.unwrap_or(0),
        minfeerate: minfeerate.unwrap_or(0),
        mintxsize: mintxsize.unwrap_or(0),
        outs,
        subsidy: block_subsidy_satoshis(network, info.height),
        swtotal_size,
        swtotal_weight,
        swtxs,
        time: u64::from(info.header.time),
        total_out,
        total_size,
        total_weight,
        totalfee,
        txs,
        utxo_increase,
        utxo_size_inc,
        utxo_increase_actual,
        utxo_size_inc_actual,
    })
}

fn execute_get_block_stats(
    plan: &crate::chain::BlockReadPlan,
    network: crate::chainparams::Network,
    selection: StatSelection,
    target: super::ReplyTarget,
) -> Result<super::DispatchReply, super::DispatchError> {
    let Some((raw, spent)) = plan
        .read_raw_and_spent(UNDO_LENGTH_MAX)
        .map_err(super::read_stored_block_error)?
    else {
        return Err(super::RpcError::new(
            super::RPC_MISC_ERROR,
            "The outputs that the block spends are too large for getblockstats",
        )
        .into());
    };
    let stats = compute_block_stats(&raw, spent, plan.info(), network)
        .map_err(|message| super::RpcError::new(super::RPC_INTERNAL_ERROR, message))?;
    let value = stats.to_json_value(selection);
    super::encode_reply(&value, target)
}

impl super::Server {
    pub(super) async fn get_block_stats(
        &self,
        params: super::Params,
        target: super::ReplyTarget,
    ) -> Result<super::DispatchReply, super::DispatchError> {
        let [hash_or_height_value, stats_value] =
            super::take_params(params, &GET_BLOCK_STATS_ARGS)?;
        let hash_or_height = parse_hash_or_height(hash_or_height_value.as_ref())?;
        let selection = StatSelection::parse(stats_value.as_ref())?;
        let hash = match hash_or_height {
            HashOrHeight::Hash(hash) => hash,
            HashOrHeight::Height(height) => self
                .chain
                .block_hash(height)
                .await
                .map_err(|_| {
                    super::RpcError::new(super::RPC_INTERNAL_ERROR, "Chain service unavailable")
                })?
                .ok_or_else(|| {
                    super::RpcError::new(super::RPC_INVALID_PARAMETER, "Block height out of range")
                })?,
        };
        let network = self.chain.network();
        self.with_block(hash, move |plan| {
            execute_get_block_stats(&plan, network, selection, target)
        })
        .await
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

        assert_eq!(stats.avgfee, 0);
        assert_eq!(stats.avgfeerate, 0);
        assert_eq!(stats.avgtxsize, 0);
        assert_eq!(
            stats.blockhash,
            "000000000019d6689c085ae165831e934ff763ae46a2a6c172b3f1b60a8ce26f"
        );
        assert_eq!(stats.feerate_percentiles, [0, 0, 0, 0, 0]);
        assert_eq!(stats.height, 0);
        assert_eq!(stats.ins, 0);
        assert_eq!(stats.maxfee, 0);
        assert_eq!(stats.maxfeerate, 0);
        assert_eq!(stats.maxtxsize, 0);
        assert_eq!(stats.medianfee, 0);
        assert_eq!(stats.mediantime, 1_231_006_505);
        assert_eq!(stats.mediantxsize, 0);
        assert_eq!(stats.minfee, 0);
        assert_eq!(stats.minfeerate, 0);
        assert_eq!(stats.mintxsize, 0);
        assert_eq!(stats.outs, 1);
        assert_eq!(stats.subsidy, 5_000_000_000);
        assert_eq!(stats.swtotal_size, 0);
        assert_eq!(stats.swtotal_weight, 0);
        assert_eq!(stats.swtxs, 0);
        assert_eq!(stats.time, 1_231_006_505);
        assert_eq!(stats.total_out, 0);
        assert_eq!(stats.total_size, 0);
        assert_eq!(stats.total_weight, 0);
        assert_eq!(stats.totalfee, 0);
        assert_eq!(stats.txs, 1);
        assert_eq!(stats.utxo_increase, 1);
        assert_eq!(stats.utxo_size_inc, 117);
        assert_eq!(stats.utxo_increase_actual, 0);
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
        assert_eq!(stats.height, 150);
        assert_eq!(stats.subsidy, 2_500_000_000);
        assert_eq!(stats.txs, 1);
        assert_eq!(stats.ins, 0);
        assert_eq!(stats.outs, 2);
        assert_eq!(stats.total_out, 0);
        assert_eq!(stats.totalfee, 0);
        assert_eq!(stats.utxo_increase, 2);
        assert_eq!(stats.utxo_size_inc, spendable_size + unspendable_size);
        assert_eq!(stats.utxo_increase_actual, 1);
        assert_eq!(stats.utxo_size_inc_actual, spendable_size);
        assert_eq!(stats.feerate_percentiles, [0, 0, 0, 0, 0]);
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

        assert_eq!(stats.txs, 3);
        assert_eq!(stats.ins, 3);
        assert_eq!(stats.outs, 5);
        assert_eq!(stats.subsidy, 5_000_000_000);
        assert_eq!(stats.total_out, 14_500);
        assert_eq!(stats.totalfee, 3_500);
        assert_eq!(stats.avgfee, 1_750);
        assert_eq!(stats.minfee, 1_000);
        assert_eq!(stats.maxfee, 2_500);
        assert_eq!(stats.medianfee, 1_750);
        assert_eq!(stats.total_size, tx1_size + tx2_size);
        assert_eq!(stats.total_weight, tx1_weight + tx2_weight);
        assert_eq!(stats.avgtxsize, (tx1_size + tx2_size) / 2);
        assert_eq!(stats.mintxsize, tx1_size.min(tx2_size));
        assert_eq!(stats.maxtxsize, tx1_size.max(tx2_size));
        assert_eq!(stats.mediantxsize, (tx1_size + tx2_size) / 2);
        assert_eq!(stats.swtxs, 1);
        assert_eq!(stats.swtotal_size, tx2_size);
        assert_eq!(stats.swtotal_weight, tx2_weight);
        assert_eq!(stats.avgfeerate, 3_500 * 4 / (tx1_weight + tx2_weight));
        assert_eq!(stats.minfeerate, tx1_feerate.min(tx2_feerate));
        assert_eq!(stats.maxfeerate, tx1_feerate.max(tx2_feerate));

        let p2pkh_utxo = super::txout_utxo_size(p2pkh.len()).unwrap();
        let p2wpkh_utxo = super::txout_utxo_size(p2wpkh.len()).unwrap();
        let op_ret_utxo = super::txout_utxo_size(op_ret.len()).unwrap();
        assert_eq!(stats.utxo_increase, 2);
        assert_eq!(
            stats.utxo_size_inc,
            p2wpkh_utxo + p2pkh_utxo + p2wpkh_utxo + op_ret_utxo + p2wpkh_utxo
                - p2pkh_utxo
                - p2wpkh_utxo
                - p2wpkh_utxo
        );
        assert_eq!(stats.utxo_increase_actual, 1);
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
        let mut scores = vec![(100, 100), (10, 400), (50, 300), (20, 200)];
        let percentiles = super::calculate_percentiles_by_weight(&mut scores, 1_000).unwrap();
        assert_eq!(percentiles, [10, 10, 20, 50, 50]);

        let mut single = vec![(42, 333)];
        let single_percentiles = super::calculate_percentiles_by_weight(&mut single, 333).unwrap();
        assert_eq!(single_percentiles, [42, 42, 42, 42, 42]);

        let mut uneven = vec![(5, 1), (15, 2)];
        let uneven_percentiles = super::calculate_percentiles_by_weight(&mut uneven, 3).unwrap();
        assert_eq!(uneven_percentiles, [5, 5, 15, 15, 15]);

        let mut even_vals = vec![10, 1, 2, 100];
        assert_eq!(
            super::calculate_truncated_median(&mut even_vals).unwrap(),
            6
        );

        let mut odd_vals = vec![100, 1, 7];
        assert_eq!(super::calculate_truncated_median(&mut odd_vals).unwrap(), 7);

        let mut empty_vals = Vec::new();
        assert_eq!(
            super::calculate_truncated_median(&mut empty_vals).unwrap(),
            0
        );
    }

    #[test]
    fn stat_selection_filtering_and_validation() {
        let all = super::StatSelection::parse(None).unwrap();
        assert_eq!(all, super::StatSelection::ALL);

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
    fn compute_block_stats_rejects_missing_undo_and_negative_fee() {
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
        let raw = build_raw_block(header, &[coinbase, tx]);
        let info = header_info(header, 1, header.time, 2);

        assert_eq!(
            super::compute_block_stats(&raw, Vec::new(), info, network),
            Err("Undo data does not have a spent output")
        );

        let underfunded = vec![(
            crate::transaction::NonNullOutPoint::new(prev).unwrap(),
            forest_coin(1_000, p2pkh),
        )];
        assert_eq!(
            super::compute_block_stats(&raw, underfunded, info, network),
            Err("Transaction fee is negative")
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
        assert!(detail_text.contains("feerate_percentiles"));
    }
}
