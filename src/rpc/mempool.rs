const RPC_VERIFY_REJECTED: i64 = -26;

const RPC_VERIFY_ALREADY_IN_UTXO_SET: i64 = -27;

const FEE_RATE_SAT_PER_KVB_MAX_DEFAULT: i64 = crate::transaction::COIN / 10;

const AMOUNT_DECIMALS: i64 = 8;

const AMOUNT_DIGITS_MAX: usize = 18;

const PACKAGE_COUNT_MAX: usize = crate::mempool_accept::PACKAGE_COUNT_MAX;

const PACKAGE_WEIGHT_MAX: usize = crate::mempool_accept::PACKAGE_WEIGHT_MAX;

const OPCODE_MAX: u8 = 0xb9;

const _: () = assert!(PACKAGE_COUNT_MAX == 25);
const _: () = assert!(PACKAGE_WEIGHT_MAX == 404_000);
const _: () = assert!(PACKAGE_WEIGHT_MAX >= crate::policy::STANDARD_TX_WEIGHT_MAX);

type Hash = crate::mempool::Hash;

type Transaction = crate::transaction::Transaction;

const MAX_FEE_RATE_ARG: super::HelpArg = super::HelpArg {
    name: "maxfeerate",
    aliases: &[],
    arg_type: "numeric or string",
    requirement: super::Requirement::Optional { default: "0.10" },
    description: "Reject transactions with a fee rate above this value in BTC/kvB. 0 accepts any fee rate",
};

const ESTIMATE_SMART_FEE_ARGS: [super::HelpArg; 2] = [
    super::HelpArg {
        name: "conf_target",
        aliases: &[],
        arg_type: "numeric",
        requirement: super::Requirement::Required,
        description: "The confirmation target in blocks, from 1 through 1008",
    },
    super::HelpArg {
        name: "estimate_mode",
        aliases: &[],
        arg_type: "string",
        requirement: super::Requirement::Optional {
            default: "\"economical\"",
        },
        description: "The fee estimate mode: \"unset\", \"economical\" or \"conservative\"",
    },
];

const GET_MEMPOOL_ENTRY_ARGS: [super::HelpArg; 1] = [super::HelpArg {
    name: "txid",
    aliases: &[],
    arg_type: "string",
    requirement: super::Requirement::Required,
    description: "The transaction id as 64 hexadecimal digits. It must be in the mempool",
}];

const GET_MEMPOOL_RELATIVES_ARGS: [super::HelpArg; 2] = [
    super::HelpArg {
        name: "txid",
        aliases: &[],
        arg_type: "string",
        requirement: super::Requirement::Required,
        description: "The transaction id as 64 hexadecimal digits. It must be in the mempool",
    },
    super::HelpArg {
        name: "verbose",
        aliases: &[],
        arg_type: "boolean",
        requirement: super::Requirement::Optional { default: "false" },
        description: "true for a JSON object with each entry, false for an array of transaction ids",
    },
];

const GET_ORPHAN_TXS_ARGS: [super::HelpArg; 1] = [super::HelpArg {
    name: "verbosity",
    aliases: &[],
    arg_type: "numeric",
    requirement: super::Requirement::Optional { default: "0" },
    description: "0 for transaction ids, 1 for transaction metadata, or 2 for transaction metadata and raw hex",
}];

const GET_TX_SPENDING_PREVOUT_ARGS: [super::HelpArg; 1] = [super::HelpArg {
    name: "outputs",
    aliases: &[],
    arg_type: "json array",
    requirement: super::Requirement::Required,
    description: "The transaction outputs to check, as objects with \"txid\" and \"vout\"",
}];

const GET_RAW_MEMPOOL_ARGS: [super::HelpArg; 2] = [
    super::HelpArg {
        name: "verbose",
        aliases: &[],
        arg_type: "boolean",
        requirement: super::Requirement::Optional { default: "false" },
        description: "true for a JSON object with each entry, false for an array of transaction ids",
    },
    super::HelpArg {
        name: "mempool_sequence",
        aliases: &[],
        arg_type: "boolean",
        requirement: super::Requirement::Optional { default: "false" },
        description: "If verbose=false, returns a JSON object with transaction list and mempool sequence number attached",
    },
];

const IMPORT_MEMPOOL_ARGS: [super::HelpArg; 2] = [
    super::HelpArg {
        name: "filepath",
        aliases: &[],
        arg_type: "string",
        requirement: super::Requirement::Required,
        description: "The mempool file to load, inside --datadir",
    },
    super::HelpArg {
        name: "options",
        aliases: &[],
        arg_type: "json object",
        requirement: super::Requirement::Optional { default: "{}" },
        description: "Options: use_current_time (default true), apply_fee_delta_priority (default false, unsupported when true), apply_unbroadcast_set (default false), broadcast_transactions (default false)",
    },
];

const MAX_BURN_AMOUNT_ARG: super::HelpArg = super::HelpArg {
    name: "maxburnamount",
    aliases: &[],
    arg_type: "numeric or string",
    requirement: super::Requirement::Optional { default: "0.00" },
    description: "Reject transactions with an unspendable output above this value in BTC",
};

const SEND_RAW_TRANSACTION_ARGS: [super::HelpArg; 3] = [
    super::HelpArg {
        name: "hexstring",
        aliases: &[],
        arg_type: "string",
        requirement: super::Requirement::Required,
        description: "The raw transaction in hex",
    },
    MAX_FEE_RATE_ARG,
    MAX_BURN_AMOUNT_ARG,
];

const SUBMIT_PACKAGE_ARGS: [super::HelpArg; 3] = [
    super::HelpArg {
        name: "package",
        aliases: &[],
        arg_type: "json array",
        requirement: super::Requirement::Required,
        description: "The raw transactions in hex, from 1 through 25, with each parent before its children",
    },
    MAX_FEE_RATE_ARG,
    MAX_BURN_AMOUNT_ARG,
];

const TEST_MEMPOOL_ACCEPT_ARGS: [super::HelpArg; 2] = [
    super::HelpArg {
        name: "rawtxs",
        aliases: &[],
        arg_type: "json array",
        requirement: super::Requirement::Required,
        description: "The raw transactions in hex, from 1 through 25, with each parent before its children",
    },
    MAX_FEE_RATE_ARG,
];

macro_rules! entry_help_fields {
    () => {
        "\"vsize\": n,                     (numeric) The virtual transaction size
  \"weight\": n,                    (numeric) The transaction weight
  \"time\": n,                      (numeric) When the transaction entered the mempool, in UNIX epoch seconds
  \"height\": n,                    (numeric) The block height when the transaction entered the mempool
  \"descendantcount\": n,           (numeric) The number of in-mempool descendants, including this one
  \"descendantsize\": n,            (numeric) The virtual size of in-mempool descendants, including this one
  \"ancestorcount\": n,             (numeric) The number of in-mempool ancestors, including this one
  \"ancestorsize\": n,              (numeric) The virtual size of in-mempool ancestors, including this one
  \"wtxid\": \"hex\",                 (string) The hash of the transaction with its witness
  \"chunkweight\": n,               (numeric) The weight of this transaction's chunk
  \"fees\": {
    \"base\": n,                    (numeric) The transaction fee in BTC
    \"modified\": n,                (numeric) The transaction fee with fee deltas used for mining priority in BTC
    \"ancestor\": n,                (numeric) The fees of in-mempool ancestors, including this one, in BTC
    \"descendant\": n,              (numeric) The fees of in-mempool descendants, including this one, in BTC
    \"chunk\": n                    (numeric) The fees of this transaction's chunk in BTC
  },
  \"depends\": [ \"hex\", ... ],      (json array) The unconfirmed transactions that this one spends
  \"spentby\": [ \"hex\", ... ],      (json array) The unconfirmed transactions that spend this one
  \"bip125-replaceable\": bool,     (boolean) Whether this transaction or an ancestor signals BIP125 replaceability
  \"unbroadcast\": bool             (boolean) Whether no peer has asked for this local transaction yet"
    };
}

pub(super) const ESTIMATE_SMART_FEE_HELP: super::HelpEntry = super::HelpEntry {
    category: super::HelpCategory::Util,
    name: "estimatesmartfee",
    synopsis: "estimatesmartfee conf_target ( \"estimate_mode\" )",
    description: "Estimates the fee rate that a transaction needs to begin confirmation within conf_target blocks.",
    args: &ESTIMATE_SMART_FEE_ARGS,
    result: "\
{
  \"feerate\": n,                   (numeric, optional) The estimated fee rate in BTC/kvB
  \"errors\": [ \"str\", ... ],       (json array, optional) Errors met during the estimate
  \"blocks\": n                     (numeric) The confirmation target for which the estimate is valid
}",
};

pub(super) const GET_MEMPOOL_ANCESTORS_HELP: super::HelpEntry = super::HelpEntry {
    category: super::HelpCategory::Blockchain,
    name: "getmempoolancestors",
    synopsis: "getmempoolancestors \"txid\" ( verbose )",
    description: "Returns all in-mempool ancestors of a transaction.",
    args: &GET_MEMPOOL_RELATIVES_ARGS,
    result: concat!(
        "\
For verbose = false:
[ \"hex\", ... ]                      (json array) The ancestor transaction ids

For verbose = true, one entry for each ancestor transaction id:
{ \"hex\": {
  ",
        entry_help_fields!(),
        "\n}, ... }"
    ),
};

pub(super) const GET_MEMPOOL_CLUSTER_HELP: super::HelpEntry = super::HelpEntry {
    category: super::HelpCategory::Blockchain,
    name: "getmempoolcluster",
    synopsis: "getmempoolcluster \"txid\"",
    description: "Returns the cluster of a transaction in the mempool, split into mining-order chunks.",
    args: &GET_MEMPOOL_ENTRY_ARGS,
    result: "\
{
  \"clusterweight\": n,               (numeric) The total weight of the cluster
  \"txcount\": n,                     (numeric) The number of transactions in the cluster
  \"chunks\": [                       (json array) The chunks in mining order
    {
      \"chunkfee\": n,                (numeric) The total fee of the chunk in BTC
      \"chunkweight\": n,             (numeric) The total weight of the chunk
      \"txs\": [ \"hex\", ... ]         (json array) The transaction ids in the chunk
    },
    ...
  ]
}",
};

pub(super) const GET_MEMPOOL_DESCENDANTS_HELP: super::HelpEntry = super::HelpEntry {
    category: super::HelpCategory::Blockchain,
    name: "getmempooldescendants",
    synopsis: "getmempooldescendants \"txid\" ( verbose )",
    description: "Returns all in-mempool descendants of a transaction.",
    args: &GET_MEMPOOL_RELATIVES_ARGS,
    result: concat!(
        "\
For verbose = false:
[ \"hex\", ... ]                      (json array) The descendant transaction ids

For verbose = true, one entry for each descendant transaction id:
{ \"hex\": {
  ",
        entry_help_fields!(),
        "\n}, ... }"
    ),
};

pub(super) const GET_MEMPOOL_ENTRY_HELP: super::HelpEntry = super::HelpEntry {
    category: super::HelpCategory::Blockchain,
    name: "getmempoolentry",
    synopsis: "getmempoolentry \"txid\"",
    description: "Returns the mempool data of one transaction.",
    args: &GET_MEMPOOL_ENTRY_ARGS,
    result: concat!("{\n  ", entry_help_fields!(), "\n}"),
};

pub(super) const GET_MEMPOOL_FEERATE_DIAGRAM_HELP: super::HelpEntry = super::HelpEntry {
    category: super::HelpCategory::Blockchain,
    name: "getmempoolfeeratediagram",
    synopsis: "getmempoolfeeratediagram",
    description: "Returns the cumulative weight and fee points of the mempool chunks in mining order.",
    args: &[],
    result: "\
[                                 (json array) Cumulative points starting at (0, 0)
  {
    \"weight\": n,                  (numeric) Cumulative weight up to this point
    \"fee\": n                      (numeric) Cumulative fee up to this point in BTC
  },
  ...
]",
};

pub(super) const GET_TX_SPENDING_PREVOUT_HELP: super::HelpEntry = super::HelpEntry {
    category: super::HelpCategory::Blockchain,
    name: "gettxspendingprevout",
    synopsis: "gettxspendingprevout [{\"txid\":\"hex\",\"vout\":n},...]",
    description: "Returns the mempool transaction, if any, that spends each given output.",
    args: &GET_TX_SPENDING_PREVOUT_ARGS,
    result: "\
[                                 (json array) One result for each output, in the same order
  {
    \"txid\": \"hex\",                (string) The transaction id of the checked output
    \"vout\": n,                    (numeric) The vout value of the checked output
    \"spendingtxid\": \"hex\"         (string, optional) The transaction id of the mempool spender
  },
  ...
]",
};

pub(super) const GET_MEMPOOL_INFO_HELP: super::HelpEntry = super::HelpEntry {
    category: super::HelpCategory::Blockchain,
    name: "getmempoolinfo",
    synopsis: "getmempoolinfo",
    description: "Returns the state of the transaction mempool.",
    args: &[],
    result: "\
{
  \"loaded\": true,                 (boolean) Always true: elo loads the mempool before it serves RPC
  \"size\": n,                      (numeric) The transaction count
  \"bytes\": n,                     (numeric) The sum of the virtual transaction sizes
  \"usage\": n,                     (numeric) The memory in use, in bytes
  \"total_fee\": n,                 (numeric) The sum of the fees in BTC
  \"maxmempool\": n,                (numeric) The memory limit, in bytes
  \"mempoolminfee\": n,             (numeric) The lowest fee rate that the mempool accepts, in BTC/kvB
  \"minrelaytxfee\": n,             (numeric) The lowest fee rate that the node relays, in BTC/kvB
  \"incrementalrelayfee\": n,       (numeric) The fee rate step for mempool limiting and replacement, in BTC/kvB
  \"unbroadcastcount\": n,          (numeric) The number of local transactions that no peer has asked for yet
  \"fullrbf\": true,                (boolean) Replacement does not need a BIP125 signal
  \"permitbaremultisig\": true,     (boolean) Bare multisig outputs are standard
  \"maxdatacarriersize\": n,        (numeric) The most bytes that OP_RETURN outputs can use
  \"limitclustercount\": n,         (numeric) The most transactions in a cluster
  \"limitclustersize\": n,          (numeric) The largest cluster, in virtual bytes
  \"optimal\": bool                 (boolean) Whether the mempool is in a known-optimal order
}",
};

pub(super) const GET_ORPHAN_TXS_HELP: super::HelpEntry = super::HelpEntry {
    category: super::HelpCategory::Blockchain,
    name: "getorphantxs",
    synopsis: "getorphantxs ( verbosity )",
    description: "Returns transactions waiting in the orphanage for missing parents.",
    args: &GET_ORPHAN_TXS_ARGS,
    result: "\
For verbosity = 0:
[ \"hex\", ... ]                      (json array) The orphan transaction ids

For verbosity = 1 or 2:
[
  {
    \"txid\": \"hex\",                  (string) The transaction id
    \"wtxid\": \"hex\",                 (string) The hash of the transaction with its witness
    \"bytes\": n,                     (numeric) The serialized transaction size in bytes
    \"vsize\": n,                     (numeric) The virtual transaction size
    \"weight\": n,                    (numeric) The transaction weight
    \"entry\": n,                     (numeric) When the orphan entered, in UNIX epoch seconds
    \"expiration\": n,                (numeric) When the orphan expires, in UNIX epoch seconds
    \"from\": [ n, ... ],             (json array) The peer ids that announced this orphan
    \"hex\": \"hex\"                    (string, optional) Raw serialized transaction hex (verbosity 2)
  },
  ...
]",
};

pub(super) const GET_RAW_MEMPOOL_HELP: super::HelpEntry = super::HelpEntry {
    category: super::HelpCategory::Blockchain,
    name: "getrawmempool",
    synopsis: "getrawmempool ( verbose mempool_sequence )",
    description: "Returns the transactions in the mempool, the best fee rate first.",
    args: &GET_RAW_MEMPOOL_ARGS,
    result: concat!(
        "\
For verbose = false and mempool_sequence = false:
[ \"hex\", ... ]                      (json array) The transaction ids

For verbose = false and mempool_sequence = true:
{
  \"txids\": [ \"hex\", ... ],          (json array) The transaction ids
  \"mempool_sequence\": n             (numeric) The mempool sequence value
}

For verbose = true, one entry for each transaction id:
{ \"hex\": {
  ",
        entry_help_fields!(),
        "\n}, ... }"
    ),
};

pub(super) const IMPORT_MEMPOOL_HELP: super::HelpEntry = super::HelpEntry {
    category: super::HelpCategory::Blockchain,
    name: "importmempool",
    synopsis: "importmempool \"filepath\" ( options )",
    description: "Imports a mempool file from inside --datadir into the live mempool. Requires --datadir and a node that has completed initial block download.",
    args: &IMPORT_MEMPOOL_ARGS,
    result: "{}                                (json object) An empty object on success",
};

pub(super) const SAVE_MEMPOOL_HELP: super::HelpEntry = super::HelpEntry {
    category: super::HelpCategory::Blockchain,
    name: "savemempool",
    synopsis: "savemempool",
    description: "Dumps the mempool to disk under --datadir. Requires --datadir.",
    args: &[],
    result: "\
{
  \"filename\": \"str\"                 (string) The file path to which the mempool was written
}",
};

pub(super) const SEND_RAW_TRANSACTION_HELP: super::HelpEntry = super::HelpEntry {
    category: super::HelpCategory::Rawtransactions,
    name: "sendrawtransaction",
    synopsis: "sendrawtransaction \"hexstring\" ( maxfeerate maxburnamount )",
    description: "Submits a raw transaction to the mempool and announces it to the peers that relay transactions.",
    args: &SEND_RAW_TRANSACTION_ARGS,
    result: "\"hex\"    (string) The transaction id",
};

pub(super) const SUBMIT_PACKAGE_HELP: super::HelpEntry = super::HelpEntry {
    category: super::HelpCategory::Rawtransactions,
    name: "submitpackage",
    synopsis: "submitpackage [\"rawtx\",...] ( maxfeerate maxburnamount )",
    description: "Submits a package of raw transactions to the mempool and announces accepted transactions to peers.",
    args: &SUBMIT_PACKAGE_ARGS,
    result: "\
{
  \"package_msg\": \"str\",             (string) \"success\" or the package failure reason
  \"tx-results\": {                   (json object) Per-transaction results keyed by wtxid
    \"wtxid\": {
      \"txid\": \"hex\",                (string) The transaction id
      \"other-wtxid\": \"hex\",         (string, optional) Existing mempool wtxid with the same txid
      \"vsize\": n,                   (numeric, optional) The virtual transaction size
      \"fees\": {                     (json object, optional) Present when accepted or in mempool
        \"base\": n,                  (numeric) The transaction fee in BTC
        \"effective-feerate\": n,     (numeric, optional) The effective fee rate in BTC/kvB
        \"effective-includes\": [ \"hex\", ... ] (json array, optional) Included wtxids
      },
      \"error\": \"str\"                (string, optional) Present when rejected
    }
  },
  \"replaced-transactions\": [ \"hex\", ... ] (json array, optional) Replaced mempool txids
}",
};

pub(super) const TEST_MEMPOOL_ACCEPT_HELP: super::HelpEntry = super::HelpEntry {
    category: super::HelpCategory::Rawtransactions,
    name: "testmempoolaccept",
    synopsis: "testmempoolaccept [\"rawtx\",...] ( maxfeerate )",
    description: "Returns whether the mempool would accept the raw transactions. The mempool does not change.",
    args: &TEST_MEMPOOL_ACCEPT_ARGS,
    result: "\
[                                 (json array) One result for each transaction, in the same order
  {
    \"txid\": \"hex\",                (string) The transaction id
    \"wtxid\": \"hex\",               (string) The hash of the transaction with its witness
    \"package-error\": \"str\",       (string, optional) Why the list is not a valid package
    \"allowed\": bool,              (boolean, optional) Absent when an earlier failure stopped the check
    \"vsize\": n,                   (numeric, optional) The virtual transaction size
    \"fees\": {                     (json object, optional) Present when allowed is true
      \"base\": n,                  (numeric) The transaction fee in BTC
      \"effective-feerate\": n,     (numeric) The fee rate in BTC/kvB
      \"effective-includes\": [ \"hex\" ] (json array) The wtxids whose fees and sizes are in effective-feerate
    },
    \"reject-reason\": \"str\",       (string, optional) Present when allowed is false
    \"reject-details\": \"str\"       (string, optional) Present when allowed is false and details exist
  },
  ...
]",
};

fn hash_value(hash: Hash) -> crate::json::Value {
    crate::json::Value::String(crate::chain::hash_display(hash).to_string())
}

pub(crate) fn hashes_value(hashes: impl IntoIterator<Item = Hash>) -> crate::json::Value {
    crate::json::Value::Array(hashes.into_iter().map(hash_value).collect())
}

fn sorted_hashes_value(hashes: &[Hash]) -> crate::json::Value {
    let mut texts: Vec<String> = hashes
        .iter()
        .map(|&hash| crate::chain::hash_display(hash).to_string())
        .collect();
    texts.sort_unstable();
    crate::json::Value::Array(texts.into_iter().map(crate::json::Value::String).collect())
}

fn count_value(count: usize) -> crate::json::Value {
    crate::json::Value::unsigned(super::usize_to_u64(count))
}

pub(super) fn rate_value(sat_per_kvb: u64) -> crate::json::Value {
    crate::json::Value::btc_amount(i64::try_from(sat_per_kvb).unwrap_or(i64::MAX))
}

pub(crate) fn entry_json(entry: &crate::mempool::EntryInfo) -> crate::json::Value {
    super::object([
        ("vsize", count_value(entry.virtual_size)),
        ("weight", count_value(entry.weight)),
        ("time", crate::json::Value::unsigned(entry.time)),
        ("height", count_value(entry.height)),
        ("descendantcount", count_value(entry.descendants.count)),
        (
            "descendantsize",
            count_value(entry.descendants.virtual_size),
        ),
        ("ancestorcount", count_value(entry.ancestors.count)),
        ("ancestorsize", count_value(entry.ancestors.virtual_size)),
        ("wtxid", hash_value(entry.wtxid)),
        (
            "chunkweight",
            crate::json::Value::integer(i64::from(entry.chunk.size)),
        ),
        (
            "fees",
            super::object([
                ("base", crate::json::Value::btc_amount(entry.fee_sats)),
                (
                    "modified",
                    crate::json::Value::btc_amount(entry.modified_fee_sats),
                ),
                (
                    "ancestor",
                    crate::json::Value::btc_amount(entry.ancestors.fee_sats),
                ),
                (
                    "descendant",
                    crate::json::Value::btc_amount(entry.descendants.fee_sats),
                ),
                ("chunk", crate::json::Value::btc_amount(entry.chunk.fee)),
            ]),
        ),
        ("depends", sorted_hashes_value(&entry.depends)),
        ("spentby", sorted_hashes_value(&entry.spent_by)),
        (
            "bip125-replaceable",
            crate::json::Value::Bool(entry.is_replaceable),
        ),
        (
            "unbroadcast",
            crate::json::Value::Bool(entry.is_unbroadcast),
        ),
    ])
}

pub(crate) fn info_json(info: crate::mempool::Info) -> crate::json::Value {
    let cluster_weight = usize::try_from(crate::txgraph::CLUSTER_WEIGHT_MAX).unwrap_or(0);
    super::object([
        ("loaded", crate::json::Value::Bool(true)),
        ("size", count_value(info.total.count)),
        ("bytes", count_value(info.total.virtual_size)),
        ("usage", count_value(info.memory_bytes)),
        (
            "total_fee",
            crate::json::Value::btc_amount(info.total.fee_sats),
        ),
        ("maxmempool", count_value(info.memory_bytes_max)),
        ("mempoolminfee", rate_value(info.min_sat_per_kvb)),
        (
            "minrelaytxfee",
            rate_value(crate::policy::MIN_RELAY_FEE_SAT_PER_KVB),
        ),
        (
            "incrementalrelayfee",
            rate_value(crate::policy::INCREMENTAL_RELAY_FEE_SAT_PER_KVB),
        ),
        ("unbroadcastcount", count_value(info.unbroadcast_count)),
        ("fullrbf", crate::json::Value::Bool(true)),
        ("permitbaremultisig", crate::json::Value::Bool(true)),
        (
            "maxdatacarriersize",
            count_value(crate::policy::OP_RETURN_RELAY_MAX),
        ),
        (
            "limitclustercount",
            count_value(crate::cluster_linearize::CLUSTER_COUNT_MAX),
        ),
        (
            "limitclustersize",
            count_value(cluster_weight / crate::transaction::WITNESS_SCALE_FACTOR),
        ),
        ("optimal", crate::json::Value::Bool(info.is_optimal)),
    ])
}

pub(super) fn parse_amount(text: &str) -> Option<i64> {
    let (mantissa, exponent) = match text.split_once(['e', 'E']) {
        Some((mantissa, exponent)) => (mantissa, exponent.parse::<i64>().ok()?),
        None => (text, 0),
    };
    let (is_negative, magnitude) = match mantissa.strip_prefix('-') {
        Some(magnitude) => (true, magnitude),
        None => (false, mantissa),
    };
    let (whole, fraction) = magnitude.split_once('.').unwrap_or((magnitude, ""));
    let is_digits = |digits: &str| digits.bytes().all(|byte| byte.is_ascii_digit());
    let has_empty_fraction = fraction.is_empty() && magnitude.contains('.');
    let has_leading_zero = whole.len() > 1 && whole.starts_with('0');
    if whole.is_empty()
        || has_empty_fraction
        || has_leading_zero
        || !is_digits(whole)
        || !is_digits(fraction)
    {
        return None;
    }
    let digits = format!("{whole}{fraction}");
    let significant = digits.trim_start_matches('0');
    let trimmed = significant.trim_end_matches('0');
    if trimmed.is_empty() {
        return Some(0);
    }
    if trimmed.len() > AMOUNT_DIGITS_MAX {
        return None;
    }
    let zeros = i64::try_from(significant.len() - trimmed.len()).ok()?;
    let fraction_length = i64::try_from(fraction.len()).ok()?;
    let shift = exponent
        .checked_add(AMOUNT_DECIMALS)?
        .checked_add(zeros)?
        .checked_sub(fraction_length)?;
    let scale = 10_i64.checked_pow(u32::try_from(shift).ok()?)?;
    let satoshis = trimmed.parse::<i64>().ok()?.checked_mul(scale)?;
    Some(if is_negative { -satoshis } else { satoshis })
}

fn amount_param(value: Option<&crate::json::Value>, default: i64) -> Result<i64, super::RpcError> {
    let error = |message| super::RpcError::new(super::RPC_TYPE_ERROR, message);
    let Some(value) = value.filter(|value| !value.is_null()) else {
        return Ok(default);
    };
    let text = match value {
        crate::json::Value::Number(_) => value.to_json(),
        crate::json::Value::String(text) => text.clone(),
        _ => return Err(error("Amount is not a number or string")),
    };
    let satoshis = parse_amount(&text).ok_or_else(|| error("Invalid amount"))?;
    if (0..=crate::transaction::MONEY_MAX).contains(&satoshis) {
        Ok(satoshis)
    } else {
        Err(error("Amount out of range"))
    }
}

fn max_fee_rate_param(value: Option<&crate::json::Value>) -> Result<u64, super::RpcError> {
    let sat_per_kvb = amount_param(value, FEE_RATE_SAT_PER_KVB_MAX_DEFAULT)?;
    if sat_per_kvb >= crate::transaction::COIN {
        return Err(super::RpcError::new(
            super::RPC_INVALID_PARAMETER,
            "Fee rates larger than or equal to 1BTC/kvB are not accepted",
        ));
    }
    Ok(sat_per_kvb.unsigned_abs())
}

pub(super) fn decode_transaction(text: &str) -> Option<Transaction> {
    let raw = super::hex_bytes(text)?;
    let mut input = raw.as_slice();
    let transaction = <Transaction as crate::serialize::Decode>::decode(&mut input).ok()?;
    (input.is_empty() && !transaction.inputs().is_empty()).then_some(transaction)
}

fn has_valid_ops(mut script: &[u8]) -> bool {
    while !script.is_empty() {
        match crate::script::next_op(&mut script) {
            Some((opcode, data))
                if opcode <= OPCODE_MAX && data.len() <= crate::script::ELEMENT_SIZE_MAX => {}
            _ => return false,
        }
    }
    true
}

fn burns_more_than(transaction: &Transaction, satoshis_max: i64) -> bool {
    transaction.outputs().iter().any(|output| {
        let script = &output.script_pubkey;
        let is_burned = !crate::transaction::is_spendable_script(script) || !has_valid_ops(script);
        is_burned && output.value > satoshis_max
    })
}

fn package_error(transactions: &[Transaction]) -> Option<&'static str> {
    assert!(!transactions.is_empty());
    crate::mempool_accept::check_package(transactions)
        .err()
        .map(crate::mempool_accept::PackageError::name)
}

fn check_package_submission(
    transactions: &[Transaction],
    burn_max: i64,
) -> Result<(), super::RpcError> {
    assert!(!transactions.is_empty());
    assert!(transactions.len() <= PACKAGE_COUNT_MAX);
    if let Some((index, transaction)) = transactions
        .iter()
        .enumerate()
        .find(|(_, transaction)| burns_more_than(transaction, burn_max))
    {
        let txid = crate::chain::hash_display(transaction.txid());
        return Err(super::RpcError::new(
            super::RPC_VERIFY_ERROR,
            format!(
                "Unspendable output exceeds maximum configured by user (maxburnamount) at index {index} ({txid})"
            ),
        ));
    }
    if transactions.len() > 1 && !crate::mempool_accept::is_child_with_parents_tree(transactions) {
        return Err(super::RpcError::new(
            super::RPC_VERIFY_ERROR,
            "package topology disallowed. not child-with-parents or parents depend on each other.",
        ));
    }
    Ok(())
}

fn package_tx_result_json(result: &crate::mempool_accept::PackageTxResult) -> crate::json::Value {
    use crate::mempool_accept::PackageTxOutcome;
    let mut entries = vec![(String::from("txid"), hash_value(result.txid))];
    match &result.outcome {
        PackageTxOutcome::Accepted {
            tested,
            effective_fee_sats,
            effective_vsize,
            effective_includes,
        } => {
            assert!(*effective_vsize > 0);
            assert!(!effective_includes.is_empty());
            let effective_rate = crate::mempool::sat_per_kvb(*effective_fee_sats, *effective_vsize);
            let fees = super::object([
                (
                    "base",
                    crate::json::Value::btc_amount(tested.fee.satoshis()),
                ),
                ("effective-feerate", rate_value(effective_rate)),
                (
                    "effective-includes",
                    hashes_value(effective_includes.iter().copied()),
                ),
            ]);
            entries.push((String::from("vsize"), count_value(tested.virtual_size)));
            entries.push((String::from("fees"), fees));
        }
        PackageTxOutcome::AlreadyInMempool { tested } => {
            assert!(tested.virtual_size > 0);
            let fees = super::object([(
                "base",
                crate::json::Value::btc_amount(tested.fee.satoshis()),
            )]);
            entries.push((String::from("vsize"), count_value(tested.virtual_size)));
            entries.push((String::from("fees"), fees));
        }
        PackageTxOutcome::AlreadyInMempoolOtherWitness { other_wtxid } => {
            assert_ne!(*other_wtxid, result.wtxid);
            entries.push((String::from("other-wtxid"), hash_value(*other_wtxid)));
        }
        PackageTxOutcome::Rejected(reject) => {
            entries.push((
                String::from("error"),
                crate::json::Value::String(package_tx_reject_message(reject)),
            ));
        }
    }
    crate::json::Value::Object(entries)
}

pub(crate) fn package_tx_reject_message(reject: &crate::mempool_accept::PackageTxReject) -> String {
    match reject {
        crate::mempool_accept::PackageTxReject::Policy(reject) => reject.to_string(),
        crate::mempool_accept::PackageTxReject::FeeTooHigh(fee_too_high) => {
            fee_too_high_details(*fee_too_high)
        }
    }
}

pub(crate) fn package_result_json(
    result: &crate::mempool_accept::PackageResult,
) -> crate::json::Value {
    assert!(result.tx_results().len() <= PACKAGE_COUNT_MAX);
    assert!(!result.package_msg().is_empty());
    let tx_results = match result {
        crate::mempool_accept::PackageResult::Invalid { submitted, .. } => {
            let mut seen = std::collections::HashSet::with_capacity(submitted.len());
            let mut entries = Vec::with_capacity(submitted.len());
            for &crate::mempool_accept::SubmittedTx { txid, wtxid } in submitted {
                if seen.insert(wtxid) {
                    entries.push((
                        crate::chain::hash_display(wtxid).to_string(),
                        super::object([
                            ("txid", hash_value(txid)),
                            (
                                "error",
                                crate::json::Value::String(String::from("package-not-validated")),
                            ),
                        ]),
                    ));
                }
            }
            entries
        }
        crate::mempool_accept::PackageResult::Evaluated { tx_results, .. } => tx_results
            .iter()
            .map(|entry| {
                let wtxid = crate::chain::hash_display(entry.wtxid).to_string();
                (wtxid, package_tx_result_json(entry))
            })
            .collect(),
    };
    let entries = vec![
        (
            String::from("package_msg"),
            crate::json::Value::String(String::from(result.package_msg())),
        ),
        (
            String::from("tx-results"),
            crate::json::Value::Object(tx_results),
        ),
        (
            String::from("replaced-transactions"),
            hashes_value(result.replaced_transactions().iter().copied()),
        ),
    ];
    crate::json::Value::Object(entries)
}

fn orphan_verbosity_param(
    value: Option<&crate::json::Value>,
) -> Result<crate::tx_relay::OrphanVerbosity, super::RpcError> {
    use crate::tx_relay::OrphanVerbosity;
    let Some(value) = value.filter(|value| !value.is_null()) else {
        return Ok(OrphanVerbosity::Txids);
    };
    let raw = value.as_i64().ok_or_else(|| {
        super::RpcError::new(
            super::RPC_TYPE_ERROR,
            "JSON value is not an integer as expected",
        )
    })?;
    match raw {
        0 => Ok(OrphanVerbosity::Txids),
        1 => Ok(OrphanVerbosity::Metadata),
        2 => Ok(OrphanVerbosity::MetadataAndHex),
        _ => Err(super::RpcError::new(
            super::RPC_INVALID_PARAMETER,
            format!("Invalid verbosity value {raw}"),
        )),
    }
}

fn orphan_json(
    orphan: &crate::tx_relay::OrphanInfo,
    verbosity: crate::tx_relay::OrphanVerbosity,
) -> crate::json::Value {
    use crate::tx_relay::OrphanVerbosity;
    assert!(orphan.weight > 0);
    if verbosity == OrphanVerbosity::Txids {
        return hash_value(orphan.txid);
    }
    let from = orphan
        .from
        .iter()
        .map(|peer| crate::json::Value::unsigned(peer.get()))
        .collect();
    let mut entries = vec![
        (String::from("txid"), hash_value(orphan.txid)),
        (String::from("wtxid"), hash_value(orphan.wtxid)),
        (String::from("bytes"), count_value(orphan.bytes)),
        (String::from("vsize"), count_value(orphan.vsize)),
        (String::from("weight"), count_value(orphan.weight)),
        (
            String::from("entry"),
            crate::json::Value::unsigned(orphan.entry_unix),
        ),
        (
            String::from("expiration"),
            crate::json::Value::unsigned(orphan.expiration_unix),
        ),
        (String::from("from"), crate::json::Value::Array(from)),
    ];
    if verbosity == OrphanVerbosity::MetadataAndHex {
        let raw = orphan
            .raw
            .as_deref()
            .expect("raw bytes present for verbosity 2");
        entries.push((
            String::from("hex"),
            crate::json::Value::String(super::hex_lower(raw)),
        ));
    }
    crate::json::Value::Object(entries)
}

fn fee_too_high_details(fee_too_high: crate::mempool_accept::FeeTooHigh) -> String {
    let actual = rate_value(fee_too_high.sat_per_kvb()).to_json();
    let max = rate_value(fee_too_high.sat_per_kvb_max().get()).to_json();
    format!(
        "Fee rate {actual} BTC/kvB exceeds maximum configured by user (maxfeerate: {max} BTC/kvB)"
    )
}

fn test_json(
    test: Result<crate::mempool_accept::Tested, crate::mempool_accept::Reject>,
    wtxid: Hash,
    sat_per_kvb_max: u64,
) -> Vec<(String, crate::json::Value)> {
    use crate::mempool_accept::{Reject, Rule};
    let refused = |reason: String, details: Option<String>| {
        let mut entries = vec![
            (String::from("allowed"), crate::json::Value::Bool(false)),
            (
                String::from("reject-reason"),
                crate::json::Value::String(reason),
            ),
        ];
        if let Some(details) = details {
            entries.push((
                String::from("reject-details"),
                crate::json::Value::String(details),
            ));
        }
        entries
    };
    let tested = match test {
        Ok(tested) => tested,
        Err(Reject::Rule(Rule::MissingInputs)) => {
            return refused(String::from("missing-inputs"), None);
        }
        Err(reject) => {
            return refused(reject.reason(), Some(reject.to_string()));
        }
    };
    if let Err(fee_too_high) = crate::mempool_accept::FeeTooHigh::check_base(
        tested,
        std::num::NonZeroU64::new(sat_per_kvb_max),
    ) {
        return refused(
            String::from("max-fee-exceeded"),
            Some(fee_too_high_details(fee_too_high)),
        );
    }
    let fees = super::object([
        (
            "base",
            crate::json::Value::btc_amount(tested.fee.satoshis()),
        ),
        (
            "effective-feerate",
            rate_value(tested.effective_sat_per_kvb()),
        ),
        ("effective-includes", hashes_value([wtxid])),
    ]);
    vec![
        (String::from("allowed"), crate::json::Value::Bool(true)),
        (String::from("vsize"), count_value(tested.virtual_size)),
        (String::from("fees"), fees),
    ]
}

fn mempool_error(error: &crate::mempool::Error) -> super::RpcError {
    super::RpcError::new(super::RPC_INTERNAL_ERROR, format!("Mempool error: {error}"))
}

fn fault_error(fault: crate::mempool_accept::Fault) -> super::RpcError {
    use crate::mempool_accept::Fault;
    match fault {
        Fault::Storage(error) => {
            super::RpcError::new(super::RPC_INTERNAL_ERROR, format!("Storage error: {error}"))
        }
        Fault::Mempool(error) => mempool_error(&error),
    }
}

fn accept_error(error: crate::mempool_accept::Error) -> super::RpcError {
    use crate::mempool_accept::{Error, Reject, Rule};
    match error {
        Error::Reject(reject @ Reject::Rule(Rule::MissingInputs)) => {
            super::RpcError::new(super::RPC_VERIFY_ERROR, reject.to_string())
        }
        Error::Reject(reject) => super::RpcError::new(RPC_VERIFY_REJECTED, reject.to_string()),
        Error::Fault(fault) => fault_error(fault),
    }
}

fn send_error(error: crate::mempool_accept::SendError) -> super::RpcError {
    use crate::mempool_accept::SendError;
    match error {
        SendError::Accept(error) => accept_error(error),
        SendError::Confirmed => super::RpcError::new(
            RPC_VERIFY_ALREADY_IN_UTXO_SET,
            "Transaction outputs already in utxo set",
        ),
        SendError::FeeTooHigh(fee_too_high) => {
            super::RpcError::new(super::RPC_VERIFY_ERROR, fee_too_high_details(fee_too_high))
        }
    }
}

fn package_param(
    value: Option<&crate::json::Value>,
    param_name: &str,
) -> Result<Vec<Transaction>, super::RpcError> {
    assert!(!param_name.is_empty());
    let value = value.ok_or_else(|| {
        super::RpcError::new(
            super::RPC_MISC_ERROR,
            format!("Missing parameter: {param_name}"),
        )
    })?;
    let crate::json::Value::Array(items) = value else {
        return Err(super::RpcError::new(
            super::RPC_TYPE_ERROR,
            "JSON value is not an array as expected",
        ));
    };
    if !(1..=PACKAGE_COUNT_MAX).contains(&items.len()) {
        return Err(super::RpcError::new(
            super::RPC_INVALID_PARAMETER,
            format!("Array must contain between 1 and {PACKAGE_COUNT_MAX} transactions."),
        ));
    }
    let decode = |(index, item)| {
        let text = super::parse_str_param(item)?;
        decode_transaction(text).ok_or_else(|| {
            super::RpcError::new(
                super::RPC_DESERIALIZATION_ERROR,
                format!(
                    "TX decode failed at index {index}. Make sure the tx has at least one input."
                ),
            )
        })
    };
    let decoded: Result<Vec<Transaction>, super::RpcError> =
        items.iter().enumerate().map(decode).collect();
    let decoded = decoded?;
    assert_eq!(decoded.len(), items.len());
    Ok(decoded)
}

fn relatives_json(relatives: crate::mempool_desk::MempoolRelatives) -> crate::json::Value {
    match relatives {
        crate::mempool_desk::MempoolRelatives::Txids(txids) => {
            assert!(txids.len() < crate::cluster_linearize::CLUSTER_COUNT_MAX);
            sorted_hashes_value(&txids)
        }
        crate::mempool_desk::MempoolRelatives::Entries(entries) => {
            assert!(entries.len() < crate::cluster_linearize::CLUSTER_COUNT_MAX);
            let mut items: Vec<(String, crate::json::Value)> = entries
                .iter()
                .map(|entry| {
                    let txid = crate::chain::hash_display(entry.txid).to_string();
                    (txid, entry_json(entry))
                })
                .collect();
            items.sort_unstable_by(|(left, _), (right, _)| left.cmp(right));
            crate::json::Value::Object(items)
        }
    }
}

fn cluster_json(cluster: crate::mempool::ClusterInfo) -> crate::json::Value {
    let weight = cluster.weight();
    let tx_count = cluster.tx_count();
    assert!(weight > 0);
    assert!(tx_count > 0);
    let chunks: Vec<crate::json::Value> = cluster
        .chunks()
        .iter()
        .map(|chunk| {
            let chunk_weight = chunk.weight();
            assert!(chunk_weight > 0);
            assert!(!chunk.txids().is_empty());
            super::object([
                ("chunkfee", crate::json::Value::btc_amount(chunk.fee_sats())),
                ("chunkweight", crate::json::Value::unsigned(chunk_weight)),
                ("txs", hashes_value(chunk.txids().iter().copied())),
            ])
        })
        .collect();
    assert!(!chunks.is_empty());
    super::object([
        ("clusterweight", crate::json::Value::unsigned(weight)),
        ("txcount", count_value(tx_count)),
        ("chunks", crate::json::Value::Array(chunks)),
    ])
}

fn feerate_diagram_json(points: Vec<crate::mempool::DiagramPoint>) -> crate::json::Value {
    assert!(!points.is_empty());
    assert_eq!(
        points[0],
        crate::mempool::DiagramPoint {
            weight: 0,
            fee_sats: 0,
        }
    );
    crate::json::Value::Array(
        points
            .into_iter()
            .map(|point| {
                super::object([
                    ("weight", crate::json::Value::unsigned(point.weight)),
                    ("fee", crate::json::Value::btc_amount(point.fee_sats)),
                ])
            })
            .collect(),
    )
}

fn parse_outpoint_object(
    value: &crate::json::Value,
) -> Result<crate::transaction::OutPoint, super::RpcError> {
    let crate::json::Value::Object(entries) = value else {
        return Err(super::RpcError::new(
            super::RPC_TYPE_ERROR,
            "JSON value is not an object as expected",
        ));
    };
    let mut txid_value = None;
    let mut vout_value = None;
    for (key, field) in entries {
        let slot = match key.as_str() {
            "txid" => &mut txid_value,
            "vout" => &mut vout_value,
            _ => {
                return Err(super::RpcError::new(
                    super::RPC_INVALID_PARAMETER,
                    format!("Unexpected key {key}"),
                ));
            }
        };
        if slot.is_some() {
            return Err(super::RpcError::new(
                super::RPC_INVALID_PARAMETER,
                format!("Duplicate key: {key}"),
            ));
        }
        *slot = Some(field);
    }
    assert!(entries.len() <= 2);
    let txid_field = txid_value
        .ok_or_else(|| super::RpcError::new(super::RPC_INVALID_PARAMETER, "Missing key: txid"))?;
    let txid = super::parse_hash_argument("txid", super::parse_str_param(txid_field)?)?;
    let vout_field = vout_value
        .ok_or_else(|| super::RpcError::new(super::RPC_INVALID_PARAMETER, "Missing key: vout"))?;
    let vout_i64 = vout_field.as_i64().ok_or_else(|| {
        super::RpcError::new(
            super::RPC_TYPE_ERROR,
            "JSON value is not an integer as expected",
        )
    })?;
    if vout_i64 < 0 {
        return Err(super::RpcError::new(
            super::RPC_INVALID_PARAMETER,
            "Invalid parameter, vout cannot be negative",
        ));
    }
    let vout = u32::try_from(vout_i64).map_err(|_| {
        super::RpcError::new(
            super::RPC_INVALID_PARAMETER,
            "Invalid parameter, vout out of range",
        )
    })?;
    Ok(crate::transaction::OutPoint { txid, vout })
}

fn spending_prevouts_param(
    value: Option<&crate::json::Value>,
) -> Result<Vec<crate::transaction::OutPoint>, super::RpcError> {
    let value = value
        .ok_or_else(|| super::RpcError::new(super::RPC_MISC_ERROR, "Missing parameter: outputs"))?;
    let crate::json::Value::Array(items) = value else {
        return Err(super::RpcError::new(
            super::RPC_TYPE_ERROR,
            "JSON value is not an array as expected",
        ));
    };
    if items.is_empty() {
        return Err(super::RpcError::new(
            super::RPC_INVALID_PARAMETER,
            "Invalid parameter, outputs are missing",
        ));
    }
    let outputs_max = crate::mempool::SPENDING_PREVOUTS_MAX;
    if items.len() > outputs_max {
        return Err(super::RpcError::new(
            super::RPC_INVALID_PARAMETER,
            format!("Array must contain at most {outputs_max} outputs."),
        ));
    }
    let mut outpoints = Vec::with_capacity(items.len());
    for item in items {
        outpoints.push(parse_outpoint_object(item)?);
    }
    assert!(!outpoints.is_empty());
    assert!(outpoints.len() <= outputs_max);
    assert_eq!(outpoints.len(), items.len());
    Ok(outpoints)
}

fn not_in_mempool() -> super::RpcError {
    super::RpcError::new(
        super::RPC_INVALID_ADDRESS_OR_KEY,
        "Transaction not in mempool",
    )
}

fn estimate_mode_param(
    value: Option<&crate::json::Value>,
) -> Result<crate::fee_estimator::Mode, super::RpcError> {
    use crate::fee_estimator::Mode;
    let Some(value) = value.filter(|value| !value.is_null()) else {
        return Ok(Mode::Economical);
    };
    match super::parse_str_param(value)?.to_ascii_lowercase().as_str() {
        "unset" | "economical" => Ok(Mode::Economical),
        "conservative" => Ok(Mode::Conservative),
        _ => Err(super::RpcError::new(
            super::RPC_INVALID_PARAMETER,
            "Invalid estimate_mode parameter, must be one of: \"unset\", \"economical\", \"conservative\"",
        )),
    }
}

const IMPORT_MEMPOOL_OPTIONS_MAX: usize = 4;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RawMempoolMode {
    Txids,
    TxidsWithSequence,
    Verbose,
}

fn parse_raw_mempool_mode(
    verbose_value: Option<&crate::json::Value>,
    sequence_value: Option<&crate::json::Value>,
) -> Result<RawMempoolMode, super::RpcError> {
    let is_verbose = super::optional_bool_param(verbose_value)?.unwrap_or(false);
    let include_sequence = super::optional_bool_param(sequence_value)?.unwrap_or(false);
    match (is_verbose, include_sequence) {
        (true, true) => Err(super::RpcError::new(
            super::RPC_INVALID_PARAMETER,
            "Verbose results cannot contain mempool sequence values. (hint: set \"verbose=false\")",
        )),
        (true, false) => Ok(RawMempoolMode::Verbose),
        (false, true) => Ok(RawMempoolMode::TxidsWithSequence),
        (false, false) => Ok(RawMempoolMode::Txids),
    }
}

fn map_import_mempool_error(error: crate::mempool_desk::ImportError) -> super::RpcError {
    match error {
        crate::mempool_desk::ImportError::InitialBlockDownload => super::RpcError::new(
            super::RPC_CLIENT_IN_INITIAL_DOWNLOAD,
            "Can only import the mempool after the block download and sync is done.",
        ),
        crate::mempool_desk::ImportError::Storage(error) => super::RpcError::new(
            super::RPC_INTERNAL_ERROR,
            format!("Failed to import mempool: {error}"),
        ),
    }
}

fn parse_import_mempool_options(
    value: Option<&crate::json::Value>,
) -> Result<crate::mempool_accept::ImportOptions, super::RpcError> {
    let mut options = crate::mempool_accept::ImportOptions::default();
    let Some(value) = value.filter(|value| !value.is_null()) else {
        return Ok(options);
    };
    let crate::json::Value::Object(entries) = value else {
        return Err(super::RpcError::new(
            super::RPC_TYPE_ERROR,
            "JSON value is not an object as expected",
        ));
    };
    let mut seen_use_current_time = false;
    let mut seen_apply_fee_delta_priority = false;
    let mut seen_apply_unbroadcast_set = false;
    let mut seen_broadcast_transactions = false;
    for (key, field_value) in entries {
        let seen = match key.as_str() {
            "use_current_time" => &mut seen_use_current_time,
            "apply_fee_delta_priority" => &mut seen_apply_fee_delta_priority,
            "apply_unbroadcast_set" => &mut seen_apply_unbroadcast_set,
            "broadcast_transactions" => &mut seen_broadcast_transactions,
            other => {
                return Err(super::RpcError::new(
                    super::RPC_INVALID_PARAMETER,
                    format!("Unexpected key {other}"),
                ));
            }
        };
        if *seen {
            return Err(super::RpcError::new(
                super::RPC_INVALID_PARAMETER,
                format!("Duplicate key: {key}"),
            ));
        }
        *seen = true;
        match key.as_str() {
            "use_current_time" => {
                if let Some(flag) = super::optional_bool_param(Some(field_value))? {
                    options.use_current_time = flag;
                }
            }
            "apply_fee_delta_priority" => {
                if super::optional_bool_param(Some(field_value))?.unwrap_or(false) {
                    return Err(super::RpcError::new(
                        super::RPC_INVALID_PARAMETER,
                        "apply_fee_delta_priority is not supported by elo's mempool.dat format",
                    ));
                }
            }
            "apply_unbroadcast_set" => {
                if let Some(flag) = super::optional_bool_param(Some(field_value))? {
                    options.apply_unbroadcast_set = flag;
                }
            }
            "broadcast_transactions" => {
                if let Some(flag) = super::optional_bool_param(Some(field_value))? {
                    options.broadcast_transactions = flag;
                }
            }
            _ => unreachable!("key was validated above"),
        }
    }
    assert!(entries.len() <= IMPORT_MEMPOOL_OPTIONS_MAX);
    Ok(options)
}

impl super::Server {
    pub(super) async fn estimate_smart_fee(
        &self,
        params: super::Params,
    ) -> Result<crate::json::Value, super::RpcError> {
        let [target_value, mode_value] = super::take_params(params, &ESTIMATE_SMART_FEE_ARGS)?;
        let target = target_value
            .ok_or_else(|| {
                super::RpcError::new(super::RPC_MISC_ERROR, "Missing parameter: conf_target")
            })?
            .as_i64()
            .ok_or_else(|| {
                super::RpcError::new(
                    super::RPC_TYPE_ERROR,
                    "JSON value is not an integer as expected",
                )
            })?;
        let target_max = crate::fee_estimator::TARGET_MAX;
        let target = usize::try_from(target)
            .ok()
            .filter(|target| (1..=target_max).contains(target))
            .ok_or_else(|| {
                super::RpcError::new(
                    super::RPC_INVALID_PARAMETER,
                    format!("Invalid conf_target, must be between 1 and {target_max}"),
                )
            })?;
        let mode = estimate_mode_param(mode_value.as_ref())?;
        let estimate = self
            .chain
            .estimate_fee(target, mode, crate::net::clock())
            .await
            .map_err(super::chain_unavailable)?;
        let first = match estimate.sat_per_kvb {
            Some(rate) => ("feerate", rate_value(rate.get())),
            None => (
                "errors",
                crate::json::Value::Array(vec![crate::json::Value::String(String::from(
                    "Insufficient data or no feerate found",
                ))]),
            ),
        };
        Ok(super::object([
            first,
            ("blocks", count_value(estimate.target)),
        ]))
    }

    pub(super) async fn get_mempool_info(&self) -> Result<crate::json::Value, super::RpcError> {
        self.chain
            .mempool_info(crate::net::clock())
            .await
            .map(info_json)
            .map_err(super::chain_unavailable)
    }

    pub(super) async fn get_mempool_entry(
        &self,
        params: super::Params,
    ) -> Result<crate::json::Value, super::RpcError> {
        let [txid_value] = super::take_params(params, &GET_MEMPOOL_ENTRY_ARGS)?;
        let txid = super::require_hash_param(txid_value.as_ref(), "txid")?;
        self.chain
            .mempool_entry(txid)
            .await
            .map_err(super::chain_unavailable)?
            .map_err(|error| mempool_error(&error))?
            .map(|entry| entry_json(&entry))
            .ok_or_else(not_in_mempool)
    }

    pub(super) async fn get_mempool_ancestors(
        &self,
        params: super::Params,
    ) -> Result<crate::json::Value, super::RpcError> {
        let [txid_value, verbose_value] = super::take_params(params, &GET_MEMPOOL_RELATIVES_ARGS)?;
        let txid = super::require_hash_param(txid_value.as_ref(), "txid")?;
        let is_verbose = super::optional_bool_param(verbose_value.as_ref())?.unwrap_or(false);
        self.chain
            .mempool_ancestors(txid, is_verbose)
            .await
            .map_err(super::chain_unavailable)?
            .map_err(|error| mempool_error(&error))?
            .map(relatives_json)
            .ok_or_else(not_in_mempool)
    }

    pub(super) async fn get_mempool_descendants(
        &self,
        params: super::Params,
    ) -> Result<crate::json::Value, super::RpcError> {
        let [txid_value, verbose_value] = super::take_params(params, &GET_MEMPOOL_RELATIVES_ARGS)?;
        let txid = super::require_hash_param(txid_value.as_ref(), "txid")?;
        let is_verbose = super::optional_bool_param(verbose_value.as_ref())?.unwrap_or(false);
        self.chain
            .mempool_descendants(txid, is_verbose)
            .await
            .map_err(super::chain_unavailable)?
            .map_err(|error| mempool_error(&error))?
            .map(relatives_json)
            .ok_or_else(not_in_mempool)
    }

    pub(super) async fn get_mempool_cluster(
        &self,
        params: super::Params,
    ) -> Result<crate::json::Value, super::RpcError> {
        let [txid_value] = super::take_params(params, &GET_MEMPOOL_ENTRY_ARGS)?;
        let txid = super::require_hash_param(txid_value.as_ref(), "txid")?;
        self.chain
            .mempool_cluster(txid)
            .await
            .map_err(super::chain_unavailable)?
            .map_err(|error| mempool_error(&error))?
            .map(cluster_json)
            .ok_or_else(not_in_mempool)
    }

    pub(super) async fn get_mempool_feerate_diagram(
        &self,
    ) -> Result<crate::json::Value, super::RpcError> {
        self.chain
            .mempool_feerate_diagram()
            .await
            .map_err(super::chain_unavailable)?
            .map_err(|error| mempool_error(&error))
            .map(feerate_diagram_json)
    }

    pub(super) async fn get_tx_spending_prevout(
        &self,
        params: super::Params,
    ) -> Result<crate::json::Value, super::RpcError> {
        let [outputs_value] = super::take_params(params, &GET_TX_SPENDING_PREVOUT_ARGS)?;
        let outpoints = spending_prevouts_param(outputs_value.as_ref())?;
        let outpoints_count = outpoints.len();
        let spenders = self
            .chain
            .tx_spending_prevout(outpoints)
            .await
            .map_err(super::chain_unavailable)?;
        assert_eq!(spenders.len(), outpoints_count);
        let mut results = Vec::with_capacity(outpoints_count);
        for spent in spenders {
            let mut entries = vec![
                (String::from("txid"), hash_value(spent.outpoint.txid)),
                (
                    String::from("vout"),
                    crate::json::Value::unsigned(u64::from(spent.outpoint.vout)),
                ),
            ];
            if let Some(spending_txid) = spent.spending_txid {
                entries.push((String::from("spendingtxid"), hash_value(spending_txid)));
            }
            results.push(crate::json::Value::Object(entries));
        }
        assert_eq!(results.len(), outpoints_count);
        Ok(crate::json::Value::Array(results))
    }

    pub(super) async fn get_orphan_txs(
        &self,
        params: super::Params,
    ) -> Result<crate::json::Value, super::RpcError> {
        let [verbosity_value] = super::take_params(params, &GET_ORPHAN_TXS_ARGS)?;
        let verbosity = orphan_verbosity_param(verbosity_value.as_ref())?;
        let Some(controller) = self.peer_controller.as_ref() else {
            return Ok(crate::json::Value::Array(Vec::new()));
        };
        let orphans = controller
            .call(|reply| crate::peer_control::Command::OrphanTxs { verbosity, reply })
            .await
            .ok_or_else(|| {
                super::RpcError::new(super::RPC_INTERNAL_ERROR, "Peer control is unavailable")
            })?;
        Ok(crate::json::Value::Array(
            orphans
                .iter()
                .map(|orphan| orphan_json(orphan, verbosity))
                .collect(),
        ))
    }

    pub(super) async fn get_raw_mempool(
        &self,
        params: super::Params,
    ) -> Result<crate::json::Value, super::RpcError> {
        let [verbose_value, sequence_value] = super::take_params(params, &GET_RAW_MEMPOOL_ARGS)?;
        match parse_raw_mempool_mode(verbose_value.as_ref(), sequence_value.as_ref())? {
            RawMempoolMode::Txids => {
                let txids = self
                    .chain
                    .mempool_txids()
                    .await
                    .map_err(super::chain_unavailable)?
                    .map_err(|error| mempool_error(&error))?;
                Ok(hashes_value(txids))
            }
            RawMempoolMode::TxidsWithSequence => {
                let (txids, mempool_sequence) = self
                    .chain
                    .mempool_txids_with_sequence()
                    .await
                    .map_err(super::chain_unavailable)?
                    .map_err(|error| mempool_error(&error))?;
                Ok(super::object([
                    ("txids", hashes_value(txids)),
                    (
                        "mempool_sequence",
                        crate::json::Value::unsigned(mempool_sequence.get()),
                    ),
                ]))
            }
            RawMempoolMode::Verbose => {
                let entries = self
                    .chain
                    .mempool_entries()
                    .await
                    .map_err(super::chain_unavailable)?
                    .map_err(|error| mempool_error(&error))?;
                Ok(crate::json::Value::Object(
                    entries
                        .iter()
                        .map(|entry| {
                            let txid = crate::chain::hash_display(entry.txid).to_string();
                            (txid, entry_json(entry))
                        })
                        .collect(),
                ))
            }
        }
    }

    pub(super) async fn save_mempool(&self) -> Result<crate::json::Value, super::RpcError> {
        let Some(datadir) = self.snapshot_dir.clone() else {
            return Err(super::RpcError::new(
                super::RPC_INVALID_PARAMETER,
                "savemempool requires --datadir",
            ));
        };
        let save_guard = std::sync::Arc::clone(&self.mempool_save).lock_owned().await;
        let entries = self
            .chain
            .mempool_snapshot()
            .await
            .map_err(super::chain_unavailable)?
            .map_err(|error| mempool_error(&error))?;
        let entry_count = u64::try_from(entries.len()).expect("entry count fits in u64");
        let network = self.chain.network();
        let dir = datadir.join(network.dir_name());
        let (filename, report) = super::run_blocking(move || {
            let _guard = save_guard;
            std::fs::create_dir_all(&dir)?;
            let report = crate::mempool_persist::save(&dir, network, &entries)?;
            let canonical_dir = std::fs::canonicalize(&dir)?;
            Ok::<_, std::io::Error>((canonical_dir.join(crate::mempool_persist::FILENAME), report))
        })
        .await?
        .map_err(|error| {
            super::RpcError::new(
                super::RPC_MISC_ERROR,
                format!("Unable to dump mempool to disk: {error}"),
            )
        })?;
        assert!(filename.is_absolute());
        assert_eq!(report.saved + report.omitted, entry_count);
        Ok(super::object([(
            "filename",
            crate::json::Value::String(filename.to_string_lossy().into_owned()),
        )]))
    }

    pub(super) async fn import_mempool(
        &self,
        params: super::Params,
    ) -> Result<crate::json::Value, super::RpcError> {
        let [filepath_value, options_value] = super::take_params(params, &IMPORT_MEMPOOL_ARGS)?;
        if self
            .chain
            .snapshot()
            .is_initial_download(crate::net::clock())
        {
            return Err(map_import_mempool_error(
                crate::mempool_desk::ImportError::InitialBlockDownload,
            ));
        }
        let path_request = super::utxo::parse_datadir_path_request(
            self.snapshot_dir.as_deref(),
            filepath_value.as_ref(),
            super::utxo::DatadirPathKind::Mempool,
        )?;
        let options = parse_import_mempool_options(options_value.as_ref())?;
        let resolved = super::utxo::resolve_datadir_path(path_request).await?;
        let path = resolved.into_path_buf();
        let network = self.chain.network();
        let import_guard = std::sync::Arc::clone(&self.mempool_import)
            .lock_owned()
            .await;
        let (import_guard, load_result) = super::run_blocking(move || {
            let loaded = crate::mempool_persist::load_path(&path, network);
            (import_guard, loaded)
        })
        .await?;
        let entries = match load_result {
            Ok(crate::mempool_persist::LoadResult::Loaded(entries)) => entries,
            Ok(crate::mempool_persist::LoadResult::Missing) => {
                return Err(super::RpcError::new(
                    super::RPC_INVALID_PARAMETER,
                    "Failed to open mempool file from disk",
                ));
            }
            Ok(crate::mempool_persist::LoadResult::Corrupt(error)) => {
                return Err(super::RpcError::new(
                    super::RPC_DESERIALIZATION_ERROR,
                    format!("Failed to deserialize mempool file: {}", error.reason()),
                ));
            }
            Err(error) => {
                return Err(super::RpcError::new(
                    super::RPC_MISC_ERROR,
                    format!("Failed to read mempool file from disk: {error}"),
                ));
            }
        };
        assert!(entries.len() <= crate::mempool_persist::ENTRIES_MAX);
        let entry_count = u64::try_from(entries.len()).expect("entry count fits in u64");
        let report = self
            .chain
            .import_mempool(entries, options)
            .await
            .map_err(super::chain_unavailable)?
            .map_err(map_import_mempool_error)?;
        drop(import_guard);
        assert_eq!(
            report.loaded + report.expired + report.rejected + report.errors,
            entry_count
        );
        Ok(crate::json::Value::Object(Vec::new()))
    }

    pub(super) async fn send_raw_transaction(
        &self,
        params: super::Params,
    ) -> Result<crate::json::Value, super::RpcError> {
        let [hex_value, rate_value, burn_value] =
            super::take_params(params, &SEND_RAW_TRANSACTION_ARGS)?;
        let sat_per_kvb_max = max_fee_rate_param(rate_value.as_ref())?;
        let burn_max = amount_param(burn_value.as_ref(), 0)?;
        let transaction = super::run_blocking(move || {
            let text = super::require_str_param(hex_value.as_ref(), "hexstring")?;
            decode_transaction(text).ok_or_else(|| {
                super::RpcError::new(
                    super::RPC_DESERIALIZATION_ERROR,
                    "TX decode failed. Make sure the tx has at least one input.",
                )
            })
        })
        .await??;
        if burns_more_than(&transaction, burn_max) {
            return Err(super::RpcError::new(
                super::RPC_VERIFY_ERROR,
                "Unspendable output exceeds maximum configured by user (maxburnamount)",
            ));
        }
        let txid = transaction.txid();
        self.chain
            .send_transaction(transaction, sat_per_kvb_max, crate::net::clock())
            .await
            .map_err(super::chain_unavailable)?
            .map(|_| hash_value(txid))
            .map_err(send_error)
    }

    pub(super) async fn submit_package(
        &self,
        params: super::Params,
    ) -> Result<crate::json::Value, super::RpcError> {
        let [package_value, rate_value, burn_value] =
            super::take_params(params, &SUBMIT_PACKAGE_ARGS)?;
        let sat_per_kvb_max = max_fee_rate_param(rate_value.as_ref())?;
        let burn_max = amount_param(burn_value.as_ref(), 0)?;
        let transactions = super::run_blocking(move || {
            let transactions = package_param(package_value.as_ref(), "package")?;
            check_package_submission(&transactions, burn_max)?;
            Ok(transactions)
        })
        .await??;
        let result = self
            .chain
            .submit_package(transactions, sat_per_kvb_max, true, crate::net::clock())
            .await
            .map_err(super::chain_unavailable)?
            .map_err(fault_error)?;
        Ok(package_result_json(&result))
    }

    pub(super) async fn test_mempool_accept(
        &self,
        params: super::Params,
    ) -> Result<crate::json::Value, super::RpcError> {
        let [transactions_value, rate_value] =
            super::take_params(params, &TEST_MEMPOOL_ACCEPT_ARGS)?;
        let sat_per_kvb_max = max_fee_rate_param(rate_value.as_ref())?;
        let transactions =
            super::run_blocking(move || package_param(transactions_value.as_ref(), "rawtxs"))
                .await??;
        let txids: Vec<Hash> = transactions.iter().map(Transaction::txid).collect();
        let wtxids: Vec<Hash> = transactions.iter().map(Transaction::wtxid).collect();
        let package_error = package_error(&transactions);
        let tests = match package_error {
            Some(_) => Vec::new(),
            None => self
                .chain
                .test_transactions(transactions, crate::net::clock())
                .await
                .map_err(super::chain_unavailable)?
                .map_err(fault_error)?,
        };
        let mut tests = tests.into_iter();
        let mut results = Vec::with_capacity(txids.len());
        for (txid, wtxid) in txids.into_iter().zip(wtxids) {
            let mut entries = vec![
                (String::from("txid"), hash_value(txid)),
                (String::from("wtxid"), hash_value(wtxid)),
            ];
            if let Some(error) = package_error {
                entries.push((
                    String::from("package-error"),
                    crate::json::Value::String(String::from(error)),
                ));
            }
            if let Some(test) = tests.next() {
                let fields = test_json(test, wtxid, sat_per_kvb_max);
                let is_allowed =
                    matches!(fields.first(), Some((_, crate::json::Value::Bool(true))));
                entries.extend(fields);
                if !is_allowed {
                    tests = Vec::new().into_iter();
                }
            }
            results.push(crate::json::Value::Object(entries));
        }
        Ok(crate::json::Value::Array(results))
    }
}

#[cfg(test)]
pub(super) mod tests {
    use super::super::tests::{
        basic_auth, field, has_field, ok_json, post, start_server, temp_cookie,
    };
    use crate::mempool_accept::support::{OP_TRUE, witness, witness_script_hash};

    const COIN_VALUE: i64 = 10_000_000;

    pub(in crate::rpc) struct Rpc {
        chain: crate::chain_owner::test_support::TestChain,
        pub(in crate::rpc) server: super::super::Server,
    }

    impl Rpc {
        pub(in crate::rpc) fn new() -> Rpc {
            Rpc::on(crate::chain_owner::test_support::TestChain::from_inner(
                crate::mempool_accept::support::core_chain(),
            ))
        }

        fn synced() -> Rpc {
            let now = u32::try_from(crate::net::clock()).unwrap();
            let rpc = Rpc::on(crate::chain_owner::test_support::TestChain::from_inner(
                crate::mempool_accept::support::core_chain_at(now),
            ));
            assert!(
                !rpc.chain
                    .handle
                    .snapshot()
                    .is_initial_download(crate::net::clock())
            );
            rpc
        }

        fn on(chain: crate::chain_owner::test_support::TestChain) -> Rpc {
            let server = start_server(&chain, temp_cookie("mempool")).unwrap();
            Rpc { chain, server }
        }

        fn reply(&self, method: &str, params: &str) -> crate::json::Value {
            let body =
                format!(r#"{{"jsonrpc":"2.0","id":1,"method":"{method}","params":{params}}}"#);
            ok_json(post(&self.server, Some(&basic_auth(&self.server)), &body))
        }

        pub(in crate::rpc) fn result(&self, method: &str, params: &str) -> String {
            let reply = self.reply(method, params);
            assert!(!has_field(&reply, "error"), "{method}: {reply:?}");
            field(&reply, "result").to_json()
        }

        pub(in crate::rpc) fn error(&self, method: &str, params: &str) -> (i64, String) {
            let reply = self.reply(method, params);
            let error = field(&reply, "error");
            (
                field(error, "code").as_i64().unwrap(),
                String::from(field(error, "message").as_str().unwrap()),
            )
        }
    }

    pub(in crate::rpc) fn output(value: i64) -> crate::transaction::TxOut {
        crate::transaction::TxOut {
            value,
            script_pubkey: witness_script_hash(&[OP_TRUE]),
        }
    }

    pub(in crate::rpc) fn coin(vout: u32) -> crate::transaction::OutPoint {
        let (_, hex) = crate::fixtures::mempool_accept::CONFIRMED[0];
        crate::transaction::OutPoint {
            txid: crate::fixtures::transaction(hex).txid(),
            vout,
        }
    }

    pub(in crate::rpc) fn spend(
        outpoints: &[crate::transaction::OutPoint],
        outputs: Vec<crate::transaction::TxOut>,
    ) -> super::Transaction {
        let inputs = outpoints
            .iter()
            .map(|&previous_output| crate::transaction::TxIn {
                previous_output,
                script_sig: Vec::new(),
                sequence: u32::MAX,
                witness: witness(&[vec![OP_TRUE]]),
            })
            .collect();
        super::Transaction::new(2, inputs, outputs, 0).unwrap()
    }

    pub(in crate::rpc) fn hex(transaction: &super::Transaction) -> String {
        let mut bytes = Vec::new();
        crate::serialize::Encode::encode(transaction, &mut bytes);
        crate::json::hex_lower(&bytes)
    }

    pub(in crate::rpc) fn txid(transaction: &super::Transaction) -> String {
        crate::chain::hash_display(transaction.txid()).to_string()
    }

    pub(in crate::rpc) fn error(code: i64, message: &str) -> (i64, String) {
        (code, String::from(message))
    }

    #[test]
    fn amounts_parse_to_exact_satoshis() {
        for (text, satoshis) in [
            ("0", Some(0)),
            ("0.0", Some(0)),
            ("0e99999", Some(0)),
            ("1", Some(100_000_000)),
            ("0.10", Some(10_000_000)),
            ("0.00000001", Some(1)),
            ("0.000000010", Some(1)),
            ("0.000000001", None),
            ("1e-8", Some(1)),
            ("1E-9", None),
            ("10e-9", Some(1)),
            ("2.5e1", Some(2_500_000_000)),
            ("-1", Some(-100_000_000)),
            ("21000000", Some(2_100_000_000_000_000)),
            ("92233720368.54775807", None),
            ("9223372036.85477580", Some(922_337_203_685_477_580)),
            ("1e11", None),
            ("1e9223372036854775807", None),
            ("1e-9223372036854775808", None),
            ("1e99999999999999999999", None),
            ("", None),
            ("-", None),
            (".5", None),
            ("5.", None),
            ("01", None),
            ("+1", None),
            ("1.2.3", None),
            ("1 ", None),
            ("0x1", None),
        ] {
            assert_eq!(super::parse_amount(text), satoshis, "{text:?}");
        }
    }

    #[test]
    fn burned_value_counts_for_scripts_that_no_one_can_spend() {
        let too_long_push = [&[0x4d, 0x09, 0x02], [0; 521].as_slice()].concat();
        let longest_push = [&[0x4d, 0x08, 0x02], [0; 520].as_slice()].concat();
        for (script_pubkey, is_burned) in [
            (vec![0x6a], true),
            (vec![0x6a, 1, 7], true),
            (vec![0xba], true),
            (vec![0x02, 0x51], true),
            (too_long_push, true),
            (longest_push, false),
            (vec![0xb9], false),
            (vec![OP_TRUE], false),
            (Vec::new(), false),
        ] {
            let burned = crate::transaction::TxOut {
                value: 5,
                script_pubkey,
            };
            let transaction = spend(&[coin(0)], vec![output(9), burned]);
            assert_eq!(super::burns_more_than(&transaction, 4), is_burned);
            assert!(!super::burns_more_than(&transaction, 5));
        }
    }

    #[test]
    fn package_rules_report_the_first_failure() {
        let parent = spend(&[coin(0)], vec![output(1_000)]);
        let child = spend(
            &[crate::transaction::OutPoint {
                txid: parent.txid(),
                vout: 0,
            }],
            vec![output(900)],
        );
        let rival = spend(&[coin(0)], vec![output(800)]);
        let large = |vout| spend(&[coin(vout)], vec![output(1); 1_200]);
        for (transactions, expected) in [
            (vec![parent.clone()], None),
            (vec![parent.clone(), child.clone()], None),
            (
                vec![child.clone(), parent.clone()],
                Some("package-not-sorted"),
            ),
            (
                vec![parent.clone(), parent.clone()],
                Some("package-contains-duplicates"),
            ),
            (
                vec![parent.clone(), child, rival],
                Some("conflict-in-package"),
            ),
            (vec![large(1), large(2)], Some("package-too-large")),
            (vec![large(1), parent], None),
        ] {
            assert_eq!(super::package_error(&transactions), expected);
        }
    }

    #[test]
    fn parameters_are_checked() {
        let rpc = Rpc::new();
        let valid = hex(&spend(&[coin(0)], vec![output(COIN_VALUE - 1_000)]));
        let many = vec!["\"00\""; super::PACKAGE_COUNT_MAX + 1].join(",");
        let zeros = "0".repeat(64);
        for (method, params, code, message) in [
            (
                "sendrawtransaction",
                String::from("[]"),
                -1,
                "Missing parameter: hexstring",
            ),
            (
                "sendrawtransaction",
                String::from(r#"["0"]"#),
                -22,
                "TX decode failed. Make sure the tx has at least one input.",
            ),
            (
                "sendrawtransaction",
                format!(r#"["{valid}00"]"#),
                -22,
                "TX decode failed. Make sure the tx has at least one input.",
            ),
            (
                "sendrawtransaction",
                format!(r#"["{valid}",1]"#),
                -8,
                "Fee rates larger than or equal to 1BTC/kvB are not accepted",
            ),
            (
                "sendrawtransaction",
                format!(r#"["{valid}",true]"#),
                -3,
                "Amount is not a number or string",
            ),
            (
                "sendrawtransaction",
                format!(r#"["{valid}","x"]"#),
                -3,
                "Invalid amount",
            ),
            (
                "sendrawtransaction",
                format!(r#"["{valid}",0,-1]"#),
                -3,
                "Amount out of range",
            ),
            (
                "sendrawtransaction",
                format!(r#"["{valid}",0,21000000.00000001]"#),
                -3,
                "Amount out of range",
            ),
            (
                "testmempoolaccept",
                String::from("[]"),
                -1,
                "Missing parameter: rawtxs",
            ),
            (
                "testmempoolaccept",
                String::from(r#"["00"]"#),
                -3,
                "JSON value is not an array as expected",
            ),
            (
                "testmempoolaccept",
                String::from("[[]]"),
                -8,
                "Array must contain between 1 and 25 transactions.",
            ),
            (
                "testmempoolaccept",
                format!("[[{many}]]"),
                -8,
                "Array must contain between 1 and 25 transactions.",
            ),
            (
                "testmempoolaccept",
                String::from(r#"[["00"]]"#),
                -22,
                "TX decode failed at index 0. Make sure the tx has at least one input.",
            ),
            (
                "testmempoolaccept",
                format!(r#"[["{valid}","deadbeef"]]"#),
                -22,
                "TX decode failed at index 1. Make sure the tx has at least one input.",
            ),
            (
                "getmempoolentry",
                format!(r#"["{zeros}"]"#),
                -5,
                "Transaction not in mempool",
            ),
            (
                "getrawmempool",
                String::from("[1]"),
                -3,
                "JSON value is not a boolean as expected",
            ),
            (
                "estimatesmartfee",
                String::from("[]"),
                -1,
                "Missing parameter: conf_target",
            ),
            (
                "estimatesmartfee",
                String::from(r#"["6"]"#),
                -3,
                "JSON value is not an integer as expected",
            ),
            (
                "estimatesmartfee",
                String::from("[0]"),
                -8,
                "Invalid conf_target, must be between 1 and 1008",
            ),
            (
                "estimatesmartfee",
                String::from("[1009]"),
                -8,
                "Invalid conf_target, must be between 1 and 1008",
            ),
            (
                "estimatesmartfee",
                String::from(r#"[6,"fast"]"#),
                -8,
                "Invalid estimate_mode parameter, must be one of: \"unset\", \"economical\", \"conservative\"",
            ),
        ] {
            assert_eq!(
                rpc.error(method, &params),
                error(code, message),
                "{method} {params}"
            );
        }
        assert_eq!(rpc.result("getrawmempool", "[]"), "[]");
        assert_eq!(rpc.result("getrawmempool", "[true]"), "{}");
        for params in ["[1]", "[1008,\"CONSERVATIVE\"]", "[2,null]"] {
            let estimate = rpc.result("estimatesmartfee", params);
            assert!(
                estimate.starts_with(
                    r#"{"errors":["Insufficient data or no feerate found"],"blocks":"#
                ),
                "{estimate}"
            );
        }
    }

    #[test]
    fn base_fee_limits_sends_and_modified_fee_limits_packages() {
        let rpc = Rpc::new();
        let delta = 50_000_000_i64;
        let boosted = spend(&[coin(0)], vec![output(COIN_VALUE - 1_000)]);
        let (raw, id) = (hex(&boosted), txid(&boosted));
        let vsize = boosted.weight().div_ceil(4);
        let boosted_rate =
            super::rate_value(crate::mempool::sat_per_kvb(1_000 + delta, vsize)).to_json();
        assert_eq!(
            rpc.result("prioritisetransaction", &format!(r#"["{id}",0,{delta}]"#)),
            "true"
        );
        let tested = rpc.result("testmempoolaccept", &format!(r#"[["{raw}"]]"#));
        assert!(tested.contains(r#""allowed":true"#), "{tested}");
        assert!(tested.contains(r#""base":0.00001000"#), "{tested}");
        assert!(
            tested.contains(&format!(r#""effective-feerate":{boosted_rate},"#)),
            "{tested}"
        );
        let capped = rpc.result("submitpackage", &format!(r#"[["{raw}"]]"#));
        assert!(
            capped.contains(&format!("Fee rate {boosted_rate} BTC/kvB exceeds maximum")),
            "{capped}"
        );
        let uncapped = rpc.result("submitpackage", &format!(r#"[["{raw}"],0]"#));
        assert!(uncapped.contains(r#""base":0.00001000"#), "{uncapped}");
        assert!(
            uncapped.contains(&format!(r#""effective-feerate":{boosted_rate},"#)),
            "{uncapped}"
        );

        let penalized = spend(&[coin(1)], vec![output(COIN_VALUE / 2)]);
        let (raw, id) = (hex(&penalized), txid(&penalized));
        let base_rate = super::rate_value(crate::mempool::sat_per_kvb(
            COIN_VALUE / 2,
            penalized.weight().div_ceil(4),
        ))
        .to_json();
        let delta = 1_000 - COIN_VALUE / 2;
        assert_eq!(
            rpc.result("prioritisetransaction", &format!(r#"["{id}",0,{delta}]"#)),
            "true"
        );
        let tested = rpc.result("testmempoolaccept", &format!(r#"[["{raw}"]]"#));
        assert!(
            tested.contains(r#""reject-reason":"max-fee-exceeded""#),
            "{tested}"
        );
        assert!(
            tested.contains(&format!("Fee rate {base_rate} BTC/kvB exceeds maximum")),
            "{tested}"
        );
        let mempool = rpc.result("getrawmempool", "[]");
        assert!(!mempool.contains(&id), "{mempool}");
    }

    #[test]
    fn a_test_leaves_the_mempool_empty_and_a_send_fills_it() {
        let rpc = Rpc::new();
        let transaction = spend(&[coin(0)], vec![output(COIN_VALUE - 1_000)]);
        let size = transaction.weight().div_ceil(4);
        let (raw, id) = (hex(&transaction), txid(&transaction));
        let wtxid = crate::chain::hash_display(transaction.wtxid()).to_string();

        let tests = rpc.result("testmempoolaccept", &format!(r#"[["{raw}"]]"#));
        let rate = crate::json::Value::btc_amount(1_000_000 / i64::try_from(size).unwrap());
        assert_eq!(
            tests,
            format!(
                r#"[{{"txid":"{id}","wtxid":"{wtxid}","allowed":true,"vsize":{size},"fees":{{"base":0.00001000,"effective-feerate":{},"effective-includes":["{wtxid}"]}}}}]"#,
                rate.to_json()
            )
        );
        assert_eq!(rpc.result("getrawmempool", "[]"), "[]");

        let raw_param = format!(r#"["{raw}"]"#);
        assert_eq!(
            rpc.result("sendrawtransaction", &raw_param),
            format!("\"{id}\"")
        );
        assert_eq!(
            rpc.result("sendrawtransaction", &raw_param),
            format!("\"{id}\"")
        );
        assert_eq!(
            rpc.result("getrawmempool", "[false]"),
            format!("[\"{id}\"]")
        );
        let entry = rpc.result("getmempoolentry", &format!(r#"["{id}"]"#));
        assert_eq!(
            rpc.result("getrawmempool", "[true]"),
            format!("{{\"{id}\":{entry}}}")
        );
        assert!(entry.contains(r#""unbroadcast":true"#), "{entry}");
        assert_eq!(
            rpc.result("getrawtransaction", &format!(r#"["{id}"]"#)),
            format!("\"{raw}\"")
        );
        let parent_v2 = rpc.result("getrawtransaction", &format!(r#"["{id}",2]"#));
        assert!(parent_v2.contains(r#""fee":0.00001000,"#), "{parent_v2}");
        assert!(
            parent_v2.contains(r#""prevout":{"generated":false,"height":101,"value":0.10000000,"#),
            "{parent_v2}"
        );
        assert!(!parent_v2.contains("\"blockhash\":"), "{parent_v2}");
        assert!(!parent_v2.contains("\"confirmations\":"), "{parent_v2}");
        assert!(!parent_v2.contains("\"in_active_chain\":"), "{parent_v2}");

        let unconfirmed = crate::transaction::OutPoint {
            txid: transaction.txid(),
            vout: 0,
        };
        let child = spend(
            &[coin(1), unconfirmed],
            vec![output(2 * COIN_VALUE - 3_000)],
        );
        let (child_raw, child_id) = (hex(&child), txid(&child));
        assert_eq!(
            rpc.result("sendrawtransaction", &format!(r#"["{child_raw}"]"#)),
            format!("\"{child_id}\"")
        );
        let child_v2 = rpc.result("getrawtransaction", &format!(r#"["{child_id}",2]"#));
        assert!(child_v2.contains(r#""fee":0.00002000,"#), "{child_v2}");
        let prevouts: Vec<&str> = child_v2
            .split(r#""prevout":"#)
            .skip(1)
            .filter_map(|rest| rest.split_once(r#""scriptPubKey""#))
            .map(|(prevout, _)| prevout)
            .collect();
        assert_eq!(
            prevouts,
            [
                r#"{"generated":false,"height":101,"value":0.10000000,"#,
                r#"{"generated":false,"height":0,"value":0.09999000,"#,
            ]
        );
        assert!(!child_v2.contains("\"blockhash\":"), "{child_v2}");
        assert!(!child_v2.contains("\"confirmations\":"), "{child_v2}");
        assert!(!child_v2.contains("\"in_active_chain\":"), "{child_v2}");
        let tests = rpc.result("testmempoolaccept", &format!(r#"[["{raw}"]]"#));
        assert_eq!(
            tests,
            format!(
                r#"[{{"txid":"{id}","wtxid":"{wtxid}","allowed":false,"reject-reason":"txn-already-in-mempool","reject-details":"txn-already-in-mempool"}}]"#
            )
        );
    }

    #[test]
    fn verbosity_2_reports_an_output_that_an_open_reorganization_took_away() {
        use crate::submission::support::{NETWORK, block_on, clock};
        let rpc = Rpc::on(crate::chain_owner::test_support::TestChain::new(NETWORK));
        let mut blocks: Vec<crate::block::Block> = Vec::new();
        for height in 1..=101 {
            let prev = blocks
                .last()
                .map_or(NETWORK.genesis(), |block| block.header);
            blocks.push(block_on(prev, height, 0, 0, Vec::new()));
        }
        let fork = blocks[100].header;
        let coinbase = blocks[0].transactions.as_ref().unwrap().first.txid();
        let parent_input = crate::transaction::TxIn {
            previous_output: crate::transaction::OutPoint {
                txid: coinbase,
                vout: 0,
            },
            script_sig: Vec::new(),
            sequence: u32::MAX,
            witness: witness(&[]),
        };
        let parent =
            super::Transaction::new(2, vec![parent_input], vec![output(COIN_VALUE)], 0).unwrap();
        blocks.push(block_on(fork, 102, 0, 0, vec![parent.clone()]));
        let headers: Vec<_> = blocks.iter().map(|block| block.header).collect();
        rpc.chain.extend_at(&headers, clock());
        rpc.chain.connect_range(1, &blocks);

        let spent = crate::transaction::OutPoint {
            txid: parent.txid(),
            vout: 0,
        };
        let child = spend(&[spent], vec![output(COIN_VALUE - 1_000)]);
        let (raw, id) = (hex(&child), txid(&child));
        rpc.result("sendrawtransaction", &format!(r#"["{raw}"]"#));
        let details = format!(r#"["{id}",2]"#);
        let before = rpc.result("getrawtransaction", &details);
        assert!(before.contains(r#""height":102,"#), "{before}");

        let replaced = block_on(fork, 102, 1, 0, vec![parent]);
        let longer = block_on(replaced.header, 103, 1, 0, Vec::new());
        let branch = crate::fixtures::headers_batch(&[replaced.header, longer.header]);
        let extended = rpc.chain.block_on(rpc.chain.handle.extend_on_locator(
            branch,
            clock(),
            crate::pow::Work::ZERO,
        ));
        assert!(matches!(
            extended.unwrap().unwrap(),
            Some(crate::chain::Extended::Reorged {
                fork_height: 101,
                ..
            })
        ));
        assert_eq!(
            rpc.result("getrawtransaction", &format!(r#"["{id}",0]"#)),
            format!("\"{raw}\"")
        );
        assert_eq!(
            rpc.error("getrawtransaction", &details),
            error(
                -32603,
                "An output that the transaction spends is not available during a chain reorganization. Try again."
            )
        );
        rpc.chain.connect_range(102, &[replaced, longer]);
        assert_eq!(rpc.result("getrawtransaction", &details), before);
    }

    #[test]
    fn send_keeps_both_limits_and_names_the_reason_of_a_refusal() {
        let rpc = Rpc::new();
        let costly_tx = spend(&[coin(0)], vec![output(COIN_VALUE / 2)]);
        let costly_vsize = costly_tx.weight().div_ceil(4);
        let costly_rate =
            super::rate_value(crate::mempool::sat_per_kvb(COIN_VALUE / 2, costly_vsize)).to_json();
        let costly_message = format!(
            "Fee rate {costly_rate} BTC/kvB exceeds maximum configured by user (maxfeerate: 0.10000000 BTC/kvB)"
        );
        let costly = hex(&costly_tx);
        let burned = crate::transaction::TxOut {
            value: 700,
            script_pubkey: vec![0x6a],
        };
        let burn = hex(&spend(
            &[coin(1)],
            vec![output(COIN_VALUE - 10_000), burned],
        ));
        let free_tx = spend(&[coin(2)], vec![output(COIN_VALUE)]);
        let free_min = crate::policy::min_relay_fee(free_tx.weight().div_ceil(4));
        let free_message = format!("min relay fee not met, 0 < {free_min}");
        let free = hex(&free_tx);
        let unknown = crate::transaction::OutPoint {
            txid: bitcoin_hashes::sha256d::Hash::from_byte_array([9; 32]),
            vout: 0,
        };
        let orphan = hex(&spend(&[unknown], vec![output(1_000)]));
        for (params, code, message) in [
            (format!(r#"["{costly}"]"#), -25, costly_message.as_str()),
            (
                format!(r#"["{burn}"]"#),
                -25,
                "Unspendable output exceeds maximum configured by user (maxburnamount)",
            ),
            (
                format!(r#"["{burn}",0,"0.00000699"]"#),
                -25,
                "Unspendable output exceeds maximum configured by user (maxburnamount)",
            ),
            (format!(r#"["{free}"]"#), -26, free_message.as_str()),
            (
                format!(r#"["{orphan}"]"#),
                -25,
                "bad-txns-inputs-missingorspent",
            ),
        ] {
            assert_eq!(
                rpc.error("sendrawtransaction", &params),
                error(code, message)
            );
        }
        assert_eq!(rpc.result("getrawmempool", "[]"), "[]");
        for (raw, suffix) in [
            (
                &costly,
                format!(
                    r#""reject-reason":"max-fee-exceeded","reject-details":"{costly_message}"}}]"#
                ),
            ),
            (
                &free,
                format!(
                    r#""reject-reason":"min relay fee not met","reject-details":"{free_message}"}}]"#
                ),
            ),
            (
                &orphan,
                String::from(r#""reject-reason":"missing-inputs"}]"#),
            ),
        ] {
            let tests = rpc.result("testmempoolaccept", &format!(r#"[["{raw}"]]"#));
            assert!(tests.ends_with(&suffix), "{tests}");
        }
        rpc.result("sendrawtransaction", &format!(r#"["{costly}",0]"#));
        rpc.result("sendrawtransaction", &format!(r#"["{burn}",0,0.000007]"#));
    }

    #[test]
    fn a_package_test_stops_at_the_first_refusal() {
        let rpc = Rpc::new();
        let parent = spend(&[coin(0)], vec![output(COIN_VALUE - 1_000)]);
        let child = |fee| {
            spend(
                &[crate::transaction::OutPoint {
                    txid: parent.txid(),
                    vout: 0,
                }],
                vec![output(COIN_VALUE - 1_000 - fee)],
            )
        };
        let other = spend(&[coin(1)], vec![output(COIN_VALUE - 1_000)]);
        let test = |transactions: &[&super::Transaction]| {
            let raws: Vec<String> = transactions
                .iter()
                .map(|transaction| format!("\"{}\"", hex(transaction)))
                .collect();
            let tests = rpc.result("testmempoolaccept", &format!("[[{}]]", raws.join(",")));
            let count = |text: &str| tests.matches(text).count();
            (
                count(r#""allowed":true"#),
                count(r#""allowed":false"#),
                count(r#""package-error":"package-not-sorted""#),
                count(r#""txid":"#),
            )
        };
        assert_eq!(test(&[&parent, &child(1_000), &other]), (3, 0, 0, 3));
        assert_eq!(test(&[&parent, &child(0), &other]), (1, 1, 0, 3));
        assert_eq!(test(&[&child(1_000), &parent]), (0, 0, 2, 2));
        assert_eq!(rpc.result("getrawmempool", "[]"), "[]");
    }

    #[test]
    fn a_refusal_has_the_reason_and_the_details_of_core() {
        use crate::mempool_accept::{Reject, RejectDetail};
        const SCRIPT_ERROR: &str =
            "Script evaluated without error but finished with a false/empty top stack element";
        let rpc = Rpc::new();
        let initial = spend(&[coin(0)], vec![output(COIN_VALUE - 2_000)]);
        rpc.result("sendrawtransaction", &format!(r#"["{}"]"#, hex(&initial)));

        let bumped = spend(&[coin(0)], vec![output(COIN_VALUE - 2_001)]);
        let relay_fee = crate::policy::min_relay_fee(bumped.weight().div_ceil(4));
        let details = format!("insufficient fee, 2001 < 2000 + {relay_fee}");
        let bumped = hex(&bumped);
        assert_eq!(
            rpc.error("sendrawtransaction", &format!(r#"["{bumped}"]"#)),
            error(-26, &details)
        );
        let tests = rpc.result("testmempoolaccept", &format!(r#"[["{bumped}"]]"#));
        let refused = format!(
            r#""allowed":false,"reject-reason":"insufficient fee","reject-details":"{details}"}}]"#
        );
        assert!(tests.ends_with(&refused), "{tests}");

        let truc_parent = super::Transaction::new(
            3,
            vec![crate::transaction::TxIn {
                previous_output: coin(1),
                script_sig: Vec::new(),
                sequence: u32::MAX,
                witness: witness(&[vec![OP_TRUE]]),
            }],
            vec![output(COIN_VALUE - 2_000)],
            0,
        )
        .unwrap();
        rpc.result(
            "sendrawtransaction",
            &format!(r#"["{}"]"#, hex(&truc_parent)),
        );
        let truc_child = spend(
            &[crate::transaction::OutPoint {
                txid: truc_parent.txid(),
                vout: 0,
            }],
            vec![output(COIN_VALUE - 4_000)],
        );
        let truc_details = format!(
            "TRUC-violation, version 2 transaction cannot spend version 3 unconfirmed parent {}",
            txid(&truc_parent)
        );
        let truc_child_hex = hex(&truc_child);
        assert_eq!(
            rpc.error("sendrawtransaction", &format!(r#"["{truc_child_hex}"]"#)),
            error(-26, &truc_details)
        );
        let tests = rpc.result("testmempoolaccept", &format!(r#"[["{truc_child_hex}"]]"#));
        let refused = format!(
            r#""allowed":false,"reject-reason":"TRUC-violation","reject-details":"{truc_details}"}}]"#
        );
        assert!(tests.ends_with(&refused), "{tests}");

        let dusty_with_fee = super::Transaction::new(
            3,
            vec![crate::transaction::TxIn {
                previous_output: coin(2),
                script_sig: Vec::new(),
                sequence: u32::MAX,
                witness: witness(&[vec![OP_TRUE]]),
            }],
            vec![
                output(COIN_VALUE - 1_000),
                crate::transaction::TxOut {
                    value: 0,
                    script_pubkey: vec![crate::script::OP_1, 0x02, 0x4e, 0x73],
                },
            ],
            0,
        )
        .unwrap();
        let dust_details = format!(
            "dust, ephemeral dust output {}:1 requires 0 fee, got 1000",
            txid(&dusty_with_fee)
        );
        let dusty_with_fee_hex = hex(&dusty_with_fee);
        assert_eq!(
            rpc.error(
                "sendrawtransaction",
                &format!(r#"["{dusty_with_fee_hex}"]"#)
            ),
            error(-26, &dust_details)
        );
        let tests = rpc.result(
            "testmempoolaccept",
            &format!(r#"[["{dusty_with_fee_hex}"]]"#),
        );
        let refused = format!(
            r#""allowed":false,"reject-reason":"dust","reject-details":"{dust_details}"}}]"#
        );
        assert!(tests.ends_with(&refused), "{tests}");

        let policy_script = format!("mempool-script-verify-flag-failed ({SCRIPT_ERROR})");
        let consensus_script = format!("block-script-verify-flag-failed ({SCRIPT_ERROR})");
        for (reject, reason, details) in [
            (
                Reject::Detailed(RejectDetail::BelowMempoolMinFee {
                    fee_sats: 100,
                    fee_sats_min: 250,
                }),
                "mempool min fee not met",
                "mempool min fee not met, 100 < 250",
            ),
            (
                Reject::PolicyScript(crate::script::ScriptError::EvalFalse),
                policy_script.as_str(),
                policy_script.as_str(),
            ),
            (
                Reject::ConsensusScript(crate::script::ScriptError::EvalFalse),
                consensus_script.as_str(),
                consensus_script.as_str(),
            ),
        ] {
            let wtxid = bitcoin_hashes::sha256d::Hash::from_byte_array([1; 32]);
            let fields = super::test_json(Err(reject), wtxid, 10_000_000);
            assert_eq!(
                crate::json::Value::Object(fields).to_json(),
                format!(
                    r#"{{"allowed":false,"reject-reason":"{reason}","reject-details":"{details}"}}"#
                )
            );
        }
    }

    fn anchor_pair(lock_time: u32, child_fee: i64) -> (super::Transaction, super::Transaction) {
        let dusty = super::Transaction::new(
            3,
            vec![crate::transaction::TxIn {
                previous_output: coin(0),
                script_sig: Vec::new(),
                sequence: u32::MAX,
                witness: witness(&[vec![OP_TRUE]]),
            }],
            vec![
                output(COIN_VALUE),
                crate::transaction::TxOut {
                    value: 0,
                    script_pubkey: vec![crate::script::OP_1, 0x02, 0x4e, 0x73],
                },
            ],
            lock_time,
        )
        .unwrap();
        let sweep = super::Transaction::new(
            3,
            vec![
                crate::transaction::TxIn {
                    previous_output: crate::transaction::OutPoint {
                        txid: dusty.txid(),
                        vout: 0,
                    },
                    script_sig: Vec::new(),
                    sequence: u32::MAX,
                    witness: witness(&[vec![OP_TRUE]]),
                },
                crate::transaction::TxIn {
                    previous_output: crate::transaction::OutPoint {
                        txid: dusty.txid(),
                        vout: 1,
                    },
                    script_sig: Vec::new(),
                    sequence: u32::MAX,
                    witness: witness(&[]),
                },
            ],
            vec![output(COIN_VALUE - child_fee)],
            0,
        )
        .unwrap();
        (dusty, sweep)
    }

    #[test]
    fn testmempoolaccept_checks_the_parent_fee_even_when_the_child_pays_for_both() {
        let rpc = Rpc::new();
        let (dusty, sweep) = anchor_pair(0, 5_000);
        let dusty_min_fee = crate::policy::min_relay_fee(dusty.weight().div_ceil(4));
        let details = format!("min relay fee not met, 0 < {dusty_min_fee}");
        let tests = rpc.result(
            "testmempoolaccept",
            &format!(r#"[["{}","{}"]]"#, hex(&dusty), hex(&sweep)),
        );
        let expected = format!(
            r#"[{{"txid":"{}","wtxid":"{}","allowed":false,"reject-reason":"min relay fee not met","reject-details":"{details}"}},{{"txid":"{}","wtxid":"{}"}}]"#,
            txid(&dusty),
            crate::chain::hash_display(dusty.wtxid()),
            txid(&sweep),
            crate::chain::hash_display(sweep.wtxid()),
        );
        assert_eq!(tests, expected);
        assert_eq!(rpc.result("getrawmempool", "[]"), "[]");
    }

    #[test]
    fn a_replacement_must_spend_the_mempool_parents_dust() {
        let rpc = Rpc::new();
        let (dusty, sweep) = anchor_pair(0, 5_000);
        let skips_dust = super::Transaction::new(
            3,
            vec![crate::transaction::TxIn {
                previous_output: crate::transaction::OutPoint {
                    txid: dusty.txid(),
                    vout: 0,
                },
                script_sig: Vec::new(),
                sequence: u32::MAX,
                witness: witness(&[vec![OP_TRUE]]),
            }],
            vec![output(COIN_VALUE - 10_000)],
            0,
        )
        .unwrap();
        let missing_dust_details = format!(
            "missing-ephemeral-spends, unspent ephemeral dust output {}:1",
            txid(&dusty)
        );
        let reply = rpc.reply(
            "submitpackage",
            &format!(r#"[["{}","{}"]]"#, hex(&dusty), hex(&skips_dust)),
        );
        let results = field(field(&reply, "result"), "tx-results");
        let child = crate::chain::hash_display(skips_dust.wtxid()).to_string();
        assert_eq!(
            field(field(results, &child), "error").as_str(),
            Some(missing_dust_details.as_str())
        );
        assert_eq!(rpc.result("getrawmempool", "[]"), "[]");

        let reply = rpc.reply(
            "submitpackage",
            &format!(r#"[["{}","{}"]]"#, hex(&dusty), hex(&sweep)),
        );
        assert_eq!(
            field(field(&reply, "result"), "package_msg").as_str(),
            Some("success")
        );
        let before = rpc.result("getrawmempool", "[false,true]");
        let other = spend(&[coin(1)], vec![output(COIN_VALUE - 1_000)]);
        let package = rpc.result(
            "testmempoolaccept",
            &format!(r#"[["{}","{}"]]"#, hex(&skips_dust), hex(&other)),
        );
        assert!(
            package.contains(r#""reject-reason":"bip125-replacement-disallowed""#),
            "{package}"
        );
        assert_eq!(package.matches(r#""allowed""#).count(), 1);
        let tests = rpc.result(
            "testmempoolaccept",
            &format!(r#"[["{}"]]"#, hex(&skips_dust)),
        );
        let refused = format!(
            r#""allowed":false,"reject-reason":"missing-ephemeral-spends","reject-details":"{missing_dust_details}"}}]"#
        );
        assert!(tests.ends_with(&refused), "{tests}");
        assert_eq!(rpc.result("getrawmempool", "[false,true]"), before);
    }

    #[test]
    fn mempool_errors_format_with_display() {
        use crate::cluster_linearize::Error as ClusterError;
        use crate::mempool::Error as MempoolError;
        use crate::txgraph::Error as GraphError;

        let cases = [
            (
                MempoolError::Known,
                "Mempool error: transaction already in mempool",
            ),
            (
                MempoolError::Conflict,
                "Mempool error: transaction conflicts with mempool entry",
            ),
            (
                MempoolError::ParentRemoved,
                "Mempool error: transaction parent removed from mempool",
            ),
            (
                MempoolError::Unknown,
                "Mempool error: unknown transaction in mempool",
            ),
            (
                MempoolError::Oversized,
                "Mempool error: mempool cluster oversized",
            ),
            (
                MempoolError::Graph(GraphError::Oversized),
                "Mempool error: mempool graph: transaction graph cluster oversized",
            ),
            (
                MempoolError::Graph(GraphError::UnknownTransaction),
                "Mempool error: mempool graph: unknown transaction in graph",
            ),
            (
                MempoolError::Graph(GraphError::NoStaging),
                "Mempool error: mempool graph: no active graph staging level",
            ),
            (
                MempoolError::Graph(GraphError::StagingExists),
                "Mempool error: mempool graph: graph staging level already active",
            ),
            (
                MempoolError::Graph(GraphError::Cluster(ClusterError::Full)),
                "Mempool error: mempool graph: cluster error: cluster is full",
            ),
            (
                MempoolError::Graph(GraphError::Cluster(ClusterError::FeeOutOfRange)),
                "Mempool error: mempool graph: cluster error: cluster fee out of range",
            ),
            (
                MempoolError::Graph(GraphError::Cluster(ClusterError::SizeOutOfRange)),
                "Mempool error: mempool graph: cluster error: cluster size out of range",
            ),
            (
                MempoolError::Graph(GraphError::Cluster(ClusterError::UnknownPosition)),
                "Mempool error: mempool graph: cluster error: unknown cluster position",
            ),
            (
                MempoolError::Graph(GraphError::Cluster(ClusterError::Cycle)),
                "Mempool error: mempool graph: cluster error: dependency cycle in cluster",
            ),
            (
                MempoolError::Graph(GraphError::Cluster(ClusterError::NotLinearization)),
                "Mempool error: mempool graph: cluster error: invalid cluster linearization",
            ),
        ];
        for (error, expected) in cases {
            let rpc_error = super::mempool_error(&error);
            assert_eq!(rpc_error.code, super::super::RPC_INTERNAL_ERROR);
            assert_eq!(rpc_error.message, expected);
        }
    }

    #[test]
    fn mempool_read_rpcs_validate_parameters_and_return_core_json() {
        let rpc = Rpc::new();
        let zeros = "00".repeat(32);

        for (method, params, code, message) in [
            (
                "getmempoolancestors",
                String::from("[]"),
                -1,
                "Missing parameter: txid",
            ),
            (
                "getmempoolancestors",
                String::from("[123]"),
                -3,
                "JSON value is not a string as expected",
            ),
            (
                "getmempoolancestors",
                format!(r#"["{zeros}",1]"#),
                -3,
                "JSON value is not a boolean as expected",
            ),
            (
                "getmempoolancestors",
                format!(r#"["{zeros}"]"#),
                -5,
                "Transaction not in mempool",
            ),
            (
                "getmempooldescendants",
                String::from("[]"),
                -1,
                "Missing parameter: txid",
            ),
            (
                "getmempooldescendants",
                format!(r#"["{zeros}","true"]"#),
                -3,
                "JSON value is not a boolean as expected",
            ),
            (
                "getmempooldescendants",
                format!(r#"["{zeros}"]"#),
                -5,
                "Transaction not in mempool",
            ),
            (
                "getmempoolcluster",
                String::from("[]"),
                -1,
                "Missing parameter: txid",
            ),
            (
                "getmempoolcluster",
                format!(r#"["{zeros}"]"#),
                -5,
                "Transaction not in mempool",
            ),
            (
                "getmempoolfeeratediagram",
                String::from("[1]"),
                -1,
                "Too many parameters",
            ),
            (
                "gettxspendingprevout",
                String::from("[]"),
                -1,
                "Missing parameter: outputs",
            ),
            (
                "gettxspendingprevout",
                String::from("[{}]"),
                -3,
                "JSON value is not an array as expected",
            ),
            (
                "gettxspendingprevout",
                String::from("[[]]"),
                -8,
                "Invalid parameter, outputs are missing",
            ),
            (
                "gettxspendingprevout",
                String::from("[[1]]"),
                -3,
                "JSON value is not an object as expected",
            ),
            (
                "gettxspendingprevout",
                format!(r#"[ [{{"txid":"{zeros}","vout":0,"extra":1}}] ]"#),
                -8,
                "Unexpected key extra",
            ),
            (
                "gettxspendingprevout",
                format!(r#"[ [{{"txid":"{zeros}","txid":"{zeros}","vout":0}}] ]"#),
                -8,
                "Duplicate key: txid",
            ),
            (
                "gettxspendingprevout",
                format!(r#"[ [{{"txid":"{zeros}","vout":-1,"vout":0}}] ]"#),
                -8,
                "Duplicate key: vout",
            ),
            (
                "gettxspendingprevout",
                String::from(r#"[[{"vout":0}]]"#),
                -8,
                "Missing key: txid",
            ),
            (
                "gettxspendingprevout",
                format!(r#"[ [{{"txid":"{zeros}"}}] ]"#),
                -8,
                "Missing key: vout",
            ),
            (
                "gettxspendingprevout",
                String::from(r#"[[{"txid":1,"vout":0}]]"#),
                -3,
                "JSON value is not a string as expected",
            ),
            (
                "gettxspendingprevout",
                format!(r#"[ [{{"txid":"{zeros}","vout":"0"}}] ]"#),
                -3,
                "JSON value is not an integer as expected",
            ),
            (
                "gettxspendingprevout",
                format!(r#"[ [{{"txid":"{zeros}","vout":-1}}] ]"#),
                -8,
                "Invalid parameter, vout cannot be negative",
            ),
            (
                "gettxspendingprevout",
                format!(r#"[ [{{"txid":"{zeros}","vout":4294967296}}] ]"#),
                -8,
                "Invalid parameter, vout out of range",
            ),
        ] {
            assert_eq!(
                rpc.error(method, &params),
                error(code, message),
                "{method} {params}"
            );
        }

        let too_many_items = vec![
            crate::json::Value::Object(vec![
                (
                    String::from("txid"),
                    crate::json::Value::String(zeros.clone())
                ),
                (String::from("vout"), crate::json::Value::unsigned(0)),
            ]);
            crate::mempool::SPENDING_PREVOUTS_MAX + 1
        ];
        let too_many_err =
            super::spending_prevouts_param(Some(&crate::json::Value::Array(too_many_items)))
                .unwrap_err();
        assert_eq!(too_many_err.code, super::super::RPC_INVALID_PARAMETER);

        assert_eq!(
            rpc.result("getmempoolfeeratediagram", "[]"),
            r#"[{"weight":0,"fee":0.00000000}]"#
        );
        assert_eq!(
            rpc.result(
                "gettxspendingprevout",
                &format!(r#"[ [{{"txid":"{zeros}","vout":0}}] ]"#)
            ),
            format!(r#"[{{"txid":"{zeros}","vout":0}}]"#)
        );

        let parent = spend(&[coin(0)], vec![output(COIN_VALUE - 1_000)]);
        let parent_out = crate::transaction::OutPoint {
            txid: parent.txid(),
            vout: 0,
        };
        let child = spend(&[parent_out], vec![output(COIN_VALUE - 6_000)]);
        let solo = spend(&[coin(1)], vec![output(COIN_VALUE - 10_000)]);

        let parent_id = crate::chain::hash_display(parent.txid()).to_string();
        let child_id = crate::chain::hash_display(child.txid()).to_string();
        let solo_id = crate::chain::hash_display(solo.txid()).to_string();

        rpc.result("sendrawtransaction", &format!(r#"["{}"]"#, hex(&parent)));
        rpc.result("sendrawtransaction", &format!(r#"["{}"]"#, hex(&child)));
        rpc.result("sendrawtransaction", &format!(r#"["{}"]"#, hex(&solo)));

        let parent_entry = rpc.result("getmempoolentry", &format!(r#"["{parent_id}"]"#));
        let child_entry = rpc.result("getmempoolentry", &format!(r#"["{child_id}"]"#));

        assert_eq!(
            rpc.result("getmempoolancestors", &format!(r#"["{parent_id}"]"#)),
            "[]"
        );
        assert_eq!(
            rpc.result("getmempoolancestors", &format!(r#"["{parent_id}",true]"#)),
            "{}"
        );
        assert_eq!(
            rpc.result("getmempoolancestors", &format!(r#"["{child_id}"]"#)),
            format!(r#"["{parent_id}"]"#)
        );
        assert_eq!(
            rpc.result("getmempoolancestors", &format!(r#"["{child_id}",null]"#)),
            format!(r#"["{parent_id}"]"#)
        );
        assert_eq!(
            rpc.result("getmempoolancestors", &format!(r#"["{child_id}",true]"#)),
            format!(r#"{{"{parent_id}":{parent_entry}}}"#)
        );

        assert_eq!(
            rpc.result("getmempooldescendants", &format!(r#"["{child_id}"]"#)),
            "[]"
        );
        assert_eq!(
            rpc.result("getmempooldescendants", &format!(r#"["{child_id}",true]"#)),
            "{}"
        );
        assert_eq!(
            rpc.result("getmempooldescendants", &format!(r#"["{parent_id}"]"#)),
            format!(r#"["{child_id}"]"#)
        );
        assert_eq!(
            rpc.result("getmempooldescendants", &format!(r#"["{parent_id}",true]"#)),
            format!(r#"{{"{child_id}":{child_entry}}}"#)
        );

        let cluster = rpc.result("getmempoolcluster", &format!(r#"["{parent_id}"]"#));
        assert_eq!(
            rpc.result("getmempoolcluster", &format!(r#"["{child_id}"]"#)),
            cluster
        );
        let cluster_weight = parent.weight() + child.weight();
        assert_eq!(
            cluster,
            format!(
                r#"{{"clusterweight":{cluster_weight},"txcount":2,"chunks":[{{"chunkfee":0.00006000,"chunkweight":{cluster_weight},"txs":["{parent_id}","{child_id}"]}}]}}"#
            )
        );

        let solo_weight = solo.weight();
        assert_eq!(
            rpc.result("getmempoolcluster", &format!(r#"["{solo_id}"]"#)),
            format!(
                r#"{{"clusterweight":{solo_weight},"txcount":1,"chunks":[{{"chunkfee":0.00010000,"chunkweight":{solo_weight},"txs":["{solo_id}"]}}]}}"#
            )
        );
        let total_weight = solo_weight + cluster_weight;
        assert_eq!(
            rpc.result("getmempoolfeeratediagram", "[]"),
            format!(
                r#"[{{"weight":0,"fee":0.00000000}},{{"weight":{solo_weight},"fee":0.00010000}},{{"weight":{total_weight},"fee":0.00016000}}]"#
            )
        );

        let coin0 = coin(0);
        let coin2 = coin(2);
        let coin0_id = crate::chain::hash_display(coin0.txid).to_string();
        let coin2_id = crate::chain::hash_display(coin2.txid).to_string();
        assert_eq!(
            rpc.result(
                "gettxspendingprevout",
                &format!(
                    r#"[ [{{"txid":"{coin0_id}","vout":{}}},{{"txid":"{parent_id}","vout":0}},{{"txid":"{coin2_id}","vout":{}}}] ]"#,
                    coin0.vout, coin2.vout
                )
            ),
            format!(
                r#"[{{"txid":"{coin0_id}","vout":{},"spendingtxid":"{parent_id}"}},{{"txid":"{parent_id}","vout":0,"spendingtxid":"{child_id}"}},{{"txid":"{coin2_id}","vout":{}}}]"#,
                coin0.vout, coin2.vout
            )
        );
    }

    #[test]
    fn submitpackage_accepts_1p1c_ephemeral_dust_and_rbf_and_enforces_limits() {
        let rpc = Rpc::new();
        let (parent, child) = anchor_pair(0, 5_000);

        let reply = rpc.reply(
            "submitpackage",
            &format!(r#"[["{}","{}"]]"#, hex(&parent), hex(&child)),
        );
        assert!(!has_field(&reply, "error"), "{reply:?}");
        let result = field(&reply, "result");
        assert_eq!(field(result, "package_msg").as_str(), Some("success"));
        assert_eq!(field(result, "replaced-transactions").to_json(), "[]");
        let tx_results = field(result, "tx-results");
        let parent_wtxid = crate::chain::hash_display(parent.wtxid()).to_string();
        let child_wtxid = crate::chain::hash_display(child.wtxid()).to_string();
        assert!(has_field(tx_results, &parent_wtxid));
        assert!(has_field(tx_results, &child_wtxid));
        assert!(
            rpc.result("getrawmempool", "[]")
                .contains(&crate::chain::hash_display(parent.txid()).to_string())
        );
        assert!(
            rpc.result("getrawmempool", "[]")
                .contains(&crate::chain::hash_display(child.txid()).to_string())
        );

        let (rival_parent, rival_child) = anchor_pair(1, 20_000);
        let rbf_reply = rpc.reply(
            "submitpackage",
            &format!(r#"[["{}","{}"]]"#, hex(&rival_parent), hex(&rival_child)),
        );
        let rbf_result = field(&rbf_reply, "result");
        assert_eq!(field(rbf_result, "package_msg").as_str(), Some("success"));
        let replaced = field(rbf_result, "replaced-transactions").to_json();
        assert!(replaced.contains(&crate::chain::hash_display(parent.txid()).to_string()));

        let too_high_fee = spend(&[coin(1)], vec![output(COIN_VALUE - 500_000)]);
        let high_fee_vsize = too_high_fee.weight().div_ceil(4);
        let high_fee_rate =
            super::rate_value(crate::mempool::sat_per_kvb(500_000, high_fee_vsize)).to_json();
        let high_fee_message = format!(
            "Fee rate {high_fee_rate} BTC/kvB exceeds maximum configured by user (maxfeerate: 0.00010000 BTC/kvB)"
        );
        let high_fee_reply = rpc.reply(
            "submitpackage",
            &format!(r#"[["{}"], 0.0001]"#, hex(&too_high_fee)),
        );
        let high_fee_result = field(&high_fee_reply, "result");
        assert_eq!(
            field(high_fee_result, "package_msg").as_str(),
            Some("transaction failed")
        );
        assert_eq!(
            field(high_fee_result, "replaced-transactions").to_json(),
            "[]"
        );
        let high_wtxid = crate::chain::hash_display(too_high_fee.wtxid()).to_string();
        assert_eq!(
            field(
                field(field(high_fee_result, "tx-results"), &high_wtxid),
                "error"
            )
            .as_str(),
            Some(high_fee_message.as_str())
        );

        let burn_tx = spend(
            &[coin(1)],
            vec![
                output(COIN_VALUE - 2_000),
                crate::transaction::TxOut {
                    value: 1_000,
                    script_pubkey: vec![0x6a, 0x01, 0x01],
                },
            ],
        );
        let burn_txid = crate::chain::hash_display(burn_tx.txid()).to_string();
        let burn_message = format!(
            "Unspendable output exceeds maximum configured by user (maxburnamount) at index 0 ({burn_txid})"
        );
        assert_eq!(
            rpc.error("submitpackage", &format!(r#"[["{}"]]"#, hex(&burn_tx))),
            error(-25, &burn_message)
        );

        assert_eq!(
            rpc.error(
                "submitpackage",
                &format!(r#"[["{}","{}"]]"#, hex(&child), hex(&parent)),
            ),
            error(
                -25,
                "package topology disallowed. not child-with-parents or parents depend on each other."
            )
        );

        let conflict_a = spend(&[coin(1)], vec![output(COIN_VALUE - 1_000)]);
        let conflict_b = spend(&[coin(1)], vec![output(COIN_VALUE - 2_000)]);
        assert_eq!(
            rpc.error(
                "submitpackage",
                &format!(r#"[["{}","{}"]]"#, hex(&conflict_a), hex(&conflict_b)),
            ),
            error(
                -25,
                "package topology disallowed. not child-with-parents or parents depend on each other."
            )
        );
        let conflict_child = spend(
            &[
                crate::transaction::OutPoint {
                    txid: conflict_a.txid(),
                    vout: 0,
                },
                crate::transaction::OutPoint {
                    txid: conflict_b.txid(),
                    vout: 0,
                },
            ],
            vec![output(COIN_VALUE * 2 - 5_000)],
        );
        let conflict_reply = rpc.reply(
            "submitpackage",
            &format!(
                r#"[["{}","{}","{}"]]"#,
                hex(&conflict_a),
                hex(&conflict_b),
                hex(&conflict_child)
            ),
        );
        let conflict_result = field(&conflict_reply, "result");
        assert_eq!(
            field(conflict_result, "package_msg").as_str(),
            Some("conflict-in-package")
        );
        assert_eq!(
            field(conflict_result, "replaced-transactions").to_json(),
            "[]"
        );
        let conflict_tx_results = field(conflict_result, "tx-results");
        for tx in [&conflict_a, &conflict_b, &conflict_child] {
            let wtxid = crate::chain::hash_display(tx.wtxid()).to_string();
            let txid = crate::chain::hash_display(tx.txid()).to_string();
            let entry = field(conflict_tx_results, &wtxid);
            assert_eq!(field(entry, "txid").as_str(), Some(txid.as_str()));
            assert_eq!(
                field(entry, "error").as_str(),
                Some("package-not-validated")
            );
        }
    }

    #[test]
    fn submitpackage_rejects_disallowed_topologies_and_formats_invalid_packages() {
        let rpc = Rpc::new();
        let parent_a = spend(&[coin(0)], vec![output(COIN_VALUE - 10_000), output(5_000)]);
        let parent_b = spend(&[coin(1)], vec![output(COIN_VALUE - 2_000)]);
        let child_a1 = spend(
            &[crate::transaction::OutPoint {
                txid: parent_a.txid(),
                vout: 0,
            }],
            vec![output(COIN_VALUE - 15_000)],
        );
        let child_a2 = spend(
            &[crate::transaction::OutPoint {
                txid: parent_a.txid(),
                vout: 1,
            }],
            vec![output(3_000)],
        );
        let grandchild = spend(
            &[crate::transaction::OutPoint {
                txid: child_a1.txid(),
                vout: 0,
            }],
            vec![output(COIN_VALUE - 20_000)],
        );
        let dag_child = spend(
            &[
                crate::transaction::OutPoint {
                    txid: parent_a.txid(),
                    vout: 1,
                },
                crate::transaction::OutPoint {
                    txid: child_a1.txid(),
                    vout: 0,
                },
            ],
            vec![output(COIN_VALUE - 18_000)],
        );

        let expected = error(
            -25,
            "package topology disallowed. not child-with-parents or parents depend on each other.",
        );
        for disallowed in [
            vec![&parent_a, &child_a1, &grandchild],
            vec![&parent_a, &parent_b],
            vec![&parent_a, &child_a1, &child_a2],
            vec![&parent_a, &child_a1, &dag_child],
        ] {
            let raws: Vec<String> = disallowed
                .iter()
                .map(|tx| format!(r#""{}""#, hex(tx)))
                .collect();
            assert_eq!(
                rpc.error("submitpackage", &format!("[[{}]]", raws.join(","))),
                expected
            );
        }

        let dup_reply = rpc.reply(
            "submitpackage",
            &format!(
                r#"[["{}","{}","{}"]]"#,
                hex(&parent_a),
                hex(&parent_a),
                hex(&child_a1)
            ),
        );
        let dup_result = field(&dup_reply, "result");
        assert_eq!(
            field(dup_result, "package_msg").as_str(),
            Some("package-contains-duplicates")
        );
        assert_eq!(field(dup_result, "replaced-transactions").to_json(), "[]");
        let dup_tx_results = field(dup_result, "tx-results");
        let crate::json::Value::Object(dup_entries) = dup_tx_results else {
            panic!("expected tx-results object");
        };
        assert_eq!(dup_entries.len(), 2);
        for tx in [&parent_a, &child_a1] {
            let wtxid = crate::chain::hash_display(tx.wtxid()).to_string();
            let txid = crate::chain::hash_display(tx.txid()).to_string();
            let entry = field(dup_tx_results, &wtxid);
            assert_eq!(field(entry, "txid").as_str(), Some(txid.as_str()));
            assert_eq!(
                field(entry, "error").as_str(),
                Some("package-not-validated")
            );
        }
    }

    #[test]
    fn submitpackage_reports_1p1c_fee_rates_and_nonzero_burn_index() {
        let rpc = Rpc::new();
        let parent = super::Transaction::new(
            3,
            vec![crate::transaction::TxIn {
                previous_output: coin(0),
                script_sig: Vec::new(),
                sequence: u32::MAX,
                witness: witness(&[vec![OP_TRUE]]),
            }],
            vec![
                output(COIN_VALUE),
                crate::transaction::TxOut {
                    value: 0,
                    script_pubkey: vec![0x51, 0x02, 0x4e, 0x73],
                },
            ],
            0,
        )
        .unwrap();
        let child = super::Transaction::new(
            3,
            vec![
                crate::transaction::TxIn {
                    previous_output: crate::transaction::OutPoint {
                        txid: parent.txid(),
                        vout: 0,
                    },
                    script_sig: Vec::new(),
                    sequence: u32::MAX,
                    witness: witness(&[vec![OP_TRUE]]),
                },
                crate::transaction::TxIn {
                    previous_output: crate::transaction::OutPoint {
                        txid: parent.txid(),
                        vout: 1,
                    },
                    script_sig: Vec::new(),
                    sequence: u32::MAX,
                    witness: witness(&[]),
                },
            ],
            vec![output(COIN_VALUE - 500_000)],
            0,
        )
        .unwrap();
        let parent_vsize = parent.weight().div_ceil(4);
        let parent_min_fee = crate::policy::min_relay_fee(parent_vsize);
        let expected_parent_error = format!("min relay fee not met, 0 < {parent_min_fee}");
        let child_vsize = child.weight().div_ceil(4);
        let child_rate =
            super::rate_value(crate::mempool::sat_per_kvb(500_000, child_vsize)).to_json();
        let expected_fee_error = format!(
            "Fee rate {child_rate} BTC/kvB exceeds maximum configured by user (maxfeerate: 0.00010000 BTC/kvB)"
        );
        let fee_reply = rpc.reply(
            "submitpackage",
            &format!(r#"[["{}","{}"], 0.0001]"#, hex(&parent), hex(&child)),
        );
        let fee_result = field(&fee_reply, "result");
        assert_eq!(
            field(fee_result, "package_msg").as_str(),
            Some("transaction failed")
        );
        let tx_results = field(fee_result, "tx-results");
        let parent_wtxid = crate::chain::hash_display(parent.wtxid()).to_string();
        let child_wtxid = crate::chain::hash_display(child.wtxid()).to_string();
        assert_eq!(
            field(field(tx_results, &parent_wtxid), "error").as_str(),
            Some(expected_parent_error.as_str())
        );
        assert_eq!(
            field(field(tx_results, &child_wtxid), "error").as_str(),
            Some(expected_fee_error.as_str())
        );
        assert_eq!(rpc.result("getrawmempool", "[]"), "[]");

        let clean_tx = spend(&[coin(0)], vec![output(COIN_VALUE - 1_000)]);
        let burn_first = spend(
            &[coin(1)],
            vec![
                output(COIN_VALUE - 2_000),
                crate::transaction::TxOut {
                    value: 1_000,
                    script_pubkey: vec![0x6a, 0x01, 0x01],
                },
            ],
        );
        let burn_second = spend(
            &[coin(2)],
            vec![
                output(COIN_VALUE - 3_000),
                crate::transaction::TxOut {
                    value: 2_000,
                    script_pubkey: vec![0x6a, 0x01, 0x02],
                },
            ],
        );
        let first_burn_txid = crate::chain::hash_display(burn_first.txid()).to_string();
        let expected_burn_error = format!(
            "Unspendable output exceeds maximum configured by user (maxburnamount) at index 1 ({first_burn_txid})"
        );
        assert_eq!(
            rpc.error(
                "submitpackage",
                &format!(
                    r#"[["{}","{}","{}"]]"#,
                    hex(&clean_tx),
                    hex(&burn_first),
                    hex(&burn_second)
                )
            ),
            error(-25, &expected_burn_error)
        );
        let second_burn_txid = crate::chain::hash_display(burn_second.txid()).to_string();
        let expected_second_burn_error = format!(
            "Unspendable output exceeds maximum configured by user (maxburnamount) at index 2 ({second_burn_txid})"
        );
        assert_eq!(
            rpc.error(
                "submitpackage",
                &format!(
                    r#"[["{}","{}","{}"], 0.1, 0.00001]"#,
                    hex(&clean_tx),
                    hex(&burn_first),
                    hex(&burn_second)
                )
            ),
            error(-25, &expected_second_burn_error)
        );
        assert_eq!(rpc.result("getrawmempool", "[]"), "[]");
    }

    #[test]
    fn submitpackage_accepts_multi_parent_cpfp_and_rejects_multi_parent_rbf() {
        let rpc = Rpc::new();
        let parent1 = spend(&[coin(0)], vec![output(COIN_VALUE)]);
        let parent2 = spend(&[coin(1)], vec![output(COIN_VALUE)]);
        let child_fee = 20_000;
        let child = spend(
            &[
                crate::transaction::OutPoint {
                    txid: parent1.txid(),
                    vout: 0,
                },
                crate::transaction::OutPoint {
                    txid: parent2.txid(),
                    vout: 0,
                },
            ],
            vec![output(COIN_VALUE * 2 - child_fee)],
        );

        let reply = rpc.reply(
            "submitpackage",
            &format!(
                r#"[["{}","{}","{}"]]"#,
                hex(&parent1),
                hex(&parent2),
                hex(&child)
            ),
        );
        let result = field(&reply, "result");
        assert_eq!(field(result, "package_msg").as_str(), Some("success"));
        let tx_results = field(result, "tx-results");
        let parent1_wtxid = crate::chain::hash_display(parent1.wtxid()).to_string();
        let parent2_wtxid = crate::chain::hash_display(parent2.wtxid()).to_string();
        let child_wtxid = crate::chain::hash_display(child.wtxid()).to_string();
        let expected_vsize = parent1.weight().div_ceil(4)
            + parent2.weight().div_ceil(4)
            + child.weight().div_ceil(4);
        let expected_rate =
            super::rate_value(crate::mempool::sat_per_kvb(child_fee, expected_vsize)).to_json();
        let expected_includes =
            super::hashes_value([parent1.wtxid(), parent2.wtxid(), child.wtxid()]).to_json();
        for wtxid in [&parent1_wtxid, &parent2_wtxid, &child_wtxid] {
            let fees = field(field(tx_results, wtxid), "fees");
            assert_eq!(field(fees, "effective-feerate").to_json(), expected_rate);
            assert_eq!(
                field(fees, "effective-includes").to_json(),
                expected_includes
            );
        }

        let in_mempool = spend(&[coin(2)], vec![output(COIN_VALUE - 5_000)]);
        rpc.result(
            "sendrawtransaction",
            &format!(r#"["{}"]"#, hex(&in_mempool)),
        );
        let deferred1 = spend(&[coin(3)], vec![output(COIN_VALUE)]);
        let deferred2 = spend(&[coin(4)], vec![output(COIN_VALUE)]);
        let mixed_child_fee = 25_000;
        let mixed_child = spend(
            &[
                crate::transaction::OutPoint {
                    txid: in_mempool.txid(),
                    vout: 0,
                },
                crate::transaction::OutPoint {
                    txid: deferred1.txid(),
                    vout: 0,
                },
                crate::transaction::OutPoint {
                    txid: deferred2.txid(),
                    vout: 0,
                },
            ],
            vec![output(COIN_VALUE * 3 - 5_000 - mixed_child_fee)],
        );
        let mixed_reply = rpc.reply(
            "submitpackage",
            &format!(
                r#"[["{}","{}","{}","{}"]]"#,
                hex(&in_mempool),
                hex(&deferred1),
                hex(&deferred2),
                hex(&mixed_child)
            ),
        );
        let mixed_result = field(&mixed_reply, "result");
        assert_eq!(field(mixed_result, "package_msg").as_str(), Some("success"));
        let mixed_tx_results = field(mixed_result, "tx-results");
        let deferred1_wtxid = crate::chain::hash_display(deferred1.wtxid()).to_string();
        let deferred2_wtxid = crate::chain::hash_display(deferred2.wtxid()).to_string();
        let mixed_child_wtxid = crate::chain::hash_display(mixed_child.wtxid()).to_string();
        let mixed_vsize = deferred1.weight().div_ceil(4)
            + deferred2.weight().div_ceil(4)
            + mixed_child.weight().div_ceil(4);
        let mixed_rate =
            super::rate_value(crate::mempool::sat_per_kvb(mixed_child_fee, mixed_vsize)).to_json();
        let expected_mixed_includes =
            super::hashes_value([deferred1.wtxid(), deferred2.wtxid(), mixed_child.wtxid()])
                .to_json();
        for wtxid in [&deferred1_wtxid, &deferred2_wtxid, &mixed_child_wtxid] {
            let fees = field(field(mixed_tx_results, wtxid), "fees");
            assert_eq!(field(fees, "effective-feerate").to_json(), mixed_rate);
            assert_eq!(
                field(fees, "effective-includes").to_json(),
                expected_mixed_includes
            );
        }

        let rbf_parent1 = spend(&[coin(2)], vec![output(COIN_VALUE)]);
        let rbf_parent2 = spend(&[coin(5)], vec![output(COIN_VALUE)]);
        let rbf_child = spend(
            &[
                crate::transaction::OutPoint {
                    txid: rbf_parent1.txid(),
                    vout: 0,
                },
                crate::transaction::OutPoint {
                    txid: rbf_parent2.txid(),
                    vout: 0,
                },
            ],
            vec![output(COIN_VALUE * 2 - 50_000)],
        );
        let rbf_reply = rpc.reply(
            "submitpackage",
            &format!(
                r#"[["{}","{}","{}"]]"#,
                hex(&rbf_parent1),
                hex(&rbf_parent2),
                hex(&rbf_child)
            ),
        );
        let rbf_result = field(&rbf_reply, "result");
        assert_eq!(
            field(rbf_result, "package_msg").as_str(),
            Some("transaction failed")
        );
        let rbf_tx_results = field(rbf_result, "tx-results");
        let rbf_child_wtxid = crate::chain::hash_display(rbf_child.wtxid()).to_string();
        assert_eq!(
            field(field(rbf_tx_results, &rbf_child_wtxid), "error").as_str(),
            Some("replacement-failed, package RBF requires 1 parent, got 2")
        );
    }

    #[test]
    fn getorphantxs_supports_verbosity_0_1_2_and_validates_params() {
        let rpc = Rpc::new();
        assert_eq!(rpc.result("getorphantxs", "[]"), "[]");
        assert_eq!(
            rpc.error("getorphantxs", "[-1]"),
            error(-8, "Invalid verbosity value -1")
        );
        assert_eq!(
            rpc.error("getorphantxs", "[3]"),
            error(-8, "Invalid verbosity value 3")
        );
        assert_eq!(
            rpc.error("getorphantxs", r#"["bad"]"#),
            error(-3, "JSON value is not an integer as expected")
        );

        let (controller, mut commands) = crate::peer_control::channel();
        let server = start_server(&rpc.chain, temp_cookie("orphans"))
            .unwrap()
            .with_peer_controller(controller);
        let orphan_tx = spend(&[coin(0)], vec![output(COIN_VALUE - 1_000)]);
        let raw = super::super::hex_bytes(&hex(&orphan_tx)).unwrap();
        let sample = crate::tx_relay::OrphanInfo {
            txid: orphan_tx.txid(),
            wtxid: orphan_tx.wtxid(),
            bytes: raw.len(),
            vsize: orphan_tx.weight().div_ceil(4),
            weight: orphan_tx.weight(),
            entry_unix: 1_700_000_000,
            expiration_unix: 1_700_001_200,
            from: vec![crate::p2p_bounds::PeerId::new(7)],
            raw: Some(raw),
        };
        let expected_txid = crate::chain::hash_display(sample.txid).to_string();
        let expected_wtxid = crate::chain::hash_display(sample.wtxid).to_string();
        let expected_hex = hex(&orphan_tx);

        let responder = std::thread::spawn(move || {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .build()
                .unwrap();
            runtime.block_on(async move {
                for _ in 0..3 {
                    let command = std::future::poll_fn(|cx| commands.poll_next(cx)).await;
                    if let Some(crate::peer_control::Command::OrphanTxs { verbosity, reply }) =
                        command
                    {
                        let mut item = sample.clone();
                        if verbosity != crate::tx_relay::OrphanVerbosity::MetadataAndHex {
                            item.raw = None;
                        }
                        reply.send(vec![item]);
                    }
                }
            });
        });

        let call = |params: &str| {
            let body =
                format!(r#"{{"jsonrpc":"2.0","id":1,"method":"getorphantxs","params":{params}}}"#);
            ok_json(post(&server, Some(&basic_auth(&server)), &body))
        };

        let v0 = call("[0]");
        assert_eq!(
            field(&v0, "result").to_json(),
            format!(r#"["{expected_txid}"]"#)
        );

        let v1 = call("[1]");
        let crate::json::Value::Array(v1_items) = field(&v1, "result") else {
            panic!("expected array");
        };
        let v1_item = &v1_items[0];
        assert_eq!(
            field(v1_item, "txid").as_str(),
            Some(expected_txid.as_str())
        );
        assert_eq!(
            field(v1_item, "wtxid").as_str(),
            Some(expected_wtxid.as_str())
        );
        assert_eq!(field(v1_item, "entry").as_i64(), Some(1_700_000_000));
        assert_eq!(field(v1_item, "expiration").as_i64(), Some(1_700_001_200));
        assert_eq!(field(v1_item, "from").to_json(), "[7]");
        assert!(!has_field(v1_item, "hex"));

        let v2 = call("[2]");
        let crate::json::Value::Array(v2_items) = field(&v2, "result") else {
            panic!("expected array");
        };
        let v2_item = &v2_items[0];
        assert_eq!(field(v2_item, "hex").as_str(), Some(expected_hex.as_str()));

        responder.join().unwrap();
    }

    fn temp_datadir(tag: &str) -> std::path::PathBuf {
        static COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let id = COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let dir =
            std::env::temp_dir().join(format!("elo-rpc-mempool-{tag}-{}-{id}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn getrawmempool_supports_mempool_sequence_and_rejects_verbose_combination() {
        let rpc = Rpc::new();

        assert_eq!(rpc.result("getrawmempool", "[]"), "[]");
        assert_eq!(rpc.result("getrawmempool", "[false, false]"), "[]");
        assert_eq!(rpc.result("getrawmempool", "[false, null]"), "[]");
        assert_eq!(
            rpc.result("getrawmempool", "[false, true]"),
            r#"{"txids":[],"mempool_sequence":1}"#
        );
        assert_eq!(
            rpc.result("getrawmempool", r#"{"mempool_sequence":true}"#),
            r#"{"txids":[],"mempool_sequence":1}"#
        );
        assert_eq!(
            rpc.error("getrawmempool", "[true, true]"),
            error(
                -8,
                "Verbose results cannot contain mempool sequence values. (hint: set \"verbose=false\")"
            )
        );
        assert_eq!(
            rpc.error(
                "getrawmempool",
                r#"{"verbose":true,"mempool_sequence":true}"#
            ),
            error(
                -8,
                "Verbose results cannot contain mempool sequence values. (hint: set \"verbose=false\")"
            )
        );
        assert_eq!(
            rpc.error("getrawmempool", r#"[false, "bad"]"#),
            error(-3, "JSON value is not a boolean as expected")
        );

        let first = spend(&[coin(0)], vec![output(COIN_VALUE - 1_000)]);
        let first_id = txid(&first);
        rpc.result("sendrawtransaction", &format!(r#"["{}"]"#, hex(&first)));

        let after_first = rpc.reply("getrawmempool", "[false, true]");
        let after_first_result = field(&after_first, "result");
        assert_eq!(
            field(after_first_result, "txids").to_json(),
            format!(r#"["{first_id}"]"#)
        );
        assert_eq!(
            field(after_first_result, "mempool_sequence").as_i64(),
            Some(2)
        );

        let second = spend(&[coin(1)], vec![output(COIN_VALUE - 2_000)]);
        let second_id = txid(&second);
        rpc.result("sendrawtransaction", &format!(r#"["{}"]"#, hex(&second)));

        let after_second = rpc.reply("getrawmempool", r#"{"mempool_sequence":true}"#);
        let after_second_result = field(&after_second, "result");
        assert_eq!(
            field(after_second_result, "txids").to_json(),
            format!(r#"["{second_id}","{first_id}"]"#)
        );
        assert_eq!(
            field(after_second_result, "mempool_sequence").as_i64(),
            Some(3)
        );
    }

    #[test]
    fn savemempool_and_importmempool_round_trip_with_options_and_sequence() {
        let no_datadir = Rpc::synced();
        assert_eq!(
            no_datadir.error("savemempool", "[]"),
            error(-8, "savemempool requires --datadir")
        );
        assert_eq!(
            no_datadir.error("importmempool", r#"["mempool.dat"]"#),
            error(-8, "importmempool requires --datadir")
        );

        let datadir = temp_datadir("roundtrip");
        let mut source = Rpc::synced();
        source.server = source.server.with_snapshot_dir(datadir.clone());

        let parent = spend(&[coin(0)], vec![output(COIN_VALUE - 1_000)]);
        let parent_id = txid(&parent);
        let child = spend(
            &[crate::transaction::OutPoint {
                txid: parent.txid(),
                vout: 0,
            }],
            vec![output(COIN_VALUE - 2_500)],
        );
        let child_id = txid(&child);
        source.result("sendrawtransaction", &format!(r#"["{}"]"#, hex(&parent)));
        source.result("sendrawtransaction", &format!(r#"["{}"]"#, hex(&child)));

        let saved = source.reply("savemempool", "[]");
        let saved_filename = field(field(&saved, "result"), "filename")
            .as_str()
            .unwrap()
            .to_owned();
        let expected_path =
            std::fs::canonicalize(datadir.join(source.chain.handle.network().dir_name()))
                .unwrap()
                .join(crate::mempool_persist::FILENAME);
        assert_eq!(saved_filename, expected_path.to_string_lossy().into_owned());
        assert!(expected_path.is_file());

        let mut target = Rpc::synced();
        target.server = target.server.with_snapshot_dir(datadir.clone());
        let mut target_announcements = target.chain.handle.watch_announcements();
        assert_eq!(
            target.result("getrawmempool", "[false, true]"),
            r#"{"txids":[],"mempool_sequence":1}"#
        );

        assert_eq!(
            target.result("importmempool", &format!(r#"["{}"]"#, saved_filename)),
            "{}"
        );
        assert!(target_announcements.try_recv().is_err());

        let after_import = target.reply("getrawmempool", "[false, true]");
        let after_import_result = field(&after_import, "result");
        assert_eq!(
            field(after_import_result, "mempool_sequence").as_i64(),
            Some(3)
        );
        let imported_txids = field(after_import_result, "txids").to_json();
        assert!(imported_txids.contains(&parent_id));
        assert!(imported_txids.contains(&child_id));

        let parent_entry = target.reply("getmempoolentry", &format!(r#"["{parent_id}"]"#));
        assert_eq!(
            field(field(&parent_entry, "result"), "unbroadcast").as_bool(),
            Some(false)
        );

        let mut broadcast_target = Rpc::synced();
        broadcast_target.server = broadcast_target.server.with_snapshot_dir(datadir.clone());
        let mut broadcast_rx = broadcast_target.chain.handle.watch_announcements();
        let relative = format!(
            "{}/{}",
            broadcast_target.chain.handle.network().dir_name(),
            crate::mempool_persist::FILENAME
        );
        assert_eq!(
            broadcast_target.result(
                "importmempool",
                &format!(
                    r#"["{relative}",{{"apply_unbroadcast_set":true,"broadcast_transactions":true,"apply_fee_delta_priority":false}}]"#
                )
            ),
            "{}"
        );
        let announced_first = broadcast_rx.try_recv().unwrap().txid;
        let announced_second = broadcast_rx.try_recv().unwrap().txid;
        assert!(broadcast_rx.try_recv().is_err());
        assert_eq!(
            std::collections::BTreeSet::from([announced_first, announced_second]),
            std::collections::BTreeSet::from([parent.txid(), child.txid()])
        );
        let unbroadcast_entry =
            broadcast_target.reply("getmempoolentry", &format!(r#"["{parent_id}"]"#));
        assert_eq!(
            field(field(&unbroadcast_entry, "result"), "unbroadcast").as_bool(),
            Some(true)
        );

        let expired_dir = datadir.join("expired_case");
        std::fs::create_dir_all(&expired_dir).unwrap();
        let expired_tx = spend(&[coin(2)], vec![output(COIN_VALUE - 1_000)]);
        let expired_id = txid(&expired_tx);
        crate::mempool_persist::save(
            &expired_dir,
            source.chain.handle.network(),
            &[crate::mempool_persist::SavedEntry {
                transaction: expired_tx,
                time: 1,
                unbroadcast: true,
            }],
        )
        .unwrap();

        let mut expiry_target = Rpc::synced();
        expiry_target.server = expiry_target.server.with_snapshot_dir(datadir.clone());
        assert_eq!(
            expiry_target.result(
                "importmempool",
                r#"["expired_case/mempool.dat",{"use_current_time":false}]"#
            ),
            "{}"
        );
        assert_eq!(
            expiry_target.result("getrawmempool", "[false, true]"),
            r#"{"txids":[],"mempool_sequence":1}"#
        );
        assert_eq!(
            expiry_target.result(
                "importmempool",
                r#"["expired_case/mempool.dat",{"use_current_time":true}]"#
            ),
            "{}"
        );
        let after_current_time = expiry_target.reply("getrawmempool", "[false, true]");
        assert_eq!(
            field(field(&after_current_time, "result"), "txids").to_json(),
            format!(r#"["{expired_id}"]"#)
        );
        assert_eq!(
            field(field(&after_current_time, "result"), "mempool_sequence").as_i64(),
            Some(2)
        );

        std::fs::remove_dir_all(&datadir).unwrap();
    }

    #[test]
    fn importmempool_validates_paths_options_and_corrupt_files() {
        let datadir = temp_datadir("validation");
        let outside = temp_datadir("outside");
        let outside_file = outside.join("mempool.dat");
        std::fs::write(&outside_file, b"outside").unwrap();
        let symlink_path = datadir.join("escape.dat");
        std::os::unix::fs::symlink(&outside_file, &symlink_path).unwrap();

        let fifo_path = datadir.join("pipe.dat");
        let status = std::process::Command::new("mkfifo")
            .arg(&fifo_path)
            .status()
            .unwrap();
        assert!(status.success());

        let corrupt_path = datadir.join("corrupt.dat");
        std::fs::write(&corrupt_path, b"corrupt").unwrap();

        let mut rpc = Rpc::synced();
        rpc.server = rpc.server.with_snapshot_dir(datadir.clone());

        assert_eq!(
            rpc.error("savemempool", "[true]"),
            error(-1, "Too many parameters")
        );
        assert_eq!(
            rpc.error("importmempool", "[]"),
            error(-1, "Missing parameter: filepath")
        );
        assert_eq!(
            rpc.error("importmempool", r#"{"options": 42}"#),
            error(-1, "Missing parameter: filepath")
        );
        assert_eq!(
            rpc.error("importmempool", "[123]"),
            error(-3, "JSON value is not a string as expected")
        );
        assert_eq!(
            rpc.error("importmempool", "[123, 42]"),
            error(-3, "JSON value is not a string as expected")
        );
        assert_eq!(
            rpc.error("importmempool", r#"[""]"#),
            error(-8, "filepath must not be empty")
        );
        assert_eq!(
            rpc.error("importmempool", r#"["../escape.dat"]"#),
            error(-8, "filepath must not contain '..' components")
        );
        assert_eq!(
            rpc.error(
                "importmempool",
                &format!(r#"["{}"]"#, datadir.to_string_lossy())
            ),
            error(-8, "filepath must refer to a file, not a directory")
        );
        assert_eq!(
            rpc.error(
                "importmempool",
                &format!(r#"["{}"]"#, outside_file.to_string_lossy())
            ),
            error(-8, "Mempool path must be within the node data directory")
        );
        assert_eq!(
            rpc.error("importmempool", r#"["escape.dat"]"#),
            error(-8, "Mempool path must not be a symlink")
        );
        let (fifo_code, fifo_message) = rpc.error("importmempool", r#"["pipe.dat"]"#);
        assert_eq!(fifo_code, -1, "{fifo_message}");
        assert!(
            fifo_message.contains("regular file"),
            "unexpected FIFO error: {fifo_message}"
        );
        assert_eq!(
            rpc.error("importmempool", r#"["missing.dat"]"#),
            error(-8, "Failed to open mempool file from disk")
        );
        assert_eq!(
            rpc.error("importmempool", r#"["corrupt.dat"]"#),
            error(-22, "Failed to deserialize mempool file: too_short")
        );
        assert_eq!(
            rpc.error("importmempool", r#"["corrupt.dat", 42]"#),
            error(-3, "JSON value is not an object as expected")
        );
        assert_eq!(
            rpc.error("importmempool", r#"["corrupt.dat", {"unknown": true}]"#),
            error(-8, "Unexpected key unknown")
        );
        assert_eq!(
            rpc.error(
                "importmempool",
                r#"["corrupt.dat", {"use_current_time": true, "use_current_time": false}]"#
            ),
            error(-8, "Duplicate key: use_current_time")
        );
        assert_eq!(
            rpc.error(
                "importmempool",
                r#"["corrupt.dat", {"apply_fee_delta_priority": false, "apply_fee_delta_priority": false}]"#
            ),
            error(-8, "Duplicate key: apply_fee_delta_priority")
        );
        assert_eq!(
            rpc.error(
                "importmempool",
                r#"["corrupt.dat", {"apply_fee_delta_priority": true}]"#
            ),
            error(
                -8,
                "apply_fee_delta_priority is not supported by elo's mempool.dat format"
            )
        );
        assert_eq!(
            rpc.error(
                "importmempool",
                r#"["corrupt.dat", {"use_current_time": "yes"}]"#
            ),
            error(-3, "JSON value is not a boolean as expected")
        );

        std::fs::remove_dir_all(&datadir).unwrap();
        std::fs::remove_dir_all(&outside).unwrap();
    }

    #[test]
    fn savemempool_serializes_concurrent_batch_writes_and_canonicalizes_relative_datadir() {
        let datadir = temp_datadir("relative-batch");
        let cwd = std::env::current_dir().unwrap();
        let depth = cwd
            .components()
            .filter(|component| matches!(component, std::path::Component::Normal(_)))
            .count();
        let mut relative_datadir = std::path::PathBuf::new();
        for _ in 0..depth {
            relative_datadir.push("..");
        }
        relative_datadir.push(datadir.strip_prefix("/").unwrap());
        assert!(relative_datadir.is_relative());

        let mut source = Rpc::new();
        source.server = source.server.with_snapshot_dir(relative_datadir.clone());

        let tx = spend(&[coin(0)], vec![output(COIN_VALUE - 1_000)]);
        let tx_id = txid(&tx);
        source.result("sendrawtransaction", &format!(r#"["{}"]"#, hex(&tx)));

        let batch = (1..=8)
            .map(|id| {
                format!(r#"{{"jsonrpc":"2.0","id":{id},"method":"savemempool","params":[]}}"#)
            })
            .collect::<Vec<_>>()
            .join(",");
        let batch_body = format!("[{batch}]");
        let reply = ok_json(post(
            &source.server,
            Some(&basic_auth(&source.server)),
            &batch_body,
        ));
        let crate::json::Value::Array(items) = &reply else {
            panic!("expected batch array reply");
        };
        assert_eq!(items.len(), 8);
        let expected_path =
            std::fs::canonicalize(datadir.join(source.chain.handle.network().dir_name()))
                .unwrap()
                .join(crate::mempool_persist::FILENAME);
        let expected_str = expected_path.to_string_lossy().into_owned();
        for item in items {
            assert!(!has_field(item, "error"), "{item:?}");
            assert_eq!(
                field(field(item, "result"), "filename").as_str(),
                Some(expected_str.as_str())
            );
        }

        let mut target = Rpc::synced();
        target.server = target.server.with_snapshot_dir(relative_datadir);
        assert_eq!(
            target.result("importmempool", &format!(r#"["{expected_str}"]"#)),
            "{}"
        );
        assert_eq!(
            target.result("getrawmempool", "[]"),
            format!(r#"["{tx_id}"]"#)
        );

        std::fs::remove_dir_all(&datadir).unwrap();
    }

    #[test]
    fn importmempool_rejects_during_ibd_before_disk_io() {
        let datadir = temp_datadir("ibd-reject");
        let tx = spend(&[coin(0)], vec![output(COIN_VALUE - 1_000)]);
        let valid_dir = datadir.join("valid");
        std::fs::create_dir_all(&valid_dir).unwrap();
        crate::mempool_persist::save(
            &valid_dir,
            crate::chainparams::Network::Regtest,
            &[crate::mempool_persist::SavedEntry {
                transaction: tx,
                time: crate::net::clock(),
                unbroadcast: true,
            }],
        )
        .unwrap();

        let fifo_path = datadir.join("pipe.dat");
        let status = std::process::Command::new("mkfifo")
            .arg(&fifo_path)
            .status()
            .unwrap();
        assert!(status.success());

        let mut rpc = Rpc::new();
        assert!(
            rpc.chain
                .handle
                .snapshot()
                .is_initial_download(crate::net::clock())
        );
        rpc.server = rpc.server.with_snapshot_dir(datadir.clone());
        let mut announcements = rpc.chain.handle.watch_announcements();

        let expected = error(
            -10,
            "Can only import the mempool after the block download and sync is done.",
        );
        assert_eq!(
            rpc.error("importmempool", r#"["valid/mempool.dat"]"#),
            expected
        );
        assert_eq!(rpc.error("importmempool", r#"["missing.dat"]"#), expected);
        assert_eq!(rpc.error("importmempool", r#"["pipe.dat"]"#), expected);
        assert_eq!(
            rpc.result("getrawmempool", "[false, true]"),
            r#"{"txids":[],"mempool_sequence":1}"#
        );
        assert!(matches!(
            announcements.try_recv(),
            Err(tokio::sync::broadcast::error::TryRecvError::Empty)
        ));

        std::fs::remove_dir_all(&datadir).unwrap();
    }

    #[test]
    fn importmempool_preserves_storage_errors() {
        let error = crate::storage::StorageError::NeedsRecovery;
        let mapped_storage =
            super::map_import_mempool_error(crate::mempool_desk::ImportError::Storage(error));
        assert_eq!(mapped_storage.code, super::super::RPC_INTERNAL_ERROR);
        assert_eq!(
            mapped_storage.message,
            format!("Failed to import mempool: {error}")
        );
    }
}
