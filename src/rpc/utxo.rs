const GET_TX_OUT_ARGS: [super::HelpArg; 3] = [
    super::HelpArg {
        name: "txid",
        aliases: &[],
        arg_type: "string",
        requirement: super::Requirement::Required,
        description: "The transaction id as 64 hexadecimal digits",
    },
    super::HelpArg {
        name: "n",
        aliases: &[],
        arg_type: "numeric",
        requirement: super::Requirement::Required,
        description: "The index of the output in the transaction",
    },
    super::HelpArg {
        name: "include_mempool",
        aliases: &[],
        arg_type: "boolean",
        requirement: super::Requirement::Optional { default: "true" },
        description: "true to add the outputs of mempool transactions and hide the outputs that they spend",
    },
];

const GET_TX_OUT_SET_INFO_ARGS: [super::HelpArg; 3] = [
    super::HelpArg {
        name: "hash_type",
        aliases: &[],
        arg_type: "string",
        requirement: super::Requirement::Optional {
            default: "\"hash_serialized_3\"",
        },
        description: "The hash to calculate: \"hash_serialized_3\" or \"none\"",
    },
    super::HelpArg {
        name: "hash_or_height",
        aliases: &[],
        arg_type: "string or numeric",
        requirement: super::Requirement::Optional {
            default: "the current best block",
        },
        description: "Refused: elo has no coinstatsindex to read an earlier block from",
    },
    super::HelpArg {
        name: "use_index",
        aliases: &[],
        arg_type: "boolean",
        requirement: super::Requirement::Optional { default: "true" },
        description: "Has no effect: elo has no coinstatsindex",
    },
];

const DUMP_SWIFT_SYNC_HINTS_ARGS: [super::HelpArg; 1] = [super::HelpArg {
    name: "path",
    aliases: &[],
    arg_type: "string",
    requirement: super::Requirement::Required,
    description: "Path to the output hints file inside --datadir (relative or absolute, without '..' components or symlinks; refuses to overwrite existing files)",
}];

const DUMP_TX_OUT_SET_ARGS: [super::HelpArg; 3] = [
    super::HelpArg {
        name: "path",
        aliases: &[],
        arg_type: "string",
        requirement: super::Requirement::Required,
        description: "Path to the output snapshot file inside --datadir (relative or absolute, without '..' components or symlinks; refuses to overwrite existing files)",
    },
    super::HelpArg {
        name: "type",
        aliases: &[],
        arg_type: "string",
        requirement: super::Requirement::Optional {
            default: "\"latest\"",
        },
        description: "The type of snapshot to write: \"latest\"",
    },
    super::HelpArg {
        name: "options",
        aliases: &[],
        arg_type: "json object",
        requirement: super::Requirement::Optional { default: "{}" },
        description: "Optional snapshot options object",
    },
];

const LOAD_TX_OUT_SET_ARGS: [super::HelpArg; 1] = [super::HelpArg {
    name: "path",
    aliases: &[],
    arg_type: "string",
    requirement: super::Requirement::Required,
    description: "Path to the UTXO snapshot file inside --datadir (relative or absolute, without '..' components or symlinks)",
}];

pub(super) const GET_TX_OUT_HELP: super::HelpEntry = super::HelpEntry {
    category: super::HelpCategory::Blockchain,
    name: "gettxout",
    synopsis: "gettxout \"txid\" n ( include_mempool )",
    description: "Returns details about an unspent transaction output, or null when it is spent or unknown.",
    args: &GET_TX_OUT_ARGS,
    result: "\
For a spent or unknown output:
null

For an unspent output:
{
  \"bestblock\": \"hex\",            (string) The hash of the best block
  \"confirmations\": n,            (numeric) The number of confirmations, 0 for a mempool transaction
  \"value\": n,                    (numeric) The value in BTC
  \"scriptPubKey\": {
    \"asm\": \"str\",                (string) The script in readable form
    \"desc\": \"str\",               (string) The inferred descriptor
    \"hex\": \"hex\",                (string) The script in hex
    \"address\": \"str\",            (string, optional) The address, when the script has one
    \"type\": \"str\"                (string) The script type, such as pubkeyhash
  },
  \"coinbase\": bool               (boolean) Whether a coinbase transaction made the output
}",
};

const GET_TX_OUT_PROOF_ARGS: [super::HelpArg; 2] = [
    super::HelpArg {
        name: "txids",
        aliases: &[],
        arg_type: "json array",
        requirement: super::Requirement::Required,
        description: "The transaction ids to filter",
    },
    super::HelpArg {
        name: "blockhash",
        aliases: &[],
        arg_type: "string",
        requirement: super::Requirement::Optional {
            default: "looked up from --txindex",
        },
        description: "If specified, looks for txid in the block with this hash",
    },
];

const VERIFY_TX_OUT_PROOF_ARGS: [super::HelpArg; 1] = [super::HelpArg {
    name: "proof",
    aliases: &[],
    arg_type: "string",
    requirement: super::Requirement::Required,
    description: "The hex-encoded proof generated by gettxoutproof",
}];

pub(super) const GET_TX_OUT_PROOF_HELP: super::HelpEntry = super::HelpEntry {
    category: super::HelpCategory::Blockchain,
    name: "gettxoutproof",
    synopsis: "gettxoutproof [\"txid\",...] ( \"blockhash\" )",
    description: "Returns a hex-encoded proof that \"txid\" was included in a block. Omitting blockhash requires --txindex.",
    args: &GET_TX_OUT_PROOF_ARGS,
    result: "\"data\"    (string) A string that is a serialized, hex-encoded data for the proof.",
};

pub(super) const VERIFY_TX_OUT_PROOF_HELP: super::HelpEntry = super::HelpEntry {
    category: super::HelpCategory::Blockchain,
    name: "verifytxoutproof",
    synopsis: "verifytxoutproof \"proof\"",
    description: "Verifies that a proof points to a transaction in a block, returning the transaction it commits to and throwing an RPC error if the block is not in our best chain.",
    args: &VERIFY_TX_OUT_PROOF_ARGS,
    result: "\
[
  \"txid\",    (string) The txid(s) which the proof commits to, or empty array if the proof cannot be validated.
  ...
]",
};

pub(super) const GET_TX_OUT_SET_INFO_HELP: super::HelpEntry = super::HelpEntry {
    category: super::HelpCategory::Blockchain,
    name: "gettxoutsetinfo",
    synopsis: "gettxoutsetinfo ( \"hash_type\" hash_or_height use_index )",
    description: "Returns statistics about the set of unspent transaction outputs. It reads the full set, which can take minutes. Not available in a batch.",
    args: &GET_TX_OUT_SET_INFO_ARGS,
    result: "\
{
  \"height\": n,                   (numeric) The height of the block that the statistics describe
  \"bestblock\": \"hex\",            (string) The hash of that block
  \"txouts\": n,                   (numeric) The number of unspent outputs
  \"bogosize\": n,                 (numeric) A size metric that does not depend on the database
  \"hash_serialized_3\": \"hex\",    (string, optional) The hash of the set, absent when hash_type is none
  \"total_amount\": n,             (numeric) The sum of the values in BTC
  \"transactions\": n              (numeric) The number of transactions with unspent outputs
}",
};

pub(super) const DUMP_SWIFT_SYNC_HINTS_HELP: super::HelpEntry = super::HelpEntry {
    category: super::HelpCategory::Blockchain,
    name: "dumpswiftsynchints",
    synopsis: "dumpswiftsynchints \"path\"",
    description: "Writes SwiftSync hints for the connected tip to a new file inside --datadir; never overwrites existing files. Requires --datadir. Not available in a batch.",
    args: &DUMP_SWIFT_SYNC_HINTS_ARGS,
    result: "\
{
  \"path\": \"str\",                 (string) The path that the hints file was written to
  \"height\": n,                   (numeric) The height of the connected tip block
  \"blockhash\": \"hex\",            (string) The hash of the connected tip block
  \"unspent_outputs\": n,          (numeric) The number of unspent outputs marked in the hints file
  \"bytes_written\": n,            (numeric) The number of bytes written to the hints file
  \"sha256\": \"hex\"                (string) The SHA-256 digest of the hints file in hex
}",
};

pub(super) const DUMP_TX_OUT_SET_HELP: super::HelpEntry = super::HelpEntry {
    category: super::HelpCategory::Blockchain,
    name: "dumptxoutset",
    synopsis: "dumptxoutset \"path\" ( \"type\" options )",
    description: "Writes the serialized UTXO set to a new file inside --datadir for use with loadtxoutset; never overwrites existing files. Requires --datadir. Not available in a batch.",
    args: &DUMP_TX_OUT_SET_ARGS,
    result: "\
{
  \"coins_written\": n,            (numeric) The number of coins written in the snapshot
  \"base_hash\": \"hex\",            (string) The hash of the base of the snapshot
  \"base_height\": n,              (numeric) The height of the base of the snapshot
  \"path\": \"str\",                 (string) The path that the snapshot was written to
  \"txoutset_hash\": \"hex\",        (string) The hash of the UTXO set contents
  \"nchaintx\": n                  (numeric) The number of transactions in the chain up to and including the base block
}",
};

pub(super) const LOAD_TX_OUT_SET_HELP: super::HelpEntry = super::HelpEntry {
    category: super::HelpCategory::Blockchain,
    name: "loadtxoutset",
    synopsis: "loadtxoutset \"path\"",
    description: "Loads a serialized UTXO snapshot from a file inside --datadir and starts background validation from genesis. Requires --datadir. Not available in a batch.",
    args: &LOAD_TX_OUT_SET_ARGS,
    result: "\
{
  \"coins_loaded\": n,             (numeric) The number of coins loaded from the snapshot
  \"tip_hash\": \"hex\",             (string) The hash of the base of the snapshot
  \"base_height\": n,              (numeric) The height of the base of the snapshot
  \"path\": \"str\"                  (string) The path that the snapshot was loaded from
}",
};

pub(super) const GET_CHAIN_STATES_HELP: super::HelpEntry = super::HelpEntry {
    category: super::HelpCategory::Blockchain,
    name: "getchainstates",
    synopsis: "getchainstates",
    description: "Returns information about active chainstates.",
    args: &[],
    result: "\
{
  \"headers\": n,                  (numeric) The number of headers seen so far
  \"chainstates\": [
    {
      \"blocks\": n,               (numeric) Number of blocks in this chainstate
      \"bestblockhash\": \"hex\",    (string) Blockhash of the tip
      \"bits\": \"hex\",             (string) nBits: compact representation of the block difficulty target
      \"target\": \"hex\",           (string) The difficulty target
      \"difficulty\": n,           (numeric) Difficulty of the tip
      \"verificationprogress\": n, (numeric) Progress towards the network tip
      \"coins_db_cache_bytes\": n, (numeric) Alias for coins_tip_cache_bytes
      \"coins_tip_cache_bytes\": n, (numeric) Estimated bytes currently held in this chainstate's UTXO nursery
      \"snapshot_blockhash\": \"hex\", (string, optional) Base blockhash of the assumeutxo snapshot
      \"validated\": bool          (boolean) Whether this chainstate has been fully validated from genesis
    }
  ]
}",
};

fn output_index_param(value: Option<&crate::json::Value>) -> Result<u32, super::RpcError> {
    let index = value
        .ok_or_else(|| super::RpcError::new(super::RPC_MISC_ERROR, "Missing parameter: n"))?
        .as_i64()
        .ok_or_else(|| {
            super::RpcError::new(
                super::RPC_TYPE_ERROR,
                "JSON value is not an integer as expected",
            )
        })?;
    u32::try_from(index)
        .map_err(|_| super::RpcError::new(super::RPC_MISC_ERROR, "JSON integer out of range"))
}

pub(super) fn read_error(error: crate::chain::ReadUtxoError) -> super::RpcError {
    use crate::chain::ReadUtxoError;
    let message = match error {
        ReadUtxoError::CommitInFlight => String::from("Storage commit in flight"),
        ReadUtxoError::ChangedDuringScan => {
            String::from("The UTXO set on disk changed during the scan. Try again.")
        }
        ReadUtxoError::ScanTaskFailed => String::from("Unable to read UTXO set"),
        ReadUtxoError::MissingDuringReorg => String::from(
            "An output that the transaction spends is not available during a chain reorganization. Try again.",
        ),
        ReadUtxoError::Storage(error) => format!("Unable to read UTXO set: {error}"),
    };
    super::RpcError::new(super::RPC_INTERNAL_ERROR, message)
}

fn output_json(
    output: &crate::mempool_desk::UnspentOutput,
    network: crate::chainparams::Network,
) -> crate::json::Value {
    let (confirmations, is_coinbase) = match output.status {
        crate::mempool_desk::UnspentStatus::Mempool => (0, false),
        crate::mempool_desk::UnspentStatus::Confirmed {
            confirmations,
            is_coinbase,
            ..
        } => (confirmations.get(), is_coinbase),
    };
    super::object([
        (
            "bestblock",
            crate::json::Value::String(crate::chain::hash_display(output.best_block).to_string()),
        ),
        (
            "confirmations",
            crate::json::Value::unsigned(super::usize_to_u64(confirmations)),
        ),
        (
            "value",
            crate::json::Value::btc_amount(output.value.satoshis()),
        ),
        (
            "scriptPubKey",
            crate::script_text::script_pubkey_json(&output.script_pubkey, network),
        ),
        ("coinbase", crate::json::Value::Bool(is_coinbase)),
    ])
}

fn stats_json(stats: &crate::utxo::UtxoSetStats) -> crate::json::Value {
    let field = |name: &str, value| (String::from(name), value);
    let hash_value =
        |hash| crate::json::Value::String(crate::chain::hash_display(hash).to_string());
    let mut fields = vec![
        field(
            "height",
            crate::json::Value::unsigned(super::usize_to_u64(stats.height())),
        ),
        field("bestblock", hash_value(stats.best_block())),
        field("txouts", crate::json::Value::unsigned(stats.txouts())),
        field("bogosize", crate::json::Value::unsigned(stats.bogosize())),
    ];
    if let Some(hash) = stats.hash_serialized_3() {
        fields.push(field("hash_serialized_3", hash_value(hash)));
    }
    fields.push(field(
        "total_amount",
        crate::json::Value::btc_amount(stats.total_amount()),
    ));
    fields.push(field(
        "transactions",
        crate::json::Value::unsigned(stats.transactions()),
    ));
    crate::json::Value::Object(fields)
}

fn set_info_params(params: super::Params) -> Result<crate::utxo::UtxoSetHash, super::RpcError> {
    let [hash_type, hash_or_height, use_index] =
        super::take_params(params, &GET_TX_OUT_SET_INFO_ARGS)?;
    let hash = match super::optional_str_param(hash_type.as_ref())? {
        None | Some("hash_serialized_3") => crate::utxo::UtxoSetHash::Serialized3,
        Some("none") => crate::utxo::UtxoSetHash::None,
        Some("muhash") => {
            return Err(super::RpcError::new(
                super::RPC_INVALID_PARAMETER,
                "hash_type muhash is not supported, use hash_serialized_3 or none",
            ));
        }
        Some(other) => {
            return Err(super::RpcError::new(
                super::RPC_INVALID_PARAMETER,
                format!("'{other}' is not a valid hash_type"),
            ));
        }
    };
    super::optional_bool_param(use_index.as_ref())?;
    if hash_or_height.is_some_and(|value| !value.is_null()) {
        return Err(super::RpcError::new(
            super::RPC_INVALID_PARAMETER,
            "Querying specific block heights requires coinstatsindex",
        ));
    }
    Ok(hash)
}

struct RequestedTxids {
    first: bitcoin_hashes::sha256d::Hash,
    set: std::collections::HashSet<bitcoin_hashes::sha256d::Hash>,
}

fn txids_param(value: Option<&crate::json::Value>) -> Result<RequestedTxids, super::RpcError> {
    let value = value
        .ok_or_else(|| super::RpcError::new(super::RPC_MISC_ERROR, "Missing parameter: txids"))?;
    let crate::json::Value::Array(items) = value else {
        return Err(super::RpcError::new(
            super::RPC_TYPE_ERROR,
            "JSON value is not an array as expected",
        ));
    };
    let Some((first_item, rest_items)) = items.split_first() else {
        return Err(super::RpcError::new(
            super::RPC_INVALID_PARAMETER,
            "Parameter 'txids' cannot be empty",
        ));
    };
    let mut set = std::collections::HashSet::with_capacity(
        items.len().min(crate::merkle::PARTIAL_MERKLE_TX_COUNT_MAX),
    );
    let first = super::parse_hash_argument("txid", super::parse_str_param(first_item)?)?;
    let inserted = set.insert(first);
    assert!(inserted);
    for item in rest_items {
        let text = super::parse_str_param(item)?;
        let txid = super::parse_hash_argument("txid", text)?;
        if !set.insert(txid) {
            return Err(super::RpcError::new(
                super::RPC_INVALID_PARAMETER,
                format!(
                    "Invalid parameter, duplicated txid: {}",
                    crate::chain::hash_display(txid)
                ),
            ));
        }
    }
    assert_eq!(set.len(), items.len());
    assert!(set.contains(&first));
    Ok(RequestedTxids { first, set })
}

fn build_tx_out_proof(
    plan: &crate::chain::BlockReadPlan,
    requested: &RequestedTxids,
) -> Result<String, super::RpcError> {
    use crate::serialize::Encode;

    assert!(!requested.set.is_empty());
    assert!(requested.set.contains(&requested.first));
    let raw = plan.read_raw().map_err(super::read_stored_block_error)?;
    let summary = crate::block::Block::scan_summary(&raw).ok_or_else(|| {
        super::RpcError::new(super::RPC_INTERNAL_ERROR, "Block data could not be decoded")
    })?;
    if summary.header.hash() != plan.info().hash {
        return Err(super::RpcError::new(
            super::RPC_INTERNAL_ERROR,
            "Block data hash mismatch",
        ));
    }
    let transactions = summary.transactions.ok_or_else(|| {
        super::RpcError::new(super::RPC_INTERNAL_ERROR, "Block data has no transactions")
    })?;
    if transactions.txids.len() > crate::merkle::PARTIAL_MERKLE_TX_COUNT_MAX {
        return Err(super::RpcError::new(
            super::RPC_INTERNAL_ERROR,
            "Block data transaction count exceeds limit",
        ));
    }
    if requested.set.len() > transactions.txids.len() {
        return Err(super::RpcError::new(
            super::RPC_INVALID_ADDRESS_OR_KEY,
            "Not all transactions found in specified or retrieved block",
        ));
    }
    let mut found = std::collections::HashSet::with_capacity(requested.set.len());
    let mut txid_bytes = Vec::with_capacity(transactions.txids.len());
    let mut matches = Vec::with_capacity(transactions.txids.len());
    for txid in &transactions.txids {
        let is_match = requested.set.contains(txid);
        if is_match {
            found.insert(*txid);
        }
        txid_bytes.push(txid.to_byte_array());
        matches.push(is_match);
    }
    if found.len() != requested.set.len() {
        return Err(super::RpcError::new(
            super::RPC_INVALID_ADDRESS_OR_KEY,
            "Not all transactions found in specified or retrieved block",
        ));
    }
    let built = crate::merkle::PartialMerkleTree::build_with_root(&txid_bytes, &matches);
    if built.root != summary.header.merkle_root {
        return Err(super::RpcError::new(
            super::RPC_INTERNAL_ERROR,
            "Block data merkle root mismatch",
        ));
    }
    assert_eq!(
        usize::try_from(built.tree.tx_count()).expect("tx_count fits in usize"),
        transactions.txids.len()
    );
    let merkle_block = crate::merkle::MerkleBlock {
        header: summary.header,
        partial_tree: built.tree,
    };
    let mut encoded = Vec::new();
    merkle_block.encode(&mut encoded);
    Ok(crate::json::hex_lower(&encoded))
}

enum TxOutProofTarget {
    Block(bitcoin_hashes::sha256d::Hash),
    IndexedTransaction(bitcoin_hashes::sha256d::Hash),
}

fn tx_out_proof_target(
    blockhash_value: Option<&crate::json::Value>,
    requested: &RequestedTxids,
    txindex_enabled: bool,
) -> Result<TxOutProofTarget, super::RpcError> {
    assert!(!requested.set.is_empty());
    assert!(requested.set.contains(&requested.first));
    if let Some(hash) = super::optional_str_param(blockhash_value)?
        .map(super::parse_display_hash)
        .transpose()?
    {
        return Ok(TxOutProofTarget::Block(hash));
    }
    if txindex_enabled {
        return Ok(TxOutProofTarget::IndexedTransaction(requested.first));
    }
    Err(super::RpcError::new(
        super::RPC_INVALID_ADDRESS_OR_KEY,
        "Omitting blockhash requires --txindex. Use --txindex or provide a blockhash.",
    ))
}

enum ParsedTxOutProof {
    Invalid,
    Verified {
        block_hash: bitcoin_hashes::sha256d::Hash,
        tx_count: std::num::NonZeroU32,
        matched: Vec<[u8; 32]>,
    },
}

fn parse_tx_out_proof(
    proof_value: Option<&crate::json::Value>,
) -> Result<ParsedTxOutProof, super::RpcError> {
    let proof_hex = super::require_str_param(proof_value, "proof")?;
    let raw = super::hex_bytes(proof_hex).ok_or_else(|| {
        super::RpcError::new(
            super::RPC_INVALID_PARAMETER,
            format!("argument must be hexadecimal string (not '{proof_hex}')"),
        )
    })?;
    let merkle_block = crate::merkle::MerkleBlock::decode_exact(&raw).ok_or_else(|| {
        super::RpcError::new(
            super::RPC_DESERIALIZATION_ERROR,
            "MerkleBlock decode failed",
        )
    })?;
    let Some(extracted) = merkle_block.partial_tree.extract_matches() else {
        return Ok(ParsedTxOutProof::Invalid);
    };
    if extracted.root != merkle_block.header.merkle_root {
        return Ok(ParsedTxOutProof::Invalid);
    }
    let tx_count = std::num::NonZeroU32::new(merkle_block.partial_tree.tx_count())
        .expect("extracted partial merkle tree has non-zero tx_count");
    assert!(
        extracted.matched.len() <= usize::try_from(tx_count.get()).expect("tx_count fits in usize")
    );
    Ok(ParsedTxOutProof::Verified {
        block_hash: merkle_block.header.hash(),
        tx_count,
        matched: extracted.matched,
    })
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum DatadirPathKind {
    Snapshot,
    Mempool,
}

impl DatadirPathKind {
    const fn param_name(self) -> &'static str {
        match self {
            DatadirPathKind::Snapshot => "path",
            DatadirPathKind::Mempool => "filepath",
        }
    }

    const fn missing_datadir_message(self) -> &'static str {
        match self {
            DatadirPathKind::Snapshot => "UTXO snapshot RPCs require --datadir",
            DatadirPathKind::Mempool => "importmempool requires --datadir",
        }
    }

    const fn label(self) -> &'static str {
        match self {
            DatadirPathKind::Snapshot => "Snapshot",
            DatadirPathKind::Mempool => "Mempool",
        }
    }
}

pub(super) struct SnapshotPathRequest {
    root: std::path::PathBuf,
    raw: String,
    kind: DatadirPathKind,
}

pub(super) struct SnapshotPath(std::path::PathBuf);

impl SnapshotPath {
    fn resolve(
        root: &std::path::Path,
        raw: &str,
        kind: DatadirPathKind,
    ) -> Result<SnapshotPath, super::RpcError> {
        assert!(!root.as_os_str().is_empty());
        assert!(!raw.is_empty());
        assert!(!raw.contains('\0'));

        let label = kind.label();
        let param_name = kind.param_name();
        let raw_path = std::path::Path::new(raw);
        let canonical_root = std::fs::canonicalize(root).map_err(|error| {
            super::RpcError::new(
                super::RPC_INVALID_PARAMETER,
                format!("{label} directory is not accessible: {error}"),
            )
        })?;
        let candidate = if raw_path.is_absolute() {
            let relative = raw_path
                .strip_prefix(root)
                .or_else(|_| raw_path.strip_prefix(&canonical_root))
                .map_err(|_| {
                    super::RpcError::new(
                        super::RPC_INVALID_PARAMETER,
                        format!("{label} path must be within the node data directory"),
                    )
                })?;
            if relative.as_os_str().is_empty() {
                return Err(super::RpcError::new(
                    super::RPC_INVALID_PARAMETER,
                    format!("{param_name} must refer to a file, not a directory"),
                ));
            }
            canonical_root.join(relative)
        } else {
            canonical_root.join(raw_path)
        };
        if candidate == canonical_root {
            return Err(super::RpcError::new(
                super::RPC_INVALID_PARAMETER,
                format!("{param_name} must refer to a file, not a directory"),
            ));
        }
        let Some(file_name) = candidate.file_name() else {
            return Err(super::RpcError::new(
                super::RPC_INVALID_PARAMETER,
                format!("{param_name} must refer to a file"),
            ));
        };
        let Some(parent) = candidate.parent() else {
            return Err(super::RpcError::new(
                super::RPC_INVALID_PARAMETER,
                format!("{label} path must be within the node data directory"),
            ));
        };
        let canonical_parent = std::fs::canonicalize(parent).map_err(|error| {
            super::RpcError::new(
                super::RPC_INVALID_PARAMETER,
                format!("{label} path parent is not accessible: {error}"),
            )
        })?;
        if !canonical_parent.starts_with(&canonical_root) {
            return Err(super::RpcError::new(
                super::RPC_INVALID_PARAMETER,
                format!("{label} path escapes the node data directory"),
            ));
        }
        let parent_metadata = std::fs::metadata(&canonical_parent).map_err(|error| {
            super::RpcError::new(
                super::RPC_INVALID_PARAMETER,
                format!("{label} path parent is not accessible: {error}"),
            )
        })?;
        if !parent_metadata.file_type().is_dir() {
            return Err(super::RpcError::new(
                super::RPC_INVALID_PARAMETER,
                format!("{label} path parent must be a directory"),
            ));
        }
        let resolved = canonical_parent.join(file_name);
        match std::fs::symlink_metadata(&resolved) {
            Ok(metadata) => {
                if metadata.file_type().is_symlink() {
                    return Err(super::RpcError::new(
                        super::RPC_INVALID_PARAMETER,
                        format!("{label} path must not be a symlink"),
                    ));
                }
                if metadata.file_type().is_dir() {
                    return Err(super::RpcError::new(
                        super::RPC_INVALID_PARAMETER,
                        format!("{label} path must refer to a file, not a directory"),
                    ));
                }
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => {
                return Err(super::RpcError::new(
                    super::RPC_INVALID_PARAMETER,
                    format!("{label} path is not accessible: {error}"),
                ));
            }
        }
        assert!(resolved.is_absolute());
        assert!(resolved.starts_with(&canonical_root));
        assert_ne!(resolved, canonical_root);
        assert!(resolved.file_name().is_some());
        Ok(SnapshotPath(resolved))
    }

    pub(super) fn into_path_buf(self) -> std::path::PathBuf {
        self.0
    }
}

pub(super) fn parse_datadir_path_request(
    snapshot_dir: Option<&std::path::Path>,
    value: Option<&crate::json::Value>,
    kind: DatadirPathKind,
) -> Result<SnapshotPathRequest, super::RpcError> {
    let param_name = kind.param_name();
    let raw = value
        .ok_or_else(|| {
            super::RpcError::new(
                super::RPC_MISC_ERROR,
                format!("Missing parameter: {param_name}"),
            )
        })?
        .as_str()
        .ok_or_else(|| {
            super::RpcError::new(
                super::RPC_TYPE_ERROR,
                "JSON value is not a string as expected",
            )
        })?;
    if raw.is_empty() {
        return Err(super::RpcError::new(
            super::RPC_INVALID_PARAMETER,
            format!("{param_name} must not be empty"),
        ));
    }
    if raw.contains('\0') {
        return Err(super::RpcError::new(
            super::RPC_INVALID_PARAMETER,
            format!("{param_name} must not contain NUL bytes"),
        ));
    }
    if raw.ends_with('/') {
        return Err(super::RpcError::new(
            super::RPC_INVALID_PARAMETER,
            format!("{param_name} must refer to a file, not a directory"),
        ));
    }
    let Some(root) = snapshot_dir else {
        return Err(super::RpcError::new(
            super::RPC_INVALID_PARAMETER,
            kind.missing_datadir_message(),
        ));
    };
    if raw.split('/').any(|segment| segment == "..") {
        return Err(super::RpcError::new(
            super::RPC_INVALID_PARAMETER,
            format!("{param_name} must not contain '..' components"),
        ));
    }
    if raw.rsplit('/').next() == Some(".") {
        return Err(super::RpcError::new(
            super::RPC_INVALID_PARAMETER,
            format!("{param_name} must refer to a file"),
        ));
    }
    let raw_path = std::path::Path::new(raw);
    if !matches!(
        raw_path.components().next_back(),
        Some(std::path::Component::Normal(_))
    ) {
        return Err(super::RpcError::new(
            super::RPC_INVALID_PARAMETER,
            format!("{param_name} must refer to a file"),
        ));
    }
    assert!(!root.as_os_str().is_empty());
    assert!(!raw.is_empty());
    Ok(SnapshotPathRequest {
        root: root.to_path_buf(),
        raw: raw.to_owned(),
        kind,
    })
}

fn parse_snapshot_path_request(
    snapshot_dir: Option<&std::path::Path>,
    value: Option<&crate::json::Value>,
) -> Result<SnapshotPathRequest, super::RpcError> {
    parse_datadir_path_request(snapshot_dir, value, DatadirPathKind::Snapshot)
}

pub(super) async fn resolve_datadir_path(
    request: SnapshotPathRequest,
) -> Result<SnapshotPath, super::RpcError> {
    super::run_blocking(move || SnapshotPath::resolve(&request.root, &request.raw, request.kind))
        .await?
}

async fn resolve_snapshot_request(
    parsed: Result<SnapshotPathRequest, super::RpcError>,
) -> Result<SnapshotPath, super::RpcError> {
    let request = parsed?;
    resolve_datadir_path(request).await
}

fn dump_swiftsync_hints_params(
    params: super::Params,
    snapshot_dir: Option<&std::path::Path>,
) -> Result<SnapshotPathRequest, super::RpcError> {
    let [path] = super::take_params(params, &DUMP_SWIFT_SYNC_HINTS_ARGS)?;
    parse_snapshot_path_request(snapshot_dir, path.as_ref())
}

fn dump_tx_out_set_params(
    params: super::Params,
    snapshot_dir: Option<&std::path::Path>,
) -> Result<SnapshotPathRequest, super::RpcError> {
    let [path, dump_type, options] = super::take_params(params, &DUMP_TX_OUT_SET_ARGS)?;
    let path = parse_snapshot_path_request(snapshot_dir, path.as_ref())?;
    match super::optional_str_param(dump_type.as_ref())? {
        None | Some("latest") => {}
        Some("rollback") => {
            return Err(super::RpcError::new(
                super::RPC_INVALID_PARAMETER,
                "rollback snapshot type is not supported, use latest",
            ));
        }
        Some(other) => {
            return Err(super::RpcError::new(
                super::RPC_INVALID_PARAMETER,
                format!("'{other}' is not a valid snapshot type"),
            ));
        }
    }
    if let Some(value) = options.as_ref().filter(|v| !v.is_null()) {
        let crate::json::Value::Object(entries) = value else {
            return Err(super::RpcError::new(
                super::RPC_TYPE_ERROR,
                "JSON value is not an object as expected",
            ));
        };
        if let Some((key, _)) = entries.first() {
            return Err(super::RpcError::new(
                super::RPC_INVALID_PARAMETER,
                format!("Unsupported dumptxoutset option '{key}'"),
            ));
        }
    }
    Ok(path)
}

fn load_tx_out_set_params(
    params: super::Params,
    snapshot_dir: Option<&std::path::Path>,
) -> Result<SnapshotPathRequest, super::RpcError> {
    let [path] = super::take_params(params, &LOAD_TX_OUT_SET_ARGS)?;
    parse_snapshot_path_request(snapshot_dir, path.as_ref())
}

fn dump_hints_info_json(info: &crate::utxo::DumpSwiftSyncHintsInfo) -> crate::json::Value {
    assert!(info.height <= crate::swiftsync::HINTSFILE_HEIGHT_MAX);
    assert!(
        info.bytes_written
            >= u64::try_from(crate::swiftsync::HINTSFILE_HEADER_SIZE).expect("usize fits in u64")
    );
    super::object([
        (
            "path",
            crate::json::Value::String(info.path.to_string_lossy().into_owned()),
        ),
        (
            "height",
            crate::json::Value::unsigned(u64::from(info.height)),
        ),
        (
            "blockhash",
            crate::json::Value::String(crate::chain::hash_display(info.block_hash).to_string()),
        ),
        (
            "unspent_outputs",
            crate::json::Value::unsigned(info.unspent_outputs),
        ),
        (
            "bytes_written",
            crate::json::Value::unsigned(info.bytes_written),
        ),
        (
            "sha256",
            crate::json::Value::String(super::hex_lower(&info.sha256)),
        ),
    ])
}

fn dump_info_json(info: &crate::utxo::DumpTxOutSetInfo) -> crate::json::Value {
    super::object([
        (
            "coins_written",
            crate::json::Value::unsigned(info.coins_written),
        ),
        (
            "base_hash",
            crate::json::Value::String(crate::chain::hash_display(info.base_hash).to_string()),
        ),
        (
            "base_height",
            crate::json::Value::unsigned(super::usize_to_u64(info.base_height)),
        ),
        (
            "path",
            crate::json::Value::String(info.path.to_string_lossy().into_owned()),
        ),
        (
            "txoutset_hash",
            crate::json::Value::String(crate::chain::hash_display(info.txoutset_hash).to_string()),
        ),
        ("nchaintx", crate::json::Value::unsigned(info.nchaintx)),
    ])
}

fn load_info_json(info: &crate::chain::LoadTxOutSetInfo) -> crate::json::Value {
    super::object([
        (
            "coins_loaded",
            crate::json::Value::unsigned(info.coins_loaded),
        ),
        (
            "tip_hash",
            crate::json::Value::String(crate::chain::hash_display(info.tip_hash).to_string()),
        ),
        (
            "base_height",
            crate::json::Value::unsigned(super::usize_to_u64(info.base_height)),
        ),
        (
            "path",
            crate::json::Value::String(info.path.to_string_lossy().into_owned()),
        ),
    ])
}

fn chain_states_json(info: &crate::chain::ChainStatesInfo) -> crate::json::Value {
    let chainstates = info
        .chainstates
        .iter()
        .map(|state| {
            let mut fields = vec![
                (
                    String::from("blocks"),
                    crate::json::Value::unsigned(super::usize_to_u64(state.blocks)),
                ),
                (
                    String::from("bestblockhash"),
                    crate::json::Value::String(
                        crate::chain::hash_display(state.best_block_hash).to_string(),
                    ),
                ),
                (
                    String::from("bits"),
                    crate::json::Value::String(format!("{:08x}", state.bits)),
                ),
                (
                    String::from("target"),
                    crate::json::Value::String(super::hex_lower(&state.target)),
                ),
                (
                    String::from("difficulty"),
                    crate::json::Value::float(state.difficulty),
                ),
                (
                    String::from("verificationprogress"),
                    crate::json::Value::float(state.verification_progress),
                ),
                (
                    String::from("coins_db_cache_bytes"),
                    crate::json::Value::unsigned(state.coins_tip_cache_bytes),
                ),
                (
                    String::from("coins_tip_cache_bytes"),
                    crate::json::Value::unsigned(state.coins_tip_cache_bytes),
                ),
            ];
            if let Some(snapshot_hash) = state.snapshot_blockhash {
                fields.push((
                    String::from("snapshot_blockhash"),
                    crate::json::Value::String(
                        crate::chain::hash_display(snapshot_hash).to_string(),
                    ),
                ));
            }
            fields.push((
                String::from("validated"),
                crate::json::Value::Bool(state.validated),
            ));
            crate::json::Value::Object(fields)
        })
        .collect();
    super::object([
        (
            "headers",
            crate::json::Value::unsigned(super::usize_to_u64(info.headers)),
        ),
        ("chainstates", crate::json::Value::Array(chainstates)),
    ])
}

fn dump_hints_error(error: crate::chain_owner::DumpSwiftSyncHintsCallError) -> super::RpcError {
    match error {
        crate::chain_owner::DumpSwiftSyncHintsCallError::Scan(
            crate::chain::HintsScanError::ReadUtxo(error),
        ) => read_error(error),
        crate::chain_owner::DumpSwiftSyncHintsCallError::Scan(
            crate::chain::HintsScanError::SnapshotValidationIncomplete,
        ) => super::RpcError::new(
            super::RPC_MISC_ERROR,
            "Cannot write SwiftSync hints while assumeutxo background validation is incomplete",
        ),
        crate::chain_owner::DumpSwiftSyncHintsCallError::Scan(
            crate::chain::HintsScanError::SnapshotBackedUnsupported,
        ) => super::RpcError::new(
            super::RPC_MISC_ERROR,
            "Cannot write SwiftSync hints on a snapshot-backed chain without per-block output ranges from genesis",
        ),
        crate::chain_owner::DumpSwiftSyncHintsCallError::Scan(
            crate::chain::HintsScanError::Hintsfile(error),
        ) => super::RpcError::new(
            super::RPC_MISC_ERROR,
            format!("Unable to write SwiftSync hints: {error}"),
        ),
        crate::chain_owner::DumpSwiftSyncHintsCallError::Dump(
            crate::utxo::DumpHintsError::FileExists,
        ) => super::RpcError::new(
            super::RPC_INVALID_PARAMETER,
            "File already exists; refusing to overwrite existing hints file",
        ),
        crate::chain_owner::DumpSwiftSyncHintsCallError::Dump(
            crate::utxo::DumpHintsError::Interrupted,
        ) => super::RpcError::new(super::RPC_INTERNAL_ERROR, "Shutting down"),
        crate::chain_owner::DumpSwiftSyncHintsCallError::Dump(
            crate::utxo::DumpHintsError::UtxoStorage(error),
        ) => super::RpcError::new(
            super::RPC_INTERNAL_ERROR,
            format!("Unable to read UTXO set: {error}"),
        ),
        crate::chain_owner::DumpSwiftSyncHintsCallError::Dump(
            crate::utxo::DumpHintsError::BlockMetaStorage(error),
        ) => super::RpcError::new(
            super::RPC_INTERNAL_ERROR,
            format!("Unable to read block metadata: {error}"),
        ),
        crate::chain_owner::DumpSwiftSyncHintsCallError::Dump(
            crate::utxo::DumpHintsError::CorruptBlockMeta,
        ) => super::RpcError::new(
            super::RPC_INTERNAL_ERROR,
            "Unable to read block metadata: corrupt block metadata",
        ),
        crate::chain_owner::DumpSwiftSyncHintsCallError::Dump(crate::utxo::DumpHintsError::Io(
            error,
        )) => super::RpcError::new(
            super::RPC_MISC_ERROR,
            format!("Unable to write SwiftSync hints: {error}"),
        ),
    }
}

fn dump_error(error: crate::chain_owner::DumpTxOutSetCallError) -> super::RpcError {
    match error {
        crate::chain_owner::DumpTxOutSetCallError::ReadUtxo(error) => read_error(error),
        crate::chain_owner::DumpTxOutSetCallError::Dump(
            crate::utxo::DumpSnapshotError::FileExists,
        ) => super::RpcError::new(
            super::RPC_INVALID_PARAMETER,
            "File already exists; refusing to overwrite existing snapshot file",
        ),
        crate::chain_owner::DumpTxOutSetCallError::Dump(
            crate::utxo::DumpSnapshotError::Interrupted,
        ) => super::RpcError::new(super::RPC_INTERNAL_ERROR, "Shutting down"),
        crate::chain_owner::DumpTxOutSetCallError::Dump(
            crate::utxo::DumpSnapshotError::Storage(error),
        ) => super::RpcError::new(
            super::RPC_INTERNAL_ERROR,
            format!("Unable to read UTXO set: {error}"),
        ),
        crate::chain_owner::DumpTxOutSetCallError::Dump(
            crate::utxo::DumpSnapshotError::Snapshot(error),
        ) => super::RpcError::new(
            super::RPC_MISC_ERROR,
            format!("Unable to write UTXO snapshot: {error}"),
        ),
    }
}

struct LoadErrorNetworkMismatch {
    expected: crate::chainparams::Network,
    found: crate::chainparams::Network,
}

fn load_error_network_names(mismatch: LoadErrorNetworkMismatch) -> (&'static str, &'static str) {
    assert_ne!(mismatch.expected, mismatch.found);
    let expected_name = mismatch.expected.rpc_chain_name();
    let found_name = mismatch.found.rpc_chain_name();
    let names = if expected_name == found_name {
        (mismatch.expected.dir_name(), mismatch.found.dir_name())
    } else {
        (expected_name, found_name)
    };
    assert!(!names.0.is_empty());
    assert!(!names.1.is_empty());
    if mismatch.expected.magic() != mismatch.found.magic() {
        assert_ne!(names.0, names.1);
    }
    names
}

fn load_error_unknown_snapshot_block(
    network: crate::chainparams::Network,
    height: usize,
    hash: bitcoin_hashes::sha256d::Hash,
) -> String {
    use std::fmt::Write;

    assert!(
        network
            .assumeutxo_for_height(height)
            .is_none_or(|data| data.block_hash != *hash.as_byte_array())
    );
    let mut message = format!(
        "Assumeutxo parameters are not known for snapshot block {} at height {height}. ",
        crate::chain::hash_display(hash)
    );
    let supported = network.assumeutxo_data();
    if supported.is_empty() {
        message.push_str("No assumeutxo heights are supported on this network");
    } else {
        message.push_str("Supported heights: ");
        for (index, entry) in supported.iter().enumerate() {
            assert!(entry.height > 0);
            if index > 0 {
                message.push_str(", ");
            }
            write!(&mut message, "{}", entry.height).expect("String formatting is infallible");
        }
    }
    message
}

fn load_error(error: crate::chain::LoadSnapshotError) -> super::RpcError {
    use crate::chain::LoadSnapshotError;
    match error {
        LoadSnapshotError::SnapshotAlreadyActive => super::RpcError::new(
            super::RPC_INVALID_PARAMETER,
            "Unable to load UTXO snapshot, assumeutxo block hash already active",
        ),
        LoadSnapshotError::CommitInFlight => {
            super::RpcError::new(super::RPC_INTERNAL_ERROR, "Storage commit in flight")
        }
        LoadSnapshotError::Io(error) => super::RpcError::new(
            super::RPC_MISC_ERROR,
            format!("Unable to open UTXO snapshot: {error}"),
        ),
        LoadSnapshotError::Snapshot(error) => super::RpcError::new(
            super::RPC_DESERIALIZATION_ERROR,
            format!("Unable to parse UTXO snapshot: {error}"),
        ),
        LoadSnapshotError::NetworkMismatch { expected, found } => {
            let (expected_name, found_name) =
                load_error_network_names(LoadErrorNetworkMismatch { expected, found });
            super::RpcError::new(
                super::RPC_INVALID_PARAMETER,
                format!(
                    "Snapshot network magic mismatch: expected {expected_name}, found {found_name}"
                ),
            )
        }
        LoadSnapshotError::BlockNotInHeaderChain(hash) => super::RpcError::new(
            super::RPC_INVALID_PARAMETER,
            format!(
                "A block corresponding to snapshot base blockhash {} is not in the validated header chain",
                crate::chain::hash_display(hash)
            ),
        ),
        LoadSnapshotError::BlockNotAheadOfTip {
            snapshot_height,
            connected_height,
        } => super::RpcError::new(
            super::RPC_INVALID_PARAMETER,
            format!(
                "Snapshot height {snapshot_height} is not ahead of current chain tip height {connected_height}"
            ),
        ),
        LoadSnapshotError::UnknownSnapshotBlock {
            network,
            height,
            hash,
        } => super::RpcError::new(
            super::RPC_INVALID_PARAMETER,
            load_error_unknown_snapshot_block(network, height, hash),
        ),
        LoadSnapshotError::CoinHeightExceedsSnapshot {
            coin_height,
            snapshot_height,
        } => super::RpcError::new(
            super::RPC_INVALID_PARAMETER,
            format!("Snapshot coin height {coin_height} exceeds snapshot height {snapshot_height}"),
        ),
        LoadSnapshotError::UtxoHashMismatch { expected, actual } => super::RpcError::new(
            super::RPC_VERIFY_ERROR,
            format!(
                "Snapshot UTXO hash mismatch: expected {}, got {}",
                crate::chain::hash_display(expected),
                crate::chain::hash_display(actual)
            ),
        ),
        LoadSnapshotError::Storage(error) => super::RpcError::new(
            super::RPC_INTERNAL_ERROR,
            format!("Unable to persist UTXO snapshot: {error}"),
        ),
    }
}

impl super::Server {
    pub(super) async fn get_tx_out_proof(
        &self,
        params: super::Params,
    ) -> Result<crate::json::Value, super::RpcError> {
        let [txids_value, blockhash_value] = super::take_params(params, &GET_TX_OUT_PROOF_ARGS)?;
        let requested = txids_param(txids_value.as_ref())?;
        let target =
            tx_out_proof_target(blockhash_value.as_ref(), &requested, self.indexes.txindex)?;
        let read_slot = self.block_read_slot().await;
        let plan = match target {
            TxOutProofTarget::Block(hash) => self
                .chain
                .block_read_plan(hash)
                .await
                .map_err(super::chain_unavailable)?
                .map_err(super::read_stored_block_error)?,
            TxOutProofTarget::IndexedTransaction(txid) => {
                assert!(self.indexes.txindex);
                assert_eq!(txid, requested.first);
                self.chain
                    .indexed_block_read_plan(txid, std::sync::Arc::clone(&read_slot))
                    .await
                    .map_err(super::chain_unavailable)?
                    .map_err(|error| match error {
                        crate::chain::ReadIndexError::TransactionNotFound => super::RpcError::new(
                            super::RPC_INVALID_ADDRESS_OR_KEY,
                            "Transaction not yet in block",
                        ),
                        other => super::index_error(other),
                    })?
            }
        };
        let hex = super::run_blocking(move || {
            let _read_slot = read_slot;
            build_tx_out_proof(&plan, &requested)
        })
        .await??;
        assert!(hex.len() > crate::block::BLOCK_HEADER_SIZE * 2);
        assert!(hex.len().is_multiple_of(2));
        Ok(crate::json::Value::String(hex))
    }

    pub(super) async fn verify_tx_out_proof(
        &self,
        params: super::Params,
    ) -> Result<crate::json::Value, super::RpcError> {
        let [proof_value] = super::take_params(params, &VERIFY_TX_OUT_PROOF_ARGS)?;
        let ParsedTxOutProof::Verified {
            block_hash,
            tx_count: proof_tx_count,
            matched,
        } = super::run_blocking(move || parse_tx_out_proof(proof_value.as_ref())).await??
        else {
            return Ok(crate::json::Value::Array(Vec::new()));
        };
        let info = self
            .chain
            .header_info(block_hash)
            .await
            .map_err(super::chain_unavailable)?;
        let Some(crate::chain::HeaderInfo {
            status:
                crate::chain::HeaderStatus::Connected {
                    tx_count: Some(block_tx_count),
                    ..
                },
            ..
        }) = info
        else {
            return Err(super::RpcError::new(
                super::RPC_INVALID_ADDRESS_OR_KEY,
                "Block not found in chain",
            ));
        };
        if proof_tx_count != block_tx_count {
            return Ok(crate::json::Value::Array(Vec::new()));
        }
        assert!(
            matched.len() <= usize::try_from(block_tx_count.get()).expect("tx_count fits in usize")
        );
        Ok(crate::json::Value::reversed_hex_array(
            matched.len(),
            matched.into_iter(),
        ))
    }

    pub(super) async fn get_tx_out(
        &self,
        params: super::Params,
    ) -> Result<crate::json::Value, super::RpcError> {
        let [txid, index, include_mempool] = super::take_params(params, &GET_TX_OUT_ARGS)?;
        let txid = super::require_hash_param(txid.as_ref(), "txid")?;
        let vout = output_index_param(index.as_ref())?;
        let view = if super::optional_bool_param(include_mempool.as_ref())?.unwrap_or(true) {
            crate::mempool_desk::CoinView::ChainAndMempool
        } else {
            crate::mempool_desk::CoinView::Chain
        };
        let outpoint = crate::transaction::OutPoint { txid, vout };
        let Some(outpoint) = crate::transaction::NonNullOutPoint::new(outpoint) else {
            return Ok(crate::json::Value::Null);
        };
        let output = self
            .chain
            .unspent_output(outpoint, view)
            .await
            .map_err(super::chain_unavailable)?
            .map_err(read_error)?;
        Ok(output.map_or(crate::json::Value::Null, |output| {
            output_json(&output, self.chain.network())
        }))
    }

    async fn answer_utxo_wait<'a, Input, Output, Error, Operation>(
        &'a self,
        parsed: Result<Input, super::RpcError>,
        reply: super::ReplyMode,
        run: impl FnOnce(Input) -> Operation + 'a,
        format: impl FnOnce(&Output) -> crate::json::Value + 'a,
        map_error: impl FnOnce(Error) -> super::RpcError + 'a,
    ) -> crate::http::Answer<'a>
    where
        Input: 'a,
        Output: 'a,
        Error: 'a,
        Operation:
            Future<Output = Result<Result<Output, Error>, crate::chain_owner::ChainCallError>> + 'a,
    {
        let shutting_down = || super::RpcError::new(super::RPC_INTERNAL_ERROR, "Shutting down");
        let started = parsed.and_then(|input| {
            if self.is_stopping() {
                return Err(shutting_down());
            }
            Ok((input, self.wait_permit()?))
        });
        match started {
            Err(error) => super::reply_singleton(reply, async |_| Err(error.into()))
                .await
                .into(),
            Ok((input, permit)) => crate::http::Answer::Wait(crate::http::Wait {
                permit,
                reply: Box::pin(super::reply_singleton(reply, async move |target| {
                    if self.is_stopping() {
                        return Err(shutting_down().into());
                    }
                    let mut stop = self.stop.subscribe();
                    let stopped = stop.wait_for(|stopping| *stopping);
                    let value = crate::http::unless(run(input), stopped)
                        .await
                        .map_err(|stopped| {
                            let stopping =
                                stopped.expect("stop channel stays open while server lives");
                            assert!(*stopping);
                            shutting_down()
                        })?
                        .map_err(super::chain_unavailable)?
                        .map(|output| format(&output))
                        .map_err(map_error)?;
                    super::encode_reply(&value, target)
                })),
            }),
        }
    }

    pub(super) async fn answer_tx_out_set_info(
        &self,
        params: super::Params,
        reply: super::ReplyMode,
    ) -> crate::http::Answer<'_> {
        self.answer_utxo_wait(
            set_info_params(params),
            reply,
            |hash| self.chain.utxo_stats(hash),
            stats_json,
            read_error,
        )
        .await
    }

    pub(super) async fn answer_dump_swiftsync_hints(
        &self,
        params: super::Params,
        reply: super::ReplyMode,
    ) -> crate::http::Answer<'_> {
        let parsed = resolve_snapshot_request(dump_swiftsync_hints_params(
            params,
            self.snapshot_dir.as_deref(),
        ))
        .await;
        self.answer_utxo_wait(
            parsed,
            reply,
            |path| self.chain.dump_swiftsync_hints(path.into_path_buf()),
            dump_hints_info_json,
            dump_hints_error,
        )
        .await
    }

    pub(super) async fn answer_dump_tx_out_set(
        &self,
        params: super::Params,
        reply: super::ReplyMode,
    ) -> crate::http::Answer<'_> {
        let parsed =
            resolve_snapshot_request(dump_tx_out_set_params(params, self.snapshot_dir.as_deref()))
                .await;
        self.answer_utxo_wait(
            parsed,
            reply,
            |path| self.chain.dump_tx_out_set(path.into_path_buf()),
            dump_info_json,
            dump_error,
        )
        .await
    }

    pub(super) async fn answer_load_tx_out_set(
        &self,
        params: super::Params,
        reply: super::ReplyMode,
    ) -> crate::http::Answer<'_> {
        let parsed =
            resolve_snapshot_request(load_tx_out_set_params(params, self.snapshot_dir.as_deref()))
                .await;
        self.answer_utxo_wait(
            parsed,
            reply,
            |path| self.chain.load_tx_out_set(path.into_path_buf()),
            load_info_json,
            load_error,
        )
        .await
    }

    pub(super) async fn get_chain_states(&self) -> Result<crate::json::Value, super::RpcError> {
        let info = self
            .chain
            .chain_states(crate::net::clock())
            .await
            .map_err(super::chain_unavailable)?;
        Ok(chain_states_json(&info))
    }
}

#[cfg(test)]
mod tests {
    use super::super::mempool::tests::{Rpc, coin, error, hex, output, spend, txid};
    use super::super::tests::{
        basic_auth, chain_with_connected_block, field, has_field, ok_json, post, start_server,
        temp_cookie,
    };

    #[test]
    fn gettxout_reads_the_chain_and_the_mempool() {
        let rpc = Rpc::new();
        let get = |txid: &str, vout: u32, rest: &str| {
            rpc.result("gettxout", &format!(r#"["{txid}",{vout}{rest}]"#))
        };
        let confirmed = crate::chain::hash_display(coin(0).txid).to_string();
        let on_chain = get(&confirmed, 0, "");
        assert_ne!(on_chain, "null");
        assert_eq!(get(&confirmed, 0, ",true"), on_chain);
        assert_eq!(get(&confirmed, 0, ",false"), on_chain);
        assert_eq!(get(&confirmed, 0, ",null"), on_chain);
        assert_eq!(get(&confirmed, u32::MAX, ""), "null");
        assert_eq!(get(&"00".repeat(32), 0, ""), "null");
        assert_eq!(get(&"00".repeat(32), u32::MAX, ""), "null");

        let data = crate::transaction::TxOut {
            value: 0,
            script_pubkey: vec![0x6a, 1, 7],
        };
        let parent = spend(&[coin(0)], vec![output(9_000_000), data]);
        rpc.result("sendrawtransaction", &format!(r#"["{}",0]"#, hex(&parent)));
        let parent_txid = txid(&parent);
        assert_eq!(get(&confirmed, 0, ""), "null");
        assert_eq!(get(&confirmed, 0, ",false"), on_chain);
        assert_eq!(get(&parent_txid, 0, ",false"), "null");
        assert_eq!(get(&parent_txid, 2, ""), "null");
        let best_block = rpc.result("getbestblockhash", "[]");
        assert_eq!(
            get(&parent_txid, 1, ""),
            format!(
                r#"{{"bestblock":{best_block},"confirmations":0,"value":0.00000000,"scriptPubKey":{{"asm":"OP_RETURN 7","desc":"raw(6a0107)#4zxeh3wj","hex":"6a0107","type":"nulldata"}},"coinbase":false}}"#
            )
        );
        assert!(get(&parent_txid, 0, "").contains(r#""confirmations":0,"value":0.09000000,"#));

        let child = spend(
            &[crate::transaction::OutPoint {
                txid: parent.txid(),
                vout: 0,
            }],
            vec![output(8_000_000)],
        );
        rpc.result("sendrawtransaction", &format!(r#"["{}",0]"#, hex(&child)));
        assert_eq!(get(&parent_txid, 0, ""), "null");
        assert_ne!(get(&txid(&child), 0, ""), "null");
    }

    #[test]
    fn gettxout_describes_a_coinbase_output_and_takes_named_parameters() {
        let (chain, block) = chain_with_connected_block();
        let server = start_server(&chain, temp_cookie("gettxout")).unwrap();
        let coinbase = block.transactions.unwrap().first.txid();
        let body = format!(
            r#"{{"jsonrpc":"2.0","id":1,"method":"gettxout","params":{{"n":0,"txid":"{}","include_mempool":false}}}}"#,
            crate::chain::hash_display(coinbase)
        );
        let reply = ok_json(post(&server, Some(&basic_auth(&server)), &body));
        assert_eq!(
            field(&reply, "result").to_json(),
            format!(
                r#"{{"bestblock":"{}","confirmations":1,"value":50.00000000,"scriptPubKey":{{"asm":"1","desc":"raw(51)#8lvh9jxk","hex":"51","type":"nonstandard"}},"coinbase":true}}"#,
                crate::chain::hash_display(block.header.hash())
            )
        );
    }

    #[test]
    fn utxo_queries_refuse_bad_parameters() {
        let rpc = Rpc::new();
        let id = "11".repeat(32);
        for (params, code, message) in [
            (String::from("[]"), -1, "Missing parameter: txid"),
            (format!(r#"["{id}"]"#), -1, "Missing parameter: n"),
            (
                String::from(r#"["00",0]"#),
                -8,
                "txid must be of length 64 (not 2)",
            ),
            (
                format!(r#"["{id}","0"]"#),
                -3,
                "JSON value is not an integer as expected",
            ),
            (
                format!(r#"["{id}",1.5]"#),
                -3,
                "JSON value is not an integer as expected",
            ),
            (format!(r#"["{id}",-1]"#), -1, "JSON integer out of range"),
            (
                format!(r#"["{id}",4294967296]"#),
                -1,
                "JSON integer out of range",
            ),
            (
                format!(r#"["{id}",0,1]"#),
                -3,
                "JSON value is not a boolean as expected",
            ),
            (format!(r#"["{id}",0,true,1]"#), -1, "Too many parameters"),
        ] {
            assert_eq!(rpc.error("gettxout", &params), error(code, message));
        }
        for (params, code, message) in [
            (
                r#"["muhash"]"#,
                -8,
                "hash_type muhash is not supported, use hash_serialized_3 or none",
            ),
            (r#"["sha256"]"#, -8, "'sha256' is not a valid hash_type"),
            (
                r#"["none",5]"#,
                -8,
                "Querying specific block heights requires coinstatsindex",
            ),
            (
                r#"["none",null,1]"#,
                -3,
                "JSON value is not a boolean as expected",
            ),
            (r#"["none",null,true,1]"#, -1, "Too many parameters"),
        ] {
            assert_eq!(rpc.error("gettxoutsetinfo", params), error(code, message));
        }
    }

    #[test]
    fn read_errors_are_internal_errors() {
        use crate::chain::ReadUtxoError;
        let storage = crate::storage::StorageError::from_io(
            crate::storage::FileId::UtxoGrid,
            crate::storage::Operation::Read,
            &std::io::ErrorKind::InvalidData.into(),
        );
        for (error, message) in [
            (
                ReadUtxoError::CommitInFlight,
                String::from("Storage commit in flight"),
            ),
            (
                ReadUtxoError::ChangedDuringScan,
                String::from("The UTXO set on disk changed during the scan. Try again."),
            ),
            (
                ReadUtxoError::ScanTaskFailed,
                String::from("Unable to read UTXO set"),
            ),
            (
                ReadUtxoError::Storage(storage),
                format!("Unable to read UTXO set: {storage}"),
            ),
        ] {
            let error = super::read_error(error);
            assert_eq!(error.code, super::super::RPC_INTERNAL_ERROR);
            assert_eq!(error.message, message);
        }
    }

    #[test]
    fn gettxoutsetinfo_waits_for_the_scan_and_ends_at_stop() {
        let (chain, block) = chain_with_connected_block();
        let server = start_server(&chain, temp_cookie("gettxoutsetinfo")).unwrap();
        let auth = basic_auth(&server);
        let runtime = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        let start = async |body: &str| {
            let request = crate::http::Request {
                method: "POST",
                target: "/",
                authorization: Some(&auth),
                body: body.as_bytes(),
            };
            server.answer(request).await
        };
        let finish = async |answer| {
            let crate::http::Answer::Wait(wait) = answer else {
                panic!("the scan holds a wait slot");
            };
            let response = wait.reply.await;
            drop(wait.permit);
            response
        };
        let hash = runtime
            .block_on(
                chain
                    .handle
                    .utxo_stats(crate::utxo::UtxoSetHash::Serialized3),
            )
            .unwrap()
            .unwrap()
            .hash_serialized_3()
            .unwrap();
        let info = |hash_field: &str| {
            format!(
                r#"{{"height":1,"bestblock":"{}","txouts":1,"bogosize":51,{hash_field}"total_amount":50.00000000,"transactions":1}}"#,
                crate::chain::hash_display(block.header.hash())
            )
        };
        let hashed = info(&format!(
            r#""hash_serialized_3":"{}","#,
            crate::chain::hash_display(hash)
        ));
        let unhashed = info("");
        let body = |params: &str| {
            format!(r#"{{"jsonrpc":"2.0","id":1,"method":"gettxoutsetinfo","params":{params}}}"#)
        };
        runtime.block_on(async {
            for (params, expected) in [
                ("[]", &hashed),
                (r#"["hash_serialized_3"]"#, &hashed),
                (r#"["none"]"#, &unhashed),
                (r#"["none",null,false]"#, &unhashed),
                (r#"{"hash_type":"none"}"#, &unhashed),
            ] {
                let reply = ok_json(finish(start(&body(params)).await).await);
                assert_eq!(&field(&reply, "result").to_json(), expected, "{params}");
            }
            let notification = r#"{"jsonrpc":"2.0","method":"gettxoutsetinfo"}"#;
            assert!(matches!(
                finish(start(notification).await).await,
                crate::http::Response::NoContent
            ));

            let scan_slot = chain.handle.utxo_scans.lock().await;
            let mut waits = Vec::new();
            for _ in 0..crate::http::WAITS_MAX {
                let crate::http::Answer::Wait(mut wait) = start(&body("[]")).await else {
                    panic!("the scan holds a wait slot");
                };
                let mut context = std::task::Context::from_waker(std::task::Waker::noop());
                assert!(wait.reply.as_mut().poll(&mut context).is_pending());
                waits.push(wait);
            }
            let crate::http::Answer::Reply(refused) = start(&body("[]")).await else {
                panic!("the wait slots are full");
            };
            let refused = field(&ok_json(refused), "error").to_json();
            assert!(refused.contains("Too many wait requests"), "{refused}");

            let batch = async |items: &str| {
                let crate::http::Answer::Reply(reply) = start(&format!("[{items}]")).await else {
                    panic!("a batch never waits");
                };
                reply
            };
            assert_eq!(
                batch(notification).await,
                crate::http::Response::NoContent
            );
            let best_block = r#"{"jsonrpc":"2.0","id":2,"method":"getbestblockhash"}"#;
            let mixed = format!("{},{notification},{best_block}", body("[]"));
            assert_eq!(
                ok_json(batch(&mixed).await).to_json(),
                format!(
                    r#"[{{"jsonrpc":"2.0","error":{{"code":-32600,"message":"gettxoutsetinfo is not available in a batch"}},"id":1}},{{"jsonrpc":"2.0","result":"{}","id":2}}]"#,
                    crate::chain::hash_display(block.header.hash())
                )
            );

            server.stop();
            let assert_stopped_reply = async |answer| {
                let crate::http::Answer::Reply(response) = answer else {
                    panic!("stopping never enters a wait");
                };
                assert_eq!(
                    field(&ok_json(response), "error").to_json(),
                    r#"{"code":-32603,"message":"Shutting down"}"#
                );
            };
            assert_stopped_reply(start(&body("[]")).await).await;
            let assert_refused = async |answer| {
                let error = field(&ok_json(finish(answer).await), "error").to_json();
                assert_eq!(error, r#"{"code":-32603,"message":"Shutting down"}"#);
            };
            for wait in waits {
                assert_refused(crate::http::Answer::Wait(wait)).await;
            }
            drop(scan_slot);
            assert_stopped_reply(start(&body("[]")).await).await;
            server.finish_waits().await;
        });
    }

    #[test]
    fn utxo_wait_skips_operation_when_stopped_before_first_poll() {
        let (chain, _) = chain_with_connected_block();
        let server = start_server(&chain, temp_cookie("utxo-wait-stop-before-poll")).unwrap();
        let runtime = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        runtime.block_on(async {
            let started = std::cell::Cell::new(false);
            let answer = server
                .answer_utxo_wait(
                    Ok(()),
                    super::super::ReplyMode::V2 {
                        id: crate::json::Value::unsigned(1),
                    },
                    |()| {
                        started.set(true);
                        async { Ok::<Result<(), ()>, crate::chain_owner::ChainCallError>(Ok(())) }
                    },
                    |()| crate::json::Value::Null,
                    |()| super::super::RpcError::new(super::super::RPC_MISC_ERROR, "unused"),
                )
                .await;
            let crate::http::Answer::Wait(wait) = answer else {
                panic!("an active server enters a wait");
            };
            server.stop();
            let reply = ok_json(wait.reply.await);
            drop(wait.permit);
            assert!(!started.get());
            assert_eq!(
                field(&reply, "error").to_json(),
                r#"{"code":-32603,"message":"Shutting down"}"#
            );
            server.finish_waits().await;
        });
    }

    #[test]
    fn gettxoutproof_and_verifytxoutproof_work_with_blockhash_and_txindex() {
        use crate::serialize::Encode;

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

        let single_tx_block = &blocks[0];
        let single_tx_hash = crate::chain::hash_display(single_tx_block.header.hash()).to_string();
        let single_tx_id =
            crate::chain::hash_display(single_tx_block.transactions.as_ref().unwrap().first.txid())
                .to_string();

        let multi_tx_block = &blocks[blocks.len() - 1];
        let multi_tx_hash = crate::chain::hash_display(multi_tx_block.header.hash()).to_string();
        let multi_txs = multi_tx_block.transactions.as_ref().unwrap();
        let coinbase_txid = crate::chain::hash_display(multi_txs.first.txid()).to_string();
        let spend0_txid = crate::chain::hash_display(multi_txs.rest[0].txid()).to_string();
        let spend1_txid = crate::chain::hash_display(multi_txs.rest[1].txid()).to_string();

        let unconnected = crate::submission::support::block_on(
            multi_tx_block.header,
            blocks.len() + 1,
            0,
            0,
            Vec::new(),
        );
        chain.extend(&[unconnected.header]);
        chain.flush();

        let (plain, indexed) = super::super::tests::servers_with_and_without_txindex(&chain);
        let call = |server: &super::super::Server, method: &str, params: &str| {
            let body =
                format!(r#"{{"jsonrpc":"2.0","id":1,"method":"{method}","params":{params}}}"#);
            ok_json(post(server, Some(&basic_auth(server)), &body))
        };
        let err = |reply: &crate::json::Value| {
            let error = field(reply, "error");
            (
                field(error, "code").as_i64().unwrap(),
                String::from(field(error, "message").as_str().unwrap()),
            )
        };

        let genesis_hash = crate::chain::hash_display(network.genesis().hash()).to_string();
        let genesis_txid = crate::chain::hash_display(
            bitcoin_hashes::sha256d::Hash::from_byte_array(network.genesis().merkle_root),
        )
        .to_string();
        let genesis_proof = field(
            &call(
                &plain,
                "gettxoutproof",
                &format!(r#"[["{genesis_txid}"],"{genesis_hash}"]"#),
            ),
            "result",
        )
        .as_str()
        .unwrap()
        .to_owned();
        assert_eq!(
            field(
                &call(
                    &plain,
                    "verifytxoutproof",
                    &format!(r#"["{genesis_proof}"]"#)
                ),
                "result"
            )
            .to_json(),
            format!(r#"["{genesis_txid}"]"#)
        );

        let single_proof = field(
            &call(
                &plain,
                "gettxoutproof",
                &format!(r#"{{"txids":["{single_tx_id}"],"blockhash":"{single_tx_hash}"}}"#),
            ),
            "result",
        )
        .as_str()
        .unwrap()
        .to_owned();
        assert_eq!(
            field(
                &call(
                    &plain,
                    "verifytxoutproof",
                    &format!(r#"["{single_proof}"]"#)
                ),
                "result"
            )
            .to_json(),
            format!(r#"["{single_tx_id}"]"#)
        );

        let multi_proof_explicit = field(
            &call(
                &plain,
                "gettxoutproof",
                &format!(r#"[["{spend1_txid}","{coinbase_txid}"],"{multi_tx_hash}"]"#),
            ),
            "result",
        )
        .as_str()
        .unwrap()
        .to_owned();
        let multi_proof_indexed = field(
            &call(
                &indexed,
                "gettxoutproof",
                &format!(r#"[["{spend1_txid}","{coinbase_txid}"]]"#),
            ),
            "result",
        )
        .as_str()
        .unwrap()
        .to_owned();
        assert_eq!(multi_proof_explicit, multi_proof_indexed);
        assert_eq!(
            field(
                &call(
                    &indexed,
                    "verifytxoutproof",
                    &format!(r#"["{multi_proof_indexed}"]"#)
                ),
                "result"
            )
            .to_json(),
            format!(r#"["{coinbase_txid}","{spend1_txid}"]"#)
        );

        for params in [
            format!(r#"[["{spend0_txid}"]]"#),
            format!(r#"[["{spend0_txid}"],null]"#),
        ] {
            let slots = plain
                .block_reads
                .try_acquire_many(u32::try_from(super::super::BLOCK_READ_CONCURRENCY_MAX).unwrap())
                .unwrap();
            assert_eq!(plain.block_reads.available_permits(), 0);
            let auth = basic_auth(&plain);
            let body =
                format!(r#"{{"jsonrpc":"2.0","id":1,"method":"gettxoutproof","params":{params}}}"#);
            let mut answer = std::pin::pin!(plain.answer(crate::http::Request {
                method: "POST",
                target: "/",
                authorization: Some(&auth),
                body: body.as_bytes(),
            }));
            let mut context = std::task::Context::from_waker(std::task::Waker::noop());
            let std::task::Poll::Ready(crate::http::Answer::Reply(reply)) =
                answer.as_mut().poll(&mut context)
            else {
                panic!("missing --txindex error must not wait for a block read slot");
            };
            drop(slots);
            assert_eq!(
                err(&ok_json(reply)),
                (
                    -5,
                    String::from(
                        "Omitting blockhash requires --txindex. Use --txindex or provide a blockhash."
                    )
                ),
                "{params}"
            );
        }
        assert_eq!(
            err(&call(
                &indexed,
                "gettxoutproof",
                &format!(r#"[["{single_tx_id}","{spend0_txid}"]]"#)
            )),
            (
                -5,
                String::from("Not all transactions found in specified or retrieved block")
            )
        );
        assert_eq!(
            err(&call(
                &plain,
                "gettxoutproof",
                &format!(r#"[["{spend0_txid}"],"{single_tx_hash}"]"#)
            )),
            (
                -5,
                String::from("Not all transactions found in specified or retrieved block")
            )
        );
        assert_eq!(
            err(&call(
                &indexed,
                "gettxoutproof",
                &format!(r#"[["{}"]]"#, "00".repeat(32))
            )),
            (-5, String::from("Transaction not yet in block"))
        );

        let with_trailing = format!("{multi_proof_explicit}00");
        for bad_proof in ["", "00", with_trailing.as_str()] {
            assert_eq!(
                err(&call(
                    &plain,
                    "verifytxoutproof",
                    &format!(r#"["{bad_proof}"]"#)
                )),
                (-22, String::from("MerkleBlock decode failed")),
                "{bad_proof}"
            );
        }
        assert_eq!(
            err(&call(&plain, "verifytxoutproof", r#"["zz"]"#)),
            (
                -8,
                String::from("argument must be hexadecimal string (not 'zz')")
            )
        );

        let raw_multi = super::super::hex_bytes(&multi_proof_explicit).unwrap();
        let mut wrong_tx_count = crate::merkle::MerkleBlock::decode_exact(&raw_multi).unwrap();
        let fake_leaves = vec![
            multi_txs.first.txid().to_byte_array(),
            multi_txs.rest[0].txid().to_byte_array(),
            multi_txs.rest[1].txid().to_byte_array(),
            multi_txs.rest[1].txid().to_byte_array(),
        ];
        wrong_tx_count.partial_tree =
            crate::merkle::PartialMerkleTree::build(&fake_leaves, &[true, false, false, false]);
        let mut wrong_tx_count_bytes = Vec::new();
        wrong_tx_count.encode(&mut wrong_tx_count_bytes);
        assert_eq!(
            field(
                &call(
                    &plain,
                    "verifytxoutproof",
                    &format!(r#"["{}"]"#, crate::json::hex_lower(&wrong_tx_count_bytes))
                ),
                "result"
            )
            .to_json(),
            "[]"
        );

        let mut bad_root = crate::merkle::MerkleBlock::decode_exact(&raw_multi).unwrap();
        bad_root.partial_tree = crate::merkle::PartialMerkleTree::build(&[[0xaa; 32]], &[true]);
        let mut bad_root_bytes = Vec::new();
        bad_root.encode(&mut bad_root_bytes);
        assert_eq!(
            field(
                &call(
                    &plain,
                    "verifytxoutproof",
                    &format!(r#"["{}"]"#, crate::json::hex_lower(&bad_root_bytes))
                ),
                "result"
            )
            .to_json(),
            "[]"
        );

        let mut oversized_tx_count_bytes = Vec::new();
        unconnected.header.encode(&mut oversized_tx_count_bytes);
        ((crate::merkle::PARTIAL_MERKLE_TX_COUNT_MAX + 1) as u32)
            .encode(&mut oversized_tx_count_bytes);
        crate::serialize::write_compact_size(&mut oversized_tx_count_bytes, 1);
        unconnected
            .header
            .merkle_root
            .encode(&mut oversized_tx_count_bytes);
        crate::serialize::write_string(&mut oversized_tx_count_bytes, &[0x01]);
        assert_eq!(
            field(
                &call(
                    &plain,
                    "verifytxoutproof",
                    &format!(
                        r#"["{}"]"#,
                        crate::json::hex_lower(&oversized_tx_count_bytes)
                    )
                ),
                "result"
            )
            .to_json(),
            "[]"
        );

        let unconnected_txid = unconnected
            .transactions
            .as_ref()
            .unwrap()
            .first
            .txid()
            .to_byte_array();
        let unconnected_proof = crate::merkle::MerkleBlock {
            header: unconnected.header,
            partial_tree: crate::merkle::PartialMerkleTree::build(&[unconnected_txid], &[true]),
        };
        let mut unconnected_bytes = Vec::new();
        unconnected_proof.encode(&mut unconnected_bytes);
        assert_eq!(
            err(&call(
                &plain,
                "verifytxoutproof",
                &format!(r#"["{}"]"#, crate::json::hex_lower(&unconnected_bytes))
            )),
            (-5, String::from("Block not found in chain"))
        );

        for (method, params, expected_code, expected_message) in [
            ("gettxoutproof", "[]", -1, "Missing parameter: txids"),
            (
                "gettxoutproof",
                r#"["not-an-array"]"#,
                -3,
                "JSON value is not an array as expected",
            ),
            (
                "gettxoutproof",
                "[[]]",
                -8,
                "Parameter 'txids' cannot be empty",
            ),
            (
                "gettxoutproof",
                "[[123]]",
                -3,
                "JSON value is not a string as expected",
            ),
            (
                "gettxoutproof",
                r#"[["00"]]"#,
                -8,
                "txid must be of length 64 (not 2)",
            ),
            (
                "gettxoutproof",
                &format!(r#"[["{single_tx_id}","{single_tx_id}"]]"#),
                -8,
                &format!("Invalid parameter, duplicated txid: {single_tx_id}"),
            ),
            (
                "gettxoutproof",
                &format!(r#"[["{single_tx_id}"],"{single_tx_hash}",1]"#),
                -1,
                "Too many parameters",
            ),
            ("verifytxoutproof", "[]", -1, "Missing parameter: proof"),
            (
                "verifytxoutproof",
                "[123]",
                -3,
                "JSON value is not a string as expected",
            ),
            ("verifytxoutproof", r#"["00",1]"#, -1, "Too many parameters"),
        ] {
            assert_eq!(
                err(&call(&plain, method, params)),
                (expected_code, String::from(expected_message)),
                "{method} {params}"
            );
        }
    }

    #[test]
    fn dumptxoutset_loadtxoutset_and_getchainstates_rpc_behavior_and_batch_exclusion() {
        let dir = std::env::temp_dir().join(format!(
            "elo-rpc-assumeutxo-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let snapshot_path = dir.join("snapshot.dat");
        let snapshot_str = snapshot_path.to_str().unwrap();

        let (chain, block) = chain_with_connected_block();
        let server = start_server(&chain, temp_cookie("assumeutxo"))
            .unwrap()
            .with_snapshot_dir(dir.clone());
        let auth = basic_auth(&server);
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let block_hash_str = crate::chain::hash_display(block.header.hash()).to_string();
        runtime.block_on(async {
            let call = async |body: &str| {
                let request = crate::http::Request {
                    method: "POST",
                    target: "/",
                    authorization: Some(&auth),
                    body: body.as_bytes(),
                };
                match server.answer(request).await {
                    crate::http::Answer::Reply(reply) => reply,
                    crate::http::Answer::Wait(wait) => {
                        let response = wait.reply.await;
                        drop(wait.permit);
                        response
                    }
                }
            };

            let states = ok_json(
                call(r#"{"jsonrpc":"2.0","id":1,"method":"getchainstates","params":[]}"#).await,
            );
            let result = field(&states, "result");
            assert_eq!(field(result, "headers").as_i64(), Some(1));
            let crate::json::Value::Array(chainstates) = field(result, "chainstates") else {
                panic!("chainstates must be an array");
            };
            assert_eq!(chainstates.len(), 1);
            assert_eq!(field(&chainstates[0], "blocks").as_i64(), Some(1));
            assert_eq!(field(&chainstates[0], "validated"), &crate::json::Value::Bool(true));
            assert_eq!(
                field(&chainstates[0], "bestblockhash").as_str(),
                Some(block_hash_str.as_str())
            );
            let nursery_bytes =
                super::super::usize_to_u64(chain.handle.snapshot().forest().nursery_bytes);
            assert!(nursery_bytes > 0);
            assert_eq!(
                field(&chainstates[0], "coins_db_cache_bytes").as_u64(),
                Some(nursery_bytes)
            );
            assert_eq!(
                field(&chainstates[0], "coins_tip_cache_bytes").as_u64(),
                Some(nursery_bytes)
            );
            assert!(!has_field(&chainstates[0], "coins_tip_hash"));

            let help = ok_json(
                call(r#"{"jsonrpc":"2.0","id":1,"method":"help","params":["getchainstates"]}"#).await,
            );
            let help = field(&help, "result").as_str().unwrap();
            assert!(help.contains("\"coins_db_cache_bytes\""));
            assert!(help.contains("\"coins_tip_cache_bytes\""));
            assert!(!help.contains("coins_tip_hash"));

            let dump_req = format!(
                r#"{{"jsonrpc":"2.0","id":2,"method":"dumptxoutset","params":["{snapshot_str}","latest"]}}"#
            );
            let dumped = ok_json(call(&dump_req).await);
            let dump_result = field(&dumped, "result");
            assert_eq!(field(dump_result, "coins_written").as_i64(), Some(1));
            assert_eq!(field(dump_result, "base_height").as_i64(), Some(1));
            assert_eq!(
                field(dump_result, "base_hash").as_str(),
                Some(block_hash_str.as_str())
            );
            assert!(snapshot_path.exists());

            let overwrite = ok_json(call(&dump_req).await);
            assert_eq!(field(field(&overwrite, "error"), "code").as_i64(), Some(-8));

            let rollback = ok_json(
                call(&format!(
                    r#"{{"jsonrpc":"2.0","id":3,"method":"dumptxoutset","params":["{snapshot_str}.2","rollback"]}}"#
                ))
                .await,
            );
            assert_eq!(field(field(&rollback, "error"), "code").as_i64(), Some(-8));

            let batch = ok_json(
                call(&format!(
                    r#"[{{"jsonrpc":"2.0","id":4,"method":"dumptxoutset","params":["{snapshot_str}.3"]}},{{"jsonrpc":"2.0","id":5,"method":"loadtxoutset","params":["{snapshot_str}"]}}]"#
                ))
                .await,
            );
            let crate::json::Value::Array(items) = &batch else {
                panic!("batch response must be an array");
            };
            assert_eq!(items.len(), 2);
            assert_eq!(field(field(&items[0], "error"), "code").as_i64(), Some(-32600));
            assert_eq!(field(field(&items[1], "error"), "code").as_i64(), Some(-32600));

            let missing_load = ok_json(
                call(&format!(
                    r#"{{"jsonrpc":"2.0","id":6,"method":"loadtxoutset","params":["{snapshot_str}.missing"]}}"#
                ))
                .await,
            );
            assert_eq!(field(field(&missing_load, "error"), "code").as_i64(), Some(-1));

            server.stop();
            let stopped_dump_path = dir.join("stopped-snapshot.dat");
            let stopped_dump_str = stopped_dump_path.to_str().unwrap();
            for (method, path) in [
                ("dumptxoutset", stopped_dump_str),
                ("loadtxoutset", snapshot_str),
            ] {
                let stopped_reply = ok_json(
                    call(&format!(
                        r#"{{"jsonrpc":"2.0","id":7,"method":"{method}","params":["{path}"]}}"#
                    ))
                    .await,
                );
                assert_eq!(
                    field(&stopped_reply, "error").to_json(),
                    r#"{"code":-32603,"message":"Shutting down"}"#,
                    "{method}"
                );
            }
            assert!(!stopped_dump_path.exists());
            server.finish_waits().await;
        });
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn verifytxoutproof_rejects_unvalidated_assumeutxo_snapshot_block() {
        use crate::serialize::Encode;

        let network = crate::chainparams::Network::Regtest;
        let mut snapshot_blocks = Vec::with_capacity(10);
        let mut prev = network.genesis();
        for height in 1usize..=10 {
            let mut script_sig =
                crate::block::encode_bip34_height(std::num::NonZeroUsize::new(height).unwrap())
                    .as_slice()
                    .to_vec();
            script_sig.extend_from_slice(&(height as u32).to_le_bytes());
            let coinbase = crate::transaction::Transaction::new(
                1,
                vec![crate::transaction::TxIn {
                    previous_output: crate::transaction::OutPoint {
                        txid: bitcoin_hashes::sha256d::Hash::from_byte_array([0; 32]),
                        vout: u32::MAX,
                    },
                    script_sig,
                    sequence: u32::MAX,
                    witness: crate::transaction::Witness::default(),
                }],
                vec![crate::transaction::TxOut {
                    value: 50_0000_0000,
                    script_pubkey: vec![0x51; 32],
                }],
                0,
            )
            .unwrap();
            let header = crate::pow::mined_for_regtest(crate::block::BlockHeader {
                version: crate::fixtures::HEADER_VERSION,
                prev: prev.hash(),
                merkle_root: crate::merkle::root(vec![coinbase.txid().to_byte_array()]).hash,
                time: prev.time + 1,
                ..network.genesis()
            });
            prev = header;
            snapshot_blocks.push(crate::block::Block {
                header,
                transactions: Some(crate::block::Transactions {
                    first: coinbase,
                    rest: Vec::new(),
                }),
            });
        }
        let headers: Vec<_> = snapshot_blocks.iter().map(|block| block.header).collect();
        let clock = u64::from(snapshot_blocks.last().unwrap().header.time) + 1_000;

        let source_storage = crate::storage::test_support::SharedSimStorage::new(
            crate::storage::test_support::SimDisk::new(),
        );
        let source_chain =
            crate::chain::Chain::open_with_storage(network, Box::new(source_storage), clock)
                .unwrap();
        let source = crate::chain_owner::test_support::TestChain::from_chain(source_chain);
        source.extend_at(&headers, clock);
        source.connect_range(1, &snapshot_blocks);
        source.flush();

        let dir = std::env::temp_dir().join(format!(
            "elo-rpc-verifytxoutproof-snapshot-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let snapshot_path = dir.join("utxo.dat");
        source
            .block_on(source.handle.dump_tx_out_set(snapshot_path.clone()))
            .unwrap()
            .unwrap();

        let target_storage = crate::storage::test_support::SharedSimStorage::new(
            crate::storage::test_support::SimDisk::new(),
        );
        let target_chain =
            crate::chain::Chain::open_with_storage(network, Box::new(target_storage), clock)
                .unwrap();
        let target = crate::chain_owner::test_support::TestChain::from_chain(target_chain);
        target.extend_at(&headers, clock);
        target
            .block_on(target.handle.load_tx_out_set(snapshot_path))
            .unwrap()
            .unwrap();

        let tip_block = snapshot_blocks.last().unwrap();
        let tip_info = target
            .block_on(target.handle.header_info(tip_block.header.hash()))
            .unwrap()
            .unwrap();
        assert!(matches!(
            tip_info.status,
            crate::chain::HeaderStatus::Connected { tx_count: None, .. }
        ));

        let server = start_server(&target, temp_cookie("verifytxoutproof-snapshot")).unwrap();
        let forged_proof = crate::merkle::MerkleBlock {
            header: tip_block.header,
            partial_tree: crate::merkle::PartialMerkleTree::build(
                &[tip_block.header.merkle_root],
                &[true],
            ),
        };
        let mut forged_bytes = Vec::new();
        forged_proof.encode(&mut forged_bytes);
        let body = format!(
            r#"{{"jsonrpc":"2.0","id":1,"method":"verifytxoutproof","params":["{}"]}}"#,
            crate::json::hex_lower(&forged_bytes)
        );
        let reply = ok_json(post(&server, Some(&basic_auth(&server)), &body));
        let error = field(&reply, "error");
        assert_eq!(field(error, "code").as_i64(), Some(-5));
        assert_eq!(
            field(error, "message").as_str(),
            Some("Block not found in chain")
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn snapshot_rpcs_confine_paths_reject_fifo_and_set_0600_mode() {
        use std::os::unix::fs::PermissionsExt;

        let base = std::env::temp_dir().join(format!(
            "elo-rpc-snapshot-confine-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let datadir = base.join("datadir");
        let outside = base.join("outside");
        let subdir = datadir.join("sub");
        std::fs::create_dir_all(&subdir).unwrap();
        std::fs::create_dir_all(&outside).unwrap();

        let outside_file = outside.join("outside.dat");
        std::fs::write(&outside_file, b"outside").unwrap();
        std::os::unix::fs::symlink(&outside, datadir.join("escape_dir")).unwrap();
        std::os::unix::fs::symlink(outside.join("missing_dir"), datadir.join("dangling_dir"))
            .unwrap();
        std::os::unix::fs::symlink(&outside_file, datadir.join("escape_file.dat")).unwrap();
        std::os::unix::fs::symlink(outside.join("dangling.dat"), datadir.join("dangling.dat"))
            .unwrap();

        let fifo = datadir.join("inside.fifo");
        let status = std::process::Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .unwrap();
        assert!(status.success());

        let (chain, _block) = chain_with_connected_block();
        let mem_server = start_server(&chain, temp_cookie("snapshot-mem")).unwrap();
        let mem_auth = basic_auth(&mem_server);
        let confined_server = start_server(&chain, temp_cookie("snapshot-confined"))
            .unwrap()
            .with_snapshot_dir(datadir.clone());
        let confined_auth = basic_auth(&confined_server);

        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        runtime.block_on(async {
            let call_on = async |server: &super::super::Server, auth: &str, body: &str| {
                let request = crate::http::Request {
                    method: "POST",
                    target: "/",
                    authorization: Some(auth),
                    body: body.as_bytes(),
                };
                match server.answer(request).await {
                    crate::http::Answer::Reply(reply) => reply,
                    crate::http::Answer::Wait(wait) => {
                        let response = wait.reply.await;
                        drop(wait.permit);
                        response
                    }
                }
            };

            for method in ["dumptxoutset", "dumpswiftsynchints", "loadtxoutset"] {
                let req = format!(
                    r#"{{"jsonrpc":"2.0","id":1,"method":"{method}","params":["snap.dat"]}}"#
                );
                let resp = ok_json(call_on(&mem_server, &mem_auth, &req).await);
                assert_eq!(field(field(&resp, "error"), "code").as_i64(), Some(-8));
            }

            let outside_str = outside_file.to_str().unwrap();
            let datadir_str = datadir.to_str().unwrap();
            let rejected_paths = [
                outside_str,
                datadir_str,
                "../outside/outside.dat",
                "sub/../../outside/outside.dat",
                "escape_dir/new.dat",
                "dangling_dir/new.dat",
                "dangling_dir/nested/new.dat",
                "missing_dir/new.dat",
                "escape_file.dat",
                "dangling.dat",
                "inside.fifo/new.dat",
                "sub",
                "sub/",
                "sub/.",
                "missing/.",
                ".",
            ];
            for method in ["dumptxoutset", "dumpswiftsynchints", "loadtxoutset"] {
                for bad_path in rejected_paths {
                    let req = format!(
                        r#"{{"jsonrpc":"2.0","id":2,"method":"{method}","params":["{bad_path}"]}}"#
                    );
                    let resp = ok_json(call_on(&confined_server, &confined_auth, &req).await);
                    assert_eq!(
                        field(field(&resp, "error"), "code").as_i64(),
                        Some(-8),
                        "{method} {bad_path}: {resp:?}"
                    );
                }
            }

            let dump_rel = ok_json(
                call_on(
                    &confined_server,
                    &confined_auth,
                    r#"{"jsonrpc":"2.0","id":3,"method":"dumptxoutset","params":["relative.dat"]}"#,
                )
                .await,
            );
            assert_eq!(
                field(field(&dump_rel, "result"), "coins_written").as_i64(),
                Some(1)
            );
            let dumped_path = datadir.join("relative.dat");
            let mode = std::fs::metadata(&dumped_path)
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600);

            let hints_rel = ok_json(
                call_on(
                    &confined_server,
                    &confined_auth,
                    r#"{"jsonrpc":"2.0","id":3,"method":"dumpswiftsynchints","params":["relative.hints"]}"#,
                )
                .await,
            );
            assert_eq!(
                field(field(&hints_rel, "result"), "unspent_outputs").as_i64(),
                Some(1)
            );
            let hints_path = datadir.join("relative.hints");
            let hints_mode = std::fs::metadata(&hints_path)
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(hints_mode, 0o600);

            for method in ["dumptxoutset", "dumpswiftsynchints", "loadtxoutset"] {
                for bad_path in ["relative.dat/child.dat", "relative.dat/."] {
                    let req = format!(
                        r#"{{"jsonrpc":"2.0","id":3,"method":"{method}","params":["{bad_path}"]}}"#
                    );
                    let resp = ok_json(call_on(&confined_server, &confined_auth, &req).await);
                    assert_eq!(
                        field(field(&resp, "error"), "code").as_i64(),
                        Some(-8),
                        "{method} {bad_path}: {resp:?}"
                    );
                }
            }

            let fifo_resp = ok_json(
                call_on(
                    &confined_server,
                    &confined_auth,
                    r#"{"jsonrpc":"2.0","id":4,"method":"loadtxoutset","params":["inside.fifo"]}"#,
                )
                .await,
            );
            assert_eq!(field(field(&fifo_resp, "error"), "code").as_i64(), Some(-1));

            let states = ok_json(
                call_on(
                    &confined_server,
                    &confined_auth,
                    r#"{"jsonrpc":"2.0","id":5,"method":"getchainstates","params":[]}"#,
                )
                .await,
            );
            assert_eq!(field(field(&states, "result"), "headers").as_i64(), Some(1));

            mem_server.stop();
            mem_server.finish_waits().await;
            confined_server.stop();
            confined_server.finish_waits().await;
        });

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn snapshot_rpc_help_documents_datadir_confinement_and_overwrite_rules() {
        let rpc = Rpc::new();
        let dump_help = rpc.result("help", r#"["dumptxoutset"]"#);
        assert!(dump_help.contains("--datadir"), "{dump_help}");
        assert!(dump_help.contains("inside --datadir"), "{dump_help}");
        assert!(dump_help.contains("'..'"), "{dump_help}");
        assert!(dump_help.contains("symlinks"), "{dump_help}");
        assert!(dump_help.contains("overwrite"), "{dump_help}");

        let load_help = rpc.result("help", r#"["loadtxoutset"]"#);
        assert!(load_help.contains("--datadir"), "{load_help}");
        assert!(load_help.contains("inside --datadir"), "{load_help}");
        assert!(load_help.contains("'..'"), "{load_help}");
        assert!(load_help.contains("symlinks"), "{load_help}");

        let hints_help = rpc.result("help", r#"["dumpswiftsynchints"]"#);
        assert!(hints_help.contains("--datadir"), "{hints_help}");
        assert!(hints_help.contains("inside --datadir"), "{hints_help}");
        assert!(hints_help.contains("'..'"), "{hints_help}");
        assert!(hints_help.contains("symlinks"), "{hints_help}");
        assert!(hints_help.contains("overwrite"), "{hints_help}");
    }

    #[test]
    fn dumpswiftsynchints_rpc_spends_reorg_determinism_batch_and_snapshot_refusal() {
        let network = crate::chainparams::Network::Regtest;
        let genesis = network.genesis();
        let op_true = |value: i64| crate::transaction::TxOut {
            value,
            script_pubkey: vec![0x51],
        };
        let op_return = || crate::transaction::TxOut {
            value: 0,
            script_pubkey: vec![0x6a, 0x04, 0xde, 0xad, 0xbe, 0xef],
        };
        let make_block = |height: usize,
                          prev: crate::block::BlockHeader,
                          nonce_tag: u32,
                          coinbase_outputs: Vec<crate::transaction::TxOut>,
                          extra_txs: Vec<crate::transaction::Transaction>|
         -> crate::block::Block {
            let mut script_sig =
                crate::block::encode_bip34_height(std::num::NonZeroUsize::new(height).unwrap())
                    .as_slice()
                    .to_vec();
            script_sig.extend_from_slice(&nonce_tag.to_le_bytes());
            let coinbase = crate::transaction::Transaction::new(
                1,
                vec![crate::transaction::TxIn {
                    previous_output: crate::transaction::OutPoint {
                        txid: bitcoin_hashes::sha256d::Hash::from_byte_array([0; 32]),
                        vout: u32::MAX,
                    },
                    script_sig,
                    sequence: u32::MAX,
                    witness: crate::transaction::Witness::default(),
                }],
                coinbase_outputs,
                0,
            )
            .unwrap();
            let txids: Vec<_> = std::iter::once(&coinbase)
                .chain(&extra_txs)
                .map(|tx| tx.txid().to_byte_array())
                .collect();
            let header = crate::pow::mined_for_regtest(crate::block::BlockHeader {
                version: crate::fixtures::HEADER_VERSION,
                prev: prev.hash(),
                merkle_root: crate::merkle::root(txids).hash,
                time: prev.time + 1,
                ..genesis
            });
            crate::block::Block {
                header,
                transactions: Some(crate::block::Transactions {
                    first: coinbase,
                    rest: extra_txs,
                }),
            }
        };
        let spend_tx = |inputs: Vec<(bitcoin_hashes::sha256d::Hash, u32)>,
                        outputs: Vec<crate::transaction::TxOut>|
         -> crate::transaction::Transaction {
            crate::transaction::Transaction::new(
                1,
                inputs
                    .into_iter()
                    .map(|(txid, vout)| crate::transaction::TxIn {
                        previous_output: crate::transaction::OutPoint { txid, vout },
                        script_sig: Vec::new(),
                        sequence: u32::MAX,
                        witness: crate::transaction::Witness::default(),
                    })
                    .collect(),
                outputs,
                0,
            )
            .unwrap()
        };

        let mut base_blocks = Vec::with_capacity(101);
        let mut prev = genesis;
        for height in 1usize..=101 {
            let outputs = if height == 2 {
                vec![op_return(), op_true(5_000_000_000)]
            } else {
                vec![op_true(5_000_000_000)]
            };
            let block = make_block(height, prev, height as u32, outputs, Vec::new());
            prev = block.header;
            base_blocks.push(block);
        }
        let cb1_txid = base_blocks[0].transactions.as_ref().unwrap().first.txid();
        let cb3_txid = base_blocks[2].transactions.as_ref().unwrap().first.txid();

        let intra_parent = spend_tx(
            vec![(cb1_txid, 0)],
            vec![op_true(4_000_000_000), op_return(), op_true(900_000_000)],
        );
        let intra_parent_txid = intra_parent.txid();
        let intra_child = spend_tx(
            vec![(intra_parent_txid, 0)],
            vec![op_return(), op_true(3_900_000_000)],
        );
        let block_102 = make_block(
            102,
            prev,
            102,
            vec![op_true(5_000_000_000)],
            vec![intra_parent, intra_child],
        );
        let block_103 = make_block(
            103,
            block_102.header,
            103,
            vec![op_true(5_000_000_000)],
            vec![spend_tx(vec![(cb3_txid, 0)], vec![op_true(4_900_000_000)])],
        );
        let main_blocks: Vec<_> = base_blocks
            .iter()
            .cloned()
            .chain([block_102.clone(), block_103.clone()])
            .collect();
        let main_headers: Vec<_> = main_blocks.iter().map(|block| block.header).collect();
        let clock = u64::from(block_103.header.time) + 1_000;

        let fork_102 = make_block(
            102,
            base_blocks[100].header,
            202,
            vec![op_true(5_000_000_000)],
            vec![spend_tx(
                vec![(cb1_txid, 0)],
                vec![op_return(), op_true(4_800_000_000)],
            )],
        );
        let fork_103 = make_block(
            103,
            fork_102.header,
            203,
            vec![op_true(5_000_000_000)],
            Vec::new(),
        );
        let fork_104 = make_block(
            104,
            fork_103.header,
            204,
            vec![op_true(5_000_000_000)],
            Vec::new(),
        );
        let fork_tail = [fork_102, fork_103, fork_104];

        let dir = std::env::temp_dir().join(format!(
            "elo-rpc-swiftsync-hints-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();

        let storage = crate::storage::test_support::SharedSimStorage::new(
            crate::storage::test_support::SimDisk::new(),
        );
        let chain =
            crate::chain::Chain::open_with_storage(network, Box::new(storage), clock).unwrap();
        let node = crate::chain_owner::test_support::TestChain::from_chain(chain);
        node.extend_at(&main_headers, clock);
        node.connect_range(1, &main_blocks[..100]);
        node.flush();
        node.connect_range(101, &main_blocks[100..]);

        let server = start_server(&node, temp_cookie("swiftsync-hints"))
            .unwrap()
            .with_snapshot_dir(dir.clone());
        let auth = basic_auth(&server);
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();

        let main_tip_hash = crate::chain::hash_display(block_103.header.hash()).to_string();
        let fork_tip_hash = crate::chain::hash_display(fork_tail[2].header.hash()).to_string();

        runtime.block_on(async {
            let call = async |body: &str| {
                let request = crate::http::Request {
                    method: "POST",
                    target: "/",
                    authorization: Some(&auth),
                    body: body.as_bytes(),
                };
                match server.answer(request).await {
                    crate::http::Answer::Reply(reply) => reply,
                    crate::http::Answer::Wait(wait) => {
                        let response = wait.reply.await;
                        drop(wait.permit);
                        response
                    }
                }
            };

            let hints_a = dir.join("hints-a.bin");
            let hints_b = dir.join("hints-b.bin");
            let reply_a = ok_json(
                call(&format!(
                    r#"{{"jsonrpc":"2.0","id":1,"method":"dumpswiftsynchints","params":["{}"]}}"#,
                    hints_a.to_str().unwrap()
                ))
                .await,
            );
            let reply_b = ok_json(
                call(&format!(
                    r#"{{"jsonrpc":"2.0","id":2,"method":"dumpswiftsynchints","params":["{}"]}}"#,
                    hints_b.to_str().unwrap()
                ))
                .await,
            );
            let res_a = field(&reply_a, "result");
            let res_b = field(&reply_b, "result");
            let bytes_a = std::fs::read(&hints_a).unwrap();
            let bytes_b = std::fs::read(&hints_b).unwrap();
            assert_eq!(bytes_a, bytes_b);

            let expected_sha = super::super::hex_lower(
                &bitcoin_hashes::sha256::Hash::hash(&bytes_a).to_byte_array(),
            );
            assert_eq!(field(res_a, "height").as_i64(), Some(103));
            assert_eq!(
                field(res_a, "blockhash").as_str(),
                Some(main_tip_hash.as_str())
            );
            assert_eq!(field(res_a, "unspent_outputs").as_i64(), Some(104));
            assert_eq!(
                field(res_a, "bytes_written").as_i64(),
                Some(bytes_a.len() as i64)
            );
            assert_eq!(field(res_a, "sha256").as_str(), Some(expected_sha.as_str()));
            assert_eq!(field(res_b, "sha256").as_str(), Some(expected_sha.as_str()));

            let decoded = crate::swiftsync::Hintsfile::decode(&bytes_a).unwrap();
            assert_eq!(decoded.stop_height(), 103);
            let nz = |h: u32| std::num::NonZeroU32::new(h).unwrap();
            let offsets =
                |h: u32| -> Vec<u64> { decoded.block_hints(nz(h)).unwrap().iter().collect() };
            assert_eq!(offsets(1), Vec::<u64>::new());
            assert_eq!(offsets(2), vec![1]);
            assert_eq!(offsets(3), Vec::<u64>::new());
            for h in 4..=101u32 {
                assert_eq!(offsets(h), vec![0]);
            }
            assert_eq!(offsets(102), vec![0, 3, 5]);
            assert_eq!(offsets(103), vec![0, 1]);

            let overwrite = ok_json(
                call(&format!(
                    r#"{{"jsonrpc":"2.0","id":3,"method":"dumpswiftsynchints","params":["{}"]}}"#,
                    hints_a.to_str().unwrap()
                ))
                .await,
            );
            assert_eq!(field(field(&overwrite, "error"), "code").as_i64(), Some(-8));

            let batch = ok_json(
                call(&format!(
                    r#"[{{"jsonrpc":"2.0","id":4,"method":"dumpswiftsynchints","params":["{}"]}}]"#,
                    dir.join("batch.bin").to_str().unwrap()
                ))
                .await,
            );
            let crate::json::Value::Array(batch_items) = &batch else {
                panic!("batch response must be an array");
            };
            assert_eq!(
                field(field(&batch_items[0], "error"), "code").as_i64(),
                Some(-32600)
            );
        });

        for (index, block) in fork_tail.iter().enumerate() {
            let mut raw = Vec::new();
            crate::serialize::Encode::encode(block, &mut raw);
            let submitted = node.block_on(node.handle.submit_block(raw, clock)).unwrap();
            if index + 1 < fork_tail.len() {
                assert!(matches!(
                    submitted,
                    Err(crate::submission::SubmitError::Reject(
                        crate::submission::Reject::Inconclusive
                    ))
                ));
            } else {
                submitted.unwrap();
            }
        }

        let reorg_hints = dir.join("reorg.bin");
        let reorg_body = format!(
            r#"{{"jsonrpc":"2.0","id":5,"method":"dumpswiftsynchints","params":["{}"]}}"#,
            reorg_hints.to_str().unwrap()
        );
        runtime.block_on(async {
            let request = crate::http::Request {
                method: "POST",
                target: "/",
                authorization: Some(&auth),
                body: reorg_body.as_bytes(),
            };
            let reply = match server.answer(request).await {
                crate::http::Answer::Reply(reply) => reply,
                crate::http::Answer::Wait(wait) => {
                    let response = wait.reply.await;
                    drop(wait.permit);
                    response
                }
            };
            let reply = ok_json(reply);
            let res = field(&reply, "result");
            assert_eq!(field(res, "height").as_i64(), Some(104));
            assert_eq!(
                field(res, "blockhash").as_str(),
                Some(fork_tip_hash.as_str())
            );
            server.stop();
            server.finish_waits().await;
        });

        let fresh_storage = crate::storage::test_support::SharedSimStorage::new(
            crate::storage::test_support::SimDisk::new(),
        );
        let fresh_chain =
            crate::chain::Chain::open_with_storage(network, Box::new(fresh_storage), clock)
                .unwrap();
        let fresh_node = crate::chain_owner::test_support::TestChain::from_chain(fresh_chain);
        let fresh_blocks: Vec<_> = base_blocks
            .iter()
            .cloned()
            .chain(fork_tail.clone())
            .collect();
        let fresh_headers: Vec<_> = fresh_blocks.iter().map(|block| block.header).collect();
        fresh_node.extend_at(&fresh_headers, clock);
        fresh_node.connect_range(1, &fresh_blocks);
        let fresh_hints = dir.join("fresh.bin");
        let fresh_info = fresh_node
            .block_on(fresh_node.handle.dump_swiftsync_hints(fresh_hints.clone()))
            .unwrap()
            .unwrap();
        assert_eq!(
            std::fs::read(&reorg_hints).unwrap(),
            std::fs::read(&fresh_hints).unwrap()
        );
        assert_eq!(fresh_info.height, 104);

        let extra_block = make_block(
            105,
            fork_tail[2].header,
            205,
            vec![op_true(5_000_000_000)],
            Vec::new(),
        );
        let concurrent_storage = crate::storage::test_support::SharedSimStorage::new(
            crate::storage::test_support::SimDisk::new(),
        );
        let mut concurrent_chain =
            crate::chain::Chain::open_with_storage(network, Box::new(concurrent_storage), clock)
                .unwrap();
        let all_concurrent_headers: Vec<_> = fresh_headers
            .iter()
            .copied()
            .chain(std::iter::once(extra_block.header))
            .collect();
        concurrent_chain
            .extend(
                crate::fixtures::headers_batch(&all_concurrent_headers),
                clock,
            )
            .unwrap();
        let decode_block = |chain: &crate::chain::Chain,
                            height: usize,
                            block: &crate::block::Block|
         -> crate::block::CheckedBlock {
            let mut raw = Vec::new();
            crate::serialize::Encode::encode(block, &mut raw);
            let pos = chain
                .block_position(std::num::NonZeroUsize::new(height).unwrap())
                .unwrap();
            crate::block::CheckedBlock::decode_raw(pos, &raw).unwrap()
        };
        let checked_fresh: Vec<_> = fresh_blocks
            .iter()
            .enumerate()
            .map(|(index, block)| decode_block(&concurrent_chain, index + 1, block))
            .collect();
        let checked_rest: Vec<_> = checked_fresh[1..].iter().collect();
        concurrent_chain
            .connect_blocks(&checked_fresh[0], &checked_rest)
            .unwrap();
        concurrent_chain.flush().unwrap();
        let stop_flag = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let held_scan = concurrent_chain
            .with_inner(|inner| inner.hints_scan(&stop_flag))
            .unwrap();
        let checked_extra = decode_block(&concurrent_chain, 105, &extra_block);
        concurrent_chain
            .connect_blocks(&checked_extra, &[])
            .unwrap();
        assert_eq!(concurrent_chain.connected_height(), 105);
        let concurrent_hints = dir.join("concurrent.bin");
        let concurrent_info = held_scan
            .dump_to_file(&concurrent_hints, &stop_flag)
            .unwrap();
        assert_eq!(concurrent_info.height, 104);
        assert_eq!(
            std::fs::read(&concurrent_hints).unwrap(),
            std::fs::read(&fresh_hints).unwrap()
        );

        let mut snap_blocks = Vec::with_capacity(10);
        let mut snap_prev = genesis;
        for height in 1usize..=10 {
            let block = make_block(
                height,
                snap_prev,
                height as u32,
                vec![crate::transaction::TxOut {
                    value: 50_0000_0000,
                    script_pubkey: vec![0x51; 32],
                }],
                Vec::new(),
            );
            snap_prev = block.header;
            snap_blocks.push(block);
        }
        let snap_headers: Vec<_> = snap_blocks.iter().map(|block| block.header).collect();
        let snap_clock = u64::from(snap_blocks.last().unwrap().header.time) + 1_000;
        let snap_source = crate::chain_owner::test_support::TestChain::from_chain(
            crate::chain::Chain::open_with_storage(
                network,
                Box::new(crate::storage::test_support::SharedSimStorage::new(
                    crate::storage::test_support::SimDisk::new(),
                )),
                snap_clock,
            )
            .unwrap(),
        );
        snap_source.extend_at(&snap_headers, snap_clock);
        snap_source.connect_range(1, &snap_blocks);
        snap_source.flush();
        let snap_file = dir.join("utxo-snap.dat");
        snap_source
            .block_on(snap_source.handle.dump_tx_out_set(snap_file.clone()))
            .unwrap()
            .unwrap();

        let snap_target = crate::chain_owner::test_support::TestChain::from_chain(
            crate::chain::Chain::open_with_storage(
                network,
                Box::new(crate::storage::test_support::SharedSimStorage::new(
                    crate::storage::test_support::SimDisk::new(),
                )),
                snap_clock,
            )
            .unwrap(),
        );
        snap_target.extend_at(&snap_headers, snap_clock);
        snap_target
            .block_on(snap_target.handle.load_tx_out_set(snap_file))
            .unwrap()
            .unwrap();

        let snap_server = start_server(&snap_target, temp_cookie("swiftsync-snap"))
            .unwrap()
            .with_snapshot_dir(dir.clone());
        let snap_auth = basic_auth(&snap_server);
        let snap_hints = dir.join("snap.hints");
        runtime.block_on(async {
            let body = format!(
                r#"{{"jsonrpc":"2.0","id":1,"method":"dumpswiftsynchints","params":["{}"]}}"#,
                snap_hints.to_str().unwrap()
            );
            let request = crate::http::Request {
                method: "POST",
                target: "/",
                authorization: Some(&snap_auth),
                body: body.as_bytes(),
            };
            let reply = match snap_server.answer(request).await {
                crate::http::Answer::Reply(reply) => reply,
                crate::http::Answer::Wait(wait) => {
                    let response = wait.reply.await;
                    drop(wait.permit);
                    response
                }
            };
            let reply = ok_json(reply);
            let error = field(&reply, "error");
            assert_eq!(field(error, "code").as_i64(), Some(-1));
            assert!(
                field(error, "message")
                    .as_str()
                    .unwrap()
                    .contains("background validation is incomplete"),
                "{reply:?}"
            );
            assert!(!snap_hints.exists());
            snap_server.stop();
            snap_server.finish_waits().await;
        });

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn load_error_formats_network_mismatch_with_standard_chain_names_and_signet_disambiguation() {
        use crate::chain::LoadSnapshotError;
        use crate::chainparams::{Network, SignetConfig};

        let custom_a = SignetConfig::from_hex("51").unwrap().into_network();
        let custom_b = SignetConfig::from_hex("52").unwrap().into_network();
        let custom_a_dir = custom_a.dir_name();
        let custom_b_dir = custom_b.dir_name();
        assert_ne!(custom_a_dir, "signet");
        assert_ne!(custom_b_dir, "signet");
        assert_ne!(custom_a_dir, custom_b_dir);

        for (expected, found, expected_label, found_label) in [
            (Network::Mainnet, Network::Signet, "main", "signet"),
            (Network::Testnet4, Network::Regtest, "testnet4", "regtest"),
            (Network::Mainnet, custom_a, "main", "signet"),
            (custom_a, Network::Mainnet, "signet", "main"),
            (Network::Signet, custom_a, "signet", custom_a_dir),
            (custom_a, Network::Signet, custom_a_dir, "signet"),
            (custom_a, custom_b, custom_a_dir, custom_b_dir),
        ] {
            let error = super::load_error(LoadSnapshotError::NetworkMismatch { expected, found });
            assert_eq!(error.code, super::super::RPC_INVALID_PARAMETER);
            assert_eq!(
                error.message,
                format!(
                    "Snapshot network magic mismatch: expected {expected_label}, found {found_label}"
                )
            );
        }
    }

    #[test]
    fn load_error_lists_supported_assumeutxo_heights_or_states_none() {
        use crate::chain::LoadSnapshotError;
        use crate::chainparams::{Network, SignetConfig};

        let hash = bitcoin_hashes::sha256d::Hash::from_byte_array([0x11; 32]);
        let display = crate::chain::hash_display(hash);
        let custom_signet = SignetConfig::from_hex("53").unwrap().into_network();

        for (network, height, expected_suffix) in [
            (Network::Mainnet, 42, "Supported heights: 840000"),
            (Network::Signet, 42, "Supported heights: 160000"),
            (Network::Regtest, 42, "Supported heights: 10, 110"),
            (Network::Regtest, 10, "Supported heights: 10, 110"),
            (
                Network::Testnet4,
                42,
                "No assumeutxo heights are supported on this network",
            ),
            (
                custom_signet,
                42,
                "No assumeutxo heights are supported on this network",
            ),
        ] {
            let error = super::load_error(LoadSnapshotError::UnknownSnapshotBlock {
                network,
                height,
                hash,
            });
            assert_eq!(error.code, super::super::RPC_INVALID_PARAMETER);
            assert_eq!(
                error.message,
                format!(
                    "Assumeutxo parameters are not known for snapshot block {display} at height {height}. {expected_suffix}"
                )
            );
        }
    }
}
