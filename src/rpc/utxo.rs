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

const DUMP_TX_OUT_SET_ARGS: [super::HelpArg; 3] = [
    super::HelpArg {
        name: "path",
        aliases: &[],
        arg_type: "string",
        requirement: super::Requirement::Required,
        description: "Path to the output snapshot file",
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
    description: "Path to the UTXO snapshot file to load",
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

pub(super) const DUMP_TX_OUT_SET_HELP: super::HelpEntry = super::HelpEntry {
    category: super::HelpCategory::Blockchain,
    name: "dumptxoutset",
    synopsis: "dumptxoutset \"path\" ( \"type\" options )",
    description: "Writes the serialized UTXO set to a file for use with loadtxoutset. Not available in a batch.",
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
    description: "Loads a serialized UTXO snapshot from disk and starts background validation from genesis. Not available in a batch.",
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
      \"coins_tip_hash\": \"hex\",   (string) The hash of the UTXO set tip block
      \"coins_db_cache_bytes\": n, (numeric) Size of the UTXO cache in bytes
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
    super::object([
        (
            "bestblock",
            crate::json::Value::String(crate::chain::hash_display(output.best_block).to_string()),
        ),
        (
            "confirmations",
            crate::json::Value::unsigned(super::usize_to_u64(output.confirmations)),
        ),
        (
            "value",
            crate::json::Value::btc_amount(output.value.satoshis()),
        ),
        (
            "scriptPubKey",
            crate::script_text::script_pubkey_json(&output.script_pubkey, network),
        ),
        ("coinbase", crate::json::Value::Bool(output.is_coinbase)),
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

fn require_path_param(
    value: Option<&crate::json::Value>,
) -> Result<std::path::PathBuf, super::RpcError> {
    let raw = value
        .ok_or_else(|| super::RpcError::new(super::RPC_MISC_ERROR, "Missing parameter: path"))?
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
            "path must not be empty",
        ));
    }
    Ok(std::path::PathBuf::from(raw))
}

fn dump_tx_out_set_params(params: super::Params) -> Result<std::path::PathBuf, super::RpcError> {
    let [path, dump_type, options] = super::take_params(params, &DUMP_TX_OUT_SET_ARGS)?;
    let path = require_path_param(path.as_ref())?;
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

fn load_tx_out_set_params(params: super::Params) -> Result<std::path::PathBuf, super::RpcError> {
    let [path] = super::take_params(params, &LOAD_TX_OUT_SET_ARGS)?;
    require_path_param(path.as_ref())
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
                    String::from("coins_tip_hash"),
                    crate::json::Value::String(
                        crate::chain::hash_display(state.coins_tip_hash).to_string(),
                    ),
                ),
                (
                    String::from("coins_db_cache_bytes"),
                    crate::json::Value::unsigned(state.coins_db_cache_bytes),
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
        LoadSnapshotError::NetworkMismatch { expected, found } => super::RpcError::new(
            super::RPC_INVALID_PARAMETER,
            format!("Snapshot network magic mismatch: expected {expected:?}, found {found:?}"),
        ),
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
        LoadSnapshotError::UnknownSnapshotBlock { height, hash } => super::RpcError::new(
            super::RPC_INVALID_PARAMETER,
            format!(
                "Assumeutxo parameters are not known for snapshot block {} at height {height}",
                crate::chain::hash_display(hash)
            ),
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

    async fn scan_utxo_set(
        &self,
        hash: crate::utxo::UtxoSetHash,
    ) -> Result<crate::json::Value, super::RpcError> {
        let shutting_down = || super::RpcError::new(super::RPC_INTERNAL_ERROR, "Shutting down");
        if self.is_stopping() {
            return Err(shutting_down());
        }
        let mut stop = self.stop.subscribe();
        let stopped = stop.wait_for(|stopping| *stopping);
        crate::http::unless(self.chain.utxo_stats(hash), stopped)
            .await
            .map_err(|_| shutting_down())?
            .map_err(super::chain_unavailable)?
            .map(|stats| stats_json(&stats))
            .map_err(read_error)
    }

    pub(super) async fn answer_tx_out_set_info(
        &self,
        params: super::Params,
        reply: super::ReplyMode,
    ) -> crate::http::Answer<'_> {
        let started = set_info_params(params).and_then(|hash| Ok((hash, self.wait_permit()?)));
        match started {
            Err(error) => super::reply_singleton(reply, async |_| Err(error.into()))
                .await
                .into(),
            Ok((hash, permit)) => crate::http::Answer::Wait(crate::http::Wait {
                permit,
                reply: Box::pin(super::reply_singleton(reply, async move |target| {
                    super::encode_reply(&self.scan_utxo_set(hash).await?, target)
                })),
            }),
        }
    }

    async fn dump_utxo_set(
        &self,
        path: std::path::PathBuf,
    ) -> Result<crate::json::Value, super::RpcError> {
        let shutting_down = || super::RpcError::new(super::RPC_INTERNAL_ERROR, "Shutting down");
        if self.is_stopping() {
            return Err(shutting_down());
        }
        let mut stop = self.stop.subscribe();
        let stopped = stop.wait_for(|stopping| *stopping);
        crate::http::unless(self.chain.dump_tx_out_set(path), stopped)
            .await
            .map_err(|_| shutting_down())?
            .map_err(super::chain_unavailable)?
            .map(|info| dump_info_json(&info))
            .map_err(dump_error)
    }

    pub(super) async fn answer_dump_tx_out_set(
        &self,
        params: super::Params,
        reply: super::ReplyMode,
    ) -> crate::http::Answer<'_> {
        let started =
            dump_tx_out_set_params(params).and_then(|path| Ok((path, self.wait_permit()?)));
        match started {
            Err(error) => super::reply_singleton(reply, async |_| Err(error.into()))
                .await
                .into(),
            Ok((path, permit)) => crate::http::Answer::Wait(crate::http::Wait {
                permit,
                reply: Box::pin(super::reply_singleton(reply, async move |target| {
                    super::encode_reply(&self.dump_utxo_set(path).await?, target)
                })),
            }),
        }
    }

    async fn load_utxo_set(
        &self,
        path: std::path::PathBuf,
    ) -> Result<crate::json::Value, super::RpcError> {
        let shutting_down = || super::RpcError::new(super::RPC_INTERNAL_ERROR, "Shutting down");
        if self.is_stopping() {
            return Err(shutting_down());
        }
        let mut stop = self.stop.subscribe();
        let stopped = stop.wait_for(|stopping| *stopping);
        crate::http::unless(self.chain.load_tx_out_set(path), stopped)
            .await
            .map_err(|_| shutting_down())?
            .map_err(super::chain_unavailable)?
            .map(|info| load_info_json(&info))
            .map_err(load_error)
    }

    pub(super) async fn answer_load_tx_out_set(
        &self,
        params: super::Params,
        reply: super::ReplyMode,
    ) -> crate::http::Answer<'_> {
        let started =
            load_tx_out_set_params(params).and_then(|path| Ok((path, self.wait_permit()?)));
        match started {
            Err(error) => super::reply_singleton(reply, async |_| Err(error.into()))
                .await
                .into(),
            Ok((path, permit)) => crate::http::Answer::Wait(crate::http::Wait {
                permit,
                reply: Box::pin(super::reply_singleton(reply, async move |target| {
                    super::encode_reply(&self.load_utxo_set(path).await?, target)
                })),
            }),
        }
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
        basic_auth, chain_with_connected_block, field, ok_json, post, start_server, temp_cookie,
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
            let assert_refused = async |answer| {
                let error = field(&ok_json(finish(answer).await), "error").to_json();
                assert_eq!(error, r#"{"code":-32603,"message":"Shutting down"}"#);
            };
            for wait in waits {
                assert_refused(crate::http::Answer::Wait(wait)).await;
            }
            drop(scan_slot);
            assert_refused(start(&body("[]")).await).await;
            server.finish_waits().await;
        });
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
        let server = start_server(&chain, temp_cookie("assumeutxo")).unwrap();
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
            server.finish_waits().await;
        });
        let _ = std::fs::remove_dir_all(&dir);
    }
}
