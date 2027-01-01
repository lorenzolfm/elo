use crate::blockfilter::BasicFilter;
use crate::serialize::Decode;

pub(super) const CONCURRENT_UTXO_SCANS_MAX: usize = 1;

pub(super) const CONCURRENT_BLOCK_SCANS_MAX: usize = 1;

const BLOCK_ACTIVITY_HASHES_MAX: usize = 10_000;

const UNDO_LENGTH_MAX: u32 = crate::rpc::block_details::UNDO_LENGTH_MAX;

const _: () = assert!(CONCURRENT_UTXO_SCANS_MAX == 1);
const _: () = assert!(CONCURRENT_BLOCK_SCANS_MAX == 1);
const _: () = assert!(BLOCK_ACTIVITY_HASHES_MAX == 10_000);

const GET_DESCRIPTOR_INFO_ARGS: [super::HelpArg; 1] = [super::HelpArg {
    name: "descriptor",
    aliases: &[],
    arg_type: "string",
    requirement: super::Requirement::Required,
    description: "The descriptor",
}];

const DERIVE_ADDRESSES_ARGS: [super::HelpArg; 2] = [
    super::HelpArg {
        name: "descriptor",
        aliases: &[],
        arg_type: "string",
        requirement: super::Requirement::Required,
        description: "The descriptor with checksum",
    },
    super::HelpArg {
        name: "range",
        aliases: &[],
        arg_type: "numeric or array",
        requirement: super::Requirement::Optional { default: "null" },
        description: "If a ranged descriptor is used, specifies the end or the range (in [begin,end] notation) to derive",
    },
];

const CREATE_MULTISIG_ARGS: [super::HelpArg; 3] = [
    super::HelpArg {
        name: "nrequired",
        aliases: &[],
        arg_type: "numeric",
        requirement: super::Requirement::Required,
        description: "The number of required signatures out of the n keys",
    },
    super::HelpArg {
        name: "keys",
        aliases: &[],
        arg_type: "json array",
        requirement: super::Requirement::Required,
        description: "The hex-encoded public keys",
    },
    super::HelpArg {
        name: "address_type",
        aliases: &[],
        arg_type: "string",
        requirement: super::Requirement::Optional {
            default: "\"legacy\"",
        },
        description: "The address type to use: \"legacy\", \"p2sh-segwit\", or \"bech32\"",
    },
];

const SCAN_ACTION: super::HelpArg = super::HelpArg {
    name: "action",
    aliases: &[],
    arg_type: "string",
    requirement: super::Requirement::Required,
    description: "The action to execute: \"start\" (requires non-empty scanobjects), \"abort\", or \"status\"",
};

const SCAN_OBJECTS: super::HelpArg = super::HelpArg {
    name: "scanobjects",
    aliases: &[],
    arg_type: "json array",
    requirement: super::Requirement::Optional { default: "null" },
    description: "Array of descriptors or objects with desc and optional range. Ranged descriptors accept end or [begin, end] (inclusive, default 0 to 1000).",
};

const SCAN_TX_OUT_SET_ARGS: [super::HelpArg; 2] = [SCAN_ACTION, SCAN_OBJECTS];

const SCAN_BLOCKS_ARGS: [super::HelpArg; 6] = [
    SCAN_ACTION,
    SCAN_OBJECTS,
    super::HelpArg {
        name: "start_height",
        aliases: &[],
        arg_type: "numeric",
        requirement: super::Requirement::Optional { default: "0" },
        description: "Height to start to scan from",
    },
    super::HelpArg {
        name: "stop_height",
        aliases: &[],
        arg_type: "numeric",
        requirement: super::Requirement::Optional {
            default: "indexed filter tip",
        },
        description: "Height to stop to scan",
    },
    super::HelpArg {
        name: "filtertype",
        aliases: &[],
        arg_type: "string",
        requirement: super::Requirement::Optional {
            default: "\"basic\"",
        },
        description: "The type name of the filter (\"basic\")",
    },
    super::HelpArg {
        name: "options",
        aliases: &[],
        arg_type: "json object",
        requirement: super::Requirement::Optional { default: "{}" },
        description: "Optional scan options object (supports \"filter_false_positives\")",
    },
];

const GET_DESCRIPTOR_ACTIVITY_ARGS: [super::HelpArg; 3] = [
    super::HelpArg {
        name: "blockhashes",
        aliases: &[],
        arg_type: "json array",
        requirement: super::Requirement::Optional { default: "[]" },
        description: "Up to 10000 active-chain block hashes. Each block must be available unless its filter rules out all matches.",
    },
    super::HelpArg {
        requirement: super::Requirement::Optional { default: "[]" },
        ..SCAN_OBJECTS
    },
    super::HelpArg {
        name: "include_mempool",
        aliases: &[],
        arg_type: "boolean",
        requirement: super::Requirement::Optional { default: "true" },
        description: "Whether to include unconfirmed activity from the mempool",
    },
];

pub(super) const GET_DESCRIPTOR_INFO_HELP: super::HelpEntry = super::HelpEntry {
    category: super::HelpCategory::Util,
    name: "getdescriptorinfo",
    synopsis: "getdescriptorinfo \"descriptor\"",
    description: "Analyses a descriptor.",
    args: &GET_DESCRIPTOR_INFO_ARGS,
    result: "\
{
  \"descriptor\": \"str\",           (string) The descriptor in canonical form, without private keys
  \"checksum\": \"str\",             (string) The checksum for the input descriptor
  \"isrange\": true|false,         (boolean) Whether the descriptor is ranged
  \"issolvable\": true|false,      (boolean) Whether the descriptor is solvable
  \"hasprivatekeys\": true|false   (boolean) Whether the input descriptor contained at least one private key
}",
};

pub(super) const DERIVE_ADDRESSES_HELP: super::HelpEntry = super::HelpEntry {
    category: super::HelpCategory::Util,
    name: "deriveaddresses",
    synopsis: "deriveaddresses \"descriptor\" ( range )",
    description: "Derives one or more addresses corresponding to an output descriptor.",
    args: &DERIVE_ADDRESSES_ARGS,
    result: "\
[
  \"str\",    (string) the derived addresses
  ...
]",
};

pub(super) const CREATE_MULTISIG_HELP: super::HelpEntry = super::HelpEntry {
    category: super::HelpCategory::Util,
    name: "createmultisig",
    synopsis: "createmultisig nrequired [\"key\",...] ( \"address_type\" )",
    description: "Creates a multi-signature address with n signature of m keys required.",
    args: &CREATE_MULTISIG_ARGS,
    result: "\
{
  \"address\": \"str\",              (string) The value of the new multisig address
  \"redeemScript\": \"hex\",         (string) The string value of the hex-encoded redemption script
  \"descriptor\": \"str\"            (string) The descriptor for this multisig
}",
};

pub(super) const SCAN_TX_OUT_SET_HELP: super::HelpEntry = super::HelpEntry {
    category: super::HelpCategory::Blockchain,
    name: "scantxoutset",
    synopsis: "scantxoutset \"action\" ( [scanobjects,...] )",
    description: "Scans the unspent transaction output set for entries that match certain output descriptors. Not available in a batch.",
    args: &SCAN_TX_OUT_SET_ARGS,
    result: "\
For action = \"start\":
{
  \"success\": true|false,         (boolean) Whether the scan was completed
  \"txouts\": n,                   (numeric) The number of unspent transaction outputs scanned
  \"height\": n,                   (numeric) The current block height (index)
  \"bestblock\": \"hex\",            (string) The hash of the block at the tip of the chain
  \"unspents\": [
    {
      \"txid\": \"hex\",             (string) The transaction id
      \"vout\": n,                 (numeric) The vout value
      \"scriptPubKey\": \"hex\",     (string) The script key
      \"desc\": \"str\",             (string) A specialized descriptor for the matched scriptPubKey
      \"amount\": n,               (numeric) The total amount in BTC of the unspent output
      \"coinbase\": true|false,    (boolean) Whether this is a coinbase output
      \"height\": n,               (numeric) Height of the unspent transaction output
      \"blockhash\": \"hex\",        (string) Blockhash of the unspent transaction output
      \"confirmations\": n         (numeric) Number of confirmations of the unspent transaction output
    }
  ],
  \"total_amount\": n              (numeric) The total amount of all found unspent outputs in BTC
}

For action = \"status\":
null or {\"progress\": n}

For action = \"abort\":
true|false",
};

pub(super) const SCAN_BLOCKS_HELP: super::HelpEntry = super::HelpEntry {
    category: super::HelpCategory::Blockchain,
    name: "scanblocks",
    synopsis: "scanblocks \"action\" ( [scanobjects,...] start_height stop_height \"filtertype\" options )",
    description: "Return candidate block hashes for descriptors (requires --blockfilterindex). For OP_RETURN outputs, use getdescriptoractivity. Not available in a batch.",
    args: &SCAN_BLOCKS_ARGS,
    result: "\
For action = \"start\":
{
  \"from_height\": n,              (numeric) The height we started the scan from
  \"to_height\": n,                (numeric) The height we ended the scan at
  \"relevant_blocks\": [
    \"hex\",                       (string) Blocks that may have matched a scanobject
    ...
  ],
  \"completed\": true|false        (boolean) True if the scan process was not aborted
}

For action = \"status\":
null or {\"progress\": n, \"current_height\": n}

For action = \"abort\":
true|false",
};

pub(super) const GET_DESCRIPTOR_ACTIVITY_HELP: super::HelpEntry = super::HelpEntry {
    category: super::HelpCategory::Blockchain,
    name: "getdescriptoractivity",
    synopsis: "getdescriptoractivity ( [\"blockhash\",...] [scanobjects,...] include_mempool )",
    description: "Get spend and receive activity for descriptors in specified blocks and the mempool. --blockfilterindex is optional.",
    args: &GET_DESCRIPTOR_ACTIVITY_ARGS,
    result: "\
{
  \"activity\": [
    {
      \"type\": \"spend\"|\"receive\", (string) The activity event type
      \"amount\": n,               (numeric) The amount in BTC
      \"blockhash\": \"hex\",        (string, optional) The block hash if confirmed
      \"height\": n,               (numeric, optional) The block height if confirmed
      \"txid\": \"hex\",             (string, optional) Receiving transaction id
      \"vout\": n,                 (numeric, optional) Receiving output index
      \"output_spk\": {},          (json object, optional) Receiving output scriptPubKey
      \"spend_txid\": \"hex\",       (string, optional) Spending transaction id
      \"spend_vin\": n,            (numeric, optional) Spending input index
      \"prevout_txid\": \"hex\",     (string, optional) Spent output transaction id
      \"prevout_vout\": n,         (numeric, optional) Spent output index
      \"prevout_spk\": {}          (json object, optional) Spent output scriptPubKey
    }
  ]
}",
};

#[derive(Debug)]
struct ActiveUtxoScan {
    stop: std::sync::Arc<std::sync::atomic::AtomicBool>,
    progress_per_mille: std::sync::Arc<std::sync::atomic::AtomicU64>,
}

#[derive(Debug, Default)]
pub(super) struct UtxoScanCoordinator {
    active: std::sync::Mutex<Option<ActiveUtxoScan>>,
}

struct UtxoScanGuard<'a> {
    coordinator: &'a UtxoScanCoordinator,
    stop: std::sync::Arc<std::sync::atomic::AtomicBool>,
}

impl Drop for UtxoScanGuard<'_> {
    fn drop(&mut self) {
        self.stop.store(true, std::sync::atomic::Ordering::Relaxed);
        let mut guard = self
            .coordinator
            .active
            .lock()
            .expect("utxo scan coordinator lock is not poisoned");
        *guard = None;
    }
}

impl UtxoScanCoordinator {
    fn try_start(
        &self,
    ) -> Option<(
        UtxoScanGuard<'_>,
        std::sync::Arc<std::sync::atomic::AtomicBool>,
        std::sync::Arc<std::sync::atomic::AtomicU64>,
    )> {
        let mut guard = self
            .active
            .lock()
            .expect("utxo scan coordinator lock is not poisoned");
        if guard.is_some() {
            return None;
        }
        let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let progress = std::sync::Arc::new(std::sync::atomic::AtomicU64::new(0));
        *guard = Some(ActiveUtxoScan {
            stop: std::sync::Arc::clone(&stop),
            progress_per_mille: std::sync::Arc::clone(&progress),
        });
        assert!(guard.is_some());
        Some((
            UtxoScanGuard {
                coordinator: self,
                stop: std::sync::Arc::clone(&stop),
            },
            stop,
            progress,
        ))
    }

    fn status(&self) -> Option<f64> {
        let guard = self
            .active
            .lock()
            .expect("utxo scan coordinator lock is not poisoned");
        guard.as_ref().map(|scan| {
            let permille = scan
                .progress_per_mille
                .load(std::sync::atomic::Ordering::Relaxed)
                .min(1_000);
            let permille_u16 = u16::try_from(permille).expect("permille <= 1000 fits in u16");
            f64::from(permille_u16) / 10.0
        })
    }

    fn abort(&self) -> bool {
        let guard = self
            .active
            .lock()
            .expect("utxo scan coordinator lock is not poisoned");
        if let Some(scan) = guard.as_ref() {
            scan.stop.store(true, std::sync::atomic::Ordering::Relaxed);
            true
        } else {
            false
        }
    }
}

#[derive(Debug)]
struct ActiveBlockScan {
    stop: std::sync::Arc<std::sync::atomic::AtomicBool>,
    progress_per_mille: std::sync::Arc<std::sync::atomic::AtomicU64>,
    current_height: std::sync::Arc<std::sync::atomic::AtomicU64>,
}

#[derive(Debug, Default)]
pub(super) struct BlockScanCoordinator {
    active: std::sync::Mutex<Option<ActiveBlockScan>>,
}

struct BlockScanGuard<'a> {
    coordinator: &'a BlockScanCoordinator,
    stop: std::sync::Arc<std::sync::atomic::AtomicBool>,
}

impl Drop for BlockScanGuard<'_> {
    fn drop(&mut self) {
        self.stop.store(true, std::sync::atomic::Ordering::Relaxed);
        let mut guard = self
            .coordinator
            .active
            .lock()
            .expect("block scan coordinator lock is not poisoned");
        *guard = None;
    }
}

type BlockScanLease<'a> = (
    BlockScanGuard<'a>,
    std::sync::Arc<std::sync::atomic::AtomicBool>,
    std::sync::Arc<std::sync::atomic::AtomicU64>,
    std::sync::Arc<std::sync::atomic::AtomicU64>,
);

impl BlockScanCoordinator {
    fn try_start(&self, start_height: u64) -> Option<BlockScanLease<'_>> {
        let mut guard = self
            .active
            .lock()
            .expect("block scan coordinator lock is not poisoned");
        if guard.is_some() {
            return None;
        }
        let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let progress = std::sync::Arc::new(std::sync::atomic::AtomicU64::new(0));
        let current_height = std::sync::Arc::new(std::sync::atomic::AtomicU64::new(start_height));
        *guard = Some(ActiveBlockScan {
            stop: std::sync::Arc::clone(&stop),
            progress_per_mille: std::sync::Arc::clone(&progress),
            current_height: std::sync::Arc::clone(&current_height),
        });
        assert!(guard.is_some());
        Some((
            BlockScanGuard {
                coordinator: self,
                stop: std::sync::Arc::clone(&stop),
            },
            stop,
            progress,
            current_height,
        ))
    }

    fn status(&self) -> Option<(f64, u64)> {
        let guard = self
            .active
            .lock()
            .expect("block scan coordinator lock is not poisoned");
        guard.as_ref().map(|scan| {
            let permille = scan
                .progress_per_mille
                .load(std::sync::atomic::Ordering::Relaxed)
                .min(1_000);
            let height = scan
                .current_height
                .load(std::sync::atomic::Ordering::Relaxed);
            let permille_u16 = u16::try_from(permille).expect("permille <= 1000 fits in u16");
            (f64::from(permille_u16) / 10.0, height)
        })
    }

    fn abort(&self) -> bool {
        let guard = self
            .active
            .lock()
            .expect("block scan coordinator lock is not poisoned");
        if let Some(scan) = guard.as_ref() {
            scan.stop.store(true, std::sync::atomic::Ordering::Relaxed);
            true
        } else {
            false
        }
    }
}

fn descriptor_rpc_error(error: crate::descriptor::DescriptorError) -> super::RpcError {
    match error {
        crate::descriptor::DescriptorError::InvalidRange(_)
        | crate::descriptor::DescriptorError::RangeTooLarge { .. }
        | crate::descriptor::DescriptorError::ScriptBudgetExceeded { .. }
        | crate::descriptor::DescriptorError::TooManyScanObjects { .. } => {
            super::RpcError::new(super::RPC_INVALID_PARAMETER, error.to_string())
        }
        other => super::RpcError::new(super::RPC_INVALID_ADDRESS_OR_KEY, other.to_string()),
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum MultisigAddressType {
    Legacy,
    P2shSegwit,
    Bech32,
}

impl MultisigAddressType {
    fn parse(value: &str) -> Result<Self, super::RpcError> {
        match value {
            "legacy" => Ok(Self::Legacy),
            "p2sh-segwit" => Ok(Self::P2shSegwit),
            "bech32" => Ok(Self::Bech32),
            _ => Err(super::RpcError::new(
                super::RPC_INVALID_ADDRESS_OR_KEY,
                "Unknown address type, expected \"legacy\", \"p2sh-segwit\", or \"bech32\"",
            )),
        }
    }

    fn requires_compressed(self) -> bool {
        !matches!(self, Self::Legacy)
    }
}

fn parse_optional_height(
    value: Option<&crate::json::Value>,
) -> Result<Option<usize>, super::RpcError> {
    let Some(value) = value.filter(|v| !v.is_null()) else {
        return Ok(None);
    };
    let raw = value.as_i64().ok_or_else(|| {
        super::RpcError::new(
            super::RPC_TYPE_ERROR,
            "JSON value is not an integer as expected",
        )
    })?;
    if raw < 0 {
        return Err(super::RpcError::new(
            super::RPC_INVALID_PARAMETER,
            "Block height out of range",
        ));
    }
    let height = usize::try_from(raw).map_err(|_| {
        super::RpcError::new(super::RPC_INVALID_PARAMETER, "Block height out of range")
    })?;
    Ok(Some(height))
}

struct NonEmptyScanObjects(crate::json::Value);

impl NonEmptyScanObjects {
    fn parse(value: Option<crate::json::Value>) -> Result<Self, super::RpcError> {
        match value.as_ref() {
            None | Some(crate::json::Value::Null) => Err(super::RpcError::new(
                super::RPC_INVALID_PARAMETER,
                "scanobjects must be specified",
            )),
            Some(crate::json::Value::Array(items)) => {
                if items.is_empty() {
                    return Err(super::RpcError::new(
                        super::RPC_INVALID_PARAMETER,
                        "scanobjects cannot be empty",
                    ));
                }
                Ok(Self(value.expect("matched Some")))
            }
            Some(_) => Err(super::RpcError::new(
                super::RPC_TYPE_ERROR,
                "JSON value is not an array as expected",
            )),
        }
    }

    fn items(&self) -> &[crate::json::Value] {
        match &self.0 {
            crate::json::Value::Array(items) => {
                assert!(!items.is_empty());
                items.as_slice()
            }
            _ => unreachable!("NonEmptyScanObjects always wraps a non-empty Array"),
        }
    }
}

struct OptionalScanObjects(Option<crate::json::Value>);

impl OptionalScanObjects {
    fn parse(value: Option<crate::json::Value>) -> Result<Self, super::RpcError> {
        match value.as_ref() {
            None | Some(crate::json::Value::Null) => Ok(Self(None)),
            Some(crate::json::Value::Array(_)) => Ok(Self(value)),
            Some(_) => Err(super::RpcError::new(
                super::RPC_TYPE_ERROR,
                "JSON value is not an array as expected",
            )),
        }
    }

    fn items(&self) -> &[crate::json::Value] {
        match self.0.as_ref() {
            None => &[],
            Some(crate::json::Value::Array(items)) => items.as_slice(),
            Some(_) => unreachable!("OptionalScanObjects only wraps Array"),
        }
    }
}

fn expand_scan_objects_items(
    items: &[crate::json::Value],
    network: crate::chainparams::Network,
) -> Result<Vec<crate::descriptor::ExpandedScript>, super::RpcError> {
    if items.is_empty() {
        return Ok(Vec::new());
    }
    crate::descriptor::expand_scan_objects(items, network).map_err(descriptor_rpc_error)
}

enum ScanTxOutSetAction {
    Status,
    Abort,
    Start(NonEmptyScanObjects),
}

fn parse_scan_tx_out_set_params(
    params: super::Params,
) -> Result<ScanTxOutSetAction, super::RpcError> {
    let [action_value, scanobjects_value] = super::take_params(params, &SCAN_TX_OUT_SET_ARGS)?;
    let action = super::require_str_param(action_value.as_ref(), "action")?;
    match action {
        "status" => Ok(ScanTxOutSetAction::Status),
        "abort" => Ok(ScanTxOutSetAction::Abort),
        "start" => {
            let items = NonEmptyScanObjects::parse(scanobjects_value)?;
            Ok(ScanTxOutSetAction::Start(items))
        }
        _ => Err(super::RpcError::new(
            super::RPC_INVALID_PARAMETER,
            "Invalid action; must be \"start\", \"abort\", or \"status\"",
        )),
    }
}

enum ScanBlocksAction {
    Status,
    Abort,
    Start {
        scanobjects: NonEmptyScanObjects,
        start_height: Option<usize>,
        stop_height: Option<usize>,
        filter_false_positives: bool,
    },
}

fn parse_scan_blocks_params(params: super::Params) -> Result<ScanBlocksAction, super::RpcError> {
    let [
        action_value,
        scanobjects_value,
        start_height_value,
        stop_height_value,
        filtertype_value,
        options_value,
    ] = super::take_params(params, &SCAN_BLOCKS_ARGS)?;
    let action = super::require_str_param(action_value.as_ref(), "action")?;
    let filtertype = super::optional_str_param(filtertype_value.as_ref())?.unwrap_or("basic");
    if filtertype != "basic" {
        return Err(super::RpcError::new(
            super::RPC_INVALID_ADDRESS_OR_KEY,
            "Unknown filtertype",
        ));
    }
    match action {
        "status" => Ok(ScanBlocksAction::Status),
        "abort" => Ok(ScanBlocksAction::Abort),
        "start" => {
            let scanobjects = NonEmptyScanObjects::parse(scanobjects_value)?;
            let start_height = parse_optional_height(start_height_value.as_ref())?;
            let stop_height = parse_optional_height(stop_height_value.as_ref())?;
            let mut filter_false_positives = false;
            if let Some(options) = options_value.as_ref().filter(|v| !v.is_null()) {
                let crate::json::Value::Object(entries) = options else {
                    return Err(super::RpcError::new(
                        super::RPC_TYPE_ERROR,
                        "JSON value is not an object as expected",
                    ));
                };
                for (key, value) in entries {
                    match key.as_str() {
                        "filter_false_positives" => {
                            filter_false_positives = value.as_bool().ok_or_else(|| {
                                super::RpcError::new(
                                    super::RPC_TYPE_ERROR,
                                    "JSON value is not a boolean as expected",
                                )
                            })?;
                        }
                        other => {
                            return Err(super::RpcError::new(
                                super::RPC_INVALID_PARAMETER,
                                format!("Unexpected option '{other}'"),
                            ));
                        }
                    }
                }
            }
            Ok(ScanBlocksAction::Start {
                scanobjects,
                start_height,
                stop_height,
                filter_false_positives,
            })
        }
        _ => Err(super::RpcError::new(
            super::RPC_INVALID_PARAMETER,
            "Invalid action; must be \"start\", \"abort\", or \"status\"",
        )),
    }
}

fn block_matches_scripts(
    plan: &crate::chain::BlockReadPlan,
    script_set: &std::collections::HashSet<Vec<u8>>,
) -> Result<bool, super::RpcError> {
    assert!(!script_set.is_empty());
    let Some((raw, spent)) = plan
        .read_raw_and_spent(UNDO_LENGTH_MAX)
        .map_err(super::read_stored_block_error)?
    else {
        return Err(super::RpcError::new(
            super::RPC_MISC_ERROR,
            "Block not available (pruned data)",
        ));
    };
    for (_, coin) in &spent {
        if script_set.contains(coin.script_pubkey().as_slice()) {
            return Ok(true);
        }
    }
    let mut input = raw.as_slice();
    let block = crate::block::Block::decode(&mut input).map_err(|_| {
        super::RpcError::new(super::RPC_INTERNAL_ERROR, "Block data could not be decoded")
    })?;
    if !input.is_empty() {
        return Err(super::RpcError::new(
            super::RPC_INTERNAL_ERROR,
            "Block data could not be decoded",
        ));
    }
    if let Some(transactions) = block.transactions {
        for tx in transactions.iter() {
            for txout in tx.outputs() {
                if script_set.contains(&txout.script_pubkey) {
                    return Ok(true);
                }
            }
        }
    }
    Ok(false)
}

fn extract_block_activity(
    plan: &crate::chain::BlockReadPlan,
    block_hash: bitcoin_hashes::sha256d::Hash,
    height: usize,
    script_set: &std::collections::HashSet<Vec<u8>>,
    network: crate::chainparams::Network,
) -> Result<Vec<crate::json::Value>, super::RpcError> {
    assert!(!script_set.is_empty());
    let Some((raw, spent)) = plan
        .read_raw_and_spent(UNDO_LENGTH_MAX)
        .map_err(super::read_stored_block_error)?
    else {
        return Err(super::RpcError::new(
            super::RPC_MISC_ERROR,
            "Block not available (pruned data)",
        ));
    };
    let mut input = raw.as_slice();
    let block = crate::block::Block::decode(&mut input).map_err(|_| {
        super::RpcError::new(super::RPC_INTERNAL_ERROR, "Block data could not be decoded")
    })?;
    if !input.is_empty() {
        return Err(super::RpcError::new(
            super::RPC_INTERNAL_ERROR,
            "Block data could not be decoded",
        ));
    }
    let mut spent_map: std::collections::HashMap<crate::transaction::OutPoint, (i64, Vec<u8>)> =
        spent
            .into_iter()
            .map(|(outpoint, coin)| {
                (
                    outpoint.outpoint(),
                    (
                        coin.value().satoshis(),
                        coin.script_pubkey().as_slice().to_vec(),
                    ),
                )
            })
            .collect();

    let blockhash_str = crate::chain::hash_display(block_hash).to_string();
    let height_u64 = super::usize_to_u64(height);
    let mut events = Vec::new();

    if let Some(transactions) = block.transactions {
        for (tx_index, tx) in transactions.iter().enumerate() {
            let txid = tx.txid();
            let txid_str = crate::chain::hash_display(txid).to_string();
            if tx_index > 0 {
                for (vin_idx, txin) in tx.inputs().iter().enumerate() {
                    if let Some((amount, prev_spk)) = spent_map.get(&txin.previous_output)
                        && script_set.contains(prev_spk)
                    {
                        events.push(super::object([
                            ("type", crate::json::Value::String(String::from("spend"))),
                            ("amount", crate::json::Value::btc_amount(*amount)),
                            (
                                "blockhash",
                                crate::json::Value::String(blockhash_str.clone()),
                            ),
                            ("height", crate::json::Value::unsigned(height_u64)),
                            ("spend_txid", crate::json::Value::String(txid_str.clone())),
                            (
                                "spend_vin",
                                crate::json::Value::unsigned(super::usize_to_u64(vin_idx)),
                            ),
                            (
                                "prevout_txid",
                                crate::json::Value::String(
                                    crate::chain::hash_display(txin.previous_output.txid)
                                        .to_string(),
                                ),
                            ),
                            (
                                "prevout_vout",
                                crate::json::Value::unsigned(u64::from(txin.previous_output.vout)),
                            ),
                            (
                                "prevout_spk",
                                crate::script_text::script_pubkey_json(prev_spk, network),
                            ),
                        ]));
                    }
                }
            }
            for (vout_idx, txout) in tx.outputs().iter().enumerate() {
                let vout_u32 = u32::try_from(vout_idx).expect("vout index fits in u32");
                spent_map.insert(
                    crate::transaction::OutPoint {
                        txid,
                        vout: vout_u32,
                    },
                    (txout.value, txout.script_pubkey.clone()),
                );
                if script_set.contains(&txout.script_pubkey) {
                    events.push(super::object([
                        ("type", crate::json::Value::String(String::from("receive"))),
                        ("amount", crate::json::Value::btc_amount(txout.value)),
                        (
                            "blockhash",
                            crate::json::Value::String(blockhash_str.clone()),
                        ),
                        ("height", crate::json::Value::unsigned(height_u64)),
                        ("txid", crate::json::Value::String(txid_str.clone())),
                        ("vout", crate::json::Value::unsigned(u64::from(vout_u32))),
                        (
                            "output_spk",
                            crate::script_text::script_pubkey_json(&txout.script_pubkey, network),
                        ),
                    ]));
                }
            }
        }
    }
    Ok(events)
}

impl super::Server {
    pub(super) async fn get_descriptor_info(
        &self,
        params: super::Params,
    ) -> Result<crate::json::Value, super::RpcError> {
        let [desc_value] = super::take_params(params, &GET_DESCRIPTOR_INFO_ARGS)?;
        let network = self.chain.network();
        let info = super::run_blocking(move || {
            let text = super::require_str_param(desc_value.as_ref(), "descriptor")?;
            let parsed = crate::descriptor::Descriptor::parse(text, network, false)
                .map_err(descriptor_rpc_error)?;
            parsed.info().map_err(descriptor_rpc_error)
        })
        .await??;
        Ok(super::object([
            ("descriptor", crate::json::Value::String(info.descriptor)),
            ("checksum", crate::json::Value::String(info.checksum)),
            ("isrange", crate::json::Value::Bool(info.isrange)),
            ("issolvable", crate::json::Value::Bool(info.issolvable)),
            (
                "hasprivatekeys",
                crate::json::Value::Bool(info.hasprivatekeys),
            ),
        ]))
    }

    pub(super) async fn derive_addresses(
        &self,
        params: super::Params,
    ) -> Result<crate::json::Value, super::RpcError> {
        let [desc_value, range_value] = super::take_params(params, &DERIVE_ADDRESSES_ARGS)?;
        let network = self.chain.network();
        let addresses = super::run_blocking(move || {
            let text = super::require_str_param(desc_value.as_ref(), "descriptor")?;
            let parsed = crate::descriptor::Descriptor::parse(text, network, true)
                .map_err(descriptor_rpc_error)?;
            let range = match range_value.as_ref().filter(|v| !v.is_null()) {
                Some(value) => Some(
                    crate::descriptor::parse_range_value(value).map_err(descriptor_rpc_error)?,
                ),
                None => None,
            };
            let expanded = parsed.expand_range(range).map_err(descriptor_rpc_error)?;
            let mut addresses = Vec::with_capacity(expanded.len());
            for item in expanded {
                if let Some(addr) = crate::address::from_script_pubkey(&item.script_pubkey, network)
                {
                    addresses.push(crate::json::Value::String(addr));
                }
            }
            if addresses.is_empty() {
                return Err(descriptor_rpc_error(
                    crate::descriptor::DescriptorError::NoAddress,
                ));
            }
            Ok::<_, super::RpcError>(addresses)
        })
        .await??;
        Ok(crate::json::Value::Array(addresses))
    }

    pub(super) async fn create_multisig(
        &self,
        params: super::Params,
    ) -> Result<crate::json::Value, super::RpcError> {
        let [nrequired_value, keys_value, address_type_value] =
            super::take_params(params, &CREATE_MULTISIG_ARGS)?;
        let network = self.chain.network();
        super::run_blocking(move || {
            let nrequired_i64 = nrequired_value
                .as_ref()
                .ok_or_else(|| {
                    super::RpcError::new(super::RPC_MISC_ERROR, "Missing parameter: nrequired")
                })?
                .as_i64()
                .ok_or_else(|| {
                    super::RpcError::new(
                        super::RPC_TYPE_ERROR,
                        "JSON value is not an integer as expected",
                    )
                })?;
            let keys_array = match keys_value.as_ref() {
                Some(crate::json::Value::Array(items)) => items,
                None => {
                    return Err(super::RpcError::new(
                        super::RPC_MISC_ERROR,
                        "Missing parameter: keys",
                    ));
                }
                Some(_) => {
                    return Err(super::RpcError::new(
                        super::RPC_TYPE_ERROR,
                        "JSON value is not an array as expected",
                    ));
                }
            };
            let address_type = MultisigAddressType::parse(
                super::optional_str_param(address_type_value.as_ref())?.unwrap_or("legacy"),
            )?;
            if keys_array.is_empty() {
                return Err(super::RpcError::new(
                    super::RPC_INVALID_PARAMETER,
                    "At least one public key is required for multisignature address creation",
                ));
            }
            if keys_array.len() > crate::descriptor::MULTISIG_KEYS_MAX {
                return Err(super::RpcError::new(
                    super::RPC_INVALID_PARAMETER,
                    format!(
                        "Number of keys involved in the multisignature address creation > {}",
                        crate::descriptor::MULTISIG_KEYS_MAX
                    ),
                ));
            }
            if nrequired_i64 < 1
                || usize::try_from(nrequired_i64)
                    .ok()
                    .is_none_or(|n| n > keys_array.len())
            {
                return Err(super::RpcError::new(
                    super::RPC_INVALID_PARAMETER,
                    "nrequired must be between 1 and the number of keys",
                ));
            }
            let nrequired = usize::try_from(nrequired_i64).expect("validated range fits in usize");
            assert!((1..=keys_array.len()).contains(&nrequired));
            let mut pubkeys = Vec::with_capacity(keys_array.len());
            let mut pubkey_hexes = Vec::with_capacity(keys_array.len());
            for (index, item) in keys_array.iter().enumerate() {
                let hex_str = super::parse_str_param(item)?;
                let invalid_key = || {
                    super::RpcError::new(
                        super::RPC_INVALID_ADDRESS_OR_KEY,
                        format!("Invalid public key at keys[{index}]"),
                    )
                };
                if !matches!(hex_str.len(), 66 | 130) {
                    return Err(invalid_key());
                }
                let raw = super::hex_bytes(hex_str).ok_or_else(invalid_key)?;
                if !matches!(
                    (raw.first().copied(), raw.len()),
                    (Some(0x02 | 0x03), 33) | (Some(0x04), 65)
                ) {
                    return Err(invalid_key());
                }
                secp256k1::PublicKey::from_slice(&raw).map_err(|_| invalid_key())?;
                if address_type.requires_compressed() && raw.len() != 33 {
                    return Err(super::RpcError::new(
                        super::RPC_INVALID_ADDRESS_OR_KEY,
                        "Public key is not compressed",
                    ));
                }
                pubkey_hexes.push(crate::json::hex_lower(&raw));
                pubkeys.push(raw);
            }
            let redeem_script = crate::descriptor::build_multisig_script(nrequired, &pubkeys);
            if address_type == MultisigAddressType::Legacy
                && redeem_script.len() > crate::descriptor::MULTISIG_P2SH_REDEEM_BYTES_MAX
            {
                return Err(super::RpcError::new(
                    super::RPC_INVALID_PARAMETER,
                    "redeemScript exceeds size limit: 520 bytes",
                ));
            }
            let (script_pubkey, descriptor_body) = match address_type {
                MultisigAddressType::Legacy => (
                    crate::descriptor::build_sh_script(&redeem_script),
                    format!("sh(multi({nrequired},{}))", pubkey_hexes.join(",")),
                ),
                MultisigAddressType::P2shSegwit => {
                    let wsh = crate::descriptor::build_wsh_script(&redeem_script);
                    (
                        crate::descriptor::build_sh_script(&wsh),
                        format!("sh(wsh(multi({nrequired},{})))", pubkey_hexes.join(",")),
                    )
                }
                MultisigAddressType::Bech32 => (
                    crate::descriptor::build_wsh_script(&redeem_script),
                    format!("wsh(multi({nrequired},{}))", pubkey_hexes.join(",")),
                ),
            };
            let address = crate::address::from_script_pubkey(&script_pubkey, network)
                .expect("multisig script_pubkey always has an address");
            let descriptor = crate::descriptor::with_checksum(descriptor_body);
            Ok(super::object([
                ("address", crate::json::Value::String(address)),
                (
                    "redeemScript",
                    crate::json::Value::String(crate::json::hex_lower(&redeem_script)),
                ),
                ("descriptor", crate::json::Value::String(descriptor)),
            ]))
        })
        .await?
    }

    pub(super) async fn answer_scan_tx_out_set(
        &self,
        params: super::Params,
        reply: super::ReplyMode,
    ) -> crate::http::Answer<'_> {
        let parsed = parse_scan_tx_out_set_params(params);
        match parsed {
            Err(error) => super::reply_singleton(reply, async |_| Err(error.into()))
                .await
                .into(),
            Ok(ScanTxOutSetAction::Status) => {
                let value = match self.utxo_scan_coordinator.status() {
                    Some(progress) => {
                        super::object([("progress", crate::json::Value::float(progress))])
                    }
                    None => crate::json::Value::Null,
                };
                super::reply_singleton(reply, async |target| super::encode_reply(&value, target))
                    .await
                    .into()
            }
            Ok(ScanTxOutSetAction::Abort) => {
                let aborted = self.utxo_scan_coordinator.abort();
                let value = crate::json::Value::Bool(aborted);
                super::reply_singleton(reply, async |target| super::encode_reply(&value, target))
                    .await
                    .into()
            }
            Ok(ScanTxOutSetAction::Start(items)) => {
                let shutting_down =
                    || super::RpcError::new(super::RPC_INTERNAL_ERROR, "Shutting down");
                if self.is_stopping() {
                    return super::reply_singleton(reply, async |_| Err(shutting_down().into()))
                        .await
                        .into();
                }
                let permit = match self.wait_permit() {
                    Ok(permit) => permit,
                    Err(error) => {
                        return super::reply_singleton(reply, async |_| Err(error.into()))
                            .await
                            .into();
                    }
                };
                crate::http::Answer::Wait(crate::http::Wait {
                    permit,
                    reply: Box::pin(super::reply_singleton(reply, async move |target| {
                        let network = self.chain.network();
                        let script_map = super::run_blocking(move || {
                            let expanded = expand_scan_objects_items(items.items(), network)?;
                            let mut map = std::collections::HashMap::with_capacity(expanded.len());
                            for entry in expanded {
                                map.entry(entry.script_pubkey).or_insert(entry.descriptor);
                            }
                            assert!(!map.is_empty());
                            Ok::<_, super::RpcError>(std::sync::Arc::new(map))
                        })
                        .await??;

                        let Some((_guard, scan_stop, progress)) =
                            self.utxo_scan_coordinator.try_start()
                        else {
                            return Err(super::RpcError::new(
                                super::RPC_INVALID_PARAMETER,
                                "Scan already in progress, use action \"abort\" or wait until it finishes.",
                            )
                            .into());
                        };

                        let mut server_stop = self.stop.subscribe();
                        let stopped = server_stop.wait_for(|stopping| *stopping);
                        let scan_result = crate::http::unless(
                            self.chain.scan_tx_out_set(
                                script_map,
                                std::sync::Arc::clone(&scan_stop),
                                progress,
                            ),
                            stopped,
                        )
                        .await
                        .map_err(|_| {
                            scan_stop.store(true, std::sync::atomic::Ordering::Relaxed);
                            shutting_down()
                        })?
                        .map_err(super::chain_unavailable)?
                        .map_err(super::utxo::read_error)?;

                        let (success, unspents_json, total_amount) = match scan_result.outcome {
                            crate::utxo::TxOutSetScanOutcome::Aborted => (false, Vec::new(), 0),
                            crate::utxo::TxOutSetScanOutcome::Completed {
                                unspents,
                                total_amount,
                            } => {
                                let mut height_hashes: std::collections::HashMap<
                                    usize,
                                    bitcoin_hashes::sha256d::Hash,
                                > = std::collections::HashMap::new();
                                let mut unspents_json = Vec::with_capacity(unspents.len());
                                for item in unspents {
                                    let item_height =
                                        usize::try_from(item.height).expect("u32 fits in usize");
                                    assert!(item_height <= scan_result.height);
                                    let block_hash = match height_hashes.get(&item_height).copied()
                                    {
                                        Some(hash) => hash,
                                        None => {
                                            let Some(hash) = self
                                                .chain
                                                .block_hash(item_height)
                                                .await
                                                .map_err(super::chain_unavailable)?
                                            else {
                                                return Err(super::utxo::read_error(
                                                    crate::chain::ReadUtxoError::ChangedDuringScan,
                                                )
                                                .into());
                                            };
                                            height_hashes.insert(item_height, hash);
                                            hash
                                        }
                                    };
                                    let confirmations = scan_result
                                        .height
                                        .saturating_sub(item_height)
                                        .saturating_add(1);
                                    unspents_json.push(super::object([
                                        (
                                            "txid",
                                            crate::json::Value::String(
                                                crate::chain::hash_display(item.outpoint.txid)
                                                    .to_string(),
                                            ),
                                        ),
                                        (
                                            "vout",
                                            crate::json::Value::unsigned(u64::from(
                                                item.outpoint.vout,
                                            )),
                                        ),
                                        (
                                            "scriptPubKey",
                                            crate::json::Value::String(crate::json::hex_lower(
                                                &item.script_pubkey,
                                            )),
                                        ),
                                        ("desc", crate::json::Value::String(item.desc)),
                                        ("amount", crate::json::Value::btc_amount(item.amount)),
                                        ("coinbase", crate::json::Value::Bool(item.coinbase)),
                                        (
                                            "height",
                                            crate::json::Value::unsigned(u64::from(item.height)),
                                        ),
                                        (
                                            "blockhash",
                                            crate::json::Value::String(
                                                crate::chain::hash_display(block_hash).to_string(),
                                            ),
                                        ),
                                        (
                                            "confirmations",
                                            crate::json::Value::unsigned(super::usize_to_u64(
                                                confirmations,
                                            )),
                                        ),
                                    ]));
                                }
                                if !unspents_json.is_empty() {
                                    let tip_matches = self
                                        .chain
                                        .block_hash(scan_result.height)
                                        .await
                                        .map_err(super::chain_unavailable)?
                                        == Some(scan_result.best_block);
                                    if !tip_matches {
                                        return Err(super::utxo::read_error(
                                            crate::chain::ReadUtxoError::ChangedDuringScan,
                                        )
                                        .into());
                                    }
                                }
                                (true, unspents_json, total_amount)
                            }
                        };
                        let value = super::object([
                            ("success", crate::json::Value::Bool(success)),
                            ("txouts", crate::json::Value::unsigned(scan_result.txouts)),
                            (
                                "height",
                                crate::json::Value::unsigned(super::usize_to_u64(
                                    scan_result.height,
                                )),
                            ),
                            (
                                "bestblock",
                                crate::json::Value::String(
                                    crate::chain::hash_display(scan_result.best_block).to_string(),
                                ),
                            ),
                            ("unspents", crate::json::Value::Array(unspents_json)),
                            ("total_amount", crate::json::Value::btc_amount(total_amount)),
                        ]);
                        super::encode_reply(&value, target)
                    })),
                })
            }
        }
    }

    pub(super) async fn answer_scan_blocks(
        &self,
        params: super::Params,
        reply: super::ReplyMode,
    ) -> crate::http::Answer<'_> {
        let action = match parse_scan_blocks_params(params) {
            Ok(action) => action,
            Err(error) => {
                return super::reply_singleton(reply, async |_| Err(error.into()))
                    .await
                    .into();
            }
        };
        if !self.indexes.blockfilterindex {
            let error = super::RpcError::new(
                super::RPC_MISC_ERROR,
                "Index is not enabled for filtertype basic (start with --blockfilterindex)",
            );
            return super::reply_singleton(reply, async |_| Err(error.into()))
                .await
                .into();
        }
        match action {
            ScanBlocksAction::Status => {
                let value = match self.block_scan_coordinator.status() {
                    Some((progress, current_height)) => super::object([
                        ("progress", crate::json::Value::float(progress)),
                        (
                            "current_height",
                            crate::json::Value::unsigned(current_height),
                        ),
                    ]),
                    None => crate::json::Value::Null,
                };
                super::reply_singleton(reply, async |target| super::encode_reply(&value, target))
                    .await
                    .into()
            }
            ScanBlocksAction::Abort => {
                let aborted = self.block_scan_coordinator.abort();
                let value = crate::json::Value::Bool(aborted);
                super::reply_singleton(reply, async |target| super::encode_reply(&value, target))
                    .await
                    .into()
            }
            ScanBlocksAction::Start {
                scanobjects,
                start_height,
                stop_height,
                filter_false_positives,
            } => {
                let shutting_down =
                    || super::RpcError::new(super::RPC_INTERNAL_ERROR, "Shutting down");
                if self.is_stopping() {
                    return super::reply_singleton(reply, async |_| Err(shutting_down().into()))
                        .await
                        .into();
                }
                let permit = match self.wait_permit() {
                    Ok(permit) => permit,
                    Err(error) => {
                        return super::reply_singleton(reply, async |_| Err(error.into()))
                            .await
                            .into();
                    }
                };
                crate::http::Answer::Wait(crate::http::Wait {
                    permit,
                    reply: Box::pin(super::reply_singleton(reply, async move |target| {
                        let network = self.chain.network();
                        let script_set = super::run_blocking(move || {
                            let expanded = expand_scan_objects_items(scanobjects.items(), network)?;
                            let set: std::collections::HashSet<Vec<u8>> = expanded
                                .into_iter()
                                .map(|entry| entry.script_pubkey)
                                .collect();
                            assert!(!set.is_empty());
                            if !set.iter().all(|script| BasicFilter::includes_output_script(script)) {
                                return Err(super::RpcError::new(
                                    super::RPC_INVALID_PARAMETER,
                                    "OP_RETURN and empty scripts are excluded from BIP158 basic block filters; use getdescriptoractivity instead",
                                ));
                            }
                            Ok::<_, super::RpcError>(std::sync::Arc::new(set))
                        })
                        .await??;

                        let Some(tip_height) = self
                            .chain
                            .filter_height()
                            .await
                            .map_err(super::chain_unavailable)?
                        else {
                            return Err(super::RpcError::new(
                                super::RPC_MISC_ERROR,
                                "Block filter index is not ready",
                            )
                            .into());
                        };
                        let from_height = start_height.unwrap_or(0);
                        let to_height = stop_height.unwrap_or(tip_height);
                        if from_height > to_height {
                            return Err(super::RpcError::new(
                                super::RPC_INVALID_PARAMETER,
                                format!(
                                    "Invalid start_height ({from_height}) > stop_height ({to_height}); indexed filter height is {tip_height}"
                                ),
                            )
                            .into());
                        }
                        if to_height > tip_height {
                            return Err(super::RpcError::new(
                                super::RPC_INVALID_PARAMETER,
                                format!(
                                    "Invalid stop_height ({to_height}) exceeds indexed filter height ({tip_height}) for start_height ({from_height})"
                                ),
                            )
                            .into());
                        }
                        assert!(from_height <= to_height);
                        assert!(to_height <= tip_height);

                        let Some((_guard, scan_stop, progress, current_height)) = self
                            .block_scan_coordinator
                            .try_start(super::usize_to_u64(from_height))
                        else {
                            return Err(super::RpcError::new(
                                super::RPC_INVALID_PARAMETER,
                                "Scan already in progress, use action \"abort\" or wait until it finishes.",
                            )
                            .into());
                        };

                        let total_blocks = (to_height - from_height) + 1;
                        let total_blocks_u64 = super::usize_to_u64(total_blocks);
                        assert!(total_blocks_u64 >= 1);
                        let mut relevant_blocks = Vec::new();
                        let mut completed = true;
                        let mut last_scanned: Option<usize> = None;

                        for offset in 0..total_blocks {
                            if self.is_stopping()
                                || scan_stop.load(std::sync::atomic::Ordering::Relaxed)
                            {
                                completed = false;
                                break;
                            }
                            let height = from_height + offset;
                            current_height.store(
                                super::usize_to_u64(height),
                                std::sync::atomic::Ordering::Relaxed,
                            );

                            let stored = self
                                .chain
                                .read_block_filter(height)
                                .await
                                .map_err(super::chain_unavailable)?
                                .map_err(|error| {
                                    super::RpcError::new(
                                        super::RPC_INTERNAL_ERROR,
                                        format!("Block filter read failed: {error}"),
                                    )
                                })?;
                            let Some(stored) = stored else {
                                completed = false;
                                break;
                            };
                            let block_hash = stored.block_hash;
                            let scripts_for_match = std::sync::Arc::clone(&script_set);
                            let matched = super::run_blocking(move || {
                                let filter = BasicFilter::decode(stored.block_hash, &stored.bytes)
                                    .map_err(|error| {
                                        super::RpcError::new(
                                            super::RPC_INTERNAL_ERROR,
                                            format!("Corrupt block filter: {error}"),
                                        )
                                    })?;
                                let matched = if scripts_for_match.len() == 1 {
                                    let only = scripts_for_match.iter().next().expect("len == 1");
                                    filter.match_script(only)
                                } else {
                                    filter.match_any(scripts_for_match.iter().map(Vec::as_slice))
                                };
                                Ok::<_, super::RpcError>(matched)
                            })
                            .await??;
                            if matched {
                                let include = if filter_false_positives {
                                    let read_slot = self.block_read_slot().await;
                                    let plan = self
                                        .chain
                                        .block_read_plan(block_hash)
                                        .await
                                        .map_err(super::chain_unavailable)?
                                        .map_err(super::read_stored_block_error)?;
                                    let scripts_for_block = std::sync::Arc::clone(&script_set);
                                    super::run_blocking(move || {
                                        let _read_slot = read_slot;
                                        block_matches_scripts(&plan, &scripts_for_block)
                                    })
                                    .await??
                                } else {
                                    true
                                };
                                if include {
                                    relevant_blocks.push(crate::json::Value::String(
                                        crate::chain::hash_display(block_hash).to_string(),
                                    ));
                                }
                            }
                            last_scanned = Some(height);
                            let permille = super::usize_to_u64(offset + 1).saturating_mul(1_000)
                                / total_blocks_u64;
                            progress
                                .store(permille.min(1_000), std::sync::atomic::Ordering::Relaxed);
                        }

                        let reported_to_height = if completed {
                            to_height
                        } else {
                            last_scanned.unwrap_or(from_height)
                        };
                        let value = super::object([
                            (
                                "from_height",
                                crate::json::Value::unsigned(super::usize_to_u64(from_height)),
                            ),
                            (
                                "to_height",
                                crate::json::Value::unsigned(super::usize_to_u64(
                                    reported_to_height,
                                )),
                            ),
                            (
                                "relevant_blocks",
                                crate::json::Value::Array(relevant_blocks),
                            ),
                            ("completed", crate::json::Value::Bool(completed)),
                        ]);
                        super::encode_reply(&value, target)
                    })),
                })
            }
        }
    }

    pub(super) async fn get_descriptor_activity(
        &self,
        params: super::Params,
    ) -> Result<crate::json::Value, super::RpcError> {
        let [blockhashes_value, scanobjects_value, include_mempool_value] =
            super::take_params(params, &GET_DESCRIPTOR_ACTIVITY_ARGS)?;
        let include_mempool =
            super::optional_bool_param(include_mempool_value.as_ref())?.unwrap_or(true);

        let block_hashes = match blockhashes_value.as_ref() {
            None | Some(crate::json::Value::Null) => Vec::new(),
            Some(crate::json::Value::Array(items)) => {
                if items.len() > BLOCK_ACTIVITY_HASHES_MAX {
                    return Err(super::RpcError::new(
                        super::RPC_INVALID_PARAMETER,
                        format!(
                            "Too many blockhashes requested: {} exceeds maximum of {BLOCK_ACTIVITY_HASHES_MAX}",
                            items.len()
                        ),
                    ));
                }
                let mut hashes = Vec::with_capacity(items.len());
                for item in items {
                    let text = super::parse_str_param(item)?;
                    hashes.push(super::parse_hash_argument("blockhash", text)?);
                }
                hashes
            }
            Some(_) => {
                return Err(super::RpcError::new(
                    super::RPC_TYPE_ERROR,
                    "JSON value is not an array as expected",
                ));
            }
        };

        let scanobjects = OptionalScanObjects::parse(scanobjects_value)?;
        let network = self.chain.network();
        let script_set = super::run_blocking(move || {
            let expanded = expand_scan_objects_items(scanobjects.items(), network)?;
            let set: std::collections::HashSet<Vec<u8>> = expanded
                .into_iter()
                .map(|entry| entry.script_pubkey)
                .collect();
            Ok::<_, super::RpcError>(std::sync::Arc::new(set))
        })
        .await??;

        let use_block_filter = self.indexes.blockfilterindex
            && script_set
                .iter()
                .all(|script| BasicFilter::includes_output_script(script));

        let mut activity = Vec::new();
        for hash in block_hashes {
            let info = self
                .chain
                .header_info(hash)
                .await
                .map_err(super::chain_unavailable)?;
            let Some(crate::chain::HeaderInfo {
                height,
                status: crate::chain::HeaderStatus::Connected { .. },
                ..
            }) = info
            else {
                return Err(super::RpcError::new(
                    super::RPC_INVALID_ADDRESS_OR_KEY,
                    "Block not found in active chain",
                ));
            };
            if script_set.is_empty() {
                continue;
            }
            if use_block_filter {
                let stored = self
                    .chain
                    .read_block_filter(height)
                    .await
                    .map_err(super::chain_unavailable)?
                    .map_err(|error| {
                        super::RpcError::new(
                            super::RPC_INTERNAL_ERROR,
                            format!("Block filter read failed: {error}"),
                        )
                    })?;
                if let Some(stored) = stored {
                    if stored.block_hash != hash {
                        return Err(super::RpcError::new(
                            super::RPC_INVALID_ADDRESS_OR_KEY,
                            "Block not found in active chain",
                        ));
                    }
                    let scripts_for_filter = std::sync::Arc::clone(&script_set);
                    let matched = super::run_blocking(move || {
                        let filter = BasicFilter::decode(stored.block_hash, &stored.bytes)
                            .map_err(|error| {
                                super::RpcError::new(
                                    super::RPC_INTERNAL_ERROR,
                                    format!("Corrupt block filter: {error}"),
                                )
                            })?;
                        Ok::<_, super::RpcError>(
                            filter.match_any(scripts_for_filter.iter().map(Vec::as_slice)),
                        )
                    })
                    .await??;
                    if !matched {
                        continue;
                    }
                }
            }
            let read_slot = self.block_read_slot().await;
            let plan = self
                .chain
                .block_read_plan(hash)
                .await
                .map_err(super::chain_unavailable)?
                .map_err(super::read_stored_block_error)?;
            let scripts_for_block = std::sync::Arc::clone(&script_set);
            let block_events = super::run_blocking(move || {
                let _read_slot = read_slot;
                extract_block_activity(&plan, hash, height, &scripts_for_block, network)
            })
            .await??;
            activity.extend(block_events);
        }

        if !script_set.is_empty() && include_mempool {
            let txids = self
                .chain
                .mempool_txids()
                .await
                .map_err(super::chain_unavailable)?
                .unwrap_or_default();
            for txid in txids {
                let Some(raw_with_coins) = self
                    .chain
                    .raw_mempool_transaction_with_coins(txid)
                    .await
                    .map_err(super::chain_unavailable)?
                    .map_err(super::utxo::read_error)?
                else {
                    continue;
                };
                let mut input = raw_with_coins.raw.as_slice();
                let tx = crate::transaction::Transaction::decode(&mut input).map_err(|_| {
                    super::RpcError::new(
                        super::RPC_INTERNAL_ERROR,
                        "Mempool transaction could not be decoded",
                    )
                })?;
                if !input.is_empty() {
                    return Err(super::RpcError::new(
                        super::RPC_INTERNAL_ERROR,
                        "Mempool transaction could not be decoded",
                    ));
                }
                assert_eq!(tx.inputs().len(), raw_with_coins.coins.len());
                let txid_str = crate::chain::hash_display(txid).to_string();
                for (vin_idx, (txin, coin)) in tx
                    .inputs()
                    .iter()
                    .zip(raw_with_coins.coins.iter())
                    .enumerate()
                {
                    let prevout = coin.output();
                    let prev_spk = prevout.script_pubkey().as_slice();
                    if script_set.contains(prev_spk) {
                        activity.push(super::object([
                            ("type", crate::json::Value::String(String::from("spend"))),
                            (
                                "amount",
                                crate::json::Value::btc_amount(prevout.value().satoshis()),
                            ),
                            ("spend_txid", crate::json::Value::String(txid_str.clone())),
                            (
                                "spend_vin",
                                crate::json::Value::unsigned(super::usize_to_u64(vin_idx)),
                            ),
                            (
                                "prevout_txid",
                                crate::json::Value::String(
                                    crate::chain::hash_display(txin.previous_output.txid)
                                        .to_string(),
                                ),
                            ),
                            (
                                "prevout_vout",
                                crate::json::Value::unsigned(u64::from(txin.previous_output.vout)),
                            ),
                            (
                                "prevout_spk",
                                crate::script_text::script_pubkey_json(prev_spk, network),
                            ),
                        ]));
                    }
                }
                for (vout_idx, txout) in tx.outputs().iter().enumerate() {
                    if script_set.contains(&txout.script_pubkey) {
                        activity.push(super::object([
                            ("type", crate::json::Value::String(String::from("receive"))),
                            ("amount", crate::json::Value::btc_amount(txout.value)),
                            ("txid", crate::json::Value::String(txid_str.clone())),
                            (
                                "vout",
                                crate::json::Value::unsigned(super::usize_to_u64(vout_idx)),
                            ),
                            (
                                "output_spk",
                                crate::script_text::script_pubkey_json(
                                    &txout.script_pubkey,
                                    network,
                                ),
                            ),
                        ]));
                    }
                }
            }
        }

        Ok(super::object([(
            "activity",
            crate::json::Value::Array(activity),
        )]))
    }
}

#[cfg(test)]
mod tests {
    use super::super::tests::{
        basic_auth, cookie_credentials, encode_base64, field, has_field, ok_json, start_server,
        temp_cookie,
    };
    use crate::chainparams::Network;

    const SAMPLE_PK1: &str = "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798";
    const SAMPLE_PK2: &str = "02c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5";
    const SAMPLE_UNCOMPRESSED: &str = "0479be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8";
    const SAMPLE_XPUB: &str = "xpub68Gmy5EdvgibQVfPdqkBBCHxA5htiqg55crXYuXoQRKfDBFA1WEjWgP6LHhwBZeNK1VTsfTFUHCdrfp1bgwQ9xv5ski8PX9rL2dZXvgGDnw";

    fn as_array(value: &crate::json::Value) -> &[crate::json::Value] {
        match value {
            crate::json::Value::Array(items) => items,
            other => panic!("expected json array, got {other:?}"),
        }
    }

    fn regtest_server_nursery() -> (
        crate::chain_owner::test_support::TestChain,
        super::super::Server,
        String,
    ) {
        let chain = crate::chain_owner::test_support::TestChain::new(Network::Regtest);
        let server = super::super::Server::start_with_handle(
            chain.handle.clone(),
            temp_cookie("desc-nursery"),
            std::time::Instant::now(),
            Vec::new,
            || false,
        )
        .unwrap();
        let auth = format!(
            "Basic {}",
            encode_base64(cookie_credentials(&server).as_bytes())
        );
        (chain, server, auth)
    }

    fn call(server: &super::super::Server, auth: &str, body: &str) -> crate::json::Value {
        let response = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(async {
                match server
                    .answer(crate::http::Request {
                        method: "POST",
                        target: "/",
                        authorization: Some(auth),
                        body: body.as_bytes(),
                    })
                    .await
                {
                    crate::http::Answer::Reply(response) => response,
                    crate::http::Answer::Wait(wait) => {
                        let _permit = wait.permit;
                        wait.reply.await
                    }
                }
            });
        ok_json(response)
    }

    fn build_coinbase_block(
        prev_hash: bitcoin_hashes::sha256d::Hash,
        height: u32,
        timestamp: u32,
        payout_script: Vec<u8>,
        extra_txs: Vec<crate::transaction::Transaction>,
    ) -> crate::block::Block {
        let mut script_sig = Vec::new();
        if height <= 16 {
            script_sig.push(crate::script::OP_1_OFFSET + u8::try_from(height).unwrap());
        } else {
            let bytes = height.to_le_bytes();
            let len = bytes.iter().rposition(|&b| b != 0).map_or(1, |i| i + 1);
            let needs_zero = bytes[len - 1] & 0x80 != 0;
            script_sig.push(u8::try_from(len + usize::from(needs_zero)).unwrap());
            script_sig.extend_from_slice(&bytes[..len]);
            if needs_zero {
                script_sig.push(0);
            }
        }
        script_sig.push(0);
        let coinbase = crate::transaction::Transaction::new(
            2,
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
                value: 5_000_000_000,
                script_pubkey: payout_script,
            }],
            0,
        )
        .unwrap();
        let mut txids = Vec::with_capacity(1 + extra_txs.len());
        txids.push(*coinbase.txid().as_byte_array());
        for tx in &extra_txs {
            txids.push(*tx.txid().as_byte_array());
        }
        let merkle_root = crate::merkle::root(txids).hash;
        let header = crate::pow::mined_for_regtest(crate::block::BlockHeader {
            version: crate::fixtures::HEADER_VERSION,
            prev: prev_hash,
            merkle_root,
            time: timestamp,
            ..Network::Regtest.genesis()
        });
        crate::block::Block {
            header,
            transactions: Some(crate::block::Transactions {
                first: coinbase,
                rest: extra_txs,
            }),
        }
    }

    #[test]
    fn getdescriptorinfo_deriveaddresses_and_createmultisig_match_bitcoind() {
        let (_chain, server, auth) = regtest_server_nursery();

        let info_resp = call(
            &server,
            &auth,
            &format!(
                r#"{{"jsonrpc":"2.0","id":1,"method":"getdescriptorinfo","params":["wpkh({SAMPLE_PK1})"]}}"#
            ),
        );
        let info = field(&info_resp, "result");
        let desc = field(info, "descriptor").as_str().unwrap();
        let checksum = field(info, "checksum").as_str().unwrap();
        assert_eq!(checksum.len(), 8);
        assert!(desc.ends_with(&format!("#{checksum}")));
        assert_eq!(field(info, "isrange").as_bool(), Some(false));
        assert_eq!(field(info, "issolvable").as_bool(), Some(true));
        assert_eq!(field(info, "hasprivatekeys").as_bool(), Some(false));

        let derived_resp = call(
            &server,
            &auth,
            &format!(
                r#"{{"jsonrpc":"2.0","id":2,"method":"deriveaddresses","params":["{desc}"]}}"#
            ),
        );
        let addrs = as_array(field(&derived_resp, "result"));
        assert_eq!(addrs.len(), 1);
        assert_eq!(
            addrs[0].as_str(),
            Some("bcrt1qw508d6qejxtdg4y5r3zarvary0c5xw7kygt080")
        );

        let missing_csum = call(
            &server,
            &auth,
            &format!(
                r#"{{"jsonrpc":"2.0","id":3,"method":"deriveaddresses","params":["wpkh({SAMPLE_PK1})"]}}"#
            ),
        );
        assert_eq!(
            field(field(&missing_csum, "error"), "code").as_i64(),
            Some(super::super::RPC_INVALID_ADDRESS_OR_KEY)
        );

        let ranged_info = call(
            &server,
            &auth,
            &format!(
                r#"{{"jsonrpc":"2.0","id":4,"method":"getdescriptorinfo","params":["wpkh({SAMPLE_XPUB}/0/*)"]}}"#
            ),
        );
        let ranged_desc = field(field(&ranged_info, "result"), "descriptor")
            .as_str()
            .unwrap();
        assert_eq!(
            field(field(&ranged_info, "result"), "isrange").as_bool(),
            Some(true)
        );
        let ranged_addrs = call(
            &server,
            &auth,
            &format!(
                r#"{{"jsonrpc":"2.0","id":5,"method":"deriveaddresses","params":["{ranged_desc}",[0,2]]}}"#
            ),
        );
        assert_eq!(as_array(field(&ranged_addrs, "result")).len(), 3);

        for addr_type in ["legacy", "p2sh-segwit", "bech32"] {
            let ms = call(
                &server,
                &auth,
                &format!(
                    r#"{{"jsonrpc":"2.0","id":6,"method":"createmultisig","params":[2,["{SAMPLE_PK1}","{SAMPLE_PK2}"],"{addr_type}"]}}"#
                ),
            );
            let res = field(&ms, "result");
            let address = field(res, "address").as_str().unwrap();
            let redeem = field(res, "redeemScript").as_str().unwrap();
            let ms_desc = field(res, "descriptor").as_str().unwrap();
            assert!(!redeem.is_empty());
            let derived = call(
                &server,
                &auth,
                &format!(
                    r#"{{"jsonrpc":"2.0","id":7,"method":"deriveaddresses","params":["{ms_desc}"]}}"#
                ),
            );
            assert_eq!(
                as_array(field(&derived, "result"))[0].as_str(),
                Some(address)
            );
        }

        let bad_uncompressed = call(
            &server,
            &auth,
            &format!(
                r#"{{"jsonrpc":"2.0","id":8,"method":"createmultisig","params":[1,["{SAMPLE_UNCOMPRESSED}"],"bech32"]}}"#
            ),
        );
        assert_eq!(
            field(field(&bad_uncompressed, "error"), "code").as_i64(),
            Some(super::super::RPC_INVALID_ADDRESS_OR_KEY)
        );

        let hybrid_key = format!("06{}", &SAMPLE_UNCOMPRESSED[2..]);
        let bad_hybrid = call(
            &server,
            &auth,
            &format!(
                r#"{{"jsonrpc":"2.0","id":9,"method":"createmultisig","params":[1,["{hybrid_key}"],"legacy"]}}"#
            ),
        );
        assert_eq!(
            field(field(&bad_hybrid, "error"), "code").as_i64(),
            Some(super::super::RPC_INVALID_ADDRESS_OR_KEY)
        );
    }

    #[test]
    fn scantxoutset_works_across_nursery_and_forest_backends() {
        let spk1 =
            crate::descriptor::build_wpkh_script(&super::super::hex_bytes(SAMPLE_PK1).unwrap());
        let spk2 =
            crate::descriptor::build_wpkh_script(&super::super::hex_bytes(SAMPLE_PK2).unwrap());

        let genesis = Network::Regtest.genesis();
        let b1 = build_coinbase_block(
            genesis.hash(),
            1,
            genesis.time + 1,
            spk1.clone(),
            Vec::new(),
        );
        let b2 = build_coinbase_block(
            b1.header.hash(),
            2,
            genesis.time + 2,
            spk2.clone(),
            Vec::new(),
        );

        for use_forest in [false, true] {
            let chain = if use_forest {
                let storage = crate::storage::test_support::SharedSimStorage::new(
                    crate::storage::test_support::SimDisk::new(),
                );
                let raw_chain = crate::chain::Chain::open_with_storage(
                    Network::Regtest,
                    Box::new(storage),
                    genesis.time as u64,
                )
                .unwrap();
                crate::chain_owner::test_support::TestChain::from_chain(raw_chain)
            } else {
                crate::chain_owner::test_support::TestChain::new(Network::Regtest)
            };
            chain.extend(&[b1.header, b2.header]);
            chain.connect_range(1, &[b1.clone(), b2.clone()]);
            if use_forest {
                chain.flush();
            }

            let server = super::super::Server::start_with_handle(
                chain.handle.clone(),
                temp_cookie(if use_forest {
                    "scan-forest"
                } else {
                    "scan-nursery"
                }),
                std::time::Instant::now(),
                Vec::new,
                || false,
            )
            .unwrap();
            let auth = format!(
                "Basic {}",
                encode_base64(cookie_credentials(&server).as_bytes())
            );

            let status_idle = call(
                &server,
                &auth,
                r#"{"jsonrpc":"2.0","id":1,"method":"scantxoutset","params":["status"]}"#,
            );
            assert!(field(&status_idle, "result").is_null());

            let abort_idle = call(
                &server,
                &auth,
                r#"{"jsonrpc":"2.0","id":2,"method":"scantxoutset","params":["abort"]}"#,
            );
            assert_eq!(field(&abort_idle, "result").as_bool(), Some(false));

            let scan = call(
                &server,
                &auth,
                &format!(
                    r#"{{"jsonrpc":"2.0","id":3,"method":"scantxoutset","params":["start",["wpkh({SAMPLE_PK1})"]]}}"#
                ),
            );
            let res = field(&scan, "result");
            assert_eq!(field(res, "success").as_bool(), Some(true));
            assert_eq!(field(res, "height").as_i64(), Some(2));
            assert_eq!(field(res, "txouts").as_i64(), Some(2));
            assert_eq!(
                field(res, "bestblock").as_str(),
                Some(
                    crate::chain::hash_display(b2.header.hash())
                        .to_string()
                        .as_str()
                )
            );
            let unspents = as_array(field(res, "unspents"));
            assert_eq!(unspents.len(), 1);
            assert_eq!(field(&unspents[0], "height").as_i64(), Some(1));
            assert_eq!(field(&unspents[0], "confirmations").as_i64(), Some(2));
            assert_eq!(field(&unspents[0], "coinbase").as_bool(), Some(true));
            assert_eq!(field(&unspents[0], "vout").as_i64(), Some(0));
            assert!(scan.to_json().contains(r#""total_amount":50.00000000"#));
        }
    }

    #[test]
    fn getdescriptoractivity_checks_the_hash_limit_before_looking_up_blocks() {
        let (_chain, server, auth) = regtest_server_nursery();
        let unknown = format!(r#""{}""#, "00".repeat(32));
        let request = |count| {
            let hashes = vec![unknown.as_str(); count].join(",");
            call(
                &server,
                &auth,
                &format!(
                    r#"{{"jsonrpc":"2.0","id":1,"method":"getdescriptoractivity","params":[[{hashes}],["raw(51)"],false]}}"#
                ),
            )
        };
        let at_limit = request(super::BLOCK_ACTIVITY_HASHES_MAX);
        assert_eq!(
            field(field(&at_limit, "error"), "code").as_i64(),
            Some(super::super::RPC_INVALID_ADDRESS_OR_KEY)
        );
        let over_limit = request(super::BLOCK_ACTIVITY_HASHES_MAX + 1);
        let error = field(&over_limit, "error");
        assert_eq!(
            field(error, "code").as_i64(),
            Some(super::super::RPC_INVALID_PARAMETER)
        );
        assert!(
            field(error, "message")
                .as_str()
                .unwrap()
                .contains("10001 exceeds maximum of 10000")
        );
    }

    #[test]
    fn getdescriptoractivity_includes_mempool_by_default_without_block_filters() {
        use super::super::mempool::tests::{Rpc, coin, hex, output, spend, txid};

        let rpc = Rpc::new();
        let payment = output(9_999_000);
        let script = crate::json::hex_lower(&payment.script_pubkey);
        let transaction = spend(&[coin(0)], vec![payment]);
        let id = txid(&transaction);
        assert_eq!(
            rpc.result(
                "sendrawtransaction",
                &format!(r#"["{}"]"#, hex(&transaction))
            ),
            format!(r#""{id}""#)
        );

        let result = rpc.result(
            "getdescriptoractivity",
            &format!(r#"{{"scanobjects":["raw({script})"]}}"#),
        );
        let result = crate::json::parse(result.as_bytes()).unwrap();
        let events = as_array(field(&result, "activity"));
        assert_eq!(events.len(), 2);
        assert_eq!(field(&events[0], "type").as_str(), Some("spend"));
        assert_eq!(field(&events[0], "spend_txid").as_str(), Some(id.as_str()));
        assert_eq!(field(&events[1], "type").as_str(), Some("receive"));
        assert_eq!(field(&events[1], "txid").as_str(), Some(id.as_str()));
        for event in events {
            assert!(!has_field(event, "blockhash"));
            assert!(!has_field(event, "height"));
        }
        assert_eq!(
            rpc.result(
                "getdescriptoractivity",
                &format!(r#"[[],["raw({script})"],false]"#)
            ),
            r#"{"activity":[]}"#
        );
    }

    #[test]
    fn descriptor_help_distinguishes_optional_and_required_filters() {
        let (_chain, server, auth) = regtest_server_nursery();
        let activity = call(
            &server,
            &auth,
            r#"{"jsonrpc":"2.0","id":1,"method":"help","params":["getdescriptoractivity"]}"#,
        );
        let help = field(&activity, "result").as_str().unwrap();
        assert!(help.contains("--blockfilterindex is optional"));
        assert!(help.contains(&super::BLOCK_ACTIVITY_HASHES_MAX.to_string()));
        let scan = call(
            &server,
            &auth,
            r#"{"jsonrpc":"2.0","id":2,"method":"help","params":["scanblocks"]}"#,
        );
        let help = field(&scan, "result").as_str().unwrap();
        assert!(help.contains("requires --blockfilterindex"));
        assert!(help.contains("OP_RETURN"));
        assert!(help.contains("default=indexed filter tip"));
    }

    #[test]
    fn scanblocks_and_getdescriptoractivity_respect_blockfilterindex_and_return_matches() {
        let spk1 =
            crate::descriptor::build_wpkh_script(&super::super::hex_bytes(SAMPLE_PK1).unwrap());
        let spk2 =
            crate::descriptor::build_wpkh_script(&super::super::hex_bytes(SAMPLE_PK2).unwrap());
        let op_return_spk = vec![crate::script::OP_RETURN, 0x04, 0xde, 0xad, 0xbe, 0xef];
        let spendable_spk = vec![crate::script::OP_1];
        let genesis = Network::Regtest.genesis();
        let b1 = build_coinbase_block(
            genesis.hash(),
            1,
            genesis.time + 1,
            spk1.clone(),
            Vec::new(),
        );
        let b2 = build_coinbase_block(
            b1.header.hash(),
            2,
            genesis.time + 2,
            spk2.clone(),
            Vec::new(),
        );
        let b3 = build_coinbase_block(
            b2.header.hash(),
            3,
            genesis.time + 3,
            spendable_spk.clone(),
            Vec::new(),
        );
        let mut chain_blocks = vec![b1.clone(), b2.clone(), b3.clone()];
        let mut prev_hash = b3.header.hash();
        for height in 4u32..=103u32 {
            let block = build_coinbase_block(
                prev_hash,
                height,
                genesis.time + height,
                spk2.clone(),
                Vec::new(),
            );
            prev_hash = block.header.hash();
            chain_blocks.push(block);
        }
        let b3_coinbase_txid = b3.transactions.as_ref().unwrap().first.txid();
        let spend_tx = crate::transaction::Transaction::new(
            2,
            vec![crate::transaction::TxIn {
                previous_output: crate::transaction::OutPoint {
                    txid: b3_coinbase_txid,
                    vout: 0,
                },
                script_sig: Vec::new(),
                sequence: u32::MAX,
                witness: crate::transaction::Witness::default(),
            }],
            vec![
                crate::transaction::TxOut {
                    value: 4_999_990_000,
                    script_pubkey: spk1.clone(),
                },
                crate::transaction::TxOut {
                    value: 0,
                    script_pubkey: op_return_spk.clone(),
                },
            ],
            0,
        )
        .unwrap();
        let b104 = build_coinbase_block(
            prev_hash,
            104,
            genesis.time + 104,
            spk2.clone(),
            vec![spend_tx.clone()],
        );
        chain_blocks.push(b104.clone());
        let b1_hash_str = crate::chain::hash_display(b1.header.hash()).to_string();
        let b2_hash_str = crate::chain::hash_display(b2.header.hash()).to_string();
        let b104_hash_str = crate::chain::hash_display(b104.header.hash()).to_string();

        let storage = crate::storage::test_support::SharedSimStorage::new(
            crate::storage::test_support::SimDisk::new(),
        );
        let raw_chain = crate::chain::Chain::open_with_storage(
            Network::Regtest,
            Box::new(storage),
            genesis.time as u64,
        )
        .unwrap();
        let chain = crate::chain_owner::test_support::TestChain::from_chain(raw_chain);
        let headers: Vec<_> = chain_blocks.iter().map(|block| block.header).collect();
        chain.extend(&headers);
        chain.connect_range(1, &chain_blocks);

        let server_off = start_server(&chain, temp_cookie("scanblocks-off")).unwrap();
        let auth_off = basic_auth(&server_off);
        let err_scan = call(
            &server_off,
            &auth_off,
            &format!(
                r#"{{"jsonrpc":"2.0","id":1,"method":"scanblocks","params":["start",["wpkh({SAMPLE_PK1})"]]}}"#
            ),
        );
        assert_eq!(
            field(field(&err_scan, "error"), "code").as_i64(),
            Some(super::super::RPC_MISC_ERROR)
        );
        let err_scan_msg = field(field(&err_scan, "error"), "message")
            .as_str()
            .unwrap();
        assert!(err_scan_msg.contains("Index is not enabled for filtertype basic"));
        assert!(err_scan_msg.contains("--blockfilterindex"));
        let err_filtertype = call(
            &server_off,
            &auth_off,
            &format!(
                r#"{{"jsonrpc":"2.0","id":10,"method":"scanblocks","params":["start",["wpkh({SAMPLE_PK1})"],0,2,"unknown"]}}"#
            ),
        );
        assert_eq!(
            field(field(&err_filtertype, "error"), "code").as_i64(),
            Some(super::super::RPC_INVALID_ADDRESS_OR_KEY)
        );
        let activity_request = format!(
            r#"{{"jsonrpc":"2.0","id":2,"method":"getdescriptoractivity","params":[["{b1_hash_str}","{b2_hash_str}"],["wpkh({SAMPLE_PK1})"],false]}}"#
        );
        let off_activity = call(&server_off, &auth_off, &activity_request);

        let indexes = crate::index::IndexConfig {
            blockfilterindex: true,
            txindex: false,
            electrumindex: false,
        };
        let server_on = start_server(&chain, temp_cookie("scanblocks-on"))
            .unwrap()
            .with_indexes(indexes);
        let auth_on = basic_auth(&server_on);
        let err_not_ready = call(
            &server_on,
            &auth_on,
            &format!(
                r#"{{"jsonrpc":"2.0","id":11,"method":"scanblocks","params":["start",["wpkh({SAMPLE_PK1})"]]}}"#
            ),
        );
        assert_eq!(
            field(field(&err_not_ready, "error"), "code").as_i64(),
            Some(super::super::RPC_MISC_ERROR)
        );

        let unsynced_activity = call(&server_on, &auth_on, &activity_request);
        assert_eq!(unsynced_activity, off_activity);

        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .unwrap();
        runtime.block_on(async {
            let mut runner = crate::index::IndexRunner::open_handle(chain.handle.clone(), indexes)
                .await
                .unwrap();
            runner.run_all_to_height(indexes, 104).await;
        });

        let status_idle = call(
            &server_on,
            &auth_on,
            r#"{"jsonrpc":"2.0","id":3,"method":"scanblocks","params":["status"]}"#,
        );
        assert!(field(&status_idle, "result").is_null());

        let abort_idle = call(
            &server_on,
            &auth_on,
            r#"{"jsonrpc":"2.0","id":4,"method":"scanblocks","params":["abort"]}"#,
        );
        assert_eq!(field(&abort_idle, "result").as_bool(), Some(false));

        let scan_resp = call(
            &server_on,
            &auth_on,
            &format!(
                r#"{{"jsonrpc":"2.0","id":5,"method":"scanblocks","params":["start",["wpkh({SAMPLE_PK1})"],0,2,"basic",{{"filter_false_positives":true}}]}}"#
            ),
        );
        let scan_res = field(&scan_resp, "result");
        assert_eq!(field(scan_res, "from_height").as_i64(), Some(0));
        assert_eq!(field(scan_res, "to_height").as_i64(), Some(2));
        assert_eq!(field(scan_res, "completed").as_bool(), Some(true));
        let relevant = as_array(field(scan_res, "relevant_blocks"));
        assert_eq!(relevant.len(), 1);
        assert_eq!(relevant[0].as_str(), Some(b1_hash_str.as_str()));

        let act_resp = call(&server_on, &auth_on, &activity_request);
        assert_eq!(act_resp, off_activity);
        let events = as_array(field(field(&act_resp, "result"), "activity"));
        assert_eq!(events.len(), 1);
        assert_eq!(field(&events[0], "type").as_str(), Some("receive"));
        assert_eq!(field(&events[0], "height").as_i64(), Some(1));
        assert_eq!(
            field(&events[0], "blockhash").as_str(),
            Some(b1_hash_str.as_str())
        );
        assert_eq!(field(&events[0], "vout").as_i64(), Some(0));
        assert!(has_field(&events[0], "output_spk"));

        let spend_resp = call(
            &server_on,
            &auth_on,
            &format!(
                r#"{{"jsonrpc":"2.0","id":7,"method":"getdescriptoractivity","params":[["{b104_hash_str}"],["raw(51)","raw(6a04deadbeef)"],false]}}"#
            ),
        );
        let spend_events = as_array(field(field(&spend_resp, "result"), "activity"));
        assert_eq!(spend_events.len(), 2);
        assert_eq!(field(&spend_events[0], "type").as_str(), Some("spend"));
        assert_eq!(field(&spend_events[0], "spend_vin").as_i64(), Some(0));
        assert!(!has_field(&spend_events[0], "spend_vout"));
        assert_eq!(
            field(&spend_events[0], "spend_txid").as_str(),
            Some(
                crate::chain::hash_display(spend_tx.txid())
                    .to_string()
                    .as_str()
            )
        );
        assert_eq!(field(&spend_events[1], "type").as_str(), Some("receive"));
        assert_eq!(field(&spend_events[1], "vout").as_i64(), Some(1));

        let op_return_only = call(
            &server_on,
            &auth_on,
            &format!(
                r#"{{"jsonrpc":"2.0","id":14,"method":"getdescriptoractivity","params":[["{b104_hash_str}"],["raw(6a04deadbeef)"],false]}}"#
            ),
        );
        let op_return_events = as_array(field(field(&op_return_only, "result"), "activity"));
        assert_eq!(op_return_events.len(), 1);
        assert_eq!(
            field(&op_return_events[0], "type").as_str(),
            Some("receive")
        );
        assert_eq!(field(&op_return_events[0], "vout").as_i64(), Some(1));

        let err_scan_op_return = call(
            &server_on,
            &auth_on,
            r#"{"jsonrpc":"2.0","id":15,"method":"scanblocks","params":["start",["raw(6a04deadbeef)"],0,104]}"#,
        );
        assert_eq!(
            field(field(&err_scan_op_return, "error"), "code").as_i64(),
            Some(super::super::RPC_INVALID_PARAMETER)
        );
        let err_scan_op_return_msg = field(field(&err_scan_op_return, "error"), "message")
            .as_str()
            .unwrap();
        assert!(err_scan_op_return_msg.contains("OP_RETURN"));
        assert!(err_scan_op_return_msg.contains("getdescriptoractivity"));

        let mixed = call(
            &server_on,
            &auth_on,
            r#"{"jsonrpc":"2.0","id":20,"method":"scanblocks","params":["start",["raw(51)","raw(6a)"],104,104]}"#,
        );
        assert_eq!(field(&mixed, "error"), field(&err_scan_op_return, "error"));

        let err_scan_empty_raw = call(
            &server_on,
            &auth_on,
            r#"{"jsonrpc":"2.0","id":16,"method":"scanblocks","params":["start",["raw()"],0,104]}"#,
        );
        assert_eq!(
            field(field(&err_scan_empty_raw, "error"), "code").as_i64(),
            Some(super::super::RPC_INVALID_ADDRESS_OR_KEY)
        );

        let err_height_order = call(
            &server_on,
            &auth_on,
            &format!(
                r#"{{"jsonrpc":"2.0","id":17,"method":"scanblocks","params":["start",["wpkh({SAMPLE_PK1})"],5,2]}}"#
            ),
        );
        assert_eq!(
            field(field(&err_height_order, "error"), "code").as_i64(),
            Some(super::super::RPC_INVALID_PARAMETER)
        );
        let err_height_order_msg = field(field(&err_height_order, "error"), "message")
            .as_str()
            .unwrap();
        assert!(err_height_order_msg.contains("start_height (5) > stop_height (2)"));
        assert!(err_height_order_msg.contains("indexed filter height is 104"));

        let err_height_tip = call(
            &server_on,
            &auth_on,
            &format!(
                r#"{{"jsonrpc":"2.0","id":18,"method":"scanblocks","params":["start",["wpkh({SAMPLE_PK1})"],0,105]}}"#
            ),
        );
        assert_eq!(
            field(field(&err_height_tip, "error"), "code").as_i64(),
            Some(super::super::RPC_INVALID_PARAMETER)
        );
        let err_height_tip_msg = field(field(&err_height_tip, "error"), "message")
            .as_str()
            .unwrap();
        assert!(
            err_height_tip_msg.contains("stop_height (105) exceeds indexed filter height (104)")
        );
        assert!(err_height_tip_msg.contains("start_height (0)"));

        let scan_single_tip = call(
            &server_on,
            &auth_on,
            &format!(
                r#"{{"jsonrpc":"2.0","id":19,"method":"scanblocks","params":["start",["wpkh({SAMPLE_PK1})"],104,104]}}"#
            ),
        );
        let scan_single_res = field(&scan_single_tip, "result");
        assert_eq!(field(scan_single_res, "from_height").as_i64(), Some(104));
        assert_eq!(field(scan_single_res, "to_height").as_i64(), Some(104));
        assert_eq!(field(scan_single_res, "completed").as_bool(), Some(true));
    }

    #[test]
    fn getdescriptoractivity_pruned_block_respects_blockfilterindex() {
        let spk1 =
            crate::descriptor::build_wpkh_script(&super::super::hex_bytes(SAMPLE_PK1).unwrap());
        let genesis = Network::Regtest.genesis();
        let total_blocks = crate::storage::PRUNE_KEEP_BLOCKS + 10;
        let mut chain_blocks = Vec::with_capacity(total_blocks);
        let b1 = build_coinbase_block(
            genesis.hash(),
            1,
            genesis.time + 1,
            spk1.clone(),
            Vec::new(),
        );
        let mut prev_header = b1.header;
        chain_blocks.push(b1);
        for height in 2..=total_blocks {
            let block = crate::submission::support::block_on(prev_header, height, 0, 0, Vec::new());
            prev_header = block.header;
            chain_blocks.push(block);
        }
        let b1_hash_str = crate::chain::hash_display(chain_blocks[0].header.hash()).to_string();

        let storage = crate::storage::test_support::SharedSimStorage::new(
            crate::storage::test_support::SimDisk::new(),
        );
        let mut raw_chain = crate::chain::Chain::open_with_storage(
            Network::Regtest,
            Box::new(storage),
            genesis.time as u64,
        )
        .unwrap();
        raw_chain.set_segment_sectors_max_for_test(1);
        raw_chain.set_prune_mode_for_test(crate::storage::PruneMode::Manual);
        let chain = crate::chain_owner::test_support::TestChain::from_chain(raw_chain);
        let headers: Vec<_> = chain_blocks.iter().map(|block| block.header).collect();
        chain.extend(&headers);
        chain.connect_range(1, &chain_blocks);
        chain.flush();

        let indexes = crate::index::IndexConfig {
            blockfilterindex: true,
            txindex: false,
            electrumindex: false,
        };
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .unwrap();
        runtime.block_on(async {
            let mut runner = crate::index::IndexRunner::open_handle(chain.handle.clone(), indexes)
                .await
                .unwrap();
            runner.run_all_to_height(indexes, total_blocks).await;
        });

        let server_off = start_server(&chain, temp_cookie("descriptor-pruned-off")).unwrap();
        let auth_off = basic_auth(&server_off);
        let server_on = start_server(&chain, temp_cookie("descriptor-pruned-on"))
            .unwrap()
            .with_indexes(indexes);
        let auth_on = basic_auth(&server_on);

        let prune_reply = call(
            &server_off,
            &auth_off,
            r#"{"jsonrpc":"2.0","id":1,"method":"pruneblockchain","params":[10]}"#,
        );
        let pruned_height = field(&prune_reply, "result").as_i64().unwrap();
        assert!(pruned_height >= 1);

        let request = |descriptor: &str| {
            format!(
                r#"{{"jsonrpc":"2.0","id":2,"method":"getdescriptoractivity","params":[["{b1_hash_str}"],["{descriptor}"],false]}}"#
            )
        };
        let nonmatch = request(&format!("wpkh({SAMPLE_PK2})"));
        let pruned_skip_on = call(&server_on, &auth_on, &nonmatch);
        assert!(as_array(field(field(&pruned_skip_on, "result"), "activity")).is_empty());

        let pruned_err_off = call(&server_off, &auth_off, &nonmatch);
        let matching = request(&format!("wpkh({SAMPLE_PK1})"));
        assert_eq!(call(&server_on, &auth_on, &matching), pruned_err_off);
        assert_eq!(
            call(&server_on, &auth_on, &request("raw(6a)")),
            pruned_err_off
        );
        assert_eq!(
            field(field(&pruned_err_off, "error"), "code").as_i64(),
            Some(super::super::RPC_MISC_ERROR)
        );
        assert_eq!(
            field(field(&pruned_err_off, "error"), "message").as_str(),
            Some("Block not available (pruned data)")
        );
    }

    #[test]
    fn descriptor_rpc_redacts_keys_and_reports_checksum_mismatches() {
        let (_chain, server, auth) = regtest_server_nursery();

        let mistyped_wif = "L1aW4aubDFB7yfras2S1mN3bqg9nwySY8nkoLmJebSLD5BWv3ENX";
        let bad_wif = call(
            &server,
            &auth,
            &format!(
                r#"{{"jsonrpc":"2.0","id":1,"method":"getdescriptorinfo","params":["wpkh({mistyped_wif})"]}}"#
            ),
        );
        let bad_wif_err = field(&bad_wif, "error");
        assert_eq!(
            field(bad_wif_err, "code").as_i64(),
            Some(super::super::RPC_INVALID_ADDRESS_OR_KEY)
        );
        let bad_wif_msg = field(bad_wif_err, "message").as_str().unwrap();
        assert!(!bad_wif_msg.contains(mistyped_wif));

        let body = format!("wpkh({SAMPLE_PK1})");
        let expected_checksum = crate::descriptor::descriptor_checksum(&body).unwrap();
        let bad_csum = call(
            &server,
            &auth,
            &format!(
                r#"{{"jsonrpc":"2.0","id":2,"method":"getdescriptorinfo","params":["{body}#aaaaaaaa"]}}"#
            ),
        );
        let bad_csum_err = field(&bad_csum, "error");
        assert_eq!(
            field(bad_csum_err, "code").as_i64(),
            Some(super::super::RPC_INVALID_ADDRESS_OR_KEY)
        );
        let bad_csum_msg = field(bad_csum_err, "message").as_str().unwrap();
        assert!(bad_csum_msg.contains("aaaaaaaa"));
        assert!(bad_csum_msg.contains(&expected_checksum));
    }

    #[test]
    fn descriptor_rpc_distinguishes_range_and_script_limits() {
        let (_chain, server, auth) = regtest_server_nursery();
        let ranged_combo = crate::descriptor::with_checksum(format!("combo({SAMPLE_XPUB}/0/*)"));
        let budget_resp = call(
            &server,
            &auth,
            &format!(
                r#"{{"jsonrpc":"2.0","id":3,"method":"deriveaddresses","params":["{ranged_combo}",[0,99999]]}}"#
            ),
        );
        let budget_err = field(&budget_resp, "error");
        assert_eq!(
            field(budget_err, "code").as_i64(),
            Some(super::super::RPC_INVALID_PARAMETER)
        );
        let budget_msg = field(budget_err, "message").as_str().unwrap();
        assert!(budget_msg.contains("400000"));
        assert!(budget_msg.contains(&crate::descriptor::DESCRIPTOR_SCRIPTS_TOTAL_MAX.to_string()));

        let range_resp = call(
            &server,
            &auth,
            &format!(
                r#"{{"jsonrpc":"2.0","id":4,"method":"deriveaddresses","params":["{ranged_combo}",[0,100000]]}}"#
            ),
        );
        let range_err = field(&range_resp, "error");
        assert_eq!(
            field(range_err, "code").as_i64(),
            Some(super::super::RPC_INVALID_PARAMETER)
        );
        let range_msg = field(range_err, "message").as_str().unwrap();
        assert!(range_msg.contains("100001"));
        assert!(range_msg.contains(&crate::descriptor::DESCRIPTOR_RANGE_MAX.to_string()));

        let scan_obj_err =
            super::descriptor_rpc_error(crate::descriptor::DescriptorError::TooManyScanObjects {
                count: 250_001,
                max: crate::descriptor::DESCRIPTOR_SCRIPTS_TOTAL_MAX,
            });
        assert_eq!(scan_obj_err.code, super::super::RPC_INVALID_PARAMETER);
    }

    #[test]
    fn createmultisig_reports_key_count_and_address_type_errors() {
        let (_chain, server, auth) = regtest_server_nursery();
        let empty_ms = call(
            &server,
            &auth,
            r#"{"jsonrpc":"2.0","id":5,"method":"createmultisig","params":[1,[]]}"#,
        );
        let empty_ms_err = field(&empty_ms, "error");
        assert_eq!(
            field(empty_ms_err, "code").as_i64(),
            Some(super::super::RPC_INVALID_PARAMETER)
        );
        let empty_ms_msg = field(empty_ms_err, "message").as_str().unwrap();
        assert!(empty_ms_msg.contains("At least one"));
        assert!(!empty_ms_msg.contains("> 20"));

        let max_keys =
            vec![format!(r#""{SAMPLE_PK1}""#); crate::descriptor::MULTISIG_KEYS_MAX].join(",");
        let at_limit = call(
            &server,
            &auth,
            &format!(
                r#"{{"jsonrpc":"2.0","id":6,"method":"createmultisig","params":[1,[{max_keys}],"bech32"]}}"#
            ),
        );
        assert!(has_field(&at_limit, "result"));
        let twenty_one_keys = format!(r#"{max_keys},"{SAMPLE_PK1}""#);
        let too_many_ms = call(
            &server,
            &auth,
            &format!(
                r#"{{"jsonrpc":"2.0","id":6,"method":"createmultisig","params":[1,[{twenty_one_keys}]]}}"#
            ),
        );
        let too_many_ms_err = field(&too_many_ms, "error");
        assert_eq!(
            field(too_many_ms_err, "code").as_i64(),
            Some(super::super::RPC_INVALID_PARAMETER)
        );
        assert!(
            field(too_many_ms_err, "message")
                .as_str()
                .unwrap()
                .contains("> 20")
        );

        let bad_type = call(
            &server,
            &auth,
            &format!(
                r#"{{"jsonrpc":"2.0","id":7,"method":"createmultisig","params":[1,["{SAMPLE_PK1}"],"taproot"]}}"#
            ),
        );
        let bad_type_err = field(&bad_type, "error");
        assert_eq!(
            field(bad_type_err, "code").as_i64(),
            Some(super::super::RPC_INVALID_ADDRESS_OR_KEY)
        );
        let bad_type_msg = field(bad_type_err, "message").as_str().unwrap();
        assert!(bad_type_msg.contains("legacy"));
        assert!(bad_type_msg.contains("p2sh-segwit"));
        assert!(bad_type_msg.contains("bech32"));
    }

    #[test]
    fn scan_help_matches_range_and_argument_defaults() {
        let (_chain, server, auth) = regtest_server_nursery();
        let default_range = crate::descriptor::DerivationRange::default_scan();
        let default_text = format!("{} to {}", default_range.start(), default_range.end());
        for (method, default) in [
            ("scantxoutset", "null"),
            ("scanblocks", "null"),
            ("getdescriptoractivity", "[]"),
        ] {
            let help_resp = call(
                &server,
                &auth,
                &format!(r#"{{"jsonrpc":"2.0","id":8,"method":"help","params":["{method}"]}}"#),
            );
            let help_text = field(&help_resp, "result").as_str().unwrap();
            assert!(
                help_text.contains(&default_text),
                "{method} help missing default scan range: {help_text}"
            );
            assert!(help_text.contains(&format!(
                "scanobjects (json array, optional, default={default})"
            )));
            assert!(
                help_text.contains("end or [begin, end]"),
                "{method} help missing end format: {help_text}"
            );
        }
    }
}
