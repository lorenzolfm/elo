use std::fmt::Write;
use std::io::{Read, Write as IoWrite};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};

use crate::json::hex_lower;
use crate::serialize::Decode;

mod auth;
pub(crate) mod block_details;
mod block_stats;
mod descriptor;
pub(crate) mod mempool;
mod mining;
mod peer_control;
mod psbt;
mod signmessage;
mod utxo;

pub use auth::{
    AuthConfig, RPC_ALLOWIP_FORMAT, RPC_ALLOWIP_MAX, RPC_AUTH_FORMAT, RPC_AUTH_MAX,
    RPC_WHITELIST_FORMAT, RPC_WHITELIST_MAX, RpcAllowIp, RpcAllowList, RpcAllowScope, RpcAuth,
    RpcWhitelist, RpcWhitelistEntry, RpcWhitelistParseError,
};

pub(crate) const COOKIE_USER: &str = "__cookie__";

const COOKIE_SECRET_BYTES: usize = 32;

const RANDOM_SOURCE: &str = "/dev/urandom";

const WWW_AUTHENTICATE: &str = "Basic realm=\"jsonrpc\"";

const CONTENT_TYPE_JSON: &str = "application/json";

const BODY_LENGTH_MAX: usize = 1024 * 1024;

const BLOCK_BODY_LENGTH_MAX: usize = 2 * crate::transaction::BLOCK_WEIGHT_MAX + BODY_LENGTH_MAX;

const _: () = assert!(BODY_LENGTH_MAX < BLOCK_BODY_LENGTH_MAX);
const _: () = assert!(BLOCK_BODY_LENGTH_MAX < crate::http::REFUSAL_LENGTH_MAX);
const _: () = assert!(BODY_LENGTH_MAX >= 2 * crate::policy::STANDARD_TX_WEIGHT_MAX + 64 * 1024);

const EXCHANGE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);

const GENERATE_BLOCKS_MAX: usize = 1_000;

const _: () = assert!(GENERATE_BLOCKS_MAX <= crate::submission::BRANCH_BLOCKS_MAX);

const GENERATE_TRIES_DEFAULT: u64 = 1_000_000;

const GENERATE_TRIES_MAX: u64 = 10_000_000;

const _: () = assert!(GENERATE_TRIES_DEFAULT <= GENERATE_TRIES_MAX);

const GENERATE_TRANSACTIONS_MAX: usize = crate::block::BLOCK_TRANSACTIONS_COUNT_MAX - 1;

const EXCHANGES_MAX: usize = 32;

const LISTEN_BACKLOG: u32 = 32;

const _: () = assert!(LISTEN_BACKLOG as usize == EXCHANGES_MAX);

const BATCH_REQUESTS_MAX: usize = 4_096;

const BLOCK_READ_CONCURRENCY_MAX: usize = 4;

const BATCH_POLL_ITEMS_MAX: usize = 32;

const _: () = assert!(BLOCK_READ_CONCURRENCY_MAX > 0);
const _: () = assert!(BLOCK_READ_CONCURRENCY_MAX < EXCHANGES_MAX);
const _: () = assert!(BATCH_POLL_ITEMS_MAX >= BLOCK_READ_CONCURRENCY_MAX);
const _: () = assert!(BATCH_POLL_ITEMS_MAX <= BATCH_REQUESTS_MAX);

const ACTIVE_COMMANDS_MAX: usize =
    EXCHANGES_MAX * BLOCK_READ_CONCURRENCY_MAX + crate::http::WAITS_MAX;

const _: () = assert!(ACTIVE_COMMANDS_MAX > 0);
const _: () = assert!(ACTIVE_COMMANDS_MAX >= EXCHANGES_MAX + crate::http::WAITS_MAX);
const _: () = assert!(matches!(
    EXCHANGES_MAX.checked_mul(BLOCK_READ_CONCURRENCY_MAX),
    Some(count) if count.checked_add(crate::http::WAITS_MAX).is_some()
));

const LOGGING_CATEGORIES_ARG_MAX: usize = crate::logging::DEBUG_CATEGORIES_MAX * 2;

const _: () = assert!(LOGGING_CATEGORIES_ARG_MAX >= crate::logging::DebugCategory::ALL.len());

const PROC_STATUS_PATH: &str = "/proc/self/status";

const PROC_STATUS_BYTES_MAX: usize = 64 * 1024;

const KIB_BYTES: u64 = 1_024;

const MEMORY_CHUNK_BYTES: u64 = 4_096;

const _: () = assert!(PROC_STATUS_BYTES_MAX > 0);
const _: () = assert!(MEMORY_CHUNK_BYTES > 0);
const _: () = assert!(MEMORY_CHUNK_BYTES.is_multiple_of(KIB_BYTES));

const BATCH_RESPONSE_BYTES_MAX: usize = 16 * 1024 * 1024;

const BATCH_JOIN_OFFLOAD_BYTES: usize = 4 * 1024;

const BATCH_RESPONSE_END: &str = "]\n";

const EMPTY_BATCH_RESPONSE: &str = "[]\n";

const _: () = assert!(BATCH_JOIN_OFFLOAD_BYTES <= BATCH_RESPONSE_BYTES_MAX);
const _: () = assert!(EMPTY_BATCH_RESPONSE.len() <= BATCH_RESPONSE_BYTES_MAX);
const _: () = assert!(BATCH_RESPONSE_END.len() < BATCH_RESPONSE_BYTES_MAX);

const PEERS_COUNT_MAX: usize = crate::p2p_bounds::PEERS_COUNT_MAX;

const RPC_INVALID_REQUEST: i64 = -32600;
const RPC_METHOD_NOT_FOUND: i64 = -32601;
const RPC_INTERNAL_ERROR: i64 = -32603;
const RPC_PARSE_ERROR: i64 = -32700;
const RPC_MISC_ERROR: i64 = -1;
const RPC_TYPE_ERROR: i64 = -3;
const RPC_INVALID_ADDRESS_OR_KEY: i64 = -5;
const RPC_INVALID_PARAMETER: i64 = -8;
const RPC_CLIENT_IN_INITIAL_DOWNLOAD: i64 = -10;
const RPC_DESERIALIZATION_ERROR: i64 = -22;
const RPC_VERIFY_ERROR: i64 = -25;

const STOP_RESULT: &str = "elo stopping";

const CORE_COMPATIBILITY_VERSION: u64 = 230_000;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum HelpCategory {
    Blockchain,
    Control,
    Generating,
    Mining,
    Network,
    Rawtransactions,
    Util,
    Zmq,
}

impl HelpCategory {
    const fn title(self) -> &'static str {
        match self {
            HelpCategory::Blockchain => "Blockchain",
            HelpCategory::Control => "Control",
            HelpCategory::Generating => "Generating",
            HelpCategory::Mining => "Mining",
            HelpCategory::Network => "Network",
            HelpCategory::Rawtransactions => "Rawtransactions",
            HelpCategory::Util => "Util",
            HelpCategory::Zmq => "Zmq",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Requirement {
    Required,
    Optional { default: &'static str },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct HelpArg {
    name: &'static str,
    aliases: &'static [&'static str],
    arg_type: &'static str,
    requirement: Requirement,
    description: &'static str,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct HelpEntry {
    category: HelpCategory,
    name: &'static str,
    synopsis: &'static str,
    description: &'static str,
    args: &'static [HelpArg],
    result: &'static str,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RpcMethod {
    DumpSwiftSyncHints,
    DumpTxOutSet,
    GetBestBlockHash,
    GetBlock,
    GetBlockchainInfo,
    GetBlockCount,
    GetBlockFilter,
    GetBlockFromPeer,
    GetBlockHash,
    GetBlockHeader,
    GetBlockStats,
    GetChainStates,
    GetChainTips,
    GetChainTxStats,
    GetDeploymentInfo,
    GetDescriptorActivity,
    GetDifficulty,
    GetIndexInfo,
    GetMempoolAncestors,
    GetMempoolCluster,
    GetMempoolDescendants,
    GetMempoolEntry,
    GetMempoolFeerateDiagram,
    GetMempoolInfo,
    GetOrphanTxs,
    GetRawMempool,
    GetTxOut,
    GetTxOutProof,
    GetTxOutSetInfo,
    GetTxSpendingPrevout,
    GetUtreexoRoots,
    ImportMempool,
    InvalidateBlock,
    LoadTxOutSet,
    PreciousBlock,
    PruneBlockchain,
    ReconsiderBlock,
    SaveMempool,
    ScanBlocks,
    ScanTxOutSet,
    VerifyChain,
    VerifyTxOutProof,
    GetMemoryInfo,
    GetRpcInfo,
    Help,
    Logging,
    Stop,
    Uptime,
    GenerateBlock,
    GenerateToAddress,
    GenerateToDescriptor,
    GetBlockTemplate,
    GetMiningInfo,
    GetNetworkHashPs,
    GetPrioritisedTransactions,
    PrioritiseTransaction,
    SubmitBlock,
    SubmitHeader,
    AddNode,
    ClearBanned,
    DisconnectNode,
    GetAddedNodeInfo,
    GetAddrManInfo,
    GetConnectionCount,
    GetNetTotals,
    GetNetworkInfo,
    GetNodeAddresses,
    GetPeerInfo,
    ListBanned,
    Ping,
    SetBan,
    SetNetworkActive,
    AnalyzePsbt,
    CombinePsbt,
    CombineRawTransaction,
    ConvertToPsbt,
    CreatePsbt,
    CreateRawTransaction,
    DecodePsbt,
    DecodeRawTransaction,
    DecodeScript,
    DescriptorProcessPsbt,
    FinalizePsbt,
    GetRawTransaction,
    JoinPsbts,
    SendRawTransaction,
    SignRawTransactionWithKey,
    SubmitPackage,
    TestMempoolAccept,
    UtxoUpdatePsbt,
    CreateMultiSig,
    DeriveAddresses,
    EstimateSmartFee,
    GetDescriptorInfo,
    SignMessageWithPrivkey,
    ValidateAddress,
    VerifyMessage,
    GetZmqNotifications,
    Wait(WaitMethod),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum WaitMethod {
    NewBlock,
    Block,
    BlockHeight,
}

const BLOCK_HASH_ARG: HelpArg = HelpArg {
    name: "blockhash",
    aliases: &[],
    arg_type: "string",
    requirement: Requirement::Required,
    description: "The block hash as 64 hexadecimal digits",
};

const BLOCK_HASH_ONLY_ARGS: [HelpArg; 1] = [BLOCK_HASH_ARG];

const GET_BLOCK_FROM_PEER_ARGS: [HelpArg; 2] = [
    BLOCK_HASH_ARG,
    HelpArg {
        name: "peer_id",
        aliases: &[],
        arg_type: "numeric",
        requirement: Requirement::Required,
        description: "The peer to fetch it from (see getpeerinfo for peer IDs)",
    },
];

const VERIFY_CHAIN_ARGS: [HelpArg; 2] = [
    HelpArg {
        name: "checklevel",
        aliases: &[],
        arg_type: "numeric",
        requirement: Requirement::Optional { default: "3" },
        description: "How thorough the block verification is (0-4)",
    },
    HelpArg {
        name: "nblocks",
        aliases: &[],
        arg_type: "numeric",
        requirement: Requirement::Optional { default: "6" },
        description: "The number of blocks to check (0 for all)",
    },
];

const WAIT_TIMEOUT_ARG: HelpArg = HelpArg {
    name: "timeout",
    aliases: &[],
    arg_type: "numeric",
    requirement: Requirement::Optional { default: "0" },
    description: "How many milliseconds to wait. 0 waits with no time limit.",
};

const WAIT_FOR_NEW_BLOCK_ARGS: [HelpArg; 2] = [
    WAIT_TIMEOUT_ARG,
    HelpArg {
        name: "current_tip",
        aliases: &[],
        arg_type: "string",
        requirement: Requirement::Optional {
            default: "the current best block",
        },
        description: "Wait until the best block hash differs from this one",
    },
];

const WAIT_FOR_BLOCK_ARGS: [HelpArg; 2] = [BLOCK_HASH_ARG, WAIT_TIMEOUT_ARG];

const WAIT_FOR_BLOCK_HEIGHT_ARGS: [HelpArg; 2] = [
    HelpArg {
        name: "height",
        aliases: &[],
        arg_type: "numeric",
        requirement: Requirement::Required,
        description: "Wait until the best chain has at least this height",
    },
    WAIT_TIMEOUT_ARG,
];

const WAIT_RESULT: &str = "\
{
  \"hash\": \"hex\",    (string) The hash of the best block
  \"height\": n       (numeric) The height of the best block
}";

const GET_BLOCK_ARGS: [HelpArg; 2] = [
    BLOCK_HASH_ARG,
    HelpArg {
        name: "verbosity",
        aliases: &["verbose"],
        arg_type: "numeric or boolean",
        requirement: Requirement::Optional { default: "1" },
        description: "0 or false for hex-encoded data, 1 or true for a JSON object with the transaction ids, 2 for a JSON object with each transaction and its fee, 3 to add the output that each input spends",
    },
];

const GET_BLOCK_FILTER_ARGS: [HelpArg; 2] = [
    BLOCK_HASH_ARG,
    HelpArg {
        name: "filtertype",
        aliases: &[],
        arg_type: "string",
        requirement: Requirement::Optional {
            default: "\"basic\"",
        },
        description: "The type name of the filter",
    },
];

const GET_BLOCK_HASH_ARGS: [HelpArg; 1] = [HelpArg {
    name: "height",
    aliases: &[],
    arg_type: "numeric",
    requirement: Requirement::Required,
    description: "The integer height from 0 through the current block count",
}];

const PRUNE_BLOCKCHAIN_ARGS: [HelpArg; 1] = [HelpArg {
    name: "height",
    aliases: &[],
    arg_type: "numeric",
    requirement: Requirement::Required,
    description: "The block height to prune up to, or a UNIX epoch timestamp to prune blocks at least 2 hours older",
}];

const GET_BLOCK_HEADER_ARGS: [HelpArg; 2] = [
    BLOCK_HASH_ARG,
    HelpArg {
        name: "verbose",
        aliases: &[],
        arg_type: "boolean",
        requirement: Requirement::Optional { default: "true" },
        description: "true for a JSON object, false for the hex-encoded data",
    },
];

const GET_INDEX_INFO_ARGS: [HelpArg; 1] = [HelpArg {
    name: "index_name",
    aliases: &[],
    arg_type: "string",
    requirement: Requirement::Optional { default: "\"\"" },
    description: "Return txindex, basic block filter index, electrumindex, or all enabled indexes for an empty name",
}];

const GET_UTREEXO_ROOTS_ARGS: [HelpArg; 1] = [HelpArg {
    name: "height",
    aliases: &[],
    arg_type: "numeric",
    requirement: Requirement::Optional {
        default: "current forest tip height",
    },
    description: "Optional block height to query from the Utreexo forest undo history.",
}];

const GET_RAW_TRANSACTION_ARGS: [HelpArg; 3] = [
    HelpArg {
        name: "txid",
        aliases: &[],
        arg_type: "string",
        requirement: Requirement::Required,
        description: "The transaction id as 64 hexadecimal digits, excluding the genesis coinbase",
    },
    HelpArg {
        name: "verbosity",
        aliases: &["verbose"],
        arg_type: "boolean or numeric",
        requirement: Requirement::Optional { default: "false" },
        description: "false or 0 for hex-encoded data, true or 1 for a JSON object, 2 for a JSON object with the fee and the output that each input spends",
    },
    HelpArg {
        name: "blockhash",
        aliases: &[],
        arg_type: "string",
        requirement: Requirement::Optional { default: "null" },
        description: "The block in which to look for the transaction",
    },
];

const GENERATE_BLOCK_ARGS: [HelpArg; 3] = [
    HelpArg {
        name: "output",
        aliases: &[],
        arg_type: "string",
        requirement: Requirement::Required,
        description: "The regtest address or output descriptor that receives the coinbase",
    },
    HelpArg {
        name: "transactions",
        aliases: &[],
        arg_type: "json array",
        requirement: Requirement::Required,
        description: "The raw transactions in hex, or the ids of mempool transactions, in block order",
    },
    HelpArg {
        name: "submit",
        aliases: &[],
        arg_type: "boolean",
        requirement: Requirement::Optional { default: "true" },
        description: "true to connect the block, false to return it as hex",
    },
];

const GENERATE_TO_ADDRESS_ARGS: [HelpArg; 3] = [
    HelpArg {
        name: "nblocks",
        aliases: &[],
        arg_type: "numeric",
        requirement: Requirement::Required,
        description: "How many blocks to generate, from 0 through 1000",
    },
    HelpArg {
        name: "address",
        aliases: &[],
        arg_type: "string",
        requirement: Requirement::Required,
        description: "The regtest address that receives each coinbase",
    },
    HelpArg {
        name: "maxtries",
        aliases: &[],
        arg_type: "numeric",
        requirement: Requirement::Optional { default: "1000000" },
        description: "How many nonces can fail in total before generation stops, up to 10000000",
    },
];

const GENERATE_TO_DESCRIPTOR_ARGS: [HelpArg; 3] = [
    HelpArg {
        name: "num_blocks",
        aliases: &[],
        arg_type: "numeric",
        requirement: Requirement::Required,
        description: "How many blocks to generate, from 0 through 1000",
    },
    HelpArg {
        name: "descriptor",
        aliases: &[],
        arg_type: "string",
        requirement: Requirement::Required,
        description: "The output descriptor that receives each coinbase",
    },
    HelpArg {
        name: "maxtries",
        aliases: &[],
        arg_type: "numeric",
        requirement: Requirement::Optional { default: "1000000" },
        description: "How many nonces can fail in total before generation stops, up to 10000000",
    },
];

const SUBMIT_BLOCK_ARGS: [HelpArg; 2] = [
    HelpArg {
        name: "hexdata",
        aliases: &[],
        arg_type: "string",
        requirement: Requirement::Required,
        description: "The serialized block in hex",
    },
    HelpArg {
        name: "dummy",
        aliases: &[],
        arg_type: "string",
        requirement: Requirement::Optional { default: "ignored" },
        description: "Ignored, for compatibility with BIP 22",
    },
];

const HELP_ARGS: [HelpArg; 1] = [HelpArg {
    name: "command",
    aliases: &[],
    arg_type: "string",
    requirement: Requirement::Optional { default: "\"\"" },
    description: "The command to get help on. Omit it or pass an empty string to list all commands.",
}];

const GET_MEMORY_INFO_ARGS: [HelpArg; 1] = [HelpArg {
    name: "mode",
    aliases: &[],
    arg_type: "string",
    requirement: Requirement::Optional {
        default: "\"stats\"",
    },
    description: "Determines what kind of information is returned. \"stats\" returns general statistics about memory usage in the daemon. \"mallocinfo\" returns an XML string describing low-level heap state when available.",
}];

const LOGGING_ARGS: [HelpArg; 2] = [
    HelpArg {
        name: "include",
        aliases: &[],
        arg_type: "json array",
        requirement: Requirement::Optional { default: "[]" },
        description: "The categories to add to debug logging",
    },
    HelpArg {
        name: "exclude",
        aliases: &[],
        arg_type: "json array",
        requirement: Requirement::Optional { default: "[]" },
        description: "The categories to remove from debug logging",
    },
];

const DECODE_RAW_TRANSACTION_ARGS: [HelpArg; 2] = [
    HelpArg {
        name: "hexstring",
        aliases: &[],
        arg_type: "string",
        requirement: Requirement::Required,
        description: "The transaction hex string",
    },
    HelpArg {
        name: "iswitness",
        aliases: &[],
        arg_type: "boolean",
        requirement: Requirement::Optional {
            default: "depends on heuristic tests",
        },
        description: "Whether the transaction hex is a serialized witness transaction",
    },
];

const DECODE_SCRIPT_ARGS: [HelpArg; 1] = [HelpArg {
    name: "hexstring",
    aliases: &[],
    arg_type: "string",
    requirement: Requirement::Required,
    description: "The hex-encoded script",
}];

const VALIDATE_ADDRESS_ARGS: [HelpArg; 1] = [HelpArg {
    name: "address",
    aliases: &[],
    arg_type: "string",
    requirement: Requirement::Required,
    description: "The bitcoin address to validate",
}];

macro_rules! block_header_help_fields {
    () => {
        "  \"height\": n,                   (numeric) The block height
  \"version\": n,                  (numeric) The block version
  \"versionHex\": \"hex\",           (string) The block version formatted in hexadecimal
  \"merkleroot\": \"hex\",           (string) The merkle root
  \"time\": n,                     (numeric) The block time in UNIX epoch seconds
  \"mediantime\": n,               (numeric) The median block time in UNIX epoch seconds
  \"nonce\": n,                    (numeric) The nonce
  \"bits\": \"hex\",                 (string) The bits
  \"target\": \"hex\",               (string) The difficulty target
  \"difficulty\": n,               (numeric) The difficulty
  \"chainwork\": \"hex\",            (string) Expected number of hashes required to produce the chain up to this block (in hex)\n"
    };
}

impl RpcMethod {
    const ALL: &[RpcMethod] = &[
        RpcMethod::DumpSwiftSyncHints,
        RpcMethod::DumpTxOutSet,
        RpcMethod::GetBestBlockHash,
        RpcMethod::GetBlock,
        RpcMethod::GetBlockchainInfo,
        RpcMethod::GetBlockCount,
        RpcMethod::GetBlockFilter,
        RpcMethod::GetBlockFromPeer,
        RpcMethod::GetBlockHash,
        RpcMethod::GetBlockHeader,
        RpcMethod::GetBlockStats,
        RpcMethod::GetChainStates,
        RpcMethod::GetChainTips,
        RpcMethod::GetChainTxStats,
        RpcMethod::GetDeploymentInfo,
        RpcMethod::GetDescriptorActivity,
        RpcMethod::GetDifficulty,
        RpcMethod::GetIndexInfo,
        RpcMethod::GetMempoolAncestors,
        RpcMethod::GetMempoolCluster,
        RpcMethod::GetMempoolDescendants,
        RpcMethod::GetMempoolEntry,
        RpcMethod::GetMempoolFeerateDiagram,
        RpcMethod::GetMempoolInfo,
        RpcMethod::GetOrphanTxs,
        RpcMethod::GetRawMempool,
        RpcMethod::GetTxOut,
        RpcMethod::GetTxOutProof,
        RpcMethod::GetTxOutSetInfo,
        RpcMethod::GetTxSpendingPrevout,
        RpcMethod::GetUtreexoRoots,
        RpcMethod::ImportMempool,
        RpcMethod::InvalidateBlock,
        RpcMethod::LoadTxOutSet,
        RpcMethod::PreciousBlock,
        RpcMethod::PruneBlockchain,
        RpcMethod::ReconsiderBlock,
        RpcMethod::SaveMempool,
        RpcMethod::ScanBlocks,
        RpcMethod::ScanTxOutSet,
        RpcMethod::VerifyChain,
        RpcMethod::VerifyTxOutProof,
        RpcMethod::Wait(WaitMethod::Block),
        RpcMethod::Wait(WaitMethod::BlockHeight),
        RpcMethod::Wait(WaitMethod::NewBlock),
        RpcMethod::GetMemoryInfo,
        RpcMethod::GetRpcInfo,
        RpcMethod::Help,
        RpcMethod::Logging,
        RpcMethod::Stop,
        RpcMethod::Uptime,
        RpcMethod::GenerateBlock,
        RpcMethod::GenerateToAddress,
        RpcMethod::GenerateToDescriptor,
        RpcMethod::GetBlockTemplate,
        RpcMethod::GetMiningInfo,
        RpcMethod::GetNetworkHashPs,
        RpcMethod::GetPrioritisedTransactions,
        RpcMethod::PrioritiseTransaction,
        RpcMethod::SubmitBlock,
        RpcMethod::SubmitHeader,
        RpcMethod::AddNode,
        RpcMethod::ClearBanned,
        RpcMethod::DisconnectNode,
        RpcMethod::GetAddedNodeInfo,
        RpcMethod::GetAddrManInfo,
        RpcMethod::GetConnectionCount,
        RpcMethod::GetNetTotals,
        RpcMethod::GetNetworkInfo,
        RpcMethod::GetNodeAddresses,
        RpcMethod::GetPeerInfo,
        RpcMethod::ListBanned,
        RpcMethod::Ping,
        RpcMethod::SetBan,
        RpcMethod::SetNetworkActive,
        RpcMethod::AnalyzePsbt,
        RpcMethod::CombinePsbt,
        RpcMethod::CombineRawTransaction,
        RpcMethod::ConvertToPsbt,
        RpcMethod::CreatePsbt,
        RpcMethod::CreateRawTransaction,
        RpcMethod::DecodePsbt,
        RpcMethod::DecodeRawTransaction,
        RpcMethod::DecodeScript,
        RpcMethod::DescriptorProcessPsbt,
        RpcMethod::FinalizePsbt,
        RpcMethod::GetRawTransaction,
        RpcMethod::JoinPsbts,
        RpcMethod::SendRawTransaction,
        RpcMethod::SignRawTransactionWithKey,
        RpcMethod::SubmitPackage,
        RpcMethod::TestMempoolAccept,
        RpcMethod::UtxoUpdatePsbt,
        RpcMethod::CreateMultiSig,
        RpcMethod::DeriveAddresses,
        RpcMethod::EstimateSmartFee,
        RpcMethod::GetDescriptorInfo,
        RpcMethod::SignMessageWithPrivkey,
        RpcMethod::ValidateAddress,
        RpcMethod::VerifyMessage,
        RpcMethod::GetZmqNotifications,
    ];

    const fn parse(name: &str) -> Option<RpcMethod> {
        let mut index = 0;
        while index < RpcMethod::ALL.len() {
            let method = RpcMethod::ALL[index];
            if str_eq(method.help().name, name) {
                return Some(method);
            }
            index += 1;
        }
        None
    }

    const fn help(self) -> HelpEntry {
        match self {
            RpcMethod::Wait(WaitMethod::NewBlock) => HelpEntry {
                category: HelpCategory::Blockchain,
                name: "waitfornewblock",
                synopsis: "waitfornewblock ( timeout \"current_tip\" )",
                description: "Waits until the best block changes, and returns it. Returns the current best block on timeout or shutdown. Not available in a batch.",
                args: &WAIT_FOR_NEW_BLOCK_ARGS,
                result: WAIT_RESULT,
            },
            RpcMethod::Wait(WaitMethod::Block) => HelpEntry {
                category: HelpCategory::Blockchain,
                name: "waitforblock",
                synopsis: "waitforblock \"blockhash\" ( timeout )",
                description: "Waits until a block is in the best chain, and returns the best block. Returns the current best block on timeout or shutdown. Not available in a batch.",
                args: &WAIT_FOR_BLOCK_ARGS,
                result: WAIT_RESULT,
            },
            RpcMethod::Wait(WaitMethod::BlockHeight) => HelpEntry {
                category: HelpCategory::Blockchain,
                name: "waitforblockheight",
                synopsis: "waitforblockheight height ( timeout )",
                description: "Waits until the best chain has at least a height, and returns the best block. Returns the current best block on timeout or shutdown. Not available in a batch.",
                args: &WAIT_FOR_BLOCK_HEIGHT_ARGS,
                result: WAIT_RESULT,
            },
            RpcMethod::GetBestBlockHash => HelpEntry {
                category: HelpCategory::Blockchain,
                name: "getbestblockhash",
                synopsis: "getbestblockhash",
                description: "Returns the hash of the best (tip) block in the most-work fully-validated chain.",
                args: &[],
                result: "\"hex\"    (string) The block hash, hex-encoded.",
            },
            RpcMethod::GetBlock => HelpEntry {
                category: HelpCategory::Blockchain,
                name: "getblock",
                synopsis: "getblock \"blockhash\" ( verbosity )",
                description: "Returns a connected block as hex (verbosity 0) or a JSON object with the transaction ids (verbosity 1), the transactions and their fees (verbosity 2), or also the outputs that they spend (verbosity 3). Blocks other than genesis require --datadir.",
                args: &GET_BLOCK_ARGS,
                result: concat!(
                    "\
For verbosity = 0:
\"hex\"    (string) Serialized, hex-encoded data for block 'hash'.

For verbosity = 1:
{
  \"hash\": \"hex\",                 (string) The block hash
  \"confirmations\": n,            (numeric) Number of confirmations on the active chain\n",
                    block_header_help_fields!(),
                    "  \"nTx\": n,                      (numeric) The number of transactions in the block
  \"previousblockhash\": \"hex\",    (string, optional) The hash of the previous block
  \"nextblockhash\": \"hex\",        (string, optional) The hash of the next block
  \"strippedsize\": n,             (numeric) The block size excluding witness data
  \"size\": n,                     (numeric) The block size
  \"weight\": n,                   (numeric) The block weight as defined in BIP 141
  \"coinbase_tx\": {               (json object) Coinbase transaction summary
    \"version\": n,                (numeric) Coinbase transaction version
    \"locktime\": n,               (numeric) Coinbase transaction locktime
    \"sequence\": n,               (numeric) Coinbase input sequence number
    \"coinbase\": \"hex\",           (string) Coinbase scriptSig in hex
    \"witness\": \"hex\"             (string, optional) Single coinbase witness item in hex
  },
  \"tx\": [                        (json array) Transaction IDs in the block
    \"hex\",                       (string) The transaction id
    ...
  ]
}

For verbosity = 2:
{
  ...,                           The same fields as for verbosity = 1, with another tx
  \"tx\": [                        (json array) Transactions in the block
    {
      \"txid\": \"hex\",             (string) The transaction id
      \"hash\": \"hex\",             (string) The transaction hash (differs from txid for witness transactions)
      \"version\": n,              (numeric) The version
      \"size\": n,                 (numeric) The serialized transaction size
      \"vsize\": n,                (numeric) The virtual transaction size (differs from size for witness transactions)
      \"weight\": n,               (numeric) The transaction's weight (between vsize*4-3 and vsize*4)
      \"locktime\": n,             (numeric) The lock time
      \"vin\": [                   (json array) Transaction inputs
        ...
      ],
      \"vout\": [                  (json array) Transaction outputs
        ...
      ],
      \"fee\": n,                  (numeric, optional) The fee in BTC. Absent for the coinbase transaction
      \"hex\": \"hex\"               (string) The serialized, hex-encoded transaction
    },
    ...
  ]
}

For verbosity = 3:
{
  ...,                           The same fields as for verbosity = 2, with another vin
  \"tx\": [
    {
      ...,
      \"vin\": [
        {
          ...,
          \"prevout\": {           (json object, optional) The output that the input spends. Absent for the coinbase transaction
            \"generated\": true,   (boolean) Whether a coinbase transaction created the output
            \"height\": n,         (numeric) The height of the block that created the output
            \"value\": n,          (numeric) The value in BTC
            \"scriptPubKey\": {    (json object) The script, in the format of vout
              ...
            }
          }
        },
        ...
      ]
    },
    ...
  ]
}",
                ),
            },
            RpcMethod::GetBlockchainInfo => HelpEntry {
                category: HelpCategory::Blockchain,
                name: "getblockchaininfo",
                synopsis: "getblockchaininfo",
                description: "Returns an object containing various state info regarding blockchain processing.",
                args: &[],
                result: "\
{
  \"chain\": \"str\",                (string) Current network name (main, testnet4, signet, regtest)
  \"blocks\": n,                   (numeric) The height of the most-work fully-validated chain
  \"headers\": n,                  (numeric) The current number of headers validated
  \"bestblockhash\": \"hex\",        (string) The hash of the currently best block
  \"bits\": \"hex\",                 (string) nBits: compact representation of the block difficulty target
  \"target\": \"hex\",               (string) The difficulty target
  \"difficulty\": n,               (numeric) The current difficulty
  \"time\": n,                     (numeric) The block time in UNIX epoch seconds
  \"mediantime\": n,               (numeric) The median block time in UNIX epoch seconds
  \"verificationprogress\": n,     (numeric) Estimate of verification progress [0..1]
  \"initialblockdownload\": bool,  (boolean) Estimate of whether this node is in Initial Block Download mode
  \"chainwork\": \"hex\",            (string) Total amount of work in active chain, in hexadecimal
  \"size_on_disk\": n,             (numeric) Estimated size of the block and undo files on disk in bytes
  \"pruned\": bool,                (boolean) Whether blocks are subject to pruning
  \"pruneheight\": n,              (numeric, optional) Height of the last block pruned, plus one (only present if pruning is enabled)
  \"automatic_pruning\": bool,     (boolean, optional) Whether automatic pruning is enabled (only present if pruning is enabled)
  \"prune_target_size\": n,        (numeric, optional) The target size used by pruning in bytes (only present if automatic pruning is enabled)
  \"signet_challenge\": \"hex\",     (string, optional) The block challenge (aka. block script) (only present on signet)
  \"warnings\": [                  (json array) Any network and blockchain warnings
    \"str\",
    ...
  ]
}",
            },
            RpcMethod::GetBlockCount => HelpEntry {
                category: HelpCategory::Blockchain,
                name: "getblockcount",
                synopsis: "getblockcount",
                description: "Returns the height of the most-work fully-validated chain.",
                args: &[],
                result: "n    (numeric) The current block count.",
            },
            RpcMethod::PruneBlockchain => HelpEntry {
                category: HelpCategory::Blockchain,
                name: "pruneblockchain",
                synopsis: "pruneblockchain height",
                description: "Deletes block and undo files up to a specified height or timestamp.",
                args: &PRUNE_BLOCKCHAIN_ARGS,
                result: "n    (numeric) Height of the last block pruned.",
            },
            RpcMethod::GetBlockFromPeer => HelpEntry {
                category: HelpCategory::Blockchain,
                name: "getblockfrompeer",
                synopsis: "getblockfrompeer \"blockhash\" peer_id",
                description: "Attempt to fetch block from a given peer.",
                args: &GET_BLOCK_FROM_PEER_ARGS,
                result: "{}    (empty JSON object)",
            },
            RpcMethod::InvalidateBlock => HelpEntry {
                category: HelpCategory::Blockchain,
                name: "invalidateblock",
                synopsis: "invalidateblock \"blockhash\"",
                description: "Permanently marks a block as invalid, as if it violated a consensus rule.",
                args: &BLOCK_HASH_ONLY_ARGS,
                result: "null",
            },
            RpcMethod::ReconsiderBlock => HelpEntry {
                category: HelpCategory::Blockchain,
                name: "reconsiderblock",
                synopsis: "reconsiderblock \"blockhash\"",
                description: "Removes invalidity status of a block, its ancestors and its descendants, reconsider them for activation.",
                args: &BLOCK_HASH_ONLY_ARGS,
                result: "null",
            },
            RpcMethod::PreciousBlock => HelpEntry {
                category: HelpCategory::Blockchain,
                name: "preciousblock",
                synopsis: "preciousblock \"blockhash\"",
                description: "Treats a block as if it were received before others with the same work.",
                args: &BLOCK_HASH_ONLY_ARGS,
                result: "null",
            },
            RpcMethod::VerifyChain => HelpEntry {
                category: HelpCategory::Blockchain,
                name: "verifychain",
                synopsis: "verifychain ( checklevel nblocks )",
                description: "Verifies blockchain database.",
                args: &VERIFY_CHAIN_ARGS,
                result: "true|false    (boolean) Verified or not",
            },
            RpcMethod::GetBlockFilter => HelpEntry {
                category: HelpCategory::Blockchain,
                name: "getblockfilter",
                synopsis: "getblockfilter \"blockhash\" ( \"filtertype\" )",
                description: "Retrieve a BIP 157 content filter for a particular block. Requires --blockfilterindex.",
                args: &GET_BLOCK_FILTER_ARGS,
                result: "\
{
  \"filter\": \"hex\",                 (string) The hex-encoded filter data
  \"header\": \"hex\"                  (string) The hex-encoded filter header
}",
            },
            RpcMethod::GetBlockHash => HelpEntry {
                category: HelpCategory::Blockchain,
                name: "getblockhash",
                synopsis: "getblockhash height",
                description: "Returns hash of block in best-block-chain at height provided.",
                args: &GET_BLOCK_HASH_ARGS,
                result: "\"hex\"    (string) The block hash, hex-encoded.",
            },
            RpcMethod::GetBlockHeader => HelpEntry {
                category: HelpCategory::Blockchain,
                name: "getblockheader",
                synopsis: "getblockheader \"blockhash\" ( verbose )",
                description: "If verbose is false, returns serialized hex-encoded data for blockheader 'hash'. If verbose is true, returns a JSON object with information about blockheader 'hash'.",
                args: &GET_BLOCK_HEADER_ARGS,
                result: concat!(
                    "\
For verbose = false:
\"hex\"    (string) Serialized, hex-encoded data for blockheader 'hash'.

For verbose = true:
{
  \"hash\": \"hex\",                 (string) The block hash
  \"confirmations\": n,            (numeric) Confirmations, or -1 if not on the active chain\n",
                    block_header_help_fields!(),
                    "  \"nTx\": n,                      (numeric) Transaction count, or 0 for an unconnected header
  \"previousblockhash\": \"hex\",    (string, optional) The hash of the previous block
  \"nextblockhash\": \"hex\"         (string, optional) The hash of the next block
}",
                ),
            },
            RpcMethod::GetBlockStats => block_stats::GET_BLOCK_STATS_HELP,
            RpcMethod::GetChainTips => HelpEntry {
                category: HelpCategory::Blockchain,
                name: "getchaintips",
                synopsis: "getchaintips",
                description: "Return information about all known tips in the block tree.",
                args: &[],
                result: "\
[
  {
    \"height\": n,                 (numeric) Height of the chain tip
    \"hash\": \"hex\",               (string) Block hash of the tip
    \"branchlen\": n,              (numeric) Zero for main chain, otherwise length of branch connecting the tip to the main chain
    \"status\": \"str\"              (string) Status of the chain tip (active, headers-only, or invalid)
  },
  ...
]",
            },
            RpcMethod::GetDifficulty => HelpEntry {
                category: HelpCategory::Blockchain,
                name: "getdifficulty",
                synopsis: "getdifficulty",
                description: "Returns the proof-of-work difficulty as a multiple of the minimum difficulty.",
                args: &[],
                result: "n    (numeric) The proof-of-work difficulty as a multiple of the minimum difficulty.",
            },
            RpcMethod::AddNode => peer_control::ADD_NODE_HELP,
            RpcMethod::ClearBanned => peer_control::CLEAR_BANNED_HELP,
            RpcMethod::DisconnectNode => peer_control::DISCONNECT_NODE_HELP,
            RpcMethod::GetAddedNodeInfo => peer_control::GET_ADDED_NODE_INFO_HELP,
            RpcMethod::GetAddrManInfo => peer_control::GET_ADDR_MAN_INFO_HELP,
            RpcMethod::GetNetTotals => peer_control::GET_NET_TOTALS_HELP,
            RpcMethod::GetNodeAddresses => peer_control::GET_NODE_ADDRESSES_HELP,
            RpcMethod::ListBanned => peer_control::LIST_BANNED_HELP,
            RpcMethod::Ping => peer_control::PING_HELP,
            RpcMethod::SetBan => peer_control::SET_BAN_HELP,
            RpcMethod::SetNetworkActive => peer_control::SET_NETWORK_ACTIVE_HELP,
            RpcMethod::EstimateSmartFee => mempool::ESTIMATE_SMART_FEE_HELP,
            RpcMethod::GetMempoolAncestors => mempool::GET_MEMPOOL_ANCESTORS_HELP,
            RpcMethod::GetMempoolCluster => mempool::GET_MEMPOOL_CLUSTER_HELP,
            RpcMethod::GetMempoolDescendants => mempool::GET_MEMPOOL_DESCENDANTS_HELP,
            RpcMethod::GetMempoolEntry => mempool::GET_MEMPOOL_ENTRY_HELP,
            RpcMethod::GetMempoolFeerateDiagram => mempool::GET_MEMPOOL_FEERATE_DIAGRAM_HELP,
            RpcMethod::GetMempoolInfo => mempool::GET_MEMPOOL_INFO_HELP,
            RpcMethod::GetOrphanTxs => mempool::GET_ORPHAN_TXS_HELP,
            RpcMethod::GetRawMempool => mempool::GET_RAW_MEMPOOL_HELP,
            RpcMethod::ImportMempool => mempool::IMPORT_MEMPOOL_HELP,
            RpcMethod::SaveMempool => mempool::SAVE_MEMPOOL_HELP,
            RpcMethod::DumpSwiftSyncHints => utxo::DUMP_SWIFT_SYNC_HINTS_HELP,
            RpcMethod::DumpTxOutSet => utxo::DUMP_TX_OUT_SET_HELP,
            RpcMethod::GetChainStates => utxo::GET_CHAIN_STATES_HELP,
            RpcMethod::GetTxOut => utxo::GET_TX_OUT_HELP,
            RpcMethod::GetTxOutProof => utxo::GET_TX_OUT_PROOF_HELP,
            RpcMethod::GetTxOutSetInfo => utxo::GET_TX_OUT_SET_INFO_HELP,
            RpcMethod::LoadTxOutSet => utxo::LOAD_TX_OUT_SET_HELP,
            RpcMethod::VerifyTxOutProof => utxo::VERIFY_TX_OUT_PROOF_HELP,
            RpcMethod::GetTxSpendingPrevout => mempool::GET_TX_SPENDING_PREVOUT_HELP,
            RpcMethod::SendRawTransaction => mempool::SEND_RAW_TRANSACTION_HELP,
            RpcMethod::SubmitPackage => mempool::SUBMIT_PACKAGE_HELP,
            RpcMethod::TestMempoolAccept => mempool::TEST_MEMPOOL_ACCEPT_HELP,
            RpcMethod::GetIndexInfo => HelpEntry {
                category: HelpCategory::Blockchain,
                name: "getindexinfo",
                synopsis: "getindexinfo ( \"index_name\" )",
                description: "Returns the status of one or all available indices currently running in the node.",
                args: &GET_INDEX_INFO_ARGS,
                result: "\
{
  \"name\": {                        (json object) The name of the index
    \"synced\": bool,                (boolean) Whether the index is synced or not
    \"best_block_height\": n         (numeric) The block height to which the index is synced
  },
  ...
}",
            },
            RpcMethod::GetUtreexoRoots => HelpEntry {
                category: HelpCategory::Blockchain,
                name: "getutreexoroots",
                synopsis: "getutreexoroots ( height )",
                description: "Returns the Utreexo forest block height, block hash, total leaf count, and roots ordered from largest subtree (highest row / most significant set bit of num_leaves) to smallest subtree (lowest row / least significant set bit of num_leaves). Empty subtree roots are encoded as 64 zero hex characters. Requires --utreexobridge.",
                args: &GET_UTREEXO_ROOTS_ARGS,
                result: "\
{
  \"height\": n,                     (numeric) The block height of the forest state
  \"blockhash\": \"hex\",              (string) The block hash at height
  \"num_leaves\": n,                 (numeric) Total number of leaves ever added to the forest
  \"roots\": [                       (json array) Forest roots ordered from largest to smallest subtree
    \"hex\",                         (string) 32-byte SHA-512/256 root hash in forward byte order (64 zeros if empty)
    ...
  ]
}",
            },
            RpcMethod::GetMemoryInfo => HelpEntry {
                category: HelpCategory::Control,
                name: "getmemoryinfo",
                synopsis: "getmemoryinfo ( \"mode\" )",
                description: "Returns an object containing information about memory usage.",
                args: &GET_MEMORY_INFO_ARGS,
                result: "\
For mode = \"stats\":
{
  \"locked\": {                      (json object) Information about locked memory manager
    \"used\": n,                     (numeric) Number of bytes used
    \"free\": n,                     (numeric) Number of bytes available in current arenas
    \"total\": n,                    (numeric) Total number of bytes managed
    \"locked\": n,                   (numeric) Amount of bytes that succeeded locking. If this number is smaller than total, locking pages failed at some point and key data could be swapped to disk.
    \"chunks_used\": n,              (numeric) Number allocated chunks
    \"chunks_free\": n               (numeric) Number unused chunks
  }
}

For mode = \"mallocinfo\":
\"str\"    (string) XML string describing low-level heap state when available.",
            },
            RpcMethod::GetRpcInfo => HelpEntry {
                category: HelpCategory::Control,
                name: "getrpcinfo",
                synopsis: "getrpcinfo",
                description: "Returns details of the RPC server.",
                args: &[],
                result: "\
{
  \"active_commands\": [             (json array) All active commands
    {                              (json object) Information about an active command
      \"method\": \"str\",             (string) The name of the RPC command
      \"duration\": n                (numeric) The running time in microseconds
    },
    ...
  ],
  \"logpath\": \"str\"                 (string) The complete file path to the debug log (empty in elo, which logs to stdout and stderr)
}",
            },
            RpcMethod::Help => HelpEntry {
                category: HelpCategory::Control,
                name: "help",
                synopsis: "help ( \"command\" )",
                description: "List all commands, or get help for a specified command.",
                args: &HELP_ARGS,
                result: "\"str\"    (string) The help text.",
            },
            RpcMethod::Logging => HelpEntry {
                category: HelpCategory::Control,
                name: "logging",
                synopsis: "logging ( [\"include_category\",...] [\"exclude_category\",...] )",
                description: "Gets and sets the logging configuration.",
                args: &LOGGING_ARGS,
                result: "\
{                                (json object) keys are the logging categories, and values indicates its status
  \"category\": true|false,        (boolean) if being debug logged or not. false:inactive, true:active
  ...
}",
            },
            RpcMethod::Stop => HelpEntry {
                category: HelpCategory::Control,
                name: "stop",
                synopsis: "stop",
                description: "Request a graceful shutdown of elo.",
                args: &[],
                result: "\"str\"    (string) A string with the content 'elo stopping'.",
            },
            RpcMethod::Uptime => HelpEntry {
                category: HelpCategory::Control,
                name: "uptime",
                synopsis: "uptime",
                description: "Returns the total uptime of the server in seconds.",
                args: &[],
                result: "n    (numeric) The number of seconds that the server has been running.",
            },
            RpcMethod::GenerateBlock => HelpEntry {
                category: HelpCategory::Generating,
                name: "generateblock",
                synopsis: "generateblock \"output\" [\"rawtx\",...] ( submit )",
                description: "Mine a block with the given raw transactions, in order. The coinbase takes the subsidy and the fees. Regtest only.",
                args: &GENERATE_BLOCK_ARGS,
                result: "\
{
  \"hash\": \"hex\",                 (string) The hash of the generated block
  \"hex\": \"hex\"                   (string, optional) The serialized block in hex, only when submit is false
}",
            },
            RpcMethod::GenerateToAddress => HelpEntry {
                category: HelpCategory::Generating,
                name: "generatetoaddress",
                synopsis: "generatetoaddress nblocks \"address\" ( maxtries )",
                description: "Mine blocks and connect them, with each coinbase paid to an address. Regtest only.",
                args: &GENERATE_TO_ADDRESS_ARGS,
                result: "\
[                                (json array) The hashes of the generated blocks
  \"hex\",                         (string) The block hash
  ...
]",
            },
            RpcMethod::GenerateToDescriptor => HelpEntry {
                category: HelpCategory::Generating,
                name: "generatetodescriptor",
                synopsis: "generatetodescriptor num_blocks \"descriptor\" ( maxtries )",
                description: "Mine blocks and connect them, with each coinbase paid to an output descriptor. Regtest only.",
                args: &GENERATE_TO_DESCRIPTOR_ARGS,
                result: "\
[                                (json array) The hashes of the generated blocks
  \"hex\",                         (string) The block hash
  ...
]",
            },
            RpcMethod::GetBlockTemplate => mining::GET_BLOCK_TEMPLATE_HELP,
            RpcMethod::GetMiningInfo => mining::GET_MINING_INFO_HELP,
            RpcMethod::GetNetworkHashPs => mining::GET_NETWORK_HASH_PS_HELP,
            RpcMethod::GetPrioritisedTransactions => mining::GET_PRIORITISED_TRANSACTIONS_HELP,
            RpcMethod::PrioritiseTransaction => mining::PRIORITISE_TRANSACTION_HELP,
            RpcMethod::SubmitBlock => HelpEntry {
                category: HelpCategory::Mining,
                name: "submitblock",
                synopsis: "submitblock \"hexdata\" ( \"dummy\" )",
                description: "Check a serialized block and connect it when it extends the best chain, or starts a chain with more work.",
                args: &SUBMIT_BLOCK_ARGS,
                result: "null or \"str\"    (string) null when the block is connected, or the reason why it is not",
            },
            RpcMethod::SubmitHeader => mining::SUBMIT_HEADER_HELP,
            RpcMethod::GetConnectionCount => HelpEntry {
                category: HelpCategory::Network,
                name: "getconnectioncount",
                synopsis: "getconnectioncount",
                description: "Returns the number of connections to other nodes.",
                args: &[],
                result: "n    (numeric) The connection count.",
            },
            RpcMethod::GetNetworkInfo => HelpEntry {
                category: HelpCategory::Network,
                name: "getnetworkinfo",
                synopsis: "getnetworkinfo",
                description: "Returns an object containing various state info regarding P2P networking.",
                args: &[],
                result: "\
{
  \"version\": n,                  (numeric) The compatible Bitcoin Core version, not the elo version
  \"subversion\": \"str\",           (string) The server subversion string
  \"protocolversion\": n,          (numeric) The protocol version
  \"localservices\": \"hex\",        (string) The services offered to the network
  \"localservicesnames\": [        (json array) The services offered to the network, in human-readable form
    \"str\",
    ...
  ],
  \"localrelay\": bool,            (boolean) True if transaction relay is enabled
  \"timeoffset\": n,               (numeric) The time offset
  \"networkactive\": bool,         (boolean) Whether P2P networking is enabled
  \"connections\": n,              (numeric) The total number of connections
  \"connections_in\": n,           (numeric) The number of inbound connections
  \"connections_out\": n,          (numeric) The number of outbound connections
  \"networks\": [                  (json array) Information per network
    {
      \"name\": \"str\",             (string) Network name (ipv4, ipv6, onion, i2p, cjdns)
      \"limited\": bool,           (boolean) Whether the network is limited
      \"reachable\": bool,         (boolean) Whether the network is reachable
      \"proxy\": \"str\",            (string) The proxy used for this network
      \"proxy_randomize_credentials\": bool (boolean) Whether randomized credentials are used
    },
    ...
  ],
  \"relayfee\": n,                 (numeric) Minimum relay fee rate for transactions in BTC/kvB
  \"incrementalfee\": n,           (numeric) Minimum fee rate increment for mempool limiting or replacement in BTC/kvB
  \"localaddresses\": [            (json array) List of local addresses
    ...
  ],
  \"warnings\": [                  (json array) Any network and blockchain warnings
    \"str\",
    ...
  ]
}",
            },
            RpcMethod::GetPeerInfo => HelpEntry {
                category: HelpCategory::Network,
                name: "getpeerinfo",
                synopsis: "getpeerinfo",
                description: "Returns data about each connected network peer as a JSON array of objects.",
                args: &[],
                result: "\
[
  {
    \"id\": n,                     (numeric) Peer index
    \"addr\": \"str\",               (string) The IP address and port of the peer
    \"network\": \"str\",            (string) Network (ipv4, ipv6, onion, or not_publicly_routable)
    \"services\": \"hex\",           (string) The services offered
    \"servicesnames\": [           (json array) The services offered, in human-readable form
      \"str\",
      ...
    ],
    \"relaytxes\": bool,           (boolean) Whether peer relays transactions
    \"lastsend\": n,               (numeric) The UNIX epoch time of the last send
    \"lastrecv\": n,               (numeric) The UNIX epoch time of the last receive
    \"bytessent\": n,              (numeric) The total bytes sent
    \"bytesrecv\": n,              (numeric) The total bytes received
    \"conntime\": n,               (numeric) The UNIX epoch time of the connection
    \"timeoffset\": n,             (numeric) The time offset in seconds
    \"version\": n,                (numeric) The peer version
    \"subver\": \"str\",             (string) The string version
    \"inbound\": bool,             (boolean) Inbound (true) or outbound (false)
    \"startingheight\": n,         (numeric) The starting height (block) of the peer
    \"synced_headers\": n,         (numeric) The last header in common with this peer, or -1
    \"synced_blocks\": n,          (numeric) The last block in common with this peer, or -1
    \"inflight\": [                (json array) The heights of blocks we are currently asking from this peer
      n,
      ...
    ],
    \"connection_type\": \"str\",    (string) Type of connection (block-relay-only, outbound-full-relay, or manual)
    \"transport_protocol_type\": \"str\", (string) Transport protocol type (v1 or v2)
    \"session_id\": \"hex\",         (string) The BIP324 session ID in hex, or empty for v1
    \"bip152_hb_to\": bool,        (boolean) Whether we selected peer as (compact blocks) high-bandwidth peer
    \"bip152_hb_from\": bool,      (boolean) Whether peer selected us as (compact blocks) high-bandwidth peer
    \"compact_block_v2\": \"str\",   (string) Negotiated BIP152 v2 compact block mode (unsupported, low-bandwidth, or high-bandwidth)
    \"mapped_as\": n,              (numeric, optional) The AS in the BGP route to the peer, if mapped
    \"pingtime\": n,               (numeric, optional) Ping time in seconds, if available
    \"minfeefilter\": n,           (numeric, optional) The minimum fee rate for transactions this peer accepts in BTC/kvB, if relaytxes is true
    \"tx_relay_protocol\": \"str\"   (string, optional) Negotiated transaction relay protocol (txid, wtxid, or wtxid-packages-v1), if relaytxes is true
  },
  ...
]",
            },
            RpcMethod::AnalyzePsbt => psbt::ANALYZE_PSBT_HELP,
            RpcMethod::CombinePsbt => psbt::COMBINE_PSBT_HELP,
            RpcMethod::CombineRawTransaction => psbt::COMBINE_RAW_TRANSACTION_HELP,
            RpcMethod::ConvertToPsbt => psbt::CONVERT_TO_PSBT_HELP,
            RpcMethod::CreatePsbt => psbt::CREATE_PSBT_HELP,
            RpcMethod::CreateRawTransaction => psbt::CREATE_RAW_TRANSACTION_HELP,
            RpcMethod::DecodePsbt => psbt::DECODE_PSBT_HELP,
            RpcMethod::DescriptorProcessPsbt => psbt::DESCRIPTOR_PROCESS_PSBT_HELP,
            RpcMethod::FinalizePsbt => psbt::FINALIZE_PSBT_HELP,
            RpcMethod::JoinPsbts => psbt::JOIN_PSBTS_HELP,
            RpcMethod::UtxoUpdatePsbt => psbt::UTXO_UPDATE_PSBT_HELP,
            RpcMethod::DecodeRawTransaction => HelpEntry {
                category: HelpCategory::Rawtransactions,
                name: "decoderawtransaction",
                synopsis: "decoderawtransaction \"hexstring\" ( iswitness )",
                description: "Return a JSON object representing the serialized, hex-encoded transaction.",
                args: &DECODE_RAW_TRANSACTION_ARGS,
                result: "\
{
  \"txid\": \"hex\",                   (string) The transaction id
  \"hash\": \"hex\",                   (string) The transaction hash (differs from txid for witness transactions)
  \"version\": n,                    (numeric) The version
  \"size\": n,                       (numeric) The transaction size
  \"vsize\": n,                      (numeric) The virtual transaction size (differs from size for witness transactions)
  \"weight\": n,                     (numeric) The transaction's weight (between vsize*4-3 and vsize*4)
  \"locktime\": n,                   (numeric) The lock time
  \"vin\": [                         (json array) Transaction inputs
    ...
  ],
  \"vout\": [                        (json array) Transaction outputs
    ...
  ]
}",
            },
            RpcMethod::DecodeScript => HelpEntry {
                category: HelpCategory::Rawtransactions,
                name: "decodescript",
                synopsis: "decodescript \"hexstring\"",
                description: "Decode a hex-encoded script.",
                args: &DECODE_SCRIPT_ARGS,
                result: "\
{
  \"asm\": \"str\",                    (string) Script public key
  \"desc\": \"str\",                   (string) Inferred descriptor for the script
  \"address\": \"str\",                (string, optional) The Bitcoin address (only if a well-defined address exists)
  \"type\": \"str\",                   (string) The output type
  \"p2sh\": \"str\",                   (string, optional) Address of P2SH script wrapping this redeem script (not returned for types that should not be wrapped)
  \"segwit\": {                      (json object, optional) Result of a witness script public key wrapping this redeem script (not returned for types that should not be wrapped)
    \"asm\": \"str\",                  (string) String representation of the script public key
    \"desc\": \"str\",                 (string) Inferred descriptor for the script
    \"hex\": \"hex\",                  (string) Hex string of the script public key
    \"address\": \"str\",              (string) The Bitcoin address
    \"type\": \"str\",                 (string) The type of the script public key
    \"p2sh-segwit\": \"str\"           (string) Address of the P2SH script wrapping this witness redeem script
  }
}",
            },
            RpcMethod::CreateMultiSig => descriptor::CREATE_MULTISIG_HELP,
            RpcMethod::DeriveAddresses => descriptor::DERIVE_ADDRESSES_HELP,
            RpcMethod::GetDescriptorInfo => descriptor::GET_DESCRIPTOR_INFO_HELP,
            RpcMethod::GetDescriptorActivity => descriptor::GET_DESCRIPTOR_ACTIVITY_HELP,
            RpcMethod::ScanBlocks => descriptor::SCAN_BLOCKS_HELP,
            RpcMethod::ScanTxOutSet => descriptor::SCAN_TX_OUT_SET_HELP,
            RpcMethod::ValidateAddress => HelpEntry {
                category: HelpCategory::Util,
                name: "validateaddress",
                synopsis: "validateaddress \"address\"",
                description: "Return information about the given bitcoin address.",
                args: &VALIDATE_ADDRESS_ARGS,
                result: "\
{
  \"isvalid\": true|false,           (boolean) If the address is valid or not
  \"address\": \"str\",                (string, optional) The bitcoin address validated
  \"scriptPubKey\": \"hex\",           (string, optional) The hex-encoded scriptPubKey generated by the address
  \"isscript\": true|false,          (boolean, optional) If the key is a script
  \"iswitness\": true|false,         (boolean, optional) If the address is a witness address
  \"witness_version\": n,            (numeric, optional) The version number of the witness program
  \"witness_program\": \"hex\",        (string, optional) The hex value of the witness program
  \"error\": \"str\",                  (string, optional) Error message, if any
  \"error_locations\": [             (json array, optional) Indices of likely error locations in address, if known
    n,                             (numeric) index of a potential error
    ...
  ]
}",
            },
            RpcMethod::VerifyMessage => HelpEntry {
                category: HelpCategory::Util,
                name: "verifymessage",
                synopsis: "verifymessage \"address\" \"signature\" \"message\"",
                description: "Verify a signed message.",
                args: &signmessage::VERIFY_MESSAGE_ARGS,
                result: "true|false    (boolean) If the signature is verified or not.",
            },
            RpcMethod::SignMessageWithPrivkey => HelpEntry {
                category: HelpCategory::Util,
                name: "signmessagewithprivkey",
                synopsis: "signmessagewithprivkey \"privkey\" \"message\"",
                description: "Sign a message with the private key of an address.",
                args: &signmessage::SIGN_MESSAGE_WITH_PRIVKEY_ARGS,
                result: "\"str\"    (string) The signature of the message encoded in base 64.",
            },
            RpcMethod::SignRawTransactionWithKey => HelpEntry {
                category: HelpCategory::Rawtransactions,
                name: "signrawtransactionwithkey",
                synopsis: "signrawtransactionwithkey \"hexstring\" [\"privatekey\",...] ( [{\"txid\":\"hex\",\"vout\":n,\"scriptPubKey\":\"hex\",\"redeemScript\":\"hex\",\"witnessScript\":\"hex\",\"amount\":amount},...] \"sighashtype\" )",
                description: "Sign inputs for raw transaction (serialized, hex-encoded).",
                args: &psbt::SIGN_RAW_TRANSACTION_WITH_KEY_ARGS,
                result: "\
{
  \"hex\": \"hex\",                    (string) The hex-encoded raw transaction with signature(s)
  \"complete\": true|false,          (boolean) If the transaction has a complete set of signatures
  \"errors\": [                      (json array, optional) Script verification errors (if there are any)
    {
      \"txid\": \"hex\",             (string) The hash of the referenced, previous transaction
      \"vout\": n,                   (numeric) The index of the output to spent and used as input
      \"witness\": [                 (json array)
        \"hex\",                     (string) The hex-encoded witness data
        ...
      ],
      \"scriptSig\": \"hex\",        (string) The hex-encoded signature script
      \"sequence\": n,               (numeric) Script sequence number
      \"error\": \"str\"             (string) Verification or signing error related to the input
    },
    ...
  ]
}",
            },
            RpcMethod::GetChainTxStats => HelpEntry {
                category: HelpCategory::Blockchain,
                name: "getchaintxstats",
                synopsis: "getchaintxstats ( nblocks \"blockhash\" )",
                description: "Compute statistics about the total number and rate of transactions in the chain.",
                args: &block_details::GET_CHAIN_TX_STATS_ARGS,
                result: "\
{
  \"time\": xxx,                     (numeric) The timestamp for the final block in the window, expressed in UNIX epoch time
  \"txcount\": n,                    (numeric) The total number of transactions in the chain up to that point
  \"window_final_block_hash\": \"hex\", (string) The hash of the final block in the window
  \"window_final_block_height\": n,  (numeric) The height of the final block in the window
  \"window_block_count\": n,         (numeric) Size of the window in number of blocks
  \"window_interval\": n,            (numeric, optional) The elapsed time in the window in seconds
  \"window_tx_count\": n,            (numeric, optional) The number of transactions in the window
  \"txrate\": n                      (numeric, optional) The average rate of transactions per second in the window
}",
            },
            RpcMethod::GetDeploymentInfo => HelpEntry {
                category: HelpCategory::Blockchain,
                name: "getdeploymentinfo",
                synopsis: "getdeploymentinfo ( \"blockhash\" )",
                description: "Returns an object containing various state info regarding deployments of consensus changes.",
                args: &block_details::GET_DEPLOYMENT_INFO_ARGS,
                result: "\
{
  \"hash\": \"hex\",                 (string) Requested block hash (or tip)
  \"height\": n,                     (numeric) Requested block height (or tip)
  \"script_flags\": [                (json array) Script verification flags active for the block
    \"str\",
    ...
  ],
  \"deployments\": {                 (json object) Consensus deployment status keyed by deployment name
    ...
  }
}",
            },
            RpcMethod::GetRawTransaction => HelpEntry {
                category: HelpCategory::Rawtransactions,
                name: "getrawtransaction",
                synopsis: "getrawtransaction \"txid\" ( verbosity \"blockhash\" )",
                description: "Return the raw transaction data as hex (verbosity 0), a JSON object (verbosity 1), or a JSON object with fee and prevout details (verbosity 2). A confirmed transaction requires --txindex or blockhash.",
                args: &GET_RAW_TRANSACTION_ARGS,
                result: "\
For verbosity = false or 0:
\"hex\"    (string) The serialized, hex-encoded data for 'txid'.

For verbosity = true or 1:
{
  \"in_active_chain\": true,         (boolean) Present when a block hash was specified
  \"txid\": \"hex\",                   (string) The transaction id
  \"hash\": \"hex\",                   (string) The transaction hash (differs from txid for witness transactions)
  \"version\": n,                    (numeric) The version
  \"size\": n,                       (numeric) The serialized transaction size
  \"vsize\": n,                      (numeric) The virtual transaction size (differs from size for witness transactions)
  \"weight\": n,                     (numeric) The transaction's weight (between vsize*4-3 and vsize*4)
  \"locktime\": n,                   (numeric) The lock time
  \"vin\": [                         (json array) Transaction inputs
    ...
  ],
  \"vout\": [                        (json array) Transaction outputs
    ...
  ],
  \"hex\": \"hex\",                    (string) The serialized, hex-encoded data for 'txid'
  \"blockhash\": \"hex\",              (string, optional) The block hash. Absent for a mempool transaction
  \"confirmations\": n,              (numeric, optional) The confirmations
  \"time\": n,                       (numeric, optional) The block time in UNIX epoch seconds
  \"blocktime\": n                   (numeric, optional) The block time in UNIX epoch seconds
}

For verbosity = 2:
{
  ...,                             The same fields as for verbosity = 1, with asm, desc and address in the scripts
  \"vin\": [
    {
      ...,
      \"prevout\": {               (json object, optional) The output that the input spends. Absent for a coinbase transaction
        \"generated\": true,       (boolean) Whether a coinbase transaction created the output
        \"height\": n,             (numeric) The height of the block that created the output, or 0 for a mempool parent
        \"value\": n,              (numeric) The value in BTC
        \"scriptPubKey\": { ... }  (json object) The scriptPubKey of the spent output
      }
    },
    ...
  ],
  \"fee\": n                         (numeric, optional) The fee in BTC. Absent for a coinbase transaction
}",
            },
            RpcMethod::GetZmqNotifications => HelpEntry {
                category: HelpCategory::Zmq,
                name: "getzmqnotifications",
                synopsis: "getzmqnotifications",
                description: "Returns information about the active ZeroMQ notifications.",
                args: &[],
                result: "\
[
  {
    \"type\": \"str\",               (string) Type of notification
    \"address\": \"str\",            (string) Address of the publisher
    \"hwm\": n                     (numeric) Outbound message high water mark
  },
  ...
]",
            },
        }
    }
}

const fn str_eq(left: &str, right: &str) -> bool {
    let left = left.as_bytes();
    let right = right.as_bytes();
    if left.len() != right.len() {
        return false;
    }
    let mut index = 0;
    while index < left.len() {
        if left[index] != right[index] {
            return false;
        }
        index += 1;
    }
    true
}

const fn contains_name(mut names: &[&str], name: &str) -> bool {
    while let Some((candidate, rest)) = names.split_first() {
        if str_eq(candidate, name) {
            return true;
        }
        names = rest;
    }
    false
}

impl HelpArg {
    const fn accepts(&self, name: &str) -> bool {
        str_eq(self.name, name) || contains_name(self.aliases, name)
    }
}

const fn validate_help_entry(entry: HelpEntry) {
    assert!(!entry.name.is_empty());
    assert!(!entry.synopsis.is_empty());
    assert!(!entry.description.is_empty());
    assert!(!entry.result.is_empty());
    let mut args = entry.args;
    while let Some((arg, rest)) = args.split_first() {
        assert!(!arg.name.is_empty());
        assert!(!arg.arg_type.is_empty());
        assert!(!arg.description.is_empty());
        if let Requirement::Optional { default } = arg.requirement {
            assert!(!default.is_empty());
        }
        let mut aliases = arg.aliases;
        while let Some((alias, remaining)) = aliases.split_first() {
            assert!(!alias.is_empty());
            assert!(!str_eq(alias, arg.name));
            assert!(!contains_name(remaining, alias));
            aliases = remaining;
        }
        let mut others = rest;
        while let Some((other, remaining)) = others.split_first() {
            assert!(!other.accepts(arg.name));
            let mut aliases = arg.aliases;
            while let Some((alias, tail)) = aliases.split_first() {
                assert!(!other.accepts(alias));
                aliases = tail;
            }
            others = remaining;
        }
        args = rest;
    }
}

const fn validate_methods(methods: &[RpcMethod]) {
    let mut index = 0;
    while index < methods.len() {
        let entry = methods[index].help();
        validate_help_entry(entry);
        let mut other = 0;
        while other < index {
            assert!(!str_eq(methods[other].help().name, entry.name));
            other += 1;
        }
        if index > 0 {
            let previous_category = methods[index - 1].help().category;
            if previous_category as u8 != entry.category as u8 {
                let mut earlier = 0;
                while earlier < index {
                    assert!(methods[earlier].help().category as u8 != entry.category as u8);
                    earlier += 1;
                }
            }
        }
        index += 1;
    }
}

const _: () = validate_methods(RpcMethod::ALL);

#[derive(Debug)]
struct CookieFile {
    path: std::path::PathBuf,
    credentials: String,
}

pub fn cookie_temp_path(path: &std::path::Path) -> std::path::PathBuf {
    let mut temporary = path.as_os_str().to_os_string();
    temporary.push(".tmp");
    std::path::PathBuf::from(temporary)
}

impl CookieFile {
    fn create(path: std::path::PathBuf) -> Result<CookieFile, std::io::Error> {
        let mut secret = [0_u8; COOKIE_SECRET_BYTES];
        let mut random = std::fs::File::open(RANDOM_SOURCE)?;
        random.read_exact(&mut secret)?;
        let credentials = format!("{COOKIE_USER}:{}", hex_lower(&secret));
        assert_eq!(
            credentials.len(),
            COOKIE_USER.len() + 1 + COOKIE_SECRET_BYTES * 2
        );

        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(parent)?;
        }

        let tmp_path = cookie_temp_path(&path);
        match std::fs::remove_file(&tmp_path) {
            Ok(()) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(error),
        }

        let write_result = (|| -> Result<(), std::io::Error> {
            let mut file = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&tmp_path)?;
            file.write_all(credentials.as_bytes())?;
            file.sync_all()?;
            Ok(())
        })();
        if let Err(error) = write_result {
            let _ = std::fs::remove_file(&tmp_path);
            return Err(error);
        }
        if let Err(error) = std::fs::rename(&tmp_path, &path) {
            let _ = std::fs::remove_file(&tmp_path);
            return Err(error);
        }
        Ok(CookieFile { path, credentials })
    }
}

impl Drop for CookieFile {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConnectionType {
    BlockRelayOnly,
    OutboundFullRelay,
    Manual,
    Inbound,
    InboundOnion,
}

impl From<crate::peer_manager::ConnectedPeer> for ConnectionType {
    fn from(peer: crate::peer_manager::ConnectedPeer) -> Self {
        use crate::peer_manager::{ActiveRole, AutomaticRole};
        match peer.active_role() {
            ActiveRole::Automatic(AutomaticRole::OutboundFull) => Self::OutboundFullRelay,
            ActiveRole::Automatic(AutomaticRole::BlockRelayOnly) => Self::BlockRelayOnly,
            ActiveRole::Manual | ActiveRole::NamedManual => Self::Manual,
            ActiveRole::Inbound => Self::Inbound,
            ActiveRole::InboundOnion => Self::InboundOnion,
        }
    }
}

impl ConnectionType {
    const fn is_inbound(self) -> bool {
        matches!(self, ConnectionType::Inbound | ConnectionType::InboundOnion)
    }

    pub(crate) const fn peer_role(self) -> crate::peer_manager::PeerRole {
        match self {
            ConnectionType::BlockRelayOnly => crate::peer_manager::PeerRole::BlockRelayOnly,
            ConnectionType::OutboundFullRelay => crate::peer_manager::PeerRole::OutboundFull,
            ConnectionType::Manual => crate::peer_manager::PeerRole::Manual,
            ConnectionType::Inbound | ConnectionType::InboundOnion => {
                crate::peer_manager::PeerRole::Inbound
            }
        }
    }

    fn as_str(self) -> &'static str {
        match self {
            ConnectionType::BlockRelayOnly => "block-relay-only",
            ConnectionType::OutboundFullRelay => "outbound-full-relay",
            ConnectionType::Manual => "manual",
            ConnectionType::Inbound | ConnectionType::InboundOnion => "inbound",
        }
    }

    fn network_name(self, address: &crate::net::RemoteAddr) -> &'static str {
        match self {
            ConnectionType::InboundOnion => "onion",
            ConnectionType::BlockRelayOnly
            | ConnectionType::OutboundFullRelay
            | ConnectionType::Manual
            | ConnectionType::Inbound => remote_addr_network_name(address),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct PeerTxRelayInfo {
    protocol: crate::tx_relay::PeerProtocol,
    min_fee_filter_sat_per_kvb: u64,
}

pub(crate) struct PeerInfoInit<'a> {
    pub(crate) id: u64,
    pub(crate) address: crate::net::RemoteAddr,
    pub(crate) version: &'a crate::protocol::Version,
    pub(crate) conntime: u64,
    pub(crate) session_id: Option<[u8; crate::bip324::SESSION_ID_LEN]>,
    pub(crate) connection_type: ConnectionType,
    pub(crate) mapped_as: Option<std::num::NonZeroU32>,
    pub(crate) tx_relay_protocol: crate::tx_relay::PeerProtocol,
    pub(crate) local_relay: crate::tx_relay::Relay,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PeerInfo {
    id: u64,
    address: crate::net::RemoteAddr,
    services: crate::protocol::ServiceFlags,
    version: i32,
    subver: String,
    conntime: u64,
    time_offset: i64,
    session_id: Option<[u8; crate::bip324::SESSION_ID_LEN]>,
    connection_type: ConnectionType,
    tx_relay: Option<PeerTxRelayInfo>,
    compact_block_v2: crate::net_processing::CompactBlockV2Mode,
    mapped_as: Option<std::num::NonZeroU32>,
    starting_height: i32,
    last_send: u64,
    last_recv: u64,
    bytes_sent: u64,
    bytes_recv: u64,
    ping_time: Option<std::time::Duration>,
    in_flight: Vec<usize>,
    stall: Option<crate::net_processing::TrackedStall>,
    synced_headers: Option<usize>,
    synced_blocks: Option<usize>,
    permissions: crate::net_permissions::NetPermissions,
}

impl PeerInfo {
    pub(crate) fn connected(init: PeerInfoInit<'_>) -> PeerInfo {
        let offset = i128::from(init.version.timestamp()) - i128::from(init.conntime);
        let time_offset = i64::try_from(offset.clamp(i128::from(i64::MIN), i128::from(i64::MAX)))
            .expect("clamped offset fits in i64");
        let relay = init.connection_type.peer_role().relay_for(init.local_relay);
        let relays_transactions =
            relay == crate::tx_relay::Relay::Transactions && init.version.relay();
        PeerInfo {
            id: init.id,
            address: init.address,
            services: init.version.services(),
            version: init.version.version(),
            subver: sanitize_subver(init.version.user_agent().as_bytes()),
            conntime: init.conntime,
            time_offset,
            session_id: init.session_id,
            connection_type: init.connection_type,
            tx_relay: relays_transactions.then_some(PeerTxRelayInfo {
                protocol: init.tx_relay_protocol,
                min_fee_filter_sat_per_kvb: 0,
            }),
            compact_block_v2: crate::net_processing::CompactBlockV2Mode::Unsupported,
            mapped_as: init.mapped_as,
            starting_height: init.version.start_height(),
            last_send: 0,
            last_recv: 0,
            bytes_sent: 0,
            bytes_recv: 0,
            ping_time: None,
            in_flight: Vec::new(),
            stall: None,
            synced_headers: None,
            synced_blocks: None,
            permissions: crate::net_permissions::NetPermissions::NONE,
        }
    }

    pub fn with_permissions(mut self, permissions: crate::net_permissions::NetPermissions) -> Self {
        self.permissions = permissions;
        self
    }

    pub fn permissions(&self) -> crate::net_permissions::NetPermissions {
        self.permissions
    }

    #[cfg(test)]
    pub(crate) fn outbound(
        id: u64,
        address: impl Into<crate::net::RemoteAddr>,
        version: &crate::protocol::Version,
        conntime: u64,
        session_id: Option<[u8; crate::bip324::SESSION_ID_LEN]>,
        connection_type: ConnectionType,
        mapped_as: Option<std::num::NonZeroU32>,
    ) -> PeerInfo {
        assert!(!connection_type.is_inbound());
        Self::connected(PeerInfoInit {
            id,
            address: address.into(),
            version,
            conntime,
            session_id,
            connection_type,
            mapped_as,
            tx_relay_protocol: crate::tx_relay::PeerProtocol::Txid,
            local_relay: crate::tx_relay::Relay::Transactions,
        })
    }

    #[cfg(test)]
    pub(crate) fn inbound(
        id: u64,
        address: impl Into<crate::net::RemoteAddr>,
        version: &crate::protocol::Version,
        conntime: u64,
        session_id: Option<[u8; crate::bip324::SESSION_ID_LEN]>,
        mapped_as: Option<std::num::NonZeroU32>,
    ) -> PeerInfo {
        Self::connected(PeerInfoInit {
            id,
            address: address.into(),
            version,
            conntime,
            session_id,
            connection_type: ConnectionType::Inbound,
            mapped_as,
            tx_relay_protocol: crate::tx_relay::PeerProtocol::Txid,
            local_relay: crate::tx_relay::Relay::Transactions,
        })
    }

    pub const fn is_inbound(&self) -> bool {
        self.connection_type.is_inbound()
    }

    pub(crate) const fn relays_transactions(&self) -> bool {
        self.tx_relay.is_some()
    }

    pub(crate) fn set_compact_block_v2(&mut self, mode: crate::net_processing::CompactBlockV2Mode) {
        if self.compact_block_v2 != crate::net_processing::CompactBlockV2Mode::Unsupported {
            assert_ne!(mode, crate::net_processing::CompactBlockV2Mode::Unsupported);
        }
        self.compact_block_v2 = mode;
    }

    pub(crate) fn set_min_fee_filter(&mut self, sat_per_kvb: u64) {
        let tx_relay = self
            .tx_relay
            .as_mut()
            .expect("min fee filter requires transaction relay");
        tx_relay.min_fee_filter_sat_per_kvb = sat_per_kvb;
    }

    pub fn set_synced_headers(&mut self, height: usize) {
        self.synced_headers = Some(height);
    }

    pub fn set_synced_blocks(&mut self, height: usize) {
        assert!(self.synced_headers.is_some());
        self.synced_blocks = Some(height);
    }

    pub fn update_stats(&mut self, stats: crate::net::PeerStats) {
        self.update_stats_at(stats, std::time::Instant::now());
    }

    fn update_stats_at(&mut self, stats: crate::net::PeerStats, now: std::time::Instant) {
        assert!(stats.bytes_sent >= self.bytes_sent);
        assert!(stats.bytes_recv >= self.bytes_recv);
        assert!(stats.in_flight.len() <= crate::net_processing::BLOCKS_WINDOW_MAX);
        self.last_send = stats.last_send;
        self.last_recv = stats.last_recv;
        self.bytes_sent = stats.bytes_sent;
        self.bytes_recv = stats.bytes_recv;
        self.ping_time = stats.ping_time;
        self.in_flight = stats.in_flight;
        self.stall = stats
            .stall
            .map(|warning| crate::net_processing::TrackedStall::new(warning, now));
    }
}

fn block_read_slots() -> std::sync::Arc<tokio::sync::Semaphore> {
    std::sync::Arc::new(tokio::sync::Semaphore::new(BLOCK_READ_CONCURRENCY_MAX))
}

enum BatchReply {
    Omitted,
    Encoded(crate::json::Encoded),
    TooLarge,
}

enum BatchSlot<F> {
    Vacant,
    Running(std::pin::Pin<Box<F>>),
    Ready(BatchReply),
}

fn parse_batch_item(mut item: crate::json::Value) -> Result<RpcRequest, crate::json::Value> {
    match &mut item {
        crate::json::Value::Object(entries) => parse_rpc_request(std::mem::take(entries))
            .map_err(|(version, id, error)| reply_error(version, error, id)),
        _ => Err(reply_error(
            JsonRpcVersion::V1,
            RpcError::new(RPC_INVALID_REQUEST, "Invalid Request object"),
            crate::json::Value::Null,
        )),
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct BestBlock {
    hash: bitcoin_hashes::sha256d::Hash,
    height: usize,
    work: crate::pow::Work,
}

impl BestBlock {
    fn of(snapshot: crate::chain::ChainSnapshot) -> BestBlock {
        BestBlock {
            hash: snapshot.best_block_hash(),
            height: snapshot.block_count(),
            work: snapshot.connected_work(),
        }
    }

    fn json(self) -> crate::json::Value {
        crate::json::Value::Object(vec![
            (
                String::from("hash"),
                crate::json::Value::String(crate::chain::hash_display(self.hash).to_string()),
            ),
            (
                String::from("height"),
                crate::json::Value::unsigned(usize_to_u64(self.height)),
            ),
        ])
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum WaitCondition {
    WorkAbove(crate::pow::Work),
    BlockConnected(bitcoin_hashes::sha256d::Hash),
    HeightReached(usize),
}

enum WaitStart<'a> {
    Met(BestBlock),
    Waits {
        permit: tokio::sync::SemaphorePermit<'a>,
        condition: WaitCondition,
        deadline: Option<tokio::time::Instant>,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Failure {
    Accept,
    Io,
    Timeout,
    Busy,
}

impl Failure {
    fn of(failure: crate::http::Failure) -> Failure {
        match failure {
            crate::http::Failure::Accept => Failure::Accept,
            crate::http::Failure::Io => Failure::Io,
            crate::http::Failure::Timeout => Failure::Timeout,
            crate::http::Failure::Evicted => {
                unreachable!("a server that rejects when busy evicts no active connection")
            }
            crate::http::Failure::Busy => Failure::Busy,
        }
    }

    pub(crate) fn name(self) -> &'static str {
        match self {
            Failure::Accept => "accept",
            Failure::Io => "io",
            Failure::Timeout => "timeout",
            Failure::Busy => "busy",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DenialReason {
    AllowIp,
    AllowIpDropped,
    Whitelist,
    WhitelistDefault,
    Auth,
}

impl DenialReason {
    pub const ALL: [DenialReason; 5] = [
        DenialReason::AllowIp,
        DenialReason::AllowIpDropped,
        DenialReason::Whitelist,
        DenialReason::WhitelistDefault,
        DenialReason::Auth,
    ];

    pub const fn name(self) -> &'static str {
        match self {
            DenialReason::AllowIp => "allowip",
            DenialReason::AllowIpDropped => "allowip_dropped",
            DenialReason::Whitelist => "whitelist",
            DenialReason::WhitelistDefault => "whitelist_default",
            DenialReason::Auth => "auth",
        }
    }

    pub(crate) const fn index(self) -> usize {
        match self {
            DenialReason::AllowIp => 0,
            DenialReason::AllowIpDropped => 1,
            DenialReason::Whitelist => 2,
            DenialReason::WhitelistDefault => 3,
            DenialReason::Auth => 4,
        }
    }
}

const _: () = {
    let mut index = 0;
    while index < DenialReason::ALL.len() {
        assert!(DenialReason::ALL[index].index() == index);
        index += 1;
    }
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Denial<'a> {
    AllowIp { peer: std::net::SocketAddr },
    AllowIpDropped { peer: std::net::SocketAddr },
    Whitelist { user: &'a str, method: &'a str },
    WhitelistDefault { user: &'a str, method: &'a str },
    Auth { peer: std::net::SocketAddr },
}

impl Denial<'_> {
    pub const fn reason(self) -> DenialReason {
        match self {
            Denial::AllowIp { .. } => DenialReason::AllowIp,
            Denial::AllowIpDropped { .. } => DenialReason::AllowIpDropped,
            Denial::Whitelist { .. } => DenialReason::Whitelist,
            Denial::WhitelistDefault { .. } => DenialReason::WhitelistDefault,
            Denial::Auth { .. } => DenialReason::Auth,
        }
    }
}

pub const DENIAL_LOG_WINDOW: std::time::Duration = std::time::Duration::from_secs(5);

pub const DENIAL_LOG_BURST_MAX: std::num::NonZeroU32 = std::num::NonZeroU32::new(8).unwrap();

const DENIED_METHOD_LENGTH_MAX: usize = 64;

const DENIED_METHOD_CUT_MARK: &str = "...";

const FORBIDDEN_METHOD_PREFIX: &str = "forbidden: method ";

const FORBIDDEN_METHOD_SUFFIX: &str = " not allowed\n";

const FORBIDDEN_WHITELIST_DEFAULT_BODY: &str = "forbidden: user has no rpc-whitelist rule\n";

const REST_DISABLED_BODY: &str =
    "REST interface is disabled; start elo with --rest to enable it\r\n";

const RPC_PAYLOAD_TOO_LARGE_PREFIX: &str = "payload too large: request body exceeds ";

const RPC_PAYLOAD_TOO_LARGE_MIDDLE: &str = " bytes (1 MiB); only single submitblock, generateblock, or getblocktemplate requests allow up to ";

const RPC_PAYLOAD_TOO_LARGE_SUFFIX: &str = " bytes\n";

const _: () = assert!(REST_DISABLED_BODY.len() > 2);
const _: () = assert!(REST_DISABLED_BODY.as_bytes()[REST_DISABLED_BODY.len() - 2] == b'\r');
const _: () = assert!(REST_DISABLED_BODY.as_bytes()[REST_DISABLED_BODY.len() - 1] == b'\n');
const _: () = assert!(BODY_LENGTH_MAX == 1024 * 1024);
const _: () = assert!(
    RPC_PAYLOAD_TOO_LARGE_PREFIX.len()
        + crate::http::decimal_digits(BODY_LENGTH_MAX)
        + RPC_PAYLOAD_TOO_LARGE_MIDDLE.len()
        + crate::http::decimal_digits(BLOCK_BODY_LENGTH_MAX)
        + RPC_PAYLOAD_TOO_LARGE_SUFFIX.len()
        <= crate::http::PAYLOAD_TOO_LARGE_BODY_LENGTH_MAX
);
const _: () = assert!(
    RPC_PAYLOAD_TOO_LARGE_SUFFIX.as_bytes()[RPC_PAYLOAD_TOO_LARGE_SUFFIX.len() - 1] == b'\n'
);

const _: () = assert!(!DENIAL_LOG_WINDOW.is_zero());
const _: () = assert!(DENIED_METHOD_LENGTH_MAX > 0);
const _: () = assert!(
    FORBIDDEN_METHOD_PREFIX.len()
        + DENIED_METHOD_LENGTH_MAX
        + DENIED_METHOD_CUT_MARK.len()
        + FORBIDDEN_METHOD_SUFFIX.len()
        <= crate::http::FORBIDDEN_BODY_LENGTH_MAX
);
const _: () = assert!(
    FORBIDDEN_WHITELIST_DEFAULT_BODY.as_bytes()[FORBIDDEN_WHITELIST_DEFAULT_BODY.len() - 1]
        == b'\n'
);
const _: () =
    assert!(FORBIDDEN_WHITELIST_DEFAULT_BODY.len() <= crate::http::FORBIDDEN_BODY_LENGTH_MAX);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DenialLogDecision {
    Emit {
        suppressed: Option<std::num::NonZeroU64>,
    },
    Suppress,
}

#[derive(Clone, Copy, Debug)]
enum DenialLogWindow {
    Idle,
    Open {
        started: tokio::time::Instant,
        emitted: std::num::NonZeroU32,
    },
    Saturated {
        started: tokio::time::Instant,
        suppressed: u64,
    },
}

#[derive(Debug)]
pub struct DenialLogLimiter {
    window: std::time::Duration,
    burst_max: std::num::NonZeroU32,
    state: std::cell::Cell<DenialLogWindow>,
}

impl DenialLogLimiter {
    pub fn new(window: std::time::Duration, burst_max: std::num::NonZeroU32) -> DenialLogLimiter {
        assert!(!window.is_zero());
        DenialLogLimiter {
            window,
            burst_max,
            state: std::cell::Cell::new(DenialLogWindow::Idle),
        }
    }

    fn first_in_window(&self, now: tokio::time::Instant) -> DenialLogWindow {
        if self.burst_max == std::num::NonZeroU32::MIN {
            DenialLogWindow::Saturated {
                started: now,
                suppressed: 0,
            }
        } else {
            DenialLogWindow::Open {
                started: now,
                emitted: std::num::NonZeroU32::MIN,
            }
        }
    }

    pub fn check(&self, now: tokio::time::Instant) -> DenialLogDecision {
        assert!(!self.window.is_zero());
        match self.state.get() {
            DenialLogWindow::Idle => {
                self.state.set(self.first_in_window(now));
                DenialLogDecision::Emit { suppressed: None }
            }
            DenialLogWindow::Open { started, emitted } => {
                assert!(emitted < self.burst_max);
                if now.saturating_duration_since(started) >= self.window {
                    self.state.set(self.first_in_window(now));
                } else {
                    let next = emitted
                        .checked_add(1)
                        .expect("emitted is strictly below burst_max");
                    if next == self.burst_max {
                        self.state.set(DenialLogWindow::Saturated {
                            started,
                            suppressed: 0,
                        });
                    } else {
                        assert!(next < self.burst_max);
                        self.state.set(DenialLogWindow::Open {
                            started,
                            emitted: next,
                        });
                    }
                }
                DenialLogDecision::Emit { suppressed: None }
            }
            DenialLogWindow::Saturated {
                started,
                suppressed,
            } => {
                if now.saturating_duration_since(started) >= self.window {
                    self.state.set(self.first_in_window(now));
                    DenialLogDecision::Emit {
                        suppressed: std::num::NonZeroU64::new(suppressed),
                    }
                } else {
                    let next = suppressed.saturating_add(1);
                    assert!(next >= 1);
                    self.state.set(DenialLogWindow::Saturated {
                        started,
                        suppressed: next,
                    });
                    DenialLogDecision::Suppress
                }
            }
        }
    }
}

impl Default for DenialLogLimiter {
    fn default() -> DenialLogLimiter {
        DenialLogLimiter::new(DENIAL_LOG_WINDOW, DENIAL_LOG_BURST_MAX)
    }
}

fn forbidden_method_body(method: &str) -> String {
    let mut out = String::with_capacity(
        FORBIDDEN_METHOD_PREFIX.len()
            + method.len().min(DENIED_METHOD_LENGTH_MAX)
            + DENIED_METHOD_CUT_MARK.len()
            + FORBIDDEN_METHOD_SUFFIX.len(),
    );
    out.push_str(FORBIDDEN_METHOD_PREFIX);
    let mut kept_bytes = 0;
    let mut truncated = false;
    for ch in method.chars() {
        let ch = if ch.is_control() { '?' } else { ch };
        let ch_len = ch.len_utf8();
        if kept_bytes + ch_len > DENIED_METHOD_LENGTH_MAX {
            truncated = true;
            break;
        }
        out.push(ch);
        kept_bytes += ch_len;
    }
    if truncated {
        out.push_str(DENIED_METHOD_CUT_MARK);
    }
    out.push_str(FORBIDDEN_METHOD_SUFFIX);
    assert!(out.len() <= crate::http::FORBIDDEN_BODY_LENGTH_MAX);
    assert!(out.ends_with('\n'));
    out
}

fn forbidden_method_response(method: &str) -> crate::http::Response {
    let body = forbidden_method_body(method);
    assert!(body.starts_with(FORBIDDEN_METHOD_PREFIX));
    assert!(body.ends_with(FORBIDDEN_METHOD_SUFFIX));
    crate::http::Response::forbidden(body)
}

fn rpc_payload_too_large_response() -> crate::http::Response {
    let body = format!(
        "{RPC_PAYLOAD_TOO_LARGE_PREFIX}{BODY_LENGTH_MAX}{RPC_PAYLOAD_TOO_LARGE_MIDDLE}{BLOCK_BODY_LENGTH_MAX}{RPC_PAYLOAD_TOO_LARGE_SUFFIX}"
    );
    assert!(body.len() <= crate::http::PAYLOAD_TOO_LARGE_BODY_LENGTH_MAX);
    assert!(body.ends_with('\n'));
    crate::http::Response::payload_too_large(body)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct RouteHead<'a> {
    method: &'a str,
    target: &'a str,
    authorization: Option<&'a str>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Route<'a> {
    Rest,
    Rpc { user: &'a str },
}

impl Route<'_> {
    fn body_length_max(self) -> usize {
        match self {
            Route::Rest => BODY_LENGTH_MAX,
            Route::Rpc { .. } => BLOCK_BODY_LENGTH_MAX,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RouteRejection {
    NotFound,
    RestDisabled,
    MethodNotAllowed { allow: &'static str },
    Unauthorized,
}

impl RouteRejection {
    fn into_response(self) -> crate::http::Response {
        match self {
            RouteRejection::NotFound => crate::http::Response::NotFound,
            RouteRejection::RestDisabled => crate::http::Response::TextError {
                status: crate::http::ErrorStatus::NotFound,
                body: String::from(REST_DISABLED_BODY),
            },
            RouteRejection::MethodNotAllowed { allow } => {
                crate::http::Response::MethodNotAllowed { allow }
            }
            RouteRejection::Unauthorized => crate::http::Response::Unauthorized {
                authenticate: WWW_AUTHENTICATE,
            },
        }
    }
}

#[derive(Clone, Copy)]
struct ActiveCommandSlot {
    method: RpcMethod,
    started: std::time::Instant,
}

#[derive(Clone, Copy)]
struct ActiveCommandInfo {
    method: RpcMethod,
    duration_us: u64,
}

struct ActiveCommands {
    slots: std::sync::Mutex<[Option<ActiveCommandSlot>; ACTIVE_COMMANDS_MAX]>,
}

struct ActiveCommandGuard<'a> {
    table: &'a ActiveCommands,
    slot: usize,
}

impl ActiveCommands {
    fn new() -> Self {
        Self {
            slots: std::sync::Mutex::new([None; ACTIVE_COMMANDS_MAX]),
        }
    }

    fn enter(&self, method: RpcMethod) -> ActiveCommandGuard<'_> {
        let started = std::time::Instant::now();
        let mut slots = self
            .slots
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let index = slots
            .iter()
            .position(Option::is_none)
            .expect("active command slots bounded by ACTIVE_COMMANDS_MAX");
        assert!(index < ACTIVE_COMMANDS_MAX);
        assert!(slots[index].is_none());
        slots[index] = Some(ActiveCommandSlot { method, started });
        ActiveCommandGuard {
            table: self,
            slot: index,
        }
    }

    fn snapshot(&self) -> Vec<ActiveCommandInfo> {
        let now = std::time::Instant::now();
        let slots = self
            .slots
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut active = Vec::new();
        for entry in slots.iter().flatten() {
            let duration_us =
                u64::try_from(now.saturating_duration_since(entry.started).as_micros())
                    .unwrap_or(u64::MAX);
            active.push(ActiveCommandInfo {
                method: entry.method,
                duration_us,
            });
        }
        assert!(active.len() <= ACTIVE_COMMANDS_MAX);
        active
    }
}

impl Drop for ActiveCommandGuard<'_> {
    fn drop(&mut self) {
        assert!(self.slot < ACTIVE_COMMANDS_MAX);
        let mut slots = self
            .table
            .slots
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        assert!(slots[self.slot].is_some());
        slots[self.slot] = None;
    }
}

fn attach_active<'a>(
    answer: crate::http::Answer<'a>,
    guard: ActiveCommandGuard<'a>,
) -> crate::http::Answer<'a> {
    match answer {
        crate::http::Answer::Reply(response) => {
            drop(guard);
            crate::http::Answer::Reply(response)
        }
        crate::http::Answer::Wait(crate::http::Wait { permit, reply }) => {
            crate::http::Answer::Wait(crate::http::Wait {
                permit,
                reply: Box::pin(async move {
                    let _guard = guard;
                    reply.await
                }),
            })
        }
    }
}

pub struct Server {
    chain: crate::chain::ChainHandle,
    credentials: auth::Credentials,
    allow_list: auth::RpcAllowList,
    whitelist: auth::RpcWhitelist,
    started: std::time::Instant,
    active_commands: ActiveCommands,
    peers: Box<dyn Fn() -> Vec<PeerInfo>>,
    stale_tip: Box<dyn Fn() -> bool>,
    proxy: crate::net::ProxyConfig,
    local_services: crate::protocol::ServiceFlags,
    local_relay: crate::tx_relay::Relay,
    local_addresses: crate::net::SharedLocalAddresses,
    indexes: crate::index::IndexConfig,
    utreexo_bridge: Option<crate::utreexo_bridge::UtreexoBridgeHandle>,
    zmq_notifications: crate::zmq::Notifications,
    stop: tokio::sync::watch::Sender<bool>,
    waits: tokio::sync::Semaphore,
    block_reads: std::sync::Arc<tokio::sync::Semaphore>,
    generating: tokio::sync::Mutex<()>,
    mempool_save: std::sync::Arc<tokio::sync::Mutex<()>>,
    mempool_import: std::sync::Arc<tokio::sync::Mutex<()>>,
    last_template: std::sync::Mutex<Option<mining::LastTemplateStats>>,
    utxo_scan_coordinator: descriptor::UtxoScanCoordinator,
    block_scan_coordinator: descriptor::BlockScanCoordinator,
    submitter: Option<crate::submission::BlockSubmitter>,
    peer_controller: Option<crate::peer_control::PeerController>,
    snapshot_dir: Option<std::path::PathBuf>,
    standalone: bool,
    rest: bool,
}

impl std::fmt::Debug for Server {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Server")
            .field(
                "cookie",
                &self.credentials.cookie.as_ref().map(|cookie| &cookie.path),
            )
            .field("users", &self.credentials.users)
            .field("allow_list", &self.allow_list)
            .field("whitelist", &self.whitelist)
            .field("proxy", &self.proxy)
            .field("indexes", &self.indexes)
            .field("zmq_notifications", &self.zmq_notifications)
            .field("stop", &self.is_stopping())
            .finish()
    }
}

impl Server {
    pub fn start_with_handle(
        chain: crate::chain::ChainHandle,
        auth: impl Into<AuthConfig>,
        started: std::time::Instant,
        peers: impl Fn() -> Vec<PeerInfo> + 'static,
        stale_tip: impl Fn() -> bool + 'static,
    ) -> Result<Server, std::io::Error> {
        Self::start_with_handle_and_proxy(
            chain,
            auth,
            started,
            peers,
            stale_tip,
            crate::net::ProxyConfig::default(),
        )
    }

    pub fn start_with_handle_and_proxy(
        chain: crate::chain::ChainHandle,
        auth: impl Into<AuthConfig>,
        started: std::time::Instant,
        peers: impl Fn() -> Vec<PeerInfo> + 'static,
        stale_tip: impl Fn() -> bool + 'static,
        proxy: crate::net::ProxyConfig,
    ) -> Result<Server, std::io::Error> {
        let credentials = auth::Credentials::create(auth.into())?;
        Ok(Server {
            chain,
            credentials,
            allow_list: auth::RpcAllowList::default(),
            whitelist: auth::RpcWhitelist::default(),
            started,
            active_commands: ActiveCommands::new(),
            peers: Box::new(peers),
            stale_tip: Box::new(stale_tip),
            proxy,
            local_services: crate::protocol::ServiceFlags::NONE,
            local_relay: crate::tx_relay::Relay::Transactions,
            local_addresses: crate::net::SharedLocalAddresses::new(),
            indexes: crate::index::IndexConfig::default(),
            utreexo_bridge: None,
            zmq_notifications: crate::zmq::Notifications::default(),
            stop: tokio::sync::watch::Sender::new(false),
            waits: tokio::sync::Semaphore::new(crate::http::WAITS_MAX),
            block_reads: block_read_slots(),
            generating: tokio::sync::Mutex::new(()),
            mempool_save: std::sync::Arc::new(tokio::sync::Mutex::new(())),
            mempool_import: std::sync::Arc::new(tokio::sync::Mutex::new(())),
            last_template: std::sync::Mutex::new(None),
            utxo_scan_coordinator: descriptor::UtxoScanCoordinator::default(),
            block_scan_coordinator: descriptor::BlockScanCoordinator::default(),
            submitter: None,
            peer_controller: None,
            snapshot_dir: None,
            standalone: false,
            rest: false,
        })
    }

    #[must_use]
    pub fn with_submitter(mut self, submitter: crate::submission::BlockSubmitter) -> Self {
        self.submitter = Some(submitter);
        self
    }

    #[must_use]
    pub fn with_peer_controller(mut self, controller: crate::peer_control::PeerController) -> Self {
        self.peer_controller = Some(controller);
        self
    }

    #[must_use]
    pub fn with_standalone(mut self, standalone: bool) -> Self {
        self.standalone = standalone;
        self
    }

    #[must_use]
    pub fn with_rest(mut self, rest: bool) -> Self {
        self.rest = rest;
        self
    }

    #[must_use]
    pub fn with_indexes(mut self, indexes: crate::index::IndexConfig) -> Self {
        assert!(indexes.txindex || !indexes.electrumindex);
        self.indexes = indexes;
        self
    }

    #[must_use]
    pub fn with_utreexo_bridge(
        mut self,
        bridge: crate::utreexo_bridge::UtreexoBridgeHandle,
    ) -> Self {
        self.utreexo_bridge = Some(bridge);
        self
    }

    #[must_use]
    pub fn with_local_services(mut self, local_services: crate::protocol::ServiceFlags) -> Self {
        self.local_services = local_services;
        self
    }

    #[must_use]
    pub fn with_blocksonly(mut self, blocksonly: bool) -> Self {
        self.local_relay = crate::tx_relay::Relay::from_blocksonly(blocksonly);
        self
    }

    #[must_use]
    pub fn with_local_addresses(
        mut self,
        local_addresses: crate::net::SharedLocalAddresses,
    ) -> Self {
        self.local_addresses = local_addresses;
        self
    }

    #[must_use]
    pub fn with_zmq_notifications(mut self, notifications: crate::zmq::Notifications) -> Self {
        self.zmq_notifications = notifications;
        self
    }

    #[must_use]
    pub fn with_allow_list(mut self, allow_list: RpcAllowList) -> Self {
        self.allow_list = allow_list;
        self
    }

    #[must_use]
    pub fn with_whitelist(mut self, whitelist: RpcWhitelist) -> Self {
        self.whitelist = whitelist;
        self
    }

    #[must_use]
    pub fn with_snapshot_dir(mut self, snapshot_dir: std::path::PathBuf) -> Self {
        assert!(!snapshot_dir.as_os_str().is_empty());
        self.snapshot_dir = Some(snapshot_dir);
        self
    }

    fn is_stopping(&self) -> bool {
        *self.stop.borrow()
    }

    fn stop(&self) {
        self.stop.send_replace(true);
    }

    pub async fn stop_requested(&self) {
        let mut stop = self.stop.subscribe();
        let stopped = stop.wait_for(|stopping| *stopping).await;
        assert!(stopped.is_ok());
    }

    pub async fn finish_waits(&self) {
        const PERMITS: u32 = crate::http::WAITS_MAX as u32;
        const _: () = assert!(PERMITS as usize == crate::http::WAITS_MAX);
        self.stop();
        let finished = self.waits.acquire_many(PERMITS).await;
        assert!(finished.is_ok());
    }

    fn peers(&self) -> Vec<PeerInfo> {
        let peers = (self.peers)();
        assert!(peers.len() <= PEERS_COUNT_MAX);
        peers
    }

    fn warnings(&self, peers: &[PeerInfo]) -> Vec<crate::json::Value> {
        self.warnings_at(peers, std::time::Instant::now())
    }

    fn warnings_at(&self, peers: &[PeerInfo], now: std::time::Instant) -> Vec<crate::json::Value> {
        assert!(peers.len() <= PEERS_COUNT_MAX);
        let mut warnings = Vec::new();
        if peers.is_empty() && !self.standalone {
            warnings.push(crate::json::Value::String(String::from(
                "No peers connected",
            )));
        }
        for peer in peers {
            if let Some(stall) = peer.stall {
                warnings.push(crate::json::Value::String(format!(
                    "Peer {} stalled on {} for {}s",
                    peer.address,
                    stall.kind().name(),
                    stall.elapsed_at(now).as_secs()
                )));
            }
        }
        if (self.stale_tip)() {
            warnings.push(crate::json::Value::String(String::from(
                "Chain tip is stale",
            )));
        }
        warnings
    }

    pub fn listen(
        address: std::net::SocketAddr,
    ) -> Result<tokio::net::TcpListener, std::io::Error> {
        crate::http::listen_with_backlog(address, LISTEN_BACKLOG)
    }

    pub async fn serve<E>(
        &self,
        listener: tokio::net::TcpListener,
        failed: impl Fn(Failure) -> Result<(), E>,
        denied: impl Fn(Denial<'_>) -> Result<(), E>,
    ) -> Result<(), E> {
        let config = crate::http::Config {
            body_length_max: BODY_LENGTH_MAX,
            exchange_timeout: EXCHANGE_TIMEOUT,
            exchanges_max: EXCHANGES_MAX,
            overflow_policy: crate::http::OverflowPolicy::RejectBusy,
        };
        crate::http::serve_until_async(
            listener,
            config,
            |peer| self.allow_list.allows(peer.ip()),
            |denial| {
                let denial = match denial {
                    crate::http::PeerDenial::Refused { peer } => Denial::AllowIp { peer },
                    crate::http::PeerDenial::Dropped { peer } => Denial::AllowIpDropped { peer },
                };
                denied(denial)
            },
            |head| self.check_head(head, &denied),
            async |request| {
                let route = self
                    .route(RouteHead {
                        method: request.method,
                        target: request.target,
                        authorization: request.authorization,
                    })
                    .expect("check_head already routed this request");
                self.answer_routed(route, request, &denied).await
            },
            |failure| failed(Failure::of(failure)),
            || self.is_stopping(),
        )
        .await
    }

    fn check_head<E>(
        &self,
        head: crate::http::RequestHead<'_>,
        on_denial: &impl Fn(Denial<'_>) -> Result<(), E>,
    ) -> Result<crate::http::HeadDecision, E> {
        match self.route(RouteHead {
            method: head.method,
            target: head.target,
            authorization: head.authorization,
        }) {
            Ok(route) => {
                let body_length_max = route.body_length_max();
                assert!(body_length_max >= BODY_LENGTH_MAX);
                Ok(crate::http::HeadDecision::ReadBody(body_length_max))
            }
            Err(rejection) => {
                let response = match rejection {
                    RouteRejection::Unauthorized => {
                        on_denial(Denial::Auth { peer: head.peer })?;
                        rejection.into_response()
                    }
                    RouteRejection::NotFound
                    | RouteRejection::RestDisabled
                    | RouteRejection::MethodNotAllowed { .. } => rejection.into_response(),
                };
                Ok(crate::http::HeadDecision::Respond(response))
            }
        }
    }

    fn route(&self, head: RouteHead<'_>) -> Result<Route<'_>, RouteRejection> {
        if head.target.starts_with(crate::rest::PREFIX) {
            if !self.rest {
                return Err(RouteRejection::RestDisabled);
            }
            if head.method != "GET" {
                return Err(RouteRejection::MethodNotAllowed { allow: "GET" });
            }
            return Ok(Route::Rest);
        }
        if head.target != "/" {
            return Err(RouteRejection::NotFound);
        }
        if head.method != "POST" {
            return Err(RouteRejection::MethodNotAllowed { allow: "POST" });
        }
        let Some(user) = self.authorized(head.authorization) else {
            return Err(RouteRejection::Unauthorized);
        };
        assert!(!user.is_empty());
        Ok(Route::Rpc { user })
    }

    fn authorized(&self, header: Option<&str>) -> Option<&str> {
        let header = header?;
        let (scheme, encoded) = header.split_once(' ')?;
        if !scheme.eq_ignore_ascii_case("Basic") {
            return None;
        }
        let decoded = decode_base64(encoded.trim_matches([' ', '\t']))?;
        self.credentials.accept(&decoded)
    }

    fn whitelist_denial<'a>(
        &self,
        user: &'a str,
        method: &'a str,
    ) -> Option<(Denial<'a>, crate::http::Response)> {
        match self.whitelist.allows(user, method) {
            auth::WhitelistDecision::Allowed => None,
            auth::WhitelistDecision::MethodDenied => Some((
                Denial::Whitelist { user, method },
                forbidden_method_response(method),
            )),
            auth::WhitelistDecision::DefaultDenied => Some((
                Denial::WhitelistDefault { user, method },
                crate::http::Response::forbidden(FORBIDDEN_WHITELIST_DEFAULT_BODY),
            )),
        }
    }

    #[cfg(any(test, fuzzing))]
    async fn answer(&self, request: crate::http::Request<'_>) -> crate::http::Answer<'_> {
        match self.route(RouteHead {
            method: request.method,
            target: request.target,
            authorization: request.authorization,
        }) {
            Ok(route) => match self
                .answer_routed(route, request, &|_| Ok::<(), std::convert::Infallible>(()))
                .await
            {
                Ok(answer) => answer,
                Err(never) => match never {},
            },
            Err(rejection) => rejection.into_response().into(),
        }
    }

    async fn answer_routed<E>(
        &self,
        route: Route<'_>,
        request: crate::http::Request<'_>,
        on_denial: &impl Fn(Denial<'_>) -> Result<(), E>,
    ) -> Result<crate::http::Answer<'_>, E> {
        match route {
            Route::Rest => {
                assert!(self.rest);
                assert!(request.target.starts_with(crate::rest::PREFIX));
                assert_eq!(request.method, "GET");
                Ok(crate::rest::answer(
                    &self.chain,
                    &self.block_reads,
                    self.indexes,
                    || self.get_blockchain_info(),
                    request.target,
                )
                .await
                .into())
            }
            Route::Rpc { user } => {
                assert_eq!(request.target, "/");
                assert_eq!(request.method, "POST");
                assert!(!user.is_empty());
                self.answer_rpc(request.body, user, on_denial).await
            }
        }
    }

    async fn answer_rpc<E>(
        &self,
        body: &[u8],
        user: &str,
        on_denial: &impl Fn(Denial<'_>) -> Result<(), E>,
    ) -> Result<crate::http::Answer<'_>, E> {
        let Ok(mut value) = crate::json::parse(body) else {
            return Ok(legacy_error_response(
                RpcError::new(RPC_PARSE_ERROR, "Parse error"),
                crate::json::Value::Null,
            )
            .into());
        };

        if body.len() > BODY_LENGTH_MAX && !takes_a_block(&value) {
            return Ok(rpc_payload_too_large_response().into());
        }

        match &mut value {
            crate::json::Value::Object(entries) => {
                self.handle_singleton(std::mem::take(entries), user, on_denial)
                    .await
            }
            crate::json::Value::Array(items) => self
                .handle_batch(std::mem::take(items), user, on_denial)
                .await
                .map(Into::into),
            _ => Ok(legacy_error_response(
                RpcError::new(RPC_PARSE_ERROR, "Top-level object parse error"),
                crate::json::Value::Null,
            )
            .into()),
        }
    }

    async fn handle_singleton<E>(
        &self,
        entries: Vec<(String, crate::json::Value)>,
        user: &str,
        on_denial: &impl Fn(Denial<'_>) -> Result<(), E>,
    ) -> Result<crate::http::Answer<'_>, E> {
        let request = match parse_rpc_request(entries) {
            Ok(request) => request,
            Err((version, id, error)) => {
                return Ok(match version {
                    JsonRpcVersion::V2 => crate::http::Response::Ok {
                        content_type: CONTENT_TYPE_JSON,
                        body: json_line(&reply_error(version, error, id)),
                    },
                    JsonRpcVersion::V1 => legacy_error_response(error, id),
                }
                .into());
            }
        };
        if let Some((denial, response)) = self.whitelist_denial(user, &request.method) {
            on_denial(denial)?;
            return Ok(response.into());
        }
        let Some(method) = RpcMethod::parse(&request.method) else {
            let response = reply_singleton(request.reply, async |_| {
                Err(RpcError::new(RPC_METHOD_NOT_FOUND, "Method not found").into())
            })
            .await;
            return Ok(response.into());
        };
        let active = self.active_commands.enter(method);
        match method {
            RpcMethod::Wait(wait_method) => {
                let answer = self
                    .handle_wait(wait_method, request.params, request.reply)
                    .await;
                return Ok(attach_active(answer, active));
            }
            RpcMethod::GetTxOutSetInfo => {
                let answer = self
                    .answer_tx_out_set_info(request.params, request.reply)
                    .await;
                return Ok(attach_active(answer, active));
            }
            RpcMethod::DumpSwiftSyncHints => {
                let answer = self
                    .answer_dump_swiftsync_hints(request.params, request.reply)
                    .await;
                return Ok(attach_active(answer, active));
            }
            RpcMethod::DumpTxOutSet => {
                let answer = self
                    .answer_dump_tx_out_set(request.params, request.reply)
                    .await;
                return Ok(attach_active(answer, active));
            }
            RpcMethod::LoadTxOutSet => {
                let answer = self
                    .answer_load_tx_out_set(request.params, request.reply)
                    .await;
                return Ok(attach_active(answer, active));
            }
            RpcMethod::ScanTxOutSet => {
                let answer = self
                    .answer_scan_tx_out_set(request.params, request.reply)
                    .await;
                return Ok(attach_active(answer, active));
            }
            RpcMethod::ScanBlocks => {
                let answer = self.answer_scan_blocks(request.params, request.reply).await;
                return Ok(attach_active(answer, active));
            }
            RpcMethod::GetBlockTemplate => {
                let answer = self
                    .answer_block_template(request.params, request.reply)
                    .await;
                return Ok(attach_active(answer, active));
            }
            _ => {}
        }
        let stop = std::cell::Cell::new(false);
        let response = reply_singleton(request.reply, async |target| {
            self.dispatch(method, request.params, &stop, target).await
        })
        .await;
        drop(active);
        if stop.get() {
            self.stop();
        }
        Ok(response.into())
    }

    async fn handle_wait(
        &self,
        method: WaitMethod,
        params: Params,
        reply: ReplyMode,
    ) -> crate::http::Answer<'_> {
        match self.start_wait(method, params).await {
            Err(error) => reply_singleton(reply, async |_| Err(error.into()))
                .await
                .into(),
            Ok(WaitStart::Met(best)) => {
                reply_singleton(reply, async |target| encode_reply(&best.json(), target))
                    .await
                    .into()
            }
            Ok(WaitStart::Waits {
                permit,
                condition,
                deadline,
            }) => crate::http::Answer::Wait(crate::http::Wait {
                permit,
                reply: Box::pin(reply_singleton(reply, async move |target| {
                    let best = self.wait(condition, deadline).await?;
                    encode_reply(&best.json(), target)
                })),
            }),
        }
    }

    async fn start_wait(
        &self,
        method: WaitMethod,
        params: Params,
    ) -> Result<WaitStart<'_>, RpcError> {
        let started = tokio::time::Instant::now();
        let best = self.best_block();
        let (condition, timeout) = match method {
            WaitMethod::NewBlock => {
                let [timeout, current] = take_params(params, &WAIT_FOR_NEW_BLOCK_ARGS)?;
                let timeout = wait_timeout_param(timeout.as_ref())?;
                let current = match optional_str_param(current.as_ref())? {
                    Some(text) => parse_hash_argument("current_tip", text)?,
                    None => best.hash,
                };
                if best.hash != current {
                    return Ok(WaitStart::Met(best));
                }
                (WaitCondition::WorkAbove(best.work), timeout)
            }
            WaitMethod::Block => {
                let [hash, timeout] = take_params(params, &WAIT_FOR_BLOCK_ARGS)?;
                let hash = require_hash_param(hash.as_ref(), "blockhash")?;
                let timeout = wait_timeout_param(timeout.as_ref())?;
                (WaitCondition::BlockConnected(hash), timeout)
            }
            WaitMethod::BlockHeight => {
                let [height, timeout] = take_params(params, &WAIT_FOR_BLOCK_HEIGHT_ARGS)?;
                let height = height
                    .ok_or_else(|| RpcError::new(RPC_MISC_ERROR, "Missing parameter: height"))?;
                let height = usize::try_from(int_param(&height)?).unwrap_or(0);
                let timeout = wait_timeout_param(timeout.as_ref())?;
                (WaitCondition::HeightReached(height), timeout)
            }
        };
        if let Some(best) = self.met(condition, best).await? {
            return Ok(WaitStart::Met(best));
        }
        if self.is_stopping() {
            return Ok(WaitStart::Met(self.best_block()));
        }
        let permit = self.wait_permit()?;
        Ok(WaitStart::Waits {
            permit,
            condition,
            deadline: timeout.map(|timeout| started + timeout),
        })
    }

    fn wait_permit(&self) -> Result<tokio::sync::SemaphorePermit<'_>, RpcError> {
        self.waits.try_acquire().map_err(|_| {
            RpcError::new(
                RPC_MISC_ERROR,
                format!(
                    "Too many wait requests, at most {} at a time",
                    crate::http::WAITS_MAX
                ),
            )
        })
    }

    async fn wait(
        &self,
        condition: WaitCondition,
        deadline: Option<tokio::time::Instant>,
    ) -> Result<BestBlock, RpcError> {
        let mut stop = self.stop.subscribe();
        let interrupt = async {
            let stopped = stop.wait_for(|stopping| *stopping);
            match deadline {
                Some(deadline) => drop(tokio::time::timeout_at(deadline, stopped).await),
                None => drop(stopped.await),
            }
        };
        match crate::http::unless(self.wait_until_met(condition), interrupt).await {
            Ok(met) => met,
            Err(()) => Ok(self.best_block()),
        }
    }

    async fn wait_until_met(&self, condition: WaitCondition) -> Result<BestBlock, RpcError> {
        let mut snapshots = self.chain.watch_receiver();
        let mut checked = None;
        loop {
            let best = BestBlock::of(*snapshots.borrow_and_update());
            if checked != Some(best) {
                if let Some(best) = self.met(condition, best).await? {
                    return Ok(best);
                }
                checked = Some(best);
            }
            if snapshots.changed().await.is_err() {
                return Ok(self.best_block());
            }
        }
    }

    async fn met(
        &self,
        condition: WaitCondition,
        best: BestBlock,
    ) -> Result<Option<BestBlock>, RpcError> {
        Ok(match condition {
            WaitCondition::WorkAbove(work) => (best.work > work).then_some(best),
            WaitCondition::HeightReached(height) => (best.height >= height).then_some(best),
            WaitCondition::BlockConnected(hash) => {
                let info = self
                    .chain
                    .header_info(hash)
                    .await
                    .map_err(chain_unavailable)?;
                let best = self.best_block();
                let is_published = info.is_some_and(|info| {
                    matches!(info.status, crate::chain::HeaderStatus::Connected { .. })
                        && info.height <= best.height
                });
                is_published.then_some(best)
            }
        })
    }

    fn best_block(&self) -> BestBlock {
        BestBlock::of(self.chain.snapshot())
    }

    async fn handle_batch<E>(
        &self,
        items: Vec<crate::json::Value>,
        user: &str,
        on_denial: &impl Fn(Denial<'_>) -> Result<(), E>,
    ) -> Result<crate::http::Response, E> {
        self.handle_batch_for_user(items, user, BATCH_RESPONSE_BYTES_MAX, on_denial)
            .await
    }

    #[cfg(test)]
    async fn handle_batch_with_limit(
        &self,
        items: Vec<crate::json::Value>,
        response_bytes_max: usize,
    ) -> crate::http::Response {
        match self
            .handle_batch_for_user(items, COOKIE_USER, response_bytes_max, &|_| {
                Ok::<(), std::convert::Infallible>(())
            })
            .await
        {
            Ok(response) => response,
            Err(never) => match never {},
        }
    }

    async fn handle_batch_for_user<E>(
        &self,
        items: Vec<crate::json::Value>,
        user: &str,
        response_bytes_max: usize,
        on_denial: &impl Fn(Denial<'_>) -> Result<(), E>,
    ) -> Result<crate::http::Response, E> {
        if items.len() > BATCH_REQUESTS_MAX {
            return Ok(legacy_error_response(
                RpcError::new(
                    RPC_INVALID_REQUEST,
                    format!("Too many requests in batch (maximum {BATCH_REQUESTS_MAX})"),
                ),
                crate::json::Value::Null,
            ));
        }
        let parsed: Vec<Result<RpcRequest, crate::json::Value>> =
            items.into_iter().map(parse_batch_item).collect();
        assert!(parsed.len() <= BATCH_REQUESTS_MAX);
        for item in &parsed {
            let Ok(request) = item else {
                continue;
            };
            if let Some((denial, response)) = self.whitelist_denial(user, &request.method) {
                on_denial(denial)?;
                return Ok(response);
            }
        }
        let stop = std::cell::Cell::new(false);
        let Ok(batch) = self.collect_batch(parsed, response_bytes_max, &stop).await else {
            return Ok(legacy_error_response(
                RpcError::new(
                    RPC_INVALID_REQUEST,
                    format!("Batch response too large (maximum {response_bytes_max} bytes)"),
                ),
                crate::json::Value::Null,
            ));
        };
        let body = match batch {
            BatchOutput::Empty => {
                assert!(!stop.get());
                String::from(EMPTY_BATCH_RESPONSE)
            }
            BatchOutput::NoContent => {
                if stop.get() {
                    self.stop();
                }
                return Ok(crate::http::Response::NoContent);
            }
            BatchOutput::Parts { parts, total_bytes } => {
                if total_bytes <= BATCH_JOIN_OFFLOAD_BYTES {
                    join_batch_parts(parts, total_bytes)
                } else {
                    match tokio::task::spawn_blocking(move || join_batch_parts(parts, total_bytes))
                        .await
                    {
                        Ok(body) => body,
                        Err(_) => {
                            return Ok(legacy_error_response(
                                RpcError::new(RPC_INTERNAL_ERROR, "Batch assembly failed"),
                                crate::json::Value::Null,
                            ));
                        }
                    }
                }
            }
        };
        assert!(body.len() <= response_bytes_max);
        if stop.get() {
            self.stop();
        }
        Ok(crate::http::Response::Ok {
            content_type: CONTENT_TYPE_JSON,
            body,
        })
    }

    async fn execute_batch_request(
        &self,
        request: RpcRequest,
        stop: &std::cell::Cell<bool>,
        item_bytes_max: Option<usize>,
    ) -> BatchReply {
        let parsed = RpcMethod::parse(&request.method);
        let _active = parsed.map(|method| self.active_commands.enter(method));
        match dispatch_reply(
            request.reply,
            ReplyFraming::Batch,
            item_bytes_max,
            async |target| match parsed {
                Some(method) => self.dispatch(method, request.params, stop, target).await,
                None => Err(RpcError::new(RPC_METHOD_NOT_FOUND, "Method not found").into()),
            },
        )
        .await
        {
            ReplyOutcome::Omitted => BatchReply::Omitted,
            ReplyOutcome::Result(encoded) | ReplyOutcome::Error { encoded, .. } => {
                BatchReply::Encoded(encoded)
            }
            ReplyOutcome::TooLarge => BatchReply::TooLarge,
        }
    }

    async fn collect_batch(
        &self,
        items: Vec<Result<RpcRequest, crate::json::Value>>,
        response_bytes_max: usize,
        stop: &std::cell::Cell<bool>,
    ) -> Result<BatchOutput, ResponseTooLarge> {
        assert!(items.len() <= BATCH_REQUESTS_MAX);
        if items.is_empty() {
            if EMPTY_BATCH_RESPONSE.len() > response_bytes_max {
                return Err(ResponseTooLarge);
            }
            return Ok(BatchOutput::Empty);
        }
        let items_count = items.len();
        let mut pending = items.into_iter();
        let mut slots: [BatchSlot<_>; BLOCK_READ_CONCURRENCY_MAX] =
            std::array::from_fn(|_| BatchSlot::Vacant);
        let mut parts = Vec::with_capacity(items_count);
        let mut used_bytes: usize = 0;
        let mut next_write = 0;

        std::future::poll_fn(|context| {
            let poll_start = next_write;
            for index in poll_start..items_count {
                if next_write - poll_start == BATCH_POLL_ITEMS_MAX {
                    assert!(next_write < items_count);
                    assert_eq!(next_write, items_count - pending.len());
                    assert!(slots.iter().all(|slot| matches!(slot, BatchSlot::Vacant)));
                    context.waker().wake_by_ref();
                    return std::task::Poll::Pending;
                }
                if index - next_write == BLOCK_READ_CONCURRENCY_MAX {
                    break;
                }
                let slot = &mut slots[index % BLOCK_READ_CONCURRENCY_MAX];
                if matches!(slot, BatchSlot::Vacant) {
                    assert_eq!(index, items_count - pending.len());
                    let item = pending.next().expect("index is within the batch");
                    let item_bytes_max = used_bytes
                        .checked_add(1 + BATCH_RESPONSE_END.len())
                        .and_then(|overhead| response_bytes_max.checked_sub(overhead));
                    *slot = match item {
                        Ok(request) => BatchSlot::Running(Box::pin(self.execute_batch_request(
                            request,
                            stop,
                            item_bytes_max,
                        ))),
                        Err(error) => BatchSlot::Ready(match item_bytes_max {
                            Some(limit) => match crate::json::Encoded::from_value(&error, limit) {
                                Ok(encoded) => BatchReply::Encoded(encoded),
                                Err(_) => BatchReply::TooLarge,
                            },
                            None => BatchReply::TooLarge,
                        }),
                    };
                }
                if let BatchSlot::Running(future) = slot {
                    let std::task::Poll::Ready(reply) = future.as_mut().poll(context) else {
                        continue;
                    };
                    *slot = BatchSlot::Ready(reply);
                }
                if index != next_write {
                    continue;
                }
                match std::mem::replace(slot, BatchSlot::Vacant) {
                    BatchSlot::Ready(BatchReply::Omitted) => {}
                    BatchSlot::Ready(BatchReply::Encoded(encoded)) => {
                        let Some(next_used) = used_bytes
                            .checked_add(1)
                            .and_then(|bytes| bytes.checked_add(encoded.len()))
                        else {
                            return std::task::Poll::Ready(Err(ResponseTooLarge));
                        };
                        let Some(total) = next_used.checked_add(BATCH_RESPONSE_END.len()) else {
                            return std::task::Poll::Ready(Err(ResponseTooLarge));
                        };
                        if total > response_bytes_max {
                            return std::task::Poll::Ready(Err(ResponseTooLarge));
                        }
                        used_bytes = next_used;
                        parts.push(encoded);
                    }
                    BatchSlot::Ready(BatchReply::TooLarge) => {
                        return std::task::Poll::Ready(Err(ResponseTooLarge));
                    }
                    BatchSlot::Vacant | BatchSlot::Running(_) => {
                        unreachable!("the head completed before serialization");
                    }
                }
                next_write += 1;
            }

            if next_write < items_count {
                assert!(matches!(
                    slots[next_write % BLOCK_READ_CONCURRENCY_MAX],
                    BatchSlot::Running(_)
                ));
                return std::task::Poll::Pending;
            }
            assert_eq!(pending.len(), 0);
            assert!(slots.iter().all(|slot| matches!(slot, BatchSlot::Vacant)));
            std::task::Poll::Ready(Ok(()))
        })
        .await?;

        if parts.is_empty() {
            return Ok(BatchOutput::NoContent);
        }
        let total_bytes = used_bytes
            .checked_add(BATCH_RESPONSE_END.len())
            .expect("accepted batch parts fit within response_bytes_max");
        assert!(total_bytes <= response_bytes_max);
        Ok(BatchOutput::Parts { parts, total_bytes })
    }

    async fn dispatch(
        &self,
        method: RpcMethod,
        params: Params,
        stop: &std::cell::Cell<bool>,
        target: ReplyTarget,
    ) -> Result<DispatchReply, DispatchError> {
        let value = match method {
            RpcMethod::GetBlockCount => {
                require_no_params(params)?;
                crate::json::Value::unsigned(usize_to_u64(self.chain.snapshot().block_count()))
            }
            RpcMethod::GetBestBlockHash => {
                require_no_params(params)?;
                let hash =
                    crate::chain::hash_display(self.chain.snapshot().best_block_hash()).to_string();
                crate::json::Value::String(hash)
            }
            RpcMethod::GetBlock => return self.get_block(params, target).await,
            RpcMethod::GetBlockFilter => return self.get_block_filter(params, target).await,
            RpcMethod::GetBlockFromPeer => self.get_block_from_peer(params).await?,
            RpcMethod::GetBlockHash => self.get_block_hash(params).await?,
            RpcMethod::GetBlockHeader => self.get_block_header(params).await?,
            RpcMethod::GetBlockStats => return self.get_block_stats(params, target).await,
            RpcMethod::GetBlockchainInfo => {
                require_no_params(params)?;
                self.get_blockchain_info()
            }
            RpcMethod::InvalidateBlock => self.invalidate_block(params).await?,
            RpcMethod::PreciousBlock => self.precious_block(params).await?,
            RpcMethod::PruneBlockchain => self.prune_blockchain(params).await?,
            RpcMethod::ReconsiderBlock => self.reconsider_block(params).await?,
            RpcMethod::VerifyChain => self.verify_chain(params).await?,
            RpcMethod::GetChainStates => {
                require_no_params(params)?;
                self.get_chain_states().await?
            }
            RpcMethod::GetChainTips => {
                require_no_params(params)?;
                self.get_chain_tips()
            }
            RpcMethod::GetChainTxStats => self.get_chain_tx_stats(params).await?,
            RpcMethod::GetDeploymentInfo => self.get_deployment_info(params).await?,
            RpcMethod::GetDescriptorActivity => self.get_descriptor_activity(params).await?,
            RpcMethod::GetDifficulty => {
                require_no_params(params)?;
                self.get_difficulty()
            }
            RpcMethod::GetIndexInfo => self.get_index_info(params)?,
            RpcMethod::GetUtreexoRoots => self.get_utreexo_roots(params).await?,
            RpcMethod::GetMempoolAncestors => self.get_mempool_ancestors(params).await?,
            RpcMethod::GetMempoolCluster => self.get_mempool_cluster(params).await?,
            RpcMethod::GetMempoolDescendants => self.get_mempool_descendants(params).await?,
            RpcMethod::GetMempoolEntry => self.get_mempool_entry(params).await?,
            RpcMethod::GetMempoolFeerateDiagram => {
                require_no_params(params)?;
                self.get_mempool_feerate_diagram().await?
            }
            RpcMethod::GetMempoolInfo => {
                require_no_params(params)?;
                self.get_mempool_info().await?
            }
            RpcMethod::GetOrphanTxs => self.get_orphan_txs(params).await?,
            RpcMethod::GetRawMempool => self.get_raw_mempool(params).await?,
            RpcMethod::ImportMempool => self.import_mempool(params).await?,
            RpcMethod::SaveMempool => {
                require_no_params(params)?;
                self.save_mempool().await?
            }
            RpcMethod::GetTxOut => self.get_tx_out(params).await?,
            RpcMethod::GetTxOutProof => self.get_tx_out_proof(params).await?,
            RpcMethod::GetTxSpendingPrevout => self.get_tx_spending_prevout(params).await?,
            RpcMethod::VerifyTxOutProof => self.verify_tx_out_proof(params).await?,
            RpcMethod::SendRawTransaction => self.send_raw_transaction(params).await?,
            RpcMethod::SignRawTransactionWithKey => {
                self.sign_raw_transaction_with_key(params).await?
            }
            RpcMethod::SubmitPackage => self.submit_package(params).await?,
            RpcMethod::TestMempoolAccept => self.test_mempool_accept(params).await?,
            RpcMethod::EstimateSmartFee => self.estimate_smart_fee(params).await?,
            RpcMethod::GenerateBlock => self.generate_block(params).await?,
            RpcMethod::GenerateToAddress => self.generate_to_address(params).await?,
            RpcMethod::GenerateToDescriptor => self.generate_to_descriptor(params).await?,
            RpcMethod::GetBlockTemplate => {
                return self.get_block_template_in_batch(params, target).await;
            }
            RpcMethod::GetMiningInfo => {
                require_no_params(params)?;
                self.get_mining_info().await?
            }
            RpcMethod::GetNetworkHashPs => self.get_network_hash_ps(params).await?,
            RpcMethod::GetPrioritisedTransactions => {
                require_no_params(params)?;
                self.get_prioritised_transactions().await?
            }
            RpcMethod::PrioritiseTransaction => self.prioritise_transaction(params).await?,
            RpcMethod::SubmitBlock => self.submit_block(params).await?,
            RpcMethod::SubmitHeader => self.submit_header(params).await?,
            RpcMethod::AddNode => self.add_node(params).await?,
            RpcMethod::ClearBanned => {
                require_no_params(params)?;
                self.clear_banned().await?
            }
            RpcMethod::DisconnectNode => self.disconnect_node(params).await?,
            RpcMethod::GetAddedNodeInfo => self.get_added_node_info(params).await?,
            RpcMethod::GetAddrManInfo => {
                require_no_params(params)?;
                self.get_addrman_info().await?
            }
            RpcMethod::GetNetTotals => {
                require_no_params(params)?;
                self.get_net_totals().await?
            }
            RpcMethod::GetNodeAddresses => self.get_node_addresses(params).await?,
            RpcMethod::ListBanned => {
                require_no_params(params)?;
                self.list_banned().await?
            }
            RpcMethod::Ping => {
                require_no_params(params)?;
                self.ping().await?
            }
            RpcMethod::SetBan => self.set_ban(params).await?,
            RpcMethod::SetNetworkActive => self.set_network_active(params).await?,
            RpcMethod::GetNetworkInfo => {
                require_no_params(params)?;
                self.get_network_info()
            }
            RpcMethod::GetConnectionCount => {
                require_no_params(params)?;
                self.get_connection_count()
            }
            RpcMethod::GetPeerInfo => {
                require_no_params(params)?;
                self.get_peer_info()
            }
            RpcMethod::AnalyzePsbt => self.analyze_psbt(params).await?,
            RpcMethod::CombinePsbt => self.combine_psbt(params).await?,
            RpcMethod::CombineRawTransaction => self.combine_raw_transaction(params).await?,
            RpcMethod::ConvertToPsbt => self.convert_to_psbt(params).await?,
            RpcMethod::CreatePsbt => self.create_psbt(params).await?,
            RpcMethod::CreateRawTransaction => self.create_raw_transaction(params).await?,
            RpcMethod::DecodePsbt => self.decode_psbt(params).await?,
            RpcMethod::DescriptorProcessPsbt => self.descriptor_process_psbt(params).await?,
            RpcMethod::FinalizePsbt => self.finalize_psbt(params).await?,
            RpcMethod::JoinPsbts => self.join_psbts(params).await?,
            RpcMethod::UtxoUpdatePsbt => self.utxo_update_psbt(params).await?,
            RpcMethod::GetRawTransaction => {
                return self.get_raw_transaction(params, target).await;
            }
            RpcMethod::DecodeRawTransaction => self.decode_raw_transaction(params).await?,
            RpcMethod::DecodeScript => self.decode_script(params).await?,
            RpcMethod::CreateMultiSig => self.create_multisig(params).await?,
            RpcMethod::DeriveAddresses => self.derive_addresses(params).await?,
            RpcMethod::GetDescriptorInfo => self.get_descriptor_info(params).await?,
            RpcMethod::SignMessageWithPrivkey => self.sign_message_with_privkey(params)?,
            RpcMethod::ValidateAddress => self.validate_address(params)?,
            RpcMethod::VerifyMessage => self.verify_message(params)?,
            RpcMethod::Uptime => {
                require_no_params(params)?;
                self.uptime()
            }
            RpcMethod::GetZmqNotifications => {
                require_no_params(params)?;
                self.get_zmq_notifications()
            }
            RpcMethod::Wait(_)
            | RpcMethod::GetTxOutSetInfo
            | RpcMethod::DumpSwiftSyncHints
            | RpcMethod::DumpTxOutSet
            | RpcMethod::LoadTxOutSet
            | RpcMethod::ScanTxOutSet
            | RpcMethod::ScanBlocks => {
                return Err(RpcError::new(
                    RPC_INVALID_REQUEST,
                    format!("{} is not available in a batch", method.help().name),
                )
                .into());
            }
            RpcMethod::GetMemoryInfo => self.get_memory_info(params)?,
            RpcMethod::GetRpcInfo => {
                require_no_params(params)?;
                self.get_rpc_info()
            }
            RpcMethod::Help => self.help(params)?,
            RpcMethod::Logging => self.logging(params)?,
            RpcMethod::Stop => {
                require_no_params(params)?;
                stop.set(true);
                crate::json::Value::String(String::from(STOP_RESULT))
            }
        };
        encode_reply(&value, target)
    }

    async fn get_block(
        &self,
        params: Params,
        target: ReplyTarget,
    ) -> Result<DispatchReply, DispatchError> {
        let [hash_value, verbosity_value] = take_params(params, &GET_BLOCK_ARGS)?;
        let hash = require_hash_param(hash_value.as_ref(), "blockhash")?;
        let verbosity = parse_block_verbosity(verbosity_value.as_ref())?;
        let network = self.chain.network();
        self.with_block(hash, move |plan| {
            execute_get_block(&plan, network, verbosity, &target)
        })
        .await
    }

    async fn with_block(
        &self,
        hash: bitcoin_hashes::sha256d::Hash,
        execute: impl FnOnce(crate::chain::BlockReadPlan) -> Result<DispatchReply, DispatchError>
        + Send
        + 'static,
    ) -> Result<DispatchReply, DispatchError> {
        let read_slot = self.block_read_slot().await;
        self.with_block_in_slot(hash, read_slot, execute).await
    }

    async fn with_block_by_height(
        &self,
        height: usize,
        execute: impl FnOnce(crate::chain::BlockReadPlan) -> Result<DispatchReply, DispatchError>
        + Send
        + 'static,
    ) -> Result<DispatchReply, DispatchError> {
        let read_slot = self.block_read_slot().await;
        let plan = self
            .chain
            .block_read_plan_by_height(height)
            .await
            .map_err(|_| RpcError::new(RPC_INTERNAL_ERROR, "Chain service unavailable"))?
            .map_err(|error| match error {
                crate::chain::ReadStoredBlockError::NotFound => {
                    RpcError::new(RPC_INVALID_PARAMETER, "Block height out of range")
                }
                other => read_stored_block_error(other),
            })?;
        assert_eq!(plan.info().height, height);
        Self::run_block_plan(plan, read_slot, execute).await
    }

    async fn with_block_in_slot(
        &self,
        hash: bitcoin_hashes::sha256d::Hash,
        read_slot: std::sync::Arc<tokio::sync::OwnedSemaphorePermit>,
        execute: impl FnOnce(crate::chain::BlockReadPlan) -> Result<DispatchReply, DispatchError>
        + Send
        + 'static,
    ) -> Result<DispatchReply, DispatchError> {
        let plan = self
            .chain
            .block_read_plan(hash)
            .await
            .map_err(|_| RpcError::new(RPC_INTERNAL_ERROR, "Chain service unavailable"))?
            .map_err(read_stored_block_error)?;
        assert_eq!(plan.info().hash, hash);
        Self::run_block_plan(plan, read_slot, execute).await
    }

    async fn run_block_plan(
        plan: crate::chain::BlockReadPlan,
        read_slot: std::sync::Arc<tokio::sync::OwnedSemaphorePermit>,
        execute: impl FnOnce(crate::chain::BlockReadPlan) -> Result<DispatchReply, DispatchError>
        + Send
        + 'static,
    ) -> Result<DispatchReply, DispatchError> {
        tokio::task::spawn_blocking(move || {
            let _read_slot = read_slot;
            execute(plan)
        })
        .await
        .map_err(|_| {
            DispatchError::Rpc(read_stored_block_error(
                crate::chain::ReadStoredBlockError::ReadFailed,
            ))
        })?
    }

    async fn get_block_hash(&self, params: Params) -> Result<crate::json::Value, RpcError> {
        let [height_value] = take_params(params, &GET_BLOCK_HASH_ARGS)?;
        let height_value = height_value
            .ok_or_else(|| RpcError::new(RPC_MISC_ERROR, "Missing parameter: height"))?;
        let Some(height) = height_value.as_i64() else {
            return Err(RpcError::new(
                RPC_TYPE_ERROR,
                "JSON value is not an integer as expected",
            ));
        };
        let Ok(height) = usize::try_from(height) else {
            return Err(RpcError::new(
                RPC_INVALID_PARAMETER,
                "Block height out of range",
            ));
        };
        let hash = self
            .chain
            .block_hash(height)
            .await
            .map_err(|_| RpcError::new(RPC_INTERNAL_ERROR, "Chain service unavailable"))?
            .ok_or_else(|| RpcError::new(RPC_INVALID_PARAMETER, "Block height out of range"))?;
        Ok(crate::json::Value::String(
            crate::chain::hash_display(hash).to_string(),
        ))
    }

    async fn prune_blockchain(&self, params: Params) -> Result<crate::json::Value, RpcError> {
        let [height_value] = take_params(params, &PRUNE_BLOCKCHAIN_ARGS)?;
        let height_value = height_value
            .ok_or_else(|| RpcError::new(RPC_MISC_ERROR, "Missing parameter: height"))?;
        let Some(height) = height_value.as_i64() else {
            return Err(RpcError::new(
                RPC_TYPE_ERROR,
                "JSON value is not an integer as expected",
            ));
        };
        let Ok(height) = u64::try_from(height) else {
            return Err(RpcError::new(
                RPC_INVALID_PARAMETER,
                "Negative block height.",
            ));
        };
        let pruned_height = self
            .chain
            .prune_blockchain(height)
            .await
            .map_err(|_| RpcError::new(RPC_INTERNAL_ERROR, "Chain service unavailable"))?
            .map_err(|error| match error {
                crate::chain::PruneBlockchainError::NotPruneMode => RpcError::new(
                    RPC_MISC_ERROR,
                    "Cannot prune blocks because node is not in prune mode.",
                ),
                crate::chain::PruneBlockchainError::AutomaticMode => RpcError::new(
                    RPC_MISC_ERROR,
                    "Cannot prune blocks because node is in automatic pruning mode.",
                ),
                crate::chain::PruneBlockchainError::Storage(_) => {
                    RpcError::new(RPC_INTERNAL_ERROR, "Failed to prune blocks")
                }
            })?;
        Ok(crate::json::Value::unsigned(pruned_height))
    }

    async fn invalidate_block(&self, params: Params) -> Result<crate::json::Value, RpcError> {
        let [hash_value] = take_params(params, &BLOCK_HASH_ONLY_ARGS)?;
        let hash = require_hash_param(hash_value.as_ref(), "blockhash")?;
        let result = self
            .chain
            .invalidate_block(hash)
            .await
            .map_err(chain_unavailable)?;
        let rewound_height = match &result {
            Ok(height) => *height,
            Err(crate::chain::InvalidateBlockError::PersistInvalidBlocks {
                fork_height, ..
            }) => Some(*fork_height),
            Err(_) => None,
        };
        if let Some(fork_height) = rewound_height
            && let Some(controller) = &self.peer_controller
        {
            controller
                .call(|reply| crate::peer_control::Command::RewindPeers { fork_height, reply })
                .await
                .ok_or_else(|| RpcError::new(RPC_INTERNAL_ERROR, "Peer service unavailable"))?;
        }
        result.map_err(|error| match error {
            crate::chain::InvalidateBlockError::NotFound => {
                RpcError::new(RPC_INVALID_ADDRESS_OR_KEY, "Block not found")
            }
            crate::chain::InvalidateBlockError::Genesis => {
                RpcError::new(RPC_MISC_ERROR, "Cannot invalidate genesis block")
            }
            crate::chain::InvalidateBlockError::BelowMinimumChainWork => {
                RpcError::new(RPC_MISC_ERROR, "Cannot invalidate below minimum chain work")
            }
            crate::chain::InvalidateBlockError::SnapshotBacked => RpcError::new(
                RPC_MISC_ERROR,
                "Cannot invalidate below assumeutxo snapshot base height",
            ),
            crate::chain::InvalidateBlockError::Pruned => {
                RpcError::new(RPC_MISC_ERROR, "Cannot invalidate into pruned blocks")
            }
            crate::chain::InvalidateBlockError::CapacityReached => RpcError::new(
                RPC_MISC_ERROR,
                "Invalidated block tracking capacity reached",
            ),
            crate::chain::InvalidateBlockError::Storage(_)
            | crate::chain::InvalidateBlockError::PersistInvalidBlocks { .. } => {
                RpcError::new(RPC_INTERNAL_ERROR, "Failed to invalidate block")
            }
        })?;
        Ok(crate::json::Value::Null)
    }

    async fn reconsider_block(&self, params: Params) -> Result<crate::json::Value, RpcError> {
        let [hash_value] = take_params(params, &BLOCK_HASH_ONLY_ARGS)?;
        let hash = require_hash_param(hash_value.as_ref(), "blockhash")?;
        self.chain
            .reconsider_block(hash)
            .await
            .map_err(chain_unavailable)?
            .map_err(|error| match error {
                crate::chain::ReconsiderBlockError::NotFound => {
                    RpcError::new(RPC_INVALID_ADDRESS_OR_KEY, "Block not found")
                }
                crate::chain::ReconsiderBlockError::Storage(_) => {
                    RpcError::new(RPC_INTERNAL_ERROR, "Failed to reconsider block")
                }
            })?;
        Ok(crate::json::Value::Null)
    }

    async fn precious_block(&self, params: Params) -> Result<crate::json::Value, RpcError> {
        let [hash_value] = take_params(params, &BLOCK_HASH_ONLY_ARGS)?;
        let hash = require_hash_param(hash_value.as_ref(), "blockhash")?;
        self.chain
            .precious_block(hash)
            .await
            .map_err(chain_unavailable)?;
        Ok(crate::json::Value::Null)
    }

    async fn verify_chain(&self, params: Params) -> Result<crate::json::Value, RpcError> {
        let [check_level_value, num_blocks_value] = take_params(params, &VERIFY_CHAIN_ARGS)?;
        let check_level = match check_level_value {
            None | Some(crate::json::Value::Null) => crate::chain::VerifyChainLevel::DEFAULT,
            Some(value) => {
                let raw = if let Some(unsigned) = value.as_u64() {
                    u8::try_from(unsigned).ok()
                } else if value.as_i64().is_some() {
                    None
                } else {
                    return Err(RpcError::new(
                        RPC_TYPE_ERROR,
                        "JSON value is not an integer as expected",
                    ));
                };
                let Some(level) = raw.and_then(crate::chain::VerifyChainLevel::new) else {
                    return Err(RpcError::new(
                        RPC_INVALID_PARAMETER,
                        "checklevel out of range",
                    ));
                };
                level
            }
        };
        let num_blocks = match num_blocks_value {
            None | Some(crate::json::Value::Null) => crate::chain::VerifyChainBlocks::DEFAULT,
            Some(value) => {
                let raw = if let Some(unsigned) = value.as_u64() {
                    usize::try_from(unsigned).ok()
                } else if value.as_i64().is_some() {
                    None
                } else {
                    return Err(RpcError::new(
                        RPC_TYPE_ERROR,
                        "JSON value is not an integer as expected",
                    ));
                };
                let Some(count) = raw else {
                    return Err(RpcError::new(RPC_INVALID_PARAMETER, "nblocks out of range"));
                };
                crate::chain::VerifyChainBlocks::from_count(count)
            }
        };
        let verified = self
            .chain
            .verify_chain(check_level, num_blocks)
            .await
            .map_err(chain_unavailable)?;
        Ok(crate::json::Value::Bool(verified))
    }

    async fn get_block_from_peer(&self, params: Params) -> Result<crate::json::Value, RpcError> {
        let [hash_value, peer_id_value] = take_params(params, &GET_BLOCK_FROM_PEER_ARGS)?;
        let block_hash = require_hash_param(hash_value.as_ref(), "blockhash")?;
        let peer_id_value = peer_id_value
            .ok_or_else(|| RpcError::new(RPC_MISC_ERROR, "Missing parameter: peer_id"))?;
        let peer_id_u64 = if let Some(unsigned) = peer_id_value.as_u64() {
            Some(unsigned)
        } else if peer_id_value.as_i64().is_some() {
            None
        } else {
            return Err(RpcError::new(
                RPC_TYPE_ERROR,
                "JSON value is not an integer as expected",
            ));
        };
        let Some(header_info) = self
            .chain
            .header_info(block_hash)
            .await
            .map_err(chain_unavailable)?
        else {
            return Err(RpcError::new(RPC_MISC_ERROR, "Block header missing"));
        };
        let read_plan = self
            .chain
            .block_read_plan(block_hash)
            .await
            .map_err(chain_unavailable)?;
        match read_plan {
            Ok(_) => {
                return Err(RpcError::new(RPC_MISC_ERROR, "Block already downloaded"));
            }
            Err(crate::chain::ReadStoredBlockError::NoDatadir)
                if matches!(
                    header_info.status,
                    crate::chain::HeaderStatus::Connected { .. }
                ) =>
            {
                return Err(RpcError::new(RPC_MISC_ERROR, "Block already downloaded"));
            }
            Err(crate::chain::ReadStoredBlockError::Pruned) => {
                return Err(RpcError::new(RPC_MISC_ERROR, "Cannot fetch pruned block"));
            }
            Err(crate::chain::ReadStoredBlockError::NotFound) => {
                return Err(RpcError::new(RPC_MISC_ERROR, "Block header missing"));
            }
            Err(
                crate::chain::ReadStoredBlockError::NotStored
                | crate::chain::ReadStoredBlockError::NoDatadir
                | crate::chain::ReadStoredBlockError::ReadFailed,
            ) => {}
        }
        let Some(peer_id_u64) = peer_id_u64 else {
            return Err(RpcError::new(RPC_MISC_ERROR, "Peer does not exist"));
        };
        let Some(controller) = &self.peer_controller else {
            return Err(RpcError::new(RPC_MISC_ERROR, "Peer does not exist"));
        };
        let peer_id = crate::peer_manager::PeerId::new(peer_id_u64);
        let outcome = controller
            .call(|reply| crate::peer_control::Command::GetBlockFromPeer {
                block_hash,
                peer_id,
                reply,
            })
            .await
            .ok_or_else(|| RpcError::new(RPC_INTERNAL_ERROR, "Peer service unavailable"))?;
        match outcome {
            Ok(()) => Ok(crate::json::Value::Object(Vec::new())),
            Err(crate::peer_control::GetBlockFromPeerError::PeerNotFound) => {
                Err(RpcError::new(RPC_MISC_ERROR, "Peer does not exist"))
            }
            Err(crate::peer_control::GetBlockFromPeerError::PeerNotReady) => Err(RpcError::new(
                RPC_MISC_ERROR,
                "Peer is not ready to serve blocks",
            )),
            Err(crate::peer_control::GetBlockFromPeerError::HeaderMissing) => {
                Err(RpcError::new(RPC_MISC_ERROR, "Block header missing"))
            }
            Err(crate::peer_control::GetBlockFromPeerError::AlreadyDownloaded) => {
                Err(RpcError::new(RPC_MISC_ERROR, "Block already downloaded"))
            }
            Err(crate::peer_control::GetBlockFromPeerError::AlreadyRequested) => Err(
                RpcError::new(RPC_MISC_ERROR, "In-flight block request already exists"),
            ),
            Err(crate::peer_control::GetBlockFromPeerError::OutOfWindow) => Err(RpcError::new(
                RPC_MISC_ERROR,
                "Block height is outside the active download window",
            )),
            Err(crate::peer_control::GetBlockFromPeerError::TooManyRequests) => Err(RpcError::new(
                RPC_MISC_ERROR,
                "Too many in-flight block requests for peer",
            )),
            Err(crate::peer_control::GetBlockFromPeerError::SendFailed) => Err(RpcError::new(
                RPC_MISC_ERROR,
                "Failed to request block from peer",
            )),
        }
    }

    async fn submit_block(&self, params: Params) -> Result<crate::json::Value, RpcError> {
        let [hex_value, _] = take_params(params, &SUBMIT_BLOCK_ARGS)?;
        let Some(hex_value) = hex_value else {
            return Err(RpcError::new(RPC_MISC_ERROR, "Missing parameter: hexdata"));
        };
        let block = run_blocking(move || {
            let hex = parse_str_param(&hex_value)?;
            hex_bytes(hex)
                .and_then(|raw| crate::block::Block::decode_exact(&raw))
                .ok_or_else(|| RpcError::new(RPC_DESERIALIZATION_ERROR, "Block decode failed"))
        })
        .await??;
        let prev_height = self
            .chain
            .header_info(block.header.prev)
            .await
            .map_err(chain_unavailable)?
            .map(|info| info.height);
        let segwit_height = self.chain.network().segwit_height();
        let has_segwit = prev_height.is_none_or(|prev_height| prev_height + 1 >= segwit_height);
        let raw = run_blocking(move || {
            let mut block = block;
            if has_segwit {
                crate::mining::fill_witness_reserved_value(&mut block);
            }
            crate::mining::encode_block(&block)
        })
        .await?;
        let payload = crate::submission::SubmissionPayload::Block(raw);
        Ok(match self.submit(payload).await? {
            Ok(()) => crate::json::Value::Null,
            Err(reject) => crate::json::Value::String(reject.to_string()),
        })
    }

    async fn generate_to_address(&self, params: Params) -> Result<crate::json::Value, RpcError> {
        self.require_regtest()?;
        let [blocks_value, address_value, tries_value] =
            take_params(params, &GENERATE_TO_ADDRESS_ARGS)?;
        let (blocks_count, address_text, tries_max) = parse_generate_params(
            blocks_value,
            address_value,
            tries_value,
            "nblocks",
            "address",
        )?;
        let script_pubkey = crate::address::regtest_script_pubkey(&address_text)
            .ok_or_else(|| RpcError::new(RPC_INVALID_ADDRESS_OR_KEY, "Error: Invalid address"))?;
        let request = GenerateBlocksRequest::new(blocks_count, tries_max, script_pubkey);

        self.generate_to_script(request).await
    }

    async fn generate_to_descriptor(&self, params: Params) -> Result<crate::json::Value, RpcError> {
        self.require_regtest()?;
        let [blocks_value, descriptor_value, tries_value] =
            take_params(params, &GENERATE_TO_DESCRIPTOR_ARGS)?;
        let (blocks_count, descriptor_text, tries_max) = parse_generate_params(
            blocks_value,
            descriptor_value,
            tries_value,
            "num_blocks",
            "descriptor",
        )?;
        let script_pubkey =
            run_blocking(move || descriptor_script_pubkey(&descriptor_text)).await??;
        let request = GenerateBlocksRequest::new(blocks_count, tries_max, script_pubkey);

        self.generate_to_script(request).await
    }

    async fn generate_to_script(
        &self,
        request: GenerateBlocksRequest,
    ) -> Result<crate::json::Value, RpcError> {
        assert_eq!(self.chain.network(), crate::chainparams::Network::Regtest);
        assert!(request.blocks_count <= GENERATE_BLOCKS_MAX);
        assert!(request.tries_max <= GENERATE_TRIES_MAX);
        assert!(!request.script_pubkey.is_empty());
        assert!(request.script_pubkey.len() <= crate::script::SCRIPT_SIZE_MAX);
        let _generating = self.generating.lock().await;
        let clock = crate::net::clock();
        let base = self.mining_base_at(clock).await?;
        let mined = run_blocking(move || {
            let mut base = base;
            let mut tries = request.tries_max;
            let mut raw_blocks = Vec::with_capacity(request.blocks_count);
            let mut hashes = Vec::with_capacity(request.blocks_count);
            for _ in 0..request.blocks_count {
                let template =
                    crate::mining::Template::new(base, request.script_pubkey.clone(), Vec::new());
                let Some(block) = template.mine(crate::transaction::Amount::ZERO, &mut tries)
                else {
                    break;
                };
                base = base.advance_regtest(&block.header, clock);
                hashes.push(crate::json::Value::String(
                    crate::chain::hash_display(block.header.hash()).to_string(),
                ));
                raw_blocks.push(crate::mining::encode_block(&block));
            }
            assert_eq!(raw_blocks.len(), hashes.len());
            assert!(raw_blocks.len() <= request.blocks_count);
            crate::submission::RawBranch::new(raw_blocks).map(|branch| (branch, hashes))
        })
        .await?;
        let Some((branch, hashes)) = mined else {
            return Ok(crate::json::Value::Array(Vec::new()));
        };
        self.submit_generated(crate::submission::SubmissionPayload::Branch(branch))
            .await?;
        Ok(crate::json::Value::Array(hashes))
    }

    async fn generate_block(&self, params: Params) -> Result<crate::json::Value, RpcError> {
        self.require_regtest()?;
        let [output_value, transactions_value, submit_value] =
            take_params(params, &GENERATE_BLOCK_ARGS)?;
        let output = output_value
            .ok_or_else(|| RpcError::new(RPC_MISC_ERROR, "Missing parameter: output"))?;
        let transactions = transactions_value
            .ok_or_else(|| RpcError::new(RPC_MISC_ERROR, "Missing parameter: transactions"))?;
        let submit = match submit_value.filter(|value| !value.is_null()) {
            None => true,
            Some(value) => value.as_bool().ok_or_else(|| {
                RpcError::new(RPC_TYPE_ERROR, "JSON value is not a boolean as expected")
            })?,
        };
        let output_text = into_str_param(output)?;
        let script_pubkey = run_blocking(move || output_script_pubkey(&output_text)).await??;
        assert!(!script_pubkey.is_empty());
        assert!(script_pubkey.len() <= crate::script::SCRIPT_SIZE_MAX);
        let transactions = self.listed_transactions(transactions).await?;
        let has_transactions = !transactions.is_empty();

        let _generating = self.generating.lock().await;
        let base = self.mining_base().await?;
        let template = std::sync::Arc::new(crate::mining::Template::new(
            base,
            script_pubkey,
            transactions,
        ));
        let mut block = mine_template(&template, crate::transaction::Amount::ZERO).await?;
        if has_transactions || !submit {
            let fees = self.block_fees(&block).await?;
            if fees != crate::transaction::Amount::ZERO {
                block = mine_template(&template, fees).await?;
                let checked = self.block_fees(&block).await?;
                assert_eq!(checked, fees);
            }
        }
        let hash = crate::chain::hash_display(block.header.hash()).to_string();
        let mut entries = vec![(String::from("hash"), crate::json::Value::String(hash))];
        if submit {
            let raw = crate::mining::encode_block(&block);
            self.submit_generated(crate::submission::SubmissionPayload::Block(raw))
                .await?;
        } else {
            entries.push((
                String::from("hex"),
                crate::json::Value::String(hex_lower(&crate::mining::encode_block(&block))),
            ));
        }
        Ok(crate::json::Value::Object(entries))
    }

    async fn listed_transactions(
        &self,
        value: crate::json::Value,
    ) -> Result<Vec<crate::transaction::Transaction>, RpcError> {
        let listed = run_blocking(move || listed_transactions(&value)).await??;
        let mut transactions = Vec::with_capacity(listed.len());
        for item in listed {
            transactions.push(match item {
                ListedTransaction::Raw(transaction) => transaction,
                ListedTransaction::Id(txid) => {
                    let raw = self
                        .chain
                        .raw_mempool_transaction(txid)
                        .await
                        .map_err(chain_unavailable)?;
                    raw.and_then(|raw| crate::transaction::Transaction::decode(&mut &*raw).ok())
                        .ok_or_else(|| {
                            let txid = crate::chain::hash_display(txid);
                            RpcError::new(
                                RPC_INVALID_ADDRESS_OR_KEY,
                                format!("Transaction {txid} not in mempool."),
                            )
                        })?
                }
            });
        }
        Ok(transactions)
    }

    fn require_regtest(&self) -> Result<(), RpcError> {
        if self.chain.network() == crate::chainparams::Network::Regtest {
            Ok(())
        } else {
            Err(RpcError::new(
                RPC_MISC_ERROR,
                "Block generation is available on regtest only",
            ))
        }
    }

    async fn mining_base(&self) -> Result<crate::chain::MiningBase, RpcError> {
        self.mining_base_at(crate::net::clock()).await
    }

    async fn mining_base_at(&self, clock: u64) -> Result<crate::chain::MiningBase, RpcError> {
        self.chain
            .mining_base(clock)
            .await
            .map_err(chain_unavailable)
    }

    async fn block_fees(
        &self,
        block: &crate::block::Block,
    ) -> Result<crate::transaction::Amount, RpcError> {
        let raw = crate::mining::encode_block(block);
        match self
            .chain
            .check_block_on_tip(raw, crate::net::clock())
            .await
            .map_err(chain_unavailable)?
        {
            Ok(fees) => Ok(fees),
            Err(crate::submission::SubmitError::Reject(reject)) => Err(RpcError::new(
                RPC_VERIFY_ERROR,
                format!("TestBlockValidity failed: {reject}"),
            )),
            Err(crate::submission::SubmitError::Storage(error)) => Err(RpcError::new(
                RPC_INTERNAL_ERROR,
                format!("Block check failed: {error}"),
            )),
        }
    }

    async fn submit(
        &self,
        payload: crate::submission::SubmissionPayload,
    ) -> Result<crate::submission::SubmitReply, RpcError> {
        let unavailable = || RpcError::new(RPC_INTERNAL_ERROR, "Block submission is unavailable");
        let submitter = self.submitter.as_ref().ok_or_else(unavailable)?;
        submitter.submit(payload).await.ok_or_else(unavailable)
    }

    async fn submit_generated(
        &self,
        payload: crate::submission::SubmissionPayload,
    ) -> Result<(), RpcError> {
        self.submit(payload).await?.map_err(|reject| {
            RpcError::new(
                RPC_INTERNAL_ERROR,
                format!("ProcessNewBlock, block not accepted: {reject}"),
            )
        })
    }

    async fn get_block_header(&self, params: Params) -> Result<crate::json::Value, RpcError> {
        let [hash_value, verbose_value] = take_params(params, &GET_BLOCK_HEADER_ARGS)?;
        let hash = require_hash_param(hash_value.as_ref(), "blockhash")?;
        let verbose = match verbose_value {
            None => true,
            Some(value) if value.is_null() => true,
            Some(value) => value.as_bool().ok_or_else(|| {
                RpcError::new(RPC_TYPE_ERROR, "JSON value is not a boolean as expected")
            })?,
        };
        if verbose {
            let info = self
                .chain
                .header_info(hash)
                .await
                .map_err(|_| RpcError::new(RPC_INTERNAL_ERROR, "Chain service unavailable"))?
                .ok_or_else(|| RpcError::new(RPC_INVALID_ADDRESS_OR_KEY, "Block not found"))?;
            Ok(crate::json::Value::Object(header_fields(info)))
        } else {
            let header = self
                .chain
                .header(hash)
                .await
                .map_err(|_| RpcError::new(RPC_INTERNAL_ERROR, "Chain service unavailable"))?
                .ok_or_else(|| RpcError::new(RPC_INVALID_ADDRESS_OR_KEY, "Block not found"))?;
            Ok(crate::json::Value::String(hex_lower(&header.to_bytes())))
        }
    }

    fn get_blockchain_info(&self) -> crate::json::Value {
        let info = self.chain.snapshot().blockchain_info(crate::net::clock());
        let mut fields = vec![
            (
                String::from("chain"),
                crate::json::Value::String(String::from(info.network.rpc_chain_name())),
            ),
            (
                String::from("blocks"),
                crate::json::Value::unsigned(usize_to_u64(info.blocks)),
            ),
            (
                String::from("headers"),
                crate::json::Value::unsigned(usize_to_u64(info.headers)),
            ),
            (
                String::from("bestblockhash"),
                crate::json::Value::String(
                    crate::chain::hash_display(info.best_block_hash).to_string(),
                ),
            ),
            (
                String::from("bits"),
                crate::json::Value::String(format!("{:08x}", info.bits)),
            ),
            (
                String::from("target"),
                crate::json::Value::String(hex_lower(&info.target)),
            ),
            (
                String::from("difficulty"),
                crate::json::Value::float(crate::pow::difficulty(info.bits)),
            ),
            (
                String::from("time"),
                crate::json::Value::unsigned(u64::from(info.time)),
            ),
            (
                String::from("mediantime"),
                crate::json::Value::unsigned(u64::from(info.median_time)),
            ),
            (
                String::from("verificationprogress"),
                crate::json::Value::float(info.verification_progress),
            ),
            (
                String::from("initialblockdownload"),
                crate::json::Value::Bool(info.initial_block_download),
            ),
            (
                String::from("chainwork"),
                crate::json::Value::String(info.chain_work.to_string()),
            ),
            (
                String::from("size_on_disk"),
                crate::json::Value::unsigned(info.size_on_disk),
            ),
            (
                String::from("pruned"),
                crate::json::Value::Bool(info.prune.is_some()),
            ),
        ];
        if let Some(prune) = info.prune {
            let pruneheight = if prune.prune_height == 0 {
                0
            } else {
                prune.prune_height.saturating_add(1)
            };
            fields.push((
                String::from("pruneheight"),
                crate::json::Value::unsigned(pruneheight),
            ));
            fields.push((
                String::from("automatic_pruning"),
                crate::json::Value::Bool(prune.target_bytes.is_some()),
            ));
            if let Some(target_size) = prune.target_bytes {
                fields.push((
                    String::from("prune_target_size"),
                    crate::json::Value::unsigned(target_size),
                ));
            }
        }
        if let Some(challenge) = info.network.signet_challenge() {
            fields.push((
                String::from("signet_challenge"),
                crate::json::Value::String(hex_lower(challenge.as_slice())),
            ));
        }
        fields.push((
            String::from("warnings"),
            crate::json::Value::Array(self.warnings(&self.peers())),
        ));
        crate::json::Value::Object(fields)
    }

    fn get_chain_tips(&self) -> crate::json::Value {
        let tips = self.chain.snapshot().chain_tips();
        let mut items = Vec::with_capacity(2 + crate::chain::INVALID_TIPS_MAX);
        if let Some(headers_only) = tips.headers_only {
            items.push(chain_tip_json(
                headers_only.height,
                headers_only.hash,
                headers_only.branch_len.get(),
                "headers-only",
            ));
        }
        items.push(chain_tip_json(
            tips.active.height,
            tips.active.hash,
            0,
            "active",
        ));
        for invalid in tips.invalid.iter() {
            items.push(chain_tip_json(
                invalid.height,
                invalid.hash,
                invalid.branch_len.get(),
                "invalid",
            ));
        }
        crate::json::Value::Array(items)
    }

    fn get_difficulty(&self) -> crate::json::Value {
        crate::json::Value::float(crate::pow::difficulty(self.chain.snapshot().tip_bits()))
    }

    fn get_index_info(&self, params: Params) -> Result<crate::json::Value, RpcError> {
        assert!(self.indexes.txindex || !self.indexes.electrumindex);
        let [index_name_value] = take_params(params, &GET_INDEX_INFO_ARGS)?;
        let selection = match optional_str_param(index_name_value.as_ref())? {
            None | Some("") => {
                if !crate::index::RpcIndex::ALL
                    .into_iter()
                    .any(|index| index.is_enabled(self.indexes))
                {
                    return Ok(crate::json::Value::Object(Vec::new()));
                }
                RpcIndexSelection::All
            }
            Some(name) => {
                let Some(index) = crate::index::RpcIndex::from_name(name) else {
                    return Ok(crate::json::Value::Object(Vec::new()));
                };
                if !index.is_enabled(self.indexes) {
                    return Ok(crate::json::Value::Object(Vec::new()));
                }
                RpcIndexSelection::One(index)
            }
        };
        let (block_count, heights) = self
            .chain
            .index_status()
            .map_err(|_| RpcError::new(RPC_INTERNAL_ERROR, "Chain service unavailable"))?;
        let entry_for = |index: crate::index::RpcIndex| {
            let best_height = match index {
                crate::index::RpcIndex::TxIndex => {
                    heights.txpos.zip(heights.txid).map(|(pos, id)| pos.min(id))
                }
                crate::index::RpcIndex::BasicBlockFilter => heights.blockfilter,
                crate::index::RpcIndex::ElectrumIndex => heights.electrum,
            };
            (
                String::from(index.name()),
                index_info_entry(best_height, block_count),
            )
        };
        let entries = match selection {
            RpcIndexSelection::All => {
                let mut entries = Vec::with_capacity(crate::index::RpcIndex::COUNT);
                for index in crate::index::RpcIndex::ALL {
                    if index.is_enabled(self.indexes) {
                        entries.push(entry_for(index));
                    }
                }
                entries
            }
            RpcIndexSelection::One(index) => vec![entry_for(index)],
        };
        assert!(!entries.is_empty());
        assert!(entries.len() <= crate::index::RpcIndex::COUNT);
        Ok(crate::json::Value::Object(entries))
    }

    async fn get_utreexo_roots(&self, params: Params) -> Result<crate::json::Value, RpcError> {
        let [height_value] = take_params(params, &GET_UTREEXO_ROOTS_ARGS)?;
        let height = match height_value {
            None | Some(crate::json::Value::Null) => None,
            Some(value) => {
                let Some(raw) = value.as_i64() else {
                    return Err(RpcError::new(
                        RPC_TYPE_ERROR,
                        "JSON value is not an integer as expected",
                    ));
                };
                let Ok(parsed) = u32::try_from(raw) else {
                    return Err(RpcError::new(
                        RPC_INVALID_PARAMETER,
                        "Block height out of range",
                    ));
                };
                Some(parsed)
            }
        };
        let Some(bridge) = &self.utreexo_bridge else {
            return Err(RpcError::new(
                RPC_MISC_ERROR,
                "Utreexo bridge is not enabled (start with --utreexobridge)",
            ));
        };
        let roots = bridge.roots_at(height).await.map_err(|error| match error {
            crate::utreexo_bridge::UtreexoBridgeQueryError::HeightAboveTip { .. }
            | crate::utreexo_bridge::UtreexoBridgeQueryError::HeightOutsideUndoHistory { .. } => {
                RpcError::new(RPC_INVALID_PARAMETER, error.to_string())
            }
            crate::utreexo_bridge::UtreexoBridgeQueryError::Stopped(_) => {
                RpcError::new(RPC_MISC_ERROR, error.to_string())
            }
            crate::utreexo_bridge::UtreexoBridgeQueryError::Unavailable
            | crate::utreexo_bridge::UtreexoBridgeQueryError::Storage(_) => {
                RpcError::new(RPC_INTERNAL_ERROR, error.to_string())
            }
        })?;
        let roots_json: Vec<crate::json::Value> = roots
            .roots
            .into_iter()
            .map(|root| {
                crate::json::Value::String(crate::utreexo_bridge::format_utreexo_root_hex(root))
            })
            .collect();
        Ok(crate::json::Value::Object(vec![
            (
                String::from("height"),
                crate::json::Value::unsigned(u64::from(roots.height)),
            ),
            (
                String::from("blockhash"),
                crate::json::Value::String(
                    crate::chain::hash_display(roots.block_hash).to_string(),
                ),
            ),
            (
                String::from("num_leaves"),
                crate::json::Value::unsigned(roots.num_leaves),
            ),
            (String::from("roots"), crate::json::Value::Array(roots_json)),
        ]))
    }

    async fn get_block_filter(
        &self,
        params: Params,
        target: ReplyTarget,
    ) -> Result<DispatchReply, DispatchError> {
        let [hash_value, filtertype_value] = take_params(params, &GET_BLOCK_FILTER_ARGS)?;
        let hash = require_hash_param(hash_value.as_ref(), "blockhash")?;
        let filtertype = optional_str_param(filtertype_value.as_ref())?.unwrap_or("basic");
        if filtertype != "basic" {
            return Err(RpcError::new(RPC_INVALID_ADDRESS_OR_KEY, "Unknown filtertype").into());
        }
        if !self.indexes.blockfilterindex {
            return Err(
                RpcError::new(RPC_MISC_ERROR, "Index is not enabled for filtertype basic").into(),
            );
        }
        let read_slot = self.block_read_slot().await;
        self.chain
            .read_filter_by_hash(hash, read_slot, move |stored| {
                encode_block_filter(stored, &target)
            })
            .await
            .map_err(|_| RpcError::new(RPC_INTERNAL_ERROR, "Chain service unavailable"))?
            .map_err(index_error)?
    }

    async fn block_read_slot(&self) -> std::sync::Arc<tokio::sync::OwnedSemaphorePermit> {
        let permit = self
            .block_reads
            .clone()
            .acquire_owned()
            .await
            .expect("the block read semaphore is never closed");
        std::sync::Arc::new(permit)
    }

    async fn get_raw_transaction(
        &self,
        params: Params,
        target: ReplyTarget,
    ) -> Result<DispatchReply, DispatchError> {
        let [txid_value, verbosity_value, blockhash_value] =
            take_params(params, &GET_RAW_TRANSACTION_ARGS)?;
        let txid = require_hash_param(txid_value.as_ref(), "txid")?;
        let verbosity = parse_transaction_verbosity(verbosity_value.as_ref())?;
        let blockhash = optional_str_param(blockhash_value.as_ref())?
            .map(parse_display_hash)
            .transpose()?;

        let network = self.chain.network();
        if txid.as_byte_array() == &network.genesis().merkle_root {
            return Err(RpcError::new(
                RPC_INVALID_ADDRESS_OR_KEY,
                "The genesis block coinbase is not considered an ordinary transaction and cannot be retrieved",
            )
            .into());
        }
        if let Some(blockhash) = blockhash {
            return match verbosity {
                RawTransactionVerbosity::Summary(verbosity) => {
                    self.get_raw_transaction_in_block(blockhash, txid, verbosity, target)
                        .await
                }
                RawTransactionVerbosity::FeeAndPrevouts => {
                    self.with_block(blockhash, move |plan| {
                        let source = TransactionSource::Explicit;
                        execute_get_raw_transaction_details(&plan, network, txid, source, target)
                    })
                    .await
                }
            };
        }

        match verbosity {
            RawTransactionVerbosity::Summary(verbosity) => {
                let unconfirmed = self
                    .chain
                    .raw_mempool_transaction(txid)
                    .await
                    .map_err(chain_unavailable)?;
                if let Some(raw) = unconfirmed {
                    return run_blocking(move || {
                        encode_mempool_transaction(&raw, verbosity, &target)
                    })
                    .await?;
                }
            }
            RawTransactionVerbosity::FeeAndPrevouts => {
                let unconfirmed = self
                    .chain
                    .raw_mempool_transaction_with_coins(txid)
                    .await
                    .map_err(chain_unavailable)?
                    .map_err(utxo::read_error)?;
                if let Some(transaction) = unconfirmed {
                    return run_blocking(move || {
                        let value =
                            block_details::mempool_transaction_json(transaction, network)
                                .map_err(|message| RpcError::new(RPC_INTERNAL_ERROR, message))?;
                        encode_reply(&value, target)
                    })
                    .await?;
                }
            }
        }

        if !self.indexes.txindex {
            return Err(RpcError::new(
                RPC_INVALID_ADDRESS_OR_KEY,
                "No such mempool transaction. Use --txindex or provide a block hash to enable blockchain transaction queries.",
            )
            .into());
        }
        let read_slot = self.block_read_slot().await;
        match verbosity {
            RawTransactionVerbosity::Summary(verbosity) => self
                .chain
                .read_indexed_transaction(txid, read_slot, move |indexed| {
                    let source = TransactionSource::Indexed;
                    encode_indexed_transaction(&indexed, source, verbosity, &target)
                })
                .await
                .map_err(|_| RpcError::new(RPC_INTERNAL_ERROR, "Chain service unavailable"))?
                .map_err(index_error)?,
            RawTransactionVerbosity::FeeAndPrevouts => {
                let plan = self
                    .chain
                    .indexed_block_read_plan(txid, std::sync::Arc::clone(&read_slot))
                    .await
                    .map_err(chain_unavailable)?
                    .map_err(index_error)?;
                run_blocking(move || {
                    let _read_slot = read_slot;
                    let source = TransactionSource::Indexed;
                    execute_get_raw_transaction_details(&plan, network, txid, source, target)
                })
                .await?
            }
        }
    }

    async fn get_raw_transaction_in_block(
        &self,
        blockhash: bitcoin_hashes::sha256d::Hash,
        txid: bitcoin_hashes::sha256d::Hash,
        verbosity: Verbosity,
        target: ReplyTarget,
    ) -> Result<DispatchReply, DispatchError> {
        let read_slot = self.block_read_slot().await;
        if self.indexes.txindex {
            let index_slot = std::sync::Arc::clone(&read_slot);
            let index_target = target.clone();
            let lookup = self
                .chain
                .read_indexed_transaction_in_block(blockhash, txid, index_slot, move |indexed| {
                    let source = TransactionSource::Explicit;
                    encode_indexed_transaction(&indexed, source, verbosity, &index_target)
                })
                .await
                .map_err(chain_unavailable)?;
            match lookup {
                crate::chain::BlockTransactionLookup::Found(reply) => return reply,
                crate::chain::BlockTransactionLookup::Missing => {
                    return Err(transaction_not_in_block().into());
                }
                crate::chain::BlockTransactionLookup::Unavailable => {}
            }
        }
        self.with_block_in_slot(blockhash, read_slot, move |plan| {
            execute_get_raw_transaction(plan, txid, verbosity, &target)
        })
        .await
    }

    fn get_connection_count(&self) -> crate::json::Value {
        crate::json::Value::unsigned(usize_to_u64(self.peers().len()))
    }

    fn get_network_info(&self) -> crate::json::Value {
        let peers = self.peers();
        let connections = usize_to_u64(peers.len());
        let connections_in = usize_to_u64(peers.iter().filter(|peer| peer.is_inbound()).count());
        let connections_out = connections - connections_in;
        let warnings = self.warnings(&peers);
        let chain_snapshot = self.chain.snapshot();
        let utreexo_services = crate::utreexo_bridge::UtreexoBridgeHandle::advertised_service_flags(
            self.utreexo_bridge.as_ref(),
            &chain_snapshot,
            !self.local_addresses.is_empty(),
        );
        let local_services = self.local_services.with(utreexo_services);
        let local_addresses = self
            .local_addresses
            .snapshot()
            .into_iter()
            .map(|entry| {
                crate::json::Value::Object(vec![
                    (
                        String::from("address"),
                        crate::json::Value::String(entry.addr.addr().to_string()),
                    ),
                    (
                        String::from("port"),
                        crate::json::Value::unsigned(u64::from(entry.addr.port())),
                    ),
                    (
                        String::from("score"),
                        crate::json::Value::unsigned(entry.score.as_u64()),
                    ),
                ])
            })
            .collect();
        let networks = [
            (
                "ipv4",
                self.proxy
                    .is_network_limited(crate::addr_relay::AddrNetwork::Ipv4),
                self.proxy
                    .is_network_reachable(crate::addr_relay::AddrNetwork::Ipv4),
                self.proxy
                    .network_proxy(crate::addr_relay::AddrNetwork::Ipv4),
            ),
            (
                "ipv6",
                self.proxy
                    .is_network_limited(crate::addr_relay::AddrNetwork::Ipv6),
                self.proxy
                    .is_network_reachable(crate::addr_relay::AddrNetwork::Ipv6),
                self.proxy
                    .network_proxy(crate::addr_relay::AddrNetwork::Ipv6),
            ),
            (
                "onion",
                self.proxy
                    .is_network_limited(crate::addr_relay::AddrNetwork::Onion),
                self.proxy
                    .is_network_reachable(crate::addr_relay::AddrNetwork::Onion),
                self.proxy
                    .network_proxy(crate::addr_relay::AddrNetwork::Onion),
            ),
            ("i2p", true, false, None),
            ("cjdns", true, false, None),
        ]
        .into_iter()
        .map(|(name, limited, reachable, proxy)| {
            let proxy_str = proxy.map(|addr| addr.to_string()).unwrap_or_default();
            let randomize = proxy.is_some();
            crate::json::Value::Object(vec![
                (
                    String::from("name"),
                    crate::json::Value::String(String::from(name)),
                ),
                (String::from("limited"), crate::json::Value::Bool(limited)),
                (
                    String::from("reachable"),
                    crate::json::Value::Bool(reachable),
                ),
                (String::from("proxy"), crate::json::Value::String(proxy_str)),
                (
                    String::from("proxy_randomize_credentials"),
                    crate::json::Value::Bool(randomize),
                ),
            ])
        })
        .collect();
        crate::json::Value::Object(vec![
            (
                String::from("version"),
                crate::json::Value::unsigned(CORE_COMPATIBILITY_VERSION),
            ),
            (
                String::from("subversion"),
                crate::json::Value::String(String::from(crate::protocol::USER_AGENT_ELO)),
            ),
            (
                String::from("protocolversion"),
                crate::json::Value::integer(i64::from(crate::protocol::PROTOCOL_VERSION)),
            ),
            (
                String::from("localservices"),
                crate::json::Value::String(format!("{local_services:016x}")),
            ),
            (
                String::from("localservicesnames"),
                service_flag_names_json(local_services),
            ),
            (
                String::from("localrelay"),
                crate::json::Value::Bool(self.local_relay == crate::tx_relay::Relay::Transactions),
            ),
            (String::from("timeoffset"), crate::json::Value::integer(0)),
            (
                String::from("networkactive"),
                crate::json::Value::Bool(
                    self.peer_controller
                        .as_ref()
                        .is_none_or(crate::peer_control::PeerController::is_network_active),
                ),
            ),
            (
                String::from("connections"),
                crate::json::Value::unsigned(connections),
            ),
            (
                String::from("connections_in"),
                crate::json::Value::unsigned(connections_in),
            ),
            (
                String::from("connections_out"),
                crate::json::Value::unsigned(connections_out),
            ),
            (
                String::from("networks"),
                crate::json::Value::Array(networks),
            ),
            (
                String::from("relayfee"),
                mempool::rate_value(crate::policy::MIN_RELAY_FEE_SAT_PER_KVB),
            ),
            (
                String::from("incrementalfee"),
                mempool::rate_value(crate::policy::INCREMENTAL_RELAY_FEE_SAT_PER_KVB),
            ),
            (
                String::from("localaddresses"),
                crate::json::Value::Array(local_addresses),
            ),
            (
                String::from("warnings"),
                crate::json::Value::Array(warnings),
            ),
        ])
    }

    pub(crate) fn get_peer_info(&self) -> crate::json::Value {
        let items = self
            .peers()
            .into_iter()
            .map(|peer| {
                let synced_headers = match peer.synced_headers {
                    Some(height) => crate::json::Value::unsigned(usize_to_u64(height)),
                    None => crate::json::Value::integer(-1),
                };
                let synced_blocks = match peer.synced_blocks {
                    Some(height) => crate::json::Value::unsigned(usize_to_u64(height)),
                    None => crate::json::Value::integer(-1),
                };
                let (transport_protocol_type, session_id) = match peer.session_id {
                    Some(session_id) => ("v2", hex_lower(&session_id)),
                    None => ("v1", String::new()),
                };
                let inflight = peer
                    .in_flight
                    .into_iter()
                    .map(|height| crate::json::Value::unsigned(usize_to_u64(height)))
                    .collect();
                let permissions = peer
                    .permissions
                    .to_strings()
                    .into_iter()
                    .map(|name| crate::json::Value::String(String::from(name)))
                    .collect();
                let mut fields = vec![
                    (String::from("id"), crate::json::Value::unsigned(peer.id)),
                    (
                        String::from("addr"),
                        crate::json::Value::String(peer.address.to_string()),
                    ),
                    (
                        String::from("network"),
                        crate::json::Value::String(String::from(
                            peer.connection_type.network_name(&peer.address),
                        )),
                    ),
                    (
                        String::from("services"),
                        crate::json::Value::String(format!("{:016x}", peer.services)),
                    ),
                    (
                        String::from("servicesnames"),
                        service_flag_names_json(peer.services),
                    ),
                    (
                        String::from("relaytxes"),
                        crate::json::Value::Bool(peer.tx_relay.is_some()),
                    ),
                    (
                        String::from("lastsend"),
                        crate::json::Value::unsigned(peer.last_send),
                    ),
                    (
                        String::from("lastrecv"),
                        crate::json::Value::unsigned(peer.last_recv),
                    ),
                    (
                        String::from("bytessent"),
                        crate::json::Value::unsigned(peer.bytes_sent),
                    ),
                    (
                        String::from("bytesrecv"),
                        crate::json::Value::unsigned(peer.bytes_recv),
                    ),
                    (
                        String::from("conntime"),
                        crate::json::Value::unsigned(peer.conntime),
                    ),
                    (
                        String::from("timeoffset"),
                        crate::json::Value::integer(peer.time_offset),
                    ),
                    (
                        String::from("version"),
                        crate::json::Value::integer(i64::from(peer.version)),
                    ),
                    (
                        String::from("subver"),
                        crate::json::Value::String(peer.subver),
                    ),
                    (
                        String::from("inbound"),
                        crate::json::Value::Bool(peer.connection_type.is_inbound()),
                    ),
                    (
                        String::from("startingheight"),
                        crate::json::Value::integer(i64::from(peer.starting_height)),
                    ),
                    (String::from("synced_headers"), synced_headers),
                    (String::from("synced_blocks"), synced_blocks),
                    (
                        String::from("inflight"),
                        crate::json::Value::Array(inflight),
                    ),
                    (
                        String::from("connection_type"),
                        crate::json::Value::String(String::from(peer.connection_type.as_str())),
                    ),
                    (
                        String::from("transport_protocol_type"),
                        crate::json::Value::String(String::from(transport_protocol_type)),
                    ),
                    (
                        String::from("session_id"),
                        crate::json::Value::String(session_id),
                    ),
                    (
                        String::from("bip152_hb_to"),
                        crate::json::Value::Bool(false),
                    ),
                    (
                        String::from("bip152_hb_from"),
                        crate::json::Value::Bool(peer.compact_block_v2.is_high_bandwidth()),
                    ),
                    (
                        String::from("compact_block_v2"),
                        crate::json::Value::String(String::from(peer.compact_block_v2.as_str())),
                    ),
                    (
                        String::from("permissions"),
                        crate::json::Value::Array(permissions),
                    ),
                ];
                if let Some(mapped_as) = peer.mapped_as {
                    fields.push((
                        String::from("mapped_as"),
                        crate::json::Value::unsigned(u64::from(mapped_as.get())),
                    ));
                }
                if let Some(ping_time) = peer.ping_time {
                    fields.push((
                        String::from("pingtime"),
                        crate::json::Value::float(ping_time.as_secs_f64()),
                    ));
                }
                if let Some(tx_relay) = peer.tx_relay {
                    fields.push((
                        String::from("minfeefilter"),
                        mempool::rate_value(tx_relay.min_fee_filter_sat_per_kvb),
                    ));
                    fields.push((
                        String::from("tx_relay_protocol"),
                        crate::json::Value::String(String::from(tx_relay.protocol.as_str())),
                    ));
                }
                crate::json::Value::Object(fields)
            })
            .collect();
        crate::json::Value::Array(items)
    }

    fn uptime(&self) -> crate::json::Value {
        crate::json::Value::unsigned(self.started.elapsed().as_secs())
    }

    fn get_rpc_info(&self) -> crate::json::Value {
        let active = self.active_commands.snapshot();
        let active_count = active.len();
        assert!(active_count <= ACTIVE_COMMANDS_MAX);
        let mut items = Vec::with_capacity(active_count);
        for info in active {
            items.push(crate::json::Value::Object(vec![
                (
                    String::from("method"),
                    crate::json::Value::String(String::from(info.method.help().name)),
                ),
                (
                    String::from("duration"),
                    crate::json::Value::unsigned(info.duration_us),
                ),
            ]));
        }
        assert_eq!(items.len(), active_count);
        crate::json::Value::Object(vec![
            (
                String::from("active_commands"),
                crate::json::Value::Array(items),
            ),
            (
                String::from("logpath"),
                crate::json::Value::String(String::new()),
            ),
        ])
    }

    fn logging(&self, params: Params) -> Result<crate::json::Value, RpcError> {
        let [include_value, exclude_value] = take_params(params, &LOGGING_ARGS)?;
        let mut update = crate::logging::DebugCategoryUpdate::identity();
        parse_logging_categories(include_value.as_ref(), |selection| {
            update.include(selection);
        })?;
        parse_logging_categories(exclude_value.as_ref(), |selection| {
            update.exclude(selection);
        })?;
        let categories = if update.is_identity() {
            crate::logging::debug_categories()
        } else {
            crate::logging::update_debug_categories(update)
        };
        let mut entries = Vec::with_capacity(crate::logging::DebugCategory::ALL.len());
        for &category in crate::logging::DebugCategory::ALL {
            entries.push((
                String::from(category.name()),
                crate::json::Value::Bool(categories.is_enabled(category)),
            ));
        }
        assert_eq!(entries.len(), crate::logging::DebugCategory::ALL.len());
        Ok(crate::json::Value::Object(entries))
    }

    fn get_memory_info(&self, params: Params) -> Result<crate::json::Value, RpcError> {
        let [mode_value] = take_params(params, &GET_MEMORY_INFO_ARGS)?;
        match MemoryInfoMode::parse(mode_value.as_ref())? {
            MemoryInfoMode::Stats => {
                let stats = read_process_memory_stats();
                assert_eq!(
                    stats.used_bytes().checked_add(stats.free_bytes()),
                    Some(stats.total_bytes())
                );
                assert!(stats.locked_bytes() <= stats.total_bytes());
                Ok(crate::json::Value::Object(vec![(
                    String::from("locked"),
                    crate::json::Value::Object(vec![
                        (
                            String::from("used"),
                            crate::json::Value::unsigned(stats.used_bytes()),
                        ),
                        (
                            String::from("free"),
                            crate::json::Value::unsigned(stats.free_bytes()),
                        ),
                        (
                            String::from("total"),
                            crate::json::Value::unsigned(stats.total_bytes()),
                        ),
                        (
                            String::from("locked"),
                            crate::json::Value::unsigned(stats.locked_bytes()),
                        ),
                        (
                            String::from("chunks_used"),
                            crate::json::Value::unsigned(stats.chunks_used()),
                        ),
                        (
                            String::from("chunks_free"),
                            crate::json::Value::unsigned(stats.chunks_free()),
                        ),
                    ]),
                )]))
            }
            MemoryInfoMode::MallocInfo => Err(RpcError::new(
                RPC_MISC_ERROR,
                "mallocinfo mode not available",
            )),
        }
    }

    fn get_zmq_notifications(&self) -> crate::json::Value {
        let notifications = &self.zmq_notifications;
        let count = notifications.len();
        assert!(count <= crate::zmq::ENDPOINTS_MAX);
        let mut items = Vec::with_capacity(count);
        for notification in notifications.iter() {
            assert!(!notification.address().is_ephemeral());
            items.push(crate::json::Value::Object(vec![
                (
                    String::from("type"),
                    crate::json::Value::String(String::from(
                        notification.topic().notification_type(),
                    )),
                ),
                (
                    String::from("address"),
                    crate::json::Value::String(notification.address().uri()),
                ),
                (
                    String::from("hwm"),
                    crate::json::Value::unsigned(u64::from(notification.hwm().get())),
                ),
            ]));
        }
        assert_eq!(items.len(), count);
        crate::json::Value::Array(items)
    }

    async fn decode_raw_transaction(&self, params: Params) -> Result<crate::json::Value, RpcError> {
        let [hex_value, is_witness_value] = take_params(params, &DECODE_RAW_TRANSACTION_ARGS)?;
        let network = self.chain.network();
        run_blocking(move || {
            let hex = require_str_param(hex_value.as_ref(), "hexstring")?;
            let is_witness = optional_bool_param(is_witness_value.as_ref())?;
            let raw = hex_bytes(hex)
                .ok_or_else(|| RpcError::new(RPC_DESERIALIZATION_ERROR, "TX decode failed"))?;
            let hashed = decode_transaction_with_mode(&raw, is_witness)
                .ok_or_else(|| RpcError::new(RPC_DESERIALIZATION_ERROR, "TX decode failed"))?;
            Ok(decoded_transaction_json(&hashed, &raw, network))
        })
        .await?
    }

    async fn decode_script(&self, params: Params) -> Result<crate::json::Value, RpcError> {
        let [hex_value] = take_params(params, &DECODE_SCRIPT_ARGS)?;
        let network = self.chain.network();
        run_blocking(move || {
            let hex = require_str_param(hex_value.as_ref(), "hexstring")?;
            let script = hex_bytes(hex).ok_or_else(|| {
                RpcError::new(
                    RPC_INVALID_PARAMETER,
                    format!("argument must be hexadecimal string (not '{hex}')"),
                )
            })?;
            let script_type = classify_script_pubkey(&script);
            let mut fields = crate::script_text::script_pubkey_fields(
                &script,
                network,
                crate::script_text::ScriptHex::Omit,
            );
            if can_wrap_p2sh(&script, script_type) {
                fields.push((
                    String::from("p2sh"),
                    crate::json::Value::String(p2sh_address_for_script(&script, network)),
                ));
                if let Some(segwit_script) = segwit_wrapping_script(&script, script_type) {
                    let multisig_redeem =
                        (script_type == ScriptPubKeyType::Multisig).then_some(script.as_slice());
                    let mut segwit_fields = crate::script_text::segwit_script_pubkey_fields(
                        &segwit_script,
                        multisig_redeem,
                        network,
                    );
                    segwit_fields.push((
                        String::from("p2sh-segwit"),
                        crate::json::Value::String(p2sh_address_for_script(
                            &segwit_script,
                            network,
                        )),
                    ));
                    fields.push((
                        String::from("segwit"),
                        crate::json::Value::Object(segwit_fields),
                    ));
                }
            }
            Ok(crate::json::Value::Object(fields))
        })
        .await?
    }

    fn validate_address(&self, params: Params) -> Result<crate::json::Value, RpcError> {
        use crate::address::AddressPayload;

        let [address_value] = take_params(params, &VALIDATE_ADDRESS_ARGS)?;
        let address = require_str_param(address_value.as_ref(), "address")?;
        match crate::address::decode(address, self.chain.network()) {
            Ok(decoded) => {
                let script_pubkey = decoded.script_pubkey();
                let mut fields = vec![
                    (String::from("isvalid"), crate::json::Value::Bool(true)),
                    (
                        String::from("address"),
                        crate::json::Value::String(String::from(decoded.address())),
                    ),
                    (
                        String::from("scriptPubKey"),
                        crate::json::Value::String(hex_lower(&script_pubkey)),
                    ),
                ];
                let (is_script, is_witness, witness) = match decoded.payload() {
                    AddressPayload::PubKeyHash(_) => (Some(false), false, None),
                    AddressPayload::ScriptHash(_) => (Some(true), false, None),
                    AddressPayload::WitnessV0KeyHash(program) => {
                        (Some(false), true, Some((0_u8, program.as_slice())))
                    }
                    AddressPayload::WitnessV0ScriptHash(program) => {
                        (Some(true), true, Some((0_u8, program.as_slice())))
                    }
                    AddressPayload::WitnessV1Taproot(program) => {
                        (Some(true), true, Some((1_u8, program.as_slice())))
                    }
                    AddressPayload::PayToAnchor => (Some(true), true, None),
                    AddressPayload::WitnessUnknown(unknown) => {
                        (None, true, Some((unknown.version(), unknown.program())))
                    }
                };
                if let Some(is_script) = is_script {
                    fields.push((
                        String::from("isscript"),
                        crate::json::Value::Bool(is_script),
                    ));
                }
                fields.push((
                    String::from("iswitness"),
                    crate::json::Value::Bool(is_witness),
                ));
                if let Some((version, program)) = witness {
                    assert!(is_witness);
                    fields.push((
                        String::from("witness_version"),
                        crate::json::Value::unsigned(u64::from(version)),
                    ));
                    fields.push((
                        String::from("witness_program"),
                        crate::json::Value::String(hex_lower(program)),
                    ));
                }
                Ok(crate::json::Value::Object(fields))
            }
            Err(error) => {
                let mut fields = vec![
                    (String::from("isvalid"), crate::json::Value::Bool(false)),
                    (
                        String::from("error"),
                        crate::json::Value::String(String::from(error.reason)),
                    ),
                ];
                if !error.locations.is_empty() {
                    let locations = error
                        .locations
                        .into_iter()
                        .map(|index| crate::json::Value::unsigned(usize_to_u64(index)))
                        .collect();
                    fields.push((
                        String::from("error_locations"),
                        crate::json::Value::Array(locations),
                    ));
                }
                Ok(crate::json::Value::Object(fields))
            }
        }
    }

    fn help(&self, params: Params) -> Result<crate::json::Value, RpcError> {
        let [command_value] = take_params(params, &HELP_ARGS)?;
        let command = optional_str_param(command_value.as_ref())?.unwrap_or("");
        if command.is_empty() {
            let mut out = String::new();
            let mut current_category: Option<HelpCategory> = None;
            for &method in RpcMethod::ALL {
                let entry = method.help();
                if current_category != Some(entry.category) {
                    if current_category.is_some() {
                        out.push('\n');
                    }
                    current_category = Some(entry.category);
                    let written = writeln!(out, "== {} ==", entry.category.title());
                    assert!(written.is_ok());
                }
                let written = writeln!(out, "{}", entry.synopsis);
                assert!(written.is_ok());
            }
            if out.ends_with('\n') {
                out.pop();
            }
            return Ok(crate::json::Value::String(out));
        }
        if let Some(method) = RpcMethod::parse(command) {
            return Ok(crate::json::Value::String(format_command_help(
                method.help(),
            )));
        }
        Ok(crate::json::Value::String(format!(
            "help: unknown command: {command}\nRun 'help' to list all commands."
        )))
    }
}

fn format_command_help(entry: HelpEntry) -> String {
    let mut out = String::new();
    let written = write!(out, "{}\n\n{}", entry.synopsis, entry.description);
    assert!(written.is_ok());
    if !entry.args.is_empty() {
        out.push_str("\n\nArguments:");
        for (index, arg) in entry.args.iter().enumerate() {
            let written = write!(out, "\n{}. {} ({}, ", index + 1, arg.name, arg.arg_type);
            assert!(written.is_ok());
            match arg.requirement {
                Requirement::Required => out.push_str("required"),
                Requirement::Optional { default } => {
                    let written = write!(out, "optional, default={default}");
                    assert!(written.is_ok());
                }
            }
            if let Some((first, rest)) = arg.aliases.split_first() {
                out.push_str(", alias=");
                out.push_str(first);
                for alias in rest {
                    out.push_str(", ");
                    out.push_str(alias);
                }
            }
            let written = write!(out, ") {}", arg.description);
            assert!(written.is_ok());
        }
    }
    let written = write!(out, "\n\nResult:\n{}", entry.result);
    assert!(written.is_ok());
    out
}

fn parse_logging_categories(
    value: Option<&crate::json::Value>,
    mut on_selection: impl FnMut(crate::logging::CategorySelection),
) -> Result<(), RpcError> {
    let Some(value) = value.filter(|value| !value.is_null()) else {
        return Ok(());
    };
    let crate::json::Value::Array(items) = value else {
        return Err(RpcError::new(
            RPC_TYPE_ERROR,
            "JSON value is not an array as expected",
        ));
    };
    if items.len() > LOGGING_CATEGORIES_ARG_MAX {
        return Err(RpcError::new(
            RPC_INVALID_PARAMETER,
            format!("Too many logging categories (maximum {LOGGING_CATEGORIES_ARG_MAX})"),
        ));
    }
    assert!(items.len() <= LOGGING_CATEGORIES_ARG_MAX);
    for item in items {
        let name = parse_str_param(item)?;
        let selection = crate::logging::CategorySelection::parse(name).ok_or_else(|| {
            RpcError::new(
                RPC_INVALID_PARAMETER,
                format!("unknown logging category {name}"),
            )
        })?;
        on_selection(selection);
    }
    Ok(())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum MemoryInfoMode {
    Stats,
    MallocInfo,
}

impl MemoryInfoMode {
    fn parse(value: Option<&crate::json::Value>) -> Result<Self, RpcError> {
        let mode = optional_str_param(value)?.unwrap_or("stats");
        match mode {
            "stats" => Ok(MemoryInfoMode::Stats),
            "mallocinfo" => Ok(MemoryInfoMode::MallocInfo),
            _ => Err(RpcError::new(
                RPC_INVALID_PARAMETER,
                format!("unknown mode {mode}"),
            )),
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct ProcessMemoryStats {
    used_bytes: u64,
    total_bytes: u64,
    locked_bytes: u64,
}

impl ProcessMemoryStats {
    const fn new(used_bytes: u64, total_bytes: u64, locked_bytes: u64) -> Self {
        assert!(used_bytes <= total_bytes);
        assert!(locked_bytes <= total_bytes);
        Self {
            used_bytes,
            total_bytes,
            locked_bytes,
        }
    }

    const fn used_bytes(self) -> u64 {
        self.used_bytes
    }

    const fn free_bytes(self) -> u64 {
        assert!(self.used_bytes <= self.total_bytes);
        self.total_bytes - self.used_bytes
    }

    const fn total_bytes(self) -> u64 {
        self.total_bytes
    }

    const fn locked_bytes(self) -> u64 {
        assert!(self.locked_bytes <= self.total_bytes);
        self.locked_bytes
    }

    const fn chunks_used(self) -> u64 {
        self.used_bytes.div_ceil(MEMORY_CHUNK_BYTES)
    }

    const fn chunks_free(self) -> u64 {
        self.free_bytes().div_ceil(MEMORY_CHUNK_BYTES)
    }
}

fn read_process_memory_stats() -> ProcessMemoryStats {
    let Ok(file) = std::fs::File::open(PROC_STATUS_PATH) else {
        return ProcessMemoryStats::default();
    };
    let mut contents = String::new();
    if file
        .take(usize_to_u64(PROC_STATUS_BYTES_MAX))
        .read_to_string(&mut contents)
        .is_err()
    {
        return ProcessMemoryStats::default();
    }
    assert!(contents.len() <= PROC_STATUS_BYTES_MAX);
    parse_proc_status_memory(&contents)
}

fn parse_proc_status_memory(text: &str) -> ProcessMemoryStats {
    assert!(text.len() <= PROC_STATUS_BYTES_MAX);
    let mut vm_size_bytes = 0_u64;
    let mut vm_rss_bytes = 0_u64;
    let mut vm_lck_bytes = 0_u64;
    for line in text.lines() {
        let Some((key, rest)) = line.split_once(':') else {
            continue;
        };
        let target = match key {
            "VmSize" => &mut vm_size_bytes,
            "VmRSS" => &mut vm_rss_bytes,
            "VmLck" => &mut vm_lck_bytes,
            _ => continue,
        };
        if let Some(kib) = parse_proc_kib(rest) {
            *target = kib.saturating_mul(KIB_BYTES);
        }
    }
    let used_bytes = vm_rss_bytes;
    let total_bytes = vm_size_bytes.max(used_bytes);
    let locked_bytes = vm_lck_bytes.min(total_bytes);
    ProcessMemoryStats::new(used_bytes, total_bytes, locked_bytes)
}

fn parse_proc_kib(rest: &str) -> Option<u64> {
    let mut parts = rest.split_ascii_whitespace();
    let value = parts.next()?.parse::<u64>().ok()?;
    let unit = parts.next()?;
    if unit != "kB" || parts.next().is_some() {
        return None;
    }
    Some(value)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Verbosity {
    Hex,
    Json,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RawTransactionVerbosity {
    Summary(Verbosity),
    FeeAndPrevouts,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum BlockVerbosity {
    Summary(Verbosity),
    Transactions(block_details::TransactionDetails),
}

fn verbosity_level(value: Option<&crate::json::Value>) -> Result<Option<i64>, RpcError> {
    let Some(value) = value.filter(|value| !value.is_null()) else {
        return Ok(None);
    };
    if let Some(flag) = value.as_bool() {
        return Ok(Some(i64::from(flag)));
    }
    value.as_i64().map(Some).ok_or_else(|| {
        RpcError::new(
            RPC_TYPE_ERROR,
            "JSON value is not a boolean or integer as expected",
        )
    })
}

fn parse_transaction_verbosity(
    value: Option<&crate::json::Value>,
) -> Result<RawTransactionVerbosity, RpcError> {
    match verbosity_level(value)? {
        None | Some(0) => Ok(RawTransactionVerbosity::Summary(Verbosity::Hex)),
        Some(1) => Ok(RawTransactionVerbosity::Summary(Verbosity::Json)),
        Some(2) => Ok(RawTransactionVerbosity::FeeAndPrevouts),
        Some(_) => Err(RpcError::new(
            RPC_INVALID_PARAMETER,
            "Verbosity must be 0, 1 or 2",
        )),
    }
}

fn parse_block_verbosity(value: Option<&crate::json::Value>) -> Result<BlockVerbosity, RpcError> {
    use block_details::TransactionDetails;
    match verbosity_level(value)? {
        Some(0) => Ok(BlockVerbosity::Summary(Verbosity::Hex)),
        None | Some(1) => Ok(BlockVerbosity::Summary(Verbosity::Json)),
        Some(2) => Ok(BlockVerbosity::Transactions(TransactionDetails::Fee)),
        Some(3) => Ok(BlockVerbosity::Transactions(
            TransactionDetails::FeeAndPrevouts,
        )),
        Some(_) => Err(RpcError::new(
            RPC_INVALID_PARAMETER,
            "Verbosity must be 0, 1, 2 or 3",
        )),
    }
}

fn parse_str_param(value: &crate::json::Value) -> Result<&str, RpcError> {
    value
        .as_str()
        .ok_or_else(|| RpcError::new(RPC_TYPE_ERROR, "JSON value is not a string as expected"))
}

fn into_str_param(mut value: crate::json::Value) -> Result<String, RpcError> {
    match &mut value {
        crate::json::Value::String(text) => Ok(std::mem::take(text)),
        _ => Err(RpcError::new(
            RPC_TYPE_ERROR,
            "JSON value is not a string as expected",
        )),
    }
}

fn require_str_param<'a>(
    value: Option<&'a crate::json::Value>,
    name: &str,
) -> Result<&'a str, RpcError> {
    let value =
        value.ok_or_else(|| RpcError::new(RPC_MISC_ERROR, format!("Missing parameter: {name}")))?;
    parse_str_param(value)
}

fn optional_str_param(value: Option<&crate::json::Value>) -> Result<Option<&str>, RpcError> {
    value
        .filter(|value| !value.is_null())
        .map(parse_str_param)
        .transpose()
}

fn optional_bool_param(value: Option<&crate::json::Value>) -> Result<Option<bool>, RpcError> {
    value
        .filter(|value| !value.is_null())
        .map(|value| {
            value.as_bool().ok_or_else(|| {
                RpcError::new(RPC_TYPE_ERROR, "JSON value is not a boolean as expected")
            })
        })
        .transpose()
}

fn require_hash_param(
    value: Option<&crate::json::Value>,
    name: &str,
) -> Result<bitcoin_hashes::sha256d::Hash, RpcError> {
    let text = require_str_param(value, name)?;
    parse_hash_argument(name, text)
}

enum RpcIndexSelection {
    All,
    One(crate::index::RpcIndex),
}

fn index_info_entry(best_height: Option<usize>, block_count: usize) -> crate::json::Value {
    assert!(best_height.is_none_or(|height| height <= block_count));
    let synced = best_height == Some(block_count);
    let best_block_height = usize_to_u64(best_height.unwrap_or(0));
    crate::json::Value::Object(vec![
        (String::from("synced"), crate::json::Value::Bool(synced)),
        (
            String::from("best_block_height"),
            crate::json::Value::unsigned(best_block_height),
        ),
    ])
}

fn encode_block_filter(
    stored: crate::index::StoredFilter,
    target: &ReplyTarget,
) -> Result<DispatchReply, DispatchError> {
    let ReplyTarget::Encode {
        envelope,
        bytes_max,
    } = target
    else {
        return Ok(DispatchReply::Omitted);
    };
    let value = crate::json::Value::Object(vec![
        (
            String::from("filter"),
            crate::json::Value::String(hex_lower(stored.bytes())),
        ),
        (
            String::from("header"),
            crate::json::Value::String(stored.filter_header_display().to_string()),
        ),
    ]);
    Ok(DispatchReply::Encoded(
        envelope.encode_value(&value, *bytes_max)?,
    ))
}

fn encode_mempool_transaction(
    raw: &[u8],
    verbosity: Verbosity,
    target: &ReplyTarget,
) -> Result<DispatchReply, DispatchError> {
    let ReplyTarget::Encode {
        envelope,
        bytes_max,
    } = target
    else {
        return Ok(DispatchReply::Omitted);
    };
    let encoded = match verbosity {
        Verbosity::Hex => envelope.encode_hex(raw, *bytes_max)?,
        Verbosity::Json => {
            let transaction = crate::transaction::Transaction::decode(&mut &*raw)
                .map_err(|_| RpcError::new(RPC_INTERNAL_ERROR, "Transaction decode failed"))?;
            let hashed = crate::transaction::HashedTransaction::new(transaction);
            envelope.encode_value(&transaction_json(&hashed, raw, None), *bytes_max)?
        }
    };
    Ok(DispatchReply::Encoded(encoded))
}

fn encode_indexed_transaction(
    indexed: &crate::chain::IndexedTransaction,
    source: TransactionSource,
    verbosity: Verbosity,
    target: &ReplyTarget,
) -> Result<DispatchReply, DispatchError> {
    let ReplyTarget::Encode {
        envelope,
        bytes_max,
    } = target
    else {
        return Ok(DispatchReply::Omitted);
    };
    let bytes = indexed.stored.bytes();
    let encoded = match verbosity {
        Verbosity::Hex => envelope.encode_hex(bytes, *bytes_max)?,
        Verbosity::Json => {
            let value = transaction_json(
                &indexed.transaction,
                bytes,
                Some(TransactionLocation {
                    source,
                    hash: indexed.stored.block_hash,
                    time: indexed.block_time,
                    confirmations: indexed.confirmations,
                }),
            );
            envelope.encode_value(&value, *bytes_max)?
        }
    };
    Ok(DispatchReply::Encoded(encoded))
}

fn index_error(error: crate::chain::ReadIndexError) -> RpcError {
    use crate::chain::ReadIndexError;
    match error {
        ReadIndexError::CommitInFlight => {
            RpcError::new(RPC_INTERNAL_ERROR, "Storage commit in flight")
        }
        ReadIndexError::ElectrumIndexSyncing => {
            RpcError::new(RPC_INTERNAL_ERROR, "Electrum index is syncing")
        }
        ReadIndexError::BlockNotFound => {
            RpcError::new(RPC_INVALID_ADDRESS_OR_KEY, "Block not found")
        }
        ReadIndexError::BlockNotConnected => {
            RpcError::new(RPC_MISC_ERROR, "Block not found on active chain")
        }
        ReadIndexError::FilterNotFound => RpcError::new(RPC_MISC_ERROR, "Filter not found"),
        ReadIndexError::TransactionNotFound => RpcError::new(
            RPC_INVALID_ADDRESS_OR_KEY,
            "No such mempool or blockchain transaction.",
        ),
        ReadIndexError::Index(error) => RpcError::new(RPC_INTERNAL_ERROR, error.to_string()),
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ScriptPubKeyType {
    NonStandard,
    PubKey,
    PubKeyHash,
    ScriptHash,
    Multisig,
    NullData,
    WitnessV0KeyHash,
    WitnessV0ScriptHash,
    WitnessV1Taproot,
    WitnessUnknown,
    Anchor,
}

impl ScriptPubKeyType {
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::NonStandard => "nonstandard",
            Self::PubKey => "pubkey",
            Self::PubKeyHash => "pubkeyhash",
            Self::ScriptHash => "scripthash",
            Self::Multisig => "multisig",
            Self::NullData => "nulldata",
            Self::WitnessV0KeyHash => "witness_v0_keyhash",
            Self::WitnessV0ScriptHash => "witness_v0_scripthash",
            Self::WitnessV1Taproot => "witness_v1_taproot",
            Self::WitnessUnknown => "witness_unknown",
            Self::Anchor => "anchor",
        }
    }
}

pub(crate) fn classify_script_pubkey(script: &[u8]) -> ScriptPubKeyType {
    use crate::script::{OP_1, OP_16, OP_CHECKMULTISIG, OP_CHECKSIG, OP_RETURN, WitnessProgram};
    match script {
        [OP_RETURN, data @ ..] => {
            let mut remaining = data;
            while !remaining.is_empty() {
                let Some((opcode, _)) = crate::script::next_op(&mut remaining) else {
                    return ScriptPubKeyType::NonStandard;
                };
                if opcode > OP_16 {
                    return ScriptPubKeyType::NonStandard;
                }
            }
            ScriptPubKeyType::NullData
        }
        [0x76, 0xa9, 20, hash @ .., 0x88, OP_CHECKSIG] if hash.len() == 20 => {
            ScriptPubKeyType::PubKeyHash
        }
        [0xa9, 20, hash @ .., 0x87] if hash.len() == 20 => ScriptPubKeyType::ScriptHash,
        [size, key @ .., OP_CHECKSIG] if usize::from(*size) == key.len() && is_pubkey(key) => {
            ScriptPubKeyType::PubKey
        }
        [body @ .., OP_CHECKMULTISIG] if multisig(body).is_some() => ScriptPubKeyType::Multisig,
        [OP_1, 2, 0x4e, 0x73] => ScriptPubKeyType::Anchor,
        _ => match crate::script::witness_program(script) {
            Some(WitnessProgram::KeyHash(_)) => ScriptPubKeyType::WitnessV0KeyHash,
            Some(WitnessProgram::ScriptHash(_)) => ScriptPubKeyType::WitnessV0ScriptHash,
            Some(WitnessProgram::Taproot(_)) => ScriptPubKeyType::WitnessV1Taproot,
            Some(WitnessProgram::Upgradable) => ScriptPubKeyType::WitnessUnknown,
            Some(WitnessProgram::WrongLength) | None => ScriptPubKeyType::NonStandard,
        },
    }
}

pub(crate) fn script_pubkey_type(script: &[u8]) -> &'static str {
    classify_script_pubkey(script).as_str()
}

fn is_pubkey(key: &[u8]) -> bool {
    matches!(
        (key.first(), key.len()),
        (Some(2 | 3), 33) | (Some(4 | 6 | 7), 65)
    )
}

fn multisig_count(script: &mut &[u8]) -> Option<usize> {
    use crate::script::{MULTISIG_PUBKEYS_COUNT_MAX, OP_1, OP_1_OFFSET, OP_16};
    match crate::script::next_op(script)? {
        (opcode @ OP_1..=OP_16, _) => Some(usize::from(opcode - OP_1_OFFSET)),
        (1, [count]) if (17..=MULTISIG_PUBKEYS_COUNT_MAX).contains(&usize::from(*count)) => {
            Some(usize::from(*count))
        }
        _ => None,
    }
}

pub(crate) fn multisig(mut body: &[u8]) -> Option<(usize, Vec<&[u8]>)> {
    let required = multisig_count(&mut body)?;
    let mut keys = Vec::new();
    for count in 1..=crate::script::MULTISIG_PUBKEYS_COUNT_MAX {
        let (_, key) = crate::script::next_op(&mut body)?;
        if !is_pubkey(key) {
            return None;
        }
        keys.push(key);
        if body.len() <= 2 {
            let is_complete =
                required <= count && multisig_count(&mut body) == Some(count) && body.is_empty();
            return is_complete.then_some((required, keys));
        }
    }
    None
}

enum TransactionSource {
    Explicit,
    Indexed,
}

struct TransactionLocation {
    source: TransactionSource,
    hash: bitcoin_hashes::sha256d::Hash,
    time: u32,
    confirmations: std::num::NonZeroU64,
}

impl TransactionLocation {
    fn in_block(info: &crate::chain::HeaderInfo, source: TransactionSource) -> TransactionLocation {
        let crate::chain::HeaderStatus::Connected { confirmations, .. } = info.status else {
            unreachable!("block_read_plan only returns connected blocks");
        };
        TransactionLocation {
            source,
            hash: info.hash,
            time: info.header.time,
            confirmations,
        }
    }
}

pub(crate) fn transaction_head_fields(
    hashed: &crate::transaction::HashedTransaction,
    raw_tx: &[u8],
) -> Vec<(String, crate::json::Value)> {
    let tx = hashed.transaction();
    let size = raw_tx.len();
    assert_eq!(tx.size_with_witness(), size);
    let weight = tx.weight();
    let vsize = weight.div_ceil(crate::transaction::WITNESS_SCALE_FACTOR);
    vec![
        (
            String::from("txid"),
            crate::json::Value::String(crate::chain::hash_display(hashed.txid()).to_string()),
        ),
        (
            String::from("hash"),
            crate::json::Value::String(crate::chain::hash_display(hashed.wtxid()).to_string()),
        ),
        (
            String::from("version"),
            crate::json::Value::unsigned(u64::from(tx.version())),
        ),
        (
            String::from("size"),
            crate::json::Value::unsigned(usize_to_u64(size)),
        ),
        (
            String::from("vsize"),
            crate::json::Value::unsigned(usize_to_u64(vsize)),
        ),
        (
            String::from("weight"),
            crate::json::Value::unsigned(usize_to_u64(weight)),
        ),
        (
            String::from("locktime"),
            crate::json::Value::unsigned(u64::from(tx.lock_time().to_u32())),
        ),
    ]
}

pub(crate) use mempool::{package_result_json, package_tx_reject_message};

pub(crate) fn verbose_transaction_json(
    hashed: &crate::transaction::HashedTransaction,
    raw_tx: &[u8],
    block_info: Option<(bitcoin_hashes::sha256d::Hash, u32, std::num::NonZeroU64)>,
) -> crate::json::Value {
    let location = block_info.map(|(hash, time, confirmations)| TransactionLocation {
        source: TransactionSource::Indexed,
        hash,
        time,
        confirmations,
    });
    transaction_json(hashed, raw_tx, location)
}

fn transaction_json(
    hashed: &crate::transaction::HashedTransaction,
    raw_tx: &[u8],
    location: Option<TransactionLocation>,
) -> crate::json::Value {
    let tx = hashed.transaction();
    assert!(tx.inputs().len() <= crate::transaction::TX_INPUTS_COUNT_MAX);
    assert!(tx.outputs().len() <= crate::transaction::TX_OUTPUTS_COUNT_MAX);
    let is_coinbase = tx.coinbase_input().is_some();

    let mut vin = Vec::with_capacity(tx.inputs().len());
    for input in tx.inputs() {
        let mut entry = Vec::with_capacity(if is_coinbase { 3 } else { 5 });
        if is_coinbase {
            entry.push((
                String::from("coinbase"),
                crate::json::Value::String(hex_lower(&input.script_sig)),
            ));
        } else {
            entry.push((
                String::from("txid"),
                crate::json::Value::String(
                    crate::chain::hash_display(input.previous_output.txid).to_string(),
                ),
            ));
            entry.push((
                String::from("vout"),
                crate::json::Value::unsigned(u64::from(input.previous_output.vout)),
            ));
            entry.push((
                String::from("scriptSig"),
                crate::json::Value::Object(vec![(
                    String::from("hex"),
                    crate::json::Value::String(hex_lower(&input.script_sig)),
                )]),
            ));
        }
        if !input.witness.is_empty() {
            entry.push((
                String::from("txinwitness"),
                crate::json::Value::hex_array(input.witness.items()),
            ));
        }
        entry.push((
            String::from("sequence"),
            crate::json::Value::unsigned(u64::from(input.sequence)),
        ));
        vin.push(crate::json::Value::Object(entry));
    }

    let mut vout = Vec::with_capacity(tx.outputs().len());
    for (index, output) in tx.outputs().iter().enumerate() {
        vout.push(crate::json::Value::Object(vec![
            (
                String::from("value"),
                crate::json::Value::btc_amount(output.value),
            ),
            (
                String::from("n"),
                crate::json::Value::unsigned(usize_to_u64(index)),
            ),
            (
                String::from("scriptPubKey"),
                crate::json::Value::Object(vec![
                    (
                        String::from("hex"),
                        crate::json::Value::String(hex_lower(&output.script_pubkey)),
                    ),
                    (
                        String::from("type"),
                        crate::json::Value::String(String::from(script_pubkey_type(
                            &output.script_pubkey,
                        ))),
                    ),
                ]),
            ),
        ]));
    }

    let mut fields = transaction_head_fields(hashed, raw_tx);
    fields.extend([
        (String::from("vin"), crate::json::Value::Array(vin)),
        (String::from("vout"), crate::json::Value::Array(vout)),
        (
            String::from("hex"),
            crate::json::Value::String(hex_lower(raw_tx)),
        ),
    ]);
    if let Some(location) = location {
        fields.extend(location_fields(location));
    }
    crate::json::Value::Object(fields)
}

pub(crate) fn rest_transaction_json(
    hashed: &crate::transaction::HashedTransaction,
    raw_tx: &[u8],
    block_hash: Option<bitcoin_hashes::sha256d::Hash>,
    network: crate::chainparams::Network,
) -> crate::json::Value {
    let mut fields = transaction_body_fields(hashed, raw_tx, network);
    if let Some(hash) = block_hash {
        fields.push((
            String::from("blockhash"),
            crate::json::Value::String(crate::chain::hash_display(hash).to_string()),
        ));
    }
    fields.push((
        String::from("hex"),
        crate::json::Value::String(hex_lower(raw_tx)),
    ));
    crate::json::Value::Object(fields)
}

fn decode_transaction_with_mode(
    raw: &[u8],
    is_witness: Option<bool>,
) -> Option<crate::transaction::HashedTransaction> {
    let decode_exact = |witness: bool| {
        let mut cursor = raw;
        let hashed = if witness {
            crate::transaction::HashedTransaction::decode(&mut cursor).ok()?
        } else {
            crate::transaction::HashedTransaction::decode_without_witness(&mut cursor).ok()?
        };
        cursor.is_empty().then_some(hashed)
    };
    match is_witness {
        Some(true) => decode_exact(true),
        Some(false) => decode_exact(false),
        None => decode_exact(true).or_else(|| decode_exact(false)),
    }
}

fn decoded_transaction_json(
    hashed: &crate::transaction::HashedTransaction,
    raw_tx: &[u8],
    network: crate::chainparams::Network,
) -> crate::json::Value {
    crate::json::Value::Object(transaction_body_fields(hashed, raw_tx, network))
}

fn transaction_body_fields(
    hashed: &crate::transaction::HashedTransaction,
    raw_tx: &[u8],
    network: crate::chainparams::Network,
) -> Vec<(String, crate::json::Value)> {
    let tx = hashed.transaction();
    assert!(tx.inputs().len() <= crate::transaction::TX_INPUTS_COUNT_MAX);
    assert!(tx.outputs().len() <= crate::transaction::TX_OUTPUTS_COUNT_MAX);
    let is_coinbase = tx.coinbase_input().is_some();
    let mut vin = Vec::with_capacity(tx.inputs().len());
    for input in tx.inputs() {
        let mut entry = if is_coinbase {
            vec![(
                String::from("coinbase"),
                crate::json::Value::String(hex_lower(&input.script_sig)),
            )]
        } else {
            vec![
                (
                    String::from("txid"),
                    crate::json::Value::String(
                        crate::chain::hash_display(input.previous_output.txid).to_string(),
                    ),
                ),
                (
                    String::from("vout"),
                    crate::json::Value::unsigned(u64::from(input.previous_output.vout)),
                ),
                (
                    String::from("scriptSig"),
                    crate::script_text::script_sig_json(&input.script_sig),
                ),
            ]
        };
        if !input.witness.is_empty() {
            entry.push((
                String::from("txinwitness"),
                crate::json::Value::hex_array(input.witness.items()),
            ));
        }
        entry.push((
            String::from("sequence"),
            crate::json::Value::unsigned(u64::from(input.sequence)),
        ));
        vin.push(crate::json::Value::Object(entry));
    }
    let vout: Vec<crate::json::Value> = tx
        .outputs()
        .iter()
        .enumerate()
        .map(|(index, output)| {
            crate::json::Value::Object(vec![
                (
                    String::from("value"),
                    crate::json::Value::btc_amount(output.value),
                ),
                (
                    String::from("n"),
                    crate::json::Value::unsigned(usize_to_u64(index)),
                ),
                (
                    String::from("scriptPubKey"),
                    crate::script_text::script_pubkey_json(&output.script_pubkey, network),
                ),
            ])
        })
        .collect();
    assert_eq!(vin.len(), tx.inputs().len());
    assert_eq!(vout.len(), tx.outputs().len());
    let mut fields = transaction_head_fields(hashed, raw_tx);
    fields.push((String::from("vin"), crate::json::Value::Array(vin)));
    fields.push((String::from("vout"), crate::json::Value::Array(vout)));
    fields
}

fn p2sh_address_for_script(script: &[u8], network: crate::chainparams::Network) -> String {
    let hash = bitcoin_hashes::hash160::Hash::hash(script).to_byte_array();
    let p2sh = crate::script::p2sh_script(hash);
    crate::address::from_script_pubkey(&p2sh, network)
        .expect("a P2SH script always encodes to an address")
}

fn can_wrap_p2sh(script: &[u8], script_type: ScriptPubKeyType) -> bool {
    if !crate::transaction::is_spendable_script(script) {
        return false;
    }
    match script_type {
        ScriptPubKeyType::NonStandard
        | ScriptPubKeyType::PubKey
        | ScriptPubKeyType::PubKeyHash
        | ScriptPubKeyType::Multisig
        | ScriptPubKeyType::WitnessV0KeyHash
        | ScriptPubKeyType::WitnessV0ScriptHash => true,
        ScriptPubKeyType::ScriptHash
        | ScriptPubKeyType::NullData
        | ScriptPubKeyType::WitnessV1Taproot
        | ScriptPubKeyType::WitnessUnknown
        | ScriptPubKeyType::Anchor => false,
    }
}

fn witness_v0_script(program: &[u8]) -> Vec<u8> {
    const WITNESS_V0_KEYHASH_LENGTH: usize = 20;
    const WITNESS_V0_SCRIPTHASH_LENGTH: usize = 32;
    assert!(
        program.len() == WITNESS_V0_KEYHASH_LENGTH || program.len() == WITNESS_V0_SCRIPTHASH_LENGTH
    );
    let push = u8::try_from(program.len()).expect("a witness v0 program fits in a direct push");
    let mut out = Vec::with_capacity(2 + program.len());
    out.push(crate::script::OP_0);
    out.push(push);
    out.extend_from_slice(program);
    assert_eq!(out.len(), 2 + program.len());
    assert!(crate::script::witness_program(&out).is_some());
    out
}

fn segwit_wrapping_script(script: &[u8], script_type: ScriptPubKeyType) -> Option<Vec<u8>> {
    use crate::script::{OP_CHECKMULTISIG, OP_CHECKSIG, OP_DUP, OP_EQUALVERIFY, OP_HASH160};
    const COMPRESSED_PUBKEY_LENGTH: usize = 33;
    const PUBKEY_HASH_LENGTH: usize = 20;
    assert!(can_wrap_p2sh(script, script_type));
    match script_type {
        ScriptPubKeyType::PubKey => match script {
            [size, key @ .., OP_CHECKSIG]
                if usize::from(*size) == COMPRESSED_PUBKEY_LENGTH
                    && key.len() == COMPRESSED_PUBKEY_LENGTH
                    && matches!(key.first(), Some(2 | 3)) =>
            {
                let hash = bitcoin_hashes::hash160::Hash::hash(key).to_byte_array();
                Some(witness_v0_script(&hash))
            }
            _ => None,
        },
        ScriptPubKeyType::PubKeyHash => match script {
            [
                OP_DUP,
                OP_HASH160,
                20,
                hash @ ..,
                OP_EQUALVERIFY,
                OP_CHECKSIG,
            ] if hash.len() == PUBKEY_HASH_LENGTH => Some(witness_v0_script(hash)),
            _ => None,
        },
        ScriptPubKeyType::Multisig => match script {
            [body @ .., OP_CHECKMULTISIG] => {
                let (_, keys) = multisig(body)?;
                if !keys.iter().all(|key| {
                    matches!(
                        (key.first(), key.len()),
                        (Some(2 | 3), COMPRESSED_PUBKEY_LENGTH)
                    )
                }) {
                    return None;
                }
                let hash = bitcoin_hashes::sha256::Hash::hash(script).to_byte_array();
                Some(witness_v0_script(&hash))
            }
            _ => None,
        },
        ScriptPubKeyType::NonStandard => {
            let hash = bitcoin_hashes::sha256::Hash::hash(script).to_byte_array();
            Some(witness_v0_script(&hash))
        }
        ScriptPubKeyType::ScriptHash
        | ScriptPubKeyType::NullData
        | ScriptPubKeyType::WitnessV0KeyHash
        | ScriptPubKeyType::WitnessV0ScriptHash
        | ScriptPubKeyType::WitnessV1Taproot
        | ScriptPubKeyType::WitnessUnknown
        | ScriptPubKeyType::Anchor => None,
    }
}

fn location_fields(location: TransactionLocation) -> Vec<(String, crate::json::Value)> {
    let TransactionLocation {
        source,
        hash,
        time,
        confirmations,
    } = location;
    let block_time = u64::from(time);
    let mut fields = vec![
        (
            String::from("blockhash"),
            crate::json::Value::String(crate::chain::hash_display(hash).to_string()),
        ),
        (
            String::from("confirmations"),
            crate::json::Value::unsigned(confirmations.get()),
        ),
        (
            String::from("time"),
            crate::json::Value::unsigned(block_time),
        ),
        (
            String::from("blocktime"),
            crate::json::Value::unsigned(block_time),
        ),
    ];
    match source {
        TransactionSource::Explicit => fields.push((
            String::from("in_active_chain"),
            crate::json::Value::Bool(true),
        )),
        TransactionSource::Indexed => {}
    }
    fields
}

fn read_stored_block_error(error: crate::chain::ReadStoredBlockError) -> RpcError {
    match error {
        crate::chain::ReadStoredBlockError::NotFound => {
            RpcError::new(RPC_INVALID_ADDRESS_OR_KEY, "Block not found")
        }
        crate::chain::ReadStoredBlockError::NoDatadir => {
            RpcError::new(RPC_MISC_ERROR, "Block not available (no datadir)")
        }
        crate::chain::ReadStoredBlockError::NotStored => {
            RpcError::new(RPC_MISC_ERROR, "Block not available (not stored)")
        }
        crate::chain::ReadStoredBlockError::Pruned => {
            RpcError::new(RPC_MISC_ERROR, "Block not available (pruned data)")
        }
        crate::chain::ReadStoredBlockError::ReadFailed => {
            RpcError::new(RPC_INTERNAL_ERROR, "Block data could not be read")
        }
    }
}

fn transaction_not_in_block() -> RpcError {
    RpcError::new(
        RPC_INVALID_ADDRESS_OR_KEY,
        "No such transaction found in the provided block.",
    )
}

fn execute_get_raw_transaction_bytes(
    raw_block: &[u8],
    info: &crate::chain::HeaderInfo,
    txid: bitcoin_hashes::sha256d::Hash,
    verbosity: Verbosity,
    target: &ReplyTarget,
) -> Result<DispatchReply, DispatchError> {
    let transaction = match crate::block::Block::find_stored_transaction(raw_block, txid) {
        Ok(Some(transaction)) => transaction,
        Ok(None) => return Err(transaction_not_in_block().into()),
        Err(crate::block::RawBlockTransactionError::Decode) => {
            return Err(
                RpcError::new(RPC_INTERNAL_ERROR, "Block data could not be decoded").into(),
            );
        }
        Err(crate::block::RawBlockTransactionError::Empty) => {
            return Err(RpcError::new(RPC_INTERNAL_ERROR, "Block data has no transactions").into());
        }
    };
    assert_eq!(transaction.txid(), txid);
    let ReplyTarget::Encode {
        envelope,
        bytes_max,
    } = target
    else {
        return Ok(DispatchReply::Omitted);
    };
    let encoded = match verbosity {
        Verbosity::Hex => envelope.encode_hex(transaction.raw(), *bytes_max)?,
        Verbosity::Json => {
            let location = TransactionLocation::in_block(info, TransactionSource::Explicit);
            let value = transaction_json(&transaction.decode(), transaction.raw(), Some(location));
            envelope.encode_value(&value, *bytes_max)?
        }
    };
    Ok(DispatchReply::Encoded(encoded))
}

fn execute_get_raw_transaction(
    plan: crate::chain::BlockReadPlan,
    txid: bitcoin_hashes::sha256d::Hash,
    verbosity: Verbosity,
    target: &ReplyTarget,
) -> Result<DispatchReply, DispatchError> {
    let raw_block = plan.read_raw().map_err(read_stored_block_error)?;
    execute_get_raw_transaction_bytes(&raw_block, &plan.info(), txid, verbosity, target)
}

fn execute_get_raw_transaction_details(
    plan: &crate::chain::BlockReadPlan,
    network: crate::chainparams::Network,
    txid: bitcoin_hashes::sha256d::Hash,
    source: TransactionSource,
    target: ReplyTarget,
) -> Result<DispatchReply, DispatchError> {
    let block = block_details::BlockWithSpent::read(plan, network)
        .map_err(read_stored_block_error)?
        .ok_or_else(|| {
            RpcError::new(
                RPC_MISC_ERROR,
                "The outputs that the block spends are too large for verbosity 2",
            )
        })?;
    let value = block
        .transaction_json(txid, source)
        .map_err(|message| RpcError::new(RPC_INTERNAL_ERROR, message))?
        .ok_or_else(transaction_not_in_block)?;
    encode_reply(&value, target)
}

fn execute_get_block_bytes(
    raw: &[u8],
    info: crate::chain::HeaderInfo,
    verbosity: Verbosity,
    target: &ReplyTarget,
) -> Result<DispatchReply, DispatchError> {
    match verbosity {
        Verbosity::Hex => {
            let ReplyTarget::Encode {
                envelope,
                bytes_max,
            } = target
            else {
                return Ok(DispatchReply::Omitted);
            };
            return Ok(DispatchReply::Encoded(
                envelope.encode_hex(raw, *bytes_max)?,
            ));
        }
        Verbosity::Json => {}
    }

    let value =
        block_json(raw, info).map_err(|message| RpcError::new(RPC_INTERNAL_ERROR, message))?;
    let ReplyTarget::Encode {
        envelope,
        bytes_max,
    } = target
    else {
        return Ok(DispatchReply::Omitted);
    };
    Ok(DispatchReply::Encoded(
        envelope.encode_value(&value, *bytes_max)?,
    ))
}

pub(crate) fn block_json(
    raw: &[u8],
    info: crate::chain::HeaderInfo,
) -> Result<crate::json::Value, &'static str> {
    let (mut fields, txids) = block_fields(raw, info)?;
    fields.push((
        String::from("tx"),
        crate::json::Value::reversed_hex_array(
            txids.len(),
            txids.iter().map(|txid| txid.to_byte_array()),
        ),
    ));
    Ok(crate::json::Value::Object(fields))
}

pub(crate) type BlockFields = (
    Vec<(String, crate::json::Value)>,
    Vec<bitcoin_hashes::sha256d::Hash>,
);

pub(crate) fn block_fields(
    raw: &[u8],
    info: crate::chain::HeaderInfo,
) -> Result<BlockFields, &'static str> {
    let summary =
        crate::block::Block::scan_summary(raw).ok_or("Block data could not be decoded")?;
    if summary.header.hash() != info.hash {
        return Err("Block data hash mismatch");
    }
    let sizes = BlockSizes {
        stripped: summary.size_without_witness(),
        total: summary.size_with_witness(),
        weight: summary.weight(),
    };
    let transactions = summary
        .transactions
        .ok_or("Block data has no transactions")?;
    let coinbase_in = transactions
        .first
        .coinbase_input()
        .ok_or("Block data has no coinbase input")?;
    if let crate::chain::HeaderStatus::Connected {
        tx_count: Some(tx_count),
        ..
    } = info.status
        && usize_to_u64(transactions.txids.len()) != u64::from(tx_count.get())
    {
        return Err("Block data transaction count mismatch");
    }

    let fields = block_summary_fields(info, sizes, &transactions.first, coinbase_in);
    Ok((fields, transactions.txids))
}

#[derive(Clone, Copy)]
struct BlockSizes {
    stripped: usize,
    total: usize,
    weight: usize,
}

impl BlockSizes {
    fn from_base_and_witness(size_without_witness: usize, witness_bytes: usize) -> BlockSizes {
        assert!(size_without_witness > crate::block::BLOCK_HEADER_SIZE);
        assert!(matches!(witness_bytes, 0 | 4..));
        let total = size_without_witness.saturating_add(witness_bytes);
        let weight = crate::block::weight_from_base(size_without_witness, witness_bytes);
        BlockSizes {
            stripped: size_without_witness,
            total,
            weight,
        }
    }
}

fn block_summary_fields(
    info: crate::chain::HeaderInfo,
    sizes: BlockSizes,
    first: &crate::transaction::Transaction,
    coinbase_in: &crate::transaction::TxIn,
) -> Vec<(String, crate::json::Value)> {
    assert!(sizes.stripped > crate::block::BLOCK_HEADER_SIZE);
    assert!(sizes.total >= sizes.stripped);
    assert!(sizes.weight >= sizes.total);
    assert!(coinbase_in.previous_output.is_null());
    let sizes = [
        ("strippedsize", sizes.stripped),
        ("size", sizes.total),
        ("weight", sizes.weight),
    ];

    let mut coinbase_fields = Vec::with_capacity(5);
    coinbase_fields.push((
        String::from("version"),
        crate::json::Value::unsigned(u64::from(first.version())),
    ));
    coinbase_fields.push((
        String::from("locktime"),
        crate::json::Value::unsigned(u64::from(first.lock_time().to_u32())),
    ));
    coinbase_fields.push((
        String::from("sequence"),
        crate::json::Value::unsigned(u64::from(coinbase_in.sequence)),
    ));
    coinbase_fields.push((
        String::from("coinbase"),
        crate::json::Value::String(hex_lower(&coinbase_in.script_sig)),
    ));
    if let Some(witness_item) = coinbase_in.witness.single_item() {
        coinbase_fields.push((
            String::from("witness"),
            crate::json::Value::String(hex_lower(witness_item)),
        ));
    }

    let mut fields = header_fields(info);
    for (name, size) in sizes {
        fields.push((
            String::from(name),
            crate::json::Value::unsigned(usize_to_u64(size)),
        ));
    }
    fields.push((
        String::from("coinbase_tx"),
        crate::json::Value::Object(coinbase_fields),
    ));
    fields
}

fn execute_get_block_details(
    block: block_details::BlockWithSpent,
    details: block_details::TransactionDetails,
    target: &ReplyTarget,
) -> Result<DispatchReply, DispatchError> {
    let ReplyTarget::Encode {
        envelope,
        bytes_max,
    } = target
    else {
        return Ok(DispatchReply::Omitted);
    };
    let encoded = crate::json::Encoded::streamed_reply(envelope.ok_frame(), *bytes_max, |out| {
        block.write_to(details, out)
    })
    .map_err(|error| match error {
        block_details::Error::Invalid(message) => {
            DispatchError::Rpc(RpcError::new(RPC_INTERNAL_ERROR, message))
        }
        block_details::Error::ReplyTooLarge => DispatchError::ResponseTooLarge,
    })?;
    Ok(DispatchReply::Encoded(encoded))
}

fn execute_get_block(
    plan: &crate::chain::BlockReadPlan,
    network: crate::chainparams::Network,
    verbosity: BlockVerbosity,
    target: &ReplyTarget,
) -> Result<DispatchReply, DispatchError> {
    match verbosity {
        BlockVerbosity::Summary(verbosity) => {
            let raw = plan.read_raw().map_err(read_stored_block_error)?;
            execute_get_block_bytes(&raw, plan.info(), verbosity, target)
        }
        BlockVerbosity::Transactions(details) => {
            let block = block_details::BlockWithSpent::read(plan, network)
                .map_err(read_stored_block_error)?
                .ok_or_else(|| {
                    RpcError::new(
                        RPC_MISC_ERROR,
                        "The outputs that the block spends are too large for verbosity 2 or 3",
                    )
                })?;
            execute_get_block_details(block, details, target)
        }
    }
}

pub(crate) fn header_fields(info: crate::chain::HeaderInfo) -> Vec<(String, crate::json::Value)> {
    let (confirmations, tx_count, next_hash) = match info.status {
        crate::chain::HeaderStatus::Connected {
            confirmations,
            tx_count,
            next_hash,
        } => (
            crate::json::Value::unsigned(confirmations.get()),
            tx_count.map_or(0, std::num::NonZeroU32::get),
            next_hash,
        ),
        crate::chain::HeaderStatus::Unconnected => (crate::json::Value::integer(-1), 0, None),
    };

    let mut fields = Vec::with_capacity(21);
    fields.push((
        String::from("hash"),
        crate::json::Value::String(crate::chain::hash_display(info.hash).to_string()),
    ));
    fields.push((String::from("confirmations"), confirmations));
    fields.push((
        String::from("height"),
        crate::json::Value::unsigned(usize_to_u64(info.height)),
    ));
    fields.push((
        String::from("version"),
        crate::json::Value::integer(i64::from(info.header.version)),
    ));
    fields.push((
        String::from("versionHex"),
        crate::json::Value::String(format!(
            "{:08x}",
            u32::from_ne_bytes(info.header.version.to_ne_bytes())
        )),
    ));
    fields.push((
        String::from("merkleroot"),
        crate::json::Value::String(hex_lower_reversed(&info.header.merkle_root)),
    ));
    fields.push((
        String::from("time"),
        crate::json::Value::unsigned(u64::from(info.header.time)),
    ));
    fields.push((
        String::from("mediantime"),
        crate::json::Value::unsigned(u64::from(info.median_time)),
    ));
    fields.push((
        String::from("nonce"),
        crate::json::Value::unsigned(u64::from(info.header.nonce)),
    ));
    fields.push((
        String::from("bits"),
        crate::json::Value::String(format!("{:08x}", info.header.bits)),
    ));
    fields.push((
        String::from("target"),
        crate::json::Value::String(hex_lower(&info.target)),
    ));
    fields.push((
        String::from("difficulty"),
        crate::json::Value::float(crate::pow::difficulty(info.header.bits)),
    ));
    fields.push((
        String::from("chainwork"),
        crate::json::Value::String(info.chain_work.to_string()),
    ));
    fields.push((
        String::from("nTx"),
        crate::json::Value::unsigned(u64::from(tx_count)),
    ));
    if let Some(prev) = info.prev_hash {
        fields.push((
            String::from("previousblockhash"),
            crate::json::Value::String(crate::chain::hash_display(prev).to_string()),
        ));
    }
    if let Some(next) = next_hash {
        fields.push((
            String::from("nextblockhash"),
            crate::json::Value::String(crate::chain::hash_display(next).to_string()),
        ));
    }
    fields
}

fn chain_tip_json(
    height: usize,
    hash: bitcoin_hashes::sha256d::Hash,
    branch_len: usize,
    status: &'static str,
) -> crate::json::Value {
    crate::json::Value::Object(vec![
        (
            String::from("height"),
            crate::json::Value::unsigned(usize_to_u64(height)),
        ),
        (
            String::from("hash"),
            crate::json::Value::String(crate::chain::hash_display(hash).to_string()),
        ),
        (
            String::from("branchlen"),
            crate::json::Value::unsigned(usize_to_u64(branch_len)),
        ),
        (
            String::from("status"),
            crate::json::Value::String(String::from(status)),
        ),
    ])
}

fn usize_to_u64(value: usize) -> u64 {
    const _: () = assert!(size_of::<usize>() <= size_of::<u64>());
    u64::try_from(value).expect("usize fits in u64")
}

fn service_flag_names_json(services: crate::protocol::ServiceFlags) -> crate::json::Value {
    let bits = services.bits();
    let count = usize::try_from(bits.count_ones()).expect("u32 fits in usize");
    let mut names = Vec::with_capacity(count);
    for bit in 0_u32..u64::BITS {
        if bits & (1_u64 << bit) != 0 {
            let name = match bit {
                0 => String::from("NETWORK"),
                2 => String::from("BLOOM"),
                3 => String::from("WITNESS"),
                6 => String::from("COMPACT_FILTERS"),
                10 => String::from("NETWORK_LIMITED"),
                11 => String::from("P2P_V2"),
                12 => String::from("UTREEXO"),
                13 => String::from("UTREEXO_ARCHIVE"),
                24 => String::from("BSPENT"),
                _ => format!("UNKNOWN[2^{bit}]"),
            };
            names.push(crate::json::Value::String(name));
        }
    }
    assert_eq!(names.len(), count);
    crate::json::Value::Array(names)
}

fn sanitize_subver(bytes: &[u8]) -> String {
    assert!(bytes.len() <= crate::protocol::USER_AGENT_LENGTH_MAX);
    let mut out = String::with_capacity(bytes.len());
    for &byte in bytes {
        if matches!(
            byte,
            b'a'..=b'z'
                | b'A'..=b'Z'
                | b'0'..=b'9'
                | b' '
                | b'.'
                | b','
                | b';'
                | b'-'
                | b'_'
                | b'/'
                | b':'
                | b'?'
                | b'@'
                | b'('
                | b')'
        ) {
            out.push(char::from(byte));
        }
    }
    assert!(out.len() <= bytes.len());
    out
}

fn remote_addr_network_name(addr: &crate::net::RemoteAddr) -> &'static str {
    match addr {
        crate::net::RemoteAddr::Socket(sock) => net_addr_network_name(sock.addr()),
        crate::net::RemoteAddr::Domain { host, .. } => {
            if crate::net::is_onion_host(host) {
                "onion"
            } else {
                "not_publicly_routable"
            }
        }
    }
}

fn net_addr_network_name(addr: crate::net::NetAddr) -> &'static str {
    match addr.to_canonical() {
        crate::net::NetAddr::V4(v4) => ip_network_name(std::net::IpAddr::V4(v4)),
        crate::net::NetAddr::V6(v6) => ip_network_name(std::net::IpAddr::V6(v6)),
        crate::net::NetAddr::TorV3(_) => "onion",
    }
}

fn ip_network_name(ip: std::net::IpAddr) -> &'static str {
    match ip.to_canonical() {
        std::net::IpAddr::V4(v4) => {
            if ipv4_is_routable(v4) {
                "ipv4"
            } else {
                "not_publicly_routable"
            }
        }
        std::net::IpAddr::V6(v6) => {
            if ipv6_is_routable(v6) {
                "ipv6"
            } else {
                "not_publicly_routable"
            }
        }
    }
}

fn ipv4_is_routable(ip: std::net::Ipv4Addr) -> bool {
    !matches!(
        ip.octets(),
        [0 | 10 | 127, ..]
            | [100, 64..=127, ..]
            | [169, 254, ..]
            | [172, 16..=31, ..]
            | [192, 0, 2, _]
            | [192, 168, ..]
            | [198, 18..=19, ..]
            | [198, 51, 100, _]
            | [203, 0, 113, _]
            | [255, 255, 255, 255]
    )
}

fn ipv6_is_routable(ip: std::net::Ipv6Addr) -> bool {
    !matches!(
        ip.octets(),
        [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 | 1]
            | [0x20, 0x01, 0x0d, 0xb8, ..]
            | [0x20, 0x01, 0x00, 0x10..=0x2f, ..]
            | [0xfc | 0xfd, ..]
            | [0xfe, 0x80, 0, 0, 0, 0, 0, 0, ..]
    )
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum JsonRpcVersion {
    V1,
    V2,
}

#[derive(Debug)]
enum ReplyMode {
    V1 { id: crate::json::Value },
    V2 { id: crate::json::Value },
    V2Notification,
}

#[derive(Debug)]
struct RpcRequest {
    reply: ReplyMode,
    method: String,
    params: Params,
}

#[derive(Debug)]
enum Params {
    Positional(Vec<crate::json::Value>),
    Named(Vec<(String, crate::json::Value)>),
}

#[derive(Debug, PartialEq, Eq)]
struct RpcError {
    code: i64,
    message: String,
}

impl RpcError {
    fn new(code: i64, message: impl Into<String>) -> RpcError {
        RpcError {
            code,
            message: message.into(),
        }
    }
}

fn parse_rpc_request(
    entries: Vec<(String, crate::json::Value)>,
) -> Result<RpcRequest, (JsonRpcVersion, crate::json::Value, RpcError)> {
    let mut id_entry = None;
    let mut jsonrpc_entry = None;
    let mut method_entry = None;
    let mut params_entry = None;

    for (key, value) in entries {
        match key.as_str() {
            "id" if id_entry.is_none() => id_entry = Some(value),
            "jsonrpc" if jsonrpc_entry.is_none() => jsonrpc_entry = Some(value),
            "method" if method_entry.is_none() => method_entry = Some(value),
            "params" if params_entry.is_none() => params_entry = Some(value),
            _ => {}
        }
    }

    let version = match jsonrpc_entry.as_ref() {
        None | Some(crate::json::Value::Null) => JsonRpcVersion::V1,
        Some(crate::json::Value::String(text)) if text == "1.0" => JsonRpcVersion::V1,
        Some(crate::json::Value::String(text)) if text == "2.0" => JsonRpcVersion::V2,
        Some(crate::json::Value::String(_)) => {
            return Err((
                JsonRpcVersion::V1,
                id_entry.unwrap_or(crate::json::Value::Null),
                RpcError::new(RPC_INVALID_REQUEST, "JSON-RPC version not supported"),
            ));
        }
        Some(_) => {
            return Err((
                JsonRpcVersion::V1,
                id_entry.unwrap_or(crate::json::Value::Null),
                RpcError::new(RPC_INVALID_REQUEST, "jsonrpc field must be a string"),
            ));
        }
    };

    if version == JsonRpcVersion::V2
        && let Some(id) = &id_entry
        && !matches!(
            id,
            crate::json::Value::Null
                | crate::json::Value::Number(_)
                | crate::json::Value::String(_)
        )
    {
        return Err((
            JsonRpcVersion::V2,
            crate::json::Value::Null,
            RpcError::new(
                RPC_INVALID_REQUEST,
                "JSON-RPC 2.0 id must be a string, number, or null",
            ),
        ));
    }

    let method = match &mut method_entry {
        None | Some(crate::json::Value::Null) => {
            return Err((
                version,
                id_entry.unwrap_or(crate::json::Value::Null),
                RpcError::new(RPC_INVALID_REQUEST, "Missing method"),
            ));
        }
        Some(crate::json::Value::String(method)) => std::mem::take(method),
        Some(_) => {
            return Err((
                version,
                id_entry.unwrap_or(crate::json::Value::Null),
                RpcError::new(RPC_INVALID_REQUEST, "Method must be a string"),
            ));
        }
    };

    let params = match &mut params_entry {
        None | Some(crate::json::Value::Null) => Params::Positional(Vec::new()),
        Some(crate::json::Value::Array(values)) => Params::Positional(std::mem::take(values)),
        Some(crate::json::Value::Object(entries)) => Params::Named(std::mem::take(entries)),
        Some(_) => {
            return Err((
                version,
                id_entry.unwrap_or(crate::json::Value::Null),
                RpcError::new(RPC_INVALID_REQUEST, "Params must be an array or object"),
            ));
        }
    };

    let reply = match (version, id_entry) {
        (JsonRpcVersion::V1, id) => ReplyMode::V1 {
            id: id.unwrap_or(crate::json::Value::Null),
        },
        (JsonRpcVersion::V2, Some(id)) => ReplyMode::V2 { id },
        (JsonRpcVersion::V2, None) => ReplyMode::V2Notification,
    };

    Ok(RpcRequest {
        reply,
        method,
        params,
    })
}

fn require_no_params(params: Params) -> Result<(), RpcError> {
    take_params::<0>(params, &[]).map(|_| ())
}

fn take_params<const N: usize>(
    params: Params,
    args: &[HelpArg; N],
) -> Result<[Option<crate::json::Value>; N], RpcError> {
    assert!(args.iter().all(|arg| !arg.name.is_empty()));
    let mut slots: [Option<crate::json::Value>; N] = std::array::from_fn(|_| None);
    let positional = match params {
        Params::Positional(values) => Some(values),
        Params::Named(entries) => {
            let mut positional = None;
            for (key, mut value) in entries {
                if let Some(index) = args.iter().position(|arg| arg.accepts(&key)) {
                    assert!(index < N);
                    if slots[index].is_some() {
                        return Err(RpcError::new(
                            RPC_INVALID_PARAMETER,
                            format!("Duplicate named parameter {key}"),
                        ));
                    }
                    slots[index] = Some(value);
                } else if key == "args" {
                    if positional.is_some() {
                        return Err(RpcError::new(
                            RPC_INVALID_PARAMETER,
                            "Duplicate named parameter args",
                        ));
                    }
                    let crate::json::Value::Array(values) = &mut value else {
                        return Err(RpcError::new(
                            RPC_INVALID_PARAMETER,
                            "Named parameter args must be an array",
                        ));
                    };
                    positional = Some(std::mem::take(values));
                } else {
                    return Err(RpcError::new(
                        RPC_INVALID_PARAMETER,
                        format!("Unknown named parameter {key}"),
                    ));
                }
            }
            positional
        }
    };
    if let Some(values) = positional {
        if values.len() > N {
            return Err(RpcError::new(RPC_MISC_ERROR, "Too many parameters"));
        }
        for (index, value) in values.into_iter().enumerate() {
            assert!(index < N);
            if slots[index].is_some() {
                return Err(RpcError::new(
                    RPC_INVALID_PARAMETER,
                    format!("Parameter {} specified multiple times", args[index].name),
                ));
            }
            slots[index] = Some(value);
        }
    }
    Ok(slots)
}

enum BatchOutput {
    Empty,
    NoContent,
    Parts {
        parts: Vec<crate::json::Encoded>,
        total_bytes: usize,
    },
}

fn join_batch_parts(parts: Vec<crate::json::Encoded>, total_bytes: usize) -> String {
    assert!(!parts.is_empty());
    assert!(parts.len() <= BATCH_REQUESTS_MAX);
    assert!(total_bytes > BATCH_RESPONSE_END.len());
    let mut out = crate::json::Writer::exact(total_bytes);
    for (index, part) in parts.into_iter().enumerate() {
        out.write_char(if index == 0 { '[' } else { ',' })
            .expect("batch separator fits exact total_bytes");
        part.write_to(&mut out)
            .expect("batch part fits exact total_bytes");
    }
    out.write_str(BATCH_RESPONSE_END)
        .expect("batch end fits exact total_bytes");
    let body = out.into_string();
    assert_eq!(body.len(), total_bytes);
    assert_eq!(body.capacity(), total_bytes);
    body
}

#[derive(Clone, Copy)]
enum ReplyFraming {
    Singleton,
    Batch,
    #[cfg(test)]
    RawResult,
}

#[derive(Clone)]
struct ReplyEnvelope {
    version: JsonRpcVersion,
    framing: ReplyFraming,
    id_json: std::sync::Arc<str>,
}

impl ReplyEnvelope {
    fn new(version: JsonRpcVersion, framing: ReplyFraming, id_json: crate::json::Encoded) -> Self {
        let id_json = std::sync::Arc::<str>::from(id_json.into_string());
        assert!(!id_json.is_empty());
        Self {
            version,
            framing,
            id_json,
        }
    }

    #[cfg(test)]
    fn raw_result() -> Self {
        Self {
            version: JsonRpcVersion::V2,
            framing: ReplyFraming::RawResult,
            id_json: std::sync::Arc::from(""),
        }
    }

    fn ok_frame(&self) -> crate::json::ReplyFrame<'_> {
        let (prefix, middle) = reply_ok_parts(self.version);
        match self.framing {
            ReplyFraming::Singleton => crate::json::ReplyFrame {
                prefix,
                middle,
                id_json: &self.id_json,
                suffix: "}\n",
            },
            ReplyFraming::Batch => crate::json::ReplyFrame {
                prefix,
                middle,
                id_json: &self.id_json,
                suffix: "}",
            },
            #[cfg(test)]
            ReplyFraming::RawResult => crate::json::ReplyFrame {
                prefix: "",
                middle: "",
                id_json: "",
                suffix: "",
            },
        }
    }

    fn error_frame(&self) -> crate::json::ReplyFrame<'_> {
        let prefix = match self.version {
            JsonRpcVersion::V2 => r#"{"jsonrpc":"2.0","error":"#,
            JsonRpcVersion::V1 => r#"{"result":null,"error":"#,
        };
        let suffix = match self.framing {
            ReplyFraming::Singleton => "}\n",
            ReplyFraming::Batch => "}",
            #[cfg(test)]
            ReplyFraming::RawResult => {
                unreachable!("raw result framing does not encode errors")
            }
        };
        crate::json::ReplyFrame {
            prefix,
            middle: r#","id":"#,
            id_json: &self.id_json,
            suffix,
        }
    }

    fn encode_hex(
        &self,
        bytes: &[u8],
        bytes_max: usize,
    ) -> Result<crate::json::Encoded, ResponseTooLarge> {
        crate::json::Encoded::hex_reply(self.ok_frame(), bytes, bytes_max)
            .map_err(|_| ResponseTooLarge)
    }

    fn encode_value(
        &self,
        value: &crate::json::Value,
        bytes_max: usize,
    ) -> Result<crate::json::Encoded, ResponseTooLarge> {
        crate::json::Encoded::value_reply(self.ok_frame(), value, bytes_max)
            .map_err(|_| ResponseTooLarge)
    }

    fn encode_error(
        &self,
        error: RpcError,
        bytes_max: usize,
    ) -> Result<crate::json::Encoded, ResponseTooLarge> {
        let error_obj = error_object(error);
        crate::json::Encoded::value_reply(self.error_frame(), &error_obj, bytes_max)
            .map_err(|_| ResponseTooLarge)
    }
}

#[derive(Clone)]
enum ReplyTarget {
    Omit,
    Encode {
        envelope: ReplyEnvelope,
        bytes_max: usize,
    },
}

#[derive(Debug)]
enum DispatchReply {
    Omitted,
    Encoded(crate::json::Encoded),
}

#[derive(Debug)]
struct ResponseTooLarge;

#[derive(Debug)]
enum DispatchError {
    Rpc(RpcError),
    ResponseTooLarge,
}

impl From<RpcError> for DispatchError {
    fn from(error: RpcError) -> Self {
        Self::Rpc(error)
    }
}

impl From<ResponseTooLarge> for DispatchError {
    fn from(ResponseTooLarge: ResponseTooLarge) -> Self {
        Self::ResponseTooLarge
    }
}

fn encode_reply(
    value: &crate::json::Value,
    target: ReplyTarget,
) -> Result<DispatchReply, DispatchError> {
    match target {
        ReplyTarget::Omit => Ok(DispatchReply::Omitted),
        ReplyTarget::Encode {
            envelope,
            bytes_max,
        } => Ok(DispatchReply::Encoded(
            envelope.encode_value(value, bytes_max)?,
        )),
    }
}

enum ReplyOutcome {
    Omitted,
    Result(crate::json::Encoded),
    Error {
        version: JsonRpcVersion,
        code: i64,
        encoded: crate::json::Encoded,
    },
    TooLarge,
}

async fn dispatch_reply(
    reply: ReplyMode,
    framing: ReplyFraming,
    bytes_max: Option<usize>,
    run: impl AsyncFnOnce(ReplyTarget) -> Result<DispatchReply, DispatchError>,
) -> ReplyOutcome {
    let (version, id) = match reply {
        ReplyMode::V2Notification => match run(ReplyTarget::Omit).await {
            Ok(DispatchReply::Omitted) | Err(DispatchError::Rpc(_)) => {
                return ReplyOutcome::Omitted;
            }
            Ok(DispatchReply::Encoded(_)) => {
                unreachable!("notification never encodes a reply");
            }
            Err(DispatchError::ResponseTooLarge) => {
                unreachable!("notification has no byte limit");
            }
        },
        ReplyMode::V2 { id } => (JsonRpcVersion::V2, id),
        ReplyMode::V1 { id } => (JsonRpcVersion::V1, id),
    };
    let Some(bytes_max) = bytes_max else {
        return ReplyOutcome::TooLarge;
    };
    let Ok(id_json) = crate::json::Encoded::from_value(&id, bytes_max) else {
        return ReplyOutcome::TooLarge;
    };
    let envelope = ReplyEnvelope::new(version, framing, id_json);
    let target = ReplyTarget::Encode {
        envelope: envelope.clone(),
        bytes_max,
    };
    match run(target).await {
        Ok(DispatchReply::Encoded(encoded)) => ReplyOutcome::Result(encoded),
        Ok(DispatchReply::Omitted) => {
            unreachable!("encoded reply cannot be omitted");
        }
        Err(DispatchError::Rpc(error)) => {
            let code = error.code;
            match envelope.encode_error(error, bytes_max) {
                Ok(encoded) => ReplyOutcome::Error {
                    version,
                    code,
                    encoded,
                },
                Err(ResponseTooLarge) => ReplyOutcome::TooLarge,
            }
        }
        Err(DispatchError::ResponseTooLarge) => ReplyOutcome::TooLarge,
    }
}

async fn reply_singleton(
    reply: ReplyMode,
    run: impl AsyncFnOnce(ReplyTarget) -> Result<DispatchReply, DispatchError>,
) -> crate::http::Response {
    match dispatch_reply(reply, ReplyFraming::Singleton, Some(usize::MAX), run).await {
        ReplyOutcome::Omitted => crate::http::Response::NoContent,
        ReplyOutcome::Result(encoded)
        | ReplyOutcome::Error {
            version: JsonRpcVersion::V2,
            encoded,
            ..
        } => crate::http::Response::Ok {
            content_type: CONTENT_TYPE_JSON,
            body: encoded.into_string(),
        },
        ReplyOutcome::Error {
            version: JsonRpcVersion::V1,
            code,
            encoded,
        } => crate::http::Response::JsonError {
            status: legacy_error_status(code),
            body: encoded.into_string(),
        },
        ReplyOutcome::TooLarge => {
            unreachable!("singleton response has no byte limit");
        }
    }
}

fn object<const N: usize>(entries: [(&str, crate::json::Value); N]) -> crate::json::Value {
    crate::json::Value::Object(
        entries
            .into_iter()
            .map(|(name, value)| (String::from(name), value))
            .collect(),
    )
}

fn int_param(value: &crate::json::Value) -> Result<i32, RpcError> {
    let integer = value
        .as_i64()
        .ok_or_else(|| RpcError::new(RPC_TYPE_ERROR, "JSON value is not an integer as expected"))?;
    i32::try_from(integer).map_err(|_| RpcError::new(RPC_MISC_ERROR, "JSON integer out of range"))
}

fn wait_timeout_param(
    value: Option<&crate::json::Value>,
) -> Result<Option<std::time::Duration>, RpcError> {
    let milliseconds = match value.filter(|value| !value.is_null()) {
        Some(value) => int_param(value)?,
        None => 0,
    };
    let milliseconds = u64::try_from(milliseconds)
        .map_err(|_| RpcError::new(RPC_MISC_ERROR, "Negative timeout"))?;
    Ok((milliseconds > 0).then(|| std::time::Duration::from_millis(milliseconds)))
}

fn reply_ok_parts(version: JsonRpcVersion) -> (&'static str, &'static str) {
    match version {
        JsonRpcVersion::V2 => (r#"{"jsonrpc":"2.0","result":"#, r#","id":"#),
        JsonRpcVersion::V1 => (r#"{"result":"#, r#","error":null,"id":"#),
    }
}

fn error_object(error: RpcError) -> crate::json::Value {
    crate::json::Value::Object(vec![
        (
            String::from("code"),
            crate::json::Value::integer(error.code),
        ),
        (
            String::from("message"),
            crate::json::Value::String(error.message),
        ),
    ])
}

fn reply_error(
    version: JsonRpcVersion,
    error: RpcError,
    id: crate::json::Value,
) -> crate::json::Value {
    let error_obj = error_object(error);
    let mut fields = Vec::with_capacity(4);
    if version == JsonRpcVersion::V2 {
        fields.push((
            String::from("jsonrpc"),
            crate::json::Value::String(String::from("2.0")),
        ));
    }
    if version == JsonRpcVersion::V1 {
        fields.push((String::from("result"), crate::json::Value::Null));
    }
    fields.push((String::from("error"), error_obj));
    fields.push((String::from("id"), id));
    crate::json::Value::Object(fields)
}

fn json_line(value: &crate::json::Value) -> String {
    let mut text = value.to_json();
    text.push('\n');
    text
}

fn legacy_error_status(code: i64) -> crate::http::ErrorStatus {
    match code {
        RPC_INVALID_REQUEST => crate::http::ErrorStatus::BadRequest,
        RPC_METHOD_NOT_FOUND => crate::http::ErrorStatus::NotFound,
        _ => crate::http::ErrorStatus::InternalServerError,
    }
}

fn legacy_error_response(error: RpcError, id: crate::json::Value) -> crate::http::Response {
    let status = legacy_error_status(error.code);
    crate::http::Response::JsonError {
        status,
        body: json_line(&reply_error(JsonRpcVersion::V1, error, id)),
    }
}

fn parse_display_hash(text: &str) -> Result<bitcoin_hashes::sha256d::Hash, RpcError> {
    parse_hash_argument("blockhash", text)
}

pub(crate) fn display_hash(text: &str) -> Option<bitcoin_hashes::sha256d::Hash> {
    parse_display_hash(text).ok()
}

fn parse_hash_argument(name: &str, text: &str) -> Result<bitcoin_hashes::sha256d::Hash, RpcError> {
    let Ok(hex): Result<&[u8; 64], _> = text.as_bytes().try_into() else {
        return Err(RpcError::new(
            RPC_INVALID_PARAMETER,
            format!("{name} must be of length 64 (not {})", text.len()),
        ));
    };
    let Some(out) = hex_reversed_32(hex) else {
        return Err(RpcError::new(
            RPC_INVALID_PARAMETER,
            format!("{name} must be hexadecimal string"),
        ));
    };
    Ok(bitcoin_hashes::sha256d::Hash::from_byte_array(out))
}

pub(crate) fn hex_reversed_32(hex: &[u8; 64]) -> Option<[u8; 32]> {
    let (pairs, remainder) = hex.as_chunks::<2>();
    assert_eq!(remainder.len(), 0);
    assert_eq!(pairs.len(), 32);
    let mut out = [0_u8; 32];
    for (&[high_byte, low_byte], slot) in pairs.iter().zip(out.iter_mut().rev()) {
        let high = hex_nibble(high_byte)?;
        let low = hex_nibble(low_byte)?;
        *slot = (high << 4) + low;
    }
    Some(out)
}

pub(crate) fn hex_bytes(text: &str) -> Option<Vec<u8>> {
    let (pairs, remainder) = text.as_bytes().as_chunks::<2>();
    if !remainder.is_empty() {
        return None;
    }
    pairs
        .iter()
        .map(|&[high, low]| Some((hex_nibble(high)? << 4) + hex_nibble(low)?))
        .collect()
}

struct GenerateBlocksRequest {
    blocks_count: usize,
    tries_max: u64,
    script_pubkey: Vec<u8>,
}

impl GenerateBlocksRequest {
    fn new(blocks_count: usize, tries_max: u64, script_pubkey: Vec<u8>) -> Self {
        assert!(blocks_count <= GENERATE_BLOCKS_MAX);
        assert!(tries_max <= GENERATE_TRIES_MAX);
        assert!(!script_pubkey.is_empty());
        assert!(script_pubkey.len() <= crate::script::SCRIPT_SIZE_MAX);
        Self {
            blocks_count,
            tries_max,
            script_pubkey,
        }
    }
}

fn parse_generate_params(
    blocks_value: Option<crate::json::Value>,
    target_value: Option<crate::json::Value>,
    tries_value: Option<crate::json::Value>,
    blocks_name: &str,
    target_name: &str,
) -> Result<(usize, String, u64), RpcError> {
    assert!(!blocks_name.is_empty());
    assert!(!target_name.is_empty());
    let blocks_count = blocks_value
        .ok_or_else(|| RpcError::new(RPC_MISC_ERROR, format!("Missing parameter: {blocks_name}")))
        .and_then(|value| {
            bounded_integer_param(&value, blocks_name, usize_to_u64(GENERATE_BLOCKS_MAX))
        })?;
    let blocks_count =
        usize::try_from(blocks_count).expect("blocks_count is at most GENERATE_BLOCKS_MAX");
    let target = target_value
        .ok_or_else(|| RpcError::new(RPC_MISC_ERROR, format!("Missing parameter: {target_name}")))
        .and_then(into_str_param)?;
    let tries_max = match tries_value.filter(|value| !value.is_null()) {
        None => GENERATE_TRIES_DEFAULT,
        Some(value) => bounded_integer_param(&value, "maxtries", GENERATE_TRIES_MAX)?,
    };
    assert!(blocks_count <= GENERATE_BLOCKS_MAX);
    assert!(tries_max <= GENERATE_TRIES_MAX);
    Ok((blocks_count, target, tries_max))
}

fn resolve_descriptor_script(
    descriptor: &str,
) -> Result<Vec<u8>, crate::descriptor::SingleScriptError> {
    let parsed = crate::descriptor::Descriptor::parse(
        descriptor,
        crate::chainparams::Network::Regtest,
        false,
    )
    .map_err(crate::descriptor::SingleScriptError::Descriptor)?;
    let script_pubkey = parsed.single_script_pubkey()?;
    assert!(!script_pubkey.is_empty());
    assert!(script_pubkey.len() <= crate::script::SCRIPT_SIZE_MAX);
    Ok(script_pubkey)
}

fn ranged_descriptor_rpc_error() -> RpcError {
    RpcError::new(
        RPC_INVALID_PARAMETER,
        "Ranged descriptor not accepted. Maybe pass through deriveaddresses first?",
    )
}

fn descriptor_script_pubkey(descriptor: &str) -> Result<Vec<u8>, RpcError> {
    let script_pubkey = resolve_descriptor_script(descriptor).map_err(|error| match error {
        crate::descriptor::SingleScriptError::Ranged => ranged_descriptor_rpc_error(),
        crate::descriptor::SingleScriptError::Descriptor(error) => {
            RpcError::new(RPC_INVALID_ADDRESS_OR_KEY, error.to_string())
        }
    })?;
    assert!(!script_pubkey.is_empty());
    assert!(script_pubkey.len() <= crate::script::SCRIPT_SIZE_MAX);
    Ok(script_pubkey)
}

fn output_script_pubkey(output: &str) -> Result<Vec<u8>, RpcError> {
    let script_pubkey = match resolve_descriptor_script(output) {
        Ok(script_pubkey) => script_pubkey,
        Err(crate::descriptor::SingleScriptError::Ranged) => {
            return Err(ranged_descriptor_rpc_error());
        }
        Err(crate::descriptor::SingleScriptError::Descriptor(_)) => {
            crate::address::regtest_script_pubkey(output).ok_or_else(|| {
                RpcError::new(
                    RPC_INVALID_ADDRESS_OR_KEY,
                    "Error: Invalid address or descriptor",
                )
            })?
        }
    };
    assert!(!script_pubkey.is_empty());
    assert!(script_pubkey.len() <= crate::script::SCRIPT_SIZE_MAX);
    Ok(script_pubkey)
}

enum ListedTransaction {
    Raw(crate::transaction::Transaction),
    Id(bitcoin_hashes::sha256d::Hash),
}

fn listed_transactions(value: &crate::json::Value) -> Result<Vec<ListedTransaction>, RpcError> {
    let crate::json::Value::Array(items) = value else {
        return Err(RpcError::new(
            RPC_TYPE_ERROR,
            "JSON value is not an array as expected",
        ));
    };
    if items.len() > GENERATE_TRANSACTIONS_MAX {
        return Err(RpcError::new(
            RPC_INVALID_PARAMETER,
            format!("transactions must have at most {GENERATE_TRANSACTIONS_MAX} items"),
        ));
    }
    items
        .iter()
        .map(|item| listed_transaction(parse_str_param(item)?))
        .collect()
}

fn listed_transaction(text: &str) -> Result<ListedTransaction, RpcError> {
    if let Ok(txid) = parse_display_hash(text) {
        return Ok(ListedTransaction::Id(txid));
    }
    mempool::decode_transaction(text)
        .map(ListedTransaction::Raw)
        .ok_or_else(|| {
            RpcError::new(
                RPC_DESERIALIZATION_ERROR,
                "Transaction decode failed. Make sure the tx has at least one input.",
            )
        })
}

fn bounded_integer_param(
    value: &crate::json::Value,
    name: &str,
    max: u64,
) -> Result<u64, RpcError> {
    let integer = value
        .as_i64()
        .ok_or_else(|| RpcError::new(RPC_TYPE_ERROR, "JSON value is not an integer as expected"))?;
    u64::try_from(integer)
        .ok()
        .filter(|integer| *integer <= max)
        .ok_or_else(|| {
            RpcError::new(
                RPC_INVALID_PARAMETER,
                format!("{name} must be from 0 through {max}"),
            )
        })
}

fn takes_a_block(request: &crate::json::Value) -> bool {
    let crate::json::Value::Object(entries) = request else {
        return false;
    };
    entries
        .iter()
        .filter(|(key, _)| key == "method")
        .any(|(_, method)| {
            matches!(
                method.as_str().and_then(RpcMethod::parse),
                Some(
                    RpcMethod::SubmitBlock | RpcMethod::GenerateBlock | RpcMethod::GetBlockTemplate
                )
            )
        })
}

async fn mine_template(
    template: &std::sync::Arc<crate::mining::Template>,
    fees: crate::transaction::Amount,
) -> Result<crate::block::Block, RpcError> {
    let template = std::sync::Arc::clone(template);
    run_blocking(move || {
        let mut tries = GENERATE_TRIES_DEFAULT;
        template.mine(fees, &mut tries)
    })
    .await?
    .ok_or_else(|| RpcError::new(RPC_MISC_ERROR, "Failed to make block."))
}

async fn run_blocking<T: Send + 'static>(
    work: impl FnOnce() -> T + Send + 'static,
) -> Result<T, RpcError> {
    tokio::task::spawn_blocking(work)
        .await
        .map_err(|_| RpcError::new(RPC_INTERNAL_ERROR, "Worker task failed"))
}

fn chain_unavailable(error: crate::chain_owner::ChainCallError) -> RpcError {
    match error {
        crate::chain_owner::ChainCallError::Closed => {
            RpcError::new(RPC_INTERNAL_ERROR, "Chain service unavailable")
        }
    }
}

fn hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

pub(crate) fn hex_lower_reversed(bytes: &[u8; 32]) -> String {
    let mut reversed = *bytes;
    reversed.reverse();
    hex_lower(&reversed)
}

pub(crate) fn encode_base64(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    let (chunks, remainder) = input.as_chunks::<3>();
    for &[a, b, c] in chunks {
        out.push(char::from(TABLE[usize::from(a >> 2)]));
        out.push(char::from(TABLE[usize::from(((a & 0x03) << 4) | (b >> 4))]));
        out.push(char::from(TABLE[usize::from(((b & 0x0f) << 2) | (c >> 6))]));
        out.push(char::from(TABLE[usize::from(c & 0x3f)]));
    }
    match remainder {
        [] => {}
        [a] => {
            out.push(char::from(TABLE[usize::from(a >> 2)]));
            out.push(char::from(TABLE[usize::from((a & 0x03) << 4)]));
            out.push('=');
            out.push('=');
        }
        [a, b] => {
            out.push(char::from(TABLE[usize::from(a >> 2)]));
            out.push(char::from(TABLE[usize::from(((a & 0x03) << 4) | (b >> 4))]));
            out.push(char::from(TABLE[usize::from((b & 0x0f) << 2)]));
            out.push('=');
        }
        _ => unreachable!(),
    }
    assert_eq!(out.len(), input.len().div_ceil(3) * 4);
    out
}

pub(crate) fn decode_base64(input: &str) -> Option<Vec<u8>> {
    let (chunks, remainder) = input.as_bytes().as_chunks::<4>();
    if !remainder.is_empty() {
        return None;
    }
    assert_eq!(remainder.len(), 0);
    let mut out = Vec::with_capacity(chunks.len() * 3);
    let chunks_count = chunks.len();
    for (chunk_index, &[a, b, c, d]) in chunks.iter().enumerate() {
        let is_last = chunk_index + 1 == chunks_count;
        let v0 = base64_value(a)?;
        let v1 = base64_value(b)?;
        match (c, d) {
            (b'=', b'=') if is_last => {
                if v1 & 0x0f != 0 {
                    return None;
                }
                out.push((v0 << 2) + (v1 >> 4));
            }
            (c, b'=') if is_last => {
                let v2 = base64_value(c)?;
                if v2 & 0x03 != 0 {
                    return None;
                }
                out.push((v0 << 2) + (v1 >> 4));
                out.push((v1 << 4) + (v2 >> 2));
            }
            (c, d) => {
                let v2 = base64_value(c)?;
                let v3 = base64_value(d)?;
                out.push((v0 << 2) + (v1 >> 4));
                out.push((v1 << 4) + (v2 >> 2));
                out.push((v2 << 6) + v3);
            }
        }
    }
    assert!(out.len() <= chunks_count * 3);
    Some(out)
}

fn base64_value(byte: u8) -> Option<u8> {
    match byte {
        b'A'..=b'Z' => Some(byte - b'A'),
        b'a'..=b'z' => Some(byte - b'a' + 26),
        b'0'..=b'9' => Some(byte - b'0' + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}

fn constant_time_eq(left: &[u8], right: &[u8]) -> bool {
    if left.len() != right.len() {
        return false;
    }
    let mut diff = 0_u8;
    for (&a, &b) in left.iter().zip(right.iter()) {
        diff |= std::hint::black_box(a ^ b);
    }
    std::hint::black_box(diff) == 0
}

#[cfg(any(test, fuzzing))]
#[cfg_attr(false, mutants::skip)]
pub(crate) mod fuzz {
    const FUZZ_CREDENTIALS: &str =
        "__cookie__:0000000000000000000000000000000000000000000000000000000000000000";

    const FUZZ_USER_CREDENTIALS: &str = "alice:correct:horse";

    const FUZZ_RPC_AUTH: &str = "alice:f7efda5c189b999524f151318c0c86d5$6dcbfd927b54a01434d4c56e91fd0ea6e9a9f3122d6cbab322f9858bddd5210e";

    thread_local! {
        static SERVER: (
            crate::chain_owner::ChainOwner,
            super::Server,
            String,
            tokio::runtime::Runtime,
        ) = {
            let network = crate::chainparams::Network::Regtest;
            let (owner, handle) = crate::chain_owner::ChainOwner::spawn_with_config(
                network,
                crate::mempool::DEFAULT_MEMPOOL_BYTES,
                crate::script_pool::ScriptPool::single_thread(),
            )
            .expect("rpc fuzz chain owner");
            let server = super::Server {
                chain: handle,
                credentials: super::auth::Credentials {
                    cookie: Some(super::CookieFile {
                        path: std::path::PathBuf::new(),
                        credentials: String::from(FUZZ_CREDENTIALS),
                    }),
                    users: vec![super::RpcAuth::parse(FUZZ_RPC_AUTH).expect("fuzz rpc auth")],
                },
                started: std::time::Instant::now(),
                active_commands: super::ActiveCommands::new(),
                peers: Box::new(Vec::new),
                stale_tip: Box::new(|| false),
                proxy: crate::net::ProxyConfig::default(),
                local_services: crate::protocol::ServiceFlags::NONE,
                local_relay: crate::tx_relay::Relay::Transactions,
                local_addresses: crate::net::SharedLocalAddresses::new(),
                indexes: crate::index::IndexConfig::default(),
                utreexo_bridge: None,
                zmq_notifications: crate::zmq::Notifications::default(),
                stop: tokio::sync::watch::Sender::new(false),
                waits: tokio::sync::Semaphore::new(crate::http::WAITS_MAX),
                block_reads: super::block_read_slots(),
                generating: tokio::sync::Mutex::new(()),
                mempool_save: std::sync::Arc::new(tokio::sync::Mutex::new(())),
                mempool_import: std::sync::Arc::new(tokio::sync::Mutex::new(())),
                last_template: std::sync::Mutex::new(None),
                utxo_scan_coordinator: super::descriptor::UtxoScanCoordinator::default(),
                block_scan_coordinator: super::descriptor::BlockScanCoordinator::default(),
                submitter: None,
                peer_controller: None,
                snapshot_dir: None,
                standalone: true,
                rest: true,
                allow_list: super::RpcAllowList::default(),
                whitelist: super::RpcWhitelist::default(),
            };
            let auth = format!("Basic {}", encode_base64(FUZZ_CREDENTIALS.as_bytes()));
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_time()
                .build()
                .expect("rpc fuzz runtime");
            (owner, server, auth, runtime)
        };
    }

    fn encode_base64(input: &[u8]) -> String {
        const TABLE: &[u8; 64] =
            b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
        let (chunks, remainder) = input.as_chunks::<3>();
        for &[a, b, c] in chunks {
            out.push(char::from(TABLE[usize::from(a >> 2)]));
            out.push(char::from(TABLE[usize::from(((a & 0x03) << 4) | (b >> 4))]));
            out.push(char::from(TABLE[usize::from(((b & 0x0f) << 2) | (c >> 6))]));
            out.push(char::from(TABLE[usize::from(c & 0x3f)]));
        }
        match remainder {
            [] => {}
            [a] => {
                out.push(char::from(TABLE[usize::from(a >> 2)]));
                out.push(char::from(TABLE[usize::from((a & 0x03) << 4)]));
                out.push('=');
                out.push('=');
            }
            [a, b] => {
                out.push(char::from(TABLE[usize::from(a >> 2)]));
                out.push(char::from(TABLE[usize::from(((a & 0x03) << 4) | (b >> 4))]));
                out.push(char::from(TABLE[usize::from((b & 0x0f) << 2)]));
                out.push('=');
            }
            _ => unreachable!(),
        }
        assert_eq!(out.len(), input.len().div_ceil(3) * 4);
        assert!(out.len().is_multiple_of(4));
        out
    }

    fn json_container_depth(root: &crate::json::Value) -> usize {
        let mut max_depth = 0usize;
        let mut stack = vec![(root, 0usize)];
        while let Some((value, depth)) = stack.pop() {
            match value {
                crate::json::Value::HexArray(_) => max_depth = max_depth.max(depth + 1),
                crate::json::Value::Array(items) => {
                    let next_depth = depth + 1;
                    max_depth = max_depth.max(next_depth);
                    for item in items {
                        stack.push((item, next_depth));
                    }
                }
                crate::json::Value::Object(entries) => {
                    let next_depth = depth + 1;
                    max_depth = max_depth.max(next_depth);
                    for (_, child) in entries {
                        stack.push((child, next_depth));
                    }
                }
                crate::json::Value::Null
                | crate::json::Value::Bool(_)
                | crate::json::Value::Number(_)
                | crate::json::Value::String(_) => {}
            }
        }
        assert_eq!(
            max_depth > 0,
            matches!(
                root,
                crate::json::Value::Array(_)
                    | crate::json::Value::Object(_)
                    | crate::json::Value::HexArray(_)
            )
        );
        max_depth
    }

    fn check_json(data: &[u8]) -> Option<crate::json::Value> {
        let Ok(value) = crate::json::parse(data) else {
            return None;
        };
        assert!(json_container_depth(&value) <= crate::json::DEPTH_MAX);
        assert_eq!(value.is_null(), matches!(value, crate::json::Value::Null));
        assert_eq!(
            value.as_bool().is_some(),
            matches!(value, crate::json::Value::Bool(_))
        );
        assert_eq!(
            value.as_str().is_some(),
            matches!(value, crate::json::Value::String(_))
        );
        if !matches!(value, crate::json::Value::Number(_)) {
            assert!(value.as_i64().is_none());
        }
        let encoded = value.to_json();
        let reparsed = crate::json::parse(encoded.as_bytes());
        assert_eq!(reparsed, Ok(value.clone()));
        if let Ok(reparsed_value) = reparsed {
            assert_eq!(reparsed_value.to_json(), encoded);
        }
        Some(value)
    }

    fn check_response_body(body: &str) {
        assert!(body.ends_with('\n'));
        let Ok(reply) = crate::json::parse(body.as_bytes()) else {
            panic!("RPC response is not valid JSON");
        };
        assert!(json_container_depth(&reply) <= crate::json::DEPTH_MAX);
        let reencoded = reply.to_json();
        assert_eq!(body.len(), reencoded.len() + 1);
        assert_eq!(&body[..reencoded.len()], reencoded);
        assert_eq!(crate::json::parse(reencoded.as_bytes()), Ok(reply));
    }

    fn check_text_decoders(data: &[u8]) {
        let encoded = encode_base64(data);
        assert_eq!(super::decode_base64(&encoded), Some(data.to_vec()));

        let Ok(text) = std::str::from_utf8(data) else {
            return;
        };
        if let Ok(hash) = super::parse_display_hash(text) {
            assert_eq!(text.len(), 64);
            let canonical = super::hex_lower_reversed(hash.as_byte_array());
            assert_eq!(canonical.len(), 64);
            assert_eq!(super::parse_display_hash(&canonical), Ok(hash));
            assert!(text.eq_ignore_ascii_case(&canonical));
        }
        if let Some(auth) = super::RpcAuth::parse(text) {
            let canonical = auth.to_text();
            assert!(text.eq_ignore_ascii_case(&canonical));
            assert_eq!(super::RpcAuth::parse(&canonical), Some(auth));
        }
        if let Some(allowip) = super::RpcAllowIp::parse(text) {
            let canonical = allowip.to_string();
            assert_eq!(super::RpcAllowIp::parse(&canonical), Some(allowip));
            if allowip.is_loopback() {
                assert!(
                    !allowip.contains(std::net::IpAddr::V4(std::net::Ipv4Addr::new(10, 0, 0, 1)))
                );
                assert!(!allowip.contains(std::net::IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED)));
            }
        }
        if let Ok(entry) = super::RpcWhitelistEntry::parse(text) {
            let canonical = entry.to_text();
            assert_eq!(super::RpcWhitelistEntry::parse(&canonical), Ok(entry));
        }
        if let Some(decoded) = super::decode_base64(text) {
            assert!(text.len().is_multiple_of(4));
            assert!(decoded.len() <= (text.len() / 4) * 3);
            assert_eq!(encode_base64(&decoded), text);
        }
    }

    async fn answered(
        server: &super::Server,
        request: crate::http::Request<'_>,
    ) -> crate::http::Response {
        match server.answer(request).await {
            crate::http::Answer::Reply(response) => response,
            crate::http::Answer::Wait(wait) => {
                assert!(!server.is_stopping());
                let permits = server.waits.available_permits();
                assert_eq!(permits, crate::http::WAITS_MAX - 1);
                server.stop();
                let response = wait.reply.await;
                drop(wait.permit);
                assert_eq!(server.waits.available_permits(), crate::http::WAITS_MAX);
                assert!(server.active_commands.snapshot().is_empty());
                assert!(matches!(
                    response,
                    crate::http::Response::Ok { .. }
                        | crate::http::Response::NoContent
                        | crate::http::Response::JsonError {
                            status: crate::http::ErrorStatus::InternalServerError,
                            ..
                        }
                ));
                response
            }
        }
    }

    fn check_rest(target: &str) {
        let response = SERVER.with(|(_owner, server, _auth, runtime)| {
            runtime.block_on(answered(
                server,
                crate::http::Request {
                    method: "GET",
                    target,
                    authorization: None,
                    body: b"",
                },
            ))
        });
        match response {
            crate::http::Response::Content {
                content_type: "application/json",
                body,
                ..
            } => check_response_body(std::str::from_utf8(&body).expect("REST JSON is UTF-8")),
            crate::http::Response::Content { .. } => {}
            crate::http::Response::TextError { status, body } => {
                assert!(matches!(
                    status,
                    crate::http::ErrorStatus::BadRequest | crate::http::ErrorStatus::NotFound
                ));
                assert!(body.ends_with("\r\n"));
            }
            other => panic!("unexpected HTTP response for GET {target}: {other:?}"),
        }
    }

    pub fn rpc(data: &[u8]) {
        if let Ok(target) = std::str::from_utf8(data)
            && target.starts_with(crate::rest::PREFIX)
        {
            check_rest(target);
        }
        check_text_decoders(data);
        let parsed = check_json(data);

        let mut parsed_for_req = parsed.clone();
        if let Some(crate::json::Value::Object(entries)) = &mut parsed_for_req {
            match super::parse_rpc_request(std::mem::take(entries)) {
                Ok(request) => {
                    if let super::ReplyMode::V2 { id } = &request.reply {
                        assert!(matches!(
                            id,
                            crate::json::Value::Null
                                | crate::json::Value::Number(_)
                                | crate::json::Value::String(_)
                        ));
                    }
                }
                Err((super::JsonRpcVersion::V2, id, _)) => {
                    assert!(matches!(
                        id,
                        crate::json::Value::Null
                            | crate::json::Value::Number(_)
                            | crate::json::Value::String(_)
                    ));
                }
                Err((super::JsonRpcVersion::V1, _, _)) => {}
            }
        }

        SERVER.with(|(_owner, server, auth, runtime)| {
            server.stop.send_replace(false);
            assert_eq!(
                server.authorized(Some(auth.as_str())),
                Some(super::COOKIE_USER)
            );
            assert!(server.authorized(None).is_none());
            if let Ok(text) = std::str::from_utf8(data)
                && server.authorized(Some(text)).is_some()
            {
                let (scheme, encoded) = text
                    .split_once(' ')
                    .expect("authorized header contains Basic scheme");
                assert!(scheme.eq_ignore_ascii_case("Basic"));
                let decoded = super::decode_base64(encoded.trim_matches([' ', '\t']))
                    .expect("authorized header contains base64");
                assert!(
                    [FUZZ_CREDENTIALS, FUZZ_USER_CREDENTIALS]
                        .iter()
                        .any(|credentials| credentials.as_bytes() == decoded)
                );
            }
            let response = runtime.block_on(answered(
                server,
                crate::http::Request {
                    method: "POST",
                    target: "/",
                    authorization: Some(auth.as_str()),
                    body: data,
                },
            ));
            server.stop.send_replace(false);
            if let Some(crate::json::Value::Array(items)) = &parsed
                && items.len() > super::BATCH_REQUESTS_MAX
            {
                assert!(matches!(
                    response,
                    crate::http::Response::JsonError {
                        status: crate::http::ErrorStatus::BadRequest,
                        ..
                    }
                ));
            }
            match response {
                crate::http::Response::Ok { body, .. }
                | crate::http::Response::JsonError { body, .. } => check_response_body(&body),
                crate::http::Response::NoContent => {}
                other => panic!("unexpected HTTP response for authorized POST /: {other:?}"),
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    pub(super) use super::encode_base64;

    pub(super) fn temp_cookie(tag: &str) -> std::path::PathBuf {
        static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let id = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        std::env::temp_dir().join(format!(
            "elo-rpc-test-{}-{}-{id}.cookie",
            std::process::id(),
            tag
        ))
    }

    pub(super) fn chain_with_connected_block() -> (
        crate::chain_owner::test_support::TestChain,
        crate::block::Block,
    ) {
        let regtest = crate::chainparams::Network::Regtest;
        let genesis = regtest.genesis();
        let mut script_sig = crate::block::encode_bip34_height(std::num::NonZeroUsize::MIN)
            .as_slice()
            .to_vec();
        script_sig.push(0x00);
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
                value: 5_000_000_000,
                script_pubkey: vec![0x51],
            }],
            0,
        )
        .unwrap();
        let header = crate::pow::mined_for_regtest(crate::block::BlockHeader {
            version: crate::fixtures::HEADER_VERSION,
            prev: genesis.hash(),
            merkle_root: coinbase.txid().to_byte_array(),
            time: genesis.time + 10,
            ..genesis
        });
        let block = crate::block::Block {
            header,
            transactions: Some(crate::block::Transactions {
                first: coinbase,
                rest: Vec::new(),
            }),
        };
        let mut chain = crate::chain::Chain::new(regtest);
        chain
            .extend(
                crate::fixtures::headers_batch(&[header]),
                crate::fixtures::CLOCK,
            )
            .unwrap();
        let position = chain.block_position(std::num::NonZeroUsize::MIN).unwrap();
        let checked = crate::block::CheckedBlock::from_checked(
            position,
            crate::block::PositionedBlock::new(block.clone(), position.position())
                .unwrap()
                .check()
                .unwrap(),
        )
        .unwrap();
        chain.connect_blocks(&checked, &[]).unwrap();
        (
            crate::chain_owner::test_support::TestChain::from_chain(chain),
            block,
        )
    }

    pub(super) fn cookie_credentials(server: &super::Server) -> &str {
        &server.credentials.cookie.as_ref().unwrap().credentials
    }

    pub(super) fn start_server(
        chain: &crate::chain_owner::test_support::TestChain,
        auth: impl Into<super::AuthConfig>,
    ) -> Result<super::Server, std::io::Error> {
        super::Server::start_with_handle(
            chain.handle.clone(),
            auth,
            std::time::Instant::now(),
            Vec::new,
            || false,
        )
    }

    fn reply(answer: crate::http::Answer<'_>) -> crate::http::Response {
        match answer {
            crate::http::Answer::Reply(response) => response,
            crate::http::Answer::Wait(_) => panic!("the request waits"),
        }
    }

    async fn answered(
        server: &super::Server,
        request: crate::http::Request<'_>,
    ) -> crate::http::Response {
        reply(server.answer(request).await)
    }

    async fn singleton(
        server: &super::Server,
        entries: Vec<(String, crate::json::Value)>,
    ) -> crate::http::Response {
        match server
            .handle_singleton(entries, super::COOKIE_USER, &|_| {
                Ok::<(), std::convert::Infallible>(())
            })
            .await
        {
            Ok(answer) => reply(answer),
            Err(never) => match never {},
        }
    }

    fn block_on_answer(
        server: &super::Server,
        request: crate::http::Request<'_>,
    ) -> crate::http::Response {
        tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap()
            .block_on(answered(server, request))
    }

    pub(super) fn post(
        server: &super::Server,
        auth: Option<&str>,
        body: &str,
    ) -> crate::http::Response {
        block_on_answer(
            server,
            crate::http::Request {
                method: "POST",
                target: "/",
                authorization: auth,
                body: body.as_bytes(),
            },
        )
    }

    pub(super) fn ok_json(response: crate::http::Response) -> crate::json::Value {
        match response {
            crate::http::Response::Ok { content_type, body } => {
                assert_eq!(content_type, "application/json");
                assert!(body.ends_with('\n'), "{body:?}");
                crate::json::parse(body.as_bytes()).unwrap()
            }
            other => panic!("expected 200 OK JSON, got {other:?}"),
        }
    }

    pub(super) fn field<'a>(object: &'a crate::json::Value, key: &str) -> &'a crate::json::Value {
        let crate::json::Value::Object(entries) = object else {
            panic!("not an object: {object:?}");
        };
        &entries
            .iter()
            .find(|(name, _)| name == key)
            .unwrap_or_else(|| panic!("missing key {key} in {object:?}"))
            .1
    }

    pub(super) fn has_field(object: &crate::json::Value, key: &str) -> bool {
        let crate::json::Value::Object(entries) = object else {
            panic!("not an object: {object:?}");
        };
        entries.iter().any(|(name, _)| name == key)
    }

    #[test]
    fn base64_decoder_matches_standard_vectors_and_rejects_invalid_inputs() {
        for (plain, encoded) in [
            (&b""[..], ""),
            (b"f", "Zg=="),
            (b"fo", "Zm8="),
            (b"foo", "Zm9v"),
            (b"foob", "Zm9vYg=="),
            (b"fooba", "Zm9vYmE="),
            (b"foobar", "Zm9vYmFy"),
            (&[0xff, 0x01, 0xff], "/wH/"),
            (&[0xfb, 0xef, 0xbe], "++++"),
        ] {
            assert_eq!(encode_base64(plain), encoded);
            assert_eq!(super::decode_base64(encoded).as_deref(), Some(plain));
        }
        assert!(super::decode_base64("nQB/pZw=").is_some());
        assert!(super::decode_base64("YQ==").is_some());
        assert!(super::decode_base64("YWE=").is_some());

        for bad in [
            "====",
            "a===",
            "Zg=",
            "Z===",
            "YR==",
            "YWF=",
            "invalid\0",
            "nQB/pZw=\0invalid",
            "nQB/pZw=invalid\0",
            "Zg==Zg==",
            "Zm8=Zm8=",
            "Zm9!",
            "abc",
        ] {
            assert_eq!(super::decode_base64(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn cookie_file_has_owner_only_permissions_and_is_deleted_on_drop() {
        let path = temp_cookie("perms");
        let chain =
            crate::chain_owner::test_support::TestChain::new(crate::chainparams::Network::Regtest);
        {
            let server = start_server(&chain, path.clone()).unwrap();
            let contents = std::fs::read_to_string(&path).unwrap();
            assert_eq!(contents, cookie_credentials(&server));
            let secret = contents.strip_prefix("__cookie__:").unwrap();
            assert_eq!(secret.len(), 64);
            assert!(
                secret
                    .bytes()
                    .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
            );
            let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }
        assert!(!path.exists());
    }

    #[test]
    fn http_method_path_and_auth_are_checked() {
        let path = temp_cookie("auth");
        let chain =
            crate::chain_owner::test_support::TestChain::new(crate::chainparams::Network::Regtest);
        let server = start_server(&chain, path).unwrap();

        assert_eq!(
            block_on_answer(
                &server,
                crate::http::Request {
                    method: "POST",
                    target: "/other",
                    authorization: None,
                    body: b"",
                },
            ),
            crate::http::Response::NotFound
        );
        assert_eq!(
            block_on_answer(
                &server,
                crate::http::Request {
                    method: "GET",
                    target: "/",
                    authorization: None,
                    body: b"",
                },
            ),
            crate::http::Response::MethodNotAllowed { allow: "POST" }
        );
        for bad_auth in [
            None,
            Some("Bearer abc"),
            Some("Basic not-valid-base64!"),
            Some(&format!("Basic {}", encode_base64(b"__cookie__:wrong"))),
        ] {
            assert_eq!(
                post(
                    &server,
                    bad_auth,
                    r#"{"jsonrpc":"2.0","id":1,"method":"getblockcount","params":[]}"#
                ),
                crate::http::Response::Unauthorized {
                    authenticate: super::WWW_AUTHENTICATE,
                }
            );
        }

        for scheme in ["Basic", "basic", "BASIC"] {
            let good_auth = format!(
                "{scheme} {}",
                encode_base64(cookie_credentials(&server).as_bytes())
            );
            let reply = ok_json(post(
                &server,
                Some(&good_auth),
                r#"{"jsonrpc":"2.0","id":1,"method":"getblockcount","params":[]}"#,
            ));
            assert_eq!(field(&reply, "result").as_i64(), Some(0));
        }
    }

    #[test]
    fn rest_answers_get_without_credentials_only_when_enabled() {
        let request = |method, target| crate::http::Request {
            method,
            target,
            authorization: None,
            body: b"",
        };
        let (chain, block_1) = chain_with_connected_block();
        let hash = crate::chain::hash_display(block_1.header.hash()).to_string();
        let closed = start_server(&chain, temp_cookie("rest-off")).unwrap();
        let expected_rest_disabled = crate::http::Response::TextError {
            status: crate::http::ErrorStatus::NotFound,
            body: String::from(super::REST_DISABLED_BODY),
        };
        for method in ["GET", "POST"] {
            assert_eq!(
                block_on_answer(&closed, request(method, "/rest/chaininfo.json")),
                expected_rest_disabled
            );
            assert_eq!(
                closed.check_head(
                    crate::http::RequestHead {
                        peer: "127.0.0.1:40000".parse().unwrap(),
                        method,
                        target: "/rest/chaininfo.json",
                        authorization: None,
                    },
                    &|_| Ok::<(), std::convert::Infallible>(()),
                ),
                Ok(crate::http::HeadDecision::Respond(
                    crate::http::Response::TextError {
                        status: crate::http::ErrorStatus::NotFound,
                        body: String::from(super::REST_DISABLED_BODY),
                    }
                ))
            );
        }
        assert_eq!(
            block_on_answer(&closed, request("GET", "/other")),
            crate::http::Response::NotFound
        );

        let server = start_server(&chain, temp_cookie("rest-on"))
            .unwrap()
            .with_rest(true);
        assert_eq!(
            block_on_answer(&server, request("GET", "/rest/chaininfo.json")),
            crate::http::Response::Content {
                content_type: "application/json",
                cache_control: crate::http::CacheControl::NoStore,
                body: format!("{}\n", server.get_blockchain_info().to_json()).into_bytes(),
            }
        );
        assert_eq!(
            server.check_head(
                crate::http::RequestHead {
                    peer: "127.0.0.1:40000".parse().unwrap(),
                    method: "GET",
                    target: "/rest/chaininfo.json",
                    authorization: Some(&basic_auth(&server)),
                },
                &|denial| -> Result<(), std::convert::Infallible> {
                    unreachable!("REST request is not denied: {denial:?}");
                },
            ),
            Ok(crate::http::HeadDecision::ReadBody(super::BODY_LENGTH_MAX))
        );
        for method in ["POST", "HEAD", "PUT"] {
            assert_eq!(
                block_on_answer(&server, request(method, "/rest/chaininfo.json")),
                crate::http::Response::MethodNotAllowed { allow: "GET" }
            );
        }
        assert_eq!(
            post(&server, None, "{}"),
            crate::http::Response::Unauthorized {
                authenticate: super::WWW_AUTHENTICATE,
            }
        );
        for target in ["/rest", "/rest.json", "/other"] {
            assert_eq!(
                block_on_answer(&server, request("GET", target)),
                crate::http::Response::NotFound
            );
        }
        for (target, message) in [
            (
                "/rest/",
                "REST endpoint not found (available: /rest/chaininfo.json, ",
            ),
            (
                "/rest/chaininfoxyz.json",
                "REST endpoint not found (available: /rest/chaininfo.json, ",
            ),
            (
                "/rest/chaininfo.xml",
                "output format not found (available: json)\r\n",
            ),
            (
                &format!("/rest/block/{hash}.bin"),
                &format!("{hash} not available (no datadir)\r\n"),
            ),
        ] {
            let crate::http::Response::TextError { status, body } =
                block_on_answer(&server, request("GET", target))
            else {
                panic!("{target} is not an error");
            };
            assert_eq!(status, crate::http::ErrorStatus::NotFound, "{target}");
            assert!(body.starts_with(message), "{target}: {body}");
            assert!(body.ends_with("\r\n"), "{target}: {body}");
        }
    }

    #[test]
    fn rpc_methods_return_chain_state_and_errors() {
        let path = temp_cookie("methods");
        let (chain, block_1) = chain_with_connected_block();
        let server = start_server(&chain, path).unwrap();
        let auth = format!(
            "Basic {}",
            encode_base64(cookie_credentials(&server).as_bytes())
        );
        let call = |body: &str| ok_json(post(&server, Some(&auth), body));

        let genesis_hash =
            crate::chain::hash_display(crate::chainparams::Network::Regtest.genesis().hash())
                .to_string();
        let block_1_hash = crate::chain::hash_display(block_1.header.hash()).to_string();

        let count = call(r#"{"jsonrpc":"2.0","id":1,"method":"getblockcount","params":[]}"#);
        assert_eq!(field(&count, "jsonrpc").as_str(), Some("2.0"));
        assert_eq!(field(&count, "result").as_i64(), Some(1));
        assert_eq!(field(&count, "id").as_i64(), Some(1));

        let best = call(r#"{"jsonrpc":"2.0","id":2,"method":"getbestblockhash","params":[]}"#);
        assert_eq!(field(&best, "result").as_str(), Some(block_1_hash.as_str()));

        let hash_0 = call(r#"{"jsonrpc":"2.0","id":3,"method":"getblockhash","params":[0]}"#);
        assert_eq!(
            field(&hash_0, "result").as_str(),
            Some(genesis_hash.as_str())
        );

        let hash_1_named =
            call(r#"{"jsonrpc":"2.0","id":4,"method":"getblockhash","params":{"height":1}}"#);
        assert_eq!(
            field(&hash_1_named, "result").as_str(),
            Some(block_1_hash.as_str())
        );

        let out_of_range = call(r#"{"jsonrpc":"2.0","id":5,"method":"getblockhash","params":[2]}"#);
        assert_eq!(
            field(field(&out_of_range, "error"), "code").as_i64(),
            Some(-8)
        );

        let negative = call(r#"{"jsonrpc":"2.0","id":6,"method":"getblockhash","params":[-1]}"#);
        assert_eq!(field(field(&negative, "error"), "code").as_i64(), Some(-8));

        let bad_height_type =
            call(r#"{"jsonrpc":"2.0","id":7,"method":"getblockhash","params":["1"]}"#);
        assert_eq!(
            field(field(&bad_height_type, "error"), "code").as_i64(),
            Some(-3)
        );

        let header_gen = call(&format!(
            r#"{{"jsonrpc":"2.0","id":8,"method":"getblockheader","params":["{genesis_hash}"]}}"#
        ));
        let gen_obj = field(&header_gen, "result");
        assert_eq!(field(gen_obj, "hash").as_str(), Some(genesis_hash.as_str()));
        assert_eq!(field(gen_obj, "confirmations").as_i64(), Some(2));
        assert_eq!(field(gen_obj, "height").as_i64(), Some(0));
        assert_eq!(field(gen_obj, "version").as_i64(), Some(1));
        assert_eq!(field(gen_obj, "versionHex").as_str(), Some("00000001"));
        assert_eq!(field(gen_obj, "nTx").as_i64(), Some(1));
        assert!(!has_field(gen_obj, "previousblockhash"));
        assert_eq!(
            field(gen_obj, "nextblockhash").as_str(),
            Some(block_1_hash.as_str())
        );

        let header_1 = call(&format!(
            r#"{{"jsonrpc":"2.0","id":9,"method":"getblockheader","params":["{block_1_hash}",true]}}"#
        ));
        let h1_obj = field(&header_1, "result");
        assert_eq!(field(h1_obj, "confirmations").as_i64(), Some(1));
        assert_eq!(field(h1_obj, "height").as_i64(), Some(1));
        assert_eq!(
            field(h1_obj, "previousblockhash").as_str(),
            Some(genesis_hash.as_str())
        );
        assert!(!has_field(h1_obj, "nextblockhash"));

        let header_hex = call(&format!(
            r#"{{"jsonrpc":"2.0","id":10,"method":"getblockheader","params":{{"blockhash":"{block_1_hash}","verbose":false}}}}"#
        ));
        let mut raw = Vec::new();
        crate::serialize::Encode::encode(&block_1.header, &mut raw);
        assert_eq!(
            field(&header_hex, "result").as_str(),
            Some(super::hex_lower(&raw).as_str())
        );

        let genesis_hex = call(&format!(
            r#"{{"jsonrpc":"2.0","id":10,"method":"getblockheader","params":["{genesis_hash}",false]}}"#
        ));
        assert_eq!(
            field(&genesis_hex, "result").as_str(),
            Some(
                super::hex_lower(&crate::chainparams::Network::Regtest.genesis().to_bytes())
                    .as_str()
            )
        );

        let unknown_hash = "0".repeat(64);
        let not_found = call(&format!(
            r#"{{"jsonrpc":"2.0","id":11,"method":"getblockheader","params":["{unknown_hash}"]}}"#
        ));
        assert_eq!(field(field(&not_found, "error"), "code").as_i64(), Some(-5));
        let not_found_raw = call(&format!(
            r#"{{"jsonrpc":"2.0","id":11,"method":"getblockheader","params":["{unknown_hash}",false]}}"#
        ));
        assert_eq!(
            field(field(&not_found_raw, "error"), "code").as_i64(),
            Some(-5)
        );
        assert_eq!(
            field(field(&not_found_raw, "error"), "message").as_str(),
            field(field(&not_found, "error"), "message").as_str()
        );

        let bad_hex = call(
            r#"{"jsonrpc":"2.0","id":12,"method":"getblockheader","params":["zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz"]}"#,
        );
        assert_eq!(field(field(&bad_hex, "error"), "code").as_i64(), Some(-8));

        let short_hash =
            call(r#"{"jsonrpc":"2.0","id":13,"method":"getblockheader","params":["abcd"]}"#);
        assert_eq!(
            field(field(&short_hash, "error"), "code").as_i64(),
            Some(-8)
        );

        let info = call(r#"{"jsonrpc":"2.0","id":14,"method":"getblockchaininfo","params":[]}"#);
        let info_obj = field(&info, "result");
        assert_eq!(field(info_obj, "chain").as_str(), Some("regtest"));
        assert_eq!(field(info_obj, "blocks").as_i64(), Some(1));
        assert_eq!(field(info_obj, "headers").as_i64(), Some(1));
        assert_eq!(
            field(info_obj, "bestblockhash").as_str(),
            Some(block_1_hash.as_str())
        );
        assert_eq!(field(info_obj, "bits").as_str(), Some("207fffff"));
        let progress: f64 = field(info_obj, "verificationprogress")
            .to_json()
            .parse()
            .unwrap();
        assert!(progress > 0.0, "{progress}");
        assert!(progress < 1.0, "{progress}");
        assert_eq!(
            field(info_obj, "initialblockdownload").as_bool(),
            Some(true)
        );
        assert_eq!(field(info_obj, "size_on_disk").as_i64(), Some(0));
        assert_eq!(field(info_obj, "pruned").as_bool(), Some(false));
        assert_eq!(
            field(info_obj, "warnings"),
            &crate::json::Value::Array(vec![crate::json::Value::String(String::from(
                "No peers connected"
            ))])
        );

        let header_2 = crate::pow::mined_for_regtest(crate::block::BlockHeader {
            version: crate::fixtures::HEADER_VERSION,
            prev: block_1.header.hash(),
            merkle_root: [0x22; 32],
            time: block_1.header.time + 10,
            ..block_1.header
        });
        chain.extend(&[header_2]);
        let header_2_hash = crate::chain::hash_display(header_2.hash()).to_string();
        let header_2_reply = call(&format!(
            r#"{{"jsonrpc":"2.0","id":15,"method":"getblockheader","params":["{header_2_hash}"]}}"#
        ));
        let h2_obj = field(&header_2_reply, "result");
        assert_eq!(field(h2_obj, "hash").as_str(), Some(header_2_hash.as_str()));
        assert_eq!(field(h2_obj, "confirmations").as_i64(), Some(-1));
        assert_eq!(field(h2_obj, "height").as_i64(), Some(2));
        assert_eq!(field(h2_obj, "nTx").as_i64(), Some(0));
        assert_eq!(
            field(h2_obj, "previousblockhash").as_str(),
            Some(block_1_hash.as_str())
        );
        assert!(!has_field(h2_obj, "nextblockhash"));

        let info_ahead =
            call(r#"{"jsonrpc":"2.0","id":16,"method":"getblockchaininfo","params":[]}"#);
        let info_ahead_obj = field(&info_ahead, "result");
        assert_eq!(field(info_ahead_obj, "blocks").as_i64(), Some(1));
        assert_eq!(field(info_ahead_obj, "headers").as_i64(), Some(2));

        let stop_requested = || {
            let mut context = std::task::Context::from_waker(std::task::Waker::noop());
            std::pin::pin!(server.stop_requested())
                .poll(&mut context)
                .is_ready()
        };
        assert!(!stop_requested());
        assert!(!server.is_stopping());
        let stopped = call(r#"{"jsonrpc":"2.0","id":17,"method":"stop","params":[]}"#);
        assert!(stop_requested());
        assert_eq!(field(&stopped, "result").as_str(), Some(super::STOP_RESULT));
        assert!(server.is_stopping());
    }

    fn wait_call(server: &super::Server, method: &str, params: &str) -> crate::json::Value {
        let auth = format!(
            "Basic {}",
            encode_base64(cookie_credentials(server).as_bytes())
        );
        let body = format!(r#"{{"jsonrpc":"2.0","id":1,"method":"{method}","params":{params}}}"#);
        ok_json(post(server, Some(&auth), &body))
    }

    #[test]
    fn wait_rpcs_answer_at_once_when_met_and_refuse_bad_parameters_and_batches() {
        let (chain, block) = chain_with_connected_block();
        let server = start_server(&chain, temp_cookie("wait-params")).unwrap();
        let tip = crate::chain::hash_display(block.header.hash()).to_string();
        let genesis = crate::chainparams::Network::Regtest.genesis();
        let genesis = crate::chain::hash_display(genesis.hash()).to_string();
        for (method, params) in [
            ("waitfornewblock", format!(r#"[0,"{genesis}"]"#)),
            (
                "waitfornewblock",
                format!(r#"{{"current_tip":"{genesis}"}}"#),
            ),
            ("waitforblock", format!(r#"["{tip}"]"#)),
            ("waitforblock", format!(r#"["{genesis}",0]"#)),
            (
                "waitforblock",
                format!(r#"{{"timeout":null,"blockhash":"{tip}"}}"#),
            ),
            ("waitforblockheight", String::from("[1]")),
            ("waitforblockheight", String::from("[0,0]")),
            ("waitforblockheight", String::from("[-2147483648]")),
            (
                "waitforblockheight",
                String::from(r#"{"timeout":2147483647,"height":1}"#),
            ),
        ] {
            let reply = wait_call(&server, method, &params);
            let best = field(&reply, "result");
            assert_eq!(field(best, "hash").as_str(), Some(tip.as_str()));
            assert_eq!(field(best, "height").as_i64(), Some(1), "{method} {params}");
        }
        for (method, params, code, message) in [
            (
                "waitfornewblock",
                "[-1]",
                super::RPC_MISC_ERROR,
                "Negative timeout",
            ),
            (
                "waitfornewblock",
                "[2147483648]",
                super::RPC_MISC_ERROR,
                "JSON integer out of range",
            ),
            (
                "waitfornewblock",
                r#"["1"]"#,
                super::RPC_TYPE_ERROR,
                "JSON value is not an integer as expected",
            ),
            (
                "waitfornewblock",
                r#"[0,"00"]"#,
                super::RPC_INVALID_PARAMETER,
                "current_tip must be of length 64 (not 2)",
            ),
            (
                "waitfornewblock",
                r#"[0,"00",1]"#,
                super::RPC_MISC_ERROR,
                "Too many parameters",
            ),
            (
                "waitforblock",
                "[]",
                super::RPC_MISC_ERROR,
                "Missing parameter: blockhash",
            ),
            (
                "waitforblockheight",
                "[]",
                super::RPC_MISC_ERROR,
                "Missing parameter: height",
            ),
            (
                "waitforblockheight",
                "[1,-1]",
                super::RPC_MISC_ERROR,
                "Negative timeout",
            ),
            (
                "waitforblockheight",
                "[2147483648]",
                super::RPC_MISC_ERROR,
                "JSON integer out of range",
            ),
        ] {
            let reply = wait_call(&server, method, params);
            let error = field(&reply, "error");
            assert_eq!(field(error, "code").as_i64(), Some(code), "{params}");
            assert_eq!(field(error, "message").as_str(), Some(message));
        }
        assert_eq!(server.waits.available_permits(), crate::http::WAITS_MAX);

        let auth = format!(
            "Basic {}",
            encode_base64(cookie_credentials(&server).as_bytes())
        );
        let batch = r#"[{"jsonrpc":"2.0","id":1,"method":"waitforblockheight","params":[0]}]"#;
        let replies = ok_json(post(&server, Some(&auth), batch));
        let crate::json::Value::Array(replies) = &replies else {
            panic!("a batch gets an array");
        };
        let error = field(&replies[0], "error");
        assert_eq!(
            field(error, "code").as_i64(),
            Some(super::RPC_INVALID_REQUEST)
        );
        assert_eq!(
            field(error, "message").as_str(),
            Some("waitforblockheight is not available in a batch")
        );
    }

    #[test]
    fn waitforblock_answers_with_the_block_only_after_its_checkpoint_commits() {
        let (_, block) = chain_with_connected_block();
        let storage = crate::storage::test_support::SharedSimStorage::new(
            crate::storage::test_support::SimDisk::new(),
        );
        let chain = crate::chain_owner::test_support::TestChain::from_chain(
            crate::chain_owner::test_support::open_sim_chain(&storage),
        );
        chain.extend(&[block.header]);
        let server = start_server(&chain, temp_cookie("wait-checkpoint")).unwrap();
        let hash = crate::chain::hash_display(block.header.hash()).to_string();
        let auth = format!(
            "Basic {}",
            encode_base64(cookie_credentials(&server).as_bytes())
        );
        let body = format!(r#"{{"id":1,"method":"waitforblock","params":["{hash}"]}}"#);
        let mut raw = Vec::new();
        crate::serialize::Encode::encode(&block, &mut raw);
        chain.block_on(async {
            let position = chain
                .handle
                .block_position(std::num::NonZeroUsize::MIN)
                .await
                .unwrap()
                .unwrap();
            let checked = crate::block::CheckedBlock::decode_raw(position, &raw).unwrap();
            let checkpoint = storage.pause_next(
                crate::storage::FileId::BlockSegment(0),
                crate::storage::Operation::Sync,
            );
            let connected = chain
                .handle
                .start_node_connect_blocks(Box::new(checked), Vec::new())
                .await
                .unwrap();
            let held_checkpoint = checkpoint.wait();
            let info = chain.handle.header_info(block.header.hash()).await.unwrap();
            assert!(matches!(
                info.unwrap().status,
                crate::chain::HeaderStatus::Connected { .. }
            ));
            assert_eq!(server.best_block().height, 0);
            let answer = server
                .answer(crate::http::Request {
                    method: "POST",
                    target: "/",
                    authorization: Some(&auth),
                    body: body.as_bytes(),
                })
                .await;
            let crate::http::Answer::Wait(wait) = answer else {
                panic!("a block with a running checkpoint waits");
            };
            drop(held_checkpoint);
            let crate::http::Response::Ok { body, .. } = wait.reply.await else {
                panic!("the wait ends with the block");
            };
            assert_eq!(
                body,
                format!(
                    "{{\"result\":{{\"hash\":\"{hash}\",\"height\":1}},\"error\":null,\"id\":1}}\n"
                )
            );
            assert!(matches!(
                connected.await.unwrap(),
                crate::chain_owner::NodeConnectBlocksOutcome::Connected { .. }
            ));
        });
    }

    #[test]
    fn wait_rpcs_end_on_the_deadline_and_on_the_stop_and_have_a_maximum() {
        let (chain, block) = chain_with_connected_block();
        let server = start_server(&chain, temp_cookie("wait-end")).unwrap();
        let tip = crate::chain::hash_display(block.header.hash()).to_string();
        let auth = format!(
            "Basic {}",
            encode_base64(cookie_credentials(&server).as_bytes())
        );
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .unwrap();
        runtime.block_on(async {
            let start = async |method: &str, params: &str| {
                let body = format!(r#"{{"id":1,"method":"{method}","params":{params}}}"#);
                server
                    .answer(crate::http::Request {
                        method: "POST",
                        target: "/",
                        authorization: Some(&auth),
                        body: body.as_bytes(),
                    })
                    .await
            };
            let expected = format!(
                "{{\"result\":{{\"hash\":\"{tip}\",\"height\":1}},\"error\":null,\"id\":1}}\n"
            );
            let unknown = "11".repeat(32);
            let mut waits = Vec::new();
            for index in 0..crate::http::WAITS_MAX {
                let answer = match index % 3 {
                    0 => start("waitfornewblock", "[]").await,
                    1 => start("waitforblock", &format!(r#"["{unknown}"]"#)).await,
                    _ => start("waitforblockheight", "[2]").await,
                };
                let crate::http::Answer::Wait(wait) = answer else {
                    panic!("the request {index} waits");
                };
                waits.push(wait);
            }
            let crate::http::Response::JsonError { body, .. } =
                reply(start("waitfornewblock", "[]").await)
            else {
                panic!("too many wait requests get an error");
            };
            assert!(body.contains("\"code\":-1,"), "{body}");
            assert!(
                body.contains("Too many wait requests, at most 16 at a time"),
                "{body}"
            );
            assert!(matches!(
                start("waitforblockheight", "[1]").await,
                crate::http::Answer::Reply(crate::http::Response::Ok { .. })
            ));

            drop(waits.pop());
            let started = std::time::Instant::now();
            let crate::http::Answer::Wait(wait) = start("waitforblockheight", "[2,50]").await
            else {
                panic!("a height above the tip waits");
            };
            let crate::http::Response::Ok { body, .. } = wait.reply.await else {
                panic!("a wait ends with the best block");
            };
            assert_eq!(body, expected);
            assert!(started.elapsed() >= std::time::Duration::from_millis(50));
            drop(wait.permit);

            let ended = async {
                for wait in waits {
                    let crate::http::Response::Ok { body, .. } = wait.reply.await else {
                        panic!("a wait ends with the best block");
                    };
                    assert_eq!(body, expected);
                    drop(wait.permit);
                }
                std::future::pending::<()>().await;
            };
            let finished = crate::http::unless(server.finish_waits(), ended);
            assert_eq!(
                tokio::time::timeout(std::time::Duration::from_secs(20), finished).await,
                Ok(Ok(()))
            );
            assert!(matches!(
                start("waitfornewblock", "[]").await,
                crate::http::Answer::Reply(crate::http::Response::Ok { .. })
            ));
        });
    }

    #[test]
    fn jsonrpc_v1_errors_batch_and_notifications_follow_protocol() {
        let path = temp_cookie("proto");
        let chain =
            crate::chain_owner::test_support::TestChain::new(crate::chainparams::Network::Regtest);
        let server = start_server(&chain, path).unwrap();
        let auth = format!(
            "Basic {}",
            encode_base64(cookie_credentials(&server).as_bytes())
        );

        let parse_err = post(&server, Some(&auth), "{not json");
        match parse_err {
            crate::http::Response::JsonError { status, body } => {
                assert_eq!(status, crate::http::ErrorStatus::InternalServerError);
                let val = crate::json::parse(body.as_bytes()).unwrap();
                assert_eq!(field(field(&val, "error"), "code").as_i64(), Some(-32700));
            }
            other => panic!("unexpected: {other:?}"),
        }

        let missing_method = post(&server, Some(&auth), r#"{"id":1}"#);
        match missing_method {
            crate::http::Response::JsonError { status, body } => {
                assert_eq!(status, crate::http::ErrorStatus::BadRequest);
                let val = crate::json::parse(body.as_bytes()).unwrap();
                assert_eq!(field(field(&val, "error"), "code").as_i64(), Some(-32600));
            }
            other => panic!("unexpected: {other:?}"),
        }

        let unknown_v1 = post(
            &server,
            Some(&auth),
            r#"{"id":1,"method":"nope","params":[]}"#,
        );
        match unknown_v1 {
            crate::http::Response::JsonError { status, body } => {
                assert_eq!(status, crate::http::ErrorStatus::NotFound);
                let val = crate::json::parse(body.as_bytes()).unwrap();
                assert_eq!(field(field(&val, "error"), "code").as_i64(), Some(-32601));
                assert!(field(&val, "result").is_null());
            }
            other => panic!("unexpected: {other:?}"),
        }

        let v1_ok = ok_json(post(
            &server,
            Some(&auth),
            r#"{"id":"x","method":"getblockcount","params":[]}"#,
        ));
        assert_eq!(field(&v1_ok, "result").as_i64(), Some(0));
        assert!(field(&v1_ok, "error").is_null());
        assert_eq!(field(&v1_ok, "id").as_str(), Some("x"));

        let notif = post(
            &server,
            Some(&auth),
            r#"{"jsonrpc":"2.0","method":"getblockcount","params":[]}"#,
        );
        assert_eq!(notif, crate::http::Response::NoContent);

        let batch = ok_json(post(
            &server,
            Some(&auth),
            r#"[{"jsonrpc":"2.0","id":1,"method":"getblockcount"},{"jsonrpc":"2.0","method":"getblockcount"},{"jsonrpc":"2.0","id":2,"method":"nope"}]"#,
        ));
        let crate::json::Value::Array(ref items) = batch else {
            panic!("expected array");
        };
        assert_eq!(items.len(), 2);
        assert_eq!(field(&items[0], "result").as_i64(), Some(0));
        assert_eq!(
            field(field(&items[1], "error"), "code").as_i64(),
            Some(-32601)
        );

        let all_notif_batch = post(
            &server,
            Some(&auth),
            r#"[{"jsonrpc":"2.0","method":"getblockcount"}]"#,
        );
        assert_eq!(all_notif_batch, crate::http::Response::NoContent);

        let empty_batch = ok_json(post(&server, Some(&auth), "[]"));
        assert_eq!(empty_batch, crate::json::Value::Array(Vec::new()));
    }

    #[test]
    fn param_validation_request_edge_cases_and_batch_limits_are_enforced() {
        let path = temp_cookie("edges");
        let (chain, block_1) = chain_with_connected_block();
        let server = start_server(&chain, path).unwrap();
        let auth = format!(
            "Basic {}",
            encode_base64(cookie_credentials(&server).as_bytes())
        );
        let call = |body: &str| ok_json(post(&server, Some(&auth), body));

        let block_1_hash = crate::chain::hash_display(block_1.header.hash()).to_string();
        let block_1_upper = block_1_hash.to_ascii_uppercase();

        for method in [
            "getblockcount",
            "getbestblockhash",
            "getblockchaininfo",
            "stop",
        ] {
            for (params, expected_code) in [("[1]", -1), ("{\"extra\":1}", -8)] {
                let err = call(&format!(
                    r#"{{"jsonrpc":"2.0","id":1,"method":"{method}","params":{params}}}"#
                ));
                assert_eq!(
                    field(field(&err, "error"), "code").as_i64(),
                    Some(expected_code),
                    "{method} {params}"
                );
            }
        }
        assert!(!server.is_stopping());

        for (params, expected_code) in [
            ("[]", -1),
            ("[0,1]", -1),
            ("{\"unknown\":0}", -8),
            ("{\"height\":0,\"height\":1}", -8),
        ] {
            let err = call(&format!(
                r#"{{"jsonrpc":"2.0","id":1,"method":"getblockhash","params":{params}}}"#
            ));
            assert_eq!(
                field(field(&err, "error"), "code").as_i64(),
                Some(expected_code),
                "getblockhash {params}"
            );
        }

        let bad_low_nibble = format!("{}z", "0".repeat(63));
        for (params, expected_code) in [
            ("[]".to_owned(), -1),
            (format!("[\"{block_1_hash}\",true,1]"), -1),
            ("[123]".to_owned(), -3),
            (format!("[\"{block_1_hash}\",\"yes\"]"), -3),
            (format!("[\"{bad_low_nibble}\"]"), -8),
        ] {
            let err = call(&format!(
                r#"{{"jsonrpc":"2.0","id":1,"method":"getblockheader","params":{params}}}"#
            ));
            assert_eq!(
                field(field(&err, "error"), "code").as_i64(),
                Some(expected_code),
                "getblockheader {params}"
            );
        }

        let upper_and_null_verbose = call(&format!(
            r#"{{"jsonrpc":"2.0","id":1,"method":"getblockheader","params":["{block_1_upper}",null]}}"#
        ));
        let hdr = field(&upper_and_null_verbose, "result");
        assert_eq!(field(hdr, "hash").as_str(), Some(block_1_hash.as_str()));
        assert_eq!(
            field(hdr, "merkleroot").as_str(),
            Some(super::hex_lower_reversed(&block_1.header.merkle_root).as_str())
        );
        assert_eq!(
            field(hdr, "time").as_i64(),
            Some(i64::from(block_1.header.time))
        );
        assert_eq!(
            field(hdr, "mediantime").as_i64(),
            Some(i64::from(block_1.header.time))
        );
        assert_eq!(
            field(hdr, "nonce").as_i64(),
            Some(i64::from(block_1.header.nonce))
        );
        assert_eq!(field(hdr, "bits").as_str(), Some("207fffff"));
        assert_eq!(
            field(hdr, "target").as_str(),
            Some("7fffff0000000000000000000000000000000000000000000000000000000000")
        );
        let diff: f64 = match field(hdr, "difficulty") {
            crate::json::Value::Number(number) => number.as_str().parse().unwrap(),
            other => panic!("{other:?}"),
        };
        assert!((diff - crate::pow::difficulty(block_1.header.bits)).abs() < 1e-24);
        assert_eq!(
            field(hdr, "chainwork").as_str(),
            Some("0000000000000000000000000000000000000000000000000000000000000004")
        );

        let top_level_primitive = post(&server, Some(&auth), "42");
        assert!(matches!(
            top_level_primitive,
            crate::http::Response::JsonError {
                status: crate::http::ErrorStatus::InternalServerError,
                ..
            }
        ));

        let v1_explicit = ok_json(post(
            &server,
            Some(&auth),
            r#"{"jsonrpc":"1.0","id":1,"method":"getblockcount","params":null}"#,
        ));
        assert!(!has_field(&v1_explicit, "jsonrpc"));
        assert!(field(&v1_explicit, "error").is_null());
        assert_eq!(field(&v1_explicit, "result").as_i64(), Some(1));

        let v1_app_err = post(
            &server,
            Some(&auth),
            r#"{"id":1,"method":"getblockhash","params":[99]}"#,
        );
        match v1_app_err {
            crate::http::Response::JsonError { status, body } => {
                assert_eq!(status, crate::http::ErrorStatus::InternalServerError);
                let val = crate::json::parse(body.as_bytes()).unwrap();
                assert_eq!(field(field(&val, "error"), "code").as_i64(), Some(-8));
            }
            other => panic!("unexpected: {other:?}"),
        }

        for bad_v1 in [
            r#"{"jsonrpc":"3.0","id":1,"method":"getblockcount"}"#,
            r#"{"jsonrpc":2,"id":1,"method":"getblockcount"}"#,
            r#"{"id":1,"method":123}"#,
            r#"{"id":1,"method":"getblockcount","params":123}"#,
        ] {
            let reply = post(&server, Some(&auth), bad_v1);
            match reply {
                crate::http::Response::JsonError { status, body } => {
                    assert_eq!(status, crate::http::ErrorStatus::BadRequest, "{bad_v1}");
                    let val = crate::json::parse(body.as_bytes()).unwrap();
                    assert_eq!(
                        field(field(&val, "error"), "code").as_i64(),
                        Some(-32600),
                        "{bad_v1}"
                    );
                }
                other => panic!("unexpected for {bad_v1}: {other:?}"),
            }
        }

        let bad_v2 = call(r#"{"jsonrpc":"2.0"}"#);
        assert_eq!(field(&bad_v2, "jsonrpc").as_str(), Some("2.0"));
        assert_eq!(
            field(field(&bad_v2, "error"), "code").as_i64(),
            Some(-32600)
        );
        assert!(field(&bad_v2, "id").is_null());

        for bad_v2_id in [
            r#"{"jsonrpc":"2.0","id":true,"method":"getblockcount"}"#,
            r#"{"jsonrpc":"2.0","id":[1],"method":"getblockcount"}"#,
            r#"{"jsonrpc":"2.0","id":{"a":1},"method":"getblockcount"}"#,
        ] {
            let reply = call(bad_v2_id);
            assert_eq!(
                field(&reply, "jsonrpc").as_str(),
                Some("2.0"),
                "{bad_v2_id}"
            );
            assert_eq!(
                field(field(&reply, "error"), "code").as_i64(),
                Some(-32600),
                "{bad_v2_id}"
            );
            assert!(field(&reply, "id").is_null(), "{bad_v2_id}");
        }

        let v2_null_id = call(r#"{"jsonrpc":"2.0","id":null,"method":"getblockcount"}"#);
        assert_eq!(field(&v2_null_id, "result").as_i64(), Some(1));
        assert!(field(&v2_null_id, "id").is_null());

        let v2_unknown_notif = post(
            &server,
            Some(&auth),
            r#"{"jsonrpc":"2.0","method":"doesnotexist"}"#,
        );
        assert_eq!(v2_unknown_notif, crate::http::Response::NoContent);

        let v1_no_id = ok_json(post(
            &server,
            Some(&auth),
            r#"{"method":"getblockcount","params":[]}"#,
        ));
        assert_eq!(field(&v1_no_id, "result").as_i64(), Some(1));
        assert!(field(&v1_no_id, "error").is_null());
        assert!(field(&v1_no_id, "id").is_null());

        let v1_err_no_id = post(&server, Some(&auth), r#"{}"#);
        match v1_err_no_id {
            crate::http::Response::JsonError { status, body } => {
                assert_eq!(status, crate::http::ErrorStatus::BadRequest);
                let val = crate::json::parse(body.as_bytes()).unwrap();
                assert_eq!(field(field(&val, "error"), "code").as_i64(), Some(-32600));
                assert!(field(&val, "id").is_null());
            }
            other => panic!("unexpected: {other:?}"),
        }

        let dup_keys = call(
            r#"{"jsonrpc":"2.0","jsonrpc":"1.0","id":1,"id":2,"method":"getblockcount","method":"stop","params":[],"params":[1]}"#,
        );
        assert_eq!(field(&dup_keys, "jsonrpc").as_str(), Some("2.0"));
        assert_eq!(field(&dup_keys, "id").as_i64(), Some(1));
        assert_eq!(field(&dup_keys, "result").as_i64(), Some(1));
        assert!(!server.is_stopping());

        let batch_errors = call(r#"[42,{"jsonrpc":"2.0"}]"#);
        let crate::json::Value::Array(ref items) = batch_errors else {
            panic!("expected array");
        };
        assert_eq!(items.len(), 2);
        assert_eq!(
            field(field(&items[0], "error"), "code").as_i64(),
            Some(-32600)
        );
        assert_eq!(
            field(field(&items[1], "error"), "code").as_i64(),
            Some(-32600)
        );
        assert!(field(&items[1], "id").is_null());

        let electrs_batch = format!(
            "[{}]",
            vec![r#"{"jsonrpc":"2.0","id":1,"method":"getblockcount"}"#; 1_000].join(",")
        );
        let electrs_reply = call(&electrs_batch);
        let crate::json::Value::Array(ref electrs_items) = electrs_reply else {
            panic!("expected array");
        };
        assert_eq!(electrs_items.len(), 1_000);
        assert!(
            electrs_items
                .iter()
                .all(|item| field(item, "result").as_i64() == Some(1))
        );

        let at_limit = format!(
            "[{}]",
            vec![r#"{"jsonrpc":"2.0","id":1,"method":"getblockcount"}"#; super::BATCH_REQUESTS_MAX]
                .join(",")
        );
        let ok_batch = call(&at_limit);
        let crate::json::Value::Array(ref ok_items) = ok_batch else {
            panic!("expected array");
        };
        assert_eq!(ok_items.len(), super::BATCH_REQUESTS_MAX);
        assert!(
            ok_items
                .iter()
                .all(|item| field(item, "result").as_i64() == Some(1))
        );

        let over_limit = format!(
            "[{}]",
            vec![
                r#"{"jsonrpc":"2.0","id":1,"method":"getblockcount"}"#;
                super::BATCH_REQUESTS_MAX + 1
            ]
            .join(",")
        );
        match post(&server, Some(&auth), &over_limit) {
            crate::http::Response::JsonError {
                status: crate::http::ErrorStatus::BadRequest,
                body,
            } => {
                let val = crate::json::parse(body.as_bytes()).unwrap();
                assert_eq!(
                    field(field(&val, "error"), "code").as_i64(),
                    Some(super::RPC_INVALID_REQUEST)
                );
                assert_eq!(
                    field(field(&val, "error"), "message").as_str(),
                    Some(
                        format!(
                            "Too many requests in batch (maximum {})",
                            super::BATCH_REQUESTS_MAX
                        )
                        .as_str()
                    )
                );
            }
            other => panic!("unexpected: {other:?}"),
        }

        assert!(super::constant_time_eq(b"abc", b"abc"));
        assert!(!super::constant_time_eq(b"abc", b"abd"));
        assert!(!super::constant_time_eq(b"abc", b"bbc"));
        assert!(!super::constant_time_eq(b"abc", b"ab"));
    }

    #[test]
    fn cookie_file_handles_stale_temp_and_cleans_up_on_errors() {
        let path = temp_cookie("stale-tmp");
        let mut tmp_os = path.as_os_str().to_os_string();
        tmp_os.push(".tmp");
        let tmp_path = std::path::PathBuf::from(tmp_os);
        std::fs::write(&tmp_path, b"stale").unwrap();
        let chain =
            crate::chain_owner::test_support::TestChain::new(crate::chainparams::Network::Regtest);
        {
            let server = start_server(&chain, path.clone()).unwrap();
            assert!(!tmp_path.exists());
            assert_eq!(
                std::fs::read_to_string(&path).unwrap(),
                cookie_credentials(&server)
            );
        }
        assert!(!path.exists());

        let dir_tmp = temp_cookie("dir-tmp");
        let mut dir_tmp_os = dir_tmp.as_os_str().to_os_string();
        dir_tmp_os.push(".tmp");
        let dir_tmp_path = std::path::PathBuf::from(dir_tmp_os);
        std::fs::create_dir(&dir_tmp_path).unwrap();
        let dir_error = start_server(&chain, dir_tmp).unwrap_err();
        assert!(
            matches!(
                dir_error.kind(),
                std::io::ErrorKind::IsADirectory | std::io::ErrorKind::PermissionDenied
            ),
            "{dir_error:?}"
        );
        std::fs::remove_dir(&dir_tmp_path).unwrap();

        let target_dir = temp_cookie("target-dir");
        let mut target_tmp_os = target_dir.as_os_str().to_os_string();
        target_tmp_os.push(".tmp");
        let target_tmp_path = std::path::PathBuf::from(target_tmp_os);
        std::fs::create_dir(&target_dir).unwrap();
        assert!(start_server(&chain, target_dir.clone()).is_err());
        assert!(!target_tmp_path.exists());
        std::fs::remove_dir(&target_dir).unwrap();
    }

    #[test]
    fn server_serve_enforces_body_limit_and_stops_on_stop_rpc() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_io()
            .enable_time()
            .build()
            .unwrap();
        runtime.block_on(async {
            let path = temp_cookie("serve");
            let chain = crate::chain_owner::test_support::TestChain::new(
                crate::chainparams::Network::Regtest,
            );
            let server = start_server(&chain, path).unwrap();
            let listener = super::Server::listen("127.0.0.1:0".parse().unwrap()).unwrap();
            let address = listener.local_addr().unwrap();
            let auth = format!(
                "Basic {}",
                encode_base64(cookie_credentials(&server).as_bytes())
            );

            let send = async |body: String| {
                let mut stream = tokio::net::TcpStream::connect(address).await.unwrap();
                let request = format!(
                    "POST / HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: {auth}\r\n\
                     Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                stream.write_all(request.as_bytes()).await.unwrap();
                let mut response = String::new();
                stream.read_to_string(&mut response).await.unwrap();
                response
            };

            assert_eq!(super::BODY_LENGTH_MAX, 1_048_576);
            let base = r#"{"jsonrpc":"2.0","id":1,"method":"getblockcount","params":[]}"#;
            let exact_fit = format!("{base}{}", " ".repeat(super::BODY_LENGTH_MAX - base.len()));
            assert_eq!(exact_fit.len(), super::BODY_LENGTH_MAX);
            let too_big = format!("{exact_fit} ");

            let serve = server.serve(listener, |_| Ok::<(), ()>(()), |_| Ok(()));
            let client = async {
                let ok_reply = send(exact_fit).await;
                assert!(ok_reply.starts_with("HTTP/1.1 200 OK\r\n"), "{ok_reply}");
                assert!(ok_reply.contains("\"result\":0"), "{ok_reply}");

                let big_reply = send(too_big).await;
                assert!(
                    big_reply.starts_with("HTTP/1.1 413 Payload Too Large\r\n"),
                    "{big_reply}"
                );

                let stop_reply = send(String::from(
                    r#"{"jsonrpc":"2.0","id":2,"method":"stop","params":[]}"#,
                ))
                .await;
                assert!(
                    stop_reply.starts_with("HTTP/1.1 200 OK\r\n"),
                    "{stop_reply}"
                );
                assert!(stop_reply.contains(super::STOP_RESULT), "{stop_reply}");
            };

            let mut serve = std::pin::pin!(serve);
            let mut client = std::pin::pin!(client);
            let mut serve_done = false;
            let mut client_done = false;
            std::future::poll_fn(|context| {
                if !client_done && client.as_mut().poll(context).is_ready() {
                    client_done = true;
                }
                if !serve_done && let std::task::Poll::Ready(result) = serve.as_mut().poll(context)
                {
                    result.unwrap();
                    serve_done = true;
                }
                if serve_done && client_done {
                    std::task::Poll::Ready(())
                } else {
                    std::task::Poll::Pending
                }
            })
            .await;
        });
    }

    #[test]
    fn serve_reports_http_failures() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_io()
            .enable_time()
            .build()
            .unwrap();
        runtime.block_on(async {
            let path = temp_cookie("rpc-failures");
            let chain = crate::chain_owner::test_support::TestChain::new(
                crate::chainparams::Network::Regtest,
            );
            let server = start_server(&chain, path).unwrap();
            let listener = super::Server::listen("127.0.0.1:0".parse().unwrap()).unwrap();
            let address = listener.local_addr().unwrap();
            let auth = format!(
                "Basic {}",
                encode_base64(cookie_credentials(&server).as_bytes())
            );
            let failures = std::cell::RefCell::new(Vec::new());
            {
                let serve = server.serve(
                    listener,
                    |failure| {
                        failures.borrow_mut().push(failure);
                        Ok::<(), ()>(())
                    },
                    |_| Ok(()),
                );
                let client = async {
                    let reset = tokio::net::TcpStream::connect(address).await.unwrap();
                    reset.set_zero_linger().unwrap();
                    drop(reset);

                    let mut clients = Vec::new();
                    for _ in 0..super::EXCHANGES_MAX {
                        clients.push(tokio::net::TcpStream::connect(address).await.unwrap());
                    }
                    let mut refused = tokio::net::TcpStream::connect(address).await.unwrap();
                    let block_head = format!(
                        "POST / HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: {auth}\r\n\
                         Content-Length: {}\r\n\r\n",
                        super::BLOCK_BODY_LENGTH_MAX
                    );
                    let block_body = vec![b' '; super::BLOCK_BODY_LENGTH_MAX];
                    refused.write_all(block_head.as_bytes()).await.unwrap();
                    refused.write_all(&block_body).await.unwrap();
                    let mut response = String::new();
                    refused.read_to_string(&mut response).await.unwrap();
                    assert!(
                        response.starts_with("HTTP/1.1 503 Service Unavailable\r\n"),
                        "{response}"
                    );

                    let body = r#"{"jsonrpc":"2.0","id":1,"method":"stop","params":[]}"#;
                    let mut stream = clients.remove(0);
                    let request = format!(
                        "POST / HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: {auth}\r\n\
                         Transfer-Encoding: chunked\r\nConnection: close\r\n\r\n\
                         {:x}\r\n{body}\r\n0\r\n\r\n",
                        body.len()
                    );
                    stream.write_all(request.as_bytes()).await.unwrap();
                    let mut response = String::new();
                    stream.read_to_string(&mut response).await.unwrap();
                    assert!(response.starts_with("HTTP/1.1 200 OK\r\n"), "{response}");
                    assert!(response.contains(super::STOP_RESULT), "{response}");
                    drop(clients);
                };
                let mut serve = std::pin::pin!(serve);
                let mut client = std::pin::pin!(client);
                let mut serve_done = false;
                let mut client_done = false;
                std::future::poll_fn(|context| {
                    if !client_done && client.as_mut().poll(context).is_ready() {
                        client_done = true;
                    }
                    if !serve_done && serve.as_mut().poll(context).is_ready() {
                        serve_done = true;
                    }
                    if serve_done && client_done {
                        std::task::Poll::Ready(())
                    } else {
                        std::task::Poll::Pending
                    }
                })
                .await;
            }
            let recorded = failures.into_inner();
            assert!(
                recorded.contains(&super::Failure::Io),
                "expected Io failure in {recorded:?}"
            );
            let busy_count = recorded
                .iter()
                .filter(|failure| **failure == super::Failure::Busy)
                .count();
            assert_eq!(busy_count, 1, "{recorded:?}");
        });
    }

    #[test]
    fn serve_propagates_failure_callback_error() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_io()
            .enable_time()
            .build()
            .unwrap();
        runtime.block_on(async {
            let path = temp_cookie("rpc-failure-err");
            let chain = crate::chain_owner::test_support::TestChain::new(
                crate::chainparams::Network::Regtest,
            );
            let server = start_server(&chain, path).unwrap();
            let listener = super::Server::listen("127.0.0.1:0".parse().unwrap()).unwrap();
            let address = listener.local_addr().unwrap();
            let serve = server.serve(listener, Err, |_| Ok(()));
            let client = async {
                let reset = tokio::net::TcpStream::connect(address).await.unwrap();
                reset.set_zero_linger().unwrap();
                drop(reset);
            };
            let mut serve = std::pin::pin!(serve);
            let mut client = std::pin::pin!(client);
            let mut client_done = false;
            let result = std::future::poll_fn(|context| {
                if !client_done && client.as_mut().poll(context).is_ready() {
                    client_done = true;
                }
                serve.as_mut().poll(context)
            })
            .await;
            assert_eq!(result, Err(super::Failure::Io));
        });
    }

    fn build_checked_raw_block(
        chain: &crate::chain::Chain,
        height: usize,
        prev: bitcoin_hashes::sha256d::Hash,
        time: u32,
        coinbase: crate::transaction::Transaction,
        rest: Vec<crate::transaction::Transaction>,
    ) -> (crate::block::Block, crate::block::CheckedBlock, Vec<u8>) {
        let regtest = crate::chainparams::Network::Regtest;
        let genesis = regtest.genesis();
        let txids: Vec<[u8; 32]> = std::iter::once(&coinbase)
            .chain(&rest)
            .map(|tx| tx.txid().to_byte_array())
            .collect();
        let merkle_root = crate::merkle::root(txids).hash;
        let header = crate::pow::mined_for_regtest(crate::block::BlockHeader {
            version: crate::fixtures::HEADER_VERSION,
            prev,
            merkle_root,
            time,
            ..genesis
        });
        let block = crate::block::Block {
            header,
            transactions: Some(crate::block::Transactions {
                first: coinbase,
                rest,
            }),
        };
        let mut raw = Vec::new();
        crate::serialize::Encode::encode(&block, &mut raw);
        let position = chain
            .block_position(std::num::NonZeroUsize::new(height).unwrap())
            .unwrap();
        let checked = crate::block::CheckedBlock::decode_raw(position, &raw).unwrap();
        (block, checked, raw)
    }

    fn stored_chain_with_two_blocks() -> (
        crate::chain_owner::test_support::TestChain,
        crate::storage::test_support::SharedSimStorage,
        crate::block::Block,
        Vec<u8>,
        crate::block::Block,
        Vec<u8>,
    ) {
        let regtest = crate::chainparams::Network::Regtest;
        let genesis = regtest.genesis();
        let storage = crate::storage::test_support::SharedSimStorage::new(
            crate::storage::test_support::SimDisk::new(),
        );
        let mut chain = crate::chain::Chain::open_with_storage(
            regtest,
            Box::new(storage.clone()),
            crate::fixtures::CLOCK,
        )
        .unwrap();

        let mut script_sig_1 = crate::block::encode_bip34_height(std::num::NonZeroUsize::MIN)
            .as_slice()
            .to_vec();
        script_sig_1.extend_from_slice(&[0x01, 0x02]);
        let coinbase_1 = crate::transaction::Transaction::new(
            1,
            vec![crate::transaction::TxIn {
                previous_output: crate::transaction::OutPoint {
                    txid: bitcoin_hashes::sha256d::Hash::from_byte_array([0; 32]),
                    vout: u32::MAX,
                },
                script_sig: script_sig_1,
                sequence: u32::MAX,
                witness: crate::transaction::Witness::default(),
            }],
            vec![crate::transaction::TxOut {
                value: 5_000_000_000,
                script_pubkey: vec![0x51],
            }],
            0,
        )
        .unwrap();
        let header_1 = crate::pow::mined_for_regtest(crate::block::BlockHeader {
            version: crate::fixtures::HEADER_VERSION,
            prev: genesis.hash(),
            merkle_root: coinbase_1.txid().to_byte_array(),
            time: genesis.time + 10,
            ..genesis
        });
        chain
            .extend(
                crate::fixtures::headers_batch(&[header_1]),
                crate::fixtures::CLOCK,
            )
            .unwrap();
        let (block_1, checked_1, raw_1) = build_checked_raw_block(
            &chain,
            1,
            genesis.hash(),
            genesis.time + 10,
            coinbase_1,
            Vec::new(),
        );
        assert_eq!(block_1.header, header_1);
        chain.connect_blocks(&checked_1, &[]).unwrap();

        let mut script_sig_2 =
            crate::block::encode_bip34_height(std::num::NonZeroUsize::new(2).unwrap())
                .as_slice()
                .to_vec();
        script_sig_2.push(0x02);
        let witness_nonce = [0xab_u8; 32];
        let mut witness_bytes = Vec::new();
        crate::serialize::Encode::encode(&1_u8, &mut witness_bytes);
        crate::serialize::Encode::encode(&32_u8, &mut witness_bytes);
        witness_bytes.extend_from_slice(&witness_nonce);
        let mut witness_slice = witness_bytes.as_slice();
        let coinbase_witness: crate::transaction::Witness =
            crate::serialize::Decode::decode(&mut witness_slice).unwrap();
        assert!(witness_slice.is_empty());

        let wtxid_root = [0_u8; 32];
        let mut commit_preimage = [0_u8; 64];
        commit_preimage[..32].copy_from_slice(&wtxid_root);
        commit_preimage[32..].copy_from_slice(&witness_nonce);
        let commit_hash = bitcoin_hashes::sha256d::Hash::hash(&commit_preimage);
        let mut commit_script = vec![0x6a, 0x24, 0xaa, 0x21, 0xa9, 0xed];
        commit_script.extend_from_slice(commit_hash.as_byte_array());

        let coinbase_2 = crate::transaction::Transaction::new(
            2,
            vec![crate::transaction::TxIn {
                previous_output: crate::transaction::OutPoint {
                    txid: bitcoin_hashes::sha256d::Hash::from_byte_array([0; 32]),
                    vout: u32::MAX,
                },
                script_sig: script_sig_2,
                sequence: 0xffff_fffe,
                witness: coinbase_witness,
            }],
            vec![
                crate::transaction::TxOut {
                    value: 5_000_000_000,
                    script_pubkey: vec![0x51],
                },
                crate::transaction::TxOut {
                    value: 0,
                    script_pubkey: commit_script,
                },
            ],
            1,
        )
        .unwrap();
        let header_2 = crate::pow::mined_for_regtest(crate::block::BlockHeader {
            version: crate::fixtures::HEADER_VERSION,
            prev: block_1.header.hash(),
            merkle_root: coinbase_2.txid().to_byte_array(),
            time: genesis.time + 20,
            ..genesis
        });
        chain
            .extend(
                crate::fixtures::headers_batch(&[header_2]),
                crate::fixtures::CLOCK,
            )
            .unwrap();
        let (block_2, checked_2, raw_2) = build_checked_raw_block(
            &chain,
            2,
            block_1.header.hash(),
            genesis.time + 20,
            coinbase_2,
            Vec::new(),
        );
        assert_eq!(block_2.header, header_2);
        chain.connect_blocks(&checked_2, &[]).unwrap();

        (
            crate::chain_owner::test_support::TestChain::from_chain(chain),
            storage,
            block_1,
            raw_1,
            block_2,
            raw_2,
        )
    }

    #[test]
    fn getblock_reads_stored_blocks_and_handles_verbosity_and_errors() {
        let path = temp_cookie("getblock");
        let (chain, storage, block_1, raw_1, block_2, raw_2) = stored_chain_with_two_blocks();
        let server = start_server(&chain, path).unwrap();
        let auth = format!(
            "Basic {}",
            encode_base64(cookie_credentials(&server).as_bytes())
        );
        let call = |body: &str| ok_json(post(&server, Some(&auth), body));

        let genesis_hash =
            crate::chain::hash_display(crate::chainparams::Network::Regtest.genesis().hash())
                .to_string();
        let hash_1 = crate::chain::hash_display(block_1.header.hash()).to_string();
        let hash_2 = crate::chain::hash_display(block_2.header.hash()).to_string();

        for request in [
            format!(r#"{{"jsonrpc":"2.0","id":1,"method":"getblock","params":["{hash_1}",0]}}"#),
            format!(
                r#"{{"jsonrpc":"2.0","id":1,"method":"getblock","params":["{hash_1}",false]}}"#
            ),
            format!(
                r#"{{"jsonrpc":"2.0","id":1,"method":"getblock","params":{{"blockhash":"{hash_1}","verbosity":0}}}}"#
            ),
            format!(
                r#"{{"jsonrpc":"2.0","id":1,"method":"getblock","params":{{"blockhash":"{hash_1}","verbose":false}}}}"#
            ),
        ] {
            let reply = call(&request);
            assert_eq!(
                field(&reply, "result").as_str(),
                Some(super::hex_lower(&raw_1).as_str()),
                "{request}"
            );
        }

        for request in [
            format!(r#"{{"jsonrpc":"2.0","id":2,"method":"getblock","params":["{hash_1}"]}}"#),
            format!(r#"{{"jsonrpc":"2.0","id":2,"method":"getblock","params":["{hash_1}",null]}}"#),
            format!(r#"{{"jsonrpc":"2.0","id":2,"method":"getblock","params":["{hash_1}",1]}}"#),
            format!(r#"{{"jsonrpc":"2.0","id":2,"method":"getblock","params":["{hash_1}",true]}}"#),
            format!(
                r#"{{"jsonrpc":"2.0","id":2,"method":"getblock","params":{{"blockhash":"{hash_1}","verbosity":1}}}}"#
            ),
            format!(
                r#"{{"jsonrpc":"2.0","id":2,"method":"getblock","params":{{"blockhash":"{hash_1}","verbose":true}}}}"#
            ),
        ] {
            let reply = call(&request);
            let obj = field(&reply, "result");
            assert_eq!(field(obj, "hash").as_str(), Some(hash_1.as_str()));
            assert_eq!(field(obj, "confirmations").as_i64(), Some(2));
            assert_eq!(field(obj, "height").as_i64(), Some(1));
            assert_eq!(
                field(obj, "size").as_i64(),
                Some(i64::try_from(raw_1.len()).unwrap())
            );
            assert_eq!(
                field(obj, "strippedsize").as_i64(),
                Some(i64::try_from(raw_1.len()).unwrap())
            );
            assert_eq!(
                field(obj, "weight").as_i64(),
                Some(i64::try_from(raw_1.len() * 4).unwrap())
            );
            assert_eq!(
                field(obj, "previousblockhash").as_str(),
                Some(genesis_hash.as_str())
            );
            assert_eq!(field(obj, "nextblockhash").as_str(), Some(hash_2.as_str()));
            let cb = field(obj, "coinbase_tx");
            assert_eq!(field(cb, "version").as_i64(), Some(1));
            assert_eq!(field(cb, "locktime").as_i64(), Some(0));
            assert_eq!(field(cb, "sequence").as_i64(), Some(i64::from(u32::MAX)));
            assert_eq!(field(cb, "coinbase").as_str(), Some("510102"));
            assert!(!has_field(cb, "witness"));
            let crate::json::Value::Array(txs) = field(obj, "tx") else {
                panic!("tx is not array");
            };
            assert_eq!(txs.len(), 1);
            let expected_txid =
                crate::chain::hash_display(block_1.transactions.as_ref().unwrap().first.txid())
                    .to_string();
            assert_eq!(txs[0].as_str(), Some(expected_txid.as_str()));
        }

        let b2_reply = call(&format!(
            r#"{{"jsonrpc":"2.0","id":3,"method":"getblock","params":["{hash_2}",1]}}"#
        ));
        let b2 = field(&b2_reply, "result");
        let b2_size = i64::try_from(raw_2.len()).unwrap();
        let b2_stripped = i64::try_from(block_2.size_without_witness()).unwrap();
        assert!(b2_stripped < b2_size);
        assert_eq!(field(b2, "size").as_i64(), Some(b2_size));
        assert_eq!(field(b2, "strippedsize").as_i64(), Some(b2_stripped));
        assert_eq!(
            field(b2, "weight").as_i64(),
            Some(b2_stripped * 3 + b2_size)
        );
        let cb2 = field(b2, "coinbase_tx");
        assert_eq!(field(cb2, "version").as_i64(), Some(2));
        assert_eq!(field(cb2, "locktime").as_i64(), Some(1));
        assert_eq!(
            field(cb2, "sequence").as_i64(),
            Some(i64::from(0xffff_fffe_u32))
        );
        assert_eq!(field(cb2, "coinbase").as_str(), Some("5202"));
        assert_eq!(
            field(cb2, "witness").as_str(),
            Some("ab".repeat(32).as_str())
        );
        assert!(!has_field(b2, "nextblockhash"));

        let genesis_raw = crate::chainparams::Network::Regtest.genesis_block_bytes();
        let genesis_hex = call(&format!(
            r#"{{"jsonrpc":"2.0","id":4,"method":"getblock","params":["{genesis_hash}",0]}}"#
        ));
        assert_eq!(
            field(&genesis_hex, "result").as_str(),
            Some(super::hex_lower(&genesis_raw).as_str())
        );
        let genesis_reply = call(&format!(
            r#"{{"jsonrpc":"2.0","id":4,"method":"getblock","params":["{genesis_hash}"]}}"#
        ));
        let genesis_obj = field(&genesis_reply, "result");
        assert_eq!(
            field(genesis_obj, "hash").as_str(),
            Some(genesis_hash.as_str())
        );
        assert_eq!(field(genesis_obj, "confirmations").as_i64(), Some(3));
        assert_eq!(field(genesis_obj, "height").as_i64(), Some(0));
        assert_eq!(
            field(genesis_obj, "size").as_i64(),
            Some(i64::try_from(genesis_raw.len()).unwrap())
        );
        assert_eq!(
            field(genesis_obj, "strippedsize").as_i64(),
            Some(i64::try_from(genesis_raw.len()).unwrap())
        );
        assert_eq!(
            field(genesis_obj, "weight").as_i64(),
            Some(i64::try_from(genesis_raw.len() * 4).unwrap())
        );
        assert!(!has_field(genesis_obj, "previousblockhash"));
        assert_eq!(
            field(genesis_obj, "nextblockhash").as_str(),
            Some(hash_1.as_str())
        );
        let crate::json::Value::Array(genesis_txs) = field(genesis_obj, "tx") else {
            panic!("genesis tx is not array");
        };
        assert_eq!(genesis_txs.len(), 1);
        assert_eq!(
            genesis_txs[0].as_str(),
            field(genesis_obj, "merkleroot").as_str()
        );

        let header_3 = crate::pow::mined_for_regtest(crate::block::BlockHeader {
            version: crate::fixtures::HEADER_VERSION,
            prev: block_2.header.hash(),
            merkle_root: [0x33; 32],
            time: block_2.header.time + 10,
            ..block_2.header
        });
        chain.extend(&[header_3]);
        let hash_3 = crate::chain::hash_display(header_3.hash()).to_string();
        let unstored_err = call(&format!(
            r#"{{"jsonrpc":"2.0","id":5,"method":"getblock","params":["{hash_3}"]}}"#
        ));
        assert_eq!(
            field(field(&unstored_err, "error"), "code").as_i64(),
            Some(-1)
        );
        let unstored_hex_err = call(&format!(
            r#"{{"jsonrpc":"2.0","id":5,"method":"getblock","params":["{hash_3}",0]}}"#
        ));
        assert_eq!(
            field(field(&unstored_hex_err, "error"), "code").as_i64(),
            Some(-1)
        );
        assert_eq!(
            field(field(&unstored_hex_err, "error"), "message").as_str(),
            field(field(&unstored_err, "error"), "message").as_str()
        );

        for (params, expected_code) in [
            ("[]".to_owned(), -1),
            (format!("[\"{hash_1}\",1,2]"), -1),
            ("[123]".to_owned(), -3),
            (format!("[\"{hash_1}\",\"1\"]"), -3),
            (format!("[\"{hash_1}\",1.5]"), -3),
            (format!("[\"{hash_1}\",-1]"), -8),
            (format!("[\"{hash_1}\",4]"), -8),
            ("[\"abcd\"]".to_owned(), -8),
            (
                format!("{{\"blockhash\":\"{hash_1}\",\"verbosity\":0,\"verbose\":false}}"),
                -8,
            ),
            (format!("[\"{}\"]", "0".repeat(64)), -5),
            (format!("[\"{}\",0]", "0".repeat(64)), -5),
        ] {
            let err = call(&format!(
                r#"{{"jsonrpc":"2.0","id":6,"method":"getblock","params":{params}}}"#
            ));
            assert_eq!(
                field(field(&err, "error"), "code").as_i64(),
                Some(expected_code),
                "getblock {params}"
            );
        }

        let result = |hash: &str, verbosity: u8| {
            let reply = call(&format!(
                r#"{{"jsonrpc":"2.0","id":7,"method":"getblock","params":["{hash}",{verbosity}]}}"#
            ));
            let crate::json::Value::Object(fields) = field(&reply, "result") else {
                panic!("block is not an object");
            };
            let ((name, transactions), summary) = fields.split_last().unwrap();
            assert_eq!(name, "tx");
            (summary.to_vec(), transactions.clone())
        };
        for hash in [&genesis_hash, &hash_1, &hash_2] {
            let (summary, txids) = result(hash, 1);
            for verbosity in [2, 3] {
                let (fields, transactions) = result(hash, verbosity);
                assert_eq!(fields, summary);
                let crate::json::Value::Array(transactions) = &transactions else {
                    panic!("tx is not an array");
                };
                assert_eq!(transactions.len(), 1);
                assert_eq!(
                    txids,
                    crate::json::Value::Array(vec![field(&transactions[0], "txid").clone()])
                );
                assert!(!has_field(&transactions[0], "fee"));
                assert!(!has_field(&transactions[0], "blockhash"));
                let notification = format!(
                    r#"{{"jsonrpc":"2.0","method":"getblock","params":["{hash}",{verbosity}]}}"#
                );
                assert_eq!(
                    post(&server, Some(&auth), &notification),
                    crate::http::Response::NoContent
                );
            }
        }

        chain.flush();
        let error_code = |verbosity: u8| {
            let reply = call(&format!(
                r#"{{"jsonrpc":"2.0","id":7,"method":"getblock","params":["{hash_1}",{verbosity}]}}"#
            ));
            has_field(&reply, "error").then(|| field(field(&reply, "error"), "code").as_i64())
        };
        let flip_undo = || {
            storage
                .disk()
                .corrupt_bit(crate::storage::FileId::UndoSegment(0), 0, 0);
        };
        flip_undo();
        assert_eq!(
            [0, 1, 2, 3].map(error_code),
            [None, None, Some(Some(-32603)), Some(Some(-32603))]
        );
        flip_undo();
        assert_eq!([2, 3].map(error_code), [None, None]);
        storage
            .disk()
            .corrupt_bit(crate::storage::FileId::BlockSegment(0), 0, 0);
        let corrupt_err = call(&format!(
            r#"{{"jsonrpc":"2.0","id":7,"method":"getblock","params":["{hash_1}",0]}}"#
        ));
        assert_eq!(
            field(field(&corrupt_err, "error"), "code").as_i64(),
            Some(-32603)
        );

        let no_datadir_path = temp_cookie("getblock-nodatadir");
        let (mem_chain, mem_block) = chain_with_connected_block();
        let mem_server = start_server(&mem_chain, no_datadir_path).unwrap();
        let mem_auth = format!(
            "Basic {}",
            encode_base64(cookie_credentials(&mem_server).as_bytes())
        );
        let mem_hash = crate::chain::hash_display(mem_block.header.hash()).to_string();
        let mem_genesis = ok_json(post(
            &mem_server,
            Some(&mem_auth),
            &format!(
                r#"{{"jsonrpc":"2.0","id":8,"method":"getblock","params":["{genesis_hash}",0]}}"#
            ),
        ));
        assert_eq!(
            field(&mem_genesis, "result").as_str(),
            Some(super::hex_lower(&genesis_raw).as_str())
        );
        let no_datadir = ok_json(post(
            &mem_server,
            Some(&mem_auth),
            &format!(r#"{{"jsonrpc":"2.0","id":8,"method":"getblock","params":["{mem_hash}"]}}"#),
        ));
        assert_eq!(
            field(field(&no_datadir, "error"), "code").as_i64(),
            Some(-1)
        );
        let no_datadir_hex = ok_json(post(
            &mem_server,
            Some(&mem_auth),
            &format!(r#"{{"jsonrpc":"2.0","id":8,"method":"getblock","params":["{mem_hash}",0]}}"#),
        ));
        assert_eq!(
            field(field(&no_datadir_hex, "error"), "code").as_i64(),
            Some(-1)
        );
        assert_eq!(
            field(field(&no_datadir_hex, "error"), "message").as_str(),
            field(field(&no_datadir, "error"), "message").as_str()
        );
    }

    #[test]
    fn getchaintips_and_getdifficulty_reflect_active_and_headers_only_tips() {
        let path = temp_cookie("tips");
        let (chain, block_1) = chain_with_connected_block();
        let server = start_server(&chain, path).unwrap();
        let auth = format!(
            "Basic {}",
            encode_base64(cookie_credentials(&server).as_bytes())
        );
        let call = |body: &str| ok_json(post(&server, Some(&auth), body));

        let hash_1 = crate::chain::hash_display(block_1.header.hash()).to_string();

        let tips_reply = call(r#"{"jsonrpc":"2.0","id":1,"method":"getchaintips","params":[]}"#);
        let crate::json::Value::Array(tips) = field(&tips_reply, "result") else {
            panic!("expected array");
        };
        assert_eq!(tips.len(), 1);
        assert_eq!(field(&tips[0], "height").as_i64(), Some(1));
        assert_eq!(field(&tips[0], "hash").as_str(), Some(hash_1.as_str()));
        assert_eq!(field(&tips[0], "branchlen").as_i64(), Some(0));
        assert_eq!(field(&tips[0], "status").as_str(), Some("active"));

        let diff_reply = call(r#"{"jsonrpc":"2.0","id":2,"method":"getdifficulty","params":[]}"#);
        let diff: f64 = match field(&diff_reply, "result") {
            crate::json::Value::Number(number) => number.as_str().parse().unwrap(),
            other => panic!("{other:?}"),
        };
        assert!((diff - crate::pow::difficulty(block_1.header.bits)).abs() < 1e-24);

        let header_2 = crate::pow::mined_for_regtest(crate::block::BlockHeader {
            version: crate::fixtures::HEADER_VERSION,
            prev: block_1.header.hash(),
            merkle_root: [0x22; 32],
            time: block_1.header.time + 10,
            ..block_1.header
        });
        let header_3 = crate::pow::mined_for_regtest(crate::block::BlockHeader {
            version: crate::fixtures::HEADER_VERSION,
            prev: header_2.hash(),
            merkle_root: [0x33; 32],
            time: header_2.time + 10,
            ..header_2
        });
        chain.extend(&[header_2, header_3]);
        let hash_3 = crate::chain::hash_display(header_3.hash()).to_string();

        let tips_ahead = call(r#"{"jsonrpc":"2.0","id":3,"method":"getchaintips","params":[]}"#);
        let crate::json::Value::Array(tips) = field(&tips_ahead, "result") else {
            panic!("expected array");
        };
        assert_eq!(tips.len(), 2);
        assert_eq!(field(&tips[0], "height").as_i64(), Some(3));
        assert_eq!(field(&tips[0], "hash").as_str(), Some(hash_3.as_str()));
        assert_eq!(field(&tips[0], "branchlen").as_i64(), Some(2));
        assert_eq!(field(&tips[0], "status").as_str(), Some("headers-only"));
        assert_eq!(field(&tips[1], "height").as_i64(), Some(1));
        assert_eq!(field(&tips[1], "hash").as_str(), Some(hash_1.as_str()));
        assert_eq!(field(&tips[1], "branchlen").as_i64(), Some(0));
        assert_eq!(field(&tips[1], "status").as_str(), Some("active"));

        let diff_ahead_reply =
            call(r#"{"jsonrpc":"2.0","id":4,"method":"getdifficulty","params":[]}"#);
        let diff_ahead: f64 = match field(&diff_ahead_reply, "result") {
            crate::json::Value::Number(number) => number.as_str().parse().unwrap(),
            other => panic!("{other:?}"),
        };
        assert!((diff_ahead - crate::pow::difficulty(block_1.header.bits)).abs() < 1e-24);
        assert_eq!(chain.handle.snapshot().tip_bits(), block_1.header.bits);

        for method in ["getchaintips", "getdifficulty"] {
            let err = call(&format!(
                r#"{{"jsonrpc":"2.0","id":5,"method":"{method}","params":[1]}}"#
            ));
            assert_eq!(field(field(&err, "error"), "code").as_i64(), Some(-1));
        }
    }

    #[test]
    fn network_peer_uptime_and_help_methods_return_expected_shapes() {
        let path = temp_cookie("net");
        let chain =
            crate::chain_owner::test_support::TestChain::new(crate::chainparams::Network::Regtest);
        let peers_cell = std::rc::Rc::new(std::cell::RefCell::new(Vec::<super::PeerInfo>::new()));
        let peers_reader = std::rc::Rc::clone(&peers_cell);
        let started = std::time::Instant::now()
            .checked_sub(std::time::Duration::from_secs(42))
            .unwrap();
        let server = super::Server::start_with_handle(
            chain.handle.clone(),
            path,
            started,
            move || peers_reader.borrow().clone(),
            || false,
        )
        .unwrap();
        assert!(format!("{server:?}").contains("Server"));
        let auth = format!(
            "Basic {}",
            encode_base64(cookie_credentials(&server).as_bytes())
        );
        let call = |body: &str| ok_json(post(&server, Some(&auth), body));

        let uptime_reply = call(r#"{"jsonrpc":"2.0","id":1,"method":"uptime","params":[]}"#);
        let uptime_secs = field(&uptime_reply, "result").as_i64().unwrap();
        assert!(uptime_secs >= 42, "{uptime_secs}");

        let count_0 = call(r#"{"jsonrpc":"2.0","id":2,"method":"getconnectioncount","params":[]}"#);
        assert_eq!(field(&count_0, "result").as_i64(), Some(0));

        let peers_0 = call(r#"{"jsonrpc":"2.0","id":3,"method":"getpeerinfo","params":[]}"#);
        assert_eq!(
            field(&peers_0, "result"),
            &crate::json::Value::Array(Vec::new())
        );

        let net_0 = call(r#"{"jsonrpc":"2.0","id":4,"method":"getnetworkinfo","params":[]}"#);
        let net_obj = field(&net_0, "result");
        assert_eq!(field(net_obj, "version").as_i64(), Some(230_000));
        assert_eq!(field(net_obj, "subversion").as_str(), Some("/elo:0.1.0/"));
        assert_eq!(field(net_obj, "protocolversion").as_i64(), Some(70016));
        assert_eq!(
            field(net_obj, "localservices").as_str(),
            Some("0000000000000000")
        );
        assert_eq!(
            field(net_obj, "localservicesnames"),
            &crate::json::Value::Array(Vec::new())
        );
        assert_eq!(field(net_obj, "localrelay").as_bool(), Some(true));
        assert_eq!(field(net_obj, "timeoffset").as_i64(), Some(0));
        assert_eq!(field(net_obj, "networkactive").as_bool(), Some(true));
        assert_eq!(field(net_obj, "connections").as_i64(), Some(0));
        assert_eq!(field(net_obj, "connections_in").as_i64(), Some(0));
        assert_eq!(field(net_obj, "connections_out").as_i64(), Some(0));
        assert_eq!(field(net_obj, "relayfee").to_json(), "0.00000100");
        assert_eq!(field(net_obj, "incrementalfee").to_json(), "0.00000100");
        assert_eq!(
            field(net_obj, "localaddresses"),
            &crate::json::Value::Array(Vec::new())
        );
        assert_eq!(
            field(net_obj, "warnings"),
            &crate::json::Value::Array(vec![crate::json::Value::String(String::from(
                "No peers connected"
            ))])
        );
        let crate::json::Value::Array(networks) = field(net_obj, "networks") else {
            panic!("expected networks array");
        };
        assert_eq!(networks.len(), 5);
        for (entry, (name, limited, reachable)) in networks.iter().zip([
            ("ipv4", false, true),
            ("ipv6", false, true),
            ("onion", true, false),
            ("i2p", true, false),
            ("cjdns", true, false),
        ]) {
            assert_eq!(field(entry, "name").as_str(), Some(name));
            assert_eq!(field(entry, "limited").as_bool(), Some(limited));
            assert_eq!(field(entry, "reachable").as_bool(), Some(reachable));
            assert_eq!(field(entry, "proxy").as_str(), Some(""));
            assert_eq!(
                field(entry, "proxy_randomize_credentials").as_bool(),
                Some(false)
            );
        }

        let addr_1: std::net::SocketAddr = "127.0.0.1:18444".parse().unwrap();
        let addr_2: std::net::SocketAddr = "[2001:4860:4860::8888]:8333".parse().unwrap();
        let version_1 = crate::protocol::Version {
            version: 70016,
            services: crate::protocol::ServiceFlags::from_bits(0x0c09),
            timestamp: 1_700_000_010,
            addr_recv: crate::protocol::Address::new(crate::protocol::ServiceFlags::NONE, addr_1),
            addr_from: crate::protocol::Address::new(crate::protocol::ServiceFlags::NONE, addr_1),
            nonce: 1,
            user_agent: crate::protocol::UserAgent::try_from(b"/Satoshi:31.1.0/".to_vec()).unwrap(),
            start_height: 5,
            relay: true,
        };
        let version_2 = crate::protocol::Version {
            version: 70015,
            services: crate::protocol::ServiceFlags::from_bits(0x0045 | (1 << 5)),
            timestamp: 1_699_999_995,
            addr_recv: crate::protocol::Address::new(crate::protocol::ServiceFlags::NONE, addr_2),
            addr_from: crate::protocol::Address::new(crate::protocol::ServiceFlags::NONE, addr_2),
            nonce: 2,
            user_agent: crate::protocol::UserAgent::try_from(b"/Bad\"Agent\x00\n(v1)/".to_vec())
                .unwrap(),
            start_height: 10,
            relay: false,
        };
        let peer_1 = super::PeerInfo::outbound(
            0,
            addr_1,
            &version_1,
            1_700_000_000,
            None,
            super::ConnectionType::BlockRelayOnly,
            None,
        );
        let session_id: [u8; crate::bip324::SESSION_ID_LEN] =
            std::array::from_fn(|index| u8::try_from(index).unwrap());
        let mut peer_2 = super::PeerInfo::outbound(
            1,
            addr_2,
            &version_2,
            1_700_000_000,
            Some(session_id),
            super::ConnectionType::OutboundFullRelay,
            None,
        );
        peer_2.set_synced_headers(10);
        peer_2.set_synced_blocks(8);
        *peers_cell.borrow_mut() = vec![peer_1, peer_2];

        let count_2 = call(r#"{"jsonrpc":"2.0","id":5,"method":"getconnectioncount","params":[]}"#);
        assert_eq!(field(&count_2, "result").as_i64(), Some(2));

        let net_2 = call(r#"{"jsonrpc":"2.0","id":6,"method":"getnetworkinfo","params":[]}"#);
        let net_2_obj = field(&net_2, "result");
        assert_eq!(field(net_2_obj, "connections").as_i64(), Some(2));
        assert_eq!(field(net_2_obj, "connections_in").as_i64(), Some(0));
        assert_eq!(field(net_2_obj, "connections_out").as_i64(), Some(2));

        let peers_2 = call(r#"{"jsonrpc":"2.0","id":7,"method":"getpeerinfo","params":[]}"#);
        let crate::json::Value::Array(peer_list) = field(&peers_2, "result") else {
            panic!("expected peer array");
        };
        assert_eq!(peer_list.len(), 2);

        let p0 = &peer_list[0];
        assert_eq!(field(p0, "id").as_i64(), Some(0));
        assert_eq!(field(p0, "addr").as_str(), Some("127.0.0.1:18444"));
        assert_eq!(field(p0, "network").as_str(), Some("not_publicly_routable"));
        assert_eq!(field(p0, "services").as_str(), Some("0000000000000c09"));
        assert_eq!(
            field(p0, "servicesnames"),
            &crate::json::Value::Array(vec![
                crate::json::Value::String(String::from("NETWORK")),
                crate::json::Value::String(String::from("WITNESS")),
                crate::json::Value::String(String::from("NETWORK_LIMITED")),
                crate::json::Value::String(String::from("P2P_V2")),
            ])
        );
        assert_eq!(field(p0, "relaytxes").as_bool(), Some(false));
        assert_eq!(field(p0, "conntime").as_i64(), Some(1_700_000_000));
        assert_eq!(field(p0, "timeoffset").as_i64(), Some(10));
        assert_eq!(field(p0, "version").as_i64(), Some(70016));
        assert_eq!(field(p0, "subver").as_str(), Some("/Satoshi:31.1.0/"));
        assert_eq!(field(p0, "inbound").as_bool(), Some(false));
        assert_eq!(field(p0, "synced_headers").as_i64(), Some(-1));
        assert_eq!(field(p0, "synced_blocks").as_i64(), Some(-1));
        assert_eq!(
            field(p0, "connection_type").as_str(),
            Some("block-relay-only")
        );
        assert_eq!(field(p0, "transport_protocol_type").as_str(), Some("v1"));
        assert_eq!(field(p0, "session_id").as_str(), Some(""));

        let p1 = &peer_list[1];
        assert_eq!(field(p1, "id").as_i64(), Some(1));
        assert_eq!(
            field(p1, "addr").as_str(),
            Some("[2001:4860:4860::8888]:8333")
        );
        assert_eq!(field(p1, "network").as_str(), Some("ipv6"));
        assert_eq!(field(p1, "services").as_str(), Some("0000000000000065"));
        assert_eq!(
            field(p1, "servicesnames"),
            &crate::json::Value::Array(vec![
                crate::json::Value::String(String::from("NETWORK")),
                crate::json::Value::String(String::from("BLOOM")),
                crate::json::Value::String(String::from("UNKNOWN[2^5]")),
                crate::json::Value::String(String::from("COMPACT_FILTERS")),
            ])
        );
        assert_eq!(field(p1, "timeoffset").as_i64(), Some(-5));
        assert_eq!(field(p1, "version").as_i64(), Some(70015));
        assert_eq!(field(p1, "subver").as_str(), Some("/BadAgent(v1)/"));
        assert_eq!(field(p1, "synced_headers").as_i64(), Some(10));
        assert_eq!(field(p1, "synced_blocks").as_i64(), Some(8));
        assert_eq!(field(p1, "transport_protocol_type").as_str(), Some("v2"));
        assert_eq!(
            field(p1, "session_id").as_str(),
            Some("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f")
        );

        let help_all = call(r#"{"jsonrpc":"2.0","id":8,"method":"help","params":[]}"#);
        let help_text = field(&help_all, "result").as_str().unwrap();
        assert!(help_text.starts_with("== Blockchain ==\n"), "{help_text:?}");
        assert!(!help_text.ends_with('\n'));
        assert!(help_text.contains("\n\n== Control ==\n"), "{help_text:?}");
        assert!(help_text.contains("\n\n== Network ==\n"), "{help_text:?}");
        for &method in super::RpcMethod::ALL {
            let entry = method.help();
            assert!(help_text.contains(entry.synopsis), "{}", entry.name);
            let single = call(&format!(
                r#"{{"jsonrpc":"2.0","id":9,"method":"help","params":["{}"]}}"#,
                entry.name
            ));
            let single_text = field(&single, "result").as_str().unwrap();
            assert_eq!(single_text, super::format_command_help(entry));
            assert!(
                single_text.starts_with(&format!("{}\n\n{}", entry.synopsis, entry.description)),
                "{}",
                entry.name
            );
            assert!(
                single_text.contains("\n\nResult:\n"),
                "missing Result section for {}",
                entry.name
            );
            assert_eq!(
                single_text.contains("\n\nArguments:\n"),
                !entry.args.is_empty(),
                "{}",
                entry.name
            );
            if !matches!(
                method,
                super::RpcMethod::Stop
                    | super::RpcMethod::GetTxOutSetInfo
                    | super::RpcMethod::DumpSwiftSyncHints
                    | super::RpcMethod::DumpTxOutSet
                    | super::RpcMethod::LoadTxOutSet
                    | super::RpcMethod::Wait(super::WaitMethod::NewBlock)
            ) {
                let probe = call(&format!(
                    r#"{{"jsonrpc":"2.0","id":10,"method":"{}","params":[]}}"#,
                    entry.name
                ));
                if has_field(&probe, "error") {
                    assert_ne!(
                        field(field(&probe, "error"), "code").as_i64(),
                        Some(-32601),
                        "{}",
                        entry.name
                    );
                }
            }
        }

        let getblock_help =
            call(r#"{"jsonrpc":"2.0","id":10,"method":"help","params":["getblock"]}"#);
        let getblock_text = field(&getblock_help, "result").as_str().unwrap();
        assert!(getblock_text.contains(
            "\n\nArguments:\n1. blockhash (string, required) The block hash as 64 hexadecimal digits\n2. verbosity (numeric or boolean, optional, default=1, alias=verbose) 0 or false for hex-encoded data, 1 or true for a JSON object with the transaction ids, 2 for a JSON object with each transaction and its fee, 3 to add the output that each input spends\n\nResult:\nFor verbosity = 0:\n"
        ));
        for verbosity in 1..=3 {
            assert!(getblock_text.contains(&format!("\nFor verbosity = {verbosity}:\n")));
        }
        assert!(getblock_text.contains("\"coinbase_tx\""));
        assert!(!getblock_text.contains("or -1"));

        let getblockhash_help =
            call(r#"{"jsonrpc":"2.0","id":10,"method":"help","params":["getblockhash"]}"#);
        let getblockhash_text = field(&getblockhash_help, "result").as_str().unwrap();
        assert!(getblockhash_text.contains("1. height (numeric, required) The integer height from 0 through the current block count"));

        let getblockheader_help =
            call(r#"{"jsonrpc":"2.0","id":10,"method":"help","params":["getblockheader"]}"#);
        let getblockheader_text = field(&getblockheader_help, "result").as_str().unwrap();
        assert!(getblockheader_text.contains(
            "1. blockhash (string, required) The block hash as 64 hexadecimal digits\n2. verbose (boolean, optional, default=true) true for a JSON object, false for the hex-encoded data"
        ));
        assert!(!getblockheader_text.contains("alias="));
        assert!(getblockheader_text.contains("or -1 if not on the active chain"));
        assert!(getblockheader_text.contains("or 0 for an unconnected header"));

        let getpeerinfo_help =
            call(r#"{"jsonrpc":"2.0","id":10,"method":"help","params":["getpeerinfo"]}"#);
        let getpeerinfo_text = field(&getpeerinfo_help, "result").as_str().unwrap();
        assert!(getpeerinfo_text.contains(
            "\"network\": \"str\",            (string) Network (ipv4, ipv6, onion, or not_publicly_routable)"
        ));
        assert!(getpeerinfo_text.contains(
            "\"bip152_hb_to\": bool,        (boolean) Whether we selected peer as (compact blocks) high-bandwidth peer"
        ));
        assert!(getpeerinfo_text.contains(
            "\"bip152_hb_from\": bool,      (boolean) Whether peer selected us as (compact blocks) high-bandwidth peer"
        ));
        assert!(getpeerinfo_text.contains(
            "\"compact_block_v2\": \"str\",   (string) Negotiated BIP152 v2 compact block mode (unsupported, low-bandwidth, or high-bandwidth)"
        ));
        assert!(getpeerinfo_text.contains(
            "\"minfeefilter\": n,           (numeric, optional) The minimum fee rate for transactions this peer accepts in BTC/kvB, if relaytxes is true"
        ));
        assert!(getpeerinfo_text.contains(
            "\"tx_relay_protocol\": \"str\"   (string, optional) Negotiated transaction relay protocol (txid, wtxid, or wtxid-packages-v1), if relaytxes is true"
        ));

        let help_cmd_help = call(r#"{"jsonrpc":"2.0","id":10,"method":"help","params":["help"]}"#);
        let help_cmd_text = field(&help_cmd_help, "result").as_str().unwrap();
        assert!(help_cmd_text.contains(
            "1. command (string, optional, default=\"\") The command to get help on. Omit it or pass an empty string to list all commands."
        ));

        let help_null = call(r#"{"jsonrpc":"2.0","id":11,"method":"help","params":[null]}"#);
        assert_eq!(field(&help_null, "result").as_str(), Some(help_text));
        let help_empty = call(r#"{"jsonrpc":"2.0","id":12,"method":"help","params":[""]}"#);
        assert_eq!(field(&help_empty, "result").as_str(), Some(help_text));

        let help_unknown =
            call(r#"{"jsonrpc":"2.0","id":13,"method":"help","params":{"command":"nope"}}"#);
        assert_eq!(
            field(&help_unknown, "result").as_str(),
            Some("help: unknown command: nope\nRun 'help' to list all commands.")
        );

        let help_bad_type = call(r#"{"jsonrpc":"2.0","id":14,"method":"help","params":[123]}"#);
        assert_eq!(
            field(field(&help_bad_type, "error"), "code").as_i64(),
            Some(-3)
        );
        let help_extra = call(r#"{"jsonrpc":"2.0","id":15,"method":"help","params":["a","b"]}"#);
        assert_eq!(
            field(field(&help_extra, "error"), "code").as_i64(),
            Some(-1)
        );

        for method in [
            "getconnectioncount",
            "getnetworkinfo",
            "getpeerinfo",
            "uptime",
        ] {
            let err = call(&format!(
                r#"{{"jsonrpc":"2.0","id":16,"method":"{method}","params":[1]}}"#
            ));
            assert_eq!(field(field(&err, "error"), "code").as_i64(), Some(-1));
        }
    }

    #[test]
    fn helpers_classify_networks_and_sanitize_subver() {
        let addr: std::net::SocketAddr = "127.0.0.1:18444".parse().unwrap();
        let version = crate::protocol::Version {
            version: 70016,
            services: crate::protocol::ServiceFlags::NONE,
            timestamp: 10,
            addr_recv: crate::protocol::Address::new(crate::protocol::ServiceFlags::NONE, addr),
            addr_from: crate::protocol::Address::new(crate::protocol::ServiceFlags::NONE, addr),
            nonce: 1,
            user_agent: crate::protocol::UserAgent::try_from(b"/test/".to_vec()).unwrap(),
            start_height: 0,
            relay: false,
        };
        assert_eq!(
            super::PeerInfo::outbound(
                0,
                addr,
                &version,
                u64::MAX,
                None,
                super::ConnectionType::BlockRelayOnly,
                None,
            )
            .time_offset,
            i64::MIN
        );

        assert_eq!(
            super::sanitize_subver(b"azAZ09 .,;-_/:?@()\"\\\x00\x7f\x80!#$%&*+=[]{}|<>~`^"),
            "azAZ09 .,;-_/:?@()"
        );

        for (ip, expected) in [
            ("0.0.0.1", "not_publicly_routable"),
            ("1.1.1.1", "ipv4"),
            ("9.255.255.255", "ipv4"),
            ("10.0.0.1", "not_publicly_routable"),
            ("11.0.0.1", "ipv4"),
            ("100.63.255.255", "ipv4"),
            ("100.64.0.1", "not_publicly_routable"),
            ("100.127.255.254", "not_publicly_routable"),
            ("100.128.0.1", "ipv4"),
            ("127.0.0.1", "not_publicly_routable"),
            ("169.253.255.255", "ipv4"),
            ("169.254.0.1", "not_publicly_routable"),
            ("169.255.0.1", "ipv4"),
            ("172.15.255.255", "ipv4"),
            ("172.16.0.1", "not_publicly_routable"),
            ("172.31.255.254", "not_publicly_routable"),
            ("172.32.0.1", "ipv4"),
            ("192.0.1.1", "ipv4"),
            ("192.0.2.1", "not_publicly_routable"),
            ("192.0.3.1", "ipv4"),
            ("192.167.1.1", "ipv4"),
            ("192.168.0.1", "not_publicly_routable"),
            ("192.169.0.1", "ipv4"),
            ("198.17.255.255", "ipv4"),
            ("198.18.0.1", "not_publicly_routable"),
            ("198.19.255.254", "not_publicly_routable"),
            ("198.20.0.1", "ipv4"),
            ("198.51.99.1", "ipv4"),
            ("198.51.100.1", "not_publicly_routable"),
            ("198.51.101.1", "ipv4"),
            ("203.0.112.1", "ipv4"),
            ("203.0.113.1", "not_publicly_routable"),
            ("203.0.114.1", "ipv4"),
            ("255.255.255.254", "ipv4"),
            ("255.255.255.255", "not_publicly_routable"),
            ("::ffff:127.0.0.1", "not_publicly_routable"),
            ("::ffff:1.1.1.1", "ipv4"),
            ("::", "not_publicly_routable"),
            ("::1", "not_publicly_routable"),
            ("::2", "ipv6"),
            ("2001:db8::1", "not_publicly_routable"),
            ("2001:db9::1", "ipv6"),
            ("2001:0:0fff::1", "ipv6"),
            ("2001:10::1", "not_publicly_routable"),
            ("2001:20::1", "not_publicly_routable"),
            ("2001:2f::1", "not_publicly_routable"),
            ("2001:30::1", "ipv6"),
            ("fbff::1", "ipv6"),
            ("fc00::1", "not_publicly_routable"),
            ("fd00::1", "not_publicly_routable"),
            ("fe00::1", "ipv6"),
            ("fe80::1", "not_publicly_routable"),
            ("fe80:0:0:1::1", "ipv6"),
            ("2606:4700:4700::1111", "ipv6"),
        ] {
            let parsed: std::net::IpAddr = ip.parse().unwrap();
            assert_eq!(super::ip_network_name(parsed), expected, "{ip}");
        }
    }

    #[test]
    fn validate_methods_rejects_duplicate_names_and_split_categories() {
        super::validate_methods(super::RpcMethod::ALL);

        let invalid: &[&[super::RpcMethod]] = &[
            &[super::RpcMethod::Help, super::RpcMethod::Help],
            &[
                super::RpcMethod::GetBlock,
                super::RpcMethod::Help,
                super::RpcMethod::GetBlockCount,
            ],
            &[
                super::RpcMethod::GetBlock,
                super::RpcMethod::Help,
                super::RpcMethod::GetPeerInfo,
                super::RpcMethod::Stop,
            ],
        ];
        for &methods in invalid {
            let result = std::panic::catch_unwind(|| super::validate_methods(methods));
            assert!(result.is_err(), "{methods:?}");
        }
    }

    #[test]
    fn help_entries_require_unambiguous_argument_names_and_nonempty_fields() {
        const VALID_ARG: super::HelpArg = super::HelpArg {
            name: "alpha",
            aliases: &["a", "b"],
            arg_type: "string",
            requirement: super::Requirement::Optional { default: "1" },
            description: "desc",
        };
        const VALID_ENTRY: super::HelpEntry = super::HelpEntry {
            category: super::HelpCategory::Control,
            name: "sample",
            synopsis: "sample ( alpha )",
            description: "Sample command.",
            args: &[VALID_ARG],
            result: "\"ok\"",
        };
        super::validate_help_entry(VALID_ENTRY);
        assert_eq!(
            super::format_command_help(VALID_ENTRY),
            "sample ( alpha )\n\nSample command.\n\nArguments:\n1. alpha (string, optional, default=1, alias=a, b) desc\n\nResult:\n\"ok\""
        );

        const INVALID_ENTRIES: &[super::HelpEntry] = &[
            super::HelpEntry {
                name: "",
                ..VALID_ENTRY
            },
            super::HelpEntry {
                synopsis: "",
                ..VALID_ENTRY
            },
            super::HelpEntry {
                description: "",
                ..VALID_ENTRY
            },
            super::HelpEntry {
                result: "",
                ..VALID_ENTRY
            },
            super::HelpEntry {
                args: &[super::HelpArg {
                    name: "",
                    ..VALID_ARG
                }],
                ..VALID_ENTRY
            },
            super::HelpEntry {
                args: &[super::HelpArg {
                    arg_type: "",
                    ..VALID_ARG
                }],
                ..VALID_ENTRY
            },
            super::HelpEntry {
                args: &[super::HelpArg {
                    description: "",
                    ..VALID_ARG
                }],
                ..VALID_ENTRY
            },
            super::HelpEntry {
                args: &[super::HelpArg {
                    aliases: &["a", "a"],
                    ..VALID_ARG
                }],
                ..VALID_ENTRY
            },
            super::HelpEntry {
                args: &[super::HelpArg {
                    requirement: super::Requirement::Optional { default: "" },
                    ..VALID_ARG
                }],
                ..VALID_ENTRY
            },
            super::HelpEntry {
                args: &[super::HelpArg {
                    aliases: &[""],
                    ..VALID_ARG
                }],
                ..VALID_ENTRY
            },
            super::HelpEntry {
                args: &[super::HelpArg {
                    aliases: &["alpha"],
                    ..VALID_ARG
                }],
                ..VALID_ENTRY
            },
            super::HelpEntry {
                args: &[VALID_ARG, VALID_ARG],
                ..VALID_ENTRY
            },
            super::HelpEntry {
                args: &[
                    VALID_ARG,
                    super::HelpArg {
                        name: "beta",
                        aliases: &["a"],
                        ..VALID_ARG
                    },
                ],
                ..VALID_ENTRY
            },
            super::HelpEntry {
                args: &[
                    VALID_ARG,
                    super::HelpArg {
                        name: "a",
                        aliases: &[],
                        ..VALID_ARG
                    },
                ],
                ..VALID_ENTRY
            },
        ];
        for &entry in INVALID_ENTRIES {
            let result = std::panic::catch_unwind(|| super::validate_help_entry(entry));
            assert!(result.is_err(), "{entry:?}");
        }
    }

    #[test]
    fn getblockchaininfo_reports_disk_size_and_exits_ibd_for_recent_tip() {
        let regtest = crate::chainparams::Network::Regtest;
        let genesis = regtest.genesis();
        let dir = std::env::temp_dir().join(format!(
            "elo-rpc-blockchaininfo-disk-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let now = crate::net::clock();
        let block_time = u32::try_from(now).unwrap();
        let chain = crate::chain::Chain::open(
            regtest,
            &dir,
            now,
            crate::script_pool::ScriptPool::single_thread(),
        )
        .unwrap();
        let cookie = temp_cookie("blockchaininfo-disk");
        let chain = crate::chain_owner::test_support::TestChain::from_chain(chain);
        let server = start_server(&chain, cookie).unwrap();
        let auth = format!(
            "Basic {}",
            encode_base64(cookie_credentials(&server).as_bytes())
        );
        let call = |body: &str| ok_json(post(&server, Some(&auth), body));

        let before = call(r#"{"jsonrpc":"2.0","id":1,"method":"getblockchaininfo","params":[]}"#);
        let before_obj = field(&before, "result");
        assert_eq!(field(before_obj, "size_on_disk").as_i64(), Some(0));
        assert_eq!(
            field(before_obj, "initialblockdownload").as_bool(),
            Some(true)
        );

        let mut script_sig = crate::block::encode_bip34_height(std::num::NonZeroUsize::MIN)
            .as_slice()
            .to_vec();
        script_sig.push(0x00);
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
                value: 5_000_000_000,
                script_pubkey: vec![0x51],
            }],
            0,
        )
        .unwrap();
        let header = crate::pow::mined_for_regtest(crate::block::BlockHeader {
            version: crate::fixtures::HEADER_VERSION,
            prev: genesis.hash(),
            merkle_root: coinbase.txid().to_byte_array(),
            time: block_time,
            ..genesis
        });
        let block = crate::block::Block {
            header,
            transactions: Some(crate::block::Transactions {
                first: coinbase,
                rest: Vec::new(),
            }),
        };
        chain.extend_at(&[header], now);
        chain.connect_range(1, std::slice::from_ref(&block));

        let after = call(r#"{"jsonrpc":"2.0","id":2,"method":"getblockchaininfo","params":[]}"#);
        let after_obj = field(&after, "result");
        let progress: f64 = field(after_obj, "verificationprogress")
            .to_json()
            .parse()
            .unwrap();
        assert_eq!(progress, 1.0);
        assert_eq!(
            field(after_obj, "initialblockdownload").as_bool(),
            Some(false)
        );
        assert!(field(after_obj, "size_on_disk").as_i64().unwrap() > 0);
        drop(server);
        drop(chain);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn cookie_file_create_creates_missing_parent_directories_and_rejects_file_ancestor() {
        use std::os::unix::fs::PermissionsExt;

        let base = temp_cookie("nested");
        std::fs::create_dir(&base).unwrap();
        let mode =
            |path: &std::path::Path| std::fs::metadata(path).unwrap().permissions().mode() & 0o777;
        let original_mode = mode(&base);
        let parent = base.join("a").join("b");
        let nested_cookie = parent.join(".cookie");

        let cookie = super::CookieFile::create(nested_cookie.clone()).unwrap();
        assert_eq!(mode(&base), original_mode);
        assert_eq!(mode(&base.join("a")), 0o700);
        assert_eq!(mode(&parent), 0o700);
        assert!(nested_cookie.is_file());
        assert_eq!(mode(&nested_cookie), 0o600);
        let content = std::fs::read_to_string(&nested_cookie).unwrap();
        assert_eq!(content, cookie.credentials);
        drop(cookie);
        assert!(!nested_cookie.exists());

        let blocker = base.join("blocker");
        std::fs::write(&blocker, b"not-a-directory").unwrap();
        let blocked_cookie = blocker.join("sub").join(".cookie");
        assert!(super::CookieFile::create(blocked_cookie).is_err());

        std::fs::remove_dir_all(&base).unwrap();
    }

    #[test]
    fn batch_response_size_limit_enforces_exact_boundary_aborts_early_and_rolls_back_stop() {
        let path = temp_cookie("batch-limit");
        let chain =
            crate::chain_owner::test_support::TestChain::new(crate::chainparams::Network::Regtest);
        let mut server = start_server(&chain, path).unwrap();
        server.peers = Box::new(|| {
            panic!("batch dispatched getconnectioncount after exceeding the byte limit")
        });

        let parse_items = |json: &str| {
            let mut value = crate::json::parse(json.as_bytes()).unwrap();
            match &mut value {
                crate::json::Value::Array(items) => std::mem::take(items),
                _ => panic!("expected array"),
            }
        };

        let runtime = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        runtime.block_on(async {
            let two_items = r#"[{"jsonrpc":"2.0","id":1,"method":"getblockcount"},{"jsonrpc":"2.0","id":2,"method":"getblockcount"}]"#;
            let baseline = server
                .handle_batch_with_limit(parse_items(two_items), 1024)
                .await;
            let crate::http::Response::Ok {
                body: baseline_body,
                ..
            } = baseline
            else {
                panic!("expected ok response");
            };
            let exact_len = baseline_body.len();

            let at_exact = server
                .handle_batch_with_limit(parse_items(two_items), exact_len)
                .await;
            assert_eq!(
                at_exact,
                crate::http::Response::Ok {
                    content_type: super::CONTENT_TYPE_JSON,
                    body: baseline_body,
                }
            );

            let over_by_one = server
                .handle_batch_with_limit(parse_items(two_items), exact_len - 1)
                .await;
            match over_by_one {
                crate::http::Response::JsonError { status, body } => {
                    assert_eq!(status, crate::http::ErrorStatus::BadRequest);
                    assert!(body.ends_with('\n'));
                    let parsed = crate::json::parse(body.as_bytes()).unwrap();
                    assert_eq!(
                        field(field(&parsed, "error"), "code").as_i64(),
                        Some(super::RPC_INVALID_REQUEST)
                    );
                    assert_eq!(
                        field(field(&parsed, "error"), "message").as_str(),
                        Some(
                            format!(
                                "Batch response too large (maximum {} bytes)",
                                exact_len - 1
                            )
                            .as_str()
                        )
                    );
                    assert!(field(&parsed, "id").is_null());
                }
                other => panic!("expected JsonError, got {other:?}"),
            }

            let mut with_trailing_notification = parse_items(two_items);
            with_trailing_notification.push(
                crate::json::parse(br#"{"jsonrpc":"2.0","method":"getconnectioncount"}"#).unwrap(),
            );
            let aborted = server
                .handle_batch_with_limit(with_trailing_notification, exact_len - 1)
                .await;
            assert!(matches!(
                aborted,
                crate::http::Response::JsonError {
                    status: crate::http::ErrorStatus::BadRequest,
                    ..
                }
            ));
            assert!(!server.is_stopping());

            let stop_then_overflow = r#"[{"jsonrpc":"2.0","id":1,"method":"stop"},{"jsonrpc":"2.0","id":2,"method":"getblockcount"}]"#;
            let rolled_back = server
                .handle_batch_with_limit(parse_items(stop_then_overflow), exact_len)
                .await;
            assert!(matches!(
                rolled_back,
                crate::http::Response::JsonError {
                    status: crate::http::ErrorStatus::BadRequest,
                    ..
                }
            ));
            assert!(!server.is_stopping());

            let stop_notif_then_overflow = r#"[{"jsonrpc":"2.0","method":"stop"},{"jsonrpc":"2.0","id":2,"method":"getblockcount"}]"#;
            let rolled_back_notif = server
                .handle_batch_with_limit(parse_items(stop_notif_then_overflow), 10)
                .await;
            assert!(matches!(
                rolled_back_notif,
                crate::http::Response::JsonError {
                    status: crate::http::ErrorStatus::BadRequest,
                    ..
                }
            ));
            assert!(!server.is_stopping());

            let notification = r#"[{"jsonrpc":"2.0","method":"stop"}]"#;
            assert_eq!(
                server
                    .handle_batch_with_limit(parse_items(notification), 0)
                    .await,
                crate::http::Response::NoContent
            );
            assert!(server.is_stopping());
            server.stop.send_replace(false);
            assert!(matches!(
                server
                    .handle_batch_with_limit(parse_items(stop_then_overflow), 1024)
                    .await,
                crate::http::Response::Ok { .. }
            ));
            assert!(server.is_stopping());

            let preserves_existing_stop = server
                .handle_batch_with_limit(parse_items(two_items), exact_len - 1)
                .await;
            assert!(matches!(
                preserves_existing_stop,
                crate::http::Response::JsonError {
                    status: crate::http::ErrorStatus::BadRequest,
                    ..
                }
            ));
            assert!(server.is_stopping());
        });
    }

    #[test]
    fn getblock_batch_response_exceeding_max_bytes_returns_bounded_error() {
        let path = temp_cookie("getblock-batch-cap");
        let regtest = crate::chainparams::Network::Regtest;
        let genesis = regtest.genesis();
        let storage = crate::storage::test_support::SharedSimStorage::new(
            crate::storage::test_support::SimDisk::new(),
        );
        let mut chain = crate::chain::Chain::open_with_storage(
            regtest,
            Box::new(storage),
            crate::fixtures::CLOCK,
        )
        .unwrap();

        let mut script_sig = crate::block::encode_bip34_height(std::num::NonZeroUsize::MIN)
            .as_slice()
            .to_vec();
        script_sig.push(0x01);
        let mut padding_script = vec![0x6a];
        padding_script.resize(300_000, 0xaa);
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
            vec![
                crate::transaction::TxOut {
                    value: 5_000_000_000,
                    script_pubkey: vec![0x51],
                },
                crate::transaction::TxOut {
                    value: 0,
                    script_pubkey: padding_script,
                },
            ],
            0,
        )
        .unwrap();
        let header = crate::pow::mined_for_regtest(crate::block::BlockHeader {
            version: crate::fixtures::HEADER_VERSION,
            prev: genesis.hash(),
            merkle_root: coinbase.txid().to_byte_array(),
            time: genesis.time + 10,
            ..genesis
        });
        chain
            .extend(
                crate::fixtures::headers_batch(&[header]),
                crate::fixtures::CLOCK,
            )
            .unwrap();
        let (block, checked, raw) = build_checked_raw_block(
            &chain,
            1,
            genesis.hash(),
            genesis.time + 10,
            coinbase,
            Vec::new(),
        );
        chain.connect_blocks(&checked, &[]).unwrap();

        let chain = crate::chain_owner::test_support::TestChain::from_chain(chain);
        let server = start_server(&chain, path).unwrap();
        let auth = format!(
            "Basic {}",
            encode_base64(cookie_credentials(&server).as_bytes())
        );
        let block_hash = crate::chain::hash_display(block.header.hash()).to_string();
        let expected_hex = super::hex_lower(&raw);

        let single = ok_json(post(
            &server,
            Some(&auth),
            &format!(
                r#"{{"jsonrpc":"2.0","id":1,"method":"getblock","params":["{block_hash}",0]}}"#
            ),
        ));
        assert_eq!(
            field(&single, "result").as_str(),
            Some(expected_hex.as_str())
        );

        let small_batch = ok_json(post(
            &server,
            Some(&auth),
            &format!(
                r#"[{{"jsonrpc":"2.0","id":1,"method":"getblock","params":["{block_hash}",0]}},{{"jsonrpc":"2.0","id":2,"method":"getblock","params":["{block_hash}",0]}}]"#
            ),
        ));
        let crate::json::Value::Array(ref small_items) = small_batch else {
            panic!("expected array");
        };
        assert_eq!(small_items.len(), 2);
        assert_eq!(
            field(&small_items[0], "result").as_str(),
            Some(expected_hex.as_str())
        );
        assert_eq!(
            field(&small_items[1], "result").as_str(),
            Some(expected_hex.as_str())
        );

        for verbosity in [0, 2, 3] {
            let requests: Vec<_> = (1..=32)
                .map(|id| format!(
                    r#"{{"jsonrpc":"2.0","id":{id},"method":"getblock","params":["{block_hash}",{verbosity}]}}"#
                ))
                .collect();
            let large_batch_body = format!("[{}]", requests.join(","));
            let oversized = post(&server, Some(&auth), &large_batch_body);
            match oversized {
                crate::http::Response::JsonError { status, body } => {
                    assert_eq!(status, crate::http::ErrorStatus::BadRequest);
                    assert!(
                        body.len() < 256,
                        "unexpected error body size: {}",
                        body.len()
                    );
                    let parsed = crate::json::parse(body.as_bytes()).unwrap();
                    assert_eq!(
                        field(field(&parsed, "error"), "code").as_i64(),
                        Some(super::RPC_INVALID_REQUEST)
                    );
                    assert_eq!(
                        field(field(&parsed, "error"), "message").as_str(),
                        Some(
                            format!(
                                "Batch response too large (maximum {} bytes)",
                                super::BATCH_RESPONSE_BYTES_MAX
                            )
                            .as_str()
                        )
                    );
                }
                other => panic!("expected JsonError, got {other:?}"),
            }
        }
    }

    #[test]
    fn peer_info_exposes_stall_traffic_and_connection_type_and_warnings_reflect_peer_health() {
        let chain =
            crate::chain_owner::test_support::TestChain::new(crate::chainparams::Network::Regtest);
        let peers_cell = std::rc::Rc::new(std::cell::RefCell::new(Vec::<super::PeerInfo>::new()));
        let peers_reader = std::rc::Rc::clone(&peers_cell);
        let stale_tip_cell = std::rc::Rc::new(std::cell::Cell::new(false));
        let stale_tip_reader = std::rc::Rc::clone(&stale_tip_cell);
        let cookie = temp_cookie("peer-diagnostics");
        let server = super::Server::start_with_handle(
            chain.handle.clone(),
            cookie,
            std::time::Instant::now(),
            move || peers_reader.borrow().clone(),
            move || stale_tip_reader.get(),
        )
        .unwrap();
        let auth = format!(
            "Basic {}",
            encode_base64(cookie_credentials(&server).as_bytes())
        );
        let call = |body: &str| ok_json(post(&server, Some(&auth), body));

        let addr: std::net::SocketAddr = "127.0.0.1:18444".parse().unwrap();
        let mut version = <crate::protocol::Version as crate::serialize::Decode>::decode(
            &mut crate::fixtures::version_payload().as_slice(),
        )
        .unwrap();
        version.start_height = 42;

        let mut peer = super::PeerInfo::outbound(
            1,
            addr,
            &version,
            1_700_000_000,
            None,
            super::ConnectionType::BlockRelayOnly,
            None,
        );
        peer.update_stats(crate::net::PeerStats {
            last_send: 1_700_000_010,
            last_recv: 1_700_000_012,
            bytes_sent: 1_234,
            bytes_recv: 5_678,
            ping_time: Some(std::time::Duration::from_millis(25)),
            in_flight: vec![10, 11],
            stall: None,
        });
        peers_cell.borrow_mut().push(peer);

        let peers_resp = call(r#"{"jsonrpc":"2.0","id":1,"method":"getpeerinfo","params":[]}"#);
        let crate::json::Value::Array(peer_list) = field(&peers_resp, "result") else {
            panic!("expected peer array");
        };
        let peer_obj = &peer_list[0];
        assert_eq!(
            field(peer_obj, "connection_type").as_str(),
            Some("block-relay-only")
        );
        assert_eq!(field(peer_obj, "startingheight").as_i64(), Some(42));
        assert_eq!(field(peer_obj, "lastsend").as_i64(), Some(1_700_000_010));
        assert_eq!(field(peer_obj, "lastrecv").as_i64(), Some(1_700_000_012));
        assert_eq!(field(peer_obj, "bytessent").as_i64(), Some(1_234));
        assert_eq!(field(peer_obj, "bytesrecv").as_i64(), Some(5_678));
        let pingtime: f64 = field(peer_obj, "pingtime").to_json().parse().unwrap();
        assert!((pingtime - 0.025).abs() < 1e-6, "{pingtime}");
        assert_eq!(
            field(peer_obj, "inflight"),
            &crate::json::Value::Array(vec![
                crate::json::Value::integer(10),
                crate::json::Value::integer(11),
            ])
        );

        let bc_healthy =
            call(r#"{"jsonrpc":"2.0","id":2,"method":"getblockchaininfo","params":[]}"#);
        assert_eq!(
            field(field(&bc_healthy, "result"), "warnings"),
            &crate::json::Value::Array(Vec::new())
        );
        let net_healthy = call(r#"{"jsonrpc":"2.0","id":3,"method":"getnetworkinfo","params":[]}"#);
        assert_eq!(
            field(field(&net_healthy, "result"), "warnings"),
            &crate::json::Value::Array(Vec::new())
        );

        let session_id: [u8; crate::bip324::SESSION_ID_LEN] =
            std::array::from_fn(|index| u8::try_from(index).unwrap());
        let recorded_at = std::time::Instant::now();
        let mut full_relay = super::PeerInfo::outbound(
            2,
            addr,
            &version,
            1_700_000_020,
            Some(session_id),
            super::ConnectionType::OutboundFullRelay,
            std::num::NonZeroU32::new(64512),
        );
        full_relay.update_stats_at(
            crate::net::PeerStats {
                last_send: 1_700_000_030,
                last_recv: 1_700_000_031,
                bytes_sent: 100,
                bytes_recv: 200,
                ping_time: None,
                in_flight: vec![12],
                stall: Some(crate::net::StallWarning::new(
                    crate::net_processing::StallKind::Block,
                    std::time::Duration::from_secs(75),
                )),
            },
            recorded_at,
        );
        assert_eq!(
            server.warnings_at(
                std::slice::from_ref(&full_relay),
                recorded_at + std::time::Duration::from_secs(45),
            ),
            vec![crate::json::Value::String(String::from(
                "Peer 127.0.0.1:18444 stalled on block for 120s"
            ))]
        );
        *peers_cell.borrow_mut() = vec![full_relay];

        let peers_resp = call(r#"{"jsonrpc":"2.0","id":4,"method":"getpeerinfo","params":[]}"#);
        let crate::json::Value::Array(peer_list) = field(&peers_resp, "result") else {
            panic!("expected peer array");
        };
        let peer_obj = &peer_list[0];
        assert_eq!(
            field(peer_obj, "connection_type").as_str(),
            Some("outbound-full-relay")
        );
        assert_eq!(field(peer_obj, "mapped_as").as_i64(), Some(64512));
        assert!(!has_field(peer_obj, "pingtime"));

        let expected_warnings = crate::json::Value::Array(vec![crate::json::Value::String(
            String::from("Peer 127.0.0.1:18444 stalled on block for 75s"),
        )]);
        let bc_stalled =
            call(r#"{"jsonrpc":"2.0","id":5,"method":"getblockchaininfo","params":[]}"#);
        assert_eq!(
            field(field(&bc_stalled, "result"), "warnings"),
            &expected_warnings
        );
        let net_stalled = call(r#"{"jsonrpc":"2.0","id":6,"method":"getnetworkinfo","params":[]}"#);
        assert_eq!(
            field(field(&net_stalled, "result"), "warnings"),
            &expected_warnings
        );

        stale_tip_cell.set(true);
        let expected_stalled_and_stale = crate::json::Value::Array(vec![
            crate::json::Value::String(String::from(
                "Peer 127.0.0.1:18444 stalled on block for 75s",
            )),
            crate::json::Value::String(String::from("Chain tip is stale")),
        ]);
        let bc_both = call(r#"{"jsonrpc":"2.0","id":7,"method":"getblockchaininfo","params":[]}"#);
        assert_eq!(
            field(field(&bc_both, "result"), "warnings"),
            &expected_stalled_and_stale
        );
        let net_both = call(r#"{"jsonrpc":"2.0","id":8,"method":"getnetworkinfo","params":[]}"#);
        assert_eq!(
            field(field(&net_both, "result"), "warnings"),
            &expected_stalled_and_stale
        );

        let manual_peer = super::PeerInfo::outbound(
            3,
            addr,
            &version,
            1_700_000_040,
            None,
            super::ConnectionType::Manual,
            None,
        );
        *peers_cell.borrow_mut() = vec![manual_peer];
        let manual_resp = call(r#"{"jsonrpc":"2.0","id":9,"method":"getpeerinfo","params":[]}"#);
        let crate::json::Value::Array(manual_list) = field(&manual_resp, "result") else {
            panic!("expected peer array");
        };
        assert_eq!(
            field(&manual_list[0], "connection_type").as_str(),
            Some("manual")
        );
        assert!(!has_field(&manual_list[0], "mapped_as"));

        let expected_stale_only = crate::json::Value::Array(vec![crate::json::Value::String(
            String::from("Chain tip is stale"),
        )]);
        let bc_stale =
            call(r#"{"jsonrpc":"2.0","id":10,"method":"getblockchaininfo","params":[]}"#);
        assert_eq!(
            field(field(&bc_stale, "result"), "warnings"),
            &expected_stale_only
        );
        let net_stale = call(r#"{"jsonrpc":"2.0","id":11,"method":"getnetworkinfo","params":[]}"#);
        assert_eq!(
            field(field(&net_stale, "result"), "warnings"),
            &expected_stale_only
        );

        peers_cell.borrow_mut().clear();
        let expected_no_peers_and_stale = crate::json::Value::Array(vec![
            crate::json::Value::String(String::from("No peers connected")),
            crate::json::Value::String(String::from("Chain tip is stale")),
        ]);
        let bc_empty_stale =
            call(r#"{"jsonrpc":"2.0","id":12,"method":"getblockchaininfo","params":[]}"#);
        assert_eq!(
            field(field(&bc_empty_stale, "result"), "warnings"),
            &expected_no_peers_and_stale
        );
        let net_empty_stale =
            call(r#"{"jsonrpc":"2.0","id":13,"method":"getnetworkinfo","params":[]}"#);
        assert_eq!(
            field(field(&net_empty_stale, "result"), "warnings"),
            &expected_no_peers_and_stale
        );

        stale_tip_cell.set(false);
        let expected_no_peers = crate::json::Value::Array(vec![crate::json::Value::String(
            String::from("No peers connected"),
        )]);
        let bc_cleared =
            call(r#"{"jsonrpc":"2.0","id":14,"method":"getblockchaininfo","params":[]}"#);
        assert_eq!(
            field(field(&bc_cleared, "result"), "warnings"),
            &expected_no_peers
        );
        let net_cleared =
            call(r#"{"jsonrpc":"2.0","id":15,"method":"getnetworkinfo","params":[]}"#);
        assert_eq!(
            field(field(&net_cleared, "result"), "warnings"),
            &expected_no_peers
        );
    }

    const READ_GATE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);

    #[derive(Clone, Debug)]
    struct GatedReadStorage {
        inner: crate::storage::test_support::SharedSimStorage,
        entered: std::sync::Arc<tokio::sync::Notify>,
        gate: std::sync::Arc<(std::sync::Mutex<bool>, std::sync::Condvar)>,
    }

    impl GatedReadStorage {
        fn new() -> Self {
            Self {
                inner: crate::storage::test_support::SharedSimStorage::new(
                    crate::storage::test_support::SimDisk::new(),
                ),
                entered: std::sync::Arc::new(tokio::sync::Notify::new()),
                gate: std::sync::Arc::new((
                    std::sync::Mutex::new(false),
                    std::sync::Condvar::new(),
                )),
            }
        }

        fn release(&self) {
            let (lock, condvar) = &*self.gate;
            *lock.lock().unwrap() = true;
            condvar.notify_all();
        }
    }

    impl crate::storage::Storage for GatedReadStorage {
        fn read_sectors(
            &self,
            file: crate::storage::FileId,
            start_sector: u64,
            out: &mut [crate::storage::Sector],
        ) -> Result<(), crate::storage::StorageError> {
            if matches!(file, crate::storage::FileId::BlockSegment(_)) {
                let (lock, condvar) = &*self.gate;
                self.entered.notify_one();
                let (released, _) = condvar
                    .wait_timeout_while(lock.lock().unwrap(), READ_GATE_TIMEOUT, |released| {
                        !*released
                    })
                    .unwrap();
                assert!(*released, "block read was never released");
            }
            self.inner.read_sectors(file, start_sector, out)
        }

        fn write_sectors(
            &mut self,
            file: crate::storage::FileId,
            start_sector: u64,
            data: &[crate::storage::Sector],
        ) -> Result<(), crate::storage::StorageError> {
            self.inner.write_sectors(file, start_sector, data)
        }

        fn sync(
            &mut self,
            file: crate::storage::FileId,
        ) -> Result<(), crate::storage::StorageError> {
            self.inner.sync(file)
        }

        fn truncate_sectors(
            &mut self,
            file: crate::storage::FileId,
            sector_count: u64,
        ) -> Result<(), crate::storage::StorageError> {
            self.inner.truncate_sectors(file, sector_count)
        }

        fn file_bytes(
            &self,
            file: crate::storage::FileId,
        ) -> Result<u64, crate::storage::StorageError> {
            self.inner.file_bytes(file)
        }

        fn remove_segments_above(
            &mut self,
            kind: crate::storage::SegmentKind,
            max_segment: u32,
        ) -> Result<(), crate::storage::StorageError> {
            self.inner.remove_segments_above(kind, max_segment)
        }

        fn remove_segments_below(
            &mut self,
            kind: crate::storage::SegmentKind,
            min_segment: u32,
        ) -> Result<(), crate::storage::StorageError> {
            self.inner.remove_segments_below(kind, min_segment)
        }

        fn block_sector_reader(&self) -> crate::storage::BlockSectorReader {
            std::sync::Arc::new(self.clone())
        }

        fn index_sector_reader(&self) -> crate::storage::IndexSectorReader {
            std::sync::Arc::new(self.clone())
        }
    }

    fn connect_regtest_block_1(
        chain: &mut crate::chain::Chain,
        regtest: crate::chainparams::Network,
    ) -> (crate::block::Block, Vec<u8>) {
        let genesis = regtest.genesis();
        let mut script_sig_1 = crate::block::encode_bip34_height(std::num::NonZeroUsize::MIN)
            .as_slice()
            .to_vec();
        script_sig_1.extend_from_slice(&[0x01, 0x02]);
        let coinbase_1 = crate::transaction::Transaction::new(
            1,
            vec![crate::transaction::TxIn {
                previous_output: crate::transaction::OutPoint {
                    txid: bitcoin_hashes::sha256d::Hash::from_byte_array([0; 32]),
                    vout: u32::MAX,
                },
                script_sig: script_sig_1,
                sequence: u32::MAX,
                witness: crate::transaction::Witness::default(),
            }],
            vec![crate::transaction::TxOut {
                value: 5_000_000_000,
                script_pubkey: vec![0x51],
            }],
            0,
        )
        .unwrap();
        let header_1 = crate::pow::mined_for_regtest(crate::block::BlockHeader {
            version: crate::fixtures::HEADER_VERSION,
            prev: genesis.hash(),
            merkle_root: coinbase_1.txid().to_byte_array(),
            time: genesis.time + 10,
            ..genesis
        });
        chain
            .extend(
                crate::fixtures::headers_batch(&[header_1]),
                crate::fixtures::CLOCK,
            )
            .unwrap();
        let (block_1, checked_1, raw_1) = build_checked_raw_block(
            chain,
            1,
            genesis.hash(),
            genesis.time + 10,
            coinbase_1,
            Vec::new(),
        );
        chain.connect_blocks(&checked_1, &[]).unwrap();
        (block_1, raw_1)
    }

    #[test]
    fn dropping_getblock_exchange_keeps_worker_permit_and_stop_flushes_reply() {
        let regtest = crate::chainparams::Network::Regtest;
        let gated = GatedReadStorage::new();
        let mut chain = crate::chain::Chain::open_with_storage(
            regtest,
            Box::new(gated.clone()),
            crate::fixtures::CLOCK,
        )
        .unwrap();
        let (block_1, _) = connect_regtest_block_1(&mut chain, regtest);

        let path = temp_cookie("drop-permit");
        let chain = crate::chain_owner::test_support::TestChain::from_chain(chain);
        let server = start_server(&chain, path).unwrap();
        let auth = format!(
            "Basic {}",
            encode_base64(cookie_credentials(&server).as_bytes())
        );
        let hash_1 = crate::chain::hash_display(block_1.header.hash()).to_string();

        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_io()
            .enable_time()
            .build()
            .unwrap();

        runtime.block_on(async {
            let listener = super::Server::listen("127.0.0.1:0".parse().unwrap()).unwrap();
            let address = listener.local_addr().unwrap();
            let mut serve = Box::pin(server.serve(listener, |_| Ok::<(), ()>(()), |_| Ok(())));

            let body = format!(
                r#"{{"jsonrpc":"2.0","id":1,"method":"getblock","params":["{hash_1}",0]}}"#
            );
            let request = format!(
                "POST / HTTP/1.1\r\nHost: localhost\r\nAuthorization: {auth}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let mut client = tokio::net::TcpStream::connect(address).await.unwrap();
            use tokio::io::AsyncWriteExt;
            client.write_all(request.as_bytes()).await.unwrap();

            let reserved = server
                .block_reads
                .try_acquire_many(u32::try_from(super::BLOCK_READ_CONCURRENCY_MAX - 1).unwrap())
                .unwrap();
            assert_eq!(server.block_reads.available_permits(), 1);
            let mut entered = std::pin::pin!(gated.entered.notified());
            let wait_for_read = std::future::poll_fn(|context| {
                assert!(serve.as_mut().poll(context).is_pending());
                entered.as_mut().poll(context)
            });
            tokio::time::timeout(READ_GATE_TIMEOUT, wait_for_read).await.unwrap();

            assert_eq!(server.block_reads.available_permits(), 0);
            drop(serve);
            drop(client);
            assert_eq!(server.block_reads.available_permits(), 0);

            let txid = block_1.transactions.as_ref().unwrap().first.txid();
            let tx_body = format!(
                r#"{{"jsonrpc":"2.0","id":3,"method":"getrawtransaction","params":["{}",0,"{hash_1}"]}}"#,
                crate::chain::hash_display(txid)
            );
            let mut transaction = Box::pin(answered(&server, crate::http::Request {
                method: "POST",
                target: "/",
                authorization: Some(&auth),
                body: tx_body.as_bytes(),
            }));
            let mut context = std::task::Context::from_waker(std::task::Waker::noop());
            assert!(transaction.as_mut().poll(&mut context).is_pending());
            gated.release();
            let response = tokio::time::timeout(READ_GATE_TIMEOUT, transaction).await.unwrap();
            assert!(field(&ok_json(response), "result").as_str().is_some());
            assert_eq!(server.block_reads.available_permits(), 1);
            drop(reserved);
            assert_eq!(server.block_reads.available_permits(), super::BLOCK_READ_CONCURRENCY_MAX);

            let listener_2 = super::Server::listen("127.0.0.1:0".parse().unwrap()).unwrap();
            let address_2 = listener_2.local_addr().unwrap();
            let serve_2 = server.serve(listener_2, |_| Ok::<(), ()>(()), |_| Ok(()));
            let stop_client = async {
                use tokio::io::AsyncReadExt;
                let stop_body = r#"{"jsonrpc":"2.0","id":2,"method":"stop","params":[]}"#;
                let stop_req = format!(
                    "POST / HTTP/1.1\r\nHost: localhost\r\nAuthorization: {auth}\r\nContent-Length: {}\r\nConnection: keep-alive\r\n\r\n{stop_body}",
                    stop_body.len()
                );
                let mut stream = tokio::net::TcpStream::connect(address_2).await.unwrap();
                stream.write_all(stop_req.as_bytes()).await.unwrap();
                let mut reply = String::new();
                stream.read_to_string(&mut reply).await.unwrap();
                reply
            };
            let mut serve_2 = std::pin::pin!(serve_2);
            let mut stop_client = std::pin::pin!(stop_client);
            let mut served = None;
            let mut reply = None;
            std::future::poll_fn(|context| {
                if served.is_none()
                    && let std::task::Poll::Ready(done) = serve_2.as_mut().poll(context)
                {
                    served = Some(done);
                }
                if reply.is_none()
                    && let std::task::Poll::Ready(done) = stop_client.as_mut().poll(context)
                {
                    reply = Some(done);
                }
                if served.is_some() && reply.is_some() {
                    std::task::Poll::Ready(())
                } else {
                    std::task::Poll::Pending
                }
            })
            .await;
            assert_eq!(served, Some(Ok(())));
            let reply = reply.unwrap();
            assert!(reply.starts_with("HTTP/1.1 200 OK\r\n"), "{reply}");
            assert!(reply.contains("elo stopping"), "{reply}");
        });
    }

    #[test]
    fn concurrent_getblock_batch_keeps_metrics_scrape_responsive_and_bounds_reactor_stall() {
        let regtest = crate::chainparams::Network::Regtest;
        let gated = GatedReadStorage::new();
        let mut chain = crate::chain::Chain::open_with_storage(
            regtest,
            Box::new(gated.clone()),
            crate::fixtures::CLOCK,
        )
        .unwrap();
        let (block_1, raw_1) = connect_regtest_block_1(&mut chain, regtest);

        let path = temp_cookie("concurrent-metrics");
        let chain = crate::chain_owner::test_support::TestChain::from_chain(chain);
        let server = start_server(&chain, path).unwrap();
        let metrics = crate::metrics::Metrics::from_handle(&chain.handle);
        let auth = format!(
            "Basic {}",
            encode_base64(cookie_credentials(&server).as_bytes())
        );
        const CONCURRENT_BATCH_ITEMS: usize = 64;
        const _: () = assert!(CONCURRENT_BATCH_ITEMS <= super::BATCH_REQUESTS_MAX);

        let hash_1 = crate::chain::hash_display(block_1.header.hash()).to_string();
        let batch_items: Vec<String> = (0..CONCURRENT_BATCH_ITEMS)
            .map(|id| {
                format!(
                    r#"{{"jsonrpc":"2.0","id":{id},"method":"getblock","params":["{hash_1}",1]}}"#
                )
            })
            .collect();
        let batch_body = format!("[{}]", batch_items.join(","));

        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_io()
            .enable_time()
            .build()
            .unwrap();

        runtime.block_on(async {
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            let rpc_listener = super::Server::listen("127.0.0.1:0".parse().unwrap()).unwrap();
            let rpc_addr = rpc_listener.local_addr().unwrap();
            let metrics_listener =
                crate::metrics::Metrics::listen("127.0.0.1:0".parse().unwrap()).unwrap();
            let metrics_addr = metrics_listener.local_addr().unwrap();

            let rpc_serve = server.serve(rpc_listener, |_| Ok::<(), ()>(()), |_| Ok(()));
            let metrics_serve = metrics.serve(metrics_listener);

            let workload = async {
                let batch_req = format!(
                    "POST / HTTP/1.1\r\nHost: localhost\r\nAuthorization: {auth}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{batch_body}",
                    batch_body.len()
                );
                let mut rpc_stream = tokio::net::TcpStream::connect(rpc_addr).await.unwrap();
                rpc_stream.write_all(batch_req.as_bytes()).await.unwrap();

                gated.entered.notified().await;
                let mut stream = tokio::net::TcpStream::connect(metrics_addr).await.unwrap();
                stream
                    .write_all(b"GET /metrics HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
                    .await
                    .unwrap();
                let mut response = String::new();
                stream.read_to_string(&mut response).await.unwrap();
                assert!(response.starts_with("HTTP/1.1 200 OK\r\n"), "{response}");
                assert_eq!(server.block_reads.available_permits(), 0);
                gated.release();

                let mut batch_reply = String::new();
                rpc_stream.read_to_string(&mut batch_reply).await.unwrap();
                batch_reply
            };

            let mut rpc_serve = std::pin::pin!(rpc_serve);
            let mut metrics_serve = std::pin::pin!(metrics_serve);
            let mut workload = std::pin::pin!(workload);
            let run_batch = std::future::poll_fn(|context| {
                assert!(rpc_serve.as_mut().poll(context).is_pending());
                assert!(metrics_serve.as_mut().poll(context).is_pending());
                workload.as_mut().poll(context)
            });
            let batch_reply = tokio::time::timeout(READ_GATE_TIMEOUT, run_batch).await.unwrap();
            let (_, json_body) = batch_reply.split_once("\r\n\r\n").unwrap();
            let parsed = crate::json::parse(json_body.as_bytes()).unwrap();
            let crate::json::Value::Array(ref items) = parsed else {
                panic!("expected batch array");
            };
            assert_eq!(items.len(), CONCURRENT_BATCH_ITEMS);
            for item in items {
                assert_eq!(
                    field(field(item, "result"), "size").as_i64(),
                    Some(i64::try_from(raw_1.len()).unwrap())
                );
            }
        });

        let dir = std::env::temp_dir().join(format!(
            "elo-rpc-posix-bench-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let posix = crate::storage::PosixStorage::open(&dir).unwrap();
        let mut posix_chain = crate::chain::Chain::open_with_storage(
            regtest,
            Box::new(posix),
            crate::fixtures::CLOCK,
        )
        .unwrap();
        let _ = connect_regtest_block_1(&mut posix_chain, regtest);
        let posix_chain = crate::chain_owner::test_support::TestChain::from_chain(posix_chain);
        let posix_server = start_server(&posix_chain, temp_cookie("posix-bench")).unwrap();
        let posix_auth = format!(
            "Basic {}",
            encode_base64(cookie_credentials(&posix_server).as_bytes())
        );

        runtime.block_on(async {
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            let listener = super::Server::listen("127.0.0.1:0".parse().unwrap()).unwrap();
            let addr = listener.local_addr().unwrap();
            let serve = posix_server.serve(listener, |_| Ok::<(), ()>(()), |_| Ok(()));

            let mut last_tick = std::time::Instant::now();
            let mut max_tick_gap = std::time::Duration::ZERO;
            let interval = std::time::Duration::from_millis(1);
            let mut tick = std::pin::pin!(tokio::time::sleep(interval));
            let client = async {
                let req = format!(
                    "POST / HTTP/1.1\r\nHost: localhost\r\nAuthorization: {posix_auth}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{batch_body}",
                    batch_body.len()
                );
                let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
                stream.write_all(req.as_bytes()).await.unwrap();
                let mut reply = String::new();
                stream.read_to_string(&mut reply).await.unwrap();
                reply
            };

            let mut serve = std::pin::pin!(serve);
            let mut client = std::pin::pin!(client);
            let run_batch = std::future::poll_fn(|context| {
                assert!(serve.as_mut().poll(context).is_pending());
                let reply = client.as_mut().poll(context);
                if tick.as_mut().poll(context).is_ready() || reply.is_ready() {
                    let now = std::time::Instant::now();
                    max_tick_gap = max_tick_gap.max(now.duration_since(last_tick));
                    last_tick = now;
                    tick.as_mut().reset(tokio::time::Instant::now() + interval);
                    context.waker().wake_by_ref();
                }
                reply
            });
            let reply = tokio::time::timeout(READ_GATE_TIMEOUT, run_batch).await.unwrap();
            let (_, json_body) = reply.split_once("\r\n\r\n").unwrap();
            let parsed = crate::json::parse(json_body.as_bytes()).unwrap();
            let crate::json::Value::Array(ref items) = parsed else {
                panic!("expected batch array");
            };
            assert_eq!(items.len(), CONCURRENT_BATCH_ITEMS);
            for item in items {
                assert_eq!(field(field(item, "result"), "hash").as_str(), Some(hash_1.as_str()));
            }
            assert!(
                max_tick_gap < std::time::Duration::from_millis(100),
                "reactor stalled for {max_tick_gap:?}"
            );
        });

        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn hex_lower_encodes_all_byte_values_and_reversed_hashes() {
        assert_eq!(super::hex_lower(&[]), "");
        assert_eq!(super::hex_lower(&[0x00]), "00");
        assert_eq!(super::hex_lower(&[0x0a, 0xf5, 0xff]), "0af5ff");

        let all_bytes: Vec<u8> = (0_u8..=u8::MAX).collect();
        let encoded = super::hex_lower(&all_bytes);
        let expected: String = all_bytes.iter().map(|byte| format!("{byte:02x}")).collect();
        assert_eq!(encoded, expected);

        let mut raw = [0_u8; 32];
        for (index, slot) in raw.iter_mut().enumerate() {
            *slot = u8::try_from(index).unwrap();
        }
        let reversed = super::hex_lower_reversed(&raw);
        let expected_reversed: String =
            raw.iter().rev().map(|byte| format!("{byte:02x}")).collect();
        assert_eq!(reversed, expected_reversed);
    }

    #[test]
    fn getnetworkinfo_reports_live_proxy_and_onlynet_state() {
        let proxy_addr = std::net::SocketAddr::from(([127, 0, 0, 1], 9050));
        let onion_addr = std::net::SocketAddr::from(([127, 0, 0, 1], 9150));

        let cases = [
            (
                crate::net::ProxyConfig::default(),
                (false, true, "", false),
                (false, true, "", false),
                (true, false, "", false),
            ),
            (
                crate::net::ProxyConfig {
                    proxy: Some(proxy_addr),
                    onion: None,
                    onlynet: crate::net::AllowedNetworks::ALL,
                },
                (false, true, "127.0.0.1:9050", true),
                (false, true, "127.0.0.1:9050", true),
                (false, true, "127.0.0.1:9050", true),
            ),
            (
                crate::net::ProxyConfig {
                    proxy: None,
                    onion: Some(onion_addr),
                    onlynet: crate::net::AllowedNetworks {
                        ipv4: false,
                        ipv6: false,
                        onion: true,
                    },
                },
                (true, false, "", false),
                (true, false, "", false),
                (false, true, "127.0.0.1:9150", true),
            ),
        ];

        let version = <crate::protocol::Version as crate::serialize::Decode>::decode(
            &mut crate::fixtures::version_payload().as_slice(),
        )
        .unwrap();
        let tor_peer_addr =
            crate::net::NetSocketAddr::tor_v3([0x44_u8; crate::net::TORV3_PUBKEY_LEN], 8333);
        let port = std::num::NonZeroU16::new(8333).unwrap();
        let proxied_clearnet_domain = crate::net::RemoteAddr::domain(
            &crate::net::Name::new("node.example.invalid").unwrap(),
            port,
        );
        let proxied_onion_domain =
            crate::net::RemoteAddr::domain(&crate::net::Name::new("short.onion").unwrap(), port);

        for (index, (proxy, exp_v4, exp_v6, exp_onion)) in cases.into_iter().enumerate() {
            let cookie = temp_cookie(&format!("proxy-info-{index}"));
            let peer_info = super::PeerInfo::outbound(
                1,
                tor_peer_addr,
                &version,
                1_700_000_000,
                None,
                super::ConnectionType::OutboundFullRelay,
                None,
            );
            let clearnet_domain_peer = super::PeerInfo::outbound(
                2,
                proxied_clearnet_domain.clone(),
                &version,
                1_700_000_000,
                None,
                super::ConnectionType::Manual,
                None,
            );
            let onion_domain_peer = super::PeerInfo::outbound(
                3,
                proxied_onion_domain.clone(),
                &version,
                1_700_000_000,
                None,
                super::ConnectionType::Manual,
                None,
            );
            let chain = crate::chain_owner::test_support::TestChain::new(
                crate::chainparams::Network::Regtest,
            );
            let server = super::Server::start_with_handle_and_proxy(
                chain.handle.clone(),
                cookie,
                std::time::Instant::now(),
                move || {
                    vec![
                        peer_info.clone(),
                        clearnet_domain_peer.clone(),
                        onion_domain_peer.clone(),
                    ]
                },
                || false,
                proxy,
            )
            .unwrap();
            let auth = format!(
                "Basic {}",
                encode_base64(cookie_credentials(&server).as_bytes())
            );
            let net_info = ok_json(post(
                &server,
                Some(&auth),
                r#"{"jsonrpc":"2.0","id":1,"method":"getnetworkinfo","params":[]}"#,
            ));
            let result = field(&net_info, "result");
            let crate::json::Value::Array(networks) = field(result, "networks") else {
                panic!("expected networks array");
            };
            let check = |name: &str, expected: (bool, bool, &str, bool)| {
                let entry = networks
                    .iter()
                    .find(|n| field(n, "name").as_str() == Some(name))
                    .unwrap();
                assert_eq!(
                    field(entry, "limited").as_bool(),
                    Some(expected.0),
                    "{name}"
                );
                assert_eq!(
                    field(entry, "reachable").as_bool(),
                    Some(expected.1),
                    "{name}"
                );
                assert_eq!(field(entry, "proxy").as_str(), Some(expected.2), "{name}");
                assert_eq!(
                    field(entry, "proxy_randomize_credentials").as_bool(),
                    Some(expected.3),
                    "{name}"
                );
            };
            check("ipv4", exp_v4);
            check("ipv6", exp_v6);
            check("onion", exp_onion);

            let peers_resp = ok_json(post(
                &server,
                Some(&auth),
                r#"{"jsonrpc":"2.0","id":2,"method":"getpeerinfo","params":[]}"#,
            ));
            let crate::json::Value::Array(peer_list) = field(&peers_resp, "result") else {
                panic!("expected peer array");
            };
            assert_eq!(field(&peer_list[0], "network").as_str(), Some("onion"));
            assert_eq!(
                field(&peer_list[0], "addr").as_str(),
                Some(tor_peer_addr.to_string().as_str())
            );
            assert_eq!(
                field(&peer_list[1], "network").as_str(),
                Some("not_publicly_routable")
            );
            assert_eq!(
                field(&peer_list[1], "addr").as_str(),
                Some("node.example.invalid:8333")
            );
            assert_eq!(field(&peer_list[2], "network").as_str(), Some("onion"));
            assert_eq!(
                field(&peer_list[2], "addr").as_str(),
                Some("short.onion:8333")
            );
        }
    }

    #[test]
    fn getblock_via_chain_handle_reads_offloaded_and_reports_closed_service() {
        let path = temp_cookie("getblock-chain-handle");
        let regtest = crate::chainparams::Network::Regtest;
        let genesis = regtest.genesis();
        let genesis_hex = crate::chain::hash_display(genesis.hash()).to_string();
        let (owner, handle) = crate::chain::ChainOwner::spawn_with_config(
            regtest,
            crate::mempool::DEFAULT_MEMPOOL_BYTES,
            crate::script_pool::ScriptPool::single_thread(),
        )
        .unwrap();
        let server = super::Server::start_with_handle(
            handle,
            path,
            std::time::Instant::now(),
            Vec::new,
            || false,
        )
        .unwrap();
        let auth = format!(
            "Basic {}",
            encode_base64(cookie_credentials(&server).as_bytes())
        );

        let hex_body = format!(
            r#"{{"jsonrpc":"2.0","id":1,"method":"getblock","params":["{genesis_hex}",0]}}"#
        );
        let hex_reply = ok_json(post(&server, Some(&auth), &hex_body));
        let expected_genesis_hex = super::hex_lower(&regtest.genesis_block_bytes());
        assert_eq!(
            field(&hex_reply, "result").as_str(),
            Some(expected_genesis_hex.as_str())
        );

        let json_body = format!(
            r#"{{"jsonrpc":"2.0","id":2,"method":"getblock","params":["{genesis_hex}",1]}}"#
        );
        let json_reply = ok_json(post(&server, Some(&auth), &json_body));
        assert_eq!(
            field(field(&json_reply, "result"), "hash").as_str(),
            Some(genesis_hex.as_str())
        );
        assert_eq!(
            field(field(&json_reply, "result"), "height").as_i64(),
            Some(0)
        );

        let missing_hex = "11".repeat(32);
        let missing_body = format!(
            r#"{{"jsonrpc":"2.0","id":3,"method":"getblock","params":["{missing_hex}",0]}}"#
        );
        let missing_reply = ok_json(post(&server, Some(&auth), &missing_body));
        assert_eq!(
            field(field(&missing_reply, "error"), "code").as_i64(),
            Some(super::RPC_INVALID_ADDRESS_OR_KEY)
        );

        let runtime = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        runtime.block_on(owner.shutdown_without_flush()).unwrap();

        let closed_reply = ok_json(post(&server, Some(&auth), &hex_body));
        assert_eq!(
            field(field(&closed_reply, "error"), "code").as_i64(),
            Some(super::RPC_INTERNAL_ERROR)
        );
        assert_eq!(
            field(field(&closed_reply, "error"), "message").as_str(),
            Some("Chain service unavailable")
        );

        let server = server.with_rest(true);
        let request = crate::http::Request {
            method: "GET",
            target: &format!("/rest/block/{genesis_hex}.hex"),
            authorization: None,
            body: b"",
        };
        assert_eq!(
            block_on_answer(&server, request),
            crate::http::Response::TextError {
                status: crate::http::ErrorStatus::ServiceUnavailable,
                body: String::from("Chain service unavailable. Try again.\r\n"),
            }
        );
    }

    #[test]
    fn transaction_script_types_match_standard_templates() {
        for (script, expected) in [
            ("76a9141188ac", "nonstandard"),
            ("a9141187", "nonstandard"),
            ("6a", "nulldata"),
            ("6a505160", "nulldata"),
            ("6a4c0101", "nulldata"),
            ("6a61", "nonstandard"),
            ("6a01", "nonstandard"),
            ("6a4c02ff", "nonstandard"),
            ("51024e73", "anchor"),
            ("51024e72", "witness_unknown"),
            ("00024e73", "nonstandard"),
            ("51014e", "nonstandard"),
            ("51024e", "nonstandard"),
            ("", "nonstandard"),
        ] {
            assert_eq!(
                super::script_pubkey_type(&crate::fixtures::hex(script)),
                expected,
                "{script}"
            );
        }
        for (prefix, length) in [(2, 33), (3, 33), (4, 65), (6, 65), (7, 65)] {
            let mut script = vec![length, prefix];
            script.resize(usize::from(length) + 1, 0);
            script.push(crate::script::OP_CHECKSIG);
            assert_eq!(super::script_pubkey_type(&script), "pubkey");
            script[1] = 5;
            assert_eq!(super::script_pubkey_type(&script), "nonstandard");
        }
        let key = [33, 2].into_iter().chain([0; 32]).collect::<Vec<_>>();
        for (required, count, declared, expected) in [
            ("51", 1, "51", "multisig"),
            ("52", 2, "52", "multisig"),
            ("60", 16, "60", "multisig"),
            ("0111", 17, "0111", "multisig"),
            ("0114", 20, "0114", "multisig"),
            ("51", 21, "0115", "nonstandard"),
            ("00", 1, "51", "nonstandard"),
            ("52", 1, "51", "nonstandard"),
            ("51", 2, "51", "nonstandard"),
            ("51", 1, "5151", "nonstandard"),
            ("51", 1, "0101", "nonstandard"),
        ] {
            let mut script = crate::fixtures::hex(required);
            script.extend(key.repeat(count));
            script.extend(crate::fixtures::hex(declared));
            script.push(crate::script::OP_CHECKMULTISIG);
            assert_eq!(super::script_pubkey_type(&script), expected, "{script:?}");
        }
    }

    #[test]
    fn index_rpcs_report_status_filters_and_transactions_and_handle_errors() {
        let regtest = crate::chainparams::Network::Regtest;
        let genesis = regtest.genesis();
        let dir = std::env::temp_dir().join(format!(
            "elo-rpc-indexes-{}-{}",
            std::process::id(),
            crate::net::clock()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let now = crate::net::clock();
        let mut chain = crate::chain::Chain::open(
            regtest,
            &dir,
            now,
            crate::script_pool::ScriptPool::single_thread(),
        )
        .unwrap();

        let mut script_sig = crate::block::encode_bip34_height(std::num::NonZeroUsize::MIN)
            .as_slice()
            .to_vec();
        script_sig.push(0x00);
        let p2pkh = [
            &[0x76_u8, 0xa9, 0x14][..],
            &[0x11_u8; 20][..],
            &[0x88, 0xac][..],
        ]
        .concat();
        let p2sh = [&[0xa9_u8, 0x14][..], &[0x22_u8; 20][..], &[0x87][..]].concat();
        let p2wpkh = [&[0x00_u8, 0x14][..], &[0x33_u8; 20][..]].concat();
        let p2wsh = [&[0x00_u8, 0x20][..], &[0x44_u8; 32][..]].concat();
        let p2tr = [&[0x51_u8, 0x20][..], &[0x55_u8; 32][..]].concat();
        let witness_unknown = [&[0x52_u8, 0x02][..], &[0xaa, 0xbb][..]].concat();
        let nulldata = vec![0x6a, 0x02, 0xde, 0xad];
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
            vec![
                crate::transaction::TxOut {
                    value: 1_000_000_000,
                    script_pubkey: p2pkh,
                },
                crate::transaction::TxOut {
                    value: 1_000_000_000,
                    script_pubkey: p2sh,
                },
                crate::transaction::TxOut {
                    value: 1_000_000_000,
                    script_pubkey: p2wpkh,
                },
                crate::transaction::TxOut {
                    value: 1_000_000_000,
                    script_pubkey: p2wsh,
                },
                crate::transaction::TxOut {
                    value: 500_000_000,
                    script_pubkey: p2tr,
                },
                crate::transaction::TxOut {
                    value: 500_000_000,
                    script_pubkey: witness_unknown,
                },
                crate::transaction::TxOut {
                    value: 0,
                    script_pubkey: nulldata,
                },
                crate::transaction::TxOut {
                    value: 0,
                    script_pubkey: vec![0x51],
                },
            ],
            0,
        )
        .unwrap();
        let cb_txid = crate::chain::hash_display(coinbase.txid()).to_string();
        let header1 = crate::pow::mined_for_regtest(crate::block::BlockHeader {
            version: crate::fixtures::HEADER_VERSION,
            prev: genesis.hash(),
            merkle_root: *coinbase.txid().as_byte_array(),
            time: genesis.time + 1,
            bits: genesis.bits,
            nonce: 0,
        });
        let block1 = crate::block::Block {
            header: header1,
            transactions: Some(crate::block::Transactions {
                first: coinbase.clone(),
                rest: Vec::new(),
            }),
        };
        let header2 = crate::pow::mined_for_regtest(crate::block::BlockHeader {
            version: crate::fixtures::HEADER_VERSION,
            prev: header1.hash(),
            merkle_root: [0xbb; 32],
            time: header1.time + 1,
            bits: genesis.bits,
            nonce: 0,
        });
        chain
            .extend(crate::fixtures::headers_batch(&[header1, header2]), now)
            .unwrap();
        let pos1 = chain.block_position(std::num::NonZeroUsize::MIN).unwrap();
        let mut raw1 = Vec::new();
        crate::serialize::Encode::encode(&block1, &mut raw1);
        let checked1 = crate::block::CheckedBlock::decode_raw(pos1, &raw1).unwrap();
        chain.connect_blocks(&checked1, &[]).unwrap();

        let block1_hash = crate::chain::hash_display(header1.hash()).to_string();
        let header2_hash = crate::chain::hash_display(header2.hash()).to_string();
        let unknown_hash = "11".repeat(32);

        let cookie_off = temp_cookie("indexes-off");
        let chain = crate::chain_owner::test_support::TestChain::from_chain(chain);
        let server_off = start_server(&chain, cookie_off).unwrap();
        let auth_off = format!(
            "Basic {}",
            encode_base64(cookie_credentials(&server_off).as_bytes())
        );
        let call_off = |body: &str| ok_json(post(&server_off, Some(&auth_off), body));

        let info_off = call_off(r#"{"jsonrpc":"2.0","id":1,"method":"getindexinfo","params":[]}"#);
        assert_eq!(
            field(&info_off, "result"),
            &crate::json::Value::Object(Vec::new())
        );

        let filter_off = call_off(&format!(
            r#"{{"jsonrpc":"2.0","id":2,"method":"getblockfilter","params":["{block1_hash}"]}}"#
        ));
        assert_eq!(
            field(field(&filter_off, "error"), "code").as_i64(),
            Some(super::RPC_MISC_ERROR)
        );

        let tx_off = call_off(&format!(
            r#"{{"jsonrpc":"2.0","id":3,"method":"getrawtransaction","params":["{cb_txid}"]}}"#
        ));
        assert_eq!(
            field(field(&tx_off, "error"), "code").as_i64(),
            Some(super::RPC_INVALID_ADDRESS_OR_KEY)
        );

        let tx_by_block = call_off(&format!(
            r#"{{"jsonrpc":"2.0","id":4,"method":"getrawtransaction","params":["{cb_txid}",true,"{block1_hash}"]}}"#
        ));
        let tx_obj = field(&tx_by_block, "result");
        assert_eq!(field(tx_obj, "in_active_chain").as_bool(), Some(true));
        assert_eq!(field(tx_obj, "txid").as_str(), Some(cb_txid.as_str()));
        assert_eq!(field(tx_obj, "hash").as_str(), Some(cb_txid.as_str()));
        assert_eq!(field(tx_obj, "version").as_i64(), Some(2));
        assert_eq!(
            field(tx_obj, "blockhash").as_str(),
            Some(block1_hash.as_str())
        );
        assert_eq!(field(tx_obj, "confirmations").as_i64(), Some(1));
        assert_eq!(
            field(tx_obj, "time").as_i64(),
            Some(i64::from(header1.time))
        );
        assert_eq!(
            field(tx_obj, "blocktime").as_i64(),
            Some(i64::from(header1.time))
        );
        let crate::json::Value::Array(vouts) = field(tx_obj, "vout") else {
            panic!("expected vout array");
        };
        assert_eq!(vouts.len(), 8);
        assert_eq!(field(&vouts[0], "value").to_json(), "10.00000000");
        assert_eq!(field(&vouts[6], "value").to_json(), "0.00000000");
        assert_eq!(
            field(field(&vouts[0], "scriptPubKey"), "type").as_str(),
            Some("pubkeyhash")
        );
        assert_eq!(
            field(field(&vouts[1], "scriptPubKey"), "type").as_str(),
            Some("scripthash")
        );
        assert_eq!(
            field(field(&vouts[2], "scriptPubKey"), "type").as_str(),
            Some("witness_v0_keyhash")
        );
        assert_eq!(
            field(field(&vouts[3], "scriptPubKey"), "type").as_str(),
            Some("witness_v0_scripthash")
        );
        assert_eq!(
            field(field(&vouts[4], "scriptPubKey"), "type").as_str(),
            Some("witness_v1_taproot")
        );
        assert_eq!(
            field(field(&vouts[5], "scriptPubKey"), "type").as_str(),
            Some("witness_unknown")
        );
        assert_eq!(
            field(field(&vouts[6], "scriptPubKey"), "type").as_str(),
            Some("nulldata")
        );
        assert_eq!(
            field(field(&vouts[7], "scriptPubKey"), "type").as_str(),
            Some("nonstandard")
        );

        let missing_in_block = call_off(&format!(
            r#"{{"jsonrpc":"2.0","id":5,"method":"getrawtransaction","params":["{unknown_hash}",false,"{block1_hash}"]}}"#
        ));
        assert_eq!(
            field(field(&missing_in_block, "error"), "code").as_i64(),
            Some(super::RPC_INVALID_ADDRESS_OR_KEY)
        );

        let indexes = crate::index::IndexConfig {
            blockfilterindex: true,
            txindex: true,
            electrumindex: false,
        };
        let cookie_on = temp_cookie("indexes-on");
        let server_on = super::Server::start_with_handle_and_proxy(
            chain.handle.clone(),
            cookie_on,
            std::time::Instant::now(),
            Vec::new,
            || false,
            crate::net::ProxyConfig::default(),
        )
        .unwrap()
        .with_indexes(indexes);
        let auth_on = format!(
            "Basic {}",
            encode_base64(cookie_credentials(&server_on).as_bytes())
        );
        let call_on = |body: &str| ok_json(post(&server_on, Some(&auth_on), body));

        let pre_info = call_on(r#"{"jsonrpc":"2.0","id":6,"method":"getindexinfo","params":[]}"#);
        let pre_res = field(&pre_info, "result");
        assert_eq!(
            field(field(pre_res, "txindex"), "synced").as_bool(),
            Some(false)
        );
        assert_eq!(
            field(field(pre_res, "txindex"), "best_block_height").as_i64(),
            Some(0)
        );
        assert_eq!(
            field(field(pre_res, "basic block filter index"), "synced").as_bool(),
            Some(false)
        );

        let unindexed_filter = call_on(&format!(
            r#"{{"jsonrpc":"2.0","id":7,"method":"getblockfilter","params":["{block1_hash}"]}}"#
        ));
        assert_eq!(
            field(field(&unindexed_filter, "error"), "code").as_i64(),
            Some(super::RPC_MISC_ERROR)
        );

        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .unwrap();
        runtime.block_on(async {
            let mut runner = crate::index::IndexRunner::open_handle(chain.handle.clone(), indexes)
                .await
                .unwrap();
            runner.run_all_to_height(indexes, 1).await;
        });

        let synced_info =
            call_on(r#"{"jsonrpc":"2.0","id":8,"method":"getindexinfo","params":[null]}"#);
        let synced_res = field(&synced_info, "result");
        let all_indexes = call_on(
            r#"{"jsonrpc":"2.0","id":8,"method":"getindexinfo","params":{"index_name":""}}"#,
        );
        assert_eq!(all_indexes, synced_info);
        let filter_only = call_on(
            r#"{"jsonrpc":"2.0","id":8,"method":"getindexinfo","params":["basic block filter index"]}"#,
        );
        assert!(!has_field(field(&filter_only, "result"), "txindex"));
        assert!(has_field(
            field(&filter_only, "result"),
            "basic block filter index"
        ));
        assert_eq!(
            field(field(synced_res, "txindex"), "synced").as_bool(),
            Some(true)
        );
        assert_eq!(
            field(field(synced_res, "txindex"), "best_block_height").as_i64(),
            Some(1)
        );
        assert_eq!(
            field(field(synced_res, "basic block filter index"), "synced").as_bool(),
            Some(true)
        );
        assert_eq!(
            field(
                field(synced_res, "basic block filter index"),
                "best_block_height"
            )
            .as_i64(),
            Some(1)
        );

        let filtered_info =
            call_on(r#"{"jsonrpc":"2.0","id":9,"method":"getindexinfo","params":["txindex"]}"#);
        let filtered_res = field(&filtered_info, "result");
        assert!(has_field(filtered_res, "txindex"));
        assert!(!has_field(filtered_res, "basic block filter index"));

        let missing_info =
            call_on(r#"{"jsonrpc":"2.0","id":10,"method":"getindexinfo","params":["unknown"]}"#);
        assert_eq!(
            field(&missing_info, "result"),
            &crate::json::Value::Object(Vec::new())
        );

        let bad_info_type =
            call_on(r#"{"jsonrpc":"2.0","id":11,"method":"getindexinfo","params":[123]}"#);
        assert_eq!(
            field(field(&bad_info_type, "error"), "code").as_i64(),
            Some(super::RPC_TYPE_ERROR)
        );

        let filter_resp = call_on(&format!(
            r#"{{"jsonrpc":"2.0","id":12,"method":"getblockfilter","params":["{block1_hash}","basic"]}}"#
        ));
        let stored_filter = chain.read_block_filter(1).unwrap();
        assert_eq!(
            field(field(&filter_resp, "result"), "filter").as_str(),
            Some(super::hex_lower(stored_filter.bytes()).as_str())
        );
        assert_eq!(
            field(field(&filter_resp, "result"), "header").as_str(),
            Some(stored_filter.filter_header_display().to_string().as_str())
        );

        let bad_filtertype = call_on(&format!(
            r#"{{"jsonrpc":"2.0","id":13,"method":"getblockfilter","params":["{block1_hash}","extended"]}}"#
        ));
        assert_eq!(
            field(field(&bad_filtertype, "error"), "code").as_i64(),
            Some(super::RPC_INVALID_ADDRESS_OR_KEY)
        );

        let unconnected_filter = call_on(&format!(
            r#"{{"jsonrpc":"2.0","id":14,"method":"getblockfilter","params":["{header2_hash}"]}}"#
        ));
        assert_eq!(
            field(field(&unconnected_filter, "error"), "code").as_i64(),
            Some(super::RPC_MISC_ERROR)
        );

        let unknown_filter = call_on(&format!(
            r#"{{"jsonrpc":"2.0","id":15,"method":"getblockfilter","params":["{unknown_hash}"]}}"#
        ));
        assert_eq!(
            field(field(&unknown_filter, "error"), "code").as_i64(),
            Some(super::RPC_INVALID_ADDRESS_OR_KEY)
        );

        let mut expected_raw_tx = Vec::new();
        <crate::transaction::Transaction as crate::serialize::Encode>::encode(
            &coinbase,
            &mut expected_raw_tx,
        );
        let expected_hex = super::hex_lower(&expected_raw_tx);

        let tx_hex = call_on(&format!(
            r#"{{"jsonrpc":"2.0","id":16,"method":"getrawtransaction","params":["{cb_txid}"]}}"#
        ));
        assert_eq!(
            field(&tx_hex, "result").as_str(),
            Some(expected_hex.as_str())
        );

        let tx_verbose = call_on(&format!(
            r#"{{"jsonrpc":"2.0","id":17,"method":"getrawtransaction","params":{{"txid":"{cb_txid}","verbose":1}}}}"#
        ));
        let tx_verbose_res = field(&tx_verbose, "result");
        assert!(!has_field(tx_verbose_res, "in_active_chain"));
        assert_eq!(field(tx_verbose_res, "confirmations").as_i64(), Some(1));
        let genesis_txid = super::hex_lower_reversed(&genesis.merkle_root);
        let genesis_hash = crate::chain::hash_display(genesis.hash()).to_string();
        for params in [
            format!(r#"["{genesis_txid}"]"#),
            format!(r#"["{genesis_txid}",true,"{genesis_hash}"]"#),
        ] {
            let response = call_on(&format!(
                r#"{{"jsonrpc":"2.0","id":17,"method":"getrawtransaction","params":{params}}}"#
            ));
            assert_eq!(
                field(field(&response, "error"), "code").as_i64(),
                Some(super::RPC_INVALID_ADDRESS_OR_KEY)
            );
        }
        for invalid in ["abc", &"gh".repeat(32), &"0z".repeat(32)] {
            let response = call_on(&format!(
                r#"{{"jsonrpc":"2.0","id":17,"method":"getrawtransaction","params":["{invalid}"]}}"#
            ));
            let error = field(&response, "error");
            assert_eq!(
                field(error, "code").as_i64(),
                Some(super::RPC_INVALID_PARAMETER)
            );
            assert!(
                field(error, "message")
                    .as_str()
                    .unwrap()
                    .starts_with("txid ")
            );
        }
        assert_eq!(
            field(tx_verbose_res, "hex").as_str(),
            Some(expected_hex.as_str())
        );
        assert_eq!(
            field(tx_verbose_res, "size").as_i64(),
            Some(i64::try_from(expected_raw_tx.len()).unwrap())
        );
        assert_eq!(
            field(tx_verbose_res, "weight").as_i64(),
            Some(i64::try_from(expected_raw_tx.len() * 4).unwrap())
        );
        assert_eq!(
            field(tx_verbose_res, "vsize").as_i64(),
            Some(i64::try_from(expected_raw_tx.len()).unwrap())
        );

        let explicit_hex = call_off(&format!(
            r#"{{"jsonrpc":"2.0","id":18,"method":"getrawtransaction","params":{{"txid":"{cb_txid}","blockhash":"{block1_hash}"}}}}"#
        ));
        assert_eq!(field(&explicit_hex, "result"), field(&tx_hex, "result"));
        let disabled = call_off(&format!(
            r#"{{"jsonrpc":"2.0","id":18,"method":"getrawtransaction","params":["{cb_txid}"]}}"#
        ));
        assert_eq!(field(&disabled, "error"), field(&tx_off, "error"));
        let tx_unknown = call_on(&format!(
            r#"{{"jsonrpc":"2.0","id":18,"method":"getrawtransaction","params":["{unknown_hash}",0]}}"#
        ));
        assert_eq!(
            field(field(&tx_unknown, "error"), "code").as_i64(),
            Some(super::RPC_INVALID_ADDRESS_OR_KEY)
        );

        let tx_v2_indexed = call_on(&format!(
            r#"{{"jsonrpc":"2.0","id":18,"method":"getrawtransaction","params":["{cb_txid}",2]}}"#
        ));
        let tx_v2_indexed_res = field(&tx_v2_indexed, "result");
        assert!(!has_field(tx_v2_indexed_res, "in_active_chain"));
        assert!(!has_field(tx_v2_indexed_res, "fee"));
        assert_eq!(field(tx_v2_indexed_res, "confirmations").as_i64(), Some(1));
        assert_eq!(
            field(tx_v2_indexed_res, "blockhash").as_str(),
            Some(block1_hash.as_str())
        );
        assert!(
            !tx_v2_indexed_res.to_json().contains("\"prevout\":"),
            "{}",
            tx_v2_indexed_res.to_json()
        );

        let tx_v2_explicit = call_off(&format!(
            r#"{{"jsonrpc":"2.0","id":18,"method":"getrawtransaction","params":["{cb_txid}",2,"{block1_hash}"]}}"#
        ));
        let tx_v2_explicit_res = field(&tx_v2_explicit, "result");
        assert_eq!(
            field(tx_v2_explicit_res, "in_active_chain").as_bool(),
            Some(true)
        );
        assert!(!has_field(tx_v2_explicit_res, "fee"));
        assert_eq!(field(tx_v2_explicit_res, "confirmations").as_i64(), Some(1));
        assert!(
            !tx_v2_explicit_res.to_json().contains("\"prevout\":"),
            "{}",
            tx_v2_explicit_res.to_json()
        );

        let bad_verbosity = call_on(&format!(
            r#"{{"jsonrpc":"2.0","id":19,"method":"getrawtransaction","params":["{cb_txid}",3]}}"#
        ));
        assert_eq!(
            field(field(&bad_verbosity, "error"), "code").as_i64(),
            Some(super::RPC_INVALID_PARAMETER)
        );
        assert_eq!(
            field(field(&bad_verbosity, "error"), "message").as_str(),
            Some("Verbosity must be 0, 1 or 2")
        );

        let bad_verbosity_type = call_on(&format!(
            r#"{{"jsonrpc":"2.0","id":20,"method":"getrawtransaction","params":["{cb_txid}","yes"]}}"#
        ));
        assert_eq!(
            field(field(&bad_verbosity_type, "error"), "code").as_i64(),
            Some(super::RPC_TYPE_ERROR)
        );

        let missing_blockhash_filter =
            call_on(r#"{"jsonrpc":"2.0","id":21,"method":"getblockfilter","params":[]}"#);
        assert_eq!(
            field(field(&missing_blockhash_filter, "error"), "code").as_i64(),
            Some(super::RPC_MISC_ERROR)
        );
        let nonstring_blockhash_filter =
            call_on(r#"{"jsonrpc":"2.0","id":22,"method":"getblockfilter","params":[123]}"#);
        assert_eq!(
            field(field(&nonstring_blockhash_filter, "error"), "code").as_i64(),
            Some(super::RPC_TYPE_ERROR)
        );
        let nonstring_filtertype = call_on(&format!(
            r#"{{"jsonrpc":"2.0","id":23,"method":"getblockfilter","params":["{block1_hash}",123]}}"#
        ));
        assert_eq!(
            field(field(&nonstring_filtertype, "error"), "code").as_i64(),
            Some(super::RPC_TYPE_ERROR)
        );
        let null_filtertype = call_on(&format!(
            r#"{{"jsonrpc":"2.0","id":24,"method":"getblockfilter","params":["{block1_hash}",null]}}"#
        ));
        assert_eq!(
            field(field(&null_filtertype, "result"), "filter").as_str(),
            Some(super::hex_lower(stored_filter.bytes()).as_str())
        );

        let missing_txid =
            call_on(r#"{"jsonrpc":"2.0","id":25,"method":"getrawtransaction","params":[]}"#);
        assert_eq!(
            field(field(&missing_txid, "error"), "code").as_i64(),
            Some(super::RPC_MISC_ERROR)
        );
        let nonstring_txid =
            call_on(r#"{"jsonrpc":"2.0","id":26,"method":"getrawtransaction","params":[123]}"#);
        assert_eq!(
            field(field(&nonstring_txid, "error"), "code").as_i64(),
            Some(super::RPC_TYPE_ERROR)
        );
        let nonstring_blockhash = call_on(&format!(
            r#"{{"jsonrpc":"2.0","id":27,"method":"getrawtransaction","params":["{cb_txid}",null,123]}}"#
        ));
        assert_eq!(
            field(field(&nonstring_blockhash, "error"), "code").as_i64(),
            Some(super::RPC_TYPE_ERROR)
        );
        let null_blockhash = call_on(&format!(
            r#"{{"jsonrpc":"2.0","id":28,"method":"getrawtransaction","params":["{cb_txid}",false,null]}}"#
        ));
        assert_eq!(
            field(&null_blockhash, "result").as_str(),
            Some(expected_hex.as_str())
        );

        let mut witness_bytes = Vec::new();
        crate::serialize::write_compact_size(&mut witness_bytes, 2);
        crate::serialize::write_string(&mut witness_bytes, &[0xde, 0xad]);
        crate::serialize::write_string(&mut witness_bytes, &[0xbe, 0xef]);
        let mut witness_slice = witness_bytes.as_slice();
        let witness =
            <crate::transaction::Witness as crate::serialize::Decode>::decode(&mut witness_slice)
                .unwrap();
        let regular_tx = crate::transaction::Transaction::new(
            2,
            vec![crate::transaction::TxIn {
                previous_output: crate::transaction::OutPoint {
                    txid: coinbase.txid(),
                    vout: 0,
                },
                script_sig: vec![0x01, 0x51],
                sequence: 0xffff_fffe,
                witness,
            }],
            vec![crate::transaction::TxOut {
                value: 1,
                script_pubkey: vec![0x51],
            }],
            42,
        )
        .unwrap();
        let mut regular_raw = Vec::new();
        <crate::transaction::Transaction as crate::serialize::Encode>::encode(
            &regular_tx,
            &mut regular_raw,
        );
        let regular_json = super::transaction_json(
            &crate::transaction::HashedTransaction::new(regular_tx),
            &regular_raw,
            Some(super::TransactionLocation {
                source: super::TransactionSource::Indexed,
                hash: header1.hash(),
                time: header1.time,
                confirmations: std::num::NonZeroU64::MIN,
            }),
        );
        assert_ne!(
            field(&regular_json, "txid").as_str(),
            field(&regular_json, "hash").as_str()
        );
        assert!(
            field(&regular_json, "vsize").as_i64().unwrap()
                < field(&regular_json, "size").as_i64().unwrap()
        );
        assert_eq!(field(&regular_json, "locktime").as_i64(), Some(42));
        let crate::json::Value::Array(vins) = field(&regular_json, "vin") else {
            panic!("expected vin array");
        };
        assert_eq!(field(&vins[0], "txid").as_str(), Some(cb_txid.as_str()));
        assert_eq!(field(&vins[0], "vout").as_i64(), Some(0));
        assert_eq!(
            field(field(&vins[0], "scriptSig"), "hex").as_str(),
            Some("0151")
        );
        assert_eq!(
            field(&vins[0], "txinwitness").to_json(),
            r#"["dead","beef"]"#
        );
        assert_eq!(field(&vins[0], "sequence").as_i64(), Some(0xffff_fffe));
        let crate::json::Value::Array(reg_vouts) = field(&regular_json, "vout") else {
            panic!("expected vout array");
        };
        assert_eq!(field(&reg_vouts[0], "value").to_json(), "0.00000001");
        assert_eq!(
            crate::json::Value::btc_amount(-100_000_001).to_json(),
            "-1.00000001"
        );
        assert!(format!("{server_on:?}").contains("blockfilterindex: true"));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[derive(Clone, Debug)]
    struct IndexedGateState {
        armed: bool,
        in_flight: usize,
        corrupt_once: bool,
    }

    #[derive(Clone, Debug)]
    struct GatedIndexedStorage {
        inner: crate::storage::test_support::SharedSimStorage,
        state: std::sync::Arc<(std::sync::Mutex<IndexedGateState>, std::sync::Condvar)>,
    }

    impl GatedIndexedStorage {
        fn new() -> GatedIndexedStorage {
            GatedIndexedStorage {
                inner: crate::storage::test_support::SharedSimStorage::new(
                    crate::storage::test_support::SimDisk::new(),
                ),
                state: std::sync::Arc::new((
                    std::sync::Mutex::new(IndexedGateState {
                        armed: false,
                        in_flight: 0,
                        corrupt_once: false,
                    }),
                    std::sync::Condvar::new(),
                )),
            }
        }

        fn arm(&self, corrupt_once: bool) {
            let (lock, condvar) = &*self.state;
            let mut state = lock.lock().unwrap();
            state.armed = true;
            state.corrupt_once = corrupt_once;
            condvar.notify_all();
        }

        fn wait_in_flight(&self, target: usize) {
            let (lock, condvar) = &*self.state;
            let (state, _) = condvar
                .wait_timeout_while(lock.lock().unwrap(), READ_GATE_TIMEOUT, |s| {
                    s.in_flight < target
                })
                .unwrap();
            assert!(
                state.in_flight >= target,
                "expected {target} concurrent indexed reads, saw {}",
                state.in_flight
            );
        }

        fn release(&self) {
            let (lock, condvar) = &*self.state;
            let mut state = lock.lock().unwrap();
            state.armed = false;
            condvar.notify_all();
        }

        fn maybe_gate(&self, file: crate::storage::FileId) -> bool {
            if !matches!(
                file,
                crate::storage::FileId::FilterSegment(_) | crate::storage::FileId::TxidGrid
            ) {
                return false;
            }
            let (lock, condvar) = &*self.state;
            let mut state = lock.lock().unwrap();
            if !state.armed {
                return false;
            }
            state.in_flight += 1;
            condvar.notify_all();
            let (mut state, _) = condvar
                .wait_timeout_while(state, READ_GATE_TIMEOUT, |s| s.armed)
                .unwrap();
            assert!(!state.armed, "indexed read gate was never released");
            state.in_flight -= 1;
            let corrupt = state.corrupt_once;
            if corrupt {
                state.corrupt_once = false;
            }
            condvar.notify_all();
            corrupt
        }
    }

    impl crate::storage::Storage for GatedIndexedStorage {
        fn read_sectors(
            &self,
            file: crate::storage::FileId,
            start_sector: u64,
            out: &mut [crate::storage::Sector],
        ) -> Result<(), crate::storage::StorageError> {
            let corrupt = self.maybe_gate(file);
            self.inner.read_sectors(file, start_sector, out)?;
            if corrupt && !out.is_empty() {
                out[0].as_bytes_mut()[0] ^= 0xff;
            }
            Ok(())
        }

        fn write_sectors(
            &mut self,
            file: crate::storage::FileId,
            start_sector: u64,
            data: &[crate::storage::Sector],
        ) -> Result<(), crate::storage::StorageError> {
            self.inner.write_sectors(file, start_sector, data)
        }

        fn sync(
            &mut self,
            file: crate::storage::FileId,
        ) -> Result<(), crate::storage::StorageError> {
            self.inner.sync(file)
        }

        fn truncate_sectors(
            &mut self,
            file: crate::storage::FileId,
            sector_count: u64,
        ) -> Result<(), crate::storage::StorageError> {
            self.inner.truncate_sectors(file, sector_count)
        }

        fn file_bytes(
            &self,
            file: crate::storage::FileId,
        ) -> Result<u64, crate::storage::StorageError> {
            self.inner.file_bytes(file)
        }

        fn remove_segments_above(
            &mut self,
            kind: crate::storage::SegmentKind,
            max_segment: u32,
        ) -> Result<(), crate::storage::StorageError> {
            self.inner.remove_segments_above(kind, max_segment)
        }

        fn remove_segments_below(
            &mut self,
            kind: crate::storage::SegmentKind,
            min_segment: u32,
        ) -> Result<(), crate::storage::StorageError> {
            self.inner.remove_segments_below(kind, min_segment)
        }

        fn block_sector_reader(&self) -> crate::storage::BlockSectorReader {
            std::sync::Arc::new(self.clone())
        }

        fn index_sector_reader(&self) -> crate::storage::IndexSectorReader {
            std::sync::Arc::new(self.clone())
        }

        fn segment_reader(&self) -> Option<Box<dyn crate::storage::SegmentReader>> {
            self.inner.segment_reader()
        }

        fn index_storage(
            &self,
            name: crate::index::IndexName,
        ) -> Option<Box<dyn crate::storage::Storage>> {
            self.inner.index_storage(name)
        }

        fn utxo_grid_storage(&self) -> Option<Box<dyn crate::storage::Storage>> {
            self.inner.utxo_grid_storage()
        }
    }

    struct IndexedGateFixture {
        gated: GatedIndexedStorage,
        block_1: crate::block::Block,
        indexes: crate::index::IndexConfig,
        owner: crate::chain::ChainOwner,
        handle: crate::chain::ChainHandle,
        rt: tokio::runtime::Runtime,
        server: std::rc::Rc<super::Server>,
        auth: String,
        expected_filter_hex: String,
        expected_tx_hex: String,
    }

    fn open_indexed_gate(cookie_name: &str) -> IndexedGateFixture {
        let regtest = crate::chainparams::Network::Regtest;
        let gated = GatedIndexedStorage::new();
        let mut chain = crate::chain::Chain::open_with_storage(
            regtest,
            Box::new(gated.clone()),
            crate::fixtures::CLOCK,
        )
        .unwrap();
        let (block_1, _) = connect_regtest_block_1(&mut chain, regtest);
        let coinbase_1 = &block_1.transactions.as_ref().unwrap().first;
        let indexes = crate::index::IndexConfig {
            blockfilterindex: true,
            txindex: true,
            electrumindex: false,
        };
        let (owner, handle) = crate::chain::ChainOwner::spawn_from_chain(chain);
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let expected_filter = rt.block_on(async {
            let mut runner = crate::index::IndexRunner::open_handle(handle.clone(), indexes)
                .await
                .unwrap();
            runner.run_all_to_height(indexes, 1).await;
            handle.flush().await.unwrap().unwrap();
            handle.read_block_filter(1).await.unwrap().unwrap().unwrap()
        });
        let expected_filter_hex = super::hex_lower(expected_filter.bytes());
        let mut coinbase_1_bytes = Vec::new();
        crate::serialize::Encode::encode(coinbase_1, &mut coinbase_1_bytes);
        let expected_tx_hex = super::hex_lower(&coinbase_1_bytes);

        let path = temp_cookie(cookie_name);
        let server = std::rc::Rc::new(
            super::Server::start_with_handle(
                handle.clone(),
                path,
                std::time::Instant::now(),
                Vec::new,
                || false,
            )
            .unwrap()
            .with_indexes(indexes),
        );
        let auth = format!(
            "Basic {}",
            encode_base64(cookie_credentials(&server).as_bytes())
        );
        IndexedGateFixture {
            gated,
            block_1,
            indexes,
            owner,
            handle,
            rt,
            server,
            auth,
            expected_filter_hex,
            expected_tx_hex,
        }
    }

    #[test]
    fn cancelled_indexed_rpc_holds_its_read_slot_until_the_blocking_read_ends() {
        let IndexedGateFixture {
            gated,
            block_1,
            indexes: _,
            owner,
            handle: _,
            rt,
            server,
            auth,
            expected_filter_hex: _,
            expected_tx_hex: _,
        } = open_indexed_gate("indexed-cancel");
        let coinbase_1 = &block_1.transactions.as_ref().unwrap().first;
        let slots_max = super::BLOCK_READ_CONCURRENCY_MAX;
        let bodies = [
            format!(
                r#"{{"jsonrpc":"2.0","id":1,"method":"getblockfilter","params":["{}"]}}"#,
                crate::chain::hash_display(block_1.header.hash())
            ),
            format!(
                r#"{{"jsonrpc":"2.0","id":2,"method":"getrawtransaction","params":["{}",false]}}"#,
                crate::chain::hash_display(coinbase_1.txid())
            ),
        ];
        rt.block_on(async {
            for body in bodies {
                gated.arm(false);
                let mut request = Box::pin(answered(
                    &server,
                    crate::http::Request {
                        method: "POST",
                        target: "/",
                        authorization: Some(&auth),
                        body: body.as_bytes(),
                    },
                ));
                let gate_waiter = gated.clone();
                let mut blocked =
                    tokio::task::spawn_blocking(move || gate_waiter.wait_in_flight(1));
                std::future::poll_fn(|context| {
                    assert!(request.as_mut().poll(context).is_pending());
                    std::pin::Pin::new(&mut blocked).poll(context)
                })
                .await
                .unwrap();
                assert_eq!(server.block_reads.available_permits(), slots_max - 1);
                drop(request);
                assert_eq!(server.block_reads.available_permits(), slots_max - 1);

                gated.release();
                let all_slots = server
                    .block_reads
                    .acquire_many(u32::try_from(slots_max).unwrap());
                let all_slots = tokio::time::timeout(READ_GATE_TIMEOUT, all_slots)
                    .await
                    .unwrap()
                    .unwrap();
                drop(all_slots);
            }
            owner.shutdown().await.unwrap();
        });
    }

    #[test]
    fn indexed_rpcs_do_not_block_chain_owner_and_run_up_to_max_concurrency() {
        let IndexedGateFixture {
            gated,
            block_1,
            indexes: _,
            owner,
            handle,
            rt,
            server,
            auth,
            expected_filter_hex,
            expected_tx_hex,
        } = open_indexed_gate("indexed-concurrency");
        let block1_hash = crate::chain::hash_display(block_1.header.hash()).to_string();
        let coinbase_1 = &block_1.transactions.as_ref().unwrap().first;
        let cb_txid = crate::chain::hash_display(coinbase_1.txid()).to_string();

        gated.arm(false);

        rt.block_on(async {
            let local = tokio::task::LocalSet::new();
            local
                .run_until(async {
                    let filter_body = format!(
                        r#"{{"jsonrpc":"2.0","id":1,"method":"getblockfilter","params":["{block1_hash}"]}}"#
                    );
                    let tx_body = format!(
                        r#"{{"jsonrpc":"2.0","id":2,"method":"getrawtransaction","params":["{cb_txid}",false]}}"#
                    );
                    let mut tasks = Vec::new();
                    for idx in 0..super::BLOCK_READ_CONCURRENCY_MAX {
                        let body = if idx % 2 == 0 {
                            filter_body.clone()
                        } else {
                            tx_body.clone()
                        };
                        let auth_clone = auth.clone();
                        let server_clone = std::rc::Rc::clone(&server);
                        tasks.push(tokio::task::spawn_local(async move {
                            answered(&server_clone, crate::http::Request {
                                    method: "POST",
                                    target: "/",
                                    authorization: Some(&auth_clone),
                                    body: body.as_bytes(),
                                })
                                .await
                        }));
                    }

                    let gate_waiter = gated.clone();
                    tokio::task::spawn_blocking(move || {
                        gate_waiter.wait_in_flight(super::BLOCK_READ_CONCURRENCY_MAX);
                    })
                    .await
                    .unwrap();

                    let hash_from_owner = handle.block_hash(1).await.unwrap();
                    assert_eq!(hash_from_owner, Some(block_1.header.hash()));

                    let hash_rpc = answered(&server, crate::http::Request {
                            method: "POST",
                            target: "/",
                            authorization: Some(&auth),
                            body: br#"{"jsonrpc":"2.0","id":3,"method":"getblockhash","params":[1]}"#,
                        })
                        .await;
                    assert_eq!(
                        field(&ok_json(hash_rpc), "result").as_str(),
                        Some(block1_hash.as_str())
                    );

                    gated.release();

                    for (idx, task) in tasks.into_iter().enumerate() {
                        let response = task.await.unwrap();
                        let json = ok_json(response);
                        if idx % 2 == 0 {
                            assert_eq!(
                                field(field(&json, "result"), "filter").as_str(),
                                Some(expected_filter_hex.as_str())
                            );
                        } else {
                            assert_eq!(
                                field(&json, "result").as_str(),
                                Some(expected_tx_hex.as_str())
                            );
                        }
                    }
                })
                .await;
            owner.shutdown().await.unwrap();
        });
    }

    #[test]
    fn indexed_rpcs_retry_once_on_stale_epoch_and_surface_real_corruption() {
        let IndexedGateFixture {
            gated,
            block_1,
            indexes,
            owner,
            handle,
            rt,
            server,
            auth,
            expected_filter_hex,
            expected_tx_hex,
        } = open_indexed_gate("indexed-retry");
        let block1_hash = crate::chain::hash_display(block_1.header.hash()).to_string();
        let coinbase_1 = &block_1.transactions.as_ref().unwrap().first;
        let cb_txid = crate::chain::hash_display(coinbase_1.txid()).to_string();

        let build_coinbase = |height: usize, tag: &[u8]| {
            let mut script_sig =
                crate::block::encode_bip34_height(std::num::NonZeroUsize::new(height).unwrap())
                    .as_slice()
                    .to_vec();
            script_sig.extend_from_slice(tag);
            crate::transaction::Transaction::new(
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
                    value: 5_000_000_000,
                    script_pubkey: vec![0x51],
                }],
                0,
            )
            .unwrap()
        };

        let make_block = |prev: bitcoin_hashes::sha256d::Hash,
                          time: u32,
                          coinbase: crate::transaction::Transaction| {
            let header = crate::pow::mined_for_regtest(crate::block::BlockHeader {
                version: crate::fixtures::HEADER_VERSION,
                prev,
                merkle_root: coinbase.txid().to_byte_array(),
                time,
                ..block_1.header
            });
            let block = crate::block::Block {
                header,
                transactions: Some(crate::block::Transactions {
                    first: coinbase,
                    rest: Vec::new(),
                }),
            };
            let mut raw = Vec::new();
            crate::serialize::Encode::encode(&block, &mut raw);
            (header, raw)
        };

        let (header_2a, raw_2a) = make_block(
            block_1.header.hash(),
            block_1.header.time + 10,
            build_coinbase(2, &[0x03, 0x04]),
        );
        let (header_2b, raw_2b) = make_block(
            block_1.header.hash(),
            block_1.header.time + 12,
            build_coinbase(2, &[0x05, 0x06]),
        );
        let (header_3b, raw_3b) = make_block(
            header_2b.hash(),
            header_2b.time + 10,
            build_coinbase(3, &[0x07, 0x08]),
        );

        rt.block_on(async {
            let local = tokio::task::LocalSet::new();
            local
                .run_until(async {
                    let mut index_runner =
                        crate::index::IndexRunner::open_handle(handle.clone(), indexes)
                            .await
                            .unwrap();

                    gated.arm(true);
                    let tx_body = format!(
                        r#"{{"jsonrpc":"2.0","id":1,"method":"getrawtransaction","params":["{cb_txid}",false]}}"#
                    );
                    let tx_auth = auth.clone();
                    let tx_server = std::rc::Rc::clone(&server);
                    let tx_task = tokio::task::spawn_local(async move {
                        answered(&tx_server, crate::http::Request {
                                method: "POST",
                                target: "/",
                                authorization: Some(&tx_auth),
                                body: tx_body.as_bytes(),
                            })
                            .await
                    });
                    let gate_waiter = gated.clone();
                    tokio::task::spawn_blocking(move || gate_waiter.wait_in_flight(1))
                        .await
                        .unwrap();

                    handle
                        .extend_headers(
                            crate::fixtures::headers_batch(&[header_2a]),
                            crate::fixtures::CLOCK,
                        )
                        .await
                        .unwrap()
                        .unwrap();
                    let pos_2a = handle
                        .block_position(std::num::NonZeroUsize::new(2).unwrap())
                        .await
                        .unwrap()
                        .unwrap();
                    let checked_2a =
                        crate::block::CheckedBlock::decode_raw(pos_2a, &raw_2a).unwrap();
                    handle
                        .connect_blocks(checked_2a, Vec::new())
                        .await
                        .unwrap()
                        .unwrap();
                    index_runner.run_all_to_height(indexes, 2).await;
                    handle.flush().await.unwrap().unwrap();

                    gated.release();
                    let tx_response = tx_task.await.unwrap();
                    assert_eq!(
                        field(&ok_json(tx_response), "result").as_str(),
                        Some(expected_tx_hex.as_str())
                    );

                    gated.arm(true);
                    let reorg_filter_body = format!(
                        r#"{{"jsonrpc":"2.0","id":2,"method":"getblockfilter","params":["{block1_hash}"]}}"#
                    );
                    let reorg_filter_auth = auth.clone();
                    let reorg_filter_server = std::rc::Rc::clone(&server);
                    let reorg_filter_task = tokio::task::spawn_local(async move {
                        answered(&reorg_filter_server, crate::http::Request {
                                method: "POST",
                                target: "/",
                                authorization: Some(&reorg_filter_auth),
                                body: reorg_filter_body.as_bytes(),
                            })
                            .await
                    });
                    let gate_waiter = gated.clone();
                    tokio::task::spawn_blocking(move || gate_waiter.wait_in_flight(1))
                        .await
                        .unwrap();

                    handle
                        .extend_on_locator(
                            crate::fixtures::headers_batch(&[header_2b, header_3b]),
                            crate::fixtures::CLOCK,
                            crate::pow::Work::ZERO,
                        )
                        .await
                        .unwrap()
                        .unwrap();
                    let pos_2b = handle
                        .block_position(std::num::NonZeroUsize::new(2).unwrap())
                        .await
                        .unwrap()
                        .unwrap();
                    let pos_3b = handle
                        .block_position(std::num::NonZeroUsize::new(3).unwrap())
                        .await
                        .unwrap()
                        .unwrap();
                    let checked_2b =
                        crate::block::CheckedBlock::decode_raw(pos_2b, &raw_2b).unwrap();
                    let checked_3b =
                        crate::block::CheckedBlock::decode_raw(pos_3b, &raw_3b).unwrap();
                    handle
                        .connect_blocks(checked_2b, vec![checked_3b])
                        .await
                        .unwrap()
                        .unwrap();
                    index_runner.run_all_to_height(indexes, 3).await;
                    handle.flush().await.unwrap().unwrap();

                    gated.release();
                    let reorg_filter_response = reorg_filter_task.await.unwrap();
                    assert_eq!(
                        field(field(&ok_json(reorg_filter_response), "result"), "filter").as_str(),
                        Some(expected_filter_hex.as_str())
                    );

                    for body in [
                        format!(
                            r#"{{"jsonrpc":"2.0","id":3,"method":"getblockfilter","params":["{block1_hash}"]}}"#
                        ),
                        format!(
                            r#"{{"jsonrpc":"2.0","id":3,"method":"getrawtransaction","params":["{cb_txid}",false]}}"#
                        ),
                    ] {
                        gated.arm(true);
                        let corrupt_auth = auth.clone();
                        let corrupt_server = std::rc::Rc::clone(&server);
                        let corrupt_task = tokio::task::spawn_local(async move {
                            answered(&corrupt_server, crate::http::Request {
                                    method: "POST",
                                    target: "/",
                                    authorization: Some(&corrupt_auth),
                                    body: body.as_bytes(),
                                })
                                .await
                        });
                        let gate_waiter = gated.clone();
                        tokio::task::spawn_blocking(move || gate_waiter.wait_in_flight(1))
                            .await
                            .unwrap();
                        gated.release();
                        let corrupt_json = ok_json(corrupt_task.await.unwrap());
                        let error = field(&corrupt_json, "error");
                        assert_eq!(
                            field(error, "code").as_i64(),
                            Some(super::RPC_INTERNAL_ERROR)
                        );
                        let message = field(error, "message").as_str().unwrap();
                        assert!(message.contains("corrupt"), "{message}");
                    }

                    let clean_filter = answered(&server, crate::http::Request {
                            method: "POST",
                            target: "/",
                            authorization: Some(&auth),
                            body: format!(
                                r#"{{"jsonrpc":"2.0","id":4,"method":"getblockfilter","params":["{block1_hash}"]}}"#
                            )
                            .as_bytes(),
                        })
                        .await;
                    assert_eq!(
                        field(field(&ok_json(clean_filter), "result"), "filter").as_str(),
                        Some(expected_filter_hex.as_str())
                    );
                })
                .await;
            owner.shutdown().await.unwrap();
        });
    }

    const TXINDEX: crate::index::IndexConfig = crate::index::IndexConfig {
        blockfilterindex: false,
        txindex: true,
        electrumindex: false,
    };

    pub(super) fn blocks_with_spends(
        spends_count: usize,
        padding: usize,
    ) -> Vec<crate::block::Block> {
        use crate::mempool_accept::support::{OP_TRUE, witness, witness_script_hash};
        use crate::submission::support::{NETWORK, block_on};
        let spend = |txid, vout, witness, outputs| {
            let input = crate::transaction::TxIn {
                previous_output: crate::transaction::OutPoint { txid, vout },
                script_sig: Vec::new(),
                sequence: u32::MAX,
                witness,
            };
            crate::transaction::Transaction::new(2, vec![input], outputs, 0).unwrap()
        };
        let pad = crate::transaction::TxOut {
            value: 0,
            script_pubkey: [vec![crate::script::OP_RETURN], vec![0; padding]].concat(),
        };
        let mut blocks = vec![block_on(NETWORK.genesis(), 1, 0, 0, Vec::new())];
        for height in 2..=100 {
            blocks.push(block_on(
                blocks[height - 2].header,
                height,
                0,
                0,
                Vec::new(),
            ));
        }
        let coinbase = &blocks[0].transactions.as_ref().unwrap().first;
        let value = coinbase.outputs()[0].value / i64::try_from(spends_count).unwrap();
        let mut outputs = vec![
            crate::transaction::TxOut {
                value,
                script_pubkey: witness_script_hash(&[OP_TRUE]),
            };
            spends_count
        ];
        outputs.push(pad.clone());
        let no_witness = crate::transaction::Witness::default();
        let parent = spend(coinbase.txid(), 0, no_witness, outputs);
        let parent_txid = parent.txid();
        let mut transactions = vec![parent];
        for vout in 0..u32::try_from(spends_count).unwrap() {
            let output = crate::transaction::TxOut {
                value,
                script_pubkey: vec![OP_TRUE],
            };
            transactions.push(spend(
                parent_txid,
                vout,
                witness(&[vec![OP_TRUE]]),
                vec![output, pad.clone()],
            ));
        }
        blocks.push(block_on(blocks[99].header, 101, 0, 0, transactions));
        blocks
    }

    pub(super) fn connect_and_index(
        chain: &crate::chain_owner::test_support::TestChain,
        blocks: &[crate::block::Block],
    ) -> crate::index::IndexRunner {
        let headers: Vec<_> = blocks.iter().map(|block| block.header).collect();
        chain.extend(&headers);
        chain.connect_range(1, blocks);
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .unwrap();
        runtime.block_on(async {
            let mut runner = crate::index::IndexRunner::open_handle(chain.handle.clone(), TXINDEX)
                .await
                .unwrap();
            runner.run_all_to_height(TXINDEX, blocks.len()).await;
            runner
        })
    }

    pub(super) fn servers_with_and_without_txindex(
        chain: &crate::chain_owner::test_support::TestChain,
    ) -> (super::Server, super::Server) {
        let plain = start_server(chain, temp_cookie("block-lookup-plain")).unwrap();
        let indexed = start_server(chain, temp_cookie("block-lookup-indexed"))
            .unwrap()
            .with_indexes(TXINDEX);
        (plain, indexed)
    }

    #[test]
    fn getrawtransaction_with_a_block_hash_replies_the_same_with_and_without_txindex() {
        let storage = crate::storage::test_support::SharedSimStorage::new(
            crate::storage::test_support::SimDisk::new(),
        );
        let network = crate::submission::support::NETWORK;
        let chain = crate::chain::Chain::open_with_storage(
            network,
            Box::new(storage.clone()),
            crate::fixtures::CLOCK,
        )
        .unwrap();
        let chain = crate::chain_owner::test_support::TestChain::from_chain(chain);
        let blocks = blocks_with_spends(1, 20_000);
        let _runner = connect_and_index(&chain, &blocks);
        let tip = &blocks[blocks.len() - 1];
        let unindexed = crate::submission::support::block_on(tip.header, 102, 0, 0, Vec::new());
        let unconnected =
            crate::submission::support::block_on(unindexed.header, 103, 0, 0, Vec::new());
        chain.extend(&[unindexed.header, unconnected.header]);
        chain.connect_range(102, std::slice::from_ref(&unindexed));
        chain.flush();

        let (plain, indexed) = servers_with_and_without_txindex(&chain);
        let call = |server: &super::Server, txid, verbosity, block_hash| {
            let body = format!(
                r#"{{"jsonrpc":"2.0","id":1,"method":"getrawtransaction","params":["{}",{verbosity},"{}"]}}"#,
                crate::chain::hash_display(txid),
                crate::chain::hash_display(block_hash),
            );
            storage.disk().reads = Default::default();
            let reply = ok_json(post(server, Some(&basic_auth(server)), &body));
            (reply, storage.disk().reads)
        };
        let error = |reply: &crate::json::Value| {
            let error = field(reply, "error");
            (
                field(error, "code").as_i64().unwrap(),
                String::from(field(error, "message").as_str().unwrap()),
            )
        };
        let missing = (
            super::RPC_INVALID_ADDRESS_OR_KEY,
            String::from("No such transaction found in the provided block."),
        );
        let unreadable = (
            super::RPC_INTERNAL_ERROR,
            String::from("Block data could not be read"),
        );

        let tip_hash = tip.header.hash();
        let transactions = tip.transactions.as_ref().unwrap();
        let [parent, child] = transactions.rest.as_slice() else {
            panic!("the block has two spends");
        };
        assert!(transactions.first.has_witness());
        assert!(!parent.has_witness());
        assert!(child.has_witness());
        let coinbase_of =
            |block: &crate::block::Block| block.transactions.as_ref().unwrap().first.clone();
        let last = coinbase_of(&unindexed);
        for (transaction, block_hash) in [
            (&transactions.first, tip_hash),
            (parent, tip_hash),
            (child, tip_hash),
            (&last, unindexed.header.hash()),
        ] {
            let mut raw = Vec::new();
            crate::serialize::Encode::encode(transaction, &mut raw);
            let hex = super::hex_lower(&raw);
            let txid = transaction.txid();
            for verbosity in [0, 1] {
                let (reply, reads) = call(&indexed, txid, verbosity, block_hash);
                let result = field(&reply, "result");
                if verbosity == 0 {
                    assert_eq!(result.as_str(), Some(hex.as_str()));
                } else {
                    assert_eq!(field(result, "hex").as_str(), Some(hex.as_str()));
                    assert_eq!(field(result, "in_active_chain").as_bool(), Some(true));
                }
                let (plain_reply, plain_reads) = call(&plain, txid, verbosity, block_hash);
                assert_eq!(reply, plain_reply);
                assert_eq!(
                    reads.block_sectors < plain_reads.block_sectors,
                    block_hash == tip_hash,
                );
            }
        }

        let target = super::ReplyTarget::Encode {
            envelope: super::ReplyEnvelope::raw_result(),
            bytes_max: usize::MAX,
        };
        let hashes = chain
            .block_on(chain.handle.read_indexed_transaction_in_block(
                tip_hash,
                child.txid(),
                (),
                move |indexed| {
                    let source = super::TransactionSource::Explicit;
                    let verbosity = super::Verbosity::Json;
                    super::encode_indexed_transaction(&indexed, source, verbosity, &target)
                        .unwrap();
                    crate::transaction::txid_hashes()
                },
            ))
            .unwrap();
        assert_eq!(hashes, crate::chain::BlockTransactionLookup::Found(1));

        let unknown = bitcoin_hashes::sha256d::Hash::from_byte_array([0x11; 32]);
        let mut same_prefix = child.txid().to_byte_array();
        same_prefix[31] ^= 1;
        let same_prefix = bitcoin_hashes::sha256d::Hash::from_byte_array(same_prefix);
        let genesis_hash = network.genesis().hash();
        for (txid, block_hash, expected, block_reads) in [
            (coinbase_of(&blocks[0]).txid(), tip_hash, missing.clone(), 0),
            (child.txid(), blocks[0].header.hash(), missing.clone(), 0),
            (unknown, tip_hash, missing.clone(), 0),
            (unknown, genesis_hash, missing.clone(), 0),
            (same_prefix, tip_hash, missing.clone(), 2),
            (unknown, unindexed.header.hash(), missing.clone(), 1),
            (
                child.txid(),
                unknown,
                (
                    super::RPC_INVALID_ADDRESS_OR_KEY,
                    String::from("Block not found"),
                ),
                0,
            ),
            (
                child.txid(),
                unconnected.header.hash(),
                (
                    super::RPC_MISC_ERROR,
                    String::from("Block not available (not stored)"),
                ),
                0,
            ),
        ] {
            for verbosity in [0, 1] {
                let (reply, reads) = call(&indexed, txid, verbosity, block_hash);
                assert_eq!(error(&reply), expected);
                assert_eq!(reads.block_calls, block_reads);
                assert_eq!(reply, call(&plain, txid, verbosity, block_hash).0);
            }
        }

        let healthy = call(&indexed, child.txid(), 1, tip_hash).0;
        let mut raw_parent = Vec::new();
        crate::serialize::Encode::encode(parent, &mut raw_parent);
        {
            let mut disk = storage.disk();
            let file = crate::storage::FileId::BlockSegment(0);
            let start = disk
                .durable_bytes(file)
                .windows(raw_parent.len())
                .position(|window| window == raw_parent)
                .unwrap();
            disk.corrupt_bit(file, start + raw_parent.len() / 2, 0);
        }
        assert_eq!(call(&indexed, child.txid(), 1, tip_hash).0, healthy);
        assert_eq!(error(&call(&indexed, unknown, 1, tip_hash).0), missing);
        assert_eq!(
            error(&call(&indexed, parent.txid(), 1, tip_hash).0),
            unreadable
        );
        for txid in [child.txid(), unknown, parent.txid()] {
            assert_eq!(error(&call(&plain, txid, 1, tip_hash).0), unreadable);
        }
    }

    #[test]
    fn getrawtransaction_with_a_block_hash_and_no_datadir_reads_only_the_genesis_block() {
        let network = crate::chainparams::Network::Regtest;
        let mut chain = crate::chain::Chain::new(network);
        let (block_1, _) = connect_regtest_block_1(&mut chain, network);
        let chain = crate::chain_owner::test_support::TestChain::from_chain(chain);
        let (plain, indexed) = servers_with_and_without_txindex(&chain);
        let txid = block_1.transactions.as_ref().unwrap().first.txid();
        for (block_hash, code, message) in [
            (
                block_1.header.hash(),
                super::RPC_MISC_ERROR,
                "Block not available (no datadir)",
            ),
            (
                network.genesis().hash(),
                super::RPC_INVALID_ADDRESS_OR_KEY,
                "No such transaction found in the provided block.",
            ),
        ] {
            let body = format!(
                r#"{{"jsonrpc":"2.0","id":1,"method":"getrawtransaction","params":["{}",false,"{}"]}}"#,
                crate::chain::hash_display(txid),
                crate::chain::hash_display(block_hash),
            );
            for server in [&plain, &indexed] {
                let reply = ok_json(post(server, Some(&basic_auth(server)), &body));
                let error = field(&reply, "error");
                assert_eq!(field(error, "code").as_i64(), Some(code));
                assert_eq!(field(error, "message").as_str(), Some(message));
            }
        }
    }

    async fn hold_at_corrupt_read(
        gated: &GatedIndexedStorage,
        mut read: std::pin::Pin<&mut impl Future>,
    ) {
        gated.arm(true);
        let gate = gated.clone();
        let mut in_flight = tokio::task::spawn_blocking(move || gate.wait_in_flight(1));
        std::future::poll_fn(|context| {
            assert!(read.as_mut().poll(context).is_pending());
            std::pin::Pin::new(&mut in_flight).poll(context)
        })
        .await
        .unwrap();
    }

    #[test]
    fn an_indexed_block_lookup_retries_a_stale_read_and_leaves_a_corrupt_index_to_the_block() {
        use crate::chain::BlockTransactionLookup;
        let IndexedGateFixture {
            gated,
            block_1,
            indexes,
            owner,
            handle,
            rt,
            server,
            auth,
            expected_filter_hex: _,
            expected_tx_hex,
        } = open_indexed_gate("indexed-block-lookup");
        let block = |prev, height, tag| {
            crate::submission::support::block_on(prev, height, tag, 0, Vec::new())
        };
        let block_2a = block(block_1.header, 2, 1);
        let block_2b = block(block_1.header, 2, 2);
        let block_3b = block(block_2b.header, 3, 2);
        let coinbase =
            |block: &crate::block::Block| block.transactions.as_ref().unwrap().first.txid();
        let (hash_1, txid_1) = (block_1.header.hash(), coinbase(&block_1));
        let (hash_2a, txid_2a) = (block_2a.header.hash(), coinbase(&block_2a));

        rt.block_on(async {
            let mut runner = crate::index::IndexRunner::open_handle(handle.clone(), indexes)
                .await
                .unwrap();
            let lookup = |block_hash, txid| {
                let handle = handle.clone();
                Box::pin(async move {
                    handle
                        .read_indexed_transaction_in_block(block_hash, txid, (), |indexed| {
                            indexed.stored.block_hash
                        })
                        .await
                        .unwrap()
                })
            };
            let connect = async |headers: &[crate::block::BlockHeader]| {
                handle
                    .extend_on_locator(
                        crate::fixtures::headers_batch(headers),
                        crate::fixtures::CLOCK,
                        crate::pow::Work::ZERO,
                    )
                    .await
                    .unwrap()
                    .unwrap();
            };

            let mut read = lookup(hash_1, txid_1);
            hold_at_corrupt_read(&gated, read.as_mut()).await;
            connect(&[block_2a.header]).await;
            handle
                .connect_range(2, std::slice::from_ref(&block_2a))
                .await;
            runner.run_all_to_height(indexes, 2).await;
            handle.flush().await.unwrap().unwrap();
            gated.release();
            assert_eq!(read.await, BlockTransactionLookup::Found(hash_1));

            let mut read = lookup(hash_1, txid_1);
            hold_at_corrupt_read(&gated, read.as_mut()).await;
            gated.release();
            assert_eq!(read.await, BlockTransactionLookup::Unavailable);

            let body = format!(
                r#"{{"jsonrpc":"2.0","id":1,"method":"getrawtransaction","params":["{}",0,"{}"]}}"#,
                crate::chain::hash_display(txid_1),
                crate::chain::hash_display(hash_1),
            );
            let request = crate::http::Request {
                method: "POST",
                target: "/",
                authorization: Some(&auth),
                body: body.as_bytes(),
            };
            let slots_max = u32::try_from(super::BLOCK_READ_CONCURRENCY_MAX).unwrap();
            let slots = std::sync::Arc::clone(&server.block_reads);
            let other_reads = slots.acquire_many(slots_max - 1).await.unwrap();
            let mut read = Box::pin(answered(&server, request));
            hold_at_corrupt_read(&gated, read.as_mut()).await;
            let mut queued = Box::pin(slots.acquire());
            std::future::poll_fn(|context| {
                assert!(queued.as_mut().poll(context).is_pending());
                std::task::Poll::Ready(())
            })
            .await;
            gated.release();
            let reply = tokio::time::timeout(READ_GATE_TIMEOUT, read)
                .await
                .expect("the block read keeps the slot of the index read");
            assert_eq!(
                field(&ok_json(reply), "result").as_str(),
                Some(expected_tx_hex.as_str())
            );
            drop(queued.await.unwrap());
            drop(other_reads);
            assert_eq!(
                server.block_reads.available_permits(),
                super::BLOCK_READ_CONCURRENCY_MAX
            );

            let mut read = lookup(hash_2a, txid_2a);
            hold_at_corrupt_read(&gated, read.as_mut()).await;
            connect(&[block_2b.header, block_3b.header]).await;
            handle.connect_range(2, &[block_2b, block_3b]).await;
            gated.release();
            assert_eq!(read.await, BlockTransactionLookup::Unavailable);
            owner.shutdown().await.unwrap();
        });
    }

    #[test]
    #[ignore]
    fn benchmark_getrawtransaction_with_a_block_hash() {
        const SPENDS_COUNT: usize = 2_000;
        const ROUNDS: usize = 200;
        let dir = std::env::temp_dir().join(format!("elo-block-lookup-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let chain = crate::chain::Chain::open(
            crate::submission::support::NETWORK,
            &dir,
            crate::fixtures::CLOCK,
            crate::script_pool::ScriptPool::single_thread(),
        )
        .unwrap();
        let chain = crate::chain_owner::test_support::TestChain::from_chain(chain);
        let blocks = blocks_with_spends(SPENDS_COUNT, 300);
        let _runner = connect_and_index(&chain, &blocks);
        chain.flush();
        let (plain, indexed) = servers_with_and_without_txindex(&chain);
        let block = &blocks[blocks.len() - 1];
        let block_hash = crate::chain::hash_display(block.header.hash()).to_string();
        let transactions = &block.transactions.as_ref().unwrap().rest;
        let txid = |transaction: &crate::transaction::Transaction| {
            crate::chain::hash_display(transaction.txid()).to_string()
        };
        let elsewhere = txid(&blocks[0].transactions.as_ref().unwrap().first);
        let bytes_read = || {
            let io = std::fs::read_to_string("/proc/self/io").unwrap();
            let line = io.lines().find_map(|line| line.strip_prefix("rchar: "));
            line.unwrap().parse::<usize>().unwrap()
        };
        eprintln!(
            "block bytes={} transactions={}",
            block.size_with_witness(),
            transactions.len() + 1
        );
        for (server_name, server) in [("txindex", &indexed), ("no txindex", &plain)] {
            let auth = basic_auth(server);
            for (case, txid) in [
                ("early hit", txid(&transactions[1])),
                ("late hit", txid(&transactions[SPENDS_COUNT])),
                ("miss", elsewhere.clone()),
            ] {
                for verbosity in [0, 1] {
                    let body = format!(
                        r#"{{"jsonrpc":"2.0","id":1,"method":"getrawtransaction","params":["{txid}",{verbosity},"{block_hash}"]}}"#
                    );
                    let call = || ok_json(post(server, Some(&auth), &body));
                    assert_eq!(has_field(&call(), "error"), case == "miss");
                    let before = bytes_read();
                    call();
                    let bytes = bytes_read() - before;
                    let mut times: Vec<std::time::Duration> = (0..ROUNDS)
                        .map(|_| {
                            let start = std::time::Instant::now();
                            call();
                            start.elapsed()
                        })
                        .collect();
                    times.sort_unstable();
                    eprintln!(
                        "{server_name}, {case}, verbosity {verbosity}: min={:?} median={:?} bytes read={bytes}",
                        times[0],
                        times[ROUNDS / 2],
                    );
                }
            }
        }
        drop((plain, indexed, chain));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn execute_get_raw_transaction_streams_spans_and_matches_decode_exact_output() {
        let header = crate::chainparams::Network::Regtest.genesis();
        let coinbase = crate::transaction::Transaction::new(
            2,
            vec![crate::transaction::TxIn {
                previous_output: crate::transaction::OutPoint {
                    txid: bitcoin_hashes::sha256d::Hash::from_byte_array([0; 32]),
                    vout: u32::MAX,
                },
                script_sig: vec![0x01, 0x01],
                sequence: u32::MAX,
                witness: crate::transaction::Witness::default(),
            }],
            vec![crate::transaction::TxOut {
                value: 5_000_000_000,
                script_pubkey: vec![0x51],
            }],
            0,
        )
        .unwrap();
        let legacy = crate::transaction::Transaction::new(
            1,
            vec![
                crate::transaction::TxIn {
                    previous_output: crate::transaction::OutPoint {
                        txid: coinbase.txid(),
                        vout: 0,
                    },
                    script_sig: vec![0x01, 0x51],
                    sequence: 0xffff_fffe,
                    witness: crate::transaction::Witness::default(),
                },
                crate::transaction::TxIn {
                    previous_output: crate::transaction::OutPoint {
                        txid: bitcoin_hashes::sha256d::Hash::hash(b"prev"),
                        vout: 1,
                    },
                    script_sig: vec![0x52],
                    sequence: 0xffff_ffff,
                    witness: crate::transaction::Witness::default(),
                },
            ],
            vec![crate::transaction::TxOut {
                value: 1_000,
                script_pubkey: vec![0x51],
            }],
            10,
        )
        .unwrap();
        let mut witness_bytes = Vec::new();
        crate::serialize::write_compact_size(&mut witness_bytes, 2);
        crate::serialize::write_string(&mut witness_bytes, &[0xde, 0xad]);
        crate::serialize::write_string(&mut witness_bytes, &[0xbe, 0xef]);
        let mut witness_slice = witness_bytes.as_slice();
        let witness =
            <crate::transaction::Witness as crate::serialize::Decode>::decode(&mut witness_slice)
                .unwrap();
        let segwit = crate::transaction::Transaction::new(
            2,
            vec![
                crate::transaction::TxIn {
                    previous_output: crate::transaction::OutPoint {
                        txid: legacy.txid(),
                        vout: 0,
                    },
                    script_sig: Vec::new(),
                    sequence: 0xffff_fffd,
                    witness: crate::transaction::Witness::default(),
                },
                crate::transaction::TxIn {
                    previous_output: crate::transaction::OutPoint {
                        txid: coinbase.txid(),
                        vout: 0,
                    },
                    script_sig: vec![0x01, 0xaa],
                    sequence: 0xffff_fffe,
                    witness,
                },
            ],
            vec![crate::transaction::TxOut {
                value: 500,
                script_pubkey: vec![0x00, 0x14, 0x11, 0x22],
            }],
            42,
        )
        .unwrap();

        let txs = [coinbase, legacy, segwit];
        let mut raw_block = Vec::new();
        <crate::block::BlockHeader as crate::serialize::Encode>::encode(&header, &mut raw_block);
        crate::serialize::write_compact_size(&mut raw_block, txs.len());
        for tx in &txs {
            <crate::transaction::Transaction as crate::serialize::Encode>::encode(
                tx,
                &mut raw_block,
            );
        }

        let confirmations = std::num::NonZeroU64::new(5).unwrap();
        let info = crate::chain::HeaderInfo {
            header,
            hash: header.hash(),
            status: crate::chain::HeaderStatus::Connected {
                confirmations,
                tx_count: Some(std::num::NonZeroU32::new(3).unwrap()),
                next_hash: None,
            },
            height: 1,
            median_time: header.time,
            target: [0xff; 32],
            chain_work: crate::pow::Work::ZERO,
            prev_hash: Some(header.prev),
        };

        let raw_target = super::ReplyTarget::Encode {
            envelope: super::ReplyEnvelope::raw_result(),
            bytes_max: usize::MAX,
        };
        for (index, tx) in txs.iter().enumerate() {
            let txid = tx.txid();
            let mut expected_raw = Vec::new();
            <crate::transaction::Transaction as crate::serialize::Encode>::encode(
                tx,
                &mut expected_raw,
            );

            let hashes_before = crate::transaction::txid_hashes();
            let super::DispatchReply::Encoded(hex_encoded) =
                super::execute_get_raw_transaction_bytes(
                    &raw_block,
                    &info,
                    txid,
                    super::Verbosity::Hex,
                    &raw_target,
                )
                .unwrap()
            else {
                panic!("expected Encoded");
            };
            assert_eq!(crate::transaction::txid_hashes() - hashes_before, index + 1);
            let hex_val = crate::json::parse(hex_encoded.as_str().as_bytes()).unwrap();
            assert_eq!(
                hex_val.as_str(),
                Some(super::hex_lower(&expected_raw).as_str())
            );

            let hashes_before = crate::transaction::txid_hashes();
            let super::DispatchReply::Encoded(json_encoded) =
                super::execute_get_raw_transaction_bytes(
                    &raw_block,
                    &info,
                    txid,
                    super::Verbosity::Json,
                    &raw_target,
                )
                .unwrap()
            else {
                panic!("expected Encoded");
            };
            assert_eq!(crate::transaction::txid_hashes() - hashes_before, index + 1);
            let expected_json = super::transaction_json(
                &crate::transaction::HashedTransaction::new(tx.clone()),
                &expected_raw,
                Some(super::TransactionLocation {
                    source: super::TransactionSource::Explicit,
                    hash: info.hash,
                    time: info.header.time,
                    confirmations,
                }),
            );
            assert_eq!(json_encoded.as_str(), expected_json.to_json());
            let json_val = crate::json::parse(json_encoded.as_str().as_bytes()).unwrap();
            assert_eq!(field(&json_val, "in_active_chain").as_bool(), Some(true));
            assert_eq!(
                field(&json_val, "txid").as_str(),
                Some(crate::chain::hash_display(txid).to_string().as_str())
            );
            assert_eq!(
                field(&json_val, "hash").as_str(),
                Some(crate::chain::hash_display(tx.wtxid()).to_string().as_str())
            );
        }

        let missing = bitcoin_hashes::sha256d::Hash::hash(b"not-in-block");
        let super::DispatchError::Rpc(missing_err) = super::execute_get_raw_transaction_bytes(
            &raw_block,
            &info,
            missing,
            super::Verbosity::Hex,
            &raw_target,
        )
        .unwrap_err() else {
            panic!("expected RpcError");
        };
        assert_eq!(missing_err.code, super::RPC_INVALID_ADDRESS_OR_KEY);
        assert_eq!(
            missing_err.message,
            "No such transaction found in the provided block."
        );

        let mut empty_block = Vec::new();
        <crate::block::BlockHeader as crate::serialize::Encode>::encode(&header, &mut empty_block);
        crate::serialize::write_compact_size(&mut empty_block, 0);
        let super::DispatchError::Rpc(empty_err) = super::execute_get_raw_transaction_bytes(
            &empty_block,
            &info,
            missing,
            super::Verbosity::Hex,
            &raw_target,
        )
        .unwrap_err() else {
            panic!("expected RpcError");
        };
        assert_eq!(empty_err.code, super::RPC_INTERNAL_ERROR);
        assert_eq!(empty_err.message, "Block data has no transactions");

        let mut with_trailing = raw_block.clone();
        with_trailing.push(0x00);
        let super::DispatchReply::Encoded(early_exit) = super::execute_get_raw_transaction_bytes(
            &with_trailing,
            &info,
            txs[0].txid(),
            super::Verbosity::Hex,
            &raw_target,
        )
        .unwrap() else {
            panic!("expected Encoded");
        };
        let mut first_raw = Vec::new();
        crate::serialize::Encode::encode(&txs[0], &mut first_raw);
        assert_eq!(
            crate::json::parse(early_exit.as_str().as_bytes())
                .unwrap()
                .as_str(),
            Some(super::hex_lower(&first_raw).as_str())
        );
        let super::DispatchError::Rpc(trailing_err) = super::execute_get_raw_transaction_bytes(
            &with_trailing,
            &info,
            missing,
            super::Verbosity::Hex,
            &raw_target,
        )
        .unwrap_err() else {
            panic!("expected RpcError");
        };
        assert_eq!(trailing_err.code, super::RPC_INTERNAL_ERROR);
        assert_eq!(trailing_err.message, "Block data could not be decoded");

        let mut invalid_flags_block = Vec::new();
        <crate::block::BlockHeader as crate::serialize::Encode>::encode(
            &header,
            &mut invalid_flags_block,
        );
        crate::serialize::write_compact_size(&mut invalid_flags_block, 1);
        invalid_flags_block.extend_from_slice(&[0x02, 0x00, 0x00, 0x00, 0x00, 0x02, 0x01]);
        invalid_flags_block.extend_from_slice(&[0xaa; 32]);
        invalid_flags_block
            .extend_from_slice(&[0x00, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff]);
        invalid_flags_block
            .extend_from_slice(&[0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]);
        invalid_flags_block.extend_from_slice(&[0x01, 0x01, 0xaa, 0x00, 0x00, 0x00, 0x00]);
        let super::DispatchError::Rpc(invalid_flags_err) =
            super::execute_get_raw_transaction_bytes(
                &invalid_flags_block,
                &info,
                missing,
                super::Verbosity::Hex,
                &raw_target,
            )
            .unwrap_err()
        else {
            panic!("expected RpcError");
        };
        assert_eq!(invalid_flags_err.code, super::RPC_INTERNAL_ERROR);
        assert_eq!(invalid_flags_err.message, "Block data could not be decoded");

        let mut superfluous_witness_block = Vec::new();
        <crate::block::BlockHeader as crate::serialize::Encode>::encode(
            &header,
            &mut superfluous_witness_block,
        );
        crate::serialize::write_compact_size(&mut superfluous_witness_block, 1);
        superfluous_witness_block.extend_from_slice(&[0x02, 0x00, 0x00, 0x00, 0x00, 0x01, 0x01]);
        superfluous_witness_block.extend_from_slice(&[0xaa; 32]);
        superfluous_witness_block
            .extend_from_slice(&[0x00, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff]);
        superfluous_witness_block
            .extend_from_slice(&[0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]);
        superfluous_witness_block.extend_from_slice(&[0x00, 0x00, 0x00, 0x00, 0x00]);
        let super::DispatchError::Rpc(superfluous_err) = super::execute_get_raw_transaction_bytes(
            &superfluous_witness_block,
            &info,
            missing,
            super::Verbosity::Hex,
            &raw_target,
        )
        .unwrap_err() else {
            panic!("expected RpcError");
        };
        assert_eq!(superfluous_err.code, super::RPC_INTERNAL_ERROR);
        assert_eq!(superfluous_err.message, "Block data could not be decoded");
    }

    #[test]
    fn execute_get_block_bytes_renders_the_block_and_reports_each_mismatch() {
        fn connected(header: crate::block::BlockHeader, tx_count: u32) -> crate::chain::HeaderInfo {
            crate::chain::HeaderInfo {
                header,
                hash: header.hash(),
                status: crate::chain::HeaderStatus::Connected {
                    confirmations: std::num::NonZeroU64::new(5).unwrap(),
                    tx_count: Some(std::num::NonZeroU32::new(tx_count).unwrap()),
                    next_hash: None,
                },
                height: 103,
                median_time: header.time,
                target: [0xff; 32],
                chain_work: crate::pow::Work::ZERO,
                prev_hash: Some(header.prev),
            }
        }

        let target = super::ReplyTarget::Encode {
            envelope: super::ReplyEnvelope::raw_result(),
            bytes_max: usize::MAX,
        };
        let render = |raw: &[u8], info, verbosity| {
            let super::DispatchReply::Encoded(encoded) =
                super::execute_get_block_bytes(raw, info, verbosity, &target).unwrap()
            else {
                panic!("expected Encoded");
            };
            encoded.as_str().to_owned()
        };

        let raw = crate::fixtures::hex(crate::fixtures::REGTEST_BLOCK_103);
        let block = crate::block::Block::decode_exact(&raw).unwrap();
        let transactions = block.transactions.as_ref().unwrap();
        let info = connected(block.header, u32::try_from(transactions.len()).unwrap());
        assert_eq!(
            render(&raw, info, super::Verbosity::Json),
            concat!(
                r#"{"hash":"2e1b26f32330298af67653f3e37c35937b07ebf828864abeb68456eef3acdc31","#,
                r#""confirmations":5,"#,
                r#""height":103,"#,
                r#""version":536870912,"#,
                r#""versionHex":"20000000","#,
                r#""merkleroot":"25b82fa865e2a4c134b60c5d4d5c15b00fc0f544b083e29840eb4cec44b8ec8e","#,
                r#""time":1795564087,"#,
                r#""mediantime":1795564087,"#,
                r#""nonce":1,"#,
                r#""bits":"207fffff","#,
                r#""target":"ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff","#,
                r#""difficulty":4.656542373906925e-10,"#,
                r#""chainwork":"0000000000000000000000000000000000000000000000000000000000000000","#,
                r#""nTx":3,"#,
                r#""previousblockhash":"4a7b08332755aa5955c301b9b2c3b562cc4fc92d5cb5bca51fd0cdea010a05bf","#,
                r#""strippedsize":486,"#,
                r#""size":631,"#,
                r#""weight":2089,"#,
                r#""coinbase_tx":{"version":2,"#,
                r#""locktime":102,"#,
                r#""sequence":4294967294,"#,
                r#""coinbase":"016700","#,
                r#""witness":"0000000000000000000000000000000000000000000000000000000000000000"},"#,
                r#""tx":["efce6cee0fd4dd9f3542a8e7b1cbac943d87d22383a6a0ab358025cb2ad85927","#,
                r#""85cd22b7b5402a07a3b0cb8e4e5ea71a315e5a3c6b519cd03cf586c8b40a87f2","#,
                r#""a041d4b35c28a2577a728ae1f7300ec3cd7d35e0fcba70850a2e7ce223942176"]}"#,
            )
        );
        assert_eq!(
            render(&raw, info, super::Verbosity::Hex),
            format!("\"{}\"", super::hex_lower(&raw))
        );
        for verbosity in [super::Verbosity::Json, super::Verbosity::Hex] {
            assert!(matches!(
                super::execute_get_block_bytes(&raw, info, verbosity, &super::ReplyTarget::Omit),
                Ok(super::DispatchReply::Omitted)
            ));
        }

        let genesis = crate::chainparams::Network::Regtest.genesis_block_bytes();
        let genesis_info = connected(crate::chainparams::Network::Regtest.genesis(), 1);
        let genesis_json =
            crate::json::parse(render(&genesis, genesis_info, super::Verbosity::Json).as_bytes())
                .unwrap();
        let crate::json::Value::Object(coinbase_fields) = field(&genesis_json, "coinbase_tx")
        else {
            panic!("coinbase_tx is not an object");
        };
        assert!(coinbase_fields.iter().all(|(name, _)| name != "witness"));

        let mut empty = block.header.to_bytes().to_vec();
        crate::serialize::write_compact_size(&mut empty, 0);
        let mut no_coinbase = block.header.to_bytes().to_vec();
        crate::serialize::write_compact_size(&mut no_coinbase, 1);
        <crate::transaction::Transaction as crate::serialize::Encode>::encode(
            &transactions.rest[0],
            &mut no_coinbase,
        );
        let mut other_hash = info;
        other_hash.hash = bitcoin_hashes::sha256d::Hash::hash(b"other");
        for (raw, info, message) in [
            (
                &raw[..raw.len() - 1],
                other_hash,
                "Block data could not be decoded",
            ),
            (&raw[..], other_hash, "Block data hash mismatch"),
            (&empty[..], other_hash, "Block data hash mismatch"),
            (&empty[..], info, "Block data has no transactions"),
            (&no_coinbase[..], info, "Block data has no coinbase input"),
            (
                &raw[..],
                connected(block.header, 99),
                "Block data transaction count mismatch",
            ),
        ] {
            let super::DispatchError::Rpc(error) =
                super::execute_get_block_bytes(raw, info, super::Verbosity::Json, &target)
                    .unwrap_err()
            else {
                panic!("expected RpcError");
            };
            assert_eq!(
                error,
                super::RpcError::new(super::RPC_INTERNAL_ERROR, message)
            );
        }
    }

    #[test]
    fn string_and_hash_param_helpers_handle_missing_null_and_wrong_types() {
        let string_value = crate::json::Value::String(String::from("hello"));
        let empty_value = crate::json::Value::String(String::new());
        let null_value = crate::json::Value::Null;
        let missing = |message: &str| super::RpcError::new(super::RPC_MISC_ERROR, message);
        let invalid = |message: &str| super::RpcError::new(super::RPC_INVALID_PARAMETER, message);
        let type_error = || {
            super::RpcError::new(
                super::RPC_TYPE_ERROR,
                "JSON value is not a string as expected",
            )
        };

        assert_eq!(
            super::require_str_param(None, "blockhash"),
            Err(missing("Missing parameter: blockhash"))
        );
        assert_eq!(
            super::require_str_param(Some(&null_value), "blockhash"),
            Err(type_error())
        );
        for wrong in [
            crate::json::Value::Bool(true),
            crate::json::Value::unsigned(7),
            crate::json::Value::Array(Vec::new()),
            crate::json::Value::Object(Vec::new()),
        ] {
            assert_eq!(
                super::require_str_param(Some(&wrong), "txid"),
                Err(type_error())
            );
            assert_eq!(super::optional_str_param(Some(&wrong)), Err(type_error()));
        }
        assert_eq!(
            super::require_str_param(Some(&string_value), "blockhash"),
            Ok("hello")
        );
        assert_eq!(
            super::require_str_param(Some(&empty_value), "blockhash"),
            Ok("")
        );

        assert_eq!(super::optional_str_param(None), Ok(None));
        assert_eq!(super::optional_str_param(Some(&null_value)), Ok(None));
        assert_eq!(
            super::optional_str_param(Some(&string_value)),
            Ok(Some("hello"))
        );
        assert_eq!(super::optional_str_param(Some(&empty_value)), Ok(Some("")));

        let valid_hash_value = crate::json::Value::String(format!("{}01", "00".repeat(31)));
        let short_hash_value = crate::json::Value::String(String::from("abcd"));
        let non_hex_value = crate::json::Value::String("g".repeat(64));
        let mut valid_hash_bytes = [0_u8; 32];
        valid_hash_bytes[0] = 1;

        assert_eq!(
            super::require_hash_param(None, "txid"),
            Err(missing("Missing parameter: txid"))
        );
        assert_eq!(
            super::require_hash_param(Some(&null_value), "blockhash"),
            Err(type_error())
        );
        assert_eq!(
            super::require_hash_param(Some(&short_hash_value), "txid"),
            Err(invalid("txid must be of length 64 (not 4)"))
        );
        assert_eq!(
            super::require_hash_param(Some(&non_hex_value), "blockhash"),
            Err(invalid("blockhash must be hexadecimal string"))
        );
        assert_eq!(
            super::require_hash_param(Some(&valid_hash_value), "blockhash"),
            Ok(bitcoin_hashes::sha256d::Hash::from_byte_array(
                valid_hash_bytes
            ))
        );
    }

    #[test]
    fn rpc_handlers_return_exact_param_errors_and_block_header_help_text() {
        let path = temp_cookie("param_helpers");
        let chain =
            crate::chain_owner::test_support::TestChain::new(crate::chainparams::Network::Regtest);
        let server = start_server(&chain, path).unwrap();
        let auth = format!(
            "Basic {}",
            encode_base64(cookie_credentials(&server).as_bytes())
        );
        let call = |body: &str| ok_json(post(&server, Some(&auth), body));

        let error_cases = [
            (
                r#"{"jsonrpc":"2.0","id":1,"method":"getblock","params":[]}"#,
                super::RPC_MISC_ERROR,
                "Missing parameter: blockhash",
            ),
            (
                r#"{"jsonrpc":"2.0","id":2,"method":"getblock","params":[null]}"#,
                super::RPC_TYPE_ERROR,
                "JSON value is not a string as expected",
            ),
            (
                r#"{"jsonrpc":"2.0","id":3,"method":"getblock","params":[123]}"#,
                super::RPC_TYPE_ERROR,
                "JSON value is not a string as expected",
            ),
            (
                r#"{"jsonrpc":"2.0","id":4,"method":"getblockheader","params":[]}"#,
                super::RPC_MISC_ERROR,
                "Missing parameter: blockhash",
            ),
            (
                r#"{"jsonrpc":"2.0","id":5,"method":"getblockheader","params":[null]}"#,
                super::RPC_TYPE_ERROR,
                "JSON value is not a string as expected",
            ),
            (
                r#"{"jsonrpc":"2.0","id":6,"method":"getblockheader","params":[false]}"#,
                super::RPC_TYPE_ERROR,
                "JSON value is not a string as expected",
            ),
            (
                r#"{"jsonrpc":"2.0","id":7,"method":"getindexinfo","params":[42]}"#,
                super::RPC_TYPE_ERROR,
                "JSON value is not a string as expected",
            ),
            (
                r#"{"jsonrpc":"2.0","id":8,"method":"getblockfilter","params":[]}"#,
                super::RPC_MISC_ERROR,
                "Missing parameter: blockhash",
            ),
            (
                r#"{"jsonrpc":"2.0","id":9,"method":"getblockfilter","params":[null]}"#,
                super::RPC_TYPE_ERROR,
                "JSON value is not a string as expected",
            ),
            (
                r#"{"jsonrpc":"2.0","id":10,"method":"getblockfilter","params":["0000000000000000000000000000000000000000000000000000000000000001",123]}"#,
                super::RPC_TYPE_ERROR,
                "JSON value is not a string as expected",
            ),
            (
                r#"{"jsonrpc":"2.0","id":11,"method":"getrawtransaction","params":[]}"#,
                super::RPC_MISC_ERROR,
                "Missing parameter: txid",
            ),
            (
                r#"{"jsonrpc":"2.0","id":12,"method":"getrawtransaction","params":[null]}"#,
                super::RPC_TYPE_ERROR,
                "JSON value is not a string as expected",
            ),
            (
                r#"{"jsonrpc":"2.0","id":13,"method":"getrawtransaction","params":["0000000000000000000000000000000000000000000000000000000000000001",false,123]}"#,
                super::RPC_TYPE_ERROR,
                "JSON value is not a string as expected",
            ),
            (
                r#"{"jsonrpc":"2.0","id":14,"method":"help","params":[123]}"#,
                super::RPC_TYPE_ERROR,
                "JSON value is not a string as expected",
            ),
        ];
        for (request, expected_code, expected_message) in error_cases {
            let response = call(request);
            let error = field(&response, "error");
            assert_eq!(
                field(error, "code").as_i64(),
                Some(expected_code),
                "{request}"
            );
            assert_eq!(
                field(error, "message").as_str(),
                Some(expected_message),
                "{request}"
            );
        }

        for (request, expected_digest) in [
            (
                r#"{"jsonrpc":"2.0","id":15,"method":"help","params":["getblock"]}"#,
                "174107d13f48289c5d4ddd3042ca97b684e76fb67e2e23f9318c63e5cd1b2c6e",
            ),
            (
                r#"{"jsonrpc":"2.0","id":16,"method":"help","params":["getblockheader"]}"#,
                "b57779d133cb77e7bcfb29809444fb08abaa1d5ca6f145e44896adcfae0ffd22",
            ),
        ] {
            let response = call(request);
            let help_text = field(&response, "result").as_str().unwrap();
            let digest = bitcoin_hashes::sha256::Hash::hash(help_text.as_bytes());
            assert_eq!(
                super::hex_lower(digest.as_byte_array()),
                expected_digest,
                "{help_text}"
            );
        }
    }

    #[test]
    fn offloaded_rpcs_preserve_exact_wire_json_capacity_and_batch_limits() {
        let regtest = crate::chainparams::Network::Regtest;
        let genesis = regtest.genesis();
        let storage = crate::storage::test_support::SharedSimStorage::new(
            crate::storage::test_support::SimDisk::new(),
        );
        let mut chain = crate::chain::Chain::open_with_storage(
            regtest,
            Box::new(storage),
            crate::fixtures::CLOCK,
        )
        .unwrap();

        let mut script_sig = crate::block::encode_bip34_height(std::num::NonZeroUsize::MIN)
            .as_slice()
            .to_vec();
        script_sig.push(0x01);
        let mut padding_script = vec![0x6a];
        padding_script.resize(4_096, 0x5a);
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
            vec![
                crate::transaction::TxOut {
                    value: 5_000_000_000,
                    script_pubkey: vec![0x51],
                },
                crate::transaction::TxOut {
                    value: 0,
                    script_pubkey: padding_script,
                },
            ],
            0,
        )
        .unwrap();
        let header = crate::pow::mined_for_regtest(crate::block::BlockHeader {
            version: crate::fixtures::HEADER_VERSION,
            prev: genesis.hash(),
            merkle_root: coinbase.txid().to_byte_array(),
            time: genesis.time + 10,
            ..genesis
        });
        chain
            .extend(
                crate::fixtures::headers_batch(&[header]),
                crate::fixtures::CLOCK,
            )
            .unwrap();
        let (block, checked, raw) = build_checked_raw_block(
            &chain,
            1,
            genesis.hash(),
            genesis.time + 10,
            coinbase.clone(),
            Vec::new(),
        );
        chain.connect_blocks(&checked, &[]).unwrap();

        let block_hash = crate::chain::hash_display(block.header.hash()).to_string();
        let txid_hex = crate::chain::hash_display(coinbase.txid()).to_string();
        let expected_block_hex = super::hex_lower(&raw);
        let mut raw_tx = Vec::new();
        <crate::transaction::Transaction as crate::serialize::Encode>::encode(
            &coinbase,
            &mut raw_tx,
        );
        let expected_tx_hex = super::hex_lower(&raw_tx);

        let chain = crate::chain_owner::test_support::TestChain::from_chain(chain);
        let server = start_server(&chain, temp_cookie("offloaded-rpcs")).unwrap();

        let parse_object = |text: &str| {
            let mut value = crate::json::parse(text.as_bytes()).unwrap();
            match &mut value {
                crate::json::Value::Object(entries) => std::mem::take(entries),
                _ => panic!("expected object"),
            }
        };
        let parse_array = |text: &str| {
            let mut value = crate::json::parse(text.as_bytes()).unwrap();
            match &mut value {
                crate::json::Value::Array(items) => std::mem::take(items),
                _ => panic!("expected array"),
            }
        };

        let runtime = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        runtime.block_on(async {
            let v2_hex_req = format!(
                r#"{{"jsonrpc":"2.0","id":1,"method":"getblock","params":["{block_hash}",0]}}"#
            );
            let crate::http::Response::Ok { body: v2_hex_body, .. } =
                singleton(&server, parse_object(&v2_hex_req)).await
            else {
                panic!("expected Ok");
            };
            let expected_v2_hex =
                format!("{{\"jsonrpc\":\"2.0\",\"result\":\"{expected_block_hex}\",\"id\":1}}\n");
            assert_eq!(v2_hex_body, expected_v2_hex);
            assert_eq!(v2_hex_body.capacity(), v2_hex_body.len());

            let v1_hex_req =
                format!(r#"{{"id":"a","method":"getblock","params":["{block_hash}",0]}}"#);
            let crate::http::Response::Ok { body: v1_hex_body, .. } =
                singleton(&server, parse_object(&v1_hex_req)).await
            else {
                panic!("expected Ok");
            };
            let expected_v1_hex = format!(
                "{{\"result\":\"{expected_block_hex}\",\"error\":null,\"id\":\"a\"}}\n"
            );
            assert_eq!(v1_hex_body, expected_v1_hex);
            assert_eq!(v1_hex_body.capacity(), v1_hex_body.len());

            let v2_json_req = format!(
                r#"{{"jsonrpc":"2.0","id":2,"method":"getblock","params":["{block_hash}",1]}}"#
            );
            let crate::http::Response::Ok {
                body: v2_json_body, ..
            } = singleton(&server, parse_object(&v2_json_req)).await
            else {
                panic!("expected Ok");
            };
            let v2_json_parsed = crate::json::parse(v2_json_body.as_bytes()).unwrap();
            let result_obj = field(&v2_json_parsed, "result");
            let expected_v2_json = format!(
                "{{\"jsonrpc\":\"2.0\",\"result\":{},\"id\":2}}\n",
                result_obj.to_json()
            );
            assert_eq!(v2_json_body, expected_v2_json);
            assert_eq!(field(result_obj, "tx").to_json(), format!("[\"{txid_hex}\"]"));

            let tx_hex_req = format!(
                r#"{{"jsonrpc":"2.0","id":3,"method":"getrawtransaction","params":["{txid_hex}",false,"{block_hash}"]}}"#
            );
            let crate::http::Response::Ok {
                body: tx_hex_body, ..
            } = singleton(&server, parse_object(&tx_hex_req)).await
            else {
                panic!("expected Ok");
            };
            let expected_tx_hex_line =
                format!("{{\"jsonrpc\":\"2.0\",\"result\":\"{expected_tx_hex}\",\"id\":3}}\n");
            assert_eq!(tx_hex_body, expected_tx_hex_line);
            assert_eq!(tx_hex_body.capacity(), tx_hex_body.len());

            let tx_json_req = format!(
                r#"{{"jsonrpc":"2.0","id":4,"method":"getrawtransaction","params":["{txid_hex}",true,"{block_hash}"]}}"#
            );
            let crate::http::Response::Ok {
                body: tx_json_body, ..
            } = singleton(&server, parse_object(&tx_json_req)).await
            else {
                panic!("expected Ok");
            };
            let tx_json_parsed = crate::json::parse(tx_json_body.as_bytes()).unwrap();
            let tx_result_obj = field(&tx_json_parsed, "result");
            assert_eq!(
                tx_json_body,
                format!(
                    "{{\"jsonrpc\":\"2.0\",\"result\":{},\"id\":4}}\n",
                    tx_result_obj.to_json()
                )
            );

            let notif_req =
                format!(r#"{{"jsonrpc":"2.0","method":"getblock","params":["{block_hash}",0]}}"#);
            assert_eq!(
                singleton(&server, parse_object(&notif_req)).await,
                crate::http::Response::NoContent
            );

            let batch_req = format!(
                "[{v2_hex_req},{v2_json_req},{tx_hex_req},{tx_json_req},{notif_req}]"
            );
            let expected_batch = format!(
                "[{},{},{},{}]\n",
                v2_hex_body.trim_end_matches('\n'),
                v2_json_body.trim_end_matches('\n'),
                tx_hex_body.trim_end_matches('\n'),
                tx_json_body.trim_end_matches('\n'),
            );
            assert!(expected_batch.len() > super::BATCH_JOIN_OFFLOAD_BYTES);
            let crate::http::Response::Ok {
                body: batch_body, ..
            } = server
                .handle_batch_with_limit(parse_array(&batch_req), expected_batch.len())
                .await
            else {
                panic!("expected Ok batch at exact limit");
            };
            assert_eq!(batch_body, expected_batch);
            assert_eq!(batch_body.capacity(), expected_batch.len());

            let over = server
                .handle_batch_with_limit(parse_array(&batch_req), expected_batch.len() - 1)
                .await;
            match over {
                crate::http::Response::JsonError { status, body } => {
                    assert_eq!(status, crate::http::ErrorStatus::BadRequest);
                    let parsed = crate::json::parse(body.as_bytes()).unwrap();
                    assert_eq!(
                        field(field(&parsed, "error"), "message").as_str(),
                        Some(
                            format!(
                                "Batch response too large (maximum {} bytes)",
                                expected_batch.len() - 1
                            )
                            .as_str()
                        )
                    );
                }
                other => panic!("expected JsonError, got {other:?}"),
            }

            let empty_ok = server.handle_batch_with_limit(Vec::new(), 3).await;
            assert_eq!(
                empty_ok,
                crate::http::Response::Ok {
                    content_type: super::CONTENT_TYPE_JSON,
                    body: String::from("[]\n"),
                }
            );
            let empty_over = server.handle_batch_with_limit(Vec::new(), 2).await;
            assert!(matches!(
                empty_over,
                crate::http::Response::JsonError {
                    status: crate::http::ErrorStatus::BadRequest,
                    ..
                }
            ));

            let oversized_id = "x".repeat(128);
            let oversized_id_batch =
                format!(r#"[{{"id":"{oversized_id}","method":"getblockcount"}}]"#);
            assert!(matches!(
                server
                    .handle_batch_with_limit(parse_array(&oversized_id_batch), 64)
                    .await,
                crate::http::Response::JsonError {
                    status: crate::http::ErrorStatus::BadRequest,
                    ..
                }
            ));

            let v1_err_req = r#"{"id":"err1","method":"unknownmethod"}"#;
            assert_eq!(
                singleton(&server, parse_object(v1_err_req)).await,
                crate::http::Response::JsonError {
                    status: crate::http::ErrorStatus::NotFound,
                    body: String::from(
                        "{\"result\":null,\"error\":{\"code\":-32601,\"message\":\"Method not found\"},\"id\":\"err1\"}\n"
                    ),
                }
            );
            let v2_err_req = r#"{"jsonrpc":"2.0","id":9,"method":"unknownmethod"}"#;
            assert_eq!(
                singleton(&server, parse_object(v2_err_req)).await,
                crate::http::Response::Ok {
                    content_type: super::CONTENT_TYPE_JSON,
                    body: String::from(
                        "{\"jsonrpc\":\"2.0\",\"error\":{\"code\":-32601,\"message\":\"Method not found\"},\"id\":9}\n"
                    ),
                }
            );

            let max_limit_req = format!("[{v1_err_req},{v2_err_req}]");
            let crate::http::Response::Ok {
                body: max_limit_body,
                ..
            } = server
                .handle_batch_with_limit(parse_array(&max_limit_req), usize::MAX)
                .await
            else {
                panic!("expected Ok batch with usize::MAX limit");
            };
            assert_eq!(
                max_limit_body,
                concat!(
                    "[",
                    r#"{"result":null,"error":{"code":-32601,"message":"Method not found"},"id":"err1"},"#,
                    r#"{"jsonrpc":"2.0","error":{"code":-32601,"message":"Method not found"},"id":9}"#,
                    "]\n"
                )
            );
            assert_eq!(
                server
                    .handle_batch_with_limit(parse_array(&max_limit_req), max_limit_body.len())
                    .await,
                crate::http::Response::Ok {
                    content_type: super::CONTENT_TYPE_JSON,
                    body: max_limit_body.clone(),
                }
            );
            assert_eq!(
                server
                    .handle_batch_with_limit(parse_array(&max_limit_req), max_limit_body.len() - 1)
                    .await,
                crate::http::Response::JsonError {
                    status: crate::http::ErrorStatus::BadRequest,
                    body: format!(
                        "{{\"result\":null,\"error\":{{\"code\":-32600,\"message\":\"Batch response too large (maximum {} bytes)\"}},\"id\":null}}\n",
                        max_limit_body.len() - 1
                    ),
                }
            );
        });
    }

    #[test]
    fn batch_runs_blocking_reads_concurrently_and_preserves_order() {
        let IndexedGateFixture {
            gated,
            block_1,
            indexes: _,
            owner,
            handle: _,
            rt,
            server,
            auth,
            expected_filter_hex,
            expected_tx_hex,
        } = open_indexed_gate("batch-concurrency");
        let block1_hash = crate::chain::hash_display(block_1.header.hash()).to_string();
        let coinbase_1 = &block_1.transactions.as_ref().unwrap().first;
        let cb_txid = crate::chain::hash_display(coinbase_1.txid()).to_string();

        let batch_body = format!(
            concat!(
                "[",
                r#"{{"jsonrpc":"2.0","id":1,"method":"getblockfilter","params":["{hash}"]}},"#,
                r#"{{"jsonrpc":"2.0","id":2,"method":"getrawtransaction","params":["{txid}",false]}},"#,
                r#"{{"jsonrpc":"2.0","id":3,"method":"getblockfilter","params":["{hash}"]}},"#,
                r#"{{"jsonrpc":"2.0","id":4,"method":"getrawtransaction","params":["{txid}",false]}},"#,
                r#"{{"jsonrpc":"2.0","method":"getblockcount"}},"#,
                r#"42,"#,
                r#"{{"jsonrpc":"2.0"}},"#,
                r#"{{"id":"v1","method":"getblockcount","params":[]}},"#,
                r#"{{"jsonrpc":"2.0","id":5,"method":"getblockfilter","params":["{hash}"]}},"#,
                r#"{{"jsonrpc":"2.0","id":6,"method":"getrawtransaction","params":["{txid}",false]}},"#,
                r#"{{"jsonrpc":"2.0","id":"stop","method":"stop"}}"#,
                "]"
            ),
            hash = block1_hash,
            txid = cb_txid,
        );

        gated.arm(false);

        rt.block_on(async {
            let mut request = Box::pin(answered(
                &server,
                crate::http::Request {
                    method: "POST",
                    target: "/",
                    authorization: Some(&auth),
                    body: batch_body.as_bytes(),
                },
            ));

            let gate_waiter = gated.clone();
            let mut all_in_flight = tokio::task::spawn_blocking(move || {
                gate_waiter.wait_in_flight(super::BLOCK_READ_CONCURRENCY_MAX);
            });
            std::future::poll_fn(|context| {
                assert!(request.as_mut().poll(context).is_pending());
                std::pin::Pin::new(&mut all_in_flight).poll(context)
            })
            .await
            .unwrap();

            assert_eq!(server.block_reads.available_permits(), 0);
            assert!(!server.is_stopping());

            gated.release();

            let response = tokio::time::timeout(READ_GATE_TIMEOUT, request)
                .await
                .unwrap();
            let parsed = ok_json(response);
            let crate::json::Value::Array(ref items) = parsed else {
                panic!("expected batch array");
            };
            assert_eq!(items.len(), 10);

            assert_eq!(field(&items[0], "id").as_i64(), Some(1));
            assert_eq!(
                field(field(&items[0], "result"), "filter").as_str(),
                Some(expected_filter_hex.as_str())
            );
            assert_eq!(field(&items[1], "id").as_i64(), Some(2));
            assert_eq!(
                field(&items[1], "result").as_str(),
                Some(expected_tx_hex.as_str())
            );
            assert_eq!(field(&items[2], "id").as_i64(), Some(3));
            assert_eq!(
                field(field(&items[2], "result"), "filter").as_str(),
                Some(expected_filter_hex.as_str())
            );
            assert_eq!(field(&items[3], "id").as_i64(), Some(4));
            assert_eq!(
                field(&items[3], "result").as_str(),
                Some(expected_tx_hex.as_str())
            );

            assert!(field(&items[4], "id").is_null());
            assert_eq!(
                field(field(&items[4], "error"), "code").as_i64(),
                Some(super::RPC_INVALID_REQUEST)
            );
            assert_eq!(
                field(field(&items[4], "error"), "message").as_str(),
                Some("Invalid Request object")
            );

            assert!(field(&items[5], "id").is_null());
            assert_eq!(
                field(field(&items[5], "error"), "code").as_i64(),
                Some(super::RPC_INVALID_REQUEST)
            );

            assert_eq!(field(&items[6], "id").as_str(), Some("v1"));
            assert_eq!(field(&items[6], "result").as_i64(), Some(1));
            assert!(field(&items[6], "error").is_null());

            assert_eq!(field(&items[7], "id").as_i64(), Some(5));
            assert_eq!(
                field(field(&items[7], "result"), "filter").as_str(),
                Some(expected_filter_hex.as_str())
            );
            assert_eq!(field(&items[8], "id").as_i64(), Some(6));
            assert_eq!(
                field(&items[8], "result").as_str(),
                Some(expected_tx_hex.as_str())
            );

            assert_eq!(field(&items[9], "id").as_str(), Some("stop"));
            assert_eq!(
                field(&items[9], "result").as_str(),
                Some(super::STOP_RESULT)
            );

            assert!(server.is_stopping());
            assert_eq!(
                server.block_reads.available_permits(),
                super::BLOCK_READ_CONCURRENCY_MAX
            );

            owner.shutdown().await.unwrap();
        });
    }

    #[test]
    fn batch_refills_only_the_flushed_prefix_while_a_read_is_blocked() {
        let IndexedGateFixture {
            gated,
            block_1,
            owner,
            rt,
            server,
            ..
        } = open_indexed_gate("batch-refill");
        let hash = crate::chain::hash_display(block_1.header.hash()).to_string();
        let filter =
            format!(r#"{{"jsonrpc":"2.0","id":2,"method":"getblockfilter","params":["{hash}"]}}"#);
        let mut requests = vec![
            r#"{"jsonrpc":"2.0","id":1,"method":"getblockhash","params":[1]}"#.to_owned(),
            filter.clone(),
        ];
        requests.resize(
            super::BLOCK_READ_CONCURRENCY_MAX,
            r#"{"jsonrpc":"2.0","method":"getblockcount"}"#.to_owned(),
        );
        requests.push(filter);
        requests.push(r#"{"jsonrpc":"2.0","method":"stop"}"#.to_owned());
        let mut batch = crate::json::parse(format!("[{}]", requests.join(",")).as_bytes()).unwrap();
        let crate::json::Value::Array(ref mut items) = batch else {
            panic!("expected batch array");
        };

        rt.block_on(async {
            let stop = std::cell::Cell::new(false);
            gated.arm(false);
            let mut request = Box::pin(
                server.collect_batch(
                    std::mem::take(items)
                        .into_iter()
                        .map(super::parse_batch_item)
                        .collect(),
                    super::BATCH_RESPONSE_BYTES_MAX,
                    &stop,
                ),
            );
            let waiter = gated.clone();
            let mut reads = tokio::task::spawn_blocking(move || waiter.wait_in_flight(2));
            std::future::poll_fn(|context| {
                assert!(request.as_mut().poll(context).is_pending());
                std::pin::Pin::new(&mut reads).poll(context)
            })
            .await
            .unwrap();
            assert!(!stop.get());
            gated.release();
            let batch = tokio::time::timeout(READ_GATE_TIMEOUT, request)
                .await
                .unwrap()
                .unwrap();
            assert!(stop.get());
            let super::BatchOutput::Parts { parts, total_bytes } = batch else {
                panic!("expected batch parts");
            };
            let body = super::join_batch_parts(parts, total_bytes);
            let parsed = crate::json::parse(body.as_bytes()).unwrap();
            let crate::json::Value::Array(ref replies) = parsed else {
                panic!("expected batch replies");
            };
            assert_eq!(replies.len(), 3);
            assert_eq!(field(&replies[0], "result").as_str(), Some(hash.as_str()));
            assert_eq!(replies[1], replies[2]);
            owner.shutdown().await.unwrap();
        });
    }

    #[test]
    fn batch_overflow_during_concurrent_reads_drops_remaining_work_and_rolls_back_stop() {
        let IndexedGateFixture {
            block_1,
            owner,
            rt,
            mut server,
            ..
        } = open_indexed_gate("batch-overflow-concurrent");
        std::rc::Rc::get_mut(&mut server).unwrap().peers =
            Box::new(|| panic!("batch launched another request after overflow"));
        let block1_hash = crate::chain::hash_display(block_1.header.hash()).to_string();

        let parse_items = |json: &str| {
            let mut value = crate::json::parse(json.as_bytes()).unwrap();
            match &mut value {
                crate::json::Value::Array(items) => std::mem::take(items),
                _ => panic!("expected array"),
            }
        };

        let two_items = format!(
            r#"[{{"jsonrpc":"2.0","id":0,"method":"stop"}},{{"jsonrpc":"2.0","id":1,"method":"getblockfilter","params":["{block1_hash}"]}}]"#
        );

        let mut oversized_entries =
            vec![String::from(r#"{"jsonrpc":"2.0","id":0,"method":"stop"}"#)];
        for id in 1..=super::BLOCK_READ_CONCURRENCY_MAX {
            oversized_entries.push(format!(
                r#"{{"jsonrpc":"2.0","id":{id},"method":"getblockfilter","params":["{block1_hash}"]}}"#
            ));
        }
        oversized_entries.push(r#"{"jsonrpc":"2.0","method":"getconnectioncount"}"#.to_owned());
        let oversized_json = format!("[{}]", oversized_entries.join(","));

        rt.block_on(async {
            let baseline = server
                .handle_batch_with_limit(parse_items(&two_items), 64 * 1024)
                .await;
            let crate::http::Response::Ok {
                body: baseline_body,
                ..
            } = baseline
            else {
                panic!("expected ok response");
            };
            assert!(server.is_stopping());
            server.stop.send_replace(false);

            let overflow = server
                .handle_batch_with_limit(parse_items(&oversized_json), baseline_body.len() - 1)
                .await;
            match overflow {
                crate::http::Response::JsonError { status, body } => {
                    assert_eq!(status, crate::http::ErrorStatus::BadRequest);
                    let parsed = crate::json::parse(body.as_bytes()).unwrap();
                    assert_eq!(
                        field(field(&parsed, "error"), "code").as_i64(),
                        Some(super::RPC_INVALID_REQUEST)
                    );
                    assert_eq!(
                        field(field(&parsed, "error"), "message").as_str(),
                        Some(
                            format!(
                                "Batch response too large (maximum {} bytes)",
                                baseline_body.len() - 1
                            )
                            .as_str()
                        )
                    );
                }
                other => panic!("expected JsonError, got {other:?}"),
            }
            assert!(!server.is_stopping());

            let all_slots = server
                .block_reads
                .acquire_many(u32::try_from(super::BLOCK_READ_CONCURRENCY_MAX).unwrap());
            let all_slots = tokio::time::timeout(READ_GATE_TIMEOUT, all_slots)
                .await
                .unwrap()
                .unwrap();
            drop(all_slots);

            owner.shutdown().await.unwrap();
        });
    }

    #[test]
    fn synchronous_batch_yields_cooperatively_every_poll_budget() {
        struct CountingWake(std::sync::atomic::AtomicUsize);

        impl std::task::Wake for CountingWake {
            fn wake(self: std::sync::Arc<Self>) {
                self.0.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            }

            fn wake_by_ref(self: &std::sync::Arc<Self>) {
                self.0.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            }
        }

        let chain =
            crate::chain_owner::test_support::TestChain::new(crate::chainparams::Network::Regtest);
        let server = start_server(&chain, temp_cookie("batch-yield")).unwrap();

        let drive = |json: &str| -> (usize, usize, super::BatchOutput) {
            let mut value = crate::json::parse(json.as_bytes()).unwrap();
            let crate::json::Value::Array(ref mut items) = value else {
                panic!("expected array");
            };
            let parsed: Vec<_> = std::mem::take(items)
                .into_iter()
                .map(super::parse_batch_item)
                .collect();
            let stop = std::cell::Cell::new(false);
            let mut future = std::pin::pin!(server.collect_batch(
                parsed,
                super::BATCH_RESPONSE_BYTES_MAX,
                &stop,
            ));
            let wake_counter =
                std::sync::Arc::new(CountingWake(std::sync::atomic::AtomicUsize::new(0)));
            let waker = std::task::Waker::from(std::sync::Arc::clone(&wake_counter));
            let mut context = std::task::Context::from_waker(&waker);
            let mut polls = 0;
            loop {
                polls += 1;
                assert!(polls <= super::BATCH_REQUESTS_MAX + 1);
                match future.as_mut().poll(&mut context) {
                    std::task::Poll::Pending => {
                        assert_eq!(
                            wake_counter.0.load(std::sync::atomic::Ordering::SeqCst),
                            polls
                        );
                    }
                    std::task::Poll::Ready(result) => {
                        let wakes = wake_counter.0.load(std::sync::atomic::Ordering::SeqCst);
                        return (polls, wakes, result.unwrap());
                    }
                }
            }
        };

        let make_batch = |entry: &str, count: usize| format!("[{}]", vec![entry; count].join(","));

        let request = r#"{"jsonrpc":"2.0","id":1,"method":"getblockcount"}"#;
        let (polls, wakes, output) = drive(&make_batch(request, super::BATCH_POLL_ITEMS_MAX));
        assert_eq!(polls, 1);
        assert_eq!(wakes, 0);
        let super::BatchOutput::Parts { parts, .. } = output else {
            panic!("expected batch parts");
        };
        assert_eq!(parts.len(), super::BATCH_POLL_ITEMS_MAX);

        let (polls, wakes, output) = drive(&make_batch(request, super::BATCH_POLL_ITEMS_MAX + 1));
        assert_eq!(polls, 2);
        assert_eq!(wakes, 1);
        let super::BatchOutput::Parts { parts, .. } = output else {
            panic!("expected batch parts");
        };
        assert_eq!(parts.len(), super::BATCH_POLL_ITEMS_MAX + 1);

        let notification = r#"{"jsonrpc":"2.0","method":"getblockcount"}"#;
        let (polls, wakes, output) = drive(&make_batch(notification, super::BATCH_REQUESTS_MAX));
        let expected_polls = super::BATCH_REQUESTS_MAX.div_ceil(super::BATCH_POLL_ITEMS_MAX);
        assert_eq!(polls, expected_polls);
        assert_eq!(wakes, expected_polls - 1);
        assert!(matches!(output, super::BatchOutput::NoContent));
    }

    fn call_error(server: &super::Server, auth: &str, method: &str, params: &str) -> (i64, String) {
        let body = format!(r#"{{"jsonrpc":"2.0","id":1,"method":"{method}","params":{params}}}"#);
        let reply = ok_json(post(server, Some(auth), &body));
        let error = field(&reply, "error");
        (
            field(error, "code").as_i64().unwrap(),
            String::from(field(error, "message").as_str().unwrap()),
        )
    }

    #[test]
    fn block_generation_is_refused_off_regtest() {
        for network in [
            crate::chainparams::Network::Mainnet,
            crate::chainparams::Network::Testnet4,
            crate::chainparams::Network::Signet,
        ] {
            let chain = crate::chain_owner::test_support::TestChain::new(network);
            let (submitter, _submissions) = crate::submission::channel();
            let server = start_server(&chain, temp_cookie("generate-network"))
                .unwrap()
                .with_submitter(submitter);
            let auth = basic_auth(&server);
            for (method, params) in [
                (
                    "generatetoaddress",
                    r#"[1,"bcrt1qw508d6qejxtdg4y5r3zarvary0c5xw7kygt080"]"#,
                ),
                ("generatetodescriptor", r#"[1,"raw(51)"]"#),
                ("generateblock", r#"["raw(51)",[]]"#),
            ] {
                assert_eq!(
                    call_error(&server, &auth, method, params),
                    (
                        super::RPC_MISC_ERROR,
                        String::from("Block generation is available on regtest only")
                    )
                );
            }
            assert_eq!(chain.handle.snapshot().tip().height(), 0);
        }
    }

    #[test]
    fn mining_parameters_are_checked_before_any_work() {
        let chain =
            crate::chain_owner::test_support::TestChain::new(crate::chainparams::Network::Regtest);
        let server = start_server(&chain, temp_cookie("mining-params")).unwrap();
        let auth = basic_auth(&server);
        let address = "bcrt1qw508d6qejxtdg4y5r3zarvary0c5xw7kygt080";
        let txid = "11".repeat(32);
        let no_inputs = "02000000000000000000";
        let most = format!(
            r#"["raw(51)",[{}]]"#,
            vec!["\"\""; super::GENERATE_TRANSACTIONS_MAX].join(",")
        );
        let too_many = format!(
            r#"["raw(51)",[{}]]"#,
            vec!["\"\""; super::GENERATE_TRANSACTIONS_MAX + 1].join(",")
        );
        for (method, params, code, message) in [
            (
                "generatetoaddress",
                String::from("[]"),
                super::RPC_MISC_ERROR,
                "Missing parameter: nblocks",
            ),
            (
                "generatetoaddress",
                String::from("[1]"),
                super::RPC_MISC_ERROR,
                "Missing parameter: address",
            ),
            (
                "generatetoaddress",
                format!(r#"["1","{address}"]"#),
                super::RPC_TYPE_ERROR,
                "not an integer",
            ),
            (
                "generatetoaddress",
                format!(r#"[-1,"{address}"]"#),
                super::RPC_INVALID_PARAMETER,
                "nblocks must be from 0 through 1000",
            ),
            (
                "generatetoaddress",
                format!(r#"[1001,"{address}"]"#),
                super::RPC_INVALID_PARAMETER,
                "nblocks must be from 0 through 1000",
            ),
            (
                "generatetoaddress",
                format!(r#"[1,"{address}",10000001]"#),
                super::RPC_INVALID_PARAMETER,
                "maxtries must be from 0 through 10000000",
            ),
            (
                "generatetoaddress",
                String::from(r#"[1,"raw(51)"]"#),
                super::RPC_INVALID_ADDRESS_OR_KEY,
                "Error: Invalid address",
            ),
            (
                "generatetoaddress",
                String::from(r#"[1,"bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4"]"#),
                super::RPC_INVALID_ADDRESS_OR_KEY,
                "Error: Invalid address",
            ),
            (
                "generatetodescriptor",
                String::from("[]"),
                super::RPC_MISC_ERROR,
                "Missing parameter: num_blocks",
            ),
            (
                "generatetodescriptor",
                String::from("[1]"),
                super::RPC_MISC_ERROR,
                "Missing parameter: descriptor",
            ),
            (
                "generatetodescriptor",
                String::from(r#"["1","raw(51)"]"#),
                super::RPC_TYPE_ERROR,
                "not an integer",
            ),
            (
                "generatetodescriptor",
                String::from(r#"[-1,"raw(51)"]"#),
                super::RPC_INVALID_PARAMETER,
                "num_blocks must be from 0 through 1000",
            ),
            (
                "generatetodescriptor",
                String::from(r#"[1001,"raw(51)"]"#),
                super::RPC_INVALID_PARAMETER,
                "num_blocks must be from 0 through 1000",
            ),
            (
                "generatetodescriptor",
                String::from(r#"[1,123]"#),
                super::RPC_TYPE_ERROR,
                "not a string",
            ),
            (
                "generatetodescriptor",
                String::from(r#"[1,"raw(51)",-1]"#),
                super::RPC_INVALID_PARAMETER,
                "maxtries must be from 0 through 10000000",
            ),
            (
                "generatetodescriptor",
                String::from(r#"[1,"raw(51)",10000001]"#),
                super::RPC_INVALID_PARAMETER,
                "maxtries must be from 0 through 10000000",
            ),
            (
                "generatetodescriptor",
                String::from(r#"[1,"raw()"]"#),
                super::RPC_INVALID_ADDRESS_OR_KEY,
                "Invalid hex in raw()",
            ),
            (
                "generatetodescriptor",
                String::from(r#"[1,"addr(bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4)"]"#),
                super::RPC_INVALID_ADDRESS_OR_KEY,
                "Invalid prefix for Bech32 address",
            ),
            (
                "generatetodescriptor",
                format!(r#"[1,"{address}"]"#),
                super::RPC_INVALID_ADDRESS_OR_KEY,
                "Invalid descriptor function syntax",
            ),
            (
                "generatetodescriptor",
                String::from(r#"[1,"raw(51)#aaaaaaaa"]"#),
                super::RPC_INVALID_ADDRESS_OR_KEY,
                "checksum",
            ),
            (
                "generatetodescriptor",
                String::from(
                    r#"[1,"wpkh(xpub661MyMwAqRbcFtXgS5sYJABqqG9YLmC4Q1Rdap9gSE8NqtwybGhePY2gZ29ESFjqJoCu1Rupje8YtGqsefD265TMg7usUDFdp6W1EGMcet8/0/*)"]"#,
                ),
                super::RPC_INVALID_PARAMETER,
                "Ranged descriptor not accepted",
            ),
            (
                "generatetodescriptor",
                String::from(
                    r#"[1,"combo(xpub661MyMwAqRbcFtXgS5sYJABqqG9YLmC4Q1Rdap9gSE8NqtwybGhePY2gZ29ESFjqJoCu1Rupje8YtGqsefD265TMg7usUDFdp6W1EGMcet8/*)"]"#,
                ),
                super::RPC_INVALID_PARAMETER,
                "Ranged descriptor not accepted",
            ),
            (
                "generateblock",
                String::from(
                    r#"["wpkh(xpub661MyMwAqRbcFtXgS5sYJABqqG9YLmC4Q1Rdap9gSE8NqtwybGhePY2gZ29ESFjqJoCu1Rupje8YtGqsefD265TMg7usUDFdp6W1EGMcet8/0/*)",[]]"#,
                ),
                super::RPC_INVALID_PARAMETER,
                "Ranged descriptor not accepted",
            ),
            (
                "generateblock",
                String::from(r#"["raw(51)#aaaaaaaa",[]]"#),
                super::RPC_INVALID_ADDRESS_OR_KEY,
                "Error: Invalid address or descriptor",
            ),
            (
                "generateblock",
                String::from("[]"),
                super::RPC_MISC_ERROR,
                "Missing parameter: output",
            ),
            (
                "generateblock",
                String::from(r#"["raw(51)"]"#),
                super::RPC_MISC_ERROR,
                "Missing parameter: transactions",
            ),
            (
                "generateblock",
                String::from(r#"["raw(5)",[]]"#),
                super::RPC_INVALID_ADDRESS_OR_KEY,
                "Error: Invalid address or descriptor",
            ),
            (
                "generateblock",
                String::from(r#"["raw(51)",{}]"#),
                super::RPC_TYPE_ERROR,
                "not an array",
            ),
            (
                "generateblock",
                String::from(r#"["raw(51)",[],1]"#),
                super::RPC_TYPE_ERROR,
                "not a boolean",
            ),
            (
                "generateblock",
                format!(r#"["raw(51)",["{txid}"]]"#),
                super::RPC_INVALID_ADDRESS_OR_KEY,
                "not in mempool.",
            ),
            (
                "generateblock",
                format!(r#"["raw(51)",["{no_inputs}"]]"#),
                super::RPC_DESERIALIZATION_ERROR,
                "Transaction decode failed",
            ),
            (
                "generateblock",
                most,
                super::RPC_DESERIALIZATION_ERROR,
                "Transaction decode failed",
            ),
            (
                "generateblock",
                too_many,
                super::RPC_INVALID_PARAMETER,
                "transactions must have at most",
            ),
            (
                "submitblock",
                String::from("[]"),
                super::RPC_MISC_ERROR,
                "Missing parameter: hexdata",
            ),
            (
                "submitblock",
                String::from("[1]"),
                super::RPC_TYPE_ERROR,
                "not",
            ),
            (
                "submitblock",
                String::from(r#"["0"]"#),
                super::RPC_DESERIALIZATION_ERROR,
                "Block decode failed",
            ),
            (
                "submitblock",
                String::from(r#"["00"]"#),
                super::RPC_DESERIALIZATION_ERROR,
                "Block decode failed",
            ),
            (
                "submitblock",
                format!(r#"["{}00"]"#, crate::fixtures::REGTEST_BLOCK_103),
                super::RPC_DESERIALIZATION_ERROR,
                "Block decode failed",
            ),
            (
                "submitblock",
                format!(r#"["{}"]"#, crate::fixtures::REGTEST_BLOCK_103),
                super::RPC_INTERNAL_ERROR,
                "Block submission is unavailable",
            ),
        ] {
            let error = call_error(&server, &auth, method, &params);
            assert_eq!(error.0, code, "{method} {params}: {error:?}");
            assert!(error.1.contains(message), "{method} {params}: {error:?}");
        }
        let body = format!(
            r#"{{"jsonrpc":"2.0","id":1,"method":"generatetoaddress","params":[3,"{address}",0]}}"#
        );
        let reply = ok_json(post(&server, Some(&auth), &body));
        assert_eq!(
            field(&reply, "result"),
            &crate::json::Value::Array(Vec::new())
        );
        let zero_blocks =
            r#"{"jsonrpc":"2.0","id":1,"method":"generatetodescriptor","params":[0,"raw(51)"]}"#;
        let reply = ok_json(post(&server, Some(&auth), zero_blocks));
        assert_eq!(
            field(&reply, "result"),
            &crate::json::Value::Array(Vec::new())
        );
        let zero_tries =
            r#"{"jsonrpc":"2.0","id":1,"method":"generatetodescriptor","params":[3,"raw(51)",0]}"#;
        let reply = ok_json(post(&server, Some(&auth), zero_tries));
        assert_eq!(
            field(&reply, "result"),
            &crate::json::Value::Array(Vec::new())
        );
        let null_tries_named = r#"{"jsonrpc":"2.0","id":1,"method":"generatetodescriptor","params":{"num_blocks":0,"descriptor":"raw(51)","maxtries":null}}"#;
        let reply = ok_json(post(&server, Some(&auth), null_tries_named));
        assert_eq!(
            field(&reply, "result"),
            &crate::json::Value::Array(Vec::new())
        );
        assert_eq!(chain.handle.snapshot().tip().height(), 0);
    }

    #[test]
    fn descriptor_script_pubkey_handles_standard_combo_checksums_and_fallback() {
        let compressed = "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798";
        let uncompressed = "0479be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8";
        let address = "bcrt1qw508d6qejxtdg4y5r3zarvary0c5xw7kygt080";
        let wpkh_script = crate::address::regtest_script_pubkey(address).unwrap();

        let wpkh_desc = format!("wpkh({compressed})");
        let wpkh_checksummed = crate::descriptor::with_checksum(wpkh_desc.clone());
        assert_eq!(
            super::descriptor_script_pubkey(&wpkh_desc).unwrap(),
            wpkh_script
        );
        assert_eq!(
            super::descriptor_script_pubkey(&wpkh_checksummed).unwrap(),
            wpkh_script
        );
        assert_eq!(
            super::descriptor_script_pubkey(&format!("addr({address})")).unwrap(),
            wpkh_script
        );
        assert_eq!(
            super::descriptor_script_pubkey("raw(51)").unwrap(),
            vec![0x51]
        );
        assert_eq!(
            super::descriptor_script_pubkey(&crate::descriptor::with_checksum(String::from(
                "raw(51)"
            )))
            .unwrap(),
            vec![0x51]
        );

        let combo_compressed = format!("combo({compressed})");
        assert_eq!(
            super::descriptor_script_pubkey(&combo_compressed).unwrap(),
            wpkh_script
        );

        let pkh_uncompressed =
            super::descriptor_script_pubkey(&format!("pkh({uncompressed})")).unwrap();
        let combo_uncompressed = format!("combo({uncompressed})");
        assert_eq!(
            super::descriptor_script_pubkey(&combo_uncompressed).unwrap(),
            pkh_uncompressed
        );

        let xpub = "xpub661MyMwAqRbcFtXgS5sYJABqqG9YLmC4Q1Rdap9gSE8NqtwybGhePY2gZ29ESFjqJoCu1Rupje8YtGqsefD265TMg7usUDFdp6W1EGMcet8";
        let ranged = format!("wpkh({xpub}/0/*)");
        let ranged_err = super::descriptor_script_pubkey(&ranged).unwrap_err();
        assert_eq!(ranged_err.code, super::RPC_INVALID_PARAMETER);
        let output_ranged_err = super::output_script_pubkey(&ranged).unwrap_err();
        assert_eq!(output_ranged_err.code, super::RPC_INVALID_PARAMETER);

        let bad_checksum = format!("{wpkh_desc}#aaaaaaaa");
        assert_eq!(
            super::descriptor_script_pubkey(&bad_checksum)
                .unwrap_err()
                .code,
            super::RPC_INVALID_ADDRESS_OR_KEY
        );
        assert_eq!(
            super::output_script_pubkey(&bad_checksum).unwrap_err().code,
            super::RPC_INVALID_ADDRESS_OR_KEY
        );

        assert_eq!(super::output_script_pubkey(address).unwrap(), wpkh_script);
        assert_eq!(
            super::output_script_pubkey(&wpkh_checksummed).unwrap(),
            wpkh_script
        );
        assert_eq!(
            super::output_script_pubkey("bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4")
                .unwrap_err()
                .code,
            super::RPC_INVALID_ADDRESS_OR_KEY
        );
    }

    #[test]
    fn generatetodescriptor_and_generateblock_mine_to_descriptor_script_pubkey() {
        let compressed = "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798";
        let uncompressed = "0479be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8";
        let address = "bcrt1qw508d6qejxtdg4y5r3zarvary0c5xw7kygt080";
        let wpkh_script = crate::address::regtest_script_pubkey(address).unwrap();
        let pkh_uncompressed =
            super::descriptor_script_pubkey(&format!("pkh({uncompressed})")).unwrap();

        let chain =
            crate::chain_owner::test_support::TestChain::new(crate::chainparams::Network::Regtest);
        let (submitter, mut submissions) = crate::submission::channel();
        let server = start_server(&chain, temp_cookie("mining-descriptor"))
            .unwrap()
            .with_submitter(submitter);
        let auth = basic_auth(&server);

        let wpkh_checksummed = crate::descriptor::with_checksum(format!("wpkh({compressed})"));
        for (output, expected_script) in [
            (wpkh_checksummed.as_str(), wpkh_script.as_slice()),
            (&format!("combo({compressed})"), wpkh_script.as_slice()),
            (
                &format!("combo({uncompressed})"),
                pkh_uncompressed.as_slice(),
            ),
            (address, wpkh_script.as_slice()),
        ] {
            let body = format!(
                r#"{{"jsonrpc":"2.0","id":1,"method":"generateblock","params":["{output}",[],false]}}"#
            );
            let reply = ok_json(post(&server, Some(&auth), &body));
            let result = field(&reply, "result");
            let hex = field(result, "hex").as_str().unwrap();
            let raw = super::hex_bytes(hex).unwrap();
            let block = crate::block::Block::decode_exact(&raw).unwrap();
            assert_eq!(
                block.transactions.unwrap().first.outputs()[0].script_pubkey,
                expected_script
            );
        }

        let body = format!(
            r#"{{"jsonrpc":"2.0","id":1,"method":"generatetodescriptor","params":[2,"combo({compressed})"]}}"#
        );
        let (response, submitted_hashes) = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(async {
                let expected_script = wpkh_script.clone();
                let accept = tokio::spawn(async move {
                    let submission = std::future::poll_fn(|cx| submissions.poll_next(cx))
                        .await
                        .unwrap();
                    let (payload, reply) = submission.into_parts();
                    let crate::submission::SubmissionPayload::Branch(branch) = payload else {
                        panic!("expected branch submission");
                    };
                    assert_eq!(branch.blocks().len(), 2);
                    let mut branch_hashes = Vec::with_capacity(branch.blocks().len());
                    for raw in branch.blocks() {
                        let block = crate::block::Block::decode_exact(raw).unwrap();
                        assert_eq!(
                            block.transactions.unwrap().first.outputs()[0].script_pubkey,
                            expected_script
                        );
                        branch_hashes
                            .push(crate::chain::hash_display(block.header.hash()).to_string());
                    }
                    reply.send(Ok(()));
                    branch_hashes
                });
                let response = match server
                    .answer(crate::http::Request {
                        method: "POST",
                        target: "/",
                        authorization: Some(&auth),
                        body: body.as_bytes(),
                    })
                    .await
                {
                    crate::http::Answer::Reply(response) => response,
                    crate::http::Answer::Wait(_) => panic!("unexpected wait"),
                };
                let branch_hashes = accept.await.unwrap();
                (response, branch_hashes)
            });
        let reply = ok_json(response);
        let crate::json::Value::Array(hashes) = field(&reply, "result") else {
            panic!("expected hash array");
        };
        assert_eq!(hashes.len(), 2);
        let returned_hashes: Vec<&str> = hashes
            .iter()
            .map(|hash_value| {
                let hash = hash_value.as_str().unwrap();
                assert_eq!(hash.len(), 64);
                assert!(super::hex_bytes(hash).is_some());
                hash
            })
            .collect();
        assert_eq!(returned_hashes, submitted_hashes);
    }

    #[test]
    fn only_a_single_request_that_takes_a_block_may_pass_the_common_body_limit() {
        let chain =
            crate::chain_owner::test_support::TestChain::new(crate::chainparams::Network::Regtest);
        let server = start_server(&chain, temp_cookie("mining-body")).unwrap();
        let auth = basic_auth(&server);
        let request = |method: &str, length: usize| {
            let head = format!(r#"{{"jsonrpc":"2.0","id":1,"method":"{method}","params":[""#);
            let padding = "0".repeat(length - head.len() - 3);
            format!(r#"{head}{padding}"]}}"#)
        };
        let over = super::BODY_LENGTH_MAX + 1;
        let expected_payload_too_large = crate::http::Response::payload_too_large(format!(
            "payload too large: request body exceeds {} bytes (1 MiB); \
             only single submitblock, generateblock, or getblocktemplate requests allow up to {} bytes\n",
            super::BODY_LENGTH_MAX,
            super::BLOCK_BODY_LENGTH_MAX
        ));
        for method in ["submitblock", "generateblock", "getblocktemplate"] {
            let body = request(method, over);
            assert_eq!(body.len(), over);
            let reply = ok_json(post(&server, Some(&auth), &body));
            assert!(has_field(&reply, "error"));
            assert_eq!(
                post(&server, Some(&auth), &format!("[{body}]")),
                expected_payload_too_large
            );
        }
        for method in [
            "getblockhash",
            "generatetoaddress",
            "generatetodescriptor",
            "unknown",
        ] {
            assert_eq!(
                post(&server, Some(&auth), &request(method, over)),
                expected_payload_too_large
            );
            let reply = ok_json(post(
                &server,
                Some(&auth),
                &request(method, super::BODY_LENGTH_MAX),
            ));
            assert!(has_field(&reply, "error"));
        }
    }

    #[test]
    fn the_server_reads_a_long_body_only_after_a_valid_authorization() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let chain =
            crate::chain_owner::test_support::TestChain::new(crate::chainparams::Network::Regtest);
        let server = start_server(&chain, temp_cookie("mining-http")).unwrap();
        let auth = basic_auth(&server);
        let reply = async |address: std::net::SocketAddr,
                           method: &str,
                           target: &str,
                           extra_headers: &str,
                           length: usize| {
            let mut stream = tokio::net::TcpStream::connect(address).await.unwrap();
            let head = format!(
                "{method} {target} HTTP/1.1\r\nHost: localhost\r\n{extra_headers}Content-Length: {length}\r\nConnection: close\r\n\r\n"
            );
            stream.write_all(head.as_bytes()).await.unwrap();
            let mut response = String::new();
            tokio::time::timeout(
                std::time::Duration::from_millis(500),
                stream.read_to_string(&mut response),
            )
            .await
            .map(|read| {
                read.unwrap();
                response
            })
            .ok()
        };
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(async {
                let listener =
                    super::Server::listen(std::net::SocketAddr::from(([127, 0, 0, 1], 0))).unwrap();
                let address = listener.local_addr().unwrap();
                let serve = server.serve(
                    listener,
                    |_| Ok::<(), std::convert::Infallible>(()),
                    |_| Ok(()),
                );
                let check = async {
                    let valid = format!("Authorization: {auth}\r\n");
                    let over = super::BODY_LENGTH_MAX + 1;
                    let max = super::BLOCK_BODY_LENGTH_MAX;
                    for extra_headers in [
                        "",
                        "Authorization: Basic YTpi\r\n",
                        "Authorization: Basic YTpi\r\nExpect: 100-continue\r\n",
                    ] {
                        let response = reply(address, "POST", "/", extra_headers, over)
                            .await
                            .unwrap();
                        assert!(
                            response.starts_with("HTTP/1.1 401 Unauthorized\r\n"),
                            "{response}"
                        );
                        assert!(
                            response.contains(&format!(
                                "WWW-Authenticate: {}\r\n",
                                super::WWW_AUTHENTICATE
                            )),
                            "{response}"
                        );
                        assert!(response.contains("Connection: close\r\n"), "{response}");
                        assert!(!response.contains("100 Continue"), "{response}");
                    }
                    let mut stream = tokio::net::TcpStream::connect(address).await.unwrap();
                    let head = format!(
                        "POST / HTTP/1.1\r\nHost: localhost\r\nContent-Length: {max}\r\n\r\n"
                    );
                    stream.write_all(head.as_bytes()).await.unwrap();
                    stream.write_all(&vec![b' '; max]).await.unwrap();
                    let mut response = String::new();
                    stream.read_to_string(&mut response).await.unwrap();
                    assert!(
                        response.starts_with("HTTP/1.1 401 Unauthorized\r\n"),
                        "{response}"
                    );
                    let not_found = reply(address, "POST", "/other", "", over).await.unwrap();
                    assert!(
                        not_found.starts_with("HTTP/1.1 404 Not Found\r\n"),
                        "{not_found}"
                    );
                    assert!(not_found.contains("Connection: close\r\n"), "{not_found}");
                    let method_not_allowed = reply(address, "GET", "/", "", over).await.unwrap();
                    assert!(
                        method_not_allowed.starts_with("HTTP/1.1 405 Method Not Allowed\r\n"),
                        "{method_not_allowed}"
                    );
                    assert!(
                        method_not_allowed.contains("Allow: POST\r\n"),
                        "{method_not_allowed}"
                    );
                    assert!(
                        method_not_allowed.contains("Connection: close\r\n"),
                        "{method_not_allowed}"
                    );
                    let too_large = reply(address, "POST", "/", &valid, max + 1).await.unwrap();
                    assert!(
                        too_large.starts_with("HTTP/1.1 413 Payload Too Large\r\n"),
                        "{too_large}"
                    );
                    assert!(too_large.contains("Connection: close\r\n"), "{too_large}");
                    assert_eq!(reply(address, "POST", "/", &valid, max).await, None);
                };
                let mut serve = std::pin::pin!(serve);
                let mut check = std::pin::pin!(check);
                std::future::poll_fn(|context| {
                    assert!(serve.as_mut().poll(context).is_pending());
                    check.as_mut().poll(context)
                })
                .await;
            });
    }

    #[test]
    fn a_standalone_node_has_no_peer_warning() {
        let chain =
            crate::chain_owner::test_support::TestChain::new(crate::chainparams::Network::Regtest);
        let now = std::time::Instant::now() + std::time::Duration::from_hours(1);
        let server = start_server(&chain, temp_cookie("standalone")).unwrap();
        assert_eq!(server.warnings_at(&[], now).len(), 1);
        let server = server.with_standalone(true);
        assert_eq!(server.warnings_at(&[], now), Vec::new());
    }

    #[test]
    fn denial_log_limiter_caps_burst_and_reports_suppressed_on_next_window() {
        let window = std::time::Duration::from_secs(5);
        let limiter = super::DenialLogLimiter::new(window, std::num::NonZeroU32::new(3).unwrap());
        let t0 = tokio::time::Instant::now();
        for _ in 0..3 {
            assert_eq!(
                limiter.check(t0),
                super::DenialLogDecision::Emit { suppressed: None }
            );
        }
        for offset_ms in [0_u64, 100, 4_999] {
            assert_eq!(
                limiter.check(t0 + std::time::Duration::from_millis(offset_ms)),
                super::DenialLogDecision::Suppress
            );
        }
        let t1 = t0 + window;
        assert_eq!(
            limiter.check(t1),
            super::DenialLogDecision::Emit {
                suppressed: std::num::NonZeroU64::new(3),
            }
        );
        assert_eq!(
            limiter.check(t1 + std::time::Duration::from_millis(1)),
            super::DenialLogDecision::Emit { suppressed: None }
        );
        assert_eq!(
            limiter.check(t1 + std::time::Duration::from_millis(2)),
            super::DenialLogDecision::Emit { suppressed: None }
        );
        assert_eq!(
            limiter.check(t1 + std::time::Duration::from_millis(3)),
            super::DenialLogDecision::Suppress
        );
        assert_eq!(
            limiter.check(t1 + window),
            super::DenialLogDecision::Emit {
                suppressed: std::num::NonZeroU64::new(1),
            }
        );

        let single = super::DenialLogLimiter::new(window, std::num::NonZeroU32::MIN);
        assert_eq!(
            single.check(t0),
            super::DenialLogDecision::Emit { suppressed: None }
        );
        assert_eq!(
            single.check(t0 + std::time::Duration::from_millis(1)),
            super::DenialLogDecision::Suppress
        );
        assert_eq!(
            single.check(t0 + window),
            super::DenialLogDecision::Emit {
                suppressed: std::num::NonZeroU64::new(1),
            }
        );
        assert_eq!(
            single.check(t0 + window + window),
            super::DenialLogDecision::Emit { suppressed: None }
        );
    }

    #[test]
    fn forbidden_method_body_bounds_length_and_sanitizes_control_chars() {
        assert_eq!(
            super::forbidden_method_body("stop"),
            "forbidden: method stop not allowed\n"
        );
        assert_eq!(
            super::forbidden_method_body("bad\r\nmethod\0name"),
            "forbidden: method bad??method?name not allowed\n"
        );
        let long_method = "a".repeat(super::DENIED_METHOD_LENGTH_MAX + 32);
        let formatted = super::forbidden_method_body(&long_method);
        assert!(formatted.len() <= crate::http::FORBIDDEN_BODY_LENGTH_MAX);
        assert_eq!(
            formatted,
            format!(
                "forbidden: method {}... not allowed\n",
                "a".repeat(super::DENIED_METHOD_LENGTH_MAX)
            )
        );
    }

    #[test]
    fn tcp_server_reports_whitelist_and_default_denials() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_io()
            .enable_time()
            .build()
            .unwrap();
        let chain =
            crate::chain_owner::test_support::TestChain::new(crate::chainparams::Network::Regtest);
        let alice_auth = super::RpcAuth::parse(
            "alice:f7efda5c189b999524f151318c0c86d5$6dcbfd927b54a01434d4c56e91fd0ea6e9a9f3122d6cbab322f9858bddd5210e",
        )
        .unwrap();
        let bob_auth = super::RpcAuth::parse(
            "bob:ff$d0df5a96a55ca1acaf8b9d928c7ee4e3764a092002edd678b7f7f4746ca30969",
        )
        .unwrap();
        let config = super::AuthConfig::new(None, vec![alice_auth, bob_auth]).unwrap();
        let whitelist = super::RpcWhitelist::new(
            &[super::RpcWhitelistEntry::parse("alice:getblockcount").unwrap()],
            false,
        );
        let server = start_server(&chain, config)
            .unwrap()
            .with_whitelist(whitelist);
        let alice = encode_base64(b"alice:correct:horse");
        let bob = encode_base64(b"bob:");

        runtime.block_on(async {
            let listener = super::Server::listen("127.0.0.1:0".parse().unwrap()).unwrap();
            let address = listener.local_addr().unwrap();
            let recorded = std::cell::RefCell::new(Vec::new());
            let serve = server.serve(
                listener,
                |failure| -> Result<(), super::Failure> { Err(failure) },
                |denial| -> Result<(), super::Failure> {
                    let entry = match denial {
                        super::Denial::AllowIp { .. }
                        | super::Denial::AllowIpDropped { .. }
                        | super::Denial::Auth { .. } => {
                            unreachable!("local loopback with valid credentials is allowed")
                        }
                        super::Denial::Whitelist { user, method }
                        | super::Denial::WhitelistDefault { user, method } => {
                            (denial.reason(), user.to_owned(), method.to_owned())
                        }
                    };
                    recorded.borrow_mut().push(entry);
                    Ok(())
                },
            );
            let check = async {
                let send = async |auth: &str, body: &str| {
                    let req = format!(
                        "POST / HTTP/1.1\r\nHost: localhost\r\nAuthorization: Basic {auth}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let mut stream = tokio::net::TcpStream::connect(address).await.unwrap();
                    stream.write_all(req.as_bytes()).await.unwrap();
                    stream.shutdown().await.unwrap();
                    let mut reply = String::new();
                    stream.read_to_string(&mut reply).await.unwrap();
                    reply
                };
                let batch_reply = send(
                    &alice,
                    r#"[{"jsonrpc":"2.0","id":1,"method":"getblockcount","params":[]},{"jsonrpc":"2.0","id":2,"method":"uptime","params":[]},{"jsonrpc":"2.0","id":3,"method":"stop","params":[]}]"#,
                )
                .await;
                assert!(batch_reply.starts_with("HTTP/1.1 403 Forbidden\r\n"), "{batch_reply}");
                assert!(
                    batch_reply.ends_with("\r\n\r\nforbidden: method uptime not allowed\n"),
                    "{batch_reply}"
                );
                let default_reply = send(
                    &bob,
                    r#"{"jsonrpc":"2.0","id":4,"method":"getblockcount","params":[]}"#,
                )
                .await;
                assert!(default_reply.starts_with("HTTP/1.1 403 Forbidden\r\n"), "{default_reply}");
                assert!(
                    default_reply.ends_with("\r\n\r\nforbidden: user has no rpc-whitelist rule\n"),
                    "{default_reply}"
                );
            };
            let mut serve = std::pin::pin!(serve);
            let mut check = std::pin::pin!(check);
            std::future::poll_fn(|context| {
                assert!(serve.as_mut().poll(context).is_pending());
                check.as_mut().poll(context)
            })
            .await;
            let recorded = recorded.borrow();
            assert_eq!(
                *recorded,
                vec![
                    (
                        super::DenialReason::Whitelist,
                        String::from("alice"),
                        String::from("uptime"),
                    ),
                    (
                        super::DenialReason::WhitelistDefault,
                        String::from("bob"),
                        String::from("getblockcount"),
                    ),
                ]
            );
        });
    }

    #[test]
    fn serve_aborts_immediately_on_whitelist_denial_callback_error_while_wait_is_active() {
        use tokio::io::AsyncWriteExt;

        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_io()
            .enable_time()
            .build()
            .unwrap();
        let chain =
            crate::chain_owner::test_support::TestChain::new(crate::chainparams::Network::Regtest);
        let alice_auth = super::RpcAuth::parse(
            "alice:f7efda5c189b999524f151318c0c86d5$6dcbfd927b54a01434d4c56e91fd0ea6e9a9f3122d6cbab322f9858bddd5210e",
        )
        .unwrap();
        let config = super::AuthConfig::new(None, vec![alice_auth]).unwrap();
        let whitelist = super::RpcWhitelist::new(
            &[super::RpcWhitelistEntry::parse("alice:waitfornewblock").unwrap()],
            false,
        );
        let server = start_server(&chain, config)
            .unwrap()
            .with_whitelist(whitelist);
        let alice = encode_base64(b"alice:correct:horse");

        runtime.block_on(async {
            let listener = super::Server::listen("127.0.0.1:0".parse().unwrap()).unwrap();
            let address = listener.local_addr().unwrap();
            let serve = server.serve(
                listener,
                |_| Ok(()),
                |denial| {
                    assert_eq!(denial.reason(), super::DenialReason::Whitelist);
                    Err("denial-log-failed")
                },
            );
            let clients = async {
                let wait_body =
                    r#"{"jsonrpc":"2.0","id":1,"method":"waitfornewblock","params":[0]}"#;
                let wait_req = format!(
                    "POST / HTTP/1.1\r\nHost: localhost\r\nAuthorization: Basic {alice}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{wait_body}",
                    wait_body.len()
                );
                let mut waiter = tokio::net::TcpStream::connect(address).await.unwrap();
                waiter.write_all(wait_req.as_bytes()).await.unwrap();
                while server.waits.available_permits() == crate::http::WAITS_MAX {
                    tokio::time::sleep(std::time::Duration::from_millis(1)).await;
                }

                let denied_body = r#"{"jsonrpc":"2.0","id":2,"method":"stop","params":[]}"#;
                let denied_req = format!(
                    "POST / HTTP/1.1\r\nHost: localhost\r\nAuthorization: Basic {alice}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{denied_body}",
                    denied_body.len()
                );
                let mut denied = tokio::net::TcpStream::connect(address).await.unwrap();
                denied.write_all(denied_req.as_bytes()).await.unwrap();
                std::future::pending::<()>().await;
                drop((waiter, denied));
            };
            let mut serve = std::pin::pin!(serve);
            let mut clients = std::pin::pin!(clients);
            let result = tokio::time::timeout(
                std::time::Duration::from_secs(2),
                std::future::poll_fn(|context| {
                    let _ = clients.as_mut().poll(context);
                    serve.as_mut().poll(context)
                }),
            )
            .await
            .expect("serve must not hang on active wait when denial callback fails");
            assert_eq!(result, Err("denial-log-failed"));
        });
    }

    #[test]
    fn tcp_server_reports_allowip_dropped_and_rate_limits_denial_logs() {
        use tokio::io::AsyncReadExt;

        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_io()
            .enable_time()
            .build()
            .unwrap();
        let chain =
            crate::chain_owner::test_support::TestChain::new(crate::chainparams::Network::Regtest);
        let metrics = crate::metrics::Metrics::from_handle(&chain.handle);
        let alice_auth = super::RpcAuth::parse(
            "alice:0123456789abcdef$ee27c3d3f5e42466e566253c7e51d2d79f81878e74e478926520e31700807b1c",
        )
        .unwrap();
        let config = super::AuthConfig::new(None, vec![alice_auth]).unwrap();
        let lan_only =
            super::RpcAllowList::new(vec![super::RpcAllowIp::parse("10.0.0.0/24").unwrap()]);
        let server = start_server(&chain, config)
            .unwrap()
            .with_allow_list(lan_only);

        runtime.block_on(async {
            let listener = super::Server::listen("127.0.0.1:0".parse().unwrap()).unwrap();
            let address = listener.local_addr().unwrap();
            let limiter = super::DenialLogLimiter::default();
            let logs = std::cell::RefCell::new(Vec::new());
            let serve = server.serve(
                listener,
                |failure| -> Result<(), super::Failure> { Err(failure) },
                |denial| -> Result<(), super::Failure> {
                    metrics.rpc_denied(denial.reason());
                    if let super::DenialLogDecision::Emit { suppressed } =
                        limiter.check(tokio::time::Instant::now())
                    {
                        let mut out = Vec::new();
                        crate::logging::Event::RpcDenied { denial, suppressed }
                            .write(&mut out)
                            .unwrap();
                        logs.borrow_mut().push(String::from_utf8(out).unwrap());
                    }
                    Ok(())
                },
            );
            let check = async {
                let mut held = Vec::new();
                for _ in 0..8 {
                    let mut stream = tokio::net::TcpStream::connect(address).await.unwrap();
                    let mut reply = String::new();
                    stream.read_to_string(&mut reply).await.unwrap();
                    assert!(reply.starts_with("HTTP/1.1 403 Forbidden\r\n"), "{reply}");
                    assert!(
                        reply.ends_with("\r\n\r\nforbidden: client IP not allowed\n"),
                        "{reply}"
                    );
                    held.push(stream);
                }
                let mut dropped_stream = tokio::net::TcpStream::connect(address).await.unwrap();
                let mut buf = [0_u8; 64];
                assert_eq!(dropped_stream.read(&mut buf).await.unwrap(), 0);
                drop(held);
            };
            let mut serve = std::pin::pin!(serve);
            let mut check = std::pin::pin!(check);
            std::future::poll_fn(|context| {
                assert!(serve.as_mut().poll(context).is_pending());
                check.as_mut().poll(context)
            })
            .await;

            let text = metrics.text();
            assert!(
                text.contains("elo_rpc_denials_total{reason=\"allowip\"} 8\n"),
                "{text}"
            );
            assert!(
                text.contains("elo_rpc_denials_total{reason=\"allowip_dropped\"} 1\n"),
                "{text}"
            );
            assert_eq!(
                logs.borrow().len(),
                usize::try_from(super::DENIAL_LOG_BURST_MAX.get()).unwrap()
            );
            assert!(
                logs.borrow().iter().all(
                    |line| line.starts_with("level=warn event=rpc_denied reason=allowip peer=")
                )
            );
        });
    }

    #[test]
    fn denial_reason_auth_metadata_and_denial_mapping() {
        let peer: std::net::SocketAddr = "127.0.0.1:41234".parse().unwrap();
        assert_eq!(super::DenialReason::ALL.len(), 5);
        assert_eq!(super::DenialReason::ALL[4], super::DenialReason::Auth);
        assert_eq!(super::DenialReason::Auth.name(), "auth");
        assert_eq!(super::DenialReason::Auth.index(), 4);
        assert_eq!(
            super::Denial::Auth { peer }.reason(),
            super::DenialReason::Auth
        );
    }

    #[test]
    fn tcp_server_reports_auth_denials_and_rate_limits_without_leaking_credentials() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_io()
            .enable_time()
            .build()
            .unwrap();
        let chain =
            crate::chain_owner::test_support::TestChain::new(crate::chainparams::Network::Regtest);
        let metrics = crate::metrics::Metrics::from_handle(&chain.handle);
        let alice_auth = super::RpcAuth::parse(
            "alice:f7efda5c189b999524f151318c0c86d5$6dcbfd927b54a01434d4c56e91fd0ea6e9a9f3122d6cbab322f9858bddd5210e",
        )
        .unwrap();
        let config = super::AuthConfig::new(None, vec![alice_auth]).unwrap();
        let server = start_server(&chain, config).unwrap().with_rest(true);
        let wrong_basic = encode_base64(b"alice:wrong-secret-password");

        runtime.block_on(async {
            let listener = super::Server::listen("127.0.0.1:0".parse().unwrap()).unwrap();
            let address = listener.local_addr().unwrap();
            let limiter = super::DenialLogLimiter::default();
            let now = std::cell::Cell::new(tokio::time::Instant::now());
            let logs = std::cell::RefCell::new(Vec::new());
            let recorded_peers = std::cell::RefCell::new(Vec::new());
            let serve = server.serve(
                listener,
                |failure| -> Result<(), super::Failure> { Err(failure) },
                |denial| -> Result<(), super::Failure> {
                    metrics.rpc_denied(denial.reason());
                    match denial {
                        super::Denial::Auth { peer } => recorded_peers.borrow_mut().push(peer),
                        other => panic!("unexpected denial: {other:?}"),
                    }
                    if let super::DenialLogDecision::Emit { suppressed } = limiter.check(now.get())
                    {
                        let mut out = Vec::new();
                        crate::logging::Event::RpcDenied { denial, suppressed }
                            .write(&mut out)
                            .unwrap();
                        logs.borrow_mut().push(String::from_utf8(out).unwrap());
                    }
                    Ok(())
                },
            );
            let sent_peers = std::cell::RefCell::new(Vec::new());
            let check = async {
                let send_raw = async |raw: &str| {
                    let mut stream = tokio::net::TcpStream::connect(address).await.unwrap();
                    let local = stream.local_addr().unwrap();
                    stream.write_all(raw.as_bytes()).await.unwrap();
                    stream.shutdown().await.unwrap();
                    let mut reply = String::new();
                    stream.read_to_string(&mut reply).await.unwrap();
                    (local, reply)
                };

                let probes = [
                    String::from(
                        "POST / HTTP/1.1\r\nHost: localhost\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}",
                    ),
                    String::from(
                        "POST / HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer secret-token\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}",
                    ),
                    String::from(
                        "POST / HTTP/1.1\r\nHost: localhost\r\nAuthorization: Basic !!!not-base64!!!\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}",
                    ),
                    format!(
                        "POST / HTTP/1.1\r\nHost: localhost\r\nAuthorization: Basic {wrong_basic}\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{{}}"
                    ),
                ];

                for index in 0..10 {
                    let probe = &probes[index % probes.len()];
                    let (local, reply) = send_raw(probe).await;
                    assert!(
                        reply.starts_with("HTTP/1.1 401 Unauthorized\r\n"),
                        "{reply}"
                    );
                    assert!(
                        reply.contains("WWW-Authenticate: Basic realm=\"jsonrpc\"\r\n"),
                        "{reply}"
                    );
                    sent_peers.borrow_mut().push(local);
                }

                let (_, rest_reply) = send_raw(
                    "GET /rest/chaininfo.json HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
                )
                .await;
                assert!(rest_reply.starts_with("HTTP/1.1 200 OK\r\n"), "{rest_reply}");

                let (_, not_found_reply) = send_raw(
                    "POST /other HTTP/1.1\r\nHost: localhost\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}",
                )
                .await;
                assert!(
                    not_found_reply.starts_with("HTTP/1.1 404 Not Found\r\n"),
                    "{not_found_reply}"
                );

                let (_, method_not_allowed_reply) = send_raw(
                    "GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
                )
                .await;
                assert!(
                    method_not_allowed_reply.starts_with("HTTP/1.1 405 Method Not Allowed\r\n"),
                    "{method_not_allowed_reply}"
                );

                now.set(now.get() + super::DENIAL_LOG_WINDOW);
                let (local, reply) = send_raw(&probes[3]).await;
                assert!(
                    reply.starts_with("HTTP/1.1 401 Unauthorized\r\n"),
                    "{reply}"
                );
                sent_peers.borrow_mut().push(local);
            };
            let mut serve = std::pin::pin!(serve);
            let mut check = std::pin::pin!(check);
            std::future::poll_fn(|context| {
                assert!(serve.as_mut().poll(context).is_pending());
                check.as_mut().poll(context)
            })
            .await;

            assert_eq!(*recorded_peers.borrow(), *sent_peers.borrow());

            let text = metrics.text();
            assert!(
                text.contains("elo_rpc_denials_total{reason=\"auth\"} 11\n"),
                "{text}"
            );
            assert!(
                text.contains("elo_rpc_denials_total{reason=\"allowip\"} 0\n"),
                "{text}"
            );
            assert!(
                text.contains("elo_rpc_denials_total{reason=\"allowip_dropped\"} 0\n"),
                "{text}"
            );
            assert!(
                text.contains("elo_rpc_denials_total{reason=\"whitelist\"} 0\n"),
                "{text}"
            );
            assert!(
                text.contains("elo_rpc_denials_total{reason=\"whitelist_default\"} 0\n"),
                "{text}"
            );

            let logs = logs.borrow();
            assert_eq!(
                logs.len(),
                usize::try_from(super::DENIAL_LOG_BURST_MAX.get()).unwrap() + 1
            );
            for (index, line) in logs.iter().enumerate() {
                assert!(
                    line.starts_with("level=warn event=rpc_denied reason=auth peer="),
                    "{line}"
                );
                assert!(!line.contains("secret-token"), "{line}");
                assert!(!line.contains("wrong-secret-password"), "{line}");
                assert!(!line.contains("alice"), "{line}");
                assert!(!line.contains("Authorization"), "{line}");
                if index < usize::try_from(super::DENIAL_LOG_BURST_MAX.get()).unwrap() {
                    let expected_peer = sent_peers.borrow()[index];
                    assert_eq!(
                        *line,
                        format!("level=warn event=rpc_denied reason=auth peer={expected_peer}\n")
                    );
                } else {
                    let expected_peer = sent_peers.borrow()[10];
                    assert_eq!(
                        *line,
                        format!(
                            "level=warn event=rpc_denied reason=auth peer={expected_peer} suppressed=2\n"
                        )
                    );
                }
            }
        });
    }

    #[test]
    fn serve_aborts_immediately_on_auth_denial_callback_error_while_wait_is_active() {
        use tokio::io::AsyncWriteExt;

        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_io()
            .enable_time()
            .build()
            .unwrap();
        let chain =
            crate::chain_owner::test_support::TestChain::new(crate::chainparams::Network::Regtest);
        let alice_auth = super::RpcAuth::parse(
            "alice:f7efda5c189b999524f151318c0c86d5$6dcbfd927b54a01434d4c56e91fd0ea6e9a9f3122d6cbab322f9858bddd5210e",
        )
        .unwrap();
        let config = super::AuthConfig::new(None, vec![alice_auth]).unwrap();
        let server = start_server(&chain, config).unwrap();
        let alice = encode_base64(b"alice:correct:horse");

        runtime.block_on(async {
            let listener = super::Server::listen("127.0.0.1:0".parse().unwrap()).unwrap();
            let address = listener.local_addr().unwrap();
            let denied_peer = std::cell::Cell::new(None);
            let serve = server.serve(
                listener,
                |_| Ok(()),
                |denial| {
                    match denial {
                        super::Denial::Auth { peer } => denied_peer.set(Some(peer)),
                        other => panic!("unexpected denial: {other:?}"),
                    }
                    Err("auth-denial-log-failed")
                },
            );
            let expected_peer = std::cell::Cell::new(None);
            let clients = async {
                let wait_body =
                    r#"{"jsonrpc":"2.0","id":1,"method":"waitfornewblock","params":[0]}"#;
                let wait_req = format!(
                    "POST / HTTP/1.1\r\nHost: localhost\r\nAuthorization: Basic {alice}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{wait_body}",
                    wait_body.len()
                );
                let mut waiter = tokio::net::TcpStream::connect(address).await.unwrap();
                waiter.write_all(wait_req.as_bytes()).await.unwrap();
                while server.waits.available_permits() == crate::http::WAITS_MAX {
                    tokio::time::sleep(std::time::Duration::from_millis(1)).await;
                }

                let mut denied = tokio::net::TcpStream::connect(address).await.unwrap();
                expected_peer.set(Some(denied.local_addr().unwrap()));
                denied
                    .write_all(
                        b"POST / HTTP/1.1\r\nHost: localhost\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}",
                    )
                    .await
                    .unwrap();
                std::future::pending::<()>().await;
                drop((waiter, denied));
            };
            let mut serve = std::pin::pin!(serve);
            let mut clients = std::pin::pin!(clients);
            let result = tokio::time::timeout(
                std::time::Duration::from_secs(2),
                std::future::poll_fn(|context| {
                    let _ = clients.as_mut().poll(context);
                    serve.as_mut().poll(context)
                }),
            )
            .await
            .expect("serve must not hang on active wait when auth denial callback fails");
            assert_eq!(result, Err("auth-denial-log-failed"));
            assert_eq!(denied_peer.get(), expected_peer.get());
        });
    }

    #[test]
    fn keep_alive_connection_reports_auth_denial_with_same_peer_and_closes() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_io()
            .enable_time()
            .build()
            .unwrap();
        let chain =
            crate::chain_owner::test_support::TestChain::new(crate::chainparams::Network::Regtest);
        let alice_auth = super::RpcAuth::parse(
            "alice:f7efda5c189b999524f151318c0c86d5$6dcbfd927b54a01434d4c56e91fd0ea6e9a9f3122d6cbab322f9858bddd5210e",
        )
        .unwrap();
        let config = super::AuthConfig::new(None, vec![alice_auth]).unwrap();
        let server = start_server(&chain, config).unwrap();
        let good_basic = encode_base64(b"alice:correct:horse");
        let wrong_basic = encode_base64(b"alice:wrong");

        runtime.block_on(async {
            let listener = super::Server::listen("127.0.0.1:0".parse().unwrap()).unwrap();
            let address = listener.local_addr().unwrap();
            let recorded_peers = std::cell::RefCell::new(Vec::new());
            let serve = server.serve(
                listener,
                |failure| -> Result<(), super::Failure> { Err(failure) },
                |denial| -> Result<(), super::Failure> {
                    match denial {
                        super::Denial::Auth { peer } => recorded_peers.borrow_mut().push(peer),
                        other => panic!("unexpected denial: {other:?}"),
                    }
                    Ok(())
                },
            );
            let client_peer = std::cell::Cell::new(None);
            let check = async {
                let mut stream = tokio::net::TcpStream::connect(address).await.unwrap();
                client_peer.set(Some(stream.local_addr().unwrap()));

                let good_body = r#"{"jsonrpc":"2.0","id":1,"method":"getblockcount","params":[]}"#;
                let good_req = format!(
                    "POST / HTTP/1.1\r\nHost: localhost\r\nAuthorization: Basic {good_basic}\r\nContent-Length: {}\r\n\r\n{good_body}",
                    good_body.len()
                );
                let bad_req = format!(
                    "POST / HTTP/1.1\r\nHost: localhost\r\nAuthorization: Basic {wrong_basic}\r\nContent-Length: 2\r\n\r\n{{}}"
                );
                stream.write_all(good_req.as_bytes()).await.unwrap();
                stream.write_all(bad_req.as_bytes()).await.unwrap();
                stream.shutdown().await.unwrap();

                let mut replies = String::new();
                stream.read_to_string(&mut replies).await.unwrap();
                let (first, second) = replies
                    .split_once("\nHTTP/1.1 ")
                    .expect("keep-alive reply followed by second HTTP response");
                assert!(first.starts_with("HTTP/1.1 200 OK\r\n"), "{first}");
                assert!(second.starts_with("401 Unauthorized\r\n"), "{second}");
                assert!(second.contains("Connection: close\r\n"), "{second}");
            };
            let mut serve = std::pin::pin!(serve);
            let mut check = std::pin::pin!(check);
            std::future::poll_fn(|context| {
                assert!(serve.as_mut().poll(context).is_pending());
                check.as_mut().poll(context)
            })
            .await;

            assert_eq!(*recorded_peers.borrow(), [client_peer.get().unwrap()]);
        });
    }

    pub(super) fn basic_auth(server: &super::Server) -> String {
        format!(
            "Basic {}",
            encode_base64(cookie_credentials(server).as_bytes())
        )
    }

    #[test]
    fn getblockchaininfo_has_the_challenge_only_on_signet() {
        for (network, chain_name, challenge) in [
            (crate::chainparams::Network::Mainnet, "main", None),
            (crate::chainparams::Network::Testnet4, "testnet4", None),
            (crate::chainparams::Network::Regtest, "regtest", None),
            (
                crate::chainparams::Network::Signet,
                "signet",
                Some(
                    "512103ad5e0edad18cb1f0fc0d28a3d4f1f3e445640337489abb10404f2d1e086be430210359ef5021964fe22d6f8e05b2463c9540ce96883fe3b278760f048f5189f2e6c452ae",
                ),
            ),
            (
                crate::fixtures::mutinynet(),
                "signet",
                Some(crate::fixtures::MUTINYNET_CHALLENGE),
            ),
        ] {
            let chain = crate::chain_owner::test_support::TestChain::from_chain(
                crate::chain::Chain::new(network),
            );
            let server = start_server(&chain, temp_cookie(network.dir_name())).unwrap();
            let info = server.get_blockchain_info();
            assert_eq!(field(&info, "chain").as_str(), Some(chain_name));
            let crate::json::Value::Object(fields) = &info else {
                panic!("expected an object");
            };
            let found = fields.iter().find(|(name, _)| name == "signet_challenge");
            assert_eq!(found.and_then(|(_, value)| value.as_str()), challenge);
        }
    }

    #[test]
    fn getnetworkinfo_localaddresses_tracks_externalip_and_live_onion_updates() {
        let chain =
            crate::chain_owner::test_support::TestChain::new(crate::chainparams::Network::Regtest);
        let shared = crate::net::SharedLocalAddresses::new();
        let ext_v4 =
            crate::net::NetSocketAddr::from_socket_addr("203.0.113.10:8333".parse().unwrap());
        let ext_v6 =
            crate::net::NetSocketAddr::from_socket_addr("[2001:db8::10]:8333".parse().unwrap());
        let onion = crate::net::NetSocketAddr::tor_v3([0x77u8; crate::net::TORV3_PUBKEY_LEN], 8333);
        shared.insert(ext_v4, crate::net::LocalScore::Manual);
        shared.insert(ext_v6, crate::net::LocalScore::Manual);

        let server = super::Server::start_with_handle_and_proxy(
            chain.handle.clone(),
            super::AuthConfig::new(Some(temp_cookie("live_local_addrs")), Vec::new()).unwrap(),
            std::time::Instant::now(),
            Vec::new,
            || false,
            crate::net::ProxyConfig::default(),
        )
        .unwrap()
        .with_local_addresses(shared.clone());

        let info = server.get_network_info();
        let crate::json::Value::Array(addrs) = field(&info, "localaddresses") else {
            panic!("expected array");
        };
        assert_eq!(addrs.len(), 2);
        assert_eq!(field(&addrs[0], "address").as_str(), Some("203.0.113.10"));
        assert_eq!(field(&addrs[0], "score").as_i64(), Some(4));
        assert_eq!(field(&addrs[1], "address").as_str(), Some("2001:db8::10"));
        assert_eq!(field(&addrs[1], "score").as_i64(), Some(4));

        shared.insert(onion, crate::net::LocalScore::Onion);
        let info = server.get_network_info();
        let crate::json::Value::Array(addrs) = field(&info, "localaddresses") else {
            panic!("expected array");
        };
        assert_eq!(addrs.len(), 3);
        assert_eq!(
            field(&addrs[2], "address").as_str(),
            Some(onion.addr().to_string().as_str())
        );
        assert_eq!(field(&addrs[2], "port").as_i64(), Some(8333));
        assert_eq!(field(&addrs[2], "score").as_i64(), Some(3));

        shared.remove(onion, crate::net::LocalScore::Onion);
        let info = server.get_network_info();
        let crate::json::Value::Array(addrs) = field(&info, "localaddresses") else {
            panic!("expected array");
        };
        assert_eq!(addrs.len(), 2);
    }

    #[test]
    fn getnetworkinfo_and_getpeerinfo_report_inbound_peers_services_and_local_addresses() {
        let chain =
            crate::chain_owner::test_support::TestChain::new(crate::chainparams::Network::Regtest);
        let version = crate::net_processing::our_version(
            crate::net::RemoteAddr::Socket("127.0.0.1:18444".parse().unwrap()),
            1_700_000_000,
            42,
            crate::tx_relay::Relay::Transactions,
            crate::protocol::ServiceFlags::NETWORK_WITNESS,
            12,
        );
        let version_blocks_only = crate::net_processing::our_version(
            crate::net::RemoteAddr::Socket("127.0.0.1:18444".parse().unwrap()),
            1_700_000_000,
            43,
            crate::tx_relay::Relay::BlocksOnly,
            crate::protocol::ServiceFlags::NETWORK_WITNESS,
            12,
        );
        let inbound_peer = super::PeerInfo::inbound(
            1,
            crate::net::RemoteAddr::Socket("127.0.0.1:41000".parse().unwrap()),
            &version,
            1_700_000_001,
            None,
            None,
        );
        let inbound_blocks_only = super::PeerInfo::inbound(
            3,
            crate::net::RemoteAddr::Socket("127.0.0.1:41001".parse().unwrap()),
            &version_blocks_only,
            1_700_000_003,
            None,
            None,
        );
        let outbound_peer = super::PeerInfo::outbound(
            2,
            crate::net::RemoteAddr::Socket("127.0.0.1:18444".parse().unwrap()),
            &version,
            1_700_000_002,
            None,
            super::ConnectionType::OutboundFullRelay,
            None,
        );
        let peers = vec![inbound_peer, inbound_blocks_only, outbound_peer];
        let local_services = crate::protocol::ServiceFlags::NETWORK_WITNESS
            .with(crate::protocol::ServiceFlags::P2P_V2);
        let local_addresses = crate::net::SharedLocalAddresses::new();
        local_addresses.insert(
            crate::net::NetSocketAddr::from_socket_addr("127.0.0.1:18444".parse().unwrap()),
            crate::net::LocalScore::Bind,
        );
        let server = super::Server::start_with_handle_and_proxy(
            chain.handle.clone(),
            super::AuthConfig::new(Some(temp_cookie("inbound_rpc")), Vec::new()).unwrap(),
            std::time::Instant::now(),
            move || peers.clone(),
            || false,
            crate::net::ProxyConfig::default(),
        )
        .unwrap()
        .with_local_services(local_services)
        .with_local_addresses(local_addresses);

        let net_info = server.get_network_info();
        assert_eq!(field(&net_info, "connections").as_i64(), Some(3));
        assert_eq!(field(&net_info, "connections_in").as_i64(), Some(2));
        assert_eq!(field(&net_info, "connections_out").as_i64(), Some(1));
        assert_eq!(
            field(&net_info, "localservices").as_str(),
            Some("0000000000000809")
        );
        let crate::json::Value::Array(names) = field(&net_info, "localservicesnames") else {
            panic!("expected array");
        };
        let names: Vec<_> = names.iter().filter_map(|v| v.as_str()).collect();
        assert_eq!(names, vec!["NETWORK", "WITNESS", "P2P_V2"]);
        let utreexo_flags_json = super::service_flag_names_json(
            local_services
                .with(crate::protocol::ServiceFlags::UTREEXO)
                .with(crate::protocol::ServiceFlags::UTREEXO_ARCHIVE),
        );
        let crate::json::Value::Array(ref utreexo_names) = utreexo_flags_json else {
            panic!("expected array");
        };
        let utreexo_names: Vec<_> = utreexo_names.iter().filter_map(|v| v.as_str()).collect();
        assert_eq!(
            utreexo_names,
            vec!["NETWORK", "WITNESS", "P2P_V2", "UTREEXO", "UTREEXO_ARCHIVE"]
        );
        let crate::json::Value::Array(local_addrs) = field(&net_info, "localaddresses") else {
            panic!("expected array");
        };
        assert_eq!(local_addrs.len(), 1);
        assert_eq!(
            field(&local_addrs[0], "address").as_str(),
            Some("127.0.0.1")
        );
        assert_eq!(field(&local_addrs[0], "port").as_i64(), Some(18444));

        let peer_info = server.get_peer_info();
        let crate::json::Value::Array(ref entries) = peer_info else {
            panic!("expected array");
        };
        assert_eq!(entries.len(), 3);
        assert_eq!(field(&entries[0], "inbound").as_bool(), Some(true));
        assert_eq!(field(&entries[0], "relaytxes").as_bool(), Some(true));
        assert_eq!(
            field(&entries[0], "connection_type").as_str(),
            Some("inbound")
        );
        assert_eq!(field(&entries[1], "inbound").as_bool(), Some(true));
        assert_eq!(field(&entries[1], "relaytxes").as_bool(), Some(false));
        assert_eq!(
            field(&entries[1], "connection_type").as_str(),
            Some("inbound")
        );
        assert_eq!(field(&entries[2], "inbound").as_bool(), Some(false));
        assert_eq!(field(&entries[2], "relaytxes").as_bool(), Some(true));
        assert_eq!(
            field(&entries[2], "connection_type").as_str(),
            Some("outbound-full-relay")
        );
        assert_eq!(
            field(&entries[0], "network").as_str(),
            Some("not_publicly_routable")
        );
        assert_eq!(
            super::ConnectionType::InboundOnion.network_name(&crate::net::RemoteAddr::Socket(
                "127.0.0.1:41000".parse().unwrap()
            )),
            "onion"
        );

        let full_peers: Vec<_> = (0..crate::p2p_bounds::PEERS_COUNT_MAX)
            .map(|idx| {
                super::PeerInfo::inbound(
                    u64::try_from(idx + 1).unwrap(),
                    crate::net::RemoteAddr::Socket(
                        format!("127.0.0.1:{}", 41_000 + idx).parse().unwrap(),
                    ),
                    &version,
                    1_700_000_001,
                    None,
                    None,
                )
            })
            .collect();
        let full_server = super::Server::start_with_handle_and_proxy(
            chain.handle.clone(),
            super::AuthConfig::new(Some(temp_cookie("inbound_rpc_full")), Vec::new()).unwrap(),
            std::time::Instant::now(),
            move || full_peers.clone(),
            || false,
            crate::net::ProxyConfig::default(),
        )
        .unwrap();
        let full_info = full_server.get_network_info();
        assert_eq!(
            field(&full_info, "connections_in").as_i64(),
            Some(i64::try_from(crate::p2p_bounds::PEERS_COUNT_MAX).unwrap())
        );
        let full_peer_info = full_server.get_peer_info();
        let crate::json::Value::Array(ref full_entries) = full_peer_info else {
            panic!("expected array");
        };
        assert_eq!(full_entries.len(), crate::p2p_bounds::PEERS_COUNT_MAX);
    }

    #[test]
    fn getpeerinfo_reports_capabilities_and_minfeefilter() {
        let chain =
            crate::chain_owner::test_support::TestChain::new(crate::chainparams::Network::Regtest);
        let addr: std::net::SocketAddr = "127.0.0.1:18444".parse().unwrap();
        let version_relay = crate::net_processing::our_version(
            crate::net::RemoteAddr::Socket(addr.into()),
            1_700_000_000,
            101,
            crate::tx_relay::Relay::Transactions,
            crate::protocol::ServiceFlags::NETWORK_WITNESS,
            12,
        );
        let version_blocks_only = crate::net_processing::our_version(
            crate::net::RemoteAddr::Socket(addr.into()),
            1_700_000_000,
            102,
            crate::tx_relay::Relay::BlocksOnly,
            crate::protocol::ServiceFlags::NETWORK_WITNESS,
            12,
        );

        let default_peer = super::PeerInfo::outbound(
            1,
            addr,
            &version_relay,
            1_700_000_001,
            None,
            super::ConnectionType::OutboundFullRelay,
            None,
        );
        let mut low_bw_wtxid = super::PeerInfo::connected(super::PeerInfoInit {
            id: 2,
            address: addr.into(),
            version: &version_relay,
            conntime: 1_700_000_002,
            session_id: None,
            connection_type: super::ConnectionType::OutboundFullRelay,
            mapped_as: None,
            tx_relay_protocol: crate::tx_relay::PeerProtocol::Wtxid,
            local_relay: crate::tx_relay::Relay::Transactions,
        });
        low_bw_wtxid.set_compact_block_v2(crate::net_processing::CompactBlockV2Mode::LowBandwidth);
        low_bw_wtxid.set_min_fee_filter(1_500);

        let mut high_bw_packages = super::PeerInfo::connected(super::PeerInfoInit {
            id: 3,
            address: addr.into(),
            version: &version_relay,
            conntime: 1_700_000_003,
            session_id: None,
            connection_type: super::ConnectionType::Manual,
            mapped_as: None,
            tx_relay_protocol: crate::tx_relay::PeerProtocol::WtxidPackagesV1,
            local_relay: crate::tx_relay::Relay::Transactions,
        });
        high_bw_packages
            .set_compact_block_v2(crate::net_processing::CompactBlockV2Mode::HighBandwidth);
        high_bw_packages.set_min_fee_filter(u64::MAX);

        let mut block_relay_only = super::PeerInfo::outbound(
            4,
            addr,
            &version_relay,
            1_700_000_004,
            None,
            super::ConnectionType::BlockRelayOnly,
            None,
        );
        block_relay_only
            .set_compact_block_v2(crate::net_processing::CompactBlockV2Mode::HighBandwidth);

        let inbound_no_relay = super::PeerInfo::inbound(
            5,
            crate::net::RemoteAddr::Socket("127.0.0.1:41005".parse().unwrap()),
            &version_blocks_only,
            1_700_000_005,
            None,
            None,
        );

        let peers = vec![
            default_peer,
            low_bw_wtxid,
            high_bw_packages,
            block_relay_only,
            inbound_no_relay,
        ];
        let server = super::Server::start_with_handle_and_proxy(
            chain.handle.clone(),
            super::AuthConfig::new(Some(temp_cookie("peer_capabilities")), Vec::new()).unwrap(),
            std::time::Instant::now(),
            move || peers.clone(),
            || false,
            crate::net::ProxyConfig::default(),
        )
        .unwrap();

        let peer_info = server.get_peer_info();
        let crate::json::Value::Array(ref entries) = peer_info else {
            panic!("expected array");
        };
        assert_eq!(entries.len(), 5);

        assert_eq!(field(&entries[0], "bip152_hb_to").as_bool(), Some(false));
        assert_eq!(field(&entries[0], "bip152_hb_from").as_bool(), Some(false));
        assert_eq!(
            field(&entries[0], "compact_block_v2").as_str(),
            Some("unsupported")
        );
        assert_eq!(field(&entries[0], "minfeefilter").to_json(), "0.00000000");
        assert_eq!(
            field(&entries[0], "tx_relay_protocol").as_str(),
            Some("txid")
        );

        assert_eq!(field(&entries[1], "bip152_hb_to").as_bool(), Some(false));
        assert_eq!(field(&entries[1], "bip152_hb_from").as_bool(), Some(false));
        assert_eq!(
            field(&entries[1], "compact_block_v2").as_str(),
            Some("low-bandwidth")
        );
        assert_eq!(field(&entries[1], "minfeefilter").to_json(), "0.00001500");
        assert_eq!(
            field(&entries[1], "tx_relay_protocol").as_str(),
            Some("wtxid")
        );

        assert_eq!(field(&entries[2], "bip152_hb_to").as_bool(), Some(false));
        assert_eq!(field(&entries[2], "bip152_hb_from").as_bool(), Some(true));
        assert_eq!(
            field(&entries[2], "compact_block_v2").as_str(),
            Some("high-bandwidth")
        );
        assert_eq!(
            field(&entries[2], "minfeefilter").to_json(),
            crate::json::Value::btc_amount(i64::MAX).to_json()
        );
        assert_eq!(
            field(&entries[2], "tx_relay_protocol").as_str(),
            Some("wtxid-packages-v1")
        );

        assert_eq!(field(&entries[3], "relaytxes").as_bool(), Some(false));
        assert_eq!(field(&entries[3], "bip152_hb_to").as_bool(), Some(false));
        assert_eq!(field(&entries[3], "bip152_hb_from").as_bool(), Some(true));
        assert_eq!(
            field(&entries[3], "compact_block_v2").as_str(),
            Some("high-bandwidth")
        );
        assert!(!has_field(&entries[3], "minfeefilter"));
        assert!(!has_field(&entries[3], "tx_relay_protocol"));

        assert_eq!(field(&entries[4], "relaytxes").as_bool(), Some(false));
        assert_eq!(field(&entries[4], "bip152_hb_to").as_bool(), Some(false));
        assert_eq!(field(&entries[4], "bip152_hb_from").as_bool(), Some(false));
        assert_eq!(
            field(&entries[4], "compact_block_v2").as_str(),
            Some("unsupported")
        );
        assert!(!has_field(&entries[4], "minfeefilter"));
        assert!(!has_field(&entries[4], "tx_relay_protocol"));
    }

    #[test]
    #[should_panic(expected = "min fee filter requires transaction relay")]
    fn set_min_fee_filter_rejects_non_relay_peer() {
        let addr: std::net::SocketAddr = "127.0.0.1:18444".parse().unwrap();
        let version_relay = crate::net_processing::our_version(
            crate::net::RemoteAddr::Socket(addr.into()),
            1_700_000_000,
            101,
            crate::tx_relay::Relay::Transactions,
            crate::protocol::ServiceFlags::NETWORK_WITNESS,
            12,
        );
        let mut peer = super::PeerInfo::outbound(
            1,
            addr,
            &version_relay,
            1_700_000_001,
            None,
            super::ConnectionType::BlockRelayOnly,
            None,
        );
        peer.set_min_fee_filter(1_000);
    }

    #[test]
    #[should_panic]
    fn set_compact_block_v2_rejects_regression_to_unsupported() {
        let addr: std::net::SocketAddr = "127.0.0.1:18444".parse().unwrap();
        let version_relay = crate::net_processing::our_version(
            crate::net::RemoteAddr::Socket(addr.into()),
            1_700_000_000,
            101,
            crate::tx_relay::Relay::Transactions,
            crate::protocol::ServiceFlags::NETWORK_WITNESS,
            12,
        );
        let mut peer = super::PeerInfo::outbound(
            1,
            addr,
            &version_relay,
            1_700_000_001,
            None,
            super::ConnectionType::OutboundFullRelay,
            None,
        );
        peer.set_compact_block_v2(crate::net_processing::CompactBlockV2Mode::LowBandwidth);
        peer.set_compact_block_v2(crate::net_processing::CompactBlockV2Mode::Unsupported);
    }

    #[test]
    fn getzmqnotifications_reports_disabled_single_shared_ipv6_and_ephemeral_endpoints() {
        let chain =
            crate::chain_owner::test_support::TestChain::new(crate::chainparams::Network::Regtest);

        let disabled = start_server(&chain, temp_cookie("zmq-disabled")).unwrap();
        let disabled_auth = basic_auth(&disabled);
        let empty = ok_json(post(
            &disabled,
            Some(&disabled_auth),
            r#"{"jsonrpc":"2.0","id":1,"method":"getzmqnotifications","params":[]}"#,
        ));
        assert_eq!(
            field(&empty, "result"),
            &crate::json::Value::Array(Vec::new())
        );

        let help_all = ok_json(post(
            &disabled,
            Some(&disabled_auth),
            r#"{"jsonrpc":"2.0","id":2,"method":"help","params":[]}"#,
        ));
        let help_text = field(&help_all, "result").as_str().unwrap();
        assert!(
            help_text.contains("\n\n== Zmq ==\ngetzmqnotifications"),
            "{help_text:?}"
        );

        let help_one = ok_json(post(
            &disabled,
            Some(&disabled_auth),
            r#"{"jsonrpc":"2.0","id":3,"method":"help","params":["getzmqnotifications"]}"#,
        ));
        let help_one_text = field(&help_one, "result").as_str().unwrap();
        assert!(
            help_one_text.starts_with(
                "getzmqnotifications\n\nReturns information about the active ZeroMQ notifications.\n\nResult:\n"
            ),
            "{help_one_text:?}"
        );

        for (invalid_params, expected_code) in [
            (r#"[1]"#, super::RPC_MISC_ERROR),
            (r#"{"extra":true}"#, super::RPC_INVALID_PARAMETER),
        ] {
            let body = format!(
                r#"{{"jsonrpc":"2.0","id":4,"method":"getzmqnotifications","params":{invalid_params}}}"#
            );
            let reply = ok_json(post(&disabled, Some(&disabled_auth), &body));
            assert_eq!(
                field(field(&reply, "error"), "code").as_i64(),
                Some(expected_code)
            );
        }

        let single_addr = crate::zmq::EndpointAddress::Tcp("127.0.0.1:28332".parse().unwrap());
        let single = start_server(&chain, temp_cookie("zmq-single"))
            .unwrap()
            .with_zmq_notifications(crate::zmq::Notifications::new().with(
                crate::zmq::Topic::RawBlock,
                single_addr,
                crate::zmq::HighWaterMark::DEFAULT,
            ));
        assert!(format!("{single:?}").contains("zmq_notifications"));
        let single_auth = basic_auth(&single);
        let single_reply = ok_json(post(
            &single,
            Some(&single_auth),
            r#"{"jsonrpc":"2.0","id":5,"method":"getzmqnotifications","params":[]}"#,
        ));
        let crate::json::Value::Array(items) = field(&single_reply, "result") else {
            panic!("expected array");
        };
        assert_eq!(items.len(), 1);
        assert_eq!(field(&items[0], "type").as_str(), Some("pubrawblock"));
        assert_eq!(
            field(&items[0], "address").as_str(),
            Some("tcp://127.0.0.1:28332")
        );
        assert_eq!(field(&items[0], "hwm").as_i64(), Some(1_000));

        let shared_ipv6 = crate::zmq::EndpointAddress::Tcp("[::1]:28333".parse().unwrap());
        let ipc_addr = crate::zmq::EndpointAddress::Ipc(
            crate::zmq::IpcPath::new("/run/elo/rawblock.sock").unwrap(),
        );
        let hashblock_hwm = crate::zmq::HighWaterMark::new(2_500).unwrap();
        let rawblock_hwm = crate::zmq::HighWaterMark::new(10_000).unwrap();
        let shared = start_server(&chain, temp_cookie("zmq-shared"))
            .unwrap()
            .with_zmq_notifications(
                crate::zmq::Notifications::new()
                    .with(
                        crate::zmq::Topic::HashBlock,
                        shared_ipv6.clone(),
                        hashblock_hwm,
                    )
                    .with(crate::zmq::Topic::RawBlock, shared_ipv6, rawblock_hwm)
                    .with(crate::zmq::Topic::RawBlock, ipc_addr, rawblock_hwm),
            );
        let shared_auth = basic_auth(&shared);
        let shared_reply = ok_json(post(
            &shared,
            Some(&shared_auth),
            r#"{"jsonrpc":"2.0","id":6,"method":"getzmqnotifications","params":{}}"#,
        ));
        let crate::json::Value::Array(shared_items) = field(&shared_reply, "result") else {
            panic!("expected array");
        };
        assert_eq!(shared_items.len(), 3);
        assert_eq!(
            field(&shared_items[0], "type").as_str(),
            Some("pubrawblock")
        );
        assert_eq!(
            field(&shared_items[0], "address").as_str(),
            Some("tcp://[::1]:28333")
        );
        assert_eq!(field(&shared_items[0], "hwm").as_i64(), Some(10_000));
        assert_eq!(
            field(&shared_items[1], "type").as_str(),
            Some("pubrawblock")
        );
        assert_eq!(
            field(&shared_items[1], "address").as_str(),
            Some("ipc:///run/elo/rawblock.sock")
        );
        assert_eq!(field(&shared_items[1], "hwm").as_i64(), Some(10_000));
        assert_eq!(
            field(&shared_items[2], "type").as_str(),
            Some("pubhashblock")
        );
        assert_eq!(
            field(&shared_items[2], "address").as_str(),
            Some("tcp://[::1]:28333")
        );
        assert_eq!(field(&shared_items[2], "hwm").as_i64(), Some(2_500));

        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_io()
            .build()
            .unwrap();
        let localhost_ephemeral = crate::zmq::EndpointAddress::Tcp(std::net::SocketAddr::from((
            std::net::Ipv4Addr::LOCALHOST,
            0,
        )));
        let notifications = runtime.block_on(async {
            let (_sender, publisher) = crate::zmq::bind(
                crate::zmq::Addresses {
                    rawblock: vec![localhost_ephemeral.clone()],
                    hashblock: vec![localhost_ephemeral.clone()],
                    rawtx: vec![localhost_ephemeral.clone()],
                    hashtx: vec![localhost_ephemeral.clone()],
                    sequence: vec![localhost_ephemeral.clone()],
                    hwm: crate::zmq::TopicHwm::default(),
                },
                || 0,
            )
            .unwrap()
            .unwrap();
            publisher.notifications()
        });
        let bound: Vec<_> = notifications.iter().collect();
        assert_eq!(bound.len(), 5);
        let expected_ephemeral: Vec<_> = bound
            .iter()
            .zip([
                "pubrawblock",
                "pubhashblock",
                "pubrawtx",
                "pubhashtx",
                "pubsequence",
            ])
            .map(|(notification, expected_type)| {
                assert!(!notification.address().is_ephemeral());
                (expected_type, notification.address().uri())
            })
            .collect();
        let ephemeral = start_server(&chain, temp_cookie("zmq-ephemeral"))
            .unwrap()
            .with_zmq_notifications(notifications);
        let ephemeral_auth = basic_auth(&ephemeral);
        let ephemeral_reply = ok_json(post(
            &ephemeral,
            Some(&ephemeral_auth),
            r#"{"jsonrpc":"2.0","id":7,"method":"getzmqnotifications","params":[]}"#,
        ));
        let crate::json::Value::Array(ephemeral_items) = field(&ephemeral_reply, "result") else {
            panic!("expected array");
        };
        assert_eq!(ephemeral_items.len(), 5);
        for (item, (expected_type, expected_address)) in
            ephemeral_items.iter().zip(expected_ephemeral.iter())
        {
            assert_eq!(field(item, "type").as_str(), Some(*expected_type));
            assert_eq!(
                field(item, "address").as_str(),
                Some(expected_address.as_str())
            );
            assert_eq!(field(item, "hwm").as_i64(), Some(1_000));
        }
    }

    #[test]
    fn decoderawtransaction_decodes_legacy_segwit_and_iswitness_modes() {
        use crate::serialize::{Decode, Encode};

        let chain =
            crate::chain_owner::test_support::TestChain::new(crate::chainparams::Network::Regtest);
        let server = start_server(&chain, temp_cookie("decode-raw-tx")).unwrap();
        let auth = basic_auth(&server);
        let call = |params: &str| {
            let body = format!(
                r#"{{"jsonrpc":"2.0","id":1,"method":"decoderawtransaction","params":{params}}}"#
            );
            let reply = ok_json(post(&server, Some(&auth), &body));
            field(&reply, "result").clone()
        };

        let p2wpkh_script = crate::fixtures::hex("0014751e76e8199196d454941c45d1b3a323f1433bd6");
        let legacy_tx = crate::transaction::Transaction::new(
            1,
            vec![crate::transaction::TxIn {
                previous_output: crate::transaction::OutPoint {
                    txid: bitcoin_hashes::sha256d::Hash::from_byte_array([0x11; 32]),
                    vout: 2,
                },
                script_sig: vec![0x51],
                sequence: 0xffff_fffe,
                witness: crate::transaction::Witness::default(),
            }],
            vec![crate::transaction::TxOut {
                value: 100_000_000,
                script_pubkey: p2wpkh_script.clone(),
            }],
            42,
        )
        .unwrap();
        let mut legacy_bytes = Vec::new();
        legacy_tx.encode(&mut legacy_bytes);
        let legacy_hex = crate::json::hex_lower(&legacy_bytes);

        for params in [
            format!(r#"["{legacy_hex}"]"#),
            format!(r#"["{legacy_hex}",true]"#),
            format!(r#"["{legacy_hex}",false]"#),
        ] {
            let result = call(&params);
            assert_eq!(
                field(&result, "txid").as_str(),
                Some(
                    crate::chain::hash_display(legacy_tx.txid())
                        .to_string()
                        .as_str()
                )
            );
            assert_eq!(
                field(&result, "hash").as_str(),
                Some(
                    crate::chain::hash_display(legacy_tx.wtxid())
                        .to_string()
                        .as_str()
                )
            );
            assert_eq!(field(&result, "version").as_i64(), Some(1));
            assert_eq!(
                field(&result, "size").as_i64(),
                Some(i64::try_from(legacy_bytes.len()).unwrap())
            );
            assert_eq!(field(&result, "locktime").as_i64(), Some(42));
            assert!(!has_field(&result, "fee"));
            assert!(!has_field(&result, "hex"));
            let crate::json::Value::Array(vin) = field(&result, "vin") else {
                panic!("expected vin array");
            };
            assert_eq!(vin.len(), 1);
            assert!(!has_field(&vin[0], "prevout"));
            assert_eq!(
                field(field(&vin[0], "scriptSig"), "asm").as_str(),
                Some("1")
            );
            let crate::json::Value::Array(vout) = field(&result, "vout") else {
                panic!("expected vout array");
            };
            assert_eq!(vout.len(), 1);
            assert_eq!(
                field(field(&vout[0], "scriptPubKey"), "address").as_str(),
                Some("bcrt1qw508d6qejxtdg4y5r3zarvary0c5xw7kygt080")
            );
        }

        let segwit_tx = crate::transaction::Transaction::new(
            2,
            vec![crate::transaction::TxIn {
                previous_output: crate::transaction::OutPoint {
                    txid: bitcoin_hashes::sha256d::Hash::from_byte_array([0x22; 32]),
                    vout: 0,
                },
                script_sig: Vec::new(),
                sequence: 0xffff_ffff,
                witness: crate::transaction::Witness::decode(&mut &[0x01, 0x02, 0xaa, 0xbb][..])
                    .unwrap(),
            }],
            vec![crate::transaction::TxOut {
                value: 50_000,
                script_pubkey: p2wpkh_script,
            }],
            0,
        )
        .unwrap();
        let mut segwit_bytes = Vec::new();
        segwit_tx.encode(&mut segwit_bytes);
        let segwit_hex = crate::json::hex_lower(&segwit_bytes);

        for params in [
            format!(r#"["{segwit_hex}"]"#),
            format!(r#"["{segwit_hex}",true]"#),
        ] {
            let result = call(&params);
            assert_ne!(
                field(&result, "txid").as_str(),
                field(&result, "hash").as_str()
            );
            let crate::json::Value::Array(vin) = field(&result, "vin") else {
                panic!("expected vin array");
            };
            assert_eq!(
                field(&vin[0], "txinwitness"),
                &crate::json::Value::Array(vec![crate::json::Value::String(String::from("aabb"))])
            );
        }
        assert_eq!(
            call_error(
                &server,
                &auth,
                "decoderawtransaction",
                &format!(r#"["{segwit_hex}",false]"#)
            )
            .0,
            super::RPC_DESERIALIZATION_ERROR
        );

        let no_input_hex = "020000000001e8030000000000000007000000";
        for params in [
            format!(r#"["{no_input_hex}"]"#),
            format!(r#"["{no_input_hex}",false]"#),
        ] {
            let result = call(&params);
            let crate::json::Value::Array(vin) = field(&result, "vin") else {
                panic!("expected vin array");
            };
            assert!(vin.is_empty());
            let crate::json::Value::Array(vout) = field(&result, "vout") else {
                panic!("expected vout array");
            };
            assert_eq!(vout.len(), 1);
            assert_eq!(field(&result, "locktime").as_i64(), Some(7));
        }
        assert_eq!(
            call_error(
                &server,
                &auth,
                "decoderawtransaction",
                &format!(r#"["{no_input_hex}",true]"#)
            )
            .0,
            super::RPC_DESERIALIZATION_ERROR
        );

        for (params, code) in [
            (String::from(r#"[""]"#), super::RPC_DESERIALIZATION_ERROR),
            (String::from(r#"["0"]"#), super::RPC_DESERIALIZATION_ERROR),
            (String::from(r#"["zz"]"#), super::RPC_DESERIALIZATION_ERROR),
            (
                format!(r#"["{legacy_hex}00"]"#),
                super::RPC_DESERIALIZATION_ERROR,
            ),
            (String::from("[]"), super::RPC_MISC_ERROR),
            (String::from("[123]"), super::RPC_TYPE_ERROR),
            (format!(r#"["{legacy_hex}","yes"]"#), super::RPC_TYPE_ERROR),
        ] {
            assert_eq!(
                call_error(&server, &auth, "decoderawtransaction", &params).0,
                code,
                "{params}"
            );
        }
    }

    #[test]
    fn decodescript_handles_standard_nonstandard_p2sh_and_segwit_scripts() {
        let chain =
            crate::chain_owner::test_support::TestChain::new(crate::chainparams::Network::Regtest);
        let server = start_server(&chain, temp_cookie("decode-script")).unwrap();
        let auth = basic_auth(&server);
        let call = |hex: &str| {
            let body =
                format!(r#"{{"jsonrpc":"2.0","id":1,"method":"decodescript","params":["{hex}"]}}"#);
            let reply = ok_json(post(&server, Some(&auth), &body));
            field(&reply, "result").clone()
        };

        let empty = call("");
        assert_eq!(field(&empty, "asm").as_str(), Some(""));
        assert_eq!(field(&empty, "type").as_str(), Some("nonstandard"));
        assert!(!has_field(&empty, "hex"));
        assert!(!has_field(&empty, "address"));
        assert!(has_field(&empty, "p2sh"));
        let empty_segwit = field(&empty, "segwit");
        assert_eq!(
            field(empty_segwit, "type").as_str(),
            Some("witness_v0_scripthash")
        );
        assert!(has_field(empty_segwit, "hex"));
        assert!(has_field(empty_segwit, "address"));
        assert!(has_field(empty_segwit, "p2sh-segwit"));

        let p2pkh = call("76a914243f1394f44554f4ce3fd68649c19adc483ce92488ac");
        assert_eq!(field(&p2pkh, "type").as_str(), Some("pubkeyhash"));
        assert_eq!(
            field(&p2pkh, "address").as_str(),
            Some("mipcBbFg9gMiCh81Kj8tqqdgoZub1ZJRfn")
        );
        assert!(has_field(&p2pkh, "p2sh"));
        let p2pkh_segwit = field(&p2pkh, "segwit");
        assert_eq!(
            field(p2pkh_segwit, "type").as_str(),
            Some("witness_v0_keyhash")
        );
        assert_eq!(
            field(p2pkh_segwit, "hex").as_str(),
            Some("0014243f1394f44554f4ce3fd68649c19adc483ce924")
        );
        assert!(has_field(p2pkh_segwit, "p2sh-segwit"));

        let p2sh = call("a9144e9f39ca4688ff102128ea4ccda34105324305b087");
        assert_eq!(field(&p2sh, "type").as_str(), Some("scripthash"));
        assert_eq!(
            field(&p2sh, "address").as_str(),
            Some("2MzQwSSnBHWHqSAqtTVQ6v47XtaisrJa1Vc")
        );
        assert!(!has_field(&p2sh, "p2sh"));
        assert!(!has_field(&p2sh, "segwit"));

        let p2wpkh = call("0014751e76e8199196d454941c45d1b3a323f1433bd6");
        assert_eq!(field(&p2wpkh, "type").as_str(), Some("witness_v0_keyhash"));
        assert_eq!(
            field(&p2wpkh, "address").as_str(),
            Some("bcrt1qw508d6qejxtdg4y5r3zarvary0c5xw7kygt080")
        );
        assert!(has_field(&p2wpkh, "p2sh"));
        assert!(!has_field(&p2wpkh, "segwit"));

        let p2tr = call("512079be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798");
        assert_eq!(field(&p2tr, "type").as_str(), Some("witness_v1_taproot"));
        assert!(!has_field(&p2tr, "p2sh"));
        assert!(!has_field(&p2tr, "segwit"));

        let witness_unknown = call("5204deadbeef");
        assert_eq!(
            field(&witness_unknown, "type").as_str(),
            Some("witness_unknown")
        );
        assert!(!has_field(&witness_unknown, "p2sh"));
        assert!(!has_field(&witness_unknown, "segwit"));

        let anchor = call("51024e73");
        assert_eq!(field(&anchor, "type").as_str(), Some("anchor"));
        assert!(!has_field(&anchor, "p2sh"));
        assert!(!has_field(&anchor, "segwit"));

        let nulldata = call("6a04deadbeef");
        assert_eq!(field(&nulldata, "type").as_str(), Some("nulldata"));
        assert!(!has_field(&nulldata, "p2sh"));
        assert!(!has_field(&nulldata, "segwit"));

        let unspendable_nonstandard = call("6aff");
        assert_eq!(
            field(&unspendable_nonstandard, "type").as_str(),
            Some("nonstandard")
        );
        assert!(!has_field(&unspendable_nonstandard, "p2sh"));
        assert!(!has_field(&unspendable_nonstandard, "segwit"));

        let oversized_script = call(&"51".repeat(crate::script::SCRIPT_SIZE_MAX + 1));
        assert_eq!(
            field(&oversized_script, "type").as_str(),
            Some("nonstandard")
        );
        assert!(!has_field(&oversized_script, "p2sh"));
        assert!(!has_field(&oversized_script, "segwit"));

        let wrong_len_v0 = call("0002dead");
        assert_eq!(field(&wrong_len_v0, "type").as_str(), Some("nonstandard"));
        assert!(has_field(&wrong_len_v0, "p2sh"));
        assert_eq!(
            field(field(&wrong_len_v0, "segwit"), "type").as_str(),
            Some("witness_v0_scripthash")
        );

        let compressed_p2pk =
            call("210279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798ac");
        assert_eq!(field(&compressed_p2pk, "type").as_str(), Some("pubkey"));
        assert_eq!(
            field(field(&compressed_p2pk, "segwit"), "type").as_str(),
            Some("witness_v0_keyhash")
        );

        let uncompressed_p2pk = call(
            "410479be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8ac",
        );
        assert_eq!(field(&uncompressed_p2pk, "type").as_str(), Some("pubkey"));
        assert!(has_field(&uncompressed_p2pk, "p2sh"));
        assert!(!has_field(&uncompressed_p2pk, "segwit"));

        let multisig =
            call("51210279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f8179851ae");
        assert_eq!(field(&multisig, "type").as_str(), Some("multisig"));
        let multisig_segwit = field(&multisig, "segwit");
        assert_eq!(
            field(multisig_segwit, "type").as_str(),
            Some("witness_v0_scripthash")
        );
        assert_eq!(
            field(multisig_segwit, "desc").as_str(),
            Some(
                "wsh(multi(1,0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798))#ukecy0kt"
            )
        );

        for (params, code) in [
            (r#"["0"]"#, super::RPC_INVALID_PARAMETER),
            (r#"["zz"]"#, super::RPC_INVALID_PARAMETER),
            ("[]", super::RPC_MISC_ERROR),
            ("[123]", super::RPC_TYPE_ERROR),
        ] {
            assert_eq!(
                call_error(&server, &auth, "decodescript", params).0,
                code,
                "{params}"
            );
        }
    }

    #[test]
    fn validateaddress_validates_addresses_across_networks_and_reports_errors() {
        let regtest_chain =
            crate::chain_owner::test_support::TestChain::new(crate::chainparams::Network::Regtest);
        let regtest = start_server(&regtest_chain, temp_cookie("validate-regtest")).unwrap();
        let regtest_auth = basic_auth(&regtest);
        let validate = |server: &super::Server, auth: &str, address: &str| {
            let body = format!(
                r#"{{"jsonrpc":"2.0","id":1,"method":"validateaddress","params":["{address}"]}}"#
            );
            let reply = ok_json(post(server, Some(auth), &body));
            field(&reply, "result").clone()
        };

        let p2pkh = validate(
            &regtest,
            &regtest_auth,
            "mipcBbFg9gMiCh81Kj8tqqdgoZub1ZJRfn",
        );
        assert_eq!(field(&p2pkh, "isvalid").as_bool(), Some(true));
        assert_eq!(
            field(&p2pkh, "address").as_str(),
            Some("mipcBbFg9gMiCh81Kj8tqqdgoZub1ZJRfn")
        );
        assert_eq!(
            field(&p2pkh, "scriptPubKey").as_str(),
            Some("76a914243f1394f44554f4ce3fd68649c19adc483ce92488ac")
        );
        assert_eq!(field(&p2pkh, "isscript").as_bool(), Some(false));
        assert_eq!(field(&p2pkh, "iswitness").as_bool(), Some(false));
        assert!(!has_field(&p2pkh, "witness_version"));
        assert!(!has_field(&p2pkh, "witness_program"));

        let p2sh = validate(
            &regtest,
            &regtest_auth,
            "2MzQwSSnBHWHqSAqtTVQ6v47XtaisrJa1Vc",
        );
        assert_eq!(field(&p2sh, "isvalid").as_bool(), Some(true));
        assert_eq!(field(&p2sh, "isscript").as_bool(), Some(true));
        assert_eq!(field(&p2sh, "iswitness").as_bool(), Some(false));

        let upper_segwit = validate(
            &regtest,
            &regtest_auth,
            "BCRT1QW508D6QEJXTDG4Y5R3ZARVARY0C5XW7KYGT080",
        );
        assert_eq!(field(&upper_segwit, "isvalid").as_bool(), Some(true));
        assert_eq!(
            field(&upper_segwit, "address").as_str(),
            Some("bcrt1qw508d6qejxtdg4y5r3zarvary0c5xw7kygt080")
        );
        assert_eq!(field(&upper_segwit, "isscript").as_bool(), Some(false));
        assert_eq!(field(&upper_segwit, "iswitness").as_bool(), Some(true));
        assert_eq!(field(&upper_segwit, "witness_version").as_i64(), Some(0));
        assert_eq!(
            field(&upper_segwit, "witness_program").as_str(),
            Some("751e76e8199196d454941c45d1b3a323f1433bd6")
        );

        let p2tr = validate(
            &regtest,
            &regtest_auth,
            "bcrt1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqc8gma6",
        );
        assert_eq!(field(&p2tr, "isvalid").as_bool(), Some(true));
        assert_eq!(field(&p2tr, "isscript").as_bool(), Some(true));
        assert_eq!(field(&p2tr, "iswitness").as_bool(), Some(true));
        assert_eq!(field(&p2tr, "witness_version").as_i64(), Some(1));

        let anchor = validate(&regtest, &regtest_auth, "bcrt1pfeesnyr2tx");
        assert_eq!(field(&anchor, "isvalid").as_bool(), Some(true));
        assert_eq!(field(&anchor, "scriptPubKey").as_str(), Some("51024e73"));
        assert_eq!(field(&anchor, "isscript").as_bool(), Some(true));
        assert_eq!(field(&anchor, "iswitness").as_bool(), Some(true));
        assert!(!has_field(&anchor, "witness_version"));
        assert!(!has_field(&anchor, "witness_program"));

        let witness_v2 = validate(&regtest, &regtest_auth, "bcrt1zm6kmamc3nn4nq");
        assert_eq!(field(&witness_v2, "isvalid").as_bool(), Some(true));
        assert_eq!(
            field(&witness_v2, "scriptPubKey").as_str(),
            Some("5204deadbeef")
        );
        assert!(!has_field(&witness_v2, "isscript"));
        assert_eq!(field(&witness_v2, "iswitness").as_bool(), Some(true));
        assert_eq!(field(&witness_v2, "witness_version").as_i64(), Some(2));
        assert_eq!(
            field(&witness_v2, "witness_program").as_str(),
            Some("deadbeef")
        );

        let oversized_invalid = validate(&regtest, &regtest_auth, &"0".repeat(1_000));
        assert_eq!(field(&oversized_invalid, "isvalid").as_bool(), Some(false));
        assert!(has_field(&oversized_invalid, "error"));
        assert!(!has_field(&oversized_invalid, "error_locations"));

        let wrong_net = validate(
            &regtest,
            &regtest_auth,
            "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4",
        );
        assert_eq!(field(&wrong_net, "isvalid").as_bool(), Some(false));
        assert!(has_field(&wrong_net, "error"));

        let mixed = validate(
            &regtest,
            &regtest_auth,
            "bcrt1qw508d6qejxtdg4y5r3zarvary0c5xw7Kygt080",
        );
        assert_eq!(field(&mixed, "isvalid").as_bool(), Some(false));
        assert!(has_field(&mixed, "error"));

        let bad_char = validate(
            &regtest,
            &regtest_auth,
            "bcrt1qw508d6qejxtdg4y5r3zarvary0c5xw7bygt080",
        );
        assert_eq!(field(&bad_char, "isvalid").as_bool(), Some(false));
        assert_eq!(
            field(&bad_char, "error_locations"),
            &crate::json::Value::Array(vec![crate::json::Value::unsigned(37)])
        );

        let mainnet_chain = crate::chain_owner::test_support::TestChain::from_chain(
            crate::chain::Chain::new(crate::chainparams::Network::Mainnet),
        );
        let mainnet = start_server(&mainnet_chain, temp_cookie("validate-mainnet")).unwrap();
        let mainnet_auth = basic_auth(&mainnet);
        let main_segwit = validate(
            &mainnet,
            &mainnet_auth,
            "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4",
        );
        assert_eq!(field(&main_segwit, "isvalid").as_bool(), Some(true));
        let regtest_on_main = validate(
            &mainnet,
            &mainnet_auth,
            "bcrt1qw508d6qejxtdg4y5r3zarvary0c5xw7kygt080",
        );
        assert_eq!(field(&regtest_on_main, "isvalid").as_bool(), Some(false));

        for (params, code) in [
            ("[]", super::RPC_MISC_ERROR),
            ("[123]", super::RPC_TYPE_ERROR),
        ] {
            assert_eq!(
                call_error(&regtest, &regtest_auth, "validateaddress", params).0,
                code,
                "{params}"
            );
        }
    }

    #[test]
    fn pruneblockchain_and_getblockchaininfo_prune_fields_and_pruned_error() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let make_chain = |mode: crate::storage::PruneMode| {
            let shared = crate::storage::test_support::SharedSimStorage::new(
                crate::storage::test_support::SimDisk::new(),
            );
            let mut inner = crate::chain::Chain::open_with_storage(
                crate::chainparams::Network::Regtest,
                Box::new(shared),
                1_700_000_000,
            )
            .unwrap()
            .into_inner();
            inner.set_prune_mode(mode);
            crate::chain_owner::test_support::TestChain::from_inner(inner)
        };
        let int_param = |n: i64| {
            super::Params::Positional(vec![crate::json::parse(n.to_string().as_bytes()).unwrap()])
        };

        let disabled_chain = make_chain(crate::storage::PruneMode::Disabled);
        let disabled_server =
            start_server(&disabled_chain, temp_cookie("rpc-prune-disabled")).unwrap();
        let disabled_info = disabled_server.get_blockchain_info();
        assert_eq!(field(&disabled_info, "pruned").as_bool(), Some(false));
        let crate::json::Value::Object(disabled_fields) = &disabled_info else {
            panic!("expected an object");
        };
        assert!(!disabled_fields.iter().any(|(k, _)| k == "pruneheight"));
        assert!(
            !disabled_fields
                .iter()
                .any(|(k, _)| k == "automatic_pruning")
        );
        assert!(
            !disabled_fields
                .iter()
                .any(|(k, _)| k == "prune_target_size")
        );
        let disabled_err = rt
            .block_on(disabled_server.prune_blockchain(int_param(10)))
            .unwrap_err();
        assert_eq!(disabled_err.code, super::RPC_MISC_ERROR);

        let manual_chain = make_chain(crate::storage::PruneMode::Manual);
        let manual_server = start_server(&manual_chain, temp_cookie("rpc-prune-manual")).unwrap();
        let manual_info = manual_server.get_blockchain_info();
        assert_eq!(field(&manual_info, "pruned").as_bool(), Some(true));
        assert_eq!(field(&manual_info, "pruneheight").as_i64(), Some(0));
        assert_eq!(
            field(&manual_info, "automatic_pruning").as_bool(),
            Some(false)
        );
        let crate::json::Value::Object(manual_fields) = &manual_info else {
            panic!("expected an object");
        };
        assert!(!manual_fields.iter().any(|(k, _)| k == "prune_target_size"));
        let pruned_height = rt
            .block_on(manual_server.prune_blockchain(int_param(10)))
            .unwrap();
        assert_eq!(pruned_height.as_i64(), Some(0));
        let neg_err = rt
            .block_on(manual_server.prune_blockchain(int_param(-1)))
            .unwrap_err();
        assert_eq!(neg_err.code, super::RPC_INVALID_PARAMETER);

        let auto_mode = crate::storage::PruneMode::from_mib(550).unwrap();
        let auto_chain = make_chain(auto_mode);
        let auto_server = start_server(&auto_chain, temp_cookie("rpc-prune-auto")).unwrap();
        let auto_info = auto_server.get_blockchain_info();
        assert_eq!(field(&auto_info, "pruned").as_bool(), Some(true));
        assert_eq!(field(&auto_info, "pruneheight").as_i64(), Some(0));
        assert_eq!(field(&auto_info, "automatic_pruning").as_bool(), Some(true));
        assert_eq!(
            field(&auto_info, "prune_target_size").as_i64(),
            Some((550 * crate::storage::MIB_BYTES) as i64)
        );
        let auto_err = rt
            .block_on(auto_server.prune_blockchain(int_param(10)))
            .unwrap_err();
        assert_eq!(auto_err.code, super::RPC_MISC_ERROR);

        let pruned_rpc_err =
            super::read_stored_block_error(crate::chain::ReadStoredBlockError::Pruned);
        assert_eq!(pruned_rpc_err.code, super::RPC_MISC_ERROR);
        assert_eq!(pruned_rpc_err.message, "Block not available (pruned data)");
    }

    #[test]
    fn getindexinfo_reports_electrumindex_states_filters_and_rewind() {
        let regtest = crate::chainparams::Network::Regtest;
        let genesis = regtest.genesis();
        let mut chain = crate::chain::Chain::open_with_storage(
            regtest,
            Box::new(GatedIndexedStorage::new()),
            crate::fixtures::CLOCK,
        )
        .unwrap();
        let _ = connect_regtest_block_1(&mut chain, regtest);
        let chain = crate::chain_owner::test_support::TestChain::from_chain(chain);

        let disabled_indexes = crate::index::IndexConfig {
            blockfilterindex: true,
            txindex: true,
            electrumindex: false,
        };
        let server_disabled = super::Server::start_with_handle(
            chain.handle.clone(),
            temp_cookie("electrum-index-disabled"),
            std::time::Instant::now(),
            Vec::new,
            || false,
        )
        .unwrap()
        .with_indexes(disabled_indexes);
        let auth_disabled = format!(
            "Basic {}",
            encode_base64(cookie_credentials(&server_disabled).as_bytes())
        );
        let call_disabled =
            |body: &str| ok_json(post(&server_disabled, Some(&auth_disabled), body));

        let disabled_all =
            call_disabled(r#"{"jsonrpc":"2.0","id":1,"method":"getindexinfo","params":[]}"#);
        assert!(!has_field(field(&disabled_all, "result"), "electrumindex"));
        let disabled_filtered = call_disabled(
            r#"{"jsonrpc":"2.0","id":2,"method":"getindexinfo","params":["electrumindex"]}"#,
        );
        assert_eq!(
            field(&disabled_filtered, "result"),
            &crate::json::Value::Object(Vec::new())
        );

        let indexes = crate::index::IndexConfig {
            blockfilterindex: true,
            txindex: true,
            electrumindex: true,
        };
        let server = super::Server::start_with_handle(
            chain.handle.clone(),
            temp_cookie("electrum-index-enabled"),
            std::time::Instant::now(),
            Vec::new,
            || false,
        )
        .unwrap()
        .with_indexes(indexes);
        let auth = format!(
            "Basic {}",
            encode_base64(cookie_credentials(&server).as_bytes())
        );
        let call = |body: &str| ok_json(post(&server, Some(&auth), body));

        let help_resp =
            call(r#"{"jsonrpc":"2.0","id":3,"method":"help","params":["getindexinfo"]}"#);
        let help_text = field(&help_resp, "result").as_str().unwrap();
        for index in crate::index::RpcIndex::ALL {
            assert!(
                help_text.contains(index.name()),
                "help getindexinfo missing '{}': {help_text}",
                index.name()
            );
        }

        let unsynced = call(r#"{"jsonrpc":"2.0","id":4,"method":"getindexinfo","params":[]}"#);
        let unsynced_res = field(&unsynced, "result");
        assert_eq!(
            field(field(unsynced_res, "electrumindex"), "synced").as_bool(),
            Some(false)
        );
        assert_eq!(
            field(field(unsynced_res, "electrumindex"), "best_block_height").as_i64(),
            Some(0)
        );

        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .unwrap();
        runtime.block_on(async {
            let mut runner = crate::index::IndexRunner::open_handle(chain.handle.clone(), indexes)
                .await
                .unwrap();
            runner.run_all_to_height(indexes, 1).await;
        });

        let synced_null =
            call(r#"{"jsonrpc":"2.0","id":5,"method":"getindexinfo","params":[null]}"#);
        let synced_empty =
            call(r#"{"jsonrpc":"2.0","id":5,"method":"getindexinfo","params":{"index_name":""}}"#);
        assert_eq!(synced_empty, synced_null);
        let synced_res = field(&synced_null, "result");
        for index in crate::index::RpcIndex::ALL {
            assert_eq!(
                field(field(synced_res, index.name()), "synced").as_bool(),
                Some(true)
            );
            assert_eq!(
                field(field(synced_res, index.name()), "best_block_height").as_i64(),
                Some(1)
            );
        }

        let only_electrum =
            call(r#"{"jsonrpc":"2.0","id":6,"method":"getindexinfo","params":["electrumindex"]}"#);
        let only_electrum_res = field(&only_electrum, "result");
        assert!(has_field(only_electrum_res, "electrumindex"));
        assert!(!has_field(only_electrum_res, "txindex"));
        assert!(!has_field(only_electrum_res, "basic block filter index"));
        assert_eq!(
            field(field(only_electrum_res, "electrumindex"), "synced").as_bool(),
            Some(true)
        );
        assert_eq!(
            field(
                field(only_electrum_res, "electrumindex"),
                "best_block_height"
            )
            .as_i64(),
            Some(1)
        );

        let only_txindex =
            call(r#"{"jsonrpc":"2.0","id":7,"method":"getindexinfo","params":["txindex"]}"#);
        let only_txindex_res = field(&only_txindex, "result");
        assert!(has_field(only_txindex_res, "txindex"));
        assert!(!has_field(only_txindex_res, "basic block filter index"));
        assert!(!has_field(only_txindex_res, "electrumindex"));

        let unknown =
            call(r#"{"jsonrpc":"2.0","id":8,"method":"getindexinfo","params":["unknown"]}"#);
        assert_eq!(
            field(&unknown, "result"),
            &crate::json::Value::Object(Vec::new())
        );

        let server_no_filter = super::Server::start_with_handle(
            chain.handle.clone(),
            temp_cookie("electrum-index-no-filter"),
            std::time::Instant::now(),
            Vec::new,
            || false,
        )
        .unwrap()
        .with_indexes(crate::index::IndexConfig {
            blockfilterindex: false,
            txindex: true,
            electrumindex: true,
        });
        let auth_no_filter = format!(
            "Basic {}",
            encode_base64(cookie_credentials(&server_no_filter).as_bytes())
        );
        let no_filter_all = ok_json(post(
            &server_no_filter,
            Some(&auth_no_filter),
            r#"{"jsonrpc":"2.0","id":9,"method":"getindexinfo","params":[]}"#,
        ));
        let no_filter_res = field(&no_filter_all, "result");
        assert!(has_field(no_filter_res, "txindex"));
        assert!(has_field(no_filter_res, "electrumindex"));
        assert!(!has_field(no_filter_res, "basic block filter index"));

        let alt_header_1 = crate::pow::mined_for_regtest(crate::block::BlockHeader {
            version: crate::fixtures::HEADER_VERSION,
            prev: genesis.hash(),
            merkle_root: [0xaa; 32],
            time: genesis.time + 20,
            ..genesis
        });
        let alt_header_2 = crate::pow::mined_for_regtest(crate::block::BlockHeader {
            version: crate::fixtures::HEADER_VERSION,
            prev: alt_header_1.hash(),
            merkle_root: [0xbb; 32],
            time: alt_header_1.time + 20,
            ..genesis
        });
        runtime.block_on(async {
            chain
                .handle
                .extend_on_locator(
                    crate::fixtures::headers_batch(&[alt_header_1, alt_header_2]),
                    crate::fixtures::CLOCK,
                    crate::pow::Work::ZERO,
                )
                .await
                .unwrap()
                .unwrap();
        });

        let rewound =
            call(r#"{"jsonrpc":"2.0","id":10,"method":"getindexinfo","params":["electrumindex"]}"#);
        let rewound_res = field(&rewound, "result");
        assert_eq!(
            field(field(rewound_res, "electrumindex"), "synced").as_bool(),
            Some(false)
        );
        assert_eq!(
            field(field(rewound_res, "electrumindex"), "best_block_height").as_i64(),
            Some(0)
        );
    }

    #[test]
    #[should_panic]
    fn with_indexes_rejects_electrumindex_without_txindex() {
        let regtest = crate::chainparams::Network::Regtest;
        let chain = crate::chain::Chain::open_with_storage(
            regtest,
            Box::new(GatedIndexedStorage::new()),
            crate::fixtures::CLOCK,
        )
        .unwrap();
        let chain = crate::chain_owner::test_support::TestChain::from_chain(chain);
        let _ = super::Server::start_with_handle(
            chain.handle.clone(),
            temp_cookie("electrum-without-txindex"),
            std::time::Instant::now(),
            Vec::new,
            || false,
        )
        .unwrap()
        .with_indexes(crate::index::IndexConfig {
            blockfilterindex: false,
            txindex: false,
            electrumindex: true,
        });
    }

    #[test]
    fn index_error_maps_electrum_index_syncing_to_internal_error() {
        let error = super::index_error(crate::chain::ReadIndexError::ElectrumIndexSyncing);
        assert_eq!(error.code, super::RPC_INTERNAL_ERROR);
        assert_eq!(error.message, "Electrum index is syncing");
    }

    #[test]
    fn chain_control_verify_and_getblockfrompeer_rpcs_match_bitcoind_semantics() {
        let regtest = crate::chainparams::Network::Regtest;
        let genesis = regtest.genesis();
        let block_1 = crate::pow::mined_for_regtest(crate::block::BlockHeader {
            version: crate::fixtures::HEADER_VERSION,
            prev: genesis.hash(),
            merkle_root: [0x31; 32],
            time: genesis.time + 1,
            ..genesis
        });
        let block_2 = crate::pow::mined_for_regtest(crate::block::BlockHeader {
            version: crate::fixtures::HEADER_VERSION,
            prev: block_1.hash(),
            merkle_root: [0x32; 32],
            time: block_1.time + 1,
            ..genesis
        });
        let mut raw_chain = crate::chain::Chain::new(regtest);
        raw_chain
            .extend(
                crate::fixtures::headers_batch(&[block_1, block_2]),
                u64::from(block_2.time),
            )
            .unwrap();
        let chain = crate::chain_owner::test_support::TestChain::from_chain(raw_chain);
        let (peer_controller, mut peer_commands) = crate::peer_control::channel();
        let server = super::Server::start_with_handle(
            chain.handle.clone(),
            temp_cookie("chain-control-rpcs"),
            std::time::Instant::now(),
            Vec::new,
            || false,
        )
        .unwrap()
        .with_peer_controller(peer_controller);
        let auth = format!(
            "Basic {}",
            encode_base64(cookie_credentials(&server).as_bytes())
        );

        let genesis_hex = crate::chain::hash_display(genesis.hash()).to_string();
        let block_1_hex = crate::chain::hash_display(block_1.hash()).to_string();
        let block_2_hex = crate::chain::hash_display(block_2.hash()).to_string();
        let unknown_hex = "00".repeat(32);

        let verify_default = ok_json(post(
            &server,
            Some(&auth),
            r#"{"jsonrpc":"2.0","id":1,"method":"verifychain","params":[]}"#,
        ));
        assert_eq!(field(&verify_default, "result").as_bool(), Some(true));

        let verify_bad_level = ok_json(post(
            &server,
            Some(&auth),
            r#"{"jsonrpc":"2.0","id":2,"method":"verifychain","params":[5, 0]}"#,
        ));
        assert_eq!(
            field(field(&verify_bad_level, "error"), "code").as_i64(),
            Some(super::RPC_INVALID_PARAMETER)
        );

        let verify_neg_blocks = ok_json(post(
            &server,
            Some(&auth),
            r#"{"jsonrpc":"2.0","id":102,"method":"verifychain","params":[3, -1]}"#,
        ));
        assert_eq!(
            field(field(&verify_neg_blocks, "error"), "code").as_i64(),
            Some(super::RPC_INVALID_PARAMETER)
        );

        let verify_str_level = ok_json(post(
            &server,
            Some(&auth),
            r#"{"jsonrpc":"2.0","id":103,"method":"verifychain","params":["3", 0]}"#,
        ));
        assert_eq!(
            field(field(&verify_str_level, "error"), "code").as_i64(),
            Some(super::RPC_TYPE_ERROR)
        );

        let inv_genesis = ok_json(post(
            &server,
            Some(&auth),
            &format!(
                r#"{{"jsonrpc":"2.0","id":3,"method":"invalidateblock","params":["{genesis_hex}"]}}"#
            ),
        ));
        assert_eq!(
            field(field(&inv_genesis, "error"), "code").as_i64(),
            Some(super::RPC_MISC_ERROR)
        );

        let inv_unknown = ok_json(post(
            &server,
            Some(&auth),
            &format!(
                r#"{{"jsonrpc":"2.0","id":4,"method":"invalidateblock","params":["{unknown_hex}"]}}"#
            ),
        ));
        assert_eq!(
            field(field(&inv_unknown, "error"), "code").as_i64(),
            Some(super::RPC_INVALID_ADDRESS_OR_KEY)
        );

        let peer_responder = std::thread::spawn(move || {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            rt.block_on(async move {
                while let Some(command) =
                    std::future::poll_fn(|cx| peer_commands.poll_next(cx)).await
                {
                    match command {
                        crate::peer_control::Command::RewindPeers { reply, .. } => {
                            reply.send(());
                        }
                        crate::peer_control::Command::GetBlockFromPeer {
                            peer_id, reply, ..
                        } => {
                            if peer_id == crate::peer_manager::PeerId::new(7) {
                                reply.send(Ok(()));
                            } else {
                                reply.send(Err(
                                    crate::peer_control::GetBlockFromPeerError::PeerNotFound,
                                ));
                            }
                        }
                        _ => {}
                    }
                }
            });
        });

        let gbfp_ok = ok_json(post(
            &server,
            Some(&auth),
            &format!(
                r#"{{"jsonrpc":"2.0","id":5,"method":"getblockfrompeer","params":["{block_1_hex}", 7]}}"#
            ),
        ));
        assert_eq!(
            field(&gbfp_ok, "result"),
            &crate::json::Value::Object(Vec::new())
        );

        let gbfp_missing_peer = ok_json(post(
            &server,
            Some(&auth),
            &format!(
                r#"{{"jsonrpc":"2.0","id":6,"method":"getblockfrompeer","params":["{block_1_hex}", 99]}}"#
            ),
        ));
        assert_eq!(
            field(field(&gbfp_missing_peer, "error"), "code").as_i64(),
            Some(super::RPC_MISC_ERROR)
        );

        let gbfp_missing_header = ok_json(post(
            &server,
            Some(&auth),
            &format!(
                r#"{{"jsonrpc":"2.0","id":7,"method":"getblockfrompeer","params":["{unknown_hex}", 7]}}"#
            ),
        ));
        assert_eq!(
            field(field(&gbfp_missing_header, "error"), "code").as_i64(),
            Some(super::RPC_MISC_ERROR)
        );

        let gbfp_already_downloaded = ok_json(post(
            &server,
            Some(&auth),
            &format!(
                r#"{{"jsonrpc":"2.0","id":8,"method":"getblockfrompeer","params":["{genesis_hex}", 7]}}"#
            ),
        ));
        assert_eq!(
            field(field(&gbfp_already_downloaded, "error"), "code").as_i64(),
            Some(super::RPC_MISC_ERROR)
        );

        let inv_ok = ok_json(post(
            &server,
            Some(&auth),
            &format!(
                r#"{{"jsonrpc":"2.0","id":9,"method":"invalidateblock","params":["{block_1_hex}"]}}"#
            ),
        ));
        assert_eq!(field(&inv_ok, "result"), &crate::json::Value::Null);

        let tips = ok_json(post(
            &server,
            Some(&auth),
            r#"{"jsonrpc":"2.0","id":10,"method":"getchaintips","params":[]}"#,
        ));
        let crate::json::Value::Array(tip_items) = field(&tips, "result") else {
            panic!("expected array from getchaintips");
        };
        assert!(tip_items.iter().any(|item| {
            field(item, "status").as_str() == Some("invalid")
                && field(item, "hash").as_str() == Some(block_2_hex.as_str())
                && field(item, "height").as_i64() == Some(2)
                && field(item, "branchlen").as_i64() == Some(2)
        }));

        let precious_ok = ok_json(post(
            &server,
            Some(&auth),
            &format!(
                r#"{{"jsonrpc":"2.0","id":11,"method":"preciousblock","params":["{block_1_hex}"]}}"#
            ),
        ));
        assert_eq!(field(&precious_ok, "result"), &crate::json::Value::Null);

        let recon_ok = ok_json(post(
            &server,
            Some(&auth),
            &format!(
                r#"{{"jsonrpc":"2.0","id":12,"method":"reconsiderblock","params":["{block_1_hex}"]}}"#
            ),
        ));
        assert_eq!(field(&recon_ok, "result"), &crate::json::Value::Null);

        let tips_after = ok_json(post(
            &server,
            Some(&auth),
            r#"{"jsonrpc":"2.0","id":13,"method":"getchaintips","params":[]}"#,
        ));
        let crate::json::Value::Array(tip_items_after) = field(&tips_after, "result") else {
            panic!("expected array from getchaintips");
        };
        assert!(
            !tip_items_after
                .iter()
                .any(|item| field(item, "status").as_str() == Some("invalid"))
        );

        drop(server);
        peer_responder.join().unwrap();
    }

    #[test]
    fn invalidateblock_and_reconsiderblock_rpcs_handle_persisted_invalid_and_storage_errors() {
        let regtest = crate::chainparams::Network::Regtest;
        let genesis = regtest.genesis();
        let block_1 = crate::pow::mined_for_regtest(crate::block::BlockHeader {
            version: crate::fixtures::HEADER_VERSION,
            prev: genesis.hash(),
            merkle_root: [0x41; 32],
            time: genesis.time + 1,
            ..genesis
        });
        let block_1_hash = block_1.hash();
        let clock = u64::from(block_1.time);

        let shared = crate::storage::test_support::SharedSimStorage::new(
            crate::storage::test_support::SimDisk::new(),
        );
        let (mut store, _) =
            crate::storage::HeaderStore::open(Box::new(shared.clone()), regtest).unwrap();
        store.write_invalid_blocks(&[block_1_hash]).unwrap();
        drop(store);

        let raw_chain =
            crate::chain::Chain::open_with_storage(regtest, Box::new(shared.clone()), clock)
                .unwrap();
        let chain = crate::chain_owner::test_support::TestChain::from_chain(raw_chain);
        let server = super::Server::start_with_handle(
            chain.handle.clone(),
            temp_cookie("persisted-invalid-rpcs"),
            std::time::Instant::now(),
            Vec::new,
            || false,
        )
        .unwrap();
        let auth = format!(
            "Basic {}",
            encode_base64(cookie_credentials(&server).as_bytes())
        );
        let block_1_hex = crate::chain::hash_display(block_1_hash).to_string();

        let inv_persisted = ok_json(post(
            &server,
            Some(&auth),
            &format!(
                r#"{{"jsonrpc":"2.0","id":1,"method":"invalidateblock","params":["{block_1_hex}"]}}"#
            ),
        ));
        assert_eq!(field(&inv_persisted, "result"), &crate::json::Value::Null);

        shared
            .disk()
            .set_fail_once_at(0, std::io::ErrorKind::StorageFull);
        let recon_err = ok_json(post(
            &server,
            Some(&auth),
            &format!(
                r#"{{"jsonrpc":"2.0","id":2,"method":"reconsiderblock","params":["{block_1_hex}"]}}"#
            ),
        ));
        assert_eq!(
            field(field(&recon_err, "error"), "code").as_i64(),
            Some(super::RPC_INTERNAL_ERROR)
        );

        let inv_still_invalid = ok_json(post(
            &server,
            Some(&auth),
            &format!(
                r#"{{"jsonrpc":"2.0","id":3,"method":"invalidateblock","params":["{block_1_hex}"]}}"#
            ),
        ));
        assert_eq!(
            field(&inv_still_invalid, "result"),
            &crate::json::Value::Null
        );

        let recon_ok = ok_json(post(
            &server,
            Some(&auth),
            &format!(
                r#"{{"jsonrpc":"2.0","id":4,"method":"reconsiderblock","params":["{block_1_hex}"]}}"#
            ),
        ));
        assert_eq!(field(&recon_ok, "result"), &crate::json::Value::Null);

        let inv_after_reconsider = ok_json(post(
            &server,
            Some(&auth),
            &format!(
                r#"{{"jsonrpc":"2.0","id":5,"method":"invalidateblock","params":["{block_1_hex}"]}}"#
            ),
        ));
        assert_eq!(
            field(field(&inv_after_reconsider, "error"), "code").as_i64(),
            Some(super::RPC_INVALID_ADDRESS_OR_KEY)
        );
    }

    #[test]
    fn invalidateblock_rpc_rewinds_peers_when_invalid_blocks_persist_fails_after_rewind() {
        let regtest = crate::chainparams::Network::Regtest;
        let genesis = regtest.genesis();
        let make_block = |height: usize, prev: crate::block::BlockHeader| {
            let mut script_sig =
                crate::block::encode_bip34_height(std::num::NonZeroUsize::new(height).unwrap())
                    .as_slice()
                    .to_vec();
            script_sig.push(0x00);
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
                    value: 5_000_000_000,
                    script_pubkey: vec![0x51],
                }],
                0,
            )
            .unwrap();
            let header = crate::pow::mined_for_regtest(crate::block::BlockHeader {
                version: crate::fixtures::HEADER_VERSION,
                prev: prev.hash(),
                merkle_root: coinbase.txid().to_byte_array(),
                time: prev.time + 1,
                ..genesis
            });
            crate::block::Block {
                header,
                transactions: Some(crate::block::Transactions {
                    first: coinbase,
                    rest: Vec::new(),
                }),
            }
        };
        let block_1 = make_block(1, genesis);
        let block_2 = make_block(2, block_1.header);
        let block_2_hash = block_2.header.hash();
        let block_2_hex = crate::chain::hash_display(block_2_hash).to_string();
        let clock = u64::from(block_2.header.time);

        let mut rewound_on_error = false;
        for fail_op in 0..64usize {
            let shared = crate::storage::test_support::SharedSimStorage::new(
                crate::storage::test_support::SimDisk::new(),
            );
            let mut raw_chain =
                crate::chain::Chain::open_with_storage(regtest, Box::new(shared.clone()), clock)
                    .unwrap();
            raw_chain
                .extend(
                    crate::fixtures::headers_batch(&[block_1.header, block_2.header]),
                    clock,
                )
                .unwrap();
            let decode_checked =
                |chain: &crate::chain::Chain, height: usize, block: &crate::block::Block| {
                    let mut raw = Vec::new();
                    crate::serialize::Encode::encode(block, &mut raw);
                    let position = chain
                        .block_position(std::num::NonZeroUsize::new(height).unwrap())
                        .unwrap();
                    crate::block::CheckedBlock::decode_raw(position, &raw).unwrap()
                };
            let checked_1 = decode_checked(&raw_chain, 1, &block_1);
            raw_chain.connect_blocks(&checked_1, &[]).unwrap();
            raw_chain.flush().unwrap();
            let checked_2 = decode_checked(&raw_chain, 2, &block_2);
            raw_chain.connect_blocks(&checked_2, &[]).unwrap();

            let chain = crate::chain_owner::test_support::TestChain::from_chain(raw_chain);
            let (peer_controller, mut peer_commands) = crate::peer_control::channel();
            let rewound_heights = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
            let rewound_heights_clone = std::sync::Arc::clone(&rewound_heights);
            let peer_responder = std::thread::spawn(move || {
                let rt = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .unwrap();
                rt.block_on(async move {
                    while let Some(command) =
                        std::future::poll_fn(|cx| peer_commands.poll_next(cx)).await
                    {
                        if let crate::peer_control::Command::RewindPeers { fork_height, reply } =
                            command
                        {
                            rewound_heights_clone.lock().unwrap().push(fork_height);
                            reply.send(());
                        }
                    }
                });
            });

            let server = super::Server::start_with_handle(
                chain.handle.clone(),
                temp_cookie(&format!("persist-fail-rewind-peers-{fail_op}")),
                std::time::Instant::now(),
                Vec::new,
                || false,
            )
            .unwrap()
            .with_peer_controller(peer_controller);
            let auth = format!(
                "Basic {}",
                encode_base64(cookie_credentials(&server).as_bytes())
            );

            shared
                .disk()
                .set_fail_once_at(fail_op, std::io::ErrorKind::StorageFull);
            let reply = ok_json(post(
                &server,
                Some(&auth),
                &format!(
                    r#"{{"jsonrpc":"2.0","id":1,"method":"invalidateblock","params":["{block_2_hex}"]}}"#
                ),
            ));
            let snap = chain.handle.snapshot();
            let observed_rewinds = rewound_heights.lock().unwrap().clone();
            drop(server);
            peer_responder.join().unwrap();

            if snap.tip().height() == 1
                && has_field(&reply, "error")
                && field(field(&reply, "error"), "code").as_i64() == Some(super::RPC_INTERNAL_ERROR)
            {
                assert_eq!(observed_rewinds, vec![1]);
                rewound_on_error = true;
                break;
            }
        }
        assert!(rewound_on_error);
    }

    #[test]
    fn getpeerinfo_exposes_permissions_array_for_normal_and_permitted_peers() {
        let chain =
            crate::chain_owner::test_support::TestChain::new(crate::chainparams::Network::Regtest);
        let version = crate::net_processing::our_version(
            crate::net::RemoteAddr::Socket("127.0.0.1:18444".parse().unwrap()),
            1_700_000_000,
            42,
            crate::tx_relay::Relay::Transactions,
            crate::protocol::ServiceFlags::NETWORK_WITNESS,
            12,
        );
        let normal_peer = super::PeerInfo::inbound(
            1,
            crate::net::RemoteAddr::Socket("127.0.0.1:41000".parse().unwrap()),
            &version,
            1_700_000_001,
            None,
            None,
        );
        let permitted_peer = super::PeerInfo::inbound(
            2,
            crate::net::RemoteAddr::Socket("127.0.0.1:41001".parse().unwrap()),
            &version,
            1_700_000_002,
            None,
            None,
        )
        .with_permissions(crate::net_permissions::NetPermissions::IMPLICIT_DEFAULT);
        let peers = vec![normal_peer, permitted_peer];
        let server = super::Server::start_with_handle(
            chain.handle.clone(),
            temp_cookie("rpc-peer-permissions"),
            std::time::Instant::now(),
            move || peers.clone(),
            || false,
        )
        .unwrap();

        let peer_info = server.get_peer_info();
        let crate::json::Value::Array(ref list) = peer_info else {
            panic!("expected peer array");
        };
        assert_eq!(list.len(), 2);
        let crate::json::Value::Array(normal_perms) = field(&list[0], "permissions") else {
            panic!("expected permissions array");
        };
        assert!(normal_perms.is_empty());
        let crate::json::Value::Array(permitted_perms) = field(&list[1], "permissions") else {
            panic!("expected permissions array");
        };
        let perms: Vec<&str> = permitted_perms
            .iter()
            .map(|v| v.as_str().unwrap())
            .collect();
        assert_eq!(perms, ["noban", "mempool", "relay", "download", "addr"]);
    }

    #[test]
    fn blocksonly_rpc_reports_localrelay_false_peer_relaytxes_false_and_accepts_local_tx() {
        let chain =
            crate::chain_owner::test_support::TestChain::new(crate::chainparams::Network::Regtest);
        let version = crate::net_processing::our_version(
            crate::net::RemoteAddr::Socket("127.0.0.1:18444".parse().unwrap()),
            1_700_000_000,
            7,
            crate::tx_relay::Relay::Transactions,
            crate::protocol::ServiceFlags::NETWORK_WITNESS,
            0,
        );
        let addr: crate::net::RemoteAddr =
            crate::net::RemoteAddr::Socket("127.0.0.1:41050".parse().unwrap());
        let outbound_blocksonly = super::PeerInfo::connected(super::PeerInfoInit {
            id: 1,
            address: addr.clone(),
            version: &version,
            conntime: 1_700_000_001,
            session_id: None,
            connection_type: super::ConnectionType::OutboundFullRelay,
            mapped_as: None,
            tx_relay_protocol: crate::tx_relay::PeerProtocol::Wtxid,
            local_relay: crate::tx_relay::Relay::BlocksOnly,
        });
        let inbound_blocksonly = super::PeerInfo::connected(super::PeerInfoInit {
            id: 2,
            address: addr,
            version: &version,
            conntime: 1_700_000_002,
            session_id: None,
            connection_type: super::ConnectionType::Inbound,
            mapped_as: None,
            tx_relay_protocol: crate::tx_relay::PeerProtocol::Wtxid,
            local_relay: crate::tx_relay::Relay::BlocksOnly,
        });
        assert!(!outbound_blocksonly.relays_transactions());
        assert!(!inbound_blocksonly.relays_transactions());

        let peers = vec![outbound_blocksonly, inbound_blocksonly];
        let server = super::Server::start_with_handle(
            chain.handle.clone(),
            temp_cookie("rpc-blocksonly"),
            std::time::Instant::now(),
            move || peers.clone(),
            || false,
        )
        .unwrap()
        .with_blocksonly(true);
        let auth = format!(
            "Basic {}",
            encode_base64(cookie_credentials(&server).as_bytes())
        );

        let net_info = ok_json(post(
            &server,
            Some(&auth),
            r#"{"jsonrpc":"2.0","id":1,"method":"getnetworkinfo","params":[]}"#,
        ));
        assert_eq!(
            field(field(&net_info, "result"), "localrelay").as_bool(),
            Some(false)
        );

        let peer_info = ok_json(post(
            &server,
            Some(&auth),
            r#"{"jsonrpc":"2.0","id":2,"method":"getpeerinfo","params":[]}"#,
        ));
        let crate::json::Value::Array(list) = field(&peer_info, "result") else {
            panic!("expected peer array");
        };
        assert_eq!(list.len(), 2);
        for peer in list {
            assert_eq!(field(peer, "relaytxes").as_bool(), Some(false));
        }

        let mut rpc = super::mempool::tests::Rpc::new();
        rpc.server = rpc.server.with_blocksonly(true);
        let spend_tx = super::mempool::tests::spend(
            &[super::mempool::tests::coin(0)],
            vec![super::mempool::tests::output(9_999_000)],
        );
        let mut raw_bytes = Vec::new();
        crate::serialize::Encode::encode(&spend_tx, &mut raw_bytes);
        let raw_hex: String = raw_bytes.iter().map(|b| format!("{b:02x}")).collect();
        let expected_txid = crate::chain::hash_display(spend_tx.txid()).to_string();

        assert_eq!(
            rpc.result("sendrawtransaction", &format!(r#"["{raw_hex}"]"#)),
            format!("\"{expected_txid}\"")
        );
        assert_eq!(
            rpc.result("getrawmempool", "[false]"),
            format!("[\"{expected_txid}\"]")
        );
    }

    #[test]
    fn take_params_and_require_no_params_support_mixed_args_array() {
        let parse_named = |json: &str| {
            let mut parsed = crate::json::parse(json.as_bytes()).unwrap();
            let crate::json::Value::Object(entries) = &mut parsed else {
                panic!("expected JSON object");
            };
            super::Params::Named(std::mem::take(entries))
        };

        let mixed = super::take_params(
            parse_named(r#"{"args":["abc"],"verbosity":0}"#),
            &super::GET_BLOCK_ARGS,
        )
        .unwrap();
        assert_eq!(
            mixed,
            [
                Some(crate::json::Value::String("abc".to_owned())),
                Some(crate::json::parse(b"0").unwrap()),
            ]
        );

        let all_positional_via_args =
            super::take_params(parse_named(r#"{"args":["abc",0]}"#), &super::GET_BLOCK_ARGS)
                .unwrap();
        assert_eq!(all_positional_via_args, mixed);

        let empty_args_with_named = super::take_params(
            parse_named(r#"{"args":[],"blockhash":"abc"}"#),
            &super::GET_BLOCK_ARGS,
        )
        .unwrap();
        assert_eq!(
            empty_args_with_named,
            [Some(crate::json::Value::String("abc".to_owned())), None]
        );

        let null_placeholder = super::take_params(
            parse_named(r#"{"args":[null],"verbosity":2}"#),
            &super::GET_BLOCK_ARGS,
        )
        .unwrap();
        assert_eq!(
            null_placeholder,
            [
                Some(crate::json::Value::Null),
                Some(crate::json::parse(b"2").unwrap()),
            ]
        );

        let declared_args_param = [super::HelpArg {
            name: "args",
            aliases: &[],
            arg_type: "string",
            requirement: super::Requirement::Required,
            description: "declared parameter named args",
        }];
        let bound_by_name =
            super::take_params(parse_named(r#"{"args":"literal"}"#), &declared_args_param).unwrap();
        assert_eq!(
            bound_by_name,
            [Some(crate::json::Value::String("literal".to_owned()))]
        );

        for (json, expected_code, expected_message) in [
            (
                r#"{"args":["abc"],"blockhash":"abc"}"#,
                super::RPC_INVALID_PARAMETER,
                "Parameter blockhash specified multiple times",
            ),
            (
                r#"{"args":[null],"blockhash":"abc"}"#,
                super::RPC_INVALID_PARAMETER,
                "Parameter blockhash specified multiple times",
            ),
            (
                r#"{"args":["abc"],"blockhash":null}"#,
                super::RPC_INVALID_PARAMETER,
                "Parameter blockhash specified multiple times",
            ),
            (
                r#"{"args":["abc",0],"verbose":false}"#,
                super::RPC_INVALID_PARAMETER,
                "Parameter verbosity specified multiple times",
            ),
            (
                r#"{"args":"not-an-array"}"#,
                super::RPC_INVALID_PARAMETER,
                "Named parameter args must be an array",
            ),
            (
                r#"{"args":null}"#,
                super::RPC_INVALID_PARAMETER,
                "Named parameter args must be an array",
            ),
            (
                r#"{"args":123}"#,
                super::RPC_INVALID_PARAMETER,
                "Named parameter args must be an array",
            ),
            (
                r#"{"args":{}}"#,
                super::RPC_INVALID_PARAMETER,
                "Named parameter args must be an array",
            ),
            (
                r#"{"args":["abc"],"args":[]}"#,
                super::RPC_INVALID_PARAMETER,
                "Duplicate named parameter args",
            ),
            (
                r#"{"args":[],"args":[]}"#,
                super::RPC_INVALID_PARAMETER,
                "Duplicate named parameter args",
            ),
            (
                r#"{"args":["abc",0,1]}"#,
                super::RPC_MISC_ERROR,
                "Too many parameters",
            ),
            (
                r#"{"unknown":1}"#,
                super::RPC_INVALID_PARAMETER,
                "Unknown named parameter unknown",
            ),
        ] {
            let err = super::take_params(parse_named(json), &super::GET_BLOCK_ARGS).unwrap_err();
            assert_eq!(
                err,
                super::RpcError::new(expected_code, expected_message),
                "{json}"
            );
        }

        assert_eq!(
            super::require_no_params(super::Params::Positional(Vec::new())),
            Ok(())
        );
        assert_eq!(super::require_no_params(parse_named(r#"{}"#)), Ok(()));
        assert_eq!(
            super::require_no_params(parse_named(r#"{"args":[]}"#)),
            Ok(())
        );
        assert_eq!(
            super::require_no_params(super::Params::Positional(vec![crate::json::Value::Null])),
            Err(super::RpcError::new(
                super::RPC_MISC_ERROR,
                "Too many parameters"
            ))
        );
        assert_eq!(
            super::require_no_params(parse_named(r#"{"args":[1]}"#)),
            Err(super::RpcError::new(
                super::RPC_MISC_ERROR,
                "Too many parameters"
            ))
        );
        assert_eq!(
            super::require_no_params(parse_named(r#"{"args":null}"#)),
            Err(super::RpcError::new(
                super::RPC_INVALID_PARAMETER,
                "Named parameter args must be an array"
            ))
        );
        assert_eq!(
            super::require_no_params(parse_named(r#"{"args":[],"args":[]}"#)),
            Err(super::RpcError::new(
                super::RPC_INVALID_PARAMETER,
                "Duplicate named parameter args"
            ))
        );
        assert_eq!(
            super::require_no_params(parse_named(r#"{"extra":1}"#)),
            Err(super::RpcError::new(
                super::RPC_INVALID_PARAMETER,
                "Unknown named parameter extra"
            ))
        );
    }

    #[test]
    fn rpc_dispatch_accepts_mixed_args_and_rejects_invalid_args() {
        let path = temp_cookie("mixed-args-dispatch");
        let (chain, _storage, block_1, raw_1, _block_2, _raw_2) = stored_chain_with_two_blocks();
        let server = start_server(&chain, path).unwrap();
        let auth = format!(
            "Basic {}",
            encode_base64(cookie_credentials(&server).as_bytes())
        );
        let call = |body: &str| ok_json(post(&server, Some(&auth), body));

        let hash_1 = crate::chain::hash_display(block_1.header.hash()).to_string();
        let expected_hex = super::hex_lower(&raw_1);

        for request in [
            format!(
                r#"{{"jsonrpc":"2.0","id":1,"method":"getblock","params":{{"args":["{hash_1}"],"verbosity":0}}}}"#
            ),
            format!(
                r#"{{"jsonrpc":"2.0","id":1,"method":"getblock","params":{{"args":["{hash_1}"],"verbose":false}}}}"#
            ),
            format!(
                r#"{{"jsonrpc":"2.0","id":1,"method":"getblock","params":{{"args":["{hash_1}",0]}}}}"#
            ),
        ] {
            let reply = call(&request);
            assert_eq!(
                field(&reply, "result").as_str(),
                Some(expected_hex.as_str()),
                "{request}"
            );
        }

        let info =
            call(r#"{"jsonrpc":"2.0","id":2,"method":"getblockchaininfo","params":{"args":[]}}"#);
        assert_eq!(field(field(&info, "result"), "blocks").as_i64(), Some(2));

        let wait_reply = wait_call(
            &server,
            "waitfornewblock",
            &format!(
                r#"{{"args":[null],"current_tip":"{}"}}"#,
                crate::chain::hash_display(crate::chainparams::Network::Regtest.genesis().hash())
            ),
        );
        assert_eq!(
            field(field(&wait_reply, "result"), "height").as_i64(),
            Some(2)
        );

        for (method, params, expected_code) in [
            (
                "getblock",
                format!(r#"{{"args":["{hash_1}",0],"verbose":false}}"#),
                super::RPC_INVALID_PARAMETER,
            ),
            (
                "getblock",
                format!(r#"{{"args":["{hash_1}"],"blockhash":"{hash_1}"}}"#),
                super::RPC_INVALID_PARAMETER,
            ),
            (
                "getblock",
                r#"{"args":"not-an-array"}"#.to_owned(),
                super::RPC_INVALID_PARAMETER,
            ),
            (
                "getblock",
                format!(r#"{{"args":["{hash_1}"],"args":[]}}"#),
                super::RPC_INVALID_PARAMETER,
            ),
            (
                "getblock",
                format!(r#"{{"args":["{hash_1}",0,1]}}"#),
                super::RPC_MISC_ERROR,
            ),
            (
                "getblockchaininfo",
                r#"{"args":[1]}"#.to_owned(),
                super::RPC_MISC_ERROR,
            ),
            (
                "getblockchaininfo",
                r#"{"args":123}"#.to_owned(),
                super::RPC_INVALID_PARAMETER,
            ),
            (
                "getblockchaininfo",
                r#"{"unknown":1}"#.to_owned(),
                super::RPC_INVALID_PARAMETER,
            ),
        ] {
            let reply = call(&format!(
                r#"{{"jsonrpc":"2.0","id":3,"method":"{method}","params":{params}}}"#
            ));
            assert_eq!(
                field(field(&reply, "error"), "code").as_i64(),
                Some(expected_code),
                "{method} {params}"
            );
        }
    }

    #[test]
    fn getrpcinfo_tracks_singleton_wait_batch_and_cleanup() {
        let path = temp_cookie("rpc-getrpcinfo");
        let chain =
            crate::chain_owner::test_support::TestChain::new(crate::chainparams::Network::Regtest);
        let server = start_server(&chain, path).unwrap();
        let auth = format!(
            "Basic {}",
            encode_base64(cookie_credentials(&server).as_bytes())
        );

        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .unwrap();
        runtime.block_on(async {
            let send = |body: &str| {
                let auth = auth.clone();
                let body = body.to_owned();
                let server = &server;
                async move {
                    server
                        .answer(crate::http::Request {
                            method: "POST",
                            target: "/",
                            authorization: Some(&auth),
                            body: body.as_bytes(),
                        })
                        .await
                }
            };

            let info = ok_json(reply(
                send(r#"{"jsonrpc":"2.0","id":1,"method":"getrpcinfo","params":[]}"#).await,
            ));
            let result = field(&info, "result");
            assert_eq!(field(result, "logpath").as_str(), Some(""));
            let crate::json::Value::Array(active) = field(result, "active_commands") else {
                panic!("expected active_commands array");
            };
            assert_eq!(active.len(), 1);
            assert_eq!(field(&active[0], "method").as_str(), Some("getrpcinfo"));
            assert!(field(&active[0], "duration").as_u64().is_some());

            let crate::http::Answer::Wait(wait) =
                send(r#"{"jsonrpc":"2.0","id":2,"method":"waitfornewblock","params":[]}"#).await
            else {
                panic!("expected waitfornewblock to wait");
            };

            let during_wait = ok_json(reply(
                send(r#"{"jsonrpc":"2.0","id":3,"method":"getrpcinfo","params":[]}"#).await,
            ));
            let crate::json::Value::Array(active_during) =
                field(field(&during_wait, "result"), "active_commands")
            else {
                panic!("expected active_commands array");
            };
            assert_eq!(active_during.len(), 2);
            let methods: Vec<&str> = active_during
                .iter()
                .map(|entry| {
                    assert!(field(entry, "duration").as_u64().is_some());
                    field(entry, "method").as_str().unwrap()
                })
                .collect();
            assert!(methods.contains(&"waitfornewblock"), "{methods:?}");
            assert!(methods.contains(&"getrpcinfo"), "{methods:?}");

            drop(wait);

            let after_cancel = ok_json(reply(
                send(r#"{"jsonrpc":"2.0","id":4,"method":"getrpcinfo","params":[]}"#).await,
            ));
            let crate::json::Value::Array(active_after_cancel) =
                field(field(&after_cancel, "result"), "active_commands")
            else {
                panic!("expected active_commands array");
            };
            assert_eq!(active_after_cancel.len(), 1);
            assert_eq!(
                field(&active_after_cancel[0], "method").as_str(),
                Some("getrpcinfo")
            );

            let crate::http::Answer::Wait(timed_wait) =
                send(r#"{"jsonrpc":"2.0","id":5,"method":"waitforblockheight","params":[1,20]}"#)
                    .await
            else {
                panic!("expected waitforblockheight to wait");
            };
            let during_timed = ok_json(reply(
                send(r#"{"jsonrpc":"2.0","id":6,"method":"getrpcinfo","params":[]}"#).await,
            ));
            let crate::json::Value::Array(active_timed) =
                field(field(&during_timed, "result"), "active_commands")
            else {
                panic!("expected active_commands array");
            };
            assert_eq!(active_timed.len(), 2);
            assert!(
                active_timed
                    .iter()
                    .any(|entry| field(entry, "method").as_str() == Some("waitforblockheight"))
            );

            let crate::http::Response::Ok { .. } = timed_wait.reply.await else {
                panic!("expected timed wait to complete");
            };
            drop(timed_wait.permit);

            let after_complete = ok_json(reply(
                send(r#"{"jsonrpc":"2.0","id":7,"method":"getrpcinfo","params":[]}"#).await,
            ));
            let crate::json::Value::Array(active_after_complete) =
                field(field(&after_complete, "result"), "active_commands")
            else {
                panic!("expected active_commands array");
            };
            assert_eq!(active_after_complete.len(), 1);
            assert_eq!(
                field(&active_after_complete[0], "method").as_str(),
                Some("getrpcinfo")
            );

            let batch = ok_json(reply(
                send(r#"[{"jsonrpc":"2.0","id":8,"method":"getrpcinfo","params":[]}]"#).await,
            ));
            let crate::json::Value::Array(batch_items) = &batch else {
                panic!("expected batch array");
            };
            assert_eq!(batch_items.len(), 1);
            let batch_result = field(&batch_items[0], "result");
            assert_eq!(field(batch_result, "logpath").as_str(), Some(""));
            let crate::json::Value::Array(batch_active) = field(batch_result, "active_commands")
            else {
                panic!("expected batch active_commands array");
            };
            assert_eq!(batch_active.len(), 1);
            assert_eq!(
                field(&batch_active[0], "method").as_str(),
                Some("getrpcinfo")
            );

            let extra = ok_json(reply(
                send(r#"{"jsonrpc":"2.0","id":9,"method":"getrpcinfo","params":[1]}"#).await,
            ));
            assert_eq!(
                field(field(&extra, "error"), "code").as_i64(),
                Some(super::RPC_MISC_ERROR)
            );
        });
    }

    #[test]
    fn logging_rpc_toggles_categories_and_rejects_invalid_inputs() {
        let path = temp_cookie("rpc-logging");
        let chain =
            crate::chain_owner::test_support::TestChain::new(crate::chainparams::Network::Regtest);
        let server = start_server(&chain, path).unwrap();
        let auth = format!(
            "Basic {}",
            encode_base64(cookie_credentials(&server).as_bytes())
        );
        let call = |body: &str| ok_json(post(&server, Some(&auth), body));

        let mut clear = crate::logging::DebugCategoryUpdate::identity();
        clear.include(crate::logging::CategorySelection::None);
        crate::logging::update_debug_categories(clear);

        let initial = call(r#"{"jsonrpc":"2.0","id":1,"method":"logging","params":[]}"#);
        let initial_result = field(&initial, "result");
        for &category in crate::logging::DebugCategory::ALL {
            assert_eq!(
                field(initial_result, category.name()).as_bool(),
                Some(false),
                "{}",
                category.name()
            );
        }

        let enabled =
            call(r#"{"jsonrpc":"2.0","id":2,"method":"logging","params":[["rpc","net"]]}"#);
        let enabled_result = field(&enabled, "result");
        assert_eq!(field(enabled_result, "rpc").as_bool(), Some(true));
        assert_eq!(field(enabled_result, "net").as_bool(), Some(true));
        assert_eq!(field(enabled_result, "mempool").as_bool(), Some(false));
        assert!(crate::logging::debug_category_enabled(
            crate::logging::DebugCategory::Rpc
        ));
        let mut buf = Vec::new();
        assert!(
            crate::logging::write_debug(crate::logging::DebugCategory::Rpc, "rpc debug", &mut buf)
                .unwrap()
        );
        assert!(
            String::from_utf8(buf)
                .unwrap()
                .contains("level=debug event=debug category=rpc message=\"rpc debug\"")
        );
        let mut skipped = Vec::new();
        assert!(
            !crate::logging::write_debug(
                crate::logging::DebugCategory::Mempool,
                "mempool debug",
                &mut skipped,
            )
            .unwrap()
        );
        assert!(skipped.is_empty());

        let unknown_include = call(
            r#"{"jsonrpc":"2.0","id":3,"method":"logging","params":[["mempool","unknown_cat"]]}"#,
        );
        assert_eq!(
            field(field(&unknown_include, "error"), "code").as_i64(),
            Some(super::RPC_INVALID_PARAMETER)
        );
        assert!(!crate::logging::debug_category_enabled(
            crate::logging::DebugCategory::Mempool
        ));
        assert!(crate::logging::debug_category_enabled(
            crate::logging::DebugCategory::Rpc
        ));

        let unknown_exclude = call(
            r#"{"jsonrpc":"2.0","id":4,"method":"logging","params":[["mempool"],["unknown_cat"]]}"#,
        );
        assert_eq!(
            field(field(&unknown_exclude, "error"), "code").as_i64(),
            Some(super::RPC_INVALID_PARAMETER)
        );
        assert!(!crate::logging::debug_category_enabled(
            crate::logging::DebugCategory::Mempool
        ));

        let all_except_net =
            call(r#"{"jsonrpc":"2.0","id":5,"method":"logging","params":[["all"],["net"]]}"#);
        let all_result = field(&all_except_net, "result");
        for &category in crate::logging::DebugCategory::ALL {
            let expected = category != crate::logging::DebugCategory::Net;
            assert_eq!(
                field(all_result, category.name()).as_bool(),
                Some(expected),
                "{}",
                category.name()
            );
        }

        let numeric_none = call(r#"{"jsonrpc":"2.0","id":6,"method":"logging","params":[["0"]]}"#);
        let numeric_none_result = field(&numeric_none, "result");
        for &category in crate::logging::DebugCategory::ALL {
            assert_eq!(
                field(numeric_none_result, category.name()).as_bool(),
                Some(false)
            );
        }

        let numeric_all = call(
            r#"{"jsonrpc":"2.0","id":7,"method":"logging","params":{"include":["1"],"exclude":["rpc"]}}"#,
        );
        let numeric_all_result = field(&numeric_all, "result");
        assert_eq!(field(numeric_all_result, "rpc").as_bool(), Some(false));
        assert_eq!(field(numeric_all_result, "net").as_bool(), Some(true));

        let bad_array = call(r#"{"jsonrpc":"2.0","id":8,"method":"logging","params":["rpc"]}"#);
        assert_eq!(
            field(field(&bad_array, "error"), "code").as_i64(),
            Some(super::RPC_TYPE_ERROR)
        );

        let bad_elem = call(r#"{"jsonrpc":"2.0","id":9,"method":"logging","params":[[123]]}"#);
        assert_eq!(
            field(field(&bad_elem, "error"), "code").as_i64(),
            Some(super::RPC_TYPE_ERROR)
        );

        let too_many = call(r#"{"jsonrpc":"2.0","id":10,"method":"logging","params":[[],[],[]]}"#);
        assert_eq!(
            field(field(&too_many, "error"), "code").as_i64(),
            Some(super::RPC_MISC_ERROR)
        );

        let oversized_items: Vec<String> = (0..=super::LOGGING_CATEGORIES_ARG_MAX)
            .map(|_| String::from("\"rpc\""))
            .collect();
        let oversized_body = format!(
            r#"{{"jsonrpc":"2.0","id":11,"method":"logging","params":[[{}]]}}"#,
            oversized_items.join(",")
        );
        let oversized = call(&oversized_body);
        assert_eq!(
            field(field(&oversized, "error"), "code").as_i64(),
            Some(super::RPC_INVALID_PARAMETER)
        );

        let reset = call(r#"{"jsonrpc":"2.0","id":12,"method":"logging","params":[["none"]]}"#);
        let reset_result = field(&reset, "result");
        for &category in crate::logging::DebugCategory::ALL {
            assert_eq!(field(reset_result, category.name()).as_bool(), Some(false));
        }
    }

    #[test]
    fn getmemoryinfo_returns_stats_and_handles_modes() {
        let parsed = super::parse_proc_status_memory(
            "Name:\telo\nVmSize:\t    4096 kB\nVmLck:\t      16 kB\nVmRSS:\t    1024 kB\n",
        );
        assert_eq!(parsed.used_bytes(), 1024 * 1024);
        assert_eq!(parsed.total_bytes(), 4096 * 1024);
        assert_eq!(parsed.free_bytes(), 3072 * 1024);
        assert_eq!(parsed.locked_bytes(), 16 * 1024);
        assert_eq!(parsed.chunks_used(), 256);
        assert_eq!(parsed.chunks_free(), 768);

        let malformed_units = super::parse_proc_status_memory(
            "VmSize:\t 4096 MB\nVmRSS:\t 1024\nVmLck:\t 16 kB extra\n",
        );
        assert_eq!(malformed_units, super::ProcessMemoryStats::default());

        let clamped_locked =
            super::parse_proc_status_memory("VmSize:\t 100 kB\nVmRSS:\t 200 kB\nVmLck:\t 500 kB\n");
        assert_eq!(clamped_locked.used_bytes(), 200 * 1024);
        assert_eq!(clamped_locked.total_bytes(), 200 * 1024);
        assert_eq!(clamped_locked.free_bytes(), 0);
        assert_eq!(clamped_locked.locked_bytes(), 200 * 1024);

        let path = temp_cookie("rpc-getmemoryinfo");
        let chain =
            crate::chain_owner::test_support::TestChain::new(crate::chainparams::Network::Regtest);
        let server = start_server(&chain, path).unwrap();
        let auth = format!(
            "Basic {}",
            encode_base64(cookie_credentials(&server).as_bytes())
        );
        let call = |body: &str| ok_json(post(&server, Some(&auth), body));

        for request in [
            r#"{"jsonrpc":"2.0","id":1,"method":"getmemoryinfo","params":[]}"#,
            r#"{"jsonrpc":"2.0","id":2,"method":"getmemoryinfo","params":[null]}"#,
            r#"{"jsonrpc":"2.0","id":3,"method":"getmemoryinfo","params":["stats"]}"#,
            r#"{"jsonrpc":"2.0","id":4,"method":"getmemoryinfo","params":{"mode":"stats"}}"#,
        ] {
            let reply = call(request);
            let locked = field(field(&reply, "result"), "locked");
            let used = field(locked, "used").as_u64().unwrap();
            let free = field(locked, "free").as_u64().unwrap();
            let total = field(locked, "total").as_u64().unwrap();
            let locked_bytes = field(locked, "locked").as_u64().unwrap();
            let chunks_used = field(locked, "chunks_used").as_u64().unwrap();
            let chunks_free = field(locked, "chunks_free").as_u64().unwrap();
            assert_eq!(used.checked_add(free), Some(total));
            assert!(locked_bytes <= total);
            assert!(chunks_used > 0 || used == 0);
            assert!(chunks_free > 0 || free == 0);
        }

        let mallocinfo =
            call(r#"{"jsonrpc":"2.0","id":5,"method":"getmemoryinfo","params":["mallocinfo"]}"#);
        let mallocinfo_err = field(&mallocinfo, "error");
        assert_eq!(
            field(mallocinfo_err, "code").as_i64(),
            Some(super::RPC_MISC_ERROR)
        );
        assert!(
            field(mallocinfo_err, "message")
                .as_str()
                .unwrap()
                .contains("mallocinfo")
        );

        let unknown =
            call(r#"{"jsonrpc":"2.0","id":6,"method":"getmemoryinfo","params":["unknown"]}"#);
        assert_eq!(
            field(field(&unknown, "error"), "code").as_i64(),
            Some(super::RPC_INVALID_PARAMETER)
        );

        let bad_type = call(r#"{"jsonrpc":"2.0","id":7,"method":"getmemoryinfo","params":[123]}"#);
        assert_eq!(
            field(field(&bad_type, "error"), "code").as_i64(),
            Some(super::RPC_TYPE_ERROR)
        );

        let extra =
            call(r#"{"jsonrpc":"2.0","id":8,"method":"getmemoryinfo","params":["stats","extra"]}"#);
        assert_eq!(
            field(field(&extra, "error"), "code").as_i64(),
            Some(super::RPC_MISC_ERROR)
        );
    }

    #[test]
    fn control_rpcs_respect_rpcwhitelist() {
        let path = temp_cookie("rpc-control-whitelist");
        let chain =
            crate::chain_owner::test_support::TestChain::new(crate::chainparams::Network::Regtest);
        let whitelist = super::RpcWhitelist::new(
            &[super::RpcWhitelistEntry::parse("__cookie__:uptime").unwrap()],
            false,
        );
        let server = start_server(&chain, path)
            .unwrap()
            .with_whitelist(whitelist);
        let auth = format!(
            "Basic {}",
            encode_base64(cookie_credentials(&server).as_bytes())
        );

        for method in ["getrpcinfo", "logging", "getmemoryinfo"] {
            let body = format!(r#"{{"jsonrpc":"2.0","id":1,"method":"{method}","params":[]}}"#);
            let response = post(&server, Some(&auth), &body);
            assert!(
                matches!(response, crate::http::Response::Forbidden { .. }),
                "{method}: {response:?}"
            );
        }
    }
}
