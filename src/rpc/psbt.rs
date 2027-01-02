use std::collections::{BTreeMap, BTreeSet};

use crate::json::hex_lower;
use crate::serialize::{Decode, Encode};

const PSBT_MAGIC: [u8; 5] = *b"psbt\xff";

const PSBT_GLOBAL_UNSIGNED_TX: u64 = 0x00;
const PSBT_GLOBAL_XPUB: u64 = 0x01;
const PSBT_GLOBAL_VERSION: u64 = 0xfb;
const PSBT_GLOBAL_PROPRIETARY: u64 = 0xfc;

const PSBT_IN_NON_WITNESS_UTXO: u64 = 0x00;
const PSBT_IN_WITNESS_UTXO: u64 = 0x01;
const PSBT_IN_PARTIAL_SIG: u64 = 0x02;
const PSBT_IN_SIGHASH_TYPE: u64 = 0x03;
const PSBT_IN_REDEEM_SCRIPT: u64 = 0x04;
const PSBT_IN_WITNESS_SCRIPT: u64 = 0x05;
const PSBT_IN_BIP32_DERIVATION: u64 = 0x06;
const PSBT_IN_FINAL_SCRIPTSIG: u64 = 0x07;
const PSBT_IN_FINAL_SCRIPTWITNESS: u64 = 0x08;
const PSBT_IN_TAP_KEY_SIG: u64 = 0x13;
const PSBT_IN_TAP_SCRIPT_SIG: u64 = 0x14;
const PSBT_IN_TAP_LEAF_SCRIPT: u64 = 0x15;
const PSBT_IN_TAP_BIP32_DERIVATION: u64 = 0x16;
const PSBT_IN_TAP_INTERNAL_KEY: u64 = 0x17;
const PSBT_IN_TAP_MERKLE_ROOT: u64 = 0x18;
const PSBT_IN_PROPRIETARY: u64 = 0xfc;

const PSBT_OUT_REDEEM_SCRIPT: u64 = 0x00;
const PSBT_OUT_WITNESS_SCRIPT: u64 = 0x01;
const PSBT_OUT_BIP32_DERIVATION: u64 = 0x02;
const PSBT_OUT_TAP_INTERNAL_KEY: u64 = 0x05;
const PSBT_OUT_TAP_TREE: u64 = 0x06;
const PSBT_OUT_TAP_BIP32_DERIVATION: u64 = 0x07;
const PSBT_OUT_PROPRIETARY: u64 = 0xfc;

const PSBT_MAP_ENTRIES_MAX: usize = 65_536;
const PSBT_ARRAY_ITEMS_MAX: usize = 1_024;
const COMBINE_SIGNATURE_CANDIDATES_MAX: usize = 64;
const PSBT_XPUB_BYTES: usize = 78;
const BIP32_FINGERPRINT_BYTES: usize = 4;
const BIP32_HARDENED_BIT: u32 = 0x8000_0000;
const DEFAULT_TX_VERSION: u32 = 2;
const LOCK_TIME_THRESHOLD: u32 = 500_000_000;
const SEQUENCE_FINAL: u32 = u32::MAX;
const SEQUENCE_LOCKTIME_ENABLED: u32 = u32::MAX - 1;
const SEQUENCE_RBF: u32 = u32::MAX - 2;
const TAPROOT_CONTROL_BASE_SIZE: usize = 33;
const TAPROOT_CONTROL_NODE_SIZE: usize = 32;
const TAPROOT_DEPTH_MAX: usize = 128;
const TAPROOT_CONTROL_SIZE_MAX: usize =
    TAPROOT_CONTROL_BASE_SIZE + TAPROOT_CONTROL_NODE_SIZE * TAPROOT_DEPTH_MAX;
const TAPROOT_XONLY_PUBKEY_SIZE: usize = 32;
const TAPROOT_SCHNORR_SIG_DEFAULT_SIZE: usize = 64;
const TAPROOT_SCHNORR_SIG_EXPLICIT_SIZE: usize = 65;
const TAPSCRIPT_KEYS_MAX: usize = crate::script::STACK_COUNT_MAX - 1;
const TAPSCRIPT_OP0_CHECKSIGADD_KEYS_MAX: usize = crate::script::STACK_COUNT_MAX - 2;
const SEGWIT_V0_KEYHASH_SIZE: usize = 20;
const SEGWIT_V0_SCRIPTHASH_SIZE: usize = 32;
const P2WPKH_SCRIPT_SIZE: usize = 2 + SEGWIT_V0_KEYHASH_SIZE;
const P2WSH_SCRIPT_SIZE: usize = 2 + SEGWIT_V0_SCRIPTHASH_SIZE;
const P2SH_P2WPKH_SCRIPT_SIG_SIZE: usize = 1 + P2WPKH_SCRIPT_SIZE;
const P2SH_P2WSH_SCRIPT_SIG_SIZE: usize = 1 + P2WSH_SCRIPT_SIZE;
const P2WPKH_WITNESS_BYTES_ESTIMATE: usize = 1 + (1 + 72) + (1 + 33);

const BASE58_ALPHABET: &[u8; 58] = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";

const _: () = assert!(PSBT_MAGIC.len() == 5);
const _: () = assert!(PSBT_MAP_ENTRIES_MAX > 0);
const _: () = assert!(PSBT_ARRAY_ITEMS_MAX > 0);
const _: () =
    assert!(COMBINE_SIGNATURE_CANDIDATES_MAX >= crate::script::MULTISIG_PUBKEYS_COUNT_MAX);
const _: () = assert!(COMBINE_SIGNATURE_CANDIDATES_MAX <= 256);
const _: () = assert!(PSBT_XPUB_BYTES == 78);
const _: () = assert!(BIP32_FINGERPRINT_BYTES == 4);
const _: () = assert!(crate::policy::STANDARD_TX_VERSION_MIN <= DEFAULT_TX_VERSION);
const _: () = assert!(DEFAULT_TX_VERSION <= crate::policy::STANDARD_TX_VERSION_MAX);
const _: () = assert!(DEFAULT_TX_VERSION == 2);
const _: () = assert!(SEQUENCE_RBF < SEQUENCE_LOCKTIME_ENABLED);
const _: () = assert!(SEQUENCE_LOCKTIME_ENABLED < SEQUENCE_FINAL);
const _: () = assert!(TAPROOT_CONTROL_SIZE_MAX == 4_129);
const _: () = assert!(TAPROOT_XONLY_PUBKEY_SIZE == 32);
const _: () = assert!(TAPROOT_SCHNORR_SIG_DEFAULT_SIZE == 64);
const _: () = assert!(TAPROOT_SCHNORR_SIG_EXPLICIT_SIZE == 65);
const _: () = assert!(TAPSCRIPT_KEYS_MAX + 1 == crate::script::STACK_COUNT_MAX);
const _: () = assert!(TAPSCRIPT_OP0_CHECKSIGADD_KEYS_MAX + 2 == crate::script::STACK_COUNT_MAX);
const _: () = assert!(TAPSCRIPT_OP0_CHECKSIGADD_KEYS_MAX < TAPSCRIPT_KEYS_MAX);
const _: () = assert!(P2WPKH_SCRIPT_SIZE == 22);
const _: () = assert!(P2WSH_SCRIPT_SIZE == 34);
const _: () = assert!(P2SH_P2WPKH_SCRIPT_SIG_SIZE == 23);
const _: () = assert!(P2SH_P2WSH_SCRIPT_SIG_SIZE == 35);
const _: () = assert!(P2WSH_SCRIPT_SIZE < crate::script::OP_PUSHDATA1 as usize);
const _: () = assert!(P2WPKH_WITNESS_BYTES_ESTIMATE == 108);

const CREATE_RAW_TRANSACTION_ARGS: [super::HelpArg; 5] = [
    super::HelpArg {
        name: "inputs",
        aliases: &[],
        arg_type: "json array",
        requirement: super::Requirement::Required,
        description: "The inputs as [{\"txid\":\"hex\",\"vout\":n,\"sequence\":n},...]",
    },
    super::HelpArg {
        name: "outputs",
        aliases: &[],
        arg_type: "json array",
        requirement: super::Requirement::Required,
        description: "The outputs as [{\"address\":amount},{\"data\":\"hex\"},...] or a legacy object",
    },
    super::HelpArg {
        name: "locktime",
        aliases: &[],
        arg_type: "numeric",
        requirement: super::Requirement::Optional { default: "0" },
        description: "Raw locktime. Non-0 value also locktime-activates inputs",
    },
    super::HelpArg {
        name: "replaceable",
        aliases: &[],
        arg_type: "boolean",
        requirement: super::Requirement::Optional { default: "true" },
        description: "Marks this transaction as BIP125-replaceable",
    },
    super::HelpArg {
        name: "version",
        aliases: &[],
        arg_type: "numeric",
        requirement: super::Requirement::Optional { default: "2" },
        description: "Transaction version",
    },
];

const COMBINE_RAW_TRANSACTION_ARGS: [super::HelpArg; 1] = [super::HelpArg {
    name: "txs",
    aliases: &[],
    arg_type: "json array",
    requirement: super::Requirement::Required,
    description: "A json array of hex strings of partially signed raw transactions",
}];

pub(super) const SIGN_RAW_TRANSACTION_WITH_KEY_ARGS: [super::HelpArg; 4] = [
    super::HelpArg {
        name: "hexstring",
        aliases: &[],
        arg_type: "string",
        requirement: super::Requirement::Required,
        description: "The transaction hex string",
    },
    super::HelpArg {
        name: "privkeys",
        aliases: &[],
        arg_type: "json array",
        requirement: super::Requirement::Required,
        description: "The base58-encoded private keys for signing",
    },
    super::HelpArg {
        name: "prevtxs",
        aliases: &[],
        arg_type: "json array",
        requirement: super::Requirement::Optional { default: "null" },
        description: "The previous dependent transaction outputs",
    },
    super::HelpArg {
        name: "sighashtype",
        aliases: &[],
        arg_type: "string",
        requirement: super::Requirement::Optional {
            default: "\"DEFAULT\"",
        },
        description: "The signature hash type. Must be one of: \"DEFAULT\", \"ALL\", \"NONE\", \"SINGLE\", \"ALL|ANYONECANPAY\", \"NONE|ANYONECANPAY\", \"SINGLE|ANYONECANPAY\"",
    },
];

const CREATE_PSBT_ARGS: [super::HelpArg; 5] = CREATE_RAW_TRANSACTION_ARGS;

const CONVERT_TO_PSBT_ARGS: [super::HelpArg; 3] = [
    super::HelpArg {
        name: "hexstring",
        aliases: &[],
        arg_type: "string",
        requirement: super::Requirement::Required,
        description: "The hex string of a raw transaction",
    },
    super::HelpArg {
        name: "permitsigdata",
        aliases: &[],
        arg_type: "boolean",
        requirement: super::Requirement::Optional { default: "false" },
        description: "If true, any signatures in the input will be discarded and conversion will continue",
    },
    super::HelpArg {
        name: "iswitness",
        aliases: &[],
        arg_type: "boolean",
        requirement: super::Requirement::Optional {
            default: "depends on heuristic tests",
        },
        description: "Whether the transaction hex is a serialized witness transaction",
    },
];

const DECODE_PSBT_ARGS: [super::HelpArg; 1] = [super::HelpArg {
    name: "psbt",
    aliases: &[],
    arg_type: "string",
    requirement: super::Requirement::Required,
    description: "The PSBT base64 string",
}];

const DESCRIPTOR_PROCESS_PSBT_ARGS: [super::HelpArg; 5] = [
    super::HelpArg {
        name: "psbt",
        aliases: &[],
        arg_type: "string",
        requirement: super::Requirement::Required,
        description: "The transaction base64 string",
    },
    super::HelpArg {
        name: "descriptors",
        aliases: &[],
        arg_type: "json array",
        requirement: super::Requirement::Required,
        description: "An array of either strings or objects with desc and range",
    },
    super::HelpArg {
        name: "sighashtype",
        aliases: &[],
        arg_type: "string",
        requirement: super::Requirement::Optional {
            default: "\"DEFAULT\"",
        },
        description: "The signature hash type to sign with. Must match the PSBT and existing signatures. DEFAULT uses ALL for non-Taproot inputs. Must be one of \"DEFAULT\", \"ALL\", \"NONE\", \"SINGLE\", \"ALL|ANYONECANPAY\", \"NONE|ANYONECANPAY\", \"SINGLE|ANYONECANPAY\"",
    },
    super::HelpArg {
        name: "bip32derivs",
        aliases: &[],
        arg_type: "boolean",
        requirement: super::Requirement::Optional { default: "true" },
        description: "Include BIP 32 derivation paths for public keys if we know them",
    },
    super::HelpArg {
        name: "finalize",
        aliases: &[],
        arg_type: "boolean",
        requirement: super::Requirement::Optional { default: "true" },
        description: "Also finalize inputs if possible",
    },
];

const ANALYZE_PSBT_ARGS: [super::HelpArg; 1] = [super::HelpArg {
    name: "psbt",
    aliases: &[],
    arg_type: "string",
    requirement: super::Requirement::Required,
    description: "A base64 string of a PSBT",
}];

const COMBINE_PSBT_ARGS: [super::HelpArg; 1] = [super::HelpArg {
    name: "txs",
    aliases: &[],
    arg_type: "json array",
    requirement: super::Requirement::Required,
    description: "The base64 strings of partially signed transactions",
}];

const FINALIZE_PSBT_ARGS: [super::HelpArg; 2] = [
    super::HelpArg {
        name: "psbt",
        aliases: &[],
        arg_type: "string",
        requirement: super::Requirement::Required,
        description: "A base64 string of a PSBT",
    },
    super::HelpArg {
        name: "extract",
        aliases: &[],
        arg_type: "boolean",
        requirement: super::Requirement::Optional { default: "true" },
        description: "If true and the transaction is complete, extract and return the complete transaction in normal network serialization instead of the PSBT",
    },
];

const JOIN_PSBTS_ARGS: [super::HelpArg; 1] = [super::HelpArg {
    name: "txs",
    aliases: &[],
    arg_type: "json array",
    requirement: super::Requirement::Required,
    description: "The base64 strings of PSBTs to join",
}];

const UTXO_UPDATE_PSBT_ARGS: [super::HelpArg; 2] = [
    super::HelpArg {
        name: "psbt",
        aliases: &[],
        arg_type: "string",
        requirement: super::Requirement::Required,
        description: "A base64 string of a PSBT",
    },
    super::HelpArg {
        name: "descriptors",
        aliases: &[],
        arg_type: "json array",
        requirement: super::Requirement::Optional { default: "null" },
        description: "Optional output descriptors or objects with desc and range",
    },
];

pub(super) const ANALYZE_PSBT_HELP: super::HelpEntry = super::HelpEntry {
    category: super::HelpCategory::Rawtransactions,
    name: "analyzepsbt",
    synopsis: "analyzepsbt \"psbt\"",
    description: "Analyzes and provides information about the current status of a PSBT and its inputs, including Taproot key-path and standard Tapscript script-path spends.",
    args: &ANALYZE_PSBT_ARGS,
    result: "\
{
  \"inputs\": [                   (json array, optional) Omitted when the PSBT has no inputs
    {
      \"has_utxo\": true|false,    (boolean) Whether a UTXO is provided
      \"is_final\": true|false,    (boolean) Whether the input is finalized and its UTXO is provided
      \"missing\": {               (json object, optional) Things that are missing that are required to complete this input
        \"pubkeys\": [\"hex\",...],  (json array, optional) Public key hashes
        \"signatures\": [\"hex\",...], (json array, optional) Public key hashes or 32-byte Taproot x-only public keys
        \"redeemscript\": \"hex\",   (string, optional) Hash160 of the redeem script
        \"witnessscript\": \"hex\"   (string, optional) SHA256 of the witness script
      },
      \"next\": \"str\"              (string) Role of the next person that this input needs to go to
    },
    ...
  ],
  \"estimated_vsize\": n,          (numeric, optional) Estimated vsize of the final signed transaction
  \"estimated_feerate\": n,        (numeric, optional) Estimated feerate of the final signed transaction in BTC/kvB
  \"fee\": n,                      (numeric, optional) The transaction fee paid
  \"next\": \"str\",                 (string) Role of the next person that this psbt needs to go to
  \"error\": \"str\"                 (string, optional) Diagnostic for the first input that cannot be finalized automatically
}",
};

pub(super) const COMBINE_PSBT_HELP: super::HelpEntry = super::HelpEntry {
    category: super::HelpCategory::Rawtransactions,
    name: "combinepsbt",
    synopsis: "combinepsbt [\"psbt\",...]",
    description: "Combine multiple partially signed Bitcoin transactions into one transaction.",
    args: &COMBINE_PSBT_ARGS,
    result: "\"str\"    (string) The base64-encoded partially signed transaction.",
};

pub(super) const COMBINE_RAW_TRANSACTION_HELP: super::HelpEntry = super::HelpEntry {
    category: super::HelpCategory::Rawtransactions,
    name: "combinerawtransaction",
    synopsis: "combinerawtransaction [\"hexstring\",...]",
    description: "Combine multiple partially signed transactions into one transaction.",
    args: &COMBINE_RAW_TRANSACTION_ARGS,
    result: "\"hex\"    (string) The hex-encoded raw transaction with signature(s).",
};

pub(super) const CONVERT_TO_PSBT_HELP: super::HelpEntry = super::HelpEntry {
    category: super::HelpCategory::Rawtransactions,
    name: "converttopsbt",
    synopsis: "converttopsbt \"hexstring\" ( permitsigdata iswitness )",
    description: "Converts a network serialized transaction to a PSBT.",
    args: &CONVERT_TO_PSBT_ARGS,
    result: "\"str\"    (string) The resulting raw transaction (base64-encoded string).",
};

pub(super) const CREATE_PSBT_HELP: super::HelpEntry = super::HelpEntry {
    category: super::HelpCategory::Rawtransactions,
    name: "createpsbt",
    synopsis: "createpsbt [{\"txid\":\"hex\",\"vout\":n,\"sequence\":n},...] [{\"address\":amount},{\"data\":\"hex\"},...] ( locktime replaceable version )",
    description: "Creates a transaction in the Partially Signed Transaction format.",
    args: &CREATE_PSBT_ARGS,
    result: "\"str\"    (string) The resulting raw transaction (base64-encoded string).",
};

pub(super) const CREATE_RAW_TRANSACTION_HELP: super::HelpEntry = super::HelpEntry {
    category: super::HelpCategory::Rawtransactions,
    name: "createrawtransaction",
    synopsis: "createrawtransaction [{\"txid\":\"hex\",\"vout\":n,\"sequence\":n},...] [{\"address\":amount},{\"data\":\"hex\"},...] ( locktime replaceable version )",
    description: "Create a transaction spending the given inputs and creating new outputs.",
    args: &CREATE_RAW_TRANSACTION_ARGS,
    result: "\"hex\"    (string) Hex string of the transaction.",
};

pub(super) const DECODE_PSBT_HELP: super::HelpEntry = super::HelpEntry {
    category: super::HelpCategory::Rawtransactions,
    name: "decodepsbt",
    synopsis: "decodepsbt \"psbt\"",
    description: "Return a JSON object representing the serialized, base64-encoded partially signed Bitcoin transaction.",
    args: &DECODE_PSBT_ARGS,
    result: "\
{
  \"tx\": {                        (json object) The decoded network-serialized unsigned transaction
    ...
  },
  \"global_xpubs\": [              (json array) The global xpubs
    ...
  ],
  \"psbt_version\": n,             (numeric) The PSBT version number
  \"proprietary\": [               (json array) The global proprietary map
    ...
  ],
  \"unknown\": {                   (json object) The unknown global fields
    ...
  },
  \"inputs\": [                    (json array) The PSBT input maps
    ...
  ],
  \"outputs\": [                   (json array) The PSBT output maps
    ...
  ],
  \"fee\": n                       (numeric, optional) The transaction fee paid if all UTXOs slots in the PSBT have been filled
}",
};

pub(super) const DESCRIPTOR_PROCESS_PSBT_HELP: super::HelpEntry = super::HelpEntry {
    category: super::HelpCategory::Rawtransactions,
    name: "descriptorprocesspsbt",
    synopsis: "descriptorprocesspsbt \"psbt\" [\"\",{\"desc\":\"str\",\"range\":n or [n,n]},...] ( \"sighashtype\" bip32derivs finalize )",
    description: "Update a PSBT from descriptors, the UTXO set and the mempool. Sign legacy, SegWit and Taproot inputs with the supplied keys and optionally finalize them.",
    args: &DESCRIPTOR_PROCESS_PSBT_ARGS,
    result: "\
{
  \"psbt\": \"str\",                 (string) The base64-encoded partially signed transaction
  \"complete\": true|false,        (boolean) If the transaction has a complete set of signatures
  \"hex\": \"hex\"                   (string, optional) The hex-encoded network transaction if complete and finalized
}",
};

pub(super) const FINALIZE_PSBT_HELP: super::HelpEntry = super::HelpEntry {
    category: super::HelpCategory::Rawtransactions,
    name: "finalizepsbt",
    synopsis: "finalizepsbt \"psbt\" ( extract )",
    description: "Finalize the inputs of a PSBT, supporting legacy, SegWit v0, Taproot key-path, and standard Tapscript script-path spends. If the transaction is fully signed, it will produce a network serialized transaction which can be broadcast with sendrawtransaction.",
    args: &FINALIZE_PSBT_ARGS,
    result: "\
{
  \"psbt\": \"str\",                 (string, optional) The base64-encoded partially signed transaction if not extracted
  \"hex\": \"hex\",                  (string, optional) The hex-encoded network transaction if extracted
  \"complete\": true|false         (boolean) If the transaction has a complete set of signatures
}",
};

pub(super) const JOIN_PSBTS_HELP: super::HelpEntry = super::HelpEntry {
    category: super::HelpCategory::Rawtransactions,
    name: "joinpsbts",
    synopsis: "joinpsbts [\"psbt\",...]",
    description: "Joins multiple distinct PSBTs with different inputs and outputs into one PSBT with inputs and outputs from all of the PSBTs.",
    args: &JOIN_PSBTS_ARGS,
    result: "\"str\"    (string) The base64-encoded partially signed transaction.",
};

pub(super) const UTXO_UPDATE_PSBT_HELP: super::HelpEntry = super::HelpEntry {
    category: super::HelpCategory::Rawtransactions,
    name: "utxoupdatepsbt",
    synopsis: "utxoupdatepsbt \"psbt\" ( [\"\",{\"desc\":\"str\",\"range\":n or [n,n]},...] )",
    description: "Updates PSBT inputs and outputs with data from output descriptors, the UTXO set, and the mempool. Legacy inputs use the mempool when unconfirmed, or --txindex or stored blocks when confirmed; pruned blocks cannot populate non_witness_utxo.",
    args: &UTXO_UPDATE_PSBT_ARGS,
    result: "\"str\"    (string) The base64-encoded partially signed transaction with inputs and outputs updated.",
};

#[derive(Clone, Debug, PartialEq, Eq)]
struct KeyOrigin {
    fingerprint: [u8; BIP32_FINGERPRINT_BYTES],
    path: Vec<u32>,
}

impl KeyOrigin {
    fn decode_slice(bytes: &[u8]) -> Option<Self> {
        if bytes.len() < BIP32_FINGERPRINT_BYTES
            || !(bytes.len() - BIP32_FINGERPRINT_BYTES).is_multiple_of(4)
        {
            return None;
        }
        let fingerprint: [u8; 4] = bytes[..4].try_into().ok()?;
        let (chunks, remainder) = bytes[4..].as_chunks::<4>();
        assert!(remainder.is_empty());
        if chunks.len() > PSBT_MAP_ENTRIES_MAX {
            return None;
        }
        let mut path = Vec::with_capacity(chunks.len());
        for &word in chunks {
            path.push(u32::from_le_bytes(word));
        }
        assert_eq!(path.len(), chunks.len());
        Some(Self { fingerprint, path })
    }

    fn encode_to(&self, out: &mut Vec<u8>) {
        let start = out.len();
        out.extend_from_slice(&self.fingerprint);
        for &step in &self.path {
            out.extend_from_slice(&step.to_le_bytes());
        }
        assert_eq!(
            out.len() - start,
            BIP32_FINGERPRINT_BYTES + self.path.len() * 4
        );
    }

    fn format_path(&self) -> String {
        let mut out = String::from("m");
        for &step in &self.path {
            out.push('/');
            if step & BIP32_HARDENED_BIT != 0 {
                let index = step & !BIP32_HARDENED_BIT;
                out.push_str(&format!("{index}'"));
            } else {
                out.push_str(&step.to_string());
            }
        }
        assert!(out.starts_with('m'));
        out
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct TapKeyOrigin {
    leaf_hashes: Vec<[u8; 32]>,
    origin: KeyOrigin,
}

impl TapKeyOrigin {
    fn decode_slice(mut input: &[u8]) -> Option<Self> {
        let count = crate::serialize::read_compact_size(&mut input).ok()?;
        if count > PSBT_MAP_ENTRIES_MAX {
            return None;
        }
        let mut leaf_hashes = Vec::with_capacity(count);
        for _ in 0..count {
            let hash = <[u8; 32]>::decode(&mut input).ok()?;
            leaf_hashes.push(hash);
        }
        assert_eq!(leaf_hashes.len(), count);
        let origin = KeyOrigin::decode_slice(input)?;
        Some(Self {
            leaf_hashes,
            origin,
        })
    }

    fn encode_to(&self, out: &mut Vec<u8>) {
        assert!(self.leaf_hashes.len() <= PSBT_MAP_ENTRIES_MAX);
        crate::serialize::write_compact_size(out, self.leaf_hashes.len());
        for hash in &self.leaf_hashes {
            out.extend_from_slice(hash);
        }
        self.origin.encode_to(out);
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct TapTreeLeaf {
    depth: u8,
    leaf_version: u8,
    script: Vec<u8>,
}

impl TapTreeLeaf {
    fn decode_list(mut input: &[u8]) -> Option<Vec<Self>> {
        if input.is_empty() {
            return None;
        }
        let mut leaves = Vec::new();
        while !input.is_empty() {
            if leaves.len() >= PSBT_MAP_ENTRIES_MAX {
                return None;
            }
            let depth = u8::decode(&mut input).ok()?;
            if usize::from(depth) > TAPROOT_DEPTH_MAX {
                return None;
            }
            let leaf_version = u8::decode(&mut input).ok()?;
            if leaf_version & 1 != 0 {
                return None;
            }
            let script = crate::serialize::read_bytes(&mut input).ok()?.to_vec();
            leaves.push(Self {
                depth,
                leaf_version,
                script,
            });
        }
        assert!(!leaves.is_empty());
        Some(leaves)
    }

    fn encode_list(leaves: &[Self], out: &mut Vec<u8>) {
        assert!(!leaves.is_empty());
        assert!(leaves.len() <= PSBT_MAP_ENTRIES_MAX);
        for leaf in leaves {
            assert!(usize::from(leaf.depth) <= TAPROOT_DEPTH_MAX);
            assert_eq!(leaf.leaf_version & 1, 0);
            leaf.depth.encode(out);
            leaf.leaf_version.encode(out);
            crate::serialize::write_string(out, &leaf.script);
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct PubKeyBytes(Vec<u8>);

impl PubKeyBytes {
    fn from_slice(bytes: &[u8]) -> Option<Self> {
        is_valid_pubkey_bytes(bytes).then(|| Self(bytes.to_vec()))
    }

    fn as_slice(&self) -> &[u8] {
        assert!(is_valid_pubkey_bytes(&self.0));
        &self.0
    }

    fn is_compressed(&self) -> bool {
        assert!(is_valid_pubkey_bytes(&self.0));
        self.0.len() == 33
    }
}

impl std::borrow::Borrow<[u8]> for PubKeyBytes {
    fn borrow(&self) -> &[u8] {
        self.as_slice()
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct UtxoOutput {
    value: crate::transaction::Amount,
    script_pubkey: Vec<u8>,
}

impl UtxoOutput {
    fn from_txout(txout: &crate::transaction::TxOut) -> Option<Self> {
        let value = crate::transaction::Amount::from_satoshis(txout.value).ok()?;
        Some(Self {
            value,
            script_pubkey: txout.script_pubkey.clone(),
        })
    }

    fn to_txout(&self) -> crate::transaction::TxOut {
        crate::transaction::TxOut {
            value: self.value.satoshis(),
            script_pubkey: self.script_pubkey.clone(),
        }
    }

    fn matches_txout(&self, txout: &crate::transaction::TxOut) -> bool {
        self.value.satoshis() == txout.value && self.script_pubkey == txout.script_pubkey
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PsbtVersion {
    Implicit,
    ExplicitZero,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum PsbtRole {
    Updater,
    Signer,
    Finalizer,
    Extractor,
}

impl PsbtRole {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Updater => "updater",
            Self::Signer => "signer",
            Self::Finalizer => "finalizer",
            Self::Extractor => "extractor",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum JoinedLockTime {
    Unlocked,
    Height(u32),
    Time(u32),
}

impl JoinedLockTime {
    fn from_u32(value: u32) -> Self {
        if value == 0 {
            Self::Unlocked
        } else if value < LOCK_TIME_THRESHOLD {
            Self::Height(value)
        } else {
            Self::Time(value)
        }
    }

    fn merge(self, other: Self) -> Option<Self> {
        match (self, other) {
            (Self::Unlocked, next) | (next, Self::Unlocked) => Some(next),
            (Self::Height(left), Self::Height(right)) => Some(Self::Height(left.max(right))),
            (Self::Time(left), Self::Time(right)) => Some(Self::Time(left.max(right))),
            (Self::Height(_), Self::Time(_)) | (Self::Time(_), Self::Height(_)) => None,
        }
    }

    fn to_u32(self) -> u32 {
        match self {
            Self::Unlocked => 0,
            Self::Height(value) => {
                assert!(value > 0);
                assert!(value < LOCK_TIME_THRESHOLD);
                value
            }
            Self::Time(value) => {
                assert!(value >= LOCK_TIME_THRESHOLD);
                value
            }
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct StandardTxVersion(u32);

impl StandardTxVersion {
    fn parse(value: Option<&crate::json::Value>) -> Result<Self, super::RpcError> {
        let raw = parse_u32_param(value, "version", DEFAULT_TX_VERSION)?;
        if !(crate::policy::STANDARD_TX_VERSION_MIN..=crate::policy::STANDARD_TX_VERSION_MAX)
            .contains(&raw)
        {
            return Err(super::RpcError::new(
                super::RPC_INVALID_PARAMETER,
                format!(
                    "Invalid parameter, version must be between {} and {}",
                    crate::policy::STANDARD_TX_VERSION_MIN,
                    crate::policy::STANDARD_TX_VERSION_MAX,
                ),
            ));
        }
        Ok(Self(raw))
    }

    fn to_u32(self) -> u32 {
        assert!(self.0 >= crate::policy::STANDARD_TX_VERSION_MIN);
        assert!(self.0 <= crate::policy::STANDARD_TX_VERSION_MAX);
        self.0
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ReplaceableOption {
    Default,
    ExplicitTrue,
    ExplicitFalse,
}

impl ReplaceableOption {
    fn parse(value: Option<&crate::json::Value>) -> Result<Self, super::RpcError> {
        match super::optional_bool_param(value)? {
            None => Ok(Self::Default),
            Some(true) => Ok(Self::ExplicitTrue),
            Some(false) => Ok(Self::ExplicitFalse),
        }
    }

    fn default_sequence(self, lock_time: u32) -> u32 {
        let sequence = match self {
            Self::Default | Self::ExplicitTrue => SEQUENCE_RBF,
            Self::ExplicitFalse => {
                if lock_time > 0 {
                    SEQUENCE_LOCKTIME_ENABLED
                } else {
                    SEQUENCE_FINAL
                }
            }
        };
        if self != Self::ExplicitFalse {
            assert!(sequence <= SEQUENCE_RBF);
        }
        if lock_time > 0 {
            assert!(sequence < SEQUENCE_FINAL);
        }
        sequence
    }

    fn check_inputs(self, inputs: &[crate::transaction::TxIn]) -> Result<(), super::RpcError> {
        assert!(inputs.len() <= crate::transaction::TX_INPUTS_COUNT_MAX);
        match self {
            Self::ExplicitTrue => {
                if inputs.is_empty() || signals_opt_in_rbf(inputs) {
                    Ok(())
                } else {
                    Err(super::RpcError::new(
                        super::RPC_INVALID_PARAMETER,
                        "Invalid parameter combination: Sequence number(s) contradict replaceable option",
                    ))
                }
            }
            Self::Default | Self::ExplicitFalse => Ok(()),
        }
    }
}

fn signals_opt_in_rbf(inputs: &[crate::transaction::TxIn]) -> bool {
    assert!(inputs.len() <= crate::transaction::TX_INPUTS_COUNT_MAX);
    inputs.iter().any(|input| input.sequence <= SEQUENCE_RBF)
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct ProprietaryKey {
    identifier: Vec<u8>,
    subtype: u64,
    keydata: Vec<u8>,
}

impl ProprietaryKey {
    fn decode_keydata(mut input: &[u8]) -> Option<Self> {
        let identifier = crate::serialize::read_bytes(&mut input).ok()?.to_vec();
        let subtype = crate::serialize::read_compact_u64(&mut input).ok()?;
        let keydata = input.to_vec();
        Some(Self {
            identifier,
            subtype,
            keydata,
        })
    }

    fn encode_key(&self, key_type: u64) -> Vec<u8> {
        let mut out = Vec::new();
        crate::serialize::write_compact_u64(&mut out, key_type);
        crate::serialize::write_string(&mut out, &self.identifier);
        crate::serialize::write_compact_u64(&mut out, self.subtype);
        out.extend_from_slice(&self.keydata);
        assert!(!out.is_empty());
        out
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct PsbtInput {
    non_witness_utxo: Option<crate::transaction::Transaction>,
    witness_utxo: Option<UtxoOutput>,
    partial_sigs: BTreeMap<PubKeyBytes, Vec<u8>>,
    sighash_type: Option<u32>,
    redeem_script: Option<Vec<u8>>,
    witness_script: Option<Vec<u8>>,
    bip32_derivs: BTreeMap<PubKeyBytes, KeyOrigin>,
    final_script_sig: Option<Vec<u8>>,
    final_script_witness: Option<crate::transaction::Witness>,
    tap_key_sig: Option<Vec<u8>>,
    tap_script_sigs: BTreeMap<([u8; 32], [u8; 32]), Vec<u8>>,
    tap_leaf_scripts: BTreeMap<Vec<u8>, (Vec<u8>, u8)>,
    tap_bip32_derivs: BTreeMap<[u8; 32], TapKeyOrigin>,
    tap_internal_key: Option<[u8; 32]>,
    tap_merkle_root: Option<[u8; 32]>,
    proprietary: BTreeMap<ProprietaryKey, Vec<u8>>,
    unknown: BTreeMap<Vec<u8>, Vec<u8>>,
}

impl PsbtInput {
    fn map_len(&self) -> usize {
        [
            self.partial_sigs.len(),
            self.bip32_derivs.len(),
            self.tap_script_sigs.len(),
            self.tap_leaf_scripts.len(),
            self.tap_bip32_derivs.len(),
            self.proprietary.len(),
            self.unknown.len(),
            usize::from(self.non_witness_utxo.is_some()),
            usize::from(self.witness_utxo.is_some()),
            usize::from(self.sighash_type.is_some()),
            usize::from(self.redeem_script.is_some()),
            usize::from(self.witness_script.is_some()),
            usize::from(self.final_script_sig.is_some()),
            usize::from(self.final_script_witness.is_some()),
            usize::from(self.tap_key_sig.is_some()),
            usize::from(self.tap_internal_key.is_some()),
            usize::from(self.tap_merkle_root.is_some()),
        ]
        .into_iter()
        .sum()
    }

    fn is_final(&self) -> bool {
        self.final_script_sig.is_some() || self.final_script_witness.is_some()
    }

    fn matching_ecdsa_sig(&self, key: &[u8], require_compressed: bool) -> Option<&[u8]> {
        assert!(is_valid_pubkey_bytes(key));
        if require_compressed && key.len() != 33 {
            return None;
        }
        let signature = self.partial_sigs.get(key)?;
        assert!(!signature.is_empty());
        ecdsa_sig_matches_sighash(signature, self.sighash_type).then_some(signature)
    }

    fn matching_tap_key_sig(&self) -> Option<&[u8]> {
        let sig = self.tap_key_sig.as_deref()?;
        assert!(is_valid_schnorr_sig(sig));
        if taproot_sig_matches_sighash(sig, self.sighash_type) {
            Some(sig)
        } else {
            None
        }
    }

    fn prevout(&self, vout: u32) -> Option<UtxoOutput> {
        let non_witness = self.non_witness_utxo.as_ref().map(|tx| {
            let index = usize::try_from(vout).expect("u32 fits in usize");
            let txout = tx
                .outputs()
                .get(index)
                .expect("validated non_witness_utxo contains vout");
            UtxoOutput::from_txout(txout)
                .expect("validated non_witness_utxo output value is in range")
        });
        if let (Some(full), Some(witness)) = (&non_witness, &self.witness_utxo) {
            assert_eq!(full, witness);
        }
        self.witness_utxo.clone().or(non_witness)
    }

    fn clear_non_final_fields(&mut self) {
        self.partial_sigs.clear();
        self.sighash_type = None;
        self.redeem_script = None;
        self.witness_script = None;
        self.bip32_derivs.clear();
        self.tap_key_sig = None;
        self.tap_script_sigs.clear();
        self.tap_leaf_scripts.clear();
        self.tap_bip32_derivs.clear();
        self.tap_internal_key = None;
        self.tap_merkle_root = None;
        assert!(self.partial_sigs.is_empty());
        assert!(self.tap_key_sig.is_none());
    }

    fn clear_signatures(&mut self) {
        self.partial_sigs.clear();
        self.final_script_sig = None;
        self.final_script_witness = None;
        self.tap_key_sig = None;
        self.tap_script_sigs.clear();
        assert!(!self.is_final());
        assert!(self.partial_sigs.is_empty());
    }

    fn merge_from(&mut self, other: PsbtInput, vout: u32) -> Result<(), super::RpcError> {
        if let (Some(left), Some(right)) = (&self.witness_utxo, &other.witness_utxo)
            && left != right
        {
            return Err(super::RpcError::new(
                super::RPC_INVALID_PARAMETER,
                "PSBTs contain conflicting witness_utxo entries",
            ));
        }
        if self.non_witness_utxo.is_none() {
            self.non_witness_utxo = other.non_witness_utxo;
        }
        if self.witness_utxo.is_none() {
            self.witness_utxo = other.witness_utxo;
        }
        if let (Some(prev_tx), Some(witness_utxo)) = (&self.non_witness_utxo, &self.witness_utxo) {
            let index = usize::try_from(vout).expect("u32 fits in usize");
            let txout = prev_tx
                .outputs()
                .get(index)
                .expect("validated non_witness_utxo contains vout");
            if !witness_utxo.matches_txout(txout) {
                return Err(super::RpcError::new(
                    super::RPC_INVALID_PARAMETER,
                    "PSBTs contain conflicting non_witness_utxo and witness_utxo entries",
                ));
            }
        }
        for (key, value) in other.partial_sigs {
            self.partial_sigs.entry(key).or_insert(value);
        }
        if self.sighash_type.is_none() {
            self.sighash_type = other.sighash_type;
        }
        if self.redeem_script.is_none() {
            self.redeem_script = other.redeem_script;
        }
        if self.witness_script.is_none() {
            self.witness_script = other.witness_script;
        }
        for (key, value) in other.bip32_derivs {
            self.bip32_derivs.entry(key).or_insert(value);
        }
        if self.final_script_sig.is_none() {
            self.final_script_sig = other.final_script_sig;
        }
        if self.final_script_witness.is_none() {
            self.final_script_witness = other.final_script_witness;
        }
        if self.tap_key_sig.is_none() {
            self.tap_key_sig = other.tap_key_sig;
        }
        for (key, value) in other.tap_script_sigs {
            self.tap_script_sigs.entry(key).or_insert(value);
        }
        for (key, value) in other.tap_leaf_scripts {
            self.tap_leaf_scripts.entry(key).or_insert(value);
        }
        for (key, value) in other.tap_bip32_derivs {
            self.tap_bip32_derivs.entry(key).or_insert(value);
        }
        if self.tap_internal_key.is_none() {
            self.tap_internal_key = other.tap_internal_key;
        }
        if self.tap_merkle_root.is_none() {
            self.tap_merkle_root = other.tap_merkle_root;
        }
        for (key, value) in other.proprietary {
            self.proprietary.entry(key).or_insert(value);
        }
        for (key, value) in other.unknown {
            self.unknown.entry(key).or_insert(value);
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct PsbtOutput {
    redeem_script: Option<Vec<u8>>,
    witness_script: Option<Vec<u8>>,
    bip32_derivs: BTreeMap<PubKeyBytes, KeyOrigin>,
    tap_internal_key: Option<[u8; 32]>,
    tap_tree: Option<Vec<TapTreeLeaf>>,
    tap_bip32_derivs: BTreeMap<[u8; 32], TapKeyOrigin>,
    proprietary: BTreeMap<ProprietaryKey, Vec<u8>>,
    unknown: BTreeMap<Vec<u8>, Vec<u8>>,
}

impl PsbtOutput {
    fn map_len(&self) -> usize {
        [
            self.bip32_derivs.len(),
            self.tap_bip32_derivs.len(),
            self.proprietary.len(),
            self.unknown.len(),
            usize::from(self.redeem_script.is_some()),
            usize::from(self.witness_script.is_some()),
            usize::from(self.tap_internal_key.is_some()),
            usize::from(self.tap_tree.is_some()),
        ]
        .into_iter()
        .sum()
    }

    fn merge_from(&mut self, other: PsbtOutput) {
        if self.redeem_script.is_none() {
            self.redeem_script = other.redeem_script;
        }
        if self.witness_script.is_none() {
            self.witness_script = other.witness_script;
        }
        for (key, value) in other.bip32_derivs {
            self.bip32_derivs.entry(key).or_insert(value);
        }
        if self.tap_internal_key.is_none() {
            self.tap_internal_key = other.tap_internal_key;
        }
        if self.tap_tree.is_none() {
            self.tap_tree = other.tap_tree;
        }
        for (key, value) in other.tap_bip32_derivs {
            self.tap_bip32_derivs.entry(key).or_insert(value);
        }
        for (key, value) in other.proprietary {
            self.proprietary.entry(key).or_insert(value);
        }
        for (key, value) in other.unknown {
            self.unknown.entry(key).or_insert(value);
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Psbt {
    unsigned_tx: crate::transaction::Transaction,
    version: PsbtVersion,
    xpubs: BTreeMap<[u8; PSBT_XPUB_BYTES], KeyOrigin>,
    proprietary: BTreeMap<ProprietaryKey, Vec<u8>>,
    unknown: BTreeMap<Vec<u8>, Vec<u8>>,
    inputs: Vec<PsbtInput>,
    outputs: Vec<PsbtOutput>,
}

impl Psbt {
    fn from_unsigned_tx(tx: crate::transaction::Transaction) -> Result<Self, super::RpcError> {
        for input in tx.inputs() {
            if !input.script_sig.is_empty() || !input.witness.is_empty() {
                return Err(deserialization_error(
                    "Unsigned tx does not have empty scriptSigs and scriptWitnesses",
                ));
            }
        }
        assert!(!tx.has_witness());
        let inputs = vec![PsbtInput::default(); tx.inputs().len()];
        let outputs = vec![PsbtOutput::default(); tx.outputs().len()];
        assert_eq!(inputs.len(), tx.inputs().len());
        assert_eq!(outputs.len(), tx.outputs().len());
        Ok(Self {
            unsigned_tx: tx,
            version: PsbtVersion::Implicit,
            xpubs: BTreeMap::new(),
            proprietary: BTreeMap::new(),
            unknown: BTreeMap::new(),
            inputs,
            outputs,
        })
    }

    fn decode_base64_str(encoded: &str) -> Result<Self, super::RpcError> {
        if encoded.len() > super::BODY_LENGTH_MAX {
            return Err(deserialization_error("TX decode failed: PSBT too large"));
        }
        let raw = super::decode_base64(encoded)
            .ok_or_else(|| deserialization_error("TX decode failed invalid base64"))?;
        Self::decode_bytes(&raw)
    }

    fn decode_bytes(bytes: &[u8]) -> Result<Self, super::RpcError> {
        if bytes.len() > super::BODY_LENGTH_MAX {
            return Err(deserialization_error("TX decode failed: PSBT too large"));
        }
        let Some(mut input) = bytes.strip_prefix(&PSBT_MAGIC) else {
            return Err(deserialization_error(
                "TX decode failed Invalid Magic: invalid magic bytes",
            ));
        };

        let global_pairs = read_kv_map(&mut input)?;
        let mut unsigned_tx: Option<crate::transaction::Transaction> = None;
        let mut version = PsbtVersion::Implicit;
        let mut xpubs = BTreeMap::new();
        let mut proprietary = BTreeMap::new();
        let mut unknown = BTreeMap::new();

        for (full_key, value) in global_pairs {
            let mut key_cursor = full_key.as_slice();
            let key_type = crate::serialize::read_compact_u64(&mut key_cursor)
                .map_err(|_| deserialization_error("TX decode failed: malformed PSBT key"))?;
            match key_type {
                PSBT_GLOBAL_UNSIGNED_TX => {
                    if !key_cursor.is_empty() {
                        return Err(deserialization_error(
                            "TX decode failed: key data must be empty for global unsigned tx",
                        ));
                    }
                    let tx = decode_exact_unsigned_tx(&value)?;
                    if tx.inputs().len() > crate::transaction::TX_INPUTS_COUNT_MAX
                        || tx.outputs().len() > crate::transaction::TX_OUTPUTS_COUNT_MAX
                    {
                        return Err(deserialization_error(
                            "TX decode failed: unsigned transaction exceeds limits",
                        ));
                    }
                    for txin in tx.inputs() {
                        if !txin.script_sig.is_empty() || !txin.witness.is_empty() {
                            return Err(deserialization_error(
                                "TX decode failed: unsigned tx has non-empty scriptSig or witness",
                            ));
                        }
                    }
                    unsigned_tx = Some(tx);
                }
                PSBT_GLOBAL_XPUB => {
                    let xpub: [u8; PSBT_XPUB_BYTES] = key_cursor.try_into().map_err(|_| {
                        deserialization_error("TX decode failed: invalid global xpub length")
                    })?;
                    let origin = KeyOrigin::decode_slice(&value).ok_or_else(|| {
                        deserialization_error("TX decode failed: invalid global xpub origin")
                    })?;
                    xpubs.insert(xpub, origin);
                }
                PSBT_GLOBAL_VERSION => {
                    if !key_cursor.is_empty() || value.len() != 4 {
                        return Err(deserialization_error(
                            "TX decode failed: invalid PSBT version field",
                        ));
                    }
                    let ver = u32::from_le_bytes(value.as_slice().try_into().expect("4 bytes"));
                    if ver != 0 {
                        return Err(deserialization_error(
                            "TX decode failed: unsupported PSBT version",
                        ));
                    }
                    version = PsbtVersion::ExplicitZero;
                }
                PSBT_GLOBAL_PROPRIETARY => {
                    let prop = ProprietaryKey::decode_keydata(key_cursor).ok_or_else(|| {
                        deserialization_error("TX decode failed: invalid proprietary key")
                    })?;
                    proprietary.insert(prop, value);
                }
                _ => {
                    unknown.insert(full_key, value);
                }
            }
        }

        let Some(unsigned_tx) = unsigned_tx else {
            return Err(deserialization_error(
                "TX decode failed: missing unsigned transaction",
            ));
        };

        let mut inputs = Vec::with_capacity(unsigned_tx.inputs().len());
        for txin in unsigned_tx.inputs() {
            let pairs = read_kv_map(&mut input)?;
            inputs.push(parse_psbt_input(pairs, txin.previous_output)?);
        }

        let mut outputs = Vec::with_capacity(unsigned_tx.outputs().len());
        for _ in unsigned_tx.outputs() {
            let pairs = read_kv_map(&mut input)?;
            outputs.push(parse_psbt_output(pairs)?);
        }

        if !input.is_empty() {
            return Err(deserialization_error(
                "TX decode failed: trailing bytes after PSBT",
            ));
        }

        assert_eq!(inputs.len(), unsigned_tx.inputs().len());
        assert_eq!(outputs.len(), unsigned_tx.outputs().len());
        assert!(!unsigned_tx.has_witness());

        Ok(Self {
            unsigned_tx,
            version,
            xpubs,
            proprietary,
            unknown,
            inputs,
            outputs,
        })
    }

    fn encode_bytes(&self) -> Vec<u8> {
        assert_eq!(self.inputs.len(), self.unsigned_tx.inputs().len());
        assert_eq!(self.outputs.len(), self.unsigned_tx.outputs().len());
        assert!(!self.unsigned_tx.has_witness());

        let mut out = Vec::new();
        out.extend_from_slice(&PSBT_MAGIC);

        let mut tx_bytes = Vec::new();
        self.unsigned_tx.encode_without_witness(&mut tx_bytes);
        write_kv_typed(&mut out, PSBT_GLOBAL_UNSIGNED_TX, &[], &tx_bytes);

        for (xpub, origin) in &self.xpubs {
            let mut val = Vec::new();
            origin.encode_to(&mut val);
            write_kv_typed(&mut out, PSBT_GLOBAL_XPUB, xpub, &val);
        }

        match self.version {
            PsbtVersion::Implicit => {}
            PsbtVersion::ExplicitZero => {
                write_kv_typed(&mut out, PSBT_GLOBAL_VERSION, &[], &0_u32.to_le_bytes());
            }
        }

        for (prop, val) in &self.proprietary {
            let key = prop.encode_key(PSBT_GLOBAL_PROPRIETARY);
            write_kv_raw(&mut out, &key, val);
        }

        for (key, val) in &self.unknown {
            write_kv_raw(&mut out, key, val);
        }
        out.push(0x00);

        for input in &self.inputs {
            encode_psbt_input(&mut out, input);
        }

        for output in &self.outputs {
            encode_psbt_output(&mut out, output);
        }

        assert!(out.starts_with(&PSBT_MAGIC));
        out
    }

    fn encode_processed(&self) -> Result<String, super::RpcError> {
        let mut lengths = self
            .inputs
            .iter()
            .map(PsbtInput::map_len)
            .chain(self.outputs.iter().map(PsbtOutput::map_len));
        if lengths.any(|len| len > PSBT_MAP_ENTRIES_MAX) {
            return Err(deserialization_error(
                "Processed PSBT map exceeds maximum entries",
            ));
        }
        let encoded = self.encode_base64();
        if encoded.len() > super::BODY_LENGTH_MAX {
            return Err(deserialization_error("Processed PSBT too large"));
        }
        Ok(encoded)
    }

    fn encode_base64(&self) -> String {
        super::encode_base64(&self.encode_bytes())
    }
}

fn deserialization_error(message: impl Into<String>) -> super::RpcError {
    super::RpcError::new(super::RPC_DESERIALIZATION_ERROR, message)
}

type KvPair = (Vec<u8>, Vec<u8>);

fn read_kv_map(input: &mut &[u8]) -> Result<Vec<KvPair>, super::RpcError> {
    let mut pairs = Vec::new();
    let mut seen_keys = BTreeSet::new();
    loop {
        let key_len = crate::serialize::read_compact_size(input)
            .map_err(|_| deserialization_error("TX decode failed: unexpected EOF in PSBT map"))?;
        if key_len == 0 {
            return Ok(pairs);
        }
        if pairs.len() >= PSBT_MAP_ENTRIES_MAX {
            return Err(deserialization_error(
                "TX decode failed: PSBT map exceeds maximum entries",
            ));
        }
        if key_len > input.len() {
            return Err(deserialization_error(
                "TX decode failed: truncated PSBT key",
            ));
        }
        let (key_bytes, rest) = input.split_at(key_len);
        *input = rest;
        let val_len = crate::serialize::read_compact_size(input)
            .map_err(|_| deserialization_error("TX decode failed: truncated PSBT value length"))?;
        if val_len > input.len() {
            return Err(deserialization_error(
                "TX decode failed: truncated PSBT value",
            ));
        }
        let (val_bytes, rest) = input.split_at(val_len);
        *input = rest;
        let key_vec = key_bytes.to_vec();
        if !seen_keys.insert(key_vec.clone()) {
            return Err(deserialization_error(
                "TX decode failed: duplicate key in PSBT map",
            ));
        }
        pairs.push((key_vec, val_bytes.to_vec()));
    }
}

fn write_kv_raw(out: &mut Vec<u8>, key: &[u8], val: &[u8]) {
    crate::serialize::write_string(out, key);
    crate::serialize::write_string(out, val);
}

fn write_kv_typed(out: &mut Vec<u8>, key_type: u64, key_data: &[u8], val: &[u8]) {
    let mut key =
        Vec::with_capacity(crate::serialize::compact_u64_length(key_type) + key_data.len());
    crate::serialize::write_compact_u64(&mut key, key_type);
    key.extend_from_slice(key_data);
    write_kv_raw(out, &key, val);
}

fn decode_exact_tx(bytes: &[u8]) -> Option<crate::transaction::Transaction> {
    let mut cursor = bytes;
    let tx = crate::transaction::Transaction::decode(&mut cursor).ok()?;
    cursor.is_empty().then_some(tx)
}

fn decode_exact_unsigned_tx(
    bytes: &[u8],
) -> Result<crate::transaction::Transaction, super::RpcError> {
    let mut cursor = bytes;
    let hashed = crate::transaction::HashedTransaction::decode_without_witness(&mut cursor)
        .map_err(|_| deserialization_error("TX decode failed: invalid unsigned transaction"))?;
    if !cursor.is_empty() {
        return Err(deserialization_error(
            "TX decode failed: trailing bytes in unsigned transaction",
        ));
    }
    Ok(hashed.transaction().clone())
}

fn parse_psbt_input(
    pairs: Vec<KvPair>,
    outpoint: crate::transaction::OutPoint,
) -> Result<PsbtInput, super::RpcError> {
    let mut input = PsbtInput::default();
    for (full_key, value) in pairs {
        let mut key_cursor = full_key.as_slice();
        let key_type = crate::serialize::read_compact_u64(&mut key_cursor)
            .map_err(|_| deserialization_error("TX decode failed: malformed PSBT input key"))?;
        match key_type {
            PSBT_IN_NON_WITNESS_UTXO => {
                if !key_cursor.is_empty() {
                    return Err(deserialization_error(
                        "TX decode failed: non-empty key data for non_witness_utxo",
                    ));
                }
                let prev_tx = decode_exact_tx(&value).ok_or_else(|| {
                    deserialization_error("TX decode failed: invalid non_witness_utxo transaction")
                })?;
                if prev_tx.inputs().len() > crate::transaction::TX_INPUTS_COUNT_MAX
                    || prev_tx.outputs().len() > crate::transaction::TX_OUTPUTS_COUNT_MAX
                {
                    return Err(deserialization_error(
                        "TX decode failed: non_witness_utxo exceeds transaction limits",
                    ));
                }
                if prev_tx.txid() != outpoint.txid {
                    return Err(deserialization_error(
                        "TX decode failed: non_witness_utxo txid does not match input prevout",
                    ));
                }
                let vout = usize::try_from(outpoint.vout).unwrap_or(usize::MAX);
                let Some(prev_out) = prev_tx.outputs().get(vout) else {
                    return Err(deserialization_error(
                        "TX decode failed: non_witness_utxo vout out of range",
                    ));
                };
                if UtxoOutput::from_txout(prev_out).is_none() {
                    return Err(deserialization_error(
                        "TX decode failed: non_witness_utxo value out of range",
                    ));
                }
                input.non_witness_utxo = Some(prev_tx);
            }
            PSBT_IN_WITNESS_UTXO => {
                if !key_cursor.is_empty() {
                    return Err(deserialization_error(
                        "TX decode failed: non-empty key data for witness_utxo",
                    ));
                }
                let mut cursor = value.as_slice();
                let txout = crate::transaction::TxOut::decode(&mut cursor)
                    .map_err(|_| deserialization_error("TX decode failed: invalid witness_utxo"))?;
                if !cursor.is_empty() {
                    return Err(deserialization_error(
                        "TX decode failed: trailing bytes in witness_utxo",
                    ));
                }
                let utxo = UtxoOutput::from_txout(&txout).ok_or_else(|| {
                    deserialization_error("TX decode failed: witness_utxo value out of range")
                })?;
                input.witness_utxo = Some(utxo);
            }
            PSBT_IN_PARTIAL_SIG => {
                let Some(pubkey) = PubKeyBytes::from_slice(key_cursor) else {
                    return Err(deserialization_error(
                        "TX decode failed: invalid partial signature entry",
                    ));
                };
                if value.is_empty() {
                    return Err(deserialization_error(
                        "TX decode failed: invalid partial signature entry",
                    ));
                }
                input.partial_sigs.insert(pubkey, value);
            }
            PSBT_IN_SIGHASH_TYPE => {
                if !key_cursor.is_empty() || value.len() != 4 {
                    return Err(deserialization_error(
                        "TX decode failed: invalid sighash type",
                    ));
                }
                let sighash = u32::from_le_bytes(value.as_slice().try_into().expect("4 bytes"));
                input.sighash_type = Some(sighash);
            }
            PSBT_IN_REDEEM_SCRIPT => {
                if !key_cursor.is_empty() {
                    return Err(deserialization_error(
                        "TX decode failed: non-empty key data for redeem_script",
                    ));
                }
                input.redeem_script = Some(value);
            }
            PSBT_IN_WITNESS_SCRIPT => {
                if !key_cursor.is_empty() {
                    return Err(deserialization_error(
                        "TX decode failed: non-empty key data for witness_script",
                    ));
                }
                input.witness_script = Some(value);
            }
            PSBT_IN_BIP32_DERIVATION => {
                let Some(pubkey) = PubKeyBytes::from_slice(key_cursor) else {
                    return Err(deserialization_error(
                        "TX decode failed: invalid pubkey in bip32_derivation",
                    ));
                };
                let origin = KeyOrigin::decode_slice(&value).ok_or_else(|| {
                    deserialization_error("TX decode failed: invalid bip32_derivation value")
                })?;
                input.bip32_derivs.insert(pubkey, origin);
            }
            PSBT_IN_FINAL_SCRIPTSIG => {
                if !key_cursor.is_empty() {
                    return Err(deserialization_error(
                        "TX decode failed: non-empty key data for final_scriptsig",
                    ));
                }
                input.final_script_sig = Some(value);
            }
            PSBT_IN_FINAL_SCRIPTWITNESS => {
                if !key_cursor.is_empty() {
                    return Err(deserialization_error(
                        "TX decode failed: non-empty key data for final_scriptwitness",
                    ));
                }
                let mut cursor = value.as_slice();
                let witness = crate::transaction::Witness::decode(&mut cursor).map_err(|_| {
                    deserialization_error("TX decode failed: invalid final_scriptwitness")
                })?;
                if !cursor.is_empty() {
                    return Err(deserialization_error(
                        "TX decode failed: trailing bytes in final_scriptwitness",
                    ));
                }
                input.final_script_witness = Some(witness);
            }
            PSBT_IN_TAP_KEY_SIG => {
                if !key_cursor.is_empty() || !is_valid_schnorr_sig(&value) {
                    return Err(deserialization_error(
                        "TX decode failed: invalid taproot key signature",
                    ));
                }
                input.tap_key_sig = Some(value);
            }
            PSBT_IN_TAP_SCRIPT_SIG => {
                if key_cursor.len() != 64 || !is_valid_schnorr_sig(&value) {
                    return Err(deserialization_error(
                        "TX decode failed: invalid taproot script signature",
                    ));
                }
                let xonly: [u8; 32] = key_cursor[..32].try_into().expect("32 bytes");
                let leaf: [u8; 32] = key_cursor[32..].try_into().expect("32 bytes");
                input.tap_script_sigs.insert((xonly, leaf), value);
            }
            PSBT_IN_TAP_LEAF_SCRIPT => {
                if !is_valid_taproot_control_block(key_cursor) || value.is_empty() {
                    return Err(deserialization_error(
                        "TX decode failed: invalid taproot leaf script",
                    ));
                }
                let (&leaf_version, script) = value.split_last().expect("non-empty value");
                if leaf_version & 1 != 0
                    || (key_cursor[0] & crate::script::TAPROOT_LEAF_MASK) != leaf_version
                {
                    return Err(deserialization_error(
                        "TX decode failed: invalid taproot leaf version",
                    ));
                }
                input
                    .tap_leaf_scripts
                    .insert(key_cursor.to_vec(), (script.to_vec(), leaf_version));
            }
            PSBT_IN_TAP_BIP32_DERIVATION => {
                let xonly: [u8; 32] = key_cursor.try_into().map_err(|_| {
                    deserialization_error("TX decode failed: invalid taproot bip32 key")
                })?;
                let origin = TapKeyOrigin::decode_slice(&value).ok_or_else(|| {
                    deserialization_error("TX decode failed: invalid taproot bip32 value")
                })?;
                input.tap_bip32_derivs.insert(xonly, origin);
            }
            PSBT_IN_TAP_INTERNAL_KEY => {
                if !key_cursor.is_empty() || value.len() != 32 {
                    return Err(deserialization_error(
                        "TX decode failed: invalid taproot internal key",
                    ));
                }
                let key: [u8; 32] = value.as_slice().try_into().expect("32 bytes");
                input.tap_internal_key = Some(key);
            }
            PSBT_IN_TAP_MERKLE_ROOT => {
                if !key_cursor.is_empty() || value.len() != 32 {
                    return Err(deserialization_error(
                        "TX decode failed: invalid taproot merkle root",
                    ));
                }
                let root: [u8; 32] = value.as_slice().try_into().expect("32 bytes");
                input.tap_merkle_root = Some(root);
            }
            PSBT_IN_PROPRIETARY => {
                let prop = ProprietaryKey::decode_keydata(key_cursor).ok_or_else(|| {
                    deserialization_error("TX decode failed: invalid input proprietary key")
                })?;
                input.proprietary.insert(prop, value);
            }
            _ => {
                input.unknown.insert(full_key, value);
            }
        }
    }
    if let (Some(prev_tx), Some(witness_utxo)) = (&input.non_witness_utxo, &input.witness_utxo) {
        let vout = usize::try_from(outpoint.vout).expect("u32 fits in usize");
        let prev_out = prev_tx
            .outputs()
            .get(vout)
            .expect("validated non_witness_utxo contains vout");
        if !witness_utxo.matches_txout(prev_out) {
            return Err(deserialization_error(
                "TX decode failed: witness_utxo does not match non_witness_utxo",
            ));
        }
    }
    Ok(input)
}

fn parse_psbt_output(pairs: Vec<KvPair>) -> Result<PsbtOutput, super::RpcError> {
    let mut output = PsbtOutput::default();
    for (full_key, value) in pairs {
        let mut key_cursor = full_key.as_slice();
        let key_type = crate::serialize::read_compact_u64(&mut key_cursor)
            .map_err(|_| deserialization_error("TX decode failed: malformed PSBT output key"))?;
        match key_type {
            PSBT_OUT_REDEEM_SCRIPT => {
                if !key_cursor.is_empty() {
                    return Err(deserialization_error(
                        "TX decode failed: non-empty key data for output redeem_script",
                    ));
                }
                output.redeem_script = Some(value);
            }
            PSBT_OUT_WITNESS_SCRIPT => {
                if !key_cursor.is_empty() {
                    return Err(deserialization_error(
                        "TX decode failed: non-empty key data for output witness_script",
                    ));
                }
                output.witness_script = Some(value);
            }
            PSBT_OUT_BIP32_DERIVATION => {
                let Some(pubkey) = PubKeyBytes::from_slice(key_cursor) else {
                    return Err(deserialization_error(
                        "TX decode failed: invalid pubkey in output bip32_derivation",
                    ));
                };
                let origin = KeyOrigin::decode_slice(&value).ok_or_else(|| {
                    deserialization_error("TX decode failed: invalid output bip32_derivation value")
                })?;
                output.bip32_derivs.insert(pubkey, origin);
            }
            PSBT_OUT_TAP_INTERNAL_KEY => {
                if !key_cursor.is_empty() || value.len() != 32 {
                    return Err(deserialization_error(
                        "TX decode failed: invalid output taproot internal key",
                    ));
                }
                let key: [u8; 32] = value.as_slice().try_into().expect("32 bytes");
                output.tap_internal_key = Some(key);
            }
            PSBT_OUT_TAP_TREE => {
                if !key_cursor.is_empty() {
                    return Err(deserialization_error(
                        "TX decode failed: non-empty key data for output tap_tree",
                    ));
                }
                let tree = TapTreeLeaf::decode_list(&value).ok_or_else(|| {
                    deserialization_error("TX decode failed: invalid output tap_tree")
                })?;
                output.tap_tree = Some(tree);
            }
            PSBT_OUT_TAP_BIP32_DERIVATION => {
                let xonly: [u8; 32] = key_cursor.try_into().map_err(|_| {
                    deserialization_error("TX decode failed: invalid output taproot bip32 key")
                })?;
                let origin = TapKeyOrigin::decode_slice(&value).ok_or_else(|| {
                    deserialization_error("TX decode failed: invalid output taproot bip32 value")
                })?;
                output.tap_bip32_derivs.insert(xonly, origin);
            }
            PSBT_OUT_PROPRIETARY => {
                let prop = ProprietaryKey::decode_keydata(key_cursor).ok_or_else(|| {
                    deserialization_error("TX decode failed: invalid output proprietary key")
                })?;
                output.proprietary.insert(prop, value);
            }
            _ => {
                output.unknown.insert(full_key, value);
            }
        }
    }
    Ok(output)
}

fn encode_psbt_input(out: &mut Vec<u8>, input: &PsbtInput) {
    if let Some(prev_tx) = &input.non_witness_utxo {
        let mut raw_tx = Vec::new();
        prev_tx.encode(&mut raw_tx);
        write_kv_typed(out, PSBT_IN_NON_WITNESS_UTXO, &[], &raw_tx);
    }
    if let Some(utxo) = &input.witness_utxo {
        let mut val = Vec::new();
        utxo.to_txout().encode(&mut val);
        write_kv_typed(out, PSBT_IN_WITNESS_UTXO, &[], &val);
    }
    for (pubkey, sig) in &input.partial_sigs {
        write_kv_typed(out, PSBT_IN_PARTIAL_SIG, pubkey.as_slice(), sig);
    }
    if let Some(sighash) = input.sighash_type {
        write_kv_typed(out, PSBT_IN_SIGHASH_TYPE, &[], &sighash.to_le_bytes());
    }
    if let Some(script) = &input.redeem_script {
        write_kv_typed(out, PSBT_IN_REDEEM_SCRIPT, &[], script);
    }
    if let Some(script) = &input.witness_script {
        write_kv_typed(out, PSBT_IN_WITNESS_SCRIPT, &[], script);
    }
    for (pubkey, origin) in &input.bip32_derivs {
        let mut val = Vec::new();
        origin.encode_to(&mut val);
        write_kv_typed(out, PSBT_IN_BIP32_DERIVATION, pubkey.as_slice(), &val);
    }
    if let Some(script_sig) = &input.final_script_sig {
        write_kv_typed(out, PSBT_IN_FINAL_SCRIPTSIG, &[], script_sig);
    }
    if let Some(witness) = &input.final_script_witness {
        let mut val = Vec::new();
        witness.encode(&mut val);
        write_kv_typed(out, PSBT_IN_FINAL_SCRIPTWITNESS, &[], &val);
    }
    if let Some(sig) = &input.tap_key_sig {
        assert!(is_valid_schnorr_sig(sig));
        write_kv_typed(out, PSBT_IN_TAP_KEY_SIG, &[], sig);
    }
    for ((xonly, leaf), sig) in &input.tap_script_sigs {
        assert!(is_valid_schnorr_sig(sig));
        let mut keydata = [0_u8; 64];
        keydata[..32].copy_from_slice(xonly);
        keydata[32..].copy_from_slice(leaf);
        write_kv_typed(out, PSBT_IN_TAP_SCRIPT_SIG, &keydata, sig);
    }
    for (control_block, (script, leaf_version)) in &input.tap_leaf_scripts {
        assert!(is_valid_taproot_control_block(control_block));
        assert_eq!(leaf_version & 1, 0);
        let mut val = Vec::with_capacity(script.len() + 1);
        val.extend_from_slice(script);
        val.push(*leaf_version);
        write_kv_typed(out, PSBT_IN_TAP_LEAF_SCRIPT, control_block, &val);
    }
    for (xonly, origin) in &input.tap_bip32_derivs {
        let mut val = Vec::new();
        origin.encode_to(&mut val);
        write_kv_typed(out, PSBT_IN_TAP_BIP32_DERIVATION, xonly, &val);
    }
    if let Some(key) = &input.tap_internal_key {
        write_kv_typed(out, PSBT_IN_TAP_INTERNAL_KEY, &[], key);
    }
    if let Some(root) = &input.tap_merkle_root {
        write_kv_typed(out, PSBT_IN_TAP_MERKLE_ROOT, &[], root);
    }
    for (prop, val) in &input.proprietary {
        let key = prop.encode_key(PSBT_IN_PROPRIETARY);
        write_kv_raw(out, &key, val);
    }
    for (key, val) in &input.unknown {
        write_kv_raw(out, key, val);
    }
    out.push(0x00);
}

fn encode_psbt_output(out: &mut Vec<u8>, output: &PsbtOutput) {
    if let Some(script) = &output.redeem_script {
        write_kv_typed(out, PSBT_OUT_REDEEM_SCRIPT, &[], script);
    }
    if let Some(script) = &output.witness_script {
        write_kv_typed(out, PSBT_OUT_WITNESS_SCRIPT, &[], script);
    }
    for (pubkey, origin) in &output.bip32_derivs {
        let mut val = Vec::new();
        origin.encode_to(&mut val);
        write_kv_typed(out, PSBT_OUT_BIP32_DERIVATION, pubkey.as_slice(), &val);
    }
    if let Some(key) = &output.tap_internal_key {
        write_kv_typed(out, PSBT_OUT_TAP_INTERNAL_KEY, &[], key);
    }
    if let Some(tree) = &output.tap_tree {
        let mut raw = Vec::new();
        TapTreeLeaf::encode_list(tree, &mut raw);
        write_kv_typed(out, PSBT_OUT_TAP_TREE, &[], &raw);
    }
    for (xonly, origin) in &output.tap_bip32_derivs {
        let mut val = Vec::new();
        origin.encode_to(&mut val);
        write_kv_typed(out, PSBT_OUT_TAP_BIP32_DERIVATION, xonly, &val);
    }
    for (prop, val) in &output.proprietary {
        let key = prop.encode_key(PSBT_OUT_PROPRIETARY);
        write_kv_raw(out, &key, val);
    }
    for (key, val) in &output.unknown {
        write_kv_raw(out, key, val);
    }
    out.push(0x00);
}

fn is_valid_pubkey_bytes(key: &[u8]) -> bool {
    matches!(
        (key.first(), key.len()),
        (Some(2 | 3), 33) | (Some(4 | 6 | 7), 65)
    )
}

fn is_valid_taproot_control_block(bytes: &[u8]) -> bool {
    bytes.len() >= TAPROOT_CONTROL_BASE_SIZE
        && bytes.len() <= TAPROOT_CONTROL_SIZE_MAX
        && (bytes.len() - TAPROOT_CONTROL_BASE_SIZE).is_multiple_of(TAPROOT_CONTROL_NODE_SIZE)
}

fn is_valid_schnorr_sig(sig: &[u8]) -> bool {
    match sig.len() {
        64 => true,
        65 => matches!(sig[64], 0x01 | 0x02 | 0x03 | 0x81 | 0x82 | 0x83),
        _ => false,
    }
}

fn build_transaction(
    version: u32,
    inputs: Vec<crate::transaction::TxIn>,
    outputs: Vec<crate::transaction::TxOut>,
    lock_time: u32,
) -> Result<crate::transaction::Transaction, super::RpcError> {
    let inputs_count = inputs.len();
    let outputs_count = outputs.len();
    let has_witness = inputs.iter().any(|input| !input.witness.is_empty());
    let mut raw = Vec::new();
    version.encode(&mut raw);
    if has_witness {
        raw.push(0x00);
        raw.push(0x01);
    }
    crate::serialize::write_compact_size(&mut raw, inputs_count);
    for input in &inputs {
        input.encode(&mut raw);
    }
    crate::serialize::write_compact_size(&mut raw, outputs_count);
    for output in &outputs {
        output.encode(&mut raw);
    }
    if has_witness {
        for input in &inputs {
            input.witness.encode(&mut raw);
        }
    }
    lock_time.encode(&mut raw);

    let mut cursor = raw.as_slice();
    let tx = if has_witness {
        crate::transaction::Transaction::decode(&mut cursor)
            .map_err(|_| deserialization_error("Failed to build witness transaction"))?
    } else {
        crate::transaction::HashedTransaction::decode_without_witness(&mut cursor)
            .map_err(|_| deserialization_error("Failed to build transaction"))?
            .transaction()
            .clone()
    };
    assert!(cursor.is_empty());
    assert_eq!(tx.version(), version);
    assert_eq!(tx.inputs().len(), inputs_count);
    assert_eq!(tx.outputs().len(), outputs_count);
    assert_eq!(tx.has_witness(), has_witness);
    assert_eq!(tx.lock_time().to_u32(), lock_time);
    Ok(tx)
}

fn build_witness(items: &[impl AsRef<[u8]>]) -> crate::transaction::Witness {
    let mut raw = Vec::new();
    crate::serialize::write_compact_size(&mut raw, items.len());
    for item in items {
        crate::serialize::write_string(&mut raw, item.as_ref());
    }
    let mut cursor = raw.as_slice();
    let witness = crate::transaction::Witness::decode(&mut cursor)
        .expect("locally encoded witness stack is valid");
    assert!(cursor.is_empty());
    assert_eq!(witness.items().len(), items.len());
    witness
}

fn push_script_data(out: &mut Vec<u8>, data: &[u8]) {
    let start = out.len();
    let len = data.len();
    if len == 0 {
        out.push(crate::script::OP_0);
    } else if len <= 0x4b {
        out.push(u8::try_from(len).expect("len <= 0x4b"));
        out.extend_from_slice(data);
    } else if len <= usize::from(u8::MAX) {
        out.push(crate::script::OP_PUSHDATA1);
        out.push(u8::try_from(len).expect("len <= 255"));
        out.extend_from_slice(data);
    } else if len <= usize::from(u16::MAX) {
        out.push(crate::script::OP_PUSHDATA2);
        out.extend_from_slice(&u16::try_from(len).expect("len <= 65535").to_le_bytes());
        out.extend_from_slice(data);
    } else {
        out.push(crate::script::OP_PUSHDATA4);
        out.extend_from_slice(
            &u32::try_from(len)
                .expect("script push fits in u32")
                .to_le_bytes(),
        );
        out.extend_from_slice(data);
    }
    assert!(out.len() > start);
}

fn parse_btc_amount(
    value: &crate::json::Value,
) -> Result<crate::transaction::Amount, super::RpcError> {
    let error = |message| super::RpcError::new(super::RPC_TYPE_ERROR, message);
    let text = match value {
        crate::json::Value::Number(_) => value.to_json(),
        crate::json::Value::String(text) => text.clone(),
        _ => return Err(error("Amount is not a number or string")),
    };
    let satoshis = super::mempool::parse_amount(&text).ok_or_else(|| error("Invalid amount"))?;
    crate::transaction::Amount::from_satoshis(satoshis).map_err(|_| error("Amount out of range"))
}

fn parse_u32_param(
    value: Option<&crate::json::Value>,
    name: &str,
    default: u32,
) -> Result<u32, super::RpcError> {
    let Some(value) = value.filter(|value| !value.is_null()) else {
        return Ok(default);
    };
    let Some(raw) = value.as_i64() else {
        return Err(super::RpcError::new(
            super::RPC_TYPE_ERROR,
            format!("JSON value for {name} is not an integer"),
        ));
    };
    u32::try_from(raw).map_err(|_| {
        super::RpcError::new(
            super::RPC_INVALID_PARAMETER,
            format!("Invalid parameter, {name} out of range"),
        )
    })
}

fn parse_construct_transaction(
    inputs_value: Option<&crate::json::Value>,
    outputs_value: Option<&crate::json::Value>,
    locktime_value: Option<&crate::json::Value>,
    replaceable_value: Option<&crate::json::Value>,
    version_value: Option<&crate::json::Value>,
    network: crate::chainparams::Network,
) -> Result<crate::transaction::Transaction, super::RpcError> {
    let inputs_arr = match inputs_value {
        Some(crate::json::Value::Array(items)) => items,
        None | Some(crate::json::Value::Null) => {
            return Err(super::RpcError::new(
                super::RPC_INVALID_PARAMETER,
                "Missing inputs parameter",
            ));
        }
        Some(_) => {
            return Err(super::RpcError::new(
                super::RPC_TYPE_ERROR,
                "JSON value for inputs is not an array",
            ));
        }
    };
    if inputs_arr.len() > crate::transaction::TX_INPUTS_COUNT_MAX {
        return Err(super::RpcError::new(
            super::RPC_INVALID_PARAMETER,
            "Too many inputs",
        ));
    }

    let version = StandardTxVersion::parse(version_value)?;

    let lock_time = parse_u32_param(locktime_value, "locktime", 0)?;
    let replaceable = ReplaceableOption::parse(replaceable_value)?;
    let default_sequence = replaceable.default_sequence(lock_time);

    let mut tx_inputs = Vec::with_capacity(inputs_arr.len());
    for item in inputs_arr {
        let crate::json::Value::Object(entries) = item else {
            return Err(super::RpcError::new(
                super::RPC_TYPE_ERROR,
                "Expected JSON object in inputs array",
            ));
        };
        let mut txid_val = None;
        let mut vout_val = None;
        let mut seq_val = None;
        for (key, value) in entries {
            match key.as_str() {
                "txid" => {
                    if txid_val.replace(value).is_some() {
                        return Err(super::RpcError::new(
                            super::RPC_INVALID_PARAMETER,
                            "Invalid parameter, duplicate key: txid",
                        ));
                    }
                }
                "vout" => {
                    if vout_val.replace(value).is_some() {
                        return Err(super::RpcError::new(
                            super::RPC_INVALID_PARAMETER,
                            "Invalid parameter, duplicate key: vout",
                        ));
                    }
                }
                "sequence" => {
                    if seq_val.replace(value).is_some() {
                        return Err(super::RpcError::new(
                            super::RPC_INVALID_PARAMETER,
                            "Invalid parameter, duplicate key: sequence",
                        ));
                    }
                }
                _ => {
                    return Err(super::RpcError::new(
                        super::RPC_INVALID_PARAMETER,
                        format!("Unexpected key {key}"),
                    ));
                }
            }
        }
        let txid = super::require_hash_param(txid_val, "txid")?;
        let Some(vout_json) = vout_val else {
            return Err(super::RpcError::new(
                super::RPC_INVALID_PARAMETER,
                "Invalid parameter, missing vout key",
            ));
        };
        let Some(vout_i64) = vout_json.as_i64() else {
            return Err(super::RpcError::new(
                super::RPC_TYPE_ERROR,
                "Invalid parameter, vout must be an integer",
            ));
        };
        let vout = u32::try_from(vout_i64).map_err(|_| {
            let message = if vout_i64 < 0 {
                "Invalid parameter, vout cannot be negative"
            } else {
                "Invalid parameter, vout out of range"
            };
            super::RpcError::new(super::RPC_INVALID_PARAMETER, message)
        })?;
        let sequence = parse_u32_param(seq_val, "sequence", default_sequence)?;
        tx_inputs.push(crate::transaction::TxIn {
            previous_output: crate::transaction::OutPoint { txid, vout },
            script_sig: Vec::new(),
            sequence,
            witness: crate::transaction::Witness::default(),
        });
    }

    assert_eq!(tx_inputs.len(), inputs_arr.len());
    replaceable.check_inputs(&tx_inputs)?;

    let mut tx_outputs = Vec::new();
    match outputs_value {
        Some(crate::json::Value::Array(items)) => {
            if items.len() > crate::transaction::TX_OUTPUTS_COUNT_MAX {
                return Err(super::RpcError::new(
                    super::RPC_INVALID_PARAMETER,
                    "Too many outputs",
                ));
            }
            for item in items {
                let crate::json::Value::Object(entries) = item else {
                    return Err(super::RpcError::new(
                        super::RPC_TYPE_ERROR,
                        "Expected JSON object in outputs array",
                    ));
                };
                if entries.len() != 1 {
                    return Err(super::RpcError::new(
                        super::RPC_INVALID_PARAMETER,
                        "Invalid parameter, output object must have exactly one key-value pair",
                    ));
                }
                let (key, value) = &entries[0];
                tx_outputs.push(parse_tx_output_entry(key, value, network)?);
            }
        }
        Some(crate::json::Value::Object(entries)) => {
            if entries.len() > crate::transaction::TX_OUTPUTS_COUNT_MAX {
                return Err(super::RpcError::new(
                    super::RPC_INVALID_PARAMETER,
                    "Too many outputs",
                ));
            }
            let mut seen_keys = BTreeSet::new();
            for (key, value) in entries {
                if !seen_keys.insert(key.as_str()) {
                    return Err(super::RpcError::new(
                        super::RPC_INVALID_PARAMETER,
                        format!("Invalid parameter, duplicate key: {key}"),
                    ));
                }
                tx_outputs.push(parse_tx_output_entry(key, value, network)?);
            }
        }
        None | Some(crate::json::Value::Null) => {
            return Err(super::RpcError::new(
                super::RPC_INVALID_PARAMETER,
                "Missing outputs parameter",
            ));
        }
        Some(_) => {
            return Err(super::RpcError::new(
                super::RPC_TYPE_ERROR,
                "JSON value for outputs is not an array or object",
            ));
        }
    }

    let tx = build_transaction(version.to_u32(), tx_inputs, tx_outputs, lock_time)?;
    assert_eq!(tx.version(), version.to_u32());
    assert!(!tx.has_witness());
    if replaceable == ReplaceableOption::ExplicitTrue && !tx.inputs().is_empty() {
        assert!(signals_opt_in_rbf(tx.inputs()));
    }
    Ok(tx)
}

fn parse_tx_output_entry(
    key: &str,
    value: &crate::json::Value,
    network: crate::chainparams::Network,
) -> Result<crate::transaction::TxOut, super::RpcError> {
    if key == "data" {
        let Some(hex) = value.as_str() else {
            return Err(super::RpcError::new(
                super::RPC_TYPE_ERROR,
                "Data output value must be a hex string",
            ));
        };
        let data = super::hex_bytes(hex).ok_or_else(|| {
            super::RpcError::new(
                super::RPC_INVALID_PARAMETER,
                format!("Invalid hex string for data output: {hex}"),
            )
        })?;
        let mut script_pubkey = Vec::with_capacity(data.len() + 6);
        script_pubkey.push(crate::script::OP_RETURN);
        push_script_data(&mut script_pubkey, &data);
        return Ok(crate::transaction::TxOut {
            value: 0,
            script_pubkey,
        });
    }
    let decoded = crate::address::decode(key, network).map_err(|_| {
        super::RpcError::new(
            super::RPC_INVALID_ADDRESS_OR_KEY,
            format!("Invalid Bitcoin address: {key}"),
        )
    })?;
    let amount = parse_btc_amount(value)?;
    Ok(crate::transaction::TxOut {
        value: amount.satoshis(),
        script_pubkey: decoded.script_pubkey(),
    })
}

fn require_string_array_param(
    value: Option<&crate::json::Value>,
    name: &str,
) -> Result<Vec<String>, super::RpcError> {
    let Some(crate::json::Value::Array(items)) = value else {
        return Err(super::RpcError::new(
            super::RPC_TYPE_ERROR,
            format!("JSON value for {name} is not an array"),
        ));
    };
    if items.is_empty() {
        return Err(super::RpcError::new(
            super::RPC_INVALID_PARAMETER,
            format!("{name} array must not be empty"),
        ));
    }
    if items.len() > PSBT_ARRAY_ITEMS_MAX {
        return Err(super::RpcError::new(
            super::RPC_INVALID_PARAMETER,
            format!("{name} array exceeds maximum length"),
        ));
    }
    let mut out = Vec::with_capacity(items.len());
    for item in items {
        let Some(text) = item.as_str() else {
            return Err(super::RpcError::new(
                super::RPC_TYPE_ERROR,
                format!("JSON value in {name} is not a string"),
            ));
        };
        out.push(text.to_owned());
    }
    Ok(out)
}

fn base58check_encode(payload: &[u8; PSBT_XPUB_BYTES]) -> String {
    let checksum = bitcoin_hashes::sha256d::Hash::hash(payload).to_byte_array();
    let mut bytes = Vec::with_capacity(payload.len() + 4);
    bytes.extend_from_slice(payload);
    bytes.extend_from_slice(&checksum[..4]);

    let leading_zeros = bytes.iter().take_while(|&&b| b == 0).count();
    let mut digits = Vec::new();
    for &byte in &bytes[leading_zeros..] {
        let mut carry = u32::from(byte);
        for digit in &mut digits {
            carry += u32::from(*digit) * 256;
            *digit = u8::try_from(carry % 58).expect("rem < 58");
            carry /= 58;
        }
        while carry > 0 {
            digits.push(u8::try_from(carry % 58).expect("rem < 58"));
            carry /= 58;
        }
    }
    let mut out = String::with_capacity(leading_zeros + digits.len());
    for _ in 0..leading_zeros {
        out.push('1');
    }
    for &digit in digits.iter().rev() {
        out.push(char::from(BASE58_ALPHABET[usize::from(digit)]));
    }
    assert!(!out.is_empty());
    out
}

fn sighash_name(sighash: u32) -> String {
    match sighash {
        0x00 => String::from("DEFAULT"),
        0x01 => String::from("ALL"),
        0x02 => String::from("NONE"),
        0x03 => String::from("SINGLE"),
        0x81 => String::from("ALL|ANYONECANPAY"),
        0x82 => String::from("NONE|ANYONECANPAY"),
        0x83 => String::from("SINGLE|ANYONECANPAY"),
        other => format!("UNKNOWN({other:#x})"),
    }
}

fn psbt_script_json(script: &[u8], network: crate::chainparams::Network) -> crate::json::Value {
    let fields = crate::script_text::script_pubkey_fields(
        script,
        network,
        crate::script_text::ScriptHex::Include,
    );
    let mut out = Vec::with_capacity(3);
    for (k, v) in fields {
        if matches!(k.as_str(), "asm" | "hex" | "type") {
            out.push((k, v));
        }
    }
    crate::json::Value::Object(out)
}

fn proprietary_json(map: &BTreeMap<ProprietaryKey, Vec<u8>>) -> crate::json::Value {
    let items = map
        .iter()
        .map(|(prop, val)| {
            super::object([
                (
                    "identifier",
                    crate::json::Value::String(hex_lower(&prop.identifier)),
                ),
                ("subtype", crate::json::Value::unsigned(prop.subtype)),
                ("key", crate::json::Value::String(hex_lower(&prop.keydata))),
                ("value", crate::json::Value::String(hex_lower(val))),
            ])
        })
        .collect();
    crate::json::Value::Array(items)
}

fn unknown_json(map: &BTreeMap<Vec<u8>, Vec<u8>>) -> crate::json::Value {
    let fields = map
        .iter()
        .map(|(k, v)| (hex_lower(k), crate::json::Value::String(hex_lower(v))))
        .collect();
    crate::json::Value::Object(fields)
}

fn bip32_derivs_json(map: &BTreeMap<PubKeyBytes, KeyOrigin>) -> crate::json::Value {
    let items = map
        .iter()
        .map(|(pubkey, origin)| {
            super::object([
                (
                    "pubkey",
                    crate::json::Value::String(hex_lower(pubkey.as_slice())),
                ),
                (
                    "master_fingerprint",
                    crate::json::Value::String(hex_lower(&origin.fingerprint)),
                ),
                ("path", crate::json::Value::String(origin.format_path())),
            ])
        })
        .collect();
    crate::json::Value::Array(items)
}

fn tap_bip32_derivs_json(map: &BTreeMap<[u8; 32], TapKeyOrigin>) -> crate::json::Value {
    let items = map
        .iter()
        .map(|(xonly, info)| {
            let leaf_hashes = info
                .leaf_hashes
                .iter()
                .map(|h| crate::json::Value::String(hex_lower(h)))
                .collect();
            super::object([
                ("pubkey", crate::json::Value::String(hex_lower(xonly))),
                (
                    "master_fingerprint",
                    crate::json::Value::String(hex_lower(&info.origin.fingerprint)),
                ),
                (
                    "path",
                    crate::json::Value::String(info.origin.format_path()),
                ),
                ("leaf_hashes", crate::json::Value::Array(leaf_hashes)),
            ])
        })
        .collect();
    crate::json::Value::Array(items)
}

fn compute_psbt_fee(psbt: &Psbt) -> Option<crate::transaction::Amount> {
    assert_eq!(psbt.inputs.len(), psbt.unsigned_tx.inputs().len());
    let mut total_in = crate::transaction::Amount::ZERO;
    for (txin, psbt_in) in psbt.unsigned_tx.inputs().iter().zip(&psbt.inputs) {
        let prevout = psbt_in.prevout(txin.previous_output.vout)?;
        total_in = total_in.checked_add(prevout.value)?;
    }
    let mut total_out = crate::transaction::Amount::ZERO;
    for txout in psbt.unsigned_tx.outputs() {
        let amount = crate::transaction::Amount::from_satoshis(txout.value).ok()?;
        total_out = total_out.checked_add(amount)?;
    }
    total_in.checked_sub(total_out)
}

fn decode_psbt_json(psbt: &Psbt, network: crate::chainparams::Network) -> crate::json::Value {
    assert_eq!(psbt.inputs.len(), psbt.unsigned_tx.inputs().len());
    assert_eq!(psbt.outputs.len(), psbt.unsigned_tx.outputs().len());

    let mut raw_tx = Vec::new();
    psbt.unsigned_tx.encode_without_witness(&mut raw_tx);
    let hashed = crate::transaction::HashedTransaction::new(psbt.unsigned_tx.clone());
    let tx_json = super::decoded_transaction_json(&hashed, &raw_tx, network);

    let global_xpubs: Vec<crate::json::Value> = psbt
        .xpubs
        .iter()
        .map(|(xpub, origin)| {
            super::object([
                ("xpub", crate::json::Value::String(base58check_encode(xpub))),
                (
                    "master_fingerprint",
                    crate::json::Value::String(hex_lower(&origin.fingerprint)),
                ),
                ("path", crate::json::Value::String(origin.format_path())),
            ])
        })
        .collect();

    let mut inputs_json = Vec::with_capacity(psbt.inputs.len());
    for input in &psbt.inputs {
        let mut fields = Vec::new();
        if let Some(prev_tx) = &input.non_witness_utxo {
            let mut raw_prev = Vec::new();
            prev_tx.encode(&mut raw_prev);
            let prev_hashed = crate::transaction::HashedTransaction::new(prev_tx.clone());
            fields.push((
                String::from("non_witness_utxo"),
                super::decoded_transaction_json(&prev_hashed, &raw_prev, network),
            ));
        }
        if let Some(utxo) = &input.witness_utxo {
            fields.push((
                String::from("witness_utxo"),
                super::object([
                    (
                        "amount",
                        crate::json::Value::btc_amount(utxo.value.satoshis()),
                    ),
                    (
                        "scriptPubKey",
                        crate::script_text::script_pubkey_json(&utxo.script_pubkey, network),
                    ),
                ]),
            ));
        }
        if !input.partial_sigs.is_empty() {
            let sigs = input
                .partial_sigs
                .iter()
                .map(|(pk, sig)| {
                    (
                        hex_lower(pk.as_slice()),
                        crate::json::Value::String(hex_lower(sig)),
                    )
                })
                .collect();
            fields.push((
                String::from("partial_signatures"),
                crate::json::Value::Object(sigs),
            ));
        }
        if let Some(sighash) = input.sighash_type {
            fields.push((
                String::from("sighash"),
                crate::json::Value::String(sighash_name(sighash)),
            ));
        }
        if let Some(script) = &input.redeem_script {
            fields.push((
                String::from("redeem_script"),
                psbt_script_json(script, network),
            ));
        }
        if let Some(script) = &input.witness_script {
            fields.push((
                String::from("witness_script"),
                psbt_script_json(script, network),
            ));
        }
        if !input.bip32_derivs.is_empty() {
            fields.push((
                String::from("bip32_derivs"),
                bip32_derivs_json(&input.bip32_derivs),
            ));
        }
        if let Some(script_sig) = &input.final_script_sig {
            fields.push((
                String::from("final_scriptSig"),
                crate::script_text::script_sig_json(script_sig),
            ));
        }
        if let Some(witness) = &input.final_script_witness {
            fields.push((
                String::from("final_scriptwitness"),
                crate::json::Value::hex_array(witness.items()),
            ));
        }
        if let Some(sig) = &input.tap_key_sig {
            fields.push((
                String::from("taproot_key_path_sig"),
                crate::json::Value::String(hex_lower(sig)),
            ));
        }
        if !input.tap_script_sigs.is_empty() {
            let items = input
                .tap_script_sigs
                .iter()
                .map(|((xonly, leaf), sig)| {
                    super::object([
                        ("pubkey", crate::json::Value::String(hex_lower(xonly))),
                        ("leaf_hash", crate::json::Value::String(hex_lower(leaf))),
                        ("sig", crate::json::Value::String(hex_lower(sig))),
                    ])
                })
                .collect();
            fields.push((
                String::from("taproot_script_path_sigs"),
                crate::json::Value::Array(items),
            ));
        }
        if !input.tap_leaf_scripts.is_empty() {
            let mut grouped: BTreeMap<(&[u8], u8), Vec<&[u8]>> = BTreeMap::new();
            for (control, (script, ver)) in &input.tap_leaf_scripts {
                grouped
                    .entry((script.as_slice(), *ver))
                    .or_default()
                    .push(control.as_slice());
            }
            let items = grouped
                .into_iter()
                .map(|((script, ver), controls)| {
                    let control_blocks = controls
                        .into_iter()
                        .map(|control| crate::json::Value::String(hex_lower(control)))
                        .collect();
                    super::object([
                        ("script", crate::json::Value::String(hex_lower(script))),
                        ("leaf_ver", crate::json::Value::unsigned(u64::from(ver))),
                        ("control_blocks", crate::json::Value::Array(control_blocks)),
                    ])
                })
                .collect();
            fields.push((
                String::from("taproot_scripts"),
                crate::json::Value::Array(items),
            ));
        }
        if !input.tap_bip32_derivs.is_empty() {
            fields.push((
                String::from("taproot_bip32_derivs"),
                tap_bip32_derivs_json(&input.tap_bip32_derivs),
            ));
        }
        if let Some(key) = &input.tap_internal_key {
            fields.push((
                String::from("taproot_internal_key"),
                crate::json::Value::String(hex_lower(key)),
            ));
        }
        if let Some(root) = &input.tap_merkle_root {
            fields.push((
                String::from("taproot_merkle_root"),
                crate::json::Value::String(hex_lower(root)),
            ));
        }
        if !input.proprietary.is_empty() {
            fields.push((
                String::from("proprietary"),
                proprietary_json(&input.proprietary),
            ));
        }
        if !input.unknown.is_empty() {
            fields.push((String::from("unknown"), unknown_json(&input.unknown)));
        }
        inputs_json.push(crate::json::Value::Object(fields));
    }

    let mut outputs_json = Vec::with_capacity(psbt.outputs.len());
    for output in &psbt.outputs {
        let mut fields = Vec::new();
        if let Some(script) = &output.redeem_script {
            fields.push((
                String::from("redeem_script"),
                psbt_script_json(script, network),
            ));
        }
        if let Some(script) = &output.witness_script {
            fields.push((
                String::from("witness_script"),
                psbt_script_json(script, network),
            ));
        }
        if !output.bip32_derivs.is_empty() {
            fields.push((
                String::from("bip32_derivs"),
                bip32_derivs_json(&output.bip32_derivs),
            ));
        }
        if let Some(key) = &output.tap_internal_key {
            fields.push((
                String::from("taproot_internal_key"),
                crate::json::Value::String(hex_lower(key)),
            ));
        }
        if let Some(tree) = &output.tap_tree {
            let items = tree
                .iter()
                .map(|leaf| {
                    super::object([
                        ("depth", crate::json::Value::unsigned(u64::from(leaf.depth))),
                        (
                            "leaf_ver",
                            crate::json::Value::unsigned(u64::from(leaf.leaf_version)),
                        ),
                        (
                            "script",
                            crate::json::Value::String(hex_lower(&leaf.script)),
                        ),
                    ])
                })
                .collect();
            fields.push((
                String::from("taproot_tree"),
                crate::json::Value::Array(items),
            ));
        }
        if !output.tap_bip32_derivs.is_empty() {
            fields.push((
                String::from("taproot_bip32_derivs"),
                tap_bip32_derivs_json(&output.tap_bip32_derivs),
            ));
        }
        if !output.proprietary.is_empty() {
            fields.push((
                String::from("proprietary"),
                proprietary_json(&output.proprietary),
            ));
        }
        if !output.unknown.is_empty() {
            fields.push((String::from("unknown"), unknown_json(&output.unknown)));
        }
        outputs_json.push(crate::json::Value::Object(fields));
    }

    let version_number = match psbt.version {
        PsbtVersion::Implicit | PsbtVersion::ExplicitZero => 0_u64,
    };
    let mut top = vec![
        (String::from("tx"), tx_json),
        (
            String::from("global_xpubs"),
            crate::json::Value::Array(global_xpubs),
        ),
        (
            String::from("psbt_version"),
            crate::json::Value::unsigned(version_number),
        ),
        (
            String::from("proprietary"),
            proprietary_json(&psbt.proprietary),
        ),
        (String::from("unknown"), unknown_json(&psbt.unknown)),
        (
            String::from("inputs"),
            crate::json::Value::Array(inputs_json),
        ),
        (
            String::from("outputs"),
            crate::json::Value::Array(outputs_json),
        ),
    ];
    if let Some(fee) = compute_psbt_fee(psbt) {
        top.push((
            String::from("fee"),
            crate::json::Value::btc_amount(fee.satoshis()),
        ));
    }
    crate::json::Value::Object(top)
}

fn hash160(bytes: &[u8]) -> [u8; 20] {
    bitcoin_hashes::hash160::Hash::hash(bytes).to_byte_array()
}

fn sha256(bytes: &[u8]) -> [u8; 32] {
    bitcoin_hashes::sha256::Hash::hash(bytes).to_byte_array()
}

fn ecdsa_sig_matches_sighash(sig: &[u8], expected: Option<u32>) -> bool {
    let Some(expected) = expected else {
        return true;
    };
    sig.last().is_some_and(|&byte| u32::from(byte) == expected)
}

fn taproot_sig_matches_sighash(sig: &[u8], expected: Option<u32>) -> bool {
    assert!(is_valid_schnorr_sig(sig));
    let Some(expected) = expected else {
        return true;
    };
    let actual = if sig.len() == 64 {
        0x00_u32
    } else {
        u32::from(sig[64])
    };
    actual == expected
}

fn input_has_required_utxo(input: &PsbtInput, utxo: &UtxoOutput) -> bool {
    if input.non_witness_utxo.is_some() {
        return true;
    }
    let spk = utxo.script_pubkey.as_slice();
    if is_segwit_script(spk) {
        return true;
    }
    match spk {
        [0xa9, 20, hash @ .., 0x87] if hash.len() == 20 => {
            let expected: [u8; 20] = hash.try_into().expect("20 bytes");
            match input.redeem_script.as_deref() {
                Some(redeem) if hash160(redeem) == expected => is_segwit_script(redeem),
                _ => true,
            }
        }
        _ => false,
    }
}

fn find_sig_for_pubkey_hash<'a>(
    input: &'a PsbtInput,
    expected_hash: &[u8; 20],
    require_compressed: bool,
) -> Option<(&'a [u8], &'a [u8])> {
    input
        .partial_sigs
        .iter()
        .find(|(pk, sig)| {
            (!require_compressed || pk.is_compressed())
                && &hash160(pk.as_slice()) == expected_hash
                && ecdsa_sig_matches_sighash(sig, input.sighash_type)
        })
        .map(|(pk, sig)| (pk.as_slice(), sig.as_slice()))
}

#[derive(Debug, PartialEq, Eq)]
enum ScriptTemplate<'a> {
    P2pkh([u8; 20]),
    P2pk(&'a [u8]),
    Multisig {
        required: std::num::NonZeroUsize,
        keys: Vec<&'a [u8]>,
    },
}

impl<'a> ScriptTemplate<'a> {
    fn parse(script: &'a [u8]) -> Option<Self> {
        use crate::script::{OP_CHECKMULTISIG, OP_CHECKSIG, OP_DUP, OP_EQUALVERIFY, OP_HASH160};
        match script {
            [
                OP_DUP,
                OP_HASH160,
                20,
                hash @ ..,
                OP_EQUALVERIFY,
                OP_CHECKSIG,
            ] => Some(Self::P2pkh(hash.try_into().ok()?)),
            [size, key @ .., OP_CHECKSIG]
                if usize::from(*size) == key.len() && is_valid_pubkey_bytes(key) =>
            {
                Some(Self::P2pk(key))
            }
            [body @ .., OP_CHECKMULTISIG] => {
                let (required, keys) = super::multisig(body)?;
                let required = std::num::NonZeroUsize::new(required)
                    .expect("multisig requires at least one signature");
                assert!(required.get() <= keys.len());
                assert!(keys.len() <= crate::script::MULTISIG_PUBKEYS_COUNT_MAX);
                Some(Self::Multisig { required, keys })
            }
            _ => None,
        }
    }
}

fn try_satisfy_template<'a>(
    template: &ScriptTemplate<'_>,
    input: &'a PsbtInput,
    require_compressed: bool,
) -> Option<Vec<&'a [u8]>> {
    assert!(!input.is_final());
    match template {
        ScriptTemplate::P2pkh(expected) => {
            let (key, signature) = find_sig_for_pubkey_hash(input, expected, require_compressed)?;
            Some(vec![signature, key])
        }
        ScriptTemplate::P2pk(key) => Some(vec![input.matching_ecdsa_sig(key, require_compressed)?]),
        ScriptTemplate::Multisig { required, keys } => {
            let stack_size = required.get() + 1;
            let mut stack: Vec<&[u8]> = Vec::with_capacity(stack_size);
            stack.push(&[]);
            for key in keys {
                if let Some(signature) = input.matching_ecdsa_sig(key, require_compressed) {
                    stack.push(signature);
                    if stack.len() == stack_size {
                        return Some(stack);
                    }
                }
            }
            None
        }
    }
}

fn try_satisfy_script<'a>(
    script: &[u8],
    input: &'a PsbtInput,
    require_compressed: bool,
) -> Option<Vec<&'a [u8]>> {
    let template = ScriptTemplate::parse(script)?;
    try_satisfy_template(&template, input, require_compressed)
}

enum TapscriptTemplate {
    SingleKey([u8; TAPROOT_XONLY_PUBKEY_SIZE]),
    CheckSigVerifyChain(Vec<[u8; TAPROOT_XONLY_PUBKEY_SIZE]>),
    CheckSigAddThreshold {
        required: std::num::NonZeroUsize,
        keys: Vec<[u8; TAPROOT_XONLY_PUBKEY_SIZE]>,
    },
}

enum TaprootLeafKind {
    InvalidCommitment,
    UnsupportedVersion,
    UnsupportedTemplate,
    Standard {
        tapleaf_hash: [u8; 32],
        template: TapscriptTemplate,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum TaprootLeafDiagnostic {
    InvalidCommitment,
    UnsupportedVersion,
    UnsupportedTemplate,
    Standard,
}

fn expected_taproot_sig_len(sighash_type: Option<u32>) -> usize {
    let sig_len = if sighash_type.is_some_and(|sighash| sighash != 0) {
        TAPROOT_SCHNORR_SIG_EXPLICIT_SIZE
    } else {
        TAPROOT_SCHNORR_SIG_DEFAULT_SIZE
    };
    assert!(
        sig_len == TAPROOT_SCHNORR_SIG_DEFAULT_SIZE || sig_len == TAPROOT_SCHNORR_SIG_EXPLICIT_SIZE
    );
    sig_len
}

fn parse_xonly_push(opcode: u8, data: &[u8]) -> Option<[u8; TAPROOT_XONLY_PUBKEY_SIZE]> {
    if usize::from(opcode) == TAPROOT_XONLY_PUBKEY_SIZE {
        assert_eq!(data.len(), TAPROOT_XONLY_PUBKEY_SIZE);
        Some(data.try_into().expect("32-byte x-only public key"))
    } else {
        None
    }
}

fn decode_tapscript_positive_int(opcode: u8, data: &[u8]) -> Option<std::num::NonZeroUsize> {
    if (crate::script::OP_1..=crate::script::OP_16).contains(&opcode) {
        let value = usize::from(opcode - crate::script::OP_1_OFFSET);
        assert!((1..=16).contains(&value));
        return std::num::NonZeroUsize::new(value);
    }
    if (1..=4).contains(&opcode) {
        assert_eq!(usize::from(opcode), data.len());
        let last = *data.last().expect("1..=4 byte push is non-empty");
        if (last & 0x80) != 0 {
            return None;
        }
        if data.len() == 1 {
            if data[0] <= 16 {
                return None;
            }
        } else if last == 0 && (data[data.len() - 2] & 0x80) == 0 {
            return None;
        }
        let mut value = 0_u32;
        for (idx, &byte) in data.iter().enumerate() {
            value |= u32::from(byte) << (8 * idx);
        }
        assert!(value > 16);
        let value = usize::try_from(value).ok()?;
        let non_zero = std::num::NonZeroUsize::new(value).expect("value > 16 is non-zero");
        return Some(non_zero);
    }
    None
}

fn parse_checksigadd_tail(
    mut cursor: &[u8],
    mut keys: Vec<[u8; TAPROOT_XONLY_PUBKEY_SIZE]>,
    keys_min: usize,
    keys_max: usize,
) -> Option<TapscriptTemplate> {
    use crate::script::{OP_CHECKSIGADD, OP_EQUAL, OP_GREATERTHANOREQUAL, OP_NUMEQUAL, next_op};
    assert!(keys_min >= 1);
    assert!(keys_min <= keys_max);
    assert!(keys_max <= TAPSCRIPT_KEYS_MAX);
    loop {
        let length_before = cursor.len();
        let (op, data) = next_op(&mut cursor)?;
        assert!(cursor.len() < length_before);
        if let Some(pk) = parse_xonly_push(op, data) {
            let (sig_op, _) = next_op(&mut cursor)?;
            if sig_op != OP_CHECKSIGADD {
                return None;
            }
            if keys.len() >= keys_max {
                return None;
            }
            keys.push(pk);
        } else {
            if keys.len() < keys_min {
                return None;
            }
            let required = decode_tapscript_positive_int(op, data)?;
            if required.get() > keys.len() {
                return None;
            }
            let (cmp_op, _) = next_op(&mut cursor)?;
            if !matches!(cmp_op, OP_NUMEQUAL | OP_EQUAL | OP_GREATERTHANOREQUAL) {
                return None;
            }
            if !cursor.is_empty() {
                return None;
            }
            assert!(keys.len() >= keys_min);
            assert!(keys.len() <= keys_max);
            assert!(required.get() <= keys.len());
            return Some(TapscriptTemplate::CheckSigAddThreshold { required, keys });
        }
    }
}

fn parse_tapscript_template(script: &[u8]) -> Option<TapscriptTemplate> {
    use crate::script::{OP_0, OP_1, OP_CHECKSIG, OP_CHECKSIGVERIFY, next_op};
    let mut cursor = script;
    let (first_op, first_data) = next_op(&mut cursor)?;

    if first_op == OP_0 {
        return parse_checksigadd_tail(cursor, Vec::new(), 1, TAPSCRIPT_OP0_CHECKSIGADD_KEYS_MAX);
    }

    let first_pk = parse_xonly_push(first_op, first_data)?;
    let (second_op, _) = next_op(&mut cursor)?;
    match second_op {
        OP_CHECKSIG => {
            if cursor.is_empty() {
                return Some(TapscriptTemplate::SingleKey(first_pk));
            }
            parse_checksigadd_tail(cursor, vec![first_pk], 2, TAPSCRIPT_KEYS_MAX)
        }
        OP_CHECKSIGVERIFY => {
            let mut keys = vec![first_pk];
            loop {
                let length_before = cursor.len();
                let (op, data) = next_op(&mut cursor)?;
                assert!(cursor.len() < length_before);
                if op == OP_1 && cursor.is_empty() {
                    assert!(!keys.is_empty());
                    assert!(keys.len() <= TAPSCRIPT_KEYS_MAX);
                    return Some(TapscriptTemplate::CheckSigVerifyChain(keys));
                }
                let pk = parse_xonly_push(op, data)?;
                if keys.len() >= TAPSCRIPT_KEYS_MAX {
                    return None;
                }
                keys.push(pk);
                let (sig_op, _) = next_op(&mut cursor)?;
                match sig_op {
                    OP_CHECKSIGVERIFY => {}
                    OP_CHECKSIG if cursor.is_empty() => {
                        assert!(keys.len() >= 2);
                        assert!(keys.len() <= TAPSCRIPT_KEYS_MAX);
                        return Some(TapscriptTemplate::CheckSigVerifyChain(keys));
                    }
                    _ => return None,
                }
            }
        }
        _ => None,
    }
}

fn classify_taproot_leaf(
    control_block: &[u8],
    script: &[u8],
    leaf_version: u8,
    output_key: [u8; TAPROOT_XONLY_PUBKEY_SIZE],
) -> TaprootLeafKind {
    if script.len() > crate::transaction::BLOCK_WEIGHT_MAX {
        return TaprootLeafKind::InvalidCommitment;
    }
    let Ok(control) = crate::script::ControlBlock::parse(control_block) else {
        return TaprootLeafKind::InvalidCommitment;
    };
    let version = control.leaf_version();
    assert_eq!(version.raw() & 1, 0);
    if version.raw() != leaf_version {
        return TaprootLeafKind::InvalidCommitment;
    }
    let tapleaf_hash = crate::script::compute_tapleaf_hash(version, script);
    if !crate::script::verify_taproot_commitment(&control, output_key, tapleaf_hash) {
        return TaprootLeafKind::InvalidCommitment;
    }
    if !version.is_tapscript() {
        return TaprootLeafKind::UnsupportedVersion;
    }
    let Some(template) = parse_tapscript_template(script) else {
        return TaprootLeafKind::UnsupportedTemplate;
    };
    assert_eq!(version.raw(), crate::script::TAPROOT_LEAF_TAPSCRIPT);
    TaprootLeafKind::Standard {
        tapleaf_hash,
        template,
    }
}

fn tap_script_sig_for<'a>(
    input: &'a PsbtInput,
    xonly: &[u8; TAPROOT_XONLY_PUBKEY_SIZE],
    tapleaf_hash: [u8; 32],
) -> Option<&'a [u8]> {
    let sig = input.tap_script_sigs.get(&(*xonly, tapleaf_hash))?;
    if taproot_sig_matches_sighash(sig, input.sighash_type) {
        assert!(
            sig.len() == TAPROOT_SCHNORR_SIG_DEFAULT_SIZE
                || sig.len() == TAPROOT_SCHNORR_SIG_EXPLICIT_SIZE
        );
        Some(sig.as_slice())
    } else {
        None
    }
}

fn satisfy_tapscript_template(
    template: &TapscriptTemplate,
    tapleaf_hash: [u8; 32],
    input: &PsbtInput,
) -> Option<Vec<Vec<u8>>> {
    match template {
        TapscriptTemplate::SingleKey(pk) => {
            let sig = tap_script_sig_for(input, pk, tapleaf_hash)?;
            assert!(!sig.is_empty());
            Some(vec![sig.to_vec()])
        }
        TapscriptTemplate::CheckSigVerifyChain(keys) => {
            assert!(!keys.is_empty());
            assert!(keys.len() <= TAPSCRIPT_KEYS_MAX);
            let mut stack = Vec::with_capacity(keys.len());
            for pk in keys.iter().rev() {
                let sig = tap_script_sig_for(input, pk, tapleaf_hash)?;
                stack.push(sig.to_vec());
            }
            assert_eq!(stack.len(), keys.len());
            Some(stack)
        }
        TapscriptTemplate::CheckSigAddThreshold { required, keys } => {
            let required_count = required.get();
            assert!(!keys.is_empty());
            assert!(required_count <= keys.len());
            assert!(keys.len() <= TAPSCRIPT_KEYS_MAX);
            let mut available: Vec<(usize, &[u8])> = keys
                .iter()
                .enumerate()
                .filter_map(|(idx, pk)| {
                    tap_script_sig_for(input, pk, tapleaf_hash).map(|sig| (idx, sig))
                })
                .collect();
            if available.len() < required_count {
                return None;
            }
            available.sort_by_key(|&(idx, sig)| (sig.len(), idx));
            let mut chosen = vec![None; keys.len()];
            for &(idx, sig) in available.iter().take(required_count) {
                chosen[idx] = Some(sig);
            }
            let mut stack = Vec::with_capacity(keys.len());
            let mut non_empty_count: usize = 0;
            for slot in chosen.into_iter().rev() {
                if let Some(sig) = slot {
                    non_empty_count += 1;
                    stack.push(sig.to_vec());
                } else {
                    stack.push(Vec::new());
                }
            }
            assert_eq!(stack.len(), keys.len());
            assert_eq!(non_empty_count, required_count);
            Some(stack)
        }
    }
}

fn try_finalize_taproot_script_path(
    input: &PsbtInput,
    output_key: [u8; TAPROOT_XONLY_PUBKEY_SIZE],
) -> Option<crate::transaction::Witness> {
    assert!(!input.is_final());
    let mut best: Option<crate::transaction::Witness> = None;
    for (control_block, (script, leaf_version)) in &input.tap_leaf_scripts {
        let TaprootLeafKind::Standard {
            tapleaf_hash,
            template,
        } = classify_taproot_leaf(control_block, script, *leaf_version, output_key)
        else {
            continue;
        };
        let Some(mut items) = satisfy_tapscript_template(&template, tapleaf_hash, input) else {
            continue;
        };
        items.push(script.clone());
        items.push(control_block.clone());
        let witness = build_witness(&items);
        assert!(witness.items().len() >= 3);
        assert!(witness.items().len() <= TAPSCRIPT_KEYS_MAX + 2);
        if best
            .as_ref()
            .is_none_or(|current| witness.encoded_size() < current.encoded_size())
        {
            best = Some(witness);
        }
    }
    best
}

fn encode_script_sig_from_pushes(pushes: &[impl AsRef<[u8]>]) -> Vec<u8> {
    let mut script_sig = Vec::new();
    for item in pushes {
        push_script_data(&mut script_sig, item.as_ref());
    }
    script_sig
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SegwitV0Program {
    KeyHash([u8; SEGWIT_V0_KEYHASH_SIZE]),
    ScriptHash([u8; SEGWIT_V0_SCRIPTHASH_SIZE]),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SegwitV0Wrapping {
    Native,
    P2sh,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum WitnessProgramKind {
    V0(SegwitV0Program),
    Taproot([u8; 32]),
    Unsupported,
}

impl WitnessProgramKind {
    fn from_script(script: &[u8]) -> Option<Self> {
        let program = crate::script::witness_program(script)?;
        let kind = match program {
            crate::script::WitnessProgram::KeyHash(key_hash) => {
                Self::V0(SegwitV0Program::KeyHash(key_hash))
            }
            crate::script::WitnessProgram::ScriptHash(script_hash) => {
                Self::V0(SegwitV0Program::ScriptHash(script_hash))
            }
            crate::script::WitnessProgram::Taproot(output_key) => Self::Taproot(output_key),
            crate::script::WitnessProgram::WrongLength
            | crate::script::WitnessProgram::Upgradable => Self::Unsupported,
        };
        assert!(script.len() >= 4);
        assert!(script.len() <= 42);
        Some(kind)
    }
}

impl SegwitV0Program {
    fn from_script(script: &[u8]) -> Option<Self> {
        let program = match WitnessProgramKind::from_script(script) {
            Some(WitnessProgramKind::V0(program)) => program,
            Some(WitnessProgramKind::Taproot(_) | WitnessProgramKind::Unsupported) | None => {
                return None;
            }
        };
        assert_eq!(script[0], crate::script::OP_0);
        assert_eq!(script.len(), program.script_size());
        Some(program)
    }

    fn script_size(self) -> usize {
        match self {
            Self::KeyHash(_) => P2WPKH_SCRIPT_SIZE,
            Self::ScriptHash(_) => P2WSH_SCRIPT_SIZE,
        }
    }

    fn script_sig_len(self, wrapping: SegwitV0Wrapping) -> usize {
        match wrapping {
            SegwitV0Wrapping::Native => 0,
            SegwitV0Wrapping::P2sh => match self {
                Self::KeyHash(_) => P2SH_P2WPKH_SCRIPT_SIG_SIZE,
                Self::ScriptHash(_) => P2SH_P2WSH_SCRIPT_SIG_SIZE,
            },
        }
    }

    fn p2sh_script_sig(self) -> Vec<u8> {
        let mut redeem_script = Vec::with_capacity(self.script_size());
        redeem_script.push(crate::script::OP_0);
        match self {
            Self::KeyHash(key_hash) => {
                redeem_script.push(u8::try_from(key_hash.len()).expect("20 fits in u8"));
                redeem_script.extend_from_slice(&key_hash);
            }
            Self::ScriptHash(script_hash) => {
                redeem_script.push(u8::try_from(script_hash.len()).expect("32 fits in u8"));
                redeem_script.extend_from_slice(&script_hash);
            }
        }
        assert_eq!(redeem_script.len(), self.script_size());
        assert_eq!(Self::from_script(&redeem_script), Some(self));
        let mut script_sig = Vec::with_capacity(self.script_sig_len(SegwitV0Wrapping::P2sh));
        push_script_data(&mut script_sig, &redeem_script);
        assert_eq!(
            script_sig.len(),
            self.script_sig_len(SegwitV0Wrapping::P2sh)
        );
        script_sig
    }
}

fn try_finalize_segwit_v0(
    program: SegwitV0Program,
    wrapping: SegwitV0Wrapping,
    input: &mut PsbtInput,
) -> bool {
    assert!(!input.is_final());
    let witness = match program {
        SegwitV0Program::KeyHash(key_hash) => {
            let Some((pubkey, signature)) = find_sig_for_pubkey_hash(input, &key_hash, true) else {
                return false;
            };
            build_witness(&[signature, pubkey])
        }
        SegwitV0Program::ScriptHash(script_hash) => {
            let Some(witness_script) = input.witness_script.as_deref() else {
                return false;
            };
            if sha256(witness_script) != script_hash {
                return false;
            }
            let Some(mut items) = try_satisfy_script(witness_script, input, true) else {
                return false;
            };
            items.push(witness_script);
            build_witness(&items)
        }
    };
    assert!(witness.items().len() >= 2);
    match wrapping {
        SegwitV0Wrapping::Native => {}
        SegwitV0Wrapping::P2sh => {
            input.final_script_sig = Some(program.p2sh_script_sig());
        }
    }
    input.final_script_witness = Some(witness);
    assert_eq!(
        input.final_script_sig.is_some(),
        wrapping == SegwitV0Wrapping::P2sh
    );
    assert!(input.final_script_witness.is_some());
    true
}

fn try_finalize_input(input: &mut PsbtInput, vout: u32) -> bool {
    if input.is_final() {
        return true;
    }
    let Some(prevout) = input.prevout(vout) else {
        return false;
    };
    let spk = prevout.script_pubkey.as_slice();
    let finalized = if let Some(template) = ScriptTemplate::parse(spk) {
        if input.non_witness_utxo.is_none() {
            return false;
        }
        let Some(pushes) = try_satisfy_template(&template, input, false) else {
            return false;
        };
        input.final_script_sig = Some(encode_script_sig_from_pushes(&pushes));
        true
    } else if let Some(expected) = crate::script::p2sh_hash(spk) {
        let Some(redeem_script) = input.redeem_script.as_deref() else {
            return false;
        };
        if hash160(redeem_script) != expected {
            return false;
        }
        if let Some(program) = SegwitV0Program::from_script(redeem_script) {
            try_finalize_segwit_v0(program, SegwitV0Wrapping::P2sh, input)
        } else {
            if input.non_witness_utxo.is_none() {
                return false;
            }
            let Some(mut pushes) = try_satisfy_script(redeem_script, input, false) else {
                return false;
            };
            pushes.push(redeem_script);
            input.final_script_sig = Some(encode_script_sig_from_pushes(&pushes));
            true
        }
    } else {
        match WitnessProgramKind::from_script(spk) {
            Some(WitnessProgramKind::V0(program)) => {
                try_finalize_segwit_v0(program, SegwitV0Wrapping::Native, input)
            }
            Some(WitnessProgramKind::Taproot(output_key)) => {
                if let Some(sig) = input.matching_tap_key_sig() {
                    input.final_script_witness = Some(build_witness(&[sig]));
                    true
                } else if let Some(witness) = try_finalize_taproot_script_path(input, output_key) {
                    input.final_script_witness = Some(witness);
                    true
                } else {
                    false
                }
            }
            Some(WitnessProgramKind::Unsupported) | None => false,
        }
    };
    if finalized {
        input.clear_non_final_fields();
        assert!(input.is_final());
    }
    finalized
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum MissingSignatureKey {
    KeyHash([u8; SEGWIT_V0_KEYHASH_SIZE]),
    XOnlyPubKey([u8; TAPROOT_XONLY_PUBKEY_SIZE]),
}

impl MissingSignatureKey {
    fn as_slice(&self) -> &[u8] {
        match self {
            Self::KeyHash(hash) => hash,
            Self::XOnlyPubKey(key) => key,
        }
    }
}

#[derive(Default)]
struct MissingInfo {
    pubkeys: Vec<[u8; SEGWIT_V0_KEYHASH_SIZE]>,
    signatures: Vec<MissingSignatureKey>,
    redeem_script: Option<[u8; SEGWIT_V0_KEYHASH_SIZE]>,
    witness_script: Option<[u8; SEGWIT_V0_SCRIPTHASH_SIZE]>,
}

impl MissingInfo {
    fn push_signature(&mut self, key: MissingSignatureKey) {
        if !self.signatures.contains(&key) {
            self.signatures.push(key);
        }
        assert!(self.signatures.contains(&key));
    }

    fn is_empty(&self) -> bool {
        self.pubkeys.is_empty()
            && self.signatures.is_empty()
            && self.redeem_script.is_none()
            && self.witness_script.is_none()
    }

    fn to_json(&self) -> crate::json::Value {
        let mut fields = Vec::new();
        if !self.pubkeys.is_empty() {
            let items = self
                .pubkeys
                .iter()
                .map(|h| crate::json::Value::String(hex_lower(h)))
                .collect();
            fields.push((String::from("pubkeys"), crate::json::Value::Array(items)));
        }
        if !self.signatures.is_empty() {
            let items = self
                .signatures
                .iter()
                .map(|key| crate::json::Value::String(hex_lower(key.as_slice())))
                .collect();
            fields.push((String::from("signatures"), crate::json::Value::Array(items)));
        }
        if let Some(hash) = &self.redeem_script {
            fields.push((
                String::from("redeemscript"),
                crate::json::Value::String(hex_lower(hash)),
            ));
        }
        if let Some(hash) = &self.witness_script {
            fields.push((
                String::from("witnessscript"),
                crate::json::Value::String(hex_lower(hash)),
            ));
        }
        crate::json::Value::Object(fields)
    }
}

struct InputWeightEstimate {
    script_sig_len: usize,
    witness_bytes: usize,
    has_witness: bool,
}

fn estimate_template_satisfaction_size(template: &ScriptTemplate<'_>, is_witness: bool) -> usize {
    let sig_len = 72_usize;
    let pk_len = 33_usize;
    let item_len = |len: usize| {
        if is_witness {
            crate::serialize::compact_size_length(len) + len
        } else {
            1 + len
        }
    };
    match template {
        ScriptTemplate::P2pkh(_) => item_len(sig_len) + item_len(pk_len),
        ScriptTemplate::P2pk(_) => item_len(sig_len),
        ScriptTemplate::Multisig { required, .. } => 1 + required.get() * item_len(sig_len),
    }
}

fn estimate_script_satisfaction_size(script: &[u8], is_witness: bool) -> Option<usize> {
    let template = ScriptTemplate::parse(script)?;
    Some(estimate_template_satisfaction_size(&template, is_witness))
}

fn analyze_script_missing(
    script: &[u8],
    input: &PsbtInput,
    require_compressed: bool,
    missing: &mut MissingInfo,
) {
    let Some(template) = ScriptTemplate::parse(script) else {
        return;
    };
    let has_sig_for = |key: &[u8]| input.matching_ecdsa_sig(key, require_compressed).is_some();
    match template {
        ScriptTemplate::P2pkh(expected) => {
            if find_sig_for_pubkey_hash(input, &expected, require_compressed).is_none() {
                if !input.bip32_derivs.keys().any(|pk| {
                    (!require_compressed || pk.is_compressed())
                        && hash160(pk.as_slice()) == expected
                }) {
                    missing.pubkeys.push(expected);
                }
                missing.push_signature(MissingSignatureKey::KeyHash(expected));
            }
        }
        ScriptTemplate::P2pk(key) => {
            if !has_sig_for(key) {
                missing.push_signature(MissingSignatureKey::KeyHash(hash160(key)));
            }
        }
        ScriptTemplate::Multisig { required, keys } => {
            let have_count = keys.iter().filter(|key| has_sig_for(key)).count();
            if have_count < required.get() {
                for key in keys {
                    if !has_sig_for(key) {
                        missing.push_signature(MissingSignatureKey::KeyHash(hash160(key)));
                    }
                }
            }
        }
    }
}

fn estimate_tapscript_witness_bytes(
    template: &TapscriptTemplate,
    script_len: usize,
    control_block_len: usize,
    sig_len: usize,
) -> usize {
    assert!(
        sig_len == TAPROOT_SCHNORR_SIG_DEFAULT_SIZE || sig_len == TAPROOT_SCHNORR_SIG_EXPLICIT_SIZE
    );
    assert!(control_block_len >= TAPROOT_CONTROL_BASE_SIZE);
    let sig_item = crate::serialize::compact_size_length(sig_len) + sig_len;
    let (stack_count, stack_bytes) = match template {
        TapscriptTemplate::SingleKey(_) => (1, sig_item),
        TapscriptTemplate::CheckSigVerifyChain(keys) => {
            assert!(!keys.is_empty());
            (keys.len(), keys.len() * sig_item)
        }
        TapscriptTemplate::CheckSigAddThreshold { required, keys } => {
            let required_count = required.get();
            assert!(required_count <= keys.len());
            let empty_count = keys.len() - required_count;
            (keys.len(), required_count * sig_item + empty_count)
        }
    };
    let item_count = stack_count + 2;
    let witness_bytes = crate::serialize::compact_size_length(item_count)
        + stack_bytes
        + crate::serialize::compact_size_length(script_len)
        + script_len
        + crate::serialize::compact_size_length(control_block_len)
        + control_block_len;
    assert!(witness_bytes > script_len + control_block_len);
    witness_bytes
}

fn analyze_taproot_missing(
    output_key: [u8; TAPROOT_XONLY_PUBKEY_SIZE],
    input: &PsbtInput,
    missing: &mut MissingInfo,
) -> Option<&'static str> {
    assert!(!input.is_final());
    assert!(missing.is_empty());
    if input.tap_leaf_scripts.is_empty() {
        missing.push_signature(MissingSignatureKey::XOnlyPubKey(output_key));
        assert!(!missing.is_empty());
        return None;
    }
    let mut best = TaprootLeafDiagnostic::InvalidCommitment;
    for (control_block, (script, leaf_version)) in &input.tap_leaf_scripts {
        let leaf_diagnostic =
            match classify_taproot_leaf(control_block, script, *leaf_version, output_key) {
                TaprootLeafKind::InvalidCommitment => TaprootLeafDiagnostic::InvalidCommitment,
                TaprootLeafKind::UnsupportedVersion => TaprootLeafDiagnostic::UnsupportedVersion,
                TaprootLeafKind::UnsupportedTemplate => TaprootLeafDiagnostic::UnsupportedTemplate,
                TaprootLeafKind::Standard {
                    tapleaf_hash,
                    template,
                } => {
                    match template {
                        TapscriptTemplate::SingleKey(pk) => {
                            if tap_script_sig_for(input, &pk, tapleaf_hash).is_none() {
                                missing.push_signature(MissingSignatureKey::XOnlyPubKey(pk));
                            }
                        }
                        TapscriptTemplate::CheckSigVerifyChain(keys)
                        | TapscriptTemplate::CheckSigAddThreshold { keys, .. } => {
                            for pk in keys {
                                if tap_script_sig_for(input, &pk, tapleaf_hash).is_none() {
                                    missing.push_signature(MissingSignatureKey::XOnlyPubKey(pk));
                                }
                            }
                        }
                    }
                    TaprootLeafDiagnostic::Standard
                }
            };
        best = best.max(leaf_diagnostic);
    }
    let error = match best {
        TaprootLeafDiagnostic::Standard => None,
        TaprootLeafDiagnostic::UnsupportedTemplate => Some(
            "Tapscript leaf uses an unsupported script template and cannot be finalized automatically",
        ),
        TaprootLeafDiagnostic::UnsupportedVersion => Some(
            "Taproot leaf uses an unsupported leaf version and cannot be finalized automatically",
        ),
        TaprootLeafDiagnostic::InvalidCommitment => {
            missing.push_signature(MissingSignatureKey::XOnlyPubKey(output_key));
            Some("Taproot leaf script control block does not commit to output key")
        }
    };
    assert!(!missing.is_empty() || error.is_some());
    error
}

fn estimate_segwit_v0_weight(
    program: SegwitV0Program,
    wrapping: SegwitV0Wrapping,
    input: &PsbtInput,
) -> Option<InputWeightEstimate> {
    assert!(!input.is_final());
    let script_sig_len = program.script_sig_len(wrapping);
    let witness_bytes = match program {
        SegwitV0Program::KeyHash(_) => P2WPKH_WITNESS_BYTES_ESTIMATE,
        SegwitV0Program::ScriptHash(script_hash) => {
            let witness_script = input.witness_script.as_deref()?;
            if sha256(witness_script) != script_hash {
                return None;
            }
            let inner = estimate_script_satisfaction_size(witness_script, true)?;
            let witness_script_item =
                crate::serialize::compact_size_length(witness_script.len()) + witness_script.len();
            1 + inner + witness_script_item
        }
    };
    assert!(witness_bytes > 1);
    Some(InputWeightEstimate {
        script_sig_len,
        witness_bytes,
        has_witness: true,
    })
}

fn analyze_segwit_v0_missing(
    program: SegwitV0Program,
    input: &PsbtInput,
    missing: &mut MissingInfo,
) {
    assert!(!input.is_final());
    assert!(missing.is_empty());
    match program {
        SegwitV0Program::KeyHash(key_hash) => {
            if find_sig_for_pubkey_hash(input, &key_hash, true).is_none() {
                if !input
                    .bip32_derivs
                    .keys()
                    .any(|pubkey| pubkey.is_compressed() && hash160(pubkey.as_slice()) == key_hash)
                {
                    missing.pubkeys.push(key_hash);
                }
                missing.push_signature(MissingSignatureKey::KeyHash(key_hash));
            }
        }
        SegwitV0Program::ScriptHash(script_hash) => match input.witness_script.as_deref() {
            Some(witness_script) if sha256(witness_script) == script_hash => {
                analyze_script_missing(witness_script, input, true, missing);
            }
            _ => missing.witness_script = Some(script_hash),
        },
    }
}

fn estimate_input_weight(input: &PsbtInput, vout: u32) -> Option<InputWeightEstimate> {
    if input.is_final() {
        let script_sig_len = input.final_script_sig.as_ref().map_or(0, Vec::len);
        let (has_witness, witness_bytes) = match &input.final_script_witness {
            Some(witness) if !witness.is_empty() => (true, witness.encoded_size()),
            _ => (false, 1),
        };
        return Some(InputWeightEstimate {
            script_sig_len,
            witness_bytes,
            has_witness,
        });
    }
    let prevout = input.prevout(vout)?;
    if !input_has_required_utxo(input, &prevout) {
        return None;
    }
    let spk = prevout.script_pubkey.as_slice();
    if let Some(template) = ScriptTemplate::parse(spk) {
        return Some(InputWeightEstimate {
            script_sig_len: estimate_template_satisfaction_size(&template, false),
            witness_bytes: 1,
            has_witness: false,
        });
    }
    match crate::script::p2sh_hash(spk) {
        Some(expected) => {
            let redeem = input.redeem_script.as_deref()?;
            if hash160(redeem) != expected {
                return None;
            }
            if let Some(program) = SegwitV0Program::from_script(redeem) {
                estimate_segwit_v0_weight(program, SegwitV0Wrapping::P2sh, input)
            } else {
                let inner = estimate_script_satisfaction_size(redeem, false)?;
                let mut redeem_push = Vec::new();
                push_script_data(&mut redeem_push, redeem);
                Some(InputWeightEstimate {
                    script_sig_len: inner + redeem_push.len(),
                    witness_bytes: 1,
                    has_witness: false,
                })
            }
        }
        None => match WitnessProgramKind::from_script(spk) {
            Some(WitnessProgramKind::V0(program)) => {
                estimate_segwit_v0_weight(program, SegwitV0Wrapping::Native, input)
            }
            Some(WitnessProgramKind::Taproot(output_key)) => {
                if let Some(sig) = input.matching_tap_key_sig() {
                    Some(InputWeightEstimate {
                        script_sig_len: 0,
                        witness_bytes: 1 + (1 + sig.len()),
                        has_witness: true,
                    })
                } else if let Some(witness) = try_finalize_taproot_script_path(input, output_key) {
                    Some(InputWeightEstimate {
                        script_sig_len: 0,
                        witness_bytes: witness.encoded_size(),
                        has_witness: true,
                    })
                } else if input.tap_leaf_scripts.is_empty() {
                    let sig_len = expected_taproot_sig_len(input.sighash_type);
                    Some(InputWeightEstimate {
                        script_sig_len: 0,
                        witness_bytes: 1 + (1 + sig_len),
                        has_witness: true,
                    })
                } else {
                    let sig_len = expected_taproot_sig_len(input.sighash_type);
                    let mut best_bytes: Option<usize> = None;
                    for (control_block, (script, leaf_version)) in &input.tap_leaf_scripts {
                        let TaprootLeafKind::Standard { template, .. } =
                            classify_taproot_leaf(control_block, script, *leaf_version, output_key)
                        else {
                            continue;
                        };
                        let witness_bytes = estimate_tapscript_witness_bytes(
                            &template,
                            script.len(),
                            control_block.len(),
                            sig_len,
                        );
                        if best_bytes.is_none_or(|current| witness_bytes < current) {
                            best_bytes = Some(witness_bytes);
                        }
                    }
                    best_bytes.map(|witness_bytes| InputWeightEstimate {
                        script_sig_len: 0,
                        witness_bytes,
                        has_witness: true,
                    })
                }
            }
            Some(WitnessProgramKind::Unsupported) | None => None,
        },
    }
}

fn analyze_psbt_json(psbt: &Psbt) -> crate::json::Value {
    assert_eq!(psbt.inputs.len(), psbt.unsigned_tx.inputs().len());
    let mut input_analyses = Vec::with_capacity(psbt.inputs.len());
    let mut psbt_next = PsbtRole::Extractor;
    let mut weight_estimates: Option<Vec<InputWeightEstimate>> =
        Some(Vec::with_capacity(psbt.inputs.len()));
    let mut psbt_error: Option<&'static str> = None;

    for (txin, psbt_in) in psbt.unsigned_tx.inputs().iter().zip(&psbt.inputs) {
        let utxo = psbt_in
            .prevout(txin.previous_output.vout)
            .filter(|utxo| psbt_in.is_final() || input_has_required_utxo(psbt_in, utxo));

        if let Some(estimates) = &mut weight_estimates {
            if let Some(est) = estimate_input_weight(psbt_in, txin.previous_output.vout) {
                estimates.push(est);
            } else {
                weight_estimates = None;
            }
        }

        let mut missing = MissingInfo::default();
        let next = match &utxo {
            None => PsbtRole::Updater,
            Some(_) if psbt_in.is_final() => PsbtRole::Extractor,
            Some(utxo) => {
                let mut probe = psbt_in.clone();
                if try_finalize_input(&mut probe, txin.previous_output.vout) {
                    PsbtRole::Finalizer
                } else {
                    match utxo.script_pubkey.as_slice() {
                        [0xa9, 20, hash @ .., 0x87] if hash.len() == 20 => {
                            let expected: [u8; 20] = hash.try_into().expect("20 bytes");
                            match psbt_in.redeem_script.as_deref() {
                                Some(redeem) if hash160(redeem) == expected => {
                                    if let Some(program) = SegwitV0Program::from_script(redeem) {
                                        analyze_segwit_v0_missing(program, psbt_in, &mut missing);
                                    } else {
                                        analyze_script_missing(
                                            redeem,
                                            psbt_in,
                                            false,
                                            &mut missing,
                                        );
                                    }
                                }
                                _ => missing.redeem_script = Some(expected),
                            }
                        }
                        _ => match WitnessProgramKind::from_script(&utxo.script_pubkey) {
                            Some(WitnessProgramKind::V0(program)) => {
                                analyze_segwit_v0_missing(program, psbt_in, &mut missing);
                            }
                            Some(WitnessProgramKind::Taproot(output_key)) => {
                                let input_error =
                                    analyze_taproot_missing(output_key, psbt_in, &mut missing);
                                psbt_error = psbt_error.or(input_error);
                            }
                            Some(WitnessProgramKind::Unsupported) | None => {
                                analyze_script_missing(
                                    &utxo.script_pubkey,
                                    psbt_in,
                                    false,
                                    &mut missing,
                                );
                            }
                        },
                    }
                    PsbtRole::Signer
                }
            }
        };
        psbt_next = psbt_next.min(next);

        let mut fields = vec![
            (
                String::from("has_utxo"),
                crate::json::Value::Bool(utxo.is_some()),
            ),
            (
                String::from("is_final"),
                crate::json::Value::Bool(next == PsbtRole::Extractor),
            ),
            (
                String::from("next"),
                crate::json::Value::String(String::from(next.as_str())),
            ),
        ];
        if !missing.is_empty() {
            assert_eq!(next, PsbtRole::Signer);
            fields.push((String::from("missing"), missing.to_json()));
        }
        input_analyses.push(crate::json::Value::Object(fields));
    }

    let estimated_vsize = weight_estimates.map(|estimates| {
        let has_witness = estimates.iter().any(|e| e.has_witness);
        let mut base_size = 4
            + crate::serialize::compact_size_length(psbt.unsigned_tx.inputs().len())
            + crate::serialize::compact_size_length(psbt.unsigned_tx.outputs().len())
            + 4;
        for est in &estimates {
            base_size += 32
                + 4
                + crate::serialize::compact_size_length(est.script_sig_len)
                + est.script_sig_len
                + 4;
        }
        for txout in psbt.unsigned_tx.outputs() {
            base_size += 8
                + crate::serialize::compact_size_length(txout.script_pubkey.len())
                + txout.script_pubkey.len();
        }
        let witness_extra = if has_witness {
            2 + estimates.iter().map(|e| e.witness_bytes).sum::<usize>()
        } else {
            0
        };
        let weight = base_size * crate::transaction::WITNESS_SCALE_FACTOR + witness_extra;
        weight.div_ceil(crate::transaction::WITNESS_SCALE_FACTOR)
    });

    let fee = compute_psbt_fee(psbt);
    let mut result = Vec::new();
    if !input_analyses.is_empty() {
        result.push((
            String::from("inputs"),
            crate::json::Value::Array(input_analyses),
        ));
    }
    if let Some(vsize) = estimated_vsize {
        result.push((
            String::from("estimated_vsize"),
            crate::json::Value::unsigned(super::usize_to_u64(vsize)),
        ));
        if let Some(fee_amount) = fee
            && vsize > 0
        {
            let fee_u128 = u128::try_from(fee_amount.satoshis()).expect("non-negative fee");
            let vsize_u128 = u128::try_from(vsize).expect("usize fits in u128");
            let sat_per_kvb =
                i64::try_from(fee_u128 * 1_000 / vsize_u128).expect("feerate fits in i64");
            result.push((
                String::from("estimated_feerate"),
                crate::json::Value::btc_amount(sat_per_kvb),
            ));
        }
    }
    if let Some(fee_amount) = fee {
        result.push((
            String::from("fee"),
            crate::json::Value::btc_amount(fee_amount.satoshis()),
        ));
    }
    result.push((
        String::from("next"),
        crate::json::Value::String(String::from(psbt_next.as_str())),
    ));
    if let Some(message) = psbt_error {
        result.push((
            String::from("error"),
            crate::json::Value::String(String::from(message)),
        ));
    }
    crate::json::Value::Object(result)
}

fn is_segwit_script(script: &[u8]) -> bool {
    matches!(
        crate::script::witness_program(script),
        Some(
            crate::script::WitnessProgram::KeyHash(_)
                | crate::script::WitnessProgram::ScriptHash(_)
                | crate::script::WitnessProgram::Taproot(_)
                | crate::script::WitnessProgram::Upgradable
        )
    )
}

impl super::Server {
    pub(super) async fn create_raw_transaction(
        &self,
        params: super::Params,
    ) -> Result<crate::json::Value, super::RpcError> {
        let [inputs, outputs, locktime, replaceable, version] =
            super::take_params(params, &CREATE_RAW_TRANSACTION_ARGS)?;
        let network = self.chain.network();
        super::run_blocking(move || {
            let tx = parse_construct_transaction(
                inputs.as_ref(),
                outputs.as_ref(),
                locktime.as_ref(),
                replaceable.as_ref(),
                version.as_ref(),
                network,
            )?;
            let mut raw = Vec::new();
            tx.encode_without_witness(&mut raw);
            Ok(crate::json::Value::String(hex_lower(&raw)))
        })
        .await?
    }

    pub(super) async fn combine_raw_transaction(
        &self,
        params: super::Params,
    ) -> Result<crate::json::Value, super::RpcError> {
        let [txs_value] = super::take_params(params, &COMBINE_RAW_TRANSACTION_ARGS)?;
        let transactions =
            match super::run_blocking(move || decode_matching_raw_transactions(txs_value.as_ref()))
                .await??
            {
                RawTransactionCombination::WithoutInputs(hex) => {
                    return Ok(crate::json::Value::String(hex));
                }
                RawTransactionCombination::Spending(transactions) => transactions,
            };
        let outpoints: Vec<_> = transactions[0]
            .inputs()
            .map(|input| input.previous_output().outpoint())
            .collect();
        let mut spent_outputs = Vec::with_capacity(outpoints.len());
        for batch in outpoints.chunks(crate::mempool_desk::UNSPENT_BATCH_MAX) {
            let reply = self
                .chain
                .unspent_outputs(
                    batch.to_vec(),
                    crate::mempool_desk::CoinView::ChainAndMempool,
                )
                .await
                .map_err(super::chain_unavailable)?
                .map_err(super::utxo::read_error)?;
            assert_eq!(reply.coins.len(), batch.len());
            for coin in reply.coins {
                let coin = coin.ok_or_else(combine_missing_input)?;
                let script = crate::transaction::SpendableScript::new(coin.script_pubkey)
                    .map_err(|_| combine_missing_input())?;
                spent_outputs.push(crate::transaction::SpendableOutput::new(coin.value, script));
            }
        }
        assert_eq!(spent_outputs.len(), outpoints.len());
        super::run_blocking(move || combine_raw_transactions(transactions, spent_outputs)).await?
    }

    pub(super) async fn sign_raw_transaction_with_key(
        &self,
        params: super::Params,
    ) -> Result<crate::json::Value, super::RpcError> {
        let [hex_val, privkeys_val, prevtxs_val, sighash_val] =
            super::take_params(params, &SIGN_RAW_TRANSACTION_WITH_KEY_ARGS)?;
        let network = self.chain.network();
        let hex = super::require_str_param(hex_val.as_ref(), "hexstring")?.to_owned();
        if hex.len() > super::BODY_LENGTH_MAX {
            return Err(deserialization_error("TX decode failed: hex too large"));
        }
        let raw =
            super::hex_bytes(&hex).ok_or_else(|| deserialization_error("TX decode failed"))?;
        let hashed = super::decode_transaction_with_mode(&raw, None)
            .filter(|hashed| !hashed.transaction().inputs().is_empty())
            .ok_or_else(|| {
                deserialization_error("TX decode failed. Make sure the tx has at least one input.")
            })?;
        let tx = hashed.transaction().clone();
        let privkeys = parse_privkeys_param(privkeys_val.as_ref(), network)?;
        let prevtx_entries = parse_prevtxs_param(prevtxs_val.as_ref())?;
        let sighash = parse_sighash_type(sighash_val.as_ref())?;

        let mut prevouts: std::collections::HashMap<crate::transaction::OutPoint, PrevoutInfo> =
            std::collections::HashMap::new();
        for input in tx.inputs() {
            let outpoint = input.previous_output;
            if prevouts.contains_key(&outpoint) {
                continue;
            }
            if let Some(non_null) = crate::transaction::NonNullOutPoint::new(outpoint)
                && let Some(coin) = self
                    .chain
                    .unspent_output(
                        non_null,
                        crate::mempool_desk::CoinView::ChainAndMempoolWithSpent,
                    )
                    .await
                    .map_err(super::chain_unavailable)?
                    .map_err(super::utxo::read_error)?
            {
                prevouts.insert(
                    outpoint,
                    PrevoutInfo {
                        amount: Some(coin.value),
                        script_pubkey: coin.script_pubkey,
                        scripts: SpendScripts::default(),
                    },
                );
            }
        }

        for (outpoint, entry) in prevtx_entries {
            if let Some(existing) = prevouts.get_mut(&outpoint) {
                if existing.script_pubkey != entry.script_pubkey {
                    return Err(deserialization_error(
                        "Previous output scriptPubKey mismatch",
                    ));
                }
                if let (Some(a), Some(b)) = (existing.amount, entry.amount)
                    && a != b
                {
                    return Err(deserialization_error("Previous output amount mismatch"));
                }
                *existing = PrevoutInfo {
                    amount: entry.amount.or(existing.amount),
                    ..entry
                };
            } else {
                prevouts.insert(outpoint, entry);
            }
        }

        super::run_blocking(move || sign_transaction_json(&tx, &privkeys, &prevouts, sighash))
            .await?
    }

    pub(super) async fn create_psbt(
        &self,
        params: super::Params,
    ) -> Result<crate::json::Value, super::RpcError> {
        let [inputs, outputs, locktime, replaceable, version] =
            super::take_params(params, &CREATE_PSBT_ARGS)?;
        let network = self.chain.network();
        super::run_blocking(move || {
            let tx = parse_construct_transaction(
                inputs.as_ref(),
                outputs.as_ref(),
                locktime.as_ref(),
                replaceable.as_ref(),
                version.as_ref(),
                network,
            )?;
            let psbt = Psbt::from_unsigned_tx(tx)?;
            Ok(crate::json::Value::String(psbt.encode_base64()))
        })
        .await?
    }

    pub(super) async fn convert_to_psbt(
        &self,
        params: super::Params,
    ) -> Result<crate::json::Value, super::RpcError> {
        let [hex_value, permit_sig_data_value, is_witness_value] =
            super::take_params(params, &CONVERT_TO_PSBT_ARGS)?;
        super::run_blocking(move || {
            let hex = super::require_str_param(hex_value.as_ref(), "hexstring")?;
            if hex.len() > super::BODY_LENGTH_MAX {
                return Err(deserialization_error("TX decode failed: hex too large"));
            }
            let permit_sig_data =
                super::optional_bool_param(permit_sig_data_value.as_ref())?.unwrap_or(false);
            let is_witness = super::optional_bool_param(is_witness_value.as_ref())?;
            let raw =
                super::hex_bytes(hex).ok_or_else(|| deserialization_error("TX decode failed"))?;
            let hashed = super::decode_transaction_with_mode(&raw, is_witness)
                .ok_or_else(|| deserialization_error("TX decode failed"))?;
            let tx = hashed.transaction().clone();
            let mut clean_inputs = Vec::with_capacity(tx.inputs().len());
            for input in tx.inputs() {
                if !permit_sig_data && (!input.script_sig.is_empty() || !input.witness.is_empty()) {
                    return Err(super::RpcError::new(
                        super::RPC_MISC_ERROR,
                        "Inputs must not have scriptSigs and scriptWitnesses",
                    ));
                }
                clean_inputs.push(crate::transaction::TxIn {
                    previous_output: input.previous_output,
                    script_sig: Vec::new(),
                    sequence: input.sequence,
                    witness: crate::transaction::Witness::default(),
                });
            }
            let unsigned = build_transaction(
                tx.version(),
                clean_inputs,
                tx.outputs().to_vec(),
                tx.lock_time().to_u32(),
            )?;
            let psbt = Psbt::from_unsigned_tx(unsigned)?;
            Ok(crate::json::Value::String(psbt.encode_base64()))
        })
        .await?
    }

    pub(super) async fn decode_psbt(
        &self,
        params: super::Params,
    ) -> Result<crate::json::Value, super::RpcError> {
        let [psbt_value] = super::take_params(params, &DECODE_PSBT_ARGS)?;
        let network = self.chain.network();
        super::run_blocking(move || {
            let encoded = super::require_str_param(psbt_value.as_ref(), "psbt")?;
            let psbt = Psbt::decode_base64_str(encoded)?;
            Ok(decode_psbt_json(&psbt, network))
        })
        .await?
    }

    pub(super) async fn analyze_psbt(
        &self,
        params: super::Params,
    ) -> Result<crate::json::Value, super::RpcError> {
        let [psbt_value] = super::take_params(params, &ANALYZE_PSBT_ARGS)?;
        super::run_blocking(move || {
            let encoded = super::require_str_param(psbt_value.as_ref(), "psbt")?;
            let psbt = Psbt::decode_base64_str(encoded)?;
            Ok(analyze_psbt_json(&psbt))
        })
        .await?
    }

    pub(super) async fn combine_psbt(
        &self,
        params: super::Params,
    ) -> Result<crate::json::Value, super::RpcError> {
        let [txs_value] = super::take_params(params, &COMBINE_PSBT_ARGS)?;
        super::run_blocking(move || {
            let encoded_list = require_string_array_param(txs_value.as_ref(), "txs")?;
            let mut combined = Psbt::decode_base64_str(&encoded_list[0])?;
            for encoded in &encoded_list[1..] {
                let other = Psbt::decode_base64_str(encoded)?;
                if other.unsigned_tx != combined.unsigned_tx {
                    return Err(super::RpcError::new(
                        super::RPC_INVALID_PARAMETER,
                        "PSBTs do not refer to the same unsigned transaction",
                    ));
                }
                if combined.version == PsbtVersion::Implicit {
                    combined.version = other.version;
                }
                for (k, v) in other.xpubs {
                    combined.xpubs.entry(k).or_insert(v);
                }
                for (k, v) in other.proprietary {
                    combined.proprietary.entry(k).or_insert(v);
                }
                for (k, v) in other.unknown {
                    combined.unknown.entry(k).or_insert(v);
                }
                for ((txin, dst), src) in combined
                    .unsigned_tx
                    .inputs()
                    .iter()
                    .zip(&mut combined.inputs)
                    .zip(other.inputs)
                {
                    dst.merge_from(src, txin.previous_output.vout)?;
                }
                for (dst, src) in combined.outputs.iter_mut().zip(other.outputs) {
                    dst.merge_from(src);
                }
            }
            Ok(crate::json::Value::String(combined.encode_base64()))
        })
        .await?
    }

    pub(super) async fn join_psbts(
        &self,
        params: super::Params,
    ) -> Result<crate::json::Value, super::RpcError> {
        let [txs_value] = super::take_params(params, &JOIN_PSBTS_ARGS)?;
        super::run_blocking(move || {
            let encoded_list = require_string_array_param(txs_value.as_ref(), "txs")?;
            let mut psbts = Vec::with_capacity(encoded_list.len());
            for encoded in &encoded_list {
                psbts.push(Psbt::decode_base64_str(encoded)?);
            }

            let mut tx_inputs = Vec::new();
            let mut tx_outputs = Vec::new();
            let mut psbt_inputs = Vec::new();
            let mut psbt_outputs = Vec::new();
            let mut seen_outpoints = BTreeSet::new();
            let mut max_version = psbts[0].unsigned_tx.version();
            let mut joined_lock_time = JoinedLockTime::Unlocked;
            let mut xpubs = BTreeMap::new();
            let mut proprietary = BTreeMap::new();
            let mut unknown = BTreeMap::new();
            let mut psbt_version = PsbtVersion::Implicit;

            for psbt in psbts {
                if psbt.unsigned_tx.version() > max_version {
                    max_version = psbt.unsigned_tx.version();
                }
                let lock_time = JoinedLockTime::from_u32(psbt.unsigned_tx.lock_time().to_u32());
                let Some(merged_lock_time) = joined_lock_time.merge(lock_time) else {
                    return Err(super::RpcError::new(
                        super::RPC_INVALID_PARAMETER,
                        "Cannot join PSBTs with incompatible locktime types",
                    ));
                };
                joined_lock_time = merged_lock_time;
                if psbt_version == PsbtVersion::Implicit {
                    psbt_version = psbt.version;
                }
                for (k, v) in psbt.xpubs {
                    xpubs.entry(k).or_insert(v);
                }
                for (k, v) in psbt.proprietary {
                    proprietary.entry(k).or_insert(v);
                }
                for (k, v) in psbt.unknown {
                    unknown.entry(k).or_insert(v);
                }
                for (txin, mut psbt_in) in psbt.unsigned_tx.inputs().iter().zip(psbt.inputs) {
                    if !seen_outpoints.insert(txin.previous_output) {
                        return Err(super::RpcError::new(
                            super::RPC_INVALID_PARAMETER,
                            "Input duplicate found when joining PSBTs",
                        ));
                    }
                    psbt_in.clear_signatures();
                    tx_inputs.push(txin.clone());
                    psbt_inputs.push(psbt_in);
                }
                for (txout, psbt_out) in psbt.unsigned_tx.outputs().iter().zip(psbt.outputs) {
                    tx_outputs.push(txout.clone());
                    psbt_outputs.push(psbt_out);
                }
            }

            if tx_inputs.len() > crate::transaction::TX_INPUTS_COUNT_MAX
                || tx_outputs.len() > crate::transaction::TX_OUTPUTS_COUNT_MAX
            {
                return Err(super::RpcError::new(
                    super::RPC_INVALID_PARAMETER,
                    "Joined PSBT exceeds transaction limits",
                ));
            }

            let unsigned_tx = build_transaction(
                max_version,
                tx_inputs,
                tx_outputs,
                joined_lock_time.to_u32(),
            )?;
            assert_eq!(psbt_inputs.len(), unsigned_tx.inputs().len());
            assert_eq!(psbt_outputs.len(), unsigned_tx.outputs().len());
            let joined = Psbt {
                unsigned_tx,
                version: psbt_version,
                xpubs,
                proprietary,
                unknown,
                inputs: psbt_inputs,
                outputs: psbt_outputs,
            };
            Ok(crate::json::Value::String(joined.encode_base64()))
        })
        .await?
    }

    pub(super) async fn finalize_psbt(
        &self,
        params: super::Params,
    ) -> Result<crate::json::Value, super::RpcError> {
        let [psbt_value, extract_value] = super::take_params(params, &FINALIZE_PSBT_ARGS)?;
        super::run_blocking(move || {
            let encoded = super::require_str_param(psbt_value.as_ref(), "psbt")?;
            let extract = super::optional_bool_param(extract_value.as_ref())?.unwrap_or(true);
            let mut psbt = Psbt::decode_base64_str(encoded)?;

            let mut complete = true;
            for (txin, psbt_in) in psbt.unsigned_tx.inputs().iter().zip(&mut psbt.inputs) {
                if !try_finalize_input(psbt_in, txin.previous_output.vout) {
                    complete = false;
                }
            }

            if complete && extract {
                let hex = extract_final_transaction(&psbt)?;
                Ok(super::object([
                    ("hex", crate::json::Value::String(hex)),
                    ("complete", crate::json::Value::Bool(true)),
                ]))
            } else {
                Ok(super::object([
                    ("psbt", crate::json::Value::String(psbt.encode_base64())),
                    ("complete", crate::json::Value::Bool(complete)),
                ]))
            }
        })
        .await?
    }

    pub(super) async fn descriptor_process_psbt(
        &self,
        params: super::Params,
    ) -> Result<crate::json::Value, super::RpcError> {
        let [
            psbt_value,
            descriptors_value,
            sighashtype_value,
            bip32derivs_value,
            finalize_value,
        ] = super::take_params(params, &DESCRIPTOR_PROCESS_PSBT_ARGS)?;

        let network = self.chain.network();
        let (mut psbt, descriptor_map, private_keys, hash_type, bip32derivs, finalize) =
            super::run_blocking(move || {
                let encoded = super::require_str_param(psbt_value.as_ref(), "psbt")?;
                let Some(crate::json::Value::Array(items)) = descriptors_value.as_ref() else {
                    return Err(super::RpcError::new(
                        super::RPC_TYPE_ERROR,
                        "JSON value for descriptors is not an array",
                    ));
                };
                let hash_type = parse_sighash_type(sighashtype_value.as_ref())?;
                let bip32derivs =
                    super::optional_bool_param(bip32derivs_value.as_ref())?.unwrap_or(true);
                let finalize = super::optional_bool_param(finalize_value.as_ref())?.unwrap_or(true);
                let mut psbt = Psbt::decode_base64_str(encoded)?;
                for input in &mut psbt.inputs {
                    if input.final_script_sig.as_ref().is_none_or(Vec::is_empty)
                        && input
                            .final_script_witness
                            .as_ref()
                            .is_none_or(crate::transaction::Witness::is_empty)
                    {
                        input.final_script_sig = None;
                        input.final_script_witness = None;
                    }
                }
                let (expanded, private_keys) = crate::descriptor::expand_scan_objects_with_keys(
                    items, network,
                )
                .map_err(|error| {
                    super::RpcError::new(super::RPC_INVALID_PARAMETER, error.to_string())
                })?;
                let map = descriptor_map(expanded);
                Ok::<_, super::RpcError>((
                    psbt,
                    map,
                    private_keys,
                    hash_type,
                    bip32derivs,
                    finalize,
                ))
            })
            .await??;

        self.update_psbt_from_utxos_and_descriptors(
            &mut psbt,
            &descriptor_map,
            PsbtUpdate::Sign { bip32derivs },
        )
        .await?;

        super::run_blocking(move || {
            let keys = SigningKeyStore::from_derived_keys(private_keys);
            sign_psbt_inputs(&mut psbt, &keys, hash_type)?;

            let mut complete = true;
            for (txin, input) in psbt.unsigned_tx.inputs().iter().zip(&mut psbt.inputs) {
                complete &= if finalize {
                    try_finalize_input(input, txin.previous_output.vout)
                } else {
                    input.is_final()
                };
            }
            assert_eq!(complete, psbt.inputs.iter().all(PsbtInput::is_final));
            let mut fields = vec![
                (
                    String::from("psbt"),
                    crate::json::Value::String(psbt.encode_processed()?),
                ),
                (String::from("complete"), crate::json::Value::Bool(complete)),
            ];
            if complete && finalize {
                let hex = extract_final_transaction(&psbt)?;
                fields.push((String::from("hex"), crate::json::Value::String(hex)));
            }
            Ok(crate::json::Value::Object(fields))
        })
        .await?
    }

    pub(super) async fn utxo_update_psbt(
        &self,
        params: super::Params,
    ) -> Result<crate::json::Value, super::RpcError> {
        let [psbt_value, descriptors_value] = super::take_params(params, &UTXO_UPDATE_PSBT_ARGS)?;
        match descriptors_value.as_ref() {
            None | Some(crate::json::Value::Null) | Some(crate::json::Value::Array(_)) => {}
            Some(_) => {
                return Err(super::RpcError::new(
                    super::RPC_TYPE_ERROR,
                    "JSON value for descriptors is not an array",
                ));
            }
        }

        let network = self.chain.network();
        let (mut psbt, descriptor_map) = super::run_blocking(move || {
            let encoded = super::require_str_param(psbt_value.as_ref(), "psbt")?;
            let psbt = Psbt::decode_base64_str(encoded)?;
            let items = match &descriptors_value {
                Some(crate::json::Value::Array(items)) => items.as_slice(),
                _ => &[],
            };
            let expanded =
                crate::descriptor::expand_scan_objects(items, network).map_err(|error| {
                    super::RpcError::new(super::RPC_INVALID_PARAMETER, error.to_string())
                })?;
            let map = descriptor_map(expanded);
            Ok::<_, super::RpcError>((psbt, map))
        })
        .await??;

        self.update_psbt_from_utxos_and_descriptors(
            &mut psbt,
            &descriptor_map,
            PsbtUpdate::UpdateOnly,
        )
        .await?;

        let encoded = super::run_blocking(move || psbt.encode_base64()).await?;
        Ok(crate::json::Value::String(encoded))
    }

    async fn update_psbt_from_utxos_and_descriptors(
        &self,
        psbt: &mut Psbt,
        descriptor_map: &std::collections::HashMap<Vec<u8>, crate::descriptor::ExpandedScript>,
        mode: PsbtUpdate,
    ) -> Result<(), super::RpcError> {
        let include_bip32_derivs = match mode {
            PsbtUpdate::UpdateOnly => true,
            PsbtUpdate::Sign { bip32derivs } => bip32derivs,
        };
        assert_eq!(psbt.inputs.len(), psbt.unsigned_tx.inputs().len());
        assert!(psbt.inputs.len() <= crate::transaction::TX_INPUTS_COUNT_MAX);

        let mut non_witness_utxo_by_txid: std::collections::HashMap<
            bitcoin_hashes::sha256d::Hash,
            usize,
        > = std::collections::HashMap::new();
        for (input_index, psbt_in) in psbt.inputs.iter().enumerate() {
            if psbt_in.non_witness_utxo.is_some() {
                let txid = psbt.unsigned_tx.inputs()[input_index].previous_output.txid;
                non_witness_utxo_by_txid.entry(txid).or_insert(input_index);
            }
        }

        let mut updated_maps = Vec::new();
        for input_index in 0..psbt.inputs.len() {
            if psbt.inputs[input_index].is_final() {
                continue;
            }
            let outpoint = psbt.unsigned_tx.inputs()[input_index].previous_output;
            let existing = psbt.inputs[input_index].prevout(outpoint.vout);
            let coin = match crate::transaction::NonNullOutPoint::new(outpoint) {
                Some(outpoint) => self
                    .chain
                    .unspent_output(outpoint, crate::mempool_desk::CoinView::ChainAndMempool)
                    .await
                    .map_err(super::chain_unavailable)?
                    .map_err(super::utxo::read_error)?
                    .map(|coin| {
                        (
                            UtxoOutput {
                                value: coin.value,
                                script_pubkey: coin.script_pubkey,
                            },
                            coin.status,
                        )
                    }),
                None => None,
            };
            let prevout = existing
                .as_ref()
                .or_else(|| coin.as_ref().map(|(output, _)| output));
            if let Some(expanded) =
                prevout.and_then(|output| descriptor_map.get(&output.script_pubkey))
            {
                apply_descriptor_to_input(
                    &mut psbt.inputs[input_index],
                    expanded,
                    include_bip32_derivs,
                );
            }
            let Some((coin_utxo, status)) = coin else {
                mode.account_map(&mut updated_maps, |bytes| {
                    encode_psbt_input(bytes, &psbt.inputs[input_index])
                })?;
                continue;
            };
            if existing.is_some_and(|prevout| prevout != coin_utxo) {
                match mode {
                    PsbtUpdate::UpdateOnly => continue,
                    PsbtUpdate::Sign { .. } => {
                        return Err(deserialization_error(
                            "PSBT previous output does not match the unspent output",
                        ));
                    }
                }
            }

            let script_kind = classify_psbt_input_script(
                &coin_utxo.script_pubkey,
                psbt.inputs[input_index].redeem_script.as_deref(),
            );
            if matches!(
                script_kind,
                PsbtInputScriptKind::Segwit | PsbtInputScriptKind::P2shWitness
            ) && psbt.inputs[input_index].witness_utxo.is_none()
            {
                psbt.inputs[input_index].witness_utxo = Some(coin_utxo.clone());
            }

            if let Some(need) = script_kind.non_witness_utxo_need()
                && psbt.inputs[input_index].non_witness_utxo.is_none()
            {
                let prev_tx =
                    if let Some(&cached_index) = non_witness_utxo_by_txid.get(&outpoint.txid) {
                        Some(
                            psbt.inputs[cached_index]
                                .non_witness_utxo
                                .as_ref()
                                .expect("cached input has non_witness_utxo")
                                .clone(),
                        )
                    } else {
                        self.resolve_non_witness_utxo(outpoint.txid, status, need)
                            .await?
                    };
                if let Some(prev_tx) = prev_tx {
                    let vout_index = usize::try_from(outpoint.vout).expect("u32 fits in usize");
                    if prev_tx.txid() == outpoint.txid
                        && prev_tx
                            .outputs()
                            .get(vout_index)
                            .is_some_and(|txout| coin_utxo.matches_txout(txout))
                    {
                        psbt.inputs[input_index].non_witness_utxo = Some(prev_tx);
                        non_witness_utxo_by_txid
                            .entry(outpoint.txid)
                            .or_insert(input_index);
                    }
                } else if script_kind == PsbtInputScriptKind::P2shUnknownRedeem
                    && psbt.inputs[input_index].witness_utxo.is_none()
                {
                    psbt.inputs[input_index].witness_utxo = Some(coin_utxo.clone());
                }
            }
            mode.account_map(&mut updated_maps, |bytes| {
                encode_psbt_input(bytes, &psbt.inputs[input_index])
            })?;
        }

        if !descriptor_map.is_empty() {
            for (txout, psbt_out) in psbt.unsigned_tx.outputs().iter().zip(&mut psbt.outputs) {
                if let Some(expanded) = descriptor_map.get(&txout.script_pubkey) {
                    apply_descriptor_to_output(psbt_out, expanded, include_bip32_derivs);
                    mode.account_map(&mut updated_maps, |bytes| {
                        encode_psbt_output(bytes, psbt_out)
                    })?;
                }
            }
        }

        Ok(())
    }

    async fn resolve_non_witness_utxo(
        &self,
        txid: bitcoin_hashes::sha256d::Hash,
        status: crate::mempool_desk::UnspentStatus,
        need: NonWitnessUtxoNeed,
    ) -> Result<Option<crate::transaction::Transaction>, super::RpcError> {
        if let Some(raw_prev) = self
            .chain
            .raw_mempool_transaction(txid)
            .await
            .map_err(super::chain_unavailable)?
        {
            return Ok(decode_exact_tx(&raw_prev));
        }
        if self.indexes.txindex {
            let read_slot = self.block_read_slot().await;
            match self
                .chain
                .read_indexed_transaction(txid, read_slot, move |indexed| {
                    assert_eq!(indexed.transaction.txid(), txid);
                    indexed.transaction.transaction().clone()
                })
                .await
                .map_err(super::chain_unavailable)?
            {
                Ok(tx) => return Ok(Some(tx)),
                Err(crate::chain::ReadIndexError::TransactionNotFound) => {}
                Err(error) => return Err(super::index_error(error)),
            }
        }
        match status {
            crate::mempool_desk::UnspentStatus::Confirmed { height, .. } => {
                self.read_confirmed_transaction_at_height(height, txid, need)
                    .await
            }
            crate::mempool_desk::UnspentStatus::Mempool => Ok(None),
        }
    }

    async fn read_confirmed_transaction_at_height(
        &self,
        height: std::num::NonZeroU32,
        txid: bitcoin_hashes::sha256d::Hash,
        need: NonWitnessUtxoNeed,
    ) -> Result<Option<crate::transaction::Transaction>, super::RpcError> {
        let height_usize = usize::try_from(height.get()).expect("u32 fits in usize");
        let read_slot = self.block_read_slot().await;
        let plan = match self
            .chain
            .block_read_plan_by_height(height_usize)
            .await
            .map_err(super::chain_unavailable)?
        {
            Ok(plan) => plan,
            Err(error) => return map_psbt_block_read_error(error, need),
        };
        assert_eq!(plan.info().height, height_usize);
        super::run_blocking(move || {
            let _read_slot = read_slot;
            let raw_block = match plan.read_raw() {
                Ok(raw_block) => raw_block,
                Err(error) => return map_psbt_block_read_error(error, need),
            };
            match crate::block::Block::find_stored_transaction(&raw_block, txid) {
                Ok(Some(tx)) => {
                    assert_eq!(tx.txid(), txid);
                    Ok(Some(tx.decode().transaction().clone()))
                }
                Ok(None) => Ok(None),
                Err(crate::block::RawBlockTransactionError::Decode) => Err(super::RpcError::new(
                    super::RPC_INTERNAL_ERROR,
                    "Block data could not be decoded",
                )),
                Err(crate::block::RawBlockTransactionError::Empty) => Err(super::RpcError::new(
                    super::RPC_INTERNAL_ERROR,
                    "Block data has no transactions",
                )),
            }
        })
        .await?
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum NonWitnessUtxoNeed {
    Required,
    Optional,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PsbtInputScriptKind {
    Segwit,
    P2shWitness,
    P2shLegacy,
    P2shUnknownRedeem,
    Legacy,
}

impl PsbtInputScriptKind {
    fn non_witness_utxo_need(self) -> Option<NonWitnessUtxoNeed> {
        match self {
            Self::Segwit => None,
            Self::P2shWitness | Self::P2shUnknownRedeem => Some(NonWitnessUtxoNeed::Optional),
            Self::P2shLegacy | Self::Legacy => Some(NonWitnessUtxoNeed::Required),
        }
    }
}

fn classify_psbt_input_script(
    script_pubkey: &[u8],
    redeem_script: Option<&[u8]>,
) -> PsbtInputScriptKind {
    if is_segwit_script(script_pubkey) {
        return PsbtInputScriptKind::Segwit;
    }
    let p2sh_hash: Option<[u8; 20]> = match script_pubkey {
        [0xa9, 20, hash @ .., 0x87] if hash.len() == 20 => Some(hash.try_into().expect("20 bytes")),
        _ => None,
    };
    let Some(expected) = p2sh_hash else {
        return PsbtInputScriptKind::Legacy;
    };
    match redeem_script.filter(|redeem| hash160(redeem) == expected) {
        Some(redeem) if is_segwit_script(redeem) => PsbtInputScriptKind::P2shWitness,
        Some(_) => PsbtInputScriptKind::P2shLegacy,
        None => PsbtInputScriptKind::P2shUnknownRedeem,
    }
}

fn map_psbt_block_read_error(
    error: crate::chain::ReadStoredBlockError,
    need: NonWitnessUtxoNeed,
) -> Result<Option<crate::transaction::Transaction>, super::RpcError> {
    use crate::chain::ReadStoredBlockError;
    match (error, need) {
        (ReadStoredBlockError::NotFound, _) => Ok(None),
        (ReadStoredBlockError::Pruned, NonWitnessUtxoNeed::Required) => Err(super::RpcError::new(
            super::RPC_MISC_ERROR,
            "Cannot populate non_witness_utxo for confirmed legacy input: block is pruned",
        )),
        (
            ReadStoredBlockError::Pruned
            | ReadStoredBlockError::NoDatadir
            | ReadStoredBlockError::NotStored,
            NonWitnessUtxoNeed::Optional,
        ) => Ok(None),
        (other, _) => Err(super::read_stored_block_error(other)),
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SigningHashType {
    Default,
    All,
    None,
    Single,
    AllAnyoneCanPay,
    NoneAnyoneCanPay,
    SingleAnyoneCanPay,
}

impl SigningHashType {
    fn ecdsa_byte(self) -> u8 {
        match self {
            SigningHashType::Default | SigningHashType::All => 0x01,
            SigningHashType::None => 0x02,
            SigningHashType::Single => 0x03,
            SigningHashType::AllAnyoneCanPay => 0x81,
            SigningHashType::NoneAnyoneCanPay => 0x82,
            SigningHashType::SingleAnyoneCanPay => 0x83,
        }
    }

    fn schnorr_byte(self) -> u8 {
        match self {
            SigningHashType::Default => 0x00,
            SigningHashType::All => 0x01,
            SigningHashType::None => 0x02,
            SigningHashType::Single => 0x03,
            SigningHashType::AllAnyoneCanPay => 0x81,
            SigningHashType::NoneAnyoneCanPay => 0x82,
            SigningHashType::SingleAnyoneCanPay => 0x83,
        }
    }

    fn anyone_can_pay(self) -> bool {
        matches!(
            self,
            SigningHashType::AllAnyoneCanPay
                | SigningHashType::NoneAnyoneCanPay
                | SigningHashType::SingleAnyoneCanPay
        )
    }

    fn signs_single_output(self) -> bool {
        matches!(
            self,
            SigningHashType::Single | SigningHashType::SingleAnyoneCanPay
        )
    }

    fn apply_to_psbt_input(
        self,
        input: &mut PsbtInput,
        taproot: bool,
    ) -> Result<(), super::RpcError> {
        assert!(!input.is_final());
        let (expected, default) = if taproot {
            (self.schnorr_byte(), Self::Default.schnorr_byte())
        } else {
            (self.ecdsa_byte(), Self::All.ecdsa_byte())
        };
        let sighash = Some(u32::from(expected));
        if (input.sighash_type.is_some() && input.sighash_type != sighash)
            || input
                .partial_sigs
                .values()
                .any(|sig| !ecdsa_sig_matches_sighash(sig, sighash))
            || input
                .tap_key_sig
                .iter()
                .chain(input.tap_script_sigs.values())
                .any(|sig| !taproot_sig_matches_sighash(sig, sighash))
        {
            return Err(deserialization_error(
                "Specified sighash value does not match value stored in PSBT",
            ));
        }
        if expected != default {
            input.sighash_type = sighash;
        }
        Ok(())
    }
}

fn parse_sighash_type(
    value: Option<&crate::json::Value>,
) -> Result<SigningHashType, super::RpcError> {
    let Some(value) = value.filter(|v| !v.is_null()) else {
        return Ok(SigningHashType::Default);
    };
    let Some(text) = value.as_str() else {
        return Err(super::RpcError::new(
            super::RPC_TYPE_ERROR,
            "JSON value is not a string as expected",
        ));
    };
    match text {
        "DEFAULT" => Ok(SigningHashType::Default),
        "ALL" => Ok(SigningHashType::All),
        "NONE" => Ok(SigningHashType::None),
        "SINGLE" => Ok(SigningHashType::Single),
        "ALL|ANYONECANPAY" => Ok(SigningHashType::AllAnyoneCanPay),
        "NONE|ANYONECANPAY" => Ok(SigningHashType::NoneAnyoneCanPay),
        "SINGLE|ANYONECANPAY" => Ok(SigningHashType::SingleAnyoneCanPay),
        other => Err(super::RpcError::new(
            super::RPC_INVALID_PARAMETER,
            format!("'{other}' is not a valid sighash parameter."),
        )),
    }
}

fn parse_privkeys_param(
    value: Option<&crate::json::Value>,
    network: crate::chainparams::Network,
) -> Result<Vec<super::signmessage::DecodedWifKey>, super::RpcError> {
    let Some(crate::json::Value::Array(items)) = value else {
        return Err(super::RpcError::new(
            super::RPC_TYPE_ERROR,
            "JSON value for privkeys is not an array",
        ));
    };
    if items.len() > PSBT_ARRAY_ITEMS_MAX {
        return Err(super::RpcError::new(
            super::RPC_INVALID_PARAMETER,
            "privkeys array exceeds maximum length",
        ));
    }
    let mut keys = Vec::with_capacity(items.len());
    for item in items {
        let Some(wif) = item.as_str() else {
            return Err(super::RpcError::new(
                super::RPC_TYPE_ERROR,
                "JSON value in privkeys is not a string",
            ));
        };
        keys.push(super::signmessage::decode_wif(wif, network)?);
    }
    Ok(keys)
}

#[derive(Clone, Debug)]
struct PrevoutInfo {
    amount: Option<crate::transaction::Amount>,
    script_pubkey: Vec<u8>,
    scripts: SpendScripts,
}

#[derive(Clone, Debug, Default)]
struct SpendScripts {
    redeem: Option<Vec<u8>>,
    witness: Option<Vec<u8>>,
}

fn parse_prevtxs_param(
    value: Option<&crate::json::Value>,
) -> Result<Vec<(crate::transaction::OutPoint, PrevoutInfo)>, super::RpcError> {
    let Some(value) = value.filter(|v| !v.is_null()) else {
        return Ok(Vec::new());
    };
    let crate::json::Value::Array(items) = value else {
        return Err(super::RpcError::new(
            super::RPC_TYPE_ERROR,
            "JSON value for prevtxs is not an array",
        ));
    };
    if items.len() > PSBT_ARRAY_ITEMS_MAX {
        return Err(super::RpcError::new(
            super::RPC_INVALID_PARAMETER,
            "prevtxs array exceeds maximum length",
        ));
    }
    items.iter().map(parse_prevtx).collect()
}

fn parse_prevtx(
    item: &crate::json::Value,
) -> Result<(crate::transaction::OutPoint, PrevoutInfo), super::RpcError> {
    let crate::json::Value::Object(fields) = item else {
        return Err(deserialization_error(
            "expected object with {\"txid'\",\"vout\",\"scriptPubKey\"}",
        ));
    };
    let find = |name: &str| {
        fields
            .iter()
            .find(|(key, value)| key == name && !value.is_null())
            .map(|(_, value)| value)
    };
    let require = |name: &str| {
        find(name)
            .ok_or_else(|| super::RpcError::new(super::RPC_TYPE_ERROR, format!("Missing {name}")))
    };
    let hex = |name: &str, value: &crate::json::Value| {
        let text = super::parse_str_param(value)?;
        super::hex_bytes(text).ok_or_else(|| {
            super::RpcError::new(
                super::RPC_INVALID_PARAMETER,
                format!("{name} must be hexadecimal string (not '{text}')"),
            )
        })
    };
    let optional_hex = |name: &str| find(name).map(|value| hex(name, value)).transpose();

    let txid = super::parse_hash_argument("txid", super::parse_str_param(require("txid")?)?)?;
    let vout = u32::try_from(super::int_param(require("vout")?)?)
        .map_err(|_| deserialization_error("vout cannot be negative"))?;
    let script_pubkey = hex("scriptPubKey", require("scriptPubKey")?)?;
    let amount = find("amount").map(parse_btc_amount).transpose()?;
    let scripts = if let Some(lock) = ScriptLock::of(&script_pubkey) {
        lock.open(
            optional_hex("redeemScript")?,
            optional_hex("witnessScript")?,
        )?
    } else {
        SpendScripts::default()
    };
    Ok((
        crate::transaction::OutPoint { txid, vout },
        PrevoutInfo {
            amount,
            script_pubkey,
            scripts,
        },
    ))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ScriptLock {
    P2sh([u8; 20]),
    P2wsh([u8; 32]),
}

impl ScriptLock {
    fn of(script_pubkey: &[u8]) -> Option<Self> {
        if let Some(hash) = crate::script::p2sh_hash(script_pubkey) {
            return Some(ScriptLock::P2sh(hash));
        }
        match crate::script::witness_program(script_pubkey) {
            Some(crate::script::WitnessProgram::ScriptHash(hash)) => Some(ScriptLock::P2wsh(hash)),
            _ => None,
        }
    }

    fn open(
        self,
        redeem_script: Option<Vec<u8>>,
        witness_script: Option<Vec<u8>>,
    ) -> Result<SpendScripts, super::RpcError> {
        let error = |message| super::RpcError::new(super::RPC_INVALID_PARAMETER, message);
        let p2wsh = |script: &[u8]| {
            let mut program = vec![crate::script::OP_0, 32];
            program.extend_from_slice(&sha256(script));
            assert_eq!(program.len(), P2WSH_SCRIPT_SIZE);
            program
        };
        if let (Some(redeem), Some(witness)) = (&redeem_script, &witness_script)
            && redeem != witness
            && *redeem != p2wsh(witness)
        {
            return Err(error("redeemScript does not correspond to witnessScript"));
        }
        let script = witness_script
            .or(redeem_script)
            .ok_or_else(|| error("Missing redeemScript/witnessScript"))?;
        let program = p2wsh(&script);
        match self {
            ScriptLock::P2sh(hash) if hash160(&script) == hash => Ok(SpendScripts {
                redeem: Some(script),
                witness: None,
            }),
            ScriptLock::P2sh(hash) if hash160(&program) == hash => Ok(SpendScripts {
                redeem: Some(program),
                witness: Some(script),
            }),
            ScriptLock::P2wsh(hash) if sha256(&script) == hash => Ok(SpendScripts {
                redeem: None,
                witness: Some(script),
            }),
            ScriptLock::P2sh(_) | ScriptLock::P2wsh(_) => Err(error(
                "redeemScript/witnessScript does not match scriptPubKey",
            )),
        }
    }
}

struct SigningKey {
    secret_key: secp256k1::SecretKey,
    public_key: Vec<u8>,
    is_compressed: bool,
}

struct SigningKeyStore {
    by_hash160: std::collections::HashMap<[u8; 20], SigningKey>,
    by_xonly: std::collections::HashMap<[u8; 32], secp256k1::Keypair>,
    by_taproot_output_key: std::collections::HashMap<[u8; 32], secp256k1::Keypair>,
    p2sh_p2wpkh_by_hash160: std::collections::HashMap<[u8; 20], Vec<u8>>,
}

impl SigningKeyStore {
    fn with_capacity(count: usize) -> Self {
        assert!(count <= crate::descriptor::DESCRIPTOR_KEYS_TOTAL_MAX);
        Self {
            by_hash160: std::collections::HashMap::with_capacity(count),
            by_xonly: std::collections::HashMap::with_capacity(count),
            by_taproot_output_key: std::collections::HashMap::with_capacity(2 * count),
            p2sh_p2wpkh_by_hash160: std::collections::HashMap::with_capacity(count),
        }
    }

    fn insert_key(&mut self, secret_key: secp256k1::SecretKey, compressed: bool) {
        let keypair = secp256k1::Keypair::from_secret_key(&secret_key);
        let point = keypair.public_key();
        let public_key = if compressed {
            point.serialize().to_vec()
        } else {
            point.serialize_uncompressed().to_vec()
        };
        let key_hash = hash160(&public_key);

        if self.by_hash160.contains_key(&key_hash) {
            return;
        }

        if compressed {
            let mut witness_program = Vec::with_capacity(P2WPKH_SCRIPT_SIZE);
            witness_program.push(crate::script::OP_0);
            witness_program.push(20);
            witness_program.extend_from_slice(&key_hash);
            self.p2sh_p2wpkh_by_hash160
                .insert(hash160(&witness_program), witness_program);

            let (internal_key, _) = keypair.x_only_public_key();
            let internal_bytes = internal_key.to_byte_array();
            self.by_xonly.insert(internal_bytes, keypair);
            let tweak = crate::script::taproot_key_path_tweak(internal_bytes);
            self.by_taproot_output_key.insert(internal_bytes, keypair);
            if let Ok(tweak) = secp256k1::Scalar::from_be_bytes(tweak)
                && let Ok(tweaked) = keypair.add_xonly_tweak(&tweak)
            {
                let (output_key, _) = tweaked.x_only_public_key();
                self.by_taproot_output_key
                    .insert(output_key.to_byte_array(), tweaked);
            }
        }

        self.by_hash160.insert(
            key_hash,
            SigningKey {
                secret_key,
                public_key,
                is_compressed: compressed,
            },
        );
    }

    fn from_keys(keys: &[super::signmessage::DecodedWifKey]) -> Self {
        let mut store = Self::with_capacity(keys.len());
        for key in keys {
            store.insert_key(key.secret_key, key.compressed);
        }
        store
    }

    fn from_derived_keys(keys: Vec<crate::descriptor::DerivedPrivateKey>) -> Self {
        let mut store = Self::with_capacity(keys.len());
        for key in keys {
            store.insert_key(key.secret_key, key.compressed);
        }
        store
    }

    fn taproot_key_path_keypair(
        &self,
        output_key: [u8; 32],
        internal_key: Option<[u8; 32]>,
        merkle_root: Option<[u8; 32]>,
    ) -> Option<secp256k1::Keypair> {
        let Some(internal) = internal_key else {
            return match merkle_root {
                Some(_) => None,
                None => self.by_taproot_output_key.get(&output_key).copied(),
            };
        };
        let keypair = self.by_xonly.get(&internal)?;
        let tweak_bytes = crate::descriptor::taproot_tweak_bytes(internal, merkle_root);
        let tweak = secp256k1::Scalar::from_be_bytes(tweak_bytes).ok()?;
        let tweaked = keypair.add_xonly_tweak(&tweak).ok()?;
        (tweaked.x_only_public_key().0.to_byte_array() == output_key).then_some(tweaked)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum EcdsaVersion {
    Legacy,
    WitnessV0,
}

struct EcdsaSigner<'a> {
    keys: &'a SigningKeyStore,
    spending: crate::transaction::SpendingInput<'a>,
    version: EcdsaVersion,
    script: &'a [u8],
    script_code: crate::script::bounded_script::BoundedScript<'a>,
    hash_type: SigningHashType,
    signatures: Vec<&'a [u8]>,
}

impl EcdsaVersion {
    fn digest(
        self,
        spending: crate::transaction::SpendingInput<'_>,
        script_code: crate::script::bounded_script::BoundedScript<'_>,
        hash_type: u8,
    ) -> [u8; 32] {
        let hash_type = u32::from(hash_type);
        match self {
            Self::Legacy => crate::script::legacy_signature_hash(spending, script_code, hash_type),
            Self::WitnessV0 => {
                crate::script::witness_v0_signature_hash(spending, script_code, hash_type)
            }
        }
    }
}

impl EcdsaSigner<'_> {
    fn digest(&self, hash_type: u8) -> [u8; 32] {
        self.version
            .digest(self.spending, self.script_code, hash_type)
    }

    fn sign(&self, key: &SigningKey) -> Option<Vec<u8>> {
        if self.version == EcdsaVersion::WitnessV0 && !key.is_compressed {
            return None;
        }
        let hash_type = self.hash_type.ecdsa_byte();
        let message = secp256k1::Message::from_digest(self.digest(hash_type));
        let mut signature = secp256k1::ecdsa::sign_low_r(message, &key.secret_key)
            .serialize_der()
            .to_vec();
        signature.push(hash_type);
        Some(signature)
    }

    fn signature_of(&self, public_key: &[u8]) -> Option<Vec<u8>> {
        let is_present = |signature: &&&[u8]| {
            crate::script::is_ecdsa_signature_of(signature, public_key, |hash_type| {
                self.digest(hash_type)
            })
        };
        if let Some(signature) = self.signatures.iter().find(is_present) {
            return Some(signature.to_vec());
        }
        self.sign(self.keys.by_hash160.get(&hash160(public_key))?)
    }

    fn satisfy(&self) -> Option<Vec<Vec<u8>>> {
        match ScriptTemplate::parse(self.script)? {
            ScriptTemplate::P2pkh(hash) => {
                let key = self.keys.by_hash160.get(&hash)?;
                Some(vec![self.sign(key)?, key.public_key.clone()])
            }
            ScriptTemplate::P2pk(public_key) => Some(vec![self.signature_of(public_key)?]),
            ScriptTemplate::Multisig {
                required,
                keys: public_keys,
            } => Some(multisig_stack(required, public_keys, |key| {
                self.signature_of(key)
            })),
        }
    }
}

fn multisig_stack(
    required: std::num::NonZeroUsize,
    keys: Vec<&[u8]>,
    signature_of: impl FnMut(&[u8]) -> Option<Vec<u8>>,
) -> Vec<Vec<u8>> {
    assert!(required.get() <= keys.len());
    assert!(keys.len() <= crate::script::MULTISIG_PUBKEYS_COUNT_MAX);
    let mut stack = Vec::with_capacity(required.get() + 1);
    stack.push(Vec::new());
    stack.extend(
        keys.into_iter()
            .filter_map(signature_of)
            .take(required.get()),
    );
    stack.resize(required.get() + 1, Vec::new());
    stack
}

fn script_pushes(mut script: &[u8]) -> impl Iterator<Item = &[u8]> {
    std::iter::from_fn(move || crate::script::next_op(&mut script).map(|(_, data)| data))
}

fn signature_candidates<'a>(items: impl Iterator<Item = &'a [u8]>) -> Vec<&'a [u8]> {
    const SIGNATURE_SIZE_MAX: usize = 73;
    items
        .filter(|item| !item.is_empty() && item.len() <= SIGNATURE_SIZE_MAX)
        .take(crate::script::MULTISIG_PUBKEYS_COUNT_MAX)
        .collect()
}

struct InputSignature {
    script_sig: Vec<u8>,
    witness: crate::transaction::Witness,
}

#[derive(Clone, Copy)]
enum TaprootPrevouts<'a> {
    Complete,
    MissingPrevout,
    MissingAmount(&'a PrevoutInfo),
}

impl<'a> TaprootPrevouts<'a> {
    fn from_outputs(
        outputs: &[Option<(&'a PrevoutInfo, crate::transaction::SpendableOutput)>],
    ) -> Self {
        assert!(!outputs.is_empty());
        assert!(outputs.len() <= crate::transaction::TX_INPUTS_COUNT_MAX);
        let mut state = Self::Complete;
        for output in outputs {
            let Some((info, _)) = output else {
                return Self::MissingPrevout;
            };
            if matches!(state, Self::Complete) && info.amount.is_none() {
                state = Self::MissingAmount(info);
            }
        }
        state
    }
}

struct InputSigner<'a> {
    keys: &'a SigningKeyStore,
    spending: crate::transaction::SpendingInput<'a>,
    input: &'a crate::transaction::TxIn,
    prevout: &'a PrevoutInfo,
    hash_type: SigningHashType,
    taproot_prevouts: TaprootPrevouts<'a>,
}

impl InputSigner<'_> {
    fn satisfy(&self, version: EcdsaVersion, script: &[u8]) -> Option<Vec<Vec<u8>>> {
        let signatures = match version {
            EcdsaVersion::Legacy => signature_candidates(script_pushes(&self.input.script_sig)),
            EcdsaVersion::WitnessV0 => signature_candidates(self.input.witness.items()),
        };
        EcdsaSigner {
            keys: self.keys,
            spending: self.spending,
            version,
            script,
            script_code: crate::script::bounded_script::BoundedScript::new(script).ok()?,
            hash_type: self.hash_type,
            signatures,
        }
        .satisfy()
    }

    fn sign_taproot(
        &self,
        output_key: [u8; 32],
    ) -> Result<Option<InputSignature>, super::RpcError> {
        let Some(keypair) = self.keys.by_taproot_output_key.get(&output_key) else {
            return Ok(None);
        };
        let Some(amount) = self.prevout.amount else {
            return Err(missing_amount_error(self.prevout));
        };
        assert_eq!(self.spending.spent_output().value(), amount);
        if !self.hash_type.anyone_can_pay() {
            match self.taproot_prevouts {
                TaprootPrevouts::Complete => {}
                TaprootPrevouts::MissingPrevout => return Ok(None),
                TaprootPrevouts::MissingAmount(missing) => {
                    return Err(missing_amount_error(missing));
                }
            }
        }
        let hash_type = self.hash_type.schnorr_byte();
        let schnorr_hash_type = crate::script::SchnorrHashType::from_byte(hash_type)
            .expect("each signing hash type has a valid Schnorr encoding");
        let digest = crate::script::schnorr_signature_hash(
            self.spending,
            schnorr_hash_type,
            crate::script::SchnorrSpend::KeyPath,
            None,
        )
        .expect("SINGLE without a corresponding output was excluded before signing");
        let mut signature = keypair
            .sign_schnorr_no_aux_rand(&digest)
            .to_byte_array()
            .to_vec();
        if self.hash_type != SigningHashType::Default {
            signature.push(hash_type);
        }
        Ok(Some(InputSignature {
            script_sig: Vec::new(),
            witness: build_witness(&[signature]),
        }))
    }

    fn redeem_script(&self, hash: [u8; 20]) -> Option<&[u8]> {
        let known = self
            .prevout
            .scripts
            .redeem
            .as_deref()
            .or_else(|| script_pushes(&self.input.script_sig).last())
            .filter(|script| hash160(script) == hash);
        known.or_else(|| {
            self.keys
                .p2sh_p2wpkh_by_hash160
                .get(&hash)
                .map(Vec::as_slice)
        })
    }

    fn witness_script(&self, hash: [u8; 32]) -> Option<&[u8]> {
        self.prevout
            .scripts
            .witness
            .as_deref()
            .or_else(|| self.input.witness.items().last())
            .filter(|script| sha256(script) == hash)
    }

    fn sign(&self) -> Result<Option<InputSignature>, super::RpcError> {
        use crate::script::WitnessProgram;
        assert_eq!(
            self.spending.input().previous_output().outpoint(),
            self.input.previous_output
        );
        let outputs_count = self.spending.transaction().outputs().len().get();
        if self.hash_type.signs_single_output() && self.spending.index() >= outputs_count {
            return Ok(None);
        }
        if let Some(WitnessProgram::Taproot(output_key)) =
            crate::script::witness_program(&self.prevout.script_pubkey)
        {
            return self.sign_taproot(output_key);
        }
        Ok(self.sign_ecdsa())
    }

    fn sign_ecdsa(&self) -> Option<InputSignature> {
        use crate::script::WitnessProgram;
        let script_pubkey = self.prevout.script_pubkey.as_slice();
        let redeem_script = match crate::script::p2sh_hash(script_pubkey) {
            Some(hash) => Some(self.redeem_script(hash)?),
            None => None,
        };
        let script = redeem_script.unwrap_or(script_pubkey);
        let (mut pushes, witness) = match crate::script::witness_program(script) {
            None => (self.satisfy(EcdsaVersion::Legacy, script)?, Vec::new()),
            Some(WitnessProgram::KeyHash(hash)) => {
                let script_code = crate::script::p2wpkh_script_code(hash);
                (
                    Vec::new(),
                    self.satisfy(EcdsaVersion::WitnessV0, &script_code)?,
                )
            }
            Some(WitnessProgram::ScriptHash(hash)) => {
                let witness_script = self.witness_script(hash)?;
                let mut stack = self.satisfy(EcdsaVersion::WitnessV0, witness_script)?;
                stack.push(witness_script.to_vec());
                (Vec::new(), stack)
            }
            Some(WitnessProgram::Taproot(_)) => {
                assert!(redeem_script.is_some());
                return None;
            }
            Some(WitnessProgram::Upgradable | WitnessProgram::WrongLength) => return None,
        };
        pushes.extend(redeem_script.map(<[u8]>::to_vec));
        Some(InputSignature {
            script_sig: encode_script_sig_from_pushes(&pushes),
            witness: if witness.is_empty() {
                crate::transaction::Witness::default()
            } else {
                build_witness(&witness)
            },
        })
    }
}

enum RawTransactionCombination {
    WithoutInputs(String),
    Spending(Vec<crate::transaction::CheckedRegularTransaction>),
}

fn combine_missing_input() -> super::RpcError {
    super::RpcError::new(super::RPC_VERIFY_ERROR, "Input not found or already spent")
}

fn decode_matching_raw_transactions(
    txs_value: Option<&crate::json::Value>,
) -> Result<RawTransactionCombination, super::RpcError> {
    let hexes = require_string_array_param(txs_value, "txs")?;
    let mut decoded = Vec::with_capacity(hexes.len());
    for hex in &hexes {
        if hex.len() > super::BODY_LENGTH_MAX {
            return Err(deserialization_error("TX decode failed: hex too large"));
        }
        let raw = super::hex_bytes(hex).ok_or_else(|| deserialization_error("TX decode failed"))?;
        let hashed = super::decode_transaction_with_mode(&raw, None)
            .ok_or_else(|| deserialization_error("TX decode failed"))?;
        decoded.push(hashed);
    }
    assert!(!decoded.is_empty());
    assert!(decoded.len() <= PSBT_ARRAY_ITEMS_MAX);
    let first = decoded[0].transaction();
    let input_id = |input: &crate::transaction::TxIn| (input.previous_output, input.sequence);
    for variant in &decoded[1..] {
        let tx = variant.transaction();
        if tx.version() != first.version()
            || tx.lock_time() != first.lock_time()
            || tx.outputs() != first.outputs()
            || !tx
                .inputs()
                .iter()
                .map(input_id)
                .eq(first.inputs().iter().map(input_id))
        {
            return Err(super::RpcError::new(
                super::RPC_INVALID_PARAMETER,
                "Transactions do not match",
            ));
        }
    }
    if first.inputs().is_empty() {
        let mut raw = Vec::new();
        first.encode(&mut raw);
        return Ok(RawTransactionCombination::WithoutInputs(hex_lower(&raw)));
    }
    if first
        .inputs()
        .iter()
        .any(|input| input.previous_output.is_null())
    {
        return Err(combine_missing_input());
    }
    let mut seen = std::collections::HashSet::new();
    let mut variants = Vec::with_capacity(decoded.len());
    for hashed in decoded {
        let checked = hashed.into_checked_regular(&mut seen).map_err(|reason| {
            super::RpcError::new(
                super::RPC_INVALID_PARAMETER,
                format!("Transaction cannot be combined: {reason}"),
            )
        })?;
        variants.push(checked);
    }
    Ok(RawTransactionCombination::Spending(variants))
}

struct SignatureCandidate<'a> {
    bytes: &'a [u8],
    signature: secp256k1::ecdsa::Signature,
    message: secp256k1::Message,
}

fn pool_signature_candidates<'a>(
    variants: &'a [crate::transaction::PrecomputedTransactionData<'_>],
    spending: crate::transaction::SpendingInput<'_>,
    version: EcdsaVersion,
    script: crate::script::bounded_script::BoundedScript<'_>,
) -> Vec<SignatureCandidate<'a>> {
    assert!(!variants.is_empty());
    assert!(variants.len() <= PSBT_ARRAY_ITEMS_MAX);
    let mut messages = BTreeMap::new();
    let mut seen = BTreeSet::new();
    let mut candidates = Vec::new();
    for variant in variants {
        let input = variant.spending_input_at(spending.index()).input();
        let mut add = |bytes: &'a [u8]| {
            let Some((signature, hash_type)) = crate::script::standard_ecdsa_signature(bytes)
            else {
                return false;
            };
            if seen.insert(bytes) {
                let message = *messages.entry(hash_type).or_insert_with(|| {
                    secp256k1::Message::from_digest(version.digest(spending, script, hash_type))
                });
                candidates.push(SignatureCandidate {
                    bytes,
                    signature,
                    message,
                });
            }
            candidates.len() == COMBINE_SIGNATURE_CANDIDATES_MAX
        };
        let full = match version {
            EcdsaVersion::Legacy => script_pushes(input.script_sig()).any(&mut add),
            EcdsaVersion::WitnessV0 => input.witness().items().into_iter().any(&mut add),
        };
        if full {
            break;
        }
    }
    assert_eq!(seen.len(), candidates.len());
    assert!(candidates.len() <= COMBINE_SIGNATURE_CANDIDATES_MAX);
    candidates
}

fn combine_partial_input(
    spending: crate::transaction::SpendingInput<'_>,
    variants: &[crate::transaction::PrecomputedTransactionData<'_>],
) -> Option<InputSignature> {
    let index = spending.index();
    let inputs = || {
        variants
            .iter()
            .map(|variant| variant.spending_input_at(index).input())
    };
    let script_pubkey = spending.spent_output().script_pubkey().as_slice();
    let redeem_script = match crate::script::p2sh_hash(script_pubkey) {
        Some(hash) => Some(
            inputs()
                .find_map(|input| {
                    script_pushes(input.script_sig())
                        .last()
                        .filter(|script| hash160(script) == hash)
                        .map(<[u8]>::to_vec)
                })
                .or_else(|| {
                    inputs().find_map(|input| {
                        let witness_script = input.witness().items().pop()?;
                        let mut program = vec![crate::script::OP_0, 32];
                        program.extend_from_slice(&sha256(witness_script));
                        (hash160(&program) == hash).then_some(program)
                    })
                })?,
        ),
        None => None,
    };
    let effective_script = redeem_script.as_deref().unwrap_or(script_pubkey);
    let (version, script) = match crate::script::witness_program(effective_script) {
        None => (EcdsaVersion::Legacy, effective_script),
        Some(crate::script::WitnessProgram::ScriptHash(hash)) => {
            let witness_script = inputs().find_map(|input| {
                input
                    .witness()
                    .items()
                    .pop()
                    .filter(|script| sha256(script) == hash)
            })?;
            (EcdsaVersion::WitnessV0, witness_script)
        }
        Some(_) => return None,
    };
    let template = ScriptTemplate::parse(script)?;
    let script_code = crate::script::bounded_script::BoundedScript::new(script).ok()?;
    let candidates = pool_signature_candidates(variants, spending, version, script_code);
    let signature_of = |key: &[u8]| {
        let key = secp256k1::PublicKey::from_slice(key).ok()?;
        candidates
            .iter()
            .find(|candidate| {
                secp256k1::ecdsa::verify(&candidate.signature, candidate.message, &key).is_ok()
            })
            .map(|candidate| candidate.bytes.to_vec())
    };
    let mut stack = match template {
        ScriptTemplate::P2pkh(_) => return None,
        ScriptTemplate::P2pk(key) => vec![signature_of(key)?],
        ScriptTemplate::Multisig { required, keys } => {
            let stack = multisig_stack(required, keys, signature_of);
            if stack[1].is_empty() {
                return None;
            }
            stack
        }
    };
    let witness = match version {
        EcdsaVersion::Legacy => crate::transaction::Witness::default(),
        EcdsaVersion::WitnessV0 => {
            stack.push(script.to_vec());
            let witness = build_witness(&stack);
            stack.clear();
            witness
        }
    };
    stack.extend(redeem_script);
    Some(InputSignature {
        script_sig: encode_script_sig_from_pushes(&stack),
        witness,
    })
}

fn combine_raw_transactions(
    transactions: Vec<crate::transaction::CheckedRegularTransaction>,
    spent_outputs: Vec<crate::transaction::SpendableOutput>,
) -> Result<crate::json::Value, super::RpcError> {
    assert!(!transactions.is_empty());
    assert!(!spent_outputs.is_empty());
    let variants: Vec<_> = transactions
        .iter()
        .map(|transaction| {
            assert_eq!(transaction.inputs_count().get(), spent_outputs.len());
            let mut outputs = spent_outputs.iter();
            transaction
                .resolve_inputs(|_| outputs.next())
                .expect("matching transactions have one spent output per input")
                .precompute(|output| output)
        })
        .collect();
    let combined_inputs: Vec<_> = variants[0]
        .spending_inputs()
        .map(|spending| combine_input(spending, &variants))
        .collect();
    assert_eq!(combined_inputs.len(), spent_outputs.len());
    let first = transactions[0].to_transaction();
    let combined = build_transaction(
        first.version(),
        combined_inputs,
        first.outputs().to_vec(),
        first.lock_time().to_u32(),
    )?;
    let mut raw = Vec::new();
    combined.encode(&mut raw);
    Ok(crate::json::Value::String(hex_lower(&raw)))
}

fn combine_input(
    spending: crate::transaction::SpendingInput<'_>,
    variants: &[crate::transaction::PrecomputedTransactionData<'_>],
) -> crate::transaction::TxIn {
    let spends = || {
        variants
            .iter()
            .map(|variant| variant.spending_input_at(spending.index()))
    };
    let complete = spends().find(|spend| {
        crate::script::verify_script(*spend, crate::script::ScriptFlags::STANDARD).is_ok()
    });
    if let Some(complete) = complete {
        return complete.input().to_tx_in();
    }
    let signed = spends()
        .map(crate::transaction::SpendingInput::input)
        .find(|input| !input.script_sig().is_empty() || !input.witness().is_empty());
    let Some(signed) = signed else {
        return spending.input().to_tx_in();
    };
    match combine_partial_input(spending, variants) {
        Some(signature) => crate::transaction::TxIn {
            previous_output: signed.previous_output().outpoint(),
            sequence: signed.sequence(),
            script_sig: signature.script_sig,
            witness: signature.witness,
        },
        None => signed.to_tx_in(),
    }
}

fn spendable_output(info: &PrevoutInfo) -> Option<crate::transaction::SpendableOutput> {
    let script = crate::transaction::SpendableScript::from_slice(&info.script_pubkey)?;
    let amount = info.amount.unwrap_or(crate::transaction::Amount::MAX);
    Some(crate::transaction::SpendableOutput::new(amount, script))
}

fn check_transaction_to_sign(
    tx: crate::transaction::Transaction,
) -> Result<crate::transaction::CheckedRegularTransaction, super::RpcError> {
    let error = |reason: String| {
        super::RpcError::new(
            super::RPC_INVALID_PARAMETER,
            format!("Transaction cannot be signed: {reason}"),
        )
    };
    if tx.coinbase_input().is_some() {
        return Err(error(String::from("it is a coinbase transaction")));
    }
    crate::transaction::HashedTransaction::new(tx)
        .into_checked_regular(&mut std::collections::HashSet::new())
        .map_err(|reason| error(reason.to_string()))
}

fn signing_error_text(error: &crate::script::ScriptError) -> String {
    match error {
        crate::script::ScriptError::InvalidStackOperation => {
            String::from("Unable to sign input, invalid stack size (possibly missing key)")
        }
        crate::script::ScriptError::SigNullFail => String::from(
            "CHECK(MULTI)SIG failing with non-zero signature (possibly need more signatures)",
        ),
        other => other.to_string(),
    }
}

fn input_error_json(input: &crate::transaction::TxIn, message: String) -> crate::json::Value {
    let witness = input
        .witness
        .items()
        .map(|item| crate::json::Value::String(hex_lower(item)))
        .collect();
    let txid = crate::chain::hash_display(input.previous_output.txid).to_string();
    super::object([
        ("txid", crate::json::Value::String(txid)),
        (
            "vout",
            crate::json::Value::unsigned(u64::from(input.previous_output.vout)),
        ),
        ("witness", crate::json::Value::Array(witness)),
        (
            "scriptSig",
            crate::json::Value::String(hex_lower(&input.script_sig)),
        ),
        (
            "sequence",
            crate::json::Value::unsigned(u64::from(input.sequence)),
        ),
        ("error", crate::json::Value::String(message)),
    ])
}

fn missing_amount_error(prevout: &PrevoutInfo) -> super::RpcError {
    let mut script_hex = hex_lower(&prevout.script_pubkey);
    script_hex.truncate(30);
    super::RpcError::new(
        super::RPC_TYPE_ERROR,
        format!("Missing amount for CTxOut(nValue=21000000.00000000, scriptPubKey={script_hex})"),
    )
}

fn sign_transaction_json(
    tx: &crate::transaction::Transaction,
    privkeys: &[super::signmessage::DecodedWifKey],
    prevouts: &std::collections::HashMap<crate::transaction::OutPoint, PrevoutInfo>,
    hash_type: SigningHashType,
) -> Result<crate::json::Value, super::RpcError> {
    let keys = SigningKeyStore::from_keys(privkeys);
    let mut inputs = tx.inputs().to_vec();
    let known: Vec<Option<(&PrevoutInfo, crate::transaction::SpendableOutput)>> = inputs
        .iter()
        .map(|input| {
            let info = prevouts.get(&input.previous_output)?;
            Some((info, spendable_output(info)?))
        })
        .collect();
    let unknown_output = crate::transaction::SpendableOutput::new(
        crate::transaction::Amount::ZERO,
        crate::transaction::SpendableScript::from_slice(&[]).expect("empty script is spendable"),
    );
    let spent_outputs = || {
        known
            .iter()
            .map(|known| known.as_ref().map_or(&unknown_output, |(_, output)| output))
    };

    let checked = check_transaction_to_sign(tx.clone())?;
    let taproot_prevouts = TaprootPrevouts::from_outputs(&known);
    let mut outputs = spent_outputs();
    let precomputed = checked
        .resolve_inputs(|_| outputs.next())
        .expect("each input has a spent output")
        .precompute(|output| output);
    for (index, input) in inputs.iter_mut().enumerate() {
        let Some((prevout, _)) = &known[index] else {
            continue;
        };
        let spending = precomputed.spending_input_at(index);
        let is_signed =
            crate::script::verify_script(spending, crate::script::ScriptFlags::STANDARD).is_ok();
        let signer = InputSigner {
            keys: &keys,
            spending,
            input,
            prevout,
            hash_type,
            taproot_prevouts,
        };
        if !is_signed && let Some(signature) = signer.sign()? {
            input.script_sig = signature.script_sig;
            input.witness = signature.witness;
        }
        if prevout.amount.is_none() && !input.witness.is_empty() {
            return Err(missing_amount_error(prevout));
        }
    }

    let signed_tx = build_transaction(
        tx.version(),
        inputs,
        tx.outputs().to_vec(),
        tx.lock_time().to_u32(),
    )?;
    let checked = check_transaction_to_sign(signed_tx.clone())?;
    let mut outputs = spent_outputs();
    let precomputed = checked
        .resolve_inputs(|_| outputs.next())
        .expect("each input has a spent output")
        .precompute(|output| output);
    let mut errors = Vec::new();
    for (index, input) in signed_tx.inputs().iter().enumerate() {
        let result = if known[index].is_some() {
            crate::script::verify_script(
                precomputed.spending_input_at(index),
                crate::script::ScriptFlags::STANDARD,
            )
            .map_err(|error| signing_error_text(&error))
        } else if prevouts.contains_key(&input.previous_output) {
            Err(String::from("Previous output cannot be spent"))
        } else {
            Err(String::from("Input not found or already spent"))
        };
        if let Err(message) = result {
            errors.push(input_error_json(input, message));
        }
    }

    let mut raw = Vec::new();
    signed_tx.encode(&mut raw);
    let mut fields = vec![
        (
            String::from("hex"),
            crate::json::Value::String(hex_lower(&raw)),
        ),
        (
            String::from("complete"),
            crate::json::Value::Bool(errors.is_empty()),
        ),
    ];
    if !errors.is_empty() {
        fields.push((String::from("errors"), crate::json::Value::Array(errors)));
    }
    Ok(crate::json::Value::Object(fields))
}

fn merge_tap_bip32_deriv(
    map: &mut std::collections::BTreeMap<[u8; 32], TapKeyOrigin>,
    xonly: [u8; 32],
    leaf_hashes: &[[u8; 32]],
    origin: &crate::descriptor::KeyOriginInfo,
) {
    match map.entry(xonly) {
        std::collections::btree_map::Entry::Vacant(slot) => {
            assert!(leaf_hashes.len() <= PSBT_MAP_ENTRIES_MAX);
            slot.insert(TapKeyOrigin {
                leaf_hashes: leaf_hashes.to_vec(),
                origin: KeyOrigin {
                    fingerprint: origin.fingerprint,
                    path: origin.path.clone(),
                },
            });
        }
        std::collections::btree_map::Entry::Occupied(mut slot) => {
            let existing = slot.get_mut();
            if existing.origin.fingerprint == origin.fingerprint
                && existing.origin.path == origin.path
            {
                for leaf_hash in leaf_hashes {
                    if !existing.leaf_hashes.contains(leaf_hash)
                        && existing.leaf_hashes.len() < PSBT_MAP_ENTRIES_MAX
                    {
                        existing.leaf_hashes.push(*leaf_hash);
                    }
                }
            }
        }
    }
}

fn extract_final_transaction(psbt: &Psbt) -> Result<String, super::RpcError> {
    assert_eq!(psbt.inputs.len(), psbt.unsigned_tx.inputs().len());
    assert!(psbt.inputs.iter().all(PsbtInput::is_final));
    let mut final_inputs = Vec::with_capacity(psbt.inputs.len());
    for (txin, psbt_in) in psbt.unsigned_tx.inputs().iter().zip(&psbt.inputs) {
        final_inputs.push(crate::transaction::TxIn {
            previous_output: txin.previous_output,
            script_sig: psbt_in.final_script_sig.clone().unwrap_or_default(),
            sequence: txin.sequence,
            witness: psbt_in.final_script_witness.clone().unwrap_or_default(),
        });
    }
    let final_tx = build_transaction(
        psbt.unsigned_tx.version(),
        final_inputs,
        psbt.unsigned_tx.outputs().to_vec(),
        psbt.unsigned_tx.lock_time().to_u32(),
    )?;
    let mut raw = Vec::new();
    final_tx.encode(&mut raw);
    Ok(hex_lower(&raw))
}

fn sign_psbt_ecdsa_script(
    partial_sigs: &mut BTreeMap<PubKeyBytes, Vec<u8>>,
    keys: &SigningKeyStore,
    spending: crate::transaction::SpendingInput<'_>,
    version: EcdsaVersion,
    script: &[u8],
    hash_type: SigningHashType,
) {
    let Ok(script_code) = crate::script::bounded_script::BoundedScript::new(script) else {
        return;
    };
    let signer = EcdsaSigner {
        keys,
        spending,
        version,
        script,
        script_code,
        hash_type,
        signatures: Vec::new(),
    };

    let mut sign_for_key = |key: &SigningKey| {
        let pubkey = PubKeyBytes::from_slice(&key.public_key)
            .expect("signing keys contain a serialized public key");
        if let std::collections::btree_map::Entry::Vacant(slot) = partial_sigs.entry(pubkey)
            && let Some(signature) = signer.sign(key)
        {
            assert_eq!(signature.last(), Some(&hash_type.ecdsa_byte()));
            slot.insert(signature);
        }
    };

    let mut sign_public_key = |public_key: &[u8]| {
        if let Some(key) = keys.by_hash160.get(&hash160(public_key))
            && key.public_key == public_key
        {
            sign_for_key(key);
        }
    };
    match ScriptTemplate::parse(script) {
        Some(ScriptTemplate::P2pkh(hash)) => {
            if let Some(key) = keys.by_hash160.get(&hash) {
                sign_for_key(key);
            }
        }
        Some(ScriptTemplate::P2pk(key)) => {
            sign_public_key(key);
        }
        Some(ScriptTemplate::Multisig { keys, .. }) => keys.into_iter().for_each(sign_public_key),
        None => {}
    }
}

fn sign_psbt_taproot_input(
    psbt_in: &mut PsbtInput,
    keys: &SigningKeyStore,
    spending: crate::transaction::SpendingInput<'_>,
    output_key: [u8; 32],
    hash_type: SigningHashType,
    spent_outputs_known: bool,
) {
    if !spent_outputs_known && !hash_type.anyone_can_pay() {
        return;
    }
    let hash_type_byte = hash_type.schnorr_byte();
    let schnorr_hash_type = crate::script::SchnorrHashType::from_byte(hash_type_byte)
        .expect("each signing hash type has a valid Schnorr encoding");

    if psbt_in.tap_key_sig.is_none()
        && let Some(keypair) = keys.taproot_key_path_keypair(
            output_key,
            psbt_in.tap_internal_key,
            psbt_in.tap_merkle_root,
        )
        && let Some(digest) = crate::script::schnorr_signature_hash(
            spending,
            schnorr_hash_type,
            crate::script::SchnorrSpend::KeyPath,
            None,
        )
    {
        let mut signature = keypair
            .sign_schnorr_no_aux_rand(&digest)
            .to_byte_array()
            .to_vec();
        if hash_type != SigningHashType::Default {
            signature.push(hash_type_byte);
        }
        assert!(is_valid_schnorr_sig(&signature));
        psbt_in.tap_key_sig = Some(signature);
    }

    for (control_block, (script, leaf_version)) in &psbt_in.tap_leaf_scripts {
        let TaprootLeafKind::Standard {
            tapleaf_hash,
            template,
        } = classify_taproot_leaf(control_block, script, *leaf_version, output_key)
        else {
            continue;
        };
        let leaf_keys: Vec<[u8; 32]> = match template {
            TapscriptTemplate::SingleKey(pk) => vec![pk],
            TapscriptTemplate::CheckSigVerifyChain(pks) => pks,
            TapscriptTemplate::CheckSigAddThreshold { keys: pks, .. } => pks,
        };
        for xonly in leaf_keys {
            let std::collections::btree_map::Entry::Vacant(slot) =
                psbt_in.tap_script_sigs.entry((xonly, tapleaf_hash))
            else {
                continue;
            };
            let Some(keypair) = keys.by_xonly.get(&xonly) else {
                continue;
            };
            let mut output_hash = None;
            let Some(digest) = crate::script::schnorr_signature_hash(
                spending,
                schnorr_hash_type,
                crate::script::SchnorrSpend::Tapscript {
                    tapleaf_hash,
                    codeseparator_position: u32::MAX,
                    output_hash: &mut output_hash,
                },
                None,
            ) else {
                continue;
            };
            let mut signature = keypair
                .sign_schnorr_no_aux_rand(&digest)
                .to_byte_array()
                .to_vec();
            if hash_type != SigningHashType::Default {
                signature.push(hash_type_byte);
            }
            assert!(is_valid_schnorr_sig(&signature));
            slot.insert(signature);
        }
    }
}

fn sign_psbt_inputs(
    psbt: &mut Psbt,
    keys: &SigningKeyStore,
    hash_type: SigningHashType,
) -> Result<(), super::RpcError> {
    use crate::script::WitnessProgram;
    assert_eq!(psbt.inputs.len(), psbt.unsigned_tx.inputs().len());
    assert!(psbt.inputs.len() <= crate::transaction::TX_INPUTS_COUNT_MAX);

    let known: Vec<Option<crate::transaction::SpendableOutput>> = psbt
        .unsigned_tx
        .inputs()
        .iter()
        .zip(&psbt.inputs)
        .map(|(txin, psbt_in)| {
            let prevout = psbt_in.prevout(txin.previous_output.vout)?;
            let script = crate::transaction::SpendableScript::from_slice(&prevout.script_pubkey)?;
            Some(crate::transaction::SpendableOutput::new(
                prevout.value,
                script,
            ))
        })
        .collect();
    let spent_outputs_known = known.iter().all(Option::is_some);
    let unknown_output = crate::transaction::SpendableOutput::new(
        crate::transaction::Amount::ZERO,
        crate::transaction::SpendableScript::from_slice(&[]).expect("empty script is spendable"),
    );

    let checked = check_transaction_to_sign(psbt.unsigned_tx.clone())?;
    let mut outputs = known
        .iter()
        .map(|item| item.as_ref().unwrap_or(&unknown_output));
    let precomputed = checked
        .resolve_inputs(|_| outputs.next())
        .expect("each input has a spent output")
        .precompute(|output| output);
    let outputs_count = psbt.unsigned_tx.outputs().len();

    for (index, (input, prevout)) in psbt.inputs.iter_mut().zip(&known).enumerate() {
        if input.is_final() {
            continue;
        }
        let Some(prevout) = prevout else {
            continue;
        };
        let spending = precomputed.spending_input_at(index);
        assert_eq!(spending.spent_output(), prevout);
        let script_pubkey = prevout.script_pubkey().as_slice();
        let program = crate::script::witness_program(script_pubkey);
        hash_type
            .apply_to_psbt_input(input, matches!(program, Some(WitnessProgram::Taproot(_))))?;
        if hash_type.signs_single_output() && index >= outputs_count {
            continue;
        }
        if keys.by_hash160.is_empty() {
            continue;
        }

        let (script, program) = match (
            crate::script::p2sh_hash(script_pubkey),
            input.redeem_script.as_deref(),
        ) {
            (Some(hash), Some(redeem)) if hash160(redeem) == hash => {
                (redeem, crate::script::witness_program(redeem))
            }
            (None, None) => (script_pubkey, program),
            _ => continue,
        };
        let script_code;
        let (version, script) = match (program, input.witness_script.as_deref()) {
            (None, None) if input.non_witness_utxo.is_some() => (EcdsaVersion::Legacy, script),
            (Some(WitnessProgram::KeyHash(hash)), None) => {
                script_code = crate::script::p2wpkh_script_code(hash);
                (EcdsaVersion::WitnessV0, script_code.as_slice())
            }
            (Some(WitnessProgram::ScriptHash(hash)), Some(witness)) if sha256(witness) == hash => {
                (EcdsaVersion::WitnessV0, witness)
            }
            (Some(WitnessProgram::Taproot(output_key)), None) if input.redeem_script.is_none() => {
                sign_psbt_taproot_input(
                    input,
                    keys,
                    spending,
                    output_key,
                    hash_type,
                    spent_outputs_known,
                );
                continue;
            }
            _ => continue,
        };
        sign_psbt_ecdsa_script(
            &mut input.partial_sigs,
            keys,
            spending,
            version,
            script,
            hash_type,
        );
    }
    Ok(())
}

#[derive(Clone, Copy)]
enum PsbtUpdate {
    UpdateOnly,
    Sign { bip32derivs: bool },
}

impl PsbtUpdate {
    fn account_map(
        self,
        bytes: &mut Vec<u8>,
        encode: impl FnOnce(&mut Vec<u8>),
    ) -> Result<(), super::RpcError> {
        if matches!(self, Self::Sign { .. }) {
            encode(bytes);
            if bytes.len() > super::BODY_LENGTH_MAX {
                return Err(deserialization_error("Processed PSBT too large"));
            }
        }
        Ok(())
    }
}

fn descriptor_map(
    expanded: Vec<crate::descriptor::ExpandedScript>,
) -> std::collections::HashMap<Vec<u8>, crate::descriptor::ExpandedScript> {
    assert!(expanded.len() <= crate::descriptor::DESCRIPTOR_SCRIPTS_TOTAL_MAX);
    let mut map = std::collections::HashMap::with_capacity(expanded.len());
    for script in expanded {
        match map.entry(script.script_pubkey.clone()) {
            std::collections::hash_map::Entry::Vacant(entry) => {
                entry.insert(script);
            }
            std::collections::hash_map::Entry::Occupied(mut entry) => {
                entry.get_mut().merge_solving_data(script);
            }
        }
    }
    map
}

fn apply_descriptor_to_input(
    psbt_in: &mut PsbtInput,
    expanded: &crate::descriptor::ExpandedScript,
    include_bip32_derivs: bool,
) {
    if psbt_in.redeem_script.is_none() {
        psbt_in.redeem_script = expanded.redeem_script.clone();
    }
    if psbt_in.witness_script.is_none() {
        psbt_in.witness_script = expanded.witness_script.clone();
    }
    if include_bip32_derivs {
        for (pk_bytes, origin) in &expanded.bip32_derivations {
            if let Some(key) = PubKeyBytes::from_slice(pk_bytes) {
                psbt_in
                    .bip32_derivs
                    .entry(key)
                    .or_insert_with(|| KeyOrigin {
                        fingerprint: origin.fingerprint,
                        path: origin.path.clone(),
                    });
            }
        }
    }
    if psbt_in.tap_internal_key.is_none() {
        psbt_in.tap_internal_key = expanded.tap_internal_key;
    }
    if psbt_in.tap_merkle_root.is_none() {
        psbt_in.tap_merkle_root = expanded.tap_merkle_root;
    }
    for (control_block, script, leaf_version) in &expanded.tap_leaf_scripts {
        assert!(is_valid_taproot_control_block(control_block));
        assert_eq!(leaf_version & 1, 0);
        psbt_in
            .tap_leaf_scripts
            .entry(control_block.clone())
            .or_insert_with(|| (script.clone(), *leaf_version));
    }
    if include_bip32_derivs {
        for (xonly, leaf_hashes, origin) in &expanded.tap_bip32_derivations {
            merge_tap_bip32_deriv(&mut psbt_in.tap_bip32_derivs, *xonly, leaf_hashes, origin);
        }
    }
}

fn apply_descriptor_to_output(
    psbt_out: &mut PsbtOutput,
    expanded: &crate::descriptor::ExpandedScript,
    include_bip32_derivs: bool,
) {
    if psbt_out.redeem_script.is_none() {
        psbt_out.redeem_script = expanded.redeem_script.clone();
    }
    if psbt_out.witness_script.is_none() {
        psbt_out.witness_script = expanded.witness_script.clone();
    }
    if include_bip32_derivs {
        for (pk_bytes, origin) in &expanded.bip32_derivations {
            if let Some(key) = PubKeyBytes::from_slice(pk_bytes) {
                psbt_out
                    .bip32_derivs
                    .entry(key)
                    .or_insert_with(|| KeyOrigin {
                        fingerprint: origin.fingerprint,
                        path: origin.path.clone(),
                    });
            }
        }
    }
    if psbt_out.tap_internal_key.is_none() {
        psbt_out.tap_internal_key = expanded.tap_internal_key;
    }
    if psbt_out.tap_tree.is_none()
        && let Some(leaves) = &expanded.tap_tree
    {
        let mapped: Vec<TapTreeLeaf> = leaves
            .iter()
            .map(|(depth, leaf_version, script)| TapTreeLeaf {
                depth: *depth,
                leaf_version: *leaf_version,
                script: script.clone(),
            })
            .collect();
        if !mapped.is_empty() {
            assert!(mapped.len() <= PSBT_MAP_ENTRIES_MAX);
            psbt_out.tap_tree = Some(mapped);
        }
    }
    if include_bip32_derivs {
        for (xonly, leaf_hashes, origin) in &expanded.tap_bip32_derivations {
            merge_tap_bip32_deriv(&mut psbt_out.tap_bip32_derivs, *xonly, leaf_hashes, origin);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::mempool::tests::{Rpc, coin, hex, output, spend, txid};
    use super::*;

    const REGTEST_P2WPKH_ADDR: &str = "bcrt1qw508d6qejxtdg4y5r3zarvary0c5xw7kygt080";

    fn regtest_p2tr_addr() -> String {
        crate::address::from_script_pubkey(
            &p2tr_script([0x77; 32]),
            crate::chainparams::Network::Regtest,
        )
        .expect("valid regtest p2tr address")
    }

    fn bip174_raw_vector() -> Vec<u8> {
        let mut raw = Vec::new();
        raw.extend_from_slice(b"psbt\xff");
        let tx = build_transaction(
            2,
            vec![
                crate::transaction::TxIn {
                    previous_output: crate::transaction::OutPoint {
                        txid: bitcoin_hashes::sha256d::Hash::from_byte_array([0x11; 32]),
                        vout: 0,
                    },
                    script_sig: Vec::new(),
                    sequence: SEQUENCE_LOCKTIME_ENABLED,
                    witness: crate::transaction::Witness::default(),
                },
                crate::transaction::TxIn {
                    previous_output: crate::transaction::OutPoint {
                        txid: bitcoin_hashes::sha256d::Hash::from_byte_array([0x22; 32]),
                        vout: 1,
                    },
                    script_sig: Vec::new(),
                    sequence: SEQUENCE_LOCKTIME_ENABLED,
                    witness: crate::transaction::Witness::default(),
                },
            ],
            vec![
                crate::transaction::TxOut {
                    value: 50_000,
                    script_pubkey: p2wpkh_script(&sample_pubkey(1)),
                },
                crate::transaction::TxOut {
                    value: 40_000,
                    script_pubkey: p2wpkh_script(&sample_pubkey(2)),
                },
            ],
            0,
        )
        .expect("valid bip174 tx");
        let mut tx_bytes = Vec::new();
        tx.encode_without_witness(&mut tx_bytes);
        raw.push(0x01);
        raw.push(0x00);
        crate::serialize::write_string(&mut raw, &tx_bytes);
        raw.push(0x00);
        raw.push(0x00);
        raw.push(0x00);
        raw.push(0x00);
        raw.push(0x00);
        raw
    }

    fn sample_pubkey(seed: u8) -> Vec<u8> {
        let mut pk = vec![0x02; 33];
        pk[32] = seed;
        pk
    }

    fn sample_pubkey_bytes(seed: u8) -> PubKeyBytes {
        PubKeyBytes::from_slice(&sample_pubkey(seed)).expect("valid compressed pubkey")
    }

    fn utxo_output(value: i64, script_pubkey: Vec<u8>) -> UtxoOutput {
        UtxoOutput {
            value: crate::transaction::Amount::from_satoshis(value).expect("valid amount"),
            script_pubkey,
        }
    }

    fn sample_der_sig(seed: u8) -> Vec<u8> {
        let mut sig = vec![0x30, 0x44, 0x02, 0x20];
        sig.extend_from_slice(&[seed; 32]);
        sig.extend_from_slice(&[0x02, 0x20]);
        sig.extend_from_slice(&[seed.wrapping_add(1); 32]);
        sig.push(0x01);
        sig
    }

    fn sample_txid_hex(byte: u8) -> String {
        format!("{byte:02x}").repeat(32)
    }

    fn parse_json_str(json: &str) -> String {
        let value = crate::json::parse(json.as_bytes()).expect("valid JSON");
        value.as_str().expect("JSON string").to_owned()
    }

    fn p2pk_script(pubkey: &[u8]) -> Vec<u8> {
        let mut script = Vec::new();
        push_script_data(&mut script, pubkey);
        script.push(crate::script::OP_CHECKSIG);
        script
    }

    fn p2pkh_script(pubkey: &[u8]) -> Vec<u8> {
        let h = hash160(pubkey);
        let mut s = vec![0x76, 0xa9, 20];
        s.extend_from_slice(&h);
        s.extend_from_slice(&[0x88, 0xac]);
        s
    }

    fn p2wpkh_script(pubkey: &[u8]) -> Vec<u8> {
        let h = hash160(pubkey);
        let mut s = vec![0x00, 20];
        s.extend_from_slice(&h);
        s
    }

    fn p2sh_script(redeem: &[u8]) -> Vec<u8> {
        let h = hash160(redeem);
        let mut s = vec![0xa9, 20];
        s.extend_from_slice(&h);
        s.push(0x87);
        s
    }

    fn p2wsh_script(witness_script: &[u8]) -> Vec<u8> {
        let h = sha256(witness_script);
        let mut s = vec![0x00, 32];
        s.extend_from_slice(&h);
        s
    }

    fn p2tr_script(xonly: [u8; 32]) -> Vec<u8> {
        let mut s = vec![0x51, 32];
        s.extend_from_slice(&xonly);
        s
    }

    fn multisig_2_of_2(pk1: &[u8], pk2: &[u8]) -> Vec<u8> {
        let mut s = vec![crate::script::OP_1 + 1];
        push_script_data(&mut s, pk1);
        push_script_data(&mut s, pk2);
        s.push(crate::script::OP_1 + 1);
        s.push(crate::script::OP_CHECKMULTISIG);
        s
    }

    fn make_funding_tx(value: i64, script_pubkey: Vec<u8>) -> crate::transaction::Transaction {
        build_transaction(
            2,
            vec![crate::transaction::TxIn {
                previous_output: crate::transaction::OutPoint {
                    txid: bitcoin_hashes::sha256d::Hash::from_byte_array([0x11; 32]),
                    vout: 0,
                },
                script_sig: Vec::new(),
                sequence: SEQUENCE_FINAL,
                witness: crate::transaction::Witness::default(),
            }],
            vec![crate::transaction::TxOut {
                value,
                script_pubkey,
            }],
            0,
        )
        .expect("valid funding tx")
    }

    fn make_spending_psbt(
        prev_txid: bitcoin_hashes::sha256d::Hash,
        prev_vout: u32,
        out_value: i64,
    ) -> Psbt {
        let tx = build_transaction(
            2,
            vec![crate::transaction::TxIn {
                previous_output: crate::transaction::OutPoint {
                    txid: prev_txid,
                    vout: prev_vout,
                },
                script_sig: Vec::new(),
                sequence: SEQUENCE_RBF,
                witness: crate::transaction::Witness::default(),
            }],
            vec![crate::transaction::TxOut {
                value: out_value,
                script_pubkey: p2wpkh_script(&sample_pubkey(9)),
            }],
            0,
        )
        .expect("valid spending tx");
        Psbt::from_unsigned_tx(tx).expect("valid psbt")
    }

    #[test]
    fn psbt_codec_round_trips_and_rejects_malformed_inputs() {
        let vector_bytes = bip174_raw_vector();
        let vector_b64 = super::super::encode_base64(&vector_bytes);
        assert!(vector_b64.starts_with("cHNidP8B"));
        let mut psbt = Psbt::decode_base64_str(&vector_b64).expect("valid BIP174 vector");
        assert_eq!(psbt.inputs.len(), 2);
        assert_eq!(psbt.outputs.len(), 2);
        let reencoded = psbt.encode_base64();
        assert_eq!(reencoded, vector_b64);
        let reparsed = Psbt::decode_base64_str(&reencoded).expect("reencoded PSBT decodes");
        assert_eq!(psbt, reparsed);

        psbt.version = PsbtVersion::ExplicitZero;
        psbt.xpubs.insert(
            [0x04; PSBT_XPUB_BYTES],
            KeyOrigin {
                fingerprint: [0xde, 0xad, 0xbe, 0xef],
                path: vec![BIP32_HARDENED_BIT | 84, BIP32_HARDENED_BIT, 0],
            },
        );
        psbt.proprietary.insert(
            ProprietaryKey {
                identifier: b"elo".to_vec(),
                subtype: 1,
                keydata: vec![0xaa, 0xbb],
            },
            vec![0x01, 0x02],
        );
        psbt.unknown.insert(vec![0xee, 0x01], vec![0x42]);
        psbt.inputs[0].sighash_type = Some(0x01);
        psbt.inputs[0].tap_internal_key = Some([0x33; 32]);
        psbt.inputs[0].tap_merkle_root = Some([0x44; 32]);
        psbt.outputs[0].tap_internal_key = Some([0x55; 32]);
        psbt.outputs[0].tap_tree = Some(vec![TapTreeLeaf {
            depth: 1,
            leaf_version: crate::script::TAPROOT_LEAF_TAPSCRIPT,
            script: vec![crate::script::OP_1],
        }]);
        let roundtrip =
            Psbt::decode_base64_str(&psbt.encode_base64()).expect("rich PSBT round-trips");
        assert_eq!(psbt, roundtrip);
        let rich_json =
            decode_psbt_json(&roundtrip, crate::chainparams::Network::Regtest).to_json();
        assert!(rich_json.contains(r#""taproot_tree":[{"depth":1,"leaf_ver":192,"script":"51"}]"#));

        assert_eq!(
            Psbt::decode_base64_str("!!!not-base64!!!")
                .unwrap_err()
                .code,
            super::super::RPC_DESERIALIZATION_ERROR
        );
        assert_eq!(
            Psbt::decode_bytes(b"bad!\xff\x00").unwrap_err().code,
            super::super::RPC_DESERIALIZATION_ERROR
        );
        assert_eq!(
            Psbt::decode_bytes(b"psbt\xff\x00").unwrap_err().code,
            super::super::RPC_DESERIALIZATION_ERROR
        );

        let mut with_trailing = psbt.encode_bytes();
        with_trailing.push(0x00);
        assert_eq!(
            Psbt::decode_bytes(&with_trailing).unwrap_err().code,
            super::super::RPC_DESERIALIZATION_ERROR
        );

        let mut dup_global = Vec::new();
        dup_global.extend_from_slice(&PSBT_MAGIC);
        let mut tx_bytes = Vec::new();
        psbt.unsigned_tx.encode_without_witness(&mut tx_bytes);
        write_kv_typed(&mut dup_global, PSBT_GLOBAL_UNSIGNED_TX, &[], &tx_bytes);
        write_kv_typed(&mut dup_global, PSBT_GLOBAL_UNSIGNED_TX, &[], &tx_bytes);
        dup_global.push(0x00);
        assert_eq!(
            Psbt::decode_bytes(&dup_global).unwrap_err().code,
            super::super::RPC_DESERIALIZATION_ERROR
        );

        let mut dup_input = Vec::new();
        dup_input.extend_from_slice(&PSBT_MAGIC);
        write_kv_typed(&mut dup_input, PSBT_GLOBAL_UNSIGNED_TX, &[], &tx_bytes);
        dup_input.push(0x00);
        write_kv_typed(
            &mut dup_input,
            PSBT_IN_SIGHASH_TYPE,
            &[],
            &1_u32.to_le_bytes(),
        );
        write_kv_typed(
            &mut dup_input,
            PSBT_IN_SIGHASH_TYPE,
            &[],
            &1_u32.to_le_bytes(),
        );
        dup_input.push(0x00);
        dup_input.push(0x00);
        dup_input.push(0x00);
        dup_input.push(0x00);
        assert_eq!(
            Psbt::decode_bytes(&dup_input).unwrap_err().code,
            super::super::RPC_DESERIALIZATION_ERROR
        );

        let mut bad_version = Vec::new();
        bad_version.extend_from_slice(&PSBT_MAGIC);
        write_kv_typed(&mut bad_version, PSBT_GLOBAL_UNSIGNED_TX, &[], &tx_bytes);
        write_kv_typed(
            &mut bad_version,
            PSBT_GLOBAL_VERSION,
            &[],
            &2_u32.to_le_bytes(),
        );
        bad_version.extend_from_slice(&[0x00; 5]);
        assert_eq!(
            Psbt::decode_bytes(&bad_version).unwrap_err().code,
            super::super::RPC_DESERIALIZATION_ERROR
        );
    }

    #[test]
    fn createrawtransaction_and_combinerawtransaction_work_and_validate() {
        let rpc = Rpc::new();
        let txid_hex = sample_txid_hex(0xab);
        let raw_hex = parse_json_str(&rpc.result(
            "createrawtransaction",
            &format!(
                r#"[
                    [{{"txid":"{txid_hex}","vout":1}}],
                    [{{"{REGTEST_P2WPKH_ADDR}":0.5}},{{"data":"68656c6c6f"}}],
                    42,
                    true
                ]"#
            ),
        ));
        let decoded = rpc.result("decoderawtransaction", &format!(r#"["{raw_hex}"]"#));
        assert!(decoded.contains(r#""version":2"#));
        assert!(decoded.contains(r#""locktime":42"#));
        assert!(decoded.contains(&format!(r#""sequence":{SEQUENCE_RBF}"#)));
        assert!(decoded.contains(r#""value":0.50000000"#));
        assert!(decoded.contains(r#""type":"nulldata""#));

        let p2tr_addr = regtest_p2tr_addr();
        let legacy_obj_hex = parse_json_str(&rpc.result(
            "createrawtransaction",
            &format!(r#"[[],{{"{p2tr_addr}":"0.001"}}]"#),
        ));
        let legacy_decoded =
            rpc.result("decoderawtransaction", &format!(r#"["{legacy_obj_hex}"]"#));
        assert!(legacy_decoded.contains(r#""value":0.00100000"#));

        let bad_addr = rpc.error("createrawtransaction", r#"[[],[{"not-an-address":0.1}]]"#);
        assert_eq!(bad_addr.0, super::super::RPC_INVALID_ADDRESS_OR_KEY);

        let tx_a = build_transaction(
            2,
            vec![
                crate::transaction::TxIn {
                    previous_output: coin(0),
                    script_sig: vec![0x01, 0xaa],
                    sequence: SEQUENCE_FINAL,
                    witness: crate::transaction::Witness::default(),
                },
                crate::transaction::TxIn {
                    previous_output: coin(1),
                    script_sig: Vec::new(),
                    sequence: SEQUENCE_FINAL,
                    witness: crate::transaction::Witness::default(),
                },
            ],
            vec![crate::transaction::TxOut {
                value: 1_000,
                script_pubkey: p2wpkh_script(&sample_pubkey(1)),
            }],
            0,
        )
        .expect("tx_a");
        let tx_b = build_transaction(
            2,
            vec![
                crate::transaction::TxIn {
                    previous_output: coin(0),
                    script_sig: Vec::new(),
                    sequence: SEQUENCE_FINAL,
                    witness: crate::transaction::Witness::default(),
                },
                crate::transaction::TxIn {
                    previous_output: coin(1),
                    script_sig: Vec::new(),
                    sequence: SEQUENCE_FINAL,
                    witness: build_witness(&[sample_der_sig(2), sample_pubkey(2)]),
                },
            ],
            vec![crate::transaction::TxOut {
                value: 1_000,
                script_pubkey: p2wpkh_script(&sample_pubkey(1)),
            }],
            0,
        )
        .expect("tx_b");
        let mut raw_a = Vec::new();
        tx_a.encode(&mut raw_a);
        let mut raw_b = Vec::new();
        tx_b.encode(&mut raw_b);
        let combined_hex = parse_json_str(&rpc.result(
            "combinerawtransaction",
            &format!(r#"[["{}","{}"]]"#, hex_lower(&raw_a), hex_lower(&raw_b)),
        ));
        let combined_decoded =
            rpc.result("decoderawtransaction", &format!(r#"["{combined_hex}"]"#));
        assert!(combined_decoded.contains(r#""hex":"01aa""#));
        assert!(combined_decoded.contains(r#""txinwitness""#));
    }

    #[test]
    fn createrawtransaction_and_createpsbt_align_with_core_v31_1() {
        let rpc = Rpc::new();
        let txid_a = sample_txid_hex(0x11);
        let txid_b = sample_txid_hex(0x22);
        let single_input = format!(r#"[{{"txid":"{txid_a}","vout":0}}]"#);
        let single_output = format!(r#"[{{"{REGTEST_P2WPKH_ADDR}":0.25}}]"#);

        let decode_created = |method: &str, params: &str| -> crate::transaction::Transaction {
            let encoded = parse_json_str(&rpc.result(method, params));
            if method == "createpsbt" {
                Psbt::decode_base64_str(&encoded)
                    .expect("valid psbt")
                    .unsigned_tx
            } else {
                let raw = super::super::hex_bytes(&encoded).expect("valid hex");
                super::super::decode_transaction_with_mode(&raw, Some(false))
                    .expect("valid raw tx")
                    .transaction()
                    .clone()
            }
        };

        for method in ["createrawtransaction", "createpsbt"] {
            let two_arg = decode_created(method, &format!(r#"[{single_input},{single_output}]"#));
            assert_eq!(two_arg.version(), DEFAULT_TX_VERSION);
            assert_eq!(two_arg.lock_time().to_u32(), 0);
            assert_eq!(two_arg.inputs()[0].sequence, SEQUENCE_RBF);

            let three_arg_zero_lt =
                decode_created(method, &format!(r#"[{single_input},{single_output},0]"#));
            assert_eq!(three_arg_zero_lt.inputs()[0].sequence, SEQUENCE_RBF);

            let three_arg_nonzero_lt =
                decode_created(method, &format!(r#"[{single_input},{single_output},500]"#));
            assert_eq!(three_arg_nonzero_lt.lock_time().to_u32(), 500);
            assert_eq!(three_arg_nonzero_lt.inputs()[0].sequence, SEQUENCE_RBF);

            let four_arg_null_rbf = decode_created(
                method,
                &format!(r#"[{single_input},{single_output},500,null]"#),
            );
            assert_eq!(four_arg_null_rbf.version(), DEFAULT_TX_VERSION);
            assert_eq!(four_arg_null_rbf.inputs()[0].sequence, SEQUENCE_RBF);

            let non_rbf_zero_lt = decode_created(
                method,
                &format!(r#"[{single_input},{single_output},0,false]"#),
            );
            assert_eq!(non_rbf_zero_lt.inputs()[0].sequence, SEQUENCE_FINAL);

            let non_rbf_nonzero_lt = decode_created(
                method,
                &format!(r#"[{single_input},{single_output},500,false]"#),
            );
            assert_eq!(
                non_rbf_nonzero_lt.inputs()[0].sequence,
                SEQUENCE_LOCKTIME_ENABLED
            );

            for version in [1_u32, 2, 3] {
                let versioned = decode_created(
                    method,
                    &format!(r#"[{single_input},{single_output},0,null,{version}]"#),
                );
                assert_eq!(versioned.version(), version);
                assert_eq!(versioned.inputs()[0].sequence, SEQUENCE_RBF);
            }

            let null_version = decode_created(
                method,
                &format!(r#"[{single_input},{single_output},0,true,null]"#),
            );
            assert_eq!(null_version.version(), DEFAULT_TX_VERSION);

            let named_v3 = decode_created(
                method,
                &format!(r#"{{"inputs":{single_input},"outputs":{single_output},"version":3}}"#),
            );
            assert_eq!(named_v3.version(), 3);
            assert_eq!(named_v3.inputs()[0].sequence, SEQUENCE_RBF);

            for bad_version in ["0", "4", "-1", "4294967296"] {
                let err = rpc.error(
                    method,
                    &format!(r#"[{single_input},{single_output},0,true,{bad_version}]"#),
                );
                assert_eq!(err.0, super::super::RPC_INVALID_PARAMETER);
            }

            let bad_version_type = rpc.error(
                method,
                &format!(r#"[{single_input},{single_output},0,true,"3"]"#),
            );
            assert_eq!(bad_version_type.0, super::super::RPC_TYPE_ERROR);

            let bad_version_float = rpc.error(
                method,
                &format!(r#"[{single_input},{single_output},0,true,2.5]"#),
            );
            assert_eq!(bad_version_float.0, super::super::RPC_TYPE_ERROR);

            let too_many_args = rpc.error(
                method,
                &format!(r#"[{single_input},{single_output},0,true,2,0]"#),
            );
            assert_eq!(too_many_args.0, super::super::RPC_MISC_ERROR);

            let contradictory_single = rpc.error(
                method,
                &format!(
                    r#"[[{{"txid":"{txid_a}","vout":0,"sequence":{SEQUENCE_FINAL}}}],{single_output},0,true]"#
                ),
            );
            assert_eq!(contradictory_single.0, super::super::RPC_INVALID_PARAMETER);

            let contradictory_multi = rpc.error(
                method,
                &format!(
                    r#"[[{{"txid":"{txid_a}","vout":0,"sequence":{SEQUENCE_LOCKTIME_ENABLED}}},{{"txid":"{txid_b}","vout":1,"sequence":{SEQUENCE_FINAL}}}],{single_output},0,true]"#
                ),
            );
            assert_eq!(contradictory_multi.0, super::super::RPC_INVALID_PARAMETER);

            let mixed_one_rbf = decode_created(
                method,
                &format!(
                    r#"[[{{"txid":"{txid_a}","vout":0,"sequence":{SEQUENCE_FINAL}}},{{"txid":"{txid_b}","vout":1,"sequence":{SEQUENCE_RBF}}}],{single_output},0,true]"#
                ),
            );
            assert_eq!(mixed_one_rbf.inputs()[0].sequence, SEQUENCE_FINAL);
            assert_eq!(mixed_one_rbf.inputs()[1].sequence, SEQUENCE_RBF);

            let explicit_zero_seq_rbf = decode_created(
                method,
                &format!(
                    r#"[[{{"txid":"{txid_a}","vout":0,"sequence":0}}],{single_output},0,true]"#
                ),
            );
            assert_eq!(explicit_zero_seq_rbf.inputs()[0].sequence, 0);

            let explicit_zero_seq_non_rbf = decode_created(
                method,
                &format!(
                    r#"[[{{"txid":"{txid_a}","vout":0,"sequence":0}}],{single_output},0,false]"#
                ),
            );
            assert_eq!(explicit_zero_seq_non_rbf.inputs()[0].sequence, 0);

            let empty_inputs_rbf =
                decode_created(method, &format!(r#"[[],{single_output},0,true,3]"#));
            assert!(empty_inputs_rbf.inputs().is_empty());
            assert_eq!(empty_inputs_rbf.version(), 3);

            let omitted_rbf_explicit_final = decode_created(
                method,
                &format!(
                    r#"[[{{"txid":"{txid_a}","vout":0,"sequence":{SEQUENCE_FINAL}}}],{single_output}]"#
                ),
            );
            assert_eq!(
                omitted_rbf_explicit_final.inputs()[0].sequence,
                SEQUENCE_FINAL
            );

            let null_rbf_explicit_final = decode_created(
                method,
                &format!(
                    r#"[[{{"txid":"{txid_a}","vout":0,"sequence":{SEQUENCE_FINAL}}}],{single_output},0,null]"#
                ),
            );
            assert_eq!(null_rbf_explicit_final.inputs()[0].sequence, SEQUENCE_FINAL);

            let detail = parse_json_str(&rpc.result("help", &format!(r#"["{method}"]"#)));
            assert!(detail.contains("( locktime replaceable version )"));
            assert!(detail.contains("default=true"));
            assert!(detail.contains("default=2"));
        }
    }

    #[test]
    fn createpsbt_converttopsbt_decodepsbt_combinepsbt_and_joinpsbts() {
        let rpc = Rpc::new();
        let txid_a = sample_txid_hex(0x01);
        let txid_b = sample_txid_hex(0x02);

        let psbt_a_b64 = parse_json_str(&rpc.result(
            "createpsbt",
            &format!(
                r#"[
                    [{{"txid":"{txid_a}","vout":0}}],
                    [{{"{REGTEST_P2WPKH_ADDR}":0.25}}],
                    0,
                    true
                ]"#
            ),
        ));
        let decoded = rpc.result("decodepsbt", &format!(r#"["{psbt_a_b64}"]"#));
        assert!(decoded.contains(r#""psbt_version":0"#));
        assert!(decoded.contains(r#""global_xpubs":[]"#));
        assert!(decoded.contains(r#""inputs":[{}]"#));
        assert!(decoded.contains(r#""outputs":[{}]"#));

        let signed_tx = build_transaction(
            2,
            vec![crate::transaction::TxIn {
                previous_output: crate::transaction::OutPoint {
                    txid: bitcoin_hashes::sha256d::Hash::from_byte_array([0x01; 32]),
                    vout: 0,
                },
                script_sig: vec![0x01, 0x51],
                sequence: SEQUENCE_FINAL,
                witness: crate::transaction::Witness::default(),
            }],
            vec![crate::transaction::TxOut {
                value: 10_000,
                script_pubkey: p2wpkh_script(&sample_pubkey(1)),
            }],
            0,
        )
        .expect("signed tx");
        let mut signed_raw = Vec::new();
        signed_tx.encode(&mut signed_raw);
        let signed_hex = hex_lower(&signed_raw);
        assert_eq!(
            rpc.error("converttopsbt", &format!(r#"["{signed_hex}",false]"#))
                .0,
            super::super::RPC_MISC_ERROR
        );
        let converted =
            parse_json_str(&rpc.result("converttopsbt", &format!(r#"["{signed_hex}",true]"#)));
        let converted_psbt = Psbt::decode_base64_str(&converted).expect("valid converted psbt");
        assert!(converted_psbt.unsigned_tx.inputs()[0].script_sig.is_empty());

        let p2tr_addr = regtest_p2tr_addr();
        let psbt_b_b64 = parse_json_str(&rpc.result(
            "createpsbt",
            &format!(
                r#"[
                    [{{"txid":"{txid_b}","vout":1}}],
                    [{{"{p2tr_addr}":0.10}}]
                ]"#
            ),
        ));
        let joined_b64 = parse_json_str(&rpc.result(
            "joinpsbts",
            &format!(r#"[["{psbt_a_b64}","{psbt_b_b64}"]]"#),
        ));
        let joined = Psbt::decode_base64_str(&joined_b64).expect("joined psbt");
        assert_eq!(joined.inputs.len(), 2);
        assert_eq!(joined.outputs.len(), 2);

        assert_eq!(
            rpc.error(
                "joinpsbts",
                &format!(r#"[["{psbt_a_b64}","{psbt_a_b64}"]]"#)
            )
            .0,
            super::super::RPC_INVALID_PARAMETER
        );
    }

    #[test]
    fn utxoupdatepsbt_populates_chain_and_mempool_utxos() {
        let rpc = Rpc::new();
        let pk = sample_pubkey(7);
        let segwit_out = crate::transaction::TxOut {
            value: 5_000_000,
            script_pubkey: p2wpkh_script(&pk),
        };
        let legacy_out = crate::transaction::TxOut {
            value: 3_000_000,
            script_pubkey: p2pkh_script(&pk),
        };
        let parent = spend(
            &[coin(0)],
            vec![segwit_out.clone(), legacy_out, output(900_000)],
        );
        rpc.result("sendrawtransaction", &format!(r#"["{}",0]"#, hex(&parent)));
        let parent_txid_str = txid(&parent);

        let psbt_b64 = parse_json_str(&rpc.result(
            "createpsbt",
            &format!(
                r#"[
                    [
                        {{"txid":"{parent_txid_str}","vout":0}},
                        {{"txid":"{parent_txid_str}","vout":1}}
                    ],
                    [{{"{REGTEST_P2WPKH_ADDR}":0.07}}]
                ]"#
            ),
        ));

        assert_eq!(
            rpc.error("utxoupdatepsbt", &format!(r#"["{psbt_b64}",["wpkh(x)"]]"#))
                .0,
            super::super::RPC_INVALID_PARAMETER
        );

        let updated_b64 =
            parse_json_str(&rpc.result("utxoupdatepsbt", &format!(r#"["{psbt_b64}"]"#)));
        let updated = Psbt::decode_base64_str(&updated_b64).expect("updated psbt");
        assert_eq!(
            updated.inputs[0].witness_utxo,
            UtxoOutput::from_txout(&segwit_out)
        );
        assert!(updated.inputs[1].non_witness_utxo.is_some());

        let decoded = rpc.result("decodepsbt", &format!(r#"["{updated_b64}"]"#));
        assert!(decoded.contains(r#""witness_utxo""#));
        assert!(decoded.contains(r#""non_witness_utxo""#));
        assert!(decoded.contains(r#""fee":0.01000000"#));
    }

    fn build_confirmed_block1_chain(
        pk: &[u8],
        p2sh_redeem: &[u8],
        extra_blocks: usize,
        prune_mode: crate::storage::PruneMode,
    ) -> (
        crate::chain::Chain,
        crate::transaction::Transaction,
        crate::transaction::TxOut,
        crate::transaction::TxOut,
        crate::transaction::TxOut,
    ) {
        let regtest = crate::chainparams::Network::Regtest;
        let genesis = regtest.genesis();
        let now = u64::from(genesis.time) + 10_000;
        let shared = crate::storage::test_support::SharedSimStorage::new(
            crate::storage::test_support::SimDisk::new(),
        );
        let mut chain = crate::chain::Chain::open_with_storage(regtest, Box::new(shared), now)
            .expect("open persistent chain");
        if prune_mode != crate::storage::PruneMode::Disabled {
            chain.set_segment_sectors_max_for_test(1);
        }

        let p2wpkh_out = crate::transaction::TxOut {
            value: 2_000_000_000,
            script_pubkey: p2wpkh_script(pk),
        };
        let p2pkh_out = crate::transaction::TxOut {
            value: 1_500_000_000,
            script_pubkey: p2pkh_script(pk),
        };
        let p2sh_out = crate::transaction::TxOut {
            value: 1_500_000_000,
            script_pubkey: p2sh_script(p2sh_redeem),
        };
        let mut script_sig1 = crate::block::encode_bip34_height(std::num::NonZeroUsize::MIN)
            .as_slice()
            .to_vec();
        script_sig1.push(0x00);
        let coinbase1 = build_transaction(
            2,
            vec![crate::transaction::TxIn {
                previous_output: crate::transaction::OutPoint {
                    txid: bitcoin_hashes::sha256d::Hash::from_byte_array([0; 32]),
                    vout: u32::MAX,
                },
                script_sig: script_sig1,
                sequence: SEQUENCE_FINAL,
                witness: crate::transaction::Witness::default(),
            }],
            vec![p2wpkh_out.clone(), p2pkh_out.clone(), p2sh_out.clone()],
            0,
        )
        .expect("coinbase1");

        let mut headers = Vec::with_capacity(1 + extra_blocks);
        let mut blocks = Vec::with_capacity(1 + extra_blocks);

        let header1 = crate::pow::mined_for_regtest(crate::block::BlockHeader {
            version: crate::fixtures::HEADER_VERSION,
            prev: genesis.hash(),
            merkle_root: *coinbase1.txid().as_byte_array(),
            time: genesis.time + 1,
            bits: genesis.bits,
            nonce: 0,
        });
        blocks.push(crate::block::Block {
            header: header1,
            transactions: Some(crate::block::Transactions {
                first: coinbase1.clone(),
                rest: Vec::new(),
            }),
        });
        headers.push(header1);

        let mut prev_header = header1;
        for height in 2..=(1 + extra_blocks) {
            let mut script_sig = crate::block::encode_bip34_height(
                std::num::NonZeroUsize::new(height).expect("non-zero height"),
            )
            .as_slice()
            .to_vec();
            script_sig.push(0x00);
            let cb = build_transaction(
                2,
                vec![crate::transaction::TxIn {
                    previous_output: crate::transaction::OutPoint {
                        txid: bitcoin_hashes::sha256d::Hash::from_byte_array([0; 32]),
                        vout: u32::MAX,
                    },
                    script_sig,
                    sequence: SEQUENCE_FINAL,
                    witness: crate::transaction::Witness::default(),
                }],
                vec![crate::transaction::TxOut {
                    value: 5_000_000_000 >> (height / 150),
                    script_pubkey: p2wpkh_script(pk),
                }],
                0,
            )
            .expect("coinbase");
            let header = crate::pow::mined_for_regtest(crate::block::BlockHeader {
                version: crate::fixtures::HEADER_VERSION,
                prev: prev_header.hash(),
                merkle_root: *cb.txid().as_byte_array(),
                time: prev_header.time + 1,
                bits: genesis.bits,
                nonce: 0,
            });
            blocks.push(crate::block::Block {
                header,
                transactions: Some(crate::block::Transactions {
                    first: cb,
                    rest: Vec::new(),
                }),
            });
            headers.push(header);
            prev_header = header;
        }

        chain
            .extend(crate::fixtures::headers_batch(&headers), now)
            .expect("extend headers");
        for (idx, block) in blocks.iter().enumerate() {
            let height = std::num::NonZeroUsize::new(idx + 1).expect("non-zero height");
            let pos = chain.block_position(height).expect("block position");
            let mut raw = Vec::new();
            block.encode(&mut raw);
            let checked = crate::block::CheckedBlock::decode_raw(pos, &raw).expect("checked block");
            chain.connect_blocks(&checked, &[]).expect("connect block");
        }
        if prune_mode != crate::storage::PruneMode::Disabled {
            chain.checkpoint_utxo_for_test().expect("checkpoint utxo");
            chain.set_prune_mode_for_test(prune_mode);
        }

        (chain, coinbase1, p2wpkh_out, p2pkh_out, p2sh_out)
    }

    fn call_rpc_json(
        server: &super::super::Server,
        method: &str,
        params: &str,
    ) -> crate::json::Value {
        let auth = super::super::tests::basic_auth(server);
        let body = format!(r#"{{"jsonrpc":"2.0","id":1,"method":"{method}","params":{params}}}"#);
        super::super::tests::ok_json(super::super::tests::post(server, Some(&auth), &body))
    }

    #[test]
    fn utxoupdatepsbt_resolves_confirmed_legacy_inputs_with_and_without_txindex() {
        let pk = sample_pubkey(9);
        let legacy_redeem = p2pkh_script(&pk);
        let (chain, coinbase1, p2wpkh_out, p2pkh_out, p2sh_out) = build_confirmed_block1_chain(
            &pk,
            &legacy_redeem,
            0,
            crate::storage::PruneMode::Disabled,
        );
        let test_chain = crate::chain_owner::test_support::TestChain::from_chain(chain);
        let server_off = super::super::tests::start_server(
            &test_chain,
            super::super::tests::temp_cookie("psbt-no-txindex"),
        )
        .expect("start server without txindex");

        let cb_txid = txid(&coinbase1);
        let create_reply = call_rpc_json(
            &server_off,
            "createpsbt",
            &format!(
                r#"[
                    [
                        {{"txid":"{cb_txid}","vout":0}},
                        {{"txid":"{cb_txid}","vout":1}},
                        {{"txid":"{cb_txid}","vout":2}}
                    ],
                    [{{"{REGTEST_P2WPKH_ADDR}":30.0}}]
                ]"#
            ),
        );
        let raw_psbt_b64 =
            parse_json_str(&super::super::tests::field(&create_reply, "result").to_json());
        let mut prepared_psbt =
            Psbt::decode_base64_str(&raw_psbt_b64).expect("decode created psbt");
        prepared_psbt.inputs[2].redeem_script = Some(legacy_redeem);
        let psbt_b64 = prepared_psbt.encode_base64();

        let updated_off_reply =
            call_rpc_json(&server_off, "utxoupdatepsbt", &format!(r#"["{psbt_b64}"]"#));
        assert!(
            !super::super::tests::has_field(&updated_off_reply, "error"),
            "unexpected error without txindex: {updated_off_reply:?}"
        );
        let updated_off_b64 =
            parse_json_str(&super::super::tests::field(&updated_off_reply, "result").to_json());
        let updated_off = Psbt::decode_base64_str(&updated_off_b64).expect("decode updated psbt");
        assert_eq!(
            updated_off.inputs[0].witness_utxo,
            UtxoOutput::from_txout(&p2wpkh_out)
        );
        assert!(updated_off.inputs[0].non_witness_utxo.is_none());
        assert_eq!(
            updated_off.inputs[1].non_witness_utxo,
            Some(coinbase1.clone())
        );
        assert_eq!(
            updated_off.inputs[1]
                .non_witness_utxo
                .as_ref()
                .expect("non_witness_utxo")
                .outputs()[1],
            p2pkh_out
        );
        assert_eq!(
            updated_off.inputs[2].non_witness_utxo,
            Some(coinbase1.clone())
        );
        assert_eq!(
            updated_off.inputs[2]
                .non_witness_utxo
                .as_ref()
                .expect("non_witness_utxo")
                .outputs()[2],
            p2sh_out
        );

        let indexes = crate::index::IndexConfig {
            blockfilterindex: false,
            txindex: true,
            electrumindex: false,
        };
        let server_on = super::super::Server::start_with_handle_and_proxy(
            test_chain.handle.clone(),
            super::super::tests::temp_cookie("psbt-with-txindex"),
            std::time::Instant::now(),
            Vec::new,
            || false,
            crate::net::ProxyConfig::default(),
        )
        .expect("start server with txindex")
        .with_indexes(indexes);

        let updated_syncing_reply =
            call_rpc_json(&server_on, "utxoupdatepsbt", &format!(r#"["{psbt_b64}"]"#));
        assert!(
            !super::super::tests::has_field(&updated_syncing_reply, "error"),
            "unexpected error while txindex is catching up: {updated_syncing_reply:?}"
        );
        let updated_syncing_b64 =
            parse_json_str(&super::super::tests::field(&updated_syncing_reply, "result").to_json());
        let updated_syncing =
            Psbt::decode_base64_str(&updated_syncing_b64).expect("decode syncing psbt");
        assert_eq!(
            updated_syncing.inputs[1].non_witness_utxo,
            Some(coinbase1.clone())
        );
        assert_eq!(
            updated_syncing.inputs[2].non_witness_utxo,
            Some(coinbase1.clone())
        );

        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .expect("build runtime");
        rt.block_on(async {
            let mut runner =
                crate::index::IndexRunner::open_handle(test_chain.handle.clone(), indexes)
                    .await
                    .expect("open index runner");
            runner.run_all_to_height(indexes, 1).await;
        });

        let updated_on_reply =
            call_rpc_json(&server_on, "utxoupdatepsbt", &format!(r#"["{psbt_b64}"]"#));
        assert!(
            !super::super::tests::has_field(&updated_on_reply, "error"),
            "unexpected error with txindex: {updated_on_reply:?}"
        );
        let updated_on_b64 =
            parse_json_str(&super::super::tests::field(&updated_on_reply, "result").to_json());
        let updated_on = Psbt::decode_base64_str(&updated_on_b64).expect("decode updated psbt");
        assert_eq!(
            updated_on.inputs[0].witness_utxo,
            UtxoOutput::from_txout(&p2wpkh_out)
        );
        assert_eq!(
            updated_on.inputs[1].non_witness_utxo,
            Some(coinbase1.clone())
        );
        assert_eq!(updated_on.inputs[2].non_witness_utxo, Some(coinbase1));
    }

    #[test]
    fn utxoupdatepsbt_errors_on_pruned_legacy_input_and_preserves_p2sh_fallback() {
        let pk = sample_pubkey(11);
        let legacy_redeem = p2pkh_script(&pk);
        let (chain, coinbase1, _p2wpkh_out, _p2pkh_out, p2sh_out) = build_confirmed_block1_chain(
            &pk,
            &legacy_redeem,
            crate::storage::PRUNE_KEEP_BLOCKS + 10,
            crate::storage::PruneMode::Manual,
        );

        let test_chain = crate::chain_owner::test_support::TestChain::from_chain(chain);
        let server = super::super::tests::start_server(
            &test_chain,
            super::super::tests::temp_cookie("psbt-pruned"),
        )
        .expect("start pruned server");
        let prune_reply = call_rpc_json(&server, "pruneblockchain", "[10]");
        assert!(
            !super::super::tests::has_field(&prune_reply, "error"),
            "unexpected pruneblockchain error: {prune_reply:?}"
        );
        let pruned_to = super::super::tests::field(&prune_reply, "result")
            .as_i64()
            .expect("pruned height");
        assert!(
            pruned_to >= 1,
            "expected block 1 to be pruned, got {pruned_to}"
        );

        let cb_txid = txid(&coinbase1);
        let legacy_psbt_reply = call_rpc_json(
            &server,
            "createpsbt",
            &format!(r#"[[{{"txid":"{cb_txid}","vout":1}}],[{{"{REGTEST_P2WPKH_ADDR}":10.0}}]]"#),
        );
        let legacy_psbt_b64 =
            parse_json_str(&super::super::tests::field(&legacy_psbt_reply, "result").to_json());

        let pruned_reply = call_rpc_json(
            &server,
            "utxoupdatepsbt",
            &format!(r#"["{legacy_psbt_b64}"]"#),
        );
        let err = super::super::tests::field(&pruned_reply, "error");
        assert_eq!(
            super::super::tests::field(err, "code").as_i64(),
            Some(super::super::RPC_MISC_ERROR)
        );
        let err_msg = super::super::tests::field(err, "message")
            .as_str()
            .expect("error message");
        assert!(err_msg.contains("pruned"), "unexpected message: {err_msg}");
        assert!(
            !err_msg.contains("--txindex"),
            "pruned error should not suggest incompatible --txindex: {err_msg}"
        );

        let p2sh_psbt_reply = call_rpc_json(
            &server,
            "createpsbt",
            &format!(r#"[[{{"txid":"{cb_txid}","vout":2}}],[{{"{REGTEST_P2WPKH_ADDR}":10.0}}]]"#),
        );
        let p2sh_psbt_b64 =
            parse_json_str(&super::super::tests::field(&p2sh_psbt_reply, "result").to_json());
        let p2sh_updated_reply = call_rpc_json(
            &server,
            "utxoupdatepsbt",
            &format!(r#"["{p2sh_psbt_b64}"]"#),
        );
        assert!(
            !super::super::tests::has_field(&p2sh_updated_reply, "error"),
            "unexpected error for p2sh fallback: {p2sh_updated_reply:?}"
        );
        let p2sh_updated_b64 =
            parse_json_str(&super::super::tests::field(&p2sh_updated_reply, "result").to_json());
        let p2sh_updated =
            Psbt::decode_base64_str(&p2sh_updated_b64).expect("decode p2sh fallback psbt");
        assert_eq!(
            p2sh_updated.inputs[0].witness_utxo,
            UtxoOutput::from_txout(&p2sh_out)
        );
        assert!(p2sh_updated.inputs[0].non_witness_utxo.is_none());

        let mut p2sh_legacy_psbt =
            Psbt::decode_base64_str(&p2sh_psbt_b64).expect("decode p2sh psbt");
        p2sh_legacy_psbt.inputs[0].redeem_script = Some(legacy_redeem.clone());
        let p2sh_legacy_reply = call_rpc_json(
            &server,
            "utxoupdatepsbt",
            &format!(r#"["{}"]"#, p2sh_legacy_psbt.encode_base64()),
        );
        let p2sh_legacy_err = super::super::tests::field(&p2sh_legacy_reply, "error");
        assert_eq!(
            super::super::tests::field(p2sh_legacy_err, "code").as_i64(),
            Some(super::super::RPC_MISC_ERROR)
        );

        let multi_psbt_reply = call_rpc_json(
            &server,
            "createpsbt",
            &format!(
                r#"[[{{"txid":"{cb_txid}","vout":1}},{{"txid":"{cb_txid}","vout":2}}],[{{"{REGTEST_P2WPKH_ADDR}":20.0}}]]"#
            ),
        );
        let multi_psbt_b64 =
            parse_json_str(&super::super::tests::field(&multi_psbt_reply, "result").to_json());
        let mut multi_psbt =
            Psbt::decode_base64_str(&multi_psbt_b64).expect("decode multi-input psbt");
        multi_psbt.inputs[0].non_witness_utxo = Some(coinbase1.clone());
        multi_psbt.inputs[1].redeem_script = Some(legacy_redeem);
        let multi_reply = call_rpc_json(
            &server,
            "utxoupdatepsbt",
            &format!(r#"["{}"]"#, multi_psbt.encode_base64()),
        );
        assert!(
            !super::super::tests::has_field(&multi_reply, "error"),
            "unexpected error reusing existing non_witness_utxo: {multi_reply:?}"
        );
        let multi_updated_b64 =
            parse_json_str(&super::super::tests::field(&multi_reply, "result").to_json());
        let multi_updated =
            Psbt::decode_base64_str(&multi_updated_b64).expect("decode multi updated psbt");
        assert_eq!(multi_updated.inputs[1].non_witness_utxo, Some(coinbase1));
    }

    #[test]
    fn utxoupdatepsbt_expands_descriptors_and_populates_script_and_derivation_metadata() {
        let rpc = Rpc::new();
        let xpub = "xpub68Gmy5EdvgibQVfPdqkBBCHxA5htiqg55crXYuXoQRKfDBFA1WEjWgP6LHhwBZeNK1VTsfTFUHCdrfp1bgwQ9xv5ski8PX9rL2dZXvgGDnw";
        let sh_wpkh_desc = format!("sh(wpkh([aabbccdd/49'/0'/0']{xpub}/0/*))");
        let tr_desc = format!("tr([11223344/86'/0'/0']{xpub}/0/*)");

        let range = crate::descriptor::DerivationRange::new(0, 1).unwrap();
        let sh_expanded = crate::descriptor::Descriptor::parse(
            &sh_wpkh_desc,
            crate::chainparams::Network::Regtest,
            false,
        )
        .unwrap()
        .expand_range(Some(range))
        .unwrap();
        let tr_expanded = crate::descriptor::Descriptor::parse(
            &tr_desc,
            crate::chainparams::Network::Regtest,
            false,
        )
        .unwrap()
        .expand_range(Some(range))
        .unwrap();

        let sh_spk = sh_expanded[0].script_pubkey.clone();
        let tr_spk = tr_expanded[1].script_pubkey.clone();
        let tr_addr =
            crate::address::from_script_pubkey(&tr_spk, crate::chainparams::Network::Regtest)
                .unwrap();

        let funding = spend(
            &[coin(0)],
            vec![
                crate::transaction::TxOut {
                    value: 4_000_000,
                    script_pubkey: sh_spk,
                },
                output(900_000),
            ],
        );
        rpc.result("sendrawtransaction", &format!(r#"["{}",0]"#, hex(&funding)));
        let funding_txid = txid(&funding);

        let psbt_b64 = parse_json_str(&rpc.result(
            "createpsbt",
            &format!(
                r#"[
                    [{{"txid":"{funding_txid}","vout":0}}],
                    [{{"{tr_addr}":0.03}}]
                ]"#
            ),
        ));

        let updated_b64 = parse_json_str(&rpc.result(
            "utxoupdatepsbt",
            &format!(
                r#"["{psbt_b64}",[{{"desc":"{sh_wpkh_desc}","range":[0,2]}},{{"desc":"{tr_desc}","range":2}}]]"#
            ),
        ));
        let updated = Psbt::decode_base64_str(&updated_b64).expect("updated psbt");
        assert!(updated.inputs[0].witness_utxo.is_some());
        assert_eq!(
            updated.inputs[0].redeem_script,
            sh_expanded[0].redeem_script
        );
        assert_eq!(updated.inputs[0].bip32_derivs.len(), 1);
        let (_, origin) = updated.inputs[0].bip32_derivs.iter().next().unwrap();
        assert_eq!(origin.fingerprint, [0xaa, 0xbb, 0xcc, 0xdd]);

        assert_eq!(
            updated.outputs[0].tap_internal_key,
            tr_expanded[1].tap_internal_key
        );
        assert_eq!(updated.outputs[0].tap_bip32_derivs.len(), 1);
        let (_, tap_origin) = updated.outputs[0].tap_bip32_derivs.iter().next().unwrap();
        assert_eq!(tap_origin.origin.fingerprint, [0x11, 0x22, 0x33, 0x44]);

        assert_eq!(
            rpc.error(
                "utxoupdatepsbt",
                &format!(r#"["{psbt_b64}","not-an-array"]"#)
            )
            .0,
            super::super::RPC_TYPE_ERROR
        );

        let tr_tree_desc = format!(
            "tr([11223344/86'/0'/0']{xpub}/0/*,{{pk([11223344/86'/0'/0']{xpub}/0/*),pk(02c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5)}})"
        );
        let tr_tree_expanded = crate::descriptor::Descriptor::parse(
            &tr_tree_desc,
            crate::chainparams::Network::Regtest,
            false,
        )
        .unwrap()
        .expand_range(Some(crate::descriptor::DerivationRange::new(0, 0).unwrap()))
        .unwrap();
        let tr_tree_funding = spend(
            &[coin(1)],
            vec![crate::transaction::TxOut {
                value: 3_000_000,
                script_pubkey: tr_tree_expanded[0].script_pubkey.clone(),
            }],
        );
        rpc.result(
            "sendrawtransaction",
            &format!(r#"["{}",0]"#, hex(&tr_tree_funding)),
        );
        let tr_tree_txid = txid(&tr_tree_funding);
        let tr_tree_psbt_b64 = parse_json_str(&rpc.result(
            "createpsbt",
            &format!(
                r#"[
                    [{{"txid":"{tr_tree_txid}","vout":0}}],
                    [{{"{tr_addr}":0.02}}]
                ]"#
            ),
        ));
        let tr_tree_updated_b64 = parse_json_str(&rpc.result(
            "utxoupdatepsbt",
            &format!(r#"["{tr_tree_psbt_b64}",[{{"desc":"{tr_tree_desc}","range":0}}]]"#),
        ));
        let tr_tree_updated =
            Psbt::decode_base64_str(&tr_tree_updated_b64).expect("updated taproot tree psbt");
        assert_eq!(tr_tree_updated.inputs[0].tap_leaf_scripts.len(), 2);
        assert_eq!(tr_tree_updated.inputs[0].tap_bip32_derivs.len(), 1);
        let (_, merged_origin) = tr_tree_updated.inputs[0]
            .tap_bip32_derivs
            .iter()
            .next()
            .unwrap();
        assert_eq!(merged_origin.leaf_hashes.len(), 1);
    }

    #[test]
    fn analyzepsbt_and_finalizepsbt_cover_standard_script_types() {
        let rpc = Rpc::new();

        let pk1 = sample_pubkey(1);
        let pk2 = sample_pubkey(2);
        let pk1_key = sample_pubkey_bytes(1);
        let pk2_key = sample_pubkey_bytes(2);
        let sig1 = sample_der_sig(1);
        let sig2 = sample_der_sig(2);

        let p2pkh_funding = make_funding_tx(100_000, p2pkh_script(&pk1));
        let mut p2pkh_psbt = make_spending_psbt(p2pkh_funding.txid(), 0, 90_000);

        let a0 = rpc.result(
            "analyzepsbt",
            &format!(r#"["{}"]"#, p2pkh_psbt.encode_base64()),
        );
        assert!(a0.contains(r#""has_utxo":false"#));
        assert!(a0.contains(r#""next":"updater""#));

        p2pkh_psbt.inputs[0].non_witness_utxo = Some(p2pkh_funding);
        let a1 = rpc.result(
            "analyzepsbt",
            &format!(r#"["{}"]"#, p2pkh_psbt.encode_base64()),
        );
        assert!(a1.contains(r#""has_utxo":true"#));
        assert!(a1.contains(r#""next":"signer""#));
        assert!(a1.contains(r#""fee":0.00010000"#));
        assert!(a1.contains(r#""estimated_vsize""#));
        assert!(a1.contains(r#""estimated_feerate""#));

        p2pkh_psbt.inputs[0]
            .partial_sigs
            .insert(pk1_key.clone(), sig1.clone());
        let a2 = rpc.result(
            "analyzepsbt",
            &format!(r#"["{}"]"#, p2pkh_psbt.encode_base64()),
        );
        assert!(a2.contains(r#""next":"finalizer""#));

        let fin_no_extract = rpc.result(
            "finalizepsbt",
            &format!(r#"["{}",false]"#, p2pkh_psbt.encode_base64()),
        );
        assert!(fin_no_extract.contains(r#""complete":true"#));
        assert!(fin_no_extract.contains(r#""psbt""#));

        let fin_extract = rpc.result(
            "finalizepsbt",
            &format!(r#"["{}",true]"#, p2pkh_psbt.encode_base64()),
        );
        assert!(fin_extract.contains(r#""complete":true"#));
        assert!(fin_extract.contains(r#""hex""#));

        let ws = multisig_2_of_2(&pk1, &pk2);
        let mut wsh_psbt_1 = make_spending_psbt(
            bitcoin_hashes::sha256d::Hash::from_byte_array([0x22; 32]),
            0,
            80_000,
        );
        wsh_psbt_1.inputs[0].witness_utxo = Some(utxo_output(100_000, p2wsh_script(&ws)));
        wsh_psbt_1.inputs[0].witness_script = Some(ws.clone());
        let mut wsh_psbt_2 = wsh_psbt_1.clone();
        wsh_psbt_1.inputs[0]
            .partial_sigs
            .insert(pk1_key.clone(), sig1.clone());
        wsh_psbt_2.inputs[0]
            .partial_sigs
            .insert(pk2_key, sig2.clone());

        let half_analyzed = rpc.result(
            "analyzepsbt",
            &format!(r#"["{}"]"#, wsh_psbt_1.encode_base64()),
        );
        assert!(half_analyzed.contains(r#""next":"signer""#));

        let combined_wsh = parse_json_str(&rpc.result(
            "combinepsbt",
            &format!(
                r#"[["{}","{}"]]"#,
                wsh_psbt_1.encode_base64(),
                wsh_psbt_2.encode_base64()
            ),
        ));
        let fin_wsh = rpc.result("finalizepsbt", &format!(r#"["{combined_wsh}",true]"#));
        assert!(fin_wsh.contains(r#""complete":true"#));
        assert!(fin_wsh.contains(r#""hex""#));

        let p2sh_redeem = p2wpkh_script(&pk1);
        let mut p2sh_wpkh = make_spending_psbt(
            bitcoin_hashes::sha256d::Hash::from_byte_array([0x33; 32]),
            0,
            50_000,
        );
        p2sh_wpkh.inputs[0].witness_utxo = Some(utxo_output(60_000, p2sh_script(&p2sh_redeem)));
        let missing_redeem = rpc.result(
            "analyzepsbt",
            &format!(r#"["{}"]"#, p2sh_wpkh.encode_base64()),
        );
        assert!(missing_redeem.contains(r#""redeemscript""#));
        p2sh_wpkh.inputs[0].redeem_script = Some(p2sh_redeem);
        p2sh_wpkh.inputs[0]
            .partial_sigs
            .insert(pk1_key, sig1.clone());
        let fin_p2sh = rpc.result(
            "finalizepsbt",
            &format!(r#"["{}",true]"#, p2sh_wpkh.encode_base64()),
        );
        assert!(fin_p2sh.contains(r#""complete":true"#));

        let mut p2tr_psbt = make_spending_psbt(
            bitcoin_hashes::sha256d::Hash::from_byte_array([0x44; 32]),
            0,
            40_000,
        );
        p2tr_psbt.inputs[0].witness_utxo = Some(utxo_output(50_000, p2tr_script([0x77; 32])));
        p2tr_psbt.inputs[0].tap_key_sig = Some(vec![0x99; 64]);
        let fin_p2tr = rpc.result(
            "finalizepsbt",
            &format!(r#"["{}",true]"#, p2tr_psbt.encode_base64()),
        );
        assert!(fin_p2tr.contains(r#""complete":true"#));
        assert!(fin_p2tr.contains(r#""hex""#));
    }

    fn json_field<'a>(value: &'a crate::json::Value, key: &str) -> Option<&'a crate::json::Value> {
        let crate::json::Value::Object(fields) = value else {
            panic!("expected JSON object");
        };
        fields.iter().find_map(|(k, v)| (k == key).then_some(v))
    }

    fn json_first_input(value: &crate::json::Value) -> &crate::json::Value {
        let crate::json::Value::Array(inputs) = json_field(value, "inputs").expect("inputs array")
        else {
            panic!("expected inputs array");
        };
        &inputs[0]
    }

    fn analyze(rpc: &Rpc, psbt: &Psbt) -> crate::json::Value {
        let raw = rpc.result("analyzepsbt", &format!(r#"["{}"]"#, psbt.encode_base64()));
        crate::json::parse(raw.as_bytes()).expect("valid analyzepsbt json")
    }

    fn finalize_without_extract(rpc: &Rpc, psbt: &Psbt) -> (bool, Psbt) {
        let raw = rpc.result(
            "finalizepsbt",
            &format!(r#"["{}",false]"#, psbt.encode_base64()),
        );
        let parsed = crate::json::parse(raw.as_bytes()).expect("valid finalizepsbt json");
        let complete = json_field(&parsed, "complete")
            .and_then(crate::json::Value::as_bool)
            .expect("complete bool");
        let psbt_b64 = json_field(&parsed, "psbt")
            .and_then(crate::json::Value::as_str)
            .expect("psbt string");
        let decoded = Psbt::decode_base64_str(psbt_b64).expect("valid returned psbt");
        (complete, decoded)
    }

    #[test]
    fn segwit_v0_native_and_p2sh_wrapped_parity() {
        let rpc = Rpc::new();
        let pk1 = sample_pubkey(11);
        let pk2 = sample_pubkey(12);
        let pk1_key = sample_pubkey_bytes(11);
        let pk2_key = sample_pubkey_bytes(12);
        let sig1 = sample_der_sig(11);
        let sig2 = sample_der_sig(12);
        let pk1_hash_hex = hex_lower(&hash160(&pk1));
        let pk2_hash_hex = hex_lower(&hash160(&pk2));

        let wpkh_redeem = p2wpkh_script(&pk1);
        let mut expected_wpkh_script_sig = Vec::new();
        push_script_data(&mut expected_wpkh_script_sig, &wpkh_redeem);

        let mut native_wpkh = make_spending_psbt(
            bitcoin_hashes::sha256d::Hash::from_byte_array([0x61; 32]),
            0,
            90_000,
        );
        native_wpkh.inputs[0].witness_utxo = Some(utxo_output(100_000, wpkh_redeem.clone()));

        let mut wrapped_wpkh = make_spending_psbt(
            bitcoin_hashes::sha256d::Hash::from_byte_array([0x62; 32]),
            0,
            90_000,
        );
        wrapped_wpkh.inputs[0].witness_utxo = Some(utxo_output(100_000, p2sh_script(&wpkh_redeem)));
        wrapped_wpkh.inputs[0].redeem_script = Some(wpkh_redeem.clone());

        let native_wpkh_a0 = crate::json::parse(
            rpc.result(
                "analyzepsbt",
                &format!(r#"["{}"]"#, native_wpkh.encode_base64()),
            )
            .as_bytes(),
        )
        .expect("valid analyzepsbt json");
        let wrapped_wpkh_a0 = crate::json::parse(
            rpc.result(
                "analyzepsbt",
                &format!(r#"["{}"]"#, wrapped_wpkh.encode_base64()),
            )
            .as_bytes(),
        )
        .expect("valid analyzepsbt json");

        assert_eq!(
            json_field(json_first_input(&native_wpkh_a0), "missing")
                .expect("native missing")
                .to_json(),
            format!(r#"{{"pubkeys":["{pk1_hash_hex}"],"signatures":["{pk1_hash_hex}"]}}"#)
        );
        assert_eq!(
            json_field(json_first_input(&wrapped_wpkh_a0), "missing")
                .expect("wrapped missing")
                .to_json(),
            format!(r#"{{"pubkeys":["{pk1_hash_hex}"],"signatures":["{pk1_hash_hex}"]}}"#)
        );

        let native_wpkh_vsize = json_field(&native_wpkh_a0, "estimated_vsize")
            .and_then(crate::json::Value::as_i64)
            .expect("native wpkh estimated_vsize");
        let wrapped_wpkh_vsize = json_field(&wrapped_wpkh_a0, "estimated_vsize")
            .and_then(crate::json::Value::as_i64)
            .expect("wrapped wpkh estimated_vsize");
        assert_eq!(native_wpkh_vsize, 110);
        assert_eq!(
            wrapped_wpkh_vsize,
            native_wpkh_vsize + i64::try_from(expected_wpkh_script_sig.len()).expect("len")
        );

        let (native_done, native_unfin) = finalize_without_extract(&rpc, &native_wpkh);
        let (wrapped_done, wrapped_unfin) = finalize_without_extract(&rpc, &wrapped_wpkh);
        assert!(!native_done);
        assert!(!wrapped_done);
        assert!(native_unfin.inputs[0].final_script_sig.is_none());
        assert!(native_unfin.inputs[0].final_script_witness.is_none());
        assert!(wrapped_unfin.inputs[0].final_script_sig.is_none());
        assert!(wrapped_unfin.inputs[0].final_script_witness.is_none());

        let origin = KeyOrigin {
            fingerprint: [0x01, 0x02, 0x03, 0x04],
            path: vec![BIP32_HARDENED_BIT | 84, 0],
        };
        native_wpkh.inputs[0]
            .bip32_derivs
            .insert(pk2_key.clone(), origin.clone());
        wrapped_wpkh.inputs[0]
            .bip32_derivs
            .insert(pk2_key.clone(), origin.clone());
        for psbt in [&native_wpkh, &wrapped_wpkh] {
            let analyzed = crate::json::parse(
                rpc.result("analyzepsbt", &format!(r#"["{}"]"#, psbt.encode_base64()))
                    .as_bytes(),
            )
            .expect("valid analyzepsbt json");
            assert_eq!(
                json_field(json_first_input(&analyzed), "missing")
                    .expect("unrelated bip32_derivs still missing pubkey")
                    .to_json(),
                format!(r#"{{"pubkeys":["{pk1_hash_hex}"],"signatures":["{pk1_hash_hex}"]}}"#)
            );
        }

        native_wpkh.inputs[0]
            .bip32_derivs
            .insert(pk1_key.clone(), origin.clone());
        wrapped_wpkh.inputs[0]
            .bip32_derivs
            .insert(pk1_key.clone(), origin);

        let native_wpkh_a1 = crate::json::parse(
            rpc.result(
                "analyzepsbt",
                &format!(r#"["{}"]"#, native_wpkh.encode_base64()),
            )
            .as_bytes(),
        )
        .expect("valid analyzepsbt json");
        let wrapped_wpkh_a1 = crate::json::parse(
            rpc.result(
                "analyzepsbt",
                &format!(r#"["{}"]"#, wrapped_wpkh.encode_base64()),
            )
            .as_bytes(),
        )
        .expect("valid analyzepsbt json");
        assert_eq!(
            json_field(json_first_input(&native_wpkh_a1), "missing")
                .expect("native missing sig only")
                .to_json(),
            format!(r#"{{"signatures":["{pk1_hash_hex}"]}}"#)
        );
        assert_eq!(
            json_field(json_first_input(&wrapped_wpkh_a1), "missing")
                .expect("wrapped missing sig only")
                .to_json(),
            format!(r#"{{"signatures":["{pk1_hash_hex}"]}}"#)
        );

        native_wpkh.inputs[0]
            .partial_sigs
            .insert(pk1_key.clone(), sig1.clone());
        wrapped_wpkh.inputs[0]
            .partial_sigs
            .insert(pk1_key.clone(), sig1.clone());

        let (native_done, native_fin) = finalize_without_extract(&rpc, &native_wpkh);
        let (wrapped_done, wrapped_fin) = finalize_without_extract(&rpc, &wrapped_wpkh);
        assert!(native_done);
        assert!(wrapped_done);
        assert!(native_fin.inputs[0].final_script_sig.is_none());
        assert_eq!(
            wrapped_fin.inputs[0].final_script_sig,
            Some(expected_wpkh_script_sig)
        );
        let expected_wpkh_witness = Some(build_witness(&[sig1.clone(), pk1.clone()]));
        assert_eq!(
            native_fin.inputs[0].final_script_witness,
            expected_wpkh_witness
        );
        assert_eq!(
            wrapped_fin.inputs[0].final_script_witness,
            expected_wpkh_witness
        );

        let ws = multisig_2_of_2(&pk1, &pk2);
        let ws_hash_hex = hex_lower(&sha256(&ws));
        let wsh_redeem = p2wsh_script(&ws);
        let mut expected_wsh_script_sig = Vec::new();
        push_script_data(&mut expected_wsh_script_sig, &wsh_redeem);

        let mut native_wsh = make_spending_psbt(
            bitcoin_hashes::sha256d::Hash::from_byte_array([0x63; 32]),
            0,
            80_000,
        );
        native_wsh.inputs[0].witness_utxo = Some(utxo_output(100_000, wsh_redeem.clone()));

        let mut wrapped_wsh = make_spending_psbt(
            bitcoin_hashes::sha256d::Hash::from_byte_array([0x64; 32]),
            0,
            80_000,
        );
        wrapped_wsh.inputs[0].witness_utxo = Some(utxo_output(100_000, p2sh_script(&wsh_redeem)));
        wrapped_wsh.inputs[0].redeem_script = Some(wsh_redeem.clone());

        for psbt in [&native_wsh, &wrapped_wsh] {
            let analyzed = crate::json::parse(
                rpc.result("analyzepsbt", &format!(r#"["{}"]"#, psbt.encode_base64()))
                    .as_bytes(),
            )
            .expect("valid analyzepsbt json");
            assert!(json_field(&analyzed, "estimated_vsize").is_none());
            assert_eq!(
                json_field(json_first_input(&analyzed), "missing")
                    .expect("missing witnessscript")
                    .to_json(),
                format!(r#"{{"witnessscript":"{ws_hash_hex}"}}"#)
            );
            let (done, unfin) = finalize_without_extract(&rpc, psbt);
            assert!(!done);
            assert!(unfin.inputs[0].final_script_sig.is_none());
            assert!(unfin.inputs[0].final_script_witness.is_none());
        }

        let wrong_ws = p2pkh_script(&pk1);
        native_wsh.inputs[0].witness_script = Some(wrong_ws.clone());
        wrapped_wsh.inputs[0].witness_script = Some(wrong_ws);
        for psbt in [&native_wsh, &wrapped_wsh] {
            let analyzed = crate::json::parse(
                rpc.result("analyzepsbt", &format!(r#"["{}"]"#, psbt.encode_base64()))
                    .as_bytes(),
            )
            .expect("valid analyzepsbt json");
            assert!(json_field(&analyzed, "estimated_vsize").is_none());
            assert_eq!(
                json_field(json_first_input(&analyzed), "missing")
                    .expect("mismatched witnessscript")
                    .to_json(),
                format!(r#"{{"witnessscript":"{ws_hash_hex}"}}"#)
            );
            let (done, unfin) = finalize_without_extract(&rpc, psbt);
            assert!(!done);
            assert!(unfin.inputs[0].final_script_sig.is_none());
            assert!(unfin.inputs[0].final_script_witness.is_none());
        }

        native_wsh.inputs[0].witness_script = Some(ws.clone());
        wrapped_wsh.inputs[0].witness_script = Some(ws.clone());
        native_wsh.inputs[0]
            .partial_sigs
            .insert(pk1_key.clone(), sig1.clone());
        wrapped_wsh.inputs[0]
            .partial_sigs
            .insert(pk1_key, sig1.clone());

        let native_wsh_a = crate::json::parse(
            rpc.result(
                "analyzepsbt",
                &format!(r#"["{}"]"#, native_wsh.encode_base64()),
            )
            .as_bytes(),
        )
        .expect("valid analyzepsbt json");
        let wrapped_wsh_a = crate::json::parse(
            rpc.result(
                "analyzepsbt",
                &format!(r#"["{}"]"#, wrapped_wsh.encode_base64()),
            )
            .as_bytes(),
        )
        .expect("valid analyzepsbt json");
        assert_eq!(
            json_field(json_first_input(&native_wsh_a), "missing")
                .expect("native wsh missing")
                .to_json(),
            format!(r#"{{"signatures":["{pk2_hash_hex}"]}}"#)
        );
        assert_eq!(
            json_field(json_first_input(&wrapped_wsh_a), "missing")
                .expect("wrapped wsh missing")
                .to_json(),
            format!(r#"{{"signatures":["{pk2_hash_hex}"]}}"#)
        );
        let native_wsh_vsize = json_field(&native_wsh_a, "estimated_vsize")
            .and_then(crate::json::Value::as_i64)
            .expect("native wsh estimated_vsize");
        let wrapped_wsh_vsize = json_field(&wrapped_wsh_a, "estimated_vsize")
            .and_then(crate::json::Value::as_i64)
            .expect("wrapped wsh estimated_vsize");
        assert_eq!(native_wsh_vsize, 138);
        assert_eq!(
            wrapped_wsh_vsize,
            native_wsh_vsize + i64::try_from(expected_wsh_script_sig.len()).expect("len")
        );

        let (native_done, native_unfin) = finalize_without_extract(&rpc, &native_wsh);
        let (wrapped_done, wrapped_unfin) = finalize_without_extract(&rpc, &wrapped_wsh);
        assert!(!native_done);
        assert!(!wrapped_done);
        assert!(native_unfin.inputs[0].final_script_sig.is_none());
        assert!(native_unfin.inputs[0].final_script_witness.is_none());
        assert!(wrapped_unfin.inputs[0].final_script_sig.is_none());
        assert!(wrapped_unfin.inputs[0].final_script_witness.is_none());

        native_wsh.inputs[0]
            .partial_sigs
            .insert(pk2_key.clone(), sig2.clone());
        wrapped_wsh.inputs[0]
            .partial_sigs
            .insert(pk2_key, sig2.clone());

        let (native_done, native_fin) = finalize_without_extract(&rpc, &native_wsh);
        let (wrapped_done, wrapped_fin) = finalize_without_extract(&rpc, &wrapped_wsh);
        assert!(native_done);
        assert!(wrapped_done);
        assert!(native_fin.inputs[0].final_script_sig.is_none());
        assert_eq!(
            wrapped_fin.inputs[0].final_script_sig,
            Some(expected_wsh_script_sig)
        );
        let expected_wsh_witness = Some(build_witness(&[Vec::new(), sig1, sig2, ws]));
        assert_eq!(
            native_fin.inputs[0].final_script_witness,
            expected_wsh_witness
        );
        assert_eq!(
            wrapped_fin.inputs[0].final_script_witness,
            expected_wsh_witness
        );

        let p2tr_redeem = p2tr_script([0x77; 32]);
        let p2sh_p2tr_funding = make_funding_tx(100_000, p2sh_script(&p2tr_redeem));
        let mut p2sh_p2tr = make_spending_psbt(p2sh_p2tr_funding.txid(), 0, 90_000);
        p2sh_p2tr.inputs[0].non_witness_utxo = Some(p2sh_p2tr_funding);
        p2sh_p2tr.inputs[0].redeem_script = Some(p2tr_redeem);
        p2sh_p2tr.inputs[0].tap_key_sig = Some(vec![0x99; 64]);
        let p2sh_p2tr_a = crate::json::parse(
            rpc.result(
                "analyzepsbt",
                &format!(r#"["{}"]"#, p2sh_p2tr.encode_base64()),
            )
            .as_bytes(),
        )
        .expect("valid analyzepsbt json");
        assert!(json_field(&p2sh_p2tr_a, "estimated_vsize").is_none());
        let (p2sh_p2tr_done, p2sh_p2tr_fin) = finalize_without_extract(&rpc, &p2sh_p2tr);
        assert!(!p2sh_p2tr_done);
        assert!(p2sh_p2tr_fin.inputs[0].final_script_sig.is_none());
        assert!(p2sh_p2tr_fin.inputs[0].final_script_witness.is_none());
    }

    #[test]
    fn psbt_rejects_conflicting_utxos_bad_taproot_and_unsafe_finalization() {
        let rpc = Rpc::new();
        let pk1 = sample_pubkey(1);
        let pk1_key = sample_pubkey_bytes(1);
        let sig1 = sample_der_sig(1);

        let funding = make_funding_tx(100_000, p2wpkh_script(&pk1));
        let mut base = make_spending_psbt(funding.txid(), 0, 90_000);
        let mut with_full = base.clone();
        with_full.inputs[0].non_witness_utxo = Some(funding.clone());
        let mut with_forged_witness = base.clone();
        with_forged_witness.inputs[0].witness_utxo =
            Some(utxo_output(500_000, p2wpkh_script(&pk1)));
        assert_eq!(
            rpc.error(
                "combinepsbt",
                &format!(
                    r#"[["{}","{}"]]"#,
                    with_full.encode_base64(),
                    with_forged_witness.encode_base64()
                ),
            )
            .0,
            super::super::RPC_INVALID_PARAMETER
        );

        let mut tx_bytes = Vec::new();
        base.unsigned_tx.encode_without_witness(&mut tx_bytes);
        let mut full_raw = Vec::new();
        funding.encode(&mut full_raw);
        let mut forged_utxo = Vec::new();
        crate::transaction::TxOut {
            value: 500_000,
            script_pubkey: p2wpkh_script(&pk1),
        }
        .encode(&mut forged_utxo);
        let mut mismatch_raw = Vec::new();
        mismatch_raw.extend_from_slice(&PSBT_MAGIC);
        write_kv_typed(&mut mismatch_raw, PSBT_GLOBAL_UNSIGNED_TX, &[], &tx_bytes);
        mismatch_raw.push(0x00);
        write_kv_typed(&mut mismatch_raw, PSBT_IN_NON_WITNESS_UTXO, &[], &full_raw);
        write_kv_typed(&mut mismatch_raw, PSBT_IN_WITNESS_UTXO, &[], &forged_utxo);
        mismatch_raw.push(0x00);
        mismatch_raw.push(0x00);
        assert_eq!(
            Psbt::decode_bytes(&mismatch_raw).unwrap_err().code,
            super::super::RPC_DESERIALIZATION_ERROR
        );

        let mut bad_schnorr = Vec::new();
        bad_schnorr.extend_from_slice(&PSBT_MAGIC);
        write_kv_typed(&mut bad_schnorr, PSBT_GLOBAL_UNSIGNED_TX, &[], &tx_bytes);
        bad_schnorr.push(0x00);
        let mut invalid_sig = vec![0x99; 65];
        invalid_sig[64] = 0x00;
        write_kv_typed(&mut bad_schnorr, PSBT_IN_TAP_KEY_SIG, &[], &invalid_sig);
        bad_schnorr.push(0x00);
        bad_schnorr.push(0x00);
        assert_eq!(
            Psbt::decode_bytes(&bad_schnorr).unwrap_err().code,
            super::super::RPC_DESERIALIZATION_ERROR
        );

        let mut bad_control = Vec::new();
        bad_control.extend_from_slice(&PSBT_MAGIC);
        write_kv_typed(&mut bad_control, PSBT_GLOBAL_UNSIGNED_TX, &[], &tx_bytes);
        bad_control.push(0x00);
        write_kv_typed(
            &mut bad_control,
            PSBT_IN_TAP_LEAF_SCRIPT,
            &[0xc0, 0x01],
            &[crate::script::OP_1, crate::script::TAPROOT_LEAF_TAPSCRIPT],
        );
        bad_control.push(0x00);
        bad_control.push(0x00);
        assert_eq!(
            Psbt::decode_bytes(&bad_control).unwrap_err().code,
            super::super::RPC_DESERIALIZATION_ERROR
        );

        base.inputs[0].witness_utxo = Some(utxo_output(100_000, p2pkh_script(&pk1)));
        base.inputs[0]
            .partial_sigs
            .insert(pk1_key.clone(), sig1.clone());
        let legacy_only_witness_analysis =
            rpc.result("analyzepsbt", &format!(r#"["{}"]"#, base.encode_base64()));
        assert!(legacy_only_witness_analysis.contains(r#""has_utxo":false"#));
        assert!(legacy_only_witness_analysis.contains(r#""next":"updater""#));
        let legacy_only_witness_fin = rpc.result(
            "finalizepsbt",
            &format!(r#"["{}",true]"#, base.encode_base64()),
        );
        assert!(legacy_only_witness_fin.contains(r#""complete":false"#));

        let mut sighash_mismatch = make_spending_psbt(funding.txid(), 0, 90_000);
        sighash_mismatch.inputs[0].witness_utxo = Some(utxo_output(100_000, p2wpkh_script(&pk1)));
        sighash_mismatch.inputs[0].sighash_type = Some(0x02);
        sighash_mismatch.inputs[0]
            .partial_sigs
            .insert(pk1_key.clone(), sig1.clone());
        let mismatch_fin = rpc.result(
            "finalizepsbt",
            &format!(r#"["{}",true]"#, sighash_mismatch.encode_base64()),
        );
        assert!(mismatch_fin.contains(r#""complete":false"#));

        let mut final_without_utxo = make_spending_psbt(funding.txid(), 0, 90_000);
        final_without_utxo.inputs[0].final_script_sig = Some(vec![0x51]);
        let final_no_utxo_analysis = rpc.result(
            "analyzepsbt",
            &format!(r#"["{}"]"#, final_without_utxo.encode_base64()),
        );
        assert!(final_no_utxo_analysis.contains(r#""has_utxo":false"#));
        assert!(final_no_utxo_analysis.contains(r#""is_final":false"#));
        assert!(final_no_utxo_analysis.contains(r#""next":"updater""#));
        assert!(!final_no_utxo_analysis.contains(r#""next":"extractor""#));

        let mut joined_a = make_spending_psbt(
            bitcoin_hashes::sha256d::Hash::from_byte_array([0x51; 32]),
            0,
            40_000,
        );
        joined_a.inputs[0].final_script_sig = Some(vec![0x51]);
        let mut joined_b = make_spending_psbt(
            bitcoin_hashes::sha256d::Hash::from_byte_array([0x52; 32]),
            0,
            40_000,
        );
        joined_b.inputs[0].partial_sigs.insert(pk1_key, sig1);
        let joined_b64 = parse_json_str(&rpc.result(
            "joinpsbts",
            &format!(
                r#"[["{}","{}"]]"#,
                joined_a.encode_base64(),
                joined_b.encode_base64()
            ),
        ));
        let joined = Psbt::decode_base64_str(&joined_b64).expect("joined psbt");
        assert!(!joined.inputs[0].is_final());
        assert!(joined.inputs[1].partial_sigs.is_empty());

        let txid_a = sample_txid_hex(0x61);
        let txid_b = sample_txid_hex(0x62);
        let height_psbt = parse_json_str(&rpc.result(
            "createpsbt",
            &format!(r#"[[{{"txid":"{txid_a}","vout":0}}],[{{"{REGTEST_P2WPKH_ADDR}":0.1}}],100]"#),
        ));
        let time_psbt = parse_json_str(&rpc.result(
            "createpsbt",
            &format!(
                r#"[[{{"txid":"{txid_b}","vout":0}}],[{{"{REGTEST_P2WPKH_ADDR}":0.1}}],600000000]"#
            ),
        ));
        assert_eq!(
            rpc.error(
                "joinpsbts",
                &format!(r#"[["{height_psbt}","{time_psbt}"]]"#),
            )
            .0,
            super::super::RPC_INVALID_PARAMETER
        );

        assert_eq!(
            rpc.error(
                "createrawtransaction",
                &format!(
                    r#"[[{{"txid":"{txid_a}","txid":"{txid_b}","vout":0}}],[{{"{REGTEST_P2WPKH_ADDR}":0.1}}]]"#
                ),
            )
            .0,
            super::super::RPC_INVALID_PARAMETER
        );
        assert_eq!(
            rpc.error(
                "createrawtransaction",
                &format!(
                    r#"[[{{"txid":"{txid_a}","vout":5000000000}}],[{{"{REGTEST_P2WPKH_ADDR}":0.1}}]]"#
                ),
            )
            .0,
            super::super::RPC_INVALID_PARAMETER
        );
    }

    #[test]
    fn help_lists_rawtx_and_psbt_methods() {
        let rpc = Rpc::new();
        let all_help = parse_json_str(&rpc.result("help", "[]"));
        let expected = [
            "analyzepsbt",
            "combinepsbt",
            "combinerawtransaction",
            "converttopsbt",
            "createpsbt",
            "createrawtransaction",
            "decodepsbt",
            "descriptorprocesspsbt",
            "finalizepsbt",
            "joinpsbts",
            "utxoupdatepsbt",
        ];
        for method in expected {
            assert!(all_help.contains(method), "missing {method} in help");
            let detail = parse_json_str(&rpc.result("help", &format!(r#"["{method}"]"#)));
            assert!(detail.starts_with(method), "bad detail help for {method}");
        }
    }

    #[test]
    fn signrawtransactionwithkey_signs_legacy_segwit_p2sh_and_taproot() {
        const WIF_1: &str = "cMahea7zqjxrtgAbB7LSGbcQUr1uX1ojuat9jZodMN87JcbXMTcA";

        let rpc = Rpc::new();
        let key1 =
            super::super::signmessage::decode_wif(WIF_1, crate::chainparams::Network::Regtest)
                .unwrap();
        let pk1 = secp256k1::PublicKey::from_secret_key(&key1.secret_key).serialize();
        let pkh1 = bitcoin_hashes::hash160::Hash::hash(&pk1).to_byte_array();

        let p2pkh_spk = crate::script::p2wpkh_script_code(pkh1).to_vec();
        let mut p2wpkh_spk = vec![crate::script::OP_0, 20];
        p2wpkh_spk.extend_from_slice(&pkh1);
        let p2sh_p2wpkh_hash = bitcoin_hashes::hash160::Hash::hash(&p2wpkh_spk).to_byte_array();
        let p2sh_p2wpkh_spk = crate::script::p2sh_script(p2sh_p2wpkh_hash);

        let mut p2sh_p2pkh_redeem = crate::script::p2wpkh_script_code(pkh1).to_vec();
        let p2sh_p2pkh_spk = crate::script::p2sh_script(
            bitcoin_hashes::hash160::Hash::hash(&p2sh_p2pkh_redeem).to_byte_array(),
        );

        let wsh_inner = crate::script::p2wpkh_script_code(pkh1).to_vec();
        let wsh_hash = bitcoin_hashes::sha256::Hash::hash(&wsh_inner).to_byte_array();
        let mut p2wsh_spk = vec![crate::script::OP_0, 32];
        p2wsh_spk.extend_from_slice(&wsh_hash);

        let keypair = secp256k1::Keypair::from_secret_key(&key1.secret_key);
        let (xonly, _) = keypair.x_only_public_key();
        let tweak_bytes = crate::script::taproot_key_path_tweak(xonly.to_byte_array());
        let tweak = secp256k1::Scalar::from_be_bytes(tweak_bytes).unwrap();
        let tweaked = keypair.add_xonly_tweak(&tweak).unwrap();
        let (output_key, _) = tweaked.x_only_public_key();
        let mut p2tr_spk = vec![crate::script::OP_1, 32];
        p2tr_spk.extend_from_slice(&output_key.to_byte_array());

        let txid_a = "11".repeat(32);
        let txid_b = "22".repeat(32);
        let txid_c = "33".repeat(32);
        let txid_d = "44".repeat(32);
        let txid_e = "55".repeat(32);
        let txid_f = "66".repeat(32);

        let unsigned_hex = parse_json_str(&rpc.result(
            "createrawtransaction",
            &format!(
                r#"[[{{"txid":"{txid_a}","vout":0}},{{"txid":"{txid_b}","vout":0}},{{"txid":"{txid_c}","vout":0}},{{"txid":"{txid_d}","vout":0}},{{"txid":"{txid_e}","vout":0}},{{"txid":"{txid_f}","vout":0}}],[{{"{REGTEST_P2WPKH_ADDR}":0.5}}]]"#
            ),
        ));

        let prevtxs = format!(
            r#"[
                {{"txid":"{txid_a}","vout":0,"scriptPubKey":"{}","amount":0.1}},
                {{"txid":"{txid_b}","vout":0,"scriptPubKey":"{}","amount":0.1}},
                {{"txid":"{txid_c}","vout":0,"scriptPubKey":"{}","redeemScript":"{}","amount":0.1}},
                {{"txid":"{txid_d}","vout":0,"scriptPubKey":"{}","redeemScript":"{}","amount":0.1}},
                {{"txid":"{txid_e}","vout":0,"scriptPubKey":"{}","witnessScript":"{}","amount":0.1}},
                {{"txid":"{txid_f}","vout":0,"scriptPubKey":"{}","amount":0.1}}
            ]"#,
            hex_lower(&p2pkh_spk),
            hex_lower(&p2wpkh_spk),
            hex_lower(&p2sh_p2wpkh_spk),
            hex_lower(&p2wpkh_spk),
            hex_lower(&p2sh_p2pkh_spk),
            hex_lower(&p2sh_p2pkh_redeem),
            hex_lower(&p2wsh_spk),
            hex_lower(&wsh_inner),
            hex_lower(&p2tr_spk),
        );
        p2sh_p2pkh_redeem.clear();

        let signed = rpc.result(
            "signrawtransactionwithkey",
            &format!(r#"["{unsigned_hex}",["{WIF_1}"],{prevtxs},"ALL"]"#),
        );
        assert!(signed.contains(r#""complete":true"#), "{signed}");
        assert!(!signed.contains(r#""errors""#), "{signed}");

        let signed_default = rpc.result(
            "signrawtransactionwithkey",
            &format!(r#"["{unsigned_hex}",["{WIF_1}"],{prevtxs}]"#),
        );
        assert!(
            signed_default.contains(r#""complete":true"#),
            "{signed_default}"
        );

        let incomplete = rpc.result(
            "signrawtransactionwithkey",
            &format!(r#"["{unsigned_hex}",[],{prevtxs}]"#),
        );
        assert!(incomplete.contains(r#""complete":false"#), "{incomplete}");
        assert!(incomplete.contains(r#""errors""#), "{incomplete}");

        assert_eq!(
            rpc.error(
                "signrawtransactionwithkey",
                &format!(r#"["{unsigned_hex}",["{WIF_1}"],{prevtxs},"BOGUS"]"#),
            )
            .0,
            super::super::RPC_INVALID_PARAMETER
        );
        assert_eq!(
            rpc.error(
                "signrawtransactionwithkey",
                &format!(
                    r#"["{unsigned_hex}",["KwDiBf89QgGbjEhKnhXJuH7LrciVrZi3qYjgd9M7rFU73sVHnoWn"]]"#
                ),
            )
            .0,
            super::super::RPC_INVALID_ADDRESS_OR_KEY
        );
    }

    const SIGNING_WIFS: [&str; 3] = [
        "cMahea7zqjxrtgAbB7LSGbcQUr1uX1ojuat9jZodMN87JcbXMTcA",
        "cMahea7zqjxrtgAbB7LSGbcQUr1uX1ojuat9jZodMN87K7XCyj5v",
        "cMahea7zqjxrtgAbB7LSGbcQUr1uX1ojuat9jZodMN87KcLPVfXz",
    ];

    fn signing_public_key(wif: &str) -> [u8; 33] {
        let key = super::super::signmessage::decode_wif(wif, crate::chainparams::Network::Regtest)
            .unwrap();
        secp256k1::PublicKey::from_secret_key(&key.secret_key).serialize()
    }

    fn transaction_hex(inputs_count: u8, outputs_count: usize) -> String {
        let inputs = (0..inputs_count)
            .map(|index| crate::transaction::TxIn {
                previous_output: signing_outpoint(index),
                script_sig: Vec::new(),
                sequence: u32::MAX,
                witness: crate::transaction::Witness::default(),
            })
            .collect();
        let outputs = vec![super::super::mempool::tests::output(1_000); outputs_count];
        let tx = super::build_transaction(2, inputs, outputs, 0).unwrap();
        let mut raw = Vec::new();
        tx.encode(&mut raw);
        hex_lower(&raw)
    }

    fn signing_outpoint(index: u8) -> crate::transaction::OutPoint {
        crate::transaction::OutPoint {
            txid: bitcoin_hashes::sha256d::Hash::from_byte_array([index + 1; 32]),
            vout: 0,
        }
    }

    fn prevtx(index: u8, script_pubkey: &[u8], rest: &str) -> String {
        format!(
            r#"{{"txid":"{}","vout":0,"scriptPubKey":"{}"{rest}}}"#,
            crate::chain::hash_display(signing_outpoint(index).txid),
            hex_lower(script_pubkey),
        )
    }

    fn expected_missing_amount(script: &[u8]) -> (i64, String) {
        let hex = hex_lower(script);
        assert!(hex.len() >= 30);
        (
            super::super::RPC_TYPE_ERROR,
            format!(
                "Missing amount for CTxOut(nValue=21000000.00000000, scriptPubKey={})",
                &hex[..30]
            ),
        )
    }

    fn sign_with(rpc: &Rpc, hex: &str, wif: &str, prevtxs: &str, hash_type: &str) -> String {
        rpc.result(
            "signrawtransactionwithkey",
            &format!(r#"["{hex}",["{wif}"],[{prevtxs}],"{hash_type}"]"#),
        )
    }

    fn signed_hex(signed: &str) -> String {
        let (_, rest) = signed.split_once(r#""hex":""#).unwrap();
        String::from(rest.split_once('"').unwrap().0)
    }

    #[test]
    fn signrawtransactionwithkey_keeps_the_signatures_of_the_other_signers() {
        let rpc = Rpc::new();
        let [first, second, third] = SIGNING_WIFS;
        let mut script = vec![crate::script::OP_1 + 1];
        for wif in SIGNING_WIFS {
            push_script_data(&mut script, &signing_public_key(wif));
        }
        script.push(crate::script::OP_1 + 2);
        script.push(crate::script::OP_CHECKMULTISIG);
        let hex = transaction_hex(3, 1);
        let script_hex = hex_lower(&script);
        let prevtxs = [
            prevtx(0, &script, ""),
            prevtx(
                1,
                &p2sh_script(&script),
                &format!(r#","redeemScript":"{script_hex}""#),
            ),
            prevtx(
                2,
                &p2wsh_script(&script),
                &format!(r#","witnessScript":"{script_hex}","amount":1"#),
            ),
        ]
        .join(",");
        for (one, two) in [(first, third), (third, first), (second, third)] {
            let partial = sign_with(&rpc, &hex, one, &prevtxs, "ALL");
            assert!(partial.contains(r#""complete":false"#), "{partial}");
            assert_eq!(
                partial.matches("possibly need more signatures").count(),
                3,
                "{partial}"
            );
            let again = sign_with(&rpc, &signed_hex(&partial), one, &prevtxs, "ALL");
            assert_eq!(again, partial);
            let complete = sign_with(&rpc, &signed_hex(&partial), two, &prevtxs, "NONE");
            assert!(complete.contains(r#""complete":true"#), "{complete}");
        }
    }

    #[test]
    fn signrawtransactionwithkey_finds_a_coin_that_the_mempool_spends() {
        let rpc = Rpc::new();
        let first = spend(&[coin(0)], vec![output(9_990_000)]);
        rpc.result("sendrawtransaction", &format!(r#"["{}"]"#, hex(&first)));
        let replacement = spend(&[coin(0)], vec![output(9_900_000)]);
        let signed = rpc.result(
            "signrawtransactionwithkey",
            &format!(r#"["{}",[]]"#, hex(&replacement)),
        );
        assert!(signed.contains(r#""complete":true"#), "{signed}");
        assert_eq!(signed_hex(&signed), hex(&replacement));

        let outpoint = coin(0);
        let prevtx = |amount: &str| {
            format!(
                r#"["{}",[],[{{"txid":"{}","vout":{},"scriptPubKey":"{}","witnessScript":"51"{amount}}}]]"#,
                hex(&replacement),
                crate::chain::hash_display(outpoint.txid),
                outpoint.vout,
                hex_lower(&output(0).script_pubkey),
            )
        };
        for amount in ["", r#","amount":0.1"#] {
            assert_eq!(
                rpc.result("signrawtransactionwithkey", &prevtx(amount)),
                signed
            );
        }
        assert_eq!(
            rpc.error("signrawtransactionwithkey", &prevtx(r#","amount":0.2"#)),
            (
                super::super::RPC_DESERIALIZATION_ERROR,
                String::from("Previous output amount mismatch")
            )
        );
    }

    #[test]
    fn signrawtransactionwithkey_signs_with_an_uncompressed_key_only_without_a_witness() {
        const WIF: &str = "91avARGdfge8E4tZfYLoxeJ5sGBdNJQH4kvjJoQFacbgwmaKkrx";
        let rpc = Rpc::new();
        let key = super::super::signmessage::decode_wif(WIF, crate::chainparams::Network::Regtest)
            .unwrap();
        let public_key =
            secp256k1::PublicKey::from_secret_key(&key.secret_key).serialize_uncompressed();
        let mut p2pk = Vec::new();
        push_script_data(&mut p2pk, &public_key);
        p2pk.push(crate::script::OP_CHECKSIG);
        let witness_script = format!(r#","witnessScript":"{}","amount":1"#, hex_lower(&p2pk));
        for (prevtx, is_complete) in [
            (prevtx(0, &p2pk, ""), true),
            (prevtx(0, &p2pkh_script(&public_key), ""), true),
            (prevtx(0, &p2wsh_script(&p2pk), &witness_script), false),
        ] {
            let signed = sign_with(&rpc, &transaction_hex(1, 1), WIF, &prevtx, "ALL");
            assert_eq!(
                signed.contains(r#""complete":true"#),
                is_complete,
                "{signed}"
            );
            assert!(is_complete || signed.contains("empty witness"), "{signed}");
        }
    }

    #[test]
    fn signrawtransactionwithkey_signs_taproot_only_over_known_outputs() {
        let rpc = Rpc::new();
        let [wif, ..] = SIGNING_WIFS;
        let public_key = signing_public_key(wif);
        let xonly: [u8; 32] = public_key[1..].try_into().unwrap();
        let known = prevtx(0, &p2tr_script(xonly), r#","amount":1"#);
        let sibling = p2pkh_script(&public_key);
        let no_amount = format!("{known},{}", prevtx(1, &sibling, ""));
        let tx_hex = transaction_hex(2, 2);
        for hash_type in ["DEFAULT", "ALL", "NONE", "SINGLE"] {
            let signed = sign_with(&rpc, &tx_hex, wif, &known, hash_type);
            assert!(
                signed.contains("Input not found or already spent"),
                "{signed}"
            );
            assert!(signed.contains("empty witness"), "{signed}");
            assert_eq!(
                rpc.error(
                    "signrawtransactionwithkey",
                    &format!(r#"["{tx_hex}",["{wif}"],[{no_amount}],"{hash_type}"]"#),
                ),
                expected_missing_amount(&sibling),
                "{hash_type}"
            );
        }
        for hash_type in [
            "ALL|ANYONECANPAY",
            "NONE|ANYONECANPAY",
            "SINGLE|ANYONECANPAY",
        ] {
            let partial = sign_with(&rpc, &tx_hex, wif, &known, hash_type);
            assert!(
                partial.contains("Input not found or already spent"),
                "{partial}"
            );
            assert_eq!(partial.matches(r#""error":"#).count(), 1, "{partial}");
            let signed = sign_with(&rpc, &tx_hex, wif, &no_amount, hash_type);
            assert!(signed.contains(r#""complete":true"#), "{signed}");
            assert!(!signed.contains(r#""errors""#), "{signed}");
        }
    }

    #[test]
    fn signrawtransactionwithkey_reports_missing_siblings_in_input_order() {
        let rpc = Rpc::new();
        let [wif, ..] = SIGNING_WIFS;
        let public_key = signing_public_key(wif);
        let xonly = public_key[1..].try_into().unwrap();
        let taproot = prevtx(0, &p2tr_script(xonly), r#","amount":0"#);
        let first_script = p2pkh_script(&public_key);
        let legacy = prevtx(1, &first_script, "");
        let tx_hex = transaction_hex(3, 1);
        let prevtxs = format!("{taproot},{legacy}");
        let partial = sign_with(&rpc, &tx_hex, wif, &prevtxs, "DEFAULT");
        assert!(
            partial.contains("Input not found or already spent"),
            "{partial}"
        );
        assert!(partial.contains("empty witness"), "{partial}");
        assert_eq!(partial.matches(r#""error":"#).count(), 2, "{partial}");

        let last = prevtx(2, &p2wpkh_script(&public_key), "");
        assert_eq!(
            rpc.error(
                "signrawtransactionwithkey",
                &format!(r#"["{tx_hex}",["{wif}"],[{last},{prevtxs}]]"#),
            ),
            expected_missing_amount(&first_script)
        );
    }

    #[test]
    fn signrawtransactionwithkey_never_signs_single_without_an_output() {
        let rpc = Rpc::new();
        let [wif, ..] = SIGNING_WIFS;
        let public_key = signing_public_key(wif);
        let xonly: [u8; 32] = public_key[1..].try_into().unwrap();
        for (script_pubkey, amount) in [
            (p2pkh_script(&public_key), ""),
            (p2wpkh_script(&public_key), r#","amount":1"#),
            (p2tr_script(xonly), r#","amount":1"#),
        ] {
            let prevtxs = [
                prevtx(0, &script_pubkey, r#","amount":1"#),
                prevtx(1, &script_pubkey, amount),
            ]
            .join(",");
            for hash_type in ["SINGLE", "SINGLE|ANYONECANPAY"] {
                let signed = sign_with(&rpc, &transaction_hex(2, 1), wif, &prevtxs, hash_type);
                assert!(signed.contains(r#""complete":false"#), "{signed}");
                let raw = decode_hex_str(&signed_hex(&signed));
                let tx = crate::transaction::Transaction::decode(&mut raw.as_slice()).unwrap();
                let is_unsigned = |input: &crate::transaction::TxIn| {
                    input.script_sig.is_empty() && input.witness.is_empty()
                };
                assert!(!is_unsigned(&tx.inputs()[0]));
                assert!(is_unsigned(&tx.inputs()[1]));
                let signed = sign_with(&rpc, &transaction_hex(2, 2), wif, &prevtxs, hash_type);
                let is_complete = !amount.is_empty() || script_pubkey.len() == 25;
                assert_eq!(
                    signed.contains(r#""complete":true"#),
                    is_complete,
                    "{signed}"
                );
            }
        }
    }

    #[test]
    fn signrawtransactionwithkey_refuses_transactions_it_cannot_check() {
        let rpc = Rpc::new();
        let [wif, ..] = SIGNING_WIFS;
        let error = |hex: &str| {
            rpc.error(
                "signrawtransactionwithkey",
                &format!(r#"["{hex}",["{wif}"]]"#),
            )
        };
        let no_outputs = error(&transaction_hex(1, 0));
        assert_eq!(no_outputs.0, super::super::RPC_INVALID_PARAMETER);
        let one = transaction_hex(1, 1);
        let input = &one[10..10 + 82];
        let twice = one.replacen(&format!("01{input}"), &format!("02{input}{input}"), 1);
        assert_ne!(twice, one);
        assert_eq!(error(&twice).0, super::super::RPC_INVALID_PARAMETER);
        let null = format!("{}{}", "00".repeat(32), "ffffffff");
        let coinbase = one.replacen(&input[..72], &null, 1);
        assert_ne!(coinbase, one);
        let coinbase = error(&coinbase);
        assert_eq!(coinbase.0, super::super::RPC_INVALID_PARAMETER);
        assert!(coinbase.1.contains("coinbase"), "{}", coinbase.1);
    }

    #[test]
    fn signrawtransactionwithkey_checks_the_previous_outputs() {
        let rpc = Rpc::new();
        let [wif, other_wif, ..] = SIGNING_WIFS;
        let public_key = signing_public_key(wif);
        let xonly: [u8; 32] = public_key[1..].try_into().unwrap();
        let hex = transaction_hex(1, 1);
        let script = p2pkh_script(&public_key);
        let script_hex = hex_lower(&script);
        let other = hex_lower(&p2wpkh_script(&public_key));
        let p2tr = p2tr_script(xonly);
        let p2tr_prevtx = prevtx(0, &p2tr, "");
        for hash_type in [
            "DEFAULT",
            "ALL",
            "NONE",
            "SINGLE",
            "ALL|ANYONECANPAY",
            "NONE|ANYONECANPAY",
            "SINGLE|ANYONECANPAY",
        ] {
            assert_eq!(
                rpc.error(
                    "signrawtransactionwithkey",
                    &format!(r#"["{hex}",["{wif}"],[{p2tr_prevtx}],"{hash_type}"]"#),
                ),
                expected_missing_amount(&p2tr),
                "{hash_type}"
            );
        }
        let missing_key = sign_with(&rpc, &hex, other_wif, &p2tr_prevtx, "DEFAULT");
        assert!(missing_key.contains(r#""complete":false"#), "{missing_key}");
        assert!(missing_key.contains("empty witness"), "{missing_key}");
        let wrapped = prevtx(
            0,
            &p2sh_script(&p2tr),
            &format!(r#","redeemScript":"{}""#, hex_lower(&p2tr)),
        );
        let unsigned = sign_with(&rpc, &hex, wif, &wrapped, "DEFAULT");
        assert!(unsigned.contains(r#""complete":false"#), "{unsigned}");
        assert_eq!(signed_hex(&unsigned), hex);
        let error = |prevtx: &str| {
            rpc.error(
                "signrawtransactionwithkey",
                &format!(r#"["{hex}",["{wif}"],[{prevtx}]]"#),
            )
        };
        let p2sh = p2sh_script(&script);
        let p2wsh = p2wsh_script(&script);
        let redeem = |hex: &str| format!(r#","redeemScript":"{hex}""#);
        let both = format!(r#"{},"witnessScript":"{script_hex}""#, redeem(&other));
        for (prevtx, code, message) in [
            (
                prevtx(0, &p2wpkh_script(&public_key), ""),
                super::super::RPC_TYPE_ERROR,
                "Missing amount for CTxOut(nValue=21000000.00000000, scriptPubKey=0014751e76e8199196d454941c45d1)",
            ),
            (
                prevtx(0, &p2sh, ""),
                super::super::RPC_INVALID_PARAMETER,
                "Missing redeemScript/witnessScript",
            ),
            (
                prevtx(0, &p2sh, &redeem(&other)),
                super::super::RPC_INVALID_PARAMETER,
                "redeemScript/witnessScript does not match scriptPubKey",
            ),
            (
                prevtx(0, &p2wsh, &redeem(&other)),
                super::super::RPC_INVALID_PARAMETER,
                "redeemScript/witnessScript does not match scriptPubKey",
            ),
            (
                prevtx(0, &p2sh, &both),
                super::super::RPC_INVALID_PARAMETER,
                "redeemScript does not correspond to witnessScript",
            ),
            (
                prevtx(0, &script, "").replace(r#""vout":0"#, r#""vout":-1"#),
                super::super::RPC_DESERIALIZATION_ERROR,
                "vout cannot be negative",
            ),
            (
                prevtx(0, &script, "").replace(r#""vout":0,"#, ""),
                super::super::RPC_TYPE_ERROR,
                "Missing vout",
            ),
        ] {
            assert_eq!(error(&prevtx), (code, String::from(message)), "{prevtx}");
        }
        for script_pubkey in [p2wsh.clone(), p2sh_script(&p2wsh)] {
            let prevtxs = prevtx(
                0,
                &script_pubkey,
                &format!(r#"{},"amount":1"#, redeem(&script_hex)),
            );
            let signed = sign_with(&rpc, &hex, wif, &prevtxs, "DEFAULT");
            assert!(signed.contains(r#""complete":true"#), "{signed}");
        }
        let unknown = rpc.result(
            "signrawtransactionwithkey",
            &format!(r#"["{hex}",["{wif}"]]"#),
        );
        assert!(
            unknown.contains("Input not found or already spent"),
            "{unknown}"
        );
    }

    fn taproot_test_keypair(seed: u8) -> (secp256k1::Keypair, [u8; 32]) {
        let keypair = secp256k1::Keypair::from_secret_bytes([seed; 32]).expect("valid secret");
        let (xonly, _) = keypair.x_only_public_key();
        (keypair, xonly.to_byte_array())
    }

    fn taproot_branch_hash(first: [u8; 32], second: [u8; 32]) -> [u8; 32] {
        use bitcoin_hashes::HashEngine;
        let mut pair = [first, second];
        pair.sort();
        let mut engine = bitcoin_hashes::sha256::Midstate::hash_tag(b"TapBranch").to_engine();
        engine.input(&pair[0]);
        engine.input(&pair[1]);
        bitcoin_hashes::sha256::Hash::from_engine(engine).to_byte_array()
    }

    fn taproot_commit_tree(
        internal_key: [u8; 32],
        leaf_script: &[u8],
        leaf_version: u8,
        merkle_path: &[[u8; 32]],
    ) -> ([u8; 32], Vec<u8>, [u8; 32]) {
        use bitcoin_hashes::HashEngine;
        let mut probe_control = vec![leaf_version];
        probe_control.extend_from_slice(&internal_key);
        let parsed = crate::script::ControlBlock::parse(&probe_control).expect("valid header");
        let tapleaf_hash = crate::script::compute_tapleaf_hash(parsed.leaf_version(), leaf_script);
        let merkle_root = merkle_path.iter().fold(tapleaf_hash, |current, &node| {
            taproot_branch_hash(current, node)
        });
        let mut tweak_engine = bitcoin_hashes::sha256::Midstate::hash_tag(b"TapTweak").to_engine();
        tweak_engine.input(&internal_key);
        tweak_engine.input(&merkle_root);
        let tweak_bytes = bitcoin_hashes::sha256::Hash::from_engine(tweak_engine).to_byte_array();
        let tweak = secp256k1::Scalar::from_be_bytes(tweak_bytes).expect("valid tweak");
        let internal = secp256k1::XOnlyPublicKey::from_byte_array(internal_key).expect("valid key");
        let (output_key, parity) = internal.add_tweak(&tweak).expect("valid tweak add");
        let mut control = vec![leaf_version | parity.to_u8()];
        control.extend_from_slice(&internal_key);
        for node in merkle_path {
            control.extend_from_slice(node);
        }
        (output_key.to_byte_array(), control, tapleaf_hash)
    }

    fn decode_hex_str(text: &str) -> Vec<u8> {
        let (pairs, remainder) = text.as_bytes().as_chunks::<2>();
        assert!(remainder.is_empty());
        let mut out = Vec::with_capacity(pairs.len());
        for &[hi_byte, lo_byte] in pairs {
            let hi = (hi_byte as char).to_digit(16).expect("hex digit");
            let lo = (lo_byte as char).to_digit(16).expect("hex digit");
            out.push(u8::try_from((hi << 4) | lo).expect("byte"));
        }
        out
    }

    fn sign_tapscript_input(
        psbt: &Psbt,
        spent_value: i64,
        spent_spk: &[u8],
        keypair: &secp256k1::Keypair,
        tapleaf_hash: [u8; 32],
        hash_type: u8,
    ) -> Vec<u8> {
        let checked = crate::transaction::HashedTransaction::new(psbt.unsigned_tx.clone())
            .into_checked_regular(&mut std::collections::HashSet::new())
            .expect("valid unsigned tx");
        let spent = [crate::transaction::SpendableOutput::new(
            crate::transaction::Amount::from_satoshis(spent_value).expect("valid amount"),
            crate::transaction::SpendableScript::new(spent_spk.to_vec()).expect("spendable script"),
        )];
        let mut spent_iter = spent.iter();
        let precomputed = checked
            .resolve_inputs(|_| spent_iter.next())
            .expect("resolved inputs")
            .precompute(|output| output);
        let spending = precomputed.spending_input(0).expect("input 0");
        let sighash = crate::script::tapscript_sighash(spending, hash_type, tapleaf_hash)
            .expect("valid tapscript sighash");
        let mut sig = secp256k1::schnorr::sign_no_aux_rand(&sighash, keypair)
            .to_byte_array()
            .to_vec();
        if hash_type != 0 {
            sig.push(hash_type);
        }
        sig
    }

    fn verify_extracted_tx(hex_tx: &str, spent_value: i64, spent_spk: &[u8]) {
        let raw = decode_hex_str(hex_tx);
        let mut cursor = raw.as_slice();
        let tx = crate::transaction::Transaction::decode(&mut cursor).expect("valid decoded tx");
        assert!(cursor.is_empty());
        let checked = crate::transaction::HashedTransaction::new(tx)
            .into_checked_regular(&mut std::collections::HashSet::new())
            .expect("checked tx");
        let spent = [crate::transaction::SpendableOutput::new(
            crate::transaction::Amount::from_satoshis(spent_value).expect("valid amount"),
            crate::transaction::SpendableScript::new(spent_spk.to_vec()).expect("spendable script"),
        )];
        let mut spent_iter = spent.iter();
        let precomputed = checked
            .resolve_inputs(|_| spent_iter.next())
            .expect("resolved inputs")
            .precompute(|output| output);
        let spending = precomputed.spending_input(0).expect("input 0");
        crate::script::verify_script(spending, crate::script::ScriptFlags::STANDARD)
            .expect("finalized transaction passes script verification");
    }

    fn single_key_tapscript(xonly: [u8; 32]) -> Vec<u8> {
        let mut script = vec![32];
        script.extend_from_slice(&xonly);
        script.push(crate::script::OP_CHECKSIG);
        script
    }

    fn checksigverify_chain_tapscript(keys: &[[u8; 32]]) -> Vec<u8> {
        assert!(!keys.is_empty());
        let mut script = Vec::new();
        for (idx, pk) in keys.iter().enumerate() {
            script.push(32);
            script.extend_from_slice(pk);
            if idx + 1 == keys.len() {
                script.push(crate::script::OP_CHECKSIG);
            } else {
                script.push(crate::script::OP_CHECKSIGVERIFY);
            }
        }
        script
    }

    fn checksigadd_threshold_tapscript(required: u8, keys: &[[u8; 32]]) -> Vec<u8> {
        assert!(keys.len() >= 2);
        assert!((1..=16).contains(&required));
        let mut script = Vec::new();
        for (idx, pk) in keys.iter().enumerate() {
            script.push(32);
            script.extend_from_slice(pk);
            if idx == 0 {
                script.push(crate::script::OP_CHECKSIG);
            } else {
                script.push(crate::script::OP_CHECKSIGADD);
            }
        }
        script.push(crate::script::OP_1_OFFSET + required);
        script.push(crate::script::OP_NUMEQUAL);
        script
    }

    #[test]
    fn finalizepsbt_taproot_script_path_single_key_and_key_chain_verify_under_consensus() {
        let rpc = Rpc::new();
        let (_, internal_pk) = taproot_test_keypair(10);
        let (kp1, pk1) = taproot_test_keypair(11);
        let (kp2, pk2) = taproot_test_keypair(12);

        let leaf_script = single_key_tapscript(pk1);
        let (output_key, control, tapleaf_hash) = taproot_commit_tree(
            internal_pk,
            &leaf_script,
            crate::script::TAPROOT_LEAF_TAPSCRIPT,
            &[],
        );
        let spk = p2tr_script(output_key);

        let mut key_path_only = make_spending_psbt(
            bitcoin_hashes::sha256d::Hash::from_byte_array([0x71; 32]),
            0,
            40_000,
        );
        key_path_only.inputs[0].witness_utxo = Some(utxo_output(50_000, spk.clone()));
        let key_path_analysis = crate::json::parse(
            rpc.result(
                "analyzepsbt",
                &format!(r#"["{}"]"#, key_path_only.encode_base64()),
            )
            .as_bytes(),
        )
        .expect("valid json");
        let key_path_vsize = json_field(&key_path_analysis, "estimated_vsize")
            .and_then(crate::json::Value::as_i64)
            .expect("key-path estimated_vsize");

        let mut psbt = key_path_only;
        psbt.inputs[0].tap_internal_key = Some(internal_pk);
        psbt.inputs[0].tap_leaf_scripts.insert(
            control.clone(),
            (leaf_script.clone(), crate::script::TAPROOT_LEAF_TAPSCRIPT),
        );

        let before_sign = rpc.result("analyzepsbt", &format!(r#"["{}"]"#, psbt.encode_base64()));
        assert!(before_sign.contains(r#""next":"signer""#));
        assert!(before_sign.contains(&hex_lower(&pk1)));
        let before_json = crate::json::parse(before_sign.as_bytes()).expect("valid json");
        let script_path_vsize = json_field(&before_json, "estimated_vsize")
            .and_then(crate::json::Value::as_i64)
            .expect("script-path estimated_vsize");
        assert!(script_path_vsize > key_path_vsize);

        let sig1 = sign_tapscript_input(&psbt, 50_000, &spk, &kp1, tapleaf_hash, 0x00);
        psbt.inputs[0]
            .tap_script_sigs
            .insert((pk1, tapleaf_hash), sig1);

        let ready = rpc.result("analyzepsbt", &format!(r#"["{}"]"#, psbt.encode_base64()));
        assert!(ready.contains(r#""next":"finalizer""#));
        assert!(!ready.contains(r#""missing""#));
        assert!(!ready.contains(r#""error""#));

        let fin_no_extract = rpc.result(
            "finalizepsbt",
            &format!(r#"["{}",false]"#, psbt.encode_base64()),
        );
        let fin_no_extract_json =
            crate::json::parse(fin_no_extract.as_bytes()).expect("valid json");
        assert_eq!(
            json_field(&fin_no_extract_json, "complete").and_then(crate::json::Value::as_bool),
            Some(true)
        );
        let finalized_psbt_b64 = json_field(&fin_no_extract_json, "psbt")
            .and_then(crate::json::Value::as_str)
            .expect("finalized psbt");
        let finalized_psbt = Psbt::decode_base64_str(finalized_psbt_b64).expect("decoded psbt");
        assert!(finalized_psbt.inputs[0].is_final());
        assert!(finalized_psbt.inputs[0].tap_script_sigs.is_empty());
        assert!(finalized_psbt.inputs[0].tap_leaf_scripts.is_empty());
        assert!(finalized_psbt.inputs[0].tap_internal_key.is_none());

        let fin_extract = rpc.result(
            "finalizepsbt",
            &format!(r#"["{}",true]"#, psbt.encode_base64()),
        );
        let fin_json = crate::json::parse(fin_extract.as_bytes()).expect("valid json");
        assert_eq!(
            json_field(&fin_json, "complete").and_then(crate::json::Value::as_bool),
            Some(true)
        );
        let hex_tx = json_field(&fin_json, "hex")
            .and_then(crate::json::Value::as_str)
            .expect("hex tx");
        verify_extracted_tx(hex_tx, 50_000, &spk);

        let chain_script = checksigverify_chain_tapscript(&[pk1, pk2]);
        let (chain_out_key, chain_control, chain_leaf_hash) = taproot_commit_tree(
            internal_pk,
            &chain_script,
            crate::script::TAPROOT_LEAF_TAPSCRIPT,
            &[],
        );
        let chain_spk = p2tr_script(chain_out_key);
        let mut chain_psbt = make_spending_psbt(
            bitcoin_hashes::sha256d::Hash::from_byte_array([0x72; 32]),
            0,
            40_000,
        );
        chain_psbt.inputs[0].witness_utxo = Some(utxo_output(50_000, chain_spk.clone()));
        chain_psbt.inputs[0].tap_leaf_scripts.insert(
            chain_control,
            (chain_script, crate::script::TAPROOT_LEAF_TAPSCRIPT),
        );
        let chain_sig1 =
            sign_tapscript_input(&chain_psbt, 50_000, &chain_spk, &kp1, chain_leaf_hash, 0x00);
        chain_psbt.inputs[0]
            .tap_script_sigs
            .insert((pk1, chain_leaf_hash), chain_sig1);

        let partial_chain = rpc.result(
            "analyzepsbt",
            &format!(r#"["{}"]"#, chain_psbt.encode_base64()),
        );
        assert!(partial_chain.contains(r#""next":"signer""#));
        assert!(partial_chain.contains(&hex_lower(&pk2)));
        assert!(!partial_chain.contains(&hex_lower(&pk1)));

        let chain_sig2 =
            sign_tapscript_input(&chain_psbt, 50_000, &chain_spk, &kp2, chain_leaf_hash, 0x00);
        chain_psbt.inputs[0]
            .tap_script_sigs
            .insert((pk2, chain_leaf_hash), chain_sig2);
        let chain_fin = rpc.result(
            "finalizepsbt",
            &format!(r#"["{}",true]"#, chain_psbt.encode_base64()),
        );
        let chain_fin_json = crate::json::parse(chain_fin.as_bytes()).expect("valid json");
        assert_eq!(
            json_field(&chain_fin_json, "complete").and_then(crate::json::Value::as_bool),
            Some(true)
        );
        let chain_hex = json_field(&chain_fin_json, "hex")
            .and_then(crate::json::Value::as_str)
            .expect("chain hex");
        verify_extracted_tx(chain_hex, 50_000, &chain_spk);
    }

    #[test]
    fn finalizepsbt_taproot_checksigadd_threshold_and_smallest_witness_selection() {
        let rpc = Rpc::new();
        let (_, internal_pk) = taproot_test_keypair(20);
        let (kp1, pk1) = taproot_test_keypair(21);
        let (kp2, pk2) = taproot_test_keypair(22);
        let (kp3, pk3) = taproot_test_keypair(23);

        let multi_script = checksigadd_threshold_tapscript(2, &[pk1, pk2, pk3]);
        let (output_key, control, leaf_hash) = taproot_commit_tree(
            internal_pk,
            &multi_script,
            crate::script::TAPROOT_LEAF_TAPSCRIPT,
            &[],
        );
        let spk = p2tr_script(output_key);

        let mut psbt = make_spending_psbt(
            bitcoin_hashes::sha256d::Hash::from_byte_array([0x73; 32]),
            0,
            40_000,
        );
        psbt.inputs[0].witness_utxo = Some(utxo_output(50_000, spk.clone()));
        psbt.inputs[0].tap_leaf_scripts.insert(
            control,
            (multi_script.clone(), crate::script::TAPROOT_LEAF_TAPSCRIPT),
        );

        let sig1 = sign_tapscript_input(&psbt, 50_000, &spk, &kp1, leaf_hash, 0x01);
        psbt.inputs[0]
            .tap_script_sigs
            .insert((pk1, leaf_hash), sig1);

        let incomplete_fin = rpc.result(
            "finalizepsbt",
            &format!(r#"["{}",true]"#, psbt.encode_base64()),
        );
        assert!(incomplete_fin.contains(r#""complete":false"#));

        let sig2 = sign_tapscript_input(&psbt, 50_000, &spk, &kp2, leaf_hash, 0x00);
        let sig3 = sign_tapscript_input(&psbt, 50_000, &spk, &kp3, leaf_hash, 0x00);
        psbt.inputs[0]
            .tap_script_sigs
            .insert((pk2, leaf_hash), sig2);
        psbt.inputs[0]
            .tap_script_sigs
            .insert((pk3, leaf_hash), sig3);

        let fin = rpc.result(
            "finalizepsbt",
            &format!(r#"["{}",true]"#, psbt.encode_base64()),
        );
        let fin_json = crate::json::parse(fin.as_bytes()).expect("valid json");
        assert_eq!(
            json_field(&fin_json, "complete").and_then(crate::json::Value::as_bool),
            Some(true)
        );
        let hex_tx = json_field(&fin_json, "hex")
            .and_then(crate::json::Value::as_str)
            .expect("hex tx");
        verify_extracted_tx(hex_tx, 50_000, &spk);

        let small_leaf = single_key_tapscript(pk1);
        let probe_header = [crate::script::TAPROOT_LEAF_TAPSCRIPT]
            .into_iter()
            .chain(internal_pk)
            .collect::<Vec<_>>();
        let parsed_header = crate::script::ControlBlock::parse(&probe_header).expect("header");
        let small_hash =
            crate::script::compute_tapleaf_hash(parsed_header.leaf_version(), &small_leaf);
        let large_hash =
            crate::script::compute_tapleaf_hash(parsed_header.leaf_version(), &multi_script);

        let (tree_output_key, small_control, small_leaf_hash) = taproot_commit_tree(
            internal_pk,
            &small_leaf,
            crate::script::TAPROOT_LEAF_TAPSCRIPT,
            &[large_hash],
        );
        let (tree_output_key_2, large_control, large_leaf_hash) = taproot_commit_tree(
            internal_pk,
            &multi_script,
            crate::script::TAPROOT_LEAF_TAPSCRIPT,
            &[small_hash],
        );
        assert_eq!(tree_output_key, tree_output_key_2);
        let tree_spk = p2tr_script(tree_output_key);

        let mut tree_psbt = make_spending_psbt(
            bitcoin_hashes::sha256d::Hash::from_byte_array([0x74; 32]),
            0,
            40_000,
        );
        tree_psbt.inputs[0].witness_utxo = Some(utxo_output(50_000, tree_spk.clone()));
        tree_psbt.inputs[0].tap_leaf_scripts.insert(
            small_control,
            (small_leaf.clone(), crate::script::TAPROOT_LEAF_TAPSCRIPT),
        );
        tree_psbt.inputs[0].tap_leaf_scripts.insert(
            large_control,
            (multi_script, crate::script::TAPROOT_LEAF_TAPSCRIPT),
        );

        let tree_small_sig =
            sign_tapscript_input(&tree_psbt, 50_000, &tree_spk, &kp1, small_leaf_hash, 0x00);
        let tree_large_sig1 =
            sign_tapscript_input(&tree_psbt, 50_000, &tree_spk, &kp1, large_leaf_hash, 0x00);
        let tree_large_sig2 =
            sign_tapscript_input(&tree_psbt, 50_000, &tree_spk, &kp2, large_leaf_hash, 0x00);
        tree_psbt.inputs[0]
            .tap_script_sigs
            .insert((pk1, small_leaf_hash), tree_small_sig);
        tree_psbt.inputs[0]
            .tap_script_sigs
            .insert((pk1, large_leaf_hash), tree_large_sig1);
        tree_psbt.inputs[0]
            .tap_script_sigs
            .insert((pk2, large_leaf_hash), tree_large_sig2);

        let tree_fin = rpc.result(
            "finalizepsbt",
            &format!(r#"["{}",true]"#, tree_psbt.encode_base64()),
        );
        let tree_fin_json = crate::json::parse(tree_fin.as_bytes()).expect("valid json");
        let tree_hex = json_field(&tree_fin_json, "hex")
            .and_then(crate::json::Value::as_str)
            .expect("tree hex");
        verify_extracted_tx(tree_hex, 50_000, &tree_spk);

        let raw = decode_hex_str(tree_hex);
        let mut cursor = raw.as_slice();
        let decoded_tx = crate::transaction::Transaction::decode(&mut cursor).expect("tx");
        assert_eq!(decoded_tx.inputs()[0].witness.items().len(), 3);
        assert_eq!(
            decoded_tx.inputs()[0].witness.items().nth(1),
            Some(small_leaf.as_slice())
        );
    }

    #[test]
    fn finalizepsbt_and_analyzepsbt_reject_bad_commitment_sighash_and_unsupported_tapscript() {
        let rpc = Rpc::new();
        let (_, internal_pk) = taproot_test_keypair(30);
        let (kp1, pk1) = taproot_test_keypair(31);

        let leaf_script = single_key_tapscript(pk1);
        let (output_key, mut bad_control, tapleaf_hash) = taproot_commit_tree(
            internal_pk,
            &leaf_script,
            crate::script::TAPROOT_LEAF_TAPSCRIPT,
            &[],
        );
        let spk = p2tr_script(output_key);
        bad_control[1] ^= 0x01;

        let mut bad_commit_psbt = make_spending_psbt(
            bitcoin_hashes::sha256d::Hash::from_byte_array([0x75; 32]),
            0,
            40_000,
        );
        bad_commit_psbt.inputs[0].witness_utxo = Some(utxo_output(50_000, spk.clone()));
        bad_commit_psbt.inputs[0].tap_leaf_scripts.insert(
            bad_control,
            (leaf_script.clone(), crate::script::TAPROOT_LEAF_TAPSCRIPT),
        );
        let sig1 = sign_tapscript_input(&bad_commit_psbt, 50_000, &spk, &kp1, tapleaf_hash, 0x00);
        bad_commit_psbt.inputs[0]
            .tap_script_sigs
            .insert((pk1, tapleaf_hash), sig1);

        let bad_commit_fin = rpc.result(
            "finalizepsbt",
            &format!(r#"["{}",true]"#, bad_commit_psbt.encode_base64()),
        );
        assert!(bad_commit_fin.contains(r#""complete":false"#));
        let bad_commit_analysis = analyze(&rpc, &bad_commit_psbt);
        assert_eq!(
            json_field(&bad_commit_analysis, "next").and_then(crate::json::Value::as_str),
            Some("signer")
        );
        assert_eq!(
            json_field(&bad_commit_analysis, "error").and_then(crate::json::Value::as_str),
            Some("Taproot leaf script control block does not commit to output key")
        );
        assert!(json_field(json_first_input(&bad_commit_analysis), "error").is_none());

        let (_, valid_control, valid_leaf_hash) = taproot_commit_tree(
            internal_pk,
            &leaf_script,
            crate::script::TAPROOT_LEAF_TAPSCRIPT,
            &[],
        );
        let mut sighash_psbt = make_spending_psbt(
            bitcoin_hashes::sha256d::Hash::from_byte_array([0x76; 32]),
            0,
            40_000,
        );
        sighash_psbt.inputs[0].witness_utxo = Some(utxo_output(50_000, spk.clone()));
        sighash_psbt.inputs[0].sighash_type = Some(0x01);
        sighash_psbt.inputs[0].tap_leaf_scripts.insert(
            valid_control,
            (leaf_script, crate::script::TAPROOT_LEAF_TAPSCRIPT),
        );
        let default_sig =
            sign_tapscript_input(&sighash_psbt, 50_000, &spk, &kp1, valid_leaf_hash, 0x00);
        sighash_psbt.inputs[0]
            .tap_script_sigs
            .insert((pk1, valid_leaf_hash), default_sig);

        let sighash_fin = rpc.result(
            "finalizepsbt",
            &format!(r#"["{}",true]"#, sighash_psbt.encode_base64()),
        );
        assert!(sighash_fin.contains(r#""complete":false"#));
        let sighash_analysis = rpc.result(
            "analyzepsbt",
            &format!(r#"["{}"]"#, sighash_psbt.encode_base64()),
        );
        assert!(sighash_analysis.contains(r#""next":"signer""#));
        assert!(sighash_analysis.contains(&hex_lower(&pk1)));

        let mut custom_script = vec![0xa8, 32];
        custom_script.extend_from_slice(&[0xab; 32]);
        custom_script.push(crate::script::OP_EQUALVERIFY);
        custom_script.push(32);
        custom_script.extend_from_slice(&pk1);
        custom_script.push(crate::script::OP_CHECKSIG);
        let (custom_out_key, custom_control, custom_leaf_hash) = taproot_commit_tree(
            internal_pk,
            &custom_script,
            crate::script::TAPROOT_LEAF_TAPSCRIPT,
            &[],
        );
        let custom_spk = p2tr_script(custom_out_key);
        let mut custom_psbt = make_spending_psbt(
            bitcoin_hashes::sha256d::Hash::from_byte_array([0x77; 32]),
            0,
            40_000,
        );
        custom_psbt.inputs[0].witness_utxo = Some(utxo_output(50_000, custom_spk.clone()));
        custom_psbt.inputs[0].tap_leaf_scripts.insert(
            custom_control,
            (custom_script, crate::script::TAPROOT_LEAF_TAPSCRIPT),
        );
        let custom_sig = sign_tapscript_input(
            &custom_psbt,
            50_000,
            &custom_spk,
            &kp1,
            custom_leaf_hash,
            0x00,
        );
        custom_psbt.inputs[0]
            .tap_script_sigs
            .insert((pk1, custom_leaf_hash), custom_sig);

        let custom_fin = rpc.result(
            "finalizepsbt",
            &format!(r#"["{}",true]"#, custom_psbt.encode_base64()),
        );
        assert!(custom_fin.contains(r#""complete":false"#));
        let custom_analysis = analyze(&rpc, &custom_psbt);
        assert_eq!(
            json_field(&custom_analysis, "next").and_then(crate::json::Value::as_str),
            Some("signer")
        );
        assert!(
            json_field(&custom_analysis, "error")
                .and_then(crate::json::Value::as_str)
                .is_some_and(|message| message.contains("unsupported script template"))
        );
        assert!(json_field(json_first_input(&custom_analysis), "error").is_none());
        assert!(json_field(&custom_analysis, "estimated_vsize").is_none());

        let mut incomplete_key_path = make_spending_psbt(
            bitcoin_hashes::sha256d::Hash::from_byte_array([0x78; 32]),
            0,
            40_000,
        );
        incomplete_key_path.inputs[0].witness_utxo = Some(utxo_output(50_000, spk));
        let key_path_analysis = rpc.result(
            "analyzepsbt",
            &format!(r#"["{}"]"#, incomplete_key_path.encode_base64()),
        );
        assert!(key_path_analysis.contains(r#""next":"signer""#));
        assert!(key_path_analysis.contains(r#""missing""#));
        assert!(key_path_analysis.contains(&hex_lower(&output_key)));
        assert!(key_path_analysis.contains(r#""estimated_vsize""#));
    }

    #[test]
    fn tapscript_template_enforces_exact_consensus_stack_bounds() {
        let rpc = Rpc::new();
        let (_, internal_pk) = taproot_test_keypair(40);
        let (kp1, pk1) = taproot_test_keypair(41);

        let build_op0_checksigadd = |count: usize| {
            let mut script = vec![crate::script::OP_0];
            for _ in 0..count {
                script.push(32);
                script.extend_from_slice(&pk1);
                script.push(crate::script::OP_CHECKSIGADD);
            }
            script.push(crate::script::OP_1);
            script.push(crate::script::OP_NUMEQUAL);
            script
        };

        let op0_max_script = build_op0_checksigadd(TAPSCRIPT_OP0_CHECKSIGADD_KEYS_MAX);
        assert!(parse_tapscript_template(&op0_max_script).is_some());
        let op0_over_script = build_op0_checksigadd(TAPSCRIPT_OP0_CHECKSIGADD_KEYS_MAX + 1);
        assert!(parse_tapscript_template(&op0_over_script).is_none());

        let checksig_max_keys = vec![pk1; TAPSCRIPT_KEYS_MAX];
        let checksig_max_script = checksigadd_threshold_tapscript(1, &checksig_max_keys);
        assert!(parse_tapscript_template(&checksig_max_script).is_some());
        let checksig_over_keys = vec![pk1; TAPSCRIPT_KEYS_MAX + 1];
        let checksig_over_script = checksigadd_threshold_tapscript(1, &checksig_over_keys);
        assert!(parse_tapscript_template(&checksig_over_script).is_none());

        let verify_max_script = checksigverify_chain_tapscript(&checksig_max_keys);
        assert!(parse_tapscript_template(&verify_max_script).is_some());
        let verify_over_script = checksigverify_chain_tapscript(&checksig_over_keys);
        assert!(parse_tapscript_template(&verify_over_script).is_none());

        for (seed, script) in [
            (0x81_u8, op0_max_script),
            (0x82_u8, checksig_max_script),
            (0x83_u8, verify_max_script),
        ] {
            let (output_key, control, tapleaf_hash) = taproot_commit_tree(
                internal_pk,
                &script,
                crate::script::TAPROOT_LEAF_TAPSCRIPT,
                &[],
            );
            let spk = p2tr_script(output_key);
            let mut psbt = make_spending_psbt(
                bitcoin_hashes::sha256d::Hash::from_byte_array([seed; 32]),
                0,
                40_000,
            );
            psbt.inputs[0].witness_utxo = Some(utxo_output(50_000, spk.clone()));
            psbt.inputs[0]
                .tap_leaf_scripts
                .insert(control, (script, crate::script::TAPROOT_LEAF_TAPSCRIPT));
            let sig = sign_tapscript_input(&psbt, 50_000, &spk, &kp1, tapleaf_hash, 0x00);
            psbt.inputs[0]
                .tap_script_sigs
                .insert((pk1, tapleaf_hash), sig);
            let fin = rpc.result(
                "finalizepsbt",
                &format!(r#"["{}",true]"#, psbt.encode_base64()),
            );
            let fin_json = crate::json::parse(fin.as_bytes()).expect("valid json");
            assert_eq!(
                json_field(&fin_json, "complete").and_then(crate::json::Value::as_bool),
                Some(true)
            );
            let hex_tx = json_field(&fin_json, "hex")
                .and_then(crate::json::Value::as_str)
                .expect("hex tx");
            verify_extracted_tx(hex_tx, 50_000, &spk);
        }
    }

    #[test]
    fn analyzepsbt_ignores_mismatched_tap_key_sig_and_reports_unsupported_leaf_version() {
        let rpc = Rpc::new();
        let (_, internal_pk) = taproot_test_keypair(50);
        let (kp1, pk1) = taproot_test_keypair(51);

        let leaf_script = single_key_tapscript(pk1);
        let (output_key, control, tapleaf_hash) = taproot_commit_tree(
            internal_pk,
            &leaf_script,
            crate::script::TAPROOT_LEAF_TAPSCRIPT,
            &[],
        );
        let spk = p2tr_script(output_key);

        let mut psbt = make_spending_psbt(
            bitcoin_hashes::sha256d::Hash::from_byte_array([0x84; 32]),
            0,
            40_000,
        );
        psbt.inputs[0].witness_utxo = Some(utxo_output(50_000, spk.clone()));
        psbt.inputs[0].sighash_type = Some(0x01);
        psbt.inputs[0].tap_key_sig = Some(vec![0xaa; TAPROOT_SCHNORR_SIG_DEFAULT_SIZE]);
        psbt.inputs[0].tap_leaf_scripts.insert(
            control,
            (leaf_script.clone(), crate::script::TAPROOT_LEAF_TAPSCRIPT),
        );

        let sig1 = sign_tapscript_input(&psbt, 50_000, &spk, &kp1, tapleaf_hash, 0x01);
        psbt.inputs[0]
            .tap_script_sigs
            .insert((pk1, tapleaf_hash), sig1);

        let analysis = crate::json::parse(
            rpc.result("analyzepsbt", &format!(r#"["{}"]"#, psbt.encode_base64()))
                .as_bytes(),
        )
        .expect("valid json");
        let estimated_vsize = json_field(&analysis, "estimated_vsize")
            .and_then(crate::json::Value::as_i64)
            .expect("estimated_vsize");
        assert_eq!(
            json_field(&analysis, "next").and_then(crate::json::Value::as_str),
            Some("finalizer")
        );

        let fin = crate::json::parse(
            rpc.result(
                "finalizepsbt",
                &format!(r#"["{}",true]"#, psbt.encode_base64()),
            )
            .as_bytes(),
        )
        .expect("valid json");
        let hex_tx = json_field(&fin, "hex")
            .and_then(crate::json::Value::as_str)
            .expect("hex tx");
        verify_extracted_tx(hex_tx, 50_000, &spk);
        let raw = decode_hex_str(hex_tx);
        let mut cursor = raw.as_slice();
        let decoded_tx = crate::transaction::Transaction::decode(&mut cursor).expect("tx");
        let actual_vsize = i64::try_from(
            decoded_tx
                .weight()
                .div_ceil(crate::transaction::WITNESS_SCALE_FACTOR),
        )
        .expect("vsize fits in i64");
        assert_eq!(estimated_vsize, actual_vsize);

        let unknown_version = crate::script::TAPROOT_LEAF_TAPSCRIPT + 2;
        let (unknown_out_key, unknown_control, _) =
            taproot_commit_tree(internal_pk, &leaf_script, unknown_version, &[]);
        let unknown_spk = p2tr_script(unknown_out_key);
        let mut unknown_psbt = make_spending_psbt(
            bitcoin_hashes::sha256d::Hash::from_byte_array([0x85; 32]),
            0,
            40_000,
        );
        unknown_psbt.inputs[0].witness_utxo = Some(utxo_output(50_000, unknown_spk));
        unknown_psbt.inputs[0]
            .tap_leaf_scripts
            .insert(unknown_control, (leaf_script, unknown_version));

        let unknown_fin = rpc.result(
            "finalizepsbt",
            &format!(r#"["{}",true]"#, unknown_psbt.encode_base64()),
        );
        assert!(unknown_fin.contains(r#""complete":false"#));
        let unknown_analysis = analyze(&rpc, &unknown_psbt);
        assert_eq!(
            json_field(&unknown_analysis, "next").and_then(crate::json::Value::as_str),
            Some("signer")
        );
        assert!(
            json_field(&unknown_analysis, "error")
                .and_then(crate::json::Value::as_str)
                .is_some_and(|message| message.contains("unsupported leaf version"))
        );
        assert!(json_field(json_first_input(&unknown_analysis), "error").is_none());
        assert!(json_field(&unknown_analysis, "estimated_vsize").is_none());
    }

    #[test]
    fn analyzepsbt_finalized_input_needs_utxo_to_reach_extractor() {
        let rpc = Rpc::new();
        let pk = sample_pubkey(60);
        let funding = make_funding_tx(100_000, p2pkh_script(&pk));
        let mut unsigned = make_spending_psbt(funding.txid(), 0, 90_000);
        unsigned.inputs[0].non_witness_utxo = Some(funding);
        unsigned.inputs[0]
            .partial_sigs
            .insert(sample_pubkey_bytes(60), sample_der_sig(60));
        let (complete, with_full_utxo) = finalize_without_extract(&rpc, &unsigned);
        assert!(complete);

        let mut with_witness_utxo = with_full_utxo.clone();
        with_witness_utxo.inputs[0].non_witness_utxo = None;
        with_witness_utxo.inputs[0].witness_utxo = Some(utxo_output(100_000, p2pkh_script(&pk)));
        let mut without_utxo = with_full_utxo.clone();
        without_utxo.inputs[0].non_witness_utxo = None;

        for (psbt, input, next) in [
            (
                &with_full_utxo,
                r#"{"has_utxo":true,"is_final":true,"next":"extractor"}"#,
                "extractor",
            ),
            (
                &with_witness_utxo,
                r#"{"has_utxo":true,"is_final":true,"next":"extractor"}"#,
                "extractor",
            ),
            (
                &without_utxo,
                r#"{"has_utxo":false,"is_final":false,"next":"updater"}"#,
                "updater",
            ),
        ] {
            let analysis = analyze(&rpc, psbt);
            assert_eq!(json_first_input(&analysis).to_json(), input);
            assert_eq!(
                json_field(&analysis, "next").and_then(crate::json::Value::as_str),
                Some(next)
            );
            assert!(json_field(&analysis, "error").is_none());
        }
    }

    #[test]
    fn analyzepsbt_omits_inputs_when_psbt_has_none() {
        let rpc = Rpc::new();
        let tx = build_transaction(
            2,
            Vec::new(),
            vec![crate::transaction::TxOut {
                value: 0,
                script_pubkey: vec![0x6a, 0x04, 0xde, 0xad, 0xbe, 0xef],
            }],
            0,
        )
        .expect("valid zero-input tx");
        let psbt = Psbt::from_unsigned_tx(tx).expect("valid zero-input psbt");
        assert_eq!(
            analyze(&rpc, &psbt).to_json(),
            r#"{"estimated_vsize":25,"estimated_feerate":0.00000000,"fee":0.00000000,"next":"extractor"}"#
        );
    }

    #[test]
    fn analyzepsbt_reports_first_input_error_at_top_level() {
        let rpc = Rpc::new();
        let (_, internal_pk) = taproot_test_keypair(61);
        let (_, tap_pk) = taproot_test_keypair(62);
        let leaf_script = single_key_tapscript(tap_pk);

        let (bad_out_key, mut bad_control, _) = taproot_commit_tree(
            internal_pk,
            &leaf_script,
            crate::script::TAPROOT_LEAF_TAPSCRIPT,
            &[],
        );
        bad_control[1] ^= 0x01;

        let unknown_version = crate::script::TAPROOT_LEAF_TAPSCRIPT + 2;
        let (unknown_out_key, unknown_control, _) =
            taproot_commit_tree(internal_pk, &leaf_script, unknown_version, &[]);

        let multi_error_tx = build_transaction(
            2,
            vec![
                crate::transaction::TxIn {
                    previous_output: crate::transaction::OutPoint {
                        txid: bitcoin_hashes::sha256d::Hash::from_byte_array([0x91; 32]),
                        vout: 0,
                    },
                    script_sig: Vec::new(),
                    sequence: SEQUENCE_RBF,
                    witness: crate::transaction::Witness::default(),
                },
                crate::transaction::TxIn {
                    previous_output: crate::transaction::OutPoint {
                        txid: bitcoin_hashes::sha256d::Hash::from_byte_array([0x92; 32]),
                        vout: 0,
                    },
                    script_sig: Vec::new(),
                    sequence: SEQUENCE_RBF,
                    witness: crate::transaction::Witness::default(),
                },
            ],
            vec![crate::transaction::TxOut {
                value: 80_000,
                script_pubkey: p2wpkh_script(&sample_pubkey(9)),
            }],
            0,
        )
        .expect("valid two-input tx");
        let mut multi_error_psbt =
            Psbt::from_unsigned_tx(multi_error_tx).expect("valid two-input psbt");
        multi_error_psbt.inputs[0].witness_utxo =
            Some(utxo_output(50_000, p2tr_script(bad_out_key)));
        multi_error_psbt.inputs[0].tap_leaf_scripts.insert(
            bad_control,
            (leaf_script.clone(), crate::script::TAPROOT_LEAF_TAPSCRIPT),
        );
        multi_error_psbt.inputs[1].witness_utxo =
            Some(utxo_output(50_000, p2tr_script(unknown_out_key)));
        multi_error_psbt.inputs[1]
            .tap_leaf_scripts
            .insert(unknown_control, (leaf_script, unknown_version));

        let analysis = analyze(&rpc, &multi_error_psbt);
        assert_eq!(
            json_field(&analysis, "next").and_then(crate::json::Value::as_str),
            Some("signer")
        );
        assert_eq!(
            json_field(&analysis, "error").and_then(crate::json::Value::as_str),
            Some("Taproot leaf script control block does not commit to output key")
        );
        let crate::json::Value::Array(inputs) =
            json_field(&analysis, "inputs").expect("inputs array")
        else {
            panic!("expected inputs array");
        };
        assert_eq!(inputs.len(), 2);
        for input in inputs {
            assert!(json_field(input, "error").is_none());
            assert_eq!(
                json_field(input, "next").and_then(crate::json::Value::as_str),
                Some("signer")
            );
        }

        multi_error_psbt.inputs.swap(0, 1);
        let swapped = analyze(&rpc, &multi_error_psbt);
        assert_eq!(
            json_field(&swapped, "error").and_then(crate::json::Value::as_str),
            Some(
                "Taproot leaf uses an unsupported leaf version and cannot be finalized automatically"
            )
        );

        multi_error_psbt.inputs[1].witness_utxo = None;
        multi_error_psbt.inputs[1].tap_leaf_scripts.clear();
        let mixed = analyze(&rpc, &multi_error_psbt);
        assert_eq!(
            json_field(&mixed, "next").and_then(crate::json::Value::as_str),
            Some("updater")
        );
    }

    fn multisig_script(required: u8, wifs: &[&str]) -> Vec<u8> {
        assert!((1..=wifs.len()).contains(&usize::from(required)));
        assert!(wifs.len() <= 16);
        let mut script = vec![crate::script::OP_1 + required - 1];
        for wif in wifs {
            push_script_data(&mut script, &signing_public_key(wif));
        }
        script.push(crate::script::OP_1 + u8::try_from(wifs.len()).unwrap() - 1);
        script.push(crate::script::OP_CHECKMULTISIG);
        script
    }

    fn fund_outputs(
        rpc: &Rpc,
        source_coin: crate::transaction::OutPoint,
        scripts: &[Vec<u8>],
    ) -> (bitcoin_hashes::sha256d::Hash, i64) {
        let each = 1_000_000;
        let outputs: Vec<crate::transaction::TxOut> = scripts
            .iter()
            .map(|script_pubkey| crate::transaction::TxOut {
                value: each,
                script_pubkey: script_pubkey.clone(),
            })
            .collect();
        let funding = spend(&[source_coin], outputs);
        rpc.result("sendrawtransaction", &format!(r#"["{}",0]"#, hex(&funding)));
        (funding.txid(), each)
    }

    fn unsigned_spending_hex(
        funding_txid: bitcoin_hashes::sha256d::Hash,
        input_count: u32,
        output_value: i64,
    ) -> String {
        let inputs = (0..input_count)
            .map(|vout| crate::transaction::TxIn {
                previous_output: crate::transaction::OutPoint {
                    txid: funding_txid,
                    vout,
                },
                script_sig: Vec::new(),
                sequence: SEQUENCE_FINAL,
                witness: crate::transaction::Witness::default(),
            })
            .collect();
        let tx = build_transaction(2, inputs, vec![output(output_value)], 0).unwrap();
        hex(&tx)
    }

    fn prevtx_for(
        txid: bitcoin_hashes::sha256d::Hash,
        vout: u32,
        script_pubkey: &[u8],
        rest: &str,
    ) -> String {
        format!(
            r#"{{"txid":"{}","vout":{vout},"scriptPubKey":"{}"{rest}}}"#,
            crate::chain::hash_display(txid),
            hex_lower(script_pubkey),
        )
    }

    #[test]
    fn combinerawtransaction_merges_multisig_2_of_2_and_2_of_3_across_script_types() {
        let rpc = Rpc::new();
        let [first, second, third] = SIGNING_WIFS;

        for (coin_index, required, keys, signers) in [
            (0_u32, 2_u8, &SIGNING_WIFS[..2], (second, first)),
            (1_u32, 2_u8, &SIGNING_WIFS[..], (third, first)),
        ] {
            let ms = multisig_script(required, keys);
            let ms_hex = hex_lower(&ms);
            let p2sh_ms = p2sh_script(&ms);
            let p2wsh_ms = p2wsh_script(&ms);
            let p2sh_p2wsh_ms = p2sh_script(&p2wsh_ms);
            let p2wsh_hex = hex_lower(&p2wsh_ms);
            let scripts = [
                ms.clone(),
                p2sh_ms.clone(),
                p2wsh_ms.clone(),
                p2sh_p2wsh_ms.clone(),
            ];
            let (funding_txid, each) = fund_outputs(&rpc, coin(coin_index), &scripts);
            let unsigned_hex = unsigned_spending_hex(funding_txid, 4, each * 4 - 10_000);
            let prevtxs = [
                prevtx_for(funding_txid, 0, &ms, ""),
                prevtx_for(
                    funding_txid,
                    1,
                    &p2sh_ms,
                    &format!(r#","redeemScript":"{ms_hex}""#),
                ),
                prevtx_for(
                    funding_txid,
                    2,
                    &p2wsh_ms,
                    &format!(r#","witnessScript":"{ms_hex}","amount":0.01"#),
                ),
                prevtx_for(
                    funding_txid,
                    3,
                    &p2sh_p2wsh_ms,
                    &format!(
                        r#","redeemScript":"{p2wsh_hex}","witnessScript":"{ms_hex}","amount":0.01"#
                    ),
                ),
            ]
            .join(",");

            let partial_a = sign_with(&rpc, &unsigned_hex, signers.0, &prevtxs, "ALL");
            let partial_b = sign_with(
                &rpc,
                &unsigned_hex,
                signers.1,
                &prevtxs,
                "NONE|ANYONECANPAY",
            );
            assert!(partial_a.contains(r#""complete":false"#), "{partial_a}");
            assert!(partial_b.contains(r#""complete":false"#), "{partial_b}");

            let combined_hex = parse_json_str(&rpc.result(
                "combinerawtransaction",
                &format!(
                    r#"[["{}","{}"]]"#,
                    signed_hex(&partial_a),
                    signed_hex(&partial_b)
                ),
            ));
            let accept = rpc.result("testmempoolaccept", &format!(r#"[["{combined_hex}"]]"#));
            assert!(accept.contains(r#""allowed":true"#), "{accept}");

            let without_redeem = |partial: &str| {
                let tx = crate::fixtures::transaction(&signed_hex(partial));
                let mut inputs = tx.inputs().to_vec();
                inputs[3].script_sig.clear();
                hex(&build_transaction(
                    tx.version(),
                    inputs,
                    tx.outputs().to_vec(),
                    tx.lock_time().to_u32(),
                )
                .unwrap())
            };
            let reconstructed = parse_json_str(&rpc.result(
                "combinerawtransaction",
                &format!(
                    r#"[["{}","{}"]]"#,
                    without_redeem(&partial_a),
                    without_redeem(&partial_b)
                ),
            ));
            assert_eq!(reconstructed, combined_hex);
        }

        let ms_3_of_3 = multisig_script(3, &SIGNING_WIFS);
        let ms_3_of_3_hex = hex_lower(&ms_3_of_3);
        let p2wsh_3_of_3 = p2wsh_script(&ms_3_of_3);
        let (funding_txid, each) = fund_outputs(&rpc, coin(2), std::slice::from_ref(&p2wsh_3_of_3));
        let unsigned_hex = unsigned_spending_hex(funding_txid, 1, each - 10_000);
        let prevtxs = prevtx_for(
            funding_txid,
            0,
            &p2wsh_3_of_3,
            &format!(r#","witnessScript":"{ms_3_of_3_hex}","amount":0.01"#),
        );
        let partial_3 = sign_with(&rpc, &unsigned_hex, third, &prevtxs, "ALL");
        let partial_1 = sign_with(&rpc, &unsigned_hex, first, &prevtxs, "ALL");
        let partial_combined = parse_json_str(&rpc.result(
            "combinerawtransaction",
            &format!(
                r#"[["{}","{}"]]"#,
                signed_hex(&partial_3),
                signed_hex(&partial_1)
            ),
        ));
        let partial_tx = super::super::decode_transaction_with_mode(
            &super::super::hex_bytes(&partial_combined).unwrap(),
            None,
        )
        .unwrap();
        let items: Vec<&[u8]> = partial_tx.transaction().inputs()[0]
            .witness
            .items()
            .collect();
        assert_eq!(items.len(), 5);
        assert!(items[0].is_empty());
        assert!(!items[1].is_empty());
        assert!(!items[2].is_empty());
        assert!(items[3].is_empty());
        assert_eq!(items[4], ms_3_of_3.as_slice());

        let partial_2 = sign_with(&rpc, &unsigned_hex, second, &prevtxs, "ALL");
        let full_combined = parse_json_str(&rpc.result(
            "combinerawtransaction",
            &format!(r#"[["{partial_combined}","{}"]]"#, signed_hex(&partial_2)),
        ));
        let accept = rpc.result("testmempoolaccept", &format!(r#"[["{full_combined}"]]"#));
        assert!(accept.contains(r#""allowed":true"#), "{accept}");
    }

    #[test]
    fn combinerawtransaction_checks_chain_and_mempool_utxos() {
        let rpc = Rpc::new();
        let chain_spend = spend(&[coin(0)], vec![output(9_990_000)]);
        let chain_combined = parse_json_str(&rpc.result(
            "combinerawtransaction",
            &format!(r#"[["{}"]]"#, hex(&chain_spend)),
        ));
        assert_eq!(chain_combined, hex(&chain_spend));

        rpc.result(
            "sendrawtransaction",
            &format!(r#"["{}"]"#, hex(&chain_spend)),
        );
        let mempool_outpoint = crate::transaction::OutPoint {
            txid: chain_spend.txid(),
            vout: 0,
        };
        let mempool_spend = spend(&[mempool_outpoint], vec![output(9_980_000)]);
        let mempool_combined = parse_json_str(&rpc.result(
            "combinerawtransaction",
            &format!(r#"[["{}"]]"#, hex(&mempool_spend)),
        ));
        assert_eq!(mempool_combined, hex(&mempool_spend));

        let mempool_spent_tx = spend(&[coin(0)], vec![output(9_900_000)]);
        assert_eq!(
            rpc.error(
                "combinerawtransaction",
                &format!(r#"[["{}"]]"#, hex(&mempool_spent_tx)),
            ),
            (
                super::super::RPC_VERIFY_ERROR,
                String::from("Input not found or already spent"),
            )
        );

        let missing_tx = spend(
            &[crate::transaction::OutPoint {
                txid: bitcoin_hashes::sha256d::Hash::from_byte_array([0xee; 32]),
                vout: 0,
            }],
            vec![output(1_000)],
        );
        assert_eq!(
            rpc.error(
                "combinerawtransaction",
                &format!(r#"[["{}"]]"#, hex(&missing_tx)),
            ),
            (
                super::super::RPC_VERIFY_ERROR,
                String::from("Input not found or already spent"),
            )
        );

        let null_outpoint_tx = spend(&[crate::transaction::OutPoint::NULL], vec![output(1_000)]);
        assert_eq!(
            rpc.error(
                "combinerawtransaction",
                &format!(r#"[["{}"]]"#, hex(&null_outpoint_tx)),
            ),
            (
                super::super::RPC_VERIFY_ERROR,
                String::from("Input not found or already spent"),
            )
        );

        let (_, confirmed_hex) = crate::fixtures::mempool_accept::CONFIRMED[0];
        let chain_spent_outpoint =
            crate::fixtures::transaction(confirmed_hex).inputs()[0].previous_output;
        let chain_spent_tx = spend(&[chain_spent_outpoint], vec![output(1_000)]);
        assert_eq!(
            rpc.error(
                "combinerawtransaction",
                &format!(r#"[["{}"]]"#, hex(&chain_spent_tx)),
            ),
            (
                super::super::RPC_VERIFY_ERROR,
                String::from("Input not found or already spent"),
            )
        );
    }

    #[test]
    fn combinerawtransaction_ignores_duplicate_and_invalid_signatures() {
        let rpc = Rpc::new();
        let [first, second, _] = SIGNING_WIFS;
        let ms = multisig_script(2, &SIGNING_WIFS[..2]);
        let ms_hex = hex_lower(&ms);
        let p2wsh_ms = p2wsh_script(&ms);
        let (funding_txid, each) = fund_outputs(&rpc, coin(0), std::slice::from_ref(&p2wsh_ms));
        let unsigned_hex = unsigned_spending_hex(funding_txid, 1, each - 10_000);
        let prevtxs = prevtx_for(
            funding_txid,
            0,
            &p2wsh_ms,
            &format!(r#","witnessScript":"{ms_hex}","amount":0.01"#),
        );

        let partial_2 = sign_with(&rpc, &unsigned_hex, second, &prevtxs, "ALL");
        let partial_1 = sign_with(&rpc, &unsigned_hex, first, &prevtxs, "ALL");
        let second_tx = crate::fixtures::transaction(&signed_hex(&partial_2));
        let signature = second_tx.inputs()[0].witness.items().nth(1).unwrap();
        let mut malformed = signature.to_vec();
        malformed.insert(signature.len() - 1, 0);
        let mut duplicates = vec![sample_der_sig(1); crate::script::MULTISIG_PUBKEYS_COUNT_MAX];
        duplicates.push(signature.to_vec());

        for candidates in [
            vec![
                sample_der_sig(0xaa),
                signature.to_vec(),
                signature.to_vec(),
                sample_der_sig(0xbb),
            ],
            duplicates,
            vec![malformed, signature.to_vec()],
        ] {
            let mut items = vec![Vec::new()];
            items.extend(candidates);
            items.push(ms.clone());
            let mut inputs = second_tx.inputs().to_vec();
            inputs[0].witness = build_witness(&items);
            let noisy_tx = build_transaction(
                second_tx.version(),
                inputs,
                second_tx.outputs().to_vec(),
                second_tx.lock_time().to_u32(),
            )
            .unwrap();

            let combined_hex = parse_json_str(&rpc.result(
                "combinerawtransaction",
                &format!(r#"[["{}","{}"]]"#, hex(&noisy_tx), signed_hex(&partial_1)),
            ));
            let accept = rpc.result("testmempoolaccept", &format!(r#"[["{combined_hex}"]]"#));
            assert!(accept.contains(r#""allowed":true"#), "{accept}");
        }
    }

    #[test]
    fn combinerawtransaction_checks_matching_inputs_before_lookup() {
        let rpc = Rpc::new();
        let empty = hex(&build_transaction(2, Vec::new(), vec![output(1_000)], 0).unwrap());
        assert_eq!(
            parse_json_str(&rpc.result("combinerawtransaction", &format!(r#"[["{empty}"]]"#))),
            empty
        );
        let duplicate = hex(&spend(&[coin(0), coin(0)], vec![output(1_000)]));
        assert_eq!(
            rpc.error("combinerawtransaction", &format!(r#"[["{duplicate}"]]"#))
                .0,
            super::super::RPC_INVALID_PARAMETER
        );
        let missing = signing_outpoint(0);
        let first = spend(&[missing], vec![output(1_000)]);
        let mut changed_sequence = first.inputs().to_vec();
        changed_sequence[0].sequence -= 1;
        for different in [
            spend(&[missing, coin(0)], first.outputs().to_vec()),
            spend(&[coin(0)], first.outputs().to_vec()),
            build_transaction(2, changed_sequence, first.outputs().to_vec(), 0).unwrap(),
            spend(&[missing], vec![output(999)]),
            build_transaction(1, first.inputs().to_vec(), first.outputs().to_vec(), 0).unwrap(),
            build_transaction(2, first.inputs().to_vec(), first.outputs().to_vec(), 1).unwrap(),
        ] {
            assert_eq!(
                rpc.error(
                    "combinerawtransaction",
                    &format!(r#"[["{}","{}"]]"#, hex(&first), hex(&different))
                ),
                (
                    super::super::RPC_INVALID_PARAMETER,
                    String::from("Transactions do not match")
                )
            );
        }
    }

    #[test]
    fn combinerawtransaction_resolves_more_than_one_batch_of_inputs() {
        let rpc = Rpc::new();
        let count = crate::mempool_desk::UNSPENT_BATCH_MAX + 1;
        let funding = spend(&[coin(0)], vec![output(100_000); count]);
        rpc.result("sendrawtransaction", &format!(r#"["{}",0]"#, hex(&funding)));
        let mut outpoints: Vec<_> = (0..u32::try_from(count).unwrap())
            .map(|vout| crate::transaction::OutPoint {
                txid: funding.txid(),
                vout,
            })
            .collect();
        let transaction = hex(&spend(&outpoints, vec![output(1_000)]));
        assert_eq!(
            parse_json_str(
                &rpc.result("combinerawtransaction", &format!(r#"[["{transaction}"]]"#))
            ),
            transaction,
        );
        *outpoints.last_mut().unwrap() = signing_outpoint(0);
        let missing = hex(&spend(&outpoints, vec![output(1_000)]));
        assert_eq!(
            rpc.error("combinerawtransaction", &format!(r#"[["{missing}"]]"#))
                .0,
            super::super::RPC_VERIFY_ERROR,
        );
    }

    #[test]
    fn combinerawtransaction_keeps_complete_single_sig_inputs_unchanged() {
        let rpc = Rpc::new();
        let wif = SIGNING_WIFS[0];
        let key = super::super::signmessage::decode_wif(wif, crate::chainparams::Network::Regtest)
            .unwrap();
        let pk = signing_public_key(wif);
        let p2pkh_spk = p2pkh_script(&pk);
        let p2wpkh_spk = p2wpkh_script(&pk);
        let keypair = secp256k1::Keypair::from_secret_key(&key.secret_key);
        let (xonly, _) = keypair.x_only_public_key();
        let tweak = secp256k1::Scalar::from_be_bytes(crate::script::taproot_key_path_tweak(
            xonly.to_byte_array(),
        ))
        .unwrap();
        let (output_key, _) = keypair.add_xonly_tweak(&tweak).unwrap().x_only_public_key();
        let p2tr_spk = p2tr_script(output_key.to_byte_array());

        let (funding_txid, each) = fund_outputs(&rpc, coin(0), &[p2pkh_spk, p2wpkh_spk, p2tr_spk]);
        let unsigned_hex = unsigned_spending_hex(funding_txid, 3, each * 3 - 10_000);
        let complete = rpc.result(
            "signrawtransactionwithkey",
            &format!(r#"["{unsigned_hex}",["{wif}"]]"#),
        );
        assert!(complete.contains(r#""complete":true"#), "{complete}");
        let complete_hex = signed_hex(&complete);

        let combined_a = parse_json_str(&rpc.result(
            "combinerawtransaction",
            &format!(r#"[["{unsigned_hex}","{complete_hex}"]]"#),
        ));
        let combined_b = parse_json_str(&rpc.result(
            "combinerawtransaction",
            &format!(r#"[["{complete_hex}","{unsigned_hex}"]]"#),
        ));
        assert_eq!(combined_a, complete_hex);
        assert_eq!(combined_b, complete_hex);

        let accept = rpc.result("testmempoolaccept", &format!(r#"[["{combined_a}"]]"#));
        assert!(accept.contains(r#""allowed":true"#), "{accept}");
    }

    fn process_and_verify(rpc: &Rpc, psbt: &Psbt, descriptors: &str) {
        let encoded = psbt.encode_base64();
        let reply = rpc.result(
            "descriptorprocesspsbt",
            &format!(r#"["{encoded}",[{descriptors}]]"#),
        );
        let result = crate::json::parse(reply.as_bytes()).unwrap();
        assert_eq!(
            json_field(&result, "complete").unwrap().as_bool(),
            Some(true)
        );
        let signed =
            Psbt::decode_base64_str(json_field(&result, "psbt").unwrap().as_str().unwrap())
                .unwrap();
        assert!(signed.inputs[0].is_final());
        let hex = json_field(&result, "hex").unwrap().as_str().unwrap();
        assert_eq!(extract_final_transaction(&signed).unwrap(), hex);
        let vout = psbt.unsigned_tx.inputs()[0].previous_output.vout;
        let prevout = psbt.inputs[0].prevout(vout).unwrap();
        verify_extracted_tx(hex, prevout.value.satoshis(), &prevout.script_pubkey);
    }

    #[test]
    fn descriptorprocesspsbt_finalizes_legacy_and_segwit() {
        let rpc = Rpc::new();
        let wif = SIGNING_WIFS[0];
        let key = signing_public_key(wif);
        for (descriptor, script) in [
            (format!("pkh({wif})"), p2pkh_script(&key)),
            (format!("pk({wif})"), p2pk_script(&key)),
            (format!("sh(pk({wif}))"), p2sh_script(&p2pk_script(&key))),
        ] {
            let funding = make_funding_tx(50_000, script);
            let mut psbt = make_spending_psbt(funding.txid(), 0, 40_000);
            psbt.inputs[0].non_witness_utxo = Some(funding);
            process_and_verify(&rpc, &psbt, &format!(r#""{descriptor}""#));
        }
        let witness = p2wpkh_script(&key);
        let wrapped = p2sh_script(&witness);
        for (descriptor, script) in [
            (format!("wpkh({wif})"), witness),
            (format!("sh(wpkh({wif}))"), wrapped),
            (
                format!("sh(wsh(pk({wif})))"),
                p2sh_script(&p2wsh_script(&p2pk_script(&key))),
            ),
        ] {
            let mut psbt = make_spending_psbt(signing_outpoint(0).txid, 0, 40_000);
            psbt.inputs[0].witness_utxo = Some(utxo_output(50_000, script));
            process_and_verify(&rpc, &psbt, &format!(r#""{descriptor}""#));
        }
    }

    #[test]
    fn descriptorprocesspsbt_finalizes_taproot_key_and_script_paths() {
        let rpc = Rpc::new();
        let [first, second, ..] = SIGNING_WIFS;
        let internal = hex_lower(&signing_public_key(first)[1..]);
        let leaf = hex_lower(&signing_public_key(second)[1..]);
        for descriptor in [
            format!("tr({first})"),
            format!("tr({first},pk({leaf}))"),
            format!("tr({internal},pk({second}))"),
        ] {
            let scripts = crate::descriptor::expand_scan_objects(
                &[crate::json::Value::String(descriptor.clone())],
                crate::chainparams::Network::Regtest,
            )
            .unwrap();
            let mut psbt = make_spending_psbt(signing_outpoint(0).txid, 0, 40_000);
            psbt.inputs[0].witness_utxo =
                Some(utxo_output(50_000, scripts[0].script_pubkey.clone()));
            process_and_verify(&rpc, &psbt, &format!(r#""{descriptor}""#));
        }
    }

    #[test]
    fn descriptorprocesspsbt_signs_ranged_xprv_without_disclosing_key_paths() {
        let rpc = Rpc::new();
        let xprv = "xprv9s21ZrQH143K3QTDL4LXw2F7HEK3wJUD2nW2nRk4stbPy6cq3jPPqjiChkVvvNKmPGJxWUtg6LnF5kejMRNNU3TGtRBeJgk33yuGBxrMPHi";
        let descriptor = format!(r#"{{"desc":"wpkh({xprv}/0/*)","range":[0,3]}}"#);
        let scripts = crate::descriptor::expand_scan_objects(
            &[crate::json::parse(descriptor.as_bytes()).unwrap()],
            crate::chainparams::Network::Regtest,
        )
        .unwrap();
        let mut psbt = make_spending_psbt(signing_outpoint(0).txid, 0, 40_000);
        psbt.inputs[0].witness_utxo = Some(utxo_output(50_000, scripts[2].script_pubkey.clone()));
        let reply = rpc.result(
            "descriptorprocesspsbt",
            &format!(
                r#"["{}",[{descriptor}],"DEFAULT",false,false]"#,
                psbt.encode_base64()
            ),
        );
        let result = crate::json::parse(reply.as_bytes()).unwrap();
        assert_eq!(
            json_field(&result, "complete").unwrap().as_bool(),
            Some(false)
        );
        assert!(json_field(&result, "hex").is_none());
        let partial =
            Psbt::decode_base64_str(json_field(&result, "psbt").unwrap().as_str().unwrap())
                .unwrap();
        assert!(partial.inputs[0].bip32_derivs.is_empty());
        assert_eq!(partial.inputs[0].partial_sigs.len(), 1);
        process_and_verify(&rpc, &psbt, &descriptor);
    }

    #[test]
    fn descriptorprocesspsbt_finalizes_multisig_on_the_second_pass() {
        let rpc = Rpc::new();
        let [first, second, ..] = SIGNING_WIFS;
        let pk0 = signing_public_key(first);
        let pk1 = signing_public_key(second);
        let script = p2wsh_script(&multisig_2_of_2(&pk0, &pk1));
        let mut psbt = make_spending_psbt(signing_outpoint(0).txid, 0, 40_000);
        psbt.inputs[0].witness_utxo = Some(utxo_output(50_000, script));
        let reply = rpc.result(
            "descriptorprocesspsbt",
            &format!(
                r#"["{}",["wsh(multi(2,{first},{}))"]]"#,
                psbt.encode_base64(),
                hex_lower(&pk1)
            ),
        );
        let result = crate::json::parse(reply.as_bytes()).unwrap();
        assert_eq!(
            json_field(&result, "complete").unwrap().as_bool(),
            Some(false)
        );
        assert!(json_field(&result, "hex").is_none());
        let partial =
            Psbt::decode_base64_str(json_field(&result, "psbt").unwrap().as_str().unwrap())
                .unwrap();
        assert_eq!(partial.inputs[0].partial_sigs.len(), 1);
        assert!(partial.inputs[0].witness_script.is_some());
        process_and_verify(
            &rpc,
            &partial,
            &format!(r#""wsh(multi(2,{},{second}))""#, hex_lower(&pk0)),
        );
    }

    #[test]
    fn descriptorprocesspsbt_handles_watch_only_sighash_finalized_and_errors() {
        let rpc = Rpc::new();
        let wif0 = SIGNING_WIFS[0];
        let pk0 = signing_public_key(wif0);
        let pk0_hex = hex_lower(&pk0);
        let wpkh_spk = p2wpkh_script(&pk0);

        let mut watch_psbt = make_spending_psbt(
            bitcoin_hashes::sha256d::Hash::from_byte_array([0xb1; 32]),
            0,
            40_000,
        );
        watch_psbt.inputs[0].witness_utxo = Some(utxo_output(50_000, wpkh_spk.clone()));
        let watch_res = crate::json::parse(
            rpc.result(
                "descriptorprocesspsbt",
                &format!(
                    r#"["{}",["wpkh([11223344/84h/0h/0h]{pk0_hex})"]]"#,
                    watch_psbt.encode_base64()
                ),
            )
            .as_bytes(),
        )
        .expect("valid json");
        assert_eq!(
            json_field(&watch_res, "complete").and_then(crate::json::Value::as_bool),
            Some(false)
        );
        assert!(json_field(&watch_res, "hex").is_none());
        let watch_decoded = Psbt::decode_base64_str(
            json_field(&watch_res, "psbt")
                .and_then(crate::json::Value::as_str)
                .expect("watch psbt"),
        )
        .expect("valid psbt");
        assert_eq!(watch_decoded.inputs[0].bip32_derivs.len(), 1);
        assert!(watch_decoded.inputs[0].partial_sigs.is_empty());

        let mut sighash_psbt = make_spending_psbt(
            bitcoin_hashes::sha256d::Hash::from_byte_array([0xb2; 32]),
            0,
            40_000,
        );
        sighash_psbt.inputs[0].witness_utxo = Some(utxo_output(50_000, wpkh_spk.clone()));
        sighash_psbt.inputs[0].sighash_type = Some(0x81);
        for hash in ["null", r#""ALL""#, r#""DEFAULT""#] {
            let error = rpc.error(
                "descriptorprocesspsbt",
                &format!(
                    r#"["{}",["wpkh({wif0})"],{hash},true,false]"#,
                    sighash_psbt.encode_base64()
                ),
            );
            assert_eq!(error.0, super::super::RPC_DESERIALIZATION_ERROR);
            assert!(error.1.contains("sighash"));
        }
        let sighash_res = crate::json::parse(
            rpc.result(
                "descriptorprocesspsbt",
                &format!(
                    r#"["{}",["wpkh({wif0})"],"ALL|ANYONECANPAY",true,false]"#,
                    sighash_psbt.encode_base64()
                ),
            )
            .as_bytes(),
        )
        .expect("valid json");
        let sighash_decoded = Psbt::decode_base64_str(
            json_field(&sighash_res, "psbt")
                .and_then(crate::json::Value::as_str)
                .expect("psbt"),
        )
        .expect("valid psbt");
        let sig = sighash_decoded.inputs[0]
            .partial_sigs
            .values()
            .next()
            .expect("partial sig");
        assert_eq!(sig.last().copied(), Some(0x81));

        let mut already_final = make_spending_psbt(
            bitcoin_hashes::sha256d::Hash::from_byte_array([0xb3; 32]),
            0,
            40_000,
        );
        let sentinel_sig = vec![0x51];
        already_final.inputs[0].final_script_sig = Some(sentinel_sig.clone());
        let final_res = crate::json::parse(
            rpc.result(
                "descriptorprocesspsbt",
                &format!(
                    r#"["{}",["wpkh({wif0})"],"DEFAULT",true,false]"#,
                    already_final.encode_base64()
                ),
            )
            .as_bytes(),
        )
        .expect("valid json");
        assert_eq!(
            json_field(&final_res, "complete").and_then(crate::json::Value::as_bool),
            Some(true)
        );
        assert!(json_field(&final_res, "hex").is_none());
        let final_decoded = Psbt::decode_base64_str(
            json_field(&final_res, "psbt")
                .and_then(crate::json::Value::as_str)
                .expect("psbt"),
        )
        .expect("valid psbt");
        assert_eq!(final_decoded.inputs[0].final_script_sig, Some(sentinel_sig));
        assert!(final_decoded.inputs[0].partial_sigs.is_empty());

        let bad_sighash = rpc.error(
            "descriptorprocesspsbt",
            &format!(
                r#"["{}",["wpkh({wif0})"],"BOGUS"]"#,
                watch_psbt.encode_base64()
            ),
        );
        assert_eq!(bad_sighash.0, super::super::RPC_INVALID_PARAMETER);

        let bad_desc = rpc.error(
            "descriptorprocesspsbt",
            &format!(r#"["{}",["notadescriptor"]]"#, watch_psbt.encode_base64()),
        );
        assert_eq!(bad_desc.0, super::super::RPC_INVALID_PARAMETER);

        let bad_descriptors_type = rpc.error(
            "descriptorprocesspsbt",
            &format!(r#"["{}","wpkh({wif0})"]"#, watch_psbt.encode_base64()),
        );
        assert_eq!(bad_descriptors_type.0, super::super::RPC_TYPE_ERROR);
    }

    fn process_partial(rpc: &Rpc, psbt: &Psbt, descriptors: &str, sighash: &str) -> Psbt {
        let encoded = psbt.encode_base64();
        let params = format!(
            r#"{{"psbt":"{encoded}","descriptors":[{descriptors}],"sighashtype":"{sighash}","finalize":false}}"#
        );
        let reply = rpc.result("descriptorprocesspsbt", &params);
        let result = crate::json::parse(reply.as_bytes()).unwrap();
        assert_eq!(
            json_field(&result, "complete").unwrap().as_bool(),
            Some(false)
        );
        assert!(json_field(&result, "hex").is_none());
        Psbt::decode_base64_str(json_field(&result, "psbt").unwrap().as_str().unwrap()).unwrap()
    }

    #[test]
    fn descriptorprocesspsbt_merges_key_origins_and_checks_taproot_commitments() {
        let rpc = Rpc::new();
        let [first, second, ..] = SIGNING_WIFS;
        let first_key = signing_public_key(first);
        let second_key = signing_public_key(second);
        let witness = multisig_2_of_2(&first_key, &second_key);
        let spk = p2wsh_script(&witness);
        let mut psbt = make_spending_psbt(signing_outpoint(0).txid, 0, 40_000);
        psbt.inputs[0].witness_utxo = Some(utxo_output(50_000, spk.clone()));
        let descriptors = format!(
            r#""raw({})","wsh(multi(2,[01020304]{first},{}))","wsh(multi(2,{},[11223344]{second}))""#,
            hex_lower(&spk),
            hex_lower(&second_key),
            hex_lower(&first_key)
        );
        let signed = process_partial(&rpc, &psbt, &descriptors, "ALL");
        let input = &signed.inputs[0];
        assert_eq!(input.partial_sigs.len(), 2);
        assert_eq!(input.bip32_derivs.len(), 2);
        assert_eq!(input.witness_script.as_ref(), Some(&witness));
        assert_eq!(process_partial(&rpc, &signed, &descriptors, "ALL"), signed);

        let tr = format!("tr([01020304]{first},pk([11223344]{second}))");
        let expanded = crate::descriptor::expand_scan_objects(
            &[crate::json::Value::String(tr.clone())],
            crate::chainparams::Network::Regtest,
        )
        .unwrap();
        let spk = &expanded[0].script_pubkey;
        psbt.inputs[0].witness_utxo = Some(utxo_output(50_000, spk.clone()));
        let descriptors = format!(
            r#""raw({})","tr([01020304]{first},pk({}))","tr({},pk([11223344]{second}))""#,
            hex_lower(spk),
            hex_lower(&second_key),
            hex_lower(&first_key)
        );
        let signed = process_partial(&rpc, &psbt, &descriptors, "DEFAULT");
        let input = &signed.inputs[0];
        assert_eq!(input.tap_bip32_derivs.len(), 2);
        assert!(input.tap_key_sig.is_some());
        assert_eq!(input.tap_script_sigs.len(), 1);
        let result = rpc.result(
            "descriptorprocesspsbt",
            &format!(
                r#"["{}",[{descriptors}],"DEFAULT",false,false]"#,
                psbt.encode_base64()
            ),
        );
        let result = crate::json::parse(result.as_bytes()).unwrap();
        let hidden =
            Psbt::decode_base64_str(json_field(&result, "psbt").unwrap().as_str().unwrap())
                .unwrap();
        assert!(hidden.inputs[0].tap_bip32_derivs.is_empty());
        assert_eq!(hidden.inputs[0].tap_key_sig, input.tap_key_sig);
        psbt.inputs[0].tap_merkle_root = Some([0; 32]);
        let inconsistent = process_partial(&rpc, &psbt, &descriptors, "DEFAULT");
        assert!(inconsistent.inputs[0].tap_key_sig.is_none());
        psbt.inputs[0].tap_internal_key = input.tap_internal_key;
        psbt.inputs[0].tap_merkle_root = input.tap_merkle_root;
        let wrapped = p2sh_script(spk);
        psbt.inputs[0].witness_utxo = Some(utxo_output(50_000, wrapped));
        psbt.inputs[0].redeem_script = Some(spk.clone());
        let unsupported = process_partial(&rpc, &psbt, &descriptors, "DEFAULT");
        assert!(unsupported.inputs[0].tap_key_sig.is_none());
    }

    #[test]
    fn descriptorprocesspsbt_merges_taproot_leaf_hashes_for_reused_keys() {
        let rpc = Rpc::new();
        let key = hex_lower(&signing_public_key(SIGNING_WIFS[0])[1..]);
        let scripts = crate::descriptor::expand_scan_objects(
            &[crate::json::Value::String(format!("tr({key},pk({key}))"))],
            crate::chainparams::Network::Regtest,
        )
        .unwrap();
        let script = scripts[0].script_pubkey.clone();
        let mut psbt = make_spending_psbt(signing_outpoint(0).txid, 0, 40_000);
        psbt.inputs[0].witness_utxo = Some(utxo_output(50_000, script));
        let descriptors =
            format!(r#""tr([01020304]{key},pk({key}))","tr({key},pk([01020304]{key}))""#);
        let updated = process_partial(&rpc, &psbt, &descriptors, "DEFAULT");
        let origins = &updated.inputs[0].tap_bip32_derivs;
        assert_eq!(origins.len(), 1);
        assert_eq!(origins.values().next().unwrap().leaf_hashes.len(), 1);
        assert_eq!(
            process_partial(&rpc, &updated, &descriptors, "DEFAULT"),
            updated
        );
    }

    #[test]
    fn descriptorprocesspsbt_uses_the_mempool_and_rejects_conflicting_amounts() {
        let rpc = Rpc::new();
        let wif = SIGNING_WIFS[0];
        let script = p2wpkh_script(&signing_public_key(wif));
        let parent = spend(
            &[coin(0)],
            vec![crate::transaction::TxOut {
                value: 9_900_000,
                script_pubkey: script.clone(),
            }],
        );
        rpc.result("sendrawtransaction", &format!(r#"["{}",0]"#, hex(&parent)));
        let mut psbt = make_spending_psbt(parent.txid(), 0, 9_890_000);
        let descriptors = format!(r#""wpkh({wif})""#);
        let signed = process_partial(&rpc, &psbt, &descriptors, "DEFAULT");
        assert_eq!(
            signed.inputs[0].witness_utxo,
            Some(utxo_output(9_900_000, script.clone()))
        );
        assert_eq!(signed.inputs[0].partial_sigs.len(), 1);
        psbt.inputs[0].witness_utxo = Some(utxo_output(9_900_001, script));
        let encoded = psbt.encode_base64();
        let error = rpc.error(
            "descriptorprocesspsbt",
            &format!(r#"["{encoded}",[{descriptors}]]"#),
        );
        assert_eq!(error.0, super::super::RPC_DESERIALIZATION_ERROR);
        assert!(error.1.contains("unspent output"));
        let updated = parse_json_str(&rpc.result("utxoupdatepsbt", &format!(r#"["{encoded}"]"#)));
        assert_eq!(updated, encoded);
    }

    #[test]
    fn processed_psbt_respects_decode_limits_after_adding_metadata() {
        let mut psbt = make_spending_psbt(signing_outpoint(0).txid, 0, 40_000);
        let entries: BTreeMap<_, _> = (0..PSBT_MAP_ENTRIES_MAX)
            .map(|index| {
                let mut key = vec![0x70];
                key.extend_from_slice(&u16::try_from(index).unwrap().to_le_bytes());
                (key, Vec::new())
            })
            .collect();
        psbt.inputs[0].unknown = entries;
        assert_eq!(psbt.inputs[0].map_len(), PSBT_MAP_ENTRIES_MAX);
        let encoded = psbt.encode_processed().unwrap();
        assert_eq!(Psbt::decode_base64_str(&encoded).unwrap(), psbt);
        psbt.inputs[0].sighash_type = Some(1);
        assert!(psbt.encode_processed().is_err());
        psbt.outputs[0].unknown = std::mem::take(&mut psbt.inputs[0].unknown);
        assert_eq!(psbt.outputs[0].map_len(), PSBT_MAP_ENTRIES_MAX);
        assert!(psbt.encode_processed().is_ok());
        psbt.outputs[0].tap_internal_key = Some([1; 32]);
        assert!(psbt.encode_processed().is_err());
        psbt.outputs[0].unknown.clear();
        let limit = super::super::BODY_LENGTH_MAX;
        psbt.inputs[0].unknown.insert(vec![0x70], vec![0; limit]);
        let overhead = psbt.encode_bytes().len() - limit;
        let payload = limit / 4 * 3 - overhead;
        psbt.inputs[0].unknown.insert(vec![0x70], vec![0; payload]);
        assert_eq!(psbt.encode_processed().unwrap().len(), limit);
        psbt.inputs[0]
            .unknown
            .insert(vec![0x70], vec![0; payload + 1]);
        assert!(psbt.encode_processed().is_err());
        let mut bytes = Vec::new();
        let mode = PsbtUpdate::Sign { bip32derivs: true };
        mode.account_map(&mut bytes, |buffer| buffer.resize(limit, 0))
            .unwrap();
        assert_eq!(bytes.len(), limit);
        assert!(
            mode.account_map(&mut bytes, |buffer| buffer.push(0))
                .is_err()
        );
    }

    #[test]
    fn descriptorprocesspsbt_checks_partial_signatures_and_preserves_requested_sighash() {
        let rpc = Rpc::new();
        let [wif, other, ..] = SIGNING_WIFS;
        let public = signing_public_key(wif);
        let other_hex = hex_lower(&signing_public_key(other)[1..]);
        let mut psbt = make_spending_psbt(signing_outpoint(0).txid, 0, 40_000);
        psbt.inputs[0].witness_utxo = Some(utxo_output(50_000, p2wpkh_script(&public)));
        psbt.inputs[0].final_script_sig = Some(Vec::new());
        psbt.inputs[0].final_script_witness = Some(crate::transaction::Witness::default());
        let mut partial = process_partial(&rpc, &psbt, &format!(r#""wpkh({wif})""#), "NONE");
        assert_eq!(partial.inputs[0].sighash_type, Some(2));
        assert_eq!(partial.inputs[0].partial_sigs.len(), 1);
        assert!(!partial.inputs[0].is_final());
        partial.inputs[0].sighash_type = None;
        let mismatch = |psbt: &Psbt| {
            let error = rpc.error(
                "descriptorprocesspsbt",
                &format!(r#"["{}",[]]"#, psbt.encode_base64()),
            );
            assert_eq!(error.0, super::super::RPC_DESERIALIZATION_ERROR);
            assert!(error.1.contains("sighash"));
        };
        mismatch(&partial);
        for descriptor in [format!("tr({wif})"), format!("tr({other_hex},pk({wif}))")] {
            let scripts = crate::descriptor::expand_scan_objects(
                &[crate::json::Value::String(descriptor.clone())],
                crate::chainparams::Network::Regtest,
            )
            .unwrap();
            psbt.inputs[0].witness_utxo =
                Some(utxo_output(50_000, scripts[0].script_pubkey.clone()));
            let mut partial = process_partial(&rpc, &psbt, &format!(r#""{descriptor}""#), "ALL");
            assert_eq!(partial.inputs[0].sighash_type, Some(1));
            let input = &mut partial.inputs[0];
            let sig = input
                .tap_key_sig
                .as_ref()
                .or_else(|| input.tap_script_sigs.values().next())
                .unwrap();
            assert_eq!(sig.len(), 65);
            assert_eq!(sig[64], 1);
            input.sighash_type = None;
            mismatch(&partial);
        }
    }

    #[test]
    fn descriptorprocesspsbt_checks_wrapped_scripts_and_legacy_funding() {
        let rpc = Rpc::new();
        let wif = SIGNING_WIFS[0];
        let key = signing_public_key(wif);
        let witness = p2pk_script(&key);
        let redeem = p2wsh_script(&witness);
        let spk = p2sh_script(&redeem);
        let mut psbt = make_spending_psbt(signing_outpoint(0).txid, 0, 40_000);
        psbt.inputs[0].witness_utxo = Some(utxo_output(50_000, spk.clone()));
        let descriptors = format!(r#""raw({})","sh(wsh(pk({wif})))""#, hex_lower(&spk));
        let signed = process_partial(&rpc, &psbt, &descriptors, "DEFAULT");
        assert_eq!(signed.inputs[0].partial_sigs.len(), 1);
        assert_eq!(signed.inputs[0].witness_script.as_ref(), Some(&witness));
        assert_eq!(signed.inputs[0].redeem_script.as_ref(), Some(&redeem));
        psbt.inputs[0].redeem_script = Some(p2wpkh_script(&key));
        let unsigned = process_partial(&rpc, &psbt, &format!(r#""wpkh({wif})""#), "DEFAULT");
        assert!(unsigned.inputs[0].witness_script.is_none());
        assert!(unsigned.inputs[0].partial_sigs.is_empty());
        psbt.inputs[0].redeem_script = Some(redeem);
        psbt.inputs[0].witness_script = Some(p2pkh_script(&key));
        let unsigned = process_partial(&rpc, &psbt, &descriptors, "DEFAULT");
        assert!(unsigned.inputs[0].partial_sigs.is_empty());

        let legacy = p2sh_script(&witness);
        let funding = make_funding_tx(50_000, legacy.clone());
        let mut psbt = make_spending_psbt(funding.txid(), 0, 40_000);
        let desc = format!(r#""sh(pk({wif}))""#);
        psbt.inputs[0].witness_utxo = Some(utxo_output(50_000, legacy));
        assert!(
            process_partial(&rpc, &psbt, &desc, "ALL").inputs[0]
                .partial_sigs
                .is_empty()
        );
        psbt.inputs[0].witness_utxo = None;
        psbt.inputs[0].non_witness_utxo = Some(funding);
        assert_eq!(
            process_partial(&rpc, &psbt, &desc, "ALL").inputs[0]
                .partial_sigs
                .len(),
            1
        );
    }

    #[test]
    fn descriptorprocesspsbt_skips_missing_siblings_and_unpaired_single_outputs() {
        let rpc = Rpc::new();
        let wif = SIGNING_WIFS[0];
        let leaf = hex_lower(&signing_public_key(SIGNING_WIFS[1])[1..]);
        let desc = format!("tr({wif},pk({leaf}))");
        let scripts = crate::descriptor::expand_scan_objects(
            &[crate::json::Value::String(desc.clone())],
            crate::chainparams::Network::Regtest,
        )
        .unwrap();
        let tx = decode_exact_unsigned_tx(&decode_hex_str(&transaction_hex(2, 1))).unwrap();
        let mut psbt = Psbt::from_unsigned_tx(tx).unwrap();
        psbt.inputs[1].witness_utxo = Some(utxo_output(50_000, scripts[0].script_pubkey.clone()));
        let descriptors = format!(r#""{desc}""#);
        let missing = process_partial(&rpc, &psbt, &descriptors, "DEFAULT");
        assert!(missing.inputs[1].tap_key_sig.is_none());
        let single = process_partial(&rpc, &psbt, &descriptors, "SINGLE|ANYONECANPAY");
        assert!(single.inputs[1].tap_key_sig.is_none());
        let anyone = process_partial(&rpc, &psbt, &descriptors, "ALL|ANYONECANPAY");
        assert_eq!(anyone.inputs[1].tap_key_sig.as_ref().unwrap()[64], 0x81);
        assert!(anyone.inputs[1].tap_merkle_root.is_some());
        psbt.inputs[0].witness_utxo =
            Some(utxo_output(50_000, p2wpkh_script(&signing_public_key(wif))));
        let known = process_partial(&rpc, &psbt, &descriptors, "DEFAULT");
        assert_eq!(known.inputs[1].tap_key_sig.as_ref().unwrap().len(), 64);
        psbt.inputs.swap(0, 1);
        let single = process_partial(&rpc, &psbt, &descriptors, "SINGLE");
        assert_eq!(single.inputs[0].tap_key_sig.as_ref().unwrap()[64], 3);
        assert!(single.inputs[1].partial_sigs.is_empty());
    }

    #[test]
    fn legacy_templates_require_full_utxos_and_matching_signatures_before_finalizing() {
        let rpc = Rpc::new();
        let first = sample_pubkey(1);
        let second = sample_pubkey(2);
        let first_sig = sample_der_sig(1);
        let second_sig = sample_der_sig(2);
        let multisig = multisig_2_of_2(&second, &first);
        let mut one_of_two = multisig.clone();
        one_of_two[0] = crate::script::OP_1;
        for (script, pushes, estimated_bytes) in [
            (p2pk_script(&first), vec![first_sig.as_slice()], 73),
            (p2pkh_script(&first), vec![&first_sig, &first], 107),
            (one_of_two, vec![&[], &second_sig], 74),
            (multisig, vec![&[], &second_sig, &first_sig], 147),
        ] {
            for wrapped in [false, true] {
                let output = if wrapped {
                    p2sh_script(&script)
                } else {
                    script.clone()
                };
                let funding = make_funding_tx(100_000, output.clone());
                let mut psbt = make_spending_psbt(funding.txid(), 0, 90_000);
                let input = &mut psbt.inputs[0];
                input.witness_utxo = Some(utxo_output(100_000, output));
                input.redeem_script = wrapped.then(|| script.clone());
                input
                    .partial_sigs
                    .insert(sample_pubkey_bytes(1), first_sig.clone());
                input
                    .partial_sigs
                    .insert(sample_pubkey_bytes(2), second_sig.clone());
                let original = input.clone();
                assert!(!try_finalize_input(input, 0));
                assert_eq!(*input, original);
                assert!(estimate_input_weight(input, 0).is_none());

                input.non_witness_utxo = Some(funding);
                input.sighash_type = Some(2);
                let original = input.clone();
                assert!(!try_finalize_input(input, 0));
                assert_eq!(*input, original);
                input.sighash_type = Some(1);

                let mut expected = Vec::new();
                for push in &pushes {
                    push_script_data(&mut expected, push);
                }
                let mut estimated_size = psbt.unsigned_tx.size_without_witness() + estimated_bytes;
                if wrapped {
                    push_script_data(&mut expected, &script);
                    estimated_size += 1 + script.len();
                }
                let analysis = analyze(&rpc, &psbt);
                assert_eq!(
                    json_field(&analysis, "next").unwrap().as_str(),
                    Some("finalizer")
                );
                assert_eq!(
                    json_field(&analysis, "estimated_vsize").unwrap().as_i64(),
                    Some(i64::try_from(estimated_size).unwrap())
                );
                let (complete, finalized) = finalize_without_extract(&rpc, &psbt);
                assert!(complete);
                let input = &finalized.inputs[0];
                assert_eq!(input.final_script_sig.as_ref(), Some(&expected));
                assert!(input.final_script_witness.is_none());
                assert!(input.partial_sigs.is_empty());
                assert!(input.redeem_script.is_none());
                assert!(input.sighash_type.is_none());
            }
        }
    }

    #[test]
    fn witness_templates_skip_uncompressed_keys_and_stop_at_the_threshold() {
        let mut uncompressed = [0x22; 65];
        uncompressed[0] = 0x04;
        let compressed = sample_pubkey(1);
        let mut script = multisig_2_of_2(&uncompressed, &compressed);
        script[0] = crate::script::OP_1;
        let mut input = PsbtInput::default();
        let signature = sample_der_sig(2);
        input.partial_sigs.insert(
            PubKeyBytes::from_slice(&uncompressed).unwrap(),
            signature.clone(),
        );
        let mut missing = MissingInfo::default();
        analyze_script_missing(&script, &input, false, &mut missing);
        assert!(missing.is_empty());
        assert_eq!(
            try_satisfy_script(&script, &input, false),
            Some(vec![&[][..], signature.as_slice()])
        );
        assert!(try_satisfy_script(&script, &input, true).is_none());
        let compressed_signature = sample_der_sig(1);
        input
            .partial_sigs
            .insert(sample_pubkey_bytes(1), compressed_signature.clone());
        assert_eq!(
            try_satisfy_script(&script, &input, true),
            Some(vec![&[][..], compressed_signature.as_slice()])
        );
    }

    #[test]
    fn script_template_parse_classifies_p2pkh_p2pk_multisig_and_rejects_invalid() {
        let compressed_pk = sample_pubkey(1);
        let p2pkh = p2pkh_script(&compressed_pk);
        assert_eq!(
            ScriptTemplate::parse(&p2pkh),
            Some(ScriptTemplate::P2pkh(hash160(&compressed_pk)))
        );

        let mut short_p2pkh = vec![0x76, 0xa9, 20];
        short_p2pkh.extend_from_slice(&[0x11; 19]);
        short_p2pkh.extend_from_slice(&[0x88, 0xac]);
        assert_eq!(ScriptTemplate::parse(&short_p2pkh), None);

        let mut long_p2pkh = vec![0x76, 0xa9, 20];
        long_p2pkh.extend_from_slice(&[0x11; 21]);
        long_p2pkh.extend_from_slice(&[0x88, 0xac]);
        assert_eq!(ScriptTemplate::parse(&long_p2pkh), None);

        let p2pk_compressed = p2pk_script(&compressed_pk);
        assert_eq!(
            ScriptTemplate::parse(&p2pk_compressed),
            Some(ScriptTemplate::P2pk(compressed_pk.as_slice()))
        );

        let mut uncompressed_pk = vec![0x04];
        uncompressed_pk.extend_from_slice(&[0x22; 64]);
        let p2pk_uncompressed = p2pk_script(&uncompressed_pk);
        assert_eq!(
            ScriptTemplate::parse(&p2pk_uncompressed),
            Some(ScriptTemplate::P2pk(uncompressed_pk.as_slice()))
        );

        let pk2 = sample_pubkey(2);
        let multisig = multisig_2_of_2(&compressed_pk, &pk2);
        assert_eq!(
            ScriptTemplate::parse(&multisig),
            Some(ScriptTemplate::Multisig {
                required: std::num::NonZeroUsize::new(2).unwrap(),
                keys: vec![compressed_pk.as_slice(), pk2.as_slice()],
            })
        );

        for invalid_threshold in [crate::script::OP_0, crate::script::OP_1 + 2] {
            let mut invalid = multisig.clone();
            invalid[0] = invalid_threshold;
            assert_eq!(ScriptTemplate::parse(&invalid), None);
        }

        let mut bad_prefix_pk = vec![0x05];
        bad_prefix_pk.extend_from_slice(&[0x33; 32]);
        let p2pk_bad_prefix = p2pk_script(&bad_prefix_pk);
        assert_eq!(ScriptTemplate::parse(&p2pk_bad_prefix), None);

        let mut bad_len_pk = vec![0x02];
        bad_len_pk.extend_from_slice(&[0x44; 31]);
        let p2pk_bad_len = p2pk_script(&bad_len_pk);
        assert_eq!(ScriptTemplate::parse(&p2pk_bad_len), None);

        let mut mismatched_size_p2pk = vec![34];
        mismatched_size_p2pk.extend_from_slice(&compressed_pk);
        mismatched_size_p2pk.push(crate::script::OP_CHECKSIG);
        assert_eq!(ScriptTemplate::parse(&mismatched_size_p2pk), None);

        assert_eq!(ScriptTemplate::parse(&[]), None);
        assert_eq!(ScriptTemplate::parse(&p2sh_script(&multisig)), None);
        assert_eq!(ScriptTemplate::parse(&p2wpkh_script(&compressed_pk)), None);
        assert_eq!(ScriptTemplate::parse(&p2wsh_script(&multisig)), None);
        assert_eq!(ScriptTemplate::parse(&p2tr_script([0x55; 32])), None);
        assert_eq!(ScriptTemplate::parse(&[0x6a, 0x04, 1, 2, 3, 4]), None);
        assert_eq!(
            ScriptTemplate::parse(&[crate::script::OP_CHECKMULTISIG]),
            None
        );
    }
}
