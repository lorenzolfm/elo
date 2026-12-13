#![cfg_attr(
    not(any(test, fuzzing)),
    expect(
        dead_code,
        reason = "wired to bridge consumer in follow-up slices of #123"
    )
)]

use crate::serialize::{Decode, Encode};

pub(crate) const EMPTY_NODE: crate::utreexo::Hash = [0u8; 32];

const COIN_HEIGHT_MAX: u32 = (1u32 << 31) - 1;

const UTREEXO_TAG_V1: [u8; 64] = [
    0x5b, 0x83, 0x2d, 0xb8, 0xca, 0x26, 0xc2, 0x5b, 0xe1, 0xc5, 0x42, 0xd6, 0xcc, 0xed, 0xdd, 0xa8,
    0xc1, 0x45, 0x61, 0x5c, 0xff, 0x5c, 0x35, 0x72, 0x7f, 0xb3, 0x46, 0x26, 0x10, 0x80, 0x7e, 0x20,
    0xae, 0x53, 0x4d, 0xc3, 0xf6, 0x42, 0x99, 0x19, 0x99, 0x31, 0x77, 0x2e, 0x03, 0x78, 0x7d, 0x18,
    0x15, 0x6e, 0xb3, 0x15, 0x1e, 0x0e, 0xd1, 0xb3, 0x09, 0x8b, 0xdc, 0x84, 0x45, 0x86, 0x18, 0x85,
];

const P2PKH_SCRIPT_LEN: usize = 25;
const P2WPKH_SCRIPT_LEN: usize = 22;
const P2SH_SCRIPT_LEN: usize = 23;
const P2WSH_SCRIPT_LEN: usize = 34;

const OP_DUP: u8 = 0x76;
const OP_HASH160: u8 = 0xa9;
const OP_EQUAL: u8 = 0x87;
const OP_EQUALVERIFY: u8 = 0x88;
const PUSHBYTES_20: u8 = 0x14;
const PUSHBYTES_32: u8 = 0x20;

const LEAF_PREIMAGE_FIXED_BYTES: usize = 64 + 64 + 32 + 32 + 4 + 4 + 8;

const UNDO_COIN_ENCODED_SIZE_MIN: usize =
    32 + 4 + 4 + 1 + crate::utxo_forest::OUT_NUM_BYTES + 8 + 1;

const _: () = assert!(COIN_HEIGHT_MAX == (u32::MAX >> 1));
const _: () = assert!(UTREEXO_TAG_V1.len() * 2 == 128);
const _: () = assert!(LEAF_PREIMAGE_FIXED_BYTES == 208);
const _: () = assert!(UNDO_COIN_ENCODED_SIZE_MIN == 55);

pub(crate) fn utreexo_leaf_hash(
    block_hash: bitcoin_hashes::sha256d::Hash,
    outpoint: crate::transaction::NonNullOutPoint,
    height: std::num::NonZeroU32,
    is_coinbase: bool,
    amount: crate::transaction::Amount,
    script_pubkey: &[u8],
) -> crate::utreexo::Hash {
    assert!(height.get() <= COIN_HEIGHT_MAX);
    assert!(crate::transaction::is_spendable_script(script_pubkey));
    let header_code = height.get() * 2 + u32::from(is_coinbase);
    let raw_outpoint = outpoint.outpoint();
    let script_len_bytes = crate::serialize::compact_size_length(script_pubkey.len());
    let total_len = LEAF_PREIMAGE_FIXED_BYTES + script_len_bytes + script_pubkey.len();
    let mut preimage = Vec::with_capacity(total_len);
    preimage.extend_from_slice(&UTREEXO_TAG_V1);
    preimage.extend_from_slice(&UTREEXO_TAG_V1);
    block_hash.encode(&mut preimage);
    raw_outpoint.txid.encode(&mut preimage);
    raw_outpoint.vout.encode(&mut preimage);
    header_code.encode(&mut preimage);
    amount.encode(&mut preimage);
    crate::serialize::write_string(&mut preimage, script_pubkey);
    assert_eq!(preimage.len(), total_len);
    let hash = crate::utreexo::sha512_256(&preimage);
    assert_ne!(hash, EMPTY_NODE);
    hash
}

pub(crate) fn compact_script_pubkey(script: &[u8]) -> crate::protocol::CompactScriptPubKey {
    assert!(script.len() <= crate::script::SCRIPT_SIZE_MAX);
    if script.len() == P2PKH_SCRIPT_LEN
        && script[0] == OP_DUP
        && script[1] == OP_HASH160
        && script[2] == PUSHBYTES_20
        && script[23] == OP_EQUALVERIFY
        && script[24] == crate::script::OP_CHECKSIG
    {
        return crate::protocol::CompactScriptPubKey::PubKeyHash;
    }
    if script.len() == P2WPKH_SCRIPT_LEN
        && script[0] == crate::script::OP_0
        && script[1] == PUSHBYTES_20
    {
        return crate::protocol::CompactScriptPubKey::WitnessV0PubKeyHash;
    }
    if script.len() == P2SH_SCRIPT_LEN
        && script[0] == OP_HASH160
        && script[1] == PUSHBYTES_20
        && script[22] == OP_EQUAL
    {
        return crate::protocol::CompactScriptPubKey::ScriptHash;
    }
    if script.len() == P2WSH_SCRIPT_LEN
        && script[0] == crate::script::OP_0
        && script[1] == PUSHBYTES_32
    {
        return crate::protocol::CompactScriptPubKey::WitnessV0ScriptHash;
    }
    crate::protocol::CompactScriptPubKey::other(script.to_vec())
        .expect("script length was asserted against SCRIPT_SIZE_MAX")
}

pub(crate) fn compact_leaf_data(
    height: std::num::NonZeroU32,
    is_coinbase: bool,
    amount: crate::transaction::Amount,
    script_pubkey: &[u8],
) -> crate::protocol::CompactLeafData {
    assert!(height.get() <= COIN_HEIGHT_MAX);
    assert!(script_pubkey.len() <= crate::script::SCRIPT_SIZE_MAX);
    crate::protocol::CompactLeafData::new(
        height.get(),
        is_coinbase,
        amount,
        compact_script_pubkey(script_pubkey),
    )
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum LiveForestError {
    PrevBlockMismatch {
        expected: bitcoin_hashes::sha256d::Hash,
        got: bitcoin_hashes::sha256d::Hash,
    },
    MissingTransactions,
    TooManyTransactions {
        count: usize,
        max: usize,
    },
    TooManyInputs {
        count: usize,
        max: usize,
    },
    TooManyOutputs {
        count: usize,
        max: usize,
    },
    HeightOverflow,
    UndoDecode(crate::serialize::Error),
    UnknownUndoVersion(u32),
    UndoBlockHashMismatch,
    UndoTooManyCoins {
        count: usize,
        max: usize,
    },
    UndoNullOutPoint,
    UndoInvalidHeight {
        coin_height: u32,
        block_height: u32,
    },
    UndoInvalidCoinbaseFlag(u8),
    UndoInvalidAmount(i64),
    UndoInvalidScript,
    UndoUnsortedOrDuplicateOutPoint,
    UndoTrailingData,
    UndoOverwrittenMismatch(crate::transaction::NonNullOutPoint),
    UndoExtraSpentCoin,
    NullInputOutPoint,
    DuplicateInput(crate::transaction::NonNullOutPoint),
    DuplicateCreatedOutPoint(crate::transaction::NonNullOutPoint),
    MissingUndoCoin(crate::transaction::NonNullOutPoint),
    InvalidOutputAmount(i64),
    ZeroLeafHash,
    MissingLeaf(crate::utreexo::Hash),
    NoBlockToUndo,
    ForestAllocationOverflow,
    Utreexo(crate::utreexo::Error),
    Bridge(crate::utreexo_bridge::BridgeError),
}

impl std::fmt::Display for LiveForestError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            LiveForestError::PrevBlockMismatch { expected, got } => {
                write!(f, "block prev hash {got:?} does not match tip {expected:?}")
            }
            LiveForestError::MissingTransactions => write!(f, "block has no transactions"),
            LiveForestError::TooManyTransactions { count, max } => {
                write!(f, "block has {count} transactions, more than {max}")
            }
            LiveForestError::TooManyInputs { count, max } => {
                write!(f, "transaction has {count} inputs, more than {max}")
            }
            LiveForestError::TooManyOutputs { count, max } => {
                write!(f, "transaction has {count} outputs, more than {max}")
            }
            LiveForestError::HeightOverflow => write!(f, "block height exceeds {COIN_HEIGHT_MAX}"),
            LiveForestError::UndoDecode(error) => write!(f, "undo decode: {error}"),
            LiveForestError::UnknownUndoVersion(version) => {
                write!(f, "unknown undo version {version}")
            }
            LiveForestError::UndoBlockHashMismatch => {
                write!(f, "undo block hash does not match block header")
            }
            LiveForestError::UndoTooManyCoins { count, max } => {
                write!(f, "undo record has {count} coins, more than {max}")
            }
            LiveForestError::UndoNullOutPoint => write!(f, "undo record contains a null outpoint"),
            LiveForestError::UndoInvalidHeight {
                coin_height,
                block_height,
            } => {
                write!(
                    f,
                    "undo coin height {coin_height} is not strictly below block height {block_height}"
                )
            }
            LiveForestError::UndoInvalidCoinbaseFlag(flag) => {
                write!(f, "undo coin has invalid coinbase flag {flag}")
            }
            LiveForestError::UndoInvalidAmount(value) => {
                write!(f, "undo coin has invalid amount {value}")
            }
            LiveForestError::UndoInvalidScript => {
                write!(f, "undo coin has unspendable or oversized script")
            }
            LiveForestError::UndoUnsortedOrDuplicateOutPoint => {
                write!(f, "undo outpoints must be strictly increasing")
            }
            LiveForestError::UndoTrailingData => write!(f, "undo record has trailing bytes"),
            LiveForestError::UndoOverwrittenMismatch(outpoint) => {
                write!(
                    f,
                    "overwritten undo outpoint {:?} does not match coinbase",
                    outpoint.outpoint()
                )
            }
            LiveForestError::UndoExtraSpentCoin => {
                write!(f, "undo record has spent coins not referenced by block")
            }
            LiveForestError::NullInputOutPoint => {
                write!(f, "non-coinbase transaction input has null outpoint")
            }
            LiveForestError::DuplicateInput(outpoint) => {
                write!(
                    f,
                    "block spends outpoint {:?} more than once",
                    outpoint.outpoint()
                )
            }
            LiveForestError::DuplicateCreatedOutPoint(outpoint) => {
                write!(
                    f,
                    "block creates outpoint {:?} more than once",
                    outpoint.outpoint()
                )
            }
            LiveForestError::MissingUndoCoin(outpoint) => {
                write!(
                    f,
                    "undo record is missing spent outpoint {:?}",
                    outpoint.outpoint()
                )
            }
            LiveForestError::InvalidOutputAmount(value) => {
                write!(f, "block output has invalid amount {value}")
            }
            LiveForestError::ZeroLeafHash => {
                write!(f, "leaf hash cannot be the all-zero empty node hash")
            }
            LiveForestError::MissingLeaf(_) => write!(f, "leaf hash is not live in the forest"),
            LiveForestError::NoBlockToUndo => write!(f, "no block to undo"),
            LiveForestError::ForestAllocationOverflow => {
                write!(f, "dense forest size overflows addressable memory")
            }
            LiveForestError::Utreexo(error) => write!(f, "{error}"),
            LiveForestError::Bridge(error) => write!(f, "{error}"),
        }
    }
}

impl std::error::Error for LiveForestError {}

impl From<crate::utreexo::Error> for LiveForestError {
    fn from(error: crate::utreexo::Error) -> Self {
        Self::Utreexo(error)
    }
}

impl From<crate::utreexo_bridge::BridgeError> for LiveForestError {
    fn from(error: crate::utreexo_bridge::BridgeError) -> Self {
        Self::Bridge(error)
    }
}

struct DecodedUndoCoin<'a> {
    outpoint: crate::transaction::NonNullOutPoint,
    height: std::num::NonZeroU32,
    is_coinbase: bool,
    amount: crate::transaction::Amount,
    script_pubkey: &'a [u8],
}

struct DecodedUndo<'a> {
    spent: Vec<DecodedUndoCoin<'a>>,
    overwritten: Vec<DecodedUndoCoin<'a>>,
}

fn decode_undo_coin<'a>(
    input: &mut &'a [u8],
    block_height: std::num::NonZeroU32,
) -> Result<DecodedUndoCoin<'a>, LiveForestError> {
    assert!(block_height.get() <= COIN_HEIGHT_MAX);
    let raw_outpoint =
        crate::transaction::OutPoint::decode(input).map_err(LiveForestError::UndoDecode)?;
    let Some(outpoint) = crate::transaction::NonNullOutPoint::new(raw_outpoint) else {
        return Err(LiveForestError::UndoNullOutPoint);
    };
    let coin_height_raw = u32::decode(input).map_err(LiveForestError::UndoDecode)?;
    let Some(height) = std::num::NonZeroU32::new(coin_height_raw) else {
        return Err(LiveForestError::UndoInvalidHeight {
            coin_height: coin_height_raw,
            block_height: block_height.get(),
        });
    };
    if height.get() >= block_height.get() {
        return Err(LiveForestError::UndoInvalidHeight {
            coin_height: height.get(),
            block_height: block_height.get(),
        });
    }
    let is_coinbase = match u8::decode(input).map_err(LiveForestError::UndoDecode)? {
        0 => false,
        1 => true,
        other => return Err(LiveForestError::UndoInvalidCoinbaseFlag(other)),
    };
    <[u8; crate::utxo_forest::OUT_NUM_BYTES]>::decode(input)
        .map_err(LiveForestError::UndoDecode)?;
    let raw_amount = i64::decode(input).map_err(LiveForestError::UndoDecode)?;
    let amount = crate::transaction::Amount::from_satoshis(raw_amount)
        .map_err(|_| LiveForestError::UndoInvalidAmount(raw_amount))?;
    let script_len =
        crate::serialize::read_compact_size(input).map_err(LiveForestError::UndoDecode)?;
    if script_len > crate::script::SCRIPT_SIZE_MAX {
        return Err(LiveForestError::UndoInvalidScript);
    }
    let Some((script_pubkey, rest)) = input.split_at_checked(script_len) else {
        return Err(LiveForestError::UndoDecode(
            crate::serialize::Error::UnexpectedEnd,
        ));
    };
    *input = rest;
    if !crate::transaction::is_spendable_script(script_pubkey) {
        return Err(LiveForestError::UndoInvalidScript);
    }
    assert!(height.get() < block_height.get());
    assert!(crate::transaction::is_spendable_script(script_pubkey));
    Ok(DecodedUndoCoin {
        outpoint,
        height,
        is_coinbase,
        amount,
        script_pubkey,
    })
}

fn decode_undo_coin_list<'a>(
    input: &mut &'a [u8],
    block_height: std::num::NonZeroU32,
) -> Result<Vec<DecodedUndoCoin<'a>>, LiveForestError> {
    assert!(block_height.get() <= COIN_HEIGHT_MAX);
    let count = crate::serialize::read_compact_size(input).map_err(LiveForestError::UndoDecode)?;
    if count > crate::transaction::TX_OUTPUTS_COUNT_MAX {
        return Err(LiveForestError::UndoTooManyCoins {
            count,
            max: crate::transaction::TX_OUTPUTS_COUNT_MAX,
        });
    }
    let mut coins = Vec::with_capacity(count.min(input.len() / UNDO_COIN_ENCODED_SIZE_MIN));
    let mut previous: Option<crate::transaction::NonNullOutPoint> = None;
    for _ in 0..count {
        let coin = decode_undo_coin(input, block_height)?;
        if let Some(prev) = previous
            && coin.outpoint <= prev
        {
            return Err(LiveForestError::UndoUnsortedOrDuplicateOutPoint);
        }
        previous = Some(coin.outpoint);
        coins.push(coin);
    }
    assert_eq!(coins.len(), count);
    Ok(coins)
}

fn decode_undo<'a>(
    expected_block_hash: bitcoin_hashes::sha256d::Hash,
    block_height: std::num::NonZeroU32,
    undo: &'a [u8],
) -> Result<DecodedUndo<'a>, LiveForestError> {
    assert!(block_height.get() <= COIN_HEIGHT_MAX);
    let mut input = undo;
    let version = u32::decode(&mut input).map_err(LiveForestError::UndoDecode)?;
    if version != crate::utxo::UNDO_FORMAT_VERSION {
        return Err(LiveForestError::UnknownUndoVersion(version));
    }
    let block_hash =
        bitcoin_hashes::sha256d::Hash::decode(&mut input).map_err(LiveForestError::UndoDecode)?;
    if block_hash != expected_block_hash {
        return Err(LiveForestError::UndoBlockHashMismatch);
    }
    let spent = decode_undo_coin_list(&mut input, block_height)?;
    let overwritten = decode_undo_coin_list(&mut input, block_height)?;
    if !input.is_empty() {
        return Err(LiveForestError::UndoTrailingData);
    }
    assert!(input.is_empty());
    Ok(DecodedUndo { spent, overwritten })
}

fn expected_nodes_len(num_leaves: u64) -> Result<usize, LiveForestError> {
    assert!(num_leaves <= crate::utreexo::LEAVES_MAX);
    if num_leaves == 0 {
        return Ok(0);
    }
    let rows = crate::utreexo::forest_rows(num_leaves);
    let count = crate::utreexo::max_position_count(rows);
    let len = usize::try_from(count).map_err(|_| LiveForestError::ForestAllocationOverflow)?;
    let byte_len = len
        .checked_mul(size_of::<crate::utreexo::Hash>())
        .ok_or(LiveForestError::ForestAllocationOverflow)?;
    if isize::try_from(byte_len).is_err() {
        return Err(LiveForestError::ForestAllocationOverflow);
    }
    assert!(len > 0);
    Ok(len)
}

fn validate_next_height(current_blocks: usize) -> Result<std::num::NonZeroU32, LiveForestError> {
    let next_height_usize = current_blocks
        .checked_add(1)
        .ok_or(LiveForestError::HeightOverflow)?;
    let next_height_raw =
        u32::try_from(next_height_usize).map_err(|_| LiveForestError::HeightOverflow)?;
    if next_height_raw > COIN_HEIGHT_MAX {
        return Err(LiveForestError::HeightOverflow);
    }
    let height = std::num::NonZeroU32::new(next_height_raw).expect("next block height is positive");
    assert!(height.get() <= COIN_HEIGHT_MAX);
    Ok(height)
}

fn validate_delete_count(
    spent_len: usize,
    overwritten_len: usize,
) -> Result<usize, LiveForestError> {
    let total_deletes = spent_len
        .checked_add(overwritten_len)
        .ok_or(LiveForestError::Utreexo(
            crate::utreexo::Error::TooManyTargets {
                count: usize::MAX,
                max: crate::utreexo::PROOF_TARGETS_MAX,
            },
        ))?;
    if total_deletes > crate::utreexo::PROOF_TARGETS_MAX {
        return Err(LiveForestError::Utreexo(
            crate::utreexo::Error::TooManyTargets {
                count: total_deletes,
                max: crate::utreexo::PROOF_TARGETS_MAX,
            },
        ));
    }
    assert!(total_deletes <= crate::utreexo::PROOF_TARGETS_MAX);
    Ok(total_deletes)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct SlotChange {
    row: u8,
    col: u64,
    previous: crate::utreexo::Hash,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct BlockForestUndo {
    block_hash: bitcoin_hashes::sha256d::Hash,
    prev_num_leaves: u64,
    prev_live_leaves_count: u64,
    post_num_leaves: u64,
    post_live_leaves_count: u64,
    post_roots: Vec<Option<crate::utreexo::Hash>>,
    slot_changes: Vec<SlotChange>,
}

struct UndoRecorder {
    prev_num_leaves: u64,
    prev_live_leaves_count: u64,
    saved: std::collections::BTreeMap<(u8, u64), crate::utreexo::Hash>,
}

impl UndoRecorder {
    fn new(forest: &LiveForest) -> Self {
        assert!(forest.num_leaves <= crate::utreexo::LEAVES_MAX);
        Self {
            prev_num_leaves: forest.num_leaves,
            prev_live_leaves_count: forest.live_leaves_count(),
            saved: std::collections::BTreeMap::new(),
        }
    }

    fn record_before_write(&mut self, row: u8, col: u64, previous: crate::utreexo::Hash) {
        assert!(row <= crate::utreexo::FOREST_ROWS_MAX);
        if col < (self.prev_num_leaves >> row) {
            self.saved.entry((row, col)).or_insert(previous);
        }
    }

    fn finish(
        self,
        block_hash: bitcoin_hashes::sha256d::Hash,
        forest: &LiveForest,
    ) -> BlockForestUndo {
        assert!(forest.num_leaves >= self.prev_num_leaves);
        let post_live_leaves_count = forest.live_leaves_count();
        assert!(post_live_leaves_count <= forest.num_leaves);
        let slot_changes = self
            .saved
            .into_iter()
            .map(|((row, col), previous)| SlotChange { row, col, previous })
            .collect();
        BlockForestUndo {
            block_hash,
            prev_num_leaves: self.prev_num_leaves,
            prev_live_leaves_count: self.prev_live_leaves_count,
            post_num_leaves: forest.num_leaves,
            post_live_leaves_count,
            post_roots: forest.roots(),
            slot_changes,
        }
    }
}

struct PreparedBlockUpdate {
    block_hash: bitcoin_hashes::sha256d::Hash,
    sorted_deletes: Vec<(u64, crate::utreexo::Hash)>,
    adds: Vec<crate::utreexo::Hash>,
    expected_num_leaves: u64,
    post_nodes_len: usize,
    block_proof: crate::utreexo_bridge::BlockProof,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct LiveForest {
    nodes: Vec<crate::utreexo::Hash>,
    leaf_positions: std::collections::HashMap<crate::utreexo::Hash, u64>,
    num_leaves: u64,
    undo_stack: Vec<BlockForestUndo>,
}

impl LiveForest {
    pub(crate) fn new() -> Self {
        Self {
            nodes: Vec::new(),
            leaf_positions: std::collections::HashMap::new(),
            num_leaves: 0,
            undo_stack: Vec::new(),
        }
    }

    pub(crate) fn num_leaves(&self) -> u64 {
        self.num_leaves
    }

    pub(crate) fn live_leaves_count(&self) -> u64 {
        u64::try_from(self.leaf_positions.len()).expect("leaf map length fits in u64")
    }

    pub(crate) fn tip_height(&self) -> u32 {
        u32::try_from(self.undo_stack.len()).expect("tip height fits in u32")
    }

    pub(crate) fn tip_hash(&self) -> Option<bitcoin_hashes::sha256d::Hash> {
        self.undo_stack.last().map(|undo| undo.block_hash)
    }

    pub(crate) fn undo_depth(&self) -> usize {
        self.undo_stack.len()
    }

    pub(crate) fn nodes(&self) -> &[crate::utreexo::Hash] {
        &self.nodes
    }

    pub(crate) fn nodes_bytes(&self) -> &[u8] {
        self.nodes.as_flattened()
    }

    pub(crate) fn leaf_position(&self, leaf_hash: &crate::utreexo::Hash) -> Option<u64> {
        let pos = self.leaf_positions.get(leaf_hash).copied()?;
        let index = usize::try_from(pos).expect("stored forest position fits in usize");
        assert_eq!(self.nodes[index], *leaf_hash);
        Some(pos)
    }

    pub(crate) fn leaf_at(&self, pos: u64) -> Option<crate::utreexo::Hash> {
        let (row, col) = crate::utreexo::pos_to_row_col(pos, self.num_leaves)?;
        let rows = crate::utreexo::forest_rows(self.num_leaves);
        if self.is_leaf_coord(row, col, rows) {
            let hash = self.get_coord(row, col, rows);
            assert_ne!(hash, EMPTY_NODE);
            assert_eq!(self.leaf_positions.get(&hash), Some(&pos));
            Some(hash)
        } else {
            None
        }
    }

    pub(crate) fn roots(&self) -> Vec<Option<crate::utreexo::Hash>> {
        self.assert_invariants();
        let expected_roots = crate::utreexo::root_count_for_leaves(self.num_leaves);
        if self.num_leaves == 0 {
            assert_eq!(expected_roots, 0);
            return Vec::new();
        }
        let rows = crate::utreexo::forest_rows(self.num_leaves);
        let mut roots = Vec::with_capacity(expected_roots);
        for row in (0..=rows).rev() {
            if ((self.num_leaves >> row) & 1) == 1 {
                let col = (self.num_leaves >> row) - 1;
                let hash = self.get_coord(row, col, rows);
                roots.push((hash != EMPTY_NODE).then_some(hash));
            }
        }
        assert_eq!(roots.len(), expected_roots);
        roots
    }

    pub(crate) fn stump(&self) -> crate::utreexo::Stump {
        let roots = self.roots();
        crate::utreexo::Stump::from_parts(roots, self.num_leaves)
            .expect("live forest roots always form a valid stump")
    }

    pub(crate) fn prove_positions(
        &self,
        targets: &[u64],
    ) -> Result<crate::utreexo::Proof, LiveForestError> {
        self.prove_positions_with_limits(
            targets,
            crate::utreexo::PROOF_TARGETS_MAX,
            crate::utreexo::PROOF_HASHES_MAX,
        )
    }

    fn prove_positions_with_limits(
        &self,
        targets: &[u64],
        targets_max: usize,
        hashes_max: usize,
    ) -> Result<crate::utreexo::Proof, LiveForestError> {
        self.assert_invariants();
        if targets.len() > targets_max {
            return Err(LiveForestError::Utreexo(
                crate::utreexo::Error::TooManyTargets {
                    count: targets.len(),
                    max: targets_max,
                },
            ));
        }
        crate::utreexo::validate_strictly_increasing(targets)?;
        let rows = crate::utreexo::forest_rows(self.num_leaves);
        let mut coords = Vec::with_capacity(targets.len());
        for &pos in targets {
            let Some((row, col)) = crate::utreexo::pos_to_row_col(pos, self.num_leaves) else {
                return Err(LiveForestError::Utreexo(
                    crate::utreexo::Error::InvalidPosition(pos),
                ));
            };
            if !self.is_leaf_coord(row, col, rows) {
                return Err(LiveForestError::Utreexo(
                    crate::utreexo::Error::TargetNotLeaf(pos),
                ));
            }
            coords.push((row, col));
        }
        assert_eq!(coords.len(), targets.len());

        let row_count = usize::from(rows) + 1;
        let mut targets_by_row: Vec<Vec<(u64, ())>> = vec![Vec::new(); row_count];
        for (&pos, &(row, _)) in targets.iter().zip(&coords) {
            targets_by_row[usize::from(row)].push((pos, ()));
        }

        let mut proof_hashes = Vec::new();
        let mut current: Vec<(u64, ())> = Vec::new();
        for (row_usize, row_targets) in targets_by_row.into_iter().enumerate() {
            let row = u8::try_from(row_usize).expect("row index fits in u8");
            current = crate::utreexo::merge_sorted_pos_values(current, row_targets)?;
            let root_pos = (((self.num_leaves >> row) & 1) == 1)
                .then(|| crate::utreexo::root_position(self.num_leaves, row, rows));
            let mut next = Vec::with_capacity(current.len());
            let mut iter = current.into_iter().peekable();
            while let Some((pos, ())) = iter.next() {
                if root_pos == Some(pos) {
                    continue;
                }
                if (pos & 1) == 0
                    && iter
                        .peek()
                        .is_some_and(|&(next_pos, ())| next_pos == pos + 1)
                {
                    let _ = iter.next().expect("peeked sibling exists");
                    next.push((crate::utreexo::parent_pos(pos, rows), ()));
                } else {
                    if proof_hashes.len() >= hashes_max {
                        return Err(LiveForestError::Utreexo(
                            crate::utreexo::Error::TooManyProofHashes {
                                count: proof_hashes.len() + 1,
                                max: hashes_max,
                            },
                        ));
                    }
                    let sibling_pos = pos ^ 1;
                    let (sib_row, sib_col) =
                        crate::utreexo::pos_to_row_col(sibling_pos, self.num_leaves)
                            .expect("non-root proof node has an in-bounds sibling");
                    let sibling_hash = self.get_coord(sib_row, sib_col, rows);
                    assert_ne!(sibling_hash, EMPTY_NODE);
                    proof_hashes.push(sibling_hash);
                    next.push((crate::utreexo::parent_pos(pos, rows), ()));
                }
            }
            current = next;
        }
        assert!(current.is_empty());
        assert!(proof_hashes.len() <= hashes_max);
        Ok(crate::utreexo::Proof::new(targets.to_vec(), proof_hashes)?)
    }

    pub(crate) fn prove_leaves(
        &self,
        leaf_hashes: &[crate::utreexo::Hash],
    ) -> Result<crate::utreexo::Proof, LiveForestError> {
        self.assert_invariants();
        if leaf_hashes.len() > crate::utreexo::PROOF_TARGETS_MAX {
            return Err(LiveForestError::Utreexo(
                crate::utreexo::Error::TooManyTargets {
                    count: leaf_hashes.len(),
                    max: crate::utreexo::PROOF_TARGETS_MAX,
                },
            ));
        }
        let mut targets = Vec::with_capacity(leaf_hashes.len());
        for &hash in leaf_hashes {
            if hash == EMPTY_NODE {
                return Err(LiveForestError::ZeroLeafHash);
            }
            let Some(pos) = self.leaf_position(&hash) else {
                return Err(LiveForestError::MissingLeaf(hash));
            };
            targets.push(pos);
        }
        targets.sort_unstable();
        self.prove_positions(&targets)
    }

    pub(crate) fn prove_block_leaves(
        &self,
        block_hash: bitcoin_hashes::sha256d::Hash,
        leaves: &[(crate::utreexo::Hash, crate::protocol::CompactLeafData)],
    ) -> Result<crate::utreexo_bridge::BlockProof, LiveForestError> {
        self.assert_invariants();
        if leaves.len() > crate::utreexo::PROOF_TARGETS_MAX {
            return Err(LiveForestError::Bridge(
                crate::utreexo_bridge::BridgeError::TooManyTargets {
                    count: leaves.len(),
                    max: crate::utreexo::PROOF_TARGETS_MAX,
                },
            ));
        }
        let mut targets = Vec::with_capacity(leaves.len());
        let mut leaf_data = Vec::with_capacity(leaves.len());
        let mut seen = std::collections::HashSet::with_capacity(leaves.len());
        for (hash, data) in leaves {
            if *hash == EMPTY_NODE {
                return Err(LiveForestError::ZeroLeafHash);
            }
            let Some(pos) = self.leaf_position(hash) else {
                return Err(LiveForestError::MissingLeaf(*hash));
            };
            if !seen.insert(pos) {
                return Err(LiveForestError::Bridge(
                    crate::utreexo_bridge::BridgeError::DuplicateTargetPosition(pos),
                ));
            }
            targets.push(pos);
            leaf_data.push(data.clone());
        }
        let mut sorted_targets = targets.clone();
        sorted_targets.sort_unstable();
        let proof = self.prove_positions(&sorted_targets)?;
        let block_proof = crate::utreexo_bridge::BlockProof::new(
            block_hash,
            targets,
            proof.hashes().to_vec(),
            leaf_data,
        )?;
        assert_eq!(block_proof.targets().len(), leaves.len());
        Ok(block_proof)
    }

    pub(crate) fn add_block(
        &mut self,
        block: &crate::block::Block,
        undo: &[u8],
    ) -> Result<crate::utreexo_bridge::BlockProof, LiveForestError> {
        self.assert_invariants();
        let prepared = self.prepare_block_update(block, undo)?;
        let block_proof = self.apply_prepared_update(prepared);
        self.assert_invariants();
        Ok(block_proof)
    }

    pub(crate) fn undo_block(&mut self) -> Result<bitcoin_hashes::sha256d::Hash, LiveForestError> {
        self.assert_invariants();
        let Some(undo) = self.undo_stack.pop() else {
            return Err(LiveForestError::NoBlockToUndo);
        };
        assert_eq!(self.num_leaves, undo.post_num_leaves);
        assert_eq!(self.live_leaves_count(), undo.post_live_leaves_count);
        assert_eq!(self.roots(), undo.post_roots);
        assert!(undo.prev_num_leaves <= undo.post_num_leaves);
        assert!(undo.prev_live_leaves_count <= undo.prev_num_leaves);

        let post_rows = crate::utreexo::forest_rows(undo.post_num_leaves);
        let prev_rows = crate::utreexo::forest_rows(undo.prev_num_leaves);
        assert!(prev_rows <= post_rows);

        if undo.post_num_leaves != 0 {
            for row in 0..=post_rows {
                let prev_len = undo.prev_num_leaves >> row;
                let post_len = undo.post_num_leaves >> row;
                assert!(prev_len <= post_len);
                for col in prev_len..post_len {
                    if self.is_leaf_coord(row, col, post_rows) {
                        let pos = crate::utreexo::row_col_to_pos(row, col, post_rows);
                        let hash = self.get_coord(row, col, post_rows);
                        assert_ne!(hash, EMPTY_NODE);
                        let removed = self.leaf_positions.remove(&hash);
                        assert_eq!(removed, Some(pos));
                    }
                }
            }
            for change in &undo.slot_changes {
                assert!(change.col < (undo.prev_num_leaves >> change.row));
                if self.is_leaf_coord(change.row, change.col, post_rows) {
                    let pos = crate::utreexo::row_col_to_pos(change.row, change.col, post_rows);
                    let hash = self.get_coord(change.row, change.col, post_rows);
                    assert_ne!(hash, EMPTY_NODE);
                    let removed = self.leaf_positions.remove(&hash);
                    assert_eq!(removed, Some(pos));
                }
            }

            for row in 0..=post_rows {
                let prev_len = undo.prev_num_leaves >> row;
                let post_len = undo.post_num_leaves >> row;
                for col in prev_len..post_len {
                    let pos = crate::utreexo::row_col_to_pos(row, col, post_rows);
                    let idx = usize::try_from(pos).expect("forest position fits in usize");
                    self.nodes[idx] = EMPTY_NODE;
                }
            }
        }

        if undo.prev_num_leaves == 0 {
            self.nodes.clear();
            assert!(self.leaf_positions.is_empty());
            self.num_leaves = 0;
        } else {
            if post_rows != prev_rows {
                for row in 1..=prev_rows {
                    let old_offset = crate::utreexo::row_offset(row, post_rows);
                    let new_offset = crate::utreexo::row_offset(row, prev_rows);
                    let count = undo.prev_num_leaves >> row;
                    for col in 0..count {
                        let src_pos = old_offset + col;
                        let dst_pos = new_offset + col;
                        let src_idx =
                            usize::try_from(src_pos).expect("source forest position fits in usize");
                        let dst_idx = usize::try_from(dst_pos)
                            .expect("destination forest position fits in usize");
                        let hash = self.nodes[src_idx];
                        self.nodes[src_idx] = EMPTY_NODE;
                        assert_eq!(self.nodes[dst_idx], EMPTY_NODE);
                        self.nodes[dst_idx] = hash;
                        if hash != EMPTY_NODE
                            && let Some(entry) = self.leaf_positions.get_mut(&hash)
                            && *entry == src_pos
                        {
                            *entry = dst_pos;
                        }
                    }
                }
                let prev_nodes_len = expected_nodes_len(undo.prev_num_leaves)
                    .expect("previous forest size fits in usize");
                self.nodes.truncate(prev_nodes_len);
            }

            for change in &undo.slot_changes {
                let pos = crate::utreexo::row_col_to_pos(change.row, change.col, prev_rows);
                let idx = usize::try_from(pos).expect("forest position fits in usize");
                self.nodes[idx] = change.previous;
            }

            self.num_leaves = undo.prev_num_leaves;

            for change in &undo.slot_changes {
                if change.previous != EMPTY_NODE
                    && self.is_leaf_coord(change.row, change.col, prev_rows)
                {
                    let pos = crate::utreexo::row_col_to_pos(change.row, change.col, prev_rows);
                    let previous_entry = self.leaf_positions.insert(change.previous, pos);
                    assert_eq!(previous_entry, None);
                }
            }
        }

        assert_eq!(self.live_leaves_count(), undo.prev_live_leaves_count);
        self.assert_invariants();
        Ok(undo.block_hash)
    }

    fn prepare_block_update(
        &self,
        block: &crate::block::Block,
        undo: &[u8],
    ) -> Result<PreparedBlockUpdate, LiveForestError> {
        let next_height = validate_next_height(self.undo_stack.len())?;

        let block_hash = block.header.hash();
        if let Some(prev_tip) = self.tip_hash()
            && block.header.prev != prev_tip
        {
            return Err(LiveForestError::PrevBlockMismatch {
                expected: prev_tip,
                got: block.header.prev,
            });
        }

        let Some(transactions) = &block.transactions else {
            return Err(LiveForestError::MissingTransactions);
        };
        if transactions.len() > crate::block::BLOCK_TRANSACTIONS_COUNT_MAX {
            return Err(LiveForestError::TooManyTransactions {
                count: transactions.len(),
                max: crate::block::BLOCK_TRANSACTIONS_COUNT_MAX,
            });
        }

        let decoded_undo = decode_undo(block_hash, next_height, undo)?;

        let mut spent_map = std::collections::HashMap::with_capacity(decoded_undo.spent.len());
        for (index, coin) in decoded_undo.spent.iter().enumerate() {
            let inserted = spent_map.insert(coin.outpoint, index);
            assert_eq!(inserted, None);
        }
        let mut overwritten_keys =
            std::collections::HashSet::with_capacity(decoded_undo.overwritten.len());
        for coin in &decoded_undo.overwritten {
            let inserted = overwritten_keys.insert(coin.outpoint);
            assert!(inserted);
        }

        let mut created_in_block = std::collections::HashSet::new();
        let mut coinbase_spendable = std::collections::HashSet::new();
        let mut created_order: Vec<(
            crate::transaction::NonNullOutPoint,
            bool,
            crate::transaction::Amount,
            &[u8],
        )> = Vec::new();

        let coinbase = &transactions.first;
        let mut total_outputs = coinbase.outputs().len();
        if total_outputs > crate::transaction::TX_OUTPUTS_COUNT_MAX {
            return Err(LiveForestError::TooManyOutputs {
                count: total_outputs,
                max: crate::transaction::TX_OUTPUTS_COUNT_MAX,
            });
        }
        let coinbase_txid = coinbase.txid();
        for (vout_usize, output) in coinbase.outputs().iter().enumerate() {
            let amount = crate::transaction::Amount::from_satoshis(output.value)
                .map_err(|_| LiveForestError::InvalidOutputAmount(output.value))?;
            if crate::transaction::is_spendable_script(&output.script_pubkey) {
                let vout = u32::try_from(vout_usize).expect("output index fits in u32");
                let outpoint =
                    crate::transaction::NonNullOutPoint::from_txid_vout(coinbase_txid, vout);
                let inserted_cb = coinbase_spendable.insert(outpoint);
                assert!(inserted_cb);
                let inserted_created = created_in_block.insert(outpoint);
                assert!(inserted_created);
                created_order.push((outpoint, true, amount, output.script_pubkey.as_slice()));
            }
        }
        for coin in &decoded_undo.overwritten {
            if !coinbase_spendable.contains(&coin.outpoint) {
                return Err(LiveForestError::UndoOverwrittenMismatch(coin.outpoint));
            }
        }

        let mut spent_in_block_order: Vec<usize> = Vec::with_capacity(decoded_undo.spent.len());
        let mut seen_external_spends =
            std::collections::HashSet::with_capacity(decoded_undo.spent.len());
        let mut spent_intra_block = std::collections::HashSet::new();
        let mut total_inputs: usize = 0;

        for transaction in &transactions.rest {
            total_inputs = total_inputs.saturating_add(transaction.inputs().len());
            if total_inputs > crate::transaction::TX_INPUTS_COUNT_MAX {
                return Err(LiveForestError::TooManyInputs {
                    count: total_inputs,
                    max: crate::transaction::TX_INPUTS_COUNT_MAX,
                });
            }
            total_outputs = total_outputs.saturating_add(transaction.outputs().len());
            if total_outputs > crate::transaction::TX_OUTPUTS_COUNT_MAX {
                return Err(LiveForestError::TooManyOutputs {
                    count: total_outputs,
                    max: crate::transaction::TX_OUTPUTS_COUNT_MAX,
                });
            }
            for tx_in in transaction.inputs() {
                let Some(prev_outpoint) =
                    crate::transaction::NonNullOutPoint::new(tx_in.previous_output)
                else {
                    return Err(LiveForestError::NullInputOutPoint);
                };
                if overwritten_keys.contains(&prev_outpoint) {
                    return Err(LiveForestError::UndoOverwrittenMismatch(prev_outpoint));
                }
                if spent_intra_block.contains(&prev_outpoint) {
                    return Err(LiveForestError::DuplicateInput(prev_outpoint));
                }
                if created_in_block.remove(&prev_outpoint) {
                    let inserted = spent_intra_block.insert(prev_outpoint);
                    assert!(inserted);
                } else {
                    if !seen_external_spends.insert(prev_outpoint) {
                        return Err(LiveForestError::DuplicateInput(prev_outpoint));
                    }
                    let Some(&coin_index) = spent_map.get(&prev_outpoint) else {
                        return Err(LiveForestError::MissingUndoCoin(prev_outpoint));
                    };
                    spent_in_block_order.push(coin_index);
                }
            }
            let txid = transaction.txid();
            for (vout_usize, output) in transaction.outputs().iter().enumerate() {
                let amount = crate::transaction::Amount::from_satoshis(output.value)
                    .map_err(|_| LiveForestError::InvalidOutputAmount(output.value))?;
                if crate::transaction::is_spendable_script(&output.script_pubkey) {
                    let vout = u32::try_from(vout_usize).expect("output index fits in u32");
                    let outpoint = crate::transaction::NonNullOutPoint::from_txid_vout(txid, vout);
                    if spent_intra_block.contains(&outpoint) || !created_in_block.insert(outpoint) {
                        return Err(LiveForestError::DuplicateCreatedOutPoint(outpoint));
                    }
                    created_order.push((outpoint, false, amount, output.script_pubkey.as_slice()));
                }
            }
        }
        if seen_external_spends.len() != decoded_undo.spent.len() {
            return Err(LiveForestError::UndoExtraSpentCoin);
        }

        let total_deletes =
            validate_delete_count(spent_in_block_order.len(), decoded_undo.overwritten.len())?;

        let mut proof_targets = Vec::with_capacity(total_deletes);
        let mut proof_leaf_data = Vec::with_capacity(total_deletes);
        let mut sorted_deletes: Vec<(u64, crate::utreexo::Hash)> =
            Vec::with_capacity(total_deletes);
        let mut deleted_hashes = std::collections::HashSet::with_capacity(total_deletes);

        for coin_index in spent_in_block_order {
            let coin = &decoded_undo.spent[coin_index];
            let creation_block_hash = self.undo_stack
                [usize::try_from(coin.height.get() - 1).expect("height fits")]
            .block_hash;
            let leaf_hash = utreexo_leaf_hash(
                creation_block_hash,
                coin.outpoint,
                coin.height,
                coin.is_coinbase,
                coin.amount,
                coin.script_pubkey,
            );
            let Some(pos) = self.leaf_position(&leaf_hash) else {
                return Err(LiveForestError::MissingLeaf(leaf_hash));
            };
            if !deleted_hashes.insert(leaf_hash) {
                return Err(LiveForestError::DuplicateInput(coin.outpoint));
            }
            proof_targets.push(pos);
            proof_leaf_data.push(compact_leaf_data(
                coin.height,
                coin.is_coinbase,
                coin.amount,
                coin.script_pubkey,
            ));
            sorted_deletes.push((pos, leaf_hash));
        }

        for coin in &decoded_undo.overwritten {
            let creation_block_hash = self.undo_stack
                [usize::try_from(coin.height.get() - 1).expect("height fits")]
            .block_hash;
            let leaf_hash = utreexo_leaf_hash(
                creation_block_hash,
                coin.outpoint,
                coin.height,
                coin.is_coinbase,
                coin.amount,
                coin.script_pubkey,
            );
            let Some(pos) = self.leaf_position(&leaf_hash) else {
                return Err(LiveForestError::MissingLeaf(leaf_hash));
            };
            if !deleted_hashes.insert(leaf_hash) {
                return Err(LiveForestError::UndoOverwrittenMismatch(coin.outpoint));
            }
            proof_targets.push(pos);
            proof_leaf_data.push(compact_leaf_data(
                coin.height,
                coin.is_coinbase,
                coin.amount,
                coin.script_pubkey,
            ));
            sorted_deletes.push((pos, leaf_hash));
        }

        sorted_deletes.sort_unstable_by_key(|&(pos, _)| pos);
        for pair in sorted_deletes.windows(2) {
            assert!(pair[0].0 < pair[1].0);
        }

        assert!(spent_intra_block.len() <= created_order.len());
        let expected_adds_len = created_order.len() - spent_intra_block.len();
        let mut adds = Vec::with_capacity(expected_adds_len);
        for (outpoint, is_coinbase, amount, script_pubkey) in created_order {
            if spent_intra_block.contains(&outpoint) {
                continue;
            }
            let leaf_hash = utreexo_leaf_hash(
                block_hash,
                outpoint,
                next_height,
                is_coinbase,
                amount,
                script_pubkey,
            );
            assert!(!self.leaf_positions.contains_key(&leaf_hash));
            adds.push(leaf_hash);
        }
        assert_eq!(adds.len(), expected_adds_len);

        let expected_num_leaves = crate::utreexo::check_add_capacity(self.num_leaves, adds.len())?;
        let post_nodes_len = expected_nodes_len(expected_num_leaves)?;

        let sorted_positions: Vec<u64> = sorted_deletes.iter().map(|&(pos, _)| pos).collect();
        let proof = self.prove_positions(&sorted_positions)?;
        let block_proof = crate::utreexo_bridge::BlockProof::new(
            block_hash,
            proof_targets,
            proof.hashes().to_vec(),
            proof_leaf_data,
        )?;
        assert_eq!(block_proof.targets().len(), sorted_deletes.len());

        Ok(PreparedBlockUpdate {
            block_hash,
            sorted_deletes,
            adds,
            expected_num_leaves,
            post_nodes_len,
            block_proof,
        })
    }

    fn apply_prepared_update(
        &mut self,
        prepared: PreparedBlockUpdate,
    ) -> crate::utreexo_bridge::BlockProof {
        let mut undo = UndoRecorder::new(self);

        if !prepared.sorted_deletes.is_empty() {
            assert!(self.num_leaves > 0);
            let prev_rows = crate::utreexo::forest_rows(self.num_leaves);
            let row_count = usize::from(prev_rows) + 1;
            let mut dels_by_row: Vec<Vec<u64>> = vec![Vec::new(); row_count];
            for &(pos, leaf_hash) in &prepared.sorted_deletes {
                let (row, col) = crate::utreexo::pos_to_row_col(pos, self.num_leaves)
                    .expect("validated delete position is in forest");
                assert!(self.is_leaf_coord(row, col, prev_rows));
                let removed = self.leaf_positions.remove(&leaf_hash);
                assert_eq!(removed, Some(pos));
                dels_by_row[usize::from(row)].push(col);
            }
            let mut modified_by_row: Vec<std::collections::BTreeSet<u64>> =
                vec![std::collections::BTreeSet::new(); row_count];

            for row_usize in 0..row_count {
                let row = u8::try_from(row_usize).expect("row index fits in u8");
                let root_col =
                    (((self.num_leaves >> row) & 1) == 1).then(|| (self.num_leaves >> row) - 1);

                let mut dels = std::mem::take(&mut dels_by_row[row_usize]);
                dels.sort_unstable();
                assert!(dels.windows(2).all(|pair| pair[0] < pair[1]));
                let mut iter = dels.into_iter().peekable();
                while let Some(col) = iter.next() {
                    if (col & 1) == 0 && iter.peek().is_some_and(|&next_col| next_col == col + 1) {
                        let _ = iter.next().expect("peeked sibling exists");
                        self.set_coord(row, col, prev_rows, EMPTY_NODE, &mut undo);
                        self.set_coord(row, col + 1, prev_rows, EMPTY_NODE, &mut undo);
                        dels_by_row[row_usize + 1].push(col >> 1);
                    } else if root_col == Some(col) {
                        self.set_coord(row, col, prev_rows, EMPTY_NODE, &mut undo);
                    } else {
                        let sibling_col = col ^ 1;
                        self.set_coord(row, col, prev_rows, EMPTY_NODE, &mut undo);
                        self.promote_subtree(row, sibling_col, prev_rows, &mut undo);
                        modified_by_row[row_usize].remove(&sibling_col);
                        modified_by_row[row_usize + 1].insert(col >> 1);
                    }
                }

                let modified = std::mem::take(&mut modified_by_row[row_usize]);
                let mut parents_to_rehash = std::collections::BTreeSet::new();
                for col in modified {
                    if root_col != Some(col) {
                        parents_to_rehash.insert(col >> 1);
                    }
                }
                for parent_col in parents_to_rehash {
                    let left_col = parent_col << 1;
                    let left_hash = self.get_coord(row, left_col, prev_rows);
                    let right_hash = self.get_coord(row, left_col + 1, prev_rows);
                    assert_ne!(left_hash, EMPTY_NODE);
                    assert_ne!(right_hash, EMPTY_NODE);
                    let combined = crate::utreexo::parent_hash(left_hash, right_hash);
                    assert_ne!(combined, EMPTY_NODE);
                    self.set_coord(row + 1, parent_col, prev_rows, combined, &mut undo);
                    modified_by_row[row_usize + 1].insert(parent_col);
                }
            }
        }

        let post_rows = crate::utreexo::forest_rows(prepared.expected_num_leaves);
        if !prepared.adds.is_empty() {
            self.grow_rows(self.num_leaves, post_rows, prepared.post_nodes_len);
            for &leaf in &prepared.adds {
                assert_ne!(leaf, EMPTY_NODE);
                let mut col = self.num_leaves;
                let leaf_pos = crate::utreexo::row_col_to_pos(0, col, post_rows);
                self.set_coord(0, col, post_rows, leaf, &mut undo);
                let previous_entry = self.leaf_positions.insert(leaf, leaf_pos);
                assert_eq!(previous_entry, None);

                let mut height: u8 = 0;
                while ((self.num_leaves >> height) & 1) == 1 {
                    assert!(height < crate::utreexo::FOREST_ROWS_MAX);
                    let right_col = col;
                    let left_col = right_col - 1;
                    let parent_row = height + 1;
                    let parent_col = right_col >> 1;
                    let left_hash = self.get_coord(height, left_col, post_rows);
                    if left_hash != EMPTY_NODE {
                        let right_hash = self.get_coord(height, right_col, post_rows);
                        assert_ne!(right_hash, EMPTY_NODE);
                        let combined = crate::utreexo::parent_hash(left_hash, right_hash);
                        assert_ne!(combined, EMPTY_NODE);
                        self.set_coord(parent_row, parent_col, post_rows, combined, &mut undo);
                    } else {
                        self.promote_subtree(height, right_col, post_rows, &mut undo);
                    }
                    col = parent_col;
                    height += 1;
                }
                self.num_leaves += 1;
            }
        }

        assert_eq!(self.num_leaves, prepared.expected_num_leaves);
        assert_eq!(self.nodes.len(), prepared.post_nodes_len);
        let block_undo = undo.finish(prepared.block_hash, self);
        self.undo_stack.push(block_undo);
        prepared.block_proof
    }

    fn grow_rows(&mut self, prev_num_leaves: u64, post_rows: u8, post_nodes_len: usize) {
        if prev_num_leaves == 0 {
            assert!(self.nodes.is_empty());
            self.nodes.resize(post_nodes_len, EMPTY_NODE);
            return;
        }
        let prev_rows = crate::utreexo::forest_rows(prev_num_leaves);
        assert!(post_rows >= prev_rows);
        if post_rows == prev_rows {
            assert_eq!(self.nodes.len(), post_nodes_len);
            return;
        }
        assert!(post_nodes_len > self.nodes.len());
        self.nodes.resize(post_nodes_len, EMPTY_NODE);
        for row in (1..=prev_rows).rev() {
            let old_offset = crate::utreexo::row_offset(row, prev_rows);
            let new_offset = crate::utreexo::row_offset(row, post_rows);
            let child_old_offset = crate::utreexo::row_offset(row - 1, prev_rows);
            let count = prev_num_leaves >> row;
            for col in 0..count {
                let src_pos = old_offset + col;
                let dst_pos = new_offset + col;
                let src_idx =
                    usize::try_from(src_pos).expect("source forest position fits in usize");
                let dst_idx =
                    usize::try_from(dst_pos).expect("destination forest position fits in usize");
                let hash = self.nodes[src_idx];
                if hash != EMPTY_NODE {
                    let left_idx = usize::try_from(child_old_offset + (col << 1))
                        .expect("left child index fits in usize");
                    let has_left = self.nodes[left_idx] != EMPTY_NODE;
                    assert_eq!(has_left, self.nodes[left_idx + 1] != EMPTY_NODE);
                    if !has_left {
                        let prev = self.leaf_positions.insert(hash, dst_pos);
                        assert_eq!(prev, Some(src_pos));
                    }
                    assert_eq!(self.nodes[dst_idx], EMPTY_NODE);
                    self.nodes[dst_idx] = hash;
                    self.nodes[src_idx] = EMPTY_NODE;
                }
            }
        }
    }

    fn get_coord(&self, row: u8, col: u64, rows: u8) -> crate::utreexo::Hash {
        let pos = crate::utreexo::row_col_to_pos(row, col, rows);
        let idx = usize::try_from(pos).expect("forest position fits in usize");
        self.nodes[idx]
    }

    fn set_coord(
        &mut self,
        row: u8,
        col: u64,
        rows: u8,
        value: crate::utreexo::Hash,
        undo: &mut UndoRecorder,
    ) {
        let pos = crate::utreexo::row_col_to_pos(row, col, rows);
        let idx = usize::try_from(pos).expect("forest position fits in usize");
        let previous = self.nodes[idx];
        undo.record_before_write(row, col, previous);
        self.nodes[idx] = value;
    }

    fn is_leaf_coord(&self, row: u8, col: u64, rows: u8) -> bool {
        if self.get_coord(row, col, rows) == EMPTY_NODE {
            return false;
        }
        if row == 0 {
            return true;
        }
        let left_col = col << 1;
        let has_left = self.get_coord(row - 1, left_col, rows) != EMPTY_NODE;
        assert_eq!(
            has_left,
            self.get_coord(row - 1, left_col + 1, rows) != EMPTY_NODE
        );
        !has_left
    }

    fn promote_subtree(&mut self, src_row: u8, src_col: u64, rows: u8, undo: &mut UndoRecorder) {
        assert!(src_row < rows);
        assert!(rows <= crate::utreexo::FOREST_ROWS_MAX);
        let mut moves = vec![(src_col, src_col >> 1)];
        for current_row in (0..=src_row).rev() {
            let mut next_moves = Vec::new();
            for (from_col, to_col) in moves {
                let from_pos = crate::utreexo::row_col_to_pos(current_row, from_col, rows);
                let to_pos = crate::utreexo::row_col_to_pos(current_row + 1, to_col, rows);
                let hash = self.get_coord(current_row, from_col, rows);
                assert_ne!(hash, EMPTY_NODE);
                let is_leaf = if current_row == 0 {
                    true
                } else {
                    let left_src = from_col << 1;
                    let right_src = left_src + 1;
                    let has_left = self.get_coord(current_row - 1, left_src, rows) != EMPTY_NODE;
                    let has_right = self.get_coord(current_row - 1, right_src, rows) != EMPTY_NODE;
                    assert_eq!(has_left, has_right);
                    if has_left {
                        let left_dst = to_col << 1;
                        next_moves.push((left_src, left_dst));
                        next_moves.push((right_src, left_dst + 1));
                    }
                    !has_left
                };
                self.set_coord(current_row, from_col, rows, EMPTY_NODE, undo);
                self.set_coord(current_row + 1, to_col, rows, hash, undo);
                if is_leaf {
                    let prev = self.leaf_positions.insert(hash, to_pos);
                    assert_eq!(prev, Some(from_pos));
                }
            }
            if next_moves.is_empty() {
                break;
            }
            moves = next_moves;
        }
    }

    #[cfg_attr(false, mutants::skip)]
    fn assert_invariants(&self) {
        assert!(self.num_leaves <= crate::utreexo::LEAVES_MAX);
        assert!(self.live_leaves_count() <= self.num_leaves);
        assert!(!self.leaf_positions.contains_key(&EMPTY_NODE));
        let expected_len = expected_nodes_len(self.num_leaves).expect("forest fits in usize");
        assert_eq!(self.nodes.len(), expected_len);
    }
}

#[cfg(any(test, fuzzing))]
#[cfg_attr(false, mutants::skip)]
pub(crate) mod fuzz {
    use crate::serialize::Encode;

    const MAX_STEPS: usize = 48;

    struct ByteCursor<'a> {
        data: &'a [u8],
        pos: usize,
    }

    impl<'a> ByteCursor<'a> {
        fn new(data: &'a [u8]) -> Self {
            Self { data, pos: 0 }
        }

        fn next_u8(&mut self) -> Option<u8> {
            let byte = *self.data.get(self.pos)?;
            self.pos += 1;
            Some(byte)
        }

        fn next_u32(&mut self) -> Option<u32> {
            let b0 = self.next_u8()?;
            let b1 = self.next_u8()?;
            let b2 = self.next_u8()?;
            let b3 = self.next_u8()?;
            Some(u32::from_le_bytes([b0, b1, b2, b3]))
        }
    }

    #[derive(Clone)]
    struct SimCoin {
        outpoint: crate::transaction::NonNullOutPoint,
        height: std::num::NonZeroU32,
        is_coinbase: bool,
        out_num: crate::utxo_forest::OutNum,
        amount: crate::transaction::Amount,
        script_pubkey: Vec<u8>,
        leaf_hash: crate::utreexo::Hash,
    }

    #[derive(Clone)]
    struct SimSnapshot {
        forest: super::LiveForest,
        stump: crate::utreexo::Stump,
        utxos: std::collections::BTreeMap<crate::transaction::NonNullOutPoint, SimCoin>,
        next_out_num: u64,
    }

    fn script_for_kind(kind: u8, tag: u32) -> Vec<u8> {
        let tag_bytes = tag.to_le_bytes();
        match kind % 6 {
            0 => {
                let mut s = vec![0x76, 0xa9, 0x14];
                s.extend_from_slice(&[tag_bytes[0]; 16]);
                s.extend_from_slice(&tag_bytes);
                s.push(0x88);
                s.push(0xac);
                s
            }
            1 => {
                let mut s = vec![0x00, 0x14];
                s.extend_from_slice(&[tag_bytes[1]; 16]);
                s.extend_from_slice(&tag_bytes);
                s
            }
            2 => {
                let mut s = vec![0xa9, 0x14];
                s.extend_from_slice(&[tag_bytes[2]; 16]);
                s.extend_from_slice(&tag_bytes);
                s.push(0x87);
                s
            }
            3 => {
                let mut s = vec![0x00, 0x20];
                s.extend_from_slice(&[tag_bytes[3]; 28]);
                s.extend_from_slice(&tag_bytes);
                s
            }
            4 => {
                let mut s = vec![0x51, 0x20];
                s.extend_from_slice(&[tag_bytes[0] ^ 0xaa; 28]);
                s.extend_from_slice(&tag_bytes);
                s
            }
            _ => vec![
                crate::script::OP_RETURN,
                0x04,
                tag_bytes[0],
                tag_bytes[1],
                tag_bytes[2],
                tag_bytes[3],
            ],
        }
    }

    fn encode_undo_for_block(
        block_hash: bitcoin_hashes::sha256d::Hash,
        spent: &[SimCoin],
        overwritten: &[SimCoin],
    ) -> Vec<u8> {
        let mut out = Vec::new();
        crate::utxo::UNDO_FORMAT_VERSION.encode(&mut out);
        block_hash.encode(&mut out);
        encode_coin_list(&mut out, spent);
        encode_coin_list(&mut out, overwritten);
        out
    }

    fn encode_coin_list(out: &mut Vec<u8>, coins: &[SimCoin]) {
        let mut sorted: Vec<&SimCoin> = coins.iter().collect();
        sorted.sort_unstable_by_key(|coin| coin.outpoint);
        crate::serialize::write_compact_size(out, sorted.len());
        for coin in sorted {
            coin.outpoint.encode(out);
            coin.height.get().encode(out);
            u8::from(coin.is_coinbase).encode(out);
            coin.out_num.to_le_bytes().encode(out);
            coin.amount.encode(out);
            crate::serialize::write_string(out, &coin.script_pubkey);
        }
    }

    pub(crate) fn assert_full_forest_invariants(forest: &super::LiveForest) {
        let num_leaves = forest.num_leaves();
        let expected_len = super::expected_nodes_len(num_leaves).expect("fits");
        assert_eq!(forest.nodes().len(), expected_len);
        assert_eq!(forest.nodes_bytes().len(), expected_len * 32);
        if num_leaves == 0 {
            assert_eq!(forest.live_leaves_count(), 0);
            assert!(forest.nodes().is_empty());
            return;
        }
        let rows = crate::utreexo::forest_rows(num_leaves);
        let mut seen_leaves = 0u64;
        for row in 0..=rows {
            let valid_cols = num_leaves >> row;
            let row_capacity = 1u64 << (rows - row);
            let offset = crate::utreexo::row_offset(row, rows);
            for col in valid_cols..row_capacity {
                let idx = usize::try_from(offset + col).expect("fits");
                assert_eq!(forest.nodes()[idx], super::EMPTY_NODE);
            }
            for col in 0..valid_cols {
                let pos = offset + col;
                let idx = usize::try_from(pos).expect("fits");
                let hash = forest.nodes()[idx];
                if hash == super::EMPTY_NODE {
                    continue;
                }
                if row == 0 {
                    seen_leaves += 1;
                    assert_eq!(forest.leaf_position(&hash), Some(pos));
                    assert_eq!(forest.leaf_at(pos), Some(hash));
                } else {
                    let left_pos = crate::utreexo::row_col_to_pos(row - 1, col << 1, rows);
                    let right_pos = left_pos + 1;
                    let left = forest.nodes()[usize::try_from(left_pos).expect("fits")];
                    let right = forest.nodes()[usize::try_from(right_pos).expect("fits")];
                    assert_eq!(left == super::EMPTY_NODE, right == super::EMPTY_NODE);
                    if left == super::EMPTY_NODE {
                        seen_leaves += 1;
                        assert_eq!(forest.leaf_position(&hash), Some(pos));
                        assert_eq!(forest.leaf_at(pos), Some(hash));
                    } else {
                        assert_eq!(hash, crate::utreexo::parent_hash(left, right));
                        assert_eq!(forest.leaf_at(pos), None);
                    }
                }
            }
        }
        assert_eq!(seen_leaves, forest.live_leaves_count());
    }

    fn verify_partial_proof_round_trip(
        block_proof: &crate::utreexo_bridge::BlockProof,
        stump: &crate::utreexo::Stump,
        leaf_hashes: &[crate::utreexo::Hash],
    ) {
        let block_hash = block_proof.block_hash();
        let total_hashes = block_proof.proof_hashes().len();
        let total_leaves = block_proof.leaf_data().len();
        let mut assembler = crate::utreexo_bridge::PartialProofAssembler::new(
            block_hash,
            total_hashes,
            total_leaves,
        );

        let targets_req = crate::protocol::GetUtreexoProof::partial(
            block_hash,
            crate::protocol::GETUPROOF_MASK_TARGETS,
            Vec::new(),
            Vec::new(),
        )
        .expect("valid targets request");
        let targets_reply = block_proof.select(&targets_req);
        assembler
            .apply(&targets_req, &targets_reply)
            .expect("apply targets");

        if total_hashes > 0 {
            let mid = (total_hashes / 2).max(1);
            let mut bm1 = vec![0u8; total_hashes.div_ceil(8)];
            let mut bm2 = vec![0u8; total_hashes.div_ceil(8)];
            for i in 0..total_hashes {
                if i < mid {
                    bm1[i / 8] |= 1u8 << (i % 8);
                } else {
                    bm2[i / 8] |= 1u8 << (i % 8);
                }
            }
            for bm in [bm1, bm2] {
                let req = crate::protocol::GetUtreexoProof::partial(block_hash, 0, bm, Vec::new())
                    .expect("valid hash bitmap request");
                let reply = block_proof.select(&req);
                assembler.apply(&req, &reply).expect("apply hash chunk");
            }
        }

        if total_leaves > 0 {
            let mid = (total_leaves / 2).max(1);
            let mut bm1 = vec![0u8; total_leaves.div_ceil(8)];
            let mut bm2 = vec![0u8; total_leaves.div_ceil(8)];
            for i in 0..total_leaves {
                if i < mid {
                    bm1[i / 8] |= 1u8 << (i % 8);
                } else {
                    bm2[i / 8] |= 1u8 << (i % 8);
                }
            }
            for bm in [bm1, bm2] {
                let req = crate::protocol::GetUtreexoProof::partial(block_hash, 0, Vec::new(), bm)
                    .expect("valid leaf bitmap request");
                let reply = block_proof.select(&req);
                assembler.apply(&req, &reply).expect("apply leaf chunk");
            }
        }

        let assembled = assembler.finish().expect("assembled proof");
        assert_eq!(assembled, *block_proof);
        assert_eq!(assembled.verify(stump, leaf_hashes), Ok(()));
    }

    pub fn utreexo_forest(data: &[u8]) {
        let mut cursor = ByteCursor::new(data);
        let mut forest = super::LiveForest::new();
        let mut stump = crate::utreexo::Stump::new();
        let mut utxos: std::collections::BTreeMap<crate::transaction::NonNullOutPoint, SimCoin> =
            std::collections::BTreeMap::new();
        let mut chain: Vec<(crate::block::Block, Vec<u8>)> = Vec::new();
        let mut snapshots: Vec<SimSnapshot> = Vec::new();
        let mut next_out_num: u64 = 0;
        let mut nonce_counter: u32 = 1;

        for _ in 0..MAX_STEPS {
            let Some(op_byte) = cursor.next_u8() else {
                break;
            };
            match op_byte % 5 {
                0..=2 => {
                    let height_raw = forest.tip_height() + 1;
                    let height = std::num::NonZeroU32::new(height_raw).expect("non-zero");
                    let prev_hash = forest.tip_hash().unwrap_or_else(|| {
                        bitcoin_hashes::sha256d::Hash::from_byte_array([0x11; 32])
                    });
                    let cb_out_count = usize::from(cursor.next_u8().unwrap_or(1) % 3) + 1;
                    let mut cb_outputs = Vec::with_capacity(cb_out_count);
                    for i in 0..cb_out_count {
                        let kind = cursor.next_u8().unwrap_or(i as u8);
                        let script = script_for_kind(kind, nonce_counter);
                        nonce_counter = nonce_counter.wrapping_add(1);
                        cb_outputs.push(crate::transaction::TxOut {
                            value: 50_000_000 + i64::from(nonce_counter % 10_000),
                            script_pubkey: script,
                        });
                    }
                    let coinbase = crate::transaction::Transaction::new(
                        1,
                        vec![crate::transaction::TxIn {
                            previous_output: crate::transaction::OutPoint {
                                txid: bitcoin_hashes::sha256d::Hash::from_byte_array([0u8; 32]),
                                vout: u32::MAX,
                            },
                            script_sig: height_raw.to_le_bytes().to_vec(),
                            sequence: u32::MAX,
                            witness: crate::transaction::Witness::default(),
                        }],
                        cb_outputs,
                        nonce_counter,
                    )
                    .expect("valid coinbase");
                    nonce_counter = nonce_counter.wrapping_add(1);

                    let mut rest_txs = Vec::new();
                    let mut spent_coins: Vec<SimCoin> = Vec::new();
                    let mut spent_outpoints: std::collections::BTreeSet<
                        crate::transaction::NonNullOutPoint,
                    > = std::collections::BTreeSet::new();
                    let mut intra_available: Vec<crate::transaction::NonNullOutPoint> = Vec::new();
                    let mut intra_spent: std::collections::BTreeSet<
                        crate::transaction::NonNullOutPoint,
                    > = std::collections::BTreeSet::new();

                    let tx_count = usize::from(cursor.next_u8().unwrap_or(0) % 4);
                    for _ in 0..tx_count {
                        let mut inputs = Vec::new();
                        let spend_intra =
                            (cursor.next_u8().unwrap_or(0) & 1) == 1 && !intra_available.is_empty();
                        if spend_intra {
                            let idx =
                                usize::from(cursor.next_u8().unwrap_or(0)) % intra_available.len();
                            let prev = intra_available.swap_remove(idx);
                            intra_spent.insert(prev);
                            inputs.push(crate::transaction::TxIn {
                                previous_output: prev.outpoint(),
                                script_sig: Vec::new(),
                                sequence: u32::MAX,
                                witness: crate::transaction::Witness::default(),
                            });
                        }

                        let avail: Vec<crate::transaction::NonNullOutPoint> = utxos
                            .keys()
                            .copied()
                            .filter(|op| !spent_outpoints.contains(op))
                            .collect();
                        let ext_count = if avail.is_empty() {
                            0
                        } else {
                            let want = usize::from(cursor.next_u8().unwrap_or(1) % 3)
                                + usize::from(inputs.is_empty());
                            want.min(avail.len())
                        };
                        for _ in 0..ext_count {
                            let current_avail: Vec<crate::transaction::NonNullOutPoint> = utxos
                                .keys()
                                .copied()
                                .filter(|op| !spent_outpoints.contains(op))
                                .collect();
                            if current_avail.is_empty() {
                                break;
                            }
                            let idx =
                                usize::from(cursor.next_u8().unwrap_or(0)) % current_avail.len();
                            let op = current_avail[idx];
                            spent_outpoints.insert(op);
                            spent_coins.push(utxos.get(&op).expect("exists").clone());
                            inputs.push(crate::transaction::TxIn {
                                previous_output: op.outpoint(),
                                script_sig: Vec::new(),
                                sequence: u32::MAX,
                                witness: crate::transaction::Witness::default(),
                            });
                        }

                        if inputs.is_empty() {
                            break;
                        }

                        let out_count = usize::from(cursor.next_u8().unwrap_or(1) % 3) + 1;
                        let mut outputs = Vec::with_capacity(out_count);
                        for i in 0..out_count {
                            let kind = cursor.next_u8().unwrap_or(i as u8);
                            let script = script_for_kind(kind, nonce_counter);
                            nonce_counter = nonce_counter.wrapping_add(1);
                            outputs.push(crate::transaction::TxOut {
                                value: 1_000 + i64::from(nonce_counter % 50_000),
                                script_pubkey: script,
                            });
                        }
                        let tx =
                            crate::transaction::Transaction::new(2, inputs, outputs, nonce_counter)
                                .expect("valid regular tx");
                        nonce_counter = nonce_counter.wrapping_add(1);
                        let txid = tx.txid();
                        for (vout, out) in tx.outputs().iter().enumerate() {
                            if crate::transaction::is_spendable_script(&out.script_pubkey) {
                                intra_available.push(
                                    crate::transaction::NonNullOutPoint::from_txid_vout(
                                        txid,
                                        vout as u32,
                                    ),
                                );
                            }
                        }
                        rest_txs.push(tx);
                    }

                    let txids: Vec<[u8; 32]> = std::iter::once(coinbase.txid().to_byte_array())
                        .chain(rest_txs.iter().map(|tx| tx.txid().to_byte_array()))
                        .collect();
                    let header = crate::block::BlockHeader {
                        version: 4,
                        prev: prev_hash,
                        merkle_root: crate::merkle::root(txids).hash,
                        time: 1_700_000_000 + height_raw,
                        bits: 0x207f_ffff,
                        nonce: cursor.next_u32().unwrap_or(nonce_counter),
                    };
                    let block_hash = header.hash();
                    let block = crate::block::Block {
                        header,
                        transactions: Some(crate::block::Transactions {
                            first: coinbase,
                            rest: rest_txs,
                        }),
                    };
                    let raw_undo = encode_undo_for_block(block_hash, &spent_coins, &[]);

                    snapshots.push(SimSnapshot {
                        forest: forest.clone(),
                        stump: stump.clone(),
                        utxos: utxos.clone(),
                        next_out_num,
                    });

                    let pre_stump = stump.clone();
                    let block_proof = forest
                        .add_block(&block, &raw_undo)
                        .expect("valid simulated block must apply");

                    let del_hashes_in_order: Vec<crate::utreexo::Hash> =
                        spent_coins.iter().map(|c| c.leaf_hash).collect();
                    assert_eq!(block_proof.verify(&pre_stump, &del_hashes_in_order), Ok(()));
                    verify_partial_proof_round_trip(&block_proof, &pre_stump, &del_hashes_in_order);

                    let mut del_pairs: Vec<(u64, crate::utreexo::Hash)> = block_proof
                        .targets()
                        .iter()
                        .copied()
                        .zip(del_hashes_in_order.iter().copied())
                        .collect();
                    del_pairs.sort_unstable_by_key(|&(pos, _)| pos);
                    let sorted_targets: Vec<u64> = del_pairs.iter().map(|&(pos, _)| pos).collect();
                    let sorted_del_hashes: Vec<crate::utreexo::Hash> =
                        del_pairs.iter().map(|&(_, h)| h).collect();
                    let proof = crate::utreexo::Proof::new(
                        sorted_targets,
                        block_proof.proof_hashes().to_vec(),
                    )
                    .expect("valid proof");

                    for coin in &spent_coins {
                        let removed = utxos.remove(&coin.outpoint);
                        assert!(removed.is_some());
                    }

                    let mut adds = Vec::new();
                    let txs = block.transactions.as_ref().expect("transactions");
                    for (tx_idx, tx) in txs.iter().enumerate() {
                        let is_cb = tx_idx == 0;
                        let txid = tx.txid();
                        for (vout, out) in tx.outputs().iter().enumerate() {
                            let out_num = crate::utxo_forest::OutNum::new(next_out_num)
                                .expect("out num fits");
                            next_out_num += 1;
                            if !crate::transaction::is_spendable_script(&out.script_pubkey) {
                                continue;
                            }
                            let outpoint = crate::transaction::NonNullOutPoint::from_txid_vout(
                                txid,
                                vout as u32,
                            );
                            if intra_spent.contains(&outpoint) {
                                continue;
                            }
                            let amount = crate::transaction::Amount::from_satoshis(out.value)
                                .expect("valid amount");
                            let leaf_hash = super::utreexo_leaf_hash(
                                block_hash,
                                outpoint,
                                height,
                                is_cb,
                                amount,
                                &out.script_pubkey,
                            );
                            adds.push(leaf_hash);
                            utxos.insert(
                                outpoint,
                                SimCoin {
                                    outpoint,
                                    height,
                                    is_coinbase: is_cb,
                                    out_num,
                                    amount,
                                    script_pubkey: out.script_pubkey.clone(),
                                    leaf_hash,
                                },
                            );
                        }
                    }

                    stump
                        .modify(&adds, &sorted_del_hashes, &proof)
                        .expect("stump modify matches forest");
                    assert_eq!(forest.stump(), stump);
                    assert_full_forest_invariants(&forest);
                    chain.push((block, raw_undo));
                }
                3 => {
                    if let Some(snapshot) = snapshots.pop() {
                        let (last_block, _) = chain.pop().expect("chain matches snapshots");
                        let undone_hash = forest.undo_block().expect("undo succeeds");
                        assert_eq!(undone_hash, last_block.header.hash());
                        assert_eq!(forest.nodes_bytes(), snapshot.forest.nodes_bytes());
                        assert_eq!(forest, snapshot.forest);
                        stump = snapshot.stump;
                        utxos = snapshot.utxos;
                        next_out_num = snapshot.next_out_num;
                        assert_eq!(forest.stump(), stump);
                        assert_full_forest_invariants(&forest);
                    } else {
                        assert_eq!(
                            forest.undo_block(),
                            Err(super::LiveForestError::NoBlockToUndo)
                        );
                    }
                }
                _ => {
                    let all_coins: Vec<&SimCoin> = utxos.values().collect();
                    let pick_count = if all_coins.is_empty() {
                        0
                    } else {
                        usize::from(cursor.next_u8().unwrap_or(0)) % (all_coins.len() + 1)
                    };
                    let mut chosen = Vec::with_capacity(pick_count);
                    let mut used = std::collections::HashSet::with_capacity(pick_count);
                    for _ in 0..pick_count {
                        let idx = usize::from(cursor.next_u8().unwrap_or(0)) % all_coins.len();
                        if used.insert(idx) {
                            chosen.push(all_coins[idx]);
                        }
                    }
                    let chosen_hashes: Vec<crate::utreexo::Hash> =
                        chosen.iter().map(|c| c.leaf_hash).collect();
                    let proof = forest.prove_leaves(&chosen_hashes).expect("prove leaves");
                    let mut sorted_pairs: Vec<(u64, crate::utreexo::Hash)> = chosen_hashes
                        .iter()
                        .map(|&h| (forest.leaf_position(&h).expect("live"), h))
                        .collect();
                    sorted_pairs.sort_unstable_by_key(|&(pos, _)| pos);
                    let sorted_hashes: Vec<crate::utreexo::Hash> =
                        sorted_pairs.iter().map(|&(_, h)| h).collect();
                    assert_eq!(stump.verify(&proof, &sorted_hashes), Ok(()));

                    let block_leaves: Vec<(
                        crate::utreexo::Hash,
                        crate::protocol::CompactLeafData,
                    )> = chosen
                        .iter()
                        .map(|c| {
                            (
                                c.leaf_hash,
                                super::compact_leaf_data(
                                    c.height,
                                    c.is_coinbase,
                                    c.amount,
                                    &c.script_pubkey,
                                ),
                            )
                        })
                        .collect();
                    let probe_hash = forest.tip_hash().unwrap_or_else(|| {
                        bitcoin_hashes::sha256d::Hash::from_byte_array([0x99; 32])
                    });
                    let bp = forest
                        .prove_block_leaves(probe_hash, &block_leaves)
                        .expect("prove block leaves");
                    verify_partial_proof_round_trip(&bp, &stump, &chosen_hashes);
                }
            }
        }

        let mut fresh = super::LiveForest::new();
        for (block, raw_undo) in &chain {
            fresh
                .add_block(block, raw_undo)
                .expect("fresh replay succeeds");
        }
        assert_eq!(fresh.nodes_bytes(), forest.nodes_bytes());
        assert_eq!(fresh, forest);
        assert_eq!(fresh.stump(), stump);
        assert_eq!(forest.undo_depth(), chain.len());

        let before_malformed = forest.clone();
        if let Some((last_block, _)) = chain.last() {
            assert!(forest.add_block(last_block, data).is_err());
        } else {
            let dummy_block = crate::block::Block {
                header: crate::block::BlockHeader {
                    version: 4,
                    prev: bitcoin_hashes::sha256d::Hash::from_byte_array([0u8; 32]),
                    merkle_root: [0u8; 32],
                    time: 1,
                    bits: 0x207f_ffff,
                    nonce: 0,
                },
                transactions: None,
            };
            assert!(forest.add_block(&dummy_block, data).is_err());
        }
        assert_eq!(forest.nodes_bytes(), before_malformed.nodes_bytes());
        assert_eq!(forest, before_malformed);
    }
}

#[cfg(test)]
mod tests {
    use crate::serialize::Encode;

    fn hash_with_byte(byte: u8) -> bitcoin_hashes::sha256d::Hash {
        bitcoin_hashes::sha256d::Hash::from_byte_array([byte; 32])
    }

    fn p2pkh_script(tag: u8) -> Vec<u8> {
        let mut s = vec![0x76, 0xa9, 0x14];
        s.extend_from_slice(&[tag; 20]);
        s.push(0x88);
        s.push(0xac);
        s
    }

    fn p2wpkh_script(tag: u8) -> Vec<u8> {
        let mut s = vec![0x00, 0x14];
        s.extend_from_slice(&[tag; 20]);
        s
    }

    fn p2sh_script(tag: u8) -> Vec<u8> {
        let mut s = vec![0xa9, 0x14];
        s.extend_from_slice(&[tag; 20]);
        s.push(0x87);
        s
    }

    fn p2wsh_script(tag: u8) -> Vec<u8> {
        let mut s = vec![0x00, 0x20];
        s.extend_from_slice(&[tag; 32]);
        s
    }

    fn p2tr_script(tag: u8) -> Vec<u8> {
        let mut s = vec![0x51, 0x20];
        s.extend_from_slice(&[tag; 32]);
        s
    }

    fn make_coinbase(
        height: u32,
        outputs: Vec<crate::transaction::TxOut>,
        lock_time: u32,
    ) -> crate::transaction::Transaction {
        let mut script_sig = crate::block::encode_bip34_height(
            std::num::NonZeroUsize::new(height as usize).unwrap(),
        )
        .as_slice()
        .to_vec();
        script_sig.push(0x00);
        crate::transaction::Transaction::new(
            1,
            vec![crate::transaction::TxIn {
                previous_output: crate::transaction::OutPoint {
                    txid: hash_with_byte(0),
                    vout: u32::MAX,
                },
                script_sig,
                sequence: u32::MAX,
                witness: crate::transaction::Witness::default(),
            }],
            outputs,
            lock_time,
        )
        .unwrap()
    }

    fn make_tx(
        inputs: Vec<crate::transaction::OutPoint>,
        outputs: Vec<crate::transaction::TxOut>,
        lock_time: u32,
    ) -> crate::transaction::Transaction {
        crate::transaction::Transaction::new(
            2,
            inputs
                .into_iter()
                .map(|previous_output| crate::transaction::TxIn {
                    previous_output,
                    script_sig: Vec::new(),
                    sequence: u32::MAX,
                    witness: crate::transaction::Witness::default(),
                })
                .collect(),
            outputs,
            lock_time,
        )
        .unwrap()
    }

    fn make_block(
        prev: bitcoin_hashes::sha256d::Hash,
        time: u32,
        bits: u32,
        nonce: u32,
        coinbase: crate::transaction::Transaction,
        rest: Vec<crate::transaction::Transaction>,
    ) -> crate::block::Block {
        let txids = std::iter::once(coinbase.txid().to_byte_array())
            .chain(rest.iter().map(|tx| tx.txid().to_byte_array()))
            .collect();
        let header = crate::block::BlockHeader {
            version: 4,
            prev,
            merkle_root: crate::merkle::root(txids).hash,
            time,
            bits,
            nonce,
        };
        crate::block::Block {
            header,
            transactions: Some(crate::block::Transactions {
                first: coinbase,
                rest,
            }),
        }
    }

    struct RawUndoCoin {
        outpoint: crate::transaction::NonNullOutPoint,
        height: u32,
        is_coinbase: u8,
        out_num: u64,
        value: i64,
        script_pubkey: Vec<u8>,
    }

    fn encode_raw_undo_coins(out: &mut Vec<u8>, coins: &[RawUndoCoin]) {
        crate::serialize::write_compact_size(out, coins.len());
        for coin in coins {
            coin.outpoint.encode(out);
            coin.height.encode(out);
            coin.is_coinbase.encode(out);
            crate::utxo_forest::OutNum::new(coin.out_num)
                .unwrap()
                .to_le_bytes()
                .encode(out);
            coin.value.encode(out);
            crate::serialize::write_string(out, &coin.script_pubkey);
        }
    }

    fn encode_raw_undo(
        version: u32,
        block_hash: bitcoin_hashes::sha256d::Hash,
        spent: &[RawUndoCoin],
        overwritten: &[RawUndoCoin],
    ) -> Vec<u8> {
        let mut out = Vec::new();
        version.encode(&mut out);
        block_hash.encode(&mut out);
        encode_raw_undo_coins(&mut out, spent);
        encode_raw_undo_coins(&mut out, overwritten);
        out
    }

    fn sha512_reference(data: &[u8]) -> [u8; 64] {
        const IV: [u64; 8] = [
            0x6a09_e667_f3bc_c908,
            0xbb67_ae85_84ca_a73b,
            0x3c6e_f372_fe94_f82b,
            0xa54f_f53a_5f1d_36f1,
            0x510e_527f_ade6_82d1,
            0x9b05_688c_2b3e_6c1f,
            0x1f83_d9ab_fb41_bd6b,
            0x5be0_cd19_137e_2179,
        ];
        const K: [u64; 80] = [
            0x428a_2f98_d728_ae22,
            0x7137_4491_23ef_65cd,
            0xb5c0_fbcf_ec4d_3b2f,
            0xe9b5_dba5_8189_dbbc,
            0x3956_c25b_f348_b538,
            0x59f1_11f1_b605_d019,
            0x923f_82a4_af19_4f9b,
            0xab1c_5ed5_da6d_8118,
            0xd807_aa98_a303_0242,
            0x1283_5b01_4570_6fbe,
            0x2431_85be_4ee4_b28c,
            0x550c_7dc3_d5ff_b4e2,
            0x72be_5d74_f27b_896f,
            0x80de_b1fe_3b16_96b1,
            0x9bdc_06a7_25c7_1235,
            0xc19b_f174_cf69_2694,
            0xe49b_69c1_9ef1_4ad2,
            0xefbe_4786_384f_25e3,
            0x0fc1_9dc6_8b8c_d5b5,
            0x240c_a1cc_77ac_9c65,
            0x2de9_2c6f_592b_0275,
            0x4a74_84aa_6ea6_e483,
            0x5cb0_a9dc_bd41_fbd4,
            0x76f9_88da_8311_53b5,
            0x983e_5152_ee66_dfab,
            0xa831_c66d_2db4_3210,
            0xb003_27c8_98fb_213f,
            0xbf59_7fc7_beef_0ee4,
            0xc6e0_0bf3_3da8_8fc2,
            0xd5a7_9147_930a_a725,
            0x06ca_6351_e003_826f,
            0x1429_2967_0a0e_6e70,
            0x27b7_0a85_46d2_2ffc,
            0x2e1b_2138_5c26_c926,
            0x4d2c_6dfc_5ac4_2aed,
            0x5338_0d13_9d95_b3df,
            0x650a_7354_8baf_63de,
            0x766a_0abb_3c77_b2a8,
            0x81c2_c92e_47ed_aee6,
            0x9272_2c85_1482_353b,
            0xa2bf_e8a1_4cf1_0364,
            0xa81a_664b_bc42_3001,
            0xc24b_8b70_d0f8_9791,
            0xc76c_51a3_0654_be30,
            0xd192_e819_d6ef_5218,
            0xd699_0624_5565_a910,
            0xf40e_3585_5771_202a,
            0x106a_a070_32bb_d1b8,
            0x19a4_c116_b8d2_d0c8,
            0x1e37_6c08_5141_ab53,
            0x2748_774c_df8e_eb99,
            0x34b0_bcb5_e19b_48a8,
            0x391c_0cb3_c5c9_5a63,
            0x4ed8_aa4a_e341_8acb,
            0x5b9c_ca4f_7763_e373,
            0x682e_6ff3_d6b2_b8a3,
            0x748f_82ee_5def_b2fc,
            0x78a5_636f_4317_2f60,
            0x84c8_7814_a1f0_ab72,
            0x8cc7_0208_1a64_39ec,
            0x90be_fffa_2363_1e28,
            0xa450_6ceb_de82_bde9,
            0xbef9_a3f7_b2c6_7915,
            0xc671_78f2_e372_532b,
            0xca27_3ece_ea26_619c,
            0xd186_b8c7_21c0_c207,
            0xeada_7dd6_cde0_eb1e,
            0xf57d_4f7f_ee6e_d178,
            0x06f0_67aa_7217_6fba,
            0x0a63_7dc5_a2c8_98a6,
            0x113f_9804_bef9_0dae,
            0x1b71_0b35_131c_471b,
            0x28db_77f5_2304_7d84,
            0x32ca_ab7b_40c7_2493,
            0x3c9e_be0a_15c9_bebc,
            0x431d_67c4_9c10_0d4c,
            0x4cc5_d4be_cb3e_42b6,
            0x597f_299c_fc65_7e2a,
            0x5fcb_6fab_3ad6_faec,
            0x6c44_198c_4a47_5817,
        ];
        assert!(data.len() < 112);
        let mut block = [0u8; 128];
        block[..data.len()].copy_from_slice(data);
        block[data.len()] = 0x80;
        let bit_len = (data.len() as u128) * 8;
        block[112..128].copy_from_slice(&bit_len.to_be_bytes());
        let mut w = [0u64; 80];
        for i in 0..16 {
            w[i] = u64::from_be_bytes(block[i * 8..(i + 1) * 8].try_into().unwrap());
        }
        for i in 16..80 {
            let s0 = w[i - 15].rotate_right(1) ^ w[i - 15].rotate_right(8) ^ (w[i - 15] >> 7);
            let s1 = w[i - 2].rotate_right(19) ^ w[i - 2].rotate_right(61) ^ (w[i - 2] >> 6);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let mut state = IV;
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = state;
        for i in 0..80 {
            let s1 = e.rotate_right(14) ^ e.rotate_right(18) ^ e.rotate_right(41);
            let ch = g ^ (e & (f ^ g));
            let t1 = h
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(28) ^ a.rotate_right(34) ^ a.rotate_right(39);
            let maj = (a | b) & (b | c) & (c | a);
            let t2 = s0.wrapping_add(maj);
            h = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }
        for (slot, delta) in state.iter_mut().zip([a, b, c, d, e, f, g, h]) {
            *slot = slot.wrapping_add(delta);
        }
        let mut out = [0u8; 64];
        for (i, word) in state.iter().enumerate() {
            out[i * 8..(i + 1) * 8].copy_from_slice(&word.to_be_bytes());
        }
        out
    }

    struct SplitMix64 {
        state: u64,
    }

    impl SplitMix64 {
        fn new(seed: u64) -> Self {
            Self { state: seed }
        }

        fn next_u64(&mut self) -> u64 {
            self.state = self.state.wrapping_add(0x9e37_79b9_7f4a_7c15);
            let mut z = self.state;
            z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
            z ^ (z >> 31)
        }
    }

    #[test]
    fn utreexo_tag_v1_and_leaf_hash_follow_bip182_layout() {
        assert_eq!(sha512_reference(b"UtreexoV1"), super::UTREEXO_TAG_V1);

        let block_hash = hash_with_byte(0x42);
        let outpoint = crate::transaction::NonNullOutPoint::from_txid_vout(hash_with_byte(0x17), 3);
        let height = std::num::NonZeroU32::new(123_456).unwrap();
        let amount = crate::transaction::Amount::from_satoshis(5_000_000_000).unwrap();
        let script = p2wpkh_script(0x99);

        let computed =
            super::utreexo_leaf_hash(block_hash, outpoint, height, true, amount, &script);

        let mut expected_preimage = Vec::new();
        expected_preimage.extend_from_slice(&super::UTREEXO_TAG_V1);
        expected_preimage.extend_from_slice(&super::UTREEXO_TAG_V1);
        expected_preimage.extend_from_slice(block_hash.as_byte_array());
        expected_preimage.extend_from_slice(outpoint.outpoint().txid.as_byte_array());
        expected_preimage.extend_from_slice(&3u32.to_le_bytes());
        expected_preimage.extend_from_slice(&((123_456u32 << 1) | 1).to_le_bytes());
        expected_preimage.extend_from_slice(&5_000_000_000i64.to_le_bytes());
        crate::serialize::write_string(&mut expected_preimage, &script);
        assert_eq!(computed, crate::utreexo::sha512_256(&expected_preimage));

        assert_ne!(
            computed,
            super::utreexo_leaf_hash(
                hash_with_byte(0x43),
                outpoint,
                height,
                true,
                amount,
                &script
            )
        );
        assert_ne!(
            computed,
            super::utreexo_leaf_hash(
                block_hash,
                crate::transaction::NonNullOutPoint::from_txid_vout(hash_with_byte(0x18), 3),
                height,
                true,
                amount,
                &script,
            )
        );
        assert_ne!(
            computed,
            super::utreexo_leaf_hash(
                block_hash,
                crate::transaction::NonNullOutPoint::from_txid_vout(hash_with_byte(0x17), 4),
                height,
                true,
                amount,
                &script,
            )
        );
        assert_ne!(
            computed,
            super::utreexo_leaf_hash(
                block_hash,
                outpoint,
                std::num::NonZeroU32::new(123_457).unwrap(),
                true,
                amount,
                &script,
            )
        );
        assert_ne!(
            computed,
            super::utreexo_leaf_hash(block_hash, outpoint, height, false, amount, &script)
        );
        assert_ne!(
            computed,
            super::utreexo_leaf_hash(
                block_hash,
                outpoint,
                height,
                true,
                crate::transaction::Amount::from_satoshis(4_999_999_999).unwrap(),
                &script,
            )
        );
        assert_ne!(
            computed,
            super::utreexo_leaf_hash(
                block_hash,
                outpoint,
                height,
                true,
                amount,
                &p2wpkh_script(0x9a),
            )
        );

        assert_eq!(
            super::compact_script_pubkey(&p2pkh_script(0x01)),
            crate::protocol::CompactScriptPubKey::PubKeyHash
        );
        assert_eq!(
            super::compact_script_pubkey(&p2wpkh_script(0x02)),
            crate::protocol::CompactScriptPubKey::WitnessV0PubKeyHash
        );
        assert_eq!(
            super::compact_script_pubkey(&p2sh_script(0x03)),
            crate::protocol::CompactScriptPubKey::ScriptHash
        );
        assert_eq!(
            super::compact_script_pubkey(&p2wsh_script(0x04)),
            crate::protocol::CompactScriptPubKey::WitnessV0ScriptHash
        );
        let p2tr = p2tr_script(0x05);
        assert_eq!(
            super::compact_script_pubkey(&p2tr),
            crate::protocol::CompactScriptPubKey::other(p2tr).unwrap()
        );
        let mut bad_p2pkh = p2pkh_script(0x01);
        bad_p2pkh[24] = 0x51;
        assert_eq!(
            super::compact_script_pubkey(&bad_p2pkh),
            crate::protocol::CompactScriptPubKey::other(bad_p2pkh).unwrap()
        );
        let mut bad_p2sh = p2sh_script(0x03);
        bad_p2sh[22] = 0x51;
        assert_eq!(
            super::compact_script_pubkey(&bad_p2sh),
            crate::protocol::CompactScriptPubKey::other(bad_p2sh).unwrap()
        );
        let mut short_p2wpkh = p2wpkh_script(0x02);
        short_p2wpkh.pop();
        assert_eq!(
            super::compact_script_pubkey(&short_p2wpkh),
            crate::protocol::CompactScriptPubKey::other(short_p2wpkh).unwrap()
        );
        let mut bad_p2wsh = p2wsh_script(0x04);
        bad_p2wsh[1] = 0x1f;
        assert_eq!(
            super::compact_script_pubkey(&bad_p2wsh),
            crate::protocol::CompactScriptPubKey::other(bad_p2wsh).unwrap()
        );
    }

    #[test]
    fn matches_utreexo_accumulator_and_real_utxo_set_across_blocks() {
        let network = crate::chainparams::Network::Regtest;
        let mut utxo = crate::utxo::UtxoSet::new(network);
        let mut live = super::LiveForest::new();
        let mut stump = crate::utreexo::Stump::new();
        let mut ref_forest = crate::utreexo::Forest::new();
        let mut proof_store = crate::utreexo_bridge::ProofStore::new();
        let mut prev_hash = network.genesis().hash();
        let mut prev_mtp = network.genesis().time;

        let mut leaf_by_outpoint: std::collections::HashMap<
            crate::transaction::NonNullOutPoint,
            crate::utreexo::Hash,
        > = std::collections::HashMap::new();
        let mut coinbase_outpoints: Vec<crate::transaction::NonNullOutPoint> = Vec::new();

        let connect_and_verify = |height: usize,
                                  prev: bitcoin_hashes::sha256d::Hash,
                                  mtp: u32,
                                  coinbase: crate::transaction::Transaction,
                                  rest: Vec<crate::transaction::Transaction>,
                                  utxo: &mut crate::utxo::UtxoSet,
                                  live: &mut super::LiveForest,
                                  stump: &mut crate::utreexo::Stump,
                                  ref_forest: &mut crate::utreexo::Forest,
                                  proof_store: &mut crate::utreexo_bridge::ProofStore,
                                  leaf_by_outpoint: &mut std::collections::HashMap<
            crate::transaction::NonNullOutPoint,
            crate::utreexo::Hash,
        >|
         -> bitcoin_hashes::sha256d::Hash {
            let block = make_block(prev, mtp + 1, network.genesis().bits, 0, coinbase, rest);
            let block_hash = block.header.hash();
            let position = crate::chain::BlockPosition::new(
                network,
                std::num::NonZeroUsize::new(height).unwrap(),
                block_hash,
                mtp,
            );
            let checked = crate::block::PositionedBlock::new(block.clone(), position.position())
                .unwrap()
                .check()
                .unwrap();
            let checked_block =
                crate::block::CheckedBlock::from_checked(position, checked).unwrap();
            utxo.connect_block(&checked_block, crate::utxo::ScriptCheck::Verify, |_| mtp)
                .unwrap();
            let raw_undo = utxo.encode_tip_undo();

            let txs = block.transactions.as_ref().unwrap();
            let mut created_set = std::collections::HashSet::new();
            let mut created_order = Vec::new();
            let mut intra_spent = std::collections::HashSet::new();
            let mut ext_spent_hashes = Vec::new();
            let mut ext_spent_outpoints = Vec::new();
            for (tx_idx, tx) in txs.iter().enumerate() {
                if tx_idx > 0 {
                    for tx_in in tx.inputs() {
                        let op = crate::transaction::NonNullOutPoint::new(tx_in.previous_output)
                            .unwrap();
                        if created_set.remove(&op) {
                            intra_spent.insert(op);
                        } else {
                            let hash = *leaf_by_outpoint.get(&op).unwrap();
                            ext_spent_hashes.push(hash);
                            ext_spent_outpoints.push(op);
                        }
                    }
                }
                let txid = tx.txid();
                for (vout, out) in tx.outputs().iter().enumerate() {
                    if crate::transaction::is_spendable_script(&out.script_pubkey) {
                        let op =
                            crate::transaction::NonNullOutPoint::from_txid_vout(txid, vout as u32);
                        created_set.insert(op);
                        created_order.push((op, tx_idx == 0, out.value, &out.script_pubkey));
                    }
                }
            }

            let pre_stump = stump.clone();
            let block_proof = live.add_block(&block, &raw_undo).unwrap();
            assert_eq!(block_proof.verify(&pre_stump, &ext_spent_hashes), Ok(()));

            proof_store.insert(height as u32, block_proof.clone());
            proof_store.set_bridge_tip(Some(height as u32));
            let full_req = crate::protocol::GetUtreexoProof::all(block_hash);
            match crate::utreexo_bridge::serve_getuproof(
                proof_store,
                crate::transport::WireVersion::V1,
                &full_req,
            ) {
                crate::utreexo_bridge::BridgeReply::Proof(msg) => {
                    assert_eq!(msg.targets(), block_proof.targets());
                    assert_eq!(msg.proof_hashes(), block_proof.proof_hashes());
                    assert_eq!(msg.leaf_data(), block_proof.leaf_data());
                }
                crate::utreexo_bridge::BridgeReply::NotFound(_) => {
                    panic!("small proof fits within v1 transport limit")
                }
            }

            let mut del_pairs: Vec<(u64, crate::utreexo::Hash)> = block_proof
                .targets()
                .iter()
                .copied()
                .zip(ext_spent_hashes.iter().copied())
                .collect();
            del_pairs.sort_unstable_by_key(|&(pos, _)| pos);
            let sorted_targets: Vec<u64> = del_pairs.iter().map(|&(pos, _)| pos).collect();
            let sorted_del_hashes: Vec<crate::utreexo::Hash> =
                del_pairs.iter().map(|&(_, h)| h).collect();
            let proof = crate::utreexo::Proof::new(
                sorted_targets.clone(),
                block_proof.proof_hashes().to_vec(),
            )
            .unwrap();

            for op in ext_spent_outpoints {
                leaf_by_outpoint.remove(&op).unwrap();
            }

            let height_nz = std::num::NonZeroU32::new(height as u32).unwrap();
            let mut adds = Vec::new();
            for (op, is_cb, value, spk) in created_order {
                if intra_spent.contains(&op) {
                    continue;
                }
                let amount = crate::transaction::Amount::from_satoshis(value).unwrap();
                let h = super::utreexo_leaf_hash(block_hash, op, height_nz, is_cb, amount, spk);
                adds.push(h);
                leaf_by_outpoint.insert(op, h);
            }

            stump.modify(&adds, &sorted_del_hashes, &proof).unwrap();
            ref_forest.modify(&adds, &sorted_targets).unwrap();

            assert_eq!(live.roots(), stump.roots());
            assert_eq!(live.stump(), *stump);
            assert_eq!(live.stump(), ref_forest.stump());
            assert_eq!(live.live_leaves_count(), utxo.coins_count());
            assert_eq!(live.tip_height(), height as u32);
            assert_eq!(live.tip_hash(), Some(block_hash));
            super::fuzz::assert_full_forest_invariants(live);
            block_hash
        };

        for height in 1..=105usize {
            let script = vec![0x51];
            let cb = make_coinbase(
                height as u32,
                vec![
                    crate::transaction::TxOut {
                        value: 5_000_000_000,
                        script_pubkey: script,
                    },
                    crate::transaction::TxOut {
                        value: 0,
                        script_pubkey: vec![crate::script::OP_RETURN, 0x02, 0xca, 0xfe],
                    },
                ],
                0,
            );
            let cb_op = crate::transaction::NonNullOutPoint::from_txid_vout(cb.txid(), 0);
            coinbase_outpoints.push(cb_op);
            prev_hash = connect_and_verify(
                height,
                prev_hash,
                prev_mtp,
                cb,
                Vec::new(),
                &mut utxo,
                &mut live,
                &mut stump,
                &mut ref_forest,
                &mut proof_store,
                &mut leaf_by_outpoint,
            );
            prev_mtp += 1;
        }

        let tx1 = make_tx(
            vec![
                coinbase_outpoints[3].outpoint(),
                coinbase_outpoints[0].outpoint(),
            ],
            vec![
                crate::transaction::TxOut {
                    value: 6_000_000_000,
                    script_pubkey: vec![0x51],
                },
                crate::transaction::TxOut {
                    value: 3_000_000_000,
                    script_pubkey: p2wpkh_script(0x11),
                },
                crate::transaction::TxOut {
                    value: 0,
                    script_pubkey: vec![crate::script::OP_RETURN, 0x01, 0x07],
                },
            ],
            0,
        );
        let tx1_intra_out = crate::transaction::OutPoint {
            txid: tx1.txid(),
            vout: 0,
        };
        let tx2 = make_tx(
            vec![tx1_intra_out, coinbase_outpoints[1].outpoint()],
            vec![
                crate::transaction::TxOut {
                    value: 5_000_000_000,
                    script_pubkey: p2pkh_script(0x22),
                },
                crate::transaction::TxOut {
                    value: 5_000_000_000,
                    script_pubkey: p2sh_script(0x33),
                },
            ],
            0,
        );
        let cb106 = make_coinbase(
            106,
            vec![crate::transaction::TxOut {
                value: 5_000_000_000,
                script_pubkey: p2wsh_script(0x44),
            }],
            0,
        );
        prev_hash = connect_and_verify(
            106,
            prev_hash,
            prev_mtp,
            cb106,
            vec![tx1, tx2],
            &mut utxo,
            &mut live,
            &mut stump,
            &mut ref_forest,
            &mut proof_store,
            &mut leaf_by_outpoint,
        );
        prev_mtp += 1;

        let tx3 = make_tx(
            vec![
                coinbase_outpoints[4].outpoint(),
                coinbase_outpoints[2].outpoint(),
            ],
            vec![crate::transaction::TxOut {
                value: 9_000_000_000,
                script_pubkey: p2tr_script(0x55),
            }],
            0,
        );
        let cb107 = make_coinbase(
            107,
            vec![crate::transaction::TxOut {
                value: 5_000_000_000,
                script_pubkey: vec![0x51],
            }],
            0,
        );
        let _ = connect_and_verify(
            107,
            prev_hash,
            prev_mtp,
            cb107,
            vec![tx3],
            &mut utxo,
            &mut live,
            &mut stump,
            &mut ref_forest,
            &mut proof_store,
            &mut leaf_by_outpoint,
        );
    }

    #[test]
    fn add_block_then_undo_block_restores_exact_bytes_across_resizes_and_reorgs() {
        let mut forest = super::LiveForest::new();
        assert_eq!(
            forest.undo_block(),
            Err(super::LiveForestError::NoBlockToUndo)
        );
        assert_eq!(forest.tip_height(), 0);
        assert_eq!(forest.tip_hash(), None);
        assert_eq!(forest.undo_depth(), 0);
        assert!(forest.nodes_bytes().is_empty());

        let genesis = hash_with_byte(0x01);
        let mut snapshots = Vec::new();
        let mut blocks_and_undos = Vec::new();
        let mut prev_hash = genesis;
        let mut coin_records: Vec<(crate::transaction::NonNullOutPoint, u32, bool, i64, Vec<u8>)> =
            Vec::new();

        for h in 1..=18u32 {
            snapshots.push(forest.clone());
            let mut outputs = Vec::new();
            if h == 10 {
                outputs.push(crate::transaction::TxOut {
                    value: 0,
                    script_pubkey: vec![crate::script::OP_RETURN, 0x01, 0xaa],
                });
            } else {
                outputs.push(crate::transaction::TxOut {
                    value: 5_000_000_000,
                    script_pubkey: p2wpkh_script(h as u8),
                });
            }
            let cb = make_coinbase(h, outputs, h);
            let cb_txid = cb.txid();

            let mut rest = Vec::new();
            let mut spent_raw = Vec::new();
            if h == 3 || h == 6 || h == 12 {
                let (op, ch, is_cb, val, spk) = coin_records.remove(0);
                let tx = make_tx(
                    vec![op.outpoint()],
                    vec![crate::transaction::TxOut {
                        value: val - 1000,
                        script_pubkey: p2pkh_script((h + 100) as u8),
                    }],
                    h,
                );
                let tx_op = crate::transaction::NonNullOutPoint::from_txid_vout(tx.txid(), 0);
                coin_records.push((tx_op, h, false, val - 1000, p2pkh_script((h + 100) as u8)));
                spent_raw.push(RawUndoCoin {
                    outpoint: op,
                    height: ch,
                    is_coinbase: u8::from(is_cb),
                    out_num: u64::from(ch),
                    value: val,
                    script_pubkey: spk,
                });
                rest.push(tx);
            }
            if h != 10 {
                let cb_op = crate::transaction::NonNullOutPoint::from_txid_vout(cb_txid, 0);
                coin_records.push((cb_op, h, true, 5_000_000_000, p2wpkh_script(h as u8)));
            }

            let block = make_block(prev_hash, 1_700_000_000 + h, 0x207f_ffff, h, cb, rest);
            let bh = block.header.hash();
            let undo = encode_raw_undo(crate::utxo::UNDO_FORMAT_VERSION, bh, &spent_raw, &[]);
            forest.add_block(&block, &undo).unwrap();
            super::fuzz::assert_full_forest_invariants(&forest);
            blocks_and_undos.push((block, undo));
            prev_hash = bh;

            let before_single = forest.clone();
            let before_single_bytes = before_single.nodes_bytes().to_vec();
            let extra_cb = make_coinbase(
                h + 1,
                vec![
                    crate::transaction::TxOut {
                        value: 1_000,
                        script_pubkey: p2sh_script(0xee),
                    },
                    crate::transaction::TxOut {
                        value: 2_000,
                        script_pubkey: p2wsh_script(0xef),
                    },
                ],
                h + 999,
            );
            let extra_block = make_block(
                prev_hash,
                1_700_001_000 + h,
                0x207f_ffff,
                999,
                extra_cb,
                Vec::new(),
            );
            let extra_hash = extra_block.header.hash();
            let extra_undo =
                encode_raw_undo(crate::utxo::UNDO_FORMAT_VERSION, extra_hash, &[], &[]);
            forest.add_block(&extra_block, &extra_undo).unwrap();
            assert_eq!(forest.undo_block(), Ok(extra_hash));
            assert_eq!(forest.nodes_bytes(), before_single_bytes.as_slice());
            assert_eq!(forest, before_single);
        }

        while forest.tip_height() > 5 {
            let expected_hash = blocks_and_undos.pop().unwrap().0.header.hash();
            let expected_snapshot = snapshots.pop().unwrap();
            assert_eq!(forest.undo_block(), Ok(expected_hash));
            assert_eq!(forest.nodes_bytes(), expected_snapshot.nodes_bytes());
            assert_eq!(forest, expected_snapshot);
            super::fuzz::assert_full_forest_invariants(&forest);
        }

        let mut fork_prev = forest.tip_hash().unwrap();
        for h in 6..=11u32 {
            let cb = make_coinbase(
                h,
                vec![crate::transaction::TxOut {
                    value: 2_500_000_000,
                    script_pubkey: p2tr_script((h + 50) as u8),
                }],
                h + 500,
            );
            let block = make_block(
                fork_prev,
                1_700_002_000 + h,
                0x207f_ffff,
                h + 500,
                cb,
                Vec::new(),
            );
            let bh = block.header.hash();
            let undo = encode_raw_undo(crate::utxo::UNDO_FORMAT_VERSION, bh, &[], &[]);
            forest.add_block(&block, &undo).unwrap();
            blocks_and_undos.push((block, undo));
            fork_prev = bh;
        }

        let mut fresh = super::LiveForest::new();
        for (block, undo) in &blocks_and_undos {
            fresh.add_block(block, undo).unwrap();
        }
        assert_eq!(forest.nodes_bytes(), fresh.nodes_bytes());
        assert_eq!(forest, fresh);

        while forest.tip_height() > 0 {
            forest.undo_block().unwrap();
            super::fuzz::assert_full_forest_invariants(&forest);
        }
        assert_eq!(forest, super::LiveForest::new());
        assert!(forest.nodes_bytes().is_empty());

        let cb1 = make_coinbase(
            1,
            vec![
                crate::transaction::TxOut {
                    value: 1000,
                    script_pubkey: p2wpkh_script(0xaa),
                },
                crate::transaction::TxOut {
                    value: 2000,
                    script_pubkey: p2wpkh_script(0xbb),
                },
            ],
            1,
        );
        let op0 = crate::transaction::NonNullOutPoint::from_txid_vout(cb1.txid(), 0);
        let op1 = crate::transaction::NonNullOutPoint::from_txid_vout(cb1.txid(), 1);
        let b1 = make_block(genesis, 100, 0x207f_ffff, 1, cb1, Vec::new());
        let u1 = encode_raw_undo(crate::utxo::UNDO_FORMAT_VERSION, b1.header.hash(), &[], &[]);
        forest.add_block(&b1, &u1).unwrap();
        let after_b1 = forest.clone();

        let cb2 = make_coinbase(
            2,
            vec![crate::transaction::TxOut {
                value: 0,
                script_pubkey: vec![crate::script::OP_RETURN],
            }],
            2,
        );
        let spend_all = make_tx(
            vec![op0.outpoint(), op1.outpoint()],
            vec![crate::transaction::TxOut {
                value: 0,
                script_pubkey: vec![crate::script::OP_RETURN, 0x01, 0x00],
            }],
            2,
        );
        let b2 = make_block(b1.header.hash(), 101, 0x207f_ffff, 2, cb2, vec![spend_all]);
        let mut spent_both = vec![
            RawUndoCoin {
                outpoint: op0,
                height: 1,
                is_coinbase: 1,
                out_num: 0,
                value: 1000,
                script_pubkey: p2wpkh_script(0xaa),
            },
            RawUndoCoin {
                outpoint: op1,
                height: 1,
                is_coinbase: 1,
                out_num: 1,
                value: 2000,
                script_pubkey: p2wpkh_script(0xbb),
            },
        ];
        spent_both.sort_unstable_by_key(|c| c.outpoint);
        let u2 = encode_raw_undo(
            crate::utxo::UNDO_FORMAT_VERSION,
            b2.header.hash(),
            &spent_both,
            &[],
        );
        forest.add_block(&b2, &u2).unwrap();
        assert_eq!(forest.live_leaves_count(), 0);
        assert_eq!(forest.num_leaves(), 2);
        assert_eq!(forest.roots(), vec![None]);
        super::fuzz::assert_full_forest_invariants(&forest);

        assert_eq!(forest.undo_block(), Ok(b2.header.hash()));
        assert_eq!(forest.nodes_bytes(), after_b1.nodes_bytes());
        assert_eq!(forest, after_b1);
    }

    #[test]
    fn bip30_overwritten_coinbase_deletes_prior_leaf_and_undoes_cleanly() {
        let mut forest = super::LiveForest::new();
        let mut stump = crate::utreexo::Stump::new();
        let dup_cb = crate::transaction::Transaction::new(
            1,
            vec![crate::transaction::TxIn {
                previous_output: crate::transaction::OutPoint {
                    txid: hash_with_byte(0),
                    vout: u32::MAX,
                },
                script_sig: vec![0x01, 0x42],
                sequence: u32::MAX,
                witness: crate::transaction::Witness::default(),
            }],
            vec![crate::transaction::TxOut {
                value: 5_000_000_000,
                script_pubkey: p2pkh_script(0x30),
            }],
            0,
        )
        .unwrap();
        let dup_op = crate::transaction::NonNullOutPoint::from_txid_vout(dup_cb.txid(), 0);

        let b1 = make_block(
            hash_with_byte(0x01),
            100,
            0x207f_ffff,
            1,
            dup_cb.clone(),
            Vec::new(),
        );
        let h1 = b1.header.hash();
        let u1 = encode_raw_undo(crate::utxo::UNDO_FORMAT_VERSION, h1, &[], &[]);
        forest.add_block(&b1, &u1).unwrap();
        let leaf1 = super::utreexo_leaf_hash(
            h1,
            dup_op,
            std::num::NonZeroU32::new(1).unwrap(),
            true,
            crate::transaction::Amount::from_satoshis(5_000_000_000).unwrap(),
            &p2pkh_script(0x30),
        );
        stump.add(&[leaf1]).unwrap();
        assert_eq!(forest.stump(), stump);
        assert_eq!(forest.leaf_position(&leaf1), Some(0));

        let before_b2 = forest.clone();
        let b2 = make_block(h1, 200, 0x207f_ffff, 2, dup_cb, Vec::new());
        let h2 = b2.header.hash();
        let overwritten = vec![RawUndoCoin {
            outpoint: dup_op,
            height: 1,
            is_coinbase: 1,
            out_num: 0,
            value: 5_000_000_000,
            script_pubkey: p2pkh_script(0x30),
        }];
        let u2 = encode_raw_undo(crate::utxo::UNDO_FORMAT_VERSION, h2, &[], &overwritten);
        let bp2 = forest.add_block(&b2, &u2).unwrap();
        assert_eq!(bp2.verify(&stump, &[leaf1]), Ok(()));

        let leaf2 = super::utreexo_leaf_hash(
            h2,
            dup_op,
            std::num::NonZeroU32::new(2).unwrap(),
            true,
            crate::transaction::Amount::from_satoshis(5_000_000_000).unwrap(),
            &p2pkh_script(0x30),
        );
        let p2 = crate::utreexo::Proof::new(bp2.targets().to_vec(), bp2.proof_hashes().to_vec())
            .unwrap();
        stump.modify(&[leaf2], &[leaf1], &p2).unwrap();
        assert_eq!(forest.stump(), stump);
        assert_eq!(forest.leaf_position(&leaf1), None);
        assert!(forest.leaf_position(&leaf2).is_some());
        assert_eq!(forest.live_leaves_count(), 1);
        super::fuzz::assert_full_forest_invariants(&forest);

        assert_eq!(forest.undo_block(), Ok(h2));
        assert_eq!(forest.nodes_bytes(), before_b2.nodes_bytes());
        assert_eq!(forest, before_b2);
    }

    #[test]
    fn prove_random_leaves_and_partial_proofs_verify_against_roots() {
        let mut forest = super::LiveForest::new();
        let mut prev = hash_with_byte(0x05);
        let mut live_coins: Vec<(
            crate::transaction::NonNullOutPoint,
            u32,
            bool,
            i64,
            Vec<u8>,
            crate::utreexo::Hash,
        )> = Vec::new();
        let mut rng = SplitMix64::new(0x241_cafe_babe);

        for h in 1..=35u32 {
            let mut cb_outs = Vec::new();
            for j in 0..2u8 {
                let spk = match (h + u32::from(j)) % 5 {
                    0 => p2pkh_script((h as u8).wrapping_add(j)),
                    1 => p2wpkh_script((h as u8).wrapping_add(j)),
                    2 => p2sh_script((h as u8).wrapping_add(j)),
                    3 => p2wsh_script((h as u8).wrapping_add(j)),
                    _ => p2tr_script((h as u8).wrapping_add(j)),
                };
                cb_outs.push(crate::transaction::TxOut {
                    value: 1_000_000 + i64::from(h) * 10 + i64::from(j),
                    script_pubkey: spk,
                });
            }
            let cb = make_coinbase(h, cb_outs.clone(), h);
            let cb_txid = cb.txid();

            let mut rest = Vec::new();
            let mut spent_raw = Vec::new();
            if live_coins.len() >= 3 && h % 2 == 0 {
                let idx = (rng.next_u64() as usize) % live_coins.len();
                let (op, ch, is_cb, val, spk, _) = live_coins.swap_remove(idx);
                let tx = make_tx(
                    vec![op.outpoint()],
                    vec![crate::transaction::TxOut {
                        value: val - 500,
                        script_pubkey: p2wpkh_script((h as u8).wrapping_mul(3)),
                    }],
                    h,
                );
                spent_raw.push(RawUndoCoin {
                    outpoint: op,
                    height: ch,
                    is_coinbase: u8::from(is_cb),
                    out_num: u64::from(ch),
                    value: val,
                    script_pubkey: spk,
                });
                rest.push(tx);
            }

            let block = make_block(prev, 1_700_000_000 + h, 0x207f_ffff, h, cb, rest);
            let bh = block.header.hash();
            let undo = encode_raw_undo(crate::utxo::UNDO_FORMAT_VERSION, bh, &spent_raw, &[]);
            forest.add_block(&block, &undo).unwrap();

            let h_nz = std::num::NonZeroU32::new(h).unwrap();
            for (vout, out) in cb_outs.iter().enumerate() {
                let op = crate::transaction::NonNullOutPoint::from_txid_vout(cb_txid, vout as u32);
                let amt = crate::transaction::Amount::from_satoshis(out.value).unwrap();
                let lh = super::utreexo_leaf_hash(bh, op, h_nz, true, amt, &out.script_pubkey);
                live_coins.push((op, h, true, out.value, out.script_pubkey.clone(), lh));
            }
            for tx in &block.transactions.as_ref().unwrap().rest {
                let txid = tx.txid();
                for (vout, out) in tx.outputs().iter().enumerate() {
                    let op = crate::transaction::NonNullOutPoint::from_txid_vout(txid, vout as u32);
                    let amt = crate::transaction::Amount::from_satoshis(out.value).unwrap();
                    let lh = super::utreexo_leaf_hash(bh, op, h_nz, false, amt, &out.script_pubkey);
                    live_coins.push((op, h, false, out.value, out.script_pubkey.clone(), lh));
                }
            }
            prev = bh;
        }

        let stump = forest.stump();
        let mut proof_store = crate::utreexo_bridge::ProofStore::new();

        let empty_proof = forest.prove_leaves(&[]).unwrap();
        assert_eq!(stump.verify(&empty_proof, &[]), Ok(()));

        for trial in 0..24usize {
            let store_height = u32::try_from(trial + 1).unwrap();
            let count = if trial == 0 {
                1
            } else if trial == 1 {
                live_coins.len()
            } else {
                ((rng.next_u64() as usize) % live_coins.len()).max(1)
            };
            let mut indices = Vec::with_capacity(count);
            let mut chosen_set = std::collections::HashSet::with_capacity(count);
            while indices.len() < count {
                let idx = (rng.next_u64() as usize) % live_coins.len();
                if chosen_set.insert(idx) {
                    indices.push(idx);
                }
            }
            let chosen_hashes: Vec<crate::utreexo::Hash> =
                indices.iter().map(|&i| live_coins[i].5).collect();
            let proof = forest.prove_leaves(&chosen_hashes).unwrap();
            let mut pairs: Vec<(u64, crate::utreexo::Hash)> = chosen_hashes
                .iter()
                .map(|&h| (forest.leaf_position(&h).unwrap(), h))
                .collect();
            pairs.sort_unstable_by_key(|&(pos, _)| pos);
            let sorted_positions: Vec<u64> = pairs.iter().map(|&(pos, _)| pos).collect();
            let sorted_hashes: Vec<crate::utreexo::Hash> = pairs.iter().map(|&(_, h)| h).collect();
            assert_eq!(proof.targets(), sorted_positions.as_slice());
            assert_eq!(stump.verify(&proof, &sorted_hashes), Ok(()));
            assert_eq!(forest.prove_positions(&sorted_positions).unwrap(), proof);

            let block_leaves: Vec<(crate::utreexo::Hash, crate::protocol::CompactLeafData)> =
                indices
                    .iter()
                    .map(|&i| {
                        let (_, ch, is_cb, val, ref spk, lh) = live_coins[i];
                        (
                            lh,
                            super::compact_leaf_data(
                                std::num::NonZeroU32::new(ch).unwrap(),
                                is_cb,
                                crate::transaction::Amount::from_satoshis(val).unwrap(),
                                spk,
                            ),
                        )
                    })
                    .collect();
            let query_hash = hash_with_byte((trial + 0x80) as u8);
            let block_proof = forest
                .prove_block_leaves(query_hash, &block_leaves)
                .unwrap();
            assert_eq!(block_proof.verify(&stump, &chosen_hashes), Ok(()));

            proof_store.insert(store_height, block_proof.clone());
            proof_store.set_bridge_tip(Some(store_height));

            let total_hashes = block_proof.proof_hashes().len();
            let total_leaves = block_proof.leaf_data().len();
            let mut assembler = crate::utreexo_bridge::PartialProofAssembler::new(
                query_hash,
                total_hashes,
                total_leaves,
            );
            let req_targets = crate::protocol::GetUtreexoProof::partial(
                query_hash,
                crate::protocol::GETUPROOF_MASK_TARGETS,
                Vec::new(),
                Vec::new(),
            )
            .unwrap();
            let crate::utreexo_bridge::BridgeReply::Proof(rep_targets) =
                crate::utreexo_bridge::serve_getuproof(
                    &proof_store,
                    crate::transport::WireVersion::V1,
                    &req_targets,
                )
            else {
                panic!("targets request must return proof");
            };
            assembler.apply(&req_targets, &rep_targets).unwrap();

            let chunk = 5usize;
            for start in (0..total_hashes).step_by(chunk) {
                let end = (start + chunk).min(total_hashes);
                let mut bm = vec![0u8; total_hashes.div_ceil(8)];
                for i in start..end {
                    bm[i / 8] |= 1u8 << (i % 8);
                }
                let req = crate::protocol::GetUtreexoProof::partial(query_hash, 0, bm, Vec::new())
                    .unwrap();
                let crate::utreexo_bridge::BridgeReply::Proof(rep) =
                    crate::utreexo_bridge::serve_getuproof(
                        &proof_store,
                        crate::transport::WireVersion::V1,
                        &req,
                    )
                else {
                    panic!("hash chunk must return proof");
                };
                assembler.apply(&req, &rep).unwrap();
            }
            for start in (0..total_leaves).step_by(chunk) {
                let end = (start + chunk).min(total_leaves);
                let mut bm = vec![0u8; total_leaves.div_ceil(8)];
                for i in start..end {
                    bm[i / 8] |= 1u8 << (i % 8);
                }
                let req = crate::protocol::GetUtreexoProof::partial(query_hash, 0, Vec::new(), bm)
                    .unwrap();
                let crate::utreexo_bridge::BridgeReply::Proof(rep) =
                    crate::utreexo_bridge::serve_getuproof(
                        &proof_store,
                        crate::transport::WireVersion::V1,
                        &req,
                    )
                else {
                    panic!("leaf chunk must return proof");
                };
                assembler.apply(&req, &rep).unwrap();
            }

            let assembled = assembler.finish().unwrap();
            assert_eq!(assembled, block_proof);
            assert_eq!(assembled.verify(&stump, &chosen_hashes), Ok(()));
        }

        assert_eq!(
            forest.prove_leaves(&[super::EMPTY_NODE]),
            Err(super::LiveForestError::ZeroLeafHash)
        );
        let missing = crate::utreexo::sha512_256(b"not in forest");
        assert_eq!(
            forest.prove_leaves(&[missing]),
            Err(super::LiveForestError::MissingLeaf(missing))
        );
        let existing = live_coins[0].5;
        assert_eq!(
            forest.prove_leaves(&[existing, existing]),
            Err(super::LiveForestError::Utreexo(
                crate::utreexo::Error::UnsortedOrDuplicateTarget
            ))
        );
        let dummy_leaf = super::compact_leaf_data(
            std::num::NonZeroU32::new(1).unwrap(),
            true,
            crate::transaction::Amount::from_satoshis(1).unwrap(),
            &p2wpkh_script(0x01),
        );
        assert_eq!(
            forest.prove_block_leaves(
                hash_with_byte(0x01),
                &[(super::EMPTY_NODE, dummy_leaf.clone())]
            ),
            Err(super::LiveForestError::ZeroLeafHash)
        );
        assert_eq!(
            forest.prove_block_leaves(hash_with_byte(0x01), &[(missing, dummy_leaf.clone())]),
            Err(super::LiveForestError::MissingLeaf(missing))
        );
        assert_eq!(
            forest.prove_block_leaves(
                hash_with_byte(0x01),
                &[(existing, dummy_leaf.clone()), (existing, dummy_leaf)],
            ),
            Err(super::LiveForestError::Bridge(
                crate::utreexo_bridge::BridgeError::DuplicateTargetPosition(
                    forest.leaf_position(&existing).unwrap()
                )
            ))
        );
        assert!(matches!(
            forest.prove_positions(&[u64::MAX]),
            Err(super::LiveForestError::Utreexo(
                crate::utreexo::Error::InvalidPosition(_)
            ))
        ));

        let pos_0 = forest.leaf_position(&live_coins[0].5).unwrap();
        let pos_1 = forest.leaf_position(&live_coins[1].5).unwrap();
        let (lo_pos, hi_pos) = if pos_0 < pos_1 {
            (pos_0, pos_1)
        } else {
            (pos_1, pos_0)
        };
        assert!(
            forest
                .prove_positions_with_limits(&[lo_pos, hi_pos], 2, 128)
                .is_ok()
        );
        assert_eq!(
            forest.prove_positions_with_limits(&[lo_pos, hi_pos], 0, 128),
            Err(super::LiveForestError::Utreexo(
                crate::utreexo::Error::TooManyTargets { count: 2, max: 0 }
            ))
        );
        assert_eq!(
            forest.prove_positions_with_limits(&[lo_pos], 2, 1),
            Err(super::LiveForestError::Utreexo(
                crate::utreexo::Error::TooManyProofHashes { count: 2, max: 1 }
            ))
        );

        let exact_max_leaves = vec![missing; crate::utreexo::PROOF_TARGETS_MAX];
        assert_eq!(
            forest.prove_leaves(&exact_max_leaves),
            Err(super::LiveForestError::MissingLeaf(missing))
        );
        let over_max_leaves = vec![missing; crate::utreexo::PROOF_TARGETS_MAX + 2];
        assert_eq!(
            forest.prove_leaves(&over_max_leaves),
            Err(super::LiveForestError::Utreexo(
                crate::utreexo::Error::TooManyTargets {
                    count: crate::utreexo::PROOF_TARGETS_MAX + 2,
                    max: crate::utreexo::PROOF_TARGETS_MAX,
                }
            ))
        );

        let dummy_for_bounds = super::compact_leaf_data(
            std::num::NonZeroU32::new(1).unwrap(),
            true,
            crate::transaction::Amount::from_satoshis(1).unwrap(),
            &p2wpkh_script(0x01),
        );
        let exact_max_block_leaves =
            vec![(missing, dummy_for_bounds.clone()); crate::utreexo::PROOF_TARGETS_MAX];
        assert_eq!(
            forest.prove_block_leaves(hash_with_byte(0x01), &exact_max_block_leaves),
            Err(super::LiveForestError::MissingLeaf(missing))
        );
        let over_max_block_leaves =
            vec![(missing, dummy_for_bounds); crate::utreexo::PROOF_TARGETS_MAX + 2];
        assert_eq!(
            forest.prove_block_leaves(hash_with_byte(0x01), &over_max_block_leaves),
            Err(super::LiveForestError::Bridge(
                crate::utreexo_bridge::BridgeError::TooManyTargets {
                    count: crate::utreexo::PROOF_TARGETS_MAX + 2,
                    max: crate::utreexo::PROOF_TARGETS_MAX,
                }
            ))
        );
    }

    #[test]
    fn malformed_blocks_and_undo_fail_atomically_without_mutating_forest() {
        let mut forest = super::LiveForest::new();
        let cb1 = make_coinbase(
            1,
            vec![
                crate::transaction::TxOut {
                    value: 5_000_000_000,
                    script_pubkey: p2wpkh_script(0x10),
                },
                crate::transaction::TxOut {
                    value: 4_000_000_000,
                    script_pubkey: p2wpkh_script(0x11),
                },
            ],
            1,
        );
        let op0 = crate::transaction::NonNullOutPoint::from_txid_vout(cb1.txid(), 0);
        let op1 = crate::transaction::NonNullOutPoint::from_txid_vout(cb1.txid(), 1);
        let b1 = make_block(hash_with_byte(0x01), 100, 0x207f_ffff, 1, cb1, Vec::new());
        let h1 = b1.header.hash();
        let u1 = encode_raw_undo(crate::utxo::UNDO_FORMAT_VERSION, h1, &[], &[]);
        forest.add_block(&b1, &u1).unwrap();
        let snapshot = forest.clone();

        let assert_unchanged = |forest: &super::LiveForest| {
            assert_eq!(forest.nodes_bytes(), snapshot.nodes_bytes());
            assert_eq!(*forest, snapshot);
        };

        let cb2 = make_coinbase(
            2,
            vec![crate::transaction::TxOut {
                value: 1_000,
                script_pubkey: p2wpkh_script(0x20),
            }],
            2,
        );
        let wrong_prev = make_block(
            hash_with_byte(0xff),
            200,
            0x207f_ffff,
            2,
            cb2.clone(),
            Vec::new(),
        );
        let wrong_prev_undo = encode_raw_undo(
            crate::utxo::UNDO_FORMAT_VERSION,
            wrong_prev.header.hash(),
            &[],
            &[],
        );
        assert_eq!(
            forest.add_block(&wrong_prev, &wrong_prev_undo),
            Err(super::LiveForestError::PrevBlockMismatch {
                expected: h1,
                got: hash_with_byte(0xff),
            })
        );
        assert_unchanged(&forest);

        let no_txs = crate::block::Block {
            header: crate::block::BlockHeader {
                version: 4,
                prev: h1,
                merkle_root: [0u8; 32],
                time: 200,
                bits: 0x207f_ffff,
                nonce: 2,
            },
            transactions: None,
        };
        let no_txs_undo = encode_raw_undo(
            crate::utxo::UNDO_FORMAT_VERSION,
            no_txs.header.hash(),
            &[],
            &[],
        );
        assert_eq!(
            forest.add_block(&no_txs, &no_txs_undo),
            Err(super::LiveForestError::MissingTransactions)
        );
        assert_unchanged(&forest);

        let spend_op0 = make_tx(
            vec![op0.outpoint()],
            vec![crate::transaction::TxOut {
                value: 1_000,
                script_pubkey: p2wpkh_script(0x21),
            }],
            2,
        );
        let b2 = make_block(h1, 200, 0x207f_ffff, 2, cb2.clone(), vec![spend_op0]);
        let h2 = b2.header.hash();

        let bad_ver = encode_raw_undo(1, h2, &[], &[]);
        assert_eq!(
            forest.add_block(&b2, &bad_ver),
            Err(super::LiveForestError::UnknownUndoVersion(1))
        );
        assert_unchanged(&forest);

        let bad_hash = encode_raw_undo(
            crate::utxo::UNDO_FORMAT_VERSION,
            hash_with_byte(0xee),
            &[],
            &[],
        );
        assert_eq!(
            forest.add_block(&b2, &bad_hash),
            Err(super::LiveForestError::UndoBlockHashMismatch)
        );
        assert_unchanged(&forest);

        let mut trailing = encode_raw_undo(crate::utxo::UNDO_FORMAT_VERSION, h2, &[], &[]);
        trailing.push(0x00);
        assert_eq!(
            forest.add_block(&b2, &trailing),
            Err(super::LiveForestError::UndoTrailingData)
        );
        assert_unchanged(&forest);

        let zero_height = encode_raw_undo(
            crate::utxo::UNDO_FORMAT_VERSION,
            h2,
            &[RawUndoCoin {
                outpoint: op0,
                height: 0,
                is_coinbase: 1,
                out_num: 0,
                value: 5_000_000_000,
                script_pubkey: p2wpkh_script(0x10),
            }],
            &[],
        );
        assert_eq!(
            forest.add_block(&b2, &zero_height),
            Err(super::LiveForestError::UndoInvalidHeight {
                coin_height: 0,
                block_height: 2,
            })
        );
        assert_unchanged(&forest);

        let same_height = encode_raw_undo(
            crate::utxo::UNDO_FORMAT_VERSION,
            h2,
            &[RawUndoCoin {
                outpoint: op0,
                height: 2,
                is_coinbase: 1,
                out_num: 0,
                value: 5_000_000_000,
                script_pubkey: p2wpkh_script(0x10),
            }],
            &[],
        );
        assert_eq!(
            forest.add_block(&b2, &same_height),
            Err(super::LiveForestError::UndoInvalidHeight {
                coin_height: 2,
                block_height: 2,
            })
        );
        assert_unchanged(&forest);

        let bad_flag = encode_raw_undo(
            crate::utxo::UNDO_FORMAT_VERSION,
            h2,
            &[RawUndoCoin {
                outpoint: op0,
                height: 1,
                is_coinbase: 2,
                out_num: 0,
                value: 5_000_000_000,
                script_pubkey: p2wpkh_script(0x10),
            }],
            &[],
        );
        assert_eq!(
            forest.add_block(&b2, &bad_flag),
            Err(super::LiveForestError::UndoInvalidCoinbaseFlag(2))
        );
        assert_unchanged(&forest);

        let bad_amount = encode_raw_undo(
            crate::utxo::UNDO_FORMAT_VERSION,
            h2,
            &[RawUndoCoin {
                outpoint: op0,
                height: 1,
                is_coinbase: 1,
                out_num: 0,
                value: -1,
                script_pubkey: p2wpkh_script(0x10),
            }],
            &[],
        );
        assert_eq!(
            forest.add_block(&b2, &bad_amount),
            Err(super::LiveForestError::UndoInvalidAmount(-1))
        );
        assert_unchanged(&forest);

        let op_return_undo = encode_raw_undo(
            crate::utxo::UNDO_FORMAT_VERSION,
            h2,
            &[RawUndoCoin {
                outpoint: op0,
                height: 1,
                is_coinbase: 1,
                out_num: 0,
                value: 5_000_000_000,
                script_pubkey: vec![crate::script::OP_RETURN, 0x01],
            }],
            &[],
        );
        assert_eq!(
            forest.add_block(&b2, &op_return_undo),
            Err(super::LiveForestError::UndoInvalidScript)
        );
        assert_unchanged(&forest);

        let unsorted = encode_raw_undo(
            crate::utxo::UNDO_FORMAT_VERSION,
            h2,
            &[
                RawUndoCoin {
                    outpoint: op1,
                    height: 1,
                    is_coinbase: 1,
                    out_num: 1,
                    value: 4_000_000_000,
                    script_pubkey: p2wpkh_script(0x11),
                },
                RawUndoCoin {
                    outpoint: op0,
                    height: 1,
                    is_coinbase: 1,
                    out_num: 0,
                    value: 5_000_000_000,
                    script_pubkey: p2wpkh_script(0x10),
                },
            ],
            &[],
        );
        assert_eq!(
            forest.add_block(&b2, &unsorted),
            Err(super::LiveForestError::UndoUnsortedOrDuplicateOutPoint)
        );
        assert_unchanged(&forest);

        let missing_undo = encode_raw_undo(crate::utxo::UNDO_FORMAT_VERSION, h2, &[], &[]);
        assert_eq!(
            forest.add_block(&b2, &missing_undo),
            Err(super::LiveForestError::MissingUndoCoin(op0))
        );
        assert_unchanged(&forest);

        let extra_undo = encode_raw_undo(
            crate::utxo::UNDO_FORMAT_VERSION,
            h2,
            &[
                RawUndoCoin {
                    outpoint: op0,
                    height: 1,
                    is_coinbase: 1,
                    out_num: 0,
                    value: 5_000_000_000,
                    script_pubkey: p2wpkh_script(0x10),
                },
                RawUndoCoin {
                    outpoint: op1,
                    height: 1,
                    is_coinbase: 1,
                    out_num: 1,
                    value: 4_000_000_000,
                    script_pubkey: p2wpkh_script(0x11),
                },
            ],
            &[],
        );
        assert_eq!(
            forest.add_block(&b2, &extra_undo),
            Err(super::LiveForestError::UndoExtraSpentCoin)
        );
        assert_unchanged(&forest);

        let wrong_leaf_undo = encode_raw_undo(
            crate::utxo::UNDO_FORMAT_VERSION,
            h2,
            &[RawUndoCoin {
                outpoint: op0,
                height: 1,
                is_coinbase: 1,
                out_num: 0,
                value: 4_999_999_999,
                script_pubkey: p2wpkh_script(0x10),
            }],
            &[],
        );
        assert!(matches!(
            forest.add_block(&b2, &wrong_leaf_undo),
            Err(super::LiveForestError::MissingLeaf(_))
        ));
        assert_unchanged(&forest);

        let bad_overwritten = encode_raw_undo(
            crate::utxo::UNDO_FORMAT_VERSION,
            h2,
            &[RawUndoCoin {
                outpoint: op0,
                height: 1,
                is_coinbase: 1,
                out_num: 0,
                value: 5_000_000_000,
                script_pubkey: p2wpkh_script(0x10),
            }],
            &[RawUndoCoin {
                outpoint: op1,
                height: 1,
                is_coinbase: 1,
                out_num: 1,
                value: 4_000_000_000,
                script_pubkey: p2wpkh_script(0x11),
            }],
        );
        assert_eq!(
            forest.add_block(&b2, &bad_overwritten),
            Err(super::LiveForestError::UndoOverwrittenMismatch(op1))
        );
        assert_unchanged(&forest);

        let dup_spend_tx = make_tx(
            vec![op0.outpoint(), op0.outpoint()],
            vec![crate::transaction::TxOut {
                value: 1_000,
                script_pubkey: p2wpkh_script(0x22),
            }],
            2,
        );
        let b_dup = make_block(h1, 200, 0x207f_ffff, 3, cb2.clone(), vec![dup_spend_tx]);
        let u_dup = encode_raw_undo(
            crate::utxo::UNDO_FORMAT_VERSION,
            b_dup.header.hash(),
            &[RawUndoCoin {
                outpoint: op0,
                height: 1,
                is_coinbase: 1,
                out_num: 0,
                value: 5_000_000_000,
                script_pubkey: p2wpkh_script(0x10),
            }],
            &[],
        );
        assert_eq!(
            forest.add_block(&b_dup, &u_dup),
            Err(super::LiveForestError::DuplicateInput(op0))
        );
        assert_unchanged(&forest);

        let non_null_cb = make_tx(
            vec![op0.outpoint()],
            vec![crate::transaction::TxOut {
                value: 1_000,
                script_pubkey: p2wpkh_script(0x25),
            }],
            2,
        );
        let non_null_cb_op =
            crate::transaction::NonNullOutPoint::from_txid_vout(non_null_cb.txid(), 0);
        let op0_undo = RawUndoCoin {
            outpoint: op0,
            height: 1,
            is_coinbase: 1,
            out_num: 0,
            value: 5_000_000_000,
            script_pubkey: p2wpkh_script(0x10),
        };
        let b_dup_created = make_block(
            h1,
            200,
            0x207f_ffff,
            6,
            non_null_cb.clone(),
            vec![non_null_cb.clone()],
        );
        let u_dup_created = encode_raw_undo(
            crate::utxo::UNDO_FORMAT_VERSION,
            b_dup_created.header.hash(),
            std::slice::from_ref(&op0_undo),
            &[],
        );
        assert_eq!(
            forest.add_block(&b_dup_created, &u_dup_created),
            Err(super::LiveForestError::DuplicateCreatedOutPoint(
                non_null_cb_op
            ))
        );
        assert_unchanged(&forest);

        let spend_non_null_cb = make_tx(
            vec![non_null_cb_op.outpoint()],
            vec![crate::transaction::TxOut {
                value: 900,
                script_pubkey: p2wpkh_script(0x26),
            }],
            2,
        );
        let b_recreated_after_spend = make_block(
            h1,
            200,
            0x207f_ffff,
            7,
            non_null_cb.clone(),
            vec![spend_non_null_cb, non_null_cb],
        );
        let u_recreated_after_spend = encode_raw_undo(
            crate::utxo::UNDO_FORMAT_VERSION,
            b_recreated_after_spend.header.hash(),
            &[op0_undo],
            &[],
        );
        assert_eq!(
            forest.add_block(&b_recreated_after_spend, &u_recreated_after_spend),
            Err(super::LiveForestError::DuplicateCreatedOutPoint(
                non_null_cb_op
            ))
        );
        assert_unchanged(&forest);

        let null_in_tx = make_tx(
            vec![crate::transaction::OutPoint {
                txid: hash_with_byte(0),
                vout: u32::MAX,
            }],
            vec![crate::transaction::TxOut {
                value: 1_000,
                script_pubkey: p2wpkh_script(0x23),
            }],
            2,
        );
        let b_null = make_block(h1, 200, 0x207f_ffff, 4, cb2.clone(), vec![null_in_tx]);
        let u_null = encode_raw_undo(
            crate::utxo::UNDO_FORMAT_VERSION,
            b_null.header.hash(),
            &[],
            &[],
        );
        assert_eq!(
            forest.add_block(&b_null, &u_null),
            Err(super::LiveForestError::NullInputOutPoint)
        );
        assert_unchanged(&forest);

        let bad_cb = make_coinbase(
            2,
            vec![crate::transaction::TxOut {
                value: -5,
                script_pubkey: p2wpkh_script(0x24),
            }],
            2,
        );
        let b_amt = make_block(h1, 200, 0x207f_ffff, 5, bad_cb, Vec::new());
        let u_amt = encode_raw_undo(
            crate::utxo::UNDO_FORMAT_VERSION,
            b_amt.header.hash(),
            &[],
            &[],
        );
        assert_eq!(
            forest.add_block(&b_amt, &u_amt),
            Err(super::LiveForestError::InvalidOutputAmount(-5))
        );
        assert_unchanged(&forest);

        let mut null_op_undo = Vec::new();
        crate::utxo::UNDO_FORMAT_VERSION.encode(&mut null_op_undo);
        h2.encode(&mut null_op_undo);
        crate::serialize::write_compact_size(&mut null_op_undo, 1);
        crate::transaction::OutPoint {
            txid: hash_with_byte(0),
            vout: u32::MAX,
        }
        .encode(&mut null_op_undo);
        1u32.encode(&mut null_op_undo);
        1u8.encode(&mut null_op_undo);
        [0u8; crate::utxo_forest::OUT_NUM_BYTES].encode(&mut null_op_undo);
        1000i64.encode(&mut null_op_undo);
        crate::serialize::write_string(&mut null_op_undo, &p2wpkh_script(0x10));
        crate::serialize::write_compact_size(&mut null_op_undo, 0);
        assert_eq!(
            forest.add_block(&b2, &null_op_undo),
            Err(super::LiveForestError::UndoNullOutPoint)
        );
        assert_unchanged(&forest);

        let mut too_many_undo = Vec::new();
        crate::utxo::UNDO_FORMAT_VERSION.encode(&mut too_many_undo);
        h2.encode(&mut too_many_undo);
        crate::serialize::write_compact_size(
            &mut too_many_undo,
            crate::transaction::TX_OUTPUTS_COUNT_MAX + 1,
        );
        assert_eq!(
            forest.add_block(&b2, &too_many_undo),
            Err(super::LiveForestError::UndoTooManyCoins {
                count: crate::transaction::TX_OUTPUTS_COUNT_MAX + 1,
                max: crate::transaction::TX_OUTPUTS_COUNT_MAX,
            })
        );
        assert_unchanged(&forest);

        let mut exact_max_undo = Vec::new();
        crate::utxo::UNDO_FORMAT_VERSION.encode(&mut exact_max_undo);
        h2.encode(&mut exact_max_undo);
        crate::serialize::write_compact_size(
            &mut exact_max_undo,
            crate::transaction::TX_OUTPUTS_COUNT_MAX,
        );
        assert_eq!(
            forest.add_block(&b2, &exact_max_undo),
            Err(super::LiveForestError::UndoDecode(
                crate::serialize::Error::UnexpectedEnd
            ))
        );
        assert_unchanged(&forest);

        let exact_max_script = vec![0x51; crate::script::SCRIPT_SIZE_MAX];
        let exact_max_script_undo = encode_raw_undo(
            crate::utxo::UNDO_FORMAT_VERSION,
            h2,
            &[RawUndoCoin {
                outpoint: op0,
                height: 1,
                is_coinbase: 1,
                out_num: 0,
                value: 5_000_000_000,
                script_pubkey: exact_max_script,
            }],
            &[],
        );
        assert!(matches!(
            forest.add_block(&b2, &exact_max_script_undo),
            Err(super::LiveForestError::MissingLeaf(_))
        ));
        assert_unchanged(&forest);

        let over_max_script_undo = encode_raw_undo(
            crate::utxo::UNDO_FORMAT_VERSION,
            h2,
            &[RawUndoCoin {
                outpoint: op0,
                height: 1,
                is_coinbase: 1,
                out_num: 0,
                value: 5_000_000_000,
                script_pubkey: vec![0x51; crate::script::SCRIPT_SIZE_MAX + 2],
            }],
            &[],
        );
        assert_eq!(
            forest.add_block(&b2, &over_max_script_undo),
            Err(super::LiveForestError::UndoInvalidScript)
        );
        assert_unchanged(&forest);

        assert_eq!(
            super::validate_next_height((super::COIN_HEIGHT_MAX - 1) as usize),
            Ok(std::num::NonZeroU32::new(super::COIN_HEIGHT_MAX).unwrap())
        );
        assert_eq!(
            super::validate_next_height(super::COIN_HEIGHT_MAX as usize),
            Err(super::LiveForestError::HeightOverflow)
        );
        assert_eq!(
            super::validate_next_height(super::COIN_HEIGHT_MAX as usize + 1),
            Err(super::LiveForestError::HeightOverflow)
        );

        assert_eq!(
            super::validate_delete_count(crate::utreexo::PROOF_TARGETS_MAX, 0),
            Ok(crate::utreexo::PROOF_TARGETS_MAX)
        );
        assert_eq!(
            super::validate_delete_count(crate::utreexo::PROOF_TARGETS_MAX, 2),
            Err(super::LiveForestError::Utreexo(
                crate::utreexo::Error::TooManyTargets {
                    count: crate::utreexo::PROOF_TARGETS_MAX + 2,
                    max: crate::utreexo::PROOF_TARGETS_MAX,
                }
            ))
        );

        let dummy_regular = make_tx(
            vec![op0.outpoint()],
            vec![crate::transaction::TxOut {
                value: 1,
                script_pubkey: vec![0x51],
            }],
            2,
        );
        let exact_max_txs_block = crate::block::Block {
            header: crate::block::BlockHeader {
                version: 4,
                prev: h1,
                merkle_root: [0u8; 32],
                time: 200,
                bits: 0x207f_ffff,
                nonce: 10,
            },
            transactions: Some(crate::block::Transactions {
                first: cb2.clone(),
                rest: vec![dummy_regular.clone(); crate::block::BLOCK_TRANSACTIONS_COUNT_MAX - 1],
            }),
        };
        assert_eq!(
            forest.add_block(&exact_max_txs_block, &[]),
            Err(super::LiveForestError::UndoDecode(
                crate::serialize::Error::UnexpectedEnd
            ))
        );
        let over_max_txs_block = crate::block::Block {
            header: exact_max_txs_block.header,
            transactions: Some(crate::block::Transactions {
                first: cb2.clone(),
                rest: vec![dummy_regular; crate::block::BLOCK_TRANSACTIONS_COUNT_MAX + 1],
            }),
        };
        assert_eq!(
            forest.add_block(&over_max_txs_block, &[]),
            Err(super::LiveForestError::TooManyTransactions {
                count: crate::block::BLOCK_TRANSACTIONS_COUNT_MAX + 2,
                max: crate::block::BLOCK_TRANSACTIONS_COUNT_MAX,
            })
        );

        let mut exact_cb_outs = vec![
            crate::transaction::TxOut {
                value: 1,
                script_pubkey: vec![crate::script::OP_RETURN],
            };
            crate::transaction::TX_OUTPUTS_COUNT_MAX
        ];
        exact_cb_outs[0].value = -1;
        let exact_cb_out_block = crate::block::Block {
            header: exact_max_txs_block.header,
            transactions: Some(crate::block::Transactions {
                first: make_coinbase(2, exact_cb_outs, 2),
                rest: Vec::new(),
            }),
        };
        let exact_cb_undo = encode_raw_undo(
            crate::utxo::UNDO_FORMAT_VERSION,
            exact_cb_out_block.header.hash(),
            &[],
            &[],
        );
        assert_eq!(
            forest.add_block(&exact_cb_out_block, &exact_cb_undo),
            Err(super::LiveForestError::InvalidOutputAmount(-1))
        );
        let over_cb_outs = vec![
            crate::transaction::TxOut {
                value: 1,
                script_pubkey: vec![crate::script::OP_RETURN],
            };
            crate::transaction::TX_OUTPUTS_COUNT_MAX + 2
        ];
        let over_cb_out_block = crate::block::Block {
            header: exact_max_txs_block.header,
            transactions: Some(crate::block::Transactions {
                first: make_coinbase(2, over_cb_outs, 2),
                rest: Vec::new(),
            }),
        };
        let over_cb_undo = encode_raw_undo(
            crate::utxo::UNDO_FORMAT_VERSION,
            over_cb_out_block.header.hash(),
            &[],
            &[],
        );
        assert_eq!(
            forest.add_block(&over_cb_out_block, &over_cb_undo),
            Err(super::LiveForestError::TooManyOutputs {
                count: crate::transaction::TX_OUTPUTS_COUNT_MAX + 2,
                max: crate::transaction::TX_OUTPUTS_COUNT_MAX,
            })
        );

        let null_outpoint = crate::transaction::OutPoint {
            txid: hash_with_byte(0),
            vout: u32::MAX,
        };
        let exact_reg_in_tx = make_tx(
            vec![null_outpoint; crate::transaction::TX_INPUTS_COUNT_MAX],
            vec![crate::transaction::TxOut {
                value: 1,
                script_pubkey: vec![crate::script::OP_RETURN],
            }],
            2,
        );
        let exact_reg_in_block = crate::block::Block {
            header: exact_max_txs_block.header,
            transactions: Some(crate::block::Transactions {
                first: cb2.clone(),
                rest: vec![exact_reg_in_tx],
            }),
        };
        let exact_reg_in_undo = encode_raw_undo(
            crate::utxo::UNDO_FORMAT_VERSION,
            exact_reg_in_block.header.hash(),
            &[],
            &[],
        );
        assert_eq!(
            forest.add_block(&exact_reg_in_block, &exact_reg_in_undo),
            Err(super::LiveForestError::NullInputOutPoint)
        );
        let over_reg_in_tx = make_tx(
            vec![null_outpoint; crate::transaction::TX_INPUTS_COUNT_MAX + 2],
            vec![crate::transaction::TxOut {
                value: 1,
                script_pubkey: vec![crate::script::OP_RETURN],
            }],
            2,
        );
        let over_reg_in_block = crate::block::Block {
            header: exact_max_txs_block.header,
            transactions: Some(crate::block::Transactions {
                first: cb2.clone(),
                rest: vec![over_reg_in_tx],
            }),
        };
        let over_reg_in_undo = encode_raw_undo(
            crate::utxo::UNDO_FORMAT_VERSION,
            over_reg_in_block.header.hash(),
            &[],
            &[],
        );
        assert_eq!(
            forest.add_block(&over_reg_in_block, &over_reg_in_undo),
            Err(super::LiveForestError::TooManyInputs {
                count: crate::transaction::TX_INPUTS_COUNT_MAX + 2,
                max: crate::transaction::TX_INPUTS_COUNT_MAX,
            })
        );

        let exact_reg_out_tx = make_tx(
            vec![null_outpoint],
            vec![
                crate::transaction::TxOut {
                    value: 1,
                    script_pubkey: vec![crate::script::OP_RETURN],
                };
                crate::transaction::TX_OUTPUTS_COUNT_MAX - 1
            ],
            2,
        );
        let exact_reg_out_block = crate::block::Block {
            header: exact_max_txs_block.header,
            transactions: Some(crate::block::Transactions {
                first: cb2.clone(),
                rest: vec![exact_reg_out_tx],
            }),
        };
        let exact_reg_out_undo = encode_raw_undo(
            crate::utxo::UNDO_FORMAT_VERSION,
            exact_reg_out_block.header.hash(),
            &[],
            &[],
        );
        assert_eq!(
            forest.add_block(&exact_reg_out_block, &exact_reg_out_undo),
            Err(super::LiveForestError::NullInputOutPoint)
        );
        let over_reg_out_tx = make_tx(
            vec![null_outpoint],
            vec![
                crate::transaction::TxOut {
                    value: 1,
                    script_pubkey: vec![crate::script::OP_RETURN],
                };
                crate::transaction::TX_OUTPUTS_COUNT_MAX + 1
            ],
            2,
        );
        let over_reg_out_block = crate::block::Block {
            header: exact_max_txs_block.header,
            transactions: Some(crate::block::Transactions {
                first: cb2.clone(),
                rest: vec![over_reg_out_tx],
            }),
        };
        let over_reg_out_undo = encode_raw_undo(
            crate::utxo::UNDO_FORMAT_VERSION,
            over_reg_out_block.header.hash(),
            &[],
            &[],
        );
        assert_eq!(
            forest.add_block(&over_reg_out_block, &over_reg_out_undo),
            Err(super::LiveForestError::TooManyOutputs {
                count: crate::transaction::TX_OUTPUTS_COUNT_MAX + 2,
                max: crate::transaction::TX_OUTPUTS_COUNT_MAX,
            })
        );

        let half_in_count = crate::transaction::TX_INPUTS_COUNT_MAX / 2 + 1;
        let half_in_tx_a = make_tx(
            vec![op0.outpoint()],
            vec![crate::transaction::TxOut {
                value: 1,
                script_pubkey: p2wpkh_script(0x31),
            }],
            20,
        );
        let half_in_op =
            crate::transaction::NonNullOutPoint::from_txid_vout(half_in_tx_a.txid(), 0);
        let half_in_tx_b = make_tx(
            vec![half_in_op.outpoint(); half_in_count],
            vec![crate::transaction::TxOut {
                value: 1,
                script_pubkey: vec![crate::script::OP_RETURN],
            }],
            21,
        );
        let half_in_tx_c = make_tx(
            vec![null_outpoint; half_in_count],
            vec![crate::transaction::TxOut {
                value: 1,
                script_pubkey: vec![crate::script::OP_RETURN],
            }],
            22,
        );
        let cum_in_block = make_block(
            h1,
            200,
            0x207f_ffff,
            20,
            cb2.clone(),
            vec![half_in_tx_a, half_in_tx_b, half_in_tx_c],
        );
        let cum_in_undo = encode_raw_undo(
            crate::utxo::UNDO_FORMAT_VERSION,
            cum_in_block.header.hash(),
            &[RawUndoCoin {
                outpoint: op0,
                height: 1,
                is_coinbase: 1,
                out_num: 0,
                value: 5_000_000_000,
                script_pubkey: p2wpkh_script(0x10),
            }],
            &[],
        );
        assert_eq!(
            forest.add_block(&cum_in_block, &cum_in_undo),
            Err(super::LiveForestError::DuplicateInput(half_in_op))
        );
        assert_unchanged(&forest);

        let tx_spend_op0_for_cum = make_tx(
            vec![op0.outpoint()],
            vec![crate::transaction::TxOut {
                value: 1,
                script_pubkey: p2wpkh_script(0x32),
            }],
            23,
        );
        let cum_in_tx_1 = make_tx(
            vec![
                crate::transaction::NonNullOutPoint::from_txid_vout(tx_spend_op0_for_cum.txid(), 0)
                    .outpoint(),
            ],
            vec![crate::transaction::TxOut {
                value: 1,
                script_pubkey: vec![crate::script::OP_RETURN],
            }],
            24,
        );
        let cum_in_tx_2 = make_tx(
            vec![null_outpoint; crate::transaction::TX_INPUTS_COUNT_MAX - 1],
            vec![crate::transaction::TxOut {
                value: 1,
                script_pubkey: vec![crate::script::OP_RETURN],
            }],
            25,
        );
        let cum_in_over_block = make_block(
            h1,
            200,
            0x207f_ffff,
            21,
            cb2.clone(),
            vec![tx_spend_op0_for_cum, cum_in_tx_1, cum_in_tx_2],
        );
        let cum_in_over_undo = encode_raw_undo(
            crate::utxo::UNDO_FORMAT_VERSION,
            cum_in_over_block.header.hash(),
            &[RawUndoCoin {
                outpoint: op0,
                height: 1,
                is_coinbase: 1,
                out_num: 0,
                value: 5_000_000_000,
                script_pubkey: p2wpkh_script(0x10),
            }],
            &[],
        );
        assert_eq!(
            forest.add_block(&cum_in_over_block, &cum_in_over_undo),
            Err(super::LiveForestError::TooManyInputs {
                count: crate::transaction::TX_INPUTS_COUNT_MAX + 1,
                max: crate::transaction::TX_INPUTS_COUNT_MAX,
            })
        );
        assert_unchanged(&forest);

        let half_out_count = crate::transaction::TX_OUTPUTS_COUNT_MAX / 2 + 1;
        let cum_out_tx_1 = make_tx(
            vec![op0.outpoint()],
            vec![
                crate::transaction::TxOut {
                    value: 1,
                    script_pubkey: vec![crate::script::OP_RETURN],
                };
                half_out_count
            ],
            26,
        );
        let cum_out_tx_2 = make_tx(
            vec![null_outpoint],
            vec![
                crate::transaction::TxOut {
                    value: 1,
                    script_pubkey: vec![crate::script::OP_RETURN],
                };
                half_out_count
            ],
            27,
        );
        let cum_out_over_block = make_block(
            h1,
            200,
            0x207f_ffff,
            22,
            cb2,
            vec![cum_out_tx_1, cum_out_tx_2],
        );
        let cum_out_over_undo = encode_raw_undo(
            crate::utxo::UNDO_FORMAT_VERSION,
            cum_out_over_block.header.hash(),
            &[RawUndoCoin {
                outpoint: op0,
                height: 1,
                is_coinbase: 1,
                out_num: 0,
                value: 5_000_000_000,
                script_pubkey: p2wpkh_script(0x10),
            }],
            &[],
        );
        assert_eq!(
            forest.add_block(&cum_out_over_block, &cum_out_over_undo),
            Err(super::LiveForestError::TooManyOutputs {
                count: 1 + 2 * half_out_count,
                max: crate::transaction::TX_OUTPUTS_COUNT_MAX,
            })
        );
        assert_unchanged(&forest);

        assert_eq!(super::expected_nodes_len(0), Ok(0));
        assert_eq!(super::expected_nodes_len(1), Ok(1));
        assert_eq!(
            super::expected_nodes_len(crate::utreexo::LEAVES_MAX),
            Err(super::LiveForestError::ForestAllocationOverflow)
        );
        let max_fitting_rows = u8::try_from(usize::BITS - 1 - 5 - 1).unwrap();
        assert!(super::expected_nodes_len(1u64 << max_fitting_rows).is_ok());
        assert_eq!(
            super::expected_nodes_len((1u64 << max_fitting_rows) + 1),
            Err(super::LiveForestError::ForestAllocationOverflow)
        );

        let errors: Vec<super::LiveForestError> = vec![
            super::LiveForestError::PrevBlockMismatch {
                expected: h1,
                got: h2,
            },
            super::LiveForestError::MissingTransactions,
            super::LiveForestError::TooManyTransactions { count: 2, max: 1 },
            super::LiveForestError::TooManyInputs { count: 2, max: 1 },
            super::LiveForestError::TooManyOutputs { count: 2, max: 1 },
            super::LiveForestError::HeightOverflow,
            super::LiveForestError::UndoDecode(crate::serialize::Error::UnexpectedEnd),
            super::LiveForestError::UnknownUndoVersion(99),
            super::LiveForestError::UndoBlockHashMismatch,
            super::LiveForestError::UndoTooManyCoins { count: 2, max: 1 },
            super::LiveForestError::UndoNullOutPoint,
            super::LiveForestError::UndoInvalidHeight {
                coin_height: 2,
                block_height: 2,
            },
            super::LiveForestError::UndoInvalidCoinbaseFlag(3),
            super::LiveForestError::UndoInvalidAmount(-1),
            super::LiveForestError::UndoInvalidScript,
            super::LiveForestError::UndoUnsortedOrDuplicateOutPoint,
            super::LiveForestError::UndoTrailingData,
            super::LiveForestError::UndoOverwrittenMismatch(op0),
            super::LiveForestError::UndoExtraSpentCoin,
            super::LiveForestError::NullInputOutPoint,
            super::LiveForestError::DuplicateInput(op0),
            super::LiveForestError::DuplicateCreatedOutPoint(op0),
            super::LiveForestError::MissingUndoCoin(op0),
            super::LiveForestError::InvalidOutputAmount(-1),
            super::LiveForestError::ZeroLeafHash,
            super::LiveForestError::MissingLeaf([1u8; 32]),
            super::LiveForestError::NoBlockToUndo,
            super::LiveForestError::ForestAllocationOverflow,
            super::LiveForestError::Utreexo(crate::utreexo::Error::InvalidProof),
            super::LiveForestError::Bridge(
                crate::utreexo_bridge::BridgeError::InvalidTargetPosition(9),
            ),
        ];
        for error in errors {
            assert!(!error.to_string().is_empty());
        }
    }

    #[test]
    fn property_random_add_undo_prove_matches_fresh_build_and_stump() {
        let mut rng = SplitMix64::new(0x0241_0216_0123_4567);
        for _ in 0..64 {
            let mut bytes = vec![0u8; 512];
            for chunk in bytes.chunks_mut(8) {
                let word = rng.next_u64().to_le_bytes();
                chunk.copy_from_slice(&word[..chunk.len()]);
            }
            super::fuzz::utreexo_forest(&bytes);
        }

        let corpus_dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("fuzz")
            .join("corpus")
            .join("utreexo_forest");
        for entry in std::fs::read_dir(&corpus_dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_file() {
                let seed = std::fs::read(&path).unwrap();
                super::fuzz::utreexo_forest(&seed);
            }
        }
    }
}
