use crate::serialize::{Decode, Encode};

pub(crate) const UNDO_FORMAT_VERSION: u32 = 3;

pub(crate) const LEGACY_V2_UNDO_FORMAT_VERSION: u32 = 2;

pub(crate) const UNDO_RAW_SIZE_MIN: u32 = 38;

pub(crate) const COIN_HEIGHT_MAX: u32 = u32::MAX >> 1;

const OUTPOINT_SIZE: usize = 32 + size_of::<u32>();

const COIN_ENCODED_SIZE_MIN: usize = 1 + crate::utxo_forest::OUT_NUM_BYTES + 1 + 1;

const _: () = assert!(usize::BITS >= u32::BITS);
const _: () = assert!(UNDO_RAW_SIZE_MIN as usize == size_of::<u32>() + 32 + 1 + 1);
const _: () = assert!(COIN_HEIGHT_MAX == 0x7fff_ffff);
const _: () = assert!(OUTPOINT_SIZE == 36);
const _: () = assert!(COIN_ENCODED_SIZE_MIN == 8);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum UndoError {
    MissingTransactions,
    UnknownVersion(u32),
    BlockHashMismatch,
    Decode(crate::serialize::Error),
    Compression(crate::coin_compression::CompressionError),
    SpentCountMismatch { expected: usize, found: usize },
    SpentOutPointMismatch,
    TooManyOverwritten { count: usize, max: usize },
    NullOutPoint,
    UnsortedOrDuplicateOutPoint,
    CoinCodeTooLarge(u64),
    InvalidHeight { coin: u32, block: u32 },
    InvalidCoinbaseFlag(u8),
    InvalidAmount(crate::transaction::TransactionError),
    UnspendableScript,
    TrailingData,
}

impl std::fmt::Display for UndoError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            UndoError::MissingTransactions => write!(f, "the block has no transactions"),
            UndoError::UnknownVersion(version) => {
                write!(f, "undo format version {version} is unknown")
            }
            UndoError::BlockHashMismatch => write!(f, "undo block hash does not match the block"),
            UndoError::Decode(error) => write!(f, "invalid undo encoding: {error}"),
            UndoError::Compression(error) => write!(f, "invalid compressed undo coin: {error}"),
            UndoError::SpentCountMismatch { expected, found } => {
                write!(
                    f,
                    "undo has {found} spent coins, but the block spends {expected}"
                )
            }
            UndoError::SpentOutPointMismatch => {
                write!(f, "undo has a spent coin that the block does not spend")
            }
            UndoError::TooManyOverwritten { count, max } => {
                write!(f, "undo has {count} overwritten coins, more than {max}")
            }
            UndoError::NullOutPoint => write!(f, "undo coin has a null outpoint"),
            UndoError::UnsortedOrDuplicateOutPoint => {
                write!(
                    f,
                    "overwritten undo coins are not in strictly ascending outpoint order"
                )
            }
            UndoError::CoinCodeTooLarge(code) => {
                write!(f, "undo coin code {code} is above {}", u32::MAX)
            }
            UndoError::InvalidHeight { coin, block } => {
                write!(
                    f,
                    "undo coin height {coin} is not above zero and below the block height {block}"
                )
            }
            UndoError::InvalidCoinbaseFlag(flag) => {
                write!(f, "undo coin has invalid coinbase flag {flag}")
            }
            UndoError::InvalidAmount(error) => write!(f, "undo coin has invalid amount: {error}"),
            UndoError::UnspendableScript => write!(f, "undo coin has an unspendable script"),
            UndoError::TrailingData => write!(f, "undo record has trailing bytes"),
        }
    }
}

impl std::error::Error for UndoError {}

impl From<crate::serialize::Error> for UndoError {
    fn from(error: crate::serialize::Error) -> UndoError {
        UndoError::Decode(error)
    }
}

impl From<crate::coin_compression::CompressionError> for UndoError {
    fn from(error: crate::coin_compression::CompressionError) -> UndoError {
        UndoError::Compression(error)
    }
}

pub(crate) type UndoCoin = (
    crate::transaction::NonNullOutPoint,
    crate::utxo_forest::ForestCoin,
);

pub(crate) type UndoCoins = Vec<UndoCoin>;

#[derive(Debug, PartialEq, Eq)]
pub(crate) struct DecodedUndo {
    block_hash: bitcoin_hashes::sha256d::Hash,
    pub(crate) spent: UndoCoins,
    pub(crate) overwritten: UndoCoins,
}

impl DecodedUndo {
    pub(crate) fn block_hash(&self) -> bitcoin_hashes::sha256d::Hash {
        self.block_hash
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct BlockSpends {
    block_hash: bitcoin_hashes::sha256d::Hash,
    block_height: std::num::NonZeroU32,
    outpoints: Vec<crate::transaction::NonNullOutPoint>,
}

#[derive(Default)]
struct SpendScan {
    created_txids: std::collections::HashSet<bitcoin_hashes::sha256d::Hash>,
    outpoints: Vec<crate::transaction::NonNullOutPoint>,
}

impl SpendScan {
    fn create(&mut self, txid: bitcoin_hashes::sha256d::Hash) {
        self.created_txids.insert(txid);
    }

    fn spend(&mut self, outpoint: crate::transaction::NonNullOutPoint) {
        if !self.created_txids.contains(&outpoint.outpoint().txid) {
            self.outpoints.push(outpoint);
        }
    }
}

pub(crate) struct UncheckedSpendScan {
    scan: SpendScan,
    has_null_outpoint: bool,
}

impl UncheckedSpendScan {
    pub(crate) fn with_capacity(tx_count: usize) -> Self {
        Self {
            scan: SpendScan {
                created_txids: std::collections::HashSet::with_capacity(tx_count),
                outpoints: Vec::new(),
            },
            has_null_outpoint: false,
        }
    }

    fn is_in_coinbase(&self) -> bool {
        self.scan.created_txids.is_empty()
    }

    pub(crate) fn spend(&mut self, outpoint: crate::transaction::OutPoint) {
        if self.is_in_coinbase() {
            return;
        }
        match crate::transaction::NonNullOutPoint::new(outpoint) {
            Some(outpoint) => self.scan.spend(outpoint),
            None => self.has_null_outpoint = true,
        }
    }

    pub(crate) fn create(&mut self, txid: bitcoin_hashes::sha256d::Hash) {
        self.scan.create(txid);
    }

    pub(crate) fn finish(
        self,
        block_hash: bitcoin_hashes::sha256d::Hash,
        block_height: std::num::NonZeroU32,
    ) -> Result<BlockSpends, UndoError> {
        assert!(!self.is_in_coinbase());
        if self.has_null_outpoint {
            return Err(UndoError::NullOutPoint);
        }
        Ok(BlockSpends {
            block_hash,
            block_height,
            outpoints: self.scan.outpoints,
        })
    }
}

impl BlockSpends {
    pub(crate) fn from_checked(block: &crate::block::CheckedBlock) -> Option<BlockSpends> {
        let position = block.position();
        let mut scan = SpendScan::default();
        scan.create(block.coinbase().txid());
        for transaction in block.rest() {
            for input in transaction.inputs() {
                scan.spend(input.previous_output());
            }
            scan.create(transaction.txid());
        }
        Some(BlockSpends {
            block_hash: position.hash(),
            block_height: position.height().try_into().ok()?,
            outpoints: scan.outpoints,
        })
    }

    pub(crate) fn from_block(
        block_height: std::num::NonZeroU32,
        block: &crate::block::Block,
    ) -> Result<BlockSpends, UndoError> {
        let transactions = block
            .transactions
            .as_ref()
            .ok_or(UndoError::MissingTransactions)?;
        let mut scan = UncheckedSpendScan::with_capacity(transactions.len());
        for transaction in transactions.iter() {
            for input in transaction.inputs() {
                scan.spend(input.previous_output);
            }
            scan.create(transaction.txid());
        }
        scan.finish(block.header.hash(), block_height)
    }
}

fn encode_coin(out: &mut Vec<u8>, coin: &crate::utxo_forest::ForestCoin) {
    let height = coin.height().get();
    assert!(height <= COIN_HEIGHT_MAX);
    let code = (height << 1) + u32::from(coin.is_coinbase());
    crate::coin_compression::encode_varint(out, u64::from(code));
    coin.out_num().to_le_bytes().encode(out);
    let amount = u64::try_from(coin.value().satoshis()).expect("an amount is not negative");
    crate::coin_compression::encode_varint(
        out,
        crate::coin_compression::compress_amount(amount).expect("an amount is in the money range"),
    );
    crate::coin_compression::compress_script(coin.script_pubkey().as_slice(), out)
        .expect("a spendable script is in the size limit");
}

pub(crate) fn encode_undo(
    block_hash: bitcoin_hashes::sha256d::Hash,
    spent_in_block_order: &[UndoCoin],
    overwritten: &[UndoCoin],
) -> Vec<u8> {
    assert!(spent_in_block_order.len() <= crate::transaction::TX_INPUTS_COUNT_MAX);
    assert!(overwritten.len() <= crate::transaction::TX_OUTPUTS_COUNT_MAX);
    assert!(overwritten.is_sorted_by(|(lhs, _), (rhs, _)| lhs < rhs));
    let mut out = Vec::new();
    UNDO_FORMAT_VERSION.encode(&mut out);
    block_hash.encode(&mut out);
    crate::serialize::write_compact_size(&mut out, spent_in_block_order.len());
    for (_, coin) in spent_in_block_order {
        encode_coin(&mut out, coin);
    }
    crate::serialize::write_compact_size(&mut out, overwritten.len());
    for (outpoint, coin) in overwritten {
        outpoint.encode(&mut out);
        encode_coin(&mut out, coin);
    }
    assert!(out.len() >= UNDO_RAW_SIZE_MIN as usize);
    out
}

#[derive(Clone, Copy)]
enum CoinFormat {
    V2,
    V3,
}

impl CoinFormat {
    fn decode_coin(
        self,
        input: &mut &[u8],
        block_height: std::num::NonZeroU32,
    ) -> Result<crate::utxo_forest::ForestCoin, UndoError> {
        match self {
            CoinFormat::V2 => decode_coin_v2(input, block_height),
            CoinFormat::V3 => decode_coin_v3(input, block_height),
        }
    }
}

fn coin_height(
    height: u32,
    block_height: std::num::NonZeroU32,
) -> Result<std::num::NonZeroU32, UndoError> {
    std::num::NonZeroU32::new(height)
        .filter(|&height| height < block_height)
        .ok_or(UndoError::InvalidHeight {
            coin: height,
            block: block_height.get(),
        })
}

fn decode_coin_v2(
    input: &mut &[u8],
    block_height: std::num::NonZeroU32,
) -> Result<crate::utxo_forest::ForestCoin, UndoError> {
    let height = coin_height(u32::decode(input)?, block_height)?;
    let is_coinbase = match u8::decode(input)? {
        0 => false,
        1 => true,
        flag => return Err(UndoError::InvalidCoinbaseFlag(flag)),
    };
    let out_num = crate::utxo_forest::OutNum::from_le_bytes(Decode::decode(input)?);
    let value = crate::transaction::Amount::from_satoshis(i64::decode(input)?)
        .map_err(UndoError::InvalidAmount)?;
    let script = crate::serialize::read_limited_string(input, crate::script::SCRIPT_SIZE_MAX)?;
    let script_pubkey = crate::transaction::SpendableScript::new(script)
        .map_err(|_| UndoError::UnspendableScript)?;
    Ok(crate::utxo_forest::ForestCoin::new(
        value,
        script_pubkey,
        height,
        is_coinbase,
        out_num,
    ))
}

fn decode_coin_v3(
    input: &mut &[u8],
    block_height: std::num::NonZeroU32,
) -> Result<crate::utxo_forest::ForestCoin, UndoError> {
    let code = crate::coin_compression::decode_varint(input)?;
    let code = u32::try_from(code).map_err(|_| UndoError::CoinCodeTooLarge(code))?;
    let height = coin_height(code >> 1, block_height)?;
    let is_coinbase = code & 1 == 1;
    let out_num = crate::utxo_forest::OutNum::from_le_bytes(Decode::decode(input)?);
    let amount =
        crate::coin_compression::decompress_amount(crate::coin_compression::decode_varint(input)?)?;
    let value = i64::try_from(amount)
        .map_err(|_| crate::transaction::TransactionError::OutputTooLarge)
        .and_then(crate::transaction::Amount::from_satoshis)
        .map_err(UndoError::InvalidAmount)?;
    let script_pubkey = crate::transaction::SpendableScript::new(
        crate::coin_compression::decompress_script(input)?,
    )
    .map_err(|_| UndoError::UnspendableScript)?;
    Ok(crate::utxo_forest::ForestCoin::new(
        value,
        script_pubkey,
        height,
        is_coinbase,
        out_num,
    ))
}

fn decode_outpoint(input: &mut &[u8]) -> Result<crate::transaction::NonNullOutPoint, UndoError> {
    crate::transaction::NonNullOutPoint::new(crate::transaction::OutPoint::decode(input)?)
        .ok_or(UndoError::NullOutPoint)
}

fn decode_spent_v2(input: &mut &[u8], spends: &BlockSpends) -> Result<UndoCoins, UndoError> {
    let mut stored_order: Vec<usize> = (0..spends.outpoints.len()).collect();
    stored_order.sort_unstable_by_key(|&index| spends.outpoints[index]);
    let mut coins = Vec::with_capacity(stored_order.len());
    for index in stored_order {
        let outpoint = decode_outpoint(input)?;
        if outpoint != spends.outpoints[index] {
            return Err(UndoError::SpentOutPointMismatch);
        }
        let coin = decode_coin_v2(input, spends.block_height)?;
        coins.push((index, (outpoint, coin)));
    }
    coins.sort_unstable_by_key(|&(index, _)| index);
    Ok(coins.into_iter().map(|(_, coin)| coin).collect())
}

fn decode_spent_v3(input: &mut &[u8], spends: &BlockSpends) -> Result<UndoCoins, UndoError> {
    spends
        .outpoints
        .iter()
        .map(|&outpoint| {
            let coin = decode_coin_v3(input, spends.block_height)?;
            Ok((outpoint, coin))
        })
        .collect()
}

fn decode_overwritten(
    input: &mut &[u8],
    format: CoinFormat,
    block_height: std::num::NonZeroU32,
) -> Result<UndoCoins, UndoError> {
    let count = crate::serialize::read_compact_size(input)?;
    if count > crate::transaction::TX_OUTPUTS_COUNT_MAX {
        return Err(UndoError::TooManyOverwritten {
            count,
            max: crate::transaction::TX_OUTPUTS_COUNT_MAX,
        });
    }
    let mut coins: UndoCoins =
        Vec::with_capacity(count.min(input.len() / (OUTPOINT_SIZE + COIN_ENCODED_SIZE_MIN)));
    for _ in 0..count {
        let outpoint = decode_outpoint(input)?;
        if coins
            .last()
            .is_some_and(|&(previous, _)| outpoint <= previous)
        {
            return Err(UndoError::UnsortedOrDuplicateOutPoint);
        }
        coins.push((outpoint, format.decode_coin(input, block_height)?));
    }
    Ok(coins)
}

pub(crate) fn decode_undo(spends: &BlockSpends, raw_undo: &[u8]) -> Result<DecodedUndo, UndoError> {
    let mut input = raw_undo;
    let format = match u32::decode(&mut input)? {
        LEGACY_V2_UNDO_FORMAT_VERSION => CoinFormat::V2,
        UNDO_FORMAT_VERSION => CoinFormat::V3,
        version => return Err(UndoError::UnknownVersion(version)),
    };
    let block_hash = bitcoin_hashes::sha256d::Hash::decode(&mut input)?;
    if block_hash != spends.block_hash {
        return Err(UndoError::BlockHashMismatch);
    }
    let spent_count = crate::serialize::read_compact_size(&mut input)?;
    if spent_count != spends.outpoints.len() {
        return Err(UndoError::SpentCountMismatch {
            expected: spends.outpoints.len(),
            found: spent_count,
        });
    }
    let spent = match format {
        CoinFormat::V2 => decode_spent_v2(&mut input, spends)?,
        CoinFormat::V3 => decode_spent_v3(&mut input, spends)?,
    };
    let overwritten = decode_overwritten(&mut input, format, spends.block_height)?;
    if !input.is_empty() {
        return Err(UndoError::TrailingData);
    }
    assert_eq!(block_hash, spends.block_hash);
    assert_eq!(spent.len(), spent_count);
    Ok(DecodedUndo {
        block_hash,
        spent,
        overwritten,
    })
}

#[cfg(any(test, fuzzing))]
#[cfg_attr(false, mutants::skip)]
pub(crate) mod test_support {
    use crate::serialize::Encode;

    fn encode_coins_v2(out: &mut Vec<u8>, coins: &[super::UndoCoin]) {
        let mut sorted: Vec<&super::UndoCoin> = coins.iter().collect();
        sorted.sort_unstable_by_key(|(outpoint, _)| *outpoint);
        crate::serialize::write_compact_size(out, sorted.len());
        for (outpoint, coin) in sorted {
            outpoint.encode(out);
            coin.height().get().encode(out);
            u8::from(coin.is_coinbase()).encode(out);
            coin.out_num().to_le_bytes().encode(out);
            coin.value().satoshis().encode(out);
            coin.script_pubkey().encode(out);
        }
    }

    pub(crate) fn encode_undo_v2(
        block_hash: bitcoin_hashes::sha256d::Hash,
        spent: &[super::UndoCoin],
        overwritten: &[super::UndoCoin],
    ) -> Vec<u8> {
        let mut out = Vec::new();
        super::LEGACY_V2_UNDO_FORMAT_VERSION.encode(&mut out);
        block_hash.encode(&mut out);
        encode_coins_v2(&mut out, spent);
        encode_coins_v2(&mut out, overwritten);
        out
    }

    pub(crate) fn check_decoded_undo_encodes_back(
        spends: &super::BlockSpends,
        raw_undo: &[u8],
    ) -> bool {
        let Ok(decoded) = super::decode_undo(spends, raw_undo) else {
            return false;
        };
        let encode = if raw_undo.starts_with(&super::UNDO_FORMAT_VERSION.to_le_bytes()) {
            super::encode_undo
        } else {
            encode_undo_v2
        };
        assert_eq!(
            encode(spends.block_hash, &decoded.spent, &decoded.overwritten),
            raw_undo
        );
        true
    }
}

#[cfg(test)]
mod tests {
    use crate::serialize::Encode;

    const HASH_START: usize = size_of::<u32>();

    const COINS_START: usize = HASH_START + 32;

    fn hash(byte: u8) -> bitcoin_hashes::sha256d::Hash {
        bitcoin_hashes::sha256d::Hash::from_byte_array([byte; 32])
    }

    fn outpoint(byte: u8, vout: u32) -> crate::transaction::NonNullOutPoint {
        crate::transaction::NonNullOutPoint::from_txid_vout(hash(byte), vout)
    }

    fn height(height: u32) -> std::num::NonZeroU32 {
        std::num::NonZeroU32::new(height).unwrap()
    }

    fn coin(
        coin_height: u32,
        is_coinbase: bool,
        out_num: u64,
        satoshis: i64,
        script_pubkey: Vec<u8>,
    ) -> crate::utxo_forest::ForestCoin {
        crate::utxo_forest::ForestCoin::new(
            crate::transaction::Amount::from_satoshis(satoshis).unwrap(),
            crate::transaction::SpendableScript::new(script_pubkey).unwrap(),
            height(coin_height),
            is_coinbase,
            crate::utxo_forest::OutNum::new(out_num).unwrap(),
        )
    }

    fn transaction(
        previous_outputs: &[crate::transaction::OutPoint],
        lock_time: u32,
    ) -> crate::transaction::Transaction {
        crate::transaction::Transaction::new(
            2,
            previous_outputs
                .iter()
                .map(|&previous_output| crate::transaction::TxIn {
                    previous_output,
                    script_sig: vec![0x51, 0x51],
                    sequence: u32::MAX,
                    witness: crate::transaction::Witness::default(),
                })
                .collect(),
            vec![
                crate::transaction::TxOut {
                    value: 1,
                    script_pubkey: vec![0x51],
                };
                2
            ],
            lock_time,
        )
        .unwrap()
    }

    fn block(rest: Vec<crate::transaction::Transaction>) -> crate::block::Block {
        crate::block::Block {
            header: crate::block::BlockHeader {
                version: 4,
                prev: hash(0x01),
                merkle_root: [0x02; 32],
                time: 1_700_000_000,
                bits: 0x207f_ffff,
                nonce: 0,
            },
            transactions: Some(crate::block::Transactions {
                first: transaction(
                    &[crate::transaction::OutPoint {
                        txid: hash(0),
                        vout: u32::MAX,
                    }],
                    0,
                ),
                rest,
            }),
        }
    }

    fn spends_at(
        block_height: u32,
        outpoints: &[crate::transaction::NonNullOutPoint],
    ) -> super::BlockSpends {
        let previous_outputs: Vec<_> = outpoints.iter().map(|spent| spent.outpoint()).collect();
        let rest = if previous_outputs.is_empty() {
            Vec::new()
        } else {
            vec![transaction(&previous_outputs, 1)]
        };
        let spends = super::BlockSpends::from_block(height(block_height), &block(rest)).unwrap();
        assert_eq!(spends.outpoints, outpoints);
        spends
    }

    fn assert_round_trips(
        spends: &super::BlockSpends,
        spent: &[super::UndoCoin],
        overwritten: &[super::UndoCoin],
    ) {
        for raw_undo in [
            super::encode_undo(spends.block_hash, spent, overwritten),
            super::test_support::encode_undo_v2(spends.block_hash, spent, overwritten),
        ] {
            let decoded = super::decode_undo(spends, &raw_undo).unwrap();
            assert_eq!(decoded.spent, spent);
            assert_eq!(decoded.overwritten, overwritten);
        }
    }

    fn script_forms() -> Vec<Vec<u8>> {
        let push = |prefix: &[u8], length: usize| [prefix, &vec![0x07; length]].concat();
        let mut uncompressed: Vec<(Vec<u8>, bool)> = (1..=16)
            .map(crate::coin_compression::tests::p2pk_uncompressed_script)
            .collect();
        uncompressed.sort_by_key(|&(_, is_odd)| is_odd);
        uncompressed.dedup_by_key(|&mut (_, is_odd)| is_odd);
        assert_eq!(uncompressed.len(), 2);
        let mut off_curve = uncompressed[0].0.clone();
        off_curve[65] ^= 1;
        let mut scripts = vec![
            Vec::new(),
            vec![0x51],
            crate::coin_compression::tests::p2pkh_script([0x11; 20]),
            crate::coin_compression::tests::p2sh_script([0x22; 20]),
            crate::coin_compression::tests::p2pk_compressed_script(0x02, [0x33; 32]),
            crate::coin_compression::tests::p2pk_compressed_script(0x03, [0x44; 32]),
            off_curve,
            push(&[0x00, 0x14], 20),
            push(&[0x00, 0x20], 32),
            push(&[0x51, 0x20], 32),
            vec![0x51; crate::script::SCRIPT_SIZE_MAX],
        ];
        scripts.extend(uncompressed.into_iter().map(|(script, _)| script));
        scripts
    }

    #[test]
    fn every_script_amount_and_height_round_trips_in_both_formats() {
        let out_num_max = (1 << (8 * crate::utxo_forest::OUT_NUM_BYTES)) - 1;
        let amounts = [
            0,
            1,
            1_000_000,
            5_000_000_000,
            crate::transaction::MONEY_MAX,
        ];
        let heights = [1, 63, 64, 8_255, 8_256, super::COIN_HEIGHT_MAX - 1];
        let coins: Vec<crate::utxo_forest::ForestCoin> = script_forms()
            .into_iter()
            .map(|script| coin(100, false, 7, 12_345, script))
            .chain(
                amounts
                    .iter()
                    .map(|&amount| coin(100, true, 0, amount, vec![0x51])),
            )
            .chain(
                heights
                    .iter()
                    .flat_map(|&height| [(height, false), (height, true)])
                    .map(|(height, is_coinbase)| {
                        coin(height, is_coinbase, out_num_max, 1, vec![0x51])
                    }),
            )
            .collect();
        let coins: super::UndoCoins = (0..)
            .zip(coins)
            .map(|(vout, coin)| (outpoint(0xaa, vout), coin))
            .collect();
        let outpoints: Vec<_> = coins.iter().map(|&(outpoint, _)| outpoint).collect();
        assert_round_trips(&spends_at(super::COIN_HEIGHT_MAX, &outpoints), &coins, &[]);
        assert_round_trips(&spends_at(super::COIN_HEIGHT_MAX, &[]), &[], &coins);
    }

    #[test]
    fn spends_follow_the_inputs_and_leave_out_outputs_of_the_same_block() {
        let first = transaction(
            &[outpoint(0xcc, 1).outpoint(), outpoint(0xaa, 0).outpoint()],
            1,
        );
        let from_first = crate::transaction::NonNullOutPoint::from_txid_vout(first.txid(), 1);
        let second = transaction(
            &[
                outpoint(0xbb, 3).outpoint(),
                from_first.outpoint(),
                outpoint(0xaa, 5).outpoint(),
            ],
            2,
        );
        let block = block(vec![first, second]);
        let spends = super::BlockSpends::from_block(height(10), &block).unwrap();
        let expected = [
            outpoint(0xcc, 1),
            outpoint(0xaa, 0),
            outpoint(0xbb, 3),
            outpoint(0xaa, 5),
        ];
        assert_eq!(spends.outpoints, expected);
        assert_eq!(spends.block_hash, block.header.hash());
        let spent: super::UndoCoins = (1..)
            .zip(expected)
            .map(|(number, outpoint)| {
                let amount = i64::from(number) * 1_000;
                (
                    outpoint,
                    coin(number, false, u64::from(number), amount, vec![0x51]),
                )
            })
            .collect();
        assert_round_trips(&spends, &spent, &[]);
    }

    #[test]
    fn blocks_without_transactions_or_with_a_null_input_have_no_spends() {
        let mut empty = block(Vec::new());
        empty.transactions = None;
        assert_eq!(
            super::BlockSpends::from_block(height(1), &empty),
            Err(super::UndoError::MissingTransactions)
        );
        let null_input = transaction(
            &[crate::transaction::OutPoint {
                txid: hash(0),
                vout: u32::MAX,
            }],
            1,
        );
        assert_eq!(
            super::BlockSpends::from_block(height(1), &block(vec![null_input])),
            Err(super::UndoError::NullOutPoint)
        );
    }

    struct CoreCoin<'a> {
        code: &'a [u8],
        amount_and_script: &'a [u8],
        coin: crate::utxo_forest::ForestCoin,
    }

    fn read_core_coin<'a>(input: &mut &'a [u8], out_num: u64) -> CoreCoin<'a> {
        let start = *input;
        let code = crate::coin_compression::decode_varint(input).unwrap();
        let code_bytes = &start[..start.len() - input.len()];
        assert_eq!(crate::coin_compression::decode_varint(input), Ok(0));
        let rest = *input;
        let amount = crate::coin_compression::decompress_amount(
            crate::coin_compression::decode_varint(input).unwrap(),
        )
        .unwrap();
        let script = crate::coin_compression::decompress_script(input).unwrap();
        CoreCoin {
            code: code_bytes,
            amount_and_script: &rest[..rest.len() - input.len()],
            coin: coin(
                u32::try_from(code >> 1).unwrap(),
                code & 1 == 1,
                out_num,
                i64::try_from(amount).unwrap(),
                script,
            ),
        }
    }

    #[test]
    fn undo_stores_the_coins_of_a_core_record_within_1_3_times_its_size() {
        let block = crate::fixtures::block(crate::fixtures::REGTEST_BLOCK_114);
        let record = crate::fixtures::hex(crate::fixtures::REGTEST_BLOCK_114_REV);
        let (head, tail) = record.split_at(8);
        let (mut input, checksum) = tail.split_at(tail.len() - 32);
        assert_eq!(
            usize::try_from(u32::from_le_bytes(*head.last_chunk().unwrap())),
            Ok(input.len())
        );
        assert_eq!(checksum.len(), 32);

        let transactions = block.transactions.as_ref().unwrap();
        assert_eq!(
            crate::serialize::read_compact_size(&mut input),
            Ok(transactions.rest.len())
        );
        let spends = super::BlockSpends::from_block(height(114), &block).unwrap();
        let mut spent = Vec::new();
        let mut coin_bytes = Vec::new();
        let mut same_block_size = 0;
        for transaction in &transactions.rest {
            assert_eq!(
                crate::serialize::read_compact_size(&mut input),
                Ok(transaction.inputs().len())
            );
            for tx_in in transaction.inputs() {
                let size_before = input.len();
                let out_num = 0x01_0203_0400 + u64::try_from(spent.len()).unwrap();
                let core = read_core_coin(&mut input, out_num);
                if core.coin.height().get() == 114 {
                    same_block_size += size_before - input.len();
                    continue;
                }
                let outpoint =
                    crate::transaction::NonNullOutPoint::new(tx_in.previous_output).unwrap();
                coin_bytes.extend_from_slice(core.code);
                coin_bytes.extend_from_slice(&core.coin.out_num().to_le_bytes());
                coin_bytes.extend_from_slice(core.amount_and_script);
                spent.push((outpoint, core.coin));
            }
        }
        assert!(input.is_empty());
        assert_eq!(spent.len(), 6);
        assert!(same_block_size > 0);
        let count_scripts = |is_kind: fn(&[u8]) -> bool| {
            spent
                .iter()
                .filter(|(_, coin)| is_kind(coin.script_pubkey().as_slice()))
                .count()
        };
        assert_eq!(count_scripts(|script| script.starts_with(&[0x00, 0x14])), 1);
        assert_eq!(count_scripts(|script| script.starts_with(&[0x51, 0x20])), 2);
        assert_eq!(count_scripts(|script| script.starts_with(&[0x76, 0xa9])), 2);
        assert_eq!(count_scripts(|script| script.starts_with(&[0xa9, 0x14])), 1);

        let raw_undo = super::encode_undo(block.header.hash(), &spent, &[]);
        let expected = [
            &super::UNDO_FORMAT_VERSION.to_le_bytes(),
            block.header.hash().as_byte_array().as_slice(),
            &[6],
            &coin_bytes,
            &[0],
        ]
        .concat();
        assert_eq!(raw_undo, expected);
        assert_eq!(
            super::decode_undo(&spends, &raw_undo),
            Ok(super::DecodedUndo {
                block_hash: block.header.hash(),
                spent,
                overwritten: Vec::new(),
            })
        );
        assert!(raw_undo.len() * 10 <= (record.len() - same_block_size) * 13);
    }

    struct Sample {
        spends: super::BlockSpends,
        spent: super::UndoCoins,
        overwritten: super::UndoCoins,
    }

    fn sample() -> Sample {
        let spent = vec![
            (
                outpoint(0xbb, 1),
                coin(3, false, 9, 700, script_forms().remove(2)),
            ),
            (
                outpoint(0xaa, 0),
                coin(2, true, 4, 5_000_000_000, vec![0x51]),
            ),
        ];
        let overwritten = vec![
            (outpoint(0xcc, 0), coin(1, true, 1, 10, vec![0x52])),
            (outpoint(0xcc, 1), coin(1, true, 2, 20, vec![0x53])),
        ];
        Sample {
            spends: spends_at(4, &[outpoint(0xbb, 1), outpoint(0xaa, 0)]),
            spent,
            overwritten,
        }
    }

    #[test]
    fn changed_or_cut_undo_never_decodes_to_an_encoding_it_does_not_have() {
        let Sample {
            spends,
            spent,
            overwritten,
        } = sample();
        for raw_undo in [
            super::encode_undo(spends.block_hash, &spent, &overwritten),
            super::test_support::encode_undo_v2(spends.block_hash, &spent, &overwritten),
        ] {
            assert!(super::test_support::check_decoded_undo_encodes_back(
                &spends, &raw_undo
            ));
            for cut in 0..raw_undo.len() {
                assert!(super::decode_undo(&spends, &raw_undo[..cut]).is_err());
            }
            for position in 0..raw_undo.len() * 8 {
                let mut changed = raw_undo.clone();
                changed[position / 8] ^= 1 << (position % 8);
                let decodes =
                    super::test_support::check_decoded_undo_encodes_back(&spends, &changed);
                assert!(!decodes || position / 8 >= COINS_START);
            }
            let mut trailing = raw_undo;
            trailing.push(0);
            assert_eq!(
                super::decode_undo(&spends, &trailing),
                Err(super::UndoError::TrailingData)
            );
        }
    }

    #[test]
    fn undo_of_another_block_version_or_count_is_refused() {
        let Sample {
            spends,
            spent,
            overwritten,
        } = sample();
        for (encode, version) in [
            (super::encode_undo as fn(_, &[_], &[_]) -> _, 3_u32),
            (super::test_support::encode_undo_v2, 2),
        ] {
            let raw_undo: Vec<u8> = encode(spends.block_hash, &spent, &overwritten);
            assert_eq!(raw_undo[..HASH_START], version.to_le_bytes());
            for unknown in [0_u32, 1, 4] {
                let mut changed = raw_undo.clone();
                changed[..HASH_START].copy_from_slice(&unknown.to_le_bytes());
                assert_eq!(
                    super::decode_undo(&spends, &changed),
                    Err(super::UndoError::UnknownVersion(unknown))
                );
            }
            assert_eq!(
                super::decode_undo(&spends, &encode(hash(0x77), &spent, &overwritten)),
                Err(super::UndoError::BlockHashMismatch)
            );
            assert_eq!(
                super::decode_undo(&spends, &encode(spends.block_hash, &spent[..1], &[])),
                Err(super::UndoError::SpentCountMismatch {
                    expected: 2,
                    found: 1,
                })
            );
            let more = [spent.as_slice(), &overwritten[..1]].concat();
            assert_eq!(
                super::decode_undo(&spends, &encode(spends.block_hash, &more, &[])),
                Err(super::UndoError::SpentCountMismatch {
                    expected: 2,
                    found: 3,
                })
            );
        }
        let other_outpoints = [spent[0].clone(), overwritten[0].clone()];
        assert_eq!(
            super::decode_undo(
                &spends,
                &super::test_support::encode_undo_v2(spends.block_hash, &other_outpoints, &[])
            ),
            Err(super::UndoError::SpentOutPointMismatch)
        );
    }

    fn decode_one_spent(
        version: u32,
        raw_coin: &[u8],
    ) -> Result<super::DecodedUndo, super::UndoError> {
        let spends = spends_at(4, &[outpoint(0xaa, 0)]);
        let mut raw_undo = Vec::new();
        version.encode(&mut raw_undo);
        spends.block_hash.encode(&mut raw_undo);
        raw_undo.push(1);
        if version == super::LEGACY_V2_UNDO_FORMAT_VERSION {
            outpoint(0xaa, 0).encode(&mut raw_undo);
        }
        raw_undo.extend_from_slice(raw_coin);
        raw_undo.push(0);
        super::decode_undo(&spends, &raw_undo)
    }

    #[test]
    fn invalid_coins_are_refused() {
        let v3 = |code: u64, amount: u64, script: &[u8]| {
            let mut raw_coin = Vec::new();
            crate::coin_compression::encode_varint(&mut raw_coin, code);
            raw_coin.extend_from_slice(&[0; crate::utxo_forest::OUT_NUM_BYTES]);
            crate::coin_compression::encode_varint(&mut raw_coin, amount);
            raw_coin.extend_from_slice(script);
            decode_one_spent(3, &raw_coin)
        };
        let v2 = |height: u32, flag: u8, amount: i64, script: &[u8]| {
            let mut raw_coin = Vec::new();
            height.encode(&mut raw_coin);
            flag.encode(&mut raw_coin);
            raw_coin.extend_from_slice(&[0; crate::utxo_forest::OUT_NUM_BYTES]);
            amount.encode(&mut raw_coin);
            crate::serialize::write_string(&mut raw_coin, script);
            decode_one_spent(2, &raw_coin)
        };
        let op_1 = [7, 0x51];
        assert!(v3(3 << 1, 1, &op_1).is_ok());
        assert!(v2(3, 1, 1, &[0x51]).is_ok());

        for height in [0, 4, 5] {
            let refused = Err(super::UndoError::InvalidHeight {
                coin: height,
                block: 4,
            });
            assert_eq!(v3(u64::from(height) << 1, 1, &op_1), refused);
            assert_eq!(v2(height, 0, 1, &[0x51]), refused);
        }
        let code = u64::from(u32::MAX) + 1;
        assert_eq!(
            v3(code, 1, &op_1),
            Err(super::UndoError::CoinCodeTooLarge(code))
        );
        assert_eq!(
            v2(3, 2, 1, &[0x51]),
            Err(super::UndoError::InvalidCoinbaseFlag(2))
        );
        assert_eq!(
            v2(3, 0, -1, &[0x51]),
            Err(super::UndoError::InvalidAmount(
                crate::transaction::TransactionError::OutputNegative
            ))
        );
        assert_eq!(
            v2(3, 0, crate::transaction::MONEY_MAX + 1, &[0x51]),
            Err(super::UndoError::InvalidAmount(
                crate::transaction::TransactionError::OutputTooLarge
            ))
        );
        assert_eq!(
            v3(3 << 1, 210_000_000, &op_1),
            Err(super::UndoError::Compression(
                crate::coin_compression::CompressionError::AmountOutOfRange(21_000_000_000_000_000)
            ))
        );
        assert_eq!(
            v3(3 << 1, 1, &[7, crate::script::OP_RETURN]),
            Err(super::UndoError::UnspendableScript)
        );
        assert_eq!(
            v2(3, 0, 1, &[crate::script::OP_RETURN]),
            Err(super::UndoError::UnspendableScript)
        );
        let in_full = [
            &[31],
            crate::coin_compression::tests::p2pkh_script([0x11; 20]).as_slice(),
        ]
        .concat();
        assert_eq!(
            v3(3 << 1, 1, &in_full),
            Err(super::UndoError::Compression(
                crate::coin_compression::CompressionError::NonCanonicalScript
            ))
        );
        assert_eq!(
            decode_one_spent(3, &[0xff; 11]),
            Err(super::UndoError::Compression(
                crate::coin_compression::CompressionError::VarIntOverflow
            ))
        );
    }

    #[test]
    fn overwritten_coins_are_bounded_and_in_strict_outpoint_order() {
        let spends = spends_at(4, &[]);
        for (version, encode) in [
            (3, super::encode_undo as fn(_, &[_], &[_]) -> Vec<u8>),
            (2, super::test_support::encode_undo_v2),
        ] {
            let decode = |overwritten: &[u8]| {
                let mut raw_undo = Vec::new();
                u32::encode(&version, &mut raw_undo);
                spends.block_hash.encode(&mut raw_undo);
                raw_undo.push(0);
                raw_undo.extend_from_slice(overwritten);
                super::decode_undo(&spends, &raw_undo)
            };
            let one = |spent: crate::transaction::NonNullOutPoint| {
                let coin = coin(1, true, 0, 1, vec![0x51]);
                encode(spends.block_hash, &[], &[(spent, coin)])[COINS_START + 2..].to_vec()
            };
            let (low, high) = (one(outpoint(0xaa, 0)), one(outpoint(0xaa, 1)));
            assert!(decode(&[&[2], low.as_slice(), &high].concat()).is_ok());
            for pair in [[&high, &low], [&low, &low]] {
                assert_eq!(
                    decode(&[&[2], pair[0].as_slice(), pair[1]].concat()),
                    Err(super::UndoError::UnsortedOrDuplicateOutPoint)
                );
            }
            let mut null_outpoint = one(outpoint(0, 0));
            null_outpoint[32..36].fill(0xff);
            assert_eq!(
                decode(&[&[1], null_outpoint.as_slice()].concat()),
                Err(super::UndoError::NullOutPoint)
            );
            let count_max = crate::transaction::TX_OUTPUTS_COUNT_MAX;
            for (count, refused) in [
                (
                    count_max,
                    super::UndoError::Decode(crate::serialize::Error::UnexpectedEnd),
                ),
                (
                    count_max + 1,
                    super::UndoError::TooManyOverwritten {
                        count: count_max + 1,
                        max: count_max,
                    },
                ),
            ] {
                let mut count_only = Vec::new();
                crate::serialize::write_compact_size(&mut count_only, count);
                assert_eq!(decode(&count_only), Err(refused));
            }
        }
    }

    #[test]
    fn errors_have_text() {
        for error in [
            super::UndoError::MissingTransactions,
            super::UndoError::UnknownVersion(1),
            super::UndoError::BlockHashMismatch,
            super::UndoError::Decode(crate::serialize::Error::UnexpectedEnd),
            super::UndoError::Compression(
                crate::coin_compression::CompressionError::VarIntOverflow,
            ),
            super::UndoError::SpentCountMismatch {
                expected: 1,
                found: 2,
            },
            super::UndoError::SpentOutPointMismatch,
            super::UndoError::TooManyOverwritten { count: 2, max: 1 },
            super::UndoError::NullOutPoint,
            super::UndoError::UnsortedOrDuplicateOutPoint,
            super::UndoError::CoinCodeTooLarge(1),
            super::UndoError::InvalidHeight { coin: 2, block: 1 },
            super::UndoError::InvalidCoinbaseFlag(2),
            super::UndoError::InvalidAmount(crate::transaction::TransactionError::OutputNegative),
            super::UndoError::UnspendableScript,
            super::UndoError::TrailingData,
        ] {
            assert!(!error.to_string().is_empty());
        }
    }
}
