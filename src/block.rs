use crate::serialize::{Decode, Encode};

pub(crate) const BLOCK_HEADER_SIZE: usize = 80;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct BlockHeader {
    pub(crate) version: i32,
    pub(crate) prev: bitcoin_hashes::sha256d::Hash,
    pub(crate) merkle_root: [u8; 32],
    pub(crate) time: u32,
    pub(crate) bits: u32,
    pub(crate) nonce: u32,
}

impl BlockHeader {
    pub(crate) fn to_bytes(self) -> [u8; BLOCK_HEADER_SIZE] {
        const { assert!(BLOCK_HEADER_SIZE == 4 + 32 + 32 + 4 + 4 + 4) };
        let mut bytes = [0u8; BLOCK_HEADER_SIZE];
        bytes[0..4].copy_from_slice(&self.version.to_le_bytes());
        bytes[4..36].copy_from_slice(self.prev.as_byte_array());
        bytes[36..68].copy_from_slice(&self.merkle_root);
        bytes[68..72].copy_from_slice(&self.time.to_le_bytes());
        bytes[72..76].copy_from_slice(&self.bits.to_le_bytes());
        bytes[76..80].copy_from_slice(&self.nonce.to_le_bytes());
        bytes
    }

    pub(crate) fn hash(&self) -> bitcoin_hashes::sha256d::Hash {
        bitcoin_hashes::sha256d::Hash::hash(&self.to_bytes())
    }
}

impl Encode for BlockHeader {
    fn encode(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.to_bytes());
    }
}

impl Decode for BlockHeader {
    fn decode(input: &mut &[u8]) -> Result<Self, crate::serialize::Error> {
        let length_before = input.len();
        let header = Self {
            version: i32::decode(input)?,
            prev: Decode::decode(input)?,
            merkle_root: Decode::decode(input)?,
            time: u32::decode(input)?,
            bits: u32::decode(input)?,
            nonce: u32::decode(input)?,
        };
        assert_eq!(length_before - input.len(), BLOCK_HEADER_SIZE);
        Ok(header)
    }
}

const WITNESS_COMMITMENT_HEADER: [u8; 6] = [0x6a, 0x24, 0xaa, 0x21, 0xa9, 0xed];

const TRANSACTION_SIZE_MUTATED: usize = 64;

pub(crate) const SIGOPS_COST_MAX: usize = 80_000;

const LEGACY_SIGOPS_MAX: usize = SIGOPS_COST_MAX / crate::transaction::WITNESS_SCALE_FACTOR;

const _: () =
    assert!(LEGACY_SIGOPS_MAX * crate::transaction::WITNESS_SCALE_FACTOR == SIGOPS_COST_MAX);

pub(crate) const BLOCK_TRANSACTIONS_COUNT_MAX: usize = (crate::transaction::BLOCK_BASE_SIZE_MAX
    - BLOCK_HEADER_SIZE)
    / <crate::transaction::Transaction as crate::transaction::SizeMin>::SIZE_MIN;

const _: () = assert!(
    BLOCK_TRANSACTIONS_COUNT_MAX
        * <crate::transaction::Transaction as crate::transaction::SizeMin>::SIZE_MIN
        <= crate::transaction::BLOCK_BASE_SIZE_MAX - BLOCK_HEADER_SIZE
);
const _: () = assert!(
    (BLOCK_TRANSACTIONS_COUNT_MAX + 1)
        * <crate::transaction::Transaction as crate::transaction::SizeMin>::SIZE_MIN
        > crate::transaction::BLOCK_BASE_SIZE_MAX - BLOCK_HEADER_SIZE
);

const BIP34_HEIGHT_BYTES_MAX: usize = 1 + size_of::<usize>() + 1;

const _: () = assert!(crate::script::OP_PUSHDATA1 == 0x4c);
const _: () = assert!(BIP34_HEIGHT_BYTES_MAX <= 0x4c);

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Transactions {
    pub(crate) first: crate::transaction::Transaction,
    pub(crate) rest: Vec<crate::transaction::Transaction>,
}

fn read_transactions<T: Decode + crate::transaction::SizeMin>(
    input: &mut &[u8],
) -> Result<Option<(T, Vec<T>)>, crate::serialize::Error> {
    let count = crate::serialize::read_compact_size(input)?;
    let Some(rest_count) = count.checked_sub(1) else {
        return Ok(None);
    };
    let first = crate::transaction::read_item(input)?;
    let rest = crate::transaction::read_items(input, rest_count)?;
    assert_eq!(rest.len(), rest_count);
    Ok(Some((first, rest)))
}

fn block_base_size_from_sizes(count: usize, sizes: impl Iterator<Item = usize>) -> usize {
    let transactions_size: usize = sizes.sum();
    let size = BLOCK_HEADER_SIZE + crate::serialize::compact_size_length(count) + transactions_size;
    assert!(
        size >= BLOCK_HEADER_SIZE
            + count * <crate::transaction::Transaction as crate::transaction::SizeMin>::SIZE_MIN
    );
    assert!(size > BLOCK_HEADER_SIZE);
    size
}

fn block_witness_bytes_from_sizes(sizes: impl Iterator<Item = usize>) -> usize {
    let size: usize = sizes.sum();
    assert!(matches!(size, 0 | 4..));
    size
}

impl Transactions {
    pub(crate) fn len(&self) -> usize {
        1 + self.rest.len()
    }

    pub(crate) fn iter(&self) -> impl Iterator<Item = &crate::transaction::Transaction> {
        std::iter::once(&self.first).chain(&self.rest)
    }

    fn block_base_size(&self) -> usize {
        block_base_size_from_sizes(
            self.len(),
            self.iter()
                .map(crate::transaction::Transaction::size_without_witness),
        )
    }

    fn witness_bytes(&self) -> usize {
        block_witness_bytes_from_sizes(
            self.iter()
                .map(crate::transaction::Transaction::witness_bytes),
        )
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct HashedTransactions {
    first: crate::transaction::HashedTransaction,
    rest: Vec<crate::transaction::HashedTransaction>,
}

impl HashedTransactions {
    #[cfg(any(test, fuzzing))]
    fn from_transactions(transactions: Transactions) -> HashedTransactions {
        HashedTransactions {
            first: crate::transaction::HashedTransaction::new(transactions.first),
            rest: transactions
                .rest
                .into_iter()
                .map(crate::transaction::HashedTransaction::new)
                .collect(),
        }
    }

    fn len(&self) -> usize {
        1 + self.rest.len()
    }

    fn iter(&self) -> impl Iterator<Item = &crate::transaction::HashedTransaction> {
        std::iter::once(&self.first).chain(&self.rest)
    }

    fn merkle_root(&self) -> crate::merkle::Root {
        let txids = std::iter::once(self.first.txid().to_byte_array())
            .chain(self.rest.iter().map(|tx| tx.txid().to_byte_array()))
            .collect();
        crate::merkle::root(txids)
    }

    fn block_base_size(&self) -> usize {
        block_base_size_from_sizes(
            self.len(),
            self.iter()
                .map(crate::transaction::HashedTransaction::size_without_witness),
        )
    }

    fn witness_bytes(&self) -> usize {
        block_witness_bytes_from_sizes(
            self.iter()
                .map(crate::transaction::HashedTransaction::witness_bytes),
        )
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Block {
    pub(crate) header: BlockHeader,
    pub(crate) transactions: Option<Transactions>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Unmutated {
    position: crate::chain::Position,
    header: BlockHeader,
    transactions: Option<HashedTransactions>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Checked {
    header: BlockHeader,
    coinbase: crate::transaction::CheckedCoinbase,
    rest: std::sync::Arc<[crate::transaction::CheckedRegularTransaction]>,
}

impl Checked {
    fn header(&self) -> BlockHeader {
        self.header
    }

    fn coinbase(&self) -> &crate::transaction::CheckedCoinbase {
        &self.coinbase
    }

    fn rest(&self) -> &[crate::transaction::CheckedRegularTransaction] {
        assert!(self.rest.len() < BLOCK_TRANSACTIONS_COUNT_MAX);
        &self.rest
    }

    pub(crate) fn transactions_count(&self) -> std::num::NonZeroUsize {
        assert!(self.rest.len() < BLOCK_TRANSACTIONS_COUNT_MAX);
        std::num::NonZeroUsize::MIN.saturating_add(self.rest.len())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct MatchedHeader {
    position: crate::chain::BlockPosition,
    header: BlockHeader,
}

impl MatchedHeader {
    pub(crate) fn new(
        position: crate::chain::BlockPosition,
        header: BlockHeader,
    ) -> Option<MatchedHeader> {
        (header.hash() == position.hash() && header.time > position.prev_median_time_past())
            .then_some(MatchedHeader { position, header })
    }

    pub(crate) fn position(&self) -> crate::chain::BlockPosition {
        self.position
    }

    pub(crate) fn decode_body<'a>(
        self,
        input: &mut &'a [u8],
    ) -> Result<DownloadedBlock<'a>, crate::serialize::Error> {
        let start = *input;
        let transactions =
            read_transactions(input)?.map(|(first, rest)| HashedTransactions { first, rest });
        let consumed = start.len() - input.len();
        Ok(DownloadedBlock {
            position: self.position,
            header: self.header,
            transactions,
            body: &start[..consumed],
        })
    }

    pub(crate) fn decode_and_check_message(
        self,
        message: crate::transport::Message,
        rest_offset: usize,
    ) -> Result<CheckedBlock, DecodeAndCheckError> {
        let payload = message.payload();
        assert!(rest_offset <= payload.len());
        let mut rest = &payload[rest_offset..];
        let body_start = rest;
        let (checked, raw_len) =
            decode_and_check_raw_body(self.header, self.position.position(), &mut rest)?;
        let body_len = body_start.len() - rest.len();
        assert_eq!(checked.header().hash(), self.position.hash());
        assert!(checked.header().time > self.position.prev_median_time_past());
        assert_eq!(raw_len, BLOCK_HEADER_SIZE + body_len);
        assert!(raw_len > BLOCK_HEADER_SIZE);
        assert!(raw_len <= crate::transaction::BLOCK_WEIGHT_MAX);
        let header_bytes = checked.header().to_bytes();
        let can_reuse_message = rest_offset == BLOCK_HEADER_SIZE
            && payload.len() == raw_len
            && payload[..BLOCK_HEADER_SIZE] == header_bytes;
        let raw = if can_reuse_message {
            RawBlockBytes::Message {
                message,
                len: raw_len,
            }
        } else {
            let mut raw = Vec::with_capacity(raw_len);
            raw.extend_from_slice(&header_bytes);
            raw.extend_from_slice(&body_start[..body_len]);
            assert_eq!(raw.len(), raw_len);
            RawBlockBytes::Owned(raw)
        };
        Ok(CheckedBlock {
            position: self.position,
            checked,
            raw,
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct DownloadedBlock<'a> {
    position: crate::chain::BlockPosition,
    header: BlockHeader,
    transactions: Option<HashedTransactions>,
    body: &'a [u8],
}

impl DownloadedBlock<'_> {
    pub(crate) fn check(self) -> Result<CheckedBlock, CheckError> {
        let (checked, raw_len) =
            Unmutated::check_mutation(self.header, self.transactions, self.position.position())
                .map_err(CheckError::Mutated)?
                .check_consensus()
                .map_err(CheckError::Invalid)?;
        assert_eq!(checked.header().hash(), self.position.hash());
        assert!(checked.header().time > self.position.prev_median_time_past());
        assert_eq!(raw_len, BLOCK_HEADER_SIZE + self.body.len());
        assert!(raw_len > BLOCK_HEADER_SIZE);
        assert!(raw_len <= crate::transaction::BLOCK_WEIGHT_MAX);
        let mut raw = Vec::with_capacity(raw_len);
        checked.header().encode(&mut raw);
        raw.extend_from_slice(self.body);
        assert_eq!(raw.len(), raw_len);
        Ok(CheckedBlock {
            position: self.position,
            checked,
            raw: RawBlockBytes::Owned(raw),
        })
    }
}

#[derive(Clone, Debug)]
enum RawBlockBytes {
    Owned(Vec<u8>),
    Message {
        message: crate::transport::Message,
        len: usize,
    },
}

impl RawBlockBytes {
    fn as_slice(&self) -> &[u8] {
        match self {
            RawBlockBytes::Owned(raw) => raw.as_slice(),
            RawBlockBytes::Message { message, len } => {
                let payload = message.payload();
                assert_eq!(payload.len(), *len);
                &payload[..*len]
            }
        }
    }

    fn len(&self) -> usize {
        match self {
            RawBlockBytes::Owned(raw) => raw.len(),
            RawBlockBytes::Message { message, len } => {
                assert_eq!(message.payload().len(), *len);
                *len
            }
        }
    }
}

impl PartialEq for RawBlockBytes {
    fn eq(&self, other: &Self) -> bool {
        self.as_slice() == other.as_slice()
    }
}

impl Eq for RawBlockBytes {}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct CheckedBlock {
    position: crate::chain::BlockPosition,
    checked: Checked,
    raw: RawBlockBytes,
}

impl CheckedBlock {
    #[cfg(any(test, fuzzing))]
    pub(crate) fn from_checked(
        position: crate::chain::BlockPosition,
        checked: Checked,
    ) -> Option<CheckedBlock> {
        (checked.header.hash() == position.hash()
            && checked.header.time > position.prev_median_time_past())
        .then_some(CheckedBlock {
            position,
            checked,
            raw: RawBlockBytes::Owned(Vec::new()),
        })
    }

    pub(crate) fn decode_raw(
        position: crate::chain::BlockPosition,
        raw: &[u8],
    ) -> Option<CheckedBlock> {
        let mut input = raw;
        let header = BlockHeader::decode(&mut input).ok()?;
        let matched = MatchedHeader::new(position, header)?;
        let downloaded = matched.decode_body(&mut input).ok()?;
        if !input.is_empty() {
            return None;
        }
        downloaded.check().ok()
    }

    pub(crate) fn raw(&self) -> &[u8] {
        let raw = self.raw.as_slice();
        assert!(raw.len() > BLOCK_HEADER_SIZE);
        assert!(raw.len() <= crate::transaction::BLOCK_WEIGHT_MAX);
        raw
    }

    pub(crate) fn buffered_bytes(&self) -> usize {
        let bytes = self.raw.len().max(BLOCK_HEADER_SIZE);
        assert!(bytes >= BLOCK_HEADER_SIZE);
        assert!(bytes <= crate::transaction::BLOCK_WEIGHT_MAX);
        bytes
    }

    pub(crate) fn outputs_count(&self) -> u32 {
        let coinbase_outputs = self.checked.coinbase.outputs().len().get();
        let rest_outputs: usize = self
            .checked
            .rest
            .iter()
            .map(|transaction| transaction.outputs().len().get())
            .sum();
        let total = coinbase_outputs + rest_outputs;
        assert!(total >= 1);
        assert!(total <= crate::transaction::TX_OUTPUTS_COUNT_MAX);
        u32::try_from(total).expect("block outputs count fits in u32")
    }

    pub(crate) fn position(&self) -> crate::chain::BlockPosition {
        self.position
    }

    pub(crate) fn height(&self) -> std::num::NonZeroUsize {
        self.position.height()
    }

    pub(crate) fn header(&self) -> BlockHeader {
        self.checked.header()
    }

    pub(crate) fn coinbase(&self) -> &crate::transaction::CheckedCoinbase {
        self.checked.coinbase()
    }

    pub(crate) fn rest(&self) -> &[crate::transaction::CheckedRegularTransaction] {
        self.checked.rest()
    }

    pub(crate) fn rest_shared(
        &self,
    ) -> std::sync::Arc<[crate::transaction::CheckedRegularTransaction]> {
        std::sync::Arc::clone(&self.checked.rest)
    }

    pub(crate) fn transactions_count(&self) -> std::num::NonZeroUsize {
        self.checked.transactions_count()
    }
}

#[cfg(any(test, fuzzing))]
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct PositionedBlock {
    position: crate::chain::Position,
    block: Block,
}

#[cfg(any(test, fuzzing))]
impl PositionedBlock {
    pub(crate) fn new(block: Block, position: crate::chain::Position) -> Option<PositionedBlock> {
        let time_valid = match position {
            crate::chain::Position::Block(block_position) => {
                block.header.time > block_position.prev_median_time_past()
            }
            crate::chain::Position::Genesis { .. } => true,
        };
        (block.header.hash() == position.hash() && time_valid)
            .then_some(PositionedBlock { position, block })
    }

    pub(crate) fn check(self) -> Result<Checked, CheckError> {
        let Block {
            header,
            transactions,
        } = self.block;
        let transactions = transactions.map(HashedTransactions::from_transactions);
        let (checked, _) = Unmutated::check_mutation(header, transactions, self.position)
            .map_err(CheckError::Mutated)?
            .check_consensus()
            .map_err(CheckError::Invalid)?;
        Ok(checked)
    }
}

const _: () = assert!(size_of::<crate::transaction::Transaction>() <= 64);
const _: () = assert!(size_of::<crate::transaction::TxIn>() <= 96);
const _: () = assert!(size_of::<crate::transaction::TxOut>() <= 32);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MutationError {
    MerkleRoot,
    DuplicateTransactions,
    TransactionOf64Bytes,
    WitnessReservedValue,
    WitnessMerkleRoot,
    UnexpectedWitness,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BlockError {
    Empty,
    BaseSizeTooLarge,
    CoinbaseMissing,
    MultipleCoinbases,
    SignetSolution(crate::signet::SolutionError),
    Transaction(crate::transaction::TransactionError),
    SigOpsTooMany,
    NonFinalTransaction,
    CoinbaseHeight,
    WeightTooLarge,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CheckError {
    Mutated(MutationError),
    Invalid(BlockError),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum DecodeAndCheckError {
    Decode(crate::serialize::Error),
    Check(CheckError),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum RawBlockTransactionError {
    Decode,
    Empty,
}

struct RawBlockTransactions<'a> {
    input: &'a [u8],
    remaining: usize,
}

impl<'a> RawBlockTransactions<'a> {
    fn new(raw_block: &'a [u8]) -> Result<RawBlockTransactions<'a>, RawBlockTransactionError> {
        let mut input = raw_block;
        if BlockHeader::decode(&mut input).is_err() {
            return Err(RawBlockTransactionError::Decode);
        }
        let Ok(remaining) = crate::serialize::read_compact_size(&mut input) else {
            return Err(RawBlockTransactionError::Decode);
        };
        if remaining == 0 {
            return Err(if input.is_empty() {
                RawBlockTransactionError::Empty
            } else {
                RawBlockTransactionError::Decode
            });
        }
        Ok(RawBlockTransactions { input, remaining })
    }

    fn next_span(
        &mut self,
    ) -> Result<Option<crate::transaction::RawTransactionSpan<'a>>, RawBlockTransactionError> {
        let Some(remaining) = self.remaining.checked_sub(1) else {
            return if self.input.is_empty() {
                Ok(None)
            } else {
                Err(RawBlockTransactionError::Decode)
            };
        };
        let Ok(span) = crate::transaction::scan_raw(&mut self.input) else {
            return Err(RawBlockTransactionError::Decode);
        };
        self.remaining = remaining;
        Ok(Some(span))
    }

    fn find(
        &mut self,
        target: bitcoin_hashes::sha256d::Hash,
    ) -> Result<Option<crate::transaction::IdentifiedRawTransaction<'a>>, RawBlockTransactionError>
    {
        while let Some(span) = self.next_span()? {
            let transaction = span.identify();
            if transaction.txid() == target {
                return Ok(Some(transaction));
            }
        }
        Ok(None)
    }
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) struct BlockSummaryTransactions {
    pub(crate) first: crate::transaction::Transaction,
    pub(crate) txids: Vec<bitcoin_hashes::sha256d::Hash>,
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) struct BlockSummary {
    pub(crate) header: BlockHeader,
    size_without_witness: usize,
    witness_bytes: usize,
    pub(crate) transactions: Option<BlockSummaryTransactions>,
}

impl BlockSummary {
    pub(crate) fn size_without_witness(&self) -> usize {
        self.size_without_witness
    }

    pub(crate) fn size_with_witness(&self) -> usize {
        self.size_without_witness + self.witness_bytes
    }

    pub(crate) fn weight(&self) -> usize {
        weight_from_base(self.size_without_witness, self.witness_bytes)
    }
}

pub(crate) fn weight_from_base(base: usize, witness: usize) -> usize {
    assert!(base > BLOCK_HEADER_SIZE);
    assert!(matches!(witness, 0 | 4..));
    let total = base.saturating_add(witness);
    assert!(total >= base);
    let weight = base
        .saturating_mul(crate::transaction::WITNESS_SCALE_FACTOR - 1)
        .saturating_add(total);
    assert!(weight >= base.saturating_mul(crate::transaction::WITNESS_SCALE_FACTOR));
    assert!(weight >= total);
    weight
}

impl Block {
    fn decode_body(
        header: BlockHeader,
        input: &mut &[u8],
    ) -> Result<Self, crate::serialize::Error> {
        let transactions =
            read_transactions(input)?.map(|(first, rest)| Transactions { first, rest });
        Ok(Self {
            header,
            transactions,
        })
    }

    pub(crate) fn decode_exact(raw: &[u8]) -> Option<Block> {
        let mut input = raw;
        let block = Block::decode(&mut input).ok()?;
        if !input.is_empty() {
            return None;
        }
        assert_eq!(block.size_with_witness(), raw.len());
        Some(block)
    }

    pub(crate) fn encode_without_witness(&self, out: &mut Vec<u8>) {
        let start_len = out.len();
        let expected_len = self.size_without_witness();
        out.reserve(expected_len);
        self.header.encode(out);
        match &self.transactions {
            Some(transactions) => {
                out.extend_from_slice(
                    crate::serialize::encode_compact_size(transactions.len()).as_slice(),
                );
                for tx in transactions.iter() {
                    tx.encode_without_witness(out);
                }
            }
            None => {
                out.extend_from_slice(crate::serialize::encode_compact_size(0).as_slice());
            }
        }
        assert!(out.len() - start_len > BLOCK_HEADER_SIZE);
        assert_eq!(out.len() - start_len, expected_len);
    }

    pub(crate) fn scan_summary(raw: &[u8]) -> Option<BlockSummary> {
        let mut input = raw;
        let header = BlockHeader::decode(&mut input).ok()?;
        let count = crate::serialize::read_compact_size(&mut input).ok()?;
        let mut size_without_witness = raw.len() - input.len();
        let mut witness_bytes = 0;
        let mut first_raw = None;
        let mut txids = Vec::with_capacity(count.min(
            input.len()
                / <crate::transaction::Transaction as crate::transaction::SizeMin>::SIZE_MIN,
        ));
        for _ in 0..count {
            let span = crate::transaction::scan_raw(&mut input).ok()?;
            first_raw.get_or_insert(span.raw());
            size_without_witness += span.size_without_witness();
            witness_bytes += span.witness_bytes();
            txids.push(span.txid());
        }
        if !input.is_empty() {
            return None;
        }
        assert_eq!(txids.len(), count);
        let transactions = first_raw.map(|mut first_raw| {
            let first = crate::transaction::Transaction::decode(&mut first_raw)
                .expect("validated raw transaction span decodes");
            assert!(first_raw.is_empty());
            BlockSummaryTransactions { first, txids }
        });
        let summary = BlockSummary {
            header,
            size_without_witness,
            witness_bytes,
            transactions,
        };
        assert_eq!(summary.size_with_witness(), raw.len());
        Some(summary)
    }

    #[cfg(any(test, fuzzing))]
    pub(crate) fn find_raw_transaction(
        raw_block: &[u8],
        target: bitcoin_hashes::sha256d::Hash,
    ) -> Result<Option<&[u8]>, RawBlockTransactionError> {
        let mut transactions = RawBlockTransactions::new(raw_block)?;
        let matched = transactions.find(target)?;
        while transactions.next_span()?.is_some() {}
        Ok(matched.map(crate::transaction::IdentifiedRawTransaction::raw))
    }

    pub(crate) fn find_stored_transaction(
        raw_block: &[u8],
        target: bitcoin_hashes::sha256d::Hash,
    ) -> Result<Option<crate::transaction::IdentifiedRawTransaction<'_>>, RawBlockTransactionError>
    {
        RawBlockTransactions::new(raw_block)?.find(target)
    }

    #[cfg(any(test, fuzzing))]
    fn transactions_iter(&self) -> impl Iterator<Item = &crate::transaction::Transaction> {
        self.transactions.iter().flat_map(Transactions::iter)
    }

    pub(crate) fn size_without_witness(&self) -> usize {
        self.transactions
            .as_ref()
            .map_or(BLOCK_HEADER_SIZE + 1, Transactions::block_base_size)
    }

    fn witness_bytes(&self) -> usize {
        self.transactions
            .as_ref()
            .map_or(0, Transactions::witness_bytes)
    }

    pub(crate) fn size_with_witness(&self) -> usize {
        let base = self.size_without_witness();
        let witness = self.witness_bytes();
        let size = base + witness;
        assert!(size >= base);
        size
    }

    #[cfg(any(test, fuzzing))]
    pub(crate) fn weight(&self) -> usize {
        weight_from_base(self.size_without_witness(), self.witness_bytes())
    }

    #[cfg(any(test, fuzzing))]
    fn merkle_root(&self) -> crate::merkle::Root {
        crate::merkle::root(
            self.transactions_iter()
                .map(|transaction| transaction.txid().to_byte_array())
                .collect(),
        )
    }
}

impl Unmutated {
    fn check_mutation(
        header: BlockHeader,
        transactions: Option<HashedTransactions>,
        position: crate::chain::Position,
    ) -> Result<Unmutated, MutationError> {
        assert_eq!(header.hash(), position.hash());
        match position {
            crate::chain::Position::Block(block_position) => {
                assert!(header.time > block_position.prev_median_time_past());
            }
            #[cfg(any(test, fuzzing))]
            crate::chain::Position::Genesis { .. } => {}
        }
        let root = match &transactions {
            Some(transactions) => transactions.merkle_root(),
            None => crate::merkle::root(Vec::new()),
        };
        if root.hash != header.merkle_root {
            return Err(MutationError::MerkleRoot);
        }
        if root.mutated {
            return Err(MutationError::DuplicateTransactions);
        }

        let Some(transactions) = transactions else {
            return Ok(Unmutated {
                position,
                header,
                transactions: None,
            });
        };
        let Some(coinbase_input) = transactions.first.transaction().coinbase_input() else {
            return if transactions
                .iter()
                .any(|transaction| transaction.size_without_witness() == TRANSACTION_SIZE_MUTATED)
            {
                Err(MutationError::TransactionOf64Bytes)
            } else {
                Ok(Unmutated {
                    position,
                    header,
                    transactions: Some(transactions),
                })
            };
        };

        let commitment = if position.height() >= position.network().segwit_height() {
            witness_commitment(transactions.first.transaction())
        } else {
            None
        };
        if let Some(commitment) = commitment {
            let reserved_value = coinbase_input
                .witness
                .reserved_value()
                .ok_or(MutationError::WitnessReservedValue)?;
            let witness_root = witness_merkle_root(
                transactions
                    .rest
                    .iter()
                    .map(crate::transaction::HashedTransaction::wtxid),
            );
            let committed =
                bitcoin_hashes::sha256d::Hash::hash([witness_root, reserved_value].as_flattened());
            return if committed.as_byte_array() == commitment {
                Ok(Unmutated {
                    position,
                    header,
                    transactions: Some(transactions),
                })
            } else {
                Err(MutationError::WitnessMerkleRoot)
            };
        }

        if transactions
            .iter()
            .any(crate::transaction::HashedTransaction::has_witness)
        {
            return Err(MutationError::UnexpectedWitness);
        }
        Ok(Unmutated {
            position,
            header,
            transactions: Some(transactions),
        })
    }

    fn check_consensus(self) -> Result<(Checked, usize), BlockError> {
        assert_eq!(self.header.hash(), self.position.hash());
        let Some(transactions) = self.transactions else {
            return Err(BlockError::Empty);
        };
        let base_size = transactions.block_base_size();
        if base_size > crate::transaction::BLOCK_BASE_SIZE_MAX {
            return Err(BlockError::BaseSizeTooLarge);
        }
        assert!(transactions.len() <= BLOCK_TRANSACTIONS_COUNT_MAX);
        let witness_bytes = transactions.witness_bytes();
        if transactions.first.transaction().coinbase_input().is_none() {
            return Err(BlockError::CoinbaseMissing);
        }
        if transactions
            .rest
            .iter()
            .any(|transaction| transaction.transaction().coinbase_input().is_some())
        {
            return Err(BlockError::MultipleCoinbases);
        }

        let network = self.position.network();
        if self.position.height() > 0
            && let Some(challenge) = network.signet_challenge()
        {
            crate::signet::check_solution(
                &challenge,
                &self.header,
                transactions.first.transaction(),
                transactions
                    .rest
                    .iter()
                    .map(crate::transaction::HashedTransaction::txid),
            )
            .map_err(BlockError::SignetSolution)?;
        }
        let (height, lock_time_cutoff, bip34_height) = match self.position {
            crate::chain::Position::Block(block) => {
                assert!(self.header.time > block.prev_median_time_past());
                let lock_time_cutoff = if block.height() >= network.csv_height() {
                    block.prev_median_time_past()
                } else {
                    self.header.time
                };
                let bip34_height =
                    (block.height() >= network.bip34_height()).then_some(block.height());
                (block.height().get(), lock_time_cutoff, bip34_height)
            }
            #[cfg(any(test, fuzzing))]
            crate::chain::Position::Genesis { .. } => (0, self.header.time, None),
        };

        let mut seen_outpoints = std::collections::HashSet::new();
        let coinbase = transactions
            .first
            .into_checked_coinbase()
            .map_err(BlockError::Transaction)?;
        let mut sigops = coinbase.legacy_sigop_count();
        let mut all_final = coinbase.is_final(height, lock_time_cutoff);
        let mut rest = Vec::with_capacity(transactions.rest.len());
        for transaction in transactions.rest {
            let checked = transaction
                .into_checked_regular(&mut seen_outpoints)
                .map_err(BlockError::Transaction)?;
            sigops = sigops.saturating_add(checked.legacy_sigop_count());
            if !checked.is_final(height, lock_time_cutoff) {
                all_final = false;
            }
            rest.push(checked);
        }
        if sigops > LEGACY_SIGOPS_MAX {
            return Err(BlockError::SigOpsTooMany);
        }
        if !all_final {
            return Err(BlockError::NonFinalTransaction);
        }
        if let Some(bip34_height) = bip34_height {
            let expected = encode_bip34_height(bip34_height);
            if !coinbase.script_sig().starts_with(expected.as_slice()) {
                return Err(BlockError::CoinbaseHeight);
            }
        }
        if weight_from_base(base_size, witness_bytes) > crate::transaction::BLOCK_WEIGHT_MAX {
            return Err(BlockError::WeightTooLarge);
        }
        let checked = Checked {
            header: self.header,
            coinbase,
            rest: std::sync::Arc::from(rest),
        };
        Ok((checked, base_size + witness_bytes))
    }
}

struct ScannedTransaction<'a> {
    span: crate::transaction::RawTransactionSpan<'a>,
    txid: bitcoin_hashes::sha256d::Hash,
}

fn scan_block_transactions<'a>(
    input: &mut &'a [u8],
) -> Result<(Vec<ScannedTransaction<'a>>, Vec<[u8; 32]>), crate::serialize::Error> {
    let count = crate::serialize::read_compact_size(input)?;
    let capacity = count.min(
        input.len() / <crate::transaction::Transaction as crate::transaction::SizeMin>::SIZE_MIN,
    );
    let mut spans = Vec::with_capacity(capacity);
    let mut txids = Vec::with_capacity(capacity);
    for _ in 0..count {
        let span = crate::transaction::scan_raw(input)?;
        let txid = span.txid();
        txids.push(txid.to_byte_array());
        spans.push(ScannedTransaction { span, txid });
    }
    assert_eq!(spans.len(), count);
    assert_eq!(txids.len(), count);
    Ok((spans, txids))
}

fn check_scanned_mutation(
    header: BlockHeader,
    spans: &[ScannedTransaction<'_>],
    txids: Vec<[u8; 32]>,
    position: crate::chain::Position,
) -> Result<bool, MutationError> {
    assert_eq!(header.hash(), position.hash());
    match position {
        crate::chain::Position::Block(block_position) => {
            assert!(header.time > block_position.prev_median_time_past());
        }
        #[cfg(any(test, fuzzing))]
        crate::chain::Position::Genesis { .. } => {}
    }
    let root = crate::merkle::root(txids);
    if root.hash != header.merkle_root {
        return Err(MutationError::MerkleRoot);
    }
    if root.mutated {
        return Err(MutationError::DuplicateTransactions);
    }
    let Some((first, rest)) = spans.split_first() else {
        return Ok(false);
    };
    if !first.span.is_coinbase() {
        return if spans
            .iter()
            .any(|transaction| transaction.span.size_without_witness() == TRANSACTION_SIZE_MUTATED)
        {
            Err(MutationError::TransactionOf64Bytes)
        } else {
            Ok(false)
        };
    }
    let commitment = if position.height() >= position.network().segwit_height() {
        first.span.last_matching_output_script(|script_pubkey| {
            script_pubkey
                .strip_prefix(&WITNESS_COMMITMENT_HEADER)?
                .first_chunk::<32>()
        })
    } else {
        None
    };
    if let Some(commitment) = commitment {
        let reserved_value = first
            .span
            .coinbase_witness_reserved_value()
            .ok_or(MutationError::WitnessReservedValue)?;
        let witness_root = witness_merkle_root(rest.iter().map(|transaction| {
            transaction
                .span
                .wtxid_if_witness()
                .unwrap_or(transaction.txid)
        }));
        let committed =
            bitcoin_hashes::sha256d::Hash::hash([witness_root, reserved_value].as_flattened());
        return if committed.as_byte_array() == commitment {
            Ok(true)
        } else {
            Err(MutationError::WitnessMerkleRoot)
        };
    }
    if spans
        .iter()
        .any(|transaction| transaction.span.has_witness())
    {
        return Err(MutationError::UnexpectedWitness);
    }
    Ok(true)
}

fn check_scanned_consensus(
    header: BlockHeader,
    spans: &[ScannedTransaction<'_>],
    first_is_coinbase: bool,
    position: crate::chain::Position,
) -> Result<(Checked, usize), BlockError> {
    assert_eq!(header.hash(), position.hash());
    let Some((first, rest)) = spans.split_first() else {
        return Err(BlockError::Empty);
    };
    let base_size = block_base_size_from_sizes(
        spans.len(),
        spans
            .iter()
            .map(|transaction| transaction.span.size_without_witness()),
    );
    if base_size > crate::transaction::BLOCK_BASE_SIZE_MAX {
        return Err(BlockError::BaseSizeTooLarge);
    }
    assert!(spans.len() <= BLOCK_TRANSACTIONS_COUNT_MAX);
    let witness_bytes = block_witness_bytes_from_sizes(
        spans
            .iter()
            .map(|transaction| transaction.span.witness_bytes()),
    );
    if !first_is_coinbase {
        return Err(BlockError::CoinbaseMissing);
    }
    if rest
        .iter()
        .any(|transaction| transaction.span.is_coinbase())
    {
        return Err(BlockError::MultipleCoinbases);
    }

    let network = position.network();
    if position.height() > 0
        && let Some(challenge) = network.signet_challenge()
    {
        let coinbase = first.span.decode_transaction();
        crate::signet::check_solution(
            &challenge,
            &header,
            &coinbase,
            rest.iter().map(|transaction| transaction.txid),
        )
        .map_err(BlockError::SignetSolution)?;
    }
    let (height, lock_time_cutoff, bip34_height) = match position {
        crate::chain::Position::Block(block) => {
            assert!(header.time > block.prev_median_time_past());
            let lock_time_cutoff = if block.height() >= network.csv_height() {
                block.prev_median_time_past()
            } else {
                header.time
            };
            let bip34_height = (block.height() >= network.bip34_height()).then_some(block.height());
            (block.height().get(), lock_time_cutoff, bip34_height)
        }
        #[cfg(any(test, fuzzing))]
        crate::chain::Position::Genesis { .. } => (0, header.time, None),
    };

    let coinbase = first
        .span
        .decode_checked_coinbase(first.txid)
        .map_err(BlockError::Transaction)?;
    let mut sigops = coinbase.legacy_sigop_count();
    let mut all_final = coinbase.is_final(height, lock_time_cutoff);
    let mut seen_outpoints = std::collections::HashSet::new();
    let mut checked_rest = Vec::with_capacity(rest.len());
    for transaction in rest {
        let checked = transaction
            .span
            .decode_checked_regular(transaction.txid, &mut seen_outpoints)
            .map_err(BlockError::Transaction)?;
        sigops = sigops.saturating_add(checked.legacy_sigop_count());
        if !checked.is_final(height, lock_time_cutoff) {
            all_final = false;
        }
        checked_rest.push(checked);
    }
    if sigops > LEGACY_SIGOPS_MAX {
        return Err(BlockError::SigOpsTooMany);
    }
    if !all_final {
        return Err(BlockError::NonFinalTransaction);
    }
    if let Some(bip34_height) = bip34_height {
        let expected = encode_bip34_height(bip34_height);
        if !coinbase.script_sig().starts_with(expected.as_slice()) {
            return Err(BlockError::CoinbaseHeight);
        }
    }
    if weight_from_base(base_size, witness_bytes) > crate::transaction::BLOCK_WEIGHT_MAX {
        return Err(BlockError::WeightTooLarge);
    }
    let checked = Checked {
        header,
        coinbase,
        rest: std::sync::Arc::from(checked_rest),
    };
    Ok((checked, base_size + witness_bytes))
}

fn decode_and_check_raw_body(
    header: BlockHeader,
    position: crate::chain::Position,
    input: &mut &[u8],
) -> Result<(Checked, usize), DecodeAndCheckError> {
    let (spans, txids) = scan_block_transactions(input).map_err(DecodeAndCheckError::Decode)?;
    let first_is_coinbase = check_scanned_mutation(header, &spans, txids, position)
        .map_err(|error| DecodeAndCheckError::Check(CheckError::Mutated(error)))?;
    check_scanned_consensus(header, &spans, first_is_coinbase, position)
        .map_err(|error| DecodeAndCheckError::Check(CheckError::Invalid(error)))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Bip34Height {
    bytes: [u8; BIP34_HEIGHT_BYTES_MAX],
    length: usize,
}

impl Bip34Height {
    pub(crate) fn as_slice(&self) -> &[u8] {
        assert!(self.length >= 1);
        assert!(self.length <= BIP34_HEIGHT_BYTES_MAX);
        &self.bytes[..self.length]
    }
}

pub(crate) fn encode_bip34_height(height: std::num::NonZeroUsize) -> Bip34Height {
    let mut out = [0; BIP34_HEIGHT_BYTES_MAX];
    let value = height.get();
    if value <= 16 {
        let opcode = crate::script::OP_1_OFFSET + u8::try_from(value).expect("value is at most 16");
        assert!(opcode > crate::script::OP_1_OFFSET);
        assert!(opcode <= crate::script::OP_1_OFFSET + 16);
        out[0] = opcode;
        return Bip34Height {
            bytes: out,
            length: 1,
        };
    }
    let payload = &mut out[1..];
    let mut remaining = value;
    let mut payload_length = 0;
    for _ in 0..size_of::<usize>() {
        if remaining == 0 {
            break;
        }
        payload[payload_length] = remaining.to_le_bytes()[0];
        payload_length += 1;
        remaining >>= 8;
    }
    assert_eq!(remaining, 0);
    assert!(payload_length >= 1);
    assert!(payload_length <= size_of::<usize>());
    if payload[payload_length - 1] & 0x80 != 0 {
        payload[payload_length] = 0;
        payload_length += 1;
    }
    assert_eq!(payload[payload_length - 1] & 0x80, 0);
    assert!(payload[payload_length - 1] != 0 || payload[payload_length - 2] & 0x80 != 0);
    out[0] = u8::try_from(payload_length).expect("encoded usize fits in a direct script push");
    assert!(out[0] < crate::script::OP_PUSHDATA1);
    let total = 1 + payload_length;
    assert!(total >= 2);
    assert!(total <= BIP34_HEIGHT_BYTES_MAX);
    assert_eq!(usize::from(out[0]) + 1, total);
    Bip34Height {
        bytes: out,
        length: total,
    }
}

fn witness_merkle_root(
    after_coinbase: impl Iterator<Item = bitcoin_hashes::sha256d::Hash>,
) -> [u8; 32] {
    let coinbase_wtxid = [0; 32];
    let wtxids = after_coinbase.map(bitcoin_hashes::Sha256d::to_byte_array);
    crate::merkle::root(std::iter::once(coinbase_wtxid).chain(wtxids).collect()).hash
}

pub(crate) fn witness_commitment_script(
    after_coinbase: impl Iterator<Item = bitcoin_hashes::sha256d::Hash>,
    reserved_value: [u8; 32],
) -> Vec<u8> {
    let witness_root = witness_merkle_root(after_coinbase);
    let committed =
        bitcoin_hashes::sha256d::Hash::hash([witness_root, reserved_value].as_flattened());
    let mut script = WITNESS_COMMITMENT_HEADER.to_vec();
    script.extend_from_slice(committed.as_byte_array());
    script
}

fn output_commitment(output: &crate::transaction::TxOut) -> Option<&[u8; 32]> {
    output
        .script_pubkey
        .strip_prefix(&WITNESS_COMMITMENT_HEADER)?
        .first_chunk()
}

pub(crate) fn witness_commitment(coinbase: &crate::transaction::Transaction) -> Option<&[u8; 32]> {
    coinbase.outputs().iter().rev().find_map(output_commitment)
}

pub(crate) fn witness_commitment_index(
    coinbase: &crate::transaction::Transaction,
) -> Option<usize> {
    coinbase
        .outputs()
        .iter()
        .rposition(|output| output_commitment(output).is_some())
}

impl Encode for Block {
    fn encode(&self, out: &mut Vec<u8>) {
        self.header.encode(out);
        match &self.transactions {
            None => crate::serialize::write_compact_size(out, 0),
            Some(transactions) => {
                crate::serialize::write_compact_size(out, transactions.len());
                for transaction in transactions.iter() {
                    transaction.encode(out);
                }
            }
        }
    }
}

impl Decode for Block {
    fn decode(input: &mut &[u8]) -> Result<Self, crate::serialize::Error> {
        let header = BlockHeader::decode(input)?;
        Self::decode_body(header, input)
    }
}

impl std::fmt::Display for MutationError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            MutationError::MerkleRoot => {
                write!(
                    f,
                    "the merkle root of the transactions is not the one in the header"
                )
            }
            MutationError::DuplicateTransactions => {
                write!(f, "the transactions repeat a part of the merkle tree")
            }
            MutationError::TransactionOf64Bytes => {
                write!(
                    f,
                    "the first transaction is not a coinbase, and a transaction has 64 bytes"
                )
            }
            MutationError::WitnessReservedValue => {
                write!(f, "the coinbase witness is not one item of 32 bytes")
            }
            MutationError::WitnessMerkleRoot => {
                write!(f, "the witness merkle root is not the one in the coinbase")
            }
            MutationError::UnexpectedWitness => {
                write!(
                    f,
                    "a transaction has a witness, but the coinbase has no witness commitment"
                )
            }
        }
    }
}

impl std::error::Error for MutationError {}

impl std::fmt::Display for BlockError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            BlockError::Empty => write!(f, "the block has no transactions"),
            BlockError::BaseSizeTooLarge => {
                write!(
                    f,
                    "the block is larger than {} bytes without witness",
                    crate::transaction::BLOCK_BASE_SIZE_MAX
                )
            }
            BlockError::CoinbaseMissing => write!(f, "the first transaction is not a coinbase"),
            BlockError::MultipleCoinbases => write!(f, "more than one transaction is a coinbase"),
            BlockError::SignetSolution(error) => write!(f, "invalid signet solution: {error}"),
            BlockError::Transaction(error) => write!(f, "{error}"),
            BlockError::SigOpsTooMany => {
                write!(f, "the legacy sigop cost is above {SIGOPS_COST_MAX}")
            }
            BlockError::NonFinalTransaction => write!(f, "a transaction is not final"),
            BlockError::CoinbaseHeight => {
                write!(
                    f,
                    "the coinbase scriptSig does not start with the block height"
                )
            }
            BlockError::WeightTooLarge => {
                write!(
                    f,
                    "the block weight is above {}",
                    crate::transaction::BLOCK_WEIGHT_MAX
                )
            }
        }
    }
}

impl std::error::Error for BlockError {}

impl std::fmt::Display for CheckError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            CheckError::Mutated(error) => write!(f, "{error}"),
            CheckError::Invalid(error) => write!(f, "{error}"),
        }
    }
}

impl std::error::Error for CheckError {}

#[cfg(any(test, fuzzing))]
#[cfg_attr(false, mutants::skip)]
pub(crate) mod fuzz {
    use crate::serialize::{Decode, Encode};

    pub(crate) fn op_true_signet() -> crate::chainparams::Network {
        static NETWORK: std::sync::OnceLock<crate::chainparams::Network> =
            std::sync::OnceLock::new();
        *NETWORK.get_or_init(|| {
            crate::chainparams::SignetConfig::from_hex("51")
                .expect("OP_TRUE is a challenge")
                .into_network()
        })
    }

    fn networks() -> [crate::chainparams::Network; 4] {
        [
            crate::chainparams::Network::Mainnet,
            crate::chainparams::Network::Testnet4,
            op_true_signet(),
            crate::chainparams::Network::Regtest,
        ]
    }

    fn assert_raw_scan_matches_decode(data: &[u8]) {
        let mut input = data;
        if super::BlockHeader::decode(&mut input).is_err() {
            return;
        }
        let Ok(count) = crate::serialize::read_compact_size(&mut input) else {
            return;
        };
        for _ in 0..count {
            let start = input;
            let mut scan_input = start;
            let mut previous_outputs = Vec::new();
            let mut output_scripts = Vec::new();
            let scanned = crate::transaction::scan_raw_with_inputs_and_outputs(
                &mut scan_input,
                |outpoint| previous_outputs.push(outpoint),
                |script| output_scripts.push(script),
            );
            let decoded = crate::transaction::Transaction::decode(&mut input);
            let mut hashed_input = start;
            let hashed = crate::transaction::HashedTransaction::decode(&mut hashed_input);
            let (span, transaction) = match (scanned, decoded) {
                (Ok(span), Ok(transaction)) => (span, transaction),
                (scanned, decoded) => {
                    let error = decoded.err();
                    assert_eq!(scanned.err(), error);
                    assert_eq!(hashed.err(), error);
                    return;
                }
            };
            assert_eq!(scan_input, input);
            assert_eq!(span.raw(), &start[..start.len() - input.len()]);
            assert_eq!(span.txid(), transaction.txid());
            assert_eq!(
                span.size_without_witness(),
                transaction.size_without_witness()
            );
            assert_eq!(span.witness_bytes(), transaction.witness_bytes());
            assert!(
                transaction
                    .inputs()
                    .iter()
                    .map(|input| input.previous_output)
                    .eq(previous_outputs)
            );
            assert!(
                transaction
                    .outputs()
                    .iter()
                    .map(|output| output.script_pubkey.as_slice())
                    .eq(output_scripts)
            );
            assert_eq!(hashed_input, input);
            assert_eq!(
                hashed,
                Ok(crate::transaction::HashedTransaction::new(transaction))
            );
        }
    }

    fn assert_scan_summary_matches_decode_exact(data: &[u8]) {
        let summary = super::Block::scan_summary(data);
        let Some(block) = super::Block::decode_exact(data) else {
            assert_eq!(summary, None);
            return;
        };
        let summary = summary.expect("decode_exact succeeded");
        assert_eq!(summary.header, block.header);
        assert_eq!(summary.size_without_witness(), block.size_without_witness());
        assert_eq!(summary.size_with_witness(), block.size_with_witness());
        assert_eq!(summary.weight(), block.weight());
        match (summary.transactions, block.transactions) {
            (Some(summary_txs), Some(block_txs)) => {
                assert_eq!(summary_txs.first, block_txs.first);
                let expected_txids: Vec<_> = block_txs
                    .iter()
                    .map(crate::transaction::Transaction::txid)
                    .collect();
                assert_eq!(summary_txs.txids, expected_txids);
            }
            (None, None) => {}
            _ => panic!("summary transaction presence disagreed with decode_exact"),
        }
    }

    fn assert_find_matches_decode_exact(data: &[u8]) {
        let find = |target| {
            let found = super::Block::find_raw_transaction(data, target);
            let stored = super::Block::find_stored_transaction(data, target)
                .map(|found| found.map(crate::transaction::IdentifiedRawTransaction::raw));
            assert_eq!(stored, found);
            found
        };
        let missing = bitcoin_hashes::sha256d::Hash::from_byte_array([0; 32]);
        let Some(block) = super::Block::decode_exact(data) else {
            assert_eq!(find(missing), Err(super::RawBlockTransactionError::Decode));
            return;
        };
        let Some(transactions) = block.transactions else {
            assert_eq!(find(missing), Err(super::RawBlockTransactionError::Empty));
            return;
        };
        assert_eq!(find(missing), Ok(None));
        let target = transactions
            .rest
            .last()
            .unwrap_or(&transactions.first)
            .txid();
        let mut encoded = Vec::new();
        transactions
            .iter()
            .find(|transaction| transaction.txid() == target)
            .expect("the target is a txid of this block")
            .encode(&mut encoded);
        assert_eq!(find(target), Ok(Some(encoded.as_slice())));
    }

    const LARGE_BLOCK_ONE_IN: u32 = 256;

    const SIZE_MARKER: u8 = 0xf0;

    const SIGOPS_MARKER: u8 = 0xf1;

    const HEIGHT_RAISE_MAX: usize = 16;

    struct Repaired {
        position: crate::chain::BlockPosition,
        block: super::Block,
        commits: bool,
    }

    fn repair(block: &super::Block, may_be_large: bool) -> Option<Repaired> {
        let transactions = block.transactions.as_ref()?;
        let coinbase = &transactions.first;
        let input = coinbase.coinbase_input()?;
        let prev_median_time_past = block.header.time.checked_sub(1)?;
        let [network_byte, height_byte, commit_byte, extra_byte] =
            block.header.version.to_le_bytes();
        let networks = networks();
        let network = networks[usize::from(network_byte) % networks.len()];
        let base_height = [
            1,
            network.bip34_height().get(),
            network.csv_height().get(),
            network.segwit_height().max(1),
        ][usize::from(height_byte) % 4];
        let height = std::num::NonZeroUsize::MIN
            .saturating_add(base_height - 1 + usize::from(height_byte >> 4) % HEIGHT_RAISE_MAX);

        let mut script_sig = super::encode_bip34_height(height).as_slice().to_vec();
        script_sig.extend_from_slice(&input.script_sig);
        script_sig.resize(script_sig.len().clamp(2, 100), 0);
        let mut outputs = coinbase.outputs().to_vec();
        match extra_byte {
            SIGOPS_MARKER if may_be_large => outputs.push(crate::transaction::TxOut {
                value: 0,
                script_pubkey: vec![0xae; 980 + usize::from(network_byte >> 2)],
            }),
            SIZE_MARKER if may_be_large => outputs.push(crate::transaction::TxOut {
                value: 0,
                script_pubkey: vec![
                    0;
                    crate::transaction::BLOCK_BASE_SIZE_MAX
                        - block.size_without_witness().min(1024)
                        - usize::from(network_byte)
                ],
            }),
            _ => {}
        }
        let has_witness = transactions
            .rest
            .iter()
            .any(crate::transaction::Transaction::has_witness);
        let commits =
            height.get() >= network.segwit_height() && (has_witness || commit_byte % 2 == 0);
        let witness = if commits {
            let reserved_value = [commit_byte; 32];
            outputs.push(crate::transaction::TxOut {
                value: 0,
                script_pubkey: super::witness_commitment_script(
                    transactions
                        .rest
                        .iter()
                        .map(crate::transaction::Transaction::wtxid),
                    reserved_value,
                ),
            });
            crate::transaction::Witness::from_reserved_value(reserved_value)
        } else {
            crate::transaction::Witness::default()
        };
        let first = crate::transaction::Transaction::new(
            coinbase.version,
            vec![crate::transaction::TxIn {
                script_sig,
                witness,
                ..input.clone()
            }],
            outputs,
            if commit_byte < 0xe0 {
                0
            } else {
                block.header.nonce
            },
        )?;
        let mut repaired = super::Block {
            header: block.header,
            transactions: Some(super::Transactions {
                first,
                rest: transactions.rest.clone(),
            }),
        };
        repaired.header.merkle_root = repaired.merkle_root().hash;
        Some(Repaired {
            position: crate::chain::BlockPosition::new(
                network,
                height,
                repaired.header.hash(),
                prev_median_time_past,
            ),
            block: repaired,
            commits,
        })
    }

    fn repaired_check(block: &super::Block, may_be_large: bool) {
        let Some(Repaired {
            position,
            block,
            commits,
        }) = repair(block, may_be_large)
        else {
            return;
        };
        let mut raw = Vec::new();
        block.encode(&mut raw);
        let matched = super::MatchedHeader::new(position, block.header)
            .expect("the position has the hash of the header");
        assert_eq!(matched.position(), position);
        let mut body = &raw[super::BLOCK_HEADER_SIZE..];
        let downloaded = matched
            .decode_body(&mut body)
            .expect("the encoded body decodes");
        assert!(body.is_empty());
        let result = downloaded.check();
        assert_eq!(
            result.as_ref().map(|checked| &checked.checked),
            super::PositionedBlock::new(block.clone(), position.position())
                .expect("the position has the hash of the header")
                .check()
                .as_ref()
        );
        let from_raw = super::CheckedBlock::decode_raw(position, &raw);
        assert_eq!(from_raw.as_ref(), result.as_ref().ok());

        let transactions = block.transactions.as_ref().expect("a repaired coinbase");
        match &result {
            Ok(checked) => {
                assert!(block.size_without_witness() <= crate::transaction::BLOCK_BASE_SIZE_MAX);
                assert!(block.weight() <= crate::transaction::BLOCK_WEIGHT_MAX);
                assert_eq!(checked.raw(), raw);
                assert_eq!(checked.buffered_bytes(), raw.len());
                assert_eq!(checked.position(), position);
                assert_eq!(checked.height(), position.height());
                assert_eq!(checked.header(), block.header);
                assert_eq!(checked.transactions_count().get(), transactions.len());
                assert_eq!(checked.rest().len(), transactions.rest.len());
                assert_eq!(checked.rest_shared().len(), transactions.rest.len());
                assert_eq!(checked.coinbase().txid(), transactions.first.txid());
                let outputs_count: usize = transactions
                    .iter()
                    .map(|transaction| transaction.outputs().len())
                    .sum();
                assert_eq!(checked.outputs_count() as usize, outputs_count);
            }
            Err(super::CheckError::Mutated(error)) => {
                let has_witness = transactions
                    .iter()
                    .any(crate::transaction::Transaction::has_witness);
                match error {
                    super::MutationError::DuplicateTransactions => {}
                    super::MutationError::UnexpectedWitness => {
                        assert!(!commits);
                        assert!(has_witness);
                    }
                    super::MutationError::WitnessReservedValue
                    | super::MutationError::WitnessMerkleRoot => assert!(!commits),
                    super::MutationError::MerkleRoot
                    | super::MutationError::TransactionOf64Bytes => {
                        panic!("a repaired block gives {error:?}")
                    }
                }
            }
            Err(super::CheckError::Invalid(error)) => match error {
                super::BlockError::BaseSizeTooLarge => {
                    assert!(block.size_without_witness() > crate::transaction::BLOCK_BASE_SIZE_MAX)
                }
                super::BlockError::WeightTooLarge => {
                    assert!(block.weight() > crate::transaction::BLOCK_WEIGHT_MAX);
                }
                super::BlockError::Empty
                | super::BlockError::CoinbaseMissing
                | super::BlockError::CoinbaseHeight => {
                    panic!("a repaired block gives {error:?}")
                }
                super::BlockError::SignetSolution(error) => {
                    assert_eq!(position.network(), op_true_signet());
                    assert_eq!(
                        *error == crate::signet::SolutionError::CommitmentMissing,
                        !commits
                    );
                }
                super::BlockError::MultipleCoinbases
                | super::BlockError::Transaction(_)
                | super::BlockError::SigOpsTooMany
                | super::BlockError::NonFinalTransaction => {}
            },
        }

        raw.push(0);
        assert_eq!(super::CheckedBlock::decode_raw(position, &raw), None);
        let mut other_header = block.header;
        other_header.nonce ^= 1;
        assert_eq!(super::MatchedHeader::new(position, other_header), None);
        if commits && !matches!(result, Err(super::CheckError::Mutated(_))) {
            changed_commitment_check(position, &block);
        }
    }

    fn changed_commitment_check(position: crate::chain::BlockPosition, block: &super::Block) {
        let transactions = block.transactions.as_ref().expect("a repaired coinbase");
        for (witness, error) in [
            (
                crate::transaction::Witness::default(),
                super::MutationError::WitnessReservedValue,
            ),
            (
                crate::transaction::Witness::from_reserved_value(
                    block.header.hash().to_byte_array(),
                ),
                super::MutationError::WitnessMerkleRoot,
            ),
        ] {
            let mut changed = block.clone();
            changed.transactions = Some(super::Transactions {
                first: transactions
                    .first
                    .with_coinbase_witness(witness)
                    .expect("the first transaction is a coinbase"),
                rest: transactions.rest.clone(),
            });
            assert_eq!(
                super::PositionedBlock::new(changed, position.position())
                    .expect("the witness does not change the hash")
                    .check(),
                Err(super::CheckError::Mutated(error))
            );
        }
    }

    pub fn block(data: &[u8]) {
        assert_raw_scan_matches_decode(data);
        assert_scan_summary_matches_decode_exact(data);
        assert_find_matches_decode_exact(data);

        let mut input = data;
        let Ok(block) = super::Block::decode(&mut input) else {
            return;
        };
        let mut encoded = Vec::new();
        block.encode(&mut encoded);
        assert_eq!(encoded, data[..data.len() - input.len()]);
        assert_eq!(block.size_with_witness(), encoded.len());
        assert_eq!(
            block.weight(),
            block
                .size_without_witness()
                .saturating_mul(crate::transaction::WITNESS_SCALE_FACTOR - 1)
                .saturating_add(encoded.len())
        );
        for transaction in block.transactions_iter() {
            assert_eq!(
                transaction.txid() == transaction.wtxid(),
                !transaction.has_witness()
            );
        }

        let may_be_large = crate::serialize::fuzz::is_sampled(data, LARGE_BLOCK_ONE_IN);
        repaired_check(&block, may_be_large);

        let mut rooted = block.clone();
        rooted.header.merkle_root = block.merkle_root().hash;
        let prev_median_time_past = block.header.time.saturating_sub(1);
        for network in networks()
            .into_iter()
            .chain([crate::chainparams::Network::Signet])
        {
            for height in [
                0,
                network.bip34_height().get(),
                network.csv_height().get(),
                network.segwit_height(),
            ] {
                let make_position = |block: &super::Block| match std::num::NonZeroUsize::new(height)
                {
                    Some(height) => {
                        crate::chain::Position::Block(crate::chain::BlockPosition::new(
                            network,
                            height,
                            block.header.hash(),
                            prev_median_time_past,
                        ))
                    }
                    None => crate::chain::Position::genesis(network, block.header.hash()),
                };
                let rooted_position = make_position(&rooted);
                let block_position = make_position(&block);
                let Some(rooted_positioned) =
                    super::PositionedBlock::new(rooted.clone(), rooted_position)
                else {
                    assert_eq!(block.header.time, 0);
                    assert_eq!(
                        super::PositionedBlock::new(block.clone(), block_position),
                        None
                    );
                    continue;
                };
                let rooted_result = rooted_positioned.check().map(|_| ());
                assert_ne!(
                    rooted_result,
                    Err(super::CheckError::Mutated(super::MutationError::MerkleRoot))
                );
                let block_result = super::PositionedBlock::new(block.clone(), block_position)
                    .expect("same header time and matching hash")
                    .check()
                    .map(|_| ());
                assert_eq!(
                    block_result,
                    if block.header.merkle_root == rooted.header.merkle_root {
                        rooted_result
                    } else {
                        Err(super::CheckError::Mutated(super::MutationError::MerkleRoot))
                    }
                );
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use crate::serialize::{Decode, Encode};

    #[test]
    fn header_decodes_prev_in_wire_order() {
        let payload = crate::fixtures::headers_payload();
        let (count, mut input) = payload.split_first().unwrap();
        assert_eq!(*count, 2);
        let header = super::BlockHeader::decode(&mut input).unwrap();

        assert_eq!(
            header.prev,
            crate::fixtures::hash_from_display_hex(
                "0f9188f13cb7b2c71f2a335e3a4fc328bf5beb436012afca590b1a11466e2206"
            )
        );
    }

    #[test]
    fn header_to_bytes_matches_encode_and_hashes_on_stack() {
        let header = super::BlockHeader {
            version: -0x1234_5678,
            prev: bitcoin_hashes::sha256d::Hash::from_byte_array([0x11; 32]),
            merkle_root: [0x22; 32],
            time: 0x3344_5566,
            bits: 0x7788_99aa,
            nonce: 0xbbcc_ddee,
        };
        let bytes = header.to_bytes();
        let mut encoded = Vec::new();
        header.encode(&mut encoded);
        assert_eq!(bytes.as_slice(), encoded.as_slice());
        let mut input = bytes.as_slice();
        assert_eq!(super::BlockHeader::decode(&mut input), Ok(header));
        assert!(input.is_empty());
        assert_eq!(header.hash(), bitcoin_hashes::sha256d::Hash::hash(&bytes));
    }

    fn block_103() -> super::Block {
        crate::fixtures::block(crate::fixtures::REGTEST_BLOCK_103)
    }

    fn with_merkle_root(mut block: super::Block) -> super::Block {
        block.header.merkle_root = block.merkle_root().hash;
        block
    }

    fn witness(bytes: &[u8]) -> crate::transaction::Witness {
        crate::transaction::Witness::decode(&mut &bytes[..]).unwrap()
    }

    const REGTEST: crate::chainparams::Network = crate::chainparams::Network::Regtest;

    fn position_at(
        block: &super::Block,
        network: crate::chainparams::Network,
        height: usize,
        prev_median_time_past: u32,
    ) -> crate::chain::Position {
        match std::num::NonZeroUsize::new(height) {
            Some(height) => crate::chain::Position::Block(crate::chain::BlockPosition::new(
                network,
                height,
                block.header.hash(),
                prev_median_time_past,
            )),
            None => crate::chain::Position::genesis(network, block.header.hash()),
        }
    }

    fn check(
        block: super::Block,
        network: crate::chainparams::Network,
        height: usize,
    ) -> Result<(), super::CheckError> {
        let prev_median_time_past = block.header.time.checked_sub(1).unwrap();
        check_with_median_time_past(block, network, height, prev_median_time_past)
    }

    fn check_with_median_time_past(
        block: super::Block,
        network: crate::chainparams::Network,
        height: usize,
        prev_median_time_past: u32,
    ) -> Result<(), super::CheckError> {
        let position = position_at(&block, network, height, prev_median_time_past);
        let checked = super::PositionedBlock::new(block.clone(), position)
            .unwrap()
            .check()?;
        let expected = block.transactions.unwrap();
        assert_eq!(checked.header(), block.header);
        assert_eq!(checked.coinbase().txid(), expected.first.txid());
        assert_eq!(
            checked.coinbase().script_sig(),
            expected.first.inputs()[0].script_sig.as_slice()
        );
        assert_eq!(
            checked.coinbase().outputs().len().get(),
            expected.first.outputs().len()
        );
        let rest_txids: Vec<_> = checked.rest().iter().map(|tx| tx.txid()).collect();
        let expected_txids: Vec<_> = expected.rest.iter().map(|tx| tx.txid()).collect();
        assert_eq!(rest_txids, expected_txids);
        Ok(())
    }

    fn with_commitment(mut block: super::Block) -> super::Block {
        let reserved_value = [0_u8; 32];
        let transactions = block.transactions.as_mut().unwrap();
        let witness_root = super::witness_merkle_root(
            transactions
                .rest
                .iter()
                .map(crate::transaction::Transaction::wtxid),
        );
        let committed =
            bitcoin_hashes::sha256d::Hash::hash([witness_root, reserved_value].as_flattened());
        let mut script_pubkey = super::WITNESS_COMMITMENT_HEADER.to_vec();
        script_pubkey.extend_from_slice(committed.as_byte_array());
        let coinbase_witness = [&[0x01, 0x20][..], &reserved_value].concat();
        transactions.first = changed(&transactions.first, |inputs, outputs| {
            inputs[0].witness = witness(&coinbase_witness);
            outputs.retain(|output| {
                !output
                    .script_pubkey
                    .starts_with(&super::WITNESS_COMMITMENT_HEADER)
            });
            outputs.push(crate::transaction::TxOut {
                value: 0,
                script_pubkey,
            });
        });
        with_merkle_root(block)
    }

    fn valid_block_at(height: usize) -> super::Block {
        let mut script_sig = match std::num::NonZeroUsize::new(height) {
            Some(height) => super::encode_bip34_height(height).as_slice().to_vec(),
            None => Vec::new(),
        };
        if script_sig.len() < 2 {
            script_sig.resize(2, 0);
        }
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
                script_pubkey: Vec::new(),
            }],
            0,
        )
        .unwrap();
        with_merkle_root(super::Block {
            header: REGTEST.genesis(),
            transactions: Some(super::Transactions {
                first: coinbase,
                rest: Vec::new(),
            }),
        })
    }

    fn changed(
        transaction: &crate::transaction::Transaction,
        change: impl FnOnce(&mut Vec<crate::transaction::TxIn>, &mut Vec<crate::transaction::TxOut>),
    ) -> crate::transaction::Transaction {
        let mut inputs = transaction.inputs().to_vec();
        let mut outputs = transaction.outputs().to_vec();
        change(&mut inputs, &mut outputs);
        crate::transaction::Transaction::new(
            transaction.version,
            inputs,
            outputs,
            transaction.lock_time().to_u32(),
        )
        .unwrap()
    }

    #[test]
    fn position_of_another_block_is_refused() {
        let block = block_103();
        let position = crate::chain::Position::genesis(REGTEST, REGTEST.genesis().hash());
        assert_eq!(super::PositionedBlock::new(block.clone(), position), None);
        let block_position = crate::chain::BlockPosition::new(
            REGTEST,
            std::num::NonZeroUsize::MIN,
            REGTEST.genesis().hash(),
            0,
        );
        assert_eq!(
            super::MatchedHeader::new(block_position, block.header),
            None
        );

        for invalid_time_past in [block.header.time, block.header.time + 1] {
            let bad_time = crate::chain::BlockPosition::new(
                REGTEST,
                std::num::NonZeroUsize::MIN,
                block.header.hash(),
                invalid_time_past,
            );
            assert_eq!(super::MatchedHeader::new(bad_time, block.header), None);
            assert_eq!(
                super::PositionedBlock::new(block.clone(), bad_time.position()),
                None
            );
        }
        let valid_time = crate::chain::BlockPosition::new(
            REGTEST,
            std::num::NonZeroUsize::MIN,
            block.header.hash(),
            block.header.time - 1,
        );
        assert!(super::MatchedHeader::new(valid_time, block.header).is_some());
        assert!(super::PositionedBlock::new(block, valid_time.position()).is_some());
    }

    #[test]
    fn block_round_trips_with_the_txids_and_hash_of_core() {
        let block = block_103();
        let mut encoded = Vec::new();
        block.encode(&mut encoded);
        assert_eq!(
            encoded,
            crate::fixtures::hex(crate::fixtures::REGTEST_BLOCK_103)
        );
        assert_eq!(block.size_with_witness(), encoded.len());

        assert_eq!(
            block.header.hash(),
            crate::fixtures::hash_from_display_hex(
                "2e1b26f32330298af67653f3e37c35937b07ebf828864abeb68456eef3acdc31"
            )
        );
        let txids: Vec<_> = block.transactions_iter().map(|t| t.txid()).collect();
        assert_eq!(
            txids,
            [
                "efce6cee0fd4dd9f3542a8e7b1cbac943d87d22383a6a0ab358025cb2ad85927",
                "85cd22b7b5402a07a3b0cb8e4e5ea71a315e5a3c6b519cd03cf586c8b40a87f2",
                "a041d4b35c28a2577a728ae1f7300ec3cd7d35e0fcba70850a2e7ce223942176",
            ]
            .map(crate::fixtures::hash_from_display_hex)
        );
        let witnesses: Vec<_> = block.transactions_iter().map(|t| t.has_witness()).collect();
        assert_eq!(witnesses, [true, true, false]);
    }

    #[test]
    fn block_needs_each_transaction() {
        let bytes = crate::fixtures::hex(crate::fixtures::REGTEST_BLOCK_103);
        let mut input = &bytes[..bytes.len() - 1];
        assert_eq!(
            super::Block::decode(&mut input),
            Err(crate::serialize::Error::UnexpectedEnd)
        );
    }

    #[test]
    fn core_blocks_pass_all_checks() {
        let block = block_103();
        let position = position_at(&block, REGTEST, 103, block.header.time - 1);
        assert_eq!(
            super::PositionedBlock::new(block.clone(), position)
                .unwrap()
                .check()
                .unwrap()
                .transactions_count()
                .get(),
            3
        );
        let bytes = crate::fixtures::hex(crate::fixtures::REGTEST_BLOCK_103);
        let mut input = bytes.as_slice();
        let header = super::BlockHeader::decode(&mut input).unwrap();
        let height = std::num::NonZeroUsize::new(103).unwrap();
        let block_position =
            crate::chain::BlockPosition::new(REGTEST, height, header.hash(), header.time - 1);
        let checked_raw = super::PositionedBlock::new(block.clone(), block_position.position())
            .unwrap()
            .check()
            .unwrap();
        let wrong_hash = crate::chain::BlockPosition::new(
            REGTEST,
            height,
            REGTEST.genesis().hash(),
            header.time - 1,
        );
        let equal_time =
            crate::chain::BlockPosition::new(REGTEST, height, header.hash(), header.time);
        assert_eq!(
            super::CheckedBlock::from_checked(wrong_hash, checked_raw.clone()),
            None
        );
        assert_eq!(
            super::CheckedBlock::from_checked(equal_time, checked_raw),
            None
        );
        let matched = super::MatchedHeader::new(block_position, header).unwrap();
        assert_eq!(matched.position(), block_position);
        let checked = matched.decode_body(&mut input).unwrap().check().unwrap();
        assert_eq!(checked.height(), height);
        assert_eq!(checked.position().hash(), block.header.hash());
        assert_eq!(checked.transactions_count().get(), 3);
        let expected_outputs = {
            let txs = block.transactions.as_ref().unwrap();
            let rest_outputs: usize = txs
                .rest
                .iter()
                .map(|transaction| transaction.outputs().len())
                .sum();
            assert!(rest_outputs >= 1);
            (txs.first.outputs().len() + rest_outputs) as u32
        };
        assert_eq!(checked.outputs_count(), expected_outputs);

        let genesis = crate::fixtures::block(crate::fixtures::REGTEST_GENESIS_BLOCK);
        assert_eq!(genesis.header, REGTEST.genesis());
        let position = crate::chain::Position::genesis(REGTEST, genesis.header.hash());
        assert_eq!(
            super::PositionedBlock::new(genesis, position)
                .unwrap()
                .check()
                .unwrap()
                .transactions_count()
                .get(),
            1
        );
    }

    #[test]
    fn other_merkle_root_in_the_header_is_bad_txnmrklroot() {
        let mut block = block_103();
        block.header.merkle_root[0] ^= 1;
        assert_eq!(
            check(block, REGTEST, 103),
            Err(super::CheckError::Mutated(super::MutationError::MerkleRoot))
        );
    }

    #[test]
    fn duplicate_last_transaction_is_bad_txns_duplicate() {
        let mut block = block_103();
        let transactions = block.transactions.as_mut().unwrap();
        let last = transactions.rest[1].clone();
        transactions.rest.push(last);
        assert_eq!(
            check(block, REGTEST, 103),
            Err(super::CheckError::Mutated(
                super::MutationError::DuplicateTransactions
            ))
        );
    }

    #[test]
    fn other_witness_is_bad_witness_merkle_match() {
        let mut block = block_103();
        let transactions = block.transactions.as_mut().unwrap();
        transactions.rest[0] = changed(&transactions.rest[0], |inputs, _| {
            inputs[0].witness = witness(&[0x01, 0x01, 0xbb]);
        });
        assert_eq!(
            check(block, REGTEST, 103),
            Err(super::CheckError::Mutated(
                super::MutationError::WitnessMerkleRoot
            ))
        );
    }

    #[test]
    fn coinbase_witness_other_than_one_item_of_32_bytes_is_bad_witness_nonce_size() {
        let short = [&[0x01, 0x1f][..], &[0; 31]].concat();
        let two = [&[0x02, 0x20][..], &[0; 32], &[0x00]].concat();
        for coinbase_witness in [short, two] {
            let mut block = block_103();
            let transactions = block.transactions.as_mut().unwrap();
            transactions.first = changed(&transactions.first, |inputs, _| {
                inputs[0].witness = witness(&coinbase_witness);
            });
            assert_eq!(
                check(block, REGTEST, 103),
                Err(super::CheckError::Mutated(
                    super::MutationError::WitnessReservedValue
                ))
            );
        }
    }

    #[test]
    fn witness_with_no_commitment_is_unexpected_witness() {
        let mut block = block_103();
        let mut commitment = None;
        let transactions = block.transactions.as_mut().unwrap();
        transactions.first = changed(&transactions.first, |_, outputs| {
            commitment = outputs.pop();
        });
        let commitment = commitment.unwrap();
        assert_eq!(
            commitment.script_pubkey[..6],
            super::WITNESS_COMMITMENT_HEADER
        );
        assert_eq!(
            check(with_merkle_root(block), REGTEST, 103),
            Err(super::CheckError::Mutated(
                super::MutationError::UnexpectedWitness
            ))
        );
    }

    #[test]
    fn commitment_is_the_last_output_that_has_its_header() {
        let mut block = block_103();
        let mut other = block.transactions.as_ref().unwrap().first.outputs()[1].clone();
        other.script_pubkey[6] ^= 1;
        block.transactions.as_mut().unwrap().first =
            changed(&block.transactions.as_ref().unwrap().first, |_, outputs| {
                outputs.push(other.clone());
            });
        assert_eq!(
            check(with_merkle_root(block.clone()), REGTEST, 103),
            Err(super::CheckError::Mutated(
                super::MutationError::WitnessMerkleRoot
            ))
        );

        other.script_pubkey.truncate(37);
        block.transactions.as_mut().unwrap().first =
            changed(&block.transactions.as_ref().unwrap().first, |_, outputs| {
                *outputs.last_mut().unwrap() = other;
            });
        assert_eq!(check(with_merkle_root(block), REGTEST, 103), Ok(()));
    }

    #[test]
    fn witness_before_segwit_is_unexpected_witness() {
        let mainnet = crate::chainparams::Network::Mainnet;
        let mut block = block_103();
        let height_bytes =
            super::encode_bip34_height(std::num::NonZeroUsize::new(481_824).unwrap());
        let transactions = block.transactions.as_mut().unwrap();
        transactions.first = changed(&transactions.first, |inputs, _| {
            inputs[0].script_sig = height_bytes.as_slice().to_vec();
        });
        let block = with_merkle_root(block);
        assert_eq!(check(block.clone(), mainnet, 481_824), Ok(()));
        assert_eq!(
            check(block, mainnet, 481_823),
            Err(super::CheckError::Mutated(
                super::MutationError::UnexpectedWitness
            ))
        );
    }

    fn transaction_of(size: usize) -> crate::transaction::Transaction {
        let size_empty_script = 60;
        let transaction = crate::transaction::Transaction::new(
            1,
            vec![crate::transaction::TxIn {
                previous_output: crate::transaction::OutPoint {
                    txid: bitcoin_hashes::sha256d::Hash::from_byte_array([0xaa; 32]),
                    vout: 0,
                },
                script_sig: Vec::new(),
                sequence: 0,
                witness: crate::transaction::Witness::default(),
            }],
            vec![crate::transaction::TxOut {
                value: 0,
                script_pubkey: vec![0x51; size - size_empty_script],
            }],
            0,
        )
        .unwrap();
        assert_eq!(transaction.size_without_witness(), size);
        transaction
    }

    #[test]
    fn no_coinbase_and_a_transaction_of_64_bytes_is_mutated() {
        let block = |size| {
            with_merkle_root(super::Block {
                header: REGTEST.genesis(),
                transactions: Some(super::Transactions {
                    first: transaction_of(size),
                    rest: Vec::new(),
                }),
            })
        };
        assert_eq!(
            check(block(64), REGTEST, 1),
            Err(super::CheckError::Mutated(
                super::MutationError::TransactionOf64Bytes
            ))
        );
        assert_eq!(
            check(block(65), REGTEST, 1),
            Err(super::CheckError::Invalid(
                super::BlockError::CoinbaseMissing
            ))
        );
    }

    #[test]
    fn coinbase_first_and_a_transaction_of_64_bytes_is_not_mutated() {
        let mut block = valid_block_at(1);
        block
            .transactions
            .as_mut()
            .unwrap()
            .rest
            .push(transaction_of(64));
        assert_eq!(check(with_merkle_root(block), REGTEST, 1), Ok(()));
    }

    #[test]
    fn no_transactions_with_a_zero_merkle_root_is_empty() {
        let block = super::Block {
            header: super::BlockHeader {
                merkle_root: [0; 32],
                ..REGTEST.genesis()
            },
            transactions: None,
        };
        let mut encoded = Vec::new();
        block.encode(&mut encoded);
        assert_eq!(block.size_without_witness(), encoded.len());
        assert_eq!(block.size_with_witness(), encoded.len());
        assert_eq!(
            block.weight(),
            encoded.len() * crate::transaction::WITNESS_SCALE_FACTOR
        );
        assert_eq!(
            super::Block::decode(&mut encoded.as_slice()),
            Ok(block.clone())
        );
        assert_eq!(
            check(block, REGTEST, 1),
            Err(super::CheckError::Invalid(super::BlockError::Empty))
        );
    }

    #[test]
    fn base_size_limit_rejects_above_one_million_bytes() {
        let make = |target_size: usize| {
            let mut block = valid_block_at(1);
            let overhead = block.size_without_witness();
            let filler = target_size - overhead - 60 - 4;
            let tx = crate::transaction::Transaction::new(
                1,
                vec![crate::transaction::TxIn {
                    previous_output: crate::transaction::OutPoint {
                        txid: bitcoin_hashes::sha256d::Hash::from_byte_array([0x11; 32]),
                        vout: 0,
                    },
                    script_sig: Vec::new(),
                    sequence: u32::MAX,
                    witness: crate::transaction::Witness::default(),
                }],
                vec![crate::transaction::TxOut {
                    value: 0,
                    script_pubkey: vec![0x51; filler],
                }],
                0,
            )
            .unwrap();
            block.transactions.as_mut().unwrap().rest.push(tx);
            let block = with_merkle_root(block);
            assert_eq!(block.size_without_witness(), target_size);
            block
        };
        assert_eq!(
            check(make(crate::transaction::BLOCK_BASE_SIZE_MAX), REGTEST, 1),
            Ok(())
        );
        assert_eq!(
            check(
                make(crate::transaction::BLOCK_BASE_SIZE_MAX + 1),
                REGTEST,
                1
            ),
            Err(super::CheckError::Invalid(
                super::BlockError::BaseSizeTooLarge
            ))
        );

        let make_many = |target_size: usize| {
            let mut block = valid_block_at(1);
            let rest = &mut block.transactions.as_mut().unwrap().rest;
            for vout in 0..251_u32 {
                rest.push(
                    crate::transaction::Transaction::new(
                        1,
                        vec![crate::transaction::TxIn {
                            previous_output: crate::transaction::OutPoint {
                                txid: bitcoin_hashes::sha256d::Hash::from_byte_array([0x22; 32]),
                                vout,
                            },
                            script_sig: Vec::new(),
                            sequence: u32::MAX,
                            witness: crate::transaction::Witness::default(),
                        }],
                        vec![crate::transaction::TxOut {
                            value: 0,
                            script_pubkey: Vec::new(),
                        }],
                        0,
                    )
                    .unwrap(),
                );
            }
            let overhead = block.size_without_witness() + 2;
            let filler = target_size - overhead - 60 - 4;
            let filler_tx = crate::transaction::Transaction::new(
                1,
                vec![crate::transaction::TxIn {
                    previous_output: crate::transaction::OutPoint {
                        txid: bitcoin_hashes::sha256d::Hash::from_byte_array([0x22; 32]),
                        vout: 251,
                    },
                    script_sig: Vec::new(),
                    sequence: u32::MAX,
                    witness: crate::transaction::Witness::default(),
                }],
                vec![crate::transaction::TxOut {
                    value: 0,
                    script_pubkey: vec![0x51; filler],
                }],
                0,
            )
            .unwrap();
            block.transactions.as_mut().unwrap().rest.push(filler_tx);
            let block = with_merkle_root(block);
            assert_eq!(block.size_without_witness(), target_size);
            block
        };
        assert_eq!(
            check(
                make_many(crate::transaction::BLOCK_BASE_SIZE_MAX),
                REGTEST,
                1
            ),
            Ok(())
        );
        assert_eq!(
            check(
                make_many(crate::transaction::BLOCK_BASE_SIZE_MAX + 1),
                REGTEST,
                1
            ),
            Err(super::CheckError::Invalid(
                super::BlockError::BaseSizeTooLarge
            ))
        );
    }

    #[test]
    fn second_coinbase_is_multiple_coinbases() {
        let mut block = valid_block_at(1);
        let transactions = block.transactions.as_mut().unwrap();
        let mut second = transactions.first.clone();
        second = changed(&second, |inputs, _| {
            inputs[0].script_sig.push(0x99);
        });
        transactions.rest.push(second);
        assert_eq!(
            check(with_merkle_root(block), REGTEST, 1),
            Err(super::CheckError::Invalid(
                super::BlockError::MultipleCoinbases
            ))
        );
    }

    #[test]
    fn transaction_check_error_propagates_as_block_error() {
        let mut block = valid_block_at(1);
        let transactions = block.transactions.as_mut().unwrap();
        transactions.first = changed(&transactions.first, |_, outputs| {
            outputs[0].value = -1;
        });
        assert_eq!(
            check(with_merkle_root(block), REGTEST, 1),
            Err(super::CheckError::Invalid(super::BlockError::Transaction(
                crate::transaction::TransactionError::OutputNegative
            )))
        );
    }

    #[test]
    fn legacy_sigop_limit_is_twenty_thousand() {
        let make = |extra_checksig: bool| {
            let mut block = valid_block_at(1);
            let mut script_pubkey = vec![0xae; super::LEGACY_SIGOPS_MAX / 20];
            if extra_checksig {
                script_pubkey.push(0xac);
            }
            block.transactions.as_mut().unwrap().rest.push(
                crate::transaction::Transaction::new(
                    1,
                    vec![crate::transaction::TxIn {
                        previous_output: crate::transaction::OutPoint {
                            txid: bitcoin_hashes::sha256d::Hash::from_byte_array([0x22; 32]),
                            vout: 0,
                        },
                        script_sig: Vec::new(),
                        sequence: u32::MAX,
                        witness: crate::transaction::Witness::default(),
                    }],
                    vec![crate::transaction::TxOut {
                        value: 0,
                        script_pubkey,
                    }],
                    0,
                )
                .unwrap(),
            );
            with_merkle_root(block)
        };
        assert_eq!(check(make(false), REGTEST, 1), Ok(()));
        assert_eq!(
            check(make(true), REGTEST, 1),
            Err(super::CheckError::Invalid(super::BlockError::SigOpsTooMany))
        );
    }

    #[test]
    fn finality_switches_from_header_time_to_prev_median_time_past_at_csv_height() {
        let mainnet = crate::chainparams::Network::Mainnet;
        let header_time = 600_000_010;
        let prev_median_time_past = 600_000_000;
        let make = |height: usize, lock_time: u32| {
            let mut block = valid_block_at(height);
            block.header.time = header_time;
            block.transactions.as_mut().unwrap().rest.push(
                crate::transaction::Transaction::new(
                    1,
                    vec![crate::transaction::TxIn {
                        previous_output: crate::transaction::OutPoint {
                            txid: bitcoin_hashes::sha256d::Hash::from_byte_array([0x33; 32]),
                            vout: 0,
                        },
                        script_sig: Vec::new(),
                        sequence: 0,
                        witness: crate::transaction::Witness::default(),
                    }],
                    vec![crate::transaction::TxOut {
                        value: 0,
                        script_pubkey: Vec::new(),
                    }],
                    lock_time,
                )
                .unwrap(),
            );
            with_merkle_root(block)
        };

        assert_eq!(
            check_with_median_time_past(
                make(419_327, 600_000_005),
                mainnet,
                419_327,
                prev_median_time_past
            ),
            Ok(())
        );
        assert_eq!(
            check_with_median_time_past(
                make(419_328, 600_000_005),
                mainnet,
                419_328,
                prev_median_time_past
            ),
            Err(super::CheckError::Invalid(
                super::BlockError::NonFinalTransaction
            ))
        );
        assert_eq!(
            check_with_median_time_past(
                make(419_329, 600_000_005),
                mainnet,
                419_329,
                prev_median_time_past
            ),
            Err(super::CheckError::Invalid(
                super::BlockError::NonFinalTransaction
            ))
        );
        assert_eq!(
            check_with_median_time_past(
                make(419_328, prev_median_time_past),
                mainnet,
                419_328,
                prev_median_time_past
            ),
            Err(super::CheckError::Invalid(
                super::BlockError::NonFinalTransaction
            ))
        );
        assert_eq!(
            check_with_median_time_past(
                make(419_328, prev_median_time_past - 1),
                mainnet,
                419_328,
                prev_median_time_past
            ),
            Ok(())
        );
        assert_eq!(
            check_with_median_time_past(
                make(419_328, 419_328),
                mainnet,
                419_328,
                prev_median_time_past
            ),
            Err(super::CheckError::Invalid(
                super::BlockError::NonFinalTransaction
            ))
        );
        assert_eq!(
            check_with_median_time_past(
                make(419_328, 419_327),
                mainnet,
                419_328,
                prev_median_time_past
            ),
            Ok(())
        );
        assert_eq!(
            check_with_median_time_past(make(0, header_time - 1), REGTEST, 0, 0),
            Ok(())
        );
        assert_eq!(
            check_with_median_time_past(make(0, header_time), REGTEST, 0, 0),
            Err(super::CheckError::Invalid(
                super::BlockError::NonFinalTransaction
            ))
        );
    }

    #[test]
    fn bip34_height_encoding_and_activation_match_core() {
        for (height, expected) in [
            (1_usize, &[0x51][..]),
            (16, &[0x60]),
            (17, &[0x01, 0x11]),
            (103, &[0x01, 0x67]),
            (127, &[0x01, 0x7f]),
            (128, &[0x02, 0x80, 0x00]),
            (255, &[0x02, 0xff, 0x00]),
            (256, &[0x02, 0x00, 0x01]),
            (32_767, &[0x02, 0xff, 0x7f]),
            (32_768, &[0x03, 0x00, 0x80, 0x00]),
            (227_931, &[0x03, 0x5b, 0x7a, 0x03]),
            (8_388_607, &[0x03, 0xff, 0xff, 0x7f]),
            (8_388_608, &[0x04, 0x00, 0x00, 0x80, 0x00]),
        ] {
            let encoded = super::encode_bip34_height(std::num::NonZeroUsize::new(height).unwrap());
            assert_eq!(encoded.as_slice(), expected, "{height}");
        }
        let max_encoded =
            super::encode_bip34_height(std::num::NonZeroUsize::new(usize::MAX).unwrap());
        assert_eq!(max_encoded.as_slice().len(), super::BIP34_HEIGHT_BYTES_MAX);
        assert_eq!(*max_encoded.as_slice().last().unwrap(), 0);

        let mainnet = crate::chainparams::Network::Mainnet;
        let wrong_script = |height: usize| {
            let mut block = valid_block_at(height);
            let transactions = block.transactions.as_mut().unwrap();
            transactions.first = changed(&transactions.first, |inputs, _| {
                inputs[0].script_sig = vec![0x01, 0x01];
            });
            with_merkle_root(block)
        };
        assert_eq!(check(wrong_script(227_930), mainnet, 227_930), Ok(()));
        assert_eq!(
            check(wrong_script(227_931), mainnet, 227_931),
            Err(super::CheckError::Invalid(
                super::BlockError::CoinbaseHeight
            ))
        );
        assert_eq!(check(valid_block_at(227_931), mainnet, 227_931), Ok(()));
        assert_eq!(
            check(wrong_script(1), REGTEST, 1),
            Err(super::CheckError::Invalid(
                super::BlockError::CoinbaseHeight
            ))
        );
        assert_eq!(
            check(wrong_script(2), REGTEST, 2),
            Err(super::CheckError::Invalid(
                super::BlockError::CoinbaseHeight
            ))
        );
        assert_eq!(check(valid_block_at(1), REGTEST, 1), Ok(()));
    }

    #[test]
    fn weight_limit_checks_after_witness_malleation() {
        let make = |witness_item_size: usize| {
            let mut block = valid_block_at(1);
            let mut witness_bytes = Vec::new();
            crate::serialize::write_compact_size(&mut witness_bytes, 1);
            crate::serialize::write_compact_size(&mut witness_bytes, witness_item_size);
            witness_bytes.resize(witness_bytes.len() + witness_item_size, 0xaa);
            let spend = crate::transaction::Transaction::new(
                1,
                vec![crate::transaction::TxIn {
                    previous_output: crate::transaction::OutPoint {
                        txid: bitcoin_hashes::sha256d::Hash::from_byte_array([0x44; 32]),
                        vout: 0,
                    },
                    script_sig: Vec::new(),
                    sequence: u32::MAX,
                    witness: witness(&witness_bytes),
                }],
                vec![crate::transaction::TxOut {
                    value: 0,
                    script_pubkey: vec![0x51; 999_000],
                }],
                0,
            )
            .unwrap();
            block.transactions.as_mut().unwrap().rest.push(spend);
            with_commitment(block)
        };

        let sample = make(1_000);
        assert!(sample.size_without_witness() <= crate::transaction::BLOCK_BASE_SIZE_MAX);
        assert!(sample.weight() < crate::transaction::BLOCK_WEIGHT_MAX);
        let extra = crate::transaction::BLOCK_WEIGHT_MAX - sample.weight();
        let at_limit = make(1_000 + extra);
        assert_eq!(at_limit.weight(), crate::transaction::BLOCK_WEIGHT_MAX);
        assert_eq!(check(at_limit.clone(), REGTEST, 1), Ok(()));

        let over_limit = make(1_000 + extra + 1);
        assert_eq!(
            over_limit.weight(),
            crate::transaction::BLOCK_WEIGHT_MAX + 1
        );
        assert_eq!(
            check(over_limit, REGTEST, 1),
            Err(super::CheckError::Invalid(
                super::BlockError::WeightTooLarge
            ))
        );

        let mut bloated_coinbase = at_limit.clone();
        let bad_coinbase_witness = [&[0x01, 0x21][..], &[0; 33]].concat();
        let transactions = bloated_coinbase.transactions.as_mut().unwrap();
        transactions.first = changed(&transactions.first, |inputs, _| {
            inputs[0].witness = witness(&bad_coinbase_witness);
        });
        assert!(bloated_coinbase.weight() > crate::transaction::BLOCK_WEIGHT_MAX);
        assert_eq!(
            check(bloated_coinbase, REGTEST, 1),
            Err(super::CheckError::Mutated(
                super::MutationError::WitnessReservedValue
            ))
        );

        let mut bloated_spend = at_limit;
        let mut bad_spend_witness = Vec::new();
        crate::serialize::write_compact_size(&mut bad_spend_witness, 1);
        crate::serialize::write_compact_size(&mut bad_spend_witness, 1_000 + extra + 1);
        bad_spend_witness.resize(bad_spend_witness.len() + 1_000 + extra + 1, 0xaa);
        let transactions = bloated_spend.transactions.as_mut().unwrap();
        transactions.rest[0] = changed(&transactions.rest[0], |inputs, _| {
            inputs[0].witness = witness(&bad_spend_witness);
        });
        assert!(bloated_spend.weight() > crate::transaction::BLOCK_WEIGHT_MAX);
        assert_eq!(
            check(bloated_spend, REGTEST, 1),
            Err(super::CheckError::Mutated(
                super::MutationError::WitnessMerkleRoot
            ))
        );
    }

    #[test]
    fn header_requires_nonce() {
        let payload = crate::fixtures::headers_payload();
        let (_, headers) = payload.split_first().unwrap();
        let mut input = &headers[..super::BLOCK_HEADER_SIZE - size_of::<u32>()];
        assert_eq!(
            super::BlockHeader::decode(&mut input),
            Err(crate::serialize::Error::UnexpectedEnd)
        );
    }

    #[test]
    fn decode_exact_accepts_full_block_and_rejects_trailing_or_truncated_bytes() {
        let raw = crate::fixtures::hex(crate::fixtures::REGTEST_GENESIS_BLOCK);
        let block = super::Block::decode_exact(&raw).unwrap();
        assert_eq!(block.header, REGTEST.genesis());
        assert_eq!(super::Block::decode_exact(&raw[..raw.len() - 1]), None);
        let mut with_trailing = raw;
        with_trailing.push(0x00);
        assert_eq!(super::Block::decode_exact(&with_trailing), None);
    }

    #[test]
    fn checked_block_raw_matches_block_encode_and_excludes_trailing_bytes() {
        let bytes = crate::fixtures::hex(crate::fixtures::REGTEST_BLOCK_103);
        let block = super::Block::decode_exact(&bytes).unwrap();
        let mut encoded = Vec::new();
        block.encode(&mut encoded);
        assert_eq!(encoded, bytes);

        let height = std::num::NonZeroUsize::new(103).unwrap();
        let block_position = crate::chain::BlockPosition::new(
            REGTEST,
            height,
            block.header.hash(),
            block.header.time - 1,
        );

        let mut exact_input = bytes.as_slice();
        let header = super::BlockHeader::decode(&mut exact_input).unwrap();
        let matched = super::MatchedHeader::new(block_position, header).unwrap();
        let checked_exact = matched
            .decode_body(&mut exact_input)
            .unwrap()
            .check()
            .unwrap();
        assert!(exact_input.is_empty());
        assert_eq!(checked_exact.raw(), encoded.as_slice());

        let trailing = [0xde_u8, 0xad, 0xbe, 0xef];
        let mut with_trailing = bytes;
        with_trailing.extend_from_slice(&trailing);
        assert!(super::CheckedBlock::decode_raw(block_position, &with_trailing).is_none());
        let mut trailing_input = with_trailing.as_slice();
        let header = super::BlockHeader::decode(&mut trailing_input).unwrap();
        let matched = super::MatchedHeader::new(block_position, header).unwrap();
        let checked_trailing = matched
            .decode_body(&mut trailing_input)
            .unwrap()
            .check()
            .unwrap();
        assert_eq!(trailing_input, &trailing);
        assert_eq!(checked_trailing.raw(), encoded.as_slice());
    }

    #[test]
    fn find_raw_transaction_matches_decode_exact_and_validates_wire_format() {
        let raw = crate::fixtures::hex(crate::fixtures::REGTEST_BLOCK_103);
        let block = super::Block::decode_exact(&raw).unwrap();
        let txs = block.transactions.as_ref().unwrap();
        for tx in txs.iter() {
            let mut expected = Vec::new();
            tx.encode(&mut expected);
            let found = super::Block::find_raw_transaction(&raw, tx.txid())
                .unwrap()
                .unwrap();
            assert_eq!(found, expected.as_slice());
        }

        let missing = bitcoin_hashes::sha256d::Hash::hash(b"missing");
        assert_eq!(super::Block::find_raw_transaction(&raw, missing), Ok(None));

        let mut empty_block = Vec::new();
        block.header.encode(&mut empty_block);
        crate::serialize::write_compact_size(&mut empty_block, 0);
        assert_eq!(
            super::Block::find_raw_transaction(&empty_block, missing),
            Err(super::RawBlockTransactionError::Empty)
        );
        let mut empty_with_trailing = empty_block;
        empty_with_trailing.push(0x00);
        assert_eq!(
            super::Block::find_raw_transaction(&empty_with_trailing, missing),
            Err(super::RawBlockTransactionError::Decode)
        );

        let first_txid = txs.first.txid();
        let mut with_trailing = raw.clone();
        with_trailing.push(0x00);
        assert_eq!(
            super::Block::find_raw_transaction(&with_trailing, first_txid),
            Err(super::RawBlockTransactionError::Decode)
        );
        assert_eq!(
            super::Block::find_raw_transaction(&with_trailing, missing),
            Err(super::RawBlockTransactionError::Decode)
        );

        assert_eq!(
            super::Block::find_raw_transaction(&raw[..raw.len() - 1], first_txid),
            Err(super::RawBlockTransactionError::Decode)
        );
        assert_eq!(
            super::Block::find_raw_transaction(&raw[..super::BLOCK_HEADER_SIZE - 1], first_txid),
            Err(super::RawBlockTransactionError::Decode)
        );

        let mut malformed_second = Vec::new();
        block.header.encode(&mut malformed_second);
        crate::serialize::write_compact_size(&mut malformed_second, 2);
        txs.first.encode(&mut malformed_second);
        malformed_second.extend_from_slice(&[
            0x02, 0x00, 0x00, 0x00, 0x00, 0x02, 0x01, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa,
            0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa,
            0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0x00, 0x00, 0x00,
            0x00, 0x00, 0xff, 0xff, 0xff, 0xff, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x01, 0x01, 0xaa, 0x00, 0x00, 0x00, 0x00,
        ]);
        assert_eq!(
            super::Block::find_raw_transaction(&malformed_second, first_txid),
            Err(super::RawBlockTransactionError::Decode)
        );

        let mut first_raw = Vec::new();
        txs.first.encode(&mut first_raw);
        for bytes in [&with_trailing, &malformed_second] {
            let hashes_before = crate::transaction::txid_hashes();
            let found = super::Block::find_stored_transaction(bytes, first_txid)
                .unwrap()
                .unwrap();
            assert_eq!(found.raw(), first_raw);
            assert_eq!(found.decode().transaction(), &txs.first);
            assert_eq!(crate::transaction::txid_hashes() - hashes_before, 1);
            assert_eq!(
                super::Block::find_stored_transaction(bytes, missing),
                Err(super::RawBlockTransactionError::Decode)
            );
        }
    }

    fn assert_scan_summary_matches_decode_exact(raw: &[u8]) {
        let block = super::Block::decode_exact(raw).unwrap();
        let summary = super::Block::scan_summary(raw).unwrap();
        assert_eq!(summary.header, block.header);
        assert_eq!(summary.size_without_witness(), block.size_without_witness());
        assert_eq!(summary.size_with_witness(), block.size_with_witness());
        assert_eq!(summary.weight(), block.weight());
        assert_eq!(
            summary.transactions,
            block
                .transactions
                .map(|transactions| super::BlockSummaryTransactions {
                    txids: transactions
                        .iter()
                        .map(crate::transaction::Transaction::txid)
                        .collect(),
                    first: transactions.first,
                })
        );

        let mut with_trailing = raw.to_vec();
        with_trailing.push(0x00);
        assert_eq!(super::Block::scan_summary(&with_trailing), None);
        assert_eq!(super::Block::scan_summary(&raw[..raw.len() - 1]), None);
    }

    #[test]
    fn scan_summary_matches_decode_exact_and_validates_wire_format() {
        let raw = crate::fixtures::hex(crate::fixtures::REGTEST_BLOCK_103);
        let block = super::Block::decode_exact(&raw).unwrap();
        let transactions = block.transactions.as_ref().unwrap();
        assert!(block.witness_bytes() > 0);
        assert_scan_summary_matches_decode_exact(&raw);

        let mut empty = Vec::new();
        block.header.encode(&mut empty);
        crate::serialize::write_compact_size(&mut empty, 0);
        assert_scan_summary_matches_decode_exact(&empty);

        let mut three_byte_count = Vec::new();
        block.header.encode(&mut three_byte_count);
        crate::serialize::write_compact_size(&mut three_byte_count, 0xfd);
        for _ in 0..0xfd {
            transactions.rest[0].encode(&mut three_byte_count);
        }
        assert_scan_summary_matches_decode_exact(&three_byte_count);

        assert_eq!(
            super::Block::scan_summary(&raw[..super::BLOCK_HEADER_SIZE - 1]),
            None
        );

        let mut malformed_second = Vec::new();
        block.header.encode(&mut malformed_second);
        crate::serialize::write_compact_size(&mut malformed_second, 2);
        transactions.first.encode(&mut malformed_second);
        malformed_second.extend_from_slice(&[
            0x02, 0x00, 0x00, 0x00, 0x00, 0x02, 0x01, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa,
            0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa,
            0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0x00, 0x00, 0x00,
            0x00, 0x00, 0xff, 0xff, 0xff, 0xff, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x01, 0x01, 0xaa, 0x00, 0x00, 0x00, 0x00,
        ]);
        assert_eq!(super::Block::scan_summary(&malformed_second), None);
    }

    fn with_solution(block: &super::Block, change: impl FnOnce(&mut Vec<u8>)) -> super::Block {
        let mut block = block.clone();
        let transactions = block.transactions.as_mut().unwrap();
        let index = super::witness_commitment_index(&transactions.first).unwrap();
        let mut script = transactions.first.outputs()[index].script_pubkey.clone();
        change(&mut script);
        transactions.first = transactions.first.with_output_script(index, script);
        with_merkle_root(block)
    }

    fn signet_error(
        block: super::Block,
        network: crate::chainparams::Network,
    ) -> crate::signet::SolutionError {
        match check(block, network, 1) {
            Err(super::CheckError::Invalid(super::BlockError::SignetSolution(error))) => error,
            other => panic!("expected a signet solution error, got {other:?}"),
        }
    }

    #[test]
    fn signed_signet_blocks_pass_only_the_challenge_of_their_network() {
        let signet = crate::chainparams::Network::Signet;
        let mutinynet = crate::fixtures::mutinynet();
        for (raw, network, other, height) in [
            (crate::fixtures::SIGNET_BLOCK_1, signet, mutinynet, 1),
            (crate::fixtures::SIGNET_BLOCK_8998, signet, mutinynet, 8998),
            (crate::fixtures::MUTINYNET_BLOCK_1, mutinynet, signet, 1),
        ] {
            let block = crate::fixtures::block(raw);
            assert_eq!(check(block.clone(), network, height), Ok(()));
            assert_eq!(
                check(block, other, height),
                Err(super::CheckError::Invalid(
                    super::BlockError::SignetSolution(crate::signet::SolutionError::Script(
                        crate::script::ScriptError::EvalFalse
                    ))
                ))
            );
        }
    }

    #[test]
    fn signet_blocks_without_a_valid_solution_are_invalid() {
        use crate::signet::SolutionError;

        let signet = crate::chainparams::Network::Signet;
        let block = crate::fixtures::block(crate::fixtures::SIGNET_BLOCK_1);
        assert_eq!(
            signet_error(with_solution(&block, |script| script.truncate(38)), signet),
            SolutionError::Script(crate::script::ScriptError::InvalidStackOperation)
        );
        assert_eq!(
            signet_error(
                with_solution(&block, |script| {
                    script[39] += 1;
                    script.push(0);
                }),
                signet
            ),
            SolutionError::Malformed
        );
        assert_eq!(
            signet_error(
                with_solution(&block, |script| {
                    script[39] -= 1;
                    script.pop();
                }),
                signet
            ),
            SolutionError::Malformed
        );
        assert_eq!(
            signet_error(
                with_solution(&block, |script| {
                    script.splice(38.., [6, 0xec, 0xc7, 0xda, 0xa2, 0xff, 0]);
                }),
                signet
            ),
            SolutionError::Malformed
        );

        let mut other_time = block.clone();
        other_time.header.time += 1;
        let mut other_version = block.clone();
        other_version.header.version += 1;
        let mut other_prev = block.clone();
        other_prev.header.prev = block.header.hash();
        let mut other_outputs = block.clone();
        let transactions = other_outputs.transactions.as_mut().unwrap();
        transactions.first = changed(&transactions.first, |_, outputs| outputs[0].value -= 1);
        for changed in [
            other_time,
            other_version,
            other_prev,
            with_merkle_root(other_outputs),
        ] {
            assert_eq!(
                signet_error(changed, signet),
                SolutionError::Script(crate::script::ScriptError::EvalFalse)
            );
        }

        let mut other_nonce = block;
        other_nonce.header.nonce += 1;
        other_nonce.header.bits += 1;
        assert_eq!(check(other_nonce, signet, 1), Ok(()));
    }

    #[test]
    fn a_trivial_signet_challenge_needs_only_a_witness_commitment() {
        let network = crate::chainparams::SignetConfig::from_hex("51")
            .unwrap()
            .into_network();
        let block = valid_block_at(1);
        assert_eq!(
            signet_error(block.clone(), network),
            crate::signet::SolutionError::CommitmentMissing
        );
        let committed = with_commitment(block.clone());
        assert_eq!(check(committed.clone(), network, 1), Ok(()));
        assert_eq!(check(block, network, 0), Ok(()));
        assert_eq!(
            signet_error(committed, crate::chainparams::Network::Signet),
            crate::signet::SolutionError::Script(crate::script::ScriptError::InvalidStackOperation)
        );
    }

    fn assert_downloaded_matches_positioned(
        block: super::Block,
        network: crate::chainparams::Network,
        height: usize,
        expected: Result<(), super::CheckError>,
    ) {
        let mut raw = Vec::new();
        block.encode(&mut raw);
        let block_position = crate::chain::BlockPosition::new(
            network,
            std::num::NonZeroUsize::new(height).unwrap(),
            block.header.hash(),
            block.header.time - 1,
        );
        let positioned_result = super::PositionedBlock::new(block, block_position.position())
            .unwrap()
            .check();
        let mut input = raw.as_slice();
        let header = super::BlockHeader::decode(&mut input).unwrap();
        let matched = super::MatchedHeader::new(block_position, header).unwrap();
        let downloaded_result = matched.decode_body(&mut input).unwrap().check();
        assert!(input.is_empty());
        assert_eq!(
            downloaded_result.as_ref().map(|checked| &checked.checked),
            positioned_result.as_ref()
        );
        if let Ok(checked) = &downloaded_result {
            assert_eq!(checked.raw(), raw.as_slice());
        }
        assert_eq!(downloaded_result.map(|_| ()), expected);
    }

    #[test]
    fn downloaded_block_check_matches_positioned_block_check_across_all_outcomes() {
        assert_downloaded_matches_positioned(block_103(), REGTEST, 103, Ok(()));
        assert_downloaded_matches_positioned(valid_block_at(103), REGTEST, 103, Ok(()));

        let mut bad_merkle = block_103();
        bad_merkle.header.merkle_root[0] ^= 1;
        assert_downloaded_matches_positioned(
            bad_merkle,
            REGTEST,
            103,
            Err(super::CheckError::Mutated(super::MutationError::MerkleRoot)),
        );

        let mut duplicate_txs = block_103();
        let last = duplicate_txs.transactions.as_ref().unwrap().rest[1].clone();
        duplicate_txs.transactions.as_mut().unwrap().rest.push(last);
        assert_downloaded_matches_positioned(
            duplicate_txs,
            REGTEST,
            103,
            Err(super::CheckError::Mutated(
                super::MutationError::DuplicateTransactions,
            )),
        );

        let tx_64 = crate::transaction::Transaction::new(
            1,
            vec![crate::transaction::TxIn {
                previous_output: crate::transaction::OutPoint {
                    txid: bitcoin_hashes::sha256d::Hash::from_byte_array([1; 32]),
                    vout: 0,
                },
                script_sig: vec![0; 4],
                sequence: u32::MAX,
                witness: crate::transaction::Witness::default(),
            }],
            vec![crate::transaction::TxOut {
                value: 1,
                script_pubkey: Vec::new(),
            }],
            0,
        )
        .unwrap();
        assert_eq!(
            tx_64.size_without_witness(),
            super::TRANSACTION_SIZE_MUTATED
        );
        let mutated_64 = with_merkle_root(super::Block {
            header: REGTEST.genesis(),
            transactions: Some(super::Transactions {
                first: tx_64,
                rest: Vec::new(),
            }),
        });
        assert_downloaded_matches_positioned(
            mutated_64,
            REGTEST,
            1,
            Err(super::CheckError::Mutated(
                super::MutationError::TransactionOf64Bytes,
            )),
        );

        let mut bad_reserved = block_103();
        let short_reserved = [&[0x01, 0x1f][..], &[0; 31]].concat();
        bad_reserved.transactions.as_mut().unwrap().first = changed(
            &bad_reserved.transactions.as_ref().unwrap().first,
            |inputs, _| {
                inputs[0].witness = witness(&short_reserved);
            },
        );
        assert_downloaded_matches_positioned(
            bad_reserved,
            REGTEST,
            103,
            Err(super::CheckError::Mutated(
                super::MutationError::WitnessReservedValue,
            )),
        );

        let mut bad_witness_root = block_103();
        bad_witness_root.transactions.as_mut().unwrap().rest[0] = changed(
            &bad_witness_root.transactions.as_ref().unwrap().rest[0],
            |inputs, _| {
                inputs[0].witness = witness(&[0x01, 0x01, 0xbb]);
            },
        );
        assert_downloaded_matches_positioned(
            bad_witness_root,
            REGTEST,
            103,
            Err(super::CheckError::Mutated(
                super::MutationError::WitnessMerkleRoot,
            )),
        );

        let mut unexpected_witness = block_103();
        unexpected_witness.transactions.as_mut().unwrap().first = changed(
            &unexpected_witness.transactions.as_ref().unwrap().first,
            |_, outputs| {
                outputs.retain(|output| {
                    !output
                        .script_pubkey
                        .starts_with(&super::WITNESS_COMMITMENT_HEADER)
                });
            },
        );
        assert_downloaded_matches_positioned(
            with_merkle_root(unexpected_witness),
            REGTEST,
            103,
            Err(super::CheckError::Mutated(
                super::MutationError::UnexpectedWitness,
            )),
        );

        let empty_block = with_merkle_root(super::Block {
            header: REGTEST.genesis(),
            transactions: None,
        });
        assert_downloaded_matches_positioned(
            empty_block,
            REGTEST,
            1,
            Err(super::CheckError::Invalid(super::BlockError::Empty)),
        );

        let mut base_too_large = valid_block_at(1);
        base_too_large.transactions.as_mut().unwrap().first = changed(
            &base_too_large.transactions.as_ref().unwrap().first,
            |_, outputs| {
                outputs[0].script_pubkey = vec![0; crate::transaction::BLOCK_BASE_SIZE_MAX];
            },
        );
        assert_downloaded_matches_positioned(
            with_merkle_root(base_too_large),
            REGTEST,
            1,
            Err(super::CheckError::Invalid(
                super::BlockError::BaseSizeTooLarge,
            )),
        );

        let mut coinbase_missing = valid_block_at(1);
        coinbase_missing.transactions.as_mut().unwrap().first = changed(
            &coinbase_missing.transactions.as_ref().unwrap().first,
            |inputs, _| {
                inputs[0].previous_output.vout = 0;
            },
        );
        assert_downloaded_matches_positioned(
            with_merkle_root(coinbase_missing),
            REGTEST,
            1,
            Err(super::CheckError::Invalid(
                super::BlockError::CoinbaseMissing,
            )),
        );

        let mut multiple_coinbases = valid_block_at(1);
        let second_coinbase = changed(
            &multiple_coinbases.transactions.as_ref().unwrap().first,
            |inputs, _| {
                inputs[0].script_sig.push(0x01);
            },
        );
        multiple_coinbases
            .transactions
            .as_mut()
            .unwrap()
            .rest
            .push(second_coinbase);
        assert_downloaded_matches_positioned(
            with_merkle_root(multiple_coinbases),
            REGTEST,
            1,
            Err(super::CheckError::Invalid(
                super::BlockError::MultipleCoinbases,
            )),
        );

        let signet_network = crate::chainparams::SignetConfig::from_hex("51")
            .unwrap()
            .into_network();
        assert_downloaded_matches_positioned(
            valid_block_at(1),
            signet_network,
            1,
            Err(super::CheckError::Invalid(
                super::BlockError::SignetSolution(crate::signet::SolutionError::CommitmentMissing),
            )),
        );

        let mut bad_tx = valid_block_at(1);
        bad_tx.transactions.as_mut().unwrap().first =
            changed(&bad_tx.transactions.as_ref().unwrap().first, |inputs, _| {
                inputs[0].script_sig = vec![0x01];
            });
        assert_downloaded_matches_positioned(
            with_merkle_root(bad_tx),
            REGTEST,
            1,
            Err(super::CheckError::Invalid(super::BlockError::Transaction(
                crate::transaction::TransactionError::CoinbaseScriptSize,
            ))),
        );

        let mut too_many_sigops = valid_block_at(1);
        too_many_sigops.transactions.as_mut().unwrap().first = changed(
            &too_many_sigops.transactions.as_ref().unwrap().first,
            |_, outputs| {
                outputs[0].script_pubkey =
                    vec![crate::script::OP_CHECKSIG; super::LEGACY_SIGOPS_MAX + 1];
            },
        );
        assert_downloaded_matches_positioned(
            with_merkle_root(too_many_sigops),
            REGTEST,
            1,
            Err(super::CheckError::Invalid(super::BlockError::SigOpsTooMany)),
        );

        let mut non_final = valid_block_at(1);
        let first = &non_final.transactions.as_ref().unwrap().first;
        non_final.transactions.as_mut().unwrap().first = crate::transaction::Transaction::new(
            first.version,
            vec![crate::transaction::TxIn {
                sequence: 0,
                ..first.inputs()[0].clone()
            }],
            first.outputs().to_vec(),
            10,
        )
        .unwrap();
        assert_downloaded_matches_positioned(
            with_merkle_root(non_final),
            REGTEST,
            1,
            Err(super::CheckError::Invalid(
                super::BlockError::NonFinalTransaction,
            )),
        );

        assert_downloaded_matches_positioned(
            valid_block_at(1),
            REGTEST,
            2,
            Err(super::CheckError::Invalid(
                super::BlockError::CoinbaseHeight,
            )),
        );

        let mut weight_too_large = valid_block_at(1);
        let witness_payload = crate::transaction::BLOCK_WEIGHT_MAX / 2;
        let mut big_witness = vec![0x01];
        crate::serialize::write_compact_size(&mut big_witness, witness_payload);
        big_witness.resize(big_witness.len() + witness_payload, 0);
        let half_heavy = witness(&big_witness);
        for index in 0u32..2 {
            let heavy_tx = crate::transaction::Transaction::new(
                2,
                vec![crate::transaction::TxIn {
                    previous_output: crate::transaction::OutPoint {
                        txid: bitcoin_hashes::sha256d::Hash::from_byte_array([2; 32]),
                        vout: index,
                    },
                    script_sig: Vec::new(),
                    sequence: u32::MAX,
                    witness: half_heavy.clone(),
                }],
                vec![crate::transaction::TxOut {
                    value: 1,
                    script_pubkey: Vec::new(),
                }],
                0,
            )
            .unwrap();
            weight_too_large
                .transactions
                .as_mut()
                .unwrap()
                .rest
                .push(heavy_tx);
        }
        assert_downloaded_matches_positioned(
            with_commitment(weight_too_large),
            REGTEST,
            1,
            Err(super::CheckError::Invalid(
                super::BlockError::WeightTooLarge,
            )),
        );
    }

    fn assert_message_matches_positioned(
        block: super::Block,
        network: crate::chainparams::Network,
        height: usize,
        expected: Result<(), super::CheckError>,
    ) {
        let mut raw = Vec::new();
        block.encode(&mut raw);
        let block_position = crate::chain::BlockPosition::new(
            network,
            std::num::NonZeroUsize::new(height).unwrap(),
            block.header.hash(),
            block.header.time - 1,
        );
        let positioned_result = super::PositionedBlock::new(block, block_position.position())
            .unwrap()
            .check();
        let mut input = raw.as_slice();
        let header = super::BlockHeader::decode(&mut input).unwrap();
        let matched = super::MatchedHeader::new(block_position, header).unwrap();
        let message = crate::transport::Message::from_parts(crate::protocol::BLOCK, raw.clone());
        let message_result = matched
            .decode_and_check_message(message, super::BLOCK_HEADER_SIZE)
            .map_err(|error| match error {
                super::DecodeAndCheckError::Decode(error) => {
                    panic!("unexpected decode error: {error}")
                }
                super::DecodeAndCheckError::Check(error) => error,
            });
        assert_eq!(
            message_result.as_ref().map(|checked| &checked.checked),
            positioned_result.as_ref()
        );
        if let Ok(checked) = &message_result {
            assert_eq!(checked.raw(), raw.as_slice());
        }
        assert_eq!(message_result.map(|_| ()), expected);
    }

    #[test]
    fn decode_and_check_message_matches_legacy_for_exact_and_trailing_payloads() {
        for (block, network, height) in [
            (block_103(), REGTEST, 103usize),
            (
                crate::fixtures::block(crate::fixtures::SIGNET_BLOCK_1),
                crate::chainparams::Network::Signet,
                1usize,
            ),
        ] {
            let mut raw = Vec::new();
            block.encode(&mut raw);
            let block_position = crate::chain::BlockPosition::new(
                network,
                std::num::NonZeroUsize::new(height).unwrap(),
                block.header.hash(),
                block.header.time - 1,
            );
            let mut legacy_input = raw.as_slice();
            let header = super::BlockHeader::decode(&mut legacy_input).unwrap();
            let matched = super::MatchedHeader::new(block_position, header).unwrap();
            let legacy = matched
                .decode_body(&mut legacy_input)
                .unwrap()
                .check()
                .unwrap();
            assert!(legacy_input.is_empty());

            let exact_message =
                crate::transport::Message::from_parts(crate::protocol::BLOCK, raw.clone());
            let exact_ptr = exact_message.payload().as_ptr();
            let checked_exact = matched
                .decode_and_check_message(exact_message, super::BLOCK_HEADER_SIZE)
                .unwrap();
            assert!(matches!(
                checked_exact.raw,
                super::RawBlockBytes::Message { .. }
            ));
            assert_eq!(checked_exact.raw().as_ptr(), exact_ptr);
            assert_eq!(checked_exact.raw(), legacy.raw());
            assert_eq!(checked_exact.buffered_bytes(), legacy.buffered_bytes());
            assert_eq!(checked_exact.header(), legacy.header());
            assert_eq!(checked_exact.coinbase(), legacy.coinbase());
            assert_eq!(checked_exact.rest(), legacy.rest());
            assert_eq!(checked_exact, legacy);

            let mut trailing_payload = raw.clone();
            trailing_payload.extend_from_slice(&[0xaa, 0xbb, 0xcc, 0xdd]);
            let trailing_message =
                crate::transport::Message::from_parts(crate::protocol::BLOCK, trailing_payload);
            let checked_trailing = matched
                .decode_and_check_message(trailing_message, super::BLOCK_HEADER_SIZE)
                .unwrap();
            assert!(matches!(
                checked_trailing.raw,
                super::RawBlockBytes::Owned(_)
            ));
            assert_eq!(checked_trailing.raw().len(), raw.len());
            assert_eq!(checked_trailing.raw(), legacy.raw());
            assert_eq!(checked_trailing.header(), legacy.header());
            assert_eq!(checked_trailing.coinbase(), legacy.coinbase());
            assert_eq!(checked_trailing.rest(), legacy.rest());
            assert_eq!(checked_trailing, legacy);
            assert_eq!(checked_trailing, checked_exact);

            let mut prefixed_payload = vec![0u8; 4];
            prefixed_payload.extend_from_slice(&raw);
            let prefixed_message =
                crate::transport::Message::from_parts(crate::protocol::BLOCK, prefixed_payload);
            let checked_prefixed = matched
                .decode_and_check_message(prefixed_message, 4 + super::BLOCK_HEADER_SIZE)
                .unwrap();
            assert!(matches!(
                checked_prefixed.raw,
                super::RawBlockBytes::Owned(_)
            ));
            assert_eq!(checked_prefixed.raw(), legacy.raw());
            assert_eq!(checked_prefixed, legacy);
        }
    }

    #[test]
    fn decode_and_check_message_matches_positioned_block_check_across_all_outcomes() {
        assert_message_matches_positioned(block_103(), REGTEST, 103, Ok(()));
        assert_message_matches_positioned(valid_block_at(103), REGTEST, 103, Ok(()));

        let mut bad_merkle = block_103();
        bad_merkle.header.merkle_root[0] ^= 1;
        assert_message_matches_positioned(
            bad_merkle,
            REGTEST,
            103,
            Err(super::CheckError::Mutated(super::MutationError::MerkleRoot)),
        );

        let mut duplicate_txs = block_103();
        let last = duplicate_txs.transactions.as_ref().unwrap().rest[1].clone();
        duplicate_txs.transactions.as_mut().unwrap().rest.push(last);
        assert_message_matches_positioned(
            duplicate_txs,
            REGTEST,
            103,
            Err(super::CheckError::Mutated(
                super::MutationError::DuplicateTransactions,
            )),
        );

        let tx_64 = crate::transaction::Transaction::new(
            1,
            vec![crate::transaction::TxIn {
                previous_output: crate::transaction::OutPoint {
                    txid: bitcoin_hashes::sha256d::Hash::from_byte_array([1; 32]),
                    vout: 0,
                },
                script_sig: vec![0; 4],
                sequence: u32::MAX,
                witness: crate::transaction::Witness::default(),
            }],
            vec![crate::transaction::TxOut {
                value: 1,
                script_pubkey: Vec::new(),
            }],
            0,
        )
        .unwrap();
        let mutated_64 = with_merkle_root(super::Block {
            header: REGTEST.genesis(),
            transactions: Some(super::Transactions {
                first: tx_64,
                rest: Vec::new(),
            }),
        });
        assert_message_matches_positioned(
            mutated_64,
            REGTEST,
            1,
            Err(super::CheckError::Mutated(
                super::MutationError::TransactionOf64Bytes,
            )),
        );

        let mut bad_reserved = block_103();
        let short_reserved = [&[0x01, 0x1f][..], &[0; 31]].concat();
        bad_reserved.transactions.as_mut().unwrap().first = changed(
            &bad_reserved.transactions.as_ref().unwrap().first,
            |inputs, _| {
                inputs[0].witness = witness(&short_reserved);
            },
        );
        assert_message_matches_positioned(
            bad_reserved,
            REGTEST,
            103,
            Err(super::CheckError::Mutated(
                super::MutationError::WitnessReservedValue,
            )),
        );

        let mut bad_witness_root = block_103();
        bad_witness_root.transactions.as_mut().unwrap().rest[0] = changed(
            &bad_witness_root.transactions.as_ref().unwrap().rest[0],
            |inputs, _| {
                inputs[0].witness = witness(&[0x01, 0x01, 0xbb]);
            },
        );
        assert_message_matches_positioned(
            bad_witness_root,
            REGTEST,
            103,
            Err(super::CheckError::Mutated(
                super::MutationError::WitnessMerkleRoot,
            )),
        );

        let mut unexpected_witness = block_103();
        unexpected_witness.transactions.as_mut().unwrap().first = changed(
            &unexpected_witness.transactions.as_ref().unwrap().first,
            |_, outputs| {
                outputs.retain(|output| {
                    !output
                        .script_pubkey
                        .starts_with(&super::WITNESS_COMMITMENT_HEADER)
                });
            },
        );
        assert_message_matches_positioned(
            with_merkle_root(unexpected_witness),
            REGTEST,
            103,
            Err(super::CheckError::Mutated(
                super::MutationError::UnexpectedWitness,
            )),
        );

        let empty_block = with_merkle_root(super::Block {
            header: REGTEST.genesis(),
            transactions: None,
        });
        assert_message_matches_positioned(
            empty_block,
            REGTEST,
            1,
            Err(super::CheckError::Invalid(super::BlockError::Empty)),
        );

        let mut base_too_large = valid_block_at(1);
        base_too_large.transactions.as_mut().unwrap().first = changed(
            &base_too_large.transactions.as_ref().unwrap().first,
            |_, outputs| {
                outputs[0].script_pubkey = vec![0; crate::transaction::BLOCK_BASE_SIZE_MAX];
            },
        );
        assert_message_matches_positioned(
            with_merkle_root(base_too_large),
            REGTEST,
            1,
            Err(super::CheckError::Invalid(
                super::BlockError::BaseSizeTooLarge,
            )),
        );

        let mut coinbase_missing = valid_block_at(1);
        coinbase_missing.transactions.as_mut().unwrap().first = changed(
            &coinbase_missing.transactions.as_ref().unwrap().first,
            |inputs, _| {
                inputs[0].previous_output.vout = 0;
            },
        );
        assert_message_matches_positioned(
            with_merkle_root(coinbase_missing),
            REGTEST,
            1,
            Err(super::CheckError::Invalid(
                super::BlockError::CoinbaseMissing,
            )),
        );

        let mut multiple_coinbases = valid_block_at(1);
        let second_coinbase = changed(
            &multiple_coinbases.transactions.as_ref().unwrap().first,
            |inputs, _| {
                inputs[0].script_sig.push(0x01);
            },
        );
        multiple_coinbases
            .transactions
            .as_mut()
            .unwrap()
            .rest
            .push(second_coinbase);
        assert_message_matches_positioned(
            with_merkle_root(multiple_coinbases),
            REGTEST,
            1,
            Err(super::CheckError::Invalid(
                super::BlockError::MultipleCoinbases,
            )),
        );

        let signet_network = crate::chainparams::SignetConfig::from_hex("51")
            .unwrap()
            .into_network();
        assert_message_matches_positioned(
            valid_block_at(1),
            signet_network,
            1,
            Err(super::CheckError::Invalid(
                super::BlockError::SignetSolution(crate::signet::SolutionError::CommitmentMissing),
            )),
        );

        let mut bad_tx = valid_block_at(1);
        bad_tx.transactions.as_mut().unwrap().first =
            changed(&bad_tx.transactions.as_ref().unwrap().first, |inputs, _| {
                inputs[0].script_sig = vec![0x01];
            });
        assert_message_matches_positioned(
            with_merkle_root(bad_tx),
            REGTEST,
            1,
            Err(super::CheckError::Invalid(super::BlockError::Transaction(
                crate::transaction::TransactionError::CoinbaseScriptSize,
            ))),
        );

        let make_regular = |inputs: Vec<crate::transaction::TxIn>,
                            outputs: Vec<crate::transaction::TxOut>| {
            crate::transaction::Transaction::new(2, inputs, outputs, 0).unwrap()
        };
        let make_input = |byte: u8, vout: u32| crate::transaction::TxIn {
            previous_output: crate::transaction::OutPoint {
                txid: bitcoin_hashes::sha256d::Hash::from_byte_array([byte; 32]),
                vout,
            },
            script_sig: Vec::new(),
            sequence: u32::MAX,
            witness: crate::transaction::Witness::default(),
        };
        let make_output = |value: i64| crate::transaction::TxOut {
            value,
            script_pubkey: vec![0x51],
        };

        for (tx, expected_error) in [
            (
                make_regular(Vec::new(), Vec::new()),
                crate::transaction::TransactionError::InputsEmpty,
            ),
            (
                make_regular(vec![make_input(1, 0)], Vec::new()),
                crate::transaction::TransactionError::OutputsEmpty,
            ),
            (
                make_regular(vec![make_input(1, 0)], vec![make_output(-1)]),
                crate::transaction::TransactionError::OutputNegative,
            ),
            (
                make_regular(
                    vec![make_input(1, 0)],
                    vec![make_output(crate::transaction::MONEY_MAX + 1)],
                ),
                crate::transaction::TransactionError::OutputTooLarge,
            ),
            (
                make_regular(
                    vec![make_input(1, 0)],
                    vec![make_output(crate::transaction::MONEY_MAX), make_output(1)],
                ),
                crate::transaction::TransactionError::OutputsTotalTooLarge,
            ),
            (
                make_regular(
                    vec![make_input(1, 0), make_input(1, 0)],
                    vec![make_output(1)],
                ),
                crate::transaction::TransactionError::DuplicateInputs,
            ),
            (
                make_regular(
                    vec![make_input(1, 0), make_input(2, 0), make_input(1, 0)],
                    vec![make_output(1)],
                ),
                crate::transaction::TransactionError::DuplicateInputs,
            ),
            (
                make_regular(
                    vec![
                        crate::transaction::TxIn {
                            previous_output: crate::transaction::OutPoint::NULL,
                            script_sig: Vec::new(),
                            sequence: u32::MAX,
                            witness: crate::transaction::Witness::default(),
                        },
                        make_input(2, 0),
                    ],
                    vec![make_output(1)],
                ),
                crate::transaction::TransactionError::NullOutPoint,
            ),
            (
                make_regular(
                    vec![
                        crate::transaction::TxIn {
                            previous_output: crate::transaction::OutPoint::NULL,
                            script_sig: Vec::new(),
                            sequence: u32::MAX,
                            witness: crate::transaction::Witness::default(),
                        },
                        crate::transaction::TxIn {
                            previous_output: crate::transaction::OutPoint::NULL,
                            script_sig: Vec::new(),
                            sequence: u32::MAX,
                            witness: crate::transaction::Witness::default(),
                        },
                    ],
                    vec![make_output(1)],
                ),
                crate::transaction::TransactionError::DuplicateInputs,
            ),
        ] {
            let mut block = valid_block_at(1);
            block.transactions.as_mut().unwrap().rest.push(tx);
            assert_message_matches_positioned(
                with_merkle_root(block),
                REGTEST,
                1,
                Err(super::CheckError::Invalid(super::BlockError::Transaction(
                    expected_error,
                ))),
            );
        }

        let mut too_many_sigops = valid_block_at(1);
        too_many_sigops.transactions.as_mut().unwrap().first = changed(
            &too_many_sigops.transactions.as_ref().unwrap().first,
            |_, outputs| {
                outputs[0].script_pubkey =
                    vec![crate::script::OP_CHECKSIG; super::LEGACY_SIGOPS_MAX + 1];
            },
        );
        assert_message_matches_positioned(
            with_merkle_root(too_many_sigops),
            REGTEST,
            1,
            Err(super::CheckError::Invalid(super::BlockError::SigOpsTooMany)),
        );

        let mut non_final = valid_block_at(1);
        let first = &non_final.transactions.as_ref().unwrap().first;
        non_final.transactions.as_mut().unwrap().first = crate::transaction::Transaction::new(
            first.version,
            vec![crate::transaction::TxIn {
                sequence: 0,
                ..first.inputs()[0].clone()
            }],
            first.outputs().to_vec(),
            10,
        )
        .unwrap();
        assert_message_matches_positioned(
            with_merkle_root(non_final),
            REGTEST,
            1,
            Err(super::CheckError::Invalid(
                super::BlockError::NonFinalTransaction,
            )),
        );

        assert_message_matches_positioned(
            valid_block_at(1),
            REGTEST,
            2,
            Err(super::CheckError::Invalid(
                super::BlockError::CoinbaseHeight,
            )),
        );

        let mut weight_too_large = valid_block_at(1);
        let witness_payload = 10_000usize;
        let mut big_witness = vec![0x01];
        crate::serialize::write_compact_size(&mut big_witness, witness_payload);
        big_witness.resize(big_witness.len() + witness_payload, 0);
        let tx_witness = witness(&big_witness);
        for index in 0u32..2 {
            let heavy_tx = crate::transaction::Transaction::new(
                2,
                vec![crate::transaction::TxIn {
                    previous_output: crate::transaction::OutPoint {
                        txid: bitcoin_hashes::sha256d::Hash::from_byte_array([2; 32]),
                        vout: index,
                    },
                    script_sig: Vec::new(),
                    sequence: u32::MAX,
                    witness: tx_witness.clone(),
                }],
                vec![crate::transaction::TxOut {
                    value: 1,
                    script_pubkey: vec![0; 499_000],
                }],
                0,
            )
            .unwrap();
            weight_too_large
                .transactions
                .as_mut()
                .unwrap()
                .rest
                .push(heavy_tx);
        }
        assert_message_matches_positioned(
            with_commitment(weight_too_large),
            REGTEST,
            1,
            Err(super::CheckError::Invalid(
                super::BlockError::WeightTooLarge,
            )),
        );

        let valid = valid_block_at(1);
        let mut truncated = Vec::new();
        valid.encode(&mut truncated);
        truncated.pop();
        let block_position = crate::chain::BlockPosition::new(
            REGTEST,
            std::num::NonZeroUsize::new(1).unwrap(),
            valid.header.hash(),
            valid.header.time - 1,
        );
        let matched = super::MatchedHeader::new(block_position, valid.header).unwrap();
        let truncated_message =
            crate::transport::Message::from_parts(crate::protocol::BLOCK, truncated);
        assert_eq!(
            matched.decode_and_check_message(truncated_message, super::BLOCK_HEADER_SIZE),
            Err(super::DecodeAndCheckError::Decode(
                crate::serialize::Error::UnexpectedEnd
            ))
        );
    }

    #[test]
    fn decode_and_check_message_allocates_one_script_per_spendable_output_and_zero_raw_copies() {
        let mut block = valid_block_at(1);
        let tx_count = 16u32;
        for index in 0..tx_count {
            let tx = crate::transaction::Transaction::new(
                2,
                vec![
                    crate::transaction::TxIn {
                        previous_output: crate::transaction::OutPoint {
                            txid: bitcoin_hashes::sha256d::Hash::from_byte_array([1; 32]),
                            vout: index * 2,
                        },
                        script_sig: Vec::new(),
                        sequence: u32::MAX,
                        witness: crate::transaction::Witness::default(),
                    },
                    crate::transaction::TxIn {
                        previous_output: crate::transaction::OutPoint {
                            txid: bitcoin_hashes::sha256d::Hash::from_byte_array([1; 32]),
                            vout: index * 2 + 1,
                        },
                        script_sig: Vec::new(),
                        sequence: u32::MAX,
                        witness: crate::transaction::Witness::default(),
                    },
                ],
                vec![
                    crate::transaction::TxOut {
                        value: 1_000,
                        script_pubkey: vec![0x00, 0x14, 0x11, 0x22, 0x33],
                    },
                    crate::transaction::TxOut {
                        value: 2_000,
                        script_pubkey: vec![0x51, 0x20, 0x44, 0x55, 0x66],
                    },
                    crate::transaction::TxOut {
                        value: 0,
                        script_pubkey: vec![crate::script::OP_RETURN, 0x01, 0x02],
                    },
                ],
                0,
            )
            .unwrap();
            block.transactions.as_mut().unwrap().rest.push(tx);
        }
        let block = with_merkle_root(block);
        let mut raw = Vec::new();
        block.encode(&mut raw);
        let block_position = crate::chain::BlockPosition::new(
            REGTEST,
            std::num::NonZeroUsize::new(1).unwrap(),
            block.header.hash(),
            block.header.time - 1,
        );
        let matched = super::MatchedHeader::new(block_position, block.header).unwrap();
        let message = crate::transport::Message::from_parts(crate::protocol::BLOCK, raw.clone());
        let payload_ptr = message.payload().as_ptr();

        let new_before = crate::transaction::spendable_script_new_calls();
        let from_slice_before = crate::transaction::spendable_script_from_slice_calls();
        let checked = matched
            .decode_and_check_message(message, super::BLOCK_HEADER_SIZE)
            .unwrap();
        let new_after = crate::transaction::spendable_script_new_calls();
        let from_slice_after = crate::transaction::spendable_script_from_slice_calls();

        let total_outputs = checked.outputs_count() as usize;
        assert_eq!(new_after - new_before, 0);
        assert_eq!(from_slice_after - from_slice_before, total_outputs);
        assert!(matches!(checked.raw, super::RawBlockBytes::Message { .. }));
        assert_eq!(checked.raw().as_ptr(), payload_ptr);
        assert_eq!(checked.raw(), raw.as_slice());
    }
}
