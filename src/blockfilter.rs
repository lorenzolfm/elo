use crate::serialize::Decode;

#[cfg(test)]
pub(crate) const BASIC_FILTER_TYPE: u8 = 0;

pub(crate) const BASIC_FILTER_P: u8 = 19;

pub(crate) const BASIC_FILTER_M: u32 = 784_931;

pub(crate) const FILTER_BYTES_MAX: usize = crate::transport::PAYLOAD_LENGTH_MAX as usize;

pub(crate) const FILTER_ELEMENTS_MAX: usize =
    ((FILTER_BYTES_MAX - 5) * 8) / (1 + BASIC_FILTER_P as usize);

const FILTER_RANGE_MAX: u64 = (FILTER_ELEMENTS_MAX as u64) * (BASIC_FILTER_M as u64);

const FILTER_QUOTIENT_MAX: u64 = FILTER_RANGE_MAX >> BASIC_FILTER_P;

pub(crate) const FILTER_BUILD_ELEMENTS_MAX: usize = 1_488_568;

pub(crate) const GENESIS_PREV_FILTER_HEADER: bitcoin_hashes::sha256d::Hash =
    bitcoin_hashes::sha256d::Hash::from_byte_array([0; 32]);

const _: () = assert!(usize::BITS >= u32::BITS);
const _: () = assert!(usize::BITS <= u64::BITS);
const _: () = assert!(BASIC_FILTER_P > 0);
const _: () = assert!(BASIC_FILTER_P < 64);
const _: () = assert!(BASIC_FILTER_M > 0);
const _: () = assert!(FILTER_BYTES_MAX == 4_000_000);
const _: () = assert!(FILTER_ELEMENTS_MAX == 1_599_998);
const _: () = assert!(FILTER_ELEMENTS_MAX <= 0x0200_0000);
const _: () = assert!(FILTER_BUILD_ELEMENTS_MAX <= FILTER_ELEMENTS_MAX);
const _: () = assert!(
    crate::transaction::TX_OUTPUTS_COUNT_MAX + crate::transaction::TX_INPUTS_COUNT_MAX
        <= FILTER_BUILD_ELEMENTS_MAX
);
const _: () = assert!(FILTER_RANGE_MAX < u64::MAX - (1u64 << BASIC_FILTER_P));
const _: () = assert!(FILTER_QUOTIENT_MAX == 2_395_416);
const _: () = assert!(FILTER_QUOTIENT_MAX == (FILTER_RANGE_MAX - 1) >> BASIC_FILTER_P);
const _: () = assert!(
    5 + ((FILTER_BUILD_ELEMENTS_MAX as u64) * (1 + BASIC_FILTER_P as u64)
        + (((FILTER_BUILD_ELEMENTS_MAX as u64) * (BASIC_FILTER_M as u64) - 1) >> BASIC_FILTER_P))
        .div_ceil(8)
        <= FILTER_BYTES_MAX as u64
);
const _: () = assert!(
    5 + (((FILTER_BUILD_ELEMENTS_MAX + 1) as u64) * (1 + BASIC_FILTER_P as u64)
        + ((((FILTER_BUILD_ELEMENTS_MAX + 1) as u64) * (BASIC_FILTER_M as u64) - 1)
            >> BASIC_FILTER_P))
        .div_ceil(8)
        > FILTER_BYTES_MAX as u64
);

#[cfg(any(test, fuzzing))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum DecodeError {
    TooLarge { length: usize, max: usize },
    CompactSize(crate::serialize::Error),
    TooManyElements { count: usize, max: usize },
    UnexpectedEnd,
    ValueOutOfRange,
    NonZeroPadding,
    TrailingData,
}

#[cfg(any(test, fuzzing))]
impl std::fmt::Display for DecodeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            DecodeError::TooLarge { length, max } => {
                write!(f, "encoded filter of {length} bytes is larger than {max}")
            }
            DecodeError::CompactSize(error) => write!(f, "invalid filter element count: {error}"),
            DecodeError::TooManyElements { count, max } => {
                write!(f, "filter has {count} elements, more than {max}")
            }
            DecodeError::UnexpectedEnd => write!(f, "encoded filter ended inside the bitstream"),
            DecodeError::ValueOutOfRange => {
                write!(f, "decoded filter value is outside the hash range")
            }
            DecodeError::NonZeroPadding => write!(f, "encoded filter has non-zero padding bits"),
            DecodeError::TrailingData => write!(f, "encoded filter has trailing bytes"),
        }
    }
}

#[cfg(any(test, fuzzing))]
impl std::error::Error for DecodeError {}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum UndoError {
    UnknownVersion(u32),
    BlockHashMismatch,
    Decode(crate::serialize::Error),
    TooManyCoins { count: usize, max: usize },
    NullOutPoint,
    UnsortedOrDuplicateOutPoint,
    ZeroHeight,
    InvalidCoinbaseFlag(u8),
    InvalidAmount(crate::transaction::TransactionError),
    UnspendableScript,
    TrailingData,
}

impl std::fmt::Display for UndoError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            UndoError::UnknownVersion(version) => {
                write!(f, "undo format version {version} is unknown")
            }
            UndoError::BlockHashMismatch => write!(f, "undo block hash does not match the block"),
            UndoError::Decode(error) => write!(f, "invalid undo encoding: {error}"),
            UndoError::TooManyCoins { count, max } => {
                write!(f, "undo has {count} coins, more than {max}")
            }
            UndoError::NullOutPoint => write!(f, "undo coin has a null outpoint"),
            UndoError::UnsortedOrDuplicateOutPoint => {
                write!(f, "undo coins are not in strictly ascending outpoint order")
            }
            UndoError::ZeroHeight => write!(f, "undo coin has height zero"),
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

fn siphash_keys(block_hash: bitcoin_hashes::sha256d::Hash) -> (u64, u64) {
    let [
        b0,
        b1,
        b2,
        b3,
        b4,
        b5,
        b6,
        b7,
        b8,
        b9,
        b10,
        b11,
        b12,
        b13,
        b14,
        b15,
        ..,
    ] = *block_hash.as_byte_array();
    (
        u64::from_le_bytes([b0, b1, b2, b3, b4, b5, b6, b7]),
        u64::from_le_bytes([b8, b9, b10, b11, b12, b13, b14, b15]),
    )
}

fn filter_range(count: std::num::NonZeroUsize) -> u64 {
    assert!(count.get() <= FILTER_ELEMENTS_MAX);
    let count_u64 = u64::try_from(count.get()).expect("FILTER_ELEMENTS_MAX fits in u64");
    let range = count_u64 * u64::from(BASIC_FILTER_M);
    assert!(range >= u64::from(BASIC_FILTER_M));
    assert!(range <= FILTER_RANGE_MAX);
    range
}

fn fast_range_64(hash: u64, range: u64) -> u64 {
    assert!(range > 0);
    let product = u128::from(hash) * u128::from(range);
    let [_, _, _, _, _, _, _, _, b0, b1, b2, b3, b4, b5, b6, b7] = product.to_le_bytes();
    let result = u64::from_le_bytes([b0, b1, b2, b3, b4, b5, b6, b7]);
    assert!(result < range);
    result
}

fn hash_to_range(keys: (u64, u64), range: u64, element: &[u8]) -> u64 {
    let hash = bitcoin_hashes::siphash24::Hash::hash_to_u64_with_keys(keys.0, keys.1, element);
    fast_range_64(hash, range)
}

struct BitWriter<'a> {
    out: &'a mut Vec<u8>,
    buffer: u8,
    used_bits: u8,
}

impl BitWriter<'_> {
    fn new(out: &mut Vec<u8>) -> BitWriter<'_> {
        BitWriter {
            out,
            buffer: 0,
            used_bits: 0,
        }
    }

    fn write_bits(&mut self, value: u64, mut count: u8) {
        assert!(count > 0);
        assert!(count <= 64);
        assert!(self.used_bits < 8);
        while count > 0 {
            let free = 8 - self.used_bits;
            let take = free.min(count);
            let shift = count - take;
            let mask = (1u64 << take) - 1;
            let [bits, ..] = ((value >> shift) & mask).to_le_bytes();
            self.buffer += bits << (free - take);
            self.used_bits += take;
            count -= take;
            if self.used_bits == 8 {
                self.out.push(self.buffer);
                self.buffer = 0;
                self.used_bits = 0;
            }
        }
        assert!(self.used_bits < 8);
    }

    fn write_golomb_rice(&mut self, delta: u64) {
        assert!(delta < FILTER_RANGE_MAX);
        assert!(self.used_bits < 8);
        let quotient = delta >> BASIC_FILTER_P;
        assert!(quotient <= FILTER_QUOTIENT_MAX);
        for _ in 0..quotient {
            self.write_bits(1, 1);
        }
        self.write_bits(0, 1);
        self.write_bits(delta, BASIC_FILTER_P);
        assert!(self.used_bits < 8);
    }

    fn flush(self) {
        assert!(self.used_bits < 8);
        if self.used_bits > 0 {
            let padding_mask = (1u8 << (8 - self.used_bits)) - 1;
            assert_eq!(self.buffer & padding_mask, 0);
            self.out.push(self.buffer);
        }
    }
}

#[cfg(any(test, fuzzing))]
struct BitReader<'a> {
    bytes: &'a [u8],
    buffer: u8,
    remaining_bits: u8,
}

#[cfg(any(test, fuzzing))]
impl<'a> BitReader<'a> {
    fn new(bytes: &'a [u8]) -> BitReader<'a> {
        BitReader {
            bytes,
            buffer: 0,
            remaining_bits: 0,
        }
    }

    fn read_bits(&mut self, count: u8) -> Result<u64, DecodeError> {
        assert!(count > 0);
        assert!(count <= 64);
        assert!(self.remaining_bits < 8);
        let mut remaining = count;
        let mut value = 0u64;
        while remaining > 0 {
            if self.remaining_bits == 0 {
                let (&first, rest) = self.bytes.split_first().ok_or(DecodeError::UnexpectedEnd)?;
                self.buffer = first;
                self.bytes = rest;
                self.remaining_bits = 8;
            }
            let take = self.remaining_bits.min(remaining);
            self.remaining_bits -= take;
            let mask = (1u16 << take) - 1;
            let bits = (u16::from(self.buffer) >> self.remaining_bits) & mask;
            value = (value << take) + u64::from(bits);
            remaining -= take;
        }
        assert!(self.remaining_bits < 8);
        assert!(value.bit_width() <= u32::from(count));
        Ok(value)
    }

    fn read_golomb_rice(&mut self, max_delta: u64) -> Result<u64, DecodeError> {
        assert!(self.remaining_bits < 8);
        let max_quotient = max_delta >> BASIC_FILTER_P;
        let mut quotient = 0u64;
        while self.read_bits(1)? == 1 {
            if quotient >= max_quotient {
                return Err(DecodeError::ValueOutOfRange);
            }
            quotient += 1;
        }
        let remainder = self.read_bits(BASIC_FILTER_P)?;
        assert!(remainder < (1u64 << BASIC_FILTER_P));
        let delta = (quotient << BASIC_FILTER_P) + remainder;
        if delta > max_delta {
            return Err(DecodeError::ValueOutOfRange);
        }
        assert!(delta <= max_delta);
        Ok(delta)
    }

    fn finish(self) -> Result<(), DecodeError> {
        assert!(self.remaining_bits < 8);
        let padding_mask = (1u8 << self.remaining_bits) - 1;
        if self.buffer & padding_mask != 0 {
            return Err(DecodeError::NonZeroPadding);
        }
        if !self.bytes.is_empty() {
            return Err(DecodeError::TrailingData);
        }
        Ok(())
    }
}

pub(crate) fn filter_header(
    filter_hash: bitcoin_hashes::sha256d::Hash,
    prev_header: bitcoin_hashes::sha256d::Hash,
) -> bitcoin_hashes::sha256d::Hash {
    bitcoin_hashes::sha256d::Hash::hash(
        [*filter_hash.as_byte_array(), *prev_header.as_byte_array()].as_flattened(),
    )
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct BasicFilter {
    block_hash: bitcoin_hashes::sha256d::Hash,
    #[cfg(any(test, fuzzing))]
    count: usize,
    encoded: Vec<u8>,
}

impl BasicFilter {
    pub(crate) fn from_block<'a>(
        block: &'a crate::block::Block,
        spent_scripts: impl IntoIterator<Item = &'a [u8]>,
    ) -> BasicFilter {
        let mut elements = std::collections::HashSet::new();
        if let Some(transactions) = &block.transactions {
            for transaction in std::iter::once(&transactions.first).chain(&transactions.rest) {
                for output in transaction.outputs() {
                    let script = output.script_pubkey.as_slice();
                    if let Some(&first) = script.first()
                        && first != crate::script::OP_RETURN
                    {
                        elements.insert(script);
                    }
                }
            }
        }
        for script in spent_scripts {
            if !script.is_empty() {
                elements.insert(script);
            }
        }
        BasicFilter::from_unique_elements(block.header.hash(), &elements)
    }

    pub(crate) fn from_block_and_undo(
        block: &crate::block::Block,
        undo: &[u8],
    ) -> Result<BasicFilter, UndoError> {
        let spent_scripts = decode_undo_spent_scripts(block.header.hash(), undo)?;
        Ok(BasicFilter::from_block(block, spent_scripts))
    }

    pub(crate) fn from_elements<'a>(
        block_hash: bitcoin_hashes::sha256d::Hash,
        elements: impl IntoIterator<Item = &'a [u8]>,
    ) -> BasicFilter {
        let unique: std::collections::HashSet<&'a [u8]> = elements.into_iter().collect();
        BasicFilter::from_unique_elements(block_hash, &unique)
    }

    fn from_unique_elements(
        block_hash: bitcoin_hashes::sha256d::Hash,
        elements: &std::collections::HashSet<&[u8]>,
    ) -> BasicFilter {
        let count = elements.len();
        assert!(count <= FILTER_BUILD_ELEMENTS_MAX);
        let mut encoded = Vec::new();
        crate::serialize::write_compact_size(&mut encoded, count);
        if let Some(non_zero_count) = std::num::NonZeroUsize::new(count) {
            let keys = siphash_keys(block_hash);
            let range = filter_range(non_zero_count);
            let mut hashes: Vec<u64> = elements
                .iter()
                .map(|element| hash_to_range(keys, range, element))
                .collect();
            hashes.sort_unstable();

            let mut writer = BitWriter::new(&mut encoded);
            let mut last = 0u64;
            for value in hashes {
                assert!(value >= last);
                assert!(value < range);
                let delta = value - last;
                writer.write_golomb_rice(delta);
                last = value;
            }
            writer.flush();
        }
        assert!(encoded.len() >= crate::serialize::compact_size_length(count));
        assert!(encoded.len() <= FILTER_BYTES_MAX);
        BasicFilter {
            block_hash,
            #[cfg(any(test, fuzzing))]
            count,
            encoded,
        }
    }

    #[cfg(any(test, fuzzing))]
    pub(crate) fn decode(
        block_hash: bitcoin_hashes::sha256d::Hash,
        bytes: &[u8],
    ) -> Result<BasicFilter, DecodeError> {
        if bytes.len() > FILTER_BYTES_MAX {
            return Err(DecodeError::TooLarge {
                length: bytes.len(),
                max: FILTER_BYTES_MAX,
            });
        }
        let mut input = bytes;
        let count =
            crate::serialize::read_compact_size(&mut input).map_err(DecodeError::CompactSize)?;
        if count > FILTER_ELEMENTS_MAX {
            return Err(DecodeError::TooManyElements {
                count,
                max: FILTER_ELEMENTS_MAX,
            });
        }
        let mut reader = BitReader::new(input);
        if let Some(non_zero_count) = std::num::NonZeroUsize::new(count) {
            let range = filter_range(non_zero_count);
            let mut value = 0u64;
            for _ in 0..count {
                let delta = reader.read_golomb_rice((range - 1) - value)?;
                value += delta;
                assert!(value < range);
            }
        }
        reader.finish()?;
        assert!(bytes.len() >= crate::serialize::compact_size_length(count));
        assert!(bytes.len() <= FILTER_BYTES_MAX);
        Ok(BasicFilter {
            block_hash,
            count,
            encoded: bytes.to_vec(),
        })
    }

    pub(crate) fn block_hash(&self) -> bitcoin_hashes::sha256d::Hash {
        self.block_hash
    }

    #[cfg(any(test, fuzzing))]
    pub(crate) fn element_count(&self) -> usize {
        self.count
    }

    pub(crate) fn as_bytes(&self) -> &[u8] {
        &self.encoded
    }

    pub(crate) fn filter_hash(&self) -> bitcoin_hashes::sha256d::Hash {
        bitcoin_hashes::sha256d::Hash::hash(&self.encoded)
    }

    #[cfg(any(test, fuzzing))]
    pub(crate) fn filter_header(
        &self,
        prev_header: bitcoin_hashes::sha256d::Hash,
    ) -> bitcoin_hashes::sha256d::Hash {
        filter_header(self.filter_hash(), prev_header)
    }

    #[cfg(any(test, fuzzing))]
    pub(crate) fn match_script(&self, script: &[u8]) -> bool {
        let Some(count) = std::num::NonZeroUsize::new(self.count) else {
            return false;
        };
        let keys = siphash_keys(self.block_hash);
        let query = hash_to_range(keys, filter_range(count), script);
        self.match_sorted_hashes(count, &[query])
    }

    #[cfg(any(test, fuzzing))]
    pub(crate) fn match_any<'a>(&self, scripts: impl IntoIterator<Item = &'a [u8]>) -> bool {
        let Some(count) = std::num::NonZeroUsize::new(self.count) else {
            return false;
        };
        let keys = siphash_keys(self.block_hash);
        let range = filter_range(count);
        let mut hashes: Vec<u64> = scripts
            .into_iter()
            .map(|script| hash_to_range(keys, range, script))
            .collect();
        hashes.sort_unstable();
        self.match_sorted_hashes(count, &hashes)
    }

    #[cfg(any(test, fuzzing))]
    fn match_sorted_hashes(&self, count: std::num::NonZeroUsize, sorted_hashes: &[u64]) -> bool {
        assert_eq!(count.get(), self.count);
        assert!(sorted_hashes.is_sorted());
        let range = filter_range(count);
        let prefix_len = crate::serialize::compact_size_length(count.get());
        let bitstream = self
            .encoded
            .get(prefix_len..)
            .expect("validated filter begins with its element count prefix");
        let mut reader = BitReader::new(bitstream);
        let mut value = 0u64;
        let mut remaining = sorted_hashes;
        for _ in 0..count.get() {
            let delta = reader
                .read_golomb_rice(range)
                .expect("validated filter decodes all elements");
            value += delta;
            assert!(value < range);
            loop {
                let Some((&target, rest)) = remaining.split_first() else {
                    return false;
                };
                match target.cmp(&value) {
                    std::cmp::Ordering::Less => remaining = rest,
                    std::cmp::Ordering::Equal => return true,
                    std::cmp::Ordering::Greater => break,
                }
            }
        }
        reader
            .finish()
            .expect("validated filter has zero padding and no trailing bytes");
        false
    }
}

#[cfg(test)]
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct FilterHeaderChain {
    anchor: bitcoin_hashes::sha256d::Hash,
    headers: Vec<bitcoin_hashes::sha256d::Hash>,
}

#[cfg(test)]
impl FilterHeaderChain {
    pub(crate) fn new() -> FilterHeaderChain {
        FilterHeaderChain::from_prev(GENESIS_PREV_FILTER_HEADER)
    }

    pub(crate) fn from_prev(prev_header: bitcoin_hashes::sha256d::Hash) -> FilterHeaderChain {
        FilterHeaderChain {
            anchor: prev_header,
            headers: Vec::new(),
        }
    }

    pub(crate) fn tip(&self) -> bitcoin_hashes::sha256d::Hash {
        self.headers.last().copied().unwrap_or(self.anchor)
    }

    pub(crate) fn len(&self) -> usize {
        self.headers.len()
    }

    pub(crate) fn header_at(&self, index: usize) -> Option<bitcoin_hashes::sha256d::Hash> {
        self.headers.get(index).copied()
    }

    pub(crate) fn push_hash(
        &mut self,
        filter_hash: bitcoin_hashes::sha256d::Hash,
    ) -> bitcoin_hashes::sha256d::Hash {
        let len_before = self.headers.len();
        let header = filter_header(filter_hash, self.tip());
        self.headers.push(header);
        assert_eq!(self.headers.len(), len_before + 1);
        assert_eq!(self.tip(), header);
        header
    }

    pub(crate) fn push_filter(&mut self, filter: &BasicFilter) -> bitcoin_hashes::sha256d::Hash {
        self.push_hash(filter.filter_hash())
    }

    pub(crate) fn truncate(&mut self, len: usize) {
        assert!(len <= self.headers.len());
        self.headers.truncate(len);
        assert_eq!(self.headers.len(), len);
    }
}

fn read_undo_script<'a>(input: &mut &'a [u8]) -> Result<&'a [u8], UndoError> {
    let length = crate::serialize::read_compact_size(input).map_err(UndoError::Decode)?;
    if length > crate::script::SCRIPT_SIZE_MAX {
        return Err(UndoError::Decode(crate::serialize::Error::StringTooLong {
            length,
            length_max: crate::script::SCRIPT_SIZE_MAX,
        }));
    }
    let (script, rest) = input
        .split_at_checked(length)
        .ok_or(UndoError::Decode(crate::serialize::Error::UnexpectedEnd))?;
    *input = rest;
    if script.first() == Some(&crate::script::OP_RETURN) {
        return Err(UndoError::UnspendableScript);
    }
    assert!(script.len() <= crate::script::SCRIPT_SIZE_MAX);
    assert_ne!(script.first(), Some(&crate::script::OP_RETURN));
    Ok(script)
}

fn decode_undo_coin<'a>(
    input: &mut &'a [u8],
) -> Result<(crate::transaction::NonNullOutPoint, &'a [u8]), UndoError> {
    let outpoint = crate::transaction::OutPoint::decode(input).map_err(UndoError::Decode)?;
    let Some(outpoint) = crate::transaction::NonNullOutPoint::new(outpoint) else {
        return Err(UndoError::NullOutPoint);
    };
    let height = u32::decode(input).map_err(UndoError::Decode)?;
    if height == 0 {
        return Err(UndoError::ZeroHeight);
    }
    let is_coinbase = u8::decode(input).map_err(UndoError::Decode)?;
    if is_coinbase > 1 {
        return Err(UndoError::InvalidCoinbaseFlag(is_coinbase));
    }
    <[u8; crate::utxo_forest::OUT_NUM_BYTES]>::decode(input).map_err(UndoError::Decode)?;
    let value = i64::decode(input).map_err(UndoError::Decode)?;
    crate::transaction::Amount::from_satoshis(value).map_err(UndoError::InvalidAmount)?;
    let script = read_undo_script(input)?;
    assert!(!outpoint.outpoint().is_null());
    assert!(script.len() <= crate::script::SCRIPT_SIZE_MAX);
    Ok((outpoint, script))
}

pub(crate) fn decode_undo_spent_scripts(
    expected_block_hash: bitcoin_hashes::sha256d::Hash,
    undo: &[u8],
) -> Result<Vec<&[u8]>, UndoError> {
    let mut input = undo;
    let version = u32::decode(&mut input).map_err(UndoError::Decode)?;
    if version != crate::utxo::UNDO_FORMAT_VERSION {
        return Err(UndoError::UnknownVersion(version));
    }
    let block_hash =
        bitcoin_hashes::sha256d::Hash::decode(&mut input).map_err(UndoError::Decode)?;
    if block_hash != expected_block_hash {
        return Err(UndoError::BlockHashMismatch);
    }
    let spent_count = crate::serialize::read_compact_size(&mut input).map_err(UndoError::Decode)?;
    if spent_count > crate::transaction::TX_OUTPUTS_COUNT_MAX {
        return Err(UndoError::TooManyCoins {
            count: spent_count,
            max: crate::transaction::TX_OUTPUTS_COUNT_MAX,
        });
    }
    let mut spent_scripts = Vec::new();
    let mut previous_spent: Option<crate::transaction::NonNullOutPoint> = None;
    for _ in 0..spent_count {
        let (outpoint, script) = decode_undo_coin(&mut input)?;
        if let Some(previous) = previous_spent
            && outpoint <= previous
        {
            return Err(UndoError::UnsortedOrDuplicateOutPoint);
        }
        previous_spent = Some(outpoint);
        spent_scripts.push(script);
    }
    let overwritten_count =
        crate::serialize::read_compact_size(&mut input).map_err(UndoError::Decode)?;
    if overwritten_count > crate::transaction::TX_OUTPUTS_COUNT_MAX {
        return Err(UndoError::TooManyCoins {
            count: overwritten_count,
            max: crate::transaction::TX_OUTPUTS_COUNT_MAX,
        });
    }
    let mut previous_overwritten: Option<crate::transaction::NonNullOutPoint> = None;
    for _ in 0..overwritten_count {
        let (outpoint, _) = decode_undo_coin(&mut input)?;
        if let Some(previous) = previous_overwritten
            && outpoint <= previous
        {
            return Err(UndoError::UnsortedOrDuplicateOutPoint);
        }
        previous_overwritten = Some(outpoint);
    }
    if !input.is_empty() {
        return Err(UndoError::TrailingData);
    }
    assert_eq!(spent_scripts.len(), spent_count);
    assert!(input.is_empty());
    Ok(spent_scripts)
}

#[cfg(fuzzing)]
#[cfg_attr(false, mutants::skip)]
pub(crate) mod fuzz {
    const QUERIES_MAX: usize = 32;

    fn split_queries(mut rest: &[u8]) -> Vec<&[u8]> {
        let mut queries = Vec::new();
        while let Some((&len_byte, after_len)) = rest.split_first() {
            if queries.len() == QUERIES_MAX {
                break;
            }
            let take = usize::from(len_byte).min(after_len.len());
            let (query, tail) = after_len.split_at(take);
            queries.push(query);
            rest = tail;
        }
        queries
    }

    fn encode_block(header: &[u8], outputs: &[&[u8]]) -> crate::block::Block {
        use crate::serialize::{Decode, Encode};

        let mut raw = header.to_vec();
        raw.resize(crate::block::BLOCK_HEADER_SIZE, 0);
        let transactions: Vec<&[&[u8]]> = outputs.chunks(3).collect();
        crate::serialize::write_compact_size(&mut raw, transactions.len());
        for outputs in transactions {
            1_i32.encode(&mut raw);
            crate::serialize::write_compact_size(&mut raw, 1);
            [0xff; 36].encode(&mut raw);
            crate::serialize::write_string(&mut raw, &[]);
            u32::MAX.encode(&mut raw);
            crate::serialize::write_compact_size(&mut raw, outputs.len());
            for script in outputs {
                1_i64.encode(&mut raw);
                crate::serialize::write_string(&mut raw, script);
            }
            0_u32.encode(&mut raw);
        }
        let mut input = raw.as_slice();
        let block = crate::block::Block::decode(&mut input).expect("the written block decodes");
        assert!(input.is_empty());
        block
    }

    fn encode_undo(
        block_hash: bitcoin_hashes::sha256d::Hash,
        spent: &[&[u8]],
        overwritten: &[&[u8]],
    ) -> Vec<u8> {
        use crate::serialize::Encode;

        let mut undo = Vec::new();
        crate::utxo::UNDO_FORMAT_VERSION.encode(&mut undo);
        block_hash.encode(&mut undo);
        for scripts in [spent, overwritten] {
            crate::serialize::write_compact_size(&mut undo, scripts.len());
            for (index, script) in scripts.iter().enumerate() {
                [1; 32].encode(&mut undo);
                u32::try_from(index)
                    .expect("there are at most 32 scripts")
                    .encode(&mut undo);
                1_u32.encode(&mut undo);
                u8::from(index % 2 == 0).encode(&mut undo);
                [0; crate::utxo_forest::OUT_NUM_BYTES].encode(&mut undo);
                1_i64.encode(&mut undo);
                crate::serialize::write_string(&mut undo, script);
            }
        }
        undo
    }

    fn block_check(header: &[u8], queries: &[&[u8]], split_byte: u8) {
        let mut rest = queries;
        let mut take = |count: u8| {
            let (taken, tail) = rest.split_at(usize::from(count).min(rest.len()));
            rest = tail;
            taken
        };
        let overwritten = take(split_byte % 4);
        let spent = take((split_byte / 4) % 8);
        let outputs = rest;
        let block = encode_block(header, outputs);
        let block_hash = block.header.hash();
        let undo = encode_undo(block_hash, spent, overwritten);
        let from_undo = super::BasicFilter::from_block_and_undo(&block, &undo);
        let is_unspendable = |script: &&[u8]| script.first() == Some(&crate::script::OP_RETURN);
        if spent.iter().chain(overwritten).any(is_unspendable) {
            assert_eq!(from_undo, Err(super::UndoError::UnspendableScript));
            return;
        }

        let expected: std::collections::BTreeSet<&[u8]> = outputs
            .iter()
            .filter(|script| !is_unspendable(script))
            .chain(spent)
            .filter(|script| !script.is_empty())
            .copied()
            .collect();
        let filter = from_undo.expect("the written undo is valid");
        assert_eq!(
            filter,
            super::BasicFilter::from_elements(block_hash, expected.iter().copied())
        );
        assert_eq!(
            filter,
            super::BasicFilter::from_block(&block, spent.iter().copied())
        );
        assert_eq!(filter.block_hash(), block_hash);
        assert_eq!(filter.element_count(), expected.len());
        assert!(expected.iter().all(|script| filter.match_script(script)));

        let mut other_block = undo.clone();
        other_block[size_of::<u32>()] ^= 1;
        assert_eq!(
            super::BasicFilter::from_block_and_undo(&block, &other_block),
            Err(super::UndoError::BlockHashMismatch)
        );
        let cut = usize::from(split_byte) % undo.len();
        assert_eq!(
            super::decode_undo_spent_scripts(block_hash, &undo[..cut]),
            Err(super::UndoError::Decode(
                crate::serialize::Error::UnexpectedEnd
            ))
        );
    }

    pub fn blockfilter(data: &[u8]) {
        let mut hash_bytes = [0u8; 32];
        for (slot, byte) in hash_bytes.iter_mut().zip(data) {
            *slot = *byte;
        }
        let block_hash = bitcoin_hashes::sha256d::Hash::from_byte_array(hash_bytes);
        let rest = data.get(32..).unwrap_or(&[]);
        let (filter_bytes, query_bytes) = match rest.split_first_chunk::<2>() {
            Some((&len_bytes, tail)) => {
                let requested = usize::from(u16::from_le_bytes(len_bytes));
                let split = requested.min(tail.len());
                tail.split_at(split)
            }
            None => (rest, &[][..]),
        };
        let queries = split_queries(query_bytes);

        if let Ok(filter) = super::BasicFilter::decode(block_hash, filter_bytes) {
            assert_eq!(filter.as_bytes(), filter_bytes);
            assert!(filter.as_bytes().len() <= super::FILTER_BYTES_MAX);
            assert!(filter.element_count() <= super::FILTER_ELEMENTS_MAX);
            let _ = filter.filter_header(super::GENESIS_PREV_FILTER_HEADER);
            let any_single = queries.iter().any(|query| filter.match_script(query));
            let batch = filter.match_any(queries.iter().copied());
            assert_eq!(any_single, batch);
            if filter.element_count() == 0 {
                assert!(!batch);
            }
        }

        let built = super::BasicFilter::from_elements(block_hash, queries.iter().copied());
        let roundtrip = super::BasicFilter::decode(block_hash, built.as_bytes());
        assert_eq!(roundtrip, Ok(built.clone()));
        for query in &queries {
            assert!(built.match_script(query));
        }
        assert_eq!(
            built.match_any(queries.iter().copied()),
            !queries.is_empty()
        );

        block_check(
            &hash_bytes,
            &queries,
            filter_bytes.first().copied().unwrap_or(0),
        );

        let _ = super::decode_undo_spent_scripts(block_hash, filter_bytes);
        if let Some(&undo_hash_bytes) = filter_bytes
            .get(size_of::<u32>()..)
            .and_then(<[u8]>::first_chunk::<32>)
        {
            let undo_hash = bitcoin_hashes::sha256d::Hash::from_byte_array(undo_hash_bytes);
            if let Ok(spent_scripts) = super::decode_undo_spent_scripts(undo_hash, filter_bytes) {
                let from_undo = super::BasicFilter::from_elements(undo_hash, spent_scripts);
                assert_eq!(
                    super::BasicFilter::decode(undo_hash, from_undo.as_bytes()),
                    Ok(from_undo)
                );
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use crate::serialize::Encode;

    fn hash_with_byte(byte: u8) -> bitcoin_hashes::sha256d::Hash {
        bitcoin_hashes::sha256d::Hash::from_byte_array([byte; 32])
    }

    fn dummy_tx(outputs: Vec<crate::transaction::TxOut>) -> crate::transaction::Transaction {
        crate::transaction::Transaction::new(
            1,
            vec![crate::transaction::TxIn {
                previous_output: crate::transaction::OutPoint {
                    txid: hash_with_byte(0),
                    vout: u32::MAX,
                },
                script_sig: vec![0x01, 0x01],
                sequence: u32::MAX,
                witness: crate::transaction::Witness::default(),
            }],
            outputs,
            0,
        )
        .unwrap()
    }

    fn encode_deltas(deltas: &[u64]) -> Vec<u8> {
        let mut encoded = Vec::new();
        crate::serialize::write_compact_size(&mut encoded, deltas.len());
        let mut writer = super::BitWriter::new(&mut encoded);
        for &delta in deltas {
            writer.write_golomb_rice(delta);
        }
        writer.flush();
        encoded
    }

    fn undo_prefix(block_hash: bitcoin_hashes::sha256d::Hash) -> Vec<u8> {
        let mut out = Vec::new();
        crate::utxo::UNDO_FORMAT_VERSION.encode(&mut out);
        block_hash.encode(&mut out);
        out
    }

    fn encode_undo_coin_raw(
        out: &mut Vec<u8>,
        txid: bitcoin_hashes::sha256d::Hash,
        vout: u32,
        height: u32,
        is_coinbase: u8,
        value: i64,
        script: &[u8],
    ) {
        txid.encode(out);
        vout.encode(out);
        height.encode(out);
        is_coinbase.encode(out);
        [0x5a; crate::utxo_forest::OUT_NUM_BYTES].encode(out);
        value.encode(out);
        crate::serialize::write_compact_size(out, script.len());
        out.extend_from_slice(script);
    }

    #[test]
    fn block_filter_vectors_match_expected_filter_hash_and_header() {
        for vector in &crate::fixtures::blockfilters::BLOCK_FILTERS {
            let block = crate::fixtures::block(vector.block);
            let expected_block_hash = crate::fixtures::hash_from_display_hex(vector.block_hash);
            assert_eq!(
                block.header.hash(),
                expected_block_hash,
                "height {}",
                vector.height
            );

            let prev_scripts: Vec<Vec<u8>> = vector
                .prev_scripts
                .iter()
                .map(|hex| crate::fixtures::hex(hex))
                .collect();
            let prev_refs: Vec<&[u8]> = prev_scripts.iter().map(Vec::as_slice).collect();

            let filter = super::BasicFilter::from_block(&block, prev_refs.iter().copied());
            let expected_filter = crate::fixtures::hex(vector.basic_filter);
            let prev_header = crate::fixtures::hash_from_display_hex(vector.prev_basic_header);
            let expected_header = crate::fixtures::hash_from_display_hex(vector.basic_header);

            assert_eq!(filter.block_hash(), expected_block_hash);
            assert_eq!(
                filter.as_bytes(),
                expected_filter,
                "height {}",
                vector.height
            );
            assert_eq!(
                filter.filter_hash(),
                bitcoin_hashes::sha256d::Hash::hash(&expected_filter),
                "height {}",
                vector.height
            );
            assert_eq!(
                filter.filter_header(prev_header),
                expected_header,
                "height {}",
                vector.height
            );
            assert_eq!(
                super::BasicFilter::decode(expected_block_hash, &expected_filter),
                Ok(filter.clone()),
                "height {}",
                vector.height
            );

            let mut included: Vec<&[u8]> = Vec::new();
            if let Some(transactions) = &block.transactions {
                for tx in std::iter::once(&transactions.first).chain(&transactions.rest) {
                    for output in tx.outputs() {
                        let script = output.script_pubkey.as_slice();
                        if let Some(&first) = script.first()
                            && first != crate::script::OP_RETURN
                        {
                            included.push(script);
                        }
                    }
                }
            }
            for script in &prev_refs {
                if !script.is_empty() {
                    included.push(script);
                }
            }

            for script in &included {
                assert!(
                    filter.match_script(script),
                    "height {} missing included script",
                    vector.height
                );
            }
            assert_eq!(
                filter.match_any(included.iter().copied()),
                !included.is_empty(),
                "height {}",
                vector.height
            );
            if included.is_empty() {
                assert_eq!(filter.element_count(), 0);
                assert!(!filter.match_script(&[0x51]));
                assert!(!filter.match_any([&[0x51][..]]));
            }
        }
    }

    #[test]
    fn basic_filter_includes_outputs_and_spent_scripts_and_excludes_empty_and_op_return() {
        let mut oversized_spend_like = vec![0x51; crate::script::SCRIPT_SIZE_MAX + 5];
        oversized_spend_like[0] = 0x52;

        let included: [Vec<u8>; 6] = [
            vec![0x41, 0x04, 0xaa, 0xac],
            vec![0x76, 0xa9, 0x14, 0x01, 0x02, 0x88, 0xac],
            vec![0x51, 0x21, 0x02, 0x51, 0xae],
            oversized_spend_like,
            vec![0x00, 0x20, 0x03, 0x03, 0x03],
            vec![0x54, 0x93, 0x58, 0x87],
        ];
        let excluded: [Vec<u8>; 4] = [
            vec![crate::script::OP_RETURN, 0x04, 0x11, 0x22, 0x33, 0x44],
            vec![0x21, 0x05, 0xac],
            vec![crate::script::OP_RETURN, 0x54, 0x93, 0x58, 0x87],
            Vec::new(),
        ];

        let tx1 = dummy_tx(vec![
            crate::transaction::TxOut {
                value: 100,
                script_pubkey: included[0].clone(),
            },
            crate::transaction::TxOut {
                value: 200,
                script_pubkey: included[1].clone(),
            },
            crate::transaction::TxOut {
                value: 0,
                script_pubkey: excluded[0].clone(),
            },
        ]);
        let tx2 = dummy_tx(vec![
            crate::transaction::TxOut {
                value: 300,
                script_pubkey: included[2].clone(),
            },
            crate::transaction::TxOut {
                value: 350,
                script_pubkey: included[3].clone(),
            },
            crate::transaction::TxOut {
                value: 0,
                script_pubkey: excluded[2].clone(),
            },
            crate::transaction::TxOut {
                value: 400,
                script_pubkey: excluded[3].clone(),
            },
        ]);
        let header = crate::block::BlockHeader {
            version: 1,
            prev: hash_with_byte(0x10),
            merkle_root: [0x20; 32],
            time: 1_700_000_000,
            bits: 0x207f_ffff,
            nonce: 7,
        };
        let block = crate::block::Block {
            header,
            transactions: Some(crate::block::Transactions {
                first: tx1,
                rest: vec![tx2],
            }),
        };

        let spent = [
            included[4].as_slice(),
            included[5].as_slice(),
            included[4].as_slice(),
            excluded[3].as_slice(),
        ];
        let filter = super::BasicFilter::from_block(&block, spent);

        assert_eq!(filter.element_count(), included.len());
        for script in &included {
            assert!(filter.match_script(script));
        }
        for script in &excluded {
            assert!(!filter.match_script(script));
        }
        assert!(!filter.match_any(excluded.iter().map(Vec::as_slice)));
        assert!(!filter.match_any(std::iter::empty()));

        let empty_block = crate::block::Block {
            header,
            transactions: None,
        };
        let empty_filter = super::BasicFilter::from_block(&empty_block, std::iter::empty());
        assert_eq!(empty_filter.element_count(), 0);
        assert_eq!(empty_filter.as_bytes(), &[0x00]);
    }

    #[test]
    fn match_any_handles_all_relative_orderings_and_duplicates() {
        let block_hash = hash_with_byte(0x42);
        let included: Vec<[u8; 32]> = (0u8..100)
            .map(|i| {
                let mut item = [0u8; 32];
                item[0] = i;
                item
            })
            .collect();
        let excluded: Vec<[u8; 32]> = (1u8..=100)
            .map(|i| {
                let mut item = [0u8; 32];
                item[1] = i;
                item
            })
            .collect();

        let filter = super::BasicFilter::from_elements(
            block_hash,
            included.iter().map(<[u8; 32]>::as_slice),
        );
        assert_eq!(filter.element_count(), 100);
        assert!(!filter.match_any(excluded.iter().map(<[u8; 32]>::as_slice)));

        for item in &included {
            assert!(filter.match_script(item));
            let mut probe: Vec<&[u8]> = excluded.iter().map(<[u8; 32]>::as_slice).collect();
            probe.push(item.as_slice());
            probe.push(item.as_slice());
            assert!(filter.match_any(probe));
        }
    }

    #[test]
    fn siphash_keys_fast_range_and_bit_codec_preserve_exact_values() {
        let mut raw_hash = [0u8; 32];
        for (index, slot) in raw_hash.iter_mut().enumerate() {
            *slot = u8::try_from(index).unwrap();
        }
        let keys = super::siphash_keys(bitcoin_hashes::sha256d::Hash::from_byte_array(raw_hash));
        assert_eq!(keys.0, 0x0706_0504_0302_0100);
        assert_eq!(keys.1, 0x0f0e_0d0c_0b0a_0908);

        assert_eq!(super::fast_range_64(0, 1), 0);
        assert_eq!(super::fast_range_64(u64::MAX, 1), 0);
        assert_eq!(super::fast_range_64(u64::MAX, u64::MAX), u64::MAX - 1);
        assert_eq!(
            super::fast_range_64(0x0102_0304_0506_0708, 1u64 << 32),
            0x0000_0000_0102_0304
        );
        let expected_upper = u64::try_from(
            (u128::from(0xfedc_ba98_7654_3210u64) * u128::from(0x1122_3344_5566_7788u64)) >> 64,
        )
        .unwrap();
        assert_eq!(
            super::fast_range_64(0xfedc_ba98_7654_3210, 0x1122_3344_5566_7788),
            expected_upper
        );

        let deltas = [
            0u64,
            1,
            (1u64 << super::BASIC_FILTER_P) - 1,
            1u64 << super::BASIC_FILTER_P,
            (7u64 << super::BASIC_FILTER_P) | 0x5_5555,
            (8u64 << super::BASIC_FILTER_P) | 0x2_aaaa,
            (15u64 << super::BASIC_FILTER_P) | 0x1_2345,
            (65u64 << super::BASIC_FILTER_P) | 0x7_ffff,
        ];
        let mut bytes = Vec::new();
        let mut writer = super::BitWriter::new(&mut bytes);
        for &delta in &deltas {
            writer.write_golomb_rice(delta);
        }
        writer.flush();

        let mut reader = super::BitReader::new(&bytes);
        for &expected in &deltas {
            assert_eq!(reader.read_golomb_rice(u64::MAX >> 1), Ok(expected));
        }
        assert_eq!(reader.finish(), Ok(()));

        for bit_width in [1u8, 3, 7, 8, 9, 19, 32, 64] {
            let mask = if bit_width == 64 {
                u64::MAX
            } else {
                (1u64 << bit_width) - 1
            };
            let pattern = 0xa55a_1234_5678_9abc_u64 & mask;
            let mut buf = Vec::new();
            let mut w = super::BitWriter::new(&mut buf);
            w.write_bits(pattern, bit_width);
            w.write_bits(!pattern & mask, bit_width);
            w.flush();

            let mut r = super::BitReader::new(&buf);
            assert_eq!(r.read_bits(bit_width), Ok(pattern));
            assert_eq!(r.read_bits(bit_width), Ok(!pattern & mask));
            assert_eq!(r.finish(), Ok(()));
        }
    }

    #[test]
    fn decode_rejects_oversized_malformed_out_of_range_and_trailing_filters() {
        let block_hash = hash_with_byte(0x99);

        let oversized = vec![0u8; super::FILTER_BYTES_MAX + 1];
        assert_eq!(
            super::BasicFilter::decode(block_hash, &oversized),
            Err(super::DecodeError::TooLarge {
                length: super::FILTER_BYTES_MAX + 1,
                max: super::FILTER_BYTES_MAX,
            })
        );
        let at_limit = vec![0u8; super::FILTER_BYTES_MAX];
        assert_eq!(
            super::BasicFilter::decode(block_hash, &at_limit),
            Err(super::DecodeError::TrailingData)
        );

        assert_eq!(
            super::BasicFilter::decode(block_hash, &[]),
            Err(super::DecodeError::CompactSize(
                crate::serialize::Error::UnexpectedEnd
            ))
        );
        assert_eq!(
            super::BasicFilter::decode(block_hash, &[0xfd, 0x00, 0x00]),
            Err(super::DecodeError::CompactSize(
                crate::serialize::Error::NonCanonicalCompactSize
            ))
        );

        let mut too_many = Vec::new();
        crate::serialize::write_compact_size(&mut too_many, super::FILTER_ELEMENTS_MAX + 1);
        assert_eq!(
            super::BasicFilter::decode(block_hash, &too_many),
            Err(super::DecodeError::TooManyElements {
                count: super::FILTER_ELEMENTS_MAX + 1,
                max: super::FILTER_ELEMENTS_MAX,
            })
        );
        let mut at_max_elements = Vec::new();
        crate::serialize::write_compact_size(&mut at_max_elements, super::FILTER_ELEMENTS_MAX);
        assert_eq!(
            super::BasicFilter::decode(block_hash, &at_max_elements),
            Err(super::DecodeError::UnexpectedEnd)
        );

        assert_eq!(
            super::BasicFilter::decode(block_hash, &[0x01]),
            Err(super::DecodeError::UnexpectedEnd)
        );
        assert_eq!(
            super::BasicFilter::decode(block_hash, &[0x01, 0x00, 0x00]),
            Err(super::DecodeError::UnexpectedEnd)
        );

        let range_one = u64::from(super::BASIC_FILTER_M);
        let max_valid = encode_deltas(&[range_one - 1]);
        assert!(super::BasicFilter::decode(block_hash, &max_valid).is_ok());

        let exact_range = encode_deltas(&[range_one]);
        assert_eq!(
            super::BasicFilter::decode(block_hash, &exact_range),
            Err(super::DecodeError::ValueOutOfRange)
        );

        let quotient_too_high = encode_deltas(&[2u64 << super::BASIC_FILTER_P]);
        assert_eq!(
            super::BasicFilter::decode(block_hash, &quotient_too_high),
            Err(super::DecodeError::ValueOutOfRange)
        );
        assert_eq!(
            super::BasicFilter::decode(block_hash, &[0x01, 0b1100_0000]),
            Err(super::DecodeError::ValueOutOfRange)
        );

        let range_two = 2 * range_one;
        let two_at_limit = encode_deltas(&[1_000_000, range_two - 1 - 1_000_000]);
        assert!(super::BasicFilter::decode(block_hash, &two_at_limit).is_ok());
        let two_overflow = encode_deltas(&[1_000_000, range_two - 1_000_000]);
        assert_eq!(
            super::BasicFilter::decode(block_hash, &two_overflow),
            Err(super::DecodeError::ValueOutOfRange)
        );

        let zero_delta_collision = encode_deltas(&[500, 0]);
        let decoded_collision =
            super::BasicFilter::decode(block_hash, &zero_delta_collision).unwrap();
        assert_eq!(decoded_collision.element_count(), 2);

        let aligned_two = encode_deltas(&[0, 0]);
        assert_eq!(aligned_two.len(), 6);
        assert!(super::BasicFilter::decode(block_hash, &aligned_two).is_ok());

        let base_one = encode_deltas(&[0]);
        assert_eq!(base_one.len(), 4);
        for bit in [0x01u8, 0x02, 0x04, 0x08] {
            let mut bad_pad = base_one.clone();
            *bad_pad.last_mut().unwrap() |= bit;
            assert_eq!(
                super::BasicFilter::decode(block_hash, &bad_pad),
                Err(super::DecodeError::NonZeroPadding)
            );
        }

        let mut trailing_after_one = base_one;
        trailing_after_one.push(0x00);
        assert_eq!(
            super::BasicFilter::decode(block_hash, &trailing_after_one),
            Err(super::DecodeError::TrailingData)
        );
        assert_eq!(
            super::BasicFilter::decode(block_hash, &[0x00, 0x00]),
            Err(super::DecodeError::TrailingData)
        );
    }

    #[test]
    fn filter_header_chain_tracks_genesis_ancestors_and_reorg_truncation() {
        let mut chain = super::FilterHeaderChain::new();
        assert_eq!(chain.len(), 0);
        assert_eq!(chain.tip(), super::GENESIS_PREV_FILTER_HEADER);
        assert_eq!(chain.header_at(0), None);

        let genesis_vec = &crate::fixtures::blockfilters::BLOCK_FILTERS[0];
        let genesis_block = crate::fixtures::block(genesis_vec.block);
        let genesis_filter = super::BasicFilter::from_block(&genesis_block, std::iter::empty());
        let expected_genesis_header =
            crate::fixtures::hash_from_display_hex(genesis_vec.basic_header);

        let pushed = chain.push_filter(&genesis_filter);
        assert_eq!(pushed, expected_genesis_header);
        assert_eq!(chain.len(), 1);
        assert_eq!(chain.tip(), expected_genesis_header);
        assert_eq!(chain.header_at(0), Some(expected_genesis_header));
        assert_eq!(chain.header_at(1), None);

        let h1 = chain.push_hash(hash_with_byte(0x11));
        let h2 = chain.push_hash(hash_with_byte(0x22));
        assert_eq!(chain.len(), 3);
        assert_eq!(chain.header_at(1), Some(h1));
        assert_eq!(chain.header_at(2), Some(h2));
        assert_eq!(chain.tip(), h2);

        chain.truncate(1);
        assert_eq!(chain.len(), 1);
        assert_eq!(chain.tip(), expected_genesis_header);
        assert_eq!(chain.header_at(1), None);

        chain.truncate(0);
        assert_eq!(chain.len(), 0);
        assert_eq!(chain.tip(), super::GENESIS_PREV_FILTER_HEADER);

        let vec2 = &crate::fixtures::blockfilters::BLOCK_FILTERS[1];
        let vec3 = &crate::fixtures::blockfilters::BLOCK_FILTERS[2];
        let anchor = crate::fixtures::hash_from_display_hex(vec2.prev_basic_header);
        let mut anchored = super::FilterHeaderChain::from_prev(anchor);
        assert_eq!(anchored.tip(), anchor);

        let filter2 =
            super::BasicFilter::from_block(&crate::fixtures::block(vec2.block), std::iter::empty());
        let filter3 =
            super::BasicFilter::from_block(&crate::fixtures::block(vec3.block), std::iter::empty());
        assert_eq!(
            anchored.push_filter(&filter2),
            crate::fixtures::hash_from_display_hex(vec2.basic_header)
        );
        assert_eq!(
            anchored.push_filter(&filter3),
            crate::fixtures::hash_from_display_hex(vec3.basic_header)
        );
        assert_eq!(anchored.len(), 2);
    }

    #[test]
    fn from_block_and_undo_matches_utxo_set_encode_tip_undo() {
        let network = crate::chainparams::Network::Regtest;
        let mut utxo = crate::utxo::UtxoSet::new(network);
        let mut prev_hash = network.genesis().hash();
        let mut prev_mtp = network.genesis().time;

        let initial_script = vec![0x51];
        let mut cb_sig_1 =
            crate::block::encode_bip34_height(std::num::NonZeroUsize::new(1).unwrap())
                .as_slice()
                .to_vec();
        cb_sig_1.push(0x00);
        let block1_coinbase = crate::transaction::Transaction::new(
            1,
            vec![crate::transaction::TxIn {
                previous_output: crate::transaction::OutPoint {
                    txid: hash_with_byte(0),
                    vout: u32::MAX,
                },
                script_sig: cb_sig_1,
                sequence: u32::MAX,
                witness: crate::transaction::Witness::default(),
            }],
            vec![crate::transaction::TxOut {
                value: 5_000_000_000,
                script_pubkey: initial_script.clone(),
            }],
            0,
        )
        .unwrap();
        let coinbase_txid = block1_coinbase.txid();

        let connect = |utxo: &mut crate::utxo::UtxoSet,
                       height: usize,
                       prev: bitcoin_hashes::sha256d::Hash,
                       mtp: u32,
                       coinbase: crate::transaction::Transaction,
                       rest: Vec<crate::transaction::Transaction>|
         -> (crate::block::Block, Vec<u8>) {
            let txids = std::iter::once(coinbase.txid().to_byte_array())
                .chain(rest.iter().map(|tx| tx.txid().to_byte_array()))
                .collect();
            let header = crate::block::BlockHeader {
                version: 4,
                prev,
                merkle_root: crate::merkle::root(txids).hash,
                time: mtp + 1,
                bits: network.genesis().bits,
                nonce: 0,
            };
            let block = crate::block::Block {
                header,
                transactions: Some(crate::block::Transactions {
                    first: coinbase,
                    rest,
                }),
            };
            let position = crate::chain::BlockPosition::new(
                network,
                std::num::NonZeroUsize::new(height).unwrap(),
                header.hash(),
                mtp,
            );
            let checked = crate::block::PositionedBlock::new(block.clone(), position.position())
                .unwrap()
                .check()
                .unwrap();
            let checked_block =
                crate::block::CheckedBlock::from_checked(position, checked).unwrap();
            utxo.connect_block(&checked_block, |_| mtp).unwrap();
            let undo = utxo.encode_tip_undo();
            (block, undo)
        };

        let (block1, _) = connect(&mut utxo, 1, prev_hash, prev_mtp, block1_coinbase, vec![]);
        prev_hash = block1.header.hash();
        prev_mtp += 1;

        for height in 2..=100 {
            let mut script_sig =
                crate::block::encode_bip34_height(std::num::NonZeroUsize::new(height).unwrap())
                    .as_slice()
                    .to_vec();
            script_sig.push(0x00);
            let cb = crate::transaction::Transaction::new(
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
                vec![crate::transaction::TxOut {
                    value: 5_000_000_000,
                    script_pubkey: vec![0x52],
                }],
                0,
            )
            .unwrap();
            let (blk, _) = connect(&mut utxo, height, prev_hash, prev_mtp, cb, vec![]);
            prev_hash = blk.header.hash();
            prev_mtp += 1;
        }

        let intra_script = vec![0x53, 0x75, 0x51];
        let final_script = vec![0x54, 0x75, 0x51];
        let op_return_script = vec![crate::script::OP_RETURN, 0x02, 0xab, 0xcd];
        let coinbase_101_script = vec![0x55];

        let tx_spend_earlier = crate::transaction::Transaction::new(
            1,
            vec![crate::transaction::TxIn {
                previous_output: crate::transaction::OutPoint {
                    txid: coinbase_txid,
                    vout: 0,
                },
                script_sig: Vec::new(),
                sequence: u32::MAX,
                witness: crate::transaction::Witness::default(),
            }],
            vec![
                crate::transaction::TxOut {
                    value: 4_000_000_000,
                    script_pubkey: intra_script.clone(),
                },
                crate::transaction::TxOut {
                    value: 0,
                    script_pubkey: op_return_script.clone(),
                },
            ],
            0,
        )
        .unwrap();
        let tx_spend_intra = crate::transaction::Transaction::new(
            1,
            vec![crate::transaction::TxIn {
                previous_output: crate::transaction::OutPoint {
                    txid: tx_spend_earlier.txid(),
                    vout: 0,
                },
                script_sig: Vec::new(),
                sequence: u32::MAX,
                witness: crate::transaction::Witness::default(),
            }],
            vec![
                crate::transaction::TxOut {
                    value: 3_000_000_000,
                    script_pubkey: final_script.clone(),
                },
                crate::transaction::TxOut {
                    value: 1_000,
                    script_pubkey: Vec::new(),
                },
            ],
            0,
        )
        .unwrap();
        let mut cb_sig_101 =
            crate::block::encode_bip34_height(std::num::NonZeroUsize::new(101).unwrap())
                .as_slice()
                .to_vec();
        cb_sig_101.push(0x00);
        let coinbase_101 = crate::transaction::Transaction::new(
            1,
            vec![crate::transaction::TxIn {
                previous_output: crate::transaction::OutPoint {
                    txid: hash_with_byte(0),
                    vout: u32::MAX,
                },
                script_sig: cb_sig_101,
                sequence: u32::MAX,
                witness: crate::transaction::Witness::default(),
            }],
            vec![crate::transaction::TxOut {
                value: 5_000_000_000,
                script_pubkey: coinbase_101_script.clone(),
            }],
            0,
        )
        .unwrap();

        let (block_101, undo_101) = connect(
            &mut utxo,
            101,
            prev_hash,
            prev_mtp,
            coinbase_101,
            vec![tx_spend_earlier, tx_spend_intra],
        );

        let from_undo = super::BasicFilter::from_block_and_undo(&block_101, &undo_101).unwrap();
        let from_explicit = super::BasicFilter::from_block(
            &block_101,
            [initial_script.as_slice(), intra_script.as_slice()],
        );
        assert_eq!(from_undo, from_explicit);
        assert_eq!(from_undo.element_count(), 4);
        assert!(from_undo.match_script(&initial_script));
        assert!(from_undo.match_script(&intra_script));
        assert!(from_undo.match_script(&final_script));
        assert!(from_undo.match_script(&coinbase_101_script));
        assert!(!from_undo.match_script(&op_return_script));
    }

    #[test]
    fn decode_undo_spent_scripts_handles_overwritten_and_rejects_malformed_records() {
        let block_hash = hash_with_byte(0xaa);
        let txid1 = hash_with_byte(0x11);
        let txid2 = hash_with_byte(0x22);

        let mut valid_with_overwritten = undo_prefix(block_hash);
        crate::serialize::write_compact_size(&mut valid_with_overwritten, 2);
        encode_undo_coin_raw(
            &mut valid_with_overwritten,
            txid1,
            0,
            10,
            1,
            5_000_000_000,
            &[0x51, 0x52],
        );
        encode_undo_coin_raw(&mut valid_with_overwritten, txid1, 1, 11, 0, 1_000, &[0x54]);
        crate::serialize::write_compact_size(&mut valid_with_overwritten, 2);
        encode_undo_coin_raw(
            &mut valid_with_overwritten,
            txid2,
            0,
            20,
            0,
            0,
            &vec![0x53; crate::script::SCRIPT_SIZE_MAX],
        );
        encode_undo_coin_raw(&mut valid_with_overwritten, txid2, 1, 21, 1, 500, &[0x55]);
        let spent = super::decode_undo_spent_scripts(block_hash, &valid_with_overwritten).unwrap();
        assert_eq!(spent, vec![&[0x51u8, 0x52][..], &[0x54u8][..]]);

        let mut duplicate_spent = undo_prefix(block_hash);
        crate::serialize::write_compact_size(&mut duplicate_spent, 2);
        encode_undo_coin_raw(&mut duplicate_spent, txid1, 0, 10, 0, 100, &[0x51]);
        encode_undo_coin_raw(&mut duplicate_spent, txid1, 0, 10, 0, 100, &[0x51]);
        crate::serialize::write_compact_size(&mut duplicate_spent, 0);
        assert_eq!(
            super::decode_undo_spent_scripts(block_hash, &duplicate_spent),
            Err(super::UndoError::UnsortedOrDuplicateOutPoint)
        );

        let mut reversed_spent = undo_prefix(block_hash);
        crate::serialize::write_compact_size(&mut reversed_spent, 2);
        encode_undo_coin_raw(&mut reversed_spent, txid2, 0, 10, 0, 100, &[0x51]);
        encode_undo_coin_raw(&mut reversed_spent, txid1, 0, 10, 0, 100, &[0x52]);
        crate::serialize::write_compact_size(&mut reversed_spent, 0);
        assert_eq!(
            super::decode_undo_spent_scripts(block_hash, &reversed_spent),
            Err(super::UndoError::UnsortedOrDuplicateOutPoint)
        );

        let mut duplicate_overwritten = undo_prefix(block_hash);
        crate::serialize::write_compact_size(&mut duplicate_overwritten, 0);
        crate::serialize::write_compact_size(&mut duplicate_overwritten, 2);
        encode_undo_coin_raw(&mut duplicate_overwritten, txid2, 0, 20, 1, 100, &[0x51]);
        encode_undo_coin_raw(&mut duplicate_overwritten, txid2, 0, 20, 1, 100, &[0x51]);
        assert_eq!(
            super::decode_undo_spent_scripts(block_hash, &duplicate_overwritten),
            Err(super::UndoError::UnsortedOrDuplicateOutPoint)
        );

        let mut reversed_overwritten = undo_prefix(block_hash);
        crate::serialize::write_compact_size(&mut reversed_overwritten, 0);
        crate::serialize::write_compact_size(&mut reversed_overwritten, 2);
        encode_undo_coin_raw(&mut reversed_overwritten, txid2, 1, 20, 1, 100, &[0x51]);
        encode_undo_coin_raw(&mut reversed_overwritten, txid2, 0, 20, 1, 100, &[0x52]);
        assert_eq!(
            super::decode_undo_spent_scripts(block_hash, &reversed_overwritten),
            Err(super::UndoError::UnsortedOrDuplicateOutPoint)
        );

        assert_eq!(
            super::decode_undo_spent_scripts(hash_with_byte(0xbb), &valid_with_overwritten),
            Err(super::UndoError::BlockHashMismatch)
        );
        let mut short_hash = crate::utxo::UNDO_FORMAT_VERSION.to_le_bytes().to_vec();
        short_hash.extend_from_slice(&[0u8; 31]);
        assert_eq!(
            super::decode_undo_spent_scripts(block_hash, &short_hash),
            Err(super::UndoError::Decode(
                crate::serialize::Error::UnexpectedEnd
            ))
        );
        let mut old_version = valid_with_overwritten.clone();
        old_version[..4].copy_from_slice(&1u32.to_le_bytes());
        assert_eq!(
            super::decode_undo_spent_scripts(block_hash, &old_version),
            Err(super::UndoError::UnknownVersion(1))
        );
        assert_eq!(
            super::decode_undo_spent_scripts(block_hash, &[0u8; 3]),
            Err(super::UndoError::Decode(
                crate::serialize::Error::UnexpectedEnd
            ))
        );

        let mut trailing = valid_with_overwritten.clone();
        trailing.push(0x00);
        assert_eq!(
            super::decode_undo_spent_scripts(block_hash, &trailing),
            Err(super::UndoError::TrailingData)
        );

        let mut too_many_spent = undo_prefix(block_hash);
        crate::serialize::write_compact_size(
            &mut too_many_spent,
            crate::transaction::TX_OUTPUTS_COUNT_MAX + 1,
        );
        assert_eq!(
            super::decode_undo_spent_scripts(block_hash, &too_many_spent),
            Err(super::UndoError::TooManyCoins {
                count: crate::transaction::TX_OUTPUTS_COUNT_MAX + 1,
                max: crate::transaction::TX_OUTPUTS_COUNT_MAX,
            })
        );
        let mut exact_max_spent = undo_prefix(block_hash);
        crate::serialize::write_compact_size(
            &mut exact_max_spent,
            crate::transaction::TX_OUTPUTS_COUNT_MAX,
        );
        assert_eq!(
            super::decode_undo_spent_scripts(block_hash, &exact_max_spent),
            Err(super::UndoError::Decode(
                crate::serialize::Error::UnexpectedEnd
            ))
        );

        let mut too_many_overwritten = undo_prefix(block_hash);
        crate::serialize::write_compact_size(&mut too_many_overwritten, 0);
        crate::serialize::write_compact_size(
            &mut too_many_overwritten,
            crate::transaction::TX_OUTPUTS_COUNT_MAX + 1,
        );
        assert_eq!(
            super::decode_undo_spent_scripts(block_hash, &too_many_overwritten),
            Err(super::UndoError::TooManyCoins {
                count: crate::transaction::TX_OUTPUTS_COUNT_MAX + 1,
                max: crate::transaction::TX_OUTPUTS_COUNT_MAX,
            })
        );
        let mut exact_max_overwritten = undo_prefix(block_hash);
        crate::serialize::write_compact_size(&mut exact_max_overwritten, 0);
        crate::serialize::write_compact_size(
            &mut exact_max_overwritten,
            crate::transaction::TX_OUTPUTS_COUNT_MAX,
        );
        assert_eq!(
            super::decode_undo_spent_scripts(block_hash, &exact_max_overwritten),
            Err(super::UndoError::Decode(
                crate::serialize::Error::UnexpectedEnd
            ))
        );

        let mut null_outpoint = undo_prefix(block_hash);
        crate::serialize::write_compact_size(&mut null_outpoint, 1);
        encode_undo_coin_raw(
            &mut null_outpoint,
            hash_with_byte(0),
            u32::MAX,
            1,
            0,
            100,
            &[0x51],
        );
        crate::serialize::write_compact_size(&mut null_outpoint, 0);
        assert_eq!(
            super::decode_undo_spent_scripts(block_hash, &null_outpoint),
            Err(super::UndoError::NullOutPoint)
        );

        let mut zero_height = undo_prefix(block_hash);
        crate::serialize::write_compact_size(&mut zero_height, 1);
        encode_undo_coin_raw(&mut zero_height, txid1, 0, 0, 0, 100, &[0x51]);
        crate::serialize::write_compact_size(&mut zero_height, 0);
        assert_eq!(
            super::decode_undo_spent_scripts(block_hash, &zero_height),
            Err(super::UndoError::ZeroHeight)
        );

        let mut bad_flag = undo_prefix(block_hash);
        crate::serialize::write_compact_size(&mut bad_flag, 1);
        encode_undo_coin_raw(&mut bad_flag, txid1, 0, 1, 2, 100, &[0x51]);
        crate::serialize::write_compact_size(&mut bad_flag, 0);
        assert_eq!(
            super::decode_undo_spent_scripts(block_hash, &bad_flag),
            Err(super::UndoError::InvalidCoinbaseFlag(2))
        );

        let mut bad_amount = undo_prefix(block_hash);
        crate::serialize::write_compact_size(&mut bad_amount, 1);
        encode_undo_coin_raw(&mut bad_amount, txid1, 0, 1, 0, -1, &[0x51]);
        crate::serialize::write_compact_size(&mut bad_amount, 0);
        assert_eq!(
            super::decode_undo_spent_scripts(block_hash, &bad_amount),
            Err(super::UndoError::InvalidAmount(
                crate::transaction::TransactionError::OutputNegative
            ))
        );

        let mut op_return_coin = undo_prefix(block_hash);
        crate::serialize::write_compact_size(&mut op_return_coin, 1);
        encode_undo_coin_raw(
            &mut op_return_coin,
            txid1,
            0,
            1,
            0,
            100,
            &[crate::script::OP_RETURN, 0x01],
        );
        crate::serialize::write_compact_size(&mut op_return_coin, 0);
        assert_eq!(
            super::decode_undo_spent_scripts(block_hash, &op_return_coin),
            Err(super::UndoError::UnspendableScript)
        );

        let mut long_script = undo_prefix(block_hash);
        crate::serialize::write_compact_size(&mut long_script, 1);
        encode_undo_coin_raw(
            &mut long_script,
            txid1,
            0,
            1,
            0,
            100,
            &vec![0x51; crate::script::SCRIPT_SIZE_MAX + 1],
        );
        crate::serialize::write_compact_size(&mut long_script, 0);
        assert_eq!(
            super::decode_undo_spent_scripts(block_hash, &long_script),
            Err(super::UndoError::Decode(
                crate::serialize::Error::StringTooLong {
                    length: crate::script::SCRIPT_SIZE_MAX + 1,
                    length_max: crate::script::SCRIPT_SIZE_MAX,
                }
            ))
        );

        let mut truncated_script = undo_prefix(block_hash);
        crate::serialize::write_compact_size(&mut truncated_script, 1);
        txid1.encode(&mut truncated_script);
        0u32.encode(&mut truncated_script);
        1u32.encode(&mut truncated_script);
        0u8.encode(&mut truncated_script);
        [0u8; crate::utxo_forest::OUT_NUM_BYTES].encode(&mut truncated_script);
        100i64.encode(&mut truncated_script);
        crate::serialize::write_compact_size(&mut truncated_script, 4);
        truncated_script.extend_from_slice(&[0x51, 0x52]);
        assert_eq!(
            super::decode_undo_spent_scripts(block_hash, &truncated_script),
            Err(super::UndoError::Decode(
                crate::serialize::Error::UnexpectedEnd
            ))
        );
    }

    #[test]
    #[should_panic]
    fn filter_header_chain_truncate_panics_above_len() {
        let mut chain = super::FilterHeaderChain::new();
        chain.push_hash(hash_with_byte(0x11));
        chain.truncate(2);
    }

    #[test]
    fn constants_and_error_display_are_well_formed() {
        assert_eq!(super::BASIC_FILTER_TYPE, 0);
        assert_eq!(super::BASIC_FILTER_P, 19);
        assert_eq!(super::BASIC_FILTER_M, 784_931);
        assert_eq!(super::FILTER_BUILD_ELEMENTS_MAX, 1_488_568);

        let decode_errors = [
            super::DecodeError::TooLarge { length: 10, max: 5 },
            super::DecodeError::CompactSize(crate::serialize::Error::UnexpectedEnd),
            super::DecodeError::TooManyElements { count: 10, max: 5 },
            super::DecodeError::UnexpectedEnd,
            super::DecodeError::ValueOutOfRange,
            super::DecodeError::NonZeroPadding,
            super::DecodeError::TrailingData,
        ];
        for error in decode_errors {
            assert!(!error.to_string().is_empty());
        }

        let undo_errors = [
            super::UndoError::UnknownVersion(1),
            super::UndoError::BlockHashMismatch,
            super::UndoError::Decode(crate::serialize::Error::UnexpectedEnd),
            super::UndoError::TooManyCoins { count: 10, max: 5 },
            super::UndoError::NullOutPoint,
            super::UndoError::UnsortedOrDuplicateOutPoint,
            super::UndoError::ZeroHeight,
            super::UndoError::InvalidCoinbaseFlag(2),
            super::UndoError::InvalidAmount(crate::transaction::TransactionError::OutputNegative),
            super::UndoError::UnspendableScript,
            super::UndoError::TrailingData,
        ];
        for error in undo_errors {
            assert!(!error.to_string().is_empty());
        }
    }
}
