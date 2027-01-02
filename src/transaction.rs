use crate::serialize::{Decode, Encode};
use bitcoin_hashes::HashEngine;

const WITNESS_MARKER: u8 = 0x00;

const WITNESS_FLAG: u8 = 0x01;

pub(crate) const WITNESS_SCALE_FACTOR: usize = 4;

pub(crate) const BLOCK_WEIGHT_MAX: usize = 4_000_000;

pub(crate) const BLOCK_BASE_SIZE_MAX: usize = BLOCK_WEIGHT_MAX / WITNESS_SCALE_FACTOR;

const _: () = assert!(BLOCK_BASE_SIZE_MAX * WITNESS_SCALE_FACTOR == BLOCK_WEIGHT_MAX);

pub(crate) const COIN: i64 = 100_000_000;

pub(crate) const MONEY_MAX: i64 = 21_000_000 * COIN;

const _: () = assert!(MONEY_MAX == 2_100_000_000_000_000);
const _: () = assert!(MONEY_MAX <= i64::MAX / 2);

const COINBASE_SCRIPT_SIZE_MIN: usize = 2;

const COINBASE_SCRIPT_SIZE_MAX: usize = 100;

const LOCK_TIME_THRESHOLD: u32 = 500_000_000;

const SEQUENCE_FINAL: u32 = u32::MAX;

pub(crate) const SEQUENCE_LOCK_TIME_DISABLE_FLAG: u32 = 1 << 31;

pub(crate) const SEQUENCE_LOCK_TIME_TYPE_FLAG: u32 = 1 << 22;

const SEQUENCE_LOCK_TIME_MASK: u32 = 0x0000_ffff;

const SEQUENCE_LOCK_TIME_GRANULARITY_BITS: u32 = 9;

const _: () = assert!(SEQUENCE_LOCK_TIME_MASK == u16::MAX as u32);
const _: () = assert!((SEQUENCE_LOCK_TIME_DISABLE_FLAG & SEQUENCE_LOCK_TIME_TYPE_FLAG) == 0);
const _: () = assert!((SEQUENCE_LOCK_TIME_DISABLE_FLAG & SEQUENCE_LOCK_TIME_MASK) == 0);
const _: () = assert!((SEQUENCE_LOCK_TIME_TYPE_FLAG & SEQUENCE_LOCK_TIME_MASK) == 0);
const _: () = assert!(SEQUENCE_LOCK_TIME_GRANULARITY_BITS < u32::BITS);

pub(crate) const TX_INPUTS_COUNT_MAX: usize = BLOCK_BASE_SIZE_MAX / TxIn::SIZE_MIN;

pub(crate) const TX_OUTPUTS_COUNT_MAX: usize = BLOCK_BASE_SIZE_MAX / TxOut::SIZE_MIN;

const TX_LEGACY_SIGOPS_MAX: usize = BLOCK_BASE_SIZE_MAX * crate::script::MULTISIG_PUBKEYS_COUNT_MAX;

const _: () =
    assert!(TX_LEGACY_SIGOPS_MAX.is_multiple_of(crate::script::MULTISIG_PUBKEYS_COUNT_MAX));
const _: () = assert!(
    TX_LEGACY_SIGOPS_MAX / crate::script::MULTISIG_PUBKEYS_COUNT_MAX == BLOCK_BASE_SIZE_MAX
);

const _: () = assert!(usize::BITS >= u32::BITS);
const _: () = assert!(TX_OUTPUTS_COUNT_MAX < u32::MAX as usize);
const _: () = assert!(TX_INPUTS_COUNT_MAX * TxIn::SIZE_MIN <= BLOCK_BASE_SIZE_MAX);
const _: () = assert!((TX_INPUTS_COUNT_MAX + 1) * TxIn::SIZE_MIN > BLOCK_BASE_SIZE_MAX);
const _: () = assert!(TX_OUTPUTS_COUNT_MAX * TxOut::SIZE_MIN <= BLOCK_BASE_SIZE_MAX);
const _: () = assert!((TX_OUTPUTS_COUNT_MAX + 1) * TxOut::SIZE_MIN > BLOCK_BASE_SIZE_MAX);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TransactionError {
    InputsEmpty,
    OutputsEmpty,
    BaseSizeTooLarge,
    WeightTooLarge,
    OutputNegative,
    OutputTooLarge,
    OutputsTotalTooLarge,
    DuplicateInputs,
    CoinbaseScriptSize,
    NullOutPoint,
}

impl std::fmt::Display for TransactionError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            TransactionError::InputsEmpty => write!(f, "a transaction has no inputs"),
            TransactionError::OutputsEmpty => write!(f, "a transaction has no outputs"),
            TransactionError::BaseSizeTooLarge => {
                write!(
                    f,
                    "a transaction is larger than {BLOCK_BASE_SIZE_MAX} bytes without witness"
                )
            }
            TransactionError::WeightTooLarge => {
                write!(f, "a transaction weight is above {BLOCK_WEIGHT_MAX}")
            }
            TransactionError::OutputNegative => write!(f, "a transaction output value is negative"),
            TransactionError::OutputTooLarge => {
                write!(f, "a transaction output value is above {MONEY_MAX}")
            }
            TransactionError::OutputsTotalTooLarge => {
                write!(
                    f,
                    "the sum of transaction output values is above {MONEY_MAX}"
                )
            }
            TransactionError::DuplicateInputs => {
                write!(f, "a transaction spends the same outpoint twice")
            }
            TransactionError::CoinbaseScriptSize => {
                write!(
                    f,
                    "the coinbase scriptSig length is outside {COINBASE_SCRIPT_SIZE_MIN}..={COINBASE_SCRIPT_SIZE_MAX}"
                )
            }
            TransactionError::NullOutPoint => {
                write!(f, "a non-coinbase transaction has a null outpoint")
            }
        }
    }
}

impl std::error::Error for TransactionError {}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) struct OutPoint {
    pub(crate) txid: bitcoin_hashes::sha256d::Hash,
    pub(crate) vout: u32,
}

impl OutPoint {
    pub(crate) const NULL: OutPoint = OutPoint {
        txid: bitcoin_hashes::sha256d::Hash::from_byte_array([0; 32]),
        vout: u32::MAX,
    };

    pub(crate) fn is_null(&self) -> bool {
        self.txid.as_byte_array() == &[0; 32] && self.vout == u32::MAX
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) struct NonNullOutPoint(OutPoint);

impl NonNullOutPoint {
    pub(crate) fn new(outpoint: OutPoint) -> Option<NonNullOutPoint> {
        (!outpoint.is_null()).then_some(NonNullOutPoint(outpoint))
    }

    pub(crate) fn from_txid_vout(
        txid: bitcoin_hashes::sha256d::Hash,
        vout: u32,
    ) -> NonNullOutPoint {
        assert!(usize::try_from(vout).expect("u32 fits in usize") < TX_OUTPUTS_COUNT_MAX);
        let outpoint = OutPoint { txid, vout };
        assert!(!outpoint.is_null());
        NonNullOutPoint(outpoint)
    }

    pub(crate) fn outpoint(self) -> OutPoint {
        self.0
    }

    pub(crate) fn hash_into(self, engine: &mut impl bitcoin_hashes::HashEngine) {
        assert!(!self.0.is_null());
        engine.input(self.0.txid.as_byte_array());
        engine.input(&self.0.vout.to_le_bytes());
    }
}

impl Encode for NonNullOutPoint {
    fn encode(&self, out: &mut Vec<u8>) {
        assert!(!self.0.is_null());
        let start = out.len();
        self.0.encode(out);
        assert_eq!(out.len() - start, 32 + size_of::<u32>());
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct Amount(i64);

impl Amount {
    pub(crate) const ZERO: Amount = Amount(0);
    pub(crate) const MAX: Amount = Amount(MONEY_MAX);

    pub(crate) fn from_satoshis(value: i64) -> Result<Amount, TransactionError> {
        if value < 0 {
            return Err(TransactionError::OutputNegative);
        }
        if value > MONEY_MAX {
            return Err(TransactionError::OutputTooLarge);
        }
        Ok(Amount(value))
    }

    pub(crate) fn checked_add(self, other: Amount) -> Option<Amount> {
        let sum = self.0 + other.0;
        (sum <= MONEY_MAX).then_some(Amount(sum))
    }

    pub(crate) fn checked_sub(self, other: Amount) -> Option<Amount> {
        (self.0 >= other.0).then_some(Amount(self.0 - other.0))
    }

    pub(crate) fn satoshis(self) -> i64 {
        assert!(self.0 >= 0);
        assert!(self.0 <= MONEY_MAX);
        self.0
    }
}

impl Encode for Amount {
    fn encode(&self, out: &mut Vec<u8>) {
        assert!(self.0 >= 0);
        assert!(self.0 <= MONEY_MAX);
        self.0.encode(out);
    }
}

pub(crate) const ARC_HEADER_BYTES: usize = 2 * size_of::<std::sync::atomic::AtomicUsize>();

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct SpendableScript(std::sync::Arc<[u8]>);

pub(crate) fn is_spendable_script(script_pubkey: &[u8]) -> bool {
    script_pubkey.first() != Some(&crate::script::OP_RETURN)
        && script_pubkey.len() <= crate::script::SCRIPT_SIZE_MAX
}

#[cfg(test)]
std::thread_local! {
    static SPENDABLE_SCRIPT_NEW_CALLS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    static SPENDABLE_SCRIPTS_FROM_SLICE: std::cell::Cell<usize> =
        const { std::cell::Cell::new(0) };
}

#[cfg(test)]
pub(crate) fn spendable_script_new_calls() -> usize {
    SPENDABLE_SCRIPT_NEW_CALLS.get()
}

#[cfg(test)]
pub(crate) fn spendable_scripts_from_slice() -> usize {
    SPENDABLE_SCRIPTS_FROM_SLICE.get()
}

impl SpendableScript {
    pub(crate) fn new(script_pubkey: Vec<u8>) -> Result<SpendableScript, UnspendableScript> {
        #[cfg(test)]
        SPENDABLE_SCRIPT_NEW_CALLS.set(SPENDABLE_SCRIPT_NEW_CALLS.get() + 1);
        if is_spendable_script(&script_pubkey) {
            Ok(SpendableScript(std::sync::Arc::from(script_pubkey)))
        } else {
            Err(UnspendableScript(script_pubkey))
        }
    }

    pub(crate) fn from_slice(script_pubkey: &[u8]) -> Option<SpendableScript> {
        is_spendable_script(script_pubkey).then(|| {
            #[cfg(test)]
            SPENDABLE_SCRIPTS_FROM_SLICE.set(SPENDABLE_SCRIPTS_FROM_SLICE.get() + 1);
            SpendableScript(std::sync::Arc::from(script_pubkey))
        })
    }

    pub(crate) fn as_slice(&self) -> &[u8] {
        assert!(is_spendable_script(&self.0));
        &self.0
    }
}

impl Encode for SpendableScript {
    fn encode(&self, out: &mut Vec<u8>) {
        crate::serialize::write_string(out, self.as_slice());
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct UnspendableScript(Vec<u8>);

impl UnspendableScript {
    pub(crate) fn as_slice(&self) -> &[u8] {
        assert!(!is_spendable_script(&self.0));
        &self.0
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct SpendableOutput {
    value: Amount,
    script_pubkey: SpendableScript,
}

impl SpendableOutput {
    pub(crate) fn new(value: Amount, script_pubkey: SpendableScript) -> SpendableOutput {
        SpendableOutput {
            value,
            script_pubkey,
        }
    }

    pub(crate) fn value(&self) -> Amount {
        self.value
    }

    pub(crate) fn script_pubkey(&self) -> &SpendableScript {
        &self.script_pubkey
    }
}

impl Encode for SpendableOutput {
    fn encode(&self, out: &mut Vec<u8>) {
        self.value.encode(out);
        self.script_pubkey.encode(out);
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct UnspendableOutput {
    value: Amount,
    script_pubkey: UnspendableScript,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum CheckedOutput {
    Spendable(SpendableOutput),
    Unspendable(UnspendableOutput),
}

impl CheckedOutput {
    pub(crate) fn value(&self) -> Amount {
        match self {
            CheckedOutput::Spendable(output) => output.value(),
            CheckedOutput::Unspendable(output) => output.value,
        }
    }

    pub(crate) fn script_pubkey(&self) -> &[u8] {
        match self {
            CheckedOutput::Spendable(output) => output.script_pubkey().as_slice(),
            CheckedOutput::Unspendable(output) => output.script_pubkey.as_slice(),
        }
    }

    pub(crate) fn hash_into(&self, engine: &mut impl bitcoin_hashes::HashEngine) {
        match self {
            CheckedOutput::Spendable(output) => {
                hash_amount(engine, output.value());
                hash_script(engine, output.script_pubkey().as_slice());
            }
            CheckedOutput::Unspendable(output) => {
                hash_amount(engine, output.value);
                hash_script(engine, output.script_pubkey.as_slice());
            }
        }
    }

    fn encoded_size(&self) -> usize {
        output_encoded_size(self.script_pubkey())
    }
}

impl Encode for CheckedOutput {
    fn encode(&self, out: &mut Vec<u8>) {
        let start = out.len();
        match self {
            CheckedOutput::Spendable(output) => {
                output.encode(out);
            }
            CheckedOutput::Unspendable(output) => {
                let script_pubkey = output.script_pubkey.as_slice();
                assert!(script_pubkey.len() <= BLOCK_BASE_SIZE_MAX);
                output.value.encode(out);
                crate::serialize::write_string(out, script_pubkey);
            }
        }
        assert_eq!(out.len() - start, self.encoded_size());
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct CheckedOutputs {
    first: CheckedOutput,
    rest: Vec<CheckedOutput>,
}

impl CheckedOutputs {
    pub(crate) fn len(&self) -> std::num::NonZeroUsize {
        assert!(self.rest.len() < TX_OUTPUTS_COUNT_MAX);
        std::num::NonZeroUsize::MIN.saturating_add(self.rest.len())
    }

    pub(crate) fn iter(&self) -> impl Iterator<Item = &CheckedOutput> {
        std::iter::once(&self.first).chain(&self.rest)
    }

    fn allocations(&self) -> impl Iterator<Item = usize> {
        let scripts = self.iter().map(|output| match output {
            CheckedOutput::Spendable(output) => ARC_HEADER_BYTES + output.script_pubkey.0.len(),
            CheckedOutput::Unspendable(output) => output.script_pubkey.0.capacity(),
        });
        std::iter::once(self.rest.capacity() * size_of::<CheckedOutput>()).chain(scripts)
    }
}

impl Encode for OutPoint {
    fn encode(&self, out: &mut Vec<u8>) {
        self.txid.encode(out);
        self.vout.encode(out);
    }
}

impl Decode for OutPoint {
    fn decode(input: &mut &[u8]) -> Result<Self, crate::serialize::Error> {
        Ok(Self {
            txid: Decode::decode(input)?,
            vout: u32::decode(input)?,
        })
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
enum WitnessStack {
    #[default]
    Empty,
    NonEmpty {
        count: std::num::NonZeroUsize,
        bytes: Vec<u8>,
    },
}

impl WitnessStack {
    fn encoded_size(&self) -> usize {
        match self {
            WitnessStack::Empty => 1,
            WitnessStack::NonEmpty { count, bytes } => {
                assert!(bytes.len() >= count.get());
                crate::serialize::compact_size_length(count.get()) + bytes.len()
            }
        }
    }

    fn encode(&self, out: &mut Vec<u8>) {
        let start = out.len();
        match self {
            WitnessStack::Empty => crate::serialize::write_compact_size(out, 0),
            WitnessStack::NonEmpty { count, bytes } => {
                crate::serialize::write_compact_size(out, count.get());
                out.extend_from_slice(bytes);
            }
        }
        assert_eq!(out.len() - start, self.encoded_size());
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Witness(WitnessStack);

impl Witness {
    pub(crate) fn is_empty(&self) -> bool {
        matches!(self.0, WitnessStack::Empty)
    }

    pub(crate) fn from_reserved_value(value: [u8; 32]) -> Witness {
        let mut bytes = Vec::with_capacity(1 + value.len());
        crate::serialize::write_string(&mut bytes, &value);
        let witness = Witness(WitnessStack::NonEmpty {
            count: std::num::NonZeroUsize::MIN,
            bytes,
        });
        assert_eq!(witness.reserved_value(), Some(value));
        witness
    }

    pub(crate) fn reserved_value(&self) -> Option<[u8; 32]> {
        self.single_item()
            .and_then(|item| <[u8; 32]>::try_from(item).ok())
    }

    pub(crate) fn single_item(&self) -> Option<&[u8]> {
        let WitnessStack::NonEmpty { count, bytes } = &self.0 else {
            return None;
        };
        if count.get() != 1 {
            return None;
        }
        let mut input = bytes.as_slice();
        let item = crate::serialize::read_bytes(&mut input)
            .expect("WitnessStack::NonEmpty holds count valid items");
        assert!(input.is_empty());
        Some(item)
    }

    pub(crate) fn items(&self) -> impl ExactSizeIterator<Item = &[u8]> {
        let (count, mut input) = match &self.0 {
            WitnessStack::Empty => (0, &[][..]),
            WitnessStack::NonEmpty { count, bytes } => (count.get(), bytes.as_slice()),
        };
        assert!(count <= input.len());
        (0..count).map(move |index| {
            let item = crate::serialize::read_bytes(&mut input).expect("validated witness stack");
            assert_eq!(input.is_empty(), index + 1 == count);
            item
        })
    }

    pub(crate) fn encoded_size(&self) -> usize {
        self.0.encoded_size()
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct CheckedWitness(WitnessStack);

impl CheckedWitness {
    fn from_bounded(witness: Witness) -> CheckedWitness {
        if let WitnessStack::NonEmpty { count, bytes } = &witness.0 {
            assert!(bytes.len() >= count.get());
            assert!(bytes.len() <= BLOCK_WEIGHT_MAX);
        }
        CheckedWitness(witness.0)
    }

    pub(crate) fn is_empty(&self) -> bool {
        matches!(self.0, WitnessStack::Empty)
    }

    pub(crate) fn items(&self) -> Vec<&[u8]> {
        let WitnessStack::NonEmpty { count, bytes } = &self.0 else {
            return Vec::new();
        };
        assert!(bytes.len() >= count.get());
        assert!(bytes.len() <= BLOCK_WEIGHT_MAX);
        let mut input = bytes.as_slice();
        let items: Vec<&[u8]> = (0..count.get())
            .map(|_| crate::serialize::read_bytes(&mut input).expect("validated witness stack"))
            .collect();
        assert_eq!(items.len(), count.get());
        assert!(input.is_empty());
        items
    }

    fn last_item(&self) -> Option<&[u8]> {
        let WitnessStack::NonEmpty { count, bytes } = &self.0 else {
            return None;
        };
        assert!(bytes.len() >= count.get());
        assert!(bytes.len() <= BLOCK_WEIGHT_MAX);
        let mut input = bytes.as_slice();
        let mut last: &[u8] = &[];
        for _ in 0..count.get() {
            last = crate::serialize::read_bytes(&mut input).expect("validated witness stack");
        }
        assert!(input.is_empty());
        Some(last)
    }

    pub(crate) fn encoded_size(&self) -> usize {
        self.0.encoded_size()
    }
}

impl Witness {
    fn hash_into(&self, engine: &mut bitcoin_hashes::sha256d::HashEngine) {
        match &self.0 {
            WitnessStack::Empty => {
                engine.input(crate::serialize::encode_compact_size(0).as_slice());
            }
            WitnessStack::NonEmpty { count, bytes } => {
                engine.input(crate::serialize::encode_compact_size(count.get()).as_slice());
                engine.input(bytes);
            }
        }
    }
}

impl Encode for CheckedWitness {
    fn encode(&self, out: &mut Vec<u8>) {
        self.0.encode(out);
    }
}

impl Encode for Witness {
    fn encode(&self, out: &mut Vec<u8>) {
        self.0.encode(out);
    }
}

impl Decode for Witness {
    fn decode(input: &mut &[u8]) -> Result<Self, crate::serialize::Error> {
        let count = crate::serialize::read_compact_size(input)?;
        let Some(count) = std::num::NonZeroUsize::new(count) else {
            return Ok(Self(WitnessStack::Empty));
        };
        let stack = *input;
        for _ in 0..count.get() {
            crate::serialize::read_bytes(input)?;
        }
        let bytes = stack[..stack.len() - input.len()].to_vec();
        assert!(bytes.len() >= count.get());
        Ok(Self(WitnessStack::NonEmpty { count, bytes }))
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct TxIn {
    pub(crate) previous_output: OutPoint,
    pub(crate) script_sig: Vec<u8>,
    pub(crate) sequence: u32,
    pub(crate) witness: Witness,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum RelativeLockTime {
    Disabled,
    Blocks(u16),
    Seconds(u64),
}

pub(crate) fn sequence_relative_lock_time(sequence: u32) -> RelativeLockTime {
    if sequence & SEQUENCE_LOCK_TIME_DISABLE_FLAG != 0 {
        return RelativeLockTime::Disabled;
    }
    let value = u16::try_from(sequence & SEQUENCE_LOCK_TIME_MASK)
        .expect("sequence locktime mask fits in u16");
    if sequence & SEQUENCE_LOCK_TIME_TYPE_FLAG != 0 {
        let seconds = u64::from(value) << SEQUENCE_LOCK_TIME_GRANULARITY_BITS;
        assert!(seconds.is_multiple_of(1 << SEQUENCE_LOCK_TIME_GRANULARITY_BITS));
        assert!(seconds <= u64::from(u16::MAX) << SEQUENCE_LOCK_TIME_GRANULARITY_BITS);
        RelativeLockTime::Seconds(seconds)
    } else {
        RelativeLockTime::Blocks(value)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct RegularTxIn {
    previous_output: NonNullOutPoint,
    script_sig: Vec<u8>,
    sequence: u32,
    witness: CheckedWitness,
}

impl RegularTxIn {
    pub(crate) fn previous_output(&self) -> NonNullOutPoint {
        self.previous_output
    }

    pub(crate) fn script_sig(&self) -> &[u8] {
        &self.script_sig
    }

    pub(crate) fn sequence(&self) -> u32 {
        self.sequence
    }

    pub(crate) fn witness(&self) -> &CheckedWitness {
        &self.witness
    }

    pub(crate) fn to_tx_in(&self) -> TxIn {
        TxIn {
            previous_output: self.previous_output.outpoint(),
            script_sig: self.script_sig.clone(),
            sequence: self.sequence,
            witness: Witness(self.witness.0.clone()),
        }
    }

    pub(crate) fn relative_lock_time(&self) -> RelativeLockTime {
        sequence_relative_lock_time(self.sequence)
    }

    pub(crate) fn p2sh_and_witness_sigop_cost(&self, previous_script: &SpendableScript) -> usize {
        script_p2sh_and_witness_sigop_cost(&self.script_sig, &self.witness, previous_script)
    }

    fn encoded_size(&self) -> usize {
        input_encoded_size(&self.script_sig)
    }
}

impl Encode for RegularTxIn {
    fn encode(&self, out: &mut Vec<u8>) {
        let start = out.len();
        self.previous_output.encode(out);
        crate::serialize::write_string(out, &self.script_sig);
        self.sequence.encode(out);
        assert_eq!(out.len() - start, self.encoded_size());
    }
}

impl TxIn {
    fn encoded_size(&self) -> usize {
        input_encoded_size(&self.script_sig)
    }
}

fn input_encoded_size(script_sig: &[u8]) -> usize {
    let size = 32
        + size_of::<u32>()
        + crate::serialize::compact_size_length(script_sig.len())
        + script_sig.len()
        + size_of::<u32>();
    assert!(size >= TxIn::SIZE_MIN);
    assert!(size <= TxIn::SIZE_MIN + 4 + script_sig.len());
    size
}

impl Encode for TxIn {
    fn encode(&self, out: &mut Vec<u8>) {
        let start = out.len();
        self.previous_output.encode(out);
        crate::serialize::write_string(out, &self.script_sig);
        self.sequence.encode(out);
        assert_eq!(out.len() - start, self.encoded_size());
    }
}

impl Decode for TxIn {
    fn decode(input: &mut &[u8]) -> Result<Self, crate::serialize::Error> {
        Ok(Self {
            previous_output: OutPoint::decode(input)?,
            script_sig: crate::serialize::read_bytes(input)?.to_vec(),
            sequence: u32::decode(input)?,
            witness: Witness::default(),
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct TxOut {
    pub(crate) value: i64,
    pub(crate) script_pubkey: Vec<u8>,
}

impl TxOut {
    fn encoded_size(&self) -> usize {
        output_encoded_size(&self.script_pubkey)
    }
}

fn output_encoded_size(script_pubkey: &[u8]) -> usize {
    let size = size_of::<i64>()
        + crate::serialize::compact_size_length(script_pubkey.len())
        + script_pubkey.len();
    assert!(size >= TxOut::SIZE_MIN);
    assert!(size <= TxOut::SIZE_MIN + 4 + script_pubkey.len());
    size
}

impl Encode for TxOut {
    fn encode(&self, out: &mut Vec<u8>) {
        let start = out.len();
        self.value.encode(out);
        crate::serialize::write_string(out, &self.script_pubkey);
        assert_eq!(out.len() - start, self.encoded_size());
    }
}

impl Decode for TxOut {
    fn decode(input: &mut &[u8]) -> Result<Self, crate::serialize::Error> {
        Ok(Self {
            value: i64::decode(input)?,
            script_pubkey: crate::serialize::read_bytes(input)?.to_vec(),
        })
    }
}

mod lock_time {
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum Kind {
        Unlocked,
        Height(std::num::NonZeroU32),
        Time(u32),
    }

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub(crate) struct LockTime(Kind);

    impl LockTime {
        pub(crate) fn from_u32(lock_time: u32) -> LockTime {
            LockTime(match std::num::NonZeroU32::new(lock_time) {
                None => Kind::Unlocked,
                Some(value) if value.get() < super::LOCK_TIME_THRESHOLD => Kind::Height(value),
                Some(value) => Kind::Time(value.get()),
            })
        }

        pub(crate) fn to_u32(self) -> u32 {
            match self.0 {
                Kind::Unlocked => 0,
                Kind::Height(height) => {
                    assert!(height.get() < super::LOCK_TIME_THRESHOLD);
                    height.get()
                }
                Kind::Time(time) => {
                    assert!(time >= super::LOCK_TIME_THRESHOLD);
                    time
                }
            }
        }

        pub(super) fn is_final(self, height: usize, time: u32) -> bool {
            match self.0 {
                Kind::Unlocked => true,
                Kind::Height(lock_height) => {
                    usize::try_from(lock_height.get()).expect("u32 fits in usize") < height
                }
                Kind::Time(lock_time) => lock_time < time,
            }
        }

        pub(super) fn satisfies(self, required: LockTime) -> bool {
            match (required.0, self.0) {
                (Kind::Unlocked, Kind::Unlocked | Kind::Height(_)) => true,
                (Kind::Height(required), Kind::Height(actual)) => required <= actual,
                (Kind::Time(required), Kind::Time(actual)) => required <= actual,
                (Kind::Height(_), Kind::Unlocked)
                | (Kind::Unlocked | Kind::Height(_), Kind::Time(_))
                | (Kind::Time(_), Kind::Unlocked | Kind::Height(_)) => false,
            }
        }
    }
}

pub(crate) use lock_time::LockTime;

#[derive(Clone, Debug, PartialEq, Eq)]
struct NonEmptyInputs(Vec<TxIn>);

impl NonEmptyInputs {
    fn new(inputs: Vec<TxIn>) -> Option<Self> {
        (!inputs.is_empty()).then_some(Self(inputs))
    }

    fn as_slice(&self) -> &[TxIn] {
        assert!(!self.0.is_empty());
        &self.0
    }

    fn split_first(&self) -> (&TxIn, &[TxIn]) {
        self.0.split_first().expect("non-empty inputs")
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct NonEmptyOutputs(Vec<TxOut>);

impl NonEmptyOutputs {
    fn new(outputs: Vec<TxOut>) -> Option<Self> {
        (!outputs.is_empty()).then_some(Self(outputs))
    }

    fn as_slice(&self) -> &[TxOut] {
        assert!(!self.0.is_empty());
        &self.0
    }

    fn as_mut_slice(&mut self) -> &mut [TxOut] {
        assert!(!self.0.is_empty());
        &mut self.0
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum Transfers {
    Empty,
    WithoutInputs(NonEmptyOutputs),
    NonEmpty {
        inputs: NonEmptyInputs,
        outputs: Vec<TxOut>,
    },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Transaction {
    pub(crate) version: u32,
    transfers: Transfers,
    lock_time: u32,
}

#[derive(Debug)]
pub(crate) struct ResolvedInputs<'a, C> {
    transaction: &'a CheckedRegularTransaction,
    coins: Vec<C>,
}

impl<'a, C> ResolvedInputs<'a, C> {
    pub(crate) fn transaction(&self) -> &'a CheckedRegularTransaction {
        self.transaction
    }

    pub(crate) fn pairs(&self) -> impl Iterator<Item = (&'a RegularTxIn, &C)> {
        self.transaction.inputs().zip(&self.coins)
    }

    pub(crate) fn precompute(
        self,
        spent_output: impl Fn(C) -> &'a SpendableOutput,
    ) -> PrecomputedTransactionData<'a> {
        let transaction = self.transaction;
        let inputs_count = transaction.inputs_count().get();
        assert_eq!(self.coins.len(), inputs_count);
        assert!(inputs_count <= TX_INPUTS_COUNT_MAX);
        assert!(transaction.outputs().len().get() <= TX_OUTPUTS_COUNT_MAX);
        let spent_outputs: Vec<&'a SpendableOutput> =
            self.coins.into_iter().map(spent_output).collect();
        assert_eq!(spent_outputs.len(), inputs_count);
        PrecomputedTransactionData {
            transaction,
            spent_outputs: SpentOutputs::Borrowed(spent_outputs),
            cache: CacheStorage::Owned(Box::new(PrecomputedCache::new())),
        }
    }

    pub(crate) fn precompute_shared(
        self,
        transactions: std::sync::Arc<[CheckedRegularTransaction]>,
        tx_index: usize,
        spent_output: impl Fn(C) -> SpendableOutput,
    ) -> SharedTransactionData {
        assert!(tx_index < transactions.len());
        assert!(std::ptr::eq(
            &raw const transactions[tx_index],
            self.transaction
        ));
        assert_eq!(transactions[tx_index].txid(), self.transaction.txid());
        let inputs_count = self.transaction.inputs_count().get();
        assert_eq!(self.coins.len(), inputs_count);
        assert!(inputs_count <= TX_INPUTS_COUNT_MAX);
        assert!(self.transaction.outputs().len().get() <= TX_OUTPUTS_COUNT_MAX);
        let spent_outputs: Vec<SpendableOutput> =
            self.coins.into_iter().map(spent_output).collect();
        assert_eq!(spent_outputs.len(), inputs_count);
        SharedTransactionData {
            transactions,
            tx_index,
            spent_outputs,
            cache: PrecomputedCache::new(),
        }
    }
}

#[derive(Debug)]
struct PrecomputedCache {
    prevouts: CachedSha256,
    sequences: CachedSha256,
    outputs: CachedSha256,
    spent_amounts_sha256: std::sync::OnceLock<[u8; 32]>,
    spent_scripts_sha256: std::sync::OnceLock<[u8; 32]>,
}

impl PrecomputedCache {
    fn new() -> PrecomputedCache {
        PrecomputedCache {
            prevouts: CachedSha256::new(),
            sequences: CachedSha256::new(),
            outputs: CachedSha256::new(),
            spent_amounts_sha256: std::sync::OnceLock::new(),
            spent_scripts_sha256: std::sync::OnceLock::new(),
        }
    }
}

#[derive(Debug)]
enum CacheStorage<'a> {
    Owned(Box<PrecomputedCache>),
    Shared(&'a PrecomputedCache),
}

impl CacheStorage<'_> {
    fn as_ref(&self) -> &PrecomputedCache {
        match self {
            CacheStorage::Owned(cache) => cache,
            CacheStorage::Shared(cache) => cache,
        }
    }
}

#[derive(Debug)]
pub(crate) struct SharedTransactionData {
    transactions: std::sync::Arc<[CheckedRegularTransaction]>,
    tx_index: usize,
    spent_outputs: Vec<SpendableOutput>,
    cache: PrecomputedCache,
}

impl SharedTransactionData {
    pub(crate) fn inputs_count(&self) -> std::num::NonZeroUsize {
        assert!(self.tx_index < self.transactions.len());
        let inputs_count = self.transactions[self.tx_index].inputs_count();
        assert_eq!(self.spent_outputs.len(), inputs_count.get());
        inputs_count
    }

    pub(crate) fn precomputed(&self) -> PrecomputedTransactionData<'_> {
        assert!(self.tx_index < self.transactions.len());
        assert_eq!(
            self.spent_outputs.len(),
            self.transactions[self.tx_index].inputs_count().get()
        );
        PrecomputedTransactionData {
            transaction: &self.transactions[self.tx_index],
            spent_outputs: SpentOutputs::Slice(&self.spent_outputs),
            cache: CacheStorage::Shared(&self.cache),
        }
    }
}

#[derive(Clone, Debug)]
enum SpentOutputs<'a> {
    Borrowed(Vec<&'a SpendableOutput>),
    Slice(&'a [SpendableOutput]),
}

impl<'a> SpentOutputs<'a> {
    fn len(&self) -> usize {
        match self {
            SpentOutputs::Borrowed(outputs) => outputs.len(),
            SpentOutputs::Slice(outputs) => outputs.len(),
        }
    }

    fn get(&self, index: usize) -> &'a SpendableOutput {
        assert!(index < self.len());
        match self {
            SpentOutputs::Borrowed(outputs) => outputs[index],
            SpentOutputs::Slice(outputs) => &outputs[index],
        }
    }
}

mod cached_sha256 {
    #[derive(Debug)]
    pub(super) struct CachedSha256 {
        single: std::sync::OnceLock<[u8; 32]>,
        double: std::sync::OnceLock<[u8; 32]>,
    }

    impl CachedSha256 {
        pub(super) fn new() -> CachedSha256 {
            CachedSha256 {
                single: std::sync::OnceLock::new(),
                double: std::sync::OnceLock::new(),
            }
        }

        pub(super) fn sha256(&self, hash: impl FnOnce() -> [u8; 32]) -> [u8; 32] {
            *self.single.get_or_init(hash)
        }

        pub(super) fn sha256d(&self, hash: impl FnOnce() -> [u8; 32]) -> [u8; 32] {
            *self.double.get_or_init(|| {
                let single = self.sha256(hash);
                assert_eq!(self.single.get(), Some(&single));
                bitcoin_hashes::sha256::Hash::hash(&single).to_byte_array()
            })
        }

        #[cfg(test)]
        pub(super) fn single_cached(&self) -> Option<[u8; 32]> {
            self.single.get().copied()
        }

        #[cfg(test)]
        pub(super) fn double_cached(&self) -> Option<[u8; 32]> {
            self.double.get().copied()
        }
    }
}

use cached_sha256::CachedSha256;

fn hash_amount(engine: &mut impl bitcoin_hashes::HashEngine, amount: Amount) {
    assert!(amount.0 >= 0);
    assert!(amount.0 <= MONEY_MAX);
    let before = engine.n_bytes_hashed();
    engine.input(&amount.0.to_le_bytes());
    assert_eq!(
        engine.n_bytes_hashed() - before,
        u64::try_from(size_of::<i64>()).expect("i64 size fits in u64")
    );
}

fn hash_script(engine: &mut impl bitcoin_hashes::HashEngine, script: &[u8]) {
    assert!(script.len() <= BLOCK_BASE_SIZE_MAX);
    let before = engine.n_bytes_hashed();
    let length = crate::serialize::encode_compact_size(script.len());
    engine.input(length.as_slice());
    engine.input(script);
    assert_eq!(
        engine.n_bytes_hashed() - before,
        u64::try_from(crate::serialize::compact_size_length(script.len()) + script.len())
            .expect("script byte count fits in u64")
    );
}

fn hash_prevouts(transaction: &CheckedRegularTransaction) -> [u8; 32] {
    let inputs_count = transaction.inputs_count().get();
    assert!(inputs_count <= TX_INPUTS_COUNT_MAX);
    let mut engine = bitcoin_hashes::sha256::HashEngine::new();
    for input in transaction.inputs() {
        input.previous_output().hash_into(&mut engine);
    }
    assert_eq!(
        engine.n_bytes_hashed(),
        u64::try_from(inputs_count * (32 + size_of::<u32>()))
            .expect("prevouts byte count fits in u64")
    );
    bitcoin_hashes::sha256::Hash::from_engine(engine).to_byte_array()
}

fn hash_sequences(transaction: &CheckedRegularTransaction) -> [u8; 32] {
    let inputs_count = transaction.inputs_count().get();
    assert!(inputs_count <= TX_INPUTS_COUNT_MAX);
    let mut engine = bitcoin_hashes::sha256::HashEngine::new();
    for input in transaction.inputs() {
        engine.input(&input.sequence().to_le_bytes());
    }
    assert_eq!(
        engine.n_bytes_hashed(),
        u64::try_from(inputs_count * size_of::<u32>()).expect("sequences byte count fits in u64")
    );
    bitcoin_hashes::sha256::Hash::from_engine(engine).to_byte_array()
}

fn hash_outputs(outputs: &CheckedOutputs) -> [u8; 32] {
    let outputs_count = outputs.len().get();
    assert!(outputs_count <= TX_OUTPUTS_COUNT_MAX);
    let mut engine = bitcoin_hashes::sha256::HashEngine::new();
    for output in outputs.iter() {
        output.hash_into(&mut engine);
    }
    assert!(
        engine.n_bytes_hashed()
            >= u64::try_from(outputs_count * TxOut::SIZE_MIN)
                .expect("outputs minimum byte count fits in u64")
    );
    bitcoin_hashes::sha256::Hash::from_engine(engine).to_byte_array()
}

fn hash_spent_amounts(spent_outputs: &SpentOutputs<'_>) -> [u8; 32] {
    let count = spent_outputs.len();
    assert!(count >= 1);
    assert!(count <= TX_INPUTS_COUNT_MAX);
    let mut engine = bitcoin_hashes::sha256::HashEngine::new();
    for index in 0..count {
        hash_amount(&mut engine, spent_outputs.get(index).value());
    }
    assert_eq!(
        engine.n_bytes_hashed(),
        u64::try_from(count * size_of::<i64>()).expect("spent amounts byte count fits in u64")
    );
    bitcoin_hashes::sha256::Hash::from_engine(engine).to_byte_array()
}

fn hash_spent_scripts(spent_outputs: &SpentOutputs<'_>) -> [u8; 32] {
    let count = spent_outputs.len();
    assert!(count >= 1);
    assert!(count <= TX_INPUTS_COUNT_MAX);
    let mut engine = bitcoin_hashes::sha256::HashEngine::new();
    for index in 0..count {
        hash_script(
            &mut engine,
            spent_outputs.get(index).script_pubkey().as_slice(),
        );
    }
    assert!(
        engine.n_bytes_hashed()
            >= u64::try_from(count).expect("spent scripts minimum byte count fits in u64")
    );
    bitcoin_hashes::sha256::Hash::from_engine(engine).to_byte_array()
}

#[derive(Debug)]
pub(crate) struct PrecomputedTransactionData<'a> {
    transaction: &'a CheckedRegularTransaction,
    spent_outputs: SpentOutputs<'a>,
    cache: CacheStorage<'a>,
}

impl<'a> PrecomputedTransactionData<'a> {
    pub(crate) fn spending_inputs(&self) -> impl Iterator<Item = SpendingInput<'_>> {
        (0..self.spent_outputs.len()).map(|index| SpendingInput {
            precomputed: self,
            index,
        })
    }

    pub(crate) fn spending_input_at(&self, index: usize) -> SpendingInput<'_> {
        assert_eq!(
            self.spent_outputs.len(),
            self.transaction.inputs_count().get()
        );
        assert!(index < self.spent_outputs.len());
        SpendingInput {
            precomputed: self,
            index,
        }
    }

    #[cfg(test)]
    pub(crate) fn spending_input<'b>(&'b self, index: usize) -> Option<SpendingInput<'b>> {
        (index < self.spent_outputs.len()).then_some(SpendingInput {
            precomputed: self,
            index,
        })
    }

    pub(crate) fn prevouts_sha256(&self) -> [u8; 32] {
        self.cache
            .as_ref()
            .prevouts
            .sha256(|| hash_prevouts(self.transaction))
    }

    pub(crate) fn sequences_sha256(&self) -> [u8; 32] {
        self.cache
            .as_ref()
            .sequences
            .sha256(|| hash_sequences(self.transaction))
    }

    pub(crate) fn outputs_sha256(&self) -> [u8; 32] {
        self.cache
            .as_ref()
            .outputs
            .sha256(|| hash_outputs(self.transaction.outputs()))
    }

    pub(crate) fn spent_amounts_sha256(&self) -> [u8; 32] {
        *self.cache.as_ref().spent_amounts_sha256.get_or_init(|| {
            assert_eq!(
                self.spent_outputs.len(),
                self.transaction.inputs_count().get()
            );
            hash_spent_amounts(&self.spent_outputs)
        })
    }

    pub(crate) fn spent_scripts_sha256(&self) -> [u8; 32] {
        *self.cache.as_ref().spent_scripts_sha256.get_or_init(|| {
            assert_eq!(
                self.spent_outputs.len(),
                self.transaction.inputs_count().get()
            );
            hash_spent_scripts(&self.spent_outputs)
        })
    }

    pub(crate) fn prevouts_sha256d(&self) -> [u8; 32] {
        self.cache
            .as_ref()
            .prevouts
            .sha256d(|| hash_prevouts(self.transaction))
    }

    pub(crate) fn sequences_sha256d(&self) -> [u8; 32] {
        self.cache
            .as_ref()
            .sequences
            .sha256d(|| hash_sequences(self.transaction))
    }

    pub(crate) fn outputs_sha256d(&self) -> [u8; 32] {
        self.cache
            .as_ref()
            .outputs
            .sha256d(|| hash_outputs(self.transaction.outputs()))
    }
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct SpendingInput<'a> {
    precomputed: &'a PrecomputedTransactionData<'a>,
    index: usize,
}

impl<'a> SpendingInput<'a> {
    pub(crate) fn precomputed(self) -> &'a PrecomputedTransactionData<'a> {
        self.precomputed
    }

    pub(crate) fn transaction(self) -> &'a CheckedRegularTransaction {
        self.precomputed.transaction
    }

    pub(crate) fn index(self) -> usize {
        assert!(self.index < self.precomputed.spent_outputs.len());
        self.index
    }

    pub(crate) fn input(self) -> &'a RegularTxIn {
        let index = self.index();
        match index.checked_sub(1) {
            None => &self.precomputed.transaction.first_input,
            Some(rest_index) => {
                assert!(rest_index < self.precomputed.transaction.rest_inputs.len());
                &self.precomputed.transaction.rest_inputs[rest_index]
            }
        }
    }

    pub(crate) fn spent_output(self) -> &'a SpendableOutput {
        self.precomputed.spent_outputs.get(self.index())
    }

    pub(crate) fn check_lock_time(self, required: LockTime) -> bool {
        self.precomputed.transaction.lock_time.satisfies(required)
            && self.input().sequence != SEQUENCE_FINAL
    }

    pub(crate) fn check_sequence(self, required: RelativeLockTime) -> bool {
        let actual = sequence_relative_lock_time(self.input().sequence);
        match required {
            RelativeLockTime::Disabled => true,
            _ if self.precomputed.transaction.version < 2 => false,
            RelativeLockTime::Blocks(required) => {
                matches!(actual, RelativeLockTime::Blocks(actual) if required <= actual)
            }
            RelativeLockTime::Seconds(required) => {
                matches!(actual, RelativeLockTime::Seconds(actual) if required <= actual)
            }
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct HashedTransaction {
    transaction: Transaction,
    txid: bitcoin_hashes::sha256d::Hash,
    wtxid: bitcoin_hashes::sha256d::Hash,
    size_without_witness: usize,
    witness_bytes: usize,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct CheckedCoinbase {
    script_sig: Vec<u8>,
    outputs: CheckedOutputs,
    txid: bitcoin_hashes::sha256d::Hash,
    value_out: Amount,
    legacy_sigop_count: usize,
    lock_time: LockTime,
    sequence: u32,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct CheckedRegularTransaction {
    version: u32,
    first_input: RegularTxIn,
    rest_inputs: Vec<RegularTxIn>,
    outputs: CheckedOutputs,
    txid: bitcoin_hashes::sha256d::Hash,
    value_out: Amount,
    legacy_sigop_count: usize,
    lock_time: LockTime,
}

#[cfg(test)]
#[derive(Clone, Debug, PartialEq, Eq)]
enum CheckedTransaction {
    Coinbase(CheckedCoinbase),
    Regular(CheckedRegularTransaction),
}

#[cfg(test)]
std::thread_local! {
    static TXID_HASHES: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

#[cfg(test)]
pub(crate) fn txid_hashes() -> usize {
    TXID_HASHES.get()
}

impl Transaction {
    pub(crate) fn new(
        version: u32,
        inputs: Vec<TxIn>,
        outputs: Vec<TxOut>,
        lock_time: u32,
    ) -> Option<Self> {
        let transfers = match NonEmptyInputs::new(inputs) {
            Some(inputs) => Transfers::NonEmpty { inputs, outputs },
            None if outputs.is_empty() => Transfers::Empty,
            None => return None,
        };
        Some(Self {
            version,
            transfers,
            lock_time,
        })
    }

    pub(crate) fn inputs(&self) -> &[TxIn] {
        self.inputs_slice()
    }

    fn inputs_slice(&self) -> &[TxIn] {
        match &self.transfers {
            Transfers::Empty | Transfers::WithoutInputs(_) => &[],
            Transfers::NonEmpty { inputs, .. } => inputs.as_slice(),
        }
    }

    pub(crate) fn outputs(&self) -> &[TxOut] {
        match &self.transfers {
            Transfers::Empty => &[],
            Transfers::WithoutInputs(outputs) => outputs.as_slice(),
            Transfers::NonEmpty { outputs, .. } => outputs,
        }
    }

    pub(crate) fn version(&self) -> u32 {
        self.version
    }

    pub(crate) fn lock_time(&self) -> LockTime {
        LockTime::from_u32(self.lock_time)
    }

    pub(crate) fn txid(&self) -> bitcoin_hashes::sha256d::Hash {
        #[cfg(test)]
        TXID_HASHES.set(TXID_HASHES.get() + 1);
        let mut engine = bitcoin_hashes::sha256d::Hash::engine();
        engine.input(&self.version.to_le_bytes());
        self.hash_transfers(&mut engine);
        engine.input(&self.lock_time.to_le_bytes());
        assert_eq!(
            engine.n_bytes_hashed(),
            u64::try_from(self.size_without_witness()).expect("transaction size fits in u64")
        );
        bitcoin_hashes::sha256d::Hash::from_engine(engine)
    }

    pub(crate) fn wtxid(&self) -> bitcoin_hashes::sha256d::Hash {
        self.wtxid_if_witness().unwrap_or_else(|| self.txid())
    }

    fn wtxid_if_witness(&self) -> Option<bitcoin_hashes::sha256d::Hash> {
        if !self.has_witness() {
            return None;
        }
        let mut engine = bitcoin_hashes::sha256d::Hash::engine();
        engine.input(&self.version.to_le_bytes());
        engine.input(&[WITNESS_MARKER, WITNESS_FLAG]);
        self.hash_transfers(&mut engine);
        for input in self.inputs_slice() {
            input.witness.hash_into(&mut engine);
        }
        engine.input(&self.lock_time.to_le_bytes());
        assert_eq!(
            engine.n_bytes_hashed(),
            u64::try_from(self.size_with_witness()).expect("transaction size fits in u64")
        );
        Some(bitcoin_hashes::sha256d::Hash::from_engine(engine))
    }

    fn hash_transfers(&self, engine: &mut bitcoin_hashes::sha256d::HashEngine) {
        let inputs = self.inputs_slice();
        let outputs = self.outputs();
        engine.input(crate::serialize::encode_compact_size(inputs.len()).as_slice());
        for input in inputs {
            engine.input(input.previous_output.txid.as_byte_array());
            engine.input(&input.previous_output.vout.to_le_bytes());
            engine.input(crate::serialize::encode_compact_size(input.script_sig.len()).as_slice());
            engine.input(&input.script_sig);
            engine.input(&input.sequence.to_le_bytes());
        }
        engine.input(crate::serialize::encode_compact_size(outputs.len()).as_slice());
        for output in outputs {
            engine.input(&output.value.to_le_bytes());
            engine.input(
                crate::serialize::encode_compact_size(output.script_pubkey.len()).as_slice(),
            );
            engine.input(&output.script_pubkey);
        }
    }

    pub(crate) fn size_without_witness(&self) -> usize {
        let inputs = self.inputs_slice();
        let outputs = self.outputs();
        let inputs_size: usize = inputs.iter().map(TxIn::encoded_size).sum();
        let outputs_size: usize = outputs.iter().map(TxOut::encoded_size).sum();
        let size = size_of::<u32>()
            + crate::serialize::compact_size_length(inputs.len())
            + inputs_size
            + crate::serialize::compact_size_length(outputs.len())
            + outputs_size
            + size_of::<u32>();
        assert!(size >= Transaction::SIZE_MIN);
        assert!(size >= Transaction::SIZE_MIN + inputs_size + outputs_size);
        size
    }

    pub(crate) fn witness_bytes(&self) -> usize {
        if self.has_witness() {
            let inputs = self.inputs_slice();
            let stacks_size: usize = inputs
                .iter()
                .map(|input| input.witness.encoded_size())
                .sum();
            let size = size_of::<u8>() + size_of::<u8>() + stacks_size;
            assert!(size >= 4);
            assert!(size > size_of::<u8>() + size_of::<u8>() + inputs.len());
            size
        } else {
            0
        }
    }

    pub(crate) fn size_with_witness(&self) -> usize {
        let base = self.size_without_witness();
        let witness = self.witness_bytes();
        let size = base + witness;
        assert!(size >= base);
        assert!(size >= Transaction::SIZE_MIN);
        size
    }

    pub(crate) fn weight(&self) -> usize {
        let base = self.size_without_witness();
        let witness = self.witness_bytes();
        let weight = base * WITNESS_SCALE_FACTOR + witness;
        assert!(weight >= base + witness);
        assert!(weight <= (base + witness) * WITNESS_SCALE_FACTOR);
        weight
    }

    pub(crate) fn has_witness(&self) -> bool {
        self.inputs_slice()
            .iter()
            .any(|input| !input.witness.is_empty())
    }

    pub(crate) fn with_coinbase_witness(&self, witness: Witness) -> Option<Transaction> {
        let input = self.coinbase_input()?;
        let input = TxIn {
            witness,
            ..input.clone()
        };
        Transaction::new(
            self.version,
            vec![input],
            self.outputs().to_vec(),
            self.lock_time,
        )
    }

    pub(crate) fn with_output_script(&self, index: usize, script_pubkey: Vec<u8>) -> Transaction {
        let mut transaction = self.clone();
        let outputs = match &mut transaction.transfers {
            Transfers::WithoutInputs(outputs) => outputs.as_mut_slice(),
            Transfers::NonEmpty { outputs, .. } => outputs.as_mut_slice(),
            Transfers::Empty => panic!("a transaction with the output {index} has transfers"),
        };
        outputs[index].script_pubkey = script_pubkey;
        transaction
    }

    pub(crate) fn coinbase_input(&self) -> Option<&TxIn> {
        match &self.transfers {
            Transfers::NonEmpty { inputs, .. } => match inputs.split_first() {
                (input, []) if input.previous_output.is_null() => Some(input),
                _ => None,
            },
            Transfers::Empty | Transfers::WithoutInputs(_) => None,
        }
    }

    #[cfg(test)]
    fn check(&self) -> Result<CheckedTransaction, TransactionError> {
        let mut seen = std::collections::HashSet::new();
        self.clone().into_checked_with_seen(&mut seen)
    }

    #[cfg(test)]
    fn into_checked_with_seen(
        self,
        seen: &mut std::collections::HashSet<OutPoint>,
    ) -> Result<CheckedTransaction, TransactionError> {
        let is_coinbase = self.coinbase_input().is_some();
        let hashed = HashedTransaction::new(self);
        if is_coinbase {
            hashed
                .into_checked_coinbase()
                .map(CheckedTransaction::Coinbase)
        } else {
            hashed
                .into_checked_regular(seen)
                .map(CheckedTransaction::Regular)
        }
    }

    fn into_checked_coinbase_with_txid(
        self,
        txid: bitcoin_hashes::sha256d::Hash,
        size_without_witness: usize,
    ) -> Result<CheckedCoinbase, TransactionError> {
        assert!(self.coinbase_input().is_some());
        debug_assert_eq!(size_without_witness, self.size_without_witness());
        let lock_time = self.lock_time();
        let Transfers::NonEmpty { inputs, outputs } = self.transfers else {
            panic!("coinbase transaction has one input");
        };
        let (outputs, value_out, legacy_sigop_count) =
            check_outputs_and_sigops(size_without_witness, inputs.as_slice(), outputs)?;
        let mut inputs_iter = inputs.0.into_iter();
        let coinbase = inputs_iter.next().expect("non-empty inputs");
        assert!(inputs_iter.next().is_none());
        assert!(coinbase.previous_output.is_null());
        let script_length = coinbase.script_sig.len();
        if script_length < COINBASE_SCRIPT_SIZE_MIN {
            return Err(TransactionError::CoinbaseScriptSize);
        }
        if script_length > COINBASE_SCRIPT_SIZE_MAX {
            return Err(TransactionError::CoinbaseScriptSize);
        }
        Ok(CheckedCoinbase {
            script_sig: coinbase.script_sig,
            outputs,
            txid,
            value_out,
            legacy_sigop_count,
            lock_time,
            sequence: coinbase.sequence,
        })
    }

    fn into_checked_regular_with_txid_and_seen(
        self,
        txid: bitcoin_hashes::sha256d::Hash,
        size_without_witness: usize,
        witness_bytes: usize,
        seen: &mut std::collections::HashSet<OutPoint>,
    ) -> Result<CheckedRegularTransaction, TransactionError> {
        assert!(self.coinbase_input().is_none());
        debug_assert_eq!(size_without_witness, self.size_without_witness());
        debug_assert_eq!(witness_bytes, self.witness_bytes());
        let lock_time = self.lock_time();
        let version = self.version;
        let Transfers::NonEmpty { inputs, outputs } = self.transfers else {
            return Err(TransactionError::InputsEmpty);
        };
        let (outputs, value_out, legacy_sigop_count) =
            check_outputs_and_sigops(size_without_witness, inputs.as_slice(), outputs)?;
        if size_without_witness
            .saturating_mul(WITNESS_SCALE_FACTOR)
            .saturating_add(witness_bytes)
            > BLOCK_WEIGHT_MAX
        {
            return Err(TransactionError::WeightTooLarge);
        }

        let inputs_slice = inputs.as_slice();
        match inputs.split_first() {
            (_, []) => {}
            (first, [second]) => {
                if first.previous_output == second.previous_output {
                    return Err(TransactionError::DuplicateInputs);
                }
            }
            (_, _) => {
                seen.clear();
                for input in inputs_slice {
                    if !seen.insert(input.previous_output) {
                        return Err(TransactionError::DuplicateInputs);
                    }
                }
                assert_eq!(seen.len(), inputs_slice.len());
            }
        }

        let convert = |input: TxIn| -> Result<RegularTxIn, TransactionError> {
            let previous_output = NonNullOutPoint::new(input.previous_output)
                .ok_or(TransactionError::NullOutPoint)?;
            Ok(RegularTxIn {
                previous_output,
                script_sig: input.script_sig,
                sequence: input.sequence,
                witness: CheckedWitness::from_bounded(input.witness),
            })
        };
        let mut inputs_iter = inputs.0.into_iter();
        let first_input = convert(inputs_iter.next().expect("non-empty inputs"))?;
        let mut rest_inputs = Vec::with_capacity(inputs_iter.len());
        for input in inputs_iter {
            rest_inputs.push(convert(input)?);
        }
        Ok(CheckedRegularTransaction {
            version,
            first_input,
            rest_inputs,
            outputs,
            txid,
            value_out,
            legacy_sigop_count,
            lock_time,
        })
    }

    pub(crate) fn encode_without_witness(&self, out: &mut Vec<u8>) {
        self.version.encode(out);
        match &self.transfers {
            Transfers::Empty => {
                crate::serialize::write_compact_size(out, 0);
                crate::serialize::write_compact_size(out, 0);
            }
            Transfers::WithoutInputs(outputs) => {
                crate::serialize::write_compact_size(out, 0);
                write_vector(out, outputs.as_slice());
            }
            Transfers::NonEmpty { inputs, outputs } => {
                write_vector(out, inputs.as_slice());
                write_vector(out, outputs);
            }
        }
        self.lock_time.encode(out);
    }
}

fn check_outputs_and_sigops(
    size_without_witness: usize,
    inputs: &[TxIn],
    outputs: Vec<TxOut>,
) -> Result<(CheckedOutputs, Amount, usize), TransactionError> {
    if outputs.is_empty() {
        return Err(TransactionError::OutputsEmpty);
    }
    if size_without_witness > BLOCK_BASE_SIZE_MAX {
        return Err(TransactionError::BaseSizeTooLarge);
    }
    assert!(inputs.len() <= TX_INPUTS_COUNT_MAX);
    assert!(outputs.len() <= TX_OUTPUTS_COUNT_MAX);
    let sigops = legacy_sigop_count(inputs, &outputs);
    assert!(sigops <= TX_LEGACY_SIGOPS_MAX);

    let mut total = Amount::ZERO;
    let mut check_one = |output: TxOut| -> Result<CheckedOutput, TransactionError> {
        let value = Amount::from_satoshis(output.value)?;
        total = total
            .checked_add(value)
            .ok_or(TransactionError::OutputsTotalTooLarge)?;
        Ok(match SpendableScript::new(output.script_pubkey) {
            Ok(script_pubkey) => CheckedOutput::Spendable(SpendableOutput {
                value,
                script_pubkey,
            }),
            Err(script_pubkey) => CheckedOutput::Unspendable(UnspendableOutput {
                value,
                script_pubkey,
            }),
        })
    };
    let mut iter = outputs.into_iter();
    let first = check_one(iter.next().expect("outputs is non-empty"))?;
    let mut rest = Vec::with_capacity(iter.len());
    for output in iter {
        rest.push(check_one(output)?);
    }
    Ok((CheckedOutputs { first, rest }, total, sigops))
}

impl HashedTransaction {
    pub(crate) fn new(transaction: Transaction) -> HashedTransaction {
        let txid = transaction.txid();
        let wtxid = transaction.wtxid_if_witness().unwrap_or(txid);
        let size_without_witness = transaction.size_without_witness();
        let witness_bytes = transaction.witness_bytes();
        HashedTransaction {
            transaction,
            txid,
            wtxid,
            size_without_witness,
            witness_bytes,
        }
    }

    fn from_span(
        transaction: Transaction,
        span: RawTransactionSpan<'_>,
        txid: bitcoin_hashes::sha256d::Hash,
    ) -> HashedTransaction {
        let wtxid = span.wtxid_if_witness().unwrap_or(txid);
        let size_without_witness = span.size_without_witness();
        let witness_bytes = span.witness_bytes();
        debug_assert_eq!(size_without_witness, transaction.size_without_witness());
        debug_assert_eq!(witness_bytes, transaction.witness_bytes());
        HashedTransaction {
            transaction,
            txid,
            wtxid,
            size_without_witness,
            witness_bytes,
        }
    }

    pub(crate) fn txid(&self) -> bitcoin_hashes::sha256d::Hash {
        self.txid
    }

    pub(crate) fn wtxid(&self) -> bitcoin_hashes::sha256d::Hash {
        self.wtxid
    }

    pub(crate) fn size_without_witness(&self) -> usize {
        self.size_without_witness
    }

    pub(crate) fn witness_bytes(&self) -> usize {
        self.witness_bytes
    }

    pub(crate) fn has_witness(&self) -> bool {
        self.witness_bytes > 0
    }

    pub(crate) fn transaction(&self) -> &Transaction {
        &self.transaction
    }

    pub(crate) fn into_checked_coinbase(self) -> Result<CheckedCoinbase, TransactionError> {
        self.transaction
            .into_checked_coinbase_with_txid(self.txid, self.size_without_witness)
    }

    pub(crate) fn into_checked_regular(
        self,
        seen: &mut std::collections::HashSet<OutPoint>,
    ) -> Result<CheckedRegularTransaction, TransactionError> {
        self.transaction.into_checked_regular_with_txid_and_seen(
            self.txid,
            self.size_without_witness,
            self.witness_bytes,
            seen,
        )
    }
}

impl CheckedCoinbase {
    pub(crate) fn script_sig(&self) -> &[u8] {
        assert!(self.script_sig.len() >= COINBASE_SCRIPT_SIZE_MIN);
        assert!(self.script_sig.len() <= COINBASE_SCRIPT_SIZE_MAX);
        &self.script_sig
    }

    pub(crate) fn outputs(&self) -> &CheckedOutputs {
        &self.outputs
    }

    pub(crate) fn txid(&self) -> bitcoin_hashes::sha256d::Hash {
        self.txid
    }

    pub(crate) fn value_out(&self) -> Amount {
        self.value_out
    }

    pub(crate) fn legacy_sigop_count(&self) -> usize {
        assert!(self.legacy_sigop_count <= TX_LEGACY_SIGOPS_MAX);
        self.legacy_sigop_count
    }

    pub(crate) fn is_final(&self, height: usize, time: u32) -> bool {
        self.lock_time.is_final(height, time) || self.sequence == SEQUENCE_FINAL
    }
}

impl CheckedRegularTransaction {
    pub(crate) fn version(&self) -> u32 {
        self.version
    }

    pub(crate) fn to_transaction(&self) -> Transaction {
        let output = |output: &CheckedOutput| {
            let (value, script_pubkey) = match output {
                CheckedOutput::Spendable(output) => {
                    (output.value(), output.script_pubkey.as_slice())
                }
                CheckedOutput::Unspendable(output) => {
                    (output.value, output.script_pubkey.0.as_slice())
                }
            };
            TxOut {
                value: value.satoshis(),
                script_pubkey: script_pubkey.to_vec(),
            }
        };
        let transaction = Transaction {
            version: self.version,
            transfers: Transfers::NonEmpty {
                inputs: NonEmptyInputs(self.inputs().map(RegularTxIn::to_tx_in).collect()),
                outputs: self.outputs.iter().map(output).collect(),
            },
            lock_time: self.lock_time.to_u32(),
        };
        debug_assert_eq!(transaction.txid(), self.txid);
        transaction
    }

    pub(crate) fn allocations(&self) -> impl Iterator<Item = usize> {
        let inputs = self.inputs().flat_map(|input| {
            let witness = match &input.witness.0 {
                WitnessStack::Empty => 0,
                WitnessStack::NonEmpty { bytes, .. } => bytes.capacity(),
            };
            [input.script_sig.capacity(), witness]
        });
        std::iter::once(self.rest_inputs.capacity() * size_of::<RegularTxIn>())
            .chain(inputs)
            .chain(self.outputs.allocations())
            .filter(|&bytes| bytes > 0)
    }

    pub(crate) fn try_resolve_inputs<C, E>(
        &self,
        mut lookup: impl FnMut(NonNullOutPoint) -> Result<C, E>,
    ) -> Result<ResolvedInputs<'_, C>, E> {
        let coins: Vec<C> = self
            .inputs()
            .map(RegularTxIn::previous_output)
            .map(&mut lookup)
            .collect::<Result<Vec<C>, E>>()?;
        assert_eq!(coins.len(), self.inputs_count().get());
        assert!(coins.len() <= TX_INPUTS_COUNT_MAX);
        Ok(ResolvedInputs {
            transaction: self,
            coins,
        })
    }

    pub(crate) fn resolve_inputs<C>(
        &self,
        mut lookup: impl FnMut(NonNullOutPoint) -> Option<C>,
    ) -> Option<ResolvedInputs<'_, C>> {
        self.try_resolve_inputs(|outpoint| lookup(outpoint).ok_or(()))
            .ok()
    }

    pub(crate) fn lock_time(&self) -> LockTime {
        self.lock_time
    }

    pub(crate) fn inputs_count(&self) -> std::num::NonZeroUsize {
        assert!(self.rest_inputs.len() < TX_INPUTS_COUNT_MAX);
        std::num::NonZeroUsize::MIN.saturating_add(self.rest_inputs.len())
    }

    pub(crate) fn inputs(&self) -> impl Iterator<Item = &RegularTxIn> {
        std::iter::once(&self.first_input).chain(&self.rest_inputs)
    }

    pub(crate) fn outputs(&self) -> &CheckedOutputs {
        &self.outputs
    }

    pub(crate) fn txid(&self) -> bitcoin_hashes::sha256d::Hash {
        self.txid
    }

    pub(crate) fn value_out(&self) -> Amount {
        self.value_out
    }

    pub(crate) fn legacy_sigop_count(&self) -> usize {
        assert!(self.legacy_sigop_count <= TX_LEGACY_SIGOPS_MAX);
        self.legacy_sigop_count
    }

    pub(crate) fn is_final(&self, height: usize, time: u32) -> bool {
        self.lock_time.is_final(height, time)
            || self.inputs().all(|input| input.sequence == SEQUENCE_FINAL)
    }

    pub(crate) fn has_witness(&self) -> bool {
        self.inputs().any(|input| !input.witness.is_empty())
    }

    pub(crate) fn size_without_witness(&self) -> usize {
        let inputs_size: usize = self.inputs().map(RegularTxIn::encoded_size).sum();
        let outputs_size: usize = self.outputs.iter().map(CheckedOutput::encoded_size).sum();
        let size = size_of::<u32>()
            + crate::serialize::compact_size_length(self.inputs_count().get())
            + inputs_size
            + crate::serialize::compact_size_length(self.outputs.len().get())
            + outputs_size
            + size_of::<u32>();
        assert!(size >= Transaction::SIZE_MIN);
        assert!(size >= Transaction::SIZE_MIN + inputs_size + outputs_size);
        size
    }

    fn witness_bytes(&self) -> usize {
        if self.has_witness() {
            let stacks_size: usize = self
                .inputs()
                .map(|input| input.witness.encoded_size())
                .sum();
            let size = size_of::<u8>() + size_of::<u8>() + stacks_size;
            assert!(size >= 4);
            assert!(size > size_of::<u8>() + size_of::<u8>() + self.inputs_count().get());
            size
        } else {
            0
        }
    }

    pub(crate) fn size_with_witness(&self) -> usize {
        let base = self.size_without_witness();
        let witness = self.witness_bytes();
        let size = base + witness;
        assert!(size >= base);
        assert!(size >= Transaction::SIZE_MIN);
        size
    }

    fn encode_transfers(&self, out: &mut Vec<u8>) {
        let start = out.len();
        crate::serialize::write_compact_size(out, self.inputs_count().get());
        for input in self.inputs() {
            input.encode(out);
        }
        crate::serialize::write_compact_size(out, self.outputs.len().get());
        for output in self.outputs.iter() {
            output.encode(out);
        }
        let size = out.len() - start;
        assert!(size >= TxIn::SIZE_MIN + TxOut::SIZE_MIN + 2);
        assert!(size <= BLOCK_BASE_SIZE_MAX - 2 * size_of::<u32>());
    }

    pub(crate) fn encode_without_witness(&self, out: &mut Vec<u8>) {
        let start = out.len();
        self.version.encode(out);
        self.encode_transfers(out);
        self.lock_time.to_u32().encode(out);
        assert_eq!(out.len() - start, self.size_without_witness());
    }
}

impl Encode for CheckedRegularTransaction {
    fn encode(&self, out: &mut Vec<u8>) {
        if !self.has_witness() {
            return self.encode_without_witness(out);
        }
        let start = out.len();
        self.version.encode(out);
        WITNESS_MARKER.encode(out);
        WITNESS_FLAG.encode(out);
        self.encode_transfers(out);
        for input in self.inputs() {
            input.witness.encode(out);
        }
        self.lock_time.to_u32().encode(out);
        assert_eq!(out.len() - start, self.size_with_witness());
    }
}

#[cfg(test)]
impl CheckedTransaction {
    fn txid(&self) -> bitcoin_hashes::sha256d::Hash {
        match self {
            CheckedTransaction::Coinbase(coinbase) => coinbase.txid(),
            CheckedTransaction::Regular(regular) => regular.txid(),
        }
    }

    fn legacy_sigop_count(&self) -> usize {
        match self {
            CheckedTransaction::Coinbase(coinbase) => coinbase.legacy_sigop_count(),
            CheckedTransaction::Regular(regular) => regular.legacy_sigop_count(),
        }
    }

    fn is_final(&self, height: usize, time: u32) -> bool {
        match self {
            CheckedTransaction::Coinbase(coinbase) => coinbase.is_final(height, time),
            CheckedTransaction::Regular(regular) => regular.is_final(height, time),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SigOpMode {
    Legacy,
    Accurate,
}

fn legacy_sigop_count(inputs: &[TxIn], outputs: &[TxOut]) -> usize {
    assert!(inputs.len() <= TX_INPUTS_COUNT_MAX);
    assert!(outputs.len() <= TX_OUTPUTS_COUNT_MAX);
    let mut count: usize = 0;
    let mut script_bytes: usize = 0;
    for input in inputs {
        script_bytes = script_bytes.saturating_add(input.script_sig.len());
        count = count.saturating_add(script_sigop_count(&input.script_sig, SigOpMode::Legacy));
    }
    for output in outputs {
        script_bytes = script_bytes.saturating_add(output.script_pubkey.len());
        count = count.saturating_add(script_sigop_count(&output.script_pubkey, SigOpMode::Legacy));
    }
    assert!(count <= script_bytes.saturating_mul(crate::script::MULTISIG_PUBKEYS_COUNT_MAX));
    count
}

fn script_p2sh_and_witness_sigop_cost(
    script_sig: &[u8],
    witness: &CheckedWitness,
    previous_script: &SpendableScript,
) -> usize {
    assert!(script_sig.len() <= BLOCK_BASE_SIZE_MAX);
    let cost = if crate::script::is_p2sh(previous_script) {
        let Some(redeem_script) = last_push_data(script_sig) else {
            return 0;
        };
        script_sigop_count(redeem_script, SigOpMode::Accurate)
            .saturating_mul(WITNESS_SCALE_FACTOR)
            .saturating_add(witness_v0_sigops(redeem_script, witness))
    } else {
        witness_v0_sigops(previous_script.as_slice(), witness)
    };
    assert!(cost <= BLOCK_WEIGHT_MAX.saturating_mul(crate::script::MULTISIG_PUBKEYS_COUNT_MAX));
    cost
}

fn witness_v0_sigops(script: &[u8], witness: &CheckedWitness) -> usize {
    assert!(script.len() <= BLOCK_BASE_SIZE_MAX);
    let sigops = match crate::script::witness_program(script) {
        Some(crate::script::WitnessProgram::KeyHash(_)) => 1,
        Some(crate::script::WitnessProgram::ScriptHash(_)) => {
            witness.last_item().map_or(0, |witness_script| {
                script_sigop_count(witness_script, SigOpMode::Accurate)
            })
        }
        Some(
            crate::script::WitnessProgram::WrongLength
            | crate::script::WitnessProgram::Taproot(_)
            | crate::script::WitnessProgram::Upgradable,
        )
        | None => 0,
    };
    assert!(sigops <= BLOCK_WEIGHT_MAX.saturating_mul(crate::script::MULTISIG_PUBKEYS_COUNT_MAX));
    sigops
}

pub(crate) fn last_push_data(mut script: &[u8]) -> Option<&[u8]> {
    assert!(script.len() <= BLOCK_BASE_SIZE_MAX);
    let mut last: &[u8] = &[];
    while !script.is_empty() {
        let length_before = script.len();
        let (opcode, data) = crate::script::next_op(&mut script)?;
        if opcode > crate::script::OP_16 {
            return None;
        }
        assert!(script.len() < length_before);
        last = data;
    }
    Some(last)
}

pub(crate) fn accurate_sigop_count(script: &[u8]) -> usize {
    script_sigop_count(script, SigOpMode::Accurate)
}

fn script_sigop_count(mut script: &[u8], mode: SigOpMode) -> usize {
    assert!(script.len() <= BLOCK_WEIGHT_MAX);
    let initial_length = script.len();
    let mut count: usize = 0;
    let mut last_opcode: Option<u8> = None;
    while !script.is_empty() {
        let length_before = script.len();
        let Some((opcode, _)) = crate::script::next_op(&mut script) else {
            break;
        };
        assert!(script.len() < length_before);
        match opcode {
            crate::script::OP_CHECKSIG | crate::script::OP_CHECKSIGVERIFY => {
                count = count.saturating_add(1);
            }
            crate::script::OP_CHECKMULTISIG | crate::script::OP_CHECKMULTISIGVERIFY => {
                let sigops = match (mode, last_opcode) {
                    (
                        SigOpMode::Accurate,
                        Some(previous_opcode @ crate::script::OP_1..=crate::script::OP_16),
                    ) => usize::from(previous_opcode - crate::script::OP_1_OFFSET),
                    _ => crate::script::MULTISIG_PUBKEYS_COUNT_MAX,
                };
                count = count.saturating_add(sigops);
            }
            _ => {}
        }
        last_opcode = Some(opcode);
    }
    assert!(count <= initial_length.saturating_mul(crate::script::MULTISIG_PUBKEYS_COUNT_MAX));
    count
}

impl Encode for Transaction {
    fn encode(&self, out: &mut Vec<u8>) {
        match &self.transfers {
            Transfers::NonEmpty { inputs, outputs } if self.has_witness() => {
                let inputs = inputs.as_slice();
                self.version.encode(out);
                WITNESS_MARKER.encode(out);
                WITNESS_FLAG.encode(out);
                write_vector(out, inputs);
                write_vector(out, outputs);
                for input in inputs {
                    input.witness.encode(out);
                }
                self.lock_time.encode(out);
            }
            Transfers::Empty | Transfers::WithoutInputs(_) | Transfers::NonEmpty { .. } => {
                self.encode_without_witness(out);
            }
        }
    }
}

impl Transaction {
    fn decode_with_span<'a>(
        input: &mut &'a [u8],
    ) -> Result<(Self, RawTransactionSpan<'a>), crate::serialize::Error> {
        let start = *input;
        let version = u32::decode(input)?;
        let inputs: Vec<TxIn> = read_vector(input)?;
        let (transfers, raw_transfers) = if let Some(inputs) = NonEmptyInputs::new(inputs) {
            let outputs = read_vector(input)?;
            (Transfers::NonEmpty { inputs, outputs }, None)
        } else {
            let flags = u8::decode(input)?;
            if flags == 0 {
                (Transfers::Empty, None)
            } else {
                let transfers_start = *input;
                let inputs: Vec<TxIn> = read_vector(input)?;
                let outputs: Vec<TxOut> = read_vector(input)?;
                let raw_transfers = &transfers_start[..transfers_start.len() - input.len()];
                if flags & WITNESS_FLAG == 0 {
                    return Err(crate::serialize::Error::TransactionFlags(flags));
                }
                let Some(mut inputs) = NonEmptyInputs::new(inputs) else {
                    return Err(crate::serialize::Error::SuperfluousWitness);
                };
                for transaction_input in &mut inputs.0 {
                    transaction_input.witness = Witness::decode(input)?;
                }
                if inputs
                    .0
                    .iter()
                    .all(|transaction_input| transaction_input.witness.is_empty())
                {
                    return Err(crate::serialize::Error::SuperfluousWitness);
                }
                if flags & !WITNESS_FLAG != 0 {
                    return Err(crate::serialize::Error::TransactionFlags(flags));
                }
                (Transfers::NonEmpty { inputs, outputs }, Some(raw_transfers))
            }
        };
        let lock_time = u32::decode(input)?;
        let raw = &start[..start.len() - input.len()];
        assert!(raw.len() >= Transaction::SIZE_MIN);
        let transaction = Self {
            version,
            transfers,
            lock_time,
        };
        let span = RawTransactionSpan {
            raw,
            transfers: raw_transfers,
        };
        Ok((transaction, span))
    }

    fn decode_without_witness_with_span<'a>(
        input: &mut &'a [u8],
    ) -> Result<(Self, RawTransactionSpan<'a>), crate::serialize::Error> {
        let start = *input;
        let version = u32::decode(input)?;
        let inputs: Vec<TxIn> = read_vector(input)?;
        let outputs: Vec<TxOut> = read_vector(input)?;
        let lock_time = u32::decode(input)?;
        let raw = &start[..start.len() - input.len()];
        assert!(raw.len() >= Transaction::SIZE_MIN);
        let transfers = match (NonEmptyInputs::new(inputs), NonEmptyOutputs::new(outputs)) {
            (Some(inputs), Some(outputs)) => Transfers::NonEmpty {
                inputs,
                outputs: outputs.0,
            },
            (Some(inputs), None) => Transfers::NonEmpty {
                inputs,
                outputs: Vec::new(),
            },
            (None, Some(outputs)) => Transfers::WithoutInputs(outputs),
            (None, None) => Transfers::Empty,
        };
        let transaction = Self {
            version,
            transfers,
            lock_time,
        };
        let span = RawTransactionSpan {
            raw,
            transfers: None,
        };
        assert_eq!(transaction.size_without_witness(), raw.len());
        assert_eq!(span.witness_bytes(), 0);
        Ok((transaction, span))
    }
}

impl Decode for Transaction {
    fn decode(input: &mut &[u8]) -> Result<Self, crate::serialize::Error> {
        Self::decode_with_span(input).map(|(transaction, _)| transaction)
    }
}

impl HashedTransaction {
    pub(crate) fn decode_without_witness(
        input: &mut &[u8],
    ) -> Result<Self, crate::serialize::Error> {
        let (transaction, span) = Transaction::decode_without_witness_with_span(input)?;
        let hashed = Self::from_span(transaction, span, span.txid());
        assert!(!hashed.has_witness());
        assert_eq!(hashed.txid(), hashed.wtxid());
        Ok(hashed)
    }
}

impl Decode for HashedTransaction {
    fn decode(input: &mut &[u8]) -> Result<Self, crate::serialize::Error> {
        let (transaction, span) = Transaction::decode_with_span(input)?;
        Ok(Self::from_span(transaction, span, span.txid()))
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct RawTransactionSpan<'a> {
    raw: &'a [u8],
    transfers: Option<&'a [u8]>,
}

impl<'a> RawTransactionSpan<'a> {
    pub(crate) fn raw(self) -> &'a [u8] {
        self.raw
    }

    pub(crate) fn size_without_witness(self) -> usize {
        assert!(self.raw.len() >= Transaction::SIZE_MIN);
        let size = match self.transfers {
            None => self.raw.len(),
            Some(transfers) => size_of::<u32>() + transfers.len() + size_of::<u32>(),
        };
        assert!(size >= Transaction::SIZE_MIN);
        assert!(size <= self.raw.len());
        size
    }

    pub(crate) fn witness_bytes(self) -> usize {
        let base = self.size_without_witness();
        let witness = self.raw.len() - base;
        assert!(matches!(witness, 0 | 4..));
        witness
    }

    pub(crate) fn has_witness(self) -> bool {
        self.transfers.is_some()
    }

    pub(crate) fn wtxid_if_witness(self) -> Option<bitcoin_hashes::sha256d::Hash> {
        assert!(self.raw.len() >= Transaction::SIZE_MIN);
        self.has_witness()
            .then(|| bitcoin_hashes::sha256d::Hash::hash(self.raw))
    }

    fn transfers_slice(self) -> &'a [u8] {
        assert!(self.raw.len() >= Transaction::SIZE_MIN);
        match self.transfers {
            Some(transfers) => transfers,
            None => &self.raw[size_of::<u32>()..self.raw.len() - size_of::<u32>()],
        }
    }

    fn witness_slice(self) -> Option<&'a [u8]> {
        let transfers = self.transfers?;
        let witness_start = size_of::<u32>() + size_of::<u8>() + size_of::<u8>() + transfers.len();
        let witness_end = self.raw.len() - size_of::<u32>();
        assert!(witness_start <= witness_end);
        Some(&self.raw[witness_start..witness_end])
    }

    fn lock_time(self) -> LockTime {
        let mut lock_time_bytes = &self.raw[self.raw.len() - size_of::<u32>()..];
        let lock_time = u32::decode(&mut lock_time_bytes)
            .expect("validated raw transaction span has lock time");
        assert!(lock_time_bytes.is_empty());
        LockTime::from_u32(lock_time)
    }

    pub(crate) fn is_coinbase(self) -> bool {
        let mut input = self.transfers_slice();
        let input_count = crate::serialize::read_compact_size(&mut input)
            .expect("validated raw transaction span has input count");
        if input_count != 1 {
            return false;
        }
        OutPoint::decode(&mut input)
            .expect("validated raw transaction span has first input")
            .is_null()
    }

    pub(crate) fn coinbase_witness_reserved_value(self) -> Option<[u8; 32]> {
        assert!(self.is_coinbase());
        let mut witness = self.witness_slice()?;
        let count = crate::serialize::read_compact_size(&mut witness)
            .expect("validated raw transaction span has witness count");
        if count != 1 {
            return None;
        }
        let item = crate::serialize::read_bytes(&mut witness)
            .expect("validated raw transaction span has witness item");
        assert!(witness.is_empty());
        <[u8; 32]>::try_from(item).ok()
    }

    pub(crate) fn last_matching_output_script<T>(
        self,
        mut f: impl FnMut(&'a [u8]) -> Option<T>,
    ) -> Option<T> {
        let mut input = self.transfers_slice();
        let input_count = crate::serialize::read_compact_size(&mut input)
            .expect("validated raw transaction span has input count");
        scan_inputs(&mut input, input_count, |_| {})
            .expect("validated raw transaction span has valid inputs");
        let output_count = crate::serialize::read_compact_size(&mut input)
            .expect("validated raw transaction span has output count");
        let mut matched = None;
        scan_outputs(&mut input, output_count, |_, script_pubkey| {
            if let Some(value) = f(script_pubkey) {
                matched = Some(value);
            }
        })
        .expect("validated raw transaction span has valid outputs");
        assert!(input.is_empty());
        matched
    }

    pub(crate) fn decode_checked_coinbase(
        self,
        txid: bitcoin_hashes::sha256d::Hash,
    ) -> Result<CheckedCoinbase, TransactionError> {
        assert!(self.is_coinbase());
        assert!(self.size_without_witness() <= BLOCK_BASE_SIZE_MAX);
        let mut input = self.transfers_slice();
        let input_count = crate::serialize::read_compact_size(&mut input)
            .expect("validated raw transaction span has input count");
        assert_eq!(input_count, 1);
        let previous_output = OutPoint::decode(&mut input)
            .expect("validated raw transaction span has coinbase outpoint");
        assert!(previous_output.is_null());
        let script_sig = crate::serialize::read_bytes(&mut input)
            .expect("validated raw transaction span has coinbase scriptSig");
        let sequence =
            u32::decode(&mut input).expect("validated raw transaction span has coinbase sequence");
        let mut sigops = script_sigop_count(script_sig, SigOpMode::Legacy);
        let (outputs, value_out) = decode_checked_outputs(&mut input, &mut sigops)?;
        if !(COINBASE_SCRIPT_SIZE_MIN..=COINBASE_SCRIPT_SIZE_MAX).contains(&script_sig.len()) {
            return Err(TransactionError::CoinbaseScriptSize);
        }
        Ok(CheckedCoinbase {
            script_sig: script_sig.to_vec(),
            outputs,
            txid,
            value_out,
            legacy_sigop_count: sigops,
            lock_time: self.lock_time(),
            sequence,
        })
    }

    pub(crate) fn decode_checked_regular(
        self,
        txid: bitcoin_hashes::sha256d::Hash,
        seen: &mut std::collections::HashSet<OutPoint>,
    ) -> Result<CheckedRegularTransaction, TransactionError> {
        assert!(!self.is_coinbase());
        let size_without_witness = self.size_without_witness();
        assert!(size_without_witness <= BLOCK_BASE_SIZE_MAX);
        let witness_bytes = self.witness_bytes();
        let mut input = self.transfers_slice();
        let input_count = crate::serialize::read_compact_size(&mut input)
            .expect("validated raw transaction span has input count");
        if input_count == 0 {
            return Err(TransactionError::InputsEmpty);
        }
        let mut sigops: usize = 0;
        let weight = size_without_witness * WITNESS_SCALE_FACTOR + witness_bytes;
        let regular_inputs = if weight <= BLOCK_WEIGHT_MAX {
            self.decode_regular_inputs(&mut input, input_count, &mut sigops)
        } else {
            None
        };
        let Some((first_input, rest_inputs)) = regular_inputs else {
            return self
                .decode_transaction()
                .into_checked_regular_with_txid_and_seen(
                    txid,
                    size_without_witness,
                    witness_bytes,
                    seen,
                );
        };
        let (outputs, value_out) = decode_checked_outputs(&mut input, &mut sigops)?;
        match rest_inputs.as_slice() {
            [] => {}
            [second] => {
                if first_input.previous_output == second.previous_output {
                    return Err(TransactionError::DuplicateInputs);
                }
            }
            _ => {
                seen.clear();
                seen.insert(first_input.previous_output.outpoint());
                for regular_input in &rest_inputs {
                    if !seen.insert(regular_input.previous_output.outpoint()) {
                        return Err(TransactionError::DuplicateInputs);
                    }
                }
                assert_eq!(seen.len(), input_count);
            }
        }
        let mut version_bytes = self.raw;
        let version =
            u32::decode(&mut version_bytes).expect("validated raw transaction span has version");
        Ok(CheckedRegularTransaction {
            version,
            first_input,
            rest_inputs,
            outputs,
            txid,
            value_out,
            legacy_sigop_count: sigops,
            lock_time: self.lock_time(),
        })
    }

    fn decode_regular_inputs(
        self,
        input: &mut &[u8],
        input_count: usize,
        sigops: &mut usize,
    ) -> Option<(RegularTxIn, Vec<RegularTxIn>)> {
        assert!(input_count >= 1);
        assert!(input_count <= TX_INPUTS_COUNT_MAX);
        let mut witness_input = self.witness_slice();
        let mut decode_one = || -> Option<RegularTxIn> {
            let previous_output = NonNullOutPoint::new(
                OutPoint::decode(input).expect("validated raw transaction span has input outpoint"),
            )?;
            let script_sig = crate::serialize::read_bytes(input)
                .expect("validated raw transaction span has input scriptSig");
            *sigops = sigops.saturating_add(script_sigop_count(script_sig, SigOpMode::Legacy));
            let sequence =
                u32::decode(input).expect("validated raw transaction span has input sequence");
            let witness = match &mut witness_input {
                Some(witness_input) => CheckedWitness::from_bounded(
                    Witness::decode(witness_input)
                        .expect("validated raw transaction span has witness"),
                ),
                None => CheckedWitness::default(),
            };
            Some(RegularTxIn {
                previous_output,
                script_sig: script_sig.to_vec(),
                sequence,
                witness,
            })
        };
        let first = decode_one()?;
        let mut rest = Vec::with_capacity(input_count - 1);
        for _ in 1..input_count {
            rest.push(decode_one()?);
        }
        assert!(witness_input.is_none_or(<[u8]>::is_empty));
        Some((first, rest))
    }

    pub(crate) fn txid(self) -> bitcoin_hashes::sha256d::Hash {
        #[cfg(test)]
        TXID_HASHES.set(TXID_HASHES.get() + 1);
        assert!(self.raw.len() >= Transaction::SIZE_MIN);
        match self.transfers {
            None => bitcoin_hashes::sha256d::Hash::hash(self.raw),
            Some(transfers) => {
                let version = &self.raw[..size_of::<u32>()];
                let lock_time = &self.raw[self.raw.len() - size_of::<u32>()..];
                let mut engine = bitcoin_hashes::sha256d::Hash::engine();
                engine.input(version);
                engine.input(transfers);
                engine.input(lock_time);
                assert_eq!(
                    engine.n_bytes_hashed(),
                    u64::try_from(self.size_without_witness())
                        .expect("transaction size fits in u64")
                );
                bitcoin_hashes::sha256d::Hash::from_engine(engine)
            }
        }
    }

    pub(crate) fn identify(self) -> IdentifiedRawTransaction<'a> {
        IdentifiedRawTransaction {
            raw: self.raw,
            txid: self.txid(),
        }
    }

    pub(crate) fn decode_transaction(self) -> Transaction {
        let mut input = self.raw;
        let transaction =
            Transaction::decode(&mut input).expect("validated raw transaction span decodes");
        assert!(input.is_empty());
        debug_assert_eq!(
            transaction.size_without_witness(),
            self.size_without_witness()
        );
        transaction
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct IdentifiedRawTransaction<'a> {
    raw: &'a [u8],
    txid: bitcoin_hashes::sha256d::Hash,
}

impl<'a> IdentifiedRawTransaction<'a> {
    pub(crate) fn raw(self) -> &'a [u8] {
        self.raw
    }

    pub(crate) fn txid(self) -> bitcoin_hashes::sha256d::Hash {
        self.txid
    }

    pub(crate) fn decode(self) -> HashedTransaction {
        let mut input = self.raw;
        let (transaction, span) = Transaction::decode_with_span(&mut input)
            .expect("validated raw transaction span decodes");
        assert!(input.is_empty());
        HashedTransaction::from_span(transaction, span, self.txid)
    }
}

fn decode_checked_outputs(
    input: &mut &[u8],
    sigops: &mut usize,
) -> Result<(CheckedOutputs, Amount), TransactionError> {
    let output_count = crate::serialize::read_compact_size(input)
        .expect("validated raw transaction span has output count");
    if output_count == 0 {
        return Err(TransactionError::OutputsEmpty);
    }
    assert!(output_count <= TX_OUTPUTS_COUNT_MAX);
    let mut total = Amount::ZERO;
    let mut decode_one = || -> Result<CheckedOutput, TransactionError> {
        let raw_value =
            i64::decode(input).expect("validated raw transaction span has output value");
        let script_pubkey = crate::serialize::read_bytes(input)
            .expect("validated raw transaction span has output script");
        *sigops = sigops.saturating_add(script_sigop_count(script_pubkey, SigOpMode::Legacy));
        let value = Amount::from_satoshis(raw_value)?;
        total = total
            .checked_add(value)
            .ok_or(TransactionError::OutputsTotalTooLarge)?;
        Ok(match SpendableScript::from_slice(script_pubkey) {
            Some(script_pubkey) => CheckedOutput::Spendable(SpendableOutput {
                value,
                script_pubkey,
            }),
            None => CheckedOutput::Unspendable(UnspendableOutput {
                value,
                script_pubkey: UnspendableScript(script_pubkey.to_vec()),
            }),
        })
    };
    let first = decode_one()?;
    let mut rest = Vec::with_capacity(output_count - 1);
    for _ in 1..output_count {
        rest.push(decode_one()?);
    }
    assert!(input.is_empty());
    assert!(*sigops <= TX_LEGACY_SIGOPS_MAX);
    Ok((CheckedOutputs { first, rest }, total))
}

fn skip_fixed(input: &mut &[u8], size: usize) -> Result<(), crate::serialize::Error> {
    *input = input
        .get(size..)
        .ok_or(crate::serialize::Error::UnexpectedEnd)?;
    Ok(())
}

fn scan_inputs(
    input: &mut &[u8],
    count: usize,
    mut on_input: impl FnMut(OutPoint),
) -> Result<(), crate::serialize::Error> {
    for _ in 0..count {
        let start = input.len();
        let previous_output = OutPoint::decode(input)?;
        crate::serialize::read_bytes(input)?;
        skip_fixed(input, size_of::<u32>())?;
        assert!(start - input.len() >= TxIn::SIZE_MIN);
        on_input(previous_output);
    }
    Ok(())
}

fn scan_outputs<'a>(
    input: &mut &'a [u8],
    count: usize,
    mut on_output: impl FnMut(i64, &'a [u8]),
) -> Result<(), crate::serialize::Error> {
    for _ in 0..count {
        let start = input.len();
        let value = i64::decode(input)?;
        let script_pubkey = crate::serialize::read_bytes(input)?;
        assert!(start - input.len() >= TxOut::SIZE_MIN);
        on_output(value, script_pubkey);
    }
    Ok(())
}

fn skip_witness_stack(input: &mut &[u8]) -> Result<bool, crate::serialize::Error> {
    let count = crate::serialize::read_compact_size(input)?;
    for _ in 0..count {
        crate::serialize::read_bytes(input)?;
    }
    Ok(count > 0)
}

pub(crate) fn scan_raw_with_inputs_and_output_values<'a>(
    input: &mut &'a [u8],
    on_input: impl FnMut(OutPoint),
    on_output: impl FnMut(i64, &'a [u8]),
) -> Result<RawTransactionSpan<'a>, crate::serialize::Error> {
    let start = *input;
    skip_fixed(input, size_of::<u32>())?;
    let input_count = crate::serialize::read_compact_size(input)?;
    let transfers = if input_count > 0 {
        scan_inputs(input, input_count, on_input)?;
        let output_count = crate::serialize::read_compact_size(input)?;
        scan_outputs(input, output_count, on_output)?;
        None
    } else {
        let flags = u8::decode(input)?;
        if flags == 0 {
            None
        } else {
            let transfers_start = *input;
            let witness_input_count = crate::serialize::read_compact_size(input)?;
            scan_inputs(input, witness_input_count, on_input)?;
            let output_count = crate::serialize::read_compact_size(input)?;
            scan_outputs(input, output_count, on_output)?;
            let transfers = &transfers_start[..transfers_start.len() - input.len()];
            if flags & WITNESS_FLAG == 0 {
                return Err(crate::serialize::Error::TransactionFlags(flags));
            }
            if witness_input_count == 0 {
                return Err(crate::serialize::Error::SuperfluousWitness);
            }
            let mut has_witness = false;
            for _ in 0..witness_input_count {
                if skip_witness_stack(input)? {
                    has_witness = true;
                }
            }
            if !has_witness {
                return Err(crate::serialize::Error::SuperfluousWitness);
            }
            if flags & !WITNESS_FLAG != 0 {
                return Err(crate::serialize::Error::TransactionFlags(flags));
            }
            Some(transfers)
        }
    };
    skip_fixed(input, size_of::<u32>())?;
    let raw = &start[..start.len() - input.len()];
    assert!(raw.len() >= Transaction::SIZE_MIN);
    Ok(RawTransactionSpan { raw, transfers })
}

pub(crate) fn scan_raw_with_inputs_and_outputs<'a>(
    input: &mut &'a [u8],
    on_input: impl FnMut(OutPoint),
    mut on_output: impl FnMut(&'a [u8]),
) -> Result<RawTransactionSpan<'a>, crate::serialize::Error> {
    scan_raw_with_inputs_and_output_values(input, on_input, |_, script_pubkey| {
        on_output(script_pubkey);
    })
}

pub(crate) fn scan_raw<'a>(
    input: &mut &'a [u8],
) -> Result<RawTransactionSpan<'a>, crate::serialize::Error> {
    scan_raw_with_inputs_and_outputs(input, |_| {}, |_| {})
}

pub(crate) trait SizeMin {
    const SIZE_MIN: usize;
}

impl SizeMin for TxIn {
    const SIZE_MIN: usize = 32 + 4 + 1 + 4;
}

impl SizeMin for TxOut {
    const SIZE_MIN: usize = 8 + 1;
}

impl SizeMin for Transaction {
    const SIZE_MIN: usize = 4 + 1 + 1 + 4;
}

pub(crate) fn write_vector<T: Encode>(out: &mut Vec<u8>, items: &[T]) {
    crate::serialize::write_compact_size(out, items.len());
    for item in items {
        item.encode(out);
    }
}

pub(crate) fn read_item<T: Decode + SizeMin>(
    input: &mut &[u8],
) -> Result<T, crate::serialize::Error> {
    let length = input.len();
    let item = T::decode(input)?;
    assert!(length - input.len() >= T::SIZE_MIN);
    Ok(item)
}

pub(crate) fn read_items<T: Decode + SizeMin>(
    input: &mut &[u8],
    count: usize,
) -> Result<Vec<T>, crate::serialize::Error> {
    let mut items = Vec::with_capacity(count.min(input.len() / T::SIZE_MIN));
    for _ in 0..count {
        items.push(read_item(input)?);
    }
    Ok(items)
}

pub(crate) fn read_vector<T: Decode + SizeMin>(
    input: &mut &[u8],
) -> Result<Vec<T>, crate::serialize::Error> {
    let count = crate::serialize::read_compact_size(input)?;
    read_items(input, count)
}

#[cfg(test)]
mod tests {
    use crate::serialize::{Decode, Encode};

    fn decode(bytes: &[u8]) -> Result<super::Transaction, crate::serialize::Error> {
        let mut input = bytes;
        let transaction = super::Transaction::decode(&mut input);
        assert!(transaction.is_err() || input.is_empty());
        transaction
    }

    fn spend(witness_flags: u8, witness: &[u8]) -> Vec<u8> {
        let mut bytes = vec![0x02, 0x00, 0x00, 0x00, 0x00, witness_flags, 0x01];
        bytes.extend_from_slice(&[0xaa; 32]);
        bytes.extend_from_slice(&[0x00, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff]);
        bytes.extend_from_slice(&[0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]);
        bytes.extend_from_slice(witness);
        bytes.extend_from_slice(&[0x00, 0x00, 0x00, 0x00]);
        bytes
    }

    #[test]
    fn witness_spend_round_trips_and_keeps_its_txid_without_the_witness() {
        let bytes = spend(0x01, &[0x02, 0x01, 0xbb, 0x00]);
        let transaction = decode(&bytes).unwrap();
        let mut encoded = Vec::new();
        transaction.encode(&mut encoded);
        assert_eq!(encoded, bytes);

        assert!(transaction.has_witness());
        let mut without = Vec::new();
        transaction.encode_without_witness(&mut without);
        assert_eq!(transaction.size_without_witness(), bytes.len() - 6);
        assert_eq!(
            [
                &bytes[..4],
                &bytes[6..bytes.len() - 8],
                &bytes[bytes.len() - 4..]
            ]
            .concat(),
            without
        );
        assert_eq!(
            transaction.txid(),
            bitcoin_hashes::sha256d::Hash::hash(&without)
        );
        assert_eq!(
            transaction.wtxid(),
            bitcoin_hashes::sha256d::Hash::hash(&bytes)
        );
    }

    #[test]
    fn witness_flag_with_only_empty_stacks_is_superfluous() {
        assert_eq!(
            decode(&spend(0x01, &[0x00])),
            Err(crate::serialize::Error::SuperfluousWitness)
        );
        let no_inputs_witness = [0x02, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00];
        assert_eq!(
            decode(&no_inputs_witness),
            Err(crate::serialize::Error::SuperfluousWitness)
        );
    }

    #[test]
    fn unknown_flags_are_refused_after_the_witness() {
        assert_eq!(
            decode(&spend(0x02, &[])),
            Err(crate::serialize::Error::TransactionFlags(0x02))
        );
        assert_eq!(
            decode(&spend(0x03, &[0x01, 0x00])),
            Err(crate::serialize::Error::TransactionFlags(0x03))
        );
        assert_eq!(
            decode(&spend(0x03, &[0x00])),
            Err(crate::serialize::Error::SuperfluousWitness)
        );
    }

    #[test]
    fn outputs_need_an_input() {
        let output = super::TxOut {
            value: 0,
            script_pubkey: Vec::new(),
        };
        assert_eq!(
            super::Transaction::new(1, Vec::new(), vec![output], 0),
            None
        );
        assert_eq!(
            super::Transaction::new(1, Vec::new(), Vec::new(), 0),
            Some(super::Transaction {
                version: 1,
                transfers: super::Transfers::Empty,
                lock_time: 0,
            })
        );
    }

    #[test]
    fn no_inputs_and_zero_flags_is_a_transaction_with_no_outputs() {
        let bytes = [0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x05, 0x00, 0x00, 0x00];
        let transaction = decode(&bytes).unwrap();
        assert!(transaction.inputs().is_empty());
        assert!(transaction.outputs().is_empty());
        assert_eq!(transaction.lock_time(), super::LockTime::from_u32(5));
    }

    #[test]
    fn decode_without_witness_handles_zero_input_nonempty_outputs_and_rejects_segwit() {
        let no_input_one_output = [
            0x02, 0x00, 0x00, 0x00, 0x00, 0x01, 0xe8, 0x03, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x07, 0x00, 0x00, 0x00,
        ];
        assert!(decode(&no_input_one_output).is_err());
        let mut cursor = &no_input_one_output[..];
        let hashed = super::HashedTransaction::decode_without_witness(&mut cursor).unwrap();
        assert!(cursor.is_empty());
        assert_eq!(hashed.transaction().version(), 2);
        assert!(hashed.transaction().inputs().is_empty());
        assert_eq!(hashed.transaction().outputs().len(), 1);
        assert_eq!(hashed.transaction().outputs()[0].value, 1_000);
        assert_eq!(
            hashed.transaction().lock_time(),
            super::LockTime::from_u32(7)
        );
        assert_eq!(hashed.size_without_witness(), no_input_one_output.len());
        assert_eq!(hashed.witness_bytes(), 0);
        assert_eq!(hashed.txid(), hashed.wtxid());
        let mut reencoded = Vec::new();
        hashed.transaction().encode_without_witness(&mut reencoded);
        assert_eq!(reencoded, no_input_one_output);

        let mut witness_tx = super::Transaction::new(
            2,
            vec![super::TxIn {
                previous_output: super::OutPoint {
                    txid: bitcoin_hashes::sha256d::Hash::from_byte_array([1; 32]),
                    vout: 0,
                },
                script_sig: Vec::new(),
                sequence: 0xffff_ffff,
                witness: super::Witness::decode(&mut &[0x01, 0x02, 0xaa, 0xbb][..]).unwrap(),
            }],
            vec![super::TxOut {
                value: 5_000,
                script_pubkey: vec![0x51],
            }],
            0,
        )
        .unwrap();
        let mut raw_witness = Vec::new();
        witness_tx.encode(&mut raw_witness);
        let mut witness_cursor = &raw_witness[..];
        assert!(super::HashedTransaction::decode(&mut witness_cursor).is_ok());
        assert!(witness_cursor.is_empty());
        let mut non_witness_cursor = &raw_witness[..];
        let parsed = super::HashedTransaction::decode_without_witness(&mut non_witness_cursor);
        assert!(parsed.is_err() || !non_witness_cursor.is_empty());

        witness_tx = super::Transaction::new(
            2,
            vec![super::TxIn {
                previous_output: super::OutPoint {
                    txid: bitcoin_hashes::sha256d::Hash::from_byte_array([2; 32]),
                    vout: 1,
                },
                script_sig: vec![0x51],
                sequence: 0xffff_ffff,
                witness: super::Witness::default(),
            }],
            vec![super::TxOut {
                value: 2_500,
                script_pubkey: vec![0x6a],
            }],
            10,
        )
        .unwrap();
        let mut raw_legacy = Vec::new();
        witness_tx.encode(&mut raw_legacy);
        let mut legacy_cursor = &raw_legacy[..];
        let legacy = super::HashedTransaction::decode_without_witness(&mut legacy_cursor).unwrap();
        assert!(legacy_cursor.is_empty());
        assert_eq!(legacy.transaction().inputs().len(), 1);
        assert_eq!(legacy.transaction().outputs().len(), 1);
    }

    fn smallest<T>(item: T)
    where
        T: Decode + Encode + super::SizeMin + PartialEq + std::fmt::Debug,
    {
        let mut bytes = vec![0x01];
        item.encode(&mut bytes);
        assert_eq!(bytes.len(), 1 + T::SIZE_MIN);
        assert_eq!(super::read_vector(&mut &bytes[..]), Ok(vec![item]));
    }

    #[test]
    fn size_min_is_the_size_of_the_smallest_item() {
        smallest(super::TxIn {
            previous_output: super::OutPoint {
                txid: bitcoin_hashes::sha256d::Hash::from_byte_array([0; 32]),
                vout: 0,
            },
            script_sig: Vec::new(),
            sequence: 0,
            witness: super::Witness::default(),
        });
        smallest(super::TxOut {
            value: 0,
            script_pubkey: Vec::new(),
        });
        smallest(super::Transaction {
            version: 1,
            transfers: super::Transfers::Empty,
            lock_time: 0,
        });
    }

    #[test]
    fn witness_stack_needs_every_item() {
        assert_eq!(
            super::Witness::decode(&mut &[0x02, 0x01, 0xbb][..]),
            Err(crate::serialize::Error::UnexpectedEnd)
        );
    }

    #[test]
    fn reserved_value_is_one_item_of_32_bytes() {
        let witness = |bytes: &[u8]| super::Witness::decode(&mut &bytes[..]).unwrap();
        let one = [&[0x01, 0x20][..], &[0xcc; 32]].concat();
        assert_eq!(witness(&one).reserved_value(), Some([0xcc; 32]));

        assert_eq!(super::Witness::default().reserved_value(), None);
        let short = [&[0x01, 0x1f][..], &[0xcc; 31]].concat();
        assert_eq!(witness(&short).reserved_value(), None);
        let two = [&[0x02, 0x20][..], &[0xcc; 32], &[0x00]].concat();
        assert_eq!(witness(&two).reserved_value(), None);
    }

    #[test]
    fn coinbase_input_is_the_one_null_outpoint() {
        let null = super::OutPoint {
            txid: bitcoin_hashes::sha256d::Hash::from_byte_array([0; 32]),
            vout: u32::MAX,
        };
        let input = |previous_output| super::TxIn {
            previous_output,
            script_sig: Vec::new(),
            sequence: 0,
            witness: super::Witness::default(),
        };
        let transaction = |inputs| super::Transaction::new(1, inputs, Vec::new(), 0).unwrap();

        assert!(transaction(Vec::new()).coinbase_input().is_none());
        assert!(transaction(vec![input(null)]).coinbase_input().is_some());
        assert!(
            transaction(vec![input(null), input(null)])
                .coinbase_input()
                .is_none()
        );
        let vout_zero = super::OutPoint { vout: 0, ..null };
        assert!(
            transaction(vec![input(vout_zero)])
                .coinbase_input()
                .is_none()
        );
        let txid_one = super::OutPoint {
            txid: bitcoin_hashes::sha256d::Hash::from_byte_array([1; 32]),
            ..null
        };
        assert!(
            transaction(vec![input(txid_one)])
                .coinbase_input()
                .is_none()
        );
    }

    fn outpoint(byte: u8, vout: u32) -> super::OutPoint {
        super::OutPoint {
            txid: bitcoin_hashes::sha256d::Hash::from_byte_array([byte; 32]),
            vout,
        }
    }

    fn tx_in(previous_output: super::OutPoint, script_sig: Vec<u8>, sequence: u32) -> super::TxIn {
        super::TxIn {
            previous_output,
            script_sig,
            sequence,
            witness: super::Witness::default(),
        }
    }

    fn tx_out(value: i64, script_pubkey: Vec<u8>) -> super::TxOut {
        super::TxOut {
            value,
            script_pubkey,
        }
    }

    fn transaction(
        inputs: Vec<super::TxIn>,
        outputs: Vec<super::TxOut>,
        lock_time: u32,
    ) -> super::Transaction {
        super::Transaction::new(1, inputs, outputs, lock_time).unwrap()
    }

    fn valid_spend() -> super::Transaction {
        transaction(
            vec![tx_in(outpoint(1, 0), Vec::new(), super::SEQUENCE_FINAL)],
            vec![tx_out(0, Vec::new())],
            0,
        )
    }

    fn valid_coinbase(script_sig: Vec<u8>) -> super::Transaction {
        transaction(
            vec![tx_in(
                outpoint(0, u32::MAX),
                script_sig,
                super::SEQUENCE_FINAL,
            )],
            vec![tx_out(0, Vec::new())],
            0,
        )
    }

    #[test]
    fn check_transaction_enforces_core_rules() {
        let check = |tx: &super::Transaction| tx.check().map(|_| ());
        let check_with_seen = |tx: &super::Transaction, seen: &mut _| {
            tx.clone().into_checked_with_seen(seen).map(|_| ())
        };

        assert_eq!(check(&valid_spend()), Ok(()));
        assert_eq!(check(&valid_coinbase(vec![0; 2])), Ok(()));
        assert_eq!(check(&valid_coinbase(vec![0; 100])), Ok(()));

        assert_eq!(
            check(&transaction(Vec::new(), Vec::new(), 0)),
            Err(super::TransactionError::InputsEmpty)
        );
        assert_eq!(
            check(&transaction(
                vec![tx_in(outpoint(1, 0), Vec::new(), super::SEQUENCE_FINAL)],
                Vec::new(),
                0
            )),
            Err(super::TransactionError::OutputsEmpty)
        );

        let at_limit = transaction_at_base_size_limit();
        assert_eq!(at_limit.size_without_witness(), super::BLOCK_BASE_SIZE_MAX);
        assert_eq!(check(&at_limit), Ok(()));
        let oversize = transaction(
            vec![tx_in(outpoint(1, 0), Vec::new(), super::SEQUENCE_FINAL)],
            vec![tx_out(0, vec![0; super::BLOCK_BASE_SIZE_MAX - 63])],
            0,
        );
        assert_eq!(
            oversize.size_without_witness(),
            super::BLOCK_BASE_SIZE_MAX + 1
        );
        assert_eq!(
            check(&oversize),
            Err(super::TransactionError::BaseSizeTooLarge)
        );

        assert_eq!(
            check(&transaction(
                vec![tx_in(outpoint(1, 0), Vec::new(), super::SEQUENCE_FINAL)],
                vec![tx_out(-1, Vec::new())],
                0
            )),
            Err(super::TransactionError::OutputNegative)
        );
        assert_eq!(
            check(&transaction(
                vec![tx_in(outpoint(1, 0), Vec::new(), super::SEQUENCE_FINAL)],
                vec![tx_out(super::MONEY_MAX, Vec::new())],
                0
            )),
            Ok(())
        );
        assert_eq!(
            check(&transaction(
                vec![tx_in(outpoint(1, 0), Vec::new(), super::SEQUENCE_FINAL)],
                vec![tx_out(super::MONEY_MAX + 1, Vec::new())],
                0
            )),
            Err(super::TransactionError::OutputTooLarge)
        );
        assert_eq!(
            check(&transaction(
                vec![tx_in(outpoint(1, 0), Vec::new(), super::SEQUENCE_FINAL)],
                vec![tx_out(super::MONEY_MAX, Vec::new()), tx_out(0, Vec::new())],
                0
            )),
            Ok(())
        );
        assert_eq!(
            check(&transaction(
                vec![tx_in(outpoint(1, 0), Vec::new(), super::SEQUENCE_FINAL)],
                vec![tx_out(super::MONEY_MAX, Vec::new()), tx_out(1, Vec::new())],
                0
            )),
            Err(super::TransactionError::OutputsTotalTooLarge)
        );

        let mut seen = std::collections::HashSet::new();
        assert_eq!(check_with_seen(&valid_spend(), &mut seen), Ok(()));
        assert_eq!(seen.capacity(), 0);
        assert_eq!(
            check_with_seen(
                &transaction(
                    vec![
                        tx_in(outpoint(1, 0), Vec::new(), 0),
                        tx_in(outpoint(1, 1), Vec::new(), 0),
                    ],
                    vec![tx_out(0, Vec::new())],
                    0
                ),
                &mut seen
            ),
            Ok(())
        );
        assert_eq!(seen.capacity(), 0);
        assert_eq!(
            check_with_seen(
                &transaction(
                    vec![
                        tx_in(outpoint(1, 0), Vec::new(), 0),
                        tx_in(outpoint(1, 0), Vec::new(), 0),
                    ],
                    vec![tx_out(0, Vec::new())],
                    0
                ),
                &mut seen
            ),
            Err(super::TransactionError::DuplicateInputs)
        );
        assert_eq!(seen.capacity(), 0);

        let three_distinct = transaction(
            vec![
                tx_in(outpoint(1, 0), Vec::new(), 0),
                tx_in(outpoint(1, 1), Vec::new(), 0),
                tx_in(outpoint(1, 2), Vec::new(), 0),
            ],
            vec![tx_out(0, Vec::new())],
            0,
        );
        assert_eq!(check_with_seen(&three_distinct, &mut seen), Ok(()));
        assert_eq!(check_with_seen(&three_distinct, &mut seen), Ok(()));
        assert_eq!(
            check_with_seen(
                &transaction(
                    vec![
                        tx_in(outpoint(1, 0), Vec::new(), 0),
                        tx_in(outpoint(1, 1), Vec::new(), 0),
                        tx_in(outpoint(1, 0), Vec::new(), 0),
                    ],
                    vec![tx_out(0, Vec::new())],
                    0
                ),
                &mut seen
            ),
            Err(super::TransactionError::DuplicateInputs)
        );

        assert_eq!(
            check(&valid_coinbase(vec![0; 1])),
            Err(super::TransactionError::CoinbaseScriptSize)
        );
        assert_eq!(
            check(&valid_coinbase(vec![0; 101])),
            Err(super::TransactionError::CoinbaseScriptSize)
        );
        assert_eq!(
            check(&transaction(
                vec![
                    tx_in(outpoint(1, 0), Vec::new(), 0),
                    tx_in(outpoint(0, u32::MAX), Vec::new(), 0),
                ],
                vec![tx_out(0, Vec::new())],
                0
            )),
            Err(super::TransactionError::NullOutPoint)
        );
    }

    #[test]
    fn is_final_checks_lock_time_and_sequences() {
        let with = |lock_time, sequences: &[u32]| {
            transaction(
                sequences
                    .iter()
                    .enumerate()
                    .map(|(index, &sequence)| {
                        tx_in(
                            outpoint(1, u32::try_from(index).unwrap()),
                            Vec::new(),
                            sequence,
                        )
                    })
                    .collect(),
                vec![tx_out(0, Vec::new())],
                lock_time,
            )
        };
        assert_eq!(with(0, &[0]).lock_time(), super::LockTime::from_u32(0));
        assert_eq!(
            with(super::LOCK_TIME_THRESHOLD - 1, &[0]).lock_time(),
            super::LockTime::from_u32(super::LOCK_TIME_THRESHOLD - 1)
        );
        assert_eq!(
            with(super::LOCK_TIME_THRESHOLD, &[0]).lock_time(),
            super::LockTime::from_u32(super::LOCK_TIME_THRESHOLD)
        );
        assert!(with(0, &[0]).check().unwrap().is_final(0, 0));
        assert!(with(99, &[0]).check().unwrap().is_final(100, 0));
        assert!(!with(100, &[0]).check().unwrap().is_final(100, 0));
        assert!(
            with(100, &[super::SEQUENCE_FINAL])
                .check()
                .unwrap()
                .is_final(100, 0)
        );
        assert!(
            !with(100, &[super::SEQUENCE_FINAL, super::SEQUENCE_FINAL - 1])
                .check()
                .unwrap()
                .is_final(100, 0)
        );
        assert!(
            with(super::LOCK_TIME_THRESHOLD - 1, &[0])
                .check()
                .unwrap()
                .is_final(500_000_000, 0)
        );
        assert!(
            !with(super::LOCK_TIME_THRESHOLD - 1, &[0])
                .check()
                .unwrap()
                .is_final(499_999_999, 600_000_000)
        );
        assert!(
            with(super::LOCK_TIME_THRESHOLD, &[0])
                .check()
                .unwrap()
                .is_final(0, 500_000_001)
        );
        assert!(
            !with(super::LOCK_TIME_THRESHOLD, &[0])
                .check()
                .unwrap()
                .is_final(600_000_000, 500_000_000)
        );
        assert!(
            with(
                super::LOCK_TIME_THRESHOLD,
                &[super::SEQUENCE_FINAL, super::SEQUENCE_FINAL]
            )
            .check()
            .unwrap()
            .is_final(0, 500_000_000)
        );
        let coinbase_with = |lock_time: u32, sequence: u32| {
            transaction(
                vec![tx_in(outpoint(0, u32::MAX), vec![0x51, 0x00], sequence)],
                vec![tx_out(0, Vec::new())],
                lock_time,
            )
        };
        assert!(coinbase_with(0, 0).check().unwrap().is_final(0, 0));
        assert!(coinbase_with(99, 0).check().unwrap().is_final(100, 0));
        assert!(!coinbase_with(100, 0).check().unwrap().is_final(100, 0));
        assert!(
            coinbase_with(100, super::SEQUENCE_FINAL)
                .check()
                .unwrap()
                .is_final(100, 0)
        );
    }

    #[test]
    fn legacy_sigop_count_matches_core_inaccurate_script_scan() {
        let count = |script: &[u8]| super::script_sigop_count(script, super::SigOpMode::Legacy);
        assert_eq!(count(&[]), 0);
        assert_eq!(count(&[crate::script::OP_CHECKSIG]), 1);
        assert_eq!(count(&[crate::script::OP_CHECKSIGVERIFY]), 1);
        assert_eq!(count(&[crate::script::OP_CHECKMULTISIG]), 20);
        assert_eq!(count(&[crate::script::OP_CHECKMULTISIGVERIFY]), 20);
        assert_eq!(count(&[0x51, crate::script::OP_CHECKMULTISIG]), 20);
        assert_eq!(count(&[0x6a, crate::script::OP_CHECKSIG]), 1);
        assert_eq!(count(&[0xba]), 0);
        assert_eq!(count(&[0x00, crate::script::OP_CHECKSIG]), 1);
        assert_eq!(
            count(&[0x01, crate::script::OP_CHECKSIG, crate::script::OP_CHECKSIG]),
            1
        );
        assert_eq!(count(&[0x02, crate::script::OP_CHECKSIG]), 0);

        let mut push_75 = vec![0x4b];
        push_75.resize(1 + 75, crate::script::OP_CHECKSIG);
        push_75.push(crate::script::OP_CHECKSIG);
        assert_eq!(count(&push_75), 1);

        assert_eq!(count(&[crate::script::OP_PUSHDATA1]), 0);
        assert_eq!(
            count(&[crate::script::OP_PUSHDATA1, crate::script::OP_CHECKSIG]),
            0
        );
        assert_eq!(
            count(&[crate::script::OP_PUSHDATA1, 2, crate::script::OP_CHECKSIG]),
            0
        );
        assert_eq!(
            count(&[
                crate::script::OP_PUSHDATA1,
                2,
                crate::script::OP_CHECKSIG,
                crate::script::OP_CHECKMULTISIG,
                crate::script::OP_CHECKSIG,
            ]),
            1
        );
        let mut push_76 = vec![crate::script::OP_PUSHDATA1, 76];
        push_76.resize(2 + 76, crate::script::OP_CHECKSIG);
        push_76.push(crate::script::OP_CHECKSIG);
        assert_eq!(count(&push_76), 1);

        assert_eq!(count(&[crate::script::OP_PUSHDATA2, 1]), 0);
        assert_eq!(
            count(&[
                crate::script::OP_PUSHDATA2,
                2,
                0,
                crate::script::OP_CHECKSIG
            ]),
            0
        );
        assert_eq!(
            count(&[
                crate::script::OP_PUSHDATA2,
                1,
                0,
                crate::script::OP_CHECKSIG,
                crate::script::OP_CHECKSIG,
            ]),
            1
        );

        assert_eq!(count(&[crate::script::OP_PUSHDATA4, 1, 0, 0]), 0);
        assert_eq!(
            count(&[
                crate::script::OP_PUSHDATA4,
                2,
                0,
                0,
                0,
                crate::script::OP_CHECKSIG
            ]),
            0
        );
        assert_eq!(
            count(&[
                crate::script::OP_PUSHDATA4,
                1,
                0,
                0,
                0,
                crate::script::OP_CHECKSIG,
                crate::script::OP_CHECKSIG,
            ]),
            1
        );

        let tx = transaction(
            vec![tx_in(outpoint(1, 0), vec![crate::script::OP_CHECKSIG], 0)],
            vec![tx_out(0, vec![crate::script::OP_CHECKMULTISIG])],
            0,
        );
        let checked = tx.check().unwrap();
        assert_eq!(checked.legacy_sigop_count(), 21);
        assert_eq!(checked.txid(), tx.txid());
    }

    #[test]
    fn size_with_and_without_witness_match_encoding() {
        let bytes = spend(0x01, &[0x02, 0x01, 0xbb, 0x00]);
        let tx = decode(&bytes).unwrap();
        assert_eq!(tx.size_with_witness(), bytes.len());
        let mut without = Vec::new();
        tx.encode_without_witness(&mut without);
        assert_eq!(tx.size_without_witness(), without.len());

        let mut mixed_input = tx_in(outpoint(1, 0), Vec::new(), 0);
        mixed_input.witness = super::Witness::decode(&mut &[0x01, 0x01, 0xbb][..]).unwrap();
        let mixed = transaction(
            vec![mixed_input, tx_in(outpoint(1, 1), Vec::new(), 0)],
            vec![tx_out(0, Vec::new())],
            0,
        );
        let mut mixed_encoded = Vec::new();
        mixed.encode(&mut mixed_encoded);
        assert_eq!(mixed.size_with_witness(), mixed_encoded.len());
        assert_eq!(decode(&mixed_encoded), Ok(mixed));

        let empty = transaction(Vec::new(), Vec::new(), 0);
        let mut empty_encoded = Vec::new();
        empty.encode(&mut empty_encoded);
        assert_eq!(empty.size_without_witness(), empty_encoded.len());
        assert_eq!(empty.size_with_witness(), empty_encoded.len());

        let legacy = valid_spend();
        let mut encoded = Vec::new();
        legacy.encode(&mut encoded);
        assert_eq!(legacy.size_without_witness(), encoded.len());
        assert_eq!(legacy.size_with_witness(), encoded.len());
    }

    #[test]
    fn unspendable_outputs_are_op_return_or_above_script_size_max() {
        assert!(super::SpendableScript::new(Vec::new()).is_ok());
        assert!(super::SpendableScript::new(vec![crate::script::OP_RETURN]).is_err());
        assert!(super::SpendableScript::new(vec![crate::script::OP_RETURN, 0x01, 0xaa]).is_err());
        assert!(
            super::SpendableScript::new(vec![crate::script::OP_1, crate::script::OP_RETURN])
                .is_ok()
        );
        assert!(
            super::SpendableScript::new(vec![crate::script::OP_1; crate::script::SCRIPT_SIZE_MAX])
                .is_ok()
        );
        assert!(
            super::SpendableScript::new(vec![
                crate::script::OP_1;
                crate::script::SCRIPT_SIZE_MAX + 1
            ])
            .is_err()
        );
        let shared = super::SpendableScript::new(vec![0x76, 0xa9, 0x14, 0x88, 0xac]).unwrap();
        let cloned = shared.clone();
        assert!(std::ptr::eq(
            shared.as_slice().as_ptr(),
            cloned.as_slice().as_ptr()
        ));
        let from_slice = super::SpendableScript::from_slice(shared.as_slice()).unwrap();
        assert_eq!(from_slice, shared);
        assert!(super::SpendableScript::from_slice(&[crate::script::OP_RETURN]).is_none());
        assert_eq!(super::Amount::from_satoshis(0).unwrap().satoshis(), 0);
        assert_eq!(
            super::Amount::from_satoshis(super::MONEY_MAX)
                .unwrap()
                .satoshis(),
            super::MONEY_MAX
        );
        assert_eq!(
            super::Amount::from_satoshis(-1),
            Err(super::TransactionError::OutputNegative)
        );
        assert_eq!(
            super::Amount::from_satoshis(super::MONEY_MAX + 1),
            Err(super::TransactionError::OutputTooLarge)
        );
        let max = super::Amount::from_satoshis(super::MONEY_MAX).unwrap();
        let one = super::Amount::from_satoshis(1).unwrap();
        assert_eq!(max.checked_add(super::Amount::ZERO), Some(max));
        assert_eq!(max.checked_add(one), None);
        assert_eq!(one.checked_sub(one), Some(super::Amount::ZERO));
        assert_eq!(super::Amount::ZERO.checked_sub(one), None);
        assert!(super::NonNullOutPoint::new(outpoint(0, u32::MAX)).is_none());
        assert!(super::NonNullOutPoint::new(outpoint(1, 0)).is_some());
    }

    #[test]
    fn accurate_p2sh_and_witness_sigop_cost_matches_core() {
        let accurate =
            |script: &[u8]| super::script_sigop_count(script, super::SigOpMode::Accurate);
        assert_eq!(
            accurate(&[crate::script::OP_1, crate::script::OP_CHECKMULTISIG]),
            1
        );
        assert_eq!(
            accurate(&[crate::script::OP_16, crate::script::OP_CHECKMULTISIGVERIFY]),
            16
        );
        assert_eq!(accurate(&[0x00, crate::script::OP_CHECKMULTISIG]), 20);
        assert_eq!(accurate(&[0x50, crate::script::OP_CHECKMULTISIG]), 20);
        assert_eq!(accurate(&[0x61, crate::script::OP_CHECKMULTISIG]), 20);
        assert_eq!(accurate(&[crate::script::OP_CHECKMULTISIG]), 20);
        assert_eq!(
            accurate(&[0x01, crate::script::OP_1, crate::script::OP_CHECKMULTISIG]),
            20
        );

        let p2sh_script = || crate::script::p2sh_script([0x11; 20]);
        let witness_from = |items: &[&[u8]]| {
            let mut bytes = Vec::new();
            crate::serialize::write_compact_size(&mut bytes, items.len());
            for item in items {
                crate::serialize::write_string(&mut bytes, item);
            }
            super::Witness::decode(&mut bytes.as_slice()).unwrap()
        };
        let cost = |script_sig: Vec<u8>, witness: super::Witness, script_pubkey: Vec<u8>| {
            let input = super::RegularTxIn {
                previous_output: super::NonNullOutPoint::new(outpoint(1, 0)).unwrap(),
                script_sig,
                sequence: super::SEQUENCE_FINAL,
                witness: super::CheckedWitness::from_bounded(witness),
            };
            let script = super::SpendableScript::new(script_pubkey).unwrap();
            input.p2sh_and_witness_sigop_cost(&script)
        };

        assert_eq!(
            cost(
                Vec::new(),
                super::Witness::default(),
                vec![crate::script::OP_1]
            ),
            0
        );
        assert_eq!(
            cost(Vec::new(), super::Witness::default(), p2sh_script()),
            0
        );
        let redeem = [
            crate::script::OP_1_OFFSET + 2,
            crate::script::OP_CHECKMULTISIG,
        ];
        let mut push_redeem = vec![u8::try_from(redeem.len()).unwrap()];
        push_redeem.extend_from_slice(&redeem);
        assert_eq!(
            cost(
                push_redeem.clone(),
                super::Witness::default(),
                p2sh_script()
            ),
            2 * super::WITNESS_SCALE_FACTOR
        );
        let mut non_push_only = vec![0x61];
        non_push_only.extend_from_slice(&push_redeem);
        assert_eq!(
            cost(non_push_only, super::Witness::default(), p2sh_script()),
            0
        );
        let mut op_16_last = push_redeem.clone();
        op_16_last.push(crate::script::OP_16);
        assert_eq!(
            cost(op_16_last, super::Witness::default(), p2sh_script()),
            0
        );
        let mut op_16_first = vec![crate::script::OP_16];
        op_16_first.extend_from_slice(&push_redeem);
        assert_eq!(
            cost(op_16_first, super::Witness::default(), p2sh_script()),
            2 * super::WITNESS_SCALE_FACTOR
        );
        assert_eq!(
            cost(
                vec![0x02, crate::script::OP_CHECKSIG],
                super::Witness::default(),
                p2sh_script()
            ),
            0
        );
        let mut two_pushes = vec![0x01, crate::script::OP_CHECKSIG];
        two_pushes.extend_from_slice(&push_redeem);
        assert_eq!(
            cost(two_pushes, super::Witness::default(), p2sh_script()),
            2 * super::WITNESS_SCALE_FACTOR
        );
        for mut bad_p2sh in [
            p2sh_script()[..22].to_vec(),
            [p2sh_script(), vec![0x00]].concat(),
            {
                let mut s = p2sh_script();
                s[0] = 0x00;
                s
            },
            {
                let mut s = p2sh_script();
                s[1] = 0x13;
                s
            },
            {
                let mut s = p2sh_script();
                s[22] = 0x88;
                s
            },
        ] {
            assert_eq!(
                cost(
                    push_redeem.clone(),
                    super::Witness::default(),
                    std::mem::take(&mut bad_p2sh)
                ),
                0
            );
        }

        let mut p2wpkh = vec![0x00, 20];
        p2wpkh.extend_from_slice(&[0x22; 20]);
        assert_eq!(
            cost(Vec::new(), super::Witness::default(), p2wpkh.clone()),
            1
        );

        let mut p2wsh = vec![0x00, 32];
        p2wsh.extend_from_slice(&[0x33; 32]);
        assert_eq!(
            cost(Vec::new(), super::Witness::default(), p2wsh.clone()),
            0
        );
        let witness_script = [
            crate::script::OP_1_OFFSET + 3,
            crate::script::OP_CHECKMULTISIG,
            crate::script::OP_CHECKSIG,
        ];
        let wit = witness_from(&[&[crate::script::OP_CHECKSIG], &witness_script]);
        assert_eq!(cost(Vec::new(), wit.clone(), p2wsh.clone()), 4);

        let mut p2tr = vec![crate::script::OP_1, 32];
        p2tr.extend_from_slice(&[0x44; 32]);
        assert_eq!(cost(Vec::new(), wit.clone(), p2tr), 0);
        let mut v16 = vec![crate::script::OP_16, 20];
        v16.extend_from_slice(&[0x44; 20]);
        assert_eq!(cost(Vec::new(), wit.clone(), v16), 0);
        for bad_witness_program in [
            vec![0x00, 1, 0xaa],
            [&[0x00, 41][..], &[0xaa; 41]].concat(),
            [&[0x00, 20][..], &[0xaa; 19]].concat(),
            [&[0x00, 20][..], &[0xaa; 21]].concat(),
            [&[0x00, 32][..], &[0xaa; 31]].concat(),
            [&[0x00, 32][..], &[0xaa; 33]].concat(),
            [&[0x00, 2][..], &[0xaa; 2]].concat(),
            [&[0x50, 20][..], &[0xaa; 20]].concat(),
            [&[0x61, 20][..], &[0xaa; 20]].concat(),
        ] {
            assert_eq!(cost(Vec::new(), wit.clone(), bad_witness_program), 0);
        }

        let mut push_p2wpkh = vec![u8::try_from(p2wpkh.len()).unwrap()];
        push_p2wpkh.extend_from_slice(&p2wpkh);
        assert_eq!(
            cost(push_p2wpkh, super::Witness::default(), p2sh_script()),
            1
        );

        let mut push_p2wsh = vec![u8::try_from(p2wsh.len()).unwrap()];
        push_p2wsh.extend_from_slice(&p2wsh);
        assert_eq!(cost(push_p2wsh, wit, p2sh_script()), 4);
    }

    fn spending(
        version: u32,
        lock_time: u32,
        sequences: &[u32],
    ) -> super::CheckedRegularTransaction {
        let inputs = sequences
            .iter()
            .enumerate()
            .map(|(index, &sequence)| {
                tx_in(
                    outpoint(1, u32::try_from(index).unwrap()),
                    Vec::new(),
                    sequence,
                )
            })
            .collect();
        let transaction =
            super::Transaction::new(version, inputs, vec![tx_out(0, Vec::new())], lock_time)
                .unwrap();
        super::HashedTransaction::new(transaction)
            .into_checked_regular(&mut std::collections::HashSet::new())
            .unwrap()
    }

    fn spent_output(value: i64) -> super::SpendableOutput {
        super::SpendableOutput::new(
            super::Amount::from_satoshis(value).unwrap(),
            super::SpendableScript::new(vec![crate::script::OP_1]).unwrap(),
        )
    }

    fn precompute<'a>(
        transaction: &'a super::CheckedRegularTransaction,
        outputs: &'a [super::SpendableOutput],
    ) -> super::PrecomputedTransactionData<'a> {
        let mut outputs = outputs.iter();
        transaction
            .resolve_inputs(|_| outputs.next())
            .unwrap()
            .precompute(|output| output)
    }

    #[test]
    fn regular_transaction_refuses_weight_above_block_weight_max() {
        let make = |witness_item_size: usize| {
            let mut witness_bytes = Vec::new();
            crate::serialize::write_compact_size(&mut witness_bytes, 1);
            crate::serialize::write_compact_size(&mut witness_bytes, witness_item_size);
            witness_bytes.resize(witness_bytes.len() + witness_item_size, 0xaa);
            let mut input = tx_in(outpoint(1, 0), Vec::new(), 0);
            input.witness = super::Witness::decode(&mut witness_bytes.as_slice()).unwrap();
            transaction(vec![input], vec![tx_out(0, vec![0x51; 999_000])], 0)
        };
        let sample = make(1_000);
        let weight =
            sample.size_without_witness() * super::WITNESS_SCALE_FACTOR + sample.witness_bytes();
        let extra = super::BLOCK_WEIGHT_MAX - weight;
        assert!(make(1_000 + extra).check().is_ok());
        assert_eq!(
            make(1_000 + extra + 1).check(),
            Err(super::TransactionError::WeightTooLarge)
        );
    }

    #[test]
    fn resolve_inputs_looks_up_each_previous_output_in_order_and_fails_on_a_missing_one() {
        let transaction = spending(1, 0, &[10, 11, 12]);
        let previous_outputs: Vec<super::NonNullOutPoint> = (0..3)
            .map(|vout| super::NonNullOutPoint::new(outpoint(1, vout)).unwrap())
            .collect();
        let mut looked_up = Vec::new();
        let resolved = transaction
            .resolve_inputs(|previous_output| {
                looked_up.push(previous_output);
                Some(previous_output)
            })
            .unwrap();
        assert_eq!(looked_up, previous_outputs);
        let pairs: Vec<super::NonNullOutPoint> = resolved
            .pairs()
            .map(|(input, coin)| {
                assert_eq!(input.previous_output(), *coin);
                *coin
            })
            .collect();
        assert_eq!(pairs, previous_outputs);
        for missing in &previous_outputs {
            assert!(
                transaction
                    .resolve_inputs(
                        |previous_output| (previous_output != *missing).then_some(previous_output)
                    )
                    .is_none()
            );
        }
    }

    #[test]
    fn spending_input_gives_each_input_with_its_spent_output_and_an_index_in_range() {
        let transaction = spending(1, 0, &[10, 11, 12]);
        let outputs = [spent_output(7), spent_output(8), spent_output(9)];
        let precomputed = precompute(&transaction, &outputs);
        for (index, expected_spent) in outputs.iter().enumerate() {
            let spending = precomputed.spending_input(index).unwrap();
            assert_eq!(spending.index(), index);
            assert_eq!(
                spending.input().sequence(),
                10 + u32::try_from(index).unwrap()
            );
            assert_eq!(
                spending.input().previous_output(),
                super::NonNullOutPoint::new(outpoint(1, u32::try_from(index).unwrap())).unwrap()
            );
            assert_eq!(spending.spent_output(), expected_spent);
        }
        assert!(precomputed.spending_input(3).is_none());
    }

    #[test]
    fn lock_time_to_u32_gives_back_the_field_it_came_from() {
        let threshold = super::LOCK_TIME_THRESHOLD;
        for lock_time in [0, 1, threshold - 1, threshold, u32::MAX] {
            assert_eq!(super::LockTime::from_u32(lock_time).to_u32(), lock_time);
        }
    }

    #[test]
    fn checked_outputs_encode_as_the_outputs_they_came_from() {
        let outputs = vec![
            tx_out(5, vec![crate::script::OP_1]),
            tx_out(6, vec![crate::script::OP_RETURN, 1, 0xaa]),
            tx_out(
                7,
                vec![crate::script::OP_1; crate::script::SCRIPT_SIZE_MAX + 1],
            ),
        ];
        let transaction = super::Transaction::new(
            1,
            vec![tx_in(outpoint(1, 0), Vec::new(), 0)],
            outputs.clone(),
            0,
        )
        .unwrap();
        let checked = super::HashedTransaction::new(transaction)
            .into_checked_regular(&mut std::collections::HashSet::new())
            .unwrap();
        let kinds: Vec<bool> = checked
            .outputs()
            .iter()
            .map(|output| matches!(output, super::CheckedOutput::Spendable(_)))
            .collect();
        assert_eq!(kinds, [true, false, false]);
        for (checked, output) in checked.outputs().iter().zip(&outputs) {
            let mut expected = Vec::new();
            output.encode(&mut expected);
            let mut actual = Vec::new();
            checked.encode(&mut actual);
            assert_eq!(actual, expected);
        }
    }

    #[test]
    fn check_lock_time_needs_the_same_kind_a_lower_value_and_an_open_sequence() {
        let check = |transaction_lock_time: u32, sequence: u32, required: u32| {
            let transaction =
                spending(1, transaction_lock_time, &[super::SEQUENCE_FINAL, sequence]);
            let outputs = [spent_output(0), spent_output(0)];
            precompute(&transaction, &outputs)
                .spending_input(1)
                .unwrap()
                .check_lock_time(super::LockTime::from_u32(required))
        };
        let open = super::SEQUENCE_FINAL - 1;
        let threshold = super::LOCK_TIME_THRESHOLD;
        assert!(check(0, open, 0));
        assert!(!check(0, open, 1));
        assert!(!check(0, open, threshold));
        assert!(check(100, open, 0));
        assert!(check(100, open, 100));
        assert!(!check(100, open, 101));
        assert!(!check(100, super::SEQUENCE_FINAL, 100));
        assert!(check(threshold - 1, open, threshold - 1));
        assert!(!check(threshold - 1, open, threshold));
        assert!(!check(threshold, open, 0));
        assert!(!check(threshold, open, threshold - 1));
        assert!(check(threshold, open, threshold));
        assert!(!check(threshold, open, threshold + 1));
        assert!(check(u32::MAX, open, u32::MAX));
    }

    #[test]
    fn check_sequence_needs_version_2_an_enabled_sequence_the_same_kind_and_a_lower_value() {
        let check = |version: u32, input_sequence: u32, required: u32| {
            let transaction = spending(version, 0, &[super::SEQUENCE_FINAL, input_sequence]);
            let outputs = [spent_output(0), spent_output(0)];
            precompute(&transaction, &outputs)
                .spending_input(1)
                .unwrap()
                .check_sequence(super::sequence_relative_lock_time(required))
        };
        let disabled = super::SEQUENCE_LOCK_TIME_DISABLE_FLAG;
        let seconds = super::SEQUENCE_LOCK_TIME_TYPE_FLAG;
        assert!(check(1, disabled | 10, disabled | 11));
        assert!(check(2, 10, 0));
        assert!(check(2, 10, 10));
        assert!(!check(2, 10, 11));
        assert!(!check(1, 10, 10));
        assert!(check(u32::MAX, 10, 10));
        assert!(!check(2, disabled | 10, 10));
        assert!(check(2, seconds | 10, seconds | 10));
        assert!(!check(2, seconds | 10, seconds | 11));
        assert!(!check(2, seconds | 10, 10));
        assert!(!check(2, 10, seconds | 10));
        assert!(check(2, 10 | 1 << 16, 10 | 1 << 17));
        assert!(!check(2, 10 | 1 << 17, 11));
    }

    #[test]
    fn precompute_initializes_sighash_digests_lazily_and_caches_results() {
        let transaction = spending(2, 0, &[10, 11, 12]);
        let outputs = [spent_output(7), spent_output(8), spent_output(9)];
        let precomputed = precompute(&transaction, &outputs);
        let cache = precomputed.cache.as_ref();

        assert!(cache.prevouts.single_cached().is_none());
        assert!(cache.sequences.single_cached().is_none());
        assert!(cache.outputs.single_cached().is_none());
        assert!(cache.spent_amounts_sha256.get().is_none());
        assert!(cache.spent_scripts_sha256.get().is_none());
        assert!(cache.prevouts.double_cached().is_none());
        assert!(cache.sequences.double_cached().is_none());
        assert!(cache.outputs.double_cached().is_none());

        let prevouts_sha256 = precomputed.prevouts_sha256();
        assert_eq!(cache.prevouts.single_cached(), Some(prevouts_sha256));
        assert!(cache.prevouts.double_cached().is_none());
        assert!(cache.sequences.single_cached().is_none());
        assert!(cache.outputs.single_cached().is_none());

        let prevouts_sha256d = precomputed.prevouts_sha256d();
        let sequences_sha256d = precomputed.sequences_sha256d();
        let outputs_sha256d = precomputed.outputs_sha256d();

        assert_eq!(cache.prevouts.single_cached(), Some(prevouts_sha256));
        assert!(cache.sequences.single_cached().is_some());
        assert!(cache.outputs.single_cached().is_some());
        assert_eq!(cache.prevouts.double_cached(), Some(prevouts_sha256d));
        assert_eq!(cache.sequences.double_cached(), Some(sequences_sha256d));
        assert_eq!(cache.outputs.double_cached(), Some(outputs_sha256d));
        assert!(cache.spent_amounts_sha256.get().is_none());
        assert!(cache.spent_scripts_sha256.get().is_none());

        assert_eq!(precomputed.prevouts_sha256d(), prevouts_sha256d);
        assert_eq!(precomputed.sequences_sha256d(), sequences_sha256d);
        assert_eq!(precomputed.outputs_sha256d(), outputs_sha256d);

        let spent_amounts = precomputed.spent_amounts_sha256();
        let spent_scripts = precomputed.spent_scripts_sha256();
        assert_eq!(cache.spent_amounts_sha256.get(), Some(&spent_amounts));
        assert_eq!(cache.spent_scripts_sha256.get(), Some(&spent_scripts));
        assert_eq!(precomputed.spent_amounts_sha256(), spent_amounts);
        assert_eq!(precomputed.spent_scripts_sha256(), spent_scripts);
    }

    #[test]
    fn lazy_sighash_digests_match_encoded_hashes_for_spendable_and_unspendable_outputs() {
        let inputs = vec![
            tx_in(outpoint(1, 0), Vec::new(), 0x1122_3344),
            tx_in(outpoint(2, 7), Vec::new(), 0x5566_7788),
        ];
        let outputs = vec![
            tx_out(5_000, vec![crate::script::OP_1]),
            tx_out(6_000, vec![crate::script::OP_1; 300]),
            tx_out(0, vec![crate::script::OP_RETURN, 1, 0xaa]),
            tx_out(
                7_000,
                vec![crate::script::OP_1; crate::script::SCRIPT_SIZE_MAX + 1],
            ),
            tx_out(8_000, vec![crate::script::OP_1; 0x1_0000]),
        ];
        let transaction = super::Transaction::new(2, inputs, outputs, 0).unwrap();
        let checked = super::HashedTransaction::new(transaction)
            .into_checked_regular(&mut std::collections::HashSet::new())
            .unwrap();
        let spent_outputs = [
            super::SpendableOutput::new(
                super::Amount::from_satoshis(10_000).unwrap(),
                super::SpendableScript::new(vec![crate::script::OP_1]).unwrap(),
            ),
            super::SpendableOutput::new(
                super::Amount::from_satoshis(20_000).unwrap(),
                super::SpendableScript::new(vec![crate::script::OP_1; 300]).unwrap(),
            ),
        ];
        let precomputed = precompute(&checked, &spent_outputs);

        let mut prevouts_bytes = Vec::new();
        let mut sequences_bytes = Vec::new();
        let mut spent_amounts_bytes = Vec::new();
        let mut spent_scripts_bytes = Vec::new();
        for (input, spent) in checked.inputs().zip(&spent_outputs) {
            input.previous_output().encode(&mut prevouts_bytes);
            input.sequence().encode(&mut sequences_bytes);
            spent.value().encode(&mut spent_amounts_bytes);
            spent.script_pubkey().encode(&mut spent_scripts_bytes);
        }
        let mut outputs_bytes = Vec::new();
        for output in checked.outputs().iter() {
            output.encode(&mut outputs_bytes);
        }

        let expected_prevouts = bitcoin_hashes::sha256::Hash::hash(&prevouts_bytes).to_byte_array();
        let expected_sequences =
            bitcoin_hashes::sha256::Hash::hash(&sequences_bytes).to_byte_array();
        let expected_outputs = bitcoin_hashes::sha256::Hash::hash(&outputs_bytes).to_byte_array();
        let expected_spent_amounts =
            bitcoin_hashes::sha256::Hash::hash(&spent_amounts_bytes).to_byte_array();
        let expected_spent_scripts =
            bitcoin_hashes::sha256::Hash::hash(&spent_scripts_bytes).to_byte_array();

        assert_eq!(precomputed.prevouts_sha256(), expected_prevouts);
        assert_eq!(precomputed.sequences_sha256(), expected_sequences);
        assert_eq!(precomputed.outputs_sha256(), expected_outputs);
        assert_eq!(precomputed.spent_amounts_sha256(), expected_spent_amounts);
        assert_eq!(precomputed.spent_scripts_sha256(), expected_spent_scripts);
        assert_eq!(
            precomputed.prevouts_sha256d(),
            bitcoin_hashes::sha256d::Hash::hash(&prevouts_bytes).to_byte_array()
        );
        assert_eq!(
            precomputed.sequences_sha256d(),
            bitcoin_hashes::sha256d::Hash::hash(&sequences_bytes).to_byte_array()
        );
        assert_eq!(
            precomputed.outputs_sha256d(),
            bitcoin_hashes::sha256d::Hash::hash(&outputs_bytes).to_byte_array()
        );
    }

    #[test]
    fn precomputed_transaction_data_is_send_and_sync_across_worker_threads() {
        fn assert_send_sync<T: Send + Sync>() {}
        assert_send_sync::<super::PrecomputedTransactionData<'_>>();
        assert_send_sync::<super::SpendingInput<'_>>();

        let inputs = vec![
            tx_in(outpoint(1, 0), Vec::new(), 0x1122_3344),
            tx_in(outpoint(2, 1), Vec::new(), 0x5566_7788),
            tx_in(outpoint(3, 2), Vec::new(), 0x99aa_bbcc),
            tx_in(outpoint(4, 3), Vec::new(), 0xddee_ff00),
        ];
        let outputs = vec![
            tx_out(5_000, vec![crate::script::OP_1]),
            tx_out(0, vec![crate::script::OP_RETURN, 1, 0xaa]),
        ];
        let transaction = super::Transaction::new(2, inputs, outputs, 0).unwrap();
        let checked = super::HashedTransaction::new(transaction)
            .into_checked_regular(&mut std::collections::HashSet::new())
            .unwrap();
        let spent_outputs = [
            spent_output(1_000),
            spent_output(2_000),
            spent_output(3_000),
            spent_output(4_000),
        ];
        let expected = precompute(&checked, &spent_outputs);
        let expected_digests = [
            expected.prevouts_sha256(),
            expected.sequences_sha256(),
            expected.outputs_sha256(),
            expected.spent_amounts_sha256(),
            expected.spent_scripts_sha256(),
            expected.prevouts_sha256d(),
            expected.sequences_sha256d(),
            expected.outputs_sha256d(),
        ];

        let shared = precompute(&checked, &spent_outputs);
        let barrier = std::sync::Barrier::new(4);
        std::thread::scope(|scope| {
            for spending in shared.spending_inputs() {
                let barrier = &barrier;
                scope.spawn(move || {
                    barrier.wait();
                    let precomputed = spending.precomputed();
                    let actual = [
                        precomputed.prevouts_sha256(),
                        precomputed.sequences_sha256(),
                        precomputed.outputs_sha256(),
                        precomputed.spent_amounts_sha256(),
                        precomputed.spent_scripts_sha256(),
                        precomputed.prevouts_sha256d(),
                        precomputed.sequences_sha256d(),
                        precomputed.outputs_sha256d(),
                    ];
                    assert_eq!(actual, expected_digests);
                });
            }
        });
    }

    #[test]
    fn witness_single_item_returns_only_a_one_element_stack() {
        assert_eq!(super::Witness::default().single_item(), None);

        let one_raw = [0x01_u8, 0x03, 0xaa, 0xbb, 0xcc];
        let mut input = one_raw.as_slice();
        let one: super::Witness = crate::serialize::Decode::decode(&mut input).unwrap();
        assert!(input.is_empty());
        assert_eq!(one.single_item(), Some(&[0xaa, 0xbb, 0xcc][..]));

        let two_raw = [0x02_u8, 0x01, 0xaa, 0x01, 0xbb];
        let mut input = two_raw.as_slice();
        let two: super::Witness = crate::serialize::Decode::decode(&mut input).unwrap();
        assert!(input.is_empty());
        assert_eq!(two.single_item(), None);
    }

    fn transaction_at_base_size_limit() -> super::Transaction {
        transaction(
            vec![tx_in(outpoint(1, 0), Vec::new(), super::SEQUENCE_FINAL)],
            vec![tx_out(0, vec![0; super::BLOCK_BASE_SIZE_MAX - 64])],
            0,
        )
    }

    fn wide_transaction() -> super::Transaction {
        let mut stack = vec![0xfd, 0xfd, 0x00];
        stack.extend_from_slice(&[0; 253]);
        let mut stack_input = stack.as_slice();
        let mut first = tx_in(outpoint(5, 0), vec![0x51; 253], 1);
        first.witness = Decode::decode(&mut stack_input).unwrap();
        assert!(stack_input.is_empty());
        let mut inputs = vec![first];
        inputs.extend((1..253).map(|index| tx_in(outpoint(5, index), Vec::new(), 1)));
        let mut outputs = vec![tx_out(0, Vec::new()); 252];
        outputs.push(tx_out(1, vec![0x51; 65_536]));
        transaction(inputs, outputs, 0)
    }

    #[test]
    fn checked_encoding_appends_at_witness_compact_size_and_base_size_limits() {
        let mut at_limit = Vec::new();
        transaction_at_base_size_limit().encode(&mut at_limit);
        let mut wide = Vec::new();
        wide_transaction().encode(&mut wide);
        for raw in [spend(0x01, &[0x01, 0x00]), wide, at_limit] {
            let mut cursor = raw.as_slice();
            let span = super::scan_raw(&mut cursor).unwrap();
            assert!(cursor.is_empty());
            let checked = span
                .decode_checked_regular(span.txid(), &mut std::collections::HashSet::new())
                .unwrap();
            assert_eq!(checked.has_witness(), span.has_witness());
            assert_eq!(checked.size_with_witness(), raw.len());
            assert_eq!(checked.size_without_witness(), span.size_without_witness());

            let mut out = Vec::with_capacity(1 + span.size_without_witness() + raw.len());
            out.push(0xaa);
            checked.encode_without_witness(&mut out);
            assert_eq!(out[0], 0xaa);
            assert_eq!(out.len(), 1 + span.size_without_witness());
            let start = out.len();
            checked.encode(&mut out);
            assert_eq!(out[0], 0xaa);
            assert_eq!(
                bitcoin_hashes::sha256d::Hash::hash(&out[1..start]),
                checked.txid()
            );
            assert_eq!(&out[start..], raw);
        }
    }

    #[test]
    fn streaming_txid_and_wtxid_match_serialized_digests() {
        let empty = transaction(Vec::new(), Vec::new(), 42);
        let legacy = transaction(
            vec![
                tx_in(outpoint(1, 7), vec![0x51, 0x52, 0x53], 0xffff_fffe),
                tx_in(outpoint(2, 0), Vec::new(), 0x1234_5678),
            ],
            vec![
                tx_out(50_000, vec![0x00, 0x14, 0xaa, 0xbb]),
                tx_out(0, vec![crate::script::OP_RETURN, 0x01, 0xcc]),
            ],
            500_000,
        );

        let mut witness_input = &[0x02_u8, 0x03, 0xde, 0xad, 0xbe, 0x01, 0xef][..];
        let mut witnessed = tx_in(outpoint(4, 2), vec![0x01, 0xaa], 1);
        witnessed.witness = Decode::decode(&mut witness_input).unwrap();
        assert!(witness_input.is_empty());
        let segwit = super::Transaction::new(
            2,
            vec![tx_in(outpoint(3, 1), Vec::new(), 0xffff_fffd), witnessed],
            vec![tx_out(100_000, vec![0x51, 0x20, 0x11])],
            123_456,
        )
        .unwrap();

        let wide = wide_transaction();

        for (transaction, expect_witness) in [
            (empty, false),
            (legacy, false),
            (segwit, true),
            (wide, true),
        ] {
            assert_eq!(transaction.has_witness(), expect_witness);
            let mut without_witness = Vec::new();
            transaction.encode_without_witness(&mut without_witness);
            let mut with_witness = Vec::new();
            transaction.encode(&mut with_witness);

            let expected_txid = bitcoin_hashes::sha256d::Hash::hash(&without_witness);
            let expected_wtxid = bitcoin_hashes::sha256d::Hash::hash(&with_witness);
            assert_eq!(transaction.txid(), expected_txid);
            assert_eq!(transaction.wtxid(), expected_wtxid);
            assert_eq!(transaction.txid() != transaction.wtxid(), expect_witness);

            let hashed = super::HashedTransaction::new(transaction);
            assert_eq!(hashed.txid(), expected_txid);
            assert_eq!(hashed.wtxid(), expected_wtxid);
        }
    }

    #[test]
    fn scan_raw_matches_decode_and_txid_across_transaction_kinds() {
        let coinbase = transaction(
            vec![tx_in(
                super::OutPoint {
                    txid: bitcoin_hashes::sha256d::Hash::from_byte_array([0; 32]),
                    vout: u32::MAX,
                },
                vec![0x01, 0x67],
                u32::MAX,
            )],
            vec![tx_out(5_000_000_000, vec![0x51])],
            0,
        );
        let empty = transaction(Vec::new(), Vec::new(), 7);
        let multi_input_legacy = transaction(
            vec![
                tx_in(outpoint(1, 0), vec![0x01, 0x51], 0xffff_fffe),
                tx_in(outpoint(2, 3), vec![0x52, 0x53], 0x1234_5678),
            ],
            vec![tx_out(10_000, vec![0x76, 0xa9]), tx_out(20_000, vec![0x51])],
            99,
        );
        let mut witness_input = &[0x02_u8, 0x02, 0xde, 0xad, 0x02, 0xbe, 0xef][..];
        let mut witnessed = tx_in(outpoint(3, 1), vec![0x01, 0xaa], 1);
        witnessed.witness = Decode::decode(&mut witness_input).unwrap();
        assert!(witness_input.is_empty());
        let multi_input_segwit = super::Transaction::new(
            2,
            vec![tx_in(outpoint(4, 0), Vec::new(), 0xffff_fffd), witnessed],
            vec![
                tx_out(50_000, vec![0x00, 0x14, 0x11, 0x22]),
                tx_out(0, vec![crate::script::OP_RETURN, 0x01, 0x33]),
            ],
            123_456,
        )
        .unwrap();

        let single_input_legacy = transaction(
            vec![tx_in(outpoint(5, 2), vec![0x01, 0x51], 0xffff_fffe)],
            vec![tx_out(15_000, vec![0x51])],
            12,
        );
        let mut single_witness_input = &[0x01_u8, 0x02, 0xca, 0xfe][..];
        let mut single_witnessed = tx_in(outpoint(6, 0), Vec::new(), 0xffff_fffd);
        single_witnessed.witness = Decode::decode(&mut single_witness_input).unwrap();
        assert!(single_witness_input.is_empty());
        let single_input_segwit = super::Transaction::new(
            2,
            vec![single_witnessed],
            vec![tx_out(25_000, vec![0x00, 0x14, 0x33, 0x44])],
            345,
        )
        .unwrap();

        let mut stream = Vec::new();
        let mut expected = Vec::new();
        for tx in [
            coinbase,
            empty,
            single_input_legacy,
            multi_input_legacy,
            single_input_segwit,
            multi_input_segwit,
        ] {
            let start = stream.len();
            tx.encode(&mut stream);
            expected.push((
                start..stream.len(),
                tx.txid(),
                tx.wtxid(),
                tx.has_witness(),
                tx.size_without_witness(),
                tx.witness_bytes(),
                tx,
            ));
        }

        let mut scan_cursor = stream.as_slice();
        let mut decode_cursor = stream.as_slice();
        let mut hashed_cursor = stream.as_slice();
        for (
            range,
            expected_txid,
            expected_wtxid,
            expected_has_witness,
            expected_base,
            expected_witness,
            expected_tx,
        ) in expected
        {
            let span = super::scan_raw(&mut scan_cursor).unwrap();
            let (decoded, decoded_span) =
                super::Transaction::decode_with_span(&mut decode_cursor).unwrap();
            assert_eq!(decoded, expected_tx);
            assert_eq!(decoded_span, span);
            let hashed = super::HashedTransaction::decode(&mut hashed_cursor).unwrap();
            assert_eq!(hashed, super::HashedTransaction::new(expected_tx));
            assert_eq!(hashed.txid(), expected_txid);
            assert_eq!(hashed.wtxid(), expected_wtxid);
            assert_eq!(span.raw(), &stream[range]);
            assert_eq!(span.txid(), expected_txid);
            assert_eq!(span.has_witness(), expected_has_witness);
            assert_eq!(
                span.wtxid_if_witness(),
                expected_has_witness.then_some(expected_wtxid)
            );
            assert_eq!(
                span.wtxid_if_witness().unwrap_or_else(|| span.txid()),
                expected_wtxid
            );
            assert_eq!(span.size_without_witness(), expected_base);
            assert_eq!(span.witness_bytes(), expected_witness);
        }
        assert!(scan_cursor.is_empty());
        assert!(decode_cursor.is_empty());
        assert!(hashed_cursor.is_empty());
    }

    #[test]
    fn scan_raw_rejects_malformed_and_invalid_witness_encodings() {
        let valid_segwit = spend(super::WITNESS_FLAG, &[0x01, 0x02, 0xaa, 0xbb]);
        let mut cursor = valid_segwit.as_slice();
        let span = super::scan_raw(&mut cursor).unwrap();
        assert!(cursor.is_empty());
        assert_eq!(span.raw(), valid_segwit.as_slice());
        assert_eq!(span.txid(), decode(&valid_segwit).unwrap().txid());

        let invalid_cases = [
            spend(0x02, &[0x00]),
            spend(0x02, &[0x01, 0x01, 0xaa]),
            spend(0x03, &[0x01, 0x01, 0xaa]),
            spend(super::WITNESS_FLAG, &[0x00]),
            vec![
                0x02, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            ],
            vec![0x02, 0x00, 0x00, 0x00, 0xfd, 0x00, 0x00],
            valid_segwit[..valid_segwit.len() - 1].to_vec(),
            valid_segwit[..3].to_vec(),
        ];

        for bytes in invalid_cases {
            let mut decode_cursor = bytes.as_slice();
            let decode_err = super::Transaction::decode(&mut decode_cursor).unwrap_err();
            let mut span_decode_cursor = bytes.as_slice();
            let span_decode_err =
                super::Transaction::decode_with_span(&mut span_decode_cursor).unwrap_err();
            assert_eq!(span_decode_err, decode_err);
            let mut hashed_cursor = bytes.as_slice();
            assert_eq!(
                super::HashedTransaction::decode(&mut hashed_cursor),
                Err(decode_err)
            );
            let mut scan_cursor = bytes.as_slice();
            let scan_err = super::scan_raw(&mut scan_cursor).unwrap_err();
            assert_eq!(scan_err, decode_err);
        }
    }

    #[test]
    fn scan_raw_with_inputs_and_outputs_matches_decoded_transactions() {
        let legacy = super::Transaction::new(
            1,
            vec![super::TxIn {
                previous_output: super::OutPoint {
                    txid: bitcoin_hashes::sha256d::Hash::from_byte_array([0x11; 32]),
                    vout: 0,
                },
                script_sig: vec![0x51],
                sequence: 0xffff_fffe,
                witness: super::Witness::default(),
            }],
            vec![
                super::TxOut {
                    value: 1_000,
                    script_pubkey: vec![0x51, 0x52],
                },
                super::TxOut {
                    value: 0,
                    script_pubkey: vec![crate::script::OP_RETURN, 0x02, 0xaa, 0xbb],
                },
                super::TxOut {
                    value: 500,
                    script_pubkey: Vec::new(),
                },
            ],
            0,
        )
        .unwrap();

        let segwit = super::Transaction::new(
            2,
            vec![
                super::TxIn {
                    previous_output: super::OutPoint {
                        txid: bitcoin_hashes::sha256d::Hash::from_byte_array([0x22; 32]),
                        vout: 1,
                    },
                    script_sig: Vec::new(),
                    sequence: 0xffff_ffff,
                    witness: super::Witness::from_reserved_value([0xaa; 32]),
                },
                super::TxIn {
                    previous_output: super::OutPoint {
                        txid: bitcoin_hashes::sha256d::Hash::from_byte_array([0x33; 32]),
                        vout: 2,
                    },
                    script_sig: Vec::new(),
                    sequence: 0xffff_ffff,
                    witness: super::Witness::default(),
                },
            ],
            vec![
                super::TxOut {
                    value: 2_000,
                    script_pubkey: vec![0x00, 0x14, 0x01, 0x02],
                },
                super::TxOut {
                    value: 0,
                    script_pubkey: vec![crate::script::OP_RETURN, 0x01, 0xcc],
                },
            ],
            42,
        )
        .unwrap();

        let empty = super::Transaction::new(1, Vec::new(), Vec::new(), 0).unwrap();

        for tx in [legacy, segwit, empty] {
            let mut raw = Vec::new();
            tx.encode(&mut raw);

            let mut cursor = raw.as_slice();
            let mut scanned_inputs = Vec::new();
            let mut scanned_outputs = Vec::new();
            let span = super::scan_raw_with_inputs_and_outputs(
                &mut cursor,
                |outpoint| scanned_inputs.push(outpoint),
                |script| scanned_outputs.push(script),
            )
            .unwrap();
            assert!(cursor.is_empty());
            assert_eq!(span.raw(), raw.as_slice());
            assert_eq!(span.txid(), tx.txid());
            assert_eq!(super::scan_raw(&mut raw.as_slice()), Ok(span));

            let expected_inputs: Vec<super::OutPoint> =
                tx.inputs().iter().map(|i| i.previous_output).collect();
            assert_eq!(scanned_inputs, expected_inputs);
            let expected_outputs: Vec<&[u8]> = tx
                .outputs()
                .iter()
                .map(|o| o.script_pubkey.as_slice())
                .collect();
            assert_eq!(scanned_outputs, expected_outputs);

            let mut values_cursor = raw.as_slice();
            let mut scanned_value_inputs = Vec::new();
            let mut scanned_value_outputs = Vec::new();
            let values_span = super::scan_raw_with_inputs_and_output_values(
                &mut values_cursor,
                |outpoint| scanned_value_inputs.push(outpoint),
                |value, script| scanned_value_outputs.push((value, script)),
            )
            .unwrap();
            assert!(values_cursor.is_empty());
            assert_eq!(values_span, span);
            assert_eq!(scanned_value_inputs, expected_inputs);
            let expected_value_outputs: Vec<(i64, &[u8])> = tx
                .outputs()
                .iter()
                .map(|o| (o.value, o.script_pubkey.as_slice()))
                .collect();
            assert_eq!(scanned_value_outputs, expected_value_outputs);
        }
    }
}
