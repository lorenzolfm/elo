pub(crate) const STANDARD_TX_VERSION_MIN: u32 = 1;

pub(crate) const STANDARD_TX_VERSION_MAX: u32 = 3;

pub(crate) const TRUC_VERSION: u32 = 3;

pub(crate) const TRUC_VSIZE_MAX: usize = 10_000;

pub(crate) const TRUC_CHILD_VSIZE_MAX: usize = 1_000;

pub(crate) const STANDARD_TX_WEIGHT_MAX: usize = 400_000;

const STANDARD_TX_NON_WITNESS_SIZE_MIN: usize = 65;

const STANDARD_SCRIPT_SIG_SIZE_MAX: usize = 1_650;

const STANDARD_MULTISIG_KEYS_MAX: u8 = 3;

const MULTISIG_KEYS_MAX: u8 = 20;

const SMALL_NUMBER_MAX: u8 = crate::script::OP_16 - crate::script::OP_1_OFFSET;

pub(crate) const OP_RETURN_RELAY_MAX: usize =
    STANDARD_TX_WEIGHT_MAX / crate::transaction::WITNESS_SCALE_FACTOR;

pub(crate) const INCREMENTAL_RELAY_FEE_SAT_PER_KVB: u64 = 100;

pub(crate) const MIN_RELAY_FEE_SAT_PER_KVB: u64 = 100;

pub(crate) const BLOCK_MIN_TX_FEE_SAT_PER_KVB: u64 = 1;

pub(crate) const VBYTES_PER_KVB: u64 = 1_000;

const DUST_RELAY_FEE_SAT_PER_KVB: i64 = 3_000;

const DUST_OUTPUTS_MAX: usize = 1;

const P2SH_SIGOPS_MAX: usize = 15;

const STANDARD_TX_LEGACY_SIGOPS_MAX: usize = 2_500;

const STANDARD_TX_SIGOPS_COST_MAX: usize = crate::block::SIGOPS_COST_MAX / 5;

const BYTES_PER_SIGOP: usize = 20;

const STANDARD_P2WSH_STACK_ITEMS_MAX: usize = 100;

const STANDARD_P2WSH_STACK_ITEM_SIZE_MAX: usize = 80;

const STANDARD_P2WSH_SCRIPT_SIZE_MAX: usize = 3_600;

const STANDARD_TAPSCRIPT_STACK_ITEM_SIZE_MAX: usize = 80;

const OUTPOINT_SIZE: usize = 32 + 4;

const SPEND_SIZE_NON_WITNESS: usize = OUTPOINT_SIZE + 1 + 107 + 4;

const SPEND_SIZE_WITNESS: usize =
    OUTPOINT_SIZE + 1 + 107 / crate::transaction::WITNESS_SCALE_FACTOR + 4;

const PAY_TO_ANCHOR: [u8; 4] = [crate::script::OP_1, 0x02, 0x4e, 0x73];

const OP_RESERVED: u8 = crate::script::OP_1_OFFSET;

const _: () = assert!(STANDARD_TX_VERSION_MIN <= STANDARD_TX_VERSION_MAX);
const _: () = assert!(TRUC_VERSION >= STANDARD_TX_VERSION_MIN);
const _: () = assert!(TRUC_VERSION <= STANDARD_TX_VERSION_MAX);
const _: () = assert!(TRUC_CHILD_VSIZE_MAX <= TRUC_VSIZE_MAX);
const _: () =
    assert!(TRUC_VSIZE_MAX * crate::transaction::WITNESS_SCALE_FACTOR <= STANDARD_TX_WEIGHT_MAX);
const _: () = assert!(STANDARD_TX_WEIGHT_MAX <= crate::transaction::BLOCK_WEIGHT_MAX);
const _: () = assert!(
    OP_RETURN_RELAY_MAX * crate::transaction::WITNESS_SCALE_FACTOR == STANDARD_TX_WEIGHT_MAX
);
const _: () = assert!(STANDARD_SCRIPT_SIG_SIZE_MAX <= crate::script::SCRIPT_SIZE_MAX);
const _: () = assert!(STANDARD_MULTISIG_KEYS_MAX <= MULTISIG_KEYS_MAX);
const _: () = assert!(MULTISIG_KEYS_MAX as usize == crate::script::MULTISIG_PUBKEYS_COUNT_MAX);
const _: () = assert!(SMALL_NUMBER_MAX == 16);
const _: () = assert!(SMALL_NUMBER_MAX < MULTISIG_KEYS_MAX);
const _: () = assert!(BLOCK_MIN_TX_FEE_SAT_PER_KVB > 0);
const _: () = assert!(BLOCK_MIN_TX_FEE_SAT_PER_KVB <= MIN_RELAY_FEE_SAT_PER_KVB);
const _: () = assert!(BLOCK_MIN_TX_FEE_SAT_PER_KVB <= i64::MAX as u64);
const _: () = assert!(DUST_RELAY_FEE_SAT_PER_KVB % 1_000 == 0);
const _: () = assert!(SPEND_SIZE_NON_WITNESS == 148);
const _: () = assert!(SPEND_SIZE_WITNESS == 67);
const _: () = assert!(STANDARD_TX_SIGOPS_COST_MAX == 16_000);
const _: () = assert!(
    STANDARD_TX_LEGACY_SIGOPS_MAX * crate::transaction::WITNESS_SCALE_FACTOR
        <= STANDARD_TX_SIGOPS_COST_MAX
);
const _: () = assert!(P2SH_SIGOPS_MAX < STANDARD_TX_LEGACY_SIGOPS_MAX);
const _: () = assert!(STANDARD_P2WSH_STACK_ITEM_SIZE_MAX <= crate::script::ELEMENT_SIZE_MAX);
const _: () = assert!(STANDARD_P2WSH_SCRIPT_SIZE_MAX <= crate::script::SCRIPT_SIZE_MAX);
const _: () = assert!(STANDARD_TAPSCRIPT_STACK_ITEM_SIZE_MAX <= crate::script::ELEMENT_SIZE_MAX);
const _: () = assert!(OP_RESERVED + 1 == crate::script::OP_1);
const _: () = assert!(crate::script::OP_1NEGATE + 1 == OP_RESERVED);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Reject {
    Version,
    TxSize,
    ScriptSigSize,
    ScriptSigNotPushOnly,
    ScriptPubKey,
    Dust,
    TxSizeSmall,
    NonStandardInputs,
    NonStandardWitness,
    SigOpsCostTooHigh,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum OutputType {
    NonStandard,
    PubKey,
    PubKeyHash,
    ScriptHash,
    Multisig { keys: u8 },
    NullData,
    Anchor,
    WitnessV0KeyHash,
    WitnessV0ScriptHash,
    WitnessV1Taproot,
    WitnessUnknown,
}

pub(crate) fn check_transaction(
    transaction: &crate::transaction::Transaction,
) -> Result<(), Reject> {
    let version = transaction.version();
    if !(STANDARD_TX_VERSION_MIN..=STANDARD_TX_VERSION_MAX).contains(&version) {
        return Err(Reject::Version);
    }
    let weight = transaction.weight();
    if weight > STANDARD_TX_WEIGHT_MAX {
        return Err(Reject::TxSize);
    }
    let size_without_witness = transaction.size_without_witness();
    assert!(size_without_witness <= OP_RETURN_RELAY_MAX);
    for input in transaction.inputs() {
        if input.script_sig.len() > STANDARD_SCRIPT_SIG_SIZE_MAX {
            return Err(Reject::ScriptSigSize);
        }
        if !is_push_only(&input.script_sig) {
            return Err(Reject::ScriptSigNotPushOnly);
        }
    }
    for output in transaction.outputs() {
        if !is_standard_output(output_type(&output.script_pubkey)) {
            return Err(Reject::ScriptPubKey);
        }
    }
    let dust_outputs = transaction
        .outputs()
        .iter()
        .filter(|output| is_dust(output))
        .count();
    if dust_outputs > DUST_OUTPUTS_MAX {
        return Err(Reject::Dust);
    }
    if size_without_witness < STANDARD_TX_NON_WITNESS_SIZE_MIN {
        return Err(Reject::TxSizeSmall);
    }
    Ok(())
}

pub(crate) fn check_inputs<C>(
    resolved: &crate::transaction::ResolvedInputs<'_, C>,
    spent_output: impl Fn(&C) -> &crate::transaction::SpendableOutput,
) -> Result<(), Reject> {
    if !are_inputs_standard(resolved, &spent_output) {
        return Err(Reject::NonStandardInputs);
    }
    if !is_witness_standard(resolved, &spent_output) {
        return Err(Reject::NonStandardWitness);
    }
    Ok(())
}

pub(crate) fn sigops_cost<C>(
    resolved: &crate::transaction::ResolvedInputs<'_, C>,
    spent_output: impl Fn(&C) -> &crate::transaction::SpendableOutput,
) -> usize {
    let mut cost = resolved
        .transaction()
        .legacy_sigop_count()
        .saturating_mul(crate::transaction::WITNESS_SCALE_FACTOR);
    for (input, coin) in resolved.pairs() {
        cost = cost
            .saturating_add(input.p2sh_and_witness_sigop_cost(spent_output(coin).script_pubkey()));
    }
    cost
}

pub(crate) fn check_sigops_cost(cost: usize) -> Result<(), Reject> {
    if cost > STANDARD_TX_SIGOPS_COST_MAX {
        return Err(Reject::SigOpsCostTooHigh);
    }
    Ok(())
}

pub(crate) fn adjusted_weight(weight: usize, sigops_cost: usize) -> usize {
    weight.max(sigops_cost.saturating_mul(BYTES_PER_SIGOP))
}

pub(crate) fn virtual_size(weight: usize, sigops_cost: usize) -> usize {
    let adjusted = adjusted_weight(weight, sigops_cost);
    let size = adjusted.div_ceil(crate::transaction::WITNESS_SCALE_FACTOR);
    assert!(size >= weight / crate::transaction::WITNESS_SCALE_FACTOR);
    size
}

pub(crate) fn min_relay_fee(virtual_size: usize) -> u64 {
    fee_at_rate(MIN_RELAY_FEE_SAT_PER_KVB, virtual_size)
}

pub(crate) fn fee_at_rate(sat_per_kvb: u64, virtual_size: usize) -> u64 {
    const { assert!(usize::BITS <= u64::BITS) };
    let fee = (u128::from(sat_per_kvb) * virtual_size as u128).div_ceil(u128::from(VBYTES_PER_KVB));
    u64::try_from(fee).unwrap_or(u64::MAX)
}

fn dust_threshold_script(script: &[u8]) -> i64 {
    if !crate::transaction::is_spendable_script(script) {
        return 0;
    }
    assert!(script.len() <= crate::script::SCRIPT_SIZE_MAX);
    let spend_size = if crate::script::witness_program(script).is_some() {
        SPEND_SIZE_WITNESS
    } else {
        SPEND_SIZE_NON_WITNESS
    };
    let size = size_of::<i64>()
        + crate::serialize::compact_size_length(script.len())
        + script.len()
        + spend_size;
    let size = i64::try_from(size).unwrap_or(i64::MAX);
    size.saturating_mul(DUST_RELAY_FEE_SAT_PER_KVB) / 1_000
}

fn dust_threshold(output: &crate::transaction::TxOut) -> i64 {
    dust_threshold_script(output.script_pubkey.as_slice())
}

fn is_dust(output: &crate::transaction::TxOut) -> bool {
    output.value < dust_threshold(output)
}

pub(crate) fn dust_outputs(
    transaction: &crate::transaction::CheckedRegularTransaction,
) -> impl Iterator<Item = u32> + '_ {
    (0..)
        .zip(transaction.outputs().iter())
        .filter(|(_, output)| {
            output.value().satoshis() < dust_threshold_script(output.script_pubkey())
        })
        .map(|(vout, _)| vout)
}

fn is_standard_output(output_type: OutputType) -> bool {
    match output_type {
        OutputType::NonStandard => false,
        OutputType::Multisig { keys } => keys <= STANDARD_MULTISIG_KEYS_MAX,
        OutputType::PubKey
        | OutputType::PubKeyHash
        | OutputType::ScriptHash
        | OutputType::NullData
        | OutputType::Anchor
        | OutputType::WitnessV0KeyHash
        | OutputType::WitnessV0ScriptHash
        | OutputType::WitnessV1Taproot
        | OutputType::WitnessUnknown => true,
    }
}

fn output_type(script: &[u8]) -> OutputType {
    if is_p2sh(script) {
        return OutputType::ScriptHash;
    }
    if let Some(program) = crate::script::witness_program(script) {
        return match program {
            crate::script::WitnessProgram::KeyHash(_) => OutputType::WitnessV0KeyHash,
            crate::script::WitnessProgram::ScriptHash(_) => OutputType::WitnessV0ScriptHash,
            crate::script::WitnessProgram::Taproot(_) => OutputType::WitnessV1Taproot,
            crate::script::WitnessProgram::Upgradable if script == PAY_TO_ANCHOR => {
                OutputType::Anchor
            }
            crate::script::WitnessProgram::Upgradable => OutputType::WitnessUnknown,
            crate::script::WitnessProgram::WrongLength => OutputType::NonStandard,
        };
    }
    if let [crate::script::OP_RETURN, data @ ..] = script
        && is_push_only(data)
    {
        return OutputType::NullData;
    }
    if is_pay_to_pubkey(script) {
        return OutputType::PubKey;
    }
    if is_pay_to_pubkey_hash(script) {
        return OutputType::PubKeyHash;
    }
    match multisig_keys(script) {
        Some(keys) => OutputType::Multisig { keys },
        None => OutputType::NonStandard,
    }
}

fn is_p2sh(script: &[u8]) -> bool {
    matches!(
        script,
        [crate::script::OP_HASH160, 20, hash @ .., crate::script::OP_EQUAL] if hash.len() == 20
    )
}

fn is_pay_to_pubkey(script: &[u8]) -> bool {
    match script {
        [size, key @ .., crate::script::OP_CHECKSIG] => {
            usize::from(*size) == key.len() && is_pubkey_size_valid(key)
        }
        _ => false,
    }
}

fn is_pay_to_pubkey_hash(script: &[u8]) -> bool {
    matches!(
        script,
        [
            crate::script::OP_DUP,
            crate::script::OP_HASH160,
            20,
            hash @ ..,
            crate::script::OP_EQUALVERIFY,
            crate::script::OP_CHECKSIG,
        ] if hash.len() == 20
    )
}

fn is_pubkey_size_valid(key: &[u8]) -> bool {
    matches!(
        (key.first(), key.len()),
        (Some(0x02 | 0x03), 33) | (Some(0x04 | 0x06 | 0x07), 65)
    )
}

fn multisig_keys(script: &[u8]) -> Option<u8> {
    let mut rest = script;
    let (opcode, data) = crate::script::next_op(&mut rest)?;
    let required = multisig_number(opcode, data, 1)?;
    let mut keys: usize = 0;
    let (opcode, data) = loop {
        let length_before = rest.len();
        let (opcode, data) = crate::script::next_op(&mut rest)?;
        assert!(rest.len() < length_before);
        if !is_pubkey_size_valid(data) {
            break (opcode, data);
        }
        keys = keys.saturating_add(1);
    };
    let count = multisig_number(opcode, data, required)?;
    if usize::from(count) != keys {
        return None;
    }
    if rest != [crate::script::OP_CHECKMULTISIG] {
        return None;
    }
    assert!(required <= count);
    Some(count)
}

fn multisig_number(opcode: u8, data: &[u8], min: u8) -> Option<u8> {
    let number = match (opcode, data) {
        (crate::script::OP_1..=crate::script::OP_16, _) => opcode - crate::script::OP_1_OFFSET,
        (1, &[byte]) if byte > SMALL_NUMBER_MAX => byte,
        _ => return None,
    };
    (min..=MULTISIG_KEYS_MAX)
        .contains(&number)
        .then_some(number)
}

fn is_push_only(mut script: &[u8]) -> bool {
    while !script.is_empty() {
        let length_before = script.len();
        let Some((opcode, _)) = crate::script::next_op(&mut script) else {
            return false;
        };
        assert!(script.len() < length_before);
        if opcode > crate::script::OP_16 {
            return false;
        }
    }
    true
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum StackTop<'a> {
    Data(&'a [u8]),
    Number([u8; 1]),
}

impl StackTop<'_> {
    fn as_slice(&self) -> &[u8] {
        match self {
            StackTop::Data(data) => data,
            StackTop::Number(number) => number,
        }
    }
}

fn redeem_script(mut script_sig: &[u8]) -> Option<StackTop<'_>> {
    if script_sig.len() > crate::script::SCRIPT_SIZE_MAX {
        return None;
    }
    let mut top = None;
    let mut depth: usize = 0;
    while !script_sig.is_empty() {
        let length_before = script_sig.len();
        let (opcode, data) = crate::script::next_op(&mut script_sig)?;
        assert!(script_sig.len() < length_before);
        if data.len() > crate::script::ELEMENT_SIZE_MAX {
            return None;
        }
        top = Some(match opcode {
            0..=crate::script::OP_PUSHDATA4 => StackTop::Data(data),
            crate::script::OP_1NEGATE => StackTop::Number([0x81]),
            crate::script::OP_1..=crate::script::OP_16 => {
                StackTop::Number([opcode - crate::script::OP_1_OFFSET])
            }
            _ => return None,
        });
        depth = depth.saturating_add(1);
        if depth > crate::script::STACK_COUNT_MAX {
            return None;
        }
    }
    top
}

fn executed_sigop_count(script_sig: &[u8], previous_script: &[u8]) -> usize {
    if !is_p2sh(previous_script) {
        return crate::transaction::accurate_sigop_count(previous_script);
    }
    crate::transaction::last_push_data(script_sig)
        .map_or(0, crate::transaction::accurate_sigop_count)
}

fn are_inputs_standard<C>(
    resolved: &crate::transaction::ResolvedInputs<'_, C>,
    spent_output: &impl Fn(&C) -> &crate::transaction::SpendableOutput,
) -> bool {
    let mut legacy_sigops: usize = 0;
    for (input, coin) in resolved.pairs() {
        let previous_script = spent_output(coin).script_pubkey().as_slice();
        legacy_sigops = legacy_sigops
            .saturating_add(crate::transaction::accurate_sigop_count(input.script_sig()))
            .saturating_add(executed_sigop_count(input.script_sig(), previous_script));
        if legacy_sigops > STANDARD_TX_LEGACY_SIGOPS_MAX {
            return false;
        }
    }
    for (input, coin) in resolved.pairs() {
        match output_type(spent_output(coin).script_pubkey().as_slice()) {
            OutputType::NonStandard | OutputType::WitnessUnknown => return false,
            OutputType::ScriptHash => {
                let Some(redeem) = redeem_script(input.script_sig()) else {
                    return false;
                };
                if crate::transaction::accurate_sigop_count(redeem.as_slice()) > P2SH_SIGOPS_MAX {
                    return false;
                }
            }
            OutputType::PubKey
            | OutputType::PubKeyHash
            | OutputType::Multisig { .. }
            | OutputType::NullData
            | OutputType::Anchor
            | OutputType::WitnessV0KeyHash
            | OutputType::WitnessV0ScriptHash
            | OutputType::WitnessV1Taproot => {}
        }
    }
    true
}

fn is_witness_standard<C>(
    resolved: &crate::transaction::ResolvedInputs<'_, C>,
    spent_output: &impl Fn(&C) -> &crate::transaction::SpendableOutput,
) -> bool {
    resolved.pairs().all(|(input, coin)| {
        is_input_witness_standard(input, spent_output(coin).script_pubkey().as_slice())
    })
}

fn is_input_witness_standard(
    input: &crate::transaction::RegularTxIn,
    previous_script: &[u8],
) -> bool {
    let witness = input.witness();
    if witness.is_empty() {
        return true;
    }
    if previous_script == PAY_TO_ANCHOR {
        return false;
    }
    let redeem;
    let (script, nested) = if is_p2sh(previous_script) {
        let Some(top) = redeem_script(input.script_sig()) else {
            return false;
        };
        redeem = top;
        (redeem.as_slice(), true)
    } else {
        (previous_script, false)
    };
    let items = witness.items();
    match crate::script::witness_program(script) {
        None => false,
        Some(crate::script::WitnessProgram::ScriptHash(_)) => is_p2wsh_witness_standard(&items),
        Some(crate::script::WitnessProgram::Taproot(_)) if !nested => {
            is_taproot_witness_standard(&items)
        }
        Some(
            crate::script::WitnessProgram::KeyHash(_)
            | crate::script::WitnessProgram::WrongLength
            | crate::script::WitnessProgram::Taproot(_)
            | crate::script::WitnessProgram::Upgradable,
        ) => true,
    }
}

fn is_p2wsh_witness_standard(items: &[&[u8]]) -> bool {
    let Some((witness_script, stack)) = items.split_last() else {
        return false;
    };
    witness_script.len() <= STANDARD_P2WSH_SCRIPT_SIZE_MAX
        && stack.len() <= STANDARD_P2WSH_STACK_ITEMS_MAX
        && stack
            .iter()
            .all(|item| item.len() <= STANDARD_P2WSH_STACK_ITEM_SIZE_MAX)
}

fn is_taproot_witness_standard(items: &[&[u8]]) -> bool {
    match items {
        [] => false,
        [_signature] => true,
        [.., last] if last.first() == Some(&crate::script::ANNEX_TAG) => false,
        [stack @ .., _script, control] => match control.first() {
            None => false,
            Some(&control_byte)
                if control_byte & crate::script::TAPROOT_LEAF_MASK
                    == crate::script::TAPROOT_LEAF_TAPSCRIPT =>
            {
                stack
                    .iter()
                    .all(|item| item.len() <= STANDARD_TAPSCRIPT_STACK_ITEM_SIZE_MAX)
            }
            Some(_) => true,
        },
    }
}

#[cfg(any(test, fuzzing))]
#[cfg_attr(false, mutants::skip)]
pub(crate) mod fuzz {
    use crate::serialize::Decode;

    const SPENT_SCRIPT_KINDS: u8 = 8;

    fn spent_script(selector: u8, input: &mut &[u8]) -> Vec<u8> {
        let template = |prefix: &[u8], size: usize| {
            let mut script = prefix.to_vec();
            script.extend(std::iter::repeat_n(0, size));
            script
        };
        match selector % SPENT_SCRIPT_KINDS {
            0 => {
                let mut script = template(&[crate::script::OP_HASH160, 20], 20);
                script.push(crate::script::OP_EQUAL);
                script
            }
            1 => template(&[crate::script::OP_0, 32], 32),
            2 => template(&[crate::script::OP_1, 32], 32),
            3 => super::PAY_TO_ANCHOR.to_vec(),
            4 => template(&[crate::script::OP_0, 20], 20),
            5 => {
                let mut script =
                    template(&[crate::script::OP_DUP, crate::script::OP_HASH160, 20], 20);
                script.extend_from_slice(&[
                    crate::script::OP_EQUALVERIFY,
                    crate::script::OP_CHECKSIG,
                ]);
                script
            }
            6 => template(&[crate::script::OP_16, 32], 32),
            _ => crate::serialize::read_bytes(input)
                .map(<[u8]>::to_vec)
                .unwrap_or_default(),
        }
    }

    pub fn policy(data: &[u8]) {
        let mut input = data;
        let Ok(transaction) = crate::transaction::Transaction::decode(&mut input) else {
            return;
        };
        let weight = transaction.weight();
        if super::check_transaction(&transaction).is_ok() {
            assert!(
                (super::STANDARD_TX_VERSION_MIN..=super::STANDARD_TX_VERSION_MAX)
                    .contains(&transaction.version())
            );
            assert!(weight <= super::STANDARD_TX_WEIGHT_MAX);
            assert!(transaction.size_without_witness() >= super::STANDARD_TX_NON_WITNESS_SIZE_MIN);
            for transaction_input in transaction.inputs() {
                assert!(transaction_input.script_sig.len() <= super::STANDARD_SCRIPT_SIG_SIZE_MAX);
                assert!(super::is_push_only(&transaction_input.script_sig));
            }
            for output in transaction.outputs() {
                assert!(super::is_standard_output(super::output_type(
                    &output.script_pubkey
                )));
            }
            let dust = transaction
                .outputs()
                .iter()
                .filter(|output| super::is_dust(output))
                .count();
            assert!(dust <= super::DUST_OUTPUTS_MAX);
        }
        if transaction.coinbase_input().is_some() {
            return;
        }
        let Ok(checked) = crate::transaction::HashedTransaction::new(transaction)
            .into_checked_regular(&mut std::collections::HashSet::new())
        else {
            return;
        };
        let mut spent = Vec::with_capacity(checked.inputs_count().get());
        for _ in checked.inputs() {
            let selector = match input.split_first() {
                Some((&selector, rest)) => {
                    input = rest;
                    selector
                }
                None => 0,
            };
            let Ok(script) =
                crate::transaction::SpendableScript::new(spent_script(selector, &mut input))
            else {
                return;
            };
            spent.push(crate::transaction::SpendableOutput::new(
                crate::transaction::Amount::ZERO,
                script,
            ));
        }
        let mut spent_iter = spent.iter();
        let Some(resolved) = checked.resolve_inputs(|_| spent_iter.next()) else {
            return;
        };
        let inputs = super::check_inputs(&resolved, |output| output);
        assert!(matches!(
            inputs,
            Ok(()) | Err(super::Reject::NonStandardInputs | super::Reject::NonStandardWitness)
        ));
        let cost = super::sigops_cost(&resolved, |output| output);
        assert_eq!(
            super::check_sigops_cost(cost).is_ok(),
            cost <= super::STANDARD_TX_SIGOPS_COST_MAX
        );
        let vsize = super::virtual_size(weight, cost);
        let scaled = vsize.saturating_mul(crate::transaction::WITNESS_SCALE_FACTOR);
        assert!(scaled >= weight);
        assert!(scaled >= cost.saturating_mul(super::BYTES_PER_SIGOP));
        assert!(
            scaled
                < weight
                    .max(cost.saturating_mul(super::BYTES_PER_SIGOP))
                    .saturating_add(crate::transaction::WITNESS_SCALE_FACTOR)
        );
    }
}

#[cfg(test)]
mod tests {
    use crate::serialize::Decode;

    const PUBKEY: [u8; 33] = [0x02; 33];

    const PUBKEY_UNCOMPRESSED: [u8; 65] = [0x04; 65];

    const CORE_TX_VALID: [(&str, &str, usize, usize); 119] = [
        ("ok", "ok", 4, 158),
        ("ok", "ok", 4, 159),
        ("ok", "ok", 4, 159),
        ("ok", "ok", 4, 158),
        ("ok", "ok", 4, 158),
        ("ok", "ok", 4, 108),
        ("ok", "ok", 4, 225),
        ("scriptpubkey", "bad-txns-nonstandard-inputs", 0, 167),
        ("scriptpubkey", "bad-txns-nonstandard-inputs", 0, 167),
        ("ok", "ok", 4, 402),
        ("scriptpubkey", "bad-txns-nonstandard-inputs", 0, 210),
        ("ok", "ok", 8, 521),
        ("scriptpubkey", "ok", 4, 171),
        ("scriptpubkey", "ok", 4, 171),
        ("scriptpubkey", "ok", 4, 180),
        ("scriptpubkey", "ok", 0, 247),
        ("scriptpubkey", "ok", 0, 247),
        ("ok", "ok", 12, 556),
        ("ok", "bad-txns-nonstandard-inputs", 4, 224),
        ("ok", "ok", 16, 341),
        ("ok", "bad-txns-nonstandard-inputs", 4, 235),
        ("ok", "bad-txns-nonstandard-inputs", 4, 168),
        ("ok", "bad-txns-nonstandard-inputs", 4, 96),
        ("ok", "bad-txns-nonstandard-inputs", 4, 168),
        ("ok", "bad-txns-nonstandard-inputs", 4, 168),
        ("ok", "bad-txns-nonstandard-inputs", 4, 169),
        ("ok", "bad-txns-nonstandard-inputs", 4, 170),
        ("ok", "bad-txns-nonstandard-inputs", 0, 135),
        ("ok", "bad-txns-nonstandard-inputs", 0, 135),
        ("ok", "bad-txns-nonstandard-inputs", 0, 134),
        ("ok", "bad-txns-nonstandard-inputs", 0, 207),
        ("ok", "bad-txns-nonstandard-inputs", 0, 135),
        ("ok", "bad-txns-nonstandard-inputs", 0, 135),
        ("scriptsig-not-pushonly", "ok", 4, 277),
        ("scriptsig-not-pushonly", "ok", 4, 291),
        ("scriptsig-not-pushonly", "ok", 4, 348),
        ("scriptsig-not-pushonly", "ok", 4, 499),
        ("ok", "ok", 12, 527),
        ("ok", "bad-txns-nonstandard-inputs", 4, 380),
        ("scriptpubkey", "bad-txns-nonstandard-inputs", 0, 60),
        ("scriptpubkey", "bad-txns-nonstandard-inputs", 0, 60),
        ("scriptpubkey", "bad-txns-nonstandard-inputs", 0, 60),
        ("scriptpubkey", "bad-txns-nonstandard-inputs", 0, 60),
        ("scriptpubkey", "bad-txns-nonstandard-inputs", 0, 60),
        ("scriptpubkey", "bad-txns-nonstandard-inputs", 0, 60),
        ("scriptpubkey", "bad-txns-nonstandard-inputs", 0, 60),
        ("scriptpubkey", "bad-txns-nonstandard-inputs", 0, 60),
        ("scriptpubkey", "bad-txns-nonstandard-inputs", 0, 60),
        ("scriptpubkey", "bad-txns-nonstandard-inputs", 0, 60),
        (
            "scriptsig-not-pushonly",
            "bad-txns-nonstandard-inputs",
            0,
            62,
        ),
        ("scriptpubkey", "ok", 0, 63),
        ("ok", "ok", 4, 193),
        ("scriptpubkey", "bad-txns-nonstandard-inputs", 0, 60),
        ("scriptpubkey", "bad-txns-nonstandard-inputs", 0, 60),
        ("scriptpubkey", "bad-txns-nonstandard-inputs", 0, 60),
        ("scriptpubkey", "bad-txns-nonstandard-inputs", 0, 60),
        ("scriptpubkey", "bad-txns-nonstandard-inputs", 0, 60),
        ("scriptpubkey", "bad-txns-nonstandard-inputs", 0, 60),
        ("scriptpubkey", "bad-txns-nonstandard-inputs", 0, 60),
        ("scriptpubkey", "bad-txns-nonstandard-inputs", 0, 60),
        ("scriptpubkey", "bad-txns-nonstandard-inputs", 0, 60),
        ("scriptpubkey", "bad-txns-nonstandard-inputs", 0, 60),
        ("scriptpubkey", "bad-txns-nonstandard-inputs", 0, 60),
        ("scriptpubkey", "bad-txns-nonstandard-inputs", 0, 60),
        ("scriptpubkey", "bad-txns-nonstandard-inputs", 0, 60),
        ("scriptpubkey", "bad-txns-nonstandard-inputs", 0, 60),
        ("scriptpubkey", "bad-txns-nonstandard-inputs", 0, 60),
        ("scriptpubkey", "bad-txns-nonstandard-inputs", 0, 60),
        ("scriptpubkey", "bad-txns-nonstandard-inputs", 0, 60),
        ("scriptpubkey", "bad-txns-nonstandard-inputs", 0, 60),
        ("scriptpubkey", "bad-txns-nonstandard-inputs", 0, 60),
        ("scriptpubkey", "bad-txns-nonstandard-inputs", 0, 60),
        ("scriptpubkey", "bad-txns-nonstandard-inputs", 0, 60),
        ("scriptpubkey", "bad-txns-nonstandard-inputs", 0, 60),
        ("scriptpubkey", "bad-txns-nonstandard-inputs", 0, 60),
        ("scriptpubkey", "bad-txns-nonstandard-inputs", 0, 60),
        ("scriptpubkey", "bad-txns-nonstandard-inputs", 0, 60),
        ("scriptpubkey", "bad-txns-nonstandard-inputs", 0, 60),
        ("scriptpubkey", "bad-txns-nonstandard-inputs", 0, 60),
        ("scriptpubkey", "bad-txns-nonstandard-inputs", 0, 60),
        (
            "scriptsig-not-pushonly",
            "bad-txns-nonstandard-inputs",
            0,
            62,
        ),
        ("scriptpubkey", "ok", 0, 63),
        ("version", "ok", 0, 63),
        ("ok", "ok", 5, 113),
        ("ok", "ok", 5, 113),
        ("ok", "ok", 5, 136),
        ("ok", "ok", 5, 148),
        ("scriptpubkey", "bad-txns-nonstandard-inputs", 1, 253),
        ("scriptpubkey", "bad-txns-nonstandard-inputs", 1, 191),
        ("scriptpubkey", "bad-txns-nonstandard-inputs", 1, 201),
        ("scriptpubkey", "bad-txns-nonstandard-inputs", 1, 191),
        ("scriptpubkey", "bad-txns-nonstandard-inputs", 1, 243),
        ("scriptpubkey", "bad-txns-nonstandard-inputs", 1, 191),
        ("scriptpubkey", "bad-txns-nonstandard-inputs", 1, 201),
        ("scriptpubkey", "bad-txns-nonstandard-inputs", 1, 191),
        ("scriptpubkey", "bad-txns-nonstandard-inputs", 1, 191),
        ("scriptpubkey", "bad-txns-nonstandard-inputs", 1, 233),
        ("scriptpubkey", "bad-txns-nonstandard-inputs", 1, 191),
        ("scriptpubkey", "bad-txns-nonstandard-inputs", 0, 191),
        ("scriptpubkey", "bad-witness-nonstandard", 0, 194),
        ("scriptpubkey", "ok", 6, 1423),
        ("scriptpubkey", "bad-txns-nonstandard-inputs", 0, 61),
        ("scriptpubkey", "bad-txns-nonstandard-inputs", 1, 137),
        ("scriptpubkey", "bad-txns-nonstandard-inputs", 0, 61),
        ("scriptpubkey", "bad-txns-nonstandard-inputs", 0, 61),
        ("scriptpubkey", "bad-txns-nonstandard-inputs", 0, 61),
        ("scriptpubkey", "bad-txns-nonstandard-inputs", 0, 61),
        ("scriptpubkey", "ok", 2, 167),
        ("scriptpubkey", "ok", 2, 167),
        ("scriptpubkey", "ok", 0, 257),
        ("ok", "ok", 6, 253),
        ("ok", "ok", 10, 218),
        ("ok", "ok", 10, 218),
        ("ok", "ok", 14, 316),
        ("scriptpubkey", "ok", 4, 242),
        ("scriptpubkey", "ok", 1, 107),
        ("scriptpubkey", "ok", 8, 429),
        ("scriptpubkey", "ok", 2, 153),
        ("scriptpubkey", "ok", 5, 348),
    ];

    const CORE_TX_INVALID: [(&str, &str, usize, usize); 84] = [
        ("ok", "bad-txns-nonstandard-inputs", 4, 158),
        ("scriptpubkey", "bad-txns-nonstandard-inputs", 0, 167),
        ("scriptpubkey", "bad-txns-nonstandard-inputs", 0, 168),
        ("scriptpubkey", "bad-txns-nonstandard-inputs", 0, 167),
        ("scriptpubkey", "ok", 0, 70),
        ("scriptpubkey", "ok", 0, 247),
        ("ok", "ok", 16, 341),
        ("ok", "ok", 4, 157),
        ("ok", "ok", 4, 159),
        ("ok", "ok", 4, 158),
        ("ok", "ok", 4, 158),
        ("ok", "ok", 4, 157),
        ("ok", "bad-txns-nonstandard-inputs", 4, 95),
        ("ok", "bad-txns-nonstandard-inputs", 0, 135),
        ("ok", "bad-txns-nonstandard-inputs", 0, 135),
        ("scriptpubkey", "bad-txns-nonstandard-inputs", 0, 60),
        ("scriptpubkey", "bad-txns-nonstandard-inputs", 0, 60),
        ("scriptpubkey", "bad-txns-nonstandard-inputs", 0, 60),
        ("scriptpubkey", "bad-txns-nonstandard-inputs", 0, 60),
        ("scriptpubkey", "bad-txns-nonstandard-inputs", 0, 60),
        (
            "scriptsig-not-pushonly",
            "bad-txns-nonstandard-inputs",
            0,
            61,
        ),
        ("scriptpubkey", "bad-txns-nonstandard-inputs", 0, 60),
        ("scriptpubkey", "bad-txns-nonstandard-inputs", 0, 60),
        (
            "scriptsig-not-pushonly",
            "bad-txns-nonstandard-inputs",
            0,
            64,
        ),
        ("scriptpubkey", "bad-txns-nonstandard-inputs", 0, 60),
        (
            "scriptsig-not-pushonly",
            "bad-txns-nonstandard-inputs",
            0,
            62,
        ),
        ("scriptpubkey", "bad-txns-nonstandard-inputs", 0, 101),
        ("scriptpubkey", "bad-txns-nonstandard-inputs", 0, 60),
        (
            "scriptsig-not-pushonly",
            "bad-txns-nonstandard-inputs",
            0,
            62,
        ),
        ("scriptpubkey", "bad-txns-nonstandard-inputs", 0, 60),
        ("scriptpubkey", "bad-txns-nonstandard-inputs", 0, 60),
        ("scriptpubkey", "bad-txns-nonstandard-inputs", 0, 60),
        ("scriptpubkey", "bad-txns-nonstandard-inputs", 0, 60),
        ("scriptpubkey", "bad-txns-nonstandard-inputs", 0, 60),
        ("scriptpubkey", "bad-txns-nonstandard-inputs", 0, 60),
        (
            "scriptsig-not-pushonly",
            "bad-txns-nonstandard-inputs",
            0,
            62,
        ),
        ("scriptpubkey", "ok", 0, 63),
        ("ok", "ok", 4, 193),
        ("scriptpubkey", "bad-txns-nonstandard-inputs", 0, 60),
        ("scriptpubkey", "bad-txns-nonstandard-inputs", 0, 60),
        ("scriptpubkey", "bad-txns-nonstandard-inputs", 0, 60),
        ("scriptpubkey", "bad-txns-nonstandard-inputs", 0, 60),
        ("scriptpubkey", "bad-txns-nonstandard-inputs", 0, 60),
        ("scriptpubkey", "bad-txns-nonstandard-inputs", 0, 60),
        ("scriptpubkey", "bad-txns-nonstandard-inputs", 0, 60),
        ("scriptpubkey", "bad-txns-nonstandard-inputs", 0, 60),
        ("scriptpubkey", "bad-txns-nonstandard-inputs", 0, 60),
        ("scriptpubkey", "bad-txns-nonstandard-inputs", 0, 60),
        ("scriptpubkey", "bad-txns-nonstandard-inputs", 0, 60),
        ("scriptpubkey", "bad-txns-nonstandard-inputs", 0, 60),
        (
            "scriptsig-not-pushonly",
            "bad-txns-nonstandard-inputs",
            0,
            62,
        ),
        ("scriptpubkey", "ok", 0, 63),
        ("scriptpubkey", "bad-txns-nonstandard-inputs", 0, 60),
        ("scriptpubkey", "bad-txns-nonstandard-inputs", 0, 60),
        ("scriptpubkey", "bad-txns-nonstandard-inputs", 0, 191),
        ("scriptpubkey", "bad-txns-nonstandard-inputs", 0, 201),
        ("scriptpubkey", "bad-txns-nonstandard-inputs", 1, 191),
        ("scriptpubkey", "bad-txns-nonstandard-inputs", 1, 191),
        ("scriptpubkey", "bad-txns-nonstandard-inputs", 1, 191),
        ("scriptpubkey", "bad-witness-nonstandard", 0, 194),
        ("scriptpubkey", "bad-txns-nonstandard-inputs", 0, 63),
        ("scriptpubkey", "ok", 0, 63),
        ("scriptpubkey", "bad-txns-nonstandard-inputs", 0, 63),
        ("scriptpubkey", "bad-txns-nonstandard-inputs", 0, 62),
        ("scriptpubkey", "ok", 0, 257),
        ("scriptpubkey", "ok", 0, 63),
        ("ok", "ok", 0, 95),
        ("scriptpubkey", "bad-txns-nonstandard-inputs", 0, 61),
        ("scriptpubkey", "ok", 4, 242),
        ("scriptpubkey", "ok", 1, 107),
        ("scriptpubkey", "ok", 8, 429),
        ("scriptpubkey", "ok", 2, 153),
        ("ok", "bad-txns-nonstandard-inputs", 0, 135),
        ("ok", "bad-txns-nonstandard-inputs", 0, 135),
        ("ok", "bad-txns-nonstandard-inputs", 0, 134),
        ("ok", "bad-txns-nonstandard-inputs", 0, 207),
        ("ok", "bad-txns-nonstandard-inputs", 0, 135),
        ("ok", "bad-txns-nonstandard-inputs", 0, 135),
        ("scriptsig-not-pushonly", "ok", 4, 277),
        ("scriptsig-not-pushonly", "ok", 4, 291),
        ("scriptsig-not-pushonly", "ok", 4, 348),
        ("scriptsig-not-pushonly", "ok", 4, 499),
        ("ok", "ok", 12, 527),
        ("ok", "bad-txns-nonstandard-inputs", 4, 380),
    ];

    fn decode(raw: &str) -> crate::transaction::Transaction {
        let bytes = crate::fixtures::hex(raw);
        let mut input = bytes.as_slice();
        let transaction = crate::transaction::Transaction::decode(&mut input).unwrap();
        assert!(input.is_empty());
        transaction
    }

    fn push(data: &[u8]) -> Vec<u8> {
        let mut script = match data.len() {
            0..=75 => vec![u8::try_from(data.len()).unwrap()],
            76..=255 => vec![
                crate::script::OP_PUSHDATA1,
                u8::try_from(data.len()).unwrap(),
            ],
            256..=65_535 => {
                let mut prefix = vec![crate::script::OP_PUSHDATA2];
                prefix.extend_from_slice(&u16::try_from(data.len()).unwrap().to_le_bytes());
                prefix
            }
            _ => {
                let mut prefix = vec![crate::script::OP_PUSHDATA4];
                prefix.extend_from_slice(&u32::try_from(data.len()).unwrap().to_le_bytes());
                prefix
            }
        };
        script.extend_from_slice(data);
        script
    }

    fn witness(items: &[Vec<u8>]) -> crate::transaction::Witness {
        let mut bytes = Vec::new();
        crate::serialize::write_compact_size(&mut bytes, items.len());
        for item in items {
            crate::serialize::write_string(&mut bytes, item);
        }
        let mut input = bytes.as_slice();
        let witness = crate::transaction::Witness::decode(&mut input).unwrap();
        assert!(input.is_empty());
        witness
    }

    fn input(vout: u32, script_sig: Vec<u8>, items: &[Vec<u8>]) -> crate::transaction::TxIn {
        crate::transaction::TxIn {
            previous_output: crate::transaction::OutPoint {
                txid: bitcoin_hashes::sha256d::Hash::from_byte_array([1; 32]),
                vout,
            },
            script_sig,
            sequence: u32::MAX,
            witness: witness(items),
        }
    }

    fn output(value: i64, script_pubkey: Vec<u8>) -> crate::transaction::TxOut {
        crate::transaction::TxOut {
            value,
            script_pubkey,
        }
    }

    fn p2pkh() -> Vec<u8> {
        let mut script = vec![crate::script::OP_DUP, crate::script::OP_HASH160, 20];
        script.extend_from_slice(&[0; 20]);
        script.extend_from_slice(&[crate::script::OP_EQUALVERIFY, crate::script::OP_CHECKSIG]);
        script
    }

    fn p2sh() -> Vec<u8> {
        let mut script = vec![crate::script::OP_HASH160, 20];
        script.extend_from_slice(&[0; 20]);
        script.push(crate::script::OP_EQUAL);
        script
    }

    fn witness_program(version: u8, size: usize) -> Vec<u8> {
        let mut script = vec![version, u8::try_from(size).unwrap()];
        script.extend(std::iter::repeat_n(0, size));
        script
    }

    fn p2wpkh() -> Vec<u8> {
        witness_program(crate::script::OP_0, 20)
    }

    fn p2wsh() -> Vec<u8> {
        witness_program(crate::script::OP_0, 32)
    }

    fn p2tr() -> Vec<u8> {
        witness_program(crate::script::OP_1, 32)
    }

    fn p2pk(key: &[u8]) -> Vec<u8> {
        let mut script = push(key);
        script.push(crate::script::OP_CHECKSIG);
        script
    }

    fn multisig(required: u8, keys: usize) -> Vec<u8> {
        let mut script = vec![crate::script::OP_1_OFFSET + required];
        for _ in 0..keys {
            script.extend(push(&PUBKEY));
        }
        script.push(crate::script::OP_1_OFFSET + u8::try_from(keys).unwrap());
        script.push(crate::script::OP_CHECKMULTISIG);
        script
    }

    fn op_return(data: &[u8]) -> Vec<u8> {
        let mut script = vec![crate::script::OP_RETURN];
        script.extend(push(data));
        script
    }

    fn base() -> crate::transaction::Transaction {
        transaction(
            1,
            vec![input(1, push(&[0; 65]), &[])],
            vec![output(90_000_000, p2pkh())],
        )
    }

    fn transaction(
        version: u32,
        inputs: Vec<crate::transaction::TxIn>,
        outputs: Vec<crate::transaction::TxOut>,
    ) -> crate::transaction::Transaction {
        crate::transaction::Transaction::new(version, inputs, outputs, 0).unwrap()
    }

    fn with_outputs(outputs: Vec<crate::transaction::TxOut>) -> crate::transaction::Transaction {
        transaction(1, base().inputs().to_vec(), outputs)
    }

    fn with_script_sig(script_sig: Vec<u8>) -> crate::transaction::Transaction {
        transaction(
            1,
            vec![input(1, script_sig, &[])],
            base().outputs().to_vec(),
        )
    }

    fn reject_reason(reject: super::Reject) -> String {
        crate::mempool_accept::Rule::from(reject).name().to_string()
    }

    fn reason(result: Result<(), super::Reject>) -> String {
        result.map_or_else(reject_reason, |()| String::from("ok"))
    }

    fn standard(transaction: &crate::transaction::Transaction) -> String {
        reason(super::check_transaction(transaction))
    }

    fn spend(
        inputs: Vec<crate::transaction::TxIn>,
        spent_scripts: &[Vec<u8>],
    ) -> (
        crate::transaction::CheckedRegularTransaction,
        Vec<crate::transaction::SpendableOutput>,
    ) {
        assert_eq!(inputs.len(), spent_scripts.len());
        let checked = crate::transaction::HashedTransaction::new(transaction(
            2,
            inputs,
            vec![output(1_000, p2wpkh())],
        ))
        .into_checked_regular(&mut std::collections::HashSet::new())
        .unwrap();
        let spent = spent_scripts
            .iter()
            .map(|script| {
                crate::transaction::SpendableOutput::new(
                    crate::transaction::Amount::from_satoshis(1_000).unwrap(),
                    crate::transaction::SpendableScript::new(script.clone()).unwrap(),
                )
            })
            .collect();
        (checked, spent)
    }

    fn inputs_standard(inputs: Vec<crate::transaction::TxIn>, spent_scripts: &[Vec<u8>]) -> String {
        let (checked, spent) = spend(inputs, spent_scripts);
        let mut iter = spent.iter();
        let resolved = checked.resolve_inputs(|_| iter.next()).unwrap();
        reason(super::check_inputs(&resolved, |output| output))
    }

    fn sigops_cost(inputs: Vec<crate::transaction::TxIn>, spent_scripts: &[Vec<u8>]) -> usize {
        let (checked, spent) = spend(inputs, spent_scripts);
        let mut iter = spent.iter();
        let resolved = checked.resolve_inputs(|_| iter.next()).unwrap();
        super::sigops_cost(&resolved, |output| output)
    }

    fn fixture_spent_outputs(
        prevouts: &[crate::fixtures::Prevout],
        transaction: &crate::transaction::CheckedRegularTransaction,
    ) -> Vec<crate::transaction::SpendableOutput> {
        transaction
            .inputs()
            .map(|input| {
                let (_, _, script_pubkey, amount) = prevouts
                    .iter()
                    .find(|(txid, vout, _, _)| {
                        let mut txid = crate::fixtures::hex(txid);
                        txid.reverse();
                        let previous_output = crate::transaction::OutPoint {
                            txid: bitcoin_hashes::sha256d::Hash::from_byte_array(
                                txid.try_into().unwrap(),
                            ),
                            vout: *vout,
                        };
                        crate::transaction::NonNullOutPoint::new(previous_output)
                            == Some(input.previous_output())
                    })
                    .unwrap();
                crate::transaction::SpendableOutput::new(
                    crate::transaction::Amount::from_satoshis(*amount).unwrap(),
                    crate::transaction::SpendableScript::new(crate::fixtures::hex(script_pubkey))
                        .unwrap(),
                )
            })
            .collect()
    }

    fn assert_core_results(
        rows: &[(&[crate::fixtures::Prevout], &str, &str)],
        expected: &[(&str, &str, usize, usize)],
    ) {
        assert_eq!(rows.len(), expected.len());
        for ((prevouts, raw, _), &(standard_reason, inputs_reason, cost, vsize)) in
            rows.iter().zip(expected)
        {
            let transaction = decode(raw);
            let weight = transaction.weight();
            assert_eq!(standard(&transaction), standard_reason, "{raw}");
            let checked = crate::transaction::HashedTransaction::new(transaction)
                .into_checked_regular(&mut std::collections::HashSet::new())
                .unwrap();
            let outputs = fixture_spent_outputs(prevouts, &checked);
            let mut iter = outputs.iter();
            let resolved = checked.resolve_inputs(|_| iter.next()).unwrap();
            assert_eq!(
                reason(super::check_inputs(&resolved, |output| output)),
                inputs_reason,
                "{raw}"
            );
            let actual_cost = super::sigops_cost(&resolved, |output| output);
            assert_eq!(actual_cost, cost, "{raw}");
            assert_eq!(super::virtual_size(weight, actual_cost), vsize, "{raw}");
        }
    }

    #[test]
    fn core_valid_transactions_get_the_policy_results_of_core() {
        assert_core_results(&crate::fixtures::tx_valid::TX_VALID, &CORE_TX_VALID);
    }

    #[test]
    fn core_invalid_transactions_get_the_policy_results_of_core() {
        assert_core_results(&crate::fixtures::tx_invalid::TX_INVALID, &CORE_TX_INVALID);
    }

    #[test]
    fn reject_reasons_are_the_strings_of_core() {
        let reasons = [
            (super::Reject::Version, "version"),
            (super::Reject::TxSize, "tx-size"),
            (super::Reject::ScriptSigSize, "scriptsig-size"),
            (
                super::Reject::ScriptSigNotPushOnly,
                "scriptsig-not-pushonly",
            ),
            (super::Reject::ScriptPubKey, "scriptpubkey"),
            (super::Reject::Dust, "dust"),
            (super::Reject::TxSizeSmall, "tx-size-small"),
            (
                super::Reject::NonStandardInputs,
                "bad-txns-nonstandard-inputs",
            ),
            (super::Reject::NonStandardWitness, "bad-witness-nonstandard"),
            (super::Reject::SigOpsCostTooHigh, "bad-txns-too-many-sigops"),
        ];
        for (reject, expected) in reasons {
            assert_eq!(reject_reason(reject), expected);
        }
    }

    #[test]
    fn version_must_be_one_to_three() {
        for (version, expected) in [
            (0, "version"),
            (1, "ok"),
            (2, "ok"),
            (3, "ok"),
            (4, "version"),
            (u32::MAX, "version"),
        ] {
            let transaction =
                transaction(version, base().inputs().to_vec(), base().outputs().to_vec());
            assert_eq!(standard(&transaction), expected, "{version}");
        }
    }

    #[test]
    fn weight_is_at_most_four_hundred_thousand() {
        let inputs: Vec<crate::transaction::TxIn> =
            (0..2438).map(|vout| input(vout, Vec::new(), &[])).collect();
        let at_limit = transaction(1, inputs.clone(), vec![output(0, op_return(&[0; 19]))]);
        assert_eq!(at_limit.weight(), 400_000);
        assert_eq!(standard(&at_limit), "ok");
        let above = transaction(1, inputs, vec![output(0, op_return(&[0; 20]))]);
        assert_eq!(above.weight(), 400_004);
        assert_eq!(standard(&above), "tx-size");
    }

    #[test]
    fn op_return_data_is_bounded_only_by_the_weight() {
        let fits = with_outputs(vec![output(0, op_return(&[0; 99_864]))]);
        assert_eq!(fits.size_without_witness(), 100_000);
        assert_eq!(standard(&fits), "ok");
        let above = with_outputs(vec![output(0, op_return(&[0; 99_865]))]);
        assert_eq!(standard(&above), "tx-size");
        let two = with_outputs(vec![
            output(0, op_return(&[0; 49_950])),
            output(0, op_return(&[0; 49_903])),
        ]);
        assert_eq!(two.size_without_witness(), 100_000);
        assert_eq!(standard(&two), "ok");
    }

    #[test]
    fn non_witness_size_is_at_least_sixty_five() {
        let small = transaction(
            1,
            vec![input(0, Vec::new(), &[])],
            vec![output(0, op_return(&[0; 2]))],
        );
        assert_eq!(small.size_without_witness(), 64);
        assert_eq!(standard(&small), "tx-size-small");
        let enough = transaction(
            1,
            vec![input(0, Vec::new(), &[])],
            vec![output(0, op_return(&[0; 3]))],
        );
        assert_eq!(enough.size_without_witness(), 65);
        assert_eq!(standard(&enough), "ok");
        let witness = transaction(
            1,
            vec![input(0, Vec::new(), &[vec![0; 100]])],
            vec![output(0, op_return(&[0; 2]))],
        );
        assert_eq!(standard(&witness), "tx-size-small");
    }

    #[test]
    fn standard_checks_come_before_tx_size_small() {
        let small = |version: u32, script_sig: Vec<u8>, script_pubkey: Vec<u8>| {
            let transaction = transaction(
                version,
                vec![input(0, script_sig, &[])],
                vec![output(0, script_pubkey)],
            );
            assert!(transaction.size_without_witness() < 65);
            standard(&transaction)
        };
        assert_eq!(small(1, Vec::new(), op_return(&[])), "tx-size-small");
        assert_eq!(small(0, Vec::new(), op_return(&[])), "version");
        assert_eq!(
            small(1, vec![crate::script::OP_CHECKSIG], op_return(&[])),
            "scriptsig-not-pushonly"
        );
        assert_eq!(
            small(1, Vec::new(), vec![crate::script::OP_1]),
            "scriptpubkey"
        );
    }

    #[test]
    fn script_sig_is_at_most_1650_bytes() {
        let at_limit = push(&[0; 1647]);
        assert_eq!(at_limit.len(), 1650);
        assert_eq!(standard(&with_script_sig(at_limit)), "ok");
        let above = push(&[0; 1648]);
        assert_eq!(above.len(), 1651);
        assert_eq!(standard(&with_script_sig(above)), "scriptsig-size");
    }

    #[test]
    fn script_sig_is_push_only() {
        let mut script_sig = vec![
            crate::script::OP_1,
            crate::script::OP_0,
            crate::script::OP_1NEGATE,
            crate::script::OP_16,
        ];
        script_sig.extend(push(&[0; 75]));
        script_sig.extend(push(&[0; 235]));
        script_sig.extend(push(&[0; 1234]));
        script_sig.push(crate::script::OP_1 + 8);
        assert_eq!(standard(&with_script_sig(script_sig.clone())), "ok");
        let opcode_positions = [0, 1, 2, 3, script_sig.len() - 1];
        let non_push_ops = [
            0x61, 0x69, 0x63, 0x7b, 0x6f, 0x82, 0x87, 0x93, 0x94, 0xaa, 0xab, 0xac, 0xb1,
        ];
        for position in opcode_positions {
            for opcode in non_push_ops {
                let mut changed = script_sig.clone();
                changed[position] = opcode;
                assert_eq!(
                    standard(&with_script_sig(changed)),
                    "scriptsig-not-pushonly",
                    "{position} {opcode}"
                );
            }
        }
        assert_eq!(
            standard(&with_script_sig(vec![crate::script::OP_PUSHDATA1, 2, 0])),
            "scriptsig-not-pushonly"
        );
        assert_eq!(
            standard(&with_script_sig(vec![super::OP_RESERVED; 65])),
            "ok"
        );
    }

    #[test]
    fn op_return_outputs_carry_pushes_only() {
        let mut reserved = vec![
            crate::script::OP_RETURN,
            super::OP_RESERVED,
            crate::script::OP_1NEGATE,
            crate::script::OP_0,
        ];
        reserved.extend(push(&[1]));
        reserved.extend(crate::script::OP_1 + 1..=crate::script::OP_16);
        let mut big_push = vec![crate::script::OP_RETURN, crate::script::OP_0];
        big_push.extend(push(&[1]));
        big_push.push(crate::script::OP_1 + 1);
        big_push.extend(push(&[0xff; 37]));
        for script in [
            vec![crate::script::OP_RETURN],
            op_return(&[]),
            reserved,
            big_push,
        ] {
            assert_eq!(
                standard(&with_outputs(vec![output(0, script.clone())])),
                "ok",
                "{script:?}"
            );
        }
        assert_eq!(
            standard(&with_outputs(vec![output(
                0,
                vec![crate::script::OP_RETURN; 2]
            )])),
            "scriptpubkey"
        );
        assert_eq!(
            standard(&with_outputs(vec![output(
                0,
                vec![crate::script::OP_RETURN, 1]
            )])),
            "scriptpubkey"
        );
    }

    #[test]
    fn output_types_match_the_solver_of_core() {
        let mut anchor_v2 = super::PAY_TO_ANCHOR.to_vec();
        anchor_v2[0] = crate::script::OP_1 + 1;
        let mut wrong_p2sh = vec![crate::script::OP_HASH160, 21];
        wrong_p2sh.extend_from_slice(&[1; 21]);
        wrong_p2sh.push(crate::script::OP_EQUAL);
        let mut wrong_p2pkh = vec![crate::script::OP_DUP, crate::script::OP_HASH160];
        wrong_p2pkh.extend(push(&PUBKEY));
        wrong_p2pkh.extend_from_slice(&[crate::script::OP_EQUALVERIFY, crate::script::OP_CHECKSIG]);
        let mut multisig_0_of_2 = vec![crate::script::OP_0];
        multisig_0_of_2.extend(push(&PUBKEY));
        multisig_0_of_2.extend_from_slice(&[crate::script::OP_1, crate::script::OP_CHECKMULTISIG]);
        let mut multisig_bad_key = vec![crate::script::OP_1];
        multisig_bad_key.extend(push(&[0x05; 33]));
        multisig_bad_key.extend_from_slice(&[crate::script::OP_1, crate::script::OP_CHECKMULTISIG]);
        let mut multisig_trailing = multisig(1, 1);
        multisig_trailing.push(crate::script::OP_CHECKMULTISIG);
        let mut multisig_pushdata_key = vec![crate::script::OP_1, crate::script::OP_PUSHDATA1, 33];
        multisig_pushdata_key.extend_from_slice(&PUBKEY);
        multisig_pushdata_key
            .extend_from_slice(&[crate::script::OP_1, crate::script::OP_CHECKMULTISIG]);
        let mut p2pk_bad_prefix = vec![33];
        p2pk_bad_prefix.extend_from_slice(&[0x04; 33]);
        p2pk_bad_prefix.push(crate::script::OP_CHECKSIG);
        let cases = [
            (p2pk(&PUBKEY), super::OutputType::PubKey),
            (p2pk(&PUBKEY_UNCOMPRESSED), super::OutputType::PubKey),
            (p2pk(&[0x03; 33]), super::OutputType::PubKey),
            (p2pk(&[0x06; 65]), super::OutputType::PubKey),
            (p2pk(&[0x07; 65]), super::OutputType::PubKey),
            (p2pk(&[0x01; 30]), super::OutputType::NonStandard),
            (p2pk_bad_prefix, super::OutputType::NonStandard),
            (p2pkh(), super::OutputType::PubKeyHash),
            (wrong_p2pkh, super::OutputType::NonStandard),
            (p2sh(), super::OutputType::ScriptHash),
            (wrong_p2sh, super::OutputType::NonStandard),
            (multisig(1, 2), super::OutputType::Multisig { keys: 2 }),
            (multisig(2, 2), super::OutputType::Multisig { keys: 2 }),
            (multisig(1, 1), super::OutputType::Multisig { keys: 1 }),
            (multisig(2, 1), super::OutputType::NonStandard),
            (multisig(1, 0), super::OutputType::NonStandard),
            (multisig_0_of_2, super::OutputType::NonStandard),
            (multisig_bad_key, super::OutputType::NonStandard),
            (multisig_trailing, super::OutputType::NonStandard),
            (
                multisig_pushdata_key,
                super::OutputType::Multisig { keys: 1 },
            ),
            (vec![crate::script::OP_RETURN], super::OutputType::NullData),
            (op_return(&[0; 80]), super::OutputType::NullData),
            (
                vec![crate::script::OP_RETURN, 1, 75, 0x93],
                super::OutputType::NonStandard,
            ),
            (p2wpkh(), super::OutputType::WitnessV0KeyHash),
            (p2wsh(), super::OutputType::WitnessV0ScriptHash),
            (
                witness_program(crate::script::OP_0, 19),
                super::OutputType::NonStandard,
            ),
            (p2tr(), super::OutputType::WitnessV1Taproot),
            (
                witness_program(crate::script::OP_1, 31),
                super::OutputType::WitnessUnknown,
            ),
            (
                witness_program(crate::script::OP_1, 33),
                super::OutputType::WitnessUnknown,
            ),
            (
                witness_program(crate::script::OP_16, 40),
                super::OutputType::WitnessUnknown,
            ),
            (super::PAY_TO_ANCHOR.to_vec(), super::OutputType::Anchor),
            (anchor_v2, super::OutputType::WitnessUnknown),
            (
                vec![crate::script::OP_1, 2, 0xff, 0xff],
                super::OutputType::WitnessUnknown,
            ),
            (vec![crate::script::OP_1], super::OutputType::NonStandard),
            (Vec::new(), super::OutputType::NonStandard),
        ];
        for (script, expected) in cases {
            assert_eq!(super::output_type(&script), expected, "{script:?}");
        }
    }

    #[test]
    fn multisig_counts_are_small_integers_or_minimal_pushes_up_to_twenty() {
        let keys = |count: usize, number: &[u8]| {
            let mut script = vec![crate::script::OP_1];
            for _ in 0..count {
                script.extend(push(&PUBKEY));
            }
            script.extend_from_slice(number);
            script.push(crate::script::OP_CHECKMULTISIG);
            super::output_type(&script)
        };
        assert_eq!(
            keys(16, &[crate::script::OP_16]),
            super::OutputType::Multisig { keys: 16 }
        );
        assert_eq!(keys(17, &[1, 17]), super::OutputType::Multisig { keys: 17 });
        assert_eq!(keys(20, &[1, 20]), super::OutputType::Multisig { keys: 20 });
        assert_eq!(keys(21, &[1, 21]), super::OutputType::NonStandard);
        assert_eq!(keys(16, &[1, 16]), super::OutputType::NonStandard);
        assert_eq!(
            keys(17, &[crate::script::OP_PUSHDATA1, 1, 17]),
            super::OutputType::NonStandard
        );
        assert_eq!(keys(17, &[2, 17, 0]), super::OutputType::NonStandard);
        let mut seventeen_required = vec![1, 17];
        for _ in 0..17 {
            seventeen_required.extend(push(&PUBKEY));
        }
        seventeen_required.extend_from_slice(&[1, 17, crate::script::OP_CHECKMULTISIG]);
        assert_eq!(
            super::output_type(&seventeen_required),
            super::OutputType::Multisig { keys: 17 }
        );
        let mut eighteen_of_seventeen = vec![1, 18];
        eighteen_of_seventeen.extend_from_slice(&seventeen_required[2..]);
        assert_eq!(
            super::output_type(&eighteen_of_seventeen),
            super::OutputType::NonStandard
        );
    }

    #[test]
    fn bare_multisig_is_standard_up_to_three_keys() {
        for (script, expected) in [
            (multisig(1, 1), "ok"),
            (multisig(1, 3), "ok"),
            (multisig(3, 3), "ok"),
            (multisig(1, 4), "scriptpubkey"),
            (multisig(2, 1), "scriptpubkey"),
        ] {
            assert_eq!(
                standard(&with_outputs(vec![output(1_000, script.clone())])),
                expected,
                "{script:?}"
            );
        }
    }

    #[test]
    fn dust_thresholds_match_core() {
        let mut cases = vec![
            (p2pk(&PUBKEY), 576),
            (p2pk(&PUBKEY_UNCOMPRESSED), 672),
            (p2pkh(), 546),
            (p2sh(), 540),
            (p2wpkh(), 294),
            (p2wsh(), 330),
            (p2tr(), 330),
            (super::PAY_TO_ANCHOR.to_vec(), 240),
        ];
        for version in crate::script::OP_1..=crate::script::OP_16 {
            cases.push((witness_program(version, 2), 240));
        }
        for (script, threshold) in cases {
            let dust_output = output(0, script.clone());
            let single = with_outputs(vec![output(threshold, script.clone()), dust_output.clone()]);
            assert_eq!(standard(&single), "ok", "{script:?}");
            let double = with_outputs(vec![output(threshold - 1, script.clone()), dust_output]);
            assert_eq!(standard(&double), "dust", "{script:?}");
        }
    }

    #[test]
    fn unspendable_outputs_are_never_dust_unless_negative() {
        let op_return_output = output(0, op_return(&[0; 10]));
        assert_eq!(super::dust_threshold(&op_return_output), 0);
        assert!(!super::is_dust(&op_return_output));
        let too_big = output(
            0,
            vec![crate::script::OP_1; crate::script::SCRIPT_SIZE_MAX + 1],
        );
        assert_eq!(super::dust_threshold(&too_big), 0);
        assert!(super::is_dust(&output(-1, op_return(&[]))));
        let big = output(0, vec![crate::script::OP_1; crate::script::SCRIPT_SIZE_MAX]);
        assert_eq!(super::dust_threshold(&big), 3 * (8 + 3 + 10_000 + 148));
    }

    #[test]
    fn one_dust_output_is_allowed_and_two_are_not() {
        let one = with_outputs(vec![output(546, p2pkh()), output(0, p2pkh())]);
        assert_eq!(standard(&one), "ok");
        let checked_one = crate::transaction::HashedTransaction::new(one)
            .into_checked_regular(&mut std::collections::HashSet::new())
            .unwrap();
        assert_eq!(
            super::dust_outputs(&checked_one).collect::<Vec<_>>(),
            vec![1]
        );
        let two = with_outputs(vec![
            output(546, p2pkh()),
            output(0, p2pkh()),
            output(0, p2wpkh()),
        ]);
        assert_eq!(standard(&two), "dust");
        let checked_two = crate::transaction::HashedTransaction::new(two)
            .into_checked_regular(&mut std::collections::HashSet::new())
            .unwrap();
        assert_eq!(
            super::dust_outputs(&checked_two).collect::<Vec<_>>(),
            vec![1, 2]
        );
    }

    fn max_sigops_redeem_script() -> Vec<u8> {
        let mut script = vec![crate::script::OP_0];
        script.extend(push(&PUBKEY));
        for _ in 0..super::P2SH_SIGOPS_MAX - 1 {
            script.extend_from_slice(&[0x6e, crate::script::OP_CHECKSIG, 0x75]);
        }
        script.extend_from_slice(&[crate::script::OP_CHECKSIG, 0x91]);
        assert_eq!(
            crate::transaction::accurate_sigop_count(&script),
            super::P2SH_SIGOPS_MAX
        );
        script
    }

    #[test]
    fn legacy_sigops_of_all_inputs_are_at_most_2500() {
        let redeem = push(&max_sigops_redeem_script());
        let p2sh_inputs = |count: u32| -> Vec<crate::transaction::TxIn> {
            (0..count)
                .map(|vout| input(vout, redeem.clone(), &[]))
                .collect()
        };
        let p2sh_scripts = |count: usize| vec![p2sh(); count];
        assert_eq!(inputs_standard(p2sh_inputs(166), &p2sh_scripts(166)), "ok");
        assert_eq!(
            inputs_standard(p2sh_inputs(167), &p2sh_scripts(167)),
            "bad-txns-nonstandard-inputs"
        );
        let with_p2pk = |p2pk_count: u32| {
            let mut inputs = p2sh_inputs(166);
            let mut scripts = p2sh_scripts(166);
            for vout in 0..p2pk_count {
                inputs.push(input(1_000 + vout, Vec::new(), &[]));
                scripts.push(p2pk(&PUBKEY));
            }
            for (vout, script) in [(2_000, p2wpkh()), (2_001, p2wsh()), (2_002, p2tr())] {
                inputs.push(input(vout, Vec::new(), &[]));
                scripts.push(script);
            }
            inputs_standard(inputs, &scripts)
        };
        assert_eq!(with_p2pk(10), "ok");
        assert_eq!(with_p2pk(11), "bad-txns-nonstandard-inputs");
    }

    #[test]
    fn legacy_sigops_count_the_script_sig_and_bare_spent_scripts() {
        let redeem = push(&max_sigops_redeem_script());
        let spend_with = |extra: Vec<(Vec<u8>, Vec<u8>)>| {
            let mut inputs: Vec<crate::transaction::TxIn> = (0..166)
                .map(|vout| input(vout, redeem.clone(), &[]))
                .collect();
            let mut scripts = vec![p2sh(); 166];
            for (index, (script_sig, script)) in extra.into_iter().enumerate() {
                inputs.push(input(
                    1_000 + u32::try_from(index).unwrap(),
                    script_sig,
                    &[],
                ));
                scripts.push(script);
            }
            inputs_standard(inputs, &scripts)
        };
        let checksigs = |count: usize| vec![crate::script::OP_CHECKSIG; count];
        assert_eq!(spend_with(vec![(checksigs(9), p2pkh())]), "ok");
        assert_eq!(
            spend_with(vec![(checksigs(10), p2pkh())]),
            "bad-txns-nonstandard-inputs"
        );
        let multisigs = |count: usize| vec![(Vec::new(), multisig(1, 3)); count];
        let mut three = multisigs(3);
        three.push((Vec::new(), p2pk(&PUBKEY)));
        assert_eq!(spend_with(three), "ok");
        assert_eq!(spend_with(multisigs(4)), "bad-txns-nonstandard-inputs");
    }

    #[test]
    fn p2sh_redeem_scripts_have_at_most_fifteen_sigops() {
        let mut sixteen = max_sigops_redeem_script();
        sixteen.insert(0, crate::script::OP_CHECKSIG);
        assert_eq!(
            inputs_standard(
                vec![input(0, push(&max_sigops_redeem_script()), &[])],
                &[p2sh()]
            ),
            "ok"
        );
        assert_eq!(
            inputs_standard(vec![input(0, push(&sixteen), &[])], &[p2sh()]),
            "bad-txns-nonstandard-inputs"
        );
    }

    #[test]
    fn spent_outputs_have_a_standard_type() {
        for (script, expected) in [
            (vec![crate::script::OP_1], "bad-txns-nonstandard-inputs"),
            (
                witness_program(crate::script::OP_1 + 1, 32),
                "bad-txns-nonstandard-inputs",
            ),
            (
                witness_program(crate::script::OP_1, 31),
                "bad-txns-nonstandard-inputs",
            ),
            (p2pkh(), "ok"),
            (p2pk(&PUBKEY), "ok"),
            (multisig(1, 3), "ok"),
            (multisig(1, 4), "ok"),
            (super::PAY_TO_ANCHOR.to_vec(), "ok"),
            (p2wpkh(), "ok"),
            (p2wsh(), "ok"),
            (p2tr(), "ok"),
        ] {
            assert_eq!(
                inputs_standard(
                    vec![input(0, Vec::new(), &[])],
                    std::slice::from_ref(&script)
                ),
                expected,
                "{script:?}"
            );
        }
    }

    #[test]
    fn p2sh_spends_need_a_redeem_script_on_the_stack() {
        let p2sh_spend =
            |script_sig: Vec<u8>| inputs_standard(vec![input(0, script_sig, &[])], &[p2sh()]);
        assert_eq!(p2sh_spend(Vec::new()), "bad-txns-nonstandard-inputs");
        assert_eq!(p2sh_spend(vec![crate::script::OP_0]), "ok");
        assert_eq!(p2sh_spend(vec![crate::script::OP_1NEGATE]), "ok");
        assert_eq!(p2sh_spend(vec![crate::script::OP_16]), "ok");
        assert_eq!(p2sh_spend(push(&[0; 520])), "ok");
        assert_eq!(p2sh_spend(push(&[0; 521])), "bad-txns-nonstandard-inputs");
        assert_eq!(
            p2sh_spend(vec![super::OP_RESERVED]),
            "bad-txns-nonstandard-inputs"
        );
        assert_eq!(
            p2sh_spend(vec![crate::script::OP_PUSHDATA1, 2, 0]),
            "bad-txns-nonstandard-inputs"
        );
        assert_eq!(p2sh_spend(vec![crate::script::OP_0; 1_000]), "ok");
        assert_eq!(
            p2sh_spend(vec![crate::script::OP_0; 1_001]),
            "bad-txns-nonstandard-inputs"
        );
        assert_eq!(
            p2sh_spend(vec![
                crate::script::OP_0;
                crate::script::SCRIPT_SIZE_MAX + 1
            ]),
            "bad-txns-nonstandard-inputs"
        );
        assert_eq!(
            p2sh_spend(vec![crate::script::OP_0, crate::script::OP_CHECKSIG]),
            "bad-txns-nonstandard-inputs"
        );
    }

    #[test]
    fn redeem_script_is_the_top_of_the_stack() {
        assert_eq!(super::redeem_script(&[]), None);
        assert_eq!(
            super::redeem_script(&[crate::script::OP_0]),
            Some(super::StackTop::Data(&[]))
        );
        assert_eq!(
            super::redeem_script(&[crate::script::OP_1NEGATE])
                .unwrap()
                .as_slice(),
            [0x81]
        );
        assert_eq!(
            super::redeem_script(&[crate::script::OP_1])
                .unwrap()
                .as_slice(),
            [1]
        );
        assert_eq!(
            super::redeem_script(&[crate::script::OP_16])
                .unwrap()
                .as_slice(),
            [16]
        );
        let mut at_limit: Vec<u8> = Vec::new();
        for _ in 0..20 {
            at_limit.extend(push(&[7; 497]));
        }
        assert_eq!(at_limit.len(), crate::script::SCRIPT_SIZE_MAX);
        assert_eq!(
            super::redeem_script(&at_limit).unwrap().as_slice(),
            [7; 497]
        );
        at_limit.push(crate::script::OP_0);
        assert_eq!(super::redeem_script(&at_limit), None);
        assert_eq!(
            super::redeem_script(&[1, 7, crate::script::OP_0, 2, 8, 9])
                .unwrap()
                .as_slice(),
            [8, 9]
        );
    }

    fn witness_spend(script_sig: Vec<u8>, items: &[Vec<u8>], spent_script: Vec<u8>) -> String {
        inputs_standard(vec![input(0, script_sig, items)], &[spent_script])
    }

    #[test]
    fn p2wsh_witness_limits() {
        let item = |size: usize| vec![0; size];
        let stack = |count: usize, size: usize, script: usize| {
            let mut items = vec![item(size); count];
            items.push(item(script));
            items
        };
        let nested = push(&p2wsh());
        for (script_sig, spent) in [(Vec::new(), p2wsh()), (nested, p2sh())] {
            let spend =
                |items: Vec<Vec<u8>>| witness_spend(script_sig.clone(), &items, spent.clone());
            assert_eq!(spend(stack(100, 80, 3_600)), "ok");
            assert_eq!(spend(stack(101, 0, 1)), "bad-witness-nonstandard");
            assert_eq!(spend(stack(1, 81, 1)), "bad-witness-nonstandard");
            assert_eq!(spend(stack(0, 0, 3_601)), "bad-witness-nonstandard");
            assert_eq!(spend(stack(0, 0, 0)), "ok");
        }
    }

    #[test]
    fn taproot_witness_limits() {
        let spend = |items: Vec<Vec<u8>>| witness_spend(Vec::new(), &items, p2tr());
        let annex = vec![crate::script::ANNEX_TAG, 1];
        let tapscript_control = vec![crate::script::TAPROOT_LEAF_TAPSCRIPT; 33];
        let other_control = vec![crate::script::TAPROOT_LEAF_TAPSCRIPT + 2; 33];
        assert_eq!(spend(vec![vec![0; 1_000]]), "ok");
        assert_eq!(spend(vec![annex.clone()]), "ok");
        assert_eq!(
            spend(vec![vec![0; 64], annex.clone()]),
            "bad-witness-nonstandard"
        );
        assert_eq!(spend(vec![vec![0; 64], vec![]]), "bad-witness-nonstandard");
        assert_eq!(
            spend(vec![vec![0; 80], vec![0; 1_000], tapscript_control.clone()]),
            "ok"
        );
        assert_eq!(
            spend(vec![vec![0; 81], vec![0; 10], tapscript_control.clone()]),
            "bad-witness-nonstandard"
        );
        assert_eq!(
            spend(vec![
                vec![0; 81],
                vec![0; 10],
                tapscript_control.clone(),
                annex
            ]),
            "bad-witness-nonstandard"
        );
        assert_eq!(spend(vec![vec![0; 81], vec![0; 10], other_control]), "ok");
        assert_eq!(spend(vec![vec![0; 10], tapscript_control]), "ok");
        let nested = push(&p2tr());
        assert_eq!(
            witness_spend(
                nested,
                &[vec![0; 64], vec![crate::script::ANNEX_TAG]],
                p2sh()
            ),
            "ok"
        );
    }

    #[test]
    fn witness_needs_a_witness_program() {
        let items = [vec![0; 72]];
        assert_eq!(
            witness_spend(Vec::new(), &items, p2pkh()),
            "bad-witness-nonstandard"
        );
        assert_eq!(
            witness_spend(Vec::new(), &items, super::PAY_TO_ANCHOR.to_vec()),
            "bad-witness-nonstandard"
        );
        assert_eq!(
            witness_spend(Vec::new(), &[], super::PAY_TO_ANCHOR.to_vec()),
            "ok"
        );
        assert_eq!(
            witness_spend(push(&p2pkh()), &items, p2sh()),
            "bad-witness-nonstandard"
        );
        assert_eq!(
            witness_spend(Vec::new(), &items, p2sh()),
            "bad-txns-nonstandard-inputs"
        );
        assert_eq!(
            witness_spend(Vec::new(), &[vec![0; 1_000], vec![0; 1_000]], p2wpkh()),
            "ok"
        );
        assert_eq!(
            witness_spend(
                push(&witness_program(crate::script::OP_0, 25)),
                &items,
                p2sh()
            ),
            "ok"
        );
    }

    #[test]
    fn witness_check_skips_inputs_with_no_witness() {
        let inputs = vec![
            input(0, Vec::new(), &[]),
            input(1, Vec::new(), &[vec![0; 81], vec![1]]),
        ];
        assert_eq!(
            inputs_standard(inputs.clone(), &[p2pkh(), p2wsh()]),
            "bad-witness-nonstandard"
        );
        assert_eq!(
            inputs_standard(vec![input(0, Vec::new(), &[])], &[p2pkh()]),
            "ok"
        );
    }

    #[test]
    fn sigops_cost_counts_legacy_p2sh_and_witness_sigops() {
        assert_eq!(sigops_cost(vec![input(0, Vec::new(), &[])], &[p2pkh()]), 0);
        assert_eq!(
            sigops_cost(
                vec![input(0, Vec::new(), &[vec![0; 72], vec![2; 33]])],
                &[p2wpkh()]
            ),
            1
        );
        let redeem = push(&max_sigops_redeem_script());
        assert_eq!(sigops_cost(vec![input(0, redeem, &[])], &[p2sh()]), 60);
        let witness_script = multisig(1, 3);
        assert_eq!(
            sigops_cost(
                vec![input(0, Vec::new(), &[vec![], witness_script])],
                &[p2wsh()]
            ),
            3
        );
        assert_eq!(
            sigops_cost(
                vec![input(0, vec![crate::script::OP_CHECKSIG; 2], &[])],
                &[p2pkh()]
            ),
            8
        );
    }

    #[test]
    fn sigops_cost_is_at_most_sixteen_thousand() {
        assert_eq!(super::check_sigops_cost(0), Ok(()));
        assert_eq!(super::check_sigops_cost(16_000), Ok(()));
        assert_eq!(
            super::check_sigops_cost(16_001),
            Err(super::Reject::SigOpsCostTooHigh)
        );
    }

    #[test]
    fn virtual_size_is_the_larger_of_weight_and_twenty_bytes_per_sigop() {
        for (weight, cost, expected) in [
            (400, 0, 100),
            (401, 0, 101),
            (403, 0, 101),
            (404, 0, 101),
            (400, 20, 100),
            (400, 21, 105),
            (399, 20, 100),
            (0, 1, 5),
            (0, 0, 0),
            (4, usize::MAX, usize::MAX / 4 + 1),
        ] {
            assert_eq!(
                super::virtual_size(weight, cost),
                expected,
                "{weight} {cost}"
            );
        }
    }

    #[test]
    fn fuzz_corpus_replays_cleanly() {
        let corpus_dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("fuzz")
            .join("corpus")
            .join("policy");
        let mut count = 0usize;
        for entry in std::fs::read_dir(&corpus_dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_file() {
                super::fuzz::policy(&std::fs::read(&path).unwrap());
                count += 1;
            }
        }
        assert!(count > 0);
    }
}
