use crate::serialize::{Decode, Encode};

const SOLUTION_HEADER: [u8; 4] = [0xec, 0xc7, 0xda, 0xa2];

const BLOCK_DATA_SIZE: usize = 4 + 32 + 32 + 4;

const _: () = assert!(BLOCK_DATA_SIZE == 72);
const _: () = assert!(BLOCK_DATA_SIZE < crate::script::OP_PUSHDATA1 as usize);

const SOLUTION_FLAGS: crate::script::ScriptFlags = crate::script::ScriptFlags::consensus(
    crate::script::Redeem::P2shAndWitness,
    crate::script::EvalFlags {
        dersig: true,
        nulldummy: true,
        checklocktimeverify: false,
        checksequenceverify: false,
    },
);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SolutionError {
    CommitmentMissing,
    Malformed,
    Script(crate::script::ScriptError),
}

impl std::fmt::Display for SolutionError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SolutionError::CommitmentMissing => {
                write!(f, "the coinbase has no witness commitment")
            }
            SolutionError::Malformed => write!(f, "the solution does not decode"),
            SolutionError::Script(error) => {
                write!(f, "the solution does not satisfy the challenge: {error}")
            }
        }
    }
}

impl std::error::Error for SolutionError {}

#[derive(Debug, Default, PartialEq, Eq)]
struct Solution {
    script_sig: Vec<u8>,
    witness: crate::transaction::Witness,
}

impl Solution {
    fn decode_exact(mut input: &[u8]) -> Result<Solution, SolutionError> {
        let script_sig = crate::serialize::read_bytes(&mut input)
            .map_err(|_| SolutionError::Malformed)?
            .to_vec();
        let witness = crate::transaction::Witness::decode(&mut input)
            .map_err(|_| SolutionError::Malformed)?;
        if !input.is_empty() {
            return Err(SolutionError::Malformed);
        }
        Ok(Solution {
            script_sig,
            witness,
        })
    }
}

struct SplitCommitment<'a> {
    script_without_solution: Vec<u8>,
    solution: &'a [u8],
}

fn split_commitment(script: &[u8]) -> Option<SplitCommitment<'_>> {
    let mut rest = script;
    let mut script_without_solution = Vec::with_capacity(script.len());
    let mut solution = None;
    while let Some((opcode, data)) = crate::script::next_op(&mut rest) {
        if data.is_empty() {
            script_without_solution.push(opcode);
            continue;
        }
        match data.strip_prefix(&SOLUTION_HEADER) {
            Some(found) if solution.is_none() && !found.is_empty() => {
                solution = Some(found);
                push_data(&mut script_without_solution, &SOLUTION_HEADER);
            }
            _ => push_data(&mut script_without_solution, data),
        }
    }
    Some(SplitCommitment {
        script_without_solution,
        solution: solution?,
    })
}

fn push_data(script: &mut Vec<u8>, data: &[u8]) {
    assert!(!data.is_empty());
    let size = u32::try_from(data.len()).expect("a push in a block fits in u32");
    let [b0, b1, b2, b3] = size.to_le_bytes();
    if data.len() < usize::from(crate::script::OP_PUSHDATA1) {
        script.push(b0);
    } else if u8::try_from(size).is_ok() {
        script.extend_from_slice(&[crate::script::OP_PUSHDATA1, b0]);
    } else if u16::try_from(size).is_ok() {
        script.extend_from_slice(&[crate::script::OP_PUSHDATA2, b0, b1]);
    } else {
        script.extend_from_slice(&[crate::script::OP_PUSHDATA4, b0, b1, b2, b3]);
    }
    script.extend_from_slice(data);
}

fn block_data(header: &crate::block::BlockHeader, merkle_root: [u8; 32]) -> Vec<u8> {
    let mut data = Vec::with_capacity(BLOCK_DATA_SIZE);
    header.version.encode(&mut data);
    header.prev.encode(&mut data);
    merkle_root.encode(&mut data);
    header.time.encode(&mut data);
    assert_eq!(data.len(), BLOCK_DATA_SIZE);
    data
}

fn virtual_transaction(
    previous_output: crate::transaction::OutPoint,
    solution: Solution,
    script_pubkey: Vec<u8>,
) -> crate::transaction::Transaction {
    crate::transaction::Transaction::new(
        0,
        vec![crate::transaction::TxIn {
            previous_output,
            script_sig: solution.script_sig,
            sequence: 0,
            witness: solution.witness,
        }],
        vec![crate::transaction::TxOut {
            value: 0,
            script_pubkey,
        }],
        0,
    )
    .expect("one input and one output")
}

fn to_spend(
    header: &crate::block::BlockHeader,
    merkle_root: [u8; 32],
    challenge: &crate::transaction::SpendableScript,
) -> crate::transaction::Transaction {
    let mut script_sig = vec![crate::script::OP_0];
    push_data(&mut script_sig, &block_data(header, merkle_root));
    virtual_transaction(
        crate::transaction::OutPoint::NULL,
        Solution {
            script_sig,
            witness: crate::transaction::Witness::default(),
        },
        challenge.as_slice().to_vec(),
    )
}

pub(crate) fn check_solution(
    challenge: &crate::transaction::SpendableScript,
    header: &crate::block::BlockHeader,
    coinbase: &crate::transaction::Transaction,
    after_coinbase: impl Iterator<Item = bitcoin_hashes::sha256d::Hash>,
) -> Result<(), SolutionError> {
    assert!(coinbase.coinbase_input().is_some());
    let commitment_index =
        crate::block::witness_commitment_index(coinbase).ok_or(SolutionError::CommitmentMissing)?;
    let commitment_script = &coinbase.outputs()[commitment_index].script_pubkey;
    let (solution, coinbase_txid) = match split_commitment(commitment_script) {
        Some(split) => (
            Solution::decode_exact(split.solution)?,
            coinbase
                .with_output_script(commitment_index, split.script_without_solution)
                .txid(),
        ),
        None => (Solution::default(), coinbase.txid()),
    };
    let merkle_root = crate::merkle::root(
        std::iter::once(coinbase_txid)
            .chain(after_coinbase)
            .map(bitcoin_hashes::sha256d::Hash::to_byte_array)
            .collect(),
    )
    .hash;

    let spent = crate::transaction::OutPoint {
        txid: to_spend(header, merkle_root, challenge).txid(),
        vout: 0,
    };
    let to_sign = virtual_transaction(spent, solution, vec![crate::script::OP_RETURN]);
    let to_sign = crate::transaction::HashedTransaction::new(to_sign)
        .into_checked_regular(&mut std::collections::HashSet::new())
        .map_err(|_| SolutionError::Malformed)?;
    let spent_output = crate::transaction::SpendableOutput::new(
        crate::transaction::Amount::ZERO,
        challenge.clone(),
    );
    let precomputed = to_sign
        .resolve_inputs(|_| Some(&spent_output))
        .expect("the lookup gives the output of the challenge")
        .precompute(|output| output);
    crate::script::verify_script(precomputed.spending_input_at(0), SOLUTION_FLAGS)
        .map_err(SolutionError::Script)
}

#[cfg(test)]
mod tests {
    fn commitment(rest: &[u8]) -> Vec<u8> {
        let mut script = vec![0x6a, 0x24, 0xaa, 0x21, 0xa9, 0xed];
        script.extend_from_slice(&[0x77; 32]);
        script.extend_from_slice(rest);
        script
    }

    fn split(rest: &[u8]) -> Option<(Vec<u8>, Vec<u8>)> {
        super::split_commitment(&commitment(rest))
            .map(|split| (split.script_without_solution, split.solution.to_vec()))
    }

    #[test]
    fn the_first_push_with_data_after_the_header_is_the_solution() {
        const SOLUTION: [u8; 6] = [5, 0xec, 0xc7, 0xda, 0xa2, 0x11];
        const HEADER: [u8; 5] = [4, 0xec, 0xc7, 0xda, 0xa2];
        const OTHER: [u8; 6] = [5, 0xec, 0xc7, 0xda, 0xa2, 0x22];

        assert_eq!(split(&[]), None);
        assert_eq!(split(&HEADER), None);
        assert_eq!(split(&[2, 0xec, 0xc7]), None);
        assert_eq!(split(&SOLUTION[..5]), None);
        assert_eq!(split(&SOLUTION), Some((commitment(&HEADER), vec![0x11])));
        assert_eq!(
            split(&[&SOLUTION[..], &OTHER].concat()),
            Some((commitment(&[&HEADER[..], &OTHER].concat()), vec![0x11]))
        );
        assert_eq!(
            split(&[&HEADER[..], &OTHER].concat()),
            Some((commitment(&[&HEADER[..], &HEADER].concat()), vec![0x22]))
        );
    }

    #[test]
    fn the_script_without_the_solution_is_written_as_core_writes_it() {
        let mut long_push = vec![0x4e, 5, 0, 0, 0];
        long_push.extend_from_slice(&[0xec, 0xc7, 0xda, 0xa2, 0x11]);
        let header = [4, 0xec, 0xc7, 0xda, 0xa2];
        for (after, written) in [
            (&[0x4c, 1, 0xaa][..], &[1, 0xaa][..]),
            (&[0x4c, 0], &[0x4c]),
            (&[0x00, 0x51], &[0x00, 0x51]),
            (&[0x51, 3, 0xaa], &[0x51]),
        ] {
            assert_eq!(
                split(&[&long_push[..], after].concat()),
                Some((commitment(&[&header[..], written].concat()), vec![0x11])),
                "{after:x?}"
            );
        }
    }

    #[test]
    fn a_push_has_the_shortest_size_prefix() {
        for (size, prefix) in [
            (1, &[1][..]),
            (75, &[75]),
            (76, &[0x4c, 76]),
            (255, &[0x4c, 255]),
            (256, &[0x4d, 0, 1]),
            (65_535, &[0x4d, 0xff, 0xff]),
            (65_536, &[0x4e, 0, 0, 1, 0]),
        ] {
            let data = vec![0xab; size];
            let mut script = Vec::new();
            super::push_data(&mut script, &data);
            assert_eq!(script, [prefix, &data].concat(), "{size}");
        }
    }

    #[test]
    fn the_solution_rules_exclude_taproot_and_lock_times() {
        let block = crate::fixtures::block(crate::fixtures::SIGNET_BLOCK_1);
        let coinbase = &block.transactions.as_ref().unwrap().first;
        let check = |challenge: &[u8]| {
            super::check_solution(
                &crate::transaction::SpendableScript::from_slice(challenge).unwrap(),
                &block.header,
                &coinbase.with_output_script(1, commitment(&[])),
                std::iter::empty(),
            )
        };
        let taproot = [&[0x51, 0x20][..], &[0x79; 32]].concat();
        assert_eq!(check(&taproot), Ok(()));
        assert_eq!(check(&[0x51, 0xb1]), Ok(()));
        assert_eq!(check(&[0x51, 0xb2]), Ok(()));
        let witness_v0 = [&[0x00, 0x20][..], &[0x79; 32]].concat();
        assert_eq!(
            check(&witness_v0),
            Err(super::SolutionError::Script(
                crate::script::ScriptError::WitnessProgramWitnessEmpty
            ))
        );
    }
}
