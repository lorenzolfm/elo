use crate::serialize::{Decode, Encode};

pub type Hash = [u8; 32];

pub(crate) const FOREST_ROWS_MAX: u8 = 62;

pub(crate) const LEAVES_MAX: u64 = 1u64 << FOREST_ROWS_MAX;

pub(crate) const PROOF_TARGETS_MAX: usize = 65_536;

pub(crate) const PROOF_HASHES_MAX: usize =
    proof_hashes_max(crate::transaction::TX_INPUTS_COUNT_MAX, FOREST_ROWS_MAX);

pub(crate) const BLOCK_TTLS_MAX: usize = 131_072;

const SHA512_BLOCK_SIZE: usize = 128;

const SHA512_PAD_THRESHOLD: usize = 112;

const SHA512_ROUNDS: usize = 80;

const _: () = assert!(usize::BITS <= u64::BITS);
const _: () = assert!(FOREST_ROWS_MAX <= 62);
const _: () = assert!(LEAVES_MAX == (1u64 << FOREST_ROWS_MAX));
const _: () = assert!(SHA512_PAD_THRESHOLD + size_of::<u128>() == SHA512_BLOCK_SIZE);
const _: () = assert!(PROOF_TARGETS_MAX <= 0x0200_0000);
const _: () = assert!(PROOF_HASHES_MAX <= 0x0200_0000);
const _: () = assert!(crate::transaction::TX_INPUTS_COUNT_MAX <= PROOF_TARGETS_MAX);
const _: () =
    assert!(PROOF_HASHES_MAX <= crate::transaction::TX_INPUTS_COUNT_MAX * FOREST_ROWS_MAX as usize);
const _: () = assert!(BLOCK_TTLS_MAX <= 0x0200_0000);

const SHA512_256_IV: [u64; 8] = [
    0x2231_2194_fc2b_f72c,
    0x9f55_5fa3_c84c_64c2,
    0x2393_b86b_6f53_b151,
    0x9638_7719_5940_eabd,
    0x9628_3ee2_a88e_ffe3,
    0xbe5e_1e25_5386_3992,
    0x2b01_99fc_2c85_b8aa,
    0x0eb7_2ddc_81c5_2ca2,
];

const SHA512_K: [u64; SHA512_ROUNDS] = [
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

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    UnsortedOrDuplicateTarget,
    InvalidPosition(u64),
    TargetNotLeaf(u64),
    TargetHashCountMismatch {
        targets: usize,
        hashes: usize,
    },
    AncestorTarget(u64),
    InvalidProof,
    InvalidStump {
        roots: usize,
        expected: usize,
    },
    ForestFull,
    UndoMismatch,
    InvalidTtlHeights {
        create_height: u32,
        spend_height: u32,
    },
    TtlOverflow {
        create_height: u32,
        ttl: u32,
    },
    TooManyTargets {
        count: usize,
        max: usize,
    },
    TooManyProofHashes {
        count: usize,
        max: usize,
    },
    TooManyTtls {
        count: usize,
        max: usize,
    },
    TrailingBytes(usize),
    Serialize(crate::serialize::Error),
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Error::UnsortedOrDuplicateTarget => {
                write!(f, "target positions must be strictly increasing")
            }
            Error::InvalidPosition(pos) => {
                write!(f, "forest position {pos} is outside the forest")
            }
            Error::TargetNotLeaf(pos) => {
                write!(f, "forest position {pos} is not a live leaf")
            }
            Error::TargetHashCountMismatch { targets, hashes } => {
                write!(
                    f,
                    "proof has {targets} targets but {hashes} target hashes were provided"
                )
            }
            Error::AncestorTarget(pos) => {
                write!(f, "target position {pos} is an ancestor of another target")
            }
            Error::InvalidProof => write!(f, "utreexo inclusion proof failed verification"),
            Error::InvalidStump { roots, expected } => {
                write!(f, "stump has {roots} roots but expected {expected}")
            }
            Error::ForestFull => write!(f, "forest leaf count would exceed {LEAVES_MAX}"),
            Error::UndoMismatch => write!(f, "forest undo record does not match current state"),
            Error::InvalidTtlHeights {
                create_height,
                spend_height,
            } => {
                write!(
                    f,
                    "spend height {spend_height} must be above create height {create_height}"
                )
            }
            Error::TtlOverflow { create_height, ttl } => {
                write!(
                    f,
                    "block height {create_height} plus TTL {ttl} overflows u32"
                )
            }
            Error::TooManyTargets { count, max } => {
                write!(f, "proof target count {count} exceeds {max}")
            }
            Error::TooManyProofHashes { count, max } => {
                write!(f, "proof hash count {count} exceeds {max}")
            }
            Error::TooManyTtls { count, max } => {
                write!(f, "block TTL count {count} exceeds {max}")
            }
            Error::TrailingBytes(remaining) => {
                write!(f, "encoded record has {remaining} trailing bytes")
            }
            Error::Serialize(error) => write!(f, "{error}"),
        }
    }
}

impl std::error::Error for Error {}

fn sha512_compress(state: &mut [u64; 8], block: &[u8; SHA512_BLOCK_SIZE]) {
    let mut w = [0u64; SHA512_ROUNDS];
    let (word_chunks, rest) = block.as_chunks::<8>();
    assert_eq!(word_chunks.len(), 16);
    assert!(rest.is_empty());
    for (slot, chunk) in w.iter_mut().zip(word_chunks) {
        *slot = u64::from_be_bytes(*chunk);
    }
    for i in 16..SHA512_ROUNDS {
        let s0 = w[i - 15].rotate_right(1) ^ w[i - 15].rotate_right(8) ^ (w[i - 15] >> 7);
        let s1 = w[i - 2].rotate_right(19) ^ w[i - 2].rotate_right(61) ^ (w[i - 2] >> 6);
        w[i] = w[i - 16]
            .wrapping_add(s0)
            .wrapping_add(w[i - 7])
            .wrapping_add(s1);
    }

    let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = *state;
    for i in 0..SHA512_ROUNDS {
        let s1 = e.rotate_right(14) ^ e.rotate_right(18) ^ e.rotate_right(41);
        let ch = g ^ (e & (f ^ g));
        let temp1 = h
            .wrapping_add(s1)
            .wrapping_add(ch)
            .wrapping_add(SHA512_K[i])
            .wrapping_add(w[i]);
        let s0 = a.rotate_right(28) ^ a.rotate_right(34) ^ a.rotate_right(39);
        let maj = (a | b) & (b | c) & (c | a);
        let temp2 = s0.wrapping_add(maj);

        h = g;
        g = f;
        f = e;
        e = d.wrapping_add(temp1);
        d = c;
        c = b;
        b = a;
        a = temp1.wrapping_add(temp2);
    }

    state[0] = state[0].wrapping_add(a);
    state[1] = state[1].wrapping_add(b);
    state[2] = state[2].wrapping_add(c);
    state[3] = state[3].wrapping_add(d);
    state[4] = state[4].wrapping_add(e);
    state[5] = state[5].wrapping_add(f);
    state[6] = state[6].wrapping_add(g);
    state[7] = state[7].wrapping_add(h);
}

pub fn sha512_256(data: &[u8]) -> Hash {
    let mut state = SHA512_256_IV;
    let (blocks, remainder) = data.as_chunks::<SHA512_BLOCK_SIZE>();
    assert!(remainder.len() < SHA512_BLOCK_SIZE);
    for block in blocks {
        sha512_compress(&mut state, block);
    }

    let mut final_block = [0u8; SHA512_BLOCK_SIZE];
    final_block[..remainder.len()].copy_from_slice(remainder);
    final_block[remainder.len()] = 0x80;
    if remainder.len() >= SHA512_PAD_THRESHOLD {
        sha512_compress(&mut state, &final_block);
        final_block = [0u8; SHA512_BLOCK_SIZE];
    }

    let data_len = u64::try_from(data.len()).expect("slice length fits in u64");
    let bit_length = u128::from(data_len) * 8;
    final_block[SHA512_PAD_THRESHOLD..SHA512_BLOCK_SIZE].copy_from_slice(&bit_length.to_be_bytes());
    sha512_compress(&mut state, &final_block);

    let mut digest = [0u8; 32];
    let (digest_chunks, digest_rest) = digest.as_chunks_mut::<8>();
    assert_eq!(digest_chunks.len(), 4);
    assert!(digest_rest.is_empty());
    for (chunk, word) in digest_chunks.iter_mut().zip(&state[..4]) {
        *chunk = word.to_be_bytes();
    }
    digest
}

pub(crate) fn parent_hash(left: Hash, right: Hash) -> Hash {
    let mut buffer = [0u8; 64];
    buffer[..32].copy_from_slice(&left);
    buffer[32..].copy_from_slice(&right);
    sha512_256(&buffer)
}

pub(crate) const fn proof_hashes_max(targets_count: usize, rows: u8) -> usize {
    assert!(rows <= FOREST_ROWS_MAX);
    let mut hashes_max: usize = 0;
    let mut row: u8 = 0;
    while row < rows {
        let ancestors = row_ancestors_max(targets_count, rows - row);
        let parents = row_ancestors_max(targets_count, rows - row - 1);
        assert!(parents <= ancestors);
        assert!(ancestors <= 2 * parents);
        hashes_max += 2 * parents - ancestors;
        row += 1;
    }
    assert!(hashes_max <= targets_count.saturating_mul(rows as usize));
    hashes_max
}

const fn row_ancestors_max(targets_count: usize, nodes_log2: u8) -> usize {
    match targets_count.checked_shr(nodes_log2 as u32) {
        Some(0) | None => targets_count,
        Some(_) => 1usize << nodes_log2,
    }
}

pub(crate) fn forest_rows(num_leaves: u64) -> u8 {
    assert!(num_leaves <= LEAVES_MAX);
    if num_leaves <= 1 {
        0
    } else {
        let rows = u8::try_from((num_leaves - 1).bit_width()).expect("forest rows fit in u8");
        assert!(rows <= FOREST_ROWS_MAX);
        rows
    }
}

pub(crate) const fn max_position_count(rows: u8) -> u64 {
    assert!(rows <= FOREST_ROWS_MAX);
    (1u64 << (rows + 1)) - 1
}

pub(crate) fn row_offset(row: u8, rows: u8) -> u64 {
    assert!(row <= rows);
    assert!(rows <= FOREST_ROWS_MAX);
    (1u64 << (rows + 1)) - (1u64 << (rows + 1 - row))
}

fn detect_row(pos: u64, rows: u8) -> u8 {
    assert!(rows <= FOREST_ROWS_MAX);
    assert!(pos < max_position_count(rows));
    let row = u8::try_from((pos << (63 - rows)).leading_ones()).expect("row fits in u8");
    assert!(row <= rows);
    row
}

pub(crate) fn pos_to_row_col(pos: u64, num_leaves: u64) -> Option<(u8, u64)> {
    assert!(num_leaves <= LEAVES_MAX);
    if num_leaves == 0 {
        return None;
    }
    let rows = forest_rows(num_leaves);
    if pos >= max_position_count(rows) {
        return None;
    }
    let row = detect_row(pos, rows);
    let col = pos - row_offset(row, rows);
    if col < (num_leaves >> row) {
        Some((row, col))
    } else {
        None
    }
}

pub(crate) fn row_col_to_pos(row: u8, col: u64, rows: u8) -> u64 {
    assert!(row <= rows);
    assert!(rows <= FOREST_ROWS_MAX);
    assert!(col < (1u64 << (rows - row)));
    let pos = row_offset(row, rows) + col;
    assert_eq!(detect_row(pos, rows), row);
    pos
}

pub(crate) fn parent_pos(pos: u64, rows: u8) -> u64 {
    assert!(rows <= FOREST_ROWS_MAX);
    assert!(pos < max_position_count(rows));
    assert!(detect_row(pos, rows) < rows);
    (pos >> 1) + (1u64 << rows)
}

fn left_child_pos(pos: u64, rows: u8) -> u64 {
    assert!(rows <= FOREST_ROWS_MAX);
    assert!(pos < max_position_count(rows));
    assert!(detect_row(pos, rows) > 0);
    let left = (pos << 1) & max_position_count(rows);
    assert_eq!(parent_pos(left, rows), pos);
    left
}

pub(crate) fn check_add_capacity(num_leaves: u64, adds_len: usize) -> Result<u64, Error> {
    assert!(num_leaves <= LEAVES_MAX);
    let adds_u64 = u64::try_from(adds_len).expect("adds length fits in u64");
    match num_leaves.checked_add(adds_u64) {
        Some(next) if next <= LEAVES_MAX => Ok(next),
        _ => Err(Error::ForestFull),
    }
}

pub(crate) fn root_position(num_leaves: u64, row: u8, rows: u8) -> u64 {
    assert!(num_leaves <= LEAVES_MAX);
    assert!(row <= rows);
    assert_eq!((num_leaves >> row) & 1, 1);
    row_col_to_pos(row, (num_leaves >> row) - 1, rows)
}

fn root_index_for_row(num_leaves: u64, row: u8) -> usize {
    assert!(num_leaves <= LEAVES_MAX);
    assert!(row <= FOREST_ROWS_MAX);
    assert_eq!((num_leaves >> row) & 1, 1);
    usize::try_from((num_leaves >> (row + 1)).count_ones()).expect("root index fits in usize")
}

pub(crate) fn root_count_for_leaves(num_leaves: u64) -> usize {
    assert!(num_leaves <= LEAVES_MAX);
    usize::try_from(num_leaves.count_ones()).expect("root count fits in usize")
}

fn validate_proof_target(pos: u64, prev: Option<u64>) -> Result<(), Error> {
    if pos >= max_position_count(FOREST_ROWS_MAX) {
        return Err(Error::InvalidPosition(pos));
    }
    if let Some(previous) = prev
        && pos <= previous
    {
        return Err(Error::UnsortedOrDuplicateTarget);
    }
    Ok(())
}

fn validate_proof_hash_count(targets_count: usize, hashes_count: usize) -> Result<(), Error> {
    if hashes_count > PROOF_HASHES_MAX {
        return Err(Error::TooManyProofHashes {
            count: hashes_count,
            max: PROOF_HASHES_MAX,
        });
    }
    if hashes_count > targets_count.saturating_mul(usize::from(FOREST_ROWS_MAX)) {
        return Err(Error::InvalidProof);
    }
    Ok(())
}

pub(crate) fn validate_strictly_increasing(targets: &[u64]) -> Result<(), Error> {
    let mut prev: Option<u64> = None;
    for &pos in targets {
        if let Some(previous) = prev
            && pos <= previous
        {
            return Err(Error::UnsortedOrDuplicateTarget);
        }
        prev = Some(pos);
    }
    Ok(())
}

pub(crate) fn merge_sorted_pos_values<T>(
    left: Vec<(u64, T)>,
    right: Vec<(u64, T)>,
) -> Result<Vec<(u64, T)>, Error> {
    let total = left.len() + right.len();
    let mut merged = Vec::with_capacity(total);
    let mut left_iter = left.into_iter().peekable();
    let mut right_iter = right.into_iter().peekable();
    while let (Some((left_pos, _)), Some((right_pos, _))) = (left_iter.peek(), right_iter.peek()) {
        if left_pos < right_pos {
            if let Some(item) = left_iter.next() {
                merged.push(item);
            }
        } else if right_pos < left_pos {
            if let Some(item) = right_iter.next() {
                merged.push(item);
            }
        } else {
            return Err(Error::AncestorTarget(*left_pos));
        }
    }
    merged.extend(left_iter);
    merged.extend(right_iter);
    assert_eq!(merged.len(), total);
    Ok(merged)
}

struct ProofTreeTargets<T> {
    num_leaves: u64,
    by_row: Vec<Vec<(u64, T)>>,
}

impl<T> ProofTreeTargets<T> {
    fn from_sorted<I: IntoIterator<Item = (u64, T)>>(
        num_leaves: u64,
        sorted_targets: I,
    ) -> Result<Self, Error> {
        assert!(num_leaves <= LEAVES_MAX);
        let rows = forest_rows(num_leaves);
        let row_count = usize::from(rows) + 1;
        let mut by_row: Vec<Vec<(u64, T)>> = (0..row_count).map(|_| Vec::new()).collect();
        let mut previous: Option<u64> = None;
        for (pos, value) in sorted_targets {
            if let Some(prev) = previous {
                assert!(pos > prev);
            }
            previous = Some(pos);
            let Some((row, _)) = pos_to_row_col(pos, num_leaves) else {
                return Err(Error::InvalidPosition(pos));
            };
            assert!(row <= rows);
            by_row[usize::from(row)].push((pos, value));
        }
        assert_eq!(by_row.len(), row_count);
        Ok(Self { num_leaves, by_row })
    }

    fn positions_by_row(&self) -> Vec<Vec<u64>> {
        self.by_row
            .iter()
            .map(|row_targets| row_targets.iter().map(|(pos, _)| *pos).collect())
            .collect()
    }
}

trait ProofTreeVisitor {
    type Value;
    type Error: From<Error>;

    fn on_root(&mut self, _row: u8, _value: Self::Value) -> Result<(), Self::Error> {
        Ok(())
    }
    fn on_sibling_pair(&mut self, left: Self::Value, right: Self::Value) -> Self::Value;
    fn on_unpaired(&mut self, pos: u64, value: Self::Value) -> Result<Self::Value, Self::Error>;
}

fn walk_proof_tree<V: ProofTreeVisitor>(
    targets: ProofTreeTargets<V::Value>,
    visitor: &mut V,
) -> Result<(), V::Error> {
    let num_leaves = targets.num_leaves;
    assert!(num_leaves <= LEAVES_MAX);
    let rows = forest_rows(num_leaves);
    assert_eq!(targets.by_row.len(), usize::from(rows) + 1);
    let targets_count: usize = targets.by_row.iter().map(Vec::len).sum();
    let mut current: Vec<(u64, V::Value)> = Vec::new();
    for (row, row_targets) in (0..=rows).zip(targets.by_row) {
        assert!(row_targets.is_sorted_by(|a, b| a.0 < b.0));
        current = merge_sorted_pos_values(current, row_targets)?;
        let current_len = current.len();
        assert!(current_len <= targets_count);
        let root_pos =
            (((num_leaves >> row) & 1) == 1).then(|| root_position(num_leaves, row, rows));
        let mut next = Vec::with_capacity(current_len);
        let mut iter = current.into_iter().peekable();
        while let Some((pos, value)) = iter.next() {
            assert_eq!(detect_row(pos, rows), row);
            if root_pos == Some(pos) {
                assert!(iter.peek().is_none());
                visitor.on_root(row, value)?;
            } else {
                assert!(row < rows);
                let has_right_sibling = (pos & 1) == 0
                    && iter
                        .peek()
                        .is_some_and(|(next_pos, _)| *next_pos == pos + 1);
                let parent_value = if has_right_sibling {
                    let (right_pos, right_value) = iter.next().expect("peeked sibling exists");
                    assert_eq!(right_pos, pos + 1);
                    visitor.on_sibling_pair(value, right_value)
                } else {
                    visitor.on_unpaired(pos, value)?
                };
                next.push((parent_pos(pos, rows), parent_value));
            }
        }
        assert!(next.len() <= current_len);
        current = next;
    }
    assert!(current.is_empty());
    Ok(())
}

#[cfg(any(test, fuzzing))]
pub(crate) fn expected_proof_hashes(
    num_leaves: u64,
    sorted_targets: &[u64],
) -> Result<usize, Error> {
    if num_leaves > LEAVES_MAX {
        return Err(Error::ForestFull);
    }
    if sorted_targets.len() > PROOF_TARGETS_MAX {
        return Err(Error::TooManyTargets {
            count: sorted_targets.len(),
            max: PROOF_TARGETS_MAX,
        });
    }
    validate_strictly_increasing(sorted_targets)?;
    if sorted_targets.is_empty() {
        return Ok(0);
    }
    let targets =
        ProofTreeTargets::from_sorted(num_leaves, sorted_targets.iter().map(|&pos| (pos, ())))?;

    struct ProofHashCounter {
        hashes_count: usize,
    }
    impl ProofTreeVisitor for ProofHashCounter {
        type Value = ();
        type Error = Error;

        fn on_sibling_pair(&mut self, (): (), (): ()) {}
        fn on_unpaired(&mut self, _pos: u64, (): ()) -> Result<(), Error> {
            self.hashes_count += 1;
            assert!(self.hashes_count <= PROOF_TARGETS_MAX * usize::from(FOREST_ROWS_MAX));
            Ok(())
        }
    }

    let mut visitor = ProofHashCounter { hashes_count: 0 };
    walk_proof_tree(targets, &mut visitor)?;
    validate_proof_hash_count(sorted_targets.len(), visitor.hashes_count)?;
    assert!(visitor.hashes_count <= PROOF_HASHES_MAX);
    Ok(visitor.hashes_count)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Proof {
    targets: Vec<u64>,
    hashes: Vec<Hash>,
}

impl Proof {
    pub fn new(targets: Vec<u64>, hashes: Vec<Hash>) -> Result<Self, Error> {
        if targets.len() > PROOF_TARGETS_MAX {
            return Err(Error::TooManyTargets {
                count: targets.len(),
                max: PROOF_TARGETS_MAX,
            });
        }
        validate_proof_hash_count(targets.len(), hashes.len())?;
        let mut prev: Option<u64> = None;
        for &pos in &targets {
            validate_proof_target(pos, prev)?;
            prev = Some(pos);
        }
        Ok(Self { targets, hashes })
    }

    pub fn targets(&self) -> &[u64] {
        &self.targets
    }

    pub fn hashes(&self) -> &[Hash] {
        &self.hashes
    }

    #[cfg(any(test, fuzzing))]
    pub(crate) fn encode(&self, out: &mut Vec<u8>) {
        assert!(self.targets.len() <= PROOF_TARGETS_MAX);
        assert!(self.hashes.len() <= PROOF_HASHES_MAX);
        assert!(
            self.hashes.len()
                <= self
                    .targets
                    .len()
                    .saturating_mul(usize::from(FOREST_ROWS_MAX))
        );
        crate::serialize::write_compact_size(out, self.targets.len());
        for &target in &self.targets {
            target.encode(out);
        }
        crate::serialize::write_compact_size(out, self.hashes.len());
        for hash in &self.hashes {
            hash.encode(out);
        }
    }

    #[cfg(any(test, fuzzing))]
    pub(crate) fn to_bytes(&self) -> Vec<u8> {
        let encoded_len = crate::serialize::compact_size_length(self.targets.len())
            + self.targets.len() * size_of::<u64>()
            + crate::serialize::compact_size_length(self.hashes.len())
            + self.hashes.len() * size_of::<Hash>();
        let mut out = Vec::with_capacity(encoded_len);
        self.encode(&mut out);
        assert_eq!(out.len(), encoded_len);
        out
    }

    #[cfg(any(test, fuzzing))]
    pub(crate) fn decode(input: &mut &[u8]) -> Result<Self, Error> {
        let targets_count = crate::serialize::read_compact_size(input).map_err(Error::Serialize)?;
        if targets_count > PROOF_TARGETS_MAX {
            return Err(Error::TooManyTargets {
                count: targets_count,
                max: PROOF_TARGETS_MAX,
            });
        }
        let mut targets = Vec::with_capacity(targets_count.min(1024));
        let mut prev: Option<u64> = None;
        for _ in 0..targets_count {
            let pos = u64::decode(input).map_err(Error::Serialize)?;
            validate_proof_target(pos, prev)?;
            prev = Some(pos);
            targets.push(pos);
        }
        let hashes_count = crate::serialize::read_compact_size(input).map_err(Error::Serialize)?;
        validate_proof_hash_count(targets_count, hashes_count)?;
        let mut hashes = Vec::with_capacity(hashes_count.min(1024));
        for _ in 0..hashes_count {
            let hash = Hash::decode(input).map_err(Error::Serialize)?;
            hashes.push(hash);
        }
        assert_eq!(targets.len(), targets_count);
        assert_eq!(hashes.len(), hashes_count);
        Ok(Self { targets, hashes })
    }

    #[cfg(any(test, fuzzing))]
    pub(crate) fn from_bytes(bytes: &[u8]) -> Result<Self, Error> {
        let mut input = bytes;
        let proof = Self::decode(&mut input)?;
        if !input.is_empty() {
            return Err(Error::TrailingBytes(input.len()));
        }
        Ok(proof)
    }
}

struct VerifiedProof {
    dels_by_row: Vec<Vec<u64>>,
    known_siblings: std::collections::BTreeMap<u64, Hash>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Stump {
    roots: Vec<Option<Hash>>,
    num_leaves: u64,
}

impl Stump {
    pub fn new() -> Self {
        Self {
            roots: Vec::new(),
            num_leaves: 0,
        }
    }

    pub fn from_parts(roots: Vec<Option<Hash>>, num_leaves: u64) -> Result<Self, Error> {
        if num_leaves > LEAVES_MAX {
            return Err(Error::ForestFull);
        }
        let expected = root_count_for_leaves(num_leaves);
        if roots.len() != expected {
            return Err(Error::InvalidStump {
                roots: roots.len(),
                expected,
            });
        }
        Ok(Self { roots, num_leaves })
    }

    pub fn roots(&self) -> &[Option<Hash>] {
        &self.roots
    }

    pub fn num_leaves(&self) -> u64 {
        self.num_leaves
    }

    fn verify_and_collect(
        &self,
        proof: &Proof,
        target_hashes: &[Hash],
    ) -> Result<VerifiedProof, Error> {
        assert!(self.num_leaves <= LEAVES_MAX);
        assert_eq!(self.roots.len(), root_count_for_leaves(self.num_leaves));
        assert!(proof.targets.len() <= PROOF_TARGETS_MAX);
        assert!(proof.hashes.len() <= PROOF_HASHES_MAX);
        assert!(
            proof.hashes.len()
                <= proof
                    .targets
                    .len()
                    .saturating_mul(usize::from(FOREST_ROWS_MAX))
        );
        assert!(validate_strictly_increasing(&proof.targets).is_ok());
        if proof.targets.len() != target_hashes.len() {
            return Err(Error::TargetHashCountMismatch {
                targets: proof.targets.len(),
                hashes: target_hashes.len(),
            });
        }
        if proof.targets.is_empty() {
            assert!(proof.hashes.is_empty());
            return Ok(VerifiedProof {
                dels_by_row: Vec::new(),
                known_siblings: std::collections::BTreeMap::new(),
            });
        }

        let targets = ProofTreeTargets::from_sorted(
            self.num_leaves,
            proof
                .targets
                .iter()
                .copied()
                .zip(target_hashes.iter().copied()),
        )?;
        let dels_by_row = targets.positions_by_row();

        struct ProofVerifier<'a> {
            stump: &'a Stump,
            proof_hashes: &'a [Hash],
            proof_index: usize,
            known_siblings: std::collections::BTreeMap<u64, Hash>,
        }
        impl ProofTreeVisitor for ProofVerifier<'_> {
            type Value = Hash;
            type Error = Error;

            fn on_root(&mut self, row: u8, value: Hash) -> Result<(), Error> {
                let root_index = root_index_for_row(self.stump.num_leaves, row);
                assert!(root_index < self.stump.roots.len());
                if self.stump.roots[root_index] != Some(value) {
                    return Err(Error::InvalidProof);
                }
                Ok(())
            }
            fn on_sibling_pair(&mut self, left: Hash, right: Hash) -> Hash {
                parent_hash(left, right)
            }
            fn on_unpaired(&mut self, pos: u64, value: Hash) -> Result<Hash, Error> {
                let Some(&sibling_hash) = self.proof_hashes.get(self.proof_index) else {
                    return Err(Error::InvalidProof);
                };
                self.proof_index += 1;
                assert!(self.proof_index <= self.proof_hashes.len());
                let sibling_pos = pos ^ 1;
                let previous = self.known_siblings.insert(sibling_pos, sibling_hash);
                assert!(previous.is_none());
                if (pos & 1) == 0 {
                    Ok(parent_hash(value, sibling_hash))
                } else {
                    Ok(parent_hash(sibling_hash, value))
                }
            }
        }

        let mut visitor = ProofVerifier {
            stump: self,
            proof_hashes: &proof.hashes,
            proof_index: 0,
            known_siblings: std::collections::BTreeMap::new(),
        };
        walk_proof_tree(targets, &mut visitor)?;
        if visitor.proof_index != proof.hashes.len() {
            return Err(Error::InvalidProof);
        }
        Ok(VerifiedProof {
            dels_by_row,
            known_siblings: visitor.known_siblings,
        })
    }

    pub fn verify(&self, proof: &Proof, target_hashes: &[Hash]) -> Result<(), Error> {
        let _ = self.verify_and_collect(proof, target_hashes)?;
        Ok(())
    }

    pub fn add(&mut self, adds: &[Hash]) -> Result<(), Error> {
        let empty = Proof {
            targets: Vec::new(),
            hashes: Vec::new(),
        };
        self.modify(adds, &[], &empty)
    }

    pub fn delete(&mut self, target_hashes: &[Hash], proof: &Proof) -> Result<(), Error> {
        self.modify(&[], target_hashes, proof)
    }

    pub fn modify(
        &mut self,
        adds: &[Hash],
        target_hashes: &[Hash],
        proof: &Proof,
    ) -> Result<(), Error> {
        assert!(self.num_leaves <= LEAVES_MAX);
        assert_eq!(self.roots.len(), root_count_for_leaves(self.num_leaves));
        let expected_num_leaves = check_add_capacity(self.num_leaves, adds.len())?;

        let VerifiedProof {
            mut dels_by_row,
            known_siblings: mut known,
        } = self.verify_and_collect(proof, target_hashes)?;
        let mut next_roots = self.roots.clone();
        let mut next_num_leaves = self.num_leaves;

        if !dels_by_row.is_empty() {
            let rows = forest_rows(next_num_leaves);
            let row_count = usize::from(rows) + 1;
            let mut modified_by_row: Vec<std::collections::BTreeSet<u64>> =
                vec![std::collections::BTreeSet::new(); row_count];

            for row_usize in 0..row_count {
                let row = u8::try_from(row_usize).expect("row index fits in u8");
                let root_pos = (((next_num_leaves >> row) & 1) == 1)
                    .then(|| root_position(next_num_leaves, row, rows));

                let mut dels = std::mem::take(&mut dels_by_row[row_usize]);
                dels.sort_unstable();
                assert!(dels.is_sorted_by(|a, b| a < b));
                let mut iter = dels.into_iter().peekable();
                while let Some(pos) = iter.next() {
                    if (pos & 1) == 0 && iter.peek().is_some_and(|&next_pos| next_pos == pos + 1) {
                        let _ = iter.next().expect("peeked sibling exists");
                        dels_by_row[row_usize + 1].push(parent_pos(pos, rows));
                    } else if root_pos == Some(pos) {
                        let root_idx = root_index_for_row(next_num_leaves, row);
                        next_roots[root_idx] = None;
                    } else {
                        let sibling_pos = pos ^ 1;
                        let sibling_hash = *known
                            .get(&sibling_pos)
                            .expect("verified proof provides surviving sibling hash");
                        let parent = parent_pos(pos, rows);
                        known.insert(parent, sibling_hash);
                        modified_by_row[row_usize].remove(&sibling_pos);
                        modified_by_row[row_usize + 1].insert(parent);
                    }
                }

                let modified = std::mem::take(&mut modified_by_row[row_usize]);
                let mut parents_to_rehash = std::collections::BTreeSet::new();
                for pos in modified {
                    if root_pos == Some(pos) {
                        let root_idx = root_index_for_row(next_num_leaves, row);
                        let updated_hash = *known
                            .get(&pos)
                            .expect("modified root hash was computed in known map");
                        next_roots[root_idx] = Some(updated_hash);
                    } else {
                        parents_to_rehash.insert(parent_pos(pos, rows));
                    }
                }

                for parent in parents_to_rehash {
                    let left_pos = left_child_pos(parent, rows);
                    let right_pos = left_pos + 1;
                    let left_hash = *known
                        .get(&left_pos)
                        .expect("left child hash is known during rehash");
                    let right_hash = *known
                        .get(&right_pos)
                        .expect("right child hash is known during rehash");
                    known.insert(parent, parent_hash(left_hash, right_hash));
                    modified_by_row[row_usize + 1].insert(parent);
                }
            }
        }

        for &leaf in adds {
            let mut node = leaf;
            let mut height: u8 = 0;
            while ((next_num_leaves >> height) & 1) == 1 {
                assert!(height < FOREST_ROWS_MAX);
                let root = next_roots
                    .pop()
                    .expect("set bit in num_leaves has matching root");
                if let Some(left_hash) = root {
                    node = parent_hash(left_hash, node);
                }
                height += 1;
            }
            next_roots.push(Some(node));
            next_num_leaves += 1;
        }

        assert_eq!(next_num_leaves, expected_num_leaves);
        assert_eq!(next_roots.len(), root_count_for_leaves(next_num_leaves));
        self.roots = next_roots;
        self.num_leaves = next_num_leaves;
        Ok(())
    }
}

impl Default for Stump {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct SlotChange {
    row: u8,
    col: u64,
    previous: Option<Hash>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ForestUndo {
    block_hash: [u8; 32],
    prev_block_hash: [u8; 32],
    prev_num_leaves: u64,
    prev_live_leaves_count: u64,
    post_num_leaves: u64,
    post_live_leaves_count: u64,
    post_roots: Vec<Option<Hash>>,
    slot_changes: Vec<SlotChange>,
}

impl ForestUndo {
    pub(crate) fn block_hash(&self) -> bitcoin_hashes::sha256d::Hash {
        bitcoin_hashes::sha256d::Hash::from_byte_array(self.block_hash)
    }

    #[cfg(any(test, fuzzing))]
    pub(crate) fn prev_num_leaves(&self) -> u64 {
        self.prev_num_leaves
    }

    pub(crate) fn post_num_leaves(&self) -> u64 {
        self.post_num_leaves
    }

    pub(crate) fn post_roots(&self) -> &[Option<Hash>] {
        &self.post_roots
    }
}

#[cfg(any(test, fuzzing))]
struct UndoRecorder {
    prev_num_leaves: u64,
    prev_live_leaves_count: u64,
    saved: std::collections::BTreeMap<(u8, u64), Option<Hash>>,
}

#[cfg(any(test, fuzzing))]
impl UndoRecorder {
    fn new(forest: &Forest) -> Self {
        Self {
            prev_num_leaves: forest.num_leaves,
            prev_live_leaves_count: forest.live_leaves_count,
            saved: std::collections::BTreeMap::new(),
        }
    }

    fn record_before_write(&mut self, row: u8, col: u64, previous: Option<Hash>) {
        assert!(row <= FOREST_ROWS_MAX);
        if col < (self.prev_num_leaves >> row) {
            self.saved.entry((row, col)).or_insert(previous);
        }
    }

    fn finish(self, forest: &Forest) -> ForestUndo {
        assert!(forest.num_leaves >= self.prev_num_leaves);
        let slot_changes = self
            .saved
            .into_iter()
            .map(|((row, col), previous)| SlotChange { row, col, previous })
            .collect();
        ForestUndo {
            block_hash: [0u8; 32],
            prev_block_hash: [0u8; 32],
            prev_num_leaves: self.prev_num_leaves,
            prev_live_leaves_count: self.prev_live_leaves_count,
            post_num_leaves: forest.num_leaves,
            post_live_leaves_count: forest.live_leaves_count,
            post_roots: forest.stump().roots,
            slot_changes,
        }
    }
}

pub(crate) trait ForestReadBackend {
    type Error: From<Error>;

    fn num_leaves(&self) -> u64;
    fn row_count(&self) -> usize;
    fn get_coord(&mut self, row: u8, col: u64) -> Result<Option<Hash>, Self::Error>;
    fn invariant_violation(&self) -> Self::Error;
}

pub(crate) trait ForestWriteBackend: ForestReadBackend {
    fn set_coord(&mut self, row: u8, col: u64, value: Option<Hash>) -> Result<(), Self::Error>;
    fn append_slot(&mut self, row: u8, value: Option<Hash>) -> Result<(), Self::Error>;
    fn live_leaves_count(&self) -> u64;
    fn set_live_leaves_count(&mut self, count: u64);
    fn set_num_leaves(&mut self, count: u64);
    fn prepare_adds(&mut self, _expected_num_leaves: u64) -> Result<(), Self::Error> {
        Ok(())
    }
    fn on_leaf_deleted(&mut self, _hash: Hash, _row: u8, _col: u64) -> Result<(), Self::Error> {
        Ok(())
    }
    fn on_leaf_added(&mut self, _hash: Hash, _row: u8, _col: u64) -> Result<(), Self::Error> {
        Ok(())
    }
    fn on_leaf_moved(
        &mut self,
        _hash: Hash,
        _from: (u8, u64),
        _to: (u8, u64),
    ) -> Result<(), Self::Error> {
        Ok(())
    }
}

pub(crate) fn is_leaf_coord<B: ForestReadBackend>(
    backend: &mut B,
    row: u8,
    col: u64,
) -> Result<bool, B::Error> {
    if backend.get_coord(row, col)?.is_none() {
        return Ok(false);
    }
    if row == 0 {
        return Ok(true);
    }
    let left_col = col << 1;
    let has_left = backend.get_coord(row - 1, left_col)?.is_some();
    let has_right = backend.get_coord(row - 1, left_col + 1)?.is_some();
    if has_left != has_right {
        return Err(backend.invariant_violation());
    }
    Ok(!has_left)
}

fn validate_leaf_targets<B: ForestReadBackend>(
    backend: &mut B,
    targets: &[u64],
) -> Result<Vec<(u8, u64)>, B::Error> {
    validate_strictly_increasing(targets)?;
    let num_leaves = backend.num_leaves();
    let mut coords = Vec::with_capacity(targets.len());
    for &pos in targets {
        let Some((row, col)) = pos_to_row_col(pos, num_leaves) else {
            return Err(Error::InvalidPosition(pos).into());
        };
        if !is_leaf_coord(backend, row, col)? {
            return Err(Error::TargetNotLeaf(pos).into());
        }
        coords.push((row, col));
    }
    Ok(coords)
}

pub(crate) fn collect_stump_roots<B: ForestReadBackend>(
    backend: &mut B,
) -> Result<Vec<Option<Hash>>, B::Error> {
    let num_leaves = backend.num_leaves();
    let row_count = backend.row_count();
    let expected_roots = root_count_for_leaves(num_leaves);
    let mut roots = Vec::with_capacity(expected_roots);
    for row_usize in (0..row_count).rev() {
        let Ok(row) = u8::try_from(row_usize) else {
            return Err(backend.invariant_violation());
        };
        if ((num_leaves >> row) & 1) == 1 {
            let col = (num_leaves >> row) - 1;
            roots.push(backend.get_coord(row, col)?);
        }
    }
    Ok(roots)
}

pub(crate) fn prove_with_limits<B: ForestReadBackend>(
    backend: &mut B,
    targets: &[u64],
    targets_max: usize,
    hashes_max: usize,
) -> Result<Proof, B::Error> {
    if targets.len() > targets_max {
        return Err(Error::TooManyTargets {
            count: targets.len(),
            max: targets_max,
        }
        .into());
    }
    let coords = validate_leaf_targets(backend, targets)?;
    assert_eq!(coords.len(), targets.len());
    let proof_targets =
        ProofTreeTargets::from_sorted(backend.num_leaves(), targets.iter().map(|&pos| (pos, ())))?;

    struct ProofBuilder<'a, B> {
        backend: &'a mut B,
        hashes_max: usize,
        proof_hashes: Vec<Hash>,
    }
    impl<B: ForestReadBackend> ProofTreeVisitor for ProofBuilder<'_, B> {
        type Value = ();
        type Error = B::Error;

        fn on_sibling_pair(&mut self, (): (), (): ()) {}
        fn on_unpaired(&mut self, pos: u64, (): ()) -> Result<(), B::Error> {
            if self.proof_hashes.len() >= self.hashes_max {
                return Err(Error::TooManyProofHashes {
                    count: self.proof_hashes.len() + 1,
                    max: self.hashes_max,
                }
                .into());
            }
            let sibling_pos = pos ^ 1;
            let Some((sibling_row, sibling_col)) =
                pos_to_row_col(sibling_pos, self.backend.num_leaves())
            else {
                return Err(self.backend.invariant_violation());
            };
            let Some(sibling_hash) = self.backend.get_coord(sibling_row, sibling_col)? else {
                return Err(self.backend.invariant_violation());
            };
            self.proof_hashes.push(sibling_hash);
            assert!(self.proof_hashes.len() <= self.hashes_max);
            Ok(())
        }
    }

    let mut visitor = ProofBuilder {
        backend,
        hashes_max,
        proof_hashes: Vec::new(),
    };
    walk_proof_tree(proof_targets, &mut visitor)?;
    assert!(visitor.proof_hashes.len() <= hashes_max);
    Ok(Proof::new(targets.to_vec(), visitor.proof_hashes)?)
}

fn promote_subtree<B: ForestWriteBackend>(
    backend: &mut B,
    src_row: u8,
    src_col: u64,
) -> Result<(), B::Error> {
    assert!(src_row < FOREST_ROWS_MAX);
    assert!((usize::from(src_row) + 1) < backend.row_count());
    let mut moves = vec![(src_col, src_col >> 1)];
    for current_row in (0..=src_row).rev() {
        let mut next_moves = Vec::new();
        for (from_col, to_col) in moves {
            let Some(hash) = backend.get_coord(current_row, from_col)? else {
                return Err(backend.invariant_violation());
            };
            let is_leaf = if current_row == 0 {
                true
            } else {
                let left_src = from_col << 1;
                let has_left = backend.get_coord(current_row - 1, left_src)?.is_some();
                let has_right = backend.get_coord(current_row - 1, left_src + 1)?.is_some();
                if has_left != has_right {
                    return Err(backend.invariant_violation());
                }
                if has_left {
                    let left_dst = to_col << 1;
                    next_moves.push((left_src, left_dst));
                    next_moves.push((left_src + 1, left_dst + 1));
                }
                !has_left
            };
            backend.set_coord(current_row, from_col, None)?;
            backend.set_coord(current_row + 1, to_col, Some(hash))?;
            if is_leaf {
                backend.on_leaf_moved(hash, (current_row, from_col), (current_row + 1, to_col))?;
            }
        }
        if next_moves.is_empty() {
            break;
        }
        moves = next_moves;
    }
    Ok(())
}

pub(crate) fn modify_forest<B: ForestWriteBackend>(
    backend: &mut B,
    adds: &[Hash],
    deletes: &[u64],
) -> Result<(), B::Error> {
    let expected_num_leaves = check_add_capacity(backend.num_leaves(), adds.len())?;
    let delete_coords = validate_leaf_targets(backend, deletes)?;

    let row_count = backend.row_count();
    let mut dels_by_row: Vec<Vec<u64>> = vec![Vec::new(); row_count];
    for (row, col) in delete_coords {
        let Some(hash) = backend.get_coord(row, col)? else {
            return Err(backend.invariant_violation());
        };
        backend.on_leaf_deleted(hash, row, col)?;
        dels_by_row[usize::from(row)].push(col);
    }
    let mut modified_by_row: Vec<std::collections::BTreeSet<u64>> =
        vec![std::collections::BTreeSet::new(); row_count];

    let initial_num_leaves = backend.num_leaves();
    for row_usize in 0..row_count {
        let Ok(row) = u8::try_from(row_usize) else {
            return Err(backend.invariant_violation());
        };
        let root_col =
            (((initial_num_leaves >> row) & 1) == 1).then(|| (initial_num_leaves >> row) - 1);

        let mut dels = std::mem::take(&mut dels_by_row[row_usize]);
        dels.sort_unstable();
        if dels.array_windows().any(|[a, b]| a == b) {
            return Err(backend.invariant_violation());
        }
        let mut iter = dels.into_iter().peekable();
        while let Some(col) = iter.next() {
            if (col & 1) == 0 && iter.peek().is_some_and(|&next_col| next_col == col + 1) {
                iter.next().expect("peeked sibling exists");
                backend.set_coord(row, col, None)?;
                backend.set_coord(row, col + 1, None)?;
                dels_by_row[row_usize + 1].push(col >> 1);
            } else if root_col == Some(col) {
                backend.set_coord(row, col, None)?;
            } else {
                let sibling_col = col ^ 1;
                backend.set_coord(row, col, None)?;
                promote_subtree(backend, row, sibling_col)?;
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
            let Some(left_hash) = backend.get_coord(row, left_col)? else {
                return Err(backend.invariant_violation());
            };
            let Some(right_hash) = backend.get_coord(row, left_col + 1)? else {
                return Err(backend.invariant_violation());
            };
            backend.set_coord(
                row + 1,
                parent_col,
                Some(parent_hash(left_hash, right_hash)),
            )?;
            modified_by_row[row_usize + 1].insert(parent_col);
        }
    }
    let deletes_count = u64::try_from(deletes.len()).expect("deletes length fits in u64");
    let Some(remaining_live) = backend.live_leaves_count().checked_sub(deletes_count) else {
        return Err(backend.invariant_violation());
    };
    backend.set_live_leaves_count(remaining_live);

    if !adds.is_empty() {
        backend.prepare_adds(expected_num_leaves)?;
    }

    for &leaf in adds {
        let num_leaves = backend.num_leaves();
        let mut col = num_leaves;
        backend.on_leaf_added(leaf, 0, col)?;
        backend.append_slot(0, Some(leaf))?;
        let mut height: u8 = 0;
        while ((num_leaves >> height) & 1) == 1 {
            assert!(height < FOREST_ROWS_MAX);
            let right_col = col;
            let left_col = right_col - 1;
            let parent_row = height + 1;
            let parent_col = right_col >> 1;
            backend.append_slot(parent_row, None)?;
            match backend.get_coord(height, left_col)? {
                Some(left_hash) => {
                    let Some(right_hash) = backend.get_coord(height, right_col)? else {
                        return Err(backend.invariant_violation());
                    };
                    backend.set_coord(
                        parent_row,
                        parent_col,
                        Some(parent_hash(left_hash, right_hash)),
                    )?;
                }
                None => {
                    promote_subtree(backend, height, right_col)?;
                }
            }
            col = parent_col;
            height += 1;
        }
        backend.set_num_leaves(num_leaves + 1);
        backend.set_live_leaves_count(backend.live_leaves_count() + 1);
    }

    assert_eq!(backend.num_leaves(), expected_num_leaves);
    Ok(())
}

#[cfg(any(test, fuzzing))]
struct ForestReadView<'a>(&'a Forest);

#[cfg(any(test, fuzzing))]
impl ForestReadBackend for ForestReadView<'_> {
    type Error = Error;

    fn num_leaves(&self) -> u64 {
        self.0.num_leaves
    }

    fn row_count(&self) -> usize {
        self.0.rows.len()
    }

    fn get_coord(&mut self, row: u8, col: u64) -> Result<Option<Hash>, Error> {
        Ok(self.0.get_coord(row, col))
    }

    fn invariant_violation(&self) -> Error {
        panic!("forest invariant violation");
    }
}

#[cfg(any(test, fuzzing))]
struct ForestWriteView<'a> {
    forest: &'a mut Forest,
    undo: &'a mut UndoRecorder,
}

#[cfg(any(test, fuzzing))]
impl ForestReadBackend for ForestWriteView<'_> {
    type Error = Error;

    fn num_leaves(&self) -> u64 {
        self.forest.num_leaves
    }

    fn row_count(&self) -> usize {
        self.forest.rows.len()
    }

    fn get_coord(&mut self, row: u8, col: u64) -> Result<Option<Hash>, Error> {
        Ok(self.forest.get_coord(row, col))
    }

    fn invariant_violation(&self) -> Error {
        panic!("forest invariant violation");
    }
}

#[cfg(any(test, fuzzing))]
impl ForestWriteBackend for ForestWriteView<'_> {
    fn set_coord(&mut self, row: u8, col: u64, value: Option<Hash>) -> Result<(), Error> {
        self.forest.set_coord(row, col, value, self.undo);
        Ok(())
    }

    fn append_slot(&mut self, row: u8, value: Option<Hash>) -> Result<(), Error> {
        let row_usize = usize::from(row);
        if self.forest.rows.len() == row_usize {
            self.forest.rows.push(Vec::new());
        }
        self.forest.rows[row_usize].push(value);
        Ok(())
    }

    fn live_leaves_count(&self) -> u64 {
        self.forest.live_leaves_count
    }

    fn set_live_leaves_count(&mut self, count: u64) {
        self.forest.live_leaves_count = count;
    }

    fn set_num_leaves(&mut self, count: u64) {
        self.forest.num_leaves = count;
    }
}

#[cfg(any(test, fuzzing))]
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Forest {
    rows: Vec<Vec<Option<Hash>>>,
    num_leaves: u64,
    live_leaves_count: u64,
}

#[cfg(any(test, fuzzing))]
impl Forest {
    pub(crate) fn new() -> Self {
        Self {
            rows: Vec::new(),
            num_leaves: 0,
            live_leaves_count: 0,
        }
    }

    #[cfg(test)]
    pub(crate) fn num_leaves(&self) -> u64 {
        self.num_leaves
    }

    #[cfg(test)]
    pub(crate) fn live_leaves_count(&self) -> u64 {
        self.live_leaves_count
    }

    fn get_coord(&self, row: u8, col: u64) -> Option<Hash> {
        let row_vec = self.rows.get(usize::from(row))?;
        let col_usize = usize::try_from(col).ok()?;
        row_vec.get(col_usize).copied().flatten()
    }

    fn set_coord(&mut self, row: u8, col: u64, value: Option<Hash>, undo: &mut UndoRecorder) {
        let row_usize = usize::from(row);
        let col_usize = usize::try_from(col).expect("column index fits in usize");
        assert!(row_usize < self.rows.len());
        assert!(col_usize < self.rows[row_usize].len());
        let previous = self.rows[row_usize][col_usize];
        undo.record_before_write(row, col, previous);
        self.rows[row_usize][col_usize] = value;
    }

    fn is_leaf_coord(&self, row: u8, col: u64) -> bool {
        let Ok(is_leaf) = is_leaf_coord(&mut ForestReadView(self), row, col) else {
            unreachable!();
        };
        is_leaf
    }

    pub(crate) fn leaf_at(&self, pos: u64) -> Option<Hash> {
        let (row, col) = pos_to_row_col(pos, self.num_leaves)?;
        if self.is_leaf_coord(row, col) {
            self.get_coord(row, col)
        } else {
            None
        }
    }

    pub(crate) fn live_leaves(&self) -> Vec<(u64, Hash)> {
        let rows = forest_rows(self.num_leaves);
        let capacity = usize::try_from(self.live_leaves_count).expect("live leaves fit in usize");
        let mut leaves = Vec::with_capacity(capacity);
        for (row_usize, row_vec) in self.rows.iter().enumerate() {
            let row = u8::try_from(row_usize).expect("row index fits in u8");
            for (col_usize, slot) in row_vec.iter().enumerate() {
                let col = u64::try_from(col_usize).expect("column index fits in u64");
                if let Some(hash) = *slot
                    && self.is_leaf_coord(row, col)
                {
                    leaves.push((row_col_to_pos(row, col, rows), hash));
                }
            }
        }
        assert_eq!(
            u64::try_from(leaves.len()).expect("live leaves length fits in u64"),
            self.live_leaves_count
        );
        leaves
    }

    pub(crate) fn stump(&self) -> Stump {
        let Ok(roots) = collect_stump_roots(&mut ForestReadView(self)) else {
            unreachable!();
        };
        assert_eq!(roots.len(), root_count_for_leaves(self.num_leaves));
        Stump {
            roots,
            num_leaves: self.num_leaves,
        }
    }

    #[cfg(test)]
    fn promote_subtree(&mut self, src_row: u8, src_col: u64, undo: &mut UndoRecorder) {
        let mut view = ForestWriteView { forest: self, undo };
        let Ok(()) = promote_subtree(&mut view, src_row, src_col) else {
            unreachable!();
        };
    }

    #[cfg(test)]
    pub(crate) fn add(&mut self, adds: &[Hash]) -> Result<ForestUndo, Error> {
        self.modify(adds, &[])
    }

    pub(crate) fn delete(&mut self, deletes: &[u64]) -> Result<ForestUndo, Error> {
        self.modify(&[], deletes)
    }

    pub(crate) fn modify(&mut self, adds: &[Hash], deletes: &[u64]) -> Result<ForestUndo, Error> {
        self.assert_row_lengths();
        let mut undo = UndoRecorder::new(self);
        {
            let mut view = ForestWriteView {
                forest: self,
                undo: &mut undo,
            };
            modify_forest(&mut view, adds, deletes)?;
        }
        self.assert_row_lengths();
        Ok(undo.finish(self))
    }

    pub(crate) fn rollback(&mut self, undo: &ForestUndo) -> Result<(), Error> {
        self.assert_row_lengths();
        if self.num_leaves != undo.post_num_leaves
            || self.live_leaves_count != undo.post_live_leaves_count
            || undo.prev_num_leaves > undo.post_num_leaves
            || undo.prev_live_leaves_count > undo.prev_num_leaves
            || self.stump().roots() != undo.post_roots.as_slice()
        {
            return Err(Error::UndoMismatch);
        }
        for change in &undo.slot_changes {
            let row_len = undo
                .prev_num_leaves
                .checked_shr(u32::from(change.row))
                .unwrap_or(0);
            if change.col >= row_len {
                return Err(Error::UndoMismatch);
            }
        }

        let prev_row_count = usize::from(row_count_for_leaves(undo.prev_num_leaves));
        self.rows.truncate(prev_row_count);
        for (row_usize, row_vec) in self.rows.iter_mut().enumerate() {
            let expected_len = usize::try_from(undo.prev_num_leaves >> row_usize)
                .expect("row length fits in usize");
            row_vec.truncate(expected_len);
        }
        for change in &undo.slot_changes {
            let row_usize = usize::from(change.row);
            let col_usize = usize::try_from(change.col).expect("column index fits in usize");
            self.rows[row_usize][col_usize] = change.previous;
        }
        self.num_leaves = undo.prev_num_leaves;
        self.live_leaves_count = undo.prev_live_leaves_count;
        self.assert_row_lengths();
        Ok(())
    }

    pub(crate) fn prove(&self, targets: &[u64]) -> Result<Proof, Error> {
        self.prove_with_limits(targets, PROOF_TARGETS_MAX, PROOF_HASHES_MAX)
    }

    fn prove_with_limits(
        &self,
        targets: &[u64],
        targets_max: usize,
        hashes_max: usize,
    ) -> Result<Proof, Error> {
        self.assert_row_lengths();
        prove_with_limits(&mut ForestReadView(self), targets, targets_max, hashes_max)
    }

    #[cfg_attr(false, mutants::skip)]
    fn assert_row_lengths(&self) {
        assert!(self.num_leaves <= LEAVES_MAX);
        if self.num_leaves == 0 {
            assert!(self.rows.is_empty());
            assert_eq!(self.live_leaves_count, 0);
        } else {
            let expected_rows = usize::from(row_count_for_leaves(self.num_leaves));
            assert_eq!(self.rows.len(), expected_rows);
            for (row_usize, row_vec) in self.rows.iter().enumerate() {
                assert_eq!(
                    u64::try_from(row_vec.len()).expect("row length fits in u64"),
                    self.num_leaves >> row_usize
                );
            }
            assert!(self.live_leaves_count <= self.num_leaves);
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum LeafTtl {
    Unspent,
    SpentAfter(std::num::NonZeroU32),
}

#[cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "wired to bridge TTL segments in follow-up slices of #123"
    )
)]
impl LeafTtl {
    pub(crate) fn from_heights(create_height: u32, spend_height: u32) -> Result<Self, Error> {
        let Some(delta) = spend_height
            .checked_sub(create_height)
            .and_then(std::num::NonZeroU32::new)
        else {
            return Err(Error::InvalidTtlHeights {
                create_height,
                spend_height,
            });
        };
        Ok(LeafTtl::SpentAfter(delta))
    }

    pub(crate) fn to_u32(self) -> u32 {
        match self {
            LeafTtl::Unspent => 0,
            LeafTtl::SpentAfter(delta) => delta.get(),
        }
    }

    pub(crate) fn from_u32(raw: u32) -> Self {
        match std::num::NonZeroU32::new(raw) {
            None => LeafTtl::Unspent,
            Some(delta) => LeafTtl::SpentAfter(delta),
        }
    }
}

#[cfg_attr(
    not(any(test, fuzzing)),
    expect(
        dead_code,
        reason = "wired to bridge TTL segments in follow-up slices of #123"
    )
)]
fn validate_ttl_for_height(create_height: u32, ttl: LeafTtl) -> Result<(), Error> {
    if let LeafTtl::SpentAfter(delta) = ttl
        && create_height.checked_add(delta.get()).is_none()
    {
        return Err(Error::TtlOverflow {
            create_height,
            ttl: delta.get(),
        });
    }
    Ok(())
}

#[cfg_attr(
    not(any(test, fuzzing)),
    expect(
        dead_code,
        reason = "wired to bridge TTL segments in follow-up slices of #123"
    )
)]
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct BlockTtlRecord {
    height: u32,
    ttls: Vec<LeafTtl>,
}

#[cfg_attr(
    not(any(test, fuzzing)),
    expect(
        dead_code,
        reason = "wired to bridge TTL segments in follow-up slices of #123"
    )
)]
impl BlockTtlRecord {
    pub(crate) fn new(height: u32, ttls: Vec<LeafTtl>) -> Result<Self, Error> {
        if ttls.len() > BLOCK_TTLS_MAX {
            return Err(Error::TooManyTtls {
                count: ttls.len(),
                max: BLOCK_TTLS_MAX,
            });
        }
        for &ttl in &ttls {
            validate_ttl_for_height(height, ttl)?;
        }
        Ok(Self { height, ttls })
    }

    pub(crate) fn height(&self) -> u32 {
        self.height
    }

    pub(crate) fn ttls(&self) -> &[LeafTtl] {
        &self.ttls
    }

    pub(crate) fn encode(&self, out: &mut Vec<u8>) {
        assert!(self.ttls.len() <= BLOCK_TTLS_MAX);
        self.height.encode(out);
        crate::serialize::write_compact_size(out, self.ttls.len());
        for &ttl in &self.ttls {
            assert!(validate_ttl_for_height(self.height, ttl).is_ok());
            ttl.to_u32().encode(out);
        }
    }

    pub(crate) fn to_bytes(&self) -> Vec<u8> {
        let encoded_len = size_of::<u32>()
            + crate::serialize::compact_size_length(self.ttls.len())
            + self.ttls.len() * size_of::<u32>();
        let mut out = Vec::with_capacity(encoded_len);
        self.encode(&mut out);
        assert_eq!(out.len(), encoded_len);
        out
    }

    pub(crate) fn decode(input: &mut &[u8]) -> Result<Self, Error> {
        let height = u32::decode(input).map_err(Error::Serialize)?;
        let count = crate::serialize::read_compact_size(input).map_err(Error::Serialize)?;
        if count > BLOCK_TTLS_MAX {
            return Err(Error::TooManyTtls {
                count,
                max: BLOCK_TTLS_MAX,
            });
        }
        let mut ttls = Vec::with_capacity(count.min(1024));
        for _ in 0..count {
            let raw = u32::decode(input).map_err(Error::Serialize)?;
            let ttl = LeafTtl::from_u32(raw);
            validate_ttl_for_height(height, ttl)?;
            ttls.push(ttl);
        }
        assert_eq!(ttls.len(), count);
        Ok(Self { height, ttls })
    }

    pub(crate) fn from_bytes(bytes: &[u8]) -> Result<Self, Error> {
        let mut input = bytes;
        let record = Self::decode(&mut input)?;
        if !input.is_empty() {
            return Err(Error::TrailingBytes(input.len()));
        }
        Ok(record)
    }
}

const GRID_MANIFEST_MAGIC: [u8; 4] = *b"ELOU";
const GRID_FOREST_FORMAT_VERSION_V2: u32 = 2;
const GRID_FOREST_FORMAT_VERSION: u32 = 3;
const FOREST_CHUNK_MAGIC: [u8; 4] = *b"ELFC";
const FOREST_PTR_NODE_MAGIC: [u8; 4] = *b"ELFP";
const UNDO_INLINE_MAGIC: [u8; 4] = *b"ELUI";
const UNDO_INDIRECT_ROOT_MAGIC: [u8; 4] = *b"ELUR";
const UNDO_INDIRECT_CHUNK_MAGIC: [u8; 4] = *b"ELUC";
const LSM_DATA_MAGIC: [u8; 4] = *b"ELLD";
const LSM_INDEX_MAGIC: [u8; 4] = *b"ELLI";
const LSM_FILTER_INLINE_MAGIC: [u8; 4] = *b"ELFI";
const LSM_FILTER_INDIRECT_ROOT_MAGIC: [u8; 4] = *b"ELFR";
const LSM_FILTER_CHUNK_MAGIC: [u8; 4] = *b"ELFK";
const LSM_FILTER_SHARDED_ROOT_MAGIC: [u8; 4] = *b"ELFS";

const FOREST_CHUNK_HEADER_SIZE: usize = 16;
pub(crate) const FOREST_SLOTS_PER_CHUNK_MAX: usize = 2032;
const FOREST_CHUNK_BITMAP_MAX: usize = 254;

const PTR_NODE_HEADER_SIZE: usize = 16;
const GRID_BLOCK_POINTER_SIZE: usize = 40;
pub(crate) const PTR_NODE_FANOUT_MAX: usize = 1024;
const PTR_TREE_HEIGHT_MAX: u8 = 64;

pub(crate) const UNDO_HISTORY_MAX: usize = 288;
const UNDO_NODE_HEADER_SIZE: usize = 16;
const UNDO_CHUNK_HEADER_SIZE: usize = 16;
const UNDO_BLOB_INLINE_MAX: usize = 65_456;
const UNDO_BLOB_CHUNK_MAX: usize = 65_456;
const UNDO_BLOB_INDIRECT_CHUNKS_MAX: usize = 1636;
const UNDO_BLOB_BYTES_MAX: usize = 107_086_016;
const UNDO_SLOT_CHANGES_MAX: usize = 1_048_576;

const MANIFEST_FIXED_SIZE: usize = 88;

const LSM_LEVELS_MAX: usize = 8;
const LSM_LEVEL_RATIO: usize = 4;
const LSM_DATA_HEADER_SIZE: usize = 16;
const LSM_DATA_ENTRY_SIZE: usize = 41;
pub(crate) const LSM_DATA_ENTRIES_MAX: usize = 1596;
const LSM_INDEX_HEADER_SIZE: usize = 16;
const LSM_INDEX_ENTRY_SIZE: usize = 72;
pub(crate) const LSM_INDEX_FANOUT_MAX: usize = 909;
pub(crate) const LSM_L0_ENTRIES_DEFAULT: usize = 1024;
const LSM_L0_ENTRIES_MAX_LIMIT: usize = 1_048_576;
const LSM_TREE_HEIGHT_MAX: u8 = 8;
const LSM_FILTER_HEADER_SIZE: usize = 16;
const LSM_FILTER_CHUNK_HEADER_SIZE: usize = 16;
const LSM_FILTER_INLINE_MAX: usize = 65_456;
const LSM_FILTER_CHUNK_MAX: usize = 65_456;
const LSM_FILTER_ENCODED_MIN: usize = crate::utxo_forest::FILTER_HEADER_SIZE;
const LSM_FILTER_ENCODED_MAX: usize = crate::utxo_forest::FILTER_ENCODED_SIZE_MAX;
const LSM_FILTER_INDIRECT_CHUNKS_MAX: usize = LSM_FILTER_ENCODED_MAX.div_ceil(LSM_FILTER_CHUNK_MAX);
const LSM_FILTER_SHARD_KEYS_MAX: usize = 262_144;
const LSM_FILTER_KEYS_MAX: usize = 4_194_304;
const LSM_FILTER_SHARDS_MAX: usize = LSM_FILTER_KEYS_MAX.div_ceil(LSM_FILTER_SHARD_KEYS_MAX);
const LSM_FILTER_SHARD_ENTRY_SIZE: usize = 32 + GRID_BLOCK_POINTER_SIZE + 4;
const LSM_FILTER_SHARD_ARRAY_MAX: usize = 320 * 1024;
const LSM_FILTER_SHARD_ENCODED_MAX: usize = LSM_FILTER_ENCODED_MIN + LSM_FILTER_SHARD_ARRAY_MAX;
const LSM_FILTER_BUILD_SCRATCH_BYTES_MAX: usize =
    LSM_FILTER_SHARD_KEYS_MAX * (8 + 8 + 1) + LSM_FILTER_SHARD_ARRAY_MAX * (4 + 8 + 4 + 1 + 1);
const LSM_FILTERS_BYTES_MAX: usize = 32 * 1024 * 1024;
const LSM_LEVEL_META_ENCODED_MAX: usize =
    1 + GRID_BLOCK_POINTER_SIZE + 1 + 8 + 32 + 32 + 1 + GRID_BLOCK_POINTER_SIZE + 4;
const LSM_INDEX_CACHE_BLOCKS_MAX: usize = 256;
const LSM_INDEX_CACHE_BLOCK_BYTES_MAX: usize =
    LSM_INDEX_FANOUT_MAX * size_of::<(Hash, crate::grid::BlockPointer)>() + 128;
const LSM_INDEX_CACHE_BYTES_MAX: usize =
    LSM_INDEX_CACHE_BLOCKS_MAX * LSM_INDEX_CACHE_BLOCK_BYTES_MAX;
const LSM_LOOKUP_READ_BLOCKS_MAX: usize = 16 * crate::grid::GRID_IO_BATCH_BLOCKS_MAX;
const FOREST_PTR_CACHE_BLOCKS_MAX: usize = 512;
const FOREST_PTR_CACHE_BLOCK_BYTES_MAX: usize =
    PTR_NODE_FANOUT_MAX * size_of::<crate::grid::BlockPointer>() + 128;
const FOREST_PTR_CACHE_BYTES_MAX: usize =
    FOREST_PTR_CACHE_BLOCKS_MAX * FOREST_PTR_CACHE_BLOCK_BYTES_MAX;
const FOREST_CHUNK_CACHE_ENTRY_OVERHEAD_BYTES: usize = 128;
const FOREST_CHUNK_CACHE_BYTES_MAX: usize = 448 * 1024 * 1024;
const FOREST_CHUNK_CACHE_UPPER_BYTES_MAX: usize = 352 * 1024 * 1024;
const GRID_FOREST_READ_WINDOW_BLOCKS_MAX: usize = 16 * crate::grid::GRID_IO_BATCH_BLOCKS_MAX;
const GRID_FOREST_READ_WORKERS_MAX: usize = 8;
const GRID_FOREST_READ_PARALLEL_MIN: usize = 8;
const GRID_FOREST_READ_SCRATCH_BYTES_MAX: usize = GRID_FOREST_READ_WINDOW_BLOCKS_MAX
    * crate::grid::BLOCK_SIZE
    + GRID_FOREST_READ_WORKERS_MAX
        * crate::grid::GRID_IO_BATCH_BLOCKS_MAX
        * crate::grid::BLOCK_SIZE;
const LSM_COMPACTION_IN_MEMORY_ENTRIES_MAX: usize = 16_384;
const LSM_COMPACTION_READ_BLOCKS_MAX: usize = 4 * crate::grid::GRID_IO_BATCH_BLOCKS_MAX;
const LSM_STREAM_BUF_BYTES_MAX: usize =
    LSM_COMPACTION_READ_BLOCKS_MAX * LSM_DATA_ENTRIES_MAX * size_of::<(Hash, Option<u64>)>();
const LSM_STREAM_CURSOR_BYTES_MAX: usize =
    (LSM_TREE_HEIGHT_MAX as usize) * LSM_INDEX_CACHE_BLOCK_BYTES_MAX;
const LSM_COMPACTION_STREAMS_BYTES_MAX: usize =
    LSM_LEVELS_MAX * (LSM_STREAM_BUF_BYTES_MAX + LSM_STREAM_CURSOR_BYTES_MAX);
const LSM_COMPACTION_WRITER_BYTES_MAX: usize = LSM_DATA_ENTRIES_MAX
    * size_of::<(Hash, Option<u64>)>()
    + crate::grid::WRITE_BATCH_BLOCKS_MAX * crate::grid::BLOCK_SIZE
    + ((LSM_TREE_HEIGHT_MAX as usize) + 1) * LSM_INDEX_CACHE_BLOCK_BYTES_MAX
    + LSM_FILTER_SHARDS_MAX
        * (LSM_FILTER_SHARD_ARRAY_MAX + size_of::<(Hash, crate::utxo_forest::BinaryFuse8)>())
    + LSM_FILTER_BUILD_SCRATCH_BYTES_MAX;
const LSM_COMPACTION_IO_BYTES_MAX: usize = LSM_COMPACTION_READ_BLOCKS_MAX * crate::grid::BLOCK_SIZE;
const LSM_COMPACTION_SCRATCH_BYTES_MAX: usize = LSM_COMPACTION_STREAMS_BYTES_MAX
    + LSM_COMPACTION_WRITER_BYTES_MAX
    + LSM_COMPACTION_IO_BYTES_MAX;
const GRID_FOREST_DIRTY_BYTES_MAX: usize = 48 * 1024 * 1024;
pub(crate) const GRID_FOREST_MEMORY_BYTES_MAX: usize = 608 * 1024 * 1024;

const _: () = assert!(u32::BITS <= usize::BITS);
const _: () = assert!(UNDO_HISTORY_MAX >= 288);
const _: () = assert!(FOREST_SLOTS_PER_CHUNK_MAX.is_multiple_of(8));
const _: () = assert!(FOREST_CHUNK_BITMAP_MAX * 8 == FOREST_SLOTS_PER_CHUNK_MAX);
const _: () = assert!(
    FOREST_CHUNK_HEADER_SIZE + FOREST_CHUNK_BITMAP_MAX + FOREST_SLOTS_PER_CHUNK_MAX * 32
        <= crate::grid::BLOCK_PAYLOAD_MAX
);
const _: () = assert!(
    PTR_NODE_HEADER_SIZE + PTR_NODE_FANOUT_MAX * GRID_BLOCK_POINTER_SIZE
        <= crate::grid::BLOCK_PAYLOAD_MAX
);
const _: () =
    assert!(UNDO_NODE_HEADER_SIZE + UNDO_BLOB_INLINE_MAX == crate::grid::BLOCK_PAYLOAD_MAX);
const _: () =
    assert!(UNDO_CHUNK_HEADER_SIZE + UNDO_BLOB_CHUNK_MAX == crate::grid::BLOCK_PAYLOAD_MAX);
const _: () = assert!(
    UNDO_NODE_HEADER_SIZE + UNDO_BLOB_INDIRECT_CHUNKS_MAX * GRID_BLOCK_POINTER_SIZE
        <= crate::grid::BLOCK_PAYLOAD_MAX
);
const _: () = assert!(UNDO_BLOB_INDIRECT_CHUNKS_MAX * UNDO_BLOB_CHUNK_MAX == UNDO_BLOB_BYTES_MAX);
const _: () = assert!(UNDO_BLOB_BYTES_MAX <= u32::MAX as usize);
const _: () = assert!(
    LSM_DATA_HEADER_SIZE + LSM_DATA_ENTRIES_MAX * LSM_DATA_ENTRY_SIZE
        <= crate::grid::BLOCK_PAYLOAD_MAX
);
const _: () = assert!(LSM_INDEX_ENTRY_SIZE == 32 + GRID_BLOCK_POINTER_SIZE);
const _: () = assert!(
    LSM_INDEX_HEADER_SIZE + LSM_INDEX_FANOUT_MAX * LSM_INDEX_ENTRY_SIZE
        <= crate::grid::BLOCK_PAYLOAD_MAX
);
const _: () =
    assert!(LSM_FILTER_HEADER_SIZE + LSM_FILTER_INLINE_MAX == crate::grid::BLOCK_PAYLOAD_MAX);
const _: () =
    assert!(LSM_FILTER_CHUNK_HEADER_SIZE + LSM_FILTER_CHUNK_MAX == crate::grid::BLOCK_PAYLOAD_MAX);
const _: () = assert!(
    LSM_FILTER_HEADER_SIZE + LSM_FILTER_INDIRECT_CHUNKS_MAX * GRID_BLOCK_POINTER_SIZE
        <= crate::grid::BLOCK_PAYLOAD_MAX
);
const _: () = assert!(LSM_FILTER_ENCODED_MIN <= LSM_FILTER_ENCODED_MAX);
const _: () = assert!(LSM_FILTER_ENCODED_MAX <= u32::MAX as usize);
const _: () = assert!(LSM_FILTER_SHARD_KEYS_MAX >= 1);
const _: () = assert!(LSM_FILTER_SHARD_KEYS_MAX <= LSM_FILTER_KEYS_MAX);
const _: () = assert!(LSM_FILTER_KEYS_MAX <= crate::utxo_forest::FILTER_KEYS_MAX as usize);
const _: () = assert!(LSM_FILTER_SHARDS_MAX >= 2);
const _: () = assert!(
    LSM_FILTER_HEADER_SIZE + LSM_FILTER_SHARDS_MAX * LSM_FILTER_SHARD_ENTRY_SIZE
        <= crate::grid::BLOCK_PAYLOAD_MAX
);
const _: () = assert!(LSM_FILTER_SHARD_ENCODED_MAX <= LSM_FILTER_ENCODED_MAX);
const _: () = assert!(
    LSM_FILTER_SHARDS_MAX
        * (LSM_FILTER_SHARD_ARRAY_MAX + size_of::<(Hash, crate::utxo_forest::BinaryFuse8)>())
        <= LSM_FILTERS_BYTES_MAX
);
const _: () = assert!(LSM_FILTER_ENCODED_MAX <= LSM_FILTERS_BYTES_MAX);
const _: () = assert!(LSM_INDEX_CACHE_BLOCKS_MAX >= 1);
const _: () = assert!(LSM_LOOKUP_READ_BLOCKS_MAX >= 1);
const _: () = assert!(FOREST_PTR_CACHE_BLOCKS_MAX >= 1);
const _: () = assert!(FOREST_CHUNK_CACHE_UPPER_BYTES_MAX < FOREST_CHUNK_CACHE_BYTES_MAX);
const _: () =
    assert!(FOREST_CHUNK_CACHE_BYTES_MAX - FOREST_CHUNK_CACHE_UPPER_BYTES_MAX >= 64 * 1024 * 1024);
const _: () = assert!(GRID_FOREST_READ_WINDOW_BLOCKS_MAX >= crate::grid::GRID_IO_BATCH_BLOCKS_MAX);
const _: () = assert!(GRID_FOREST_READ_WORKERS_MAX >= 1);
const _: () = assert!(GRID_FOREST_READ_PARALLEL_MIN >= 1);
const _: () = assert!(LSM_COMPACTION_IN_MEMORY_ENTRIES_MAX >= 1);
const _: () = assert!(LSM_COMPACTION_READ_BLOCKS_MAX >= crate::grid::GRID_IO_BATCH_BLOCKS_MAX);
const _: () = assert!(
    LSM_COMPACTION_IN_MEMORY_ENTRIES_MAX * 2 * size_of::<(Hash, Option<u64>)>()
        <= LSM_COMPACTION_SCRATCH_BYTES_MAX
);
const _: () = assert!(
    FOREST_CHUNK_CACHE_BYTES_MAX
        + FOREST_PTR_CACHE_BYTES_MAX
        + LSM_INDEX_CACHE_BYTES_MAX
        + LSM_FILTERS_BYTES_MAX
        + LSM_COMPACTION_SCRATCH_BYTES_MAX
        + GRID_FOREST_READ_SCRATCH_BYTES_MAX
        + GRID_FOREST_DIRTY_BYTES_MAX
        <= GRID_FOREST_MEMORY_BYTES_MAX
);
const _: () = assert!(
    MANIFEST_FIXED_SIZE
        + UNDO_HISTORY_MAX * GRID_BLOCK_POINTER_SIZE
        + ((FOREST_ROWS_MAX as usize) + 1) * GRID_BLOCK_POINTER_SIZE
        + LSM_LEVELS_MAX * LSM_LEVEL_META_ENCODED_MAX
        + 1
        + crate::utreexo_bridge::PROOF_MANIFEST_ENCODED_MAX
        <= crate::grid::BLOCK_PAYLOAD_MAX
);

fn usize_to_u64(value: usize) -> u64 {
    const { assert!(usize::BITS <= u64::BITS) };
    value as u64
}

fn u32_to_usize(value: u32) -> usize {
    const { assert!(u32::BITS <= usize::BITS) };
    value as usize
}

fn row_count_for_leaves(num_leaves: u64) -> u8 {
    assert!(num_leaves <= LEAVES_MAX);
    let row_count = u8::try_from(num_leaves.bit_width()).expect("row count fits in u8");
    assert!(row_count <= FOREST_ROWS_MAX + 1);
    row_count
}

fn coord_to_stable_pos(row: u8, col: u64) -> u64 {
    row_col_to_pos(row, col, FOREST_ROWS_MAX)
}

fn stable_pos_to_coord(stable_pos: u64) -> Option<(u8, u64)> {
    if stable_pos >= max_position_count(FOREST_ROWS_MAX) {
        return None;
    }
    let row = detect_row(stable_pos, FOREST_ROWS_MAX);
    let col = stable_pos - row_offset(row, FOREST_ROWS_MAX);
    Some((row, col))
}

#[cfg(test)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct GridForestReadStats {
    lsm_index_blocks: u64,
    lsm_data_delete_blocks: u64,
    lsm_data_add_blocks: u64,
    lsm_filter_blocks: u64,
    forest_ptr_blocks: u64,
    forest_chunk_blocks: u64,
    forest_cow_ptr_blocks: u64,
    forest_cow_chunk_blocks: u64,
    undo_blocks: u64,
    lsm_compaction_index_blocks: u64,
    lsm_compaction_data_blocks: u64,
    lsm_compaction_filter_blocks: u64,
    manifest_blocks: u64,
}

#[cfg(test)]
impl GridForestReadStats {
    fn total_blocks(&self) -> u64 {
        self.lsm_index_blocks
            + self.lsm_data_delete_blocks
            + self.lsm_data_add_blocks
            + self.lsm_filter_blocks
            + self.forest_ptr_blocks
            + self.forest_chunk_blocks
            + self.forest_cow_ptr_blocks
            + self.forest_cow_chunk_blocks
            + self.undo_blocks
            + self.lsm_compaction_index_blocks
            + self.lsm_compaction_data_blocks
            + self.lsm_compaction_filter_blocks
            + self.manifest_blocks
    }
}

#[cfg(test)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum LsmLookupKind {
    #[default]
    Delete,
    Add,
}

#[cfg(test)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct GridForestMemoryStats {
    peak_total_bytes: usize,
    peak_compaction_scratch_bytes: usize,
}

#[cfg(test)]
std::thread_local! {
    static GRID_FOREST_READ_STATS: std::cell::Cell<GridForestReadStats> =
        const { std::cell::Cell::new(GridForestReadStats {
            lsm_index_blocks: 0,
            lsm_data_delete_blocks: 0,
            lsm_data_add_blocks: 0,
            lsm_filter_blocks: 0,
            forest_ptr_blocks: 0,
            forest_chunk_blocks: 0,
            forest_cow_ptr_blocks: 0,
            forest_cow_chunk_blocks: 0,
            undo_blocks: 0,
            lsm_compaction_index_blocks: 0,
            lsm_compaction_data_blocks: 0,
            lsm_compaction_filter_blocks: 0,
            manifest_blocks: 0,
        }) };
    static GRID_FOREST_MEMORY_STATS: std::cell::Cell<GridForestMemoryStats> =
        const { std::cell::Cell::new(GridForestMemoryStats {
            peak_total_bytes: 0,
            peak_compaction_scratch_bytes: 0,
        }) };
    static LSM_LOOKUP_KIND: std::cell::Cell<LsmLookupKind> =
        const { std::cell::Cell::new(LsmLookupKind::Delete) };
}

#[cfg(test)]
fn record_grid_memory(total_bytes: usize, compaction_scratch_bytes: usize) {
    GRID_FOREST_MEMORY_STATS.with(|cell| {
        let mut stats = cell.get();
        stats.peak_total_bytes = stats.peak_total_bytes.max(total_bytes);
        stats.peak_compaction_scratch_bytes = stats
            .peak_compaction_scratch_bytes
            .max(compaction_scratch_bytes);
        cell.set(stats);
    });
}

#[cfg(test)]
fn reset_grid_forest_memory_stats() {
    GRID_FOREST_MEMORY_STATS.with(|cell| cell.set(GridForestMemoryStats::default()));
}

#[cfg(test)]
fn grid_forest_memory_stats() -> GridForestMemoryStats {
    GRID_FOREST_MEMORY_STATS.with(std::cell::Cell::get)
}

#[cfg(test)]
fn record_grid_read(update: impl FnOnce(&mut GridForestReadStats)) {
    GRID_FOREST_READ_STATS.with(|cell| {
        let mut stats = cell.get();
        update(&mut stats);
        cell.set(stats);
    });
}

#[cfg(test)]
fn reset_grid_forest_read_stats() {
    GRID_FOREST_READ_STATS.with(|cell| cell.set(GridForestReadStats::default()));
}

#[cfg(test)]
fn grid_forest_read_stats() -> GridForestReadStats {
    GRID_FOREST_READ_STATS.with(std::cell::Cell::get)
}

#[cfg(test)]
fn set_lsm_lookup_kind(kind: LsmLookupKind) {
    LSM_LOOKUP_KIND.with(|cell| cell.set(kind));
}

#[cfg(test)]
fn lsm_lookup_kind() -> LsmLookupKind {
    LSM_LOOKUP_KIND.with(std::cell::Cell::get)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum GridForestCorruptReason {
    Manifest,
    HashChunk,
    PointerNode,
    UndoBlob,
    UndoRecord,
    LsmDataBlock,
    LsmIndexBlock,
    LsmFilterBlock,
    InvariantViolation,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum GridForestError {
    Utreexo(Error),
    Grid(crate::grid::GridError),
    Write(crate::grid::GridWriteError),
    Checkpoint(crate::grid::GridCheckpointError),
    Corrupt(GridForestCorruptReason),
    HeightMismatch {
        expected: u32,
        got: u32,
    },
    PrevBlockMismatch {
        expected: bitcoin_hashes::sha256d::Hash,
        got: bitcoin_hashes::sha256d::Hash,
    },
    HeightOverflow,
    DuplicateLeafHash,
    MissingLeaf(Hash),
    BlockUpdate(crate::utreexo_forest::BlockUpdateError),
    Bridge(crate::utreexo_bridge::BridgeError),
    NoBlockToRollback,
    UndoTooLarge {
        size: usize,
        max: usize,
    },
}

impl std::fmt::Display for GridForestError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            GridForestError::Utreexo(error) => write!(f, "{error}"),
            GridForestError::Grid(error) => write!(f, "{error}"),
            GridForestError::Write(error) => write!(f, "{error}"),
            GridForestError::Checkpoint(error) => write!(f, "{error}"),
            GridForestError::Corrupt(reason) => write!(f, "corrupt utreexo grid: {reason:?}"),
            GridForestError::HeightMismatch { expected, got } => {
                write!(f, "expected block height {expected}, got {got}")
            }
            GridForestError::PrevBlockMismatch { expected, got } => {
                write!(
                    f,
                    "block prev hash {} does not match forest tip {}",
                    crate::chain::hash_display(*got),
                    crate::chain::hash_display(*expected),
                )
            }
            GridForestError::HeightOverflow => write!(f, "block height exceeds u32::MAX"),
            GridForestError::DuplicateLeafHash => write!(f, "leaf hash is already live in forest"),
            GridForestError::MissingLeaf(_) => write!(f, "leaf hash is not live in the forest"),
            GridForestError::BlockUpdate(error) => write!(f, "{error}"),
            GridForestError::Bridge(error) => write!(f, "{error}"),
            GridForestError::NoBlockToRollback => write!(f, "no block available to roll back"),
            GridForestError::UndoTooLarge { size, max } => {
                write!(f, "encoded forest undo size {size} exceeds {max}")
            }
        }
    }
}

impl std::error::Error for GridForestError {}

impl From<Error> for GridForestError {
    fn from(error: Error) -> GridForestError {
        GridForestError::Utreexo(error)
    }
}

impl From<crate::grid::GridError> for GridForestError {
    fn from(error: crate::grid::GridError) -> GridForestError {
        GridForestError::Grid(error)
    }
}

impl From<crate::grid::GridWriteError> for GridForestError {
    fn from(error: crate::grid::GridWriteError) -> GridForestError {
        GridForestError::Write(error)
    }
}

impl From<crate::grid::GridCheckpointError> for GridForestError {
    fn from(error: crate::grid::GridCheckpointError) -> GridForestError {
        GridForestError::Checkpoint(error)
    }
}

impl From<crate::utreexo_forest::BlockUpdateError> for GridForestError {
    fn from(error: crate::utreexo_forest::BlockUpdateError) -> GridForestError {
        GridForestError::BlockUpdate(error)
    }
}

impl From<crate::utreexo_bridge::BridgeError> for GridForestError {
    fn from(error: crate::utreexo_bridge::BridgeError) -> GridForestError {
        GridForestError::Bridge(error)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct GridForestConfig {
    pub(crate) slots_per_chunk: usize,
    pub(crate) ptr_fanout: usize,
    pub(crate) lsm_entries_per_block: usize,
    pub(crate) lsm_index_fanout: usize,
    pub(crate) lsm_l0_entries_max: usize,
}

impl GridForestConfig {
    pub(crate) const DEFAULT: GridForestConfig = GridForestConfig {
        slots_per_chunk: FOREST_SLOTS_PER_CHUNK_MAX,
        ptr_fanout: PTR_NODE_FANOUT_MAX,
        lsm_entries_per_block: LSM_DATA_ENTRIES_MAX,
        lsm_index_fanout: LSM_INDEX_FANOUT_MAX,
        lsm_l0_entries_max: LSM_L0_ENTRIES_DEFAULT,
    };

    fn validate(&self) -> Result<(), GridForestError> {
        let valid = (1..=FOREST_SLOTS_PER_CHUNK_MAX).contains(&self.slots_per_chunk)
            && (2..=PTR_NODE_FANOUT_MAX).contains(&self.ptr_fanout)
            && (1..=LSM_DATA_ENTRIES_MAX).contains(&self.lsm_entries_per_block)
            && (2..=LSM_INDEX_FANOUT_MAX).contains(&self.lsm_index_fanout)
            && (1..=LSM_L0_ENTRIES_MAX_LIMIT).contains(&self.lsm_l0_entries_max);
        if !valid {
            return Err(GridForestError::Corrupt(GridForestCorruptReason::Manifest));
        }
        Ok(())
    }
}

fn take_bytes<'a, const N: usize>(
    input: &mut &'a [u8],
    reason: GridForestCorruptReason,
) -> Result<&'a [u8; N], GridForestError> {
    let Some((head, tail)) = input.split_first_chunk::<N>() else {
        return Err(GridForestError::Corrupt(reason));
    };
    *input = tail;
    Ok(head)
}

fn take_slice<'a>(
    input: &mut &'a [u8],
    len: usize,
    reason: GridForestCorruptReason,
) -> Result<&'a [u8], GridForestError> {
    let Some((head, tail)) = input.split_at_checked(len) else {
        return Err(GridForestError::Corrupt(reason));
    };
    *input = tail;
    Ok(head)
}

fn encode_block_pointer(out: &mut Vec<u8>, pointer: crate::grid::BlockPointer) {
    out.extend_from_slice(&pointer.address.get().to_le_bytes());
    out.extend_from_slice(&pointer.checksum);
}

fn decode_block_pointer(
    input: &mut &[u8],
    reason: GridForestCorruptReason,
) -> Result<crate::grid::BlockPointer, GridForestError> {
    let raw_address = u64::from_le_bytes(*take_bytes::<8>(input, reason)?);
    let checksum = *take_bytes::<32>(input, reason)?;
    let Some(address) = crate::grid::BlockAddress::new(raw_address) else {
        return Err(GridForestError::Corrupt(reason));
    };
    Ok(crate::grid::BlockPointer { address, checksum })
}

fn encode_forest_undo(undo: &ForestUndo) -> Result<Vec<u8>, GridForestError> {
    let Ok(roots_len) = u8::try_from(undo.post_roots.len()) else {
        return Err(GridForestError::Corrupt(
            GridForestCorruptReason::UndoRecord,
        ));
    };
    let Ok(changes_len) = u32::try_from(undo.slot_changes.len()) else {
        return Err(GridForestError::Corrupt(
            GridForestCorruptReason::UndoRecord,
        ));
    };
    let mut out =
        Vec::with_capacity(101 + undo.post_roots.len() * 33 + undo.slot_changes.len() * 10);
    out.extend_from_slice(&undo.block_hash);
    out.extend_from_slice(&undo.prev_block_hash);
    out.extend_from_slice(&undo.prev_num_leaves.to_le_bytes());
    out.extend_from_slice(&undo.prev_live_leaves_count.to_le_bytes());
    out.extend_from_slice(&undo.post_num_leaves.to_le_bytes());
    out.extend_from_slice(&undo.post_live_leaves_count.to_le_bytes());
    out.push(roots_len);
    for root in &undo.post_roots {
        match root {
            None => out.push(0),
            Some(hash) => {
                out.push(1);
                out.extend_from_slice(hash);
            }
        }
    }
    out.extend_from_slice(&changes_len.to_le_bytes());
    for change in &undo.slot_changes {
        out.push(change.row);
        out.extend_from_slice(&change.col.to_le_bytes());
        match change.previous {
            None => out.push(0),
            Some(hash) => {
                out.push(1);
                out.extend_from_slice(&hash);
            }
        }
    }
    Ok(out)
}

fn decode_forest_undo(bytes: &[u8]) -> Result<ForestUndo, GridForestError> {
    let reason = GridForestCorruptReason::UndoRecord;
    let mut input = bytes;
    let block_hash = *take_bytes::<32>(&mut input, reason)?;
    let prev_block_hash = *take_bytes::<32>(&mut input, reason)?;
    let prev_num_leaves = u64::from_le_bytes(*take_bytes::<8>(&mut input, reason)?);
    let prev_live_leaves_count = u64::from_le_bytes(*take_bytes::<8>(&mut input, reason)?);
    let post_num_leaves = u64::from_le_bytes(*take_bytes::<8>(&mut input, reason)?);
    let post_live_leaves_count = u64::from_le_bytes(*take_bytes::<8>(&mut input, reason)?);
    if post_num_leaves > LEAVES_MAX
        || prev_num_leaves > post_num_leaves
        || prev_live_leaves_count > prev_num_leaves
        || post_live_leaves_count > post_num_leaves
    {
        return Err(GridForestError::Corrupt(reason));
    }
    let roots_len = usize::from(take_bytes::<1>(&mut input, reason)?[0]);
    if roots_len != root_count_for_leaves(post_num_leaves) {
        return Err(GridForestError::Corrupt(reason));
    }
    let mut post_roots = Vec::with_capacity(roots_len);
    for _ in 0..roots_len {
        let tag = take_bytes::<1>(&mut input, reason)?[0];
        match tag {
            0 => post_roots.push(None),
            1 => post_roots.push(Some(*take_bytes::<32>(&mut input, reason)?)),
            _ => return Err(GridForestError::Corrupt(reason)),
        }
    }
    let changes_len = u32_to_usize(u32::from_le_bytes(*take_bytes::<4>(&mut input, reason)?));
    if changes_len > UNDO_SLOT_CHANGES_MAX {
        return Err(GridForestError::UndoTooLarge {
            size: changes_len,
            max: UNDO_SLOT_CHANGES_MAX,
        });
    }
    let mut slot_changes = Vec::with_capacity(changes_len.min(1024));
    let mut prev_coord: Option<(u8, u64)> = None;
    for _ in 0..changes_len {
        let row = take_bytes::<1>(&mut input, reason)?[0];
        let col = u64::from_le_bytes(*take_bytes::<8>(&mut input, reason)?);
        if row > FOREST_ROWS_MAX || col >= (prev_num_leaves >> row) {
            return Err(GridForestError::Corrupt(reason));
        }
        if let Some(previous) = prev_coord
            && (row, col) <= previous
        {
            return Err(GridForestError::Corrupt(reason));
        }
        prev_coord = Some((row, col));
        let tag = take_bytes::<1>(&mut input, reason)?[0];
        let previous = match tag {
            0 => None,
            1 => Some(*take_bytes::<32>(&mut input, reason)?),
            _ => return Err(GridForestError::Corrupt(reason)),
        };
        slot_changes.push(SlotChange { row, col, previous });
    }
    if !input.is_empty() {
        return Err(GridForestError::Corrupt(reason));
    }
    Ok(ForestUndo {
        block_hash,
        prev_block_hash,
        prev_num_leaves,
        prev_live_leaves_count,
        post_num_leaves,
        post_live_leaves_count,
        post_roots,
        slot_changes,
    })
}

fn encode_hash_chunk(
    row: u8,
    chunk_index: u64,
    slots: &[Option<Hash>],
) -> Result<Vec<u8>, GridForestError> {
    if row > FOREST_ROWS_MAX || slots.is_empty() || slots.len() > FOREST_SLOTS_PER_CHUNK_MAX {
        return Err(GridForestError::Corrupt(GridForestCorruptReason::HashChunk));
    }
    let Ok(slot_count_u16) = u16::try_from(slots.len()) else {
        return Err(GridForestError::Corrupt(GridForestCorruptReason::HashChunk));
    };
    let bitmap_len = slots.len().div_ceil(8);
    let total_len = FOREST_CHUNK_HEADER_SIZE + bitmap_len + slots.len() * 32;
    let mut out = Vec::with_capacity(total_len);
    out.extend_from_slice(&FOREST_CHUNK_MAGIC);
    out.push(row);
    out.push(0);
    out.extend_from_slice(&slot_count_u16.to_le_bytes());
    out.extend_from_slice(&chunk_index.to_le_bytes());
    let mut bitmap = vec![0u8; bitmap_len];
    for (idx, slot) in slots.iter().enumerate() {
        if slot.is_some() {
            bitmap[idx / 8] |= 1u8 << (idx % 8);
        }
    }
    out.extend_from_slice(&bitmap);
    for slot in slots {
        match slot {
            Some(hash) => out.extend_from_slice(hash),
            None => out.extend_from_slice(&[0u8; 32]),
        }
    }
    assert_eq!(out.len(), total_len);
    Ok(out)
}

const HASH_CHUNK_BITMAP_WORDS: usize = FOREST_SLOTS_PER_CHUNK_MAX.div_ceil(64);
const _: () = assert!(HASH_CHUNK_BITMAP_WORDS * 64 >= FOREST_SLOTS_PER_CHUNK_MAX);
const _: () = assert!(HASH_CHUNK_BITMAP_WORDS == 32);

#[derive(Clone, Debug, PartialEq, Eq)]
struct CompactHashChunk {
    words: [u64; HASH_CHUNK_BITMAP_WORDS],
    prefix_counts: [u16; HASH_CHUNK_BITMAP_WORDS],
    slot_count: u16,
    hashes: Box<[Hash]>,
}

impl CompactHashChunk {
    fn from_words_and_hashes(
        words: [u64; HASH_CHUNK_BITMAP_WORDS],
        slot_count: u16,
        hashes: Vec<Hash>,
    ) -> Self {
        let slot_count_usize = usize::from(slot_count);
        assert!((1..=FOREST_SLOTS_PER_CHUNK_MAX).contains(&slot_count_usize));
        let full_words = slot_count_usize >> 6;
        let rem_bits = slot_count_usize & 63;
        if rem_bits != 0 {
            assert_eq!(words[full_words] & !((1u64 << rem_bits) - 1), 0);
        }
        for &word in &words[full_words + usize::from(rem_bits != 0)..] {
            assert_eq!(word, 0);
        }
        let mut prefix_counts = [0u16; HASH_CHUNK_BITMAP_WORDS];
        let mut running = 0u16;
        for (idx, &word) in words.iter().enumerate() {
            prefix_counts[idx] = running;
            let ones = u16::try_from(word.count_ones()).expect("u64 popcount fits in u16");
            running = running
                .checked_add(ones)
                .expect("chunk present count fits in u16");
        }
        assert_eq!(usize::from(running), hashes.len());
        Self {
            words,
            prefix_counts,
            slot_count,
            hashes: hashes.into_boxed_slice(),
        }
    }

    fn from_slots(slots: &[Option<Hash>]) -> Self {
        assert!(!slots.is_empty());
        assert!(slots.len() <= FOREST_SLOTS_PER_CHUNK_MAX);
        let slot_count = u16::try_from(slots.len()).expect("slot count fits in u16");
        let mut words = [0u64; HASH_CHUNK_BITMAP_WORDS];
        let mut present = 0usize;
        for (idx, slot) in slots.iter().enumerate() {
            if slot.is_some() {
                words[idx >> 6] |= 1u64 << (idx & 63);
                present += 1;
            }
        }
        let mut hashes = Vec::with_capacity(present);
        for hash in slots.iter().flatten() {
            hashes.push(*hash);
        }
        Self::from_words_and_hashes(words, slot_count, hashes)
    }

    fn slot_count(&self) -> usize {
        usize::from(self.slot_count)
    }

    fn estimated_bytes(slot_count: usize) -> usize {
        size_of::<Self>() + slot_count * size_of::<Hash>() + FOREST_CHUNK_CACHE_ENTRY_OVERHEAD_BYTES
    }

    fn byte_size(&self) -> usize {
        Self::estimated_bytes(self.hashes.len())
    }

    fn get(&self, slot_idx: usize) -> Option<Hash> {
        if slot_idx >= self.slot_count() {
            return None;
        }
        let word_idx = slot_idx >> 6;
        let bit_idx = slot_idx & 63;
        let word = self.words[word_idx];
        if ((word >> bit_idx) & 1) == 0 {
            return None;
        }
        let mask = (1u64 << bit_idx) - 1;
        let offset = usize::try_from((word & mask).count_ones()).expect("popcount fits in usize");
        let hash_idx = usize::from(self.prefix_counts[word_idx]) + offset;
        Some(self.hashes[hash_idx])
    }

    fn to_slots(&self) -> Vec<Option<Hash>> {
        let count = self.slot_count();
        let mut slots = Vec::with_capacity(count);
        let mut hash_idx = 0usize;
        for idx in 0..count {
            let present = ((self.words[idx >> 6] >> (idx & 63)) & 1) == 1;
            if present {
                slots.push(Some(self.hashes[hash_idx]));
                hash_idx += 1;
            } else {
                slots.push(None);
            }
        }
        assert_eq!(hash_idx, self.hashes.len());
        slots
    }
}

fn decode_compact_hash_chunk(
    bytes: &[u8],
    expected_row: u8,
    expected_chunk_index: u64,
    expected_slot_count: usize,
) -> Result<CompactHashChunk, GridForestError> {
    assert!(expected_row <= FOREST_ROWS_MAX);
    assert!((1..=FOREST_SLOTS_PER_CHUNK_MAX).contains(&expected_slot_count));
    let reason = GridForestCorruptReason::HashChunk;
    let mut input = bytes;
    if *take_bytes::<4>(&mut input, reason)? != FOREST_CHUNK_MAGIC {
        return Err(GridForestError::Corrupt(reason));
    }
    let row = take_bytes::<1>(&mut input, reason)?[0];
    let reserved = take_bytes::<1>(&mut input, reason)?[0];
    let slot_count = usize::from(u16::from_le_bytes(*take_bytes::<2>(&mut input, reason)?));
    let chunk_index = u64::from_le_bytes(*take_bytes::<8>(&mut input, reason)?);
    if row != expected_row
        || reserved != 0
        || slot_count != expected_slot_count
        || chunk_index != expected_chunk_index
    {
        return Err(GridForestError::Corrupt(reason));
    }
    let bitmap_len = slot_count.div_ceil(8);
    let bitmap = take_slice(&mut input, bitmap_len, reason)?;
    let trailing_bits = slot_count % 8;
    if trailing_bits != 0 {
        let valid_mask = (1u8 << trailing_bits) - 1;
        if let Some(&last_byte) = bitmap.last()
            && (last_byte & !valid_mask) != 0
        {
            return Err(GridForestError::Corrupt(reason));
        }
    }
    let mut words = [0u64; HASH_CHUNK_BITMAP_WORDS];
    let mut present_count = 0usize;
    for (byte_idx, &byte) in bitmap.iter().enumerate() {
        let word_idx = byte_idx >> 3;
        let shift = (byte_idx & 7) * 8;
        words[word_idx] |= u64::from(byte) << shift;
        present_count += usize::try_from(byte.count_ones()).expect("popcount fits in usize");
    }
    let mut hashes = Vec::with_capacity(present_count);
    for idx in 0..slot_count {
        let hash = *take_bytes::<32>(&mut input, reason)?;
        let present = ((words[idx >> 6] >> (idx & 63)) & 1) == 1;
        if present {
            hashes.push(hash);
        } else if hash != [0u8; 32] {
            return Err(GridForestError::Corrupt(reason));
        }
    }
    if !input.is_empty() {
        return Err(GridForestError::Corrupt(reason));
    }
    let slot_count_u16 = u16::try_from(slot_count).expect("validated slot count fits in u16");
    Ok(CompactHashChunk::from_words_and_hashes(
        words,
        slot_count_u16,
        hashes,
    ))
}

fn decode_hash_chunk(
    bytes: &[u8],
    expected_row: u8,
    expected_chunk_index: u64,
    expected_slot_count: usize,
) -> Result<Vec<Option<Hash>>, GridForestError> {
    decode_compact_hash_chunk(
        bytes,
        expected_row,
        expected_chunk_index,
        expected_slot_count,
    )
    .map(|chunk| chunk.to_slots())
}

fn encode_pointer_node(
    magic: [u8; 4],
    height: u8,
    row: u8,
    node_index: u64,
    children: &[crate::grid::BlockPointer],
) -> Result<Vec<u8>, GridForestError> {
    if children.is_empty() || children.len() > PTR_NODE_FANOUT_MAX {
        return Err(GridForestError::Corrupt(
            GridForestCorruptReason::PointerNode,
        ));
    }
    let Ok(child_count_u16) = u16::try_from(children.len()) else {
        return Err(GridForestError::Corrupt(
            GridForestCorruptReason::PointerNode,
        ));
    };
    let total_len = PTR_NODE_HEADER_SIZE + children.len() * GRID_BLOCK_POINTER_SIZE;
    let mut out = Vec::with_capacity(total_len);
    out.extend_from_slice(&magic);
    out.push(height);
    out.push(row);
    out.extend_from_slice(&child_count_u16.to_le_bytes());
    out.extend_from_slice(&node_index.to_le_bytes());
    for &child in children {
        encode_block_pointer(&mut out, child);
    }
    assert_eq!(out.len(), total_len);
    Ok(out)
}

fn decode_pointer_node(
    bytes: &[u8],
    expected_magic: [u8; 4],
    expected_height: u8,
    expected_row: u8,
    expected_node_index: u64,
    expected_children: usize,
) -> Result<Vec<crate::grid::BlockPointer>, GridForestError> {
    let reason = GridForestCorruptReason::PointerNode;
    let mut input = bytes;
    if *take_bytes::<4>(&mut input, reason)? != expected_magic {
        return Err(GridForestError::Corrupt(reason));
    }
    let height = take_bytes::<1>(&mut input, reason)?[0];
    let row = take_bytes::<1>(&mut input, reason)?[0];
    let child_count = usize::from(u16::from_le_bytes(*take_bytes::<2>(&mut input, reason)?));
    let node_index = u64::from_le_bytes(*take_bytes::<8>(&mut input, reason)?);
    if height != expected_height
        || row != expected_row
        || child_count != expected_children
        || node_index != expected_node_index
    {
        return Err(GridForestError::Corrupt(reason));
    }
    let mut children = Vec::with_capacity(child_count);
    for _ in 0..child_count {
        children.push(decode_block_pointer(&mut input, reason)?);
    }
    if !input.is_empty() {
        return Err(GridForestError::Corrupt(reason));
    }
    Ok(children)
}

fn tree_height_for_leaves(leaf_count: u64, fanout: usize) -> u8 {
    assert!(leaf_count >= 1);
    assert!(fanout >= 2);
    let fanout_u128 = u128::from(usize_to_u64(fanout));
    let target = u128::from(leaf_count);
    let mut height: u8 = 0;
    let mut capacity: u128 = 1;
    while capacity < target {
        height += 1;
        capacity = capacity.saturating_mul(fanout_u128);
    }
    assert!(height <= PTR_TREE_HEIGHT_MAX);
    height
}

fn fanout_pow(fanout: usize, exp: u8) -> u128 {
    let mut result: u128 = 1;
    let base = u128::from(usize_to_u64(fanout));
    for _ in 0..exp {
        result = result.saturating_mul(base);
    }
    result
}

fn child_count_for_node(height: u8, node_index: u64, total_leaves: u64, fanout: usize) -> usize {
    assert!(height >= 1);
    let fanout_u128 = u128::from(usize_to_u64(fanout));
    let child_span = fanout_pow(fanout, height - 1);
    let start = u128::from(node_index)
        .saturating_mul(fanout_u128)
        .saturating_mul(child_span);
    let total = u128::from(total_leaves);
    assert!(start < total);
    let remaining = total - start;
    let needed = remaining.div_ceil(child_span);
    let capped = needed.min(fanout_u128);
    usize::try_from(capped).unwrap_or(fanout)
}

fn chunk_slot_count(chunk_index: u64, total_len: u64, slots_per_chunk: usize) -> usize {
    let spc_u64 = usize_to_u64(slots_per_chunk);
    let start = chunk_index.saturating_mul(spc_u64);
    assert!(start < total_len);
    let remaining = total_len - start;
    let count = remaining.min(spc_u64);
    usize::try_from(count).unwrap_or(slots_per_chunk)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
struct ForestPtrCacheKey {
    pointer: crate::grid::BlockPointer,
    height: u8,
    row: u8,
    node_index: u64,
}
type ForestPtrChildren = std::sync::Arc<[crate::grid::BlockPointer]>;

#[derive(Debug)]
struct ForestPtrCache {
    capacity: usize,
    next_stamp: u64,
    total_bytes: usize,
    entries: std::collections::HashMap<ForestPtrCacheKey, (u64, ForestPtrChildren)>,
    lru: std::collections::BTreeMap<u64, ForestPtrCacheKey>,
}

impl Default for ForestPtrCache {
    fn default() -> Self {
        Self::with_capacity(FOREST_PTR_CACHE_BLOCKS_MAX)
    }
}

impl ForestPtrCache {
    fn with_capacity(capacity: usize) -> Self {
        assert!(capacity >= 1);
        assert!(capacity <= FOREST_PTR_CACHE_BLOCKS_MAX);
        Self {
            capacity,
            next_stamp: 0,
            total_bytes: 0,
            entries: std::collections::HashMap::new(),
            lru: std::collections::BTreeMap::new(),
        }
    }

    fn entry_bytes(children: &ForestPtrChildren) -> usize {
        assert!(children.len() <= PTR_NODE_FANOUT_MAX);
        children.len() * size_of::<crate::grid::BlockPointer>() + 128
    }

    fn total_bytes(&self) -> usize {
        self.total_bytes
    }

    fn clear(&mut self) {
        self.entries.clear();
        self.lru.clear();
        self.total_bytes = 0;
    }

    fn key(
        pointer: crate::grid::BlockPointer,
        height: u8,
        row: u8,
        node_index: u64,
    ) -> ForestPtrCacheKey {
        ForestPtrCacheKey {
            pointer,
            height,
            row,
            node_index,
        }
    }

    fn get(
        &mut self,
        ptr: crate::grid::BlockPointer,
        height: u8,
        row: u8,
        node_index: u64,
    ) -> Option<ForestPtrChildren> {
        let key = Self::key(ptr, height, row, node_index);
        let (stamp, children) = self.entries.get_mut(&key)?;
        let old_stamp = *stamp;
        let removed = self.lru.remove(&old_stamp);
        assert_eq!(removed, Some(key));
        self.next_stamp = self.next_stamp.checked_add(1).expect("stamp fits in u64");
        *stamp = self.next_stamp;
        self.lru.insert(self.next_stamp, key);
        Some(std::sync::Arc::clone(children))
    }

    fn insert(&mut self, key: ForestPtrCacheKey, children: ForestPtrChildren) {
        assert!(self.entries.len() <= self.capacity);
        assert_eq!(self.entries.len(), self.lru.len());
        let new_bytes = Self::entry_bytes(&children);
        if let Some((stamp, existing)) = self.entries.get_mut(&key) {
            let old_bytes = Self::entry_bytes(existing);
            let old_stamp = *stamp;
            let removed = self.lru.remove(&old_stamp);
            assert_eq!(removed, Some(key));
            self.next_stamp = self.next_stamp.checked_add(1).expect("stamp fits in u64");
            *stamp = self.next_stamp;
            *existing = children;
            self.total_bytes = self
                .total_bytes
                .checked_sub(old_bytes)
                .expect("ptr cache bytes do not underflow")
                .checked_add(new_bytes)
                .expect("ptr cache bytes fit in usize");
            self.lru.insert(self.next_stamp, key);
            assert!(self.total_bytes <= FOREST_PTR_CACHE_BYTES_MAX);
            assert_eq!(self.entries.len(), self.lru.len());
            return;
        }
        if self.entries.len() == self.capacity {
            let (_, oldest_key) = self.lru.pop_first().expect("non-empty lru");
            let (_, evicted) = self
                .entries
                .remove(&oldest_key)
                .expect("lru matches entries");
            self.total_bytes = self
                .total_bytes
                .checked_sub(Self::entry_bytes(&evicted))
                .expect("ptr cache bytes do not underflow");
        }
        self.next_stamp = self.next_stamp.checked_add(1).expect("stamp fits in u64");
        self.entries.insert(key, (self.next_stamp, children));
        self.lru.insert(self.next_stamp, key);
        self.total_bytes = self
            .total_bytes
            .checked_add(new_bytes)
            .expect("ptr cache bytes fit in usize");
        assert!(self.entries.len() <= self.capacity);
        assert!(self.total_bytes <= FOREST_PTR_CACHE_BYTES_MAX);
        assert_eq!(self.entries.len(), self.lru.len());
    }

    fn collect_matching(
        &self,
        mut predicate: impl FnMut(crate::grid::BlockAddress) -> bool,
    ) -> Vec<ForestPtrCacheKey> {
        self.entries
            .keys()
            .copied()
            .filter(|key| predicate(key.pointer.address))
            .collect()
    }

    fn remove_keys(&mut self, keys: &[ForestPtrCacheKey]) {
        for key in keys {
            if let Some((stamp, removed_children)) = self.entries.remove(key) {
                let removed_lru = self.lru.remove(&stamp);
                assert_eq!(removed_lru, Some(*key));
                self.total_bytes = self
                    .total_bytes
                    .checked_sub(Self::entry_bytes(&removed_children))
                    .expect("ptr cache bytes do not underflow");
            }
        }
        assert_eq!(self.entries.len(), self.lru.len());
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        self.entries.len()
    }
}

#[derive(Debug, Default)]
struct ChunkCacheTier {
    entries: std::collections::HashMap<(u8, u64), (u64, std::sync::Arc<CompactHashChunk>)>,
    lru: std::collections::BTreeMap<u64, (u8, u64)>,
    total_bytes: usize,
}

impl ChunkCacheTier {
    #[cfg(test)]
    fn contains(&self, key: (u8, u64)) -> bool {
        self.entries.contains_key(&key)
    }

    fn get(
        &mut self,
        key: (u8, u64),
        next_stamp: &mut u64,
    ) -> Option<std::sync::Arc<CompactHashChunk>> {
        let (stamp, chunk) = self.entries.get_mut(&key)?;
        let old_stamp = *stamp;
        let removed = self.lru.remove(&old_stamp);
        assert_eq!(removed, Some(key));
        *next_stamp = next_stamp.checked_add(1).expect("stamp fits in u64");
        *stamp = *next_stamp;
        self.lru.insert(*next_stamp, key);
        Some(std::sync::Arc::clone(chunk))
    }

    fn remove(&mut self, key: (u8, u64)) -> Option<std::sync::Arc<CompactHashChunk>> {
        let (stamp, chunk) = self.entries.remove(&key)?;
        let removed = self.lru.remove(&stamp);
        assert_eq!(removed, Some(key));
        self.total_bytes = self
            .total_bytes
            .checked_sub(chunk.byte_size())
            .expect("tier bytes do not underflow");
        assert_eq!(self.entries.len(), self.lru.len());
        Some(chunk)
    }

    fn evict_oldest(&mut self) -> Option<((u8, u64), std::sync::Arc<CompactHashChunk>)> {
        let (_, key) = self.lru.pop_first()?;
        let (_, chunk) = self.entries.remove(&key).expect("lru matches entries");
        self.total_bytes = self
            .total_bytes
            .checked_sub(chunk.byte_size())
            .expect("tier bytes do not underflow");
        assert_eq!(self.entries.len(), self.lru.len());
        Some((key, chunk))
    }

    fn insert(
        &mut self,
        key: (u8, u64),
        chunk: std::sync::Arc<CompactHashChunk>,
        next_stamp: &mut u64,
    ) {
        let _ = self.remove(key);
        *next_stamp = next_stamp.checked_add(1).expect("stamp fits in u64");
        let stamp = *next_stamp;
        self.total_bytes = self
            .total_bytes
            .checked_add(chunk.byte_size())
            .expect("tier bytes fit in usize");
        self.entries.insert(key, (stamp, chunk));
        self.lru.insert(stamp, key);
        assert_eq!(self.entries.len(), self.lru.len());
    }

    fn remove_matching(&mut self, predicate: impl Fn((u8, u64)) -> bool) {
        let keys: Vec<(u8, u64)> = self
            .entries
            .keys()
            .copied()
            .filter(|&k| predicate(k))
            .collect();
        for key in keys {
            let _ = self.remove(key);
        }
    }
}

fn compute_upper_min_row(num_leaves: u64, slots_per_chunk: usize, upper_bytes_max: usize) -> u8 {
    assert!(num_leaves <= LEAVES_MAX);
    assert!((1..=FOREST_SLOTS_PER_CHUNK_MAX).contains(&slots_per_chunk));
    let row_count = row_count_for_leaves(num_leaves);
    if row_count == 0 {
        return 0;
    }
    let chunk_est_bytes = CompactHashChunk::estimated_bytes(slots_per_chunk);
    let max_chunks = usize_to_u64(upper_bytes_max / chunk_est_bytes.max(1));
    let spc_u64 = usize_to_u64(slots_per_chunk);
    let mut accumulated: u64 = 0;
    let mut upper_min = row_count;
    for row in (0..row_count).rev() {
        let row_len = num_leaves >> row;
        let row_chunks = row_len.div_ceil(spc_u64);
        if accumulated.saturating_add(row_chunks) <= max_chunks {
            accumulated = accumulated.saturating_add(row_chunks);
            upper_min = row;
        } else {
            break;
        }
    }
    assert!(upper_min <= row_count);
    upper_min
}

#[derive(Debug)]
struct ForestChunkCache {
    bytes_max: usize,
    upper_bytes_max: usize,
    upper_min_row: u8,
    next_stamp: u64,
    upper: ChunkCacheTier,
    lower: ChunkCacheTier,
}

impl ForestChunkCache {
    fn new(
        num_leaves: u64,
        slots_per_chunk: usize,
        bytes_max: usize,
        upper_bytes_max: usize,
    ) -> Self {
        assert!(bytes_max >= 1);
        assert!(bytes_max <= usize::MAX / 2);
        assert!(upper_bytes_max <= bytes_max);
        let upper_min_row = compute_upper_min_row(num_leaves, slots_per_chunk, upper_bytes_max);
        Self {
            bytes_max,
            upper_bytes_max,
            upper_min_row,
            next_stamp: 0,
            upper: ChunkCacheTier::default(),
            lower: ChunkCacheTier::default(),
        }
    }

    fn default_for(num_leaves: u64, slots_per_chunk: usize) -> Self {
        Self::new(
            num_leaves,
            slots_per_chunk,
            FOREST_CHUNK_CACHE_BYTES_MAX,
            FOREST_CHUNK_CACHE_UPPER_BYTES_MAX,
        )
    }

    fn total_bytes(&self) -> usize {
        self.upper.total_bytes + self.lower.total_bytes
    }

    #[cfg(test)]
    fn contains(&self, row: u8, chunk_index: u64) -> bool {
        let key = (row, chunk_index);
        self.upper.contains(key) || self.lower.contains(key)
    }

    fn get(&mut self, row: u8, chunk_index: u64) -> Option<std::sync::Arc<CompactHashChunk>> {
        let key = (row, chunk_index);
        if let Some(chunk) = self.upper.get(key, &mut self.next_stamp) {
            return Some(chunk);
        }
        self.lower.get(key, &mut self.next_stamp)
    }

    fn insert(&mut self, row: u8, chunk_index: u64, chunk: std::sync::Arc<CompactHashChunk>) {
        let key = (row, chunk_index);
        let chunk_bytes = chunk.byte_size();
        let _ = self.upper.remove(key);
        let _ = self.lower.remove(key);
        if chunk_bytes > self.bytes_max {
            return;
        }
        let is_upper = row >= self.upper_min_row && chunk_bytes <= self.upper_bytes_max;
        if is_upper {
            while self.upper.total_bytes + chunk_bytes > self.upper_bytes_max {
                let evicted = self.upper.evict_oldest();
                assert!(evicted.is_some());
            }
            while self.total_bytes() + chunk_bytes > self.bytes_max {
                if self.lower.evict_oldest().is_none() {
                    let evicted = self.upper.evict_oldest();
                    assert!(evicted.is_some());
                }
            }
            self.upper.insert(key, chunk, &mut self.next_stamp);
        } else {
            let lower_budget = self.bytes_max.saturating_sub(self.upper.total_bytes);
            if chunk_bytes > lower_budget {
                return;
            }
            while self.total_bytes() + chunk_bytes > self.bytes_max {
                let evicted = self.lower.evict_oldest();
                assert!(evicted.is_some());
            }
            self.lower.insert(key, chunk, &mut self.next_stamp);
        }
        assert!(self.upper.total_bytes <= self.upper_bytes_max);
        assert!(self.total_bytes() <= self.bytes_max);
    }

    fn rebalance_for_num_leaves(&mut self, num_leaves: u64, slots_per_chunk: usize) {
        let new_upper_min =
            compute_upper_min_row(num_leaves, slots_per_chunk, self.upper_bytes_max);
        let old_upper_min = self.upper_min_row;
        self.upper_min_row = new_upper_min;
        if new_upper_min > old_upper_min {
            let demote: Vec<(u8, u64)> = self
                .upper
                .lru
                .values()
                .copied()
                .filter(|&(row, _)| row < new_upper_min)
                .collect();
            for key in demote {
                if let Some(chunk) = self.upper.remove(key) {
                    self.insert(key.0, key.1, chunk);
                }
            }
        } else if new_upper_min < old_upper_min {
            let promote: Vec<(u8, u64)> = self
                .lower
                .lru
                .values()
                .copied()
                .filter(|&(row, _)| row >= new_upper_min)
                .collect();
            for key in promote {
                if let Some(chunk) = self.lower.remove(key) {
                    self.insert(key.0, key.1, chunk);
                }
            }
        }
        assert!(self.upper.total_bytes <= self.upper_bytes_max);
        assert!(self.total_bytes() <= self.bytes_max);
    }

    fn truncate_row(&mut self, row: u8, new_chunks: u64) {
        self.upper
            .remove_matching(|(r, c)| r == row && c >= new_chunks);
        self.lower
            .remove_matching(|(r, c)| r == row && c >= new_chunks);
    }

    fn reset_for_num_leaves(&mut self, num_leaves: u64, slots_per_chunk: usize) {
        self.upper = ChunkCacheTier::default();
        self.lower = ChunkCacheTier::default();
        self.upper_min_row =
            compute_upper_min_row(num_leaves, slots_per_chunk, self.upper_bytes_max);
    }

    fn evict_to_bytes(&mut self, max_bytes: usize) {
        while self.total_bytes() > max_bytes {
            if self.lower.evict_oldest().is_none() {
                let evicted = self.upper.evict_oldest();
                assert!(evicted.is_some());
            }
        }
        assert!(self.total_bytes() <= max_bytes);
        assert!(self.upper.total_bytes <= self.upper_bytes_max);
    }
}

fn grid_read_worker_count(block_count: usize) -> usize {
    if block_count < GRID_FOREST_READ_PARALLEL_MIN {
        return 1;
    }
    std::thread::available_parallelism()
        .map_or(1, std::num::NonZeroUsize::get)
        .clamp(1, GRID_FOREST_READ_WORKERS_MAX)
}

fn read_grid_blocks_parallel<S: crate::storage::Storage>(
    grid: &crate::grid::Grid<S>,
    pointers: &[crate::grid::BlockPointer],
    kind: crate::grid::UserBlockKind,
    scratch: &mut crate::grid::RunScratch,
) -> Result<Vec<Vec<u8>>, GridForestError> {
    if pointers.is_empty() {
        return Ok(Vec::new());
    }
    let reads: Vec<crate::grid::BlockRead> = pointers
        .iter()
        .map(|&pointer| crate::grid::BlockRead { pointer, kind })
        .collect();
    let workers = grid_read_worker_count(reads.len());
    let results = crate::grid::read_blocks_coalesced(grid, &reads, scratch, workers);
    assert_eq!(results.len(), pointers.len());
    let mut payloads = Vec::with_capacity(results.len());
    for res in results {
        payloads.push(res?);
    }
    assert_eq!(payloads.len(), pointers.len());
    Ok(payloads)
}

#[derive(Clone, Copy)]
struct ForestPtrNodeSpec {
    ptr: crate::grid::BlockPointer,
    height: u8,
    row: u8,
    node_index: u64,
    expected_children: usize,
}

fn read_forest_ptr_cached<S: crate::storage::Storage>(
    grid: &crate::grid::Grid<S>,
    spec: ForestPtrNodeSpec,
    ptr_cache: &std::cell::RefCell<ForestPtrCache>,
    #[cfg(test)] is_cow: bool,
) -> Result<ForestPtrChildren, GridForestError> {
    if let Some(children) =
        ptr_cache
            .borrow_mut()
            .get(spec.ptr, spec.height, spec.row, spec.node_index)
    {
        return Ok(children);
    }
    #[cfg(test)]
    record_grid_read(|s| {
        if is_cow {
            s.forest_cow_ptr_blocks += 1;
        } else {
            s.forest_ptr_blocks += 1;
        }
    });
    let payload = grid.read_block(spec.ptr, crate::grid::UserBlockKind::Forest)?;
    let decoded = decode_pointer_node(
        &payload,
        FOREST_PTR_NODE_MAGIC,
        spec.height,
        spec.row,
        spec.node_index,
        spec.expected_children,
    )?;
    let children: ForestPtrChildren = std::sync::Arc::from(decoded);
    let key = ForestPtrCache::key(spec.ptr, spec.height, spec.row, spec.node_index);
    ptr_cache
        .borrow_mut()
        .insert(key, std::sync::Arc::clone(&children));
    Ok(children)
}

#[derive(Clone, Copy)]
struct ForestChunkLookup {
    row_root: crate::grid::BlockPointer,
    tree_height: u8,
    row: u8,
    chunk_index: u64,
    total_chunks: u64,
    config: GridForestConfig,
}

fn resolve_forest_chunk_ptr_with_root<S: crate::storage::Storage>(
    grid: &crate::grid::Grid<S>,
    lookup: ForestChunkLookup,
    ptr_cache: &std::cell::RefCell<ForestPtrCache>,
    #[cfg(test)] is_cow: bool,
) -> Result<crate::grid::BlockPointer, GridForestError> {
    assert!(lookup.chunk_index < lookup.total_chunks);
    let fanout_u128 = u128::from(usize_to_u64(lookup.config.ptr_fanout));
    let mut current_ptr = lookup.row_root;
    let mut node_index: u64 = 0;
    for level in (1..=lookup.tree_height).rev() {
        let child_span = fanout_pow(lookup.config.ptr_fanout, level - 1);
        let expected_children = child_count_for_node(
            level,
            node_index,
            lookup.total_chunks,
            lookup.config.ptr_fanout,
        );
        let children = read_forest_ptr_cached(
            grid,
            ForestPtrNodeSpec {
                ptr: current_ptr,
                height: level,
                row: lookup.row,
                node_index,
                expected_children,
            },
            ptr_cache,
            #[cfg(test)]
            is_cow,
        )?;
        let node_start = u128::from(node_index)
            .saturating_mul(fanout_u128)
            .saturating_mul(child_span);
        let child_idx_u128 = (u128::from(lookup.chunk_index) - node_start) / child_span;
        let Ok(child_idx) = usize::try_from(child_idx_u128) else {
            return Err(GridForestError::Corrupt(
                GridForestCorruptReason::PointerNode,
            ));
        };
        let Some(&next_ptr) = children.get(child_idx) else {
            return Err(GridForestError::Corrupt(
                GridForestCorruptReason::PointerNode,
            ));
        };
        current_ptr = next_ptr;
        node_index = node_index * usize_to_u64(lookup.config.ptr_fanout) + usize_to_u64(child_idx);
    }
    Ok(current_ptr)
}

fn read_forest_chunk<S: crate::storage::Storage>(
    grid: &crate::grid::Grid<S>,
    row_root: crate::grid::BlockPointer,
    row: u8,
    chunk_index: u64,
    row_len: u64,
    config: GridForestConfig,
    ptr_cache: &std::cell::RefCell<ForestPtrCache>,
) -> Result<CompactHashChunk, GridForestError> {
    let spc_u64 = usize_to_u64(config.slots_per_chunk);
    let total_chunks = row_len.div_ceil(spc_u64);
    assert!(chunk_index < total_chunks);
    let tree_height = tree_height_for_leaves(total_chunks, config.ptr_fanout);
    let chunk_ptr = resolve_forest_chunk_ptr_with_root(
        grid,
        ForestChunkLookup {
            row_root,
            tree_height,
            row,
            chunk_index,
            total_chunks,
            config,
        },
        ptr_cache,
        #[cfg(test)]
        false,
    )?;
    let expected_slots = chunk_slot_count(chunk_index, row_len, config.slots_per_chunk);
    #[cfg(test)]
    record_grid_read(|s| s.forest_chunk_blocks += 1);
    let chunk_payload = grid.read_block(chunk_ptr, crate::grid::UserBlockKind::Forest)?;
    decode_compact_hash_chunk(&chunk_payload, row, chunk_index, expected_slots)
}

#[derive(Clone, Copy)]
struct ForestTreeSpec {
    row: u8,
    total_chunks: u64,
    config: GridForestConfig,
}

#[cfg(test)]
fn collect_forest_subtree_pointers<S: crate::storage::Storage>(
    grid: &crate::grid::Grid<S>,
    ptr: crate::grid::BlockPointer,
    height: u8,
    node_index: u64,
    spec: ForestTreeSpec,
    ptr_cache: Option<&std::cell::RefCell<ForestPtrCache>>,
    out: &mut Vec<crate::grid::BlockPointer>,
) -> Result<(), GridForestError> {
    out.push(ptr);
    if height == 0 {
        return Ok(());
    }
    let expected_children = child_count_for_node(
        height,
        node_index,
        spec.total_chunks,
        spec.config.ptr_fanout,
    );
    let children: ForestPtrChildren = if let Some(cache) = ptr_cache {
        read_forest_ptr_cached(
            grid,
            ForestPtrNodeSpec {
                ptr,
                height,
                row: spec.row,
                node_index,
                expected_children,
            },
            cache,
            #[cfg(test)]
            true,
        )?
    } else {
        #[cfg(test)]
        record_grid_read(|s| s.forest_cow_ptr_blocks += 1);
        let payload = grid.read_block(ptr, crate::grid::UserBlockKind::Forest)?;
        std::sync::Arc::from(decode_pointer_node(
            &payload,
            FOREST_PTR_NODE_MAGIC,
            height,
            spec.row,
            node_index,
            expected_children,
        )?)
    };
    let fanout_u64 = usize_to_u64(spec.config.ptr_fanout);
    for (idx, &child) in children.iter().enumerate() {
        let child_node_index = node_index * fanout_u64 + usize_to_u64(idx);
        collect_forest_subtree_pointers(
            grid,
            child,
            height - 1,
            child_node_index,
            spec,
            ptr_cache,
            out,
        )?;
    }
    Ok(())
}

fn release_grid_block<S: crate::storage::Storage>(
    grid: &mut crate::grid::Grid<S>,
    address: crate::grid::BlockAddress,
    reason: GridForestCorruptReason,
) -> Result<(), GridForestError> {
    if !grid.free_set().is_allocated(address) {
        return Err(GridForestError::Corrupt(reason));
    }
    grid.release_block(address);
    Ok(())
}

fn read_forest_ptr_for_release<S: crate::storage::Storage>(
    grid: &crate::grid::Grid<S>,
    spec: ForestPtrNodeSpec,
    ptr_cache: &std::cell::RefCell<ForestPtrCache>,
) -> Result<ForestPtrChildren, GridForestError> {
    if let Some(children) =
        ptr_cache
            .borrow_mut()
            .get(spec.ptr, spec.height, spec.row, spec.node_index)
    {
        return Ok(children);
    }
    #[cfg(test)]
    record_grid_read(|s| s.forest_cow_ptr_blocks += 1);
    let payload = grid.read_block(spec.ptr, crate::grid::UserBlockKind::Forest)?;
    let decoded = decode_pointer_node(
        &payload,
        FOREST_PTR_NODE_MAGIC,
        spec.height,
        spec.row,
        spec.node_index,
        spec.expected_children,
    )?;
    Ok(std::sync::Arc::from(decoded))
}

struct ForestReleaseFrame {
    height: u8,
    node_index: u64,
    children: ForestPtrChildren,
    next_idx: usize,
}

fn release_forest_subtree<S: crate::storage::Storage>(
    grid: &mut crate::grid::Grid<S>,
    ptr: crate::grid::BlockPointer,
    height: u8,
    node_index: u64,
    spec: ForestTreeSpec,
    ptr_cache: &std::cell::RefCell<ForestPtrCache>,
) -> Result<(), GridForestError> {
    assert!(height <= PTR_TREE_HEIGHT_MAX);
    if height == 0 {
        return release_grid_block(grid, ptr.address, GridForestCorruptReason::HashChunk);
    }
    let expected_children = child_count_for_node(
        height,
        node_index,
        spec.total_chunks,
        spec.config.ptr_fanout,
    );
    let children = read_forest_ptr_for_release(
        grid,
        ForestPtrNodeSpec {
            ptr,
            height,
            row: spec.row,
            node_index,
            expected_children,
        },
        ptr_cache,
    )?;
    release_grid_block(grid, ptr.address, GridForestCorruptReason::PointerNode)?;
    let fanout_u64 = usize_to_u64(spec.config.ptr_fanout);
    let mut stack = Vec::with_capacity(usize::from(height));
    stack.push(ForestReleaseFrame {
        height,
        node_index,
        children,
        next_idx: 0,
    });
    while let Some(top) = stack.last_mut() {
        if top.next_idx >= top.children.len() {
            stack.pop();
            continue;
        }
        let child_idx = top.next_idx;
        let child = top.children[child_idx];
        let child_height = top.height - 1;
        let child_node_index = top.node_index * fanout_u64 + usize_to_u64(child_idx);
        top.next_idx += 1;
        if child_height == 0 {
            release_grid_block(grid, child.address, GridForestCorruptReason::HashChunk)?;
        } else {
            let child_expected = child_count_for_node(
                child_height,
                child_node_index,
                spec.total_chunks,
                spec.config.ptr_fanout,
            );
            let child_children = read_forest_ptr_for_release(
                grid,
                ForestPtrNodeSpec {
                    ptr: child,
                    height: child_height,
                    row: spec.row,
                    node_index: child_node_index,
                    expected_children: child_expected,
                },
                ptr_cache,
            )?;
            release_grid_block(grid, child.address, GridForestCorruptReason::PointerNode)?;
            assert!(stack.len() < usize::from(PTR_TREE_HEIGHT_MAX));
            stack.push(ForestReleaseFrame {
                height: child_height,
                node_index: child_node_index,
                children: child_children,
                next_idx: 0,
            });
        }
    }
    Ok(())
}

struct ForestRowUpdateCtx<'a> {
    row: u8,
    old_chunks: u64,
    new_chunks: u64,
    config: GridForestConfig,
    touched_chunks: &'a std::collections::BTreeSet<u64>,
    new_chunk_ptrs: &'a std::collections::BTreeMap<u64, crate::grid::BlockPointer>,
    ptr_cache: &'a std::cell::RefCell<ForestPtrCache>,
}

fn has_touched_in_range(touched: &std::collections::BTreeSet<u64>, start: u128, end: u128) -> bool {
    let Ok(start_u64) = u64::try_from(start) else {
        return false;
    };
    let upper = match u64::try_from(end) {
        Ok(end_u64) => std::ops::Bound::Excluded(end_u64),
        Err(_) => std::ops::Bound::Unbounded,
    };
    touched
        .range((std::ops::Bound::Included(start_u64), upper))
        .next()
        .is_some()
}

fn update_forest_subtree<S: crate::storage::Storage>(
    grid: &mut crate::grid::Grid<S>,
    old_ptr: Option<crate::grid::BlockPointer>,
    old_subtree_height: u8,
    cur_height: u8,
    node_index: u64,
    ctx: &ForestRowUpdateCtx<'_>,
) -> Result<crate::grid::BlockPointer, GridForestError> {
    if cur_height == 0 {
        let chunk_index = node_index;
        if let Some(&new_ptr) = ctx.new_chunk_ptrs.get(&chunk_index) {
            return Ok(new_ptr);
        }
        let existing = old_ptr.expect("untouched chunk has existing pointer");
        return Ok(existing);
    }

    let fanout_u128 = u128::from(usize_to_u64(ctx.config.ptr_fanout));
    let child_span = fanout_pow(ctx.config.ptr_fanout, cur_height - 1);
    let start_chunk = u128::from(node_index)
        .saturating_mul(fanout_u128)
        .saturating_mul(child_span);
    let end_chunk = start_chunk.saturating_add(fanout_u128.saturating_mul(child_span));

    let needs_truncation =
        ctx.old_chunks > ctx.new_chunks && end_chunk > u128::from(ctx.new_chunks);
    if cur_height <= old_subtree_height
        && !needs_truncation
        && !has_touched_in_range(ctx.touched_chunks, start_chunk, end_chunk)
        && let Some(existing) = old_ptr
    {
        return Ok(existing);
    }

    let old_children: ForestPtrChildren = match old_ptr {
        Some(existing) if cur_height > old_subtree_height => std::sync::Arc::from(vec![existing]),
        Some(existing) => {
            let expected_old_children = child_count_for_node(
                cur_height,
                node_index,
                ctx.old_chunks,
                ctx.config.ptr_fanout,
            );
            let decoded = read_forest_ptr_cached(
                grid,
                ForestPtrNodeSpec {
                    ptr: existing,
                    height: cur_height,
                    row: ctx.row,
                    node_index,
                    expected_children: expected_old_children,
                },
                ctx.ptr_cache,
                #[cfg(test)]
                true,
            )?;
            grid.release_block(existing.address);
            decoded
        }
        None => std::sync::Arc::from(Vec::new()),
    };

    let new_child_count = child_count_for_node(
        cur_height,
        node_index,
        ctx.new_chunks,
        ctx.config.ptr_fanout,
    );
    let fanout_u64 = usize_to_u64(ctx.config.ptr_fanout);
    let child_old_height = old_subtree_height.min(cur_height - 1);

    for (idx, &dropped_ptr) in old_children.iter().enumerate().skip(new_child_count) {
        let child_node_index = node_index * fanout_u64 + usize_to_u64(idx);
        release_forest_subtree(
            grid,
            dropped_ptr,
            child_old_height,
            child_node_index,
            ForestTreeSpec {
                row: ctx.row,
                total_chunks: ctx.old_chunks,
                config: ctx.config,
            },
            ctx.ptr_cache,
        )?;
    }

    let mut new_children = Vec::with_capacity(new_child_count);
    for idx in 0..new_child_count {
        let child_old_ptr = old_children.get(idx).copied();
        let child_node_index = node_index * fanout_u64 + usize_to_u64(idx);
        let child_ptr = update_forest_subtree(
            grid,
            child_old_ptr,
            child_old_height,
            cur_height - 1,
            child_node_index,
            ctx,
        )?;
        new_children.push(child_ptr);
    }
    let encoded = encode_pointer_node(
        FOREST_PTR_NODE_MAGIC,
        cur_height,
        ctx.row,
        node_index,
        &new_children,
    )?;
    let new_ptr = grid.write_block(crate::grid::UserBlockKind::Forest, &encoded)?;
    let key = ForestPtrCache::key(new_ptr, cur_height, ctx.row, node_index);
    ctx.ptr_cache
        .borrow_mut()
        .insert(key, std::sync::Arc::from(new_children));
    Ok(new_ptr)
}

#[derive(Clone, Copy)]
struct ForestRowResize {
    row: u8,
    old_len: u64,
    new_len: u64,
    config: GridForestConfig,
}

struct ForestRowCacheCtx<'a> {
    ptr_cache: &'a std::cell::RefCell<ForestPtrCache>,
    chunk_cache: &'a std::cell::RefCell<ForestChunkCache>,
    read_scratch: &'a mut crate::grid::RunScratch,
    new_upper_min_row: u8,
}

fn update_forest_row<S: crate::storage::Storage>(
    grid: &mut crate::grid::Grid<S>,
    old_root: Option<crate::grid::BlockPointer>,
    resize: ForestRowResize,
    dirty_slots: &std::collections::BTreeMap<(u8, u64), Option<Hash>>,
    caches: &mut ForestRowCacheCtx<'_>,
) -> Result<Option<crate::grid::BlockPointer>, GridForestError> {
    let ForestRowResize {
        row,
        old_len,
        new_len,
        config,
    } = resize;
    let spc_u64 = usize_to_u64(config.slots_per_chunk);
    let old_chunks = if old_len == 0 {
        0
    } else {
        old_len.div_ceil(spc_u64)
    };
    if new_len == 0 {
        if let Some(root) = old_root {
            let old_height = tree_height_for_leaves(old_chunks, config.ptr_fanout);
            release_forest_subtree(
                grid,
                root,
                old_height,
                0,
                ForestTreeSpec {
                    row,
                    total_chunks: old_chunks,
                    config,
                },
                caches.ptr_cache,
            )?;
        }
        return Ok(None);
    }

    let new_chunks = new_len.div_ceil(spc_u64);
    let new_height = tree_height_for_leaves(new_chunks, config.ptr_fanout);

    let mut dirty_by_chunk: std::collections::BTreeMap<u64, Vec<(usize, Option<Hash>)>> =
        std::collections::BTreeMap::new();
    let mut touched_chunks: std::collections::BTreeSet<u64> = std::collections::BTreeSet::new();
    for (&(_, col), &val) in dirty_slots.range((row, 0)..=(row, u64::MAX)) {
        assert!(col < new_len);
        let chunk_index = col / spc_u64;
        let slot_idx =
            usize::try_from(col % spc_u64).expect("slot index within chunk fits in usize");
        dirty_by_chunk
            .entry(chunk_index)
            .or_default()
            .push((slot_idx, val));
        touched_chunks.insert(chunk_index);
    }

    if old_len != new_len {
        let first_resized = old_len.min(new_len) / spc_u64;
        for chunk_idx in first_resized..new_chunks {
            touched_chunks.insert(chunk_idx);
        }
    }

    let mut cur_root = old_root;
    let mut cur_height = if old_chunks == 0 {
        0
    } else {
        tree_height_for_leaves(old_chunks, config.ptr_fanout)
    };
    let mut effective_old_len = old_len;
    let mut effective_old_chunks = old_chunks;

    if let Some(mut root) = cur_root {
        while cur_height > new_height {
            let expected_children =
                child_count_for_node(cur_height, 0, effective_old_chunks, config.ptr_fanout);
            let children = read_forest_ptr_cached(
                grid,
                ForestPtrNodeSpec {
                    ptr: root,
                    height: cur_height,
                    row,
                    node_index: 0,
                    expected_children,
                },
                caches.ptr_cache,
                #[cfg(test)]
                true,
            )?;
            grid.release_block(root.address);
            for (idx, &dropped_ptr) in children.iter().enumerate().skip(1) {
                release_forest_subtree(
                    grid,
                    dropped_ptr,
                    cur_height - 1,
                    usize_to_u64(idx),
                    ForestTreeSpec {
                        row,
                        total_chunks: effective_old_chunks,
                        config,
                    },
                    caches.ptr_cache,
                )?;
            }
            let Some(&first_child) = children.first() else {
                return Err(GridForestError::Corrupt(
                    GridForestCorruptReason::PointerNode,
                ));
            };
            root = first_child;
            cur_height -= 1;
            let max_kept_chunks = fanout_pow(config.ptr_fanout, cur_height);
            let capped = u128::from(effective_old_chunks).min(max_kept_chunks);
            effective_old_chunks = u64::try_from(capped).unwrap_or(effective_old_chunks);
            effective_old_len = effective_old_len.min(effective_old_chunks.saturating_mul(spc_u64));
        }
        cur_root = Some(root);
    }

    let mut new_chunk_ptrs: std::collections::BTreeMap<u64, crate::grid::BlockPointer> =
        std::collections::BTreeMap::new();
    let touched_list: Vec<u64> = touched_chunks.iter().copied().collect();
    let mut write_bufs: Vec<Vec<u8>> = Vec::with_capacity(crate::grid::WRITE_BATCH_BLOCKS_MAX);
    let mut write_indices: Vec<u64> = Vec::with_capacity(crate::grid::WRITE_BATCH_BLOCKS_MAX);

    for window in touched_list.chunks(GRID_FOREST_READ_WINDOW_BLOCKS_MAX) {
        let mut window_cached: Vec<Option<std::sync::Arc<CompactHashChunk>>> =
            Vec::with_capacity(window.len());
        let mut window_old_exists: Vec<bool> = Vec::with_capacity(window.len());
        let mut to_read: Vec<(usize, u64, crate::grid::BlockPointer)> = Vec::new();

        for (w_idx, &chunk_index) in window.iter().enumerate() {
            if let Some(root) = cur_root
                && chunk_index < effective_old_chunks
            {
                let old_ptr = resolve_forest_chunk_ptr_with_root(
                    grid,
                    ForestChunkLookup {
                        row_root: root,
                        tree_height: cur_height,
                        row,
                        chunk_index,
                        total_chunks: effective_old_chunks,
                        config,
                    },
                    caches.ptr_cache,
                    #[cfg(test)]
                    true,
                )?;
                grid.release_block(old_ptr.address);
                window_old_exists.push(true);
                let cached = caches.chunk_cache.borrow_mut().get(row, chunk_index);
                if cached.is_none() {
                    to_read.push((w_idx, chunk_index, old_ptr));
                }
                window_cached.push(cached);
            } else {
                window_old_exists.push(false);
                window_cached.push(None);
            }
        }

        let mut fetched: Vec<Option<Vec<u8>>> = vec![None; window.len()];
        if !to_read.is_empty() {
            to_read.sort_unstable_by_key(|&(_, _, ptr)| ptr.address);
            let ptrs: Vec<crate::grid::BlockPointer> =
                to_read.iter().map(|&(_, _, ptr)| ptr).collect();
            #[cfg(test)]
            record_grid_read(|s| s.forest_cow_chunk_blocks += usize_to_u64(ptrs.len()));
            let payloads = read_grid_blocks_parallel(
                grid,
                &ptrs,
                crate::grid::UserBlockKind::Forest,
                caches.read_scratch,
            )?;
            for ((w_idx, _, _), payload) in to_read.into_iter().zip(payloads) {
                fetched[w_idx] = Some(payload);
            }
        }

        for (w_idx, &chunk_index) in window.iter().enumerate() {
            let new_slot_count = chunk_slot_count(chunk_index, new_len, config.slots_per_chunk);
            let was_cached = window_cached[w_idx].is_some();
            let mut slots = if let Some(cached) = window_cached[w_idx].take() {
                let mut decoded = cached.to_slots();
                decoded.resize(new_slot_count, None);
                decoded
            } else if window_old_exists[w_idx] {
                let old_slot_count =
                    chunk_slot_count(chunk_index, effective_old_len, config.slots_per_chunk);
                let payload = fetched[w_idx].take().expect("missing chunk was prefetched");
                let mut decoded = decode_hash_chunk(&payload, row, chunk_index, old_slot_count)?;
                decoded.resize(new_slot_count, None);
                decoded
            } else {
                vec![None; new_slot_count]
            };

            if let Some(updates) = dirty_by_chunk.get(&chunk_index) {
                for &(slot_idx, value) in updates {
                    assert!(slot_idx < slots.len());
                    slots[slot_idx] = value;
                }
            }
            let encoded = encode_hash_chunk(row, chunk_index, &slots)?;
            if row >= caches.new_upper_min_row || was_cached {
                caches.chunk_cache.borrow_mut().insert(
                    row,
                    chunk_index,
                    std::sync::Arc::new(CompactHashChunk::from_slots(&slots)),
                );
            }
            write_bufs.push(encoded);
            write_indices.push(chunk_index);
            if write_bufs.len() == crate::grid::WRITE_BATCH_BLOCKS_MAX {
                let refs: Vec<(crate::grid::UserBlockKind, &[u8])> = write_bufs
                    .iter()
                    .map(|b| (crate::grid::UserBlockKind::Forest, b.as_slice()))
                    .collect();
                let ptrs = grid.write_blocks(&refs)?;
                for (c_idx, ptr) in write_indices.drain(..).zip(ptrs) {
                    new_chunk_ptrs.insert(c_idx, ptr);
                }
                write_bufs.clear();
            }
        }
    }
    if !write_bufs.is_empty() {
        let refs: Vec<(crate::grid::UserBlockKind, &[u8])> = write_bufs
            .iter()
            .map(|b| (crate::grid::UserBlockKind::Forest, b.as_slice()))
            .collect();
        let ptrs = grid.write_blocks(&refs)?;
        for (c_idx, ptr) in write_indices.drain(..).zip(ptrs) {
            new_chunk_ptrs.insert(c_idx, ptr);
        }
        write_bufs.clear();
    }

    let ctx = ForestRowUpdateCtx {
        row,
        old_chunks: effective_old_chunks,
        new_chunks,
        config,
        touched_chunks: &touched_chunks,
        new_chunk_ptrs: &new_chunk_ptrs,
        ptr_cache: caches.ptr_cache,
    };
    let updated_root = update_forest_subtree(grid, cur_root, cur_height, new_height, 0, &ctx)?;
    Ok(Some(updated_root))
}

enum UndoNodeBody<'a> {
    Inline(&'a [u8]),
    Indirect {
        total_len: usize,
        chunk_ptrs: Vec<crate::grid::BlockPointer>,
    },
}

fn decode_undo_node<'a>(
    payload: &'a [u8],
    expected_height: u32,
) -> Result<UndoNodeBody<'a>, GridForestError> {
    let reason = GridForestCorruptReason::UndoBlob;
    let mut input = payload;
    let magic = *take_bytes::<4>(&mut input, reason)?;
    let height = u32::from_le_bytes(*take_bytes::<4>(&mut input, reason)?);
    let total_len = u32_to_usize(u32::from_le_bytes(*take_bytes::<4>(&mut input, reason)?));
    let chunk_count = u32_to_usize(u32::from_le_bytes(*take_bytes::<4>(&mut input, reason)?));
    if height != expected_height {
        return Err(GridForestError::Corrupt(reason));
    }
    if magic == UNDO_INLINE_MAGIC {
        if chunk_count != 0 || total_len > UNDO_BLOB_INLINE_MAX || input.len() != total_len {
            return Err(GridForestError::Corrupt(reason));
        }
        return Ok(UndoNodeBody::Inline(input));
    }
    if magic == UNDO_INDIRECT_ROOT_MAGIC {
        if total_len > UNDO_BLOB_BYTES_MAX {
            return Err(GridForestError::UndoTooLarge {
                size: total_len,
                max: UNDO_BLOB_BYTES_MAX,
            });
        }
        if total_len <= UNDO_BLOB_INLINE_MAX
            || chunk_count != total_len.div_ceil(UNDO_BLOB_CHUNK_MAX)
        {
            return Err(GridForestError::Corrupt(reason));
        }
        let mut chunk_ptrs = Vec::with_capacity(chunk_count);
        for _ in 0..chunk_count {
            chunk_ptrs.push(decode_block_pointer(&mut input, reason)?);
        }
        if !input.is_empty() {
            return Err(GridForestError::Corrupt(reason));
        }
        return Ok(UndoNodeBody::Indirect {
            total_len,
            chunk_ptrs,
        });
    }
    Err(GridForestError::Corrupt(reason))
}

fn write_undo_node<S: crate::storage::Storage>(
    grid: &mut crate::grid::Grid<S>,
    height: u32,
    undo: &ForestUndo,
) -> Result<crate::grid::BlockPointer, GridForestError> {
    let raw = encode_forest_undo(undo)?;
    write_undo_node_raw(grid, height, &raw, UNDO_BLOB_BYTES_MAX)
}

fn encode_undo_node(height: u32, body: &UndoNodeBody<'_>) -> Vec<u8> {
    match body {
        UndoNodeBody::Inline(raw) => {
            assert!(raw.len() <= UNDO_BLOB_INLINE_MAX);
            let total_len_u32 = u32::try_from(raw.len()).expect("inline undo length fits in u32");
            let mut payload = Vec::with_capacity(UNDO_NODE_HEADER_SIZE + raw.len());
            payload.extend_from_slice(&UNDO_INLINE_MAGIC);
            payload.extend_from_slice(&height.to_le_bytes());
            payload.extend_from_slice(&total_len_u32.to_le_bytes());
            payload.extend_from_slice(&0u32.to_le_bytes());
            payload.extend_from_slice(raw);
            assert_eq!(payload.len(), UNDO_NODE_HEADER_SIZE + raw.len());
            payload
        }
        UndoNodeBody::Indirect {
            total_len,
            chunk_ptrs,
        } => {
            assert!(*total_len > UNDO_BLOB_INLINE_MAX);
            assert!(*total_len <= UNDO_BLOB_BYTES_MAX);
            assert_eq!(chunk_ptrs.len(), total_len.div_ceil(UNDO_BLOB_CHUNK_MAX));
            let total_len_u32 =
                u32::try_from(*total_len).expect("indirect undo length fits in u32");
            let chunk_count_u32 =
                u32::try_from(chunk_ptrs.len()).expect("indirect undo chunks fit in u32");
            let mut payload = Vec::with_capacity(
                UNDO_NODE_HEADER_SIZE + chunk_ptrs.len() * GRID_BLOCK_POINTER_SIZE,
            );
            payload.extend_from_slice(&UNDO_INDIRECT_ROOT_MAGIC);
            payload.extend_from_slice(&height.to_le_bytes());
            payload.extend_from_slice(&total_len_u32.to_le_bytes());
            payload.extend_from_slice(&chunk_count_u32.to_le_bytes());
            for &ptr in chunk_ptrs {
                encode_block_pointer(&mut payload, ptr);
            }
            assert_eq!(
                payload.len(),
                UNDO_NODE_HEADER_SIZE + chunk_ptrs.len() * GRID_BLOCK_POINTER_SIZE
            );
            payload
        }
    }
}

fn write_undo_node_raw<S: crate::storage::Storage>(
    grid: &mut crate::grid::Grid<S>,
    height: u32,
    raw: &[u8],
    max_bytes: usize,
) -> Result<crate::grid::BlockPointer, GridForestError> {
    assert!(max_bytes <= UNDO_BLOB_BYTES_MAX);
    if raw.len() > max_bytes {
        return Err(GridForestError::UndoTooLarge {
            size: raw.len(),
            max: max_bytes,
        });
    }
    if raw.len() <= UNDO_BLOB_INLINE_MAX {
        let payload = encode_undo_node(height, &UndoNodeBody::Inline(raw));
        let ptr = grid.write_block(crate::grid::UserBlockKind::TableData, &payload)?;
        return Ok(ptr);
    }

    let chunk_count = raw.len().div_ceil(UNDO_BLOB_CHUNK_MAX);
    let mut chunk_ptrs = Vec::with_capacity(chunk_count);
    for (idx, slice) in raw.chunks(UNDO_BLOB_CHUNK_MAX).enumerate() {
        let Ok(idx_u32) = u32::try_from(idx) else {
            return Err(GridForestError::Corrupt(GridForestCorruptReason::UndoBlob));
        };
        let Ok(slice_len_u32) = u32::try_from(slice.len()) else {
            return Err(GridForestError::Corrupt(GridForestCorruptReason::UndoBlob));
        };
        let mut chunk_payload = Vec::with_capacity(UNDO_CHUNK_HEADER_SIZE + slice.len());
        chunk_payload.extend_from_slice(&UNDO_INDIRECT_CHUNK_MAGIC);
        chunk_payload.extend_from_slice(&height.to_le_bytes());
        chunk_payload.extend_from_slice(&idx_u32.to_le_bytes());
        chunk_payload.extend_from_slice(&slice_len_u32.to_le_bytes());
        chunk_payload.extend_from_slice(slice);
        let ptr = grid.write_block(crate::grid::UserBlockKind::TableData, &chunk_payload)?;
        chunk_ptrs.push(ptr);
    }
    let root_payload = encode_undo_node(
        height,
        &UndoNodeBody::Indirect {
            total_len: raw.len(),
            chunk_ptrs,
        },
    );
    let root_ptr = grid.write_block(crate::grid::UserBlockKind::TableData, &root_payload)?;
    Ok(root_ptr)
}

fn read_undo_node<S: crate::storage::Storage>(
    grid: &crate::grid::Grid<S>,
    ptr: crate::grid::BlockPointer,
    expected_height: u32,
) -> Result<ForestUndo, GridForestError> {
    let reason = GridForestCorruptReason::UndoBlob;
    #[cfg(test)]
    record_grid_read(|s| s.undo_blocks += 1);
    let payload = grid.read_block(ptr, crate::grid::UserBlockKind::TableData)?;
    let body = decode_undo_node(&payload, expected_height)?;
    match body {
        UndoNodeBody::Inline(bytes) => decode_forest_undo(bytes),
        UndoNodeBody::Indirect {
            total_len,
            chunk_ptrs,
        } => {
            let mut assembled = Vec::with_capacity(total_len);
            for (idx, &chunk_ptr) in chunk_ptrs.iter().enumerate() {
                #[cfg(test)]
                record_grid_read(|s| s.undo_blocks += 1);
                let chunk_bytes =
                    grid.read_block(chunk_ptr, crate::grid::UserBlockKind::TableData)?;
                let mut chunk_in = chunk_bytes.as_slice();
                if *take_bytes::<4>(&mut chunk_in, reason)? != UNDO_INDIRECT_CHUNK_MAGIC {
                    return Err(GridForestError::Corrupt(reason));
                }
                let c_height = u32::from_le_bytes(*take_bytes::<4>(&mut chunk_in, reason)?);
                let c_index =
                    u32_to_usize(u32::from_le_bytes(*take_bytes::<4>(&mut chunk_in, reason)?));
                let c_len =
                    u32_to_usize(u32::from_le_bytes(*take_bytes::<4>(&mut chunk_in, reason)?));
                let expected_c_len =
                    (total_len - idx * UNDO_BLOB_CHUNK_MAX).min(UNDO_BLOB_CHUNK_MAX);
                if c_height != expected_height
                    || c_index != idx
                    || c_len != expected_c_len
                    || chunk_in.len() != c_len
                {
                    return Err(GridForestError::Corrupt(reason));
                }
                assembled.extend_from_slice(chunk_in);
            }
            decode_forest_undo(&assembled)
        }
    }
}

fn collect_undo_node_pointers<S: crate::storage::Storage>(
    grid: &crate::grid::Grid<S>,
    ptr: crate::grid::BlockPointer,
    expected_height: u32,
    out: &mut Vec<crate::grid::BlockPointer>,
) -> Result<(), GridForestError> {
    out.push(ptr);
    #[cfg(test)]
    record_grid_read(|s| s.undo_blocks += 1);
    let payload = grid.read_block(ptr, crate::grid::UserBlockKind::TableData)?;
    let body = decode_undo_node(&payload, expected_height)?;
    if let UndoNodeBody::Indirect { chunk_ptrs, .. } = body {
        out.extend(chunk_ptrs);
    }
    Ok(())
}

fn undo_oldest_height(tip_height: Option<u32>, undo_count: usize) -> Result<u64, GridForestError> {
    assert!(undo_count <= UNDO_HISTORY_MAX);
    let count_u64 = usize_to_u64(undo_count);
    if count_u64 == 0 {
        return Ok(0);
    }
    let Some(tip) = tip_height else {
        return Err(GridForestError::Corrupt(
            GridForestCorruptReason::InvariantViolation,
        ));
    };
    let tip_plus_one = u64::from(tip) + 1;
    if count_u64 > tip_plus_one {
        return Err(GridForestError::Corrupt(
            GridForestCorruptReason::InvariantViolation,
        ));
    }
    let oldest = tip_plus_one - count_u64;
    assert!(oldest <= u64::from(tip));
    Ok(oldest)
}

struct UndoStackUpdate<'a> {
    committed_tip: Option<u32>,
    committed_ptrs: &'a [crate::grid::BlockPointer],
    retained_start: usize,
    retained_end: usize,
    working_tip: Option<u32>,
    pending_undos: &'a std::collections::VecDeque<ForestUndo>,
}

fn update_undo_stack<S: crate::storage::Storage>(
    grid: &mut crate::grid::Grid<S>,
    update: UndoStackUpdate<'_>,
) -> Result<Vec<crate::grid::BlockPointer>, GridForestError> {
    assert!(update.retained_start <= update.retained_end);
    assert!(update.retained_end <= update.committed_ptrs.len());
    assert!(update.committed_ptrs.len() <= UNDO_HISTORY_MAX);
    let committed_oldest = undo_oldest_height(update.committed_tip, update.committed_ptrs.len())?;
    let dropped_indices =
        (0..update.retained_start).chain(update.retained_end..update.committed_ptrs.len());
    for idx in dropped_indices {
        let ptr = update.committed_ptrs[idx];
        let Ok(h_u32) = u32::try_from(committed_oldest + usize_to_u64(idx)) else {
            return Err(GridForestError::Corrupt(GridForestCorruptReason::UndoBlob));
        };
        let mut ptrs = Vec::new();
        collect_undo_node_pointers(grid, ptr, h_u32, &mut ptrs)?;
        for p in ptrs {
            grid.release_block(p.address);
        }
    }
    let retained_len = update.retained_end - update.retained_start;
    let total_len = retained_len + update.pending_undos.len();
    assert!(total_len <= UNDO_HISTORY_MAX);
    let mut next_ptrs = Vec::with_capacity(total_len);
    next_ptrs.extend_from_slice(&update.committed_ptrs[update.retained_start..update.retained_end]);
    if !update.pending_undos.is_empty() {
        let pending_first_h = undo_oldest_height(update.working_tip, update.pending_undos.len())?;
        for (idx, undo) in update.pending_undos.iter().enumerate() {
            let Ok(h_u32) = u32::try_from(pending_first_h + usize_to_u64(idx)) else {
                return Err(GridForestError::HeightOverflow);
            };
            let new_ptr = write_undo_node(grid, h_u32, undo)?;
            next_ptrs.push(new_ptr);
        }
    }
    assert_eq!(next_ptrs.len(), total_len);
    Ok(next_ptrs)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct LsmLevelMeta {
    root: crate::grid::BlockPointer,
    tree_height: u8,
    entry_count: u64,
    min_key: Hash,
    max_key: Hash,
    filter: Option<LsmFilterRef>,
}

mod lsm_filter_len {
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub(super) struct LsmFilterLen(u32);

    impl LsmFilterLen {
        pub(super) fn new(bytes: usize) -> Option<LsmFilterLen> {
            if !(super::LSM_FILTER_ENCODED_MIN..=super::LSM_FILTER_ENCODED_MAX).contains(&bytes) {
                return None;
            }
            u32::try_from(bytes).ok().map(LsmFilterLen)
        }

        pub(super) fn bytes(self) -> usize {
            super::u32_to_usize(self.0)
        }

        pub(super) fn to_le_bytes(self) -> [u8; 4] {
            self.0.to_le_bytes()
        }
    }
}

use lsm_filter_len::LsmFilterLen;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct LsmFilterRef {
    root: crate::grid::BlockPointer,
    encoded_len: LsmFilterLen,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum LsmFilter {
    Single(crate::utxo_forest::BinaryFuse8),
    Sharded(Box<[(Hash, crate::utxo_forest::BinaryFuse8)]>),
}

impl LsmFilter {
    fn contains(&self, key: &Hash) -> bool {
        let prefix = u64::from_le_bytes(lsm_filter_prefix(key));
        match self {
            LsmFilter::Single(filter) => filter.contains(prefix),
            LsmFilter::Sharded(shards) => {
                let idx = shards.partition_point(|(max_key, _)| max_key < key);
                shards
                    .get(idx)
                    .is_some_and(|(_, filter)| filter.contains(prefix))
            }
        }
    }

    fn single_memory_bytes(filter: &crate::utxo_forest::BinaryFuse8) -> usize {
        size_of::<Self>() + filter.fingerprints_len()
    }

    fn memory_bytes(&self) -> usize {
        match self {
            LsmFilter::Single(filter) => Self::single_memory_bytes(filter),
            LsmFilter::Sharded(shards) => {
                let shards_bytes: usize = shards
                    .iter()
                    .map(|(_, filter)| {
                        size_of::<(Hash, crate::utxo_forest::BinaryFuse8)>()
                            + filter.fingerprints_len()
                    })
                    .sum();
                size_of::<Self>() + shards_bytes
            }
        }
    }
}

type LsmLevels = [Option<LsmLevelMeta>; LSM_LEVELS_MAX];
type LsmFilters = [Option<std::sync::Arc<LsmFilter>>; LSM_LEVELS_MAX];

fn lsm_filters_memory_bytes(filters: &LsmFilters) -> usize {
    filters
        .iter()
        .flatten()
        .map(|filter| filter.memory_bytes())
        .sum()
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct LsmIndexCacheKey {
    address: crate::grid::BlockAddress,
    checksum: [u8; 32],
    height: u8,
}
type LsmIndexChildren = std::sync::Arc<[(Hash, crate::grid::BlockPointer)]>;

#[derive(Debug, Default)]
struct LsmIndexCache {
    entries: std::collections::BTreeMap<LsmIndexCacheKey, LsmIndexChildren>,
    order: std::collections::VecDeque<LsmIndexCacheKey>,
    total_bytes: usize,
}

impl LsmIndexCache {
    fn entry_bytes(children: &LsmIndexChildren) -> usize {
        assert!(children.len() <= LSM_INDEX_FANOUT_MAX);
        children.len() * size_of::<(Hash, crate::grid::BlockPointer)>() + 128
    }

    fn total_bytes(&self) -> usize {
        self.total_bytes
    }

    fn key(ptr: crate::grid::BlockPointer, height: u8) -> LsmIndexCacheKey {
        LsmIndexCacheKey {
            address: ptr.address,
            checksum: ptr.checksum,
            height,
        }
    }

    fn get(&self, ptr: crate::grid::BlockPointer, height: u8) -> Option<LsmIndexChildren> {
        self.entries.get(&Self::key(ptr, height)).cloned()
    }

    fn insert(&mut self, ptr: crate::grid::BlockPointer, height: u8, children: LsmIndexChildren) {
        assert!(self.entries.len() <= LSM_INDEX_CACHE_BLOCKS_MAX);
        assert_eq!(self.entries.len(), self.order.len());
        let key = Self::key(ptr, height);
        if self.entries.contains_key(&key) {
            return;
        }
        let new_bytes = Self::entry_bytes(&children);
        if self.entries.len() == LSM_INDEX_CACHE_BLOCKS_MAX {
            let old_key = self.order.pop_front().expect("non-empty order");
            let evicted = self.entries.remove(&old_key).expect("order matches map");
            self.total_bytes = self
                .total_bytes
                .checked_sub(Self::entry_bytes(&evicted))
                .expect("lsm index cache bytes do not underflow");
        }
        self.entries.insert(key, children);
        self.order.push_back(key);
        self.total_bytes = self
            .total_bytes
            .checked_add(new_bytes)
            .expect("lsm index cache bytes fit in usize");
        assert!(self.entries.len() <= LSM_INDEX_CACHE_BLOCKS_MAX);
        assert!(self.total_bytes <= LSM_INDEX_CACHE_BYTES_MAX);
        assert_eq!(self.entries.len(), self.order.len());
    }

    fn clear(&mut self) {
        self.entries.clear();
        self.order.clear();
        self.total_bytes = 0;
    }

    fn collect_matching(
        &self,
        mut predicate: impl FnMut(crate::grid::BlockAddress) -> bool,
    ) -> Vec<LsmIndexCacheKey> {
        self.entries
            .keys()
            .copied()
            .filter(|key| predicate(key.address))
            .collect()
    }

    fn remove_keys(&mut self, keys: &[LsmIndexCacheKey]) {
        if keys.is_empty() || self.entries.is_empty() {
            return;
        }
        let remove_set: std::collections::BTreeSet<LsmIndexCacheKey> =
            keys.iter().copied().collect();
        self.order.retain(|key| {
            let keep = !remove_set.contains(key);
            if !keep {
                let removed = self.entries.remove(key).expect("order matches map");
                self.total_bytes = self
                    .total_bytes
                    .checked_sub(Self::entry_bytes(&removed))
                    .expect("lsm index cache bytes do not underflow");
            }
            keep
        });
        assert_eq!(self.entries.len(), self.order.len());
    }
}

fn lsm_filter_prefix(hash: &Hash) -> [u8; 8] {
    *hash
        .first_chunk::<8>()
        .expect("hash holds an 8-byte prefix")
}

fn estimate_filter_build_scratch_bytes(key_count: usize) -> usize {
    assert!(key_count <= LSM_FILTER_SHARD_KEYS_MAX);
    if key_count == 0 {
        return 0;
    }
    let array_est = (key_count.saturating_mul(123) / 100).clamp(12, LSM_FILTER_SHARD_ARRAY_MAX);
    key_count
        .saturating_mul(8 + 8 + 1)
        .saturating_add(array_est.saturating_mul(4 + 8 + 4 + 1 + 1))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct LsmFilterShardRef {
    max_key: Hash,
    filter: LsmFilterRef,
}

#[derive(Debug, PartialEq, Eq)]
enum LsmFilterRootBody<'a> {
    Inline(&'a [u8]),
    Indirect(Vec<crate::grid::BlockPointer>),
    Sharded(Vec<LsmFilterShardRef>),
}

fn encode_lsm_filter_root(encoded_len: LsmFilterLen, body: &LsmFilterRootBody<'_>) -> Vec<u8> {
    let mut payload = Vec::with_capacity(LSM_FILTER_HEADER_SIZE);
    match body {
        LsmFilterRootBody::Inline(raw) => {
            assert!(raw.len() <= LSM_FILTER_INLINE_MAX);
            assert_eq!(raw.len(), encoded_len.bytes());
            payload.extend_from_slice(&LSM_FILTER_INLINE_MAGIC);
            payload.extend_from_slice(&encoded_len.to_le_bytes());
            payload.extend_from_slice(&0u32.to_le_bytes());
            payload.extend_from_slice(&[0u8; 4]);
            payload.extend_from_slice(raw);
        }
        LsmFilterRootBody::Indirect(chunk_ptrs) => {
            assert!(encoded_len.bytes() > LSM_FILTER_INLINE_MAX);
            assert_eq!(
                chunk_ptrs.len(),
                encoded_len.bytes().div_ceil(LSM_FILTER_CHUNK_MAX)
            );
            let chunk_count =
                u32::try_from(chunk_ptrs.len()).expect("filter chunk count fits in u32");
            payload.extend_from_slice(&LSM_FILTER_INDIRECT_ROOT_MAGIC);
            payload.extend_from_slice(&encoded_len.to_le_bytes());
            payload.extend_from_slice(&chunk_count.to_le_bytes());
            payload.extend_from_slice(&[0u8; 4]);
            for &ptr in chunk_ptrs {
                encode_block_pointer(&mut payload, ptr);
            }
        }
        LsmFilterRootBody::Sharded(shards) => {
            assert!(shards.len() >= 2);
            assert!(shards.len() <= LSM_FILTER_SHARDS_MAX);
            let shard_count = u32::try_from(shards.len()).expect("filter shard count fits in u32");
            payload.extend_from_slice(&LSM_FILTER_SHARDED_ROOT_MAGIC);
            payload.extend_from_slice(&encoded_len.to_le_bytes());
            payload.extend_from_slice(&shard_count.to_le_bytes());
            payload.extend_from_slice(&[0u8; 4]);
            let mut sum_encoded = 0usize;
            let mut prev_max_key: Option<Hash> = None;
            for shard in shards {
                if let Some(prev) = prev_max_key {
                    assert!(shard.max_key > prev);
                }
                prev_max_key = Some(shard.max_key);
                assert!(shard.filter.encoded_len.bytes() <= LSM_FILTER_SHARD_ENCODED_MAX);
                sum_encoded += shard.filter.encoded_len.bytes();
                payload.extend_from_slice(&shard.max_key);
                encode_block_pointer(&mut payload, shard.filter.root);
                payload.extend_from_slice(&shard.filter.encoded_len.to_le_bytes());
            }
            assert_eq!(sum_encoded, encoded_len.bytes());
        }
    }
    assert!(payload.len() > LSM_FILTER_HEADER_SIZE);
    assert!(payload.len() <= crate::grid::BLOCK_PAYLOAD_MAX);
    payload
}

fn decode_lsm_filter_root(
    payload: &[u8],
    expected_len: LsmFilterLen,
) -> Result<LsmFilterRootBody<'_>, GridForestError> {
    let reason = GridForestCorruptReason::LsmFilterBlock;
    let mut input = payload;
    let magic = *take_bytes::<4>(&mut input, reason)?;
    let encoded_len = u32_to_usize(u32::from_le_bytes(*take_bytes::<4>(&mut input, reason)?));
    let chunk_count = u32_to_usize(u32::from_le_bytes(*take_bytes::<4>(&mut input, reason)?));
    let reserved = *take_bytes::<4>(&mut input, reason)?;
    if encoded_len != expected_len.bytes() || reserved != [0u8; 4] {
        return Err(GridForestError::Corrupt(reason));
    }
    if magic == LSM_FILTER_INLINE_MAGIC {
        if chunk_count != 0 || encoded_len > LSM_FILTER_INLINE_MAX || input.len() != encoded_len {
            return Err(GridForestError::Corrupt(reason));
        }
        return Ok(LsmFilterRootBody::Inline(input));
    }
    if magic == LSM_FILTER_INDIRECT_ROOT_MAGIC {
        if encoded_len <= LSM_FILTER_INLINE_MAX
            || chunk_count != encoded_len.div_ceil(LSM_FILTER_CHUNK_MAX)
        {
            return Err(GridForestError::Corrupt(reason));
        }
        assert!(chunk_count <= LSM_FILTER_INDIRECT_CHUNKS_MAX);
        let mut chunk_ptrs = Vec::with_capacity(chunk_count);
        let mut seen_addresses = std::collections::BTreeSet::new();
        for _ in 0..chunk_count {
            let ptr = decode_block_pointer(&mut input, reason)?;
            if !seen_addresses.insert(ptr.address) {
                return Err(GridForestError::Corrupt(reason));
            }
            chunk_ptrs.push(ptr);
        }
        if !input.is_empty() {
            return Err(GridForestError::Corrupt(reason));
        }
        return Ok(LsmFilterRootBody::Indirect(chunk_ptrs));
    }
    if magic == LSM_FILTER_SHARDED_ROOT_MAGIC {
        if !(2..=LSM_FILTER_SHARDS_MAX).contains(&chunk_count) {
            return Err(GridForestError::Corrupt(reason));
        }
        let mut shards = Vec::with_capacity(chunk_count);
        let mut seen_addresses = std::collections::BTreeSet::new();
        let mut prev_max_key: Option<Hash> = None;
        let mut sum_encoded = 0usize;
        for _ in 0..chunk_count {
            let max_key = *take_bytes::<32>(&mut input, reason)?;
            if let Some(prev) = prev_max_key
                && max_key <= prev
            {
                return Err(GridForestError::Corrupt(reason));
            }
            prev_max_key = Some(max_key);
            let root = decode_block_pointer(&mut input, reason)?;
            if !seen_addresses.insert(root.address) {
                return Err(GridForestError::Corrupt(reason));
            }
            let raw_len = u32_to_usize(u32::from_le_bytes(*take_bytes::<4>(&mut input, reason)?));
            let Some(shard_len) = LsmFilterLen::new(raw_len) else {
                return Err(GridForestError::Corrupt(reason));
            };
            if shard_len.bytes() > LSM_FILTER_SHARD_ENCODED_MAX {
                return Err(GridForestError::Corrupt(reason));
            }
            let Some(next_sum) = sum_encoded.checked_add(shard_len.bytes()) else {
                return Err(GridForestError::Corrupt(reason));
            };
            sum_encoded = next_sum;
            shards.push(LsmFilterShardRef {
                max_key,
                filter: LsmFilterRef {
                    root,
                    encoded_len: shard_len,
                },
            });
        }
        if !input.is_empty() || sum_encoded != encoded_len {
            return Err(GridForestError::Corrupt(reason));
        }
        return Ok(LsmFilterRootBody::Sharded(shards));
    }
    Err(GridForestError::Corrupt(reason))
}

fn write_lsm_filter_chunks<S: crate::storage::Storage>(
    grid: &mut crate::grid::Grid<S>,
    raw: &[u8],
) -> Result<Vec<crate::grid::BlockPointer>, GridForestError> {
    assert!(raw.len() > LSM_FILTER_INLINE_MAX);
    assert!(raw.len() <= LSM_FILTER_ENCODED_MAX);
    let mut chunk_ptrs = Vec::with_capacity(raw.len().div_ceil(LSM_FILTER_CHUNK_MAX));
    for (chunk_index, chunk) in raw.chunks(LSM_FILTER_CHUNK_MAX).enumerate() {
        let chunk_index = u32::try_from(chunk_index).expect("filter chunk index fits in u32");
        let chunk_len = u32::try_from(chunk.len()).expect("filter chunk length fits in u32");
        let mut payload = Vec::with_capacity(LSM_FILTER_CHUNK_HEADER_SIZE + chunk.len());
        payload.extend_from_slice(&LSM_FILTER_CHUNK_MAGIC);
        payload.extend_from_slice(&chunk_index.to_le_bytes());
        payload.extend_from_slice(&chunk_len.to_le_bytes());
        payload.extend_from_slice(&[0u8; 4]);
        payload.extend_from_slice(chunk);
        assert_eq!(payload.len(), LSM_FILTER_CHUNK_HEADER_SIZE + chunk.len());
        chunk_ptrs.push(grid.write_block(crate::grid::UserBlockKind::Filter, &payload)?);
    }
    assert!(chunk_ptrs.len() <= LSM_FILTER_INDIRECT_CHUNKS_MAX);
    Ok(chunk_ptrs)
}

fn read_lsm_filter_chunks<S: crate::storage::Storage>(
    grid: &crate::grid::Grid<S>,
    chunk_ptrs: &[crate::grid::BlockPointer],
    encoded_len: LsmFilterLen,
) -> Result<Vec<u8>, GridForestError> {
    let reason = GridForestCorruptReason::LsmFilterBlock;
    assert_eq!(
        chunk_ptrs.len(),
        encoded_len.bytes().div_ceil(LSM_FILTER_CHUNK_MAX)
    );
    let mut scratch = crate::grid::RunScratch::new();
    let mut raw = Vec::with_capacity(encoded_len.bytes());
    let mut expected_index = 0usize;
    for window in chunk_ptrs.chunks(crate::grid::GRID_IO_BATCH_BLOCKS_MAX) {
        #[cfg(test)]
        record_grid_read(|s| s.lsm_filter_blocks += usize_to_u64(window.len()));
        let payloads =
            grid.read_blocks_into(window, crate::grid::UserBlockKind::Filter, &mut scratch)?;
        assert_eq!(payloads.len(), window.len());
        for payload in &payloads {
            let mut input = payload.as_slice();
            let magic = *take_bytes::<4>(&mut input, reason)?;
            let chunk_index =
                u32_to_usize(u32::from_le_bytes(*take_bytes::<4>(&mut input, reason)?));
            let chunk_len = u32_to_usize(u32::from_le_bytes(*take_bytes::<4>(&mut input, reason)?));
            let reserved = *take_bytes::<4>(&mut input, reason)?;
            let expected_len = (encoded_len.bytes() - raw.len()).min(LSM_FILTER_CHUNK_MAX);
            if magic != LSM_FILTER_CHUNK_MAGIC
                || chunk_index != expected_index
                || chunk_len != expected_len
                || reserved != [0u8; 4]
                || input.len() != chunk_len
            {
                return Err(GridForestError::Corrupt(reason));
            }
            raw.extend_from_slice(input);
            expected_index += 1;
        }
    }
    assert_eq!(expected_index, chunk_ptrs.len());
    assert_eq!(raw.len(), encoded_len.bytes());
    Ok(raw)
}

fn write_lsm_filter_with_blocks<S: crate::storage::Storage>(
    grid: &mut crate::grid::Grid<S>,
    filter: &crate::utxo_forest::BinaryFuse8,
) -> Result<(LsmFilterRef, Vec<crate::grid::BlockAddress>), GridForestError> {
    assert!(!filter.is_empty());
    let mut raw = Vec::with_capacity(LSM_FILTER_ENCODED_MIN + filter.fingerprints_len());
    filter.encode(&mut raw);
    let encoded_len = LsmFilterLen::new(raw.len()).expect("encoded filter length is in bounds");
    let mut written_blocks = Vec::new();
    let body = if raw.len() <= LSM_FILTER_INLINE_MAX {
        LsmFilterRootBody::Inline(&raw)
    } else {
        let chunk_ptrs = write_lsm_filter_chunks(grid, &raw)?;
        written_blocks.extend(chunk_ptrs.iter().map(|ptr| ptr.address));
        LsmFilterRootBody::Indirect(chunk_ptrs)
    };
    let root = grid.write_block(
        crate::grid::UserBlockKind::Filter,
        &encode_lsm_filter_root(encoded_len, &body),
    )?;
    written_blocks.push(root.address);
    Ok((LsmFilterRef { root, encoded_len }, written_blocks))
}

fn write_lsm_filter<S: crate::storage::Storage>(
    grid: &mut crate::grid::Grid<S>,
    filter: &crate::utxo_forest::BinaryFuse8,
) -> Result<LsmFilterRef, GridForestError> {
    let (filter_ref, _) = write_lsm_filter_with_blocks(grid, filter)?;
    Ok(filter_ref)
}

fn decode_single_lsm_filter_body<S: crate::storage::Storage>(
    grid: &crate::grid::Grid<S>,
    body: LsmFilterRootBody<'_>,
    encoded_len: LsmFilterLen,
) -> Result<crate::utxo_forest::BinaryFuse8, GridForestError> {
    let decoded = match body {
        LsmFilterRootBody::Inline(raw) => crate::utxo_forest::BinaryFuse8::decode(raw),
        LsmFilterRootBody::Indirect(chunk_ptrs) => crate::utxo_forest::BinaryFuse8::decode(
            &read_lsm_filter_chunks(grid, &chunk_ptrs, encoded_len)?,
        ),
        LsmFilterRootBody::Sharded(_) => {
            return Err(GridForestError::Corrupt(
                GridForestCorruptReason::LsmFilterBlock,
            ));
        }
    };
    match decoded {
        Ok(filter) if !filter.is_empty() => Ok(filter),
        Ok(_) | Err(_) => Err(GridForestError::Corrupt(
            GridForestCorruptReason::LsmFilterBlock,
        )),
    }
}

fn read_single_lsm_filter<S: crate::storage::Storage>(
    grid: &crate::grid::Grid<S>,
    filter_ref: LsmFilterRef,
) -> Result<crate::utxo_forest::BinaryFuse8, GridForestError> {
    #[cfg(test)]
    record_grid_read(|s| s.lsm_filter_blocks += 1);
    let payload = grid.read_block(filter_ref.root, crate::grid::UserBlockKind::Filter)?;
    let body = decode_lsm_filter_root(&payload, filter_ref.encoded_len)?;
    decode_single_lsm_filter_body(grid, body, filter_ref.encoded_len)
}

fn read_lsm_filter<S: crate::storage::Storage>(
    grid: &crate::grid::Grid<S>,
    filter_ref: LsmFilterRef,
) -> Result<LsmFilter, GridForestError> {
    #[cfg(test)]
    record_grid_read(|s| s.lsm_filter_blocks += 1);
    let payload = grid.read_block(filter_ref.root, crate::grid::UserBlockKind::Filter)?;
    match decode_lsm_filter_root(&payload, filter_ref.encoded_len)? {
        LsmFilterRootBody::Sharded(shard_refs) => {
            assert!(shard_refs.len() >= 2);
            let mut shards = Vec::with_capacity(shard_refs.len());
            for shard_ref in shard_refs {
                if shard_ref.filter.root.address == filter_ref.root.address {
                    return Err(GridForestError::Corrupt(
                        GridForestCorruptReason::LsmFilterBlock,
                    ));
                }
                let filter = read_single_lsm_filter(grid, shard_ref.filter)?;
                shards.push((shard_ref.max_key, filter));
            }
            Ok(LsmFilter::Sharded(shards.into_boxed_slice()))
        }
        body => Ok(LsmFilter::Single(decode_single_lsm_filter_body(
            grid,
            body,
            filter_ref.encoded_len,
        )?)),
    }
}

fn read_lsm_filters<S: crate::storage::Storage>(
    grid: &crate::grid::Grid<S>,
    levels: &LsmLevels,
) -> Result<LsmFilters, GridForestError> {
    let mut filters = LsmFilters::default();
    let mut total_bytes = 0usize;
    for (slot, level) in filters.iter_mut().zip(levels) {
        if let Some(meta) = level
            && let Some(filter_ref) = meta.filter
        {
            let filter = read_lsm_filter(grid, filter_ref)?;
            if let LsmFilter::Sharded(ref shards) = filter {
                let first_ok = shards.first().is_some_and(|(k, _)| *k >= meta.min_key);
                let last_ok = shards.last().is_some_and(|(k, _)| *k == meta.max_key);
                if shards.len() < 2 || !first_ok || !last_ok {
                    return Err(GridForestError::Corrupt(
                        GridForestCorruptReason::LsmFilterBlock,
                    ));
                }
            }
            total_bytes = total_bytes.saturating_add(filter.memory_bytes());
            if total_bytes > LSM_FILTERS_BYTES_MAX {
                return Err(GridForestError::Corrupt(
                    GridForestCorruptReason::LsmFilterBlock,
                ));
            }
            *slot = Some(std::sync::Arc::new(filter));
        }
    }
    assert!(lsm_filters_memory_bytes(&filters) <= LSM_FILTERS_BYTES_MAX);
    Ok(filters)
}

fn record_unique_filter_pointer(
    ptr: crate::grid::BlockPointer,
    seen: &mut std::collections::BTreeSet<crate::grid::BlockAddress>,
    out: &mut Vec<crate::grid::BlockPointer>,
) -> Result<(), GridForestError> {
    if !seen.insert(ptr.address) {
        return Err(GridForestError::Corrupt(
            GridForestCorruptReason::LsmFilterBlock,
        ));
    }
    out.push(ptr);
    Ok(())
}

fn collect_single_lsm_filter_pointers<S: crate::storage::Storage>(
    grid: &crate::grid::Grid<S>,
    filter_ref: LsmFilterRef,
    seen: &mut std::collections::BTreeSet<crate::grid::BlockAddress>,
    out: &mut Vec<crate::grid::BlockPointer>,
) -> Result<(), GridForestError> {
    record_unique_filter_pointer(filter_ref.root, seen, out)?;
    #[cfg(test)]
    record_grid_read(|s| s.lsm_compaction_filter_blocks += 1);
    let payload = grid.read_block(filter_ref.root, crate::grid::UserBlockKind::Filter)?;
    match decode_lsm_filter_root(&payload, filter_ref.encoded_len)? {
        LsmFilterRootBody::Inline(_) => Ok(()),
        LsmFilterRootBody::Indirect(chunk_ptrs) => {
            for ptr in chunk_ptrs {
                record_unique_filter_pointer(ptr, seen, out)?;
            }
            Ok(())
        }
        LsmFilterRootBody::Sharded(_) => Err(GridForestError::Corrupt(
            GridForestCorruptReason::LsmFilterBlock,
        )),
    }
}

fn collect_lsm_filter_pointers<S: crate::storage::Storage>(
    grid: &crate::grid::Grid<S>,
    filter_ref: LsmFilterRef,
    out: &mut Vec<crate::grid::BlockPointer>,
) -> Result<(), GridForestError> {
    let mut seen = std::collections::BTreeSet::new();
    record_unique_filter_pointer(filter_ref.root, &mut seen, out)?;
    #[cfg(test)]
    record_grid_read(|s| s.lsm_compaction_filter_blocks += 1);
    let payload = grid.read_block(filter_ref.root, crate::grid::UserBlockKind::Filter)?;
    match decode_lsm_filter_root(&payload, filter_ref.encoded_len)? {
        LsmFilterRootBody::Inline(_) => Ok(()),
        LsmFilterRootBody::Indirect(chunk_ptrs) => {
            for ptr in chunk_ptrs {
                record_unique_filter_pointer(ptr, &mut seen, out)?;
            }
            Ok(())
        }
        LsmFilterRootBody::Sharded(shard_refs) => {
            for shard_ref in shard_refs {
                collect_single_lsm_filter_pointers(grid, shard_ref.filter, &mut seen, out)?;
            }
            Ok(())
        }
    }
}

fn release_lsm_filter<S: crate::storage::Storage>(
    grid: &mut crate::grid::Grid<S>,
    filter_ref: LsmFilterRef,
) -> Result<(), GridForestError> {
    let mut ptrs = Vec::new();
    collect_lsm_filter_pointers(grid, filter_ref, &mut ptrs)?;
    for ptr in ptrs {
        release_grid_block(grid, ptr.address, GridForestCorruptReason::LsmFilterBlock)?;
    }
    Ok(())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum LsmLookup {
    NotFound,
    Tombstone,
    Live(u64),
}

fn lsm_level_capacity(l0_entries_max: usize, level_idx: usize) -> usize {
    let mut cap = l0_entries_max;
    for _ in 0..level_idx {
        cap = cap.saturating_mul(LSM_LEVEL_RATIO);
    }
    cap
}

fn encode_lsm_data_block(entries: &[(Hash, Option<u64>)]) -> Result<Vec<u8>, GridForestError> {
    if entries.is_empty() || entries.len() > LSM_DATA_ENTRIES_MAX {
        return Err(GridForestError::Corrupt(
            GridForestCorruptReason::LsmDataBlock,
        ));
    }
    let Ok(count_u32) = u32::try_from(entries.len()) else {
        return Err(GridForestError::Corrupt(
            GridForestCorruptReason::LsmDataBlock,
        ));
    };
    let total_len = LSM_DATA_HEADER_SIZE + entries.len() * LSM_DATA_ENTRY_SIZE;
    let mut out = Vec::with_capacity(total_len);
    out.extend_from_slice(&LSM_DATA_MAGIC);
    out.extend_from_slice(&count_u32.to_le_bytes());
    out.extend_from_slice(&[0u8; 8]);
    for &(key, value) in entries {
        out.extend_from_slice(&key);
        match value {
            None => {
                out.push(0);
                out.extend_from_slice(&0u64.to_le_bytes());
            }
            Some(stable_pos) => {
                out.push(1);
                out.extend_from_slice(&stable_pos.to_le_bytes());
            }
        }
    }
    assert_eq!(out.len(), total_len);
    Ok(out)
}

fn decode_lsm_data_block(
    bytes: &[u8],
    max_entries: usize,
) -> Result<Vec<(Hash, Option<u64>)>, GridForestError> {
    let reason = GridForestCorruptReason::LsmDataBlock;
    let mut input = bytes;
    if *take_bytes::<4>(&mut input, reason)? != LSM_DATA_MAGIC {
        return Err(GridForestError::Corrupt(reason));
    }
    let count = u32_to_usize(u32::from_le_bytes(*take_bytes::<4>(&mut input, reason)?));
    let reserved = *take_bytes::<8>(&mut input, reason)?;
    if count == 0 || count > max_entries || reserved != [0u8; 8] {
        return Err(GridForestError::Corrupt(reason));
    }
    let mut entries = Vec::with_capacity(count);
    let mut prev_key: Option<Hash> = None;
    for _ in 0..count {
        let key = *take_bytes::<32>(&mut input, reason)?;
        if let Some(prev) = prev_key
            && key <= prev
        {
            return Err(GridForestError::Corrupt(reason));
        }
        prev_key = Some(key);
        let tag = take_bytes::<1>(&mut input, reason)?[0];
        let pos = u64::from_le_bytes(*take_bytes::<8>(&mut input, reason)?);
        let value = match tag {
            0 => {
                if pos != 0 {
                    return Err(GridForestError::Corrupt(reason));
                }
                None
            }
            1 => {
                if stable_pos_to_coord(pos).is_none() {
                    return Err(GridForestError::Corrupt(reason));
                }
                Some(pos)
            }
            _ => return Err(GridForestError::Corrupt(reason)),
        };
        entries.push((key, value));
    }
    if !input.is_empty() {
        return Err(GridForestError::Corrupt(reason));
    }
    Ok(entries)
}

fn encode_lsm_index_block(
    height: u8,
    children: &[(Hash, crate::grid::BlockPointer)],
) -> Result<Vec<u8>, GridForestError> {
    if height == 0
        || height > LSM_TREE_HEIGHT_MAX
        || children.is_empty()
        || children.len() > LSM_INDEX_FANOUT_MAX
    {
        return Err(GridForestError::Corrupt(
            GridForestCorruptReason::LsmIndexBlock,
        ));
    }
    let Ok(count_u32) = u32::try_from(children.len()) else {
        return Err(GridForestError::Corrupt(
            GridForestCorruptReason::LsmIndexBlock,
        ));
    };
    let total_len = LSM_INDEX_HEADER_SIZE + children.len() * LSM_INDEX_ENTRY_SIZE;
    let mut out = Vec::with_capacity(total_len);
    out.extend_from_slice(&LSM_INDEX_MAGIC);
    out.push(height);
    out.extend_from_slice(&[0u8; 3]);
    out.extend_from_slice(&count_u32.to_le_bytes());
    out.extend_from_slice(&[0u8; 4]);
    for &(first_key, ptr) in children {
        out.extend_from_slice(&first_key);
        encode_block_pointer(&mut out, ptr);
    }
    assert_eq!(out.len(), total_len);
    Ok(out)
}

fn decode_lsm_index_block(
    bytes: &[u8],
    expected_height: u8,
    max_fanout: usize,
) -> Result<Vec<(Hash, crate::grid::BlockPointer)>, GridForestError> {
    let reason = GridForestCorruptReason::LsmIndexBlock;
    let mut input = bytes;
    if *take_bytes::<4>(&mut input, reason)? != LSM_INDEX_MAGIC {
        return Err(GridForestError::Corrupt(reason));
    }
    let height = take_bytes::<1>(&mut input, reason)?[0];
    let reserved1 = *take_bytes::<3>(&mut input, reason)?;
    let count = u32_to_usize(u32::from_le_bytes(*take_bytes::<4>(&mut input, reason)?));
    let reserved2 = *take_bytes::<4>(&mut input, reason)?;
    if height != expected_height
        || reserved1 != [0u8; 3]
        || count == 0
        || count > max_fanout
        || reserved2 != [0u8; 4]
    {
        return Err(GridForestError::Corrupt(reason));
    }
    let mut children = Vec::with_capacity(count);
    let mut seen_addresses = std::collections::BTreeSet::new();
    let mut prev_key: Option<Hash> = None;
    for _ in 0..count {
        let key = *take_bytes::<32>(&mut input, reason)?;
        if let Some(prev) = prev_key
            && key <= prev
        {
            return Err(GridForestError::Corrupt(reason));
        }
        prev_key = Some(key);
        let ptr = decode_block_pointer(&mut input, reason)?;
        if !seen_addresses.insert(ptr.address) {
            return Err(GridForestError::Corrupt(reason));
        }
        children.push((key, ptr));
    }
    if !input.is_empty() {
        return Err(GridForestError::Corrupt(reason));
    }
    Ok(children)
}

struct StreamingLsmIndexWriter {
    fanout: usize,
    levels: Vec<Vec<(Hash, crate::grid::BlockPointer)>>,
    last_data_key: Option<Hash>,
}

impl StreamingLsmIndexWriter {
    fn new(fanout: usize) -> Self {
        assert!((2..=LSM_INDEX_FANOUT_MAX).contains(&fanout));
        Self {
            fanout,
            levels: Vec::new(),
            last_data_key: None,
        }
    }

    fn memory_bytes(&self) -> usize {
        self.levels
            .iter()
            .map(|level| level.len() * size_of::<(Hash, crate::grid::BlockPointer)>() + 128)
            .sum()
    }

    fn push_data_block<S: crate::storage::Storage>(
        &mut self,
        grid: &mut crate::grid::Grid<S>,
        first_key: Hash,
        ptr: crate::grid::BlockPointer,
    ) -> Result<(), GridForestError> {
        if let Some(prev) = self.last_data_key {
            assert!(first_key > prev);
        }
        self.last_data_key = Some(first_key);
        if self.levels.is_empty() {
            self.levels.push(Vec::new());
        }
        self.levels[0].push((first_key, ptr));
        let mut h = 0usize;
        while self.levels[h].len() == self.fanout {
            let target_height = u8::try_from(h + 1).expect("index height fits in u8");
            if target_height > LSM_TREE_HEIGHT_MAX {
                return Err(GridForestError::Corrupt(
                    GridForestCorruptReason::LsmIndexBlock,
                ));
            }
            let parent_key = self.levels[h][0].0;
            let encoded = encode_lsm_index_block(target_height, &self.levels[h])?;
            let idx_ptr = grid.write_block(crate::grid::UserBlockKind::TableIndex, &encoded)?;
            self.levels[h].clear();
            if self.levels.len() == h + 1 {
                self.levels.push(Vec::new());
            }
            self.levels[h + 1].push((parent_key, idx_ptr));
            h += 1;
        }
        assert!(self.levels.len() <= usize::from(LSM_TREE_HEIGHT_MAX) + 1);
        Ok(())
    }

    fn finish<S: crate::storage::Storage>(
        mut self,
        grid: &mut crate::grid::Grid<S>,
    ) -> Result<(crate::grid::BlockPointer, u8), GridForestError> {
        if self.levels.is_empty() {
            return Err(GridForestError::Corrupt(
                GridForestCorruptReason::LsmDataBlock,
            ));
        }
        for h in 0..=usize::from(LSM_TREE_HEIGHT_MAX) {
            assert!(h < self.levels.len());
            let has_higher = self.levels[h + 1..].iter().any(|level| !level.is_empty());
            if !has_higher && self.levels[h].len() == 1 {
                let root = self.levels[h][0].1;
                let tree_height = u8::try_from(h).expect("index height fits in u8");
                assert!(tree_height <= LSM_TREE_HEIGHT_MAX);
                return Ok((root, tree_height));
            }
            if !self.levels[h].is_empty() {
                let target_height = u8::try_from(h + 1).expect("index height fits in u8");
                if target_height > LSM_TREE_HEIGHT_MAX {
                    return Err(GridForestError::Corrupt(
                        GridForestCorruptReason::LsmIndexBlock,
                    ));
                }
                let parent_key = self.levels[h][0].0;
                let encoded = encode_lsm_index_block(target_height, &self.levels[h])?;
                let idx_ptr = grid.write_block(crate::grid::UserBlockKind::TableIndex, &encoded)?;
                self.levels[h].clear();
                if self.levels.len() == h + 1 {
                    self.levels.push(Vec::new());
                }
                self.levels[h + 1].push((parent_key, idx_ptr));
                assert!(self.levels[h + 1].len() <= self.fanout);
            }
        }
        Err(GridForestError::Corrupt(
            GridForestCorruptReason::LsmIndexBlock,
        ))
    }
}

struct ActiveLsmFilterWriter {
    keys: crate::utxo_forest::OrderedPrefixFilterKeys,
    shard_entry_count: usize,
    shard_max_key: Option<Hash>,
    shards: Vec<(Hash, LsmFilterRef, crate::utxo_forest::BinaryFuse8)>,
    written_blocks: Vec<crate::grid::BlockAddress>,
    total_encoded_bytes: usize,
    total_memory_bytes: usize,
    total_entries: usize,
    shard_keys_max: usize,
    max_keys: usize,
    max_memory_bytes: usize,
}

impl ActiveLsmFilterWriter {
    fn memory_bytes(&self) -> usize {
        self.shard_entry_count
            .saturating_mul(size_of::<u64>())
            .saturating_add(self.total_memory_bytes)
    }

    fn release_written_blocks<S: crate::storage::Storage>(
        &mut self,
        grid: &mut crate::grid::Grid<S>,
    ) {
        for addr in self.written_blocks.drain(..) {
            grid.release_block(addr);
        }
    }

    fn flush_current_shard<S: crate::storage::Storage>(
        &mut self,
        grid: &mut crate::grid::Grid<S>,
        check_memory: &mut impl FnMut(usize, usize),
    ) -> Result<bool, GridForestError> {
        assert!(self.shard_entry_count > 0);
        let max_key = self.shard_max_key.take().expect("non-empty shard has max");
        let keys = std::mem::replace(
            &mut self.keys,
            crate::utxo_forest::OrderedPrefixFilterKeys::with_capacity(0),
        );
        self.shard_entry_count = 0;
        let unique_keys = keys.finish();
        let build_scratch = estimate_filter_build_scratch_bytes(unique_keys.len());
        check_memory(self.memory_bytes(), build_scratch);
        let filter = match crate::utxo_forest::BinaryFuse8::build_unique(&unique_keys) {
            Ok(built) => built,
            Err(error) => {
                assert_eq!(error, crate::utxo_forest::FilterError::BuildFailed);
                self.release_written_blocks(grid);
                return Ok(false);
            }
        };
        drop(unique_keys);
        let shard_encoded_bytes = LSM_FILTER_ENCODED_MIN + filter.fingerprints_len();
        let shard_memory_bytes =
            size_of::<(Hash, crate::utxo_forest::BinaryFuse8)>() + filter.fingerprints_len();
        let next_encoded = self.total_encoded_bytes.saturating_add(shard_encoded_bytes);
        let next_memory = self.total_memory_bytes.saturating_add(shard_memory_bytes);
        if shard_encoded_bytes > LSM_FILTER_SHARD_ENCODED_MAX
            || next_encoded > LSM_FILTER_ENCODED_MAX
            || size_of::<LsmFilter>().saturating_add(next_memory) > self.max_memory_bytes
            || self.shards.len() >= LSM_FILTER_SHARDS_MAX
        {
            self.release_written_blocks(grid);
            return Ok(false);
        }
        let (filter_ref, blocks) = write_lsm_filter_with_blocks(grid, &filter)?;
        assert_eq!(filter_ref.encoded_len.bytes(), shard_encoded_bytes);
        self.written_blocks.extend(blocks);
        self.total_encoded_bytes = next_encoded;
        self.total_memory_bytes = next_memory;
        self.shards.push((max_key, filter_ref, filter));
        Ok(true)
    }
}

enum StreamingLsmFilterWriter {
    Disabled,
    Active(Box<ActiveLsmFilterWriter>),
}

impl StreamingLsmFilterWriter {
    fn new(
        allow_filter: bool,
        shard_keys_max: usize,
        max_keys: usize,
        max_memory_bytes: usize,
    ) -> Self {
        assert!((1..=LSM_FILTER_SHARD_KEYS_MAX).contains(&shard_keys_max));
        assert!(max_keys <= LSM_FILTER_KEYS_MAX);
        assert!(max_memory_bytes <= LSM_FILTERS_BYTES_MAX);
        if !allow_filter || max_memory_bytes < LSM_FILTER_ENCODED_MIN {
            return StreamingLsmFilterWriter::Disabled;
        }
        StreamingLsmFilterWriter::Active(Box::new(ActiveLsmFilterWriter {
            keys: crate::utxo_forest::OrderedPrefixFilterKeys::with_capacity(0),
            shard_entry_count: 0,
            shard_max_key: None,
            shards: Vec::new(),
            written_blocks: Vec::new(),
            total_encoded_bytes: 0,
            total_memory_bytes: 0,
            total_entries: 0,
            shard_keys_max,
            max_keys,
            max_memory_bytes,
        }))
    }

    fn memory_bytes(&self) -> usize {
        match self {
            StreamingLsmFilterWriter::Disabled => 0,
            StreamingLsmFilterWriter::Active(active) => active.memory_bytes(),
        }
    }

    fn push<S: crate::storage::Storage>(
        &mut self,
        grid: &mut crate::grid::Grid<S>,
        key: Hash,
        check_memory: &mut impl FnMut(usize, usize),
    ) -> Result<(), GridForestError> {
        let StreamingLsmFilterWriter::Active(active) = self else {
            return Ok(());
        };
        if active.total_entries >= active.max_keys {
            active.release_written_blocks(grid);
            *self = StreamingLsmFilterWriter::Disabled;
            return Ok(());
        }
        if active.shard_entry_count == active.shard_keys_max
            && !active.flush_current_shard(grid, check_memory)?
        {
            *self = StreamingLsmFilterWriter::Disabled;
            return Ok(());
        }
        active.keys.push_le_bytes(lsm_filter_prefix(&key));
        active.shard_entry_count += 1;
        active.total_entries += 1;
        active.shard_max_key = Some(key);
        Ok(())
    }

    fn finish<S: crate::storage::Storage>(
        self,
        grid: &mut crate::grid::Grid<S>,
        check_memory: &mut impl FnMut(usize, usize),
    ) -> Result<Option<(LsmFilterRef, LsmFilter)>, GridForestError> {
        let StreamingLsmFilterWriter::Active(mut active) = self else {
            return Ok(None);
        };
        if active.total_entries == 0 {
            return Ok(None);
        }
        if active.shards.is_empty() {
            assert!(active.shard_entry_count > 0);
            active.shard_entry_count = 0;
            let unique_keys = active.keys.finish();
            let build_scratch = estimate_filter_build_scratch_bytes(unique_keys.len());
            check_memory(active.total_memory_bytes, build_scratch);
            let filter = match crate::utxo_forest::BinaryFuse8::build_unique(&unique_keys) {
                Ok(built) => built,
                Err(error) => {
                    assert_eq!(error, crate::utxo_forest::FilterError::BuildFailed);
                    return Ok(None);
                }
            };
            drop(unique_keys);
            if LsmFilter::single_memory_bytes(&filter) > active.max_memory_bytes {
                return Ok(None);
            }
            let filter_ref = write_lsm_filter(grid, &filter)?;
            return Ok(Some((filter_ref, LsmFilter::Single(filter))));
        }
        if active.shard_entry_count > 0 && !active.flush_current_shard(grid, check_memory)? {
            return Ok(None);
        }
        assert!(active.shards.len() >= 2);
        assert!(active.shards.len() <= LSM_FILTER_SHARDS_MAX);
        let mut shard_refs = Vec::with_capacity(active.shards.len());
        let mut shard_filters = Vec::with_capacity(active.shards.len());
        for (max_key, filter_ref, filter) in active.shards {
            shard_refs.push(LsmFilterShardRef {
                max_key,
                filter: filter_ref,
            });
            shard_filters.push((max_key, filter));
        }
        let encoded_len =
            LsmFilterLen::new(active.total_encoded_bytes).expect("sharded filter length fits");
        let root_payload =
            encode_lsm_filter_root(encoded_len, &LsmFilterRootBody::Sharded(shard_refs));
        let root = grid.write_block(crate::grid::UserBlockKind::Filter, &root_payload)?;
        let filter = LsmFilter::Sharded(shard_filters.into_boxed_slice());
        assert!(filter.memory_bytes() <= active.max_memory_bytes);
        Ok(Some((LsmFilterRef { root, encoded_len }, filter)))
    }
}

fn write_lsm_table_with_filter_budget<S: crate::storage::Storage>(
    grid: &mut crate::grid::Grid<S>,
    entries: &[(Hash, Option<u64>)],
    config: GridForestConfig,
    max_filter_bytes: usize,
    check_memory: &mut impl FnMut(usize, usize),
) -> Result<(LsmLevelMeta, Option<LsmFilter>), GridForestError> {
    assert!(!entries.is_empty());
    let allow_filter =
        entries.len() <= LSM_FILTER_KEYS_MAX && max_filter_bytes >= LSM_FILTER_ENCODED_MIN;
    let mut writer = StreamingLsmTableWriter::new(config, allow_filter, max_filter_bytes);
    for &(key, value) in entries {
        writer.push(grid, key, value, check_memory)?;
    }
    let finished = writer.finish(grid, check_memory)?;
    Ok(finished.expect("non-empty entries produce table"))
}

#[cfg(test)]
fn write_lsm_table<S: crate::storage::Storage>(
    grid: &mut crate::grid::Grid<S>,
    entries: &[(Hash, Option<u64>)],
    config: GridForestConfig,
) -> Result<(LsmLevelMeta, Option<LsmFilter>), GridForestError> {
    let mut noop_check = |_writer_bytes: usize, _extra_bytes: usize| {};
    write_lsm_table_with_filter_budget(
        grid,
        entries,
        config,
        LSM_FILTERS_BYTES_MAX,
        &mut noop_check,
    )
}

fn read_lsm_index_cached<S: crate::storage::Storage>(
    grid: &crate::grid::Grid<S>,
    ptr: crate::grid::BlockPointer,
    height: u8,
    max_fanout: usize,
    index_cache: &std::cell::RefCell<LsmIndexCache>,
) -> Result<LsmIndexChildren, GridForestError> {
    if let Some(children) = index_cache.borrow().get(ptr, height) {
        return Ok(children);
    }
    #[cfg(test)]
    record_grid_read(|s| s.lsm_index_blocks += 1);
    let payload = grid.read_block(ptr, crate::grid::UserBlockKind::TableIndex)?;
    let decoded = decode_lsm_index_block(&payload, height, max_fanout)?;
    let children: LsmIndexChildren = std::sync::Arc::from(decoded);
    index_cache
        .borrow_mut()
        .insert(ptr, height, std::sync::Arc::clone(&children));
    Ok(children)
}

fn lookup_lsm_data_ptr<S: crate::storage::Storage>(
    grid: &crate::grid::Grid<S>,
    meta: &LsmLevelMeta,
    key: Hash,
    config: GridForestConfig,
    index_cache: &std::cell::RefCell<LsmIndexCache>,
) -> Result<Option<crate::grid::BlockPointer>, GridForestError> {
    let mut current_ptr = meta.root;
    for level in (1..=meta.tree_height).rev() {
        let children = read_lsm_index_cached(
            grid,
            current_ptr,
            level,
            config.lsm_index_fanout,
            index_cache,
        )?;
        let idx = children.partition_point(|&(first_key, _)| first_key <= key);
        if idx == 0 {
            return Ok(None);
        }
        current_ptr = children[idx - 1].1;
    }
    Ok(Some(current_ptr))
}

fn lookup_lsm_table<S: crate::storage::Storage>(
    grid: &crate::grid::Grid<S>,
    meta: &LsmLevelMeta,
    filter: Option<&LsmFilter>,
    index_cache: &std::cell::RefCell<LsmIndexCache>,
    read_scratch: &mut crate::grid::RunScratch,
    sorted_keys: &[Hash],
    config: GridForestConfig,
) -> Result<Vec<LsmLookup>, GridForestError> {
    assert!(sorted_keys.is_sorted());
    assert_eq!(meta.filter.is_some(), filter.is_some());
    let mut candidates: Vec<(crate::grid::BlockPointer, usize)> = Vec::new();
    for (key_index, &key) in sorted_keys.iter().enumerate() {
        if key < meta.min_key || key > meta.max_key {
            continue;
        }
        if let Some(filter) = filter
            && !filter.contains(&key)
        {
            continue;
        }
        if let Some(data_ptr) = lookup_lsm_data_ptr(grid, meta, key, config, index_cache)? {
            candidates.push((data_ptr, key_index));
        }
    }
    candidates.sort_unstable_by_key(|&(data_ptr, key_index)| (data_ptr.address, key_index));
    let block_groups: Vec<&[(crate::grid::BlockPointer, usize)]> =
        candidates.chunk_by(|a, b| a.0 == b.0).collect();

    let mut lookups = vec![LsmLookup::NotFound; sorted_keys.len()];
    for window in block_groups.chunks(LSM_LOOKUP_READ_BLOCKS_MAX) {
        let data_ptrs: Vec<crate::grid::BlockPointer> =
            window.iter().map(|group| group[0].0).collect();
        #[cfg(test)]
        {
            let count = usize_to_u64(data_ptrs.len());
            match lsm_lookup_kind() {
                LsmLookupKind::Delete => record_grid_read(|s| s.lsm_data_delete_blocks += count),
                LsmLookupKind::Add => record_grid_read(|s| s.lsm_data_add_blocks += count),
            }
        }
        let payloads = read_grid_blocks_parallel(
            grid,
            &data_ptrs,
            crate::grid::UserBlockKind::TableData,
            read_scratch,
        )?;
        assert_eq!(payloads.len(), window.len());
        for (payload, group) in payloads.iter().zip(window) {
            let entries = decode_lsm_data_block(payload, config.lsm_entries_per_block)?;
            for &(_, key_index) in *group {
                let key = sorted_keys[key_index];
                if let Ok(entry_index) = entries.binary_search_by_key(&key, |&(k, _)| k) {
                    lookups[key_index] = match entries[entry_index].1 {
                        Some(stable_pos) => LsmLookup::Live(stable_pos),
                        None => LsmLookup::Tombstone,
                    };
                }
            }
        }
    }
    Ok(lookups)
}

#[expect(clippy::too_many_arguments)]
fn lookup_lsm_levels<S: crate::storage::Storage>(
    grid: &crate::grid::Grid<S>,
    dirty_leaves: &std::collections::BTreeMap<Hash, Option<u64>>,
    levels: &LsmLevels,
    filters: &LsmFilters,
    index_cache: &std::cell::RefCell<LsmIndexCache>,
    read_scratch: &std::cell::RefCell<crate::grid::RunScratch>,
    keys: &[Hash],
    config: GridForestConfig,
) -> Result<Vec<Option<u64>>, GridForestError> {
    let mut positions = vec![None; keys.len()];
    let mut unresolved: Vec<(Hash, usize)> = Vec::new();
    for (position_index, &key) in keys.iter().enumerate() {
        match dirty_leaves.get(&key) {
            Some(&entry) => positions[position_index] = entry,
            None => unresolved.push((key, position_index)),
        }
    }
    unresolved.sort_unstable();

    let mut scratch = read_scratch.borrow_mut();
    for (level, filter) in levels.iter().zip(filters) {
        let Some(meta) = level else {
            assert!(filter.is_none());
            continue;
        };
        if unresolved.is_empty() {
            break;
        }
        let sorted_keys: Vec<Hash> = unresolved.iter().map(|&(key, _)| key).collect();
        let lookups = lookup_lsm_table(
            grid,
            meta,
            filter.as_deref(),
            index_cache,
            &mut scratch,
            &sorted_keys,
            config,
        )?;
        assert_eq!(lookups.len(), unresolved.len());
        unresolved = unresolved
            .into_iter()
            .zip(lookups)
            .filter_map(|((key, position_index), lookup)| match lookup {
                LsmLookup::Live(stable_pos) => {
                    positions[position_index] = Some(stable_pos);
                    None
                }
                LsmLookup::Tombstone => None,
                LsmLookup::NotFound => Some((key, position_index)),
            })
            .collect();
    }
    Ok(positions)
}

fn read_lsm_index_for_compaction<S: crate::storage::Storage>(
    grid: &crate::grid::Grid<S>,
    ptr: crate::grid::BlockPointer,
    height: u8,
    max_fanout: usize,
    index_cache: &std::cell::RefCell<LsmIndexCache>,
) -> Result<LsmIndexChildren, GridForestError> {
    if let Some(cached) = index_cache.borrow().get(ptr, height) {
        return Ok(cached);
    }
    #[cfg(test)]
    record_grid_read(|s| s.lsm_compaction_index_blocks += 1);
    let payload = grid.read_block(ptr, crate::grid::UserBlockKind::TableIndex)?;
    Ok(std::sync::Arc::from(decode_lsm_index_block(
        &payload, height, max_fanout,
    )?))
}

fn read_lsm_table_entries_and_release<S: crate::storage::Storage>(
    grid: &mut crate::grid::Grid<S>,
    meta: &LsmLevelMeta,
    config: GridForestConfig,
    index_cache: &std::cell::RefCell<LsmIndexCache>,
    read_scratch: &mut crate::grid::RunScratch,
) -> Result<Vec<(Hash, Option<u64>)>, GridForestError> {
    let mut stream = LsmTableStream::open(grid, meta, config, index_cache)?;
    let cap = usize::try_from(meta.entry_count)
        .unwrap_or(0)
        .min(LSM_COMPACTION_IN_MEMORY_ENTRIES_MAX);
    let mut entries = Vec::with_capacity(cap);
    while stream.peek(grid, index_cache, read_scratch)?.is_some() {
        let entry = stream.pop().expect("peeked entry exists");
        entries.push(entry);
        assert!(usize_to_u64(entries.len()) <= meta.entry_count);
    }
    if usize_to_u64(entries.len()) != meta.entry_count {
        return Err(GridForestError::Corrupt(
            GridForestCorruptReason::LsmDataBlock,
        ));
    }
    Ok(entries)
}

#[cfg(test)]
fn collect_lsm_subtree_pointers<S: crate::storage::Storage>(
    grid: &crate::grid::Grid<S>,
    ptr: crate::grid::BlockPointer,
    height: u8,
    config: GridForestConfig,
    out: &mut Vec<crate::grid::BlockPointer>,
) -> Result<(), GridForestError> {
    out.push(ptr);
    if height == 0 {
        return Ok(());
    }
    record_grid_read(|s| s.lsm_compaction_index_blocks += 1);
    let payload = grid.read_block(ptr, crate::grid::UserBlockKind::TableIndex)?;
    let children = decode_lsm_index_block(&payload, height, config.lsm_index_fanout)?;
    for (_, child_ptr) in children {
        collect_lsm_subtree_pointers(grid, child_ptr, height - 1, config, out)?;
    }
    Ok(())
}

fn merge_lsm_entries(
    newer: Vec<(Hash, Option<u64>)>,
    older: Vec<(Hash, Option<u64>)>,
) -> Vec<(Hash, Option<u64>)> {
    let mut merged = Vec::with_capacity(newer.len() + older.len());
    let mut new_iter = newer.into_iter().peekable();
    let mut old_iter = older.into_iter().peekable();
    while let (Some(&(new_k, _)), Some(&(old_k, _))) = (new_iter.peek(), old_iter.peek()) {
        match new_k.cmp(&old_k) {
            std::cmp::Ordering::Less => {
                if let Some(item) = new_iter.next() {
                    merged.push(item);
                }
            }
            std::cmp::Ordering::Greater => {
                if let Some(item) = old_iter.next() {
                    merged.push(item);
                }
            }
            std::cmp::Ordering::Equal => {
                if let Some(item) = new_iter.next() {
                    merged.push(item);
                }
                let _ = old_iter.next();
            }
        }
    }
    merged.extend(new_iter);
    merged.extend(old_iter);
    merged
}

struct LsmIndexCursorFrame {
    height: u8,
    children: LsmIndexChildren,
    next_idx: usize,
}

enum LsmTableSource {
    SingleLeaf(Option<crate::grid::BlockPointer>),
    IndexCursor(Vec<LsmIndexCursorFrame>),
}

struct LsmTableStream {
    source: LsmTableSource,
    buf: std::collections::VecDeque<(Hash, Option<u64>)>,
    expected_entries: u64,
    emitted_entries: u64,
    last_decoded_key: Option<Hash>,
    entries_per_block: usize,
    index_fanout: usize,
}

impl LsmTableStream {
    fn open<S: crate::storage::Storage>(
        grid: &mut crate::grid::Grid<S>,
        meta: &LsmLevelMeta,
        config: GridForestConfig,
        index_cache: &std::cell::RefCell<LsmIndexCache>,
    ) -> Result<Self, GridForestError> {
        assert!(meta.entry_count >= 1);
        assert!(meta.tree_height <= LSM_TREE_HEIGHT_MAX);
        if let Some(filter_ref) = meta.filter {
            release_lsm_filter(grid, filter_ref)?;
        }
        let source = if meta.tree_height == 0 {
            LsmTableSource::SingleLeaf(Some(meta.root))
        } else {
            let children = read_lsm_index_for_compaction(
                grid,
                meta.root,
                meta.tree_height,
                config.lsm_index_fanout,
                index_cache,
            )?;
            release_grid_block(
                grid,
                meta.root.address,
                GridForestCorruptReason::LsmIndexBlock,
            )?;
            let mut cursor = Vec::with_capacity(usize::from(meta.tree_height));
            cursor.push(LsmIndexCursorFrame {
                height: meta.tree_height,
                children,
                next_idx: 0,
            });
            LsmTableSource::IndexCursor(cursor)
        };
        Ok(Self {
            source,
            buf: std::collections::VecDeque::new(),
            expected_entries: meta.entry_count,
            emitted_entries: 0,
            last_decoded_key: None,
            entries_per_block: config.lsm_entries_per_block,
            index_fanout: config.lsm_index_fanout,
        })
    }

    fn memory_bytes(&self) -> usize {
        let buf_bytes = self.buf.len() * size_of::<(Hash, Option<u64>)>();
        let cursor_bytes: usize = match &self.source {
            LsmTableSource::SingleLeaf(_) => 0,
            LsmTableSource::IndexCursor(cursor) => cursor
                .iter()
                .map(|frame| {
                    frame.children.len() * size_of::<(Hash, crate::grid::BlockPointer)>() + 128
                })
                .sum(),
        };
        buf_bytes.saturating_add(cursor_bytes)
    }

    fn next_data_ptrs<S: crate::storage::Storage>(
        &mut self,
        grid: &mut crate::grid::Grid<S>,
        index_cache: &std::cell::RefCell<LsmIndexCache>,
        out: &mut Vec<crate::grid::BlockPointer>,
        max_count: usize,
    ) -> Result<(), GridForestError> {
        assert!(max_count >= 1);
        out.clear();
        let cursor = match &mut self.source {
            LsmTableSource::SingleLeaf(leaf_opt) => {
                if let Some(leaf) = leaf_opt.take() {
                    out.push(leaf);
                }
                return Ok(());
            }
            LsmTableSource::IndexCursor(cursor) => cursor,
        };
        let steps_max = max_count
            .saturating_mul(2 * usize::from(LSM_TREE_HEIGHT_MAX) + 1)
            .saturating_add(usize::from(LSM_TREE_HEIGHT_MAX));
        let mut steps = 0usize;
        while out.len() < max_count {
            let Some(top) = cursor.last_mut() else {
                break;
            };
            steps += 1;
            assert!(steps <= steps_max);
            if top.next_idx >= top.children.len() {
                cursor.pop();
                continue;
            }
            let child_ptr = top.children[top.next_idx].1;
            let child_height = top.height - 1;
            top.next_idx += 1;
            if child_height == 0 {
                out.push(child_ptr);
            } else {
                let children = read_lsm_index_for_compaction(
                    grid,
                    child_ptr,
                    child_height,
                    self.index_fanout,
                    index_cache,
                )?;
                release_grid_block(
                    grid,
                    child_ptr.address,
                    GridForestCorruptReason::LsmIndexBlock,
                )?;
                assert!(cursor.len() < usize::from(LSM_TREE_HEIGHT_MAX));
                cursor.push(LsmIndexCursorFrame {
                    height: child_height,
                    children,
                    next_idx: 0,
                });
            }
        }
        Ok(())
    }

    fn refill<S: crate::storage::Storage>(
        &mut self,
        grid: &mut crate::grid::Grid<S>,
        index_cache: &std::cell::RefCell<LsmIndexCache>,
        read_scratch: &mut crate::grid::RunScratch,
    ) -> Result<bool, GridForestError> {
        if !self.buf.is_empty() {
            return Ok(false);
        }
        let mut window = Vec::with_capacity(LSM_COMPACTION_READ_BLOCKS_MAX);
        self.next_data_ptrs(
            grid,
            index_cache,
            &mut window,
            LSM_COMPACTION_READ_BLOCKS_MAX,
        )?;
        if window.is_empty() {
            return Ok(false);
        }
        #[cfg(test)]
        record_grid_read(|s| s.lsm_compaction_data_blocks += usize_to_u64(window.len()));
        let payloads = read_grid_blocks_parallel(
            grid,
            &window,
            crate::grid::UserBlockKind::TableData,
            read_scratch,
        )?;
        for ptr in window {
            release_grid_block(grid, ptr.address, GridForestCorruptReason::LsmDataBlock)?;
        }
        for payload in payloads {
            let decoded = decode_lsm_data_block(&payload, self.entries_per_block)?;
            if let (Some(prev_key), Some(&(first_key, _))) =
                (self.last_decoded_key, decoded.first())
                && first_key <= prev_key
            {
                return Err(GridForestError::Corrupt(
                    GridForestCorruptReason::LsmDataBlock,
                ));
            }
            if let Some(&(last_key, _)) = decoded.last() {
                self.last_decoded_key = Some(last_key);
            }
            self.buf.extend(decoded);
            if self
                .emitted_entries
                .saturating_add(usize_to_u64(self.buf.len()))
                > self.expected_entries
            {
                return Err(GridForestError::Corrupt(
                    GridForestCorruptReason::LsmDataBlock,
                ));
            }
        }
        Ok(true)
    }

    fn peek<S: crate::storage::Storage>(
        &mut self,
        grid: &mut crate::grid::Grid<S>,
        index_cache: &std::cell::RefCell<LsmIndexCache>,
        read_scratch: &mut crate::grid::RunScratch,
    ) -> Result<Option<(Hash, Option<u64>)>, GridForestError> {
        if self.buf.is_empty() {
            let _ = self.refill(grid, index_cache, read_scratch)?;
        }
        if let Some(&entry) = self.buf.front() {
            return Ok(Some(entry));
        }
        if self.emitted_entries != self.expected_entries {
            return Err(GridForestError::Corrupt(
                GridForestCorruptReason::LsmDataBlock,
            ));
        }
        Ok(None)
    }

    fn pop(&mut self) -> Option<(Hash, Option<u64>)> {
        let entry = self.buf.pop_front()?;
        self.emitted_entries += 1;
        Some(entry)
    }
}

struct StreamingLsmTableWriter {
    config: GridForestConfig,
    current_chunk: Vec<(Hash, Option<u64>)>,
    batch_bufs: Vec<Vec<u8>>,
    batch_keys: Vec<Hash>,
    index_writer: StreamingLsmIndexWriter,
    filter_writer: StreamingLsmFilterWriter,
    entry_count: u64,
    min_key: Option<Hash>,
    max_key: Option<Hash>,
}

impl StreamingLsmTableWriter {
    fn new(config: GridForestConfig, allow_filter: bool, max_filter_bytes: usize) -> Self {
        Self::with_filter_limits(
            config,
            allow_filter,
            LSM_FILTER_SHARD_KEYS_MAX,
            LSM_FILTER_KEYS_MAX,
            max_filter_bytes,
        )
    }

    fn with_filter_limits(
        config: GridForestConfig,
        allow_filter: bool,
        shard_keys_max: usize,
        max_filter_keys: usize,
        max_filter_bytes: usize,
    ) -> Self {
        Self {
            config,
            current_chunk: Vec::with_capacity(config.lsm_entries_per_block),
            batch_bufs: Vec::with_capacity(crate::grid::WRITE_BATCH_BLOCKS_MAX),
            batch_keys: Vec::with_capacity(crate::grid::WRITE_BATCH_BLOCKS_MAX),
            index_writer: StreamingLsmIndexWriter::new(config.lsm_index_fanout),
            filter_writer: StreamingLsmFilterWriter::new(
                allow_filter,
                shard_keys_max,
                max_filter_keys,
                max_filter_bytes,
            ),
            entry_count: 0,
            min_key: None,
            max_key: None,
        }
    }

    fn non_filter_memory_bytes_of(
        current_chunk: &[(Hash, Option<u64>)],
        batch_bufs: &[Vec<u8>],
        index_writer: &StreamingLsmIndexWriter,
    ) -> usize {
        let chunk_bytes = size_of_val(current_chunk);
        let batch_bytes: usize = batch_bufs.iter().map(Vec::len).sum();
        chunk_bytes
            .saturating_add(batch_bytes)
            .saturating_add(index_writer.memory_bytes())
    }

    fn memory_bytes(&self) -> usize {
        Self::non_filter_memory_bytes_of(&self.current_chunk, &self.batch_bufs, &self.index_writer)
            .saturating_add(self.filter_writer.memory_bytes())
    }

    fn flush_write_batch<S: crate::storage::Storage>(
        &mut self,
        grid: &mut crate::grid::Grid<S>,
    ) -> Result<(), GridForestError> {
        if self.batch_bufs.is_empty() {
            return Ok(());
        }
        let refs: Vec<(crate::grid::UserBlockKind, &[u8])> = self
            .batch_bufs
            .iter()
            .map(|b| (crate::grid::UserBlockKind::TableData, b.as_slice()))
            .collect();
        let ptrs = grid.write_blocks(&refs)?;
        for (key, ptr) in self.batch_keys.drain(..).zip(ptrs) {
            self.index_writer.push_data_block(grid, key, ptr)?;
        }
        self.batch_bufs.clear();
        Ok(())
    }

    fn push<S: crate::storage::Storage>(
        &mut self,
        grid: &mut crate::grid::Grid<S>,
        key: Hash,
        value: Option<u64>,
        check_memory: &mut impl FnMut(usize, usize),
    ) -> Result<(), GridForestError> {
        if let Some(prev_key) = self.max_key {
            assert!(key > prev_key);
        } else {
            self.min_key = Some(key);
        }
        assert!(self.current_chunk.len() < self.config.lsm_entries_per_block);
        self.max_key = Some(key);
        self.entry_count += 1;
        let current_chunk = &self.current_chunk;
        let batch_bufs = &self.batch_bufs;
        let index_writer = &self.index_writer;
        self.filter_writer
            .push(grid, key, &mut |filter_bytes, extra_bytes| {
                let non_filter_bytes =
                    Self::non_filter_memory_bytes_of(current_chunk, batch_bufs, index_writer);
                check_memory(non_filter_bytes.saturating_add(filter_bytes), extra_bytes);
            })?;
        self.current_chunk.push((key, value));
        if self.current_chunk.len() == self.config.lsm_entries_per_block {
            let encoded = encode_lsm_data_block(&self.current_chunk)?;
            self.batch_keys.push(self.current_chunk[0].0);
            self.batch_bufs.push(encoded);
            self.current_chunk.clear();
            if self.batch_bufs.len() == crate::grid::WRITE_BATCH_BLOCKS_MAX {
                self.flush_write_batch(grid)?;
            }
        }
        Ok(())
    }

    fn finish<S: crate::storage::Storage>(
        mut self,
        grid: &mut crate::grid::Grid<S>,
        check_memory: &mut impl FnMut(usize, usize),
    ) -> Result<Option<(LsmLevelMeta, Option<LsmFilter>)>, GridForestError> {
        if self.entry_count == 0 {
            return Ok(None);
        }
        if !self.current_chunk.is_empty() {
            let encoded = encode_lsm_data_block(&self.current_chunk)?;
            self.batch_keys.push(self.current_chunk[0].0);
            self.batch_bufs.push(encoded);
            self.current_chunk.clear();
        }
        self.flush_write_batch(grid)?;
        assert!(self.current_chunk.is_empty());
        assert!(self.batch_bufs.is_empty());
        let (root, tree_height) = self.index_writer.finish(grid)?;
        let (filter_ref, filter) = match self.filter_writer.finish(grid, check_memory)? {
            Some((filter_ref, filter)) => (Some(filter_ref), Some(filter)),
            None => (None, None),
        };
        let min_key = self.min_key.expect("non-empty writer has min_key");
        let max_key = self.max_key.expect("non-empty writer has max_key");
        assert!(min_key <= max_key);
        Ok(Some((
            LsmLevelMeta {
                root,
                tree_height,
                entry_count: self.entry_count,
                min_key,
                max_key,
                filter: filter_ref,
            },
            filter,
        )))
    }
}

fn check_compaction_memory(
    resident_memory_bytes: usize,
    streams_bytes: usize,
    writer_bytes: usize,
    extra_bytes: usize,
) {
    let scratch_bytes = streams_bytes
        .saturating_add(writer_bytes)
        .saturating_add(extra_bytes);
    assert!(scratch_bytes <= LSM_COMPACTION_SCRATCH_BYTES_MAX);
    let total_bytes = resident_memory_bytes.saturating_add(scratch_bytes);
    assert!(total_bytes <= GRID_FOREST_MEMORY_BYTES_MAX);
    #[cfg(test)]
    record_grid_memory(total_bytes, scratch_bytes);
}

#[expect(clippy::too_many_arguments)]
fn flush_lsm_streaming<S: crate::storage::Storage>(
    grid: &mut crate::grid::Grid<S>,
    levels: &mut LsmLevels,
    filters: &mut LsmFilters,
    dirty_leaves: &std::collections::BTreeMap<Hash, Option<u64>>,
    target_level: usize,
    config: GridForestConfig,
    index_cache: &std::cell::RefCell<LsmIndexCache>,
    read_scratch: &mut crate::grid::RunScratch,
    resident_memory_bytes: usize,
) -> Result<(), GridForestError> {
    assert!(target_level < LSM_LEVELS_MAX);
    let has_deeper = levels[target_level + 1..].iter().any(Option::is_some);
    let mut streams: Vec<LsmTableStream> = Vec::with_capacity(target_level + 1);
    let mut input_entries_max = usize_to_u64(dirty_leaves.len());
    let mut max_possible_overwrites = usize_to_u64(dirty_leaves.len());
    let mut deepest_entries = 0u64;
    for level_idx in 0..=target_level {
        if let Some(meta) = levels[level_idx].take() {
            filters[level_idx] = None;
            input_entries_max = input_entries_max.saturating_add(meta.entry_count);
            if level_idx == target_level {
                deepest_entries = meta.entry_count;
            } else {
                max_possible_overwrites = max_possible_overwrites.saturating_add(meta.entry_count);
            }
            streams.push(LsmTableStream::open(grid, &meta, config, index_cache)?);
        }
    }
    let min_possible_entries = deepest_entries.saturating_sub(max_possible_overwrites);
    let retained_filter_bytes = lsm_filters_memory_bytes(filters);
    let max_filter_bytes = LSM_FILTERS_BYTES_MAX.saturating_sub(retained_filter_bytes);
    let allow_filter = min_possible_entries <= usize_to_u64(LSM_FILTER_KEYS_MAX)
        && max_filter_bytes >= LSM_FILTER_ENCODED_MIN;
    let mut writer = StreamingLsmTableWriter::new(config, allow_filter, max_filter_bytes);
    let mut dirty_iter = dirty_leaves.iter().peekable();
    let mut iterations: u64 = 0;

    loop {
        let mut min_key: Option<Hash> = dirty_iter.peek().map(|&(&k, _)| k);
        let mut refilled_any = false;
        for stream in &mut streams {
            if stream.buf.is_empty() && stream.refill(grid, index_cache, read_scratch)? {
                refilled_any = true;
            }
            if let Some((k, _)) = stream.peek(grid, index_cache, read_scratch)?
                && min_key.is_none_or(|cur| k < cur)
            {
                min_key = Some(k);
            }
        }
        if refilled_any {
            let streams_bytes: usize = streams.iter().map(LsmTableStream::memory_bytes).sum();
            check_compaction_memory(
                resident_memory_bytes,
                streams_bytes,
                writer.memory_bytes(),
                LSM_COMPACTION_IO_BYTES_MAX,
            );
        }
        let Some(chosen_key) = min_key else {
            break;
        };
        iterations += 1;
        assert!(iterations <= input_entries_max);
        let mut chosen_value: Option<Option<u64>> = None;
        if let Some(&(&k, &v)) = dirty_iter.peek()
            && k == chosen_key
        {
            chosen_value = Some(v);
            let _ = dirty_iter.next();
        }
        for stream in &mut streams {
            if let Some((k, v)) = stream.peek(grid, index_cache, read_scratch)?
                && k == chosen_key
            {
                if chosen_value.is_none() {
                    chosen_value = Some(v);
                }
                let _ = stream.pop();
            }
        }
        let value = chosen_value.expect("min_key came from at least one source");
        if has_deeper || value.is_some() {
            writer.push(grid, chosen_key, value, &mut |writer_bytes, extra_bytes| {
                let streams_bytes: usize = streams.iter().map(LsmTableStream::memory_bytes).sum();
                check_compaction_memory(
                    resident_memory_bytes,
                    streams_bytes,
                    writer_bytes,
                    extra_bytes,
                );
            })?;
        }
    }

    drop(streams);
    if let Some((new_meta, new_filter)) =
        writer.finish(grid, &mut |writer_bytes, extra_bytes| {
            check_compaction_memory(resident_memory_bytes, 0, writer_bytes, extra_bytes);
        })?
    {
        assert!(new_meta.entry_count <= input_entries_max);
        levels[target_level] = Some(new_meta);
        filters[target_level] = new_filter.map(std::sync::Arc::new);
    }
    assert!(lsm_filters_memory_bytes(filters) <= LSM_FILTERS_BYTES_MAX);
    Ok(())
}

#[expect(clippy::too_many_arguments)]
fn flush_lsm_updates<S: crate::storage::Storage>(
    grid: &mut crate::grid::Grid<S>,
    committed_levels: &LsmLevels,
    committed_filters: &LsmFilters,
    dirty_leaves: &std::collections::BTreeMap<Hash, Option<u64>>,
    config: GridForestConfig,
    index_cache: &std::cell::RefCell<LsmIndexCache>,
    read_scratch: &mut crate::grid::RunScratch,
    resident_memory_bytes: usize,
) -> Result<(LsmLevels, LsmFilters), GridForestError> {
    let mut levels = *committed_levels;
    let mut filters = committed_filters.clone();
    if dirty_leaves.is_empty() {
        return Ok((levels, filters));
    }

    let mut upper_bound = usize_to_u64(dirty_leaves.len());
    let mut est_target = 0usize;
    loop {
        if let Some(meta) = levels[est_target] {
            upper_bound = upper_bound.saturating_add(meta.entry_count);
        }
        let cap = usize_to_u64(lsm_level_capacity(config.lsm_l0_entries_max, est_target));
        if upper_bound <= cap || est_target + 1 == LSM_LEVELS_MAX {
            break;
        }
        est_target += 1;
    }

    if upper_bound > usize_to_u64(LSM_COMPACTION_IN_MEMORY_ENTRIES_MAX) {
        flush_lsm_streaming(
            grid,
            &mut levels,
            &mut filters,
            dirty_leaves,
            est_target,
            config,
            index_cache,
            read_scratch,
            resident_memory_bytes,
        )?;
        return Ok((levels, filters));
    }

    let mut incoming: Vec<(Hash, Option<u64>)> = dirty_leaves
        .iter()
        .map(|(&key, &value)| (key, value))
        .collect();
    let mut level_idx: usize = 0;
    while !incoming.is_empty() {
        let has_deeper = levels[level_idx + 1..].iter().any(Option::is_some);
        if let Some(meta) = levels[level_idx].take() {
            filters[level_idx] = None;
            let existing =
                read_lsm_table_entries_and_release(grid, &meta, config, index_cache, read_scratch)?;
            incoming = merge_lsm_entries(incoming, existing);
        }
        if !has_deeper {
            incoming.retain(|&(_, value)| value.is_some());
        }
        if incoming.is_empty() {
            break;
        }
        let capacity = lsm_level_capacity(config.lsm_l0_entries_max, level_idx);
        if incoming.len() <= capacity || level_idx + 1 == LSM_LEVELS_MAX {
            let retained_filter_bytes = lsm_filters_memory_bytes(&filters);
            let max_filter_bytes = LSM_FILTERS_BYTES_MAX.saturating_sub(retained_filter_bytes);
            let incoming_bytes = incoming
                .len()
                .saturating_mul(size_of::<(Hash, Option<u64>)>());
            let mut check_mem = |writer_bytes: usize, extra_bytes: usize| {
                check_compaction_memory(
                    resident_memory_bytes,
                    incoming_bytes,
                    writer_bytes,
                    extra_bytes,
                );
            };
            let (new_meta, new_filter) = write_lsm_table_with_filter_budget(
                grid,
                &incoming,
                config,
                max_filter_bytes,
                &mut check_mem,
            )?;
            levels[level_idx] = Some(new_meta);
            filters[level_idx] = new_filter.map(std::sync::Arc::new);
            break;
        }
        level_idx += 1;
    }
    assert!(lsm_filters_memory_bytes(&filters) <= LSM_FILTERS_BYTES_MAX);
    Ok((levels, filters))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct ForestTip {
    pub(crate) height: u32,
    pub(crate) block_hash: [u8; 32],
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct ForestManifest {
    config: GridForestConfig,
    tip: Option<ForestTip>,
    num_leaves: u64,
    live_leaves_count: u64,
    undo_ptrs: Vec<crate::grid::BlockPointer>,
    row_roots: Vec<crate::grid::BlockPointer>,
    lsm_levels: LsmLevels,
    proof_state: Option<crate::utreexo_bridge::ProofManifestState>,
}

impl ForestManifest {
    fn empty(config: GridForestConfig) -> ForestManifest {
        ForestManifest {
            config,
            tip: None,
            num_leaves: 0,
            live_leaves_count: 0,
            undo_ptrs: Vec::new(),
            row_roots: Vec::new(),
            lsm_levels: [None; LSM_LEVELS_MAX],
            proof_state: None,
        }
    }

    fn tip_height(&self) -> Option<u32> {
        self.tip.map(|tip| tip.height)
    }
}

fn encode_manifest(manifest: &ForestManifest) -> Result<Vec<u8>, GridForestError> {
    manifest.config.validate()?;
    let Ok(slots_per_chunk) = u32::try_from(manifest.config.slots_per_chunk) else {
        return Err(GridForestError::Corrupt(GridForestCorruptReason::Manifest));
    };
    let Ok(ptr_fanout) = u32::try_from(manifest.config.ptr_fanout) else {
        return Err(GridForestError::Corrupt(GridForestCorruptReason::Manifest));
    };
    let Ok(lsm_entries_per_block) = u32::try_from(manifest.config.lsm_entries_per_block) else {
        return Err(GridForestError::Corrupt(GridForestCorruptReason::Manifest));
    };
    let Ok(lsm_index_fanout) = u32::try_from(manifest.config.lsm_index_fanout) else {
        return Err(GridForestError::Corrupt(GridForestCorruptReason::Manifest));
    };
    let Ok(lsm_l0_entries_max) = u32::try_from(manifest.config.lsm_l0_entries_max) else {
        return Err(GridForestError::Corrupt(GridForestCorruptReason::Manifest));
    };
    if manifest.row_roots.len() > usize::from(FOREST_ROWS_MAX) + 1
        || manifest.undo_ptrs.len() > UNDO_HISTORY_MAX
    {
        return Err(GridForestError::Corrupt(GridForestCorruptReason::Manifest));
    }
    let Ok(row_count) = u8::try_from(manifest.row_roots.len()) else {
        return Err(GridForestError::Corrupt(GridForestCorruptReason::Manifest));
    };
    let Ok(undo_count) = u32::try_from(manifest.undo_ptrs.len()) else {
        return Err(GridForestError::Corrupt(GridForestCorruptReason::Manifest));
    };
    let mut out = Vec::with_capacity(
        MANIFEST_FIXED_SIZE
            + manifest.undo_ptrs.len() * GRID_BLOCK_POINTER_SIZE
            + manifest.row_roots.len() * GRID_BLOCK_POINTER_SIZE
            + LSM_LEVELS_MAX * LSM_LEVEL_META_ENCODED_MAX,
    );
    out.extend_from_slice(&GRID_MANIFEST_MAGIC);
    out.extend_from_slice(&GRID_FOREST_FORMAT_VERSION.to_le_bytes());
    out.extend_from_slice(&slots_per_chunk.to_le_bytes());
    out.extend_from_slice(&ptr_fanout.to_le_bytes());
    out.extend_from_slice(&lsm_entries_per_block.to_le_bytes());
    out.extend_from_slice(&lsm_index_fanout.to_le_bytes());
    out.extend_from_slice(&lsm_l0_entries_max.to_le_bytes());
    let (has_tip, tip_height_raw, tip_block_hash) = match manifest.tip {
        Some(tip) => (1u8, tip.height, tip.block_hash),
        None => (0u8, 0u32, [0u8; 32]),
    };
    out.push(has_tip);
    out.push(row_count);
    out.extend_from_slice(&[0u8; 2]);
    out.extend_from_slice(&tip_height_raw.to_le_bytes());
    out.extend_from_slice(&undo_count.to_le_bytes());
    out.extend_from_slice(&manifest.num_leaves.to_le_bytes());
    out.extend_from_slice(&manifest.live_leaves_count.to_le_bytes());
    out.extend_from_slice(&tip_block_hash);
    assert_eq!(out.len(), MANIFEST_FIXED_SIZE);
    for &undo_ptr in &manifest.undo_ptrs {
        encode_block_pointer(&mut out, undo_ptr);
    }
    for &row_root in &manifest.row_roots {
        encode_block_pointer(&mut out, row_root);
    }
    for level in manifest.lsm_levels {
        match level {
            None => out.push(0),
            Some(meta) => {
                out.push(1);
                encode_block_pointer(&mut out, meta.root);
                out.push(meta.tree_height);
                out.extend_from_slice(&meta.entry_count.to_le_bytes());
                out.extend_from_slice(&meta.min_key);
                out.extend_from_slice(&meta.max_key);
                match meta.filter {
                    None => out.push(0),
                    Some(filter_ref) => {
                        out.push(1);
                        encode_block_pointer(&mut out, filter_ref.root);
                        out.extend_from_slice(&filter_ref.encoded_len.to_le_bytes());
                    }
                }
            }
        }
    }
    match &manifest.proof_state {
        None => out.push(0),
        Some(proof_state) => {
            if !proof_state.matches_tip(manifest.tip) {
                return Err(GridForestError::Corrupt(GridForestCorruptReason::Manifest));
            }
            out.push(1);
            proof_state.encode_into(&mut out);
        }
    }
    assert!(out.len() <= crate::grid::BLOCK_PAYLOAD_MAX);
    Ok(out)
}

fn decode_manifest(bytes: &[u8]) -> Result<ForestManifest, GridForestError> {
    let reason = GridForestCorruptReason::Manifest;
    let mut input = bytes;
    if *take_bytes::<4>(&mut input, reason)? != GRID_MANIFEST_MAGIC {
        return Err(GridForestError::Corrupt(reason));
    }
    let version = u32::from_le_bytes(*take_bytes::<4>(&mut input, reason)?);
    if version != GRID_FOREST_FORMAT_VERSION && version != GRID_FOREST_FORMAT_VERSION_V2 {
        return Err(GridForestError::Corrupt(reason));
    }
    let config = GridForestConfig {
        slots_per_chunk: u32_to_usize(u32::from_le_bytes(*take_bytes::<4>(&mut input, reason)?)),
        ptr_fanout: u32_to_usize(u32::from_le_bytes(*take_bytes::<4>(&mut input, reason)?)),
        lsm_entries_per_block: u32_to_usize(u32::from_le_bytes(*take_bytes::<4>(
            &mut input, reason,
        )?)),
        lsm_index_fanout: u32_to_usize(u32::from_le_bytes(*take_bytes::<4>(&mut input, reason)?)),
        lsm_l0_entries_max: u32_to_usize(u32::from_le_bytes(*take_bytes::<4>(&mut input, reason)?)),
    };
    config.validate()?;
    let has_tip = take_bytes::<1>(&mut input, reason)?[0];
    let row_count = take_bytes::<1>(&mut input, reason)?[0];
    let reserved1 = *take_bytes::<2>(&mut input, reason)?;
    let tip_height_raw = u32::from_le_bytes(*take_bytes::<4>(&mut input, reason)?);
    let undo_count = u32_to_usize(u32::from_le_bytes(*take_bytes::<4>(&mut input, reason)?));
    let num_leaves = u64::from_le_bytes(*take_bytes::<8>(&mut input, reason)?);
    let live_leaves_count = u64::from_le_bytes(*take_bytes::<8>(&mut input, reason)?);
    let tip_block_hash = *take_bytes::<32>(&mut input, reason)?;
    if reserved1 != [0u8; 2]
        || undo_count > UNDO_HISTORY_MAX
        || num_leaves > LEAVES_MAX
        || live_leaves_count > num_leaves
        || row_count != row_count_for_leaves(num_leaves)
    {
        return Err(GridForestError::Corrupt(reason));
    }
    let tip = match has_tip {
        0 => {
            if tip_height_raw != 0
                || undo_count != 0
                || num_leaves != 0
                || tip_block_hash != [0u8; 32]
            {
                return Err(GridForestError::Corrupt(reason));
            }
            None
        }
        1 => {
            if usize_to_u64(undo_count) > u64::from(tip_height_raw) + 1 {
                return Err(GridForestError::Corrupt(reason));
            }
            Some(ForestTip {
                height: tip_height_raw,
                block_hash: tip_block_hash,
            })
        }
        _ => return Err(GridForestError::Corrupt(reason)),
    };
    let mut seen_addresses = std::collections::BTreeSet::new();
    let mut undo_ptrs = Vec::with_capacity(undo_count);
    for _ in 0..undo_count {
        let ptr = decode_block_pointer(&mut input, reason)?;
        if !seen_addresses.insert(ptr.address) {
            return Err(GridForestError::Corrupt(reason));
        }
        undo_ptrs.push(ptr);
    }
    let mut row_roots = Vec::with_capacity(usize::from(row_count));
    for _ in 0..row_count {
        let ptr = decode_block_pointer(&mut input, reason)?;
        if !seen_addresses.insert(ptr.address) {
            return Err(GridForestError::Corrupt(reason));
        }
        row_roots.push(ptr);
    }
    let mut lsm_levels = [None; LSM_LEVELS_MAX];
    for slot in &mut lsm_levels {
        let present = take_bytes::<1>(&mut input, reason)?[0];
        match present {
            0 => *slot = None,
            1 => {
                let root = decode_block_pointer(&mut input, reason)?;
                if !seen_addresses.insert(root.address) {
                    return Err(GridForestError::Corrupt(reason));
                }
                let tree_height = take_bytes::<1>(&mut input, reason)?[0];
                let entry_count = u64::from_le_bytes(*take_bytes::<8>(&mut input, reason)?);
                let min_key = *take_bytes::<32>(&mut input, reason)?;
                let max_key = *take_bytes::<32>(&mut input, reason)?;
                if tree_height > LSM_TREE_HEIGHT_MAX || entry_count == 0 || min_key > max_key {
                    return Err(GridForestError::Corrupt(reason));
                }
                let filter = if version == GRID_FOREST_FORMAT_VERSION_V2 {
                    None
                } else {
                    match take_bytes::<1>(&mut input, reason)?[0] {
                        0 => None,
                        1 => {
                            let filter_root = decode_block_pointer(&mut input, reason)?;
                            if !seen_addresses.insert(filter_root.address) {
                                return Err(GridForestError::Corrupt(reason));
                            }
                            let raw_len = u32::from_le_bytes(*take_bytes::<4>(&mut input, reason)?);
                            let Some(encoded_len) = LsmFilterLen::new(u32_to_usize(raw_len)) else {
                                return Err(GridForestError::Corrupt(reason));
                            };
                            if entry_count > u64::from(crate::utxo_forest::FILTER_KEYS_MAX) {
                                return Err(GridForestError::Corrupt(reason));
                            }
                            Some(LsmFilterRef {
                                root: filter_root,
                                encoded_len,
                            })
                        }
                        _ => return Err(GridForestError::Corrupt(reason)),
                    }
                };
                *slot = Some(LsmLevelMeta {
                    root,
                    tree_height,
                    entry_count,
                    min_key,
                    max_key,
                    filter,
                });
            }
            _ => return Err(GridForestError::Corrupt(reason)),
        }
    }
    let has_proof_state = take_bytes::<1>(&mut input, reason)?[0];
    let proof_state = match has_proof_state {
        0 => None,
        1 => {
            let Some(state) = crate::utreexo_bridge::ProofManifestState::decode(&mut input, tip)
            else {
                return Err(GridForestError::Corrupt(reason));
            };
            Some(state)
        }
        _ => return Err(GridForestError::Corrupt(reason)),
    };
    if !input.is_empty() {
        return Err(GridForestError::Corrupt(reason));
    }
    Ok(ForestManifest {
        config,
        tip,
        num_leaves,
        live_leaves_count,
        undo_ptrs,
        row_roots,
        lsm_levels,
        proof_state,
    })
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum AddDuplicateCheck {
    #[cfg(test)]
    DirtyAndLsm,
    DirtyOnly,
}

struct StagedApply<'a, S: crate::storage::Storage> {
    forest: &'a GridForest<S>,
    num_leaves: u64,
    live_leaves_count: u64,
    row_lengths: Vec<u64>,
    slots: std::collections::BTreeMap<(u8, u64), Option<Hash>>,
    leaves: std::collections::BTreeMap<Hash, Option<u64>>,
    adds_live: std::collections::BTreeMap<Hash, bool>,
    undo_saved: std::collections::BTreeMap<(u8, u64), Option<Hash>>,
    prev_num_leaves: u64,
}

impl<'a, S: crate::storage::Storage> StagedApply<'a, S> {
    fn new(
        forest: &'a GridForest<S>,
        adds: &[Hash],
        duplicate_check: AddDuplicateCheck,
    ) -> Result<StagedApply<'a, S>, GridForestError> {
        let adds_live = match duplicate_check {
            #[cfg(test)]
            AddDuplicateCheck::DirtyAndLsm => {
                set_lsm_lookup_kind(LsmLookupKind::Add);
                let lookup_result = forest.lookup_stable_positions(adds);
                set_lsm_lookup_kind(LsmLookupKind::Delete);
                let add_positions = lookup_result?;
                assert_eq!(add_positions.len(), adds.len());
                adds.iter()
                    .copied()
                    .zip(add_positions.iter().map(Option::is_some))
                    .collect()
            }
            AddDuplicateCheck::DirtyOnly => adds
                .iter()
                .copied()
                .map(|hash| {
                    let live = forest.dirty_leaves.get(&hash).copied().flatten().is_some();
                    (hash, live)
                })
                .collect(),
        };
        let row_count = usize::from(row_count_for_leaves(forest.working_num_leaves));
        let mut row_lengths = Vec::with_capacity(row_count);
        for row_usize in 0..row_count {
            row_lengths.push(forest.working_num_leaves >> row_usize);
        }
        Ok(StagedApply {
            forest,
            num_leaves: forest.working_num_leaves,
            live_leaves_count: forest.working_live_leaves_count,
            row_lengths,
            slots: std::collections::BTreeMap::new(),
            leaves: std::collections::BTreeMap::new(),
            adds_live,
            undo_saved: std::collections::BTreeMap::new(),
            prev_num_leaves: forest.working_num_leaves,
        })
    }

    fn is_leaf_live(&self, hash: Hash) -> Result<bool, GridForestError> {
        if let Some(entry) = self.leaves.get(&hash) {
            return Ok(entry.is_some());
        }
        let Some(&is_live) = self.adds_live.get(&hash) else {
            return Err(self.invariant_violation());
        };
        Ok(is_live)
    }

    #[cfg(test)]
    fn promote_subtree(&mut self, src_row: u8, src_col: u64) -> Result<(), GridForestError> {
        promote_subtree(self, src_row, src_col)
    }

    fn stump_roots(&mut self) -> Result<Vec<Option<Hash>>, GridForestError> {
        collect_stump_roots(self)
    }
}

impl<S: crate::storage::Storage> ForestReadBackend for StagedApply<'_, S> {
    type Error = GridForestError;

    fn num_leaves(&self) -> u64 {
        self.num_leaves
    }

    fn row_count(&self) -> usize {
        self.row_lengths.len()
    }

    fn get_coord(&mut self, row: u8, col: u64) -> Result<Option<Hash>, GridForestError> {
        let Some(&len) = self.row_lengths.get(usize::from(row)) else {
            return Ok(None);
        };
        if col >= len {
            return Ok(None);
        }
        if let Some(&val) = self.slots.get(&(row, col)) {
            return Ok(val);
        }
        self.forest.get_coord_cached(row, col)
    }

    fn invariant_violation(&self) -> GridForestError {
        GridForestError::Corrupt(GridForestCorruptReason::InvariantViolation)
    }
}

impl<S: crate::storage::Storage> ForestWriteBackend for StagedApply<'_, S> {
    fn set_coord(&mut self, row: u8, col: u64, value: Option<Hash>) -> Result<(), GridForestError> {
        let previous = self.get_coord(row, col)?;
        if col < (self.prev_num_leaves >> row) {
            self.undo_saved.entry((row, col)).or_insert(previous);
        }
        self.slots.insert((row, col), value);
        Ok(())
    }

    fn append_slot(&mut self, row: u8, value: Option<Hash>) -> Result<(), GridForestError> {
        let row_usize = usize::from(row);
        if self.row_lengths.len() == row_usize {
            self.row_lengths.push(0);
        }
        let col = self.row_lengths[row_usize];
        self.row_lengths[row_usize] = col + 1;
        self.slots.insert((row, col), value);
        Ok(())
    }

    fn live_leaves_count(&self) -> u64 {
        self.live_leaves_count
    }

    fn set_live_leaves_count(&mut self, count: u64) {
        self.live_leaves_count = count;
    }

    fn set_num_leaves(&mut self, count: u64) {
        self.num_leaves = count;
    }

    fn on_leaf_deleted(&mut self, hash: Hash, _row: u8, _col: u64) -> Result<(), GridForestError> {
        self.leaves.insert(hash, None);
        Ok(())
    }

    fn on_leaf_added(&mut self, hash: Hash, row: u8, col: u64) -> Result<(), GridForestError> {
        if self.is_leaf_live(hash)? {
            return Err(GridForestError::DuplicateLeafHash);
        }
        self.leaves
            .insert(hash, Some(coord_to_stable_pos(row, col)));
        Ok(())
    }

    fn on_leaf_moved(
        &mut self,
        hash: Hash,
        _from: (u8, u64),
        (row, col): (u8, u64),
    ) -> Result<(), GridForestError> {
        self.leaves
            .insert(hash, Some(coord_to_stable_pos(row, col)));
        Ok(())
    }
}

struct GridForestReadView<'a, S: crate::storage::Storage> {
    forest: &'a GridForest<S>,
}

impl<'a, S: crate::storage::Storage> GridForestReadView<'a, S> {
    fn new(forest: &'a GridForest<S>) -> Self {
        Self { forest }
    }
}

impl<S: crate::storage::Storage> ForestReadBackend for GridForestReadView<'_, S> {
    type Error = GridForestError;

    fn num_leaves(&self) -> u64 {
        self.forest.working_num_leaves
    }

    fn row_count(&self) -> usize {
        usize::from(row_count_for_leaves(self.forest.working_num_leaves))
    }

    fn get_coord(&mut self, row: u8, col: u64) -> Result<Option<Hash>, GridForestError> {
        self.forest.get_coord_cached(row, col)
    }

    fn invariant_violation(&self) -> GridForestError {
        GridForestError::Corrupt(GridForestCorruptReason::InvariantViolation)
    }
}

struct StagedCheckpoint {
    manifest: ForestManifest,
    lsm_filters: LsmFilters,
    manifest_ptr: crate::grid::BlockPointer,
}

#[derive(Debug)]
pub(crate) struct GridForest<S: crate::storage::Storage> {
    grid: crate::grid::Grid<S>,
    committed_manifest_ptr: Option<crate::grid::BlockPointer>,
    committed_manifest: ForestManifest,
    committed_lsm_filters: LsmFilters,
    lsm_index_cache: std::cell::RefCell<LsmIndexCache>,
    forest_ptr_cache: std::cell::RefCell<ForestPtrCache>,
    forest_chunk_cache: std::cell::RefCell<ForestChunkCache>,
    read_scratch: std::cell::RefCell<crate::grid::RunScratch>,
    working_tip: Option<ForestTip>,
    working_num_leaves: u64,
    working_live_leaves_count: u64,
    working_proof_state: Option<crate::utreexo_bridge::ProofManifestState>,
    dirty_slots: std::collections::BTreeMap<(u8, u64), Option<Hash>>,
    dirty_leaves: std::collections::BTreeMap<Hash, Option<u64>>,
    retained_committed_start: usize,
    retained_committed_end: usize,
    pending_undos: std::collections::VecDeque<ForestUndo>,
    dirty: bool,
}

impl<S: crate::storage::Storage> GridForest<S> {
    pub(crate) fn open(grid: crate::grid::Grid<S>) -> Result<GridForest<S>, GridForestError> {
        Self::open_with_config(grid, GridForestConfig::DEFAULT)
    }

    pub(crate) fn open_with_config(
        grid: crate::grid::Grid<S>,
        config: GridForestConfig,
    ) -> Result<GridForest<S>, GridForestError> {
        let (committed_manifest_ptr, committed_manifest) = match grid.user_root() {
            None => {
                config.validate()?;
                (None, ForestManifest::empty(config))
            }
            Some(ptr) => {
                #[cfg(test)]
                record_grid_read(|s| s.manifest_blocks += 1);
                let payload = grid.read_block(ptr, crate::grid::UserBlockKind::Manifest)?;
                let manifest = decode_manifest(&payload)?;
                (Some(ptr), manifest)
            }
        };
        let committed_lsm_filters = read_lsm_filters(&grid, &committed_manifest.lsm_levels)?;
        let working_tip = committed_manifest.tip;
        let working_num_leaves = committed_manifest.num_leaves;
        let working_live_leaves_count = committed_manifest.live_leaves_count;
        let working_proof_state = committed_manifest.proof_state.clone();
        let retained_committed_end = committed_manifest.undo_ptrs.len();
        let chunk_cache = ForestChunkCache::default_for(
            committed_manifest.num_leaves,
            committed_manifest.config.slots_per_chunk,
        );
        let forest = GridForest {
            grid,
            committed_manifest_ptr,
            committed_manifest,
            committed_lsm_filters,
            lsm_index_cache: std::cell::RefCell::new(LsmIndexCache::default()),
            forest_ptr_cache: std::cell::RefCell::new(ForestPtrCache::default()),
            forest_chunk_cache: std::cell::RefCell::new(chunk_cache),
            read_scratch: std::cell::RefCell::new(crate::grid::RunScratch::new()),
            working_tip,
            working_num_leaves,
            working_live_leaves_count,
            working_proof_state,
            dirty_slots: std::collections::BTreeMap::new(),
            dirty_leaves: std::collections::BTreeMap::new(),
            retained_committed_start: 0,
            retained_committed_end,
            pending_undos: std::collections::VecDeque::new(),
            dirty: false,
        };
        forest.assert_memory_within_limit(0);
        Ok(forest)
    }

    pub(crate) fn memory_bytes(&self) -> usize {
        self.resident_memory_bytes()
    }

    fn dirty_memory_bytes(&self) -> usize {
        let slots_bytes = self
            .dirty_slots
            .len()
            .saturating_mul(size_of::<((u8, u64), Option<Hash>)>() + 16);
        let leaves_bytes = self
            .dirty_leaves
            .len()
            .saturating_mul(size_of::<(Hash, Option<u64>)>() + 16);
        let undos_bytes: usize = self.pending_undos.iter().fold(0usize, |acc, undo| {
            let undo_bytes = size_of::<ForestUndo>()
                .saturating_add(
                    undo.post_roots
                        .len()
                        .saturating_mul(size_of::<Option<Hash>>()),
                )
                .saturating_add(
                    undo.slot_changes
                        .len()
                        .saturating_mul(size_of::<SlotChange>()),
                );
            acc.saturating_add(undo_bytes)
        });
        slots_bytes
            .saturating_add(leaves_bytes)
            .saturating_add(undos_bytes)
    }

    fn resident_memory_bytes(&self) -> usize {
        self.forest_chunk_cache
            .borrow()
            .total_bytes()
            .saturating_add(self.forest_ptr_cache.borrow().total_bytes())
            .saturating_add(self.lsm_index_cache.borrow().total_bytes())
            .saturating_add(lsm_filters_memory_bytes(&self.committed_lsm_filters))
            .saturating_add(self.dirty_memory_bytes())
    }

    fn trim_caches_for_budget(&self, reserve_bytes: usize) {
        assert!(reserve_bytes <= GRID_FOREST_MEMORY_BYTES_MAX);
        let resident_limit = GRID_FOREST_MEMORY_BYTES_MAX - reserve_bytes;
        let non_chunk_bytes = self
            .forest_ptr_cache
            .borrow()
            .total_bytes()
            .saturating_add(self.lsm_index_cache.borrow().total_bytes())
            .saturating_add(lsm_filters_memory_bytes(&self.committed_lsm_filters))
            .saturating_add(self.dirty_memory_bytes());
        let chunk_budget = resident_limit.saturating_sub(non_chunk_bytes);
        {
            let mut chunk_cache = self.forest_chunk_cache.borrow_mut();
            if chunk_cache.total_bytes() > chunk_budget {
                chunk_cache.evict_to_bytes(chunk_budget);
            }
        }
        if self.resident_memory_bytes() > resident_limit {
            self.lsm_index_cache.borrow_mut().clear();
        }
        if self.resident_memory_bytes() > resident_limit {
            self.forest_ptr_cache.borrow_mut().clear();
        }
    }

    fn assert_memory_within_limit(&self, extra_scratch_bytes: usize) {
        let total_bytes = self
            .resident_memory_bytes()
            .saturating_add(extra_scratch_bytes);
        assert!(total_bytes <= GRID_FOREST_MEMORY_BYTES_MAX);
        #[cfg(test)]
        record_grid_memory(total_bytes, extra_scratch_bytes);
    }

    fn reset_caches_to_committed(&self) {
        if self.grid.needs_recovery() {
            self.lsm_index_cache.borrow_mut().clear();
            self.forest_ptr_cache.borrow_mut().clear();
        } else {
            let stale_lsm_keys = self
                .lsm_index_cache
                .borrow()
                .collect_matching(|addr| !self.grid.free_set().is_committed(addr));
            let stale_ptr_keys = self
                .forest_ptr_cache
                .borrow()
                .collect_matching(|addr| !self.grid.free_set().is_committed(addr));
            self.lsm_index_cache
                .borrow_mut()
                .remove_keys(&stale_lsm_keys);
            self.forest_ptr_cache
                .borrow_mut()
                .remove_keys(&stale_ptr_keys);
        }
        self.forest_chunk_cache.borrow_mut().reset_for_num_leaves(
            self.committed_manifest.num_leaves,
            self.committed_manifest.config.slots_per_chunk,
        );
    }

    pub(crate) fn tip(&self) -> Option<(u32, bitcoin_hashes::sha256d::Hash)> {
        self.working_tip.map(|tip| {
            (
                tip.height,
                bitcoin_hashes::sha256d::Hash::from_byte_array(tip.block_hash),
            )
        })
    }

    pub(crate) fn tip_height(&self) -> Option<u32> {
        self.working_tip.map(|tip| tip.height)
    }

    pub(crate) fn num_leaves(&self) -> u64 {
        self.working_num_leaves
    }

    #[cfg(any(test, fuzzing))]
    pub(crate) fn live_leaves_count(&self) -> u64 {
        self.working_live_leaves_count
    }

    pub(crate) fn is_dirty(&self) -> bool {
        self.dirty
    }

    pub(crate) fn dirty_entry_count(&self) -> usize {
        let pending_undo_slots: usize = self
            .pending_undos
            .iter()
            .map(|undo| undo.slot_changes.len())
            .sum();
        self.dirty_slots
            .len()
            .saturating_add(self.dirty_leaves.len())
            .saturating_add(pending_undo_slots)
    }

    pub(crate) fn grid_blocks_used(&self) -> u64 {
        self.grid.free_set().allocated_count()
    }

    pub(crate) fn oldest_undo_height(&self) -> Result<Option<u32>, GridForestError> {
        let total = usize::try_from(self.undo_count()).expect("undo count fits in usize");
        if total == 0 {
            return Ok(None);
        }
        let oldest = undo_oldest_height(self.tip_height(), total)?;
        let Ok(oldest_u32) = u32::try_from(oldest) else {
            return Err(GridForestError::Corrupt(
                GridForestCorruptReason::InvariantViolation,
            ));
        };
        Ok(Some(oldest_u32))
    }

    pub(crate) fn committed_proof_state(
        &self,
    ) -> Option<&crate::utreexo_bridge::ProofManifestState> {
        self.committed_manifest.proof_state.as_ref()
    }

    pub(crate) fn set_working_proof_state(
        &mut self,
        state: crate::utreexo_bridge::ProofManifestState,
    ) {
        self.working_proof_state = Some(state);
        self.dirty = true;
    }

    pub(crate) fn storage(&self) -> &S {
        self.grid.storage()
    }

    pub(crate) fn storage_mut(&mut self) -> &mut S {
        self.grid.storage_mut()
    }

    pub(crate) fn discard_uncommitted(&mut self) {
        self.working_tip = self.committed_manifest.tip;
        self.working_num_leaves = self.committed_manifest.num_leaves;
        self.working_live_leaves_count = self.committed_manifest.live_leaves_count;
        self.working_proof_state = self.committed_manifest.proof_state.clone();
        self.dirty_slots.clear();
        self.dirty_leaves.clear();
        self.retained_committed_start = 0;
        self.retained_committed_end = self.committed_manifest.undo_ptrs.len();
        self.pending_undos.clear();
        self.dirty = false;
    }

    pub(crate) fn undo_count(&self) -> u64 {
        assert!(self.retained_committed_start <= self.retained_committed_end);
        assert!(self.retained_committed_end <= self.committed_manifest.undo_ptrs.len());
        let retained = self.retained_committed_end - self.retained_committed_start;
        let total = retained + self.pending_undos.len();
        assert!(total <= UNDO_HISTORY_MAX);
        usize_to_u64(total)
    }

    #[cfg(any(test, fuzzing))]
    pub(crate) fn grid(&self) -> &crate::grid::Grid<S> {
        &self.grid
    }

    pub(crate) fn into_grid(self) -> crate::grid::Grid<S> {
        self.grid
    }

    #[cfg(test)]
    fn get_coord(&self, row: u8, col: u64) -> Result<Option<Hash>, GridForestError> {
        self.get_coord_cached(row, col)
    }

    #[cfg(test)]
    fn forest_chunk_cache_bytes(&self) -> usize {
        self.forest_chunk_cache.borrow().total_bytes()
    }

    fn get_coord_cached(&self, row: u8, col: u64) -> Result<Option<Hash>, GridForestError> {
        assert!(row <= FOREST_ROWS_MAX);
        if col >= (self.working_num_leaves >> row) {
            return Ok(None);
        }
        if let Some(&value) = self.dirty_slots.get(&(row, col)) {
            return Ok(value);
        }
        let Some(&row_root) = self.committed_manifest.row_roots.get(usize::from(row)) else {
            return Err(GridForestError::Corrupt(
                GridForestCorruptReason::InvariantViolation,
            ));
        };
        let committed_row_len = self.committed_manifest.num_leaves >> row;
        if col >= committed_row_len {
            return Err(GridForestError::Corrupt(
                GridForestCorruptReason::InvariantViolation,
            ));
        }
        let config = self.committed_manifest.config;
        let spc_u64 = usize_to_u64(config.slots_per_chunk);
        let chunk_index = col / spc_u64;
        let slot_in_chunk =
            usize::try_from(col % spc_u64).expect("slot index within chunk fits in usize");
        let expected_slots =
            chunk_slot_count(chunk_index, committed_row_len, config.slots_per_chunk);
        assert!(slot_in_chunk < expected_slots);
        if let Some(chunk) = self.forest_chunk_cache.borrow_mut().get(row, chunk_index) {
            assert_eq!(chunk.slot_count(), expected_slots);
            return Ok(chunk.get(slot_in_chunk));
        }
        let chunk = std::sync::Arc::new(read_forest_chunk(
            &self.grid,
            row_root,
            row,
            chunk_index,
            committed_row_len,
            config,
            &self.forest_ptr_cache,
        )?);
        assert_eq!(chunk.slot_count(), expected_slots);
        let value = chunk.get(slot_in_chunk);
        self.forest_chunk_cache
            .borrow_mut()
            .insert(row, chunk_index, chunk);
        Ok(value)
    }

    fn prefetch_forest_chunks(
        &self,
        mut chunk_keys: Vec<(u8, u64)>,
    ) -> Result<(), GridForestError> {
        if chunk_keys.is_empty() || self.committed_manifest.num_leaves == 0 {
            return Ok(());
        }
        chunk_keys.sort_unstable();
        chunk_keys.dedup();

        let config = self.committed_manifest.config;
        let spc_u64 = usize_to_u64(config.slots_per_chunk);
        let mut missing_upper: Vec<(u8, u64, crate::grid::BlockPointer, usize)> = Vec::new();
        let mut missing_lower: Vec<(u8, u64, crate::grid::BlockPointer, usize)> = Vec::new();
        let mut already_cached_lower_bytes: usize = 0;

        {
            let mut chunk_cache = self.forest_chunk_cache.borrow_mut();
            let upper_min_row = chunk_cache.upper_min_row;
            for (row, chunk_index) in chunk_keys {
                if let Some(chunk) = chunk_cache.get(row, chunk_index) {
                    if row < upper_min_row {
                        already_cached_lower_bytes =
                            already_cached_lower_bytes.saturating_add(chunk.byte_size());
                    }
                    continue;
                }
                let Some(&row_root) = self.committed_manifest.row_roots.get(usize::from(row))
                else {
                    continue;
                };
                let committed_row_len = self.committed_manifest.num_leaves >> row;
                if committed_row_len == 0 {
                    continue;
                }
                let total_chunks = committed_row_len.div_ceil(spc_u64);
                if chunk_index >= total_chunks {
                    continue;
                }
                let tree_height = tree_height_for_leaves(total_chunks, config.ptr_fanout);
                let ptr = resolve_forest_chunk_ptr_with_root(
                    &self.grid,
                    ForestChunkLookup {
                        row_root,
                        tree_height,
                        row,
                        chunk_index,
                        total_chunks,
                        config,
                    },
                    &self.forest_ptr_cache,
                    #[cfg(test)]
                    false,
                )?;
                let expected_slots =
                    chunk_slot_count(chunk_index, committed_row_len, config.slots_per_chunk);
                if row >= upper_min_row {
                    missing_upper.push((row, chunk_index, ptr, expected_slots));
                } else {
                    missing_lower.push((row, chunk_index, ptr, expected_slots));
                }
            }
        }

        if missing_upper.is_empty() && missing_lower.is_empty() {
            return Ok(());
        }
        missing_upper.sort_unstable_by_key(|&(_, _, ptr, _)| ptr.address);
        missing_lower.sort_unstable_by_key(|&(_, _, ptr, _)| ptr.address);

        let mut scratch = self.read_scratch.borrow_mut();
        for window in missing_upper.chunks(GRID_FOREST_READ_WINDOW_BLOCKS_MAX) {
            let ptrs: Vec<crate::grid::BlockPointer> =
                window.iter().map(|&(_, _, ptr, _)| ptr).collect();
            #[cfg(test)]
            record_grid_read(|s| s.forest_chunk_blocks += usize_to_u64(ptrs.len()));
            let payloads = read_grid_blocks_parallel(
                &self.grid,
                &ptrs,
                crate::grid::UserBlockKind::Forest,
                &mut scratch,
            )?;
            let mut chunk_cache = self.forest_chunk_cache.borrow_mut();
            for (&(row, chunk_index, _, expected_slots), payload) in window.iter().zip(&payloads) {
                let chunk = decode_compact_hash_chunk(payload, row, chunk_index, expected_slots)?;
                chunk_cache.insert(row, chunk_index, std::sync::Arc::new(chunk));
            }
        }

        if missing_lower.is_empty() {
            return Ok(());
        }
        let lower_budget = {
            let chunk_cache = self.forest_chunk_cache.borrow();
            chunk_cache
                .bytes_max
                .saturating_sub(chunk_cache.upper.total_bytes)
        };
        if already_cached_lower_bytes >= lower_budget {
            return Ok(());
        }
        let mut lower_prefetched_bytes = already_cached_lower_bytes;
        for window in missing_lower.chunks(GRID_FOREST_READ_WINDOW_BLOCKS_MAX) {
            if lower_prefetched_bytes >= lower_budget {
                break;
            }
            let ptrs: Vec<crate::grid::BlockPointer> =
                window.iter().map(|&(_, _, ptr, _)| ptr).collect();
            #[cfg(test)]
            record_grid_read(|s| s.forest_chunk_blocks += usize_to_u64(ptrs.len()));
            let payloads = read_grid_blocks_parallel(
                &self.grid,
                &ptrs,
                crate::grid::UserBlockKind::Forest,
                &mut scratch,
            )?;
            let mut chunk_cache = self.forest_chunk_cache.borrow_mut();
            for (&(row, chunk_index, _, expected_slots), payload) in window.iter().zip(&payloads) {
                let chunk = decode_compact_hash_chunk(payload, row, chunk_index, expected_slots)?;
                let chunk_bytes = chunk.byte_size();
                if lower_prefetched_bytes.saturating_add(chunk_bytes) > lower_budget {
                    return Ok(());
                }
                lower_prefetched_bytes = lower_prefetched_bytes.saturating_add(chunk_bytes);
                chunk_cache.insert(row, chunk_index, std::sync::Arc::new(chunk));
            }
        }
        Ok(())
    }

    fn prefetch_for_deletions(&self, delete_positions: &[u64]) -> Result<(), GridForestError> {
        if self.committed_manifest.num_leaves == 0 {
            return Ok(());
        }
        let spc_u64 = usize_to_u64(self.committed_manifest.config.slots_per_chunk);
        let row_count = row_count_for_leaves(self.working_num_leaves);
        let mut keys: Vec<(u8, u64)> = Vec::with_capacity(
            delete_positions
                .len()
                .saturating_mul(usize::from(row_count).min(16))
                .saturating_add(usize::from(row_count)),
        );
        for &pos in delete_positions {
            let Some((row, col)) = pos_to_row_col(pos, self.working_num_leaves) else {
                continue;
            };
            keys.push((row, col / spc_u64));
            let sibling_col = col ^ 1;
            if sibling_col < (self.working_num_leaves >> row) {
                keys.push((row, sibling_col / spc_u64));
            }
            if row > 0 {
                let left_child = col << 1;
                keys.push((row - 1, left_child / spc_u64));
                keys.push((row - 1, (left_child + 1) / spc_u64));
            }
            let mut cur_col = col;
            for anc_row in (row + 1)..row_count {
                cur_col >>= 1;
                keys.push((anc_row, cur_col / spc_u64));
                let anc_sib = cur_col ^ 1;
                if anc_sib < (self.working_num_leaves >> anc_row) {
                    keys.push((anc_row, anc_sib / spc_u64));
                }
            }
        }
        for row in 0..row_count {
            if ((self.working_num_leaves >> row) & 1) == 1 {
                let root_col = (self.working_num_leaves >> row) - 1;
                keys.push((row, root_col / spc_u64));
            }
        }
        self.prefetch_forest_chunks(keys)
    }

    fn lookup_stable_positions(
        &self,
        leaf_hashes: &[Hash],
    ) -> Result<Vec<Option<u64>>, GridForestError> {
        lookup_lsm_levels(
            &self.grid,
            &self.dirty_leaves,
            &self.committed_manifest.lsm_levels,
            &self.committed_lsm_filters,
            &self.lsm_index_cache,
            &self.read_scratch,
            leaf_hashes,
            self.committed_manifest.config,
        )
    }

    fn stable_pos_to_leaf_position(&self, stable_pos: u64) -> Result<u64, GridForestError> {
        let Some((row, col)) = stable_pos_to_coord(stable_pos) else {
            return Err(GridForestError::Corrupt(
                GridForestCorruptReason::InvariantViolation,
            ));
        };
        if col >= (self.working_num_leaves >> row) {
            return Err(GridForestError::Corrupt(
                GridForestCorruptReason::InvariantViolation,
            ));
        }
        let rows = forest_rows(self.working_num_leaves);
        Ok(row_col_to_pos(row, col, rows))
    }

    #[cfg(test)]
    pub(crate) fn leaf_at(&self, pos: u64) -> Result<Option<Hash>, GridForestError> {
        let Some((row, col)) = pos_to_row_col(pos, self.working_num_leaves) else {
            return Ok(None);
        };
        let mut view = GridForestReadView::new(self);
        if is_leaf_coord(&mut view, row, col)? {
            view.get_coord(row, col)
        } else {
            Ok(None)
        }
    }

    #[cfg(any(test, fuzzing))]
    pub(crate) fn leaf_position(&self, leaf_hash: Hash) -> Result<Option<u64>, GridForestError> {
        self.lookup_stable_positions(&[leaf_hash])?[0]
            .map(|stable_pos| self.stable_pos_to_leaf_position(stable_pos))
            .transpose()
    }

    pub(crate) fn roots(&self) -> Result<Vec<Option<Hash>>, GridForestError> {
        let mut view = GridForestReadView::new(self);
        let roots = collect_stump_roots(&mut view)?;
        assert_eq!(roots.len(), root_count_for_leaves(self.working_num_leaves));
        Ok(roots)
    }

    pub(crate) fn stump(&self) -> Result<Stump, GridForestError> {
        let roots = self.roots()?;
        Stump::from_parts(roots, self.working_num_leaves).map_err(GridForestError::Utreexo)
    }

    #[cfg(test)]
    pub(crate) fn prove(&self, targets: &[u64]) -> Result<Proof, GridForestError> {
        self.prove_with_limits(targets, PROOF_TARGETS_MAX, PROOF_HASHES_MAX)
    }

    #[cfg(test)]
    fn prove_with_limits(
        &self,
        targets: &[u64],
        targets_max: usize,
        hashes_max: usize,
    ) -> Result<Proof, GridForestError> {
        let mut view = GridForestReadView::new(self);
        prove_with_limits(&mut view, targets, targets_max, hashes_max)
    }

    pub(crate) fn read_undo(&self, height: u32) -> Result<Option<ForestUndo>, GridForestError> {
        assert!(self.retained_committed_start <= self.retained_committed_end);
        assert!(self.retained_committed_end <= self.committed_manifest.undo_ptrs.len());
        let Some(tip) = self.tip_height() else {
            return Ok(None);
        };
        let retained_len = self.retained_committed_end - self.retained_committed_start;
        let total = retained_len + self.pending_undos.len();
        assert!(total <= UNDO_HISTORY_MAX);
        if total == 0 || height > tip {
            return Ok(None);
        }
        let oldest = undo_oldest_height(Some(tip), total)?;
        let h_u64 = u64::from(height);
        if h_u64 < oldest {
            return Ok(None);
        }
        let Ok(offset) = usize::try_from(h_u64 - oldest) else {
            return Err(GridForestError::Corrupt(
                GridForestCorruptReason::InvariantViolation,
            ));
        };
        assert!(offset < total);
        if offset < retained_len {
            let ptr = self.committed_manifest.undo_ptrs[self.retained_committed_start + offset];
            return Ok(Some(read_undo_node(&self.grid, ptr, height)?));
        }
        let pending_index = offset - retained_len;
        assert!(pending_index < self.pending_undos.len());
        Ok(self.pending_undos.get(pending_index).cloned())
    }

    fn apply_at_height(
        &mut self,
        height: u32,
        block_hash: [u8; 32],
        prev_block_hash: [u8; 32],
        adds: &[Hash],
        deletes: &[u64],
        duplicate_check: AddDuplicateCheck,
    ) -> Result<ForestUndo, GridForestError> {
        let mut staged = StagedApply::new(self, adds, duplicate_check)?;
        modify_forest(&mut staged, adds, deletes)?;

        let post_roots = staged.stump_roots()?;
        let StagedApply {
            num_leaves: post_num_leaves,
            live_leaves_count: post_live_leaves_count,
            slots: staged_slots,
            leaves: staged_leaves,
            undo_saved,
            ..
        } = staged;
        let slot_changes = undo_saved
            .into_iter()
            .map(|((row, col), previous)| SlotChange { row, col, previous })
            .collect();
        let undo = ForestUndo {
            block_hash,
            prev_block_hash,
            prev_num_leaves: self.working_num_leaves,
            prev_live_leaves_count: self.working_live_leaves_count,
            post_num_leaves,
            post_live_leaves_count,
            post_roots,
            slot_changes,
        };

        self.dirty_slots.extend(staged_slots);
        self.dirty_leaves.extend(staged_leaves);
        self.working_num_leaves = post_num_leaves;
        self.working_live_leaves_count = post_live_leaves_count;
        self.working_tip = Some(ForestTip { height, block_hash });
        self.pending_undos.push_back(undo.clone());
        assert!(self.retained_committed_start <= self.retained_committed_end);
        assert!(self.retained_committed_end <= self.committed_manifest.undo_ptrs.len());
        let retained_len = self.retained_committed_end - self.retained_committed_start;
        if retained_len + self.pending_undos.len() > UNDO_HISTORY_MAX {
            if self.retained_committed_start < self.retained_committed_end {
                self.retained_committed_start += 1;
            } else {
                let evicted = self.pending_undos.pop_front();
                assert!(evicted.is_some());
            }
        }
        assert!(
            (self.retained_committed_end - self.retained_committed_start)
                + self.pending_undos.len()
                <= UNDO_HISTORY_MAX
        );
        self.dirty = true;
        assert_eq!(self.tip_height(), Some(height));
        Ok(undo)
    }

    #[cfg(test)]
    pub(crate) fn apply_block_with_hash(
        &mut self,
        height: u32,
        block_hash: [u8; 32],
        prev_block_hash: [u8; 32],
        adds: &[Hash],
        deletes: &[u64],
    ) -> Result<ForestUndo, GridForestError> {
        self.apply_at_height(
            height,
            block_hash,
            prev_block_hash,
            adds,
            deletes,
            AddDuplicateCheck::DirtyAndLsm,
        )
    }

    #[cfg(test)]
    pub(crate) fn apply_block(
        &mut self,
        height: u32,
        adds: &[Hash],
        deletes: &[u64],
    ) -> Result<ForestUndo, GridForestError> {
        let (expected_height, prev_block_hash) = match self.working_tip {
            None => (0, [0u8; 32]),
            Some(tip) => (
                tip.height
                    .checked_add(1)
                    .ok_or(GridForestError::HeightOverflow)?,
                tip.block_hash,
            ),
        };
        if height != expected_height {
            return Err(GridForestError::HeightMismatch {
                expected: expected_height,
                got: height,
            });
        }
        self.apply_at_height(
            height,
            [0u8; 32],
            prev_block_hash,
            adds,
            deletes,
            AddDuplicateCheck::DirtyAndLsm,
        )
    }

    pub(crate) fn add_block(
        &mut self,
        height: std::num::NonZeroU32,
        block: &crate::block::Block,
        undo: &[u8],
        block_hash_at: impl FnMut(std::num::NonZeroU32) -> Option<bitcoin_hashes::sha256d::Hash>,
    ) -> Result<crate::utreexo_bridge::BlockProof, GridForestError> {
        let expected_height = match self.working_tip {
            None => 1,
            Some(tip) => tip
                .height
                .checked_add(1)
                .ok_or(GridForestError::HeightOverflow)?,
        };
        if height.get() != expected_height {
            return Err(GridForestError::HeightMismatch {
                expected: expected_height,
                got: height.get(),
            });
        }
        if let Some(tip) = self.working_tip
            && *block.header.prev.as_byte_array() != tip.block_hash
        {
            return Err(GridForestError::PrevBlockMismatch {
                expected: bitcoin_hashes::sha256d::Hash::from_byte_array(tip.block_hash),
                got: block.header.prev,
            });
        }

        let update =
            crate::utreexo_forest::block_forest_update(height, block, undo, block_hash_at)?;
        assert!(update.deletions.len() <= PROOF_TARGETS_MAX);

        let deletion_hashes: Vec<Hash> = update
            .deletions
            .iter()
            .map(|deletion| deletion.leaf_hash)
            .collect();
        let deletion_stable_positions = self.lookup_stable_positions(&deletion_hashes)?;
        assert_eq!(deletion_stable_positions.len(), update.deletions.len());

        let mut resolved_deletions = Vec::with_capacity(update.deletions.len());
        let mut prefetch_positions = Vec::with_capacity(update.deletions.len());
        for (deletion, stable_pos_opt) in
            update.deletions.into_iter().zip(deletion_stable_positions)
        {
            let Some(stable_pos) = stable_pos_opt else {
                return Err(GridForestError::MissingLeaf(deletion.leaf_hash));
            };
            let pos = self.stable_pos_to_leaf_position(stable_pos)?;
            let Some((row, col)) = pos_to_row_col(pos, self.working_num_leaves) else {
                return Err(GridForestError::Corrupt(
                    GridForestCorruptReason::InvariantViolation,
                ));
            };
            prefetch_positions.push(pos);
            resolved_deletions.push((pos, row, col, deletion.leaf_hash, deletion.leaf_data));
        }
        prefetch_positions.sort_unstable();
        prefetch_positions.dedup();
        self.prefetch_for_deletions(&prefetch_positions)?;

        let mut proof_targets = Vec::with_capacity(resolved_deletions.len());
        let mut proof_leaf_data = Vec::with_capacity(resolved_deletions.len());
        let (sorted_delete_positions, proof) = {
            let mut view = GridForestReadView::new(self);
            for (pos, row, col, leaf_hash, leaf_data) in resolved_deletions {
                if !is_leaf_coord(&mut view, row, col)?
                    || view.get_coord(row, col)? != Some(leaf_hash)
                {
                    return Err(GridForestError::Corrupt(
                        GridForestCorruptReason::InvariantViolation,
                    ));
                }
                proof_targets.push(pos);
                proof_leaf_data.push(leaf_data);
            }

            let mut sorted_delete_positions = proof_targets.clone();
            sorted_delete_positions.sort_unstable();
            assert!(sorted_delete_positions.is_sorted_by(|a, b| a < b));

            let proof = prove_with_limits(
                &mut view,
                &sorted_delete_positions,
                PROOF_TARGETS_MAX,
                PROOF_HASHES_MAX,
            )?;
            (sorted_delete_positions, proof)
        };

        let block_proof = crate::utreexo_bridge::BlockProof::new(
            update.block_hash,
            proof_targets,
            proof.hashes().to_vec(),
            proof_leaf_data,
        )?;
        assert_eq!(block_proof.targets().len(), sorted_delete_positions.len());

        let applied_undo = self.apply_at_height(
            height.get(),
            *update.block_hash.as_byte_array(),
            *block.header.prev.as_byte_array(),
            &update.adds,
            &sorted_delete_positions,
            AddDuplicateCheck::DirtyOnly,
        )?;
        assert_eq!(applied_undo.post_num_leaves(), self.working_num_leaves);
        assert_eq!(self.tip_height(), Some(height.get()));
        assert!(self.undo_count() <= usize_to_u64(UNDO_HISTORY_MAX));
        Ok(block_proof)
    }

    pub(crate) fn rollback_block(&mut self) -> Result<u32, GridForestError> {
        let Some(tip) = self.working_tip else {
            return Err(GridForestError::NoBlockToRollback);
        };
        let tip_height = tip.height;
        let undo = if let Some(pending) = self.pending_undos.back() {
            pending.clone()
        } else if self.retained_committed_start < self.retained_committed_end {
            let ptr = self.committed_manifest.undo_ptrs[self.retained_committed_end - 1];
            read_undo_node(&self.grid, ptr, tip_height)?
        } else {
            return Err(GridForestError::NoBlockToRollback);
        };
        let current_stump = self.stump()?;
        if tip.block_hash != undo.block_hash
            || self.working_num_leaves != undo.post_num_leaves
            || self.working_live_leaves_count != undo.post_live_leaves_count
            || current_stump.roots() != undo.post_roots.as_slice()
        {
            return Err(GridForestError::Utreexo(Error::UndoMismatch));
        }

        let mut view = GridForestReadView::new(self);
        let mut old_live_leaves: std::collections::BTreeSet<Hash> =
            std::collections::BTreeSet::new();
        let post_row_count = row_count_for_leaves(undo.post_num_leaves);
        for row in 0..post_row_count {
            let prev_len = undo.prev_num_leaves >> row;
            let post_len = undo.post_num_leaves >> row;
            assert!(post_len <= (self.working_num_leaves >> row));
            for col in prev_len..post_len {
                if is_leaf_coord(&mut view, row, col)?
                    && let Some(hash) = view.get_coord(row, col)?
                {
                    old_live_leaves.insert(hash);
                }
            }
        }
        for change in &undo.slot_changes {
            if is_leaf_coord(&mut view, change.row, change.col)?
                && let Some(hash) = view.get_coord(change.row, change.col)?
            {
                old_live_leaves.insert(hash);
            }
        }

        let mut restored_overrides: std::collections::BTreeMap<(u8, u64), Option<Hash>> =
            std::collections::BTreeMap::new();
        for change in &undo.slot_changes {
            restored_overrides.insert((change.row, change.col), change.previous);
        }

        let mut new_live_leaves: std::collections::BTreeMap<Hash, u64> =
            std::collections::BTreeMap::new();
        for change in &undo.slot_changes {
            let row = change.row;
            let col = change.col;
            let get_restored = |r: u8, c: u64| -> Result<Option<Hash>, GridForestError> {
                if let Some(&value) = restored_overrides.get(&(r, c)) {
                    return Ok(value);
                }
                self.get_coord_cached(r, c)
            };
            let Some(hash) = change.previous else {
                continue;
            };
            let is_leaf = if row == 0 {
                true
            } else {
                let left_col = col << 1;
                let has_left = get_restored(row - 1, left_col)?.is_some();
                let has_right = get_restored(row - 1, left_col + 1)?.is_some();
                if has_left != has_right {
                    return Err(GridForestError::Corrupt(
                        GridForestCorruptReason::InvariantViolation,
                    ));
                }
                !has_left
            };
            if is_leaf {
                new_live_leaves.insert(hash, coord_to_stable_pos(row, col));
            }
        }

        self.working_num_leaves = undo.prev_num_leaves;
        self.working_live_leaves_count = undo.prev_live_leaves_count;
        self.dirty_slots
            .retain(|&(row, col), _| col < (self.working_num_leaves >> row));
        for change in &undo.slot_changes {
            self.dirty_slots
                .insert((change.row, change.col), change.previous);
        }
        for hash in old_live_leaves {
            if !new_live_leaves.contains_key(&hash) {
                self.dirty_leaves.insert(hash, None);
            }
        }
        for (hash, stable_pos) in new_live_leaves {
            self.dirty_leaves.insert(hash, Some(stable_pos));
        }
        self.working_tip = tip_height.checked_sub(1).map(|height| ForestTip {
            height,
            block_hash: undo.prev_block_hash,
        });
        if !self.pending_undos.is_empty() {
            let popped = self.pending_undos.pop_back();
            assert!(popped.is_some());
        } else {
            assert!(self.retained_committed_start < self.retained_committed_end);
            self.retained_committed_end -= 1;
        }
        self.dirty = true;
        Ok(tip_height)
    }

    fn stage_checkpoint(&mut self) -> Result<StagedCheckpoint, GridForestError> {
        let config = self.committed_manifest.config;
        let old_row_count = usize::from(row_count_for_leaves(self.committed_manifest.num_leaves));
        let new_row_count = usize::from(row_count_for_leaves(self.working_num_leaves));
        let max_rows = old_row_count.max(new_row_count);
        let spc_u64 = usize_to_u64(config.slots_per_chunk);

        let new_upper_min_row = {
            let mut chunk_cache = self.forest_chunk_cache.borrow_mut();
            for row_usize in 0..max_rows {
                let Ok(row) = u8::try_from(row_usize) else {
                    return Err(GridForestError::Corrupt(
                        GridForestCorruptReason::InvariantViolation,
                    ));
                };
                let old_len = self.committed_manifest.num_leaves >> row;
                let new_len = self.working_num_leaves >> row;
                let old_chunks = if old_len == 0 {
                    0
                } else {
                    old_len.div_ceil(spc_u64)
                };
                let new_chunks = if new_len == 0 {
                    0
                } else {
                    new_len.div_ceil(spc_u64)
                };
                if new_chunks < old_chunks {
                    chunk_cache.truncate_row(row, new_chunks);
                }
            }
            chunk_cache.rebalance_for_num_leaves(self.working_num_leaves, config.slots_per_chunk);
            chunk_cache.upper_min_row
        };
        let mut read_scratch = self.read_scratch.borrow_mut();

        let mut new_row_roots = Vec::with_capacity(new_row_count);
        for row_usize in 0..max_rows {
            let Ok(row) = u8::try_from(row_usize) else {
                return Err(GridForestError::Corrupt(
                    GridForestCorruptReason::InvariantViolation,
                ));
            };
            let old_root = self.committed_manifest.row_roots.get(row_usize).copied();
            let old_len = self.committed_manifest.num_leaves >> row;
            let new_len = self.working_num_leaves >> row;
            let mut row_caches = ForestRowCacheCtx {
                ptr_cache: &self.forest_ptr_cache,
                chunk_cache: &self.forest_chunk_cache,
                read_scratch: &mut read_scratch,
                new_upper_min_row,
            };
            let updated = update_forest_row(
                &mut self.grid,
                old_root,
                ForestRowResize {
                    row,
                    old_len,
                    new_len,
                    config,
                },
                &self.dirty_slots,
                &mut row_caches,
            )?;
            if let Some(root) = updated {
                new_row_roots.push(root);
            }
        }
        assert_eq!(new_row_roots.len(), new_row_count);

        let new_undo_ptrs = update_undo_stack(
            &mut self.grid,
            UndoStackUpdate {
                committed_tip: self.committed_manifest.tip_height(),
                committed_ptrs: &self.committed_manifest.undo_ptrs,
                retained_start: self.retained_committed_start,
                retained_end: self.retained_committed_end,
                working_tip: self.working_tip.map(|tip| tip.height),
                pending_undos: &self.pending_undos,
            },
        )?;

        self.trim_caches_for_budget(LSM_COMPACTION_SCRATCH_BYTES_MAX);
        let resident_memory_bytes = self.resident_memory_bytes();
        let (new_lsm_levels, new_lsm_filters) = flush_lsm_updates(
            &mut self.grid,
            &self.committed_manifest.lsm_levels,
            &self.committed_lsm_filters,
            &self.dirty_leaves,
            config,
            &self.lsm_index_cache,
            &mut read_scratch,
            resident_memory_bytes,
        )?;

        let new_manifest = ForestManifest {
            config,
            tip: self.working_tip,
            num_leaves: self.working_num_leaves,
            live_leaves_count: self.working_live_leaves_count,
            undo_ptrs: new_undo_ptrs,
            row_roots: new_row_roots,
            lsm_levels: new_lsm_levels,
            proof_state: self.working_proof_state.clone(),
        };
        let manifest_bytes = encode_manifest(&new_manifest)?;
        let new_manifest_ptr = self
            .grid
            .write_block(crate::grid::UserBlockKind::Manifest, &manifest_bytes)?;
        if let Some(old_manifest_ptr) = self.committed_manifest_ptr {
            self.grid.release_block(old_manifest_ptr.address);
        }
        Ok(StagedCheckpoint {
            manifest: new_manifest,
            lsm_filters: new_lsm_filters,
            manifest_ptr: new_manifest_ptr,
        })
    }

    pub(crate) fn checkpoint(&mut self) -> Result<u64, GridForestError> {
        if self.grid.needs_recovery() {
            return Err(GridForestError::Checkpoint(
                crate::grid::GridCheckpointError::NeedsRecovery,
            ));
        }
        if !self.dirty && self.committed_manifest_ptr.is_some() {
            let sequence = self.grid.checkpoint(self.committed_manifest_ptr)?;
            return Ok(sequence);
        }
        self.trim_caches_for_budget(LSM_COMPACTION_SCRATCH_BYTES_MAX);
        self.assert_memory_within_limit(0);
        let StagedCheckpoint {
            manifest: new_manifest,
            lsm_filters: new_lsm_filters,
            manifest_ptr: new_manifest_ptr,
        } = match self.stage_checkpoint() {
            Ok(staged) => staged,
            Err(error) => {
                self.grid.rollback();
                self.reset_caches_to_committed();
                return Err(error);
            }
        };
        let stale_lsm_keys = self
            .lsm_index_cache
            .borrow()
            .collect_matching(|addr| self.grid.free_set().is_pending_release(addr));
        let stale_ptr_keys = self
            .forest_ptr_cache
            .borrow()
            .collect_matching(|addr| self.grid.free_set().is_pending_release(addr));
        let sequence = match self.grid.checkpoint(Some(new_manifest_ptr)) {
            Ok(sequence) => sequence,
            Err(error) => {
                if !self.grid.needs_recovery() {
                    self.grid.rollback();
                }
                self.reset_caches_to_committed();
                return Err(error.into());
            }
        };
        self.committed_manifest_ptr = Some(new_manifest_ptr);
        self.committed_manifest = new_manifest;
        self.committed_lsm_filters = new_lsm_filters;
        self.lsm_index_cache
            .borrow_mut()
            .remove_keys(&stale_lsm_keys);
        self.forest_ptr_cache
            .borrow_mut()
            .remove_keys(&stale_ptr_keys);
        self.dirty_slots.clear();
        self.dirty_leaves.clear();
        self.retained_committed_start = 0;
        self.retained_committed_end = self.committed_manifest.undo_ptrs.len();
        self.pending_undos.clear();
        self.dirty = false;
        self.assert_memory_within_limit(0);
        Ok(sequence)
    }

    #[cfg(test)]
    pub(crate) fn committed_block_pointers(
        &self,
    ) -> Result<Vec<crate::grid::BlockPointer>, GridForestError> {
        let Some(manifest_ptr) = self.committed_manifest_ptr else {
            return Ok(Vec::new());
        };
        let config = self.committed_manifest.config;
        let mut out = vec![manifest_ptr];
        let spc_u64 = usize_to_u64(config.slots_per_chunk);
        for (row_usize, &row_root) in self.committed_manifest.row_roots.iter().enumerate() {
            let Ok(row) = u8::try_from(row_usize) else {
                return Err(GridForestError::Corrupt(
                    GridForestCorruptReason::InvariantViolation,
                ));
            };
            let row_len = self.committed_manifest.num_leaves >> row;
            let total_chunks = row_len.div_ceil(spc_u64);
            let height = tree_height_for_leaves(total_chunks, config.ptr_fanout);
            collect_forest_subtree_pointers(
                &self.grid,
                row_root,
                height,
                0,
                ForestTreeSpec {
                    row,
                    total_chunks,
                    config,
                },
                None,
                &mut out,
            )?;
        }
        let oldest = undo_oldest_height(
            self.committed_manifest.tip_height(),
            self.committed_manifest.undo_ptrs.len(),
        )?;
        for (idx, &ptr) in self.committed_manifest.undo_ptrs.iter().enumerate() {
            let Ok(h_u32) = u32::try_from(oldest + usize_to_u64(idx)) else {
                return Err(GridForestError::Corrupt(GridForestCorruptReason::UndoBlob));
            };
            collect_undo_node_pointers(&self.grid, ptr, h_u32, &mut out)?;
        }
        for meta in self.committed_manifest.lsm_levels.iter().flatten() {
            collect_lsm_subtree_pointers(
                &self.grid,
                meta.root,
                meta.tree_height,
                config,
                &mut out,
            )?;
            if let Some(filter_ref) = meta.filter {
                collect_lsm_filter_pointers(&self.grid, filter_ref, &mut out)?;
            }
        }
        Ok(out)
    }
}

#[cfg(any(test, fuzzing))]
#[cfg_attr(false, mutants::skip)]
pub(crate) mod fuzz {
    fn check_proof(data: &[u8]) {
        let mut input = data;
        if let Ok(proof) = super::Proof::decode(&mut input) {
            let consumed = data.len() - input.len();
            assert!(proof.targets().len() <= super::PROOF_TARGETS_MAX);
            assert!(proof.hashes().len() <= super::PROOF_HASHES_MAX);
            assert!(
                proof.hashes().len()
                    <= proof
                        .targets()
                        .len()
                        .saturating_mul(usize::from(super::FOREST_ROWS_MAX))
            );
            assert!(proof.targets().is_sorted_by(|a, b| a < b));
            for &pos in proof.targets() {
                assert!(pos < super::LEAVES_MAX.saturating_mul(2));
            }
            let encoded = proof.to_bytes();
            assert_eq!(encoded, &data[..consumed]);
            assert_eq!(super::Proof::from_bytes(&encoded), Ok(proof.clone()));
            assert_eq!(
                super::Proof::new(proof.targets().to_vec(), proof.hashes().to_vec()),
                Ok(proof.clone())
            );
            if input.is_empty() {
                assert_eq!(super::Proof::from_bytes(data), Ok(proof));
            } else {
                assert_eq!(
                    super::Proof::from_bytes(data),
                    Err(super::Error::TrailingBytes(input.len()))
                );
            }
        }
    }

    fn check_ttl_record(data: &[u8]) {
        let mut input = data;
        if let Ok(record) = super::BlockTtlRecord::decode(&mut input) {
            let consumed = data.len() - input.len();
            assert!(record.ttls().len() <= super::BLOCK_TTLS_MAX);
            for &ttl in record.ttls() {
                if let super::LeafTtl::SpentAfter(delta) = ttl {
                    assert!(record.height().checked_add(delta.get()).is_some());
                }
            }
            let encoded = record.to_bytes();
            assert_eq!(encoded, &data[..consumed]);
            assert_eq!(
                super::BlockTtlRecord::from_bytes(&encoded),
                Ok(record.clone())
            );
            assert_eq!(
                super::BlockTtlRecord::new(record.height(), record.ttls().to_vec()),
                Ok(record.clone())
            );
            if input.is_empty() {
                assert_eq!(super::BlockTtlRecord::from_bytes(data), Ok(record));
            } else {
                assert_eq!(
                    super::BlockTtlRecord::from_bytes(data),
                    Err(super::Error::TrailingBytes(input.len()))
                );
            }
        }
    }

    fn check_grid_records(data: &[u8]) {
        if let Ok(undo) = super::decode_forest_undo(data) {
            assert!(undo.post_num_leaves <= super::LEAVES_MAX);
            assert!(undo.prev_num_leaves <= undo.post_num_leaves);
            assert!(undo.prev_live_leaves_count <= undo.prev_num_leaves);
            assert!(undo.post_live_leaves_count <= undo.post_num_leaves);
            assert!(undo.slot_changes.len() <= super::UNDO_SLOT_CHANGES_MAX);
            assert_eq!(
                undo.post_roots.len(),
                super::root_count_for_leaves(undo.post_num_leaves)
            );
            for change in &undo.slot_changes {
                assert!(change.row <= super::FOREST_ROWS_MAX);
                assert!(change.col < (undo.prev_num_leaves >> change.row));
            }
            assert!(
                undo.slot_changes
                    .is_sorted_by(|a, b| (a.row, a.col) < (b.row, b.col))
            );
            assert_eq!(super::encode_forest_undo(&undo), Ok(data.to_vec()));
        }

        if let Ok(manifest) = super::decode_manifest(data) {
            assert!(manifest.config.validate().is_ok());
            assert!(manifest.num_leaves <= super::LEAVES_MAX);
            assert!(manifest.live_leaves_count <= manifest.num_leaves);
            assert_eq!(
                manifest.row_roots.len(),
                usize::from(super::row_count_for_leaves(manifest.num_leaves))
            );
            match manifest.tip {
                None => {
                    assert!(manifest.undo_ptrs.is_empty());
                    assert_eq!(manifest.num_leaves, 0);
                }
                Some(tip) => {
                    assert!(manifest.undo_ptrs.len() <= super::UNDO_HISTORY_MAX);
                    assert!(
                        super::usize_to_u64(manifest.undo_ptrs.len()) <= u64::from(tip.height) + 1
                    );
                }
            }
            for meta in manifest.lsm_levels.into_iter().flatten() {
                assert!(meta.tree_height <= super::LSM_TREE_HEIGHT_MAX);
                assert!(meta.entry_count >= 1);
                assert!(meta.min_key <= meta.max_key);
                if meta.filter.is_some() {
                    assert!(meta.entry_count <= u64::from(crate::utxo_forest::FILTER_KEYS_MAX));
                }
            }
            if data.get(4..8) == Some(&super::GRID_FOREST_FORMAT_VERSION.to_le_bytes()) {
                assert_eq!(super::encode_manifest(&manifest), Ok(data.to_vec()));
            } else {
                let reencoded = super::encode_manifest(&manifest).unwrap();
                assert_eq!(super::decode_manifest(&reencoded), Ok(manifest));
            }
        }

        if let Ok(entries) = super::decode_lsm_data_block(data, super::LSM_DATA_ENTRIES_MAX) {
            assert!(!entries.is_empty());
            assert!(entries.len() <= super::LSM_DATA_ENTRIES_MAX);
            for &(_, value) in &entries {
                if let Some(pos) = value {
                    assert!(super::stable_pos_to_coord(pos).is_some());
                }
            }
            assert!(entries.is_sorted_by(|a, b| a.0 < b.0));
            assert_eq!(super::encode_lsm_data_block(&entries), Ok(data.to_vec()));
        }

        if let Some(header) = data.first_chunk::<16>() {
            let expected_lsm_height = if (1..=super::LSM_TREE_HEIGHT_MAX).contains(&header[4]) {
                header[4]
            } else {
                1
            };
            if let Ok(children) = super::decode_lsm_index_block(
                data,
                expected_lsm_height,
                super::LSM_INDEX_FANOUT_MAX,
            ) {
                assert!(!children.is_empty());
                assert!(children.len() <= super::LSM_INDEX_FANOUT_MAX);
                assert!(children.is_sorted_by(|a, b| a.0 < b.0));
                assert_eq!(
                    super::encode_lsm_index_block(expected_lsm_height, &children),
                    Ok(data.to_vec())
                );
            }

            let row = header[4].min(super::FOREST_ROWS_MAX);
            let slot_count = usize::from(u16::from_le_bytes([header[6], header[7]]))
                .clamp(1, super::FOREST_SLOTS_PER_CHUNK_MAX);
            let chunk_index = u64::from_le_bytes([
                header[8], header[9], header[10], header[11], header[12], header[13], header[14],
                header[15],
            ]);
            if let Ok(slots) = super::decode_hash_chunk(data, row, chunk_index, slot_count) {
                assert_eq!(slots.len(), slot_count);
                assert_eq!(
                    super::encode_hash_chunk(row, chunk_index, &slots),
                    Ok(data.to_vec())
                );
            }

            let ptr_height = header[4];
            let ptr_row = header[5];
            let child_count = usize::from(u16::from_le_bytes([header[6], header[7]]))
                .clamp(1, super::PTR_NODE_FANOUT_MAX);
            let node_index = chunk_index;
            if let Ok(children) = super::decode_pointer_node(
                data,
                super::FOREST_PTR_NODE_MAGIC,
                ptr_height,
                ptr_row,
                node_index,
                child_count,
            ) {
                assert_eq!(children.len(), child_count);
                assert_eq!(
                    super::encode_pointer_node(
                        super::FOREST_PTR_NODE_MAGIC,
                        ptr_height,
                        ptr_row,
                        node_index,
                        &children,
                    ),
                    Ok(data.to_vec())
                );
            }

            let raw_len = u32::from_le_bytes([header[4], header[5], header[6], header[7]]);
            if let Some(encoded_len) = super::LsmFilterLen::new(super::u32_to_usize(raw_len))
                && let Ok(body) = super::decode_lsm_filter_root(data, encoded_len)
            {
                assert_eq!(super::encode_lsm_filter_root(encoded_len, &body), data);
            }

            let undo_height = u32::from_le_bytes([header[4], header[5], header[6], header[7]]);
            if let Ok(body) = super::decode_undo_node(data, undo_height) {
                match &body {
                    super::UndoNodeBody::Inline(raw) => {
                        assert!(raw.len() <= super::UNDO_BLOB_INLINE_MAX);
                    }
                    super::UndoNodeBody::Indirect {
                        total_len,
                        chunk_ptrs,
                    } => {
                        assert!(*total_len > super::UNDO_BLOB_INLINE_MAX);
                        assert!(*total_len <= super::UNDO_BLOB_BYTES_MAX);
                        assert_eq!(
                            chunk_ptrs.len(),
                            total_len.div_ceil(super::UNDO_BLOB_CHUNK_MAX)
                        );
                    }
                }
                let reencoded = super::encode_undo_node(undo_height, &body);
                assert_eq!(reencoded, data);
            }
        }
    }

    fn check_bridge_messages(data: &[u8]) {
        if let Ok(req) = crate::protocol::GetUtreexoProof::from_bytes(data) {
            assert_eq!(req.to_bytes(), data);
        }
        if let Ok(proof) = crate::protocol::UtreexoProofMessage::from_bytes(data) {
            assert_eq!(proof.to_bytes(), data);
        }
        if let Ok(not_found) = crate::protocol::NotFound::from_bytes(data) {
            let mut reencoded = Vec::new();
            crate::serialize::Encode::encode(&not_found, &mut reencoded);
            assert_eq!(reencoded, data);
        }
    }

    const FOREST_MARKER: u8 = 0xff;

    const FOREST_STEPS_MAX: usize = 24;

    const FOREST_LEAVES_COUNT_MAX: u64 = 128;

    struct Accumulators {
        forest: super::Forest,
        stump: super::Stump,
        live: std::collections::BTreeSet<super::Hash>,
        leaves_count: u64,
    }

    struct Step {
        undo: super::ForestUndo,
        stump: super::Stump,
        live: std::collections::BTreeSet<super::Hash>,
    }

    fn take_byte(cursor: &mut &[u8]) -> u8 {
        if let Some((&first, rest)) = cursor.split_first() {
            *cursor = rest;
            first
        } else {
            0
        }
    }

    impl Accumulators {
        fn new() -> Accumulators {
            Accumulators {
                forest: super::Forest::new(),
                stump: super::Stump::new(),
                live: std::collections::BTreeSet::new(),
                leaves_count: 0,
            }
        }

        fn check(&self) {
            assert_eq!(self.forest.stump(), self.stump);
            let leaves = self.forest.live_leaves();
            let hashes: std::collections::BTreeSet<super::Hash> =
                leaves.iter().map(|&(_, hash)| hash).collect();
            assert_eq!(hashes.len(), leaves.len());
            assert_eq!(hashes, self.live);
            let mut roots = self.stump.roots().to_vec();
            assert_eq!(
                super::Stump::from_parts(roots.clone(), self.stump.num_leaves()),
                Ok(self.stump.clone())
            );
            roots.push(None);
            assert_eq!(
                super::Stump::from_parts(roots.clone(), self.stump.num_leaves()),
                Err(super::Error::InvalidStump {
                    roots: roots.len(),
                    expected: roots.len() - 1,
                })
            );
        }

        fn take_targets(&self, cursor: &mut &[u8]) -> Vec<(u64, super::Hash)> {
            let leaves = self.forest.live_leaves();
            let count = usize::from(take_byte(cursor) % 8);
            let mut targets: Vec<(u64, super::Hash)> = Vec::new();
            for _ in 0..count.min(leaves.len()) {
                targets.push(leaves[usize::from(take_byte(cursor)) % leaves.len()]);
            }
            targets.sort_unstable();
            targets.dedup();
            targets
        }

        fn modify(&mut self, cursor: &mut &[u8]) -> Step {
            let targets = self.take_targets(cursor);
            let adds: Vec<super::Hash> = (0..take_byte(cursor) % 16)
                .map(|_| {
                    self.leaves_count += 1;
                    super::sha512_256(&self.leaves_count.to_le_bytes())
                })
                .collect();
            let (positions, hashes): (Vec<u64>, Vec<super::Hash>) = targets.iter().copied().unzip();
            let proof = self.prove(&positions, &hashes);
            let step_stump = self.stump.clone();
            let step_live = self.live.clone();
            let undo = self
                .forest
                .modify(&adds, &positions)
                .expect("live leaves can be deleted");
            assert_eq!(self.stump.modify(&adds, &hashes, &proof), Ok(()));
            for hash in &hashes {
                assert!(self.live.remove(hash));
            }
            self.live.extend(adds);
            assert_eq!(undo.prev_num_leaves(), step_stump.num_leaves());
            assert_eq!(undo.post_num_leaves(), self.stump.num_leaves());
            let encoded = super::encode_forest_undo(&undo).expect("a small undo encodes");
            assert_eq!(super::decode_forest_undo(&encoded).as_ref(), Ok(&undo));
            Step {
                undo,
                stump: step_stump,
                live: step_live,
            }
        }

        fn prove(&self, positions: &[u64], hashes: &[super::Hash]) -> super::Proof {
            let proof = self
                .forest
                .prove(positions)
                .expect("live leaves have a proof");
            assert_eq!(self.stump.verify(&proof, hashes), Ok(()));
            assert_eq!(
                super::expected_proof_hashes(self.stump.num_leaves(), positions),
                Ok(proof.hashes().len())
            );
            assert_eq!(
                super::Proof::from_bytes(&proof.to_bytes()),
                Ok(proof.clone())
            );
            proof
        }

        fn rollback(&mut self, step: Step) {
            assert_eq!(self.forest.rollback(&step.undo), Ok(()));
            self.stump = step.stump;
            self.live = step.live;
        }

        fn refuse_other_undo(&self, undo: &super::ForestUndo) {
            if undo.post_roots != self.stump.roots() {
                let mut forest = self.forest.clone();
                assert_eq!(forest.rollback(undo), Err(super::Error::UndoMismatch));
                assert_eq!(forest, self.forest);
            }
        }

        fn refuse_changed_proof(&self, cursor: &mut &[u8]) {
            let (mut positions, mut hashes): (Vec<u64>, Vec<super::Hash>) =
                self.take_targets(cursor).into_iter().unzip();
            if positions.is_empty() {
                return;
            }
            let proof = self.prove(&positions, &hashes);
            let mut proof_hashes = proof.hashes().to_vec();
            let change = take_byte(cursor);
            let pick = usize::from(take_byte(cursor));
            let bit = 1_u8 << (pick % 8);
            match change % 6 {
                0 => {
                    let index = pick % hashes.len();
                    hashes[index][pick % 32] ^= bit;
                }
                1 if !proof_hashes.is_empty() => {
                    let index = pick % proof_hashes.len();
                    proof_hashes[index][pick % 32] ^= bit;
                }
                2 if !proof_hashes.is_empty() => {
                    proof_hashes.remove(pick % proof_hashes.len());
                }
                3 => {
                    proof_hashes.insert(pick % (proof_hashes.len() + 1), [bit; 32]);
                }
                4 => {
                    let index = pick % positions.len();
                    positions[index] ^= u64::from(bit);
                }
                _ => {
                    hashes.pop();
                }
            }
            let Ok(changed) = super::Proof::new(positions, proof_hashes) else {
                return;
            };
            let refused = self.stump.verify(&changed, &hashes);
            assert!(refused.is_err());
            let mut stump = self.stump.clone();
            assert_eq!(stump.modify(&[], &hashes, &changed), refused);
            assert_eq!(stump, self.stump);
        }

        fn check_position(&self, position: u64) {
            assert!(self.forest.prove(&[position, position]).is_err());
            let proof = self.forest.prove(&[position]);
            match self.forest.leaf_at(position) {
                Some(hash) => {
                    let proof = proof.expect("a live leaf has a proof");
                    assert_eq!(self.stump.verify(&proof, &[hash]), Ok(()));
                }
                None => {
                    assert!(proof.is_err());
                    let mut forest = self.forest.clone();
                    assert!(forest.delete(&[position]).is_err());
                    assert_eq!(forest, self.forest);
                }
            }
        }
    }

    fn check_forest_steps(mut cursor: &[u8]) {
        assert_eq!(
            super::sha512_256(cursor),
            bitcoin_hashes::sha512_256::Hash::hash(cursor).to_byte_array()
        );
        let mut accumulators = Accumulators::new();
        let mut steps: Vec<Step> = Vec::new();
        for _ in 0..FOREST_STEPS_MAX {
            if cursor.is_empty() {
                break;
            }
            match take_byte(&mut cursor) % 8 {
                0..=2 if accumulators.leaves_count < FOREST_LEAVES_COUNT_MAX => {
                    let step = accumulators.modify(&mut cursor);
                    steps.push(step);
                    accumulators.check();
                }
                3 => {
                    if let Some(step) = steps.pop() {
                        accumulators.rollback(step);
                        accumulators.check();
                    }
                }
                4 => {
                    let pick = usize::from(take_byte(&mut cursor));
                    if let Some(step) = steps.get(pick % steps.len().max(1)) {
                        accumulators.refuse_other_undo(&step.undo);
                    }
                }
                5 => accumulators.check_position(u64::from(take_byte(&mut cursor)) * 2),
                6 => accumulators.check_position(u64::from(take_byte(&mut cursor)) * 2 + 1),
                _ => accumulators.refuse_changed_proof(&mut cursor),
            }
        }
        while let Some(step) = steps.pop() {
            accumulators.rollback(step);
        }
        accumulators.check();
        assert_eq!(accumulators.forest, super::Forest::new());
    }

    pub fn utreexo(data: &[u8]) {
        if let Some((&FOREST_MARKER, steps)) = data.split_first() {
            check_forest_steps(steps);
        }
        check_proof(data);
        check_ttl_record(data);
        check_grid_records(data);
        check_bridge_messages(data);
    }
}

#[cfg(test)]
mod tests {
    fn hex_to_hash(hex: &str) -> super::Hash {
        assert_eq!(hex.len(), 64);
        let bytes = hex.as_bytes();
        let mut out = [0u8; 32];
        for (i, slot) in out.iter_mut().enumerate() {
            let hi = hex_nibble(bytes[i * 2]);
            let lo = hex_nibble(bytes[i * 2 + 1]);
            *slot = (hi << 4) | lo;
        }
        out
    }

    fn hex_nibble(byte: u8) -> u8 {
        match byte {
            b'0'..=b'9' => byte - b'0',
            b'a'..=b'f' => byte - b'a' + 10,
            b'A'..=b'F' => byte - b'A' + 10,
            _ => panic!("invalid hex byte {byte}"),
        }
    }

    fn leaf_hash(id: u64) -> super::Hash {
        super::sha512_256(&id.to_le_bytes())
    }

    struct Rng {
        state: u64,
    }

    impl Rng {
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

        fn next_usize(&mut self, bound: usize) -> usize {
            assert!(bound > 0);
            (self.next_u64() % (bound as u64)) as usize
        }
    }

    fn assert_forest_structural_invariants(forest: &super::Forest) {
        let mut counted_leaves: u64 = 0;
        for row_usize in 0..forest.rows.len() {
            let row = row_usize as u8;
            assert_eq!(
                forest.rows[row_usize].len() as u64,
                forest.num_leaves >> row
            );
            let has_root = ((forest.num_leaves >> row) & 1) == 1;
            let root_col = (forest.num_leaves >> row) - 1;
            for col_usize in 0..forest.rows[row_usize].len() {
                let col = col_usize as u64;
                if let Some(hash) = forest.rows[row_usize][col_usize] {
                    if row == 0 {
                        counted_leaves += 1;
                    } else {
                        let left = forest.get_coord(row - 1, col << 1);
                        let right = forest.get_coord(row - 1, (col << 1) | 1);
                        assert_eq!(left.is_some(), right.is_some());
                        match (left, right) {
                            (Some(l), Some(r)) => {
                                assert_eq!(hash, super::parent_hash(l, r));
                            }
                            (None, None) => {
                                counted_leaves += 1;
                            }
                            _ => unreachable!(),
                        }
                    }
                } else if !(has_root && col == root_col) && row + 1 < forest.rows.len() as u8 {
                    let parent = forest.get_coord(row + 1, col >> 1);
                    if parent.is_some() {
                        assert!(forest.get_coord(row, col ^ 1).is_none());
                    }
                }
            }
        }
        assert_eq!(counted_leaves, forest.live_leaves_count());
    }

    #[test]
    fn sha512_256_matches_official_nist_test_vectors() {
        assert_eq!(
            super::sha512_256(b""),
            hex_to_hash("c672b8d1ef56ed28ab87c3622c5114069bdd3ad7b8f9737498d0c01ecef0967a")
        );
        assert_eq!(
            super::sha512_256(b"abc"),
            hex_to_hash("53048e2681941ef99b2e29b76b4c7dabe4c2d0c634fc6d46e0e2f13107e7af23")
        );
        assert_eq!(
            super::sha512_256(
                b"abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmnoijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu"
            ),
            hex_to_hash("3928e184fb8690f840da3988121d31be65cb9d3ef83ee6146feac861e19b563a")
        );
    }

    #[test]
    fn sha512_256_matches_padding_and_block_boundaries() {
        assert_eq!(
            super::sha512_256(&[b'a'; 111]),
            hex_to_hash("0239e429f98d0ed61ee8e2a7c30afe98c1c3a80ce5dff62a107e9c538f7632ce")
        );
        assert_eq!(
            super::sha512_256(&[b'a'; 112]),
            hex_to_hash("9216b5303edb66504570bee90e48ea5beaa5e9fe9f760bbd3e0460559fc005f6")
        );
        assert_eq!(
            super::sha512_256(&[b'a'; 113]),
            hex_to_hash("d0ac79bea5bc97ac80c77c7cbbe92811ba9997eb0ce3c9888f9cef8362d187cd")
        );
        assert_eq!(
            super::sha512_256(&[b'a'; 128]),
            hex_to_hash("b88f97e274f9c1d49f181c8cbd01a9c74930ad055a46ac4499a1d601f1c80bf2")
        );
    }

    #[test]
    fn parent_hash_concatenates_left_then_right_under_sha512_256() {
        let left = leaf_hash(1);
        let right = leaf_hash(2);
        let mut concat = [0u8; 64];
        concat[..32].copy_from_slice(&left);
        concat[32..].copy_from_slice(&right);
        assert_eq!(super::parent_hash(left, right), super::sha512_256(&concat));
        assert_ne!(
            super::parent_hash(left, right),
            super::parent_hash(right, left)
        );
    }

    #[test]
    fn forest_coordinates_match_utreexo_geometry() {
        assert_eq!(super::forest_rows(0), 0);
        assert_eq!(super::forest_rows(1), 0);
        assert_eq!(super::forest_rows(2), 1);
        assert_eq!(super::forest_rows(3), 2);
        assert_eq!(super::forest_rows(4), 2);
        assert_eq!(super::forest_rows(5), 3);
        assert_eq!(super::forest_rows(8), 3);
        assert_eq!(super::forest_rows(9), 4);
        assert_eq!(
            super::forest_rows(super::LEAVES_MAX),
            super::FOREST_ROWS_MAX
        );
        assert_eq!(super::row_count_for_leaves(0), 0);
        assert_eq!(super::row_count_for_leaves(1), 1);
        assert_eq!(super::row_count_for_leaves(2), 2);
        assert_eq!(super::row_count_for_leaves(3), 2);
        assert_eq!(super::row_count_for_leaves(4), 3);
        assert_eq!(super::row_count_for_leaves(8), 4);
        assert_eq!(
            super::row_count_for_leaves(super::LEAVES_MAX),
            super::FOREST_ROWS_MAX + 1
        );

        assert_eq!(super::pos_to_row_col(0, 0), None);
        assert_eq!(super::pos_to_row_col(0, 1), Some((0, 0)));
        assert_eq!(super::pos_to_row_col(1, 1), None);

        assert_eq!(super::pos_to_row_col(0, 3), Some((0, 0)));
        assert_eq!(super::pos_to_row_col(2, 3), Some((0, 2)));
        assert_eq!(super::pos_to_row_col(3, 3), None);
        assert_eq!(super::pos_to_row_col(4, 3), Some((1, 0)));
        assert_eq!(super::pos_to_row_col(5, 3), None);
        assert_eq!(super::pos_to_row_col(6, 3), None);
        assert_eq!(super::pos_to_row_col(7, 3), None);

        assert_eq!(super::root_position(5, 2, 3), 12);
        assert_eq!(super::root_position(5, 0, 3), 4);
        assert_eq!(super::root_index_for_row(5, 2), 0);
        assert_eq!(super::root_index_for_row(5, 0), 1);
        assert_eq!(super::parent_pos(0, 3), 8);
        assert_eq!(super::parent_pos(1, 3), 8);
        assert_eq!(super::parent_pos(8, 3), 12);
        assert_eq!(super::parent_pos(12, 3), 14);
        assert_eq!(super::left_child_pos(8, 3), 0);
        assert_eq!(super::left_child_pos(12, 3), 8);
        assert_eq!(super::left_child_pos(14, 3), 12);
    }

    #[test]
    fn empty_forest_and_stump_behave_consistently() {
        let mut forest = super::Forest::new();
        let mut stump = super::Stump::new();
        assert_eq!(forest.num_leaves(), 0);
        assert_eq!(forest.live_leaves_count(), 0);
        assert_eq!(forest.stump(), stump);
        assert_eq!(stump.roots(), &[]);
        assert_eq!(stump.num_leaves(), 0);
        assert_eq!(forest.leaf_at(0), None);
        assert!(forest.live_leaves().is_empty());

        let empty_proof = forest.prove(&[]).unwrap();
        assert!(empty_proof.targets().is_empty());
        assert!(empty_proof.hashes().is_empty());
        assert_eq!(stump.verify(&empty_proof, &[]), Ok(()));

        let undo = forest.modify(&[], &[]).unwrap();
        assert_eq!(undo.prev_num_leaves(), 0);
        assert_eq!(undo.post_num_leaves(), 0);
        assert_eq!(forest.rollback(&undo), Ok(()));
        assert_eq!(stump.modify(&[], &[], &empty_proof), Ok(()));

        assert_eq!(
            super::Proof::new(Vec::new(), vec![leaf_hash(1)]),
            Err(super::Error::InvalidProof)
        );
    }

    #[test]
    fn sequential_adds_produce_exact_merkle_roots_and_matching_stump() {
        let mut forest = super::Forest::new();
        let mut stump = super::Stump::new();
        let leaves: Vec<super::Hash> = (0..8).map(leaf_hash).collect();

        forest.add(&[leaves[0]]).unwrap();
        stump.add(&[leaves[0]]).unwrap();
        assert_eq!(forest.stump(), stump);
        assert_eq!(stump.roots(), &[Some(leaves[0])]);
        assert_eq!(forest.leaf_at(0), Some(leaves[0]));

        forest.add(&[leaves[1]]).unwrap();
        stump.add(&[leaves[1]]).unwrap();
        let h01 = super::parent_hash(leaves[0], leaves[1]);
        assert_eq!(forest.stump(), stump);
        assert_eq!(stump.roots(), &[Some(h01)]);
        assert_eq!(forest.leaf_at(2), None);

        forest.add(&[leaves[2]]).unwrap();
        stump.add(&[leaves[2]]).unwrap();
        assert_eq!(forest.stump(), stump);
        assert_eq!(stump.roots(), &[Some(h01), Some(leaves[2])]);

        forest.add(&leaves[3..8]).unwrap();
        stump.add(&leaves[3..8]).unwrap();
        assert_eq!(forest.stump(), stump);
        assert_eq!(forest.num_leaves(), 8);
        assert_eq!(stump.num_leaves(), 8);
        assert_eq!(forest.live_leaves_count(), 8);

        let h23 = super::parent_hash(leaves[2], leaves[3]);
        let h45 = super::parent_hash(leaves[4], leaves[5]);
        let h67 = super::parent_hash(leaves[6], leaves[7]);
        let expected_root =
            super::parent_hash(super::parent_hash(h01, h23), super::parent_hash(h45, h67));
        assert_eq!(stump.roots(), &[Some(expected_root)]);
        assert_forest_structural_invariants(&forest);
    }

    #[test]
    fn batch_proof_is_compact_and_handles_promoted_and_multi_row_deletes() {
        let mut forest = super::Forest::new();
        let mut stump = super::Stump::new();
        let leaves: Vec<super::Hash> = (0..8).map(leaf_hash).collect();
        forest.add(&leaves).unwrap();
        stump.add(&leaves).unwrap();

        let proof_four = forest.prove(&[0, 1, 2, 3]).unwrap();
        assert_eq!(proof_four.targets(), &[0, 1, 2, 3]);
        assert_eq!(proof_four.hashes().len(), 1);
        assert_eq!(stump.verify(&proof_four, &leaves[0..4]), Ok(()));

        let proof_three = forest.prove(&[0, 2, 3]).unwrap();
        assert_eq!(proof_three.hashes().len(), 2);
        assert_eq!(
            stump.verify(&proof_three, &[leaves[0], leaves[2], leaves[3]]),
            Ok(())
        );

        let proof_five = forest.prove(&[0, 1, 2, 3, 4]).unwrap();
        assert_eq!(proof_five.hashes().len(), 2);
        assert_eq!(stump.verify(&proof_five, &leaves[0..5]), Ok(()));
        forest.delete(&[0, 1, 2, 3, 4]).unwrap();
        stump.delete(&leaves[0..5], &proof_five).unwrap();
        assert_eq!(forest.stump(), stump);
        assert_eq!(forest.live_leaves_count(), 3);
        assert_forest_structural_invariants(&forest);

        let remaining = forest.live_leaves();
        assert_eq!(
            remaining,
            vec![(10, leaves[6]), (11, leaves[7]), (12, leaves[5])]
        );
        assert_eq!(forest.leaf_at(10), Some(leaves[6]));
        assert_eq!(forest.leaf_at(12), Some(leaves[5]));
        assert_eq!(forest.leaf_at(0), None);
        assert_eq!(forest.leaf_at(13), None);
        assert_eq!(forest.leaf_at(14), None);
        assert_eq!(forest.leaf_at(15), None);

        let targets = [10, 12];
        let target_hashes = [leaves[6], leaves[5]];
        let multi_row_proof = forest.prove(&targets).unwrap();
        assert_eq!(multi_row_proof.hashes().len(), 1);
        assert_eq!(stump.verify(&multi_row_proof, &target_hashes), Ok(()));
        forest.delete(&targets).unwrap();
        stump.delete(&target_hashes, &multi_row_proof).unwrap();
        assert_eq!(forest.stump(), stump);
        assert_eq!(stump.roots(), &[Some(leaves[7])]);
        assert_eq!(forest.live_leaves(), vec![(14, leaves[7])]);
        assert_forest_structural_invariants(&forest);

        let root_proof = forest.prove(&[14]).unwrap();
        assert!(root_proof.hashes().is_empty());
        forest.delete(&[14]).unwrap();
        stump.delete(&[leaves[7]], &root_proof).unwrap();
        assert_eq!(forest.stump(), stump);
        assert_eq!(stump.roots(), &[None]);
        assert_eq!(forest.live_leaves_count(), 0);
        assert_forest_structural_invariants(&forest);
    }

    #[test]
    fn adding_over_empty_roots_and_zero_hash_leaves_match_between_forest_and_stump() {
        let mut forest = super::Forest::new();
        let mut stump = super::Stump::new();

        let zero_leaf = [0u8; 32];
        forest.add(&[zero_leaf]).unwrap();
        stump.add(&[zero_leaf]).unwrap();
        let p0 = forest.prove(&[0]).unwrap();
        assert_eq!(stump.verify(&p0, &[zero_leaf]), Ok(()));
        forest.delete(&[0]).unwrap();
        stump.delete(&[zero_leaf], &p0).unwrap();
        assert_eq!(stump.roots(), &[None]);
        assert_eq!(forest.stump(), stump);

        let b = leaf_hash(100);
        let c = leaf_hash(101);
        let d = leaf_hash(102);
        let undo = forest.add(&[b, c]).unwrap();
        assert_eq!(undo.prev_num_leaves(), 1);
        assert_eq!(undo.post_num_leaves(), 3);
        stump.add(&[b, c]).unwrap();
        assert_eq!(forest.stump(), stump);
        assert_eq!(stump.roots(), &[Some(b), Some(c)]);
        assert_forest_structural_invariants(&forest);

        let snap = forest.clone();
        let p_c = forest.prove(&[2]).unwrap();
        let undo_del = forest.delete(&[2]).unwrap();
        stump.delete(&[c], &p_c).unwrap();
        assert_eq!(forest.stump(), stump);
        assert_eq!(stump.roots(), &[Some(b), None]);

        let undo_add_d = forest.add(&[d]).unwrap();
        stump.add(&[d]).unwrap();
        assert_eq!(forest.stump(), stump);
        assert_eq!(stump.roots(), &[Some(super::parent_hash(b, d))]);
        assert_forest_structural_invariants(&forest);

        forest.rollback(&undo_add_d).unwrap();
        forest.rollback(&undo_del).unwrap();
        assert_eq!(forest, snap);
        forest.rollback(&undo).unwrap();
        assert_eq!(forest.stump().roots(), &[None]);
        assert_eq!(forest.num_leaves(), 1);
    }

    #[test]
    fn consecutive_empty_roots_promote_cleanly_and_rollback_identically() {
        let mut forest = super::Forest::new();
        let mut stump = super::Stump::new();
        let l0 = leaf_hash(10);
        let l1 = leaf_hash(11);
        let l2 = leaf_hash(12);
        let l3 = leaf_hash(13);
        let l4 = leaf_hash(14);
        forest.add(&[l0, l1, l2]).unwrap();
        stump.add(&[l0, l1, l2]).unwrap();

        let p_all = forest.prove(&[0, 1, 2]).unwrap();
        assert!(p_all.hashes().is_empty());
        forest.delete(&[0, 1, 2]).unwrap();
        stump.delete(&[l0, l1, l2], &p_all).unwrap();
        assert_eq!(stump.roots(), &[None, None]);
        assert_eq!(forest.stump(), stump);

        let before = forest.clone();
        let undo = forest.add(&[l3]).unwrap();
        stump.add(&[l3]).unwrap();
        assert_eq!(forest.stump(), stump);
        assert_eq!(stump.roots(), &[Some(l3)]);
        assert_eq!(forest.live_leaves(), vec![(6, l3)]);
        assert_forest_structural_invariants(&forest);

        forest.rollback(&undo).unwrap();
        assert_eq!(forest, before);

        let mut forest2 = super::Forest::new();
        let mut stump2 = super::Stump::new();
        forest2.add(&[l0, l1, l2]).unwrap();
        stump2.add(&[l0, l1, l2]).unwrap();
        let p01 = forest2.prove(&[0, 1]).unwrap();
        forest2.delete(&[0, 1]).unwrap();
        stump2.delete(&[l0, l1], &p01).unwrap();
        assert_eq!(stump2.roots(), &[None, Some(l2)]);

        let snap2 = forest2.clone();
        let undo2 = forest2.modify(&[l3, l4], &[]).unwrap();
        let empty = super::Proof::new(Vec::new(), Vec::new()).unwrap();
        stump2.modify(&[l3, l4], &[], &empty).unwrap();
        assert_eq!(forest2.stump(), stump2);
        assert_eq!(
            stump2.roots(),
            &[Some(super::parent_hash(l2, l3)), Some(l4)]
        );
        assert_forest_structural_invariants(&forest2);

        forest2.rollback(&undo2).unwrap();
        assert_eq!(forest2, snap2);
    }

    #[test]
    fn deleting_promoted_sibling_alongside_other_deletions_matches_stump() {
        let mut forest = super::Forest::new();
        let mut stump = super::Stump::new();
        let leaves: Vec<super::Hash> = (0..8).map(leaf_hash).collect();
        forest.add(&leaves).unwrap();
        stump.add(&leaves).unwrap();

        let del_positions = [0, 1, 2, 3, 4, 6, 7];
        let del_hashes: Vec<super::Hash> =
            del_positions.iter().map(|&p| leaves[p as usize]).collect();
        let proof = forest.prove(&del_positions).unwrap();
        assert_eq!(proof.hashes(), &[leaves[5]]);
        assert_eq!(stump.verify(&proof, &del_hashes), Ok(()));

        let before = forest.clone();
        let undo = forest.delete(&del_positions).unwrap();
        stump.delete(&del_hashes, &proof).unwrap();
        assert_eq!(forest.stump(), stump);
        assert_eq!(stump.roots(), &[Some(leaves[5])]);
        assert_eq!(forest.live_leaves(), vec![(14, leaves[5])]);
        assert_forest_structural_invariants(&forest);

        forest.rollback(&undo).unwrap();
        assert_eq!(forest, before);
    }

    #[test]
    fn stump_and_forest_reject_invalid_inputs_without_mutating_state() {
        let mut forest = super::Forest::new();
        let mut stump = super::Stump::new();
        let leaves: Vec<super::Hash> = (0..4).map(leaf_hash).collect();
        forest.add(&leaves).unwrap();
        stump.add(&leaves).unwrap();

        let forest_before = forest.clone();
        let stump_before = stump.clone();

        assert_eq!(
            forest.prove(&[2, 1]),
            Err(super::Error::UnsortedOrDuplicateTarget)
        );
        assert_eq!(
            forest.prove(&[1, 1]),
            Err(super::Error::UnsortedOrDuplicateTarget)
        );
        assert_eq!(forest.prove(&[7]), Err(super::Error::InvalidPosition(7)));
        assert_eq!(forest.prove(&[4]), Err(super::Error::TargetNotLeaf(4)));

        assert_eq!(
            forest.delete(&[2, 1]),
            Err(super::Error::UnsortedOrDuplicateTarget)
        );
        assert_eq!(
            forest.delete(&[1, 1]),
            Err(super::Error::UnsortedOrDuplicateTarget)
        );
        assert_eq!(
            forest.modify(&[leaf_hash(99)], &[2, 1]),
            Err(super::Error::UnsortedOrDuplicateTarget)
        );
        assert_eq!(
            forest.modify(&[leaf_hash(99)], &[1, 1]),
            Err(super::Error::UnsortedOrDuplicateTarget)
        );
        assert_eq!(
            forest.modify(&[leaf_hash(99)], &[4]),
            Err(super::Error::TargetNotLeaf(4))
        );
        assert_eq!(forest, forest_before);

        let valid_proof = forest.prove(&[0]).unwrap();
        assert_eq!(
            stump.verify(&valid_proof, &[]),
            Err(super::Error::TargetHashCountMismatch {
                targets: 1,
                hashes: 0,
            })
        );

        let mut wrong_leaf = leaves[0];
        wrong_leaf[0] ^= 1;
        assert_eq!(
            stump.verify(&valid_proof, &[wrong_leaf]),
            Err(super::Error::InvalidProof)
        );

        let mut tampered_hashes = valid_proof.hashes().to_vec();
        tampered_hashes[0][0] ^= 1;
        let tampered_proof = super::Proof::new(vec![0], tampered_hashes).unwrap();
        assert_eq!(
            stump.modify(&[leaf_hash(99)], &[leaves[0]], &tampered_proof),
            Err(super::Error::InvalidProof)
        );
        assert_eq!(stump, stump_before);

        let short_proof = super::Proof::new(vec![0], vec![valid_proof.hashes()[0]]).unwrap();
        assert_eq!(
            stump.verify(&short_proof, &[leaves[0]]),
            Err(super::Error::InvalidProof)
        );

        let mut long_hashes = valid_proof.hashes().to_vec();
        long_hashes.push(leaf_hash(123));
        let long_proof = super::Proof::new(vec![0], long_hashes).unwrap();
        assert_eq!(
            stump.verify(&long_proof, &[leaves[0]]),
            Err(super::Error::InvalidProof)
        );

        let oob_proof = super::Proof::new(vec![7], Vec::new()).unwrap();
        assert_eq!(
            stump.verify(&oob_proof, &[leaves[0]]),
            Err(super::Error::InvalidPosition(7))
        );

        let ancestor_proof = super::Proof::new(vec![0, 4], vec![leaves[1]]).unwrap();
        assert_eq!(
            stump.verify(&ancestor_proof, &[leaves[0], leaves[1]]),
            Err(super::Error::AncestorTarget(4))
        );

        assert_eq!(
            forest.prove_with_limits(&[0], 1, 1),
            Err(super::Error::TooManyProofHashes { count: 2, max: 1 })
        );
        assert_eq!(
            forest.prove_with_limits(&[0], 1, 2),
            Ok(valid_proof.clone())
        );
        let too_many_prove_targets: Vec<u64> = (0..=(super::PROOF_TARGETS_MAX as u64)).collect();
        assert_eq!(
            forest.prove(&too_many_prove_targets),
            Err(super::Error::TooManyTargets {
                count: super::PROOF_TARGETS_MAX + 1,
                max: super::PROOF_TARGETS_MAX,
            })
        );

        assert_eq!(
            super::Stump::from_parts(vec![Some(leaves[0]), Some(leaves[1])], 1),
            Err(super::Error::InvalidStump {
                roots: 2,
                expected: 1,
            })
        );
        assert_eq!(
            super::Stump::from_parts(Vec::new(), super::LEAVES_MAX + 1),
            Err(super::Error::ForestFull)
        );
        let mut full_stump =
            super::Stump::from_parts(vec![Some(leaves[0])], super::LEAVES_MAX).unwrap();
        let top_root_pos = super::root_position(
            super::LEAVES_MAX,
            super::FOREST_ROWS_MAX,
            super::FOREST_ROWS_MAX,
        );
        let full_root_proof = super::Proof::new(vec![top_root_pos], Vec::new()).unwrap();
        assert_eq!(full_stump.verify(&full_root_proof, &[leaves[0]]), Ok(()));
        assert_eq!(full_stump.delete(&[leaves[0]], &full_root_proof), Ok(()));
        assert_eq!(full_stump.roots(), &[None]);

        let mut near_full_stump = super::Stump::from_parts(
            vec![Some(leaves[0]); super::FOREST_ROWS_MAX as usize],
            super::LEAVES_MAX - 1,
        )
        .unwrap();
        assert_eq!(
            near_full_stump.add(&[leaves[1], leaves[2]]),
            Err(super::Error::ForestFull)
        );
        assert_eq!(near_full_stump.add(&[leaves[1]]), Ok(()));
        assert_eq!(near_full_stump.num_leaves(), super::LEAVES_MAX);
        assert_eq!(near_full_stump.roots().len(), 1);
        assert_eq!(
            near_full_stump.add(&[leaves[2]]),
            Err(super::Error::ForestFull)
        );
    }

    #[test]
    fn rollback_rejects_mismatched_undo_records_atomically() {
        let mut forest = super::Forest::new();
        let u1 = forest.add(&[leaf_hash(1), leaf_hash(2)]).unwrap();
        let u2 = forest.add(&[leaf_hash(3)]).unwrap();
        let before = forest.clone();

        assert_eq!(forest.rollback(&u1), Err(super::Error::UndoMismatch));
        assert_eq!(forest, before);

        let mut bad_live_count = u2.clone();
        bad_live_count.post_live_leaves_count += 1;
        assert_eq!(
            forest.rollback(&bad_live_count),
            Err(super::Error::UndoMismatch)
        );
        assert_eq!(forest, before);

        let mut bad_slot_row = u2.clone();
        bad_slot_row.slot_changes.push(super::SlotChange {
            row: 64,
            col: 0,
            previous: None,
        });
        assert_eq!(
            forest.rollback(&bad_slot_row),
            Err(super::Error::UndoMismatch)
        );
        assert_eq!(forest, before);

        let mut bad_slot_col = u2.clone();
        bad_slot_col.slot_changes.push(super::SlotChange {
            row: 0,
            col: bad_slot_col.prev_num_leaves,
            previous: None,
        });
        assert_eq!(
            forest.rollback(&bad_slot_col),
            Err(super::Error::UndoMismatch)
        );
        assert_eq!(forest, before);

        let mut bad_prev_num_leaves = u2.clone();
        bad_prev_num_leaves.prev_num_leaves = bad_prev_num_leaves.post_num_leaves + 1;
        assert_eq!(
            forest.rollback(&bad_prev_num_leaves),
            Err(super::Error::UndoMismatch)
        );
        assert_eq!(forest, before);

        let mut bad_prev_live_count = u2.clone();
        bad_prev_live_count.prev_live_leaves_count = bad_prev_live_count.prev_num_leaves + 1;
        assert_eq!(
            forest.rollback(&bad_prev_live_count),
            Err(super::Error::UndoMismatch)
        );
        assert_eq!(forest, before);

        let mut competing_fork = super::Forest::new();
        competing_fork.add(&[leaf_hash(1), leaf_hash(2)]).unwrap();
        let competing_undo = competing_fork.add(&[leaf_hash(999)]).unwrap();
        assert_eq!(competing_fork.num_leaves(), forest.num_leaves());
        assert_eq!(
            competing_fork.live_leaves_count(),
            forest.live_leaves_count()
        );
        assert_eq!(
            forest.rollback(&competing_undo),
            Err(super::Error::UndoMismatch)
        );
        assert_eq!(forest, before);

        assert_eq!(forest.rollback(&u2), Ok(()));
        assert_eq!(forest.rollback(&u2), Err(super::Error::UndoMismatch));
        assert_eq!(forest.rollback(&u1), Ok(()));
        assert_eq!(forest, super::Forest::new());
    }

    #[test]
    fn proof_hashes_max_bounds_every_proof_and_full_forests_reach_it() {
        for num_leaves in 1u64..=16 {
            let mut forest = super::Forest::new();
            let leaves: Vec<super::Hash> = (0..num_leaves).map(leaf_hash).collect();
            forest.add(&leaves).unwrap();
            let rows = super::forest_rows(num_leaves);
            let mut hashes_seen_max = vec![0usize; leaves.len() + 1];
            for mask in 1u32..(1u32 << num_leaves) {
                let targets: Vec<u64> = (0..num_leaves)
                    .filter(|&leaf| mask & (1u32 << leaf) != 0)
                    .collect();
                let proof = forest.prove(&targets).unwrap();
                let seen_max = &mut hashes_seen_max[targets.len()];
                *seen_max = (*seen_max).max(proof.hashes().len());
            }
            for (targets_count, &seen_max) in hashes_seen_max.iter().enumerate() {
                let hashes_max = super::proof_hashes_max(targets_count, rows);
                assert!(seen_max <= hashes_max);
                if num_leaves.is_power_of_two() {
                    assert_eq!(seen_max, hashes_max);
                }
            }
        }
    }

    #[test]
    fn proof_hashes_max_bounds_proofs_of_promoted_leaves() {
        for num_leaves in 1u64..=10 {
            let leaves: Vec<super::Hash> = (0..num_leaves).map(leaf_hash).collect();
            let rows = super::forest_rows(num_leaves);
            for delete_mask in 0u32..(1u32 << num_leaves) - 1 {
                let mut forest = super::Forest::new();
                forest.add(&leaves).unwrap();
                let deletes: Vec<u64> = (0..num_leaves)
                    .filter(|&leaf| delete_mask & (1u32 << leaf) != 0)
                    .collect();
                forest.delete(&deletes).unwrap();
                let live: Vec<u64> = forest.live_leaves().iter().map(|&(pos, _)| pos).collect();
                assert_eq!(live.len() + deletes.len(), leaves.len());
                for mask in 1u32..(1u32 << live.len()) {
                    let targets: Vec<u64> = live
                        .iter()
                        .enumerate()
                        .filter(|&(index, _)| mask & (1u32 << index) != 0)
                        .map(|(_, &pos)| pos)
                        .collect();
                    let proof = forest.prove(&targets).unwrap();
                    assert!(proof.hashes().len() <= super::proof_hashes_max(targets.len(), rows));
                }
            }
        }
    }

    #[test]
    fn proof_binary_encoding_is_canonical_and_rejects_malformed_inputs() {
        let empty = super::Proof::new(Vec::new(), Vec::new()).unwrap();
        assert_eq!(empty.to_bytes(), vec![0x00, 0x00]);
        assert_eq!(super::Proof::from_bytes(&[0x00, 0x00]), Ok(empty));

        let proof = super::Proof::new(vec![0, 5, 14], vec![leaf_hash(10), leaf_hash(20)]).unwrap();
        let encoded = proof.to_bytes();
        assert_eq!(encoded.len(), 1 + 3 * 8 + 1 + 2 * 32);
        assert_eq!(super::Proof::from_bytes(&encoded), Ok(proof.clone()));

        let mut two = encoded.clone();
        two.extend_from_slice(&encoded);
        let mut cursor = two.as_slice();
        assert_eq!(super::Proof::decode(&mut cursor), Ok(proof.clone()));
        assert_eq!(super::Proof::decode(&mut cursor), Ok(proof.clone()));
        assert!(cursor.is_empty());

        let mut trailing = encoded.clone();
        trailing.push(0xaa);
        assert_eq!(
            super::Proof::from_bytes(&trailing),
            Err(super::Error::TrailingBytes(1))
        );

        for truncate_len in 0..encoded.len() {
            assert!(
                matches!(
                    super::Proof::from_bytes(&encoded[..truncate_len]),
                    Err(super::Error::Serialize(
                        crate::serialize::Error::UnexpectedEnd
                    ))
                ),
                "truncation at {truncate_len} should fail"
            );
        }

        let non_canonical_targets = [0xfd, 0x00, 0x00, 0x00];
        assert_eq!(
            super::Proof::from_bytes(&non_canonical_targets),
            Err(super::Error::Serialize(
                crate::serialize::Error::NonCanonicalCompactSize
            ))
        );

        let non_canonical_hashes = [0x00, 0xfd, 0x00, 0x00];
        assert_eq!(
            super::Proof::from_bytes(&non_canonical_hashes),
            Err(super::Error::Serialize(
                crate::serialize::Error::NonCanonicalCompactSize
            ))
        );

        let mut unsorted_bytes = vec![0x02];
        unsorted_bytes.extend_from_slice(&5u64.to_le_bytes());
        unsorted_bytes.extend_from_slice(&5u64.to_le_bytes());
        unsorted_bytes.push(0x00);
        assert_eq!(
            super::Proof::from_bytes(&unsorted_bytes),
            Err(super::Error::UnsortedOrDuplicateTarget)
        );

        assert_eq!(
            super::Proof::new(vec![2, 1], Vec::new()),
            Err(super::Error::UnsortedOrDuplicateTarget)
        );
        assert_eq!(
            super::Proof::new(vec![1, 1], Vec::new()),
            Err(super::Error::UnsortedOrDuplicateTarget)
        );
        let max_valid_pos = super::max_position_count(super::FOREST_ROWS_MAX) - 1;
        assert!(super::Proof::new(vec![max_valid_pos], Vec::new()).is_ok());
        for bad_pos in [super::max_position_count(super::FOREST_ROWS_MAX), u64::MAX] {
            assert_eq!(
                super::Proof::new(vec![bad_pos], Vec::new()),
                Err(super::Error::InvalidPosition(bad_pos))
            );
            let mut bad_pos_bytes = vec![0x01];
            bad_pos_bytes.extend_from_slice(&bad_pos.to_le_bytes());
            bad_pos_bytes.push(0x00);
            assert_eq!(
                super::Proof::from_bytes(&bad_pos_bytes),
                Err(super::Error::InvalidPosition(bad_pos))
            );
        }

        let max_hashes_for_one = usize::from(super::FOREST_ROWS_MAX);
        assert!(super::Proof::new(vec![0], vec![[0u8; 32]; max_hashes_for_one]).is_ok());
        assert_eq!(
            super::Proof::new(vec![0], vec![[0u8; 32]; max_hashes_for_one + 1]),
            Err(super::Error::InvalidProof)
        );
        assert_eq!(
            super::Proof::from_bytes(&[0x00, 0x01]),
            Err(super::Error::InvalidProof)
        );
        let mut too_many_hashes_for_one_bytes = vec![0x01];
        too_many_hashes_for_one_bytes.extend_from_slice(&0u64.to_le_bytes());
        crate::serialize::write_compact_size(
            &mut too_many_hashes_for_one_bytes,
            max_hashes_for_one + 1,
        );
        assert_eq!(
            super::Proof::from_bytes(&too_many_hashes_for_one_bytes),
            Err(super::Error::InvalidProof)
        );

        let max_targets: Vec<u64> = (0..super::PROOF_TARGETS_MAX as u64).collect();
        assert!(super::Proof::new(max_targets, Vec::new()).is_ok());
        for extra in [1usize, 2usize] {
            let too_many: Vec<u64> = (0..(super::PROOF_TARGETS_MAX + extra) as u64).collect();
            assert_eq!(
                super::Proof::new(too_many, Vec::new()),
                Err(super::Error::TooManyTargets {
                    count: super::PROOF_TARGETS_MAX + extra,
                    max: super::PROOF_TARGETS_MAX,
                })
            );
        }

        let min_targets_for_max_hashes =
            super::PROOF_HASHES_MAX.div_ceil(usize::from(super::FOREST_ROWS_MAX));
        let targets_for_max_hashes: Vec<u64> = (0..min_targets_for_max_hashes as u64).collect();
        let at_max_hashes_proof = super::Proof::new(
            targets_for_max_hashes.clone(),
            vec![[0u8; 32]; super::PROOF_HASHES_MAX],
        )
        .unwrap();
        assert_eq!(
            super::Proof::from_bytes(&at_max_hashes_proof.to_bytes()),
            Ok(at_max_hashes_proof)
        );
        for extra in [1usize, 2usize] {
            assert_eq!(
                super::Proof::new(
                    targets_for_max_hashes.clone(),
                    vec![[0u8; 32]; super::PROOF_HASHES_MAX + extra]
                ),
                Err(super::Error::TooManyProofHashes {
                    count: super::PROOF_HASHES_MAX + extra,
                    max: super::PROOF_HASHES_MAX,
                })
            );
        }

        let mut at_max_targets = Vec::new();
        crate::serialize::write_compact_size(&mut at_max_targets, super::PROOF_TARGETS_MAX);
        assert_eq!(
            super::Proof::from_bytes(&at_max_targets),
            Err(super::Error::Serialize(
                crate::serialize::Error::UnexpectedEnd
            ))
        );

        for extra in [1usize, 2usize] {
            let mut too_many_targets = Vec::new();
            crate::serialize::write_compact_size(
                &mut too_many_targets,
                super::PROOF_TARGETS_MAX + extra,
            );
            assert_eq!(
                super::Proof::from_bytes(&too_many_targets),
                Err(super::Error::TooManyTargets {
                    count: super::PROOF_TARGETS_MAX + extra,
                    max: super::PROOF_TARGETS_MAX,
                })
            );
        }

        let mut at_max_hashes = Vec::new();
        crate::serialize::write_compact_size(&mut at_max_hashes, min_targets_for_max_hashes);
        for &target in &targets_for_max_hashes {
            at_max_hashes.extend_from_slice(&target.to_le_bytes());
        }
        crate::serialize::write_compact_size(&mut at_max_hashes, super::PROOF_HASHES_MAX);
        assert_eq!(
            super::Proof::from_bytes(&at_max_hashes),
            Err(super::Error::Serialize(
                crate::serialize::Error::UnexpectedEnd
            ))
        );

        for extra in [1usize, 2usize] {
            let mut too_many_hashes = vec![0x00];
            crate::serialize::write_compact_size(
                &mut too_many_hashes,
                super::PROOF_HASHES_MAX + extra,
            );
            assert_eq!(
                super::Proof::from_bytes(&too_many_hashes),
                Err(super::Error::TooManyProofHashes {
                    count: super::PROOF_HASHES_MAX + extra,
                    max: super::PROOF_HASHES_MAX,
                })
            );
        }
    }

    #[test]
    fn leaf_ttl_and_block_ttl_record_encoding_is_canonical() {
        assert_eq!(
            super::LeafTtl::from_heights(10, 10),
            Err(super::Error::InvalidTtlHeights {
                create_height: 10,
                spend_height: 10,
            })
        );
        assert_eq!(
            super::LeafTtl::from_heights(10, 9),
            Err(super::Error::InvalidTtlHeights {
                create_height: 10,
                spend_height: 9,
            })
        );
        let ttl_1 = super::LeafTtl::from_heights(10, 11).unwrap();
        let ttl_max = super::LeafTtl::from_heights(0, u32::MAX).unwrap();
        assert_eq!(ttl_1.to_u32(), 1);
        assert_eq!(ttl_max.to_u32(), u32::MAX);
        assert_eq!(super::LeafTtl::Unspent.to_u32(), 0);
        assert_eq!(super::LeafTtl::from_u32(0), super::LeafTtl::Unspent);
        assert_eq!(super::LeafTtl::from_u32(1), ttl_1);
        assert_eq!(super::LeafTtl::from_u32(u32::MAX), ttl_max);

        let ttl_max_at_840k = super::LeafTtl::from_heights(840_000, u32::MAX).unwrap();
        let record = super::BlockTtlRecord::new(
            840_000,
            vec![super::LeafTtl::Unspent, ttl_1, ttl_max_at_840k],
        )
        .unwrap();
        assert_eq!(record.height(), 840_000);
        assert_eq!(
            record.ttls(),
            &[super::LeafTtl::Unspent, ttl_1, ttl_max_at_840k]
        );

        let encoded = record.to_bytes();
        let mut expected = Vec::new();
        expected.extend_from_slice(&840_000u32.to_le_bytes());
        expected.push(0x03);
        expected.extend_from_slice(&0u32.to_le_bytes());
        expected.extend_from_slice(&1u32.to_le_bytes());
        expected.extend_from_slice(&(u32::MAX - 840_000).to_le_bytes());
        assert_eq!(encoded, expected);
        assert_eq!(
            super::BlockTtlRecord::from_bytes(&encoded),
            Ok(record.clone())
        );

        assert!(super::BlockTtlRecord::new(u32::MAX, vec![super::LeafTtl::Unspent]).is_ok());
        let overflow_ttl = super::LeafTtl::from_u32(u32::MAX - 840_000 + 1);
        assert_eq!(
            super::BlockTtlRecord::new(840_000, vec![overflow_ttl]),
            Err(super::Error::TtlOverflow {
                create_height: 840_000,
                ttl: u32::MAX - 840_000 + 1,
            })
        );
        let mut overflow_bytes = Vec::new();
        overflow_bytes.extend_from_slice(&u32::MAX.to_le_bytes());
        overflow_bytes.push(0x01);
        overflow_bytes.extend_from_slice(&1u32.to_le_bytes());
        assert_eq!(
            super::BlockTtlRecord::from_bytes(&overflow_bytes),
            Err(super::Error::TtlOverflow {
                create_height: u32::MAX,
                ttl: 1,
            })
        );

        let mut two = encoded.clone();
        two.extend_from_slice(&encoded);
        let mut cursor = two.as_slice();
        assert_eq!(
            super::BlockTtlRecord::decode(&mut cursor),
            Ok(record.clone())
        );
        assert_eq!(super::BlockTtlRecord::decode(&mut cursor), Ok(record));
        assert!(cursor.is_empty());

        let mut trailing = encoded.clone();
        trailing.push(0x01);
        assert_eq!(
            super::BlockTtlRecord::from_bytes(&trailing),
            Err(super::Error::TrailingBytes(1))
        );

        for truncate_len in 0..encoded.len() {
            assert!(matches!(
                super::BlockTtlRecord::from_bytes(&encoded[..truncate_len]),
                Err(super::Error::Serialize(
                    crate::serialize::Error::UnexpectedEnd
                ))
            ));
        }

        assert!(
            super::BlockTtlRecord::new(1, vec![super::LeafTtl::Unspent; super::BLOCK_TTLS_MAX])
                .is_ok()
        );
        for extra in [1usize, 2usize] {
            assert_eq!(
                super::BlockTtlRecord::new(
                    1,
                    vec![super::LeafTtl::Unspent; super::BLOCK_TTLS_MAX + extra]
                ),
                Err(super::Error::TooManyTtls {
                    count: super::BLOCK_TTLS_MAX + extra,
                    max: super::BLOCK_TTLS_MAX,
                })
            );
        }

        let mut at_max = Vec::new();
        at_max.extend_from_slice(&1u32.to_le_bytes());
        crate::serialize::write_compact_size(&mut at_max, super::BLOCK_TTLS_MAX);
        assert_eq!(
            super::BlockTtlRecord::from_bytes(&at_max),
            Err(super::Error::Serialize(
                crate::serialize::Error::UnexpectedEnd
            ))
        );

        for extra in [1usize, 2usize] {
            let mut too_many = Vec::new();
            too_many.extend_from_slice(&1u32.to_le_bytes());
            crate::serialize::write_compact_size(&mut too_many, super::BLOCK_TTLS_MAX + extra);
            assert_eq!(
                super::BlockTtlRecord::from_bytes(&too_many),
                Err(super::Error::TooManyTtls {
                    count: super::BLOCK_TTLS_MAX + extra,
                    max: super::BLOCK_TTLS_MAX,
                })
            );
        }
    }

    #[test]
    fn randomized_multi_block_add_delete_and_reorg_stress() {
        let mut rng = Rng::new(0x5574_7265_6578_6f31);
        let mut forest = super::Forest::new();
        let mut stump = super::Stump::new();
        let mut next_leaf_id: u64 = 1;

        let mut history: Vec<(super::Forest, super::Stump, super::ForestUndo)> = Vec::new();

        for step in 0..160u32 {
            let do_reorg = step > 0 && step % 19 == 0 && !history.is_empty();
            if do_reorg {
                let rewind_depth = 1 + rng.next_usize(history.len().min(10));
                let mut target_stump = super::Stump::new();
                let mut target_forest = super::Forest::new();
                for _ in 0..rewind_depth {
                    let (prev_forest, prev_stump, undo) = history.pop().unwrap();
                    forest.rollback(&undo).unwrap();
                    assert_eq!(forest, prev_forest);
                    assert_forest_structural_invariants(&forest);
                    target_forest = prev_forest;
                    target_stump = prev_stump;
                }
                assert_eq!(forest, target_forest);
                stump = target_stump;
                assert_eq!(forest.stump(), stump);
                continue;
            }

            let live = forest.live_leaves();
            let delete_count = if live.is_empty() {
                0
            } else if step % 23 == 0 {
                live.len()
            } else {
                rng.next_usize(live.len().min(18) + 1)
            };

            let mut selected_indices: Vec<usize> = (0..live.len()).collect();
            for i in 0..delete_count {
                let swap_with = i + rng.next_usize(live.len() - i);
                selected_indices.swap(i, swap_with);
            }
            let mut chosen: Vec<(u64, super::Hash)> = selected_indices[..delete_count]
                .iter()
                .map(|&idx| live[idx])
                .collect();
            chosen.sort_unstable_by_key(|&(pos, _)| pos);
            let del_positions: Vec<u64> = chosen.iter().map(|&(pos, _)| pos).collect();
            let del_hashes: Vec<super::Hash> = chosen.iter().map(|&(_, hash)| hash).collect();

            let add_count = if step % 17 == 0 {
                0
            } else {
                rng.next_usize(16)
            };
            let mut adds = Vec::with_capacity(add_count);
            for _ in 0..add_count {
                adds.push(leaf_hash(next_leaf_id));
                next_leaf_id += 1;
            }

            let proof = forest.prove(&del_positions).unwrap();
            let encoded_proof = proof.to_bytes();
            let decoded_proof = super::Proof::from_bytes(&encoded_proof).unwrap();
            assert_eq!(decoded_proof, proof);
            assert_eq!(stump.verify(&decoded_proof, &del_hashes), Ok(()));

            let prev_forest = forest.clone();
            let prev_stump = stump.clone();

            let undo = forest.modify(&adds, &del_positions).unwrap();
            stump.modify(&adds, &del_hashes, &decoded_proof).unwrap();

            assert_eq!(forest.stump(), stump);
            assert_forest_structural_invariants(&forest);
            history.push((prev_forest, prev_stump, undo));
        }

        while let Some((prev_forest, prev_stump, undo)) = history.pop() {
            forest.rollback(&undo).unwrap();
            assert_eq!(forest, prev_forest);
            assert_eq!(forest.stump(), prev_stump);
            assert_forest_structural_invariants(&forest);
        }
        assert_eq!(forest, super::Forest::new());
    }

    #[test]
    fn error_display_formats_all_variants() {
        let errors = [
            super::Error::UnsortedOrDuplicateTarget,
            super::Error::InvalidPosition(9),
            super::Error::TargetNotLeaf(4),
            super::Error::TargetHashCountMismatch {
                targets: 2,
                hashes: 1,
            },
            super::Error::AncestorTarget(4),
            super::Error::InvalidProof,
            super::Error::InvalidStump {
                roots: 1,
                expected: 2,
            },
            super::Error::ForestFull,
            super::Error::UndoMismatch,
            super::Error::InvalidTtlHeights {
                create_height: 5,
                spend_height: 5,
            },
            super::Error::TtlOverflow {
                create_height: 840_000,
                ttl: u32::MAX,
            },
            super::Error::TooManyTargets { count: 2, max: 1 },
            super::Error::TooManyProofHashes { count: 2, max: 1 },
            super::Error::TooManyTtls { count: 2, max: 1 },
            super::Error::TrailingBytes(3),
            super::Error::Serialize(crate::serialize::Error::UnexpectedEnd),
        ];
        for error in errors {
            assert!(!error.to_string().is_empty());
        }
    }

    #[test]
    #[should_panic]
    fn is_leaf_coord_panics_when_only_left_child_exists() {
        let mut forest = super::Forest::new();
        forest.add(&[leaf_hash(1), leaf_hash(2)]).unwrap();
        forest.rows[0][1] = None;
        let _ = forest.is_leaf_coord(1, 0);
    }

    const TEST_GRID_FILE: crate::storage::FileId = crate::storage::FileId::Reorg;

    fn small_grid_config() -> super::GridForestConfig {
        super::GridForestConfig {
            slots_per_chunk: 4,
            ptr_fanout: 2,
            lsm_entries_per_block: 3,
            lsm_index_fanout: 2,
            lsm_l0_entries_max: 4,
        }
    }

    fn open_sim_grid_forest(
        disk: crate::storage::test_support::SimDisk,
        capacity: u64,
        config: super::GridForestConfig,
    ) -> super::GridForest<crate::storage::test_support::SharedSimStorage> {
        let storage = crate::storage::test_support::SharedSimStorage::new(disk);
        let grid = crate::grid::Grid::open(storage, TEST_GRID_FILE, capacity).unwrap();
        super::GridForest::open_with_config(grid, config).unwrap()
    }

    fn verify_grid_forest_matches_memory(
        gf: &super::GridForest<crate::storage::test_support::SharedSimStorage>,
        mem: &super::Forest,
        expected_tip: Option<u32>,
        known_dead_hashes: &[super::Hash],
    ) {
        assert_eq!(gf.tip_height(), expected_tip);
        assert_eq!(
            gf.undo_count(),
            expected_tip.map_or(0, |h| (u64::from(h) + 1)
                .min(super::UNDO_HISTORY_MAX as u64))
        );
        assert_eq!(gf.num_leaves(), mem.num_leaves());
        assert_eq!(gf.live_leaves_count(), mem.live_leaves_count());
        assert_eq!(gf.stump().unwrap(), mem.stump());

        let live = mem.live_leaves();
        for &(pos, hash) in &live {
            assert_eq!(gf.leaf_at(pos).unwrap(), Some(hash));
            assert_eq!(gf.leaf_position(hash).unwrap(), Some(pos));
        }
        for &dead in known_dead_hashes {
            assert_eq!(gf.leaf_position(dead).unwrap(), None);
        }
        if !live.is_empty() {
            let mut sample = vec![live[0].0];
            if live.len() > 2 {
                sample.push(live[live.len() / 2].0);
            }
            if live.len() > 1 {
                sample.push(live[live.len() - 1].0);
            }
            sample.sort_unstable();
            sample.dedup();
            let grid_proof = gf.prove(&sample).unwrap();
            let mem_proof = mem.prove(&sample).unwrap();
            assert_eq!(grid_proof, mem_proof);
            let target_hashes: Vec<super::Hash> = sample
                .iter()
                .map(|&pos| gf.leaf_at(pos).unwrap().unwrap())
                .collect();
            assert_eq!(
                gf.stump().unwrap().verify(&grid_proof, &target_hashes),
                Ok(())
            );
        }
    }

    fn verify_zero_block_leaks_and_scrub(
        gf: &super::GridForest<crate::storage::test_support::SharedSimStorage>,
    ) {
        let ptrs = gf.committed_block_pointers().unwrap();
        let mut unique_addrs = std::collections::BTreeSet::new();
        for ptr in &ptrs {
            assert!(unique_addrs.insert(ptr.address));
            assert!(gf.grid().free_set().is_allocated(ptr.address));
            assert!(gf.grid().free_set().is_committed(ptr.address));
        }
        let expected_allocated = (ptrs.len() + gf.grid().free_set().chunk_count()) as u64;
        assert_eq!(gf.grid().free_set().allocated_count(), expected_allocated);
        assert_eq!(gf.grid().free_set().committed_count(), expected_allocated);
        assert_eq!(gf.grid().free_set().pending_release_count(), 0);

        let mut scrubber = crate::grid::Scrubber::new(8);
        let mut faults = Vec::new();
        loop {
            let report = scrubber.step(gf.grid(), &ptrs, &mut faults);
            assert_eq!(report.blocks_corrupt, 0);
            assert_eq!(report.io_errors, 0);
            assert!(faults.is_empty());
            if report.completed_tour {
                break;
            }
        }
    }

    fn test_ptr(addr: u64, tag: u8) -> crate::grid::BlockPointer {
        crate::grid::BlockPointer {
            address: crate::grid::BlockAddress::new(addr).unwrap(),
            checksum: [tag; 32],
        }
    }

    #[test]
    fn grid_forest_codec_roundtrip_and_malformed_rejection() {
        let mut buf = Vec::new();
        let ptr = test_ptr(7, 0xaa);
        super::encode_block_pointer(&mut buf, ptr);
        let mut slice = buf.as_slice();
        assert_eq!(
            super::decode_block_pointer(&mut slice, super::GridForestCorruptReason::Manifest),
            Ok(ptr)
        );
        assert!(slice.is_empty());
        let zero_ptr_buf = [0u8; 40];
        let mut s = zero_ptr_buf.as_slice();
        assert_eq!(
            super::decode_block_pointer(&mut s, super::GridForestCorruptReason::Manifest),
            Err(super::GridForestError::Corrupt(
                super::GridForestCorruptReason::Manifest
            ))
        );
        let mut oob_ptr_buf = [0u8; 40];
        oob_ptr_buf[0..8].copy_from_slice(&(crate::grid::GRID_BLOCKS_MAX + 1).to_le_bytes());
        let mut s = oob_ptr_buf.as_slice();
        assert_eq!(
            super::decode_block_pointer(&mut s, super::GridForestCorruptReason::Manifest),
            Err(super::GridForestError::Corrupt(
                super::GridForestCorruptReason::Manifest
            ))
        );

        let mut mem = super::Forest::new();
        mem.add(&[leaf_hash(1), leaf_hash(2), leaf_hash(3), leaf_hash(4)])
            .unwrap();
        let undo = mem.modify(&[leaf_hash(5)], &[0, 2]).unwrap();
        let encoded_undo = super::encode_forest_undo(&undo).unwrap();
        assert_eq!(super::decode_forest_undo(&encoded_undo), Ok(undo.clone()));

        for cut in 0..encoded_undo.len() {
            assert_eq!(
                super::decode_forest_undo(&encoded_undo[..cut]),
                Err(super::GridForestError::Corrupt(
                    super::GridForestCorruptReason::UndoRecord
                ))
            );
        }
        let mut trailing_undo = encoded_undo.clone();
        trailing_undo.push(0);
        assert_eq!(
            super::decode_forest_undo(&trailing_undo),
            Err(super::GridForestError::Corrupt(
                super::GridForestCorruptReason::UndoRecord
            ))
        );

        let mut bad_post = encoded_undo.clone();
        bad_post[80..88].copy_from_slice(&(super::LEAVES_MAX + 1).to_le_bytes());
        assert!(super::decode_forest_undo(&bad_post).is_err());

        let mut bad_prev = encoded_undo.clone();
        bad_prev[64..72].copy_from_slice(&99u64.to_le_bytes());
        assert!(super::decode_forest_undo(&bad_prev).is_err());

        let mut bad_prev_live = encoded_undo.clone();
        bad_prev_live[72..80].copy_from_slice(&99u64.to_le_bytes());
        assert!(super::decode_forest_undo(&bad_prev_live).is_err());

        let mut bad_post_live = encoded_undo.clone();
        bad_post_live[88..96].copy_from_slice(&99u64.to_le_bytes());
        assert!(super::decode_forest_undo(&bad_post_live).is_err());

        let mut bad_root_count = encoded_undo.clone();
        bad_root_count[96] = 0;
        assert!(super::decode_forest_undo(&bad_root_count).is_err());

        let mut bad_root_tag = encoded_undo.clone();
        bad_root_tag[97] = 2;
        assert!(super::decode_forest_undo(&bad_root_tag).is_err());

        let mut unsorted_undo = undo.clone();
        if unsorted_undo.slot_changes.len() >= 2 {
            unsorted_undo.slot_changes.swap(0, 1);
            let bad_bytes = super::encode_forest_undo(&unsorted_undo).unwrap();
            assert!(super::decode_forest_undo(&bad_bytes).is_err());
        }
        let mut oob_row_undo = undo.clone();
        oob_row_undo.slot_changes[0].row = super::FOREST_ROWS_MAX + 1;
        let bad_bytes = super::encode_forest_undo(&oob_row_undo).unwrap();
        assert!(super::decode_forest_undo(&bad_bytes).is_err());

        let mut oob_col_undo = undo.clone();
        oob_col_undo.slot_changes[0].col = 999;
        let bad_bytes = super::encode_forest_undo(&oob_col_undo).unwrap();
        assert!(super::decode_forest_undo(&bad_bytes).is_err());

        let slots = vec![
            Some([0u8; 32]),
            None,
            Some(leaf_hash(7)),
            None,
            Some(leaf_hash(8)),
        ];
        let chunk = super::encode_hash_chunk(2, 5, &slots).unwrap();
        assert_eq!(super::decode_hash_chunk(&chunk, 2, 5, 5), Ok(slots.clone()));
        assert!(super::encode_hash_chunk(super::FOREST_ROWS_MAX + 1, 0, &slots).is_err());
        assert!(super::encode_hash_chunk(0, 0, &[]).is_err());
        assert!(super::decode_hash_chunk(&chunk, 3, 5, 5).is_err());
        assert!(super::decode_hash_chunk(&chunk, 2, 6, 5).is_err());
        assert!(super::decode_hash_chunk(&chunk, 2, 5, 4).is_err());
        let mut bad_chunk = chunk.clone();
        bad_chunk[0] ^= 1;
        assert!(super::decode_hash_chunk(&bad_chunk, 2, 5, 5).is_err());
        let mut bad_chunk = chunk.clone();
        bad_chunk[5] = 1;
        assert!(super::decode_hash_chunk(&bad_chunk, 2, 5, 5).is_err());
        let mut bad_chunk = chunk.clone();
        bad_chunk[16] |= 0x80;
        assert!(super::decode_hash_chunk(&bad_chunk, 2, 5, 5).is_err());
        let mut bad_chunk = chunk.clone();
        bad_chunk[17 + 32] = 1;
        assert!(super::decode_hash_chunk(&bad_chunk, 2, 5, 5).is_err());
        let mut bad_chunk = chunk.clone();
        bad_chunk.push(0);
        assert!(super::decode_hash_chunk(&bad_chunk, 2, 5, 5).is_err());

        let children = vec![test_ptr(1, 1), test_ptr(2, 2)];
        let pnode =
            super::encode_pointer_node(super::FOREST_PTR_NODE_MAGIC, 1, 0, 3, &children).unwrap();
        assert_eq!(
            super::decode_pointer_node(&pnode, super::FOREST_PTR_NODE_MAGIC, 1, 0, 3, 2),
            Ok(children.clone())
        );
        assert!(super::encode_pointer_node(super::FOREST_PTR_NODE_MAGIC, 1, 0, 0, &[]).is_err());
        assert!(super::decode_pointer_node(&pnode, *b"XXXX", 1, 0, 3, 2).is_err());
        assert!(
            super::decode_pointer_node(&pnode, super::FOREST_PTR_NODE_MAGIC, 2, 0, 3, 2).is_err()
        );
        assert!(
            super::decode_pointer_node(&pnode, super::FOREST_PTR_NODE_MAGIC, 1, 1, 3, 2).is_err()
        );
        assert!(
            super::decode_pointer_node(&pnode, super::FOREST_PTR_NODE_MAGIC, 1, 0, 4, 2).is_err()
        );
        assert!(
            super::decode_pointer_node(&pnode, super::FOREST_PTR_NODE_MAGIC, 1, 0, 3, 1).is_err()
        );
        let mut bad_pnode = pnode.clone();
        bad_pnode.push(0);
        assert!(
            super::decode_pointer_node(&bad_pnode, super::FOREST_PTR_NODE_MAGIC, 1, 0, 3, 2)
                .is_err()
        );

        let mut k1 = [0u8; 32];
        k1[0] = 1;
        let mut k2 = [0u8; 32];
        k2[0] = 2;
        let lsm_entries = vec![(k1, Some(0)), (k2, None)];
        let lsm_data = super::encode_lsm_data_block(&lsm_entries).unwrap();
        assert_eq!(super::decode_lsm_data_block(&lsm_data, 4), Ok(lsm_entries));
        assert!(super::encode_lsm_data_block(&[]).is_err());
        assert!(super::decode_lsm_data_block(&lsm_data, 1).is_err());
        let mut bad = lsm_data.clone();
        bad[0] ^= 1;
        assert!(super::decode_lsm_data_block(&bad, 4).is_err());
        let mut bad = lsm_data.clone();
        bad[8] = 1;
        assert!(super::decode_lsm_data_block(&bad, 4).is_err());
        let mut bad = lsm_data.clone();
        bad[16 + 41 + 33] = 1;
        assert!(super::decode_lsm_data_block(&bad, 4).is_err());
        let mut bad = lsm_data.clone();
        bad[16 + 32] = 2;
        assert!(super::decode_lsm_data_block(&bad, 4).is_err());
        let mut bad = lsm_data.clone();
        bad[16 + 33..16 + 41]
            .copy_from_slice(&super::max_position_count(super::FOREST_ROWS_MAX).to_le_bytes());
        assert!(super::decode_lsm_data_block(&bad, 4).is_err());
        let mut bad = lsm_data.clone();
        bad.push(0);
        assert!(super::decode_lsm_data_block(&bad, 4).is_err());
        let unsorted_lsm = super::encode_lsm_data_block(&[(k2, Some(0)), (k1, Some(1))]).unwrap();
        assert!(super::decode_lsm_data_block(&unsorted_lsm, 4).is_err());

        let idx_entries = vec![(k1, test_ptr(3, 3)), (k2, test_ptr(4, 4))];
        let lsm_idx = super::encode_lsm_index_block(1, &idx_entries).unwrap();
        assert_eq!(
            super::decode_lsm_index_block(&lsm_idx, 1, 4),
            Ok(idx_entries)
        );
        assert!(super::encode_lsm_index_block(0, &[(k1, test_ptr(3, 3))]).is_err());
        assert!(super::encode_lsm_index_block(1, &[]).is_err());
        assert!(super::decode_lsm_index_block(&lsm_idx, 2, 4).is_err());
        assert!(super::decode_lsm_index_block(&lsm_idx, 1, 1).is_err());
        let mut bad = lsm_idx.clone();
        bad[0] ^= 1;
        assert!(super::decode_lsm_index_block(&bad, 1, 4).is_err());
        let mut bad = lsm_idx.clone();
        bad[5] = 1;
        assert!(super::decode_lsm_index_block(&bad, 1, 4).is_err());
        let mut bad = lsm_idx.clone();
        bad[12] = 1;
        assert!(super::decode_lsm_index_block(&bad, 1, 4).is_err());
        let mut bad = lsm_idx.clone();
        bad.push(0);
        assert!(super::decode_lsm_index_block(&bad, 1, 4).is_err());
        let unsorted_idx =
            super::encode_lsm_index_block(1, &[(k2, test_ptr(3, 3)), (k1, test_ptr(4, 4))])
                .unwrap();
        assert!(super::decode_lsm_index_block(&unsorted_idx, 1, 4).is_err());

        let mut manifest = super::ForestManifest::empty(small_grid_config());
        manifest.tip = Some(super::ForestTip {
            height: 2,
            block_hash: [0u8; 32],
        });
        manifest.undo_ptrs = vec![test_ptr(8, 0x09), test_ptr(9, 0x0a), test_ptr(10, 0x11)];
        manifest.num_leaves = 4;
        manifest.live_leaves_count = 3;
        manifest.row_roots = vec![test_ptr(11, 1), test_ptr(12, 2), test_ptr(13, 3)];
        manifest.lsm_levels[0] = Some(super::LsmLevelMeta {
            root: test_ptr(14, 4),
            tree_height: 1,
            entry_count: 5,
            min_key: k1,
            max_key: k2,
            filter: None,
        });
        let encoded_manifest = super::encode_manifest(&manifest).unwrap();
        assert_eq!(
            super::decode_manifest(&encoded_manifest),
            Ok(manifest.clone())
        );

        let mut bad_m = encoded_manifest.clone();
        bad_m[0] ^= 1;
        assert!(super::decode_manifest(&bad_m).is_err());
        let mut bad_m = encoded_manifest.clone();
        bad_m[4] ^= 1;
        assert!(super::decode_manifest(&bad_m).is_err());
        let mut bad_m = encoded_manifest.clone();
        bad_m[4] = 1;
        assert!(super::decode_manifest(&bad_m).is_err());
        let mut bad_m = encoded_manifest.clone();
        bad_m[28] = 2;
        assert!(super::decode_manifest(&bad_m).is_err());
        let mut bad_m = encoded_manifest.clone();
        bad_m[30] = 1;
        assert!(super::decode_manifest(&bad_m).is_err());
        let mut bad_m = encoded_manifest.clone();
        bad_m[36..40].copy_from_slice(&4u32.to_le_bytes());
        assert!(super::decode_manifest(&bad_m).is_err());
        let mut bad_m = encoded_manifest.clone();
        bad_m[36..40].copy_from_slice(&((super::UNDO_HISTORY_MAX + 1) as u32).to_le_bytes());
        assert!(super::decode_manifest(&bad_m).is_err());
        let mut bad_m = encoded_manifest.clone();
        bad_m.push(0);
        assert!(super::decode_manifest(&bad_m).is_err());

        let mut bad_cfg = small_grid_config();
        bad_cfg.slots_per_chunk = 0;
        assert!(bad_cfg.validate().is_err());
        let mut bad_cfg = small_grid_config();
        bad_cfg.ptr_fanout = 1;
        assert!(bad_cfg.validate().is_err());
        let mut bad_cfg = small_grid_config();
        bad_cfg.lsm_entries_per_block = 0;
        assert!(bad_cfg.validate().is_err());
        let mut bad_cfg = small_grid_config();
        bad_cfg.lsm_index_fanout = 1;
        assert!(bad_cfg.validate().is_err());
        let mut bad_cfg = small_grid_config();
        bad_cfg.lsm_l0_entries_max = 0;
        assert!(bad_cfg.validate().is_err());

        let mut bad_lsm_m = manifest.clone();
        bad_lsm_m.lsm_levels[0].as_mut().unwrap().min_key = k2;
        bad_lsm_m.lsm_levels[0].as_mut().unwrap().max_key = k1;
        let bad_bytes = super::encode_manifest(&bad_lsm_m).unwrap();
        assert!(super::decode_manifest(&bad_bytes).is_err());

        let mut bad_lsm_m = manifest.clone();
        bad_lsm_m.lsm_levels[0].as_mut().unwrap().entry_count = 0;
        let bad_bytes = super::encode_manifest(&bad_lsm_m).unwrap();
        assert!(super::decode_manifest(&bad_bytes).is_err());

        let mut bad_lsm_m = manifest.clone();
        bad_lsm_m.lsm_levels[0].as_mut().unwrap().tree_height = super::LSM_TREE_HEIGHT_MAX + 1;
        let bad_bytes = super::encode_manifest(&bad_lsm_m).unwrap();
        assert!(super::decode_manifest(&bad_bytes).is_err());

        let mut bad_empty_m = super::ForestManifest::empty(small_grid_config());
        bad_empty_m.undo_ptrs.push(test_ptr(1, 1));
        let bad_bytes = super::encode_manifest(&bad_empty_m).unwrap();
        assert!(super::decode_manifest(&bad_bytes).is_err());

        let mut bad_empty_leaves_m = super::ForestManifest::empty(small_grid_config());
        bad_empty_leaves_m.num_leaves = 1;
        bad_empty_leaves_m.live_leaves_count = 1;
        bad_empty_leaves_m.row_roots.push(test_ptr(20, 1));
        let bad_bytes = super::encode_manifest(&bad_empty_leaves_m).unwrap();
        assert!(super::decode_manifest(&bad_bytes).is_err());

        let mut dup_undo_m = manifest.clone();
        dup_undo_m.undo_ptrs[1] = dup_undo_m.undo_ptrs[0];
        let bad_bytes = super::encode_manifest(&dup_undo_m).unwrap();
        assert!(super::decode_manifest(&bad_bytes).is_err());

        let mut dup_cross_m = manifest.clone();
        dup_cross_m.row_roots[0] = dup_cross_m.undo_ptrs[0];
        let bad_bytes = super::encode_manifest(&dup_cross_m).unwrap();
        assert!(super::decode_manifest(&bad_bytes).is_err());

        let mut dup_lsm_m = manifest.clone();
        dup_lsm_m.lsm_levels[0].as_mut().unwrap().root = dup_lsm_m.row_roots[0];
        let bad_bytes = super::encode_manifest(&dup_lsm_m).unwrap();
        assert!(super::decode_manifest(&bad_bytes).is_err());

        let mut over_undo_m = manifest.clone();
        over_undo_m.undo_ptrs = (1..=(super::UNDO_HISTORY_MAX + 1))
            .map(|i| test_ptr(i as u64, 1))
            .collect();
        assert_eq!(
            super::encode_manifest(&over_undo_m),
            Err(super::GridForestError::Corrupt(
                super::GridForestCorruptReason::Manifest
            ))
        );

        let blob_disk = crate::storage::test_support::SimDisk::new();
        let blob_storage = crate::storage::test_support::SharedSimStorage::new(blob_disk);
        let mut blob_grid = crate::grid::Grid::open(blob_storage, TEST_GRID_FILE, 32).unwrap();
        let h0_ptr = super::write_undo_node(&mut blob_grid, 0, &undo).unwrap();
        assert_eq!(
            super::read_undo_node(&blob_grid, h0_ptr, 0),
            Ok(undo.clone())
        );
        let inline_ptr = super::write_undo_node(&mut blob_grid, 1, &undo).unwrap();
        assert_eq!(
            super::read_undo_node(&blob_grid, inline_ptr, 1),
            Ok(undo.clone())
        );
        assert_eq!(
            super::read_undo_node(&blob_grid, inline_ptr, 2),
            Err(super::GridForestError::Corrupt(
                super::GridForestCorruptReason::UndoBlob
            ))
        );
        let mut blob_ptrs = Vec::new();
        assert_eq!(
            super::collect_undo_node_pointers(&blob_grid, inline_ptr, 1, &mut blob_ptrs),
            Ok(())
        );
        assert_eq!(blob_ptrs, vec![inline_ptr]);
        assert!(
            super::collect_undo_node_pointers(&blob_grid, inline_ptr, 2, &mut blob_ptrs).is_err()
        );

        let mut bad_inline = blob_grid
            .read_block(inline_ptr, crate::grid::UserBlockKind::TableData)
            .unwrap();
        bad_inline[12] = 1;
        let bad_inline_ptr = blob_grid
            .write_block(crate::grid::UserBlockKind::TableData, &bad_inline)
            .unwrap();
        assert!(super::read_undo_node(&blob_grid, bad_inline_ptr, 1).is_err());

        let mut bad_magic = bad_inline.clone();
        bad_magic[0] ^= 1;
        let bad_magic_ptr = blob_grid
            .write_block(crate::grid::UserBlockKind::TableData, &bad_magic)
            .unwrap();
        assert!(super::read_undo_node(&blob_grid, bad_magic_ptr, 1).is_err());

        let mut bad_indirect = Vec::new();
        bad_indirect.extend_from_slice(&super::UNDO_INDIRECT_ROOT_MAGIC);
        bad_indirect.extend_from_slice(&1u32.to_le_bytes());
        bad_indirect.extend_from_slice(&100u32.to_le_bytes());
        bad_indirect.extend_from_slice(&1u32.to_le_bytes());
        super::encode_block_pointer(&mut bad_indirect, inline_ptr);
        let bad_indirect_ptr = blob_grid
            .write_block(crate::grid::UserBlockKind::TableData, &bad_indirect)
            .unwrap();
        assert!(super::read_undo_node(&blob_grid, bad_indirect_ptr, 1).is_err());

        let big_len = (super::UNDO_BLOB_INLINE_MAX + 10) as u32;
        let mut bad_indirect_chunk_root = Vec::new();
        bad_indirect_chunk_root.extend_from_slice(&super::UNDO_INDIRECT_ROOT_MAGIC);
        bad_indirect_chunk_root.extend_from_slice(&1u32.to_le_bytes());
        bad_indirect_chunk_root.extend_from_slice(&big_len.to_le_bytes());
        bad_indirect_chunk_root.extend_from_slice(&1u32.to_le_bytes());
        super::encode_block_pointer(&mut bad_indirect_chunk_root, inline_ptr);
        let bad_icr_ptr = blob_grid
            .write_block(
                crate::grid::UserBlockKind::TableData,
                &bad_indirect_chunk_root,
            )
            .unwrap();
        assert!(super::read_undo_node(&blob_grid, bad_icr_ptr, 1).is_err());
        let mut bad_trailing_icr = bad_indirect_chunk_root.clone();
        bad_trailing_icr.push(0);
        let bad_trailing_icr_ptr = blob_grid
            .write_block(crate::grid::UserBlockKind::TableData, &bad_trailing_icr)
            .unwrap();
        assert!(super::read_undo_node(&blob_grid, bad_trailing_icr_ptr, 1).is_err());
    }

    #[test]
    fn grid_forest_matches_in_memory_forest_across_adds_deletes_reorgs_and_restarts() {
        for config in [small_grid_config(), super::GridForestConfig::DEFAULT] {
            let capacity = 192;
            let disk = crate::storage::test_support::SimDisk::new();
            let mut gf = open_sim_grid_forest(disk, capacity, config);
            let mut mem = super::Forest::new();
            let mut mem_undos: Vec<super::ForestUndo> = Vec::new();
            let mut dead_hashes: Vec<super::Hash> = Vec::new();
            let mut rng = Rng::new(0x1340_cafe_babe_0001);
            let mut next_leaf_id: u64 = 1;

            verify_grid_forest_matches_memory(&gf, &mem, None, &dead_hashes);

            let zero_leaf = [0u8; 32];
            let u0 = gf
                .apply_block(0, &[zero_leaf, leaf_hash(next_leaf_id)], &[])
                .unwrap();
            let m0 = mem
                .modify(&[zero_leaf, leaf_hash(next_leaf_id)], &[])
                .unwrap();
            next_leaf_id += 1;
            assert_eq!(u0, m0);
            mem_undos.push(m0);
            assert_eq!(gf.stump().unwrap(), mem.stump());
            gf.checkpoint().unwrap();
            verify_zero_block_leaks_and_scrub(&gf);

            let rebooted = gf.grid().storage().disk().reboot();
            gf = open_sim_grid_forest(rebooted, capacity, config);
            verify_grid_forest_matches_memory(&gf, &mem, Some(0), &dead_hashes);
            assert_eq!(gf.leaf_position(zero_leaf).unwrap(), Some(0));
            assert_eq!(gf.leaf_at(0).unwrap(), Some(zero_leaf));
            assert_eq!(gf.read_undo(0).unwrap(), Some(mem_undos[0].clone()));
            assert_eq!(gf.read_undo(1).unwrap(), None);

            for height in 1u32..=18 {
                let live = mem.live_leaves();
                let mut deletes = Vec::new();
                let mut removed_now = Vec::new();
                if !live.is_empty() {
                    let del_count = rng.next_usize((live.len().min(4)) + 1);
                    let mut chosen = std::collections::BTreeSet::new();
                    for _ in 0..del_count {
                        let pick = rng.next_usize(live.len());
                        let (pos, hash) = live[pick];
                        assert_eq!(gf.leaf_position(hash).unwrap(), Some(pos));
                        if chosen.insert(pos) {
                            removed_now.push(hash);
                        }
                    }
                    deletes.extend(chosen);
                }
                let add_count = rng.next_usize(5);
                let mut adds = Vec::with_capacity(add_count);
                for _ in 0..add_count {
                    adds.push(leaf_hash(next_leaf_id));
                    next_leaf_id += 1;
                }
                if height == 10 && !removed_now.is_empty() {
                    let reused = removed_now.pop().unwrap();
                    adds.push(reused);
                }
                dead_hashes.extend(removed_now);

                let gu = gf.apply_block(height, &adds, &deletes).unwrap();
                let mu = mem.modify(&adds, &deletes).unwrap();
                assert_eq!(gu, mu);
                mem_undos.push(mu);
                assert_eq!(gf.stump().unwrap(), mem.stump());
                assert_eq!(gf.tip_height(), Some(height));

                if height % 6 == 0 {
                    gf.checkpoint().unwrap();
                    verify_zero_block_leaks_and_scrub(&gf);
                    let rebooted = gf.grid().storage().disk().reboot();
                    gf = open_sim_grid_forest(rebooted, capacity, config);
                    verify_grid_forest_matches_memory(&gf, &mem, Some(height), &dead_hashes);
                }
            }

            let rebooted = gf.grid().storage().disk().reboot();
            gf = open_sim_grid_forest(rebooted, capacity, config);

            for expected_rolled in (10u32..=18).rev() {
                let rolled = gf.rollback_block().unwrap();
                assert_eq!(rolled, expected_rolled);
                let mu = mem_undos.pop().unwrap();
                mem.rollback(&mu).unwrap();
                let live_set: std::collections::BTreeSet<super::Hash> =
                    mem.live_leaves().into_iter().map(|(_, h)| h).collect();
                dead_hashes.retain(|h| !live_set.contains(h));
                assert_eq!(gf.stump().unwrap(), mem.stump());
                assert_eq!(gf.tip_height(), expected_rolled.checked_sub(1));
            }
            verify_grid_forest_matches_memory(&gf, &mem, Some(9), &dead_hashes);

            let fork_adds = vec![leaf_hash(next_leaf_id), leaf_hash(next_leaf_id + 1)];
            let gu = gf.apply_block(10, &fork_adds, &[]).unwrap();
            let mu = mem.modify(&fork_adds, &[]).unwrap();
            assert_eq!(gu, mu);
            mem_undos.push(mu);
            gf.checkpoint().unwrap();
            verify_zero_block_leaks_and_scrub(&gf);

            let rebooted = gf.grid().storage().disk().reboot();
            gf = open_sim_grid_forest(rebooted, capacity, config);
            verify_grid_forest_matches_memory(&gf, &mem, Some(10), &dead_hashes);
            for h in 0u32..=10 {
                assert_eq!(
                    gf.read_undo(h).unwrap(),
                    Some(mem_undos[h as usize].clone())
                );
            }

            for expected_rolled in (0u32..=10).rev() {
                assert_eq!(gf.rollback_block().unwrap(), expected_rolled);
                let mu = mem_undos.pop().unwrap();
                mem.rollback(&mu).unwrap();
                assert_eq!(gf.stump().unwrap(), mem.stump());
                assert_eq!(gf.tip_height(), expected_rolled.checked_sub(1));
            }
            assert_eq!(gf.tip_height(), None);
            assert_eq!(gf.num_leaves(), 0);
            assert_eq!(gf.live_leaves_count(), 0);
            gf.checkpoint().unwrap();
            verify_zero_block_leaks_and_scrub(&gf);
            assert_eq!(gf.committed_block_pointers().unwrap().len(), 1);

            let rebooted = gf.grid().storage().disk().reboot();
            gf = open_sim_grid_forest(rebooted, capacity, config);
            verify_grid_forest_matches_memory(&gf, &mem, None, &[]);
            assert_eq!(gf.committed_block_pointers().unwrap().len(), 1);
            let _ = gf.into_grid();
        }
    }

    fn assert_simdisk_crash_at_every_write_step(
        before_disk: &crate::storage::test_support::SimDisk,
        ops: &[crate::storage::test_support::RecordedOp],
        capacity: u64,
        config: super::GridForestConfig,
        before: (&super::Forest, Option<u32>),
        after: (&super::Forest, Option<u32>),
    ) {
        let (before_mem, before_tip) = before;
        let (after_mem, after_tip) = after;
        assert!(!ops.is_empty());
        let mut saw_before = false;
        let mut saw_after = false;

        let mut check_disk = |crashed_disk: crate::storage::test_support::SimDisk,
                              full_check: bool| {
            let recovered = open_sim_grid_forest(crashed_disk, capacity, config);
            let (expected_mem, expected_tip) = if recovered.tip_height() == before_tip
                && recovered.stump().unwrap() == before_mem.stump()
            {
                saw_before = true;
                (before_mem, before_tip)
            } else {
                assert_eq!(recovered.tip_height(), after_tip);
                assert_eq!(recovered.stump().unwrap(), after_mem.stump());
                saw_after = true;
                (after_mem, after_tip)
            };
            assert_eq!(recovered.num_leaves(), expected_mem.num_leaves());
            assert_eq!(
                recovered.live_leaves_count(),
                expected_mem.live_leaves_count()
            );
            let live = expected_mem.live_leaves();
            if let Some(&(pos, hash)) = live.first() {
                assert_eq!(recovered.leaf_position(hash).unwrap(), Some(pos));
            }
            if let Some(&(pos, hash)) = live.last() {
                assert_eq!(recovered.leaf_position(hash).unwrap(), Some(pos));
            }
            if full_check {
                verify_zero_block_leaks_and_scrub(&recovered);
                verify_grid_forest_matches_memory(&recovered, expected_mem, expected_tip, &[]);
            }
        };

        for (op_index, op) in ops.iter().enumerate() {
            let crashed = crate::storage::test_support::SimDisk::apply_recorded_prefix(
                before_disk,
                ops,
                op_index,
                None,
            );
            let is_sync_or_last =
                matches!(op, crate::storage::test_support::RecordedOp::Sync { .. })
                    || op_index + 1 == ops.len();
            check_disk(crashed, is_sync_or_last);

            if matches!(op, crate::storage::test_support::RecordedOp::Write { .. }) {
                for torn_limit in [1usize, crate::storage::SECTOR_SIZE - 1] {
                    let torn = crate::storage::test_support::SimDisk::apply_recorded_prefix(
                        before_disk,
                        ops,
                        op_index,
                        Some(torn_limit),
                    );
                    check_disk(torn, false);
                }
            }
        }
        assert!(saw_before);
        assert!(saw_after);
    }

    #[test]
    fn grid_forest_crash_at_every_write_step_on_simdisk() {
        let config = small_grid_config();
        let capacity = 96;
        let disk = crate::storage::test_support::SimDisk::new();
        let mut gf = open_sim_grid_forest(disk, capacity, config);
        let mut mem = super::Forest::new();
        let mut next_leaf_id: u64 = 100;

        let before_disk = gf.grid().storage().disk().reboot();
        let before_mem = mem.clone();
        let before_tip = gf.tip_height();
        for height in 0u32..=3 {
            let adds = vec![leaf_hash(next_leaf_id), leaf_hash(next_leaf_id + 1)];
            next_leaf_id += 2;
            let deletes: Vec<u64> = if height >= 2 {
                vec![mem.live_leaves()[0].0]
            } else {
                Vec::new()
            };
            gf.apply_block(height, &adds, &deletes).unwrap();
            let _ = mem.modify(&adds, &deletes).unwrap();
        }
        gf.grid().storage().disk().clear_trace();
        gf.checkpoint().unwrap();
        let ops = gf.grid().storage().disk().ops().to_vec();
        assert_simdisk_crash_at_every_write_step(
            &before_disk,
            &ops,
            capacity,
            config,
            (&before_mem, before_tip),
            (&mem, Some(3)),
        );

        let before_disk = gf.grid().storage().disk().reboot();
        let before_mem = mem.clone();
        for height in 4u32..=6 {
            let adds = vec![
                leaf_hash(next_leaf_id),
                leaf_hash(next_leaf_id + 1),
                leaf_hash(next_leaf_id + 2),
            ];
            next_leaf_id += 3;
            let live = mem.live_leaves();
            let deletes = vec![live[0].0, live[live.len() - 1].0];
            gf.apply_block(height, &adds, &deletes).unwrap();
            let _ = mem.modify(&adds, &deletes).unwrap();
        }
        gf.grid().storage().disk().clear_trace();
        gf.checkpoint().unwrap();
        let ops = gf.grid().storage().disk().ops().to_vec();
        assert_simdisk_crash_at_every_write_step(
            &before_disk,
            &ops,
            capacity,
            config,
            (&before_mem, Some(3)),
            (&mem, Some(6)),
        );
    }

    #[test]
    fn grid_forest_crash_during_reorg_and_unwind_on_simdisk() {
        let config = small_grid_config();
        let capacity = 96;
        let disk = crate::storage::test_support::SimDisk::new();
        let mut gf = open_sim_grid_forest(disk, capacity, config);
        let mut mem = super::Forest::new();
        let mut mem_undos = Vec::new();
        let mut next_leaf_id: u64 = 500;

        for height in 0u32..=5 {
            let adds = vec![leaf_hash(next_leaf_id), leaf_hash(next_leaf_id + 1)];
            next_leaf_id += 2;
            let deletes: Vec<u64> = if height >= 2 {
                vec![mem.live_leaves()[0].0]
            } else {
                Vec::new()
            };
            gf.apply_block(height, &adds, &deletes).unwrap();
            mem_undos.push(mem.modify(&adds, &deletes).unwrap());
        }
        gf.checkpoint().unwrap();

        let before_disk = gf.grid().storage().disk().reboot();
        let before_mem = mem.clone();
        for _ in 0..3 {
            gf.rollback_block().unwrap();
            let mu = mem_undos.pop().unwrap();
            mem.rollback(&mu).unwrap();
        }
        let fork_adds = vec![leaf_hash(next_leaf_id)];
        gf.apply_block(3, &fork_adds, &[]).unwrap();
        mem_undos.push(mem.modify(&fork_adds, &[]).unwrap());
        gf.grid().storage().disk().clear_trace();
        gf.checkpoint().unwrap();
        let ops = gf.grid().storage().disk().ops().to_vec();
        assert_simdisk_crash_at_every_write_step(
            &before_disk,
            &ops,
            capacity,
            config,
            (&before_mem, Some(5)),
            (&mem, Some(3)),
        );

        let before_disk = gf.grid().storage().disk().reboot();
        let before_mem = mem.clone();
        while gf.tip_height().is_some() {
            gf.rollback_block().unwrap();
            let mu = mem_undos.pop().unwrap();
            mem.rollback(&mu).unwrap();
        }
        gf.grid().storage().disk().clear_trace();
        gf.checkpoint().unwrap();
        let ops = gf.grid().storage().disk().ops().to_vec();
        assert_simdisk_crash_at_every_write_step(
            &before_disk,
            &ops,
            capacity,
            config,
            (&before_mem, Some(3)),
            (&mem, None),
        );
    }

    #[test]
    fn grid_forest_large_indirect_undo_blob_roundtrip_and_reorg() {
        let capacity = 96;
        let disk = crate::storage::test_support::SimDisk::new();
        let storage = crate::storage::test_support::SharedSimStorage::new(disk);
        let grid = crate::grid::Grid::open(storage, TEST_GRID_FILE, capacity).unwrap();
        let mut gf = super::GridForest::open(grid).unwrap();
        let mut mem = super::Forest::new();

        let initial_leaves: Vec<super::Hash> = (1u64..=2048).map(leaf_hash).collect();
        gf.apply_block(0, &initial_leaves, &[]).unwrap();
        let _ = mem.modify(&initial_leaves, &[]).unwrap();
        gf.checkpoint().unwrap();

        let deletes: Vec<u64> = (0u64..1024).map(|i| i * 2).collect();
        let big_undo = gf.apply_block(1, &[], &deletes).unwrap();
        let mem_big_undo = mem.modify(&[], &deletes).unwrap();
        assert_eq!(big_undo, mem_big_undo);
        let encoded_big = super::encode_forest_undo(&big_undo).unwrap();
        assert!(encoded_big.len() > super::UNDO_BLOB_INLINE_MAX);
        gf.checkpoint().unwrap();
        verify_zero_block_leaks_and_scrub(&gf);

        let rebooted = gf.grid().storage().disk().reboot();
        let storage2 = crate::storage::test_support::SharedSimStorage::new(rebooted);
        let grid2 = crate::grid::Grid::open(storage2, TEST_GRID_FILE, capacity).unwrap();
        let mut gf2 = super::GridForest::open(grid2).unwrap();
        assert_eq!(gf2.read_undo(1).unwrap(), Some(big_undo.clone()));
        assert_eq!(gf2.stump().unwrap(), mem.stump());

        assert_eq!(gf2.rollback_block().unwrap(), 1);
        mem.rollback(&mem_big_undo).unwrap();
        assert_eq!(gf2.stump().unwrap(), mem.stump());
        gf2.checkpoint().unwrap();
        verify_zero_block_leaks_and_scrub(&gf2);

        let rebooted3 = gf2.grid().storage().disk().reboot();
        let storage3 = crate::storage::test_support::SharedSimStorage::new(rebooted3);
        let grid3 = crate::grid::Grid::open(storage3, TEST_GRID_FILE, capacity).unwrap();
        let gf3 = super::GridForest::open(grid3).unwrap();
        assert_eq!(gf3.tip_height(), Some(0));
        assert_eq!(gf3.stump().unwrap(), mem.stump());
        assert_eq!(gf3.read_undo(1).unwrap(), None);
        assert_eq!(gf3.leaf_position(leaf_hash(1)).unwrap(), Some(0));
    }

    #[test]
    fn grid_forest_errors_atomicity_nospace_io_faults_and_bitrot() {
        let config = small_grid_config();
        let capacity = 128;
        let disk = crate::storage::test_support::SimDisk::new();
        let mut gf = open_sim_grid_forest(disk, capacity, config);

        assert_eq!(
            gf.rollback_block(),
            Err(super::GridForestError::NoBlockToRollback)
        );
        assert_eq!(
            gf.apply_block(1, &[leaf_hash(1)], &[]),
            Err(super::GridForestError::HeightMismatch {
                expected: 0,
                got: 1,
            })
        );
        assert_eq!(
            gf.apply_block(0, &[leaf_hash(1), leaf_hash(1)], &[]),
            Err(super::GridForestError::DuplicateLeafHash)
        );
        assert_eq!(gf.tip_height(), None);
        assert_eq!(gf.num_leaves(), 0);

        gf.apply_block(0, &[leaf_hash(1), leaf_hash(2)], &[])
            .unwrap();
        assert_eq!(
            gf.apply_block(1, &[leaf_hash(1)], &[]),
            Err(super::GridForestError::DuplicateLeafHash)
        );
        assert_eq!(
            gf.apply_block(1, &[], &[99]),
            Err(super::GridForestError::Utreexo(
                super::Error::InvalidPosition(99)
            ))
        );
        assert_eq!(
            gf.apply_block(1, &[], &[2]),
            Err(super::GridForestError::Utreexo(
                super::Error::TargetNotLeaf(2)
            ))
        );
        assert_eq!(
            gf.apply_block(1, &[], &[1, 0]),
            Err(super::GridForestError::Utreexo(
                super::Error::UnsortedOrDuplicateTarget
            ))
        );
        assert_eq!(gf.tip_height(), Some(0));
        assert_eq!(gf.num_leaves(), 2);
        assert_eq!(gf.leaf_at(2).unwrap(), None);
        assert_eq!(gf.leaf_at(99).unwrap(), None);
        assert_eq!(
            gf.prove_with_limits(&[0, 1], 1, 10),
            Err(super::GridForestError::Utreexo(
                super::Error::TooManyTargets { count: 2, max: 1 }
            ))
        );
        assert_eq!(
            gf.prove_with_limits(&[0], 1, 0),
            Err(super::GridForestError::Utreexo(
                super::Error::TooManyProofHashes { count: 1, max: 0 }
            ))
        );
        assert_eq!(
            gf.prove(&[2]),
            Err(super::GridForestError::Utreexo(
                super::Error::TargetNotLeaf(2)
            ))
        );
        assert_eq!(
            gf.prove(&[99]),
            Err(super::GridForestError::Utreexo(
                super::Error::InvalidPosition(99)
            ))
        );

        let seq1 = gf.checkpoint().unwrap();
        let seq2 = gf.checkpoint().unwrap();
        assert_eq!(seq2, seq1 + 1);
        verify_zero_block_leaks_and_scrub(&gf);

        let tight_disk = crate::storage::test_support::SimDisk::new();
        let mut tight_gf = open_sim_grid_forest(tight_disk, 12, config);
        tight_gf.apply_block(0, &[leaf_hash(1)], &[]).unwrap();
        tight_gf.checkpoint().unwrap();
        let many: Vec<super::Hash> = (10u64..60).map(leaf_hash).collect();
        tight_gf.apply_block(1, &many, &[]).unwrap();
        assert_eq!(
            tight_gf.checkpoint(),
            Err(super::GridForestError::Write(
                crate::grid::GridWriteError::NoSpace
            ))
        );
        assert_eq!(tight_gf.tip_height(), Some(1));
        assert_eq!(tight_gf.num_leaves(), 51);
        let recovered_tight =
            open_sim_grid_forest(tight_gf.grid().storage().disk().reboot(), 12, config);
        assert_eq!(recovered_tight.tip_height(), Some(0));
        assert_eq!(recovered_tight.num_leaves(), 1);
        verify_zero_block_leaks_and_scrub(&recovered_tight);

        let base_disk = gf.grid().storage().disk().reboot();
        for fail_op in 0..32 {
            let mut trial = open_sim_grid_forest(base_disk.reboot(), capacity, config);
            trial
                .apply_block(1, &[leaf_hash(3), leaf_hash(4), leaf_hash(5)], &[0])
                .unwrap();
            trial
                .grid()
                .storage()
                .disk()
                .set_fail_at(fail_op, std::io::ErrorKind::Other);
            let res = trial.checkpoint();
            trial.grid().storage().disk().clear_fail();
            if res.is_ok() {
                break;
            }
            if trial.grid().needs_recovery() {
                assert_eq!(
                    trial.checkpoint(),
                    Err(super::GridForestError::Checkpoint(
                        crate::grid::GridCheckpointError::NeedsRecovery
                    ))
                );
            }
            let reopened =
                open_sim_grid_forest(trial.grid().storage().disk().reboot(), capacity, config);
            assert!(reopened.tip_height() == Some(0) || reopened.tip_height() == Some(1));
            verify_zero_block_leaks_and_scrub(&reopened);
        }

        let ptrs = gf.committed_block_pointers().unwrap();
        assert!(ptrs.len() >= 4);
        let mut corrupt_manifest_disk = gf.grid().storage().disk().reboot();
        let manifest_addr = ptrs[0].address.get();
        let manifest_byte =
            ((16 + (manifest_addr - 1) * 16) as usize) * crate::storage::SECTOR_SIZE + 80;
        corrupt_manifest_disk.corrupt_bit(TEST_GRID_FILE, manifest_byte, 0);
        let storage = crate::storage::test_support::SharedSimStorage::new(corrupt_manifest_disk);
        let grid = crate::grid::Grid::open(storage, TEST_GRID_FILE, capacity).unwrap();
        assert!(matches!(
            super::GridForest::open_with_config(grid, config),
            Err(super::GridForestError::Grid(
                crate::grid::GridError::Corrupt(_)
            ))
        ));

        let errors = [
            super::GridForestError::Utreexo(super::Error::ForestFull),
            super::GridForestError::Grid(crate::grid::GridError::Corrupt(
                crate::grid::GridCorruptReason::BlockHeader,
            )),
            super::GridForestError::Write(crate::grid::GridWriteError::NoSpace),
            super::GridForestError::Checkpoint(crate::grid::GridCheckpointError::NeedsRecovery),
            super::GridForestError::Corrupt(super::GridForestCorruptReason::Manifest),
            super::GridForestError::HeightMismatch {
                expected: 1,
                got: 2,
            },
            super::GridForestError::HeightOverflow,
            super::GridForestError::DuplicateLeafHash,
            super::GridForestError::MissingLeaf([1u8; 32]),
            super::GridForestError::BlockUpdate(
                crate::utreexo_forest::BlockUpdateError::MissingTransactions,
            ),
            super::GridForestError::Bridge(
                crate::utreexo_bridge::BridgeError::InvalidTargetPosition(9),
            ),
            super::GridForestError::NoBlockToRollback,
            super::GridForestError::UndoTooLarge { size: 2, max: 1 },
        ];
        for err in errors {
            assert!(!err.to_string().is_empty());
        }
    }

    #[test]
    fn grid_forest_cow_reuses_untouched_subtrees_and_handles_same_height_shrink() {
        let config = small_grid_config();
        let capacity = 128;
        let disk = crate::storage::test_support::SimDisk::new();
        let mut gf = open_sim_grid_forest(disk, capacity, config);
        let mut mem = super::Forest::new();
        let mut mem_undos = Vec::new();

        let b0: Vec<super::Hash> = (1u64..=12).map(leaf_hash).collect();
        gf.apply_block(0, &b0, &[]).unwrap();
        mem_undos.push(mem.modify(&b0, &[]).unwrap());
        let b1: Vec<super::Hash> = (13u64..=16).map(leaf_hash).collect();
        gf.apply_block(1, &b1, &[]).unwrap();
        mem_undos.push(mem.modify(&b1, &[]).unwrap());
        gf.checkpoint().unwrap();
        verify_zero_block_leaks_and_scrub(&gf);

        let root_before_noop = gf.grid().user_root().unwrap();
        gf.checkpoint().unwrap();
        assert_eq!(gf.grid().user_root().unwrap(), root_before_noop);

        let row0_root_before = gf.committed_manifest.row_roots[0];
        let row0_root_bytes = gf
            .grid()
            .read_block(row0_root_before, crate::grid::UserBlockKind::Forest)
            .unwrap();
        let row0_top_before =
            super::decode_pointer_node(&row0_root_bytes, super::FOREST_PTR_NODE_MAGIC, 2, 0, 0, 2)
                .unwrap();
        assert_eq!(row0_top_before.len(), 2);

        gf.apply_block(2, &[], &[0]).unwrap();
        mem_undos.push(mem.modify(&[], &[0]).unwrap());
        gf.checkpoint().unwrap();
        verify_zero_block_leaks_and_scrub(&gf);
        assert_ne!(gf.grid().user_root().unwrap(), root_before_noop);

        let row0_root_after = gf.committed_manifest.row_roots[0];
        let row0_root_after_bytes = gf
            .grid()
            .read_block(row0_root_after, crate::grid::UserBlockKind::Forest)
            .unwrap();
        let row0_top_after = super::decode_pointer_node(
            &row0_root_after_bytes,
            super::FOREST_PTR_NODE_MAGIC,
            2,
            0,
            0,
            2,
        )
        .unwrap();
        assert_ne!(row0_top_after[0], row0_top_before[0]);
        assert_eq!(row0_top_after[1], row0_top_before[1]);

        gf.rollback_block().unwrap();
        mem.rollback(&mem_undos.pop().unwrap()).unwrap();
        gf.checkpoint().unwrap();
        verify_zero_block_leaks_and_scrub(&gf);
        let row0_root_restored = gf.committed_manifest.row_roots[0];
        let row0_restored_bytes = gf
            .grid()
            .read_block(row0_root_restored, crate::grid::UserBlockKind::Forest)
            .unwrap();
        let row0_top_restored = super::decode_pointer_node(
            &row0_restored_bytes,
            super::FOREST_PTR_NODE_MAGIC,
            2,
            0,
            0,
            2,
        )
        .unwrap();

        gf.rollback_block().unwrap();
        mem.rollback(&mem_undos.pop().unwrap()).unwrap();
        gf.checkpoint().unwrap();
        verify_zero_block_leaks_and_scrub(&gf);
        assert_eq!(gf.num_leaves(), 12);
        assert_eq!(gf.stump().unwrap(), mem.stump());

        let row0_root_12 = gf.committed_manifest.row_roots[0];
        let row0_12_bytes = gf
            .grid()
            .read_block(row0_root_12, crate::grid::UserBlockKind::Forest)
            .unwrap();
        let row0_top_12 =
            super::decode_pointer_node(&row0_12_bytes, super::FOREST_PTR_NODE_MAGIC, 2, 0, 0, 2)
                .unwrap();
        assert_eq!(row0_top_12[0], row0_top_restored[0]);
        assert_ne!(row0_top_12[1], row0_top_restored[1]);
        assert_eq!(gf.get_coord(1, 6).unwrap(), None);

        gf.apply_block(1, &[], &[0]).unwrap();
        mem_undos.push(mem.modify(&[], &[0]).unwrap());
        gf.checkpoint().unwrap();
        let row0_12_mod_bytes = gf
            .grid()
            .read_block(
                gf.committed_manifest.row_roots[0],
                crate::grid::UserBlockKind::Forest,
            )
            .unwrap();
        let row0_top_12_mod = super::decode_pointer_node(
            &row0_12_mod_bytes,
            super::FOREST_PTR_NODE_MAGIC,
            2,
            0,
            0,
            2,
        )
        .unwrap();
        assert_ne!(row0_top_12_mod[0], row0_top_12[0]);
        assert_eq!(row0_top_12_mod[1], row0_top_12[1]);
        gf.rollback_block().unwrap();
        mem.rollback(&mem_undos.pop().unwrap()).unwrap();
        gf.checkpoint().unwrap();

        let b1_grow12: Vec<super::Hash> = (50u64..=61).map(leaf_hash).collect();
        gf.apply_block(1, &b1_grow12, &[]).unwrap();
        mem_undos.push(mem.modify(&b1_grow12, &[]).unwrap());
        let b2_grow8: Vec<super::Hash> = (62u64..=69).map(leaf_hash).collect();
        gf.apply_block(2, &b2_grow8, &[]).unwrap();
        mem_undos.push(mem.modify(&b2_grow8, &[]).unwrap());
        gf.checkpoint().unwrap();
        assert_eq!(gf.num_leaves(), 32);
        let row0_32_bytes = gf
            .grid()
            .read_block(
                gf.committed_manifest.row_roots[0],
                crate::grid::UserBlockKind::Forest,
            )
            .unwrap();
        let row0_top_32 =
            super::decode_pointer_node(&row0_32_bytes, super::FOREST_PTR_NODE_MAGIC, 3, 0, 0, 2)
                .unwrap();
        let row0_right_32_bytes = gf
            .grid()
            .read_block(row0_top_32[1], crate::grid::UserBlockKind::Forest)
            .unwrap();
        let row0_right_32 = super::decode_pointer_node(
            &row0_right_32_bytes,
            super::FOREST_PTR_NODE_MAGIC,
            2,
            0,
            1,
            2,
        )
        .unwrap();

        gf.rollback_block().unwrap();
        mem.rollback(&mem_undos.pop().unwrap()).unwrap();
        gf.checkpoint().unwrap();
        verify_zero_block_leaks_and_scrub(&gf);
        assert_eq!(gf.num_leaves(), 24);
        assert_eq!(gf.stump().unwrap(), mem.stump());
        let row0_24_bytes = gf
            .grid()
            .read_block(
                gf.committed_manifest.row_roots[0],
                crate::grid::UserBlockKind::Forest,
            )
            .unwrap();
        let row0_top_24 =
            super::decode_pointer_node(&row0_24_bytes, super::FOREST_PTR_NODE_MAGIC, 3, 0, 0, 2)
                .unwrap();
        assert_eq!(row0_top_24[0], row0_top_32[0]);
        let row0_right_24_bytes = gf
            .grid()
            .read_block(row0_top_24[1], crate::grid::UserBlockKind::Forest)
            .unwrap();
        let row0_right_24 = super::decode_pointer_node(
            &row0_right_24_bytes,
            super::FOREST_PTR_NODE_MAGIC,
            2,
            0,
            1,
            1,
        )
        .unwrap();
        assert_eq!(row0_right_24[0], row0_right_32[0]);

        gf.rollback_block().unwrap();
        mem.rollback(&mem_undos.pop().unwrap()).unwrap();
        gf.checkpoint().unwrap();
        verify_zero_block_leaks_and_scrub(&gf);
        assert_eq!(gf.num_leaves(), 12);

        let b1_part: Vec<super::Hash> = (101u64..=105).map(leaf_hash).collect();
        gf.apply_block(1, &b1_part, &[]).unwrap();
        mem_undos.push(mem.modify(&b1_part, &[]).unwrap());
        assert_eq!(gf.undo_count(), 2);
        assert_eq!(gf.read_undo(1).unwrap(), Some(mem_undos[1].clone()));
        gf.checkpoint().unwrap();
        verify_zero_block_leaks_and_scrub(&gf);
        assert_eq!(gf.num_leaves(), 17);
        assert_eq!(gf.stump().unwrap(), mem.stump());
        assert_eq!(gf.leaf_at(16).unwrap(), Some(leaf_hash(105)));

        let b2_empty: Vec<super::Hash> = Vec::new();
        gf.apply_block(2, &b2_empty, &[]).unwrap();
        mem_undos.push(mem.modify(&b2_empty, &[]).unwrap());
        assert_eq!(gf.undo_count(), 3);
        assert_eq!(gf.read_undo(2).unwrap(), Some(mem_undos[2].clone()));
        assert_eq!(gf.read_undo(0).unwrap(), Some(mem_undos[0].clone()));
        let before_empty_root = gf.grid().user_root().unwrap();
        gf.checkpoint().unwrap();
        assert_ne!(gf.grid().user_root().unwrap(), before_empty_root);
        verify_zero_block_leaks_and_scrub(&gf);

        gf.rollback_block().unwrap();
        mem.rollback(&mem_undos.pop().unwrap()).unwrap();
        gf.rollback_block().unwrap();
        mem.rollback(&mem_undos.pop().unwrap()).unwrap();
        let b1_alt: Vec<super::Hash> = (201u64..=202).map(leaf_hash).collect();
        gf.apply_block(1, &b1_alt, &[0]).unwrap();
        mem_undos.push(mem.modify(&b1_alt, &[0]).unwrap());
        gf.rollback_block().unwrap();
        mem.rollback(&mem_undos.pop().unwrap()).unwrap();
        gf.checkpoint().unwrap();
        verify_zero_block_leaks_and_scrub(&gf);
        let b1_alt2: Vec<super::Hash> = (301u64..=301).map(leaf_hash).collect();
        gf.apply_block(1, &b1_alt2, &[]).unwrap();
        mem_undos.push(mem.modify(&b1_alt2, &[]).unwrap());
        assert_eq!(gf.get_coord(1, 6).unwrap(), None);
        assert!(gf.get_coord(1, 5).unwrap().is_some());
        gf.checkpoint().unwrap();
        verify_zero_block_leaks_and_scrub(&gf);
        assert_eq!(gf.stump().unwrap(), mem.stump());
        let _ = mem_undos;
    }

    #[test]
    fn grid_forest_boundary_and_corrupt_invariants() {
        assert_eq!(super::tree_height_for_leaves(1, 2), 0);
        assert_eq!(super::tree_height_for_leaves(2, 2), 1);
        assert_eq!(super::tree_height_for_leaves(3, 2), 2);
        assert_eq!(super::tree_height_for_leaves(4, 2), 2);
        assert_eq!(super::tree_height_for_leaves(5, 2), 3);

        assert_eq!(super::chunk_slot_count(1, 5, 4), 1);
        assert_eq!(super::chunk_slot_count(1, 8, 4), 4);

        let full_undo = super::ForestUndo {
            block_hash: [0u8; 32],
            prev_block_hash: [0u8; 32],
            prev_num_leaves: super::LEAVES_MAX,
            prev_live_leaves_count: 1,
            post_num_leaves: super::LEAVES_MAX,
            post_live_leaves_count: 1,
            post_roots: vec![Some(leaf_hash(1))],
            slot_changes: vec![super::SlotChange {
                row: super::FOREST_ROWS_MAX,
                col: 0,
                previous: Some(leaf_hash(1)),
            }],
        };
        let full_undo_bytes = super::encode_forest_undo(&full_undo).unwrap();
        assert_eq!(super::decode_forest_undo(&full_undo_bytes), Ok(full_undo));

        let mut bad_changes_len = super::encode_forest_undo(&super::ForestUndo {
            block_hash: [0u8; 32],
            prev_block_hash: [0u8; 32],
            prev_num_leaves: 4,
            prev_live_leaves_count: 4,
            post_num_leaves: 4,
            post_live_leaves_count: 4,
            post_roots: vec![Some(leaf_hash(1))],
            slot_changes: Vec::new(),
        })
        .unwrap();
        let cl_offset = bad_changes_len.len() - 4;
        bad_changes_len[cl_offset..]
            .copy_from_slice(&((super::UNDO_SLOT_CHANGES_MAX + 1) as u32).to_le_bytes());
        assert_eq!(
            super::decode_forest_undo(&bad_changes_len),
            Err(super::GridForestError::UndoTooLarge {
                size: super::UNDO_SLOT_CHANGES_MAX + 1,
                max: super::UNDO_SLOT_CHANGES_MAX,
            })
        );
        bad_changes_len[cl_offset..]
            .copy_from_slice(&((super::UNDO_SLOT_CHANGES_MAX + 2) as u32).to_le_bytes());
        assert_eq!(
            super::decode_forest_undo(&bad_changes_len),
            Err(super::GridForestError::UndoTooLarge {
                size: super::UNDO_SLOT_CHANGES_MAX + 2,
                max: super::UNDO_SLOT_CHANGES_MAX,
            })
        );
        bad_changes_len[cl_offset..]
            .copy_from_slice(&(super::UNDO_SLOT_CHANGES_MAX as u32).to_le_bytes());
        assert_eq!(
            super::decode_forest_undo(&bad_changes_len),
            Err(super::GridForestError::Corrupt(
                super::GridForestCorruptReason::UndoRecord
            ))
        );

        let mut col_shift_undo = super::ForestUndo {
            block_hash: [0u8; 32],
            prev_block_hash: [0u8; 32],
            prev_num_leaves: 4,
            prev_live_leaves_count: 4,
            post_num_leaves: 4,
            post_live_leaves_count: 4,
            post_roots: vec![Some(leaf_hash(1))],
            slot_changes: vec![super::SlotChange {
                row: 1,
                col: 2,
                previous: None,
            }],
        };
        let bad_shift_bytes = super::encode_forest_undo(&col_shift_undo).unwrap();
        assert!(super::decode_forest_undo(&bad_shift_bytes).is_err());
        col_shift_undo.slot_changes[0].col = 1;
        let ok_shift_bytes = super::encode_forest_undo(&col_shift_undo).unwrap();
        assert_eq!(
            super::decode_forest_undo(&ok_shift_bytes),
            Ok(col_shift_undo)
        );

        assert!(super::encode_hash_chunk(super::FOREST_ROWS_MAX, 0, &[None]).is_ok());

        let max_children: Vec<crate::grid::BlockPointer> = (1..=super::PTR_NODE_FANOUT_MAX)
            .map(|i| test_ptr(i as u64, 1))
            .collect();
        assert!(
            super::encode_pointer_node(super::FOREST_PTR_NODE_MAGIC, 1, 0, 0, &max_children)
                .is_ok()
        );
        let mut too_many_children = max_children;
        too_many_children.push(test_ptr(9999, 1));
        assert!(
            super::encode_pointer_node(super::FOREST_PTR_NODE_MAGIC, 1, 0, 0, &too_many_children)
                .is_err()
        );

        let max_lsm_children: Vec<(super::Hash, crate::grid::BlockPointer)> = (1
            ..=super::LSM_INDEX_FANOUT_MAX)
            .map(|i| {
                let mut k = [0u8; 32];
                k[0..4].copy_from_slice(&(i as u32).to_be_bytes());
                (k, test_ptr(i as u64, 2))
            })
            .collect();
        assert!(
            super::encode_lsm_index_block(super::LSM_TREE_HEIGHT_MAX, &max_lsm_children).is_ok()
        );
        assert!(
            super::encode_lsm_index_block(super::LSM_TREE_HEIGHT_MAX + 1, &max_lsm_children[..1])
                .is_err()
        );
        let mut too_many_lsm_children = max_lsm_children;
        too_many_lsm_children.push(([0xff; 32], test_ptr(9999, 2)));
        assert!(super::encode_lsm_index_block(1, &too_many_lsm_children).is_err());

        let mut full_manifest = super::ForestManifest::empty(small_grid_config());
        full_manifest.tip = Some(super::ForestTip {
            height: 0,
            block_hash: [0u8; 32],
        });
        full_manifest.num_leaves = super::LEAVES_MAX;
        full_manifest.live_leaves_count = 1;
        full_manifest.row_roots = (1..=usize::from(super::FOREST_ROWS_MAX) + 1)
            .map(|i| test_ptr(i as u64, 3))
            .collect();
        full_manifest.lsm_levels[0] = Some(super::LsmLevelMeta {
            root: test_ptr(99, 4),
            tree_height: super::LSM_TREE_HEIGHT_MAX,
            entry_count: 1,
            min_key: [1u8; 32],
            max_key: [2u8; 32],
            filter: None,
        });
        let fm_bytes = super::encode_manifest(&full_manifest).unwrap();
        assert_eq!(super::decode_manifest(&fm_bytes), Ok(full_manifest));

        let mut bad_m = fm_bytes.clone();
        bad_m[40..48].copy_from_slice(&(super::LEAVES_MAX + 1).to_le_bytes());
        assert!(super::decode_manifest(&bad_m).is_err());
        let mut bad_m = fm_bytes.clone();
        bad_m[48..56].copy_from_slice(&(super::LEAVES_MAX + 1).to_le_bytes());
        assert!(super::decode_manifest(&bad_m).is_err());
        let mut bad_m = fm_bytes.clone();
        bad_m[29] = 1;
        assert!(super::decode_manifest(&bad_m).is_err());
        let mut bad_m =
            super::encode_manifest(&super::ForestManifest::empty(small_grid_config())).unwrap();
        bad_m[32..36].copy_from_slice(&1u32.to_le_bytes());
        assert!(super::decode_manifest(&bad_m).is_err());

        let mut inline_max_payload =
            Vec::with_capacity(super::UNDO_NODE_HEADER_SIZE + super::UNDO_BLOB_INLINE_MAX);
        inline_max_payload.extend_from_slice(&super::UNDO_INLINE_MAGIC);
        inline_max_payload.extend_from_slice(&0u32.to_le_bytes());
        inline_max_payload.extend_from_slice(&(super::UNDO_BLOB_INLINE_MAX as u32).to_le_bytes());
        inline_max_payload.extend_from_slice(&0u32.to_le_bytes());
        inline_max_payload.resize(
            super::UNDO_NODE_HEADER_SIZE + super::UNDO_BLOB_INLINE_MAX,
            0,
        );
        assert!(super::decode_undo_node(&inline_max_payload, 0).is_ok());

        inline_max_payload[8..12]
            .copy_from_slice(&((super::UNDO_BLOB_INLINE_MAX + 1) as u32).to_le_bytes());
        inline_max_payload.push(0);
        assert!(super::decode_undo_node(&inline_max_payload, 0).is_err());

        let mut too_big_indirect = Vec::new();
        too_big_indirect.extend_from_slice(&super::UNDO_INDIRECT_ROOT_MAGIC);
        too_big_indirect.extend_from_slice(&0u32.to_le_bytes());
        too_big_indirect
            .extend_from_slice(&((super::UNDO_BLOB_BYTES_MAX + 1) as u32).to_le_bytes());
        too_big_indirect.extend_from_slice(
            &(((super::UNDO_BLOB_BYTES_MAX + 1).div_ceil(super::UNDO_BLOB_CHUNK_MAX)) as u32)
                .to_le_bytes(),
        );
        assert_eq!(
            super::decode_undo_node(&too_big_indirect, 0).err(),
            Some(super::GridForestError::UndoTooLarge {
                size: super::UNDO_BLOB_BYTES_MAX + 1,
                max: super::UNDO_BLOB_BYTES_MAX,
            })
        );
        too_big_indirect[8..12]
            .copy_from_slice(&((super::UNDO_BLOB_BYTES_MAX + 2) as u32).to_le_bytes());
        assert_eq!(
            super::decode_undo_node(&too_big_indirect, 0).err(),
            Some(super::GridForestError::UndoTooLarge {
                size: super::UNDO_BLOB_BYTES_MAX + 2,
                max: super::UNDO_BLOB_BYTES_MAX,
            })
        );
        too_big_indirect[8..12].copy_from_slice(&(super::UNDO_BLOB_BYTES_MAX as u32).to_le_bytes());
        too_big_indirect[12..16]
            .copy_from_slice(&(super::UNDO_BLOB_INDIRECT_CHUNKS_MAX as u32).to_le_bytes());
        assert_eq!(
            super::decode_undo_node(&too_big_indirect, 0).err(),
            Some(super::GridForestError::Corrupt(
                super::GridForestCorruptReason::UndoBlob
            ))
        );

        let mut bad_indirect_small_valid_cc = Vec::new();
        bad_indirect_small_valid_cc.extend_from_slice(&super::UNDO_INDIRECT_ROOT_MAGIC);
        bad_indirect_small_valid_cc.extend_from_slice(&0u32.to_le_bytes());
        bad_indirect_small_valid_cc
            .extend_from_slice(&(super::UNDO_BLOB_INLINE_MAX as u32).to_le_bytes());
        bad_indirect_small_valid_cc.extend_from_slice(&1u32.to_le_bytes());
        super::encode_block_pointer(&mut bad_indirect_small_valid_cc, test_ptr(1, 1));
        assert_eq!(
            super::decode_undo_node(&bad_indirect_small_valid_cc, 0).err(),
            Some(super::GridForestError::Corrupt(
                super::GridForestCorruptReason::UndoBlob
            ))
        );

        let mut bad_indirect_wrong_cc = Vec::new();
        bad_indirect_wrong_cc.extend_from_slice(&super::UNDO_INDIRECT_ROOT_MAGIC);
        bad_indirect_wrong_cc.extend_from_slice(&0u32.to_le_bytes());
        bad_indirect_wrong_cc
            .extend_from_slice(&((super::UNDO_BLOB_INLINE_MAX + 1) as u32).to_le_bytes());
        bad_indirect_wrong_cc.extend_from_slice(&1u32.to_le_bytes());
        super::encode_block_pointer(&mut bad_indirect_wrong_cc, test_ptr(1, 1));
        assert_eq!(
            super::decode_undo_node(&bad_indirect_wrong_cc, 0).err(),
            Some(super::GridForestError::Corrupt(
                super::GridForestCorruptReason::UndoBlob
            ))
        );

        let mut bad_indirect_extra_cc = Vec::new();
        bad_indirect_extra_cc.extend_from_slice(&super::UNDO_INDIRECT_ROOT_MAGIC);
        bad_indirect_extra_cc.extend_from_slice(&0u32.to_le_bytes());
        bad_indirect_extra_cc
            .extend_from_slice(&((super::UNDO_BLOB_INLINE_MAX + 1) as u32).to_le_bytes());
        bad_indirect_extra_cc.extend_from_slice(&3u32.to_le_bytes());
        super::encode_block_pointer(&mut bad_indirect_extra_cc, test_ptr(1, 1));
        super::encode_block_pointer(&mut bad_indirect_extra_cc, test_ptr(2, 2));
        super::encode_block_pointer(&mut bad_indirect_extra_cc, test_ptr(3, 3));
        assert_eq!(
            super::decode_undo_node(&bad_indirect_extra_cc, 0).err(),
            Some(super::GridForestError::Corrupt(
                super::GridForestCorruptReason::UndoBlob
            ))
        );

        let disk = crate::storage::test_support::SimDisk::new();
        let storage = crate::storage::test_support::SharedSimStorage::new(disk);
        let mut grid = crate::grid::Grid::open(storage, TEST_GRID_FILE, 1200).unwrap();

        assert!(super::write_undo_node_raw(&mut grid, 0, &[0u8; 10], 10).is_ok());
        assert_eq!(
            super::write_undo_node_raw(&mut grid, 0, &[0u8; 11], 10),
            Err(super::GridForestError::UndoTooLarge { size: 11, max: 10 })
        );

        let fake_meta = super::LsmLevelMeta {
            root: test_ptr(555, 0xee),
            tree_height: 0,
            entry_count: 2,
            min_key: [0x10; 32],
            max_key: [0x20; 32],
            filter: None,
        };
        let empty_index_cache = std::cell::RefCell::new(super::LsmIndexCache::default());
        let mut read_scratch = crate::grid::RunScratch::new();
        assert_eq!(
            super::lookup_lsm_table(
                &grid,
                &fake_meta,
                None,
                &empty_index_cache,
                &mut read_scratch,
                &[[0x05; 32], [0x30; 32]],
                small_grid_config(),
            ),
            Ok(vec![super::LsmLookup::NotFound; 2])
        );

        let mut dirty_5 = std::collections::BTreeMap::new();
        for i in 1u64..=5 {
            dirty_5.insert(leaf_hash(i), Some(i));
        }
        let empty_filters = super::LsmFilters::default();
        let (levels_after_5, filters_after_5) = super::flush_lsm_updates(
            &mut grid,
            &[None; super::LSM_LEVELS_MAX],
            &empty_filters,
            &dirty_5,
            small_grid_config(),
            &empty_index_cache,
            &mut read_scratch,
            0,
        )
        .unwrap();
        assert!(levels_after_5[0].is_none());
        assert!(levels_after_5[1].is_some());
        assert!(filters_after_5[1].is_some());

        let mut l0_one_cfg = super::GridForestConfig::DEFAULT;
        l0_one_cfg.lsm_l0_entries_max = 1;
        let mut dirty_bottom = std::collections::BTreeMap::new();
        for i in 0u32..16_385 {
            let mut k = [0u8; 32];
            k[0..4].copy_from_slice(&i.to_be_bytes());
            dirty_bottom.insert(k, Some(u64::from(i)));
        }
        let (levels_bottom, filters_bottom) = super::flush_lsm_updates(
            &mut grid,
            &[None; super::LSM_LEVELS_MAX],
            &empty_filters,
            &dirty_bottom,
            l0_one_cfg,
            &empty_index_cache,
            &mut read_scratch,
            0,
        )
        .unwrap();
        assert!(levels_bottom[super::LSM_LEVELS_MAX - 1].is_some());
        assert!(filters_bottom[super::LSM_LEVELS_MAX - 1].is_some());

        let tall_cfg = super::GridForestConfig {
            slots_per_chunk: 4,
            ptr_fanout: 2,
            lsm_entries_per_block: 1,
            lsm_index_fanout: 2,
            lsm_l0_entries_max: 4,
        };
        let tall_entries: Vec<(super::Hash, Option<u64>)> = (0u32..257)
            .map(|i| {
                let mut k = [0u8; 32];
                k[0..4].copy_from_slice(&i.to_be_bytes());
                (k, Some(u64::from(i)))
            })
            .collect();
        let (max_height_meta, _) =
            super::write_lsm_table(&mut grid, &tall_entries[..256], tall_cfg).unwrap();
        assert_eq!(max_height_meta.tree_height, super::LSM_TREE_HEIGHT_MAX);
        assert_eq!(
            super::write_lsm_table(&mut grid, &tall_entries, tall_cfg),
            Err(super::GridForestError::Corrupt(
                super::GridForestCorruptReason::LsmIndexBlock
            ))
        );

        let chunk_disk = crate::storage::test_support::SimDisk::new();
        let chunk_storage = crate::storage::test_support::SharedSimStorage::new(chunk_disk);
        let mut chunk_grid = crate::grid::Grid::open(chunk_storage, TEST_GRID_FILE, 32).unwrap();
        let make_bad_indirect =
            |grid: &mut crate::grid::Grid<crate::storage::test_support::SharedSimStorage>,
             c_height: u32,
             c_index: u32,
             c_len: u32,
             extra_byte: bool|
             -> crate::grid::BlockPointer {
                let mut c0 = Vec::new();
                c0.extend_from_slice(&super::UNDO_INDIRECT_CHUNK_MAGIC);
                c0.extend_from_slice(&c_height.to_le_bytes());
                c0.extend_from_slice(&c_index.to_le_bytes());
                c0.extend_from_slice(&c_len.to_le_bytes());
                c0.resize(
                    super::UNDO_CHUNK_HEADER_SIZE + super::UNDO_BLOB_CHUNK_MAX,
                    0,
                );
                let p0 = grid
                    .write_block(crate::grid::UserBlockKind::TableData, &c0)
                    .unwrap();
                let mut c1 = Vec::new();
                c1.extend_from_slice(&super::UNDO_INDIRECT_CHUNK_MAGIC);
                c1.extend_from_slice(&0u32.to_le_bytes());
                c1.extend_from_slice(&1u32.to_le_bytes());
                c1.extend_from_slice(&10u32.to_le_bytes());
                c1.extend_from_slice(&[0u8; 10]);
                if extra_byte {
                    c1.push(0);
                }
                let p1 = grid
                    .write_block(crate::grid::UserBlockKind::TableData, &c1)
                    .unwrap();
                let total = (super::UNDO_BLOB_CHUNK_MAX + 10) as u32;
                let mut root = Vec::new();
                root.extend_from_slice(&super::UNDO_INDIRECT_ROOT_MAGIC);
                root.extend_from_slice(&0u32.to_le_bytes());
                root.extend_from_slice(&total.to_le_bytes());
                root.extend_from_slice(&2u32.to_le_bytes());
                super::encode_block_pointer(&mut root, p0);
                super::encode_block_pointer(&mut root, p1);
                grid.write_block(crate::grid::UserBlockKind::TableData, &root)
                    .unwrap()
            };
        let bad_h = make_bad_indirect(
            &mut chunk_grid,
            1,
            0,
            super::UNDO_BLOB_CHUNK_MAX as u32,
            false,
        );
        assert_eq!(
            super::read_undo_node(&chunk_grid, bad_h, 0),
            Err(super::GridForestError::Corrupt(
                super::GridForestCorruptReason::UndoBlob
            ))
        );
        let bad_i = make_bad_indirect(
            &mut chunk_grid,
            0,
            2,
            super::UNDO_BLOB_CHUNK_MAX as u32,
            false,
        );
        assert_eq!(
            super::read_undo_node(&chunk_grid, bad_i, 0),
            Err(super::GridForestError::Corrupt(
                super::GridForestCorruptReason::UndoBlob
            ))
        );
        let bad_l = make_bad_indirect(
            &mut chunk_grid,
            0,
            0,
            (super::UNDO_BLOB_CHUNK_MAX - 1) as u32,
            false,
        );
        assert_eq!(
            super::read_undo_node(&chunk_grid, bad_l, 0),
            Err(super::GridForestError::Corrupt(
                super::GridForestCorruptReason::UndoBlob
            ))
        );
        let bad_extra = make_bad_indirect(
            &mut chunk_grid,
            0,
            0,
            super::UNDO_BLOB_CHUNK_MAX as u32,
            true,
        );
        assert_eq!(
            super::read_undo_node(&chunk_grid, bad_extra, 0),
            Err(super::GridForestError::Corrupt(
                super::GridForestCorruptReason::UndoBlob
            ))
        );

        let mut gf1 = open_sim_grid_forest(
            crate::storage::test_support::SimDisk::new(),
            32,
            small_grid_config(),
        );
        gf1.apply_block(0, &[leaf_hash(1)], &[]).unwrap();
        let p_single = gf1.prove(&[0]).unwrap();
        assert_eq!(p_single.targets(), &[0]);
        assert!(p_single.hashes().is_empty());

        gf1.apply_block(1, &[leaf_hash(2)], &[]).unwrap();
        gf1.dirty_slots.insert((0, 1), None);
        assert_eq!(
            gf1.leaf_at(2),
            Err(super::GridForestError::Corrupt(
                super::GridForestCorruptReason::InvariantViolation
            ))
        );
        assert_eq!(
            gf1.apply_block(2, &[], &[2]),
            Err(super::GridForestError::Corrupt(
                super::GridForestCorruptReason::InvariantViolation
            ))
        );

        let mut gf_prom = open_sim_grid_forest(
            crate::storage::test_support::SimDisk::new(),
            32,
            small_grid_config(),
        );
        gf_prom
            .apply_block(
                0,
                &[leaf_hash(1), leaf_hash(2), leaf_hash(3), leaf_hash(4)],
                &[],
            )
            .unwrap();
        gf_prom.dirty_slots.insert((0, 2), None);
        assert_eq!(
            gf_prom.apply_block(1, &[], &[0, 1]),
            Err(super::GridForestError::Corrupt(
                super::GridForestCorruptReason::InvariantViolation
            ))
        );

        let mut gf_rb_corrupt = open_sim_grid_forest(
            crate::storage::test_support::SimDisk::new(),
            32,
            small_grid_config(),
        );
        gf_rb_corrupt
            .apply_block(
                0,
                &[leaf_hash(1), leaf_hash(2), leaf_hash(3), leaf_hash(4)],
                &[],
            )
            .unwrap();
        gf_rb_corrupt.apply_block(1, &[], &[0]).unwrap();
        gf_rb_corrupt.pending_undos[1]
            .slot_changes
            .push(super::SlotChange {
                row: 0,
                col: 3,
                previous: None,
            });
        gf_rb_corrupt.pending_undos[1]
            .slot_changes
            .push(super::SlotChange {
                row: 1,
                col: 1,
                previous: Some(leaf_hash(99)),
            });
        assert_eq!(
            gf_rb_corrupt.rollback_block(),
            Err(super::GridForestError::Corrupt(
                super::GridForestCorruptReason::InvariantViolation
            ))
        );

        let mut gf_oob_leaf = open_sim_grid_forest(
            crate::storage::test_support::SimDisk::new(),
            32,
            small_grid_config(),
        );
        gf_oob_leaf
            .apply_block(0, &[leaf_hash(1), leaf_hash(2)], &[])
            .unwrap();
        gf_oob_leaf
            .dirty_leaves
            .insert(leaf_hash(999), Some(super::coord_to_stable_pos(1, 1)));
        assert_eq!(
            gf_oob_leaf.leaf_position(leaf_hash(999)),
            Err(super::GridForestError::Corrupt(
                super::GridForestCorruptReason::InvariantViolation
            ))
        );

        let mut gf_mismatch = open_sim_grid_forest(
            crate::storage::test_support::SimDisk::new(),
            32,
            small_grid_config(),
        );
        gf_mismatch
            .apply_block(0, &[leaf_hash(1), leaf_hash(2)], &[])
            .unwrap();
        let good_undo = gf_mismatch.pending_undos[0].clone();

        gf_mismatch.pending_undos[0].post_num_leaves = 3;
        assert_eq!(
            gf_mismatch.rollback_block(),
            Err(super::GridForestError::Utreexo(super::Error::UndoMismatch))
        );
        gf_mismatch.pending_undos[0] = good_undo.clone();

        gf_mismatch.pending_undos[0].post_live_leaves_count = 1;
        assert_eq!(
            gf_mismatch.rollback_block(),
            Err(super::GridForestError::Utreexo(super::Error::UndoMismatch))
        );
        gf_mismatch.pending_undos[0] = good_undo;

        gf_mismatch.pending_undos[0].post_roots[0] = None;
        assert_eq!(
            gf_mismatch.rollback_block(),
            Err(super::GridForestError::Utreexo(super::Error::UndoMismatch))
        );
    }

    #[test]
    fn grid_rejects_overlapping_deletions_in_a_corrupt_subtree_atomically() {
        let mut grid = open_sim_grid_forest(
            crate::storage::test_support::SimDisk::new(),
            32,
            small_grid_config(),
        );
        let leaves = [leaf_hash(1), leaf_hash(2), leaf_hash(3), leaf_hash(4)];
        grid.apply_block(0, &leaves, &[]).unwrap();
        grid.dirty_slots.insert((1, 0), None);
        grid.dirty_slots.insert((1, 1), None);
        let slots = grid.dirty_slots.clone();
        let positions = grid.dirty_leaves.clone();
        let root = super::root_position(4, 2, 2);
        assert_eq!(
            grid.apply_block(1, &[], &[0, 1, 2, 3, root]),
            Err(super::GridForestError::Corrupt(
                super::GridForestCorruptReason::InvariantViolation
            ))
        );
        assert_eq!(grid.tip_height(), Some(0));
        assert_eq!(grid.undo_count(), 1);
        assert_eq!(grid.dirty_slots, slots);
        assert_eq!(grid.dirty_leaves, positions);
    }

    #[test]
    fn grid_proof_bounds_cached_chunks_across_sparse_targets() {
        let mut grid = open_sim_grid_forest(
            crate::storage::test_support::SimDisk::new(),
            192,
            small_grid_config(),
        );
        let leaves: Vec<_> = (0..64).map(leaf_hash).collect();
        grid.apply_block(0, &leaves, &[]).unwrap();
        grid.checkpoint().unwrap();
        let targets: Vec<_> = (0..64).step_by(4).collect();
        let mut view = super::GridForestReadView::new(&grid);
        let proof = super::prove_with_limits(
            &mut view,
            &targets,
            super::PROOF_TARGETS_MAX,
            super::PROOF_HASHES_MAX,
        )
        .unwrap();
        assert!(grid.forest_chunk_cache_bytes() <= super::FOREST_CHUNK_CACHE_BYTES_MAX);
        let hashes: Vec<_> = targets.into_iter().map(leaf_hash).collect();
        assert_eq!(grid.stump().unwrap().verify(&proof, &hashes), Ok(()));
    }

    #[test]
    fn forest_and_staged_apply_promote_subtree_delegate_to_shared_helper() {
        let mut forest = super::Forest::new();
        forest.add(&[leaf_hash(1), leaf_hash(2)]).unwrap();
        let mut undo = super::UndoRecorder::new(&forest);
        forest.promote_subtree(0, 1, &mut undo);
        assert_eq!(forest.get_coord(0, 1), None);
        assert_eq!(forest.get_coord(1, 0), Some(leaf_hash(2)));

        let mut gf = open_sim_grid_forest(
            crate::storage::test_support::SimDisk::new(),
            32,
            small_grid_config(),
        );
        gf.apply_block(0, &[leaf_hash(1), leaf_hash(2)], &[])
            .unwrap();
        let mut staged =
            super::StagedApply::new(&gf, &[], super::AddDuplicateCheck::DirtyAndLsm).unwrap();
        staged.promote_subtree(0, 1).unwrap();
        assert_eq!(
            super::ForestReadBackend::get_coord(&mut staged, 0, 1),
            Ok(None)
        );
        assert_eq!(
            super::ForestReadBackend::get_coord(&mut staged, 1, 0),
            Ok(Some(leaf_hash(2)))
        );
        assert_eq!(
            staged.leaves.get(&leaf_hash(2)),
            Some(&Some(super::coord_to_stable_pos(1, 0)))
        );
    }

    #[test]
    fn expected_proof_hashes_matches_prove_across_forest_shapes() {
        assert_eq!(super::expected_proof_hashes(0, &[]), Ok(0));
        assert_eq!(super::expected_proof_hashes(super::LEAVES_MAX, &[]), Ok(0));
        assert_eq!(
            super::expected_proof_hashes(super::LEAVES_MAX + 1, &[]),
            Err(super::Error::ForestFull)
        );
        let max_targets: Vec<u64> = (0..super::PROOF_TARGETS_MAX as u64).collect();
        assert_eq!(
            super::expected_proof_hashes(super::PROOF_TARGETS_MAX as u64, &max_targets),
            Ok(0)
        );
        let over_max_targets = vec![0u64; super::PROOF_TARGETS_MAX + 2];
        assert_eq!(
            super::expected_proof_hashes(super::PROOF_TARGETS_MAX as u64, &over_max_targets),
            Err(super::Error::TooManyTargets {
                count: super::PROOF_TARGETS_MAX + 2,
                max: super::PROOF_TARGETS_MAX,
            })
        );
        assert_eq!(
            super::expected_proof_hashes(8, &[3, 3]),
            Err(super::Error::UnsortedOrDuplicateTarget)
        );
        assert_eq!(
            super::expected_proof_hashes(8, &[3, 1]),
            Err(super::Error::UnsortedOrDuplicateTarget)
        );
        assert_eq!(
            super::expected_proof_hashes(8, &[99]),
            Err(super::Error::InvalidPosition(99))
        );

        let mut forest = super::Forest::new();
        for n in 1u64..=25 {
            forest.add(&[leaf_hash(n)]).unwrap();
            let live = forest.live_leaves();
            let all_targets: Vec<u64> = live.iter().map(|&(pos, _)| pos).collect();
            let proof_all = forest.prove(&all_targets).unwrap();
            assert_eq!(
                super::expected_proof_hashes(forest.num_leaves(), &all_targets),
                Ok(proof_all.hashes().len())
            );
            let odd_targets: Vec<u64> = all_targets
                .iter()
                .enumerate()
                .filter(|&(index, _)| index % 2 == 1)
                .map(|(_, &pos)| pos)
                .collect();
            let proof_odd = forest.prove(&odd_targets).unwrap();
            assert_eq!(
                super::expected_proof_hashes(forest.num_leaves(), &odd_targets),
                Ok(proof_odd.hashes().len())
            );
        }
        forest.delete(&[0, 3, 7, 12]).unwrap();
        let remaining: Vec<u64> = forest
            .live_leaves()
            .into_iter()
            .step_by(3)
            .map(|(pos, _)| pos)
            .collect();
        let proof = forest.prove(&remaining).unwrap();
        assert_eq!(
            super::expected_proof_hashes(forest.num_leaves(), &remaining),
            Ok(proof.hashes().len())
        );

        let rows = super::forest_rows(8);
        let parent_of_0_1 = super::parent_pos(0, rows);
        assert_eq!(
            super::expected_proof_hashes(8, &[0, parent_of_0_1]),
            Err(super::Error::AncestorTarget(parent_of_0_1))
        );
    }

    fn sha256_u8(value: u8) -> super::Hash {
        bitcoin_hashes::sha256::Hash::hash(&[value]).to_byte_array()
    }

    fn parse_opt_root(hex: &str) -> Option<super::Hash> {
        let hash = hex_to_hash(hex);
        (hash != [0u8; 32]).then_some(hash)
    }

    #[test]
    fn known_answer_published_rustreexo_accumulator_test_vectors() {
        let insertion_cases: &[(&[u8], &[&str], bool)] = &[
            (
                &[0, 1, 2, 3, 4, 5, 6, 7],
                &["b151a956139bb821d4effa34ea95c17560e0135d1e4661fc23cedc3af49dac42"],
                true,
            ),
            (
                &[0, 1, 2, 3, 4, 5, 6],
                &[
                    "df46b17be5f66f0750a4b3efa26d4679db170a72d41eb56c3e4ff75a58c65386",
                    "9eec588c41d87b16b0ee226cb38da3864f9537632321d8be855a73d5616dcc73",
                    "67586e98fad27da0b9968bc039a1ef34c939b9b8e523a8bef89d478608c5ecf6",
                ],
                true,
            ),
            (
                &[0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14],
                &[
                    "b151a956139bb821d4effa34ea95c17560e0135d1e4661fc23cedc3af49dac42",
                    "9c053db406c1a077112189469a3aca0573d3481bef09fa3d2eda3304d7d44be8",
                    "55d0a0ef8f5c25a9da266b36c0c5f4b31008ece82df2512c8966bddcc27a66a0",
                    "4d7b3ef7300acf70c892d8327db8272f54434adbc61a4e130a563cb59a0d0f47",
                ],
                true,
            ),
            (
                &[
                    70, 13, 55, 152, 74, 33, 39, 122, 252, 53, 224, 211, 11, 25, 122, 14, 191, 152,
                    115, 205, 160, 163, 90, 191, 199, 242, 216, 32, 141, 6, 200, 109, 211, 53, 72,
                    250, 108, 163, 224, 90, 17, 25, 92, 254, 172, 211, 26, 231, 254, 159, 183, 180,
                    135, 131, 194, 83, 207, 158, 226, 49, 138, 136, 73, 143, 105, 164, 50, 58, 94,
                    168, 90, 128, 132, 238, 168, 47, 153, 20, 90, 106, 113, 168, 27, 136, 206, 3,
                    117, 87, 213, 48, 104, 7, 59, 167, 164, 161, 151, 11, 63, 145, 61, 24, 40, 231,
                    49, 78, 86, 52, 208, 35, 97, 15, 215, 238, 255, 227, 180, 226, 18, 223, 126,
                    157, 123, 81, 149, 46, 133, 132, 173, 190, 87, 227, 139, 199, 209, 17, 210,
                    112, 204, 177, 71, 195, 56, 23, 67, 15, 226, 97, 62, 7, 235, 63, 200, 140, 104,
                    4, 130, 47, 168, 33, 122, 118, 169, 129, 20, 186, 121, 114, 107, 79, 215, 226,
                    45, 0, 108, 43, 53, 218, 252, 71, 176, 54, 93, 0, 168, 238, 209, 41, 198, 111,
                    235, 215, 216, 60, 135, 230, 205, 177, 102,
                ],
                &[
                    "950c36521c4a3fa45862f31682f68b26af1e4a486fbf4d7f779a4bfcb8c9bbe9",
                    "c9e5725dcf415c6eb0a2d381aa8b7678bc7a810ec46d8f330d4ef3ce023858bf",
                    "a2402edac76acbf77c01dce0cdf0fbcf5e6e1acdf9eb97b891c2a6dc8582086a",
                    "bb2202e245081accf9dfebba226acdef30ba221c8350ef5c707b0f9d294afe08",
                    "252f10c83610ebca1a059c0bae8255eba2f95be4d1d7bcfa89d7248a82d9f111",
                ],
                false,
            ),
        ];

        for &(preimages, expected_hex, unique_leaves) in insertion_cases {
            let leaves: Vec<super::Hash> = preimages.iter().copied().map(sha256_u8).collect();
            let expected_roots: Vec<Option<super::Hash>> =
                expected_hex.iter().copied().map(parse_opt_root).collect();

            let mut stump = super::Stump::new();
            stump.add(&leaves).unwrap();
            assert_eq!(stump.num_leaves(), leaves.len() as u64);
            assert_eq!(stump.roots(), expected_roots.as_slice());

            let mut forest = super::Forest::new();
            forest.add(&leaves).unwrap();
            assert_eq!(forest.stump(), stump);

            if unique_leaves {
                let mut gf = open_sim_grid_forest(
                    crate::storage::test_support::SimDisk::new(),
                    128,
                    small_grid_config(),
                );
                gf.apply_block(0, &leaves, &[]).unwrap();
                assert_eq!(gf.stump().unwrap(), stump);
                gf.checkpoint().unwrap();
                let reopened = open_sim_grid_forest(
                    gf.grid().storage().disk().reboot(),
                    128,
                    small_grid_config(),
                );
                assert_eq!(reopened.stump().unwrap(), stump);
            }
        }

        type ProofVector<'a> = (u64, &'a [&'a str], &'a [u64], &'a [u8], &'a [&'a str], bool);
        let proof_cases: &[ProofVector<'_>] = &[
            (
                6,
                &[
                    "df46b17be5f66f0750a4b3efa26d4679db170a72d41eb56c3e4ff75a58c65386",
                    "9eec588c41d87b16b0ee226cb38da3864f9537632321d8be855a73d5616dcc73",
                ],
                &[],
                &[],
                &[],
                true,
            ),
            (
                6,
                &[
                    "df46b17be5f66f0750a4b3efa26d4679db170a72d41eb56c3e4ff75a58c65386",
                    "9eec588c41d87b16b0ee226cb38da3864f9537632321d8be855a73d5616dcc73",
                ],
                &[0, 1, 2, 3],
                &[0, 1, 2, 3],
                &[],
                true,
            ),
            (
                8,
                &["b151a956139bb821d4effa34ea95c17560e0135d1e4661fc23cedc3af49dac42"],
                &[0],
                &[0],
                &[
                    "4bf5122f344554c53bde2ebb8cd2b7e3d1600ad631c385a5d7cce23c7785459a",
                    "9576f4ade6e9bc3a6458b506ce3e4e890df29cb14cb5d3d887672aef55647a2b",
                    "29590a14c1b09384b94a2c0e94bf821ca75b62eacebc47893397ca88e3bbcbd7",
                ],
                true,
            ),
            (
                8,
                &["b151a956139bb821d4effa34ea95c17560e0135d1e4661fc23cedc3af49dac42"],
                &[5, 3, 1],
                &[5, 3, 1],
                &[
                    "6e340b9cffb37a989ca544e6bb780a2c78901d3fb33738768511a30617afa01d",
                    "dbc1b4c900ffe48d575b5da5c638040125f65db0fe3e24494b76ea986457d986",
                    "e52d9c508c502347344d8c07ad91cbd6068afc75ff6292f062a09ca381c89e71",
                    "34028bbc87000c39476cdc60cf80ca32d579b3a0e2d3f80e0ad8c3739a01aa91",
                ],
                true,
            ),
            (
                8,
                &["859dad99dda0f8d0adb71f87a8b509fdfa9a0c1ab048399ca7b0da9fd6b258f8"],
                &[0, 9, 11],
                &[0, 3, 7],
                &[
                    "4bf5122f344554c53bde2ebb8cd2b7e3d1600ad631c385a5d7cce23c7785459a",
                    "9eec588c41d87b16b0ee226cb38da3864f9537632321d8be855a73d5616dcc73",
                ],
                true,
            ),
            (
                8,
                &["b151a956139bb821d4effa34ea95c17560e0135d1e4661fc23cedc3af49dac42"],
                &[0],
                &[0],
                &[
                    "7cf5122f344554c53bde2ebb8cd2b7e3d1600ad631c385a5d7cce23c7785459a",
                    "9576f4ade6e9bc3a6458b506ce3e4e890df29cb14cb5d3d887672aef55647a2b",
                    "29590a14c1b09384b94a2c0e94bf821ca75b62eacebc47893397ca88e3bbcbd7",
                ],
                false,
            ),
            (
                20,
                &[
                    "e121f8ffd6ca510cb55fe2d6373de3d018f7d2e9fbecb3a6d8342e1f9f6e6c7a",
                    "3cb920c113e8ce3ace35fc835e6ff83a6566c4c127ea67eebc0f5d25d2295ea2",
                ],
                &[0, 5],
                &[0, 5],
                &[
                    "4bf5122f344554c53bde2ebb8cd2b7e3d1600ad631c385a5d7cce23c7785459a",
                    "e52d9c508c502347344d8c07ad91cbd6068afc75ff6292f062a09ca381c89e71",
                    "9576f4ade6e9bc3a6458b506ce3e4e890df29cb14cb5d3d887672aef55647a2b",
                    "34028bbc87000c39476cdc60cf80ca32d579b3a0e2d3f80e0ad8c3739a01aa91",
                    "29a408b4bec8f8d5f3a45a0d733d096524269029a690d7d98b5ce627fef5ef36",
                ],
                true,
            ),
            (
                100,
                &[
                    "72c32219411b8566bda58d4310b605f85a08b8eeb661b8c57e7ef09966fcc1eb",
                    "0a2c57a002817e70a57e44d88ce570c3b197bd54047d5883b469c0ba0df6257e",
                    "33436f0f467c317f77eb7bf06dd182e90fd41ad27d34d09923866d89f41c4c27",
                ],
                &[99, 20, 19, 10, 30, 32, 31],
                &[99, 20, 19, 10, 30, 32, 31],
                &[
                    "e7cf46a078fed4fafd0b5e3aff144802b853f8ae459a4f0c14add3314b7cc3a6",
                    "f299791cddd3d6664f6670842812ef6053eb6501bd6282a476bbbf3ee91e750c",
                    "2f0fd1e89b8de1d57292742ec380ea47066e307ad645f5bc3adad8a06ff58608",
                    "bb7208bc9b5d7c04f1236a82a0093a5e33f40423d5ba8d4266f7092c3ba43b62",
                    "3e23e8160039594a33894f6564e1b1348bbd7a0088d42c4acb73eeaed59c009d",
                    "cd9c77062a338e63a63ca623db438cb8676f15466641079ee61ec2dda98de796",
                    "83b2d85c9ae3143b1b1598076c85b3830d7f35a6c67c6ad122df8ab6235c40a1",
                    "60e6d84b9ad3355211af775aff3338289431744c79fc06f5e2c065cbdd690f79",
                    "9a899064135333436906fe5b714ca017e61d9e952860dcda410dec4bd0fd59a5",
                    "18b41f49a19d41613b4f717b3ef291e2cde3b963fcf60f9a371affd761f1b998",
                    "46c5f8e5b7ccdb3eb2014f988c30a73ba8bacfccf282293acbe559e56d540a17",
                    "e799acb98a071c4884707e4bc8c093ba22571c8d84cc0223ab0c2c9327313a5b",
                    "6faf95884aaf779221fbe2f81d68bbac26a70751d384fa5831b2d6d0cf07293d",
                    "a8fdcb2277476c5a76bf6a5e1d107f5c48ec59a7c813f6f9f1419a648e5568af",
                    "b151a956139bb821d4effa34ea95c17560e0135d1e4661fc23cedc3af49dac42",
                    "94b8dc9cecafe156b80e4e64414cf4204858f56713776c525c38fb14c2c5e622",
                    "8ec4ba1ba4d169b8a1e5261408d9799185d984206b1d8779e4a5c1e431023fc1",
                ],
                true,
            ),
        ];

        for &(num_leaves, root_hexes, targets, preimages, proof_hexes, expected) in proof_cases {
            let roots: Vec<Option<super::Hash>> =
                root_hexes.iter().copied().map(parse_opt_root).collect();
            let stump = super::Stump::from_parts(roots, num_leaves).unwrap();
            let mut pairs: Vec<(u64, super::Hash)> = targets
                .iter()
                .copied()
                .zip(preimages.iter().copied().map(sha256_u8))
                .collect();
            pairs.sort_unstable_by_key(|&(pos, _)| pos);
            let sorted_targets: Vec<u64> = pairs.iter().map(|&(pos, _)| pos).collect();
            let sorted_hashes: Vec<super::Hash> = pairs.iter().map(|&(_, h)| h).collect();
            let proof_hashes: Vec<super::Hash> =
                proof_hexes.iter().copied().map(hex_to_hash).collect();
            let proof = super::Proof::new(sorted_targets, proof_hashes).unwrap();
            assert_eq!(stump.verify(&proof, &sorted_hashes).is_ok(), expected);
        }

        type DeletionVector<'a> = (u8, &'a [u64], &'a [&'a str], &'a [&'a str]);
        let deletion_cases: &[DeletionVector<'_>] = &[
            (
                8,
                &[1, 7],
                &[
                    "6e340b9cffb37a989ca544e6bb780a2c78901d3fb33738768511a30617afa01d",
                    "67586e98fad27da0b9968bc039a1ef34c939b9b8e523a8bef89d478608c5ecf6",
                    "9576f4ade6e9bc3a6458b506ce3e4e890df29cb14cb5d3d887672aef55647a2b",
                    "9eec588c41d87b16b0ee226cb38da3864f9537632321d8be855a73d5616dcc73",
                ],
                &["332c306188d35eb22ecb05d8c00446cd6a7a475f6615f46207cfaa713bb3e62c"],
            ),
            (
                8,
                &[1, 5, 7],
                &[
                    "6e340b9cffb37a989ca544e6bb780a2c78901d3fb33738768511a30617afa01d",
                    "e52d9c508c502347344d8c07ad91cbd6068afc75ff6292f062a09ca381c89e71",
                    "67586e98fad27da0b9968bc039a1ef34c939b9b8e523a8bef89d478608c5ecf6",
                    "9576f4ade6e9bc3a6458b506ce3e4e890df29cb14cb5d3d887672aef55647a2b",
                ],
                &["3b8b6eb231437092f6d9fbf8a0696b7cb446e40f1bf81ddb23d3eabb3080b0dd"],
            ),
            (
                20,
                &[1, 10],
                &[
                    "6e340b9cffb37a989ca544e6bb780a2c78901d3fb33738768511a30617afa01d",
                    "e7cf46a078fed4fafd0b5e3aff144802b853f8ae459a4f0c14add3314b7cc3a6",
                    "9576f4ade6e9bc3a6458b506ce3e4e890df29cb14cb5d3d887672aef55647a2b",
                    "cd9c77062a338e63a63ca623db438cb8676f15466641079ee61ec2dda98de796",
                    "29590a14c1b09384b94a2c0e94bf821ca75b62eacebc47893397ca88e3bbcbd7",
                    "e799acb98a071c4884707e4bc8c093ba22571c8d84cc0223ab0c2c9327313a5b",
                ],
                &[
                    "37968ef73d30dda38ede8357d66593c72acd4f0eb9f7a1a9acfeb7de850c05b4",
                    "3cb920c113e8ce3ace35fc835e6ff83a6566c4c127ea67eebc0f5d25d2295ea2",
                ],
            ),
            (
                20,
                &[1, 10, 16],
                &[
                    "6e340b9cffb37a989ca544e6bb780a2c78901d3fb33738768511a30617afa01d",
                    "e7cf46a078fed4fafd0b5e3aff144802b853f8ae459a4f0c14add3314b7cc3a6",
                    "4a64a107f0cb32536e5bce6c98c393db21cca7f4ea187ba8c4dca8b51d4ea80a",
                    "9576f4ade6e9bc3a6458b506ce3e4e890df29cb14cb5d3d887672aef55647a2b",
                    "cd9c77062a338e63a63ca623db438cb8676f15466641079ee61ec2dda98de796",
                    "96d56447466674521007145ed72f8757517c72f7737dc4a0dcd3ecb996968971",
                    "29590a14c1b09384b94a2c0e94bf821ca75b62eacebc47893397ca88e3bbcbd7",
                    "e799acb98a071c4884707e4bc8c093ba22571c8d84cc0223ab0c2c9327313a5b",
                ],
                &[
                    "37968ef73d30dda38ede8357d66593c72acd4f0eb9f7a1a9acfeb7de850c05b4",
                    "21326d8aebeb6ef7bc02f40bdf778a02ba1c836b257f946ae21cab2a6f95fa18",
                ],
            ),
            (
                15,
                &[1, 10, 5],
                &[
                    "6e340b9cffb37a989ca544e6bb780a2c78901d3fb33738768511a30617afa01d",
                    "e52d9c508c502347344d8c07ad91cbd6068afc75ff6292f062a09ca381c89e71",
                    "e7cf46a078fed4fafd0b5e3aff144802b853f8ae459a4f0c14add3314b7cc3a6",
                    "9576f4ade6e9bc3a6458b506ce3e4e890df29cb14cb5d3d887672aef55647a2b",
                    "34028bbc87000c39476cdc60cf80ca32d579b3a0e2d3f80e0ad8c3739a01aa91",
                    "cd9c77062a338e63a63ca623db438cb8676f15466641079ee61ec2dda98de796",
                ],
                &[
                    "e4676ba63c94588bcb4083e5474063b633aa631897ddaabde7a4da45936890cb",
                    "cae921bbf649d4dd84c252c55c540e2e30c6c00cb089d9704bd613ecea308643",
                    "55d0a0ef8f5c25a9da266b36c0c5f4b31008ece82df2512c8966bddcc27a66a0",
                    "4d7b3ef7300acf70c892d8327db8272f54434adbc61a4e130a563cb59a0d0f47",
                ],
            ),
            (
                15,
                &[0, 1, 10, 5],
                &[
                    "e52d9c508c502347344d8c07ad91cbd6068afc75ff6292f062a09ca381c89e71",
                    "e7cf46a078fed4fafd0b5e3aff144802b853f8ae459a4f0c14add3314b7cc3a6",
                    "9576f4ade6e9bc3a6458b506ce3e4e890df29cb14cb5d3d887672aef55647a2b",
                    "34028bbc87000c39476cdc60cf80ca32d579b3a0e2d3f80e0ad8c3739a01aa91",
                    "cd9c77062a338e63a63ca623db438cb8676f15466641079ee61ec2dda98de796",
                ],
                &[
                    "352d0d5e172316e73b6d0d40605ad411c79b7e7c1ed0b4529c565f08057bc4a8",
                    "cae921bbf649d4dd84c252c55c540e2e30c6c00cb089d9704bd613ecea308643",
                    "55d0a0ef8f5c25a9da266b36c0c5f4b31008ece82df2512c8966bddcc27a66a0",
                    "4d7b3ef7300acf70c892d8327db8272f54434adbc61a4e130a563cb59a0d0f47",
                ],
            ),
            (
                15,
                &[0, 1, 5, 14],
                &[
                    "e52d9c508c502347344d8c07ad91cbd6068afc75ff6292f062a09ca381c89e71",
                    "9576f4ade6e9bc3a6458b506ce3e4e890df29cb14cb5d3d887672aef55647a2b",
                    "34028bbc87000c39476cdc60cf80ca32d579b3a0e2d3f80e0ad8c3739a01aa91",
                ],
                &[
                    "352d0d5e172316e73b6d0d40605ad411c79b7e7c1ed0b4529c565f08057bc4a8",
                    "9c053db406c1a077112189469a3aca0573d3481bef09fa3d2eda3304d7d44be8",
                    "55d0a0ef8f5c25a9da266b36c0c5f4b31008ece82df2512c8966bddcc27a66a0",
                    "0000000000000000000000000000000000000000000000000000000000000000",
                ],
            ),
            (
                15,
                &[1, 6, 5, 3],
                &[
                    "6e340b9cffb37a989ca544e6bb780a2c78901d3fb33738768511a30617afa01d",
                    "dbc1b4c900ffe48d575b5da5c638040125f65db0fe3e24494b76ea986457d986",
                    "e52d9c508c502347344d8c07ad91cbd6068afc75ff6292f062a09ca381c89e71",
                    "ca358758f6d27e6cf45272937977a748fd88391db679ceda7dc7bf1f005ee879",
                ],
                &[
                    "d6ab1f11dd0ceee1862aa84b5e4d2c7520a8651fa2652529e8c49cc2b43b4476",
                    "9c053db406c1a077112189469a3aca0573d3481bef09fa3d2eda3304d7d44be8",
                    "55d0a0ef8f5c25a9da266b36c0c5f4b31008ece82df2512c8966bddcc27a66a0",
                    "4d7b3ef7300acf70c892d8327db8272f54434adbc61a4e130a563cb59a0d0f47",
                ],
            ),
            (
                100,
                &[0, 1, 2, 4, 5, 9],
                &[
                    "084fed08b978af4d7d196a7446a86b58009e636b611db16211b65a9aadff29c5",
                    "beead77994cf573341ec17b58bbf7eb34d2711c993c1d976b128b3188dc1829a",
                    "34028bbc87000c39476cdc60cf80ca32d579b3a0e2d3f80e0ad8c3739a01aa91",
                    "c413035120e8c9b0ca3e40c93d06fe60a0d056866138300bb1f1dd172b4923c3",
                    "e799acb98a071c4884707e4bc8c093ba22571c8d84cc0223ab0c2c9327313a5b",
                    "a9597b23de170cbd52de7b993e5fa70b89536485d7c3e0309245bffdf13290ad",
                    "e2a793580a9b6c9dff9d7f333f68ed708e9aa6232d2a1dc1e921be09949450c9",
                ],
                &[
                    "2bd42a5f0ea1798ba955bab6f3ef2e920c8cf7dc9fd205e73c73bd54af706e2a",
                    "0a2c57a002817e70a57e44d88ce570c3b197bd54047d5883b469c0ba0df6257e",
                    "33436f0f467c317f77eb7bf06dd182e90fd41ad27d34d09923866d89f41c4c27",
                ],
            ),
            (
                100,
                &[38],
                &[
                    "265fda17a34611b1533d8a281ff680dc5791b0ce0a11c25b35e11c8e75685509",
                    "7c804d37a0128caccf89b63d53248b708d4e6702dbdd90b01cdf8bf2be45d0f8",
                    "b743944ca9a4e59a94fd2f32adc6d40f800a012098d7d96aab47cd3883ee7810",
                    "94b8dc9cecafe156b80e4e64414cf4204858f56713776c525c38fb14c2c5e622",
                    "8ec4ba1ba4d169b8a1e5261408d9799185d984206b1d8779e4a5c1e431023fc1",
                    "c20eb2e3805095a3a63d869af5fde12237ba512104438ad914b1c0e2a53743a2",
                ],
                &[
                    "2a722b6de15cfb2771f91613ab098bdb9b7f9731ac05992aba76d02aecff591e",
                    "0a2c57a002817e70a57e44d88ce570c3b197bd54047d5883b469c0ba0df6257e",
                    "33436f0f467c317f77eb7bf06dd182e90fd41ad27d34d09923866d89f41c4c27",
                ],
            ),
            (
                12,
                &[0, 4, 5, 6, 7, 8],
                &[
                    "4bf5122f344554c53bde2ebb8cd2b7e3d1600ad631c385a5d7cce23c7785459a",
                    "2b4c342f5433ebe591a1da77e013d1b72475562d48578dca8b84bac6651c3cb9",
                    "9576f4ade6e9bc3a6458b506ce3e4e890df29cb14cb5d3d887672aef55647a2b",
                    "c413035120e8c9b0ca3e40c93d06fe60a0d056866138300bb1f1dd172b4923c3",
                ],
                &[
                    "2b77298feac78ab51bc5079099a074c6d789bd350442f5079fcba2b3402694e5",
                    "84915b5adf9243dd83d67bb7d25b7a0c595ea1c37b97412e21e480c1a46f93bf",
                ],
            ),
            (
                8,
                &[0, 1, 2, 3, 4, 5, 6, 7],
                &[],
                &["0000000000000000000000000000000000000000000000000000000000000000"],
            ),
            (
                8,
                &[0, 1, 2, 3],
                &["29590a14c1b09384b94a2c0e94bf821ca75b62eacebc47893397ca88e3bbcbd7"],
                &["29590a14c1b09384b94a2c0e94bf821ca75b62eacebc47893397ca88e3bbcbd7"],
            ),
            (
                8,
                &[0, 2, 4, 6],
                &[
                    "4bf5122f344554c53bde2ebb8cd2b7e3d1600ad631c385a5d7cce23c7785459a",
                    "084fed08b978af4d7d196a7446a86b58009e636b611db16211b65a9aadff29c5",
                    "e77b9a9ae9e30b0dbdb6f510a264ef9de781501d7b6b92ae89eb059c5ab743db",
                    "ca358758f6d27e6cf45272937977a748fd88391db679ceda7dc7bf1f005ee879",
                ],
                &["54128834807e7f8763ff00fef2e7aea740c1d19977f95ee138ee6eecd0b9c702"],
            ),
        ];

        for &(leaf_count, targets, expected_proof_hexes, expected_root_hexes) in deletion_cases {
            let leaves: Vec<super::Hash> = (0..leaf_count).map(sha256_u8).collect();
            let mut sorted_targets: Vec<u64> = targets.to_vec();
            sorted_targets.sort_unstable();
            let sorted_del_hashes: Vec<super::Hash> = sorted_targets
                .iter()
                .map(|&pos| leaves[usize::try_from(pos).unwrap()])
                .collect();
            let expected_proof_hashes: Vec<super::Hash> = expected_proof_hexes
                .iter()
                .copied()
                .map(hex_to_hash)
                .collect();
            let expected_roots: Vec<Option<super::Hash>> = expected_root_hexes
                .iter()
                .copied()
                .map(parse_opt_root)
                .collect();

            let mut forest = super::Forest::new();
            forest.add(&leaves).unwrap();
            let mem_proof = forest.prove(&sorted_targets).unwrap();
            assert_eq!(mem_proof.hashes(), expected_proof_hashes.as_slice());

            let mut stump = super::Stump::new();
            stump.add(&leaves).unwrap();
            stump.delete(&sorted_del_hashes, &mem_proof).unwrap();
            assert_eq!(stump.roots(), expected_roots.as_slice());

            forest.delete(&sorted_targets).unwrap();
            assert_eq!(forest.stump(), stump);

            let mut gf = open_sim_grid_forest(
                crate::storage::test_support::SimDisk::new(),
                256,
                small_grid_config(),
            );
            gf.apply_block(0, &leaves, &[]).unwrap();
            let grid_proof = gf.prove(&sorted_targets).unwrap();
            assert_eq!(grid_proof, mem_proof);
            gf.apply_block(1, &[], &sorted_targets).unwrap();
            assert_eq!(gf.stump().unwrap(), stump);
            gf.checkpoint().unwrap();
            verify_zero_block_leaks_and_scrub(&gf);
        }
    }

    fn test_p2wpkh(tag: u32) -> Vec<u8> {
        let mut script = vec![0x00, 0x14];
        script.extend_from_slice(&[0xab; 16]);
        script.extend_from_slice(&tag.to_le_bytes());
        script
    }

    fn make_simple_coinbase_block(
        height: u32,
        prev: bitcoin_hashes::sha256d::Hash,
        outputs: Vec<crate::transaction::TxOut>,
        rest: Vec<crate::transaction::Transaction>,
    ) -> crate::block::Block {
        let coinbase = crate::transaction::Transaction::new(
            1,
            vec![crate::transaction::TxIn {
                previous_output: crate::transaction::OutPoint {
                    txid: bitcoin_hashes::sha256d::Hash::from_byte_array([0u8; 32]),
                    vout: u32::MAX,
                },
                script_sig: height.to_le_bytes().to_vec(),
                sequence: u32::MAX,
                witness: crate::transaction::Witness::default(),
            }],
            outputs,
            height,
        )
        .unwrap();
        let txids = std::iter::once(coinbase.txid().to_byte_array())
            .chain(rest.iter().map(|tx| tx.txid().to_byte_array()))
            .collect();
        let header = crate::block::BlockHeader {
            version: 4,
            prev,
            merkle_root: crate::merkle::root(txids).hash,
            time: 1_700_000_000 + height,
            bits: 0x207f_ffff,
            nonce: height,
        };
        crate::block::Block {
            header,
            transactions: Some(crate::block::Transactions {
                first: coinbase,
                rest,
            }),
        }
    }

    fn count_committed_undo_blocks(
        gf: &super::GridForest<crate::storage::test_support::SharedSimStorage>,
    ) -> usize {
        let oldest = super::undo_oldest_height(
            gf.committed_manifest.tip_height(),
            gf.committed_manifest.undo_ptrs.len(),
        )
        .unwrap();
        let mut ptrs = Vec::new();
        for (idx, &ptr) in gf.committed_manifest.undo_ptrs.iter().enumerate() {
            let h = u32::try_from(oldest + idx as u64).unwrap();
            super::collect_undo_node_pointers(gf.grid(), ptr, h, &mut ptrs).unwrap();
        }
        ptrs.len()
    }

    #[test]
    fn grid_forest_bounded_undo_frees_grid_blocks_below_bound() {
        let capacity = 1024;
        let disk = crate::storage::test_support::SimDisk::new();
        let mut gf = open_sim_grid_forest(disk, capacity, super::GridForestConfig::DEFAULT);
        let mut block_hashes: Vec<bitcoin_hashes::sha256d::Hash> = Vec::new();
        let mut historical_stumps: Vec<super::Stump> = Vec::new();
        let mut prev = bitcoin_hashes::sha256d::Hash::from_byte_array([0x01; 32]);

        let mut b1_outputs = Vec::with_capacity(2048);
        for i in 0u32..2048 {
            b1_outputs.push(crate::transaction::TxOut {
                value: 10_000 + i64::from(i),
                script_pubkey: test_p2wpkh(i),
            });
        }
        let b1 = make_simple_coinbase_block(1, prev, b1_outputs, Vec::new());
        let h1 = b1.header.hash();
        let u1 = crate::undo::encode_undo(h1, &[], &[]);
        let b1_cb_txid = b1.transactions.as_ref().unwrap().first.txid();

        assert_eq!(
            gf.add_block(std::num::NonZeroU32::new(2).unwrap(), &b1, &u1, |_| None),
            Err(super::GridForestError::HeightMismatch {
                expected: 1,
                got: 2,
            })
        );
        assert_eq!(gf.tip_height(), None);

        let bp1 = gf
            .add_block(std::num::NonZeroU32::new(1).unwrap(), &b1, &u1, |_| None)
            .unwrap();
        assert!(bp1.targets().is_empty());
        block_hashes.push(h1);
        historical_stumps.push(gf.stump().unwrap());
        prev = h1;

        let mut spend_inputs = Vec::with_capacity(1024);
        let mut spent_undo: crate::undo::UndoCoins = Vec::with_capacity(1024);
        for i in 0u32..1024 {
            let vout = i * 2;
            let op = crate::transaction::NonNullOutPoint::from_txid_vout(b1_cb_txid, vout);
            spend_inputs.push(crate::transaction::TxIn {
                previous_output: op.outpoint(),
                script_sig: Vec::new(),
                sequence: u32::MAX,
                witness: crate::transaction::Witness::default(),
            });
            let coin = crate::utxo_forest::ForestCoin::new(
                crate::transaction::Amount::from_satoshis(10_000 + i64::from(vout)).unwrap(),
                crate::transaction::SpendableScript::new(test_p2wpkh(vout)).unwrap(),
                std::num::NonZeroU32::new(1).unwrap(),
                true,
                crate::utxo_forest::OutNum::new(u64::from(vout)).unwrap(),
            );
            spent_undo.push((op, coin));
        }
        let spend_tx = crate::transaction::Transaction::new(
            2,
            spend_inputs,
            vec![crate::transaction::TxOut {
                value: 1_000,
                script_pubkey: vec![crate::script::OP_RETURN],
            }],
            2,
        )
        .unwrap();
        let b2 = make_simple_coinbase_block(
            2,
            prev,
            vec![crate::transaction::TxOut {
                value: 0,
                script_pubkey: vec![crate::script::OP_RETURN],
            }],
            vec![spend_tx],
        );
        let h2 = b2.header.hash();
        let u2 = crate::undo::encode_undo(h2, &spent_undo, &[]);

        assert_eq!(
            gf.add_block(std::num::NonZeroU32::new(2).unwrap(), &b2, &u2, |_| None),
            Err(super::GridForestError::BlockUpdate(
                crate::utreexo_forest::BlockUpdateError::MissingBlockHash(
                    std::num::NonZeroU32::new(1).unwrap()
                )
            ))
        );
        assert!(matches!(
            gf.add_block(std::num::NonZeroU32::new(2).unwrap(), &b2, &u2, |_| {
                Some(bitcoin_hashes::sha256d::Hash::from_byte_array([0xee; 32]))
            }),
            Err(super::GridForestError::MissingLeaf(_))
        ));
        assert_eq!(gf.tip_height(), Some(1));

        let bp2 = gf
            .add_block(std::num::NonZeroU32::new(2).unwrap(), &b2, &u2, |h| {
                block_hashes.get(h.get() as usize - 1).copied()
            })
            .unwrap();
        assert_eq!(bp2.targets().len(), 1024);
        assert_eq!(
            bp2.verify(
                &historical_stumps[0],
                &spent_undo
                    .iter()
                    .map(|(op, coin)| {
                        crate::utreexo_forest::utreexo_leaf_hash(
                            h1,
                            *op,
                            coin.height(),
                            coin.is_coinbase(),
                            coin.value(),
                            coin.script_pubkey().as_slice(),
                        )
                    })
                    .collect::<Vec<_>>()
            ),
            Ok(())
        );
        let undo2 = gf.read_undo(2).unwrap().unwrap();
        assert!(super::encode_forest_undo(&undo2).unwrap().len() > super::UNDO_BLOB_INLINE_MAX);
        block_hashes.push(h2);
        historical_stumps.push(gf.stump().unwrap());
        prev = h2;
        gf.checkpoint().unwrap();
        let h2_undo_blocks = count_committed_undo_blocks(&gf) - 1;
        assert!(h2_undo_blocks >= 3);

        for height in 3u32..=(super::UNDO_HISTORY_MAX as u32) {
            let block = make_simple_coinbase_block(
                height,
                prev,
                vec![crate::transaction::TxOut {
                    value: 0,
                    script_pubkey: vec![crate::script::OP_RETURN],
                }],
                Vec::new(),
            );
            let bh = block.header.hash();
            let raw_undo = crate::undo::encode_undo(bh, &[], &[]);
            let bp = gf
                .add_block(
                    std::num::NonZeroU32::new(height).unwrap(),
                    &block,
                    &raw_undo,
                    |h| block_hashes.get(h.get() as usize - 1).copied(),
                )
                .unwrap();
            assert!(bp.targets().is_empty());
            block_hashes.push(bh);
            historical_stumps.push(gf.stump().unwrap());
            prev = bh;
        }
        gf.checkpoint().unwrap();
        verify_zero_block_leaks_and_scrub(&gf);
        assert_eq!(gf.undo_count(), super::UNDO_HISTORY_MAX as u64);
        assert!(gf.read_undo(1).unwrap().is_some());
        assert!(gf.read_undo(2).unwrap().is_some());
        let allocated_at_bound = gf.grid().free_set().allocated_count();
        let undo_blocks_at_bound = count_committed_undo_blocks(&gf);
        assert_eq!(
            undo_blocks_at_bound,
            super::UNDO_HISTORY_MAX - 1 + h2_undo_blocks
        );

        let block_289 = make_simple_coinbase_block(
            super::UNDO_HISTORY_MAX as u32 + 1,
            prev,
            vec![crate::transaction::TxOut {
                value: 0,
                script_pubkey: vec![crate::script::OP_RETURN],
            }],
            Vec::new(),
        );
        let h289 = block_289.header.hash();
        let u289 = crate::undo::encode_undo(h289, &[], &[]);
        gf.add_block(
            std::num::NonZeroU32::new(super::UNDO_HISTORY_MAX as u32 + 1).unwrap(),
            &block_289,
            &u289,
            |_| None,
        )
        .unwrap();
        block_hashes.push(h289);
        historical_stumps.push(gf.stump().unwrap());
        prev = h289;
        gf.checkpoint().unwrap();
        verify_zero_block_leaks_and_scrub(&gf);
        assert_eq!(gf.undo_count(), super::UNDO_HISTORY_MAX as u64);
        assert_eq!(gf.read_undo(1).unwrap(), None);
        assert!(gf.read_undo(2).unwrap().is_some());
        assert_eq!(gf.grid().free_set().allocated_count(), allocated_at_bound);
        assert_eq!(count_committed_undo_blocks(&gf), undo_blocks_at_bound);

        let block_290 = make_simple_coinbase_block(
            super::UNDO_HISTORY_MAX as u32 + 2,
            prev,
            vec![crate::transaction::TxOut {
                value: 0,
                script_pubkey: vec![crate::script::OP_RETURN],
            }],
            Vec::new(),
        );
        let h290 = block_290.header.hash();
        let u290 = crate::undo::encode_undo(h290, &[], &[]);
        gf.add_block(
            std::num::NonZeroU32::new(super::UNDO_HISTORY_MAX as u32 + 2).unwrap(),
            &block_290,
            &u290,
            |_| None,
        )
        .unwrap();
        block_hashes.push(h290);
        historical_stumps.push(gf.stump().unwrap());
        prev = h290;
        gf.checkpoint().unwrap();
        verify_zero_block_leaks_and_scrub(&gf);
        assert_eq!(gf.undo_count(), super::UNDO_HISTORY_MAX as u64);
        assert_eq!(gf.read_undo(2).unwrap(), None);
        assert!(gf.read_undo(3).unwrap().is_some());
        assert_eq!(count_committed_undo_blocks(&gf), super::UNDO_HISTORY_MAX);
        assert_eq!(
            gf.grid().free_set().allocated_count(),
            allocated_at_bound - (h2_undo_blocks - 1) as u64
        );
        let steady_allocated = gf.grid().free_set().allocated_count();

        for height in (super::UNDO_HISTORY_MAX as u32 + 3)..=(super::UNDO_HISTORY_MAX as u32 + 32) {
            let block = make_simple_coinbase_block(
                height,
                prev,
                vec![crate::transaction::TxOut {
                    value: 0,
                    script_pubkey: vec![crate::script::OP_RETURN],
                }],
                Vec::new(),
            );
            let bh = block.header.hash();
            let raw_undo = crate::undo::encode_undo(bh, &[], &[]);
            gf.add_block(
                std::num::NonZeroU32::new(height).unwrap(),
                &block,
                &raw_undo,
                |_| None,
            )
            .unwrap();
            block_hashes.push(bh);
            historical_stumps.push(gf.stump().unwrap());
            prev = bh;
            if height % 5 == 0 {
                gf.checkpoint().unwrap();
                verify_zero_block_leaks_and_scrub(&gf);
                assert_eq!(gf.undo_count(), super::UNDO_HISTORY_MAX as u64);
                assert_eq!(count_committed_undo_blocks(&gf), super::UNDO_HISTORY_MAX);
                assert_eq!(gf.grid().free_set().allocated_count(), steady_allocated);
            }
        }
        gf.checkpoint().unwrap();
        verify_zero_block_leaks_and_scrub(&gf);
        assert_eq!(gf.grid().free_set().allocated_count(), steady_allocated);
        assert_eq!(count_committed_undo_blocks(&gf), super::UNDO_HISTORY_MAX);

        let tip_before_unbatched = gf.tip_height().unwrap();
        for offset in 1u32..=(super::UNDO_HISTORY_MAX as u32 + 12) {
            let height = tip_before_unbatched + offset;
            let block = make_simple_coinbase_block(
                height,
                prev,
                vec![crate::transaction::TxOut {
                    value: 0,
                    script_pubkey: vec![crate::script::OP_RETURN],
                }],
                Vec::new(),
            );
            let bh = block.header.hash();
            let raw_undo = crate::undo::encode_undo(bh, &[], &[]);
            gf.add_block(
                std::num::NonZeroU32::new(height).unwrap(),
                &block,
                &raw_undo,
                |_| None,
            )
            .unwrap();
            block_hashes.push(bh);
            historical_stumps.push(gf.stump().unwrap());
            prev = bh;
        }
        assert_eq!(gf.undo_count(), super::UNDO_HISTORY_MAX as u64);
        gf.checkpoint().unwrap();
        verify_zero_block_leaks_and_scrub(&gf);
        assert_eq!(count_committed_undo_blocks(&gf), super::UNDO_HISTORY_MAX);
        assert_eq!(gf.grid().free_set().allocated_count(), steady_allocated);

        let rebooted = gf.grid().storage().disk().reboot();
        let mut gf = open_sim_grid_forest(rebooted, capacity, super::GridForestConfig::DEFAULT);
        let tip = gf.tip_height().unwrap();
        let oldest_retained = tip + 1 - super::UNDO_HISTORY_MAX as u32;
        assert_eq!(gf.read_undo(oldest_retained - 1).unwrap(), None);
        assert!(gf.read_undo(oldest_retained).unwrap().is_some());
        assert!(gf.read_undo(tip).unwrap().is_some());

        for expected_rolled in (oldest_retained..=tip).rev() {
            assert_eq!(gf.rollback_block(), Ok(expected_rolled));
            assert_eq!(gf.tip_height(), Some(expected_rolled - 1));
            assert_eq!(
                gf.stump().unwrap(),
                historical_stumps[(expected_rolled - 2) as usize]
            );
        }
        assert_eq!(gf.undo_count(), 0);
        assert_eq!(
            gf.rollback_block(),
            Err(super::GridForestError::NoBlockToRollback)
        );
        gf.checkpoint().unwrap();
        verify_zero_block_leaks_and_scrub(&gf);
        assert_eq!(count_committed_undo_blocks(&gf), 0);
    }

    #[test]
    fn grid_forest_crash_at_each_write_step_preserves_undo_back_to_bound() {
        let config = super::GridForestConfig::DEFAULT;
        let capacity = 1024;
        let disk = crate::storage::test_support::SimDisk::new();
        let mut gf = open_sim_grid_forest(disk, capacity, config);
        let mut block_hashes: Vec<bitcoin_hashes::sha256d::Hash> = Vec::new();
        let mut stumps_by_height: Vec<super::Stump> = vec![super::Stump::new()];
        let mut prev = bitcoin_hashes::sha256d::Hash::from_byte_array([0x07; 32]);

        for height in 1u32..=(super::UNDO_HISTORY_MAX as u32) {
            let block = make_simple_coinbase_block(
                height,
                prev,
                vec![crate::transaction::TxOut {
                    value: 5_000_000_000,
                    script_pubkey: test_p2wpkh(height),
                }],
                Vec::new(),
            );
            let bh = block.header.hash();
            let raw_undo = crate::undo::encode_undo(bh, &[], &[]);
            gf.add_block(
                std::num::NonZeroU32::new(height).unwrap(),
                &block,
                &raw_undo,
                |h| block_hashes.get(h.get() as usize - 1).copied(),
            )
            .unwrap();
            block_hashes.push(bh);
            stumps_by_height.push(gf.stump().unwrap());
            prev = bh;
        }
        gf.checkpoint().unwrap();
        verify_zero_block_leaks_and_scrub(&gf);

        let before_disk = gf.grid().storage().disk().reboot();
        let before_tip = super::UNDO_HISTORY_MAX as u32;
        for height in (before_tip + 1)..=(before_tip + 4) {
            let block = make_simple_coinbase_block(
                height,
                prev,
                vec![crate::transaction::TxOut {
                    value: 5_000_000_000,
                    script_pubkey: test_p2wpkh(height),
                }],
                Vec::new(),
            );
            let bh = block.header.hash();
            let raw_undo = crate::undo::encode_undo(bh, &[], &[]);
            gf.add_block(
                std::num::NonZeroU32::new(height).unwrap(),
                &block,
                &raw_undo,
                |h| block_hashes.get(h.get() as usize - 1).copied(),
            )
            .unwrap();
            block_hashes.push(bh);
            stumps_by_height.push(gf.stump().unwrap());
            prev = bh;
        }
        let after_tip = before_tip + 4;

        gf.grid().storage().disk().clear_trace();
        gf.checkpoint().unwrap();
        let ops = gf.grid().storage().disk().ops().to_vec();
        assert!(!ops.is_empty());

        let mut saw_before = false;
        let mut saw_after = false;
        let mut verified_full_unwind_before = false;
        let mut verified_full_unwind_after = false;

        let mut check_recovered = |crashed_disk: crate::storage::test_support::SimDisk,
                                   full_check: bool| {
            let mut recovered = open_sim_grid_forest(crashed_disk, capacity, config);
            let tip = recovered.tip_height().unwrap();
            let is_before = if tip == before_tip {
                saw_before = true;
                true
            } else {
                assert_eq!(tip, after_tip);
                saw_after = true;
                false
            };
            assert_eq!(recovered.stump().unwrap(), stumps_by_height[tip as usize]);
            assert_eq!(recovered.undo_count(), super::UNDO_HISTORY_MAX as u64);

            if full_check {
                verify_zero_block_leaks_and_scrub(&recovered);
                let do_unwind = (is_before && !verified_full_unwind_before)
                    || (!is_before && !verified_full_unwind_after);
                if do_unwind {
                    let oldest_retained = tip + 1 - super::UNDO_HISTORY_MAX as u32;
                    for expected_rolled in (oldest_retained..=tip).rev() {
                        assert_eq!(recovered.rollback_block(), Ok(expected_rolled));
                        assert_eq!(
                            recovered.stump().unwrap(),
                            stumps_by_height[(expected_rolled - 1) as usize]
                        );
                    }
                    assert_eq!(
                        recovered.rollback_block(),
                        Err(super::GridForestError::NoBlockToRollback)
                    );
                    if is_before {
                        verified_full_unwind_before = true;
                    } else {
                        verified_full_unwind_after = true;
                    }
                }
            }
        };

        for (op_index, op) in ops.iter().enumerate() {
            let crashed = crate::storage::test_support::SimDisk::apply_recorded_prefix(
                &before_disk,
                &ops,
                op_index,
                None,
            );
            let is_sync_or_last =
                matches!(op, crate::storage::test_support::RecordedOp::Sync { .. })
                    || op_index + 1 == ops.len();
            check_recovered(crashed, is_sync_or_last);

            if matches!(op, crate::storage::test_support::RecordedOp::Write { .. }) {
                for torn_limit in [1usize, crate::storage::SECTOR_SIZE - 1] {
                    let torn = crate::storage::test_support::SimDisk::apply_recorded_prefix(
                        &before_disk,
                        &ops,
                        op_index,
                        Some(torn_limit),
                    );
                    check_recovered(torn, false);
                }
            }
        }
        assert!(saw_before);
        assert!(saw_after);
        assert!(verified_full_unwind_before);
        assert!(verified_full_unwind_after);
    }

    #[test]
    fn grid_forest_add_block_rejects_corrupt_lsm_mapping() {
        let disk = crate::storage::test_support::SimDisk::new();
        let mut gf = open_sim_grid_forest(disk, 256, small_grid_config());
        let prev = bitcoin_hashes::sha256d::Hash::from_byte_array([0x05; 32]);

        let b1 = make_simple_coinbase_block(
            1,
            prev,
            vec![
                crate::transaction::TxOut {
                    value: 10_000,
                    script_pubkey: test_p2wpkh(1),
                },
                crate::transaction::TxOut {
                    value: 20_000,
                    script_pubkey: test_p2wpkh(2),
                },
            ],
            Vec::new(),
        );
        let h1 = b1.header.hash();
        let u1 = crate::undo::encode_undo(h1, &[], &[]);
        gf.add_block(std::num::NonZeroU32::new(1).unwrap(), &b1, &u1, |_| None)
            .unwrap();
        let cb_txid = b1.transactions.as_ref().unwrap().first.txid();

        let op0 = crate::transaction::NonNullOutPoint::from_txid_vout(cb_txid, 0);
        let op1 = crate::transaction::NonNullOutPoint::from_txid_vout(cb_txid, 1);
        let coin0 = crate::utxo_forest::ForestCoin::new(
            crate::transaction::Amount::from_satoshis(10_000).unwrap(),
            crate::transaction::SpendableScript::new(test_p2wpkh(1)).unwrap(),
            std::num::NonZeroU32::new(1).unwrap(),
            true,
            crate::utxo_forest::OutNum::new(0).unwrap(),
        );
        let coin1 = crate::utxo_forest::ForestCoin::new(
            crate::transaction::Amount::from_satoshis(20_000).unwrap(),
            crate::transaction::SpendableScript::new(test_p2wpkh(2)).unwrap(),
            std::num::NonZeroU32::new(1).unwrap(),
            true,
            crate::utxo_forest::OutNum::new(1).unwrap(),
        );
        let leaf0 = crate::utreexo_forest::utreexo_leaf_hash(
            h1,
            op0,
            coin0.height(),
            true,
            coin0.value(),
            coin0.script_pubkey().as_slice(),
        );
        let leaf1 = crate::utreexo_forest::utreexo_leaf_hash(
            h1,
            op1,
            coin1.height(),
            true,
            coin1.value(),
            coin1.script_pubkey().as_slice(),
        );
        let spend_tx = crate::transaction::Transaction::new(
            2,
            vec![
                crate::transaction::TxIn {
                    previous_output: op0.outpoint(),
                    script_sig: Vec::new(),
                    sequence: u32::MAX,
                    witness: crate::transaction::Witness::default(),
                },
                crate::transaction::TxIn {
                    previous_output: op1.outpoint(),
                    script_sig: Vec::new(),
                    sequence: u32::MAX,
                    witness: crate::transaction::Witness::default(),
                },
            ],
            vec![crate::transaction::TxOut {
                value: 1_000,
                script_pubkey: vec![crate::script::OP_RETURN],
            }],
            2,
        )
        .unwrap();
        let b2 = make_simple_coinbase_block(
            2,
            h1,
            vec![crate::transaction::TxOut {
                value: 0,
                script_pubkey: vec![crate::script::OP_RETURN],
            }],
            vec![spend_tx],
        );
        let h2 = b2.header.hash();
        let u2 = crate::undo::encode_undo(h2, &[(op0, coin0), (op1, coin1)], &[]);
        let before_stump = gf.stump().unwrap();

        let stable_pos1 = super::coord_to_stable_pos(0, 1);
        gf.dirty_leaves.insert(leaf0, Some(stable_pos1));
        assert_eq!(
            gf.add_block(std::num::NonZeroU32::new(2).unwrap(), &b2, &u2, |_| Some(
                h1
            )),
            Err(super::GridForestError::Corrupt(
                super::GridForestCorruptReason::InvariantViolation
            ))
        );
        assert_eq!(gf.tip_height(), Some(1));
        assert_eq!(gf.stump().unwrap(), before_stump);

        let stable_pos_parent = super::coord_to_stable_pos(1, 0);
        gf.dirty_leaves.insert(leaf0, Some(stable_pos_parent));
        gf.dirty_leaves.insert(leaf1, Some(stable_pos1));
        assert_eq!(
            gf.add_block(std::num::NonZeroU32::new(2).unwrap(), &b2, &u2, |_| Some(
                h1
            )),
            Err(super::GridForestError::Corrupt(
                super::GridForestCorruptReason::InvariantViolation
            ))
        );
        assert_eq!(gf.tip_height(), Some(1));
        assert_eq!(gf.stump().unwrap(), before_stump);
    }

    #[test]
    fn grid_forest_v2_manifest_decodes_and_upgrades_to_v3_with_filters() {
        let config = super::GridForestConfig {
            slots_per_chunk: 8,
            ptr_fanout: 4,
            lsm_entries_per_block: 4,
            lsm_index_fanout: 4,
            lsm_l0_entries_max: 4,
        };
        let disk = crate::storage::test_support::SimDisk::new();
        let mut gf = open_sim_grid_forest(disk, 512, config);
        let mut tracked_leaves = Vec::new();
        for h in 0u32..4 {
            let batch: Vec<super::Hash> = (0u64..3)
                .map(|i| leaf_hash(u64::from(h) * 10 + i + 1))
                .collect();
            tracked_leaves.extend_from_slice(&batch);
            gf.apply_block(h, &batch, &[]).unwrap();
            gf.checkpoint().unwrap();
        }
        let expected_positions: Vec<Option<u64>> = tracked_leaves
            .iter()
            .map(|&leaf| gf.leaf_position(leaf).unwrap())
            .collect();
        assert!(expected_positions.iter().all(Option::is_some));
        let expected_stump = gf.stump().unwrap();

        let committed = gf.committed_manifest.clone();
        let old_manifest_ptr = gf.committed_manifest_ptr.unwrap();
        let mut v2_bytes = Vec::new();
        v2_bytes.extend_from_slice(&super::GRID_MANIFEST_MAGIC);
        v2_bytes.extend_from_slice(&super::GRID_FOREST_FORMAT_VERSION_V2.to_le_bytes());
        v2_bytes.extend_from_slice(&(committed.config.slots_per_chunk as u32).to_le_bytes());
        v2_bytes.extend_from_slice(&(committed.config.ptr_fanout as u32).to_le_bytes());
        v2_bytes.extend_from_slice(&(committed.config.lsm_entries_per_block as u32).to_le_bytes());
        v2_bytes.extend_from_slice(&(committed.config.lsm_index_fanout as u32).to_le_bytes());
        v2_bytes.extend_from_slice(&(committed.config.lsm_l0_entries_max as u32).to_le_bytes());
        let (has_tip, tip_height, tip_hash) = match committed.tip {
            Some(tip) => (1u8, tip.height, tip.block_hash),
            None => (0u8, 0u32, [0u8; 32]),
        };
        v2_bytes.push(has_tip);
        v2_bytes.push(u8::try_from(committed.row_roots.len()).unwrap());
        v2_bytes.extend_from_slice(&[0u8; 2]);
        v2_bytes.extend_from_slice(&tip_height.to_le_bytes());
        v2_bytes.extend_from_slice(&(committed.undo_ptrs.len() as u32).to_le_bytes());
        v2_bytes.extend_from_slice(&committed.num_leaves.to_le_bytes());
        v2_bytes.extend_from_slice(&committed.live_leaves_count.to_le_bytes());
        v2_bytes.extend_from_slice(&tip_hash);
        for &ptr in &committed.undo_ptrs {
            super::encode_block_pointer(&mut v2_bytes, ptr);
        }
        for &ptr in &committed.row_roots {
            super::encode_block_pointer(&mut v2_bytes, ptr);
        }
        let mut old_filter_ptrs = Vec::new();
        for level in committed.lsm_levels {
            match level {
                None => v2_bytes.push(0),
                Some(meta) => {
                    v2_bytes.push(1);
                    super::encode_block_pointer(&mut v2_bytes, meta.root);
                    v2_bytes.push(meta.tree_height);
                    v2_bytes.extend_from_slice(&meta.entry_count.to_le_bytes());
                    v2_bytes.extend_from_slice(&meta.min_key);
                    v2_bytes.extend_from_slice(&meta.max_key);
                    if let Some(filter_ref) = meta.filter {
                        super::collect_lsm_filter_pointers(
                            gf.grid(),
                            filter_ref,
                            &mut old_filter_ptrs,
                        )
                        .unwrap();
                    }
                }
            }
        }
        v2_bytes.push(0);

        let decoded_v2 = super::decode_manifest(&v2_bytes).unwrap();
        for meta in decoded_v2.lsm_levels.iter().flatten() {
            assert_eq!(meta.filter, None);
        }

        let mut grid = gf.into_grid();
        let v2_manifest_ptr = grid
            .write_block(crate::grid::UserBlockKind::Manifest, &v2_bytes)
            .unwrap();
        grid.release_block(old_manifest_ptr.address);
        for ptr in old_filter_ptrs {
            grid.release_block(ptr.address);
        }
        grid.checkpoint(Some(v2_manifest_ptr)).unwrap();

        let mut v2_gf = super::GridForest::open_with_config(grid, config).unwrap();
        assert!(v2_gf.committed_lsm_filters.iter().all(Option::is_none));
        assert_eq!(v2_gf.stump().unwrap(), expected_stump);
        for (&leaf, &expected_pos) in tracked_leaves.iter().zip(&expected_positions) {
            assert_eq!(v2_gf.leaf_position(leaf).unwrap(), expected_pos);
        }
        assert_eq!(v2_gf.leaf_position(leaf_hash(99_999)).unwrap(), None);
        verify_zero_block_leaks_and_scrub(&v2_gf);

        let extra_leaf = leaf_hash(500);
        v2_gf.apply_block(4, &[extra_leaf], &[]).unwrap();
        v2_gf.checkpoint().unwrap();
        verify_zero_block_leaks_and_scrub(&v2_gf);

        let new_manifest_ptr = v2_gf.committed_manifest_ptr.unwrap();
        let raw_manifest = v2_gf
            .grid()
            .read_block(new_manifest_ptr, crate::grid::UserBlockKind::Manifest)
            .unwrap();
        assert_eq!(
            &raw_manifest[4..8],
            &super::GRID_FOREST_FORMAT_VERSION.to_le_bytes()
        );
        assert!(v2_gf.committed_lsm_filters.iter().any(Option::is_some));
        assert!(
            v2_gf
                .committed_manifest
                .lsm_levels
                .iter()
                .flatten()
                .any(|meta| meta.filter.is_some())
        );

        let rebooted = v2_gf.storage().disk().reboot();
        let storage2 = crate::storage::test_support::SharedSimStorage::new(rebooted);
        let grid2 = crate::grid::Grid::open(storage2, TEST_GRID_FILE, 512).unwrap();
        let reopened = super::GridForest::open_with_config(grid2, config).unwrap();
        assert!(reopened.committed_lsm_filters.iter().any(Option::is_some));
        assert!(reopened.leaf_position(extra_leaf).unwrap().is_some());
        for &leaf in &tracked_leaves {
            assert!(reopened.leaf_position(leaf).unwrap().is_some());
        }
        verify_zero_block_leaks_and_scrub(&reopened);
    }

    #[test]
    fn grid_forest_filter_blocks_tracked_and_released_on_compaction() {
        let disk = crate::storage::test_support::SimDisk::new();
        let storage = crate::storage::test_support::SharedSimStorage::new(disk);
        let mut grid = crate::grid::Grid::open(storage, TEST_GRID_FILE, 512).unwrap();

        let small_keys: Vec<u64> = (1u64..=128).collect();
        let small_filter = crate::utxo_forest::BinaryFuse8::build(&small_keys).unwrap();
        let small_ref = super::write_lsm_filter(&mut grid, &small_filter).unwrap();
        let mut small_ptrs = Vec::new();
        super::collect_lsm_filter_pointers(&grid, small_ref, &mut small_ptrs).unwrap();
        assert_eq!(small_ptrs, vec![small_ref.root]);
        assert_eq!(
            super::read_lsm_filter(&grid, small_ref),
            Ok(super::LsmFilter::Single(small_filter))
        );

        let large_keys: Vec<u64> = (1u64..=70_000).collect();
        let large_filter = crate::utxo_forest::BinaryFuse8::build(&large_keys).unwrap();
        let large_ref = super::write_lsm_filter(&mut grid, &large_filter).unwrap();
        assert!(large_ref.encoded_len.bytes() > super::LSM_FILTER_INLINE_MAX);
        let mut large_ptrs = Vec::new();
        super::collect_lsm_filter_pointers(&grid, large_ref, &mut large_ptrs).unwrap();
        let expected_chunks = large_ref
            .encoded_len
            .bytes()
            .div_ceil(super::LSM_FILTER_CHUNK_MAX);
        assert!(expected_chunks >= 2);
        assert_eq!(large_ptrs.len(), 1 + expected_chunks);
        assert_eq!(
            super::read_lsm_filter(&grid, large_ref),
            Ok(super::LsmFilter::Single(large_filter))
        );

        let corrupt =
            super::GridForestError::Corrupt(super::GridForestCorruptReason::LsmFilterBlock);
        let mut swapped_ptrs = large_ptrs[1..].to_vec();
        swapped_ptrs.swap(0, 1);
        let swapped_root = grid
            .write_block(
                crate::grid::UserBlockKind::Filter,
                &super::encode_lsm_filter_root(
                    large_ref.encoded_len,
                    &super::LsmFilterRootBody::Indirect(swapped_ptrs),
                ),
            )
            .unwrap();
        let swapped_ref = super::LsmFilterRef {
            root: swapped_root,
            encoded_len: large_ref.encoded_len,
        };
        assert_eq!(super::read_lsm_filter(&grid, swapped_ref), Err(corrupt));

        let empty_len = super::LsmFilterLen::new(super::LSM_FILTER_ENCODED_MIN).unwrap();
        let empty_filter = [0u8; super::LSM_FILTER_ENCODED_MIN];
        let empty_root = super::encode_lsm_filter_root(
            empty_len,
            &super::LsmFilterRootBody::Inline(&empty_filter),
        );
        let empty_ref = super::LsmFilterRef {
            root: grid
                .write_block(crate::grid::UserBlockKind::Filter, &empty_root)
                .unwrap(),
            encoded_len: empty_len,
        };
        assert_eq!(super::read_lsm_filter(&grid, empty_ref), Err(corrupt));
        let mut bad_magic = empty_root.clone();
        bad_magic[0] ^= 1;
        assert_eq!(
            super::decode_lsm_filter_root(&bad_magic, empty_len),
            Err(corrupt)
        );
        let other_len = super::LsmFilterLen::new(super::LSM_FILTER_ENCODED_MIN + 4).unwrap();
        assert_eq!(
            super::decode_lsm_filter_root(&empty_root, other_len),
            Err(corrupt)
        );
        assert_eq!(
            super::LsmFilterLen::new(super::LSM_FILTER_ENCODED_MIN - 1),
            None
        );
        assert_eq!(
            super::LsmFilterLen::new(super::LSM_FILTER_ENCODED_MAX + 1),
            None
        );

        let config = super::GridForestConfig {
            slots_per_chunk: 8,
            ptr_fanout: 4,
            lsm_entries_per_block: 4,
            lsm_index_fanout: 4,
            lsm_l0_entries_max: 4,
        };
        let forest_disk = crate::storage::test_support::SimDisk::new();
        let mut gf = open_sim_grid_forest(forest_disk, 512, config);
        let mut all_leaves = Vec::new();
        for h in 0u32..10 {
            let batch: Vec<super::Hash> = (0u64..4)
                .map(|i| leaf_hash(u64::from(h) * 100 + i + 1))
                .collect();
            all_leaves.extend_from_slice(&batch);
            gf.apply_block(h, &batch, &[]).unwrap();
            gf.checkpoint().unwrap();
            verify_zero_block_leaks_and_scrub(&gf);

            let committed_ptrs = gf.committed_block_pointers().unwrap();
            let ptr_set: std::collections::BTreeSet<u64> =
                committed_ptrs.iter().map(|ptr| ptr.address.get()).collect();
            for meta in gf.committed_manifest.lsm_levels.iter().flatten() {
                let mut filter_ptrs = Vec::new();
                super::collect_lsm_filter_pointers(
                    gf.grid(),
                    meta.filter.unwrap(),
                    &mut filter_ptrs,
                )
                .unwrap();
                for ptr in filter_ptrs {
                    assert!(ptr_set.contains(&ptr.address.get()));
                }
            }
        }

        let mut delete_positions: Vec<u64> = all_leaves
            .iter()
            .map(|&h| gf.leaf_position(h).unwrap().unwrap())
            .collect();
        delete_positions.sort_unstable();
        gf.apply_block(10, &[], &delete_positions).unwrap();
        gf.checkpoint().unwrap();
        verify_zero_block_leaks_and_scrub(&gf);
        assert!(gf.committed_manifest.lsm_levels.iter().all(Option::is_none));
        assert!(gf.committed_lsm_filters.iter().all(Option::is_none));
    }

    #[test]
    fn lsm_lookup_resolves_newest_entry_across_read_windows() {
        let storage = crate::storage::test_support::SharedSimStorage::new(
            crate::storage::test_support::SimDisk::new(),
        );
        let mut grid = crate::grid::Grid::open(storage, TEST_GRID_FILE, 1024).unwrap();
        let config = super::GridForestConfig {
            lsm_entries_per_block: 1,
            lsm_index_fanout: 16,
            ..small_grid_config()
        };
        let entries_count = u64::try_from(2 * super::LSM_LOOKUP_READ_BLOCKS_MAX + 3).unwrap();
        let table = |first: u64, step: usize, offset: u64| {
            let entries: std::collections::BTreeMap<super::Hash, Option<u64>> = (first
                ..entries_count)
                .step_by(step)
                .map(|id| (leaf_hash(id), (id % 5 != 0).then_some(id + offset)))
                .collect();
            entries
        };
        let dirty = table(0, 7, 20_000);
        let newer = table(1, 3, 10_000);
        let older = table(0, 1, 0);

        let mut levels: super::LsmLevels = [None; super::LSM_LEVELS_MAX];
        let mut filters = super::LsmFilters::default();
        for (level_index, table) in [(1, &newer), (4, &older)] {
            let entries: Vec<_> = table.iter().map(|(&key, &value)| (key, value)).collect();
            let (meta, filter) = super::write_lsm_table(&mut grid, &entries, config).unwrap();
            levels[level_index] = Some(meta);
            filters[level_index] = filter.map(std::sync::Arc::new);
        }

        let keys: Vec<super::Hash> = (0..entries_count + 40)
            .chain([3, 3, 5, 5])
            .map(leaf_hash)
            .collect();
        let expected: Vec<Option<u64>> = keys
            .iter()
            .map(|key| {
                [&dirty, &newer, &older]
                    .into_iter()
                    .find_map(|table| table.get(key).copied())
                    .flatten()
            })
            .collect();
        assert!(expected.iter().any(Option::is_none));

        let unfiltered_levels = levels.map(|level| {
            level.map(|meta| super::LsmLevelMeta {
                filter: None,
                ..meta
            })
        });
        for (levels, filters) in [
            (levels, filters),
            (unfiltered_levels, super::LsmFilters::default()),
        ] {
            let index_cache = std::cell::RefCell::new(super::LsmIndexCache::default());
            let read_scratch = std::cell::RefCell::new(crate::grid::RunScratch::new());
            let positions = super::lookup_lsm_levels(
                &grid,
                &dirty,
                &levels,
                &filters,
                &index_cache,
                &read_scratch,
                &keys,
                config,
            );
            assert_eq!(positions.as_ref(), Ok(&expected));
        }
    }

    #[test]
    fn grid_forest_lsm_index_cache_bounds_and_invalidation() {
        let mut cache = super::LsmIndexCache::default();
        let total = super::LSM_INDEX_CACHE_BLOCKS_MAX + 32;
        for i in 1..=total {
            let ptr = test_ptr(u64::try_from(i).unwrap(), u8::try_from(i % 251).unwrap());
            let children: super::LsmIndexChildren =
                std::sync::Arc::from(vec![(leaf_hash(i as u64), ptr)]);
            cache.insert(ptr, 1, children);
            assert!(cache.entries.len() <= super::LSM_INDEX_CACHE_BLOCKS_MAX);
            assert_eq!(cache.entries.len(), cache.order.len());
        }
        assert_eq!(cache.entries.len(), super::LSM_INDEX_CACHE_BLOCKS_MAX);
        assert!(cache.get(test_ptr(1, 1), 1).is_none());
        let last_ptr = test_ptr(
            u64::try_from(total).unwrap(),
            u8::try_from(total % 251).unwrap(),
        );
        assert!(cache.get(last_ptr, 1).is_some());
        cache.clear();
        assert!(cache.entries.is_empty());
        assert!(cache.order.is_empty());
    }

    #[test]
    fn grid_forest_multi_level_filters_and_batch_lookup_skip_upper_reads() {
        let config = super::GridForestConfig {
            slots_per_chunk: super::FOREST_SLOTS_PER_CHUNK_MAX,
            ptr_fanout: super::PTR_NODE_FANOUT_MAX,
            lsm_entries_per_block: 64,
            lsm_index_fanout: 16,
            lsm_l0_entries_max: 64,
        };
        let disk = crate::storage::test_support::SimDisk::new();
        let mut gf = open_sim_grid_forest(disk, 4096, config);
        let mut prev = bitcoin_hashes::sha256d::Hash::from_byte_array([0x42; 32]);
        let mut block_hashes: std::collections::BTreeMap<u32, bitcoin_hashes::sha256d::Hash> =
            std::collections::BTreeMap::new();

        let level_sizes = [4200usize, 1100, 300, 100, 32];
        let mut l4_outpoints = Vec::with_capacity(3000);
        let mut l4_coins = Vec::with_capacity(3000);

        for (idx, &count) in level_sizes.iter().enumerate() {
            let height = u32::try_from(idx + 1).unwrap();
            let outputs: Vec<crate::transaction::TxOut> = (0..count)
                .map(|i| crate::transaction::TxOut {
                    value: 10_000 + i64::try_from(i).unwrap(),
                    script_pubkey: test_p2wpkh(u32::try_from((i + idx) % 251).unwrap()),
                })
                .collect();
            let block = make_simple_coinbase_block(height, prev, outputs, Vec::new());
            let block_hash = block.header.hash();
            let undo = crate::undo::encode_undo(block_hash, &[], &[]);
            gf.add_block(
                std::num::NonZeroU32::new(height).unwrap(),
                &block,
                &undo,
                |h| block_hashes.get(&h.get()).copied(),
            )
            .unwrap();
            gf.checkpoint().unwrap();
            block_hashes.insert(height, block_hash);
            if idx == 0 {
                let cb_txid = block.transactions.as_ref().unwrap().first.txid();
                for i in 0..3000usize {
                    let vout = u32::try_from(i).unwrap();
                    let op = crate::transaction::NonNullOutPoint::from_txid_vout(cb_txid, vout);
                    let coin = crate::utxo_forest::ForestCoin::new(
                        crate::transaction::Amount::from_satoshis(
                            10_000 + i64::try_from(i).unwrap(),
                        )
                        .unwrap(),
                        crate::transaction::SpendableScript::new(test_p2wpkh(
                            u32::try_from(i % 251).unwrap(),
                        ))
                        .unwrap(),
                        std::num::NonZeroU32::new(1).unwrap(),
                        true,
                        crate::utxo_forest::OutNum::new(u64::try_from(i).unwrap()).unwrap(),
                    );
                    l4_outpoints.push(op);
                    l4_coins.push(coin);
                }
            }
            prev = block_hash;
        }

        let populated_levels = gf
            .committed_manifest
            .lsm_levels
            .iter()
            .filter(|level| level.is_some())
            .count();
        assert_eq!(populated_levels, 5);
        for (level_opt, filter_opt) in gf
            .committed_manifest
            .lsm_levels
            .iter()
            .zip(gf.committed_lsm_filters.iter())
        {
            if let Some(meta) = level_opt {
                assert!(meta.filter.is_some());
                assert!(filter_opt.is_some());
            }
        }

        let spend_inputs: Vec<crate::transaction::TxIn> = l4_outpoints
            .iter()
            .map(|&op| crate::transaction::TxIn {
                previous_output: op.outpoint(),
                script_sig: Vec::new(),
                sequence: u32::MAX,
                witness: crate::transaction::Witness::default(),
            })
            .collect();
        let spend_tx = crate::transaction::Transaction::new(
            2,
            spend_inputs,
            vec![crate::transaction::TxOut {
                value: 1_000,
                script_pubkey: vec![crate::script::OP_RETURN],
            }],
            6,
        )
        .unwrap();
        let spend_block = make_simple_coinbase_block(
            6,
            prev,
            vec![crate::transaction::TxOut {
                value: 5_000,
                script_pubkey: test_p2wpkh(99),
            }],
            vec![spend_tx],
        );
        let spend_hash = spend_block.header.hash();
        let undo_pairs: Vec<_> = l4_outpoints.into_iter().zip(l4_coins).collect();
        let spend_undo = crate::undo::encode_undo(spend_hash, &undo_pairs, &[]);

        let sectors_before = gf.storage().disk().reads.sectors;
        let block_proof = gf
            .add_block(
                std::num::NonZeroU32::new(6).unwrap(),
                &spend_block,
                &spend_undo,
                |h| block_hashes.get(&h.get()).copied(),
            )
            .unwrap();
        let sectors_after = gf.storage().disk().reads.sectors;
        let blocks_read = (sectors_after - sectors_before) / crate::grid::BLOCK_SECTORS;

        let unpruned_upper_level_reads = 3000usize * 4;
        assert!(blocks_read * 20 < unpruned_upper_level_reads);
        assert!(!gf.lsm_index_cache.borrow().entries.is_empty());

        let stump = gf.stump().unwrap();
        let mut proof_bytes = Vec::new();
        block_proof.encode(&mut proof_bytes);
        assert_eq!(proof_bytes.len(), 47_629);
        assert_eq!(
            &super::sha512_256(&proof_bytes)[..8],
            &[0x6a, 0xe7, 0xdd, 0x43, 0x68, 0xf5, 0x3c, 0x14]
        );
        let mut roots_bytes = Vec::new();
        for root in stump.roots() {
            match root {
                None => roots_bytes.push(0),
                Some(hash) => {
                    roots_bytes.push(1);
                    roots_bytes.extend_from_slice(hash);
                }
            }
        }
        assert_eq!(
            &super::sha512_256(&roots_bytes)[..8],
            &[0x00, 0xb4, 0xce, 0x44, 0x56, 0x77, 0x24, 0xbf]
        );

        gf.checkpoint().unwrap();
        assert!(gf.lsm_index_cache.borrow().entries.is_empty());
        verify_zero_block_leaks_and_scrub(&gf);
    }

    #[test]
    fn compact_hash_chunk_roundtrip_and_rank_lookup() {
        let mut slots = vec![None; super::FOREST_SLOTS_PER_CHUNK_MAX];
        for idx in [
            0usize, 1, 63, 64, 65, 127, 128, 511, 512, 1023, 1024, 2030, 2031,
        ] {
            slots[idx] = Some(leaf_hash(u64::try_from(idx + 1).unwrap()));
        }
        let encoded = super::encode_hash_chunk(3, 7, &slots).unwrap();
        let decoded =
            super::decode_compact_hash_chunk(&encoded, 3, 7, super::FOREST_SLOTS_PER_CHUNK_MAX)
                .unwrap();
        assert_eq!(decoded, super::CompactHashChunk::from_slots(&slots));
        assert_eq!(decoded.slot_count(), super::FOREST_SLOTS_PER_CHUNK_MAX);
        assert_eq!(
            decoded.byte_size(),
            super::CompactHashChunk::estimated_bytes(13)
        );
        for (idx, expected) in slots.iter().enumerate() {
            assert_eq!(decoded.get(idx), *expected);
        }
        assert_eq!(decoded.get(super::FOREST_SLOTS_PER_CHUNK_MAX), None);
        assert_eq!(decoded.to_slots(), slots);

        let all_empty = vec![None; 17];
        let empty_enc = super::encode_hash_chunk(0, 0, &all_empty).unwrap();
        let empty_chunk = super::decode_compact_hash_chunk(&empty_enc, 0, 0, 17).unwrap();
        assert_eq!(empty_chunk.to_slots(), all_empty);
        assert_eq!(
            empty_chunk.byte_size(),
            super::CompactHashChunk::estimated_bytes(0)
        );
    }

    #[test]
    fn forest_ptr_cache_bounds_lru_and_release_pruning() {
        let mut cache = super::ForestPtrCache::with_capacity(3);
        let p1 = test_ptr(1, 1);
        let p2 = test_ptr(2, 2);
        let p3 = test_ptr(3, 3);
        let p4 = test_ptr(4, 4);
        let c1: super::ForestPtrChildren = std::sync::Arc::from(vec![p1]);
        let c2: super::ForestPtrChildren = std::sync::Arc::from(vec![p2]);
        let c3: super::ForestPtrChildren = std::sync::Arc::from(vec![p3]);
        let c4: super::ForestPtrChildren = std::sync::Arc::from(vec![p4]);

        cache.insert(
            super::ForestPtrCache::key(p1, 1, 0, 0),
            std::sync::Arc::clone(&c1),
        );
        cache.insert(
            super::ForestPtrCache::key(p2, 1, 0, 1),
            std::sync::Arc::clone(&c2),
        );
        cache.insert(
            super::ForestPtrCache::key(p3, 1, 0, 2),
            std::sync::Arc::clone(&c3),
        );
        assert_eq!(cache.len(), 3);

        assert_eq!(cache.get(p1, 1, 0, 0), Some(c1.clone()));
        cache.insert(
            super::ForestPtrCache::key(p4, 1, 0, 3),
            std::sync::Arc::clone(&c4),
        );
        assert_eq!(cache.len(), 3);
        assert!(cache.get(p2, 1, 0, 1).is_none());
        assert_eq!(cache.get(p1, 1, 0, 0), Some(c1));
        assert_eq!(cache.get(p3, 1, 0, 2), Some(c3));
        assert_eq!(cache.get(p4, 1, 0, 3), Some(c4));

        let mut released = std::collections::BTreeSet::new();
        released.insert(p1.address);
        released.insert(p4.address);
        let stale = cache.collect_matching(|addr| released.contains(&addr));
        cache.remove_keys(&stale);
        assert_eq!(cache.len(), 1);
        assert!(cache.get(p1, 1, 0, 0).is_none());
        assert!(cache.get(p4, 1, 0, 3).is_none());
        assert!(cache.get(p3, 1, 0, 2).is_some());
    }

    #[test]
    fn forest_chunk_cache_two_tier_protection_and_rebalance() {
        let make_chunk = |tag: u64, slots: usize| {
            let v: Vec<Option<super::Hash>> = (0..slots)
                .map(|i| Some(leaf_hash(tag * 1000 + u64::try_from(i).unwrap())))
                .collect();
            std::sync::Arc::new(super::CompactHashChunk::from_slots(&v))
        };
        let one_chunk_bytes = make_chunk(1, 8).byte_size();
        let bytes_max = one_chunk_bytes * 4;
        let upper_bytes_max = one_chunk_bytes * 2;
        let mut cache = super::ForestChunkCache::new(64, 8, bytes_max, upper_bytes_max);
        assert!(cache.upper_min_row >= 1);
        let upper_row = cache.upper_min_row;
        let lower_row = upper_row - 1;

        cache.insert(upper_row, 0, make_chunk(1, 8));
        cache.insert(upper_row, 1, make_chunk(2, 8));
        assert!(cache.contains(upper_row, 0));
        assert!(cache.contains(upper_row, 1));

        for idx in 0..8u64 {
            cache.insert(lower_row, idx, make_chunk(10 + idx, 8));
            assert!(cache.total_bytes() <= bytes_max);
            assert!(cache.upper.total_bytes <= upper_bytes_max);
        }
        assert!(cache.contains(upper_row, 0));
        assert!(cache.contains(upper_row, 1));
        assert!(!cache.contains(lower_row, 0));
        assert!(cache.contains(lower_row, 7));

        cache.truncate_row(lower_row, 7);
        assert!(!cache.contains(lower_row, 7));
        assert!(cache.contains(lower_row, 6));

        cache.rebalance_for_num_leaves(65_536, 8);
        assert!(cache.upper_min_row > upper_row);
        assert!(cache.upper.total_bytes <= upper_bytes_max);
        assert!(cache.total_bytes() <= bytes_max);

        cache.rebalance_for_num_leaves(16, 8);
        assert!(cache.upper.total_bytes <= upper_bytes_max);
        assert!(cache.total_bytes() <= bytes_max);
    }

    #[test]
    fn grid_forest_caches_stay_warm_across_checkpoints_and_survive_faults() {
        let config = super::GridForestConfig {
            slots_per_chunk: 8,
            ptr_fanout: 2,
            lsm_entries_per_block: 16,
            lsm_index_fanout: 2,
            lsm_l0_entries_max: 32,
        };
        let disk = crate::storage::test_support::SimDisk::new();
        let mut gf = open_sim_grid_forest(disk, 4096, config);
        let mut prev = bitcoin_hashes::sha256d::Hash::from_byte_array([0x11; 32]);
        let mut block_hashes = std::collections::BTreeMap::new();
        let mut spendable = Vec::new();

        for h in 1u32..=12 {
            let outputs: Vec<crate::transaction::TxOut> = (0..16u32)
                .map(|i| crate::transaction::TxOut {
                    value: 10_000 + i64::from(i),
                    script_pubkey: test_p2wpkh(h * 31 + i),
                })
                .collect();
            let block = make_simple_coinbase_block(h, prev, outputs, Vec::new());
            let bh = block.header.hash();
            let undo = crate::undo::encode_undo(bh, &[], &[]);
            gf.add_block(std::num::NonZeroU32::new(h).unwrap(), &block, &undo, |hh| {
                block_hashes.get(&hh.get()).copied()
            })
            .unwrap();
            let cb_txid = block.transactions.as_ref().unwrap().first.txid();
            for i in 0..4u32 {
                let op = crate::transaction::NonNullOutPoint::from_txid_vout(cb_txid, i);
                let coin = crate::utxo_forest::ForestCoin::new(
                    crate::transaction::Amount::from_satoshis(10_000 + i64::from(i)).unwrap(),
                    crate::transaction::SpendableScript::new(test_p2wpkh(h * 31 + i)).unwrap(),
                    std::num::NonZeroU32::new(h).unwrap(),
                    true,
                    crate::utxo_forest::OutNum::new(u64::from(h * 16 + i)).unwrap(),
                );
                spendable.push((op, coin));
            }
            block_hashes.insert(h, bh);
            prev = bh;
            if h.is_multiple_of(4) {
                gf.checkpoint().unwrap();
            }
        }

        let stump_before = gf.stump().unwrap();
        let spend_slice = &spendable[..8];
        let spend_tx = crate::transaction::Transaction::new(
            2,
            spend_slice
                .iter()
                .map(|(op, _)| crate::transaction::TxIn {
                    previous_output: op.outpoint(),
                    script_sig: Vec::new(),
                    sequence: u32::MAX,
                    witness: crate::transaction::Witness::default(),
                })
                .collect(),
            vec![crate::transaction::TxOut {
                value: 20_000,
                script_pubkey: test_p2wpkh(999),
            }],
            13,
        )
        .unwrap();
        let block13 = make_simple_coinbase_block(
            13,
            prev,
            vec![crate::transaction::TxOut {
                value: 5_000,
                script_pubkey: test_p2wpkh(998),
            }],
            vec![spend_tx],
        );
        let bh13 = block13.header.hash();
        let undo13 = crate::undo::encode_undo(bh13, spend_slice, &[]);

        super::reset_grid_forest_read_stats();
        let proof13 = gf
            .add_block(
                std::num::NonZeroU32::new(13).unwrap(),
                &block13,
                &undo13,
                |hh| block_hashes.get(&hh.get()).copied(),
            )
            .unwrap();
        let stats13 = super::grid_forest_read_stats();
        assert_eq!(stats13.lsm_data_add_blocks, 0);
        assert_eq!(stats13.forest_ptr_blocks, 0);
        assert!(!gf.lsm_index_cache.borrow().entries.is_empty());

        let mut pairs: Vec<(u64, super::Hash)> = proof13
            .targets()
            .iter()
            .copied()
            .zip(spend_slice.iter().map(|(op, coin)| {
                crate::utreexo_forest::utreexo_leaf_hash(
                    block_hashes[&coin.height().get()],
                    *op,
                    coin.height(),
                    coin.is_coinbase(),
                    coin.value(),
                    coin.script_pubkey().as_slice(),
                )
            }))
            .collect();
        pairs.sort_unstable_by_key(|&(pos, _)| pos);
        let (targets, hashes): (Vec<u64>, Vec<super::Hash>) = pairs.into_iter().unzip();
        let utreexo_proof = super::Proof::new(targets, proof13.proof_hashes().to_vec()).unwrap();
        assert_eq!(stump_before.verify(&utreexo_proof, &hashes), Ok(()));

        let committed_stump = gf.stump().unwrap();
        gf.grid()
            .storage()
            .disk()
            .set_fail_at(0, std::io::ErrorKind::Other);
        assert!(gf.checkpoint().is_err());
        gf.grid().storage().disk().clear_fail();
        assert_eq!(gf.stump().unwrap(), committed_stump);

        super::reset_grid_forest_read_stats();
        gf.checkpoint().unwrap();
        let cp_stats = super::grid_forest_read_stats();
        assert_eq!(cp_stats.forest_cow_ptr_blocks, 0);
        assert!(!gf.lsm_index_cache.borrow().entries.is_empty());
        verify_zero_block_leaks_and_scrub(&gf);

        let reopened = open_sim_grid_forest(gf.grid().storage().disk().reboot(), 4096, config);
        assert_eq!(reopened.stump().unwrap(), gf.stump().unwrap());
    }

    #[test]
    fn lsm_streaming_compaction_matches_in_memory_merge_and_drops_tombstones() {
        let config = super::GridForestConfig {
            slots_per_chunk: 8,
            ptr_fanout: 2,
            lsm_entries_per_block: 16,
            lsm_index_fanout: 4,
            lsm_l0_entries_max: 32,
        };
        let disk = crate::storage::test_support::SimDisk::new();
        let storage = crate::storage::test_support::SharedSimStorage::new(disk);
        let mut grid =
            crate::grid::Grid::open(storage, crate::storage::FileId::UtreexoGrid, 4096).unwrap();

        let mut l2_entries: Vec<(super::Hash, Option<u64>)> = (0u64..120)
            .map(|i| (leaf_hash(i + 1), Some(super::coord_to_stable_pos(0, i))))
            .collect();
        l2_entries.sort_unstable_by_key(|&(k, _)| k);
        let (l2_meta, l2_filter) = super::write_lsm_table(&mut grid, &l2_entries, config).unwrap();

        let mut l1_entries: Vec<(super::Hash, Option<u64>)> = (20u64..60)
            .map(|i| {
                let val = if i.is_multiple_of(2) {
                    None
                } else {
                    Some(super::coord_to_stable_pos(1, i))
                };
                (leaf_hash(i + 1), val)
            })
            .collect();
        l1_entries.sort_unstable_by_key(|&(k, _)| k);
        let (l1_meta, l1_filter) = super::write_lsm_table(&mut grid, &l1_entries, config).unwrap();

        let mut dirty = std::collections::BTreeMap::new();
        for i in 40u64..80 {
            let val = if i % 3 == 0 {
                None
            } else {
                Some(super::coord_to_stable_pos(2, i))
            };
            dirty.insert(leaf_hash(i + 1), val);
        }
        for i in 200u64..220 {
            dirty.insert(leaf_hash(i + 1), Some(super::coord_to_stable_pos(0, i)));
        }

        let mut levels = [None; super::LSM_LEVELS_MAX];
        let mut filters = super::LsmFilters::default();
        levels[1] = Some(l1_meta);
        filters[1] = l1_filter.map(std::sync::Arc::new);
        levels[2] = Some(l2_meta);
        filters[2] = l2_filter.map(std::sync::Arc::new);

        let index_cache = std::cell::RefCell::new(super::LsmIndexCache::default());
        let mut read_scratch = crate::grid::RunScratch::new();

        super::flush_lsm_streaming(
            &mut grid,
            &mut levels,
            &mut filters,
            &dirty,
            2,
            config,
            &index_cache,
            &mut read_scratch,
            0,
        )
        .unwrap();

        assert!(levels[0].is_none());
        assert!(levels[1].is_none());
        assert!(levels[2].is_some());
        assert!(filters[2].is_some());
        assert!(grid.free_set().pending_release_count() > 0);

        let mut expected_model: std::collections::BTreeMap<super::Hash, Option<u64>> =
            l2_entries.into_iter().collect();
        for (k, v) in l1_entries {
            expected_model.insert(k, v);
        }
        for (k, v) in &dirty {
            expected_model.insert(*k, *v);
        }
        let expected_live: Vec<(super::Hash, Option<u64>)> = expected_model
            .into_iter()
            .filter(|&(_, v)| v.is_some())
            .collect();
        assert_eq!(
            levels[2].unwrap().entry_count,
            u64::try_from(expected_live.len()).unwrap()
        );

        let probe_keys: Vec<super::Hash> = (0u64..230).map(|i| leaf_hash(i + 1)).collect();
        let read_scratch_cell = std::cell::RefCell::new(crate::grid::RunScratch::new());
        let actual = super::lookup_lsm_levels(
            &grid,
            &std::collections::BTreeMap::new(),
            &levels,
            &filters,
            &index_cache,
            &read_scratch_cell,
            &probe_keys,
            config,
        )
        .unwrap();
        let expected_map: std::collections::BTreeMap<super::Hash, Option<u64>> =
            expected_live.into_iter().collect();
        for (key, got) in probe_keys.iter().zip(actual) {
            assert_eq!(got, expected_map.get(key).copied().flatten());
        }
    }

    #[test]
    fn forest_chunk_cache_rebalance_preserves_lru_order_deterministically() {
        let make_chunk = |tag: u64, slots: usize| {
            let v: Vec<Option<super::Hash>> = (0..slots)
                .map(|i| Some(leaf_hash(tag * 1000 + u64::try_from(i).unwrap())))
                .collect();
            std::sync::Arc::new(super::CompactHashChunk::from_slots(&v))
        };
        let one_chunk_bytes = make_chunk(1, 8).byte_size();
        let bytes_max = one_chunk_bytes * 4;
        let upper_bytes_max = one_chunk_bytes * 4;
        let mut cache = super::ForestChunkCache::new(8, 8, bytes_max, upper_bytes_max);
        assert_eq!(cache.upper_min_row, 0);

        cache.insert(0, 0, make_chunk(1, 8));
        cache.insert(0, 1, make_chunk(2, 8));
        cache.insert(0, 2, make_chunk(3, 8));
        cache.insert(0, 3, make_chunk(4, 8));
        assert!(cache.get(0, 0).is_some());

        cache.upper_bytes_max = one_chunk_bytes * 2;
        cache.bytes_max = one_chunk_bytes * 2;
        cache.rebalance_for_num_leaves(256, 8);
        assert!(cache.upper_min_row >= 1);
        assert!(cache.contains(0, 0));
        assert!(cache.contains(0, 3));
        assert!(!cache.contains(0, 1));
        assert!(!cache.contains(0, 2));
        assert!(cache.total_bytes() <= cache.bytes_max);
    }

    #[test]
    fn grid_forest_prefetch_refreshes_lru_and_caps_lower_tier_to_budget() {
        let config = super::GridForestConfig {
            slots_per_chunk: 8,
            ptr_fanout: 2,
            lsm_entries_per_block: 16,
            lsm_index_fanout: 2,
            lsm_l0_entries_max: 64,
        };
        let disk = crate::storage::test_support::SimDisk::new();
        let mut gf = open_sim_grid_forest(disk, 4096, config);
        let adds: Vec<super::Hash> = (1u64..=64).map(leaf_hash).collect();
        gf.apply_block(0, &adds, &[]).unwrap();
        gf.checkpoint().unwrap();

        let one_chunk_bytes = super::CompactHashChunk::estimated_bytes(8);
        *gf.forest_chunk_cache.borrow_mut() =
            super::ForestChunkCache::new(64, 8, one_chunk_bytes * 5, one_chunk_bytes * 3);
        let upper_min = gf.forest_chunk_cache.borrow().upper_min_row;
        assert!(upper_min >= 1);

        assert!(gf.get_coord(0, 0).unwrap().is_some());
        assert!(gf.get_coord(0, 8).unwrap().is_some());
        assert!(gf.forest_chunk_cache.borrow().contains(0, 0));
        assert!(gf.forest_chunk_cache.borrow().contains(0, 1));

        gf.prefetch_forest_chunks(vec![(0, 0), (0, 2), (0, 3), (0, 4), (0, 5), (0, 6), (0, 7)])
            .unwrap();
        assert!(gf.forest_chunk_cache.borrow().contains(0, 0));
        assert!(!gf.forest_chunk_cache.borrow().contains(0, 1));
        assert_eq!(gf.forest_chunk_cache_bytes(), one_chunk_bytes * 5);
    }

    #[test]
    fn lsm_streaming_compaction_rejects_excess_entries_and_handles_all_tombstones() {
        let config = super::GridForestConfig {
            slots_per_chunk: 8,
            ptr_fanout: 2,
            lsm_entries_per_block: 4,
            lsm_index_fanout: 2,
            lsm_l0_entries_max: 16,
        };
        let disk = crate::storage::test_support::SimDisk::new();
        let storage = crate::storage::test_support::SharedSimStorage::new(disk);
        let mut grid =
            crate::grid::Grid::open(storage, crate::storage::FileId::UtreexoGrid, 4096).unwrap();

        let mut entries: Vec<(super::Hash, Option<u64>)> = (0u64..12)
            .map(|i| (leaf_hash(i + 1), Some(super::coord_to_stable_pos(0, i))))
            .collect();
        entries.sort_unstable_by_key(|&(k, _)| k);
        let (meta, filter) = super::write_lsm_table(&mut grid, &entries, config).unwrap();

        let mut bad_meta = meta;
        bad_meta.entry_count = 3;
        let mut bad_levels = [None; super::LSM_LEVELS_MAX];
        let mut bad_filters = super::LsmFilters::default();
        bad_levels[1] = Some(bad_meta);
        bad_filters[1] = filter.map(std::sync::Arc::new);
        let index_cache = std::cell::RefCell::new(super::LsmIndexCache::default());
        let mut read_scratch = crate::grid::RunScratch::new();
        assert_eq!(
            super::flush_lsm_streaming(
                &mut grid,
                &mut bad_levels,
                &mut bad_filters,
                &std::collections::BTreeMap::new(),
                1,
                config,
                &index_cache,
                &mut read_scratch,
                0,
            ),
            Err(super::GridForestError::Corrupt(
                super::GridForestCorruptReason::LsmDataBlock
            ))
        );
        grid.rollback();

        let (meta, filter) = super::write_lsm_table(&mut grid, &entries, config).unwrap();
        let all_tombstones: std::collections::BTreeMap<super::Hash, Option<u64>> =
            entries.iter().map(|&(k, _)| (k, None)).collect();
        let mut levels = [None; super::LSM_LEVELS_MAX];
        let mut filters = super::LsmFilters::default();
        levels[1] = Some(meta);
        filters[1] = filter.map(std::sync::Arc::new);
        super::flush_lsm_streaming(
            &mut grid,
            &mut levels,
            &mut filters,
            &all_tombstones,
            1,
            config,
            &index_cache,
            &mut read_scratch,
            0,
        )
        .unwrap();
        assert!(levels[1].is_none());
        assert!(filters[1].is_none());
    }

    #[derive(Debug)]
    struct BenchCountingStorage {
        inner: crate::storage::PosixUtreexoStorage,
        read_sectors: std::sync::Arc<std::sync::atomic::AtomicU64>,
        write_sectors: std::sync::Arc<std::sync::atomic::AtomicU64>,
    }

    impl crate::storage::Storage for BenchCountingStorage {
        fn io_scratch(&self) -> Option<&crate::storage::IoScratch> {
            self.inner.io_scratch()
        }

        fn utreexo_proof_reader(
            &self,
        ) -> Option<std::sync::Arc<dyn crate::storage::UtreexoProofRead>> {
            self.inner.utreexo_proof_reader()
        }

        fn read_sectors(
            &self,
            file: crate::storage::FileId,
            start_sector: u64,
            out: &mut [crate::storage::Sector],
        ) -> Result<(), crate::storage::StorageError> {
            self.read_sectors.fetch_add(
                u64::try_from(out.len()).unwrap(),
                std::sync::atomic::Ordering::Relaxed,
            );
            self.inner.read_sectors(file, start_sector, out)
        }

        fn read_aligned_bytes(
            &self,
            file: crate::storage::FileId,
            start_sector: u64,
            out: crate::storage::AlignedReadBuffer<'_>,
        ) -> Result<(), crate::storage::StorageError> {
            let sectors = out.sector_count();
            self.read_sectors.fetch_add(
                u64::try_from(sectors).unwrap(),
                std::sync::atomic::Ordering::Relaxed,
            );
            self.inner.read_aligned_bytes(file, start_sector, out)
        }

        fn write_sectors(
            &mut self,
            file: crate::storage::FileId,
            start_sector: u64,
            data: &[crate::storage::Sector],
        ) -> Result<(), crate::storage::StorageError> {
            self.write_sectors.fetch_add(
                u64::try_from(data.len()).unwrap(),
                std::sync::atomic::Ordering::Relaxed,
            );
            self.inner.write_sectors(file, start_sector, data)
        }

        fn write_aligned_bytes(
            &mut self,
            file: crate::storage::FileId,
            start_sector: u64,
            data: &crate::storage::AlignedSectorBuf,
        ) -> Result<(), crate::storage::StorageError> {
            let sectors = data.as_bytes().len() / crate::storage::SECTOR_SIZE;
            self.write_sectors.fetch_add(
                u64::try_from(sectors).unwrap(),
                std::sync::atomic::Ordering::Relaxed,
            );
            self.inner.write_aligned_bytes(file, start_sector, data)
        }

        fn write_padded_bytes(
            &mut self,
            file: crate::storage::FileId,
            start_sector: u64,
            data: &[u8],
        ) -> Result<(), crate::storage::StorageError> {
            self.inner.write_padded_bytes(file, start_sector, data)
        }

        fn sync(
            &mut self,
            file: crate::storage::FileId,
        ) -> Result<(), crate::storage::StorageError> {
            self.inner.sync(file)
        }

        fn sync_files(
            &mut self,
            files: &[crate::storage::FileId],
        ) -> Result<(), crate::storage::StorageError> {
            self.inner.sync_files(files)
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
            keep_max: u32,
        ) -> Result<(), crate::storage::StorageError> {
            self.inner.remove_segments_above(kind, keep_max)
        }

        fn remove_segments_below(
            &mut self,
            kind: crate::storage::SegmentKind,
            min_segment: u32,
        ) -> Result<(), crate::storage::StorageError> {
            self.inner.remove_segments_below(kind, min_segment)
        }

        fn block_sector_reader(&self) -> crate::storage::BlockSectorReader {
            self.inner.block_sector_reader()
        }

        fn index_sector_reader(&self) -> crate::storage::IndexSectorReader {
            self.inner.index_sector_reader()
        }
    }

    struct BenchSubtree64 {
        rows: [Vec<Option<super::Hash>>; 7],
        live: Vec<(super::Hash, u8, u64)>,
        root: super::Hash,
    }

    struct BenchSubtree64Backend {
        num_leaves: u64,
        live_leaves_count: u64,
        rows: [Vec<Option<super::Hash>>; 7],
        live: Vec<(super::Hash, u8, u64)>,
    }

    impl super::ForestReadBackend for BenchSubtree64Backend {
        type Error = super::Error;

        fn num_leaves(&self) -> u64 {
            self.num_leaves
        }

        fn row_count(&self) -> usize {
            self.rows.iter().take_while(|r| !r.is_empty()).count()
        }

        fn get_coord(&mut self, row: u8, col: u64) -> Result<Option<super::Hash>, super::Error> {
            let row_usize = usize::from(row);
            let col_usize = usize::try_from(col).unwrap();
            Ok(self
                .rows
                .get(row_usize)
                .and_then(|r| r.get(col_usize))
                .copied()
                .flatten())
        }

        fn invariant_violation(&self) -> super::Error {
            super::Error::ForestFull
        }
    }

    impl super::ForestWriteBackend for BenchSubtree64Backend {
        fn set_coord(
            &mut self,
            row: u8,
            col: u64,
            value: Option<super::Hash>,
        ) -> Result<(), super::Error> {
            let row_usize = usize::from(row);
            let col_usize = usize::try_from(col).unwrap();
            self.rows[row_usize][col_usize] = value;
            Ok(())
        }

        fn append_slot(&mut self, row: u8, value: Option<super::Hash>) -> Result<(), super::Error> {
            self.rows[usize::from(row)].push(value);
            Ok(())
        }

        fn live_leaves_count(&self) -> u64 {
            self.live_leaves_count
        }

        fn set_live_leaves_count(&mut self, count: u64) {
            self.live_leaves_count = count;
        }

        fn set_num_leaves(&mut self, count: u64) {
            self.num_leaves = count;
        }

        fn on_leaf_deleted(
            &mut self,
            hash: super::Hash,
            _row: u8,
            _col: u64,
        ) -> Result<(), super::Error> {
            if let Some(pos) = self.live.iter().position(|&(h, _, _)| h == hash) {
                self.live.swap_remove(pos);
            }
            Ok(())
        }

        fn on_leaf_added(
            &mut self,
            hash: super::Hash,
            row: u8,
            col: u64,
        ) -> Result<(), super::Error> {
            self.live.push((hash, row, col));
            Ok(())
        }

        fn on_leaf_moved(
            &mut self,
            hash: super::Hash,
            _from: (u8, u64),
            (row, col): (u8, u64),
        ) -> Result<(), super::Error> {
            if let Some(entry) = self.live.iter_mut().find(|(h, _, _)| *h == hash) {
                entry.1 = row;
                entry.2 = col;
            }
            Ok(())
        }
    }

    fn bench_creation_block_hash(height: u32) -> bitcoin_hashes::sha256d::Hash {
        let mut bytes = [0u8; 32];
        bytes[..4].copy_from_slice(&height.to_le_bytes());
        bytes[4..8].copy_from_slice(&0x516e_e700u32.to_le_bytes());
        bitcoin_hashes::sha256d::Hash::from_byte_array(bytes)
    }

    fn bench_seed_coin(
        subtree_index: u64,
        leaf_in_subtree: u32,
    ) -> (
        super::Hash,
        crate::transaction::NonNullOutPoint,
        crate::utxo_forest::ForestCoin,
    ) {
        let creation_height = u32::try_from((subtree_index % 237_000) + 1).unwrap();
        let mut txid_bytes = [0u8; 32];
        txid_bytes[..8].copy_from_slice(&subtree_index.to_le_bytes());
        txid_bytes[8..12].copy_from_slice(&leaf_in_subtree.to_le_bytes());
        txid_bytes[12] = 0x5a;
        let txid = bitcoin_hashes::sha256d::Hash::from_byte_array(txid_bytes);
        let outpoint = crate::transaction::NonNullOutPoint::from_txid_vout(txid, leaf_in_subtree);
        let script =
            test_p2wpkh(u32::try_from((subtree_index + u64::from(leaf_in_subtree)) % 251).unwrap());
        let amount =
            crate::transaction::Amount::from_satoshis(10_000 + i64::from(leaf_in_subtree)).unwrap();
        let height_nz = std::num::NonZeroU32::new(creation_height).unwrap();
        let leaf_hash = crate::utreexo_forest::utreexo_leaf_hash(
            bench_creation_block_hash(creation_height),
            outpoint,
            height_nz,
            false,
            amount,
            &script,
        );
        let coin = crate::utxo_forest::ForestCoin::new(
            amount,
            crate::transaction::SpendableScript::new(script).unwrap(),
            height_nz,
            false,
            crate::utxo_forest::OutNum::new(subtree_index * 64 + u64::from(leaf_in_subtree))
                .unwrap(),
        );
        (leaf_hash, outpoint, coin)
    }

    fn build_bench_subtree64(subtree_index: u64) -> BenchSubtree64 {
        let mut adds = Vec::with_capacity(64);
        for i in 0..64u32 {
            let (hash, _, _) = bench_seed_coin(subtree_index, i);
            adds.push(hash);
        }
        let mut backend = BenchSubtree64Backend {
            num_leaves: 0,
            live_leaves_count: 0,
            rows: std::array::from_fn(|_| Vec::new()),
            live: Vec::with_capacity(64),
        };
        super::modify_forest(&mut backend, &adds, &[]).unwrap();
        let mut rng = subtree_index
            .wrapping_mul(0x9e37_79b9_7f4a_7c15)
            .wrapping_add(0xbf58_476d_1ce4_e5b9);
        let mut indices: [u64; 64] = std::array::from_fn(|i| u64::try_from(i).unwrap());
        for i in (1..64).rev() {
            rng ^= rng >> 12;
            rng ^= rng << 25;
            rng ^= rng >> 27;
            let j = usize::try_from(
                rng.wrapping_mul(0x2545_f491_4f6c_dd1d) % u64::try_from(i + 1).unwrap(),
            )
            .unwrap();
            indices.swap(i, j);
        }
        let mut deletes: Vec<u64> = indices[..32].to_vec();
        deletes.sort_unstable();
        super::modify_forest(&mut backend, &[], &deletes).unwrap();
        let root = backend.rows[6][0].unwrap();
        BenchSubtree64 {
            rows: backend.rows,
            live: backend.live,
            root,
        }
    }

    fn bench_write_pointer_tree<S: crate::storage::Storage>(
        grid: &mut crate::grid::Grid<S>,
        row: u8,
        chunk_ptrs: Vec<crate::grid::BlockPointer>,
        fanout: usize,
    ) -> crate::grid::BlockPointer {
        let mut current = chunk_ptrs;
        let mut height: u8 = 0;
        while current.len() > 1 {
            height += 1;
            let mut next = Vec::with_capacity(current.len().div_ceil(fanout));
            for (node_idx, group) in current.chunks(fanout).enumerate() {
                let encoded = super::encode_pointer_node(
                    super::FOREST_PTR_NODE_MAGIC,
                    height,
                    row,
                    u64::try_from(node_idx).unwrap(),
                    group,
                )
                .unwrap();
                next.push(
                    grid.write_block(crate::grid::UserBlockKind::Forest, &encoded)
                        .unwrap(),
                );
            }
            current = next;
        }
        current[0]
    }

    fn bench_write_lsm_level<S: crate::storage::Storage>(
        grid: &mut crate::grid::Grid<S>,
        entries: &[(super::Hash, Option<u64>)],
        config: super::GridForestConfig,
    ) -> super::LsmLevelMeta {
        super::write_lsm_table(grid, entries, config).unwrap().0
    }

    #[test]
    #[ignore]
    fn bench_grid_forest_40m_leaves() {
        const SUBTREES_COUNT: u64 = 671_875;
        const INITIAL_LEAVES: u64 = SUBTREES_COUNT * 64;
        const INITIAL_HEIGHT: u32 = 237_729;
        const BENCH_TXS_PER_BLOCK: usize = 300;
        const BENCH_DELETES_PER_BLOCK: usize = 450;
        const BENCH_ADDS_PER_BLOCK: usize = 500;
        const SIGNET_DISK_READS_PER_SEC: f64 = 3_150.0;
        const CHECKPOINT_BLOCKS_MAX: usize = 512;
        const CHECKPOINT_DIRTY_ENTRIES_MAX: usize = 262_144;

        let bench_blocks: usize = std::env::var("ELO_UTREEXO_BENCH_BLOCKS")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(64);
        let temp_dir = std::env::temp_dir().join(format!(
            "elo-utreexo-bench-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&temp_dir).unwrap();

        let seed_started = std::time::Instant::now();
        let read_sectors = std::sync::Arc::new(std::sync::atomic::AtomicU64::new(0));
        let write_sectors = std::sync::Arc::new(std::sync::atomic::AtomicU64::new(0));
        let storage = BenchCountingStorage {
            inner: crate::storage::PosixUtreexoStorage::open(&temp_dir).unwrap(),
            read_sectors: std::sync::Arc::clone(&read_sectors),
            write_sectors: std::sync::Arc::clone(&write_sectors),
        };
        let config = super::GridForestConfig::DEFAULT;
        let mut grid = crate::grid::Grid::open(
            storage,
            crate::storage::FileId::UtreexoGrid,
            crate::utreexo_bridge::UTREEXO_GRID_BLOCKS_MAX,
        )
        .unwrap();

        let row_count = usize::from(super::row_count_for_leaves(INITIAL_LEAVES));
        let mut row_slot_bufs: Vec<Vec<Option<super::Hash>>> = (0..6)
            .map(|_| Vec::with_capacity(config.slots_per_chunk * 2))
            .collect();
        let mut row_chunk_ptrs: Vec<Vec<crate::grid::BlockPointer>> =
            (0..row_count).map(|_| Vec::new()).collect();
        let mut row_chunk_indices: [u64; 6] = [0; 6];
        let mut row6_hashes: Vec<Option<super::Hash>> =
            Vec::with_capacity(usize::try_from(SUBTREES_COUNT).unwrap());
        let mut live_entries: Vec<(super::Hash, Option<u64>)> =
            Vec::with_capacity(usize::try_from(SUBTREES_COUNT * 32).unwrap());
        let mut spend_pool_l7: Vec<(
            crate::transaction::NonNullOutPoint,
            crate::utxo_forest::ForestCoin,
        )> = Vec::with_capacity(120_000);
        let mut spend_pool_upper: Vec<(
            crate::transaction::NonNullOutPoint,
            crate::utxo_forest::ForestCoin,
        )> = Vec::with_capacity(40_000);

        let workers = std::thread::available_parallelism()
            .map(std::num::NonZeroUsize::get)
            .unwrap_or(4)
            .min(16);
        let batch_subtrees: u64 = 4_096;
        let l7_subtree_cutoff: u64 = 609_375;

        let mut start_subtree: u64 = 0;
        while start_subtree < SUBTREES_COUNT {
            let end_subtree = (start_subtree + batch_subtrees).min(SUBTREES_COUNT);
            let total_in_batch = usize::try_from(end_subtree - start_subtree).unwrap();
            let per_worker = total_in_batch.div_ceil(workers);
            let batch_results: Vec<Vec<BenchSubtree64>> = std::thread::scope(|scope| {
                let mut handles = Vec::with_capacity(workers);
                for w in 0..workers {
                    let s = start_subtree + u64::try_from(w * per_worker).unwrap();
                    if s >= end_subtree {
                        break;
                    }
                    let e = (s + u64::try_from(per_worker).unwrap()).min(end_subtree);
                    handles.push(scope.spawn(move || {
                        let mut out = Vec::with_capacity(usize::try_from(e - s).unwrap());
                        for idx in s..e {
                            out.push(build_bench_subtree64(idx));
                        }
                        out
                    }));
                }
                handles.into_iter().map(|h| h.join().unwrap()).collect()
            });

            let mut cur_idx = start_subtree;
            for chunk_vec in batch_results {
                for subtree in chunk_vec {
                    let in_l7 = cur_idx < l7_subtree_cutoff;
                    for &(hash, row, local_col) in &subtree.live {
                        let global_col = (cur_idx << (6 - row)) + local_col;
                        live_entries
                            .push((hash, Some(super::coord_to_stable_pos(row, global_col))));
                    }
                    if in_l7 && spend_pool_l7.len() < 120_000 && cur_idx.is_multiple_of(5) {
                        for leaf_i in 0..64u32 {
                            let (h, op, coin) = bench_seed_coin(cur_idx, leaf_i);
                            if subtree.live.iter().any(|&(lh, _, _)| lh == h) {
                                spend_pool_l7.push((op, coin));
                                break;
                            }
                        }
                    } else if !in_l7 && spend_pool_upper.len() < 40_000 && cur_idx.is_multiple_of(2)
                    {
                        for leaf_i in 0..64u32 {
                            let (h, op, coin) = bench_seed_coin(cur_idx, leaf_i);
                            if subtree.live.iter().any(|&(lh, _, _)| lh == h) {
                                spend_pool_upper.push((op, coin));
                                break;
                            }
                        }
                    }
                    for (buf, row) in row_slot_bufs.iter_mut().zip(&subtree.rows[..6]) {
                        buf.extend_from_slice(row);
                    }
                    row6_hashes.push(Some(subtree.root));
                    cur_idx += 1;
                }
            }

            for r in 0..6usize {
                let mut write_bufs: Vec<Vec<u8>> = Vec::new();
                let mut consumed = 0usize;
                while row_slot_bufs[r].len() - consumed >= config.slots_per_chunk {
                    let slice = &row_slot_bufs[r][consumed..consumed + config.slots_per_chunk];
                    let encoded = super::encode_hash_chunk(
                        u8::try_from(r).unwrap(),
                        row_chunk_indices[r],
                        slice,
                    )
                    .unwrap();
                    row_chunk_indices[r] += 1;
                    consumed += config.slots_per_chunk;
                    write_bufs.push(encoded);
                    if write_bufs.len() == crate::grid::WRITE_BATCH_BLOCKS_MAX {
                        let refs: Vec<(crate::grid::UserBlockKind, &[u8])> = write_bufs
                            .iter()
                            .map(|b| (crate::grid::UserBlockKind::Forest, b.as_slice()))
                            .collect();
                        let ptrs = grid.write_blocks(&refs).unwrap();
                        row_chunk_ptrs[r].extend(ptrs);
                        write_bufs.clear();
                    }
                }
                if !write_bufs.is_empty() {
                    let refs: Vec<(crate::grid::UserBlockKind, &[u8])> = write_bufs
                        .iter()
                        .map(|b| (crate::grid::UserBlockKind::Forest, b.as_slice()))
                        .collect();
                    let ptrs = grid.write_blocks(&refs).unwrap();
                    row_chunk_ptrs[r].extend(ptrs);
                }
                if consumed > 0 {
                    row_slot_bufs[r].drain(..consumed);
                }
            }
            start_subtree = end_subtree;
        }

        for r in 0..6usize {
            if !row_slot_bufs[r].is_empty() {
                let encoded = super::encode_hash_chunk(
                    u8::try_from(r).unwrap(),
                    row_chunk_indices[r],
                    &row_slot_bufs[r],
                )
                .unwrap();
                let ptr = grid
                    .write_block(crate::grid::UserBlockKind::Forest, &encoded)
                    .unwrap();
                row_chunk_ptrs[r].push(ptr);
                row_slot_bufs[r].clear();
            }
        }

        let mut upper_row_hashes = row6_hashes;
        let mut stump_roots_by_row: Vec<(u8, Option<super::Hash>)> = Vec::new();
        for (r, row_ptrs) in row_chunk_ptrs
            .iter_mut()
            .enumerate()
            .take(row_count)
            .skip(6)
        {
            if ((INITIAL_LEAVES >> r) & 1) == 1 {
                stump_roots_by_row
                    .push((u8::try_from(r).unwrap(), *upper_row_hashes.last().unwrap()));
            }
            for (chunk_idx, chunk) in upper_row_hashes.chunks(config.slots_per_chunk).enumerate() {
                let encoded = super::encode_hash_chunk(
                    u8::try_from(r).unwrap(),
                    u64::try_from(chunk_idx).unwrap(),
                    chunk,
                )
                .unwrap();
                let ptr = grid
                    .write_block(crate::grid::UserBlockKind::Forest, &encoded)
                    .unwrap();
                row_ptrs.push(ptr);
            }
            if r + 1 < row_count {
                let next_len = upper_row_hashes.len() / 2;
                let mut next = Vec::with_capacity(next_len);
                for i in 0..next_len {
                    let left = upper_row_hashes[2 * i].unwrap();
                    let right = upper_row_hashes[2 * i + 1].unwrap();
                    next.push(Some(super::parent_hash(left, right)));
                }
                upper_row_hashes = next;
            }
        }

        let mut row_roots = Vec::with_capacity(row_count);
        for (r, ptrs) in row_chunk_ptrs.into_iter().enumerate() {
            row_roots.push(bench_write_pointer_tree(
                &mut grid,
                u8::try_from(r).unwrap(),
                ptrs,
                config.ptr_fanout,
            ));
        }

        let live_leaves_count = u64::try_from(live_entries.len()).unwrap();
        assert_eq!(live_leaves_count, 21_500_000);
        let level_counts = [
            1_000usize, 2_000, 7_000, 25_000, 90_000, 375_000, 1_500_000, 19_500_000,
        ];
        assert_eq!(level_counts.iter().sum::<usize>(), live_entries.len());

        let mut slices: Vec<Vec<(super::Hash, Option<u64>)>> = Vec::with_capacity(8);
        let mut cursor = live_entries;
        for &count in level_counts.iter().rev() {
            let split_at = cursor.len() - count;
            slices.push(cursor.split_off(split_at));
        }
        slices.reverse();
        std::thread::scope(|scope| {
            for slice in &mut slices {
                scope.spawn(move || {
                    slice.sort_unstable_by_key(|&(k, _)| k);
                });
            }
        });

        let mut lsm_levels: super::LsmLevels = [None; super::LSM_LEVELS_MAX];
        for (idx, entries) in slices.iter().enumerate() {
            lsm_levels[idx] = Some(bench_write_lsm_level(&mut grid, entries, config));
        }
        drop(slices);

        stump_roots_by_row.reverse();
        let post_roots: Vec<Option<super::Hash>> =
            stump_roots_by_row.into_iter().map(|(_, h)| h).collect();
        let mut undo_ptrs = Vec::with_capacity(super::UNDO_HISTORY_MAX);
        let oldest_undo = INITIAL_HEIGHT - u32::try_from(super::UNDO_HISTORY_MAX).unwrap() + 1;
        for h in oldest_undo..=INITIAL_HEIGHT {
            let undo = super::ForestUndo {
                block_hash: *bench_creation_block_hash(h).as_byte_array(),
                prev_block_hash: *bench_creation_block_hash(h - 1).as_byte_array(),
                prev_num_leaves: INITIAL_LEAVES,
                prev_live_leaves_count: live_leaves_count,
                post_num_leaves: INITIAL_LEAVES,
                post_live_leaves_count: live_leaves_count,
                post_roots: post_roots.clone(),
                slot_changes: Vec::new(),
            };
            undo_ptrs.push(super::write_undo_node(&mut grid, h, &undo).unwrap());
        }

        let tip_hash = bench_creation_block_hash(INITIAL_HEIGHT);
        let manifest = super::ForestManifest {
            config,
            tip: Some(super::ForestTip {
                height: INITIAL_HEIGHT,
                block_hash: *tip_hash.as_byte_array(),
            }),
            num_leaves: INITIAL_LEAVES,
            live_leaves_count,
            undo_ptrs,
            row_roots,
            lsm_levels,
            proof_state: None,
        };
        let manifest_bytes = super::encode_manifest(&manifest).unwrap();
        let manifest_ptr = grid
            .write_block(crate::grid::UserBlockKind::Manifest, &manifest_bytes)
            .unwrap();
        grid.checkpoint(Some(manifest_ptr)).unwrap();
        let seed_elapsed = seed_started.elapsed();
        let initial_grid_blocks = grid.free_set().allocated_count();
        let grid_file_bytes = crate::storage::Storage::file_bytes(
            grid.storage(),
            crate::storage::FileId::UtreexoGrid,
        )
        .unwrap();
        drop(grid);

        let storage = BenchCountingStorage {
            inner: crate::storage::PosixUtreexoStorage::open(&temp_dir).unwrap(),
            read_sectors: std::sync::Arc::clone(&read_sectors),
            write_sectors: std::sync::Arc::clone(&write_sectors),
        };
        let grid = crate::grid::Grid::open(
            storage,
            crate::storage::FileId::UtreexoGrid,
            crate::utreexo_bridge::UTREEXO_GRID_BLOCKS_MAX,
        )
        .unwrap();
        let mut gf = super::GridForest::open(grid).unwrap();
        assert_eq!(gf.num_leaves(), INITIAL_LEAVES);
        assert_eq!(gf.live_leaves_count(), live_leaves_count);

        println!(
            "SEEDED: leaves={} live={} grid_blocks={} file_mib={:.1} seed_secs={:.2}",
            INITIAL_LEAVES,
            live_leaves_count,
            initial_grid_blocks,
            (grid_file_bytes as f64) / (1024.0 * 1024.0),
            seed_elapsed.as_secs_f64()
        );
        for (idx, meta_opt) in gf.committed_manifest.lsm_levels.iter().enumerate() {
            if let Some(meta) = meta_opt {
                println!(
                    "  L{}: entries={} tree_height={} has_filter={}",
                    idx,
                    meta.entry_count,
                    meta.tree_height,
                    meta.filter.is_some()
                );
            }
        }

        super::reset_grid_forest_read_stats();
        super::reset_grid_forest_memory_stats();
        read_sectors.store(0, std::sync::atomic::Ordering::Relaxed);
        write_sectors.store(0, std::sync::atomic::Ordering::Relaxed);

        let mut prev_hash = tip_hash;
        let mut shuffle_rng = 0x1234_5678_9abc_def0u64;
        for i in (1..spend_pool_l7.len()).rev() {
            shuffle_rng ^= shuffle_rng >> 12;
            shuffle_rng ^= shuffle_rng << 25;
            shuffle_rng ^= shuffle_rng >> 27;
            let j = usize::try_from(
                shuffle_rng.wrapping_mul(0x2545_f491_4f6c_dd1d) % u64::try_from(i + 1).unwrap(),
            )
            .unwrap();
            spend_pool_l7.swap(i, j);
        }
        for i in (1..spend_pool_upper.len()).rev() {
            shuffle_rng ^= shuffle_rng >> 12;
            shuffle_rng ^= shuffle_rng << 25;
            shuffle_rng ^= shuffle_rng >> 27;
            let j = usize::try_from(
                shuffle_rng.wrapping_mul(0x2545_f491_4f6c_dd1d) % u64::try_from(i + 1).unwrap(),
            )
            .unwrap();
            spend_pool_upper.swap(i, j);
        }
        let mut l7_cursor = 0usize;
        let mut upper_cursor = 0usize;
        let mut recent_coins: std::collections::VecDeque<(
            crate::transaction::NonNullOutPoint,
            crate::utxo_forest::ForestCoin,
        )> = std::collections::VecDeque::new();
        let mut bench_block_hashes: std::collections::BTreeMap<u32, bitcoin_hashes::sha256d::Hash> =
            std::collections::BTreeMap::new();
        let mut blocks_since_checkpoint = 0usize;
        let mut checkpoint_count = 0usize;

        let bench_started = std::time::Instant::now();
        for b in 0..bench_blocks {
            let height = INITIAL_HEIGHT + 1 + u32::try_from(b).unwrap();
            let height_nz = std::num::NonZeroU32::new(height).unwrap();

            let mut undo_pairs: Vec<(
                crate::transaction::NonNullOutPoint,
                crate::utxo_forest::ForestCoin,
            )> = Vec::with_capacity(BENCH_DELETES_PER_BLOCK);
            let recent_take = (BENCH_DELETES_PER_BLOCK / 20).min(recent_coins.len());
            for _ in 0..recent_take {
                undo_pairs.push(recent_coins.pop_front().unwrap());
            }
            let upper_take = BENCH_DELETES_PER_BLOCK / 5;
            for _ in 0..upper_take {
                undo_pairs.push(spend_pool_upper[upper_cursor].clone());
                upper_cursor += 1;
            }
            while undo_pairs.len() < BENCH_DELETES_PER_BLOCK {
                undo_pairs.push(spend_pool_l7[l7_cursor].clone());
                l7_cursor += 1;
            }

            let mut txs = Vec::with_capacity(BENCH_TXS_PER_BLOCK);
            let mut input_idx = 0usize;
            let mut output_idx = 0usize;
            for tx_i in 0..BENCH_TXS_PER_BLOCK {
                let remaining_txs = BENCH_TXS_PER_BLOCK - tx_i;
                let in_count = (undo_pairs.len() - input_idx).div_ceil(remaining_txs);
                let out_count = (BENCH_ADDS_PER_BLOCK - 1 - output_idx).div_ceil(remaining_txs);
                let inputs: Vec<crate::transaction::TxIn> = undo_pairs
                    [input_idx..input_idx + in_count]
                    .iter()
                    .map(|(op, _)| crate::transaction::TxIn {
                        previous_output: op.outpoint(),
                        script_sig: Vec::new(),
                        sequence: u32::MAX,
                        witness: crate::transaction::Witness::default(),
                    })
                    .collect();
                input_idx += in_count;
                let outputs: Vec<crate::transaction::TxOut> = (0..out_count)
                    .map(|k| crate::transaction::TxOut {
                        value: 5_000 + i64::try_from(output_idx + k).unwrap(),
                        script_pubkey: test_p2wpkh(
                            u32::try_from((b * 1000 + output_idx + k) % 251).unwrap(),
                        ),
                    })
                    .collect();
                output_idx += out_count;
                txs.push(crate::transaction::Transaction::new(2, inputs, outputs, height).unwrap());
            }
            assert_eq!(input_idx, BENCH_DELETES_PER_BLOCK);
            assert_eq!(output_idx, BENCH_ADDS_PER_BLOCK - 1);

            let block = make_simple_coinbase_block(
                height,
                prev_hash,
                vec![crate::transaction::TxOut {
                    value: 50_000,
                    script_pubkey: test_p2wpkh(height % 251),
                }],
                txs,
            );
            let block_hash = block.header.hash();
            let undo = crate::undo::encode_undo(block_hash, &undo_pairs, &[]);
            let stump_before = if b < 4 || b + 1 == bench_blocks {
                Some(gf.stump().unwrap())
            } else {
                None
            };
            let proof = gf
                .add_block(height_nz, &block, &undo, |h| {
                    bench_block_hashes
                        .get(&h.get())
                        .copied()
                        .or_else(|| Some(bench_creation_block_hash(h.get())))
                })
                .unwrap();
            if let Some(stump) = stump_before {
                let mut pairs: Vec<(u64, super::Hash)> = proof
                    .targets()
                    .iter()
                    .copied()
                    .zip(undo_pairs.iter().map(|(op, coin)| {
                        let bh = bench_block_hashes
                            .get(&coin.height().get())
                            .copied()
                            .unwrap_or_else(|| bench_creation_block_hash(coin.height().get()));
                        crate::utreexo_forest::utreexo_leaf_hash(
                            bh,
                            *op,
                            coin.height(),
                            coin.is_coinbase(),
                            coin.value(),
                            coin.script_pubkey().as_slice(),
                        )
                    }))
                    .collect();
                pairs.sort_unstable_by_key(|&(pos, _)| pos);
                let (targets, hashes): (Vec<u64>, Vec<super::Hash>) = pairs.into_iter().unzip();
                let utreexo_proof =
                    super::Proof::new(targets, proof.proof_hashes().to_vec()).unwrap();
                assert_eq!(stump.verify(&utreexo_proof, &hashes), Ok(()));
            }

            if let Some(txs) = &block.transactions {
                for tx in txs.rest.iter().take(25) {
                    let txid = tx.txid();
                    if let Some(out0) = tx.outputs().first() {
                        let op = crate::transaction::NonNullOutPoint::from_txid_vout(txid, 0);
                        let coin = crate::utxo_forest::ForestCoin::new(
                            crate::transaction::Amount::from_satoshis(out0.value).unwrap(),
                            crate::transaction::SpendableScript::new(out0.script_pubkey.clone())
                                .unwrap(),
                            height_nz,
                            false,
                            crate::utxo_forest::OutNum::new(
                                INITIAL_LEAVES + u64::try_from(b).unwrap(),
                            )
                            .unwrap(),
                        );
                        recent_coins.push_back((op, coin));
                    }
                }
            }

            bench_block_hashes.insert(height, block_hash);
            prev_hash = block_hash;
            blocks_since_checkpoint += 1;

            if blocks_since_checkpoint >= CHECKPOINT_BLOCKS_MAX
                || gf.dirty_entry_count() >= CHECKPOINT_DIRTY_ENTRIES_MAX
            {
                gf.checkpoint().unwrap();
                blocks_since_checkpoint = 0;
                checkpoint_count += 1;
            }
        }
        if gf.is_dirty() {
            gf.checkpoint().unwrap();
            checkpoint_count += 1;
        }
        let bench_elapsed = bench_started.elapsed();
        let stats = super::grid_forest_read_stats();
        let total_read_blocks = read_sectors.load(std::sync::atomic::Ordering::Relaxed)
            / u64::try_from(crate::grid::BLOCK_SECTORS).unwrap();
        let total_write_blocks = write_sectors.load(std::sync::atomic::Ordering::Relaxed)
            / u64::try_from(crate::grid::BLOCK_SECTORS).unwrap();

        let nb = bench_blocks as f64;
        let reads_per_block = (total_read_blocks as f64) / nb;
        let writes_per_block = (total_write_blocks as f64) / nb;
        let wall_bps = nb / bench_elapsed.as_secs_f64();
        let odirect_bps = SIGNET_DISK_READS_PER_SEC / reads_per_block.max(1e-9);

        println!(
            "=== BENCHMARK RESULT ({bench_blocks} blocks, {checkpoint_count} checkpoints) ==="
        );
        println!(
            "wall_secs={:.2} wall_blocks_per_sec={:.2} est_odirect_blocks_per_sec(3150_iops)={:.2}",
            bench_elapsed.as_secs_f64(),
            wall_bps,
            odirect_bps
        );
        println!(
            "total_read_blocks={} ({:.1}/block, {:.1} MiB/block) counted_stats_blocks={}",
            total_read_blocks,
            reads_per_block,
            reads_per_block * 64.0 / 1024.0,
            stats.total_blocks()
        );
        println!(
            "total_write_blocks={} ({:.1}/block, {:.1} MiB/block)",
            total_write_blocks,
            writes_per_block,
            writes_per_block * 64.0 / 1024.0
        );
        println!("READ BREAKDOWN (blocks/connected_block):");
        println!(
            "  lsm_index:             {:8.1} ({})",
            stats.lsm_index_blocks as f64 / nb,
            stats.lsm_index_blocks
        );
        println!(
            "  lsm_data_deletes:      {:8.1} ({})",
            stats.lsm_data_delete_blocks as f64 / nb,
            stats.lsm_data_delete_blocks
        );
        println!(
            "  lsm_data_adds:         {:8.1} ({})",
            stats.lsm_data_add_blocks as f64 / nb,
            stats.lsm_data_add_blocks
        );
        println!(
            "  lsm_filters:           {:8.1} ({})",
            stats.lsm_filter_blocks as f64 / nb,
            stats.lsm_filter_blocks
        );
        println!(
            "  forest_ptr:            {:8.1} ({})",
            stats.forest_ptr_blocks as f64 / nb,
            stats.forest_ptr_blocks
        );
        println!(
            "  forest_chunk:          {:8.1} ({})",
            stats.forest_chunk_blocks as f64 / nb,
            stats.forest_chunk_blocks
        );
        println!(
            "  forest_cow_ptr:        {:8.1} ({})",
            stats.forest_cow_ptr_blocks as f64 / nb,
            stats.forest_cow_ptr_blocks
        );
        println!(
            "  forest_cow_chunk:      {:8.1} ({})",
            stats.forest_cow_chunk_blocks as f64 / nb,
            stats.forest_cow_chunk_blocks
        );
        println!(
            "  undo:                  {:8.1} ({})",
            stats.undo_blocks as f64 / nb,
            stats.undo_blocks
        );
        println!(
            "  compaction_lsm_index:  {:8.1} ({})",
            stats.lsm_compaction_index_blocks as f64 / nb,
            stats.lsm_compaction_index_blocks
        );
        println!(
            "  compaction_lsm_data:   {:8.1} ({})",
            stats.lsm_compaction_data_blocks as f64 / nb,
            stats.lsm_compaction_data_blocks
        );
        println!(
            "  compaction_lsm_filter: {:8.1} ({})",
            stats.lsm_compaction_filter_blocks as f64 / nb,
            stats.lsm_compaction_filter_blocks
        );
        println!(
            "  manifest:              {:8.1} ({})",
            stats.manifest_blocks as f64 / nb,
            stats.manifest_blocks
        );

        assert_eq!(stats.total_blocks(), total_read_blocks);
        let mem_stats = super::grid_forest_memory_stats();
        println!(
            "MEMORY PEAK: total_mib={:.2} (limit={:.2}) compaction_scratch_mib={:.2} (limit={:.2})",
            mem_stats.peak_total_bytes as f64 / (1024.0 * 1024.0),
            super::GRID_FOREST_MEMORY_BYTES_MAX as f64 / (1024.0 * 1024.0),
            mem_stats.peak_compaction_scratch_bytes as f64 / (1024.0 * 1024.0),
            super::LSM_COMPACTION_SCRATCH_BYTES_MAX as f64 / (1024.0 * 1024.0),
        );
        assert!(mem_stats.peak_total_bytes <= super::GRID_FOREST_MEMORY_BYTES_MAX);
        assert!(mem_stats.peak_compaction_scratch_bytes <= super::LSM_COMPACTION_SCRATCH_BYTES_MAX);
        drop(gf);
        let _ = std::fs::remove_dir_all(&temp_dir);
    }

    #[test]
    fn lsm_sharded_filter_roundtrip_corruption_and_abort_releases_blocks() {
        let config = super::GridForestConfig {
            slots_per_chunk: 8,
            ptr_fanout: 4,
            lsm_entries_per_block: 4,
            lsm_index_fanout: 3,
            lsm_l0_entries_max: 8,
        };
        let disk = crate::storage::test_support::SimDisk::new();
        let storage = crate::storage::test_support::SharedSimStorage::new(disk);
        let mut grid = crate::grid::Grid::open(storage, TEST_GRID_FILE, 2048).unwrap();

        let mut entries: Vec<(super::Hash, Option<u64>)> = (1u64..=48)
            .map(|i| {
                let mut k = [0u8; 32];
                k[0..8].copy_from_slice(&i.to_be_bytes());
                k[31] = 1;
                (k, Some(super::coord_to_stable_pos(0, i)))
            })
            .collect();
        entries.sort_unstable_by_key(|&(k, _)| k);

        let mut writer = super::StreamingLsmTableWriter::with_filter_limits(
            config,
            true,
            16,
            64,
            super::LSM_FILTERS_BYTES_MAX,
        );
        let mut noop = |_: usize, _: usize| {};
        for &(k, v) in &entries {
            writer.push(&mut grid, k, v, &mut noop).unwrap();
        }
        let (meta, filter_opt) = writer.finish(&mut grid, &mut noop).unwrap().unwrap();
        let filter = filter_opt.expect("sharded filter built");
        match &filter {
            super::LsmFilter::Sharded(shards) => assert_eq!(shards.len(), 3),
            super::LsmFilter::Single(_) => panic!("expected sharded filter"),
        }
        let filter_ref = meta.filter.expect("filter ref persisted");
        let decoded_filter = super::read_lsm_filter(&grid, filter_ref).unwrap();
        assert_eq!(decoded_filter, filter);
        for &(k, _) in &entries {
            assert!(decoded_filter.contains(&k));
        }
        let mut beyond_max = [0xffu8; 32];
        assert!(!decoded_filter.contains(&beyond_max));
        beyond_max[0] = 0xfe;
        assert!(!decoded_filter.contains(&beyond_max));

        let mut filter_ptrs = Vec::new();
        super::collect_lsm_filter_pointers(&grid, filter_ref, &mut filter_ptrs).unwrap();
        assert_eq!(filter_ptrs.len(), 4);

        let corrupt =
            super::GridForestError::Corrupt(super::GridForestCorruptReason::LsmFilterBlock);
        let raw_root = grid
            .read_block(filter_ref.root, crate::grid::UserBlockKind::Filter)
            .unwrap();
        let super::LsmFilterRootBody::Sharded(valid_shards) =
            super::decode_lsm_filter_root(&raw_root, filter_ref.encoded_len).unwrap()
        else {
            panic!("expected sharded root");
        };

        let mut one_shard_bytes = Vec::new();
        one_shard_bytes.extend_from_slice(&super::LSM_FILTER_SHARDED_ROOT_MAGIC);
        one_shard_bytes.extend_from_slice(&valid_shards[0].filter.encoded_len.to_le_bytes());
        one_shard_bytes.extend_from_slice(&1u32.to_le_bytes());
        one_shard_bytes.extend_from_slice(&[0u8; 4]);
        one_shard_bytes.extend_from_slice(&valid_shards[0].max_key);
        super::encode_block_pointer(&mut one_shard_bytes, valid_shards[0].filter.root);
        one_shard_bytes.extend_from_slice(&valid_shards[0].filter.encoded_len.to_le_bytes());
        assert_eq!(
            super::decode_lsm_filter_root(&one_shard_bytes, valid_shards[0].filter.encoded_len),
            Err(corrupt)
        );

        let mut unsorted_shards = valid_shards.clone();
        unsorted_shards.swap(0, 1);
        let mut bad_order_bytes = Vec::new();
        bad_order_bytes.extend_from_slice(&super::LSM_FILTER_SHARDED_ROOT_MAGIC);
        bad_order_bytes.extend_from_slice(&filter_ref.encoded_len.to_le_bytes());
        bad_order_bytes
            .extend_from_slice(&u32::try_from(unsorted_shards.len()).unwrap().to_le_bytes());
        bad_order_bytes.extend_from_slice(&[0u8; 4]);
        for shard in &unsorted_shards {
            bad_order_bytes.extend_from_slice(&shard.max_key);
            super::encode_block_pointer(&mut bad_order_bytes, shard.filter.root);
            bad_order_bytes.extend_from_slice(&shard.filter.encoded_len.to_le_bytes());
        }
        assert_eq!(
            super::decode_lsm_filter_root(&bad_order_bytes, filter_ref.encoded_len),
            Err(corrupt)
        );

        let dup_addr_shards = vec![
            valid_shards[0],
            super::LsmFilterShardRef {
                max_key: valid_shards[1].max_key,
                filter: valid_shards[0].filter,
            },
        ];
        let dup_addr_len =
            super::LsmFilterLen::new(valid_shards[0].filter.encoded_len.bytes() * 2).unwrap();
        let dup_addr_bytes = super::encode_lsm_filter_root(
            dup_addr_len,
            &super::LsmFilterRootBody::Sharded(dup_addr_shards),
        );
        assert_eq!(
            super::decode_lsm_filter_root(&dup_addr_bytes, dup_addr_len),
            Err(corrupt)
        );

        let dup_idx = super::encode_lsm_index_block(
            1,
            &[
                (valid_shards[0].max_key, valid_shards[0].filter.root),
                (valid_shards[1].max_key, valid_shards[0].filter.root),
            ],
        )
        .unwrap();
        assert_eq!(
            super::decode_lsm_index_block(&dup_idx, 1, config.lsm_index_fanout),
            Err(super::GridForestError::Corrupt(
                super::GridForestCorruptReason::LsmIndexBlock
            ))
        );

        let mut mismatch_levels: super::LsmLevels = [None; super::LSM_LEVELS_MAX];
        let mut bad_max_meta = meta;
        bad_max_meta.max_key = [0xffu8; 32];
        mismatch_levels[0] = Some(bad_max_meta);
        assert_eq!(
            super::read_lsm_filters(&grid, &mismatch_levels),
            Err(corrupt)
        );

        let nested_shards = vec![
            super::LsmFilterShardRef {
                max_key: valid_shards[0].max_key,
                filter: filter_ref,
            },
            super::LsmFilterShardRef {
                max_key: valid_shards[1].max_key,
                filter: valid_shards[1].filter,
            },
        ];
        let nested_len = super::LsmFilterLen::new(
            filter_ref.encoded_len.bytes() + valid_shards[1].filter.encoded_len.bytes(),
        )
        .unwrap();
        let nested_root = grid
            .write_block(
                crate::grid::UserBlockKind::Filter,
                &super::encode_lsm_filter_root(
                    nested_len,
                    &super::LsmFilterRootBody::Sharded(nested_shards),
                ),
            )
            .unwrap();
        assert_eq!(
            super::read_lsm_filter(
                &grid,
                super::LsmFilterRef {
                    root: nested_root,
                    encoded_len: nested_len,
                }
            ),
            Err(corrupt)
        );

        grid.rollback();
        let free_before = grid.free_set().allocated_count();
        let mut abort_writer = super::StreamingLsmTableWriter::with_filter_limits(
            config,
            true,
            16,
            32,
            super::LSM_FILTERS_BYTES_MAX,
        );
        for &(k, v) in &entries {
            abort_writer.push(&mut grid, k, v, &mut noop).unwrap();
        }
        let (abort_meta, abort_filter) =
            abort_writer.finish(&mut grid, &mut noop).unwrap().unwrap();
        assert!(abort_meta.filter.is_none());
        assert!(abort_filter.is_none());
        grid.checkpoint(Some(abort_meta.root)).unwrap();
        let mut table_ptrs = Vec::new();
        super::collect_lsm_subtree_pointers(
            &grid,
            abort_meta.root,
            abort_meta.tree_height,
            config,
            &mut table_ptrs,
        )
        .unwrap();
        assert_eq!(
            grid.free_set().allocated_count(),
            free_before + super::usize_to_u64(table_ptrs.len())
        );

        let index_cache = std::cell::RefCell::new(super::LsmIndexCache::default());
        let mut read_scratch = crate::grid::RunScratch::new();
        let drained = super::read_lsm_table_entries_and_release(
            &mut grid,
            &abort_meta,
            config,
            &index_cache,
            &mut read_scratch,
        )
        .unwrap();
        assert_eq!(drained, entries);
        grid.checkpoint(None).unwrap();
        assert_eq!(grid.free_set().allocated_count(), free_before);
    }

    #[test]
    fn grid_forest_checkpoint_error_resets_caches_without_stale_entries() {
        let config = small_grid_config();
        let disk = crate::storage::test_support::SimDisk::new();
        let mut gf = open_sim_grid_forest(disk, 32, config);
        let initial_leaves: Vec<super::Hash> = (1u64..=16).map(leaf_hash).collect();
        gf.apply_block(0, &initial_leaves, &[]).unwrap();
        gf.checkpoint().unwrap();
        let committed_stump = gf.stump().unwrap();
        assert!(gf.get_coord(0, 0).unwrap().is_some());
        assert!(gf.forest_chunk_cache_bytes() > 0);

        let huge_adds: Vec<super::Hash> = (100u64..=400).map(leaf_hash).collect();
        gf.apply_block(1, &huge_adds, &[]).unwrap();
        let err = gf.checkpoint().unwrap_err();
        assert!(matches!(
            err,
            super::GridForestError::Write(crate::grid::GridWriteError::NoSpace)
        ));
        assert_eq!(gf.forest_chunk_cache_bytes(), 0);
        assert!(
            gf.forest_ptr_cache
                .borrow()
                .entries
                .keys()
                .all(|key| gf.grid().free_set().is_committed(key.pointer.address))
        );
        assert!(
            gf.lsm_index_cache
                .borrow()
                .entries
                .keys()
                .all(|key| gf.grid().free_set().is_committed(key.address))
        );
        gf.discard_uncommitted();
        assert_eq!(gf.stump().unwrap(), committed_stump);
        for (idx, &h) in initial_leaves.iter().enumerate() {
            assert_eq!(
                gf.get_coord(0, u64::try_from(idx).unwrap()).unwrap(),
                Some(h)
            );
            assert!(gf.leaf_position(h).unwrap().is_some());
        }
        assert!(gf.memory_bytes() <= super::GRID_FOREST_MEMORY_BYTES_MAX);
        verify_zero_block_leaks_and_scrub(&gf);
    }

    fn test_sorted_leaf_key(id: u64) -> super::Hash {
        let mut key = [0u8; 32];
        key[0..8].copy_from_slice(&id.to_be_bytes());
        key[8..16].copy_from_slice(&id.wrapping_mul(0x9e37_79b9_7f4a_7c15).to_le_bytes());
        key[31] = 1;
        key
    }

    fn test_internal_node_hash(row: u8, col: u64) -> super::Hash {
        let mut key = [0u8; 32];
        key[0] = row;
        key[1..9].copy_from_slice(&col.to_le_bytes());
        key[31] = 2;
        key
    }

    fn seed_posix_grid_forest_levels(
        temp_dir: &std::path::Path,
        num_leaves: u64,
        level_ranges: &[(usize, u64, u64)],
    ) -> super::GridForest<crate::storage::PosixUtreexoStorage> {
        let storage = crate::storage::PosixUtreexoStorage::open(temp_dir).unwrap();
        let config = super::GridForestConfig::DEFAULT;
        let mut grid = crate::grid::Grid::open(
            storage,
            crate::storage::FileId::UtreexoGrid,
            crate::utreexo_bridge::UTREEXO_GRID_BLOCKS_MAX,
        )
        .unwrap();

        let row_count = usize::from(super::row_count_for_leaves(num_leaves));
        let mut row_roots = Vec::with_capacity(row_count);
        let spc = config.slots_per_chunk;
        let spc_u64 = super::usize_to_u64(spc);
        let mut write_bufs: Vec<Vec<u8>> = Vec::with_capacity(crate::grid::WRITE_BATCH_BLOCKS_MAX);
        for row_usize in 0..row_count {
            let row = u8::try_from(row_usize).unwrap();
            let row_len = num_leaves >> row;
            let total_chunks = row_len.div_ceil(spc_u64);
            let mut chunk_ptrs = Vec::with_capacity(usize::try_from(total_chunks).unwrap());
            for chunk_idx in 0..total_chunks {
                let start = chunk_idx * spc_u64;
                let count = usize::try_from((row_len - start).min(spc_u64)).unwrap();
                let mut slots = Vec::with_capacity(count);
                if row == 0 {
                    for offset in 0..count {
                        slots.push(Some(test_sorted_leaf_key(
                            start + super::usize_to_u64(offset),
                        )));
                    }
                } else {
                    for offset in 0..count {
                        slots.push(Some(test_internal_node_hash(
                            row,
                            start + super::usize_to_u64(offset),
                        )));
                    }
                }
                write_bufs.push(super::encode_hash_chunk(row, chunk_idx, &slots).unwrap());
                if write_bufs.len() == crate::grid::WRITE_BATCH_BLOCKS_MAX {
                    let refs: Vec<(crate::grid::UserBlockKind, &[u8])> = write_bufs
                        .iter()
                        .map(|b| (crate::grid::UserBlockKind::Forest, b.as_slice()))
                        .collect();
                    chunk_ptrs.extend(grid.write_blocks(&refs).unwrap());
                    write_bufs.clear();
                }
            }
            if !write_bufs.is_empty() {
                let refs: Vec<(crate::grid::UserBlockKind, &[u8])> = write_bufs
                    .iter()
                    .map(|b| (crate::grid::UserBlockKind::Forest, b.as_slice()))
                    .collect();
                chunk_ptrs.extend(grid.write_blocks(&refs).unwrap());
                write_bufs.clear();
            }
            row_roots.push(bench_write_pointer_tree(
                &mut grid,
                row,
                chunk_ptrs,
                config.ptr_fanout,
            ));
        }

        let mut lsm_levels: super::LsmLevels = [None; super::LSM_LEVELS_MAX];
        let mut live_leaves_count = 0u64;
        let mut noop = |_: usize, _: usize| {};
        for &(level_idx, start_id, count) in level_ranges {
            assert!(count >= 1);
            let mut writer = super::StreamingLsmTableWriter::new(config, false, 0);
            for offset in 0..count {
                let id = start_id + offset;
                writer
                    .push(
                        &mut grid,
                        test_sorted_leaf_key(id),
                        Some(super::coord_to_stable_pos(0, id)),
                        &mut noop,
                    )
                    .unwrap();
            }
            let (meta, _) = writer.finish(&mut grid, &mut noop).unwrap().unwrap();
            lsm_levels[level_idx] = Some(meta);
            live_leaves_count += count;
        }
        assert_eq!(live_leaves_count, num_leaves);

        let manifest = super::ForestManifest {
            config,
            tip: Some(super::ForestTip {
                height: 1,
                block_hash: [0x11; 32],
            }),
            num_leaves,
            live_leaves_count,
            undo_ptrs: Vec::new(),
            row_roots,
            lsm_levels,
            proof_state: None,
        };
        let manifest_bytes = super::encode_manifest(&manifest).unwrap();
        let manifest_ptr = grid
            .write_block(crate::grid::UserBlockKind::Manifest, &manifest_bytes)
            .unwrap();
        grid.checkpoint(Some(manifest_ptr)).unwrap();
        super::GridForest::open(grid).unwrap()
    }

    fn assert_zero_posix_block_leaks(gf: &super::GridForest<crate::storage::PosixUtreexoStorage>) {
        let ptrs = gf.committed_block_pointers().unwrap();
        let mut unique_addrs = std::collections::BTreeSet::new();
        for ptr in &ptrs {
            assert!(unique_addrs.insert(ptr.address));
            assert!(gf.grid().free_set().is_allocated(ptr.address));
            assert!(gf.grid().free_set().is_committed(ptr.address));
        }
        let expected_allocated = (ptrs.len() + gf.grid().free_set().chunk_count()) as u64;
        assert_eq!(gf.grid().free_set().allocated_count(), expected_allocated);
        assert_eq!(gf.grid().free_set().pending_release_count(), 0);
    }

    #[test]
    fn grid_forest_posix_large_compaction_memory_stays_under_limit() {
        let unique = format!(
            "elo-utreexo-mem-bound-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        );
        let dir_l6 = std::env::temp_dir().join(format!("{unique}-l6"));
        let dir_l7 = std::env::temp_dir().join(format!("{unique}-l7"));
        struct TempDirGuard(std::path::PathBuf);
        impl Drop for TempDirGuard {
            fn drop(&mut self) {
                let _ = std::fs::remove_dir_all(&self.0);
            }
        }
        std::fs::create_dir_all(&dir_l6).unwrap();
        std::fs::create_dir_all(&dir_l7).unwrap();
        let _guard_l6 = TempDirGuard(dir_l6.clone());
        let _guard_l7 = TempDirGuard(dir_l7.clone());

        let l6_ranges = [
            (0usize, 0u64, 1_024u64),
            (1, 1_024, 4_096),
            (2, 5_120, 16_384),
            (3, 21_504, 65_536),
            (4, 87_040, 262_144),
            (5, 349_184, 700_000),
            (6, 1_049_184, 100_000),
        ];
        let l6_initial_leaves: u64 = l6_ranges.iter().map(|&(_, _, c)| c).sum();
        assert_eq!(l6_initial_leaves, 1_149_184);
        let mut gf_l6 = seed_posix_grid_forest_levels(&dir_l6, l6_initial_leaves, &l6_ranges);
        assert!(gf_l6.roots().is_ok());

        super::reset_grid_forest_memory_stats();
        let added_l6 = test_sorted_leaf_key(l6_initial_leaves);
        gf_l6
            .apply_block_with_hash(2, [0x22; 32], [0x11; 32], &[added_l6], &[])
            .unwrap();
        gf_l6.checkpoint().unwrap();
        let l6_mem = super::grid_forest_memory_stats();

        assert!(l6_mem.peak_compaction_scratch_bytes > 0);
        assert!(l6_mem.peak_compaction_scratch_bytes <= super::LSM_COMPACTION_SCRATCH_BYTES_MAX);
        assert!(l6_mem.peak_total_bytes <= super::GRID_FOREST_MEMORY_BYTES_MAX);
        assert!(l6_mem.peak_total_bytes <= crate::utreexo_bridge::BRIDGE_MEMORY_BYTES_MAX);
        for level in &gf_l6.committed_manifest.lsm_levels[..6] {
            assert!(level.is_none());
        }
        let l6_meta = gf_l6.committed_manifest.lsm_levels[6].expect("compacted into L6");
        assert_eq!(l6_meta.entry_count, l6_initial_leaves + 1);
        assert!(l6_meta.filter.is_some());
        match gf_l6.committed_lsm_filters[6].as_deref() {
            Some(super::LsmFilter::Sharded(shards)) => {
                assert_eq!(
                    shards.len(),
                    usize::try_from(l6_initial_leaves + 1)
                        .unwrap()
                        .div_ceil(super::LSM_FILTER_SHARD_KEYS_MAX)
                );
            }
            other => panic!("expected sharded L6 filter, got {other:?}"),
        }
        assert_zero_posix_block_leaks(&gf_l6);
        for sample_id in [0u64, 1_024, 262_144, 524_288, 1_049_184, l6_initial_leaves] {
            assert_eq!(
                gf_l6
                    .leaf_position(test_sorted_leaf_key(sample_id))
                    .unwrap(),
                Some(sample_id)
            );
        }
        drop(gf_l6);

        let reopened_grid = crate::grid::Grid::open(
            crate::storage::PosixUtreexoStorage::open(&dir_l6).unwrap(),
            crate::storage::FileId::UtreexoGrid,
            crate::utreexo_bridge::UTREEXO_GRID_BLOCKS_MAX,
        )
        .unwrap();
        let reopened_l6 = super::GridForest::open(reopened_grid).unwrap();
        assert!(matches!(
            reopened_l6.committed_lsm_filters[6].as_deref(),
            Some(super::LsmFilter::Sharded(_))
        ));
        assert_eq!(
            reopened_l6.leaf_position(added_l6).unwrap(),
            Some(l6_initial_leaves)
        );
        drop(reopened_l6);
        let _ = std::fs::remove_dir_all(&dir_l6);

        let l7_ranges = [
            (0usize, 0u64, 1_024u64),
            (1, 1_024, 4_096),
            (2, 5_120, 16_384),
            (3, 21_504, 65_536),
            (4, 87_040, 262_144),
            (5, 349_184, 1_048_576),
            (6, 1_397_760, 2_800_000),
            (7, 4_197_760, 100_000),
        ];
        let l7_initial_leaves: u64 = l7_ranges.iter().map(|&(_, _, c)| c).sum();
        assert_eq!(l7_initial_leaves, 4_297_760);
        let mut gf_l7 = seed_posix_grid_forest_levels(&dir_l7, l7_initial_leaves, &l7_ranges);
        assert!(gf_l7.roots().is_ok());

        super::reset_grid_forest_memory_stats();
        let added_l7 = test_sorted_leaf_key(l7_initial_leaves);
        gf_l7
            .apply_block_with_hash(2, [0x22; 32], [0x11; 32], &[added_l7], &[])
            .unwrap();
        gf_l7.checkpoint().unwrap();
        let l7_mem = super::grid_forest_memory_stats();

        assert!(l7_mem.peak_compaction_scratch_bytes > 0);
        assert!(l7_mem.peak_compaction_scratch_bytes <= super::LSM_COMPACTION_SCRATCH_BYTES_MAX);
        assert!(l7_mem.peak_total_bytes <= super::GRID_FOREST_MEMORY_BYTES_MAX);
        assert!(l7_mem.peak_total_bytes <= crate::utreexo_bridge::BRIDGE_MEMORY_BYTES_MAX);
        for level in &gf_l7.committed_manifest.lsm_levels[..7] {
            assert!(level.is_none());
        }
        let l7_meta = gf_l7.committed_manifest.lsm_levels[7].expect("compacted into L7");
        assert_eq!(l7_meta.entry_count, l7_initial_leaves + 1);
        assert!(l7_meta.filter.is_none());
        assert!(gf_l7.committed_lsm_filters[7].is_none());
        assert_zero_posix_block_leaks(&gf_l7);
        for sample_id in [0u64, 349_184, 1_397_760, 4_197_760, l7_initial_leaves] {
            assert_eq!(
                gf_l7
                    .leaf_position(test_sorted_leaf_key(sample_id))
                    .unwrap(),
                Some(sample_id)
            );
        }
        drop(gf_l7);
        let _ = std::fs::remove_dir_all(&dir_l7);
    }

    #[test]
    fn grid_forest_trim_caches_for_budget_evicts_lower_tier_first_and_keeps_limit() {
        let config = small_grid_config();
        let disk = crate::storage::test_support::SimDisk::new();
        let mut gf = open_sim_grid_forest(disk, 4096, config);
        let adds: Vec<super::Hash> = (1u64..=64).map(leaf_hash).collect();
        gf.apply_block(0, &adds, &[]).unwrap();
        gf.checkpoint().unwrap();

        let one_chunk_bytes = super::CompactHashChunk::estimated_bytes(8);
        *gf.forest_chunk_cache.borrow_mut() =
            super::ForestChunkCache::new(64, 8, one_chunk_bytes * 6, one_chunk_bytes * 3);
        let upper_min = gf.forest_chunk_cache.borrow().upper_min_row;
        assert!(upper_min >= 1);
        for col in (0u64..24).step_by(8) {
            assert!(gf.get_coord(0, col).unwrap().is_some());
        }
        assert!(gf.get_coord(upper_min, 0).unwrap().is_some());
        let initial_chunk_bytes = gf.forest_chunk_cache_bytes();
        assert!(initial_chunk_bytes >= one_chunk_bytes * 3);

        let target_chunk_bytes = one_chunk_bytes;
        gf.forest_chunk_cache
            .borrow_mut()
            .evict_to_bytes(target_chunk_bytes);
        assert!(gf.forest_chunk_cache_bytes() <= target_chunk_bytes);
        assert!(gf.forest_chunk_cache.borrow().contains(upper_min, 0));

        for col in (0u64..16).step_by(8) {
            assert!(gf.get_coord(0, col).unwrap().is_some());
        }
        assert!(gf.forest_chunk_cache_bytes() > 0);
        let filter_bytes = super::lsm_filters_memory_bytes(&gf.committed_lsm_filters);
        let reserve = super::GRID_FOREST_MEMORY_BYTES_MAX - filter_bytes - one_chunk_bytes;
        gf.trim_caches_for_budget(reserve);
        assert!(
            gf.resident_memory_bytes().saturating_add(reserve)
                <= super::GRID_FOREST_MEMORY_BYTES_MAX
        );
        assert!(gf.forest_chunk_cache_bytes() <= one_chunk_bytes);

        let more: Vec<super::Hash> = (65u64..=80).map(leaf_hash).collect();
        gf.apply_block(1, &more, &[]).unwrap();
        gf.checkpoint().unwrap();
        assert!(gf.memory_bytes() <= super::GRID_FOREST_MEMORY_BYTES_MAX);
        verify_zero_block_leaks_and_scrub(&gf);
    }
}
