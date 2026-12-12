use crate::serialize::{Decode, Encode};

pub(crate) type Hash = [u8; 32];

pub(crate) const FOREST_ROWS_MAX: u8 = 62;

pub(crate) const LEAVES_MAX: u64 = 1u64 << FOREST_ROWS_MAX;

pub(crate) const PROOF_TARGETS_MAX: usize = 65_536;

pub(crate) const PROOF_HASHES_MAX: usize = 262_144;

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
pub(crate) enum Error {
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

#[cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "wired to bridge consumer in follow-up slices of #123"
    )
)]
pub(crate) fn sha512_256(data: &[u8]) -> Hash {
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

#[cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "wired to bridge consumer in follow-up slices of #123"
    )
)]
pub(crate) fn parent_hash(left: Hash, right: Hash) -> Hash {
    let mut buffer = [0u8; 64];
    buffer[..32].copy_from_slice(&left);
    buffer[32..].copy_from_slice(&right);
    sha512_256(&buffer)
}

fn forest_rows(num_leaves: u64) -> u8 {
    assert!(num_leaves <= LEAVES_MAX);
    if num_leaves <= 1 {
        0
    } else {
        let rows = u8::try_from(u64::BITS - (num_leaves - 1).leading_zeros())
            .expect("forest rows fit in u8");
        assert!(rows <= FOREST_ROWS_MAX);
        rows
    }
}

fn max_position_count(rows: u8) -> u64 {
    assert!(rows <= FOREST_ROWS_MAX);
    (1u64 << (rows + 1)) - 1
}

fn row_offset(row: u8, rows: u8) -> u64 {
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

fn pos_to_row_col(pos: u64, num_leaves: u64) -> Option<(u8, u64)> {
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

fn row_col_to_pos(row: u8, col: u64, rows: u8) -> u64 {
    assert!(row <= rows);
    assert!(rows <= FOREST_ROWS_MAX);
    assert!(col < (1u64 << (rows - row)));
    let pos = row_offset(row, rows) + col;
    assert_eq!(detect_row(pos, rows), row);
    pos
}

fn parent_pos(pos: u64, rows: u8) -> u64 {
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

fn check_add_capacity(num_leaves: u64, adds_len: usize) -> Result<u64, Error> {
    assert!(num_leaves <= LEAVES_MAX);
    let adds_u64 = u64::try_from(adds_len).expect("adds length fits in u64");
    match num_leaves.checked_add(adds_u64) {
        Some(next) if next <= LEAVES_MAX => Ok(next),
        _ => Err(Error::ForestFull),
    }
}

fn root_position(num_leaves: u64, row: u8, rows: u8) -> u64 {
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

fn root_count_for_leaves(num_leaves: u64) -> usize {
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

fn validate_strictly_increasing(targets: &[u64]) -> Result<(), Error> {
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

fn merge_sorted_pos_values<T>(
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

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Proof {
    targets: Vec<u64>,
    hashes: Vec<Hash>,
}

#[cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "wired to bridge consumer in follow-up slices of #123"
    )
)]
impl Proof {
    pub(crate) fn new(targets: Vec<u64>, hashes: Vec<Hash>) -> Result<Self, Error> {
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

    pub(crate) fn targets(&self) -> &[u64] {
        &self.targets
    }

    pub(crate) fn hashes(&self) -> &[Hash] {
        &self.hashes
    }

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
pub(crate) struct Stump {
    roots: Vec<Option<Hash>>,
    num_leaves: u64,
}

#[cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "wired to bridge consumer in follow-up slices of #123"
    )
)]
impl Stump {
    pub(crate) fn new() -> Self {
        Self {
            roots: Vec::new(),
            num_leaves: 0,
        }
    }

    pub(crate) fn from_parts(roots: Vec<Option<Hash>>, num_leaves: u64) -> Result<Self, Error> {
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

    pub(crate) fn roots(&self) -> &[Option<Hash>] {
        &self.roots
    }

    pub(crate) fn num_leaves(&self) -> u64 {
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

        let rows = forest_rows(self.num_leaves);
        let row_count = usize::from(rows) + 1;
        let mut targets_by_row: Vec<Vec<(u64, Hash)>> = vec![Vec::new(); row_count];
        let mut dels_by_row: Vec<Vec<u64>> = vec![Vec::new(); row_count];
        for (&pos, &hash) in proof.targets.iter().zip(target_hashes) {
            let Some((row, _)) = pos_to_row_col(pos, self.num_leaves) else {
                return Err(Error::InvalidPosition(pos));
            };
            targets_by_row[usize::from(row)].push((pos, hash));
            dels_by_row[usize::from(row)].push(pos);
        }

        let mut known_siblings = std::collections::BTreeMap::new();
        let mut proof_index: usize = 0;
        let mut current: Vec<(u64, Hash)> = Vec::new();
        for (row_usize, row_targets) in targets_by_row.into_iter().enumerate() {
            let row = u8::try_from(row_usize).expect("row index fits in u8");
            current = merge_sorted_pos_values(current, row_targets)?;
            let root_pos = (((self.num_leaves >> row) & 1) == 1)
                .then(|| root_position(self.num_leaves, row, rows));
            let mut next = Vec::with_capacity(current.len());
            let mut iter = current.into_iter().peekable();
            while let Some((pos, hash)) = iter.next() {
                if root_pos == Some(pos) {
                    let root_idx = root_index_for_row(self.num_leaves, row);
                    if self.roots[root_idx] != Some(hash) {
                        return Err(Error::InvalidProof);
                    }
                } else if (pos & 1) == 0
                    && iter
                        .peek()
                        .is_some_and(|&(next_pos, _)| next_pos == pos + 1)
                {
                    let (_, right_hash) = iter.next().expect("peeked sibling exists");
                    next.push((parent_pos(pos, rows), parent_hash(hash, right_hash)));
                } else {
                    let Some(&sibling_hash) = proof.hashes.get(proof_index) else {
                        return Err(Error::InvalidProof);
                    };
                    proof_index += 1;
                    let sibling_pos = pos ^ 1;
                    known_siblings.insert(sibling_pos, sibling_hash);
                    let combined = if (pos & 1) == 0 {
                        parent_hash(hash, sibling_hash)
                    } else {
                        parent_hash(sibling_hash, hash)
                    };
                    next.push((parent_pos(pos, rows), combined));
                }
            }
            current = next;
        }
        assert!(current.is_empty());
        if proof_index != proof.hashes.len() {
            return Err(Error::InvalidProof);
        }
        Ok(VerifiedProof {
            dels_by_row,
            known_siblings,
        })
    }

    pub(crate) fn verify(&self, proof: &Proof, target_hashes: &[Hash]) -> Result<(), Error> {
        let _ = self.verify_and_collect(proof, target_hashes)?;
        Ok(())
    }

    pub(crate) fn add(&mut self, adds: &[Hash]) -> Result<(), Error> {
        let empty = Proof {
            targets: Vec::new(),
            hashes: Vec::new(),
        };
        self.modify(adds, &[], &empty)
    }

    pub(crate) fn delete(&mut self, target_hashes: &[Hash], proof: &Proof) -> Result<(), Error> {
        self.modify(&[], target_hashes, proof)
    }

    pub(crate) fn modify(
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
                assert!(dels.windows(2).all(|pair| pair[0] < pair[1]));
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

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct SlotChange {
    row: u8,
    col: u64,
    previous: Option<Hash>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ForestUndo {
    prev_num_leaves: u64,
    prev_live_leaves_count: u64,
    post_num_leaves: u64,
    post_live_leaves_count: u64,
    post_roots: Vec<Option<Hash>>,
    slot_changes: Vec<SlotChange>,
}

#[cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "wired to bridge consumer in follow-up slices of #123"
    )
)]
impl ForestUndo {
    pub(crate) fn prev_num_leaves(&self) -> u64 {
        self.prev_num_leaves
    }

    pub(crate) fn post_num_leaves(&self) -> u64 {
        self.post_num_leaves
    }
}

struct UndoRecorder {
    prev_num_leaves: u64,
    prev_live_leaves_count: u64,
    saved: std::collections::BTreeMap<(u8, u64), Option<Hash>>,
}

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
            prev_num_leaves: self.prev_num_leaves,
            prev_live_leaves_count: self.prev_live_leaves_count,
            post_num_leaves: forest.num_leaves,
            post_live_leaves_count: forest.live_leaves_count,
            post_roots: forest.stump().roots,
            slot_changes,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Forest {
    rows: Vec<Vec<Option<Hash>>>,
    num_leaves: u64,
    live_leaves_count: u64,
}

#[cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "wired to bridge consumer in follow-up slices of #123"
    )
)]
impl Forest {
    pub(crate) fn new() -> Self {
        Self {
            rows: Vec::new(),
            num_leaves: 0,
            live_leaves_count: 0,
        }
    }

    pub(crate) fn num_leaves(&self) -> u64 {
        self.num_leaves
    }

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
        if self.get_coord(row, col).is_none() {
            return false;
        }
        if row == 0 {
            return true;
        }
        let left_col = col << 1;
        let has_left = self.get_coord(row - 1, left_col).is_some();
        let has_right = self.get_coord(row - 1, left_col + 1).is_some();
        assert_eq!(has_left, has_right);
        !has_left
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
        let expected_roots = root_count_for_leaves(self.num_leaves);
        let mut roots = Vec::with_capacity(expected_roots);
        for row_usize in (0..self.rows.len()).rev() {
            let row = u8::try_from(row_usize).expect("row index fits in u8");
            if ((self.num_leaves >> row) & 1) == 1 {
                let col = (self.num_leaves >> row) - 1;
                roots.push(self.get_coord(row, col));
            }
        }
        assert_eq!(roots.len(), expected_roots);
        Stump {
            roots,
            num_leaves: self.num_leaves,
        }
    }

    fn promote_subtree(&mut self, src_row: u8, src_col: u64, undo: &mut UndoRecorder) {
        assert!(src_row < FOREST_ROWS_MAX);
        assert!((usize::from(src_row) + 1) < self.rows.len());
        let mut moves = vec![(src_col, src_col >> 1)];
        for current_row in (0..=src_row).rev() {
            let mut next_moves = Vec::new();
            for (from_col, to_col) in moves {
                let hash = self.get_coord(current_row, from_col);
                assert!(hash.is_some());
                self.set_coord(current_row, from_col, None, undo);
                self.set_coord(current_row + 1, to_col, hash, undo);
                if current_row > 0 {
                    let left_src = from_col << 1;
                    let right_src = left_src + 1;
                    let has_left = self.get_coord(current_row - 1, left_src).is_some();
                    let has_right = self.get_coord(current_row - 1, right_src).is_some();
                    assert_eq!(has_left, has_right);
                    if has_left {
                        let left_dst = to_col << 1;
                        next_moves.push((left_src, left_dst));
                        next_moves.push((right_src, left_dst + 1));
                    }
                }
            }
            if next_moves.is_empty() {
                break;
            }
            moves = next_moves;
        }
    }

    fn validate_delete_targets(&self, deletes: &[u64]) -> Result<Vec<(u8, u64)>, Error> {
        validate_strictly_increasing(deletes)?;
        let mut coords = Vec::with_capacity(deletes.len());
        for &pos in deletes {
            let Some((row, col)) = pos_to_row_col(pos, self.num_leaves) else {
                return Err(Error::InvalidPosition(pos));
            };
            if !self.is_leaf_coord(row, col) {
                return Err(Error::TargetNotLeaf(pos));
            }
            coords.push((row, col));
        }
        Ok(coords)
    }

    pub(crate) fn add(&mut self, adds: &[Hash]) -> Result<ForestUndo, Error> {
        self.modify(adds, &[])
    }

    pub(crate) fn delete(&mut self, deletes: &[u64]) -> Result<ForestUndo, Error> {
        self.modify(&[], deletes)
    }

    pub(crate) fn modify(&mut self, adds: &[Hash], deletes: &[u64]) -> Result<ForestUndo, Error> {
        self.assert_row_lengths();
        let expected_num_leaves = check_add_capacity(self.num_leaves, adds.len())?;
        let delete_coords = self.validate_delete_targets(deletes)?;
        let mut undo = UndoRecorder::new(self);

        let row_count = self.rows.len();
        let mut dels_by_row: Vec<Vec<u64>> = vec![Vec::new(); row_count];
        for (row, col) in delete_coords {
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
                    self.set_coord(row, col, None, &mut undo);
                    self.set_coord(row, col + 1, None, &mut undo);
                    dels_by_row[row_usize + 1].push(col >> 1);
                } else if root_col == Some(col) {
                    self.set_coord(row, col, None, &mut undo);
                } else {
                    let sibling_col = col ^ 1;
                    self.set_coord(row, col, None, &mut undo);
                    self.promote_subtree(row, sibling_col, &mut undo);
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
                let left_hash = self
                    .get_coord(row, left_col)
                    .expect("left child exists when rehashing parent");
                let right_hash = self
                    .get_coord(row, left_col + 1)
                    .expect("right child exists when rehashing parent");
                self.set_coord(
                    row + 1,
                    parent_col,
                    Some(parent_hash(left_hash, right_hash)),
                    &mut undo,
                );
                modified_by_row[row_usize + 1].insert(parent_col);
            }
        }
        let deletes_count = u64::try_from(deletes.len()).expect("deletes length fits in u64");
        assert!(self.live_leaves_count >= deletes_count);
        self.live_leaves_count -= deletes_count;

        for &leaf in adds {
            let mut col = self.num_leaves;
            if self.rows.is_empty() {
                self.rows.push(Vec::new());
            }
            self.rows[0].push(Some(leaf));
            let mut height: u8 = 0;
            while ((self.num_leaves >> height) & 1) == 1 {
                assert!(height < FOREST_ROWS_MAX);
                let right_col = col;
                let left_col = right_col - 1;
                let parent_row = height + 1;
                let parent_col = right_col >> 1;
                if self.rows.len() <= usize::from(parent_row) {
                    self.rows.push(Vec::new());
                }
                self.rows[usize::from(parent_row)].push(None);
                match self.get_coord(height, left_col) {
                    Some(left_hash) => {
                        let right_hash = self
                            .get_coord(height, right_col)
                            .expect("right subtree root exists during add carry");
                        self.set_coord(
                            parent_row,
                            parent_col,
                            Some(parent_hash(left_hash, right_hash)),
                            &mut undo,
                        );
                    }
                    None => {
                        self.promote_subtree(height, right_col, &mut undo);
                    }
                }
                col = parent_col;
                height += 1;
            }
            self.num_leaves += 1;
            self.live_leaves_count += 1;
        }

        assert_eq!(self.num_leaves, expected_num_leaves);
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

        let prev_row_count = if undo.prev_num_leaves == 0 {
            0
        } else {
            usize::try_from(u64::BITS - undo.prev_num_leaves.leading_zeros())
                .expect("row count fits in usize")
        };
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
        if targets.len() > targets_max {
            return Err(Error::TooManyTargets {
                count: targets.len(),
                max: targets_max,
            });
        }
        let coords = self.validate_delete_targets(targets)?;
        assert_eq!(coords.len(), targets.len());
        let rows = forest_rows(self.num_leaves);
        let row_count = usize::from(rows) + 1;
        let mut targets_by_row: Vec<Vec<(u64, ())>> = vec![Vec::new(); row_count];
        for (&pos, &(row, _)) in targets.iter().zip(&coords) {
            targets_by_row[usize::from(row)].push((pos, ()));
        }

        let mut proof_hashes = Vec::new();
        let mut current: Vec<(u64, ())> = Vec::new();
        for (row_usize, row_targets) in targets_by_row.into_iter().enumerate() {
            let row = u8::try_from(row_usize).expect("row index fits in u8");
            current = merge_sorted_pos_values(current, row_targets)?;
            let root_pos = (((self.num_leaves >> row) & 1) == 1)
                .then(|| root_position(self.num_leaves, row, rows));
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
                    next.push((parent_pos(pos, rows), ()));
                } else {
                    if proof_hashes.len() >= hashes_max {
                        return Err(Error::TooManyProofHashes {
                            count: proof_hashes.len() + 1,
                            max: hashes_max,
                        });
                    }
                    let sibling_pos = pos ^ 1;
                    let (sib_row, sib_col) = pos_to_row_col(sibling_pos, self.num_leaves)
                        .expect("non-root node always has an in-bounds sibling");
                    let sibling_hash = self
                        .get_coord(sib_row, sib_col)
                        .expect("sibling of live proof node exists in forest");
                    proof_hashes.push(sibling_hash);
                    next.push((parent_pos(pos, rows), ()));
                }
            }
            current = next;
        }
        assert!(current.is_empty());
        assert!(proof_hashes.len() <= hashes_max);
        Proof::new(targets.to_vec(), proof_hashes)
    }

    #[cfg_attr(false, mutants::skip)]
    fn assert_row_lengths(&self) {
        assert!(self.num_leaves <= LEAVES_MAX);
        if self.num_leaves == 0 {
            assert!(self.rows.is_empty());
            assert_eq!(self.live_leaves_count, 0);
        } else {
            let expected_rows = usize::try_from(u64::BITS - self.num_leaves.leading_zeros())
                .expect("row count fits in usize");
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
        reason = "wired to bridge consumer in follow-up slices of #123"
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

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct BlockTtlRecord {
    height: u32,
    ttls: Vec<LeafTtl>,
}

#[cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "wired to bridge consumer in follow-up slices of #123"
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
        assert!(
            super::Proof::new(
                targets_for_max_hashes.clone(),
                vec![[0u8; 32]; super::PROOF_HASHES_MAX]
            )
            .is_ok()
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
}
