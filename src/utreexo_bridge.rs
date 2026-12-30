use crate::serialize::{Decode, Encode};
#[cfg(test)]
use tokio::io::AsyncWriteExt;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum BridgeError {
    LeafCountMismatch { targets: usize, leaves: usize },
    TooManyTargets { count: usize, max: usize },
    TooManyProofHashes { count: usize, max: usize },
    InvalidTargetPosition(u64),
    DuplicateTargetPosition(u64),
}

impl std::fmt::Display for BridgeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            BridgeError::LeafCountMismatch { targets, leaves } => {
                write!(f, "block proof has {targets} targets but {leaves} leaves")
            }
            BridgeError::TooManyTargets { count, max } => {
                write!(f, "block proof has {count} targets, more than {max}")
            }
            BridgeError::TooManyProofHashes { count, max } => {
                write!(f, "block proof has {count} proof hashes, more than {max}")
            }
            BridgeError::InvalidTargetPosition(pos) => {
                write!(f, "block proof target position {pos} is outside the forest")
            }
            BridgeError::DuplicateTargetPosition(pos) => {
                write!(f, "block proof contains duplicate target position {pos}")
            }
        }
    }
}

impl std::error::Error for BridgeError {}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum BlockProofDecodeError {
    Protocol(crate::protocol::UtreexoProofError),
    Bridge(BridgeError),
}

impl std::fmt::Display for BlockProofDecodeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            BlockProofDecodeError::Protocol(error) => write!(f, "{error}"),
            BlockProofDecodeError::Bridge(error) => write!(f, "{error}"),
        }
    }
}

impl std::error::Error for BlockProofDecodeError {}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BlockProof {
    block_hash: bitcoin_hashes::sha256d::Hash,
    targets: Vec<u64>,
    proof_hashes: Vec<crate::utreexo::Hash>,
    leaf_data: Vec<crate::protocol::CompactLeafData>,
}

impl BlockProof {
    pub(crate) fn new(
        block_hash: bitcoin_hashes::sha256d::Hash,
        targets: Vec<u64>,
        proof_hashes: Vec<crate::utreexo::Hash>,
        leaf_data: Vec<crate::protocol::CompactLeafData>,
    ) -> Result<Self, BridgeError> {
        if targets.len() != leaf_data.len() {
            return Err(BridgeError::LeafCountMismatch {
                targets: targets.len(),
                leaves: leaf_data.len(),
            });
        }
        if targets.len() > crate::utreexo::PROOF_TARGETS_MAX {
            return Err(BridgeError::TooManyTargets {
                count: targets.len(),
                max: crate::utreexo::PROOF_TARGETS_MAX,
            });
        }
        if proof_hashes.len() > crate::utreexo::PROOF_HASHES_MAX {
            return Err(BridgeError::TooManyProofHashes {
                count: proof_hashes.len(),
                max: crate::utreexo::PROOF_HASHES_MAX,
            });
        }
        let pos_max = crate::utreexo::max_position_count(crate::utreexo::FOREST_ROWS_MAX);
        for &target in &targets {
            if target >= pos_max {
                return Err(BridgeError::InvalidTargetPosition(target));
            }
        }
        let mut sorted_targets = targets.clone();
        sorted_targets.sort_unstable();
        for &[a, b] in sorted_targets.array_windows() {
            if a == b {
                return Err(BridgeError::DuplicateTargetPosition(a));
            }
        }
        Ok(Self {
            block_hash,
            targets,
            proof_hashes,
            leaf_data,
        })
    }

    pub fn block_hash(&self) -> bitcoin_hashes::sha256d::Hash {
        self.block_hash
    }

    pub fn targets(&self) -> &[u64] {
        &self.targets
    }

    #[cfg(any(test, fuzzing))]
    pub(crate) fn proof_hashes(&self) -> &[crate::utreexo::Hash] {
        &self.proof_hashes
    }

    #[cfg(any(test, fuzzing))]
    pub(crate) fn leaf_data(&self) -> &[crate::protocol::CompactLeafData] {
        &self.leaf_data
    }

    pub fn encoded_size(&self) -> usize {
        assert_eq!(self.targets.len(), self.leaf_data.len());
        assert!(self.proof_hashes.len() <= crate::utreexo::PROOF_HASHES_MAX);
        assert!(self.targets.len() <= crate::utreexo::PROOF_TARGETS_MAX);
        let targets_bytes: usize = self
            .targets
            .iter()
            .map(|&target| crate::serialize::compact_u64_length(target))
            .sum();
        let leaves_bytes: usize = self
            .leaf_data
            .iter()
            .map(crate::protocol::CompactLeafData::encoded_size)
            .sum();
        32 + crate::serialize::compact_size_length(self.proof_hashes.len())
            + self.proof_hashes.len() * size_of::<crate::utreexo::Hash>()
            + crate::serialize::compact_size_length(self.targets.len())
            + targets_bytes
            + crate::serialize::compact_size_length(self.leaf_data.len())
            + leaves_bytes
    }

    pub(crate) fn encode(&self, out: &mut Vec<u8>) {
        assert_eq!(self.targets.len(), self.leaf_data.len());
        assert!(self.proof_hashes.len() <= crate::utreexo::PROOF_HASHES_MAX);
        assert!(self.targets.len() <= crate::utreexo::PROOF_TARGETS_MAX);
        let start = out.len();
        self.block_hash.encode(out);
        crate::serialize::write_compact_size(out, self.proof_hashes.len());
        for hash in &self.proof_hashes {
            hash.encode(out);
        }
        crate::serialize::write_compact_size(out, self.targets.len());
        for &target in &self.targets {
            crate::serialize::write_compact_u64(out, target);
        }
        crate::serialize::write_compact_size(out, self.leaf_data.len());
        for leaf in &self.leaf_data {
            leaf.encode(out);
        }
        assert_eq!(out.len() - start, self.encoded_size());
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let size = self.encoded_size();
        let mut out = Vec::with_capacity(size);
        self.encode(&mut out);
        assert_eq!(out.len(), size);
        out
    }

    pub(crate) fn decode(input: &mut &[u8]) -> Result<Self, BlockProofDecodeError> {
        let block_hash = bitcoin_hashes::sha256d::Hash::decode(input).map_err(|error| {
            BlockProofDecodeError::Protocol(crate::protocol::UtreexoProofError::Payload(error))
        })?;
        let hashes_count = crate::serialize::read_compact_size(input).map_err(|error| {
            BlockProofDecodeError::Protocol(crate::protocol::UtreexoProofError::Payload(error))
        })?;
        if hashes_count > crate::utreexo::PROOF_HASHES_MAX {
            return Err(BlockProofDecodeError::Protocol(
                crate::protocol::UtreexoProofError::TooManyProofHashes {
                    count: hashes_count,
                    max: crate::utreexo::PROOF_HASHES_MAX,
                },
            ));
        }
        let mut proof_hashes = Vec::with_capacity(hashes_count.min(1024));
        for _ in 0..hashes_count {
            let hash = crate::utreexo::Hash::decode(input).map_err(|error| {
                BlockProofDecodeError::Protocol(crate::protocol::UtreexoProofError::Payload(error))
            })?;
            proof_hashes.push(hash);
        }
        let targets_count = crate::serialize::read_compact_size(input).map_err(|error| {
            BlockProofDecodeError::Protocol(crate::protocol::UtreexoProofError::Payload(error))
        })?;
        if targets_count > crate::utreexo::PROOF_TARGETS_MAX {
            return Err(BlockProofDecodeError::Protocol(
                crate::protocol::UtreexoProofError::TooManyTargets {
                    count: targets_count,
                    max: crate::utreexo::PROOF_TARGETS_MAX,
                },
            ));
        }
        let pos_max = crate::utreexo::max_position_count(crate::utreexo::FOREST_ROWS_MAX);
        let mut targets = Vec::with_capacity(targets_count.min(1024));
        for _ in 0..targets_count {
            let target = crate::serialize::read_compact_u64(input).map_err(|error| {
                BlockProofDecodeError::Protocol(crate::protocol::UtreexoProofError::Payload(
                    error.into(),
                ))
            })?;
            if target >= pos_max {
                return Err(BlockProofDecodeError::Protocol(
                    crate::protocol::UtreexoProofError::InvalidTargetPosition(target),
                ));
            }
            targets.push(target);
        }
        let leaves_count = crate::serialize::read_compact_size(input).map_err(|error| {
            BlockProofDecodeError::Protocol(crate::protocol::UtreexoProofError::Payload(error))
        })?;
        if leaves_count > crate::utreexo::PROOF_TARGETS_MAX {
            return Err(BlockProofDecodeError::Protocol(
                crate::protocol::UtreexoProofError::TooManyLeafData {
                    count: leaves_count,
                    max: crate::utreexo::PROOF_TARGETS_MAX,
                },
            ));
        }
        let mut leaf_data = Vec::with_capacity(leaves_count.min(1024));
        for _ in 0..leaves_count {
            let leaf = crate::protocol::CompactLeafData::decode(input)
                .map_err(BlockProofDecodeError::Protocol)?;
            leaf_data.push(leaf);
        }
        assert_eq!(proof_hashes.len(), hashes_count);
        assert_eq!(targets.len(), targets_count);
        assert_eq!(leaf_data.len(), leaves_count);
        BlockProof::new(block_hash, targets, proof_hashes, leaf_data)
            .map_err(BlockProofDecodeError::Bridge)
    }

    pub(crate) fn from_bytes(bytes: &[u8]) -> Result<Self, BlockProofDecodeError> {
        let mut input = bytes;
        let proof = Self::decode(&mut input)?;
        if !input.is_empty() {
            return Err(BlockProofDecodeError::Protocol(
                crate::protocol::UtreexoProofError::TrailingBytes(input.len()),
            ));
        }
        Ok(proof)
    }

    #[cfg(any(test, fuzzing))]
    pub(crate) fn selected_encoded_size(
        &self,
        request: &crate::protocol::GetUtreexoProof,
    ) -> usize {
        assert_eq!(request.block_hash(), self.block_hash);
        assert_eq!(self.targets.len(), self.leaf_data.len());
        let hashes_count = if request.requests_all_proof_hashes() {
            self.proof_hashes.len()
        } else {
            (0..self.proof_hashes.len())
                .filter(|&index| crate::protocol::bitmap_bit_set(request.proof_bitmap(), index))
                .count()
        };
        let (targets_count, targets_bytes) = if request.requests_targets() {
            let bytes: usize = self
                .targets
                .iter()
                .map(|&target| crate::serialize::compact_u64_length(target))
                .sum();
            (self.targets.len(), bytes)
        } else {
            (0, 0)
        };
        let (leaves_count, leaves_bytes) = if request.requests_all_leaf_data() {
            let bytes: usize = self
                .leaf_data
                .iter()
                .map(crate::protocol::CompactLeafData::encoded_size)
                .sum();
            (self.leaf_data.len(), bytes)
        } else {
            let mut count = 0usize;
            let mut bytes = 0usize;
            for (index, leaf) in self.leaf_data.iter().enumerate() {
                if crate::protocol::bitmap_bit_set(request.leaf_bitmap(), index) {
                    count += 1;
                    bytes += leaf.encoded_size();
                }
            }
            (count, bytes)
        };
        32 + crate::serialize::compact_size_length(hashes_count)
            + hashes_count * size_of::<crate::utreexo::Hash>()
            + crate::serialize::compact_size_length(targets_count)
            + targets_bytes
            + crate::serialize::compact_size_length(leaves_count)
            + leaves_bytes
    }

    #[cfg(test)]
    pub(crate) fn full_encoded_size(&self) -> usize {
        self.selected_encoded_size(&crate::protocol::GetUtreexoProof::all(self.block_hash))
    }

    #[cfg(any(test, fuzzing))]
    pub(crate) fn select(
        &self,
        request: &crate::protocol::GetUtreexoProof,
    ) -> crate::protocol::UtreexoProofMessage {
        assert_eq!(request.block_hash(), self.block_hash);
        assert_eq!(self.targets.len(), self.leaf_data.len());
        let proof_hashes = if request.requests_all_proof_hashes() {
            self.proof_hashes.clone()
        } else {
            self.proof_hashes
                .iter()
                .enumerate()
                .filter(|&(index, _)| {
                    crate::protocol::bitmap_bit_set(request.proof_bitmap(), index)
                })
                .map(|(_, &hash)| hash)
                .collect()
        };
        let targets = if request.requests_targets() {
            self.targets.clone()
        } else {
            Vec::new()
        };
        let leaf_data = if request.requests_all_leaf_data() {
            self.leaf_data.clone()
        } else {
            self.leaf_data
                .iter()
                .enumerate()
                .filter(|&(index, _)| crate::protocol::bitmap_bit_set(request.leaf_bitmap(), index))
                .map(|(_, leaf)| leaf.clone())
                .collect()
        };
        let msg = crate::protocol::UtreexoProofMessage::new(
            self.block_hash,
            proof_hashes,
            targets,
            leaf_data,
        )
        .expect("selected proof respects all block proof bounds");
        assert_eq!(msg.encoded_size(), self.selected_encoded_size(request));
        msg
    }

    #[cfg(any(test, fuzzing))]
    pub(crate) fn verify(
        &self,
        stump: &crate::utreexo::Stump,
        leaf_hashes: &[crate::utreexo::Hash],
    ) -> Result<(), crate::utreexo::Error> {
        assert_eq!(self.targets.len(), self.leaf_data.len());
        if self.targets.len() != leaf_hashes.len() {
            return Err(crate::utreexo::Error::TargetHashCountMismatch {
                targets: self.targets.len(),
                hashes: leaf_hashes.len(),
            });
        }
        let mut pairs: Vec<(u64, crate::utreexo::Hash)> = self
            .targets
            .iter()
            .copied()
            .zip(leaf_hashes.iter().copied())
            .collect();
        pairs.sort_unstable_by_key(|&(target, _)| target);
        let sorted_targets: Vec<u64> = pairs.iter().map(|&(target, _)| target).collect();
        let sorted_hashes: Vec<crate::utreexo::Hash> =
            pairs.iter().map(|&(_, hash)| hash).collect();
        assert_eq!(sorted_targets.len(), sorted_hashes.len());
        let proof = crate::utreexo::Proof::new(sorted_targets, self.proof_hashes.clone())?;
        stump.verify(&proof, &sorted_hashes)
    }
}

pub(crate) const PROOF_RAW_SIZE_MIN: u32 = 35;

pub(crate) const PROOF_RAW_SIZE_MAX: usize =
    (crate::storage::DEFAULT_SEGMENT_SECTORS_MAX as usize) * crate::storage::SECTOR_SIZE;

pub(crate) const PROOF_META_ROW_SIZE: usize = 80;

pub(crate) const PROOF_METAS_PER_SECTOR: usize = 50;

const PROOF_META_SECTOR_HEADER_SIZE: usize = 64;

const PROOF_META_DIGEST_SIZE: usize = 32;

const PROOF_META_SECTOR_MAGIC: [u8; 4] = *b"ELUP";

const PROOF_META_SECTOR_VERSION: u32 = 1;

const PROOF_MANIFEST_FIXED_SIZE: usize = 58;

pub(crate) const PROOF_MANIFEST_ENCODED_MAX: usize =
    PROOF_MANIFEST_FIXED_SIZE + (PROOF_METAS_PER_SECTOR - 1) * PROOF_META_ROW_SIZE;

pub(crate) const PROOF_CACHE_ENTRIES_MAX: usize = 4;

pub(crate) const PROOF_CACHE_BYTES_MAX: usize = 16 * 1024 * 1024;

pub(crate) const PROOF_CONCURRENT_READS_MAX: usize = 4;

const _: () = assert!(
    PROOF_META_SECTOR_HEADER_SIZE
        + PROOF_METAS_PER_SECTOR * PROOF_META_ROW_SIZE
        + PROOF_META_DIGEST_SIZE
        == crate::storage::SECTOR_SIZE
);
const _: () = assert!(PROOF_RAW_SIZE_MIN >= 35);
const _: () = assert!(PROOF_RAW_SIZE_MAX <= u32::MAX as usize);
const _: () = assert!(PROOF_CACHE_ENTRIES_MAX >= 1);
const _: () = assert!(PROOF_CACHE_BYTES_MAX >= 4_016_584);
const _: () = assert!(PROOF_CONCURRENT_READS_MAX >= 1);

const fn effective_first_proof_height(proofs_from: u32) -> std::num::NonZeroU32 {
    match std::num::NonZeroU32::new(proofs_from) {
        Some(height) => height,
        None => std::num::NonZeroU32::MIN,
    }
}

fn expected_proof_count(tip_height: Option<u32>, proofs_from: u32) -> u32 {
    let first_height = effective_first_proof_height(proofs_from).get();
    match tip_height {
        Some(tip) if tip >= first_height => (tip - first_height)
            .checked_add(1)
            .expect("first_height >= 1 guarantees tip - first_height + 1 <= u32::MAX"),
        _ => 0,
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct ProofMeta {
    segment: u32,
    sector: u32,
    byte_len: u32,
    block_hash: [u8; 32],
    digest: [u8; 32],
}

impl ProofMeta {
    fn end_sector(&self) -> u32 {
        self.sector
            .checked_add(crate::storage::sectors_for_bytes(self.byte_len))
            .expect("validated proof end sector fits in u32")
    }

    fn encode_into(&self, out: &mut [u8]) {
        assert_eq!(out.len(), PROOF_META_ROW_SIZE);
        assert!(self.byte_len >= PROOF_RAW_SIZE_MIN);
        assert!((self.byte_len as usize) <= PROOF_RAW_SIZE_MAX);
        assert!(
            self.sector
                .checked_add(crate::storage::sectors_for_bytes(self.byte_len))
                .is_some()
        );
        out[0..4].copy_from_slice(&self.segment.to_le_bytes());
        out[4..8].copy_from_slice(&self.sector.to_le_bytes());
        out[8..12].copy_from_slice(&self.byte_len.to_le_bytes());
        out[12..16].fill(0);
        out[16..48].copy_from_slice(&self.block_hash);
        out[48..80].copy_from_slice(&self.digest);
    }

    fn decode(bytes: &[u8]) -> Option<Self> {
        assert_eq!(bytes.len(), PROOF_META_ROW_SIZE);
        if bytes[12..16] != [0u8; 4] {
            return None;
        }
        let segment = u32::from_le_bytes(bytes[0..4].try_into().expect("4 bytes"));
        let sector = u32::from_le_bytes(bytes[4..8].try_into().expect("4 bytes"));
        let byte_len = u32::from_le_bytes(bytes[8..12].try_into().expect("4 bytes"));
        if byte_len < PROOF_RAW_SIZE_MIN || (byte_len as usize) > PROOF_RAW_SIZE_MAX {
            return None;
        }
        sector.checked_add(crate::storage::sectors_for_bytes(byte_len))?;
        let block_hash: [u8; 32] = bytes[16..48].try_into().expect("32 bytes");
        let digest: [u8; 32] = bytes[48..80].try_into().expect("32 bytes");
        Some(Self {
            segment,
            sector,
            byte_len,
            block_hash,
            digest,
        })
    }
}

fn encode_proof_meta_sector(
    sector_index: u64,
    prev_digest: [u8; PROOF_META_DIGEST_SIZE],
    rows: &[ProofMeta],
) -> (crate::storage::Sector, [u8; PROOF_META_DIGEST_SIZE]) {
    assert_eq!(rows.len(), PROOF_METAS_PER_SECTOR);
    let mut sector = crate::storage::Sector::ZERO;
    let bytes = sector.as_bytes_mut();
    bytes[0..4].copy_from_slice(&PROOF_META_SECTOR_MAGIC);
    bytes[4..8].copy_from_slice(&PROOF_META_SECTOR_VERSION.to_le_bytes());
    bytes[8..16].copy_from_slice(&sector_index.to_le_bytes());
    let count_u32 = u32::try_from(PROOF_METAS_PER_SECTOR).expect("fits in u32");
    bytes[16..20].copy_from_slice(&count_u32.to_le_bytes());
    bytes[20..32].fill(0);
    bytes[32..64].copy_from_slice(&prev_digest);
    for (index, row) in rows.iter().enumerate() {
        let start = PROOF_META_SECTOR_HEADER_SIZE + index * PROOF_META_ROW_SIZE;
        row.encode_into(&mut bytes[start..start + PROOF_META_ROW_SIZE]);
    }
    let body_end = crate::storage::SECTOR_SIZE - PROOF_META_DIGEST_SIZE;
    let digest = crate::storage::sha256_bytes(&bytes[..body_end]);
    bytes[body_end..].copy_from_slice(&digest);
    (sector, digest)
}

struct DecodedProofMetaSector {
    prev_digest: [u8; PROOF_META_DIGEST_SIZE],
    digest: [u8; PROOF_META_DIGEST_SIZE],
    rows: [ProofMeta; PROOF_METAS_PER_SECTOR],
}

fn decode_proof_meta_sector(
    expected_sector_index: u64,
    sector: &crate::storage::Sector,
) -> Option<DecodedProofMetaSector> {
    let bytes = sector.as_bytes();
    let body_end = crate::storage::SECTOR_SIZE - PROOF_META_DIGEST_SIZE;
    let stored_digest: [u8; PROOF_META_DIGEST_SIZE] =
        bytes[body_end..].try_into().expect("32 bytes");
    if crate::storage::sha256_bytes(&bytes[..body_end]) != stored_digest {
        return None;
    }
    if bytes[0..4] != PROOF_META_SECTOR_MAGIC {
        return None;
    }
    let version = u32::from_le_bytes(bytes[4..8].try_into().expect("4 bytes"));
    if version != PROOF_META_SECTOR_VERSION {
        return None;
    }
    let sector_index = u64::from_le_bytes(bytes[8..16].try_into().expect("8 bytes"));
    if sector_index != expected_sector_index {
        return None;
    }
    let entry_count = u32::from_le_bytes(bytes[16..20].try_into().expect("4 bytes"));
    if entry_count != u32::try_from(PROOF_METAS_PER_SECTOR).expect("fits in u32") {
        return None;
    }
    if bytes[20..32] != [0u8; 12] {
        return None;
    }
    let prev_digest: [u8; PROOF_META_DIGEST_SIZE] = bytes[32..64].try_into().expect("32 bytes");
    if expected_sector_index == 0 && prev_digest != [0u8; PROOF_META_DIGEST_SIZE] {
        return None;
    }
    let mut rows = [ProofMeta {
        segment: 0,
        sector: 0,
        byte_len: PROOF_RAW_SIZE_MIN,
        block_hash: [0u8; 32],
        digest: [0u8; 32],
    }; PROOF_METAS_PER_SECTOR];
    let per_sector_u64 = u64::try_from(PROOF_METAS_PER_SECTOR).expect("fits in u64");
    for index in 0..PROOF_METAS_PER_SECTOR {
        let start = PROOF_META_SECTOR_HEADER_SIZE + index * PROOF_META_ROW_SIZE;
        let row = ProofMeta::decode(&bytes[start..start + PROOF_META_ROW_SIZE])?;
        let slot = expected_sector_index
            .checked_mul(per_sector_u64)?
            .checked_add(u64::try_from(index).expect("fits in u64"))?;
        if slot == 0 && (row.segment != 0 || row.sector != 0) {
            return None;
        }
        if u64::from(row.segment) > slot {
            return None;
        }
        if index > 0 {
            let prev = rows[index - 1];
            if !crate::storage::segment_follows(
                prev.segment,
                prev.end_sector(),
                row.segment,
                row.sector,
            ) {
                return None;
            }
        }
        rows[index] = row;
    }
    Some(DecodedProofMetaSector {
        prev_digest,
        digest: stored_digest,
        rows,
    })
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct NonEmptyProofCursor {
    proof_count: std::num::NonZeroU32,
    active_segment: u32,
    active_sectors: std::num::NonZeroU32,
    total_segment_bytes: std::num::NonZeroU64,
    last_meta_digest: [u8; PROOF_META_DIGEST_SIZE],
    meta_tail: Vec<ProofMeta>,
}

impl NonEmptyProofCursor {
    fn full_meta_sectors(&self) -> u32 {
        let per_sector = u32::try_from(PROOF_METAS_PER_SECTOR).expect("fits in u32");
        self.proof_count.get() / per_sector
    }

    fn total_bytes_stored(&self) -> std::num::NonZeroU64 {
        let meta_bytes = u64::from(self.full_meta_sectors()) * (crate::storage::SECTOR_SIZE as u64);
        let total = self
            .total_segment_bytes
            .get()
            .checked_add(meta_bytes)
            .expect("total proof bytes fit in u64");
        std::num::NonZeroU64::new(total).expect("non-empty proof cursor has positive bytes")
    }

    fn validate_invariants(&self) -> bool {
        let per_sector = u32::try_from(PROOF_METAS_PER_SECTOR).expect("fits in u32");
        let full_sectors = self.proof_count.get() / per_sector;
        let expected_tail =
            usize::try_from(self.proof_count.get() % per_sector).expect("tail len fits in usize");
        if self.meta_tail.len() != expected_tail {
            return false;
        }
        if self.active_segment >= self.proof_count.get() {
            return false;
        }
        if full_sectors == 0 {
            if self.last_meta_digest != [0u8; PROOF_META_DIGEST_SIZE] {
                return false;
            }
            let Some(first) = self.meta_tail.first() else {
                return false;
            };
            if first.segment != 0 || first.sector != 0 {
                return false;
            }
        }
        let sector_size = crate::storage::SECTOR_SIZE as u64;
        if !self.total_segment_bytes.get().is_multiple_of(sector_size) {
            return false;
        }
        let active_bytes = u64::from(self.active_sectors.get()) * sector_size;
        if self.active_segment == 0 {
            if self.total_segment_bytes.get() != active_bytes {
                return false;
            }
        } else {
            let Some(min_total_bytes) = u64::from(self.active_segment)
                .checked_mul(sector_size)
                .and_then(|prior| prior.checked_add(active_bytes))
            else {
                return false;
            };
            if self.total_segment_bytes.get() < min_total_bytes {
                return false;
            }
        }
        for pair in self.meta_tail.windows(2) {
            if !crate::storage::segment_follows(
                pair[0].segment,
                pair[0].end_sector(),
                pair[1].segment,
                pair[1].sector,
            ) {
                return false;
            }
        }
        if let Some(last) = self.meta_tail.last()
            && (last.segment != self.active_segment
                || last.end_sector() != self.active_sectors.get())
        {
            return false;
        }
        true
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ProofManifestState {
    proofs_from: u32,
    cursor: Option<NonEmptyProofCursor>,
}

impl ProofManifestState {
    fn empty(proofs_from: u32) -> Self {
        Self {
            proofs_from,
            cursor: None,
        }
    }

    fn first_height(&self) -> std::num::NonZeroU32 {
        effective_first_proof_height(self.proofs_from)
    }

    fn proof_count(&self) -> u32 {
        self.cursor.as_ref().map_or(0, |c| c.proof_count.get())
    }

    fn stats(&self, tip_height: u32) -> Option<UtreexoProofStats> {
        let cursor = self.cursor.as_ref()?;
        let first = self.first_height();
        let computed_tip = first
            .get()
            .checked_add(cursor.proof_count.get() - 1)
            .expect("proof tip fits in u32");
        assert_eq!(computed_tip, tip_height);
        let tip = std::num::NonZeroU32::new(computed_tip).expect("proof tip is non-zero");
        assert!(first.get() <= tip.get());
        Some(UtreexoProofStats {
            first_height: first,
            tip_height: tip,
            bytes_stored: cursor.total_bytes_stored(),
        })
    }

    pub(crate) fn matches_tip(&self, tip: Option<crate::utreexo::ForestTip>) -> bool {
        let expected = expected_proof_count(tip.map(|t| t.height), self.proofs_from);
        if self.proof_count() != expected {
            return false;
        }
        match &self.cursor {
            None => true,
            Some(cursor) => {
                if !cursor.validate_invariants() {
                    return false;
                }
                let Some(tip) = tip else {
                    return false;
                };
                if let Some(last) = cursor.meta_tail.last()
                    && last.block_hash != tip.block_hash
                {
                    return false;
                }
                true
            }
        }
    }

    pub(crate) fn encode_into(&self, out: &mut Vec<u8>) {
        let start = out.len();
        out.extend_from_slice(&self.proofs_from.to_le_bytes());
        match &self.cursor {
            None => {
                out.extend_from_slice(&0u32.to_le_bytes());
                out.extend_from_slice(&0u32.to_le_bytes());
                out.extend_from_slice(&0u32.to_le_bytes());
                out.extend_from_slice(&0u64.to_le_bytes());
                out.extend_from_slice(&[0u8; PROOF_META_DIGEST_SIZE]);
                out.push(0);
                out.push(0);
                assert_eq!(out.len() - start, PROOF_MANIFEST_FIXED_SIZE);
            }
            Some(cursor) => {
                assert!(cursor.validate_invariants());
                out.extend_from_slice(&cursor.proof_count.get().to_le_bytes());
                out.extend_from_slice(&cursor.active_segment.to_le_bytes());
                out.extend_from_slice(&cursor.active_sectors.get().to_le_bytes());
                out.extend_from_slice(&cursor.total_segment_bytes.get().to_le_bytes());
                out.extend_from_slice(&cursor.last_meta_digest);
                let tail_len =
                    u8::try_from(cursor.meta_tail.len()).expect("meta tail len fits in u8");
                out.push(tail_len);
                out.push(0);
                assert_eq!(out.len() - start, PROOF_MANIFEST_FIXED_SIZE);
                let mut row_buf = [0u8; PROOF_META_ROW_SIZE];
                for meta in &cursor.meta_tail {
                    meta.encode_into(&mut row_buf);
                    out.extend_from_slice(&row_buf);
                }
            }
        }
        assert!(out.len() - start <= PROOF_MANIFEST_ENCODED_MAX);
    }

    pub(crate) fn decode(
        input: &mut &[u8],
        tip: Option<crate::utreexo::ForestTip>,
    ) -> Option<Self> {
        let (fixed, rest) = input.split_first_chunk::<PROOF_MANIFEST_FIXED_SIZE>()?;
        *input = rest;
        let proofs_from = u32::from_le_bytes(fixed[0..4].try_into().expect("4 bytes"));
        let proof_count_raw = u32::from_le_bytes(fixed[4..8].try_into().expect("4 bytes"));
        let active_segment = u32::from_le_bytes(fixed[8..12].try_into().expect("4 bytes"));
        let active_sectors_raw = u32::from_le_bytes(fixed[12..16].try_into().expect("4 bytes"));
        let total_segment_bytes_raw =
            u64::from_le_bytes(fixed[16..24].try_into().expect("8 bytes"));
        let last_meta_digest: [u8; PROOF_META_DIGEST_SIZE] =
            fixed[24..56].try_into().expect("32 bytes");
        let tail_len = usize::from(fixed[56]);
        let reserved = fixed[57];
        if reserved != 0 || tail_len >= PROOF_METAS_PER_SECTOR {
            return None;
        }
        let cursor = if proof_count_raw == 0 {
            if active_segment != 0
                || active_sectors_raw != 0
                || total_segment_bytes_raw != 0
                || last_meta_digest != [0u8; PROOF_META_DIGEST_SIZE]
                || tail_len != 0
            {
                return None;
            }
            None
        } else {
            let proof_count = std::num::NonZeroU32::new(proof_count_raw)?;
            let active_sectors = std::num::NonZeroU32::new(active_sectors_raw)?;
            let total_segment_bytes = std::num::NonZeroU64::new(total_segment_bytes_raw)?;
            let tail_bytes_len = tail_len.checked_mul(PROOF_META_ROW_SIZE)?;
            let (tail_bytes, after_tail) = input.split_at_checked(tail_bytes_len)?;
            *input = after_tail;
            let mut meta_tail = Vec::with_capacity(tail_len);
            let (tail_chunks, tail_remainder) = tail_bytes.as_chunks::<PROOF_META_ROW_SIZE>();
            assert!(tail_remainder.is_empty());
            for chunk in tail_chunks {
                meta_tail.push(ProofMeta::decode(chunk)?);
            }
            let cursor = NonEmptyProofCursor {
                proof_count,
                active_segment,
                active_sectors,
                total_segment_bytes,
                last_meta_digest,
                meta_tail,
            };
            if !cursor.validate_invariants() {
                return None;
            }
            Some(cursor)
        };
        let state = Self {
            proofs_from,
            cursor,
        };
        if !state.matches_tip(tip) {
            return None;
        }
        Some(state)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProofCorruptReason {
    MissingProofState,
    MetaSector,
    MetaTruncated,
    SegmentTruncated,
    SegmentSizeMismatch,
    TipHashMismatch,
    PayloadDigest,
    PayloadDecode,
    BlockHashMismatch,
}

impl std::fmt::Display for ProofCorruptReason {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            ProofCorruptReason::MissingProofState => {
                "utreexo forest manifest is missing proof storage state"
            }
            ProofCorruptReason::MetaSector => "utreexo proof index sector is damaged",
            ProofCorruptReason::MetaTruncated => "utreexo proof index is incomplete",
            ProofCorruptReason::SegmentTruncated => "utreexo proof segment is incomplete",
            ProofCorruptReason::SegmentSizeMismatch => {
                "utreexo proof segment sizes do not match committed total"
            }
            ProofCorruptReason::TipHashMismatch => {
                "utreexo proof tip block hash does not match forest tip"
            }
            ProofCorruptReason::PayloadDigest => "utreexo proof payload checksum mismatch",
            ProofCorruptReason::PayloadDecode => "utreexo proof payload failed decoding",
            ProofCorruptReason::BlockHashMismatch => {
                "utreexo proof payload block hash does not match index"
            }
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ProofLookupErrorKind {
    Io(crate::storage::StorageError),
    Corrupt(ProofCorruptReason),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ProofLookupError(ProofLookupErrorKind);

impl ProofLookupError {
    fn io(error: crate::storage::StorageError) -> Self {
        Self(ProofLookupErrorKind::Io(error))
    }

    fn corrupt(reason: ProofCorruptReason) -> Self {
        Self(ProofLookupErrorKind::Corrupt(reason))
    }

    pub fn is_storage(&self) -> bool {
        matches!(self.0, ProofLookupErrorKind::Io(_))
    }

    pub fn corrupt_reason(&self) -> Option<ProofCorruptReason> {
        match self.0 {
            ProofLookupErrorKind::Corrupt(reason) => Some(reason),
            ProofLookupErrorKind::Io(_) => None,
        }
    }
}

impl std::fmt::Display for ProofLookupError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self.0 {
            ProofLookupErrorKind::Io(error) => write!(f, "{error}"),
            ProofLookupErrorKind::Corrupt(reason) => write!(f, "corrupt proof store: {reason}"),
        }
    }
}

impl std::error::Error for ProofLookupError {}

pub trait ProofLookup {
    fn lookup_proof(
        &self,
        block_hash: &bitcoin_hashes::sha256d::Hash,
    ) -> Result<Option<std::sync::Arc<BlockProof>>, ProofLookupError>;
}

pub trait ActiveChainHeight {
    fn active_height_of(&self, block_hash: &bitcoin_hashes::sha256d::Hash) -> Option<u32>;
}

#[derive(Debug)]
struct CommittedProofView {
    epoch: u64,
    forest_tip: Option<(u32, bitcoin_hashes::sha256d::Hash)>,
    proofs: ProofManifestState,
}

#[derive(Debug)]
struct CachedProofEntry {
    epoch: u64,
    height: u32,
    block_hash: bitcoin_hashes::sha256d::Hash,
    encoded_bytes: usize,
    proof: std::sync::Arc<BlockProof>,
}

#[derive(Debug, Default)]
struct ProofCache {
    epoch: u64,
    entries: std::collections::VecDeque<CachedProofEntry>,
    total_bytes: usize,
}

impl ProofCache {
    fn sync_epoch(&mut self, current_epoch: u64) -> bool {
        if current_epoch < self.epoch {
            return false;
        }
        if current_epoch > self.epoch {
            self.entries.clear();
            self.total_bytes = 0;
            self.epoch = current_epoch;
        }
        true
    }

    fn get(
        &mut self,
        epoch: u64,
        height: u32,
        block_hash: bitcoin_hashes::sha256d::Hash,
    ) -> Option<std::sync::Arc<BlockProof>> {
        if !self.sync_epoch(epoch) {
            return None;
        }
        let pos = self.entries.iter().position(|entry| {
            entry.epoch == epoch && entry.height == height && entry.block_hash == block_hash
        })?;
        let entry = self.entries.remove(pos).expect("position in bounds");
        let proof = std::sync::Arc::clone(&entry.proof);
        self.entries.push_back(entry);
        assert!(self.entries.len() <= PROOF_CACHE_ENTRIES_MAX);
        assert!(self.total_bytes <= PROOF_CACHE_BYTES_MAX);
        Some(proof)
    }

    fn insert(
        &mut self,
        epoch: u64,
        height: u32,
        block_hash: bitcoin_hashes::sha256d::Hash,
        encoded_bytes: usize,
        proof: std::sync::Arc<BlockProof>,
    ) {
        if !self.sync_epoch(epoch) {
            return;
        }
        if encoded_bytes > PROOF_CACHE_BYTES_MAX {
            return;
        }
        if let Some(pos) = self.entries.iter().position(|entry| {
            entry.epoch == epoch && entry.height == height && entry.block_hash == block_hash
        }) {
            let removed = self.entries.remove(pos).expect("position in bounds");
            self.total_bytes = self
                .total_bytes
                .checked_sub(removed.encoded_bytes)
                .expect("cached proof bytes match entries");
        }
        while self.entries.len() >= PROOF_CACHE_ENTRIES_MAX
            || self
                .total_bytes
                .checked_add(encoded_bytes)
                .expect("cached proof bytes fit in usize")
                > PROOF_CACHE_BYTES_MAX
        {
            let Some(evicted) = self.entries.pop_front() else {
                break;
            };
            self.total_bytes = self
                .total_bytes
                .checked_sub(evicted.encoded_bytes)
                .expect("cached proof bytes match entries");
        }
        self.total_bytes = self
            .total_bytes
            .checked_add(encoded_bytes)
            .expect("cached proof bytes fit in usize");
        self.entries.push_back(CachedProofEntry {
            epoch,
            height,
            block_hash,
            encoded_bytes,
            proof,
        });
        assert!(self.entries.len() <= PROOF_CACHE_ENTRIES_MAX);
        assert!(self.total_bytes <= PROOF_CACHE_BYTES_MAX);
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        self.entries.len()
    }

    #[cfg(test)]
    fn total_bytes(&self) -> usize {
        self.total_bytes
    }
}

#[derive(Debug)]
struct ProofReadLimiter {
    in_flight: std::sync::Mutex<usize>,
    available: std::sync::Condvar,
}

impl ProofReadLimiter {
    fn new() -> Self {
        Self {
            in_flight: std::sync::Mutex::new(0),
            available: std::sync::Condvar::new(),
        }
    }

    fn acquire(&self) -> ProofReadPermit<'_> {
        let mut count = self
            .in_flight
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        while *count >= PROOF_CONCURRENT_READS_MAX {
            count = self
                .available
                .wait(count)
                .unwrap_or_else(std::sync::PoisonError::into_inner);
        }
        *count += 1;
        assert!(*count <= PROOF_CONCURRENT_READS_MAX);
        ProofReadPermit { limiter: self }
    }
}

struct ProofReadPermit<'a> {
    limiter: &'a ProofReadLimiter,
}

impl Drop for ProofReadPermit<'_> {
    fn drop(&mut self) {
        let mut count = self
            .limiter
            .in_flight
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        assert!(*count >= 1);
        *count -= 1;
        self.limiter.available.notify_one();
    }
}

#[derive(Clone, Debug)]
pub struct UtreexoProofReader {
    view: std::sync::Arc<std::sync::RwLock<CommittedProofView>>,
    storage: std::sync::Arc<dyn crate::storage::UtreexoProofRead>,
    cache: std::sync::Arc<std::sync::Mutex<ProofCache>>,
    limiter: std::sync::Arc<ProofReadLimiter>,
}

impl UtreexoProofReader {
    fn new(
        view: std::sync::Arc<std::sync::RwLock<CommittedProofView>>,
        storage: std::sync::Arc<dyn crate::storage::UtreexoProofRead>,
    ) -> Self {
        Self {
            view,
            storage,
            cache: std::sync::Arc::new(std::sync::Mutex::new(ProofCache::default())),
            limiter: std::sync::Arc::new(ProofReadLimiter::new()),
        }
    }

    fn lookup_meta_under_guard(
        storage: &dyn crate::storage::UtreexoProofRead,
        view: &CommittedProofView,
        height: u32,
    ) -> Result<Option<ProofMeta>, ProofLookupError> {
        if height == 0 {
            return Ok(None);
        }
        let Some((tip_height, _)) = view.forest_tip else {
            return Ok(None);
        };
        if height > tip_height {
            return Ok(None);
        }
        let Some(cursor) = &view.proofs.cursor else {
            return Ok(None);
        };
        let first_height = view.proofs.first_height().get();
        if height < first_height {
            return Ok(None);
        }
        let slot = height - first_height;
        assert!(slot < cursor.proof_count.get());
        let per_sector = u32::try_from(PROOF_METAS_PER_SECTOR).expect("fits in u32");
        let sector_index = slot / per_sector;
        let row_index = usize::try_from(slot % per_sector).expect("row index fits in usize");
        let full_sectors = cursor.full_meta_sectors();
        if sector_index == full_sectors {
            let meta = cursor.meta_tail[row_index];
            return Ok(Some(meta));
        }
        assert!(sector_index < full_sectors);
        let mut sector = crate::storage::Sector::ZERO;
        match storage.read_meta_sector(u64::from(sector_index), &mut sector) {
            Ok(()) => {}
            Err(error) if error.kind() == std::io::ErrorKind::UnexpectedEof => {
                return Err(ProofLookupError::corrupt(ProofCorruptReason::MetaTruncated));
            }
            Err(error) => return Err(ProofLookupError::io(error)),
        }
        let Some(decoded) = decode_proof_meta_sector(u64::from(sector_index), &sector) else {
            return Err(ProofLookupError::corrupt(ProofCorruptReason::MetaSector));
        };
        Ok(Some(decoded.rows[row_index]))
    }

    fn read_verified_raw_under_guard(
        storage: &dyn crate::storage::UtreexoProofRead,
        view: &CommittedProofView,
        meta: &ProofMeta,
    ) -> Result<Vec<u8>, ProofLookupError> {
        let Some(cursor) = &view.proofs.cursor else {
            return Err(ProofLookupError::corrupt(
                ProofCorruptReason::SegmentTruncated,
            ));
        };
        if meta.segment > cursor.active_segment
            || (meta.segment == cursor.active_segment
                && meta.end_sector() > cursor.active_sectors.get())
        {
            return Err(ProofLookupError::corrupt(
                ProofCorruptReason::SegmentTruncated,
            ));
        }
        assert!(meta.byte_len >= PROOF_RAW_SIZE_MIN);
        assert!((meta.byte_len as usize) <= PROOF_RAW_SIZE_MAX);
        let raw = match storage.read_proof_payload(meta.segment, meta.sector, meta.byte_len) {
            Ok(raw) => raw,
            Err(crate::storage::ReadBlockError::Corrupt) => {
                return Err(ProofLookupError::corrupt(
                    ProofCorruptReason::SegmentTruncated,
                ));
            }
            Err(crate::storage::ReadBlockError::Io(error)) => {
                return Err(ProofLookupError::io(error));
            }
        };
        assert_eq!(raw.len(), usize::try_from(meta.byte_len).expect("fits"));
        if crate::storage::sha256_bytes(&raw) != meta.digest {
            return Err(ProofLookupError::corrupt(ProofCorruptReason::PayloadDigest));
        }
        Ok(raw)
    }

    pub fn read_proof_at_height(
        &self,
        height: u32,
        expected_hash: bitcoin_hashes::sha256d::Hash,
    ) -> Result<Option<std::sync::Arc<BlockProof>>, ProofLookupError> {
        if height == 0 {
            return Ok(None);
        }
        {
            let view = self
                .view
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let Some((tip_height, _)) = view.forest_tip else {
                return Ok(None);
            };
            if height > tip_height
                || view.proofs.cursor.is_none()
                || height < view.proofs.first_height().get()
            {
                return Ok(None);
            }
            let mut cache = self
                .cache
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some(cached) = cache.get(view.epoch, height, expected_hash) {
                return Ok(Some(cached));
            }
        }
        let _permit = self.limiter.acquire();
        let (epoch, raw) = {
            let view = self
                .view
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let Some(meta) = Self::lookup_meta_under_guard(self.storage.as_ref(), &view, height)?
            else {
                return Ok(None);
            };
            if meta.block_hash != *expected_hash.as_byte_array() {
                return Ok(None);
            }
            let raw = Self::read_verified_raw_under_guard(self.storage.as_ref(), &view, &meta)?;
            (view.epoch, raw)
        };
        let encoded_len = raw.len();
        let proof = BlockProof::from_bytes(&raw)
            .map_err(|_| ProofLookupError::corrupt(ProofCorruptReason::PayloadDecode))?;
        if proof.block_hash() != expected_hash {
            return Err(ProofLookupError::corrupt(
                ProofCorruptReason::BlockHashMismatch,
            ));
        }
        let proof = std::sync::Arc::new(proof);
        {
            let mut cache = self
                .cache
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            cache.insert(
                epoch,
                height,
                expected_hash,
                encoded_len,
                std::sync::Arc::clone(&proof),
            );
        }
        Ok(Some(proof))
    }

    #[cfg(test)]
    pub(crate) fn read_raw_proof_at_height(
        &self,
        height: u32,
        expected_hash: bitcoin_hashes::sha256d::Hash,
    ) -> Result<Option<Vec<u8>>, ProofLookupError> {
        let _permit = self.limiter.acquire();
        let view = self
            .view
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let Some(meta) = Self::lookup_meta_under_guard(self.storage.as_ref(), &view, height)?
        else {
            return Ok(None);
        };
        if meta.block_hash != *expected_hash.as_byte_array() {
            return Ok(None);
        }
        let raw = Self::read_verified_raw_under_guard(self.storage.as_ref(), &view, &meta)?;
        Ok(Some(raw))
    }

    #[cfg(test)]
    pub(crate) fn cached_entries(&self) -> usize {
        self.cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .len()
    }

    #[cfg(test)]
    pub(crate) fn cached_bytes(&self) -> usize {
        self.cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .total_bytes()
    }
}

#[derive(Clone, Debug)]
pub struct SegmentProofLookup<C> {
    reader: UtreexoProofReader,
    chain: C,
}

impl<C: ActiveChainHeight> SegmentProofLookup<C> {
    pub fn new(reader: UtreexoProofReader, chain: C) -> Self {
        Self { reader, chain }
    }
}

impl<C: ActiveChainHeight> ProofLookup for SegmentProofLookup<C> {
    fn lookup_proof(
        &self,
        block_hash: &bitcoin_hashes::sha256d::Hash,
    ) -> Result<Option<std::sync::Arc<BlockProof>>, ProofLookupError> {
        let Some(height) = self.chain.active_height_of(block_hash) else {
            return Ok(None);
        };
        self.reader.read_proof_at_height(height, *block_hash)
    }
}

#[cfg(test)]
#[derive(Clone, Debug, Default)]
pub(crate) struct ProofStore {
    bridge_tip: Option<u32>,
    pruned_below: u32,
    by_hash: std::collections::HashMap<bitcoin_hashes::sha256d::Hash, u32>,
    by_height: std::collections::BTreeMap<u32, std::sync::Arc<BlockProof>>,
}

#[cfg(test)]
impl ProofStore {
    pub(crate) fn new() -> Self {
        Self::default()
    }

    pub(crate) fn insert(&mut self, height: u32, proof: BlockProof) {
        assert_eq!(self.by_hash.len(), self.by_height.len());
        if height < self.pruned_below {
            return;
        }
        if let Some(previous) = self.by_height.remove(&height) {
            let removed_height = self
                .by_hash
                .remove(&previous.block_hash)
                .expect("by_hash and by_height stay synchronized");
            assert_eq!(removed_height, height);
        }
        let hash = proof.block_hash;
        if let Some(previous_height) = self.by_hash.remove(&hash) {
            let removed = self
                .by_height
                .remove(&previous_height)
                .expect("by_hash and by_height stay synchronized");
            assert_eq!(removed.block_hash, hash);
        }
        self.by_hash.insert(hash, height);
        self.by_height.insert(height, std::sync::Arc::new(proof));
        assert_eq!(self.by_hash.len(), self.by_height.len());
    }

    pub(crate) fn set_bridge_tip(&mut self, tip: Option<u32>) {
        self.bridge_tip = tip;
    }

    pub(crate) fn bridge_tip(&self) -> Option<u32> {
        self.bridge_tip
    }

    pub(crate) fn prune_below(&mut self, min_height: u32) {
        assert_eq!(self.by_hash.len(), self.by_height.len());
        if min_height <= self.pruned_below {
            return;
        }
        self.pruned_below = min_height;
        let kept = self.by_height.split_off(&self.pruned_below);
        for (&height, removed) in &self.by_height {
            let removed_height = self
                .by_hash
                .remove(&removed.block_hash)
                .expect("by_hash and by_height stay synchronized");
            assert_eq!(removed_height, height);
        }
        self.by_height = kept;
        assert_eq!(self.by_hash.len(), self.by_height.len());
        assert!(
            self.by_height
                .keys()
                .next()
                .is_none_or(|&height| height >= self.pruned_below)
        );
    }

    pub(crate) fn pruned_below(&self) -> u32 {
        self.pruned_below
    }
}

#[cfg(test)]
impl ProofLookup for ProofStore {
    fn lookup_proof(
        &self,
        block_hash: &bitcoin_hashes::sha256d::Hash,
    ) -> Result<Option<std::sync::Arc<BlockProof>>, ProofLookupError> {
        assert_eq!(self.by_hash.len(), self.by_height.len());
        let Some(tip) = self.bridge_tip else {
            return Ok(None);
        };
        let Some(&height) = self.by_hash.get(block_hash) else {
            return Ok(None);
        };
        assert!(height >= self.pruned_below);
        if height > tip {
            return Ok(None);
        }
        let proof = self
            .by_height
            .get(&height)
            .expect("by_hash and by_height stay synchronized");
        assert_eq!(proof.block_hash(), *block_hash);
        Ok(Some(std::sync::Arc::clone(proof)))
    }
}

#[cfg(test)]
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum BridgeReply {
    Proof(crate::protocol::UtreexoProofMessage),
    NotFound(crate::protocol::NotFound),
}

#[cfg(test)]
impl BridgeReply {
    pub(crate) fn msg_type(&self) -> crate::protocol::MessageType {
        match self {
            BridgeReply::Proof(_) => crate::protocol::UPROOF,
            BridgeReply::NotFound(_) => crate::protocol::NOTFOUND,
        }
    }

    pub(crate) fn encode_payload(&self) -> Vec<u8> {
        match self {
            BridgeReply::Proof(proof) => proof.to_bytes(),
            BridgeReply::NotFound(not_found) => {
                let mut out = Vec::new();
                not_found.encode(&mut out);
                out
            }
        }
    }
}

#[cfg(test)]
pub(crate) fn serve_getuproof(
    store: &impl ProofLookup,
    wire: crate::transport::WireVersion,
    request: &crate::protocol::GetUtreexoProof,
) -> BridgeReply {
    serve_getuproof_with_limit(
        store,
        wire.max_payload_len(crate::protocol::UPROOF),
        request,
    )
}

#[cfg(test)]
pub(crate) fn serve_getuproof_with_limit(
    store: &impl ProofLookup,
    max_payload_len: usize,
    request: &crate::protocol::GetUtreexoProof,
) -> BridgeReply {
    let Ok(Some(proof)) = store.lookup_proof(&request.block_hash()) else {
        return BridgeReply::NotFound(crate::protocol::NotFound::utreexo_proof(
            request.block_hash(),
        ));
    };
    assert_eq!(proof.block_hash(), request.block_hash());
    let encoded_size = proof.selected_encoded_size(request);
    if encoded_size > max_payload_len {
        return BridgeReply::NotFound(crate::protocol::NotFound::utreexo_proof(
            request.block_hash(),
        ));
    }
    let reply = proof.select(request);
    assert_eq!(reply.encoded_size(), encoded_size);
    assert!(reply.encoded_size() <= max_payload_len);
    BridgeReply::Proof(reply)
}

#[cfg(test)]
#[derive(Debug)]
pub(crate) enum ConnectionError {
    Io(std::io::Error),
    Transport(crate::transport::Error),
    Ping(crate::serialize::Error),
    GetUtreexoProof(crate::protocol::GetUtreexoProofError),
}

#[cfg(test)]
impl std::fmt::Display for ConnectionError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ConnectionError::Io(error) => write!(f, "socket: {error}"),
            ConnectionError::Transport(error) => write!(f, "frame: {error}"),
            ConnectionError::Ping(error) => write!(f, "ping payload: {error}"),
            ConnectionError::GetUtreexoProof(error) => write!(f, "{error}"),
        }
    }
}

#[cfg(test)]
impl std::error::Error for ConnectionError {}

#[cfg(test)]
pub(crate) fn handle_bridge_message(
    store: &impl ProofLookup,
    wire: crate::transport::WireVersion,
    message: &crate::transport::Message,
) -> Result<Option<(crate::protocol::MessageType, Vec<u8>)>, ConnectionError> {
    handle_bridge_message_with_limit(
        store,
        wire.max_payload_len(crate::protocol::UPROOF),
        message,
    )
}

#[cfg(test)]
fn handle_bridge_message_with_limit(
    store: &impl ProofLookup,
    uproof_payload_len_max: usize,
    message: &crate::transport::Message,
) -> Result<Option<(crate::protocol::MessageType, Vec<u8>)>, ConnectionError> {
    assert!(uproof_payload_len_max >= crate::transport::PAYLOAD_LENGTH_MAX as usize);
    assert!(uproof_payload_len_max <= crate::transport::V2_UPROOF_PAYLOAD_LENGTH_MAX);
    let msg_type = message.msg_type();
    if msg_type == crate::protocol::GETUPROOF {
        let request = crate::protocol::GetUtreexoProof::from_bytes(message.payload())
            .map_err(ConnectionError::GetUtreexoProof)?;
        let reply = serve_getuproof_with_limit(store, uproof_payload_len_max, &request);
        let reply_type = reply.msg_type();
        let payload = reply.encode_payload();
        let reply_limit = if reply_type == crate::protocol::UPROOF {
            uproof_payload_len_max
        } else {
            crate::transport::PAYLOAD_LENGTH_MAX as usize
        };
        assert!(payload.len() <= reply_limit);
        Ok(Some((reply_type, payload)))
    } else if msg_type == crate::protocol::PING {
        let mut input = message.payload();
        let nonce = u64::decode(&mut input).map_err(ConnectionError::Ping)?;
        let mut payload = Vec::with_capacity(size_of::<u64>());
        nonce.encode(&mut payload);
        assert_eq!(payload.len(), size_of::<u64>());
        Ok(Some((crate::protocol::PONG, payload)))
    } else {
        Ok(None)
    }
}

#[cfg(test)]
async fn read_bridge_message<S>(
    framing: &mut crate::transport::PeerFraming,
    stream: &mut S,
) -> Result<Option<crate::transport::Message>, ConnectionError>
where
    S: tokio::io::AsyncRead + Unpin,
{
    match framing.read_message(stream).await {
        Ok(message) => Ok(Some(message)),
        Err(crate::transport::ReadError::Closed) => Ok(None),
        Err(crate::transport::ReadError::Truncated) => Err(ConnectionError::Io(
            std::io::Error::new(std::io::ErrorKind::UnexpectedEof, "truncated message"),
        )),
        Err(crate::transport::ReadError::Io(error)) => Err(ConnectionError::Io(error)),
        Err(crate::transport::ReadError::Transport(error)) => {
            Err(ConnectionError::Transport(error))
        }
    }
}

#[cfg(test)]
pub(crate) async fn serve_connection<S>(
    mut stream: S,
    mut framing: crate::transport::PeerFraming,
    store: &impl ProofLookup,
) -> Result<(), ConnectionError>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    let uproof_payload_len_max = framing.max_payload_len(crate::protocol::UPROOF);
    while let Some(message) = read_bridge_message(&mut framing, &mut stream).await? {
        if let Some((reply_type, payload)) =
            handle_bridge_message_with_limit(store, uproof_payload_len_max, &message)?
        {
            let frame = framing.encode(reply_type, &payload);
            stream
                .write_all(&frame)
                .await
                .map_err(ConnectionError::Io)?;
            stream.flush().await.map_err(ConnectionError::Io)?;
        }
    }
    Ok(())
}

#[cfg(any(test, fuzzing))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum AssemblyError {
    BlockHashMismatch,
    UnexpectedTargets,
    TargetsAlreadySet,
    ProofHashCountMismatch { expected: usize, actual: usize },
    LeafDataCountMismatch { expected: usize, actual: usize },
    ConflictingProofHash { index: usize },
    ConflictingLeafData { index: usize },
    MissingTargets,
    MissingProofHash { index: usize },
    MissingLeafData { index: usize },
    InvalidProof(BridgeError),
}

#[cfg(any(test, fuzzing))]
impl std::fmt::Display for AssemblyError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            AssemblyError::BlockHashMismatch => {
                write!(f, "partial uproof block hash does not match assembly")
            }
            AssemblyError::UnexpectedTargets => {
                write!(
                    f,
                    "partial uproof returned targets when none were requested"
                )
            }
            AssemblyError::TargetsAlreadySet => {
                write!(f, "partial uproof supplied targets more than once")
            }
            AssemblyError::ProofHashCountMismatch { expected, actual } => {
                write!(
                    f,
                    "partial uproof returned {actual} proof hashes, expected {expected}"
                )
            }
            AssemblyError::LeafDataCountMismatch { expected, actual } => {
                write!(
                    f,
                    "partial uproof returned {actual} leaf datas, expected {expected}"
                )
            }
            AssemblyError::ConflictingProofHash { index } => {
                write!(f, "conflicting proof hash at index {index}")
            }
            AssemblyError::ConflictingLeafData { index } => {
                write!(f, "conflicting leaf data at index {index}")
            }
            AssemblyError::MissingTargets => write!(f, "assembled proof is missing targets"),
            AssemblyError::MissingProofHash { index } => {
                write!(f, "assembled proof is missing proof hash at index {index}")
            }
            AssemblyError::MissingLeafData { index } => {
                write!(f, "assembled proof is missing leaf data at index {index}")
            }
            AssemblyError::InvalidProof(error) => write!(f, "{error}"),
        }
    }
}

#[cfg(any(test, fuzzing))]
impl std::error::Error for AssemblyError {}

#[cfg(any(test, fuzzing))]
#[derive(Clone, Debug)]
pub(crate) struct PartialProofAssembler {
    block_hash: bitcoin_hashes::sha256d::Hash,
    targets: Option<Vec<u64>>,
    proof_hashes: Vec<Option<crate::utreexo::Hash>>,
    leaf_data: Vec<Option<crate::protocol::CompactLeafData>>,
}

#[cfg(any(test, fuzzing))]
impl PartialProofAssembler {
    pub(crate) fn new(
        block_hash: bitcoin_hashes::sha256d::Hash,
        total_proof_hashes: usize,
        total_leaves: usize,
    ) -> Self {
        assert!(total_proof_hashes <= crate::utreexo::PROOF_HASHES_MAX);
        assert!(total_leaves <= crate::utreexo::PROOF_TARGETS_MAX);
        Self {
            block_hash,
            targets: None,
            proof_hashes: vec![None; total_proof_hashes],
            leaf_data: vec![None; total_leaves],
        }
    }

    pub(crate) fn apply(
        &mut self,
        request: &crate::protocol::GetUtreexoProof,
        reply: &crate::protocol::UtreexoProofMessage,
    ) -> Result<(), AssemblyError> {
        if request.block_hash() != self.block_hash || reply.block_hash() != self.block_hash {
            return Err(AssemblyError::BlockHashMismatch);
        }
        let incoming_targets = if request.requests_targets() {
            if self.targets.is_some() {
                return Err(AssemblyError::TargetsAlreadySet);
            }
            if reply.targets().len() != self.leaf_data.len() {
                return Err(AssemblyError::InvalidProof(
                    BridgeError::LeafCountMismatch {
                        targets: reply.targets().len(),
                        leaves: self.leaf_data.len(),
                    },
                ));
            }
            Some(reply.targets())
        } else {
            if !reply.targets().is_empty() {
                return Err(AssemblyError::UnexpectedTargets);
            }
            None
        };

        let requested_hash_indices: Vec<usize> = (0..self.proof_hashes.len())
            .filter(|&index| request.is_proof_hash_requested(index))
            .collect();
        if reply.proof_hashes().len() != requested_hash_indices.len() {
            return Err(AssemblyError::ProofHashCountMismatch {
                expected: requested_hash_indices.len(),
                actual: reply.proof_hashes().len(),
            });
        }
        for (&index, &hash) in requested_hash_indices.iter().zip(reply.proof_hashes()) {
            if let Some(existing) = self.proof_hashes[index]
                && existing != hash
            {
                return Err(AssemblyError::ConflictingProofHash { index });
            }
        }

        let requested_leaf_indices: Vec<usize> = (0..self.leaf_data.len())
            .filter(|&index| request.is_leaf_data_requested(index))
            .collect();
        if reply.leaf_data().len() != requested_leaf_indices.len() {
            return Err(AssemblyError::LeafDataCountMismatch {
                expected: requested_leaf_indices.len(),
                actual: reply.leaf_data().len(),
            });
        }
        for (&index, leaf) in requested_leaf_indices.iter().zip(reply.leaf_data()) {
            if let Some(existing) = &self.leaf_data[index]
                && existing != leaf
            {
                return Err(AssemblyError::ConflictingLeafData { index });
            }
        }

        if let Some(targets) = incoming_targets {
            assert!(self.targets.is_none());
            self.targets = Some(targets.to_vec());
        }
        for (index, &hash) in requested_hash_indices.into_iter().zip(reply.proof_hashes()) {
            self.proof_hashes[index] = Some(hash);
        }
        for (index, leaf) in requested_leaf_indices.into_iter().zip(reply.leaf_data()) {
            self.leaf_data[index] = Some(leaf.clone());
        }
        Ok(())
    }

    pub(crate) fn finish(self) -> Result<BlockProof, AssemblyError> {
        let Some(targets) = self.targets else {
            return Err(AssemblyError::MissingTargets);
        };
        let mut proof_hashes = Vec::with_capacity(self.proof_hashes.len());
        for (index, hash) in self.proof_hashes.into_iter().enumerate() {
            let Some(hash) = hash else {
                return Err(AssemblyError::MissingProofHash { index });
            };
            proof_hashes.push(hash);
        }
        let mut leaf_data = Vec::with_capacity(self.leaf_data.len());
        for (index, leaf) in self.leaf_data.into_iter().enumerate() {
            let Some(leaf) = leaf else {
                return Err(AssemblyError::MissingLeafData { index });
            };
            leaf_data.push(leaf);
        }
        BlockProof::new(self.block_hash, targets, proof_hashes, leaf_data)
            .map_err(AssemblyError::InvalidProof)
    }
}

pub(crate) const UTREEXO_GRID_BLOCKS_MAX: u64 = 16 * crate::grid::FREE_SET_CHUNK_BITS_MAX;

const BRIDGE_READ_BATCH_BLOCKS_MAX: usize = 64;

const BRIDGE_CHECKPOINT_BLOCKS_MAX: usize = 512;

const BRIDGE_CHECKPOINT_DIRTY_ENTRIES_MAX: usize = 262_144;

const BRIDGE_QUERY_CHANNEL_CAPACITY: usize = 64;

const BRIDGE_RATE_WINDOW_MAX: std::time::Duration = std::time::Duration::from_secs(10);

pub const BRIDGE_PROGRESS_INTERVAL: std::time::Duration = std::time::Duration::from_secs(5);

const SIGNET_CHECKPOINT_HEIGHT: u32 = 331_881;

const SIGNET_CHECKPOINT_NUM_LEAVES: u64 = 163_448_509;

const SIGNET_CHECKPOINT_BLOCK_HASH_HEX: &str =
    "00000013de70c4cc657575e55ff9a6acc932729128b9434d31679178f71a1ca1";

const SIGNET_CHECKPOINT_ROOTS_HEX: [&str; 16] = [
    "819fe2ab44dd87a33dcc262d29890c6fad0111fa4a13507fc28fa63907f10cec",
    "3a08e8403f9f8740d076724dec22123ce6ea1dd5b5387d0889e3229a3cecd8a9",
    "2a990a42dc75ff5e0b1d5ce7b0aa52f3db5c58cc0f3c3fdfc7da4935edcb93c4",
    "78f67308229225f60ce781e24b2898d2fffc350774259eac6df999f3d7caf334",
    "f5cc57665fb9e9f017336c6795ecfa20ebcca8e372b2270a45b0b719e5d1b828",
    "3aa05ca40b5851de3711693f4c26d2ad0ea0e47fa7f0bd060a197fe69fa9eef7",
    "b4762ae42f3d017ba3fa403338275db4852868a67befa13454839d6052c4aaf2",
    "3eacdf34fce736ee009959138be9478288b6696a702dbf39ebc532ccdd46cad1",
    "aa07cb033f653d5d446c0a15599f67193ca82f436258a1ba0f1968e46cf5e7de",
    "4a4523c54f472ed4c696bc7abbc1918304d0559586dfbaa9f1dd3c06674c5833",
    "6ca17573455d699f95449b48cd559bf2d1ae7937c77ac672335c023dc77b7338",
    "e885d24c919131bc3ce641c74c493e2fd70fea5fe250f40d7b7e3e16137827f5",
    "f88eabe952734dd3655cce64d8af89bf85ddefe12a174aa525febcecb6f06605",
    "0fcc9ffe10130000dc09791272f0eafb45a3e7c0e69dab0392fbee8b8f217a34",
    "948a885d7ca57fd9cb9832a96bff33c30ccdb2613ceef5bc9c18aaa7e864da5d",
    "40ca03221215b734ae246941502b1696ba159271bcc7decf9b58906229c9843d",
];

const fn hex_nibble(byte: u8) -> u8 {
    match byte {
        b'0'..=b'9' => byte - b'0',
        b'a'..=b'f' => byte - b'a' + 10,
        b'A'..=b'F' => byte - b'A' + 10,
        _ => panic!("invalid hex digit"),
    }
}

const fn const_hex_32(hex: &str) -> [u8; 32] {
    let bytes = hex.as_bytes();
    assert!(bytes.len() == 64);
    let mut out = [0u8; 32];
    let mut i = 0;
    while i < 32 {
        out[i] = (hex_nibble(bytes[2 * i]) << 4) | hex_nibble(bytes[2 * i + 1]);
        i += 1;
    }
    out
}

const fn const_hex_32_reversed(hex: &str) -> [u8; 32] {
    let forward = const_hex_32(hex);
    let mut out = [0u8; 32];
    let mut i = 0;
    while i < 32 {
        out[i] = forward[31 - i];
        i += 1;
    }
    out
}

const SIGNET_CHECKPOINT_BLOCK_HASH: [u8; 32] =
    const_hex_32_reversed(SIGNET_CHECKPOINT_BLOCK_HASH_HEX);

const SIGNET_CHECKPOINT_ROOTS: [crate::utreexo::Hash; 16] = [
    const_hex_32(SIGNET_CHECKPOINT_ROOTS_HEX[0]),
    const_hex_32(SIGNET_CHECKPOINT_ROOTS_HEX[1]),
    const_hex_32(SIGNET_CHECKPOINT_ROOTS_HEX[2]),
    const_hex_32(SIGNET_CHECKPOINT_ROOTS_HEX[3]),
    const_hex_32(SIGNET_CHECKPOINT_ROOTS_HEX[4]),
    const_hex_32(SIGNET_CHECKPOINT_ROOTS_HEX[5]),
    const_hex_32(SIGNET_CHECKPOINT_ROOTS_HEX[6]),
    const_hex_32(SIGNET_CHECKPOINT_ROOTS_HEX[7]),
    const_hex_32(SIGNET_CHECKPOINT_ROOTS_HEX[8]),
    const_hex_32(SIGNET_CHECKPOINT_ROOTS_HEX[9]),
    const_hex_32(SIGNET_CHECKPOINT_ROOTS_HEX[10]),
    const_hex_32(SIGNET_CHECKPOINT_ROOTS_HEX[11]),
    const_hex_32(SIGNET_CHECKPOINT_ROOTS_HEX[12]),
    const_hex_32(SIGNET_CHECKPOINT_ROOTS_HEX[13]),
    const_hex_32(SIGNET_CHECKPOINT_ROOTS_HEX[14]),
    const_hex_32(SIGNET_CHECKPOINT_ROOTS_HEX[15]),
];

const _: () = assert!(UTREEXO_GRID_BLOCKS_MAX >= crate::grid::GRID_BLOCKS_MIN);
const _: () = assert!(UTREEXO_GRID_BLOCKS_MAX <= crate::grid::GRID_BLOCKS_MAX);
const _: () = assert!(BRIDGE_READ_BATCH_BLOCKS_MAX >= 1);
const _: () = assert!(BRIDGE_CHECKPOINT_BLOCKS_MAX >= BRIDGE_READ_BATCH_BLOCKS_MAX);
const _: () = assert!(BRIDGE_CHECKPOINT_DIRTY_ENTRIES_MAX >= 1);
const _: () = assert!(!BRIDGE_PROGRESS_INTERVAL.is_zero());
const _: () =
    assert!(SIGNET_CHECKPOINT_NUM_LEAVES.count_ones() as usize == SIGNET_CHECKPOINT_ROOTS.len());
const _: () = assert!(SIGNET_CHECKPOINT_NUM_LEAVES <= crate::utreexo::LEAVES_MAX);

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UtreexoCheckpoint {
    pub height: u32,
    pub block_hash: bitcoin_hashes::sha256d::Hash,
    pub num_leaves: u64,
    pub roots: Vec<Option<crate::utreexo::Hash>>,
}

impl UtreexoCheckpoint {
    pub fn signet() -> Self {
        let roots: Vec<Option<crate::utreexo::Hash>> = SIGNET_CHECKPOINT_ROOTS
            .into_iter()
            .map(|hash| (hash != crate::utreexo_forest::EMPTY_NODE).then_some(hash))
            .collect();
        assert_eq!(
            roots.len(),
            crate::utreexo::root_count_for_leaves(SIGNET_CHECKPOINT_NUM_LEAVES)
        );
        Self {
            height: SIGNET_CHECKPOINT_HEIGHT,
            block_hash: bitcoin_hashes::sha256d::Hash::from_byte_array(
                SIGNET_CHECKPOINT_BLOCK_HASH,
            ),
            num_leaves: SIGNET_CHECKPOINT_NUM_LEAVES,
            roots,
        }
    }

    pub fn for_network(network: crate::chainparams::Network) -> Option<Self> {
        match network {
            crate::chainparams::Network::Signet => Some(Self::signet()),
            crate::chainparams::Network::Mainnet
            | crate::chainparams::Network::Testnet4
            | crate::chainparams::Network::Regtest
            | crate::chainparams::Network::CustomSignet(_) => None,
        }
    }
}

pub(crate) fn format_utreexo_root_hex(root: Option<crate::utreexo::Hash>) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let bytes = root.unwrap_or(crate::utreexo_forest::EMPTY_NODE);
    let mut out = String::with_capacity(64);
    for byte in bytes {
        out.push(HEX[usize::from(byte >> 4)] as char);
        out.push(HEX[usize::from(byte & 0x0f)] as char);
    }
    assert_eq!(out.len(), 64);
    out
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UtreexoRoots {
    pub height: u32,
    pub block_hash: bitcoin_hashes::sha256d::Hash,
    pub num_leaves: u64,
    pub roots: Vec<Option<crate::utreexo::Hash>>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum UtreexoBridgeStatus {
    Running,
    Stopped(String),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UtreexoProofStats {
    pub first_height: std::num::NonZeroU32,
    pub tip_height: std::num::NonZeroU32,
    pub bytes_stored: std::num::NonZeroU64,
}

#[derive(Clone, Debug, PartialEq)]
pub struct UtreexoBridgeSnapshot {
    pub height: u32,
    pub block_hash: bitcoin_hashes::sha256d::Hash,
    pub num_leaves: u64,
    pub roots: Vec<Option<crate::utreexo::Hash>>,
    pub grid_blocks_used: u64,
    pub blocks_per_sec: f64,
    pub proofs: Option<UtreexoProofStats>,
    pub status: UtreexoBridgeStatus,
}

#[derive(Clone, Debug, PartialEq)]
pub enum UtreexoBridgeEvent {
    Progress {
        height: u32,
        blocks_per_sec: f64,
        grid_blocks: u64,
        caught_up: bool,
        rewound: bool,
    },
    Rebuild {
        height: u32,
        undo_bound: usize,
        reason: &'static str,
    },
    Checkpoint {
        height: u32,
        hash: bitcoin_hashes::sha256d::Hash,
        leaves: u64,
        matched: bool,
    },
    Stopped {
        height: u32,
        reason: String,
    },
}

#[derive(Default)]
pub struct UtreexoBridgeProgressThrottle {
    last: Option<tokio::time::Instant>,
}

impl UtreexoBridgeProgressThrottle {
    pub fn should_emit(
        &mut self,
        caught_up: bool,
        rewound: bool,
        now: tokio::time::Instant,
    ) -> bool {
        let emit = caught_up
            || rewound
            || self.last.is_none_or(|last_time| {
                now.saturating_duration_since(last_time) >= BRIDGE_PROGRESS_INTERVAL
            });
        if emit {
            self.last = Some(now);
        }
        emit
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum UtreexoBridgeStop {
    Stopped,
    ChainClosed,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum UtreexoBridgeErrorKind {
    ChainClosed,
    AlreadyRunning,
    NoStore,
    PrunedBlocks {
        tip_height: u32,
        prune_height: u64,
    },
    ProofsFromLowered {
        stored: u32,
        requested: u32,
        tip_height: u32,
    },
    ProofCorrupt(ProofCorruptReason),
    ProofTooLarge {
        byte_len: usize,
        max: usize,
    },
    Storage(crate::storage::StorageError),
    Grid(crate::grid::GridError),
    Forest(crate::utreexo::GridForestError),
    CorruptBlockMeta {
        start_height: u32,
        end_height: u32,
    },
    CorruptBlock {
        height: u32,
    },
    HeightOverflow,
    TaskFailed,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UtreexoBridgeError(UtreexoBridgeErrorKind);

impl UtreexoBridgeError {
    pub fn is_storage(&self) -> bool {
        matches!(
            self.0,
            UtreexoBridgeErrorKind::Storage(_)
                | UtreexoBridgeErrorKind::Grid(crate::grid::GridError::Io(_))
                | UtreexoBridgeErrorKind::Forest(
                    crate::utreexo::GridForestError::Grid(crate::grid::GridError::Io(_))
                        | crate::utreexo::GridForestError::Write(crate::grid::GridWriteError::Io(
                            _
                        ))
                        | crate::utreexo::GridForestError::Checkpoint(
                            crate::grid::GridCheckpointError::Io(_)
                        )
                )
        )
    }

    pub(crate) const fn new(kind: UtreexoBridgeErrorKind) -> Self {
        Self(kind)
    }

    #[cfg(test)]
    pub(crate) fn kind(&self) -> &UtreexoBridgeErrorKind {
        &self.0
    }
}

impl std::fmt::Display for UtreexoBridgeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match &self.0 {
            UtreexoBridgeErrorKind::ChainClosed => write!(f, "chain owner thread is not running"),
            UtreexoBridgeErrorKind::AlreadyRunning => {
                write!(f, "utreexo bridge runner already active")
            }
            UtreexoBridgeErrorKind::NoStore => {
                write!(f, "utreexo bridge requires persistent storage")
            }
            UtreexoBridgeErrorKind::PrunedBlocks {
                tip_height,
                prune_height,
            } => write!(
                f,
                "cannot build utreexo bridge from height {tip_height}: blocks up to height {prune_height} are pruned"
            ),
            UtreexoBridgeErrorKind::ProofsFromLowered {
                stored,
                requested,
                tip_height,
            } => write!(
                f,
                "cannot lower --utreexoproofsfrom from {stored} to {requested} on existing utreexo bridge at height {tip_height}; remove utreexo_grid, uproof_meta, and uproofs/ to rebuild"
            ),
            UtreexoBridgeErrorKind::ProofCorrupt(reason) => {
                write!(f, "corrupt utreexo proof store: {reason}")
            }
            UtreexoBridgeErrorKind::ProofTooLarge { byte_len, max } => write!(
                f,
                "encoded utreexo block proof of {byte_len} bytes exceeds maximum segment payload {max}"
            ),
            UtreexoBridgeErrorKind::Storage(error) => write!(f, "{error}"),
            UtreexoBridgeErrorKind::Grid(error) => write!(f, "{error}"),
            UtreexoBridgeErrorKind::Forest(error) => write!(f, "{error}"),
            UtreexoBridgeErrorKind::CorruptBlockMeta {
                start_height,
                end_height,
            } => write!(
                f,
                "corrupt block metadata while reading heights {start_height}..={end_height}"
            ),
            UtreexoBridgeErrorKind::CorruptBlock { height } => {
                write!(f, "stored block at height {height} is corrupt")
            }
            UtreexoBridgeErrorKind::HeightOverflow => write!(f, "block height exceeds u32::MAX"),
            UtreexoBridgeErrorKind::TaskFailed => write!(f, "utreexo bridge worker task failed"),
        }
    }
}

impl std::error::Error for UtreexoBridgeError {}

impl From<crate::storage::StorageError> for UtreexoBridgeError {
    fn from(error: crate::storage::StorageError) -> Self {
        Self(UtreexoBridgeErrorKind::Storage(error))
    }
}

impl From<crate::grid::GridError> for UtreexoBridgeError {
    fn from(error: crate::grid::GridError) -> Self {
        Self(UtreexoBridgeErrorKind::Grid(error))
    }
}

impl From<crate::utreexo::GridForestError> for UtreexoBridgeError {
    fn from(error: crate::utreexo::GridForestError) -> Self {
        Self(UtreexoBridgeErrorKind::Forest(error))
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum UtreexoBridgeQueryError {
    Stopped(String),
    Unavailable,
    HeightAboveTip {
        requested: u32,
        tip: u32,
    },
    HeightOutsideUndoHistory {
        requested: u32,
        oldest: Option<u32>,
        tip: u32,
    },
    Storage(String),
}

impl std::fmt::Display for UtreexoBridgeQueryError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            UtreexoBridgeQueryError::Stopped(reason) => {
                write!(f, "Utreexo bridge is stopped: {reason}")
            }
            UtreexoBridgeQueryError::Unavailable => {
                write!(f, "Utreexo bridge service unavailable")
            }
            UtreexoBridgeQueryError::HeightAboveTip { requested, tip } => write!(
                f,
                "Block height {requested} exceeds Utreexo forest tip height {tip}"
            ),
            UtreexoBridgeQueryError::HeightOutsideUndoHistory {
                requested,
                oldest,
                tip,
            } => match oldest {
                Some(oldest) => write!(
                    f,
                    "Block height {requested} is outside Utreexo undo history (available: {oldest}..={tip})"
                ),
                None => write!(
                    f,
                    "Block height {requested} is outside Utreexo undo history (only tip height {tip} is available)"
                ),
            },
            UtreexoBridgeQueryError::Storage(reason) => {
                write!(f, "Utreexo forest read failed: {reason}")
            }
        }
    }
}

impl std::error::Error for UtreexoBridgeQueryError {}

struct BridgeQuery {
    height: u32,
    reply: tokio::sync::oneshot::Sender<Result<UtreexoRoots, UtreexoBridgeQueryError>>,
}

#[derive(Clone, Debug)]
pub struct UtreexoBridgeHandle {
    chain: crate::chain::ChainHandle,
    snapshot: tokio::sync::watch::Receiver<UtreexoBridgeSnapshot>,
    queries: tokio::sync::mpsc::Sender<BridgeQuery>,
    proof_reader: Option<UtreexoProofReader>,
}

impl UtreexoBridgeHandle {
    pub fn snapshot(&self) -> UtreexoBridgeSnapshot {
        self.snapshot.borrow().clone()
    }

    pub fn proof_reader(&self) -> Option<UtreexoProofReader> {
        self.proof_reader.clone()
    }

    pub async fn lookup_proof(
        &self,
        block_hash: &bitcoin_hashes::sha256d::Hash,
    ) -> Result<Option<std::sync::Arc<BlockProof>>, UtreexoBridgeQueryError> {
        let current = self.snapshot();
        if let UtreexoBridgeStatus::Stopped(reason) = current.status {
            return Err(UtreexoBridgeQueryError::Stopped(reason));
        }
        let Some(reader) = self.proof_reader.clone() else {
            return Err(UtreexoBridgeQueryError::Unavailable);
        };
        let height = match self.chain.active_block_height(*block_hash).await {
            Ok(Some(height)) => height,
            Ok(None) => return Ok(None),
            Err(crate::chain::ChainCallError::Closed) => {
                return Err(UtreexoBridgeQueryError::Unavailable);
            }
        };
        let hash = *block_hash;
        tokio::task::spawn_blocking(move || reader.read_proof_at_height(height, hash))
            .await
            .map_err(|_| UtreexoBridgeQueryError::Unavailable)?
            .map_err(|error| UtreexoBridgeQueryError::Storage(error.to_string()))
    }

    pub async fn roots_at(
        &self,
        height: Option<u32>,
    ) -> Result<UtreexoRoots, UtreexoBridgeQueryError> {
        let current = self.snapshot();
        if let UtreexoBridgeStatus::Stopped(reason) = current.status {
            return Err(UtreexoBridgeQueryError::Stopped(reason));
        }
        let Some(target_height) = height else {
            return Ok(UtreexoRoots {
                height: current.height,
                block_hash: current.block_hash,
                num_leaves: current.num_leaves,
                roots: current.roots,
            });
        };
        let (reply_tx, reply_rx) = tokio::sync::oneshot::channel();
        if self
            .queries
            .send(BridgeQuery {
                height: target_height,
                reply: reply_tx,
            })
            .await
            .is_err()
        {
            if let UtreexoBridgeStatus::Stopped(reason) = self.snapshot().status {
                return Err(UtreexoBridgeQueryError::Stopped(reason));
            }
            return Err(UtreexoBridgeQueryError::Unavailable);
        }
        match reply_rx.await {
            Ok(result) => result,
            Err(_) => {
                if let UtreexoBridgeStatus::Stopped(reason) = self.snapshot().status {
                    return Err(UtreexoBridgeQueryError::Stopped(reason));
                }
                Err(UtreexoBridgeQueryError::Unavailable)
            }
        }
    }
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct BridgePlanRequest {
    tip: Option<(u32, bitcoin_hashes::sha256d::Hash)>,
    header_hashes_len: usize,
    batch_max: usize,
}

pub(crate) type BridgePlanReply =
    tokio::sync::oneshot::Receiver<Result<Option<PlannedBridgeBatch>, UtreexoBridgeError>>;

pub(crate) enum PlannedBridgeBatch {
    Rewind {
        committed_hashes: Vec<(u32, Option<bitcoin_hashes::sha256d::Hash>)>,
    },
    Advance {
        store: crate::chain::SharedHeaderStore,
        reorg_epoch: u64,
        staged_blocks_height: u32,
        start_height: std::num::NonZeroU32,
        block_hashes: Vec<bitcoin_hashes::sha256d::Hash>,
        prefix_hashes: Vec<bitcoin_hashes::sha256d::Hash>,
    },
}

pub(crate) fn check_bridge_startup_on_inner(
    chain: &crate::chain::ChainInner,
    tip_height: u32,
) -> Result<(), UtreexoBridgeError> {
    let Some(store) = chain.shared_store() else {
        return Err(UtreexoBridgeError::new(UtreexoBridgeErrorKind::NoStore));
    };
    let prune_height = {
        let guard = crate::chain::lock_header_store(&store);
        guard.prune_state().prune_height()
    };
    if prune_height > 0 && u64::from(tip_height) < prune_height {
        return Err(UtreexoBridgeError::new(
            UtreexoBridgeErrorKind::PrunedBlocks {
                tip_height,
                prune_height,
            },
        ));
    }
    Ok(())
}

pub(crate) fn prepare_bridge_batch_on_inner(
    chain: &crate::chain::ChainInner,
    request: BridgePlanRequest,
) -> Result<Option<PlannedBridgeBatch>, UtreexoBridgeError> {
    assert!(request.batch_max >= 1);
    assert!(request.batch_max <= BRIDGE_READ_BATCH_BLOCKS_MAX);
    if chain.is_commit_in_flight() {
        return Ok(None);
    }
    let Some(store) = chain.shared_store() else {
        return Err(UtreexoBridgeError::new(UtreexoBridgeErrorKind::NoStore));
    };
    let (staged_blocks_height, reorg_epoch, prune_height) = {
        let guard = crate::chain::lock_header_store(&store);
        assert!(!guard.is_commit_in_flight());
        if guard.needs_recovery() {
            return Ok(None);
        }
        (
            guard.staged_blocks_height(),
            guard.reorg_epoch(),
            guard.prune_state().prune_height(),
        )
    };
    let staged_u32 = u32::try_from(staged_blocks_height)
        .map_err(|_| UtreexoBridgeError::new(UtreexoBridgeErrorKind::HeightOverflow))?;
    let (tip_height, tip_hash) = match request.tip {
        Some((height, hash)) => (height, hash),
        None => (0u32, chain.network().genesis().hash()),
    };
    if prune_height > 0 && u64::from(tip_height) < prune_height {
        return Err(UtreexoBridgeError::new(
            UtreexoBridgeErrorKind::PrunedBlocks {
                tip_height,
                prune_height,
            },
        ));
    }
    let tip_height_usize = usize::try_from(tip_height).expect("u32 fits in usize");
    let committed_hash =
        |height: usize| (height <= staged_blocks_height).then(|| chain.header_hash_at(height));

    if committed_hash(tip_height_usize) != Some(tip_hash) {
        let window = crate::utreexo::UNDO_HISTORY_MAX + 1;
        let mut committed_hashes = Vec::with_capacity(window + 1);
        for offset in 0..=window {
            if let Some(h) = tip_height_usize.checked_sub(offset) {
                let h_u32 = u32::try_from(h).expect("height fits in u32");
                committed_hashes.push((h_u32, committed_hash(h)));
            }
        }
        assert!(committed_hashes.len() <= window + 1);
        return Ok(Some(PlannedBridgeBatch::Rewind { committed_hashes }));
    }

    if tip_height_usize == staged_blocks_height {
        return Ok(None);
    }
    assert!(tip_height_usize < staged_blocks_height);

    let prefix_hashes = if request.header_hashes_len <= tip_height_usize {
        let mut hashes = Vec::with_capacity(tip_height_usize + 1 - request.header_hashes_len);
        for h in request.header_hashes_len..=tip_height_usize {
            hashes.push(chain.header_hash_at(h));
        }
        hashes
    } else {
        Vec::new()
    };

    let start_height_usize = tip_height_usize + 1;
    let end_height_usize =
        staged_blocks_height.min(tip_height_usize.saturating_add(request.batch_max));
    let start_height_u32 = u32::try_from(start_height_usize)
        .map_err(|_| UtreexoBridgeError::new(UtreexoBridgeErrorKind::HeightOverflow))?;
    let start_height =
        std::num::NonZeroU32::new(start_height_u32).expect("next block height is non-zero");
    let mut block_hashes = Vec::with_capacity(end_height_usize - start_height_usize + 1);
    for h in start_height_usize..=end_height_usize {
        block_hashes.push(chain.header_hash_at(h));
    }
    assert!(!block_hashes.is_empty());
    assert!(block_hashes.len() <= request.batch_max);

    Ok(Some(PlannedBridgeBatch::Advance {
        store,
        reorg_epoch,
        staged_blocks_height: staged_u32,
        start_height,
        block_hashes,
        prefix_hashes,
    }))
}

struct RateTracker {
    window_started: Option<std::time::Instant>,
    window_blocks: u64,
    last_rate: f64,
}

impl RateTracker {
    fn new() -> Self {
        Self {
            window_started: None,
            window_blocks: 0,
            last_rate: 0.0,
        }
    }

    fn record(
        &mut self,
        blocks: u64,
        batch_started: std::time::Instant,
        now: std::time::Instant,
    ) -> f64 {
        if blocks == 0 {
            return self.last_rate;
        }
        let started = match self.window_started {
            Some(started) if now.saturating_duration_since(started) <= BRIDGE_RATE_WINDOW_MAX => {
                started
            }
            _ => {
                self.window_started = Some(batch_started);
                self.window_blocks = 0;
                batch_started
            }
        };
        self.window_blocks = self.window_blocks.saturating_add(blocks);
        let elapsed = now.saturating_duration_since(started).as_secs_f64();
        let rate = if elapsed >= 1e-6 {
            (self.window_blocks as f64) / elapsed
        } else {
            self.window_blocks as f64
        };
        self.last_rate = if rate.is_finite() && rate >= 0.0 {
            rate
        } else {
            0.0
        };
        assert!(self.last_rate.is_finite());
        assert!(self.last_rate >= 0.0);
        self.last_rate
    }
}

fn truncate_proof_tails(
    storage: &mut dyn crate::storage::Storage,
    state: &ProofManifestState,
) -> Result<(), crate::storage::StorageError> {
    let sector_size = crate::storage::SECTOR_SIZE as u64;
    match &state.cursor {
        None => {
            storage.remove_segments_above(crate::storage::SegmentKind::UtreexoProof, 0)?;
            if storage.file_bytes(crate::storage::FileId::UtreexoProofSegment(0))? > 0 {
                storage.truncate_sectors(crate::storage::FileId::UtreexoProofSegment(0), 0)?;
                storage.sync(crate::storage::FileId::UtreexoProofSegment(0))?;
            }
            if storage.file_bytes(crate::storage::FileId::UtreexoProofMeta)? > 0 {
                storage.truncate_sectors(crate::storage::FileId::UtreexoProofMeta, 0)?;
                storage.sync(crate::storage::FileId::UtreexoProofMeta)?;
            }
        }
        Some(cursor) => {
            let full_meta_sectors = u64::from(cursor.full_meta_sectors());
            let committed_meta_bytes = full_meta_sectors * sector_size;
            if storage.file_bytes(crate::storage::FileId::UtreexoProofMeta)? > committed_meta_bytes
            {
                storage.truncate_sectors(
                    crate::storage::FileId::UtreexoProofMeta,
                    full_meta_sectors,
                )?;
                storage.sync(crate::storage::FileId::UtreexoProofMeta)?;
            }
            storage.remove_segments_above(
                crate::storage::SegmentKind::UtreexoProof,
                cursor.active_segment,
            )?;
            let active_file = crate::storage::FileId::UtreexoProofSegment(cursor.active_segment);
            let active_sectors = u64::from(cursor.active_sectors.get());
            let committed_active_bytes = active_sectors * sector_size;
            if storage.file_bytes(active_file)? > committed_active_bytes {
                storage.truncate_sectors(active_file, active_sectors)?;
                storage.sync(active_file)?;
            }
        }
    }
    Ok(())
}

fn read_proof_meta_sector_from_storage(
    storage: &dyn crate::storage::Storage,
    sector_index: u32,
) -> Result<DecodedProofMetaSector, UtreexoBridgeError> {
    let mut sector = crate::storage::Sector::ZERO;
    match storage.read_sectors(
        crate::storage::FileId::UtreexoProofMeta,
        u64::from(sector_index),
        std::slice::from_mut(&mut sector),
    ) {
        Ok(()) => {}
        Err(error) if error.kind() == std::io::ErrorKind::UnexpectedEof => {
            return Err(UtreexoBridgeError::new(
                UtreexoBridgeErrorKind::ProofCorrupt(ProofCorruptReason::MetaTruncated),
            ));
        }
        Err(error) => return Err(error.into()),
    }
    decode_proof_meta_sector(u64::from(sector_index), &sector).ok_or_else(|| {
        UtreexoBridgeError::new(UtreexoBridgeErrorKind::ProofCorrupt(
            ProofCorruptReason::MetaSector,
        ))
    })
}

fn verify_and_recover_proof_files(
    storage: &mut dyn crate::storage::Storage,
    state: &ProofManifestState,
    tip_hash: Option<bitcoin_hashes::sha256d::Hash>,
) -> Result<(), UtreexoBridgeError> {
    let sector_size = crate::storage::SECTOR_SIZE as u64;
    let Some(cursor) = &state.cursor else {
        truncate_proof_tails(storage, state)?;
        return Ok(());
    };
    let Some(tip_hash) = tip_hash else {
        return Err(UtreexoBridgeError::new(
            UtreexoBridgeErrorKind::ProofCorrupt(ProofCorruptReason::TipHashMismatch),
        ));
    };
    let full_meta_sectors = cursor.full_meta_sectors();
    let required_meta_bytes = u64::from(full_meta_sectors) * sector_size;
    let actual_meta_bytes = storage.file_bytes(crate::storage::FileId::UtreexoProofMeta)?;
    if actual_meta_bytes < required_meta_bytes {
        return Err(UtreexoBridgeError::new(
            UtreexoBridgeErrorKind::ProofCorrupt(ProofCorruptReason::MetaTruncated),
        ));
    }
    if full_meta_sectors > 0 {
        let last_sector = read_proof_meta_sector_from_storage(storage, full_meta_sectors - 1)?;
        if last_sector.digest != cursor.last_meta_digest {
            return Err(UtreexoBridgeError::new(
                UtreexoBridgeErrorKind::ProofCorrupt(ProofCorruptReason::MetaSector),
            ));
        }
        let last_in_sector = last_sector.rows[PROOF_METAS_PER_SECTOR - 1];
        if cursor.meta_tail.is_empty() {
            if last_in_sector.segment != cursor.active_segment
                || last_in_sector.end_sector() != cursor.active_sectors.get()
            {
                return Err(UtreexoBridgeError::new(
                    UtreexoBridgeErrorKind::ProofCorrupt(ProofCorruptReason::MetaSector),
                ));
            }
            if last_in_sector.block_hash != *tip_hash.as_byte_array() {
                return Err(UtreexoBridgeError::new(
                    UtreexoBridgeErrorKind::ProofCorrupt(ProofCorruptReason::TipHashMismatch),
                ));
            }
        } else {
            let first_tail = cursor.meta_tail[0];
            if !crate::storage::segment_follows(
                last_in_sector.segment,
                last_in_sector.end_sector(),
                first_tail.segment,
                first_tail.sector,
            ) {
                return Err(UtreexoBridgeError::new(
                    UtreexoBridgeErrorKind::ProofCorrupt(ProofCorruptReason::MetaSector),
                ));
            }
        }
    }
    let active_file = crate::storage::FileId::UtreexoProofSegment(cursor.active_segment);
    let required_active_bytes = u64::from(cursor.active_sectors.get()) * sector_size;
    let actual_active_bytes = storage.file_bytes(active_file)?;
    if actual_active_bytes < required_active_bytes {
        return Err(UtreexoBridgeError::new(
            UtreexoBridgeErrorKind::ProofCorrupt(ProofCorruptReason::SegmentTruncated),
        ));
    }
    truncate_proof_tails(storage, state)?;
    let mut sum_bytes = 0u64;
    for segment in 0..cursor.active_segment {
        let len = storage.file_bytes(crate::storage::FileId::UtreexoProofSegment(segment))?;
        if len == 0 || !len.is_multiple_of(sector_size) {
            return Err(UtreexoBridgeError::new(
                UtreexoBridgeErrorKind::ProofCorrupt(ProofCorruptReason::SegmentTruncated),
            ));
        }
        sum_bytes = sum_bytes.checked_add(len).ok_or_else(|| {
            UtreexoBridgeError::new(UtreexoBridgeErrorKind::ProofCorrupt(
                ProofCorruptReason::SegmentSizeMismatch,
            ))
        })?;
    }
    let final_active_bytes = storage.file_bytes(active_file)?;
    if final_active_bytes != required_active_bytes {
        return Err(UtreexoBridgeError::new(
            UtreexoBridgeErrorKind::ProofCorrupt(ProofCorruptReason::SegmentSizeMismatch),
        ));
    }
    sum_bytes = sum_bytes.checked_add(final_active_bytes).ok_or_else(|| {
        UtreexoBridgeError::new(UtreexoBridgeErrorKind::ProofCorrupt(
            ProofCorruptReason::SegmentSizeMismatch,
        ))
    })?;
    if sum_bytes != cursor.total_segment_bytes.get() {
        return Err(UtreexoBridgeError::new(
            UtreexoBridgeErrorKind::ProofCorrupt(ProofCorruptReason::SegmentSizeMismatch),
        ));
    }
    Ok(())
}

pub(crate) struct UnrecoveredBridgeStore<S: crate::storage::Storage> {
    forest: crate::utreexo::GridForest<S>,
    proof_state: ProofManifestState,
    raise_proofs_from_on_finalize: Option<u32>,
    segment_sectors_max: u32,
    proof_read_backend: Option<std::sync::Arc<dyn crate::storage::UtreexoProofRead>>,
}

impl<S: crate::storage::Storage> UnrecoveredBridgeStore<S> {
    pub(crate) fn tip_height(&self) -> u32 {
        self.forest.tip_height().unwrap_or(0)
    }

    pub(crate) fn finalize(mut self) -> Result<UtreexoBridgeStore<S>, UtreexoBridgeError> {
        let tip = self.forest.tip();
        verify_and_recover_proof_files(
            self.forest.storage_mut(),
            &self.proof_state,
            tip.map(|(_, hash)| hash),
        )?;
        if let Some(raised_from) = self.raise_proofs_from_on_finalize {
            assert!(self.proof_state.cursor.is_none());
            self.proof_state.proofs_from = raised_from;
            self.forest
                .set_working_proof_state(self.proof_state.clone());
            self.forest.checkpoint()?;
        }
        let view = std::sync::Arc::new(std::sync::RwLock::new(CommittedProofView {
            epoch: 0,
            forest_tip: self.forest.tip(),
            proofs: self.proof_state.clone(),
        }));
        let proof_reader = self
            .proof_read_backend
            .map(|backend| UtreexoProofReader::new(std::sync::Arc::clone(&view), backend));
        Ok(UtreexoBridgeStore {
            forest: self.forest,
            proof_state: self.proof_state,
            segment_sectors_max: self.segment_sectors_max,
            touched_segments: Vec::new(),
            meta_dirty: false,
            reader_view: view,
            proof_reader,
        })
    }
}

pub(crate) struct UtreexoBridgeStore<S: crate::storage::Storage> {
    forest: crate::utreexo::GridForest<S>,
    proof_state: ProofManifestState,
    segment_sectors_max: u32,
    touched_segments: Vec<u32>,
    meta_dirty: bool,
    reader_view: std::sync::Arc<std::sync::RwLock<CommittedProofView>>,
    proof_reader: Option<UtreexoProofReader>,
}

impl<S: crate::storage::Storage> UtreexoBridgeStore<S> {
    pub(crate) fn open_unrecovered(
        storage: S,
        grid_capacity: u64,
        forest_config: crate::utreexo::GridForestConfig,
        proofs_from: u32,
        segment_sectors_max: u32,
    ) -> Result<UnrecoveredBridgeStore<S>, UtreexoBridgeError> {
        assert!(grid_capacity >= crate::grid::GRID_BLOCKS_MIN);
        assert!(grid_capacity <= crate::grid::GRID_BLOCKS_MAX);
        assert!(segment_sectors_max >= 1);
        let proof_read_backend = storage.utreexo_proof_reader();
        let grid =
            crate::grid::Grid::open(storage, crate::storage::FileId::UtreexoGrid, grid_capacity)?;
        let forest = if forest_config == crate::utreexo::GridForestConfig::DEFAULT {
            crate::utreexo::GridForest::open(grid)?
        } else {
            crate::utreexo::GridForest::open_with_config(grid, forest_config)?
        };
        let (proof_state, raise_proofs_from_on_finalize) = match forest.tip() {
            None => (ProofManifestState::empty(proofs_from), None),
            Some((tip_height, _)) => {
                let Some(committed) = forest.committed_proof_state() else {
                    return Err(UtreexoBridgeError::new(
                        UtreexoBridgeErrorKind::ProofCorrupt(ProofCorruptReason::MissingProofState),
                    ));
                };
                let stored_first = committed.first_height();
                let requested_first = effective_first_proof_height(proofs_from);
                if requested_first < stored_first {
                    return Err(UtreexoBridgeError::new(
                        UtreexoBridgeErrorKind::ProofsFromLowered {
                            stored: committed.proofs_from,
                            requested: proofs_from,
                            tip_height,
                        },
                    ));
                }
                let raise = (committed.cursor.is_none() && requested_first > stored_first)
                    .then_some(proofs_from);
                (committed.clone(), raise)
            }
        };
        Ok(UnrecoveredBridgeStore {
            forest,
            proof_state,
            raise_proofs_from_on_finalize,
            segment_sectors_max,
            proof_read_backend,
        })
    }

    #[cfg(test)]
    pub(crate) fn open(
        storage: S,
        grid_capacity: u64,
        forest_config: crate::utreexo::GridForestConfig,
        proofs_from: u32,
        segment_sectors_max: u32,
    ) -> Result<Self, UtreexoBridgeError> {
        Self::open_unrecovered(
            storage,
            grid_capacity,
            forest_config,
            proofs_from,
            segment_sectors_max,
        )?
        .finalize()
    }

    pub(crate) fn forest(&self) -> &crate::utreexo::GridForest<S> {
        &self.forest
    }

    pub(crate) fn proof_reader(&self) -> Option<UtreexoProofReader> {
        self.proof_reader.clone()
    }

    pub(crate) fn proof_stats(&self, tip_height: u32) -> Option<UtreexoProofStats> {
        self.proof_state.stats(tip_height)
    }

    #[cfg(test)]
    pub(crate) fn proof_state(&self) -> &ProofManifestState {
        &self.proof_state
    }

    #[cfg(test)]
    pub(crate) fn into_storage(self) -> S {
        self.forest.into_grid().into_storage()
    }

    fn forest_tip_manifest(&self) -> Option<crate::utreexo::ForestTip> {
        self.forest
            .tip()
            .map(|(height, hash)| crate::utreexo::ForestTip {
                height,
                block_hash: *hash.as_byte_array(),
            })
    }

    fn record_proof_for_height(
        &mut self,
        height: u32,
        proof: &BlockProof,
    ) -> Result<(), UtreexoBridgeError> {
        assert!(height >= 1);
        if height < self.proof_state.first_height().get() {
            assert!(self.proof_state.cursor.is_none());
            self.forest
                .set_working_proof_state(self.proof_state.clone());
            return Ok(());
        }
        let raw = proof.to_bytes();
        if raw.len() > PROOF_RAW_SIZE_MAX {
            return Err(UtreexoBridgeError::new(
                UtreexoBridgeErrorKind::ProofTooLarge {
                    byte_len: raw.len(),
                    max: PROOF_RAW_SIZE_MAX,
                },
            ));
        }
        let byte_len = u32::try_from(raw.len()).expect("validated proof len fits in u32");
        assert!(byte_len >= PROOF_RAW_SIZE_MIN);
        let needed_sectors = crate::storage::sectors_for_bytes(byte_len);
        let digest = crate::storage::sha256_bytes(&raw);
        let (cur_segment, cur_sectors) = match &self.proof_state.cursor {
            None => (0u32, 0u32),
            Some(cursor) => (cursor.active_segment, cursor.active_sectors.get()),
        };
        let (segment, start_sector) = crate::storage::next_segment_slot(
            cur_segment,
            cur_sectors,
            needed_sectors,
            self.segment_sectors_max,
        );
        self.forest.storage_mut().write_padded_bytes(
            crate::storage::FileId::UtreexoProofSegment(segment),
            u64::from(start_sector),
            &raw,
        )?;
        drop(raw);
        let meta = ProofMeta {
            segment,
            sector: start_sector,
            byte_len,
            block_hash: *proof.block_hash().as_byte_array(),
            digest,
        };
        let end_sector = meta.end_sector();
        let added_bytes = u64::from(needed_sectors) * (crate::storage::SECTOR_SIZE as u64);
        let per_sector = u32::try_from(PROOF_METAS_PER_SECTOR).expect("fits in u32");
        let mut next_state = self.proof_state.clone();
        let mut flush_meta: Option<(u32, crate::storage::Sector)> = None;
        match &mut next_state.cursor {
            None => {
                assert_eq!(height, next_state.first_height().get());
                next_state.cursor = Some(NonEmptyProofCursor {
                    proof_count: std::num::NonZeroU32::MIN,
                    active_segment: segment,
                    active_sectors: std::num::NonZeroU32::new(end_sector)
                        .expect("end sector is non-zero"),
                    total_segment_bytes: std::num::NonZeroU64::new(added_bytes)
                        .expect("added bytes are non-zero"),
                    last_meta_digest: [0u8; PROOF_META_DIGEST_SIZE],
                    meta_tail: vec![meta],
                });
            }
            Some(cursor) => {
                let next_count = cursor.proof_count.get().checked_add(1).ok_or_else(|| {
                    UtreexoBridgeError::new(UtreexoBridgeErrorKind::HeightOverflow)
                })?;
                cursor.proof_count =
                    std::num::NonZeroU32::new(next_count).expect("next count is non-zero");
                cursor.active_segment = segment;
                cursor.active_sectors =
                    std::num::NonZeroU32::new(end_sector).expect("end sector is non-zero");
                let total_bytes = cursor
                    .total_segment_bytes
                    .get()
                    .checked_add(added_bytes)
                    .expect("total segment bytes fit in u64");
                cursor.total_segment_bytes =
                    std::num::NonZeroU64::new(total_bytes).expect("total bytes are non-zero");
                cursor.meta_tail.push(meta);
                if cursor.meta_tail.len() == PROOF_METAS_PER_SECTOR {
                    let sector_index = (cursor.proof_count.get() / per_sector) - 1;
                    let (sector, new_digest) = encode_proof_meta_sector(
                        u64::from(sector_index),
                        cursor.last_meta_digest,
                        &cursor.meta_tail,
                    );
                    cursor.last_meta_digest = new_digest;
                    cursor.meta_tail.clear();
                    flush_meta = Some((sector_index, sector));
                }
            }
        }
        if let Some((sector_index, sector)) = flush_meta {
            self.forest.storage_mut().write_sectors(
                crate::storage::FileId::UtreexoProofMeta,
                u64::from(sector_index),
                std::slice::from_ref(&sector),
            )?;
            self.meta_dirty = true;
        }
        assert!(
            self.touched_segments
                .last()
                .is_none_or(|&prev| prev <= segment)
        );
        if self.touched_segments.last() != Some(&segment) {
            self.touched_segments.push(segment);
        }
        self.proof_state = next_state;
        self.forest
            .set_working_proof_state(self.proof_state.clone());
        Ok(())
    }

    pub(crate) fn add_block(
        &mut self,
        height: std::num::NonZeroU32,
        block: &crate::block::Block,
        undo: &[u8],
        block_hash_at: impl FnMut(std::num::NonZeroU32) -> Option<bitcoin_hashes::sha256d::Hash>,
    ) -> Result<BlockProof, UtreexoBridgeError> {
        let proof = self.forest.add_block(height, block, undo, block_hash_at)?;
        if let Err(error) = self.record_proof_for_height(height.get(), &proof) {
            if self.forest.rollback_block().is_err() {
                self.forest.discard_uncommitted();
                self.proof_state = self
                    .forest
                    .committed_proof_state()
                    .cloned()
                    .unwrap_or_else(|| ProofManifestState::empty(self.proof_state.proofs_from));
                self.touched_segments.clear();
                self.meta_dirty = false;
            }
            assert!(self.proof_state.matches_tip(self.forest_tip_manifest()));
            return Err(error);
        }
        assert!(self.proof_state.matches_tip(self.forest_tip_manifest()));
        Ok(proof)
    }

    #[cfg(test)]
    pub(crate) fn store_synthetic_block_proof(
        &mut self,
        height: u32,
        proof: &BlockProof,
    ) -> Result<(), UtreexoBridgeError> {
        assert!(height >= 1);
        let tip_before = self.forest.tip_height();
        let expected_height = tip_before.map_or(1, |h| h + 1);
        assert_eq!(height, expected_height);
        let prev_hash = self
            .forest
            .tip()
            .map_or([0u8; 32], |(_, hash)| *hash.as_byte_array());
        let block_hash_bytes = *proof.block_hash().as_byte_array();
        let _ = self
            .forest
            .apply_block_with_hash(height, block_hash_bytes, prev_hash, &[], &[])?;
        self.record_proof_for_height(height, proof)?;
        self.checkpoint()?;
        Ok(())
    }

    fn sync_pending_proof_writes(
        &mut self,
        max_segment: Option<u32>,
        sync_meta: bool,
    ) -> Result<(), UtreexoBridgeError> {
        for pair in self.touched_segments.windows(2) {
            assert!(pair[0] < pair[1]);
        }
        for &segment in &self.touched_segments {
            if max_segment.is_none_or(|limit| segment <= limit) {
                self.forest
                    .storage_mut()
                    .sync(crate::storage::FileId::UtreexoProofSegment(segment))?;
            }
        }
        if sync_meta && self.meta_dirty {
            self.forest
                .storage_mut()
                .sync(crate::storage::FileId::UtreexoProofMeta)?;
        }
        Ok(())
    }

    pub(crate) fn checkpoint(&mut self) -> Result<u64, UtreexoBridgeError> {
        let max_segment = self.proof_state.cursor.as_ref().map(|c| c.active_segment);
        let sync_meta = self
            .proof_state
            .cursor
            .as_ref()
            .is_some_and(|c| c.full_meta_sectors() > 0);
        self.sync_pending_proof_writes(max_segment, sync_meta)?;
        self.forest
            .set_working_proof_state(self.proof_state.clone());
        let sequence = self.forest.checkpoint()?;
        self.touched_segments.clear();
        self.meta_dirty = false;
        let mut view = self
            .reader_view
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        view.forest_tip = self.forest.tip();
        view.proofs = self.proof_state.clone();
        Ok(sequence)
    }

    fn compute_rolled_back_proof_state(&self) -> Result<ProofManifestState, UtreexoBridgeError> {
        let tip = self.forest.tip();
        let proofs_from = self.proof_state.proofs_from;
        let target_count = expected_proof_count(tip.map(|(h, _)| h), proofs_from);
        let Some(target_count_nz) = std::num::NonZeroU32::new(target_count) else {
            return Ok(ProofManifestState::empty(proofs_from));
        };
        let Some(working_cursor) = &self.proof_state.cursor else {
            return Err(UtreexoBridgeError::new(
                UtreexoBridgeErrorKind::ProofCorrupt(ProofCorruptReason::MetaTruncated),
            ));
        };
        assert!(target_count <= working_cursor.proof_count.get());
        let per_sector = u32::try_from(PROOF_METAS_PER_SECTOR).expect("fits in u32");
        let target_full_sectors = target_count / per_sector;
        let target_tail_len =
            usize::try_from(target_count % per_sector).expect("tail len fits in usize");
        let working_full_sectors = working_cursor.full_meta_sectors();

        let (new_meta_tail, new_last_meta_digest, last_meta) =
            if target_full_sectors == working_full_sectors {
                let tail = working_cursor.meta_tail[..target_tail_len].to_vec();
                let last_meta = if let Some(&last) = tail.last() {
                    last
                } else {
                    assert!(target_full_sectors > 0);
                    let sector = read_proof_meta_sector_from_storage(
                        self.forest.storage(),
                        target_full_sectors - 1,
                    )?;
                    sector.rows[PROOF_METAS_PER_SECTOR - 1]
                };
                (tail, working_cursor.last_meta_digest, last_meta)
            } else {
                assert!(target_full_sectors < working_full_sectors);
                if target_tail_len > 0 {
                    let sector = read_proof_meta_sector_from_storage(
                        self.forest.storage(),
                        target_full_sectors,
                    )?;
                    let tail = sector.rows[..target_tail_len].to_vec();
                    let last_meta = *tail.last().expect("non-empty tail");
                    (tail, sector.prev_digest, last_meta)
                } else {
                    assert!(target_full_sectors > 0);
                    let sector = read_proof_meta_sector_from_storage(
                        self.forest.storage(),
                        target_full_sectors - 1,
                    )?;
                    let last_meta = sector.rows[PROOF_METAS_PER_SECTOR - 1];
                    (Vec::new(), sector.digest, last_meta)
                }
            };

        let new_active_segment = last_meta.segment;
        let new_active_sectors =
            std::num::NonZeroU32::new(last_meta.end_sector()).expect("end sector is non-zero");
        let sector_size = crate::storage::SECTOR_SIZE as u64;
        let new_total_segment_bytes = if new_active_segment == working_cursor.active_segment {
            assert!(working_cursor.active_sectors.get() >= new_active_sectors.get());
            let delta_sectors = working_cursor.active_sectors.get() - new_active_sectors.get();
            let delta_bytes = u64::from(delta_sectors) * sector_size;
            working_cursor
                .total_segment_bytes
                .get()
                .checked_sub(delta_bytes)
                .expect("rolled back segment bytes do not underflow")
        } else {
            assert!(new_active_segment < working_cursor.active_segment);
            let mut sum = 0u64;
            for segment in 0..new_active_segment {
                let len = self
                    .forest
                    .storage()
                    .file_bytes(crate::storage::FileId::UtreexoProofSegment(segment))?;
                if len == 0 || !len.is_multiple_of(sector_size) {
                    return Err(UtreexoBridgeError::new(
                        UtreexoBridgeErrorKind::ProofCorrupt(ProofCorruptReason::SegmentTruncated),
                    ));
                }
                sum = sum.checked_add(len).expect("segment bytes fit in u64");
            }
            sum.checked_add(u64::from(new_active_sectors.get()) * sector_size)
                .expect("segment bytes fit in u64")
        };
        let new_total_nz =
            std::num::NonZeroU64::new(new_total_segment_bytes).expect("non-empty segment bytes");
        let new_state = ProofManifestState {
            proofs_from,
            cursor: Some(NonEmptyProofCursor {
                proof_count: target_count_nz,
                active_segment: new_active_segment,
                active_sectors: new_active_sectors,
                total_segment_bytes: new_total_nz,
                last_meta_digest: new_last_meta_digest,
                meta_tail: new_meta_tail,
            }),
        };
        assert!(new_state.matches_tip(tip.map(|(h, hash)| {
            crate::utreexo::ForestTip {
                height: h,
                block_hash: *hash.as_byte_array(),
            }
        })));
        Ok(new_state)
    }

    pub(crate) fn rollback_block(&mut self) -> Result<u32, crate::utreexo::GridForestError> {
        self.forest.rollback_block()
    }

    pub(crate) fn commit_rollback(&mut self) -> Result<(), UtreexoBridgeError> {
        let new_proof_state = self.compute_rolled_back_proof_state()?;
        let committed_count = self
            .forest
            .committed_proof_state()
            .map_or(0, ProofManifestState::proof_count);
        let committed_full_sectors = self
            .forest
            .committed_proof_state()
            .and_then(|s| s.cursor.as_ref())
            .map_or(0, NonEmptyProofCursor::full_meta_sectors);
        if new_proof_state.proof_count() > committed_count {
            let max_segment = new_proof_state.cursor.as_ref().map(|c| c.active_segment);
            let sync_meta = new_proof_state
                .cursor
                .as_ref()
                .is_some_and(|c| c.full_meta_sectors() > committed_full_sectors);
            self.sync_pending_proof_writes(max_segment, sync_meta)?;
        }
        self.forest.set_working_proof_state(new_proof_state.clone());
        self.forest.checkpoint()?;
        self.proof_state = new_proof_state;
        self.touched_segments.clear();
        self.meta_dirty = false;
        {
            let mut view = self
                .reader_view
                .write()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            view.epoch = view.epoch.checked_add(1).expect("proof epoch fits in u64");
            view.forest_tip = self.forest.tip();
            view.proofs = self.proof_state.clone();
            truncate_proof_tails(self.forest.storage_mut(), &self.proof_state)?;
        }
        Ok(())
    }

    pub(crate) fn discard_uncommitted(&mut self) -> Result<(), UtreexoBridgeError> {
        self.forest.discard_uncommitted();
        self.proof_state = self
            .forest
            .committed_proof_state()
            .cloned()
            .unwrap_or_else(|| ProofManifestState::empty(self.proof_state.proofs_from));
        self.touched_segments.clear();
        self.meta_dirty = false;
        truncate_proof_tails(self.forest.storage_mut(), &self.proof_state)?;
        Ok(())
    }

    pub(crate) fn rebuild_from_genesis(
        mut self,
        grid_capacity: u64,
        forest_config: crate::utreexo::GridForestConfig,
    ) -> Result<Self, UtreexoBridgeError> {
        let proofs_from = self.proof_state.proofs_from;
        let empty_state = ProofManifestState::empty(proofs_from);
        let view_arc = std::sync::Arc::clone(&self.reader_view);
        let proof_reader = self.proof_reader.take();
        let segment_sectors_max = self.segment_sectors_max;
        let storage = {
            let mut view = view_arc
                .write()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            view.epoch = view.epoch.checked_add(1).expect("proof epoch fits in u64");
            view.forest_tip = None;
            view.proofs = empty_state.clone();
            let mut storage = self.forest.into_grid().into_storage();
            storage.truncate_sectors(crate::storage::FileId::UtreexoGrid, 0)?;
            storage.sync(crate::storage::FileId::UtreexoGrid)?;
            truncate_proof_tails(&mut storage, &empty_state)?;
            storage
        };
        let grid =
            crate::grid::Grid::open(storage, crate::storage::FileId::UtreexoGrid, grid_capacity)?;
        let fresh = crate::utreexo::GridForest::open_with_config(grid, forest_config)?;
        assert_eq!(fresh.tip_height(), None);
        assert_eq!(fresh.num_leaves(), 0);
        Ok(Self {
            forest: fresh,
            proof_state: empty_state,
            segment_sectors_max,
            touched_segments: Vec::new(),
            meta_dirty: false,
            reader_view: view_arc,
            proof_reader,
        })
    }
}

struct BridgeResources {
    store: UtreexoBridgeStore<Box<dyn crate::storage::Storage>>,
    genesis_hash: bitcoin_hashes::sha256d::Hash,
    grid_capacity: u64,
    forest_config: crate::utreexo::GridForestConfig,
    header_hashes: Vec<bitcoin_hashes::sha256d::Hash>,
    blocks_since_checkpoint: usize,
    checkpoint_blocks_max: usize,
    checkpoint_dirty_entries_max: usize,
    checkpoint: Option<UtreexoCheckpoint>,
    rate: RateTracker,
}

impl BridgeResources {
    fn effective_tip(&self) -> (u32, bitcoin_hashes::sha256d::Hash) {
        self.store.forest().tip().unwrap_or((0, self.genesis_hash))
    }

    fn plan_tip(&self) -> Option<(u32, bitcoin_hashes::sha256d::Hash)> {
        let (height, hash) = self.effective_tip();
        (height > 0).then_some((height, hash))
    }

    fn make_snapshot(
        &self,
        status: UtreexoBridgeStatus,
    ) -> Result<UtreexoBridgeSnapshot, UtreexoBridgeError> {
        let (height, block_hash) = self.effective_tip();
        let num_leaves = self.store.forest().num_leaves();
        let roots = self.store.forest().roots()?;
        assert_eq!(
            roots.len(),
            crate::utreexo::root_count_for_leaves(num_leaves)
        );
        let blocks_per_sec = match &status {
            UtreexoBridgeStatus::Running => self.rate.last_rate,
            UtreexoBridgeStatus::Stopped(_) => 0.0,
        };
        let proofs = self.store.proof_stats(height);
        Ok(UtreexoBridgeSnapshot {
            height,
            block_hash,
            num_leaves,
            roots,
            grid_blocks_used: self.store.forest().grid_blocks_used(),
            blocks_per_sec,
            proofs,
            status,
        })
    }

    fn query_roots(&self, requested: u32) -> Result<UtreexoRoots, UtreexoBridgeQueryError> {
        let (tip_height, tip_hash) = self.effective_tip();
        if requested > tip_height {
            return Err(UtreexoBridgeQueryError::HeightAboveTip {
                requested,
                tip: tip_height,
            });
        }
        if requested == tip_height {
            let num_leaves = self.store.forest().num_leaves();
            let roots = self
                .store
                .forest()
                .roots()
                .map_err(|error| UtreexoBridgeQueryError::Storage(error.to_string()))?;
            assert_eq!(
                roots.len(),
                crate::utreexo::root_count_for_leaves(num_leaves)
            );
            return Ok(UtreexoRoots {
                height: tip_height,
                block_hash: tip_hash,
                num_leaves,
                roots,
            });
        }
        if requested == 0 {
            let has_genesis_undo = self
                .store
                .forest()
                .read_undo(1)
                .map_err(|error| UtreexoBridgeQueryError::Storage(error.to_string()))?
                .is_some();
            if has_genesis_undo {
                return Ok(UtreexoRoots {
                    height: 0,
                    block_hash: self.genesis_hash,
                    num_leaves: 0,
                    roots: Vec::new(),
                });
            }
            let oldest = self
                .store
                .forest()
                .oldest_undo_height()
                .map_err(|error| UtreexoBridgeQueryError::Storage(error.to_string()))?;
            return Err(UtreexoBridgeQueryError::HeightOutsideUndoHistory {
                requested,
                oldest,
                tip: tip_height,
            });
        }
        match self
            .store
            .forest()
            .read_undo(requested)
            .map_err(|error| UtreexoBridgeQueryError::Storage(error.to_string()))?
        {
            Some(undo) => {
                let num_leaves = undo.post_num_leaves();
                let roots = undo.post_roots().to_vec();
                assert_eq!(
                    roots.len(),
                    crate::utreexo::root_count_for_leaves(num_leaves)
                );
                Ok(UtreexoRoots {
                    height: requested,
                    block_hash: undo.block_hash(),
                    num_leaves,
                    roots,
                })
            }
            None => {
                let oldest = self
                    .store
                    .forest()
                    .oldest_undo_height()
                    .map_err(|error| UtreexoBridgeQueryError::Storage(error.to_string()))?;
                Err(UtreexoBridgeQueryError::HeightOutsideUndoHistory {
                    requested,
                    oldest,
                    tip: tip_height,
                })
            }
        }
    }

    fn rebuild_from_genesis(self) -> Result<Self, UtreexoBridgeError> {
        let store = self
            .store
            .rebuild_from_genesis(self.grid_capacity, self.forest_config)?;
        let mut header_hashes = self.header_hashes;
        header_hashes.clear();
        header_hashes.push(self.genesis_hash);
        Ok(Self {
            store,
            genesis_hash: self.genesis_hash,
            grid_capacity: self.grid_capacity,
            forest_config: self.forest_config,
            header_hashes,
            blocks_since_checkpoint: 0,
            checkpoint_blocks_max: self.checkpoint_blocks_max,
            checkpoint_dirty_entries_max: self.checkpoint_dirty_entries_max,
            checkpoint: self.checkpoint,
            rate: self.rate,
        })
    }
}

fn store_snapshot_stale(store: &crate::storage::HeaderStore, reorg_epoch: u64) -> bool {
    store.is_commit_in_flight() || store.needs_recovery() || store.reorg_epoch() != reorg_epoch
}

fn committed_hash_lookup(
    committed_hashes: &[(u32, Option<bitcoin_hashes::sha256d::Hash>)],
    height: u32,
) -> Option<bitcoin_hashes::sha256d::Hash> {
    committed_hashes
        .iter()
        .find_map(|&(entry_height, hash)| (entry_height == height).then_some(hash))
        .flatten()
}

fn checkpoint_mismatch_reason(
    expected: &UtreexoCheckpoint,
    actual_hash: bitcoin_hashes::sha256d::Hash,
    actual_leaves: u64,
    actual_roots: &[Option<crate::utreexo::Hash>],
) -> Option<String> {
    if actual_hash != expected.block_hash {
        return Some(format!(
            "utreexo checkpoint mismatch at height {}: expected block hash {}, got {}",
            expected.height,
            crate::chain::hash_display(expected.block_hash),
            crate::chain::hash_display(actual_hash),
        ));
    }
    if actual_leaves != expected.num_leaves {
        return Some(format!(
            "utreexo checkpoint mismatch at height {}: expected {} leaves, got {}",
            expected.height, expected.num_leaves, actual_leaves,
        ));
    }
    if actual_roots != expected.roots.as_slice() {
        return Some(format!(
            "utreexo checkpoint mismatch at height {}: forest roots do not match expected checkpoint ({} roots)",
            expected.height,
            expected.roots.len(),
        ));
    }
    None
}

enum BridgeBlockSource {
    Segments(Box<dyn crate::storage::SegmentReader>),
    Store(crate::chain::SharedHeaderStore),
}

impl BridgeBlockSource {
    fn read_block_and_undo(
        &mut self,
        meta: &crate::storage::BlockMeta,
    ) -> Result<(Vec<u8>, Vec<u8>), crate::storage::ReadBlockError> {
        match self {
            BridgeBlockSource::Segments(reader) => {
                crate::storage::read_block_and_undo_with_reader(reader.as_mut(), meta)
            }
            BridgeBlockSource::Store(store) => {
                crate::chain::lock_header_store(store).read_block_and_undo_with_meta(meta)
            }
        }
    }
}

enum BridgeStepOutcome {
    Continue {
        resources: Box<BridgeResources>,
        events: Vec<UtreexoBridgeEvent>,
        snapshot: UtreexoBridgeSnapshot,
    },
    Stopped {
        events: Vec<UtreexoBridgeEvent>,
        snapshot: UtreexoBridgeSnapshot,
        reason: String,
    },
}

fn execute_bridge_plan(
    mut resources: BridgeResources,
    plan: PlannedBridgeBatch,
) -> Result<BridgeStepOutcome, UtreexoBridgeError> {
    let mut events = Vec::new();
    match plan {
        PlannedBridgeBatch::Rewind { committed_hashes } => {
            let original_tip_height = resources.effective_tip().0;
            let mut rebuilt = false;
            let mut rewound_any = false;
            let mut rewind_complete = false;
            for _ in 0..=crate::utreexo::UNDO_HISTORY_MAX {
                let (current_height, current_hash) = resources.effective_tip();
                if current_height == 0 {
                    rewind_complete = true;
                    break;
                }
                if committed_hash_lookup(&committed_hashes, current_height) == Some(current_hash) {
                    rewind_complete = true;
                    break;
                }
                match resources.store.rollback_block() {
                    Ok(rolled_height) => {
                        rewound_any = true;
                        let keep_len = usize::try_from(rolled_height).expect("u32 fits in usize");
                        if resources.header_hashes.len() > keep_len {
                            resources.header_hashes.truncate(keep_len);
                        }
                    }
                    Err(crate::utreexo::GridForestError::NoBlockToRollback) => {
                        events.push(UtreexoBridgeEvent::Rebuild {
                            height: original_tip_height,
                            undo_bound: crate::utreexo::UNDO_HISTORY_MAX,
                            reason: "reorg_deeper_than_undo",
                        });
                        resources = resources.rebuild_from_genesis()?;
                        rebuilt = true;
                        rewind_complete = true;
                        break;
                    }
                    Err(error) => return Err(error.into()),
                }
            }
            assert!(rewind_complete);
            if !rebuilt && rewound_any {
                resources.store.commit_rollback()?;
                resources.blocks_since_checkpoint = 0;
            }
            let (new_height, _) = resources.effective_tip();
            events.push(UtreexoBridgeEvent::Progress {
                height: new_height,
                blocks_per_sec: resources.rate.last_rate,
                grid_blocks: resources.store.forest().grid_blocks_used(),
                caught_up: false,
                rewound: true,
            });
            let snapshot = resources.make_snapshot(UtreexoBridgeStatus::Running)?;
            Ok(BridgeStepOutcome::Continue {
                resources: Box::new(resources),
                events,
                snapshot,
            })
        }
        PlannedBridgeBatch::Advance {
            store,
            reorg_epoch,
            staged_blocks_height,
            start_height,
            block_hashes,
            prefix_hashes,
        } => {
            assert!(!block_hashes.is_empty());
            assert!(block_hashes.len() <= BRIDGE_READ_BATCH_BLOCKS_MAX);
            let start_usize = usize::try_from(start_height.get()).expect("u32 fits in usize");
            let end_usize = start_usize + block_hashes.len() - 1;
            let start_nz_usize =
                std::num::NonZeroUsize::new(start_usize).expect("start height is non-zero");
            let end_nz_usize =
                std::num::NonZeroUsize::new(end_usize).expect("end height is non-zero");
            let end_u32 = u32::try_from(end_usize)
                .map_err(|_| UtreexoBridgeError::new(UtreexoBridgeErrorKind::HeightOverflow))?;

            let (metas, mut source) = {
                let guard = crate::chain::lock_header_store(&store);
                if store_snapshot_stale(&guard, reorg_epoch) {
                    let snapshot = resources.make_snapshot(UtreexoBridgeStatus::Running)?;
                    return Ok(BridgeStepOutcome::Continue {
                        resources: Box::new(resources),
                        events,
                        snapshot,
                    });
                }
                let metas = match guard.block_metas_in_range(start_nz_usize, end_nz_usize) {
                    Ok(metas) => metas,
                    Err(crate::storage::ReadBlockError::Io(error)) => {
                        return Err(error.into());
                    }
                    Err(crate::storage::ReadBlockError::Corrupt) => {
                        return Err(UtreexoBridgeError::new(
                            UtreexoBridgeErrorKind::CorruptBlockMeta {
                                start_height: start_height.get(),
                                end_height: end_u32,
                            },
                        ));
                    }
                };
                let source = match guard.segment_reader() {
                    Some(reader) => BridgeBlockSource::Segments(reader),
                    None => BridgeBlockSource::Store(std::sync::Arc::clone(&store)),
                };
                (metas, source)
            };
            assert_eq!(metas.len(), block_hashes.len());

            if !prefix_hashes.is_empty() {
                if resources.header_hashes.is_empty() {
                    resources.header_hashes = prefix_hashes;
                } else {
                    resources.header_hashes.extend_from_slice(&prefix_hashes);
                }
            }
            assert_eq!(resources.header_hashes.len(), start_usize);

            let batch_started = std::time::Instant::now();
            let mut applied_blocks = 0u64;
            let mut stopped_reason: Option<String> = None;

            for (offset, (&expected_hash, meta)) in block_hashes.iter().zip(&metas).enumerate() {
                let height_u32 = start_height
                    .get()
                    .checked_add(u32::try_from(offset).expect("offset fits u32"))
                    .expect("connected height fits in u32");
                assert!(height_u32 <= end_u32);
                let height_nz =
                    std::num::NonZeroU32::new(height_u32).expect("connected height is non-zero");

                let (raw_block, raw_undo) = match source.read_block_and_undo(meta) {
                    Ok(pair) => pair,
                    Err(crate::storage::ReadBlockError::Io(error)) => {
                        let stale = {
                            let guard = crate::chain::lock_header_store(&store);
                            store_snapshot_stale(&guard, reorg_epoch)
                        };
                        if stale {
                            break;
                        }
                        return Err(error.into());
                    }
                    Err(crate::storage::ReadBlockError::Corrupt) => {
                        let stale = {
                            let guard = crate::chain::lock_header_store(&store);
                            store_snapshot_stale(&guard, reorg_epoch)
                        };
                        if stale {
                            break;
                        }
                        return Err(UtreexoBridgeError::new(
                            UtreexoBridgeErrorKind::CorruptBlock { height: height_u32 },
                        ));
                    }
                };

                let Some(block) = crate::block::Block::decode_exact(&raw_block) else {
                    let stale = {
                        let guard = crate::chain::lock_header_store(&store);
                        store_snapshot_stale(&guard, reorg_epoch)
                    };
                    if stale {
                        break;
                    }
                    return Err(UtreexoBridgeError::new(
                        UtreexoBridgeErrorKind::CorruptBlock { height: height_u32 },
                    ));
                };
                if block.header.hash() != expected_hash {
                    let stale = {
                        let guard = crate::chain::lock_header_store(&store);
                        store_snapshot_stale(&guard, reorg_epoch)
                    };
                    if stale {
                        break;
                    }
                    return Err(UtreexoBridgeError::new(
                        UtreexoBridgeErrorKind::CorruptBlock { height: height_u32 },
                    ));
                }

                match resources
                    .store
                    .add_block(height_nz, &block, &raw_undo, |coin_height| {
                        let idx = usize::try_from(coin_height.get()).expect("u32 fits in usize");
                        resources.header_hashes.get(idx).copied()
                    }) {
                    Ok(_proof) => {}
                    Err(error)
                        if matches!(
                            error.0,
                            UtreexoBridgeErrorKind::Forest(
                                crate::utreexo::GridForestError::BlockUpdate(_)
                            )
                        ) =>
                    {
                        let stale = {
                            let guard = crate::chain::lock_header_store(&store);
                            store_snapshot_stale(&guard, reorg_epoch)
                        };
                        if stale {
                            break;
                        }
                        return Err(error);
                    }
                    Err(error) => return Err(error),
                }
                resources.header_hashes.push(expected_hash);
                let height_usize = usize::try_from(height_u32).expect("u32 fits in usize");
                assert_eq!(resources.header_hashes.len(), height_usize + 1);
                applied_blocks += 1;
                resources.blocks_since_checkpoint += 1;

                if let Some(cp) = &resources.checkpoint
                    && cp.height == height_u32
                {
                    let actual_leaves = resources.store.forest().num_leaves();
                    let actual_roots = resources.store.forest().roots()?;
                    if let Some(reason) =
                        checkpoint_mismatch_reason(cp, expected_hash, actual_leaves, &actual_roots)
                    {
                        events.push(UtreexoBridgeEvent::Checkpoint {
                            height: height_u32,
                            hash: expected_hash,
                            leaves: actual_leaves,
                            matched: false,
                        });
                        resources.store.discard_uncommitted()?;
                        let committed_height = resources.effective_tip().0;
                        let committed_usize =
                            usize::try_from(committed_height).expect("u32 fits in usize");
                        resources.header_hashes.truncate(committed_usize + 1);
                        resources.blocks_since_checkpoint = 0;
                        events.push(UtreexoBridgeEvent::Stopped {
                            height: height_u32,
                            reason: reason.clone(),
                        });
                        stopped_reason = Some(reason);
                        break;
                    }
                    events.push(UtreexoBridgeEvent::Checkpoint {
                        height: height_u32,
                        hash: expected_hash,
                        leaves: actual_leaves,
                        matched: true,
                    });
                }

                if resources.blocks_since_checkpoint >= resources.checkpoint_blocks_max
                    || resources.store.forest().dirty_entry_count()
                        >= resources.checkpoint_dirty_entries_max
                {
                    resources.store.checkpoint()?;
                    resources.blocks_since_checkpoint = 0;
                }
            }

            assert!(applied_blocks <= u64::try_from(block_hashes.len()).expect("len fits in u64"));

            if let Some(reason) = stopped_reason {
                let snapshot =
                    resources.make_snapshot(UtreexoBridgeStatus::Stopped(reason.clone()))?;
                return Ok(BridgeStepOutcome::Stopped {
                    events,
                    snapshot,
                    reason,
                });
            }

            let tip_height = resources.effective_tip().0;
            let caught_up = tip_height == staged_blocks_height;
            if caught_up && resources.store.forest().is_dirty() {
                resources.store.checkpoint()?;
                resources.blocks_since_checkpoint = 0;
            }
            if applied_blocks > 0 {
                let now = std::time::Instant::now();
                let blocks_per_sec = resources.rate.record(applied_blocks, batch_started, now);
                events.push(UtreexoBridgeEvent::Progress {
                    height: tip_height,
                    blocks_per_sec,
                    grid_blocks: resources.store.forest().grid_blocks_used(),
                    caught_up,
                    rewound: false,
                });
            }
            let snapshot = resources.make_snapshot(UtreexoBridgeStatus::Running)?;
            Ok(BridgeStepOutcome::Continue {
                resources: Box::new(resources),
                events,
                snapshot,
            })
        }
    }
}

type BridgeBatchTask = tokio::task::JoinHandle<Result<BridgeStepOutcome, UtreexoBridgeError>>;

type BridgeCheckpointTask = tokio::task::JoinHandle<(
    BridgeResources,
    Result<UtreexoBridgeSnapshot, UtreexoBridgeError>,
)>;

type BridgeQueryTask = tokio::task::JoinHandle<(
    BridgeResources,
    BridgeQuery,
    Result<UtreexoRoots, UtreexoBridgeQueryError>,
)>;

enum FinishedBatch {
    Continue {
        events: Vec<UtreexoBridgeEvent>,
        snapshot: UtreexoBridgeSnapshot,
    },
    Stopped {
        events: Vec<UtreexoBridgeEvent>,
        snapshot: UtreexoBridgeSnapshot,
        reason: String,
    },
}

enum BridgeRunnerState {
    Idle(BridgeResources),
    Planning {
        resources: BridgeResources,
        reply: BridgePlanReply,
    },
    Running(BridgeBatchTask),
    Checkpointing(BridgeCheckpointTask),
    Querying(BridgeQueryTask),
    Stopped,
}

pub struct UtreexoBridgeRunner {
    chain: crate::chain::ChainHandle,
    watch: tokio::sync::watch::Receiver<crate::chain::ChainSnapshot>,
    snapshot_tx: tokio::sync::watch::Sender<UtreexoBridgeSnapshot>,
    queries: tokio::sync::mpsc::Receiver<BridgeQuery>,
    state: BridgeRunnerState,
    _guard: std::sync::Arc<tokio::sync::OwnedMutexGuard<()>>,
}

async fn check_bridge_startup(
    chain: &crate::chain::ChainHandle,
    tip_height: u32,
) -> Result<(), UtreexoBridgeError> {
    match chain.check_utreexo_bridge_startup(tip_height).await {
        Ok(Ok(())) => Ok(()),
        Ok(Err(error)) => Err(error),
        Err(crate::chain::ChainCallError::Closed) => {
            Err(UtreexoBridgeError::new(UtreexoBridgeErrorKind::ChainClosed))
        }
    }
}

impl UtreexoBridgeRunner {
    pub async fn open(
        chain: crate::chain::ChainHandle,
        network_dir: std::path::PathBuf,
        proofs_from: u32,
    ) -> Result<(Self, UtreexoBridgeHandle), UtreexoBridgeError> {
        let guard = chain
            .utreexo_bridge
            .clone()
            .try_lock_owned()
            .map_err(|_| UtreexoBridgeError::new(UtreexoBridgeErrorKind::AlreadyRunning))?;
        let grid_path = network_dir.join(crate::storage::FileId::UtreexoGrid.name());
        let exists = tokio::task::spawn_blocking(move || grid_path.try_exists())
            .await
            .map_err(|_| UtreexoBridgeError::new(UtreexoBridgeErrorKind::TaskFailed))?
            .map_err(|error| {
                crate::storage::StorageError::from_io(
                    crate::storage::FileId::UtreexoGrid,
                    crate::storage::Operation::Metadata,
                    &error,
                )
            })?;
        if !exists {
            check_bridge_startup(&chain, 0).await?;
        }
        let storage: Box<dyn crate::storage::Storage> = tokio::task::spawn_blocking(move || {
            let file = crate::storage::PosixUtreexoStorage::open(&network_dir)?;
            Ok::<Box<dyn crate::storage::Storage>, crate::storage::StorageError>(Box::new(file))
        })
        .await
        .map_err(|_| UtreexoBridgeError::new(UtreexoBridgeErrorKind::TaskFailed))??;
        let checkpoint = UtreexoCheckpoint::for_network(chain.network());
        Self::open_with_guard(
            chain,
            guard,
            storage,
            UTREEXO_GRID_BLOCKS_MAX,
            crate::utreexo::GridForestConfig::DEFAULT,
            BRIDGE_CHECKPOINT_BLOCKS_MAX,
            BRIDGE_CHECKPOINT_DIRTY_ENTRIES_MAX,
            checkpoint,
            proofs_from,
            crate::storage::DEFAULT_SEGMENT_SECTORS_MAX,
        )
        .await
    }

    #[cfg(test)]
    pub(crate) async fn open_with_options(
        chain: crate::chain::ChainHandle,
        storage: Box<dyn crate::storage::Storage>,
        grid_capacity: u64,
        forest_config: crate::utreexo::GridForestConfig,
        checkpoint_blocks_max: usize,
        checkpoint_dirty_entries_max: usize,
        checkpoint: Option<UtreexoCheckpoint>,
    ) -> Result<(Self, UtreexoBridgeHandle), UtreexoBridgeError> {
        Self::open_with_proof_options(
            chain,
            storage,
            grid_capacity,
            forest_config,
            checkpoint_blocks_max,
            checkpoint_dirty_entries_max,
            checkpoint,
            0,
            crate::storage::DEFAULT_SEGMENT_SECTORS_MAX,
        )
        .await
    }

    #[cfg(test)]
    #[expect(clippy::too_many_arguments)]
    pub(crate) async fn open_with_proof_options(
        chain: crate::chain::ChainHandle,
        storage: Box<dyn crate::storage::Storage>,
        grid_capacity: u64,
        forest_config: crate::utreexo::GridForestConfig,
        checkpoint_blocks_max: usize,
        checkpoint_dirty_entries_max: usize,
        checkpoint: Option<UtreexoCheckpoint>,
        proofs_from: u32,
        segment_sectors_max: u32,
    ) -> Result<(Self, UtreexoBridgeHandle), UtreexoBridgeError> {
        let guard = chain
            .utreexo_bridge
            .clone()
            .try_lock_owned()
            .map_err(|_| UtreexoBridgeError::new(UtreexoBridgeErrorKind::AlreadyRunning))?;
        Self::open_with_guard(
            chain,
            guard,
            storage,
            grid_capacity,
            forest_config,
            checkpoint_blocks_max,
            checkpoint_dirty_entries_max,
            checkpoint,
            proofs_from,
            segment_sectors_max,
        )
        .await
    }

    #[expect(clippy::too_many_arguments)]
    async fn open_with_guard(
        chain: crate::chain::ChainHandle,
        guard: tokio::sync::OwnedMutexGuard<()>,
        storage: Box<dyn crate::storage::Storage>,
        grid_capacity: u64,
        forest_config: crate::utreexo::GridForestConfig,
        checkpoint_blocks_max: usize,
        checkpoint_dirty_entries_max: usize,
        checkpoint: Option<UtreexoCheckpoint>,
        proofs_from: u32,
        segment_sectors_max: u32,
    ) -> Result<(Self, UtreexoBridgeHandle), UtreexoBridgeError> {
        assert!(grid_capacity >= crate::grid::GRID_BLOCKS_MIN);
        assert!(grid_capacity <= crate::grid::GRID_BLOCKS_MAX);
        assert!(checkpoint_blocks_max >= 1);
        assert!(checkpoint_dirty_entries_max >= 1);
        assert!(segment_sectors_max >= 1);
        let genesis_hash = chain.network().genesis().hash();
        let unrecovered = tokio::task::spawn_blocking(move || {
            UtreexoBridgeStore::open_unrecovered(
                storage,
                grid_capacity,
                forest_config,
                proofs_from,
                segment_sectors_max,
            )
        })
        .await
        .map_err(|_| UtreexoBridgeError::new(UtreexoBridgeErrorKind::TaskFailed))??;

        let tip_height = unrecovered.tip_height();
        check_bridge_startup(&chain, tip_height).await?;

        let store = tokio::task::spawn_blocking(move || unrecovered.finalize())
            .await
            .map_err(|_| UtreexoBridgeError::new(UtreexoBridgeErrorKind::TaskFailed))??;
        let proof_reader = store.proof_reader();

        let header_hashes = if tip_height == 0 {
            vec![genesis_hash]
        } else {
            Vec::new()
        };
        let resources = BridgeResources {
            store,
            genesis_hash,
            grid_capacity,
            forest_config,
            header_hashes,
            blocks_since_checkpoint: 0,
            checkpoint_blocks_max,
            checkpoint_dirty_entries_max,
            checkpoint,
            rate: RateTracker::new(),
        };
        let initial_snapshot = resources.make_snapshot(UtreexoBridgeStatus::Running)?;
        let (snapshot_tx, snapshot_rx) = tokio::sync::watch::channel(initial_snapshot);
        let (queries_tx, queries_rx) = tokio::sync::mpsc::channel(BRIDGE_QUERY_CHANNEL_CAPACITY);
        let watch = chain.watch_receiver();
        let handle = UtreexoBridgeHandle {
            chain: chain.clone(),
            snapshot: snapshot_rx,
            queries: queries_tx,
            proof_reader,
        };
        let runner = Self {
            chain,
            watch,
            snapshot_tx,
            queries: queries_rx,
            state: BridgeRunnerState::Idle(resources),
            _guard: std::sync::Arc::new(guard),
        };
        Ok((runner, handle))
    }

    pub fn snapshot(&self) -> UtreexoBridgeSnapshot {
        self.snapshot_tx.borrow().clone()
    }

    fn stop_with_reason(&mut self, reason: String) {
        let mut snapshot = self.snapshot_tx.borrow().clone();
        snapshot.blocks_per_sec = 0.0;
        snapshot.status = UtreexoBridgeStatus::Stopped(reason.clone());
        let _ = self.snapshot_tx.send(snapshot);
        self.state = BridgeRunnerState::Stopped;
        self.queries.close();
        let mut drained = 0usize;
        while let Ok(query) = self.queries.try_recv() {
            drained += 1;
            assert!(drained <= BRIDGE_QUERY_CHANNEL_CAPACITY);
            let _ = query
                .reply
                .send(Err(UtreexoBridgeQueryError::Stopped(reason.clone())));
        }
    }

    fn start_query(&mut self, resources: BridgeResources, query: BridgeQuery) {
        let guard = std::sync::Arc::clone(&self._guard);
        let handle = tokio::task::spawn_blocking(move || {
            let result = resources.query_roots(query.height);
            drop(guard);
            (resources, query, result)
        });
        self.state = BridgeRunnerState::Querying(handle);
    }

    fn start_checkpoint(&mut self, mut resources: BridgeResources) {
        let guard = std::sync::Arc::clone(&self._guard);
        let handle = tokio::task::spawn_blocking(move || {
            let outcome = resources.store.checkpoint().and_then(|_| {
                resources.blocks_since_checkpoint = 0;
                resources.make_snapshot(UtreexoBridgeStatus::Running)
            });
            drop(guard);
            (resources, outcome)
        });
        self.state = BridgeRunnerState::Checkpointing(handle);
    }

    fn start_batch(&mut self, resources: BridgeResources, plan: PlannedBridgeBatch) {
        let guard = std::sync::Arc::clone(&self._guard);
        let handle = tokio::task::spawn_blocking(move || {
            let outcome = execute_bridge_plan(resources, plan);
            drop(guard);
            outcome
        });
        self.state = BridgeRunnerState::Running(handle);
    }

    async fn finish_querying(&mut self) -> Result<(), UtreexoBridgeError> {
        let BridgeRunnerState::Querying(handle) =
            std::mem::replace(&mut self.state, BridgeRunnerState::Stopped)
        else {
            unreachable!("bridge query pending");
        };
        match handle.await {
            Ok((resources, query, result)) => {
                let _ = query.reply.send(result);
                self.state = BridgeRunnerState::Idle(resources);
                Ok(())
            }
            Err(_) => Err(UtreexoBridgeError::new(UtreexoBridgeErrorKind::TaskFailed)),
        }
    }

    async fn finish_checkpointing(&mut self) -> Result<(), UtreexoBridgeError> {
        let BridgeRunnerState::Checkpointing(handle) =
            std::mem::replace(&mut self.state, BridgeRunnerState::Stopped)
        else {
            unreachable!("bridge checkpoint pending");
        };
        match handle.await {
            Ok((resources, Ok(snapshot))) => {
                let _ = self.snapshot_tx.send(snapshot);
                self.state = BridgeRunnerState::Idle(resources);
                Ok(())
            }
            Ok((_, Err(error))) => Err(error),
            Err(_) => Err(UtreexoBridgeError::new(UtreexoBridgeErrorKind::TaskFailed)),
        }
    }

    async fn finish_planning(&mut self) -> Result<bool, UtreexoBridgeError> {
        let BridgeRunnerState::Planning { reply, .. } = &mut self.state else {
            unreachable!("bridge plan pending");
        };
        let planned = reply.await;
        let BridgeRunnerState::Planning { resources, .. } =
            std::mem::replace(&mut self.state, BridgeRunnerState::Stopped)
        else {
            unreachable!("bridge plan pending");
        };
        match planned {
            Ok(Ok(Some(plan))) => {
                self.start_batch(resources, plan);
                Ok(true)
            }
            Ok(Ok(None)) => {
                self.state = BridgeRunnerState::Idle(resources);
                Ok(false)
            }
            Ok(Err(error)) => {
                self.state = BridgeRunnerState::Idle(resources);
                Err(error)
            }
            Err(_) => {
                self.state = BridgeRunnerState::Idle(resources);
                Err(UtreexoBridgeError::new(UtreexoBridgeErrorKind::ChainClosed))
            }
        }
    }

    async fn finish_running(&mut self) -> Result<FinishedBatch, UtreexoBridgeError> {
        let BridgeRunnerState::Running(handle) =
            std::mem::replace(&mut self.state, BridgeRunnerState::Stopped)
        else {
            unreachable!("bridge batch pending");
        };
        match handle.await {
            Ok(Ok(BridgeStepOutcome::Continue {
                resources,
                events,
                snapshot,
            })) => {
                self.state = BridgeRunnerState::Idle(*resources);
                Ok(FinishedBatch::Continue { events, snapshot })
            }
            Ok(Ok(BridgeStepOutcome::Stopped {
                events,
                snapshot,
                reason,
            })) => Ok(FinishedBatch::Stopped {
                events,
                snapshot,
                reason,
            }),
            Ok(Err(error)) => Err(error),
            Err(_) => Err(UtreexoBridgeError::new(UtreexoBridgeErrorKind::TaskFailed)),
        }
    }

    pub async fn drain(&mut self) -> Result<(), UtreexoBridgeError> {
        if matches!(self.state, BridgeRunnerState::Querying(_)) {
            self.finish_querying().await?;
        }
        if matches!(self.state, BridgeRunnerState::Planning { .. }) {
            let BridgeRunnerState::Planning { resources, .. } =
                std::mem::replace(&mut self.state, BridgeRunnerState::Stopped)
            else {
                unreachable!("bridge plan pending");
            };
            self.state = BridgeRunnerState::Idle(resources);
        }
        if matches!(self.state, BridgeRunnerState::Running(_)) {
            match self.finish_running().await? {
                FinishedBatch::Continue { snapshot, .. } => {
                    let _ = self.snapshot_tx.send(snapshot);
                }
                FinishedBatch::Stopped {
                    snapshot, reason, ..
                } => {
                    let _ = self.snapshot_tx.send(snapshot);
                    self.stop_with_reason(reason);
                }
            }
        }
        if matches!(self.state, BridgeRunnerState::Checkpointing(_)) {
            self.finish_checkpointing().await?;
        }
        if let BridgeRunnerState::Idle(resources) = &self.state
            && resources.store.forest().is_dirty()
        {
            let BridgeRunnerState::Idle(resources) =
                std::mem::replace(&mut self.state, BridgeRunnerState::Stopped)
            else {
                unreachable!("bridge was idle");
            };
            self.start_checkpoint(resources);
            self.finish_checkpointing().await?;
        }
        Ok(())
    }

    pub async fn run(
        &mut self,
        mut on_event: impl FnMut(UtreexoBridgeEvent) -> Result<(), std::io::Error>,
    ) -> Result<UtreexoBridgeStop, std::io::Error> {
        loop {
            match &self.state {
                BridgeRunnerState::Stopped => return Ok(UtreexoBridgeStop::Stopped),
                BridgeRunnerState::Querying(_) => {
                    if let Err(error) = self.finish_querying().await {
                        let height = self.snapshot().height;
                        let reason = error.to_string();
                        self.stop_with_reason(reason.clone());
                        on_event(UtreexoBridgeEvent::Stopped { height, reason })?;
                        return Ok(UtreexoBridgeStop::Stopped);
                    }
                }
                BridgeRunnerState::Checkpointing(_) => {
                    if let Err(error) = self.finish_checkpointing().await {
                        let height = self.snapshot().height;
                        let reason = error.to_string();
                        self.stop_with_reason(reason.clone());
                        on_event(UtreexoBridgeEvent::Stopped { height, reason })?;
                        return Ok(UtreexoBridgeStop::Stopped);
                    }
                }
                BridgeRunnerState::Running(_) => match self.finish_running().await {
                    Ok(FinishedBatch::Continue { events, snapshot }) => {
                        let _ = self.snapshot_tx.send(snapshot);
                        for event in events {
                            on_event(event)?;
                        }
                        bridge_yield_now().await;
                    }
                    Ok(FinishedBatch::Stopped {
                        events,
                        snapshot,
                        reason,
                    }) => {
                        let _ = self.snapshot_tx.send(snapshot);
                        for event in events {
                            on_event(event)?;
                        }
                        self.stop_with_reason(reason);
                        return Ok(UtreexoBridgeStop::Stopped);
                    }
                    Err(error) => {
                        let height = self.snapshot().height;
                        let reason = error.to_string();
                        self.stop_with_reason(reason.clone());
                        on_event(UtreexoBridgeEvent::Stopped { height, reason })?;
                        return Ok(UtreexoBridgeStop::Stopped);
                    }
                },
                BridgeRunnerState::Planning { .. } => match self.finish_planning().await {
                    Ok(true) => {}
                    Ok(false) => {
                        let needs_checkpoint = match &self.state {
                            BridgeRunnerState::Idle(resources) => {
                                resources.store.forest().is_dirty()
                            }
                            _ => false,
                        };
                        if needs_checkpoint {
                            let BridgeRunnerState::Idle(resources) =
                                std::mem::replace(&mut self.state, BridgeRunnerState::Stopped)
                            else {
                                unreachable!("bridge was idle");
                            };
                            self.start_checkpoint(resources);
                            continue;
                        }
                        match wait_for_change_or_query(&mut self.watch, &mut self.queries).await {
                            WaitOutcome::ChainChanged => {}
                            WaitOutcome::ChainClosed => {
                                return Ok(UtreexoBridgeStop::ChainClosed);
                            }
                            WaitOutcome::Query(query) => {
                                let BridgeRunnerState::Idle(resources) =
                                    std::mem::replace(&mut self.state, BridgeRunnerState::Stopped)
                                else {
                                    unreachable!("bridge was idle");
                                };
                                self.start_query(resources, query);
                            }
                        }
                    }
                    Err(error) if matches!(error.0, UtreexoBridgeErrorKind::ChainClosed) => {
                        return Ok(UtreexoBridgeStop::ChainClosed);
                    }
                    Err(error) => {
                        let height = self.snapshot().height;
                        let reason = error.to_string();
                        self.stop_with_reason(reason.clone());
                        on_event(UtreexoBridgeEvent::Stopped { height, reason })?;
                        return Ok(UtreexoBridgeStop::Stopped);
                    }
                },
                BridgeRunnerState::Idle(_) => {
                    if let Ok(query) = self.queries.try_recv() {
                        let BridgeRunnerState::Idle(resources) =
                            std::mem::replace(&mut self.state, BridgeRunnerState::Stopped)
                        else {
                            unreachable!("bridge was idle");
                        };
                        self.start_query(resources, query);
                        continue;
                    }
                    self.watch.borrow_and_update();
                    let request = {
                        let BridgeRunnerState::Idle(resources) = &self.state else {
                            unreachable!("bridge was idle");
                        };
                        BridgePlanRequest {
                            tip: resources.plan_tip(),
                            header_hashes_len: resources.header_hashes.len(),
                            batch_max: BRIDGE_READ_BATCH_BLOCKS_MAX,
                        }
                    };
                    let reply = match self.chain.start_plan_utreexo_bridge_batch(request).await {
                        Ok(reply) => reply,
                        Err(crate::chain::ChainCallError::Closed) => {
                            return Ok(UtreexoBridgeStop::ChainClosed);
                        }
                    };
                    let BridgeRunnerState::Idle(resources) =
                        std::mem::replace(&mut self.state, BridgeRunnerState::Stopped)
                    else {
                        unreachable!("bridge was idle");
                    };
                    self.state = BridgeRunnerState::Planning { resources, reply };
                }
            }
        }
    }
}

enum WaitOutcome {
    ChainChanged,
    ChainClosed,
    Query(BridgeQuery),
}

async fn wait_for_change_or_query(
    watch: &mut tokio::sync::watch::Receiver<crate::chain::ChainSnapshot>,
    queries: &mut tokio::sync::mpsc::Receiver<BridgeQuery>,
) -> WaitOutcome {
    let mut changed = std::pin::pin!(watch.changed());
    std::future::poll_fn(|context| {
        if let std::task::Poll::Ready(Some(query)) = queries.poll_recv(context) {
            return std::task::Poll::Ready(WaitOutcome::Query(query));
        }
        match changed.as_mut().poll(context) {
            std::task::Poll::Ready(Ok(())) => std::task::Poll::Ready(WaitOutcome::ChainChanged),
            std::task::Poll::Ready(Err(_)) => std::task::Poll::Ready(WaitOutcome::ChainClosed),
            std::task::Poll::Pending => std::task::Poll::Pending,
        }
    })
    .await
}

async fn bridge_yield_now() {
    let mut yielded = false;
    std::future::poll_fn(|context| {
        if yielded {
            std::task::Poll::Ready(())
        } else {
            yielded = true;
            context.waker().wake_by_ref();
            std::task::Poll::Pending
        }
    })
    .await;
}

#[cfg(test)]
mod tests {
    use crate::serialize::Decode;
    use tokio::io::AsyncWriteExt;

    const BLOCK_978274_HEIGHT: u32 = 978_274;
    const BLOCK_978274_HASH: &str =
        "00000000000000000000f47d182334a5c882f7dbc22feb343d718d8a8a225cc9";
    const BLOCK_978274_TARGETS_COUNT: usize = 12_827;
    const BLOCK_978274_PROOF_HASHES_COUNT: usize = 116_241;
    const BLOCK_978274_UPROOF_PAYLOAD_LEN: usize = 4_016_584;

    const BLOCK_978275_HASH: &str =
        "0000000000000000000000000000000000000000000000000000000000978275";

    fn deterministic_hash(tag: u8, value: u64) -> crate::utreexo::Hash {
        let mut preimage = [0u8; 9];
        preimage[0] = tag;
        preimage[1..].copy_from_slice(&value.to_le_bytes());
        crate::utreexo::sha512_256(&preimage)
    }

    fn synthesize_stump_and_proof_hashes(
        rows: u8,
        sorted_targets: &[u64],
        sorted_target_hashes: &[crate::utreexo::Hash],
    ) -> (crate::utreexo::Stump, Vec<crate::utreexo::Hash>) {
        assert_eq!(sorted_targets.len(), sorted_target_hashes.len());
        assert!(rows <= crate::utreexo::FOREST_ROWS_MAX);
        let num_leaves = 1u64 << rows;
        let root_pos = crate::utreexo::max_position_count(rows) - 1;
        let mut proof_hashes = Vec::new();
        let mut current: Vec<(u64, crate::utreexo::Hash)> = sorted_targets
            .iter()
            .copied()
            .zip(sorted_target_hashes.iter().copied())
            .collect();
        let mut root_hash = None;
        for row in 0..=rows {
            let mut next = Vec::with_capacity(current.len());
            let mut iter = current.into_iter().peekable();
            while let Some((pos, hash)) = iter.next() {
                if row == rows {
                    assert_eq!(pos, root_pos);
                    root_hash = Some(hash);
                } else if (pos & 1) == 0
                    && iter
                        .peek()
                        .is_some_and(|&(next_pos, _)| next_pos == pos + 1)
                {
                    let (_, right_hash) = iter.next().unwrap();
                    let parent = (pos >> 1) + (1u64 << rows);
                    next.push((parent, crate::utreexo::parent_hash(hash, right_hash)));
                } else {
                    let sibling_pos = pos ^ 1;
                    let sibling_hash = deterministic_hash(0x53, sibling_pos);
                    proof_hashes.push(sibling_hash);
                    let combined = if (pos & 1) == 0 {
                        crate::utreexo::parent_hash(hash, sibling_hash)
                    } else {
                        crate::utreexo::parent_hash(sibling_hash, hash)
                    };
                    let parent = (pos >> 1) + (1u64 << rows);
                    next.push((parent, combined));
                }
            }
            current = next;
        }
        assert!(current.is_empty());
        let stump = crate::utreexo::Stump::from_parts(vec![root_hash], num_leaves).unwrap();
        (stump, proof_hashes)
    }

    fn count_proof_hashes_for_full_tree(rows: u8, sorted_targets: &[u64]) -> usize {
        let mut count = 0usize;
        let mut current: Vec<u64> = sorted_targets.to_vec();
        for _row in 0..rows {
            let mut next = Vec::with_capacity(current.len());
            let mut iter = current.into_iter().peekable();
            while let Some(pos) = iter.next() {
                if (pos & 1) == 0 && iter.peek().copied() == Some(pos + 1) {
                    let _ = iter.next();
                } else {
                    count += 1;
                }
                next.push((pos >> 1) + (1u64 << rows));
            }
            current = next;
        }
        assert_eq!(current.len(), 1);
        count
    }

    fn build_targets_with_exact_hash_count(
        rows: u8,
        targets_count: usize,
        desired_hashes: usize,
    ) -> Vec<u64> {
        let base_a = 1u64 << 20;
        let base_b = 1u64 << 30;
        let make_targets = |split: usize| -> Vec<u64> {
            let mut targets = Vec::with_capacity(targets_count);
            for index in 0..(targets_count - split) {
                targets.push(base_a + (index as u64) * 512);
            }
            for index in 0..split {
                targets.push(base_b + (index as u64) * 1024);
            }
            targets
        };
        let mut low = 0usize;
        let mut high = targets_count;
        while low < high {
            let mid = low + (high - low) / 2;
            let hashes = count_proof_hashes_for_full_tree(rows, &make_targets(mid));
            if hashes < desired_hashes {
                low = mid + 1;
            } else {
                high = mid;
            }
        }
        let mut targets = make_targets(low);
        let mut hashes = count_proof_hashes_for_full_tree(rows, &targets);
        let mut pair_index = 0usize;
        while hashes > desired_hashes {
            let excess = hashes - desired_hashes;
            let shift = if excess >= 9 {
                0u32
            } else {
                u32::try_from(9 - excess).unwrap()
            };
            assert!(shift <= 8);
            let pos = targets[pair_index];
            targets[pair_index + 1] = pos + (1u64 << shift);
            hashes = count_proof_hashes_for_full_tree(rows, &targets);
            pair_index += 2;
        }
        assert_eq!(hashes, desired_hashes);
        assert!(targets.is_sorted_by(|a, b| a < b));
        assert!(
            targets
                .iter()
                .all(|&pos| (0x1_0000..=0xffff_ffff).contains(&pos))
        );
        targets
    }

    fn block_978274_fixture() -> (
        super::BlockProof,
        crate::utreexo::Stump,
        Vec<crate::utreexo::Hash>,
    ) {
        let block_hash = crate::fixtures::hash_from_display_hex(BLOCK_978274_HASH);
        let rows = 32u8;
        let sorted_targets = build_targets_with_exact_hash_count(
            rows,
            BLOCK_978274_TARGETS_COUNT,
            BLOCK_978274_PROOF_HASHES_COUNT,
        );
        let sorted_leaf_hashes: Vec<crate::utreexo::Hash> = sorted_targets
            .iter()
            .map(|&pos| deterministic_hash(0x4c, pos))
            .collect();
        let (stump, proof_hashes) =
            synthesize_stump_and_proof_hashes(rows, &sorted_targets, &sorted_leaf_hashes);
        assert_eq!(proof_hashes.len(), BLOCK_978274_PROOF_HASHES_COUNT);

        let mut leaf_data = Vec::with_capacity(BLOCK_978274_TARGETS_COUNT);
        for index in 0..BLOCK_978274_TARGETS_COUNT {
            let script = if index < 1_883 {
                crate::protocol::CompactScriptPubKey::other(vec![0x51; 34]).unwrap()
            } else if index == 1_883 {
                crate::protocol::CompactScriptPubKey::other(vec![0x51; 37]).unwrap()
            } else {
                crate::protocol::CompactScriptPubKey::WitnessV0PubKeyHash
            };
            leaf_data.push(crate::protocol::CompactLeafData::new(
                BLOCK_978274_HEIGHT - 1 - u32::try_from(index % 1000).unwrap(),
                index == 0,
                crate::transaction::Amount::from_satoshis(10_000 + i64::try_from(index).unwrap())
                    .unwrap(),
                script,
            ));
        }

        let mut targets = sorted_targets;
        let mut leaf_hashes = sorted_leaf_hashes;
        targets.swap(0, 17);
        leaf_hashes.swap(0, 17);
        targets.swap(100, 9_000);
        leaf_hashes.swap(100, 9_000);

        let block_proof =
            super::BlockProof::new(block_hash, targets, proof_hashes, leaf_data).unwrap();
        assert_eq!(block_proof.targets().len(), BLOCK_978274_TARGETS_COUNT);
        assert_eq!(
            block_proof.proof_hashes().len(),
            BLOCK_978274_PROOF_HASHES_COUNT
        );
        assert_eq!(
            block_proof.full_encoded_size(),
            BLOCK_978274_UPROOF_PAYLOAD_LEN
        );
        assert_eq!(block_proof.verify(&stump, &leaf_hashes), Ok(()));
        (block_proof, stump, leaf_hashes)
    }

    fn small_forest_proof(
        block_hash: bitcoin_hashes::sha256d::Hash,
    ) -> (
        super::BlockProof,
        crate::utreexo::Stump,
        Vec<crate::utreexo::Hash>,
    ) {
        let mut forest = crate::utreexo::Forest::new();
        let initial: Vec<crate::utreexo::Hash> = (0u64..16)
            .map(|index| deterministic_hash(0x01, index))
            .collect();
        forest.add(&initial).unwrap();
        forest.delete(&[1, 6]).unwrap();
        let live = forest.live_leaves();
        let chosen = [live[0], live[3], live[7], live[11]];
        let sorted_targets: Vec<u64> = chosen.iter().map(|&(pos, _)| pos).collect();
        let proof = forest.prove(&sorted_targets).unwrap();
        let stump = forest.stump();

        let mut targets = sorted_targets;
        let mut leaf_hashes: Vec<crate::utreexo::Hash> =
            chosen.iter().map(|&(_, hash)| hash).collect();
        targets.swap(0, 2);
        leaf_hashes.swap(0, 2);

        let leaves = vec![
            crate::protocol::CompactLeafData::new(
                10,
                true,
                crate::transaction::Amount::from_satoshis(5_000_000_000).unwrap(),
                crate::protocol::CompactScriptPubKey::PubKeyHash,
            ),
            crate::protocol::CompactLeafData::new(
                11,
                false,
                crate::transaction::Amount::from_satoshis(25_000).unwrap(),
                crate::protocol::CompactScriptPubKey::WitnessV0PubKeyHash,
            ),
            crate::protocol::CompactLeafData::new(
                12,
                false,
                crate::transaction::Amount::from_satoshis(40_000).unwrap(),
                crate::protocol::CompactScriptPubKey::ScriptHash,
            ),
            crate::protocol::CompactLeafData::new(
                13,
                false,
                crate::transaction::Amount::from_satoshis(80_000).unwrap(),
                crate::protocol::CompactScriptPubKey::other(vec![0x51, 0x20, 0x01, 0x02]).unwrap(),
            ),
        ];

        let block_proof =
            super::BlockProof::new(block_hash, targets, proof.hashes().to_vec(), leaves).unwrap();
        assert_eq!(block_proof.verify(&stump, &leaf_hashes), Ok(()));
        (block_proof, stump, leaf_hashes)
    }

    fn test_key_pair(sk_seed: u8, ent_seed: u8) -> crate::bip324::KeyPair {
        let mut sk_bytes = [sk_seed; crate::bip324::KEY_LEN];
        sk_bytes[0] = (sk_seed & 0x7f) | 1;
        let sk = secp256k1::SecretKey::from_secret_bytes(sk_bytes).unwrap();
        crate::bip324::KeyPair::new(sk, [ent_seed; crate::bip324::KEY_LEN])
    }

    fn v2_utreexo_pair(
        network: crate::chainparams::Network,
    ) -> (crate::transport::V2Transport, crate::transport::V2Transport) {
        let init_kp = test_key_pair(0x21, 0x22);
        let resp_kp = test_key_pair(0x23, 0x24);
        let init_pub = init_kp.pubkey();
        let resp_pub = resp_kp.pubkey();
        let client = crate::transport::V2Transport::with_utreexo(init_kp.derive_cipher(
            &resp_pub,
            network,
            crate::bip324::Role::Initiator,
        ));
        let server = crate::transport::V2Transport::with_utreexo(resp_kp.derive_cipher(
            &init_pub,
            network,
            crate::bip324::Role::Responder,
        ));
        (client, server)
    }

    async fn send_v1_request(
        stream: &mut tokio::net::TcpStream,
        network: crate::chainparams::Network,
        msg_type: crate::protocol::MessageType,
        payload: &[u8],
    ) {
        let frame = crate::transport::encode(network, msg_type, payload);
        stream.write_all(&frame).await.unwrap();
        stream.flush().await.unwrap();
    }

    async fn recv_v1_reply(
        stream: &mut tokio::net::TcpStream,
        network: crate::chainparams::Network,
    ) -> crate::transport::Message {
        let mut framing = crate::transport::PeerFraming::v1(network);
        super::read_bridge_message(&mut framing, stream)
            .await
            .unwrap()
            .expect("peer replied before closing")
    }

    async fn send_v2_request(
        stream: &mut tokio::net::TcpStream,
        client: &mut crate::transport::PeerFraming,
        msg_type: crate::protocol::MessageType,
        payload: &[u8],
    ) {
        let packet = client.encode(msg_type, payload);
        stream.write_all(&packet).await.unwrap();
        stream.flush().await.unwrap();
    }

    async fn recv_v2_reply(
        stream: &mut tokio::net::TcpStream,
        client: &mut crate::transport::PeerFraming,
    ) -> crate::transport::Message {
        super::read_bridge_message(client, stream)
            .await
            .unwrap()
            .expect("peer replied before closing")
    }

    #[test]
    fn block_978274_v1_full_request_gets_notfound_and_parts_verify_over_same_connection() {
        let (block_proof, stump, leaf_hashes) = block_978274_fixture();
        let block_hash = block_proof.block_hash();

        let mut store = super::ProofStore::new();
        store.insert(BLOCK_978274_HEIGHT, block_proof.clone());
        store.set_bridge_tip(Some(BLOCK_978274_HEIGHT));

        let network = crate::chainparams::Network::Mainnet;
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_io()
            .enable_time()
            .build()
            .unwrap();

        runtime.block_on(async {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();

            let server_store = store.clone();
            let server_task = tokio::spawn(async move {
                let (stream, _) = listener.accept().await.unwrap();
                super::serve_connection(
                    stream,
                    crate::transport::PeerFraming::v1(network),
                    &server_store,
                )
                .await
            });

            let mut client = tokio::net::TcpStream::connect(addr).await.unwrap();

            let full_request = crate::protocol::GetUtreexoProof::all(block_hash);
            send_v1_request(
                &mut client,
                network,
                crate::protocol::GETUPROOF,
                &full_request.to_bytes(),
            )
            .await;

            let full_reply = tokio::time::timeout(
                std::time::Duration::from_secs(5),
                recv_v1_reply(&mut client, network),
            )
            .await
            .expect("notfound arrived within one round trip");
            assert_eq!(full_reply.msg_type(), crate::protocol::NOTFOUND);
            assert_eq!(
                crate::protocol::NotFound::from_bytes(full_reply.payload()),
                Ok(crate::protocol::NotFound::utreexo_proof(block_hash))
            );

            let ping_nonce = 0x1122_3344_5566_7788_u64;
            send_v1_request(
                &mut client,
                network,
                crate::protocol::PING,
                &ping_nonce.to_le_bytes(),
            )
            .await;
            let pong = recv_v1_reply(&mut client, network).await;
            assert_eq!(pong.msg_type(), crate::protocol::PONG);
            assert_eq!(u64::decode(&mut pong.payload()).unwrap(), ping_nonce);

            let mut assembler = super::PartialProofAssembler::new(
                block_hash,
                BLOCK_978274_PROOF_HASHES_COUNT,
                BLOCK_978274_TARGETS_COUNT,
            );
            let partial_requests = [
                crate::protocol::GetUtreexoProof::partial(
                    block_hash,
                    crate::protocol::GETUPROOF_MASK_TARGETS,
                    Vec::new(),
                    Vec::new(),
                )
                .unwrap(),
                crate::protocol::GetUtreexoProof::partial(
                    block_hash,
                    0,
                    Vec::new(),
                    crate::protocol::bitmap_from_range(0, 6_000),
                )
                .unwrap(),
                crate::protocol::GetUtreexoProof::partial(
                    block_hash,
                    0,
                    Vec::new(),
                    crate::protocol::bitmap_from_range(6_000, BLOCK_978274_TARGETS_COUNT),
                )
                .unwrap(),
                crate::protocol::GetUtreexoProof::partial(
                    block_hash,
                    0,
                    crate::protocol::bitmap_from_range(0, 60_000),
                    Vec::new(),
                )
                .unwrap(),
                crate::protocol::GetUtreexoProof::partial(
                    block_hash,
                    0,
                    crate::protocol::bitmap_from_range(60_000, BLOCK_978274_PROOF_HASHES_COUNT),
                    Vec::new(),
                )
                .unwrap(),
            ];

            for request in &partial_requests {
                send_v1_request(
                    &mut client,
                    network,
                    crate::protocol::GETUPROOF,
                    &request.to_bytes(),
                )
                .await;
                let reply_msg = recv_v1_reply(&mut client, network).await;
                assert_eq!(reply_msg.msg_type(), crate::protocol::UPROOF);
                assert!(reply_msg.payload().len() <= crate::transport::PAYLOAD_LENGTH_MAX as usize);
                let uproof =
                    crate::protocol::UtreexoProofMessage::from_bytes(reply_msg.payload()).unwrap();
                assembler.apply(request, &uproof).unwrap();
            }

            let assembled = assembler.finish().unwrap();
            assert_eq!(assembled, block_proof);
            assert_eq!(assembled.verify(&stump, &leaf_hashes), Ok(()));

            let mut corrupted_hashes = assembled.proof_hashes().to_vec();
            corrupted_hashes[0][0] ^= 0x01;
            let corrupted = super::BlockProof::new(
                block_hash,
                assembled.targets().to_vec(),
                corrupted_hashes,
                assembled.leaf_data().to_vec(),
            )
            .unwrap();
            assert_eq!(
                corrupted.verify(&stump, &leaf_hashes),
                Err(crate::utreexo::Error::InvalidProof)
            );

            drop(client);
            server_task.await.unwrap().unwrap();
        });
    }

    #[test]
    fn block_978274_v2_serves_full_proof_and_keeps_connection_up() {
        let (block_proof, stump, leaf_hashes) = block_978274_fixture();
        let block_hash = block_proof.block_hash();

        let mut store = super::ProofStore::new();
        store.insert(BLOCK_978274_HEIGHT, block_proof.clone());
        store.set_bridge_tip(Some(BLOCK_978274_HEIGHT));

        let network = crate::chainparams::Network::Mainnet;
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_io()
            .enable_time()
            .build()
            .unwrap();

        runtime.block_on(async {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let (client_v2, server_v2) = v2_utreexo_pair(network);
            let mut client_v2 = crate::transport::PeerFraming::v2(Box::new(client_v2));

            let server_store = store.clone();
            let server_task = tokio::spawn(async move {
                let (stream, _) = listener.accept().await.unwrap();
                super::serve_connection(
                    stream,
                    crate::transport::PeerFraming::v2(Box::new(server_v2)),
                    &server_store,
                )
                .await
            });

            let mut client = tokio::net::TcpStream::connect(addr).await.unwrap();
            let full_request = crate::protocol::GetUtreexoProof::all(block_hash);
            send_v2_request(
                &mut client,
                &mut client_v2,
                crate::protocol::GETUPROOF,
                &full_request.to_bytes(),
            )
            .await;

            let reply = recv_v2_reply(&mut client, &mut client_v2).await;
            assert_eq!(reply.msg_type(), crate::protocol::UPROOF);
            assert_eq!(reply.payload().len(), BLOCK_978274_UPROOF_PAYLOAD_LEN);
            let uproof = crate::protocol::UtreexoProofMessage::from_bytes(reply.payload()).unwrap();
            let received = super::BlockProof::new(
                uproof.block_hash(),
                uproof.targets().to_vec(),
                uproof.proof_hashes().to_vec(),
                uproof.leaf_data().to_vec(),
            )
            .unwrap();
            assert_eq!(received, block_proof);
            assert_eq!(received.verify(&stump, &leaf_hashes), Ok(()));

            let missing_hash = crate::fixtures::hash_from_display_hex(BLOCK_978275_HASH);
            send_v2_request(
                &mut client,
                &mut client_v2,
                crate::protocol::GETUPROOF,
                &crate::protocol::GetUtreexoProof::all(missing_hash).to_bytes(),
            )
            .await;
            let not_found_reply = recv_v2_reply(&mut client, &mut client_v2).await;
            assert_eq!(not_found_reply.msg_type(), crate::protocol::NOTFOUND);
            assert_eq!(
                crate::protocol::NotFound::from_bytes(not_found_reply.payload()),
                Ok(crate::protocol::NotFound::utreexo_proof(missing_hash))
            );

            drop(client);
            server_task.await.unwrap().unwrap();
        });
    }

    #[test]
    fn missing_above_bridge_tip_and_pruned_proofs_get_notfound_within_one_round_trip() {
        let hash_1 = crate::fixtures::hash_from_display_hex(crate::fixtures::BLOCK_1_HASH);
        let hash_2 = crate::fixtures::hash_from_display_hex(crate::fixtures::BLOCK_2_HASH);
        let unknown_hash = crate::fixtures::hash_from_display_hex(BLOCK_978275_HASH);

        let (proof_1, _, _) = small_forest_proof(hash_1);
        let (proof_2, _, _) = small_forest_proof(hash_2);

        let mut store = super::ProofStore::new();
        assert_eq!(store.bridge_tip(), None);
        assert_eq!(store.pruned_below(), 0);
        store.insert(10, proof_1.clone());
        store.insert(11, proof_2.clone());
        assert_eq!(
            super::serve_getuproof(
                &store,
                crate::transport::WireVersion::V1,
                &crate::protocol::GetUtreexoProof::all(hash_1)
            ),
            super::BridgeReply::NotFound(crate::protocol::NotFound::utreexo_proof(hash_1))
        );

        store.set_bridge_tip(Some(10));
        assert_eq!(store.bridge_tip(), Some(10));

        let network = crate::chainparams::Network::Regtest;
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_io()
            .enable_time()
            .build()
            .unwrap();

        runtime.block_on(async {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();

            let server_store = store.clone();
            let server_task = tokio::spawn(async move {
                let (stream, _) = listener.accept().await.unwrap();
                super::serve_connection(
                    stream,
                    crate::transport::PeerFraming::v1(network),
                    &server_store,
                )
                .await
            });

            let mut client = tokio::net::TcpStream::connect(addr).await.unwrap();

            send_v1_request(
                &mut client,
                network,
                crate::protocol::GETUPROOF,
                &crate::protocol::GetUtreexoProof::all(hash_2).to_bytes(),
            )
            .await;
            let above_tip_reply = tokio::time::timeout(
                std::time::Duration::from_secs(2),
                recv_v1_reply(&mut client, network),
            )
            .await
            .expect("height above bridge tip answered within one round trip");
            assert_eq!(above_tip_reply.msg_type(), crate::protocol::NOTFOUND);
            assert_eq!(
                crate::protocol::NotFound::from_bytes(above_tip_reply.payload()),
                Ok(crate::protocol::NotFound::utreexo_proof(hash_2))
            );

            send_v1_request(
                &mut client,
                network,
                crate::protocol::GETUPROOF,
                &crate::protocol::GetUtreexoProof::all(unknown_hash).to_bytes(),
            )
            .await;
            let unknown_reply = tokio::time::timeout(
                std::time::Duration::from_secs(2),
                recv_v1_reply(&mut client, network),
            )
            .await
            .expect("unknown block answered within one round trip");
            assert_eq!(unknown_reply.msg_type(), crate::protocol::NOTFOUND);
            assert_eq!(
                crate::protocol::NotFound::from_bytes(unknown_reply.payload()),
                Ok(crate::protocol::NotFound::utreexo_proof(unknown_hash))
            );

            send_v1_request(
                &mut client,
                network,
                crate::protocol::GETUPROOF,
                &crate::protocol::GetUtreexoProof::all(hash_1).to_bytes(),
            )
            .await;
            let indexed_reply = recv_v1_reply(&mut client, network).await;
            assert_eq!(indexed_reply.msg_type(), crate::protocol::UPROOF);
            assert_eq!(
                crate::protocol::UtreexoProofMessage::from_bytes(indexed_reply.payload()).unwrap(),
                proof_1.select(&crate::protocol::GetUtreexoProof::all(hash_1))
            );

            drop(client);
            server_task.await.unwrap().unwrap();
        });

        store.set_bridge_tip(Some(11));
        assert!(matches!(
            super::serve_getuproof(
                &store,
                crate::transport::WireVersion::V1,
                &crate::protocol::GetUtreexoProof::all(hash_2)
            ),
            super::BridgeReply::Proof(_)
        ));

        store.prune_below(11);
        assert_eq!(store.pruned_below(), 11);
        store.prune_below(5);
        assert_eq!(store.pruned_below(), 11);
        assert_eq!(
            super::serve_getuproof(
                &store,
                crate::transport::WireVersion::V1,
                &crate::protocol::GetUtreexoProof::all(hash_1)
            ),
            super::BridgeReply::NotFound(crate::protocol::NotFound::utreexo_proof(hash_1))
        );
        assert!(matches!(
            super::serve_getuproof(
                &store,
                crate::transport::WireVersion::V1,
                &crate::protocol::GetUtreexoProof::all(hash_2)
            ),
            super::BridgeReply::Proof(_)
        ));

        store.insert(10, proof_1.clone());
        assert_eq!(
            super::serve_getuproof(
                &store,
                crate::transport::WireVersion::V1,
                &crate::protocol::GetUtreexoProof::all(hash_1)
            ),
            super::BridgeReply::NotFound(crate::protocol::NotFound::utreexo_proof(hash_1))
        );

        let (replacement, _, _) = small_forest_proof(unknown_hash);
        store.insert(11, replacement);
        assert_eq!(
            super::serve_getuproof(
                &store,
                crate::transport::WireVersion::V1,
                &crate::protocol::GetUtreexoProof::all(hash_2)
            ),
            super::BridgeReply::NotFound(crate::protocol::NotFound::utreexo_proof(hash_2))
        );
        assert!(matches!(
            super::serve_getuproof(
                &store,
                crate::transport::WireVersion::V1,
                &crate::protocol::GetUtreexoProof::all(unknown_hash)
            ),
            super::BridgeReply::Proof(_)
        ));
    }

    #[test]
    fn partial_selection_honours_every_mask_bit_bitmap_and_exact_size_boundary() {
        let hash = crate::fixtures::hash_from_display_hex(crate::fixtures::BLOCK_1_HASH);
        let (proof, stump, leaf_hashes) = small_forest_proof(hash);
        let mut store = super::ProofStore::new();
        store.insert(1, proof.clone());
        store.set_bridge_tip(Some(1));

        for mask in 0u8..=0x07 {
            let req = crate::protocol::GetUtreexoProof::partial(
                hash,
                mask,
                vec![0b0000_0101],
                vec![0b0000_1010],
            )
            .unwrap();
            let selected = proof.select(&req);
            assert_eq!(selected.encoded_size(), proof.selected_encoded_size(&req));
            assert_eq!(
                selected.targets(),
                if mask & 0x01 != 0 {
                    proof.targets()
                } else {
                    &[]
                }
            );
            if mask & 0x02 != 0 {
                assert_eq!(selected.proof_hashes(), proof.proof_hashes());
            } else {
                let expected: Vec<_> = proof
                    .proof_hashes()
                    .iter()
                    .enumerate()
                    .filter(|&(i, _)| i == 0 || i == 2)
                    .map(|(_, &h)| h)
                    .collect();
                assert_eq!(selected.proof_hashes(), expected.as_slice());
            }
            if mask & 0x04 != 0 {
                assert_eq!(selected.leaf_data(), proof.leaf_data());
            } else {
                let expected: Vec<_> = proof
                    .leaf_data()
                    .iter()
                    .enumerate()
                    .filter(|&(i, _)| i == 1 || i == 3)
                    .map(|(_, l)| l.clone())
                    .collect();
                assert_eq!(selected.leaf_data(), expected.as_slice());
            }
        }

        let full_req = crate::protocol::GetUtreexoProof::all(hash);
        let exact_size = proof.full_encoded_size();
        assert_eq!(
            super::serve_getuproof_with_limit(&store, exact_size, &full_req),
            super::BridgeReply::Proof(proof.select(&full_req))
        );
        assert_eq!(
            super::serve_getuproof_with_limit(&store, exact_size - 1, &full_req),
            super::BridgeReply::NotFound(crate::protocol::NotFound::utreexo_proof(hash))
        );

        let mut assembler = super::PartialProofAssembler::new(
            hash,
            proof.proof_hashes().len(),
            proof.leaf_data().len(),
        );
        let req_targets_and_even = crate::protocol::GetUtreexoProof::partial(
            hash,
            crate::protocol::GETUPROOF_MASK_TARGETS,
            vec![0b0101_0101],
            vec![0b0000_0101],
        )
        .unwrap();
        let req_odd = crate::protocol::GetUtreexoProof::partial(
            hash,
            0,
            vec![0b1010_1010],
            vec![0b0000_1010],
        )
        .unwrap();
        let super::BridgeReply::Proof(reply_1) = super::serve_getuproof(
            &store,
            crate::transport::WireVersion::V1,
            &req_targets_and_even,
        ) else {
            panic!("expected proof");
        };
        let super::BridgeReply::Proof(reply_2) =
            super::serve_getuproof(&store, crate::transport::WireVersion::V1, &req_odd)
        else {
            panic!("expected proof");
        };
        assembler.apply(&req_targets_and_even, &reply_1).unwrap();
        assembler.apply(&req_odd, &reply_2).unwrap();
        let assembled = assembler.finish().unwrap();
        assert_eq!(assembled, proof);
        assert_eq!(assembled.verify(&stump, &leaf_hashes), Ok(()));
    }

    #[test]
    fn bridge_validation_assembly_and_connection_errors_are_enforced() {
        let hash = crate::fixtures::hash_from_display_hex(crate::fixtures::BLOCK_1_HASH);
        let other_hash = crate::fixtures::hash_from_display_hex(crate::fixtures::BLOCK_2_HASH);
        let leaf = crate::protocol::CompactLeafData::new(
            1,
            false,
            crate::transaction::Amount::from_satoshis(100).unwrap(),
            crate::protocol::CompactScriptPubKey::PubKeyHash,
        );
        let pos_max = crate::utreexo::max_position_count(crate::utreexo::FOREST_ROWS_MAX);

        assert_eq!(
            super::BlockProof::new(hash, vec![0], Vec::new(), Vec::new()),
            Err(super::BridgeError::LeafCountMismatch {
                targets: 1,
                leaves: 0,
            })
        );
        assert_eq!(
            super::BlockProof::new(
                hash,
                vec![0; crate::utreexo::PROOF_TARGETS_MAX + 1],
                Vec::new(),
                vec![leaf.clone(); crate::utreexo::PROOF_TARGETS_MAX + 1]
            ),
            Err(super::BridgeError::TooManyTargets {
                count: crate::utreexo::PROOF_TARGETS_MAX + 1,
                max: crate::utreexo::PROOF_TARGETS_MAX,
            })
        );
        assert_eq!(
            super::BlockProof::new(
                hash,
                vec![0],
                vec![[0; 32]; crate::utreexo::PROOF_HASHES_MAX + 1],
                vec![leaf.clone()]
            ),
            Err(super::BridgeError::TooManyProofHashes {
                count: crate::utreexo::PROOF_HASHES_MAX + 1,
                max: crate::utreexo::PROOF_HASHES_MAX,
            })
        );
        assert_eq!(
            super::BlockProof::new(hash, vec![pos_max], Vec::new(), vec![leaf.clone()]),
            Err(super::BridgeError::InvalidTargetPosition(pos_max))
        );
        assert_eq!(
            super::BlockProof::new(
                hash,
                vec![5, 2, 5],
                Vec::new(),
                vec![leaf.clone(), leaf.clone(), leaf.clone()]
            ),
            Err(super::BridgeError::DuplicateTargetPosition(5))
        );

        let (proof, stump, leaf_hashes) = small_forest_proof(hash);
        assert_eq!(
            proof.verify(&stump, &leaf_hashes[..1]),
            Err(crate::utreexo::Error::TargetHashCountMismatch {
                targets: proof.targets().len(),
                hashes: 1,
            })
        );

        let mut assembler = super::PartialProofAssembler::new(hash, 2, 1);
        let wrong_req = crate::protocol::GetUtreexoProof::all(other_hash);
        let ok_reply = crate::protocol::UtreexoProofMessage::new(
            hash,
            vec![[1; 32], [2; 32]],
            vec![0],
            vec![leaf.clone()],
        )
        .unwrap();
        assert_eq!(
            assembler.apply(&wrong_req, &ok_reply),
            Err(super::AssemblyError::BlockHashMismatch)
        );

        let wrong_reply = crate::protocol::UtreexoProofMessage::new(
            other_hash,
            Vec::new(),
            Vec::new(),
            Vec::new(),
        )
        .unwrap();
        assert_eq!(
            assembler.apply(&crate::protocol::GetUtreexoProof::all(hash), &wrong_reply),
            Err(super::AssemblyError::BlockHashMismatch)
        );

        let no_target_req =
            crate::protocol::GetUtreexoProof::partial(hash, 0, Vec::new(), Vec::new()).unwrap();
        let with_target_reply =
            crate::protocol::UtreexoProofMessage::new(hash, Vec::new(), vec![0], Vec::new())
                .unwrap();
        assert_eq!(
            assembler.apply(&no_target_req, &with_target_reply),
            Err(super::AssemblyError::UnexpectedTargets)
        );

        let target_req = crate::protocol::GetUtreexoProof::partial(
            hash,
            crate::protocol::GETUPROOF_MASK_TARGETS,
            Vec::new(),
            Vec::new(),
        )
        .unwrap();
        assembler.apply(&target_req, &with_target_reply).unwrap();
        assert_eq!(
            assembler.apply(&target_req, &with_target_reply),
            Err(super::AssemblyError::TargetsAlreadySet)
        );

        let hash0_req =
            crate::protocol::GetUtreexoProof::partial(hash, 0, vec![0b01], Vec::new()).unwrap();
        let empty_reply =
            crate::protocol::UtreexoProofMessage::new(hash, Vec::new(), Vec::new(), Vec::new())
                .unwrap();
        assert_eq!(
            assembler.apply(&hash0_req, &empty_reply),
            Err(super::AssemblyError::ProofHashCountMismatch {
                expected: 1,
                actual: 0,
            })
        );
        let hash0_a = crate::protocol::UtreexoProofMessage::new(
            hash,
            vec![[0xaa; 32]],
            Vec::new(),
            Vec::new(),
        )
        .unwrap();
        let hash0_b = crate::protocol::UtreexoProofMessage::new(
            hash,
            vec![[0xbb; 32]],
            Vec::new(),
            Vec::new(),
        )
        .unwrap();
        assembler.apply(&hash0_req, &hash0_a).unwrap();
        assembler.apply(&hash0_req, &hash0_a).unwrap();
        assert_eq!(
            assembler.apply(&hash0_req, &hash0_b),
            Err(super::AssemblyError::ConflictingProofHash { index: 0 })
        );

        let leaf0_req =
            crate::protocol::GetUtreexoProof::partial(hash, 0, Vec::new(), vec![0b01]).unwrap();
        assert_eq!(
            assembler.apply(&leaf0_req, &empty_reply),
            Err(super::AssemblyError::LeafDataCountMismatch {
                expected: 1,
                actual: 0,
            })
        );
        let leaf_other = crate::protocol::CompactLeafData::new(
            2,
            false,
            crate::transaction::Amount::from_satoshis(200).unwrap(),
            crate::protocol::CompactScriptPubKey::ScriptHash,
        );
        let leaf0_a = crate::protocol::UtreexoProofMessage::new(
            hash,
            Vec::new(),
            Vec::new(),
            vec![leaf.clone()],
        )
        .unwrap();
        let leaf0_b = crate::protocol::UtreexoProofMessage::new(
            hash,
            Vec::new(),
            Vec::new(),
            vec![leaf_other],
        )
        .unwrap();
        assembler.apply(&leaf0_req, &leaf0_a).unwrap();
        assembler.apply(&leaf0_req, &leaf0_a).unwrap();
        assert_eq!(
            assembler.apply(&leaf0_req, &leaf0_b),
            Err(super::AssemblyError::ConflictingLeafData { index: 0 })
        );

        assert_eq!(
            assembler.finish(),
            Err(super::AssemblyError::MissingProofHash { index: 1 })
        );

        assert_eq!(
            super::PartialProofAssembler::new(hash, 0, 0).finish(),
            Err(super::AssemblyError::MissingTargets)
        );
        let mut missing_leaf = super::PartialProofAssembler::new(hash, 0, 1);
        missing_leaf.apply(&target_req, &with_target_reply).unwrap();
        assert_eq!(
            missing_leaf.finish(),
            Err(super::AssemblyError::MissingLeafData { index: 0 })
        );

        let store = super::ProofStore::new();
        let frame = crate::transport::encode(
            crate::chainparams::Network::Regtest,
            crate::protocol::VERACK,
            &[],
        );
        let (hdr, body) = frame.split_first_chunk().unwrap();
        let header =
            crate::transport::decode_header(crate::chainparams::Network::Regtest, hdr).unwrap();
        let verack = crate::transport::check_payload(header, body.to_vec()).unwrap();
        assert_eq!(
            super::handle_bridge_message(&store, crate::transport::WireVersion::V1, &verack)
                .unwrap(),
            None
        );

        let bad_getuproof_frame = crate::transport::encode(
            crate::chainparams::Network::Regtest,
            crate::protocol::GETUPROOF,
            &[0u8; 5],
        );
        let (hdr, body) = bad_getuproof_frame.split_first_chunk().unwrap();
        let header =
            crate::transport::decode_header(crate::chainparams::Network::Regtest, hdr).unwrap();
        let bad_msg = crate::transport::check_payload(header, body.to_vec()).unwrap();
        assert!(matches!(
            super::handle_bridge_message(&store, crate::transport::WireVersion::V1, &bad_msg),
            Err(super::ConnectionError::GetUtreexoProof(_))
        ));

        let bad_ping_frame = crate::transport::encode(
            crate::chainparams::Network::Regtest,
            crate::protocol::PING,
            &[0u8; 3],
        );
        let (hdr, body) = bad_ping_frame.split_first_chunk().unwrap();
        let header =
            crate::transport::decode_header(crate::chainparams::Network::Regtest, hdr).unwrap();
        let bad_ping = crate::transport::check_payload(header, body.to_vec()).unwrap();
        assert!(matches!(
            super::handle_bridge_message(&store, crate::transport::WireVersion::V1, &bad_ping),
            Err(super::ConnectionError::Ping(_))
        ));

        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_io()
            .build()
            .unwrap();
        runtime.block_on(async {
            let mut truncated_v1: &[u8] = &[0x01, 0x02, 0x03];
            let mut v1_framing =
                crate::transport::PeerFraming::v1(crate::chainparams::Network::Regtest);
            assert!(matches!(
                super::read_bridge_message(&mut v1_framing, &mut truncated_v1).await,
                Err(super::ConnectionError::Io(error))
                    if error.kind() == std::io::ErrorKind::UnexpectedEof
            ));

            let (mut client_v2, server_v2) = v2_utreexo_pair(crate::chainparams::Network::Regtest);
            let pkt = client_v2.encode(crate::protocol::PING, &7u64.to_le_bytes());
            let mut truncated_v2 = &pkt[..5];
            let mut v2_framing = crate::transport::PeerFraming::v2(Box::new(server_v2));
            assert!(matches!(
                super::read_bridge_message(&mut v2_framing, &mut truncated_v2).await,
                Err(super::ConnectionError::Io(error))
                    if error.kind() == std::io::ErrorKind::UnexpectedEof
            ));

            let (mut client_v2, mut server_v2) =
                v2_utreexo_pair(crate::chainparams::Network::Regtest);
            let pkt = client_v2.encode(crate::protocol::PING, &9u64.to_le_bytes());
            server_v2.push_unread(&pkt);
            let mut v2_framing = crate::transport::PeerFraming::v2(Box::new(server_v2));
            let mut empty: &[u8] = &[];
            let buffered = super::read_bridge_message(&mut v2_framing, &mut empty)
                .await
                .unwrap()
                .unwrap();
            assert_eq!(buffered.msg_type(), crate::protocol::PING);
            assert_eq!(u64::decode(&mut buffered.payload()).unwrap(), 9u64);
        });
    }

    #[test]
    fn v2_oversized_proof_above_packet_contents_max_returns_notfound_and_serves_parts() {
        let hash = crate::fixtures::hash_from_display_hex(BLOCK_978275_HASH);
        let hashes_count = 524_288usize;
        let proof = super::BlockProof::new(
            hash,
            vec![0],
            vec![[0x33u8; 32]; hashes_count],
            vec![crate::protocol::CompactLeafData::new(
                978_275,
                false,
                crate::transaction::Amount::from_satoshis(50_000).unwrap(),
                crate::protocol::CompactScriptPubKey::WitnessV0PubKeyHash,
            )],
        )
        .unwrap();
        assert!(proof.full_encoded_size() > crate::transport::V2_UPROOF_PAYLOAD_LENGTH_MAX);

        let mut store = super::ProofStore::new();
        store.insert(978_275, proof.clone());
        store.set_bridge_tip(Some(978_275));

        let full_req = crate::protocol::GetUtreexoProof::all(hash);
        assert_eq!(
            super::serve_getuproof(&store, crate::transport::WireVersion::V2, &full_req),
            super::BridgeReply::NotFound(crate::protocol::NotFound::utreexo_proof(hash))
        );

        let half = hashes_count / 2;
        let part_1 = crate::protocol::GetUtreexoProof::partial(
            hash,
            crate::protocol::GETUPROOF_MASK_TARGETS | crate::protocol::GETUPROOF_MASK_LEAF_DATA,
            crate::protocol::bitmap_from_range(0, half),
            Vec::new(),
        )
        .unwrap();
        let part_2 = crate::protocol::GetUtreexoProof::partial(
            hash,
            0,
            crate::protocol::bitmap_from_range(half, hashes_count),
            Vec::new(),
        )
        .unwrap();
        let super::BridgeReply::Proof(reply_1) =
            super::serve_getuproof(&store, crate::transport::WireVersion::V2, &part_1)
        else {
            panic!("first v2 half fits");
        };
        let super::BridgeReply::Proof(reply_2) =
            super::serve_getuproof(&store, crate::transport::WireVersion::V2, &part_2)
        else {
            panic!("second v2 half fits");
        };
        assert_eq!(reply_1.proof_hashes().len(), half);
        assert_eq!(reply_2.proof_hashes().len(), hashes_count - half);
        assert_eq!(reply_1.targets(), &[0]);
        assert_eq!(reply_1.leaf_data().len(), 1);
        assert!(reply_2.targets().is_empty());
        assert!(reply_2.leaf_data().is_empty());
    }

    #[test]
    fn standard_v2_transport_enforces_4mb_limit_without_panicking() {
        let (block_proof, _, _) = block_978274_fixture();
        let block_hash = block_proof.block_hash();

        let mut store = super::ProofStore::new();
        store.insert(BLOCK_978274_HEIGHT, block_proof);
        store.set_bridge_tip(Some(BLOCK_978274_HEIGHT));

        let network = crate::chainparams::Network::Mainnet;
        let init_kp = test_key_pair(0x31, 0x32);
        let resp_kp = test_key_pair(0x33, 0x34);
        let init_pub = init_kp.pubkey();
        let resp_pub = resp_kp.pubkey();
        let mut client_v2 =
            crate::transport::PeerFraming::v2(Box::new(crate::transport::V2Transport::new(
                init_kp.derive_cipher(&resp_pub, network, crate::bip324::Role::Initiator),
            )));
        let server_v2 = crate::transport::V2Transport::new(resp_kp.derive_cipher(
            &init_pub,
            network,
            crate::bip324::Role::Responder,
        ));

        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_io()
            .enable_time()
            .build()
            .unwrap();

        runtime.block_on(async {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();

            let server_store = store.clone();
            let server_task = tokio::spawn(async move {
                let (stream, _) = listener.accept().await.unwrap();
                super::serve_connection(
                    stream,
                    crate::transport::PeerFraming::v2(Box::new(server_v2)),
                    &server_store,
                )
                .await
            });

            let mut client = tokio::net::TcpStream::connect(addr).await.unwrap();
            send_v2_request(
                &mut client,
                &mut client_v2,
                crate::protocol::GETUPROOF,
                &crate::protocol::GetUtreexoProof::all(block_hash).to_bytes(),
            )
            .await;

            let reply = recv_v2_reply(&mut client, &mut client_v2).await;
            assert_eq!(reply.msg_type(), crate::protocol::NOTFOUND);
            assert_eq!(
                crate::protocol::NotFound::from_bytes(reply.payload()),
                Ok(crate::protocol::NotFound::utreexo_proof(block_hash))
            );

            drop(client);
            server_task.await.unwrap().unwrap();
        });
    }

    #[test]
    fn proof_store_reindexing_same_hash_at_new_height_preserves_lookup() {
        let hash = crate::fixtures::hash_from_display_hex(crate::fixtures::BLOCK_1_HASH);
        let (proof, _, _) = small_forest_proof(hash);

        let mut store = super::ProofStore::new();
        store.set_bridge_tip(Some(20));
        store.insert(10, proof.clone());
        store.insert(15, proof.clone());

        store.prune_below(12);
        assert_eq!(
            super::serve_getuproof(
                &store,
                crate::transport::WireVersion::V1,
                &crate::protocol::GetUtreexoProof::all(hash)
            ),
            super::BridgeReply::Proof(proof.select(&crate::protocol::GetUtreexoProof::all(hash)))
        );
    }

    #[test]
    fn partial_assembler_apply_is_atomic_on_rejection() {
        let hash = crate::fixtures::hash_from_display_hex(crate::fixtures::BLOCK_1_HASH);
        let leaf_0 = crate::protocol::CompactLeafData::new(
            1,
            false,
            crate::transaction::Amount::from_satoshis(100).unwrap(),
            crate::protocol::CompactScriptPubKey::PubKeyHash,
        );
        let leaf_1 = crate::protocol::CompactLeafData::new(
            2,
            false,
            crate::transaction::Amount::from_satoshis(200).unwrap(),
            crate::protocol::CompactScriptPubKey::ScriptHash,
        );

        let mut assembler = super::PartialProofAssembler::new(hash, 2, 2);
        let wrong_targets_req = crate::protocol::GetUtreexoProof::partial(
            hash,
            crate::protocol::GETUPROOF_MASK_TARGETS,
            Vec::new(),
            Vec::new(),
        )
        .unwrap();
        let wrong_targets_reply =
            crate::protocol::UtreexoProofMessage::new(hash, Vec::new(), vec![0], Vec::new())
                .unwrap();
        assert_eq!(
            assembler.apply(&wrong_targets_req, &wrong_targets_reply),
            Err(super::AssemblyError::InvalidProof(
                super::BridgeError::LeafCountMismatch {
                    targets: 1,
                    leaves: 2,
                }
            ))
        );

        let hash0_req =
            crate::protocol::GetUtreexoProof::partial(hash, 0, vec![0b01], Vec::new()).unwrap();
        let hash0_reply = crate::protocol::UtreexoProofMessage::new(
            hash,
            vec![[0x11; 32]],
            Vec::new(),
            Vec::new(),
        )
        .unwrap();
        assembler.apply(&hash0_req, &hash0_reply).unwrap();

        let bad_combined_req = crate::protocol::GetUtreexoProof::all(hash);
        let bad_combined_reply = crate::protocol::UtreexoProofMessage::new(
            hash,
            vec![[0x11; 32], [0x22; 32]],
            vec![3, 7],
            vec![leaf_0.clone()],
        )
        .unwrap();
        assert_eq!(
            assembler.apply(&bad_combined_req, &bad_combined_reply),
            Err(super::AssemblyError::LeafDataCountMismatch {
                expected: 2,
                actual: 1,
            })
        );

        let good_combined_reply = crate::protocol::UtreexoProofMessage::new(
            hash,
            vec![[0x11; 32], [0x22; 32]],
            vec![3, 7],
            vec![leaf_0, leaf_1],
        )
        .unwrap();
        assembler
            .apply(&bad_combined_req, &good_combined_reply)
            .unwrap();
        let assembled = assembler.finish().unwrap();
        assert_eq!(assembled.targets(), &[3, 7]);
        assert_eq!(assembled.proof_hashes(), &[[0x11; 32], [0x22; 32]]);
    }

    #[test]
    fn read_v2_message_handles_decoy_then_eof_and_truncated_unread() {
        let network = crate::chainparams::Network::Regtest;
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_io()
            .build()
            .unwrap();

        runtime.block_on(async {
            let init_kp = test_key_pair(0x41, 0x42);
            let resp_kp = test_key_pair(0x43, 0x44);
            let init_pub = init_kp.pubkey();
            let resp_pub = resp_kp.pubkey();
            let mut client_cipher =
                init_kp.derive_cipher(&resp_pub, network, crate::bip324::Role::Initiator);
            let server_v2 = crate::transport::V2Transport::with_utreexo(resp_kp.derive_cipher(
                &init_pub,
                network,
                crate::bip324::Role::Responder,
            ));
            let mut server_framing = crate::transport::PeerFraming::v2(Box::new(server_v2));

            let mut decoy = vec![0u8; crate::bip324::PACKET_EXPANSION + 3];
            client_cipher
                .encrypt(b"pad", &[], crate::bip324::PacketKind::Decoy, &mut decoy)
                .unwrap();
            let mut stream = decoy.as_slice();
            assert_eq!(
                super::read_bridge_message(&mut server_framing, &mut stream)
                    .await
                    .unwrap(),
                None
            );

            let (mut client_v2, mut server_v2) = v2_utreexo_pair(network);
            let pkt = client_v2.encode(crate::protocol::PING, &7u64.to_le_bytes());
            server_v2.push_unread(&pkt[..5]);
            let mut server_framing = crate::transport::PeerFraming::v2(Box::new(server_v2));
            let mut empty: &[u8] = &[];
            assert!(matches!(
                super::read_bridge_message(&mut server_framing, &mut empty).await,
                Err(super::ConnectionError::Io(error))
                    if error.kind() == std::io::ErrorKind::UnexpectedEof
            ));
        });
    }

    fn bridge_make_coinbase(
        height: usize,
        tag: u32,
        outputs: Vec<crate::transaction::TxOut>,
    ) -> crate::transaction::Transaction {
        let mut script_sig =
            crate::block::encode_bip34_height(std::num::NonZeroUsize::new(height).unwrap())
                .as_slice()
                .to_vec();
        script_sig.extend_from_slice(&tag.to_le_bytes());
        crate::transaction::Transaction::new(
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
            outputs,
            0,
        )
        .unwrap()
    }

    fn bridge_mine_block(
        prev: crate::block::BlockHeader,
        coinbase: crate::transaction::Transaction,
        rest: Vec<crate::transaction::Transaction>,
    ) -> crate::block::Block {
        let mut txids = Vec::with_capacity(1 + rest.len());
        txids.push(*coinbase.txid().as_byte_array());
        for tx in &rest {
            txids.push(*tx.txid().as_byte_array());
        }
        let merkle_root = crate::merkle::root(txids).hash;
        let header = crate::pow::mined_for_regtest(crate::block::BlockHeader {
            version: crate::fixtures::HEADER_VERSION,
            prev: prev.hash(),
            merkle_root,
            time: prev.time + 1,
            ..crate::chainparams::Network::Regtest.genesis()
        });
        crate::block::Block {
            header,
            transactions: Some(crate::block::Transactions {
                first: coinbase,
                rest,
            }),
        }
    }

    fn bridge_checked_block(
        chain: &crate::chain::Chain,
        height: usize,
        block: &crate::block::Block,
    ) -> crate::block::CheckedBlock {
        use crate::serialize::Encode;
        let position = chain
            .block_position(std::num::NonZeroUsize::new(height).unwrap())
            .unwrap();
        let mut raw = Vec::new();
        block.encode(&mut raw);
        crate::block::CheckedBlock::decode_raw(position, &raw).unwrap()
    }

    fn bridge_regtest_subsidy(height: usize) -> i64 {
        let halvings = height / 150;
        if halvings >= 64 {
            0
        } else {
            5_000_000_000i64 >> halvings
        }
    }

    async fn bridge_submit_blocks(
        handle: &crate::chain::ChainHandle,
        blocks: &[crate::block::Block],
    ) {
        use crate::serialize::Encode;
        for (idx, block) in blocks.iter().enumerate() {
            let mut raw = Vec::new();
            block.encode(&mut raw);
            let clock = u64::from(block.header.time) + 1_000;
            let result = handle.submit_block(raw, clock).await.unwrap();
            if idx + 1 == blocks.len() {
                result.unwrap();
            } else {
                assert!(
                    result.is_ok()
                        || matches!(
                            result,
                            Err(crate::submission::SubmitError::Reject(
                                crate::submission::Reject::Inconclusive
                            ))
                        ),
                    "unexpected submit_block result at index {idx}: {result:?}"
                );
            }
        }
    }

    fn bridge_connect_blocks(
        chain: &mut crate::chain::Chain,
        start_height: usize,
        blocks: &[crate::block::Block],
    ) {
        let headers: Vec<_> = blocks.iter().map(|block| block.header).collect();
        chain
            .extend(
                crate::fixtures::headers_batch(&headers),
                crate::fixtures::CLOCK,
            )
            .unwrap();
        let checked: Vec<_> = blocks
            .iter()
            .enumerate()
            .map(|(offset, block)| bridge_checked_block(chain, start_height + offset, block))
            .collect();
        let (first, rest) = checked.split_first().unwrap();
        let rest_refs: Vec<_> = rest.iter().collect();
        chain.connect_blocks(first, &rest_refs).unwrap();
        chain.flush().unwrap();
    }

    type LiveForestHistoryEntry = (
        u32,
        bitcoin_hashes::sha256d::Hash,
        u64,
        Vec<Option<crate::utreexo::Hash>>,
    );

    fn bridge_replay_live_forest(
        storage: &crate::storage::test_support::SharedSimStorage,
        blocks: &[crate::block::Block],
    ) -> (
        crate::utreexo_forest::LiveForest,
        Vec<LiveForestHistoryEntry>,
    ) {
        let (store, _) = crate::storage::HeaderStore::open(
            Box::new(storage.clone()),
            crate::chainparams::Network::Regtest,
        )
        .unwrap();
        let mut live = crate::utreexo_forest::LiveForest::new();
        let mut history = Vec::with_capacity(blocks.len());
        for (index, block) in blocks.iter().enumerate() {
            let height = index + 1;
            let height_nz = std::num::NonZeroUsize::new(height).unwrap();
            let meta = store.block_metas_in_range(height_nz, height_nz).unwrap()[0];
            let (_, raw_undo) = store.read_block_and_undo_with_meta(&meta).unwrap();
            live.add_block(block, &raw_undo).unwrap();
            history.push((
                u32::try_from(height).unwrap(),
                block.header.hash(),
                live.num_leaves(),
                live.roots(),
            ));
        }
        (live, history)
    }

    async fn bridge_run_until(
        runner: &mut super::UtreexoBridgeRunner,
        mut stop_when: impl FnMut(&super::UtreexoBridgeEvent) -> bool,
    ) -> (
        Result<super::UtreexoBridgeStop, std::io::Error>,
        Vec<super::UtreexoBridgeEvent>,
    ) {
        let mut events = Vec::new();
        let outcome = tokio::time::timeout(
            std::time::Duration::from_secs(15),
            runner.run(|event| {
                let done = stop_when(&event);
                events.push(event);
                if done {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::Interrupted,
                        "test stop",
                    ));
                }
                Ok(())
            }),
        )
        .await
        .expect("bridge runner did not finish within timeout");
        (outcome, events)
    }

    #[test]
    fn signet_checkpoint_matches_issue_728_constants_and_network_gating() {
        let cp = super::UtreexoCheckpoint::signet();
        assert_eq!(cp.height, 331_881);
        assert_eq!(
            crate::chain::hash_display(cp.block_hash).to_string(),
            "00000013de70c4cc657575e55ff9a6acc932729128b9434d31679178f71a1ca1"
        );
        assert_eq!(cp.num_leaves, 163_448_509);
        assert_eq!(cp.roots.len(), 16);
        let formatted: Vec<String> = cp
            .roots
            .iter()
            .copied()
            .map(super::format_utreexo_root_hex)
            .collect();
        assert_eq!(
            formatted,
            vec![
                "819fe2ab44dd87a33dcc262d29890c6fad0111fa4a13507fc28fa63907f10cec",
                "3a08e8403f9f8740d076724dec22123ce6ea1dd5b5387d0889e3229a3cecd8a9",
                "2a990a42dc75ff5e0b1d5ce7b0aa52f3db5c58cc0f3c3fdfc7da4935edcb93c4",
                "78f67308229225f60ce781e24b2898d2fffc350774259eac6df999f3d7caf334",
                "f5cc57665fb9e9f017336c6795ecfa20ebcca8e372b2270a45b0b719e5d1b828",
                "3aa05ca40b5851de3711693f4c26d2ad0ea0e47fa7f0bd060a197fe69fa9eef7",
                "b4762ae42f3d017ba3fa403338275db4852868a67befa13454839d6052c4aaf2",
                "3eacdf34fce736ee009959138be9478288b6696a702dbf39ebc532ccdd46cad1",
                "aa07cb033f653d5d446c0a15599f67193ca82f436258a1ba0f1968e46cf5e7de",
                "4a4523c54f472ed4c696bc7abbc1918304d0559586dfbaa9f1dd3c06674c5833",
                "6ca17573455d699f95449b48cd559bf2d1ae7937c77ac672335c023dc77b7338",
                "e885d24c919131bc3ce641c74c493e2fd70fea5fe250f40d7b7e3e16137827f5",
                "f88eabe952734dd3655cce64d8af89bf85ddefe12a174aa525febcecb6f06605",
                "0fcc9ffe10130000dc09791272f0eafb45a3e7c0e69dab0392fbee8b8f217a34",
                "948a885d7ca57fd9cb9832a96bff33c30ccdb2613ceef5bc9c18aaa7e864da5d",
                "40ca03221215b734ae246941502b1696ba159271bcc7decf9b58906229c9843d",
            ]
        );
        assert_eq!(
            super::UtreexoCheckpoint::for_network(crate::chainparams::Network::Signet),
            Some(cp)
        );
        assert_eq!(
            super::UtreexoCheckpoint::for_network(crate::chainparams::Network::Mainnet),
            None
        );
        assert_eq!(
            super::UtreexoCheckpoint::for_network(crate::chainparams::Network::Testnet4),
            None
        );
        assert_eq!(
            super::UtreexoCheckpoint::for_network(crate::chainparams::Network::Regtest),
            None
        );
        let custom = crate::chainparams::SignetConfig::from_hex("51")
            .unwrap()
            .into_network();
        assert_eq!(super::UtreexoCheckpoint::for_network(custom), None);
    }

    #[test]
    fn bridge_consumer_matches_live_forest_across_batch_checkpoints_restart_and_reorg() {
        let network = crate::chainparams::Network::Regtest;
        let chain_disk = crate::storage::test_support::SimDisk::new();
        let chain_storage = crate::storage::test_support::SharedSimStorage::new(chain_disk);
        let mut chain = crate::chain::Chain::open_with_storage(
            network,
            Box::new(chain_storage.clone()),
            crate::fixtures::CLOCK,
        )
        .unwrap();

        let mut prev = network.genesis();
        let mut blocks_a: Vec<crate::block::Block> = Vec::new();
        for height in 1..=105 {
            let mut outputs = vec![crate::transaction::TxOut {
                value: 5_000_000_000,
                script_pubkey: vec![0x51],
            }];
            if height % 3 == 0 {
                outputs.push(crate::transaction::TxOut {
                    value: 0,
                    script_pubkey: vec![0x6a, 0x02, 0xab, 0xcd],
                });
            }
            let cb = bridge_make_coinbase(height, height as u32, outputs);
            let mut rest = Vec::new();
            if height >= 102 {
                let spend_block = &blocks_a[height - 102];
                let spend_cb = &spend_block.transactions.as_ref().unwrap().first;
                let tx_a = crate::transaction::Transaction::new(
                    2,
                    vec![crate::transaction::TxIn {
                        previous_output: crate::transaction::OutPoint {
                            txid: spend_cb.txid(),
                            vout: 0,
                        },
                        script_sig: Vec::new(),
                        sequence: u32::MAX,
                        witness: crate::transaction::Witness::default(),
                    }],
                    vec![
                        crate::transaction::TxOut {
                            value: 2_500_000_000,
                            script_pubkey: vec![0x51],
                        },
                        crate::transaction::TxOut {
                            value: 2_499_999_000,
                            script_pubkey: vec![0x51],
                        },
                    ],
                    0,
                )
                .unwrap();
                let tx_b = crate::transaction::Transaction::new(
                    2,
                    vec![crate::transaction::TxIn {
                        previous_output: crate::transaction::OutPoint {
                            txid: tx_a.txid(),
                            vout: 0,
                        },
                        script_sig: Vec::new(),
                        sequence: u32::MAX,
                        witness: crate::transaction::Witness::default(),
                    }],
                    vec![crate::transaction::TxOut {
                        value: 2_499_998_000,
                        script_pubkey: vec![0x51],
                    }],
                    0,
                )
                .unwrap();
                rest.push(tx_a);
                rest.push(tx_b);
            }
            let block = bridge_mine_block(prev, cb, rest);
            prev = block.header;
            blocks_a.push(block);
        }
        bridge_connect_blocks(&mut chain, 1, &blocks_a);

        let (owner, handle) = crate::chain::ChainOwner::spawn_from_chain(chain);
        let bridge_disk = crate::storage::test_support::SimDisk::new();
        let bridge_storage = crate::storage::test_support::SharedSimStorage::new(bridge_disk);

        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .unwrap();
        runtime.block_on(async {
            let (mut runner, bridge_handle) = super::UtreexoBridgeRunner::open_with_options(
                handle.clone(),
                Box::new(bridge_storage.clone()),
                4096,
                crate::utreexo::GridForestConfig::DEFAULT,
                32,
                262_144,
                None,
            )
            .await
            .unwrap();

            let (outcome, _) = bridge_run_until(&mut runner, |event| {
                matches!(
                    event,
                    super::UtreexoBridgeEvent::Progress { height, .. } if *height >= 64
                )
            })
            .await;
            assert!(matches!(outcome, Err(e) if e.kind() == std::io::ErrorKind::Interrupted));
            runner.drain().await.unwrap();
            let mid_height = bridge_handle.snapshot().height;
            assert!((64..105).contains(&mid_height), "mid_height={mid_height}");
            drop(runner);
            drop(bridge_handle);

            let (mut runner2, bridge_handle2) = super::UtreexoBridgeRunner::open_with_options(
                handle.clone(),
                Box::new(bridge_storage.clone()),
                4096,
                crate::utreexo::GridForestConfig::DEFAULT,
                32,
                262_144,
                None,
            )
            .await
            .unwrap();
            assert_eq!(bridge_handle2.snapshot().height, mid_height);

            let (outcome2, _) = bridge_run_until(&mut runner2, |event| {
                matches!(
                    event,
                    super::UtreexoBridgeEvent::Progress {
                        height: 105,
                        caught_up: true,
                        ..
                    }
                )
            })
            .await;
            assert!(matches!(outcome2, Err(e) if e.kind() == std::io::ErrorKind::Interrupted));

            let (live_a, history_a) = bridge_replay_live_forest(&chain_storage, &blocks_a);
            let tip_roots = bridge_handle2.roots_at(None).await.unwrap();
            assert_eq!(tip_roots.height, 105);
            assert_eq!(tip_roots.block_hash, blocks_a[104].header.hash());
            assert_eq!(tip_roots.num_leaves, live_a.num_leaves());
            assert_eq!(tip_roots.roots, live_a.roots());

            let local = tokio::task::LocalSet::new();
            local
                .run_until(async {
                    let runner_task = tokio::task::spawn_local(async move {
                        let mut runner2 = runner2;
                        let _ = runner2.run(|_| Ok(())).await;
                    });

                    for check_h in [0u32, 1, 50, 104, 105] {
                        let r = bridge_handle2.roots_at(Some(check_h)).await.unwrap();
                        if check_h == 0 {
                            assert_eq!(r.height, 0);
                            assert_eq!(r.block_hash, network.genesis().hash());
                            assert_eq!(r.num_leaves, 0);
                            assert!(r.roots.is_empty());
                        } else {
                            let (eh, ehash, eleaves, eroots) = &history_a[(check_h - 1) as usize];
                            assert_eq!(r.height, *eh);
                            assert_eq!(r.block_hash, *ehash);
                            assert_eq!(r.num_leaves, *eleaves);
                            assert_eq!(&r.roots, eroots);
                        }
                    }
                    assert!(matches!(
                        bridge_handle2.roots_at(Some(106)).await,
                        Err(super::UtreexoBridgeQueryError::HeightAboveTip {
                            requested: 106,
                            tip: 105
                        })
                    ));

                    runner_task.abort();
                    let _ = runner_task.await;
                })
                .await;
            drop(bridge_handle2);

            let mut fork_blocks = Vec::new();
            let mut fork_prev = blocks_a[100].header;
            for offset in 0..6usize {
                let height = 102 + offset;
                let cb = bridge_make_coinbase(
                    height,
                    9000 + offset as u32,
                    vec![crate::transaction::TxOut {
                        value: bridge_regtest_subsidy(height),
                        script_pubkey: vec![0x51],
                    }],
                );
                let block = bridge_mine_block(fork_prev, cb, Vec::new());
                fork_prev = block.header;
                fork_blocks.push(block);
            }
            bridge_submit_blocks(&handle, &fork_blocks).await;
            assert_eq!(handle.snapshot().block_count(), 107);

            let mut final_blocks = blocks_a[..101].to_vec();
            final_blocks.extend(fork_blocks);

            let (mut runner3, bridge_handle3) = super::UtreexoBridgeRunner::open_with_options(
                handle.clone(),
                Box::new(bridge_storage.clone()),
                4096,
                crate::utreexo::GridForestConfig::DEFAULT,
                32,
                262_144,
                None,
            )
            .await
            .unwrap();
            assert_eq!(bridge_handle3.snapshot().height, 105);

            let (outcome, events) = bridge_run_until(&mut runner3, |event| {
                matches!(
                    event,
                    super::UtreexoBridgeEvent::Progress {
                        height: 107,
                        caught_up: true,
                        ..
                    }
                )
            })
            .await;
            assert!(matches!(outcome, Err(e) if e.kind() == std::io::ErrorKind::Interrupted));
            assert!(events.iter().any(|e| matches!(
                e,
                super::UtreexoBridgeEvent::Progress {
                    rewound: true,
                    height: 101,
                    ..
                }
            )));
            assert!(
                !events
                    .iter()
                    .any(|e| matches!(e, super::UtreexoBridgeEvent::Rebuild { .. }))
            );

            let final_roots = bridge_handle3.roots_at(None).await.unwrap();
            runner3.drain().await.unwrap();
            drop(runner3);
            drop(bridge_handle3);
            drop(handle);
            owner.shutdown().await.unwrap();

            let (live_final, _) = bridge_replay_live_forest(&chain_storage, &final_blocks);
            assert_eq!(final_roots.height, 107);
            assert_eq!(final_roots.block_hash, final_blocks[106].header.hash());
            assert_eq!(final_roots.num_leaves, live_final.num_leaves());
            assert_eq!(final_roots.roots, live_final.roots());
        });
    }

    #[test]
    fn bridge_consumer_rebuilds_from_genesis_when_reorg_exceeds_undo_bound() {
        let network = crate::chainparams::Network::Regtest;
        let chain_disk = crate::storage::test_support::SimDisk::new();
        let chain_storage = crate::storage::test_support::SharedSimStorage::new(chain_disk);
        let mut chain = crate::chain::Chain::open_with_storage(
            network,
            Box::new(chain_storage.clone()),
            crate::fixtures::CLOCK,
        )
        .unwrap();

        let total_a = crate::utreexo::UNDO_HISTORY_MAX + 5;
        let mut prev = network.genesis();
        let mut blocks_a = Vec::with_capacity(total_a);
        for height in 1..=total_a {
            let cb = bridge_make_coinbase(
                height,
                height as u32,
                vec![crate::transaction::TxOut {
                    value: bridge_regtest_subsidy(height),
                    script_pubkey: vec![0x51],
                }],
            );
            let block = bridge_mine_block(prev, cb, Vec::new());
            prev = block.header;
            blocks_a.push(block);
        }
        bridge_connect_blocks(&mut chain, 1, &blocks_a);

        let (owner, handle) = crate::chain::ChainOwner::spawn_from_chain(chain);
        let bridge_disk = crate::storage::test_support::SimDisk::new();
        let bridge_storage = crate::storage::test_support::SharedSimStorage::new(bridge_disk);

        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .unwrap();
        let target_a = u32::try_from(total_a).unwrap();
        let total_b = total_a + 1;
        let target_b = u32::try_from(total_b).unwrap();
        runtime.block_on(async {
            let (mut runner, bridge_handle) = super::UtreexoBridgeRunner::open_with_options(
                handle.clone(),
                Box::new(bridge_storage.clone()),
                8192,
                crate::utreexo::GridForestConfig::DEFAULT,
                128,
                262_144,
                None,
            )
            .await
            .unwrap();
            let (outcome, _) = bridge_run_until(&mut runner, |event| {
                matches!(
                    event,
                    super::UtreexoBridgeEvent::Progress { height, caught_up: true, .. }
                        if *height == target_a
                )
            })
            .await;
            assert!(matches!(outcome, Err(e) if e.kind() == std::io::ErrorKind::Interrupted));

            let local = tokio::task::LocalSet::new();
            local
                .run_until(async {
                    let runner_handle = tokio::task::spawn_local(async move {
                        let _ = runner.run(|_| Ok(())).await;
                    });
                    let err_old = bridge_handle.roots_at(Some(1)).await.unwrap_err();
                    assert!(matches!(
                        err_old,
                        super::UtreexoBridgeQueryError::HeightOutsideUndoHistory {
                            requested: 1,
                            oldest: Some(6),
                            tip,
                        } if tip == target_a
                    ));
                    let ok_oldest = bridge_handle.roots_at(Some(6)).await.unwrap();
                    assert_eq!(ok_oldest.height, 6);
                    assert_eq!(ok_oldest.block_hash, blocks_a[5].header.hash());
                    runner_handle.abort();
                    let _ = runner_handle.await;
                })
                .await;
            drop(bridge_handle);
            drop(handle);
            owner.shutdown().await.unwrap();
        });

        let mut chain = crate::chain::Chain::open_with_storage(
            network,
            Box::new(chain_storage.clone()),
            crate::fixtures::CLOCK,
        )
        .unwrap();
        let mut fork_prev = network.genesis();
        let mut fork_blocks = Vec::with_capacity(total_b);
        for height in 1..=total_b {
            let cb = bridge_make_coinbase(
                height,
                50_000 + height as u32,
                vec![crate::transaction::TxOut {
                    value: bridge_regtest_subsidy(height),
                    script_pubkey: vec![0x51],
                }],
            );
            let block = bridge_mine_block(fork_prev, cb, Vec::new());
            fork_prev = block.header;
            fork_blocks.push(block);
        }
        let fork_headers: Vec<_> = fork_blocks.iter().map(|b| b.header).collect();
        let fork_clock = u64::from(fork_blocks.last().unwrap().header.time) + 1_000;
        let reorged = chain
            .extend_on_locator(
                crate::fixtures::headers_batch(&fork_headers),
                fork_clock,
                crate::pow::Work::ZERO,
            )
            .transpose()
            .unwrap()
            .unwrap();
        assert!(matches!(
            reorged,
            crate::chain::Extended::Reorged { fork_height: 0, .. }
        ));
        let checked: Vec<_> = fork_blocks
            .iter()
            .enumerate()
            .map(|(offset, block)| bridge_checked_block(&chain, 1 + offset, block))
            .collect();
        let (first, rest) = checked.split_first().unwrap();
        let rest_refs: Vec<_> = rest.iter().collect();
        chain.connect_blocks(first, &rest_refs).unwrap();
        chain.flush().unwrap();

        let final_blocks = fork_blocks;

        let (owner2, handle2) = crate::chain::ChainOwner::spawn_from_chain(chain);
        runtime.block_on(async {
            let (mut runner2, bridge_handle2) = super::UtreexoBridgeRunner::open_with_options(
                handle2.clone(),
                Box::new(bridge_storage.clone()),
                8192,
                crate::utreexo::GridForestConfig::DEFAULT,
                128,
                262_144,
                None,
            )
            .await
            .unwrap();
            let (outcome, events) = bridge_run_until(&mut runner2, |event| {
                matches!(
                    event,
                    super::UtreexoBridgeEvent::Progress { height, caught_up: true, .. }
                        if *height == target_b
                )
            })
            .await;
            assert!(matches!(outcome, Err(e) if e.kind() == std::io::ErrorKind::Interrupted));
            assert!(events.iter().any(|event| matches!(
                event,
                super::UtreexoBridgeEvent::Rebuild {
                    height,
                    undo_bound,
                    reason: "reorg_deeper_than_undo",
                } if *height == target_a && *undo_bound == crate::utreexo::UNDO_HISTORY_MAX
            )));

            let (live_b, _) = bridge_replay_live_forest(&chain_storage, &final_blocks);
            let final_roots = bridge_handle2.roots_at(None).await.unwrap();
            assert_eq!(final_roots.height, target_b);
            assert_eq!(
                final_roots.block_hash,
                final_blocks[total_b - 1].header.hash()
            );
            assert_eq!(final_roots.num_leaves, live_b.num_leaves());
            assert_eq!(final_roots.roots, live_b.roots());
            runner2.drain().await.unwrap();
            drop(runner2);
            drop(bridge_handle2);
            drop(handle2);
            owner2.shutdown().await.unwrap();
        });
    }

    #[test]
    fn bridge_consumer_checkpoint_mismatch_stops_consumer_but_keeps_node_running() {
        let network = crate::chainparams::Network::Regtest;
        let chain_disk = crate::storage::test_support::SimDisk::new();
        let chain_storage = crate::storage::test_support::SharedSimStorage::new(chain_disk);
        let mut chain = crate::chain::Chain::open_with_storage(
            network,
            Box::new(chain_storage.clone()),
            crate::fixtures::CLOCK,
        )
        .unwrap();

        let mut prev = network.genesis();
        let mut blocks = Vec::new();
        for height in 1..=5 {
            let cb = bridge_make_coinbase(
                height,
                height as u32,
                vec![crate::transaction::TxOut {
                    value: 5_000_000_000,
                    script_pubkey: vec![0x51],
                }],
            );
            let block = bridge_mine_block(prev, cb, Vec::new());
            prev = block.header;
            blocks.push(block);
        }
        bridge_connect_blocks(&mut chain, 1, &blocks);
        let (_, history) = bridge_replay_live_forest(&chain_storage, &blocks);

        let (owner, handle) = crate::chain::ChainOwner::spawn_from_chain(chain);
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .unwrap();

        runtime.block_on(async {
            let good_cp = super::UtreexoCheckpoint {
                height: 3,
                block_hash: history[2].1,
                num_leaves: history[2].2,
                roots: history[2].3.clone(),
            };
            let good_storage = crate::storage::test_support::SharedSimStorage::new(
                crate::storage::test_support::SimDisk::new(),
            );
            let (mut good_runner, good_handle) = super::UtreexoBridgeRunner::open_with_options(
                handle.clone(),
                Box::new(good_storage),
                2048,
                crate::utreexo::GridForestConfig::DEFAULT,
                64,
                262_144,
                Some(good_cp),
            )
            .await
            .unwrap();
            let (_, good_events) = bridge_run_until(&mut good_runner, |event| {
                matches!(
                    event,
                    super::UtreexoBridgeEvent::Progress {
                        height: 5,
                        caught_up: true,
                        ..
                    }
                )
            })
            .await;
            assert!(good_events.iter().any(|event| matches!(
                event,
                super::UtreexoBridgeEvent::Checkpoint {
                    height: 3,
                    matched: true,
                    ..
                }
            )));
            assert_eq!(good_handle.snapshot().height, 5);
            good_runner.drain().await.unwrap();
            drop(good_runner);
            drop(good_handle);

            let bad_cp = super::UtreexoCheckpoint {
                height: 3,
                block_hash: history[2].1,
                num_leaves: history[2].2 + 1,
                roots: history[2].3.clone(),
            };
            let bad_storage = crate::storage::test_support::SharedSimStorage::new(
                crate::storage::test_support::SimDisk::new(),
            );
            let (mut bad_runner, bad_handle) = super::UtreexoBridgeRunner::open_with_options(
                handle.clone(),
                Box::new(bad_storage),
                2048,
                crate::utreexo::GridForestConfig::DEFAULT,
                64,
                262_144,
                Some(bad_cp),
            )
            .await
            .unwrap();
            let mut bad_events = Vec::new();
            let stop = tokio::time::timeout(
                std::time::Duration::from_secs(10),
                bad_runner.run(|event| {
                    bad_events.push(event);
                    Ok(())
                }),
            )
            .await
            .expect("mismatch must stop runner promptly")
            .unwrap();
            assert_eq!(stop, super::UtreexoBridgeStop::Stopped);
            assert!(bad_events.iter().any(|event| matches!(
                event,
                super::UtreexoBridgeEvent::Checkpoint {
                    height: 3,
                    matched: false,
                    ..
                }
            )));
            assert!(bad_events.iter().any(|event| matches!(
                event,
                super::UtreexoBridgeEvent::Stopped { height: 3, .. }
            )));
            assert!(matches!(
                bad_handle.roots_at(None).await,
                Err(super::UtreexoBridgeQueryError::Stopped(reason))
                    if reason.contains("mismatch")
            ));
            assert_eq!(bad_handle.snapshot().blocks_per_sec, 0.0);

            assert_eq!(handle.snapshot().block_count(), 5);
            let block6_cb = bridge_make_coinbase(
                6,
                6,
                vec![crate::transaction::TxOut {
                    value: 5_000_000_000,
                    script_pubkey: vec![0x51],
                }],
            );
            let block6 = bridge_mine_block(blocks[4].header, block6_cb, Vec::new());
            let mut raw_block6 = Vec::new();
            use crate::serialize::Encode;
            block6.encode(&mut raw_block6);
            handle
                .submit_block(raw_block6, crate::fixtures::CLOCK)
                .await
                .unwrap()
                .unwrap();
            assert_eq!(handle.snapshot().block_count(), 6);
            drop(bad_runner);
            drop(bad_handle);
            drop(handle);
            owner.shutdown().await.unwrap();
        });
    }

    #[test]
    fn bridge_consumer_waits_for_blocks_from_genesis_under_assumeutxo() {
        let network = crate::chainparams::Network::Regtest;
        let dir = std::env::temp_dir().join(format!(
            "elo-utreexo-au-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let snap_path = dir.join("snap.dat");

        let chain_a_storage = crate::storage::test_support::SharedSimStorage::new(
            crate::storage::test_support::SimDisk::new(),
        );
        let mut chain_a = crate::chain::Chain::open_with_storage(
            network,
            Box::new(chain_a_storage),
            crate::fixtures::CLOCK,
        )
        .unwrap();
        let mut prev = network.genesis();
        let mut blocks = Vec::new();
        for height in 1..=10 {
            let cb = bridge_make_coinbase(
                height,
                height as u32,
                vec![crate::transaction::TxOut {
                    value: 5_000_000_000,
                    script_pubkey: vec![0x51; 32],
                }],
            );
            let block = bridge_mine_block(prev, cb, Vec::new());
            prev = block.header;
            blocks.push(block);
        }
        bridge_connect_blocks(&mut chain_a, 1, &blocks);
        let (owner_a, handle_a) = crate::chain::ChainOwner::spawn_from_chain(chain_a);

        let chain_b_storage = crate::storage::test_support::SharedSimStorage::new(
            crate::storage::test_support::SimDisk::new(),
        );
        let mut chain_b = crate::chain::Chain::open_with_storage(
            network,
            Box::new(chain_b_storage),
            crate::fixtures::CLOCK,
        )
        .unwrap();
        let headers: Vec<_> = blocks.iter().map(|b| b.header).collect();
        chain_b
            .extend(
                crate::fixtures::headers_batch(&headers),
                crate::fixtures::CLOCK,
            )
            .unwrap();
        let (owner_b, handle_b) = crate::chain::ChainOwner::spawn_from_chain(chain_b);

        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .unwrap();
        runtime.block_on(async {
            handle_a
                .dump_tx_out_set(snap_path.clone())
                .await
                .unwrap()
                .unwrap();
            drop(handle_a);
            owner_a.shutdown().await.unwrap();

            handle_b
                .load_tx_out_set(snap_path.clone())
                .await
                .unwrap()
                .unwrap();
            assert_eq!(handle_b.snapshot().block_count(), 10);

            let bridge_storage = crate::storage::test_support::SharedSimStorage::new(
                crate::storage::test_support::SimDisk::new(),
            );
            let (mut runner, bridge_handle) = super::UtreexoBridgeRunner::open_with_options(
                handle_b.clone(),
                Box::new(bridge_storage),
                2048,
                crate::utreexo::GridForestConfig::DEFAULT,
                64,
                262_144,
                None,
            )
            .await
            .unwrap();

            let mut events = Vec::new();
            let timed_out = tokio::time::timeout(
                std::time::Duration::from_millis(150),
                runner.run(|event| {
                    events.push(event);
                    Ok(())
                }),
            )
            .await;
            assert!(timed_out.is_err());
            assert!(events.is_empty(), "unexpected events: {events:?}");
            let snap = bridge_handle.snapshot();
            assert_eq!(snap.height, 0);
            assert_eq!(snap.num_leaves, 0);
            assert!(snap.roots.is_empty());
            assert_eq!(snap.status, super::UtreexoBridgeStatus::Running);
            runner.drain().await.unwrap();
            drop(runner);
            drop(bridge_handle);
            drop(handle_b);
            owner_b.shutdown().await.unwrap();
        });
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn bridge_consumer_refuses_in_memory_storage_at_startup() {
        let (owner, handle) = crate::chain::ChainOwner::spawn_with_config(
            crate::chainparams::Network::Regtest,
            crate::mempool::DEFAULT_MEMPOOL_BYTES,
            crate::script_pool::ScriptPool::single_thread(),
        )
        .unwrap();
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .unwrap();
        runtime.block_on(async {
            let storage = crate::storage::test_support::SharedSimStorage::new(
                crate::storage::test_support::SimDisk::new(),
            );
            let err = super::UtreexoBridgeRunner::open_with_options(
                handle,
                Box::new(storage),
                2048,
                crate::utreexo::GridForestConfig::DEFAULT,
                64,
                262_144,
                None,
            )
            .await
            .err()
            .unwrap();
            assert_eq!(err.kind(), &super::UtreexoBridgeErrorKind::NoStore);
            owner.shutdown().await.unwrap();
        });
    }

    #[test]
    fn bridge_open_refusal_does_not_create_grid_file_and_classifies_storage_errors() {
        let io_err = crate::storage::StorageError::from_io(
            crate::storage::FileId::UtreexoGrid,
            crate::storage::Operation::Write,
            &std::io::Error::from(std::io::ErrorKind::StorageFull),
        );
        assert!(super::UtreexoBridgeError::from(io_err).is_storage());
        assert!(super::UtreexoBridgeError::from(crate::grid::GridError::Io(io_err)).is_storage());
        assert!(
            super::UtreexoBridgeError::from(crate::utreexo::GridForestError::Grid(
                crate::grid::GridError::Io(io_err)
            ))
            .is_storage()
        );
        assert!(
            super::UtreexoBridgeError::from(crate::utreexo::GridForestError::Write(
                crate::grid::GridWriteError::Io(io_err)
            ))
            .is_storage()
        );
        assert!(
            super::UtreexoBridgeError::from(crate::utreexo::GridForestError::Checkpoint(
                crate::grid::GridCheckpointError::Io(io_err)
            ))
            .is_storage()
        );
        assert!(
            !super::UtreexoBridgeError::from(crate::grid::GridError::Corrupt(
                crate::grid::GridCorruptReason::Superblock
            ))
            .is_storage()
        );
        assert!(
            !super::UtreexoBridgeError::new(super::UtreexoBridgeErrorKind::NoStore).is_storage()
        );
        assert!(
            !super::UtreexoBridgeError::new(super::UtreexoBridgeErrorKind::AlreadyRunning)
                .is_storage()
        );

        let dir = std::env::temp_dir().join(format!(
            "elo-utreexo-open-refuse-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let grid_path = dir.join(crate::storage::FileId::UtreexoGrid.name());

        let (owner, handle) = crate::chain::ChainOwner::spawn_with_config(
            crate::chainparams::Network::Regtest,
            crate::mempool::DEFAULT_MEMPOOL_BYTES,
            crate::script_pool::ScriptPool::single_thread(),
        )
        .unwrap();
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .unwrap();
        runtime.block_on(async {
            let err = super::UtreexoBridgeRunner::open(handle.clone(), dir.clone(), 0)
                .await
                .err()
                .unwrap();
            assert_eq!(err.kind(), &super::UtreexoBridgeErrorKind::NoStore);
            assert!(!grid_path.exists());

            let held_guard = handle.utreexo_bridge.clone().try_lock_owned().unwrap();
            let busy_err = super::UtreexoBridgeRunner::open(handle, dir.clone(), 0)
                .await
                .err()
                .unwrap();
            assert_eq!(
                busy_err.kind(),
                &super::UtreexoBridgeErrorKind::AlreadyRunning
            );
            assert!(!grid_path.exists());
            drop(held_guard);
            owner.shutdown().await.unwrap();
        });
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn bridge_drain_cancels_pending_plan_without_executing_batch() {
        let network = crate::chainparams::Network::Regtest;
        let chain_storage = crate::storage::test_support::SharedSimStorage::new(
            crate::storage::test_support::SimDisk::new(),
        );
        let mut chain = crate::chain::Chain::open_with_storage(
            network,
            Box::new(chain_storage),
            crate::fixtures::CLOCK,
        )
        .unwrap();
        let cb = bridge_make_coinbase(
            1,
            1,
            vec![crate::transaction::TxOut {
                value: 5_000_000_000,
                script_pubkey: vec![0x51],
            }],
        );
        let block = bridge_mine_block(network.genesis(), cb, Vec::new());
        bridge_connect_blocks(&mut chain, 1, &[block]);
        let (owner, handle) = crate::chain::ChainOwner::spawn_from_chain(chain);

        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .unwrap();
        runtime.block_on(async {
            let bridge_storage = crate::storage::test_support::SharedSimStorage::new(
                crate::storage::test_support::SimDisk::new(),
            );
            let (mut runner, bridge_handle) = super::UtreexoBridgeRunner::open_with_options(
                handle.clone(),
                Box::new(bridge_storage),
                2048,
                crate::utreexo::GridForestConfig::DEFAULT,
                64,
                262_144,
                None,
            )
            .await
            .unwrap();

            let reply = handle
                .start_plan_utreexo_bridge_batch(super::BridgePlanRequest {
                    tip: None,
                    header_hashes_len: 1,
                    batch_max: super::BRIDGE_READ_BATCH_BLOCKS_MAX,
                })
                .await
                .unwrap();
            let super::BridgeRunnerState::Idle(resources) =
                std::mem::replace(&mut runner.state, super::BridgeRunnerState::Stopped)
            else {
                panic!("expected idle runner");
            };
            runner.state = super::BridgeRunnerState::Planning { resources, reply };

            runner.drain().await.unwrap();
            assert_eq!(bridge_handle.snapshot().height, 0);
            assert!(matches!(runner.state, super::BridgeRunnerState::Idle(_)));
            drop(runner);
            drop(bridge_handle);
            drop(handle);
            owner.shutdown().await.unwrap();
        });
    }

    struct MapActiveChain(std::collections::HashMap<bitcoin_hashes::sha256d::Hash, u32>);

    impl super::ActiveChainHeight for MapActiveChain {
        fn active_height_of(&self, block_hash: &bitcoin_hashes::sha256d::Hash) -> Option<u32> {
            self.0.get(block_hash).copied()
        }
    }

    fn compute_reference_block_proofs(
        network: crate::chainparams::Network,
        blocks: &[crate::block::Block],
    ) -> Vec<(
        crate::utreexo::Stump,
        Vec<crate::utreexo::Hash>,
        Vec<u8>,
        bitcoin_hashes::sha256d::Hash,
    )> {
        let mut utxo = crate::utxo::UtxoSet::new(network);
        let mut live = crate::utreexo_forest::LiveForest::new();
        let mut leaf_by_outpoint: std::collections::HashMap<
            crate::transaction::NonNullOutPoint,
            crate::utreexo::Hash,
        > = std::collections::HashMap::new();
        let mut prev_mtp = network.genesis().time;
        let mut out = Vec::with_capacity(blocks.len());
        for (idx, block) in blocks.iter().enumerate() {
            let height = idx + 1;
            let block_hash = block.header.hash();
            let position = crate::chain::BlockPosition::new(
                network,
                std::num::NonZeroUsize::new(height).unwrap(),
                block_hash,
                prev_mtp,
            );
            let checked = crate::block::PositionedBlock::new(block.clone(), position.position())
                .unwrap()
                .check()
                .unwrap();
            let checked_block =
                crate::block::CheckedBlock::from_checked(position, checked).unwrap();
            utxo.connect_block(&checked_block, |_| prev_mtp).unwrap();
            let raw_undo = utxo.encode_tip_undo();
            prev_mtp = block.header.time;

            let txs = block.transactions.as_ref().unwrap();
            let mut created_set = std::collections::HashSet::new();
            let mut created_order = Vec::new();
            let mut ext_spent_hashes = Vec::new();
            for (tx_idx, tx) in txs.iter().enumerate() {
                if tx_idx > 0 {
                    for tx_in in tx.inputs() {
                        let op = crate::transaction::NonNullOutPoint::new(tx_in.previous_output)
                            .unwrap();
                        if !created_set.remove(&op) {
                            let hash = *leaf_by_outpoint.get(&op).unwrap();
                            ext_spent_hashes.push(hash);
                        }
                    }
                }
                let txid = tx.txid();
                for (vout, out_entry) in tx.outputs().iter().enumerate() {
                    if crate::transaction::is_spendable_script(&out_entry.script_pubkey) {
                        let op =
                            crate::transaction::NonNullOutPoint::from_txid_vout(txid, vout as u32);
                        created_set.insert(op);
                        created_order.push((
                            op,
                            tx_idx == 0,
                            out_entry.value,
                            out_entry.script_pubkey.clone(),
                        ));
                    }
                }
            }
            let pre_stump = live.stump();
            let expected_proof = live.add_block(block, &raw_undo).unwrap();
            assert_eq!(expected_proof.verify(&pre_stump, &ext_spent_hashes), Ok(()));
            let height_nz = std::num::NonZeroU32::new(u32::try_from(height).unwrap()).unwrap();
            for (op, is_coinbase, amount, script_pubkey) in created_order {
                if !created_set.contains(&op) {
                    continue;
                }
                let leaf_hash = crate::utreexo_forest::utreexo_leaf_hash(
                    block_hash,
                    op,
                    height_nz,
                    is_coinbase,
                    crate::transaction::Amount::from_satoshis(amount).unwrap(),
                    &script_pubkey,
                );
                leaf_by_outpoint.insert(op, leaf_hash);
            }
            out.push((pre_stump, ext_spent_hashes, raw_undo, block_hash));
        }
        out
    }

    #[test]
    fn proof_meta_sector_and_manifest_reject_corrupt_and_illegal_states() {
        let mut rows = Vec::with_capacity(super::PROOF_METAS_PER_SECTOR);
        for i in 0..super::PROOF_METAS_PER_SECTOR {
            rows.push(super::ProofMeta {
                segment: 0,
                sector: u32::try_from(i).unwrap(),
                byte_len: super::PROOF_RAW_SIZE_MIN,
                block_hash: [u8::try_from(i + 1).unwrap(); 32],
                digest: [u8::try_from(i + 101).unwrap(); 32],
            });
        }
        let (sector, digest) = super::encode_proof_meta_sector(0, [0u8; 32], &rows);
        let decoded = super::decode_proof_meta_sector(0, &sector).unwrap();
        assert_eq!(decoded.digest, digest);
        assert_eq!(decoded.prev_digest, [0u8; 32]);
        assert_eq!(decoded.rows.as_slice(), rows.as_slice());

        assert!(super::decode_proof_meta_sector(1, &sector).is_none());

        let mut bad_bit = sector;
        bad_bit.as_bytes_mut()[100] ^= 1;
        assert!(super::decode_proof_meta_sector(0, &bad_bit).is_none());

        let mut bad_prev = sector;
        bad_prev.as_bytes_mut()[32] = 1;
        let body_end = crate::storage::SECTOR_SIZE - super::PROOF_META_DIGEST_SIZE;
        let re_digest = crate::storage::sha256_bytes(&bad_prev.as_bytes()[..body_end]);
        bad_prev.as_bytes_mut()[body_end..].copy_from_slice(&re_digest);
        assert!(super::decode_proof_meta_sector(0, &bad_prev).is_none());

        let tip_hash = [0x42u8; 32];
        let meta = super::ProofMeta {
            segment: 0,
            sector: 0,
            byte_len: super::PROOF_RAW_SIZE_MIN,
            block_hash: tip_hash,
            digest: [0x11u8; 32],
        };
        let state = super::ProofManifestState {
            proofs_from: 0,
            cursor: Some(super::NonEmptyProofCursor {
                proof_count: std::num::NonZeroU32::MIN,
                active_segment: 0,
                active_sectors: std::num::NonZeroU32::MIN,
                total_segment_bytes: std::num::NonZeroU64::new(crate::storage::SECTOR_SIZE as u64)
                    .unwrap(),
                last_meta_digest: [0u8; 32],
                meta_tail: vec![meta],
            }),
        };
        let tip = Some(crate::utreexo::ForestTip {
            height: 1,
            block_hash: tip_hash,
        });
        assert!(state.matches_tip(tip));
        let mut encoded = Vec::new();
        state.encode_into(&mut encoded);
        let mut input = encoded.as_slice();
        assert_eq!(
            super::ProofManifestState::decode(&mut input, tip),
            Some(state)
        );
        assert!(input.is_empty());

        let wrong_height_tip = Some(crate::utreexo::ForestTip {
            height: 2,
            block_hash: tip_hash,
        });
        let mut input2 = encoded.as_slice();
        assert!(super::ProofManifestState::decode(&mut input2, wrong_height_tip).is_none());

        let wrong_hash_tip = Some(crate::utreexo::ForestTip {
            height: 1,
            block_hash: [0x99u8; 32],
        });
        let mut input3 = encoded.as_slice();
        assert!(super::ProofManifestState::decode(&mut input3, wrong_hash_tip).is_none());

        let mut bad_reserved = encoded.clone();
        bad_reserved[57] = 1;
        let mut input4 = bad_reserved.as_slice();
        assert!(super::ProofManifestState::decode(&mut input4, tip).is_none());

        let mut bad_start_rows = rows.clone();
        for (i, row) in bad_start_rows.iter_mut().enumerate() {
            row.sector = u32::try_from(i + 1).unwrap();
        }
        let (bad_start_sector, _) = super::encode_proof_meta_sector(0, [0u8; 32], &bad_start_rows);
        assert!(super::decode_proof_meta_sector(0, &bad_start_sector).is_none());

        let mut bad_seg_rows = rows.clone();
        for (i, row) in bad_seg_rows.iter_mut().enumerate() {
            row.segment = 100;
            row.sector = u32::try_from(i).unwrap();
        }
        let (bad_seg_sector, _) = super::encode_proof_meta_sector(1, [0xaa; 32], &bad_seg_rows);
        assert!(super::decode_proof_meta_sector(1, &bad_seg_sector).is_none());

        let mut bad_first_tail = super::NonEmptyProofCursor {
            proof_count: std::num::NonZeroU32::MIN,
            active_segment: 0,
            active_sectors: std::num::NonZeroU32::new(2).unwrap(),
            total_segment_bytes: std::num::NonZeroU64::new(2 * crate::storage::SECTOR_SIZE as u64)
                .unwrap(),
            last_meta_digest: [0u8; 32],
            meta_tail: vec![super::ProofMeta {
                segment: 0,
                sector: 1,
                byte_len: super::PROOF_RAW_SIZE_MIN,
                block_hash: tip_hash,
                digest: [0x11u8; 32],
            }],
        };
        assert!(!bad_first_tail.validate_invariants());
        bad_first_tail.meta_tail[0].sector = 0;
        bad_first_tail.active_sectors = std::num::NonZeroU32::MIN;
        bad_first_tail.total_segment_bytes =
            std::num::NonZeroU64::new(crate::storage::SECTOR_SIZE as u64).unwrap();
        assert!(bad_first_tail.validate_invariants());

        let too_many_segments = super::NonEmptyProofCursor {
            proof_count: std::num::NonZeroU32::new(50).unwrap(),
            active_segment: 50,
            active_sectors: std::num::NonZeroU32::MIN,
            total_segment_bytes: std::num::NonZeroU64::new(51 * crate::storage::SECTOR_SIZE as u64)
                .unwrap(),
            last_meta_digest: [0x22u8; 32],
            meta_tail: Vec::new(),
        };
        assert!(!too_many_segments.validate_invariants());

        let undercounted_bytes = super::NonEmptyProofCursor {
            proof_count: std::num::NonZeroU32::new(50).unwrap(),
            active_segment: 5,
            active_sectors: std::num::NonZeroU32::new(2).unwrap(),
            total_segment_bytes: std::num::NonZeroU64::new(6 * crate::storage::SECTOR_SIZE as u64)
                .unwrap(),
            last_meta_digest: [0x22u8; 32],
            meta_tail: Vec::new(),
        };
        assert!(!undercounted_bytes.validate_invariants());

        let valid_multi_segment = super::NonEmptyProofCursor {
            proof_count: std::num::NonZeroU32::new(50).unwrap(),
            active_segment: 5,
            active_sectors: std::num::NonZeroU32::new(2).unwrap(),
            total_segment_bytes: std::num::NonZeroU64::new(7 * crate::storage::SECTOR_SIZE as u64)
                .unwrap(),
            last_meta_digest: [0x22u8; 32],
            meta_tail: Vec::new(),
        };
        assert!(valid_multi_segment.validate_invariants());

        let sync_dir = std::env::temp_dir().join(format!(
            "elo-uproof-sync-missing-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&sync_dir).unwrap();
        let mut posix = crate::storage::PosixUtreexoStorage::open(&sync_dir).unwrap();
        let sync_err = crate::storage::Storage::sync(
            &mut posix,
            crate::storage::FileId::UtreexoProofSegment(0),
        )
        .unwrap_err();
        assert_eq!(sync_err.kind(), std::io::ErrorKind::NotFound);
        let _ = std::fs::remove_dir_all(&sync_dir);
    }

    #[test]
    fn mainnet_block_978274_proof_stored_and_read_back_byte_for_byte() {
        let (proof, stump, leaf_hashes) = block_978274_fixture();
        let expected_bytes = proof.to_bytes();
        assert_eq!(expected_bytes.len(), BLOCK_978274_UPROOF_PAYLOAD_LEN);
        assert_eq!(
            super::BlockProof::from_bytes(&expected_bytes),
            Ok(proof.clone())
        );

        let mut trailing = expected_bytes.clone();
        trailing.push(0);
        assert_eq!(
            super::BlockProof::from_bytes(&trailing),
            Err(super::BlockProofDecodeError::Protocol(
                crate::protocol::UtreexoProofError::TrailingBytes(1)
            ))
        );

        let sim = crate::storage::test_support::SharedSimStorage::new(
            crate::storage::test_support::SimDisk::new(),
        );
        let mut store = super::UtreexoBridgeStore::open(
            sim.clone(),
            256,
            crate::utreexo::GridForestConfig::DEFAULT,
            0,
            crate::storage::DEFAULT_SEGMENT_SECTORS_MAX,
        )
        .unwrap();
        store.store_synthetic_block_proof(1, &proof).unwrap();
        let disk_after = sim.disk().reboot();
        drop(store);

        let reopened_sim = crate::storage::test_support::SharedSimStorage::new(disk_after);
        let reopened = super::UtreexoBridgeStore::open(
            reopened_sim.clone(),
            256,
            crate::utreexo::GridForestConfig::DEFAULT,
            0,
            crate::storage::DEFAULT_SEGMENT_SECTORS_MAX,
        )
        .unwrap();
        let reader = reopened.proof_reader().unwrap();
        let raw_read = reader
            .read_raw_proof_at_height(1, proof.block_hash())
            .unwrap()
            .unwrap();
        assert_eq!(raw_read.len(), BLOCK_978274_UPROOF_PAYLOAD_LEN);
        assert_eq!(raw_read, expected_bytes);

        let mut active_map = std::collections::HashMap::new();
        active_map.insert(proof.block_hash(), 1u32);
        let lookup = super::SegmentProofLookup::new(reader, MapActiveChain(active_map));
        let loaded = super::ProofLookup::lookup_proof(&lookup, &proof.block_hash())
            .unwrap()
            .unwrap();
        assert_eq!(*loaded, proof);
        assert_eq!(loaded.verify(&stump, &leaf_hashes), Ok(()));

        reopened_sim
            .disk()
            .corrupt_bit(crate::storage::FileId::UtreexoProofSegment(0), 1234, 3);
        let fresh_reader = super::UtreexoBridgeStore::open(
            reopened_sim,
            256,
            crate::utreexo::GridForestConfig::DEFAULT,
            0,
            crate::storage::DEFAULT_SEGMENT_SECTORS_MAX,
        )
        .unwrap()
        .proof_reader()
        .unwrap();
        let err = fresh_reader
            .read_proof_at_height(1, proof.block_hash())
            .unwrap_err();
        assert_eq!(
            err.corrupt_reason(),
            Some(super::ProofCorruptReason::PayloadDigest)
        );

        let dir = std::env::temp_dir().join(format!(
            "elo-uproof-978274-posix-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        {
            let posix = crate::storage::PosixUtreexoStorage::open(&dir).unwrap();
            let mut posix_store = super::UtreexoBridgeStore::open(
                posix,
                256,
                crate::utreexo::GridForestConfig::DEFAULT,
                0,
                crate::storage::DEFAULT_SEGMENT_SECTORS_MAX,
            )
            .unwrap();
            posix_store.store_synthetic_block_proof(1, &proof).unwrap();
        }
        {
            let posix = crate::storage::PosixUtreexoStorage::open(&dir).unwrap();
            let posix_store = super::UtreexoBridgeStore::open(
                posix,
                256,
                crate::utreexo::GridForestConfig::DEFAULT,
                0,
                crate::storage::DEFAULT_SEGMENT_SECTORS_MAX,
            )
            .unwrap();
            let posix_reader = posix_store.proof_reader().unwrap();
            let posix_raw = posix_reader
                .read_raw_proof_at_height(1, proof.block_hash())
                .unwrap()
                .unwrap();
            assert_eq!(posix_raw, expected_bytes);
            let posix_loaded = posix_reader
                .read_proof_at_height(1, proof.block_hash())
                .unwrap()
                .unwrap();
            assert_eq!(*posix_loaded, proof);
            assert_eq!(posix_loaded.verify(&stump, &leaf_hashes), Ok(()));
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn regtest_chain_with_reorgs_verifies_every_stored_proof_and_bounds_cache() {
        let network = crate::chainparams::Network::Regtest;
        let chain_storage = crate::storage::test_support::SharedSimStorage::new(
            crate::storage::test_support::SimDisk::new(),
        );
        let mut chain = crate::chain::Chain::open_with_storage(
            network,
            Box::new(chain_storage),
            crate::fixtures::CLOCK,
        )
        .unwrap();

        let mut prev = network.genesis();
        let mut blocks_a: Vec<crate::block::Block> = Vec::new();
        for height in 1..=108 {
            let cb = bridge_make_coinbase(
                height,
                height as u32,
                vec![crate::transaction::TxOut {
                    value: 5_000_000_000,
                    script_pubkey: vec![0x51],
                }],
            );
            let mut rest = Vec::new();
            if height >= 102 {
                let spend_block = &blocks_a[height - 102];
                let spend_cb = &spend_block.transactions.as_ref().unwrap().first;
                let tx_a = crate::transaction::Transaction::new(
                    2,
                    vec![crate::transaction::TxIn {
                        previous_output: crate::transaction::OutPoint {
                            txid: spend_cb.txid(),
                            vout: 0,
                        },
                        script_sig: Vec::new(),
                        sequence: u32::MAX,
                        witness: crate::transaction::Witness::default(),
                    }],
                    vec![
                        crate::transaction::TxOut {
                            value: 3_000_000_000,
                            script_pubkey: vec![0x51],
                        },
                        crate::transaction::TxOut {
                            value: 1_999_999_000,
                            script_pubkey: vec![0x51],
                        },
                    ],
                    0,
                )
                .unwrap();
                let tx_b = crate::transaction::Transaction::new(
                    2,
                    vec![crate::transaction::TxIn {
                        previous_output: crate::transaction::OutPoint {
                            txid: tx_a.txid(),
                            vout: 0,
                        },
                        script_sig: Vec::new(),
                        sequence: u32::MAX,
                        witness: crate::transaction::Witness::default(),
                    }],
                    vec![crate::transaction::TxOut {
                        value: 2_999_998_000,
                        script_pubkey: vec![0x51],
                    }],
                    0,
                )
                .unwrap();
                rest.push(tx_a);
                rest.push(tx_b);
            }
            let block = bridge_mine_block(prev, cb, rest);
            prev = block.header;
            blocks_a.push(block);
        }

        let mut blocks_b = blocks_a[..100].to_vec();
        let mut prev_b = blocks_b[99].header;
        for height in 101..=110 {
            let cb = bridge_make_coinbase(
                height,
                (height as u32) + 9_000,
                vec![crate::transaction::TxOut {
                    value: 5_000_000_000,
                    script_pubkey: vec![0x51],
                }],
            );
            let mut rest = Vec::new();
            if height >= 103 {
                let spend_block = &blocks_b[height - 103];
                let spend_cb = &spend_block.transactions.as_ref().unwrap().first;
                let tx = crate::transaction::Transaction::new(
                    2,
                    vec![crate::transaction::TxIn {
                        previous_output: crate::transaction::OutPoint {
                            txid: spend_cb.txid(),
                            vout: 0,
                        },
                        script_sig: Vec::new(),
                        sequence: u32::MAX,
                        witness: crate::transaction::Witness::default(),
                    }],
                    vec![crate::transaction::TxOut {
                        value: 4_999_999_000,
                        script_pubkey: vec![0x51],
                    }],
                    0,
                )
                .unwrap();
                rest.push(tx);
            }
            let block = bridge_mine_block(prev_b, cb, rest);
            prev_b = block.header;
            blocks_b.push(block);
        }

        let ref_a = compute_reference_block_proofs(network, &blocks_a);
        let ref_b = compute_reference_block_proofs(network, &blocks_b);

        bridge_connect_blocks(&mut chain, 1, &blocks_a);
        let (owner, handle) = crate::chain::ChainOwner::spawn_from_chain(chain);
        let bridge_storage = crate::storage::test_support::SharedSimStorage::new(
            crate::storage::test_support::SimDisk::new(),
        );

        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .unwrap();
        runtime.block_on(async {
            let (mut runner, bridge_handle) = super::UtreexoBridgeRunner::open_with_proof_options(
                handle.clone(),
                Box::new(bridge_storage.clone()),
                4096,
                crate::utreexo::GridForestConfig::DEFAULT,
                32,
                262_144,
                None,
                0,
                16,
            )
            .await
            .unwrap();

            let (outcome, _) = bridge_run_until(&mut runner, |event| {
                matches!(
                    event,
                    super::UtreexoBridgeEvent::Progress {
                        height: 108,
                        caught_up: true,
                        ..
                    }
                )
            })
            .await;
            assert!(matches!(outcome, Err(e) if e.kind() == std::io::ErrorKind::Interrupted));

            let snap_a = bridge_handle.snapshot();
            assert_eq!(snap_a.height, 108);
            let stats_a = snap_a.proofs.unwrap();
            assert_eq!(stats_a.first_height.get(), 1);
            assert_eq!(stats_a.tip_height.get(), 108);
            assert!(stats_a.bytes_stored.get() > 0);
            assert!(
                bridge_storage
                    .disk()
                    .segment_ids(crate::storage::SegmentKind::UtreexoProof)
                    .len()
                    >= 2
            );

            let reader = bridge_handle.proof_reader().unwrap();
            let mut active_a = std::collections::HashMap::new();
            for (idx, (_, _, _, hash)) in ref_a.iter().enumerate() {
                active_a.insert(*hash, u32::try_from(idx + 1).unwrap());
            }
            let lookup_a = super::SegmentProofLookup::new(reader.clone(), MapActiveChain(active_a));
            assert_eq!(
                super::ProofLookup::lookup_proof(&lookup_a, &network.genesis().hash()).unwrap(),
                None
            );
            assert_eq!(
                bridge_handle
                    .lookup_proof(&network.genesis().hash())
                    .await
                    .unwrap(),
                None
            );
            for (idx, (pre_stump, spent_hashes, _, hash)) in ref_a.iter().enumerate() {
                let proof = super::ProofLookup::lookup_proof(&lookup_a, hash)
                    .unwrap()
                    .unwrap();
                assert_eq!(proof.block_hash(), *hash);
                assert_eq!(proof.verify(pre_stump, spent_hashes), Ok(()));
                if idx + 1 >= 102 {
                    assert!(!proof.targets().is_empty());
                    let async_proof = bridge_handle.lookup_proof(hash).await.unwrap().unwrap();
                    assert_eq!(*async_proof, *proof);
                }
                assert!(reader.cached_entries() <= super::PROOF_CACHE_ENTRIES_MAX);
                assert!(reader.cached_bytes() <= super::PROOF_CACHE_BYTES_MAX);
            }

            bridge_submit_blocks(&handle, &blocks_b[100..]).await;

            let (reorg_outcome, _) = bridge_run_until(&mut runner, |event| {
                matches!(
                    event,
                    super::UtreexoBridgeEvent::Progress {
                        height: 110,
                        caught_up: true,
                        ..
                    }
                )
            })
            .await;
            assert!(matches!(reorg_outcome, Err(e) if e.kind() == std::io::ErrorKind::Interrupted));

            let snap_b = bridge_handle.snapshot();
            assert_eq!(snap_b.height, 110);
            let stats_b = snap_b.proofs.unwrap();
            assert_eq!(stats_b.first_height.get(), 1);
            assert_eq!(stats_b.tip_height.get(), 110);

            let mut active_b = std::collections::HashMap::new();
            for (idx, (_, _, _, hash)) in ref_b.iter().enumerate() {
                active_b.insert(*hash, u32::try_from(idx + 1).unwrap());
            }
            let lookup_b = super::SegmentProofLookup::new(reader.clone(), MapActiveChain(active_b));

            for (_, _, _, disconnected_hash) in &ref_a[100..] {
                assert_eq!(
                    super::ProofLookup::lookup_proof(&lookup_b, disconnected_hash).unwrap(),
                    None
                );
                assert_eq!(
                    bridge_handle.lookup_proof(disconnected_hash).await.unwrap(),
                    None
                );
            }

            for (idx, (pre_stump, spent_hashes, _, hash)) in ref_b.iter().enumerate() {
                let proof = super::ProofLookup::lookup_proof(&lookup_b, hash)
                    .unwrap()
                    .unwrap();
                assert_eq!(proof.block_hash(), *hash);
                assert_eq!(proof.verify(pre_stump, spent_hashes), Ok(()));
                if idx + 1 >= 103 {
                    assert!(!proof.targets().is_empty());
                }
                assert!(reader.cached_entries() <= super::PROOF_CACHE_ENTRIES_MAX);
                assert!(reader.cached_bytes() <= super::PROOF_CACHE_BYTES_MAX);
            }

            runner.drain().await.unwrap();
            drop(runner);
            drop(bridge_handle);
            drop(handle);
            owner.shutdown().await.unwrap();
        });
    }

    #[test]
    fn utreexoproofsfrom_skips_earlier_heights_refuses_lowering_and_allows_raising_when_empty() {
        let network = crate::chainparams::Network::Regtest;
        let chain_storage = crate::storage::test_support::SharedSimStorage::new(
            crate::storage::test_support::SimDisk::new(),
        );
        let mut chain = crate::chain::Chain::open_with_storage(
            network,
            Box::new(chain_storage),
            crate::fixtures::CLOCK,
        )
        .unwrap();

        let mut prev = network.genesis();
        let mut blocks = Vec::new();
        for height in 1..=15 {
            let cb = bridge_make_coinbase(
                height,
                height as u32,
                vec![crate::transaction::TxOut {
                    value: 5_000_000_000,
                    script_pubkey: vec![0x51],
                }],
            );
            let block = bridge_mine_block(prev, cb, Vec::new());
            prev = block.header;
            blocks.push(block);
        }
        let refs = compute_reference_block_proofs(network, &blocks);

        bridge_connect_blocks(&mut chain, 1, &blocks[..5]);
        let (owner, handle) = crate::chain::ChainOwner::spawn_from_chain(chain);
        let bridge_storage = crate::storage::test_support::SharedSimStorage::new(
            crate::storage::test_support::SimDisk::new(),
        );

        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .unwrap();
        runtime.block_on(async {
            let (mut runner, bridge_handle) = super::UtreexoBridgeRunner::open_with_proof_options(
                handle.clone(),
                Box::new(bridge_storage.clone()),
                2048,
                crate::utreexo::GridForestConfig::DEFAULT,
                32,
                262_144,
                None,
                10,
                crate::storage::DEFAULT_SEGMENT_SECTORS_MAX,
            )
            .await
            .unwrap();
            let (outcome, _) = bridge_run_until(&mut runner, |event| {
                matches!(
                    event,
                    super::UtreexoBridgeEvent::Progress {
                        height: 5,
                        caught_up: true,
                        ..
                    }
                )
            })
            .await;
            assert!(matches!(outcome, Err(e) if e.kind() == std::io::ErrorKind::Interrupted));
            assert_eq!(bridge_handle.snapshot().height, 5);
            assert_eq!(bridge_handle.snapshot().proofs, None);
            for (_, _, _, hash) in &refs[..5] {
                assert_eq!(bridge_handle.lookup_proof(hash).await.unwrap(), None);
            }
            runner.drain().await.unwrap();
            drop(runner);
            drop(bridge_handle);

            let lowered_early = super::UtreexoBridgeRunner::open_with_proof_options(
                handle.clone(),
                Box::new(bridge_storage.clone()),
                2048,
                crate::utreexo::GridForestConfig::DEFAULT,
                32,
                262_144,
                None,
                9,
                crate::storage::DEFAULT_SEGMENT_SECTORS_MAX,
            )
            .await
            .err()
            .unwrap();
            assert_eq!(
                lowered_early.kind(),
                &super::UtreexoBridgeErrorKind::ProofsFromLowered {
                    stored: 10,
                    requested: 9,
                    tip_height: 5,
                }
            );

            bridge_submit_blocks(&handle, &blocks[5..]).await;

            let (mut runner2, bridge_handle2) =
                super::UtreexoBridgeRunner::open_with_proof_options(
                    handle.clone(),
                    Box::new(bridge_storage.clone()),
                    2048,
                    crate::utreexo::GridForestConfig::DEFAULT,
                    32,
                    262_144,
                    None,
                    12,
                    crate::storage::DEFAULT_SEGMENT_SECTORS_MAX,
                )
                .await
                .unwrap();
            let (outcome2, _) = bridge_run_until(&mut runner2, |event| {
                matches!(
                    event,
                    super::UtreexoBridgeEvent::Progress {
                        height: 15,
                        caught_up: true,
                        ..
                    }
                )
            })
            .await;
            assert!(matches!(outcome2, Err(e) if e.kind() == std::io::ErrorKind::Interrupted));

            let stats = bridge_handle2.snapshot().proofs.unwrap();
            assert_eq!(stats.first_height.get(), 12);
            assert_eq!(stats.tip_height.get(), 15);
            assert!(stats.bytes_stored.get() > 0);
            for (idx, (pre_stump, spent_hashes, _, hash)) in refs.iter().enumerate() {
                let height = idx + 1;
                let found = bridge_handle2.lookup_proof(hash).await.unwrap();
                if height < 12 {
                    assert_eq!(found, None);
                } else {
                    let proof = found.unwrap();
                    assert_eq!(proof.verify(pre_stump, spent_hashes), Ok(()));
                }
            }
            runner2.drain().await.unwrap();
            drop(runner2);
            drop(bridge_handle2);

            for bad_from in [0u32, 11u32] {
                let err = super::UtreexoBridgeRunner::open_with_proof_options(
                    handle.clone(),
                    Box::new(bridge_storage.clone()),
                    2048,
                    crate::utreexo::GridForestConfig::DEFAULT,
                    32,
                    262_144,
                    None,
                    bad_from,
                    crate::storage::DEFAULT_SEGMENT_SECTORS_MAX,
                )
                .await
                .err()
                .unwrap();
                assert_eq!(
                    err.kind(),
                    &super::UtreexoBridgeErrorKind::ProofsFromLowered {
                        stored: 12,
                        requested: bad_from,
                        tip_height: 15,
                    }
                );
                assert!(err.to_string().contains("--utreexoproofsfrom"));
            }

            let (mut runner3, bridge_handle3) =
                super::UtreexoBridgeRunner::open_with_proof_options(
                    handle.clone(),
                    Box::new(bridge_storage),
                    2048,
                    crate::utreexo::GridForestConfig::DEFAULT,
                    32,
                    262_144,
                    None,
                    12,
                    crate::storage::DEFAULT_SEGMENT_SECTORS_MAX,
                )
                .await
                .unwrap();
            assert_eq!(bridge_handle3.snapshot().height, 15);
            assert_eq!(
                bridge_handle3.snapshot().proofs.unwrap().first_height.get(),
                12
            );
            runner3.drain().await.unwrap();
            drop(runner3);
            drop(bridge_handle3);
            drop(handle);
            owner.shutdown().await.unwrap();
        });
    }

    #[test]
    fn simdisk_crash_at_every_write_step_for_advance_reorg_and_torn_tail() {
        let network = crate::chainparams::Network::Regtest;
        let mut prev = network.genesis();
        let mut blocks = Vec::new();
        for height in 1..=55 {
            let cb = bridge_make_coinbase(
                height,
                height as u32,
                vec![crate::transaction::TxOut {
                    value: 5_000_000_000,
                    script_pubkey: vec![0x51],
                }],
            );
            let block = bridge_mine_block(prev, cb, Vec::new());
            prev = block.header;
            blocks.push(block);
        }
        let refs = compute_reference_block_proofs(network, &blocks);
        let header_hashes: Vec<bitcoin_hashes::sha256d::Hash> =
            std::iter::once(network.genesis().hash())
                .chain(refs.iter().map(|(_, _, _, h)| *h))
                .collect();

        let grid_capacity = 2048u64;
        let config = crate::utreexo::GridForestConfig::DEFAULT;
        let segment_sectors_max = 8u32;

        let verify_recovered_store = |crashed_disk: crate::storage::test_support::SimDisk,
                                      proofs_from: u32,
                                      before_tip: u32,
                                      after_tip: u32|
         -> u32 {
            let sim = crate::storage::test_support::SharedSimStorage::new(crashed_disk);
            let recovered = super::UtreexoBridgeStore::open(
                sim.clone(),
                grid_capacity,
                config,
                proofs_from,
                segment_sectors_max,
            )
            .unwrap();
            let tip = recovered.forest().tip_height().unwrap_or(0);
            assert!(
                tip == before_tip || tip == after_tip,
                "unexpected recovered tip {tip} (expected {before_tip} or {after_tip})"
            );
            let expected_count =
                super::expected_proof_count(recovered.forest().tip_height(), proofs_from);
            assert_eq!(recovered.proof_state().proof_count(), expected_count);
            let reader = recovered.proof_reader().unwrap();
            let first_height = super::effective_first_proof_height(proofs_from).get();
            let expected_segments = match &recovered.proof_state().cursor {
                None => Vec::new(),
                Some(cursor) => (0..=cursor.active_segment).collect::<Vec<u32>>(),
            };
            assert_eq!(
                sim.disk()
                    .segment_ids(crate::storage::SegmentKind::UtreexoProof),
                expected_segments
            );
            for h in 1..=tip {
                let (pre_stump, spent_hashes, _, hash) = &refs[usize::try_from(h - 1).unwrap()];
                let found = reader.read_proof_at_height(h, *hash).unwrap();
                if h < first_height {
                    assert_eq!(found, None);
                } else {
                    let proof = found.unwrap();
                    assert_eq!(proof.block_hash(), *hash);
                    assert_eq!(proof.verify(pre_stump, spent_hashes), Ok(()));
                }
            }
            if tip < 55 {
                let (_, _, _, next_hash) = &refs[usize::try_from(tip).unwrap()];
                assert_eq!(
                    reader.read_proof_at_height(tip + 1, *next_hash).unwrap(),
                    None
                );
            }
            tip
        };

        let base_sim = crate::storage::test_support::SharedSimStorage::new(
            crate::storage::test_support::SimDisk::new(),
        );
        let mut store = super::UtreexoBridgeStore::open(
            base_sim.clone(),
            grid_capacity,
            config,
            0,
            segment_sectors_max,
        )
        .unwrap();
        for h in 1..=48u32 {
            let idx = usize::try_from(h - 1).unwrap();
            store
                .add_block(
                    std::num::NonZeroU32::new(h).unwrap(),
                    &blocks[idx],
                    &refs[idx].2,
                    |coin_h| {
                        header_hashes
                            .get(usize::try_from(coin_h.get()).unwrap())
                            .copied()
                    },
                )
                .unwrap();
        }
        store.checkpoint().unwrap();

        let before_advance_disk = base_sim.disk().reboot();
        base_sim.disk().clear_trace();
        for h in 49..=55u32 {
            let idx = usize::try_from(h - 1).unwrap();
            store
                .add_block(
                    std::num::NonZeroU32::new(h).unwrap(),
                    &blocks[idx],
                    &refs[idx].2,
                    |coin_h| {
                        header_hashes
                            .get(usize::try_from(coin_h.get()).unwrap())
                            .copied()
                    },
                )
                .unwrap();
        }
        store.checkpoint().unwrap();
        let advance_ops = base_sim.disk().ops().to_vec();
        assert!(!advance_ops.is_empty());

        let mut saw_before_advance = false;
        let mut saw_after_advance = false;
        for (op_index, op) in advance_ops.iter().enumerate() {
            let crashed = crate::storage::test_support::SimDisk::apply_recorded_prefix(
                &before_advance_disk,
                &advance_ops,
                op_index,
                None,
            );
            let tip = verify_recovered_store(crashed, 0, 48, 55);
            if tip == 48 {
                saw_before_advance = true;
            } else {
                saw_after_advance = true;
            }
            if matches!(op, crate::storage::test_support::RecordedOp::Write { .. }) {
                for torn_limit in [1usize, crate::storage::SECTOR_SIZE - 1] {
                    let torn = crate::storage::test_support::SimDisk::apply_recorded_prefix(
                        &before_advance_disk,
                        &advance_ops,
                        op_index,
                        Some(torn_limit),
                    );
                    let _ = verify_recovered_store(torn, 0, 48, 55);
                }
            }
            let barrier = crate::storage::test_support::SimDisk::apply_recorded_barriers(
                &before_advance_disk,
                &advance_ops,
                op_index,
            );
            for variant in barrier.crash_variants(&[1, crate::storage::SECTOR_SIZE - 1]) {
                let _ = verify_recovered_store(variant, 0, 48, 55);
            }
        }
        assert!(saw_before_advance);
        assert!(saw_after_advance);

        let before_rollback_disk = base_sim.disk().reboot();
        base_sim.disk().clear_trace();
        for expected_rolled in (43..=55u32).rev() {
            assert_eq!(store.rollback_block().unwrap(), expected_rolled);
        }
        store.commit_rollback().unwrap();
        let rollback_ops = base_sim.disk().ops().to_vec();
        assert!(!rollback_ops.is_empty());

        let mut saw_before_rollback = false;
        let mut saw_after_rollback = false;
        for (op_index, op) in rollback_ops.iter().enumerate() {
            let crashed = crate::storage::test_support::SimDisk::apply_recorded_prefix(
                &before_rollback_disk,
                &rollback_ops,
                op_index,
                None,
            );
            let tip = verify_recovered_store(crashed, 0, 55, 42);
            if tip == 55 {
                saw_before_rollback = true;
            } else {
                saw_after_rollback = true;
            }
            if matches!(op, crate::storage::test_support::RecordedOp::Write { .. }) {
                for torn_limit in [1usize, crate::storage::SECTOR_SIZE - 1] {
                    let torn = crate::storage::test_support::SimDisk::apply_recorded_prefix(
                        &before_rollback_disk,
                        &rollback_ops,
                        op_index,
                        Some(torn_limit),
                    );
                    let _ = verify_recovered_store(torn, 0, 55, 42);
                }
            }
        }
        assert!(saw_before_rollback);
        assert!(saw_after_rollback);

        let mut torn_disk = base_sim.disk().reboot();
        torn_disk
            .durable_bytes_mut(crate::storage::FileId::UtreexoProofMeta)
            .extend_from_slice(&[0xde; crate::storage::SECTOR_SIZE]);
        let active_seg = store.proof_state().cursor.as_ref().unwrap().active_segment;
        let expected_active_bytes = usize::try_from(
            store
                .proof_state()
                .cursor
                .as_ref()
                .unwrap()
                .active_sectors
                .get(),
        )
        .unwrap()
            * crate::storage::SECTOR_SIZE;
        torn_disk
            .durable_bytes_mut(crate::storage::FileId::UtreexoProofSegment(active_seg))
            .extend_from_slice(&[0xad; crate::storage::SECTOR_SIZE * 2]);
        torn_disk
            .durable_bytes_mut(crate::storage::FileId::UtreexoProofSegment(active_seg + 3))
            .extend_from_slice(&[0xbe; crate::storage::SECTOR_SIZE]);
        let torn_sim = crate::storage::test_support::SharedSimStorage::new(torn_disk);
        let cleaned = super::UtreexoBridgeStore::open(
            torn_sim.clone(),
            grid_capacity,
            config,
            0,
            segment_sectors_max,
        )
        .unwrap();
        assert_eq!(cleaned.forest().tip_height(), Some(42));
        assert_eq!(
            torn_sim
                .disk()
                .durable_bytes(crate::storage::FileId::UtreexoProofMeta)
                .len(),
            0
        );
        assert_eq!(
            torn_sim
                .disk()
                .durable_bytes(crate::storage::FileId::UtreexoProofSegment(active_seg))
                .len(),
            expected_active_bytes
        );
        assert_eq!(
            torn_sim
                .disk()
                .segment_ids(crate::storage::SegmentKind::UtreexoProof),
            (0..=active_seg).collect::<Vec<u32>>()
        );
        let _ = cleaned.into_storage();

        let from_sim = crate::storage::test_support::SharedSimStorage::new(
            crate::storage::test_support::SimDisk::new(),
        );
        let mut from_store = super::UtreexoBridgeStore::open(
            from_sim.clone(),
            grid_capacity,
            config,
            5,
            segment_sectors_max,
        )
        .unwrap();
        for h in 1..=8u32 {
            let idx = usize::try_from(h - 1).unwrap();
            from_store
                .add_block(
                    std::num::NonZeroU32::new(h).unwrap(),
                    &blocks[idx],
                    &refs[idx].2,
                    |coin_h| {
                        header_hashes
                            .get(usize::try_from(coin_h.get()).unwrap())
                            .copied()
                    },
                )
                .unwrap();
        }
        from_store.checkpoint().unwrap();
        let before_empty_rb = from_sim.disk().reboot();
        from_sim.disk().clear_trace();
        for expected_rolled in (4..=8u32).rev() {
            assert_eq!(from_store.rollback_block().unwrap(), expected_rolled);
        }
        from_store.commit_rollback().unwrap();
        let empty_rb_ops = from_sim.disk().ops().to_vec();
        let mut saw_8 = false;
        let mut saw_3 = false;
        for (op_index, _) in empty_rb_ops.iter().enumerate() {
            let crashed = crate::storage::test_support::SimDisk::apply_recorded_prefix(
                &before_empty_rb,
                &empty_rb_ops,
                op_index,
                None,
            );
            let tip = verify_recovered_store(crashed, 5, 8, 3);
            if tip == 8 {
                saw_8 = true;
            } else {
                saw_3 = true;
            }
        }
        assert!(saw_8);
        assert!(saw_3);
    }
}
