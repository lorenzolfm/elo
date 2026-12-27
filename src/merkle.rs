use crate::serialize::{Decode, Encode};

const VALID_TRANSACTION_BASE_SIZE_MIN: usize =
    <crate::transaction::Transaction as crate::transaction::SizeMin>::SIZE_MIN
        + <crate::transaction::TxIn as crate::transaction::SizeMin>::SIZE_MIN
        + <crate::transaction::TxOut as crate::transaction::SizeMin>::SIZE_MIN;

pub(crate) const PARTIAL_MERKLE_TX_COUNT_MAX: usize = crate::transaction::BLOCK_WEIGHT_MAX
    / (crate::transaction::WITNESS_SCALE_FACTOR * VALID_TRANSACTION_BASE_SIZE_MIN);

const fn tree_width_unchecked(tx_count: usize, height: u32) -> usize {
    assert!(tx_count > 0);
    assert!(tx_count <= PARTIAL_MERKLE_TX_COUNT_MAX);
    assert!(height < usize::BITS);
    (((1usize << height) - 1) + tx_count) >> height
}

const fn compute_tree_height(tx_count: usize) -> u32 {
    assert!(tx_count > 0);
    assert!(tx_count <= PARTIAL_MERKLE_TX_COUNT_MAX);
    let mut height = 0;
    while height < usize::BITS - 1 && tree_width_unchecked(tx_count, height) > 1 {
        height += 1;
    }
    assert!(tree_width_unchecked(tx_count, height) == 1);
    height
}

const TREE_HEIGHT_MAX: u32 = compute_tree_height(PARTIAL_MERKLE_TX_COUNT_MAX);

const TREE_LEVELS_MAX: usize = (TREE_HEIGHT_MAX as usize) + 1;

const EXTRACT_FRAMES_MAX: usize = (TREE_HEIGHT_MAX as usize) * 2 + 1;

const fn tree_width(tx_count: usize, height: u32) -> usize {
    assert!(tx_count > 0);
    assert!(tx_count <= PARTIAL_MERKLE_TX_COUNT_MAX);
    assert!(height <= TREE_HEIGHT_MAX);
    let width = tree_width_unchecked(tx_count, height);
    assert!(width >= 1);
    assert!(width <= tx_count);
    width
}

const fn tree_height(tx_count: usize) -> u32 {
    let height = compute_tree_height(tx_count);
    assert!(height <= TREE_HEIGHT_MAX);
    height
}

const fn tree_nodes_max(tx_count: usize) -> usize {
    assert!(tx_count > 0);
    assert!(tx_count <= PARTIAL_MERKLE_TX_COUNT_MAX);
    let max_height = tree_height(tx_count);
    let mut total = 0;
    let mut height = 0;
    while height <= max_height {
        total += tree_width(tx_count, height);
        height += 1;
    }
    assert!(total >= 1);
    total
}

pub(crate) const PARTIAL_MERKLE_FLAG_BYTES_MAX: usize =
    tree_nodes_max(PARTIAL_MERKLE_TX_COUNT_MAX).div_ceil(8);

const _: () = assert!(VALID_TRANSACTION_BASE_SIZE_MIN == 60);
const _: () = assert!(PARTIAL_MERKLE_TX_COUNT_MAX == 16_666);
const _: () = assert!(PARTIAL_MERKLE_TX_COUNT_MAX <= crate::block::BLOCK_TRANSACTIONS_COUNT_MAX);
const _: () = assert!(PARTIAL_MERKLE_TX_COUNT_MAX <= u32::MAX as usize);
const _: () = assert!(TREE_HEIGHT_MAX == 15);
const _: () = assert!(PARTIAL_MERKLE_FLAG_BYTES_MAX > 0);

fn hash_pair(left: [u8; 32], right: [u8; 32]) -> [u8; 32] {
    bitcoin_hashes::sha256d::Hash::hash([left, right].as_flattened()).to_byte_array()
}

fn build_levels(txids: &[[u8; 32]], matches: &[bool]) -> (Vec<Vec<[u8; 32]>>, Vec<Vec<bool>>) {
    assert!(!txids.is_empty());
    assert!(txids.len() <= PARTIAL_MERKLE_TX_COUNT_MAX);
    assert_eq!(txids.len(), matches.len());
    let max_height = tree_height(txids.len());
    let level_count = usize::try_from(max_height).expect("tree height fits in usize");
    let mut hash_levels: Vec<Vec<[u8; 32]>> = Vec::with_capacity(level_count);
    let mut match_levels: Vec<Vec<bool>> = Vec::with_capacity(level_count);
    for height in 1..=max_height {
        let prev_hashes: &[[u8; 32]] = hash_levels.last().map_or(txids, Vec::as_slice);
        let prev_matches: &[bool] = match_levels.last().map_or(matches, Vec::as_slice);
        let prev_count = prev_hashes.len();
        assert_eq!(prev_count, tree_width(txids.len(), height - 1));
        assert_eq!(prev_matches.len(), prev_count);
        let next_count = prev_count.div_ceil(2);
        assert_eq!(next_count, tree_width(txids.len(), height));

        let mut pair_hashes = Vec::with_capacity(next_count * 2);
        pair_hashes.extend_from_slice(prev_hashes);
        if prev_count % 2 == 1 {
            pair_hashes.push(prev_hashes[prev_count - 1]);
        }
        let (blocks, rest) = pair_hashes.as_flattened().as_chunks::<64>();
        assert!(rest.is_empty());
        assert_eq!(blocks.len(), next_count);
        let mut next_hashes = vec![[0u8; 32]; next_count];
        bitcoin_hashes::sha256d::Hash::hash_64_many(&mut next_hashes, blocks);

        let mut next_matches = Vec::with_capacity(next_count);
        for parent_position in 0..next_count {
            let left_position = parent_position * 2;
            let right_position = left_position + 1;
            let has_match = prev_matches[left_position]
                || (right_position < prev_count && prev_matches[right_position]);
            next_matches.push(has_match);
        }
        assert_eq!(next_matches.len(), next_count);
        hash_levels.push(next_hashes);
        match_levels.push(next_matches);
    }
    assert_eq!(hash_levels.len(), level_count);
    assert_eq!(match_levels.len(), level_count);
    (hash_levels, match_levels)
}

#[derive(Clone, Copy)]
enum ExtractStep {
    Enter { height: u32, position: usize },
    Combine { has_right: bool },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct BuiltPartialMerkleTree {
    pub(crate) tree: PartialMerkleTree,
    pub(crate) root: [u8; 32],
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ExtractedMatches {
    pub(crate) root: [u8; 32],
    pub(crate) matched: Vec<[u8; 32]>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct PartialMerkleTree {
    tx_count: u32,
    hashes: Vec<[u8; 32]>,
    flag_bytes: Vec<u8>,
}

impl PartialMerkleTree {
    #[cfg(test)]
    pub(crate) fn build(txids: &[[u8; 32]], matches: &[bool]) -> Self {
        Self::build_with_root(txids, matches).tree
    }

    pub(crate) fn build_with_root(txids: &[[u8; 32]], matches: &[bool]) -> BuiltPartialMerkleTree {
        assert!(!txids.is_empty());
        assert!(txids.len() <= PARTIAL_MERKLE_TX_COUNT_MAX);
        assert_eq!(txids.len(), matches.len());
        let tx_count = u32::try_from(txids.len()).expect("txids count fits in u32");
        let max_height = tree_height(txids.len());
        let (hash_levels, match_levels) = build_levels(txids, matches);
        let root = if max_height == 0 {
            txids[0]
        } else {
            let top = &hash_levels[usize::try_from(max_height).expect("height fits in usize") - 1];
            assert_eq!(top.len(), 1);
            top[0]
        };

        let mut hashes = Vec::new();
        let mut bits = Vec::new();
        let mut stack = [(0u32, 0usize); TREE_LEVELS_MAX];
        let mut stack_len = 1usize;
        stack[0] = (max_height, 0);
        let nodes_max = tree_nodes_max(txids.len());
        let mut visited = 0usize;
        while stack_len > 0 {
            assert!(visited < nodes_max);
            visited += 1;
            stack_len -= 1;
            let (height, position) = stack[stack_len];
            assert!(height <= max_height);
            assert!(position < tree_width(txids.len(), height));
            let parent_of_match = if height == 0 {
                matches[position]
            } else {
                let level_index = usize::try_from(height).expect("height fits in usize") - 1;
                match_levels[level_index][position]
            };
            bits.push(parent_of_match);
            if height == 0 || !parent_of_match {
                let hash = if height == 0 {
                    txids[position]
                } else {
                    let level_index = usize::try_from(height).expect("height fits in usize") - 1;
                    hash_levels[level_index][position]
                };
                hashes.push(hash);
            } else {
                let child_height = height - 1;
                let left_position = position * 2;
                let right_position = left_position + 1;
                if right_position < tree_width(txids.len(), child_height) {
                    assert!(stack_len < stack.len());
                    stack[stack_len] = (child_height, right_position);
                    stack_len += 1;
                }
                assert!(stack_len < stack.len());
                stack[stack_len] = (child_height, left_position);
                stack_len += 1;
            }
        }
        assert_eq!(visited, bits.len());
        let mut flag_bytes = vec![0u8; bits.len().div_ceil(8)];
        for (bit_index, &bit) in bits.iter().enumerate() {
            if bit {
                flag_bytes[bit_index / 8] |= 1u8 << (bit_index % 8);
            }
        }
        assert!(!hashes.is_empty());
        assert!(hashes.len() <= txids.len());
        assert!(!flag_bytes.is_empty());
        assert!(flag_bytes.len() <= PARTIAL_MERKLE_FLAG_BYTES_MAX);
        BuiltPartialMerkleTree {
            tree: Self {
                tx_count,
                hashes,
                flag_bytes,
            },
            root,
        }
    }

    pub(crate) fn tx_count(&self) -> u32 {
        self.tx_count
    }

    pub(crate) fn extract_matches(&self) -> Option<ExtractedMatches> {
        let tx_count = usize::try_from(self.tx_count).ok()?;
        if tx_count == 0 || tx_count > PARTIAL_MERKLE_TX_COUNT_MAX {
            return None;
        }
        if self.hashes.len() > tx_count {
            return None;
        }
        let bit_count = self.flag_bytes.len().checked_mul(8)?;
        if bit_count < self.hashes.len() {
            return None;
        }
        let max_height = tree_height(tx_count);
        let nodes_max = tree_nodes_max(tx_count);
        let steps_max = nodes_max.checked_mul(2).expect("step bound fits in usize");
        let mut bits_used = 0usize;
        let mut hashes_used = 0usize;
        let mut matched = Vec::new();
        let mut frames = [ExtractStep::Combine { has_right: false }; EXTRACT_FRAMES_MAX];
        let mut frames_len = 1usize;
        frames[0] = ExtractStep::Enter {
            height: max_height,
            position: 0,
        };
        let mut values = [[0u8; 32]; TREE_LEVELS_MAX];
        let mut values_len = 0usize;
        let mut steps = 0usize;
        while frames_len > 0 {
            assert!(steps < steps_max);
            steps += 1;
            frames_len -= 1;
            match frames[frames_len] {
                ExtractStep::Enter { height, position } => {
                    assert!(height <= max_height);
                    assert!(position < tree_width(tx_count, height));
                    let bit_index = bits_used;
                    let byte = *self.flag_bytes.get(bit_index / 8)?;
                    let parent_of_match = (byte & (1u8 << (bit_index % 8))) != 0;
                    bits_used += 1;
                    if height == 0 || !parent_of_match {
                        let hash = *self.hashes.get(hashes_used)?;
                        hashes_used += 1;
                        if height == 0 && parent_of_match {
                            matched.push(hash);
                        }
                        assert!(values_len < values.len());
                        values[values_len] = hash;
                        values_len += 1;
                    } else {
                        let child_height = height - 1;
                        let left_position = position * 2;
                        let right_position = left_position + 1;
                        let has_right = right_position < tree_width(tx_count, child_height);
                        assert!(frames_len < frames.len());
                        frames[frames_len] = ExtractStep::Combine { has_right };
                        frames_len += 1;
                        if has_right {
                            assert!(frames_len < frames.len());
                            frames[frames_len] = ExtractStep::Enter {
                                height: child_height,
                                position: right_position,
                            };
                            frames_len += 1;
                        }
                        assert!(frames_len < frames.len());
                        frames[frames_len] = ExtractStep::Enter {
                            height: child_height,
                            position: left_position,
                        };
                        frames_len += 1;
                    }
                }
                ExtractStep::Combine { has_right } => {
                    let (left, right) = if has_right {
                        assert!(values_len >= 2);
                        values_len -= 1;
                        let right = values[values_len];
                        values_len -= 1;
                        let left = values[values_len];
                        if right == left {
                            return None;
                        }
                        (left, right)
                    } else {
                        assert!(values_len >= 1);
                        values_len -= 1;
                        let left = values[values_len];
                        (left, left)
                    };
                    assert!(values_len < values.len());
                    values[values_len] = hash_pair(left, right);
                    values_len += 1;
                }
            }
        }
        assert_eq!(values_len, 1);
        assert!(bits_used >= 1);
        assert!(bits_used <= nodes_max);
        let root = values[0];
        if bits_used.div_ceil(8) != self.flag_bytes.len() {
            return None;
        }
        let remainder_bits = bits_used % 8;
        if remainder_bits != 0 {
            let last_byte = *self.flag_bytes.last().expect("flag_bytes is non-empty");
            let unused_mask = !((1u8 << remainder_bits) - 1);
            if (last_byte & unused_mask) != 0 {
                return None;
            }
        }
        if hashes_used != self.hashes.len() {
            return None;
        }
        assert!(matched.len() <= tx_count);
        Some(ExtractedMatches { root, matched })
    }
}

impl Encode for PartialMerkleTree {
    fn encode(&self, out: &mut Vec<u8>) {
        let start = out.len();
        self.tx_count.encode(out);
        crate::serialize::write_compact_size(out, self.hashes.len());
        for hash in &self.hashes {
            hash.encode(out);
        }
        crate::serialize::write_string(out, &self.flag_bytes);
        let expected_length = size_of::<u32>()
            + crate::serialize::compact_size_length(self.hashes.len())
            + self.hashes.len() * 32
            + crate::serialize::compact_size_length(self.flag_bytes.len())
            + self.flag_bytes.len();
        assert_eq!(out.len() - start, expected_length);
    }
}

impl Decode for PartialMerkleTree {
    fn decode(input: &mut &[u8]) -> Result<Self, crate::serialize::Error> {
        let length_before = input.len();
        let tx_count = u32::decode(input)?;
        let hash_count = crate::serialize::read_compact_size(input)?;
        if hash_count > PARTIAL_MERKLE_TX_COUNT_MAX {
            return Err(crate::serialize::Error::CompactSizeTooLarge(
                u64::try_from(hash_count).expect("hash_count fits in u64"),
            ));
        }
        let mut hashes = Vec::with_capacity(hash_count.min(input.len() / 32));
        for _ in 0..hash_count {
            hashes.push(<[u8; 32]>::decode(input)?);
        }
        let flag_bytes =
            crate::serialize::read_limited_string(input, PARTIAL_MERKLE_FLAG_BYTES_MAX)?;
        assert_eq!(hashes.len(), hash_count);
        assert!(flag_bytes.len() <= PARTIAL_MERKLE_FLAG_BYTES_MAX);
        assert!(length_before > input.len());
        Ok(Self {
            tx_count,
            hashes,
            flag_bytes,
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct MerkleBlock {
    pub(crate) header: crate::block::BlockHeader,
    pub(crate) partial_tree: PartialMerkleTree,
}

impl MerkleBlock {
    pub(crate) fn decode_exact(raw: &[u8]) -> Option<Self> {
        let mut input = raw;
        let block = Self::decode(&mut input).ok()?;
        if !input.is_empty() {
            return None;
        }
        assert!(raw.len() > crate::block::BLOCK_HEADER_SIZE);
        Some(block)
    }
}

impl Encode for MerkleBlock {
    fn encode(&self, out: &mut Vec<u8>) {
        let start = out.len();
        self.header.encode(out);
        self.partial_tree.encode(out);
        assert!(out.len() - start > crate::block::BLOCK_HEADER_SIZE);
    }
}

impl Decode for MerkleBlock {
    fn decode(input: &mut &[u8]) -> Result<Self, crate::serialize::Error> {
        let length_before = input.len();
        let header = crate::block::BlockHeader::decode(input)?;
        let partial_tree = PartialMerkleTree::decode(input)?;
        assert!(length_before - input.len() > crate::block::BLOCK_HEADER_SIZE);
        Ok(Self {
            header,
            partial_tree,
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Root {
    pub(crate) hash: [u8; 32],
    pub(crate) mutated: bool,
}

pub(crate) fn root(mut hashes: Vec<[u8; 32]>) -> Root {
    let mut mutated = false;
    while hashes.len() > 1 {
        let count = hashes.len();
        let (pairs, _) = hashes.as_chunks::<2>();
        mutated |= pairs.iter().any(|[left, right]| left == right);
        if count % 2 == 1 {
            hashes.extend_from_within(count - 1..);
        }
        let (blocks, rest) = hashes.as_flattened().as_chunks::<64>();
        assert!(rest.is_empty());
        let mut parents = vec![[0; 32]; blocks.len()];
        bitcoin_hashes::sha256d::Hash::hash_64_many(&mut parents, blocks);
        hashes = parents;
        assert_eq!(hashes.len(), count.div_ceil(2));
    }
    assert!(hashes.len() <= 1);
    Root {
        hash: hashes.first().copied().unwrap_or([0; 32]),
        mutated,
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Branch {
    pub(crate) siblings: Vec<[u8; 32]>,
    pub(crate) root: [u8; 32],
}

pub(crate) fn branch(mut hashes: Vec<[u8; 32]>, mut index: usize) -> Branch {
    assert!(!hashes.is_empty());
    assert!(index < hashes.len());
    let mut siblings = Vec::new();
    while hashes.len() > 1 {
        let count = hashes.len();
        if count % 2 == 1 {
            hashes.extend_from_within(count - 1..);
        }
        let sibling_index = index ^ 1;
        assert!(sibling_index < hashes.len());
        siblings.push(hashes[sibling_index]);
        let (blocks, rest) = hashes.as_flattened().as_chunks::<64>();
        assert!(rest.is_empty());
        let mut parents = vec![[0; 32]; blocks.len()];
        bitcoin_hashes::sha256d::Hash::hash_64_many(&mut parents, blocks);
        hashes = parents;
        index >>= 1;
        assert_eq!(hashes.len(), count.div_ceil(2));
        assert!(index < hashes.len());
    }
    assert_eq!(hashes.len(), 1);
    assert_eq!(index, 0);
    Branch {
        siblings,
        root: hashes[0],
    }
}

#[cfg(test)]
mod tests {
    fn parent(left: [u8; 32], right: [u8; 32]) -> [u8; 32] {
        bitcoin_hashes::sha256d::Hash::hash([left, right].as_flattened()).to_byte_array()
    }

    #[test]
    fn root_of_no_hashes_is_zero() {
        assert_eq!(
            super::root(Vec::new()),
            super::Root {
                hash: [0; 32],
                mutated: false
            }
        );
    }

    #[test]
    fn root_of_one_hash_is_the_hash() {
        assert_eq!(super::root(vec![[0xaa; 32]]).hash, [0xaa; 32]);
    }

    #[test]
    fn odd_level_pairs_its_last_hash_with_itself() {
        let [a, b, c] = [[0xaa; 32], [0xbb; 32], [0xcc; 32]];
        let root = super::root(vec![a, b, c]);
        assert_eq!(root.hash, parent(parent(a, b), parent(c, c)));
        assert!(!root.mutated);
    }

    #[test]
    fn odd_level_above_an_odd_level_pairs_its_last_hash_with_itself() {
        let [a, b, c, d, e] = [[0xaa; 32], [0xbb; 32], [0xcc; 32], [0xdd; 32], [0xee; 32]];
        let ee = parent(e, e);
        assert_eq!(
            super::root(vec![a, b, c, d, e]).hash,
            parent(parent(parent(a, b), parent(c, d)), parent(ee, ee))
        );
    }

    #[test]
    fn duplicate_of_the_odd_last_hash_gives_the_same_root_but_is_mutated() {
        let [a, b, c] = [[0xaa; 32], [0xbb; 32], [0xcc; 32]];
        let root = super::root(vec![a, b, c, c]);
        assert_eq!(root.hash, super::root(vec![a, b, c]).hash);
        assert!(root.mutated);
    }

    #[test]
    fn equal_pair_on_an_upper_level_is_mutated() {
        let [a, b] = [[0xaa; 32], [0xbb; 32]];
        let root = super::root(vec![a, b, a, b]);
        assert_eq!(root.hash, parent(parent(a, b), parent(a, b)));
        assert!(root.mutated);
    }

    #[test]
    fn equal_hashes_in_different_pairs_are_not_mutated() {
        let [a, b] = [[0xaa; 32], [0xbb; 32]];
        assert!(!super::root(vec![a, b, b, a]).mutated);
    }

    fn verify_branch(leaf: [u8; 32], mut index: usize, siblings: &[[u8; 32]]) -> [u8; 32] {
        let mut current = leaf;
        for &sibling in siblings {
            current = if index.is_multiple_of(2) {
                parent(current, sibling)
            } else {
                parent(sibling, current)
            };
            index >>= 1;
        }
        current
    }

    #[test]
    fn branch_of_one_hash_has_no_siblings() {
        let leaf = [0xaa; 32];
        let branch = super::branch(vec![leaf], 0);
        assert!(branch.siblings.is_empty());
        assert_eq!(branch.root, leaf);
    }

    #[test]
    fn branch_verifies_every_leaf_across_even_and_odd_counts() {
        for count in 1..=9 {
            let leaves: Vec<[u8; 32]> = (0..count)
                .map(|i| {
                    let mut hash = [0u8; 32];
                    hash[0] = i as u8;
                    hash[31] = (i as u8).wrapping_mul(37);
                    hash
                })
                .collect();
            let expected_root = super::root(leaves.clone()).hash;
            for (index, &leaf) in leaves.iter().enumerate() {
                let branch = super::branch(leaves.clone(), index);
                assert_eq!(branch.root, expected_root);
                assert_eq!(verify_branch(leaf, index, &branch.siblings), expected_root);
            }
        }
    }

    fn make_leaves(count: usize) -> Vec<[u8; 32]> {
        (0..count)
            .map(|i| {
                let mut hash = [0u8; 32];
                hash[0] = (i & 0xff) as u8;
                hash[1] = ((i >> 8) & 0xff) as u8;
                hash[31] = (i as u8).wrapping_mul(53).wrapping_add(7);
                hash
            })
            .collect()
    }

    fn dummy_header(merkle_root: [u8; 32]) -> crate::block::BlockHeader {
        crate::block::BlockHeader {
            version: 0x2000_0000,
            prev: bitcoin_hashes::sha256d::Hash::from_byte_array([0x11; 32]),
            merkle_root,
            time: 1_700_000_000,
            bits: 0x207f_ffff,
            nonce: 42,
        }
    }

    #[test]
    fn partial_merkle_tree_round_trips_across_counts_and_masks() {
        use crate::serialize::{Decode, Encode};

        for count in (1..=17).chain([64, 513]) {
            let leaves = make_leaves(count);
            let expected_root = super::root(leaves.clone()).hash;
            let masks: Vec<Vec<bool>> = vec![
                vec![false; count],
                vec![true; count],
                (0..count).map(|i| i == 0).collect(),
                (0..count).map(|i| i + 1 == count).collect(),
                (0..count).map(|i| i % 2 == 0).collect(),
                (0..count).map(|i| i % 3 == 1).collect(),
            ];
            for mask in masks {
                let built = super::PartialMerkleTree::build_with_root(&leaves, &mask);
                assert_eq!(built.root, expected_root);
                let tree = built.tree;
                assert_eq!(tree.tx_count(), count as u32);
                let mut encoded = Vec::new();
                tree.encode(&mut encoded);
                let mut slice = encoded.as_slice();
                let decoded = super::PartialMerkleTree::decode(&mut slice).unwrap();
                assert!(slice.is_empty());
                assert_eq!(decoded, tree);

                let extracted = decoded.extract_matches().unwrap();
                assert_eq!(extracted.root, expected_root);
                let expected_matched: Vec<[u8; 32]> = leaves
                    .iter()
                    .zip(&mask)
                    .filter_map(|(&leaf, &matched)| matched.then_some(leaf))
                    .collect();
                assert_eq!(extracted.matched, expected_matched);

                let merkle_block = super::MerkleBlock {
                    header: dummy_header(expected_root),
                    partial_tree: tree,
                };
                let mut block_bytes = Vec::new();
                merkle_block.encode(&mut block_bytes);
                assert_eq!(
                    super::MerkleBlock::decode_exact(&block_bytes),
                    Some(merkle_block)
                );
                let mut with_trailing = block_bytes.clone();
                with_trailing.push(0x00);
                assert_eq!(super::MerkleBlock::decode_exact(&with_trailing), None);
            }
        }
    }

    #[test]
    fn partial_merkle_tree_rejects_malleable_and_malformed_inputs() {
        use crate::serialize::{Decode, Encode};

        let leaves = make_leaves(3);
        let valid = super::PartialMerkleTree::build(&leaves, &[false, false, true]);
        assert!(valid.extract_matches().is_some());

        let zero_tx = super::PartialMerkleTree {
            tx_count: 0,
            hashes: vec![[0xaa; 32]],
            flag_bytes: vec![0x01],
        };
        assert_eq!(zero_tx.extract_matches(), None);

        let too_many_tx = super::PartialMerkleTree {
            tx_count: (super::PARTIAL_MERKLE_TX_COUNT_MAX + 1) as u32,
            hashes: vec![[0xaa; 32]],
            flag_bytes: vec![0x00],
        };
        assert_eq!(too_many_tx.extract_matches(), None);

        for bit in 5..8 {
            let mut unused_set_bit = valid.clone();
            *unused_set_bit.flag_bytes.last_mut().unwrap() |= 1u8 << bit;
            assert_eq!(unused_set_bit.extract_matches(), None);
        }

        let mut extra_zero_flag_byte = valid.clone();
        extra_zero_flag_byte.flag_bytes.push(0x00);
        assert_eq!(extra_zero_flag_byte.extract_matches(), None);

        let mut extra_hash = valid.clone();
        extra_hash.hashes.push([0xff; 32]);
        assert_eq!(extra_hash.extract_matches(), None);

        let mut missing_hash = valid.clone();
        missing_hash.hashes.pop();
        assert_eq!(missing_hash.extract_matches(), None);

        let mut truncated_flags = valid.clone();
        truncated_flags.flag_bytes.clear();
        assert_eq!(truncated_flags.extract_matches(), None);

        let dup_leaf = [0xaa; 32];
        let dup_tree = super::PartialMerkleTree::build(&[dup_leaf, dup_leaf], &[true, true]);
        assert_eq!(dup_tree.extract_matches(), None);

        let dup_pair_upper = super::PartialMerkleTree::build(
            &[[0xaa; 32], [0xbb; 32], [0xaa; 32], [0xbb; 32]],
            &[true, false, true, false],
        );
        assert_eq!(dup_pair_upper.extract_matches(), None);

        let mut oversized_hashes = Vec::new();
        1u32.encode(&mut oversized_hashes);
        crate::serialize::write_compact_size(
            &mut oversized_hashes,
            super::PARTIAL_MERKLE_TX_COUNT_MAX + 1,
        );
        let mut slice = oversized_hashes.as_slice();
        assert!(super::PartialMerkleTree::decode(&mut slice).is_err());

        let mut oversized_flags = Vec::new();
        1u32.encode(&mut oversized_flags);
        crate::serialize::write_compact_size(&mut oversized_flags, 0);
        crate::serialize::write_compact_size(
            &mut oversized_flags,
            super::PARTIAL_MERKLE_FLAG_BYTES_MAX + 1,
        );
        let mut slice = oversized_flags.as_slice();
        assert!(super::PartialMerkleTree::decode(&mut slice).is_err());
    }

    #[test]
    fn partial_merkle_tree_round_trips_at_max_tx_count() {
        use crate::serialize::{Decode, Encode};

        let count = super::PARTIAL_MERKLE_TX_COUNT_MAX;
        let leaves = make_leaves(count);
        let expected_root = super::root(leaves.clone()).hash;
        for mask in [
            vec![true; count],
            (0..count).map(|i| i == 0 || i + 1 == count).collect(),
            vec![false; count],
        ] {
            let built = super::PartialMerkleTree::build_with_root(&leaves, &mask);
            assert_eq!(built.root, expected_root);
            let mut encoded = Vec::new();
            built.tree.encode(&mut encoded);
            let mut slice = encoded.as_slice();
            let decoded = super::PartialMerkleTree::decode(&mut slice).unwrap();
            assert!(slice.is_empty());
            assert_eq!(decoded, built.tree);
            let extracted = decoded.extract_matches().unwrap();
            assert_eq!(extracted.root, expected_root);
            let expected_matched: Vec<[u8; 32]> = leaves
                .iter()
                .zip(&mask)
                .filter_map(|(&leaf, &matched)| matched.then_some(leaf))
                .collect();
            assert_eq!(extracted.matched, expected_matched);
        }
    }
}
