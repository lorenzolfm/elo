use crate::serialize::{Decode, Encode};

const fn tree_width(tx_count: usize, height: u32) -> usize {
    assert!(tx_count > 0);
    assert!(tx_count <= crate::block::BLOCK_TRANSACTIONS_COUNT_MAX);
    assert!(height < usize::BITS);
    (tx_count + (1usize << height) - 1) >> height
}

const fn tree_height(tx_count: usize) -> u32 {
    assert!(tx_count > 0);
    assert!(tx_count <= crate::block::BLOCK_TRANSACTIONS_COUNT_MAX);
    let mut height = 0;
    while tree_width(tx_count, height) > 1 {
        height += 1;
    }
    height
}

const fn tree_nodes_max(tx_count: usize) -> usize {
    assert!(tx_count > 0);
    assert!(tx_count <= crate::block::BLOCK_TRANSACTIONS_COUNT_MAX);
    let mut total = 0;
    let mut height = 0;
    loop {
        let width = tree_width(tx_count, height);
        total += width;
        if width <= 1 {
            break;
        }
        height += 1;
    }
    total
}

pub(crate) const PARTIAL_MERKLE_FLAG_BYTES_MAX: usize =
    tree_nodes_max(crate::block::BLOCK_TRANSACTIONS_COUNT_MAX).div_ceil(8);

const _: () = assert!(crate::block::BLOCK_TRANSACTIONS_COUNT_MAX <= u32::MAX as usize);
const _: () = assert!(PARTIAL_MERKLE_FLAG_BYTES_MAX > 0);

fn hash_pair(left: [u8; 32], right: [u8; 32]) -> [u8; 32] {
    bitcoin_hashes::sha256d::Hash::hash([left, right].as_flattened()).to_byte_array()
}

fn calc_hash(height: u32, pos: usize, txids: &[[u8; 32]]) -> [u8; 32] {
    assert!(!txids.is_empty());
    assert!(txids.len() <= crate::block::BLOCK_TRANSACTIONS_COUNT_MAX);
    assert!(pos < tree_width(txids.len(), height));
    if height == 0 {
        return txids[pos];
    }
    let left = calc_hash(height - 1, pos * 2, txids);
    let right = if pos * 2 + 1 < tree_width(txids.len(), height - 1) {
        calc_hash(height - 1, pos * 2 + 1, txids)
    } else {
        left
    };
    hash_pair(left, right)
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
    pub(crate) fn build(txids: &[[u8; 32]], matches: &[bool]) -> Self {
        assert!(!txids.is_empty());
        assert!(txids.len() <= crate::block::BLOCK_TRANSACTIONS_COUNT_MAX);
        assert_eq!(txids.len(), matches.len());
        let tx_count = u32::try_from(txids.len()).unwrap_or_else(|_| unreachable!());
        let height = tree_height(txids.len());
        let mut hashes = Vec::new();
        let mut bits = Vec::new();
        Self::traverse_and_build(height, 0, txids, matches, &mut hashes, &mut bits);
        let mut flag_bytes = vec![0u8; bits.len().div_ceil(8)];
        for (bit_index, &bit) in bits.iter().enumerate() {
            if bit {
                flag_bytes[bit_index / 8] |= 1u8 << (bit_index % 8);
            }
        }
        assert!(hashes.len() <= txids.len());
        assert!(flag_bytes.len() <= PARTIAL_MERKLE_FLAG_BYTES_MAX);
        Self {
            tx_count,
            hashes,
            flag_bytes,
        }
    }

    pub(crate) fn tx_count(&self) -> u32 {
        self.tx_count
    }

    fn traverse_and_build(
        height: u32,
        pos: usize,
        txids: &[[u8; 32]],
        matches: &[bool],
        hashes: &mut Vec<[u8; 32]>,
        bits: &mut Vec<bool>,
    ) {
        let start = pos << height;
        let end = ((pos + 1) << height).min(txids.len());
        assert!(start < end);
        let parent_of_match = matches[start..end].iter().any(|&matched| matched);
        bits.push(parent_of_match);
        if height == 0 || !parent_of_match {
            hashes.push(calc_hash(height, pos, txids));
            return;
        }
        Self::traverse_and_build(height - 1, pos * 2, txids, matches, hashes, bits);
        if pos * 2 + 1 < tree_width(txids.len(), height - 1) {
            Self::traverse_and_build(height - 1, pos * 2 + 1, txids, matches, hashes, bits);
        }
    }

    pub(crate) fn extract_matches(&self) -> Option<ExtractedMatches> {
        let tx_count = usize::try_from(self.tx_count).ok()?;
        if tx_count == 0 || tx_count > crate::block::BLOCK_TRANSACTIONS_COUNT_MAX {
            return None;
        }
        if self.hashes.len() > tx_count {
            return None;
        }
        let bit_count = self.flag_bytes.len().checked_mul(8)?;
        if bit_count < self.hashes.len() {
            return None;
        }
        let height = tree_height(tx_count);
        let mut bits_used = 0usize;
        let mut hash_used = 0usize;
        let mut matched = Vec::new();
        let root = self.traverse_and_extract(
            height,
            0,
            tx_count,
            &mut bits_used,
            &mut hash_used,
            &mut matched,
        )?;
        if bits_used.div_ceil(8) != self.flag_bytes.len() {
            return None;
        }
        for bit_index in bits_used..bit_count {
            if (self.flag_bytes[bit_index / 8] & (1u8 << (bit_index % 8))) != 0 {
                return None;
            }
        }
        if hash_used != self.hashes.len() {
            return None;
        }
        Some(ExtractedMatches { root, matched })
    }

    fn traverse_and_extract(
        &self,
        height: u32,
        pos: usize,
        tx_count: usize,
        bits_used: &mut usize,
        hash_used: &mut usize,
        matched: &mut Vec<[u8; 32]>,
    ) -> Option<[u8; 32]> {
        let bit_index = *bits_used;
        let byte = *self.flag_bytes.get(bit_index / 8)?;
        let parent_of_match = (byte & (1u8 << (bit_index % 8))) != 0;
        *bits_used += 1;
        if height == 0 || !parent_of_match {
            let hash = *self.hashes.get(*hash_used)?;
            *hash_used += 1;
            if height == 0 && parent_of_match {
                matched.push(hash);
            }
            return Some(hash);
        }
        let left = self.traverse_and_extract(
            height - 1,
            pos * 2,
            tx_count,
            bits_used,
            hash_used,
            matched,
        )?;
        let right = if pos * 2 + 1 < tree_width(tx_count, height - 1) {
            let right = self.traverse_and_extract(
                height - 1,
                pos * 2 + 1,
                tx_count,
                bits_used,
                hash_used,
                matched,
            )?;
            if right == left {
                return None;
            }
            right
        } else {
            left
        };
        Some(hash_pair(left, right))
    }
}

impl Encode for PartialMerkleTree {
    fn encode(&self, out: &mut Vec<u8>) {
        self.tx_count.encode(out);
        crate::serialize::write_compact_size(out, self.hashes.len());
        for hash in &self.hashes {
            hash.encode(out);
        }
        crate::serialize::write_string(out, &self.flag_bytes);
    }
}

impl Decode for PartialMerkleTree {
    fn decode(input: &mut &[u8]) -> Result<Self, crate::serialize::Error> {
        let tx_count = u32::decode(input)?;
        let hash_count = crate::serialize::read_compact_size(input)?;
        if hash_count > crate::block::BLOCK_TRANSACTIONS_COUNT_MAX {
            return Err(crate::serialize::Error::CompactSizeTooLarge(
                u64::try_from(hash_count).unwrap_or(u64::MAX),
            ));
        }
        let mut hashes = Vec::with_capacity(hash_count.min(input.len() / 32));
        for _ in 0..hash_count {
            hashes.push(<[u8; 32]>::decode(input)?);
        }
        let flag_bytes =
            crate::serialize::read_limited_string(input, PARTIAL_MERKLE_FLAG_BYTES_MAX)?;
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
        Some(block)
    }
}

impl Encode for MerkleBlock {
    fn encode(&self, out: &mut Vec<u8>) {
        self.header.encode(out);
        self.partial_tree.encode(out);
    }
}

impl Decode for MerkleBlock {
    fn decode(input: &mut &[u8]) -> Result<Self, crate::serialize::Error> {
        let header = crate::block::BlockHeader::decode(input)?;
        let partial_tree = PartialMerkleTree::decode(input)?;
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

        for count in 1..=9 {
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
                let tree = super::PartialMerkleTree::build(&leaves, &mask);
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
            tx_count: (crate::block::BLOCK_TRANSACTIONS_COUNT_MAX + 1) as u32,
            hashes: vec![[0xaa; 32]],
            flag_bytes: vec![0x00],
        };
        assert_eq!(too_many_tx.extract_matches(), None);

        let mut unused_set_bit = valid.clone();
        *unused_set_bit.flag_bytes.last_mut().unwrap() |= 0x80;
        assert_eq!(unused_set_bit.extract_matches(), None);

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
            crate::block::BLOCK_TRANSACTIONS_COUNT_MAX + 1,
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
}
