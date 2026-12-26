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
}
