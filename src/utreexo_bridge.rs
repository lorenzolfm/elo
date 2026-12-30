#[cfg(test)]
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

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct BlockProof {
    block_hash: bitcoin_hashes::sha256d::Hash,
    targets: Vec<u64>,
    proof_hashes: Vec<crate::utreexo::Hash>,
    leaf_data: Vec<crate::protocol::CompactLeafData>,
}

#[cfg_attr(
    not(any(test, fuzzing)),
    expect(
        dead_code,
        reason = "wired to bridge proof storage and serving in follow-up slices of #123"
    )
)]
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

    pub(crate) fn block_hash(&self) -> bitcoin_hashes::sha256d::Hash {
        self.block_hash
    }

    pub(crate) fn targets(&self) -> &[u64] {
        &self.targets
    }

    pub(crate) fn proof_hashes(&self) -> &[crate::utreexo::Hash] {
        &self.proof_hashes
    }

    pub(crate) fn leaf_data(&self) -> &[crate::protocol::CompactLeafData] {
        &self.leaf_data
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

#[cfg(test)]
pub(crate) trait ProofLookup {
    fn lookup_proof(&self, block_hash: &bitcoin_hashes::sha256d::Hash) -> Option<&BlockProof>;
}

#[cfg(test)]
#[derive(Clone, Debug, Default)]
pub(crate) struct ProofStore {
    bridge_tip: Option<u32>,
    pruned_below: u32,
    by_hash: std::collections::HashMap<bitcoin_hashes::sha256d::Hash, u32>,
    by_height: std::collections::BTreeMap<u32, BlockProof>,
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
        self.by_height.insert(height, proof);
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
    fn lookup_proof(&self, block_hash: &bitcoin_hashes::sha256d::Hash) -> Option<&BlockProof> {
        assert_eq!(self.by_hash.len(), self.by_height.len());
        let tip = self.bridge_tip?;
        let &height = self.by_hash.get(block_hash)?;
        assert!(height >= self.pruned_below);
        if height > tip {
            return None;
        }
        let proof = self
            .by_height
            .get(&height)
            .expect("by_hash and by_height stay synchronized");
        assert_eq!(proof.block_hash(), *block_hash);
        Some(proof)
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
    let Some(proof) = store.lookup_proof(&request.block_hash()) else {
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

#[derive(Clone, Debug, PartialEq)]
pub struct UtreexoBridgeSnapshot {
    pub height: u32,
    pub block_hash: bitcoin_hashes::sha256d::Hash,
    pub num_leaves: u64,
    pub roots: Vec<Option<crate::utreexo::Hash>>,
    pub grid_blocks_used: u64,
    pub blocks_per_sec: f64,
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
    PrunedBlocks { tip_height: u32, prune_height: u64 },
    Storage(crate::storage::StorageError),
    Grid(crate::grid::GridError),
    Forest(crate::utreexo::GridForestError),
    CorruptBlockMeta { start_height: u32, end_height: u32 },
    CorruptBlock { height: u32 },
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
    snapshot: tokio::sync::watch::Receiver<UtreexoBridgeSnapshot>,
    queries: tokio::sync::mpsc::Sender<BridgeQuery>,
}

impl UtreexoBridgeHandle {
    pub fn snapshot(&self) -> UtreexoBridgeSnapshot {
        self.snapshot.borrow().clone()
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

struct BridgeResources {
    forest: crate::utreexo::GridForest<Box<dyn crate::storage::Storage>>,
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
        self.forest.tip().unwrap_or((0, self.genesis_hash))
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
        let num_leaves = self.forest.num_leaves();
        let roots = self.forest.roots()?;
        assert_eq!(
            roots.len(),
            crate::utreexo::root_count_for_leaves(num_leaves)
        );
        let blocks_per_sec = match &status {
            UtreexoBridgeStatus::Running => self.rate.last_rate,
            UtreexoBridgeStatus::Stopped(_) => 0.0,
        };
        Ok(UtreexoBridgeSnapshot {
            height,
            block_hash,
            num_leaves,
            roots,
            grid_blocks_used: self.forest.grid_blocks_used(),
            blocks_per_sec,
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
            let num_leaves = self.forest.num_leaves();
            let roots = self
                .forest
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
                .forest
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
                .forest
                .oldest_undo_height()
                .map_err(|error| UtreexoBridgeQueryError::Storage(error.to_string()))?;
            return Err(UtreexoBridgeQueryError::HeightOutsideUndoHistory {
                requested,
                oldest,
                tip: tip_height,
            });
        }
        match self
            .forest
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
                    .forest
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
        let mut storage = self.forest.into_grid().into_storage();
        storage.truncate_sectors(crate::storage::FileId::UtreexoGrid, 0)?;
        storage.sync(crate::storage::FileId::UtreexoGrid)?;
        let grid = crate::grid::Grid::open(
            storage,
            crate::storage::FileId::UtreexoGrid,
            self.grid_capacity,
        )?;
        let fresh = crate::utreexo::GridForest::open_with_config(grid, self.forest_config)?;
        assert_eq!(fresh.tip_height(), None);
        assert_eq!(fresh.num_leaves(), 0);
        let mut header_hashes = self.header_hashes;
        header_hashes.clear();
        header_hashes.push(self.genesis_hash);
        Ok(Self {
            forest: fresh,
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
                match resources.forest.rollback_block() {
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
            if !rebuilt && rewound_any && resources.forest.is_dirty() {
                resources.forest.checkpoint()?;
                resources.blocks_since_checkpoint = 0;
            }
            let (new_height, _) = resources.effective_tip();
            events.push(UtreexoBridgeEvent::Progress {
                height: new_height,
                blocks_per_sec: resources.rate.last_rate,
                grid_blocks: resources.forest.grid_blocks_used(),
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
                    .forest
                    .add_block(height_nz, &block, &raw_undo, |coin_height| {
                        let idx = usize::try_from(coin_height.get()).expect("u32 fits in usize");
                        resources.header_hashes.get(idx).copied()
                    }) {
                    Ok(_proof) => {}
                    Err(error @ crate::utreexo::GridForestError::BlockUpdate(_)) => {
                        let stale = {
                            let guard = crate::chain::lock_header_store(&store);
                            store_snapshot_stale(&guard, reorg_epoch)
                        };
                        if stale {
                            break;
                        }
                        return Err(error.into());
                    }
                    Err(error) => return Err(error.into()),
                }
                resources.header_hashes.push(expected_hash);
                let height_usize = usize::try_from(height_u32).expect("u32 fits in usize");
                assert_eq!(resources.header_hashes.len(), height_usize + 1);
                applied_blocks += 1;
                resources.blocks_since_checkpoint += 1;

                if let Some(cp) = &resources.checkpoint
                    && cp.height == height_u32
                {
                    let actual_leaves = resources.forest.num_leaves();
                    let actual_roots = resources.forest.roots()?;
                    if let Some(reason) =
                        checkpoint_mismatch_reason(cp, expected_hash, actual_leaves, &actual_roots)
                    {
                        events.push(UtreexoBridgeEvent::Checkpoint {
                            height: height_u32,
                            hash: expected_hash,
                            leaves: actual_leaves,
                            matched: false,
                        });
                        resources.forest.discard_uncommitted();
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
                    || resources.forest.dirty_entry_count()
                        >= resources.checkpoint_dirty_entries_max
                {
                    resources.forest.checkpoint()?;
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
            if caught_up && resources.forest.is_dirty() {
                resources.forest.checkpoint()?;
                resources.blocks_since_checkpoint = 0;
            }
            if applied_blocks > 0 {
                let now = std::time::Instant::now();
                let blocks_per_sec = resources.rate.record(applied_blocks, batch_started, now);
                events.push(UtreexoBridgeEvent::Progress {
                    height: tip_height,
                    blocks_per_sec,
                    grid_blocks: resources.forest.grid_blocks_used(),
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
            let file = crate::storage::PosixGridFile::open(
                &network_dir,
                crate::storage::FileId::UtreexoGrid,
            )?;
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
    ) -> Result<(Self, UtreexoBridgeHandle), UtreexoBridgeError> {
        assert!(grid_capacity >= crate::grid::GRID_BLOCKS_MIN);
        assert!(grid_capacity <= crate::grid::GRID_BLOCKS_MAX);
        assert!(checkpoint_blocks_max >= 1);
        assert!(checkpoint_dirty_entries_max >= 1);
        let genesis_hash = chain.network().genesis().hash();
        let forest = tokio::task::spawn_blocking(move || {
            let grid = crate::grid::Grid::open(
                storage,
                crate::storage::FileId::UtreexoGrid,
                grid_capacity,
            )?;
            let forest = if forest_config == crate::utreexo::GridForestConfig::DEFAULT {
                crate::utreexo::GridForest::open(grid)?
            } else {
                crate::utreexo::GridForest::open_with_config(grid, forest_config)?
            };
            Ok::<_, UtreexoBridgeError>(forest)
        })
        .await
        .map_err(|_| UtreexoBridgeError::new(UtreexoBridgeErrorKind::TaskFailed))??;

        let tip_height = forest.tip_height().unwrap_or(0);
        check_bridge_startup(&chain, tip_height).await?;

        let header_hashes = if tip_height == 0 {
            vec![genesis_hash]
        } else {
            Vec::new()
        };
        let resources = BridgeResources {
            forest,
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
        let runner = Self {
            chain,
            watch,
            snapshot_tx,
            queries: queries_rx,
            state: BridgeRunnerState::Idle(resources),
            _guard: std::sync::Arc::new(guard),
        };
        let handle = UtreexoBridgeHandle {
            snapshot: snapshot_rx,
            queries: queries_tx,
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
            let outcome = resources
                .forest
                .checkpoint()
                .map_err(UtreexoBridgeError::from)
                .and_then(|_| {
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
            && resources.forest.is_dirty()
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
                            BridgeRunnerState::Idle(resources) => resources.forest.is_dirty(),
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
            let err = super::UtreexoBridgeRunner::open(handle.clone(), dir.clone())
                .await
                .err()
                .unwrap();
            assert_eq!(err.kind(), &super::UtreexoBridgeErrorKind::NoStore);
            assert!(!grid_path.exists());

            let held_guard = handle.utreexo_bridge.clone().try_lock_owned().unwrap();
            let busy_err = super::UtreexoBridgeRunner::open(handle, dir.clone())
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
}
