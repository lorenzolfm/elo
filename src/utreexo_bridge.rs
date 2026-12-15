use crate::serialize::{Decode, Encode};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const V2_READ_BUF_LEN: usize = 4096;

const _: () = assert!(V2_READ_BUF_LEN > 0);

#[cfg_attr(
    not(any(test, fuzzing)),
    expect(
        dead_code,
        reason = "wired to bridge serving in follow-up slices of #123"
    )
)]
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

#[cfg_attr(
    not(any(test, fuzzing)),
    expect(
        dead_code,
        reason = "wired to bridge serving in follow-up slices of #123"
    )
)]
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct BlockProof {
    block_hash: bitcoin_hashes::sha256d::Hash,
    targets: Vec<u64>,
    proof_hashes: Vec<crate::utreexo::Hash>,
    leaf_data: Vec<crate::protocol::CompactLeafData>,
}

#[cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "wired to bridge serving in follow-up slices of #123"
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
        for pair in sorted_targets.windows(2) {
            if pair[0] == pair[1] {
                return Err(BridgeError::DuplicateTargetPosition(pair[0]));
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

    pub(crate) fn full_encoded_size(&self) -> usize {
        self.selected_encoded_size(&crate::protocol::GetUtreexoProof::all(self.block_hash))
    }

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

#[cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "wired to bridge serving in follow-up slices of #123"
    )
)]
pub(crate) trait ProofLookup {
    fn lookup_proof(&self, block_hash: &bitcoin_hashes::sha256d::Hash) -> Option<&BlockProof>;
}

#[cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "wired to bridge serving in follow-up slices of #123"
    )
)]
#[derive(Clone, Debug, Default)]
pub(crate) struct ProofStore {
    bridge_tip: Option<u32>,
    pruned_below: u32,
    by_hash: std::collections::HashMap<bitcoin_hashes::sha256d::Hash, u32>,
    by_height: std::collections::BTreeMap<u32, BlockProof>,
}

#[cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "wired to bridge serving in follow-up slices of #123"
    )
)]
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

#[cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "wired to bridge serving in follow-up slices of #123"
    )
)]
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum BridgeReply {
    Proof(crate::protocol::UtreexoProofMessage),
    NotFound(crate::protocol::NotFound),
}

#[cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "wired to bridge serving in follow-up slices of #123"
    )
)]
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

#[cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "wired to bridge serving in follow-up slices of #123"
    )
)]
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

#[cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "wired to bridge serving in follow-up slices of #123"
    )
)]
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

#[cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "wired to bridge serving in follow-up slices of #123"
    )
)]
#[derive(Debug)]
pub(crate) enum ConnectionError {
    Io(std::io::Error),
    Transport(crate::transport::Error),
    Ping(crate::serialize::Error),
    GetUtreexoProof(crate::protocol::GetUtreexoProofError),
}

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

impl std::error::Error for ConnectionError {}

#[cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "wired to bridge serving in follow-up slices of #123"
    )
)]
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

#[cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "wired to bridge serving in follow-up slices of #123"
    )
)]
#[derive(Debug)]
pub(crate) enum BridgeFraming {
    V1 {
        network: crate::chainparams::Network,
    },
    V2(Box<crate::transport::V2Transport>),
}

impl BridgeFraming {
    #[cfg_attr(
        not(test),
        expect(
            dead_code,
            reason = "wired to utreexo client in follow-up slices of #123"
        )
    )]
    pub(crate) fn wire_version(&self) -> crate::transport::WireVersion {
        match self {
            BridgeFraming::V1 { .. } => crate::transport::WireVersion::V1,
            BridgeFraming::V2(_) => crate::transport::WireVersion::V2,
        }
    }

    pub(crate) fn max_payload_len(&self, msg_type: crate::protocol::MessageType) -> usize {
        match self {
            BridgeFraming::V1 { .. } => crate::transport::PAYLOAD_LENGTH_MAX as usize,
            BridgeFraming::V2(transport) => transport.max_payload_len(msg_type),
        }
    }

    pub(crate) fn encode(
        &mut self,
        msg_type: crate::protocol::MessageType,
        payload: &[u8],
    ) -> Option<Vec<u8>> {
        match self {
            BridgeFraming::V1 { network } => {
                crate::transport::try_encode(*network, msg_type, payload)
            }
            BridgeFraming::V2(transport) => transport.try_encode(msg_type, payload),
        }
    }

    async fn read_message<S>(
        &mut self,
        stream: &mut S,
    ) -> Result<Option<crate::transport::Message>, ConnectionError>
    where
        S: tokio::io::AsyncRead + Unpin,
    {
        match self {
            BridgeFraming::V1 { network } => read_v1_message(stream, *network).await,
            BridgeFraming::V2(transport) => read_v2_message(stream, transport).await,
        }
    }
}

async fn read_v1_message<S>(
    stream: &mut S,
    network: crate::chainparams::Network,
) -> Result<Option<crate::transport::Message>, ConnectionError>
where
    S: tokio::io::AsyncRead + Unpin,
{
    let mut header_bytes = [0u8; crate::transport::MESSAGE_HEADER_SIZE];
    let mut filled = 0usize;
    while filled < header_bytes.len() {
        let count = stream
            .read(&mut header_bytes[filled..])
            .await
            .map_err(ConnectionError::Io)?;
        if count == 0 {
            if filled == 0 {
                return Ok(None);
            }
            return Err(ConnectionError::Io(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "truncated v1 frame header",
            )));
        }
        filled += count;
        assert!(filled <= header_bytes.len());
    }
    assert_eq!(filled, header_bytes.len());
    let header = crate::transport::decode_header(network, &header_bytes)
        .map_err(ConnectionError::Transport)?;
    let mut payload = vec![0u8; header.payload_length()];
    stream
        .read_exact(&mut payload)
        .await
        .map_err(ConnectionError::Io)?;
    let message =
        crate::transport::check_payload(header, payload).map_err(ConnectionError::Transport)?;
    Ok(Some(message))
}

async fn read_v2_message<S>(
    stream: &mut S,
    transport: &mut crate::transport::V2Transport,
) -> Result<Option<crate::transport::Message>, ConnectionError>
where
    S: tokio::io::AsyncRead + Unpin,
{
    let mut buf = [0u8; V2_READ_BUF_LEN];
    loop {
        if let Some(message) = transport
            .next_message()
            .map_err(ConnectionError::Transport)?
        {
            return Ok(Some(message));
        }
        let want = transport.next_read_len().min(buf.len());
        assert!(want > 0);
        let count = stream
            .read(&mut buf[..want])
            .await
            .map_err(ConnectionError::Io)?;
        if count == 0 {
            if transport.at_packet_boundary() {
                return Ok(None);
            }
            return Err(ConnectionError::Io(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "truncated v2 packet",
            )));
        }
        let mut slice = &buf[..count];
        if let Some(message) = transport
            .feed(&mut slice)
            .map_err(ConnectionError::Transport)?
        {
            assert!(slice.is_empty());
            return Ok(Some(message));
        }
        assert!(slice.is_empty());
    }
}

#[cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "wired to bridge serving in follow-up slices of #123"
    )
)]
pub(crate) async fn serve_connection<S>(
    mut stream: S,
    mut framing: BridgeFraming,
    store: &impl ProofLookup,
) -> Result<(), ConnectionError>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    let uproof_payload_len_max = framing.max_payload_len(crate::protocol::UPROOF);
    while let Some(message) = framing.read_message(&mut stream).await? {
        if let Some((reply_type, payload)) =
            handle_bridge_message_with_limit(store, uproof_payload_len_max, &message)?
        {
            let frame = framing
                .encode(reply_type, &payload)
                .expect("bridge reply fits transport payload limit");
            stream
                .write_all(&frame)
                .await
                .map_err(ConnectionError::Io)?;
            stream.flush().await.map_err(ConnectionError::Io)?;
        }
    }
    Ok(())
}

#[cfg_attr(
    not(any(test, fuzzing)),
    expect(
        dead_code,
        reason = "wired to bridge serving in follow-up slices of #123"
    )
)]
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

impl std::error::Error for AssemblyError {}

#[cfg_attr(
    not(any(test, fuzzing)),
    expect(
        dead_code,
        reason = "wired to bridge serving in follow-up slices of #123"
    )
)]
#[derive(Clone, Debug)]
pub(crate) struct PartialProofAssembler {
    block_hash: bitcoin_hashes::sha256d::Hash,
    targets: Option<Vec<u64>>,
    proof_hashes: Vec<Option<crate::utreexo::Hash>>,
    leaf_data: Vec<Option<crate::protocol::CompactLeafData>>,
}

#[cfg_attr(
    not(any(test, fuzzing)),
    expect(
        dead_code,
        reason = "wired to bridge serving in follow-up slices of #123"
    )
)]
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
        assert!(targets.windows(2).all(|pair| pair[0] < pair[1]));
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
        super::read_v1_message(stream, network)
            .await
            .unwrap()
            .expect("peer replied before closing")
    }

    async fn send_v2_request(
        stream: &mut tokio::net::TcpStream,
        client: &mut crate::transport::V2Transport,
        msg_type: crate::protocol::MessageType,
        payload: &[u8],
    ) {
        let packet = client.encode(msg_type, payload);
        stream.write_all(&packet).await.unwrap();
        stream.flush().await.unwrap();
    }

    async fn recv_v2_reply(
        stream: &mut tokio::net::TcpStream,
        client: &mut crate::transport::V2Transport,
    ) -> crate::transport::Message {
        super::read_v2_message(stream, client)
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
                super::serve_connection(stream, super::BridgeFraming::V1 { network }, &server_store)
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
            let (mut client_v2, server_v2) = v2_utreexo_pair(network);

            let server_store = store.clone();
            let server_task = tokio::spawn(async move {
                let (stream, _) = listener.accept().await.unwrap();
                super::serve_connection(
                    stream,
                    super::BridgeFraming::V2(Box::new(server_v2)),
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
                super::serve_connection(stream, super::BridgeFraming::V1 { network }, &server_store)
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
            assert!(matches!(
                super::read_v1_message(&mut truncated_v1, crate::chainparams::Network::Regtest)
                    .await,
                Err(super::ConnectionError::Io(error))
                    if error.kind() == std::io::ErrorKind::UnexpectedEof
            ));

            let (mut client_v2, mut server_v2) =
                v2_utreexo_pair(crate::chainparams::Network::Regtest);
            let pkt = client_v2.encode(crate::protocol::PING, &7u64.to_le_bytes());
            let mut truncated_v2 = &pkt[..5];
            assert!(matches!(
                super::read_v2_message(&mut truncated_v2, &mut server_v2).await,
                Err(super::ConnectionError::Io(error))
                    if error.kind() == std::io::ErrorKind::UnexpectedEof
            ));

            let (mut client_v2, mut server_v2) =
                v2_utreexo_pair(crate::chainparams::Network::Regtest);
            let pkt = client_v2.encode(crate::protocol::PING, &9u64.to_le_bytes());
            server_v2.push_unread(&pkt);
            let mut empty: &[u8] = &[];
            let buffered = super::read_v2_message(&mut empty, &mut server_v2)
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
        let mut client_v2 = crate::transport::V2Transport::new(init_kp.derive_cipher(
            &resp_pub,
            network,
            crate::bip324::Role::Initiator,
        ));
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
                    super::BridgeFraming::V2(Box::new(server_v2)),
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
            let mut server_v2 = crate::transport::V2Transport::with_utreexo(resp_kp.derive_cipher(
                &init_pub,
                network,
                crate::bip324::Role::Responder,
            ));

            let mut decoy = vec![0u8; crate::bip324::PACKET_EXPANSION + 3];
            client_cipher
                .encrypt(b"pad", &[], crate::bip324::PacketKind::Decoy, &mut decoy)
                .unwrap();
            let mut stream = decoy.as_slice();
            assert_eq!(
                super::read_v2_message(&mut stream, &mut server_v2)
                    .await
                    .unwrap(),
                None
            );

            let (mut client_v2, mut server_v2) = v2_utreexo_pair(network);
            let pkt = client_v2.encode(crate::protocol::PING, &7u64.to_le_bytes());
            server_v2.push_unread(&pkt[..5]);
            let mut empty: &[u8] = &[];
            assert!(matches!(
                super::read_v2_message(&mut empty, &mut server_v2).await,
                Err(super::ConnectionError::Io(error))
                    if error.kind() == std::io::ErrorKind::UnexpectedEof
            ));
        });
    }
}
