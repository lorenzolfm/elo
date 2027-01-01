use bitcoin_hashes::Hash;
use bitcoin_hashes::HashEngine;

pub const ELLSWIFT_PUBKEY_LEN: usize = secp256k1::constants::ELLSWIFT_ENCODING_SIZE;
pub const KEY_LEN: usize = 32;
pub const TAG_LEN: usize = 16;
pub(crate) const BLOCK_LEN: usize = 64;
const POLY1305_BLOCK_LEN: usize = 16;
pub const SESSION_ID_LEN: usize = 32;
pub const GARBAGE_TERMINATOR_LEN: usize = 16;
pub const LENGTH_LEN: usize = 3;
pub const HEADER_LEN: usize = 1;
pub(crate) const SEND_PREFIX_LEN_MAX: usize = 13;
pub const PACKET_EXPANSION: usize = LENGTH_LEN + HEADER_LEN + TAG_LEN;
pub const PACKET_CONTENTS_MAX: usize = (1 << 24) - 1;
const IGNORE_BIT: u8 = 0x80;
pub(crate) const REKEY_INTERVAL: std::num::NonZeroU32 =
    std::num::NonZeroU32::new(224).expect("REKEY_INTERVAL is non-zero");
const SALT_PREFIX: &[u8] = b"bitcoin_v2_shared_secret";
const CHACHA20_CONSTANTS: [u32; 4] = [0x6170_7865, 0x3320_646e, 0x7962_2d32, 0x6b20_6574];
const CHACHA20_PARALLEL_BLOCKS_U32: u32 = 4;
const CHACHA20_PARALLEL_BLOCKS: usize = CHACHA20_PARALLEL_BLOCKS_U32 as usize;
const CHACHA20_PARALLEL_LEN: usize = CHACHA20_PARALLEL_BLOCKS * BLOCK_LEN;
const POLY1305_PARALLEL_BLOCKS: usize = 4;
const POLY1305_PARALLEL_LEN: usize = POLY1305_PARALLEL_BLOCKS * POLY1305_BLOCK_LEN;
const POLY1305_MASK44: u64 = (1u64 << 44) - 1;
const POLY1305_MASK42: u64 = (1u64 << 42) - 1;
const POLY1305_FULL_BLOCK_HIBIT: u64 = 1u64 << 40;
const POLY1305_CARRY_MAX: u64 = 1u64 << 52;
const POLY1305_H1_REDUCED_MAX: u64 = 1u64 << 45;
const AEAD_STITCH_CHUNK_LEN: usize = 4096;
const POLY1305_PADDING: [u8; POLY1305_BLOCK_LEN] = [0u8; POLY1305_BLOCK_LEN];

const _: () = assert!(ELLSWIFT_PUBKEY_LEN == 64);
const _: () = assert!(usize::BITS >= u32::BITS);
const _: () = assert!(usize::BITS <= u64::BITS);
const _: () = assert!(KEY_LEN == size_of::<[u32; 8]>());
const _: () = assert!(POLY1305_BLOCK_LEN.is_power_of_two());
const _: () = assert!(CHACHA20_PARALLEL_BLOCKS == 4);
const _: () = assert!(CHACHA20_PARALLEL_LEN == 256);
const _: () = assert!(POLY1305_PARALLEL_LEN == 64);
const _: () = assert!(POLY1305_FULL_BLOCK_HIBIT < POLY1305_MASK42);
const _: () = assert!(POLY1305_CARRY_MAX <= (u64::MAX - POLY1305_MASK44) / 5);
const _: () = assert!(
    POLY1305_MASK44 + ((POLY1305_MASK44 + POLY1305_CARRY_MAX * 5) >> 44) < POLY1305_H1_REDUCED_MAX
);
const _: () = assert!(AEAD_STITCH_CHUNK_LEN.is_multiple_of(CHACHA20_PARALLEL_LEN));
const _: () = assert!(AEAD_STITCH_CHUNK_LEN.is_multiple_of(POLY1305_PARALLEL_LEN));
const _: () = assert!(PACKET_EXPANSION == 20);
const _: () = assert!(SEND_PREFIX_LEN_MAX == 13);
const _: () = assert!(PACKET_CONTENTS_MAX == 0x00ff_ffff);
const _: () = assert!(REKEY_INTERVAL.get() == 224);
const _: () = assert!(GARBAGE_TERMINATOR_LEN * 2 == KEY_LEN);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    LengthMismatch { expected: usize, actual: usize },
    ContentsTooLong { length: usize },
    AuthenticationFailed,
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Error::LengthMismatch { expected, actual } => {
                write!(
                    f,
                    "buffer length {actual} does not match expected {expected}"
                )
            }
            Error::ContentsTooLong { length } => {
                write!(
                    f,
                    "packet contents length {length} exceeds maximum {PACKET_CONTENTS_MAX}"
                )
            }
            Error::AuthenticationFailed => write!(f, "poly1305 authentication tag mismatch"),
        }
    }
}

impl std::error::Error for Error {}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Nonce96 {
    pub(crate) first: u32,
    pub(crate) second: u64,
}

pub(crate) struct ChaCha20 {
    input: [u32; 12],
    buffer: [u8; BLOCK_LEN],
    buffer_left: usize,
}

fn key_to_words(key: &[u8; KEY_LEN]) -> [u32; 8] {
    let mut words = [0u32; 8];
    let (chunks, remainder) = key.as_chunks::<4>();
    assert!(remainder.is_empty());
    assert_eq!(chunks.len(), words.len());
    for (word, chunk) in words.iter_mut().zip(chunks) {
        *word = u32::from_le_bytes(*chunk);
    }
    words
}

#[inline(always)]
fn add4(a: [u32; 4], b: [u32; 4]) -> [u32; 4] {
    [
        a[0].wrapping_add(b[0]),
        a[1].wrapping_add(b[1]),
        a[2].wrapping_add(b[2]),
        a[3].wrapping_add(b[3]),
    ]
}

#[inline(always)]
fn xor4(a: [u32; 4], b: [u32; 4]) -> [u32; 4] {
    [a[0] ^ b[0], a[1] ^ b[1], a[2] ^ b[2], a[3] ^ b[3]]
}

#[inline(always)]
fn rotl4(a: [u32; 4], rot: u32) -> [u32; 4] {
    [
        a[0].rotate_left(rot),
        a[1].rotate_left(rot),
        a[2].rotate_left(rot),
        a[3].rotate_left(rot),
    ]
}

#[inline(always)]
fn chacha20_double_round(
    r0: &mut [u32; 4],
    r1: &mut [u32; 4],
    r2: &mut [u32; 4],
    r3: &mut [u32; 4],
) {
    *r0 = add4(*r0, *r1);
    *r3 = rotl4(xor4(*r3, *r0), 16);
    *r2 = add4(*r2, *r3);
    *r1 = rotl4(xor4(*r1, *r2), 12);
    *r0 = add4(*r0, *r1);
    *r3 = rotl4(xor4(*r3, *r0), 8);
    *r2 = add4(*r2, *r3);
    *r1 = rotl4(xor4(*r1, *r2), 7);

    *r1 = [r1[1], r1[2], r1[3], r1[0]];
    *r2 = [r2[2], r2[3], r2[0], r2[1]];
    *r3 = [r3[3], r3[0], r3[1], r3[2]];

    *r0 = add4(*r0, *r1);
    *r3 = rotl4(xor4(*r3, *r0), 16);
    *r2 = add4(*r2, *r3);
    *r1 = rotl4(xor4(*r1, *r2), 12);
    *r0 = add4(*r0, *r1);
    *r3 = rotl4(xor4(*r3, *r0), 8);
    *r2 = add4(*r2, *r3);
    *r1 = rotl4(xor4(*r1, *r2), 7);

    *r1 = [r1[3], r1[0], r1[1], r1[2]];
    *r2 = [r2[2], r2[3], r2[0], r2[1]];
    *r3 = [r3[1], r3[2], r3[3], r3[0]];
}

#[inline(always)]
fn chacha20_block_rows(
    key_row0: [u32; 4],
    key_row1: [u32; 4],
    counter_row: [u32; 4],
) -> [[u32; 4]; 4] {
    let mut r0 = CHACHA20_CONSTANTS;
    let mut r1 = key_row0;
    let mut r2 = key_row1;
    let mut r3 = counter_row;

    chacha20_double_round(&mut r0, &mut r1, &mut r2, &mut r3);
    chacha20_double_round(&mut r0, &mut r1, &mut r2, &mut r3);
    chacha20_double_round(&mut r0, &mut r1, &mut r2, &mut r3);
    chacha20_double_round(&mut r0, &mut r1, &mut r2, &mut r3);
    chacha20_double_round(&mut r0, &mut r1, &mut r2, &mut r3);
    chacha20_double_round(&mut r0, &mut r1, &mut r2, &mut r3);
    chacha20_double_round(&mut r0, &mut r1, &mut r2, &mut r3);
    chacha20_double_round(&mut r0, &mut r1, &mut r2, &mut r3);
    chacha20_double_round(&mut r0, &mut r1, &mut r2, &mut r3);
    chacha20_double_round(&mut r0, &mut r1, &mut r2, &mut r3);

    [
        add4(r0, CHACHA20_CONSTANTS),
        add4(r1, key_row0),
        add4(r2, key_row1),
        add4(r3, counter_row),
    ]
}

#[inline(always)]
fn load_u32x4(bytes: &[u8; 16]) -> [u32; 4] {
    let (words, remainder) = bytes.as_chunks::<4>();
    assert!(remainder.is_empty());
    [
        u32::from_le_bytes(words[0]),
        u32::from_le_bytes(words[1]),
        u32::from_le_bytes(words[2]),
        u32::from_le_bytes(words[3]),
    ]
}

#[inline(always)]
fn store_u32x4(bytes: &mut [u8; 16], row: [u32; 4]) {
    let (words, remainder) = bytes.as_chunks_mut::<4>();
    assert!(remainder.is_empty());
    words[0] = row[0].to_le_bytes();
    words[1] = row[1].to_le_bytes();
    words[2] = row[2].to_le_bytes();
    words[3] = row[3].to_le_bytes();
}

#[inline(always)]
fn write_block_rows(rows: &[[u32; 4]; 4], output: &mut [u8; BLOCK_LEN]) {
    let (out_rows, remainder) = output.as_chunks_mut::<16>();
    assert!(remainder.is_empty());
    store_u32x4(&mut out_rows[0], rows[0]);
    store_u32x4(&mut out_rows[1], rows[1]);
    store_u32x4(&mut out_rows[2], rows[2]);
    store_u32x4(&mut out_rows[3], rows[3]);
}

#[inline(always)]
fn xor_block_rows_same_len(
    rows: &[[u32; 4]; 4],
    input: &[u8; BLOCK_LEN],
    output: &mut [u8; BLOCK_LEN],
) {
    let (in_rows, in_remainder) = input.as_chunks::<16>();
    let (out_rows, out_remainder) = output.as_chunks_mut::<16>();
    assert!(in_remainder.is_empty());
    assert!(out_remainder.is_empty());
    store_u32x4(&mut out_rows[0], xor4(load_u32x4(&in_rows[0]), rows[0]));
    store_u32x4(&mut out_rows[1], xor4(load_u32x4(&in_rows[1]), rows[1]));
    store_u32x4(&mut out_rows[2], xor4(load_u32x4(&in_rows[2]), rows[2]));
    store_u32x4(&mut out_rows[3], xor4(load_u32x4(&in_rows[3]), rows[3]));
}

#[inline(always)]
fn xor_block_rows_in_place(rows: &[[u32; 4]; 4], data: &mut [u8; BLOCK_LEN]) {
    let (data_rows, remainder) = data.as_chunks_mut::<16>();
    assert!(remainder.is_empty());
    let r0 = xor4(load_u32x4(&data_rows[0]), rows[0]);
    store_u32x4(&mut data_rows[0], r0);
    let r1 = xor4(load_u32x4(&data_rows[1]), rows[1]);
    store_u32x4(&mut data_rows[1], r1);
    let r2 = xor4(load_u32x4(&data_rows[2]), rows[2]);
    store_u32x4(&mut data_rows[2], r2);
    let r3 = xor4(load_u32x4(&data_rows[3]), rows[3]);
    store_u32x4(&mut data_rows[3], r3);
}

fn xor_same_len(input: &[u8], keystream: &[u8], output: &mut [u8]) {
    assert_eq!(input.len(), output.len());
    assert_eq!(input.len(), keystream.len());
    let (in_words, in_tail) = input.as_chunks::<8>();
    let (ks_words, ks_tail) = keystream.as_chunks::<8>();
    let (out_words, out_tail) = output.as_chunks_mut::<8>();
    for ((dst, src), key) in out_words.iter_mut().zip(in_words).zip(ks_words) {
        *dst = (u64::from_le_bytes(*src) ^ u64::from_le_bytes(*key)).to_le_bytes();
    }
    for ((dst, src), key) in out_tail.iter_mut().zip(in_tail).zip(ks_tail) {
        *dst = *src ^ *key;
    }
}

fn xor_in_place(data: &mut [u8], keystream: &[u8]) {
    assert_eq!(data.len(), keystream.len());
    let (data_words, data_tail) = data.as_chunks_mut::<8>();
    let (ks_words, ks_tail) = keystream.as_chunks::<8>();
    for (dst, key) in data_words.iter_mut().zip(ks_words) {
        *dst = (u64::from_le_bytes(*dst) ^ u64::from_le_bytes(*key)).to_le_bytes();
    }
    for (dst, key) in data_tail.iter_mut().zip(ks_tail) {
        *dst ^= *key;
    }
}

trait SingleSliceOp {
    fn apply_slice(target: &mut [u8], keystream: &[u8]);
    fn apply_block_rows(rows: &[[u32; 4]; 4], block: &mut [u8; BLOCK_LEN]);
}

struct KeystreamOp;

impl SingleSliceOp for KeystreamOp {
    #[inline(always)]
    fn apply_slice(target: &mut [u8], keystream: &[u8]) {
        assert_eq!(target.len(), keystream.len());
        target.copy_from_slice(keystream);
    }

    #[inline(always)]
    fn apply_block_rows(rows: &[[u32; 4]; 4], block: &mut [u8; BLOCK_LEN]) {
        write_block_rows(rows, block);
    }
}

struct InPlaceOp;

impl SingleSliceOp for InPlaceOp {
    #[inline(always)]
    fn apply_slice(target: &mut [u8], keystream: &[u8]) {
        xor_in_place(target, keystream);
    }

    #[inline(always)]
    fn apply_block_rows(rows: &[[u32; 4]; 4], block: &mut [u8; BLOCK_LEN]) {
        xor_block_rows_in_place(rows, block);
    }
}

trait ChaCha20Target<'a>: Sized {
    type Block;

    fn len(&self) -> usize;

    #[inline(always)]
    fn is_empty(&self) -> bool {
        self.len() == 0
    }

    fn split_at(self, mid: usize) -> (Self, Self);
    fn apply_slice(self, keystream: &[u8]);
    fn apply_block_rows(rows: &[[u32; 4]; 4], block: Self::Block);
    fn split_blocks(
        self,
    ) -> (
        impl ExactSizeIterator<Item = [Self::Block; CHACHA20_PARALLEL_BLOCKS]>,
        impl ExactSizeIterator<Item = Self::Block>,
        Self,
    );
}

struct SingleSliceTarget<'a, Op> {
    data: &'a mut [u8],
    _op: std::marker::PhantomData<Op>,
}

impl<'a, Op> SingleSliceTarget<'a, Op> {
    #[inline(always)]
    fn new(data: &'a mut [u8]) -> Self {
        Self {
            data,
            _op: std::marker::PhantomData,
        }
    }
}

impl<'a, Op: SingleSliceOp> ChaCha20Target<'a> for SingleSliceTarget<'a, Op> {
    type Block = &'a mut [u8; BLOCK_LEN];

    #[inline(always)]
    fn len(&self) -> usize {
        self.data.len()
    }

    #[inline(always)]
    fn split_at(self, mid: usize) -> (Self, Self) {
        let (head, tail) = self.data.split_at_mut(mid);
        (Self::new(head), Self::new(tail))
    }

    #[inline(always)]
    fn apply_slice(self, keystream: &[u8]) {
        Op::apply_slice(self.data, keystream);
    }

    #[inline(always)]
    fn apply_block_rows(rows: &[[u32; 4]; 4], block: Self::Block) {
        Op::apply_block_rows(rows, block);
    }

    #[inline(always)]
    fn split_blocks(
        self,
    ) -> (
        impl ExactSizeIterator<Item = [Self::Block; CHACHA20_PARALLEL_BLOCKS]>,
        impl ExactSizeIterator<Item = Self::Block>,
        Self,
    ) {
        let (blocks, tail) = self.data.as_chunks_mut::<BLOCK_LEN>();
        let (parallel, single) = blocks.as_chunks_mut::<CHACHA20_PARALLEL_BLOCKS>();
        (
            parallel.iter_mut().map(|group| group.each_mut()),
            single.iter_mut(),
            Self::new(tail),
        )
    }
}

struct SameLenTarget<'a> {
    input: &'a [u8],
    output: &'a mut [u8],
}

impl<'a> SameLenTarget<'a> {
    #[inline(always)]
    fn new(input: &'a [u8], output: &'a mut [u8]) -> Self {
        assert_eq!(input.len(), output.len());
        Self { input, output }
    }
}

impl<'a> ChaCha20Target<'a> for SameLenTarget<'a> {
    type Block = (&'a [u8; BLOCK_LEN], &'a mut [u8; BLOCK_LEN]);

    #[inline(always)]
    fn len(&self) -> usize {
        assert_eq!(self.input.len(), self.output.len());
        self.output.len()
    }

    #[inline(always)]
    fn split_at(self, mid: usize) -> (Self, Self) {
        let (input_head, input_tail) = self.input.split_at(mid);
        let (output_head, output_tail) = self.output.split_at_mut(mid);
        (
            Self::new(input_head, output_head),
            Self::new(input_tail, output_tail),
        )
    }

    #[inline(always)]
    fn apply_slice(self, keystream: &[u8]) {
        xor_same_len(self.input, keystream, self.output);
    }

    #[inline(always)]
    fn apply_block_rows(rows: &[[u32; 4]; 4], block: Self::Block) {
        xor_block_rows_same_len(rows, block.0, block.1);
    }

    #[inline(always)]
    fn split_blocks(
        self,
    ) -> (
        impl ExactSizeIterator<Item = [Self::Block; CHACHA20_PARALLEL_BLOCKS]>,
        impl ExactSizeIterator<Item = Self::Block>,
        Self,
    ) {
        let (input_blocks, input_tail) = self.input.as_chunks::<BLOCK_LEN>();
        let (output_blocks, output_tail) = self.output.as_chunks_mut::<BLOCK_LEN>();
        assert_eq!(input_blocks.len(), output_blocks.len());
        assert_eq!(input_tail.len(), output_tail.len());
        let (input_parallel, input_single) = input_blocks.as_chunks::<CHACHA20_PARALLEL_BLOCKS>();
        let (output_parallel, output_single) =
            output_blocks.as_chunks_mut::<CHACHA20_PARALLEL_BLOCKS>();
        assert_eq!(input_parallel.len(), output_parallel.len());
        assert_eq!(input_single.len(), output_single.len());
        let parallel_groups = input_parallel.iter().zip(output_parallel.iter_mut()).map(
            |(input_group, output_group)| {
                let [i0, i1, i2, i3] = input_group;
                let [o0, o1, o2, o3] = output_group;
                [(i0, o0), (i1, o1), (i2, o2), (i3, o3)]
            },
        );
        (
            parallel_groups,
            input_single.iter().zip(output_single.iter_mut()),
            Self::new(input_tail, output_tail),
        )
    }
}

impl ChaCha20 {
    pub(crate) fn new(key: &[u8; KEY_LEN]) -> Self {
        let mut cipher = Self {
            input: [0u32; 12],
            buffer: [0u8; BLOCK_LEN],
            buffer_left: 0,
        };
        cipher.set_key(key);
        cipher
    }

    pub(crate) fn set_key(&mut self, key: &[u8; KEY_LEN]) {
        let words = key_to_words(key);
        self.input[..8].copy_from_slice(&words);
        self.input[8..].fill(0);
        self.buffer.fill(0);
        self.buffer_left = 0;
    }

    pub(crate) fn seek(&mut self, nonce: Nonce96, block_counter: u32) {
        let [b0, b1, b2, b3, b4, b5, b6, b7] = nonce.second.to_le_bytes();
        self.input[8] = block_counter;
        self.input[9] = nonce.first;
        self.input[10] = u32::from_le_bytes([b0, b1, b2, b3]);
        self.input[11] = u32::from_le_bytes([b4, b5, b6, b7]);
        self.buffer.fill(0);
        self.buffer_left = 0;
    }

    #[inline(always)]
    fn key_rows(&self) -> ([u32; 4], [u32; 4]) {
        (
            [self.input[0], self.input[1], self.input[2], self.input[3]],
            [self.input[4], self.input[5], self.input[6], self.input[7]],
        )
    }

    #[inline(always)]
    fn advance_counter(&mut self, blocks: u32) {
        assert!(blocks > 0);
        let (next_counter, overflow) = self.input[8].overflowing_add(blocks);
        self.input[8] = next_counter;
        self.input[9] = self.input[9].wrapping_add(u32::from(overflow));
    }

    #[inline(always)]
    fn block_counter_row(&self, offset: u32) -> [u32; 4] {
        assert!(offset < CHACHA20_PARALLEL_BLOCKS_U32);
        let (counter, overflow) = self.input[8].overflowing_add(offset);
        [
            counter,
            self.input[9].wrapping_add(u32::from(overflow)),
            self.input[10],
            self.input[11],
        ]
    }

    fn next_block(&mut self) -> [u8; BLOCK_LEN] {
        let (k0, k1) = self.key_rows();
        let rows = chacha20_block_rows(k0, k1, self.block_counter_row(0));
        let mut out = [0u8; BLOCK_LEN];
        write_block_rows(&rows, &mut out);
        self.advance_counter(1);
        out
    }

    #[inline]
    fn stream_bytes<'a, T: ChaCha20Target<'a>>(&mut self, target: T) {
        assert!(self.buffer_left < BLOCK_LEN);

        let total_len = target.len();
        let reuse = self.buffer_left.min(total_len);
        let (reused, rest) = target.split_at(reuse);
        assert_eq!(reused.len(), reuse);
        assert_eq!(rest.len(), total_len - reuse);
        if !reused.is_empty() {
            let start = BLOCK_LEN - self.buffer_left;
            reused.apply_slice(&self.buffer[start..start + reuse]);
            self.buffer_left -= reuse;
        }

        if !rest.is_empty() {
            assert_eq!(self.buffer_left, 0);
            let rest_len = rest.len();
            let (k0, k1) = self.key_rows();
            let (parallel_groups, single_blocks, tail) = rest.split_blocks();
            assert!(single_blocks.len() < CHACHA20_PARALLEL_BLOCKS);
            assert!(tail.len() < BLOCK_LEN);
            assert_eq!(
                parallel_groups.len() * CHACHA20_PARALLEL_LEN
                    + single_blocks.len() * BLOCK_LEN
                    + tail.len(),
                rest_len
            );

            for group in parallel_groups {
                for (lane, block) in group.into_iter().enumerate() {
                    let lane_offset = u32::try_from(lane).expect("lane fits in u32");
                    let rows = chacha20_block_rows(k0, k1, self.block_counter_row(lane_offset));
                    T::apply_block_rows(&rows, block);
                }
                self.advance_counter(CHACHA20_PARALLEL_BLOCKS_U32);
            }

            for block in single_blocks {
                let rows = chacha20_block_rows(k0, k1, self.block_counter_row(0));
                T::apply_block_rows(&rows, block);
                self.advance_counter(1);
            }

            if !tail.is_empty() {
                assert_eq!(self.buffer_left, 0);
                self.buffer = self.next_block();
                let tail_len = tail.len();
                tail.apply_slice(&self.buffer[..tail_len]);
                self.buffer_left = BLOCK_LEN - tail_len;
            }
        }

        assert!(self.buffer_left < BLOCK_LEN);
    }

    pub(crate) fn keystream(&mut self, output: &mut [u8]) {
        self.stream_bytes(SingleSliceTarget::<KeystreamOp>::new(output));
    }

    fn crypt_same_len(&mut self, input: &[u8], output: &mut [u8]) {
        self.stream_bytes(SameLenTarget::new(input, output));
    }

    fn crypt_in_place(&mut self, data: &mut [u8]) {
        self.stream_bytes(SingleSliceTarget::<InPlaceOp>::new(data));
    }

    #[cfg(any(test, fuzzing))]
    pub(crate) fn crypt(&mut self, input: &[u8], output: &mut [u8]) -> Result<(), Error> {
        if input.len() != output.len() {
            return Err(Error::LengthMismatch {
                expected: input.len(),
                actual: output.len(),
            });
        }
        self.crypt_same_len(input, output);
        Ok(())
    }
}

#[derive(Clone, Copy)]
enum Poly1305BlockKind {
    Full,
    FinalPartial,
}

impl Poly1305BlockKind {
    #[inline(always)]
    const fn hibit(self) -> u64 {
        match self {
            Self::Full => POLY1305_FULL_BLOCK_HIBIT,
            Self::FinalPartial => 0,
        }
    }
}

#[derive(Clone, Copy)]
struct Poly1305Power {
    r0: u64,
    r1: u64,
    r2: u64,
    s1: u64,
    s2: u64,
}

struct Poly1305Powers {
    r2: Poly1305Power,
    r3: Poly1305Power,
    r4: Poly1305Power,
}

impl Poly1305Powers {
    fn new(r1: &Poly1305Power) -> Self {
        let r2 = r1.mul(r1);
        let r3 = r2.mul(r1);
        let r4 = r2.mul(&r2);
        Self { r2, r3, r4 }
    }
}

#[inline(always)]
fn reduce_poly1305_u128(d0: u128, d1: u128, d2: u128) -> [u64; 3] {
    let c = d0 >> 44;
    let mut h0 = (d0 as u64) & POLY1305_MASK44;
    let d1 = d1 + c;
    let c = d1 >> 44;
    let mut h1 = (d1 as u64) & POLY1305_MASK44;
    let d2 = d2 + c;
    let carry = u64::try_from(d2 >> 42).expect("poly1305 carry fits in u64");
    assert!(carry < POLY1305_CARRY_MAX);
    let h2 = (d2 as u64) & POLY1305_MASK42;
    h0 += carry * 5;
    let c = h0 >> 44;
    h0 &= POLY1305_MASK44;
    h1 += c;
    assert!(h0 <= POLY1305_MASK44);
    assert!(h1 < POLY1305_H1_REDUCED_MAX);
    assert!(h2 <= POLY1305_MASK42);
    [h0, h1, h2]
}

fn carry_poly1305_limbs(limbs: [u64; 3]) -> [u64; 3] {
    let [mut h0, mut h1, mut h2] = limbs;
    assert!(h0 <= POLY1305_MASK44);
    assert!(h1 < POLY1305_H1_REDUCED_MAX);
    assert!(h2 <= POLY1305_MASK42);

    let c = h1 >> 44;
    h1 &= POLY1305_MASK44;
    h2 += c;
    let c = h2 >> 42;
    h2 &= POLY1305_MASK42;
    h0 += c * 5;
    let c = h0 >> 44;
    h0 &= POLY1305_MASK44;
    h1 += c;
    let c = h1 >> 44;
    h1 &= POLY1305_MASK44;
    h2 += c;

    assert!(h0 <= POLY1305_MASK44);
    assert!(h1 <= POLY1305_MASK44);
    assert!(h2 <= POLY1305_MASK42);
    [h0, h1, h2]
}

#[inline(always)]
fn decode_poly1305_block(block: &[u8; POLY1305_BLOCK_LEN], kind: Poly1305BlockKind) -> [u64; 3] {
    let lo = u64::from_le_bytes([
        block[0], block[1], block[2], block[3], block[4], block[5], block[6], block[7],
    ]);
    let hi = u64::from_le_bytes([
        block[8], block[9], block[10], block[11], block[12], block[13], block[14], block[15],
    ]);
    let m0 = lo & POLY1305_MASK44;
    let m1 = ((lo >> 44) | (hi << 20)) & POLY1305_MASK44;
    let m2 = (hi >> 24) | kind.hibit();
    [m0, m1, m2]
}

impl Poly1305Power {
    fn from_limbs(r0: u64, r1: u64, r2: u64) -> Self {
        assert!(r0 <= POLY1305_MASK44);
        assert!(r1 <= POLY1305_MASK44);
        assert!(r2 <= POLY1305_MASK42);
        Self {
            r0,
            r1,
            r2,
            s1: r1 * 20,
            s2: r2 * 20,
        }
    }

    fn mul(&self, rhs: &Self) -> Self {
        let d0 = u128::from(self.r0) * u128::from(rhs.r0)
            + u128::from(self.r1) * u128::from(rhs.s2)
            + u128::from(self.r2) * u128::from(rhs.s1);
        let d1 = u128::from(self.r0) * u128::from(rhs.r1)
            + u128::from(self.r1) * u128::from(rhs.r0)
            + u128::from(self.r2) * u128::from(rhs.s2);
        let d2 = u128::from(self.r0) * u128::from(rhs.r2)
            + u128::from(self.r1) * u128::from(rhs.r1)
            + u128::from(self.r2) * u128::from(rhs.r0);

        let [h0, h1, h2] = carry_poly1305_limbs(reduce_poly1305_u128(d0, d1, d2));
        Self::from_limbs(h0, h1, h2)
    }
}

fn poly1305_process_four_blocks(
    h: [u64; 3],
    chunk: &[u8; POLY1305_PARALLEL_LEN],
    r1: &Poly1305Power,
    powers: &Poly1305Powers,
) -> [u64; 3] {
    let (blocks, remainder) = chunk.as_chunks::<POLY1305_BLOCK_LEN>();
    assert!(remainder.is_empty());
    assert_eq!(blocks.len(), POLY1305_PARALLEL_BLOCKS);
    let p4 = &powers.r4;
    let p3 = &powers.r3;
    let p2 = &powers.r2;
    let p1 = r1;
    let [m0_0, m0_1, m0_2] = decode_poly1305_block(&blocks[0], Poly1305BlockKind::Full);
    let [m1_0, m1_1, m1_2] = decode_poly1305_block(&blocks[1], Poly1305BlockKind::Full);
    let [m2_0, m2_1, m2_2] = decode_poly1305_block(&blocks[2], Poly1305BlockKind::Full);
    let [m3_0, m3_1, m3_2] = decode_poly1305_block(&blocks[3], Poly1305BlockKind::Full);

    let a0 = h[0] + m0_0;
    let a1 = h[1] + m0_1;
    let a2 = h[2] + m0_2;

    let d0 = u128::from(a0) * u128::from(p4.r0)
        + u128::from(a1) * u128::from(p4.s2)
        + u128::from(a2) * u128::from(p4.s1)
        + u128::from(m1_0) * u128::from(p3.r0)
        + u128::from(m1_1) * u128::from(p3.s2)
        + u128::from(m1_2) * u128::from(p3.s1)
        + u128::from(m2_0) * u128::from(p2.r0)
        + u128::from(m2_1) * u128::from(p2.s2)
        + u128::from(m2_2) * u128::from(p2.s1)
        + u128::from(m3_0) * u128::from(p1.r0)
        + u128::from(m3_1) * u128::from(p1.s2)
        + u128::from(m3_2) * u128::from(p1.s1);

    let d1 = u128::from(a0) * u128::from(p4.r1)
        + u128::from(a1) * u128::from(p4.r0)
        + u128::from(a2) * u128::from(p4.s2)
        + u128::from(m1_0) * u128::from(p3.r1)
        + u128::from(m1_1) * u128::from(p3.r0)
        + u128::from(m1_2) * u128::from(p3.s2)
        + u128::from(m2_0) * u128::from(p2.r1)
        + u128::from(m2_1) * u128::from(p2.r0)
        + u128::from(m2_2) * u128::from(p2.s2)
        + u128::from(m3_0) * u128::from(p1.r1)
        + u128::from(m3_1) * u128::from(p1.r0)
        + u128::from(m3_2) * u128::from(p1.s2);

    let d2 = u128::from(a0) * u128::from(p4.r2)
        + u128::from(a1) * u128::from(p4.r1)
        + u128::from(a2) * u128::from(p4.r0)
        + u128::from(m1_0) * u128::from(p3.r2)
        + u128::from(m1_1) * u128::from(p3.r1)
        + u128::from(m1_2) * u128::from(p3.r0)
        + u128::from(m2_0) * u128::from(p2.r2)
        + u128::from(m2_1) * u128::from(p2.r1)
        + u128::from(m2_2) * u128::from(p2.r0)
        + u128::from(m3_0) * u128::from(p1.r2)
        + u128::from(m3_1) * u128::from(p1.r1)
        + u128::from(m3_2) * u128::from(p1.r0);

    reduce_poly1305_u128(d0, d1, d2)
}

pub(crate) struct Poly1305 {
    r: Poly1305Power,
    powers: Option<Poly1305Powers>,
    h: [u64; 3],
    pad: u128,
    buffer: [u8; POLY1305_BLOCK_LEN],
    leftover: usize,
}

impl Poly1305 {
    pub(crate) fn new(key: &[u8; KEY_LEN]) -> Self {
        let [
            k0,
            k1,
            k2,
            k3,
            k4,
            k5,
            k6,
            k7,
            k8,
            k9,
            k10,
            k11,
            k12,
            k13,
            k14,
            k15,
            s0,
            s1,
            s2,
            s3,
            s4,
            s5,
            s6,
            s7,
            s8,
            s9,
            s10,
            s11,
            s12,
            s13,
            s14,
            s15,
        ] = *key;

        let r_val = u128::from_le_bytes([
            k0, k1, k2, k3, k4, k5, k6, k7, k8, k9, k10, k11, k12, k13, k14, k15,
        ]) & 0x0fff_fffc_0fff_fffc_0fff_fffc_0fff_ffff;
        let r = Poly1305Power::from_limbs(
            (r_val as u64) & POLY1305_MASK44,
            ((r_val >> 44) as u64) & POLY1305_MASK44,
            u64::try_from(r_val >> 88).expect("clamped r top limb fits in u64"),
        );
        let pad = u128::from_le_bytes([
            s0, s1, s2, s3, s4, s5, s6, s7, s8, s9, s10, s11, s12, s13, s14, s15,
        ]);

        Self {
            r,
            powers: None,
            h: [0u64; 3],
            pad,
            buffer: [0u8; POLY1305_BLOCK_LEN],
            leftover: 0,
        }
    }

    fn process_block(&mut self, block: &[u8; POLY1305_BLOCK_LEN], kind: Poly1305BlockKind) {
        let [m0, m1, m2] = decode_poly1305_block(block, kind);
        let h0 = self.h[0] + m0;
        let h1 = self.h[1] + m1;
        let h2 = self.h[2] + m2;
        let r = &self.r;

        let d0 = u128::from(h0) * u128::from(r.r0)
            + u128::from(h1) * u128::from(r.s2)
            + u128::from(h2) * u128::from(r.s1);
        let d1 = u128::from(h0) * u128::from(r.r1)
            + u128::from(h1) * u128::from(r.r0)
            + u128::from(h2) * u128::from(r.s2);
        let d2 = u128::from(h0) * u128::from(r.r2)
            + u128::from(h1) * u128::from(r.r1)
            + u128::from(h2) * u128::from(r.r0);

        self.h = reduce_poly1305_u128(d0, d1, d2);
    }

    pub(crate) fn update(&mut self, mut msg: &[u8]) {
        assert!(self.leftover < POLY1305_BLOCK_LEN);
        if self.leftover != 0 {
            let want = (POLY1305_BLOCK_LEN - self.leftover).min(msg.len());
            self.buffer[self.leftover..self.leftover + want].copy_from_slice(&msg[..want]);
            self.leftover += want;
            msg = &msg[want..];
            if self.leftover < POLY1305_BLOCK_LEN {
                return;
            }
            let block = self.buffer;
            self.process_block(&block, Poly1305BlockKind::Full);
            self.leftover = 0;
        }

        let (par_chunks, par_tail) = msg.as_chunks::<POLY1305_PARALLEL_LEN>();
        if !par_chunks.is_empty() {
            let r1 = &self.r;
            let powers = self.powers.get_or_insert_with(|| Poly1305Powers::new(r1));
            for chunk in par_chunks {
                self.h = poly1305_process_four_blocks(self.h, chunk, r1, powers);
            }
        }

        let (blocks, tail) = par_tail.as_chunks::<POLY1305_BLOCK_LEN>();
        for block in blocks {
            self.process_block(block, Poly1305BlockKind::Full);
        }

        self.buffer[..tail.len()].copy_from_slice(tail);
        self.leftover = tail.len();
        assert!(self.leftover < POLY1305_BLOCK_LEN);
    }

    pub(crate) fn finalize(mut self) -> [u8; TAG_LEN] {
        assert!(self.leftover < POLY1305_BLOCK_LEN);
        if self.leftover != 0 {
            self.buffer[self.leftover] = 1;
            self.buffer[self.leftover + 1..].fill(0);
            let block = self.buffer;
            self.process_block(&block, Poly1305BlockKind::FinalPartial);
        }

        let [mut h0, mut h1, mut h2] = carry_poly1305_limbs(self.h);

        let mut g0 = h0 + 5;
        let c = g0 >> 44;
        g0 &= POLY1305_MASK44;
        let mut g1 = h1 + c;
        let c = g1 >> 44;
        g1 &= POLY1305_MASK44;
        let g2 = h2 + c;

        let mask = 0u64.wrapping_sub(g2 >> 42);
        h0 ^= (h0 ^ g0) & mask;
        h1 ^= (h1 ^ g1) & mask;
        h2 ^= (h2 ^ (g2 & POLY1305_MASK42)) & mask;

        assert!(h0 <= POLY1305_MASK44);
        assert!(h1 <= POLY1305_MASK44);
        assert!(h2 <= POLY1305_MASK42);

        let h = u128::from(h0) + (u128::from(h1) << 44) + (u128::from(h2) << 88);
        h.wrapping_add(self.pad).to_le_bytes()
    }
}

struct AeadMac {
    poly1305: Poly1305,
    aad_len: u64,
    ciphertext_len: u64,
}

impl AeadMac {
    fn new(chacha20: &mut ChaCha20, nonce: Nonce96, aad: &[u8]) -> Self {
        chacha20.seek(nonce, 0);
        assert_eq!(chacha20.input[8], 0);
        assert_eq!(chacha20.buffer_left, 0);
        let mut first_block = [0u8; BLOCK_LEN];
        chacha20.keystream(&mut first_block);
        assert_eq!(chacha20.input[8], 1);
        assert_eq!(chacha20.buffer_left, 0);
        let mut poly_key = [0u8; KEY_LEN];
        poly_key.copy_from_slice(&first_block[..KEY_LEN]);

        let mut poly1305 = Poly1305::new(&poly_key);
        poly1305.update(aad);
        let aad_pad = aad.len().wrapping_neg() & (POLY1305_BLOCK_LEN - 1);
        poly1305.update(&POLY1305_PADDING[..aad_pad]);
        assert_eq!(poly1305.leftover, 0);
        Self {
            poly1305,
            aad_len: u64::try_from(aad.len()).expect("usize fits in u64"),
            ciphertext_len: 0,
        }
    }

    fn update_ciphertext(&mut self, ciphertext: &[u8]) {
        self.poly1305.update(ciphertext);
        let chunk_len = u64::try_from(ciphertext.len()).expect("usize fits in u64");
        self.ciphertext_len = self
            .ciphertext_len
            .checked_add(chunk_len)
            .expect("ciphertext length fits in u64");
    }

    fn finalize(mut self) -> [u8; TAG_LEN] {
        let block_mask = u64::try_from(POLY1305_BLOCK_LEN - 1).expect("block mask fits in u64");
        let cipher_pad = usize::try_from(self.ciphertext_len.wrapping_neg() & block_mask)
            .expect("poly1305 pad fits in usize");
        self.poly1305.update(&POLY1305_PADDING[..cipher_pad]);
        assert_eq!(self.poly1305.leftover, 0);

        let mut lengths = [0u8; TAG_LEN];
        lengths[..8].copy_from_slice(&self.aad_len.to_le_bytes());
        lengths[8..].copy_from_slice(&self.ciphertext_len.to_le_bytes());
        self.poly1305.update(&lengths);
        assert_eq!(self.poly1305.leftover, 0);

        self.poly1305.finalize()
    }
}

struct SplitCipherLens {
    plain1_len: usize,
    plain2_len: usize,
    cipher_len: usize,
}

fn check_split_cipher_len(lens: SplitCipherLens) -> Result<usize, Error> {
    let plain_len = lens.plain1_len.checked_add(lens.plain2_len);
    let expected_len = plain_len.and_then(|len| len.checked_add(TAG_LEN));
    match (plain_len, expected_len) {
        (Some(plain_len), Some(expected_len)) if lens.cipher_len == expected_len => {
            assert_eq!(plain_len - lens.plain1_len, lens.plain2_len);
            assert_eq!(lens.cipher_len - plain_len, TAG_LEN);
            Ok(plain_len)
        }
        _ => Err(Error::LengthMismatch {
            expected: lens
                .plain1_len
                .saturating_add(lens.plain2_len)
                .saturating_add(TAG_LEN),
            actual: lens.cipher_len,
        }),
    }
}

pub(crate) struct AeadChaCha20Poly1305 {
    chacha20: ChaCha20,
}

impl AeadChaCha20Poly1305 {
    pub(crate) fn new(key: &[u8; KEY_LEN]) -> Self {
        Self {
            chacha20: ChaCha20::new(key),
        }
    }

    pub(crate) fn set_key(&mut self, key: &[u8; KEY_LEN]) {
        self.chacha20.set_key(key);
    }

    #[cfg(any(test, fuzzing))]
    fn verify_tag(
        &mut self,
        aad: &[u8],
        ciphertext: &[u8],
        tag_in: &[u8; TAG_LEN],
        nonce: Nonce96,
    ) -> Result<(), Error> {
        let mut mac = AeadMac::new(&mut self.chacha20, nonce, aad);
        mac.update_ciphertext(ciphertext);
        let expected_tag = mac.finalize();
        if !bitcoin_hashes::cmp::fixed_time_eq(&expected_tag, tag_in) {
            return Err(Error::AuthenticationFailed);
        }
        assert_eq!(self.chacha20.input[8], 1);
        assert_eq!(self.chacha20.buffer_left, 0);
        Ok(())
    }

    #[cfg(any(test, fuzzing))]
    pub(crate) fn encrypt(
        &mut self,
        plain: &[u8],
        aad: &[u8],
        nonce: Nonce96,
        cipher: &mut [u8],
    ) -> Result<(), Error> {
        self.encrypt_split(plain, &[], aad, nonce, cipher)
    }

    pub(crate) fn encrypt_split(
        &mut self,
        plain1: &[u8],
        plain2: &[u8],
        aad: &[u8],
        nonce: Nonce96,
        cipher: &mut [u8],
    ) -> Result<(), Error> {
        let plain_len = check_split_cipher_len(SplitCipherLens {
            plain1_len: plain1.len(),
            plain2_len: plain2.len(),
            cipher_len: cipher.len(),
        })?;
        let (ciphertext, tag_out) = cipher
            .split_last_chunk_mut::<TAG_LEN>()
            .expect("checked cipher length includes tag");
        assert_eq!(ciphertext.len(), plain_len);
        let (ct1, ct2) = ciphertext.split_at_mut(plain1.len());
        assert_eq!(ct2.len(), plain2.len());
        let mut mac = AeadMac::new(&mut self.chacha20, nonce, aad);
        for (plain, ct) in [(plain1, ct1), (plain2, ct2)] {
            assert_eq!(plain.len(), ct.len());
            for (plain_chunk, cipher_chunk) in plain
                .chunks(AEAD_STITCH_CHUNK_LEN)
                .zip(ct.chunks_mut(AEAD_STITCH_CHUNK_LEN))
            {
                self.chacha20.crypt_same_len(plain_chunk, cipher_chunk);
                mac.update_ciphertext(cipher_chunk);
            }
        }
        assert_eq!(
            mac.ciphertext_len,
            u64::try_from(plain_len).expect("usize fits in u64")
        );
        *tag_out = mac.finalize();
        Ok(())
    }

    #[cfg(any(test, fuzzing))]
    pub(crate) fn decrypt(
        &mut self,
        cipher: &[u8],
        aad: &[u8],
        nonce: Nonce96,
        plain: &mut [u8],
    ) -> Result<(), Error> {
        self.decrypt_split(cipher, aad, nonce, plain, &mut [])
    }

    #[cfg(any(test, fuzzing))]
    pub(crate) fn decrypt_split(
        &mut self,
        cipher: &[u8],
        aad: &[u8],
        nonce: Nonce96,
        plain1: &mut [u8],
        plain2: &mut [u8],
    ) -> Result<(), Error> {
        let plain_len = check_split_cipher_len(SplitCipherLens {
            plain1_len: plain1.len(),
            plain2_len: plain2.len(),
            cipher_len: cipher.len(),
        })?;
        let (ciphertext, tag_in) = cipher
            .split_last_chunk::<TAG_LEN>()
            .expect("checked cipher length includes tag");
        assert_eq!(ciphertext.len(), plain_len);
        self.verify_tag(aad, ciphertext, tag_in, nonce)?;
        assert_eq!(self.chacha20.input[8], 1);
        assert_eq!(self.chacha20.buffer_left, 0);
        let (ct1, ct2) = ciphertext.split_at(plain1.len());
        assert_eq!(ct2.len(), plain2.len());
        self.chacha20.crypt_same_len(ct1, plain1);
        self.chacha20.crypt_same_len(ct2, plain2);
        Ok(())
    }

    pub(crate) fn decrypt_in_place(
        &mut self,
        buffer: &mut [u8],
        aad: &[u8],
        nonce: Nonce96,
    ) -> Result<(), Error> {
        let Some((ciphertext, tag_in)) = buffer.split_last_chunk_mut::<TAG_LEN>() else {
            return Err(Error::LengthMismatch {
                expected: TAG_LEN,
                actual: buffer.len(),
            });
        };
        let mut mac = AeadMac::new(&mut self.chacha20, nonce, aad);
        for chunk in ciphertext.chunks_mut(AEAD_STITCH_CHUNK_LEN) {
            mac.update_ciphertext(chunk);
            self.chacha20.crypt_in_place(chunk);
        }
        assert_eq!(
            mac.ciphertext_len,
            u64::try_from(ciphertext.len()).expect("usize fits in u64")
        );
        let expected_tag = mac.finalize();
        if !bitcoin_hashes::cmp::fixed_time_eq(&expected_tag, tag_in) {
            self.chacha20.seek(nonce, 1);
            assert_eq!(self.chacha20.input[8], 1);
            assert_eq!(self.chacha20.buffer_left, 0);
            self.chacha20.crypt_in_place(ciphertext);
            return Err(Error::AuthenticationFailed);
        }
        Ok(())
    }

    pub(crate) fn keystream(&mut self, nonce: Nonce96, out: &mut [u8]) {
        self.chacha20.seek(nonce, 1);
        self.chacha20.keystream(out);
    }
}

pub(crate) struct FsChaCha20 {
    chacha20: ChaCha20,
    rekey_interval: std::num::NonZeroU32,
    chunk_counter: u32,
    rekey_counter: u64,
}

impl FsChaCha20 {
    pub(crate) fn new(key: &[u8; KEY_LEN], rekey_interval: std::num::NonZeroU32) -> Self {
        Self {
            chacha20: ChaCha20::new(key),
            rekey_interval,
            chunk_counter: 0,
            rekey_counter: 0,
        }
    }

    fn advance_chunk(&mut self) {
        assert!(self.chunk_counter < self.rekey_interval.get());
        self.chunk_counter += 1;
        if self.chunk_counter == self.rekey_interval.get() {
            let mut new_key = [0u8; KEY_LEN];
            self.chacha20.keystream(&mut new_key);
            self.chacha20.set_key(&new_key);
            self.rekey_counter = self
                .rekey_counter
                .checked_add(1)
                .expect("rekey counter overflow");
            self.chacha20.seek(
                Nonce96 {
                    first: 0,
                    second: self.rekey_counter,
                },
                0,
            );
            self.chunk_counter = 0;
        }
        assert!(self.chunk_counter < self.rekey_interval.get());
    }

    fn crypt_array<const N: usize>(&mut self, input: &[u8; N]) -> [u8; N] {
        let mut out = [0u8; N];
        self.chacha20.crypt_same_len(input, &mut out);
        self.advance_chunk();
        out
    }

    #[cfg(any(test, fuzzing))]
    pub(crate) fn crypt(&mut self, input: &[u8], output: &mut [u8]) -> Result<(), Error> {
        self.chacha20.crypt(input, output)?;
        self.advance_chunk();
        Ok(())
    }
}

pub(crate) struct FsChaCha20Poly1305 {
    aead: AeadChaCha20Poly1305,
    rekey_interval: std::num::NonZeroU32,
    packet_counter: u32,
    rekey_counter: u64,
}

impl FsChaCha20Poly1305 {
    pub(crate) fn new(key: &[u8; KEY_LEN], rekey_interval: std::num::NonZeroU32) -> Self {
        Self {
            aead: AeadChaCha20Poly1305::new(key),
            rekey_interval,
            packet_counter: 0,
            rekey_counter: 0,
        }
    }

    fn next_packet(&mut self) {
        assert!(self.packet_counter < self.rekey_interval.get());
        self.packet_counter += 1;
        if self.packet_counter == self.rekey_interval.get() {
            let mut new_key = [0u8; KEY_LEN];
            self.aead.keystream(
                Nonce96 {
                    first: u32::MAX,
                    second: self.rekey_counter,
                },
                &mut new_key,
            );
            self.aead.set_key(&new_key);
            self.packet_counter = 0;
            self.rekey_counter = self
                .rekey_counter
                .checked_add(1)
                .expect("rekey counter overflow");
        }
        assert!(self.packet_counter < self.rekey_interval.get());
    }

    fn current_nonce(&self) -> Nonce96 {
        assert!(self.packet_counter < self.rekey_interval.get());
        assert_ne!(self.packet_counter, u32::MAX);
        Nonce96 {
            first: self.packet_counter,
            second: self.rekey_counter,
        }
    }

    fn decrypt_with<F>(&mut self, decrypt: F) -> Result<(), Error>
    where
        F: FnOnce(&mut AeadChaCha20Poly1305, Nonce96) -> Result<(), Error>,
    {
        let nonce = self.current_nonce();
        let result = decrypt(&mut self.aead, nonce);
        match result {
            Ok(()) | Err(Error::AuthenticationFailed) => {
                self.next_packet();
                assert_ne!(self.current_nonce(), nonce);
            }
            Err(Error::LengthMismatch { .. }) => {
                assert_eq!(self.current_nonce(), nonce);
            }
            Err(Error::ContentsTooLong { .. }) => {
                unreachable!("AEAD decryption never returns ContentsTooLong");
            }
        }
        result
    }

    #[cfg(any(test, fuzzing))]
    pub(crate) fn encrypt(
        &mut self,
        plain: &[u8],
        aad: &[u8],
        cipher: &mut [u8],
    ) -> Result<(), Error> {
        self.encrypt_split(plain, &[], aad, cipher)
    }

    pub(crate) fn encrypt_split(
        &mut self,
        plain1: &[u8],
        plain2: &[u8],
        aad: &[u8],
        cipher: &mut [u8],
    ) -> Result<(), Error> {
        let nonce = self.current_nonce();
        self.aead
            .encrypt_split(plain1, plain2, aad, nonce, cipher)?;
        self.next_packet();
        assert_ne!(self.current_nonce(), nonce);
        Ok(())
    }

    #[cfg(any(test, fuzzing))]
    pub(crate) fn decrypt(
        &mut self,
        cipher: &[u8],
        aad: &[u8],
        plain: &mut [u8],
    ) -> Result<(), Error> {
        self.decrypt_split(cipher, aad, plain, &mut [])
    }

    #[cfg(any(test, fuzzing))]
    pub(crate) fn decrypt_split(
        &mut self,
        cipher: &[u8],
        aad: &[u8],
        plain1: &mut [u8],
        plain2: &mut [u8],
    ) -> Result<(), Error> {
        self.decrypt_with(|aead, nonce| aead.decrypt_split(cipher, aad, nonce, plain1, plain2))
    }

    pub(crate) fn decrypt_in_place(&mut self, buffer: &mut [u8], aad: &[u8]) -> Result<(), Error> {
        self.decrypt_with(|aead, nonce| aead.decrypt_in_place(buffer, aad, nonce))
    }
}

pub(crate) struct HkdfSha256 {
    prk: [u8; KEY_LEN],
}

impl HkdfSha256 {
    pub(crate) fn new(salt: &[u8], ikm: &[u8]) -> Self {
        let mut engine =
            bitcoin_hashes::hmac::HmacEngine::<bitcoin_hashes::sha256::HashEngine>::new(salt);
        engine.input(ikm);
        Self {
            prk: engine.finalize().to_byte_array(),
        }
    }

    pub(crate) fn expand_32(&self, info: &[u8]) -> [u8; KEY_LEN] {
        let mut engine =
            bitcoin_hashes::hmac::HmacEngine::<bitcoin_hashes::sha256::HashEngine>::new(&self.prk);
        engine.input(info);
        engine.input(&[1]);
        engine.finalize().to_byte_array()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Role {
    Initiator,
    Responder,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PacketKind {
    Genuine,
    Decoy,
}

pub(crate) struct SessionKeys {
    pub(crate) initiator_l: [u8; KEY_LEN],
    pub(crate) initiator_p: [u8; KEY_LEN],
    pub(crate) responder_l: [u8; KEY_LEN],
    pub(crate) responder_p: [u8; KEY_LEN],
    pub(crate) initiator_garbage_terminator: [u8; GARBAGE_TERMINATOR_LEN],
    pub(crate) responder_garbage_terminator: [u8; GARBAGE_TERMINATOR_LEN],
    pub(crate) session_id: [u8; SESSION_ID_LEN],
}

impl SessionKeys {
    pub(crate) fn derive(
        shared_secret: &[u8; KEY_LEN],
        network: crate::chainparams::Network,
    ) -> Self {
        let mut salt = [0u8; SALT_PREFIX.len() + crate::chainparams::MAGIC_SIZE];
        salt[..SALT_PREFIX.len()].copy_from_slice(SALT_PREFIX);
        salt[SALT_PREFIX.len()..].copy_from_slice(&network.magic());

        let hkdf = HkdfSha256::new(&salt, shared_secret);
        let initiator_l = hkdf.expand_32(b"initiator_L");
        let initiator_p = hkdf.expand_32(b"initiator_P");
        let responder_l = hkdf.expand_32(b"responder_L");
        let responder_p = hkdf.expand_32(b"responder_P");
        let terminators = hkdf.expand_32(b"garbage_terminators");
        let session_id = hkdf.expand_32(b"session_id");

        let mut initiator_garbage_terminator = [0u8; GARBAGE_TERMINATOR_LEN];
        let mut responder_garbage_terminator = [0u8; GARBAGE_TERMINATOR_LEN];
        initiator_garbage_terminator.copy_from_slice(&terminators[..GARBAGE_TERMINATOR_LEN]);
        responder_garbage_terminator.copy_from_slice(&terminators[GARBAGE_TERMINATOR_LEN..]);

        Self {
            initiator_l,
            initiator_p,
            responder_l,
            responder_p,
            initiator_garbage_terminator,
            responder_garbage_terminator,
            session_id,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RecvState {
    AwaitingLength,
    AwaitingPayload { contents_len: usize },
}

pub struct KeyPair {
    secret_key: secp256k1::SecretKey,
    pubkey: secp256k1::ellswift::ElligatorSwift,
}

impl std::fmt::Debug for KeyPair {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("KeyPair").finish_non_exhaustive()
    }
}

impl KeyPair {
    pub fn new(secret_key: secp256k1::SecretKey, entropy: [u8; KEY_LEN]) -> Self {
        let pubkey = secp256k1::ellswift::ElligatorSwift::from_seckey(secret_key, Some(entropy));
        Self { secret_key, pubkey }
    }

    #[cfg(any(test, fuzzing))]
    pub(crate) fn from_parts(
        secret_key: secp256k1::SecretKey,
        pubkey: [u8; ELLSWIFT_PUBKEY_LEN],
    ) -> Self {
        Self {
            secret_key,
            pubkey: secp256k1::ellswift::ElligatorSwift::from_byte_array(pubkey),
        }
    }

    pub fn pubkey(&self) -> [u8; ELLSWIFT_PUBKEY_LEN] {
        self.pubkey.to_byte_array()
    }

    pub fn shared_secret(
        &self,
        their_pubkey: &[u8; ELLSWIFT_PUBKEY_LEN],
        role: Role,
    ) -> [u8; KEY_LEN] {
        let theirs = secp256k1::ellswift::ElligatorSwift::from_byte_array(*their_pubkey);
        let (ellswift_a, ellswift_b, party) = match role {
            Role::Initiator => (self.pubkey, theirs, secp256k1::ellswift::Party::Initiator),
            Role::Responder => (theirs, self.pubkey, secp256k1::ellswift::Party::Responder),
        };
        secp256k1::ellswift::ElligatorSwift::shared_secret(
            ellswift_a,
            ellswift_b,
            self.secret_key,
            party,
        )
        .to_secret_bytes()
    }

    pub fn derive_cipher(
        self,
        their_pubkey: &[u8; ELLSWIFT_PUBKEY_LEN],
        network: crate::chainparams::Network,
        role: Role,
    ) -> Bip324Cipher {
        let shared_secret = self.shared_secret(their_pubkey, role);
        Bip324Cipher::from_shared_secret(&shared_secret, network, role)
    }
}

pub(crate) struct Bip324SendCipher {
    send_l: FsChaCha20,
    send_p: FsChaCha20Poly1305,
    session_id: [u8; SESSION_ID_LEN],
    send_garbage_terminator: [u8; GARBAGE_TERMINATOR_LEN],
}

impl std::fmt::Debug for Bip324SendCipher {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Bip324SendCipher").finish_non_exhaustive()
    }
}

impl Bip324SendCipher {
    pub(crate) fn session_id(&self) -> &[u8; SESSION_ID_LEN] {
        &self.session_id
    }

    pub(crate) fn send_garbage_terminator(&self) -> &[u8; GARBAGE_TERMINATOR_LEN] {
        &self.send_garbage_terminator
    }

    pub(crate) fn encrypt(
        &mut self,
        contents: &[u8],
        aad: &[u8],
        kind: PacketKind,
        output: &mut [u8],
    ) -> Result<(), Error> {
        self.encrypt_split(&[], contents, aad, kind, output)
    }

    pub(crate) fn encrypt_split(
        &mut self,
        prefix: &[u8],
        payload: &[u8],
        aad: &[u8],
        kind: PacketKind,
        output: &mut [u8],
    ) -> Result<(), Error> {
        assert_eq!(self.send_l.chunk_counter, self.send_p.packet_counter);
        assert_eq!(self.send_l.rekey_counter, self.send_p.rekey_counter);
        if prefix.len() > SEND_PREFIX_LEN_MAX {
            return Err(Error::LengthMismatch {
                expected: SEND_PREFIX_LEN_MAX,
                actual: prefix.len(),
            });
        }
        let Some(contents_len) = prefix.len().checked_add(payload.len()) else {
            return Err(Error::ContentsTooLong { length: usize::MAX });
        };
        if contents_len > PACKET_CONTENTS_MAX {
            return Err(Error::ContentsTooLong {
                length: contents_len,
            });
        }
        let expected_len = contents_len.saturating_add(PACKET_EXPANSION);
        if output.len() != expected_len {
            return Err(Error::LengthMismatch {
                expected: expected_len,
                actual: output.len(),
            });
        }
        let (len_out, aead_out) = output.split_at_mut(LENGTH_LEN);
        let [l0, l1, l2, l3] = u32::try_from(contents_len)
            .expect("PACKET_CONTENTS_MAX fits in u32")
            .to_le_bytes();
        assert_eq!(l3, 0);
        let enc_len = self.send_l.crypt_array(&[l0, l1, l2]);
        len_out.copy_from_slice(&enc_len);
        let mut header_and_prefix = [0u8; HEADER_LEN + SEND_PREFIX_LEN_MAX];
        header_and_prefix[0] = match kind {
            PacketKind::Genuine => 0,
            PacketKind::Decoy => IGNORE_BIT,
        };
        header_and_prefix[HEADER_LEN..HEADER_LEN + prefix.len()].copy_from_slice(prefix);
        self.send_p
            .encrypt_split(
                &header_and_prefix[..HEADER_LEN + prefix.len()],
                payload,
                aad,
                aead_out,
            )
            .expect("output length was checked");
        assert_eq!(self.send_l.chunk_counter, self.send_p.packet_counter);
        assert_eq!(self.send_l.rekey_counter, self.send_p.rekey_counter);
        Ok(())
    }
}

pub(crate) struct Bip324RecvCipher {
    recv_l: FsChaCha20,
    recv_p: FsChaCha20Poly1305,
    recv_state: RecvState,
    recv_garbage_terminator: [u8; GARBAGE_TERMINATOR_LEN],
}

impl std::fmt::Debug for Bip324RecvCipher {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Bip324RecvCipher").finish_non_exhaustive()
    }
}

impl Bip324RecvCipher {
    pub(crate) fn recv_garbage_terminator(&self) -> &[u8; GARBAGE_TERMINATOR_LEN] {
        &self.recv_garbage_terminator
    }

    pub(crate) fn decrypt_length(&mut self, input: &[u8; LENGTH_LEN]) -> usize {
        assert_eq!(self.recv_state, RecvState::AwaitingLength);
        assert_eq!(self.recv_l.chunk_counter, self.recv_p.packet_counter);
        assert_eq!(self.recv_l.rekey_counter, self.recv_p.rekey_counter);
        let [b0, b1, b2] = self.recv_l.crypt_array(input);
        let len = usize::try_from(u32::from_le_bytes([b0, b1, b2, 0])).expect("u32 fits in usize");
        assert!(len <= PACKET_CONTENTS_MAX);
        self.recv_state = RecvState::AwaitingPayload { contents_len: len };
        len
    }

    pub(crate) fn decrypt(
        &mut self,
        input: &[u8],
        aad: &[u8],
        contents: &mut [u8],
    ) -> Result<PacketKind, Error> {
        let RecvState::AwaitingPayload { contents_len } = self.recv_state else {
            panic!("decrypt called before decrypt_length");
        };
        if contents.len() != contents_len {
            return Err(Error::LengthMismatch {
                expected: contents_len,
                actual: contents.len(),
            });
        }
        let mut buffer = input.to_vec();
        let kind = self.decrypt_in_place(&mut buffer, aad)?;
        contents.copy_from_slice(&buffer[HEADER_LEN..HEADER_LEN + contents_len]);
        Ok(kind)
    }

    pub(crate) fn decrypt_in_place(
        &mut self,
        buffer: &mut [u8],
        aad: &[u8],
    ) -> Result<PacketKind, Error> {
        let RecvState::AwaitingPayload { contents_len } = self.recv_state else {
            panic!("decrypt_in_place called before decrypt_length");
        };
        let expected_len = contents_len + HEADER_LEN + TAG_LEN;
        if buffer.len() != expected_len {
            return Err(Error::LengthMismatch {
                expected: expected_len,
                actual: buffer.len(),
            });
        }
        let result = self.recv_p.decrypt_in_place(buffer, aad);
        if matches!(result, Ok(()) | Err(Error::AuthenticationFailed)) {
            self.recv_state = RecvState::AwaitingLength;
            assert_eq!(self.recv_l.chunk_counter, self.recv_p.packet_counter);
            assert_eq!(self.recv_l.rekey_counter, self.recv_p.rekey_counter);
        }
        result?;
        Ok(if (buffer[0] & IGNORE_BIT) != 0 {
            PacketKind::Decoy
        } else {
            PacketKind::Genuine
        })
    }
}

pub struct Bip324Cipher {
    send: Bip324SendCipher,
    recv: Bip324RecvCipher,
}

impl std::fmt::Debug for Bip324Cipher {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Bip324Cipher").finish_non_exhaustive()
    }
}

impl Bip324Cipher {
    pub(crate) fn from_shared_secret(
        shared_secret: &[u8; KEY_LEN],
        network: crate::chainparams::Network,
        role: Role,
    ) -> Self {
        let keys = SessionKeys::derive(shared_secret, network);
        Self::from_session_keys(&keys, role)
    }

    pub(crate) fn from_session_keys(keys: &SessionKeys, role: Role) -> Self {
        let (
            send_l_key,
            send_p_key,
            recv_l_key,
            recv_p_key,
            send_garbage_terminator,
            recv_garbage_terminator,
        ) = match role {
            Role::Initiator => (
                &keys.initiator_l,
                &keys.initiator_p,
                &keys.responder_l,
                &keys.responder_p,
                keys.initiator_garbage_terminator,
                keys.responder_garbage_terminator,
            ),
            Role::Responder => (
                &keys.responder_l,
                &keys.responder_p,
                &keys.initiator_l,
                &keys.initiator_p,
                keys.responder_garbage_terminator,
                keys.initiator_garbage_terminator,
            ),
        };
        Self {
            send: Bip324SendCipher {
                send_l: FsChaCha20::new(send_l_key, REKEY_INTERVAL),
                send_p: FsChaCha20Poly1305::new(send_p_key, REKEY_INTERVAL),
                session_id: keys.session_id,
                send_garbage_terminator,
            },
            recv: Bip324RecvCipher {
                recv_l: FsChaCha20::new(recv_l_key, REKEY_INTERVAL),
                recv_p: FsChaCha20Poly1305::new(recv_p_key, REKEY_INTERVAL),
                recv_state: RecvState::AwaitingLength,
                recv_garbage_terminator,
            },
        }
    }

    pub(crate) fn split(self) -> (Bip324SendCipher, Bip324RecvCipher) {
        (self.send, self.recv)
    }

    #[cfg(any(test, fuzzing))]
    pub(crate) fn session_id(&self) -> &[u8; SESSION_ID_LEN] {
        self.send.session_id()
    }

    pub fn send_garbage_terminator(&self) -> &[u8; GARBAGE_TERMINATOR_LEN] {
        self.send.send_garbage_terminator()
    }

    pub fn recv_garbage_terminator(&self) -> &[u8; GARBAGE_TERMINATOR_LEN] {
        self.recv.recv_garbage_terminator()
    }

    pub fn encrypt(
        &mut self,
        contents: &[u8],
        aad: &[u8],
        kind: PacketKind,
        output: &mut [u8],
    ) -> Result<(), Error> {
        self.send.encrypt(contents, aad, kind, output)
    }

    pub fn decrypt_length(&mut self, input: &[u8; LENGTH_LEN]) -> usize {
        self.recv.decrypt_length(input)
    }

    pub fn decrypt(
        &mut self,
        input: &[u8],
        aad: &[u8],
        contents: &mut [u8],
    ) -> Result<PacketKind, Error> {
        self.recv.decrypt(input, aad, contents)
    }

    #[cfg(test)]
    pub(crate) fn decrypt_in_place(
        &mut self,
        buffer: &mut [u8],
        aad: &[u8],
    ) -> Result<PacketKind, Error> {
        self.recv.decrypt_in_place(buffer, aad)
    }
}

#[cfg(any(test, fuzzing))]
#[cfg_attr(false, mutants::skip)]
pub(crate) mod fuzz {
    const PACKETS_MAX: usize = 12;

    const CHUNKED_BYTES_MAX: usize = 5 * super::BLOCK_LEN;

    fn take_byte(cursor: &mut &[u8]) -> u8 {
        if let Some((&first, rest)) = cursor.split_first() {
            *cursor = rest;
            first
        } else {
            0
        }
    }

    fn take_array<const N: usize>(cursor: &mut &[u8]) -> [u8; N] {
        let mut out = [0u8; N];
        for slot in &mut out {
            *slot = take_byte(cursor);
        }
        out
    }

    fn take_u32(cursor: &mut &[u8]) -> u32 {
        u32::from_le_bytes(take_array(cursor))
    }

    fn take_u64(cursor: &mut &[u8]) -> u64 {
        u64::from_le_bytes(take_array(cursor))
    }

    fn take_slice<'a>(cursor: &mut &'a [u8], len: usize) -> &'a [u8] {
        let count = len.min(cursor.len());
        let (head, tail) = cursor.split_at(count);
        *cursor = tail;
        head
    }

    const KEY_EXCHANGE_ONE_IN: u32 = 16;

    const SESSION_REKEY_ONE_IN: u32 = 64;

    pub fn bip324(data: &[u8]) {
        let mut cursor = data;
        let flags = take_byte(&mut cursor);
        let tamper_pos = usize::from(take_byte(&mut cursor));
        let tamper_bit = 1u8 << (take_byte(&mut cursor) & 7);
        let extra = take_byte(&mut cursor);
        let rekey_raw = u32::from((extra & 7) + 1);
        let rekey_interval = std::num::NonZeroU32::new(rekey_raw).expect("rekey_raw is in 1..=8");
        let key = take_array::<{ super::KEY_LEN }>(&mut cursor);
        let nonce = super::Nonce96 {
            first: take_u32(&mut cursor),
            second: take_u64(&mut cursor),
        };
        let aad_len = usize::from(take_byte(&mut cursor));
        let aad = take_slice(&mut cursor, aad_len);
        let split_byte = usize::from(take_byte(&mut cursor));
        let plain = &cursor[..cursor.len().min(super::PACKET_CONTENTS_MAX)];
        let split_at = if plain.is_empty() {
            0
        } else {
            split_byte % (plain.len() + 1)
        };
        let (plain1, plain2) = plain.split_at(split_at);

        let mut aead_enc = super::AeadChaCha20Poly1305::new(&key);
        let mut cipher = vec![0u8; plain.len() + super::TAG_LEN];
        assert_eq!(aead_enc.encrypt(plain, aad, nonce, &mut cipher), Ok(()));

        let mut cipher_split = vec![0u8; plain.len() + super::TAG_LEN];
        assert_eq!(
            aead_enc.encrypt_split(plain1, plain2, aad, nonce, &mut cipher_split),
            Ok(())
        );
        assert_eq!(cipher, cipher_split);

        let mut keystream = vec![0u8; plain.len()];
        aead_enc.keystream(nonce, &mut keystream);
        for ((&p, &ks), &c) in plain.iter().zip(&keystream).zip(&cipher) {
            assert_eq!(p ^ ks, c);
        }

        let mut aead_dec = super::AeadChaCha20Poly1305::new(&key);
        let mut decrypted = vec![0u8; plain.len()];
        assert_eq!(
            aead_dec.decrypt(&cipher, aad, nonce, &mut decrypted),
            Ok(())
        );
        assert_eq!(decrypted, plain);

        let mut dec1 = vec![0u8; plain1.len()];
        let mut dec2 = vec![0u8; plain2.len()];
        assert_eq!(
            aead_dec.decrypt_split(&cipher, aad, nonce, &mut dec1, &mut dec2),
            Ok(())
        );
        assert_eq!(dec1, plain1);
        assert_eq!(dec2, plain2);

        let mut in_place = cipher.clone();
        assert_eq!(aead_dec.decrypt_in_place(&mut in_place, aad, nonce), Ok(()));
        assert_eq!(&in_place[..plain.len()], plain);

        let mut tampered_cipher = cipher.clone();
        let idx = tamper_pos % tampered_cipher.len();
        tampered_cipher[idx] ^= tamper_bit;
        let mut scratch = vec![0u8; plain.len()];
        assert_eq!(
            aead_dec.decrypt(&tampered_cipher, aad, nonce, &mut scratch),
            Err(super::Error::AuthenticationFailed)
        );
        let mut tampered_in_place = tampered_cipher.clone();
        assert_eq!(
            aead_dec.decrypt_in_place(&mut tampered_in_place, aad, nonce),
            Err(super::Error::AuthenticationFailed)
        );
        assert_eq!(tampered_in_place, tampered_cipher);

        if !aad.is_empty() {
            let mut tampered_aad = aad.to_vec();
            let aad_idx = tamper_pos % tampered_aad.len();
            tampered_aad[aad_idx] ^= tamper_bit;
            assert_eq!(
                aead_dec.decrypt(&cipher, &tampered_aad, nonce, &mut scratch),
                Err(super::Error::AuthenticationFailed)
            );
        }

        let mut extended_aad = aad.to_vec();
        extended_aad.push(0);
        assert_eq!(
            aead_dec.decrypt(&cipher, &extended_aad, nonce, &mut scratch),
            Err(super::Error::AuthenticationFailed)
        );

        let wrong_nonce = super::Nonce96 {
            first: nonce.first ^ 1,
            second: nonce.second,
        };
        assert_eq!(
            aead_dec.decrypt(&cipher, aad, wrong_nonce, &mut scratch),
            Err(super::Error::AuthenticationFailed)
        );

        let packet_count = (usize::from(flags & 0x0f) % PACKETS_MAX) + 1;
        let mut fs_stream_enc = super::FsChaCha20::new(&key, rekey_interval);
        let mut fs_stream_dec = super::FsChaCha20::new(&key, rekey_interval);
        let mut fs_aead_enc = super::FsChaCha20Poly1305::new(&key, rekey_interval);
        let mut fs_aead_dec = super::FsChaCha20Poly1305::new(&key, rekey_interval);
        let mut fs_aead_tamper = super::FsChaCha20Poly1305::new(&key, rekey_interval);

        let chunk_len = plain.len().min(64);
        let chunk = &plain[..chunk_len];
        let mut stream_ct = vec![0u8; chunk_len];
        let mut stream_pt = vec![0u8; chunk_len];
        let mut fs_ct = vec![0u8; chunk_len + super::TAG_LEN];
        let mut fs_pt = vec![0u8; chunk_len];

        for i in 0..packet_count {
            assert_eq!(fs_stream_enc.crypt(chunk, &mut stream_ct), Ok(()));
            assert_eq!(fs_stream_dec.crypt(&stream_ct, &mut stream_pt), Ok(()));
            assert_eq!(stream_pt, chunk);

            let pkt_aad = if i % 2 == 0 { aad } else { &[] };
            assert_eq!(fs_aead_enc.encrypt(chunk, pkt_aad, &mut fs_ct), Ok(()));
            assert_eq!(fs_aead_dec.decrypt(&fs_ct, pkt_aad, &mut fs_pt), Ok(()));
            assert_eq!(fs_pt, chunk);

            let mut bad_ct = fs_ct.clone();
            let bad_idx = (tamper_pos + i) % bad_ct.len();
            bad_ct[bad_idx] ^= tamper_bit;
            assert_eq!(
                fs_aead_tamper.decrypt(&bad_ct, pkt_aad, &mut fs_pt),
                Err(super::Error::AuthenticationFailed)
            );
        }

        let network = match (flags >> 4) & 3 {
            0 => crate::chainparams::Network::Mainnet,
            1 => crate::chainparams::Network::Testnet4,
            2 => crate::chainparams::Network::Signet,
            _ => crate::chainparams::Network::Regtest,
        };
        let kind = if (flags & 0x40) != 0 {
            super::PacketKind::Decoy
        } else {
            super::PacketKind::Genuine
        };
        let (send_role, recv_role) = if (flags & 0x80) != 0 {
            (super::Role::Initiator, super::Role::Responder)
        } else {
            (super::Role::Responder, super::Role::Initiator)
        };
        let mut sender = super::Bip324Cipher::from_shared_secret(&key, network, send_role);
        let mut receiver = super::Bip324Cipher::from_shared_secret(&key, network, recv_role);
        let mut tamper_receiver = super::Bip324Cipher::from_shared_secret(&key, network, recv_role);

        assert_eq!(sender.session_id(), receiver.session_id());
        assert_eq!(
            sender.send_garbage_terminator(),
            receiver.recv_garbage_terminator()
        );
        assert_eq!(
            sender.recv_garbage_terminator(),
            receiver.send_garbage_terminator()
        );

        let mut packet = vec![0u8; plain.len() + super::PACKET_EXPANSION];
        assert_eq!(sender.encrypt(plain, aad, kind, &mut packet), Ok(()));

        let mut enc_len = [0u8; super::LENGTH_LEN];
        enc_len.copy_from_slice(&packet[..super::LENGTH_LEN]);
        let dec_len = receiver.decrypt_length(&enc_len);
        assert_eq!(dec_len, plain.len());

        let mut dec_contents = vec![0u8; dec_len];
        assert_eq!(
            receiver.decrypt(&packet[super::LENGTH_LEN..], aad, &mut dec_contents),
            Ok(kind)
        );
        assert_eq!(dec_contents, plain);

        assert_eq!(tamper_receiver.decrypt_length(&enc_len), plain.len());
        let mut bad_payload = packet[super::LENGTH_LEN..].to_vec();
        let payload_idx = tamper_pos % bad_payload.len();
        bad_payload[payload_idx] ^= tamper_bit;
        let mut bad_contents = vec![0u8; dec_len];
        assert_eq!(
            tamper_receiver.decrypt(&bad_payload, aad, &mut bad_contents),
            Err(super::Error::AuthenticationFailed)
        );

        let chunk_size = split_byte + 1;
        let chunked = &plain[..plain.len().min(CHUNKED_BYTES_MAX)];
        chunks_check(&key, nonce, chunked, chunk_size);
        lengths_check(&key, nonce, plain, aad, chunk_size);
        if crate::serialize::fuzz::is_sampled(data, KEY_EXCHANGE_ONE_IN) {
            key_exchange_check(&key, network, plain);
        }
        if crate::serialize::fuzz::is_sampled(data, SESSION_REKEY_ONE_IN) {
            session_rekey_check(&key, network, extra & 0x0f);
        }
    }

    fn chunks_check(
        key: &[u8; super::KEY_LEN],
        nonce: super::Nonce96,
        plain: &[u8],
        chunk_size: usize,
    ) {
        for counter in [1, u32::MAX] {
            let mut expected = vec![0; plain.len()];
            for (index, block) in expected.chunks_mut(super::BLOCK_LEN).enumerate() {
                let index = u32::try_from(index).expect("the input holds few blocks");
                let (block_counter, overflow) = counter.overflowing_add(index);
                let mut cipher = super::ChaCha20::new(key);
                cipher.seek(
                    super::Nonce96 {
                        first: nonce.first.wrapping_add(u32::from(overflow)),
                        second: nonce.second,
                    },
                    block_counter,
                );
                cipher.keystream(block);
            }
            for (byte, plain_byte) in expected.iter_mut().zip(plain) {
                *byte ^= *plain_byte;
            }

            let mut in_place = plain.to_vec();
            let mut cipher = super::ChaCha20::new(key);
            cipher.seek(nonce, counter);
            for chunk in in_place.chunks_mut(chunk_size) {
                cipher.crypt_in_place(chunk);
            }
            assert_eq!(in_place, expected);

            let mut copied = vec![0; plain.len()];
            cipher.seek(nonce, counter);
            for (from, to) in plain.chunks(chunk_size).zip(copied.chunks_mut(chunk_size)) {
                assert_eq!(cipher.crypt(from, to), Ok(()));
            }
            assert_eq!(copied, expected);

            let mut keystream = vec![0; plain.len()];
            cipher.seek(nonce, counter);
            for chunk in keystream.chunks_mut(chunk_size) {
                cipher.keystream(chunk);
            }
            for (byte, plain_byte) in keystream.iter_mut().zip(plain) {
                *byte ^= *plain_byte;
            }
            assert_eq!(keystream, expected);
        }

        let mut whole = super::Poly1305::new(key);
        whole.update(plain);
        let mut chunked = super::Poly1305::new(key);
        for chunk in plain.chunks(chunk_size) {
            chunked.update(chunk);
        }
        assert_eq!(chunked.finalize(), whole.finalize());
    }

    fn mismatch<T>(expected: usize, actual: usize) -> Result<T, super::Error> {
        Err(super::Error::LengthMismatch { expected, actual })
    }

    fn lengths_check(
        key: &[u8; super::KEY_LEN],
        nonce: super::Nonce96,
        plain: &[u8],
        aad: &[u8],
        excess: usize,
    ) {
        let sealed_len = plain.len() + super::TAG_LEN;
        let mut aead = super::AeadChaCha20Poly1305::new(key);
        let mut long = vec![0; sealed_len + excess];
        assert_eq!(
            aead.encrypt(plain, aad, nonce, &mut long),
            mismatch(sealed_len, long.len())
        );
        assert_eq!(
            aead.decrypt(&long, aad, nonce, &mut vec![0; plain.len()]),
            mismatch(sealed_len, long.len())
        );
        assert_eq!(
            super::ChaCha20::new(key).crypt(plain, &mut long),
            mismatch(plain.len(), long.len())
        );
        let short_len = excess % super::TAG_LEN;
        assert_eq!(
            aead.decrypt_in_place(&mut vec![0; short_len], aad, nonce),
            mismatch(super::TAG_LEN, short_len)
        );

        let mut sender = super::Bip324Cipher::from_shared_secret(
            key,
            crate::chainparams::Network::Regtest,
            super::Role::Initiator,
        );
        let (_, mut receiver) = super::Bip324Cipher::from_shared_secret(
            key,
            crate::chainparams::Network::Regtest,
            super::Role::Responder,
        )
        .split();
        let packet_len = plain.len() + super::PACKET_EXPANSION;
        let mut packet = vec![0; packet_len + excess];
        let kind = super::PacketKind::Genuine;
        assert_eq!(
            sender.encrypt(plain, aad, kind, &mut packet),
            mismatch(packet_len, packet_len + excess)
        );
        packet.truncate(packet_len);
        assert_eq!(sender.encrypt(plain, aad, kind, &mut packet), Ok(()));
        let (length, payload) = packet
            .split_first_chunk::<{ super::LENGTH_LEN }>()
            .expect("a packet holds a length");
        assert_eq!(receiver.decrypt_length(length), plain.len());
        assert_eq!(
            receiver.decrypt(payload, aad, &mut vec![0; plain.len() + excess]),
            mismatch(plain.len(), plain.len() + excess)
        );
        assert_eq!(
            receiver.decrypt_in_place(&mut payload[..payload.len() - 1].to_vec(), aad),
            mismatch(payload.len(), payload.len() - 1)
        );
        let mut contents = vec![0; plain.len()];
        assert_eq!(receiver.decrypt(payload, aad, &mut contents), Ok(kind));
        assert_eq!(contents, plain);
    }

    fn key_exchange_check(
        key: &[u8; super::KEY_LEN],
        network: crate::chainparams::Network,
        plain: &[u8],
    ) {
        let mut second = *key;
        for (byte, plain_byte) in second.iter_mut().zip(plain) {
            *byte ^= *plain_byte;
        }
        let key_pair = |secret: [u8; super::KEY_LEN]| {
            secp256k1::SecretKey::from_secret_bytes(secret)
                .ok()
                .map(|secret_key| super::KeyPair::new(secret_key, *key))
        };
        let (Some(initiator), Some(responder)) = (key_pair(*key), key_pair(second)) else {
            return;
        };
        let initiator_pubkey = initiator.pubkey();
        let responder_pubkey = responder.pubkey();
        assert_eq!(
            initiator.shared_secret(&responder_pubkey, super::Role::Initiator),
            responder.shared_secret(&initiator_pubkey, super::Role::Responder)
        );
        let initiator = initiator.derive_cipher(&responder_pubkey, network, super::Role::Initiator);
        let responder = responder.derive_cipher(&initiator_pubkey, network, super::Role::Responder);
        assert_eq!(initiator.session_id(), responder.session_id());
        assert_eq!(
            initiator.send_garbage_terminator(),
            responder.recv_garbage_terminator()
        );
        assert_eq!(
            initiator.recv_garbage_terminator(),
            responder.send_garbage_terminator()
        );
    }

    fn session_rekey_check(
        key: &[u8; super::KEY_LEN],
        network: crate::chainparams::Network,
        packets_after_rekey: u8,
    ) {
        let (mut sender, _) =
            super::Bip324Cipher::from_shared_secret(key, network, super::Role::Responder).split();
        let (_, mut receiver) =
            super::Bip324Cipher::from_shared_secret(key, network, super::Role::Initiator).split();
        let mut packet = [0; super::PACKET_EXPANSION];
        for _ in 0..super::REKEY_INTERVAL.get() + u32::from(packets_after_rekey) {
            assert_eq!(
                sender.encrypt(&[], &[], super::PacketKind::Decoy, &mut packet),
                Ok(())
            );
            let (length, payload) = packet
                .split_first_chunk::<{ super::LENGTH_LEN }>()
                .expect("a packet holds a length");
            assert_eq!(receiver.decrypt_length(length), 0);
            assert_eq!(
                receiver.decrypt(payload, &[], &mut []),
                Ok(super::PacketKind::Decoy)
            );
        }
    }
}

#[cfg(test)]
mod tests {
    fn hex_array<const N: usize>(s: &str) -> [u8; N] {
        crate::fixtures::hex(s).try_into().unwrap()
    }

    fn nonzero(v: u32) -> std::num::NonZeroU32 {
        std::num::NonZeroU32::new(v).unwrap()
    }

    fn check_chacha20(
        hex_message: &str,
        hex_key: &str,
        nonce: super::Nonce96,
        seek: u32,
        hex_out: &str,
    ) {
        let key: [u8; super::KEY_LEN] = hex_array(hex_key);
        let message = crate::fixtures::hex(hex_message);
        let expected = crate::fixtures::hex(hex_out);

        let mut cipher = super::ChaCha20::new(&key);
        cipher.seek(nonce, seek);
        let mut out = vec![0u8; expected.len()];
        if message.is_empty() {
            cipher.keystream(&mut out);
        } else {
            assert_eq!(cipher.crypt(&message, &mut out), Ok(()));
        }
        assert_eq!(out, expected);

        if !message.is_empty() {
            cipher.seek(nonce, seek);
            let mut keystream = vec![0u8; expected.len()];
            cipher.keystream(&mut keystream);
            let xored: Vec<u8> = message.iter().zip(&keystream).map(|(m, k)| m ^ k).collect();
            assert_eq!(xored, expected);
        }

        let len = expected.len();
        let splits: [(usize, usize); 5] = [
            (0, 0),
            (1, len.saturating_sub(1).min(63)),
            (len / 3, len / 3),
            (len.min(64), len.saturating_sub(64).min(1)),
            (len.min(7), len.saturating_sub(7).min(65)),
        ];
        for (a, b) in splits {
            let a = a.min(len);
            let b = b.min(len - a);
            let c = len - a - b;
            cipher.seek(nonce, seek);
            let mut frag = vec![0u8; len];
            let mut pos = 0;
            for part_len in [a, b, c] {
                if message.is_empty() {
                    cipher.keystream(&mut frag[pos..pos + part_len]);
                } else {
                    assert_eq!(
                        cipher.crypt(
                            &message[pos..pos + part_len],
                            &mut frag[pos..pos + part_len]
                        ),
                        Ok(())
                    );
                }
                pos += part_len;
            }
            assert_eq!(frag, expected);
        }
    }

    fn check_fs_chacha20(
        hex_plaintext: &str,
        hex_key: &str,
        rekey_interval: u32,
        hex_after_rotation: &str,
    ) {
        let key: [u8; super::KEY_LEN] = hex_array(hex_key);
        let plaintext = crate::fixtures::hex(hex_plaintext);
        let expected_after_rotation = crate::fixtures::hex(hex_after_rotation);

        let mut fs = super::FsChaCha20::new(&key, nonzero(rekey_interval));
        let mut plain_c20 = super::ChaCha20::new(&key);
        let mut fs_out = vec![0u8; plaintext.len()];
        let mut c20_out = vec![0u8; plaintext.len()];

        for _ in 0..rekey_interval {
            assert_eq!(fs.crypt(&plaintext, &mut fs_out), Ok(()));
            assert_eq!(plain_c20.crypt(&plaintext, &mut c20_out), Ok(()));
            assert_eq!(c20_out, fs_out);
        }

        assert_eq!(fs.crypt(&plaintext, &mut fs_out), Ok(()));
        let mut new_key = [0u8; super::KEY_LEN];
        plain_c20.keystream(&mut new_key);
        plain_c20.set_key(&new_key);
        plain_c20.seek(
            super::Nonce96 {
                first: 0,
                second: 1,
            },
            0,
        );
        assert_eq!(plain_c20.crypt(&plaintext, &mut c20_out), Ok(()));
        assert_eq!(c20_out, fs_out);
        assert_eq!(fs_out, expected_after_rotation);
    }

    fn check_poly1305(hex_message: &str, hex_key: &str, hex_tag: &str) {
        let key: [u8; super::KEY_LEN] = hex_array(hex_key);
        let msg = crate::fixtures::hex(hex_message);
        let expected: [u8; super::TAG_LEN] = hex_array(hex_tag);

        let mut poly = super::Poly1305::new(&key);
        poly.update(&msg);
        assert_eq!(poly.finalize(), expected);

        let chunk_sizes = [1usize, 3, 7, 15, 16, 17, 31, 32, 33];
        for step in chunk_sizes {
            let mut inc = super::Poly1305::new(&key);
            for chunk in msg.chunks(step) {
                inc.update(chunk);
            }
            assert_eq!(inc.finalize(), expected);
        }

        for split in [0usize, 1, 5, 15, 16, 17, msg.len() / 2, msg.len()] {
            let split = split.min(msg.len());
            let mut inc = super::Poly1305::new(&key);
            inc.update(&msg[..split]);
            inc.update(&[]);
            inc.update(&msg[split..]);
            assert_eq!(inc.finalize(), expected);
        }
    }

    fn check_aead(
        plain_hex: &str,
        aad_hex: &str,
        key_hex: &str,
        nonce: super::Nonce96,
        cipher_hex: &str,
    ) {
        let plain = crate::fixtures::hex(plain_hex);
        let aad = crate::fixtures::hex(aad_hex);
        let key: [u8; super::KEY_LEN] = hex_array(key_hex);
        let expected = crate::fixtures::hex(cipher_hex);

        let mut aead = super::AeadChaCha20Poly1305::new(&key);
        let mut cipher = vec![0u8; plain.len() + super::TAG_LEN];
        assert_eq!(aead.encrypt(&plain, &aad, nonce, &mut cipher), Ok(()));
        assert_eq!(cipher, expected);

        let mut decrypted = vec![0u8; plain.len()];
        assert_eq!(aead.decrypt(&cipher, &aad, nonce, &mut decrypted), Ok(()));
        assert_eq!(decrypted, plain);

        for split in [0usize, 1, 15, 16, 63, 64, plain.len() / 2, plain.len()] {
            let split = split.min(plain.len());
            let (p1, p2) = plain.split_at(split);
            let mut split_cipher = vec![0u8; plain.len() + super::TAG_LEN];
            assert_eq!(
                aead.encrypt_split(p1, p2, &aad, nonce, &mut split_cipher),
                Ok(())
            );
            assert_eq!(split_cipher, expected);

            let mut d1 = vec![0u8; p1.len()];
            let mut d2 = vec![0u8; p2.len()];
            assert_eq!(
                aead.decrypt_split(&split_cipher, &aad, nonce, &mut d1, &mut d2),
                Ok(())
            );
            assert_eq!(d1, p1);
            assert_eq!(d2, p2);
        }

        let mut keystream = vec![0u8; plain.len()];
        aead.keystream(nonce, &mut keystream);
        for i in 0..plain.len() {
            assert_eq!(plain[i] ^ keystream[i], expected[i]);
        }

        let mut tampered = cipher.clone();
        tampered[0] ^= 1;
        assert_eq!(
            aead.decrypt(&tampered, &aad, nonce, &mut decrypted),
            Err(super::Error::AuthenticationFailed)
        );
        let mut tampered_tag = cipher.clone();
        let last = tampered_tag.len() - 1;
        tampered_tag[last] ^= 0x80;
        assert_eq!(
            aead.decrypt(&tampered_tag, &aad, nonce, &mut decrypted),
            Err(super::Error::AuthenticationFailed)
        );
    }

    fn check_fs_aead(
        plain_hex: &str,
        aad_hex: &str,
        key_hex: &str,
        msg_idx: u64,
        cipher_hex: &str,
    ) {
        let plain = crate::fixtures::hex(plain_hex);
        let aad = crate::fixtures::hex(aad_hex);
        let key: [u8; super::KEY_LEN] = hex_array(key_hex);
        let expected = crate::fixtures::hex(cipher_hex);

        let mut enc = super::FsChaCha20Poly1305::new(&key, super::REKEY_INTERVAL);
        let mut dummy_tag = [0u8; super::TAG_LEN];
        for _ in 0..msg_idx {
            assert_eq!(enc.encrypt(&[], &[], &mut dummy_tag), Ok(()));
        }

        let mut cipher = vec![0u8; plain.len() + super::TAG_LEN];
        assert_eq!(enc.encrypt(&plain, &aad, &mut cipher), Ok(()));
        assert_eq!(cipher, expected);

        let zero_tag = [0u8; super::TAG_LEN];
        let mut dec = super::FsChaCha20Poly1305::new(&key, super::REKEY_INTERVAL);
        for _ in 0..msg_idx {
            assert_eq!(
                dec.decrypt(&zero_tag, &[], &mut []),
                Err(super::Error::AuthenticationFailed)
            );
        }
        let mut decrypted = vec![0u8; plain.len()];
        assert_eq!(dec.decrypt(&cipher, &aad, &mut decrypted), Ok(()));
        assert_eq!(decrypted, plain);

        let split = plain.len() / 2;
        let mut enc_split = super::FsChaCha20Poly1305::new(&key, super::REKEY_INTERVAL);
        for _ in 0..msg_idx {
            assert_eq!(enc_split.encrypt(&[], &[], &mut dummy_tag), Ok(()));
        }
        let mut split_cipher = vec![0u8; plain.len() + super::TAG_LEN];
        assert_eq!(
            enc_split.encrypt_split(&plain[..split], &plain[split..], &aad, &mut split_cipher),
            Ok(())
        );
        assert_eq!(split_cipher, expected);

        let mut dec_split = super::FsChaCha20Poly1305::new(&key, super::REKEY_INTERVAL);
        for _ in 0..msg_idx {
            assert_eq!(
                dec_split.decrypt(&zero_tag, &[], &mut []),
                Err(super::Error::AuthenticationFailed)
            );
        }
        let mut d1 = vec![0u8; split];
        let mut d2 = vec![0u8; plain.len() - split];
        assert_eq!(
            dec_split.decrypt_split(&split_cipher, &aad, &mut d1, &mut d2),
            Ok(())
        );
        assert_eq!(d1, &plain[..split]);
        assert_eq!(d2, &plain[split..]);
    }

    fn check_hkdf(ikm_hex: &str, salt_hex: &str, info_hex: &str, okm_hex: &str) {
        let ikm = crate::fixtures::hex(ikm_hex);
        let salt = crate::fixtures::hex(salt_hex);
        let info = crate::fixtures::hex(info_hex);
        let expected: [u8; super::KEY_LEN] = hex_array(okm_hex);

        let hkdf = super::HkdfSha256::new(&salt, &ikm);
        assert_eq!(hkdf.expand_32(&info), expected);
    }

    struct PacketVector<'a> {
        in_idx: u32,
        in_priv_ours: &'a str,
        in_ellswift_ours: &'a str,
        in_ellswift_theirs: &'a str,
        in_initiating: bool,
        in_contents: &'a str,
        in_multiply: usize,
        in_aad: &'a str,
        in_ignore: bool,
        mid_shared_secret: &'a str,
        mid_initiator_l: &'a str,
        mid_initiator_p: &'a str,
        mid_responder_l: &'a str,
        mid_responder_p: &'a str,
        mid_send_garbage_terminator: &'a str,
        mid_recv_garbage_terminator: &'a str,
        out_session_id: &'a str,
        out_ciphertext: &'a str,
        out_ciphertext_endswith: &'a str,
    }

    fn check_packet_vector(v: &PacketVector<'_>, thorough_tamper: bool) {
        let priv_ours: [u8; super::KEY_LEN] = hex_array(v.in_priv_ours);
        let ellswift_ours: [u8; super::ELLSWIFT_PUBKEY_LEN] = hex_array(v.in_ellswift_ours);
        let ellswift_theirs: [u8; super::ELLSWIFT_PUBKEY_LEN] = hex_array(v.in_ellswift_theirs);
        let shared_secret: [u8; super::KEY_LEN] = hex_array(v.mid_shared_secret);
        let role = if v.in_initiating {
            super::Role::Initiator
        } else {
            super::Role::Responder
        };
        let peer_role = if v.in_initiating {
            super::Role::Responder
        } else {
            super::Role::Initiator
        };

        let secret_key = secp256k1::SecretKey::from_secret_bytes(priv_ours).unwrap();
        let key_pair = super::KeyPair::from_parts(secret_key, ellswift_ours);
        assert_eq!(key_pair.pubkey(), ellswift_ours);
        assert_eq!(
            key_pair.shared_secret(&ellswift_theirs, role),
            shared_secret
        );
        assert_ne!(
            key_pair.shared_secret(&ellswift_theirs, peer_role),
            shared_secret
        );

        let keys = super::SessionKeys::derive(&shared_secret, crate::chainparams::Network::Mainnet);
        assert_eq!(keys.initiator_l, hex_array(v.mid_initiator_l));
        assert_eq!(keys.initiator_p, hex_array(v.mid_initiator_p));
        assert_eq!(keys.responder_l, hex_array(v.mid_responder_l));
        assert_eq!(keys.responder_p, hex_array(v.mid_responder_p));
        let (expected_init_term, expected_resp_term) = if v.in_initiating {
            (
                hex_array(v.mid_send_garbage_terminator),
                hex_array(v.mid_recv_garbage_terminator),
            )
        } else {
            (
                hex_array(v.mid_recv_garbage_terminator),
                hex_array(v.mid_send_garbage_terminator),
            )
        };
        assert_eq!(keys.initiator_garbage_terminator, expected_init_term);
        assert_eq!(keys.responder_garbage_terminator, expected_resp_term);
        assert_eq!(keys.session_id, hex_array(v.out_session_id));

        let mut sender =
            key_pair.derive_cipher(&ellswift_theirs, crate::chainparams::Network::Mainnet, role);
        assert_eq!(sender.session_id(), &keys.session_id);
        assert_eq!(
            sender.send_garbage_terminator(),
            &hex_array(v.mid_send_garbage_terminator)
        );
        assert_eq!(
            sender.recv_garbage_terminator(),
            &hex_array(v.mid_recv_garbage_terminator)
        );

        let mut dummies = Vec::with_capacity(v.in_idx as usize);
        for _ in 0..v.in_idx {
            let mut dummy = [0u8; super::PACKET_EXPANSION];
            assert_eq!(
                sender.encrypt(&[], &[], super::PacketKind::Decoy, &mut dummy),
                Ok(())
            );
            dummies.push(dummy);
        }

        let unit = crate::fixtures::hex(v.in_contents);
        let mut contents = Vec::with_capacity(unit.len() * v.in_multiply);
        for _ in 0..v.in_multiply {
            contents.extend_from_slice(&unit);
        }
        let aad = crate::fixtures::hex(v.in_aad);
        let kind = if v.in_ignore {
            super::PacketKind::Decoy
        } else {
            super::PacketKind::Genuine
        };

        let mut ciphertext = vec![0u8; contents.len() + super::PACKET_EXPANSION];
        assert_eq!(
            sender.encrypt(&contents, &aad, kind, &mut ciphertext),
            Ok(())
        );

        if !v.out_ciphertext.is_empty() {
            assert_eq!(ciphertext, crate::fixtures::hex(v.out_ciphertext));
        } else {
            let suffix = crate::fixtures::hex(v.out_ciphertext_endswith);
            assert!(ciphertext.len() >= suffix.len());
            assert_eq!(&ciphertext[ciphertext.len() - suffix.len()..], &suffix[..]);
        }

        let mut receiver = super::Bip324Cipher::from_shared_secret(
            &shared_secret,
            crate::chainparams::Network::Mainnet,
            peer_role,
        );
        assert_eq!(receiver.session_id(), sender.session_id());
        assert_eq!(
            receiver.recv_garbage_terminator(),
            sender.send_garbage_terminator()
        );
        assert_eq!(
            receiver.send_garbage_terminator(),
            sender.recv_garbage_terminator()
        );

        for dummy in &dummies {
            let enc_len: [u8; super::LENGTH_LEN] = dummy[..super::LENGTH_LEN].try_into().unwrap();
            assert_eq!(receiver.decrypt_length(&enc_len), 0);
            assert_eq!(
                receiver.decrypt(&dummy[super::LENGTH_LEN..], &[], &mut []),
                Ok(super::PacketKind::Decoy)
            );
        }

        let enc_len: [u8; super::LENGTH_LEN] = ciphertext[..super::LENGTH_LEN].try_into().unwrap();
        let dec_len = receiver.decrypt_length(&enc_len);
        assert_eq!(dec_len, contents.len());
        let mut decrypted = vec![0u8; dec_len];
        assert_eq!(
            receiver.decrypt(&ciphertext[super::LENGTH_LEN..], &aad, &mut decrypted),
            Ok(kind)
        );
        assert_eq!(decrypted, contents);

        if thorough_tamper {
            let mut bad_receiver = super::Bip324Cipher::from_shared_secret(
                &shared_secret,
                crate::chainparams::Network::Mainnet,
                peer_role,
            );
            for dummy in &dummies {
                let d_len: [u8; super::LENGTH_LEN] = dummy[..super::LENGTH_LEN].try_into().unwrap();
                assert_eq!(bad_receiver.decrypt_length(&d_len), 0);
                assert_eq!(
                    bad_receiver.decrypt(&dummy[super::LENGTH_LEN..], &[], &mut []),
                    Ok(super::PacketKind::Decoy)
                );
            }
            let mut bad_payload = ciphertext[super::LENGTH_LEN..].to_vec();
            let last = bad_payload.len() - 1;
            bad_payload[last] ^= 1;
            assert_eq!(bad_receiver.decrypt_length(&enc_len), contents.len());
            assert_eq!(
                bad_receiver.decrypt(&bad_payload, &aad, &mut decrypted),
                Err(super::Error::AuthenticationFailed)
            );

            let mut wrong_side = super::Bip324Cipher::from_shared_secret(
                &shared_secret,
                crate::chainparams::Network::Mainnet,
                role,
            );
            let mut peer_sender = super::Bip324Cipher::from_shared_secret(
                &shared_secret,
                crate::chainparams::Network::Mainnet,
                peer_role,
            );
            for _ in 0..v.in_idx {
                let mut peer_dummy = [0u8; super::PACKET_EXPANSION];
                assert_eq!(
                    peer_sender.encrypt(&[], &[], super::PacketKind::Decoy, &mut peer_dummy),
                    Ok(())
                );
                let d_len: [u8; super::LENGTH_LEN] =
                    peer_dummy[..super::LENGTH_LEN].try_into().unwrap();
                assert_eq!(wrong_side.decrypt_length(&d_len), 0);
                assert_eq!(
                    wrong_side.decrypt(&peer_dummy[super::LENGTH_LEN..], &[], &mut []),
                    Ok(super::PacketKind::Decoy)
                );
            }
            let mut peer_pkt = vec![0u8; contents.len() + super::PACKET_EXPANSION];
            assert_eq!(
                peer_sender.encrypt(&contents, &aad, kind, &mut peer_pkt),
                Ok(())
            );
            let peer_enc_len: [u8; super::LENGTH_LEN] =
                peer_pkt[..super::LENGTH_LEN].try_into().unwrap();
            assert_eq!(wrong_side.decrypt_length(&peer_enc_len), contents.len());
            assert_eq!(
                wrong_side.decrypt(&ciphertext[super::LENGTH_LEN..], &aad, &mut decrypted),
                Err(super::Error::AuthenticationFailed)
            );

            let mut extra_aad = aad.clone();
            extra_aad.push(0);
            let mut aad_receiver = super::Bip324Cipher::from_shared_secret(
                &shared_secret,
                crate::chainparams::Network::Mainnet,
                peer_role,
            );
            for dummy in &dummies {
                let d_len: [u8; super::LENGTH_LEN] = dummy[..super::LENGTH_LEN].try_into().unwrap();
                assert_eq!(aad_receiver.decrypt_length(&d_len), 0);
                assert_eq!(
                    aad_receiver.decrypt(&dummy[super::LENGTH_LEN..], &[], &mut []),
                    Ok(super::PacketKind::Decoy)
                );
            }
            assert_eq!(aad_receiver.decrypt_length(&enc_len), contents.len());
            assert_eq!(
                aad_receiver.decrypt(&ciphertext[super::LENGTH_LEN..], &extra_aad, &mut decrypted),
                Err(super::Error::AuthenticationFailed)
            );

            if !aad.is_empty() {
                let mut flipped_aad = aad.clone();
                flipped_aad[0] ^= 0x10;
                let mut flip_receiver = super::Bip324Cipher::from_shared_secret(
                    &shared_secret,
                    crate::chainparams::Network::Mainnet,
                    peer_role,
                );
                for dummy in &dummies {
                    let d_len: [u8; super::LENGTH_LEN] =
                        dummy[..super::LENGTH_LEN].try_into().unwrap();
                    assert_eq!(flip_receiver.decrypt_length(&d_len), 0);
                    assert_eq!(
                        flip_receiver.decrypt(&dummy[super::LENGTH_LEN..], &[], &mut []),
                        Ok(super::PacketKind::Decoy)
                    );
                }
                assert_eq!(flip_receiver.decrypt_length(&enc_len), contents.len());
                assert_eq!(
                    flip_receiver.decrypt(
                        &ciphertext[super::LENGTH_LEN..],
                        &flipped_aad,
                        &mut decrypted,
                    ),
                    Err(super::Error::AuthenticationFailed)
                );
            }

            if v.in_idx > 0 {
                let mut wrong_idx_receiver = super::Bip324Cipher::from_shared_secret(
                    &shared_secret,
                    crate::chainparams::Network::Mainnet,
                    peer_role,
                );
                let mut early_sender = super::Bip324Cipher::from_shared_secret(
                    &shared_secret,
                    crate::chainparams::Network::Mainnet,
                    role,
                );
                for dummy in &dummies[..dummies.len() - 1] {
                    let mut early_dummy = [0u8; super::PACKET_EXPANSION];
                    assert_eq!(
                        early_sender.encrypt(&[], &[], super::PacketKind::Decoy, &mut early_dummy),
                        Ok(())
                    );
                    let d_len: [u8; super::LENGTH_LEN] =
                        dummy[..super::LENGTH_LEN].try_into().unwrap();
                    assert_eq!(wrong_idx_receiver.decrypt_length(&d_len), 0);
                    assert_eq!(
                        wrong_idx_receiver.decrypt(&dummy[super::LENGTH_LEN..], &[], &mut []),
                        Ok(super::PacketKind::Decoy)
                    );
                }
                let mut early_pkt = vec![0u8; contents.len() + super::PACKET_EXPANSION];
                assert_eq!(
                    early_sender.encrypt(&contents, &aad, kind, &mut early_pkt),
                    Ok(())
                );
                let early_enc_len: [u8; super::LENGTH_LEN] =
                    early_pkt[..super::LENGTH_LEN].try_into().unwrap();
                assert_eq!(
                    wrong_idx_receiver.decrypt_length(&early_enc_len),
                    contents.len()
                );
                assert_eq!(
                    wrong_idx_receiver.decrypt(
                        &ciphertext[super::LENGTH_LEN..],
                        &aad,
                        &mut decrypted,
                    ),
                    Err(super::Error::AuthenticationFailed)
                );
            }
        }
    }

    #[test]
    fn chacha20_rfc8439_and_overflow_vectors() {
        check_chacha20(
            "",
            "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
            super::Nonce96 {
                first: 0x0900_0000,
                second: 0x4a00_0000,
            },
            1,
            concat!(
                "10f1e7e4d13b5915500fdd1fa32071c4c7d1f4c733c068030422aa9ac3d46c4e",
                "d2826446079faa0914c2d705d98b02a2b5129cd1de164eb9cbd083e8a2503c4e",
            ),
        );

        check_chacha20(
            concat!(
                "4c616469657320616e642047656e746c656d656e206f662074686520636c6173",
                "73206f66202739393a204966204920636f756c64206f6666657220796f75206f",
                "6e6c79206f6e652074697020666f7220746865206675747572652c2073756e73",
                "637265656e20776f756c642062652069742e",
            ),
            "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
            super::Nonce96 {
                first: 0,
                second: 0x4a00_0000,
            },
            1,
            concat!(
                "6e2e359a2568f98041ba0728dd0d6981e97e7aec1d4360c20a27afccfd9fae0b",
                "f91b65c5524733ab8f593dabcd62b3571639d624e65152ab8f530c359f0861d8",
                "07ca0dbf500d6a6156a38e088a22b65e52bc514d16ccf806818ce91ab7793736",
                "5af90bbf74a35be6b40b8eedf2785e42874d",
            ),
        );

        check_chacha20(
            "",
            "0000000000000000000000000000000000000000000000000000000000000000",
            super::Nonce96 {
                first: 0,
                second: 0,
            },
            0,
            concat!(
                "76b8e0ada0f13d90405d6ae55386bd28bdd219b8a08ded1aa836efcc8b770dc7",
                "da41597c5157488d7724e03fb8d84a376a43b8f41518a11cc387b669b2ee6586",
            ),
        );

        check_chacha20(
            "",
            "0000000000000000000000000000000000000000000000000000000000000000",
            super::Nonce96 {
                first: 0,
                second: 0,
            },
            1,
            concat!(
                "9f07e7be5551387a98ba977c732d080dcb0f29a048e3656912c6533e32ee7aed",
                "29b721769ce64e43d57133b074d839d531ed1f28510afb45ace10a1f4b794d6f",
            ),
        );

        check_chacha20(
            "",
            "0000000000000000000000000000000000000000000000000000000000000001",
            super::Nonce96 {
                first: 0,
                second: 0,
            },
            1,
            concat!(
                "3aeb5224ecf849929b9d828db1ced4dd832025e8018b8160b82284f3c949aa5a",
                "8eca00bbb4a73bdad192b5c42f73f2fd4e273644c8b36125a64addeb006c13a0",
            ),
        );

        check_chacha20(
            "",
            "00ff000000000000000000000000000000000000000000000000000000000000",
            super::Nonce96 {
                first: 0,
                second: 0,
            },
            2,
            concat!(
                "72d54dfbf12ec44b362692df94137f328fea8da73990265ec1bbbea1ae9af0ca",
                "13b25aa26cb4a648cb9b9d1be65b2c0924a66c54d545ec1b7374f4872e99f096",
            ),
        );

        check_chacha20(
            "",
            "0000000000000000000000000000000000000000000000000000000000000000",
            super::Nonce96 {
                first: 0,
                second: 0x0200_0000_0000_0000,
            },
            0,
            concat!(
                "c2c64d378cd536374ae204b9ef933fcd1a8b2288b3dfa49672ab765b54ee27c7",
                "8a970e0e955c14f3a88e741b97c286f75f8fc299e8148362fa198a39531bed6d",
            ),
        );

        check_chacha20(
            concat!(
                "0000000000000000000000000000000000000000000000000000000000000000",
                "0000000000000000000000000000000000000000000000000000000000000000",
            ),
            "0000000000000000000000000000000000000000000000000000000000000000",
            super::Nonce96 {
                first: 0,
                second: 0,
            },
            0,
            concat!(
                "76b8e0ada0f13d90405d6ae55386bd28bdd219b8a08ded1aa836efcc8b770dc7",
                "da41597c5157488d7724e03fb8d84a376a43b8f41518a11cc387b669b2ee6586",
            ),
        );

        check_chacha20(
            concat!(
                "416e79207375626d697373696f6e20746f20746865204945544620696e74656e",
                "6465642062792074686520436f6e7472696275746f7220666f72207075626c69",
                "636174696f6e20617320616c6c206f722070617274206f6620616e2049455446",
                "20496e7465726e65742d4472616674206f722052464320616e6420616e792073",
                "746174656d656e74206d6164652077697468696e2074686520636f6e74657874",
                "206f6620616e204945544620616374697669747920697320636f6e7369646572",
                "656420616e20224945544620436f6e747269627574696f6e222e205375636820",
                "73746174656d656e747320696e636c756465206f72616c2073746174656d656e",
                "747320696e20494554462073657373696f6e732c2061732077656c6c20617320",
                "7772697474656e20616e6420656c656374726f6e696320636f6d6d756e696361",
                "74696f6e73206d61646520617420616e792074696d65206f7220706c6163652c",
                "207768696368206172652061646472657373656420746f",
            ),
            "0000000000000000000000000000000000000000000000000000000000000001",
            super::Nonce96 {
                first: 0,
                second: 0x0200_0000_0000_0000,
            },
            1,
            concat!(
                "a3fbf07df3fa2fde4f376ca23e82737041605d9f4f4f57bd8cff2c1d4b7955ec",
                "2a97948bd3722915c8f3d337f7d370050e9e96d647b7c39f56e031ca5eb6250d",
                "4042e02785ececfa4b4bb5e8ead0440e20b6e8db09d881a7c6132f420e527950",
                "42bdfa7773d8a9051447b3291ce1411c680465552aa6c405b7764d5e87bea85a",
                "d00f8449ed8f72d0d662ab052691ca66424bc86d2df80ea41f43abf937d3259d",
                "c4b2d0dfb48a6c9139ddd7f76966e928e635553ba76c5c879d7b35d49eb2e62b",
                "0871cdac638939e25e8a1e0ef9d5280fa8ca328b351c3c765989cbcf3daa8b6c",
                "cc3aaf9f3979c92b3720fc88dc95ed84a1be059c6499b9fda236e7e818b04b0b",
                "c39c1e876b193bfe5569753f88128cc08aaa9b63d1a16f80ef2554d7189c411f",
                "5869ca52c5b83fa36ff216b9c1d30062bebcfd2dc5bce0911934fda79a86f6e6",
                "98ced759c3ff9b6477338f3da4f9cd8514ea9982ccafb341b2384dd902f3d1ab",
                "7ac61dd29c6f21ba5b862f3730e37cfdc4fd806c22f221",
            ),
        );

        check_chacha20(
            concat!(
                "2754776173206272696c6c69672c20616e642074686520736c6974687920746f",
                "7665730a446964206779726520616e642067696d626c6520696e207468652077",
                "6162653a0a416c6c206d696d737920776572652074686520626f726f676f7665",
                "732c0a416e6420746865206d6f6d65207261746873206f757467726162652e",
            ),
            "1c9240a5eb55d38af333888604f6b5f0473917c1402b80099dca5cbc207075c0",
            super::Nonce96 {
                first: 0,
                second: 0x0200_0000_0000_0000,
            },
            42,
            concat!(
                "62e6347f95ed87a45ffae7426f27a1df5fb69110044c0d73118effa95b01e5cf",
                "166d3df2d721caf9b21e5fb14c616871fd84c54f9d65b283196c7fe4f60553eb",
                "f39c6402c42234e32a356b3e764312a61a5532055716ead6962568f87d3f3f77",
                "04c6a8d1bcd1bf4d50d6154b6da731b187b58dfd728afa36757a797ac188d1",
            ),
        );

        check_chacha20(
            "",
            "0000000000000000000000000000000000000000000000000000000000000000",
            super::Nonce96 {
                first: 0,
                second: 0,
            },
            0,
            "76b8e0ada0f13d90405d6ae55386bd28bdd219b8a08ded1aa836efcc8b770dc7",
        );

        check_chacha20(
            "",
            "0000000000000000000000000000000000000000000000000000000000000001",
            super::Nonce96 {
                first: 0,
                second: 0x0200_0000_0000_0000,
            },
            0,
            "ecfa254f845f647473d3cb140da9e87606cb33066c447b87bc2666dde3fbb739",
        );

        check_chacha20(
            "",
            "1c9240a5eb55d38af333888604f6b5f0473917c1402b80099dca5cbc207075c0",
            super::Nonce96 {
                first: 0,
                second: 0x0200_0000_0000_0000,
            },
            0,
            "965e3bc6f9ec7ed9560808f4d229f94b137ff275ca9b3fcbdd59deaad23310ae",
        );

        check_chacha20(
            "",
            "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
            super::Nonce96 {
                first: 0,
                second: 0x4a00_0000,
            },
            1,
            concat!(
                "224f51f3401bd9e12fde276fb8631ded8c131f823d2c06e27e4fcaec9ef3cf788",
                "a3b0aa372600a92b57974cded2b9334794cba40c63e34cdea212c4cf07d41b76",
                "9a6749f3f630f4122cafe28ec4dc47e26d4346d70b98c73f3e9c53ac40c59453",
                "98b6eda1a832c89c167eacd901d7e2bf363",
            ),
        );

        check_chacha20(
            "",
            "0000000000000000000000000000000000000000000000000000000000000001",
            super::Nonce96 {
                first: 0,
                second: 0,
            },
            0,
            concat!(
                "4540f05a9f1fb296d7736e7b208e3c96eb4fe1834688d2604f450952ed432d41",
                "bbe2a0b6ea7566d2a5d1e7e20d42af2c53d792b1c43fea817e9ad275ae546963",
            ),
        );

        check_chacha20(
            "",
            "0000000000000000000000000000000000000000000000000000000000000000",
            super::Nonce96 {
                first: 0,
                second: 0x0100_0000_0000_0000,
            },
            0,
            concat!(
                "de9cba7bf3d69ef5e786dc63973f653a0b49e015adbff7134fcb7df137821031",
                "e85a050278a7084527214f73efc7fa5b5277062eb7a0433e445f41e3",
            ),
        );

        check_chacha20(
            "",
            "0000000000000000000000000000000000000000000000000000000000000000",
            super::Nonce96 {
                first: 0,
                second: 1,
            },
            0,
            concat!(
                "ef3fdfd6c61578fbf5cf35bd3dd33b8009631634d21e42ac33960bd138e50d32",
                "111e4caf237ee53ca8ad6426194a88545ddc497a0b466e7d6bbdb0041b2f586b",
            ),
        );

        check_chacha20(
            "",
            "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
            super::Nonce96 {
                first: 0,
                second: 0x0706_0504_0302_0100,
            },
            0,
            concat!(
                "f798a189f195e66982105ffb640bb7757f579da31602fc93ec01ac56f85ac3c1",
                "34a4547b733b46413042c9440049176905d3be59ea1c53f15916155c2be8241a",
                "38008b9a26bc35941e2444177c8ade6689de95264986d95889fb60e84629c9bd",
                "9a5acb1cc118be563eb9b3a4a472f82e09a7e778492b562ef7130e88dfe031c7",
                "9db9d4f7c7a899151b9a475032b63fc385245fe054e3dd5a97a5f576fe064025",
                "d3ce042c566ab2c507b138db853e3d6959660996546cc9c4a6eafdc777c040d7",
                "0eaf46f76dad3979e5c5360c3317166a1c894c94a371876a94df7628fe4eaaf2",
                "ccb27d5aaae0ad7ad0f9d4b6ad3b54098746d4524d38407a6deb3ab78fab78c9",
            ),
        );

        check_chacha20(
            "",
            "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
            super::Nonce96 {
                first: 0,
                second: 0xdead_beef_1234_5678,
            },
            u32::MAX,
            concat!(
                "2d292c880513397b91221c3a647cfb0765a4815894715f411e3df5e0dd0ba9df",
                "fd565dea5addbdb914208fde7950f23e0385f9a727143f6a6ac51d84b1c0fb3e",
                "2e3b00b63d6841a1cc6d1538b1d3a74bef1eb2f54c7b7281e36e484dba89b351",
                "c8f572617e61e342879f211b0e4c515df50ea9d0771518fad96cd0baee62deb6",
            ),
        );
    }

    #[test]
    fn chacha20_midblock_and_length_mismatch() {
        let key = [0u8; super::KEY_LEN];
        let mut full = super::ChaCha20::new(&key);
        let mut block = [0u8; super::BLOCK_LEN];
        full.keystream(&mut block);

        let mut split = super::ChaCha20::new(&key);
        let mut b1 = [0u8; 5];
        let mut b2 = [0u8; 7];
        let mut b3 = [0u8; 52];
        split.keystream(&mut b1);
        split.keystream(&mut b2);
        split.keystream(&mut b3);
        assert_eq!(&block[..5], &b1);
        assert_eq!(&block[5..12], &b2);
        assert_eq!(&block[12..], &b3);

        let mut out = [0u8; 3];
        assert_eq!(
            split.crypt(&[1, 2], &mut out),
            Err(super::Error::LengthMismatch {
                expected: 2,
                actual: 3,
            })
        );
    }

    #[test]
    fn fs_chacha20_vectors() {
        check_fs_chacha20(
            "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
            "0000000000000000000000000000000000000000000000000000000000000000",
            256,
            "a93df4ef03011f3db95f60d996e1785df5de38fc39bfcb663a47bb5561928349",
        );
        check_fs_chacha20(
            "01",
            "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
            5,
            "ea",
        );
        check_fs_chacha20(
            "e93fdb5c762804b9a706816aca31e35b11d2aa3080108ef46a5b1f1508819c0a",
            "8ec4c3ccdaea336bdeb245636970be01266509b33f3d2642504eaf412206207a",
            4096,
            "8bfaa4eacff308fdb4a94a5ff25bd9d0c1f84b77f81239f67ff39d6e1ac280c9",
        );
    }

    #[test]
    fn fs_chacha20_multi_rekey_and_length_mismatch() {
        let key = [0x42u8; super::KEY_LEN];
        let mut a = super::FsChaCha20::new(&key, nonzero(3));
        let mut b = super::FsChaCha20::new(&key, nonzero(3));
        let mut bad_out = [0u8; 2];
        assert_eq!(
            a.crypt(&[1, 2, 3], &mut bad_out),
            Err(super::Error::LengthMismatch {
                expected: 3,
                actual: 2,
            })
        );
        for i in 0..10u8 {
            let input = [i, i.wrapping_add(1), i.wrapping_add(2)];
            let mut ct = [0u8; 3];
            let mut pt = [0u8; 3];
            assert_eq!(a.crypt(&input, &mut ct), Ok(()));
            assert_eq!(b.crypt(&ct, &mut pt), Ok(()));
            assert_eq!(pt, input);
        }
    }

    #[test]
    fn poly1305_rfc8439_and_edge_vectors() {
        check_poly1305(
            "43727970746f6772617068696320466f72756d2052657365617263682047726f7570",
            "85d6be7857556d337f4452fe42d506a80103808afb0db2fd4abff6af4149f51b",
            "a8061dc1305136c6c22b8baf0c0127a9",
        );

        check_poly1305(
            concat!(
                "0000000000000000000000000000000000000000000000000000000000000000",
                "0000000000000000000000000000000000000000000000000000000000000000",
            ),
            "0000000000000000000000000000000000000000000000000000000000000000",
            "00000000000000000000000000000000",
        );

        let rfc_a3_msg = concat!(
            "416e79207375626d697373696f6e20746f20746865204945544620696e74656e",
            "6465642062792074686520436f6e7472696275746f7220666f72207075626c69",
            "636174696f6e20617320616c6c206f722070617274206f6620616e2049455446",
            "20496e7465726e65742d4472616674206f722052464320616e6420616e792073",
            "746174656d656e74206d6164652077697468696e2074686520636f6e74657874",
            "206f6620616e204945544620616374697669747920697320636f6e7369646572",
            "656420616e20224945544620436f6e747269627574696f6e222e205375636820",
            "73746174656d656e747320696e636c756465206f72616c2073746174656d656e",
            "747320696e20494554462073657373696f6e732c2061732077656c6c20617320",
            "7772697474656e20616e6420656c656374726f6e696320636f6d6d756e696361",
            "74696f6e73206d61646520617420616e792074696d65206f7220706c6163652c",
            "207768696368206172652061646472657373656420746f",
        );

        check_poly1305(
            rfc_a3_msg,
            "0000000000000000000000000000000036e5f6b5c5e06070f0efca96227a863e",
            "36e5f6b5c5e06070f0efca96227a863e",
        );

        check_poly1305(
            rfc_a3_msg,
            "36e5f6b5c5e06070f0efca96227a863e00000000000000000000000000000000",
            "f3477e7cd95417af89a6b8794c310cf0",
        );

        check_poly1305(
            concat!(
                "2754776173206272696c6c69672c20616e642074686520736c6974687920746f",
                "7665730a446964206779726520616e642067696d626c6520696e207468652077",
                "6162653a0a416c6c206d696d737920776572652074686520626f726f676f7665",
                "732c0a416e6420746865206d6f6d65207261746873206f757467726162652e",
            ),
            "1c9240a5eb55d38af333888604f6b5f0473917c1402b80099dca5cbc207075c0",
            "4541669a7eaaee61e708dc7cbcc5eb62",
        );

        check_poly1305(
            "ffffffffffffffffffffffffffffffff",
            "0200000000000000000000000000000000000000000000000000000000000000",
            "03000000000000000000000000000000",
        );

        check_poly1305(
            "02000000000000000000000000000000",
            "02000000000000000000000000000000ffffffffffffffffffffffffffffffff",
            "03000000000000000000000000000000",
        );

        check_poly1305(
            "fffffffffffffffffffffffffffffffff0ffffffffffffffffffffffffffffff11000000000000000000000000000000",
            "0100000000000000000000000000000000000000000000000000000000000000",
            "05000000000000000000000000000000",
        );

        check_poly1305(
            "fffffffffffffffffffffffffffffffffbfefefefefefefefefefefefefefefe01010101010101010101010101010101",
            "0100000000000000000000000000000000000000000000000000000000000000",
            "00000000000000000000000000000000",
        );

        check_poly1305(
            "fdffffffffffffffffffffffffffffff",
            "0200000000000000000000000000000000000000000000000000000000000000",
            "faffffffffffffffffffffffffffffff",
        );

        check_poly1305(
            "e33594d7505e43b900000000000000003394d7505e4379cd01000000000000000000000000000000000000000000000001000000000000000000000000000000",
            "0100000000000000040000000000000000000000000000000000000000000000",
            "14000000000000005500000000000000",
        );

        check_poly1305(
            "e33594d7505e43b900000000000000003394d7505e4379cd010000000000000000000000000000000000000000000000",
            "0100000000000000040000000000000000000000000000000000000000000000",
            "13000000000000000000000000000000",
        );

        check_poly1305(
            "01000005000014000050000040010000",
            "ffffff0300000000000000000000000000000000000000000000000000000000",
            "04000004000000000000000000000000",
        );

        check_poly1305(
            concat!(
                "8e993b9f48681273c29650ba32fc76ce48332ea7164d96a4476fb8c531a1186a",
                "c0dfc17c98dce87b4da7f011ec48c97271d2c20f9b928fe2270d6fb863d51738",
                "b48eeee314a7cc8ab932164548e526ae90224368517acfeabd6bb3732bc0e9da",
                "99832b61ca01b6de56244a9e88d5f9b37973f622a43d14a6599b1f654cb45a74",
                "e355a5",
            ),
            "eea6a7251c1e72916d11c2cb214d3c252539121d8e234e652d651fa4c8cff880",
            "f3ffc7703f9400e52a7dfb4b3d3305d9",
        );

        let total_key: [u8; super::KEY_LEN] =
            hex_array("01020304050607fffefdfcfbfaf9ffffffffffffffffffffffffffff00000000");
        let mut total = super::Poly1305::new(&total_key);
        for i in 0u16..256 {
            let byte = u8::try_from(i).unwrap();
            let key = [byte; super::KEY_LEN];
            let msg = vec![byte; usize::from(byte)];
            let mut poly = super::Poly1305::new(&key);
            poly.update(&msg);
            total.update(&poly.finalize());
        }
        assert_eq!(
            total.finalize(),
            hex_array("64afe2e8d6ad7bbdd287f97c44623d39")
        );

        check_poly1305(
            concat!(
                "000000000000000000000094000000000000b07c4300000000002c002600d500",
                "00000000000000000000000000bc58000000000000000000c9000000dd000000",
                "00000000000000d34c000000000000000000000000f9009100000000000000c2",
                "4b0000e900000000000000000000000000000000000e00000027000074000000",
                "0000000003000000000000f1000000000000dce2000000000000003900000000",
                "0000000000000000000000000000000000000000000000520000000000000000",
                "000000000000000000000000009500000000000000000000000000cf00826700",
                "000000a900000000000000000000000000000000000000000079000000000000",
                "0000de0000004c000000000033000000000000000000000000002800aa000000",
                "00003300860000e000000000",
            ),
            "6e543496db3cf677592989891ab021f58390feb84fb419fbc7bb516a60bfa302",
            "7ea80968354d40d9d790b45310caf7f3",
        );

        check_poly1305(
            concat!(
                "0000005900000000c40000002f00000000000000000000000000000029690000",
                "0000e8000037000000000000000000000000000b000000000000000000000000",
                "000000000000000000000000001800006e0000000000a4000000000000000000",
                "00000000000000004d00000000000000b0000000000000000000005a00000000",
                "0000000000b7c300000000000000540000000000000000000000000a00000000",
                "00005b0000000000000000000000000000000000002d00e70000000000000000",
                "000000000000003400006800d700000000000000000000360000000000000000",
                "00eb000000000000000000000000000000000000000000000000000028000000",
                "37000000000000000000000000000000000000000000000000000000008f0000",
                "000000000000000000000000",
            ),
            "f0b659a4f3143d8a1e1dacb9a409fe7e7cd501dfb58b16a2623046c5d337922a",
            "0e410fa9d7a40ac582e77546be9a72bb",
        );
    }

    #[test]
    fn aead_chacha20_poly1305_rfc8439_vectors() {
        check_aead(
            concat!(
                "4c616469657320616e642047656e746c656d656e206f662074686520636c6173",
                "73206f66202739393a204966204920636f756c64206f6666657220796f75206f",
                "6e6c79206f6e652074697020666f7220746865206675747572652c2073756e73",
                "637265656e20776f756c642062652069742e",
            ),
            "50515253c0c1c2c3c4c5c6c7",
            "808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f",
            super::Nonce96 {
                first: 7,
                second: 0x4746_4544_4342_4140,
            },
            concat!(
                "d31a8d34648e60db7b86afbc53ef7ec2a4aded51296e08fea9e2b5a736ee62d6",
                "3dbea45e8ca9671282fafb69da92728b1a71de0a9e060b2905d6a5b67ecd3b36",
                "92ddbd7f2d778b8c9803aee328091b58fab324e4fad675945585808b4831d7bc",
                "3ff4def08e4b7a9de576d26586cec64b61161ae10b594f09e26a7e902ecbd060",
                "0691",
            ),
        );

        check_aead(
            concat!(
                "496e7465726e65742d4472616674732061726520647261667420646f63756d65",
                "6e74732076616c696420666f722061206d6178696d756d206f6620736978206d",
                "6f6e74687320616e64206d617920626520757064617465642c207265706c6163",
                "65642c206f72206f62736f6c65746564206279206f7468657220646f63756d65",
                "6e747320617420616e792074696d652e20497420697320696e617070726f7072",
                "6961746520746f2075736520496e7465726e65742d4472616674732061732072",
                "65666572656e6365206d6174657269616c206f7220746f206369746520746865",
                "6d206f74686572207468616e206173202fe2809c776f726b20696e2070726f67",
                "726573732e2fe2809d",
            ),
            "f33388860000000000004e91",
            "1c9240a5eb55d38af333888604f6b5f0473917c1402b80099dca5cbc207075c0",
            super::Nonce96 {
                first: 0,
                second: 0x0807_0605_0403_0201,
            },
            concat!(
                "64a0861575861af460f062c79be643bd5e805cfd345cf389f108670ac76c8cb2",
                "4c6cfc18755d43eea09ee94e382d26b0bdb7b73c321b0100d4f03b7f355894cf",
                "332f830e710b97ce98c8a84abd0b948114ad176e008d33bd60f982b1ff37c855",
                "9797a06ef4f0ef61c186324e2b3506383606907b6a7c02b0f9f6157b53c867e4",
                "b9166c767b804d46a59b5216cde7a4e99040c5a40433225ee282a1b0a06c523e",
                "af4534d7f83fa1155b0047718cbc546a0d072b04b3564eea1b422273f548271a",
                "0bb2316053fa76991955ebd63159434ecebb4e466dae5a1073a6727627097a10",
                "49e617d91d361094fa68f0ff77987130305beaba2eda04df997b714d6c6f2c29",
                "a6ad5cb4022b02709beead9d67890cbb22392336fea1851f38",
            ),
        );

        check_aead(
            concat!(
                "8d2d6a8befd9716fab35819eaac83b33269afb9f1a00fddf66095a6c0cd91951",
                "a6b7ad3db580be0674c3f0b55f618e34",
            ),
            "",
            "72ddc73f07101282bbbcf853b9012a9f9695fc5d36b303a97fd0845d0314e0c3",
            super::Nonce96 {
                first: 0x3432_b75f,
                second: 0xb358_5537_eb7f_4024,
            },
            concat!(
                "f760b8224fb2a317b1b07875092606131232a5b86ae142df5df1c846a7f6341a",
                "f2564483dd77f836be45e6230808ffe402a6f0a3e8be074b3d1f4ea8a7b09451",
            ),
        );

        check_aead(
            "",
            concat!(
                "36970d8a704c065de16250c18033de5a400520ac1b5842b24551e5823a3314f3",
                "946285171e04a81ebfbe3566e312e74ab80e94c7dd2ff4e10de0098a58d0f503",
            ),
            "77adda51d6730b9ad6c995658cbd49f581b2547e7c0c08fcc24ceec797461021",
            super::Nonce96 {
                first: 0x1f90_da88,
                second: 0x75da_fa3e_f844_71a4,
            },
            "aaae5bb81e8407c94b2ae86ae0c7efbe",
        );
    }

    #[test]
    fn aead_error_cases() {
        let key = [0x11u8; super::KEY_LEN];
        let nonce = super::Nonce96 {
            first: 1,
            second: 2,
        };
        let mut aead = super::AeadChaCha20Poly1305::new(&key);
        let mut short_cipher = [0u8; super::TAG_LEN];
        assert_eq!(
            aead.encrypt(&[1], &[], nonce, &mut short_cipher),
            Err(super::Error::LengthMismatch {
                expected: super::TAG_LEN + 1,
                actual: super::TAG_LEN,
            })
        );
        let mut plain = [0u8; 2];
        assert_eq!(
            aead.decrypt(&short_cipher, &[], nonce, &mut plain),
            Err(super::Error::LengthMismatch {
                expected: super::TAG_LEN + 2,
                actual: super::TAG_LEN,
            })
        );
        assert_eq!(
            super::check_split_cipher_len(super::SplitCipherLens {
                plain1_len: 3,
                plain2_len: 4,
                cipher_len: 7 + super::TAG_LEN,
            }),
            Ok(7)
        );
        assert_eq!(
            super::check_split_cipher_len(super::SplitCipherLens {
                plain1_len: usize::MAX,
                plain2_len: 1,
                cipher_len: usize::MAX,
            }),
            Err(super::Error::LengthMismatch {
                expected: usize::MAX,
                actual: usize::MAX,
            })
        );
        assert_eq!(
            super::check_split_cipher_len(super::SplitCipherLens {
                plain1_len: usize::MAX - 5,
                plain2_len: 0,
                cipher_len: usize::MAX,
            }),
            Err(super::Error::LengthMismatch {
                expected: usize::MAX,
                actual: usize::MAX,
            })
        );
    }

    #[test]
    fn fs_chacha20_poly1305_vectors() {
        check_fs_aead(
            concat!(
                "d6a4cb04ef0f7c09c1866ed29dc24d820e75b0491032a51b4c3366f9ca35c19e",
                "a3047ec6be9d45f9637b63e1cf9eb4c2523a5aab7b851ebeba87199db0e839cf",
                "0d5c25e50168306377aedbe9089fd2463ded88b83211cf51b73b150608cc7a60",
                "0d0f11b9a742948482e1b109d8faf15b450aa7322e892fa2208c6691e3fecf4c",
                "711191b14d75a72147",
            ),
            "786cb9b6ebf44288974cf0",
            "5c9e1c3951a74fba66708bf9d2c217571684556b6a6a3573bff2847d38612654",
            500,
            concat!(
                "9dcebbd3281ea3dd8e9a1ef7d55a97abd6743e56ebc0c190cb2c4e14160b385e",
                "0bf508dddf754bd02c7c208447c131ce23e47a4a14dfaf5dd8bc601323950f75",
                "4e05d46e9232f83fc5120fbbef6f5347a826ec79a93820718d4ec7a2b7cfaaa4",
                "4b21e16d726448b62f803811aff4f6d827ed78e738ce8a507b81a8ae13131192",
                "8039213de18a5120dc9b7370baca878f50ff254418de3da50c",
            ),
        );

        check_fs_aead(
            concat!(
                "8349b7a2690b63d01204800c288ff1138a1d473c832c90ea8b3fc102d0bb3adc",
                "44261b247c7c3d6760bfbe979d061c305f46d94c0582ac3099f0bf249f8cb234",
            ),
            "",
            "3bd2093fcbcb0d034d8c569583c5425c1a53171ea299f8cc3bbf9ae3530adfce",
            60_000,
            concat!(
                "30a6757ff8439b975363f166a0fa0e36722ab35936abd704297948f45083f4d4",
                "99433137ce931f7fca28a0acd3bc30f57b550acbc21cbd45bbef0739d9caf30c",
                "14b94829deb27f0b1923a2af704ae5d6",
            ),
        );
    }

    #[test]
    fn fs_chacha20_poly1305_length_mismatch_does_not_advance() {
        let key = [0x33u8; super::KEY_LEN];
        let mut enc = super::FsChaCha20Poly1305::new(&key, nonzero(2));
        let mut dec = super::FsChaCha20Poly1305::new(&key, nonzero(2));

        let mut short = [0u8; super::TAG_LEN];
        assert_eq!(
            enc.encrypt(&[1, 2], &[], &mut short),
            Err(super::Error::LengthMismatch {
                expected: super::TAG_LEN + 2,
                actual: super::TAG_LEN,
            })
        );
        let mut plain_buf = [0u8; 2];
        assert_eq!(
            dec.decrypt(&short, &[], &mut plain_buf),
            Err(super::Error::LengthMismatch {
                expected: super::TAG_LEN + 2,
                actual: super::TAG_LEN,
            })
        );

        let mut ct = [0u8; super::TAG_LEN + 2];
        assert_eq!(enc.encrypt(&[1, 2], &[], &mut ct), Ok(()));
        assert_eq!(dec.decrypt(&ct, &[], &mut plain_buf), Ok(()));
        assert_eq!(plain_buf, [1, 2]);
    }

    #[test]
    fn hkdf_sha256_rfc5869_vectors() {
        check_hkdf(
            "0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b",
            "000102030405060708090a0b0c",
            "f0f1f2f3f4f5f6f7f8f9",
            "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf",
        );

        check_hkdf(
            concat!(
                "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
                "202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f",
                "404142434445464748494a4b4c4d4e4f",
            ),
            concat!(
                "606162636465666768696a6b6c6d6e6f707172737475767778797a7b7c7d7e7f",
                "808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f",
                "a0a1a2a3a4a5a6a7a8a9aaabacadaeaf",
            ),
            concat!(
                "b0b1b2b3b4b5b6b7b8b9babbbcbdbebfc0c1c2c3c4c5c6c7c8c9cacbcccdcecf",
                "d0d1d2d3d4d5d6d7d8d9dadbdcdddedfe0e1e2e3e4e5e6e7e8e9eaebecedeeef",
                "f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff",
            ),
            "b11e398dc80327a1c8e7f78c596a49344f012eda2d4efad8a050cc4c19afa97c",
        );

        check_hkdf(
            "0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b",
            "",
            "",
            "8da4e775a563c18f715f802a063c5a31b8a11f5c5ee1879ec3454e5f3c738d2d",
        );
    }

    #[test]
    fn bip324_packet_vectors_short() {
        check_packet_vector(
            &PacketVector {
                in_idx: 1,
                in_priv_ours: "61062ea5071d800bbfd59e2e8b53d47d194b095ae5a4df04936b49772ef0d4d7",
                in_ellswift_ours: "ec0adff257bbfe500c188c80b4fdd640f6b45a482bbc15fc7cef5931deff0aa186f6eb9bba7b85dc4dcc28b28722de1e3d9108b985e2967045668f66098e475b",
                in_ellswift_theirs: "a4a94dfce69b4a2a0a099313d10f9f7e7d649d60501c9e1d274c300e0d89aafaffffffffffffffffffffffffffffffffffffffffffffffffffffffff8faf88d5",
                in_initiating: true,
                in_contents: "8e",
                in_multiply: 1,
                in_aad: "",
                in_ignore: false,
                mid_shared_secret: "c6992a117f5edbea70c3f511d32d26b9798be4b81a62eaee1a5acaa8459a3592",
                mid_initiator_l: "9a6478b5fbab1f4dd2f78994b774c03211c78312786e602da75a0d1767fb55cf",
                mid_initiator_p: "7d0c7820ba6a4d29ce40baf2caa6035e04f1e1cefd59f3e7e59e9e5af84f1f51",
                mid_responder_l: "17bc726421e4054ac6a1d54915085aaa766f4d3cf67bbd168e6080eac289d15e",
                mid_responder_p: "9f0fc1c0e85fd9a8eee07e6fc41dba2ff54c7729068a239ac97c37c524cca1c0",
                mid_send_garbage_terminator: "faef555dfcdb936425d84aba524758f3",
                mid_recv_garbage_terminator: "02cb8ff24307a6e27de3b4e7ea3fa65b",
                out_session_id: "ce72dffb015da62b0d0f5474cab8bc72605225b0cee3f62312ec680ec5f41ba5",
                out_ciphertext: "7530d2a18720162ac09c25329a60d75adf36eda3c3",
                out_ciphertext_endswith: "",
            },
            true,
        );

        check_packet_vector(
            &PacketVector {
                in_idx: 999,
                in_priv_ours: "6f312890ec83bbb26798abaadd574684a53e74ccef7953b790fcc29409080246",
                in_ellswift_ours: "a8785af31c029efc82fa9fc677d7118031358d7c6a25b5779a9b900e5ccd94aac97eb36a3c5dbcdb2ca5843cc4c2fe0aaa46d10eb3d233a81c3dde476da00eef",
                in_ellswift_theirs: "fffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2f0000000000000000000000000000000000000000000000000000000000000000",
                in_initiating: false,
                in_contents: "3eb1d4e98035cfd8eeb29bac969ed3824a",
                in_multiply: 1,
                in_aad: "",
                in_ignore: false,
                mid_shared_secret: "a6f79eb08243b6f65dbe42bfe4a6cf3f131d6963fa5d06c770a18f7b9c489b78",
                mid_initiator_l: "efc938c88c925459a9c837238716cfadfb1c3016f60d12923933710b5fcc9b55",
                mid_initiator_p: "91702f3cbd33b3c4a0b29b40548aea1ab01e43582db194afee70637d247aa036",
                mid_responder_l: "7f457572e4260c611a6858acc8f325d87a3c8af8a59ce1da26ef6041f35715e8",
                mid_responder_p: "1fe4d56334f5b0a5bd3c71ce4e338f40fc7e194925daa7ee6ce98aecf1766d7c",
                mid_send_garbage_terminator: "44737108aec5f8b6c1c277b31bbce9c1",
                mid_recv_garbage_terminator: "ca29b3a35237f8212bd13ed187a1da2e",
                out_session_id: "b0490e26111cb2d55bbff2ace00f7f644f64006539abb4e7513f05107bb10608",
                out_ciphertext: "d78adbcba0eebfb15cfbd8142c84dc729d233d0dc11b1d851e46a114122b8d5b96b7d59317",
                out_ciphertext_endswith: "",
            },
            true,
        );

        check_packet_vector(
            &PacketVector {
                in_idx: 0,
                in_priv_ours: "846a784f1a03dea59cc679754a60a7145542fa130e3efbd815c81e909ce32933",
                in_ellswift_ours: "480eacf1536b52257bf8ce78d8f4ce09395d744767c6c129e7838947ee625af3245592c111275e877d5baae22584cb5f1153e67c16bcd7da767726cd0d0c846a",
                in_ellswift_theirs: "ffffffffffffffffffffffffffffffffffffffffffffffffffffffff22d5e441524d571a52b3def126189d3f416890a99d4da6ede2b0cde1760ce2c3f98457ae",
                in_initiating: true,
                in_contents: "054290a6c6ba8d80478172e89d32bf690913ae9835de6dcf206ff1f4d652286fe0ddf74deba41d55de3edc77c42a32af79bbea2c00bae7492264c60866ae5a",
                in_multiply: 1,
                in_aad: concat!(
                    "84932a55aac22b51e7b128d31d9f0550da28e6a3f394224707d878603386b2f9",
                    "d0c6bcd8046679bfed7b68c517e7431e75d9dd34605727d2ef1c2babbf680ecc",
                    "8d68d2c4886e9953a4034abde6da4189cd47c6bb3192242cf714d502ca6103ee",
                    "84e08bc2ca4fd370d5ad4e7d06c7fbf496c6c7cc7eb19c40c61fb33df2a9ba48",
                    "497a96c98d7b10c1f91098a6b7b16b4bab9687f27585ade1491ae0dba6a79e1e",
                    "2d85dd9d9d45c5135ca5fca3f0f99a60ea39edbc9efc7923111c937913f225d6",
                    "7788d5f7e8852b697e26b92ec7bfcaa334a1665511c2b4c0a42d06f7ab98a971",
                    "9516c8fd17f73804555ee84ab3b7d1762f6096b778d3cb9c799cbd49a9e4a325",
                    "197b4e6cc4a5c4651f8b41ff88a92ec428354531f970263b467c77ed11312e26",
                    "17d0d53fe9a8707f51f9f57a77bfb49afe3d89d85ec05ee17b9186f360c94ab8",
                    "bb2926b65ca99dae1d6ee1af96cad09de70b6767e949023e4b380e66669914a7",
                    "41ed0fa420a48dbc7bfae5ef2019af36d1022283dd90655f25eec7151d471265",
                    "d22a6d3f91dc700ba749bb67c0fe4bc0888593fbaf59d3c6fff1bf756a125910",
                    "a63b9682b597c20f560ecb99c11a92c8c8c3f7fbfaa103146083a0ccaecf7a5f",
                    "5e735a784a8820155914a289d57d8141870ffcaf588882332e0bcd8779efa931",
                    "aa108dab6c3cce76691e345df4a91a03b71074d66333fd3591bff071ea099360",
                    "f787bbe43b7b3dff2a59c41c7642eb79870222ad1c6f2e5a191ed5acea511346",
                    "79587c9cf71c7d8ee290be6bf465c4ee47897a125708704ad610d8d00252d019",
                    "59209d7cd04d5ecbbb1419a7e84037a55fefa13dee464b48a35c96bcb9a53e7e",
                    "d461c3a1607ee00c3c302fd47cd73fda7493e947c9834a92d63dcfbd65aa7c38",
                    "c3e3a2748bb5d9a58e7495d243d6b741078c8f7ee9c8813e473a323375702702",
                    "b0afae1550c8341eedf5247627343a95240cb02e3e17d5dca16f8d8d3b2228e1",
                    "9c06399f8ec5c5e9dbe4caef6a0ea3ffb1d3c7eac03ae030e791fa12e537c80d",
                    "56b55b764cadf27a8701052df1282ba8b5e3eb62b5dc7973ac40160e00722fa9",
                    "58d95102fc25c549d8c0e84bed95b7acb61ba65700c4de4feebf78d13b9682c5",
                    "2e937d23026fb4c6193e6644e2d3c99f91f4f39a8b9fc6d013f89c3793ef7039",
                    "87954dc0412b550652c01d922f525704d32d70d6d4079bc3551b563fb29577b3",
                    "aecdc9505011701dddfd94830431e7a4918927ee44fb3831ce8c4513839e2dee",
                    "a1287f3fa1ab9b61a256c09637dbc7b4f0f8fbb783840f9c24526da883b0df0c",
                    "473cf231656bd7bc1aaba7f321fec0971c8c2c3444bff2f55e1df7fea66ec3e4",
                    "40a612db9aa87bb505163a59e06b96d46f50d8120b92814ac5ab146bc78dbbf9",
                    "1065af26107815678ce6e33812e6bf3285d4ef3b7b04b076f21e7820dcbfdb4a",
                    "d5218cf4ff6a65812d8fcb98ecc1e95e2fa58e3efe4ce26cd0bd400d6036ab2a",
                    "d4f6c713082b5e3f1e04eb9e3b6c8f63f57953894b9e220e0130308e1fd91f72",
                    "d398c1e7962ca2c31be83f31d6157633581a0a6910496de8d55d3d07090b6aa0",
                    "87159e388b7e7dec60f5d8a60d93ca2ae91296bd484d916bfaaa17c8f45ea4b1",
                    "a91b37c82821199a2b7596672c37156d8701e7352aa48671d3b1bbbd2bd5f0a2",
                    "268894a25b0cb2514af39c8743f8cce8ab4b523053739fd8a522222a09acf51a",
                    "c704489cf17e4b7125455cb8f125b4d31af1eba1f8cf7f81a5a100a141a7ee72",
                    "e8083e065616649c241f233645c5fc865d17f0285f5c52d9f45312c979bfb3ce",
                    "5f2a1b951deddf280ffb3f370410cffd1583bfa90077835aa201a0712d1dcd12",
                    "93ee177738b14e6b5e2a496d05220c3253bb6578d6aff774be91946a614dd7e8",
                    "79fb3dcf7451e0b9adb6a8c44f53c2c464bcc0019e9fad89cac7791a0a3f2974",
                    "f759a9856351d4d2d7c5612c17cfc50f8479945df57716767b120a590f4bf656",
                    "f4645029a525694d8a238446c5f5c2c1c995c09c1405b8b1eb9e0352ffdf766c",
                    "c964f8dcf9f8f043dfab6d102cf4b298021abd78f1d9025fa1f8e1d710b38d9d",
                    "1652f2d88d1305874ec41609b6617b65c5adb19b6295dc5c5da5fdf69f28144e",
                    "a12f17c3c6fcce6b9b5157b3dfc969d6725fa5b098a4d9b1d31547ed4c918745",
                    "2d281d0a5d456008caf1aa251fac8f950ca561982dc2dc908d3691ee3b6ad3ae",
                    "3d22d002577264ca8e49c523bd51c4846be0d198ad9407bf6f7b82c79893eb2c",
                    "05fe9981f687a97a4f01fe45ff8c8b7ecc551135cd960a0d6001ad35020be07f",
                    "fb53cb9e731522ca8ae9364628914b9b8e8cc2f37f03393263603cc2b4529576",
                    "7eb0aac29b0930390eb89587ab2779d2e3decb8042acece725ba42eda650863f",
                    "418f8d0d50d104e44fbbe5aa7389a4a144a8cecf00f45fb14c39112f9bfb56c0",
                    "acbd44fa3ff261f5ce4acaa5134c2c1d0cca447040820c81ab1bcdc16aa075b7",
                    "c68b10d06bbb7ce08b5b805e0238f24402cf24a4b4e00701935a0c68add3de09",
                    "0903f9b85b153cb179a582f57113bfc21c2093803f0cfa4d9d4672c2b05a24f7",
                    "e4c34a8e9101b70303a7378b9c50b6cddd46814ef7fd73ef6923feceab8fc5aa",
                    "8b0d185f2e83c7a99dcb1077c0ab5c1f5d5f01ba2f0420443f75c4417db9ebf1",
                    "665efbb33dca224989920a64b44dc26f682cc77b4632c8454d49135e52503da8",
                    "55bc0f6ff8edc1145451a9772c06891f41064036b66c3119a0fc6e80dffeb65d",
                    "c456108b7ca0296f4175fff3ed2b0f842cd46bd7e86f4c62dfaf1ddbf836263c",
                    "00b34803de164983d0811cebfac86e7720c726d3048934c36c23189b02386a72",
                    "2ca9f0fe00233ab50db928d3bccea355cc681144b8b7edcaae4884d5a8f04425",
                    "c0890ae2c74326e138066d8c05f4c82b29df99b034ea727afde590a1f2177ace",
                    "3af99cfb1729d6539ce7f7f7314b046aab74497e63dd399e1f7d5f16517c23bd",
                    "830d1fdee810f3c3b77573dd69c4b97d80d71fb5a632e00acdfa4f8e829faf35",
                    "80d6a72c40b28a82172f8dcd4627663ebf6069736f21735fd84a226f427cd06b",
                    "b055f94e7c92f31c48075a2955d82a5b9d2d0198ce0d4e131a112570a8ee40fb",
                    "80462a81436a58e7db4e34b6e2c422e82f934ecda9949893da5730fc5c23c7c9",
                    "20f363f85ab28cc6a4206713c3152669b47efa8238fa826735f17b4e78750276",
                    "162024ec85458cd5808e06f40dd9fd43775a456a3ff6cae90550d76d8b2899e0",
                    "762ad9a371482b3e38083b1274708301d6346c22fea9bb4b73db490ff3ab05b2",
                    "f7f9e187adef139a7794454b7300b8cc64d3ad76c0e4bc54e08833a441925155",
                    "0655380d675bc91855aeb82585220bb97f03e976579c08f321b5f8f70988d306",
                    "1f41465517d53ac571dbf1b24b94443d2e9a8e8a79b392b3d6a4ecdd7f626925",
                    "c365ef6221305105ce9b5f5b6ecc5bed3d702bd4b7f5008aa8eb8c7aa3ade8ec",
                    "f6251516fbefeea4e1082aa0e1848eddb31ffe44b04792d296054402826e4bd0",
                    "54e671f223e5557e4c94f89ca01c25c44f1a2ff2c05a70b43408250705e1b858",
                    "bf0670679fdcd379203e36be3500dd981b1a6422c3cf15224f7fefdef0a5f225",
                    "c5a09d15767598ecd9e262460bb33a4b5d09a64591efabc57c923d3be4069790",
                    "32ae0bc0997b65336a06dd75b253332ad6a8b63ef043f780a1b3fb6d0b6cad98",
                    "b1ef4a02535eb39e14a866cfc5fc3a9c5deb2261300d71280ebe66a0776a1514",
                    "69551c3c5fa308757f956655278ec6330ae9e3625468c5f87e02cd9a6489910d",
                    "4143c1f4ee13aa21a6859d907b788e28572fecee273d44e4a900fa0aa668dd86",
                    "1a60fb6b6b12c2c5ef3c8df1bd7ef5d4b0d1cdb8c15fffbb365b9784bd94abd0",
                    "01c6966216b9b67554ad7cb7f958b70092514f7800fc40244003e0fd1133a9b8",
                    "50fb17f4fcafde07fc87b07fb510670654a5d2d6fc9876ac74728ea41593beef",
                    "003d6858786a52d3a40af7529596767c17000bfaf8dc52e871359f4ad8bf6e7b",
                    "2853e5229bdf39657e213580294a5317c5df172865e1e17fe37093b585e04613",
                    "f5f078f761b2b1752eb32983afda24b523af8851df9a02b37e77f543f18888a7",
                    "82a994a50563334282bf9cdfccc183fdf4fcd75ad86ee0d94f91ee2300a5befb",
                    "ccd14e03a77fc031a8cfe4f01e4c5290f5ac1da0d58ea054bd4837cfd93e5e34",
                    "fc0eb16e48044ba76131f228d16cde9b0bb978ca7cdcd10653c358bdb26fdb72",
                    "3a530232c32ae0a4cecc06082f46e1c1d596bfe60621ad1e354e01e07b040cc7",
                    "347c016653f44d926d13ca74e6cbc9d4ab4c99f4491c95c76fff5076b3936eb9",
                    "d0a286b97c035ca88a3c6309f5febfd4cdaac869e4f58ed409b1e9eb4192fb2f",
                    "9c2f12176d460fd98286c9d6df84598f260119fd29c63f800c07d8df83d5cc95",
                    "f8c2fea2812e7890e8a0718bb1e031ecbebc0436dcf3e3b9a58bcc06b4c17f71",
                    "1f80fe1dffc3326a6eb6e00283055c6dabe20d311bfd5019591b7954f8163c9a",
                    "fad9ef8390a38f3582e0a79cdf0353de8eeb6b5f9f27b16ffdef7dd62869b484",
                    "0ee226ccdce95e02c4545eb981b60571cd83f03dc5eaf8c97a0829a4318a9b3d",
                    "c06c0e003db700b2260ff1fa8fee66890e637b109abb03ec901b05ca599775f4",
                    "8af50154c0e67d82bf0f558d7d3e0778dc38bea1eb5f74dc8d7f90abdf5511a4",
                    "24be66bf8b6a3cacb477d2e7ef4db68d2eba4d5289122d851f9501ba7e9c4957",
                    "d8eba3be3fc8e785c4265a1d65c46f2809b70846c693864b169c9dcb78be26ea",
                    "14b8613f145b01887222979a9e67aee5f800caa6f5c4229bdeefc901232ace61",
                    "43c9865e4d9c07f51aa200afaf7e48a7d1d8faf366023beab12906ffcb3eaf72",
                    "c0eb68075e4daf3c080e0c31911befc16f0cc4a09908bb7c1e26abab38bd7b78",
                    "8e1a09c0edf1a35a38d2ff1d3ed47fcdaae2f0934224694f5b56705b9409b6d3",
                    "d64f3833b686f7576ec64bbdd6ff174e56c2d1edac0011f904681a73face2657",
                    "3fbba4e34652f7ae84acfb2fa5a5b3046f98178cd0831df7477de70e06a4c00e",
                    "305f31aafc026ef064dd68fd3e4252b1b91d617b26c6d09b6891a00df68f105b",
                    "5962e7f9d82da101dd595d286da721443b72b2aba2377f6e7772e33b3a5e3753",
                    "da9c2578c5d1daab80187f55518c72a64ee150a7cb5649823c08c9f62cd7d020",
                    "b45ec2cba8310db1a7785a46ab24785b4d54ff1660b5ca78e05a9a55edba9c60",
                    "bf044737bc468101c4e8bd1480d749be5024adefca1d998abe33eaeb6b11fbb3",
                    "9da5d905fdd3f611b2e51517ccee4b8af72c2d948573505590d61a6783ab7278",
                    "fc43fe55b1fcc0e7216444d3c8039bb8145ef1ce01c50e95a3f3feab0aee883f",
                    "db94cc13ee4d21c542aa795e18932228981690f4d4c57ca4db6eb5c092e29d8a",
                    "05139d509a8aeb48baa1eb97a76e597a32b280b5e9d6c36859064c98ff96ef51",
                    "26130264fa8d2f49213870d9fb036cff95da51f270311d9976208554e48ffd48",
                    "6470d0ecdb4e619ccbd8226147204baf8e235f54d8b1cba8fa34a9a4d055de51",
                    "5cdf180d2bb6739a175183c472e30b5c914d09eeb1b7dafd6872b38b48c6afc1",
                    "46101200e6e6a44fe5684e220adc11f5c403ddb15df8051e6bdef09117a3a534",
                    "9938513776286473a3cf1d2788bb875052a2e6459fa7926da33380149c7f98d7",
                    "700528a60c954e6f5ecb65842fde69d614be69eaa2040a4819ae6e756accf936",
                    "e14c1e894489744a79c1f2c1eb295d13e2d767c09964b61f9cfe497649f712",
                ),
                in_ignore: false,
                mid_shared_secret: "e500c670f1b32f60e05009bddcdbfa7153afb19c20479583a54b43d85b3433a8",
                mid_initiator_l: "67b155367abf65d45a60412e16bd5ef5e862aa0a4a7a56366cfcc602072176b8",
                mid_initiator_p: "93f5b4c59038c16c3f09793976c75e522bf994635e3f1ef9f04e628281e0d5f7",
                mid_responder_l: "08fe46857ab4e62d7463c00ac510e041d28dbfc21853e8f4db971890c7330098",
                mid_responder_p: "2271d5f5351a91ca768a83c5aa7f45fb2b2742e89351d93a680f51a030f9255c",
                mid_send_garbage_terminator: "3ba1f51de6272aa28fd21059b91d3893",
                mid_recv_garbage_terminator: "faf3b317340de00e29f2181db270ff81",
                out_session_id: "d083d09c1bdf71795b39a9534601cf7c7a7e767e578c44a17dfaf43a3c18f98c",
                out_ciphertext: "6aa28bc4b6719eca144ac33a3f17859317d5450e4978db9365ce61e7085a617dd386ec18eb436c9056aa1d2d4736c9bffd25803d967fcae916ce1647ccae3d5258b17dfa1cdc7eb99581c48ff2898ef92d3aa1",
                out_ciphertext_endswith: "",
            },
            true,
        );

        check_packet_vector(
            &PacketVector {
                in_idx: 223,
                in_priv_ours: "c0f15820459f64d98e5c48681d13340572c574533dd9f7161b85fcc8224fdf30",
                in_ellswift_ours: "682871104d694baca8b9c7990ae6288f49e1ff4feb21dd5cffad67db7752fdfb6c3608d6996c54be04b35feef037da09ee4d9dca2363b343bc2d4f6d0ea609da",
                in_ellswift_theirs: "56bd0c06f10352c3a1a9f4b4c92f6fa2b26df124b57878353c1fc691c51abea77c8817daeeb9fa546b77c8daf79d89b22b0e1b87574ece42371f00237aa9d83a",
                in_initiating: false,
                in_contents: concat!(
                    "7e0e78eb6990b059e6cf0ded66ea93ef82e72aa2f18ac24f2fc6ebab561ae557",
                    "420729da103f64cecfa20527e15f9fb669a49bbbf274ef0389b3e43c8c44e5f6",
                    "0bf2ac38e2b55e7ec4273dba15ba41d21f8f5b3ee1688b3c29951218caf847a9",
                    "7fb50d75a86515d445699497d968164bf740012679b8962de573be941c62b7ef",
                ),
                in_multiply: 1,
                in_aad: "",
                in_ignore: true,
                mid_shared_secret: "b764f617cf8c8dcf6018e4f5e8ee603a086498a3732621c9b0fc0a485ea0d2f0",
                mid_initiator_l: "e25747c749e78c7a0102352378f7c15566145b57f082f7e10b10a0606b323996",
                mid_initiator_p: "c0547fbf3082c7a0377b4e709b982ecb4710012dcf3b0c073ed3811a2b7c1309",
                mid_responder_l: "5bb291885bf5b08a4218c2bf3498d3591be93a47412c770b60299c8e740ac560",
                mid_responder_p: "fdf5a3e3e75afc15a924373e58af505052731efa75c76a1fa3546954d60b50b1",
                mid_send_garbage_terminator: "8461c1dc173be7e6a2316d09710ebd8d",
                mid_recv_garbage_terminator: "dfa2d33623fe80e2347999e6de0f96fd",
                out_session_id: "279a96e6ce08e5074608fcad77d6a78f90c8b618a4520575435b1a37b1c56df9",
                out_ciphertext: "",
                out_ciphertext_endswith: concat!(
                    "5afbd61f6e989833df2f12ff70c98f1a20ebe84acba2a05429cc6a57238dba87",
                    "cdc432474f378889b2d0e95ade9f892eb1a1f6b03b73f903682476537f653f73",
                    "8f7a9f1cc9856ed75f3d69122bdeb00af48e66a64872f639a67fc109ee5ca124",
                    "d0ee183da3c2b8f2da828850b50976b491f1add78d7f01e07565570621266852",
                ),
            },
            true,
        );

        check_packet_vector(
            &PacketVector {
                in_idx: 448,
                in_priv_ours: "96cb391886681d1d3e23948e51987771a8ec3001b640c18fb994a855cea66b6e",
                in_ellswift_ours: "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffdde3a077a6fd73711a27250c439ba78ef63d89cd0918c0a0a75f301ed96aa2a43ecf3f61",
                in_ellswift_theirs: "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffa7730be30000000000000000000000000000000000000000000000000000000000000000",
                in_initiating: true,
                in_contents: concat!(
                    "00cf68f8f7ac49ffaa02c4864fdf6dfe7bbf2c740b88d98c50ebafe32c92f342",
                    "7f57601ffcb21a3435979287db8fee6c302926741f9d5e464c647eeb9b7acaed",
                    "a46e00abd7506fc9a719847e9a7328215801e96198dac141a15c7c2f68e0690d",
                    "d1176292a0dded04d1f548aad88f1aebdc0a8f87da4bb22df32dd7c160c225b8",
                    "43e83f6525d6d484f502f16d923124fc538794e21da2eb689d18d87406ecced5",
                    "b9f92137239ed1d37bcfa7836641a83cf5e0a1cf63f51b06f158e499a459ede4",
                    "1c",
                ),
                in_multiply: 1,
                in_aad: "",
                in_ignore: false,
                mid_shared_secret: "779a18107756169a6b369d043f3ef9a90178c7ab8c8c37b4edcd9b5397e41eca",
                mid_initiator_l: "368c7283e088e40b79e6214046beab64cbac30a89940acbc30d430f941fe7d35",
                mid_initiator_p: "224065c728d5cdabbe209cd52621324471ce8dc229907c018cec05781a9c770d",
                mid_responder_l: "9ce33c019a081e5f8b62e1f12d652f0b036ed65f5de195d931dfcd92043b5eb2",
                mid_responder_p: "001e576d8828a6d84913b01cb88e8f5532207f34275017b61650ba1383646cbc",
                mid_send_garbage_terminator: "7bf55f6b58f73cdff19ee3292607239f",
                mid_recv_garbage_terminator: "d121874372c61a48fd87da6d01d89da4",
                out_session_id: "e9515794acced50e0550a3ebd95c170d2abd48b5f23fccca73bc597f00c88cf2",
                out_ciphertext: "",
                out_ciphertext_endswith: concat!(
                    "33953941be2682da1c6d1b167cbf180d7cb8159c94c6ea1c52356716f1057af4",
                    "df53321f18894c285f7b2fd85b2edc44a13c9295f310962fdfc8d944bd77c550",
                    "0b10ca68ca5d0977d19d183a7def742c41cfeee763dc09ef985c96ab6e74e464",
                    "f66992f752c9368e42082ad338705062ddfcad4ca1c9c54004b9345d8df25953",
                ),
            },
            true,
        );
    }

    #[test]
    fn bip324_packet_vector_4mb() {
        check_packet_vector(
            &PacketVector {
                in_idx: 673,
                in_priv_ours: "4a7065c3ddbf84e29b8e20da0da3aaae1f708eae8ad1af4c4c00f46a7cda7b6b",
                in_ellswift_ours: "ffffffffffffffffffffffffffffffffffffffffffffffffffffffff450012ec3aeecf516f4b374af2e7fbb040e92dc3c0f12eafd00c729a137f4e892e5293c3",
                in_ellswift_theirs: "9652d78baefc028cd37a6a92625b8b8f85fde1e4c944ad3f20e198bef8c02f19fffffffffffffffffffffffffffffffffffffffffffffffffffffffff2e91870",
                in_initiating: false,
                in_contents: "5c6272ee55da855bbbf7b1246d9885aa7aa601a715ab86fa46c50da533badf82b97597c968293ae04e",
                in_multiply: 97_561,
                in_aad: "",
                in_ignore: false,
                mid_shared_secret: "a993062a328371beecae7e2b05a34355c1cefbad7f855ad48331dcf002972999",
                mid_initiator_l: "24cdf9d8533696a5795cadcf5b94826ddbe5f047ba02c832b3495ac7c1110e31",
                mid_initiator_p: "7b5d1c66668d20d57a4e0a6ba4d9aa3e3ba0f704697aa7edb9ce9471d46647da",
                mid_responder_l: "e6a808d35ee403b3f4bbcd8fd49fa005a40dfaaf36f9f504318bb94637067060",
                mid_responder_p: "d6ae42117344fb71cb1817a1dc192a4b5bb35d885005093c3e9bd4576069b217",
                mid_send_garbage_terminator: "1fec304dcaacf1f5b088325306272d78",
                mid_recv_garbage_terminator: "d2d16a8452807baa4f63b059b5804624",
                out_session_id: "dccb606c4f2a0f64bc164dbc00eb0f6cf1474575e89d7928be6346720bb53610",
                out_ciphertext: "",
                out_ciphertext_endswith: concat!(
                    "58daef966f33c036740aeb3f6a4b31c0f0a070b25fd6a1abf82ef56fc2cb3ca8",
                    "da8c434f23790c69349dd0cb4058f88a7bd0e333c8ceba3c80f21e951b9fdb1c",
                    "84e2e7f49f43c21087566d58f1bcc42b041e0b462e37e927c0071caa9a2b650d",
                    "ccf448c9f88d73b62e80a3e5d5e4e46992e34b416ceb9590a7c8b7bfaccf37ab",
                ),
            },
            false,
        );
    }

    #[test]
    fn bip324_packet_vector_16mb() {
        check_packet_vector(
            &PacketVector {
                in_idx: 1024,
                in_priv_ours: "0f69aeffeff6172647ee5aa80bfb418ee742f4e9f1a51b463ac7c120d620e37d",
                in_ellswift_ours: "ffffffffffffffffffffffffffffffffffffffffffffffffffffffff04df0e67f9753e2cdb066b3b588a0069fde936a312e0d3f31acb335026b7072d8f2ad24c",
                in_ellswift_theirs: "12a50f3fafea7c1eeada4cf8d33777704b77361453afc83bda91eef349ae044d20126c6200547ea5a6911776c05dee2a7f1a9ba7dfbabbbd273c3ef29ef46e46",
                in_initiating: true,
                in_contents: concat!(
                    "5f67d15d22ca9b2804eeab0a66f7f8e3a10fa5de5809a046084348cbc5304e84",
                    "3ef96f59a59c7d7fdfe5946489f3ea297d941bac326225df316a25fc90f0e65b",
                    "0d31a9c497e960fdbf8c482516bc8a9c1c77b7f6d0e1143810c737f76f9224e6",
                    "f2c9af5186b4f7259c7e8d165b6e4fe3d38a60bdbdd4d06ecdcaaf62086070db",
                    "b68686b802d53dfd7db14b18743832605f5461ad81e2af4b7e8ff0eff0867a25",
                    "b93cec7becf15c43131895fed09a83bf1ee4a87d44dd0f02a837bf5a1232e201",
                    "cb882734eb9643dc2dc4d4e8b5690840766212c7ac8f38ad8a9ec47c7a9b3e02",
                    "2ae3eb6a32522128b518bd0d0085dd81c5",
                ),
                in_multiply: 69_615,
                in_aad: "",
                in_ignore: true,
                mid_shared_secret: "1756deace376ece25da9825fe49f76a9272a89a7b746c83ca2c4016f5a30ead4",
                mid_initiator_l: "15e26b12238d66ebc4cb72d16a62a8bb404c94d31bbe3b1d22a01b851e935010",
                mid_initiator_p: "c135367f39b24a9cc9b73ad628fba1887737f5686062c4c36146e76849828a50",
                mid_responder_l: "ffa25ddf7cd4cd10a47f6c3b32a54ee882837058e31677d3958539f4f23e4616",
                mid_responder_p: "12f9b3ebbf743f6b93c7d0f4f20259fac2a27ea6735fd9ef2e2699049af60fcc",
                mid_send_garbage_terminator: "4dfac3b0a99401f6aad1a8df3cd7dd05",
                mid_recv_garbage_terminator: "e5d4905a8b6a5d18ec6cebbdecd703d3",
                out_session_id: "fc2431beb9a666bf888df0662276a4b6a1af5061072992ef408f2b686c86a2ac",
                out_ciphertext: "",
                out_ciphertext_endswith: concat!(
                    "1a7f3fb83ad2b050b663b8df6b7c2cc2d8e169a869a58bf7ef5ab5db97a505c8",
                    "4a812e100d9445da4fc39a1176d6aed3995f6868631224b86f10603217c8d132",
                    "70e0c6d054ad9e0d0b7dc0c8e59a37cd05a0a45faa14b4ffc8d12b641f62e6f1",
                    "b71c1f72b737e9ce3fe74be779b25e70bf11d98766b3876d0fa28d3c669087fc",
                ),
            },
            false,
        );
    }

    #[test]
    fn bip324_cipher_bounds_and_networks() {
        let secret = [0x55u8; super::KEY_LEN];
        let mainnet = super::SessionKeys::derive(&secret, crate::chainparams::Network::Mainnet);
        let signet = super::SessionKeys::derive(&secret, crate::chainparams::Network::Signet);
        assert_ne!(mainnet.session_id, signet.session_id);
        assert_ne!(mainnet.initiator_l, signet.initiator_l);
        let custom = super::SessionKeys::derive(&secret, crate::fixtures::mutinynet());
        assert_ne!(custom.session_id, signet.session_id);
        assert_ne!(custom.initiator_l, signet.initiator_l);

        let initiator = super::Bip324Cipher::from_session_keys(&mainnet, super::Role::Initiator);
        let responder = super::Bip324Cipher::from_session_keys(&mainnet, super::Role::Responder);
        assert_eq!(
            initiator.send_garbage_terminator(),
            &mainnet.initiator_garbage_terminator
        );
        assert_eq!(
            initiator.recv_garbage_terminator(),
            &mainnet.responder_garbage_terminator
        );
        assert_eq!(
            responder.send_garbage_terminator(),
            &mainnet.responder_garbage_terminator
        );
        assert_eq!(
            responder.recv_garbage_terminator(),
            &mainnet.initiator_garbage_terminator
        );

        let mut cipher = super::Bip324Cipher::from_shared_secret(
            &secret,
            crate::chainparams::Network::Regtest,
            super::Role::Initiator,
        );
        let mut short_out = [0u8; super::PACKET_EXPANSION - 1];
        assert_eq!(
            cipher.encrypt(&[], &[], super::PacketKind::Genuine, &mut short_out),
            Err(super::Error::LengthMismatch {
                expected: super::PACKET_EXPANSION,
                actual: super::PACKET_EXPANSION - 1,
            })
        );

        let oversized = vec![0u8; super::PACKET_CONTENTS_MAX + 1];
        let mut dummy = [0u8; 0];
        assert_eq!(
            cipher.encrypt(&oversized, &[], super::PacketKind::Genuine, &mut dummy),
            Err(super::Error::ContentsTooLong {
                length: super::PACKET_CONTENTS_MAX + 1,
            })
        );

        let mut peer = super::Bip324Cipher::from_shared_secret(
            &secret,
            crate::chainparams::Network::Regtest,
            super::Role::Responder,
        );
        let mut packet = [0u8; super::PACKET_EXPANSION + 3];
        assert_eq!(
            cipher.encrypt(&[1, 2, 3], &[], super::PacketKind::Genuine, &mut packet),
            Ok(())
        );
        let enc_len: [u8; super::LENGTH_LEN] = packet[..super::LENGTH_LEN].try_into().unwrap();
        assert_eq!(peer.decrypt_length(&enc_len), 3);

        let mut wrong_contents = [0u8; 2];
        assert_eq!(
            peer.decrypt(&packet[super::LENGTH_LEN..], &[], &mut wrong_contents),
            Err(super::Error::LengthMismatch {
                expected: 3,
                actual: 2,
            })
        );
        let mut right_contents = [0u8; 3];
        assert_eq!(
            peer.decrypt(
                &packet[super::LENGTH_LEN..packet.len() - 1],
                &[],
                &mut right_contents,
            ),
            Err(super::Error::LengthMismatch {
                expected: 3 + super::HEADER_LEN + super::TAG_LEN,
                actual: 3 + super::HEADER_LEN + super::TAG_LEN - 1,
            })
        );
        assert_eq!(
            peer.decrypt(&packet[super::LENGTH_LEN..], &[], &mut right_contents),
            Ok(super::PacketKind::Genuine)
        );
        assert_eq!(right_contents, [1, 2, 3]);

        let mut second_packet = [0u8; super::PACKET_EXPANSION + 2];
        assert_eq!(
            cipher.encrypt(&[4, 5], &[], super::PacketKind::Decoy, &mut second_packet),
            Ok(())
        );
        let enc_len2: [u8; super::LENGTH_LEN] =
            second_packet[..super::LENGTH_LEN].try_into().unwrap();
        assert_eq!(peer.decrypt_length(&enc_len2), 2);
        let mut bad_payload = second_packet[super::LENGTH_LEN..].to_vec();
        bad_payload[0] ^= 1;
        let mut second_contents = [0u8; 2];
        assert_eq!(
            peer.decrypt(&bad_payload, &[], &mut second_contents),
            Err(super::Error::AuthenticationFailed)
        );

        let mut third_packet = [0u8; super::PACKET_EXPANSION + 1];
        assert_eq!(
            cipher.encrypt(&[9], &[], super::PacketKind::Genuine, &mut third_packet),
            Ok(())
        );
        let enc_len3: [u8; super::LENGTH_LEN] =
            third_packet[..super::LENGTH_LEN].try_into().unwrap();
        assert_eq!(peer.decrypt_length(&enc_len3), 1);
        let mut third_contents = [0u8; 1];
        assert_eq!(
            peer.decrypt(&third_packet[super::LENGTH_LEN..], &[], &mut third_contents),
            Ok(super::PacketKind::Genuine)
        );
        assert_eq!(third_contents, [9]);
    }

    #[test]
    #[should_panic(expected = "decrypt called before decrypt_length")]
    fn bip324_decrypt_before_decrypt_length_panics() {
        let secret = [0x66u8; super::KEY_LEN];
        let mut receiver = super::Bip324Cipher::from_shared_secret(
            &secret,
            crate::chainparams::Network::Regtest,
            super::Role::Responder,
        );
        let mut contents = [0u8; 0];
        let _ = receiver.decrypt(
            &[0u8; super::HEADER_LEN + super::TAG_LEN],
            &[],
            &mut contents,
        );
    }

    #[test]
    #[should_panic]
    fn bip324_decrypt_length_twice_panics() {
        let secret = [0x66u8; super::KEY_LEN];
        let mut receiver = super::Bip324Cipher::from_shared_secret(
            &secret,
            crate::chainparams::Network::Regtest,
            super::Role::Responder,
        );
        let _ = receiver.decrypt_length(&[0u8; super::LENGTH_LEN]);
        let _ = receiver.decrypt_length(&[0u8; super::LENGTH_LEN]);
    }

    #[test]
    fn bip324_header_ignores_reserved_bits() {
        let secret = [0x77u8; super::KEY_LEN];
        let keys = super::SessionKeys::derive(&secret, crate::chainparams::Network::Mainnet);
        let mut raw_l = super::FsChaCha20::new(&keys.initiator_l, super::REKEY_INTERVAL);
        let mut raw_p = super::FsChaCha20Poly1305::new(&keys.initiator_p, super::REKEY_INTERVAL);
        let mut receiver = super::Bip324Cipher::from_session_keys(&keys, super::Role::Responder);

        for (header_byte, expected_kind) in [
            (0x7fu8, super::PacketKind::Genuine),
            (0x80u8, super::PacketKind::Decoy),
            (0xffu8, super::PacketKind::Decoy),
        ] {
            let mut enc_len = [0u8; super::LENGTH_LEN];
            assert_eq!(raw_l.crypt(&[2, 0, 0], &mut enc_len), Ok(()));
            assert_eq!(receiver.decrypt_length(&enc_len), 2);
            let mut aead_ct = [0u8; 1 + 2 + super::TAG_LEN];
            assert_eq!(
                raw_p.encrypt_split(&[header_byte], &[0xaa, 0xbb], &[], &mut aead_ct),
                Ok(())
            );
            let mut contents = [0u8; 2];
            assert_eq!(
                receiver.decrypt(&aead_ct, &[], &mut contents),
                Ok(expected_kind)
            );
            assert_eq!(contents, [0xaa, 0xbb]);
        }
    }

    #[test]
    fn ellswift_key_exchange_round_trip() {
        let init_sk = secp256k1::SecretKey::from_secret_bytes([0x11; super::KEY_LEN]).unwrap();
        let resp_sk = secp256k1::SecretKey::from_secret_bytes([0x22; super::KEY_LEN]).unwrap();
        let init_kp = super::KeyPair::new(init_sk, [0x33; super::KEY_LEN]);
        let resp_kp = super::KeyPair::new(resp_sk, [0x44; super::KEY_LEN]);
        let init_kp_other_entropy = super::KeyPair::new(init_sk, [0x55; super::KEY_LEN]);
        assert_ne!(init_kp.pubkey(), init_kp_other_entropy.pubkey());
        assert!(!format!("{init_kp:?}").is_empty());

        let init_pub = init_kp.pubkey();
        let resp_pub = resp_kp.pubkey();
        assert_eq!(
            init_kp.shared_secret(&resp_pub, super::Role::Initiator),
            resp_kp.shared_secret(&init_pub, super::Role::Responder)
        );
        assert_ne!(
            init_kp.shared_secret(&resp_pub, super::Role::Initiator),
            init_kp.shared_secret(&resp_pub, super::Role::Responder)
        );

        let mut initiator = init_kp.derive_cipher(
            &resp_pub,
            crate::chainparams::Network::Regtest,
            super::Role::Initiator,
        );
        let mut responder = resp_kp.derive_cipher(
            &init_pub,
            crate::chainparams::Network::Regtest,
            super::Role::Responder,
        );
        assert!(!format!("{initiator:?}").is_empty());
        assert_eq!(initiator.session_id(), responder.session_id());
        assert_eq!(
            initiator.send_garbage_terminator(),
            responder.recv_garbage_terminator()
        );
        assert_eq!(
            initiator.recv_garbage_terminator(),
            responder.send_garbage_terminator()
        );

        let mut packet = [0u8; super::PACKET_EXPANSION + 4];
        assert_eq!(
            initiator.encrypt(b"ping", b"aad", super::PacketKind::Genuine, &mut packet),
            Ok(())
        );
        let enc_len: [u8; super::LENGTH_LEN] = packet[..super::LENGTH_LEN].try_into().unwrap();
        assert_eq!(responder.decrypt_length(&enc_len), 4);
        let mut plain = [0u8; 4];
        assert_eq!(
            responder.decrypt(&packet[super::LENGTH_LEN..], b"aad", &mut plain),
            Ok(super::PacketKind::Genuine)
        );
        assert_eq!(&plain, b"ping");
    }

    #[test]
    fn error_display_formats_all_variants() {
        assert!(
            !format!(
                "{}",
                super::Error::LengthMismatch {
                    expected: 10,
                    actual: 5,
                }
            )
            .is_empty()
        );
        assert!(!format!("{}", super::Error::ContentsTooLong { length: 1 << 24 }).is_empty());
        assert!(!format!("{}", super::Error::AuthenticationFailed).is_empty());
    }

    #[test]
    fn chacha20_crypt_in_place_matches_crypt_across_chunk_sizes() {
        let key = [0x42u8; super::KEY_LEN];
        let nonce = super::Nonce96 {
            first: 7,
            second: 0x0102_0304_0506_0708,
        };
        let input: Vec<u8> = (0..213u16).map(|i| (i & 0xff) as u8).collect();
        let mut expected = vec![0u8; input.len()];
        let mut reference = super::ChaCha20::new(&key);
        reference.seek(nonce, 1);
        assert_eq!(reference.crypt(&input, &mut expected), Ok(()));

        let mut in_place_whole = input.clone();
        let mut cipher = super::ChaCha20::new(&key);
        cipher.seek(nonce, 1);
        cipher.crypt_in_place(&mut in_place_whole);
        assert_eq!(in_place_whole, expected);

        let mut in_place_chunked = input.clone();
        let mut chunked = super::ChaCha20::new(&key);
        chunked.seek(nonce, 1);
        let mut offset = 0;
        for size in [0, 1, 13, 50, 64, 17, 68] {
            chunked.crypt_in_place(&mut in_place_chunked[offset..offset + size]);
            offset += size;
        }
        assert_eq!(offset, input.len());
        assert_eq!(in_place_chunked, expected);

        let parallel_chunks = [
            0usize, 1, 13, 256, 50, 273, 64, 17, 321, 5, 0, 344, 397, 378,
        ];
        let parallel_len: usize = parallel_chunks.iter().sum();
        let parallel_input: Vec<u8> = (0..parallel_len)
            .map(|i| (i.wrapping_mul(31) ^ 0xa5) as u8)
            .collect();

        let mut expected_ks = vec![0u8; parallel_len];
        let mut ks_ref = super::ChaCha20::new(&key);
        ks_ref.seek(nonce, 1);
        ks_ref.keystream(&mut expected_ks);

        let expected_ct: Vec<u8> = parallel_input
            .iter()
            .zip(&expected_ks)
            .map(|(&p, &k)| p ^ k)
            .collect();

        let mut ks_chunked = vec![0u8; parallel_len];
        let mut crypt_chunked = vec![0u8; parallel_len];
        let mut in_place_parallel = parallel_input.clone();
        let mut ks_cipher = super::ChaCha20::new(&key);
        let mut crypt_cipher = super::ChaCha20::new(&key);
        let mut in_place_cipher = super::ChaCha20::new(&key);
        ks_cipher.seek(nonce, 1);
        crypt_cipher.seek(nonce, 1);
        in_place_cipher.seek(nonce, 1);

        let mut parallel_offset = 0;
        for size in parallel_chunks {
            let end = parallel_offset + size;
            ks_cipher.keystream(&mut ks_chunked[parallel_offset..end]);
            assert_eq!(
                crypt_cipher.crypt(
                    &parallel_input[parallel_offset..end],
                    &mut crypt_chunked[parallel_offset..end],
                ),
                Ok(())
            );
            in_place_cipher.crypt_in_place(&mut in_place_parallel[parallel_offset..end]);
            parallel_offset = end;
        }
        assert_eq!(parallel_offset, parallel_len);
        assert_eq!(ks_chunked, expected_ks);
        assert_eq!(crypt_chunked, expected_ct);
        assert_eq!(in_place_parallel, expected_ct);
    }

    #[test]
    fn aead_decrypt_in_place_round_trip_and_errors() {
        let key = [0x99u8; super::KEY_LEN];
        let nonce = super::Nonce96 {
            first: 3,
            second: 11,
        };
        let mut aead = super::AeadChaCha20Poly1305::new(&key);
        let mut short = [0u8; super::TAG_LEN - 1];
        assert_eq!(
            aead.decrypt_in_place(&mut short, b"aad", nonce),
            Err(super::Error::LengthMismatch {
                expected: super::TAG_LEN,
                actual: super::TAG_LEN - 1,
            })
        );

        for plain_len in [0usize, 1, 17, 64, 131] {
            let plain: Vec<u8> = (0..plain_len).map(|i| (i * 31) as u8).collect();
            let mut cipher = vec![0u8; plain_len + super::TAG_LEN];
            assert_eq!(aead.encrypt(&plain, b"aad", nonce, &mut cipher), Ok(()));

            let mut tampered = cipher.clone();
            tampered[0] ^= 0x01;
            let snapshot = tampered.clone();
            assert_eq!(
                aead.decrypt_in_place(&mut tampered, b"aad", nonce),
                Err(super::Error::AuthenticationFailed)
            );
            assert_eq!(tampered, snapshot);

            let mut buf = cipher.clone();
            assert_eq!(aead.decrypt_in_place(&mut buf, b"aad", nonce), Ok(()));
            assert_eq!(&buf[..plain_len], plain.as_slice());
        }
    }

    #[test]
    fn fs_aead_decrypt_in_place_rekeys_and_advances_on_auth_failure() {
        let key = [0x5au8; super::KEY_LEN];
        let interval = std::num::NonZeroU32::new(2).unwrap();
        let mut enc = super::FsChaCha20Poly1305::new(&key, interval);
        let mut dec = super::FsChaCha20Poly1305::new(&key, interval);

        let mut short = [0u8; super::TAG_LEN - 1];
        assert_eq!(
            dec.decrypt_in_place(&mut short, &[]),
            Err(super::Error::LengthMismatch {
                expected: super::TAG_LEN,
                actual: super::TAG_LEN - 1,
            })
        );

        for idx in 0..5u8 {
            let plain = [idx; 19];
            let mut ct = vec![0u8; plain.len() + super::TAG_LEN];
            assert_eq!(enc.encrypt(&plain, &[idx], &mut ct), Ok(()));
            if idx == 2 {
                ct[5] ^= 0x80;
                let snapshot = ct.clone();
                assert_eq!(
                    dec.decrypt_in_place(&mut ct, &[idx]),
                    Err(super::Error::AuthenticationFailed)
                );
                assert_eq!(ct, snapshot);
            } else {
                assert_eq!(dec.decrypt_in_place(&mut ct, &[idx]), Ok(()));
                assert_eq!(&ct[..plain.len()], plain.as_slice());
            }
        }
    }

    #[test]
    fn bip324_decrypt_in_place_handles_genuine_decoy_zero_length_and_tamper() {
        let secret = [0x3cu8; super::KEY_LEN];
        let mut sender = super::Bip324Cipher::from_shared_secret(
            &secret,
            crate::chainparams::Network::Regtest,
            super::Role::Initiator,
        );
        let mut receiver = super::Bip324Cipher::from_shared_secret(
            &secret,
            crate::chainparams::Network::Regtest,
            super::Role::Responder,
        );

        let cases: [(&[u8], &[u8], super::PacketKind); 4] = [
            (b"", b"init", super::PacketKind::Genuine),
            (b"", b"", super::PacketKind::Decoy),
            (b"hello bip324", b"", super::PacketKind::Genuine),
            (b"decoy payload", b"", super::PacketKind::Decoy),
        ];

        for (contents, aad, kind) in cases {
            let mut packet = vec![0u8; contents.len() + super::PACKET_EXPANSION];
            assert_eq!(sender.encrypt(contents, aad, kind, &mut packet), Ok(()));
            let enc_len: [u8; super::LENGTH_LEN] = packet[..super::LENGTH_LEN].try_into().unwrap();
            assert_eq!(receiver.decrypt_length(&enc_len), contents.len());

            let mut wrong_len = vec![0u8; contents.len() + super::HEADER_LEN + super::TAG_LEN - 1];
            assert_eq!(
                receiver.decrypt_in_place(&mut wrong_len, aad),
                Err(super::Error::LengthMismatch {
                    expected: contents.len() + super::HEADER_LEN + super::TAG_LEN,
                    actual: wrong_len.len(),
                })
            );

            let mut payload = packet[super::LENGTH_LEN..].to_vec();
            assert_eq!(receiver.decrypt_in_place(&mut payload, aad), Ok(kind));
            assert_eq!(
                &payload[super::HEADER_LEN..super::HEADER_LEN + contents.len()],
                contents
            );
        }

        let mut bad_pkt = vec![0u8; 8 + super::PACKET_EXPANSION];
        assert_eq!(
            sender.encrypt(b"tampered", b"", super::PacketKind::Genuine, &mut bad_pkt),
            Ok(())
        );
        let bad_len: [u8; super::LENGTH_LEN] = bad_pkt[..super::LENGTH_LEN].try_into().unwrap();
        assert_eq!(receiver.decrypt_length(&bad_len), 8);
        let mut bad_payload = bad_pkt[super::LENGTH_LEN..].to_vec();
        bad_payload[1] ^= 0xff;
        let snapshot = bad_payload.clone();
        assert_eq!(
            receiver.decrypt_in_place(&mut bad_payload, b""),
            Err(super::Error::AuthenticationFailed)
        );
        assert_eq!(bad_payload, snapshot);

        let mut next_pkt = vec![0u8; 5 + super::PACKET_EXPANSION];
        assert_eq!(
            sender.encrypt(b"after", b"", super::PacketKind::Genuine, &mut next_pkt),
            Ok(())
        );
        let next_len: [u8; super::LENGTH_LEN] = next_pkt[..super::LENGTH_LEN].try_into().unwrap();
        assert_eq!(receiver.decrypt_length(&next_len), 5);
        let mut next_payload = next_pkt[super::LENGTH_LEN..].to_vec();
        assert_eq!(
            receiver.decrypt_in_place(&mut next_payload, b""),
            Ok(super::PacketKind::Genuine)
        );
        assert_eq!(
            &next_payload[super::HEADER_LEN..super::HEADER_LEN + 5],
            b"after"
        );
    }

    #[test]
    #[should_panic(expected = "decrypt_in_place called before decrypt_length")]
    fn bip324_decrypt_in_place_panics_before_decrypt_length() {
        let secret = [0x11u8; super::KEY_LEN];
        let mut receiver = super::Bip324Cipher::from_shared_secret(
            &secret,
            crate::chainparams::Network::Regtest,
            super::Role::Responder,
        );
        let mut buf = [0u8; super::HEADER_LEN + super::TAG_LEN];
        let _ = receiver.decrypt_in_place(&mut buf, &[]);
    }

    #[test]
    fn bip324_split_preserves_independent_send_recv_and_debug() {
        let secret = [0x5au8; super::KEY_LEN];
        let init = super::Bip324Cipher::from_shared_secret(
            &secret,
            crate::chainparams::Network::Regtest,
            super::Role::Initiator,
        );
        let resp = super::Bip324Cipher::from_shared_secret(
            &secret,
            crate::chainparams::Network::Regtest,
            super::Role::Responder,
        );
        let expected_sid = *init.session_id();
        let expected_send_term = *init.send_garbage_terminator();
        let expected_recv_term = *init.recv_garbage_terminator();
        let (mut init_send, mut init_recv) = init.split();
        let (mut resp_send, mut resp_recv) = resp.split();

        assert!(format!("{init_send:?}").contains("Bip324SendCipher"));
        assert!(format!("{init_recv:?}").contains("Bip324RecvCipher"));
        assert_eq!(init_send.session_id(), &expected_sid);
        assert_eq!(init_send.send_garbage_terminator(), &expected_send_term);
        assert_eq!(init_recv.recv_garbage_terminator(), &expected_recv_term);

        let mut init_pkt = vec![0u8; 4 + super::PACKET_EXPANSION];
        assert_eq!(
            init_send.encrypt(b"ping", b"", super::PacketKind::Genuine, &mut init_pkt),
            Ok(())
        );
        let mut resp_pkt = vec![0u8; 4 + super::PACKET_EXPANSION];
        assert_eq!(
            resp_send.encrypt(b"pong", b"", super::PacketKind::Genuine, &mut resp_pkt),
            Ok(())
        );

        let init_len: [u8; super::LENGTH_LEN] = init_pkt[..super::LENGTH_LEN].try_into().unwrap();
        assert_eq!(resp_recv.decrypt_length(&init_len), 4);
        let mut init_body = init_pkt[super::LENGTH_LEN..].to_vec();
        assert_eq!(
            resp_recv.decrypt_in_place(&mut init_body, b""),
            Ok(super::PacketKind::Genuine)
        );
        assert_eq!(
            &init_body[super::HEADER_LEN..super::HEADER_LEN + 4],
            b"ping"
        );

        let resp_len: [u8; super::LENGTH_LEN] = resp_pkt[..super::LENGTH_LEN].try_into().unwrap();
        assert_eq!(init_recv.decrypt_length(&resp_len), 4);
        let mut resp_body = resp_pkt[super::LENGTH_LEN..].to_vec();
        assert_eq!(
            init_recv.decrypt_in_place(&mut resp_body, b""),
            Ok(super::PacketKind::Genuine)
        );
        assert_eq!(
            &resp_body[super::HEADER_LEN..super::HEADER_LEN + 4],
            b"pong"
        );
    }

    #[test]
    fn chacha20_four_block_counter_overflow_and_boundaries() {
        let key = [0x2bu8; super::KEY_LEN];
        let nonce = super::Nonce96 {
            first: 0x00ff_fffe,
            second: 0x0123_4567_89ab_cdef,
        };
        for start_counter in [u32::MAX - 3, u32::MAX - 2, u32::MAX - 1, u32::MAX] {
            for len in [0usize, 1, 63, 64, 65, 255, 256, 257, 320, 513] {
                let plain: Vec<u8> = (0..len)
                    .map(|i| (i.wrapping_mul(29) ^ 0x5a) as u8)
                    .collect();
                let mut expected_ks = vec![0u8; len];
                for (block_idx, block) in expected_ks.chunks_mut(super::BLOCK_LEN).enumerate() {
                    let offset = u32::try_from(block_idx).unwrap();
                    let (counter, overflow) = start_counter.overflowing_add(offset);
                    let mut single = super::ChaCha20::new(&key);
                    single.seek(
                        super::Nonce96 {
                            first: nonce.first.wrapping_add(u32::from(overflow)),
                            second: nonce.second,
                        },
                        counter,
                    );
                    single.keystream(block);
                }
                let expected_ct: Vec<u8> = plain
                    .iter()
                    .zip(&expected_ks)
                    .map(|(&p, &k)| p ^ k)
                    .collect();

                let mut cipher = super::ChaCha20::new(&key);
                let mut got_ks = vec![0u8; len];
                cipher.seek(nonce, start_counter);
                cipher.keystream(&mut got_ks);
                assert_eq!(got_ks, expected_ks);

                let mut got_ct = vec![0u8; len];
                cipher.seek(nonce, start_counter);
                assert_eq!(cipher.crypt(&plain, &mut got_ct), Ok(()));
                assert_eq!(got_ct, expected_ct);

                let mut in_place = plain.clone();
                cipher.seek(nonce, start_counter);
                cipher.crypt_in_place(&mut in_place);
                assert_eq!(in_place, expected_ct);
            }
        }
    }

    #[test]
    fn poly1305_multiblock_remainders_and_chunked_updates() {
        let key: [u8; super::KEY_LEN] = (0..super::KEY_LEN)
            .map(|i| (i.wrapping_mul(17) + 3) as u8)
            .collect::<Vec<_>>()
            .try_into()
            .unwrap();
        let lengths = [
            0usize, 1, 15, 16, 17, 31, 32, 48, 63, 64, 65, 79, 80, 96, 112, 127, 128, 129, 255,
            256, 257, 4095, 4096, 4097,
        ];
        for len in lengths {
            let msg: Vec<u8> = (0..len).map(|i| (i.wrapping_mul(37) + 11) as u8).collect();
            let mut whole = super::Poly1305::new(&key);
            whole.update(&msg);
            let expected = whole.finalize();

            for step in [1usize, 7, 15, 16, 17, 63, 64, 65, 257] {
                let mut chunked = super::Poly1305::new(&key);
                for part in msg.chunks(step) {
                    chunked.update(part);
                }
                assert_eq!(chunked.finalize(), expected);
            }
        }
    }

    #[test]
    fn aead_stitched_chunk_boundaries_split_and_tamper_restore() {
        let key = [0x6du8; super::KEY_LEN];
        let nonce = super::Nonce96 {
            first: 42,
            second: 0x0102_0304_0506_0708,
        };
        let mut aead = super::AeadChaCha20Poly1305::new(&key);

        for aad_len in [0usize, 1, 15, 16, 17, 64, 65] {
            let aad: Vec<u8> = (0..aad_len).map(|i| (i * 13 + 7) as u8).collect();
            let mut cipher = vec![0u8; super::TAG_LEN];
            assert_eq!(
                aead.encrypt_split(&[], &[], &aad, nonce, &mut cipher),
                Ok(())
            );
            let mut single = vec![0u8; super::TAG_LEN];
            assert_eq!(aead.encrypt(&[], &aad, nonce, &mut single), Ok(()));
            assert_eq!(cipher, single);

            let mut buf = cipher.clone();
            assert_eq!(aead.decrypt_in_place(&mut buf, &aad, nonce), Ok(()));

            let mut bad = cipher.clone();
            bad[super::TAG_LEN - 1] ^= 0x01;
            let snapshot = bad.clone();
            assert_eq!(
                aead.decrypt_in_place(&mut bad, &aad, nonce),
                Err(super::Error::AuthenticationFailed)
            );
            assert_eq!(bad, snapshot);
        }

        let aad = b"stitched-aead-boundary-aad";
        let split_cases = [
            (0usize, 1usize),
            (1, 0),
            (1, 15),
            (1, 63),
            (1, 64),
            (1, 255),
            (1, 256),
            (1, 4095),
            (1, 4096),
            (1, 4097),
            (1, 8193),
            (63, 65),
            (255, 257),
            (4095, 1),
            (4095, 4097),
            (4096, 1),
            (4096, 4096),
            (4097, 63),
            (4097, 4097),
            (0, 4097),
            (4097, 0),
        ];

        for (len1, len2) in split_cases {
            let total = len1 + len2;
            let plain: Vec<u8> = (0..total).map(|i| (i.wrapping_mul(41) + 5) as u8).collect();
            let (plain1, plain2) = plain.split_at(len1);

            let mut cipher_single = vec![0u8; total + super::TAG_LEN];
            assert_eq!(aead.encrypt(&plain, aad, nonce, &mut cipher_single), Ok(()));

            let mut cipher_split = vec![0u8; total + super::TAG_LEN];
            assert_eq!(
                aead.encrypt_split(plain1, plain2, aad, nonce, &mut cipher_split),
                Ok(())
            );
            assert_eq!(cipher_split, cipher_single);

            let mut dec1 = vec![0u8; len1];
            let mut dec2 = vec![0u8; len2];
            assert_eq!(
                aead.decrypt_split(&cipher_split, aad, nonce, &mut dec1, &mut dec2),
                Ok(())
            );
            assert_eq!(dec1, plain1);
            assert_eq!(dec2, plain2);

            let mut in_place = cipher_split.clone();
            assert_eq!(aead.decrypt_in_place(&mut in_place, aad, nonce), Ok(()));
            assert_eq!(&in_place[..total], plain.as_slice());

            for flip_idx in [0usize, total / 2, total - 1, total + super::TAG_LEN - 1] {
                let mut tampered = cipher_split.clone();
                tampered[flip_idx] ^= 0x80;
                let snapshot = tampered.clone();
                assert_eq!(
                    aead.decrypt_in_place(&mut tampered, aad, nonce),
                    Err(super::Error::AuthenticationFailed)
                );
                assert_eq!(tampered, snapshot);
            }
        }
    }

    #[test]
    fn bip324_send_cipher_encrypt_split_matches_encrypt_across_boundaries() {
        let shared = [0x5au8; super::KEY_LEN];
        let network = crate::chainparams::Network::Regtest;
        let (mut send_ref, _) =
            super::Bip324Cipher::from_shared_secret(&shared, network, super::Role::Initiator)
                .split();
        let (mut send_split, _) =
            super::Bip324Cipher::from_shared_secret(&shared, network, super::Role::Initiator)
                .split();
        let (_, mut recv) =
            super::Bip324Cipher::from_shared_secret(&shared, network, super::Role::Responder)
                .split();

        let short_prefix = [2u8];
        let mut long_prefix = [0u8; super::SEND_PREFIX_LEN_MAX];
        long_prefix[1..].copy_from_slice(crate::protocol::VERSION.as_bytes());
        let prefixes: [&[u8]; 3] = [&[], &short_prefix, &long_prefix];
        let lengths = [0usize, 1, 63, 64, 4095, 4096, 4097];

        for prefix in prefixes {
            for &payload_len in &lengths {
                let payload: Vec<u8> = (0..payload_len)
                    .map(|i| (i.wrapping_mul(37) + prefix.len()) as u8)
                    .collect();
                let mut combined = Vec::with_capacity(prefix.len() + payload.len());
                combined.extend_from_slice(prefix);
                combined.extend_from_slice(&payload);

                for kind in [super::PacketKind::Genuine, super::PacketKind::Decoy] {
                    let aad = if payload_len == 0 {
                        &b"handshake-aad"[..]
                    } else {
                        &[][..]
                    };
                    let out_len = combined.len() + super::PACKET_EXPANSION;
                    let mut ref_out = vec![0u8; out_len];
                    let mut split_out = vec![0u8; out_len];

                    assert_eq!(send_ref.encrypt(&combined, aad, kind, &mut ref_out), Ok(()));
                    assert_eq!(
                        send_split.encrypt_split(prefix, &payload, aad, kind, &mut split_out),
                        Ok(())
                    );
                    assert_eq!(split_out, ref_out);

                    let enc_len: [u8; super::LENGTH_LEN] =
                        split_out[..super::LENGTH_LEN].try_into().unwrap();
                    assert_eq!(recv.decrypt_length(&enc_len), combined.len());
                    let mut body = split_out[super::LENGTH_LEN..].to_vec();
                    let got_kind = recv.decrypt_in_place(&mut body, aad).unwrap();
                    assert_eq!(got_kind, kind);
                    assert_eq!(
                        &body[super::HEADER_LEN..super::HEADER_LEN + combined.len()],
                        combined.as_slice()
                    );
                }
            }
        }

        for prefix in [&short_prefix[..], &long_prefix[..]] {
            let max_payload = vec![0xab; super::PACKET_CONTENTS_MAX - prefix.len()];
            let mut split_out = vec![0u8; super::PACKET_CONTENTS_MAX + super::PACKET_EXPANSION];
            assert_eq!(
                send_split.encrypt_split(
                    prefix,
                    &max_payload,
                    &[],
                    super::PacketKind::Genuine,
                    &mut split_out,
                ),
                Ok(())
            );
            let mut combined = Vec::with_capacity(super::PACKET_CONTENTS_MAX);
            combined.extend_from_slice(prefix);
            combined.extend_from_slice(&max_payload);
            let mut ref_out = vec![0u8; super::PACKET_CONTENTS_MAX + super::PACKET_EXPANSION];
            assert_eq!(
                send_ref.encrypt(&combined, &[], super::PacketKind::Genuine, &mut ref_out),
                Ok(())
            );
            assert_eq!(split_out, ref_out);
        }

        let too_long_prefix = [0u8; super::SEND_PREFIX_LEN_MAX + 1];
        let mut dummy = vec![0u8; too_long_prefix.len() + super::PACKET_EXPANSION];
        assert_eq!(
            send_split.encrypt_split(
                &too_long_prefix,
                &[],
                &[],
                super::PacketKind::Genuine,
                &mut dummy,
            ),
            Err(super::Error::LengthMismatch {
                expected: super::SEND_PREFIX_LEN_MAX,
                actual: super::SEND_PREFIX_LEN_MAX + 1,
            })
        );

        let overflow_payload = vec![0u8; super::PACKET_CONTENTS_MAX];
        let mut overflow_out = vec![0u8; super::PACKET_CONTENTS_MAX + super::PACKET_EXPANSION];
        assert_eq!(
            send_split.encrypt_split(
                &short_prefix,
                &overflow_payload,
                &[],
                super::PacketKind::Genuine,
                &mut overflow_out,
            ),
            Err(super::Error::ContentsTooLong {
                length: super::PACKET_CONTENTS_MAX + 1,
            })
        );

        let mut follow_ref = vec![0u8; 4 + super::PACKET_EXPANSION];
        let mut follow_split = vec![0u8; 4 + super::PACKET_EXPANSION];
        assert_eq!(
            send_ref.encrypt(b"sync", &[], super::PacketKind::Genuine, &mut follow_ref),
            Ok(())
        );
        assert_eq!(
            send_split.encrypt_split(
                b"s",
                b"ync",
                &[],
                super::PacketKind::Genuine,
                &mut follow_split,
            ),
            Ok(())
        );
        assert_eq!(follow_split, follow_ref);
    }
}
