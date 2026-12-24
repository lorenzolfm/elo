use std::io::Read;

const ASMAP_BYTES_MAX: usize = 16 * 1024 * 1024;

const IP_BITS_STANDARD: u8 = 128;

const PADDING_BITS_MAX: usize = 7;

const MATCH_BITS_COMPLETE: u8 = 8;

const ASN_MIN: u32 = 1;
const ASN_BIT_SIZES: [u8; 10] = [15, 16, 17, 18, 19, 20, 21, 22, 23, 24];

const MATCH_MIN: u32 = 2;
const MATCH_BIT_SIZES: [u8; 8] = [1, 2, 3, 4, 5, 6, 7, 8];

const JUMP_MIN: u32 = 17;
const JUMP_BIT_SIZES: [u8; 26] = [
    5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29,
    30,
];

const EMBEDDED_ASMAP: &[u8] = include_bytes!("../data/ip_asn.dat");

const _: () = assert!(usize::BITS >= u32::BITS);
const _: () = assert!(usize::BITS <= u64::BITS);
const _: () = assert!(ASMAP_BYTES_MAX <= (u32::MAX / 8) as usize);
const _: () = assert!(ASN_MIN >= 1);
const _: () = assert!(!EMBEDDED_ASMAP.is_empty());
const _: () = assert!(EMBEDDED_ASMAP.len() <= ASMAP_BYTES_MAX);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AsmapError {
    TooLarge { max: usize },
    UnexpectedEnd,
    JumpIntoInstruction,
    ReturnAfterDefault,
    ExcessivePadding,
    NonZeroPadding,
    UnreachableCode,
    JumpOutOfRange,
    InputBitsExhausted,
    IntersectingJump,
    ConsecutiveIncompleteMatch,
    ConsecutiveDefault,
}

impl std::fmt::Display for AsmapError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            AsmapError::TooLarge { max } => {
                write!(f, "asmap is larger than {max} bytes")
            }
            AsmapError::UnexpectedEnd => write!(f, "asmap ended unexpectedly"),
            AsmapError::JumpIntoInstruction => {
                write!(f, "asmap jump lands inside another instruction")
            }
            AsmapError::ReturnAfterDefault => {
                write!(f, "asmap has a return immediately after a default")
            }
            AsmapError::ExcessivePadding => {
                write!(f, "asmap has more than 7 trailing padding bits")
            }
            AsmapError::NonZeroPadding => write!(f, "asmap has non-zero trailing padding bits"),
            AsmapError::UnreachableCode => write!(f, "asmap has unreachable code after a return"),
            AsmapError::JumpOutOfRange => write!(f, "asmap jump target is past the end"),
            AsmapError::InputBitsExhausted => {
                write!(f, "asmap consumes more than the available address bits")
            }
            AsmapError::IntersectingJump => write!(f, "asmap jumps intersect"),
            AsmapError::ConsecutiveIncompleteMatch => {
                write!(f, "asmap has consecutive incomplete match instructions")
            }
            AsmapError::ConsecutiveDefault => {
                write!(f, "asmap has consecutive default instructions")
            }
        }
    }
}

impl std::error::Error for AsmapError {}

#[derive(Debug)]
pub enum LoadError {
    Io(std::io::Error),
    Invalid(AsmapError),
}

impl std::fmt::Display for LoadError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            LoadError::Io(error) => write!(f, "{error}"),
            LoadError::Invalid(error) => write!(f, "{error}"),
        }
    }
}

impl std::error::Error for LoadError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            LoadError::Io(error) => Some(error),
            LoadError::Invalid(error) => Some(error),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Asmap {
    data: std::borrow::Cow<'static, [u8]>,
}

impl Asmap {
    pub fn embedded() -> Result<Self, AsmapError> {
        sanity_check(EMBEDDED_ASMAP, IP_BITS_STANDARD)?;
        assert!(!EMBEDDED_ASMAP.is_empty());
        assert!(EMBEDDED_ASMAP.len() <= ASMAP_BYTES_MAX);
        Ok(Self {
            data: std::borrow::Cow::Borrowed(EMBEDDED_ASMAP),
        })
    }

    pub(crate) fn from_bytes(bytes: Vec<u8>) -> Result<Self, AsmapError> {
        sanity_check(&bytes, IP_BITS_STANDARD)?;
        assert!(!bytes.is_empty());
        assert!(bytes.len() <= ASMAP_BYTES_MAX);
        Ok(Self {
            data: std::borrow::Cow::Owned(bytes),
        })
    }

    pub fn from_file(path: &std::path::Path) -> Result<Self, LoadError> {
        let file = std::fs::File::open(path).map_err(LoadError::Io)?;
        let bytes = read_bounded(file, ASMAP_BYTES_MAX)?;
        Self::from_bytes(bytes).map_err(LoadError::Invalid)
    }

    pub fn byte_len(&self) -> usize {
        self.data.len()
    }

    pub fn version(&self) -> bitcoin_hashes::sha256d::Hash {
        bitcoin_hashes::sha256d::Hash::hash(&self.data)
    }

    pub(crate) fn lookup(&self, ip: std::net::IpAddr) -> Option<std::num::NonZeroU32> {
        let octets = match ip {
            std::net::IpAddr::V4(v4) => v4.to_ipv6_mapped().octets(),
            std::net::IpAddr::V6(v6) => v6.octets(),
        };
        self.lookup_ipv6_bytes(&octets)
    }

    pub(crate) fn lookup_ipv6_bytes(&self, ip: &[u8; 16]) -> Option<std::num::NonZeroU32> {
        interpret_raw(&self.data, ip, IP_BITS_STANDARD)
            .expect("sanity-checked asmap must interpret")
    }
}

fn read_bounded(reader: impl std::io::Read, max_bytes: usize) -> Result<Vec<u8>, LoadError> {
    assert!(max_bytes <= ASMAP_BYTES_MAX);
    let limit = u64::try_from(max_bytes + 1).expect("ASMAP_BYTES_MAX + 1 fits in u64");
    let mut bytes = Vec::new();
    std::io::Read::take(reader, limit)
        .read_to_end(&mut bytes)
        .map_err(LoadError::Io)?;
    if bytes.len() > max_bytes {
        return Err(LoadError::Invalid(AsmapError::TooLarge { max: max_bytes }));
    }
    assert!(bytes.len() <= max_bytes);
    Ok(bytes)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Malformed;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Instruction {
    Return,
    Jump,
    Match,
    Default,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PrevInstruction {
    Jump,
    Default,
    Match { complete: bool },
}

fn consume_bit_le(bitpos: &mut usize, data: &[u8]) -> Option<bool> {
    let pos = *bitpos;
    let &byte = data.get(pos / 8)?;
    *bitpos = pos + 1;
    Some((byte >> (pos % 8)) & 1 != 0)
}

fn consume_bit_be(bitpos: &mut u8, data: &[u8]) -> Option<bool> {
    let pos = *bitpos;
    assert!(pos < u8::MAX);
    let &byte = data.get(usize::from(pos / 8))?;
    *bitpos = pos + 1;
    Some((byte >> (7 - (pos % 8))) & 1 != 0)
}

fn decode_bits<const N: usize>(
    bitpos: &mut usize,
    data: &[u8],
    minval: u32,
    bit_sizes: &[u8; N],
) -> Option<u32> {
    const { assert!(N > 0) };
    let (&last_size, init_sizes) = bit_sizes.split_last().expect("N > 0");
    let mut val = minval;
    let mut mantissa_bits = last_size;
    for &bit_size in init_sizes {
        assert!(bit_size < 31);
        if consume_bit_le(bitpos, data)? {
            val += 1u32 << bit_size;
        } else {
            mantissa_bits = bit_size;
            break;
        }
    }
    assert!(mantissa_bits < 31);
    for b in 0..mantissa_bits {
        if consume_bit_le(bitpos, data)? {
            val += 1u32 << (mantissa_bits - 1 - b);
        }
    }
    assert!(val >= minval);
    Some(val)
}

fn decode_instruction(bitpos: &mut usize, data: &[u8]) -> Option<Instruction> {
    if !consume_bit_le(bitpos, data)? {
        return Some(Instruction::Return);
    }
    if !consume_bit_le(bitpos, data)? {
        return Some(Instruction::Jump);
    }
    if !consume_bit_le(bitpos, data)? {
        return Some(Instruction::Match);
    }
    Some(Instruction::Default)
}

fn decode_asn(bitpos: &mut usize, data: &[u8]) -> Option<std::num::NonZeroU32> {
    let asn = decode_bits(bitpos, data, ASN_MIN, &ASN_BIT_SIZES)?;
    Some(std::num::NonZeroU32::new(asn).expect("ASN_MIN >= 1"))
}

fn decode_match(bitpos: &mut usize, data: &[u8]) -> Option<u32> {
    decode_bits(bitpos, data, MATCH_MIN, &MATCH_BIT_SIZES)
}

fn decode_jump(bitpos: &mut usize, data: &[u8]) -> Option<u32> {
    decode_bits(bitpos, data, JUMP_MIN, &JUMP_BIT_SIZES)
}

fn match_length(pattern: u32) -> u8 {
    assert!((2..=511).contains(&pattern));
    let [len, _, _, _] = pattern.ilog2().to_le_bytes();
    assert!((1..=MATCH_BITS_COMPLETE).contains(&len));
    len
}

fn sanity_check(asmap: &[u8], mut bits: u8) -> Result<(), AsmapError> {
    if asmap.len() > ASMAP_BYTES_MAX {
        return Err(AsmapError::TooLarge {
            max: ASMAP_BYTES_MAX,
        });
    }
    let mut pos = 0usize;
    let endpos = asmap.len() * 8;
    let mut jumps: Vec<(usize, u8)> = Vec::with_capacity(usize::from(bits));
    let mut prev = PrevInstruction::Jump;

    loop {
        if let Some(&(target, _)) = jumps.last()
            && pos >= target
        {
            return Err(AsmapError::JumpIntoInstruction);
        }

        let opcode = decode_instruction(&mut pos, asmap).ok_or(AsmapError::UnexpectedEnd)?;
        match opcode {
            Instruction::Return => {
                if prev == PrevInstruction::Default {
                    return Err(AsmapError::ReturnAfterDefault);
                }
                let _asn = decode_asn(&mut pos, asmap).ok_or(AsmapError::UnexpectedEnd)?;
                match jumps.pop() {
                    None => {
                        assert!(pos <= endpos);
                        if endpos - pos > PADDING_BITS_MAX {
                            return Err(AsmapError::ExcessivePadding);
                        }
                        while let Some(bit) = consume_bit_le(&mut pos, asmap) {
                            if bit {
                                return Err(AsmapError::NonZeroPadding);
                            }
                        }
                        assert_eq!(pos, endpos);
                        return Ok(());
                    }
                    Some((target, saved_bits)) => {
                        match pos.cmp(&target) {
                            std::cmp::Ordering::Less => return Err(AsmapError::UnreachableCode),
                            std::cmp::Ordering::Greater => {
                                return Err(AsmapError::JumpIntoInstruction);
                            }
                            std::cmp::Ordering::Equal => {}
                        }
                        bits = saved_bits;
                        prev = PrevInstruction::Jump;
                    }
                }
            }
            Instruction::Jump => {
                let jump = decode_jump(&mut pos, asmap).ok_or(AsmapError::UnexpectedEnd)?;
                let jump = usize::try_from(jump).expect("usize >= 32 bits");
                assert!(pos <= endpos);
                if jump >= endpos - pos {
                    return Err(AsmapError::JumpOutOfRange);
                }
                if bits == 0 {
                    return Err(AsmapError::InputBitsExhausted);
                }
                bits -= 1;
                let jump_offset = pos + jump;
                if let Some(&(target, _)) = jumps.last()
                    && jump_offset >= target
                {
                    return Err(AsmapError::IntersectingJump);
                }
                assert!(jumps.len() < jumps.capacity());
                jumps.push((jump_offset, bits));
                prev = PrevInstruction::Jump;
            }
            Instruction::Match => {
                let pattern = decode_match(&mut pos, asmap).ok_or(AsmapError::UnexpectedEnd)?;
                let matchlen = match_length(pattern);
                if matchlen < MATCH_BITS_COMPLETE
                    && prev == (PrevInstruction::Match { complete: false })
                {
                    return Err(AsmapError::ConsecutiveIncompleteMatch);
                }
                if bits < matchlen {
                    return Err(AsmapError::InputBitsExhausted);
                }
                bits -= matchlen;
                prev = PrevInstruction::Match {
                    complete: matchlen == MATCH_BITS_COMPLETE,
                };
            }
            Instruction::Default => {
                if prev == PrevInstruction::Default {
                    return Err(AsmapError::ConsecutiveDefault);
                }
                let _asn = decode_asn(&mut pos, asmap).ok_or(AsmapError::UnexpectedEnd)?;
                prev = PrevInstruction::Default;
            }
        }
    }
}

fn interpret_raw(
    asmap: &[u8],
    ip: &[u8],
    ip_bits: u8,
) -> Result<Option<std::num::NonZeroU32>, Malformed> {
    if asmap.len() > ASMAP_BYTES_MAX {
        return Err(Malformed);
    }
    let mut pos = 0usize;
    let endpos = asmap.len() * 8;
    let mut ip_bit = 0u8;
    let mut default_asn = None;
    loop {
        match decode_instruction(&mut pos, asmap).ok_or(Malformed)? {
            Instruction::Return => {
                let asn = decode_asn(&mut pos, asmap).ok_or(Malformed)?;
                return Ok(Some(asn));
            }
            Instruction::Jump => {
                let jump = decode_jump(&mut pos, asmap).ok_or(Malformed)?;
                let jump = usize::try_from(jump).expect("usize >= 32 bits");
                assert!(pos <= endpos);
                if ip_bit >= ip_bits || jump >= endpos - pos {
                    return Err(Malformed);
                }
                if consume_bit_be(&mut ip_bit, ip).ok_or(Malformed)? {
                    pos += jump;
                }
            }
            Instruction::Match => {
                let pattern = decode_match(&mut pos, asmap).ok_or(Malformed)?;
                let matchlen = match_length(pattern);
                assert!(ip_bit <= ip_bits);
                if ip_bits - ip_bit < matchlen {
                    return Err(Malformed);
                }
                for bit in 0..matchlen {
                    let expected = (pattern >> (matchlen - 1 - bit)) & 1 != 0;
                    if consume_bit_be(&mut ip_bit, ip).ok_or(Malformed)? != expected {
                        return Ok(default_asn);
                    }
                }
            }
            Instruction::Default => {
                default_asn = Some(decode_asn(&mut pos, asmap).ok_or(Malformed)?);
            }
        }
    }
}

#[cfg(any(test, fuzzing))]
#[cfg_attr(false, mutants::skip)]
pub(crate) mod fuzz {
    const IPV4_PREFIX_ASMAP: [u8; 27] = [
        0xfb, 0x03, 0xec, 0x0f, 0xb0, 0x3f, 0xc0, 0xfe, 0x00, 0xfb, 0x03, 0xec, 0x0f, 0xb0, 0x3f,
        0xc0, 0xfe, 0x00, 0xfb, 0x03, 0xec, 0x0f, 0xb0, 0xff, 0xff, 0xfe, 0xff,
    ];

    const PREFIX_CHECK_BYTES_MAX: usize = 4096;

    fn assert_strict_prefixes_invalid(raw: &[u8], ip_bits: u8) {
        assert!(!raw.is_empty());
        if raw.len() <= PREFIX_CHECK_BYTES_MAX {
            for prefix_len in 0..raw.len() {
                assert!(super::sanity_check(&raw[..prefix_len], ip_bits).is_err());
            }
        } else {
            assert!(super::sanity_check(&raw[..raw.len() - 1], ip_bits).is_err());
        }
    }

    fn bits_to_le_bytes(bits: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(bits.len().div_ceil(8));
        let mut byte = 0u8;
        let mut used = 0u8;
        for &bit in bits {
            if bit & 1 != 0 {
                byte |= 1u8 << used;
            }
            used += 1;
            if used == 8 {
                out.push(byte);
                byte = 0;
                used = 0;
            }
        }
        if used > 0 {
            out.push(byte);
        }
        out
    }

    const TRIE_MARKER: u8 = 0xfc;

    const TRIE_BYTES_MAX: usize = 512;

    const FLIPS_COUNT: u8 = 16;

    enum Trie {
        Return(u32),
        Default(u32, Box<Trie>),
        Match {
            length: u8,
            bits: u8,
            then: Box<Trie>,
        },
        Jump {
            zero: Box<Trie>,
            one: Box<Trie>,
        },
    }

    fn take_byte(cursor: &mut &[u8]) -> u8 {
        if let Some((&first, rest)) = cursor.split_first() {
            *cursor = rest;
            first
        } else {
            0
        }
    }

    impl Trie {
        fn take(cursor: &mut &[u8], bits_left: u8, prev: super::PrevInstruction) -> Trie {
            let after_default = prev == super::PrevInstruction::Default;
            if bits_left == 0 || (cursor.is_empty() && !after_default) {
                return Trie::Return(Trie::take_asn(cursor));
            }
            match take_byte(cursor) % 8 {
                0 if !after_default => Trie::Return(Trie::take_asn(cursor)),
                1..=2 if !after_default => {
                    let asn = Trie::take_asn(cursor);
                    let then = Trie::take(cursor, bits_left, super::PrevInstruction::Default);
                    Trie::Default(asn, Box::new(then))
                }
                3..=4 => {
                    let bits_left = bits_left - 1;
                    let zero = Trie::take(cursor, bits_left, super::PrevInstruction::Jump);
                    let one = Trie::take(cursor, bits_left, super::PrevInstruction::Jump);
                    Trie::Jump {
                        zero: Box::new(zero),
                        one: Box::new(one),
                    }
                }
                _ => {
                    let after_incomplete =
                        prev == super::PrevInstruction::Match { complete: false };
                    let length = if after_incomplete && bits_left < super::MATCH_BITS_COMPLETE {
                        return Trie::Return(Trie::take_asn(cursor));
                    } else if after_incomplete {
                        super::MATCH_BITS_COMPLETE
                    } else {
                        (1 + take_byte(cursor) % super::MATCH_BITS_COMPLETE).min(bits_left)
                    };
                    let bits = take_byte(cursor) >> (super::MATCH_BITS_COMPLETE - length);
                    let prev = super::PrevInstruction::Match {
                        complete: length == super::MATCH_BITS_COMPLETE,
                    };
                    let then = Trie::take(cursor, bits_left - length, prev);
                    Trie::Match {
                        length,
                        bits,
                        then: Box::new(then),
                    }
                }
            }
        }

        fn take_asn(cursor: &mut &[u8]) -> u32 {
            let width = take_byte(cursor) % 25;
            let bytes = [take_byte(cursor), take_byte(cursor), take_byte(cursor), 0];
            super::ASN_MIN + (u32::from_le_bytes(bytes) & ((1 << width) - 1))
        }

        fn write(&self, bits_out: &mut Vec<u8>) {
            match self {
                Trie::Return(asn) => {
                    bits_out.push(0);
                    write_number(bits_out, *asn, super::ASN_MIN, &super::ASN_BIT_SIZES);
                }
                Trie::Default(asn, then) => {
                    bits_out.extend([1, 1, 1]);
                    write_number(bits_out, *asn, super::ASN_MIN, &super::ASN_BIT_SIZES);
                    then.write(bits_out);
                }
                Trie::Match { length, bits, then } => {
                    bits_out.extend([1, 1, 0]);
                    let pattern = (1_u32 << length) + u32::from(*bits);
                    write_number(bits_out, pattern, super::MATCH_MIN, &super::MATCH_BIT_SIZES);
                    then.write(bits_out);
                }
                Trie::Jump { zero, one } => {
                    let mut zero_bits = Vec::new();
                    zero.write(&mut zero_bits);
                    let offset = u32::try_from(zero_bits.len()).expect("a small trie");
                    bits_out.extend([1, 0]);
                    write_number(bits_out, offset, super::JUMP_MIN, &super::JUMP_BIT_SIZES);
                    bits_out.extend(zero_bits);
                    one.write(bits_out);
                }
            }
        }

        fn lookup(&self, ip: &[u8; 16]) -> Option<u32> {
            let ip_bit = |position: u8| (ip[usize::from(position / 8)] >> (7 - position % 8)) & 1;
            let mut node = self;
            let mut position = 0;
            let mut default_asn = None;
            loop {
                match node {
                    Trie::Return(asn) => return Some(*asn),
                    Trie::Default(asn, then) => {
                        default_asn = Some(*asn);
                        node = then;
                    }
                    Trie::Match { length, bits, then } => {
                        let found = (position..position + length)
                            .fold(0, |found, position| found * 2 + ip_bit(position));
                        if found != *bits {
                            return default_asn;
                        }
                        position += length;
                        node = then;
                    }
                    Trie::Jump { zero, one } => {
                        node = if ip_bit(position) == 0 { zero } else { one };
                        position += 1;
                    }
                }
            }
        }
    }

    fn write_number<const N: usize>(
        bits_out: &mut Vec<u8>,
        number: u32,
        minimum: u32,
        bit_sizes: &[u8; N],
    ) {
        let mut rest = number.checked_sub(minimum).expect("a number in range");
        for (index, &size) in bit_sizes.iter().enumerate() {
            let is_last = index + 1 == N;
            if rest < 1 << size {
                if !is_last {
                    bits_out.push(0);
                }
                bits_out.extend((0..size).rev().map(|bit| u8::from((rest >> bit) & 1 != 0)));
                return;
            }
            assert!(!is_last);
            bits_out.push(1);
            rest -= 1 << size;
        }
    }

    fn check_trie(data: &[u8]) {
        let Some((ip, mut cursor)) = data.split_first_chunk::<16>() else {
            return;
        };
        let change = usize::from(u16::from_le_bytes([
            take_byte(&mut cursor),
            take_byte(&mut cursor),
        ]));
        let mut cursor = &cursor[..cursor.len().min(TRIE_BYTES_MAX)];
        let trie = Trie::take(
            &mut cursor,
            super::IP_BITS_STANDARD,
            super::PrevInstruction::Jump,
        );
        let mut bits = Vec::new();
        trie.write(&mut bits);
        let raw = bits_to_le_bytes(&bits);
        assert!(super::sanity_check(&raw[..change % raw.len()], super::IP_BITS_STANDARD).is_err());
        assert!(super::sanity_check(&raw[..raw.len() - 1], super::IP_BITS_STANDARD).is_err());
        let map = super::Asmap::from_bytes(raw.clone()).expect("the written trie is valid");
        for flip in (0..FLIPS_COUNT).chain([super::IP_BITS_STANDARD]) {
            let mut ip = *ip;
            if flip < super::IP_BITS_STANDARD {
                ip[usize::from(flip / 8)] ^= 0x80 >> (flip % 8);
            }
            assert_eq!(
                map.lookup_ipv6_bytes(&ip).map(std::num::NonZeroU32::get),
                trie.lookup(&ip)
            );
        }

        let mut changed = raw;
        let index = change % (changed.len() * 8);
        changed[index / 8] ^= 1 << (index % 8);
        let interpreted = super::interpret_raw(&changed, ip, super::IP_BITS_STANDARD);
        if super::sanity_check(&changed, super::IP_BITS_STANDARD).is_ok() {
            assert!(interpreted.is_ok());
        }
    }

    fn check_interpret(raw: &[u8], ip: &[u8], ip_bits: u8) {
        let interpreted = super::interpret_raw(raw, ip, ip_bits);
        if super::sanity_check(raw, ip_bits).is_ok() {
            assert_strict_prefixes_invalid(raw, ip_bits);
            assert!(interpreted.is_ok());
        }
    }

    pub fn asmap(data: &[u8]) {
        let Some((&header, rest)) = data.split_first() else {
            return;
        };
        if header >= TRIE_MARKER {
            check_trie(rest);
        }
        match header & 3 {
            0 => {
                let Some((&ip, raw)) = rest.split_first_chunk::<16>() else {
                    return;
                };
                if let Ok(map) = super::Asmap::from_bytes(raw.to_vec()) {
                    assert_strict_prefixes_invalid(raw, super::IP_BITS_STANDARD);
                    let v6 = std::net::IpAddr::V6(std::net::Ipv6Addr::from(ip));
                    let direct = map.lookup_ipv6_bytes(&ip);
                    let via_v6 = map.lookup(v6);
                    assert_eq!(direct, via_v6);
                    let v4 = std::net::Ipv4Addr::from([ip[12], ip[13], ip[14], ip[15]]);
                    let v4_ip = std::net::IpAddr::V4(v4);
                    let mapped_v6_ip = std::net::IpAddr::V6(v4.to_ipv6_mapped());
                    assert_eq!(map.byte_len(), raw.len());
                    assert_ne!(
                        map.version(),
                        bitcoin_hashes::sha256d::Hash::from_byte_array([0; 32])
                    );
                    let manager = crate::netgroup::NetGroupManager::new(Some(map));
                    assert_eq!(manager.group(v6).asn(), manager.mapped_asn(v6));
                    assert_eq!(
                        manager.group(v6) == crate::netgroup::NetGroup::Local,
                        crate::net::is_reserved(v6)
                    );
                    assert_eq!(manager.group(v4_ip), manager.group(mapped_v6_ip));
                    let disabled = crate::netgroup::NetGroupManager::disabled();
                    assert_eq!(disabled.mapped_asn(v6), None);
                    assert_eq!(disabled.group(v6).asn(), None);
                    assert_eq!(
                        disabled.group(v6) == crate::netgroup::NetGroup::Local,
                        crate::net::is_reserved(v6)
                    );
                    assert_eq!(disabled.group(v4_ip), disabled.group(mapped_v6_ip));
                }
            }
            1 => {
                let Some((&v4_octets, raw)) = rest.split_first_chunk::<4>() else {
                    return;
                };
                let mut combined = Vec::with_capacity(IPV4_PREFIX_ASMAP.len() + raw.len());
                combined.extend_from_slice(&IPV4_PREFIX_ASMAP);
                combined.extend_from_slice(raw);
                if let Ok(map) = super::Asmap::from_bytes(combined) {
                    let [a, b, c, d] = v4_octets;
                    let v4 = std::net::Ipv4Addr::from(v4_octets);
                    let v4_ip = std::net::IpAddr::V4(v4);
                    let mapped_v6 = std::net::IpAddr::V6(v4.to_ipv6_mapped());
                    let nat64 = std::net::IpAddr::V6(std::net::Ipv6Addr::from([
                        0, 0x64, 0xff, 0x9b, 0, 0, 0, 0, 0, 0, 0, 0, a, b, c, d,
                    ]));
                    let six_to_four = std::net::IpAddr::V6(std::net::Ipv6Addr::from([
                        0x20, 0x02, a, b, c, d, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1,
                    ]));
                    let teredo = std::net::IpAddr::V6(std::net::Ipv6Addr::from([
                        0x20, 0x01, 0, 0, 0x41, 0x36, 0xe3, 0x78, 0x80, 0, 0x63, 0xbf, !a, !b, !c,
                        !d,
                    ]));
                    let teredo_reserved_server = std::net::IpAddr::V6(std::net::Ipv6Addr::from([
                        0x20, 0x01, 0, 0, 10, 0, 0, 1, 0x80, 0, 0x63, 0xbf, !a, !b, !c, !d,
                    ]));
                    assert_eq!(map.lookup(v4_ip), map.lookup(mapped_v6));
                    let manager = crate::netgroup::NetGroupManager::new(Some(map));
                    let expected = manager.group(v4_ip);
                    assert_eq!(manager.group(mapped_v6), expected);
                    assert_eq!(manager.group(nat64), expected);
                    assert_eq!(manager.group(six_to_four), expected);
                    assert_eq!(manager.group(teredo), expected);
                    assert_eq!(
                        manager.group(teredo_reserved_server),
                        crate::netgroup::NetGroup::Local
                    );
                    assert_eq!(expected.asn(), manager.mapped_asn(v4_ip));
                }
            }
            2 => {
                let Some((&bits_byte, after_bits)) = rest.split_first() else {
                    return;
                };
                let ip_bits = bits_byte % (super::IP_BITS_STANDARD + 1);
                let ip_bytes_len = usize::from(ip_bits).div_ceil(8);
                if after_bits.len() < ip_bytes_len {
                    return;
                }
                let (ip, raw) = after_bits.split_at(ip_bytes_len);
                check_interpret(raw, ip, ip_bits);
            }
            _ => {
                let Some((&bits_byte, after_bits)) = rest.split_first() else {
                    return;
                };
                let ip_bits = bits_byte % (super::IP_BITS_STANDARD + 1);
                let ip_bytes_len = usize::from(ip_bits).div_ceil(8);
                if after_bits.len() < ip_bytes_len {
                    return;
                }
                let (ip, raw_bits) = after_bits.split_at(ip_bytes_len);
                let asmap = bits_to_le_bytes(raw_bits);
                check_interpret(&asmap, ip, ip_bits);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::error::Error;

    const EMBEDDED_SHA256_HEX: &str =
        "478d61986c59365cf86cd244485bbbe76a9ca0c630864717286dd19949879074";
    const EMBEDDED_VERSION_HEX: &str =
        "68adb8c892c488e6d6fbd55492a314578ce3ea1376f138fea1ef160fcf6fc049";
    const EMBEDDED_BYTES_LEN: usize = 1_519_688;

    const TEST_VECTOR_128_RANGES_HEX: &str = concat!(
        "fd38d50f7d5d665357f64bba6bfc190d6078a7e68e5d3ac032edf47f8b5755f87881bfd3633d9aa7c1fa279b3",
        "6fe26c63bbc9de44e0f04e5a382d8e1cddbe1c26653bc939d4327f287e8b4d1f8aff33176787cb0ff7cb28e3f",
        "daef0f8f47357f801c9f7ff7a99f7f9c9f99de7f3156ae00f23eb27a303bc486aa3ccc31ec19394c2f8a53ddd",
        "ea3cc56257f3b7e9b1f488be9c1137db823759aa4e071eef2e984aaf97b52d5f88d0f373dd190fe45e06efef1",
        "df7278be680a73a74c76db4dd910f1d30752c57fe2bc9f079f1a1e1b036c2a69219f11c5e11980a3fa51f4f82",
        "d36373de73b1863a8c27e36ae0e4f705be3d76ecff038a75bc0f92ba7e7f6f4080f1c47c34d095367ecf4406c",
        "1e3bbc17ba4d6f79ea3f031b876799ac268b1e0ea9babf0f9a8e5f6c55e363c6363df46afc696d7afceaf49b6",
        "e62df9e9dc27e70664cafe5c53df66dd0b8237678ada90e73f05ec60e6f6e96c3cbb1ea2f9dece115d5bdba10",
        "33e53662a7d72a29477b5beb35710591d3e23e5f0379baea62ffdee535bcdf879cbf69b88d7ea37c8015381cf",
        "63dc33d28f757a4a5e15d6a08",
    );

    const SKELETON_ASMAP_HEX: &str = concat!(
        "fb03ec0fb03fc0fe00fb03ec0fb03fc0fe00fb03ec0fb0fffffeff",
        "edb0ffd486e628290000400000400040990100800180040000050006001cf039",
    );

    const SKELETON_ASMAP_VERSION_HEX: &str =
        "bafc9da308f45179443bd1d22325400ac9104f741522d003e3fac86700f68895";

    struct BitEncoder {
        bits: Vec<bool>,
    }

    impl BitEncoder {
        fn new() -> Self {
            Self { bits: Vec::new() }
        }

        fn push_varint(&mut self, value: u32, minval: u32, bit_sizes: &[u8]) {
            let mut rem = value.checked_sub(minval).unwrap();
            for (index, &size) in bit_sizes.iter().enumerate() {
                let span = 1u32 << size;
                let is_last = index + 1 == bit_sizes.len();
                if rem >= span {
                    assert!(!is_last);
                    rem -= span;
                    self.bits.push(true);
                } else {
                    if !is_last {
                        self.bits.push(false);
                    }
                    for b in 0..size {
                        self.bits.push((rem >> (size - 1 - b)) & 1 != 0);
                    }
                    return;
                }
            }
            panic!("value {value} out of range");
        }

        fn push_return(&mut self, asn: u32) {
            self.bits.push(false);
            self.push_varint(asn, super::ASN_MIN, &super::ASN_BIT_SIZES);
        }

        fn push_jump(&mut self, offset: u32) {
            self.bits.extend([true, false]);
            self.push_varint(offset, super::JUMP_MIN, &super::JUMP_BIT_SIZES);
        }

        fn push_match(&mut self, pattern: u32) {
            self.bits.extend([true, true, false]);
            self.push_varint(pattern, super::MATCH_MIN, &super::MATCH_BIT_SIZES);
        }

        fn push_default(&mut self, asn: u32) {
            self.bits.extend([true, true, true]);
            self.push_varint(asn, super::ASN_MIN, &super::ASN_BIT_SIZES);
        }

        fn push_bit(&mut self, bit: bool) {
            self.bits.push(bit);
        }

        fn finish(self) -> Vec<u8> {
            let mut out = vec![0u8; self.bits.len().div_ceil(8)];
            for (i, &bit) in self.bits.iter().enumerate() {
                if bit {
                    out[i / 8] |= 1u8 << (i % 8);
                }
            }
            out
        }
    }

    #[test]
    fn embedded_asmap_matches_pinned_sha256_passes_sanity_check_and_maps_known_addresses() {
        let sha256 = bitcoin_hashes::sha256::Hash::hash(super::EMBEDDED_ASMAP);
        let sha256_hex: String = sha256
            .as_byte_array()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        assert_eq!(sha256_hex, EMBEDDED_SHA256_HEX);
        assert_eq!(super::EMBEDDED_ASMAP.len(), EMBEDDED_BYTES_LEN);

        let map = super::Asmap::embedded().unwrap();
        assert_eq!(map.byte_len(), EMBEDDED_BYTES_LEN);
        assert_eq!(
            crate::chain::hash_display(map.version()).to_string(),
            EMBEDDED_VERSION_HEX
        );

        for (ip_text, expected) in [
            ("1.1.1.1", Some(13335)),
            ("8.8.8.8", Some(15169)),
            ("9.9.9.9", Some(19281)),
            ("2606:4700:4700::1111", Some(13335)),
            ("2001:4860:4860::8888", Some(15169)),
            ("::ffff:1.1.1.1", Some(13335)),
            ("::1", None),
            ("::", None),
        ] {
            let ip: std::net::IpAddr = ip_text.parse().unwrap();
            assert_eq!(
                map.lookup(ip).map(std::num::NonZeroU32::get),
                expected,
                "{ip_text}"
            );
        }
    }

    #[test]
    fn test_vector_with_128_ranges_matches_all_expected_asns() {
        let raw = crate::fixtures::hex(TEST_VECTOR_128_RANGES_HEX);
        let map = super::Asmap::from_bytes(raw).unwrap();

        for (ip_text, expected) in [
            ("0:1559:183:3728:224c:65a5:62e6:e991", 961_340),
            ("d0:d493:faa0:8609:e927:8b75:293c:f5a4", 961_340),
            ("2a0:26f:8b2c:2ee7:c7d1:3b24:4705:3f7f", 693_761),
            ("a77:7cd4:4be5:a449:89f2:3212:78c6:ee38", 0),
            ("1336:1ad6:2f26:4fe3:d809:7321:6e0d:4615", 672_176),
            ("1d56:abd0:a52f:a8d5:d5a7:a610:581d:d792", 499_880),
            ("378e:7290:54e5:bd36:4760:971c:e9b9:570d", 0),
            ("406c:820b:272a:c045:b74e:fc0a:9ef2:cecc", 248_495),
            ("46c2:ae07:9d08:2d56:d473:2bc7:57e3:20ac", 248_495),
            ("50d2:3db6:52fa:2e7:12ec:5bc4:1bd1:49f9", 124_471),
            ("53e1:1812:ffa:dccf:f9f2:64be:75fa:795", 539_993),
            ("544d:eeba:3990:35d1:ad66:f9a3:576d:8617", 374_443),
            ("6a53:40dc:8f1d:3ffa:efeb:3aa3:df88:b94b", 435_070),
            ("87aa:d1c9:9edb:91e7:aab1:9eb9:baa0:de18", 244_121),
            ("9f00:48fa:88e3:4b67:a6f3:e6d2:5cc1:5be2", 862_116),
            ("c49f:9cc6:86ad:ba08:4580:315e:dbd1:8a62", 969_411),
            ("dff5:8021:61d:b17d:406d:7888:fdac:4a20", 969_411),
            ("e888:6791:2960:d723:bcfd:47e1:2d8c:599f", 824_019),
            ("ffff:d499:8c4b:4941:bc81:d5b9:b51e:85a8", 824_019),
        ] {
            let ip: std::net::IpAddr = ip_text.parse().unwrap();
            assert_eq!(
                map.lookup(ip).map_or(0, std::num::NonZeroU32::get),
                expected,
                "{ip_text}"
            );
        }
    }

    #[test]
    fn skeleton_asmap_matches_version_and_ipv4_mappings() {
        let raw = crate::fixtures::hex(SKELETON_ASMAP_HEX);
        assert_eq!(raw.len(), 59);
        let map = super::Asmap::from_bytes(raw).unwrap();
        assert_eq!(map.byte_len(), 59);
        assert_eq!(
            crate::chain::hash_display(map.version()).to_string(),
            SKELETON_ASMAP_VERSION_HEX
        );

        for (ip_text, expected) in [
            ("250.1.1.1", Some(1000)),
            ("::ffff:250.1.1.1", Some(1000)),
            ("101.0.0.1", Some(1)),
            ("101.1.0.1", Some(1)),
            ("101.2.0.1", Some(2)),
            ("101.3.0.1", Some(3)),
            ("101.4.0.1", Some(4)),
            ("101.5.0.1", Some(5)),
            ("101.6.0.1", Some(6)),
            ("101.7.0.1", Some(7)),
            ("101.8.0.1", Some(8)),
            ("101.9.0.1", Some(8)),
            ("1.1.1.1", None),
            ("::1", None),
        ] {
            let ip: std::net::IpAddr = ip_text.parse().unwrap();
            assert_eq!(
                map.lookup(ip).map(std::num::NonZeroU32::get),
                expected,
                "{ip_text}"
            );
        }
    }

    #[test]
    fn varint_decodes_boundary_values_across_all_classes() {
        for value in [1, 32_768, 32_769, 98_304, 33_521_664] {
            let mut enc = BitEncoder::new();
            enc.push_varint(value, super::ASN_MIN, &super::ASN_BIT_SIZES);
            let encoded_bits = enc.bits.len();
            let bytes = enc.finish();
            let mut pos = 0;
            assert_eq!(
                super::decode_bits(&mut pos, &bytes, super::ASN_MIN, &super::ASN_BIT_SIZES),
                Some(value),
                "asn={value}"
            );
            assert_eq!(pos, encoded_bits);
        }
        for value in [2, 3, 4, 255, 256, 511] {
            let mut enc = BitEncoder::new();
            enc.push_varint(value, super::MATCH_MIN, &super::MATCH_BIT_SIZES);
            let encoded_bits = enc.bits.len();
            let bytes = enc.finish();
            let mut pos = 0;
            assert_eq!(
                super::decode_bits(&mut pos, &bytes, super::MATCH_MIN, &super::MATCH_BIT_SIZES),
                Some(value),
                "match={value}"
            );
            assert_eq!(pos, encoded_bits);
        }
        for value in [17, 48, 49, 2_147_483_632] {
            let mut enc = BitEncoder::new();
            enc.push_varint(value, super::JUMP_MIN, &super::JUMP_BIT_SIZES);
            let encoded_bits = enc.bits.len();
            let bytes = enc.finish();
            let mut pos = 0;
            assert_eq!(
                super::decode_bits(&mut pos, &bytes, super::JUMP_MIN, &super::JUMP_BIT_SIZES),
                Some(value),
                "jump={value}"
            );
            assert_eq!(pos, encoded_bits);
        }
    }

    #[test]
    fn match_length_covers_all_lengths_from_1_to_8() {
        for (pattern, expected) in [
            (2, 1),
            (3, 1),
            (4, 2),
            (7, 2),
            (8, 3),
            (16, 4),
            (32, 5),
            (64, 6),
            (128, 7),
            (255, 7),
            (256, 8),
            (511, 8),
        ] {
            assert_eq!(super::match_length(pattern), expected, "{pattern}");
        }
    }

    #[test]
    fn sanity_check_accepts_valid_programs_and_executes_every_instruction() {
        let mut simple = BitEncoder::new();
        simple.push_return(42);
        let simple_bytes = simple.finish();
        assert_eq!(super::sanity_check(&simple_bytes, 0), Ok(()));
        assert_eq!(
            super::interpret_raw(&simple_bytes, &[], 0),
            Ok(Some(std::num::NonZeroU32::new(42).unwrap()))
        );

        let mut with_default_and_match = BitEncoder::new();
        with_default_and_match.push_default(77);
        with_default_and_match.push_match(0b1_101);
        with_default_and_match.push_match(0b1_0101_1100);
        with_default_and_match.push_match(0b1_1);
        with_default_and_match.push_return(88);
        let bytes = with_default_and_match.finish();
        assert_eq!(super::sanity_check(&bytes, 12), Ok(()));
        let map = super::Asmap::from_bytes(bytes).unwrap();
        assert_eq!(
            map.lookup_ipv6_bytes(&[
                0b1010_1011,
                0b1001_0000,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                0
            ])
            .map(std::num::NonZeroU32::get),
            Some(88)
        );
        assert_eq!(
            map.lookup_ipv6_bytes(&[
                0b1010_1011,
                0b1000_0000,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                0
            ])
            .map(std::num::NonZeroU32::get),
            Some(77)
        );
        assert_eq!(
            map.lookup_ipv6_bytes(&[0b0000_0000, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0])
                .map(std::num::NonZeroU32::get),
            Some(77)
        );

        let mut jump_prog = BitEncoder::new();
        jump_prog.push_jump(17);
        jump_prog.push_return(10);
        jump_prog.push_return(20);
        let jump_bytes = jump_prog.finish();
        assert_eq!(super::sanity_check(&jump_bytes, 1), Ok(()));
        let jump_map = super::Asmap::from_bytes(jump_bytes).unwrap();
        assert_eq!(
            jump_map
                .lookup_ipv6_bytes(&[0x00; 16])
                .map(std::num::NonZeroU32::get),
            Some(10)
        );
        assert_eq!(
            jump_map
                .lookup_ipv6_bytes(&[0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0])
                .map(std::num::NonZeroU32::get),
            Some(20)
        );
    }

    #[test]
    fn sanity_check_rejects_every_malformed_class() {
        assert_eq!(
            super::sanity_check(&[], 128),
            Err(super::AsmapError::UnexpectedEnd)
        );

        let mut too_large = vec![0u8; super::ASMAP_BYTES_MAX + 1];
        assert_eq!(
            super::sanity_check(&too_large, 128),
            Err(super::AsmapError::TooLarge {
                max: super::ASMAP_BYTES_MAX,
            })
        );
        too_large.pop();
        assert_eq!(
            super::sanity_check(&too_large, 128),
            Err(super::AsmapError::ExcessivePadding)
        );

        let mut trunc_return = BitEncoder::new();
        trunc_return.push_bit(false);
        assert_eq!(
            super::sanity_check(&trunc_return.finish(), 128),
            Err(super::AsmapError::UnexpectedEnd)
        );

        let mut trunc_jump = BitEncoder::new();
        trunc_jump.push_bit(true);
        trunc_jump.push_bit(false);
        for _ in 0..6 {
            trunc_jump.push_bit(true);
        }
        assert_eq!(
            super::sanity_check(&trunc_jump.finish(), 128),
            Err(super::AsmapError::UnexpectedEnd)
        );

        let mut trunc_match = BitEncoder::new();
        trunc_match.push_bit(true);
        trunc_match.push_bit(true);
        trunc_match.push_bit(false);
        for _ in 0..5 {
            trunc_match.push_bit(true);
        }
        assert_eq!(
            super::sanity_check(&trunc_match.finish(), 128),
            Err(super::AsmapError::UnexpectedEnd)
        );

        let mut trunc_default = BitEncoder::new();
        trunc_default.push_bit(true);
        trunc_default.push_bit(true);
        trunc_default.push_bit(true);
        assert_eq!(
            super::sanity_check(&trunc_default.finish(), 128),
            Err(super::AsmapError::UnexpectedEnd)
        );

        let mut eof_in_opcode = BitEncoder::new();
        eof_in_opcode.push_match(0b1_0000_0000);
        eof_in_opcode.push_bit(true);
        let mut eof_bytes = eof_in_opcode.finish();
        eof_bytes.pop();
        assert_eq!(
            super::sanity_check(&eof_bytes, 128),
            Err(super::AsmapError::UnexpectedEnd)
        );

        let mut ret_after_def = BitEncoder::new();
        ret_after_def.push_default(1);
        ret_after_def.push_return(2);
        assert_eq!(
            super::sanity_check(&ret_after_def.finish(), 128),
            Err(super::AsmapError::ReturnAfterDefault)
        );

        let mut double_def = BitEncoder::new();
        double_def.push_default(1);
        double_def.push_default(2);
        double_def.push_match(0b1_0);
        double_def.push_return(3);
        assert_eq!(
            super::sanity_check(&double_def.finish(), 128),
            Err(super::AsmapError::ConsecutiveDefault)
        );

        let mut double_incomplete_match = BitEncoder::new();
        double_incomplete_match.push_match(0b1_0);
        double_incomplete_match.push_match(0b1_1);
        double_incomplete_match.push_return(3);
        assert_eq!(
            super::sanity_check(&double_incomplete_match.finish(), 128),
            Err(super::AsmapError::ConsecutiveIncompleteMatch)
        );

        let mut exact_padding_7 = BitEncoder::new();
        exact_padding_7.push_return(1);
        let mut bytes_7 = exact_padding_7.finish();
        assert_eq!(bytes_7.len() * 8 - 17, 7);
        assert_eq!(super::sanity_check(&bytes_7, 128), Ok(()));

        bytes_7.push(0);
        assert_eq!(
            super::sanity_check(&bytes_7, 128),
            Err(super::AsmapError::ExcessivePadding)
        );

        let mut nonzero_pad = BitEncoder::new();
        nonzero_pad.push_return(1);
        nonzero_pad.push_bit(false);
        nonzero_pad.push_bit(true);
        assert_eq!(
            super::sanity_check(&nonzero_pad.finish(), 128),
            Err(super::AsmapError::NonZeroPadding)
        );

        let mut jump_out_exact_enc = BitEncoder::new();
        jump_out_exact_enc.push_jump(24);
        jump_out_exact_enc.push_return(1);
        assert_eq!(
            super::sanity_check(&jump_out_exact_enc.finish(), 128),
            Err(super::AsmapError::JumpOutOfRange)
        );

        let mut jump_out_past = BitEncoder::new();
        jump_out_past.push_jump(100);
        jump_out_past.push_return(1);
        assert_eq!(
            super::sanity_check(&jump_out_past.finish(), 128),
            Err(super::AsmapError::JumpOutOfRange)
        );

        let mut jump_no_bits = BitEncoder::new();
        jump_no_bits.push_jump(17);
        jump_no_bits.push_return(1);
        jump_no_bits.push_return(2);
        assert_eq!(
            super::sanity_check(&jump_no_bits.finish(), 0),
            Err(super::AsmapError::InputBitsExhausted)
        );

        let mut match_no_bits = BitEncoder::new();
        match_no_bits.push_match(0b1_0000_0000);
        match_no_bits.push_match(0b1_010);
        match_no_bits.push_return(1);
        let match_no_bits_bytes = match_no_bits.finish();
        assert_eq!(
            super::sanity_check(&match_no_bits_bytes, 10),
            Err(super::AsmapError::InputBitsExhausted)
        );
        assert_eq!(super::sanity_check(&match_no_bits_bytes, 11), Ok(()));

        let mut unreachable_code = BitEncoder::new();
        unreachable_code.push_jump(18);
        unreachable_code.push_return(1);
        unreachable_code.push_bit(false);
        unreachable_code.push_return(2);
        assert_eq!(
            super::sanity_check(&unreachable_code.finish(), 128),
            Err(super::AsmapError::UnreachableCode)
        );

        let mut jump_into_instr = BitEncoder::new();
        jump_into_instr.push_jump(17);
        jump_into_instr.push_default(1);
        jump_into_instr.push_match(0b1_0);
        jump_into_instr.push_return(2);
        jump_into_instr.push_return(3);
        assert_eq!(
            super::sanity_check(&jump_into_instr.finish(), 128),
            Err(super::AsmapError::JumpIntoInstruction)
        );

        let mut jump_exact_boundary_no_return = BitEncoder::new();
        jump_exact_boundary_no_return.push_jump(19);
        jump_exact_boundary_no_return.push_default(1);
        jump_exact_boundary_no_return.push_match(0b1_0);
        jump_exact_boundary_no_return.push_return(2);
        jump_exact_boundary_no_return.push_return(3);
        assert_eq!(
            super::sanity_check(&jump_exact_boundary_no_return.finish(), 128),
            Err(super::AsmapError::JumpIntoInstruction)
        );

        let mut jump_into_return = BitEncoder::new();
        jump_into_return.push_jump(17);
        jump_into_return.push_return(32_769);
        jump_into_return.push_return(2);
        assert_eq!(
            super::sanity_check(&jump_into_return.finish(), 128),
            Err(super::AsmapError::JumpIntoInstruction)
        );

        let mut intersecting_equal = BitEncoder::new();
        intersecting_equal.push_jump(25);
        intersecting_equal.push_jump(17);
        intersecting_equal.push_return(1);
        intersecting_equal.push_return(2);
        assert_eq!(
            super::sanity_check(&intersecting_equal.finish(), 128),
            Err(super::AsmapError::IntersectingJump)
        );

        let mut intersecting_past = BitEncoder::new();
        intersecting_past.push_jump(26);
        intersecting_past.push_jump(20);
        intersecting_past.push_return(1);
        intersecting_past.push_return(2);
        intersecting_past.push_return(3);
        assert_eq!(
            super::sanity_check(&intersecting_past.finish(), 128),
            Err(super::AsmapError::IntersectingJump)
        );

        let mut nested_valid = BitEncoder::new();
        nested_valid.push_jump(42);
        nested_valid.push_jump(17);
        nested_valid.push_return(1);
        nested_valid.push_return(2);
        nested_valid.push_return(3);
        let nested_bytes = nested_valid.finish();
        assert_eq!(super::sanity_check(&nested_bytes, 2), Ok(()));
        assert_eq!(
            super::sanity_check(&nested_bytes, 1),
            Err(super::AsmapError::InputBitsExhausted)
        );
        let nested_map = super::Asmap::from_bytes(nested_bytes).unwrap();
        assert_eq!(
            nested_map
                .lookup_ipv6_bytes(&[0x00; 16])
                .map(std::num::NonZeroU32::get),
            Some(1)
        );
        assert_eq!(
            nested_map
                .lookup_ipv6_bytes(&[0x40, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0])
                .map(std::num::NonZeroU32::get),
            Some(2)
        );
        assert_eq!(
            nested_map
                .lookup_ipv6_bytes(&[0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0])
                .map(std::num::NonZeroU32::get),
            Some(3)
        );
    }

    #[test]
    fn interpret_raw_returns_err_on_malformed_bytecode_and_bounds() {
        assert_eq!(super::interpret_raw(&[], &[0], 8), Err(super::Malformed));
        let mut sized = vec![0u8; super::ASMAP_BYTES_MAX + 1];
        assert_eq!(
            super::interpret_raw(&sized, &[0; 16], 128),
            Err(super::Malformed)
        );
        sized.pop();
        assert_eq!(
            super::interpret_raw(&sized, &[0; 16], 128),
            Ok(Some(std::num::NonZeroU32::MIN))
        );

        let mut jump_exact = BitEncoder::new();
        jump_exact.push_jump(24);
        jump_exact.push_return(1);
        let jump_exact_bytes = jump_exact.finish();
        assert_eq!(
            super::interpret_raw(&jump_exact_bytes, &[0x80], 1),
            Err(super::Malformed)
        );
        assert_eq!(
            super::interpret_raw(&jump_exact_bytes, &[0x00], 1),
            Err(super::Malformed)
        );

        let mut jump_no_ip = BitEncoder::new();
        jump_no_ip.push_jump(17);
        jump_no_ip.push_return(1);
        jump_no_ip.push_return(2);
        let jump_no_ip_bytes = jump_no_ip.finish();
        assert_eq!(
            super::interpret_raw(&jump_no_ip_bytes, &[0x00], 0),
            Err(super::Malformed)
        );
        assert_eq!(
            super::interpret_raw(&jump_no_ip_bytes, &[0x00], 1),
            Ok(Some(std::num::NonZeroU32::new(1).unwrap()))
        );
        assert_eq!(
            super::interpret_raw(&jump_no_ip_bytes, &[0x80], 1),
            Ok(Some(std::num::NonZeroU32::new(2).unwrap()))
        );

        let mut match_short = BitEncoder::new();
        match_short.push_match(0b1_101);
        match_short.push_return(5);
        let match_short_bytes = match_short.finish();
        assert_eq!(
            super::interpret_raw(&match_short_bytes, &[0xa0], 2),
            Err(super::Malformed)
        );
        assert_eq!(
            super::interpret_raw(&match_short_bytes, &[0xa0], 3),
            Ok(Some(std::num::NonZeroU32::new(5).unwrap()))
        );
        assert_eq!(
            super::interpret_raw(&match_short_bytes, &[0x80], 3),
            Ok(None)
        );

        let mut match_after_bit = BitEncoder::new();
        match_after_bit.push_match(0b1_1);
        match_after_bit.push_match(0b1_010);
        match_after_bit.push_return(5);
        let match_after_bit_bytes = match_after_bit.finish();
        assert_eq!(
            super::interpret_raw(&match_after_bit_bytes, &[0b1010_0000], 3),
            Err(super::Malformed)
        );
        assert_eq!(
            super::interpret_raw(&match_after_bit_bytes, &[0b1010_0000], 4),
            Ok(Some(std::num::NonZeroU32::new(5).unwrap()))
        );

        let mut jump_to_last_bit = BitEncoder::new();
        jump_to_last_bit.push_jump(23);
        jump_to_last_bit.push_return(1);
        let jump_last_bytes = jump_to_last_bit.finish();
        assert_eq!(jump_last_bytes.len() * 8 - 8, 24);
        assert_eq!(
            super::interpret_raw(&jump_last_bytes, &[0x80], 1),
            Err(super::Malformed)
        );
    }

    #[test]
    fn from_file_and_read_bounded_handle_valid_invalid_missing_and_oversized_inputs() {
        assert_eq!(super::read_bounded(&b"12345"[..], 5).unwrap(), b"12345");
        assert!(matches!(
            super::read_bounded(&b"123456"[..], 5),
            Err(super::LoadError::Invalid(super::AsmapError::TooLarge {
                max: 5,
            }))
        ));
        assert!(matches!(
            super::read_bounded(&b"123456789"[..], 5),
            Err(super::LoadError::Invalid(super::AsmapError::TooLarge {
                max: 5,
            }))
        ));

        let dir = std::env::temp_dir().join(format!("elo-asmap-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();

        let valid_path = dir.join("valid.dat");
        std::fs::write(&valid_path, crate::fixtures::hex(SKELETON_ASMAP_HEX)).unwrap();
        let loaded = super::Asmap::from_file(&valid_path).unwrap();
        assert_eq!(loaded.byte_len(), 59);
        assert_eq!(
            crate::chain::hash_display(loaded.version()).to_string(),
            SKELETON_ASMAP_VERSION_HEX
        );

        let bad_path = dir.join("bad.dat");
        std::fs::write(&bad_path, b"").unwrap();
        let err = super::Asmap::from_file(&bad_path).unwrap_err();
        assert!(matches!(
            err,
            super::LoadError::Invalid(super::AsmapError::UnexpectedEnd)
        ));
        assert!(err.source().is_some());

        let missing_path = dir.join("missing.dat");
        let err = super::Asmap::from_file(&missing_path).unwrap_err();
        assert!(matches!(err, super::LoadError::Io(_)));
        assert!(err.source().is_some());

        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn error_display_messages_are_non_empty() {
        let errors = [
            super::AsmapError::TooLarge { max: 5 },
            super::AsmapError::UnexpectedEnd,
            super::AsmapError::JumpIntoInstruction,
            super::AsmapError::ReturnAfterDefault,
            super::AsmapError::ExcessivePadding,
            super::AsmapError::NonZeroPadding,
            super::AsmapError::UnreachableCode,
            super::AsmapError::JumpOutOfRange,
            super::AsmapError::InputBitsExhausted,
            super::AsmapError::IntersectingJump,
            super::AsmapError::ConsecutiveIncompleteMatch,
            super::AsmapError::ConsecutiveDefault,
        ];
        for error in errors {
            assert!(!error.to_string().is_empty());
            assert!(!super::LoadError::Invalid(error).to_string().is_empty());
        }
        assert!(
            !super::LoadError::Io(std::io::Error::other("io"))
                .to_string()
                .is_empty()
        );
    }
}
