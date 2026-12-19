const COMPACT_SIZE_MAX: u32 = 0x0200_0000;

const _: () = assert!(usize::BITS >= u32::BITS);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    UnexpectedEnd,
    NonCanonicalCompactSize,
    CompactSizeTooLarge(u64),
    StringTooLong { length: usize, length_max: usize },
    SuperfluousWitness,
    TransactionFlags(u8),
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Error::UnexpectedEnd => write!(f, "input ended inside a field"),
            Error::NonCanonicalCompactSize => write!(f, "non-canonical CompactSize"),
            Error::CompactSizeTooLarge(value) => {
                write!(f, "CompactSize {value} is above {COMPACT_SIZE_MAX}")
            }
            Error::StringTooLong { length, length_max } => {
                write!(f, "string of {length} bytes is longer than {length_max}")
            }
            Error::SuperfluousWitness => {
                write!(f, "a transaction has the witness flag, but no witness")
            }
            Error::TransactionFlags(flags) => {
                write!(f, "a transaction has the unknown flags {flags:#04x}")
            }
        }
    }
}

impl std::error::Error for Error {}

pub(crate) trait Encode {
    fn encode(&self, out: &mut Vec<u8>);
}

pub(crate) trait Decode: Sized {
    fn decode(input: &mut &[u8]) -> Result<Self, Error>;
}

impl<const N: usize> Encode for [u8; N] {
    fn encode(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(self);
    }
}

fn take_array<const N: usize>(input: &mut &[u8]) -> Option<[u8; N]> {
    let (bytes, rest) = input.split_first_chunk()?;
    *input = rest;
    Some(*bytes)
}

impl<const N: usize> Decode for [u8; N] {
    fn decode(input: &mut &[u8]) -> Result<Self, Error> {
        take_array(input).ok_or(Error::UnexpectedEnd)
    }
}

macro_rules! little_endian {
    ($($t:ty),*) => {$(
        impl Encode for $t {
            fn encode(&self, out: &mut Vec<u8>) {
                self.to_le_bytes().encode(out);
            }
        }

        impl Decode for $t {
            fn decode(input: &mut &[u8]) -> Result<Self, Error> {
                Decode::decode(input).map(<$t>::from_le_bytes)
            }
        }
    )*};
}

little_endian!(u8, u16, u32, u64, i32, i64);

impl Encode for bitcoin_hashes::sha256d::Hash {
    fn encode(&self, out: &mut Vec<u8>) {
        self.as_byte_array().encode(out);
    }
}

impl Decode for bitcoin_hashes::sha256d::Hash {
    fn decode(input: &mut &[u8]) -> Result<Self, Error> {
        Decode::decode(input).map(Self::from_byte_array)
    }
}

impl Encode for bool {
    fn encode(&self, out: &mut Vec<u8>) {
        u8::from(*self).encode(out);
    }
}

impl Decode for bool {
    fn decode(input: &mut &[u8]) -> Result<Self, Error> {
        Ok(u8::decode(input)? != 0)
    }
}

pub(crate) fn compact_size_length(value: usize) -> usize {
    assert!(u32::try_from(value).is_ok_and(|narrow| narrow <= COMPACT_SIZE_MAX));
    let length = match value {
        0..0xfd => 1,
        0xfd..=0xffff => 3,
        _ => 5,
    };
    assert!(matches!(length, 1 | 3 | 5));
    length
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum CompactSizeBytes {
    One([u8; 1]),
    Three([u8; 3]),
    Five([u8; 5]),
}

impl CompactSizeBytes {
    pub(crate) fn as_slice(&self) -> &[u8] {
        match self {
            CompactSizeBytes::One(bytes) => bytes,
            CompactSizeBytes::Three(bytes) => bytes,
            CompactSizeBytes::Five(bytes) => bytes,
        }
    }
}

pub(crate) fn encode_compact_size(value: usize) -> CompactSizeBytes {
    assert!(u32::try_from(value).is_ok_and(|narrow| narrow <= COMPACT_SIZE_MAX));
    let encoded = match value {
        0..0xfd => CompactSizeBytes::One([u8::try_from(value).expect("the value is below 0xfd")]),
        0xfd..=0xffff => {
            let [b0, b1] = u16::try_from(value)
                .expect("the value fits in two bytes")
                .to_le_bytes();
            CompactSizeBytes::Three([0xfd, b0, b1])
        }
        _ => {
            let [b0, b1, b2, b3] = u32::try_from(value)
                .expect("COMPACT_SIZE_MAX fits in four bytes")
                .to_le_bytes();
            CompactSizeBytes::Five([0xfe, b0, b1, b2, b3])
        }
    };
    assert_eq!(encoded.as_slice().len(), compact_size_length(value));
    encoded
}

pub(crate) fn write_compact_size(out: &mut Vec<u8>, value: usize) {
    let start = out.len();
    let encoded = encode_compact_size(value);
    out.extend_from_slice(encoded.as_slice());
    assert_eq!(out.len() - start, compact_size_length(value));
}

pub(crate) const fn compact_u64_length(value: u64) -> usize {
    let length = match value {
        0..0xfd => 1,
        0xfd..=0xffff => 3,
        0x1_0000..=0xffff_ffff => 5,
        _ => 9,
    };
    assert!(matches!(length, 1 | 3 | 5 | 9));
    length
}

#[cfg(any(test, fuzzing))]
pub(crate) fn write_compact_u64(out: &mut Vec<u8>, value: u64) {
    let start = out.len();
    match value {
        0..0xfd => out.push(u8::try_from(value).expect("value is below 0xfd")),
        0xfd..=0xffff => {
            out.push(0xfd);
            out.extend_from_slice(
                &u16::try_from(value)
                    .expect("value fits in u16")
                    .to_le_bytes(),
            );
        }
        0x1_0000..=0xffff_ffff => {
            out.push(0xfe);
            out.extend_from_slice(
                &u32::try_from(value)
                    .expect("value fits in u32")
                    .to_le_bytes(),
            );
        }
        _ => {
            out.push(0xff);
            out.extend_from_slice(&value.to_le_bytes());
        }
    }
    assert_eq!(out.len() - start, compact_u64_length(value));
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum CompactSizeReadError {
    UnexpectedEnd,
    NonCanonical,
}

impl From<CompactSizeReadError> for Error {
    fn from(error: CompactSizeReadError) -> Self {
        match error {
            CompactSizeReadError::UnexpectedEnd => Self::UnexpectedEnd,
            CompactSizeReadError::NonCanonical => Self::NonCanonicalCompactSize,
        }
    }
}

pub(crate) fn read_compact_u64(input: &mut &[u8]) -> Result<u64, CompactSizeReadError> {
    use CompactSizeReadError::{NonCanonical, UnexpectedEnd};

    let start = input.len();
    let [prefix] = take_array(input).ok_or(UnexpectedEnd)?;
    let value = match prefix {
        0xfd => u64::from(u16::from_le_bytes(take_array(input).ok_or(UnexpectedEnd)?)),
        0xfe => u64::from(u32::from_le_bytes(take_array(input).ok_or(UnexpectedEnd)?)),
        0xff => u64::from_le_bytes(take_array(input).ok_or(UnexpectedEnd)?),
        byte => u64::from(byte),
    };
    let consumed = start - input.len();
    assert!(matches!(consumed, 1 | 3 | 5 | 9));
    if consumed != compact_u64_length(value) {
        return Err(NonCanonical);
    }
    Ok(value)
}

pub(crate) fn read_compact_size(input: &mut &[u8]) -> Result<usize, Error> {
    let value = read_compact_u64(input)?;
    match u32::try_from(value) {
        Ok(narrow) if narrow <= COMPACT_SIZE_MAX => Ok(narrow as usize),
        _ => Err(Error::CompactSizeTooLarge(value)),
    }
}

pub(crate) fn write_string(out: &mut Vec<u8>, bytes: &[u8]) {
    write_compact_size(out, bytes.len());
    out.extend_from_slice(bytes);
}

pub(crate) fn read_bytes<'a>(input: &mut &'a [u8]) -> Result<&'a [u8], Error> {
    let length = read_compact_size(input)?;
    let (bytes, rest) = input.split_at_checked(length).ok_or(Error::UnexpectedEnd)?;
    *input = rest;
    Ok(bytes)
}

pub(crate) fn read_limited_string(input: &mut &[u8], length_max: usize) -> Result<Vec<u8>, Error> {
    let length = read_compact_size(input)?;
    if length <= length_max {
        let (bytes, rest) = input.split_at_checked(length).ok_or(Error::UnexpectedEnd)?;
        *input = rest;
        Ok(bytes.to_vec())
    } else {
        Err(Error::StringTooLong { length, length_max })
    }
}

#[cfg(fuzzing)]
#[cfg_attr(false, mutants::skip)]
pub(crate) mod fuzz {
    const _: () = assert!(super::COMPACT_SIZE_MAX == 0x0200_0000);

    pub fn compact_size(data: &[u8]) {
        let mut input = data;
        if let Ok(value) = super::read_compact_size(&mut input) {
            let mut written = Vec::new();
            super::write_compact_size(&mut written, value);
            assert_eq!(written, data[..data.len() - input.len()]);
        }

        let mut value_bytes = [0; size_of::<u32>()];
        for (value_byte, byte) in value_bytes.iter_mut().zip(data) {
            *value_byte = *byte;
        }
        let value = (u32::from_le_bytes(value_bytes) % (super::COMPACT_SIZE_MAX + 1)) as usize;
        let mut written = Vec::new();
        super::write_compact_size(&mut written, value);
        let mut input = written.as_slice();
        assert_eq!(super::read_compact_size(&mut input), Ok(value));
        assert!(input.is_empty());
    }
}

#[cfg(test)]
mod tests {
    use crate::serialize::Decode;

    #[test]
    fn compact_size_uses_the_shortest_form() {
        let cases: [(usize, &[u8]); 6] = [
            (0, &[0x00]),
            (0xfc, &[0xfc]),
            (0xfd, &[0xfd, 0xfd, 0x00]),
            (0xffff, &[0xfd, 0xff, 0xff]),
            (0x1_0000, &[0xfe, 0x00, 0x00, 0x01, 0x00]),
            (
                super::COMPACT_SIZE_MAX as usize,
                &[0xfe, 0x00, 0x00, 0x00, 0x02],
            ),
        ];
        for (value, bytes) in cases {
            let mut out = Vec::new();
            super::write_compact_size(&mut out, value);
            assert_eq!(out, bytes, "write {value:#x}");

            let mut input = bytes;
            assert_eq!(
                super::read_compact_size(&mut input),
                Ok(value),
                "read {value:#x}"
            );
            assert!(input.is_empty());
        }
    }

    #[test]
    #[should_panic]
    fn compact_size_write_panics_above_compact_size_max() {
        super::write_compact_size(&mut Vec::new(), super::COMPACT_SIZE_MAX as usize + 1);
    }

    #[test]
    fn compact_size_refuses_a_longer_form() {
        let cases: [&[u8]; 3] = [
            &[0xfd, 0xfc, 0x00],
            &[0xfe, 0xff, 0xff, 0x00, 0x00],
            &[0xff, 0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00],
        ];
        for mut input in cases {
            assert_eq!(
                super::read_compact_size(&mut input),
                Err(super::Error::NonCanonicalCompactSize)
            );
        }
    }

    #[test]
    fn compact_size_refuses_above_compact_size_max() {
        let mut input: &[u8] = &[0xfe, 0x01, 0x00, 0x00, 0x02];
        assert_eq!(
            super::read_compact_size(&mut input),
            Err(super::Error::CompactSizeTooLarge(
                u64::from(super::COMPACT_SIZE_MAX) + 1
            ))
        );

        let mut input: &[u8] = &[0xff, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00];
        assert_eq!(
            super::read_compact_size(&mut input),
            Err(super::Error::CompactSizeTooLarge(0x1_0000_0000))
        );
    }

    #[test]
    fn compact_u64_reads_and_writes_in_the_shortest_form() {
        let cases: [(u64, &[u8]); 8] = [
            (0, &[0x00]),
            (0xfc, &[0xfc]),
            (0xfd, &[0xfd, 0xfd, 0x00]),
            (0xffff, &[0xfd, 0xff, 0xff]),
            (0x1_0000, &[0xfe, 0x00, 0x00, 0x01, 0x00]),
            (
                u64::from(super::COMPACT_SIZE_MAX) + 1,
                &[0xfe, 0x01, 0x00, 0x00, 0x02],
            ),
            (
                0x1_0000_0000,
                &[0xff, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00],
            ),
            (
                u64::MAX,
                &[0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff],
            ),
        ];
        for (value, bytes) in cases {
            assert_eq!(super::compact_u64_length(value), bytes.len(), "{value:#x}");
            let mut out = Vec::new();
            super::write_compact_u64(&mut out, value);
            assert_eq!(out, bytes, "write {value:#x}");

            let mut input = bytes;
            assert_eq!(super::read_compact_u64(&mut input), Ok(value), "{value:#x}");
            assert!(input.is_empty());
        }

        let mut input: &[u8] = &[0xff, 0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00];
        assert_eq!(
            super::read_compact_u64(&mut input),
            Err(super::CompactSizeReadError::NonCanonical)
        );
    }

    #[test]
    fn compact_u64_truncation_consumes_only_the_available_prefix() {
        for (prefix, width) in [(0xfc, 1), (0xfd, 3), (0xfe, 5), (0xff, 9)] {
            let mut bytes = [0xff; 9];
            bytes[0] = prefix;
            for length in 0..width {
                let mut input = &bytes[..length];
                assert_eq!(
                    super::read_compact_u64(&mut input),
                    Err(super::CompactSizeReadError::UnexpectedEnd)
                );
                assert_eq!(input, &bytes[length.min(1)..length]);
            }
        }
    }

    #[test]
    fn truncated_input_is_unexpected_end() {
        let mut input: &[u8] = &[0xfd, 0x00];
        assert_eq!(
            super::read_compact_size(&mut input),
            Err(super::Error::UnexpectedEnd)
        );

        let mut input: &[u8] = &[0x01, 0x00, 0x00];
        assert_eq!(u32::decode(&mut input), Err(super::Error::UnexpectedEnd));

        let mut input: &[u8] = &[0x03, b'a', b'b'];
        assert_eq!(
            super::read_limited_string(&mut input, 3),
            Err(super::Error::UnexpectedEnd)
        );
    }

    #[test]
    fn bool_is_true_for_any_nonzero_byte() {
        for (byte, expected) in [(0x00, false), (0x01, true), (0x02, true)] {
            assert_eq!(bool::decode(&mut &[byte][..]), Ok(expected));
        }
    }
}
