use crate::fee_estimator::{
    BUCKETS_COUNT, LONG_PERIODS, MEDIUM_PERIODS, SHORT_PERIODS, SavedFeeEstimator, SavedHorizon,
};
use crate::serialize::Encode;

const FILENAME: &str = "fee_estimates.dat";
const FILENAME_TMP: &str = "fee_estimates.dat.tmp";

const FILE_MAGIC: [u8; crate::peer_file::MAGIC_LEN] = *b"ELOFEE01";

const HORIZON_ROWS_TOTAL: usize =
    (2 + 2 * SHORT_PERIODS) + (2 + 2 * MEDIUM_PERIODS) + (2 + 2 * LONG_PERIODS);

const HEADER_PAYLOAD_BYTES_MIN: usize = size_of::<u64>() + 1 + 1 + size_of::<u32>();
const HEADER_PAYLOAD_BYTES_MAX: usize = HEADER_PAYLOAD_BYTES_MIN + size_of::<u64>();

const fn file_bytes_min(buckets_count: usize) -> usize {
    crate::peer_file::ENVELOPE_HEADER_LEN
        + HEADER_PAYLOAD_BYTES_MIN
        + HORIZON_ROWS_TOTAL * buckets_count * size_of::<f64>()
        + crate::peer_file::CHECKSUM_LEN
}

const fn file_bytes_max(buckets_count: usize) -> usize {
    crate::peer_file::ENVELOPE_HEADER_LEN
        + HEADER_PAYLOAD_BYTES_MAX
        + HORIZON_ROWS_TOTAL * buckets_count * size_of::<f64>()
        + crate::peer_file::CHECKSUM_LEN
}

const FILE_BYTES_MIN: usize = file_bytes_min(BUCKETS_COUNT);
const FILE_BYTES_MAX: usize = file_bytes_max(BUCKETS_COUNT);
const READ_BYTES_MAX: u64 = FILE_BYTES_MAX as u64 + 1;

const _: () = assert!(HORIZON_ROWS_TOTAL == 162);
const _: () = assert!(HEADER_PAYLOAD_BYTES_MIN == 14);
const _: () = assert!(HEADER_PAYLOAD_BYTES_MAX == 22);
const _: () = assert!(FILE_BYTES_MIN == 307_210);
const _: () = assert!(FILE_BYTES_MAX == 307_218);
const _: () = assert!(READ_BYTES_MAX == 307_219);
const _: () = assert!(FILE_BYTES_MAX <= u32::MAX as usize);
const _: () = assert!(READ_BYTES_MAX > FILE_BYTES_MAX as u64);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LoadOutcome {
    Loaded,
    Missing,
    Corrupt,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum DecodeError {
    TooShort,
    TooLarge,
    BadMagic,
    WrongNetwork,
    ChecksumMismatch,
    InvalidBool(u8),
    InvalidHeight,
    BucketCountMismatch(u32),
    NonFiniteFloat,
    NegativeFloat,
    TrailingBytes,
}

pub(crate) fn save(
    dir: &std::path::Path,
    network: crate::chainparams::Network,
    saved: &SavedFeeEstimator,
) -> std::io::Result<()> {
    let encoded = encode(network, saved);
    crate::peer_file::write_private(dir, FILENAME, FILENAME_TMP, &encoded)
}

pub(crate) fn load(
    dir: &std::path::Path,
    network: crate::chainparams::Network,
) -> std::io::Result<(Option<SavedFeeEstimator>, LoadOutcome)> {
    let path = dir.join(FILENAME);
    let bytes = match read(&path) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Ok((None, LoadOutcome::Missing));
        }
        Err(error) => return Err(error),
    };
    Ok(match decode(network, &bytes) {
        Ok(saved) => (Some(saved), LoadOutcome::Loaded),
        Err(_) => (None, LoadOutcome::Corrupt),
    })
}

fn read(path: &std::path::Path) -> std::io::Result<Vec<u8>> {
    let file = std::fs::File::open(path)?;
    let mut bytes = Vec::new();
    std::io::Read::read_to_end(&mut std::io::Read::take(file, READ_BYTES_MAX), &mut bytes)?;
    assert!(bytes.len() <= FILE_BYTES_MAX + 1, "{}", bytes.len());
    Ok(bytes)
}

fn encode(network: crate::chainparams::Network, saved: &SavedFeeEstimator) -> Vec<u8> {
    encode_for_buckets(network, saved, BUCKETS_COUNT)
}

fn encode_for_buckets(
    network: crate::chainparams::Network,
    saved: &SavedFeeEstimator,
    expected_buckets: usize,
) -> Vec<u8> {
    assert!(expected_buckets >= 1);
    assert_eq!(saved.buckets_count as usize, expected_buckets);
    if let Some(first_height) = saved.first_height {
        assert!(saved.has_data);
        assert!(first_height <= saved.best_height);
    }
    let exact_len = if saved.first_height.is_some() {
        file_bytes_max(expected_buckets)
    } else {
        file_bytes_min(expected_buckets)
    };
    let out = crate::peer_file::encode(FILE_MAGIC, network, exact_len, |out| {
        saved.best_height.encode(out);
        match saved.first_height {
            Some(height) => {
                1_u8.encode(out);
                height.encode(out);
            }
            None => {
                0_u8.encode(out);
            }
        }
        u8::from(saved.has_data).encode(out);
        saved.buckets_count.encode(out);
        encode_horizon(&saved.short, SHORT_PERIODS, expected_buckets, out);
        encode_horizon(&saved.medium, MEDIUM_PERIODS, expected_buckets, out);
        encode_horizon(&saved.long, LONG_PERIODS, expected_buckets, out);
    });
    assert_eq!(out.len(), exact_len);
    out
}

fn encode_horizon(
    horizon: &SavedHorizon,
    expected_periods: usize,
    expected_buckets: usize,
    out: &mut Vec<u8>,
) {
    assert_eq!(horizon.confirmed.len(), expected_buckets);
    assert_eq!(horizon.rate_sums.len(), expected_buckets);
    assert_eq!(horizon.confirmed_within.len(), expected_periods);
    assert_eq!(horizon.failed_within.len(), expected_periods);
    encode_f64_slice(&horizon.confirmed, out);
    encode_f64_slice(&horizon.rate_sums, out);
    for row in &horizon.confirmed_within {
        assert_eq!(row.len(), expected_buckets);
        encode_f64_slice(row, out);
    }
    for row in &horizon.failed_within {
        assert_eq!(row.len(), expected_buckets);
        encode_f64_slice(row, out);
    }
}

fn encode_f64_slice(values: &[f64], out: &mut Vec<u8>) {
    for &value in values {
        assert!(value.is_finite(), "{value}");
        assert!(!value.is_sign_negative(), "{value}");
        out.extend_from_slice(&value.to_le_bytes());
    }
}

fn map_envelope_error(error: crate::peer_file::DecodeError) -> DecodeError {
    match error {
        crate::peer_file::DecodeError::TooShort => DecodeError::TooShort,
        crate::peer_file::DecodeError::TooLarge => DecodeError::TooLarge,
        crate::peer_file::DecodeError::ChecksumMismatch => DecodeError::ChecksumMismatch,
        crate::peer_file::DecodeError::BadMagic => DecodeError::BadMagic,
        crate::peer_file::DecodeError::WrongNetwork => DecodeError::WrongNetwork,
    }
}

fn take<T: crate::serialize::Decode>(cursor: &mut &[u8]) -> Result<T, DecodeError> {
    T::decode(cursor).map_err(|_| DecodeError::TooShort)
}

fn take_bool(cursor: &mut &[u8]) -> Result<bool, DecodeError> {
    match take::<u8>(cursor)? {
        0 => Ok(false),
        1 => Ok(true),
        byte => Err(DecodeError::InvalidBool(byte)),
    }
}

fn take_f64_vec(cursor: &mut &[u8], count: usize) -> Result<Vec<f64>, DecodeError> {
    let byte_len = count
        .checked_mul(size_of::<f64>())
        .ok_or(DecodeError::TooShort)?;
    let Some((chunk, rest)) = cursor.split_at_checked(byte_len) else {
        return Err(DecodeError::TooShort);
    };
    *cursor = rest;
    let (chunks, remainder) = chunk.as_chunks::<{ size_of::<f64>() }>();
    assert!(remainder.is_empty());
    let mut values = Vec::with_capacity(count);
    for &array in chunks {
        let value = f64::from_le_bytes(array);
        if !value.is_finite() {
            return Err(DecodeError::NonFiniteFloat);
        }
        if value.is_sign_negative() {
            return Err(DecodeError::NegativeFloat);
        }
        values.push(value);
    }
    assert_eq!(values.len(), count);
    Ok(values)
}

fn decode_horizon(
    cursor: &mut &[u8],
    periods: usize,
    buckets_count: usize,
) -> Result<SavedHorizon, DecodeError> {
    let confirmed = take_f64_vec(cursor, buckets_count)?;
    let rate_sums = take_f64_vec(cursor, buckets_count)?;
    let mut confirmed_within = Vec::with_capacity(periods);
    for _ in 0..periods {
        confirmed_within.push(take_f64_vec(cursor, buckets_count)?);
    }
    let mut failed_within = Vec::with_capacity(periods);
    for _ in 0..periods {
        failed_within.push(take_f64_vec(cursor, buckets_count)?);
    }
    assert_eq!(confirmed_within.len(), periods);
    assert_eq!(failed_within.len(), periods);
    Ok(SavedHorizon {
        confirmed,
        rate_sums,
        confirmed_within,
        failed_within,
    })
}

fn decode(
    network: crate::chainparams::Network,
    bytes: &[u8],
) -> Result<SavedFeeEstimator, DecodeError> {
    decode_for_buckets(network, bytes, BUCKETS_COUNT)
}

fn decode_for_buckets(
    network: crate::chainparams::Network,
    bytes: &[u8],
    expected_buckets: usize,
) -> Result<SavedFeeEstimator, DecodeError> {
    assert!(expected_buckets >= 1);
    let len_min = file_bytes_min(expected_buckets);
    let len_max = file_bytes_max(expected_buckets);
    let mut cursor = crate::peer_file::decode(bytes, FILE_MAGIC, network, len_min, len_max)
        .map_err(map_envelope_error)?;
    let best_height: u64 = take(&mut cursor)?;
    let has_first_height = take_bool(&mut cursor)?;
    let first_height = if has_first_height {
        Some(take::<u64>(&mut cursor)?)
    } else {
        None
    };
    let has_data = take_bool(&mut cursor)?;
    if let Some(first_height) = first_height
        && (!has_data || first_height > best_height)
    {
        return Err(DecodeError::InvalidHeight);
    }
    let buckets_count: u32 = take(&mut cursor)?;
    if buckets_count as usize != expected_buckets {
        return Err(DecodeError::BucketCountMismatch(buckets_count));
    }
    let short = decode_horizon(&mut cursor, SHORT_PERIODS, expected_buckets)?;
    let medium = decode_horizon(&mut cursor, MEDIUM_PERIODS, expected_buckets)?;
    let long = decode_horizon(&mut cursor, LONG_PERIODS, expected_buckets)?;
    if !cursor.is_empty() {
        return Err(DecodeError::TrailingBytes);
    }
    Ok(SavedFeeEstimator {
        best_height,
        first_height,
        has_data,
        buckets_count,
        short,
        medium,
        long,
    })
}

#[cfg(any(test, fuzzing))]
pub(crate) mod fuzz {
    const NETWORK: crate::chainparams::Network = crate::chainparams::Network::Regtest;
    const FUZZ_BUCKETS: usize = 1;

    pub fn fee_persist(data: &[u8]) -> Option<bool> {
        check(data, super::BUCKETS_COUNT);
        let len =
            crate::peer_file::ENVELOPE_HEADER_LEN + data.len() + crate::peer_file::CHECKSUM_LEN;
        let signed = crate::peer_file::encode(super::FILE_MAGIC, NETWORK, len, |out| {
            out.extend_from_slice(data);
        });
        check(&signed, super::BUCKETS_COUNT);
        check(&signed, FUZZ_BUCKETS)
    }

    fn check(file: &[u8], expected_buckets: usize) -> Option<bool> {
        let saved = super::decode_for_buckets(NETWORK, file, expected_buckets).ok()?;
        assert_eq!(
            super::encode_for_buckets(NETWORK, &saved, expected_buckets),
            file
        );
        Some(saved.has_data)
    }
}

#[cfg(test)]
mod tests {
    use super::{DecodeError, FILE_BYTES_MAX, FILE_BYTES_MIN, LoadOutcome};
    use crate::fee_estimator::{
        BUCKETS_COUNT, FeeEstimator, LONG_PERIODS, MEDIUM_PERIODS, Mode, SHORT_PERIODS,
        SavedFeeEstimator, SavedHorizon,
    };

    fn sign(mut body: Vec<u8>) -> Vec<u8> {
        let checksum = bitcoin_hashes::sha256d::Hash::hash(&body);
        body.extend_from_slice(checksum.as_byte_array());
        body
    }

    fn temp_dir(tag: &str) -> std::path::PathBuf {
        let path = std::env::temp_dir().join(format!(
            "elo-fee-persist-{tag}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&path).unwrap();
        path
    }

    fn trained_estimator() -> FeeEstimator {
        let mut estimator = FeeEstimator::new();
        for height in 0..30_usize {
            let mut confirmed = Vec::new();
            for copy in 0..8_u8 {
                let mut bytes = [copy; 32];
                bytes[..8].copy_from_slice(&(height as u64).to_le_bytes());
                let txid = bitcoin_hashes::sha256d::Hash::from_byte_array(bytes);
                estimator.add(txid, height, 20_000 + u64::from(copy) * 1_000);
                confirmed.push(txid);
            }
            estimator.connect_block(height + 1, confirmed.into_iter());
        }
        estimator
    }

    fn sample_saved(
        buckets_count: usize,
        first_height: Option<u64>,
        has_data: bool,
    ) -> SavedFeeEstimator {
        let make_horizon = |periods: usize, seed: f64| SavedHorizon {
            confirmed: vec![seed; buckets_count],
            rate_sums: vec![seed * 1000.0; buckets_count],
            confirmed_within: vec![vec![seed * 0.5; buckets_count]; periods],
            failed_within: vec![vec![seed * 0.25; buckets_count]; periods],
        };
        SavedFeeEstimator {
            best_height: 42,
            first_height,
            has_data,
            buckets_count: u32::try_from(buckets_count).unwrap(),
            short: make_horizon(SHORT_PERIODS, 1.0),
            medium: make_horizon(MEDIUM_PERIODS, 2.0),
            long: make_horizon(LONG_PERIODS, 3.0),
        }
    }

    fn strip_checksum(encoded: &[u8]) -> Vec<u8> {
        encoded[..encoded.len() - crate::peer_file::CHECKSUM_LEN].to_vec()
    }

    #[test]
    fn encode_and_decode_round_trip_exact_wire_and_estimates() {
        let net = crate::chainparams::Network::Regtest;
        let empty = FeeEstimator::new().snapshot();
        let empty_bytes = super::encode(net, &empty);
        assert_eq!(empty_bytes.len(), FILE_BYTES_MIN);
        assert_eq!(super::decode(net, &empty_bytes), Ok(empty));

        let estimator = trained_estimator();
        let saved = estimator.snapshot();
        assert!(saved.first_height.is_some());
        let encoded = super::encode(net, &saved);
        assert_eq!(encoded.len(), FILE_BYTES_MAX);
        let decoded = super::decode(net, &encoded).unwrap();
        assert_eq!(decoded, saved);

        let restored =
            FeeEstimator::from_saved(decoded, usize::try_from(saved.best_height).unwrap());
        for target in [2, 6, 12] {
            for mode in [Mode::Economical, Mode::Conservative] {
                assert_eq!(
                    restored.estimate(target, mode),
                    estimator.estimate(target, mode)
                );
            }
        }
    }

    #[test]
    fn decode_rejects_every_corruption_case() {
        let net = crate::chainparams::Network::Mainnet;
        assert_eq!(
            super::decode(net, &[0_u8; FILE_BYTES_MIN - 1]),
            Err(DecodeError::TooShort)
        );
        assert_eq!(
            super::decode(net, &[0_u8; FILE_BYTES_MAX + 1]),
            Err(DecodeError::TooLarge)
        );

        let valid_some = super::encode(net, &sample_saved(BUCKETS_COUNT, Some(10), true));
        let valid_none = super::encode(net, &sample_saved(BUCKETS_COUNT, None, false));

        let mut bad_checksum = valid_some.clone();
        let last = bad_checksum.len() - 1;
        bad_checksum[last] ^= 0xff;
        assert_eq!(
            super::decode(net, &bad_checksum),
            Err(DecodeError::ChecksumMismatch)
        );

        let mut bad_magic = strip_checksum(&valid_some);
        bad_magic[..8].copy_from_slice(b"BADMAGIC");
        assert_eq!(
            super::decode(net, &sign(bad_magic)),
            Err(DecodeError::BadMagic)
        );

        assert_eq!(
            super::decode(crate::chainparams::Network::Testnet4, &valid_some),
            Err(DecodeError::WrongNetwork)
        );

        let custom = crate::fixtures::mutinynet();
        let signet = crate::chainparams::Network::Signet;
        let signet_bytes = super::encode(signet, &sample_saved(BUCKETS_COUNT, None, false));
        assert_eq!(
            super::decode(custom, &signet_bytes),
            Err(DecodeError::WrongNetwork)
        );

        let first_flag_offset = crate::peer_file::ENVELOPE_HEADER_LEN + size_of::<u64>();
        let mut bad_first_flag = strip_checksum(&valid_none);
        bad_first_flag[first_flag_offset] = 2;
        assert_eq!(
            super::decode(net, &sign(bad_first_flag)),
            Err(DecodeError::InvalidBool(2))
        );

        let has_data_offset_none = first_flag_offset + 1;
        let mut bad_has_data = strip_checksum(&valid_none);
        bad_has_data[has_data_offset_none] = 7;
        assert_eq!(
            super::decode(net, &sign(bad_has_data)),
            Err(DecodeError::InvalidBool(7))
        );

        let first_height_offset = first_flag_offset + 1;
        let mut first_gt_best = strip_checksum(&valid_some);
        first_gt_best[first_height_offset..first_height_offset + 8]
            .copy_from_slice(&43_u64.to_le_bytes());
        assert_eq!(
            super::decode(net, &sign(first_gt_best)),
            Err(DecodeError::InvalidHeight)
        );

        let has_data_offset_some = first_height_offset + size_of::<u64>();
        let mut first_without_data = strip_checksum(&valid_some);
        first_without_data[has_data_offset_some] = 0;
        assert_eq!(
            super::decode(net, &sign(first_without_data)),
            Err(DecodeError::InvalidHeight)
        );

        let buckets_offset_some = has_data_offset_some + 1;
        let mut wrong_buckets = strip_checksum(&valid_some);
        wrong_buckets[buckets_offset_some..buckets_offset_some + 4]
            .copy_from_slice(&99_u32.to_le_bytes());
        assert_eq!(
            super::decode(net, &sign(wrong_buckets)),
            Err(DecodeError::BucketCountMismatch(99))
        );

        let first_float_offset = buckets_offset_some + size_of::<u32>();
        for bad_float in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY] {
            let mut body = strip_checksum(&valid_some);
            body[first_float_offset..first_float_offset + 8]
                .copy_from_slice(&bad_float.to_le_bytes());
            assert_eq!(
                super::decode(net, &sign(body)),
                Err(DecodeError::NonFiniteFloat)
            );
        }

        for bad_float in [-1.0_f64, -0.0_f64] {
            let mut body = strip_checksum(&valid_some);
            body[first_float_offset..first_float_offset + 8]
                .copy_from_slice(&bad_float.to_le_bytes());
            assert_eq!(
                super::decode(net, &sign(body)),
                Err(DecodeError::NegativeFloat)
            );
        }

        let mut trailing = strip_checksum(&valid_none);
        trailing.push(0xaa);
        assert_eq!(
            super::decode(net, &sign(trailing)),
            Err(DecodeError::TrailingBytes)
        );

        let mut truncated_some = strip_checksum(&valid_some);
        truncated_some.pop();
        assert_eq!(
            super::decode(net, &sign(truncated_some)),
            Err(DecodeError::TooShort)
        );
    }

    #[test]
    fn fuzz_seeds_reach_each_outcome_past_the_checksum() {
        let directory = concat!(env!("CARGO_MANIFEST_DIR"), "/fuzz/corpus/fee_persist");
        let outcomes: std::collections::BTreeSet<Option<bool>> = std::fs::read_dir(directory)
            .unwrap()
            .map(|seed| std::fs::read(seed.unwrap().path()).unwrap())
            .map(|data| super::fuzz::fee_persist(&data))
            .collect();
        for expected in [None, Some(false), Some(true)] {
            assert!(outcomes.contains(&expected), "{expected:?}: {outcomes:?}");
        }
    }

    #[test]
    fn save_and_load_handle_missing_valid_corrupt_and_directory_errors() {
        let dir = temp_dir("io");
        let net = crate::chainparams::Network::Regtest;
        let path = dir.join(super::FILENAME);

        assert_eq!(
            super::load(&dir, net).unwrap(),
            (None, LoadOutcome::Missing)
        );

        let saved = trained_estimator().snapshot();
        super::save(&dir, net, &saved).unwrap();
        let metadata = std::fs::metadata(&path).unwrap();
        let mode = std::os::unix::fs::PermissionsExt::mode(&metadata.permissions());
        assert_eq!(mode & 0o777, 0o600);
        assert!(!dir.join(super::FILENAME_TMP).exists());
        assert_eq!(
            super::load(&dir, net).unwrap(),
            (Some(saved.clone()), LoadOutcome::Loaded)
        );
        assert!(path.exists());

        assert_eq!(
            super::load(&dir, crate::chainparams::Network::Mainnet).unwrap(),
            (None, LoadOutcome::Corrupt)
        );

        std::fs::write(&path, b"truncated").unwrap();
        assert_eq!(
            super::load(&dir, net).unwrap(),
            (None, LoadOutcome::Corrupt)
        );

        std::fs::remove_file(&path).unwrap();
        std::fs::create_dir(&path).unwrap();
        assert!(super::load(&dir, net).is_err());
        std::fs::remove_dir(&path).unwrap();

        std::fs::remove_dir_all(&dir).unwrap();
        assert!(super::save(&dir, net, &saved).is_err());
    }
}
