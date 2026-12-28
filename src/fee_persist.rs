use crate::fee_estimator::{
    BUCKETS_COUNT, ConfirmedHeights, LONG_PERIODS, MEDIUM_PERIODS, SHORT_PERIODS,
    SavedFeeEstimator, SavedHeights, SavedHorizon, SavedPopulated,
};
use crate::serialize::Encode;

const FILENAME: &str = "fee_estimates.dat";
const FILENAME_TMP: &str = "fee_estimates.dat.tmp";

const FILE_MAGIC: [u8; crate::peer_file::MAGIC_LEN] = *b"ELOFEE01";

const STATE_EMPTY: u8 = 0;
const STATE_TRACKING: u8 = 1;
const STATE_CONFIRMED: u8 = 2;

const HORIZON_ROWS_TOTAL: usize =
    (2 + 2 * SHORT_PERIODS) + (2 + 2 * MEDIUM_PERIODS) + (2 + 2 * LONG_PERIODS);

const TRACKING_HEADER_BYTES: usize = 1 + size_of::<u64>() + size_of::<u32>();
const CONFIRMED_HEADER_BYTES: usize = 1 + size_of::<u64>() + size_of::<u64>() + size_of::<u32>();

const EMPTY_FILE_BYTES: usize =
    crate::peer_file::ENVELOPE_HEADER_LEN + 1 + crate::peer_file::CHECKSUM_LEN;

const fn tracking_file_bytes(buckets_count: usize) -> usize {
    crate::peer_file::ENVELOPE_HEADER_LEN
        + TRACKING_HEADER_BYTES
        + HORIZON_ROWS_TOTAL * buckets_count * size_of::<f64>()
        + crate::peer_file::CHECKSUM_LEN
}

const fn confirmed_file_bytes(buckets_count: usize) -> usize {
    crate::peer_file::ENVELOPE_HEADER_LEN
        + CONFIRMED_HEADER_BYTES
        + HORIZON_ROWS_TOTAL * buckets_count * size_of::<f64>()
        + crate::peer_file::CHECKSUM_LEN
}

const TRACKING_FILE_BYTES: usize = tracking_file_bytes(BUCKETS_COUNT);
const FILE_BYTES_MAX: usize = confirmed_file_bytes(BUCKETS_COUNT);
const READ_BYTES_MAX: u64 = FILE_BYTES_MAX as u64 + 1;

const _: () = assert!(HORIZON_ROWS_TOTAL == 162);
const _: () = assert!(TRACKING_HEADER_BYTES == 13);
const _: () = assert!(CONFIRMED_HEADER_BYTES == 21);
const _: () = assert!(EMPTY_FILE_BYTES == 45);
const _: () = assert!(TRACKING_FILE_BYTES == 307_209);
const _: () = assert!(FILE_BYTES_MAX == 307_217);
const _: () = assert!(READ_BYTES_MAX == 307_218);
const _: () = assert!(FILE_BYTES_MAX <= u32::MAX as usize);
const _: () = assert!(READ_BYTES_MAX > FILE_BYTES_MAX as u64);
const _: () = assert!(usize::BITS >= u32::BITS);
const _: () = assert!(usize::BITS <= u64::BITS);
const _: () = assert!(crate::fee_estimator::STALE_GAP_MAX <= u16::MAX as usize);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ReloadReport {
    best_height: u64,
    gap: u16,
}

impl ReloadReport {
    pub fn new(best_height: u64, gap: u16) -> Option<ReloadReport> {
        if usize::from(gap) <= crate::fee_estimator::STALE_GAP_MAX
            && best_height.checked_add(u64::from(gap)).is_some()
        {
            Some(ReloadReport { best_height, gap })
        } else {
            None
        }
    }

    pub const fn best_height(self) -> u64 {
        self.best_height
    }

    pub const fn gap(self) -> u16 {
        self.gap
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ResetReason {
    Corrupt(DecodeError),
    Stale,
    Rollback,
}

impl ResetReason {
    pub const fn reason(self) -> &'static str {
        match self {
            ResetReason::Corrupt(error) => error.reason(),
            ResetReason::Stale => "stale",
            ResetReason::Rollback => "rollback",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LoadOutcome {
    Loaded(ReloadReport),
    Empty,
    Missing,
    Reset(ResetReason),
}

impl From<crate::fee_estimator::RestoreOutcome> for LoadOutcome {
    fn from(outcome: crate::fee_estimator::RestoreOutcome) -> LoadOutcome {
        match outcome {
            crate::fee_estimator::RestoreOutcome::Loaded(report) => LoadOutcome::Loaded(report),
            crate::fee_estimator::RestoreOutcome::Empty => LoadOutcome::Empty,
            crate::fee_estimator::RestoreOutcome::Stale => LoadOutcome::Reset(ResetReason::Stale),
            crate::fee_estimator::RestoreOutcome::Rollback => {
                LoadOutcome::Reset(ResetReason::Rollback)
            }
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub(crate) enum LoadResult {
    Loaded(SavedFeeEstimator),
    Missing,
    Corrupt(DecodeError),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DecodeError {
    TooShort,
    TooLarge,
    BadMagic,
    WrongNetwork,
    ChecksumMismatch,
    InvalidState(u8),
    InvalidHeight,
    BucketCountMismatch(u32),
    NonFiniteFloat,
    NegativeFloat,
    TrailingBytes,
}

impl DecodeError {
    pub const fn reason(self) -> &'static str {
        match self {
            DecodeError::TooShort => "too_short",
            DecodeError::TooLarge => "too_large",
            DecodeError::BadMagic => "bad_magic",
            DecodeError::WrongNetwork => "wrong_network",
            DecodeError::ChecksumMismatch => "checksum_mismatch",
            DecodeError::InvalidState(_) => "invalid_state",
            DecodeError::InvalidHeight => "invalid_height",
            DecodeError::BucketCountMismatch(_) => "bucket_count_mismatch",
            DecodeError::NonFiniteFloat => "non_finite_float",
            DecodeError::NegativeFloat => "negative_float",
            DecodeError::TrailingBytes => "trailing_bytes",
        }
    }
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
) -> std::io::Result<LoadResult> {
    let path = dir.join(FILENAME);
    let bytes = match read(&path) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Ok(LoadResult::Missing);
        }
        Err(error) => return Err(error),
    };
    Ok(match decode(network, &bytes) {
        Ok(saved) => LoadResult::Loaded(saved),
        Err(error) => LoadResult::Corrupt(error),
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
    assert!(expected_buckets <= BUCKETS_COUNT);
    match saved {
        SavedFeeEstimator::Empty => {
            let out = crate::peer_file::encode(FILE_MAGIC, network, EMPTY_FILE_BYTES, |out| {
                STATE_EMPTY.encode(out);
            });
            assert_eq!(out.len(), EMPTY_FILE_BYTES);
            out
        }
        SavedFeeEstimator::Populated(populated) => {
            assert_eq!(populated.buckets_count(), expected_buckets);
            let buckets_count =
                u32::try_from(populated.buckets_count()).expect("buckets_count fits in u32");
            let exact_len = match populated.heights() {
                SavedHeights::Tracking { .. } => tracking_file_bytes(expected_buckets),
                SavedHeights::Confirmed(_) => confirmed_file_bytes(expected_buckets),
            };
            let out = crate::peer_file::encode(FILE_MAGIC, network, exact_len, |out| {
                match populated.heights() {
                    SavedHeights::Tracking { best_height } => {
                        STATE_TRACKING.encode(out);
                        best_height.encode(out);
                    }
                    SavedHeights::Confirmed(confirmed) => {
                        STATE_CONFIRMED.encode(out);
                        confirmed.best_height().encode(out);
                        confirmed.first_height().get().encode(out);
                    }
                }
                buckets_count.encode(out);
                encode_horizon(populated.short(), SHORT_PERIODS, expected_buckets, out);
                encode_horizon(populated.medium(), MEDIUM_PERIODS, expected_buckets, out);
                encode_horizon(populated.long(), LONG_PERIODS, expected_buckets, out);
            });
            assert_eq!(out.len(), exact_len);
            out
        }
    }
}

fn encode_horizon(
    horizon: &SavedHorizon,
    expected_periods: usize,
    expected_buckets: usize,
    out: &mut Vec<u8>,
) {
    assert_eq!(horizon.confirmed().len(), expected_buckets);
    assert_eq!(horizon.rate_sums().len(), expected_buckets);
    assert_eq!(horizon.confirmed_within().len(), expected_periods);
    assert_eq!(horizon.failed_within().len(), expected_periods);
    encode_f64_slice(horizon.confirmed(), out);
    encode_f64_slice(horizon.rate_sums(), out);
    for row in horizon.confirmed_within() {
        assert_eq!(row.len(), expected_buckets);
        encode_f64_slice(row, out);
    }
    for row in horizon.failed_within() {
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

fn take_f64_vec(cursor: &mut &[u8], count: usize) -> Result<Vec<f64>, DecodeError> {
    assert!(count >= 1);
    assert!(count <= BUCKETS_COUNT);
    let byte_len = count
        .checked_mul(size_of::<f64>())
        .expect("buckets byte length fits in usize");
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
    assert!(periods >= 1);
    assert!(buckets_count >= 1);
    assert!(buckets_count <= BUCKETS_COUNT);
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
    Ok(SavedHorizon::new(
        periods,
        buckets_count,
        confirmed,
        rate_sums,
        confirmed_within,
        failed_within,
    ))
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
    assert!(expected_buckets <= BUCKETS_COUNT);
    let len_min = EMPTY_FILE_BYTES;
    let len_max = confirmed_file_bytes(expected_buckets);
    let mut cursor = crate::peer_file::decode(bytes, FILE_MAGIC, network, len_min, len_max)
        .map_err(map_envelope_error)?;
    let state: u8 = take(&mut cursor)?;
    let heights = match state {
        STATE_EMPTY => {
            if !cursor.is_empty() {
                return Err(DecodeError::TrailingBytes);
            }
            return Ok(SavedFeeEstimator::Empty);
        }
        STATE_TRACKING => {
            let best_height: u64 = take(&mut cursor)?;
            SavedHeights::Tracking { best_height }
        }
        STATE_CONFIRMED => {
            let best_height: u64 = take(&mut cursor)?;
            let first_height: u64 = take(&mut cursor)?;
            let confirmed = std::num::NonZeroU64::new(first_height)
                .and_then(|first_height| ConfirmedHeights::new(first_height, best_height))
                .ok_or(DecodeError::InvalidHeight)?;
            SavedHeights::Confirmed(confirmed)
        }
        tag => return Err(DecodeError::InvalidState(tag)),
    };
    let expected_buckets_u32 = u32::try_from(expected_buckets).expect("buckets_count fits in u32");
    let buckets_count: u32 = take(&mut cursor)?;
    if buckets_count != expected_buckets_u32 {
        return Err(DecodeError::BucketCountMismatch(buckets_count));
    }
    let short = decode_horizon(&mut cursor, SHORT_PERIODS, expected_buckets)?;
    let medium = decode_horizon(&mut cursor, MEDIUM_PERIODS, expected_buckets)?;
    let long = decode_horizon(&mut cursor, LONG_PERIODS, expected_buckets)?;
    if !cursor.is_empty() {
        return Err(DecodeError::TrailingBytes);
    }
    Ok(SavedFeeEstimator::Populated(Box::new(SavedPopulated::new(
        heights, short, medium, long,
    ))))
}

#[cfg(any(test, fuzzing))]
pub(crate) mod fuzz {
    const NETWORK: crate::chainparams::Network = crate::chainparams::Network::Regtest;
    const FUZZ_BUCKETS: usize = 1;

    pub fn fee_persist(data: &[u8]) -> Option<u8> {
        check(data, super::BUCKETS_COUNT);
        let len =
            crate::peer_file::ENVELOPE_HEADER_LEN + data.len() + crate::peer_file::CHECKSUM_LEN;
        let signed = crate::peer_file::encode(super::FILE_MAGIC, NETWORK, len, |out| {
            out.extend_from_slice(data);
        });
        check(&signed, super::BUCKETS_COUNT).or_else(|| check(&signed, FUZZ_BUCKETS))
    }

    fn check(file: &[u8], expected_buckets: usize) -> Option<u8> {
        let saved = super::decode_for_buckets(NETWORK, file, expected_buckets).ok()?;
        assert_eq!(
            super::encode_for_buckets(NETWORK, &saved, expected_buckets),
            file
        );
        let tag = match &saved {
            super::SavedFeeEstimator::Empty => super::STATE_EMPTY,
            super::SavedFeeEstimator::Populated(populated) => match populated.heights() {
                super::SavedHeights::Tracking { .. } => super::STATE_TRACKING,
                super::SavedHeights::Confirmed(_) => super::STATE_CONFIRMED,
            },
        };
        if expected_buckets == super::BUCKETS_COUNT {
            let best_height = match &saved {
                super::SavedFeeEstimator::Empty => 0,
                super::SavedFeeEstimator::Populated(populated) => {
                    usize::try_from(populated.heights().best_height()).unwrap_or(0)
                }
            };
            for connected_height in [
                0,
                best_height,
                best_height.saturating_add(1),
                best_height.saturating_add(crate::fee_estimator::STALE_GAP_MAX),
                best_height.saturating_add(crate::fee_estimator::STALE_GAP_MAX + 1),
            ] {
                let result =
                    crate::fee_estimator::FeeEstimator::from_saved(saved.clone(), connected_height);
                match (&saved, result) {
                    (
                        super::SavedFeeEstimator::Empty,
                        crate::fee_estimator::RestoreResult::Empty,
                    ) => {}
                    (super::SavedFeeEstimator::Populated(populated), restored) => {
                        let saved_best = populated.heights().best_height();
                        let connected_u64 =
                            u64::try_from(connected_height).expect("connected_height fits in u64");
                        let stale_gap_max = u64::try_from(crate::fee_estimator::STALE_GAP_MAX)
                            .expect("STALE_GAP_MAX fits in u64");
                        if connected_u64 < saved_best {
                            assert!(matches!(
                                restored,
                                crate::fee_estimator::RestoreResult::Rollback
                            ));
                        } else if connected_u64 - saved_best > stale_gap_max {
                            assert!(matches!(
                                restored,
                                crate::fee_estimator::RestoreResult::Stale
                            ));
                        } else {
                            let crate::fee_estimator::RestoreResult::Loaded { estimator, report } =
                                restored
                            else {
                                panic!("expected loaded restore result");
                            };
                            assert_eq!(report.best_height(), saved_best);
                            assert_eq!(u64::from(report.gap()), connected_u64 - saved_best);
                            let _ = estimator.estimate(6, crate::fee_estimator::Mode::Economical);
                            let _ = estimator.snapshot();
                        }
                    }
                    _ => panic!("unexpected restore result for saved state"),
                }
            }
        }
        Some(tag)
    }
}

#[cfg(test)]
mod tests {
    use super::{
        DecodeError, EMPTY_FILE_BYTES, FILE_BYTES_MAX, LoadResult, ReloadReport, ResetReason,
        STATE_CONFIRMED, STATE_EMPTY, STATE_TRACKING, TRACKING_FILE_BYTES,
    };
    use crate::fee_estimator::{
        BUCKETS_COUNT, ConfirmedHeights, FeeEstimator, LONG_PERIODS, MEDIUM_PERIODS, Mode,
        RestoreResult, SHORT_PERIODS, STALE_GAP_MAX, SavedFeeEstimator, SavedHeights, SavedHorizon,
        SavedPopulated,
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

    fn sample_populated(buckets_count: usize, heights: SavedHeights) -> SavedFeeEstimator {
        let make_horizon = |periods: usize, seed: f64| {
            SavedHorizon::new(
                periods,
                buckets_count,
                vec![seed; buckets_count],
                vec![seed * 1000.0; buckets_count],
                vec![vec![seed * 0.5; buckets_count]; periods],
                vec![vec![seed * 0.25; buckets_count]; periods],
            )
        };
        SavedFeeEstimator::Populated(Box::new(SavedPopulated::new(
            heights,
            make_horizon(SHORT_PERIODS, 1.0),
            make_horizon(MEDIUM_PERIODS, 2.0),
            make_horizon(LONG_PERIODS, 3.0),
        )))
    }

    fn strip_checksum(encoded: &[u8]) -> Vec<u8> {
        encoded[..encoded.len() - crate::peer_file::CHECKSUM_LEN].to_vec()
    }

    #[test]
    fn encode_and_decode_round_trip_exact_wire_and_estimates() {
        let net = crate::chainparams::Network::Regtest;
        let empty = FeeEstimator::new().snapshot();
        assert_eq!(empty, SavedFeeEstimator::Empty);
        let empty_bytes = super::encode(net, &empty);
        assert_eq!(empty_bytes.len(), EMPTY_FILE_BYTES);
        assert_eq!(super::decode(net, &empty_bytes), Ok(empty));

        let tracking = sample_populated(BUCKETS_COUNT, SavedHeights::Tracking { best_height: 42 });
        let tracking_bytes = super::encode(net, &tracking);
        assert_eq!(tracking_bytes.len(), TRACKING_FILE_BYTES);
        assert_eq!(super::decode(net, &tracking_bytes), Ok(tracking));

        let estimator = trained_estimator();
        let saved = estimator.snapshot();
        let SavedFeeEstimator::Populated(ref populated) = saved else {
            panic!("trained estimator must be populated");
        };
        assert!(matches!(populated.heights(), SavedHeights::Confirmed(_)));
        let best_height = usize::try_from(populated.heights().best_height()).unwrap();
        let encoded = super::encode(net, &saved);
        assert_eq!(encoded.len(), FILE_BYTES_MAX);
        let decoded = super::decode(net, &encoded).unwrap();
        assert_eq!(decoded, saved);

        let RestoreResult::Loaded {
            estimator: restored,
            report,
        } = FeeEstimator::from_saved(decoded, best_height)
        else {
            panic!("expected loaded restore result");
        };
        assert_eq!(
            report,
            ReloadReport::new(u64::try_from(best_height).unwrap(), 0).unwrap()
        );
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
            super::decode(net, &[0_u8; EMPTY_FILE_BYTES - 1]),
            Err(DecodeError::TooShort)
        );
        assert_eq!(
            super::decode(net, &[0_u8; FILE_BYTES_MAX + 1]),
            Err(DecodeError::TooLarge)
        );

        let valid_empty = super::encode(net, &SavedFeeEstimator::Empty);
        let valid_tracking = super::encode(
            net,
            &sample_populated(BUCKETS_COUNT, SavedHeights::Tracking { best_height: 42 }),
        );
        let confirmed_heights =
            ConfirmedHeights::new(std::num::NonZeroU64::new(10).unwrap(), 42).unwrap();
        let valid_confirmed = super::encode(
            net,
            &sample_populated(BUCKETS_COUNT, SavedHeights::Confirmed(confirmed_heights)),
        );

        let mut bad_checksum = valid_confirmed.clone();
        let last = bad_checksum.len() - 1;
        bad_checksum[last] ^= 0xff;
        assert_eq!(
            super::decode(net, &bad_checksum),
            Err(DecodeError::ChecksumMismatch)
        );

        let mut bad_magic = strip_checksum(&valid_confirmed);
        bad_magic[..8].copy_from_slice(b"BADMAGIC");
        assert_eq!(
            super::decode(net, &sign(bad_magic)),
            Err(DecodeError::BadMagic)
        );

        assert_eq!(
            super::decode(crate::chainparams::Network::Testnet4, &valid_confirmed),
            Err(DecodeError::WrongNetwork)
        );

        let custom = crate::fixtures::mutinynet();
        let signet = crate::chainparams::Network::Signet;
        let signet_bytes = super::encode(signet, &SavedFeeEstimator::Empty);
        assert_eq!(
            super::decode(custom, &signet_bytes),
            Err(DecodeError::WrongNetwork)
        );

        let state_offset = crate::peer_file::ENVELOPE_HEADER_LEN;
        let mut bad_state = strip_checksum(&valid_empty);
        bad_state[state_offset] = 3;
        assert_eq!(
            super::decode(net, &sign(bad_state)),
            Err(DecodeError::InvalidState(3))
        );

        let mut empty_trailing = strip_checksum(&valid_empty);
        empty_trailing.push(0x00);
        assert_eq!(
            super::decode(net, &sign(empty_trailing)),
            Err(DecodeError::TrailingBytes)
        );

        let first_height_offset = state_offset + 1 + size_of::<u64>();
        let mut first_gt_best = strip_checksum(&valid_confirmed);
        first_gt_best[first_height_offset..first_height_offset + 8]
            .copy_from_slice(&43_u64.to_le_bytes());
        assert_eq!(
            super::decode(net, &sign(first_gt_best)),
            Err(DecodeError::InvalidHeight)
        );

        let mut first_zero = strip_checksum(&valid_confirmed);
        first_zero[first_height_offset..first_height_offset + 8]
            .copy_from_slice(&0_u64.to_le_bytes());
        assert_eq!(
            super::decode(net, &sign(first_zero)),
            Err(DecodeError::InvalidHeight)
        );

        let buckets_offset = first_height_offset + size_of::<u64>();
        let mut wrong_buckets = strip_checksum(&valid_confirmed);
        wrong_buckets[buckets_offset..buckets_offset + 4].copy_from_slice(&99_u32.to_le_bytes());
        assert_eq!(
            super::decode(net, &sign(wrong_buckets)),
            Err(DecodeError::BucketCountMismatch(99))
        );

        let first_float_offset = buckets_offset + size_of::<u32>();
        for bad_float in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY] {
            let mut body = strip_checksum(&valid_confirmed);
            body[first_float_offset..first_float_offset + 8]
                .copy_from_slice(&bad_float.to_le_bytes());
            assert_eq!(
                super::decode(net, &sign(body)),
                Err(DecodeError::NonFiniteFloat)
            );
        }

        for bad_float in [-1.0_f64, -0.0_f64] {
            let mut body = strip_checksum(&valid_confirmed);
            body[first_float_offset..first_float_offset + 8]
                .copy_from_slice(&bad_float.to_le_bytes());
            assert_eq!(
                super::decode(net, &sign(body)),
                Err(DecodeError::NegativeFloat)
            );
        }

        let mut tracking_trailing = strip_checksum(&valid_tracking);
        tracking_trailing.push(0xaa);
        assert_eq!(
            super::decode(net, &sign(tracking_trailing)),
            Err(DecodeError::TrailingBytes)
        );

        let mut truncated_confirmed = strip_checksum(&valid_confirmed);
        truncated_confirmed.pop();
        assert_eq!(
            super::decode(net, &sign(truncated_confirmed)),
            Err(DecodeError::TooShort)
        );
    }

    #[test]
    fn fuzz_seeds_reach_each_outcome_past_the_checksum() {
        let directory = concat!(env!("CARGO_MANIFEST_DIR"), "/fuzz/corpus/fee_persist");
        let outcomes: std::collections::BTreeSet<Option<u8>> = std::fs::read_dir(directory)
            .unwrap()
            .map(|seed| std::fs::read(seed.unwrap().path()).unwrap())
            .map(|data| super::fuzz::fee_persist(&data))
            .collect();
        for expected in [
            None,
            Some(STATE_EMPTY),
            Some(STATE_TRACKING),
            Some(STATE_CONFIRMED),
        ] {
            assert!(outcomes.contains(&expected), "{expected:?}: {outcomes:?}");
        }
    }

    #[test]
    fn reload_report_enforces_stale_gap_and_height_addition_bounds() {
        let max_gap = u16::try_from(STALE_GAP_MAX).unwrap();
        let at_zero = ReloadReport::new(0, 0).unwrap();
        assert_eq!(at_zero.best_height(), 0);
        assert_eq!(at_zero.gap(), 0);

        let at_limit = ReloadReport::new(850_000, max_gap).unwrap();
        assert_eq!(at_limit.best_height(), 850_000);
        assert_eq!(at_limit.gap(), max_gap);

        let at_max_height = ReloadReport::new(u64::MAX, 0).unwrap();
        assert_eq!(at_max_height.best_height(), u64::MAX);
        assert_eq!(at_max_height.gap(), 0);

        assert_eq!(ReloadReport::new(0, max_gap + 1), None);
        assert_eq!(ReloadReport::new(u64::MAX, 1), None);
        assert_eq!(
            ReloadReport::new(u64::MAX - u64::from(max_gap) + 1, max_gap),
            None
        );
        assert!(ReloadReport::new(u64::MAX - u64::from(max_gap), max_gap).is_some());
    }

    #[test]
    fn decode_error_and_reset_reasons_are_unique_and_stable() {
        let decode_cases = [
            (DecodeError::TooShort, "too_short"),
            (DecodeError::TooLarge, "too_large"),
            (DecodeError::BadMagic, "bad_magic"),
            (DecodeError::WrongNetwork, "wrong_network"),
            (DecodeError::ChecksumMismatch, "checksum_mismatch"),
            (DecodeError::InvalidState(3), "invalid_state"),
            (DecodeError::InvalidHeight, "invalid_height"),
            (
                DecodeError::BucketCountMismatch(99),
                "bucket_count_mismatch",
            ),
            (DecodeError::NonFiniteFloat, "non_finite_float"),
            (DecodeError::NegativeFloat, "negative_float"),
            (DecodeError::TrailingBytes, "trailing_bytes"),
        ];
        let mut seen = std::collections::BTreeSet::new();
        for (error, expected) in decode_cases {
            assert_eq!(error.reason(), expected);
            assert_eq!(ResetReason::Corrupt(error).reason(), expected);
            assert!(seen.insert(error.reason()), "duplicate reason: {expected}");
        }
        assert_eq!(seen.len(), 11);

        for (reset, expected) in [
            (ResetReason::Stale, "stale"),
            (ResetReason::Rollback, "rollback"),
        ] {
            assert_eq!(reset.reason(), expected);
            assert!(seen.insert(reset.reason()), "duplicate reason: {expected}");
        }
        assert_eq!(seen.len(), 13);
    }

    #[test]
    fn save_and_load_handle_missing_valid_corrupt_and_directory_errors() {
        let dir = temp_dir("io");
        let net = crate::chainparams::Network::Regtest;
        let path = dir.join(super::FILENAME);

        let missing = super::load(&dir, net).unwrap();
        assert_eq!(missing, LoadResult::Missing);

        let saved = trained_estimator().snapshot();
        super::save(&dir, net, &saved).unwrap();
        let metadata = std::fs::metadata(&path).unwrap();
        let mode = std::os::unix::fs::PermissionsExt::mode(&metadata.permissions());
        assert_eq!(mode & 0o777, 0o600);
        assert!(!dir.join(super::FILENAME_TMP).exists());
        let loaded = super::load(&dir, net).unwrap();
        assert_eq!(loaded, LoadResult::Loaded(saved.clone()));
        assert!(path.exists());

        let wrong_net = super::load(&dir, crate::chainparams::Network::Mainnet).unwrap();
        assert_eq!(wrong_net, LoadResult::Corrupt(DecodeError::WrongNetwork));

        std::fs::write(&path, b"truncated").unwrap();
        assert_eq!(
            super::load(&dir, net).unwrap(),
            LoadResult::Corrupt(DecodeError::TooShort)
        );

        let oversized = vec![0_u8; FILE_BYTES_MAX + 1];
        std::fs::write(&path, &oversized).unwrap();
        assert_eq!(
            super::load(&dir, net).unwrap(),
            LoadResult::Corrupt(DecodeError::TooLarge)
        );

        std::fs::remove_file(&path).unwrap();
        std::fs::create_dir(&path).unwrap();
        assert!(super::load(&dir, net).is_err());
        std::fs::remove_dir(&path).unwrap();

        std::fs::remove_dir_all(&dir).unwrap();
        assert!(super::save(&dir, net, &saved).is_err());
    }
}
