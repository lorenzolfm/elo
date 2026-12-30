use crate::serialize::Encode;

pub(crate) const FILENAME: &str = "mempool.dat";
const FILENAME_TMP: &str = "mempool.dat.tmp";

const FILE_MAGIC: [u8; crate::peer_file::MAGIC_LEN] = *b"ELOMEMP1";

const FLAG_UNBROADCAST: u8 = 0x01;
const FLAGS_KNOWN_MASK: u8 = FLAG_UNBROADCAST;

const ENTRY_HEADER_BYTES: usize = size_of::<u64>() + 1 + size_of::<u32>();
const TX_BYTES_MAX: usize = crate::policy::STANDARD_TX_WEIGHT_MAX;

const FILE_BYTES_MIN: usize =
    crate::peer_file::ENVELOPE_HEADER_LEN + size_of::<u32>() + crate::peer_file::CHECKSUM_LEN;
const FILE_BYTES_MAX: usize = crate::mempool::DEFAULT_MEMPOOL_BYTES.get();
pub(crate) const ENTRIES_MAX: usize = (FILE_BYTES_MAX - FILE_BYTES_MIN) / ENTRY_HEADER_BYTES;

const _: () = assert!(ENTRY_HEADER_BYTES == 13);
const _: () = assert!(FILE_BYTES_MIN == 48);
const _: () = assert!(FILE_BYTES_MIN + ENTRY_HEADER_BYTES + TX_BYTES_MAX <= FILE_BYTES_MAX);
const _: () = assert!(FILE_BYTES_MAX <= u32::MAX as usize);
const _: () = assert!(ENTRIES_MAX > 0);
const _: () = assert!(usize::BITS >= u32::BITS);
const _: () = assert!(usize::BITS <= u64::BITS);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LoadOutcome {
    Loaded(ReloadReport),
    Missing,
    Corrupt(DecodeError),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum LoadResult {
    Loaded(Vec<SavedEntry>),
    Missing,
    Corrupt(DecodeError),
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ReloadReport {
    pub loaded: u64,
    pub expired: u64,
    pub rejected: u64,
    pub errors: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SaveReport {
    pub saved: u64,
    pub omitted: u64,
    pub bytes: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct SavedEntry {
    pub(crate) transaction: crate::transaction::Transaction,
    pub(crate) time: u64,
    pub(crate) unbroadcast: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DecodeError {
    TooShort,
    TooLarge,
    BadMagic,
    WrongNetwork,
    ChecksumMismatch,
    InvalidFlags(u8),
    TransactionTooLarge(u32),
    InvalidTransaction,
    TrailingTransactionBytes,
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
            DecodeError::InvalidFlags(_) => "invalid_flags",
            DecodeError::TransactionTooLarge(_) => "transaction_too_large",
            DecodeError::InvalidTransaction => "invalid_transaction",
            DecodeError::TrailingTransactionBytes => "trailing_transaction_bytes",
            DecodeError::TrailingBytes => "trailing_bytes",
        }
    }
}

pub(crate) fn save(
    dir: &std::path::Path,
    network: crate::chainparams::Network,
    entries: &[SavedEntry],
) -> std::io::Result<SaveReport> {
    save_with_limit(dir, network, entries, FILE_BYTES_MAX)
}

#[cfg(test)]
pub(crate) fn save_within(
    dir: &std::path::Path,
    network: crate::chainparams::Network,
    entries: &[SavedEntry],
    len_max: usize,
) -> std::io::Result<SaveReport> {
    save_with_limit(dir, network, entries, len_max)
}

fn save_with_limit(
    dir: &std::path::Path,
    network: crate::chainparams::Network,
    entries: &[SavedEntry],
    len_max: usize,
) -> std::io::Result<SaveReport> {
    let (encoded, report) = encode_within(network, entries, len_max);
    crate::peer_file::write_private(dir, FILENAME, FILENAME_TMP, &encoded)?;
    Ok(report)
}

pub(crate) fn load(
    dir: &std::path::Path,
    network: crate::chainparams::Network,
) -> std::io::Result<LoadResult> {
    assert!(!dir.as_os_str().is_empty());
    let path = dir.join(FILENAME);
    let read = crate::peer_file::read_bounded(&path, FILE_BYTES_MAX)?;
    Ok(decode_bounded_read(network, read))
}

pub(crate) fn load_path(
    path: &std::path::Path,
    network: crate::chainparams::Network,
) -> std::io::Result<LoadResult> {
    assert!(!path.as_os_str().is_empty());
    let read = crate::peer_file::read_bounded_regular(path, FILE_BYTES_MAX)?;
    Ok(decode_bounded_read(network, read))
}

fn decode_bounded_read(
    network: crate::chainparams::Network,
    read: crate::peer_file::BoundedRead,
) -> LoadResult {
    let bytes = match read {
        crate::peer_file::BoundedRead::Loaded(bytes) => bytes,
        crate::peer_file::BoundedRead::Missing => {
            return LoadResult::Missing;
        }
        crate::peer_file::BoundedRead::TooLarge => {
            return LoadResult::Corrupt(DecodeError::TooLarge);
        }
    };
    match decode(network, &bytes) {
        Ok(entries) => {
            assert!(entries.len() <= ENTRIES_MAX);
            LoadResult::Loaded(entries)
        }
        Err(error) => LoadResult::Corrupt(error),
    }
}

#[cfg(any(test, fuzzing))]
fn encode(network: crate::chainparams::Network, entries: &[SavedEntry]) -> (Vec<u8>, SaveReport) {
    encode_within(network, entries, FILE_BYTES_MAX)
}

fn encode_within(
    network: crate::chainparams::Network,
    entries: &[SavedEntry],
    len_max: usize,
) -> (Vec<u8>, SaveReport) {
    assert!(len_max >= FILE_BYTES_MIN, "{len_max}");
    assert!(len_max <= FILE_BYTES_MAX, "{len_max}");
    let mut exact_len = FILE_BYTES_MIN;
    let mut count = 0;
    for entry in entries {
        let tx_len = entry.transaction.size_with_witness();
        assert!(tx_len <= TX_BYTES_MAX, "{tx_len}");
        let next_len = exact_len + ENTRY_HEADER_BYTES + tx_len;
        if next_len > len_max {
            break;
        }
        exact_len = next_len;
        count += 1;
    }
    assert!(exact_len <= len_max, "{exact_len}");

    let out = crate::peer_file::encode(FILE_MAGIC, network, exact_len, |out| {
        encode_len(count, out);
        for entry in &entries[..count] {
            entry.time.encode(out);
            let flags = if entry.unbroadcast {
                FLAG_UNBROADCAST
            } else {
                0
            };
            flags.encode(out);
            encode_len(entry.transaction.size_with_witness(), out);
            entry.transaction.encode(out);
        }
    });
    assert_eq!(out.len(), exact_len);
    let total = u64::try_from(entries.len()).expect("entry count fits in u64");
    let saved = u64::try_from(count).expect("saved count fits in u64");
    let omitted = total
        .checked_sub(saved)
        .expect("saved count does not exceed total entries");
    let bytes = u64::try_from(out.len()).expect("encoded length fits in u64");
    let min_bytes = u64::try_from(FILE_BYTES_MIN).expect("minimum length fits in u64");
    let max_bytes = u64::try_from(len_max).expect("maximum length fits in u64");
    assert_eq!(saved + omitted, total);
    assert!(bytes >= min_bytes, "{bytes}");
    assert!(bytes <= max_bytes, "{bytes}");
    if let Some(first_omitted) = entries.get(count) {
        assert!(
            exact_len + ENTRY_HEADER_BYTES + first_omitted.transaction.size_with_witness()
                > len_max
        );
    } else {
        assert_eq!(omitted, 0);
    }
    (
        out,
        SaveReport {
            saved,
            omitted,
            bytes,
        },
    )
}

fn encode_len(len: usize, out: &mut Vec<u8>) {
    assert!(len <= FILE_BYTES_MAX, "{len}");
    u32::try_from(len).unwrap_or(u32::MAX).encode(out);
}

crate::peer_file::impl_envelope_error_mapper!(DecodeError);

fn take<T: crate::serialize::Decode>(cursor: &mut &[u8]) -> Result<T, DecodeError> {
    T::decode(cursor).map_err(|_| DecodeError::TooShort)
}

fn decode(
    network: crate::chainparams::Network,
    bytes: &[u8],
) -> Result<Vec<SavedEntry>, DecodeError> {
    let mut cursor =
        crate::peer_file::decode(bytes, FILE_MAGIC, network, FILE_BYTES_MIN, FILE_BYTES_MAX)
            .map_err(map_envelope_error)?;
    let count = take::<u32>(&mut cursor)? as usize;
    if count > cursor.len() / ENTRY_HEADER_BYTES {
        return Err(DecodeError::TooShort);
    }
    assert!(count <= ENTRIES_MAX);

    let mut entries = Vec::with_capacity(count);
    for _ in 0..count {
        let time = take(&mut cursor)?;
        let flags: u8 = take(&mut cursor)?;
        if flags & !FLAGS_KNOWN_MASK != 0 {
            return Err(DecodeError::InvalidFlags(flags));
        }
        let tx_len_u32: u32 = take(&mut cursor)?;
        let tx_len = tx_len_u32 as usize;
        if tx_len > TX_BYTES_MAX {
            return Err(DecodeError::TransactionTooLarge(tx_len_u32));
        }
        let Some((mut tx_bytes, rest)) = cursor.split_at_checked(tx_len) else {
            return Err(DecodeError::TooShort);
        };
        cursor = rest;
        let transaction =
            <crate::transaction::Transaction as crate::serialize::Decode>::decode(&mut tx_bytes)
                .map_err(|_| DecodeError::InvalidTransaction)?;
        if !tx_bytes.is_empty() {
            return Err(DecodeError::TrailingTransactionBytes);
        }
        entries.push(SavedEntry {
            transaction,
            time,
            unbroadcast: flags & FLAG_UNBROADCAST != 0,
        });
    }
    if !cursor.is_empty() {
        return Err(DecodeError::TrailingBytes);
    }
    assert_eq!(entries.len(), count);
    Ok(entries)
}

#[cfg(any(test, fuzzing))]
pub(crate) mod fuzz {
    const NETWORK: crate::chainparams::Network = crate::chainparams::Network::Regtest;

    pub fn mempool_persist(data: &[u8]) -> Option<usize> {
        check(data);
        let len =
            crate::peer_file::ENVELOPE_HEADER_LEN + data.len() + crate::peer_file::CHECKSUM_LEN;
        check(&crate::peer_file::encode(
            super::FILE_MAGIC,
            NETWORK,
            len,
            |out| out.extend_from_slice(data),
        ))
    }

    fn check(file: &[u8]) -> Option<usize> {
        let entries = super::decode(NETWORK, file).ok()?;
        let (encoded, report) = super::encode(NETWORK, &entries);
        assert_eq!(encoded, file);
        assert_eq!(
            report.saved,
            u64::try_from(entries.len()).expect("entry count fits in u64")
        );
        assert_eq!(report.omitted, 0);
        assert_eq!(
            report.bytes,
            u64::try_from(file.len()).expect("file length fits in u64")
        );
        Some(entries.len())
    }
}

#[cfg(test)]
mod tests {
    fn sign(mut body: Vec<u8>) -> Vec<u8> {
        let checksum = bitcoin_hashes::sha256d::Hash::hash(&body);
        body.extend_from_slice(checksum.as_byte_array());
        body
    }

    fn header(network: crate::chainparams::Network, count: u32) -> Vec<u8> {
        let mut body = Vec::new();
        body.extend_from_slice(&super::FILE_MAGIC);
        body.extend_from_slice(&network.magic());
        body.extend_from_slice(&count.to_le_bytes());
        body
    }

    fn temp_dir(tag: &str) -> std::path::PathBuf {
        let path = std::env::temp_dir().join(format!(
            "elo-mempool-persist-{tag}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&path).unwrap();
        path
    }

    fn legacy_tx(prev_byte: u8, value: u64) -> crate::transaction::Transaction {
        let mut prev = [0_u8; 32];
        prev[0] = prev_byte;
        let prev_hex: String = prev.iter().map(|b| format!("{b:02x}")).collect();
        let val_hex: String = value
            .to_le_bytes()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        crate::fixtures::transaction(&format!(
            "0200000001{prev_hex}0000000000ffffffff01{val_hex}015100000000"
        ))
    }

    fn witness_tx(
        prev_txid: bitcoin_hashes::sha256d::Hash,
        value: u64,
    ) -> crate::transaction::Transaction {
        let prev_hex: String = prev_txid
            .as_byte_array()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        let val_hex: String = value
            .to_le_bytes()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        crate::fixtures::transaction(&format!(
            "02000000000101{prev_hex}0000000000ffffffff01{val_hex}015101015100000000"
        ))
    }

    #[test]
    fn encode_and_decode_round_trip_preserves_order_timestamps_and_unbroadcast() {
        let net = crate::chainparams::Network::Regtest;
        let (empty, empty_report) = super::encode(net, &[]);
        assert_eq!(empty.len(), super::FILE_BYTES_MIN);
        assert_eq!(
            empty_report,
            super::SaveReport {
                saved: 0,
                omitted: 0,
                bytes: super::FILE_BYTES_MIN as u64,
            }
        );
        assert_eq!(super::decode(net, &empty), Ok(Vec::new()));

        let parent = legacy_tx(1, 50_000);
        let child = witness_tx(parent.txid(), 49_000);
        let entries = vec![
            super::SavedEntry {
                transaction: parent,
                time: 1_700_000_123,
                unbroadcast: true,
            },
            super::SavedEntry {
                transaction: child,
                time: 1_700_000_456,
                unbroadcast: false,
            },
        ];

        let (encoded, report) = super::encode(net, &entries);
        assert_eq!(
            report,
            super::SaveReport {
                saved: 2,
                omitted: 0,
                bytes: encoded.len() as u64,
            }
        );
        let decoded = super::decode(net, &encoded).unwrap();
        assert_eq!(decoded, entries);
        assert_eq!(decoded[0].time, 1_700_000_123);
        assert!(decoded[0].unbroadcast);
        assert_eq!(decoded[1].time, 1_700_000_456);
        assert!(!decoded[1].unbroadcast);
        assert_eq!(
            decoded[1].transaction.inputs()[0].previous_output.txid,
            decoded[0].transaction.txid()
        );

        let len = encoded.len();
        assert_eq!(super::encode_within(net, &entries, len), (encoded, report));
        let (first_only, truncated_report) = super::encode_within(net, &entries, len - 1);
        assert_eq!(super::decode(net, &first_only).unwrap(), entries[..1]);
        assert_eq!(
            truncated_report,
            super::SaveReport {
                saved: 1,
                omitted: 1,
                bytes: first_only.len() as u64,
            }
        );
        let (none, none_report) = super::encode_within(net, &entries, super::FILE_BYTES_MIN);
        assert_eq!(super::decode(net, &none).unwrap(), Vec::new());
        assert_eq!(
            none_report,
            super::SaveReport {
                saved: 0,
                omitted: 2,
                bytes: super::FILE_BYTES_MIN as u64,
            }
        );
    }

    #[test]
    fn decode_rejects_every_corruption_case() {
        let net = crate::chainparams::Network::Mainnet;
        assert_eq!(
            super::decode(net, &[0_u8; super::FILE_BYTES_MIN - 1]),
            Err(super::DecodeError::TooShort)
        );

        let tx = legacy_tx(7, 10_000);
        let mut raw_tx = Vec::new();
        crate::serialize::Encode::encode(&tx, &mut raw_tx);
        let (valid, _) = super::encode(
            net,
            &[super::SavedEntry {
                transaction: tx,
                time: 42,
                unbroadcast: true,
            }],
        );

        let mut bad_checksum = valid.clone();
        let last = bad_checksum.len() - 1;
        bad_checksum[last] ^= 0xff;
        assert_eq!(
            super::decode(net, &bad_checksum),
            Err(super::DecodeError::ChecksumMismatch)
        );

        let mut bad_magic = header(net, 0);
        bad_magic[..8].copy_from_slice(b"BADMAGIC");
        assert_eq!(
            super::decode(net, &sign(bad_magic)),
            Err(super::DecodeError::BadMagic)
        );

        assert_eq!(
            super::decode(crate::chainparams::Network::Testnet4, &valid),
            Err(super::DecodeError::WrongNetwork)
        );

        let custom = crate::fixtures::mutinynet();
        let signet = crate::chainparams::Network::Signet;
        let (signet_bytes, _) = super::encode(signet, &[]);
        assert_eq!(
            super::decode(custom, &signet_bytes),
            Err(super::DecodeError::WrongNetwork)
        );

        assert_eq!(
            super::decode(net, &sign(header(net, 1))),
            Err(super::DecodeError::TooShort)
        );
        assert_eq!(
            super::decode(net, &sign(header(net, u32::MAX))),
            Err(super::DecodeError::TooShort)
        );

        let mut bad_flags = header(net, 1);
        bad_flags.extend_from_slice(&100_u64.to_le_bytes());
        bad_flags.push(0x02);
        bad_flags.extend_from_slice(&(raw_tx.len() as u32).to_le_bytes());
        bad_flags.extend_from_slice(&raw_tx);
        assert_eq!(
            super::decode(net, &sign(bad_flags)),
            Err(super::DecodeError::InvalidFlags(0x02))
        );

        let mut tx_too_large = header(net, 1);
        tx_too_large.extend_from_slice(&100_u64.to_le_bytes());
        tx_too_large.push(0);
        let over = (super::TX_BYTES_MAX + 1) as u32;
        tx_too_large.extend_from_slice(&over.to_le_bytes());
        assert_eq!(
            super::decode(net, &sign(tx_too_large)),
            Err(super::DecodeError::TransactionTooLarge(over))
        );

        let mut truncated_tx = header(net, 1);
        truncated_tx.extend_from_slice(&100_u64.to_le_bytes());
        truncated_tx.push(0);
        truncated_tx.extend_from_slice(&(raw_tx.len() as u32).to_le_bytes());
        truncated_tx.extend_from_slice(&raw_tx[..raw_tx.len() - 1]);
        assert_eq!(
            super::decode(net, &sign(truncated_tx)),
            Err(super::DecodeError::TooShort)
        );

        let mut invalid_tx = header(net, 1);
        invalid_tx.extend_from_slice(&100_u64.to_le_bytes());
        invalid_tx.push(0);
        invalid_tx.extend_from_slice(&3_u32.to_le_bytes());
        invalid_tx.extend_from_slice(&[0xff, 0xff, 0xff]);
        assert_eq!(
            super::decode(net, &sign(invalid_tx)),
            Err(super::DecodeError::InvalidTransaction)
        );

        let mut trailing_tx = header(net, 1);
        trailing_tx.extend_from_slice(&100_u64.to_le_bytes());
        trailing_tx.push(0);
        trailing_tx.extend_from_slice(&((raw_tx.len() + 1) as u32).to_le_bytes());
        trailing_tx.extend_from_slice(&raw_tx);
        trailing_tx.push(0xaa);
        assert_eq!(
            super::decode(net, &sign(trailing_tx)),
            Err(super::DecodeError::TrailingTransactionBytes)
        );

        let mut trailing = header(net, 0);
        trailing.push(0xaa);
        assert_eq!(
            super::decode(net, &sign(trailing)),
            Err(super::DecodeError::TrailingBytes)
        );
    }

    #[test]
    fn fuzz_seeds_reach_each_outcome_past_the_checksum() {
        let directory = concat!(env!("CARGO_MANIFEST_DIR"), "/fuzz/corpus/mempool_persist");
        let counts: std::collections::BTreeSet<Option<usize>> = std::fs::read_dir(directory)
            .unwrap()
            .map(|seed| std::fs::read(seed.unwrap().path()).unwrap())
            .map(|data| super::fuzz::mempool_persist(&data))
            .collect();
        for expected in [None, Some(0), Some(1), Some(2)] {
            assert!(counts.contains(&expected), "{expected:?}: {counts:?}");
        }
    }

    #[test]
    fn save_and_load_handle_missing_valid_corrupt_and_directory_errors() {
        let dir = temp_dir("io");
        let net = crate::chainparams::Network::Regtest;
        let path = dir.join(super::FILENAME);

        assert_eq!(super::load(&dir, net).unwrap(), super::LoadResult::Missing);

        let entries = vec![
            super::SavedEntry {
                transaction: legacy_tx(3, 25_000),
                time: 1_700_000_000,
                unbroadcast: true,
            },
            super::SavedEntry {
                transaction: legacy_tx(4, 24_000),
                time: 1_700_000_010,
                unbroadcast: false,
            },
        ];
        let full_report = super::save(&dir, net, &entries).unwrap();
        let metadata = std::fs::metadata(&path).unwrap();
        let mode = std::os::unix::fs::PermissionsExt::mode(&metadata.permissions());
        assert_eq!(mode & 0o777, 0o600);
        assert!(!dir.join(super::FILENAME_TMP).exists());
        assert_eq!(
            full_report,
            super::SaveReport {
                saved: 2,
                omitted: 0,
                bytes: metadata.len(),
            }
        );
        assert_eq!(
            super::load(&dir, net).unwrap(),
            super::LoadResult::Loaded(entries.clone())
        );
        assert!(path.exists());

        let truncated_report =
            super::save_within(&dir, net, &entries, metadata.len() as usize - 1).unwrap();
        assert_eq!(truncated_report.saved, 1);
        assert_eq!(truncated_report.omitted, 1);
        assert_eq!(
            truncated_report.bytes,
            std::fs::metadata(&path).unwrap().len()
        );
        assert_eq!(
            super::load(&dir, net).unwrap(),
            super::LoadResult::Loaded(entries[..1].to_vec())
        );

        assert_eq!(
            super::load(&dir, crate::chainparams::Network::Mainnet).unwrap(),
            super::LoadResult::Corrupt(super::DecodeError::WrongNetwork)
        );

        std::fs::write(&path, b"truncated").unwrap();
        assert_eq!(
            super::load(&dir, net).unwrap(),
            super::LoadResult::Corrupt(super::DecodeError::TooShort)
        );

        let mut raw_tx = Vec::new();
        crate::serialize::Encode::encode(&entries[0].transaction, &mut raw_tx);

        let mut bad_magic = header(net, 0);
        bad_magic[..8].copy_from_slice(b"BADMAGIC");
        std::fs::write(&path, sign(bad_magic)).unwrap();
        assert_eq!(
            super::load(&dir, net).unwrap(),
            super::LoadResult::Corrupt(super::DecodeError::BadMagic)
        );

        let mut bad_checksum = super::encode(net, &entries[..1]).0;
        let last = bad_checksum.len() - 1;
        bad_checksum[last] ^= 0xff;
        std::fs::write(&path, bad_checksum).unwrap();
        assert_eq!(
            super::load(&dir, net).unwrap(),
            super::LoadResult::Corrupt(super::DecodeError::ChecksumMismatch)
        );

        let mut bad_flags = header(net, 1);
        bad_flags.extend_from_slice(&100_u64.to_le_bytes());
        bad_flags.push(0x02);
        bad_flags.extend_from_slice(&(raw_tx.len() as u32).to_le_bytes());
        bad_flags.extend_from_slice(&raw_tx);
        std::fs::write(&path, sign(bad_flags)).unwrap();
        assert_eq!(
            super::load(&dir, net).unwrap(),
            super::LoadResult::Corrupt(super::DecodeError::InvalidFlags(0x02))
        );

        let mut tx_too_large = header(net, 1);
        tx_too_large.extend_from_slice(&100_u64.to_le_bytes());
        tx_too_large.push(0);
        let over = (super::TX_BYTES_MAX + 1) as u32;
        tx_too_large.extend_from_slice(&over.to_le_bytes());
        std::fs::write(&path, sign(tx_too_large)).unwrap();
        assert_eq!(
            super::load(&dir, net).unwrap(),
            super::LoadResult::Corrupt(super::DecodeError::TransactionTooLarge(over))
        );

        let mut invalid_tx = header(net, 1);
        invalid_tx.extend_from_slice(&100_u64.to_le_bytes());
        invalid_tx.push(0);
        invalid_tx.extend_from_slice(&3_u32.to_le_bytes());
        invalid_tx.extend_from_slice(&[0xff, 0xff, 0xff]);
        std::fs::write(&path, sign(invalid_tx)).unwrap();
        assert_eq!(
            super::load(&dir, net).unwrap(),
            super::LoadResult::Corrupt(super::DecodeError::InvalidTransaction)
        );

        let mut trailing_tx = header(net, 1);
        trailing_tx.extend_from_slice(&100_u64.to_le_bytes());
        trailing_tx.push(0);
        trailing_tx.extend_from_slice(&((raw_tx.len() + 1) as u32).to_le_bytes());
        trailing_tx.extend_from_slice(&raw_tx);
        trailing_tx.push(0xaa);
        std::fs::write(&path, sign(trailing_tx)).unwrap();
        assert_eq!(
            super::load(&dir, net).unwrap(),
            super::LoadResult::Corrupt(super::DecodeError::TrailingTransactionBytes)
        );

        let mut trailing = header(net, 0);
        trailing.push(0xaa);
        std::fs::write(&path, sign(trailing)).unwrap();
        assert_eq!(
            super::load(&dir, net).unwrap(),
            super::LoadResult::Corrupt(super::DecodeError::TrailingBytes)
        );

        let oversized = std::fs::File::create(&path).unwrap();
        oversized.set_len(super::FILE_BYTES_MAX as u64 + 1).unwrap();
        drop(oversized);
        assert_eq!(
            super::load(&dir, net).unwrap(),
            super::LoadResult::Corrupt(super::DecodeError::TooLarge)
        );

        std::fs::remove_file(&path).unwrap();
        std::fs::create_dir(&path).unwrap();
        assert!(super::load(&dir, net).is_err());
        std::fs::remove_dir(&path).unwrap();

        std::fs::remove_dir_all(&dir).unwrap();
        assert!(super::save(&dir, net, &entries).is_err());
    }

    #[test]
    fn decode_error_reasons_are_stable_and_distinct() {
        let cases = [
            (super::DecodeError::TooShort, "too_short"),
            (super::DecodeError::TooLarge, "too_large"),
            (super::DecodeError::BadMagic, "bad_magic"),
            (super::DecodeError::WrongNetwork, "wrong_network"),
            (super::DecodeError::ChecksumMismatch, "checksum_mismatch"),
            (super::DecodeError::InvalidFlags(0x02), "invalid_flags"),
            (
                super::DecodeError::TransactionTooLarge(1),
                "transaction_too_large",
            ),
            (
                super::DecodeError::InvalidTransaction,
                "invalid_transaction",
            ),
            (
                super::DecodeError::TrailingTransactionBytes,
                "trailing_transaction_bytes",
            ),
            (super::DecodeError::TrailingBytes, "trailing_bytes"),
        ];
        let mut seen = std::collections::BTreeSet::new();
        for (error, expected) in cases {
            let reason = error.reason();
            assert_eq!(reason, expected);
            assert!(seen.insert(reason), "duplicate reason: {reason}");
        }
        assert_eq!(seen.len(), 10);
    }

    #[test]
    fn load_path_reads_explicit_file_and_reports_missing_or_corrupt() {
        let dir = temp_dir("load_path");
        let net = crate::chainparams::Network::Regtest;
        let explicit = dir.join("custom_mempool.dat");

        assert_eq!(
            super::load_path(&explicit, net).unwrap(),
            super::LoadResult::Missing
        );

        let entries = vec![super::SavedEntry {
            transaction: legacy_tx(1, 50_000),
            time: 1_700_000_000,
            unbroadcast: true,
        }];
        let (encoded, _) = super::encode(net, &entries);
        std::fs::write(&explicit, &encoded).unwrap();
        assert_eq!(
            super::load_path(&explicit, net).unwrap(),
            super::LoadResult::Loaded(entries.clone())
        );

        assert_eq!(
            super::load_path(&explicit, crate::chainparams::Network::Mainnet).unwrap(),
            super::LoadResult::Corrupt(super::DecodeError::WrongNetwork)
        );

        std::fs::write(&explicit, b"not-a-mempool").unwrap();
        assert_eq!(
            super::load_path(&explicit, net).unwrap(),
            super::LoadResult::Corrupt(super::DecodeError::TooShort)
        );

        let symlink = dir.join("link_mempool.dat");
        std::os::unix::fs::symlink(&explicit, &symlink).unwrap();
        assert!(super::load_path(&symlink, net).is_err());

        let fifo = dir.join("pipe_mempool.dat");
        let status = std::process::Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .unwrap();
        assert!(status.success());
        let fifo_error = super::load_path(&fifo, net).unwrap_err();
        assert_eq!(fifo_error.kind(), std::io::ErrorKind::InvalidInput);

        std::fs::remove_dir_all(&dir).unwrap();
    }
}
