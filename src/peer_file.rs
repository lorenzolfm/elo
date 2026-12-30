pub(crate) const MAGIC_LEN: usize = 8;
const NETWORK_MAGIC_LEN: usize = 4;
pub(crate) const ENVELOPE_HEADER_LEN: usize = MAGIC_LEN + NETWORK_MAGIC_LEN;
pub(crate) const CHECKSUM_LEN: usize = 32;

const O_NONBLOCK: i32 = 0o4000;

#[cfg(any(target_arch = "x86_64", target_arch = "x86", target_arch = "riscv64"))]
const O_NOFOLLOW: i32 = 0o400000;

#[cfg(any(target_arch = "aarch64", target_arch = "arm"))]
const O_NOFOLLOW: i32 = 0o100000;

const _: () = assert!(ENVELOPE_HEADER_LEN == 12);
const _: () = assert!(CHECKSUM_LEN == 32);
const _: () = assert!(O_NONBLOCK != 0);
const _: () = assert!(O_NOFOLLOW != 0);
const _: () = assert!((O_NONBLOCK & O_NOFOLLOW) == 0);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum DecodeError {
    TooShort,
    TooLarge,
    ChecksumMismatch,
    BadMagic,
    WrongNetwork,
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum BoundedRead {
    Missing,
    TooLarge,
    Loaded(Vec<u8>),
}

pub(crate) fn encode(
    magic: [u8; MAGIC_LEN],
    network: crate::chainparams::Network,
    len_max: usize,
    write_payload: impl FnOnce(&mut Vec<u8>),
) -> Vec<u8> {
    assert!(len_max >= ENVELOPE_HEADER_LEN + CHECKSUM_LEN);
    let mut out = Vec::with_capacity(len_max);
    out.extend_from_slice(&magic);
    out.extend_from_slice(&network.magic());
    write_payload(&mut out);
    assert_eq!(out[..MAGIC_LEN], magic);
    assert_eq!(out[MAGIC_LEN..ENVELOPE_HEADER_LEN], network.magic());
    let checksum = bitcoin_hashes::sha256d::Hash::hash(&out);
    out.extend_from_slice(checksum.as_byte_array());
    assert!(out.len() <= len_max, "{}", out.len());
    out
}

pub(crate) fn decode(
    bytes: &[u8],
    magic: [u8; MAGIC_LEN],
    network: crate::chainparams::Network,
    len_min: usize,
    len_max: usize,
) -> Result<&[u8], DecodeError> {
    assert!(len_min >= ENVELOPE_HEADER_LEN + CHECKSUM_LEN);
    assert!(len_min <= len_max);
    if bytes.len() < len_min {
        return Err(DecodeError::TooShort);
    }
    if bytes.len() > len_max {
        return Err(DecodeError::TooLarge);
    }
    let Some((body, stored_checksum)) = bytes.split_last_chunk::<CHECKSUM_LEN>() else {
        return Err(DecodeError::TooShort);
    };
    let computed = bitcoin_hashes::sha256d::Hash::hash(body);
    if computed.as_byte_array() != stored_checksum {
        return Err(DecodeError::ChecksumMismatch);
    }
    let Some((&header, payload)) = body.split_first_chunk::<ENVELOPE_HEADER_LEN>() else {
        return Err(DecodeError::TooShort);
    };
    if header[..MAGIC_LEN] != magic {
        return Err(DecodeError::BadMagic);
    }
    if header[MAGIC_LEN..] != network.magic() {
        return Err(DecodeError::WrongNetwork);
    }
    Ok(payload)
}

pub(crate) fn write_private(
    dir: &std::path::Path,
    filename: &str,
    filename_tmp: &str,
    encoded: &[u8],
) -> std::io::Result<()> {
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
    assert_ne!(filename, filename_tmp);
    let tmp_path = dir.join(filename_tmp);
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(&tmp_path)?;
    file.set_permissions(std::fs::Permissions::from_mode(0o600))?;
    std::io::Write::write_all(&mut file, encoded)?;
    file.sync_all()?;
    drop(file);
    std::fs::rename(&tmp_path, dir.join(filename))?;
    std::fs::File::open(dir)?.sync_all()
}

pub(crate) fn read_bounded(
    path: &std::path::Path,
    file_bytes_max: usize,
) -> std::io::Result<BoundedRead> {
    assert!(!path.as_os_str().is_empty());
    assert!(
        file_bytes_max >= ENVELOPE_HEADER_LEN + CHECKSUM_LEN,
        "{file_bytes_max}"
    );
    let file = match std::fs::File::open(path) {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Ok(BoundedRead::Missing);
        }
        Err(error) => return Err(error),
    };
    read_bounded_file(file, file_bytes_max)
}

pub(crate) fn read_bounded_regular(
    path: &std::path::Path,
    file_bytes_max: usize,
) -> std::io::Result<BoundedRead> {
    use std::os::unix::fs::OpenOptionsExt;

    assert!(!path.as_os_str().is_empty());
    assert!(
        file_bytes_max >= ENVELOPE_HEADER_LEN + CHECKSUM_LEN,
        "{file_bytes_max}"
    );
    let file = match std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(O_NONBLOCK | O_NOFOLLOW)
        .open(path)
    {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Ok(BoundedRead::Missing);
        }
        Err(error) => return Err(error),
    };
    let metadata = file.metadata()?;
    if !metadata.file_type().is_file() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "path must be a regular file",
        ));
    }
    read_bounded_file(file, file_bytes_max)
}

fn read_bounded_file(file: std::fs::File, file_bytes_max: usize) -> std::io::Result<BoundedRead> {
    assert!(
        file_bytes_max >= ENVELOPE_HEADER_LEN + CHECKSUM_LEN,
        "{file_bytes_max}"
    );
    let read_bytes_max = file_bytes_max
        .checked_add(1)
        .expect("file_bytes_max + 1 fits in usize");
    let read_bytes_max_u64 = u64::try_from(read_bytes_max).expect("file_bytes_max + 1 fits in u64");
    let mut bytes = Vec::new();
    std::io::Read::read_to_end(
        &mut std::io::Read::take(file, read_bytes_max_u64),
        &mut bytes,
    )?;
    assert!(bytes.len() <= read_bytes_max, "{}", bytes.len());
    if bytes.len() > file_bytes_max {
        return Ok(BoundedRead::TooLarge);
    }
    assert!(bytes.len() <= file_bytes_max, "{}", bytes.len());
    Ok(BoundedRead::Loaded(bytes))
}

macro_rules! impl_envelope_error_mapper {
    ($error:ident) => {
        fn map_envelope_error(error: crate::peer_file::DecodeError) -> $error {
            match error {
                crate::peer_file::DecodeError::TooShort => $error::TooShort,
                crate::peer_file::DecodeError::TooLarge => $error::TooLarge,
                crate::peer_file::DecodeError::ChecksumMismatch => $error::ChecksumMismatch,
                crate::peer_file::DecodeError::BadMagic => $error::BadMagic,
                crate::peer_file::DecodeError::WrongNetwork => $error::WrongNetwork,
            }
        }
    };
}

macro_rules! impl_addr_error_mapper {
    ($error:ident) => {
        fn map_addr_error(error: crate::net::TaggedDecodeError) -> $error {
            match error {
                crate::net::TaggedDecodeError::TooShort => $error::TooShort,
                crate::net::TaggedDecodeError::InvalidKind(kind) => $error::InvalidKind(kind),
            }
        }
    };
}

pub(crate) use impl_addr_error_mapper;
pub(crate) use impl_envelope_error_mapper;

#[cfg(test)]
mod tests {
    const TEST_MAGIC: [u8; super::MAGIC_LEN] = *b"ELOTEST1";
    const LEN_MIN: usize = super::ENVELOPE_HEADER_LEN + super::CHECKSUM_LEN;
    const LEN_MAX: usize = LEN_MIN + 16;

    fn temp_dir(tag: &str) -> std::path::PathBuf {
        let path = std::env::temp_dir().join(format!(
            "elo-peer-file-{tag}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&path).unwrap();
        path
    }

    #[test]
    fn read_bounded_handles_missing_short_exact_oversized_and_directory_paths() {
        let dir = temp_dir("read-bounded");
        let missing = dir.join("missing.dat");
        assert_eq!(
            super::read_bounded(&missing, LEN_MIN).unwrap(),
            super::BoundedRead::Missing
        );

        let empty = dir.join("empty.dat");
        std::fs::write(&empty, b"").unwrap();
        assert_eq!(
            super::read_bounded(&empty, LEN_MIN).unwrap(),
            super::BoundedRead::Loaded(Vec::new())
        );

        let exact = dir.join("exact.dat");
        let exact_bytes = vec![0xab; LEN_MIN];
        std::fs::write(&exact, &exact_bytes).unwrap();
        assert_eq!(
            super::read_bounded(&exact, LEN_MIN).unwrap(),
            super::BoundedRead::Loaded(exact_bytes.clone())
        );
        assert_eq!(
            super::read_bounded(&exact, LEN_MAX).unwrap(),
            super::BoundedRead::Loaded(exact_bytes)
        );

        let one_over = dir.join("one-over.dat");
        std::fs::write(&one_over, vec![0xcd; LEN_MIN + 1]).unwrap();
        assert_eq!(
            super::read_bounded(&one_over, LEN_MIN).unwrap(),
            super::BoundedRead::TooLarge
        );

        let oversized = dir.join("oversized.dat");
        std::fs::write(&oversized, vec![0xef; LEN_MAX + 64]).unwrap();
        assert_eq!(
            super::read_bounded(&oversized, LEN_MAX).unwrap(),
            super::BoundedRead::TooLarge
        );

        let subdir = dir.join("subdir");
        std::fs::create_dir(&subdir).unwrap();
        assert!(super::read_bounded(&subdir, LEN_MIN).is_err());

        let not_a_dir = exact.join("child");
        assert!(super::read_bounded(&not_a_dir, LEN_MIN).is_err());

        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    #[should_panic(expected = "43")]
    fn read_bounded_rejects_limit_below_minimum_envelope_size() {
        let _ = super::read_bounded(std::path::Path::new("unused.dat"), LEN_MIN - 1);
    }

    #[test]
    fn encode_and_decode_round_trip_exact_wire_bytes() {
        let net = crate::chainparams::Network::Mainnet;
        let payload = b"hello";
        let encoded = super::encode(TEST_MAGIC, net, LEN_MIN + payload.len(), |out| {
            out.extend_from_slice(payload);
        });

        let mut expected = Vec::new();
        expected.extend_from_slice(&TEST_MAGIC);
        expected.extend_from_slice(&net.magic());
        expected.extend_from_slice(payload);
        let checksum = bitcoin_hashes::sha256d::Hash::hash(&expected);
        expected.extend_from_slice(checksum.as_byte_array());

        assert_eq!(encoded, expected);
        assert_eq!(
            super::decode(&encoded, TEST_MAGIC, net, LEN_MIN, LEN_MAX),
            Ok(payload.as_slice())
        );

        let empty = super::encode(TEST_MAGIC, net, LEN_MIN, |_| {});
        assert_eq!(empty.len(), LEN_MIN);
        assert_eq!(
            super::decode(&empty, TEST_MAGIC, net, LEN_MIN, LEN_MAX),
            Ok(&[][..])
        );
    }

    #[test]
    fn decode_rejects_every_corruption_variant_in_exact_precedence_order() {
        let net = crate::chainparams::Network::Mainnet;
        let other_net = crate::chainparams::Network::Testnet4;

        assert_eq!(
            super::decode(&[0_u8; LEN_MIN - 1], TEST_MAGIC, net, LEN_MIN, LEN_MAX),
            Err(super::DecodeError::TooShort)
        );
        assert_eq!(
            super::decode(&[0_u8; LEN_MAX + 1], TEST_MAGIC, net, LEN_MIN, LEN_MAX),
            Err(super::DecodeError::TooLarge)
        );

        let valid_other_net = super::encode(*b"BADMAGIC", other_net, LEN_MIN, |_| {});

        let mut bad_checksum = valid_other_net.clone();
        let last = bad_checksum.len() - 1;
        bad_checksum[last] ^= 0xff;
        assert_eq!(
            super::decode(&bad_checksum, TEST_MAGIC, net, LEN_MIN, LEN_MAX),
            Err(super::DecodeError::ChecksumMismatch)
        );

        assert_eq!(
            super::decode(&valid_other_net, TEST_MAGIC, net, LEN_MIN, LEN_MAX),
            Err(super::DecodeError::BadMagic)
        );

        let signet = crate::chainparams::Network::Signet;
        let custom_signet = crate::fixtures::mutinynet();
        for (written, read) in [
            (other_net, net),
            (signet, custom_signet),
            (custom_signet, signet),
        ] {
            let wrong_network = super::encode(TEST_MAGIC, written, LEN_MIN, |_| {});
            assert_eq!(
                super::decode(&wrong_network, TEST_MAGIC, read, LEN_MIN, LEN_MAX),
                Err(super::DecodeError::WrongNetwork)
            );
        }
    }
}
