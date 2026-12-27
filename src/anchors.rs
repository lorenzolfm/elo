const ANCHORS_MAX: usize = 2;

const _: () = assert!(ANCHORS_MAX <= u8::MAX as usize);

const FILENAME: &str = "anchors.dat";
const FILENAME_TMP: &str = "anchors.dat.tmp";

const FILE_MAGIC: [u8; crate::peer_file::MAGIC_LEN] = *b"ELOANCH2";
const HEADER_LEN: usize = crate::peer_file::ENVELOPE_HEADER_LEN + 1;
const FILE_BYTES_MIN: usize = 45;
const FILE_BYTES_MAX: usize = 115;
const READ_BYTES_MAX: u64 = 116;

const _: () = assert!(FILE_BYTES_MIN == HEADER_LEN + crate::peer_file::CHECKSUM_LEN);
const _: () = assert!(
    FILE_BYTES_MAX
        == HEADER_LEN
            + ANCHORS_MAX * (crate::net::NetAddr::ENCODED_TORV3_LEN + size_of::<u16>())
            + crate::peer_file::CHECKSUM_LEN
);
const _: () = assert!(READ_BYTES_MAX == FILE_BYTES_MAX as u64 + 1);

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
    TooMany(u8),
    InvalidKind(u8),
    InvalidAddress,
    DuplicateAddress,
    TrailingBytes,
}

pub fn save(
    dir: &std::path::Path,
    network: crate::chainparams::Network,
    anchors: &[crate::net::NetSocketAddr],
) -> Result<(), std::io::Error> {
    let encoded = encode(network, anchors);
    crate::peer_file::write_private(dir, FILENAME, FILENAME_TMP, &encoded)
}

#[cfg(test)]
pub(crate) fn load(
    dir: &std::path::Path,
    network: crate::chainparams::Network,
) -> std::io::Result<Vec<crate::net::PeerAddress>> {
    let (anchors, removal) = prepare(dir, network)?;
    removal.commit_with_outcome()?;
    Ok(anchors)
}

#[derive(Default)]
#[must_use]
pub struct PendingRemoval(Removal);

#[derive(Default)]
enum Removal {
    #[default]
    Missing,
    Loaded(std::path::PathBuf),
    Corrupt(std::path::PathBuf),
}

impl PendingRemoval {
    pub fn commit_with_outcome(self) -> std::io::Result<LoadOutcome> {
        let (path, outcome) = match self.0 {
            Removal::Missing => return Ok(LoadOutcome::Missing),
            Removal::Loaded(path) => (path, LoadOutcome::Loaded),
            Removal::Corrupt(path) => (path, LoadOutcome::Corrupt),
        };
        std::fs::remove_file(path)?;
        Ok(outcome)
    }
}

pub fn prepare(
    dir: &std::path::Path,
    network: crate::chainparams::Network,
) -> std::io::Result<(Vec<crate::net::PeerAddress>, PendingRemoval)> {
    let path = dir.join(FILENAME);
    let bytes = match read(&path) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Default::default()),
        Err(error) => return Err(error),
    };
    Ok(match decode(network, &bytes) {
        Ok(anchors) => (anchors, PendingRemoval(Removal::Loaded(path))),
        Err(_) => (Vec::new(), PendingRemoval(Removal::Corrupt(path))),
    })
}

fn read(path: &std::path::Path) -> Result<Vec<u8>, std::io::Error> {
    let file = std::fs::File::open(path)?;
    let mut bytes = Vec::with_capacity(FILE_BYTES_MAX + 1);
    std::io::Read::read_to_end(&mut std::io::Read::take(file, READ_BYTES_MAX), &mut bytes)?;
    assert!(bytes.len() <= FILE_BYTES_MAX + 1, "{}", bytes.len());
    Ok(bytes)
}

#[cfg(any(test, fuzzing))]
pub(crate) fn round_trip(
    network: crate::chainparams::Network,
    anchors: &[crate::net::NetSocketAddr],
) -> Vec<crate::net::NetSocketAddr> {
    let encoded = encode(network, anchors);
    let recovered: Vec<_> = decode(network, &encoded)
        .expect("saved anchors decode")
        .into_iter()
        .map(crate::net::PeerAddress::net_socket_addr)
        .collect();
    assert_eq!(recovered, anchors);
    recovered
}

fn encode(network: crate::chainparams::Network, anchors: &[crate::net::NetSocketAddr]) -> Vec<u8> {
    let mut unique: Vec<crate::net::NetSocketAddr> = Vec::with_capacity(ANCHORS_MAX);
    for &address in anchors {
        if unique.len() == ANCHORS_MAX {
            break;
        }
        let canonical = address.to_canonical();
        if crate::net::PeerAddress::from_net_socket(canonical).is_some()
            && !unique.contains(&canonical)
        {
            unique.push(canonical);
        }
    }

    assert!(unique.len() <= ANCHORS_MAX, "{}", unique.len());

    let out = crate::peer_file::encode(FILE_MAGIC, network, FILE_BYTES_MAX, |out| {
        out.push(u8::try_from(unique.len()).unwrap_or(u8::MAX));
        for address in unique {
            address.addr().encode_tagged(out);
            out.extend_from_slice(&address.port().to_be_bytes());
        }
    });
    assert!(out.len() >= FILE_BYTES_MIN, "{}", out.len());
    assert!(out.len() <= FILE_BYTES_MAX, "{}", out.len());
    out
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

fn map_addr_error(error: crate::net::TaggedDecodeError) -> DecodeError {
    match error {
        crate::net::TaggedDecodeError::TooShort => DecodeError::TooShort,
        crate::net::TaggedDecodeError::InvalidKind(kind) => DecodeError::InvalidKind(kind),
    }
}

fn decode(
    network: crate::chainparams::Network,
    bytes: &[u8],
) -> Result<Vec<crate::net::PeerAddress>, DecodeError> {
    let payload =
        crate::peer_file::decode(bytes, FILE_MAGIC, network, FILE_BYTES_MIN, FILE_BYTES_MAX)
            .map_err(map_envelope_error)?;
    let Some((&count, mut cursor)) = payload.split_first() else {
        return Err(DecodeError::TooShort);
    };
    if usize::from(count) > ANCHORS_MAX {
        return Err(DecodeError::TooMany(count));
    }

    let mut anchors: Vec<crate::net::PeerAddress> = Vec::with_capacity(usize::from(count));
    for _ in 0..count {
        let addr = crate::net::NetAddr::decode_tagged(&mut cursor).map_err(map_addr_error)?;
        let Some((port, rest)) = cursor.split_first_chunk::<2>() else {
            return Err(DecodeError::TooShort);
        };
        cursor = rest;
        let address = crate::net::NetSocketAddr::new(addr, u16::from_be_bytes(*port));
        let Some(anchor) = crate::net::PeerAddress::from_net_socket(address) else {
            return Err(DecodeError::InvalidAddress);
        };
        if anchors.contains(&anchor) {
            return Err(DecodeError::DuplicateAddress);
        }
        anchors.push(anchor);
    }
    if !cursor.is_empty() {
        return Err(DecodeError::TrailingBytes);
    }
    assert_eq!(anchors.len(), usize::from(count));
    Ok(anchors)
}

#[cfg(test)]
mod tests {
    fn v4(last: u8, port: u16) -> crate::net::NetSocketAddr {
        crate::net::NetSocketAddr::from(std::net::SocketAddr::new(
            std::net::IpAddr::V4(std::net::Ipv4Addr::new(198, 51, 100, last)),
            port,
        ))
    }

    fn v6(last: u16, port: u16) -> crate::net::NetSocketAddr {
        crate::net::NetSocketAddr::from(std::net::SocketAddr::new(
            std::net::IpAddr::V6(std::net::Ipv6Addr::new(
                0x2606, 0x4700, 0x4700, 0, 0, 0, 0, last,
            )),
            port,
        ))
    }

    fn tor(tag: u8, port: u16) -> crate::net::NetSocketAddr {
        let mut key = [tag; crate::net::TORV3_PUBKEY_LEN];
        key[0] = tag.max(1);
        crate::net::NetSocketAddr::tor_v3(key, port)
    }

    fn peers(addresses: &[crate::net::NetSocketAddr]) -> Vec<crate::net::PeerAddress> {
        addresses
            .iter()
            .map(|&address| crate::net::PeerAddress::from_net_socket(address).unwrap())
            .collect()
    }

    fn sign(mut body: Vec<u8>) -> Vec<u8> {
        let checksum = bitcoin_hashes::sha256d::Hash::hash(&body);
        body.extend_from_slice(checksum.as_byte_array());
        body
    }

    fn header(network: crate::chainparams::Network, count: u8) -> Vec<u8> {
        let mut body = Vec::new();
        body.extend_from_slice(&super::FILE_MAGIC);
        body.extend_from_slice(&network.magic());
        body.push(count);
        body
    }

    fn temp_dir(tag: &str) -> std::path::PathBuf {
        let path = std::env::temp_dir().join(format!(
            "elo-anchors-{tag}-{}-{}",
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
    fn encode_keeps_the_first_two_distinct_dialable_addresses() {
        let net = crate::chainparams::Network::Mainnet;
        let empty = super::encode(net, &[]);
        assert_eq!(empty.len(), super::FILE_BYTES_MIN);
        assert_eq!(super::decode(net, &empty), Ok(Vec::new()));

        let a1 = v4(1, 8333);
        let a1_mapped = crate::net::NetSocketAddr::from(std::net::SocketAddr::new(
            std::net::IpAddr::V6(std::net::Ipv4Addr::new(198, 51, 100, 1).to_ipv6_mapped()),
            8333,
        ));
        let a2 = v6(0x1111, 8333);
        let a3 = v4(3, 8333);
        let port_zero = v4(4, 0);
        let unspecified = crate::net::NetSocketAddr::from(std::net::SocketAddr::new(
            std::net::IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED),
            8333,
        ));

        let encoded = super::encode(net, &[port_zero, unspecified, a1, a1_mapped, a2, a3]);
        assert_eq!(super::decode(net, &encoded), Ok(peers(&[a1, a2])));

        let one = super::encode(net, &[a1_mapped]);
        assert_eq!(super::decode(net, &one), Ok(peers(&[a1])));

        let max_len = super::encode(net, &[tor(1, 8333), tor(2, 8333)]);
        assert_eq!(max_len.len(), super::FILE_BYTES_MAX);
        assert_eq!(
            super::decode(net, &max_len),
            Ok(peers(&[tor(1, 8333), tor(2, 8333)]))
        );
    }

    #[test]
    fn decode_rejects_every_corruption_case() {
        let net = crate::chainparams::Network::Mainnet;
        assert_eq!(
            super::decode(net, &[0_u8; super::FILE_BYTES_MIN - 1]),
            Err(super::DecodeError::TooShort)
        );
        assert_eq!(
            super::decode(net, &[0_u8; super::FILE_BYTES_MAX + 1]),
            Err(super::DecodeError::TooLarge)
        );

        let valid = super::encode(net, &[v4(1, 8333)]);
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

        assert_eq!(
            super::decode(net, &sign(header(net, 3))),
            Err(super::DecodeError::TooMany(3))
        );

        assert_eq!(
            super::decode(net, &sign(header(net, 1))),
            Err(super::DecodeError::TooShort)
        );

        let mut bad_kind = header(net, 1);
        bad_kind.push(99);
        assert_eq!(
            super::decode(net, &sign(bad_kind)),
            Err(super::DecodeError::InvalidKind(99))
        );

        let mut short_v4 = header(net, 1);
        short_v4.push(crate::net::NetAddr::KIND_IPV4);
        short_v4.extend_from_slice(&[1, 2, 3]);
        assert_eq!(
            super::decode(net, &sign(short_v4)),
            Err(super::DecodeError::TooShort)
        );

        let mut short_v6 = header(net, 1);
        short_v6.push(crate::net::NetAddr::KIND_IPV6);
        short_v6.extend_from_slice(&[1; 15]);
        assert_eq!(
            super::decode(net, &sign(short_v6)),
            Err(super::DecodeError::TooShort)
        );

        let mut short_tor = header(net, 1);
        short_tor.push(crate::net::NetAddr::KIND_TORV3);
        short_tor.extend_from_slice(&[1; crate::net::TORV3_PUBKEY_LEN - 1]);
        assert_eq!(
            super::decode(net, &sign(short_tor)),
            Err(super::DecodeError::TooShort)
        );

        let mut short_port = header(net, 1);
        short_port.push(crate::net::NetAddr::KIND_IPV4);
        short_port.extend_from_slice(&[1, 2, 3, 4, 80]);
        assert_eq!(
            super::decode(net, &sign(short_port)),
            Err(super::DecodeError::TooShort)
        );

        let mut port_zero = header(net, 1);
        port_zero.push(crate::net::NetAddr::KIND_IPV4);
        port_zero.extend_from_slice(&[1, 2, 3, 4]);
        port_zero.extend_from_slice(&0_u16.to_be_bytes());
        assert_eq!(
            super::decode(net, &sign(port_zero)),
            Err(super::DecodeError::InvalidAddress)
        );

        let mut unspecified_v6 = header(net, 1);
        unspecified_v6.push(crate::net::NetAddr::KIND_IPV6);
        unspecified_v6.extend_from_slice(&[0; 16]);
        unspecified_v6.extend_from_slice(&8333_u16.to_be_bytes());
        assert_eq!(
            super::decode(net, &sign(unspecified_v6)),
            Err(super::DecodeError::InvalidAddress)
        );

        let mut duplicate = header(net, 2);
        for _ in 0..2 {
            duplicate.push(crate::net::NetAddr::KIND_IPV4);
            duplicate.extend_from_slice(&[1, 2, 3, 4]);
            duplicate.extend_from_slice(&8333_u16.to_be_bytes());
        }
        assert_eq!(
            super::decode(net, &sign(duplicate)),
            Err(super::DecodeError::DuplicateAddress)
        );

        let mut trailing = header(net, 0);
        trailing.push(0xaa);
        assert_eq!(
            super::decode(net, &sign(trailing)),
            Err(super::DecodeError::TrailingBytes)
        );
    }

    #[test]
    fn load_reads_a_saved_file_once_and_treats_a_bad_file_as_empty() {
        fn load(
            dir: &std::path::Path,
            network: crate::chainparams::Network,
        ) -> (Vec<crate::net::PeerAddress>, super::LoadOutcome) {
            let (anchors, removal) = super::prepare(dir, network).unwrap();
            let outcome = removal.commit_with_outcome().unwrap();
            (anchors, outcome)
        }

        let dir = temp_dir("load");
        let net = crate::chainparams::Network::Regtest;
        let path = dir.join(super::FILENAME);
        assert_eq!(load(&dir, net), (Vec::new(), super::LoadOutcome::Missing));

        let anchors = [v4(10, 18444), v6(2, 18444)];
        super::save(&dir, net, &anchors).unwrap();
        assert!(path.exists());
        assert!(!dir.join(super::FILENAME_TMP).exists());
        assert_eq!(
            load(&dir, net),
            (peers(&anchors), super::LoadOutcome::Loaded)
        );
        assert!(!path.exists());
        assert_eq!(load(&dir, net), (Vec::new(), super::LoadOutcome::Missing));

        super::save(&dir, net, &anchors).unwrap();
        assert_eq!(
            load(&dir, crate::chainparams::Network::Testnet4),
            (Vec::new(), super::LoadOutcome::Corrupt)
        );
        assert!(!path.exists());

        std::fs::write(&path, b"corrupt").unwrap();
        assert_eq!(load(&dir, net), (Vec::new(), super::LoadOutcome::Corrupt));
        assert!(!path.exists());

        let mut oversized = super::encode(net, &anchors);
        oversized.resize(1 << 20, 0);
        std::fs::write(&path, &oversized).unwrap();
        assert_eq!(load(&dir, net), (Vec::new(), super::LoadOutcome::Corrupt));
        assert!(!path.exists());

        super::save(&dir, net, &[]).unwrap();
        assert_eq!(load(&dir, net), (Vec::new(), super::LoadOutcome::Loaded));

        super::save(&dir, net, &anchors).unwrap();
        assert_eq!(super::load(&dir, net).unwrap(), peers(&anchors));
        assert!(!path.exists());

        std::fs::write(&path, b"corrupt").unwrap();
        let (empty, removal) = super::prepare(&dir, net).unwrap();
        assert!(empty.is_empty());
        assert!(path.exists());
        std::fs::remove_file(&path).unwrap();
        assert_eq!(
            removal.commit_with_outcome().unwrap_err().kind(),
            std::io::ErrorKind::NotFound
        );

        std::fs::create_dir(&path).unwrap();
        assert!(super::load(&dir, net).is_err());
        assert!(path.is_dir());
        std::fs::remove_dir(&path).unwrap();

        std::fs::remove_dir_all(&dir).unwrap();
        assert!(super::save(&dir, net, &anchors).is_err());
    }

    #[test]
    fn tor_v3_anchors_save_load_and_old_magic_falls_back_to_empty() {
        let dir = temp_dir("torv3");
        let net = crate::chainparams::Network::Mainnet;
        let path = dir.join(super::FILENAME);

        let onion_a = tor(0x11, 8333);
        let onion_b = tor(0x22, 9333);
        let zero_onion = crate::net::NetSocketAddr::tor_v3([0; crate::net::TORV3_PUBKEY_LEN], 8333);
        super::save(&dir, net, &[zero_onion, onion_a, onion_b]).unwrap();
        let loaded = super::load(&dir, net).unwrap();
        assert_eq!(loaded, peers(&[onion_a, onion_b]));
        assert!(!path.exists());

        let mut old_magic_body = Vec::new();
        old_magic_body.extend_from_slice(b"ELOANCH1");
        old_magic_body.extend_from_slice(&net.magic());
        old_magic_body.push(0);
        let old_file = sign(old_magic_body);
        assert_eq!(
            super::decode(net, &old_file),
            Err(super::DecodeError::BadMagic)
        );
        std::fs::write(&path, &old_file).unwrap();
        assert_eq!(super::load(&dir, net).unwrap(), Vec::new());
        assert!(!path.exists());

        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_custom_signet_does_not_read_the_anchors_of_signet() {
        let custom = crate::fixtures::mutinynet();
        let signet = crate::chainparams::Network::Signet;
        let addresses = [v4(1, 38333)];
        let written = super::encode(custom, &addresses);
        assert_eq!(written[8..12], [0xa5, 0xdf, 0x2d, 0xcb]);
        assert_eq!(super::decode(custom, &written), Ok(peers(&addresses)));
        assert!(super::decode(signet, &written).is_err());
        assert!(super::decode(custom, &super::encode(signet, &addresses)).is_err());
    }

    #[test]
    fn save_writes_owner_only_permissions_even_over_preexisting_temp_file() {
        use std::os::unix::fs::PermissionsExt;

        let dir = temp_dir("permissions");
        let net = crate::chainparams::Network::Regtest;
        let path = dir.join(super::FILENAME);
        let tmp_path = dir.join(super::FILENAME_TMP);
        let anchors = [v4(10, 18444), v6(2, 18444)];

        super::save(&dir, net, &anchors).unwrap();
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        assert!(!tmp_path.exists());
        assert_eq!(super::load(&dir, net).unwrap(), peers(&anchors));

        std::fs::write(&tmp_path, b"stale").unwrap();
        std::fs::set_permissions(&tmp_path, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert_eq!(
            std::fs::metadata(&tmp_path).unwrap().permissions().mode() & 0o777,
            0o644
        );

        super::save(&dir, net, &anchors).unwrap();
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        assert!(!tmp_path.exists());
        assert_eq!(super::load(&dir, net).unwrap(), peers(&anchors));

        std::fs::remove_dir_all(&dir).unwrap();
    }
}
