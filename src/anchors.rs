pub(crate) const ANCHORS_MAX: usize = 2;

const _: () = assert!(ANCHORS_MAX == 2);

pub(crate) const ANCHORS_FILENAME: &str = "anchors.dat";

const FILE_MAGIC: [u8; 8] = *b"ELOANCH1";
const KIND_IPV4: u8 = 4;
const KIND_IPV6: u8 = 6;
const CHECKSUM_LEN: usize = 32;
const HEADER_LEN: usize = 13;
const FILE_BYTES_MIN: usize = 45;
const FILE_BYTES_MAX: usize = 83;

const _: () = assert!(FILE_BYTES_MIN == HEADER_LEN + CHECKSUM_LEN);
const _: () = assert!(FILE_BYTES_MAX == HEADER_LEN + ANCHORS_MAX * 19 + CHECKSUM_LEN);

#[cfg_attr(
    not(test),
    expect(dead_code, reason = "wired to daemon startup/shutdown in #194")
)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum AnchorDecodeError {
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

#[cfg_attr(
    not(test),
    expect(dead_code, reason = "wired to daemon startup/shutdown in #194")
)]
pub(crate) fn encode(
    network: crate::chainparams::Network,
    anchors: &[std::net::SocketAddr],
) -> Vec<u8> {
    let mut unique: Vec<std::net::SocketAddr> = Vec::with_capacity(ANCHORS_MAX);
    for &addr in anchors {
        if unique.len() == ANCHORS_MAX {
            break;
        }
        let ip = addr.ip().to_canonical();
        if addr.port() == 0 || ip.is_unspecified() {
            continue;
        }
        let canonical = std::net::SocketAddr::new(ip, addr.port());
        if !unique.contains(&canonical) {
            unique.push(canonical);
        }
    }

    let mut out = Vec::with_capacity(FILE_BYTES_MAX);
    out.extend_from_slice(&FILE_MAGIC);
    out.extend_from_slice(&network.magic());
    let count = u8::try_from(unique.len()).unwrap_or(0);
    out.push(count);
    for addr in unique {
        match addr.ip() {
            std::net::IpAddr::V4(v4) => {
                out.push(KIND_IPV4);
                out.extend_from_slice(&v4.octets());
            }
            std::net::IpAddr::V6(v6) => {
                out.push(KIND_IPV6);
                out.extend_from_slice(&v6.octets());
            }
        }
        out.extend_from_slice(&addr.port().to_be_bytes());
    }
    let checksum = bitcoin_hashes::sha256d::Hash::hash(&out);
    out.extend_from_slice(checksum.as_byte_array());
    out
}

#[cfg_attr(
    not(test),
    expect(dead_code, reason = "wired to daemon startup/shutdown in #194")
)]
pub(crate) fn decode(
    network: crate::chainparams::Network,
    bytes: &[u8],
) -> Result<Vec<std::net::SocketAddr>, AnchorDecodeError> {
    if bytes.len() < FILE_BYTES_MIN {
        return Err(AnchorDecodeError::TooShort);
    }
    if bytes.len() > FILE_BYTES_MAX {
        return Err(AnchorDecodeError::TooLarge);
    }
    let split = bytes.len() - CHECKSUM_LEN;
    let (body, stored_checksum) = bytes.split_at(split);
    let computed = bitcoin_hashes::sha256d::Hash::hash(body);
    if computed.as_byte_array() != stored_checksum {
        return Err(AnchorDecodeError::ChecksumMismatch);
    }
    if body[..8] != FILE_MAGIC {
        return Err(AnchorDecodeError::BadMagic);
    }
    if body[8..12] != network.magic() {
        return Err(AnchorDecodeError::WrongNetwork);
    }
    let count = body[12];
    if usize::from(count) > ANCHORS_MAX {
        return Err(AnchorDecodeError::TooMany(count));
    }

    let mut cursor = &body[HEADER_LEN..];
    let mut anchors: Vec<std::net::SocketAddr> = Vec::with_capacity(usize::from(count));
    for _ in 0..count {
        let Some((&kind, rest)) = cursor.split_first() else {
            return Err(AnchorDecodeError::TooShort);
        };
        cursor = rest;
        let ip = match kind {
            KIND_IPV4 => {
                let Some((octets, rest)) = cursor.split_first_chunk::<4>() else {
                    return Err(AnchorDecodeError::TooShort);
                };
                cursor = rest;
                std::net::IpAddr::V4(std::net::Ipv4Addr::from(*octets))
            }
            KIND_IPV6 => {
                let Some((octets, rest)) = cursor.split_first_chunk::<16>() else {
                    return Err(AnchorDecodeError::TooShort);
                };
                cursor = rest;
                std::net::IpAddr::V6(std::net::Ipv6Addr::from(*octets)).to_canonical()
            }
            other => return Err(AnchorDecodeError::InvalidKind(other)),
        };
        let Some((port_bytes, rest)) = cursor.split_first_chunk::<2>() else {
            return Err(AnchorDecodeError::TooShort);
        };
        cursor = rest;
        let port = u16::from_be_bytes(*port_bytes);
        if port == 0 || ip.is_unspecified() {
            return Err(AnchorDecodeError::InvalidAddress);
        }
        let addr = std::net::SocketAddr::new(ip, port);
        if anchors.contains(&addr) {
            return Err(AnchorDecodeError::DuplicateAddress);
        }
        anchors.push(addr);
    }
    if !cursor.is_empty() {
        return Err(AnchorDecodeError::TrailingBytes);
    }
    Ok(anchors)
}

#[cfg_attr(
    not(test),
    expect(dead_code, reason = "wired to daemon startup/shutdown in #194")
)]
pub(crate) fn save(
    dir: &std::path::Path,
    network: crate::chainparams::Network,
    anchors: &[std::net::SocketAddr],
) -> Result<(), std::io::Error> {
    let encoded = encode(network, anchors);
    let final_path = dir.join(ANCHORS_FILENAME);
    let tmp_path = dir.join("anchors.dat.tmp");
    let mut file = std::fs::File::create(&tmp_path)?;
    std::io::Write::write_all(&mut file, &encoded)?;
    file.sync_all()?;
    drop(file);
    std::fs::rename(&tmp_path, &final_path)?;
    Ok(())
}

#[cfg_attr(
    not(test),
    expect(dead_code, reason = "wired to daemon startup/shutdown in #194")
)]
pub(crate) fn load_and_remove(
    dir: &std::path::Path,
    network: crate::chainparams::Network,
) -> Vec<std::net::SocketAddr> {
    let path = dir.join(ANCHORS_FILENAME);
    let result = match std::fs::read(&path) {
        Ok(bytes) => decode(network, &bytes).unwrap_or_default(),
        Err(_) => Vec::new(),
    };
    let _ = std::fs::remove_file(&path);
    result
}

#[cfg_attr(
    not(test),
    expect(dead_code, reason = "wired to daemon startup/shutdown in #194")
)]
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct AnchorDialQueue {
    pending: std::collections::VecDeque<std::net::SocketAddr>,
}

impl AnchorDialQueue {
    #[cfg_attr(
        not(test),
        expect(dead_code, reason = "wired to daemon startup/shutdown in #194")
    )]
    pub(crate) fn new(anchors: Vec<std::net::SocketAddr>) -> Self {
        let mut pending = std::collections::VecDeque::with_capacity(ANCHORS_MAX);
        for addr in anchors.into_iter().take(ANCHORS_MAX) {
            pending.push_back(addr);
        }
        Self { pending }
    }

    #[cfg_attr(
        not(test),
        expect(dead_code, reason = "wired to daemon startup/shutdown in #194")
    )]
    pub(crate) fn pop_next(&mut self) -> Option<std::net::SocketAddr> {
        self.pending.pop_front()
    }

    #[cfg_attr(
        not(test),
        expect(dead_code, reason = "wired to daemon startup/shutdown in #194")
    )]
    pub(crate) fn len(&self) -> usize {
        self.pending.len()
    }

    #[cfg_attr(
        not(test),
        expect(dead_code, reason = "wired to daemon startup/shutdown in #194")
    )]
    pub(crate) fn is_empty(&self) -> bool {
        self.pending.is_empty()
    }
}

#[cfg(test)]
mod tests {
    fn v4(last: u8, port: u16) -> std::net::SocketAddr {
        std::net::SocketAddr::new(
            std::net::IpAddr::V4(std::net::Ipv4Addr::new(198, 51, 100, last)),
            port,
        )
    }

    fn v6(last: u16, port: u16) -> std::net::SocketAddr {
        std::net::SocketAddr::new(
            std::net::IpAddr::V6(std::net::Ipv6Addr::new(
                0x2606, 0x4700, 0x4700, 0, 0, 0, 0, last,
            )),
            port,
        )
    }

    fn sign(mut body: Vec<u8>) -> Vec<u8> {
        let checksum = bitcoin_hashes::sha256d::Hash::hash(&body);
        body.extend_from_slice(checksum.as_byte_array());
        body
    }

    fn temp_dir(tag: &str) -> std::path::PathBuf {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path =
            std::env::temp_dir().join(format!("elo-anchors-{tag}-{}-{nanos}", std::process::id()));
        std::fs::create_dir_all(&path).unwrap();
        path
    }

    #[test]
    fn encode_decode_roundtrip_dedup_and_cap() {
        let net = crate::chainparams::Network::Mainnet;
        let empty = super::encode(net, &[]);
        assert_eq!(super::decode(net, &empty), Ok(Vec::new()));

        let a1 = v4(1, 8333);
        let a1_mapped = std::net::SocketAddr::new(
            std::net::IpAddr::V6(std::net::Ipv4Addr::new(198, 51, 100, 1).to_ipv6_mapped()),
            8333,
        );
        let a2 = v6(0x1111, 8333);
        let a3 = v4(3, 8333);
        let bad_port = v4(4, 0);
        let unspec =
            std::net::SocketAddr::new(std::net::IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED), 8333);

        let encoded = super::encode(net, &[bad_port, unspec, a1, a1_mapped, a2, a3]);
        assert_eq!(super::decode(net, &encoded), Ok(vec![a1, a2]));
    }

    #[test]
    fn decode_rejects_every_corruption_case() {
        let net = crate::chainparams::Network::Mainnet;
        assert_eq!(
            super::decode(net, &[0_u8; super::HEADER_LEN + super::CHECKSUM_LEN - 1]),
            Err(super::AnchorDecodeError::TooShort)
        );
        assert_eq!(
            super::decode(net, &[0_u8; super::FILE_BYTES_MAX + 1]),
            Err(super::AnchorDecodeError::TooLarge)
        );

        let valid = super::encode(net, &[v4(1, 8333)]);
        let mut bad_crc = valid.clone();
        let last = bad_crc.len() - 1;
        bad_crc[last] ^= 0xff;
        assert_eq!(
            super::decode(net, &bad_crc),
            Err(super::AnchorDecodeError::ChecksumMismatch)
        );

        let mut bad_magic = Vec::new();
        bad_magic.extend_from_slice(b"BADMAGIC");
        bad_magic.extend_from_slice(&net.magic());
        bad_magic.push(0);
        assert_eq!(
            super::decode(net, &sign(bad_magic)),
            Err(super::AnchorDecodeError::BadMagic)
        );

        assert_eq!(
            super::decode(crate::chainparams::Network::Testnet4, &valid),
            Err(super::AnchorDecodeError::WrongNetwork)
        );

        let mut too_many = Vec::new();
        too_many.extend_from_slice(&super::FILE_MAGIC);
        too_many.extend_from_slice(&net.magic());
        too_many.push(3);
        assert_eq!(
            super::decode(net, &sign(too_many)),
            Err(super::AnchorDecodeError::TooMany(3))
        );

        let mut missing_kind = Vec::new();
        missing_kind.extend_from_slice(&super::FILE_MAGIC);
        missing_kind.extend_from_slice(&net.magic());
        missing_kind.push(1);
        assert_eq!(
            super::decode(net, &sign(missing_kind)),
            Err(super::AnchorDecodeError::TooShort)
        );

        let mut bad_kind = Vec::new();
        bad_kind.extend_from_slice(&super::FILE_MAGIC);
        bad_kind.extend_from_slice(&net.magic());
        bad_kind.push(1);
        bad_kind.push(99);
        assert_eq!(
            super::decode(net, &sign(bad_kind)),
            Err(super::AnchorDecodeError::InvalidKind(99))
        );

        let mut short_v4 = Vec::new();
        short_v4.extend_from_slice(&super::FILE_MAGIC);
        short_v4.extend_from_slice(&net.magic());
        short_v4.push(1);
        short_v4.push(super::KIND_IPV4);
        short_v4.extend_from_slice(&[1, 2, 3]);
        assert_eq!(
            super::decode(net, &sign(short_v4)),
            Err(super::AnchorDecodeError::TooShort)
        );

        let mut short_v6 = Vec::new();
        short_v6.extend_from_slice(&super::FILE_MAGIC);
        short_v6.extend_from_slice(&net.magic());
        short_v6.push(1);
        short_v6.push(super::KIND_IPV6);
        short_v6.extend_from_slice(&[1; 15]);
        assert_eq!(
            super::decode(net, &sign(short_v6)),
            Err(super::AnchorDecodeError::TooShort)
        );

        let mut short_port = Vec::new();
        short_port.extend_from_slice(&super::FILE_MAGIC);
        short_port.extend_from_slice(&net.magic());
        short_port.push(1);
        short_port.push(super::KIND_IPV4);
        short_port.extend_from_slice(&[1, 2, 3, 4, 80]);
        assert_eq!(
            super::decode(net, &sign(short_port)),
            Err(super::AnchorDecodeError::TooShort)
        );

        let mut zero_port = Vec::new();
        zero_port.extend_from_slice(&super::FILE_MAGIC);
        zero_port.extend_from_slice(&net.magic());
        zero_port.push(1);
        zero_port.push(super::KIND_IPV4);
        zero_port.extend_from_slice(&[1, 2, 3, 4]);
        zero_port.extend_from_slice(&0_u16.to_be_bytes());
        assert_eq!(
            super::decode(net, &sign(zero_port)),
            Err(super::AnchorDecodeError::InvalidAddress)
        );

        let mut unspec_v6 = Vec::new();
        unspec_v6.extend_from_slice(&super::FILE_MAGIC);
        unspec_v6.extend_from_slice(&net.magic());
        unspec_v6.push(1);
        unspec_v6.push(super::KIND_IPV6);
        unspec_v6.extend_from_slice(&[0; 16]);
        unspec_v6.extend_from_slice(&8333_u16.to_be_bytes());
        assert_eq!(
            super::decode(net, &sign(unspec_v6)),
            Err(super::AnchorDecodeError::InvalidAddress)
        );

        let mut dup = Vec::new();
        dup.extend_from_slice(&super::FILE_MAGIC);
        dup.extend_from_slice(&net.magic());
        dup.push(2);
        for _ in 0..2 {
            dup.push(super::KIND_IPV4);
            dup.extend_from_slice(&[1, 2, 3, 4]);
            dup.extend_from_slice(&8333_u16.to_be_bytes());
        }
        assert_eq!(
            super::decode(net, &sign(dup)),
            Err(super::AnchorDecodeError::DuplicateAddress)
        );

        let mut trailing = Vec::new();
        trailing.extend_from_slice(&super::FILE_MAGIC);
        trailing.extend_from_slice(&net.magic());
        trailing.push(0);
        trailing.push(0xaa);
        assert_eq!(
            super::decode(net, &sign(trailing)),
            Err(super::AnchorDecodeError::TrailingBytes)
        );

        let max_len = super::encode(net, &[v6(1, 8333), v6(2, 8333)]);
        assert_eq!(max_len.len(), super::FILE_BYTES_MAX);
        assert_eq!(
            super::decode(net, &max_len),
            Ok(vec![v6(1, 8333), v6(2, 8333)])
        );
    }

    #[test]
    fn save_load_and_remove_and_dial_queue() {
        let dir = temp_dir("roundtrip");
        let net = crate::chainparams::Network::Regtest;
        assert!(super::load_and_remove(&dir, net).is_empty());

        let anchors = vec![v4(10, 18444), v6(2, 18444)];
        super::save(&dir, net, &anchors).unwrap();
        assert!(dir.join(super::ANCHORS_FILENAME).exists());
        assert!(!dir.join("anchors.dat.tmp").exists());

        let loaded = super::load_and_remove(&dir, net);
        assert_eq!(loaded, anchors);
        assert!(!dir.join(super::ANCHORS_FILENAME).exists());
        assert!(super::load_and_remove(&dir, net).is_empty());

        std::fs::write(dir.join(super::ANCHORS_FILENAME), b"corrupt").unwrap();
        assert!(super::load_and_remove(&dir, net).is_empty());
        assert!(!dir.join(super::ANCHORS_FILENAME).exists());

        let mut queue = super::AnchorDialQueue::new(vec![v4(1, 8333), v4(2, 8333), v4(3, 8333)]);
        assert_eq!(queue.len(), 2);
        assert!(!queue.is_empty());
        assert_eq!(queue.pop_next(), Some(v4(1, 8333)));
        assert_eq!(queue.pop_next(), Some(v4(2, 8333)));
        assert_eq!(queue.pop_next(), None);
        assert!(queue.is_empty());

        let _ = std::fs::remove_dir_all(&dir);
    }
}
