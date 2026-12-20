pub(crate) const MAGIC_LEN: usize = 8;
const NETWORK_MAGIC_LEN: usize = 4;
pub(crate) const ENVELOPE_HEADER_LEN: usize = MAGIC_LEN + NETWORK_MAGIC_LEN;
pub(crate) const CHECKSUM_LEN: usize = 32;

const _: () = assert!(ENVELOPE_HEADER_LEN == 12);
const _: () = assert!(CHECKSUM_LEN == 32);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum DecodeError {
    TooShort,
    TooLarge,
    ChecksumMismatch,
    BadMagic,
    WrongNetwork,
}

pub(crate) fn encode(
    magic: [u8; MAGIC_LEN],
    network: crate::chainparams::Network,
    capacity: usize,
    write_payload: impl FnOnce(&mut Vec<u8>),
) -> Vec<u8> {
    let mut out = Vec::with_capacity(capacity.max(ENVELOPE_HEADER_LEN + CHECKSUM_LEN));
    out.extend_from_slice(&magic);
    out.extend_from_slice(&network.magic());
    write_payload(&mut out);
    let checksum = bitcoin_hashes::sha256d::Hash::hash(&out);
    out.extend_from_slice(checksum.as_byte_array());
    out
}

pub(crate) fn decode(
    bytes: &[u8],
    magic: [u8; MAGIC_LEN],
    network: crate::chainparams::Network,
    min_len: usize,
    max_len: usize,
) -> Result<&[u8], DecodeError> {
    assert!(min_len >= ENVELOPE_HEADER_LEN + CHECKSUM_LEN);
    assert!(min_len <= max_len);
    if bytes.len() < min_len {
        return Err(DecodeError::TooShort);
    }
    if bytes.len() > max_len {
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

#[cfg(test)]
mod tests {
    const TEST_MAGIC: [u8; super::MAGIC_LEN] = *b"ELOTEST1";
    const MIN_LEN: usize = super::ENVELOPE_HEADER_LEN + super::CHECKSUM_LEN;
    const MAX_LEN: usize = MIN_LEN + 16;

    #[test]
    fn encode_and_decode_round_trip_exact_wire_bytes() {
        let net = crate::chainparams::Network::Mainnet;
        let payload = b"hello";
        let encoded = super::encode(TEST_MAGIC, net, MIN_LEN + payload.len(), |out| {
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
            super::decode(&encoded, TEST_MAGIC, net, MIN_LEN, MAX_LEN),
            Ok(payload.as_slice())
        );

        let empty = super::encode(TEST_MAGIC, net, MIN_LEN, |_| {});
        assert_eq!(empty.len(), MIN_LEN);
        assert_eq!(
            super::decode(&empty, TEST_MAGIC, net, MIN_LEN, MAX_LEN),
            Ok(&[][..])
        );
    }

    #[test]
    fn decode_rejects_every_corruption_variant_in_exact_precedence_order() {
        let net = crate::chainparams::Network::Mainnet;
        let other_net = crate::chainparams::Network::Testnet4;

        assert_eq!(
            super::decode(&[0_u8; MIN_LEN - 1], TEST_MAGIC, net, MIN_LEN, MAX_LEN),
            Err(super::DecodeError::TooShort)
        );
        assert_eq!(
            super::decode(&[0_u8; MAX_LEN + 1], TEST_MAGIC, net, MIN_LEN, MAX_LEN),
            Err(super::DecodeError::TooLarge)
        );

        let valid_other_net = super::encode(*b"BADMAGIC", other_net, MIN_LEN, |_| {});

        let mut bad_checksum = valid_other_net.clone();
        let last = bad_checksum.len() - 1;
        bad_checksum[last] ^= 0xff;
        assert_eq!(
            super::decode(&bad_checksum, TEST_MAGIC, net, MIN_LEN, MAX_LEN),
            Err(super::DecodeError::ChecksumMismatch)
        );

        assert_eq!(
            super::decode(&valid_other_net, TEST_MAGIC, net, MIN_LEN, MAX_LEN),
            Err(super::DecodeError::BadMagic)
        );

        let wrong_network = super::encode(TEST_MAGIC, other_net, MIN_LEN, |_| {});
        assert_eq!(
            super::decode(&wrong_network, TEST_MAGIC, net, MIN_LEN, MAX_LEN),
            Err(super::DecodeError::WrongNetwork)
        );
    }
}
