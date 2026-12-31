use bitcoin_hashes::HashEngine;

const MESSAGE_MAGIC: &[u8] = b"\x18Bitcoin Signed Message:\n";
const WIF_VERSION_MAINNET: u8 = 0x80;
const WIF_VERSION_TEST: u8 = 0xef;
const WIF_UNCOMPRESSED_LEN: usize = 33;
const WIF_COMPRESSED_LEN: usize = 34;
const WIF_COMPRESSED_FLAG: u8 = 0x01;
const COMPACT_SIGNATURE_LEN: usize = 65;
const COMPACT_HEADER_MIN: u8 = 27;
const COMPACT_HEADER_COMPRESSED: u8 = 4;
const COMPACT_HEADER_MAX: u8 = 34;

const _: () = assert!(MESSAGE_MAGIC[0] as usize == MESSAGE_MAGIC.len() - 1);
const _: () = assert!(WIF_UNCOMPRESSED_LEN == 1 + 32);
const _: () = assert!(WIF_COMPRESSED_LEN == 1 + 32 + 1);
const _: () = assert!(COMPACT_SIGNATURE_LEN == 1 + 64);

pub(super) const VERIFY_MESSAGE_ARGS: [super::HelpArg; 3] = [
    super::HelpArg {
        name: "address",
        aliases: &[],
        arg_type: "string",
        requirement: super::Requirement::Required,
        description: "The bitcoin address to use for the signature.",
    },
    super::HelpArg {
        name: "signature",
        aliases: &[],
        arg_type: "string",
        requirement: super::Requirement::Required,
        description: "The signature provided by the signer in base 64 encoding.",
    },
    super::HelpArg {
        name: "message",
        aliases: &[],
        arg_type: "string",
        requirement: super::Requirement::Required,
        description: "The message that was signed.",
    },
];

pub(super) const SIGN_MESSAGE_WITH_PRIVKEY_ARGS: [super::HelpArg; 2] = [
    super::HelpArg {
        name: "privkey",
        aliases: &[],
        arg_type: "string",
        requirement: super::Requirement::Required,
        description: "The private key to sign the message with.",
    },
    super::HelpArg {
        name: "message",
        aliases: &[],
        arg_type: "string",
        requirement: super::Requirement::Required,
        description: "The message to create a signature of.",
    },
];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct DecodedWifKey {
    pub(super) secret_key: secp256k1::SecretKey,
    pub(super) compressed: bool,
}

fn wif_version(network: crate::chainparams::Network) -> u8 {
    match network {
        crate::chainparams::Network::Mainnet => WIF_VERSION_MAINNET,
        crate::chainparams::Network::Testnet4
        | crate::chainparams::Network::Signet
        | crate::chainparams::Network::Regtest
        | crate::chainparams::Network::CustomSignet(_) => WIF_VERSION_TEST,
    }
}

pub(super) fn decode_wif(
    wif: &str,
    network: crate::chainparams::Network,
) -> Result<DecodedWifKey, super::RpcError> {
    let invalid = || super::RpcError::new(super::RPC_INVALID_ADDRESS_OR_KEY, "Invalid private key");
    let payload =
        crate::address::decode_base58check(wif, WIF_COMPRESSED_LEN).ok_or_else(invalid)?;
    let expected_version = wif_version(network);
    let (&version, rest) = payload.split_first().ok_or_else(invalid)?;
    if version != expected_version {
        return Err(invalid());
    }
    let (key_slice, compressed) = match payload.len() {
        WIF_UNCOMPRESSED_LEN => (rest, false),
        WIF_COMPRESSED_LEN => {
            let (&flag, key_bytes) = rest.split_last().ok_or_else(invalid)?;
            if flag != WIF_COMPRESSED_FLAG {
                return Err(invalid());
            }
            (key_bytes, true)
        }
        _ => return Err(invalid()),
    };
    let key_bytes: [u8; 32] = key_slice.try_into().map_err(|_| invalid())?;
    let secret_key = secp256k1::SecretKey::from_secret_bytes(key_bytes).map_err(|_| invalid())?;
    Ok(DecodedWifKey {
        secret_key,
        compressed,
    })
}

fn message_hash(message: &str) -> [u8; 32] {
    let mut engine = bitcoin_hashes::sha256d::Hash::engine();
    engine.input(MESSAGE_MAGIC);
    engine.input(crate::serialize::encode_compact_size(message.len()).as_slice());
    engine.input(message.as_bytes());
    bitcoin_hashes::sha256d::Hash::from_engine(engine).to_byte_array()
}

fn verify_compact_signature(
    expected_hash: [u8; 20],
    signature_bytes: &[u8],
    message: &str,
) -> bool {
    let Ok(sig_array) = <[u8; COMPACT_SIGNATURE_LEN]>::try_from(signature_bytes) else {
        return false;
    };
    let header = sig_array[0].wrapping_sub(COMPACT_HEADER_MIN);
    let compressed = header & COMPACT_HEADER_COMPRESSED != 0;
    let rec_id = secp256k1::ecdsa::RecoveryId::from_u8_masked(header);
    let Ok(signature) =
        secp256k1::ecdsa::RecoverableSignature::from_compact(&sig_array[1..], rec_id)
    else {
        return false;
    };
    let digest = message_hash(message);
    let msg = secp256k1::Message::from_digest(digest);
    let Ok(pubkey) = signature.recover(msg) else {
        return false;
    };
    let actual_hash = if compressed {
        bitcoin_hashes::hash160::Hash::hash(&pubkey.serialize()).to_byte_array()
    } else {
        bitcoin_hashes::hash160::Hash::hash(&pubkey.serialize_uncompressed()).to_byte_array()
    };
    actual_hash == expected_hash
}

fn sign_compact_message(key: DecodedWifKey, message: &str) -> [u8; COMPACT_SIGNATURE_LEN] {
    let digest = message_hash(message);
    let msg = secp256k1::Message::from_digest(digest);
    let sig = secp256k1::ecdsa::RecoverableSignature::sign_ecdsa_recoverable(msg, &key.secret_key);
    let (rec_id, compact) = sig.serialize_compact();
    let rec_id_byte = match rec_id {
        secp256k1::ecdsa::RecoveryId::Zero => 0_u8,
        secp256k1::ecdsa::RecoveryId::One => 1_u8,
        secp256k1::ecdsa::RecoveryId::Two => 2_u8,
        secp256k1::ecdsa::RecoveryId::Three => 3_u8,
    };
    let header = COMPACT_HEADER_MIN
        + rec_id_byte
        + if key.compressed {
            COMPACT_HEADER_COMPRESSED
        } else {
            0
        };
    assert!((COMPACT_HEADER_MIN..=COMPACT_HEADER_MAX).contains(&header));
    let mut out = [0_u8; COMPACT_SIGNATURE_LEN];
    out[0] = header;
    out[1..].copy_from_slice(&compact);
    out
}

impl super::Server {
    pub(super) fn verify_message(
        &self,
        params: super::Params,
    ) -> Result<crate::json::Value, super::RpcError> {
        let [address_val, signature_val, message_val] =
            super::take_params(params, &VERIFY_MESSAGE_ARGS)?;
        let address = super::require_str_param(address_val.as_ref(), "address")?;
        let signature = super::require_str_param(signature_val.as_ref(), "signature")?;
        let message = super::require_str_param(message_val.as_ref(), "message")?;
        let decoded = crate::address::decode(address, self.chain.network()).map_err(|_| {
            super::RpcError::new(super::RPC_INVALID_ADDRESS_OR_KEY, "Invalid address")
        })?;
        let crate::address::AddressPayload::PubKeyHash(expected_hash) = decoded.payload() else {
            return Err(super::RpcError::new(
                super::RPC_TYPE_ERROR,
                "Address does not refer to key",
            ));
        };
        let signature_bytes = super::decode_base64(signature).ok_or_else(|| {
            super::RpcError::new(super::RPC_TYPE_ERROR, "Malformed base64 encoding")
        })?;
        Ok(crate::json::Value::Bool(verify_compact_signature(
            *expected_hash,
            &signature_bytes,
            message,
        )))
    }

    pub(super) fn sign_message_with_privkey(
        &self,
        params: super::Params,
    ) -> Result<crate::json::Value, super::RpcError> {
        let [privkey_val, message_val] =
            super::take_params(params, &SIGN_MESSAGE_WITH_PRIVKEY_ARGS)?;
        let privkey = super::require_str_param(privkey_val.as_ref(), "privkey")?;
        let message = super::require_str_param(message_val.as_ref(), "message")?;
        let decoded = decode_wif(privkey, self.chain.network())?;
        let signature = sign_compact_message(decoded, message);
        Ok(crate::json::Value::String(super::encode_base64(&signature)))
    }
}

#[cfg(test)]
mod tests {
    use super::{decode_wif, sign_compact_message, verify_compact_signature};
    use crate::chainparams::Network;

    const REGTEST_WIF_COMPRESSED: &str = "cMahea7zqjxrtgAbB7LSGbcQUr1uX1ojuat9jZodMN87JcbXMTcA";
    const REGTEST_WIF_UNCOMPRESSED: &str = "91avARGdfge8E4tZfYLoxeJ5sGBdNJQH4kvjJoQFacbgwmaKkrx";
    const MAINNET_WIF_COMPRESSED: &str = "KwDiBf89QgGbjEhKnhXJuH7LrciVrZi3qYjgd9M7rFU73sVHnoWn";

    #[test]
    fn decode_wif_accepts_compressed_and_uncompressed_and_rejects_wrong_network() {
        let compressed = decode_wif(REGTEST_WIF_COMPRESSED, Network::Regtest).unwrap();
        assert!(compressed.compressed);
        let uncompressed = decode_wif(REGTEST_WIF_UNCOMPRESSED, Network::Regtest).unwrap();
        assert!(!uncompressed.compressed);
        assert_eq!(compressed.secret_key, uncompressed.secret_key);

        let mainnet = decode_wif(MAINNET_WIF_COMPRESSED, Network::Mainnet).unwrap();
        assert!(mainnet.compressed);
        assert_eq!(mainnet.secret_key, compressed.secret_key);

        let wrong_net = decode_wif(MAINNET_WIF_COMPRESSED, Network::Regtest).unwrap_err();
        assert_eq!(wrong_net.code, super::super::RPC_INVALID_ADDRESS_OR_KEY);

        let wrong_net_main = decode_wif(REGTEST_WIF_COMPRESSED, Network::Mainnet).unwrap_err();
        assert_eq!(
            wrong_net_main.code,
            super::super::RPC_INVALID_ADDRESS_OR_KEY
        );

        let bad_wif = decode_wif("not-a-valid-wif", Network::Regtest).unwrap_err();
        assert_eq!(bad_wif.code, super::super::RPC_INVALID_ADDRESS_OR_KEY);
    }

    #[test]
    fn a_compact_signature_keeps_the_recovery_id() {
        let key = decode_wif(REGTEST_WIF_COMPRESSED, Network::Regtest).unwrap();
        let pubkey = secp256k1::PublicKey::from_secret_key(&key.secret_key);
        let pubkey_hash = bitcoin_hashes::hash160::Hash::hash(&pubkey.serialize()).to_byte_array();
        let headers: std::collections::BTreeSet<u8> = (0..16)
            .map(|index| {
                let message = format!("message {index}");
                let signature = sign_compact_message(key, &message);
                assert!(verify_compact_signature(pubkey_hash, &signature, &message));
                signature[0]
            })
            .collect();
        assert!(headers.is_superset(&std::collections::BTreeSet::from([31, 32])));
    }

    #[test]
    fn sign_and_verify_compact_message_round_trips() {
        for (wif, expected_compressed) in [
            (REGTEST_WIF_COMPRESSED, true),
            (REGTEST_WIF_UNCOMPRESSED, false),
        ] {
            let key = decode_wif(wif, Network::Regtest).unwrap();
            assert_eq!(key.compressed, expected_compressed);
            let pubkey = secp256k1::PublicKey::from_secret_key(&key.secret_key);
            let pubkey_hash = if key.compressed {
                bitcoin_hashes::hash160::Hash::hash(&pubkey.serialize()).to_byte_array()
            } else {
                bitcoin_hashes::hash160::Hash::hash(&pubkey.serialize_uncompressed())
                    .to_byte_array()
            };
            let sig = sign_compact_message(key, "hello bitcoin");
            assert!(verify_compact_signature(pubkey_hash, &sig, "hello bitcoin"));
            assert!(!verify_compact_signature(
                pubkey_hash,
                &sig,
                "wrong message"
            ));
            assert!(!verify_compact_signature([0_u8; 20], &sig, "hello bitcoin"));
            let mut other_header = sig;
            other_header[0] += 8;
            assert!(verify_compact_signature(
                pubkey_hash,
                &other_header,
                "hello bitcoin"
            ));
            other_header[0] = sig[0] ^ 4;
            assert!(!verify_compact_signature(
                pubkey_hash,
                &other_header,
                "hello bitcoin"
            ));
            assert!(!verify_compact_signature(
                pubkey_hash,
                &sig[..64],
                "hello bitcoin"
            ));
        }
    }
}
