#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Network {
    Mainnet,
    Testnet4,
    Signet,
    Regtest,
    CustomSignet(&'static SignetConfig),
}

pub(crate) const MAGIC_SIZE: usize = 4;

const MAGIC_SIGNET: [u8; MAGIC_SIZE] = [0x0a, 0x03, 0xcf, 0x40];

pub(crate) const SIGNET_CHALLENGE_DEFAULT: [u8; 71] = [
    0x51, 0x21, 0x03, 0xad, 0x5e, 0x0e, 0xda, 0xd1, 0x8c, 0xb1, 0xf0, 0xfc, 0x0d, 0x28, 0xa3, 0xd4,
    0xf1, 0xf3, 0xe4, 0x45, 0x64, 0x03, 0x37, 0x48, 0x9a, 0xbb, 0x10, 0x40, 0x4f, 0x2d, 0x1e, 0x08,
    0x6b, 0xe4, 0x30, 0x21, 0x03, 0x59, 0xef, 0x50, 0x21, 0x96, 0x4f, 0xe2, 0x2d, 0x6f, 0x8e, 0x05,
    0xb2, 0x46, 0x3c, 0x95, 0x40, 0xce, 0x96, 0x88, 0x3f, 0xe3, 0xb2, 0x78, 0x76, 0x0f, 0x04, 0x8f,
    0x51, 0x89, 0xf2, 0xe6, 0xc4, 0x52, 0xae,
];

const _: () = assert!(SIGNET_CHALLENGE_DEFAULT.len() <= crate::script::SCRIPT_SIZE_MAX);

pub const SIGNET_CHALLENGE_SIZE_MAX: usize = crate::script::SCRIPT_SIZE_MAX;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SignetChallengeError {
    Hex,
    Empty,
    TooLong,
    Unspendable,
}

impl std::fmt::Display for SignetChallengeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SignetChallengeError::Hex => write!(f, "expected an even number of hex digits"),
            SignetChallengeError::Empty => write!(f, "the script is empty"),
            SignetChallengeError::TooLong => write!(
                f,
                "the script is longer than {SIGNET_CHALLENGE_SIZE_MAX} bytes"
            ),
            SignetChallengeError::Unspendable => {
                write!(
                    f,
                    "the script starts with OP_RETURN, so no block can solve it"
                )
            }
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignetConfig {
    challenge: crate::transaction::SpendableScript,
    magic: [u8; MAGIC_SIZE],
    dir_name: String,
}

impl SignetConfig {
    pub fn from_hex(text: &str) -> Result<SignetConfig, SignetChallengeError> {
        if text.is_empty() {
            return Err(SignetChallengeError::Empty);
        }
        if text.len() > 2 * SIGNET_CHALLENGE_SIZE_MAX {
            return Err(SignetChallengeError::TooLong);
        }
        let challenge = crate::rpc::hex_bytes(text).ok_or(SignetChallengeError::Hex)?;
        assert!(!challenge.is_empty());
        assert!(challenge.len() <= SIGNET_CHALLENGE_SIZE_MAX);
        let magic = signet_magic(&challenge);
        let challenge = crate::transaction::SpendableScript::new(challenge)
            .map_err(|_| SignetChallengeError::Unspendable)?;
        let dir_name = format!("signet_{:08x}", u32::from_be_bytes(magic));
        Ok(SignetConfig {
            challenge,
            magic,
            dir_name,
        })
    }

    pub(crate) fn challenge(&self) -> &crate::transaction::SpendableScript {
        &self.challenge
    }

    pub(crate) fn same_challenge(left: Option<&Self>, right: Option<&Self>) -> bool {
        let left = left.map_or(SIGNET_CHALLENGE_DEFAULT.as_slice(), |config| {
            config.challenge.as_slice()
        });
        let right = right.map_or(SIGNET_CHALLENGE_DEFAULT.as_slice(), |config| {
            config.challenge.as_slice()
        });
        left == right
    }

    fn is_custom(&self) -> bool {
        self.challenge.as_slice() != SIGNET_CHALLENGE_DEFAULT
    }

    pub fn into_network(self) -> Network {
        if self.is_custom() {
            Network::CustomSignet(Box::leak(Box::new(self)))
        } else {
            assert_eq!(self.magic, MAGIC_SIGNET);
            Network::Signet
        }
    }
}

fn signet_magic(challenge: &[u8]) -> [u8; MAGIC_SIZE] {
    let mut serialized = Vec::new();
    crate::serialize::write_string(&mut serialized, challenge);
    let [b0, b1, b2, b3, ..] = bitcoin_hashes::sha256d::Hash::hash(&serialized).to_byte_array();
    [b0, b1, b2, b3]
}

const GENESIS_MERKLE_ROOT: [u8; 32] = [
    0x3b, 0xa3, 0xed, 0xfd, 0x7a, 0x7b, 0x12, 0xb2, 0x7a, 0xc7, 0x2c, 0x3e, 0x67, 0x76, 0x8f, 0x61,
    0x7f, 0xc8, 0x1b, 0xc3, 0x88, 0x8a, 0x51, 0x32, 0x3a, 0x9f, 0xb8, 0xaa, 0x4b, 0x1e, 0x5e, 0x4a,
];

const GENESIS_MERKLE_ROOT_TESTNET4: [u8; 32] = [
    0x4e, 0x7b, 0x2b, 0x91, 0x28, 0xfe, 0x02, 0x91, 0xdb, 0x06, 0x93, 0xaf, 0x2a, 0xe4, 0x18, 0xb7,
    0x67, 0xe6, 0x57, 0xcd, 0x40, 0x7e, 0x80, 0xcb, 0x14, 0x34, 0x22, 0x1e, 0xae, 0xa7, 0xa0, 0x7a,
];

const GENESIS_OUTPUT_SCRIPT: [u8; 67] = [
    0x41, 0x04, 0x67, 0x8a, 0xfd, 0xb0, 0xfe, 0x55, 0x48, 0x27, 0x19, 0x67, 0xf1, 0xa6, 0x71, 0x30,
    0xb7, 0x10, 0x5c, 0xd6, 0xa8, 0x28, 0xe0, 0x39, 0x09, 0xa6, 0x79, 0x62, 0xe0, 0xea, 0x1f, 0x61,
    0xde, 0xb6, 0x49, 0xf6, 0xbc, 0x3f, 0x4c, 0xef, 0x38, 0xc4, 0xf3, 0x55, 0x04, 0xe5, 0x1e, 0xc1,
    0x12, 0xde, 0x5c, 0x38, 0x4d, 0xf7, 0xba, 0x0b, 0x8d, 0x57, 0x8a, 0x4c, 0x70, 0x2b, 0x6b, 0xf1,
    0x1d, 0x5f, 0xac,
];

const GENESIS_OUTPUT_SCRIPT_TESTNET4: [u8; 35] = [
    0x21, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0xac,
];

const GENESIS_SCRIPT_SIG: &[u8] =
    b"\x04\xff\xff\x00\x1d\x01\x04\x45The Times 03/Jan/2009 Chancellor on brink of second bailout for banks";

const GENESIS_SCRIPT_SIG_TESTNET4: &[u8] =
    b"\x04\xff\xff\x00\x1d\x01\x04\x4c\x4c03/May/2024 000000000000000000001ebd58c244970b3aa9d783bb001011fbe8ea8e98e00e";

const GENESIS_REWARD: i64 = 5_000_000_000;

const POW_LIMIT: [u8; 32] = [
    0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
];

const POW_LIMIT_SIGNET: [u8; 32] = [
    0x00, 0x00, 0x03, 0x77, 0xae, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
];

const POW_LIMIT_REGTEST: [u8; 32] = [
    0x7f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
];

const CHAIN_WORK_MIN_MAINNET: [u8; 32] = [
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x01, 0x12, 0x87, 0x50, 0xf8, 0x2f, 0x4c, 0x36, 0x61, 0x53, 0xa3, 0xa0, 0x30,
];

const CHAIN_WORK_MIN_TESTNET4: [u8; 32] = [
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x09, 0xa0, 0xfe, 0x15, 0xd0, 0x17, 0x7d, 0x08, 0x63, 0x04,
];

const CHAIN_WORK_MIN_SIGNET: [u8; 32] = [
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x0b, 0x46, 0x3e, 0xa0, 0xa4, 0xb8,
];

#[derive(Clone, Copy, Debug, PartialEq)]
pub(crate) struct ChainTxData {
    pub(crate) time: u64,
    pub(crate) tx_count: u64,
    pub(crate) tx_rate: f64,
}

const CHAIN_TX_DATA_MAINNET: ChainTxData = ChainTxData {
    time: 1_772_055_173,
    tx_count: 1_315_805_869,
    tx_rate: 5.401_110_064_961_22,
};

const CHAIN_TX_DATA_TESTNET4: ChainTxData = ChainTxData {
    time: 1_772_013_387,
    tx_count: 14_191_421,
    tx_rate: 0.018_485_795_795_284_12,
};

const CHAIN_TX_DATA_SIGNET: ChainTxData = ChainTxData {
    time: 1_772_055_248,
    tx_count: 28_676_833,
    tx_rate: 0.067_366_234_363_389_29,
};

const CHAIN_TX_DATA_REGTEST: ChainTxData = ChainTxData {
    time: 0,
    tx_count: 0,
    tx_rate: 0.001,
};

const CHAIN_TX_DATA_CUSTOM_SIGNET: ChainTxData = ChainTxData {
    time: 0,
    tx_count: 0,
    tx_rate: 0.0,
};

const fn hex_nibble(byte: u8) -> u8 {
    match byte {
        b'0'..=b'9' => byte - b'0',
        b'a'..=b'f' => byte - b'a' + 10,
        b'A'..=b'F' => byte - b'A' + 10,
        _ => panic!("invalid hex digit"),
    }
}

const fn hash_from_display_hex(hex: &[u8; 64]) -> [u8; 32] {
    let mut out = [0u8; 32];
    let mut i = 0;
    while i < 32 {
        let hi = hex_nibble(hex[i * 2]);
        let lo = hex_nibble(hex[i * 2 + 1]);
        out[31 - i] = (hi << 4) | lo;
        i += 1;
    }
    out
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct AssumeUtxoData {
    pub(crate) height: usize,
    pub(crate) block_hash: [u8; 32],
    pub(crate) hash_serialized_3: [u8; 32],
    pub(crate) chain_tx_count: u64,
}

const ASSUMEUTXO_MAINNET: [AssumeUtxoData; 1] = [AssumeUtxoData {
    height: 840_000,
    block_hash: hash_from_display_hex(
        b"0000000000000000000320283a032748cef8227873ff4872689bf23f1cda83a5",
    ),
    hash_serialized_3: hash_from_display_hex(
        b"a2a5521b1b5ab65f67818e5e8eccabb7171a517f9e2382208f77687310768f96",
    ),
    chain_tx_count: 991_032_194,
}];

const ASSUMEUTXO_SIGNET: [AssumeUtxoData; 1] = [AssumeUtxoData {
    height: 160_000,
    block_hash: hash_from_display_hex(
        b"0000003ca3c99aff040f2563c2ad8f8ec88bd0fd6b8f0895cfaf1ef90353a62c",
    ),
    hash_serialized_3: hash_from_display_hex(
        b"fe0a44309b74d6b5883d246cb419c6221bcccf0b308c9b59b7d70783dbdf928a",
    ),
    chain_tx_count: 2_289_496,
}];

const ASSUMEUTXO_REGTEST: [AssumeUtxoData; 2] = [
    AssumeUtxoData {
        height: 10,
        block_hash: hash_from_display_hex(
            b"4ae91de8567d94c1324d17404ba016a36375777ab6aac439a5ee50db43092a9f",
        ),
        hash_serialized_3: hash_from_display_hex(
            b"f2c06f2632413659dd2953f18915ec73c4531f396ca5278d8b0f0417975a4988",
        ),
        chain_tx_count: 11,
    },
    AssumeUtxoData {
        height: 110,
        block_hash: hash_from_display_hex(
            b"6affe030b7965ab538f820a56ef56c8149b7dc1d1c144af57113be080db7c397",
        ),
        hash_serialized_3: hash_from_display_hex(
            b"b952555c8ab81fec46f3d4253b7af256d766ceb39fb7752b9d18cdf4a0141327",
        ),
        chain_tx_count: 111,
    },
];

const ZERO_HASH: [u8; 32] = [0; 32];

const PORT_MAINNET: std::num::NonZeroU16 = std::num::NonZeroU16::new(8333).expect("not 0");
const PORT_TESTNET4: std::num::NonZeroU16 = std::num::NonZeroU16::new(48333).expect("not 0");
const PORT_SIGNET: std::num::NonZeroU16 = std::num::NonZeroU16::new(38333).expect("not 0");
const PORT_REGTEST: std::num::NonZeroU16 = std::num::NonZeroU16::new(18444).expect("not 0");

const BIP34_HEIGHT_MAINNET: std::num::NonZeroUsize =
    std::num::NonZeroUsize::new(227_931).expect("not 0");
pub(crate) const BIP34_IMPLIES_BIP30_LIMIT: std::num::NonZeroUsize =
    std::num::NonZeroUsize::new(1_983_702).expect("not 0");
const BIP34_HASH_MAINNET: [u8; 32] = [
    0xb8, 0x08, 0x08, 0x9c, 0x75, 0x6a, 0xdd, 0x15, 0x91, 0xb1, 0xd1, 0x7b, 0xab, 0x44, 0xbb, 0xa3,
    0xfe, 0xd9, 0xe0, 0x2f, 0x94, 0x2a, 0xb4, 0x89, 0x4b, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
];
const BIP66_HEIGHT_MAINNET: std::num::NonZeroUsize =
    std::num::NonZeroUsize::new(363_725).expect("not 0");
const BIP65_HEIGHT_MAINNET: std::num::NonZeroUsize =
    std::num::NonZeroUsize::new(388_381).expect("not 0");
const CSV_HEIGHT_MAINNET: std::num::NonZeroUsize =
    std::num::NonZeroUsize::new(419_328).expect("not 0");
const TAPROOT_HEIGHT_MAINNET: usize = 709_632;

const _: () = assert!(!matches!(BIP34_HASH_MAINNET, ZERO_HASH));
const _: () = assert!(BIP34_HEIGHT_MAINNET.get() < BIP34_IMPLIES_BIP30_LIMIT.get());
const _: () = assert!(BIP34_HEIGHT_MAINNET.get() < BIP66_HEIGHT_MAINNET.get());
const _: () = assert!(BIP66_HEIGHT_MAINNET.get() < BIP65_HEIGHT_MAINNET.get());
const _: () = assert!(BIP65_HEIGHT_MAINNET.get() < CSV_HEIGHT_MAINNET.get());
const _: () = assert!(CSV_HEIGHT_MAINNET.get() < Network::Mainnet.segwit_height());
const _: () = assert!(Network::Mainnet.segwit_height() < TAPROOT_HEIGHT_MAINNET);

const SUBSIDY_HALVING_INTERVAL_MAINNET: std::num::NonZeroUsize =
    std::num::NonZeroUsize::new(210_000).expect("not 0");
const SUBSIDY_HALVING_INTERVAL_REGTEST: std::num::NonZeroUsize =
    std::num::NonZeroUsize::new(150).expect("not 0");

const BIP30_REPEAT_91842_HEIGHT: usize = 91_842;
const BIP30_REPEAT_91842_PRIOR_HEIGHT: std::num::NonZeroU32 =
    std::num::NonZeroU32::new(91_812).expect("not 0");
const BIP30_REPEAT_91880_HEIGHT: usize = 91_880;
const BIP30_REPEAT_91880_PRIOR_HEIGHT: std::num::NonZeroU32 =
    std::num::NonZeroU32::new(91_722).expect("not 0");

const _: () = assert!((BIP30_REPEAT_91842_PRIOR_HEIGHT.get() as usize) < BIP30_REPEAT_91842_HEIGHT);
const _: () = assert!((BIP30_REPEAT_91880_PRIOR_HEIGHT.get() as usize) < BIP30_REPEAT_91880_HEIGHT);
const _: () = assert!(BIP30_REPEAT_91842_HEIGHT < BIP34_HEIGHT_MAINNET.get());
const _: () = assert!(BIP30_REPEAT_91880_HEIGHT < BIP34_HEIGHT_MAINNET.get());
const _: () = assert!(BIP30_REPEAT_91842_HEIGHT < BIP30_REPEAT_91880_HEIGHT);

const BIP16_EXCEPTION_HEIGHT: usize = 170_060;
const TAPROOT_EXCEPTION_HEIGHT: usize = 692_261;

const _: () = assert!(BIP16_EXCEPTION_HEIGHT < BIP66_HEIGHT_MAINNET.get());
const _: () = assert!(TAPROOT_EXCEPTION_HEIGHT > Network::Mainnet.segwit_height());

const BIP16_EXCEPTION_HASH: [u8; 32] = [
    0x22, 0x9c, 0x4f, 0xac, 0x88, 0xba, 0xb1, 0x94, 0xeb, 0x08, 0xf1, 0xa5, 0x28, 0xcc, 0x30, 0x8d,
    0xed, 0x23, 0x97, 0xf4, 0xf4, 0xeb, 0x6e, 0x75, 0xdc, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
];

const TAPROOT_EXCEPTION_HASH: [u8; 32] = [
    0xad, 0x95, 0xe3, 0xa1, 0x5e, 0xe5, 0xff, 0xd5, 0x85, 0xc5, 0xe8, 0x1d, 0x44, 0xb5, 0x6a, 0x98,
    0x1e, 0x84, 0x2d, 0x5b, 0xc3, 0x14, 0x0f, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
];

const BIP30_REPEAT_91842_HASH: [u8; 32] = [
    0xec, 0xca, 0xe0, 0x00, 0xe3, 0xc8, 0xe4, 0xe0, 0x93, 0x93, 0x63, 0x60, 0x43, 0x1f, 0x3b, 0x76,
    0x03, 0xc5, 0x63, 0xc1, 0xff, 0x61, 0x81, 0x39, 0x0a, 0x4d, 0x0a, 0x00, 0x00, 0x00, 0x00, 0x00,
];

const BIP30_REPEAT_91880_HASH: [u8; 32] = [
    0x21, 0xd7, 0x7c, 0xcb, 0x4c, 0x08, 0x38, 0x6a, 0x04, 0xac, 0x01, 0x96, 0xae, 0x10, 0xf6, 0xa1,
    0xd2, 0xc2, 0xa3, 0x77, 0x55, 0x8c, 0xa1, 0x90, 0xf1, 0x43, 0x07, 0x00, 0x00, 0x00, 0x00, 0x00,
];

const SEEDS_MAINNET: [&str; 8] = [
    "seed.bitcoin.sipa.be.",
    "dnsseed.bluematt.me.",
    "seed.bitcoin.jonasschnelli.ch.",
    "seed.btc.petertodd.net.",
    "seed.bitcoin.sprovoost.nl.",
    "dnsseed.emzy.de.",
    "seed.bitcoin.wiz.biz.",
    "seed.mainnet.achownodes.xyz.",
];
const SEEDS_TESTNET4: [&str; 2] = [
    "seed.testnet4.bitcoin.sprovoost.nl.",
    "seed.testnet4.wiz.biz.",
];
const SEEDS_SIGNET: [&str; 2] = [
    "seed.signet.bitcoin.sprovoost.nl.",
    "seed.signet.achownodes.xyz.",
];

const fn fixed_v4([a, b, c, d]: [u8; 4], port: u16) -> std::net::SocketAddr {
    std::net::SocketAddr::V4(std::net::SocketAddrV4::new(
        std::net::Ipv4Addr::new(a, b, c, d),
        port,
    ))
}

const fn fixed_v6([s0, s1, s2, s3, s4, s5, s6, s7]: [u16; 8], port: u16) -> std::net::SocketAddr {
    std::net::SocketAddr::V6(std::net::SocketAddrV6::new(
        std::net::Ipv6Addr::new(s0, s1, s2, s3, s4, s5, s6, s7),
        port,
        0,
        0,
    ))
}

const FIXED_SEEDS_MAINNET: [std::net::SocketAddr; 24] = [
    fixed_v4([3, 11, 75, 34], 8333),
    fixed_v4([4, 2, 51, 251], 8333),
    fixed_v4([5, 11, 92, 140], 8333),
    fixed_v4([5, 13, 104, 1], 8333),
    fixed_v4([5, 39, 221, 184], 8333),
    fixed_v4([5, 61, 52, 150], 8333),
    fixed_v4([5, 79, 102, 206], 8333),
    fixed_v4([5, 183, 173, 201], 8333),
    fixed_v4([5, 223, 71, 35], 8333),
    fixed_v4([13, 140, 142, 56], 8333),
    fixed_v4([18, 210, 75, 232], 8333),
    fixed_v4([20, 124, 73, 161], 8333),
    fixed_v4([20, 141, 185, 87], 8333),
    fixed_v4([23, 88, 155, 58], 8333),
    fixed_v4([23, 137, 57, 100], 8333),
    fixed_v4([23, 151, 112, 183], 8333),
    fixed_v6(
        [
            0x2001, 0x1284, 0xf502, 0x9104, 0x419d, 0xb3ea, 0x0216, 0x61eb,
        ],
        8333,
    ),
    fixed_v6(
        [
            0x2001, 0x1308, 0x2625, 0x4d00, 0x24bb, 0xf6ed, 0x5975, 0x1d6c,
        ],
        8333,
    ),
    fixed_v6(
        [
            0x2001, 0x1620, 0x5566, 0x0100, 0x0000, 0x0000, 0x0000, 0x062c,
        ],
        8333,
    ),
    fixed_v6(
        [
            0x2001, 0x1670, 0x001a, 0xac92, 0xb9d2, 0xc836, 0xce2c, 0xde66,
        ],
        8333,
    ),
    fixed_v6(
        [
            0x2001, 0x1970, 0x4a9c, 0x5000, 0x0000, 0x0000, 0x0000, 0x5c5f,
        ],
        8333,
    ),
    fixed_v6(
        [
            0x2001, 0x19f0, 0x6801, 0x06ec, 0x0002, 0x0000, 0x0000, 0x0001,
        ],
        8333,
    ),
    fixed_v6(
        [
            0x2001, 0x1ab0, 0x7e1e, 0xd150, 0xbe24, 0x11ff, 0xfe2c, 0x302f,
        ],
        8333,
    ),
    fixed_v6(
        [
            0x2001, 0x1bc0, 0x00c1, 0x0000, 0x0000, 0x0000, 0x0000, 0x2000,
        ],
        8333,
    ),
];

const FIXED_SEEDS_TESTNET4: [std::net::SocketAddr; 24] = [
    fixed_v4([3, 234, 184, 245], 48333),
    fixed_v4([5, 182, 4, 106], 48333),
    fixed_v4([13, 221, 26, 104], 48333),
    fixed_v4([31, 220, 30, 248], 48333),
    fixed_v4([34, 41, 225, 87], 48333),
    fixed_v4([45, 61, 185, 102], 48333),
    fixed_v4([45, 94, 168, 5], 48333),
    fixed_v4([51, 158, 61, 33], 48333),
    fixed_v4([62, 84, 190, 200], 48333),
    fixed_v4([66, 165, 255, 34], 48333),
    fixed_v4([67, 81, 240, 18], 48333),
    fixed_v4([69, 197, 140, 227], 48333),
    fixed_v4([70, 93, 233, 255], 48333),
    fixed_v4([71, 13, 92, 62], 48333),
    fixed_v4([71, 34, 70, 107], 48333),
    fixed_v4([77, 90, 35, 156], 48333),
    fixed_v6(
        [
            0x2001, 0x05a8, 0x4164, 0x7a00, 0x0000, 0x0000, 0x0000, 0x01f8,
        ],
        48333,
    ),
    fixed_v6(
        [
            0x2001, 0x09e8, 0x06a4, 0xe800, 0x900f, 0xf2ff, 0xfea3, 0xbbcd,
        ],
        48333,
    ),
    fixed_v6(
        [
            0x2001, 0x0b07, 0x646f, 0xc339, 0x44d3, 0x30b7, 0x831b, 0xda29,
        ],
        48333,
    ),
    fixed_v6(
        [
            0x2001, 0x0df6, 0x7280, 0x0000, 0x0000, 0x0000, 0x0092, 0x0202,
        ],
        48333,
    ),
    fixed_v6(
        [
            0x2401, 0xb140, 0x0002, 0x0000, 0x0000, 0x0000, 0x0092, 0x0211,
        ],
        48333,
    ),
    fixed_v6(
        [
            0x2401, 0xd002, 0x3902, 0x0700, 0xa038, 0xc772, 0x884b, 0x8a70,
        ],
        48333,
    ),
    fixed_v6(
        [
            0x2407, 0x4d00, 0x6c00, 0x0aea, 0x0000, 0x0000, 0x0000, 0xb735,
        ],
        48333,
    ),
    fixed_v6(
        [
            0x2600, 0x3c00, 0x0000, 0x0000, 0xf03c, 0x91ff, 0xfe5b, 0x4cf3,
        ],
        48333,
    ),
];

const FIXED_SEEDS_SIGNET: [std::net::SocketAddr; 24] = [
    fixed_v4([5, 78, 158, 18], 38333),
    fixed_v4([5, 199, 164, 175], 38333),
    fixed_v4([5, 199, 170, 15], 38333),
    fixed_v4([13, 140, 133, 208], 38333),
    fixed_v4([18, 179, 16, 6], 38333),
    fixed_v4([23, 95, 182, 86], 38333),
    fixed_v4([31, 35, 224, 33], 38333),
    fixed_v4([31, 222, 227, 123], 38333),
    fixed_v4([34, 29, 219, 211], 38333),
    fixed_v4([35, 217, 13, 118], 38333),
    fixed_v4([43, 207, 157, 71], 38333),
    fixed_v4([45, 152, 51, 172], 38333),
    fixed_v4([50, 21, 167, 167], 38333),
    fixed_v4([50, 39, 245, 228], 38333),
    fixed_v4([51, 38, 26, 70], 38333),
    fixed_v4([66, 91, 112, 199], 38333),
    fixed_v6(
        [
            0x2001, 0x05a8, 0x4164, 0x7a00, 0x0000, 0x0000, 0x0000, 0x01f8,
        ],
        38333,
    ),
    fixed_v6(
        [
            0x2001, 0x0d08, 0x2324, 0x707b, 0xcc33, 0xee85, 0xd1cf, 0xfc40,
        ],
        38333,
    ),
    fixed_v6(
        [
            0x2001, 0x0f40, 0x0950, 0xa5c9, 0x10c9, 0x363e, 0x5481, 0xb053,
        ],
        38333,
    ),
    fixed_v6(
        [
            0x2400, 0x1a00, 0x4b4c, 0x7b5e, 0x0000, 0x0000, 0x0000, 0x000a,
        ],
        38333,
    ),
    fixed_v6(
        [
            0x2401, 0x2500, 0x0102, 0x3007, 0x0153, 0x0126, 0x0143, 0x0201,
        ],
        38333,
    ),
    fixed_v6(
        [
            0x2406, 0xf380, 0x0001, 0x10ef, 0xbe24, 0x11ff, 0xfe52, 0x1c64,
        ],
        38333,
    ),
    fixed_v6(
        [
            0x2408, 0x825c, 0x4e20, 0xf98f, 0x6caf, 0x101c, 0xc151, 0x118a,
        ],
        38333,
    ),
    fixed_v6(
        [
            0x240e, 0x038c, 0x8a9a, 0x4b00, 0x1ce8, 0x3dc6, 0xc5d2, 0xca58,
        ],
        38333,
    ),
];

impl Network {
    pub const fn dir_name(self) -> &'static str {
        match self {
            Network::Mainnet => "mainnet",
            Network::Testnet4 => "testnet4",
            Network::Signet => "signet",
            Network::Regtest => "regtest",
            Network::CustomSignet(config) => config.dir_name.as_str(),
        }
    }

    pub(crate) const fn rpc_chain_name(self) -> &'static str {
        match self {
            Network::Mainnet => "main",
            Network::Testnet4 => "testnet4",
            Network::Signet | Network::CustomSignet(_) => "signet",
            Network::Regtest => "regtest",
        }
    }

    pub fn cookie_path(self, datadir: &std::path::Path) -> std::path::PathBuf {
        match self {
            Network::Mainnet => datadir.join(".cookie"),
            Network::Testnet4 | Network::Signet | Network::Regtest | Network::CustomSignet(_) => {
                datadir.join(self.dir_name()).join(".cookie")
            }
        }
    }

    pub const fn magic(self) -> [u8; MAGIC_SIZE] {
        match self {
            Network::Mainnet => [0xf9, 0xbe, 0xb4, 0xd9],
            Network::Testnet4 => [0x1c, 0x16, 0x3f, 0x28],
            Network::Signet => MAGIC_SIGNET,
            Network::Regtest => [0xfa, 0xbf, 0xb5, 0xda],
            Network::CustomSignet(config) => config.magic,
        }
    }

    pub(crate) fn signet_challenge(self) -> Option<crate::transaction::SpendableScript> {
        match self {
            Network::Mainnet | Network::Testnet4 | Network::Regtest => None,
            Network::Signet => Some(
                crate::transaction::SpendableScript::from_slice(&SIGNET_CHALLENGE_DEFAULT)
                    .expect("the default challenge is spendable"),
            ),
            Network::CustomSignet(config) => Some(config.challenge().clone()),
        }
    }

    pub(crate) const fn from_magic(magic: [u8; MAGIC_SIZE]) -> Option<Network> {
        match magic {
            [0xf9, 0xbe, 0xb4, 0xd9] => Some(Network::Mainnet),
            [0x1c, 0x16, 0x3f, 0x28] => Some(Network::Testnet4),
            MAGIC_SIGNET => Some(Network::Signet),
            [0xfa, 0xbf, 0xb5, 0xda] => Some(Network::Regtest),
            _ => None,
        }
    }

    pub const fn default_port(self) -> std::num::NonZeroU16 {
        match self {
            Network::Mainnet => PORT_MAINNET,
            Network::Testnet4 => PORT_TESTNET4,
            Network::Signet | Network::CustomSignet(_) => PORT_SIGNET,
            Network::Regtest => PORT_REGTEST,
        }
    }

    pub const fn seeds(self) -> &'static [&'static str] {
        match self {
            Network::Mainnet => &SEEDS_MAINNET,
            Network::Testnet4 => &SEEDS_TESTNET4,
            Network::Signet => &SEEDS_SIGNET,
            Network::Regtest | Network::CustomSignet(_) => &[],
        }
    }

    pub const fn fixed_seeds(self) -> &'static [std::net::SocketAddr] {
        match self {
            Network::Mainnet => &FIXED_SEEDS_MAINNET,
            Network::Testnet4 => &FIXED_SEEDS_TESTNET4,
            Network::Signet => &FIXED_SEEDS_SIGNET,
            Network::Regtest | Network::CustomSignet(_) => &[],
        }
    }

    pub(crate) const fn pow_limit(self) -> [u8; 32] {
        match self {
            Network::Mainnet | Network::Testnet4 => POW_LIMIT,
            Network::Signet | Network::CustomSignet(_) => POW_LIMIT_SIGNET,
            Network::Regtest => POW_LIMIT_REGTEST,
        }
    }

    pub(crate) const fn chain_work_min(self) -> [u8; 32] {
        match self {
            Network::Mainnet => CHAIN_WORK_MIN_MAINNET,
            Network::Testnet4 => CHAIN_WORK_MIN_TESTNET4,
            Network::Signet => CHAIN_WORK_MIN_SIGNET,
            Network::Regtest | Network::CustomSignet(_) => [0; 32],
        }
    }

    pub(crate) const fn chain_tx_data(self) -> ChainTxData {
        match self {
            Network::Mainnet => CHAIN_TX_DATA_MAINNET,
            Network::Testnet4 => CHAIN_TX_DATA_TESTNET4,
            Network::Signet => CHAIN_TX_DATA_SIGNET,
            Network::Regtest => CHAIN_TX_DATA_REGTEST,
            Network::CustomSignet(_) => CHAIN_TX_DATA_CUSTOM_SIGNET,
        }
    }

    pub(crate) const fn assumeutxo_data(self) -> &'static [AssumeUtxoData] {
        match self {
            Network::Mainnet => &ASSUMEUTXO_MAINNET,
            Network::Signet => &ASSUMEUTXO_SIGNET,
            Network::Regtest => &ASSUMEUTXO_REGTEST,
            Network::Testnet4 | Network::CustomSignet(_) => &[],
        }
    }

    pub(crate) fn assumeutxo_for_height(self, height: usize) -> Option<&'static AssumeUtxoData> {
        self.assumeutxo_data()
            .iter()
            .find(|data| data.height == height)
    }

    pub(crate) const fn commitment_period(self) -> usize {
        match self {
            Network::Mainnet => 641,
            Network::Testnet4 => 606,
            Network::Signet | Network::CustomSignet(_) => 620,
            Network::Regtest => 275,
        }
    }

    pub(crate) const fn redownload_buffer_size(self) -> usize {
        match self {
            Network::Mainnet => 15_218,
            Network::Testnet4 => 16_092,
            Network::Signet | Network::CustomSignet(_) => 15_724,
            Network::Regtest => 7_017,
        }
    }

    pub(crate) const fn bip34_height(self) -> std::num::NonZeroUsize {
        match self {
            Network::Mainnet => BIP34_HEIGHT_MAINNET,
            Network::Testnet4 | Network::Signet | Network::Regtest | Network::CustomSignet(_) => {
                std::num::NonZeroUsize::MIN
            }
        }
    }

    pub(crate) fn bip34_implies_bip30(
        self,
        height: std::num::NonZeroUsize,
        ancestor_hash: impl FnOnce(std::num::NonZeroUsize) -> bitcoin_hashes::sha256d::Hash,
    ) -> bool {
        match self {
            Network::Mainnet => {
                height > BIP34_HEIGHT_MAINNET
                    && height < BIP34_IMPLIES_BIP30_LIMIT
                    && *ancestor_hash(BIP34_HEIGHT_MAINNET).as_byte_array() == BIP34_HASH_MAINNET
            }
            Network::Testnet4 | Network::Signet | Network::Regtest | Network::CustomSignet(_) => {
                assert_eq!(self.bip34_height(), std::num::NonZeroUsize::MIN);
                true
            }
        }
    }

    pub(crate) const fn bip66_height(self) -> std::num::NonZeroUsize {
        match self {
            Network::Mainnet => BIP66_HEIGHT_MAINNET,
            Network::Testnet4 | Network::Signet | Network::Regtest | Network::CustomSignet(_) => {
                std::num::NonZeroUsize::MIN
            }
        }
    }

    pub(crate) const fn bip65_height(self) -> std::num::NonZeroUsize {
        match self {
            Network::Mainnet => BIP65_HEIGHT_MAINNET,
            Network::Testnet4 | Network::Signet | Network::Regtest | Network::CustomSignet(_) => {
                std::num::NonZeroUsize::MIN
            }
        }
    }

    pub(crate) const fn csv_height(self) -> std::num::NonZeroUsize {
        match self {
            Network::Mainnet => CSV_HEIGHT_MAINNET,
            Network::Testnet4 | Network::Signet | Network::Regtest | Network::CustomSignet(_) => {
                std::num::NonZeroUsize::MIN
            }
        }
    }

    pub(crate) const fn version_min(self, height: usize) -> i32 {
        if height >= self.bip65_height().get() {
            4
        } else if height >= self.bip66_height().get() {
            3
        } else if height >= self.bip34_height().get() {
            2
        } else {
            i32::MIN
        }
    }

    pub(crate) const fn segwit_height(self) -> usize {
        match self {
            Network::Mainnet => 481_824,
            Network::Testnet4 | Network::Signet | Network::CustomSignet(_) => 1,
            Network::Regtest => 0,
        }
    }

    pub(crate) const fn taproot_height(self) -> usize {
        match self {
            Network::Mainnet => TAPROOT_HEIGHT_MAINNET,
            Network::Testnet4 | Network::Signet | Network::Regtest | Network::CustomSignet(_) => 0,
        }
    }

    pub(crate) fn signalled_deployments(self) -> Vec<crate::versionbits::Deployment> {
        const PERIOD: std::num::NonZeroUsize =
            std::num::NonZeroUsize::new(crate::versionbits::PERIOD_BLOCKS_MAX).expect("not 0");
        const PERIOD_REGTEST: std::num::NonZeroUsize =
            std::num::NonZeroUsize::new(144).expect("not 0");
        let taproot = |period, threshold, schedule| crate::versionbits::Deployment {
            name: "taproot",
            bit: 2,
            period,
            threshold,
            schedule,
        };
        match self {
            Network::Mainnet => vec![taproot(
                PERIOD,
                1815,
                crate::versionbits::Schedule::Signalled {
                    start_time: 1_619_222_400,
                    timeout: 1_628_640_000,
                    activation_height_min: TAPROOT_HEIGHT_MAINNET,
                },
            )],
            Network::Testnet4 => vec![taproot(
                PERIOD,
                1512,
                crate::versionbits::Schedule::AlwaysActive,
            )],
            Network::Signet | Network::CustomSignet(_) => vec![taproot(
                PERIOD,
                1815,
                crate::versionbits::Schedule::AlwaysActive,
            )],
            Network::Regtest => vec![
                crate::versionbits::Deployment {
                    name: "testdummy",
                    bit: 28,
                    period: PERIOD_REGTEST,
                    threshold: 108,
                    schedule: crate::versionbits::Schedule::Signalled {
                        start_time: 0,
                        timeout: i64::MAX,
                        activation_height_min: 0,
                    },
                },
                taproot(
                    PERIOD_REGTEST,
                    108,
                    crate::versionbits::Schedule::AlwaysActive,
                ),
            ],
        }
    }

    pub(crate) const fn subsidy_halving_interval(self) -> std::num::NonZeroUsize {
        match self {
            Network::Mainnet | Network::Testnet4 | Network::Signet | Network::CustomSignet(_) => {
                SUBSIDY_HALVING_INTERVAL_MAINNET
            }
            Network::Regtest => SUBSIDY_HALVING_INTERVAL_REGTEST,
        }
    }

    pub(crate) const fn genesis_output_script(self) -> &'static [u8] {
        match self {
            Network::Mainnet | Network::Signet | Network::Regtest | Network::CustomSignet(_) => {
                &GENESIS_OUTPUT_SCRIPT
            }
            Network::Testnet4 => &GENESIS_OUTPUT_SCRIPT_TESTNET4,
        }
    }

    pub(crate) const fn genesis(self) -> crate::block::BlockHeader {
        let prev = bitcoin_hashes::sha256d::Hash::from_byte_array([0; 32]);
        match self {
            Network::Mainnet => crate::block::BlockHeader {
                version: 1,
                prev,
                merkle_root: GENESIS_MERKLE_ROOT,
                time: 1231006505,
                bits: 0x1d00ffff,
                nonce: 2083236893,
            },
            Network::Testnet4 => crate::block::BlockHeader {
                version: 1,
                prev,
                merkle_root: GENESIS_MERKLE_ROOT_TESTNET4,
                time: 1714777860,
                bits: 0x1d00ffff,
                nonce: 393743547,
            },
            Network::Signet | Network::CustomSignet(_) => crate::block::BlockHeader {
                version: 1,
                prev,
                merkle_root: GENESIS_MERKLE_ROOT,
                time: 1598918400,
                bits: 0x1e0377ae,
                nonce: 52613770,
            },
            Network::Regtest => crate::block::BlockHeader {
                version: 1,
                prev,
                merkle_root: GENESIS_MERKLE_ROOT,
                time: 1296688602,
                bits: 0x207fffff,
                nonce: 2,
            },
        }
    }

    pub(crate) fn genesis_block_bytes(self) -> Vec<u8> {
        use crate::serialize::Encode;

        let header = self.genesis();
        let script_sig = match self {
            Network::Mainnet | Network::Signet | Network::Regtest | Network::CustomSignet(_) => {
                GENESIS_SCRIPT_SIG
            }
            Network::Testnet4 => GENESIS_SCRIPT_SIG_TESTNET4,
        };
        let mut raw = Vec::new();
        header.encode(&mut raw);
        crate::serialize::write_compact_size(&mut raw, 1);
        let tx_start = raw.len();
        1_u32.encode(&mut raw);
        crate::serialize::write_compact_size(&mut raw, 1);
        ZERO_HASH.encode(&mut raw);
        u32::MAX.encode(&mut raw);
        crate::serialize::write_string(&mut raw, script_sig);
        u32::MAX.encode(&mut raw);
        crate::serialize::write_compact_size(&mut raw, 1);
        GENESIS_REWARD.encode(&mut raw);
        crate::serialize::write_string(&mut raw, self.genesis_output_script());
        0_u32.encode(&mut raw);
        assert_eq!(
            *bitcoin_hashes::sha256d::Hash::hash(&raw[tx_start..]).as_byte_array(),
            header.merkle_root
        );
        raw
    }
}

const _: () = assert!(Network::Mainnet.genesis().version >= Network::Mainnet.version_min(0));
const _: () = assert!(Network::Testnet4.genesis().version >= Network::Testnet4.version_min(0));
const _: () = assert!(Network::Signet.genesis().version >= Network::Signet.version_min(0));
const _: () = assert!(Network::Regtest.genesis().version >= Network::Regtest.version_min(0));

const _: () = assert!(Network::Mainnet.commitment_period() > 0);
const _: () = assert!(Network::Testnet4.commitment_period() > 0);
const _: () = assert!(Network::Signet.commitment_period() > 0);
const _: () = assert!(Network::Regtest.commitment_period() > 0);

pub(crate) fn bip30_repeat_prior_height(
    position: crate::chain::BlockPosition,
) -> Option<std::num::NonZeroU32> {
    let network = position.network();
    let height = position.height();
    let hash = position.hash();
    let prior = match network {
        Network::Mainnet => match height.get() {
            BIP30_REPEAT_91842_HEIGHT if *hash.as_byte_array() == BIP30_REPEAT_91842_HASH => {
                Some(BIP30_REPEAT_91842_PRIOR_HEIGHT)
            }
            BIP30_REPEAT_91880_HEIGHT if *hash.as_byte_array() == BIP30_REPEAT_91880_HASH => {
                Some(BIP30_REPEAT_91880_PRIOR_HEIGHT)
            }
            _ => None,
        },
        Network::Testnet4 | Network::Signet | Network::Regtest | Network::CustomSignet(_) => None,
    }?;
    assert_eq!(network, Network::Mainnet);
    assert!(height < network.bip34_height());
    let prior_usize = usize::try_from(prior.get()).expect("BIP30 prior height fits in usize");
    assert!(prior_usize < height.get());
    Some(prior)
}

pub(crate) fn is_bip30_repeat(position: crate::chain::BlockPosition) -> bool {
    bip30_repeat_prior_height(position).is_some()
}

fn redeem_at(
    network: Network,
    height: usize,
    hash: bitcoin_hashes::sha256d::Hash,
) -> crate::script::Redeem {
    match (network, height) {
        (Network::Mainnet, BIP16_EXCEPTION_HEIGHT)
            if *hash.as_byte_array() == BIP16_EXCEPTION_HASH =>
        {
            crate::script::Redeem::Bare
        }
        (Network::Mainnet, TAPROOT_EXCEPTION_HEIGHT)
            if *hash.as_byte_array() == TAPROOT_EXCEPTION_HASH =>
        {
            crate::script::Redeem::P2shAndWitness
        }
        (
            Network::Mainnet
            | Network::Testnet4
            | Network::Signet
            | Network::Regtest
            | Network::CustomSignet(_),
            _,
        ) => crate::script::Redeem::P2shWitnessAndTaproot,
    }
}

pub(crate) fn script_flags(position: crate::chain::BlockPosition) -> crate::script::ScriptFlags {
    let network = position.network();
    let height = position.height();
    let redeem = redeem_at(network, height.get(), position.hash());
    script_flags_at(network, height, redeem)
}

pub(crate) fn next_script_flags(
    network: Network,
    height: std::num::NonZeroUsize,
) -> crate::script::ScriptFlags {
    script_flags_at(
        network,
        height,
        crate::script::Redeem::P2shWitnessAndTaproot,
    )
}

pub(crate) fn script_flag_names(
    network: Network,
    height: usize,
    hash: bitcoin_hashes::sha256d::Hash,
) -> Vec<&'static str> {
    let (p2sh, witness, taproot) = match redeem_at(network, height, hash) {
        crate::script::Redeem::Bare => (false, false, false),
        #[cfg(test)]
        crate::script::Redeem::P2sh => (true, false, false),
        crate::script::Redeem::P2shAndWitness => (true, true, false),
        crate::script::Redeem::P2shWitnessAndTaproot => (true, true, true),
    };
    [
        (
            "CHECKLOCKTIMEVERIFY",
            height >= network.bip65_height().get(),
        ),
        ("CHECKSEQUENCEVERIFY", height >= network.csv_height().get()),
        ("DERSIG", height >= network.bip66_height().get()),
        ("NULLDUMMY", height >= network.segwit_height()),
        ("P2SH", p2sh),
        ("TAPROOT", taproot),
        ("WITNESS", witness),
    ]
    .into_iter()
    .filter_map(|(name, is_active)| is_active.then_some(name))
    .collect()
}

fn script_flags_at(
    network: Network,
    height: std::num::NonZeroUsize,
    redeem: crate::script::Redeem,
) -> crate::script::ScriptFlags {
    crate::script::ScriptFlags::consensus(
        redeem,
        crate::script::EvalFlags {
            dersig: height >= network.bip66_height(),
            nulldummy: height.get() >= network.segwit_height(),
            checklocktimeverify: height >= network.bip65_height(),
            checksequenceverify: height >= network.csv_height(),
        },
    )
}

#[cfg(test)]
mod tests {
    fn position(
        network: super::Network,
        height: std::num::NonZeroUsize,
        hash: bitcoin_hashes::sha256d::Hash,
    ) -> crate::chain::BlockPosition {
        crate::chain::BlockPosition::new(network, height, hash, 0)
    }

    #[test]
    fn signet_magic_is_the_hash_of_the_challenge() {
        assert_eq!(
            super::signet_magic(&super::SIGNET_CHALLENGE_DEFAULT),
            [0x0a, 0x03, 0xcf, 0x40]
        );
        assert_eq!(super::Network::Signet.magic(), [0x0a, 0x03, 0xcf, 0x40]);
        assert_eq!(
            crate::fixtures::mutinynet().magic(),
            [0xa5, 0xdf, 0x2d, 0xcb]
        );
    }

    #[test]
    fn the_default_challenge_is_the_built_in_signet() {
        let challenge = crate::json::hex_lower(&super::SIGNET_CHALLENGE_DEFAULT);
        for text in [challenge.clone(), challenge.to_uppercase()] {
            let network = super::SignetConfig::from_hex(&text).unwrap().into_network();
            assert_eq!(network, super::Network::Signet);
        }
        assert_eq!(
            super::Network::Signet
                .signet_challenge()
                .unwrap()
                .as_slice(),
            super::SIGNET_CHALLENGE_DEFAULT
        );
    }

    #[test]
    fn a_custom_signet_keeps_the_signet_rules_without_the_built_in_peers_and_checkpoints() {
        let custom = crate::fixtures::mutinynet();
        let signet = super::Network::Signet;
        assert_ne!(custom, signet);
        assert_eq!(custom, crate::fixtures::mutinynet());
        assert_ne!(
            custom,
            super::SignetConfig::from_hex("51").unwrap().into_network()
        );
        assert_eq!(
            custom.signet_challenge().unwrap().as_slice(),
            crate::fixtures::hex(crate::fixtures::MUTINYNET_CHALLENGE)
        );
        assert_eq!(custom.dir_name(), "signet_a5df2dcb");
        assert_eq!(
            custom.cookie_path(std::path::Path::new("/tmp/elo-data")),
            std::path::Path::new("/tmp/elo-data/signet_a5df2dcb/.cookie")
        );
        assert!(custom.seeds().is_empty());
        assert!(custom.fixed_seeds().is_empty());
        assert_eq!(custom.chain_work_min(), [0; 32]);
        assert_eq!(
            custom.chain_tx_data(),
            super::ChainTxData {
                time: 0,
                tx_count: 0,
                tx_rate: 0.0,
            }
        );
        assert_eq!(super::Network::from_magic(custom.magic()), None);

        assert_eq!(custom.rpc_chain_name(), signet.rpc_chain_name());
        assert_eq!(custom.default_port(), signet.default_port());
        assert_eq!(custom.pow_limit(), signet.pow_limit());
        assert_eq!(custom.commitment_period(), signet.commitment_period());
        assert_eq!(
            custom.redownload_buffer_size(),
            signet.redownload_buffer_size()
        );
        assert_eq!(custom.bip34_height(), signet.bip34_height());
        assert_eq!(custom.segwit_height(), signet.segwit_height());
        assert_eq!(
            custom.subsidy_halving_interval(),
            signet.subsidy_halving_interval()
        );
        assert_eq!(custom.genesis_block_bytes(), signet.genesis_block_bytes());
        for network in [
            super::Network::Mainnet,
            super::Network::Testnet4,
            super::Network::Regtest,
        ] {
            assert_eq!(network.signet_challenge(), None, "{network:?}");
        }
    }

    #[test]
    fn signet_challenge_hex_is_a_spendable_script_of_bounded_size() {
        use super::SignetChallengeError;

        let longest = "51".repeat(super::SIGNET_CHALLENGE_SIZE_MAX);
        assert!(super::SignetConfig::from_hex(&longest).is_ok());
        let too_long = format!("{longest}51");
        for (text, error) in [
            ("", SignetChallengeError::Empty),
            ("5", SignetChallengeError::Hex),
            ("0x51", SignetChallengeError::Hex),
            ("51 ", SignetChallengeError::Hex),
            ("5g", SignetChallengeError::Hex),
            ("6a51", SignetChallengeError::Unspendable),
            (too_long.as_str(), SignetChallengeError::TooLong),
        ] {
            assert_eq!(super::SignetConfig::from_hex(text), Err(error));
        }
    }

    #[test]
    fn version_min_rises_at_each_height() {
        let cases = [
            (super::Network::Mainnet, 0, i32::MIN),
            (super::Network::Mainnet, 227_930, i32::MIN),
            (super::Network::Mainnet, 227_931, 2),
            (super::Network::Mainnet, 363_724, 2),
            (super::Network::Mainnet, 363_725, 3),
            (super::Network::Mainnet, 388_380, 3),
            (super::Network::Mainnet, 388_381, 4),
            (super::Network::Mainnet, usize::MAX, 4),
            (super::Network::Testnet4, 0, i32::MIN),
            (super::Network::Testnet4, 1, 4),
            (super::Network::Testnet4, usize::MAX, 4),
            (super::Network::Signet, 0, i32::MIN),
            (super::Network::Signet, 1, 4),
            (super::Network::Signet, usize::MAX, 4),
            (super::Network::Regtest, 0, i32::MIN),
            (super::Network::Regtest, 1, 4),
            (super::Network::Regtest, usize::MAX, 4),
        ];
        for (network, height, expected) in cases {
            assert_eq!(
                network.version_min(height),
                expected,
                "{network:?} {height}"
            );
        }
    }

    #[test]
    fn genesis_hashes_to_the_genesis_block_hash() {
        let cases = [
            (
                super::Network::Mainnet,
                "000000000019d6689c085ae165831e934ff763ae46a2a6c172b3f1b60a8ce26f",
            ),
            (
                super::Network::Testnet4,
                "00000000da84f2bafbbc53dee25a72ae507ff4914b867c565be350b0da8bf043",
            ),
            (
                super::Network::Signet,
                "00000008819873e925422c1ff0f99f7cc9bbb232af63a077a480a3633bee1ef6",
            ),
            (
                super::Network::Regtest,
                "0f9188f13cb7b2c71f2a335e3a4fc328bf5beb436012afca590b1a11466e2206",
            ),
        ];
        for (network, hash) in cases {
            assert_eq!(
                network.genesis().hash(),
                crate::fixtures::hash_from_display_hex(hash),
                "{network:?}"
            );
        }
    }

    #[test]
    fn activation_heights_match_core() {
        for (network, bip34, csv, segwit) in [
            (super::Network::Mainnet, 227_931, 419_328, 481_824),
            (super::Network::Testnet4, 1, 1, 1),
            (super::Network::Signet, 1, 1, 1),
            (super::Network::Regtest, 1, 1, 0),
        ] {
            assert_eq!(network.bip34_height().get(), bip34, "{network:?}");
            assert_eq!(network.csv_height().get(), csv, "{network:?}");
            assert_eq!(network.segwit_height(), segwit, "{network:?}");
        }
    }

    #[test]
    fn script_flags_turn_on_at_each_activation_height() {
        let eval_all = crate::script::EvalFlags {
            dersig: true,
            nulldummy: true,
            checklocktimeverify: true,
            checksequenceverify: true,
        };
        let all = crate::script::ScriptFlags::consensus(
            crate::script::Redeem::P2shWitnessAndTaproot,
            eval_all,
        );
        let none = crate::script::EvalFlags {
            dersig: false,
            nulldummy: false,
            checklocktimeverify: false,
            checksequenceverify: false,
        };
        let dersig = crate::script::EvalFlags {
            dersig: true,
            ..none
        };
        let cltv = crate::script::EvalFlags {
            checklocktimeverify: true,
            ..dersig
        };
        let csv = crate::script::EvalFlags {
            checksequenceverify: true,
            ..cltv
        };
        let hash = bitcoin_hashes::sha256d::Hash::from_byte_array([0x55; 32]);
        let cases = [
            (1, none),
            (363_724, none),
            (363_725, dersig),
            (388_380, dersig),
            (388_381, cltv),
            (419_327, cltv),
            (419_328, csv),
            (481_823, csv),
            (481_824, eval_all),
            (usize::MAX, eval_all),
        ];
        for (height, eval) in cases {
            assert_eq!(
                super::script_flags(position(
                    super::Network::Mainnet,
                    std::num::NonZeroUsize::new(height).unwrap(),
                    hash
                )),
                crate::script::ScriptFlags::consensus(
                    crate::script::Redeem::P2shWitnessAndTaproot,
                    eval
                ),
                "{height}"
            );
        }
        for network in [
            super::Network::Testnet4,
            super::Network::Signet,
            super::Network::Regtest,
        ] {
            assert_eq!(
                super::script_flags(position(network, std::num::NonZeroUsize::MIN, hash)),
                all,
                "{network:?}"
            );
        }
    }

    #[test]
    fn script_flag_exceptions_hold_only_for_their_mainnet_block() {
        let block_170060 = crate::fixtures::hash_from_display_hex(
            "00000000000002dc756eebf4f49723ed8d30cc28a5f108eb94b1ba88ac4f9c22",
        );
        let block_692261 = crate::fixtures::hash_from_display_hex(
            "0000000000000000000f14c35b2d841e986ab5441de8c585d5ffe55ea1e395ad",
        );
        let eval_none = crate::script::EvalFlags {
            dersig: false,
            nulldummy: false,
            checklocktimeverify: false,
            checksequenceverify: false,
        };
        let eval_all = crate::script::EvalFlags {
            dersig: true,
            nulldummy: true,
            checklocktimeverify: true,
            checksequenceverify: true,
        };
        let all = crate::script::ScriptFlags::consensus(
            crate::script::Redeem::P2shWitnessAndTaproot,
            eval_all,
        );
        for (height, hash, redeem, eval) in [
            (
                170_060,
                block_170060,
                crate::script::Redeem::Bare,
                eval_none,
            ),
            (
                692_261,
                block_692261,
                crate::script::Redeem::P2shAndWitness,
                eval_all,
            ),
        ] {
            let height = std::num::NonZeroUsize::new(height).unwrap();
            assert_eq!(
                super::script_flags(position(super::Network::Mainnet, height, hash)),
                crate::script::ScriptFlags::consensus(redeem, eval),
                "{height}"
            );
            let mut wrong = hash.to_byte_array();
            wrong[0] ^= 1;
            let wrong = bitcoin_hashes::sha256d::Hash::from_byte_array(wrong);
            let other_block = super::script_flags(position(super::Network::Mainnet, height, wrong));
            assert_eq!(
                other_block,
                crate::script::ScriptFlags::consensus(
                    crate::script::Redeem::P2shWitnessAndTaproot,
                    eval
                ),
                "{height}"
            );
            for network in [
                super::Network::Testnet4,
                super::Network::Signet,
                super::Network::Regtest,
            ] {
                assert_eq!(
                    super::script_flags(position(network, height, hash)),
                    all,
                    "{network:?}"
                );
            }
        }
    }

    #[test]
    fn subsidy_halving_intervals_and_bip30_exceptions_match_core() {
        for (network, interval) in [
            (super::Network::Mainnet, 210_000),
            (super::Network::Testnet4, 210_000),
            (super::Network::Signet, 210_000),
            (super::Network::Regtest, 150),
        ] {
            assert_eq!(
                network.subsidy_halving_interval().get(),
                interval,
                "{network:?}"
            );
        }

        let block_91842 = crate::fixtures::hash_from_display_hex(
            "00000000000a4d0a398161ffc163c503763b1f4360639393e0e4c8e300e0caec",
        );
        let block_91880 = crate::fixtures::hash_from_display_hex(
            "00000000000743f190a18c5577a3c2d2a1f610ae9601ac046a38084ccb7cd721",
        );
        for (height, hash) in [(91_842, block_91842), (91_880, block_91880)] {
            let nz = std::num::NonZeroUsize::new(height).unwrap();
            assert!(super::is_bip30_repeat(position(
                super::Network::Mainnet,
                nz,
                hash
            )));
            assert!(!super::is_bip30_repeat(position(
                super::Network::Mainnet,
                std::num::NonZeroUsize::new(height - 1).unwrap(),
                hash
            )));
            let mut wrong = hash.to_byte_array();
            wrong[0] ^= 1;
            let wrong = bitcoin_hashes::sha256d::Hash::from_byte_array(wrong);
            assert!(!super::is_bip30_repeat(position(
                super::Network::Mainnet,
                nz,
                wrong
            )));
            for network in [
                super::Network::Testnet4,
                super::Network::Signet,
                super::Network::Regtest,
            ] {
                assert!(
                    !super::is_bip30_repeat(position(network, nz, hash)),
                    "{network:?}"
                );
            }
        }

        let bip34_hash = crate::fixtures::hash_from_display_hex(
            "000000000000024b89b42a942fe0d9fea3bb44ab7bd1b19115dd6a759c0808b8",
        );
        let mut wrong_bip34_hash = bip34_hash.to_byte_array();
        wrong_bip34_hash[0] ^= 1;
        let wrong_bip34_hash = bitcoin_hashes::sha256d::Hash::from_byte_array(wrong_bip34_hash);
        let bip34_h = super::Network::Mainnet.bip34_height().get();
        let limit_h = super::BIP34_IMPLIES_BIP30_LIMIT.get();
        let nz = |h| std::num::NonZeroUsize::new(h).unwrap();
        assert!(!super::Network::Mainnet.bip34_implies_bip30(nz(bip34_h - 1), |_| bip34_hash));
        assert!(!super::Network::Mainnet.bip34_implies_bip30(nz(bip34_h), |_| bip34_hash));
        assert!(
            super::Network::Mainnet.bip34_implies_bip30(nz(bip34_h + 1), |ancestor| {
                assert_eq!(ancestor, super::Network::Mainnet.bip34_height());
                bip34_hash
            })
        );
        assert!(
            !super::Network::Mainnet.bip34_implies_bip30(nz(bip34_h + 1), |_| wrong_bip34_hash)
        );
        assert!(super::Network::Mainnet.bip34_implies_bip30(nz(limit_h - 1), |_| bip34_hash));
        assert!(!super::Network::Mainnet.bip34_implies_bip30(nz(limit_h), |_| bip34_hash));
        assert!(!super::Network::Mainnet.bip34_implies_bip30(nz(limit_h + 1), |_| bip34_hash));
        for network in [
            super::Network::Testnet4,
            super::Network::Signet,
            super::Network::Regtest,
        ] {
            assert!(
                network.bip34_implies_bip30(nz(1), |_| unreachable!("unused for non-mainnet")),
                "{network:?}"
            );
            assert!(
                network
                    .bip34_implies_bip30(nz(limit_h), |_| unreachable!("unused for non-mainnet")),
                "{network:?}"
            );
        }
    }

    #[test]
    fn each_network_has_a_distinct_directory_name() {
        for (network, expected) in [
            (super::Network::Mainnet, "mainnet"),
            (super::Network::Testnet4, "testnet4"),
            (super::Network::Signet, "signet"),
            (super::Network::Regtest, "regtest"),
        ] {
            assert_eq!(network.dir_name(), expected);
        }
    }

    #[test]
    fn genesis_output_script_matches_genesis_coinbase_merkle_root() {
        let standard_timestamp =
            b"The Times 03/Jan/2009 Chancellor on brink of second bailout for banks";
        let testnet4_timestamp =
            b"03/May/2024 000000000000000000001ebd58c244970b3aa9d783bb001011fbe8ea8e98e00e";
        for (network, timestamp) in [
            (super::Network::Mainnet, standard_timestamp.as_slice()),
            (super::Network::Signet, standard_timestamp.as_slice()),
            (super::Network::Regtest, standard_timestamp.as_slice()),
            (super::Network::Testnet4, testnet4_timestamp.as_slice()),
        ] {
            let mut script_sig = vec![0x04, 0xff, 0xff, 0x00, 0x1d, 0x01, 0x04];
            if timestamp.len() >= 0x4c {
                script_sig.push(0x4c);
            }
            script_sig.push(u8::try_from(timestamp.len()).unwrap());
            script_sig.extend_from_slice(timestamp);
            let coinbase = crate::transaction::Transaction::new(
                1,
                vec![crate::transaction::TxIn {
                    previous_output: crate::transaction::OutPoint {
                        txid: bitcoin_hashes::sha256d::Hash::from_byte_array([0; 32]),
                        vout: u32::MAX,
                    },
                    script_sig,
                    sequence: u32::MAX,
                    witness: crate::transaction::Witness::default(),
                }],
                vec![crate::transaction::TxOut {
                    value: 5_000_000_000,
                    script_pubkey: network.genesis_output_script().to_vec(),
                }],
                0,
            )
            .unwrap();
            assert_eq!(
                coinbase.txid().to_byte_array(),
                network.genesis().merkle_root,
                "{network:?}"
            );
            let raw = network.genesis_block_bytes();
            let decoded = crate::block::Block::decode_exact(&raw).unwrap();
            assert_eq!(decoded.header, network.genesis(), "{network:?}");
            let transactions = decoded.transactions.as_ref().unwrap();
            assert_eq!(transactions.len(), 1, "{network:?}");
            assert_eq!(transactions.first, coinbase, "{network:?}");
        }
    }

    #[test]
    fn rpc_chain_name_and_cookie_path_match_network_layout() {
        let datadir = std::path::Path::new("/tmp/elo-data");
        for (network, rpc_name, cookie) in [
            (super::Network::Mainnet, "main", "/tmp/elo-data/.cookie"),
            (
                super::Network::Testnet4,
                "testnet4",
                "/tmp/elo-data/testnet4/.cookie",
            ),
            (
                super::Network::Signet,
                "signet",
                "/tmp/elo-data/signet/.cookie",
            ),
            (
                super::Network::Regtest,
                "regtest",
                "/tmp/elo-data/regtest/.cookie",
            ),
        ] {
            assert_eq!(network.rpc_chain_name(), rpc_name);
            assert_eq!(
                network.cookie_path(datadir),
                std::path::PathBuf::from(cookie)
            );
        }
    }

    #[test]
    fn chain_tx_data_has_checkpoints_for_live_networks_and_a_rate_only_for_regtest() {
        for network in [
            super::Network::Mainnet,
            super::Network::Testnet4,
            super::Network::Signet,
        ] {
            let data = network.chain_tx_data();
            assert!(data.time > 0, "{network:?}");
            assert!(data.tx_count > 0, "{network:?}");
            assert!(data.tx_rate.is_finite(), "{network:?}");
            assert!(data.tx_rate > 0.0, "{network:?}");
        }
        let regtest = super::Network::Regtest.chain_tx_data();
        assert_eq!(regtest.time, 0);
        assert_eq!(regtest.tx_count, 0);
        assert_eq!(regtest.tx_rate, 0.001);
    }

    #[test]
    fn from_magic_round_trips_all_known_networks_and_rejects_unknown() {
        for network in [
            super::Network::Mainnet,
            super::Network::Testnet4,
            super::Network::Signet,
            super::Network::Regtest,
        ] {
            assert_eq!(super::Network::from_magic(network.magic()), Some(network));
        }
        assert_eq!(super::Network::from_magic([0xde, 0xad, 0xbe, 0xef]), None);
        assert_eq!(super::Network::from_magic([0, 0, 0, 0]), None);
    }

    #[test]
    fn fixed_seeds_are_unique_routable_and_use_each_network_default_port() {
        assert!(super::Network::Regtest.fixed_seeds().is_empty());
        let mut per_network = Vec::new();
        for network in [
            super::Network::Mainnet,
            super::Network::Testnet4,
            super::Network::Signet,
        ] {
            let seeds = network.fixed_seeds();
            assert!(!seeds.is_empty(), "{network:?}");
            let mut seen = std::collections::BTreeSet::new();
            let mut v4_count = 0_usize;
            let mut v6_count = 0_usize;
            for &addr in seeds {
                assert_eq!(
                    addr.port(),
                    network.default_port().get(),
                    "{network:?} {addr}"
                );
                assert!(
                    crate::addrman::is_acceptable(addr, network),
                    "{network:?} {addr}"
                );
                assert!(crate::net::PeerAddress::new(addr).is_some(), "{addr}");
                assert!(seen.insert(addr), "duplicate fixed seed {addr}");
                match addr.ip() {
                    std::net::IpAddr::V4(_) => v4_count += 1,
                    std::net::IpAddr::V6(_) => v6_count += 1,
                }
            }
            assert!(v4_count > 0, "{network:?}");
            assert!(v6_count > 0, "{network:?}");
            per_network.push(seeds);
        }
        assert_ne!(per_network[0], per_network[1]);
        assert_ne!(per_network[0], per_network[2]);
        assert_ne!(per_network[1], per_network[2]);
    }

    #[test]
    fn assumeutxo_mainnet_and_signet_parameters_match_bitcoin_core() {
        let mainnet = super::Network::Mainnet
            .assumeutxo_for_height(840_000)
            .expect("mainnet height 840_000 assumeutxo parameters");
        assert_eq!(
            *mainnet,
            super::AssumeUtxoData {
                height: 840_000,
                block_hash: crate::fixtures::hash_from_display_hex(
                    "0000000000000000000320283a032748cef8227873ff4872689bf23f1cda83a5",
                )
                .to_byte_array(),
                hash_serialized_3: crate::fixtures::hash_from_display_hex(
                    "a2a5521b1b5ab65f67818e5e8eccabb7171a517f9e2382208f77687310768f96",
                )
                .to_byte_array(),
                chain_tx_count: 991_032_194,
            }
        );

        let signet = super::Network::Signet
            .assumeutxo_for_height(160_000)
            .expect("signet height 160_000 assumeutxo parameters");
        assert_eq!(
            *signet,
            super::AssumeUtxoData {
                height: 160_000,
                block_hash: crate::fixtures::hash_from_display_hex(
                    "0000003ca3c99aff040f2563c2ad8f8ec88bd0fd6b8f0895cfaf1ef90353a62c",
                )
                .to_byte_array(),
                hash_serialized_3: crate::fixtures::hash_from_display_hex(
                    "fe0a44309b74d6b5883d246cb419c6221bcccf0b308c9b59b7d70783dbdf928a",
                )
                .to_byte_array(),
                chain_tx_count: 2_289_496,
            }
        );
    }
}
