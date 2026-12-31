pub(crate) const TRIED_BUCKET_COUNT: usize = 256;

const _: () = assert!(TRIED_BUCKET_COUNT == 1 << 8);

pub(crate) const NEW_BUCKET_COUNT: usize = 1_024;

const _: () = assert!(NEW_BUCKET_COUNT == 1 << 10);

pub(crate) const BUCKET_SIZE: usize = 64;

const _: () = assert!(BUCKET_SIZE == 1 << 6);

pub(crate) const TRIED_CAPACITY: usize = TRIED_BUCKET_COUNT * BUCKET_SIZE;

const _: () = assert!(TRIED_CAPACITY == 16_384);

pub(crate) const NEW_CAPACITY: usize = NEW_BUCKET_COUNT * BUCKET_SIZE;

const _: () = assert!(NEW_CAPACITY == 65_536);

pub(crate) const TRIED_BUCKETS_PER_GROUP: u64 = 8;

const _: () = assert!(TRIED_BUCKETS_PER_GROUP >= 1);

pub(crate) const NEW_BUCKETS_PER_SOURCE_GROUP: u64 = 64;

const _: () = assert!(NEW_BUCKETS_PER_SOURCE_GROUP >= 1);

pub(crate) const NEW_BUCKETS_PER_ADDRESS: usize = 8;

const _: () = assert!(NEW_BUCKETS_PER_ADDRESS >= 1);
const _: () = assert!(NEW_BUCKETS_PER_ADDRESS <= u8::MAX as usize);
const _: () = assert!(NEW_BUCKETS_PER_ADDRESS < u64::BITS as usize);

pub(crate) const HORIZON_SECS: u64 = 2_592_000;
pub(crate) const FUTURE_MARGIN_SECS: u64 = 600;
pub(crate) const RECENT_TRY_GRACE_SECS: u64 = 60;
pub(crate) const RECENT_TRY_DEPRIORITIZE_SECS: u64 = 600;
pub(crate) const RETRIES: u32 = 3;
pub(crate) const MAX_FAILURES: u32 = 10;
pub(crate) const MIN_FAIL_SECS: u64 = 604_800;
pub(crate) const REPLACEMENT_SECS: u64 = 14_400;
pub(crate) const TEST_WINDOW_SECS: u64 = 2_400;
pub(crate) const COLLISION_TRY_GRACE_SECS: u64 = 60;
pub(crate) const TRIED_COLLISIONS_MAX: usize = 10;

pub const SAVE_INTERVAL: std::time::Duration = std::time::Duration::from_mins(15);
pub const ADDR_TIME_PENALTY_SECS: u64 = 7_200;

const FILENAME: &str = "addrman.dat";
const FILENAME_TMP: &str = "addrman.dat.tmp";
const FILE_MAGIC: [u8; crate::peer_file::MAGIC_LEN] = *b"ELOADDR2";
const HEADER_BYTES_MIN: usize = crate::peer_file::ENVELOPE_HEADER_LEN + 32 + 1 + 4 + 4;
const HEADER_BYTES_MAX: usize = HEADER_BYTES_MIN + 8;
const ENTRY_COMMON_FIXED_BYTES: usize =
    size_of::<u16>() + size_of::<u64>() + size_of::<u64>() + 1 + size_of::<u32>();
const ENTRY_COMMON_BYTES_MIN: usize = crate::net::NetAddr::ENCODED_IPV4_LEN
    + crate::net::NetAddr::ENCODED_IPV4_LEN
    + ENTRY_COMMON_FIXED_BYTES;
const ENTRY_COMMON_BYTES_MAX: usize = crate::net::NetAddr::ENCODED_TORV3_LEN
    + crate::net::NetAddr::ENCODED_TORV3_LEN
    + ENTRY_COMMON_FIXED_BYTES
    + 3 * size_of::<u64>();
const NEW_ENTRY_FIXED_BYTES_MAX: usize = ENTRY_COMMON_BYTES_MAX + 1;
const FILE_BYTES_MIN: usize = HEADER_BYTES_MIN + crate::peer_file::CHECKSUM_LEN;
const FILE_BYTES_MAX: usize = HEADER_BYTES_MAX
    + TRIED_CAPACITY * ENTRY_COMMON_BYTES_MAX
    + NEW_CAPACITY * NEW_ENTRY_FIXED_BYTES_MAX
    + NEW_CAPACITY * size_of::<u16>()
    + crate::peer_file::CHECKSUM_LEN;

const FLAG_LAST_TRY: u8 = 0x01;
const FLAG_LAST_COUNT_ATTEMPT: u8 = 0x02;
const FLAG_LAST_SUCCESS: u8 = 0x04;
const FLAGS_KNOWN_MASK: u8 = 0x07;

const ADDR_TIME_MIN_SECS: u64 = 100_000_000;
const ADDR_TIME_FALLBACK_AGE_SECS: u64 = 5 * 86_400;
const RANDOM_SOURCE: &str = "/dev/urandom";

const ONLINE_WINDOW_SECS: u64 = 86_400;
const UPDATE_INTERVAL_ONLINE_SECS: u64 = 3_600;
const UPDATE_INTERVAL_OFFLINE_SECS: u64 = 86_400;
const CONNECTED_UPDATE_INTERVAL_SECS: u64 = 1_200;
const CHANCE_SCALE: u64 = 1_000_000;
const CHANCE_ATTEMPTS_CAP: u32 = 8;
const SELECT_ITERS_MAX: usize = 4_096;
const SELECT_INELIGIBLE_MAX: usize = 16;
const NETWORK_COUNT: usize = 3;
const ALL_NETWORKS: [crate::addr_relay::AddrNetwork; NETWORK_COUNT] = [
    crate::addr_relay::AddrNetwork::Ipv4,
    crate::addr_relay::AddrNetwork::Ipv6,
    crate::addr_relay::AddrNetwork::Onion,
];

const _: () = assert!(BUCKET_SIZE == u64::BITS as usize);
const _: () = assert!(SELECT_INELIGIBLE_MAX > 0);
const _: () = assert!(network_index(ALL_NETWORKS[0]) == 0);
const _: () = assert!(network_index(ALL_NETWORKS[1]) == 1);
const _: () = assert!(network_index(ALL_NETWORKS[2]) == 2);
const _: () = assert!(REPLACEMENT_SECS == 14_400);
const _: () = assert!(TEST_WINDOW_SECS == 2_400);
const _: () = assert!(TRIED_COLLISIONS_MAX == 10);
const _: () = assert!(SELECT_ITERS_MAX >= NEW_BUCKET_COUNT);
const _: () = assert!(HEADER_BYTES_MIN == 53);
const _: () = assert!(HEADER_BYTES_MAX == 61);
const _: () = assert!(ENTRY_COMMON_FIXED_BYTES == 23);
const _: () = assert!(ENTRY_COMMON_BYTES_MIN == 33);
const _: () = assert!(ENTRY_COMMON_BYTES_MAX == 113);
const _: () = assert!(FILE_BYTES_MIN == 85);
const _: () = assert!(FILE_BYTES_MAX == 9_453_661);
const _: () = assert!(NEW_BUCKET_COUNT <= u16::MAX as usize);
const _: () = assert!(BUCKET_SIZE <= u8::MAX as usize);
const _: () = assert!(TRIED_CAPACITY <= u32::MAX as usize);
const _: () = assert!(NEW_CAPACITY <= u32::MAX as usize);
const _: () = assert!((TRIED_CAPACITY + NEW_CAPACITY).checked_mul(100).is_some());
const _: () = assert!(SAVE_INTERVAL.as_secs() == 900);
const _: () = assert!(ADDR_TIME_FALLBACK_AGE_SECS == 432_000);
const _: () = assert!(FLAG_LAST_TRY == 1 << 0);
const _: () = assert!(FLAG_LAST_COUNT_ATTEMPT == 1 << 1);
const _: () = assert!(FLAG_LAST_SUCCESS == 1 << 2);
const _: () =
    assert!(FLAGS_KNOWN_MASK == (FLAG_LAST_TRY | FLAG_LAST_COUNT_ATTEMPT | FLAG_LAST_SUCCESS));

pub trait AddrRng {
    fn next_u64(&mut self) -> u64;
}

pub fn random_secret_key() -> Result<[u8; 32], std::io::Error> {
    let mut key = [0_u8; 32];
    let mut source = std::fs::File::open(RANDOM_SOURCE)?;
    std::io::Read::read_exact(&mut source, &mut key)?;
    Ok(key)
}

#[derive(Clone, Copy, Debug)]
pub struct SystemAddrRng(u64);

impl SystemAddrRng {
    pub fn from_urandom() -> Result<Self, std::io::Error> {
        let mut bytes = [0_u8; size_of::<u64>()];
        let mut source = std::fs::File::open(RANDOM_SOURCE)?;
        std::io::Read::read_exact(&mut source, &mut bytes)?;
        Ok(Self(u64::from_le_bytes(bytes)))
    }

    #[cfg(test)]
    pub(crate) const fn from_seed(seed: u64) -> Self {
        Self(seed)
    }
}

impl AddrRng for SystemAddrRng {
    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }
}

pub fn sanitize_addr_time(raw_time: u32, now: u64) -> u64 {
    let time = u64::from(raw_time);
    if time <= ADDR_TIME_MIN_SECS || time > now.saturating_add(FUTURE_MARGIN_SECS) {
        now.saturating_sub(ADDR_TIME_FALLBACK_AGE_SECS)
    } else {
        time
    }
}

pub fn is_acceptable_services(services: u64) -> bool {
    services != crate::protocol::ServiceFlags::ALL_BITS.bits()
}

pub fn is_acceptable(
    addr: impl Into<crate::net::NetSocketAddr>,
    network: crate::chainparams::Network,
) -> bool {
    let addr = addr.into();
    if addr.port() == 0 {
        return false;
    }
    match addr.addr().to_canonical() {
        crate::net::NetAddr::TorV3(pubkey) => pubkey != [0_u8; crate::net::TORV3_PUBKEY_LEN],
        crate::net::NetAddr::V4(v4) => {
            let ip = std::net::IpAddr::V4(v4);
            if ip.is_unspecified() {
                return false;
            }
            match network {
                crate::chainparams::Network::Regtest => true,
                crate::chainparams::Network::Mainnet
                | crate::chainparams::Network::Testnet4
                | crate::chainparams::Network::Signet
                | crate::chainparams::Network::CustomSignet(_) => !crate::net::is_reserved(ip),
            }
        }
        crate::net::NetAddr::V6(v6) => {
            let ip = std::net::IpAddr::V6(v6);
            if ip.is_unspecified() {
                return false;
            }
            match network {
                crate::chainparams::Network::Regtest => true,
                crate::chainparams::Network::Mainnet
                | crate::chainparams::Network::Testnet4
                | crate::chainparams::Network::Signet
                | crate::chainparams::Network::CustomSignet(_) => !crate::net::is_reserved(ip),
            }
        }
    }
}

fn pick_index(draw: u64, len: usize) -> usize {
    let bound = u64::try_from(len).unwrap_or(1);
    usize::try_from(draw % bound).unwrap_or(0)
}

fn canonical_socket(addr: impl Into<crate::net::NetSocketAddr>) -> crate::net::NetSocketAddr {
    addr.into().to_canonical()
}

fn encode_addr_key(addr: crate::net::NetSocketAddr) -> ([u8; 35], usize) {
    let port_bytes = addr.port().to_be_bytes();
    let mut out = [0_u8; 35];
    match addr.addr().to_canonical() {
        crate::net::NetAddr::V4(v4) => {
            out[..16].copy_from_slice(&v4.to_ipv6_mapped().octets());
            out[16..18].copy_from_slice(&port_bytes);
            (out, 18)
        }
        crate::net::NetAddr::V6(v6) => {
            out[..16].copy_from_slice(&v6.octets());
            out[16..18].copy_from_slice(&port_bytes);
            (out, 18)
        }
        crate::net::NetAddr::TorV3(pubkey) => {
            out[0] = crate::net::NetAddr::KIND_TORV3;
            out[1..33].copy_from_slice(&pubkey);
            out[33..35].copy_from_slice(&port_bytes);
            (out, 35)
        }
    }
}

fn cheap_hash(parts: &[&[u8]]) -> u64 {
    let mut engine = bitcoin_hashes::sha256d::Hash::engine();
    for part in parts {
        bitcoin_hashes::HashEngine::input(&mut engine, part);
    }
    let digest = bitcoin_hashes::sha256d::Hash::from_engine(engine).to_byte_array();
    u64::from_le_bytes([
        digest[0], digest[1], digest[2], digest[3], digest[4], digest[5], digest[6], digest[7],
    ])
}

fn tried_bucket(
    secret: &[u8; 32],
    addr: crate::net::NetSocketAddr,
    group: crate::netgroup::NetGroup,
) -> usize {
    let (addr_key, addr_key_len) = encode_addr_key(addr);
    let group_bytes = group.to_bytes();
    let hash1 = cheap_hash(&[secret, &addr_key[..addr_key_len]]);
    let slot = (hash1 % TRIED_BUCKETS_PER_GROUP).to_le_bytes();
    let hash2 = cheap_hash(&[secret, &group_bytes, &slot]);
    let bucket_count = u64::try_from(TRIED_BUCKET_COUNT).unwrap_or(256);
    usize::try_from(hash2 % bucket_count).unwrap_or(0)
}

fn new_bucket(
    secret: &[u8; 32],
    addr_group: crate::netgroup::NetGroup,
    source_group: crate::netgroup::NetGroup,
) -> usize {
    let addr_bytes = addr_group.to_bytes();
    let source_bytes = source_group.to_bytes();
    let hash1 = cheap_hash(&[secret, &addr_bytes, &source_bytes]);
    let slot = (hash1 % NEW_BUCKETS_PER_SOURCE_GROUP).to_le_bytes();
    let hash2 = cheap_hash(&[secret, &source_bytes, &slot]);
    let bucket_count = u64::try_from(NEW_BUCKET_COUNT).unwrap_or(1_024);
    usize::try_from(hash2 % bucket_count).unwrap_or(0)
}

fn bucket_position(
    secret: &[u8; 32],
    is_new: bool,
    bucket: usize,
    addr: crate::net::NetSocketAddr,
) -> usize {
    let tag: [u8; 1] = if is_new { *b"N" } else { *b"K" };
    let bucket_u32 = u32::try_from(bucket).unwrap_or(0).to_le_bytes();
    let (addr_key, addr_key_len) = encode_addr_key(addr);
    let hash = cheap_hash(&[secret, &tag, &bucket_u32, &addr_key[..addr_key_len]]);
    let bucket_size = u64::try_from(BUCKET_SIZE).unwrap_or(64);
    usize::try_from(hash % bucket_size).unwrap_or(0)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
struct AddrId(u64);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Table {
    New { refs: std::num::NonZeroU8 },
    Tried,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AddrEntry {
    pub addr: crate::net::NetSocketAddr,
    pub services: u64,
    pub source: crate::net::NetAddr,
    pub last_seen: u64,
    pub last_try: Option<u64>,
    pub last_count_attempt: Option<u64>,
    pub last_success: Option<u64>,
    pub attempts: u32,
    pub table: Table,
}

impl AddrEntry {
    pub fn is_terrible(&self, now: u64) -> bool {
        if let Some(last_try) = self.last_try
            && now.saturating_sub(last_try) <= RECENT_TRY_GRACE_SECS
        {
            return false;
        }
        if self.last_seen > now.saturating_add(FUTURE_MARGIN_SECS) {
            return true;
        }
        if now.saturating_sub(self.last_seen) > HORIZON_SECS {
            return true;
        }
        match self.last_success {
            None => self.attempts >= RETRIES,
            Some(last_success) => {
                now.saturating_sub(last_success) > MIN_FAIL_SECS && self.attempts >= MAX_FAILURES
            }
        }
    }

    pub fn chance_scaled(&self, now: u64) -> u64 {
        let mut chance = CHANCE_SCALE;
        if let Some(last_try) = self.last_try
            && now.saturating_sub(last_try) < RECENT_TRY_DEPRIORITIZE_SECS
        {
            chance /= 100;
        }
        let capped = self.attempts.min(CHANCE_ATTEMPTS_CAP);
        for _ in 0..capped {
            chance = chance.saturating_mul(66) / 100;
        }
        chance
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DecodeError {
    TooShort,
    TooLarge,
    BadMagic,
    WrongNetwork,
    ChecksumMismatch,
    InvalidFlag(u8),
    TooManyTried(u32),
    TooManyNew(u32),
    InvalidKind(u8),
    InvalidAddress,
    InvalidServices,
    DuplicateAddress,
    InvalidRefs(u8),
    InvalidBucket(u16),
    UnsortedBucket,
    BucketCollision,
    TrailingBytes,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LoadOutcome {
    Loaded,
    Missing,
    Corrupt,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct BucketRefCount(std::num::NonZeroU8);

impl BucketRefCount {
    fn new(refs: std::num::NonZeroU8) -> Self {
        assert!(usize::from(refs.get()) <= NEW_BUCKETS_PER_ADDRESS);
        Self(refs)
    }

    fn get(self) -> u8 {
        self.0.get()
    }

    fn as_usize(self) -> usize {
        let count = usize::from(self.0.get());
        assert!(count <= NEW_BUCKETS_PER_ADDRESS);
        count
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct SnapshotEntry {
    addr: crate::net::NetSocketAddr,
    services: u64,
    source: crate::net::NetAddr,
    last_seen: u64,
    last_try: Option<u64>,
    last_count_attempt: Option<u64>,
    last_success: Option<u64>,
    attempts: u32,
}

impl From<&AddrEntry> for SnapshotEntry {
    fn from(entry: &AddrEntry) -> Self {
        Self {
            addr: entry.addr,
            services: entry.services,
            source: entry.source,
            last_seen: entry.last_seen,
            last_try: entry.last_try,
            last_count_attempt: entry.last_count_attempt,
            last_success: entry.last_success,
            attempts: entry.attempts,
        }
    }
}

mod record {
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub(super) struct NewPlacement {
        bucket: u16,
        pos: u8,
    }

    impl NewPlacement {
        const ZERO: Self = Self { bucket: 0, pos: 0 };

        pub(super) fn new(bucket: usize, pos: usize) -> Self {
            assert!(bucket < super::NEW_BUCKET_COUNT);
            assert!(pos < super::BUCKET_SIZE);
            Self {
                bucket: u16::try_from(bucket).expect("NEW_BUCKET_COUNT fits in u16"),
                pos: u8::try_from(pos).expect("BUCKET_SIZE fits in u8"),
            }
        }

        pub(super) fn bucket(self) -> usize {
            let bucket = usize::from(self.bucket);
            assert!(bucket < super::NEW_BUCKET_COUNT);
            bucket
        }

        pub(super) fn pos(self) -> usize {
            let pos = usize::from(self.pos);
            assert!(pos < super::BUCKET_SIZE);
            pos
        }
    }

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub(super) struct NewBuckets {
        refs: super::BucketRefCount,
        buckets: [u16; super::NEW_BUCKETS_PER_ADDRESS],
    }

    impl NewBuckets {
        pub(super) fn refs(&self) -> super::BucketRefCount {
            self.refs
        }

        pub(super) fn as_slice(&self) -> &[u16] {
            let ref_count = self.refs.as_usize();
            let active = &self.buckets[..ref_count];
            assert!(active.is_sorted_by(|a, b| a < b));
            assert!(
                active
                    .iter()
                    .all(|&bucket| usize::from(bucket) < super::NEW_BUCKET_COUNT)
            );
            assert!(self.buckets[ref_count..].iter().all(|&bucket| bucket == 0));
            active
        }
    }

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub(super) struct NewPlacements {
        slots: [NewPlacement; super::NEW_BUCKETS_PER_ADDRESS],
        len: u8,
    }

    impl NewPlacements {
        pub(super) const EMPTY: Self = Self {
            slots: [NewPlacement::ZERO; super::NEW_BUCKETS_PER_ADDRESS],
            len: 0,
        };

        pub(super) fn single(placement: NewPlacement) -> Self {
            let mut placements = Self::EMPTY;
            placements.insert(placement);
            assert_eq!(placements.len(), 1);
            placements
        }

        pub(super) fn len(&self) -> usize {
            let len = usize::from(self.len);
            assert!(len <= super::NEW_BUCKETS_PER_ADDRESS);
            len
        }

        pub(super) fn is_empty(&self) -> bool {
            self.len() == 0
        }

        pub(super) fn as_slice(&self) -> &[NewPlacement] {
            &self.slots[..self.len()]
        }

        pub(super) fn buckets(&self) -> NewBuckets {
            let active = self.as_slice();
            let refs = std::num::NonZeroU8::new(self.len)
                .expect("cannot build snapshot buckets from empty new placements");
            assert!(active.is_sorted_by(|a, b| a.bucket < b.bucket));
            let mut buckets = [0_u16; super::NEW_BUCKETS_PER_ADDRESS];
            for (slot, placement) in buckets.iter_mut().zip(active) {
                assert!(usize::from(placement.bucket) < super::NEW_BUCKET_COUNT);
                *slot = placement.bucket;
            }
            let result = NewBuckets {
                refs: super::BucketRefCount::new(refs),
                buckets,
            };
            assert_eq!(result.as_slice().len(), active.len());
            result
        }

        pub(super) fn insert(&mut self, placement: NewPlacement) {
            assert!(usize::from(placement.bucket) < super::NEW_BUCKET_COUNT);
            assert!(usize::from(placement.pos) < super::BUCKET_SIZE);
            let len = self.len();
            assert!(len < super::NEW_BUCKETS_PER_ADDRESS);
            let Err(insert_index) =
                self.slots[..len].binary_search_by_key(&placement.bucket, |p| p.bucket)
            else {
                panic!("duplicate new placement for bucket {}", placement.bucket);
            };
            self.slots.copy_within(insert_index..len, insert_index + 1);
            self.slots[insert_index] = placement;
            self.len += 1;
            assert!(self.as_slice().is_sorted_by(|a, b| a.bucket < b.bucket));
            assert!(
                self.slots[self.len()..]
                    .iter()
                    .all(|&slot| slot == NewPlacement::ZERO)
            );
        }

        pub(super) fn remove(&mut self, placement: NewPlacement) {
            assert!(usize::from(placement.bucket) < super::NEW_BUCKET_COUNT);
            assert!(usize::from(placement.pos) < super::BUCKET_SIZE);
            let len = self.len();
            assert!(len > 0);
            let Ok(remove_index) =
                self.slots[..len].binary_search_by_key(&placement.bucket, |p| p.bucket)
            else {
                panic!("missing new placement for bucket {}", placement.bucket);
            };
            assert_eq!(self.slots[remove_index].pos, placement.pos);
            self.slots.copy_within(remove_index + 1..len, remove_index);
            self.slots[len - 1] = NewPlacement::ZERO;
            self.len -= 1;
            assert!(self.as_slice().is_sorted_by(|a, b| a.bucket < b.bucket));
            assert!(
                self.slots[self.len()..]
                    .iter()
                    .all(|&slot| slot == NewPlacement::ZERO)
            );
        }
    }

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub(super) enum NewRemoval {
        Remaining,
        Last,
    }

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub(super) enum EntryPlacements<'a> {
        Tried,
        New(&'a [NewPlacement]),
    }

    #[derive(Clone, Copy, Debug)]
    pub(super) struct EntryRecord {
        entry: super::AddrEntry,
        new_placements: NewPlacements,
    }

    impl EntryRecord {
        pub(super) fn tried(entry: super::AddrEntry) -> Self {
            assert_eq!(entry.table, super::Table::Tried);
            Self {
                entry,
                new_placements: NewPlacements::EMPTY,
            }
        }

        pub(super) fn new(entry: super::AddrEntry, new_placements: NewPlacements) -> Self {
            let super::Table::New { refs } = entry.table else {
                panic!("new record must be in Table::New");
            };
            let refs = super::BucketRefCount::new(refs);
            assert_eq!(new_placements.len(), refs.as_usize());
            assert!(
                new_placements
                    .as_slice()
                    .is_sorted_by(|a, b| a.bucket < b.bucket)
            );
            Self {
                entry,
                new_placements,
            }
        }

        pub(super) fn entry(&self) -> &super::AddrEntry {
            &self.entry
        }

        pub(super) fn placements(&self) -> EntryPlacements<'_> {
            match self.entry.table {
                super::Table::Tried => {
                    assert!(self.new_placements.is_empty());
                    EntryPlacements::Tried
                }
                super::Table::New { refs } => {
                    let refs = super::BucketRefCount::new(refs);
                    let placements = self.new_placements.as_slice();
                    assert_eq!(placements.len(), refs.as_usize());
                    EntryPlacements::New(placements)
                }
            }
        }

        pub(super) fn new_buckets(&self) -> NewBuckets {
            let super::Table::New { refs } = self.entry.table else {
                panic!("tried record has no new buckets");
            };
            let refs = super::BucketRefCount::new(refs);
            assert_eq!(self.new_placements.len(), refs.as_usize());
            self.new_placements.buckets()
        }

        pub(super) fn set_last_seen(&mut self, last_seen: u64) {
            self.entry.last_seen = last_seen;
        }

        pub(super) fn set_services(&mut self, services: u64) {
            assert!(super::is_acceptable_services(services));
            self.entry.services = services;
        }

        pub(super) fn record_good(&mut self, now: u64) -> super::Table {
            self.entry.last_success = Some(now);
            self.entry.last_try = Some(now);
            self.entry.attempts = 0;
            self.entry.table
        }

        pub(super) fn record_attempt(
            &mut self,
            count_failure: bool,
            last_good: Option<u64>,
            now: u64,
        ) {
            self.entry.last_try = Some(now);
            let failure_uncounted =
                self.entry
                    .last_count_attempt
                    .is_none_or(|last_count_attempt| {
                        last_good.is_some_and(|last_good| last_count_attempt < last_good)
                    });
            if count_failure && failure_uncounted {
                self.entry.last_count_attempt = Some(now);
                self.entry.attempts = self.entry.attempts.saturating_add(1);
            }
        }

        pub(super) fn add_new_placement(&mut self, placement: NewPlacement) {
            let super::Table::New { refs } = self.entry.table else {
                panic!("cannot add new placement to tried record");
            };
            assert_eq!(self.new_placements.len(), usize::from(refs.get()));
            assert!(usize::from(refs.get()) < super::NEW_BUCKETS_PER_ADDRESS);
            self.new_placements.insert(placement);
            let next_refs = refs
                .checked_add(1)
                .expect("NEW_BUCKETS_PER_ADDRESS fits in NonZeroU8");
            assert_eq!(self.new_placements.len(), usize::from(next_refs.get()));
            self.entry.table = super::Table::New { refs: next_refs };
        }

        pub(super) fn remove_new_placement(&mut self, placement: NewPlacement) -> NewRemoval {
            let super::Table::New { refs } = self.entry.table else {
                panic!("new slot holds a tried entry");
            };
            assert_eq!(self.new_placements.len(), usize::from(refs.get()));
            match std::num::NonZeroU8::new(refs.get() - 1) {
                Some(next_refs) => {
                    self.new_placements.remove(placement);
                    assert_eq!(self.new_placements.len(), usize::from(next_refs.get()));
                    self.entry.table = super::Table::New { refs: next_refs };
                    NewRemoval::Remaining
                }
                None => {
                    assert_eq!(self.new_placements.as_slice(), &[placement]);
                    NewRemoval::Last
                }
            }
        }

        pub(super) fn promote_to_tried(&mut self) -> Option<NewPlacements> {
            let super::Table::New { refs } = self.entry.table else {
                assert!(self.new_placements.is_empty());
                return None;
            };
            assert_eq!(self.new_placements.len(), usize::from(refs.get()));
            let placements = self.new_placements;
            self.entry.table = super::Table::Tried;
            self.new_placements = NewPlacements::EMPTY;
            Some(placements)
        }

        pub(super) fn demote_to_new(&mut self, placement: NewPlacement) {
            assert_eq!(self.entry.table, super::Table::Tried);
            assert!(self.new_placements.is_empty());
            self.entry.table = super::Table::New {
                refs: std::num::NonZeroU8::MIN,
            };
            self.new_placements = NewPlacements::single(placement);
            assert_eq!(self.new_placements.len(), 1);
        }

        #[cfg(test)]
        pub(super) fn clear_try_and_success(&mut self) {
            self.entry.last_success = None;
            self.entry.last_try = None;
        }
    }

    #[cfg(test)]
    mod tests {
        use super::{NewBuckets, NewPlacement, NewPlacements};

        #[test]
        fn placements_remove_zeroes_vacated_tail_slots_and_preserves_equality() {
            let p1 = NewPlacement::new(10, 3);
            let p2 = NewPlacement::new(20, 7);
            let p3 = NewPlacement::new(30, 11);

            let mut mutated = NewPlacements::EMPTY;
            mutated.insert(p3);
            mutated.insert(p1);
            mutated.insert(p2);
            mutated.remove(p2);
            assert_eq!(mutated.as_slice(), &[p1, p3]);
            assert_eq!(mutated.slots[2], NewPlacement::ZERO);

            let mut direct = NewPlacements::EMPTY;
            direct.insert(p1);
            direct.insert(p3);
            assert_eq!(mutated, direct);

            mutated.remove(p1);
            mutated.remove(p3);
            assert_eq!(mutated, NewPlacements::EMPTY);
        }

        #[test]
        fn placements_and_buckets_reject_invalid_invariants() {
            assert!(
                std::panic::catch_unwind(|| NewPlacement::new(super::super::NEW_BUCKET_COUNT, 0))
                    .is_err()
            );
            assert!(
                std::panic::catch_unwind(|| NewPlacement::new(0, super::super::BUCKET_SIZE))
                    .is_err()
            );

            assert!(std::panic::catch_unwind(|| NewPlacements::EMPTY.buckets()).is_err());

            let mut dup = NewPlacements::single(NewPlacement::new(5, 1));
            assert!(std::panic::catch_unwind(move || dup.insert(NewPlacement::new(5, 2))).is_err());

            let mut wrong_pos = NewPlacements::single(NewPlacement::new(5, 1));
            assert!(
                std::panic::catch_unwind(move || wrong_pos.remove(NewPlacement::new(5, 2)))
                    .is_err()
            );

            let mut missing = NewPlacements::single(NewPlacement::new(5, 1));
            assert!(
                std::panic::catch_unwind(move || missing.remove(NewPlacement::new(6, 1))).is_err()
            );

            let mut full = NewPlacements::EMPTY;
            for idx in 0..super::super::NEW_BUCKETS_PER_ADDRESS {
                full.insert(NewPlacement::new(idx, idx));
            }
            assert!(
                std::panic::catch_unwind(move || {
                    full.insert(NewPlacement::new(super::super::NEW_BUCKETS_PER_ADDRESS, 0));
                })
                .is_err()
            );

            let two = super::super::BucketRefCount::new(std::num::NonZeroU8::new(2).unwrap());
            let bad_range = NewBuckets {
                refs: two,
                buckets: [
                    0,
                    u16::try_from(super::super::NEW_BUCKET_COUNT).unwrap(),
                    0,
                    0,
                    0,
                    0,
                    0,
                    0,
                ],
            };
            assert!(std::panic::catch_unwind(|| bad_range.as_slice()).is_err());

            let unsorted = NewBuckets {
                refs: two,
                buckets: [9, 4, 0, 0, 0, 0, 0, 0],
            };
            assert!(std::panic::catch_unwind(|| unsorted.as_slice()).is_err());

            let duplicate = NewBuckets {
                refs: two,
                buckets: [4, 4, 0, 0, 0, 0, 0, 0],
            };
            assert!(std::panic::catch_unwind(|| duplicate.as_slice()).is_err());

            let dirty_tail = NewBuckets {
                refs: two,
                buckets: [4, 9, 1, 0, 0, 0, 0, 0],
            };
            assert!(std::panic::catch_unwind(|| dirty_tail.as_slice()).is_err());
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct SnapshotNewEntry {
    buckets: record::NewBuckets,
    entry: SnapshotEntry,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Snapshot {
    network: crate::chainparams::Network,
    secret_key: [u8; 32],
    last_good: Option<u64>,
    generation: u64,
    tried_entries: Vec<SnapshotEntry>,
    new_entries: Vec<SnapshotNewEntry>,
}

impl Snapshot {
    pub fn encode(&self) -> Vec<u8> {
        assert!(self.tried_entries.len() <= TRIED_CAPACITY);
        assert!(self.new_entries.len() <= NEW_CAPACITY);
        assert_addrs_unique_and_disjoint(&self.tried_entries, &self.new_entries);

        let mut total_bucket_refs = 0_usize;
        let mut exact_len = HEADER_BYTES_MIN + crate::peer_file::CHECKSUM_LEN;
        if self.last_good.is_some() {
            exact_len += size_of::<u64>();
        }
        for entry in &self.tried_entries {
            exact_len += encoded_entry_common_len(entry);
        }
        for new_entry in &self.new_entries {
            let active_buckets = new_entry.buckets.as_slice();
            let ref_count = active_buckets.len();
            assert_eq!(ref_count, new_entry.buckets.refs().as_usize());
            total_bucket_refs += ref_count;
            exact_len +=
                encoded_entry_common_len(&new_entry.entry) + 1 + size_of_val(active_buckets);
        }
        assert!(total_bucket_refs <= NEW_CAPACITY);
        assert!(exact_len >= FILE_BYTES_MIN, "{exact_len}");
        assert!(exact_len <= FILE_BYTES_MAX, "{exact_len}");

        let out = crate::peer_file::encode(FILE_MAGIC, self.network, exact_len, |out| {
            out.extend_from_slice(&self.secret_key);
            match self.last_good {
                None => out.push(0),
                Some(ts) => {
                    out.push(1);
                    out.extend_from_slice(&ts.to_le_bytes());
                }
            }
            let tried_u32 =
                u32::try_from(self.tried_entries.len()).expect("TRIED_CAPACITY fits in u32");
            let new_u32 = u32::try_from(self.new_entries.len()).expect("NEW_CAPACITY fits in u32");
            out.extend_from_slice(&tried_u32.to_le_bytes());
            out.extend_from_slice(&new_u32.to_le_bytes());

            for entry in &self.tried_entries {
                assert!(is_acceptable(entry.addr, self.network));
                assert!(is_acceptable_services(entry.services));
                encode_entry_common(out, entry);
            }
            for new_entry in &self.new_entries {
                assert!(is_acceptable(new_entry.entry.addr, self.network));
                assert!(is_acceptable_services(new_entry.entry.services));
                encode_entry_common(out, &new_entry.entry);
                out.push(new_entry.buckets.refs().get());
                for &bucket in new_entry.buckets.as_slice() {
                    out.extend_from_slice(&bucket.to_le_bytes());
                }
            }
        });
        assert_eq!(out.len(), exact_len);
        assert!(out.len() >= FILE_BYTES_MIN, "{}", out.len());
        assert!(out.len() <= FILE_BYTES_MAX, "{}", out.len());
        out
    }

    pub fn write(&self, dir: &std::path::Path) -> Result<SavedGeneration, std::io::Error> {
        assert!(self.generation > 0);
        let encoded = self.encode();
        write_encoded(dir, &encoded)?;
        Ok(SavedGeneration(self.generation))
    }
}

fn assert_addrs_unique_and_disjoint(
    mut sorted_tried: &[SnapshotEntry],
    mut sorted_new: &[SnapshotNewEntry],
) {
    assert!(sorted_tried.is_sorted_by(|a, b| a.addr < b.addr));
    assert!(sorted_new.is_sorted_by(|a, b| a.entry.addr < b.entry.addr));
    while let ([tried, rest_tried @ ..], [new, rest_new @ ..]) = (sorted_tried, sorted_new) {
        match tried.addr.cmp(&new.entry.addr) {
            std::cmp::Ordering::Less => sorted_tried = rest_tried,
            std::cmp::Ordering::Greater => sorted_new = rest_new,
            std::cmp::Ordering::Equal => {
                panic!("duplicate address across tried and new tables");
            }
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SavedGeneration(u64);

#[cfg(test)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct TriedSlot {
    pub(crate) bucket: usize,
    pub(crate) pos: usize,
}

#[cfg(test)]
pub(crate) fn tried_slot_for_group(
    secret_key: &[u8; 32],
    addr: impl Into<crate::net::NetSocketAddr>,
    group: crate::netgroup::NetGroup,
) -> TriedSlot {
    let canonical = canonical_socket(addr);
    let bucket = tried_bucket(secret_key, canonical, group);
    let pos = bucket_position(secret_key, false, bucket, canonical);
    assert!(bucket < TRIED_BUCKET_COUNT);
    assert!(pos < BUCKET_SIZE);
    TriedSlot { bucket, pos }
}

#[cfg(test)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct TableShare {
    pub(crate) new_entries: usize,
    pub(crate) new_matching: usize,
    pub(crate) new_buckets_used: usize,
    pub(crate) new_buckets_matching: usize,
    pub(crate) tried_entries: usize,
    pub(crate) tried_matching: usize,
    pub(crate) tried_buckets_used: usize,
    pub(crate) tried_buckets_matching: usize,
}

struct BucketTable {
    slots: Vec<[Option<AddrId>; BUCKET_SIZE]>,
    masks: Vec<[u64; NETWORK_COUNT]>,
    entry_counts: [usize; NETWORK_COUNT],
}

impl BucketTable {
    fn new(bucket_count: usize) -> Self {
        assert!(bucket_count > 0);
        Self {
            slots: vec![[None; BUCKET_SIZE]; bucket_count],
            masks: vec![[0; NETWORK_COUNT]; bucket_count],
            entry_counts: [0; NETWORK_COUNT],
        }
    }

    fn bucket_count(&self) -> usize {
        assert_eq!(self.slots.len(), self.masks.len());
        self.slots.len()
    }

    fn slot(&self, bucket: usize, pos: usize) -> Option<AddrId> {
        self.slots[bucket][pos]
    }

    fn set_slot(
        &mut self,
        bucket: usize,
        pos: usize,
        id: AddrId,
        network: crate::addr_relay::AddrNetwork,
    ) {
        let bit = slot_bit(pos);
        assert_eq!(self.slots[bucket][pos], None);
        assert_eq!(
            self.mask_allowed(bucket, crate::net::AllowedNetworks::ALL) & bit,
            0
        );
        self.slots[bucket][pos] = Some(id);
        self.masks[bucket][network_index(network)] |= bit;
    }

    fn clear_slot(
        &mut self,
        bucket: usize,
        pos: usize,
        id: AddrId,
        network: crate::addr_relay::AddrNetwork,
    ) {
        let mask = &mut self.masks[bucket][network_index(network)];
        let bit = slot_bit(pos);
        assert_eq!(self.slots[bucket][pos], Some(id));
        assert_ne!(*mask & bit, 0);
        self.slots[bucket][pos] = None;
        *mask &= !bit;
    }

    fn count_entry(&mut self, network: crate::addr_relay::AddrNetwork) {
        self.entry_counts[network_index(network)] += 1;
    }

    fn uncount_entry(&mut self, network: crate::addr_relay::AddrNetwork) {
        let count = &mut self.entry_counts[network_index(network)];
        assert!(*count > 0);
        *count -= 1;
    }

    fn entry_count(&self) -> usize {
        self.entry_counts.iter().sum()
    }

    fn entry_count_allowed(&self, allowed: crate::net::AllowedNetworks) -> usize {
        ALL_NETWORKS
            .into_iter()
            .filter(|&network| allowed.allows_network(network))
            .map(|network| self.entry_counts[network_index(network)])
            .sum()
    }

    fn mask_allowed(&self, bucket: usize, allowed: crate::net::AllowedNetworks) -> u64 {
        let masks = &self.masks[bucket];
        let mut combined = 0_u64;
        for network in ALL_NETWORKS {
            if allowed.allows_network(network) {
                combined |= masks[network_index(network)];
            }
        }
        combined
    }
}

pub struct AddrMan<G: crate::netgroup::GroupMapper> {
    secret_key: [u8; 32],
    network: crate::chainparams::Network,
    mapper: G,
    next_id: u64,
    last_good: Option<u64>,
    new_table: BucketTable,
    tried_table: BucketTable,
    entries: std::collections::BTreeMap<AddrId, record::EntryRecord>,
    addr_to_id: std::collections::BTreeMap<crate::net::NetSocketAddr, AddrId>,
    tried_collisions: std::collections::BTreeSet<AddrId>,
    generation: u64,
    saved_generation: u64,
}

impl<G: crate::netgroup::GroupMapper> AddrMan<G> {
    pub fn new(secret_key: [u8; 32], network: crate::chainparams::Network, mapper: G) -> Self {
        Self {
            secret_key,
            network,
            mapper,
            next_id: 1,
            last_good: None,
            new_table: BucketTable::new(NEW_BUCKET_COUNT),
            tried_table: BucketTable::new(TRIED_BUCKET_COUNT),
            entries: std::collections::BTreeMap::new(),
            addr_to_id: std::collections::BTreeMap::new(),
            tried_collisions: std::collections::BTreeSet::new(),
            generation: 1,
            saved_generation: 0,
        }
    }

    pub fn load(
        dir: &std::path::Path,
        network: crate::chainparams::Network,
        mapper: G,
        fresh_secret_key: [u8; 32],
    ) -> Result<(Self, LoadOutcome), std::io::Error>
    where
        G: Clone,
    {
        let path = dir.join(FILENAME);
        let bytes = match crate::peer_file::read_bounded(&path, FILE_BYTES_MAX)? {
            crate::peer_file::BoundedRead::Loaded(bytes) => bytes,
            crate::peer_file::BoundedRead::Missing => {
                return Ok((
                    Self::new(fresh_secret_key, network, mapper),
                    LoadOutcome::Missing,
                ));
            }
            crate::peer_file::BoundedRead::TooLarge => {
                return Ok((
                    Self::new(fresh_secret_key, network, mapper),
                    LoadOutcome::Corrupt,
                ));
            }
        };
        match Self::decode(network, mapper.clone(), &bytes) {
            Ok(am) => Ok((am, LoadOutcome::Loaded)),
            Err(_) => Ok((
                Self::new(fresh_secret_key, network, mapper),
                LoadOutcome::Corrupt,
            )),
        }
    }

    pub fn is_dirty(&self) -> bool {
        self.generation != self.saved_generation
    }

    fn snapshot(&self) -> Snapshot {
        let tried_count = self.tried_table.entry_count();
        let new_count = self.new_table.entry_count();
        assert!(tried_count <= TRIED_CAPACITY);
        assert!(new_count <= NEW_CAPACITY);
        assert_eq!(self.new_table.bucket_count(), NEW_BUCKET_COUNT);
        assert_eq!(self.entries.len(), self.addr_to_id.len());
        assert_eq!(self.len(), self.entries.len());
        assert!(self.saved_generation <= self.generation);

        let mut tried_entries = Vec::with_capacity(tried_count);
        let mut new_entries = Vec::with_capacity(new_count);
        for (&addr, id) in &self.addr_to_id {
            let record = self.entries.get(id).expect("addr_to_id matches entries");
            assert_eq!(record.entry().addr, addr);
            let snapshot_entry = SnapshotEntry::from(record.entry());
            match record.placements() {
                record::EntryPlacements::Tried => {
                    assert!(tried_entries.len() < tried_count);
                    tried_entries.push(snapshot_entry);
                }
                record::EntryPlacements::New(_) => {
                    assert!(new_entries.len() < new_count);
                    new_entries.push(SnapshotNewEntry {
                        buckets: record.new_buckets(),
                        entry: snapshot_entry,
                    });
                }
            }
        }
        assert_eq!(tried_entries.len(), tried_count);
        assert_eq!(new_entries.len(), new_count);

        Snapshot {
            network: self.network,
            secret_key: self.secret_key,
            last_good: self.last_good,
            generation: self.generation,
            tried_entries,
            new_entries,
        }
    }

    pub fn snapshot_if_dirty(&self) -> Option<Snapshot> {
        assert!(self.saved_generation <= self.generation);
        if !self.is_dirty() {
            return None;
        }
        Some(self.snapshot())
    }

    pub fn mark_saved(&mut self, saved: SavedGeneration) {
        assert!(saved.0 <= self.generation);
        self.saved_generation = self.saved_generation.max(saved.0);
    }

    #[cfg(any(test, fuzzing))]
    pub(crate) fn encode(&self) -> Vec<u8> {
        self.snapshot().encode()
    }

    pub fn decode(
        network: crate::chainparams::Network,
        mapper: G,
        bytes: &[u8],
    ) -> Result<Self, DecodeError> {
        let mut cursor =
            crate::peer_file::decode(bytes, FILE_MAGIC, network, FILE_BYTES_MIN, FILE_BYTES_MAX)
                .map_err(map_envelope_error)?;
        let secret_key = take_array::<32>(&mut cursor)?;
        let last_good = match take_u8(&mut cursor)? {
            0 => None,
            1 => Some(take_u64_le(&mut cursor)?),
            other => return Err(DecodeError::InvalidFlag(other)),
        };
        let tried_count = take_u32_le(&mut cursor)?;
        let tried_count_usize =
            usize::try_from(tried_count).map_err(|_| DecodeError::TooManyTried(tried_count))?;
        if tried_count_usize > TRIED_CAPACITY {
            return Err(DecodeError::TooManyTried(tried_count));
        }
        let new_count = take_u32_le(&mut cursor)?;
        let new_count_usize =
            usize::try_from(new_count).map_err(|_| DecodeError::TooManyNew(new_count))?;
        if new_count_usize > NEW_CAPACITY {
            return Err(DecodeError::TooManyNew(new_count));
        }

        let mut am = Self {
            secret_key,
            network,
            mapper,
            next_id: 1,
            last_good,
            new_table: BucketTable::new(NEW_BUCKET_COUNT),
            tried_table: BucketTable::new(TRIED_BUCKET_COUNT),
            entries: std::collections::BTreeMap::new(),
            addr_to_id: std::collections::BTreeMap::new(),
            tried_collisions: std::collections::BTreeSet::new(),
            generation: 0,
            saved_generation: 0,
        };

        let mut seen_addrs: std::collections::BTreeSet<crate::net::NetSocketAddr> =
            std::collections::BTreeSet::new();
        let mut demoted: Vec<AddrEntry> = Vec::new();

        for _ in 0..tried_count_usize {
            let entry = decode_entry_common(&mut cursor, network, Table::Tried)?;
            if !seen_addrs.insert(entry.addr) {
                return Err(DecodeError::DuplicateAddress);
            }
            let group = am.mapper.group_net(entry.addr.addr());
            let bucket = tried_bucket(&am.secret_key, entry.addr, group);
            let pos = bucket_position(&am.secret_key, false, bucket, entry.addr);
            if am.tried_table.slot(bucket, pos).is_none() {
                let id = AddrId(am.next_id);
                am.next_id = am.next_id.checked_add(1).expect("addrman id overflow");
                let network = crate::addr_relay::AddrNetwork::from_net_addr(entry.addr.addr());
                am.tried_table.set_slot(bucket, pos, id, network);
                assert!(
                    am.entries
                        .insert(id, record::EntryRecord::tried(entry))
                        .is_none()
                );
                assert!(am.addr_to_id.insert(entry.addr, id).is_none());
                am.tried_table.count_entry(network);
            } else {
                demoted.push(entry);
            }
        }

        for _ in 0..new_count_usize {
            let mut entry = decode_entry_common(
                &mut cursor,
                network,
                Table::New {
                    refs: std::num::NonZeroU8::MIN,
                },
            )?;
            if !seen_addrs.insert(entry.addr) {
                return Err(DecodeError::DuplicateAddress);
            }
            let refs_raw = take_u8(&mut cursor)?;
            let Some(refs) = std::num::NonZeroU8::new(refs_raw) else {
                return Err(DecodeError::InvalidRefs(refs_raw));
            };
            if usize::from(refs_raw) > NEW_BUCKETS_PER_ADDRESS {
                return Err(DecodeError::InvalidRefs(refs_raw));
            }
            entry.table = Table::New { refs };

            let mut placements = record::NewPlacements::EMPTY;
            let mut prev_bucket: Option<u16> = None;
            for _ in 0..refs_raw {
                let bucket_u16 = take_u16_le(&mut cursor)?;
                let bucket = usize::from(bucket_u16);
                if bucket >= NEW_BUCKET_COUNT {
                    return Err(DecodeError::InvalidBucket(bucket_u16));
                }
                if prev_bucket.is_some_and(|prev| bucket_u16 <= prev) {
                    return Err(DecodeError::UnsortedBucket);
                }
                prev_bucket = Some(bucket_u16);
                let pos = bucket_position(&am.secret_key, true, bucket, entry.addr);
                if am.new_table.slot(bucket, pos).is_some() {
                    return Err(DecodeError::BucketCollision);
                }
                placements.insert(record::NewPlacement::new(bucket, pos));
            }

            let id = AddrId(am.next_id);
            am.next_id = am.next_id.checked_add(1).expect("addrman id overflow");
            let network = crate::addr_relay::AddrNetwork::from_net_addr(entry.addr.addr());
            for placement in placements.as_slice() {
                am.new_table
                    .set_slot(placement.bucket(), placement.pos(), id, network);
            }
            assert!(
                am.entries
                    .insert(id, record::EntryRecord::new(entry, placements))
                    .is_none()
            );
            assert!(am.addr_to_id.insert(entry.addr, id).is_none());
            am.new_table.count_entry(network);
        }

        if !cursor.is_empty() {
            return Err(DecodeError::TrailingBytes);
        }

        if !demoted.is_empty() {
            am.generation = 1;
            for mut entry in demoted {
                let bucket = new_bucket(
                    &am.secret_key,
                    am.mapper.group_net(entry.addr.addr()),
                    am.mapper.group_net(entry.source),
                );
                let pos = bucket_position(&am.secret_key, true, bucket, entry.addr);
                if am.new_table.slot(bucket, pos).is_none() {
                    let id = AddrId(am.next_id);
                    am.next_id = am.next_id.checked_add(1).expect("addrman id overflow");
                    let network = crate::addr_relay::AddrNetwork::from_net_addr(entry.addr.addr());
                    entry.table = Table::New {
                        refs: std::num::NonZeroU8::MIN,
                    };
                    let placement = record::NewPlacement::new(bucket, pos);
                    am.new_table.set_slot(bucket, pos, id, network);
                    assert!(
                        am.entries
                            .insert(
                                id,
                                record::EntryRecord::new(
                                    entry,
                                    record::NewPlacements::single(placement)
                                )
                            )
                            .is_none()
                    );
                    assert!(am.addr_to_id.insert(entry.addr, id).is_none());
                    am.new_table.count_entry(network);
                }
            }
        }

        assert_eq!(am.entries.len(), am.addr_to_id.len());
        assert_eq!(am.len(), am.entries.len());
        assert!(am.tried_table.entry_count() <= TRIED_CAPACITY);
        assert!(am.new_table.entry_count() <= NEW_CAPACITY);
        Ok(am)
    }

    fn mark_dirty(&mut self) {
        self.generation = self
            .generation
            .checked_add(1)
            .expect("addrman generation overflow");
    }

    pub fn secret_key(&self) -> &[u8; 32] {
        &self.secret_key
    }

    pub fn group_net(&self, addr: crate::net::NetAddr) -> crate::netgroup::NetGroup {
        self.mapper.group_net(addr)
    }

    pub(crate) fn len(&self) -> usize {
        self.new_table.entry_count() + self.tried_table.entry_count()
    }

    #[cfg(test)]
    pub(crate) fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub(crate) fn new_len(&self) -> usize {
        self.new_table.entry_count()
    }

    pub(crate) fn tried_len(&self) -> usize {
        self.tried_table.entry_count()
    }

    #[cfg(test)]
    pub(crate) fn tried_collisions_len(&self) -> usize {
        self.tried_collisions.len()
    }

    pub fn get(&self, addr: impl Into<crate::net::NetSocketAddr>) -> Option<&AddrEntry> {
        let canonical = canonical_socket(addr);
        let id = self.addr_to_id.get(&canonical)?;
        self.entries.get(id).map(record::EntryRecord::entry)
    }

    #[cfg(test)]
    pub(crate) fn table_share(&self, matches: impl Fn(&AddrEntry) -> bool) -> TableShare {
        assert_eq!(self.new_table.bucket_count(), NEW_BUCKET_COUNT);
        assert_eq!(self.tried_table.bucket_count(), TRIED_BUCKET_COUNT);
        let mut share = TableShare::default();
        let mut expected_new_slots = 0_usize;
        for record in self.entries.values() {
            let entry = record.entry();
            let matched = matches(entry);
            match entry.table {
                Table::New { refs } => {
                    share.new_entries += 1;
                    expected_new_slots += usize::from(refs.get());
                    if matched {
                        share.new_matching += 1;
                    }
                }
                Table::Tried => {
                    share.tried_entries += 1;
                    if matched {
                        share.tried_matching += 1;
                    }
                }
            }
        }
        let mut new_slots = 0_usize;
        for bucket in &self.new_table.slots {
            let mut used = false;
            let mut matched = false;
            for id in bucket.iter().flatten() {
                used = true;
                new_slots += 1;
                let entry = self.entries.get(id).expect("new bucket id exists").entry();
                assert!(matches!(entry.table, Table::New { .. }));
                if matches(entry) {
                    matched = true;
                }
            }
            if used {
                share.new_buckets_used += 1;
            }
            if matched {
                share.new_buckets_matching += 1;
            }
        }
        let mut tried_slots = 0_usize;
        for bucket in &self.tried_table.slots {
            let mut used = false;
            let mut matched = false;
            for id in bucket.iter().flatten() {
                used = true;
                tried_slots += 1;
                let entry = self
                    .entries
                    .get(id)
                    .expect("tried bucket id exists")
                    .entry();
                assert_eq!(entry.table, Table::Tried);
                if matches(entry) {
                    matched = true;
                }
            }
            if used {
                share.tried_buckets_used += 1;
            }
            if matched {
                share.tried_buckets_matching += 1;
            }
        }
        assert_eq!(share.new_entries, self.new_len());
        assert_eq!(share.tried_entries, self.tried_len());
        assert_eq!(new_slots, expected_new_slots);
        assert_eq!(tried_slots, share.tried_entries);
        assert!(share.new_matching <= share.new_entries);
        assert!(share.tried_matching <= share.tried_entries);
        assert!(share.new_buckets_matching <= share.new_buckets_used);
        assert!(share.new_buckets_used <= NEW_BUCKET_COUNT);
        assert!(share.tried_buckets_matching <= share.tried_buckets_used);
        assert!(share.tried_buckets_used <= TRIED_BUCKET_COUNT);
        share
    }

    #[cfg(test)]
    pub(crate) fn tried_slot(&self, addr: impl Into<crate::net::NetSocketAddr>) -> TriedSlot {
        let addr = addr.into();
        assert!(is_acceptable(addr, self.network));
        let canonical = canonical_socket(addr);
        let group = self.mapper.group_net(canonical.addr());
        tried_slot_for_group(&self.secret_key, canonical, group)
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "adding an address needs socket, services, last_seen, source, time penalty, current time, and rng"
    )]
    pub fn add(
        &mut self,
        addr: impl Into<crate::net::NetSocketAddr>,
        services: u64,
        last_seen: u64,
        source: impl Into<crate::net::NetAddr>,
        time_penalty_secs: u64,
        now: u64,
        rng: &mut impl AddrRng,
    ) -> bool {
        let addr = addr.into();
        if !is_acceptable(addr, self.network) || !is_acceptable_services(services) {
            return false;
        }
        let canonical_addr = canonical_socket(addr);
        let canonical_source = source.into().to_canonical();
        let penalty = if canonical_addr.addr() == canonical_source {
            0
        } else {
            time_penalty_secs
        };

        let existing = match self.addr_to_id.get(&canonical_addr) {
            None => None,
            Some(&existing_id) => {
                let mut mutated = false;
                let result = {
                    let Some(record) = self.entries.get_mut(&existing_id) else {
                        return false;
                    };
                    let currently_online = now.saturating_sub(last_seen) < ONLINE_WINDOW_SECS;
                    let update_interval = if currently_online {
                        UPDATE_INTERVAL_ONLINE_SECS
                    } else {
                        UPDATE_INTERVAL_OFFLINE_SECS
                    };
                    if record
                        .entry()
                        .last_seen
                        .saturating_add(update_interval)
                        .saturating_add(penalty)
                        < last_seen
                    {
                        record.set_last_seen(last_seen.saturating_sub(penalty));
                        mutated = true;
                    }
                    let new_services = record.entry().services | services;
                    if is_acceptable_services(new_services)
                        && new_services != record.entry().services
                    {
                        record.set_services(new_services);
                        mutated = true;
                    }
                    if last_seen <= record.entry().last_seen {
                        None
                    } else if let Table::New { refs } = record.entry().table
                        && usize::from(refs.get()) < NEW_BUCKETS_PER_ADDRESS
                        && rng.next_u64().is_multiple_of(1_u64 << refs.get())
                    {
                        Some(existing_id)
                    } else {
                        None
                    }
                };
                if mutated {
                    self.mark_dirty();
                }
                let Some(found) = result else {
                    return false;
                };
                Some(found)
            }
        };

        let addr_group = self.mapper.group_net(canonical_addr.addr());
        let source_group = self.mapper.group_net(canonical_source);
        let bucket = new_bucket(&self.secret_key, addr_group, source_group);
        let pos = bucket_position(&self.secret_key, true, bucket, canonical_addr);

        if let Some(occupant_id) = self.new_table.slot(bucket, pos) {
            if existing == Some(occupant_id) {
                return false;
            }
            let Some(occupant) = self.entries.get(&occupant_id) else {
                return false;
            };
            let occupant_shared =
                matches!(occupant.entry().table, Table::New { refs } if refs.get() > 1);
            let can_evict =
                occupant.entry().is_terrible(now) || (occupant_shared && existing.is_none());
            if !can_evict {
                return false;
            }
            self.clear_new(bucket, pos);
        }

        let placement = record::NewPlacement::new(bucket, pos);
        let network = crate::addr_relay::AddrNetwork::from_net_addr(canonical_addr.addr());
        let id = if let Some(existing_id) = existing {
            let record = self
                .entries
                .get_mut(&existing_id)
                .expect("existing id matches entries");
            record.add_new_placement(placement);
            existing_id
        } else {
            let new_id = AddrId(self.next_id);
            self.next_id = self.next_id.saturating_add(1);
            let entry = AddrEntry {
                addr: canonical_addr,
                services,
                source: canonical_source,
                last_seen: last_seen.saturating_sub(penalty),
                last_try: None,
                last_count_attempt: None,
                last_success: None,
                attempts: 0,
                table: Table::New {
                    refs: std::num::NonZeroU8::MIN,
                },
            };
            self.entries.insert(
                new_id,
                record::EntryRecord::new(entry, record::NewPlacements::single(placement)),
            );
            self.addr_to_id.insert(canonical_addr, new_id);
            self.new_table.count_entry(network);
            new_id
        };
        self.new_table.set_slot(bucket, pos, id, network);
        self.mark_dirty();
        true
    }

    pub fn good(
        &mut self,
        addr: impl Into<crate::net::NetSocketAddr>,
        test_before_evict: bool,
        now: u64,
    ) -> bool {
        self.last_good = Some(now);
        self.mark_dirty();
        let canonical = canonical_socket(addr);
        let Some(&id) = self.addr_to_id.get(&canonical) else {
            return false;
        };
        let table = {
            let Some(record) = self.entries.get_mut(&id) else {
                return false;
            };
            record.record_good(now)
        };
        if table == Table::Tried {
            return false;
        }

        let group = self.mapper.group_net(canonical.addr());
        let bucket = tried_bucket(&self.secret_key, canonical, group);
        let pos = bucket_position(&self.secret_key, false, bucket, canonical);

        if test_before_evict && self.tried_table.slot(bucket, pos).is_some() {
            if self.tried_collisions.len() < TRIED_COLLISIONS_MAX {
                self.tried_collisions.insert(id);
            }
            return false;
        }
        self.make_tried(id, bucket, pos);
        true
    }

    pub fn attempt(
        &mut self,
        addr: impl Into<crate::net::NetSocketAddr>,
        count_failure: bool,
        now: u64,
    ) {
        let canonical = canonical_socket(addr);
        let Some(&id) = self.addr_to_id.get(&canonical) else {
            return;
        };
        let last_good = self.last_good;
        let Some(record) = self.entries.get_mut(&id) else {
            return;
        };
        record.record_attempt(count_failure, last_good, now);
        self.mark_dirty();
    }

    pub fn connected(&mut self, addr: impl Into<crate::net::NetSocketAddr>, now: u64) {
        let canonical = canonical_socket(addr);
        let Some(&id) = self.addr_to_id.get(&canonical) else {
            return;
        };
        let Some(record) = self.entries.get_mut(&id) else {
            return;
        };
        if now.saturating_sub(record.entry().last_seen) > CONNECTED_UPDATE_INTERVAL_SECS {
            record.set_last_seen(now);
            self.mark_dirty();
        }
    }

    pub fn set_services(&mut self, addr: impl Into<crate::net::NetSocketAddr>, services: u64) {
        if !is_acceptable_services(services) {
            return;
        }
        let canonical = canonical_socket(addr);
        let Some(&id) = self.addr_to_id.get(&canonical) else {
            return;
        };
        let record = self
            .entries
            .get_mut(&id)
            .expect("addr_to_id matches entries");
        if record.entry().services != services {
            record.set_services(services);
            self.mark_dirty();
        }
    }

    pub fn reachable_len(&self, proxy: crate::net::ProxyConfig) -> usize {
        let allowed = proxy.reachable_networks();
        self.new_table.entry_count_allowed(allowed) + self.tried_table.entry_count_allowed(allowed)
    }

    #[cfg(test)]
    pub(crate) fn select(
        &self,
        new_only: bool,
        now: u64,
        rng: &mut impl AddrRng,
    ) -> Option<crate::net::NetSocketAddr> {
        self.select_filtered(new_only, now, rng, crate::net::AllowedNetworks::ALL, |_| {
            true
        })
    }

    pub fn select_reachable(
        &self,
        proxy: crate::net::ProxyConfig,
        new_only: bool,
        now: u64,
        rng: &mut impl AddrRng,
        allow_socket: impl Fn(crate::net::NetSocketAddr) -> bool,
    ) -> Option<crate::net::NetSocketAddr> {
        self.select_filtered(new_only, now, rng, proxy.reachable_networks(), allow_socket)
    }

    fn select_filtered(
        &self,
        new_only: bool,
        now: u64,
        rng: &mut impl AddrRng,
        allowed_networks: crate::net::AllowedNetworks,
        allow_socket: impl Fn(crate::net::NetSocketAddr) -> bool,
    ) -> Option<crate::net::NetSocketAddr> {
        let allowed_new = self.new_table.entry_count_allowed(allowed_networks);
        let allowed_tried = if new_only {
            0
        } else {
            self.tried_table.entry_count_allowed(allowed_networks)
        };
        let tables: &[bool] = match (allowed_tried, allowed_new) {
            (0, 0) => return None,
            (0, _) => &[false],
            (_, 0) => &[true],
            _ if (rng.next_u64() & 1) == 0 => &[true, false],
            _ => &[false, true],
        };
        let both_tables = tables.len() == 2;
        assert!(!tables.is_empty());
        assert!(tables.len() <= 2);

        let mut ineligible_hits = 0_usize;
        for &initial_table in tables {
            let mut search_tried = initial_table;
            let mut chance_factor_pct = 100_u64;
            for _ in 0..SELECT_ITERS_MAX {
                if ineligible_hits == SELECT_INELIGIBLE_MAX {
                    break;
                }
                let table = self.table(search_tried);
                let bucket = pick_index(rng.next_u64(), table.bucket_count());
                let start_pos = pick_index(rng.next_u64(), BUCKET_SIZE);
                if let Some(entry) =
                    self.find_in_bucket(table, bucket, start_pos, allowed_networks, |_| true)
                {
                    let threshold =
                        entry.chance_scaled(now).saturating_mul(chance_factor_pct) / 100;
                    if (rng.next_u64() % CHANCE_SCALE) < threshold {
                        if allow_socket(entry.addr) {
                            return Some(entry.addr);
                        }
                        ineligible_hits += 1;
                        if both_tables && ineligible_hits < SELECT_INELIGIBLE_MAX {
                            search_tried = (rng.next_u64() & 1) == 0;
                        }
                        chance_factor_pct = 100;
                    } else {
                        chance_factor_pct = chance_factor_pct.saturating_mul(120) / 100;
                    }
                }
            }
            assert!(ineligible_hits <= SELECT_INELIGIBLE_MAX);

            let table = self.table(initial_table);
            let bucket_count = table.bucket_count();
            let start_bucket = pick_index(rng.next_u64(), bucket_count);
            for offset in 0..bucket_count {
                let bucket = (start_bucket + offset) % bucket_count;
                if let Some(entry) =
                    self.find_in_bucket(table, bucket, 0, allowed_networks, &allow_socket)
                {
                    return Some(entry.addr);
                }
            }
        }
        None
    }

    pub(crate) fn select_tried_collision(
        &self,
        now: u64,
        rng: &mut impl AddrRng,
        allow_socket: impl Fn(crate::net::NetSocketAddr) -> bool,
    ) -> Option<crate::net::NetSocketAddr> {
        let count = self.tried_collisions.len();
        assert!(count <= TRIED_COLLISIONS_MAX);
        if count == 0 {
            return None;
        }
        let count_u64 = u64::try_from(count).expect("tried collision count fits in u64");
        let start = usize::try_from(rng.next_u64() % count_u64)
            .expect("tried collision index fits in usize");
        assert!(start < count);
        for &new_id in self
            .tried_collisions
            .iter()
            .skip(start)
            .chain(self.tried_collisions.iter().take(start))
        {
            let new_entry = self
                .entries
                .get(&new_id)
                .expect("tried collision id matches entries")
                .entry();
            let group = self.mapper.group_net(new_entry.addr.addr());
            let bucket = tried_bucket(&self.secret_key, new_entry.addr, group);
            let pos = bucket_position(&self.secret_key, false, bucket, new_entry.addr);
            let Some(old_id) = self.tried_table.slot(bucket, pos) else {
                continue;
            };
            let old_entry = self
                .entries
                .get(&old_id)
                .expect("tried slot id matches entries")
                .entry();
            if old_entry
                .last_try
                .is_some_and(|last_try| now.saturating_sub(last_try) <= COLLISION_TRY_GRACE_SECS)
            {
                continue;
            }
            if allow_socket(old_entry.addr) {
                return Some(old_entry.addr);
            }
        }
        None
    }

    pub fn resolve_collisions(&mut self, now: u64) {
        let pending: Vec<AddrId> = self.tried_collisions.iter().copied().collect();
        for new_id in pending {
            let Some(new_record) = self.entries.get(&new_id) else {
                self.tried_collisions.remove(&new_id);
                continue;
            };
            let new_entry = *new_record.entry();
            if new_entry.table == Table::Tried {
                self.tried_collisions.remove(&new_id);
                continue;
            }
            let group = self.mapper.group_net(new_entry.addr.addr());
            let bucket = tried_bucket(&self.secret_key, new_entry.addr, group);
            let pos = bucket_position(&self.secret_key, false, bucket, new_entry.addr);
            match self.tried_table.slot(bucket, pos) {
                None => {
                    self.good(new_entry.addr, false, now);
                    self.tried_collisions.remove(&new_id);
                }
                Some(old_id) => {
                    let Some(old_record) = self.entries.get(&old_id) else {
                        self.tried_collisions.remove(&new_id);
                        continue;
                    };
                    let old_entry = *old_record.entry();
                    if old_entry.last_success.is_some_and(|last_success| {
                        now.saturating_sub(last_success) < REPLACEMENT_SECS
                    }) {
                        self.tried_collisions.remove(&new_id);
                    } else if let Some(last_try) = old_entry.last_try
                        && now.saturating_sub(last_try) < REPLACEMENT_SECS
                    {
                        if now.saturating_sub(last_try) > COLLISION_TRY_GRACE_SECS {
                            self.good(new_entry.addr, false, now);
                            self.tried_collisions.remove(&new_id);
                        }
                    } else if new_entry.last_success.is_none_or(|last_success| {
                        now.saturating_sub(last_success) > TEST_WINDOW_SECS
                    }) {
                        self.good(new_entry.addr, false, now);
                        self.tried_collisions.remove(&new_id);
                    }
                }
            }
        }
    }

    pub(crate) fn get_addr(
        &self,
        max_addresses: usize,
        max_pct: u8,
        now: u64,
        rng: &mut impl AddrRng,
    ) -> Vec<crate::addr_relay::WireAddr> {
        assert!(max_pct <= 100);
        assert!(self.entries.len() <= TRIED_CAPACITY + NEW_CAPACITY);
        let mut eligible: Vec<crate::addr_relay::WireAddr> = self
            .entries
            .values()
            .filter(|record| !record.entry().is_terrible(now))
            .map(|record| crate::addr_relay::WireAddr {
                addr: record.entry().addr,
                services: record.entry().services,
                time: u32::try_from(record.entry().last_seen).unwrap_or(u32::MAX),
            })
            .collect();
        let target = (eligible
            .len()
            .checked_mul(usize::from(max_pct))
            .expect("eligible count times percentage fits in usize")
            / 100)
            .min(max_addresses);
        assert!(target <= eligible.len());
        for index in 0..target {
            let remaining = eligible.len() - index;
            assert!(remaining >= 1);
            let swap_index = index + pick_index(rng.next_u64(), remaining);
            assert!(swap_index >= index);
            assert!(swap_index < eligible.len());
            eligible.swap(index, swap_index);
        }
        eligible.truncate(target);
        assert_eq!(eligible.len(), target);
        assert!(eligible.len() <= max_addresses);
        assert!(eligible.len() <= self.entries.len());
        eligible
    }

    pub(crate) fn get_node_addresses(
        &self,
        limit: crate::peer_control::NodeAddressLimit,
        network: Option<crate::addr_relay::AddrNetwork>,
        now: u64,
        rng: &mut impl AddrRng,
    ) -> Vec<crate::addr_relay::WireAddr> {
        assert!(self.entries.len() <= TRIED_CAPACITY + NEW_CAPACITY);
        let mut eligible: Vec<crate::addr_relay::WireAddr> = self
            .entries
            .values()
            .filter(|record| {
                let entry = record.entry();
                !entry.is_terrible(now)
                    && network.is_none_or(|wanted| {
                        crate::addr_relay::AddrNetwork::from_net_addr(entry.addr.addr()) == wanted
                    })
            })
            .map(|record| crate::addr_relay::WireAddr {
                addr: record.entry().addr,
                services: record.entry().services,
                time: u32::try_from(record.entry().last_seen).unwrap_or(u32::MAX),
            })
            .collect();
        let target = match limit {
            crate::peer_control::NodeAddressLimit::All => eligible.len(),
            crate::peer_control::NodeAddressLimit::Max(max) => eligible
                .len()
                .min(usize::try_from(max.get()).unwrap_or(usize::MAX)),
        };
        assert!(target <= eligible.len());
        for index in 0..target {
            let remaining = eligible.len() - index;
            assert!(remaining >= 1);
            let swap_index = index + pick_index(rng.next_u64(), remaining);
            assert!(swap_index >= index);
            assert!(swap_index < eligible.len());
            eligible.swap(index, swap_index);
        }
        eligible.truncate(target);
        assert_eq!(eligible.len(), target);
        assert!(eligible.len() <= self.entries.len());
        eligible
    }

    pub(crate) fn network_counts(&self, network: crate::addr_relay::AddrNetwork) -> (u32, u32) {
        let index = network_index(network);
        assert!(index < NETWORK_COUNT);
        let new = self.new_table.entry_counts[index];
        let tried = self.tried_table.entry_counts[index];
        assert!(new <= NEW_CAPACITY);
        assert!(tried <= TRIED_CAPACITY);
        (
            u32::try_from(new).expect("NEW_CAPACITY fits in u32"),
            u32::try_from(tried).expect("TRIED_CAPACITY fits in u32"),
        )
    }

    fn table(&self, search_tried: bool) -> &BucketTable {
        if search_tried {
            &self.tried_table
        } else {
            &self.new_table
        }
    }

    fn find_in_bucket(
        &self,
        table: &BucketTable,
        bucket: usize,
        start_pos: usize,
        allowed_networks: crate::net::AllowedNetworks,
        allow_socket: impl Fn(crate::net::NetSocketAddr) -> bool,
    ) -> Option<&AddrEntry> {
        assert!(start_pos < BUCKET_SIZE);
        let start_shift = u32::try_from(start_pos).expect("start_pos fits in u32");
        let mut rotated = table
            .mask_allowed(bucket, allowed_networks)
            .rotate_right(start_shift);
        while rotated != 0 {
            let offset = rotated.trailing_zeros() as usize;
            let pos = (start_pos + offset) % BUCKET_SIZE;
            let id = table.slot(bucket, pos).expect("mask bit matches slot");
            let entry = self
                .entries
                .get(&id)
                .expect("slot id matches entries")
                .entry();
            assert!(allowed_networks.allows_net_addr(entry.addr.addr()));
            if allow_socket(entry.addr) {
                return Some(entry);
            }
            rotated &= rotated - 1;
        }
        None
    }

    fn clear_new(&mut self, bucket: usize, pos: usize) {
        let Some(old_id) = self.new_table.slot(bucket, pos) else {
            return;
        };
        let placement = record::NewPlacement::new(bucket, pos);
        let record = self
            .entries
            .get_mut(&old_id)
            .expect("slot id matches entries");
        let network = crate::addr_relay::AddrNetwork::from_net_addr(record.entry().addr.addr());
        self.new_table.clear_slot(bucket, pos, old_id, network);
        match record.remove_new_placement(placement) {
            record::NewRemoval::Remaining => {}
            record::NewRemoval::Last => self.delete_last_new_entry(old_id, placement),
        }
    }

    fn delete_last_new_entry(&mut self, id: AddrId, last_placement: record::NewPlacement) {
        let removed = self.entries.remove(&id).expect("slot id matches entries");
        let removed_id = self.addr_to_id.remove(&removed.entry().addr);
        assert_eq!(removed_id, Some(id));
        self.tried_collisions.remove(&id);
        let record::EntryPlacements::New(placements) = removed.placements() else {
            panic!("new slot holds a tried entry");
        };
        assert_eq!(placements, &[last_placement]);
        let network = crate::addr_relay::AddrNetwork::from_net_addr(removed.entry().addr.addr());
        self.new_table.uncount_entry(network);
    }

    fn make_tried(&mut self, id: AddrId, target_bucket: usize, target_pos: usize) {
        let (network, placements) = {
            let Some(record) = self.entries.get_mut(&id) else {
                return;
            };
            let network = crate::addr_relay::AddrNetwork::from_net_addr(record.entry().addr.addr());
            let Some(placements) = record.promote_to_tried() else {
                return;
            };
            (network, placements)
        };
        for placement in placements.as_slice() {
            self.new_table
                .clear_slot(placement.bucket(), placement.pos(), id, network);
        }
        self.new_table.uncount_entry(network);

        if let Some(evicted_id) = self.tried_table.slot(target_bucket, target_pos) {
            let evicted_entry = {
                let evicted = self
                    .entries
                    .get(&evicted_id)
                    .expect("slot id matches entries");
                assert!(matches!(
                    evicted.placements(),
                    record::EntryPlacements::Tried
                ));
                *evicted.entry()
            };
            let evicted_network =
                crate::addr_relay::AddrNetwork::from_net_addr(evicted_entry.addr.addr());
            self.tried_table
                .clear_slot(target_bucket, target_pos, evicted_id, evicted_network);
            self.tried_table.uncount_entry(evicted_network);
            let demote_bucket = new_bucket(
                &self.secret_key,
                self.mapper.group_net(evicted_entry.addr.addr()),
                self.mapper.group_net(evicted_entry.source),
            );
            let demote_pos =
                bucket_position(&self.secret_key, true, demote_bucket, evicted_entry.addr);
            let demote_placement = record::NewPlacement::new(demote_bucket, demote_pos);
            self.clear_new(demote_bucket, demote_pos);
            self.new_table
                .set_slot(demote_bucket, demote_pos, evicted_id, evicted_network);
            let evicted = self
                .entries
                .get_mut(&evicted_id)
                .expect("slot id matches entries");
            evicted.demote_to_new(demote_placement);
            self.new_table.count_entry(evicted_network);
        }

        self.tried_table
            .set_slot(target_bucket, target_pos, id, network);
        self.tried_table.count_entry(network);
    }
}

const fn network_index(network: crate::addr_relay::AddrNetwork) -> usize {
    match network {
        crate::addr_relay::AddrNetwork::Ipv4 => 0,
        crate::addr_relay::AddrNetwork::Ipv6 => 1,
        crate::addr_relay::AddrNetwork::Onion => 2,
    }
}

const fn slot_bit(pos: usize) -> u64 {
    assert!(pos < BUCKET_SIZE);
    1_u64 << pos
}

fn write_encoded(dir: &std::path::Path, encoded: &[u8]) -> Result<(), std::io::Error> {
    assert!(encoded.len() >= FILE_BYTES_MIN, "{}", encoded.len());
    assert!(encoded.len() <= FILE_BYTES_MAX, "{}", encoded.len());
    crate::peer_file::write_private(dir, FILENAME, FILENAME_TMP, encoded)
}

crate::peer_file::impl_envelope_error_mapper!(DecodeError);
crate::peer_file::impl_addr_error_mapper!(DecodeError);

fn encoded_entry_common_len(entry: &SnapshotEntry) -> usize {
    let mut len = entry.addr.addr().encoded_tagged_len()
        + entry.source.encoded_tagged_len()
        + ENTRY_COMMON_FIXED_BYTES;
    if entry.last_try.is_some() {
        len += size_of::<u64>();
    }
    if entry.last_count_attempt.is_some() {
        len += size_of::<u64>();
    }
    if entry.last_success.is_some() {
        len += size_of::<u64>();
    }
    assert!(len >= ENTRY_COMMON_BYTES_MIN);
    assert!(len <= ENTRY_COMMON_BYTES_MAX);
    len
}

fn encode_entry_common(out: &mut Vec<u8>, entry: &SnapshotEntry) {
    let start_len = out.len();
    entry.addr.addr().encode_tagged(out);
    out.extend_from_slice(&entry.addr.port().to_be_bytes());
    out.extend_from_slice(&entry.services.to_le_bytes());
    entry.source.encode_tagged(out);
    out.extend_from_slice(&entry.last_seen.to_le_bytes());
    let mut flags = 0_u8;
    if entry.last_try.is_some() {
        flags |= FLAG_LAST_TRY;
    }
    if entry.last_count_attempt.is_some() {
        flags |= FLAG_LAST_COUNT_ATTEMPT;
    }
    if entry.last_success.is_some() {
        flags |= FLAG_LAST_SUCCESS;
    }
    assert_eq!(flags & !FLAGS_KNOWN_MASK, 0);
    out.push(flags);
    if let Some(ts) = entry.last_try {
        out.extend_from_slice(&ts.to_le_bytes());
    }
    if let Some(ts) = entry.last_count_attempt {
        out.extend_from_slice(&ts.to_le_bytes());
    }
    if let Some(ts) = entry.last_success {
        out.extend_from_slice(&ts.to_le_bytes());
    }
    out.extend_from_slice(&entry.attempts.to_le_bytes());
    assert_eq!(out.len() - start_len, encoded_entry_common_len(entry));
}

fn take_array<const N: usize>(cursor: &mut &[u8]) -> Result<[u8; N], DecodeError> {
    let Some((&chunk, rest)) = cursor.split_first_chunk::<N>() else {
        return Err(DecodeError::TooShort);
    };
    *cursor = rest;
    Ok(chunk)
}

fn take_u8(cursor: &mut &[u8]) -> Result<u8, DecodeError> {
    let [byte] = take_array::<1>(cursor)?;
    Ok(byte)
}

fn take_u16_le(cursor: &mut &[u8]) -> Result<u16, DecodeError> {
    Ok(u16::from_le_bytes(take_array::<2>(cursor)?))
}

fn take_u32_le(cursor: &mut &[u8]) -> Result<u32, DecodeError> {
    Ok(u32::from_le_bytes(take_array::<4>(cursor)?))
}

fn take_u64_le(cursor: &mut &[u8]) -> Result<u64, DecodeError> {
    Ok(u64::from_le_bytes(take_array::<8>(cursor)?))
}

fn decode_entry_common(
    cursor: &mut &[u8],
    network: crate::chainparams::Network,
    table: Table,
) -> Result<AddrEntry, DecodeError> {
    let ip = crate::net::NetAddr::decode_tagged(cursor).map_err(map_addr_error)?;
    let port = u16::from_be_bytes(take_array::<2>(cursor)?);
    let addr = crate::net::NetSocketAddr::new(ip, port);
    if !is_acceptable(addr, network) {
        return Err(DecodeError::InvalidAddress);
    }
    let services = take_u64_le(cursor)?;
    if !is_acceptable_services(services) {
        return Err(DecodeError::InvalidServices);
    }
    let source = crate::net::NetAddr::decode_tagged(cursor).map_err(map_addr_error)?;
    let last_seen = take_u64_le(cursor)?;
    let flags = take_u8(cursor)?;
    if (flags & !FLAGS_KNOWN_MASK) != 0 {
        return Err(DecodeError::InvalidFlag(flags));
    }
    let last_try = if (flags & FLAG_LAST_TRY) != 0 {
        Some(take_u64_le(cursor)?)
    } else {
        None
    };
    let last_count_attempt = if (flags & FLAG_LAST_COUNT_ATTEMPT) != 0 {
        Some(take_u64_le(cursor)?)
    } else {
        None
    };
    let last_success = if (flags & FLAG_LAST_SUCCESS) != 0 {
        Some(take_u64_le(cursor)?)
    } else {
        None
    };
    let attempts = take_u32_le(cursor)?;
    Ok(AddrEntry {
        addr,
        services,
        source,
        last_seen,
        last_try,
        last_count_attempt,
        last_success,
        attempts,
        table,
    })
}

#[cfg(test)]
mod tests {
    struct TestRng(u64);

    impl TestRng {
        fn new(seed: u64) -> Self {
            Self(seed)
        }
    }

    impl super::AddrRng for TestRng {
        fn next_u64(&mut self) -> u64 {
            self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
            let mut z = self.0;
            z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
            z ^ (z >> 31)
        }
    }

    fn v4_addr(a: u8, b: u8, c: u8, d: u8, port: u16) -> crate::net::NetSocketAddr {
        std::net::SocketAddr::new(
            std::net::IpAddr::V4(std::net::Ipv4Addr::new(a, b, c, d)),
            port,
        )
        .into()
    }

    fn v4_ip(a: u8, b: u8, c: u8, d: u8) -> std::net::IpAddr {
        std::net::IpAddr::V4(std::net::Ipv4Addr::new(a, b, c, d))
    }

    fn refs(entry: &super::AddrEntry) -> usize {
        match entry.table {
            super::Table::New { refs } => usize::from(refs.get()),
            super::Table::Tried => 0,
        }
    }

    #[derive(Clone, Copy)]
    struct TestPrefixMapper;

    impl crate::netgroup::GroupMapper for TestPrefixMapper {
        fn group(&self, ip: std::net::IpAddr) -> crate::netgroup::NetGroup {
            crate::netgroup::NetGroupManager::disabled().group(ip)
        }
    }

    fn network_index_of(addr: crate::net::NetSocketAddr) -> usize {
        super::network_index(crate::addr_relay::AddrNetwork::from_net_addr(addr.addr()))
    }

    fn assert_invariants<G: crate::netgroup::GroupMapper>(am: &super::AddrMan<G>) {
        assert_eq!(am.new_table.bucket_count(), super::NEW_BUCKET_COUNT);
        assert_eq!(am.tried_table.bucket_count(), super::TRIED_BUCKET_COUNT);
        assert!(am.tried_collisions.len() <= super::TRIED_COLLISIONS_MAX);
        assert_eq!(am.entries.len(), am.addr_to_id.len());
        assert_eq!(am.len(), am.entries.len());
        assert!(am.new_len() <= super::NEW_CAPACITY);
        assert!(am.tried_len() <= super::TRIED_CAPACITY);

        let mut seen_new_placements: std::collections::BTreeMap<
            super::AddrId,
            Vec<super::record::NewPlacement>,
        > = std::collections::BTreeMap::new();
        for (bucket_idx, bucket) in am.new_table.slots.iter().enumerate() {
            let mut expected_masks = [0_u64; super::NETWORK_COUNT];
            for (pos, slot) in bucket.iter().enumerate() {
                if let Some(id) = slot {
                    let entry = am.entries.get(id).unwrap().entry();
                    assert_ne!(entry.table, super::Table::Tried);
                    assert_eq!(
                        super::bucket_position(&am.secret_key, true, bucket_idx, entry.addr),
                        pos
                    );
                    let net_idx = network_index_of(entry.addr);
                    expected_masks[net_idx] |= super::slot_bit(pos);
                    seen_new_placements
                        .entry(*id)
                        .or_default()
                        .push(super::record::NewPlacement::new(bucket_idx, pos));
                }
            }
            assert_eq!(am.new_table.masks[bucket_idx], expected_masks);
        }

        let mut seen_tried = 0_usize;
        for (bucket_idx, bucket) in am.tried_table.slots.iter().enumerate() {
            let mut expected_masks = [0_u64; super::NETWORK_COUNT];
            for (pos, slot) in bucket.iter().enumerate() {
                if let Some(id) = slot {
                    let entry = am.entries.get(id).unwrap().entry();
                    assert_eq!(entry.table, super::Table::Tried);
                    let group = am.mapper.group_net(entry.addr.addr());
                    assert_eq!(
                        super::tried_bucket(&am.secret_key, entry.addr, group),
                        bucket_idx
                    );
                    assert_eq!(
                        super::bucket_position(&am.secret_key, false, bucket_idx, entry.addr),
                        pos
                    );
                    let net_idx = network_index_of(entry.addr);
                    expected_masks[net_idx] |= super::slot_bit(pos);
                    seen_tried += 1;
                }
            }
            assert_eq!(am.tried_table.masks[bucket_idx], expected_masks);
        }
        assert_eq!(seen_tried, am.tried_len());

        let mut counted_new = 0_usize;
        let mut counted_tried = 0_usize;
        let mut counted_new_networks = [0_usize; super::NETWORK_COUNT];
        let mut counted_tried_networks = [0_usize; super::NETWORK_COUNT];
        for (&id, record) in &am.entries {
            let entry = record.entry();
            assert_eq!(am.addr_to_id.get(&entry.addr), Some(&id));
            let net_idx = network_index_of(entry.addr);
            match record.placements() {
                super::record::EntryPlacements::Tried => {
                    assert_eq!(entry.table, super::Table::Tried);
                    counted_tried += 1;
                    counted_tried_networks[net_idx] += 1;
                    assert!(!seen_new_placements.contains_key(&id));
                }
                super::record::EntryPlacements::New(placements) => {
                    let super::Table::New { refs } = entry.table else {
                        panic!("new placements must belong to Table::New");
                    };
                    counted_new += 1;
                    counted_new_networks[net_idx] += 1;
                    assert!(usize::from(refs.get()) <= super::NEW_BUCKETS_PER_ADDRESS);
                    assert!(!placements.is_empty());
                    assert!(placements.is_sorted_by(|a, b| a.bucket() < b.bucket()));
                    assert_eq!(placements.len(), usize::from(refs.get()));
                    assert_eq!(
                        seen_new_placements
                            .get(&id)
                            .map(Vec::as_slice)
                            .unwrap_or(&[]),
                        placements
                    );
                }
            }
        }
        assert_eq!(counted_new, am.new_len());
        assert_eq!(counted_tried, am.tried_len());
        assert_eq!(am.new_table.entry_counts, counted_new_networks);
        assert_eq!(am.tried_table.entry_counts, counted_tried_networks);
    }

    #[test]
    fn routability_and_network_acceptability_rules() {
        let non_routable_v4 = [
            v4_ip(0, 1, 2, 3),
            v4_ip(10, 0, 0, 1),
            v4_ip(100, 64, 0, 1),
            v4_ip(100, 127, 255, 254),
            v4_ip(127, 0, 0, 1),
            v4_ip(169, 254, 1, 1),
            v4_ip(172, 16, 0, 1),
            v4_ip(192, 0, 0, 1),
            v4_ip(192, 0, 2, 1),
            v4_ip(192, 168, 1, 1),
            v4_ip(198, 18, 0, 1),
            v4_ip(198, 19, 255, 1),
            v4_ip(198, 51, 100, 1),
            v4_ip(203, 0, 113, 1),
            v4_ip(224, 0, 0, 1),
            v4_ip(240, 0, 0, 1),
            v4_ip(255, 255, 255, 255),
        ];
        for ip in non_routable_v4 {
            let sock = std::net::SocketAddr::new(ip, 8333);
            assert!(!super::is_acceptable(
                sock,
                crate::chainparams::Network::Mainnet
            ));
            assert!(!super::is_acceptable(
                sock,
                crate::chainparams::Network::Testnet4
            ));
            assert!(!super::is_acceptable(
                sock,
                crate::chainparams::Network::Signet
            ));
        }
        assert!(!super::is_acceptable(
            v4_addr(0, 0, 0, 0, 8333),
            crate::chainparams::Network::Regtest
        ));
        assert!(super::is_acceptable(
            v4_addr(127, 0, 0, 1, 18444),
            crate::chainparams::Network::Regtest
        ));
        assert!(super::is_acceptable(
            v4_addr(10, 0, 0, 1, 18444),
            crate::chainparams::Network::Regtest
        ));
        assert!(!super::is_acceptable(
            v4_addr(1, 2, 3, 4, 0),
            crate::chainparams::Network::Mainnet
        ));
        assert!(super::is_acceptable(
            v4_addr(1, 2, 3, 4, 8333),
            crate::chainparams::Network::Mainnet
        ));
        let non_routable_v6 = [
            "::",
            "::1",
            "ff02::1",
            "fc00::1",
            "fe80::1",
            "2001:db8::1",
            "2001:10::1",
            "2001:20::1",
            "::ffff:127.0.0.1",
            "::10.0.0.1",
            "64:ff9b::10.0.0.1",
            "2002:a00:1::1",
            "2001:0:4136:e378:8000:63bf:f5ff:fffe",
        ];
        for text in non_routable_v6 {
            let ip: std::net::IpAddr = text.parse().unwrap();
            assert!(
                !super::is_acceptable(
                    std::net::SocketAddr::new(ip, 8333),
                    crate::chainparams::Network::Mainnet
                ),
                "{text}"
            );
        }
        let routable_v6: std::net::IpAddr = "2606:4700:4700::1111".parse().unwrap();
        assert!(super::is_acceptable(
            std::net::SocketAddr::new(routable_v6, 8333),
            crate::chainparams::Network::Mainnet
        ));

        let mapper = TestPrefixMapper;
        assert_eq!(
            crate::netgroup::GroupMapper::group(&mapper, v4_ip(127, 0, 0, 1)),
            crate::netgroup::NetGroup::Local
        );
        assert_eq!(
            crate::netgroup::GroupMapper::group(&mapper, v4_ip(8, 8, 8, 8)),
            crate::netgroup::NetGroup::Ipv4Prefix16([8, 8])
        );
        assert_eq!(
            crate::netgroup::GroupMapper::group(&mapper, routable_v6),
            crate::netgroup::NetGroup::Ipv6Prefix32([0x26, 0x06, 0x47, 0x00])
        );
    }

    #[test]
    fn attempt_counts_one_failure_before_any_success_then_one_per_success() {
        let now = 30_000_000_u64;
        let mut rng = TestRng::new(3);
        let mut am = super::AddrMan::new(
            [0x07; 32],
            crate::chainparams::Network::Mainnet,
            TestPrefixMapper,
        );
        let a = v4_addr(45, 3, 3, 3, 8333);
        let b = v4_addr(46, 4, 4, 4, 8333);
        let src = v4_ip(99, 1, 1, 1);
        assert!(am.add(a, 1, now, src, 0, now, &mut rng));
        assert!(am.add(b, 1, now, src, 0, now, &mut rng));

        am.attempt(a, true, now + 10);
        assert_eq!(am.get(a).unwrap().attempts, 1);
        assert_eq!(am.get(a).unwrap().last_count_attempt, Some(now + 10));
        am.attempt(a, true, now + 20);
        assert_eq!(am.get(a).unwrap().attempts, 1);
        assert_eq!(am.get(a).unwrap().last_try, Some(now + 20));

        assert!(am.good(b, true, now + 30));
        am.attempt(a, true, now + 40);
        assert_eq!(am.get(a).unwrap().attempts, 2);
        am.attempt(a, true, now + 50);
        assert_eq!(am.get(a).unwrap().attempts, 2);
        assert_invariants(&am);
    }

    #[test]
    fn secret_key_bounds_source_and_target_bucket_reach() {
        let secret_a = [0x11_u8; 32];
        let secret_b = [0x22_u8; 32];
        let src_group = crate::netgroup::NetGroup::Asn(std::num::NonZeroU32::new(64512).unwrap());

        let mut new_buckets_a = std::collections::BTreeSet::new();
        let mut new_buckets_b = std::collections::BTreeSet::new();
        for i in 0_u32..5_000 {
            let target_group =
                crate::netgroup::NetGroup::Asn(std::num::NonZeroU32::new(i + 1).unwrap());
            new_buckets_a.insert(super::new_bucket(&secret_a, target_group, src_group));
            new_buckets_b.insert(super::new_bucket(&secret_b, target_group, src_group));
        }
        assert!(
            new_buckets_a.len() <= usize::try_from(super::NEW_BUCKETS_PER_SOURCE_GROUP).unwrap()
        );
        assert!(new_buckets_a.len() >= 32);
        assert_ne!(new_buckets_a, new_buckets_b);

        let mut tried_buckets_a = std::collections::BTreeSet::new();
        let mut tried_buckets_b = std::collections::BTreeSet::new();
        let target_group = crate::netgroup::NetGroup::Ipv4Prefix16([45, 77]);
        for i in 0_u16..2_000 {
            let addr = v4_addr(
                45,
                77,
                u8::try_from(i / 256).unwrap(),
                u8::try_from(i % 256).unwrap(),
                8333,
            );
            tried_buckets_a.insert(super::tried_bucket(&secret_a, addr, target_group));
            tried_buckets_b.insert(super::tried_bucket(&secret_b, addr, target_group));
        }
        assert!(tried_buckets_a.len() <= usize::try_from(super::TRIED_BUCKETS_PER_GROUP).unwrap());
        assert!(tried_buckets_a.len() >= 4);
        assert_ne!(tried_buckets_a, tried_buckets_b);
    }

    #[test]
    fn terrible_and_chance_boundaries() {
        let now = 10_000_000_u64;
        let base = super::AddrEntry {
            addr: v4_addr(8, 8, 8, 8, 8333),
            services: 1,
            source: v4_ip(1, 1, 1, 1).into(),
            last_seen: now,
            last_try: None,
            last_count_attempt: None,
            last_success: None,
            attempts: 0,
            table: super::Table::New {
                refs: std::num::NonZeroU8::MIN,
            },
        };
        assert!(!base.is_terrible(now));

        let mut recent_try_shields = base;
        recent_try_shields.last_seen = 0;
        recent_try_shields.last_try = Some(now - super::RECENT_TRY_GRACE_SECS);
        assert!(!recent_try_shields.is_terrible(now));
        recent_try_shields.last_try = Some(now - super::RECENT_TRY_GRACE_SECS - 1);
        assert!(recent_try_shields.is_terrible(now));

        let mut future = base;
        future.last_seen = now + super::FUTURE_MARGIN_SECS;
        assert!(!future.is_terrible(now));
        future.last_seen = now + super::FUTURE_MARGIN_SECS + 1;
        assert!(future.is_terrible(now));

        let mut stale = base;
        stale.last_seen = now - super::HORIZON_SECS;
        assert!(!stale.is_terrible(now));
        stale.last_seen = now - super::HORIZON_SECS - 1;
        assert!(stale.is_terrible(now));

        let mut retries = base;
        retries.attempts = super::RETRIES - 1;
        assert!(!retries.is_terrible(now));
        retries.attempts = super::RETRIES;
        assert!(retries.is_terrible(now));

        let mut old_success = base;
        old_success.last_success = Some(now - super::MIN_FAIL_SECS);
        old_success.attempts = super::MAX_FAILURES;
        assert!(!old_success.is_terrible(now));
        old_success.last_success = Some(now - super::MIN_FAIL_SECS - 1);
        old_success.attempts = super::MAX_FAILURES - 1;
        assert!(!old_success.is_terrible(now));
        old_success.attempts = super::MAX_FAILURES;
        assert!(old_success.is_terrible(now));

        assert_eq!(base.chance_scaled(now), super::CHANCE_SCALE);
        let mut recent = base;
        recent.last_try = Some(now - super::RECENT_TRY_DEPRIORITIZE_SECS + 1);
        assert_eq!(recent.chance_scaled(now), super::CHANCE_SCALE / 100);
        recent.last_try = Some(now - super::RECENT_TRY_DEPRIORITIZE_SECS);
        assert_eq!(recent.chance_scaled(now), super::CHANCE_SCALE);

        let mut failed1 = base;
        failed1.attempts = 1;
        assert_eq!(failed1.chance_scaled(now), 660_000);
        let mut failed8 = base;
        failed8.attempts = 8;
        let mut failed20 = base;
        failed20.attempts = 20;
        assert_eq!(failed8.chance_scaled(now), failed20.chance_scaled(now));
        assert!(failed8.chance_scaled(now) > 0);
        assert!(failed8.chance_scaled(now) < failed1.chance_scaled(now));
    }

    #[test]
    fn add_good_attempt_connected_and_selection_prefer_tried_and_recent() {
        let mut rng = TestRng::new(7);
        let now = 20_000_000_u64;
        let mut am = super::AddrMan::new(
            [0x42; 32],
            crate::chainparams::Network::Mainnet,
            TestPrefixMapper,
        );
        assert_eq!(am.secret_key(), &[0x42; 32]);
        assert_eq!(am.select(false, now, &mut rng), None);
        assert_eq!(am.select(true, now, &mut rng), None);

        let a1 = v4_addr(45, 1, 1, 1, 8333);
        let a2 = v4_addr(46, 2, 2, 2, 8333);
        let src = v4_ip(99, 1, 1, 1);

        assert!(!am.add(
            v4_addr(127, 0, 0, 1, 8333),
            1,
            now,
            src,
            7_200,
            now,
            &mut rng
        ));
        assert!(am.add(a1, 1, now, src, 7_200, now, &mut rng));
        assert_eq!(am.get(a1).unwrap().last_seen, now - 7_200);
        assert!(am.add(a2, 9, now, a2.addr(), 7_200, now, &mut rng));
        assert_eq!(am.get(a2).unwrap().last_seen, now);

        let ipv4_mapped_a1 = std::net::SocketAddr::new(
            std::net::IpAddr::V6(std::net::Ipv4Addr::new(45, 1, 1, 1).to_ipv6_mapped()),
            8333,
        );
        assert_eq!(am.get(ipv4_mapped_a1).unwrap().addr, a1);

        am.connected(a1, now - 7_200 + super::CONNECTED_UPDATE_INTERVAL_SECS);
        assert_eq!(am.get(a1).unwrap().last_seen, now - 7_200);
        am.connected(a1, now - 7_200 + super::CONNECTED_UPDATE_INTERVAL_SECS + 1);
        assert_eq!(
            am.get(a1).unwrap().last_seen,
            now - 7_200 + super::CONNECTED_UPDATE_INTERVAL_SECS + 1
        );

        assert!(am.good(a1, true, now));
        assert!(!am.good(a1, true, now + 10));
        assert!(!am.good(v4_addr(77, 77, 77, 77, 8333), true, now));
        assert_eq!(am.tried_len(), 1);
        assert_eq!(am.new_len(), 1);
        assert_eq!(am.len(), 2);

        am.attempt(a2, true, now + 10);
        assert_eq!(am.get(a2).unwrap().attempts, 1);
        am.attempt(a2, true, now + 20);
        assert_eq!(am.get(a2).unwrap().attempts, 1);
        am.attempt(a2, false, now + 30);
        assert_eq!(am.get(a2).unwrap().last_try, Some(now + 30));
        am.attempt(v4_addr(77, 77, 77, 77, 8333), true, now + 30);
        am.connected(v4_addr(77, 77, 77, 77, 8333), now + 30);

        let mut tried_picks = 0_usize;
        let mut new_picks = 0_usize;
        for _ in 0..200 {
            let pick = am.select(false, now + 10_000, &mut rng).unwrap();
            if pick == a1 {
                tried_picks += 1;
            } else {
                assert_eq!(pick, a2);
                new_picks += 1;
            }
        }
        assert!(tried_picks > 60);
        assert!(new_picks > 60);

        for _ in 0..20 {
            assert_eq!(am.select(true, now + 10_000, &mut rng), Some(a2));
        }

        assert!(am.good(a2, true, now + 100));
        assert_eq!(am.new_len(), 0);
        assert_eq!(am.tried_len(), 2);
        assert_eq!(am.select(true, now + 10_000, &mut rng), None);
        assert!(am.select(false, now + 10_000, &mut rng).is_some());

        assert_invariants(&am);
    }

    #[test]
    fn test_before_evict_collision_keep_replace_and_window_expiry() {
        let secret = [0x99; 32];
        let mapper = TestPrefixMapper;
        let base_addr = v4_addr(80, 1, 0, 1, 8333);
        let group = crate::netgroup::GroupMapper::group_net(&mapper, base_addr.addr());
        let target_bucket = super::tried_bucket(&secret, base_addr, group);
        let target_pos = super::bucket_position(&secret, false, target_bucket, base_addr);

        let mut collider = None;
        for third in 0_u8..=255 {
            for fourth in 1_u8..=254 {
                let candidate = v4_addr(80, 1, third, fourth, 8333);
                if candidate == base_addr {
                    continue;
                }
                let b = super::tried_bucket(&secret, candidate, group);
                let p = super::bucket_position(&secret, false, b, candidate);
                if b == target_bucket && p == target_pos {
                    collider = Some(candidate);
                    break;
                }
            }
            if collider.is_some() {
                break;
            }
        }
        let collider = collider.expect("found colliding tried address in same /16");

        let mut rng = TestRng::new(11);
        let t0 = 50_000_000_u64;
        let src = v4_ip(90, 1, 1, 1);

        let mut am_keep = super::AddrMan::new(secret, crate::chainparams::Network::Mainnet, mapper);
        assert_eq!(am_keep.select_tried_collision(t0, &mut rng, |_| true), None);
        assert!(am_keep.add(base_addr, 1, t0, src, 0, t0, &mut rng));
        assert!(am_keep.good(base_addr, true, t0));
        assert!(am_keep.add(collider, 1, t0 + 1, src, 0, t0 + 1, &mut rng));
        assert!(!am_keep.good(collider, true, t0 + 2));
        assert_eq!(am_keep.tried_collisions_len(), 1);
        assert_eq!(
            am_keep.select_tried_collision(
                t0 + super::COLLISION_TRY_GRACE_SECS + 1,
                &mut rng,
                |_| true
            ),
            Some(base_addr)
        );

        am_keep.resolve_collisions(t0 + super::REPLACEMENT_SECS - 1);
        assert_eq!(am_keep.tried_collisions_len(), 0);
        assert_eq!(am_keep.get(base_addr).unwrap().table, super::Table::Tried);
        assert_ne!(am_keep.get(collider).unwrap().table, super::Table::Tried);
        assert_invariants(&am_keep);

        let mut am_replace =
            super::AddrMan::new(secret, crate::chainparams::Network::Mainnet, mapper);
        assert!(am_replace.add(base_addr, 1, t0, src, 0, t0, &mut rng));
        assert!(am_replace.good(base_addr, true, t0));
        let t1 = t0 + super::REPLACEMENT_SECS + 10;
        assert!(am_replace.add(collider, 1, t1, src, 0, t1, &mut rng));
        assert!(!am_replace.good(collider, true, t1));
        assert_eq!(am_replace.tried_collisions_len(), 1);

        am_replace.attempt(base_addr, true, t1 + 10);
        am_replace.resolve_collisions(t1 + 10 + super::COLLISION_TRY_GRACE_SECS);
        assert_eq!(am_replace.tried_collisions_len(), 1);
        assert_eq!(
            am_replace.get(base_addr).unwrap().table,
            super::Table::Tried
        );

        am_replace.resolve_collisions(t1 + 10 + super::COLLISION_TRY_GRACE_SECS + 1);
        assert_eq!(am_replace.tried_collisions_len(), 0);
        assert_eq!(am_replace.get(collider).unwrap().table, super::Table::Tried);
        assert_ne!(
            am_replace.get(base_addr).unwrap().table,
            super::Table::Tried
        );
        assert_eq!(refs(am_replace.get(base_addr).unwrap()), 1);
        assert_invariants(&am_replace);

        let mut am_window =
            super::AddrMan::new(secret, crate::chainparams::Network::Mainnet, mapper);
        assert!(am_window.add(base_addr, 1, t0, src, 0, t0, &mut rng));
        assert!(am_window.good(base_addr, true, t0));
        let t2 = t0 + super::REPLACEMENT_SECS + 100;
        assert!(am_window.add(collider, 1, t2, src, 0, t2, &mut rng));
        assert!(!am_window.good(collider, true, t2));
        am_window.resolve_collisions(t2 + super::TEST_WINDOW_SECS);
        assert_eq!(am_window.tried_collisions_len(), 1);
        am_window.resolve_collisions(t2 + super::TEST_WINDOW_SECS + 1);
        assert_eq!(am_window.tried_collisions_len(), 0);
        assert_eq!(am_window.get(collider).unwrap().table, super::Table::Tried);
        assert_ne!(am_window.get(base_addr).unwrap().table, super::Table::Tried);
        assert_invariants(&am_window);
    }

    #[test]
    fn property_randomized_operations_preserve_all_bounds_and_invariants() {
        let mut rng = TestRng::new(0xdead_beef);
        let mut am = super::AddrMan::new(
            [0x5a; 32],
            crate::chainparams::Network::Mainnet,
            TestPrefixMapper,
        );
        let mut now = 100_000_000_u64;
        let mut known = Vec::new();

        for step in 0..1_500_u64 {
            now = now.saturating_add(super::AddrRng::next_u64(&mut rng) % 900);
            let op = super::AddrRng::next_u64(&mut rng) % 10;
            match op {
                0..=4 => {
                    let a = u8::try_from(1 + (super::AddrRng::next_u64(&mut rng) % 80)).unwrap();
                    let a = if a == 10 { 11 } else { a };
                    let b = u8::try_from(super::AddrRng::next_u64(&mut rng) % 250).unwrap();
                    let c = u8::try_from(super::AddrRng::next_u64(&mut rng) % 16).unwrap();
                    let d = u8::try_from(1 + (super::AddrRng::next_u64(&mut rng) % 250)).unwrap();
                    let addr = v4_addr(a, b, c, d, 8333);
                    let src_a =
                        u8::try_from(20 + (super::AddrRng::next_u64(&mut rng) % 40)).unwrap();
                    let src = v4_ip(src_a, 1, 1, 1);
                    if am.add(addr, 1, now, src, 7_200, now, &mut rng) && known.len() < 400 {
                        known.push(addr);
                    }
                }
                5..=6 => {
                    if !known.is_empty() {
                        let idx = usize::try_from(
                            super::AddrRng::next_u64(&mut rng)
                                % u64::try_from(known.len()).unwrap(),
                        )
                        .unwrap();
                        let _ = am.good(known[idx], (step % 3) != 0, now);
                    }
                }
                7 => {
                    if let Some(pick) = am.select((step % 2) == 0, now, &mut rng) {
                        am.attempt(pick, true, now);
                    }
                }
                8 => {
                    if let Some(pick) = am.select_tried_collision(now, &mut rng, |_| true) {
                        am.attempt(pick, true, now);
                    }
                }
                _ => {
                    am.resolve_collisions(now);
                }
            }
            if step % 100 == 0 {
                assert_invariants(&am);
            }
        }
        assert_invariants(&am);
        assert!(!am.is_empty());
        assert!(am.tried_len() > 0);
    }

    struct ConstRng(u64);

    impl super::AddrRng for ConstRng {
        fn next_u64(&mut self) -> u64 {
            self.0
        }
    }

    #[test]
    fn ipv6_boundaries_and_encoding_distinctness() {
        let g_asn = crate::netgroup::NetGroup::Asn(std::num::NonZeroU32::MIN).to_bytes();
        let g_v4 = crate::netgroup::NetGroup::Ipv4Prefix16([1, 0]).to_bytes();
        let g_v6 = crate::netgroup::NetGroup::Ipv6Prefix32([1, 0, 0, 0]).to_bytes();
        let g_local = crate::netgroup::NetGroup::Local.to_bytes();
        assert_ne!(g_asn, g_v4);
        assert_ne!(g_v4, g_v6);
        assert_ne!(g_v6, g_local);
        assert_ne!(g_asn, g_local);

        let k1 = super::encode_addr_key(v4_addr(8, 8, 8, 8, 8333));
        let k2 = super::encode_addr_key(v4_addr(8, 8, 8, 8, 8334));
        let k3 = super::encode_addr_key(
            std::net::SocketAddr::new(
                std::net::IpAddr::V6(std::net::Ipv4Addr::new(8, 8, 8, 8).to_ipv6_mapped()),
                8333,
            )
            .into(),
        );
        let k4 = super::encode_addr_key(
            std::net::SocketAddr::new("2606:4700:4700::1111".parse().unwrap(), 8333).into(),
        );
        assert_eq!(k1, k3);
        assert_ne!(k1, k2);
        assert_ne!(k1, k4);
    }

    #[test]
    fn add_update_intervals_refcount_cap_and_new_bucket_eviction() {
        let mut zero_rng = ConstRng(0);
        let mut one_rng = ConstRng(1);
        let secret = [0x33; 32];
        let mapper = TestPrefixMapper;
        let now = 30_000_000_u64;
        let a = v4_addr(55, 1, 1, 1, 8333);
        let src0 = v4_ip(70, 1, 1, 1);

        let mut am = super::AddrMan::new(secret, crate::chainparams::Network::Mainnet, mapper);
        assert!(am.add(a, 1, now - 10_000, src0, 0, now, &mut zero_rng));
        assert!(!am.add(a, 2, now - 10_000, src0, 0, now, &mut zero_rng));
        assert_eq!(am.get(a).unwrap().services, 3);

        let online_ts = now - super::ONLINE_WINDOW_SECS + 1;
        let mut am_online =
            super::AddrMan::new(secret, crate::chainparams::Network::Mainnet, mapper);
        assert!(am_online.add(
            a,
            1,
            online_ts - super::UPDATE_INTERVAL_ONLINE_SECS,
            src0,
            0,
            now,
            &mut zero_rng
        ));
        assert!(!am_online.add(a, 1, online_ts, src0, 0, now, &mut zero_rng));
        assert_eq!(
            am_online.get(a).unwrap().last_seen,
            online_ts - super::UPDATE_INTERVAL_ONLINE_SECS
        );
        let _ = am_online.add(a, 1, online_ts + 1, src0, 0, now, &mut zero_rng);
        assert_eq!(am_online.get(a).unwrap().last_seen, online_ts + 1);

        let offline_ts = now - super::ONLINE_WINDOW_SECS;
        let mut am_offline =
            super::AddrMan::new(secret, crate::chainparams::Network::Mainnet, mapper);
        assert!(am_offline.add(
            a,
            1,
            offline_ts - super::UPDATE_INTERVAL_OFFLINE_SECS,
            src0,
            0,
            now,
            &mut zero_rng
        ));
        assert!(!am_offline.add(a, 1, offline_ts, src0, 0, now, &mut zero_rng));
        assert_eq!(
            am_offline.get(a).unwrap().last_seen,
            offline_ts - super::UPDATE_INTERVAL_OFFLINE_SECS
        );
        let _ = am_offline.add(a, 1, offline_ts + 1, src0, 0, now, &mut zero_rng);
        assert_eq!(am_offline.get(a).unwrap().last_seen, offline_ts + 1);

        let mut am_refs = super::AddrMan::new(secret, crate::chainparams::Network::Mainnet, mapper);
        assert!(am_refs.add(
            a,
            1,
            now - 10_000,
            v4_ip(70, 0, 1, 1),
            0,
            now,
            &mut zero_rng
        ));
        assert!(!am_refs.add(a, 1, now - 5_000, v4_ip(71, 0, 1, 1), 0, now, &mut one_rng));
        assert_eq!(refs(am_refs.get(a).unwrap()), 1);

        let mut ts = now - 4_000;
        for src_b in 1_u8..=200 {
            ts += 1;
            let _ = am_refs.add(a, 1, ts, v4_ip(71, src_b, 1, 1), 0, now, &mut zero_rng);
            if refs(am_refs.get(a).unwrap()) == super::NEW_BUCKETS_PER_ADDRESS {
                break;
            }
        }
        assert_eq!(
            refs(am_refs.get(a).unwrap()),
            super::NEW_BUCKETS_PER_ADDRESS
        );
        assert!(!am_refs.add(a, 1, ts + 100, v4_ip(72, 99, 1, 1), 0, now, &mut zero_rng));
        assert_eq!(
            refs(am_refs.get(a).unwrap()),
            super::NEW_BUCKETS_PER_ADDRESS
        );
        assert_invariants(&am_refs);

        assert!(am_refs.good(a, true, now));
        assert!(!am_refs.add(a, 4, ts + 200, v4_ip(73, 1, 1, 1), 0, now, &mut zero_rng));
        assert_eq!(am_refs.get(a).unwrap().services, 5);
        assert_invariants(&am_refs);

        let a_group = crate::netgroup::GroupMapper::group_net(&mapper, a.addr());
        let src_group = crate::netgroup::GroupMapper::group(&mapper, src0);
        let b_a = super::new_bucket(&secret, a_group, src_group);
        let p_a = super::bucket_position(&secret, true, b_a, a);
        let mut new_collider = None;
        for c in 0_u8..=255 {
            for d in 1_u8..=254 {
                let cand = v4_addr(55, 1, c, d, 8333);
                if cand == a {
                    continue;
                }
                if super::bucket_position(&secret, true, b_a, cand) == p_a {
                    new_collider = Some(cand);
                    break;
                }
            }
            if new_collider.is_some() {
                break;
            }
        }
        let new_collider = new_collider.expect("found colliding new address");

        let mut am_col = super::AddrMan::new(secret, crate::chainparams::Network::Mainnet, mapper);
        assert!(am_col.add(a, 1, now, src0, 0, now, &mut zero_rng));
        assert!(!am_col.add(new_collider, 1, now, src0, 0, now, &mut zero_rng));
        assert_eq!(am_col.new_len(), 1);
        assert!(am_col.get(new_collider).is_none());
        assert_invariants(&am_col);

        let mut extra_src = None;
        for sb in 1_u8..=200 {
            let s = v4_ip(75, sb, 1, 1);
            let sg = crate::netgroup::GroupMapper::group(&mapper, s);
            if super::new_bucket(&secret, a_group, sg) != b_a {
                extra_src = Some(s);
                break;
            }
        }
        assert!(am_col.add(
            a,
            1,
            now + 10,
            extra_src.unwrap(),
            0,
            now + 10,
            &mut zero_rng
        ));
        assert_eq!(refs(am_col.get(a).unwrap()), 2);
        assert!(am_col.add(new_collider, 1, now + 20, src0, 0, now + 20, &mut zero_rng));
        assert_eq!(refs(am_col.get(a).unwrap()), 1);
        assert_eq!(refs(am_col.get(new_collider).unwrap()), 1);
        assert_eq!(am_col.new_len(), 2);
        assert_invariants(&am_col);

        let mut am_terrible =
            super::AddrMan::new(secret, crate::chainparams::Network::Mainnet, mapper);
        assert!(am_terrible.add(
            a,
            1,
            now - super::HORIZON_SECS - 10,
            src0,
            0,
            now,
            &mut zero_rng
        ));
        assert!(am_terrible.add(new_collider, 1, now, src0, 0, now, &mut zero_rng));
        assert!(am_terrible.get(a).is_none());
        assert!(am_terrible.get(new_collider).is_some());
        assert_invariants(&am_terrible);

        let mut am_known =
            super::AddrMan::new(secret, crate::chainparams::Network::Mainnet, mapper);
        assert!(am_known.add(
            new_collider,
            1,
            now - 100,
            extra_src.unwrap(),
            0,
            now,
            &mut zero_rng
        ));
        assert!(am_known.add(
            a,
            1,
            now - super::HORIZON_SECS - 10,
            src0,
            0,
            now,
            &mut zero_rng
        ));
        assert!(am_known.add(new_collider, 1, now, src0, 0, now, &mut zero_rng));
        assert!(am_known.get(a).is_none());
        assert_eq!(refs(am_known.get(new_collider).unwrap()), 2);
        assert_invariants(&am_known);
    }

    #[test]
    fn selection_penalizes_failures_and_fallback_and_collision_cap() {
        let secret = [0x77; 32];
        let mapper = TestPrefixMapper;
        let now = 60_000_000_u64;
        let src = v4_ip(88, 1, 1, 1);
        let mut rng = TestRng::new(2026);

        let mut am = super::AddrMan::new(secret, crate::chainparams::Network::Mainnet, mapper);
        let fresh = v4_addr(61, 1, 1, 1, 8333);
        let penalized = v4_addr(62, 2, 2, 2, 8333);
        assert!(am.add(fresh, 1, now, src, 0, now, &mut rng));
        assert!(am.add(penalized, 1, now, src, 0, now, &mut rng));

        for step in 1_u64..=8 {
            am.last_good = Some(now + step * 10);
            am.attempt(penalized, true, now + step * 10);
        }
        assert_eq!(am.get(penalized).unwrap().attempts, 8);

        let mut fresh_picks = 0_usize;
        let mut penalized_picks = 0_usize;
        for _ in 0..200 {
            let pick = am.select(true, now + 100, &mut rng).unwrap();
            if pick == fresh {
                fresh_picks += 1;
            } else {
                penalized_picks += 1;
            }
        }
        assert!(fresh_picks > penalized_picks * 4);

        let mut only_penalized =
            super::AddrMan::new(secret, crate::chainparams::Network::Mainnet, mapper);
        assert!(only_penalized.add(penalized, 1, now, src, 0, now, &mut rng));
        for step in 1_u64..=8 {
            only_penalized.last_good = Some(now + step * 10);
            only_penalized.attempt(penalized, true, now + step * 10);
        }
        let mut stuck_rng = ConstRng(super::CHANCE_SCALE - 1);
        let fallback_pick = only_penalized
            .select(true, now + 100, &mut stuck_rng)
            .unwrap();
        assert_eq!(fallback_pick, penalized);

        let mut am_cap = super::AddrMan::new(secret, crate::chainparams::Network::Mainnet, mapper);
        let base_addr = v4_addr(81, 1, 0, 1, 8333);
        let group = crate::netgroup::GroupMapper::group_net(&mapper, base_addr.addr());
        let target_bucket = super::tried_bucket(&secret, base_addr, group);
        let target_pos = super::bucket_position(&secret, false, target_bucket, base_addr);
        assert!(am_cap.add(base_addr, 1, now, src, 0, now, &mut rng));
        assert!(am_cap.good(base_addr, true, now));

        let mut colliders = Vec::new();
        for third in 0_u8..=255 {
            for fourth in 1_u8..=254 {
                let candidate = v4_addr(81, 1, third, fourth, 8333);
                if candidate == base_addr {
                    continue;
                }
                let b = super::tried_bucket(&secret, candidate, group);
                let p = super::bucket_position(&secret, false, b, candidate);
                if b == target_bucket && p == target_pos {
                    colliders.push(candidate);
                    if colliders.len() > super::TRIED_COLLISIONS_MAX {
                        break;
                    }
                }
            }
            if colliders.len() > super::TRIED_COLLISIONS_MAX {
                break;
            }
        }
        assert!(colliders.len() > super::TRIED_COLLISIONS_MAX);
        for (i, &c) in colliders.iter().enumerate() {
            let s = v4_ip(91, u8::try_from(i + 1).unwrap(), 1, 1);
            if am_cap.add(c, 1, now + 1, s, 0, now + 1, &mut rng) {
                assert!(!am_cap.good(c, true, now + 2));
            }
        }
        assert_eq!(am_cap.tried_collisions_len(), super::TRIED_COLLISIONS_MAX);

        let first_collider = colliders[0];
        let mut am_empty_slot =
            super::AddrMan::new(secret, crate::chainparams::Network::Mainnet, mapper);
        assert!(am_empty_slot.add(base_addr, 1, now, src, 0, now, &mut rng));
        assert!(am_empty_slot.good(base_addr, true, now));
        assert!(am_empty_slot.add(first_collider, 1, now + 1, src, 0, now + 1, &mut rng));
        assert!(!am_empty_slot.good(first_collider, true, now + 2));
        let base_id = am_empty_slot
            .tried_table
            .slot(target_bucket, target_pos)
            .unwrap();
        let base_network = crate::addr_relay::AddrNetwork::from_net_addr(base_addr.addr());
        am_empty_slot
            .tried_table
            .clear_slot(target_bucket, target_pos, base_id, base_network);
        am_empty_slot.tried_table.uncount_entry(base_network);
        am_empty_slot.resolve_collisions(now + 3);
        assert_eq!(am_empty_slot.tried_collisions_len(), 0);
        assert_eq!(
            am_empty_slot.get(first_collider).unwrap().table,
            super::Table::Tried
        );

        let mut am_exact_rep =
            super::AddrMan::new(secret, crate::chainparams::Network::Mainnet, mapper);
        assert!(am_exact_rep.add(base_addr, 1, now, src, 0, now, &mut rng));
        assert!(am_exact_rep.good(base_addr, true, now));
        let near_rep = now + super::REPLACEMENT_SECS - 10;
        assert!(am_exact_rep.add(first_collider, 1, near_rep, src, 0, near_rep, &mut rng));
        assert!(!am_exact_rep.good(first_collider, true, near_rep));
        am_exact_rep.resolve_collisions(now + super::REPLACEMENT_SECS);
        assert_eq!(am_exact_rep.tried_collisions_len(), 1);
        assert_invariants(&am_exact_rep);
    }

    struct SeqRng {
        values: Vec<u64>,
        idx: usize,
        default: u64,
    }

    impl SeqRng {
        fn new(values: Vec<u64>, default: u64) -> Self {
            Self {
                values,
                idx: 0,
                default,
            }
        }
    }

    impl super::AddrRng for SeqRng {
        fn next_u64(&mut self) -> u64 {
            let value = self.values.get(self.idx).copied().unwrap_or(self.default);
            self.idx = self.idx.saturating_add(1);
            value
        }
    }

    #[test]
    fn exact_selection_hash_position_never_tried_and_never_succeeded_guards() {
        let secret = [0xab; 32];
        let mapper = TestPrefixMapper;

        let mut positions = std::collections::BTreeSet::new();
        for i in 1_u8..=200 {
            positions.insert(super::bucket_position(
                &secret,
                true,
                0,
                v4_addr(50, 1, 1, i, 8333),
            ));
        }
        assert!(positions.len() >= 32);

        let never_tried = super::AddrEntry {
            addr: v4_addr(8, 8, 8, 8, 8333),
            services: 1,
            source: v4_ip(1, 1, 1, 1).into(),
            last_seen: 30,
            last_try: None,
            last_count_attempt: None,
            last_success: None,
            attempts: super::RETRIES,
            table: super::Table::New {
                refs: std::num::NonZeroU8::MIN,
            },
        };
        assert!(never_tried.is_terrible(30));
        let mut untried_zero_attempts = never_tried;
        untried_zero_attempts.attempts = 0;
        assert_eq!(untried_zero_attempts.chance_scaled(30), super::CHANCE_SCALE);

        let now = 80_000_000_u64;
        let mut am = super::AddrMan::new(secret, crate::chainparams::Network::Mainnet, mapper);
        let a1 = v4_addr(44, 1, 1, 1, 8333);
        let src1 = v4_ip(70, 1, 1, 1);
        let mut rng_two = ConstRng(2);
        assert!(am.add(a1, 1, now - 10_000, src1, 0, now, &mut rng_two));
        let mut src2 = None;
        let g1 = crate::netgroup::GroupMapper::group_net(&mapper, a1.addr());
        let b1 = super::new_bucket(
            &secret,
            g1,
            crate::netgroup::GroupMapper::group(&mapper, src1),
        );
        for sb in 2_u8..=200 {
            let cand = v4_ip(70, sb, 1, 1);
            if super::new_bucket(
                &secret,
                g1,
                crate::netgroup::GroupMapper::group(&mapper, cand),
            ) != b1
            {
                src2 = Some(cand);
                break;
            }
        }
        assert!(am.add(a1, 1, now - 9_000, src2.unwrap(), 0, now, &mut rng_two));
        assert_eq!(refs(am.get(a1).unwrap()), 2);

        let a2 = v4_addr(45, 2, 2, 2, 8333);
        assert!(am.add(a2, 1, now, src1, 0, now, &mut rng_two));
        assert!(am.good(a1, true, now + 10));
        am.attempt(a2, true, now + 10);
        assert_eq!(am.get(a2).unwrap().attempts, 1);
        am.attempt(a2, true, now + 20);
        assert_eq!(am.get(a2).unwrap().attempts, 1);

        let mut pick_tried_rng = ConstRng(0);
        assert_eq!(
            am.select(false, now + 10_000, &mut pick_tried_rng),
            Some(a1)
        );
        let mut pick_new_rng = ConstRng(1);
        assert_eq!(am.select(false, now + 10_000, &mut pick_new_rng), Some(a2));

        let mut am_same_bucket =
            super::AddrMan::new(secret, crate::chainparams::Network::Mainnet, mapper);
        let s_addr1 = v4_addr(66, 1, 1, 1, 8333);
        let s_group = crate::netgroup::GroupMapper::group_net(&mapper, s_addr1.addr());
        let sb = super::new_bucket(
            &secret,
            s_group,
            crate::netgroup::GroupMapper::group(&mapper, src1),
        );
        let sp1 = super::bucket_position(&secret, true, sb, s_addr1);
        let mut s_addr2 = None;
        for d in 2_u8..=250 {
            let cand = v4_addr(66, 1, 1, d, 8333);
            let p = super::bucket_position(&secret, true, sb, cand);
            if p != sp1 {
                s_addr2 = Some((cand, p));
                break;
            }
        }
        let (s_addr2, sp2) = s_addr2.unwrap();
        let mut rng0 = ConstRng(0);
        assert!(am_same_bucket.add(s_addr1, 1, now, src1, 0, now, &mut rng0));
        assert!(am_same_bucket.add(s_addr2, 1, now, src1, 0, now, &mut rng0));

        let sb_u64 = u64::try_from(sb).unwrap();
        let sp1_u64 = u64::try_from(sp1).unwrap();
        let sp2_u64 = u64::try_from(sp2).unwrap();
        let mut seq_p1 = SeqRng::new(
            vec![
                sb_u64,
                u64::try_from(super::BUCKET_SIZE).unwrap() + sp1_u64,
                super::CHANCE_SCALE - 1,
            ],
            0,
        );
        assert_eq!(
            am_same_bucket
                .select(true, now + 10_000, &mut seq_p1)
                .unwrap(),
            s_addr1
        );
        let mut seq_p2 = SeqRng::new(
            vec![
                sb_u64,
                u64::try_from(super::BUCKET_SIZE).unwrap() + sp2_u64,
                super::CHANCE_SCALE - 1,
            ],
            0,
        );
        assert_eq!(
            am_same_bucket
                .select(true, now + 10_000, &mut seq_p2)
                .unwrap(),
            s_addr2
        );

        let mut am_chance =
            super::AddrMan::new(secret, crate::chainparams::Network::Mainnet, mapper);
        assert!(am_chance.add(s_addr1, 1, now, src1, 0, now, &mut rng0));
        am_chance.last_good = Some(now + 5);
        am_chance.attempt(s_addr1, true, now + 5);
        assert_eq!(
            am_chance.get(s_addr1).unwrap().chance_scaled(now + 10_000),
            660_000
        );

        let mut seq_factor = SeqRng::new(
            vec![sb_u64, sp1_u64, 660_000, sb_u64, sp1_u64, 700_000],
            super::CHANCE_SCALE - 1,
        );
        assert_eq!(
            am_chance
                .select(true, now + 10_000, &mut seq_factor)
                .unwrap(),
            s_addr1
        );
        assert_eq!(seq_factor.idx, 6);

        let mut seq_mod = SeqRng::new(
            vec![sb_u64, sp1_u64, super::CHANCE_SCALE + 100],
            super::CHANCE_SCALE - 1,
        );
        assert_eq!(
            am_chance.select(true, now + 10_000, &mut seq_mod).unwrap(),
            s_addr1
        );
        assert_eq!(seq_mod.idx, 3);

        let mut am_fallback =
            super::AddrMan::new(secret, crate::chainparams::Network::Mainnet, mapper);
        let fb1 = v4_addr(67, 1, 1, 1, 8333);
        let fb_b1 = super::new_bucket(
            &secret,
            crate::netgroup::GroupMapper::group_net(&mapper, fb1.addr()),
            crate::netgroup::GroupMapper::group(&mapper, src1),
        );
        let mut fb2 = None;
        for b_oct in 2_u8..=200 {
            let cand = v4_addr(67, b_oct, 1, 1, 8333);
            let b = super::new_bucket(
                &secret,
                crate::netgroup::GroupMapper::group_net(&mapper, cand.addr()),
                crate::netgroup::GroupMapper::group(&mapper, src1),
            );
            if b != fb_b1 {
                fb2 = Some((cand, b));
                break;
            }
        }
        let (fb2, fb_b2) = fb2.unwrap();
        assert!(am_fallback.add(fb1, 1, now, src1, 0, now, &mut rng0));
        assert!(am_fallback.add(fb2, 1, now, src1, 0, now, &mut rng0));
        let mut empty_bucket = 0_usize;
        for b in 0..super::NEW_BUCKET_COUNT {
            if b != fb_b1 && b != fb_b2 {
                empty_bucket = b;
                break;
            }
        }
        let mut fb_values = Vec::with_capacity(super::SELECT_ITERS_MAX * 2 + 1);
        for _ in 0..super::SELECT_ITERS_MAX {
            fb_values.push(u64::try_from(empty_bucket).unwrap());
            fb_values.push(0);
        }
        fb_values
            .push(u64::try_from(super::NEW_BUCKET_COUNT).unwrap() + u64::try_from(fb_b2).unwrap());
        let mut seq_fb = SeqRng::new(fb_values, 0);
        assert_eq!(
            am_fallback.select(true, now + 10_000, &mut seq_fb).unwrap(),
            fb2
        );

        let base_addr = v4_addr(82, 1, 0, 1, 8333);
        let group = crate::netgroup::GroupMapper::group_net(&mapper, base_addr.addr());
        let tb = super::tried_bucket(&secret, base_addr, group);
        let tp = super::bucket_position(&secret, false, tb, base_addr);
        let mut collider = None;
        for third in 0_u8..=255 {
            for fourth in 1_u8..=254 {
                let candidate = v4_addr(82, 1, third, fourth, 8333);
                if candidate == base_addr {
                    continue;
                }
                let b = super::tried_bucket(&secret, candidate, group);
                let p = super::bucket_position(&secret, false, b, candidate);
                if b == tb && p == tp {
                    collider = Some(candidate);
                    break;
                }
            }
            if collider.is_some() {
                break;
            }
        }
        let collider = collider.unwrap();

        assert_eq!(super::pick_index(100, super::BUCKET_SIZE), 36);
        assert_eq!(super::pick_index(u64::MAX, super::BUCKET_SIZE), 63);

        let mut am_zero_guard =
            super::AddrMan::new(secret, crate::chainparams::Network::Mainnet, mapper);
        assert!(am_zero_guard.add(base_addr, 1, 100, src1, 0, 100, &mut rng0));
        assert!(am_zero_guard.good(base_addr, true, 100));
        let base_id = *am_zero_guard.addr_to_id.get(&base_addr).unwrap();
        am_zero_guard
            .entries
            .get_mut(&base_id)
            .unwrap()
            .clear_try_and_success();
        assert!(am_zero_guard.add(collider, 1, 100, src1, 0, 100, &mut rng0));
        assert!(!am_zero_guard.good(collider, true, 100));
        am_zero_guard.resolve_collisions(100 + super::COLLISION_TRY_GRACE_SECS + 1);
        assert_eq!(am_zero_guard.tried_collisions_len(), 1);
        assert_eq!(
            am_zero_guard.get(base_addr).unwrap().table,
            super::Table::Tried
        );
        am_zero_guard.resolve_collisions(100 + super::TEST_WINDOW_SECS + 1);
        assert_eq!(am_zero_guard.tried_collisions_len(), 0);
        assert_eq!(
            am_zero_guard.get(collider).unwrap().table,
            super::Table::Tried
        );
        assert_invariants(&am_zero_guard);
    }

    fn sign_body(mut body: Vec<u8>) -> Vec<u8> {
        let checksum = bitcoin_hashes::sha256d::Hash::hash(&body);
        body.extend_from_slice(checksum.as_byte_array());
        body
    }

    fn file_header(
        network: crate::chainparams::Network,
        secret: [u8; 32],
        last_good: Option<u64>,
        tried_count: u32,
        new_count: u32,
    ) -> Vec<u8> {
        let mut body = Vec::new();
        body.extend_from_slice(&super::FILE_MAGIC);
        body.extend_from_slice(&network.magic());
        body.extend_from_slice(&secret);
        match last_good {
            None => body.push(0),
            Some(ts) => {
                body.push(1);
                body.extend_from_slice(&ts.to_le_bytes());
            }
        }
        body.extend_from_slice(&tried_count.to_le_bytes());
        body.extend_from_slice(&new_count.to_le_bytes());
        body
    }

    fn temp_dir(tag: &str) -> std::path::PathBuf {
        let path = std::env::temp_dir().join(format!(
            "elo-addrman-{tag}-{}-{}",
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
    fn persistence_round_trips_secret_key_tried_and_multi_ref_new_entries() {
        let secret = [0x42_u8; 32];
        let net = crate::chainparams::Network::Mainnet;
        let mapper = crate::netgroup::NetGroupManager::disabled();
        let now = 50_000_000_u64;
        let mut am = super::AddrMan::new(secret, net, mapper.clone());
        assert!(am.is_empty());
        assert!(am.is_dirty());

        let empty_encoded = am.encode();
        assert_eq!(empty_encoded.len(), super::FILE_BYTES_MIN);
        let decoded_empty = super::AddrMan::decode(net, mapper.clone(), &empty_encoded).unwrap();
        assert_eq!(decoded_empty.secret_key(), &secret);
        assert!(decoded_empty.is_empty());
        assert!(!decoded_empty.is_dirty());
        assert_eq!(decoded_empty.last_good, None);
        assert_eq!(decoded_empty.encode(), empty_encoded);
        assert_invariants(&decoded_empty);

        let tried_v4 = v4_addr(44, 1, 2, 3, 8333);
        let tried_v6 = std::net::SocketAddr::new("2606:4700:4700::1111".parse().unwrap(), 8333);
        let new_multi = v4_addr(45, 2, 3, 4, 8333);
        let new_v6 = std::net::SocketAddr::new("2001:4860:4860::8888".parse().unwrap(), 8333);
        let src_v4 = v4_ip(70, 1, 1, 1);
        let src_v6: std::net::IpAddr = "2606:4700:4700::2222".parse().unwrap();

        let mut zero_rng = ConstRng(0);
        assert!(am.add(tried_v4, 9, now - 5_000, src_v4, 0, now, &mut zero_rng));
        assert!(am.good(tried_v4, true, now - 4_000));
        am.attempt(tried_v4, true, now - 3_000);

        assert!(am.add(tried_v6, 1, now - 5_000, src_v6, 0, now, &mut zero_rng));
        assert!(am.good(tried_v6, true, now - 2_000));

        assert!(am.add(new_multi, 5, now - 10_000, src_v4, 0, now, &mut zero_rng));
        let mut added_second_ref = false;
        for b in 2_u8..=200 {
            if am.add(
                new_multi,
                8,
                now - 9_000,
                v4_ip(71, b, 1, 1),
                0,
                now,
                &mut zero_rng,
            ) {
                added_second_ref = true;
                break;
            }
        }
        assert!(added_second_ref);
        assert_eq!(refs(am.get(new_multi).unwrap()), 2);
        am.attempt(new_multi, true, now - 500);

        assert!(am.add(new_v6, 1, now - 20_000, src_v6, 0, now, &mut zero_rng));
        am.connected(new_v6, now);

        let encoded = am.encode();
        let loaded = super::AddrMan::decode(net, mapper.clone(), &encoded).unwrap();
        assert_invariants(&loaded);
        assert_eq!(loaded.secret_key(), &secret);
        assert_eq!(loaded.last_good, Some(now - 2_000));
        assert_eq!(loaded.tried_len(), 2);
        assert_eq!(loaded.new_len(), 2);
        assert_eq!(loaded.len(), 4);
        assert!(!loaded.is_empty());
        assert!(!loaded.is_dirty());
        for addr in [tried_v4, tried_v6.into(), new_multi, new_v6.into()] {
            assert_eq!(loaded.get(addr), am.get(addr), "{addr}");
        }
        assert_eq!(loaded.encode(), encoded);
    }

    #[test]
    fn decode_rejects_every_corruption_and_invariant_violation() {
        let net = crate::chainparams::Network::Mainnet;
        let mapper = TestPrefixMapper;
        let secret = [0x55_u8; 32];
        let now = 50_000_000_u64;

        assert_eq!(
            super::AddrMan::decode(net, mapper, &[0_u8; super::FILE_BYTES_MIN - 1]).err(),
            Some(super::DecodeError::TooShort)
        );
        assert_eq!(
            super::AddrMan::decode(net, mapper, &vec![0_u8; super::FILE_BYTES_MAX + 1]).err(),
            Some(super::DecodeError::TooLarge)
        );

        let mut am = super::AddrMan::new(secret, net, mapper);
        let a1 = v4_addr(44, 1, 1, 1, 8333);
        let a2 = v4_addr(45, 2, 2, 2, 8333);
        let src = v4_ip(70, 1, 1, 1);
        let mut rng = ConstRng(0);
        assert!(am.add(a1, 1, now, src, 0, now, &mut rng));
        assert!(am.good(a1, true, now));
        assert!(am.add(a2, 1, now, src, 0, now, &mut rng));
        let valid = am.encode();

        let mut bad_checksum = valid.clone();
        let last = bad_checksum.len() - 1;
        bad_checksum[last] ^= 0xff;
        assert_eq!(
            super::AddrMan::decode(net, mapper, &bad_checksum).err(),
            Some(super::DecodeError::ChecksumMismatch)
        );

        let mut bad_magic = file_header(net, secret, None, 0, 0);
        bad_magic[..8].copy_from_slice(b"BADMAGIC");
        assert_eq!(
            super::AddrMan::decode(net, mapper, &sign_body(bad_magic)).err(),
            Some(super::DecodeError::BadMagic)
        );

        assert_eq!(
            super::AddrMan::decode(crate::chainparams::Network::Testnet4, mapper, &valid).err(),
            Some(super::DecodeError::WrongNetwork)
        );

        let mut bad_last_good_flag = file_header(net, secret, None, 0, 0);
        bad_last_good_flag[44] = 2;
        assert_eq!(
            super::AddrMan::decode(net, mapper, &sign_body(bad_last_good_flag)).err(),
            Some(super::DecodeError::InvalidFlag(2))
        );

        let too_many_tried = file_header(
            net,
            secret,
            None,
            u32::try_from(super::TRIED_CAPACITY + 1).unwrap(),
            0,
        );
        assert_eq!(
            super::AddrMan::decode(net, mapper, &sign_body(too_many_tried)).err(),
            Some(super::DecodeError::TooManyTried(
                u32::try_from(super::TRIED_CAPACITY + 1).unwrap()
            ))
        );

        let too_many_new = file_header(
            net,
            secret,
            None,
            0,
            u32::try_from(super::NEW_CAPACITY + 1).unwrap(),
        );
        assert_eq!(
            super::AddrMan::decode(net, mapper, &sign_body(too_many_new)).err(),
            Some(super::DecodeError::TooManyNew(
                u32::try_from(super::NEW_CAPACITY + 1).unwrap()
            ))
        );

        assert_eq!(
            super::AddrMan::decode(net, mapper, &vec![0_u8; super::FILE_BYTES_MAX]).err(),
            Some(super::DecodeError::ChecksumMismatch)
        );
        let max_tried = file_header(
            net,
            secret,
            None,
            u32::try_from(super::TRIED_CAPACITY).unwrap(),
            0,
        );
        assert_eq!(
            super::AddrMan::decode(net, mapper, &sign_body(max_tried)).err(),
            Some(super::DecodeError::TooShort)
        );
        let max_new = file_header(
            net,
            secret,
            None,
            0,
            u32::try_from(super::NEW_CAPACITY).unwrap(),
        );
        assert_eq!(
            super::AddrMan::decode(net, mapper, &sign_body(max_new)).err(),
            Some(super::DecodeError::TooShort)
        );

        assert_eq!(
            super::AddrMan::decode(
                net,
                mapper,
                &sign_body(file_header(net, secret, None, 1, 0))
            )
            .err(),
            Some(super::DecodeError::TooShort)
        );

        let mut trailing = file_header(net, secret, None, 0, 0);
        trailing.push(0x99);
        assert_eq!(
            super::AddrMan::decode(net, mapper, &sign_body(trailing)).err(),
            Some(super::DecodeError::TrailingBytes)
        );

        let mut bad_kind = file_header(net, secret, None, 1, 0);
        bad_kind.push(99);
        assert_eq!(
            super::AddrMan::decode(net, mapper, &sign_body(bad_kind)).err(),
            Some(super::DecodeError::InvalidKind(99))
        );

        let make_entry = |addr: crate::net::NetSocketAddr, flags: u8| {
            let mut buf = Vec::new();
            addr.addr().encode_tagged(&mut buf);
            buf.extend_from_slice(&addr.port().to_be_bytes());
            buf.extend_from_slice(&1_u64.to_le_bytes());
            crate::net::NetAddr::from(src).encode_tagged(&mut buf);
            buf.extend_from_slice(&now.to_le_bytes());
            buf.push(flags);
            buf.extend_from_slice(&0_u32.to_le_bytes());
            buf
        };

        let mut unroutable = file_header(net, secret, None, 1, 0);
        unroutable.extend_from_slice(&make_entry(v4_addr(127, 0, 0, 1, 8333), 0));
        assert_eq!(
            super::AddrMan::decode(net, mapper, &sign_body(unroutable)).err(),
            Some(super::DecodeError::InvalidAddress)
        );

        let mut bad_entry_flag = file_header(net, secret, None, 1, 0);
        bad_entry_flag.extend_from_slice(&make_entry(a1, 0x08));
        assert_eq!(
            super::AddrMan::decode(net, mapper, &sign_body(bad_entry_flag)).err(),
            Some(super::DecodeError::InvalidFlag(0x08))
        );

        let mut dup_tried = file_header(net, secret, None, 2, 0);
        dup_tried.extend_from_slice(&make_entry(a1, 0));
        dup_tried.extend_from_slice(&make_entry(a1, 0));
        assert_eq!(
            super::AddrMan::decode(net, mapper, &sign_body(dup_tried)).err(),
            Some(super::DecodeError::DuplicateAddress)
        );

        let mut dup_cross = file_header(net, secret, None, 1, 1);
        dup_cross.extend_from_slice(&make_entry(a1, 0));
        dup_cross.extend_from_slice(&make_entry(a1, 0));
        dup_cross.push(1);
        dup_cross.extend_from_slice(&0_u16.to_le_bytes());
        assert_eq!(
            super::AddrMan::decode(net, mapper, &sign_body(dup_cross)).err(),
            Some(super::DecodeError::DuplicateAddress)
        );

        let mut zero_refs = file_header(net, secret, None, 0, 1);
        zero_refs.extend_from_slice(&make_entry(a2, 0));
        zero_refs.push(0);
        assert_eq!(
            super::AddrMan::decode(net, mapper, &sign_body(zero_refs)).err(),
            Some(super::DecodeError::InvalidRefs(0))
        );

        let mut too_many_refs = file_header(net, secret, None, 0, 1);
        too_many_refs.extend_from_slice(&make_entry(a2, 0));
        too_many_refs.push(u8::try_from(super::NEW_BUCKETS_PER_ADDRESS + 1).unwrap());
        assert_eq!(
            super::AddrMan::decode(net, mapper, &sign_body(too_many_refs)).err(),
            Some(super::DecodeError::InvalidRefs(
                u8::try_from(super::NEW_BUCKETS_PER_ADDRESS + 1).unwrap()
            ))
        );

        let mut max_refs = file_header(net, secret, None, 0, 1);
        max_refs.extend_from_slice(&make_entry(a2, 0));
        max_refs.push(u8::try_from(super::NEW_BUCKETS_PER_ADDRESS).unwrap());
        for bucket in 0..u16::try_from(super::NEW_BUCKETS_PER_ADDRESS).unwrap() {
            max_refs.extend_from_slice(&bucket.to_le_bytes());
        }
        let max_refs = sign_body(max_refs);
        let decoded_max_refs = super::AddrMan::decode(net, mapper, &max_refs).unwrap();
        assert_eq!(decoded_max_refs.encode(), max_refs);
        assert_eq!(
            decoded_max_refs.get(a2).unwrap().table,
            super::Table::New {
                refs: std::num::NonZeroU8::new(
                    u8::try_from(super::NEW_BUCKETS_PER_ADDRESS).unwrap()
                )
                .unwrap(),
            }
        );

        let mut bad_bucket = file_header(net, secret, None, 0, 1);
        bad_bucket.extend_from_slice(&make_entry(a2, 0));
        bad_bucket.push(1);
        bad_bucket.extend_from_slice(
            &u16::try_from(super::NEW_BUCKET_COUNT)
                .unwrap()
                .to_le_bytes(),
        );
        assert_eq!(
            super::AddrMan::decode(net, mapper, &sign_body(bad_bucket)).err(),
            Some(super::DecodeError::InvalidBucket(
                u16::try_from(super::NEW_BUCKET_COUNT).unwrap()
            ))
        );

        let mut unsorted_bucket = file_header(net, secret, None, 0, 1);
        unsorted_bucket.extend_from_slice(&make_entry(a2, 0));
        unsorted_bucket.push(2);
        unsorted_bucket.extend_from_slice(&5_u16.to_le_bytes());
        unsorted_bucket.extend_from_slice(&5_u16.to_le_bytes());
        assert_eq!(
            super::AddrMan::decode(net, mapper, &sign_body(unsorted_bucket)).err(),
            Some(super::DecodeError::UnsortedBucket)
        );

        let mut decreasing_bucket = file_header(net, secret, None, 0, 1);
        decreasing_bucket.extend_from_slice(&make_entry(a2, 0));
        decreasing_bucket.push(2);
        decreasing_bucket.extend_from_slice(&5_u16.to_le_bytes());
        decreasing_bucket.extend_from_slice(&4_u16.to_le_bytes());
        assert_eq!(
            super::AddrMan::decode(net, mapper, &sign_body(decreasing_bucket)).err(),
            Some(super::DecodeError::UnsortedBucket)
        );

        let target_pos = super::bucket_position(&secret, true, 0, a2);
        let mut same_pos = None;
        for d in 1_u8..=254 {
            let cand = v4_addr(46, 3, 4, d, 8333);
            if super::bucket_position(&secret, true, 0, cand) == target_pos {
                same_pos = Some(cand);
                break;
            }
        }
        let same_pos = same_pos.unwrap();
        let mut collision = file_header(net, secret, None, 0, 2);
        collision.extend_from_slice(&make_entry(a2, 0));
        collision.push(1);
        collision.extend_from_slice(&0_u16.to_le_bytes());
        collision.extend_from_slice(&make_entry(same_pos, 0));
        collision.push(1);
        collision.extend_from_slice(&0_u16.to_le_bytes());
        assert_eq!(
            super::AddrMan::decode(net, mapper, &sign_body(collision)).err(),
            Some(super::DecodeError::BucketCollision)
        );
    }

    #[test]
    fn tried_collision_on_asmap_change_demotes_cleanly_and_marks_dirty() {
        #[derive(Clone, Copy)]
        struct FixedGroupMapper(crate::netgroup::NetGroup);

        impl crate::netgroup::GroupMapper for FixedGroupMapper {
            fn group(&self, _: std::net::IpAddr) -> crate::netgroup::NetGroup {
                self.0
            }
        }

        let secret = [0x91_u8; 32];
        let net = crate::chainparams::Network::Mainnet;
        let now = 50_000_000_u64;
        let src = v4_ip(70, 1, 1, 1);

        let unified_group =
            crate::netgroup::NetGroup::Asn(std::num::NonZeroU32::new(64_500).unwrap());
        let base = v4_addr(44, 1, 0, 1, 8333);
        let tb = super::tried_bucket(&secret, base, unified_group);
        let tp = super::bucket_position(&secret, false, tb, base);

        let mut collider = None;
        for third in 0_u8..=255 {
            for fourth in 1_u8..=254 {
                let cand = v4_addr(45, 2, third, fourth, 8333);
                if super::tried_bucket(&secret, cand, unified_group) == tb
                    && super::bucket_position(&secret, false, tb, cand) == tp
                {
                    collider = Some(cand);
                    break;
                }
            }
            if collider.is_some() {
                break;
            }
        }
        let collider = collider.unwrap();

        let mut am = super::AddrMan::new(secret, net, TestPrefixMapper);
        let mut rng = ConstRng(0);
        assert!(am.add(base, 1, now, src, 0, now, &mut rng));
        assert!(am.good(base, true, now));
        assert!(am.add(collider, 1, now, src, 0, now, &mut rng));
        assert!(am.good(collider, true, now));
        assert_eq!(am.tried_len(), 2);
        let encoded = am.encode();

        let reloaded =
            super::AddrMan::decode(net, FixedGroupMapper(unified_group), &encoded).unwrap();
        assert_invariants(&reloaded);
        assert!(reloaded.is_dirty());
        assert_eq!(reloaded.tried_len(), 1);
        assert_eq!(reloaded.new_len(), 1);
        assert_eq!(reloaded.len(), 2);
        assert_eq!(reloaded.get(base).unwrap().table, super::Table::Tried);
        assert_eq!(
            reloaded.get(collider).unwrap().table,
            super::Table::New {
                refs: std::num::NonZeroU8::MIN
            }
        );
    }

    #[test]
    fn load_and_save_handle_missing_corrupt_torn_oversized_and_io_errors() {
        let dir = temp_dir("io");
        let net = crate::chainparams::Network::Mainnet;
        let mapper = crate::netgroup::NetGroupManager::disabled();
        let path = dir.join(super::FILENAME);
        let fresh_key = [0xaa_u8; 32];

        let (mut am, outcome) = super::AddrMan::load(&dir, net, mapper.clone(), fresh_key).unwrap();
        assert_eq!(outcome, super::LoadOutcome::Missing);
        assert_eq!(am.secret_key(), &fresh_key);
        assert!(am.is_empty());
        assert!(am.is_dirty());

        let addr = v4_addr(44, 1, 2, 3, 8333);
        let src = v4_ip(70, 1, 1, 1);
        let now = 50_000_000_u64;
        let mut rng = super::SystemAddrRng::from_seed(7);
        assert!(am.add(addr, 1, now, src, 0, now, &mut rng));
        assert!(am.good(addr, true, now));
        let saved = am.snapshot_if_dirty().unwrap().write(&dir).unwrap();
        am.mark_saved(saved);
        assert!(!am.is_dirty());
        assert!(path.exists());
        assert!(!dir.join(super::FILENAME_TMP).exists());
        let mode = std::os::unix::fs::PermissionsExt::mode(
            &std::fs::metadata(&path).unwrap().permissions(),
        ) & 0o777;
        assert_eq!(mode, 0o600);

        let (loaded, outcome) =
            super::AddrMan::load(&dir, net, mapper.clone(), [0xbb; 32]).unwrap();
        assert_eq!(outcome, super::LoadOutcome::Loaded);
        assert_eq!(loaded.secret_key(), &fresh_key);
        assert_eq!(loaded.tried_len(), 1);
        assert_eq!(loaded.get(addr).unwrap().table, super::Table::Tried);
        assert!(!loaded.is_dirty());

        let (wrong_net, outcome) = super::AddrMan::load(
            &dir,
            crate::chainparams::Network::Testnet4,
            mapper.clone(),
            [0xcc; 32],
        )
        .unwrap();
        assert_eq!(outcome, super::LoadOutcome::Corrupt);
        assert_eq!(wrong_net.secret_key(), &[0xcc; 32]);
        assert!(wrong_net.is_empty());

        let full_bytes = std::fs::read(&path).unwrap();
        std::fs::write(&path, &full_bytes[..full_bytes.len() / 2]).unwrap();
        let (torn, outcome) = super::AddrMan::load(&dir, net, mapper.clone(), [0xdd; 32]).unwrap();
        assert_eq!(outcome, super::LoadOutcome::Corrupt);
        assert_eq!(torn.secret_key(), &[0xdd; 32]);
        assert!(torn.is_empty());

        std::fs::write(&path, b"not an addrman file").unwrap();
        let (corrupt, outcome) =
            super::AddrMan::load(&dir, net, mapper.clone(), [0xee; 32]).unwrap();
        assert_eq!(outcome, super::LoadOutcome::Corrupt);
        assert_eq!(corrupt.secret_key(), &[0xee; 32]);
        assert!(corrupt.is_empty());

        std::fs::write(&path, vec![0_u8; super::FILE_BYTES_MAX + 16]).unwrap();
        let (oversized, outcome) =
            super::AddrMan::load(&dir, net, mapper.clone(), [0xff; 32]).unwrap();
        assert_eq!(outcome, super::LoadOutcome::Corrupt);
        assert_eq!(oversized.secret_key(), &[0xff; 32]);
        assert!(oversized.is_empty());

        std::fs::remove_file(&path).unwrap();
        std::fs::create_dir(&path).unwrap();
        assert!(super::AddrMan::load(&dir, net, mapper.clone(), fresh_key).is_err());
        std::fs::remove_dir(&path).unwrap();

        std::fs::remove_dir_all(&dir).unwrap();
        assert!(am.snapshot().write(&dir).is_err());
    }

    #[test]
    fn dirty_tracking_preserves_mutations_occurring_after_snapshot() {
        let secret = [0x12_u8; 32];
        let net = crate::chainparams::Network::Mainnet;
        let mapper = TestPrefixMapper;
        let now = 50_000_000_u64;
        let src = v4_ip(70, 1, 1, 1);
        let a1 = v4_addr(44, 1, 1, 1, 8333);
        let a2 = v4_addr(45, 2, 2, 2, 8333);
        let mut rng = super::SystemAddrRng::from_seed(1);

        let mut am = super::AddrMan::new(secret, net, mapper);
        let dir = temp_dir("dirty");
        assert!(am.is_dirty());
        let snap1 = am.snapshot_if_dirty().unwrap();
        assert_eq!(snap1.encode().len(), super::FILE_BYTES_MIN);
        let gen1 = snap1.write(&dir).unwrap();
        am.mark_saved(gen1);
        assert!(!am.is_dirty());
        assert!(am.snapshot_if_dirty().is_none());

        assert!(am.add(a1, 1, now - 10_000, src, 0, now, &mut rng));
        assert!(am.is_dirty());
        let snap2 = am.snapshot_if_dirty().unwrap();
        assert!(am.add(a2, 1, now, src, 0, now, &mut rng));
        let gen2 = snap2.write(&dir).unwrap();
        am.mark_saved(gen2);
        assert!(am.is_dirty());
        let gen3 = am.snapshot_if_dirty().unwrap().write(&dir).unwrap();
        am.mark_saved(gen3);
        assert!(!am.is_dirty());

        assert!(!am.add(a1, 2, now - 10_000, src, 0, now, &mut rng));
        assert!(am.is_dirty());
        let gen4 = am.snapshot_if_dirty().unwrap().write(&dir).unwrap();
        am.mark_saved(gen4);
        assert!(!am.is_dirty());

        assert!(!am.add(a1, 2, now - 10_000, src, 0, now, &mut rng));
        assert!(!am.is_dirty());

        am.set_services(a1, 9);
        assert_eq!(am.get(a1).unwrap().services, 9);
        assert!(am.is_dirty());
        let gen_svc = am.snapshot_if_dirty().unwrap().write(&dir).unwrap();
        am.mark_saved(gen_svc);
        assert!(!am.is_dirty());
        am.set_services(a1, 9);
        assert!(!am.is_dirty());

        am.attempt(a1, true, now);
        assert!(am.is_dirty());
        let gen5 = am.snapshot_if_dirty().unwrap().write(&dir).unwrap();
        am.mark_saved(gen5);
        assert!(!am.is_dirty());

        am.connected(a1, now);
        assert!(am.is_dirty());
        let gen6 = am.snapshot_if_dirty().unwrap().write(&dir).unwrap();
        am.mark_saved(gen6);
        assert!(!am.is_dirty());

        am.connected(a1, now + super::CONNECTED_UPDATE_INTERVAL_SECS);
        assert!(!am.is_dirty());

        assert!(am.good(a1, true, now + 10));
        assert!(am.is_dirty());

        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn random_helpers_and_sanitize_addr_time_behave_as_specified() {
        let k1 = super::random_secret_key().unwrap();
        let k2 = super::random_secret_key().unwrap();
        assert_ne!(k1, k2);

        let mut os_rng = super::SystemAddrRng::from_urandom().unwrap();
        assert_ne!(
            super::AddrRng::next_u64(&mut os_rng),
            super::AddrRng::next_u64(&mut os_rng)
        );

        let mut seeded = super::SystemAddrRng::from_seed(0);
        assert_eq!(super::AddrRng::next_u64(&mut seeded), 0xe220_a839_7b1d_cdaf);
        assert_eq!(super::AddrRng::next_u64(&mut seeded), 0x6e78_9e6a_a1b9_65f4);

        let now = 1_700_000_000_u64;
        let fallback = now - 432_000;
        assert_eq!(super::sanitize_addr_time(0, now), fallback);
        assert_eq!(
            super::sanitize_addr_time(u32::try_from(super::ADDR_TIME_MIN_SECS).unwrap(), now),
            fallback
        );
        assert_eq!(
            super::sanitize_addr_time(u32::try_from(super::ADDR_TIME_MIN_SECS + 1).unwrap(), now),
            super::ADDR_TIME_MIN_SECS + 1
        );
        assert_eq!(
            super::sanitize_addr_time(u32::try_from(now + super::FUTURE_MARGIN_SECS).unwrap(), now),
            now + super::FUTURE_MARGIN_SECS
        );
        assert_eq!(
            super::sanitize_addr_time(
                u32::try_from(now + super::FUTURE_MARGIN_SECS + 1).unwrap(),
                now
            ),
            fallback
        );
        assert_eq!(super::sanitize_addr_time(0, 100), 0);
    }

    #[test]
    fn get_addr_samples_non_terrible_entries_with_pct_and_cap_bounds() {
        let mut am = super::AddrMan::new(
            [7; 32],
            crate::chainparams::Network::Mainnet,
            TestPrefixMapper,
        );
        let mut rng = TestRng::new(1);
        let now = 1_700_000_000_u64;
        assert!(am.get_addr(1_000, 23, now, &mut rng).is_empty());

        for i in 1..=20_u8 {
            let addr = v4_addr(45, i, 0, 1, 8333);
            let source = v4_ip(46, i, 0, 1);
            assert!(am.add(
                addr,
                u64::from(i) | 9,
                now - u64::from(i),
                source,
                0,
                now,
                &mut rng
            ));
        }
        assert_eq!(am.len(), 20);

        assert!(am.get_addr(0, 23, now, &mut rng).is_empty());
        assert!(am.get_addr(1_000, 0, now, &mut rng).is_empty());

        let pct_23 = am.get_addr(1_000, 23, now, &mut rng);
        assert_eq!(pct_23.len(), 4);
        let unique: std::collections::BTreeSet<crate::net::NetSocketAddr> =
            pct_23.iter().map(|entry| entry.addr).collect();
        assert_eq!(unique.len(), 4);
        for entry in &pct_23 {
            let stored = am.get(entry.addr).unwrap();
            assert_eq!(entry.services, stored.services);
            assert_eq!(u64::from(entry.time), stored.last_seen);
        }

        let capped = am.get_addr(2, 100, now, &mut rng);
        assert_eq!(capped.len(), 2);

        let all = am.get_addr(1_000, 100, now, &mut rng);
        assert_eq!(all.len(), 20);

        let mut rng_a = TestRng::new(101);
        let mut rng_b = TestRng::new(202);
        let sample_a = am.get_addr(1_000, 100, now, &mut rng_a);
        let sample_b = am.get_addr(1_000, 100, now, &mut rng_b);
        assert_ne!(sample_a, sample_b);

        let future = now + super::HORIZON_SECS + 10;
        let fresh_addr = v4_addr(50, 50, 0, 1, 8333);
        let clamped_time = u64::from(u32::MAX) + 500;
        assert!(am.add(
            fresh_addr,
            1 << 40,
            clamped_time,
            v4_ip(51, 51, 0, 1),
            0,
            clamped_time,
            &mut rng,
        ));
        let fresh_only = am.get_addr(1_000, 100, clamped_time, &mut rng);
        assert_eq!(fresh_only.len(), 1);
        assert_eq!(fresh_only[0].addr, fresh_addr);
        assert_eq!(fresh_only[0].services, 1 << 40);
        assert_eq!(fresh_only[0].time, u32::MAX);

        assert!(am.get_addr(1_000, 100, future, &mut rng).is_empty());
    }

    #[test]
    fn rejects_all_service_bits_spam_in_add_set_services_and_decode() {
        let mut am = super::AddrMan::new(
            [0x42; 32],
            crate::chainparams::Network::Mainnet,
            crate::netgroup::NetGroupManager::new(None),
        );
        let mut rng = super::SystemAddrRng::from_seed(77);
        let now = 1_700_000_000_u64;
        let source = std::net::IpAddr::V4(std::net::Ipv4Addr::new(45, 1, 1, 1));
        let spam_addr = std::net::SocketAddr::from(([45, 1, 1, 10], 8333));
        let plain_addr = std::net::SocketAddr::from(([45, 1, 1, 11], 8333));
        let utreexo_addr = std::net::SocketAddr::from(([45, 1, 1, 12], 8333));

        assert!(!super::is_acceptable_services(u64::MAX));
        assert!(super::is_acceptable_services(
            crate::protocol::ServiceFlags::UTREEXO.bits()
        ));

        assert!(!am.add(spam_addr, u64::MAX, now, source, 0, now, &mut rng));
        assert!(am.get(spam_addr).is_none());
        assert_eq!(am.len(), 0);

        let low_bits = 0x0000_0000_ffff_ffff_u64;
        let high_bits = 0xffff_ffff_0000_0000_u64;
        assert!(am.add(plain_addr, low_bits, now, source, 0, now, &mut rng));
        assert!(!am.add(plain_addr, high_bits, now, source, 0, now, &mut rng));
        assert_eq!(am.get(plain_addr).unwrap().services, low_bits);
        am.set_services(plain_addr, u64::MAX);
        assert_eq!(am.get(plain_addr).unwrap().services, low_bits);
        am.set_services(
            plain_addr,
            crate::protocol::ServiceFlags::NETWORK_WITNESS.bits(),
        );
        assert_eq!(
            am.get(plain_addr).unwrap().services,
            crate::protocol::ServiceFlags::NETWORK_WITNESS.bits()
        );

        let utreexo_bits = crate::protocol::ServiceFlags::NETWORK_WITNESS.bits()
            | crate::protocol::ServiceFlags::UTREEXO.bits();
        assert!(am.add(utreexo_addr, utreexo_bits, now, source, 0, now, &mut rng));

        let mut encoded = am.encode();
        let needle = utreexo_bits.to_le_bytes();
        let pos = encoded
            .windows(needle.len())
            .position(|window| window == needle)
            .expect("encoded services found");
        encoded[pos..pos + 8].copy_from_slice(&u64::MAX.to_le_bytes());
        let body_len = encoded.len() - crate::peer_file::CHECKSUM_LEN;
        let checksum = bitcoin_hashes::sha256d::Hash::hash(&encoded[..body_len]);
        encoded[body_len..].copy_from_slice(checksum.as_byte_array());
        assert_eq!(
            super::AddrMan::decode(
                crate::chainparams::Network::Mainnet,
                crate::netgroup::NetGroupManager::new(None),
                &encoded,
            )
            .err(),
            Some(super::DecodeError::InvalidServices)
        );
    }

    #[test]
    fn tor_v3_entries_roundtrip_through_addrman_and_old_magic_is_nonfatal() {
        let net = crate::chainparams::Network::Mainnet;
        let mapper = TestPrefixMapper;
        let secret = [0x7a_u8; 32];
        let now = 50_000_000_u64;
        let mut am = super::AddrMan::new(secret, net, mapper);
        let mut rng = TestRng::new(12345);

        let tor_key_1 = [0x12_u8; crate::net::TORV3_PUBKEY_LEN];
        let tor_key_2 = [0x94_u8; crate::net::TORV3_PUBKEY_LEN];
        let tor_addr_1 = crate::net::NetSocketAddr::tor_v3(tor_key_1, 8333);
        let tor_addr_2 = crate::net::NetSocketAddr::tor_v3(tor_key_2, 8333);
        let tor_zero =
            crate::net::NetSocketAddr::tor_v3([0_u8; crate::net::TORV3_PUBKEY_LEN], 8333);

        assert!(!am.add(
            tor_zero,
            1,
            now,
            crate::net::NetAddr::TorV3(tor_key_1),
            0,
            now,
            &mut rng
        ));
        assert!(am.add(
            tor_addr_1,
            9,
            now - 1_000,
            crate::net::NetAddr::TorV3(tor_key_2),
            0,
            now,
            &mut rng
        ));
        assert!(am.add(
            tor_addr_2,
            1,
            now - 500,
            v4_ip(198, 51, 100, 1),
            0,
            now,
            &mut rng
        ));
        assert!(am.good(tor_addr_1, true, now));
        assert_eq!(am.tried_len(), 1);
        assert_eq!(am.new_len(), 1);
        assert!(am.select(false, now, &mut rng).is_some());
        assert_invariants(&am);

        let encoded = am.encode();
        assert_eq!(&encoded[..8], b"ELOADDR2");
        let loaded = super::AddrMan::decode(net, mapper, &encoded).unwrap();
        assert_invariants(&loaded);
        assert_eq!(loaded.get(tor_addr_1), am.get(tor_addr_1));
        assert_eq!(loaded.get(tor_addr_2), am.get(tor_addr_2));

        let dir = std::env::temp_dir().join(format!(
            "elo-addrman-torv3-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let mut old_file = encoded.clone();
        old_file[..8].copy_from_slice(b"ELOADDR1");
        let body_len = old_file.len() - crate::peer_file::CHECKSUM_LEN;
        let checksum = bitcoin_hashes::sha256d::Hash::hash(&old_file[..body_len]);
        old_file[body_len..].copy_from_slice(checksum.as_byte_array());
        std::fs::write(dir.join(super::FILENAME), &old_file).unwrap();
        let (fallback, _) = super::AddrMan::load(&dir, net, mapper, [0x11_u8; 32]).unwrap();
        assert!(fallback.is_empty());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn snapshot_preserves_legacy_encoding_and_isolates_mutations() {
        let net = crate::chainparams::Network::Mainnet;
        let mapper = TestPrefixMapper;
        let secret = [0x5c_u8; 32];
        let now = 50_000_000_u64;
        let mut am = super::AddrMan::new(secret, net, mapper);
        let mut rng = ConstRng(0);

        let src_a = v4_ip(70, 1, 1, 1);
        let src_b = v4_ip(80, 2, 2, 2);
        let src_c = std::net::IpAddr::V6(std::net::Ipv6Addr::new(0x2001, 0x0db9, 1, 2, 3, 4, 5, 6));
        let tor_src = crate::net::NetAddr::TorV3([0x33_u8; crate::net::TORV3_PUBKEY_LEN]);

        let tried_v6_hi = crate::net::NetSocketAddr::from(std::net::SocketAddr::new(
            std::net::IpAddr::V6(std::net::Ipv6Addr::new(0x2001, 0x0db9, 9, 9, 1, 2, 3, 4)),
            8333,
        ));
        let tried_v4_hi = v4_addr(90, 9, 9, 9, 8333);
        let tried_v4_lo = v4_addr(44, 1, 1, 1, 8333);
        let tried_tor =
            crate::net::NetSocketAddr::tor_v3([0x22_u8; crate::net::TORV3_PUBKEY_LEN], 8333);

        let new_v6_hi = crate::net::NetSocketAddr::from(std::net::SocketAddr::new(
            std::net::IpAddr::V6(std::net::Ipv6Addr::new(0x2001, 0x0db9, 8, 8, 1, 2, 3, 4)),
            8333,
        ));
        let new_v4_hi = v4_addr(88, 8, 8, 8, 8333);
        let new_v4_lo = v4_addr(45, 2, 2, 2, 8333);
        let new_tor =
            crate::net::NetSocketAddr::tor_v3([0x99_u8; crate::net::TORV3_PUBKEY_LEN], 8333);

        assert!(am.add(tried_v6_hi, 1, now - 5_000, src_c, 0, now, &mut rng));
        assert!(am.add(tried_v4_hi, 9, now - 4_000, src_a, 0, now, &mut rng));
        assert!(am.add(tried_v4_lo, 1, now - 3_000, src_b, 0, now, &mut rng));
        assert!(am.add(tried_tor, 1, now - 2_000, tor_src, 0, now, &mut rng));
        assert!(am.good(tried_v6_hi, true, now));
        assert!(am.good(tried_v4_hi, true, now + 1));
        assert!(am.good(tried_v4_lo, true, now + 2));
        assert!(am.good(tried_tor, true, now + 3));
        am.attempt(tried_v4_hi, true, now + 4);
        am.attempt(tried_v4_lo, false, now + 5);

        assert!(am.add(new_v6_hi, 1, now - 1_500, src_a, 0, now, &mut rng));
        assert!(am.add(new_v6_hi, 1, now - 1_300, src_c, 0, now, &mut rng));
        assert!(am.add(new_v4_hi, 1, now - 1_200, src_b, 0, now, &mut rng));
        assert!(am.add(new_v4_hi, 1, now - 1_100, src_a, 0, now, &mut rng));
        assert!(am.add(new_v4_lo, 9, now - 1_000, src_c, 0, now, &mut rng));
        assert!(am.add(new_tor, 1, now - 900, tor_src, 0, now, &mut rng));
        am.attempt(new_v4_hi, true, now + 6);

        assert_eq!(refs(am.get(new_v6_hi).unwrap()), 2);
        assert_eq!(refs(am.get(new_v4_hi).unwrap()), 2);
        assert_eq!(am.tried_len(), 4);
        assert_eq!(am.new_len(), 4);

        let snap = am.snapshot_if_dirty().unwrap();
        let expected = snap.encode();
        let (_, checksum) = expected
            .split_last_chunk::<{ crate::peer_file::CHECKSUM_LEN }>()
            .unwrap();
        let legacy_checksum = [
            0x37, 0x9f, 0xf1, 0x66, 0x22, 0xe4, 0x12, 0xf2, 0xd9, 0x7c, 0x95, 0x8c, 0x2d, 0x89,
            0xbb, 0xf8, 0x33, 0xc9, 0x5c, 0x34, 0x23, 0xc4, 0xf1, 0xa6, 0xa1, 0xf1, 0xb2, 0x66,
            0x06, 0x1e, 0x4c, 0xd2,
        ];
        assert_eq!(checksum, &legacy_checksum);
        assert_eq!(am.encode(), expected);

        let decoded = super::AddrMan::decode(net, mapper, &expected).unwrap();
        assert_invariants(&decoded);
        assert_eq!(decoded.encode(), expected);

        let extra_addr = v4_addr(66, 6, 6, 6, 8333);
        assert!(am.add(extra_addr, 1, now, src_a, 0, now, &mut rng));
        assert!(am.good(new_v4_lo, true, now + 10));
        am.set_services(tried_v4_lo, 9);
        assert_ne!(am.encode(), expected);
        assert_eq!(snap.encode(), expected);

        let dir = temp_dir("snapshot-isolation");
        let saved = snap.write(&dir).unwrap();
        assert_eq!(std::fs::read(dir.join(super::FILENAME)).unwrap(), expected);
        am.mark_saved(saved);
        assert!(am.is_dirty());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn snapshot_round_trips_new_entries_without_tried_peers() {
        let net = crate::chainparams::Network::Mainnet;
        let mapper = TestPrefixMapper;
        let now = 50_000_000_u64;
        let mut new_only = super::AddrMan::new([0x5c; 32], net, mapper);
        let mut rng = ConstRng(0);
        let src_a = v4_ip(70, 1, 1, 1);
        let src_b = v4_ip(80, 2, 2, 2);
        let new_v4_hi = v4_addr(88, 8, 8, 8, 8333);
        let new_v4_lo = v4_addr(45, 2, 2, 2, 8333);
        assert!(new_only.add(new_v4_hi, 1, now - 200, src_a, 0, now, &mut rng));
        assert!(new_only.add(new_v4_lo, 9, now - 100, src_b, 0, now, &mut rng));
        let new_only_snap = new_only.snapshot_if_dirty().unwrap();
        let new_only_bytes = new_only_snap.encode();
        assert_eq!(new_only_bytes, new_only.encode());
        let decoded_new_only = super::AddrMan::decode(net, mapper, &new_only_bytes).unwrap();
        assert_invariants(&decoded_new_only);
        assert_eq!(decoded_new_only.encode(), new_only_bytes);
    }

    #[test]
    fn snapshot_encode_rejects_duplicate_addresses_within_and_across_tables() {
        let net = crate::chainparams::Network::Mainnet;
        let mapper = TestPrefixMapper;
        let secret = [0x6d_u8; 32];
        let now = 50_000_000_u64;
        let mut am = super::AddrMan::new(secret, net, mapper);
        let mut rng = super::SystemAddrRng::from_seed(91);
        let src = v4_ip(70, 1, 1, 1);

        let tried_a = v4_addr(44, 1, 1, 1, 8333);
        let tried_b = v4_addr(66, 2, 2, 2, 8333);
        let new_a = v4_addr(55, 3, 3, 3, 8333);
        let new_b = v4_addr(77, 4, 4, 4, 8333);

        assert!(am.add(tried_a, 1, now - 400, src, 0, now, &mut rng));
        assert!(am.add(tried_b, 1, now - 300, src, 0, now, &mut rng));
        assert!(am.good(tried_a, true, now));
        assert!(am.good(tried_b, true, now + 1));
        assert!(am.add(new_a, 1, now - 200, src, 0, now, &mut rng));
        assert!(am.add(new_b, 1, now - 100, src, 0, now, &mut rng));

        let base = am.snapshot_if_dirty().unwrap();

        let mut dup_tried = base.clone();
        dup_tried.tried_entries[1].addr = dup_tried.tried_entries[0].addr;
        assert!(std::panic::catch_unwind(|| dup_tried.encode()).is_err());

        let mut dup_new = base.clone();
        dup_new.new_entries[1].entry.addr = dup_new.new_entries[0].entry.addr;
        assert!(std::panic::catch_unwind(|| dup_new.encode()).is_err());

        let mut dup_cross = base;
        dup_cross.new_entries[1].entry.addr = tried_b;
        assert!(std::panic::catch_unwind(|| dup_cross.encode()).is_err());
    }

    #[test]
    fn filtered_selection_bitsets_wrap_around_and_reachable_len_across_transitions() {
        let net = crate::chainparams::Network::Mainnet;
        let mapper = TestPrefixMapper;
        let secret = [0x9a_u8; 32];
        let now = 50_000_000_u64;
        let mut rng = TestRng::new(777);
        let mut am = super::AddrMan::new(secret, net, mapper);

        let proxy_all_clearnet = crate::net::ProxyConfig::default();
        let proxy_ipv4_only = crate::net::ProxyConfig {
            proxy: None,
            onion: None,
            onlynet: crate::net::AllowedNetworks {
                ipv4: true,
                ipv6: false,
                onion: false,
            },
        };
        let proxy_ipv6_only = crate::net::ProxyConfig {
            proxy: None,
            onion: None,
            onlynet: crate::net::AllowedNetworks {
                ipv4: false,
                ipv6: true,
                onion: false,
            },
        };
        let proxy_onion_no_proxy = crate::net::ProxyConfig {
            proxy: None,
            onion: None,
            onlynet: crate::net::AllowedNetworks {
                ipv4: false,
                ipv6: false,
                onion: true,
            },
        };
        let proxy_onion_only = crate::net::ProxyConfig {
            proxy: None,
            onion: Some(std::net::SocketAddr::V4(std::net::SocketAddrV4::new(
                std::net::Ipv4Addr::LOCALHOST,
                9050,
            ))),
            onlynet: crate::net::AllowedNetworks {
                ipv4: false,
                ipv6: false,
                onion: true,
            },
        };
        let proxy_all_with_onion = crate::net::ProxyConfig {
            proxy: None,
            onion: proxy_onion_only.onion,
            onlynet: crate::net::AllowedNetworks::ALL,
        };
        let proxy_none = crate::net::ProxyConfig {
            proxy: None,
            onion: None,
            onlynet: crate::net::AllowedNetworks::NONE,
        };
        let proxies = [
            proxy_all_clearnet,
            proxy_ipv4_only,
            proxy_ipv6_only,
            proxy_onion_no_proxy,
            proxy_onion_only,
            proxy_all_with_onion,
            proxy_none,
        ];

        let check_reachable_len = |am: &super::AddrMan<TestPrefixMapper>| {
            assert_invariants(am);
            for proxy in proxies {
                let expected = am
                    .entries
                    .values()
                    .filter(|record| proxy.allows_net_addr(record.entry().addr.addr()))
                    .count();
                assert_eq!(am.reachable_len(proxy), expected);
            }
        };

        check_reachable_len(&am);
        assert!(
            am.select_reachable(proxy_ipv6_only, false, now, &mut rng, |_| true)
                .is_none()
        );

        let src_a = v4_ip(70, 1, 1, 1);
        let src_b = v4_ip(71, 2, 2, 2);
        let v4_first = v4_addr(44, 1, 1, 1, 8333);
        let v4_second = v4_addr(45, 2, 2, 2, 8333);
        assert!(am.add(v4_first, 1, now - 500, src_a, 0, now, &mut rng));
        assert!(am.add(v4_second, 1, now - 400, src_b, 0, now, &mut rng));
        let mut zero_rng = ConstRng(0);
        assert!(am.add(v4_first, 1, now - 300, src_b, 0, now, &mut zero_rng));
        assert_eq!(refs(am.get(v4_first).unwrap()), 2);
        check_reachable_len(&am);
        assert_eq!(am.reachable_len(proxy_ipv4_only), 2);
        assert_eq!(am.reachable_len(proxy_ipv6_only), 0);
        assert_eq!(am.reachable_len(proxy_onion_only), 0);

        assert!(
            am.select_reachable(proxy_ipv6_only, false, now, &mut rng, |_| true)
                .is_none()
        );
        assert!(
            am.select_reachable(proxy_ipv6_only, true, now, &mut rng, |_| true)
                .is_none()
        );
        assert!(
            am.select_reachable(proxy_onion_only, false, now, &mut rng, |_| true)
                .is_none()
        );
        assert!(
            am.select_reachable(proxy_onion_no_proxy, false, now, &mut rng, |_| true)
                .is_none()
        );
        assert!(
            am.select_reachable(proxy_none, false, now, &mut rng, |_| true)
                .is_none()
        );

        let v6_only =
            crate::net::NetSocketAddr::from(std::net::SocketAddr::V6(std::net::SocketAddrV6::new(
                std::net::Ipv6Addr::new(0x2001, 0x4860, 0, 0, 0, 0, 0, 1),
                8333,
                0,
                0,
            )));
        let tor_only = crate::net::NetSocketAddr::new(crate::net::NetAddr::TorV3([0x42; 32]), 8333);
        assert!(am.add(v6_only, 1, now - 200, src_a, 0, now, &mut rng));
        assert!(am.add(tor_only, 1, now - 100, src_b, 0, now, &mut rng));
        check_reachable_len(&am);
        assert_eq!(am.reachable_len(proxy_ipv6_only), 1);
        assert_eq!(am.reachable_len(proxy_onion_only), 1);
        assert_eq!(am.reachable_len(proxy_onion_no_proxy), 0);
        assert_eq!(am.reachable_len(proxy_all_clearnet), 3);
        assert_eq!(am.reachable_len(proxy_all_with_onion), 4);

        assert!(
            am.select_reachable(proxy_ipv6_only, false, now, &mut rng, |addr| {
                addr != v6_only
            })
            .is_none()
        );
        assert!(
            am.select_reachable(proxy_ipv6_only, true, now, &mut rng, |addr| {
                addr != v6_only
            })
            .is_none()
        );
        let picked_v6 = am
            .select_reachable(proxy_ipv6_only, false, now, &mut rng, |addr| {
                addr == v6_only
            })
            .unwrap();
        assert_eq!(picked_v6, v6_only);

        assert!(am.good(v6_only, false, now));
        assert!(am.good(tor_only, false, now + 1));
        check_reachable_len(&am);
        assert!(
            am.select_reachable(proxy_ipv6_only, true, now + 1, &mut rng, |_| true)
                .is_none()
        );
        assert!(
            am.select_reachable(proxy_ipv6_only, false, now + 1, &mut rng, |addr| {
                addr != v6_only
            })
            .is_none()
        );
        let picked_v6_tried = am
            .select_reachable(proxy_ipv6_only, false, now + 1, &mut rng, |_| true)
            .unwrap();
        assert_eq!(picked_v6_tried, v6_only);

        let v6_group = crate::netgroup::GroupMapper::group_net(&mapper, v6_only.addr());
        let v6_bucket = super::tried_bucket(&secret, v6_only, v6_group);
        let v6_pos = super::bucket_position(&secret, false, v6_bucket, v6_only);
        let mut v6_collider = None;
        for host in 2_u16..=60_000 {
            let candidate = crate::net::NetSocketAddr::from(std::net::SocketAddr::V6(
                std::net::SocketAddrV6::new(
                    std::net::Ipv6Addr::new(0x2001, 0x4860, 0, 0, 0, 0, 0, host),
                    8333,
                    0,
                    0,
                ),
            ));
            let bucket = super::tried_bucket(&secret, candidate, v6_group);
            let pos = super::bucket_position(&secret, false, bucket, candidate);
            if bucket == v6_bucket && pos == v6_pos {
                v6_collider = Some(candidate);
                break;
            }
        }
        let v6_collider = v6_collider.expect("found ipv6 tried collider");
        assert!(am.add(v6_collider, 1, now + 2, src_a, 0, now + 2, &mut rng));
        check_reachable_len(&am);
        assert!(am.good(v6_collider, false, now + 3));
        assert!(matches!(
            am.get(v6_only).unwrap().table,
            super::Table::New { .. }
        ));
        assert_eq!(am.get(v6_collider).unwrap().table, super::Table::Tried);
        check_reachable_len(&am);

        let evict_target = v4_addr(52, 1, 0, 1, 8333);
        let evict_src = v4_ip(73, 1, 1, 1);
        let evict_group = crate::netgroup::GroupMapper::group_net(&mapper, evict_target.addr());
        let evict_src_group = crate::netgroup::GroupMapper::group_net(&mapper, evict_src.into());
        let evict_bucket = super::new_bucket(&secret, evict_group, evict_src_group);
        let evict_pos = super::bucket_position(&secret, true, evict_bucket, evict_target);
        assert!(am.add(evict_target, 1, now + 4, evict_src, 0, now + 4, &mut rng));
        let terrible_now = now + 4 + super::HORIZON_SECS + 100;
        let mut evictor = None;
        for third in 0_u8..=255 {
            for fourth in 1_u8..=254 {
                let candidate = v4_addr(52, 1, third, fourth, 8333);
                if candidate == evict_target {
                    continue;
                }
                let pos = super::bucket_position(&secret, true, evict_bucket, candidate);
                if pos == evict_pos {
                    evictor = Some(candidate);
                    break;
                }
            }
            if evictor.is_some() {
                break;
            }
        }
        let evictor = evictor.expect("found new bucket evictor");
        assert!(am.add(
            evictor,
            1,
            terrible_now,
            evict_src,
            0,
            terrible_now,
            &mut rng
        ));
        assert!(am.get(evict_target).is_none());
        assert!(am.get(evictor).is_some());
        check_reachable_len(&am);

        let encoded = am.encode();
        let decoded = super::AddrMan::decode(net, mapper, &encoded).unwrap();
        check_reachable_len(&decoded);
        for proxy in proxies {
            assert_eq!(decoded.reachable_len(proxy), am.reachable_len(proxy));
        }

        let mut wrap_am = super::AddrMan::new(secret, net, mapper);
        let wrap_src = v4_ip(79, 1, 1, 1);
        let wrap_group =
            crate::netgroup::GroupMapper::group_net(&mapper, v4_ip(63, 1, 0, 1).into());
        let wrap_src_group = crate::netgroup::GroupMapper::group_net(&mapper, wrap_src.into());
        let wrap_bucket = super::new_bucket(&secret, wrap_group, wrap_src_group);
        let mut low_addr = None;
        let mut high_addr = None;
        for third in 0_u8..=255 {
            for fourth in 1_u8..=254 {
                let candidate = v4_addr(63, 1, third, fourth, 8333);
                let pos = super::bucket_position(&secret, true, wrap_bucket, candidate);
                if pos == 5 && low_addr.is_none() {
                    low_addr = Some(candidate);
                } else if pos == 60 && high_addr.is_none() {
                    high_addr = Some(candidate);
                }
                if low_addr.is_some() && high_addr.is_some() {
                    break;
                }
            }
            if low_addr.is_some() && high_addr.is_some() {
                break;
            }
        }
        let low_addr = low_addr.expect("found pos 5 addr");
        let high_addr = high_addr.expect("found pos 60 addr");
        assert!(wrap_am.add(low_addr, 1, now, wrap_src, 0, now, &mut rng));
        assert!(wrap_am.add(high_addr, 1, now, wrap_src, 0, now, &mut rng));
        assert_invariants(&wrap_am);

        let from_61 = wrap_am
            .find_in_bucket(
                &wrap_am.new_table,
                wrap_bucket,
                61,
                crate::net::AllowedNetworks::ALL,
                |_| true,
            )
            .unwrap();
        assert_eq!(from_61.addr, low_addr);
        let from_6 = wrap_am
            .find_in_bucket(
                &wrap_am.new_table,
                wrap_bucket,
                6,
                crate::net::AllowedNetworks::ALL,
                |_| true,
            )
            .unwrap();
        assert_eq!(from_6.addr, high_addr);
        let from_60 = wrap_am
            .find_in_bucket(
                &wrap_am.new_table,
                wrap_bucket,
                60,
                crate::net::AllowedNetworks::ALL,
                |_| true,
            )
            .unwrap();
        assert_eq!(from_60.addr, high_addr);
        let from_5 = wrap_am
            .find_in_bucket(
                &wrap_am.new_table,
                wrap_bucket,
                5,
                crate::net::AllowedNetworks::ALL,
                |_| true,
            )
            .unwrap();
        assert_eq!(from_5.addr, low_addr);
    }

    #[test]
    fn selection_stops_at_the_ineligible_limit() {
        let mapper = TestPrefixMapper;
        let secret = [0x31_u8; 32];
        let now = 50_000_000_u64;
        let addr = v4_addr(44, 1, 1, 1, 8333);
        let source = v4_ip(70, 1, 1, 1);
        let mut am = super::AddrMan::new(secret, crate::chainparams::Network::Mainnet, mapper);
        assert!(am.add(addr, 1, now, source, 0, now, &mut TestRng::new(1)));

        let bucket = super::new_bucket(
            &secret,
            crate::netgroup::GroupMapper::group_net(&mapper, addr.addr()),
            crate::netgroup::GroupMapper::group_net(&mapper, source.into()),
        );
        let hit = [u64::try_from(bucket).unwrap(), 0, 0];
        let calls = std::cell::Cell::new(0_usize);
        let mut rng = SeqRng::new(hit.repeat(super::SELECT_INELIGIBLE_MAX), u64::MAX);
        let selected = am.select_reachable(
            crate::net::ProxyConfig::default(),
            true,
            now,
            &mut rng,
            |_| {
                calls.set(calls.get() + 1);
                false
            },
        );
        assert_eq!(selected, None);
        assert_eq!(calls.get(), super::SELECT_INELIGIBLE_MAX + 1);
        assert_eq!(rng.idx, rng.values.len() + 1);

        calls.set(0);
        let mut rng = SeqRng::new(hit.repeat(super::SELECT_INELIGIBLE_MAX), u64::MAX);
        let selected = am.select_reachable(
            crate::net::ProxyConfig::default(),
            true,
            now,
            &mut rng,
            |_| {
                calls.set(calls.get() + 1);
                calls.get() == super::SELECT_INELIGIBLE_MAX
            },
        );
        assert_eq!(selected.unwrap(), addr);
        assert_eq!(calls.get(), super::SELECT_INELIGIBLE_MAX);

        let other = v4_addr(45, 2, 2, 2, 8333);
        let other_source = v4_ip(71, 2, 2, 2);
        assert!(am.add(other, 1, now, other_source, 0, now, &mut TestRng::new(2)));
        calls.set(0);
        let mut rng = SeqRng::new(hit.repeat(super::SELECT_INELIGIBLE_MAX), u64::MAX);
        let selected = am.select_reachable(
            crate::net::ProxyConfig::default(),
            true,
            now,
            &mut rng,
            |candidate| {
                calls.set(calls.get() + 1);
                candidate == other
            },
        );
        assert_eq!(selected, Some(other));
        assert!(calls.get() > super::SELECT_INELIGIBLE_MAX);
        assert!(calls.get() <= super::SELECT_INELIGIBLE_MAX + 2);
    }

    #[test]
    fn second_table_skips_random_loop_after_ineligible_limit() {
        let mapper = TestPrefixMapper;
        let secret = [0x34_u8; 32];
        let now = 50_000_000_u64;
        let tried_addr = v4_addr(44, 1, 1, 1, 8333);
        let new_addr = v4_addr(45, 2, 2, 2, 8333);
        let source = v4_ip(70, 1, 1, 1);
        let mut seed_rng = TestRng::new(34);
        let mut am = super::AddrMan::new(secret, crate::chainparams::Network::Mainnet, mapper);
        assert!(am.add(tried_addr, 1, now, source, 0, now, &mut seed_rng));
        assert!(am.good(tried_addr, false, now));
        assert!(am.add(new_addr, 1, now, source, 0, now, &mut seed_rng));

        let tried_bucket = u64::try_from(am.tried_slot(tried_addr).bucket).unwrap();
        let mut draws = vec![0_u64];
        for hit in 0..super::SELECT_INELIGIBLE_MAX {
            draws.push(tried_bucket);
            draws.push(0);
            draws.push(0);
            if hit + 1 < super::SELECT_INELIGIBLE_MAX {
                draws.push(0);
            }
        }
        draws.push(0);
        draws.push(0);

        let calls = std::cell::Cell::new(0_usize);
        let mut rng = SeqRng::new(draws, u64::MAX);
        let selected = am.select_reachable(
            crate::net::ProxyConfig::default(),
            false,
            now,
            &mut rng,
            |candidate| {
                calls.set(calls.get() + 1);
                candidate == new_addr
            },
        );
        assert_eq!(selected, Some(new_addr));
        assert_eq!(calls.get(), super::SELECT_INELIGIBLE_MAX + 2);
        assert_eq!(rng.idx, rng.values.len());
    }

    #[test]
    fn select_tried_collision_skips_grace_window_and_ineligible_incumbents() {
        let mapper = TestPrefixMapper;
        let secret = [0x35_u8; 32];
        let now = 50_000_000_u64;
        let source = v4_ip(70, 1, 1, 1);
        let mut rng = TestRng::new(35);
        let mut am = super::AddrMan::new(secret, crate::chainparams::Network::Mainnet, mapper);

        let incumbent_a = v4_addr(44, 1, 1, 1, 8333);
        let incumbent_b = v4_addr(44, 2, 1, 1, 8333);
        assert!(am.add(incumbent_a, 1, now, source, 0, now, &mut rng));
        assert!(am.good(incumbent_a, false, now));
        assert!(am.add(incumbent_b, 1, now, source, 0, now, &mut rng));
        assert!(am.good(incumbent_b, false, now));
        assert_eq!(am.tried_len(), 2);

        let find_collider = |incumbent: crate::net::NetSocketAddr, second: u8| {
            let target_slot = am.tried_slot(incumbent);
            for third in 1..=254_u8 {
                for fourth in 1..=254_u8 {
                    let candidate = v4_addr(44, second, third, fourth, 8333);
                    if candidate != incumbent && am.tried_slot(candidate) == target_slot {
                        return candidate;
                    }
                }
            }
            panic!("no collider found");
        };
        let collider_a = find_collider(incumbent_a, 1);
        let collider_b = find_collider(incumbent_b, 2);

        let t1 = now + super::REPLACEMENT_SECS + 10;
        assert!(am.add(collider_a, 1, t1, source, 0, t1, &mut rng));
        assert!(!am.good(collider_a, true, t1));
        assert!(am.add(collider_b, 1, t1, source, 0, t1, &mut rng));
        assert!(!am.good(collider_b, true, t1));
        assert_eq!(am.tried_collisions_len(), 2);

        for start_draw in 0..4_u64 {
            let mut seq = SeqRng::new(vec![start_draw], 0);
            let picked = am.select_tried_collision(t1, &mut seq, |addr| addr != incumbent_a);
            assert_eq!(picked, Some(incumbent_b));
        }

        am.attempt(incumbent_a, false, t1);
        am.attempt(incumbent_b, false, t1);
        assert_eq!(
            am.select_tried_collision(t1 + super::COLLISION_TRY_GRACE_SECS, &mut rng, |_| true,),
            None
        );
        assert!(
            am.select_tried_collision(
                t1 + super::COLLISION_TRY_GRACE_SECS + 1,
                &mut rng,
                |_| true,
            )
            .is_some()
        );
    }

    #[test]
    fn ineligible_hit_draws_the_table_again() {
        let mapper = TestPrefixMapper;
        let secret = [0x32_u8; 32];
        let now = 50_000_000_u64;
        let tried_addr = v4_addr(44, 1, 1, 1, 8333);
        let new_addr = v4_addr(45, 1, 1, 1, 8333);
        let source = v4_ip(70, 1, 1, 1);
        let mut rng = TestRng::new(2);
        let mut am = super::AddrMan::new(secret, crate::chainparams::Network::Mainnet, mapper);
        assert!(am.add(tried_addr, 1, now, source, 0, now, &mut rng));
        assert!(am.good(tried_addr, false, now));
        assert!(am.add(new_addr, 1, now, source, 0, now, &mut rng));

        let later = now + super::RECENT_TRY_DEPRIORITIZE_SECS;
        let tried_bucket = u64::try_from(am.tried_slot(tried_addr).bucket).unwrap();
        let new_bucket = u64::try_from(super::new_bucket(
            &secret,
            crate::netgroup::GroupMapper::group_net(&mapper, new_addr.addr()),
            crate::netgroup::GroupMapper::group_net(&mapper, source.into()),
        ))
        .unwrap();
        for (draws, rejected, expected) in [
            (
                vec![0, tried_bucket, 0, 0, 1, new_bucket, 0, 0],
                tried_addr,
                new_addr,
            ),
            (
                vec![1, new_bucket, 0, 0, 0, tried_bucket, 0, 0],
                new_addr,
                tried_addr,
            ),
        ] {
            let mut rng = SeqRng::new(draws, u64::MAX);
            let selected = am
                .select_reachable(
                    crate::net::ProxyConfig::default(),
                    false,
                    later,
                    &mut rng,
                    |addr| addr != rejected,
                )
                .unwrap();
            assert_eq!(selected, expected);
            assert_eq!(rng.idx, rng.values.len());
        }
    }

    #[test]
    fn empty_tables_cost_no_draws() {
        let mapper = TestPrefixMapper;
        let secret = [0x33_u8; 32];
        let now = 50_000_000_u64;
        let addr = v4_addr(44, 1, 1, 1, 8333);
        let source = v4_ip(70, 1, 1, 1);
        let mut am = super::AddrMan::new(secret, crate::chainparams::Network::Mainnet, mapper);
        assert!(am.add(addr, 1, now, source, 0, now, &mut TestRng::new(3)));
        assert!(am.good(addr, false, now));
        let later = now + super::RECENT_TRY_DEPRIORITIZE_SECS;

        let ipv6_only = crate::net::ProxyConfig {
            onlynet: crate::net::AllowedNetworks {
                ipv6: true,
                ..crate::net::AllowedNetworks::NONE
            },
            ..crate::net::ProxyConfig::default()
        };
        for (proxy, new_only) in [
            (ipv6_only, false),
            (ipv6_only, true),
            (crate::net::ProxyConfig::default(), true),
        ] {
            let mut rng = SeqRng::new(Vec::new(), 0);
            assert_eq!(
                am.select_reachable(proxy, new_only, later, &mut rng, |_| true),
                None
            );
            assert_eq!(rng.idx, 0);
        }

        let bucket = u64::try_from(am.tried_slot(addr).bucket).unwrap();
        let mut rng = SeqRng::new(vec![bucket, 0, 0], u64::MAX);
        let selected = am
            .select_reachable(
                crate::net::ProxyConfig::default(),
                false,
                later,
                &mut rng,
                |_| true,
            )
            .unwrap();
        assert_eq!(selected, addr);
        assert_eq!(rng.idx, rng.values.len());
    }

    #[test]
    fn a_custom_signet_has_its_own_addrman_file_and_takes_only_routable_addresses() {
        let custom = crate::fixtures::mutinynet();
        let signet = crate::chainparams::Network::Signet;
        let mapper = crate::netgroup::NetGroupManager::disabled();
        let written = super::AddrMan::new([0x42; 32], custom, mapper.clone()).encode();
        assert_eq!(written[8..12], [0xa5, 0xdf, 0x2d, 0xcb]);
        assert!(super::AddrMan::decode(custom, mapper.clone(), &written).is_ok());
        assert!(super::AddrMan::decode(signet, mapper, &written).is_err());

        assert!(super::is_acceptable(v4_addr(44, 1, 2, 3, 38333), custom));
        assert!(!super::is_acceptable(v4_addr(10, 1, 2, 3, 38333), custom));
        let loopback = std::net::SocketAddr::new("::1".parse().unwrap(), 38333);
        assert!(!super::is_acceptable(loopback, custom));
    }

    #[test]
    fn promote_multi_bucket_entry_clears_all_recorded_slots_and_preserves_encoding() {
        let net = crate::chainparams::Network::Mainnet;
        let mapper = TestPrefixMapper;
        let secret = [0x3c_u8; 32];
        let now = 50_000_000_u64;
        let mut am = super::AddrMan::new(secret, net, mapper);
        let mut zero_rng = ConstRng(0);

        let target = v4_addr(44, 10, 20, 30, 8333);
        let bystander = v4_addr(55, 1, 2, 3, 8333);
        let tried_peer = v4_addr(33, 4, 5, 6, 8333);

        assert!(am.add(
            tried_peer,
            1,
            now - 5_000,
            v4_ip(70, 1, 1, 1),
            0,
            now,
            &mut zero_rng
        ));
        assert!(am.good(tried_peer, false, now - 4_000));

        const SOURCE_PROBES_MAX: u16 = 64;
        let mut timestamp = now - 3_000;
        for source_idx in 1_u16..=SOURCE_PROBES_MAX {
            if am.get(target).map(refs).unwrap_or(0) >= super::NEW_BUCKETS_PER_ADDRESS {
                break;
            }
            timestamp += 10;
            let src = v4_ip(
                80 + u8::try_from(source_idx / 200).unwrap(),
                u8::try_from((source_idx % 200) + 1).unwrap(),
                1,
                1,
            );
            let _ = am.add(target, 1, timestamp, src, 0, now, &mut zero_rng);
        }
        assert_eq!(
            refs(am.get(target).unwrap()),
            super::NEW_BUCKETS_PER_ADDRESS
        );

        let mut bystander_ts = now - 2_000;
        for bystander_src in 1_u16..=SOURCE_PROBES_MAX {
            if am.get(bystander).map(refs).unwrap_or(0) >= 3 {
                break;
            }
            bystander_ts += 10;
            let src = v4_ip(
                110 + u8::try_from(bystander_src / 200).unwrap(),
                u8::try_from((bystander_src % 200) + 1).unwrap(),
                2,
                2,
            );
            let _ = am.add(bystander, 1, bystander_ts, src, 0, now, &mut zero_rng);
        }
        assert_eq!(refs(am.get(bystander).unwrap()), 3);
        assert_invariants(&am);

        let target_id = *am.addr_to_id.get(&target).unwrap();
        let recorded: Vec<super::record::NewPlacement> =
            match am.entries.get(&target_id).unwrap().placements() {
                super::record::EntryPlacements::New(placements) => placements.to_vec(),
                super::record::EntryPlacements::Tried => panic!("target must be in Table::New"),
            };
        assert_eq!(recorded.len(), super::NEW_BUCKETS_PER_ADDRESS);
        assert!(recorded.is_sorted_by(|a, b| a.bucket() < b.bucket()));
        for placement in &recorded {
            assert_eq!(
                am.new_table.slot(placement.bucket(), placement.pos()),
                Some(target_id)
            );
        }

        let snap_before = am.snapshot_if_dirty().unwrap();
        let encoded_before = snap_before.encode();
        assert_eq!(
            &encoded_before[..super::FILE_MAGIC.len()],
            &super::FILE_MAGIC
        );
        let decoded_before = super::AddrMan::decode(net, mapper, &encoded_before).unwrap();
        assert_invariants(&decoded_before);
        assert_eq!(decoded_before.encode(), encoded_before);

        let bystander_id = *am.addr_to_id.get(&bystander).unwrap();
        let bystander_placements: Vec<super::record::NewPlacement> =
            match am.entries.get(&bystander_id).unwrap().placements() {
                super::record::EntryPlacements::New(placements) => placements.to_vec(),
                super::record::EntryPlacements::Tried => panic!("bystander must be in Table::New"),
            };
        am.clear_new(
            bystander_placements[1].bucket(),
            bystander_placements[1].pos(),
        );
        assert_eq!(refs(am.get(bystander).unwrap()), 2);
        assert_invariants(&am);
        am.clear_new(
            bystander_placements[0].bucket(),
            bystander_placements[0].pos(),
        );
        assert_eq!(refs(am.get(bystander).unwrap()), 1);
        assert_invariants(&am);

        assert!(am.good(target, false, now + 10));
        assert_eq!(am.get(target).unwrap().table, super::Table::Tried);
        assert_eq!(
            am.entries.get(&target_id).unwrap().placements(),
            super::record::EntryPlacements::Tried
        );
        for placement in &recorded {
            assert_eq!(am.new_table.slot(placement.bucket(), placement.pos()), None);
        }
        assert_invariants(&am);

        let snap_after = am.snapshot_if_dirty().unwrap();
        let encoded_after = snap_after.encode();
        assert_eq!(
            &encoded_after[..super::FILE_MAGIC.len()],
            &super::FILE_MAGIC
        );
        let decoded_after = super::AddrMan::decode(net, mapper, &encoded_after).unwrap();
        assert_invariants(&decoded_after);
        assert_eq!(decoded_after.encode(), encoded_after);
    }

    #[test]
    #[ignore]
    fn benchmark_make_tried_snapshot_and_encode() {
        let now = 50_000_000_u64;
        let mut am = super::AddrMan::new(
            [0x55; 32],
            crate::chainparams::Network::Mainnet,
            TestPrefixMapper,
        );
        let mut rng = TestRng::new(0x1234_5678);
        let mut zero_rng = ConstRng(0);
        let mut promo_candidates = Vec::new();

        for i in 0_u32..12_000 {
            let a = u8::try_from(11 + (i % 100)).unwrap();
            let b = u8::try_from((i / 100) % 250 + 1).unwrap();
            let c = u8::try_from((i / 25_000) % 250 + 1).unwrap();
            let d = u8::try_from((i % 250) + 1).unwrap();
            let addr = v4_addr(a, b, c, d, 8333);
            let src0 = v4_ip(70 + u8::try_from(i % 20).unwrap(), 1, 1, 1);
            let added = am.add(addr, 1, now - 10_000, src0, 0, now, &mut rng);
            if added && i < 2_000 {
                am.good(addr, false, now);
            } else if added && promo_candidates.len() < 500 {
                for extra in 1_u8..=4 {
                    let src = v4_ip(
                        90 + extra,
                        u8::try_from((i + u32::from(extra)) % 200 + 1).unwrap(),
                        1,
                        1,
                    );
                    am.add(
                        addr,
                        1,
                        now - 10_000 + u64::from(extra) * 100,
                        src,
                        0,
                        now,
                        &mut zero_rng,
                    );
                }
                if refs(am.get(addr).unwrap()) >= 2 {
                    promo_candidates.push(addr);
                }
            }
        }

        let snap_iters = 20_u32;
        let snap_start = std::time::Instant::now();
        let mut last_snap = None;
        for _ in 0..snap_iters {
            last_snap = Some(am.snapshot());
        }
        let snap_elapsed = snap_start.elapsed();
        let snap = last_snap.unwrap();

        let encode_iters = 20_u32;
        let encode_start = std::time::Instant::now();
        let mut last_len = 0_usize;
        for _ in 0..encode_iters {
            last_len = snap.encode().len();
        }
        let encode_elapsed = encode_start.elapsed();

        let promo_count = promo_candidates.len();
        assert!(promo_count > 0);
        let promo_start = std::time::Instant::now();
        for addr in promo_candidates {
            assert!(am.good(addr, false, now + 1));
        }
        let promo_elapsed = promo_start.elapsed();

        eprintln!(
            "entries={} tried={} new={} encoded_bytes={}",
            am.len(),
            am.tried_len(),
            am.new_len(),
            last_len,
        );
        eprintln!(
            "make_tried ({promo_count} promotions): total={promo_elapsed:?} avg={:?}",
            promo_elapsed / u32::try_from(promo_count).unwrap(),
        );
        eprintln!(
            "snapshot ({snap_iters} iters): total={snap_elapsed:?} avg={:?}",
            snap_elapsed / snap_iters,
        );
        eprintln!(
            "encode ({encode_iters} iters): total={encode_elapsed:?} avg={:?}",
            encode_elapsed / encode_iters,
        );
    }

    #[test]
    fn get_node_addresses_filters_by_network_count_and_recency() {
        let mut am = super::AddrMan::new(
            [7_u8; 32],
            crate::chainparams::Network::Mainnet,
            TestPrefixMapper,
        );
        let mut rng = super::SystemAddrRng::from_seed(1);
        let now = 1_700_000_000_u64;
        let src = std::net::IpAddr::V4(std::net::Ipv4Addr::new(9, 9, 9, 9));
        let v4_a = std::net::SocketAddr::new(
            std::net::IpAddr::V4(std::net::Ipv4Addr::new(1, 2, 3, 4)),
            8333,
        );
        let v4_b = std::net::SocketAddr::new(
            std::net::IpAddr::V4(std::net::Ipv4Addr::new(5, 6, 7, 8)),
            8333,
        );
        let v6 = std::net::SocketAddr::new(
            std::net::IpAddr::V6("2001:4860:4860::8888".parse().unwrap()),
            8333,
        );
        let onion = crate::net::NetSocketAddr::new(crate::net::NetAddr::TorV3([9_u8; 32]), 8333);
        let old_v4 = std::net::SocketAddr::new(
            std::net::IpAddr::V4(std::net::Ipv4Addr::new(2, 3, 4, 5)),
            8333,
        );

        assert!(am.add(v4_a, 1, now - 10, src, 0, now, &mut rng));
        assert!(am.add(v4_b, 9, now - 20, src, 0, now, &mut rng));
        assert!(am.add(v6, 1, now - 30, src, 0, now, &mut rng));
        assert!(am.add(onion, 1, now - 40, src, 0, now, &mut rng));
        assert!(am.add(old_v4, 1, now - 10, src, 0, now, &mut rng));
        assert!(am.good(v4_a, false, now));

        assert_eq!(
            am.network_counts(crate::addr_relay::AddrNetwork::Ipv4),
            (2, 1)
        );
        assert_eq!(
            am.network_counts(crate::addr_relay::AddrNetwork::Ipv6),
            (1, 0)
        );
        assert_eq!(
            am.network_counts(crate::addr_relay::AddrNetwork::Onion),
            (1, 0)
        );

        let all = am.get_node_addresses(
            crate::peer_control::NodeAddressLimit::All,
            None,
            now,
            &mut rng,
        );
        assert_eq!(all.len(), 5);

        let two = am.get_node_addresses(
            crate::peer_control::NodeAddressLimit::Max(std::num::NonZeroU32::new(2).unwrap()),
            None,
            now,
            &mut rng,
        );
        assert_eq!(two.len(), 2);

        let only_v4 = am.get_node_addresses(
            crate::peer_control::NodeAddressLimit::All,
            Some(crate::addr_relay::AddrNetwork::Ipv4),
            now,
            &mut rng,
        );
        assert_eq!(only_v4.len(), 3);
        assert!(only_v4.iter().all(|entry| {
            crate::addr_relay::AddrNetwork::from_net_addr(entry.addr.addr())
                == crate::addr_relay::AddrNetwork::Ipv4
        }));

        let only_v6 = am.get_node_addresses(
            crate::peer_control::NodeAddressLimit::All,
            Some(crate::addr_relay::AddrNetwork::Ipv6),
            now,
            &mut rng,
        );
        assert_eq!(only_v6.len(), 1);
        assert_eq!(only_v6[0].addr, crate::net::NetSocketAddr::from(v6));

        let only_onion = am.get_node_addresses(
            crate::peer_control::NodeAddressLimit::All,
            Some(crate::addr_relay::AddrNetwork::Onion),
            now,
            &mut rng,
        );
        assert_eq!(only_onion.len(), 1);
        assert_eq!(only_onion[0].addr, onion);

        let future = now + super::HORIZON_SECS + 100;
        assert!(!am.good(v4_a, true, future));
        let non_terrible = am.get_node_addresses(
            crate::peer_control::NodeAddressLimit::All,
            None,
            future,
            &mut rng,
        );
        assert_eq!(non_terrible.len(), 1);
        assert_eq!(non_terrible[0].addr, crate::net::NetSocketAddr::from(v4_a));
    }
}
