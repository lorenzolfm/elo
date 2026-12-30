pub(crate) const BANNED_MAX: usize = 1_024;

const FILENAME: &str = "banlist.json";
const FILENAME_TMP: &str = "banlist.json.tmp";
const FORMAT_VERSION: u64 = 1;
const FILE_HEADER_BYTES_MAX: usize = 512;
const ENTRY_BYTES_MAX: usize = 384;
const FILE_BYTES_MAX: usize = FILE_HEADER_BYTES_MAX + BANNED_MAX * ENTRY_BYTES_MAX;

const BAN_SECS_DEFAULT: std::num::NonZeroU64 = match std::num::NonZeroU64::new(24 * 60 * 60) {
    Some(secs) => secs,
    None => unreachable!(),
};

const _: () = assert!(BANNED_MAX >= 1);
const _: () = assert!(
    FILE_BYTES_MAX >= crate::peer_file::ENVELOPE_HEADER_LEN + crate::peer_file::CHECKSUM_LEN
);

const IPV4_BITS: u8 = 32;
const IPV6_BITS: u8 = 128;
const IPV4_LOOPBACK_NETWORK: u32 = u32::from_be_bytes([127, 0, 0, 0]);
const IPV4_LOOPBACK_PREFIX: u8 = 8;
const IPV6_LOOPBACK_NETWORK: u128 = 1;

const _: () = assert!(IPV4_LOOPBACK_PREFIX <= IPV4_BITS);
const _: () = assert!(
    IPV4_LOOPBACK_NETWORK & (u32::MAX << (IPV4_BITS - IPV4_LOOPBACK_PREFIX))
        == IPV4_LOOPBACK_NETWORK
);

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Range {
    Ipv4 { network: u32, prefix: u8 },
    Ipv6 { network: u128, prefix: u8 },
    Onion([u8; crate::net::TORV3_PUBKEY_LEN]),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct Subnet(Range);

fn ipv4_mask(prefix: u8) -> u32 {
    assert!(prefix <= IPV4_BITS);
    u32::MAX
        .checked_shl(u32::from(IPV4_BITS - prefix))
        .unwrap_or(0)
}

fn ipv6_mask(prefix: u8) -> u128 {
    assert!(prefix <= IPV6_BITS);
    u128::MAX
        .checked_shl(u32::from(IPV6_BITS - prefix))
        .unwrap_or(0)
}

fn mask_prefix(text: &str, address: std::net::IpAddr) -> Option<u8> {
    if text.bytes().all(|byte| byte.is_ascii_digit()) {
        let bits_max = match address {
            std::net::IpAddr::V4(_) => IPV4_BITS,
            std::net::IpAddr::V6(_) => IPV6_BITS,
        };
        return text.parse().ok().filter(|prefix| *prefix <= bits_max);
    }
    match (address, text.parse().ok()?) {
        (std::net::IpAddr::V4(_), std::net::IpAddr::V4(mask)) => {
            (0..=IPV4_BITS).find(|prefix| ipv4_mask(*prefix) == u32::from(mask))
        }
        (std::net::IpAddr::V6(_), std::net::IpAddr::V6(mask)) => {
            (0..=IPV6_BITS).find(|prefix| ipv6_mask(*prefix) == u128::from(mask))
        }
        _ => None,
    }
}

impl Subnet {
    fn host(address: crate::net::NetAddr) -> Subnet {
        Subnet(match address.canonical() {
            crate::net::NetAddr::V4(ip) => Range::Ipv4 {
                network: u32::from(ip),
                prefix: IPV4_BITS,
            },
            crate::net::NetAddr::V6(ip) => Range::Ipv6 {
                network: u128::from(ip),
                prefix: IPV6_BITS,
            },
            crate::net::NetAddr::TorV3(pubkey) => Range::Onion(pubkey),
        })
    }

    fn parse(address: &str, mask: &str) -> Option<Subnet> {
        let address = address.parse::<std::net::IpAddr>().ok()?.to_canonical();
        let prefix = mask_prefix(mask, address)?;
        Some(Subnet(match address {
            std::net::IpAddr::V4(ip) => Range::Ipv4 {
                network: u32::from(ip) & ipv4_mask(prefix),
                prefix,
            },
            std::net::IpAddr::V6(ip) => Range::Ipv6 {
                network: u128::from(ip) & ipv6_mask(prefix),
                prefix,
            },
        }))
    }

    pub(crate) const fn loopback_v4() -> Subnet {
        Subnet(Range::Ipv4 {
            network: IPV4_LOOPBACK_NETWORK,
            prefix: IPV4_LOOPBACK_PREFIX,
        })
    }

    pub(crate) const fn loopback_v6() -> Subnet {
        Subnet(Range::Ipv6 {
            network: IPV6_LOOPBACK_NETWORK,
            prefix: IPV6_BITS,
        })
    }

    pub(crate) fn parse_ip_or_cidr(text: &str) -> Option<Subnet> {
        match text.split_once('/') {
            Some((address, mask)) => Subnet::parse(address, mask),
            None => {
                let address = text.parse::<std::net::IpAddr>().ok()?.to_canonical();
                Some(Subnet::host(crate::net::NetAddr::from(address)))
            }
        }
    }

    pub(crate) fn contains_ip(self, ip: std::net::IpAddr) -> bool {
        self.contains(crate::net::NetAddr::from(ip))
    }

    pub(crate) fn is_loopback(self) -> bool {
        match self.0 {
            Range::Ipv4 { network, prefix } => {
                assert!(prefix <= IPV4_BITS);
                assert_eq!(network & ipv4_mask(prefix), network);
                prefix >= IPV4_LOOPBACK_PREFIX
                    && (network & ipv4_mask(IPV4_LOOPBACK_PREFIX)) == IPV4_LOOPBACK_NETWORK
            }
            Range::Ipv6 { network, prefix } => {
                assert!(prefix <= IPV6_BITS);
                assert_eq!(network & ipv6_mask(prefix), network);
                assert!(
                    std::net::IpAddr::V6(std::net::Ipv6Addr::from(network))
                        .to_canonical()
                        .is_ipv6()
                );
                prefix == IPV6_BITS && network == IPV6_LOOPBACK_NETWORK
            }
            Range::Onion(_) => false,
        }
    }

    pub(crate) fn contains(self, address: crate::net::NetAddr) -> bool {
        match (self.0, address.canonical()) {
            (Range::Ipv4 { network, prefix }, crate::net::NetAddr::V4(ip)) => {
                u32::from(ip) & ipv4_mask(prefix) == network
            }
            (Range::Ipv6 { network, prefix }, crate::net::NetAddr::V6(ip)) => {
                u128::from(ip) & ipv6_mask(prefix) == network
            }
            (Range::Onion(banned), crate::net::NetAddr::TorV3(pubkey)) => banned == pubkey,
            _ => false,
        }
    }
}

impl std::fmt::Display for Subnet {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self.0 {
            Range::Ipv4 { network, prefix } => {
                write!(f, "{}/{prefix}", std::net::Ipv4Addr::from(network))
            }
            Range::Ipv6 { network, prefix } => {
                write!(f, "{}/{prefix}", std::net::Ipv6Addr::from(network))
            }
            Range::Onion(pubkey) => write!(f, "{}", crate::net::NetAddr::TorV3(pubkey)),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum BanTarget {
    Address(crate::net::NetAddr),
    Subnet(Subnet),
}

impl BanTarget {
    pub(crate) fn parse(text: &str) -> Option<BanTarget> {
        match text.split_once('/') {
            Some((address, mask)) => Subnet::parse(address, mask).map(BanTarget::Subnet),
            None => text
                .parse::<crate::net::NetAddr>()
                .ok()
                .filter(|address| !address.is_unspecified())
                .map(BanTarget::Address),
        }
    }

    pub(crate) fn subnet(self) -> Subnet {
        match self {
            BanTarget::Address(address) => Subnet::host(address),
            BanTarget::Subnet(subnet) => subnet,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum BanTime {
    Lasts(std::num::NonZeroU64),
    Until(u64),
}

impl Default for BanTime {
    fn default() -> BanTime {
        BanTime::Lasts(BAN_SECS_DEFAULT)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum BanError {
    AlreadyBanned,
    InThePast,
    ListFull,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Ban {
    pub(crate) subnet: Subnet,
    pub(crate) created_secs: u64,
    pub(crate) until_secs: u64,
}

mod period {
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub(super) struct Period {
        created_secs: u64,
        until_secs: u64,
    }

    impl Period {
        pub(super) fn new(created_secs: u64, until_secs: u64) -> Option<Self> {
            if created_secs < until_secs {
                Some(Self {
                    created_secs,
                    until_secs,
                })
            } else {
                None
            }
        }

        pub(super) fn created_secs(self) -> u64 {
            assert!(self.created_secs < self.until_secs);
            self.created_secs
        }

        pub(super) fn until_secs(self) -> u64 {
            assert!(self.created_secs < self.until_secs);
            self.until_secs
        }
    }
}

use period::Period;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LoadOutcome {
    Loaded(BanList),
    Missing,
    Corrupt,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum DecodeError {
    TooLarge,
    Parse,
    RootNotObject,
    MissingBannedNets,
    DuplicateKey,
    BannedNetsNotArray,
    EntryNotObject,
    UnsupportedVersion,
    InvalidTimestamp,
    InvalidAddress,
    DuplicateSubnet,
    TooMany,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BanList {
    bans: std::collections::BTreeMap<Subnet, Period>,
}

impl BanList {
    pub(crate) fn assert_invariants(&self) {
        assert!(self.bans.len() <= BANNED_MAX, "{}", self.bans.len());
        for period in self.bans.values() {
            assert!(period.created_secs() < period.until_secs());
        }
    }

    pub(crate) fn contains(&self, address: crate::net::NetAddr) -> bool {
        self.bans.keys().any(|subnet| subnet.contains(address))
    }

    pub(crate) fn contains_subnet(&self, subnet: Subnet) -> bool {
        self.bans.contains_key(&subnet)
    }

    pub(crate) fn subnets(&self) -> Vec<Subnet> {
        self.bans.keys().copied().collect()
    }

    pub(crate) fn list(&self) -> Vec<Ban> {
        self.bans
            .iter()
            .map(|(&subnet, period)| Ban {
                subnet,
                created_secs: period.created_secs(),
                until_secs: period.until_secs(),
            })
            .collect()
    }

    pub(crate) fn drop_expired(&mut self, now_secs: u64) {
        self.bans.retain(|_, period| period.until_secs() > now_secs);
    }

    pub(crate) fn add(
        &mut self,
        target: BanTarget,
        time: BanTime,
        now_secs: u64,
    ) -> Result<(), BanError> {
        self.drop_expired(now_secs);
        let is_banned = match target {
            BanTarget::Address(address) => self.contains(address),
            BanTarget::Subnet(subnet) => self.bans.contains_key(&subnet),
        };
        if is_banned {
            return Err(BanError::AlreadyBanned);
        }
        let until_secs = match time {
            BanTime::Lasts(secs) => now_secs.saturating_add(secs.get()),
            BanTime::Until(until_secs) => until_secs,
        };
        let Some(period) = Period::new(now_secs, until_secs) else {
            return Err(BanError::InThePast);
        };
        if self.bans.len() >= BANNED_MAX {
            return Err(BanError::ListFull);
        }
        let previous = self.bans.insert(target.subnet(), period);
        assert!(previous.is_none());
        self.assert_invariants();
        Ok(())
    }

    pub(crate) fn remove(&mut self, subnet: Subnet) -> bool {
        self.bans.remove(&subnet).is_some()
    }

    pub(crate) fn clear(&mut self) {
        self.bans.clear();
    }
}

pub fn save(dir: &std::path::Path, bans: &BanList) -> std::io::Result<()> {
    bans.assert_invariants();
    let encoded = encode(bans);
    crate::peer_file::write_private(dir, FILENAME, FILENAME_TMP, encoded.as_bytes())
}

pub fn load(dir: &std::path::Path, now_secs: u64) -> std::io::Result<LoadOutcome> {
    let path = dir.join(FILENAME);
    let bytes = match crate::peer_file::read_bounded(&path, FILE_BYTES_MAX)? {
        crate::peer_file::BoundedRead::Loaded(bytes) => bytes,
        crate::peer_file::BoundedRead::Missing => return Ok(LoadOutcome::Missing),
        crate::peer_file::BoundedRead::TooLarge => return Ok(LoadOutcome::Corrupt),
    };
    Ok(match decode(&bytes, now_secs) {
        Ok(bans) => {
            bans.assert_invariants();
            LoadOutcome::Loaded(bans)
        }
        Err(_) => LoadOutcome::Corrupt,
    })
}

fn encode(bans: &BanList) -> String {
    bans.assert_invariants();
    let entries = bans
        .bans
        .iter()
        .map(|(&subnet, period)| {
            crate::json::Value::Object(vec![
                (
                    String::from("version"),
                    crate::json::Value::unsigned(FORMAT_VERSION),
                ),
                (
                    String::from("ban_created"),
                    crate::json::Value::unsigned(period.created_secs()),
                ),
                (
                    String::from("banned_until"),
                    crate::json::Value::unsigned(period.until_secs()),
                ),
                (
                    String::from("address"),
                    crate::json::Value::String(subnet.to_string()),
                ),
            ])
        })
        .collect();
    let root = crate::json::Value::Object(vec![(
        String::from("banned_nets"),
        crate::json::Value::Array(entries),
    )]);
    let mut writer = crate::json::Writer::new(FILE_BYTES_MAX);
    root.write_to(&mut writer)
        .expect("encoded banlist fits within FILE_BYTES_MAX");
    let encoded = writer.into_string();
    assert!(encoded.len() <= FILE_BYTES_MAX, "{}", encoded.len());
    encoded
}

fn decode(bytes: &[u8], now_secs: u64) -> Result<BanList, DecodeError> {
    if bytes.len() > FILE_BYTES_MAX {
        return Err(DecodeError::TooLarge);
    }
    let root = crate::json::parse(bytes).map_err(|_| DecodeError::Parse)?;
    let crate::json::Value::Object(ref top_entries) = root else {
        return Err(DecodeError::RootNotObject);
    };
    let mut banned_nets = None;
    for (key, value) in top_entries {
        if key == "banned_nets" && banned_nets.replace(value).is_some() {
            return Err(DecodeError::DuplicateKey);
        }
    }
    let Some(banned_nets) = banned_nets else {
        return Err(DecodeError::MissingBannedNets);
    };
    let crate::json::Value::Array(items) = banned_nets else {
        return Err(DecodeError::BannedNetsNotArray);
    };
    let mut bans = std::collections::BTreeMap::new();
    for item in items {
        let crate::json::Value::Object(fields) = item else {
            return Err(DecodeError::EntryNotObject);
        };
        let mut version = None;
        let mut created_secs = None;
        let mut until_secs = None;
        let mut address = None;
        for (key, value) in fields {
            match key.as_str() {
                "version" => {
                    let parsed = value.as_u64().ok_or(DecodeError::UnsupportedVersion)?;
                    if version.replace(parsed).is_some() {
                        return Err(DecodeError::DuplicateKey);
                    }
                }
                "ban_created" => {
                    let parsed = value.as_u64().ok_or(DecodeError::InvalidTimestamp)?;
                    if created_secs.replace(parsed).is_some() {
                        return Err(DecodeError::DuplicateKey);
                    }
                }
                "banned_until" => {
                    let parsed = value.as_u64().ok_or(DecodeError::InvalidTimestamp)?;
                    if until_secs.replace(parsed).is_some() {
                        return Err(DecodeError::DuplicateKey);
                    }
                }
                "address" => {
                    let text = value.as_str().ok_or(DecodeError::InvalidAddress)?;
                    let subnet = BanTarget::parse(text)
                        .ok_or(DecodeError::InvalidAddress)?
                        .subnet();
                    if address.replace(subnet).is_some() {
                        return Err(DecodeError::DuplicateKey);
                    }
                }
                _ => {}
            }
        }
        if version != Some(FORMAT_VERSION) {
            return Err(DecodeError::UnsupportedVersion);
        }
        let created_secs = created_secs.ok_or(DecodeError::InvalidTimestamp)?;
        let until_secs = until_secs.ok_or(DecodeError::InvalidTimestamp)?;
        let period = Period::new(created_secs, until_secs).ok_or(DecodeError::InvalidTimestamp)?;
        let subnet = address.ok_or(DecodeError::InvalidAddress)?;
        if period.until_secs() <= now_secs {
            continue;
        }
        if bans.contains_key(&subnet) {
            return Err(DecodeError::DuplicateSubnet);
        }
        if bans.len() >= BANNED_MAX {
            return Err(DecodeError::TooMany);
        }
        let previous = bans.insert(subnet, period);
        assert!(previous.is_none());
    }
    let list = BanList { bans };
    list.assert_invariants();
    for period in list.bans.values() {
        assert!(period.until_secs() > now_secs);
    }
    Ok(list)
}

#[cfg(test)]
mod tests {
    fn address(text: &str) -> crate::net::NetAddr {
        text.parse().unwrap()
    }

    fn target(text: &str) -> super::BanTarget {
        super::BanTarget::parse(text).unwrap()
    }

    fn lasts(secs: u64) -> super::BanTime {
        super::BanTime::Lasts(secs.try_into().unwrap())
    }

    #[test]
    fn targets_parse_to_masked_canonical_subnets() {
        let onion = crate::net::NetAddr::TorV3([7; 32]).to_string();
        for (text, shown) in [
            ("1.2.3.4", "1.2.3.4/32"),
            ("::ffff:1.2.3.4", "1.2.3.4/32"),
            ("1.2.3.4/24", "1.2.3.0/24"),
            ("1.2.3.4/255.255.0.0", "1.2.0.0/16"),
            ("::ffff:1.2.3.4/8", "1.0.0.0/8"),
            ("1.2.3.4/0", "0.0.0.0/0"),
            ("1.2.3.4/0.0.0.0", "0.0.0.0/0"),
            ("1.2.3.4/32", "1.2.3.4/32"),
            ("2001:db8::1", "2001:db8::1/128"),
            ("2001:db8:ffff::1/33", "2001:db8:8000::/33"),
            ("2001:db8:ffff::1/ffff:ffff::", "2001:db8::/32"),
            ("::1/0", "::/0"),
            (onion.as_str(), onion.as_str()),
        ] {
            assert_eq!(target(text).subnet().to_string(), shown, "{text}");
        }
        for text in [
            "",
            "/",
            "1.2.3.4/",
            "/24",
            "1.2.3.4/33",
            "1.2.3.4/-1",
            "1.2.3.4/+8",
            "1.2.3.4/8/8",
            "1.2.3.4/255.0.255.0",
            "1.2.3.4/ffff::",
            "::1/129",
            "::1/255.255.0.0",
            "::ffff:1.2.3.4/96",
            "0.0.0.0",
            "::",
            "1.2.3.4:8333",
            "example.com",
        ] {
            assert_eq!(super::BanTarget::parse(text), None, "{text}");
        }
        assert_eq!(super::BanTarget::parse(&format!("{onion}/32")), None);
    }

    #[test]
    fn subnets_contain_their_addresses_at_each_boundary() {
        for (subnet, inside, outside) in [
            (
                "10.1.2.0/23",
                ["10.1.2.0", "10.1.3.255"],
                ["10.1.1.255", "10.1.4.0"],
            ),
            (
                "10.1.2.3/32",
                ["10.1.2.3", "::ffff:10.1.2.3"],
                ["10.1.2.2", "10.1.2.4"],
            ),
            (
                "0.0.0.0/0",
                ["0.0.0.1", "255.255.255.255"],
                ["::1", "2001:db8::1"],
            ),
            (
                "2001:db8::/127",
                ["2001:db8::", "2001:db8::1"],
                ["2001:db8::2", "1.2.3.4"],
            ),
        ] {
            let subnet = target(subnet).subnet();
            for text in inside {
                assert!(subnet.contains(address(text)), "{subnet} {text}");
            }
            for text in outside {
                assert!(!subnet.contains(address(text)), "{subnet} {text}");
            }
        }
        let onion = super::Subnet::host(crate::net::NetAddr::TorV3([7; 32]));
        assert!(onion.contains(crate::net::NetAddr::TorV3([7; 32])));
        assert!(!onion.contains(crate::net::NetAddr::TorV3([8; 32])));
        assert!(!target("::/0").subnet().contains(address("1.2.3.4")));
    }

    #[test]
    fn a_ban_starts_now_and_ends_at_its_time() {
        let mut bans = super::BanList::default();
        assert_eq!(bans.add(target("1.2.3.4"), lasts(10), 100), Ok(()));
        assert_eq!(
            bans.add(target("5.6.7.0/24"), super::BanTime::default(), 100),
            Ok(())
        );
        assert_eq!(
            bans.add(target("9.9.9.9"), super::BanTime::Until(100), 100),
            Err(super::BanError::InThePast)
        );
        assert_eq!(
            bans.add(target("9.9.9.9"), super::BanTime::Until(101), 100),
            Ok(())
        );
        assert_eq!(
            bans.list(),
            [("1.2.3.4", 110), ("5.6.7.0/24", 86_500), ("9.9.9.9", 101)].map(
                |(text, until_secs)| super::Ban {
                    subnet: target(text).subnet(),
                    created_secs: 100,
                    until_secs,
                }
            )
        );
        bans.drop_expired(109);
        assert!(bans.contains(address("1.2.3.4")));
        assert!(!bans.contains(address("9.9.9.9")));
        bans.drop_expired(110);
        assert!(!bans.contains(address("1.2.3.4")));
        assert!(bans.contains(address("5.6.7.8")));
        assert_eq!(bans.subnets(), [target("5.6.7.0/24").subnet()]);
    }

    #[test]
    fn an_address_in_a_banned_subnet_is_banned_but_another_subnet_is_not() {
        let mut bans = super::BanList::default();
        let already = Err(super::BanError::AlreadyBanned);
        assert_eq!(bans.add(target("1.2.3.0/24"), lasts(10), 100), Ok(()));
        assert_eq!(bans.add(target("1.2.3.4"), lasts(10), 100), already);
        assert_eq!(bans.add(target("1.2.3.9/24"), lasts(10), 100), already);
        assert_eq!(bans.add(target("1.2.3.4/32"), lasts(10), 100), Ok(()));
        assert_eq!(bans.add(target("1.2.0.0/16"), lasts(10), 100), Ok(()));
        assert!(bans.remove(target("1.2.3.4").subnet()));
        assert!(!bans.remove(target("1.2.3.4").subnet()));
        assert!(bans.contains(address("1.2.3.4")));
        assert_eq!(bans.add(target("1.2.3.4"), lasts(10), 110), Ok(()));
        bans.clear();
        assert!(!bans.contains(address("1.2.3.4")));
    }

    #[test]
    fn a_full_list_refuses_a_ban_until_one_expires() {
        let mut bans = super::BanList::default();
        let host = |index: usize| {
            let ip = std::net::Ipv4Addr::from(0x0a00_0000 + u32::try_from(index).unwrap());
            super::BanTarget::Address(ip.into())
        };
        assert_eq!(bans.add(host(0), lasts(1), 100), Ok(()));
        for index in 1..super::BANNED_MAX {
            assert_eq!(bans.add(host(index), lasts(10), 100), Ok(()));
        }
        let more = host(super::BANNED_MAX);
        assert_eq!(
            bans.add(more, lasts(10), 100),
            Err(super::BanError::ListFull)
        );
        assert_eq!(bans.add(more, lasts(10), 101), Ok(()));
        assert_eq!(bans.list().len(), super::BANNED_MAX);
    }

    #[test]
    fn subnet_is_loopback_matches_only_loopback_subsets() {
        assert!(super::Subnet::loopback_v4().is_loopback());
        assert!(super::Subnet::loopback_v6().is_loopback());
        for text in [
            "127.0.0.0/8",
            "127.0.0.1",
            "127.0.0.1/32",
            "127.0.0.0/16",
            "127.255.255.255/32",
            "::ffff:127.0.0.0/8",
            "::ffff:127.0.0.1",
            "::ffff:127.0.0.1/32",
            "::1",
            "::1/128",
        ] {
            let subnet = super::Subnet::parse_ip_or_cidr(text).unwrap();
            assert!(subnet.is_loopback(), "{text}");
        }
        for text in [
            "126.0.0.0/7",
            "127.0.0.1/7",
            "0.0.0.0/0",
            "128.0.0.0/8",
            "10.0.0.0/8",
            "192.0.2.1/32",
            "::ffff:126.0.0.0/7",
            "::ffff:192.0.2.1",
            "::/127",
            "::1/127",
            "::/0",
            "::2/128",
            "2001:db8::/32",
        ] {
            let subnet = super::Subnet::parse_ip_or_cidr(text).unwrap();
            assert!(!subnet.is_loopback(), "{text}");
        }
        let onion = super::Subnet::host(crate::net::NetAddr::TorV3([7; 32]));
        assert!(!onion.is_loopback());
    }

    fn temp_dir(tag: &str) -> std::path::PathBuf {
        let path = std::env::temp_dir().join(format!(
            "elo-banlist-{tag}-{}-{}",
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
    fn save_and_load_round_trip_ipv4_ipv6_and_tor_v3_with_owner_only_permissions() {
        use std::os::unix::fs::PermissionsExt;

        let dir = temp_dir("round-trip");
        let path = dir.join(super::FILENAME);
        let tmp_path = dir.join(super::FILENAME_TMP);

        assert_eq!(super::load(&dir, 100).unwrap(), super::LoadOutcome::Missing);

        let onion = crate::net::NetAddr::TorV3([7; 32]).to_string();
        let mut bans = super::BanList::default();
        assert_eq!(bans.add(target("1.2.3.4"), lasts(60), 100), Ok(()));
        assert_eq!(bans.add(target("5.6.7.0/24"), lasts(120), 100), Ok(()));
        assert_eq!(bans.add(target("2001:db8::/32"), lasts(180), 100), Ok(()));
        assert_eq!(bans.add(target(&onion), lasts(240), 100), Ok(()));

        super::save(&dir, &bans).unwrap();
        assert!(path.exists());
        assert!(!tmp_path.exists());
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);

        let raw = std::fs::read_to_string(&path).unwrap();
        let parsed = crate::json::parse(raw.as_bytes()).unwrap();
        let crate::json::Value::Object(ref root_entries) = parsed else {
            panic!("expected JSON object");
        };
        assert_eq!(root_entries.len(), 1);
        assert_eq!(root_entries[0].0, "banned_nets");
        let crate::json::Value::Array(items) = &root_entries[0].1 else {
            panic!("expected banned_nets array");
        };
        assert_eq!(items.len(), 4);
        for item in items {
            let crate::json::Value::Object(fields) = item else {
                panic!("expected object entry");
            };
            let version = fields
                .iter()
                .find(|(k, _)| k == "version")
                .and_then(|(_, v)| v.as_u64());
            assert_eq!(version, Some(1));
        }

        let super::LoadOutcome::Loaded(loaded) = super::load(&dir, 100).unwrap() else {
            panic!("expected loaded banlist");
        };
        assert_eq!(loaded, bans);

        let super::LoadOutcome::Loaded(pruned) = super::load(&dir, 160).unwrap() else {
            panic!("expected loaded banlist");
        };
        assert!(!pruned.contains(address("1.2.3.4")));
        assert!(pruned.contains(address("5.6.7.8")));
        assert!(pruned.contains(address("2001:db8::1")));
        assert!(pruned.contains(crate::net::NetAddr::TorV3([7; 32])));

        let super::LoadOutcome::Loaded(all_expired) = super::load(&dir, 340).unwrap() else {
            panic!("expected loaded banlist");
        };
        assert!(all_expired.list().is_empty());

        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn load_accepts_bitcoind_pretty_json_and_enforces_banned_max() {
        let dir = temp_dir("pretty-and-max");
        let path = dir.join(super::FILENAME);

        let bitcoind_json = concat!(
            "{\n",
            "    \"_warning_\": \"This file is automatically generated and updated by Bitcoin Core. Please do not edit this file while the node is running, as any changes might be ignored or overwritten.\",\n",
            "    \"banned_nets\": [\n",
            "        {\n",
            "            \"version\": 1,\n",
            "            \"ban_created\": 1000,\n",
            "            \"banned_until\": 2000,\n",
            "            \"address\": \"198.51.100.0/24\",\n",
            "            \"ban_reason\": \"manually added\"\n",
            "        }\n",
            "    ]\n",
            "}\n",
        );
        std::fs::write(&path, bitcoind_json).unwrap();
        let super::LoadOutcome::Loaded(loaded) = super::load(&dir, 1_500).unwrap() else {
            panic!("expected loaded banlist");
        };
        assert_eq!(
            loaded.list(),
            vec![super::Ban {
                subnet: target("198.51.100.0/24").subnet(),
                created_secs: 1_000,
                until_secs: 2_000,
            }]
        );

        let mut full_tor = super::BanList::default();
        for index in 0..super::BANNED_MAX {
            let mut key = [0x11_u8; crate::net::TORV3_PUBKEY_LEN];
            key[..2].copy_from_slice(&u16::try_from(index).unwrap().to_be_bytes());
            assert_eq!(
                full_tor.add(
                    super::BanTarget::Address(crate::net::NetAddr::TorV3(key)),
                    super::BanTime::Until(u64::MAX),
                    u64::MAX - 1,
                ),
                Ok(())
            );
        }
        super::save(&dir, &full_tor).unwrap();
        let super::LoadOutcome::Loaded(reloaded) = super::load(&dir, u64::MAX - 1).unwrap() else {
            panic!("expected loaded worst-case banlist");
        };
        assert_eq!(reloaded, full_tor);

        let mut full_pretty = Vec::with_capacity(super::BANNED_MAX);
        for index in 0..super::BANNED_MAX {
            let mut key = [0x22_u8; crate::net::TORV3_PUBKEY_LEN];
            key[..2].copy_from_slice(&u16::try_from(index).unwrap().to_be_bytes());
            let onion = crate::net::NetAddr::TorV3(key);
            full_pretty.push(format!(
                "        {{\n            \"version\": 1,\n            \"ban_created\": 18446744073709551614,\n            \"banned_until\": 18446744073709551615,\n            \"address\": \"{onion}\",\n            \"ban_reason\": \"manually added\"\n        }}"
            ));
        }
        let full_pretty_json = format!(
            "{{\n    \"_warning_\": \"This file is automatically generated and updated by Bitcoin Core. Please do not edit this file while the node is running, as any changes might be ignored or overwritten.\",\n    \"banned_nets\": [\n{}\n    ]\n}}\n",
            full_pretty.join(",\n")
        );
        assert!(full_pretty_json.len() <= super::FILE_BYTES_MAX);
        std::fs::write(&path, full_pretty_json).unwrap();
        let super::LoadOutcome::Loaded(loaded_pretty) = super::load(&dir, 1_000).unwrap() else {
            panic!("expected loaded full pretty bitcoind banlist");
        };
        assert_eq!(loaded_pretty.list().len(), super::BANNED_MAX);

        let mut over = Vec::with_capacity(super::BANNED_MAX + 1);
        for index in 0..=super::BANNED_MAX {
            let ip = std::net::Ipv4Addr::from(0x0a00_0000 + u32::try_from(index).unwrap());
            over.push(format!(
                r#"{{"version":1,"ban_created":1000,"banned_until":2000,"address":"{ip}/32"}}"#
            ));
        }
        let over_json = format!(r#"{{"banned_nets":[{}]}}"#, over.join(","));
        assert!(over_json.len() <= super::FILE_BYTES_MAX);
        std::fs::write(&path, over_json).unwrap();
        assert_eq!(
            super::load(&dir, 1_000).unwrap(),
            super::LoadOutcome::Corrupt
        );

        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn load_falls_back_to_empty_corrupt_on_malformed_or_oversized_files() {
        let dir = temp_dir("corrupt");
        let path = dir.join(super::FILENAME);

        for bad in [
            "not json",
            "[]",
            "{}",
            r#"{"banned_nets":{}}"#,
            r#"{"banned_nets":[123]}"#,
            r#"{"banned_nets":[{"version":0,"ban_created":10,"banned_until":200,"address":"1.2.3.4/32"}]}"#,
            r#"{"banned_nets":[{"version":2,"ban_created":10,"banned_until":200,"address":"1.2.3.4/32"}]}"#,
            r#"{"banned_nets":[{"ban_created":10,"banned_until":200,"address":"1.2.3.4/32"}]}"#,
            r#"{"banned_nets":[{"version":1,"ban_created":-1,"banned_until":200,"address":"1.2.3.4/32"}]}"#,
            r#"{"banned_nets":[{"version":1,"ban_created":10,"banned_until":200.5,"address":"1.2.3.4/32"}]}"#,
            r#"{"banned_nets":[{"version":1,"ban_created":200,"banned_until":200,"address":"1.2.3.4/32"}]}"#,
            r#"{"banned_nets":[{"version":1,"ban_created":300,"banned_until":200,"address":"1.2.3.4/32"}]}"#,
            r#"{"banned_nets":[{"version":1,"ban_created":50,"banned_until":50,"address":"1.2.3.4/32"}]}"#,
            r#"{"banned_nets":[{"version":1,"ban_created":80,"banned_until":50,"address":"1.2.3.4/32"}]}"#,
            r#"{"banned_nets":[{"version":1,"ban_created":10,"banned_until":200,"address":"not-an-ip"}]}"#,
            r#"{"banned_nets":[{"version":1,"version":1,"ban_created":10,"banned_until":200,"address":"1.2.3.4/32"}]}"#,
            r#"{"banned_nets":[{"version":1,"ban_created":10,"ban_created":10,"banned_until":200,"address":"1.2.3.4/32"}]}"#,
            r#"{"banned_nets":[{"version":1,"ban_created":10,"banned_until":200,"banned_until":200,"address":"1.2.3.4/32"}]}"#,
            r#"{"banned_nets":[{"version":1,"ban_created":10,"banned_until":200,"address":"1.2.3.4/32","address":"1.2.3.4/32"}]}"#,
            r#"{"banned_nets":[{"version":1,"ban_created":10,"banned_until":200,"address":"1.2.3.4/32"},{"version":1,"ban_created":10,"banned_until":300,"address":"1.2.3.4/32"}]}"#,
            r#"{"banned_nets":[],"banned_nets":[]}"#,
        ] {
            std::fs::write(&path, bad).unwrap();
            assert_eq!(
                super::load(&dir, 100).unwrap(),
                super::LoadOutcome::Corrupt,
                "{bad}"
            );
        }

        let oversized = vec![b' '; super::FILE_BYTES_MAX + 1];
        assert_eq!(
            super::decode(&oversized, 100),
            Err(super::DecodeError::TooLarge)
        );
        std::fs::write(&path, oversized).unwrap();
        assert_eq!(super::load(&dir, 100).unwrap(), super::LoadOutcome::Corrupt);

        std::fs::remove_file(&path).unwrap();
        std::fs::create_dir(&path).unwrap();
        assert!(super::load(&dir, 100).is_err());

        std::fs::remove_dir_all(&dir).unwrap();
    }
}
