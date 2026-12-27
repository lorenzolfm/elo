pub(crate) const BANNED_MAX: usize = 1_024;

const BAN_SECS_DEFAULT: std::num::NonZeroU64 = match std::num::NonZeroU64::new(24 * 60 * 60) {
    Some(secs) => secs,
    None => unreachable!(),
};

const _: () = assert!(BANNED_MAX >= 1);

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

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Period {
    created_secs: u64,
    until_secs: u64,
}

#[derive(Debug, Default)]
pub(crate) struct BanList {
    bans: std::collections::BTreeMap<Subnet, Period>,
}

impl BanList {
    pub(crate) fn contains(&self, address: crate::net::NetAddr) -> bool {
        self.bans.keys().any(|subnet| subnet.contains(address))
    }

    pub(crate) fn subnets(&self) -> Vec<Subnet> {
        self.bans.keys().copied().collect()
    }

    pub(crate) fn list(&self) -> Vec<Ban> {
        self.bans
            .iter()
            .map(|(&subnet, period)| Ban {
                subnet,
                created_secs: period.created_secs,
                until_secs: period.until_secs,
            })
            .collect()
    }

    pub(crate) fn drop_expired(&mut self, now_secs: u64) {
        self.bans.retain(|_, period| period.until_secs > now_secs);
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
        if until_secs <= now_secs {
            return Err(BanError::InThePast);
        }
        if self.bans.len() >= BANNED_MAX {
            return Err(BanError::ListFull);
        }
        let previous = self.bans.insert(
            target.subnet(),
            Period {
                created_secs: now_secs,
                until_secs,
            },
        );
        assert!(previous.is_none());
        assert!(self.bans.len() <= BANNED_MAX);
        Ok(())
    }

    pub(crate) fn remove(&mut self, subnet: Subnet) -> bool {
        self.bans.remove(&subnet).is_some()
    }

    pub(crate) fn clear(&mut self) {
        self.bans.clear();
    }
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
}
