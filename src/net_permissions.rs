pub const P2P_WHITELIST_MAX: usize = 64;

pub const P2P_WHITEBIND_MAX: usize = 16;

pub const P2P_PERMISSIONS_PER_RULE_MAX: usize = 8;

pub const P2P_LISTENERS_MAX: usize = 2 + P2P_WHITEBIND_MAX;

const _: () = assert!(P2P_WHITELIST_MAX >= 1);
const _: () = assert!(P2P_WHITEBIND_MAX >= 1);
const _: () = assert!(P2P_PERMISSIONS_PER_RULE_MAX >= 8);
const _: () = assert!(P2P_LISTENERS_MAX == 2 + P2P_WHITEBIND_MAX);

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct NetPermissions(u32);

impl NetPermissions {
    pub const NONE: Self = Self(0);
    pub const BLOOM_FILTER: Self = Self(1 << 1);
    pub const RELAY: Self = Self(1 << 3);
    pub const FORCE_RELAY: Self = Self((1 << 2) | Self::RELAY.0);
    pub const DOWNLOAD: Self = Self(1 << 6);
    pub const NO_BAN: Self = Self((1 << 4) | Self::DOWNLOAD.0);
    pub const MEMPOOL: Self = Self(1 << 5);
    pub const ADDR: Self = Self(1 << 7);
    pub const IMPLICIT: Self = Self(1 << 31);
    pub const ALL: Self = Self(
        Self::BLOOM_FILTER.0
            | Self::FORCE_RELAY.0
            | Self::RELAY.0
            | Self::NO_BAN.0
            | Self::MEMPOOL.0
            | Self::DOWNLOAD.0
            | Self::ADDR.0,
    );
    pub const IMPLICIT_DEFAULT: Self = Self(
        Self::NO_BAN.0
            | Self::MEMPOOL.0
            | Self::RELAY.0
            | Self::DOWNLOAD.0
            | Self::ADDR.0
            | Self::IMPLICIT.0,
    );

    const KNOWN_BITS: u32 = Self::ALL.0 | Self::IMPLICIT.0;

    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }

    pub const fn has(self, flag: Self) -> bool {
        (self.0 & flag.0) == flag.0
    }

    pub const fn union(self, other: Self) -> Self {
        assert!((self.0 & !Self::KNOWN_BITS) == 0);
        assert!((other.0 & !Self::KNOWN_BITS) == 0);
        Self(self.0 | other.0)
    }

    pub fn to_strings(self) -> Vec<&'static str> {
        assert!((self.0 & !Self::KNOWN_BITS) == 0);
        let mut names = Vec::with_capacity(7);
        if self.has(Self::BLOOM_FILTER) {
            names.push("bloomfilter");
        }
        if self.has(Self::NO_BAN) {
            names.push("noban");
        }
        if self.has(Self::MEMPOOL) {
            names.push("mempool");
        }
        if self.has(Self::FORCE_RELAY) {
            names.push("forcerelay");
        }
        if self.has(Self::RELAY) {
            names.push("relay");
        }
        if self.has(Self::DOWNLOAD) {
            names.push("download");
        }
        if self.has(Self::ADDR) {
            names.push("addr");
        }
        assert!(names.len() <= 7);
        names
    }

    fn parse_token(token: &str) -> Option<Self> {
        match token {
            "bloomfilter" => Some(Self::BLOOM_FILTER),
            "noban" => Some(Self::NO_BAN),
            "forcerelay" => Some(Self::FORCE_RELAY),
            "relay" => Some(Self::RELAY),
            "mempool" => Some(Self::MEMPOOL),
            "download" => Some(Self::DOWNLOAD),
            "addr" => Some(Self::ADDR),
            "all" => Some(Self::ALL),
            _ => None,
        }
    }

    pub fn parse_list(text: &str) -> Result<Self, PermissionParseError> {
        if text.is_empty() {
            return Err(PermissionParseError::EmptyPermissions);
        }
        let mut flags = Self::NONE;
        let mut count = 0_usize;
        for token in text.split(',') {
            if token.is_empty() {
                return Err(PermissionParseError::EmptyPermissions);
            }
            count += 1;
            if count > P2P_PERMISSIONS_PER_RULE_MAX {
                return Err(PermissionParseError::TooManyPermissions { count });
            }
            let Some(flag) = Self::parse_token(token) else {
                return Err(PermissionParseError::UnknownPermission(token.to_owned()));
            };
            flags = flags.union(flag);
        }
        assert!(count >= 1);
        assert!(count <= P2P_PERMISSIONS_PER_RULE_MAX);
        assert!(!flags.is_empty());
        assert!(!flags.has(Self::IMPLICIT));
        Ok(flags)
    }
}

const _: () = assert!((NetPermissions::ALL.0 & NetPermissions::IMPLICIT.0) == 0);
const _: () = assert!(NetPermissions::FORCE_RELAY.has(NetPermissions::RELAY));
const _: () = assert!(NetPermissions::NO_BAN.has(NetPermissions::DOWNLOAD));
const _: () = assert!(NetPermissions::IMPLICIT_DEFAULT.has(NetPermissions::IMPLICIT));
const _: () = assert!(NetPermissions::IMPLICIT_DEFAULT.has(NetPermissions::NO_BAN));
const _: () = assert!(NetPermissions::IMPLICIT_DEFAULT.has(NetPermissions::MEMPOOL));
const _: () = assert!(NetPermissions::IMPLICIT_DEFAULT.has(NetPermissions::RELAY));
const _: () = assert!(NetPermissions::IMPLICIT_DEFAULT.has(NetPermissions::DOWNLOAD));
const _: () = assert!(NetPermissions::IMPLICIT_DEFAULT.has(NetPermissions::ADDR));
const _: () = assert!(!NetPermissions::IMPLICIT_DEFAULT.has(NetPermissions::BLOOM_FILTER));
const _: () = assert!(!NetPermissions::IMPLICIT_DEFAULT.has(NetPermissions::FORCE_RELAY));

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InboundOrigin {
    Direct(NetPermissions),
    Onion,
}

impl InboundOrigin {
    pub const fn permissions(self) -> NetPermissions {
        match self {
            Self::Direct(permissions) => permissions,
            Self::Onion => NetPermissions::NONE,
        }
    }

    pub const fn is_discourageable(self) -> bool {
        match self {
            Self::Direct(permissions) => !permissions.has(NetPermissions::NO_BAN),
            Self::Onion => false,
        }
    }
}

impl From<NetPermissions> for InboundOrigin {
    fn from(permissions: NetPermissions) -> Self {
        Self::Direct(permissions)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RulePermissions {
    Implicit,
    Explicit(NetPermissions),
}

impl RulePermissions {
    const fn to_net_permissions(self) -> NetPermissions {
        match self {
            Self::Implicit => NetPermissions::IMPLICIT_DEFAULT,
            Self::Explicit(permissions) => permissions,
        }
    }

    fn fmt_prefix(self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Implicit => Ok(()),
            Self::Explicit(permissions) => {
                assert!(!permissions.is_empty());
                assert!(!permissions.has(NetPermissions::IMPLICIT));
                if permissions == NetPermissions::ALL {
                    return f.write_str("all@");
                }
                let names = permissions.to_strings();
                assert!(!names.is_empty());
                for (index, name) in names.iter().enumerate() {
                    if index > 0 {
                        f.write_str(",")?;
                    }
                    f.write_str(name)?;
                }
                f.write_str("@")
            }
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PermissionParseError {
    EmptyPermissions,
    TooManyPermissions { count: usize },
    UnknownPermission(String),
    InvalidTarget(String),
}

impl std::fmt::Display for PermissionParseError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::EmptyPermissions => f.write_str("empty permission list"),
            Self::TooManyPermissions { count } => write!(
                f,
                "{count} permissions exceeds maximum of {P2P_PERMISSIONS_PER_RULE_MAX}"
            ),
            Self::UnknownPermission(name) => write!(
                f,
                "unknown permission '{name}' (expected bloomfilter, noban, forcerelay, relay, mempool, download, addr, or all)"
            ),
            Self::InvalidTarget(target) => write!(f, "invalid target '{target}'"),
        }
    }
}

impl std::error::Error for PermissionParseError {}

fn split_permissions_and_target(
    text: &str,
) -> Result<(RulePermissions, &str), PermissionParseError> {
    match text.split_once('@') {
        Some((perms_str, target_str)) => {
            let permissions = NetPermissions::parse_list(perms_str)?;
            assert!(!permissions.is_empty());
            assert!(!permissions.has(NetPermissions::IMPLICIT));
            Ok((RulePermissions::Explicit(permissions), target_str))
        }
        None => Ok((RulePermissions::Implicit, text)),
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WhitelistEntry {
    permissions: RulePermissions,
    subnet: crate::ban::Subnet,
}

impl WhitelistEntry {
    pub fn parse(text: &str) -> Result<Self, PermissionParseError> {
        let (permissions, target) = split_permissions_and_target(text)?;
        let Some(subnet) = crate::ban::Subnet::parse_ip_or_cidr(target) else {
            return Err(PermissionParseError::InvalidTarget(target.to_owned()));
        };
        let entry = Self {
            permissions,
            subnet,
        };
        assert!(!entry.permissions().is_empty());
        Ok(entry)
    }

    pub const fn permissions(self) -> NetPermissions {
        self.permissions.to_net_permissions()
    }

    pub fn matches_ip(self, ip: std::net::IpAddr) -> bool {
        self.subnet.contains_ip(ip)
    }

    pub(crate) fn matches_addr(self, addr: crate::net::NetAddr) -> bool {
        self.subnet.contains(addr)
    }
}

impl std::fmt::Display for WhitelistEntry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.permissions.fmt_prefix(f)?;
        write!(f, "{}", self.subnet)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WhitebindEntry {
    permissions: RulePermissions,
    bind: crate::config::P2pBindAddr,
}

impl WhitebindEntry {
    pub fn parse(text: &str) -> Result<Self, PermissionParseError> {
        let (permissions, target) = split_permissions_and_target(text)?;
        let Some(bind) = crate::config::P2pBindAddr::parse(target) else {
            return Err(PermissionParseError::InvalidTarget(target.to_owned()));
        };
        if bind.onion {
            return Err(PermissionParseError::InvalidTarget(target.to_owned()));
        }
        let entry = Self { permissions, bind };
        assert!(!entry.permissions().is_empty());
        Ok(entry)
    }

    pub const fn permissions(self) -> NetPermissions {
        self.permissions.to_net_permissions()
    }

    pub const fn bind(self) -> crate::config::P2pBindAddr {
        self.bind
    }

    pub fn resolve(
        self,
        default_port: std::num::NonZeroU16,
    ) -> (std::net::SocketAddr, NetPermissions) {
        let permissions = self.permissions();
        assert!(!permissions.is_empty());
        (self.bind.resolve(default_port), permissions)
    }
}

impl std::fmt::Display for WhitebindEntry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.permissions.fmt_prefix(f)?;
        match (self.bind.ip, self.bind.port) {
            (std::net::IpAddr::V4(ip), Some(port)) => write!(f, "{ip}:{port}"),
            (std::net::IpAddr::V4(ip), None) => write!(f, "{ip}"),
            (std::net::IpAddr::V6(ip), Some(port)) => write!(f, "[{ip}]:{port}"),
            (std::net::IpAddr::V6(ip), None) => write!(f, "[{ip}]"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{
        NetPermissions, P2P_PERMISSIONS_PER_RULE_MAX, PermissionParseError, WhitebindEntry,
        WhitelistEntry,
    };

    #[test]
    fn parse_all_bitcoind_permission_tokens_and_implications() {
        assert_eq!(
            NetPermissions::parse_list("bloomfilter"),
            Ok(NetPermissions::BLOOM_FILTER)
        );
        assert_eq!(
            NetPermissions::parse_list("relay"),
            Ok(NetPermissions::RELAY)
        );
        let forcerelay = NetPermissions::parse_list("forcerelay").unwrap();
        assert!(forcerelay.has(NetPermissions::FORCE_RELAY));
        assert!(forcerelay.has(NetPermissions::RELAY));
        assert_eq!(forcerelay.to_strings(), vec!["forcerelay", "relay"]);

        let noban = NetPermissions::parse_list("noban").unwrap();
        assert!(noban.has(NetPermissions::NO_BAN));
        assert!(noban.has(NetPermissions::DOWNLOAD));
        assert_eq!(noban.to_strings(), vec!["noban", "download"]);

        assert_eq!(
            NetPermissions::parse_list("download"),
            Ok(NetPermissions::DOWNLOAD)
        );
        assert_eq!(
            NetPermissions::parse_list("mempool"),
            Ok(NetPermissions::MEMPOOL)
        );
        assert_eq!(NetPermissions::parse_list("addr"), Ok(NetPermissions::ADDR));

        let all = NetPermissions::parse_list("all").unwrap();
        assert_eq!(all, NetPermissions::ALL);
        assert!(!all.has(NetPermissions::IMPLICIT));
        assert_eq!(
            all.to_strings(),
            vec![
                "bloomfilter",
                "noban",
                "mempool",
                "forcerelay",
                "relay",
                "download",
                "addr",
            ]
        );
    }

    #[test]
    fn parse_implicit_defaults_and_cidr_netmasks() {
        let implicit = WhitelistEntry::parse("10.0.0.0/8").unwrap();
        assert_eq!(implicit.permissions(), NetPermissions::IMPLICIT_DEFAULT);
        assert!(implicit.permissions().has(NetPermissions::NO_BAN));
        assert!(implicit.permissions().has(NetPermissions::MEMPOOL));
        assert!(implicit.permissions().has(NetPermissions::RELAY));
        assert!(implicit.permissions().has(NetPermissions::DOWNLOAD));
        assert!(implicit.permissions().has(NetPermissions::ADDR));
        assert!(implicit.permissions().has(NetPermissions::IMPLICIT));
        assert!(!implicit.permissions().has(NetPermissions::BLOOM_FILTER));
        assert!(!implicit.permissions().has(NetPermissions::FORCE_RELAY));
        assert!(implicit.matches_ip("10.1.2.3".parse().unwrap()));
        assert!(!implicit.matches_ip("11.0.0.1".parse().unwrap()));
        assert_eq!(WhitelistEntry::parse(&implicit.to_string()), Ok(implicit));

        let v4_netmask = WhitelistEntry::parse("noban,relay@192.168.1.0/255.255.255.0").unwrap();
        assert!(v4_netmask.permissions().has(NetPermissions::NO_BAN));
        assert!(v4_netmask.permissions().has(NetPermissions::RELAY));
        assert!(v4_netmask.permissions().has(NetPermissions::DOWNLOAD));
        assert!(!v4_netmask.permissions().has(NetPermissions::IMPLICIT));
        assert!(v4_netmask.matches_ip("192.168.1.42".parse().unwrap()));
        assert!(!v4_netmask.matches_ip("192.168.2.1".parse().unwrap()));
        assert_eq!(
            WhitelistEntry::parse(&v4_netmask.to_string()),
            Ok(v4_netmask)
        );

        let v6_cidr = WhitelistEntry::parse("all@2001:db8::/32").unwrap();
        assert_eq!(v6_cidr.permissions(), NetPermissions::ALL);
        assert!(v6_cidr.matches_ip("2001:db8::1".parse().unwrap()));
        assert!(!v6_cidr.matches_ip("2001:db9::1".parse().unwrap()));
        assert_eq!(WhitelistEntry::parse(&v6_cidr.to_string()), Ok(v6_cidr));

        let v6_host = WhitelistEntry::parse("addr@::1").unwrap();
        assert!(v6_host.matches_ip("::1".parse().unwrap()));
        assert!(!v6_host.matches_ip("::2".parse().unwrap()));
        assert_eq!(WhitelistEntry::parse(&v6_host.to_string()), Ok(v6_host));
    }

    #[test]
    fn parse_whitebind_entries_and_round_trip() {
        let port = std::num::NonZeroU16::new(8333).unwrap();
        let entry = WhitebindEntry::parse("download,noban@127.0.0.1:8335").unwrap();
        let (addr, perms) = entry.resolve(port);
        assert_eq!(
            addr,
            "127.0.0.1:8335".parse::<std::net::SocketAddr>().unwrap()
        );
        assert!(perms.has(NetPermissions::NO_BAN));
        assert!(perms.has(NetPermissions::DOWNLOAD));
        assert!(!perms.has(NetPermissions::RELAY));
        assert_eq!(WhitebindEntry::parse(&entry.to_string()), Ok(entry));

        let implicit = WhitebindEntry::parse("[::1]").unwrap();
        let (v6_addr, v6_perms) = implicit.resolve(port);
        assert_eq!(
            v6_addr,
            "[::1]:8333".parse::<std::net::SocketAddr>().unwrap()
        );
        assert_eq!(v6_perms, NetPermissions::IMPLICIT_DEFAULT);
        assert_eq!(WhitebindEntry::parse(&implicit.to_string()), Ok(implicit));
    }

    #[test]
    fn reject_invalid_permissions_and_targets() {
        assert_eq!(
            WhitelistEntry::parse("@127.0.0.1"),
            Err(PermissionParseError::EmptyPermissions)
        );
        assert_eq!(
            WhitelistEntry::parse("noban,@127.0.0.1"),
            Err(PermissionParseError::EmptyPermissions)
        );
        assert_eq!(
            WhitelistEntry::parse(",noban@127.0.0.1"),
            Err(PermissionParseError::EmptyPermissions)
        );
        assert_eq!(
            WhitelistEntry::parse("noban,,relay@127.0.0.1"),
            Err(PermissionParseError::EmptyPermissions)
        );
        assert_eq!(
            WhitelistEntry::parse("bogus@127.0.0.1"),
            Err(PermissionParseError::UnknownPermission(String::from(
                "bogus"
            )))
        );
        assert_eq!(
            WhitelistEntry::parse("implicit@127.0.0.1"),
            Err(PermissionParseError::UnknownPermission(String::from(
                "implicit"
            )))
        );
        let too_many = ["relay"; P2P_PERMISSIONS_PER_RULE_MAX + 1].join(",");
        assert_eq!(
            WhitelistEntry::parse(&format!("{too_many}@127.0.0.1")),
            Err(PermissionParseError::TooManyPermissions {
                count: P2P_PERMISSIONS_PER_RULE_MAX + 1
            })
        );
        assert_eq!(
            WhitelistEntry::parse("noban@10.0.0.0/33"),
            Err(PermissionParseError::InvalidTarget(String::from(
                "10.0.0.0/33"
            )))
        );
        assert_eq!(
            WhitelistEntry::parse("noban@not-an-ip"),
            Err(PermissionParseError::InvalidTarget(String::from(
                "not-an-ip"
            )))
        );
        assert_eq!(
            WhitebindEntry::parse("@127.0.0.1:8335"),
            Err(PermissionParseError::EmptyPermissions)
        );
        assert_eq!(
            WhitebindEntry::parse("unknown@127.0.0.1:8335"),
            Err(PermissionParseError::UnknownPermission(String::from(
                "unknown"
            )))
        );
        assert_eq!(
            WhitebindEntry::parse("noban@not-a-bind"),
            Err(PermissionParseError::InvalidTarget(String::from(
                "not-a-bind"
            )))
        );
    }
}
