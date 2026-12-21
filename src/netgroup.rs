const GROUP_TAG_ASN: u8 = 1;
const GROUP_TAG_IPV4: u8 = 2;
const GROUP_TAG_IPV6: u8 = 3;
const GROUP_TAG_LOCAL: u8 = 4;
const GROUP_TAG_TORV3: u8 = 5;

pub const NET_GROUP_BYTES: usize = 5;

const _: () = assert!(NET_GROUP_BYTES == 1 + size_of::<u32>());
const _: () = assert!(GROUP_TAG_ASN < GROUP_TAG_IPV4);
const _: () = assert!(GROUP_TAG_IPV4 < GROUP_TAG_IPV6);
const _: () = assert!(GROUP_TAG_IPV6 < GROUP_TAG_LOCAL);
const _: () = assert!(GROUP_TAG_LOCAL < GROUP_TAG_TORV3);

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum NetGroup {
    Asn(std::num::NonZeroU32),
    Ipv4Prefix16([u8; 2]),
    Ipv6Prefix32([u8; 4]),
    Local,
    TorV3(u8),
}

impl NetGroup {
    pub const fn to_bytes(self) -> [u8; NET_GROUP_BYTES] {
        match self {
            NetGroup::Asn(asn) => {
                let [b0, b1, b2, b3] = asn.get().to_le_bytes();
                [GROUP_TAG_ASN, b0, b1, b2, b3]
            }
            NetGroup::Ipv4Prefix16([a, b]) => [GROUP_TAG_IPV4, a, b, 0, 0],
            NetGroup::Ipv6Prefix32([a, b, c, d]) => [GROUP_TAG_IPV6, a, b, c, d],
            NetGroup::Local => [GROUP_TAG_LOCAL, 0, 0, 0, 0],
            NetGroup::TorV3(prefix) => {
                assert!(prefix < 16);
                [GROUP_TAG_TORV3, prefix, 0, 0, 0]
            }
        }
    }

    pub const fn asn(self) -> Option<std::num::NonZeroU32> {
        match self {
            NetGroup::Asn(asn) => Some(asn),
            NetGroup::Ipv4Prefix16(_)
            | NetGroup::Ipv6Prefix32(_)
            | NetGroup::Local
            | NetGroup::TorV3(_) => None,
        }
    }
}

pub trait GroupMapper {
    fn group(&self, ip: std::net::IpAddr) -> NetGroup;

    fn group_net(&self, addr: crate::net::NetAddr) -> NetGroup {
        match addr {
            crate::net::NetAddr::V4(v4) => self.group(std::net::IpAddr::V4(v4)),
            crate::net::NetAddr::V6(v6) => self.group(std::net::IpAddr::V6(v6)),
            crate::net::NetAddr::TorV3(pubkey) => {
                let nibble = pubkey[0] >> 4;
                assert!(nibble < 16);
                NetGroup::TorV3(nibble)
            }
        }
    }
}

const fn prefix_group(routable: crate::net::RoutableIp) -> NetGroup {
    match routable {
        crate::net::RoutableIp::V4(v4) => {
            let [a, b, _, _] = v4.octets();
            NetGroup::Ipv4Prefix16([a, b])
        }
        crate::net::RoutableIp::V6(v6) => {
            let [a, b, c, d, ..] = v6.octets();
            NetGroup::Ipv6Prefix32([a, b, c, d])
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NetGroupManager {
    asmap: Option<crate::asmap::Asmap>,
}

impl NetGroupManager {
    pub const fn new(asmap: Option<crate::asmap::Asmap>) -> Self {
        Self { asmap }
    }

    #[cfg(test)]
    pub(crate) fn embedded() -> Result<Self, crate::asmap::AsmapError> {
        Ok(Self {
            asmap: Some(crate::asmap::Asmap::embedded()?),
        })
    }

    pub const fn disabled() -> Self {
        Self { asmap: None }
    }

    #[cfg(test)]
    const fn asmap(&self) -> Option<&crate::asmap::Asmap> {
        self.asmap.as_ref()
    }

    #[cfg(any(test, fuzzing))]
    pub(crate) fn mapped_asn(&self, ip: std::net::IpAddr) -> Option<std::num::NonZeroU32> {
        self.group(ip).asn()
    }

    pub fn group(&self, ip: std::net::IpAddr) -> NetGroup {
        let Some(routable) = crate::net::RoutableIp::from_ip(ip) else {
            return NetGroup::Local;
        };
        if let Some(map) = &self.asmap
            && let Some(asn) = map.lookup(routable.as_ip_addr())
        {
            return NetGroup::Asn(asn);
        }
        prefix_group(routable)
    }

    pub fn group_net(&self, addr: crate::net::NetAddr) -> NetGroup {
        <Self as GroupMapper>::group_net(self, addr)
    }
}

impl GroupMapper for NetGroupManager {
    fn group(&self, ip: std::net::IpAddr) -> NetGroup {
        NetGroupManager::group(self, ip)
    }
}

#[cfg(test)]
mod tests {
    const SKELETON_ASMAP_HEX: &str = concat!(
        "fb03ec0fb03fc0fe00fb03ec0fb03fc0fe00fb03ec0fb0fffffeff",
        "edb0ffd486e628290000400000400040990100800180040000050006001cf039",
    );

    fn ip(text: &str) -> std::net::IpAddr {
        text.parse().unwrap()
    }

    fn asn(value: u32) -> super::NetGroup {
        super::NetGroup::Asn(std::num::NonZeroU32::new(value).unwrap())
    }

    fn skeleton_manager() -> super::NetGroupManager {
        let map =
            crate::asmap::Asmap::from_bytes(crate::fixtures::hex(SKELETON_ASMAP_HEX)).unwrap();
        super::NetGroupManager::new(Some(map))
    }

    #[test]
    fn embedded_asmap_groups_by_asn_and_unifies_ipv4_ipv6_and_transition_addresses() {
        let manager = super::NetGroupManager::embedded().unwrap();
        assert!(manager.asmap().is_some());

        let cloudflare = asn(13_335);
        for text in [
            "1.1.1.1",
            "104.16.0.1",
            "::ffff:1.1.1.1",
            "2606:4700:4700::1111",
            "64:ff9b::1.1.1.1",
            "2002:0101:0101::1",
            "2001:0:4136:e378:8000:63bf:fefe:fefe",
        ] {
            assert_eq!(manager.group(ip(text)), cloudflare, "{text}");
            assert_eq!(
                manager.mapped_asn(ip(text)).map(std::num::NonZeroU32::get),
                Some(13_335),
                "{text}"
            );
            assert_eq!(
                super::GroupMapper::group(&manager, ip(text)),
                cloudflare,
                "{text}"
            );
        }

        let google = asn(15_169);
        assert_eq!(manager.group(ip("8.8.8.8")), google);
        assert_eq!(manager.group(ip("2001:4860:4860::8888")), google);
        assert_ne!(manager.group(ip("1.1.1.1")), manager.group(ip("8.8.8.8")));

        for reserved in [
            "0.0.0.0",
            "10.0.0.1",
            "100.64.0.1",
            "127.0.0.1",
            "::ffff:127.0.0.1",
            "169.254.1.1",
            "172.16.0.1",
            "192.0.0.1",
            "192.0.2.1",
            "192.88.99.1",
            "192.168.1.1",
            "198.18.0.1",
            "198.51.100.1",
            "203.0.113.1",
            "224.0.0.1",
            "240.0.0.1",
            "250.1.1.1",
            "255.255.255.255",
            "::",
            "::1",
            "fc00::1",
            "fe80::1",
            "fec0::1",
            "ff02::1",
            "2001:db8::1",
            "3fff::1",
            "5f00::1",
            "2001:0:a00:1::fefe:fefe",
            "2002:7f00:1::1",
            "64:ff9b::10.0.0.1",
        ] {
            assert_eq!(manager.mapped_asn(ip(reserved)), None, "{reserved}");
            assert_eq!(
                manager.group(ip(reserved)),
                super::NetGroup::Local,
                "{reserved}"
            );
        }
    }

    #[test]
    fn unmapped_addresses_fall_back_to_ipv4_16_and_ipv6_32() {
        let manager = skeleton_manager();
        assert!(manager.asmap().is_some());

        assert_eq!(manager.group(ip("101.0.0.1")), asn(1));
        assert_eq!(manager.group(ip("101.1.0.1")), asn(1));
        assert_eq!(manager.group(ip("101.2.0.1")), asn(2));
        assert_eq!(manager.group(ip("250.1.1.1")), super::NetGroup::Local);
        assert_eq!(manager.mapped_asn(ip("250.1.1.1")), None);

        assert_eq!(
            manager.group(ip("1.1.1.1")),
            super::NetGroup::Ipv4Prefix16([1, 1])
        );
        assert_eq!(
            manager.group(ip("::ffff:1.1.1.1")),
            super::NetGroup::Ipv4Prefix16([1, 1])
        );
        assert_eq!(
            manager.group(ip("64:ff9b::1.1.1.1")),
            super::NetGroup::Ipv4Prefix16([1, 1])
        );
        assert_eq!(
            manager.group(ip("2002:0101:0101::1")),
            super::NetGroup::Ipv4Prefix16([1, 1])
        );
        assert_eq!(
            manager.group(ip("2001:0:4136:e378:8000:63bf:fefe:fefe")),
            super::NetGroup::Ipv4Prefix16([1, 1])
        );
        assert_eq!(
            manager.group(ip("2606:4700:4700::1111")),
            super::NetGroup::Ipv6Prefix32([0x26, 0x06, 0x47, 0x00])
        );
        assert_eq!(manager.group(ip("::1")), super::NetGroup::Local);
        assert_eq!(manager.group(ip("127.0.0.1")), super::NetGroup::Local);
    }

    #[test]
    fn disabled_asmap_always_groups_by_ipv4_16_ipv6_32_or_local() {
        let manager = super::NetGroupManager::disabled();
        assert_eq!(manager.asmap(), None);
        assert_eq!(manager, super::NetGroupManager::new(None));

        for (text, expected) in [
            ("1.1.1.1", super::NetGroup::Ipv4Prefix16([1, 1])),
            ("1.1.254.254", super::NetGroup::Ipv4Prefix16([1, 1])),
            ("104.16.0.1", super::NetGroup::Ipv4Prefix16([104, 16])),
            ("::ffff:1.1.1.1", super::NetGroup::Ipv4Prefix16([1, 1])),
            ("64:ff9b::1.1.1.1", super::NetGroup::Ipv4Prefix16([1, 1])),
            ("2002:0101:0101::1", super::NetGroup::Ipv4Prefix16([1, 1])),
            (
                "2001:0:4136:e378:8000:63bf:fefe:fefe",
                super::NetGroup::Ipv4Prefix16([1, 1]),
            ),
            (
                "2606:4700:4700::1111",
                super::NetGroup::Ipv6Prefix32([0x26, 0x06, 0x47, 0x00]),
            ),
            (
                "2606:4700:ffff::1",
                super::NetGroup::Ipv6Prefix32([0x26, 0x06, 0x47, 0x00]),
            ),
            (
                "2606:4701::1",
                super::NetGroup::Ipv6Prefix32([0x26, 0x06, 0x47, 0x01]),
            ),
            ("127.0.0.1", super::NetGroup::Local),
            ("::ffff:127.0.0.1", super::NetGroup::Local),
            ("::1", super::NetGroup::Local),
            ("10.0.0.1", super::NetGroup::Local),
            ("fc00::1", super::NetGroup::Local),
            ("2001:0:a00:1::fefe:fefe", super::NetGroup::Local),
        ] {
            assert_eq!(manager.mapped_asn(ip(text)), None, "{text}");
            assert_eq!(manager.group(ip(text)), expected, "{text}");
            assert_eq!(expected.asn(), None, "{text}");
        }

        assert_ne!(
            manager.group(ip("1.1.1.1")),
            manager.group(ip("2606:4700:4700::1111"))
        );
        assert_ne!(
            manager.group(ip("1.1.1.1")),
            manager.group(ip("104.16.0.1"))
        );
    }

    #[test]
    fn net_group_encoding_and_asn_accessor_distinguish_every_variant() {
        let g_asn = asn(0x0102_0304);
        let g_v4 = super::NetGroup::Ipv4Prefix16([0x04, 0x03]);
        let g_v6 = super::NetGroup::Ipv6Prefix32([0x04, 0x03, 0x02, 0x01]);
        let g_local = super::NetGroup::Local;

        assert_eq!(g_asn.to_bytes(), [1, 0x04, 0x03, 0x02, 0x01]);
        assert_eq!(g_v4.to_bytes(), [2, 0x04, 0x03, 0, 0]);
        assert_eq!(g_v6.to_bytes(), [3, 0x04, 0x03, 0x02, 0x01]);
        assert_eq!(g_local.to_bytes(), [4, 0, 0, 0, 0]);

        assert_eq!(
            g_asn.asn().map(std::num::NonZeroU32::get),
            Some(0x0102_0304)
        );
        assert_eq!(g_v4.asn(), None);
        assert_eq!(g_v6.asn(), None);
        assert_eq!(g_local.asn(), None);

        let encodings = [
            g_asn.to_bytes(),
            g_v4.to_bytes(),
            g_v6.to_bytes(),
            g_local.to_bytes(),
        ];
        let unique: std::collections::BTreeSet<[u8; super::NET_GROUP_BYTES]> =
            encodings.into_iter().collect();
        assert_eq!(unique.len(), 4);
    }

    #[test]
    fn routable_ip_normalizes_canonical_and_transition_addresses_and_rejects_reserved() {
        let one = std::net::Ipv4Addr::new(1, 1, 1, 1);
        for text in [
            "1.1.1.1",
            "::ffff:1.1.1.1",
            "64:ff9b::1.1.1.1",
            "2002:0101:0101::1",
            "2001:0:4136:e378:8000:63bf:fefe:fefe",
        ] {
            assert_eq!(
                crate::net::RoutableIp::from_ip(ip(text)),
                Some(crate::net::RoutableIp::V4(one)),
                "{text}"
            );
        }
        let native_v6: std::net::Ipv6Addr = "2606:4700:4700::1111".parse().unwrap();
        assert_eq!(
            crate::net::RoutableIp::from_ip(std::net::IpAddr::V6(native_v6)),
            Some(crate::net::RoutableIp::V6(native_v6))
        );
        for reserved in [
            "::1",
            "10.0.0.1",
            "::ffff:127.0.0.1",
            "64:ff9b::10.0.0.1",
            "2002:7f00:1::1",
            "2001:0:a00:1::fefe:fefe",
            "2001:0:4136:e378:8000:63bf:f5ff:fffe",
        ] {
            assert_eq!(
                crate::net::RoutableIp::from_ip(ip(reserved)),
                None,
                "{reserved}"
            );
        }
    }

    #[test]
    fn tor_v3_netgroup_uses_top_four_bits_and_unique_tag() {
        let mgr = super::NetGroupManager::disabled();
        let mut seen = std::collections::BTreeSet::new();
        for nibble in 0_u8..16 {
            let mut pubkey = [0x11_u8; crate::net::TORV3_PUBKEY_LEN];
            pubkey[0] = (nibble << 4) | 0x05;
            let group = mgr.group_net(crate::net::NetAddr::TorV3(pubkey));
            assert_eq!(group, super::NetGroup::TorV3(nibble));
            assert_eq!(group.asn(), None);
            assert_eq!(group.to_bytes(), [super::GROUP_TAG_TORV3, nibble, 0, 0, 0]);
            assert_ne!(group.to_bytes(), super::NetGroup::Local.to_bytes());
            assert_ne!(
                group.to_bytes(),
                super::NetGroup::Ipv4Prefix16([nibble, 0]).to_bytes()
            );
            assert!(seen.insert(group));
        }
        assert_eq!(seen.len(), 16);
    }
}
