use bitcoin_hashes::{Hash, HashEngine};

pub const RPC_AUTH_MAX: usize = 16;

pub const RPC_AUTH_FORMAT: &str =
    "<user>:<salt>$<hash>, with the HMAC-SHA256 hash as 64 hex digits";

pub const RPC_ALLOWIP_MAX: usize = 64;

pub const RPC_ALLOWIP_FORMAT: &str = "<ip>[/<prefix|netmask>]";

pub const RPC_WHITELIST_MAX: usize = 64;

pub const RPC_WHITELIST_FORMAT: &str = "<user>:<method>[,<method>...]";

const HASH_BYTES: usize = 32;

const _: () = assert!(RPC_ALLOWIP_MAX > 0);
const _: () = assert!(RPC_WHITELIST_MAX > 0);
const _: () = assert!(super::RpcMethod::ALL.len() <= u128::BITS as usize);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RpcAllowIp(crate::ban::Subnet);

impl RpcAllowIp {
    pub fn parse(text: &str) -> Option<RpcAllowIp> {
        crate::ban::Subnet::parse_ip_or_cidr(text).map(RpcAllowIp)
    }

    pub fn contains(self, ip: std::net::IpAddr) -> bool {
        self.0.contains_ip(ip)
    }

    pub fn is_loopback(self) -> bool {
        self.0.is_loopback()
    }
}

impl std::fmt::Display for RpcAllowIp {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.0.fmt(f)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RpcAllowScope {
    Loopback,
    Remote,
}

impl RpcAllowScope {
    pub const fn name(self) -> &'static str {
        match self {
            RpcAllowScope::Loopback => "loopback",
            RpcAllowScope::Remote => "remote",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RpcAllowList {
    entries: Vec<RpcAllowIp>,
}

impl RpcAllowList {
    pub fn loopback() -> RpcAllowList {
        RpcAllowList {
            entries: vec![
                RpcAllowIp(crate::ban::Subnet::loopback_v4()),
                RpcAllowIp(crate::ban::Subnet::loopback_v6()),
            ],
        }
    }

    pub fn new(entries: Vec<RpcAllowIp>) -> RpcAllowList {
        assert!(!entries.is_empty());
        assert!(entries.len() <= RPC_ALLOWIP_MAX);
        RpcAllowList { entries }
    }

    pub fn allows(&self, ip: std::net::IpAddr) -> bool {
        self.entries.iter().any(|subnet| subnet.contains(ip))
    }

    pub fn scope(&self) -> RpcAllowScope {
        assert!(!self.entries.is_empty());
        assert!(self.entries.len() <= RPC_ALLOWIP_MAX);
        if self.entries.iter().all(|subnet| subnet.is_loopback()) {
            RpcAllowScope::Loopback
        } else {
            RpcAllowScope::Remote
        }
    }

    pub fn entry_count(&self) -> std::num::NonZeroUsize {
        assert!(self.entries.len() <= RPC_ALLOWIP_MAX);
        std::num::NonZeroUsize::new(self.entries.len()).expect("RpcAllowList is never empty")
    }
}

impl Default for RpcAllowList {
    fn default() -> RpcAllowList {
        RpcAllowList::loopback()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct MethodSet(u128);

impl MethodSet {
    const EMPTY: MethodSet = MethodSet(0);

    fn bit(method: super::RpcMethod) -> u128 {
        let index = super::RpcMethod::ALL
            .iter()
            .position(|known| *known == method)
            .expect("RpcMethod::ALL has each method");
        1_u128 << index
    }

    fn insert(&mut self, method: super::RpcMethod) {
        self.0 |= MethodSet::bit(method);
    }

    fn contains(self, method: super::RpcMethod) -> bool {
        self.0 & MethodSet::bit(method) != 0
    }

    fn union(self, other: MethodSet) -> MethodSet {
        MethodSet(self.0 | other.0)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RpcWhitelistParseError {
    Format,
    UnknownMethod(String),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RpcWhitelistEntry {
    user: String,
    methods: MethodSet,
}

impl RpcWhitelistEntry {
    pub fn parse(text: &str) -> Result<RpcWhitelistEntry, RpcWhitelistParseError> {
        let Some((user, methods_text)) = text.split_once(':') else {
            return Err(RpcWhitelistParseError::Format);
        };
        if user.is_empty() {
            return Err(RpcWhitelistParseError::Format);
        }
        let mut methods = MethodSet::EMPTY;
        if !methods_text.is_empty() {
            for name in methods_text.split(',') {
                if name.is_empty() {
                    return Err(RpcWhitelistParseError::Format);
                }
                let Some(method) = super::RpcMethod::parse(name) else {
                    return Err(RpcWhitelistParseError::UnknownMethod(name.to_owned()));
                };
                methods.insert(method);
            }
        }
        Ok(RpcWhitelistEntry {
            user: user.to_owned(),
            methods,
        })
    }

    pub fn user(&self) -> &str {
        &self.user
    }

    #[cfg(any(test, fuzzing))]
    #[cfg_attr(false, mutants::skip)]
    pub(crate) fn to_text(&self) -> String {
        let names: Vec<&str> = super::RpcMethod::ALL
            .iter()
            .filter(|method| self.methods.contains(**method))
            .map(|method| method.help().name)
            .collect();
        format!("{}:{}", self.user, names.join(","))
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum WhitelistDecision {
    Allowed,
    MethodDenied,
    DefaultDenied,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RpcWhitelist {
    rules: std::collections::BTreeMap<String, MethodSet>,
    default_allow: bool,
}

impl RpcWhitelist {
    pub fn new(entries: &[RpcWhitelistEntry], default_allow: bool) -> RpcWhitelist {
        assert!(entries.len() <= RPC_WHITELIST_MAX);
        let mut rules = std::collections::BTreeMap::new();
        for entry in entries {
            rules
                .entry(entry.user.clone())
                .and_modify(|existing: &mut MethodSet| *existing = existing.union(entry.methods))
                .or_insert(entry.methods);
        }
        assert!(rules.len() <= RPC_WHITELIST_MAX);
        RpcWhitelist {
            rules,
            default_allow,
        }
    }

    pub(super) fn allows(&self, user: &str, method: &str) -> WhitelistDecision {
        assert!(!user.is_empty());
        assert!(self.rules.len() <= RPC_WHITELIST_MAX);
        match self.rules.get(user) {
            Some(allowed) => {
                if super::RpcMethod::parse(method).is_some_and(|method| allowed.contains(method)) {
                    WhitelistDecision::Allowed
                } else {
                    WhitelistDecision::MethodDenied
                }
            }
            None => {
                if self.default_allow {
                    WhitelistDecision::Allowed
                } else {
                    WhitelistDecision::DefaultDenied
                }
            }
        }
    }

    pub fn rule_count(&self) -> usize {
        assert!(self.rules.len() <= RPC_WHITELIST_MAX);
        self.rules.len()
    }

    pub fn default_allow(&self) -> bool {
        self.default_allow
    }
}

impl Default for RpcWhitelist {
    fn default() -> RpcWhitelist {
        RpcWhitelist {
            rules: std::collections::BTreeMap::new(),
            default_allow: true,
        }
    }
}

#[derive(Clone, PartialEq, Eq)]
pub struct RpcAuth {
    user: String,
    salt: String,
    hash: [u8; HASH_BYTES],
}

impl std::fmt::Debug for RpcAuth {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RpcAuth")
            .field("user", &self.user)
            .finish_non_exhaustive()
    }
}

impl RpcAuth {
    pub fn parse(text: &str) -> Option<RpcAuth> {
        let (user, salted_hash) = text.split_once(':')?;
        let (salt, hash) = salted_hash.split_once('$')?;
        if user.is_empty() || salt.is_empty() || salt.contains(':') {
            return None;
        }
        let hash = super::hex_bytes(hash)?.try_into().ok()?;
        Some(RpcAuth {
            user: user.to_owned(),
            salt: salt.to_owned(),
            hash,
        })
    }

    fn accepts(&self, user: &[u8], password: &[u8]) -> bool {
        let mut engine =
            bitcoin_hashes::hmac::HmacEngine::<bitcoin_hashes::sha256::HashEngine>::new(
                self.salt.as_bytes(),
            );
        engine.input(password);
        let hash = engine.finalize().to_byte_array();
        let user_matches = super::constant_time_eq(user, self.user.as_bytes());
        let hash_matches = super::constant_time_eq(&hash, &self.hash);
        user_matches & hash_matches
    }

    #[cfg(any(test, fuzzing))]
    #[cfg_attr(false, mutants::skip)]
    pub(crate) fn to_text(&self) -> String {
        format!(
            "{}:{}${}",
            self.user,
            self.salt,
            crate::json::hex_lower(&self.hash)
        )
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuthConfig {
    cookie: Option<std::path::PathBuf>,
    users: Vec<RpcAuth>,
}

impl AuthConfig {
    pub fn new(cookie: Option<std::path::PathBuf>, users: Vec<RpcAuth>) -> Option<AuthConfig> {
        assert!(users.len() <= RPC_AUTH_MAX);
        if cookie.is_none() && users.is_empty() {
            return None;
        }
        Some(AuthConfig { cookie, users })
    }

    pub fn cookie(&self) -> Option<&std::path::Path> {
        self.cookie.as_deref()
    }

    pub fn has_user(&self, user: &str) -> bool {
        if self.cookie.is_some() && user == super::COOKIE_USER {
            return true;
        }
        self.users.iter().any(|entry| entry.user == user)
    }
}

impl From<std::path::PathBuf> for AuthConfig {
    fn from(cookie: std::path::PathBuf) -> AuthConfig {
        AuthConfig {
            cookie: Some(cookie),
            users: Vec::new(),
        }
    }
}

pub(super) struct Credentials {
    pub(super) cookie: Option<super::CookieFile>,
    pub(super) users: Vec<RpcAuth>,
}

impl Credentials {
    pub(super) fn create(config: AuthConfig) -> Result<Credentials, std::io::Error> {
        let AuthConfig { cookie, users } = config;
        assert!(cookie.is_some() || !users.is_empty());
        let cookie = cookie.map(super::CookieFile::create).transpose()?;
        Ok(Credentials { cookie, users })
    }

    pub(super) fn accept(&self, given: &[u8]) -> Option<&str> {
        let cookie_matches = self
            .cookie
            .as_ref()
            .is_some_and(|cookie| super::constant_time_eq(given, cookie.credentials.as_bytes()));
        let mut matched = cookie_matches.then_some(super::COOKIE_USER);
        if let Some(colon) = given.iter().position(|&byte| byte == b':') {
            let (user, password) = (&given[..colon], &given[colon + 1..]);
            for entry in &self.users {
                let accepted = entry.accepts(user, password);
                if accepted && matched.is_none() {
                    matched = Some(entry.user.as_str());
                }
            }
        }
        matched
    }
}

#[cfg(test)]
mod tests {
    const HASH: &str = "6dcbfd927b54a01434d4c56e91fd0ea6e9a9f3122d6cbab322f9858bddd5210e";

    const ALICE: &str = "alice:f7efda5c189b999524f151318c0c86d5$6dcbfd927b54a01434d4c56e91fd0ea6e9a9f3122d6cbab322f9858bddd5210e";

    const ALICE_NEW: &str =
        "alice:salt$3defb5ad59c842bd788079f7da515b511801bc72c236da9b01be2db7a62d8b62";

    const BOB: &str = "bob:ff$d0df5a96a55ca1acaf8b9d928c7ee4e3764a092002edd678b7f7f4746ca30969";

    fn users(entries: &[&str]) -> Vec<super::RpcAuth> {
        entries
            .iter()
            .map(|entry| super::RpcAuth::parse(entry).unwrap())
            .collect()
    }

    fn accepts(server: &crate::rpc::Server, credentials: &str) -> bool {
        let encoded = crate::rpc::tests::encode_base64(credentials.as_bytes());
        server
            .authorized(Some(&format!("Basic {encoded}")))
            .is_some()
    }

    #[test]
    fn an_entry_has_a_user_a_salt_and_a_hash_of_32_bytes() {
        for text in [ALICE, ALICE_NEW, BOB] {
            assert_eq!(super::RpcAuth::parse(text).unwrap().to_text(), text);
        }
        let upper = format!("al$ice é:s-1${}", HASH.to_uppercase());
        assert_eq!(
            super::RpcAuth::parse(&upper).unwrap().to_text(),
            format!("al$ice é:s-1${HASH}")
        );
        for text in [
            String::new(),
            String::from("alice"),
            String::from("alice:password"),
            format!("alice${HASH}"),
            format!(":salt${HASH}"),
            format!("alice:${HASH}"),
            format!("ali:ce:salt${HASH}"),
            format!("alice:sa$lt${HASH}"),
            String::from("alice:salt$"),
            format!("alice:salt${}", &HASH[1..]),
            format!("alice:salt${}", &HASH[2..]),
            format!("alice:salt${HASH}00"),
            format!("alice:salt$g{}", &HASH[1..]),
            format!("alice:salt${HASH} "),
        ] {
            assert_eq!(super::RpcAuth::parse(&text), None, "{text}");
        }
    }

    #[test]
    fn the_debug_text_of_an_entry_has_no_salt_and_no_hash() {
        assert_eq!(
            format!("{:?}", super::RpcAuth::parse(ALICE).unwrap()),
            "RpcAuth { user: \"alice\", .. }"
        );
    }

    #[test]
    fn a_configuration_accepts_at_least_one_credential() {
        let path = std::path::PathBuf::from("/tmp/elo/.cookie");
        assert_eq!(super::AuthConfig::new(None, Vec::new()), None);
        let cookie = super::AuthConfig::new(Some(path.clone()), Vec::new()).unwrap();
        assert_eq!(cookie.cookie(), Some(path.as_path()));
        assert_eq!(cookie, path.into());
        let user = super::AuthConfig::new(None, users(&[ALICE])).unwrap();
        assert_eq!(user.cookie(), None);
    }

    #[test]
    fn a_configuration_has_the_cookie_user_only_with_a_cookie() {
        let path = std::path::PathBuf::from("/tmp/elo/.cookie");
        let cookie = super::AuthConfig::from(path.clone());
        assert!(cookie.has_user("__cookie__"));
        assert!(!cookie.has_user("alice"));
        let alice = super::AuthConfig::new(None, users(&[ALICE])).unwrap();
        assert!(alice.has_user("alice"));
        assert!(!alice.has_user("__cookie__"));
        assert!(!alice.has_user("bob"));
        let both = super::AuthConfig::new(Some(path), users(&[ALICE, BOB])).unwrap();
        for user in ["__cookie__", "alice", "bob"] {
            assert!(both.has_user(user), "{user}");
        }
        for user in ["", "Alice", "alice ", "carol"] {
            assert!(!both.has_user(user), "{user}");
        }
    }

    #[test]
    fn a_server_without_a_cookie_accepts_each_user_with_the_password() {
        let regtest = crate::chainparams::Network::Regtest;
        let chain = crate::chain_owner::test_support::TestChain::new(regtest);
        let config = super::AuthConfig::new(None, users(&[ALICE, BOB, ALICE_NEW, BOB])).unwrap();
        let server = crate::rpc::tests::start_server(&chain, config).unwrap();
        for credentials in ["alice:correct:horse", "alice:battery staple", "bob:"] {
            assert!(accepts(&server, credentials), "{credentials}");
        }
        for credentials in [
            "",
            "alice",
            "bob",
            ":",
            "alice:",
            "alice:correct",
            "alice:correct:horse ",
            "Alice:correct:horse",
            "alic:correct:horse",
            "bob:correct:horse",
            "bob:battery staple",
            "carol:correct:horse",
            "__cookie__:",
            ALICE,
        ] {
            assert!(!accepts(&server, credentials), "{credentials}");
        }
        assert!(server.authorized(None).is_none());
    }

    #[test]
    fn a_server_accepts_the_cookie_and_the_users_together() {
        let regtest = crate::chainparams::Network::Regtest;
        let chain = crate::chain_owner::test_support::TestChain::new(regtest);
        let path = crate::rpc::tests::temp_cookie("with-users");
        let config = super::AuthConfig::new(Some(path.clone()), users(&[ALICE])).unwrap();
        let server = crate::rpc::tests::start_server(&chain, config).unwrap();
        let cookie = std::fs::read_to_string(&path).unwrap();
        assert!(accepts(&server, &cookie));
        assert!(accepts(&server, "alice:correct:horse"));
        assert!(!accepts(&server, "alice:battery staple"));
        assert!(!accepts(&server, &cookie[..cookie.len() - 1]));
        drop(server);
        assert!(!path.exists());
    }

    #[test]
    fn allowip_parses_ipv4_ipv6_cidr_netmask_and_mapped_addresses() {
        let loopback = super::RpcAllowList::loopback();
        assert_eq!(loopback, super::RpcAllowList::default());
        for ip in [
            "127.0.0.1",
            "127.0.0.2",
            "127.255.255.254",
            "::1",
            "::ffff:127.0.0.1",
            "::ffff:127.1.2.3",
        ] {
            assert!(loopback.allows(ip.parse().unwrap()), "{ip}");
        }
        for ip in ["10.0.0.1", "192.168.1.1", "2001:db8::1", "::ffff:10.0.0.1"] {
            assert!(!loopback.allows(ip.parse().unwrap()), "{ip}");
        }

        let lan = super::RpcAllowList::new(vec![
            super::RpcAllowIp::parse("10.0.0.0/24").unwrap(),
            super::RpcAllowIp::parse("192.168.10.0/255.255.255.0").unwrap(),
            super::RpcAllowIp::parse("2001:db8::/32").unwrap(),
            super::RpcAllowIp::parse("::ffff:172.16.0.5").unwrap(),
        ]);
        for ip in [
            "10.0.0.1",
            "10.0.0.255",
            "::ffff:10.0.0.42",
            "192.168.10.9",
            "2001:db8::1234",
            "172.16.0.5",
            "::ffff:172.16.0.5",
        ] {
            assert!(lan.allows(ip.parse().unwrap()), "{ip}");
        }
        for ip in [
            "127.0.0.1",
            "::1",
            "10.0.1.1",
            "192.168.11.1",
            "2001:db9::1",
            "172.16.0.6",
        ] {
            assert!(!lan.allows(ip.parse().unwrap()), "{ip}");
        }

        let onion = crate::net::encode_tor_v3_host(&[0x11; crate::net::TORV3_PUBKEY_LEN]);
        for invalid in [
            "",
            "not-an-ip",
            "10.0.0.0/33",
            "::1/129",
            "10.0.0.0/255.0.255.0",
            "10.0.0.0/",
            "/24",
            "10.0.0.1:8332",
            &onion,
        ] {
            assert_eq!(super::RpcAllowIp::parse(invalid), None, "{invalid}");
        }
    }

    #[test]
    fn allow_list_and_whitelist_report_loopback_reachability_and_counts() {
        let default_allow_list = super::RpcAllowList::loopback();
        assert_eq!(default_allow_list.scope(), super::RpcAllowScope::Loopback);
        assert_eq!(default_allow_list.scope().name(), "loopback");
        assert_eq!(default_allow_list.entry_count().get(), 2);

        let loopback_subsets = super::RpcAllowList::new(vec![
            super::RpcAllowIp::parse("127.0.0.1/32").unwrap(),
            super::RpcAllowIp::parse("127.0.0.0/16").unwrap(),
            super::RpcAllowIp::parse("::ffff:127.0.0.1").unwrap(),
            super::RpcAllowIp::parse("::1/128").unwrap(),
        ]);
        assert_eq!(loopback_subsets.scope(), super::RpcAllowScope::Loopback);
        assert_eq!(loopback_subsets.entry_count().get(), 4);

        for remote in ["126.0.0.0/7", "0.0.0.0/0", "::/127", "10.0.0.0/24"] {
            let entry = super::RpcAllowIp::parse(remote).unwrap();
            assert!(!entry.is_loopback(), "{remote}");
            let mixed = super::RpcAllowList::new(vec![
                super::RpcAllowIp::parse("127.0.0.1").unwrap(),
                entry,
            ]);
            assert_eq!(mixed.scope(), super::RpcAllowScope::Remote, "{remote}");
            assert_eq!(mixed.scope().name(), "remote", "{remote}");
            assert_eq!(mixed.entry_count().get(), 2, "{remote}");
        }

        let default_whitelist = super::RpcWhitelist::default();
        assert_eq!(default_whitelist.rule_count(), 0);
        assert!(default_whitelist.default_allow());

        let alice_1 = super::RpcWhitelistEntry::parse("alice:getblockcount").unwrap();
        let alice_2 = super::RpcWhitelistEntry::parse("alice:getbestblockhash").unwrap();
        let bob = super::RpcWhitelistEntry::parse("bob:").unwrap();
        let whitelist = super::RpcWhitelist::new(&[alice_1, alice_2, bob], false);
        assert_eq!(whitelist.rule_count(), 2);
        assert!(!whitelist.default_allow());
    }

    #[test]
    fn whitelist_parsing_unions_entries_and_rejects_unknown_methods() {
        let e1 = super::RpcWhitelistEntry::parse("alice:getblockcount").unwrap();
        let e2 =
            super::RpcWhitelistEntry::parse("alice:getblockchaininfo,waitfornewblock").unwrap();
        let empty = super::RpcWhitelistEntry::parse("locked:").unwrap();
        let cookie = super::RpcWhitelistEntry::parse("__cookie__:getblockcount").unwrap();
        assert_eq!(
            super::RpcWhitelistEntry::parse(&e2.to_text()),
            Ok(e2.clone())
        );
        assert_eq!(
            super::RpcWhitelistEntry::parse(&empty.to_text()),
            Ok(empty.clone())
        );

        let whitelist = super::RpcWhitelist::new(&[e1, e2, empty, cookie], true);
        assert_eq!(
            whitelist.allows("alice", "getblockcount"),
            super::WhitelistDecision::Allowed
        );
        assert_eq!(
            whitelist.allows("alice", "getblockchaininfo"),
            super::WhitelistDecision::Allowed
        );
        assert_eq!(
            whitelist.allows("alice", "waitfornewblock"),
            super::WhitelistDecision::Allowed
        );
        assert_eq!(
            whitelist.allows("alice", "stop"),
            super::WhitelistDecision::MethodDenied
        );
        assert_eq!(
            whitelist.allows("alice", "nonexistent"),
            super::WhitelistDecision::MethodDenied
        );
        assert_eq!(
            whitelist.allows("locked", "getblockcount"),
            super::WhitelistDecision::MethodDenied
        );
        assert_eq!(
            whitelist.allows("__cookie__", "getblockcount"),
            super::WhitelistDecision::Allowed
        );
        assert_eq!(
            whitelist.allows("__cookie__", "stop"),
            super::WhitelistDecision::MethodDenied
        );
        assert_eq!(
            whitelist.allows("bob", "stop"),
            super::WhitelistDecision::Allowed
        );
        assert_eq!(
            whitelist.allows("bob", "nonexistent"),
            super::WhitelistDecision::Allowed
        );

        let deny_default = super::RpcWhitelist::new(&[], false);
        assert_eq!(
            deny_default.allows("bob", "getblockcount"),
            super::WhitelistDecision::DefaultDenied
        );
        assert_eq!(
            deny_default.allows("__cookie__", "getblockcount"),
            super::WhitelistDecision::DefaultDenied
        );

        for bad_format in [
            "",
            "alice",
            ":getblockcount",
            "alice:,getblockcount",
            "alice:getblockcount,",
            "alice:getblockcount,,stop",
        ] {
            assert_eq!(
                super::RpcWhitelistEntry::parse(bad_format),
                Err(super::RpcWhitelistParseError::Format),
                "{bad_format}"
            );
        }
        assert_eq!(
            super::RpcWhitelistEntry::parse("alice:getblockcount,notamethod"),
            Err(super::RpcWhitelistParseError::UnknownMethod(String::from(
                "notamethod"
            )))
        );
    }

    #[test]
    fn a_rule_allows_only_the_method_that_it_names() {
        for method in crate::rpc::RpcMethod::ALL {
            let name = method.help().name;
            let text = format!("alice:{name}");
            let entry = super::RpcWhitelistEntry::parse(&text).unwrap();
            assert_eq!(entry.user(), "alice");
            assert_eq!(entry.to_text(), text);
            let whitelist = super::RpcWhitelist::new(&[entry], true);
            for other in crate::rpc::RpcMethod::ALL {
                let expected = if other == method {
                    super::WhitelistDecision::Allowed
                } else {
                    super::WhitelistDecision::MethodDenied
                };
                assert_eq!(
                    whitelist.allows("alice", other.help().name),
                    expected,
                    "{name}"
                );
            }
        }
    }

    #[test]
    fn credentials_return_the_matched_caller_identity() {
        let regtest = crate::chainparams::Network::Regtest;
        let chain = crate::chain_owner::test_support::TestChain::new(regtest);
        let path = crate::rpc::tests::temp_cookie("identity");
        let config =
            super::AuthConfig::new(Some(path.clone()), users(&[ALICE, ALICE_NEW, BOB])).unwrap();
        let server = crate::rpc::tests::start_server(&chain, config).unwrap();
        let cookie = std::fs::read_to_string(&path).unwrap();
        let auth_header = |creds: &str| {
            format!(
                "Basic {}",
                crate::rpc::tests::encode_base64(creds.as_bytes())
            )
        };
        assert_eq!(
            server.authorized(Some(&auth_header(&cookie))),
            Some("__cookie__")
        );
        assert_eq!(
            server.authorized(Some(&auth_header("alice:correct:horse"))),
            Some("alice")
        );
        assert_eq!(
            server.authorized(Some(&auth_header("alice:battery staple"))),
            Some("alice")
        );
        assert_eq!(server.authorized(Some(&auth_header("bob:"))), Some("bob"));
        assert_eq!(server.authorized(Some(&auth_header("bob:wrong"))), None);
        drop(server);
    }

    #[test]
    fn rpc_whitelist_enforces_single_wait_utxo_and_batch_requests() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_io()
            .enable_time()
            .build()
            .unwrap();
        let regtest = crate::chainparams::Network::Regtest;
        let chain = crate::chain_owner::test_support::TestChain::new(regtest);
        let config = super::AuthConfig::new(None, users(&[ALICE, BOB])).unwrap();
        let whitelist = super::RpcWhitelist::new(
            &[super::RpcWhitelistEntry::parse("alice:getblockcount,getblockchaininfo").unwrap()],
            false,
        );
        let server = crate::rpc::tests::start_server(&chain, config)
            .unwrap()
            .with_whitelist(whitelist);
        let alice = format!(
            "Basic {}",
            crate::rpc::tests::encode_base64(b"alice:correct:horse")
        );
        let bob = format!("Basic {}", crate::rpc::tests::encode_base64(b"bob:"));

        let call = |auth: &str, body: &str| {
            let request = crate::http::Request {
                method: "POST",
                target: "/",
                authorization: Some(auth),
                body: body.as_bytes(),
            };
            runtime.block_on(async {
                match server.answer(request).await {
                    crate::http::Answer::Reply(response) => response,
                    crate::http::Answer::Wait(_) => panic!("unexpected wait"),
                }
            })
        };

        assert!(matches!(
            call(
                &alice,
                r#"{"jsonrpc":"2.0","id":1,"method":"getblockcount","params":[]}"#
            ),
            crate::http::Response::Ok { .. }
        ));
        assert!(matches!(
            call(
                &alice,
                r#"{"jsonrpc":"2.0","id":2,"method":"getblockchaininfo","params":[]}"#
            ),
            crate::http::Response::Ok { .. }
        ));
        for (forbidden, expected_method) in [
            (
                r#"{"jsonrpc":"2.0","id":3,"method":"stop","params":[]}"#,
                "stop",
            ),
            (
                r#"{"jsonrpc":"2.0","id":4,"method":"setban","params":["10.0.0.1","add"]}"#,
                "setban",
            ),
            (
                r#"{"jsonrpc":"2.0","id":5,"method":"waitfornewblock","params":[1]}"#,
                "waitfornewblock",
            ),
            (
                r#"{"jsonrpc":"2.0","id":6,"method":"gettxoutsetinfo","params":[]}"#,
                "gettxoutsetinfo",
            ),
            (
                r#"{"jsonrpc":"2.0","id":7,"method":"unknownmethod","params":[]}"#,
                "unknownmethod",
            ),
            (
                r#"[{"jsonrpc":"2.0","id":8,"method":"getblockcount","params":[]},{"jsonrpc":"2.0","id":9,"method":"stop","params":[]}]"#,
                "stop",
            ),
            (
                r#"[{"jsonrpc":"2.0","id":10,"method":"stop","params":[]},{"jsonrpc":"2.0","id":11,"method":"getblockcount","params":[]}]"#,
                "stop",
            ),
        ] {
            assert_eq!(
                call(&alice, forbidden),
                crate::http::Response::forbidden(format!(
                    "forbidden: method {expected_method} not allowed\n"
                )),
                "{forbidden}"
            );
        }
        assert!(!server.is_stopping());
        assert!(matches!(
            call(
                &alice,
                r#"[{"jsonrpc":"2.0","id":12,"method":"getblockcount","params":[]},{"jsonrpc":"2.0","id":13,"method":"getblockchaininfo","params":[]}]"#
            ),
            crate::http::Response::Ok { .. }
        ));
        assert_eq!(
            call(
                &bob,
                r#"{"jsonrpc":"2.0","id":14,"method":"getblockcount","params":[]}"#
            ),
            crate::http::Response::forbidden("forbidden: user has no rpc-whitelist rule\n")
        );
    }

    #[test]
    fn tcp_server_enforces_allowip_on_both_rpc_and_rest() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_io()
            .enable_time()
            .build()
            .unwrap();
        let regtest = crate::chainparams::Network::Regtest;
        let chain = crate::chain_owner::test_support::TestChain::new(regtest);
        let config = super::AuthConfig::new(None, users(&[ALICE])).unwrap();
        let lan_only =
            super::RpcAllowList::new(vec![super::RpcAllowIp::parse("10.0.0.0/24").unwrap()]);
        let server = crate::rpc::tests::start_server(&chain, config)
            .unwrap()
            .with_rest(true)
            .with_allow_list(lan_only);
        let alice = crate::rpc::tests::encode_base64(b"alice:correct:horse");

        runtime.block_on(async {
            let listener = crate::rpc::Server::listen("127.0.0.1:0".parse().unwrap()).unwrap();
            let address = listener.local_addr().unwrap();
            let denials = std::cell::RefCell::new(Vec::new());
            let serve = server.serve(
                listener,
                |failure| -> Result<(), crate::rpc::Failure> { Err(failure) },
                |denial| -> Result<(), crate::rpc::Failure> {
                    match denial {
                        crate::rpc::Denial::AllowIp { peer } => {
                            denials.borrow_mut().push((denial.reason(), peer));
                        }
                        other => panic!("unexpected denial: {other:?}"),
                    }
                    Ok(())
                },
            );
            let check = async {
                let rpc_body = r#"{"jsonrpc":"2.0","id":1,"method":"getblockcount","params":[]}"#;
                let rpc_req = format!(
                    "POST / HTTP/1.1\r\nHost: localhost\r\nAuthorization: Basic {alice}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{rpc_body}",
                    rpc_body.len()
                );
                let rest_req =
                    "GET /rest/chaininfo.json HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n";
                for raw in [rpc_req.as_str(), rest_req] {
                    let mut stream = tokio::net::TcpStream::connect(address).await.unwrap();
                    stream.write_all(raw.as_bytes()).await.unwrap();
                    stream.shutdown().await.unwrap();
                    let mut reply = String::new();
                    stream.read_to_string(&mut reply).await.unwrap();
                    assert!(
                        reply.starts_with("HTTP/1.1 403 Forbidden\r\n"),
                        "expected 403 for {raw:?}, got {reply:?}"
                    );
                    assert!(
                        reply.ends_with("\r\n\r\nforbidden: client IP not allowed\n"),
                        "expected allowip reason for {raw:?}, got {reply:?}"
                    );
                }
            };
            let mut serve = std::pin::pin!(serve);
            let mut check = std::pin::pin!(check);
            std::future::poll_fn(|context| {
                assert!(serve.as_mut().poll(context).is_pending());
                check.as_mut().poll(context)
            })
            .await;
            let denials = denials.borrow();
            assert_eq!(denials.len(), 2);
            for (reason, peer) in denials.iter() {
                assert_eq!(*reason, crate::rpc::DenialReason::AllowIp);
                assert!(peer.ip().is_loopback());
            }
        });
    }
}
