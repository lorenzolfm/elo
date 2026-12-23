use bitcoin_hashes::{Hash, HashEngine};

pub const RPC_AUTH_MAX: usize = 16;

pub const RPC_AUTH_FORMAT: &str =
    "<user>:<salt>$<hash>, with the HMAC-SHA256 hash as 64 hex digits";

const HASH_BYTES: usize = 32;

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

    pub(super) fn accept(&self, given: &[u8]) -> bool {
        let mut accepted = self
            .cookie
            .as_ref()
            .is_some_and(|cookie| super::constant_time_eq(given, cookie.credentials.as_bytes()));
        if let Some(colon) = given.iter().position(|&byte| byte == b':') {
            let (user, password) = (&given[..colon], &given[colon + 1..]);
            for entry in &self.users {
                accepted |= entry.accepts(user, password);
            }
        }
        accepted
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
        server.authorized(Some(&format!("Basic {encoded}")))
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
        assert!(!server.authorized(None));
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
}
