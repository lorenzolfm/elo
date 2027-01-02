use std::num::NonZeroUsize;

pub const DEFAULT_FILE_NAME: &str = "elo.toml";

pub const MAX_CONFIG_BYTES: usize = 65_536;

const READ_LIMIT: u64 = MAX_CONFIG_BYTES as u64 + 1;

const _: () = assert!(MAX_CONFIG_BYTES == 64 * 1024);

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AsmapConfig {
    Embedded,
    File(String),
    Disabled,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProxySetting {
    Address(std::net::SocketAddr),
    Disabled,
}

impl ProxySetting {
    pub fn address(self) -> Option<std::net::SocketAddr> {
        match self {
            Self::Address(address) => Some(address),
            Self::Disabled => None,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ElectrumSetting {
    Address(std::net::SocketAddr),
    Disabled,
}

impl ElectrumSetting {
    pub fn address(self) -> Option<std::net::SocketAddr> {
        match self {
            Self::Address(address) => Some(address),
            Self::Disabled => None,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ElectrumPublicHost(String);

impl ElectrumPublicHost {
    pub fn new(text: &str) -> Option<Self> {
        let is_address = text.parse::<crate::net::NetAddr>().is_ok();
        if is_address || crate::net::Name::new(text).is_some() {
            Some(Self(text.to_owned()))
        } else {
            None
        }
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ElectrumPublicHostSetting {
    Host(ElectrumPublicHost),
    Disabled,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ZmqEndpointSetting {
    Addresses(Vec<crate::zmq::EndpointAddress>),
    Disabled,
}

impl ZmqEndpointSetting {
    pub fn addresses(self) -> Vec<crate::zmq::EndpointAddress> {
        match self {
            Self::Addresses(addresses) => addresses,
            Self::Disabled => Vec::new(),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MetricsSetting {
    Address(std::net::SocketAddr),
    Disabled,
}

impl MetricsSetting {
    pub fn address(self) -> Option<std::net::SocketAddr> {
        match self {
            Self::Address(address) => Some(address),
            Self::Disabled => None,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RpcSetting {
    Address(std::net::SocketAddr),
    Disabled,
}

impl RpcSetting {
    pub fn address(self) -> Option<std::net::SocketAddr> {
        match self {
            Self::Address(address) => Some(address),
            Self::Disabled => None,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RpcCookieSetting {
    Path(String),
    Disabled,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RpcCookieOverride {
    Path,
    Disabled,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RpcAuthSetting {
    Users(Vec<crate::rpc::RpcAuth>),
    Disabled,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PeerKind {
    Peer,
    Connect,
}

impl PeerKind {
    fn key(self) -> &'static str {
        match self {
            Self::Peer => "peer",
            Self::Connect => "connect",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PeerConfig {
    kind: PeerKind,
    entries: Vec<Spanned<PeerEndpoint>>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum PeerHost {
    Address(crate::net::NetAddr),
    Name(crate::net::Name),
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct PeerEndpoint {
    host: PeerHost,
    port: Option<std::num::NonZeroU16>,
}

impl PeerEndpoint {
    fn parse(text: &str) -> Option<Self> {
        use crate::net::NetAddr;
        let (host, port) = if let Ok(socket) = text.parse::<std::net::SocketAddr>() {
            (
                PeerHost::Address(socket.ip().into()),
                Some(std::num::NonZeroU16::new(socket.port())?),
            )
        } else if let Some(ip) = text.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
            (
                PeerHost::Address(ip.parse::<std::net::Ipv6Addr>().ok()?.into()),
                None,
            )
        } else if let Ok(ip) = text.parse::<std::net::Ipv4Addr>() {
            (PeerHost::Address(ip.into()), None)
        } else {
            let (host, port) = match text.split_once(':') {
                Some((host, port)) => (host, Some(port.parse().ok()?)),
                None => (text, None),
            };
            let host = match crate::net::decode_tor_v3_host(host) {
                Some(pubkey) => PeerHost::Address(NetAddr::TorV3(pubkey)),
                None => PeerHost::Name(crate::net::Name::new(host)?),
            };
            (host, port)
        };
        if let PeerHost::Address(address) = host {
            if address.is_unspecified() {
                return None;
            }
            assert_eq!(address, address.canonical());
        }
        Some(Self { host, port })
    }

    fn into_target(self, network: crate::chainparams::Network) -> crate::node::PeerTarget {
        let port = self.port.unwrap_or_else(|| network.default_port());
        match self.host {
            PeerHost::Address(address) => {
                let socket = crate::net::NetSocketAddr::new(address, port.get());
                let peer = crate::net::PeerAddress::from_net_socket(socket)
                    .expect("parsed peer has a specified address and nonzero port");
                assert_eq!(peer.net_socket_addr(), socket);
                crate::node::PeerTarget::Address(peer)
            }
            PeerHost::Name(name) => crate::node::PeerTarget::Name { name, port },
        }
    }
}

impl std::fmt::Display for PeerEndpoint {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match &self.host {
            PeerHost::Address(crate::net::NetAddr::V6(ip)) => write!(f, "[{ip}]")?,
            PeerHost::Address(address) => write!(f, "{address}")?,
            PeerHost::Name(name) => write!(f, "{name}")?,
        }
        if let Some(port) = self.port {
            write!(f, ":{port}")?;
        }
        Ok(())
    }
}

pub fn signet_seed_node(text: &str) -> Option<crate::net::SeedNode> {
    let network = crate::chainparams::Network::Signet;
    match PeerEndpoint::parse(text)?.into_target(network) {
        crate::node::PeerTarget::Address(address) => crate::net::SeedNode::from_address(address),
        crate::node::PeerTarget::Name { name, port } => {
            crate::net::SeedNode::from_name(&name, port)
        }
    }
}

pub fn peer_target(
    text: &str,
    network: crate::chainparams::Network,
) -> Option<crate::node::PeerTarget> {
    Some(PeerEndpoint::parse(text)?.into_target(network))
}

impl PeerConfig {
    fn check_duplicates(
        &self,
        network: Option<crate::chainparams::Network>,
    ) -> Result<(), Spanned<ConfigErrorKind>> {
        assert!(self.entries.len() <= crate::peer_manager::MANUAL_PEERS_MAX);
        let default = network.map(crate::chainparams::Network::default_port);
        for (index, entry) in self.entries.iter().enumerate() {
            if self.entries[..index].iter().any(|prior| {
                prior.value.host == entry.value.host
                    && prior.value.port.or(default) == entry.value.port.or(default)
            }) {
                return Err(Spanned::at(
                    ConfigErrorKind::Setting(SettingError::DuplicatePeer {
                        setting: self.kind.key(),
                        value: entry.value.to_string(),
                    }),
                    entry.span(),
                ));
            }
        }
        Ok(())
    }

    pub fn into_mode(
        self,
        network: crate::chainparams::Network,
    ) -> Result<crate::node::PeerMode, Spanned<ConfigErrorKind>> {
        self.check_duplicates(Some(network))?;
        let peers = self
            .entries
            .into_iter()
            .map(|entry| entry.value.into_target(network))
            .collect::<Vec<_>>();
        assert!(peers.len() <= crate::peer_manager::MANUAL_PEERS_MAX);
        Ok(if peers.is_empty() {
            if network == crate::chainparams::Network::Regtest {
                crate::node::PeerMode::Standalone
            } else {
                crate::node::PeerMode::Automatic {
                    manual_peers: Vec::new(),
                }
            }
        } else {
            assert!(!peers.is_empty());
            match self.kind {
                PeerKind::Peer => crate::node::PeerMode::Automatic {
                    manual_peers: peers,
                },
                PeerKind::Connect => crate::node::PeerMode::ConnectOnly { peers },
            }
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SourceSpan {
    source: u8,
    pub line: NonZeroUsize,
}

impl SourceSpan {
    fn new(source: u8, line: usize) -> Self {
        assert!(line <= MAX_CONFIG_BYTES);
        let line = NonZeroUsize::new(line).expect("configuration lines start at one");
        Self { source, line }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Spanned<T> {
    pub value: T,
    pub line: NonZeroUsize,
    source: u8,
}

impl<T> Spanned<T> {
    #[cfg(test)]
    fn new(value: T, line: usize) -> Self {
        Self::at(value, SourceSpan::new(0, line))
    }

    fn at(value: T, span: SourceSpan) -> Self {
        Self {
            value,
            line: span.line,
            source: span.source,
        }
    }

    pub fn span(&self) -> SourceSpan {
        SourceSpan {
            source: self.source,
            line: self.line,
        }
    }
}

pub const EXTERNALIP_MAX: usize = 16;

const _: () = assert!(EXTERNALIP_MAX == 16);

pub const INCLUDECONF_MAX: usize = 16;

const _: () = assert!(INCLUDECONF_MAX == 16);

const INCLUDED_FILES_MAX: usize = 5 * INCLUDECONF_MAX;

const _: () = assert!(INCLUDED_FILES_MAX == 80);
const _: () = assert!(INCLUDED_FILES_MAX < u8::MAX as usize);

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IncludeConfPaths(Vec<String>);

impl IncludeConfPaths {
    pub fn new(paths: Vec<String>) -> Result<Self, ConfigErrorKind> {
        if paths.is_empty() {
            return Err(ConfigErrorKind::InvalidType {
                key: "includeconf",
                expected: "string or non-empty array of strings",
            });
        }
        if paths.len() > INCLUDECONF_MAX {
            return Err(ConfigErrorKind::Setting(SettingError::TooManyIncludeConf));
        }
        if paths.iter().any(String::is_empty) {
            return Err(ConfigErrorKind::Setting(SettingError::EmptyPath(
                "includeconf",
            )));
        }
        assert!(!paths.is_empty());
        assert!(paths.len() <= INCLUDECONF_MAX);
        Ok(Self(paths))
    }

    pub fn as_slice(&self) -> &[String] {
        assert!(!self.0.is_empty());
        assert!(self.0.len() <= INCLUDECONF_MAX);
        &self.0
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ExternalIpAddr {
    addr: crate::net::NetAddr,
    port: Option<std::num::NonZeroU16>,
}

impl ExternalIpAddr {
    pub fn parse(text: &str) -> Option<Self> {
        let (addr, port) = Self::parse_parts(text)?;
        addr.is_routable().then_some(Self { addr, port })
    }

    fn parse_parts(text: &str) -> Option<(crate::net::NetAddr, Option<std::num::NonZeroU16>)> {
        if let Ok(socket) = text.parse::<std::net::SocketAddr>() {
            let port = std::num::NonZeroU16::new(socket.port())?;
            return Some((crate::net::NetAddr::from_ip(socket.ip()), Some(port)));
        }
        if let Some(ip) = text.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
            return Some((ip.parse::<std::net::Ipv6Addr>().ok()?.into(), None));
        }
        if let Ok(ip) = text.parse::<std::net::IpAddr>() {
            return Some((crate::net::NetAddr::from_ip(ip), None));
        }
        let (host, port) = match text.split_once(':') {
            Some((host, port_text)) => (host, Some(port_text.parse().ok()?)),
            None => (text, None),
        };
        let pubkey = crate::net::decode_tor_v3_host(host)?;
        Some((crate::net::NetAddr::TorV3(pubkey), port))
    }

    pub fn resolve(self, default_port: std::num::NonZeroU16) -> crate::net::NetSocketAddr {
        crate::net::NetSocketAddr::new(self.addr, self.port.unwrap_or(default_port).get())
    }
}

impl std::fmt::Display for ExternalIpAddr {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match (self.addr, self.port) {
            (crate::net::NetAddr::V6(ip), Some(port)) => write!(f, "[{ip}]:{port}"),
            (crate::net::NetAddr::V6(ip), None) => write!(f, "[{ip}]"),
            (addr, Some(port)) => write!(f, "{addr}:{port}"),
            (addr, None) => write!(f, "{addr}"),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct P2pBindAddr {
    pub ip: std::net::IpAddr,
    pub port: Option<u16>,
    pub onion: bool,
}

impl P2pBindAddr {
    pub fn parse(text: &str) -> Option<Self> {
        let (addr_part, onion) = match text.split_once('=') {
            Some((addr_part, "onion")) => (addr_part, true),
            Some(_) => return None,
            None => (text, false),
        };
        if let Ok(socket) = addr_part.parse::<std::net::SocketAddr>() {
            return Some(Self {
                ip: socket.ip(),
                port: Some(socket.port()),
                onion,
            });
        }
        if let Some(socket) = localhost_address(addr_part) {
            return Some(Self {
                ip: socket.ip(),
                port: Some(socket.port()),
                onion,
            });
        }
        if addr_part.eq_ignore_ascii_case("localhost") {
            return Some(Self {
                ip: std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
                port: None,
                onion,
            });
        }
        if let Some(ip) = addr_part
            .strip_prefix('[')
            .and_then(|s| s.strip_suffix(']'))
        {
            return Some(Self {
                ip: std::net::IpAddr::V6(ip.parse::<std::net::Ipv6Addr>().ok()?),
                port: None,
                onion,
            });
        }
        if let Ok(ip) = addr_part.parse::<std::net::IpAddr>() {
            return Some(Self {
                ip,
                port: None,
                onion,
            });
        }
        None
    }

    pub fn resolve(self, default_port: std::num::NonZeroU16) -> std::net::SocketAddr {
        std::net::SocketAddr::new(self.ip, self.port.unwrap_or(default_port.get()))
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Section {
    pub includeconf: Option<Spanned<IncludeConfPaths>>,
    pub datadir: Option<Spanned<String>>,
    pub blockfilterindex: Option<Spanned<bool>>,
    pub txindex: Option<Spanned<bool>>,
    pub electrumindex: Option<Spanned<bool>>,
    pub utreexobridge: Option<Spanned<bool>>,
    pub utreexoproofsfrom: Option<Spanned<u32>>,
    pub serve_bspent: Option<Spanned<bool>>,
    pub nursery_bytes: Option<Spanned<NonZeroUsize>>,
    pub prune: Option<Spanned<crate::storage::PruneMode>>,
    pub mempool_bytes: Option<Spanned<NonZeroUsize>>,
    pub metrics: Option<Spanned<MetricsSetting>>,
    pub rpc: Option<Spanned<RpcSetting>>,
    pub rpc_cookie: Option<Spanned<RpcCookieSetting>>,
    pub rpc_auth: Option<Spanned<RpcAuthSetting>>,
    pub rpc_allowip: Option<Spanned<Vec<crate::rpc::RpcAllowIp>>>,
    pub rpc_whitelist: Option<Spanned<Vec<crate::rpc::RpcWhitelistEntry>>>,
    pub rpc_whitelist_default: Option<Spanned<bool>>,
    pub rest: Option<Spanned<bool>>,
    pub electrum: Option<Spanned<ElectrumSetting>>,
    pub electrum_tls: Option<Spanned<ElectrumSetting>>,
    pub electrum_tls_cert: Option<Spanned<String>>,
    pub electrum_tls_key: Option<Spanned<String>>,
    pub electrum_ws: Option<Spanned<ElectrumSetting>>,
    pub electrum_wss: Option<Spanned<ElectrumSetting>>,
    pub electrum_wss_cert: Option<Spanned<String>>,
    pub electrum_wss_key: Option<Spanned<String>>,
    pub electrum_public_host: Option<Spanned<ElectrumPublicHostSetting>>,
    pub electrum_max_connections_per_ip: Option<Spanned<NonZeroUsize>>,
    pub electrum_max_subscriptions_per_ip: Option<Spanned<NonZeroUsize>>,
    pub electrum_limit_exclude: Option<Spanned<Vec<crate::electrum::ElectrumLimitExclude>>>,
    pub zmqpubrawblock: Option<Spanned<ZmqEndpointSetting>>,
    pub zmqpubhashblock: Option<Spanned<ZmqEndpointSetting>>,
    pub zmqpubrawtx: Option<Spanned<ZmqEndpointSetting>>,
    pub zmqpubhashtx: Option<Spanned<ZmqEndpointSetting>>,
    pub zmqpubsequence: Option<Spanned<ZmqEndpointSetting>>,
    pub zmqpubrawblockhwm: Option<Spanned<crate::zmq::HighWaterMark>>,
    pub zmqpubhashblockhwm: Option<Spanned<crate::zmq::HighWaterMark>>,
    pub zmqpubrawtxhwm: Option<Spanned<crate::zmq::HighWaterMark>>,
    pub zmqpubhashtxhwm: Option<Spanned<crate::zmq::HighWaterMark>>,
    pub zmqpubsequencehwm: Option<Spanned<crate::zmq::HighWaterMark>>,
    pub v1: Option<Spanned<bool>>,
    pub blocksonly: Option<Spanned<bool>>,
    pub listen: Option<Spanned<bool>>,
    pub listenonion: Option<Spanned<bool>>,
    pub torcontrol: Option<Spanned<crate::torcontrol::TorControlEndpoint>>,
    pub torpassword: Option<Spanned<crate::torcontrol::TorPassword>>,
    pub externalip: Option<Spanned<Vec<ExternalIpAddr>>>,
    pub bind: Option<Spanned<P2pBindAddr>>,
    pub whitelist: Option<Spanned<Vec<crate::net_permissions::WhitelistEntry>>>,
    pub whitebind: Option<Spanned<Vec<crate::net_permissions::WhitebindEntry>>>,
    pub port: Option<Spanned<std::num::NonZeroU16>>,
    pub maxconnections: Option<Spanned<NonZeroUsize>>,
    pub maxuploadtarget: Option<Spanned<crate::peer_control::UploadTarget>>,
    pub script_threads: Option<Spanned<crate::script_pool::ScriptThreads>>,
    pub asmap: Option<Spanned<AsmapConfig>>,
    pub proxy: Option<Spanned<ProxySetting>>,
    pub onion: Option<Spanned<ProxySetting>>,
    pub onlynet: Option<Spanned<crate::net::AllowedNetworks>>,
    pub peers: Option<Spanned<PeerConfig>>,
    pub signet: Option<Spanned<crate::chainparams::SignetConfig>>,
    pub signet_seed_nodes: Option<Spanned<Vec<crate::net::SeedNode>>>,
}

impl Section {
    pub fn seed_nodes_for(
        &self,
        signet: Option<&crate::chainparams::SignetConfig>,
    ) -> Option<Spanned<Vec<crate::net::SeedNode>>> {
        let own_signet = self.signet.as_ref().map(|entry| &entry.value);
        if crate::chainparams::SignetConfig::same_challenge(signet, own_signet) {
            self.signet_seed_nodes.clone()
        } else {
            None
        }
    }

    fn check_signet_keys(
        &self,
        network: crate::chainparams::Network,
    ) -> Result<(), Spanned<ConfigErrorKind>> {
        if network == crate::chainparams::Network::Signet {
            return Ok(());
        }
        let challenge = self
            .signet
            .as_ref()
            .map(|entry| (entry.line, entry.source, "signetchallenge"));
        let seed_nodes = self
            .signet_seed_nodes
            .as_ref()
            .map(|entry| (entry.line, entry.source, "signetseednode"));
        match challenge.into_iter().chain(seed_nodes).min() {
            None => Ok(()),
            Some((line, source, key)) => Err(Spanned::at(
                ConfigErrorKind::Setting(SettingError::SignetOnly(key)),
                SourceSpan { source, line },
            )),
        }
    }

    fn merge_defaults(&mut self, defaults: Self, fallback_global: Option<&Self>) {
        let Self {
            includeconf,
            datadir,
            blockfilterindex,
            txindex,
            electrumindex,
            utreexobridge,
            utreexoproofsfrom,
            serve_bspent,
            nursery_bytes,
            prune,
            mempool_bytes,
            metrics,
            rpc,
            rpc_cookie,
            rpc_auth,
            rpc_allowip,
            rpc_whitelist,
            rpc_whitelist_default,
            rest,
            electrum,
            electrum_tls,
            electrum_tls_cert,
            electrum_tls_key,
            electrum_ws,
            electrum_wss,
            electrum_wss_cert,
            electrum_wss_key,
            electrum_public_host,
            electrum_max_connections_per_ip,
            electrum_max_subscriptions_per_ip,
            electrum_limit_exclude,
            zmqpubrawblock,
            zmqpubhashblock,
            zmqpubrawtx,
            zmqpubhashtx,
            zmqpubsequence,
            zmqpubrawblockhwm,
            zmqpubhashblockhwm,
            zmqpubrawtxhwm,
            zmqpubhashtxhwm,
            zmqpubsequencehwm,
            v1,
            blocksonly,
            listen,
            listenonion,
            torcontrol,
            torpassword,
            externalip,
            bind,
            whitelist,
            whitebind,
            port,
            maxconnections,
            maxuploadtarget,
            script_threads,
            asmap,
            proxy,
            onion,
            onlynet,
            peers,
            signet,
            signet_seed_nodes,
        } = defaults;
        if self.includeconf.is_none() {
            self.includeconf = includeconf;
        }
        if self.datadir.is_none() {
            self.datadir = datadir;
        }
        if self.blockfilterindex.is_none() {
            self.blockfilterindex = blockfilterindex;
        }
        if self.txindex.is_none() {
            self.txindex = txindex;
        }
        if self.electrumindex.is_none() {
            self.electrumindex = electrumindex;
        }
        let self_disables_utreexobridge = self.utreexobridge.is_some_and(|entry| !entry.value);
        if self.utreexobridge.is_none() {
            self.utreexobridge = utreexobridge;
        }
        if !self_disables_utreexobridge && self.utreexoproofsfrom.is_none() {
            self.utreexoproofsfrom = utreexoproofsfrom;
        }
        if self.serve_bspent.is_none() {
            self.serve_bspent = serve_bspent;
        }
        if self.nursery_bytes.is_none() {
            self.nursery_bytes = nursery_bytes;
        }
        if self.prune.is_none() {
            self.prune = prune;
        }
        if self.mempool_bytes.is_none() {
            self.mempool_bytes = mempool_bytes;
        }
        if self.metrics.is_none() {
            self.metrics = metrics;
        }
        let self_disables_rpc = matches!(
            self.rpc.as_ref().map(|entry| entry.value),
            Some(RpcSetting::Disabled)
        );
        if self.rpc.is_none() {
            self.rpc = rpc;
        }
        if !self_disables_rpc {
            let auth_cleared = matches!(
                self.rpc_auth.as_ref().map(|entry| &entry.value),
                Some(RpcAuthSetting::Disabled)
            );
            let cookie_cleared = matches!(
                self.rpc_cookie.as_ref().map(|entry| &entry.value),
                Some(RpcCookieSetting::Disabled)
            );
            let has_rpc_auth = matches!(
                self.rpc_auth
                    .as_ref()
                    .or(rpc_auth.as_ref())
                    .or_else(|| fallback_global.and_then(|global| global.rpc_auth.as_ref()))
                    .map(|entry| &entry.value),
                Some(RpcAuthSetting::Users(_))
            );
            if self.rpc_cookie.is_none() {
                self.rpc_cookie = rpc_cookie;
            }
            if self.rpc_auth.is_none() {
                self.rpc_auth = rpc_auth;
            }
            if self.rpc_allowip.is_none() {
                self.rpc_allowip = rpc_allowip;
            }
            if self.rpc_whitelist.is_none()
                && let Some(mut inherited) = rpc_whitelist
            {
                let before_len = inherited.value.len();
                assert!(before_len <= crate::rpc::RPC_WHITELIST_MAX);
                if auth_cleared {
                    assert!(!has_rpc_auth);
                    inherited
                        .value
                        .retain(|entry| entry.user() == crate::rpc::COOKIE_USER);
                    assert!(inherited.value.len() <= before_len);
                    assert!(
                        inherited
                            .value
                            .iter()
                            .all(|entry| entry.user() == crate::rpc::COOKIE_USER)
                    );
                } else if cookie_cleared && has_rpc_auth {
                    inherited
                        .value
                        .retain(|entry| entry.user() != crate::rpc::COOKIE_USER);
                    assert!(inherited.value.len() <= before_len);
                    assert!(
                        inherited
                            .value
                            .iter()
                            .all(|entry| entry.user() != crate::rpc::COOKIE_USER)
                    );
                }
                self.rpc_whitelist = Some(inherited);
            }
            if self.rpc_whitelist_default.is_none() {
                self.rpc_whitelist_default = rpc_whitelist_default;
            }
            if self.rest.is_none() {
                self.rest = rest;
            }
        }
        let self_disables_electrum_tls = matches!(
            self.electrum_tls.map(|entry| entry.value),
            Some(ElectrumSetting::Disabled)
        );
        let self_disables_electrum_wss = matches!(
            self.electrum_wss.map(|entry| entry.value),
            Some(ElectrumSetting::Disabled)
        );
        let self_disables_any_electrum = matches!(
            self.electrum.map(|entry| entry.value),
            Some(ElectrumSetting::Disabled)
        ) || self_disables_electrum_tls
            || matches!(
                self.electrum_ws.map(|entry| entry.value),
                Some(ElectrumSetting::Disabled)
            )
            || self_disables_electrum_wss;
        if self.electrum.is_none() {
            self.electrum = electrum;
        }
        if self.electrum_tls.is_none() {
            self.electrum_tls = electrum_tls;
        }
        if !self_disables_electrum_tls {
            if self.electrum_tls_cert.is_none() {
                self.electrum_tls_cert = electrum_tls_cert;
            }
            if self.electrum_tls_key.is_none() {
                self.electrum_tls_key = electrum_tls_key;
            }
        }
        if self.electrum_ws.is_none() {
            self.electrum_ws = electrum_ws;
        }
        if self.electrum_wss.is_none() {
            self.electrum_wss = electrum_wss;
        }
        if !self_disables_electrum_wss {
            if self.electrum_wss_cert.is_none() {
                self.electrum_wss_cert = electrum_wss_cert;
            }
            if self.electrum_wss_key.is_none() {
                self.electrum_wss_key = electrum_wss_key;
            }
        }
        let has_electrum_address = |setting: Option<Spanned<ElectrumSetting>>| {
            matches!(
                setting.map(|entry| entry.value),
                Some(ElectrumSetting::Address(_))
            )
        };
        let effective_electrum = self
            .electrum
            .or_else(|| fallback_global.and_then(|global| global.electrum));
        let effective_electrum_tls = self
            .electrum_tls
            .or_else(|| fallback_global.and_then(|global| global.electrum_tls));
        let effective_electrum_ws = self
            .electrum_ws
            .or_else(|| fallback_global.and_then(|global| global.electrum_ws));
        let effective_electrum_wss = self
            .electrum_wss
            .or_else(|| fallback_global.and_then(|global| global.electrum_wss));
        let self_disables_all_electrum = self_disables_any_electrum
            && !has_electrum_address(effective_electrum)
            && !has_electrum_address(effective_electrum_tls)
            && !has_electrum_address(effective_electrum_ws)
            && !has_electrum_address(effective_electrum_wss);
        if !self_disables_all_electrum {
            if self.electrum_public_host.is_none() {
                self.electrum_public_host = electrum_public_host;
            }
            if self.electrum_max_connections_per_ip.is_none() {
                self.electrum_max_connections_per_ip = electrum_max_connections_per_ip;
            }
            if self.electrum_max_subscriptions_per_ip.is_none() {
                self.electrum_max_subscriptions_per_ip = electrum_max_subscriptions_per_ip;
            }
            if self.electrum_limit_exclude.is_none() {
                self.electrum_limit_exclude = electrum_limit_exclude;
            }
        }
        if self.zmqpubrawblock.is_none() {
            self.zmqpubrawblock = zmqpubrawblock;
        }
        if self.zmqpubhashblock.is_none() {
            self.zmqpubhashblock = zmqpubhashblock;
        }
        if self.zmqpubrawtx.is_none() {
            self.zmqpubrawtx = zmqpubrawtx;
        }
        if self.zmqpubhashtx.is_none() {
            self.zmqpubhashtx = zmqpubhashtx;
        }
        if self.zmqpubsequence.is_none() {
            self.zmqpubsequence = zmqpubsequence;
        }
        if self.zmqpubrawblockhwm.is_none() {
            self.zmqpubrawblockhwm = zmqpubrawblockhwm;
        }
        if self.zmqpubhashblockhwm.is_none() {
            self.zmqpubhashblockhwm = zmqpubhashblockhwm;
        }
        if self.zmqpubrawtxhwm.is_none() {
            self.zmqpubrawtxhwm = zmqpubrawtxhwm;
        }
        if self.zmqpubhashtxhwm.is_none() {
            self.zmqpubhashtxhwm = zmqpubhashtxhwm;
        }
        if self.zmqpubsequencehwm.is_none() {
            self.zmqpubsequencehwm = zmqpubsequencehwm;
        }
        if self.v1.is_none() {
            self.v1 = v1;
        }
        if self.blocksonly.is_none() {
            self.blocksonly = blocksonly;
        }
        let self_disables_listen = self.listen.is_some_and(|entry| !entry.value);
        let self_has_whitebind = self
            .whitebind
            .as_ref()
            .is_some_and(|entry| !entry.value.is_empty());
        let self_enables_via_bind =
            self.listen.is_none() && (self.bind.is_some() || self_has_whitebind);
        if self.listen.is_none() && !(self_enables_via_bind && listen.is_some_and(|e| !e.value)) {
            self.listen = listen;
        }
        if !self_disables_listen {
            if self.listenonion.is_none() {
                self.listenonion = listenonion;
            }
            if self.torcontrol.is_none() {
                self.torcontrol = torcontrol;
            }
            if self.torpassword.is_none() {
                self.torpassword = torpassword;
            }
            if self.bind.is_none() {
                self.bind = bind;
            }
            if self.whitebind.is_none() {
                self.whitebind = whitebind;
            }
            if self.port.is_none() {
                self.port = port;
            }
            if self.maxconnections.is_none() {
                self.maxconnections = maxconnections;
            }
        }
        if self_enables_via_bind {
            assert!(self.listen.is_none_or(|entry| entry.value));
        }
        if self.externalip.is_none() {
            self.externalip = externalip;
        }
        if self.whitelist.is_none() {
            self.whitelist = whitelist;
        }
        if self.maxuploadtarget.is_none() {
            self.maxuploadtarget = maxuploadtarget;
        }
        if self.script_threads.is_none() {
            self.script_threads = script_threads;
        }
        if self.asmap.is_none() {
            self.asmap = asmap;
        }
        if self.proxy.is_none() {
            self.proxy = proxy;
        }
        if self.onion.is_none() {
            self.onion = onion;
        }
        if self.onlynet.is_none() {
            self.onlynet = onlynet;
        }
        if self.peers.is_none() {
            self.peers = peers;
        }
        let defaults_signet = signet;
        if self.signet.is_none() {
            self.signet = defaults_signet.clone();
        }
        if self.signet_seed_nodes.is_none()
            && crate::chainparams::SignetConfig::same_challenge(
                self.signet.as_ref().map(|entry| &entry.value),
                defaults_signet.as_ref().map(|entry| &entry.value),
            )
        {
            self.signet_seed_nodes = signet_seed_nodes;
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Config {
    pub path: std::path::PathBuf,
    included_paths: Vec<std::path::PathBuf>,
    pub global: Section,
    pub main: Section,
    pub testnet4: Section,
    pub signet: Section,
    pub regtest: Section,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ErrorStyle {
    Config,
    Cli,
}

impl ErrorStyle {
    fn prefix(self) -> &'static str {
        match self {
            Self::Config => "",
            Self::Cli => "--",
        }
    }

    fn setting(self, name: &'static str) -> FormattedSetting {
        assert!(!name.is_empty());
        assert!(!name.starts_with('-'));
        FormattedSetting { name, style: self }
    }

    fn escape(self, value: &str) -> FormattedValue<'_> {
        FormattedValue { value, style: self }
    }

    fn item_noun(self) -> &'static str {
        match self {
            Self::Config => "entry",
            Self::Cli => "value",
        }
    }

    fn fmt_limit(
        self,
        setting: &'static str,
        limit: usize,
        noun: &'static str,
        f: &mut std::fmt::Formatter<'_>,
    ) -> std::fmt::Result {
        assert!(limit > 0);
        assert!(!noun.is_empty());
        let formatted = self.setting(setting);
        match self {
            Self::Config => write!(f, "expected at most {limit} {noun} for '{formatted}'"),
            Self::Cli => write!(f, "too many '{formatted}' arguments (maximum {limit})"),
        }
    }
}

struct FormattedSetting {
    name: &'static str,
    style: ErrorStyle,
}

impl std::fmt::Display for FormattedSetting {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}{}", self.style.prefix(), self.name)
    }
}

struct FormattedValue<'a> {
    value: &'a str,
    style: ErrorStyle,
}

impl std::fmt::Display for FormattedValue<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self.style {
            ErrorStyle::Config => write!(f, "{}", self.value.escape_debug()),
            ErrorStyle::Cli => f.write_str(self.value),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SettingError {
    EmptyPath(&'static str),
    InvalidAddress {
        setting: &'static str,
        value: String,
    },
    InvalidZmqAddress {
        setting: &'static str,
        value: String,
    },
    TooManyZmqEndpoints(&'static str),
    InvalidZmqHwm {
        setting: &'static str,
        value: String,
    },
    InvalidProxyAddress {
        setting: &'static str,
        value: String,
    },
    InvalidOnlyNet(String),
    InvalidPeer {
        setting: &'static str,
        value: String,
    },
    DuplicatePeer {
        setting: &'static str,
        value: String,
    },
    TooManyPeers(&'static str),
    StandaloneRequiresRpc,
    NoReachableNetwork,
    PeerNetworkDisabled {
        setting: &'static str,
        peer: String,
        onlynet: ErrorStyle,
    },
    OnionPeerRequiresProxy {
        setting: &'static str,
        peer: String,
    },
    InvalidBytes {
        setting: &'static str,
        value: String,
    },
    InvalidBind(String),
    DuplicateBind(std::net::SocketAddr),
    InvalidTorControl(String),
    InvalidTorPassword,
    InvalidExternalIp(String),
    TooManyExternalIps,
    TooManyIncludeConf,
    InvalidWhitelist {
        value: String,
        reason: crate::net_permissions::PermissionParseError,
    },
    TooManyWhitelists,
    InvalidWhitebind {
        value: String,
        reason: crate::net_permissions::PermissionParseError,
    },
    TooManyWhitebinds,
    DuplicateWhitebind(std::net::SocketAddr),
    WhitebindRequiresListen,
    InvalidPort(String),
    InvalidMaxConnections(String),
    RequiresListen(&'static str),
    MaxConnectionsTooLow {
        value: usize,
        min: usize,
    },
    InvalidPrune(String),
    InvalidMaxUploadTarget(String),
    InvalidUtreexoProofsFrom(String),
    InvalidScriptThreads(String),
    RequiresDatadir(&'static str),
    RequiresTxindex(&'static str),
    IncompatibleWithPrune(&'static str),
    RequiresElectrumindex(&'static str),
    ElectrumTlsRequires(&'static str),
    RequiresElectrumTls(&'static str),
    ElectrumWssRequires(&'static str),
    RequiresElectrumWss(&'static str),
    InvalidElectrumPublicHost(String),
    ElectrumPublicHostRequiresElectrum,
    InvalidElectrumMaxConnectionsPerIp(String),
    InvalidElectrumMaxSubscriptionsPerIp(String),
    InvalidElectrumLimitExclude(String),
    TooManyElectrumLimitExclude,
    RequiresElectrum(&'static str),
    RequiresUtreexobridge(&'static str),
    RpcRequiresCredentials,
    RpcCookieRequiresRpc,
    InvalidRpcAuth,
    TooManyRpcAuth,
    RpcAuthRequiresRpc,
    InvalidRpcAllowIp(String),
    TooManyRpcAllowIp,
    RpcAllowIpRequiresRpc,
    InvalidRpcWhitelist,
    UnknownRpcWhitelistMethod(String),
    UnknownRpcWhitelistUser(String),
    TooManyRpcWhitelist,
    RpcWhitelistRequiresRpc,
    RpcWhitelistDefaultRequiresRpc {
        enabled: bool,
    },
    RestRequiresRpc,
    SignetOnly(&'static str),
    InvalidSignetChallenge(crate::chainparams::SignetChallengeError),
    InvalidSeedNode(String),
    TooManySeedNodes,
    SeedNodeNeedsDns(String),
}

impl SettingError {
    pub fn fmt_with(&self, style: ErrorStyle, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let prefix = style.prefix();
        match self {
            SettingError::EmptyPath(setting) => {
                let kind = match style {
                    ErrorStyle::Config => "key",
                    ErrorStyle::Cli => "flag",
                };
                write!(
                    f,
                    "{kind} '{}' requires a non-empty path",
                    style.setting(setting)
                )
            }
            SettingError::InvalidAddress { setting, value } => write!(
                f,
                "invalid address '{}' for '{}' (expected <port> or <ip>:<port>)",
                style.escape(value),
                style.setting(setting)
            ),
            SettingError::InvalidZmqAddress { setting, value } => write!(
                f,
                "invalid address '{}' for '{}' (expected <port>, <ip>:<port>, tcp://<ip>:<port>, ipc://<path>, or unix:<path>)",
                style.escape(value),
                style.setting(setting)
            ),
            SettingError::TooManyZmqEndpoints(setting) => {
                style.fmt_limit(setting, crate::zmq::ENDPOINTS_PER_TOPIC_MAX, "endpoints", f)
            }
            SettingError::InvalidZmqHwm { setting, value } => write!(
                f,
                "invalid HWM '{}' for '{}' (expected integer in {}..={})",
                style.escape(value),
                style.setting(setting),
                crate::zmq::HighWaterMark::MIN.get(),
                crate::zmq::HighWaterMark::MAX.get()
            ),
            SettingError::InvalidProxyAddress { setting, value } => write!(
                f,
                "invalid proxy address '{}' for '{}' (expected <ip>:<port> or localhost:<port>)",
                style.escape(value),
                style.setting(setting)
            ),
            SettingError::InvalidOnlyNet(value) => write!(
                f,
                "invalid network '{}' for '{prefix}onlynet' (expected ipv4, ipv6, or onion)",
                style.escape(value)
            ),
            SettingError::InvalidPeer { setting, value } => write!(
                f,
                "invalid peer '{}' for '{}' (expected IPv4, [IPv6], or hostname with optional :port)",
                style.escape(value),
                style.setting(setting)
            ),
            SettingError::DuplicatePeer { setting, value } => write!(
                f,
                "duplicate peer '{}' for '{}'",
                style.escape(value),
                style.setting(setting)
            ),
            SettingError::TooManyPeers(setting) => {
                style.fmt_limit(setting, crate::peer_manager::MANUAL_PEERS_MAX, "peers", f)
            }
            SettingError::StandaloneRequiresRpc => write!(
                f,
                "standalone regtest requires '{prefix}rpc' (with '{prefix}datadir', '{prefix}rpc-cookie', or '{prefix}rpc-auth'), '{prefix}listen'/'{prefix}bind', or '{prefix}peer'/'{prefix}connect' to dial a peer"
            ),
            SettingError::NoReachableNetwork => match style {
                ErrorStyle::Config => {
                    write!(f, "'onlynet' with only 'onion' requires 'proxy' or 'onion'")
                }
                ErrorStyle::Cli => {
                    write!(f, "'--onlynet onion' requires '--proxy' or '--onion'")
                }
            },
            SettingError::PeerNetworkDisabled {
                setting,
                peer,
                onlynet,
            } => write!(
                f,
                "peer '{peer}' for '{}' is disallowed by '{}'",
                style.setting(setting),
                onlynet.setting("onlynet")
            ),
            SettingError::OnionPeerRequiresProxy { setting, peer } => write!(
                f,
                "onion peer '{peer}' for '{}' requires '{prefix}proxy' or '{prefix}onion'",
                style.setting(setting)
            ),
            SettingError::InvalidBytes { setting, value } => write!(
                f,
                "invalid value '{value}' for '{}' (expected positive integer)",
                style.setting(setting)
            ),
            SettingError::InvalidBind(value) => write!(
                f,
                "invalid bind address '{}' for '{prefix}bind' (expected <ip>[:<port>][=onion] or localhost[:<port>][=onion])",
                style.escape(value)
            ),
            SettingError::DuplicateBind(addr) => {
                write!(f, "duplicate bind address '{addr}' for '{prefix}bind'")
            }
            SettingError::InvalidTorControl(value) => write!(
                f,
                "invalid address '{}' for '{prefix}torcontrol' (expected <ip>:<port> or unix:<path>)",
                style.escape(value)
            ),
            SettingError::InvalidTorPassword => write!(
                f,
                "invalid value for '{prefix}torpassword' (expected non-empty string without control characters)"
            ),
            SettingError::InvalidExternalIp(value) => write!(
                f,
                "invalid {} '{}' for '{prefix}externalip' (expected a routable <ip|onion>[:<port>])",
                style.item_noun(),
                style.escape(value)
            ),
            SettingError::TooManyExternalIps => {
                style.fmt_limit("externalip", EXTERNALIP_MAX, "entries", f)
            }
            SettingError::TooManyIncludeConf => {
                style.fmt_limit("includeconf", INCLUDECONF_MAX, "entries", f)
            }
            SettingError::InvalidWhitelist { value, reason } => write!(
                f,
                "invalid {} '{}' for '{prefix}whitelist': {reason} (expected [permissions@]<ip|cidr>)",
                style.item_noun(),
                style.escape(value)
            ),
            SettingError::TooManyWhitelists => style.fmt_limit(
                "whitelist",
                crate::net_permissions::P2P_WHITELIST_MAX,
                "entries",
                f,
            ),
            SettingError::InvalidWhitebind { value, reason } => write!(
                f,
                "invalid {} '{}' for '{prefix}whitebind': {reason} (expected [permissions@]<ip>[:<port>])",
                style.item_noun(),
                style.escape(value)
            ),
            SettingError::TooManyWhitebinds => style.fmt_limit(
                "whitebind",
                crate::net_permissions::P2P_WHITEBIND_MAX,
                "entries",
                f,
            ),
            SettingError::DuplicateWhitebind(addr) => {
                write!(f, "duplicate bind address '{addr}' for '{prefix}whitebind'")
            }
            SettingError::WhitebindRequiresListen => match style {
                ErrorStyle::Cli => write!(f, "'--whitebind' cannot be used with '--no-listen'"),
                ErrorStyle::Config => write!(f, "'whitebind' cannot be used with 'listen = false'"),
            },
            SettingError::InvalidPort(value) => write!(
                f,
                "invalid port '{value}' for '{prefix}port' (expected 1..=65535)"
            ),
            SettingError::InvalidMaxConnections(value) => write!(
                f,
                "invalid value '{value}' for '{prefix}maxconnections' (expected 1..={})",
                crate::p2p_bounds::PEERS_COUNT_MAX
            ),
            SettingError::RequiresListen(setting) => write!(
                f,
                "'{}' requires '{prefix}listen' or '{prefix}bind'",
                style.setting(setting)
            ),
            SettingError::MaxConnectionsTooLow { value, min } => {
                assert!(*value > 0);
                assert!(*value < *min);
                assert!(*min <= crate::p2p_bounds::PEERS_COUNT_MAX);
                write!(
                    f,
                    "'{prefix}maxconnections' value {value} leaves no inbound slots (expected {min}..={})",
                    crate::p2p_bounds::PEERS_COUNT_MAX
                )
            }
            SettingError::InvalidPrune(value) => write!(
                f,
                "invalid value '{value}' for '{prefix}prune' (expected 0, 1, or >= {})",
                crate::storage::PRUNE_TARGET_MIN_MIB
            ),
            SettingError::InvalidMaxUploadTarget(value) => write!(
                f,
                "invalid value '{value}' for '{prefix}maxuploadtarget' (expected 0 or {}..={})",
                crate::peer_control::UPLOAD_TARGET_MIN_MIB,
                crate::peer_control::UPLOAD_TARGET_MAX_MIB
            ),
            SettingError::InvalidUtreexoProofsFrom(value) => write!(
                f,
                "invalid value '{value}' for '{prefix}utreexoproofsfrom' (expected 0..={})",
                u32::MAX
            ),
            SettingError::InvalidScriptThreads(value) => write!(
                f,
                "invalid value '{value}' for '{prefix}script-threads' (expected 1..={})",
                crate::script_pool::SCRIPT_THREADS_MAX
            ),
            SettingError::RequiresDatadir(setting) => {
                write!(f, "'{}' requires '{prefix}datadir'", style.setting(setting))
            }
            SettingError::RequiresTxindex(setting) => {
                write!(f, "'{}' requires '{prefix}txindex'", style.setting(setting))
            }
            SettingError::IncompatibleWithPrune(setting) => write!(
                f,
                "'{}' cannot be used with '{prefix}prune'",
                style.setting(setting)
            ),
            SettingError::RequiresElectrumindex(setting) => write!(
                f,
                "'{}' requires '{prefix}electrumindex'",
                style.setting(setting)
            ),
            SettingError::ElectrumTlsRequires(setting) => write!(
                f,
                "'{prefix}electrum-tls' requires '{}'",
                style.setting(setting)
            ),
            SettingError::RequiresElectrumTls(setting) => write!(
                f,
                "'{}' requires '{prefix}electrum-tls'",
                style.setting(setting)
            ),
            SettingError::ElectrumWssRequires(setting) => write!(
                f,
                "'{prefix}electrum-wss' requires '{}'",
                style.setting(setting)
            ),
            SettingError::RequiresElectrumWss(setting) => write!(
                f,
                "'{}' requires '{prefix}electrum-wss'",
                style.setting(setting)
            ),
            SettingError::InvalidElectrumPublicHost(value) => write!(
                f,
                "invalid host '{}' for '{prefix}electrum-public-host' (expected a host name or IP address without a scheme or port)",
                style.escape(value)
            ),
            SettingError::ElectrumPublicHostRequiresElectrum => write!(
                f,
                "'{prefix}electrum-public-host' requires '{prefix}electrum', '{prefix}electrum-tls', '{prefix}electrum-ws', or '{prefix}electrum-wss'"
            ),
            SettingError::InvalidElectrumMaxConnectionsPerIp(value) => write!(
                f,
                "invalid value '{}' for '{prefix}electrum-max-connections-per-ip' (expected 1..={})",
                style.escape(value),
                crate::electrum::CONNECTIONS_MAX
            ),
            SettingError::InvalidElectrumMaxSubscriptionsPerIp(value) => write!(
                f,
                "invalid value '{}' for '{prefix}electrum-max-subscriptions-per-ip' (expected 1..={})",
                style.escape(value),
                crate::electrum::SUBSCRIPTIONS_PER_IP_MAX_LIMIT
            ),
            SettingError::InvalidElectrumLimitExclude(value) => write!(
                f,
                "invalid {} '{}' for '{prefix}electrum-limit-exclude' (expected {})",
                style.item_noun(),
                style.escape(value),
                crate::electrum::LIMIT_EXCLUDE_FORMAT
            ),
            SettingError::TooManyElectrumLimitExclude => style.fmt_limit(
                "electrum-limit-exclude",
                crate::electrum::LIMIT_EXCLUDE_MAX,
                "entries",
                f,
            ),
            SettingError::RequiresElectrum(setting) => write!(
                f,
                "'{}' requires '{prefix}electrum', '{prefix}electrum-tls', '{prefix}electrum-ws', or '{prefix}electrum-wss'",
                style.setting(setting)
            ),
            SettingError::RequiresUtreexobridge(setting) => write!(
                f,
                "'{}' requires '{prefix}utreexobridge'",
                style.setting(setting)
            ),
            SettingError::RpcRequiresCredentials => write!(
                f,
                "'{prefix}rpc' requires '{prefix}datadir', '{prefix}rpc-cookie', or '{prefix}rpc-auth'"
            ),
            SettingError::RpcCookieRequiresRpc => {
                write!(f, "'{prefix}rpc-cookie' requires '{prefix}rpc'")
            }
            SettingError::InvalidRpcAuth => write!(
                f,
                "invalid {} for '{prefix}rpc-auth' (expected {})",
                style.item_noun(),
                crate::rpc::RPC_AUTH_FORMAT
            ),
            SettingError::TooManyRpcAuth => {
                style.fmt_limit("rpc-auth", crate::rpc::RPC_AUTH_MAX, "entries", f)
            }
            SettingError::RpcAuthRequiresRpc => {
                write!(f, "'{prefix}rpc-auth' requires '{prefix}rpc'")
            }
            SettingError::InvalidRpcAllowIp(value) => write!(
                f,
                "invalid {} '{}' for '{prefix}rpc-allowip' (expected {})",
                style.item_noun(),
                style.escape(value),
                crate::rpc::RPC_ALLOWIP_FORMAT
            ),
            SettingError::TooManyRpcAllowIp => {
                style.fmt_limit("rpc-allowip", crate::rpc::RPC_ALLOWIP_MAX, "entries", f)
            }
            SettingError::RpcAllowIpRequiresRpc => {
                write!(f, "'{prefix}rpc-allowip' requires '{prefix}rpc'")
            }
            SettingError::InvalidRpcWhitelist => write!(
                f,
                "invalid {} for '{prefix}rpc-whitelist' (expected {})",
                style.item_noun(),
                crate::rpc::RPC_WHITELIST_FORMAT
            ),
            SettingError::UnknownRpcWhitelistMethod(method) => write!(
                f,
                "unknown RPC method '{}' for '{prefix}rpc-whitelist'",
                style.escape(method)
            ),
            SettingError::UnknownRpcWhitelistUser(user) => write!(
                f,
                "unknown RPC user '{}' for '{prefix}rpc-whitelist' (expected a user of '{prefix}rpc-auth', or __cookie__ with a cookie file)",
                style.escape(user)
            ),
            SettingError::TooManyRpcWhitelist => {
                style.fmt_limit("rpc-whitelist", crate::rpc::RPC_WHITELIST_MAX, "entries", f)
            }
            SettingError::RpcWhitelistRequiresRpc => {
                write!(f, "'{prefix}rpc-whitelist' requires '{prefix}rpc'")
            }
            SettingError::RpcWhitelistDefaultRequiresRpc { enabled } => {
                let setting = match (style, *enabled) {
                    (ErrorStyle::Cli, false) => "no-rpc-whitelist-default",
                    _ => "rpc-whitelist-default",
                };
                write!(f, "'{}' requires '{prefix}rpc'", style.setting(setting))
            }
            SettingError::RestRequiresRpc => write!(f, "'{prefix}rest' requires '{prefix}rpc'"),
            SettingError::SignetOnly(setting) => {
                write!(f, "'{}' applies only to signet", style.setting(setting))
            }
            SettingError::InvalidSignetChallenge(error) => {
                write!(f, "invalid script for '{prefix}signetchallenge': {error}")
            }
            SettingError::InvalidSeedNode(value) => write!(
                f,
                "invalid seed node '{}' for '{prefix}signetseednode' (expected a public IPv4, [IPv6], .onion address, or hostname with optional :port)",
                style.escape(value)
            ),
            SettingError::TooManySeedNodes => style.fmt_limit(
                "signetseednode",
                crate::seeds::SIGNET_SEED_NODES_MAX,
                "seed nodes",
                f,
            ),
            SettingError::SeedNodeNeedsDns(value) => match style {
                ErrorStyle::Config => write!(
                    f,
                    "seed node '{value}' for 'signetseednode' needs a DNS lookup, which 'proxy' and an 'onlynet' of only 'onion' disable"
                ),
                ErrorStyle::Cli => write!(
                    f,
                    "seed node '{value}' for '--signetseednode' needs a DNS lookup, which '--proxy' and '--onlynet onion' disable"
                ),
            },
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ConfigErrorKind {
    TooLarge,
    InvalidUtf8,
    Syntax,
    MalformedLine,
    UnknownSection(String),
    DuplicateSection(String),
    UnknownKey(String),
    DuplicateKey(&'static str),
    ConflictingKeys(&'static str, &'static str),
    InvalidType {
        key: &'static str,
        expected: &'static str,
    },
    NegationNotTrue(&'static str),
    DuplicateOnlyNet(&'static str),
    CookieOverwritesConfig(&'static str),
    NestedIncludeConf,
    SectionInScopedInclude(String),
    Setting(SettingError),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConfigError {
    pub path: std::path::PathBuf,
    pub line: Option<usize>,
    pub kind: ConfigErrorKind,
}

impl std::fmt::Display for ConfigError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let path = self.path.to_string_lossy();
        match self.line {
            Some(line) => write!(f, "{}:{line}: ", path.escape_debug())?,
            None => write!(f, "{}: ", path.escape_debug())?,
        }
        match &self.kind {
            ConfigErrorKind::TooLarge => {
                write!(f, "configuration file exceeds {MAX_CONFIG_BYTES} bytes")
            }
            ConfigErrorKind::InvalidUtf8 => write!(f, "configuration file is not valid UTF-8"),
            ConfigErrorKind::Syntax => write!(f, "invalid TOML syntax"),
            ConfigErrorKind::MalformedLine => write!(f, "expected 'key = value'"),
            ConfigErrorKind::UnknownSection(name) => write!(
                f,
                "unknown section '[{}]' (expected main, testnet4, signet, or regtest)",
                name.escape_debug()
            ),
            ConfigErrorKind::DuplicateSection(name) => write!(f, "duplicate section '[{name}]'"),
            ConfigErrorKind::UnknownKey(key) => write!(f, "unknown key '{}'", key.escape_debug()),
            ConfigErrorKind::DuplicateKey(key) => write!(f, "duplicate key '{key}'"),
            ConfigErrorKind::ConflictingKeys(first, second) => {
                write!(
                    f,
                    "keys '{first}' and '{second}' cannot be used together in the same section"
                )
            }
            ConfigErrorKind::InvalidType { key, expected } => {
                write!(f, "expected {expected} for '{key}'")
            }
            ConfigErrorKind::NegationNotTrue(key) => write!(
                f,
                "'{key}' accepts only 'true' (remove the key to keep the inherited setting)"
            ),
            ConfigErrorKind::DuplicateOnlyNet(value) => {
                write!(f, "duplicate network '{value}' for 'onlynet'")
            }
            ConfigErrorKind::CookieOverwritesConfig(key) => {
                write!(
                    f,
                    "RPC cookie would overwrite the configuration file (check '{key}')"
                )
            }
            ConfigErrorKind::NestedIncludeConf => {
                write!(
                    f,
                    "'includeconf' is not allowed inside an included configuration file"
                )
            }
            ConfigErrorKind::SectionInScopedInclude(name) => write!(
                f,
                "section '[{}]' is not allowed inside a section-scoped included configuration file",
                name.escape_debug()
            ),
            ConfigErrorKind::Setting(error) => error.fmt_with(ErrorStyle::Config, f),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LoadError {
    Io {
        path: std::path::PathBuf,
        message: String,
    },
    Parse(ConfigError),
}

pub fn load_required(path: &std::path::Path) -> Result<Config, LoadError> {
    let file = open_config(path).map_err(|error| LoadError::Io {
        path: path.to_path_buf(),
        message: error.to_string(),
    })?;
    let text = read_bounded(file, path)?;
    load_with_includes(&text, path)
}

pub fn load_optional(path: &std::path::Path) -> Result<Option<Config>, LoadError> {
    let file = match open_config(path) {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => {
            return Err(LoadError::Io {
                path: path.to_path_buf(),
                message: error.to_string(),
            });
        }
    };
    let text = read_bounded(file, path)?;
    load_with_includes(&text, path).map(Some)
}

fn resolve_include_path(primary_path: &std::path::Path, include: &str) -> std::path::PathBuf {
    assert!(!include.is_empty());
    let include_path = std::path::Path::new(include);
    let resolved = if include_path.is_absolute() {
        include_path.to_path_buf()
    } else {
        match primary_path.parent() {
            Some(parent) if !parent.as_os_str().is_empty() => parent.join(include_path),
            _ => include_path.to_path_buf(),
        }
    };
    assert!(!resolved.as_os_str().is_empty());
    resolved
}

fn load_included_file(
    path: &std::path::Path,
    mode: IncludeMode,
    source: u8,
) -> Result<Config, LoadError> {
    assert!(source > 0);
    assert!(usize::from(source) <= INCLUDED_FILES_MAX);
    let file = open_config(path).map_err(|error| LoadError::Io {
        path: path.to_path_buf(),
        message: error.to_string(),
    })?;
    let text = read_bounded(file, path)?;
    let included = Config::parse_with_mode(&text, path, ParseMode::Included(mode), source)
        .map_err(LoadError::Parse)?;
    assert!(included.global.includeconf.is_none());
    assert!(included.main.includeconf.is_none());
    assert!(included.testnet4.includeconf.is_none());
    assert!(included.signet.includeconf.is_none());
    assert!(included.regtest.includeconf.is_none());
    if let IncludeMode::Section(_) = mode {
        assert_eq!(included.main, Section::default());
        assert_eq!(included.testnet4, Section::default());
        assert_eq!(included.signet, Section::default());
        assert_eq!(included.regtest, Section::default());
    }
    Ok(included)
}

fn merge_section_layers(mut layers: Vec<Section>, fallback_global: Option<&Section>) -> Section {
    assert!(!layers.is_empty());
    assert!(layers.len() <= 1 + 2 * INCLUDECONF_MAX);
    let mut merged = layers.pop().expect("layers is non-empty");
    while let Some(mut upper) = layers.pop() {
        upper.merge_defaults(merged, fallback_global);
        merged = upper;
    }
    merged
}

fn load_with_includes(text: &str, path: &std::path::Path) -> Result<Config, LoadError> {
    use crate::chainparams::Network;

    let mut config = Config::parse(text, path).map_err(LoadError::Parse)?;

    let mut global_includes = Vec::new();
    let global_include_paths = config
        .global
        .includeconf
        .as_ref()
        .map(|entry| entry.value.clone());
    if let Some(paths) = global_include_paths {
        assert!(paths.as_slice().len() <= INCLUDECONF_MAX);
        for include in paths.as_slice() {
            let resolved = resolve_include_path(path, include);
            let source = u8::try_from(config.included_paths.len() + 1)
                .expect("included file count fits in u8");
            let included = load_included_file(&resolved, IncludeMode::Global, source)?;
            config.included_paths.push(resolved.clone());
            assert_eq!(config.path_for(source), resolved.as_path());
            global_includes.push(included);
        }
    }

    let mut global_layers = Vec::with_capacity(1 + global_includes.len());
    global_layers.push(std::mem::take(&mut config.global));
    for included in &mut global_includes {
        global_layers.push(std::mem::take(&mut included.global));
    }
    config.global = merge_section_layers(global_layers, None);

    for network in [
        Network::Mainnet,
        Network::Testnet4,
        Network::Signet,
        Network::Regtest,
    ] {
        let primary_section = std::mem::take(config.network_section_mut(network));
        let section_include_paths = primary_section
            .includeconf
            .as_ref()
            .map(|entry| entry.value.clone());
        let mut layers = vec![primary_section];
        if let Some(paths) = section_include_paths {
            assert!(paths.as_slice().len() <= INCLUDECONF_MAX);
            for include in paths.as_slice() {
                let resolved = resolve_include_path(path, include);
                let source = u8::try_from(config.included_paths.len() + 1)
                    .expect("included file count fits in u8");
                let included =
                    load_included_file(&resolved, IncludeMode::Section(network), source)?;
                config.included_paths.push(resolved.clone());
                assert_eq!(config.path_for(source), resolved.as_path());
                layers.push(included.global);
            }
        }
        for included in &mut global_includes {
            layers.push(std::mem::take(included.network_section_mut(network)));
        }
        let merged = merge_section_layers(layers, Some(&config.global));
        *config.network_section_mut(network) = merged;
    }

    assert!(config.included_paths.len() <= INCLUDED_FILES_MAX);
    config.validate_sections().map_err(LoadError::Parse)?;
    Ok(config)
}

fn check_config_file_type(file_type: std::fs::FileType) -> std::io::Result<()> {
    use std::os::unix::fs::FileTypeExt;

    if file_type.is_fifo() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "configuration cannot be a named pipe",
        ));
    }
    if file_type.is_dir() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::IsADirectory,
            "configuration cannot be a directory",
        ));
    }
    Ok(())
}

fn open_config(path: &std::path::Path) -> std::io::Result<std::fs::File> {
    check_config_file_type(path.metadata()?.file_type())?;
    let file = std::fs::File::open(path)?;
    check_config_file_type(file.metadata()?.file_type())?;
    Ok(file)
}

fn check_size(size: usize, path: &std::path::Path) -> Result<(), ConfigError> {
    if size > MAX_CONFIG_BYTES {
        return Err(ConfigError {
            path: path.to_path_buf(),
            line: None,
            kind: ConfigErrorKind::TooLarge,
        });
    }
    Ok(())
}

fn read_bounded(file: std::fs::File, path: &std::path::Path) -> Result<String, LoadError> {
    use std::io::Read;
    let mut bytes = Vec::new();
    file.take(READ_LIMIT)
        .read_to_end(&mut bytes)
        .map_err(|error| LoadError::Io {
            path: path.to_path_buf(),
            message: error.to_string(),
        })?;
    assert!(bytes.len() <= MAX_CONFIG_BYTES + 1);
    check_size(bytes.len(), path).map_err(LoadError::Parse)?;
    String::from_utf8(bytes).map_err(|_| {
        LoadError::Parse(ConfigError {
            path: path.to_path_buf(),
            line: None,
            kind: ConfigErrorKind::InvalidUtf8,
        })
    })
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum IncludeMode {
    Global,
    Section(crate::chainparams::Network),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ParseMode {
    Primary,
    Included(IncludeMode),
}

enum TomlValue {
    String(String),
    Bool(bool),
    Integer(String),
    Peers(Vec<Spanned<PeerEndpoint>>),
    OnlyNet(crate::net::AllowedNetworks),
    SeedNodes(Vec<crate::net::SeedNode>),
    RpcAuth(Vec<crate::rpc::RpcAuth>),
    RpcAllowIp(Vec<crate::rpc::RpcAllowIp>),
    RpcWhitelist(Vec<crate::rpc::RpcWhitelistEntry>),
    ElectrumLimitExclude(Vec<crate::electrum::ElectrumLimitExclude>),
    Whitelist(Vec<crate::net_permissions::WhitelistEntry>),
    Whitebind(Vec<crate::net_permissions::WhitebindEntry>),
    ZmqEndpoints(Vec<crate::zmq::EndpointAddress>),
    ExternalIp(Vec<ExternalIpAddr>),
    IncludeConf(Vec<String>),
}

impl Config {
    pub fn parse(text: &str, path: &std::path::Path) -> Result<Self, ConfigError> {
        Self::parse_with_mode(text, path, ParseMode::Primary, 0)
    }

    fn parse_with_mode(
        text: &str,
        path: &std::path::Path,
        mode: ParseMode,
        source: u8,
    ) -> Result<Self, ConfigError> {
        assert!(usize::from(source) <= INCLUDED_FILES_MAX);
        assert_eq!(mode == ParseMode::Primary, source == 0);
        check_size(text.len(), path)?;
        let mut config = Config {
            path: path.to_path_buf(),
            ..Config::default()
        };
        let mut section = &mut config.global;
        let mut main = Some(&mut config.main);
        let mut testnet4 = Some(&mut config.testnet4);
        let mut signet = Some(&mut config.signet);
        let mut regtest = Some(&mut config.regtest);

        let mut lines = text.lines().enumerate();
        while let Some((index, raw_line)) = lines.next() {
            let line_number = index + 1;
            if has_forbidden_control(raw_line) {
                return Err(error(path, line_number, ConfigErrorKind::Syntax));
            }
            let trimmed = trim_toml_ws(raw_line);
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            if let Some(after_open) = trimmed.strip_prefix('[') {
                let Some((inside, after_close)) = after_open.split_once(']') else {
                    return Err(error(path, line_number, ConfigErrorKind::Syntax));
                };
                if !is_trailing_ws_or_comment(after_close) {
                    return Err(error(path, line_number, ConfigErrorKind::Syntax));
                }
                let name = trim_toml_ws(inside);
                if matches!(mode, ParseMode::Included(IncludeMode::Section(_))) {
                    return Err(error(
                        path,
                        line_number,
                        ConfigErrorKind::SectionInScopedInclude(name.to_owned()),
                    ));
                }
                section = match name {
                    "main" => main.take(),
                    "testnet4" => testnet4.take(),
                    "signet" => signet.take(),
                    "regtest" => regtest.take(),
                    _ => {
                        return Err(error(
                            path,
                            line_number,
                            ConfigErrorKind::UnknownSection(name.to_owned()),
                        ));
                    }
                }
                .ok_or_else(|| {
                    error(
                        path,
                        line_number,
                        ConfigErrorKind::DuplicateSection(name.to_owned()),
                    )
                })?;
                continue;
            }

            let Some((raw_key, raw_value)) = trimmed.split_once('=') else {
                return Err(error(path, line_number, ConfigErrorKind::MalformedLine));
            };
            let key = trim_toml_ws(raw_key);
            if key.is_empty() {
                return Err(error(path, line_number, ConfigErrorKind::MalformedLine));
            }
            if mode != ParseMode::Primary && key == "includeconf" {
                return Err(error(path, line_number, ConfigErrorKind::NestedIncludeConf));
            }
            let value_text = trim_toml_ws(raw_value);
            let value = if let Some(after_open) = value_text.strip_prefix('[') {
                if key == "includeconf" {
                    let mut paths = Vec::new();
                    parse_string_array(after_open, line_number, &mut lines, |item, _| {
                        if paths.len() == INCLUDECONF_MAX {
                            return Err(ConfigErrorKind::Setting(SettingError::TooManyIncludeConf));
                        }
                        if item.is_empty() {
                            return Err(ConfigErrorKind::Setting(SettingError::EmptyPath(
                                "includeconf",
                            )));
                        }
                        paths.push(item);
                        Ok(())
                    })
                    .map_err(|(err_line, kind)| error(path, err_line, kind))?;
                    TomlValue::IncludeConf(paths)
                } else if key == "onlynet" {
                    let mut allowed = crate::net::AllowedNetworks::NONE;
                    parse_string_array(after_open, line_number, &mut lines, |item, _| {
                        let Some((name, enabled)) = onlynet_entry(&mut allowed, &item) else {
                            return Err(ConfigErrorKind::Setting(SettingError::InvalidOnlyNet(
                                item,
                            )));
                        };
                        if *enabled {
                            return Err(ConfigErrorKind::DuplicateOnlyNet(name));
                        }
                        *enabled = true;
                        Ok(())
                    })
                    .map_err(|(err_line, kind)| error(path, err_line, kind))?;
                    TomlValue::OnlyNet(allowed)
                } else if key == "signetseednode" {
                    let mut seeds = Vec::new();
                    parse_string_array(after_open, line_number, &mut lines, |item, _| {
                        if seeds.len() == crate::seeds::SIGNET_SEED_NODES_MAX {
                            return Err(ConfigErrorKind::Setting(SettingError::TooManySeedNodes));
                        }
                        let Some(seed) = signet_seed_node(&item) else {
                            return Err(ConfigErrorKind::Setting(SettingError::InvalidSeedNode(
                                item,
                            )));
                        };
                        if seeds.contains(&seed) {
                            return Err(ConfigErrorKind::Setting(SettingError::DuplicatePeer {
                                setting: "signetseednode",
                                value: item,
                            }));
                        }
                        seeds.push(seed);
                        Ok(())
                    })
                    .map_err(|(err_line, kind)| error(path, err_line, kind))?;
                    TomlValue::SeedNodes(seeds)
                } else if key == "rpc-auth" {
                    let mut users = Vec::new();
                    parse_string_array(after_open, line_number, &mut lines, |item, _| {
                        if users.len() == crate::rpc::RPC_AUTH_MAX {
                            return Err(ConfigErrorKind::Setting(SettingError::TooManyRpcAuth));
                        }
                        let user = crate::rpc::RpcAuth::parse(&item)
                            .ok_or(ConfigErrorKind::Setting(SettingError::InvalidRpcAuth))?;
                        users.push(user);
                        Ok(())
                    })
                    .map_err(|(err_line, kind)| error(path, err_line, kind))?;
                    TomlValue::RpcAuth(users)
                } else if key == "rpc-allowip" {
                    let mut subnets = Vec::new();
                    parse_string_array(after_open, line_number, &mut lines, |item, _| {
                        if subnets.len() == crate::rpc::RPC_ALLOWIP_MAX {
                            return Err(ConfigErrorKind::Setting(SettingError::TooManyRpcAllowIp));
                        }
                        let subnet = crate::rpc::RpcAllowIp::parse(&item).ok_or(
                            ConfigErrorKind::Setting(SettingError::InvalidRpcAllowIp(item)),
                        )?;
                        subnets.push(subnet);
                        Ok(())
                    })
                    .map_err(|(err_line, kind)| error(path, err_line, kind))?;
                    TomlValue::RpcAllowIp(subnets)
                } else if key == "electrum-limit-exclude" {
                    let mut subnets = Vec::new();
                    parse_string_array(after_open, line_number, &mut lines, |item, _| {
                        if subnets.len() == crate::electrum::LIMIT_EXCLUDE_MAX {
                            return Err(ConfigErrorKind::Setting(
                                SettingError::TooManyElectrumLimitExclude,
                            ));
                        }
                        let subnet = crate::electrum::ElectrumLimitExclude::parse(&item).ok_or(
                            ConfigErrorKind::Setting(SettingError::InvalidElectrumLimitExclude(
                                item,
                            )),
                        )?;
                        subnets.push(subnet);
                        Ok(())
                    })
                    .map_err(|(err_line, kind)| error(path, err_line, kind))?;
                    TomlValue::ElectrumLimitExclude(subnets)
                } else if key == "rpc-whitelist" {
                    let mut entries = Vec::new();
                    parse_string_array(after_open, line_number, &mut lines, |item, _| {
                        if entries.len() == crate::rpc::RPC_WHITELIST_MAX {
                            return Err(ConfigErrorKind::Setting(
                                SettingError::TooManyRpcWhitelist,
                            ));
                        }
                        let entry = crate::rpc::RpcWhitelistEntry::parse(&item).map_err(|err| {
                            ConfigErrorKind::Setting(match err {
                                crate::rpc::RpcWhitelistParseError::Format => {
                                    SettingError::InvalidRpcWhitelist
                                }
                                crate::rpc::RpcWhitelistParseError::UnknownMethod(method) => {
                                    SettingError::UnknownRpcWhitelistMethod(method)
                                }
                            })
                        })?;
                        entries.push(entry);
                        Ok(())
                    })
                    .map_err(|(err_line, kind)| error(path, err_line, kind))?;
                    TomlValue::RpcWhitelist(entries)
                } else if key == "whitelist" {
                    let mut entries = Vec::new();
                    parse_string_array(after_open, line_number, &mut lines, |item, _| {
                        if entries.len() == crate::net_permissions::P2P_WHITELIST_MAX {
                            return Err(ConfigErrorKind::Setting(SettingError::TooManyWhitelists));
                        }
                        let entry = crate::net_permissions::WhitelistEntry::parse(&item).map_err(
                            |reason| {
                                ConfigErrorKind::Setting(SettingError::InvalidWhitelist {
                                    value: item,
                                    reason,
                                })
                            },
                        )?;
                        entries.push(entry);
                        Ok(())
                    })
                    .map_err(|(err_line, kind)| error(path, err_line, kind))?;
                    TomlValue::Whitelist(entries)
                } else if key == "whitebind" {
                    let mut entries = Vec::new();
                    parse_string_array(after_open, line_number, &mut lines, |item, _| {
                        if entries.len() == crate::net_permissions::P2P_WHITEBIND_MAX {
                            return Err(ConfigErrorKind::Setting(SettingError::TooManyWhitebinds));
                        }
                        let entry = crate::net_permissions::WhitebindEntry::parse(&item).map_err(
                            |reason| {
                                ConfigErrorKind::Setting(SettingError::InvalidWhitebind {
                                    value: item,
                                    reason,
                                })
                            },
                        )?;
                        entries.push(entry);
                        Ok(())
                    })
                    .map_err(|(err_line, kind)| error(path, err_line, kind))?;
                    TomlValue::Whitebind(entries)
                } else if let Some(zmq_key) = zmq_endpoint_key(key) {
                    let mut endpoints = Vec::new();
                    parse_string_array(after_open, line_number, &mut lines, |item, _| {
                        if endpoints.len() == crate::zmq::ENDPOINTS_PER_TOPIC_MAX {
                            return Err(ConfigErrorKind::Setting(
                                SettingError::TooManyZmqEndpoints(zmq_key),
                            ));
                        }
                        let address = parse_zmq_address_setting(zmq_key, &item)
                            .map_err(ConfigErrorKind::Setting)?;
                        endpoints.push(address);
                        Ok(())
                    })
                    .map_err(|(err_line, kind)| error(path, err_line, kind))?;
                    TomlValue::ZmqEndpoints(endpoints)
                } else if key == "externalip" {
                    let mut entries = Vec::new();
                    parse_string_array(after_open, line_number, &mut lines, |item, _| {
                        if entries.len() == EXTERNALIP_MAX {
                            return Err(ConfigErrorKind::Setting(SettingError::TooManyExternalIps));
                        }
                        let entry = ExternalIpAddr::parse(&item).ok_or(
                            ConfigErrorKind::Setting(SettingError::InvalidExternalIp(item)),
                        )?;
                        entries.push(entry);
                        Ok(())
                    })
                    .map_err(|(err_line, kind)| error(path, err_line, kind))?;
                    TomlValue::ExternalIp(entries)
                } else {
                    let peer_key = match key {
                        "peer" => Some("peer"),
                        "connect" => Some("connect"),
                        _ => None,
                    };
                    let mut items = Vec::new();
                    parse_string_array(after_open, line_number, &mut lines, |item, line| {
                        if let Some(key) = peer_key {
                            if items.len() == crate::peer_manager::MANUAL_PEERS_MAX {
                                return Err(ConfigErrorKind::Setting(SettingError::TooManyPeers(
                                    key,
                                )));
                            }
                            let endpoint = PeerEndpoint::parse(&item).ok_or(
                                ConfigErrorKind::Setting(SettingError::InvalidPeer {
                                    setting: key,
                                    value: item,
                                }),
                            )?;
                            items.push(Spanned::at(endpoint, SourceSpan::new(source, line)));
                        }
                        Ok(())
                    })
                    .map_err(|(err_line, kind)| error(path, err_line, kind))?;
                    TomlValue::Peers(items)
                }
            } else {
                parse_toml_value(value_text)
                    .ok_or_else(|| error(path, line_number, ConfigErrorKind::Syntax))?
            };
            apply_key(section, key, value, SourceSpan::new(source, line_number))
                .map_err(|kind| error(path, line_number, kind))?;
        }

        if let ParseMode::Included(IncludeMode::Section(network)) = mode {
            if let Some(peers) = &config.global.peers {
                peers
                    .value
                    .check_duplicates(Some(network))
                    .map_err(|err| error(path, err.line.get(), err.value))?;
            }
            config
                .global
                .check_signet_keys(network)
                .map_err(|err| error(path, err.line.get(), err.value))?;
        } else {
            config.validate_sections_at(path)?;
        }
        Ok(config)
    }

    pub fn loaded_paths(&self) -> impl Iterator<Item = &std::path::Path> {
        assert!(self.included_paths.len() <= INCLUDED_FILES_MAX);
        std::iter::once(self.path.as_path())
            .chain(self.included_paths.iter().map(std::path::PathBuf::as_path))
    }

    fn path_for(&self, source: u8) -> &std::path::Path {
        if source == 0 {
            &self.path
        } else {
            let index = usize::from(source - 1);
            assert!(index < self.included_paths.len());
            &self.included_paths[index]
        }
    }

    fn validate_sections_at(&self, path: &std::path::Path) -> Result<(), ConfigError> {
        use crate::chainparams::Network;
        for (network, section) in [
            (None, &self.global),
            (Some(Network::Mainnet), &self.main),
            (Some(Network::Testnet4), &self.testnet4),
            (Some(Network::Signet), &self.signet),
            (Some(Network::Regtest), &self.regtest),
        ] {
            if let Some(peers) = &section.peers {
                peers
                    .value
                    .check_duplicates(network)
                    .map_err(|err| error(path, err.line.get(), err.value))?;
            }
            if let Some(network) = network {
                section
                    .check_signet_keys(network)
                    .map_err(|err| error(path, err.line.get(), err.value))?;
            }
        }
        Ok(())
    }

    fn validate_sections(&self) -> Result<(), ConfigError> {
        use crate::chainparams::Network;
        for (network, section) in [
            (None, &self.global),
            (Some(Network::Mainnet), &self.main),
            (Some(Network::Testnet4), &self.testnet4),
            (Some(Network::Signet), &self.signet),
            (Some(Network::Regtest), &self.regtest),
        ] {
            if let Some(peers) = &section.peers {
                peers
                    .value
                    .check_duplicates(network)
                    .map_err(|err| self.error(err.span(), err.value))?;
            }
            if let Some(network) = network {
                section
                    .check_signet_keys(network)
                    .map_err(|err| self.error(err.span(), err.value))?;
            }
        }
        Ok(())
    }

    pub fn error(&self, span: SourceSpan, kind: ConfigErrorKind) -> ConfigError {
        error(self.path_for(span.source), span.line.get(), kind)
    }

    fn network_section(&self, network: crate::chainparams::Network) -> &Section {
        use crate::chainparams::Network;
        match network {
            Network::Mainnet => &self.main,
            Network::Testnet4 => &self.testnet4,
            Network::Signet | Network::CustomSignet(_) => &self.signet,
            Network::Regtest => &self.regtest,
        }
    }

    fn network_section_mut(&mut self, network: crate::chainparams::Network) -> &mut Section {
        use crate::chainparams::Network;
        match network {
            Network::Mainnet => &mut self.main,
            Network::Testnet4 => &mut self.testnet4,
            Network::Signet | Network::CustomSignet(_) => &mut self.signet,
            Network::Regtest => &mut self.regtest,
        }
    }

    pub fn rpc_whitelist_for(
        &self,
        network: crate::chainparams::Network,
        cli_rpc_auth: Option<&RpcAuthSetting>,
        cli_rpc_cookie: Option<RpcCookieOverride>,
    ) -> Option<Spanned<Vec<crate::rpc::RpcWhitelistEntry>>> {
        let specific = self.network_section(network);
        if let Some(entries) = &specific.rpc_whitelist {
            assert!(entries.value.len() <= crate::rpc::RPC_WHITELIST_MAX);
            return Some(entries.clone());
        }
        if matches!(
            specific.rpc.as_ref().map(|entry| entry.value),
            Some(RpcSetting::Disabled)
        ) {
            return None;
        }
        let mut inherited = self.global.rpc_whitelist.clone()?;
        let before_len = inherited.value.len();
        assert!(before_len <= crate::rpc::RPC_WHITELIST_MAX);
        let auth_cleared = match cli_rpc_auth {
            Some(RpcAuthSetting::Disabled) => true,
            Some(RpcAuthSetting::Users(_)) => false,
            None => matches!(
                specific.rpc_auth.as_ref().map(|entry| &entry.value),
                Some(RpcAuthSetting::Disabled)
            ),
        };
        let has_rpc_auth = match cli_rpc_auth {
            Some(RpcAuthSetting::Users(_)) => true,
            Some(RpcAuthSetting::Disabled) => false,
            None => matches!(
                specific
                    .rpc_auth
                    .as_ref()
                    .or(self.global.rpc_auth.as_ref())
                    .map(|entry| &entry.value),
                Some(RpcAuthSetting::Users(_))
            ),
        };
        let cookie_cleared = match cli_rpc_cookie {
            Some(RpcCookieOverride::Disabled) => true,
            Some(RpcCookieOverride::Path) => false,
            None => matches!(
                specific.rpc_cookie.as_ref().map(|entry| &entry.value),
                Some(RpcCookieSetting::Disabled)
            ),
        };
        if auth_cleared {
            assert!(!has_rpc_auth);
            inherited
                .value
                .retain(|entry| entry.user() == crate::rpc::COOKIE_USER);
            assert!(inherited.value.len() <= before_len);
            assert!(
                inherited
                    .value
                    .iter()
                    .all(|entry| entry.user() == crate::rpc::COOKIE_USER)
            );
        } else if cookie_cleared && has_rpc_auth {
            inherited
                .value
                .retain(|entry| entry.user() != crate::rpc::COOKIE_USER);
            assert!(inherited.value.len() <= before_len);
            assert!(
                inherited
                    .value
                    .iter()
                    .all(|entry| entry.user() != crate::rpc::COOKIE_USER)
            );
        }
        Some(inherited)
    }

    pub fn for_network(&self, network: crate::chainparams::Network) -> Section {
        let mut resolved = self.network_section(network).clone();
        resolved.merge_defaults(self.global.clone(), None);
        resolved
    }
}

fn error(path: &std::path::Path, line: usize, kind: ConfigErrorKind) -> ConfigError {
    ConfigError {
        path: path.to_path_buf(),
        line: Some(line),
        kind,
    }
}

fn has_forbidden_control(line: &str) -> bool {
    line.bytes()
        .any(|byte| byte.is_ascii_control() && byte != b'\t')
}

fn trim_toml_ws(text: &str) -> &str {
    text.trim_matches([' ', '\t'])
}

fn is_trailing_ws_or_comment(text: &str) -> bool {
    let trimmed = text.trim_start_matches([' ', '\t']);
    trimmed.is_empty() || trimmed.starts_with('#')
}

fn parse_toml_value(input: &str) -> Option<TomlValue> {
    if let Some(rest) = input.strip_prefix('"') {
        let (value, trailing) = parse_basic_string_prefix(rest)?;
        return is_trailing_ws_or_comment(trailing).then_some(TomlValue::String(value));
    }
    if let Some(rest) = input.strip_prefix('\'') {
        let (value, trailing) = parse_literal_string_prefix(rest)?;
        return is_trailing_ws_or_comment(trailing).then_some(TomlValue::String(value));
    }
    let token = match input.split_once('#') {
        Some((before, _)) => trim_toml_ws(before),
        None => trim_toml_ws(input),
    };
    match token {
        "true" => Some(TomlValue::Bool(true)),
        "false" => Some(TomlValue::Bool(false)),
        _ => parse_toml_uint(token).map(TomlValue::Integer),
    }
}

fn parse_string_array(
    initial: &str,
    key_line: usize,
    lines: &mut std::iter::Enumerate<std::str::Lines<'_>>,
    mut push: impl FnMut(String, usize) -> Result<(), ConfigErrorKind>,
) -> Result<(), (usize, ConfigErrorKind)> {
    assert!(key_line > 0);
    assert!(key_line <= MAX_CONFIG_BYTES);
    let mut expect_comma_or_close = false;
    let mut line_number = key_line;
    let mut rest = initial;
    loop {
        rest = rest.trim_start_matches([' ', '\t']);
        if rest.is_empty() || rest.starts_with('#') {
            let Some((index, raw_line)) = lines.next() else {
                return Err((line_number, ConfigErrorKind::Syntax));
            };
            line_number = index + 1;
            if has_forbidden_control(raw_line) {
                return Err((line_number, ConfigErrorKind::Syntax));
            }
            rest = raw_line;
            continue;
        }
        if let Some(after_close) = rest.strip_prefix(']') {
            if !is_trailing_ws_or_comment(after_close) {
                return Err((line_number, ConfigErrorKind::Syntax));
            }
            return Ok(());
        }
        if expect_comma_or_close {
            let Some(after_comma) = rest.strip_prefix(',') else {
                return Err((line_number, ConfigErrorKind::Syntax));
            };
            rest = after_comma;
            expect_comma_or_close = false;
            continue;
        }
        let (item, after_item) = if let Some(after_quote) = rest.strip_prefix('"') {
            parse_basic_string_prefix(after_quote).ok_or((line_number, ConfigErrorKind::Syntax))?
        } else if let Some(after_quote) = rest.strip_prefix('\'') {
            parse_literal_string_prefix(after_quote)
                .ok_or((line_number, ConfigErrorKind::Syntax))?
        } else {
            return Err((line_number, ConfigErrorKind::Syntax));
        };
        assert!(after_item.len() < rest.len());
        push(item, line_number).map_err(|kind| (line_number, kind))?;
        rest = after_item;
        expect_comma_or_close = true;
    }
}

fn parse_basic_string_prefix(rest: &str) -> Option<(String, &str)> {
    let mut out = String::new();
    let mut chars = rest.char_indices();
    while let Some((index, ch)) = chars.next() {
        match ch {
            '"' => return Some((out, &rest[index + 1..])),
            '\\' => match chars.next()?.1 {
                '"' => out.push('"'),
                '\\' => out.push('\\'),
                'b' => out.push('\x08'),
                'f' => out.push('\x0c'),
                escape @ ('u' | 'U') => {
                    let width = if escape == 'u' { 4 } else { 8 };
                    let mut code = 0_u32;
                    for _ in 0..width {
                        code = (code << 4) | chars.next()?.1.to_digit(16)?;
                    }
                    if code == 0 {
                        return None;
                    }
                    out.push(char::from_u32(code)?);
                }
                'n' => out.push('\n'),
                'r' => out.push('\r'),
                't' => out.push('\t'),
                _ => return None,
            },
            c => out.push(c),
        }
    }
    None
}

fn parse_literal_string_prefix(rest: &str) -> Option<(String, &str)> {
    let mut out = String::new();
    for (index, ch) in rest.char_indices() {
        match ch {
            '\'' => return Some((out, &rest[index + 1..])),
            c => out.push(c),
        }
    }
    None
}

fn parse_toml_uint(token: &str) -> Option<String> {
    let bytes = token.as_bytes();
    if bytes.is_empty() || !bytes[0].is_ascii_digit() || !bytes[bytes.len() - 1].is_ascii_digit() {
        return None;
    }
    let mut digits = String::with_capacity(bytes.len());
    let mut prev_underscore = false;
    for &byte in bytes {
        if byte == b'_' {
            if prev_underscore {
                return None;
            }
            prev_underscore = true;
        } else if byte.is_ascii_digit() {
            prev_underscore = false;
            digits.push(byte as char);
        } else {
            return None;
        }
    }
    if digits.len() > 1 && digits.starts_with('0') {
        return None;
    }
    digits.parse::<i64>().ok()?;
    Some(digits)
}

fn expect_string(key: &'static str, value: TomlValue) -> Result<String, ConfigErrorKind> {
    match value {
        TomlValue::String(text) => Ok(text),
        _ => Err(ConfigErrorKind::InvalidType {
            key,
            expected: "string",
        }),
    }
}

fn expect_path(key: &'static str, value: TomlValue) -> Result<String, ConfigErrorKind> {
    match value {
        TomlValue::String(text) if text.is_empty() => {
            Err(ConfigErrorKind::Setting(SettingError::EmptyPath(key)))
        }
        TomlValue::String(text) => Ok(text),
        _ => Err(ConfigErrorKind::InvalidType {
            key,
            expected: "string",
        }),
    }
}

fn expect_bool(key: &'static str, value: TomlValue) -> Result<bool, ConfigErrorKind> {
    match value {
        TomlValue::Bool(flag) => Ok(flag),
        _ => Err(ConfigErrorKind::InvalidType {
            key,
            expected: "boolean",
        }),
    }
}

fn expect_integer(key: &'static str, value: TomlValue) -> Result<String, ConfigErrorKind> {
    match value {
        TomlValue::Integer(digits) => Ok(digits),
        _ => Err(ConfigErrorKind::InvalidType {
            key,
            expected: "integer",
        }),
    }
}

fn expect_string_or_integer(
    key: &'static str,
    value: TomlValue,
) -> Result<String, ConfigErrorKind> {
    match value {
        TomlValue::String(text) | TomlValue::Integer(text) => Ok(text),
        TomlValue::Bool(_)
        | TomlValue::Peers(_)
        | TomlValue::OnlyNet(_)
        | TomlValue::SeedNodes(_)
        | TomlValue::RpcAuth(_)
        | TomlValue::RpcAllowIp(_)
        | TomlValue::RpcWhitelist(_)
        | TomlValue::ElectrumLimitExclude(_)
        | TomlValue::Whitelist(_)
        | TomlValue::Whitebind(_)
        | TomlValue::ZmqEndpoints(_)
        | TomlValue::ExternalIp(_)
        | TomlValue::IncludeConf(_) => Err(ConfigErrorKind::InvalidType {
            key,
            expected: "string or integer",
        }),
    }
}

fn set_onlynet(
    section: &mut Section,
    value: TomlValue,
    span: SourceSpan,
) -> Result<(), ConfigErrorKind> {
    let TomlValue::OnlyNet(networks) = value else {
        return Err(ConfigErrorKind::InvalidType {
            key: "onlynet",
            expected: "array of strings",
        });
    };
    if section.onlynet.is_some() {
        return Err(ConfigErrorKind::DuplicateKey("onlynet"));
    }
    let networks = if networks == crate::net::AllowedNetworks::NONE {
        crate::net::AllowedNetworks::ALL
    } else {
        networks
    };
    assert!(networks.ipv4 || networks.ipv6 || networks.onion);
    section.onlynet = Some(Spanned::at(networks, span));
    Ok(())
}

fn set_peers(
    section: &mut Section,
    kind: PeerKind,
    value: TomlValue,
    span: SourceSpan,
) -> Result<(), ConfigErrorKind> {
    let key = kind.key();
    let TomlValue::Peers(entries) = value else {
        return Err(ConfigErrorKind::InvalidType {
            key,
            expected: "array of strings",
        });
    };
    if let Some(previous) = &section.peers {
        return Err(if previous.value.kind == kind {
            ConfigErrorKind::DuplicateKey(key)
        } else {
            ConfigErrorKind::ConflictingKeys("peer", "connect")
        });
    }
    assert!(entries.len() <= crate::peer_manager::MANUAL_PEERS_MAX);
    section.peers = Some(Spanned::at(PeerConfig { kind, entries }, span));
    Ok(())
}

fn expect_seed_nodes(value: TomlValue) -> Result<Vec<crate::net::SeedNode>, ConfigErrorKind> {
    match value {
        TomlValue::SeedNodes(seeds) => Ok(seeds),
        _ => Err(ConfigErrorKind::InvalidType {
            key: "signetseednode",
            expected: "array of strings",
        }),
    }
}

fn expect_rpc_auth(value: TomlValue) -> Result<RpcAuthSetting, ConfigErrorKind> {
    match value {
        TomlValue::RpcAuth(users) if !users.is_empty() => Ok(RpcAuthSetting::Users(users)),
        _ => Err(ConfigErrorKind::InvalidType {
            key: "rpc-auth",
            expected: "non-empty array of strings",
        }),
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum KeyPolarity {
    Positive,
    Negative,
}

trait NegatableSetting {
    fn key_polarity(&self) -> KeyPolarity;
}

impl NegatableSetting for AsmapConfig {
    fn key_polarity(&self) -> KeyPolarity {
        match self {
            Self::File(_) => KeyPolarity::Positive,
            Self::Disabled | Self::Embedded => KeyPolarity::Negative,
        }
    }
}

impl NegatableSetting for ProxySetting {
    fn key_polarity(&self) -> KeyPolarity {
        match self {
            Self::Address(_) => KeyPolarity::Positive,
            Self::Disabled => KeyPolarity::Negative,
        }
    }
}

impl NegatableSetting for ElectrumSetting {
    fn key_polarity(&self) -> KeyPolarity {
        match self {
            Self::Address(_) => KeyPolarity::Positive,
            Self::Disabled => KeyPolarity::Negative,
        }
    }
}

impl NegatableSetting for ElectrumPublicHostSetting {
    fn key_polarity(&self) -> KeyPolarity {
        match self {
            Self::Host(_) => KeyPolarity::Positive,
            Self::Disabled => KeyPolarity::Negative,
        }
    }
}

impl NegatableSetting for ZmqEndpointSetting {
    fn key_polarity(&self) -> KeyPolarity {
        match self {
            Self::Addresses(_) => KeyPolarity::Positive,
            Self::Disabled => KeyPolarity::Negative,
        }
    }
}

impl NegatableSetting for MetricsSetting {
    fn key_polarity(&self) -> KeyPolarity {
        match self {
            Self::Address(_) => KeyPolarity::Positive,
            Self::Disabled => KeyPolarity::Negative,
        }
    }
}

impl NegatableSetting for RpcSetting {
    fn key_polarity(&self) -> KeyPolarity {
        match self {
            Self::Address(_) => KeyPolarity::Positive,
            Self::Disabled => KeyPolarity::Negative,
        }
    }
}

impl NegatableSetting for RpcCookieSetting {
    fn key_polarity(&self) -> KeyPolarity {
        match self {
            Self::Path(_) => KeyPolarity::Positive,
            Self::Disabled => KeyPolarity::Negative,
        }
    }
}

impl NegatableSetting for RpcAuthSetting {
    fn key_polarity(&self) -> KeyPolarity {
        match self {
            Self::Users(_) => KeyPolarity::Positive,
            Self::Disabled => KeyPolarity::Negative,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct NegatableKeys {
    positive: &'static str,
    negative: &'static str,
}

impl NegatableKeys {
    const fn new(positive: &'static str, negative: &'static str) -> Self {
        let positive_bytes = positive.as_bytes();
        let negative_bytes = negative.as_bytes();
        assert!(!positive_bytes.is_empty());
        assert!(negative_bytes.len() == 3 + positive_bytes.len());
        assert!(negative_bytes[0] == b'n');
        assert!(negative_bytes[1] == b'o');
        assert!(negative_bytes[2] == b'-');
        let mut index = 0;
        while index < positive_bytes.len() {
            assert!(negative_bytes[index + 3] == positive_bytes[index]);
            index += 1;
        }
        Self { positive, negative }
    }

    const fn for_polarity(self, polarity: KeyPolarity) -> &'static str {
        match polarity {
            KeyPolarity::Positive => self.positive,
            KeyPolarity::Negative => self.negative,
        }
    }
}

const METRICS_KEYS: NegatableKeys = NegatableKeys::new("metrics", "no-metrics");
const RPC_KEYS: NegatableKeys = NegatableKeys::new("rpc", "no-rpc");
const RPC_COOKIE_KEYS: NegatableKeys = NegatableKeys::new("rpc-cookie", "no-rpc-cookie");
const RPC_AUTH_KEYS: NegatableKeys = NegatableKeys::new("rpc-auth", "no-rpc-auth");
const ELECTRUM_KEYS: NegatableKeys = NegatableKeys::new("electrum", "no-electrum");
const ELECTRUM_TLS_KEYS: NegatableKeys = NegatableKeys::new("electrum-tls", "no-electrum-tls");
const ELECTRUM_WS_KEYS: NegatableKeys = NegatableKeys::new("electrum-ws", "no-electrum-ws");
const ELECTRUM_WSS_KEYS: NegatableKeys = NegatableKeys::new("electrum-wss", "no-electrum-wss");
const ELECTRUM_PUBLIC_HOST_KEYS: NegatableKeys =
    NegatableKeys::new("electrum-public-host", "no-electrum-public-host");
const ASMAP_KEYS: NegatableKeys = NegatableKeys::new("asmap", "no-asmap");
const PROXY_KEYS: NegatableKeys = NegatableKeys::new("proxy", "no-proxy");
const ONION_KEYS: NegatableKeys = NegatableKeys::new("onion", "no-onion");

fn expect_negation_true(key: &'static str, value: TomlValue) -> Result<(), ConfigErrorKind> {
    assert!(key.starts_with("no-"));
    assert!(key.len() > "no-".len());
    if expect_bool(key, value)? {
        Ok(())
    } else {
        Err(ConfigErrorKind::NegationNotTrue(key))
    }
}

fn set_negatable<T: NegatableSetting>(
    slot: &mut Option<Spanned<T>>,
    keys: NegatableKeys,
    key: &str,
    value: T,
    span: SourceSpan,
) -> Result<(), ConfigErrorKind> {
    assert!(span.line.get() <= MAX_CONFIG_BYTES);
    assert_eq!(keys.negative.strip_prefix("no-"), Some(keys.positive));
    let polarity = value.key_polarity();
    assert_eq!(key, keys.for_polarity(polarity));
    match slot.as_ref() {
        None => {
            *slot = Some(Spanned::at(value, span));
            Ok(())
        }
        Some(existing) => match (existing.value.key_polarity(), polarity) {
            (KeyPolarity::Positive, KeyPolarity::Positive) => {
                Err(ConfigErrorKind::DuplicateKey(keys.positive))
            }
            (KeyPolarity::Negative, KeyPolarity::Negative) => {
                Err(ConfigErrorKind::DuplicateKey(keys.negative))
            }
            (KeyPolarity::Positive, KeyPolarity::Negative)
            | (KeyPolarity::Negative, KeyPolarity::Positive) => Err(
                ConfigErrorKind::ConflictingKeys(keys.positive, keys.negative),
            ),
        },
    }
}

fn expect_rpc_allowip(value: TomlValue) -> Result<Vec<crate::rpc::RpcAllowIp>, ConfigErrorKind> {
    match value {
        TomlValue::RpcAllowIp(subnets) => {
            assert!(subnets.len() <= crate::rpc::RPC_ALLOWIP_MAX);
            Ok(subnets)
        }
        _ => Err(ConfigErrorKind::InvalidType {
            key: "rpc-allowip",
            expected: "array of strings",
        }),
    }
}

fn expect_electrum_limit_exclude(
    value: TomlValue,
) -> Result<Vec<crate::electrum::ElectrumLimitExclude>, ConfigErrorKind> {
    match value {
        TomlValue::ElectrumLimitExclude(subnets) => {
            assert!(subnets.len() <= crate::electrum::LIMIT_EXCLUDE_MAX);
            Ok(subnets)
        }
        _ => Err(ConfigErrorKind::InvalidType {
            key: "electrum-limit-exclude",
            expected: "array of strings",
        }),
    }
}

fn expect_rpc_whitelist(
    value: TomlValue,
) -> Result<Vec<crate::rpc::RpcWhitelistEntry>, ConfigErrorKind> {
    match value {
        TomlValue::RpcWhitelist(entries) => {
            assert!(entries.len() <= crate::rpc::RPC_WHITELIST_MAX);
            Ok(entries)
        }
        _ => Err(ConfigErrorKind::InvalidType {
            key: "rpc-whitelist",
            expected: "array of strings",
        }),
    }
}

fn expect_whitelist(
    value: TomlValue,
) -> Result<Vec<crate::net_permissions::WhitelistEntry>, ConfigErrorKind> {
    match value {
        TomlValue::Whitelist(entries) => {
            assert!(entries.len() <= crate::net_permissions::P2P_WHITELIST_MAX);
            Ok(entries)
        }
        _ => Err(ConfigErrorKind::InvalidType {
            key: "whitelist",
            expected: "array of strings",
        }),
    }
}

fn expect_whitebind(
    value: TomlValue,
) -> Result<Vec<crate::net_permissions::WhitebindEntry>, ConfigErrorKind> {
    match value {
        TomlValue::Whitebind(entries) => {
            assert!(entries.len() <= crate::net_permissions::P2P_WHITEBIND_MAX);
            Ok(entries)
        }
        _ => Err(ConfigErrorKind::InvalidType {
            key: "whitebind",
            expected: "array of strings",
        }),
    }
}

fn expect_externalip(value: TomlValue) -> Result<Vec<ExternalIpAddr>, ConfigErrorKind> {
    match value {
        TomlValue::ExternalIp(entries) => {
            assert!(entries.len() <= EXTERNALIP_MAX);
            Ok(entries)
        }
        _ => Err(ConfigErrorKind::InvalidType {
            key: "externalip",
            expected: "array of strings",
        }),
    }
}

fn expect_includeconf(value: TomlValue) -> Result<IncludeConfPaths, ConfigErrorKind> {
    match value {
        TomlValue::String(_) => {
            let path = expect_path("includeconf", value)?;
            IncludeConfPaths::new(vec![path])
        }
        TomlValue::IncludeConf(paths) => IncludeConfPaths::new(paths),
        _ => Err(ConfigErrorKind::InvalidType {
            key: "includeconf",
            expected: "string or non-empty array of strings",
        }),
    }
}

pub fn onlynet_entry<'a>(
    networks: &'a mut crate::net::AllowedNetworks,
    text: &str,
) -> Option<(&'static str, &'a mut bool)> {
    match text {
        "ipv4" => Some(("ipv4", &mut networks.ipv4)),
        "ipv6" => Some(("ipv6", &mut networks.ipv6)),
        "onion" => Some(("onion", &mut networks.onion)),
        _ => None,
    }
}

pub(crate) fn localhost_address(text: &str) -> Option<std::net::SocketAddr> {
    let (host, port) = text.split_once(':')?;
    if !host.eq_ignore_ascii_case("localhost") {
        return None;
    }
    let port = port.parse().ok()?;
    Some(std::net::SocketAddr::from((
        std::net::Ipv4Addr::LOCALHOST,
        port,
    )))
}

pub fn bind_address(text: &str) -> Option<std::net::SocketAddr> {
    if let Ok(port) = text.parse() {
        return Some(std::net::SocketAddr::from((
            std::net::Ipv4Addr::LOCALHOST,
            port,
        )));
    }
    localhost_address(text).or_else(|| text.parse().ok())
}

fn zmq_endpoint_key(key: &str) -> Option<&'static str> {
    match key {
        "zmqpubrawblock" => Some("zmqpubrawblock"),
        "zmqpubhashblock" => Some("zmqpubhashblock"),
        "zmqpubrawtx" => Some("zmqpubrawtx"),
        "zmqpubhashtx" => Some("zmqpubhashtx"),
        "zmqpubsequence" => Some("zmqpubsequence"),
        _ => None,
    }
}

pub fn zmq_bind_address(text: &str) -> Option<crate::zmq::EndpointAddress> {
    if let Some(path) = text
        .strip_prefix("ipc://")
        .or_else(|| text.strip_prefix("unix:"))
    {
        return crate::zmq::IpcPath::new(path).map(crate::zmq::EndpointAddress::Ipc);
    }
    let address = match text.strip_prefix("tcp://") {
        Some(rest) => localhost_address(rest).or_else(|| rest.parse().ok()),
        None => bind_address(text),
    };
    address.map(crate::zmq::EndpointAddress::Tcp)
}

pub fn parse_zmq_address_setting(
    setting: &'static str,
    text: &str,
) -> Result<crate::zmq::EndpointAddress, SettingError> {
    assert!(setting.starts_with("zmqpub"));
    zmq_bind_address(text).ok_or_else(|| SettingError::InvalidZmqAddress {
        setting,
        value: text.to_owned(),
    })
}

pub fn zmq_hwm(text: &str) -> Option<crate::zmq::HighWaterMark> {
    crate::zmq::HighWaterMark::new(text.parse().ok()?)
}

pub fn proxy_address(text: &str) -> Option<std::net::SocketAddr> {
    let address = localhost_address(text).or_else(|| text.parse().ok())?;
    if address.port() == 0 || address.ip().to_canonical().is_unspecified() {
        return None;
    }
    assert_ne!(address.port(), 0);
    assert!(!address.ip().to_canonical().is_unspecified());
    Some(address)
}

fn expect_proxy_address(
    key: &'static str,
    value: TomlValue,
) -> Result<ProxySetting, ConfigErrorKind> {
    let value = expect_string(key, value)?;
    match proxy_address(&value) {
        Some(address) => Ok(ProxySetting::Address(address)),
        None => Err(ConfigErrorKind::Setting(
            SettingError::InvalidProxyAddress {
                setting: key,
                value,
            },
        )),
    }
}

fn expect_address(
    key: &'static str,
    value: TomlValue,
) -> Result<std::net::SocketAddr, ConfigErrorKind> {
    let value = expect_string_or_integer(key, value)?;
    bind_address(&value).ok_or(ConfigErrorKind::Setting(SettingError::InvalidAddress {
        setting: key,
        value,
    }))
}

fn expect_zmq_address(
    key: &'static str,
    value: TomlValue,
) -> Result<ZmqEndpointSetting, ConfigErrorKind> {
    assert!(key.starts_with("zmqpub"));
    match value {
        TomlValue::ZmqEndpoints(endpoints) if !endpoints.is_empty() => {
            assert!(endpoints.len() <= crate::zmq::ENDPOINTS_PER_TOPIC_MAX);
            Ok(ZmqEndpointSetting::Addresses(endpoints))
        }
        TomlValue::String(text) | TomlValue::Integer(text) => {
            let address =
                parse_zmq_address_setting(key, &text).map_err(ConfigErrorKind::Setting)?;
            Ok(ZmqEndpointSetting::Addresses(vec![address]))
        }
        _ => Err(ConfigErrorKind::InvalidType {
            key,
            expected: "string, integer, or non-empty array of strings",
        }),
    }
}

fn expect_zmq_hwm(
    key: &'static str,
    value: TomlValue,
) -> Result<crate::zmq::HighWaterMark, ConfigErrorKind> {
    assert!(key.starts_with("zmqpub"));
    assert!(key.ends_with("hwm"));
    let text = expect_integer(key, value)?;
    zmq_hwm(&text).ok_or(ConfigErrorKind::Setting(SettingError::InvalidZmqHwm {
        setting: key,
        value: text,
    }))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ZmqTopic {
    RawBlock,
    HashBlock,
    RawTx,
    HashTx,
    Sequence,
}

impl ZmqTopic {
    const fn keys(self) -> NegatableKeys {
        match self {
            Self::RawBlock => const { NegatableKeys::new("zmqpubrawblock", "no-zmqpubrawblock") },
            Self::HashBlock => {
                const { NegatableKeys::new("zmqpubhashblock", "no-zmqpubhashblock") }
            }
            Self::RawTx => const { NegatableKeys::new("zmqpubrawtx", "no-zmqpubrawtx") },
            Self::HashTx => const { NegatableKeys::new("zmqpubhashtx", "no-zmqpubhashtx") },
            Self::Sequence => const { NegatableKeys::new("zmqpubsequence", "no-zmqpubsequence") },
        }
    }

    fn slot(self, section: &mut Section) -> &mut Option<Spanned<ZmqEndpointSetting>> {
        match self {
            Self::RawBlock => &mut section.zmqpubrawblock,
            Self::HashBlock => &mut section.zmqpubhashblock,
            Self::RawTx => &mut section.zmqpubrawtx,
            Self::HashTx => &mut section.zmqpubhashtx,
            Self::Sequence => &mut section.zmqpubsequence,
        }
    }
}

fn apply_zmq_key(
    section: &mut Section,
    key: &str,
    topic: ZmqTopic,
    polarity: KeyPolarity,
    value: TomlValue,
    span: SourceSpan,
) -> Result<(), ConfigErrorKind> {
    let keys = topic.keys();
    assert!(keys.positive.starts_with("zmqpub"));
    assert_eq!(key, keys.for_polarity(polarity));
    let setting = match polarity {
        KeyPolarity::Positive => expect_zmq_address(keys.positive, value)?,
        KeyPolarity::Negative => {
            expect_negation_true(keys.negative, value)?;
            ZmqEndpointSetting::Disabled
        }
    };
    assert_eq!(setting.key_polarity(), polarity);
    set_negatable(topic.slot(section), keys, key, setting, span)
}

fn set_once<T>(
    slot: &mut Option<Spanned<T>>,
    key: &'static str,
    value: T,
    span: SourceSpan,
) -> Result<(), ConfigErrorKind> {
    if slot.is_some() {
        return Err(ConfigErrorKind::DuplicateKey(key));
    }
    *slot = Some(Spanned::at(value, span));
    Ok(())
}

fn expect_bytes(key: &'static str, value: TomlValue) -> Result<NonZeroUsize, ConfigErrorKind> {
    let value = expect_integer(key, value)?;
    value.parse().map_err(|_| {
        ConfigErrorKind::Setting(SettingError::InvalidBytes {
            setting: key,
            value,
        })
    })
}

fn expect_prune(value: TomlValue) -> Result<crate::storage::PruneMode, ConfigErrorKind> {
    let value = expect_integer("prune", value)?;
    let Ok(mib) = value.parse::<u64>() else {
        return Err(ConfigErrorKind::Setting(SettingError::InvalidPrune(value)));
    };
    crate::storage::PruneMode::from_mib(mib)
        .ok_or(ConfigErrorKind::Setting(SettingError::InvalidPrune(value)))
}

fn expect_utreexo_proofs_from(value: TomlValue) -> Result<u32, ConfigErrorKind> {
    let value = expect_integer("utreexoproofsfrom", value)?;
    value
        .parse::<u32>()
        .map_err(|_| ConfigErrorKind::Setting(SettingError::InvalidUtreexoProofsFrom(value)))
}

fn apply_key(
    section: &mut Section,
    key: &str,
    value: TomlValue,
    line: SourceSpan,
) -> Result<(), ConfigErrorKind> {
    match key {
        "datadir" => {
            let text = expect_path("datadir", value)?;
            set_once(&mut section.datadir, "datadir", text, line)
        }
        "blockfilterindex" => {
            let flag = expect_bool("blockfilterindex", value)?;
            set_once(
                &mut section.blockfilterindex,
                "blockfilterindex",
                flag,
                line,
            )
        }
        "txindex" => {
            let flag = expect_bool("txindex", value)?;
            set_once(&mut section.txindex, "txindex", flag, line)
        }
        "electrumindex" => {
            let flag = expect_bool("electrumindex", value)?;
            set_once(&mut section.electrumindex, "electrumindex", flag, line)
        }
        "utreexobridge" => {
            let flag = expect_bool("utreexobridge", value)?;
            set_once(&mut section.utreexobridge, "utreexobridge", flag, line)
        }
        "utreexoproofsfrom" => {
            let height = expect_utreexo_proofs_from(value)?;
            set_once(
                &mut section.utreexoproofsfrom,
                "utreexoproofsfrom",
                height,
                line,
            )
        }
        "serve-bspent" => {
            let flag = expect_bool("serve-bspent", value)?;
            set_once(&mut section.serve_bspent, "serve-bspent", flag, line)
        }
        "nursery-bytes" => {
            let bytes = expect_bytes("nursery-bytes", value)?;
            set_once(&mut section.nursery_bytes, "nursery-bytes", bytes, line)
        }
        "prune" => {
            let prune = expect_prune(value)?;
            set_once(&mut section.prune, "prune", prune, line)
        }
        "mempool-bytes" => {
            let bytes = expect_bytes("mempool-bytes", value)?;
            set_once(&mut section.mempool_bytes, "mempool-bytes", bytes, line)
        }
        "metrics" => {
            let address = expect_address(METRICS_KEYS.positive, value)?;
            set_negatable(
                &mut section.metrics,
                METRICS_KEYS,
                key,
                MetricsSetting::Address(address),
                line,
            )
        }
        "no-metrics" => {
            expect_negation_true(METRICS_KEYS.negative, value)?;
            set_negatable(
                &mut section.metrics,
                METRICS_KEYS,
                key,
                MetricsSetting::Disabled,
                line,
            )
        }
        "rpc" => {
            let address = expect_address(RPC_KEYS.positive, value)?;
            set_negatable(
                &mut section.rpc,
                RPC_KEYS,
                key,
                RpcSetting::Address(address),
                line,
            )
        }
        "no-rpc" => {
            expect_negation_true(RPC_KEYS.negative, value)?;
            set_negatable(&mut section.rpc, RPC_KEYS, key, RpcSetting::Disabled, line)
        }
        "rpc-cookie" => {
            let text = expect_path(RPC_COOKIE_KEYS.positive, value)?;
            set_negatable(
                &mut section.rpc_cookie,
                RPC_COOKIE_KEYS,
                key,
                RpcCookieSetting::Path(text),
                line,
            )
        }
        "no-rpc-cookie" => {
            expect_negation_true(RPC_COOKIE_KEYS.negative, value)?;
            set_negatable(
                &mut section.rpc_cookie,
                RPC_COOKIE_KEYS,
                key,
                RpcCookieSetting::Disabled,
                line,
            )
        }
        "rpc-auth" => {
            let setting = expect_rpc_auth(value)?;
            set_negatable(&mut section.rpc_auth, RPC_AUTH_KEYS, key, setting, line)
        }
        "no-rpc-auth" => {
            expect_negation_true(RPC_AUTH_KEYS.negative, value)?;
            set_negatable(
                &mut section.rpc_auth,
                RPC_AUTH_KEYS,
                key,
                RpcAuthSetting::Disabled,
                line,
            )
        }
        "rpc-allowip" => {
            let subnets = expect_rpc_allowip(value)?;
            set_once(&mut section.rpc_allowip, "rpc-allowip", subnets, line)
        }
        "rpc-whitelist" => {
            let entries = expect_rpc_whitelist(value)?;
            set_once(&mut section.rpc_whitelist, "rpc-whitelist", entries, line)
        }
        "rpc-whitelist-default" => {
            let flag = expect_bool("rpc-whitelist-default", value)?;
            set_once(
                &mut section.rpc_whitelist_default,
                "rpc-whitelist-default",
                flag,
                line,
            )
        }
        "rest" => {
            let flag = expect_bool("rest", value)?;
            set_once(&mut section.rest, "rest", flag, line)
        }
        "electrum" => {
            let address = expect_address(ELECTRUM_KEYS.positive, value)?;
            set_negatable(
                &mut section.electrum,
                ELECTRUM_KEYS,
                key,
                ElectrumSetting::Address(address),
                line,
            )
        }
        "no-electrum" => {
            expect_negation_true(ELECTRUM_KEYS.negative, value)?;
            set_negatable(
                &mut section.electrum,
                ELECTRUM_KEYS,
                key,
                ElectrumSetting::Disabled,
                line,
            )
        }
        "electrum-tls" => {
            let address = expect_address(ELECTRUM_TLS_KEYS.positive, value)?;
            set_negatable(
                &mut section.electrum_tls,
                ELECTRUM_TLS_KEYS,
                key,
                ElectrumSetting::Address(address),
                line,
            )
        }
        "no-electrum-tls" => {
            expect_negation_true(ELECTRUM_TLS_KEYS.negative, value)?;
            set_negatable(
                &mut section.electrum_tls,
                ELECTRUM_TLS_KEYS,
                key,
                ElectrumSetting::Disabled,
                line,
            )
        }
        "electrum-tls-cert" => {
            let text = expect_path("electrum-tls-cert", value)?;
            set_once(
                &mut section.electrum_tls_cert,
                "electrum-tls-cert",
                text,
                line,
            )
        }
        "electrum-tls-key" => {
            let text = expect_path("electrum-tls-key", value)?;
            set_once(
                &mut section.electrum_tls_key,
                "electrum-tls-key",
                text,
                line,
            )
        }
        "electrum-ws" => {
            let address = expect_address(ELECTRUM_WS_KEYS.positive, value)?;
            set_negatable(
                &mut section.electrum_ws,
                ELECTRUM_WS_KEYS,
                key,
                ElectrumSetting::Address(address),
                line,
            )
        }
        "no-electrum-ws" => {
            expect_negation_true(ELECTRUM_WS_KEYS.negative, value)?;
            set_negatable(
                &mut section.electrum_ws,
                ELECTRUM_WS_KEYS,
                key,
                ElectrumSetting::Disabled,
                line,
            )
        }
        "electrum-wss" => {
            let address = expect_address(ELECTRUM_WSS_KEYS.positive, value)?;
            set_negatable(
                &mut section.electrum_wss,
                ELECTRUM_WSS_KEYS,
                key,
                ElectrumSetting::Address(address),
                line,
            )
        }
        "no-electrum-wss" => {
            expect_negation_true(ELECTRUM_WSS_KEYS.negative, value)?;
            set_negatable(
                &mut section.electrum_wss,
                ELECTRUM_WSS_KEYS,
                key,
                ElectrumSetting::Disabled,
                line,
            )
        }
        "electrum-wss-cert" => {
            let text = expect_path("electrum-wss-cert", value)?;
            set_once(
                &mut section.electrum_wss_cert,
                "electrum-wss-cert",
                text,
                line,
            )
        }
        "electrum-wss-key" => {
            let text = expect_path("electrum-wss-key", value)?;
            set_once(
                &mut section.electrum_wss_key,
                "electrum-wss-key",
                text,
                line,
            )
        }
        "electrum-public-host" => {
            let text = match value {
                TomlValue::String(text) => text,
                _ => {
                    return Err(ConfigErrorKind::InvalidType {
                        key: ELECTRUM_PUBLIC_HOST_KEYS.positive,
                        expected: "string",
                    });
                }
            };
            let Some(host) = ElectrumPublicHost::new(&text) else {
                return Err(ConfigErrorKind::Setting(
                    SettingError::InvalidElectrumPublicHost(text),
                ));
            };
            set_negatable(
                &mut section.electrum_public_host,
                ELECTRUM_PUBLIC_HOST_KEYS,
                key,
                ElectrumPublicHostSetting::Host(host),
                line,
            )
        }
        "no-electrum-public-host" => {
            expect_negation_true(ELECTRUM_PUBLIC_HOST_KEYS.negative, value)?;
            set_negatable(
                &mut section.electrum_public_host,
                ELECTRUM_PUBLIC_HOST_KEYS,
                key,
                ElectrumPublicHostSetting::Disabled,
                line,
            )
        }
        "electrum-max-connections-per-ip" => {
            let digits = expect_integer("electrum-max-connections-per-ip", value)?;
            let count: NonZeroUsize = digits
                .parse()
                .ok()
                .filter(|count: &NonZeroUsize| count.get() <= crate::electrum::CONNECTIONS_MAX)
                .ok_or(ConfigErrorKind::Setting(
                    SettingError::InvalidElectrumMaxConnectionsPerIp(digits),
                ))?;
            set_once(
                &mut section.electrum_max_connections_per_ip,
                "electrum-max-connections-per-ip",
                count,
                line,
            )
        }
        "electrum-max-subscriptions-per-ip" => {
            let digits = expect_integer("electrum-max-subscriptions-per-ip", value)?;
            let count: NonZeroUsize = digits
                .parse()
                .ok()
                .filter(|count: &NonZeroUsize| {
                    count.get() <= crate::electrum::SUBSCRIPTIONS_PER_IP_MAX_LIMIT
                })
                .ok_or(ConfigErrorKind::Setting(
                    SettingError::InvalidElectrumMaxSubscriptionsPerIp(digits),
                ))?;
            set_once(
                &mut section.electrum_max_subscriptions_per_ip,
                "electrum-max-subscriptions-per-ip",
                count,
                line,
            )
        }
        "electrum-limit-exclude" => {
            let subnets = expect_electrum_limit_exclude(value)?;
            set_once(
                &mut section.electrum_limit_exclude,
                "electrum-limit-exclude",
                subnets,
                line,
            )
        }
        "zmqpubrawblock" => apply_zmq_key(
            section,
            key,
            ZmqTopic::RawBlock,
            KeyPolarity::Positive,
            value,
            line,
        ),
        "no-zmqpubrawblock" => apply_zmq_key(
            section,
            key,
            ZmqTopic::RawBlock,
            KeyPolarity::Negative,
            value,
            line,
        ),
        "zmqpubhashblock" => apply_zmq_key(
            section,
            key,
            ZmqTopic::HashBlock,
            KeyPolarity::Positive,
            value,
            line,
        ),
        "no-zmqpubhashblock" => apply_zmq_key(
            section,
            key,
            ZmqTopic::HashBlock,
            KeyPolarity::Negative,
            value,
            line,
        ),
        "zmqpubrawtx" => apply_zmq_key(
            section,
            key,
            ZmqTopic::RawTx,
            KeyPolarity::Positive,
            value,
            line,
        ),
        "no-zmqpubrawtx" => apply_zmq_key(
            section,
            key,
            ZmqTopic::RawTx,
            KeyPolarity::Negative,
            value,
            line,
        ),
        "zmqpubhashtx" => apply_zmq_key(
            section,
            key,
            ZmqTopic::HashTx,
            KeyPolarity::Positive,
            value,
            line,
        ),
        "no-zmqpubhashtx" => apply_zmq_key(
            section,
            key,
            ZmqTopic::HashTx,
            KeyPolarity::Negative,
            value,
            line,
        ),
        "zmqpubsequence" => apply_zmq_key(
            section,
            key,
            ZmqTopic::Sequence,
            KeyPolarity::Positive,
            value,
            line,
        ),
        "no-zmqpubsequence" => apply_zmq_key(
            section,
            key,
            ZmqTopic::Sequence,
            KeyPolarity::Negative,
            value,
            line,
        ),
        "zmqpubrawblockhwm" => {
            let hwm = expect_zmq_hwm("zmqpubrawblockhwm", value)?;
            set_once(
                &mut section.zmqpubrawblockhwm,
                "zmqpubrawblockhwm",
                hwm,
                line,
            )
        }
        "zmqpubhashblockhwm" => {
            let hwm = expect_zmq_hwm("zmqpubhashblockhwm", value)?;
            set_once(
                &mut section.zmqpubhashblockhwm,
                "zmqpubhashblockhwm",
                hwm,
                line,
            )
        }
        "zmqpubrawtxhwm" => {
            let hwm = expect_zmq_hwm("zmqpubrawtxhwm", value)?;
            set_once(&mut section.zmqpubrawtxhwm, "zmqpubrawtxhwm", hwm, line)
        }
        "zmqpubhashtxhwm" => {
            let hwm = expect_zmq_hwm("zmqpubhashtxhwm", value)?;
            set_once(&mut section.zmqpubhashtxhwm, "zmqpubhashtxhwm", hwm, line)
        }
        "zmqpubsequencehwm" => {
            let hwm = expect_zmq_hwm("zmqpubsequencehwm", value)?;
            set_once(
                &mut section.zmqpubsequencehwm,
                "zmqpubsequencehwm",
                hwm,
                line,
            )
        }
        "v1" => {
            let flag = expect_bool("v1", value)?;
            set_once(&mut section.v1, "v1", flag, line)
        }
        "blocksonly" => {
            let flag = expect_bool("blocksonly", value)?;
            set_once(&mut section.blocksonly, "blocksonly", flag, line)
        }
        "listen" => {
            let flag = expect_bool("listen", value)?;
            set_once(&mut section.listen, "listen", flag, line)
        }
        "listenonion" => {
            let flag = expect_bool("listenonion", value)?;
            set_once(&mut section.listenonion, "listenonion", flag, line)
        }
        "torcontrol" => {
            let text = expect_string("torcontrol", value)?;
            let endpoint = crate::torcontrol::TorControlEndpoint::parse(&text).ok_or(
                ConfigErrorKind::Setting(SettingError::InvalidTorControl(text)),
            )?;
            set_once(&mut section.torcontrol, "torcontrol", endpoint, line)
        }
        "torpassword" => {
            let text = expect_string("torpassword", value)?;
            let password = crate::torcontrol::TorPassword::new(text)
                .ok_or(ConfigErrorKind::Setting(SettingError::InvalidTorPassword))?;
            set_once(&mut section.torpassword, "torpassword", password, line)
        }
        "externalip" => {
            let entries = expect_externalip(value)?;
            set_once(&mut section.externalip, "externalip", entries, line)
        }
        "bind" => {
            let text = expect_string("bind", value)?;
            let addr = P2pBindAddr::parse(&text)
                .ok_or(ConfigErrorKind::Setting(SettingError::InvalidBind(text)))?;
            set_once(&mut section.bind, "bind", addr, line)
        }
        "whitelist" => {
            let entries = expect_whitelist(value)?;
            set_once(&mut section.whitelist, "whitelist", entries, line)
        }
        "whitebind" => {
            let entries = expect_whitebind(value)?;
            set_once(&mut section.whitebind, "whitebind", entries, line)
        }
        "port" => {
            let digits = expect_integer("port", value)?;
            let port = digits
                .parse()
                .map_err(|_| ConfigErrorKind::Setting(SettingError::InvalidPort(digits)))?;
            set_once(&mut section.port, "port", port, line)
        }
        "maxconnections" => {
            let digits = expect_integer("maxconnections", value)?;
            let count: NonZeroUsize = digits
                .parse()
                .ok()
                .filter(|count: &NonZeroUsize| count.get() <= crate::p2p_bounds::PEERS_COUNT_MAX)
                .ok_or(ConfigErrorKind::Setting(
                    SettingError::InvalidMaxConnections(digits),
                ))?;
            set_once(&mut section.maxconnections, "maxconnections", count, line)
        }
        "maxuploadtarget" => {
            let digits = expect_integer("maxuploadtarget", value)?;
            let target = digits
                .parse::<u64>()
                .ok()
                .and_then(crate::peer_control::UploadTarget::from_mib)
                .ok_or(ConfigErrorKind::Setting(
                    SettingError::InvalidMaxUploadTarget(digits),
                ))?;
            set_once(
                &mut section.maxuploadtarget,
                "maxuploadtarget",
                target,
                line,
            )
        }
        "script-threads" => {
            let digits = expect_integer("script-threads", value)?;
            let threads = digits
                .parse()
                .ok()
                .and_then(crate::script_pool::ScriptThreads::new)
                .ok_or(ConfigErrorKind::Setting(
                    SettingError::InvalidScriptThreads(digits),
                ))?;
            set_once(&mut section.script_threads, "script-threads", threads, line)
        }
        "asmap" => {
            let text = expect_path(ASMAP_KEYS.positive, value)?;
            set_negatable(
                &mut section.asmap,
                ASMAP_KEYS,
                key,
                AsmapConfig::File(text),
                line,
            )
        }
        "no-asmap" => {
            let setting = if expect_bool(ASMAP_KEYS.negative, value)? {
                AsmapConfig::Disabled
            } else {
                AsmapConfig::Embedded
            };
            set_negatable(&mut section.asmap, ASMAP_KEYS, key, setting, line)
        }
        "proxy" => {
            let setting = expect_proxy_address(PROXY_KEYS.positive, value)?;
            set_negatable(&mut section.proxy, PROXY_KEYS, key, setting, line)
        }
        "no-proxy" => {
            expect_negation_true(PROXY_KEYS.negative, value)?;
            set_negatable(
                &mut section.proxy,
                PROXY_KEYS,
                key,
                ProxySetting::Disabled,
                line,
            )
        }
        "onion" => {
            let setting = expect_proxy_address(ONION_KEYS.positive, value)?;
            set_negatable(&mut section.onion, ONION_KEYS, key, setting, line)
        }
        "no-onion" => {
            expect_negation_true(ONION_KEYS.negative, value)?;
            set_negatable(
                &mut section.onion,
                ONION_KEYS,
                key,
                ProxySetting::Disabled,
                line,
            )
        }
        "onlynet" => set_onlynet(section, value, line),
        "peer" => set_peers(section, PeerKind::Peer, value, line),
        "connect" => set_peers(section, PeerKind::Connect, value, line),
        "signetchallenge" => {
            let text = expect_string("signetchallenge", value)?;
            let signet = crate::chainparams::SignetConfig::from_hex(&text).map_err(|err| {
                ConfigErrorKind::Setting(SettingError::InvalidSignetChallenge(err))
            })?;
            set_once(&mut section.signet, "signetchallenge", signet, line)
        }
        "signetseednode" => {
            let seeds = expect_seed_nodes(value)?;
            set_once(
                &mut section.signet_seed_nodes,
                "signetseednode",
                seeds,
                line,
            )
        }
        "includeconf" => {
            let paths = expect_includeconf(value)?;
            set_once(&mut section.includeconf, "includeconf", paths, line)
        }
        _ => Err(ConfigErrorKind::UnknownKey(key.to_owned())),
    }
}

#[cfg(any(test, fuzzing))]
#[cfg_attr(false, mutants::skip)]
pub(crate) mod fuzz {
    fn assert_path(text: &str) {
        assert!(!text.is_empty());
        assert!(!text.contains('\0'));
    }

    fn assert_proxy_setting(setting: super::ProxySetting) {
        if let super::ProxySetting::Address(address) = setting {
            assert_ne!(address.port(), 0);
            assert!(!address.ip().to_canonical().is_unspecified());
        }
    }

    fn assert_section_invariants(section: &super::Section, line_count: usize) {
        let super::Section {
            includeconf,
            datadir,
            blockfilterindex,
            txindex,
            electrumindex,
            utreexobridge,
            utreexoproofsfrom,
            serve_bspent,
            nursery_bytes,
            prune,
            mempool_bytes,
            metrics,
            rpc,
            rpc_cookie,
            rpc_auth,
            rpc_allowip,
            rpc_whitelist,
            rpc_whitelist_default,
            rest,
            electrum,
            electrum_tls,
            electrum_tls_cert,
            electrum_tls_key,
            electrum_ws,
            electrum_wss,
            electrum_wss_cert,
            electrum_wss_key,
            electrum_public_host,
            electrum_max_connections_per_ip,
            electrum_max_subscriptions_per_ip,
            electrum_limit_exclude,
            zmqpubrawblock,
            zmqpubhashblock,
            zmqpubrawtx,
            zmqpubhashtx,
            zmqpubsequence,
            zmqpubrawblockhwm,
            zmqpubhashblockhwm,
            zmqpubrawtxhwm,
            zmqpubhashtxhwm,
            zmqpubsequencehwm,
            v1,
            listen,
            listenonion,
            torcontrol,
            torpassword,
            externalip,
            bind,
            whitelist,
            whitebind,
            port,
            maxconnections,
            maxuploadtarget,
            script_threads,
            asmap,
            proxy,
            onion,
            onlynet,
            peers,
            signet,
            signet_seed_nodes,
            blocksonly,
        } = section;
        if let Some(listen) = listen {
            assert!(listen.line.get() <= line_count);
        }
        if let Some(blocksonly) = blocksonly {
            assert!(blocksonly.line.get() <= line_count);
        }
        if let Some(listenonion) = listenonion {
            assert!(listenonion.line.get() <= line_count);
        }
        if let Some(torcontrol) = torcontrol {
            assert!(torcontrol.line.get() <= line_count);
        }
        if let Some(torpassword) = torpassword {
            assert!(torpassword.line.get() <= line_count);
        }
        if let Some(externalip) = externalip {
            assert!(externalip.line.get() <= line_count);
            assert!(externalip.value.len() <= super::EXTERNALIP_MAX);
        }
        if let Some(bind) = bind {
            assert!(bind.line.get() <= line_count);
        }
        if let Some(whitelist) = whitelist {
            assert!(whitelist.line.get() <= line_count);
            assert!(whitelist.value.len() <= crate::net_permissions::P2P_WHITELIST_MAX);
        }
        if let Some(whitebind) = whitebind {
            assert!(whitebind.line.get() <= line_count);
            assert!(whitebind.value.len() <= crate::net_permissions::P2P_WHITEBIND_MAX);
        }
        if let Some(port) = port {
            assert!(port.line.get() <= line_count);
        }
        if let Some(maxconnections) = maxconnections {
            assert!(maxconnections.line.get() <= line_count);
            assert!(maxconnections.value.get() <= crate::p2p_bounds::PEERS_COUNT_MAX);
        }
        if let Some(maxuploadtarget) = maxuploadtarget {
            assert!(maxuploadtarget.line.get() <= line_count);
            assert!(maxuploadtarget.value.mib() <= crate::peer_control::UPLOAD_TARGET_MAX_MIB);
        }
        if let Some(includeconf) = includeconf {
            assert!(includeconf.line.get() <= line_count);
            let paths = includeconf.value.as_slice();
            assert!(!paths.is_empty());
            assert!(paths.len() <= super::INCLUDECONF_MAX);
            for path in paths {
                assert_path(path);
            }
        }
        if let Some(datadir) = datadir {
            assert!(datadir.line.get() <= line_count);
            assert_path(&datadir.value);
        }
        if let Some(blockfilterindex) = blockfilterindex {
            assert!(blockfilterindex.line.get() <= line_count);
        }
        if let Some(txindex) = txindex {
            assert!(txindex.line.get() <= line_count);
        }
        if let Some(electrumindex) = electrumindex {
            assert!(electrumindex.line.get() <= line_count);
        }
        if let Some(utreexobridge) = utreexobridge {
            assert!(utreexobridge.line.get() <= line_count);
        }
        if let Some(utreexoproofsfrom) = utreexoproofsfrom {
            assert!(utreexoproofsfrom.line.get() <= line_count);
        }
        if let Some(serve_bspent) = serve_bspent {
            assert!(serve_bspent.line.get() <= line_count);
        }
        if let Some(nursery_bytes) = nursery_bytes {
            assert!(nursery_bytes.line.get() <= line_count);
            assert!(i64::try_from(nursery_bytes.value.get()).is_ok());
        }
        if let Some(prune) = prune {
            assert!(prune.line.get() <= line_count);
            assert!(i64::try_from(prune.value.mib()).is_ok());
        }
        if let Some(mempool_bytes) = mempool_bytes {
            assert!(mempool_bytes.line.get() <= line_count);
            assert!(i64::try_from(mempool_bytes.value.get()).is_ok());
        }
        if let Some(metrics) = metrics {
            assert!(metrics.line.get() <= line_count);
        }
        if let Some(rpc) = rpc {
            assert!(rpc.line.get() <= line_count);
        }
        if let Some(electrum) = electrum {
            assert!(electrum.line.get() <= line_count);
        }
        if let Some(electrum_tls) = electrum_tls {
            assert!(electrum_tls.line.get() <= line_count);
        }
        if let Some(electrum_tls_cert) = electrum_tls_cert {
            assert!(electrum_tls_cert.line.get() <= line_count);
            assert_path(&electrum_tls_cert.value);
        }
        if let Some(electrum_tls_key) = electrum_tls_key {
            assert!(electrum_tls_key.line.get() <= line_count);
            assert_path(&electrum_tls_key.value);
        }
        if let Some(electrum_ws) = electrum_ws {
            assert!(electrum_ws.line.get() <= line_count);
        }
        if let Some(electrum_wss) = electrum_wss {
            assert!(electrum_wss.line.get() <= line_count);
        }
        if let Some(electrum_wss_cert) = electrum_wss_cert {
            assert!(electrum_wss_cert.line.get() <= line_count);
            assert_path(&electrum_wss_cert.value);
        }
        if let Some(electrum_wss_key) = electrum_wss_key {
            assert!(electrum_wss_key.line.get() <= line_count);
            assert_path(&electrum_wss_key.value);
        }
        if let Some(electrum_public_host) = electrum_public_host {
            assert!(electrum_public_host.line.get() <= line_count);
            if let super::ElectrumPublicHostSetting::Host(host) = &electrum_public_host.value {
                assert_eq!(
                    super::ElectrumPublicHost::new(host.as_str()).as_ref(),
                    Some(host)
                );
            }
        }
        if let Some(electrum_max_connections_per_ip) = electrum_max_connections_per_ip {
            assert!(electrum_max_connections_per_ip.line.get() <= line_count);
            assert!(
                electrum_max_connections_per_ip.value.get() <= crate::electrum::CONNECTIONS_MAX
            );
        }
        if let Some(electrum_max_subscriptions_per_ip) = electrum_max_subscriptions_per_ip {
            assert!(electrum_max_subscriptions_per_ip.line.get() <= line_count);
            assert!(
                electrum_max_subscriptions_per_ip.value.get()
                    <= crate::electrum::SUBSCRIPTIONS_PER_IP_MAX_LIMIT
            );
        }
        if let Some(electrum_limit_exclude) = electrum_limit_exclude {
            assert!(electrum_limit_exclude.line.get() <= line_count);
            assert!(electrum_limit_exclude.value.len() <= crate::electrum::LIMIT_EXCLUDE_MAX);
        }
        if let Some(zmqpubrawblock) = zmqpubrawblock {
            assert!(zmqpubrawblock.line.get() <= line_count);
            if let super::ZmqEndpointSetting::Addresses(addresses) = &zmqpubrawblock.value {
                assert!(!addresses.is_empty());
                assert!(addresses.len() <= crate::zmq::ENDPOINTS_PER_TOPIC_MAX);
            }
        }
        if let Some(zmqpubhashblock) = zmqpubhashblock {
            assert!(zmqpubhashblock.line.get() <= line_count);
            if let super::ZmqEndpointSetting::Addresses(addresses) = &zmqpubhashblock.value {
                assert!(!addresses.is_empty());
                assert!(addresses.len() <= crate::zmq::ENDPOINTS_PER_TOPIC_MAX);
            }
        }
        if let Some(zmqpubrawtx) = zmqpubrawtx {
            assert!(zmqpubrawtx.line.get() <= line_count);
            if let super::ZmqEndpointSetting::Addresses(addresses) = &zmqpubrawtx.value {
                assert!(!addresses.is_empty());
                assert!(addresses.len() <= crate::zmq::ENDPOINTS_PER_TOPIC_MAX);
            }
        }
        if let Some(zmqpubhashtx) = zmqpubhashtx {
            assert!(zmqpubhashtx.line.get() <= line_count);
            if let super::ZmqEndpointSetting::Addresses(addresses) = &zmqpubhashtx.value {
                assert!(!addresses.is_empty());
                assert!(addresses.len() <= crate::zmq::ENDPOINTS_PER_TOPIC_MAX);
            }
        }
        if let Some(zmqpubsequence) = zmqpubsequence {
            assert!(zmqpubsequence.line.get() <= line_count);
            if let super::ZmqEndpointSetting::Addresses(addresses) = &zmqpubsequence.value {
                assert!(!addresses.is_empty());
                assert!(addresses.len() <= crate::zmq::ENDPOINTS_PER_TOPIC_MAX);
            }
        }
        for hwm in [
            zmqpubrawblockhwm,
            zmqpubhashblockhwm,
            zmqpubrawtxhwm,
            zmqpubhashtxhwm,
            zmqpubsequencehwm,
        ]
        .into_iter()
        .flatten()
        {
            assert!(hwm.line.get() <= line_count);
        }
        if let Some(rpc_cookie) = rpc_cookie {
            assert!(rpc_cookie.line.get() <= line_count);
            if let super::RpcCookieSetting::Path(path) = &rpc_cookie.value {
                assert_path(path);
            }
        }
        if let Some(rpc_auth) = rpc_auth {
            assert!(rpc_auth.line.get() <= line_count);
            if let super::RpcAuthSetting::Users(users) = &rpc_auth.value {
                assert!(!users.is_empty());
                assert!(users.len() <= crate::rpc::RPC_AUTH_MAX);
            }
        }
        if let Some(rpc_allowip) = rpc_allowip {
            assert!(rpc_allowip.line.get() <= line_count);
            assert!(rpc_allowip.value.len() <= crate::rpc::RPC_ALLOWIP_MAX);
        }
        if let Some(rpc_whitelist) = rpc_whitelist {
            assert!(rpc_whitelist.line.get() <= line_count);
            assert!(rpc_whitelist.value.len() <= crate::rpc::RPC_WHITELIST_MAX);
        }
        if let Some(rpc_whitelist_default) = rpc_whitelist_default {
            assert!(rpc_whitelist_default.line.get() <= line_count);
        }
        if let Some(rest) = rest {
            assert!(rest.line.get() <= line_count);
        }
        if let Some(v1) = v1 {
            assert!(v1.line.get() <= line_count);
        }
        if let Some(script_threads) = script_threads {
            assert!(script_threads.line.get() <= line_count);
            assert!(script_threads.value.get() <= crate::script_pool::SCRIPT_THREADS_MAX);
        }
        if let Some(asmap) = asmap {
            assert!(asmap.line.get() <= line_count);
            if let super::AsmapConfig::File(path) = &asmap.value {
                assert_path(path);
            }
        }
        if let Some(proxy) = proxy {
            assert!(proxy.line.get() <= line_count);
            assert_proxy_setting(proxy.value);
        }
        if let Some(onion) = onion {
            assert!(onion.line.get() <= line_count);
            assert_proxy_setting(onion.value);
        }
        if let Some(onlynet) = onlynet {
            assert!(onlynet.line.get() <= line_count);
            assert!(onlynet.value.ipv4 || onlynet.value.ipv6 || onlynet.value.onion);
        }
        if let Some(peers) = peers {
            assert!(peers.line.get() <= line_count);
            let entries = &peers.value.entries;
            assert!(entries.len() <= crate::peer_manager::MANUAL_PEERS_MAX);
            for entry in entries {
                assert!(entry.line >= peers.line);
                assert!(entry.line.get() <= line_count);
                assert!(!entry.value.to_string().contains('\0'));
            }
        }
        if let Some(signet) = signet {
            assert!(signet.line.get() <= line_count);
            let challenge = signet.value.challenge().as_slice();
            assert!(!challenge.is_empty());
            assert!(challenge.len() <= crate::chainparams::SIGNET_CHALLENGE_SIZE_MAX);
        }
        if let Some(seeds) = signet_seed_nodes {
            assert!(seeds.line.get() <= line_count);
            assert!(seeds.value.len() <= crate::seeds::SIGNET_SEED_NODES_MAX);
        }
    }

    fn assert_sections_equal_values(left: &super::Section, right: &super::Section) {
        fn value<T>(slot: &Option<super::Spanned<T>>) -> Option<&T> {
            slot.as_ref().map(|entry| &entry.value)
        }
        let super::Section {
            includeconf,
            datadir,
            blockfilterindex,
            txindex,
            electrumindex,
            utreexobridge,
            utreexoproofsfrom,
            serve_bspent,
            nursery_bytes,
            prune,
            mempool_bytes,
            metrics,
            rpc,
            rpc_cookie,
            rpc_auth,
            rpc_allowip,
            rpc_whitelist,
            rpc_whitelist_default,
            rest,
            electrum,
            electrum_tls,
            electrum_tls_cert,
            electrum_tls_key,
            electrum_ws,
            electrum_wss,
            electrum_wss_cert,
            electrum_wss_key,
            electrum_public_host,
            electrum_max_connections_per_ip,
            electrum_max_subscriptions_per_ip,
            electrum_limit_exclude,
            zmqpubrawblock,
            zmqpubhashblock,
            zmqpubrawtx,
            zmqpubhashtx,
            zmqpubsequence,
            zmqpubrawblockhwm,
            zmqpubhashblockhwm,
            zmqpubrawtxhwm,
            zmqpubhashtxhwm,
            zmqpubsequencehwm,
            v1,
            blocksonly,
            listen,
            listenonion,
            torcontrol,
            torpassword,
            externalip,
            bind,
            whitelist,
            whitebind,
            port,
            maxconnections,
            maxuploadtarget,
            script_threads,
            asmap,
            proxy,
            onion,
            onlynet,
            peers,
            signet,
            signet_seed_nodes,
        } = left;
        assert_eq!(value(includeconf), value(&right.includeconf));
        assert_eq!(value(datadir), value(&right.datadir));
        assert_eq!(value(blockfilterindex), value(&right.blockfilterindex));
        assert_eq!(value(txindex), value(&right.txindex));
        assert_eq!(value(electrumindex), value(&right.electrumindex));
        assert_eq!(value(utreexobridge), value(&right.utreexobridge));
        assert_eq!(value(utreexoproofsfrom), value(&right.utreexoproofsfrom));
        assert_eq!(value(serve_bspent), value(&right.serve_bspent));
        assert_eq!(value(nursery_bytes), value(&right.nursery_bytes));
        assert_eq!(value(prune), value(&right.prune));
        assert_eq!(value(mempool_bytes), value(&right.mempool_bytes));
        assert_eq!(value(metrics), value(&right.metrics));
        assert_eq!(value(rpc), value(&right.rpc));
        assert_eq!(value(rpc_cookie), value(&right.rpc_cookie));
        assert_eq!(value(rpc_auth), value(&right.rpc_auth));
        assert_eq!(value(rpc_allowip), value(&right.rpc_allowip));
        assert_eq!(value(rpc_whitelist), value(&right.rpc_whitelist));
        assert_eq!(
            value(rpc_whitelist_default),
            value(&right.rpc_whitelist_default)
        );
        assert_eq!(value(rest), value(&right.rest));
        assert_eq!(value(electrum), value(&right.electrum));
        assert_eq!(value(electrum_tls), value(&right.electrum_tls));
        assert_eq!(value(electrum_tls_cert), value(&right.electrum_tls_cert));
        assert_eq!(value(electrum_tls_key), value(&right.electrum_tls_key));
        assert_eq!(value(electrum_ws), value(&right.electrum_ws));
        assert_eq!(value(electrum_wss), value(&right.electrum_wss));
        assert_eq!(value(electrum_wss_cert), value(&right.electrum_wss_cert));
        assert_eq!(value(electrum_wss_key), value(&right.electrum_wss_key));
        assert_eq!(
            value(electrum_public_host),
            value(&right.electrum_public_host)
        );
        assert_eq!(
            value(electrum_max_connections_per_ip),
            value(&right.electrum_max_connections_per_ip)
        );
        assert_eq!(
            value(electrum_max_subscriptions_per_ip),
            value(&right.electrum_max_subscriptions_per_ip)
        );
        assert_eq!(
            value(electrum_limit_exclude),
            value(&right.electrum_limit_exclude)
        );
        assert_eq!(value(zmqpubrawblock), value(&right.zmqpubrawblock));
        assert_eq!(value(zmqpubhashblock), value(&right.zmqpubhashblock));
        assert_eq!(value(zmqpubrawtx), value(&right.zmqpubrawtx));
        assert_eq!(value(zmqpubhashtx), value(&right.zmqpubhashtx));
        assert_eq!(value(zmqpubsequence), value(&right.zmqpubsequence));
        assert_eq!(value(zmqpubrawblockhwm), value(&right.zmqpubrawblockhwm));
        assert_eq!(value(zmqpubhashblockhwm), value(&right.zmqpubhashblockhwm));
        assert_eq!(value(zmqpubrawtxhwm), value(&right.zmqpubrawtxhwm));
        assert_eq!(value(zmqpubhashtxhwm), value(&right.zmqpubhashtxhwm));
        assert_eq!(value(zmqpubsequencehwm), value(&right.zmqpubsequencehwm));
        assert_eq!(value(v1), value(&right.v1));
        assert_eq!(value(blocksonly), value(&right.blocksonly));
        assert_eq!(value(listen), value(&right.listen));
        assert_eq!(value(listenonion), value(&right.listenonion));
        assert_eq!(value(torcontrol), value(&right.torcontrol));
        assert_eq!(value(torpassword), value(&right.torpassword));
        assert_eq!(value(externalip), value(&right.externalip));
        assert_eq!(value(bind), value(&right.bind));
        assert_eq!(value(whitelist), value(&right.whitelist));
        assert_eq!(value(whitebind), value(&right.whitebind));
        assert_eq!(value(port), value(&right.port));
        assert_eq!(value(maxconnections), value(&right.maxconnections));
        assert_eq!(value(maxuploadtarget), value(&right.maxuploadtarget));
        assert_eq!(value(script_threads), value(&right.script_threads));
        assert_eq!(value(asmap), value(&right.asmap));
        assert_eq!(value(proxy), value(&right.proxy));
        assert_eq!(value(onion), value(&right.onion));
        assert_eq!(value(onlynet), value(&right.onlynet));
        let peer_values = |slot: &Option<super::Spanned<super::PeerConfig>>| {
            slot.as_ref().map(|peers| {
                (
                    peers.value.kind,
                    peers
                        .value
                        .entries
                        .iter()
                        .map(|entry| entry.value.clone())
                        .collect::<Vec<_>>(),
                )
            })
        };
        assert_eq!(peer_values(peers), peer_values(&right.peers));
        assert_eq!(value(signet), value(&right.signet));
        assert_eq!(value(signet_seed_nodes), value(&right.signet_seed_nodes));
    }

    fn assert_configs_equal_values(left: &super::Config, right: &super::Config) {
        assert_eq!(left.path, right.path);
        assert_sections_equal_values(&left.global, &right.global);
        assert_sections_equal_values(&left.main, &right.main);
        assert_sections_equal_values(&left.testnet4, &right.testnet4);
        assert_sections_equal_values(&left.signet, &right.signet);
        assert_sections_equal_values(&left.regtest, &right.regtest);
    }

    fn push_escaped_string(out: &mut String, value: &str) {
        use std::fmt::Write as _;
        assert!(value.len() <= super::MAX_CONFIG_BYTES);
        assert!(!value.contains('\0'));
        let start_len = out.len();
        out.push('"');
        for ch in value.chars() {
            match ch {
                '"' => out.push_str("\\\""),
                '\\' => out.push_str("\\\\"),
                '\x08' => out.push_str("\\b"),
                '\x0c' => out.push_str("\\f"),
                '\n' => out.push_str("\\n"),
                '\r' => out.push_str("\\r"),
                '\t' => out.push_str("\\t"),
                c if c.is_ascii_control() => {
                    write!(out, "\\u{:04x}", u32::from(c)).expect("writing to String cannot fail");
                }
                c => out.push(c),
            }
        }
        out.push('"');
        assert!(out.len() >= start_len + 2);
        assert!(out.as_bytes()[start_len] == b'"');
        assert!(out.ends_with('"'));
    }

    fn push_proxy_setting(out: &mut String, key: &str, setting: super::ProxySetting) {
        match setting {
            super::ProxySetting::Address(address) => {
                out.push_str(key);
                out.push_str(" = ");
                push_escaped_string(out, &address.to_string());
                out.push('\n');
            }
            super::ProxySetting::Disabled => {
                out.push_str("no-");
                out.push_str(key);
                out.push_str(" = true\n");
            }
        }
    }

    fn push_zmq_setting(out: &mut String, key: &str, setting: &super::ZmqEndpointSetting) {
        assert!(key.starts_with("zmqpub"));
        match setting {
            super::ZmqEndpointSetting::Addresses(addresses) => {
                assert!(!addresses.is_empty());
                out.push_str(key);
                out.push_str(" = ");
                if addresses.len() == 1 {
                    push_escaped_string(out, &addresses[0].uri());
                } else {
                    out.push('[');
                    for (index, address) in addresses.iter().enumerate() {
                        if index > 0 {
                            out.push_str(", ");
                        }
                        push_escaped_string(out, &address.uri());
                    }
                    out.push(']');
                }
                out.push('\n');
            }
            super::ZmqEndpointSetting::Disabled => {
                out.push_str("no-");
                out.push_str(key);
                out.push_str(" = true\n");
            }
        }
        assert!(out.ends_with('\n'));
    }

    fn push_onlynet_array(out: &mut String, onlynet: crate::net::AllowedNetworks) {
        assert!(onlynet.ipv4 || onlynet.ipv6 || onlynet.onion);
        out.push_str("onlynet = [");
        let mut first = true;
        for (enabled, name) in [
            (onlynet.ipv4, "\"ipv4\""),
            (onlynet.ipv6, "\"ipv6\""),
            (onlynet.onion, "\"onion\""),
        ] {
            if enabled {
                if !first {
                    out.push_str(", ");
                }
                out.push_str(name);
                first = false;
            }
        }
        out.push_str("]\n");
    }

    fn push_string_array(out: &mut String, peers: &super::PeerConfig) {
        let entries = &peers.entries;
        assert!(entries.len() <= crate::peer_manager::MANUAL_PEERS_MAX);
        out.push_str(peers.kind.key());
        out.push_str(" = [");
        for (index, entry) in entries.iter().enumerate() {
            if index > 0 {
                out.push_str(", ");
            }
            push_escaped_string(out, &entry.value.to_string());
        }
        out.push_str("]\n");
    }

    fn push_section_toml(
        out: &mut String,
        network: Option<crate::chainparams::Network>,
        section: &super::Section,
    ) {
        use crate::chainparams::Network;
        assert!(out.is_empty() || out.ends_with('\n'));
        if let Some(network) = network {
            let name = match network {
                Network::Mainnet => "main",
                Network::Testnet4 => "testnet4",
                Network::Signet | Network::CustomSignet(_) => "signet",
                Network::Regtest => "regtest",
            };
            out.push('[');
            out.push_str(name);
            out.push_str("]\n");
        }
        let super::Section {
            includeconf,
            datadir,
            blockfilterindex,
            txindex,
            electrumindex,
            utreexobridge,
            utreexoproofsfrom,
            serve_bspent,
            nursery_bytes,
            prune,
            mempool_bytes,
            metrics,
            rpc,
            rpc_cookie,
            rpc_auth,
            rpc_allowip,
            rpc_whitelist,
            rpc_whitelist_default,
            rest,
            electrum,
            electrum_tls,
            electrum_tls_cert,
            electrum_tls_key,
            electrum_ws,
            electrum_wss,
            electrum_wss_cert,
            electrum_wss_key,
            electrum_public_host,
            electrum_max_connections_per_ip,
            electrum_max_subscriptions_per_ip,
            electrum_limit_exclude,
            zmqpubrawblock,
            zmqpubhashblock,
            zmqpubrawtx,
            zmqpubhashtx,
            zmqpubsequence,
            zmqpubrawblockhwm,
            zmqpubhashblockhwm,
            zmqpubrawtxhwm,
            zmqpubhashtxhwm,
            zmqpubsequencehwm,
            v1,
            listen,
            listenonion,
            torcontrol,
            torpassword,
            externalip,
            bind,
            whitelist,
            whitebind,
            port,
            maxconnections,
            maxuploadtarget,
            script_threads,
            asmap,
            proxy,
            onion,
            onlynet,
            peers,
            signet,
            signet_seed_nodes,
            blocksonly,
        } = section;
        if let Some(includeconf) = includeconf {
            let paths = includeconf.value.as_slice();
            assert!(!paths.is_empty());
            assert!(paths.len() <= super::INCLUDECONF_MAX);
            out.push_str("includeconf = [");
            for (index, path) in paths.iter().enumerate() {
                if index > 0 {
                    out.push_str(", ");
                }
                push_escaped_string(out, path);
            }
            out.push_str("]\n");
        }
        if let Some(blocksonly) = blocksonly {
            out.push_str(if blocksonly.value {
                "blocksonly = true\n"
            } else {
                "blocksonly = false\n"
            });
        }
        if let Some(listen) = listen {
            out.push_str(if listen.value {
                "listen = true\n"
            } else {
                "listen = false\n"
            });
        }
        if let Some(listenonion) = listenonion {
            out.push_str(if listenonion.value {
                "listenonion = true\n"
            } else {
                "listenonion = false\n"
            });
        }
        if let Some(torcontrol) = torcontrol {
            out.push_str("torcontrol = ");
            push_escaped_string(out, &torcontrol.value.to_string());
            out.push('\n');
        }
        if let Some(torpassword) = torpassword {
            out.push_str("torpassword = ");
            push_escaped_string(out, torpassword.value.as_str());
            out.push('\n');
        }
        if let Some(externalip) = externalip {
            out.push_str("externalip = [");
            for (index, entry) in externalip.value.iter().enumerate() {
                if index > 0 {
                    out.push_str(", ");
                }
                push_escaped_string(out, &entry.to_string());
            }
            out.push_str("]\n");
        }
        if let Some(bind) = bind {
            out.push_str("bind = ");
            let mut text = match (bind.value.ip, bind.value.port) {
                (std::net::IpAddr::V6(ip), Some(port)) => format!("[{ip}]:{port}"),
                (std::net::IpAddr::V6(ip), None) => format!("[{ip}]"),
                (std::net::IpAddr::V4(ip), Some(port)) => format!("{ip}:{port}"),
                (std::net::IpAddr::V4(ip), None) => format!("{ip}"),
            };
            if bind.value.onion {
                text.push_str("=onion");
            }
            push_escaped_string(out, &text);
            out.push('\n');
        }
        if let Some(whitelist) = whitelist {
            out.push_str("whitelist = [");
            for (index, entry) in whitelist.value.iter().enumerate() {
                if index > 0 {
                    out.push_str(", ");
                }
                push_escaped_string(out, &entry.to_string());
            }
            out.push_str("]\n");
        }
        if let Some(whitebind) = whitebind {
            out.push_str("whitebind = [");
            for (index, entry) in whitebind.value.iter().enumerate() {
                if index > 0 {
                    out.push_str(", ");
                }
                push_escaped_string(out, &entry.to_string());
            }
            out.push_str("]\n");
        }
        if let Some(port) = port {
            out.push_str(&format!("port = {}\n", port.value));
        }
        if let Some(maxconnections) = maxconnections {
            out.push_str(&format!("maxconnections = {}\n", maxconnections.value));
        }
        if let Some(maxuploadtarget) = maxuploadtarget {
            out.push_str(&format!(
                "maxuploadtarget = {}\n",
                maxuploadtarget.value.mib()
            ));
        }
        if let Some(datadir) = datadir {
            out.push_str("datadir = ");
            push_escaped_string(out, &datadir.value);
            out.push('\n');
        }
        if let Some(blockfilterindex) = *blockfilterindex {
            out.push_str(if blockfilterindex.value {
                "blockfilterindex = true\n"
            } else {
                "blockfilterindex = false\n"
            });
        }
        if let Some(txindex) = *txindex {
            out.push_str(if txindex.value {
                "txindex = true\n"
            } else {
                "txindex = false\n"
            });
        }
        if let Some(electrumindex) = *electrumindex {
            out.push_str(if electrumindex.value {
                "electrumindex = true\n"
            } else {
                "electrumindex = false\n"
            });
        }
        if let Some(utreexobridge) = *utreexobridge {
            out.push_str(if utreexobridge.value {
                "utreexobridge = true\n"
            } else {
                "utreexobridge = false\n"
            });
        }
        if let Some(utreexoproofsfrom) = utreexoproofsfrom {
            out.push_str("utreexoproofsfrom = ");
            out.push_str(&utreexoproofsfrom.value.to_string());
            out.push('\n');
        }
        if let Some(serve_bspent) = *serve_bspent {
            out.push_str(if serve_bspent.value {
                "serve-bspent = true\n"
            } else {
                "serve-bspent = false\n"
            });
        }
        if let Some(nursery_bytes) = nursery_bytes {
            out.push_str("nursery-bytes = ");
            out.push_str(&nursery_bytes.value.to_string());
            out.push('\n');
        }
        if let Some(prune) = prune {
            out.push_str("prune = ");
            out.push_str(&prune.value.mib().to_string());
            out.push('\n');
        }
        if let Some(mempool_bytes) = mempool_bytes {
            out.push_str("mempool-bytes = ");
            out.push_str(&mempool_bytes.value.to_string());
            out.push('\n');
        }
        if let Some(metrics) = metrics {
            match metrics.value {
                super::MetricsSetting::Address(address) => {
                    out.push_str("metrics = ");
                    push_escaped_string(out, &address.to_string());
                    out.push('\n');
                }
                super::MetricsSetting::Disabled => out.push_str("no-metrics = true\n"),
            }
        }
        if let Some(electrum) = electrum {
            match electrum.value {
                super::ElectrumSetting::Address(address) => {
                    out.push_str("electrum = ");
                    push_escaped_string(out, &address.to_string());
                    out.push('\n');
                }
                super::ElectrumSetting::Disabled => out.push_str("no-electrum = true\n"),
            }
        }
        if let Some(electrum_tls) = electrum_tls {
            match electrum_tls.value {
                super::ElectrumSetting::Address(address) => {
                    out.push_str("electrum-tls = ");
                    push_escaped_string(out, &address.to_string());
                    out.push('\n');
                }
                super::ElectrumSetting::Disabled => out.push_str("no-electrum-tls = true\n"),
            }
        }
        if let Some(electrum_tls_cert) = electrum_tls_cert {
            out.push_str("electrum-tls-cert = ");
            push_escaped_string(out, &electrum_tls_cert.value);
            out.push('\n');
        }
        if let Some(electrum_tls_key) = electrum_tls_key {
            out.push_str("electrum-tls-key = ");
            push_escaped_string(out, &electrum_tls_key.value);
            out.push('\n');
        }
        if let Some(electrum_ws) = electrum_ws {
            match electrum_ws.value {
                super::ElectrumSetting::Address(address) => {
                    out.push_str("electrum-ws = ");
                    push_escaped_string(out, &address.to_string());
                    out.push('\n');
                }
                super::ElectrumSetting::Disabled => out.push_str("no-electrum-ws = true\n"),
            }
        }
        if let Some(electrum_wss) = electrum_wss {
            match electrum_wss.value {
                super::ElectrumSetting::Address(address) => {
                    out.push_str("electrum-wss = ");
                    push_escaped_string(out, &address.to_string());
                    out.push('\n');
                }
                super::ElectrumSetting::Disabled => out.push_str("no-electrum-wss = true\n"),
            }
        }
        if let Some(electrum_wss_cert) = electrum_wss_cert {
            out.push_str("electrum-wss-cert = ");
            push_escaped_string(out, &electrum_wss_cert.value);
            out.push('\n');
        }
        if let Some(electrum_wss_key) = electrum_wss_key {
            out.push_str("electrum-wss-key = ");
            push_escaped_string(out, &electrum_wss_key.value);
            out.push('\n');
        }
        if let Some(electrum_public_host) = electrum_public_host {
            match &electrum_public_host.value {
                super::ElectrumPublicHostSetting::Host(host) => {
                    out.push_str("electrum-public-host = ");
                    push_escaped_string(out, host.as_str());
                    out.push('\n');
                }
                super::ElectrumPublicHostSetting::Disabled => {
                    out.push_str("no-electrum-public-host = true\n");
                }
            }
        }
        if let Some(electrum_max_connections_per_ip) = electrum_max_connections_per_ip {
            out.push_str(&format!(
                "electrum-max-connections-per-ip = {}\n",
                electrum_max_connections_per_ip.value
            ));
        }
        if let Some(electrum_max_subscriptions_per_ip) = electrum_max_subscriptions_per_ip {
            out.push_str(&format!(
                "electrum-max-subscriptions-per-ip = {}\n",
                electrum_max_subscriptions_per_ip.value
            ));
        }
        if let Some(electrum_limit_exclude) = electrum_limit_exclude {
            out.push_str("electrum-limit-exclude = [");
            for (index, subnet) in electrum_limit_exclude.value.iter().enumerate() {
                if index > 0 {
                    out.push_str(", ");
                }
                push_escaped_string(out, &subnet.to_string());
            }
            out.push_str("]\n");
        }
        if let Some(zmqpubrawblock) = zmqpubrawblock {
            push_zmq_setting(out, "zmqpubrawblock", &zmqpubrawblock.value);
        }
        if let Some(zmqpubhashblock) = zmqpubhashblock {
            push_zmq_setting(out, "zmqpubhashblock", &zmqpubhashblock.value);
        }
        if let Some(zmqpubrawtx) = zmqpubrawtx {
            push_zmq_setting(out, "zmqpubrawtx", &zmqpubrawtx.value);
        }
        if let Some(zmqpubhashtx) = zmqpubhashtx {
            push_zmq_setting(out, "zmqpubhashtx", &zmqpubhashtx.value);
        }
        if let Some(zmqpubsequence) = zmqpubsequence {
            push_zmq_setting(out, "zmqpubsequence", &zmqpubsequence.value);
        }
        for (key, slot) in [
            ("zmqpubrawblockhwm", zmqpubrawblockhwm),
            ("zmqpubhashblockhwm", zmqpubhashblockhwm),
            ("zmqpubrawtxhwm", zmqpubrawtxhwm),
            ("zmqpubhashtxhwm", zmqpubhashtxhwm),
            ("zmqpubsequencehwm", zmqpubsequencehwm),
        ] {
            if let Some(hwm) = slot {
                out.push_str(&format!("{key} = {}\n", hwm.value.get()));
            }
        }
        if let Some(rpc) = rpc {
            match rpc.value {
                super::RpcSetting::Address(address) => {
                    out.push_str("rpc = ");
                    push_escaped_string(out, &address.to_string());
                    out.push('\n');
                }
                super::RpcSetting::Disabled => out.push_str("no-rpc = true\n"),
            }
        }
        if let Some(rpc_cookie) = rpc_cookie {
            match &rpc_cookie.value {
                super::RpcCookieSetting::Path(path) => {
                    out.push_str("rpc-cookie = ");
                    push_escaped_string(out, path);
                    out.push('\n');
                }
                super::RpcCookieSetting::Disabled => out.push_str("no-rpc-cookie = true\n"),
            }
        }
        if let Some(rpc_auth) = rpc_auth {
            match &rpc_auth.value {
                super::RpcAuthSetting::Users(users) => {
                    out.push_str("rpc-auth = [");
                    for (index, user) in users.iter().enumerate() {
                        if index > 0 {
                            out.push_str(", ");
                        }
                        push_escaped_string(out, &user.to_text());
                    }
                    out.push_str("]\n");
                }
                super::RpcAuthSetting::Disabled => {
                    out.push_str("no-rpc-auth = true\n");
                }
            }
        }
        if let Some(rpc_allowip) = rpc_allowip {
            out.push_str("rpc-allowip = [");
            for (index, subnet) in rpc_allowip.value.iter().enumerate() {
                if index > 0 {
                    out.push_str(", ");
                }
                push_escaped_string(out, &subnet.to_string());
            }
            out.push_str("]\n");
        }
        if let Some(rpc_whitelist) = rpc_whitelist {
            out.push_str("rpc-whitelist = [");
            for (index, entry) in rpc_whitelist.value.iter().enumerate() {
                if index > 0 {
                    out.push_str(", ");
                }
                push_escaped_string(out, &entry.to_text());
            }
            out.push_str("]\n");
        }
        if let Some(rpc_whitelist_default) = *rpc_whitelist_default {
            out.push_str(if rpc_whitelist_default.value {
                "rpc-whitelist-default = true\n"
            } else {
                "rpc-whitelist-default = false\n"
            });
        }
        if let Some(rest) = *rest {
            out.push_str(if rest.value {
                "rest = true\n"
            } else {
                "rest = false\n"
            });
        }
        if let Some(v1) = *v1 {
            out.push_str(if v1.value {
                "v1 = true\n"
            } else {
                "v1 = false\n"
            });
        }
        if let Some(script_threads) = script_threads {
            out.push_str("script-threads = ");
            out.push_str(&script_threads.value.get().to_string());
            out.push('\n');
        }
        match asmap.as_ref().map(|entry| &entry.value) {
            Some(super::AsmapConfig::File(path)) => {
                out.push_str("asmap = ");
                push_escaped_string(out, path);
                out.push('\n');
            }
            Some(super::AsmapConfig::Disabled) => out.push_str("no-asmap = true\n"),
            Some(super::AsmapConfig::Embedded) => out.push_str("no-asmap = false\n"),
            None => {}
        }
        if let Some(proxy) = proxy {
            push_proxy_setting(out, "proxy", proxy.value);
        }
        if let Some(onion) = onion {
            push_proxy_setting(out, "onion", onion.value);
        }
        if let Some(onlynet) = onlynet {
            push_onlynet_array(out, onlynet.value);
        }
        if let Some(peers) = peers {
            push_string_array(out, &peers.value);
        }
        if let Some(signet) = signet {
            out.push_str("signetchallenge = ");
            push_escaped_string(
                out,
                &crate::json::hex_lower(signet.value.challenge().as_slice()),
            );
            out.push('\n');
        }
        if let Some(seeds) = signet_seed_nodes {
            out.push_str("signetseednode = [");
            for (index, seed) in seeds.value.iter().enumerate() {
                if index > 0 {
                    out.push_str(", ");
                }
                push_escaped_string(out, &seed.to_string());
            }
            out.push_str("]\n");
        }
        assert!(out.is_empty() || out.ends_with('\n'));
    }

    fn serialize_canonical(config: &super::Config) -> String {
        use crate::chainparams::Network;
        let super::Config {
            path: _,
            included_paths,
            global,
            main,
            testnet4,
            signet,
            regtest,
        } = config;
        assert!(included_paths.is_empty());
        let mut out = String::new();
        push_section_toml(&mut out, None, global);
        push_section_toml(&mut out, Some(Network::Mainnet), main);
        push_section_toml(&mut out, Some(Network::Testnet4), testnet4);
        push_section_toml(&mut out, Some(Network::Signet), signet);
        push_section_toml(&mut out, Some(Network::Regtest), regtest);
        assert!(!out.contains('\0'));
        assert!(out.is_empty() || out.ends_with('\n'));
        out
    }

    fn challenge(signet: &Option<super::Spanned<crate::chainparams::SignetConfig>>) -> &[u8] {
        match signet {
            Some(entry) => entry.value.challenge().as_slice(),
            None => &crate::chainparams::SIGNET_CHALLENGE_DEFAULT,
        }
    }

    fn exercise(text: &str, path: &std::path::Path) {
        let parsed = super::Config::parse(text, path);
        if text.len() > super::MAX_CONFIG_BYTES {
            assert_eq!(
                parsed,
                Err(super::ConfigError {
                    path: path.to_path_buf(),
                    line: None,
                    kind: super::ConfigErrorKind::TooLarge,
                })
            );
            return;
        }
        match parsed {
            Ok(config) => {
                assert_eq!(super::Config::parse(text, path), Ok(config.clone()));
                let line_count = text.lines().count();
                assert_section_invariants(&config.global, line_count);
                for (network, specific) in [
                    (crate::chainparams::Network::Mainnet, &config.main),
                    (crate::chainparams::Network::Testnet4, &config.testnet4),
                    (crate::chainparams::Network::Signet, &config.signet),
                    (crate::chainparams::Network::Regtest, &config.regtest),
                ] {
                    assert_section_invariants(specific, line_count);
                    let resolved = config.for_network(network);
                    assert_section_invariants(&resolved, line_count);
                    assert_eq!(
                        resolved.includeconf,
                        specific
                            .includeconf
                            .clone()
                            .or_else(|| config.global.includeconf.clone())
                    );
                    assert_eq!(
                        resolved.datadir,
                        specific
                            .datadir
                            .clone()
                            .or_else(|| config.global.datadir.clone())
                    );
                    assert_eq!(
                        resolved.blockfilterindex,
                        specific.blockfilterindex.or(config.global.blockfilterindex)
                    );
                    assert_eq!(resolved.txindex, specific.txindex.or(config.global.txindex));
                    assert_eq!(
                        resolved.nursery_bytes,
                        specific.nursery_bytes.or(config.global.nursery_bytes)
                    );
                    assert_eq!(
                        resolved.mempool_bytes,
                        specific.mempool_bytes.or(config.global.mempool_bytes)
                    );
                    assert_eq!(resolved.metrics, specific.metrics.or(config.global.metrics));
                    assert_eq!(resolved.rpc, specific.rpc.or(config.global.rpc));
                    let section_disables_rpc = matches!(
                        specific.rpc.as_ref().map(|entry| entry.value),
                        Some(super::RpcSetting::Disabled)
                    );
                    assert_eq!(
                        resolved.rpc_cookie,
                        if section_disables_rpc {
                            specific.rpc_cookie.clone()
                        } else {
                            specific
                                .rpc_cookie
                                .clone()
                                .or_else(|| config.global.rpc_cookie.clone())
                        }
                    );
                    assert_eq!(
                        resolved.rpc_auth,
                        if section_disables_rpc {
                            specific.rpc_auth.clone()
                        } else {
                            specific
                                .rpc_auth
                                .clone()
                                .or_else(|| config.global.rpc_auth.clone())
                        }
                    );
                    assert_eq!(
                        resolved.rpc_allowip,
                        if section_disables_rpc {
                            specific.rpc_allowip.clone()
                        } else {
                            specific
                                .rpc_allowip
                                .clone()
                                .or_else(|| config.global.rpc_allowip.clone())
                        }
                    );
                    let expected_rpc_whitelist = if section_disables_rpc {
                        specific.rpc_whitelist.clone()
                    } else {
                        specific.rpc_whitelist.clone().or_else(|| {
                            config.global.rpc_whitelist.clone().map(|mut inherited| {
                                let auth_cleared = matches!(
                                    specific.rpc_auth.as_ref().map(|entry| &entry.value),
                                    Some(super::RpcAuthSetting::Disabled)
                                );
                                let has_rpc_auth = matches!(
                                    specific
                                        .rpc_auth
                                        .as_ref()
                                        .or(config.global.rpc_auth.as_ref())
                                        .map(|entry| &entry.value),
                                    Some(super::RpcAuthSetting::Users(_))
                                );
                                let cookie_cleared = matches!(
                                    specific.rpc_cookie.as_ref().map(|entry| &entry.value),
                                    Some(super::RpcCookieSetting::Disabled)
                                );
                                if auth_cleared {
                                    inherited
                                        .value
                                        .retain(|entry| entry.user() == crate::rpc::COOKIE_USER);
                                } else if cookie_cleared && has_rpc_auth {
                                    inherited
                                        .value
                                        .retain(|entry| entry.user() != crate::rpc::COOKIE_USER);
                                }
                                inherited
                            })
                        })
                    };
                    assert_eq!(resolved.rpc_whitelist, expected_rpc_whitelist);
                    assert_eq!(
                        resolved.rpc_whitelist_default,
                        if section_disables_rpc {
                            specific.rpc_whitelist_default
                        } else {
                            specific
                                .rpc_whitelist_default
                                .or(config.global.rpc_whitelist_default)
                        }
                    );
                    assert_eq!(
                        resolved.rest,
                        if section_disables_rpc {
                            specific.rest
                        } else {
                            specific.rest.or(config.global.rest)
                        }
                    );
                    assert_eq!(
                        resolved.electrum,
                        specific.electrum.or(config.global.electrum)
                    );
                    assert_eq!(
                        resolved.electrum_tls,
                        specific.electrum_tls.or(config.global.electrum_tls)
                    );
                    let section_disables_electrum_tls = matches!(
                        specific.electrum_tls.map(|entry| entry.value),
                        Some(super::ElectrumSetting::Disabled)
                    );
                    assert_eq!(
                        resolved.electrum_tls_cert,
                        if section_disables_electrum_tls {
                            specific.electrum_tls_cert.clone()
                        } else {
                            specific
                                .electrum_tls_cert
                                .clone()
                                .or_else(|| config.global.electrum_tls_cert.clone())
                        }
                    );
                    assert_eq!(
                        resolved.electrum_tls_key,
                        if section_disables_electrum_tls {
                            specific.electrum_tls_key.clone()
                        } else {
                            specific
                                .electrum_tls_key
                                .clone()
                                .or_else(|| config.global.electrum_tls_key.clone())
                        }
                    );
                    assert_eq!(
                        resolved.electrum_ws,
                        specific.electrum_ws.or(config.global.electrum_ws)
                    );
                    assert_eq!(
                        resolved.electrum_wss,
                        specific.electrum_wss.or(config.global.electrum_wss)
                    );
                    let section_disables_electrum_wss = matches!(
                        specific.electrum_wss.map(|entry| entry.value),
                        Some(super::ElectrumSetting::Disabled)
                    );
                    assert_eq!(
                        resolved.electrum_wss_cert,
                        if section_disables_electrum_wss {
                            specific.electrum_wss_cert.clone()
                        } else {
                            specific
                                .electrum_wss_cert
                                .clone()
                                .or_else(|| config.global.electrum_wss_cert.clone())
                        }
                    );
                    assert_eq!(
                        resolved.electrum_wss_key,
                        if section_disables_electrum_wss {
                            specific.electrum_wss_key.clone()
                        } else {
                            specific
                                .electrum_wss_key
                                .clone()
                                .or_else(|| config.global.electrum_wss_key.clone())
                        }
                    );
                    let section_disables_all_electrum = (matches!(
                        specific.electrum.map(|entry| entry.value),
                        Some(super::ElectrumSetting::Disabled)
                    ) || section_disables_electrum_tls
                        || matches!(
                            specific.electrum_ws.map(|entry| entry.value),
                            Some(super::ElectrumSetting::Disabled)
                        )
                        || section_disables_electrum_wss)
                        && !matches!(
                            resolved.electrum.map(|entry| entry.value),
                            Some(super::ElectrumSetting::Address(_))
                        )
                        && !matches!(
                            resolved.electrum_tls.map(|entry| entry.value),
                            Some(super::ElectrumSetting::Address(_))
                        )
                        && !matches!(
                            resolved.electrum_ws.map(|entry| entry.value),
                            Some(super::ElectrumSetting::Address(_))
                        )
                        && !matches!(
                            resolved.electrum_wss.map(|entry| entry.value),
                            Some(super::ElectrumSetting::Address(_))
                        );
                    assert_eq!(
                        resolved.electrum_public_host,
                        if section_disables_all_electrum {
                            specific.electrum_public_host.clone()
                        } else {
                            specific
                                .electrum_public_host
                                .clone()
                                .or_else(|| config.global.electrum_public_host.clone())
                        }
                    );
                    assert_eq!(
                        resolved.electrum_max_connections_per_ip,
                        if section_disables_all_electrum {
                            specific.electrum_max_connections_per_ip
                        } else {
                            specific
                                .electrum_max_connections_per_ip
                                .or(config.global.electrum_max_connections_per_ip)
                        }
                    );
                    assert_eq!(
                        resolved.electrum_max_subscriptions_per_ip,
                        if section_disables_all_electrum {
                            specific.electrum_max_subscriptions_per_ip
                        } else {
                            specific
                                .electrum_max_subscriptions_per_ip
                                .or(config.global.electrum_max_subscriptions_per_ip)
                        }
                    );
                    assert_eq!(
                        resolved.electrum_limit_exclude,
                        if section_disables_all_electrum {
                            specific.electrum_limit_exclude.clone()
                        } else {
                            specific
                                .electrum_limit_exclude
                                .clone()
                                .or_else(|| config.global.electrum_limit_exclude.clone())
                        }
                    );
                    assert_eq!(
                        resolved.zmqpubrawblock,
                        specific
                            .zmqpubrawblock
                            .clone()
                            .or_else(|| config.global.zmqpubrawblock.clone())
                    );
                    assert_eq!(
                        resolved.zmqpubhashblock,
                        specific
                            .zmqpubhashblock
                            .clone()
                            .or_else(|| config.global.zmqpubhashblock.clone())
                    );
                    assert_eq!(
                        resolved.zmqpubrawtx,
                        specific
                            .zmqpubrawtx
                            .clone()
                            .or_else(|| config.global.zmqpubrawtx.clone())
                    );
                    assert_eq!(
                        resolved.zmqpubhashtx,
                        specific
                            .zmqpubhashtx
                            .clone()
                            .or_else(|| config.global.zmqpubhashtx.clone())
                    );
                    assert_eq!(
                        resolved.zmqpubsequence,
                        specific
                            .zmqpubsequence
                            .clone()
                            .or_else(|| config.global.zmqpubsequence.clone())
                    );
                    assert_eq!(
                        resolved.zmqpubrawblockhwm,
                        specific
                            .zmqpubrawblockhwm
                            .or(config.global.zmqpubrawblockhwm)
                    );
                    assert_eq!(
                        resolved.zmqpubhashblockhwm,
                        specific
                            .zmqpubhashblockhwm
                            .or(config.global.zmqpubhashblockhwm)
                    );
                    assert_eq!(
                        resolved.zmqpubrawtxhwm,
                        specific.zmqpubrawtxhwm.or(config.global.zmqpubrawtxhwm)
                    );
                    assert_eq!(
                        resolved.zmqpubhashtxhwm,
                        specific.zmqpubhashtxhwm.or(config.global.zmqpubhashtxhwm)
                    );
                    assert_eq!(
                        resolved.zmqpubsequencehwm,
                        specific
                            .zmqpubsequencehwm
                            .or(config.global.zmqpubsequencehwm)
                    );
                    assert_eq!(resolved.v1, specific.v1.or(config.global.v1));
                    let section_disables_listen = specific.listen.is_some_and(|entry| !entry.value);
                    let section_has_whitebind = specific
                        .whitebind
                        .as_ref()
                        .is_some_and(|entry| !entry.value.is_empty());
                    let section_enables_via_bind = specific.listen.is_none()
                        && (specific.bind.is_some() || section_has_whitebind);
                    let expected_listen = if section_enables_via_bind
                        && config.global.listen.is_some_and(|entry| !entry.value)
                    {
                        None
                    } else {
                        specific.listen.or(config.global.listen)
                    };
                    assert_eq!(resolved.listen, expected_listen);
                    assert_eq!(
                        resolved.bind,
                        if section_disables_listen {
                            specific.bind
                        } else {
                            specific.bind.or(config.global.bind)
                        }
                    );
                    assert_eq!(
                        resolved.whitelist,
                        specific
                            .whitelist
                            .clone()
                            .or_else(|| config.global.whitelist.clone())
                    );
                    assert_eq!(
                        resolved.whitebind,
                        if section_disables_listen {
                            specific.whitebind.clone()
                        } else {
                            specific
                                .whitebind
                                .clone()
                                .or_else(|| config.global.whitebind.clone())
                        }
                    );
                    assert_eq!(
                        resolved.port,
                        if section_disables_listen {
                            specific.port
                        } else {
                            specific.port.or(config.global.port)
                        }
                    );
                    assert_eq!(
                        resolved.maxconnections,
                        if section_disables_listen {
                            specific.maxconnections
                        } else {
                            specific.maxconnections.or(config.global.maxconnections)
                        }
                    );
                    assert_eq!(
                        resolved.maxuploadtarget,
                        specific.maxuploadtarget.or(config.global.maxuploadtarget)
                    );
                    assert_eq!(
                        resolved.script_threads,
                        specific.script_threads.or(config.global.script_threads)
                    );
                    assert_eq!(
                        resolved.asmap,
                        specific
                            .asmap
                            .clone()
                            .or_else(|| config.global.asmap.clone())
                    );
                    assert_eq!(resolved.proxy, specific.proxy.or(config.global.proxy));
                    assert_eq!(resolved.onion, specific.onion.or(config.global.onion));
                    assert_eq!(resolved.onlynet, specific.onlynet.or(config.global.onlynet));
                    assert_eq!(
                        resolved.peers,
                        specific
                            .peers
                            .clone()
                            .or_else(|| config.global.peers.clone())
                    );
                    let expected_signet = specific
                        .signet
                        .clone()
                        .or_else(|| config.global.signet.clone());
                    assert_eq!(resolved.signet, expected_signet);
                    let expected_seed_nodes = if specific.signet_seed_nodes.is_some() {
                        &specific.signet_seed_nodes
                    } else if challenge(&expected_signet) == challenge(&config.global.signet) {
                        &config.global.signet_seed_nodes
                    } else {
                        &None
                    };
                    assert_eq!(&resolved.signet_seed_nodes, expected_seed_nodes);
                }
                let canonical = serialize_canonical(&config);
                if canonical.len() <= super::MAX_CONFIG_BYTES {
                    let reparsed = super::Config::parse(&canonical, path)
                        .expect("canonical config within size limit must parse");
                    assert_configs_equal_values(&reparsed, &config);
                } else {
                    assert_eq!(
                        super::Config::parse(&canonical, path),
                        Err(super::ConfigError {
                            path: path.to_path_buf(),
                            line: None,
                            kind: super::ConfigErrorKind::TooLarge,
                        })
                    );
                }
            }
            Err(err) => {
                assert_eq!(err.path, path);
                assert_ne!(err.kind, super::ConfigErrorKind::TooLarge);
                assert_ne!(err.kind, super::ConfigErrorKind::InvalidUtf8);
                let message = err.to_string();
                assert!(!message.is_empty());
                assert!(!message.chars().any(char::is_control));
                let line = err
                    .line
                    .expect("parse error within size limit must carry a line number");
                assert!(line >= 1);
                assert!(line <= text.lines().count());
            }
        }
        for mode in [
            super::ParseMode::Included(super::IncludeMode::Global),
            super::ParseMode::Included(super::IncludeMode::Section(
                crate::chainparams::Network::Mainnet,
            )),
        ] {
            match super::Config::parse_with_mode(text, path, mode, 1) {
                Ok(included) => {
                    assert!(included.global.includeconf.is_none());
                    assert!(included.main.includeconf.is_none());
                    assert!(included.testnet4.includeconf.is_none());
                    assert!(included.signet.includeconf.is_none());
                    assert!(included.regtest.includeconf.is_none());
                    if matches!(
                        mode,
                        super::ParseMode::Included(super::IncludeMode::Section(_))
                    ) {
                        assert_eq!(included.main, super::Section::default());
                        assert_eq!(included.testnet4, super::Section::default());
                        assert_eq!(included.signet, super::Section::default());
                        assert_eq!(included.regtest, super::Section::default());
                    }
                }
                Err(err) => {
                    let message = err.to_string();
                    assert!(!message.is_empty());
                    assert!(!message.chars().any(char::is_control));
                }
            }
        }
    }

    pub fn config_toml(data: &[u8]) {
        let path = std::path::Path::new(super::DEFAULT_FILE_NAME);
        let size_check = super::check_size(data.len(), path);
        if data.len() > super::MAX_CONFIG_BYTES {
            assert_eq!(
                size_check,
                Err(super::ConfigError {
                    path: path.to_path_buf(),
                    line: None,
                    kind: super::ConfigErrorKind::TooLarge,
                })
            );
        } else {
            assert_eq!(size_check, Ok(()));
        }
        match std::str::from_utf8(data) {
            Ok(text) => exercise(text, path),
            Err(_) => {
                let err = super::ConfigError {
                    path: path.to_path_buf(),
                    line: None,
                    kind: super::ConfigErrorKind::InvalidUtf8,
                };
                let message = err.to_string();
                assert!(!message.is_empty());
                assert!(!message.chars().any(char::is_control));
                let lossy = String::from_utf8_lossy(data);
                exercise(&lossy, path);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{
        AsmapConfig, Config, ConfigError, ConfigErrorKind, ElectrumSetting, ErrorStyle, LoadError,
        MAX_CONFIG_BYTES, PeerKind, ProxySetting, RpcAuthSetting, SettingError, Spanned,
        ZmqEndpointSetting,
    };
    use crate::chainparams::Network;

    fn parse(text: &str) -> Result<Config, ConfigError> {
        Config::parse(text, std::path::Path::new("elo.toml"))
    }

    fn temp_path(name: &str) -> std::path::PathBuf {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        std::env::temp_dir().join(format!(
            "elo-config-test-{}-{}-{name}",
            std::process::id(),
            nanos
        ))
    }

    #[test]
    fn parses_all_keys_and_network_sections() {
        let toml = "\
# global comment
\t
datadir = \"/var/lib/elo\" # trailing comment
blockfilterindex = true
txindex = true
nursery-bytes = 67_108_864
metrics = \"127.0.0.1:9090\"
rpc = 8332
rpc-cookie = '/run/elo/.cookie'
v1 = true
script-threads = 4
asmap = \"/etc/elo/asmap.dat\"
mempool-bytes = 300_000_000
[main] # mainnet overrides
metrics = 9091
v1 = false

[ testnet4 ]
datadir = '/var/lib/elo-t4'
blockfilterindex = false
txindex = false
no-asmap = true

[signet]
nursery-bytes = 33_554_432
rpc-cookie = \"/run/elo/signet.cookie\"
rpc = \"127.0.0.1:38332\"
rest = true

[regtest]
no-asmap = false
script-threads = 2
mempool-bytes = 5_000_000
";
        let config = parse(toml).unwrap();
        assert_eq!(config.path, std::path::Path::new("elo.toml"));

        let main = config.for_network(Network::Mainnet);
        assert_eq!(
            main.datadir,
            Some(Spanned::new("/var/lib/elo".to_owned(), 3))
        );
        assert_eq!(main.blockfilterindex, Some(Spanned::new(true, 4)));
        assert_eq!(main.txindex, Some(Spanned::new(true, 5)));
        assert_eq!(
            main.nursery_bytes,
            Some(Spanned::new(
                std::num::NonZeroUsize::new(67_108_864).unwrap(),
                6
            ))
        );
        assert_eq!(
            main.mempool_bytes,
            Some(Spanned::new(
                std::num::NonZeroUsize::new(300_000_000).unwrap(),
                13
            ))
        );
        assert_eq!(
            main.metrics,
            Some(Spanned::new(
                super::MetricsSetting::Address(std::net::SocketAddr::from(([127, 0, 0, 1], 9091))),
                15
            ))
        );
        assert_eq!(
            main.rpc,
            Some(Spanned::new(
                super::RpcSetting::Address(std::net::SocketAddr::from(([127, 0, 0, 1], 8332))),
                8
            ))
        );
        assert_eq!(
            main.rpc_cookie,
            Some(Spanned::new(
                super::RpcCookieSetting::Path("/run/elo/.cookie".to_owned()),
                9
            ))
        );
        assert_eq!(main.rest, None);
        assert_eq!(main.v1, Some(Spanned::new(false, 16)));
        assert_eq!(
            main.script_threads,
            Some(Spanned::new(
                crate::script_pool::ScriptThreads::new(4).unwrap(),
                11
            ))
        );
        assert_eq!(
            main.asmap,
            Some(Spanned::new(
                AsmapConfig::File("/etc/elo/asmap.dat".to_owned()),
                12
            ))
        );

        let t4 = config.for_network(Network::Testnet4);
        assert_eq!(
            t4.datadir,
            Some(Spanned::new("/var/lib/elo-t4".to_owned(), 19))
        );
        assert_eq!(t4.blockfilterindex, Some(Spanned::new(false, 20)));
        assert_eq!(t4.txindex, Some(Spanned::new(false, 21)));
        assert_eq!(t4.v1, Some(Spanned::new(true, 10)));
        assert_eq!(t4.asmap, Some(Spanned::new(AsmapConfig::Disabled, 22)));

        let signet = config.for_network(Network::Signet);
        assert_eq!(
            signet.nursery_bytes,
            Some(Spanned::new(
                std::num::NonZeroUsize::new(33_554_432).unwrap(),
                25
            ))
        );
        assert_eq!(
            signet.rpc_cookie,
            Some(Spanned::new(
                super::RpcCookieSetting::Path("/run/elo/signet.cookie".to_owned()),
                26
            ))
        );
        assert_eq!(signet.rest, Some(Spanned::new(true, 28)));
        assert_eq!(
            signet.rpc,
            Some(Spanned::new(
                super::RpcSetting::Address(std::net::SocketAddr::from(([127, 0, 0, 1], 38332))),
                27
            ))
        );

        let regtest = config.for_network(Network::Regtest);
        assert_eq!(regtest.asmap, Some(Spanned::new(AsmapConfig::Embedded, 31)));
        assert_eq!(
            regtest.script_threads,
            Some(Spanned::new(
                crate::script_pool::ScriptThreads::new(2).unwrap(),
                32
            ))
        );
    }

    #[test]
    fn parses_basic_and_literal_strings_with_escapes_hashes_and_equals() {
        let toml = "datadir = \"/tmp/a=b#c\t\\t\\n\\r\\\\\\\"\" # comment\r\nrpc-cookie = '/tmp/raw\\path\t#1=2'\t# comment\r\n";
        let config = parse(toml).unwrap();
        assert_eq!(
            config.global.datadir,
            Some(Spanned::new("/tmp/a=b#c\t\t\n\r\\\"".to_owned(), 1))
        );
        assert_eq!(
            config.global.rpc_cookie,
            Some(Spanned::new(
                super::RpcCookieSetting::Path("/tmp/raw\\path\t#1=2".to_owned()),
                2
            ))
        );
    }

    #[test]
    fn rejects_unknown_sections_and_keys_and_malformed_lines() {
        let err = parse("[mainnet]\nv1 = true\n").unwrap_err();
        assert_eq!(err.line, Some(1));
        assert_eq!(
            err.kind,
            ConfigErrorKind::UnknownSection("mainnet".to_owned())
        );

        let err = parse("unknown = true\n").unwrap_err();
        assert_eq!(err.line, Some(1));
        assert_eq!(err.kind, ConfigErrorKind::UnknownKey("unknown".to_owned()));

        let err = parse("not-a-kv-line\n").unwrap_err();
        assert_eq!(err.line, Some(1));
        assert_eq!(err.kind, ConfigErrorKind::MalformedLine);

        let err = parse("= true\n").unwrap_err();
        assert_eq!(err.line, Some(1));
        assert_eq!(err.kind, ConfigErrorKind::MalformedLine);
    }

    #[test]
    fn rejects_duplicate_sections_keys_and_conflicting_asmap() {
        let err = parse("[main]\nv1 = true\n[main]\n").unwrap_err();
        assert_eq!(err.line, Some(3));
        assert_eq!(
            err.kind,
            ConfigErrorKind::DuplicateSection("main".to_owned())
        );

        let err = parse("v1 = true\nv1 = false\n").unwrap_err();
        assert_eq!(err.line, Some(2));
        assert_eq!(err.kind, ConfigErrorKind::DuplicateKey("v1"));

        let err = parse("asmap = \"/a\"\nasmap = \"/b\"\n").unwrap_err();
        assert_eq!(err.line, Some(2));
        assert_eq!(err.kind, ConfigErrorKind::DuplicateKey("asmap"));

        let err = parse("no-asmap = true\nno-asmap = false\n").unwrap_err();
        assert_eq!(err.line, Some(2));
        assert_eq!(err.kind, ConfigErrorKind::DuplicateKey("no-asmap"));

        let err = parse("no-asmap = false\nno-asmap = true\n").unwrap_err();
        assert_eq!(err.line, Some(2));
        assert_eq!(err.kind, ConfigErrorKind::DuplicateKey("no-asmap"));

        let err = parse("asmap = \"/a\"\nno-asmap = true\n").unwrap_err();
        assert_eq!(err.line, Some(2));
        assert_eq!(
            err.kind,
            ConfigErrorKind::ConflictingKeys("asmap", "no-asmap")
        );

        let err = parse("asmap = \"/a\"\nno-asmap = false\n").unwrap_err();
        assert_eq!(err.line, Some(2));
        assert_eq!(
            err.kind,
            ConfigErrorKind::ConflictingKeys("asmap", "no-asmap")
        );

        let err = parse("no-asmap = false\nasmap = \"/a\"\n").unwrap_err();
        assert_eq!(err.line, Some(2));
        assert_eq!(
            err.kind,
            ConfigErrorKind::ConflictingKeys("asmap", "no-asmap")
        );

        let err = parse("no-asmap = true\nasmap = \"/a\"\n").unwrap_err();
        assert_eq!(err.line, Some(2));
        assert_eq!(
            err.kind,
            ConfigErrorKind::ConflictingKeys("asmap", "no-asmap")
        );

        for (positive, negative) in [
            ("", "no-"),
            ("proxy", "proxy"),
            ("proxy", "no-prox"),
            ("proxy", "no-onion"),
            ("ab", "no-ac"),
            ("ab", "no-cb"),
        ] {
            assert!(
                std::panic::catch_unwind(|| super::NegatableKeys::new(positive, negative)).is_err(),
                "expected invalid key pair ({positive:?}, {negative:?}) to panic"
            );
        }
    }

    #[test]
    fn parses_standard_escapes_and_rejects_invalid_unicode() {
        let config = parse(r#"datadir = "\u03BB\U0001f600\b\f""#).unwrap();
        assert_eq!(
            config.global.datadir,
            Some(Spanned::new("λ😀\x08\x0c".to_owned(), 1))
        );
        for escape in [r"\u123", r"\ud800", r"\U00110000", r"\u0000", r"\uZZZZ"] {
            let text = format!("datadir = \"{escape}\"");
            assert_eq!(parse(&text).unwrap_err().kind, ConfigErrorKind::Syntax);
        }
    }

    #[test]
    fn direct_parse_enforces_the_file_limit_in_bytes() {
        let text = format!("#{} ", "é".repeat(MAX_CONFIG_BYTES / 2 - 1));
        assert_eq!(text.len(), MAX_CONFIG_BYTES);
        assert_eq!(
            parse(&text).unwrap(),
            Config {
                path: std::path::PathBuf::from("elo.toml"),
                ..Config::default()
            }
        );
        assert_eq!(
            parse(&(text + " ")).unwrap_err().kind,
            ConfigErrorKind::TooLarge
        );
    }

    #[test]
    fn rejects_invalid_toml_syntax_and_types() {
        for bad in [
            "# comment\rv1 = true\n",
            "v1 = true # bad\x00\n",
            "[main\x1b]\n",
            "rpc = 9223372036854775808\n",
            "[main\n",
            "[main] extra\n",
            "datadir = \"unclosed\n",
            "datadir = \"ok\" extra\n",
            "datadir = \"bad\\x\"\n",
            "datadir = \"bad\x01\"\n",
            "datadir = 'unclosed\n",
            "datadir = 'ok' extra\n",
            "datadir = 'bad\x01'\n",
            "nursery-bytes = \n",
            "nursery-bytes = _1\n",
            "nursery-bytes = 1_\n",
            "nursery-bytes = 1__0\n",
            "nursery-bytes = 01\n",
            "nursery-bytes = 001\n",
            "nursery-bytes = -5\n",
            "nursery-bytes = 12a\n",
        ] {
            let err = parse(bad).unwrap_err();
            assert_eq!(err.kind, ConfigErrorKind::Syntax, "input={bad:?}");
        }

        assert_eq!(
            parse("datadir = 123\n").unwrap_err().kind,
            ConfigErrorKind::InvalidType {
                key: "datadir",
                expected: "string",
            }
        );
        assert_eq!(
            parse("v1 = 1\n").unwrap_err().kind,
            ConfigErrorKind::InvalidType {
                key: "v1",
                expected: "boolean",
            }
        );
        assert_eq!(
            parse("nursery-bytes = \"64\"\n").unwrap_err().kind,
            ConfigErrorKind::InvalidType {
                key: "nursery-bytes",
                expected: "integer",
            }
        );
        assert_eq!(
            parse("rpc = true\n").unwrap_err().kind,
            ConfigErrorKind::InvalidType {
                key: "rpc",
                expected: "string or integer",
            }
        );
        assert_eq!(
            parse("metrics = false\n").unwrap_err().kind,
            ConfigErrorKind::InvalidType {
                key: "metrics",
                expected: "string or integer",
            }
        );
    }

    #[test]
    fn parses_single_and_multiline_peer_and_connect_arrays() {
        let toml = "\
peer = [
  # comment before first item
  \"127.0.0.1:8333\", # inline comment

  '[::1]:8333',
  \"seed.example.test:8333\", # trailing comma
] # comment after close

[main]
peer = []

[testnet4]
connect = [\"127.0.0.1:48333\", '192.0.2.1:48333'] # single line

[signet]
peer = [\"127.0.0.1:38333\",
  \"127.0.0.2:38333\"
]

[regtest]
connect = [ # comment after open
  \"127.0.0.1:18444\"
  ,
  '127.0.0.2:18444'
]
";
        let config = parse(toml).unwrap();

        let check = |section: &super::Section, key_line, kind, entries: &[(usize, &str)]| {
            let peers = section.peers.as_ref().unwrap();
            assert_eq!(peers.line.get(), key_line);
            assert_eq!(peers.value.kind, kind);
            assert_eq!(peers.value.entries.len(), entries.len());
            for (entry, &(line, text)) in peers.value.entries.iter().zip(entries) {
                assert_eq!(entry.line.get(), line);
                assert_eq!(entry.value.to_string(), text);
            }
        };
        check(
            &config.global,
            1,
            PeerKind::Peer,
            &[
                (3, "127.0.0.1:8333"),
                (5, "[::1]:8333"),
                (6, "seed.example.test:8333"),
            ],
        );
        check(
            &config.for_network(Network::Mainnet),
            10,
            PeerKind::Peer,
            &[],
        );
        check(
            &config.for_network(Network::Testnet4),
            13,
            PeerKind::Connect,
            &[(13, "127.0.0.1:48333"), (13, "192.0.2.1:48333")],
        );
        check(
            &config.for_network(Network::Signet),
            16,
            PeerKind::Peer,
            &[(16, "127.0.0.1:38333"), (17, "127.0.0.2:38333")],
        );
        check(
            &config.for_network(Network::Regtest),
            21,
            PeerKind::Connect,
            &[(22, "127.0.0.1:18444"), (24, "127.0.0.2:18444")],
        );

        let mut strings = Vec::new();
        super::parse_string_array(
            r#""a,b]c#d\"e", 'x,y]z#w']"#,
            1,
            &mut "".lines().enumerate(),
            |item, line| {
                assert_eq!(line, 1);
                strings.push(item);
                Ok(())
            },
        )
        .unwrap();
        assert_eq!(strings, ["a,b]c#d\"e", "x,y]z#w"]);
    }

    #[test]
    fn peer_arrays_validate_each_section_and_defer_global_default_ports() {
        for key in ["peer", "connect"] {
            let eight = (1..=crate::peer_manager::MANUAL_PEERS_MAX)
                .map(|i| format!("'127.0.0.{i}'"))
                .collect::<Vec<_>>()
                .join(", ");
            let config = parse(&format!("[signet]\n{key} = [{eight}]")).unwrap();
            let mode = config
                .signet
                .peers
                .unwrap()
                .value
                .into_mode(Network::Signet)
                .unwrap();
            assert_eq!(mode.targets().len(), crate::peer_manager::MANUAL_PEERS_MAX);
            assert_eq!(mode.is_connect_only(), key == "connect");

            let err = parse(&format!("[signet]\n{key} = [{eight},\n 'example.org']")).unwrap_err();
            assert_eq!(err.line, Some(3));
            assert_eq!(
                err.kind,
                ConfigErrorKind::Setting(SettingError::TooManyPeers(key))
            );

            let err = parse(&format!(
                "[testnet4]\n{key} = ['[::ffff:127.0.0.1]',\n '127.0.0.1:48333']"
            ))
            .unwrap_err();
            assert_eq!(err.line, Some(3));
            assert_eq!(
                err.kind,
                ConfigErrorKind::Setting(SettingError::DuplicatePeer {
                    setting: key,
                    value: "127.0.0.1:48333".to_owned()
                })
            );

            let err = parse(&format!("{key} = ['[::1]',\n '[0:0:0:0:0:0:0:1]']")).unwrap_err();
            assert_eq!(err.line, Some(2));
            assert_eq!(
                err.kind,
                ConfigErrorKind::Setting(SettingError::DuplicatePeer {
                    setting: key,
                    value: "[::1]".to_owned()
                })
            );
        }
        let config = parse("connect = ['localhost',\n 'localhost:8333']").unwrap();
        let peers = config.global.peers.unwrap().value;
        let err = peers.clone().into_mode(Network::Mainnet).unwrap_err();
        assert_eq!(err.line.get(), 2);
        assert_eq!(
            err.value,
            ConfigErrorKind::Setting(SettingError::DuplicatePeer {
                setting: "connect",
                value: "localhost:8333".to_owned()
            })
        );
        let mode = peers.into_mode(Network::Regtest).unwrap();
        assert!(mode.is_connect_only());
        assert_eq!(mode.targets().len(), 2);
        assert_ne!(mode.targets()[0], mode.targets()[1]);
    }

    #[test]
    fn rejects_peer_array_errors_with_accurate_kinds_and_lines() {
        let err = parse("peers = [\"127.0.0.1:18444\"]\n").unwrap_err();
        assert_eq!(err.line, Some(1));
        assert_eq!(err.kind, ConfigErrorKind::UnknownKey("peers".to_owned()));

        let err = parse("peer = \"127.0.0.1:18444\"\n").unwrap_err();
        assert_eq!(err.line, Some(1));
        assert_eq!(
            err.kind,
            ConfigErrorKind::InvalidType {
                key: "peer",
                expected: "array of strings",
            }
        );
        assert!(
            err.to_string()
                .contains("expected array of strings for 'peer'"),
            "{err}"
        );

        let err = parse("connect = 123\n").unwrap_err();
        assert_eq!(err.line, Some(1));
        assert_eq!(
            err.kind,
            ConfigErrorKind::InvalidType {
                key: "connect",
                expected: "array of strings",
            }
        );

        let err = parse("datadir = [\"/tmp/a\"]\n").unwrap_err();
        assert_eq!(err.line, Some(1));
        assert_eq!(
            err.kind,
            ConfigErrorKind::InvalidType {
                key: "datadir",
                expected: "string",
            }
        );

        let err = parse("metrics = [\"127.0.0.1:9090\"]\n").unwrap_err();
        assert_eq!(err.line, Some(1));
        assert_eq!(
            err.kind,
            ConfigErrorKind::InvalidType {
                key: "metrics",
                expected: "string or integer",
            }
        );

        let empty_connect = parse("connect = []\n").unwrap();
        assert_eq!(
            empty_connect
                .for_network(Network::Mainnet)
                .peers
                .unwrap()
                .value
                .into_mode(Network::Mainnet)
                .unwrap(),
            crate::node::PeerMode::Automatic {
                manual_peers: Vec::new(),
            }
        );
        assert_eq!(
            empty_connect
                .for_network(Network::Regtest)
                .peers
                .unwrap()
                .value
                .into_mode(Network::Regtest)
                .unwrap(),
            crate::node::PeerMode::Standalone
        );

        let err =
            parse("peer = [\"127.0.0.1:18444\"]\npeer = [\"127.0.0.2:18444\"]\n").unwrap_err();
        assert_eq!(err.line, Some(2));
        assert_eq!(err.kind, ConfigErrorKind::DuplicateKey("peer"));

        let err = parse("connect = [\"127.0.0.1:18444\"]\nconnect = [\"127.0.0.2:18444\"]\n")
            .unwrap_err();
        assert_eq!(err.line, Some(2));
        assert_eq!(err.kind, ConfigErrorKind::DuplicateKey("connect"));

        let err =
            parse("peer = [\n  \"127.0.0.1:18444\",\n]\nconnect = [\n  \"127.0.0.2:18444\",\n]\n")
                .unwrap_err();
        assert_eq!(err.line, Some(4));
        assert_eq!(
            err.kind,
            ConfigErrorKind::ConflictingKeys("peer", "connect")
        );

        let err =
            parse("connect = [\"127.0.0.1:18444\"]\npeer = [\"127.0.0.2:18444\"]\n").unwrap_err();
        assert_eq!(err.line, Some(2));
        assert_eq!(
            err.kind,
            ConfigErrorKind::ConflictingKeys("peer", "connect")
        );

        for (bad, expected_line) in [
            (
                "peer = [\n  \"127.0.0.1:18444\"\n  \"127.0.0.2:18444\"\n]\n",
                3,
            ),
            ("peer = [\n  123,\n]\n", 2),
            ("peer = [\n  \"127.0.0.1:18444\",\n  true,\n]\n", 3),
            ("peer = [\n  [\"127.0.0.1:18444\"],\n]\n", 2),
            ("peer = [\n  { host = \"127.0.0.1\" },\n]\n", 2),
            ("peer = [,]\n", 1),
            ("peer = [\"a\",, \"b\"]\n", 1),
            ("peer = [\"a\"] extra\n", 1),
            ("peer = [\n  \"a\",\n", 2),
            ("peer = [\n  \"a\",\x01\n]\n", 2),
            ("peer = [\"\\u0000\"]\n", 1),
        ] {
            let err = parse(bad).unwrap_err();
            assert_eq!(err.kind, ConfigErrorKind::Syntax, "input={bad:?}");
            assert_eq!(err.line, Some(expected_line), "input={bad:?}");
        }
    }

    #[test]
    fn loads_required_optional_bounded_and_utf8() {
        let missing = temp_path("missing.toml");
        assert_eq!(super::load_optional(&missing).unwrap(), None);
        assert!(matches!(
            super::load_required(&missing),
            Err(LoadError::Io { .. })
        ));

        let valid = temp_path("valid.toml");
        std::fs::write(&valid, "v1 = true\n").unwrap();
        assert_eq!(
            super::load_required(&valid).unwrap().global.v1,
            Some(Spanned::new(true, 1))
        );
        assert_eq!(
            super::load_optional(&valid).unwrap().unwrap().global.v1,
            Some(Spanned::new(true, 1))
        );
        assert!(matches!(
            super::load_optional(&valid.join("elo.toml")),
            Err(LoadError::Io { .. })
        ));
        std::fs::remove_file(&valid).unwrap();

        let exact_max = temp_path("exact-max.toml");
        std::fs::write(&exact_max, vec![b' '; MAX_CONFIG_BYTES]).unwrap();
        assert_eq!(
            super::load_required(&exact_max).unwrap(),
            Config {
                path: exact_max.clone(),
                ..Config::default()
            }
        );
        std::fs::remove_file(&exact_max).unwrap();

        let too_large = temp_path("too-large.toml");
        std::fs::write(&too_large, vec![b' '; MAX_CONFIG_BYTES + 1]).unwrap();
        assert_eq!(
            super::load_required(&too_large),
            Err(LoadError::Parse(ConfigError {
                path: too_large.clone(),
                line: None,
                kind: ConfigErrorKind::TooLarge,
            }))
        );
        std::fs::remove_file(&too_large).unwrap();

        let bad_utf8 = temp_path("bad-utf8.toml");
        std::fs::write(&bad_utf8, [0xff, 0xfe]).unwrap();
        assert_eq!(
            super::load_required(&bad_utf8),
            Err(LoadError::Parse(ConfigError {
                path: bad_utf8.clone(),
                line: None,
                kind: ConfigErrorKind::InvalidUtf8,
            }))
        );
        std::fs::remove_file(&bad_utf8).unwrap();
    }

    #[test]
    fn formats_semantic_and_cross_option_errors_with_path_line_and_key() {
        struct CliSetting<'a>(&'a SettingError);
        impl std::fmt::Display for CliSetting<'_> {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                self.0.fmt_with(ErrorStyle::Cli, f)
            }
        }

        let path = std::path::PathBuf::from("/etc/elo/elo.toml");
        let render = |line, kind| {
            ConfigError {
                path: path.clone(),
                line: Some(line),
                kind,
            }
            .to_string()
        };
        assert_eq!(
            render(
                2,
                ConfigErrorKind::Setting(SettingError::EmptyPath("datadir"))
            ),
            "/etc/elo/elo.toml:2: key 'datadir' requires a non-empty path"
        );
        assert_eq!(
            render(4, ConfigErrorKind::NegationNotTrue("no-proxy")),
            "/etc/elo/elo.toml:4: 'no-proxy' accepts only 'true' (remove the key to keep the inherited setting)"
        );
        assert_eq!(
            render(
                3,
                ConfigErrorKind::Setting(SettingError::InvalidAddress {
                    setting: "rpc",
                    value: "bad".to_owned(),
                })
            ),
            "/etc/elo/elo.toml:3: invalid address 'bad' for 'rpc' (expected <port> or <ip>:<port>)"
        );
        assert_eq!(
            render(
                3,
                ConfigErrorKind::Setting(SettingError::InvalidZmqAddress {
                    setting: "zmqpubrawblock",
                    value: "ipc://".to_owned(),
                })
            ),
            "/etc/elo/elo.toml:3: invalid address 'ipc://' for 'zmqpubrawblock' (expected <port>, <ip>:<port>, tcp://<ip>:<port>, ipc://<path>, or unix:<path>)"
        );
        assert_eq!(
            render(
                5,
                ConfigErrorKind::Setting(SettingError::InvalidBytes {
                    setting: "nursery-bytes",
                    value: "0".to_owned(),
                })
            ),
            "/etc/elo/elo.toml:5: invalid value '0' for 'nursery-bytes' (expected positive integer)"
        );
        assert_eq!(
            render(
                6,
                ConfigErrorKind::Setting(SettingError::InvalidScriptThreads("999".to_owned()))
            ),
            format!(
                "/etc/elo/elo.toml:6: invalid value '999' for 'script-threads' (expected 1..={})",
                crate::script_pool::SCRIPT_THREADS_MAX
            )
        );
        assert_eq!(
            render(
                7,
                ConfigErrorKind::Setting(SettingError::RequiresDatadir("txindex"))
            ),
            "/etc/elo/elo.toml:7: 'txindex' requires 'datadir'"
        );
        assert_eq!(
            render(
                8,
                ConfigErrorKind::Setting(SettingError::RpcRequiresCredentials)
            ),
            "/etc/elo/elo.toml:8: 'rpc' requires 'datadir', 'rpc-cookie', or 'rpc-auth'"
        );
        assert_eq!(
            render(
                8,
                ConfigErrorKind::Setting(SettingError::RpcAuthRequiresRpc)
            ),
            "/etc/elo/elo.toml:8: 'rpc-auth' requires 'rpc'"
        );
        assert_eq!(
            render(8, ConfigErrorKind::Setting(SettingError::InvalidRpcAuth)),
            "/etc/elo/elo.toml:8: invalid entry for 'rpc-auth' (expected <user>:<salt>$<hash>, with the HMAC-SHA256 hash as 64 hex digits)"
        );
        assert_eq!(
            render(8, ConfigErrorKind::Setting(SettingError::TooManyRpcAuth)),
            "/etc/elo/elo.toml:8: expected at most 16 entries for 'rpc-auth'"
        );
        assert_eq!(
            render(
                9,
                ConfigErrorKind::Setting(SettingError::RpcCookieRequiresRpc)
            ),
            "/etc/elo/elo.toml:9: 'rpc-cookie' requires 'rpc'"
        );
        assert_eq!(
            render(9, ConfigErrorKind::Setting(SettingError::RestRequiresRpc)),
            "/etc/elo/elo.toml:9: 'rest' requires 'rpc'"
        );
        assert_eq!(
            render(
                10,
                ConfigErrorKind::Setting(SettingError::InvalidProxyAddress {
                    setting: "proxy",
                    value: "0.0.0.0:9050".to_owned(),
                })
            ),
            "/etc/elo/elo.toml:10: invalid proxy address '0.0.0.0:9050' for 'proxy' (expected <ip>:<port> or localhost:<port>)"
        );
        assert_eq!(
            render(
                11,
                ConfigErrorKind::Setting(SettingError::InvalidOnlyNet("i2p".to_owned()))
            ),
            "/etc/elo/elo.toml:11: invalid network 'i2p' for 'onlynet' (expected ipv4, ipv6, or onion)"
        );
        assert_eq!(
            render(
                13,
                ConfigErrorKind::Setting(SettingError::StandaloneRequiresRpc)
            ),
            "/etc/elo/elo.toml:13: standalone regtest requires 'rpc' (with 'datadir', 'rpc-cookie', or 'rpc-auth'), 'listen'/'bind', or 'peer'/'connect' to dial a peer"
        );
        assert_eq!(
            render(
                13,
                ConfigErrorKind::Setting(SettingError::NoReachableNetwork)
            ),
            "/etc/elo/elo.toml:13: 'onlynet' with only 'onion' requires 'proxy' or 'onion'"
        );
        assert_eq!(
            render(12, ConfigErrorKind::DuplicateOnlyNet("onion")),
            "/etc/elo/elo.toml:12: duplicate network 'onion' for 'onlynet'"
        );
        assert_eq!(
            render(
                14,
                ConfigErrorKind::Setting(SettingError::PeerNetworkDisabled {
                    setting: "peer",
                    peer: "127.0.0.1:18444".to_owned(),
                    onlynet: ErrorStyle::Cli,
                })
            ),
            "/etc/elo/elo.toml:14: peer '127.0.0.1:18444' for 'peer' is disallowed by '--onlynet'"
        );
        assert_eq!(
            render(
                15,
                ConfigErrorKind::Setting(SettingError::RpcWhitelistDefaultRequiresRpc {
                    enabled: false,
                })
            ),
            "/etc/elo/elo.toml:15: 'rpc-whitelist-default' requires 'rpc'"
        );
        assert_eq!(
            render(
                16,
                ConfigErrorKind::Setting(SettingError::TooManyPeers("connect"))
            ),
            "/etc/elo/elo.toml:16: expected at most 8 peers for 'connect'"
        );
        assert_eq!(
            render(
                17,
                ConfigErrorKind::Setting(SettingError::TooManyRpcAllowIp)
            ),
            format!(
                "/etc/elo/elo.toml:17: expected at most {} entries for 'rpc-allowip'",
                crate::rpc::RPC_ALLOWIP_MAX
            )
        );
        assert_eq!(
            render(
                18,
                ConfigErrorKind::Setting(SettingError::TooManyRpcWhitelist)
            ),
            format!(
                "/etc/elo/elo.toml:18: expected at most {} entries for 'rpc-whitelist'",
                crate::rpc::RPC_WHITELIST_MAX
            )
        );
        assert_eq!(
            render(19, ConfigErrorKind::Setting(SettingError::TooManySeedNodes)),
            format!(
                "/etc/elo/elo.toml:19: expected at most {} seed nodes for 'signetseednode'",
                crate::seeds::SIGNET_SEED_NODES_MAX
            )
        );
        assert_eq!(
            render(
                20,
                ConfigErrorKind::Setting(SettingError::InvalidAddress {
                    setting: "rpc",
                    value: "bad\nval".to_owned(),
                })
            ),
            "/etc/elo/elo.toml:20: invalid address 'bad\\nval' for 'rpc' (expected <port> or <ip>:<port>)"
        );

        assert_eq!(
            CliSetting(&SettingError::RpcWhitelistDefaultRequiresRpc { enabled: true }).to_string(),
            "'--rpc-whitelist-default' requires '--rpc'"
        );
        assert_eq!(
            CliSetting(&SettingError::RpcWhitelistDefaultRequiresRpc { enabled: false })
                .to_string(),
            "'--no-rpc-whitelist-default' requires '--rpc'"
        );
        assert_eq!(
            CliSetting(&SettingError::PeerNetworkDisabled {
                setting: "connect",
                peer: "127.0.0.1:18444".to_owned(),
                onlynet: ErrorStyle::Config,
            })
            .to_string(),
            "peer '127.0.0.1:18444' for '--connect' is disallowed by 'onlynet'"
        );
        assert_eq!(
            CliSetting(&SettingError::InvalidAddress {
                setting: "rpc",
                value: "bad\nval".to_owned(),
            })
            .to_string(),
            "invalid address 'bad\nval' for '--rpc' (expected <port> or <ip>:<port>)"
        );
    }

    #[test]
    fn parses_proxy_onion_and_onlynet_globally_and_per_network() {
        assert_eq!(
            super::proxy_address("127.0.0.1:9050"),
            Some(std::net::SocketAddr::from(([127, 0, 0, 1], 9050)))
        );
        assert_eq!(
            super::proxy_address("[::1]:9050"),
            Some(std::net::SocketAddr::from((
                std::net::Ipv6Addr::LOCALHOST,
                9050
            )))
        );
        assert_eq!(
            super::proxy_address("localhost:9050"),
            Some(std::net::SocketAddr::from(([127, 0, 0, 1], 9050)))
        );
        assert_eq!(
            super::proxy_address("LocalHost:9150"),
            Some(std::net::SocketAddr::from(([127, 0, 0, 1], 9150)))
        );
        for invalid in [
            "9050",
            "localhost",
            "localhost:0",
            "localhost:65536",
            "127.0.0.1:0",
            "0.0.0.0:9050",
            "[::]:9050",
            "[::ffff:0.0.0.0]:9050",
            "example.com:9050",
        ] {
            assert_eq!(super::proxy_address(invalid), None, "input={invalid:?}");
        }

        let toml = "\
proxy = \"localhost:9050\"
onion = \"127.0.0.1:9150\"
onlynet = [\"ipv4\", \"ipv6\"]

[main]
proxy = \"LOCALHOST:9051\"
onlynet = [
  # tor only on mainnet
  \"onion\",
]

[testnet4]
onion = \"[::1]:9151\"
onlynet = [\"ipv4\", \"ipv6\", \"onion\"]

[signet]
proxy = \"127.0.0.1:9250\"

[regtest]
onlynet = [\"ipv4\"]
";
        let config = parse(toml).unwrap();

        let main = config.for_network(Network::Mainnet);
        assert_eq!(
            main.proxy,
            Some(Spanned::new(
                ProxySetting::Address(std::net::SocketAddr::from(([127, 0, 0, 1], 9051))),
                6
            ))
        );
        assert_eq!(
            main.onion,
            Some(Spanned::new(
                ProxySetting::Address(std::net::SocketAddr::from(([127, 0, 0, 1], 9150))),
                2
            ))
        );
        assert_eq!(
            main.onlynet,
            Some(Spanned::new(
                crate::net::AllowedNetworks {
                    ipv4: false,
                    ipv6: false,
                    onion: true,
                },
                7
            ))
        );

        let t4 = config.for_network(Network::Testnet4);
        assert_eq!(
            t4.proxy,
            Some(Spanned::new(
                ProxySetting::Address(std::net::SocketAddr::from(([127, 0, 0, 1], 9050))),
                1
            ))
        );
        assert_eq!(
            t4.onion,
            Some(Spanned::new(
                ProxySetting::Address(std::net::SocketAddr::from((
                    std::net::Ipv6Addr::LOCALHOST,
                    9151
                ))),
                13
            ))
        );
        assert_eq!(
            t4.onlynet,
            Some(Spanned::new(crate::net::AllowedNetworks::ALL, 14))
        );

        let signet = config.for_network(Network::Signet);
        assert_eq!(
            signet.proxy,
            Some(Spanned::new(
                ProxySetting::Address(std::net::SocketAddr::from(([127, 0, 0, 1], 9250))),
                17
            ))
        );
        assert_eq!(
            signet.onlynet,
            Some(Spanned::new(
                crate::net::AllowedNetworks {
                    ipv4: true,
                    ipv6: true,
                    onion: false,
                },
                3
            ))
        );

        let regtest = config.for_network(Network::Regtest);
        assert_eq!(
            regtest.onlynet,
            Some(Spanned::new(
                crate::net::AllowedNetworks {
                    ipv4: true,
                    ipv6: false,
                    onion: false,
                },
                20
            ))
        );
    }

    #[test]
    fn no_proxy_and_no_onion_override_the_global_address() {
        let config = parse(
            "\
proxy = \"127.0.0.1:9050\"
onion = \"127.0.0.1:9150\"
[testnet4]
no-proxy = true
[signet]
no-onion = true
[regtest]
no-proxy = true
no-onion = true
",
        )
        .unwrap();
        let address = |port, line| {
            let socket = std::net::SocketAddr::from(([127, 0, 0, 1], port));
            Some(Spanned::new(ProxySetting::Address(socket), line))
        };
        let disabled = |line| Some(Spanned::new(ProxySetting::Disabled, line));
        for (network, proxy, onion) in [
            (Network::Mainnet, address(9050, 1), address(9150, 2)),
            (Network::Testnet4, disabled(4), address(9150, 2)),
            (Network::Signet, address(9050, 1), disabled(6)),
            (Network::Regtest, disabled(8), disabled(9)),
        ] {
            let section = config.for_network(network);
            assert_eq!(section.proxy, proxy, "{network:?}");
            assert_eq!(section.onion, onion, "{network:?}");
        }

        let config = parse(
            "no-proxy = true\nno-onion = true\n[main]\nproxy = \"127.0.0.1:9050\"\nonion = \"127.0.0.1:9150\"\n",
        )
        .unwrap();
        let main = config.for_network(Network::Mainnet);
        assert_eq!(main.proxy, address(9050, 4));
        assert_eq!(main.onion, address(9150, 5));
    }

    #[test]
    fn rejects_conflicting_repeated_and_false_proxy_negations() {
        for (key, negation) in [("proxy", "no-proxy"), ("onion", "no-onion")] {
            let set = format!("{key} = \"127.0.0.1:9050\"\n");
            let clear = format!("{negation} = true\n");
            for (text, kind) in [
                (
                    format!("{set}{clear}"),
                    ConfigErrorKind::ConflictingKeys(key, negation),
                ),
                (
                    format!("{clear}{set}"),
                    ConfigErrorKind::ConflictingKeys(key, negation),
                ),
                (
                    format!("{clear}{clear}"),
                    ConfigErrorKind::DuplicateKey(negation),
                ),
                (
                    format!("\n{negation} = false\n"),
                    ConfigErrorKind::NegationNotTrue(negation),
                ),
                (
                    format!("\n{negation} = \"true\"\n"),
                    ConfigErrorKind::InvalidType {
                        key: negation,
                        expected: "boolean",
                    },
                ),
            ] {
                let err = parse(&text).unwrap_err();
                assert_eq!(err.line, Some(2), "{text:?}");
                assert_eq!(err.kind, kind, "{text:?}");
            }
        }
    }

    #[test]
    fn rejects_invalid_proxy_onion_and_onlynet_config_values() {
        for key in ["proxy", "onion"] {
            let err = parse(&format!("{key} = 9050\n")).unwrap_err();
            assert_eq!(err.line, Some(1));
            assert_eq!(
                err.kind,
                ConfigErrorKind::InvalidType {
                    key,
                    expected: "string",
                }
            );

            let err = parse(&format!("{key} = [\"127.0.0.1:9050\"]\n")).unwrap_err();
            assert_eq!(err.line, Some(1));
            assert_eq!(
                err.kind,
                ConfigErrorKind::InvalidType {
                    key,
                    expected: "string",
                }
            );

            for bad in [
                "",
                "9050",
                "127.0.0.1:0",
                "localhost:0",
                "0.0.0.0:9050",
                "[::]:9050",
            ] {
                let err = parse(&format!("{key} = \"{bad}\"\n")).unwrap_err();
                assert_eq!(err.line, Some(1));
                assert_eq!(
                    err.kind,
                    ConfigErrorKind::Setting(SettingError::InvalidProxyAddress {
                        setting: key,
                        value: bad.to_owned(),
                    })
                );
            }

            let err = parse(&format!(
                "{key} = \"127.0.0.1:9050\"\n{key} = \"127.0.0.1:9051\"\n"
            ))
            .unwrap_err();
            assert_eq!(err.line, Some(2));
            assert_eq!(err.kind, ConfigErrorKind::DuplicateKey(key));
        }

        let err = parse("onlynet = \"onion\"\n").unwrap_err();
        assert_eq!(err.line, Some(1));
        assert_eq!(
            err.kind,
            ConfigErrorKind::InvalidType {
                key: "onlynet",
                expected: "array of strings",
            }
        );

        let cleared_onlynet = parse("onlynet = [\"onion\"]\n[regtest]\nonlynet = []\n").unwrap();
        assert_eq!(
            cleared_onlynet.for_network(Network::Regtest).onlynet,
            Some(Spanned::new(crate::net::AllowedNetworks::ALL, 3))
        );

        let err = parse("onlynet = [\"ipv4\"]\nonlynet = [\"onion\"]\n").unwrap_err();
        assert_eq!(err.line, Some(2));
        assert_eq!(err.kind, ConfigErrorKind::DuplicateKey("onlynet"));

        let err = parse("onlynet = [\n  \"ipv4\",\n  \"i2p\",\n]\n").unwrap_err();
        assert_eq!(err.line, Some(3));
        assert_eq!(
            err.kind,
            ConfigErrorKind::Setting(SettingError::InvalidOnlyNet("i2p".to_owned()))
        );

        for (net, input) in [
            ("ipv4", "onlynet = [\n  \"ipv4\",\n  \"ipv4\",\n]\n"),
            ("ipv6", "onlynet = [\n  \"ipv6\",\n  \"ipv6\",\n]\n"),
            ("onion", "onlynet = [\n  \"onion\",\n  \"onion\",\n]\n"),
        ] {
            let err = parse(input).unwrap_err();
            assert_eq!(err.line, Some(3));
            assert_eq!(err.kind, ConfigErrorKind::DuplicateOnlyNet(net));
        }
    }

    #[test]
    fn fuzz_corpus_replays_cleanly() {
        let corpus_dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("fuzz")
            .join("corpus")
            .join("config_toml");
        let mut count = 0usize;
        for entry in std::fs::read_dir(&corpus_dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_file() {
                let seed = std::fs::read(&path).unwrap();
                super::fuzz::config_toml(&seed);
                count += 1;
            }
        }
        assert!(count > 0);
    }

    #[test]
    fn fuzz_round_trips_proxy_onion_and_onlynet() {
        super::fuzz::config_toml(
            b"proxy = \"localhost:9050\"\nonion = \"[::1]:9150\"\nonlynet = [\"ipv4\", \"onion\"]\n[main]\nproxy = \"127.0.0.1:9051\"\nonlynet = [\"onion\"]\n[regtest]\nno-proxy = true\nno-onion = true\n",
        );
    }

    #[test]
    fn fuzz_round_trips_empty_rpc_arrays_and_no_rpc_auth_pruning() {
        super::fuzz::config_toml(
            b"rpc-auth = ['alice:salt$6dcbfd927b54a01434d4c56e91fd0ea6e9a9f3122d6cbab322f9858bddd5210e']\nrpc-allowip = ['10.0.0.0/24']\nrpc-whitelist = ['alice:getblockcount', '__cookie__:uptime']\nrpc-whitelist-default = false\n[main]\nrpc-allowip = []\nrpc-whitelist = []\n[regtest]\nno-rpc-auth = true\n",
        );
    }

    #[test]
    fn signet_keys_parse_in_the_signet_section_and_at_top_level() {
        let challenge = crate::fixtures::MUTINYNET_CHALLENGE;
        let keys = format!(
            "signetchallenge = \"{challenge}\"\nsignetseednode = ['45.79.52.207', 'seed.example.org:39000']\n"
        );
        let seeds = vec![
            super::signet_seed_node("45.79.52.207:38333").unwrap(),
            super::signet_seed_node("seed.example.org:39000").unwrap(),
        ];
        for text in [keys.clone(), format!("[signet]\n{keys}")] {
            let section = parse(&text).unwrap().for_network(Network::Signet);
            assert_eq!(
                section.signet.unwrap().value.into_network(),
                crate::fixtures::mutinynet()
            );
            assert_eq!(section.signet_seed_nodes.unwrap().value, seeds);
        }
        let overridden = parse(&format!(
            "{keys}[signet]\nsignetchallenge = '51'\nsignetseednode = ['45.79.52.208']\n"
        ))
        .unwrap();
        for network in [Network::Signet, crate::fixtures::mutinynet()] {
            let section = overridden.for_network(network);
            assert_eq!(section.signet.unwrap().line.get(), 4);
            assert_eq!(section.signet_seed_nodes.unwrap().line.get(), 5);
        }
    }

    #[test]
    fn signet_keys_are_refused_in_other_sections_and_with_bad_values() {
        use crate::chainparams::SignetChallengeError;

        for section in ["main", "testnet4", "regtest"] {
            for (key, value) in [
                ("signetchallenge", "'51'"),
                ("signetseednode", "['45.79.52.207']"),
            ] {
                let err = parse(&format!("[{section}]\n{key} = {value}\n")).unwrap_err();
                assert_eq!(err.line, Some(2));
                assert_eq!(
                    err.kind,
                    ConfigErrorKind::Setting(SettingError::SignetOnly(key))
                );
                assert_eq!(
                    err.to_string(),
                    format!("elo.toml:2: '{key}' applies only to signet")
                );
            }
        }
        let err =
            parse("[main]\nsignetseednode = ['45.79.52.207']\nsignetchallenge = '51'").unwrap_err();
        assert_eq!(
            err.kind,
            ConfigErrorKind::Setting(SettingError::SignetOnly("signetseednode"))
        );

        let nine: Vec<String> = (1..=9).map(|n| format!("'45.79.52.{n}'")).collect();
        for (text, line, kind) in [
            (
                "signetchallenge = '5'".to_owned(),
                1,
                ConfigErrorKind::Setting(SettingError::InvalidSignetChallenge(
                    SignetChallengeError::Hex,
                )),
            ),
            (
                "signetchallenge = 51".to_owned(),
                1,
                ConfigErrorKind::InvalidType {
                    key: "signetchallenge",
                    expected: "string",
                },
            ),
            (
                "signetchallenge = '51'\nsignetchallenge = '51'".to_owned(),
                2,
                ConfigErrorKind::DuplicateKey("signetchallenge"),
            ),
            (
                "signetseednode = '45.79.52.207'".to_owned(),
                1,
                ConfigErrorKind::InvalidType {
                    key: "signetseednode",
                    expected: "array of strings",
                },
            ),
            (
                "signetseednode = [\n'45.79.52.207',\n'10.0.0.1']".to_owned(),
                3,
                ConfigErrorKind::Setting(SettingError::InvalidSeedNode("10.0.0.1".to_owned())),
            ),
            (
                "signetseednode = ['45.79.52.207', '45.79.52.207:38333']".to_owned(),
                1,
                ConfigErrorKind::Setting(SettingError::DuplicatePeer {
                    setting: "signetseednode",
                    value: "45.79.52.207:38333".to_owned(),
                }),
            ),
            (
                format!("signetseednode = [{}]", nine.join(",")),
                1,
                ConfigErrorKind::Setting(SettingError::TooManySeedNodes),
            ),
        ] {
            let err = parse(&text).unwrap_err();
            assert_eq!((err.line, err.kind), (Some(line), kind), "{text}");
        }
        assert!(parse(&format!("signetseednode = [{}]", nine[..8].join(","))).is_ok());
        assert_eq!(
            parse("signetseednode = []")
                .unwrap()
                .for_network(Network::Signet)
                .signet_seed_nodes
                .unwrap()
                .value,
            Vec::new()
        );
        let err = parse("[main]\nsignetseednode = []\n").unwrap_err();
        assert_eq!(err.line, Some(2));
        assert_eq!(
            err.kind,
            ConfigErrorKind::Setting(SettingError::SignetOnly("signetseednode"))
        );
    }

    #[test]
    fn signet_section_scopes_inherited_seed_nodes_to_matching_challenge_and_allows_empty_reset() {
        let custom_a = crate::fixtures::MUTINYNET_CHALLENGE;
        let custom_b = "51";
        let default_hex = crate::json::hex_lower(&crate::chainparams::SIGNET_CHALLENGE_DEFAULT);
        let seed_a = vec![super::signet_seed_node("45.79.52.207:38333").unwrap()];

        let changed = parse(&format!(
            "signetchallenge = '{custom_a}'\nsignetseednode = ['45.79.52.207']\n[signet]\nsignetchallenge = '{custom_b}'\n"
        ))
        .unwrap()
        .for_network(Network::Signet);
        assert_eq!(changed.signet.unwrap().line.get(), 4);
        assert_eq!(changed.signet_seed_nodes, None);

        let same = parse(&format!(
            "signetchallenge = '{custom_a}'\nsignetseednode = ['45.79.52.207']\n[signet]\nsignetchallenge = '{custom_a}'\n"
        ))
        .unwrap()
        .for_network(Network::Signet);
        assert_eq!(same.signet.unwrap().line.get(), 4);
        assert_eq!(same.signet_seed_nodes.unwrap().value, seed_a);

        let back_to_default = parse(&format!(
            "signetchallenge = '{custom_a}'\nsignetseednode = ['45.79.52.207']\n[signet]\nsignetchallenge = '{default_hex}'\n"
        ))
        .unwrap()
        .for_network(Network::Signet);
        assert_eq!(
            back_to_default.signet.unwrap().value.into_network(),
            Network::Signet
        );
        assert_eq!(back_to_default.signet_seed_nodes, None);

        let explicit_default = parse(&format!(
            "signetseednode = ['45.79.52.207']\n[signet]\nsignetchallenge = '{default_hex}'\n"
        ))
        .unwrap()
        .for_network(Network::Signet);
        assert_eq!(explicit_default.signet_seed_nodes.unwrap().value, seed_a);

        let global_to_custom = parse(&format!(
            "signetseednode = ['45.79.52.207']\n[signet]\nsignetchallenge = '{custom_a}'\n"
        ))
        .unwrap()
        .for_network(Network::Signet);
        assert_eq!(global_to_custom.signet_seed_nodes, None);

        let cleared = parse(&format!(
            "signetchallenge = '{custom_a}'\nsignetseednode = ['45.79.52.207']\n[signet]\nsignetseednode = []\n"
        ))
        .unwrap()
        .for_network(Network::Signet);
        assert_eq!(
            cleared.signet.unwrap().value.into_network(),
            crate::fixtures::mutinynet()
        );
        assert_eq!(cleared.signet_seed_nodes.unwrap().value, Vec::new());
    }

    #[test]
    fn rpc_auth_takes_up_to_16_valid_entries() {
        let entry = |name: &str| format!("{name}:salt${}", "0a".repeat(32));
        let parsed = |name: &str| crate::rpc::RpcAuth::parse(&entry(name)).unwrap();
        let config = parse(&format!(
            "rpc-auth = [\"{}\", '{}']\n[main]\nrpc-auth = ['{}']\n",
            entry("alice"),
            entry("bob"),
            entry("carol")
        ))
        .unwrap();
        assert_eq!(
            config.for_network(Network::Regtest).rpc_auth,
            Some(Spanned::new(
                RpcAuthSetting::Users(vec![parsed("alice"), parsed("bob")]),
                1
            ))
        );
        assert_eq!(
            config.for_network(Network::Mainnet).rpc_auth,
            Some(Spanned::new(
                RpcAuthSetting::Users(vec![parsed("carol")]),
                3
            ))
        );

        let list = |count: usize| {
            let entries: Vec<String> = (0..count)
                .map(|n| format!("'{}'", entry(&n.to_string())))
                .collect();
            format!("rpc-auth = [{}]", entries.join(","))
        };
        let full = parse(&list(16)).unwrap().global.rpc_auth.unwrap();
        let RpcAuthSetting::Users(full_users) = full.value else {
            panic!("expected users");
        };
        assert_eq!(full_users.len(), 16);
        let not_an_array = || ConfigErrorKind::InvalidType {
            key: "rpc-auth",
            expected: "non-empty array of strings",
        };
        for (text, line, kind) in [
            (
                list(17),
                1,
                ConfigErrorKind::Setting(SettingError::TooManyRpcAuth),
            ),
            ("rpc-auth = []".to_owned(), 1, not_an_array()),
            (
                format!("rpc-auth = '{}'", entry("alice")),
                1,
                not_an_array(),
            ),
            (
                format!("rpc-auth = [\n'{}',\n'alice:hunter2']", entry("alice")),
                3,
                ConfigErrorKind::Setting(SettingError::InvalidRpcAuth),
            ),
            (
                format!("{}\n{}", list(1), list(1)),
                2,
                ConfigErrorKind::DuplicateKey("rpc-auth"),
            ),
            (
                format!("rpc = ['{}']", entry("alice")),
                1,
                ConfigErrorKind::InvalidType {
                    key: "rpc",
                    expected: "string or integer",
                },
            ),
        ] {
            let err = parse(&text).unwrap_err();
            assert_eq!((err.line, err.kind), (Some(line), kind), "{text}");
        }
    }

    #[test]
    fn no_rpc_auth_clears_global_and_rejects_invalid_forms() {
        let entry = |name: &str| format!("{name}:salt${}", "0a".repeat(32));
        let parsed = |name: &str| crate::rpc::RpcAuth::parse(&entry(name)).unwrap();
        let config = parse(&format!(
            "rpc-auth = ['{}']\n[regtest]\nno-rpc-auth = true\n",
            entry("alice")
        ))
        .unwrap();
        assert_eq!(
            config.for_network(Network::Mainnet).rpc_auth,
            Some(Spanned::new(
                RpcAuthSetting::Users(vec![parsed("alice")]),
                1
            ))
        );
        assert_eq!(
            config.for_network(Network::Regtest).rpc_auth,
            Some(Spanned::new(RpcAuthSetting::Disabled, 3))
        );

        let override_disabled = parse(&format!(
            "no-rpc-auth = true\n[main]\nrpc-auth = ['{}']\n",
            entry("bob")
        ))
        .unwrap();
        assert_eq!(
            override_disabled.for_network(Network::Mainnet).rpc_auth,
            Some(Spanned::new(RpcAuthSetting::Users(vec![parsed("bob")]), 3))
        );
        assert_eq!(
            override_disabled.for_network(Network::Testnet4).rpc_auth,
            Some(Spanned::new(RpcAuthSetting::Disabled, 1))
        );

        let set = format!("rpc-auth = ['{}']\n", entry("alice"));
        let clear = "no-rpc-auth = true\n";
        for (text, kind) in [
            (
                format!("{set}{clear}"),
                ConfigErrorKind::ConflictingKeys("rpc-auth", "no-rpc-auth"),
            ),
            (
                format!("{clear}{set}"),
                ConfigErrorKind::ConflictingKeys("rpc-auth", "no-rpc-auth"),
            ),
            (
                format!("{clear}{clear}"),
                ConfigErrorKind::DuplicateKey("no-rpc-auth"),
            ),
            (
                "\nno-rpc-auth = false\n".to_owned(),
                ConfigErrorKind::NegationNotTrue("no-rpc-auth"),
            ),
            (
                "\nno-rpc-auth = \"true\"\n".to_owned(),
                ConfigErrorKind::InvalidType {
                    key: "no-rpc-auth",
                    expected: "boolean",
                },
            ),
            (
                "\nno-rpc-auth = []\n".to_owned(),
                ConfigErrorKind::InvalidType {
                    key: "no-rpc-auth",
                    expected: "boolean",
                },
            ),
        ] {
            let err = parse(&text).unwrap_err();
            assert_eq!(err.line, Some(2), "{text:?}");
            assert_eq!(err.kind, kind, "{text:?}");
        }
    }

    #[test]
    fn a_signet_seed_node_is_public_and_shows_as_it_parses() {
        let onion = crate::net::encode_tor_v3_host(&[0x33; crate::net::TORV3_PUBKEY_LEN]);
        let onion_shown = format!("{onion}:38333");
        for (text, shown, needs_dns) in [
            ("45.79.52.207", "45.79.52.207:38333", false),
            (
                "[2606:4700:4700::1111]:39000",
                "[2606:4700:4700::1111]:39000",
                false,
            ),
            (onion.as_str(), onion_shown.as_str(), false),
            ("seed.example.org", "seed.example.org:38333", true),
        ] {
            let seed = super::signet_seed_node(text).unwrap();
            assert_eq!(seed.to_string(), shown);
            assert_eq!(seed.needs_dns(), needs_dns, "{text}");
            assert_eq!(super::signet_seed_node(shown), Some(seed));
        }
        for text in [
            "",
            "127.0.0.1",
            "192.168.1.1:38333",
            "[::1]",
            "45.79.52.207:0",
            "short.onion",
        ] {
            assert_eq!(super::signet_seed_node(text), None, "{text}");
        }
    }

    #[test]
    fn electrumindex_parses_in_top_level_and_network_sections() {
        let parsed = super::Config::parse(
            "txindex = true\nelectrumindex = true\n[regtest]\nelectrumindex = false\n",
            std::path::Path::new("elo.conf"),
        )
        .unwrap();
        let main_merged = parsed.for_network(crate::chainparams::Network::Mainnet);
        assert_eq!(main_merged.txindex.map(|value| value.value), Some(true));
        assert_eq!(
            main_merged.electrumindex.map(|value| value.value),
            Some(true)
        );
        let regtest_merged = parsed.for_network(crate::chainparams::Network::Regtest);
        assert_eq!(regtest_merged.txindex.map(|value| value.value), Some(true));
        assert_eq!(
            regtest_merged.electrumindex.map(|value| value.value),
            Some(false)
        );
    }

    #[test]
    fn electrum_key_parses_and_overrides_per_network() {
        let text = "electrum = 50001\n\n[regtest]\nelectrum = 'localhost:60401'\n\n[signet]\nno-electrum = true\n";
        super::fuzz::config_toml(text.as_bytes());
        let parsed = parse(text).unwrap();
        let main = parsed.for_network(Network::Mainnet);
        assert_eq!(
            main.electrum.map(|s| s.value),
            Some(ElectrumSetting::Address("127.0.0.1:50001".parse().unwrap()))
        );
        assert_eq!(
            main.electrum.and_then(|s| s.value.address()),
            Some("127.0.0.1:50001".parse().unwrap())
        );
        let regtest = parsed.for_network(Network::Regtest);
        assert_eq!(
            regtest.electrum.map(|s| s.value),
            Some(ElectrumSetting::Address("127.0.0.1:60401".parse().unwrap()))
        );
        assert_eq!(
            regtest.electrum.and_then(|s| s.value.address()),
            Some("127.0.0.1:60401".parse().unwrap())
        );
        let signet = parsed.for_network(Network::Signet);
        assert_eq!(
            signet.electrum.map(|s| s.value),
            Some(ElectrumSetting::Disabled)
        );
        assert_eq!(signet.electrum.and_then(|s| s.value.address()), None);
        let global_disabled = "no-electrum = true\n\n[main]\nelectrum = 50001\n";
        super::fuzz::config_toml(global_disabled.as_bytes());
        let parsed_disabled = parse(global_disabled).unwrap();
        assert_eq!(
            parsed_disabled
                .for_network(Network::Mainnet)
                .electrum
                .map(|s| s.value),
            Some(ElectrumSetting::Address("127.0.0.1:50001".parse().unwrap()))
        );
        assert_eq!(
            parsed_disabled
                .for_network(Network::Regtest)
                .electrum
                .map(|s| s.value),
            Some(ElectrumSetting::Disabled)
        );
        let dup = parse("electrum = 50001\nelectrum = 50002\n").unwrap_err();
        assert_eq!(
            (dup.line, dup.kind),
            (Some(2), ConfigErrorKind::DuplicateKey("electrum"))
        );
        let dup_neg = parse("no-electrum = true\nno-electrum = true\n").unwrap_err();
        assert_eq!(
            (dup_neg.line, dup_neg.kind),
            (Some(2), ConfigErrorKind::DuplicateKey("no-electrum"))
        );
        let conflict = parse("electrum = 50001\nno-electrum = true\n").unwrap_err();
        assert_eq!(
            (conflict.line, conflict.kind),
            (
                Some(2),
                ConfigErrorKind::ConflictingKeys("electrum", "no-electrum")
            )
        );
        let reverse_conflict =
            parse("no-electrum = true\nelectrum = '127.0.0.1:50001'\n").unwrap_err();
        assert_eq!(
            (reverse_conflict.line, reverse_conflict.kind),
            (
                Some(2),
                ConfigErrorKind::ConflictingKeys("electrum", "no-electrum")
            )
        );
        let not_true = parse("no-electrum = false\n").unwrap_err();
        assert_eq!(
            (not_true.line, not_true.kind),
            (Some(1), ConfigErrorKind::NegationNotTrue("no-electrum"))
        );
        let wrong_type = parse("no-electrum = 'true'\n").unwrap_err();
        assert_eq!(
            (wrong_type.line, wrong_type.kind),
            (
                Some(1),
                ConfigErrorKind::InvalidType {
                    key: "no-electrum",
                    expected: "boolean",
                }
            )
        );
    }

    #[test]
    fn zmq_keys_parse_and_override_per_network() {
        let text = "zmqpubrawblock = 28332\nzmqpubhashblock = 'tcp://127.0.0.1:28332'\nzmqpubrawtx = 28334\nzmqpubhashtx = 'tcp://127.0.0.1:28335'\nzmqpubsequence = 28336\n\n[regtest]\nzmqpubhashblock = 'tcp://localhost:28333'\nno-zmqpubrawblock = true\nzmqpubrawtx = 'tcp://[::1]:28336'\nno-zmqpubhashtx = true\nzmqpubsequence = 'tcp://localhost:28338'\n\n[signet]\nzmqpubrawblock = 'tcp://[::1]:28332'\nno-zmqpubhashblock = true\nno-zmqpubrawtx = true\nzmqpubhashtx = 28337\nno-zmqpubsequence = true\n";
        super::fuzz::config_toml(text.as_bytes());
        let parsed = parse(text).unwrap();
        let tcp = |address: &str| crate::zmq::EndpointAddress::Tcp(address.parse().unwrap());
        let main = parsed.for_network(Network::Mainnet);
        assert_eq!(
            main.zmqpubrawblock.as_ref().map(|s| &s.value),
            Some(&ZmqEndpointSetting::Addresses(vec![tcp("127.0.0.1:28332")]))
        );
        assert_eq!(
            main.zmqpubrawblock
                .as_ref()
                .map(|s| s.value.clone().addresses()),
            Some(vec![tcp("127.0.0.1:28332")])
        );
        assert_eq!(
            main.zmqpubhashblock.as_ref().map(|s| &s.value),
            Some(&ZmqEndpointSetting::Addresses(vec![tcp("127.0.0.1:28332")]))
        );
        assert_eq!(
            main.zmqpubrawtx.as_ref().map(|s| &s.value),
            Some(&ZmqEndpointSetting::Addresses(vec![tcp("127.0.0.1:28334")]))
        );
        assert_eq!(
            main.zmqpubhashtx.as_ref().map(|s| &s.value),
            Some(&ZmqEndpointSetting::Addresses(vec![tcp("127.0.0.1:28335")]))
        );
        assert_eq!(
            main.zmqpubsequence.as_ref().map(|s| &s.value),
            Some(&ZmqEndpointSetting::Addresses(vec![tcp("127.0.0.1:28336")]))
        );

        let regtest = parsed.for_network(Network::Regtest);
        assert_eq!(
            regtest.zmqpubrawblock.as_ref().map(|s| &s.value),
            Some(&ZmqEndpointSetting::Disabled)
        );
        assert_eq!(
            regtest
                .zmqpubrawblock
                .as_ref()
                .map(|s| s.value.clone().addresses()),
            Some(Vec::new())
        );
        assert_eq!(
            regtest.zmqpubhashblock.as_ref().map(|s| &s.value),
            Some(&ZmqEndpointSetting::Addresses(vec![tcp("127.0.0.1:28333")]))
        );
        assert_eq!(
            regtest.zmqpubrawtx.as_ref().map(|s| &s.value),
            Some(&ZmqEndpointSetting::Addresses(vec![tcp("[::1]:28336")]))
        );
        assert_eq!(
            regtest.zmqpubhashtx.as_ref().map(|s| &s.value),
            Some(&ZmqEndpointSetting::Disabled)
        );
        assert_eq!(
            regtest
                .zmqpubhashtx
                .as_ref()
                .map(|s| s.value.clone().addresses()),
            Some(Vec::new())
        );
        assert_eq!(
            regtest.zmqpubsequence.as_ref().map(|s| &s.value),
            Some(&ZmqEndpointSetting::Addresses(vec![tcp("127.0.0.1:28338")]))
        );

        let signet = parsed.for_network(Network::Signet);
        assert_eq!(
            signet.zmqpubrawblock.as_ref().map(|s| &s.value),
            Some(&ZmqEndpointSetting::Addresses(vec![tcp("[::1]:28332")]))
        );
        assert_eq!(
            signet.zmqpubhashblock.as_ref().map(|s| &s.value),
            Some(&ZmqEndpointSetting::Disabled)
        );
        assert_eq!(
            signet
                .zmqpubhashblock
                .as_ref()
                .map(|s| s.value.clone().addresses()),
            Some(Vec::new())
        );
        assert_eq!(
            signet.zmqpubrawtx.as_ref().map(|s| &s.value),
            Some(&ZmqEndpointSetting::Disabled)
        );
        assert_eq!(
            signet
                .zmqpubrawtx
                .as_ref()
                .map(|s| s.value.clone().addresses()),
            Some(Vec::new())
        );
        assert_eq!(
            signet.zmqpubhashtx.as_ref().map(|s| &s.value),
            Some(&ZmqEndpointSetting::Addresses(vec![tcp("127.0.0.1:28337")]))
        );
        assert_eq!(
            signet.zmqpubsequence.as_ref().map(|s| &s.value),
            Some(&ZmqEndpointSetting::Disabled)
        );
        assert_eq!(
            signet
                .zmqpubsequence
                .as_ref()
                .map(|s| s.value.clone().addresses()),
            Some(Vec::new())
        );

        for (key, neg_key) in [
            ("zmqpubrawblock", "no-zmqpubrawblock"),
            ("zmqpubhashblock", "no-zmqpubhashblock"),
            ("zmqpubrawtx", "no-zmqpubrawtx"),
            ("zmqpubhashtx", "no-zmqpubhashtx"),
            ("zmqpubsequence", "no-zmqpubsequence"),
        ] {
            let dup = parse(&format!("{key} = 28332\n{key} = 28333\n")).unwrap_err();
            assert_eq!(
                (dup.line, dup.kind),
                (Some(2), ConfigErrorKind::DuplicateKey(key))
            );
            let dup_neg = parse(&format!("{neg_key} = true\n{neg_key} = true\n")).unwrap_err();
            assert_eq!(
                (dup_neg.line, dup_neg.kind),
                (Some(2), ConfigErrorKind::DuplicateKey(neg_key))
            );
            let conflict = parse(&format!("{key} = 28332\n{neg_key} = true\n")).unwrap_err();
            assert_eq!(
                (conflict.line, conflict.kind),
                (Some(2), ConfigErrorKind::ConflictingKeys(key, neg_key))
            );
            let reverse_conflict =
                parse(&format!("{neg_key} = true\n{key} = '127.0.0.1:28332'\n")).unwrap_err();
            assert_eq!(
                (reverse_conflict.line, reverse_conflict.kind),
                (Some(2), ConfigErrorKind::ConflictingKeys(key, neg_key))
            );
            let not_true = parse(&format!("{neg_key} = false\n")).unwrap_err();
            assert_eq!(
                (not_true.line, not_true.kind),
                (Some(1), ConfigErrorKind::NegationNotTrue(neg_key))
            );
            let wrong_type = parse(&format!("{neg_key} = 'true'\n")).unwrap_err();
            assert_eq!(
                (wrong_type.line, wrong_type.kind),
                (
                    Some(1),
                    ConfigErrorKind::InvalidType {
                        key: neg_key,
                        expected: "boolean",
                    }
                )
            );
        }
        for bad in [
            "tcp://28332",
            "tcp://",
            "tcp://:28332",
            "tcp://tcp://127.0.0.1:28332",
            "TCP://127.0.0.1:28332",
            "tcp://127.0.0.1",
            "tcp://*:28332",
            "tcp://127.0.0.1:28332/",
            "inproc://elo",
        ] {
            let invalid = parse(&format!("zmqpubrawblock = '{bad}'\n")).unwrap_err();
            assert_eq!(
                (invalid.line, invalid.kind),
                (
                    Some(1),
                    ConfigErrorKind::Setting(SettingError::InvalidZmqAddress {
                        setting: "zmqpubrawblock",
                        value: bad.to_owned(),
                    })
                ),
                "{bad}"
            );
        }
        for (key, value) in [
            ("metrics", "tcp://127.0.0.1:9090"),
            ("rpc", "tcp://127.0.0.1:8332"),
            ("electrum", "tcp://127.0.0.1:50001"),
        ] {
            let err = parse(&format!("{key} = '{value}'\n")).unwrap_err();
            assert_eq!(
                (err.line, err.kind),
                (
                    Some(1),
                    ConfigErrorKind::Setting(SettingError::InvalidAddress {
                        setting: key,
                        value: value.to_owned(),
                    })
                ),
                "{key}"
            );
        }
    }

    #[test]
    fn zmq_ipc_repeatable_endpoints_and_hwm_keys() {
        let tcp = |address: &str| crate::zmq::EndpointAddress::Tcp(address.parse().unwrap());
        let ipc =
            |path: &str| crate::zmq::EndpointAddress::Ipc(crate::zmq::IpcPath::new(path).unwrap());
        let hwm = |count: u32| crate::zmq::HighWaterMark::new(count);

        let text = concat!(
            "zmqpubrawblock = ['tcp://127.0.0.1:28332', 'ipc:///tmp/elo-a.sock', 'unix:/tmp/elo-b.sock']\n",
            "zmqpubhashblock = 'unix:/tmp/elo-hash.sock'\n",
            "zmqpubrawblockhwm = 2500\n",
            "zmqpubhashblockhwm = 1\n",
            "zmqpubrawtxhwm = 100000\n",
            "zmqpubhashtxhwm = 500\n",
            "zmqpubsequencehwm = 750\n",
            "\n",
            "[regtest]\n",
            "no-zmqpubrawblock = true\n",
            "zmqpubhashblock = ['ipc:///tmp/elo-regtest.sock', '127.0.0.1:29332']\n",
            "zmqpubrawblockhwm = 10\n",
        );
        super::fuzz::config_toml(text.as_bytes());
        let parsed = parse(text).unwrap();

        let main = parsed.for_network(Network::Mainnet);
        assert_eq!(
            main.zmqpubrawblock
                .as_ref()
                .map(|s| s.value.clone().addresses()),
            Some(vec![
                tcp("127.0.0.1:28332"),
                ipc("/tmp/elo-a.sock"),
                ipc("/tmp/elo-b.sock"),
            ])
        );
        assert_eq!(
            main.zmqpubhashblock
                .as_ref()
                .map(|s| s.value.clone().addresses()),
            Some(vec![ipc("/tmp/elo-hash.sock")])
        );
        assert_eq!(main.zmqpubrawblockhwm.map(|s| s.value), hwm(2500));
        assert_eq!(main.zmqpubhashblockhwm.map(|s| s.value), hwm(1));
        assert_eq!(main.zmqpubrawtxhwm.map(|s| s.value), hwm(100_000));
        assert_eq!(main.zmqpubhashtxhwm.map(|s| s.value), hwm(500));
        assert_eq!(main.zmqpubsequencehwm.map(|s| s.value), hwm(750));

        let regtest = parsed.for_network(Network::Regtest);
        assert_eq!(
            regtest.zmqpubrawblock.as_ref().map(|s| &s.value),
            Some(&ZmqEndpointSetting::Disabled)
        );
        assert_eq!(
            regtest
                .zmqpubhashblock
                .as_ref()
                .map(|s| s.value.clone().addresses()),
            Some(vec![ipc("/tmp/elo-regtest.sock"), tcp("127.0.0.1:29332")])
        );
        assert_eq!(regtest.zmqpubrawblockhwm.map(|s| s.value), hwm(10));
        assert_eq!(regtest.zmqpubhashblockhwm.map(|s| s.value), hwm(1));

        for bad in [
            "ipc://",
            "unix:",
            "ipc:///tmp/",
            "unix:/tmp/",
            "ipc:///tmp/.",
            "ipc:///tmp/..",
            "ipc://@elo",
            "ipc://*",
        ] {
            let err = parse(&format!("zmqpubrawblock = '{bad}'\n")).unwrap_err();
            assert_eq!(
                (err.line, err.kind),
                (
                    Some(1),
                    ConfigErrorKind::Setting(SettingError::InvalidZmqAddress {
                        setting: "zmqpubrawblock",
                        value: bad.to_owned(),
                    })
                ),
                "{bad}"
            );
        }

        let empty = parse("zmqpubrawblock = []\n").unwrap_err();
        assert_eq!(
            (empty.line, empty.kind),
            (
                Some(1),
                ConfigErrorKind::InvalidType {
                    key: "zmqpubrawblock",
                    expected: "string, integer, or non-empty array of strings",
                }
            )
        );

        let too_many_entries = (0..=crate::zmq::ENDPOINTS_PER_TOPIC_MAX)
            .map(|i| format!("'127.0.0.1:{}'", 28400 + i))
            .collect::<Vec<_>>()
            .join(", ");
        let too_many = parse(&format!("zmqpubrawblock = [{too_many_entries}]\n")).unwrap_err();
        assert_eq!(
            (too_many.line, too_many.kind),
            (
                Some(1),
                ConfigErrorKind::Setting(SettingError::TooManyZmqEndpoints("zmqpubrawblock"))
            )
        );

        for key in [
            "zmqpubrawblockhwm",
            "zmqpubhashblockhwm",
            "zmqpubrawtxhwm",
            "zmqpubhashtxhwm",
            "zmqpubsequencehwm",
        ] {
            for bad_value in ["0", "100001"] {
                let err = parse(&format!("{key} = {bad_value}\n")).unwrap_err();
                assert_eq!(
                    (err.line, err.kind),
                    (
                        Some(1),
                        ConfigErrorKind::Setting(SettingError::InvalidZmqHwm {
                            setting: key,
                            value: bad_value.to_owned(),
                        })
                    ),
                    "{key} = {bad_value}"
                );
            }
            let neg = parse(&format!("{key} = -1\n")).unwrap_err();
            assert_eq!((neg.line, neg.kind), (Some(1), ConfigErrorKind::Syntax));
            let wrong_type = parse(&format!("{key} = '1000'\n")).unwrap_err();
            assert_eq!(
                (wrong_type.line, wrong_type.kind),
                (
                    Some(1),
                    ConfigErrorKind::InvalidType {
                        key,
                        expected: "integer",
                    }
                )
            );
            let dup = parse(&format!("{key} = 10\n{key} = 20\n")).unwrap_err();
            assert_eq!(
                (dup.line, dup.kind),
                (Some(2), ConfigErrorKind::DuplicateKey(key))
            );
        }
    }

    #[test]
    fn rpc_allowip_and_whitelist_parse_override_and_reject_invalid_values() {
        let config = parse(
            "\
rpc = 8332
rpc-allowip = ['10.0.0.0/24', '2001:db8::/32']
rpc-whitelist = ['alice:getblockcount,getblockchaininfo']
rpc-whitelist-default = false

[main]
rpc-allowip = ['192.168.1.1']
rpc-whitelist = ['bob:uptime']
rpc-whitelist-default = true
",
        )
        .unwrap();
        assert_eq!(
            config.for_network(Network::Regtest).rpc_allowip,
            Some(Spanned::new(
                vec![
                    crate::rpc::RpcAllowIp::parse("10.0.0.0/24").unwrap(),
                    crate::rpc::RpcAllowIp::parse("2001:db8::/32").unwrap(),
                ],
                2
            ))
        );
        assert_eq!(
            config.for_network(Network::Mainnet).rpc_allowip,
            Some(Spanned::new(
                vec![crate::rpc::RpcAllowIp::parse("192.168.1.1").unwrap()],
                7
            ))
        );
        assert_eq!(
            config.for_network(Network::Regtest).rpc_whitelist,
            Some(Spanned::new(
                vec![
                    crate::rpc::RpcWhitelistEntry::parse("alice:getblockcount,getblockchaininfo")
                        .unwrap()
                ],
                3
            ))
        );
        assert_eq!(
            config.for_network(Network::Mainnet).rpc_whitelist,
            Some(Spanned::new(
                vec![crate::rpc::RpcWhitelistEntry::parse("bob:uptime").unwrap()],
                8
            ))
        );
        assert_eq!(
            config.for_network(Network::Regtest).rpc_whitelist_default,
            Some(Spanned::new(false, 4))
        );
        assert_eq!(
            config.for_network(Network::Mainnet).rpc_whitelist_default,
            Some(Spanned::new(true, 9))
        );

        let cleared = parse(
            "\
rpc-allowip = ['10.0.0.0/24']
rpc-whitelist = ['alice:getblockcount']

[regtest]
rpc-allowip = []
rpc-whitelist = []
",
        )
        .unwrap();
        assert_eq!(
            cleared.for_network(Network::Regtest).rpc_allowip,
            Some(Spanned::new(Vec::new(), 5))
        );
        assert_eq!(
            cleared.for_network(Network::Regtest).rpc_whitelist,
            Some(Spanned::new(Vec::new(), 6))
        );
        assert_eq!(
            cleared.for_network(Network::Mainnet).rpc_allowip,
            Some(Spanned::new(
                vec![crate::rpc::RpcAllowIp::parse("10.0.0.0/24").unwrap()],
                1
            ))
        );
        assert_eq!(
            cleared.for_network(Network::Mainnet).rpc_whitelist,
            Some(Spanned::new(
                vec![crate::rpc::RpcWhitelistEntry::parse("alice:getblockcount").unwrap()],
                2
            ))
        );

        let pruned = parse(
            "\
rpc-whitelist = ['alice:getblockcount', '__cookie__:uptime']

[regtest]
no-rpc-auth = true

[testnet4]
no-rpc-auth = true
rpc-whitelist = ['alice:uptime']
",
        )
        .unwrap();
        assert_eq!(
            pruned.for_network(Network::Regtest).rpc_whitelist,
            Some(Spanned::new(
                vec![crate::rpc::RpcWhitelistEntry::parse("__cookie__:uptime").unwrap()],
                1
            ))
        );
        assert_eq!(
            pruned.rpc_whitelist_for(
                Network::Regtest,
                Some(&RpcAuthSetting::Users(vec![
                    crate::rpc::RpcAuth::parse(
                        "alice:salt$6dcbfd927b54a01434d4c56e91fd0ea6e9a9f3122d6cbab322f9858bddd5210e"
                    )
                    .unwrap()
                ])),
                None,
            ),
            Some(Spanned::new(
                vec![
                    crate::rpc::RpcWhitelistEntry::parse("alice:getblockcount").unwrap(),
                    crate::rpc::RpcWhitelistEntry::parse("__cookie__:uptime").unwrap(),
                ],
                1
            ))
        );
        assert_eq!(
            pruned.for_network(Network::Testnet4).rpc_whitelist,
            Some(Spanned::new(
                vec![crate::rpc::RpcWhitelistEntry::parse("alice:uptime").unwrap()],
                8
            ))
        );

        let too_many_allowip = format!(
            "rpc-allowip = [{}]",
            std::iter::repeat_n("'10.0.0.1'", crate::rpc::RPC_ALLOWIP_MAX + 1)
                .collect::<Vec<_>>()
                .join(",")
        );
        let too_many_whitelist = format!(
            "rpc-whitelist = [{}]",
            std::iter::repeat_n("'alice:getblockcount'", crate::rpc::RPC_WHITELIST_MAX + 1)
                .collect::<Vec<_>>()
                .join(",")
        );
        for (text, line, kind) in [
            (
                String::from("rpc-allowip = '10.0.0.0/24'"),
                1,
                ConfigErrorKind::InvalidType {
                    key: "rpc-allowip",
                    expected: "array of strings",
                },
            ),
            (
                String::from("rpc-allowip = ['10.0.0.0/33']"),
                1,
                ConfigErrorKind::Setting(SettingError::InvalidRpcAllowIp(String::from(
                    "10.0.0.0/33",
                ))),
            ),
            (
                too_many_allowip,
                1,
                ConfigErrorKind::Setting(SettingError::TooManyRpcAllowIp),
            ),
            (
                String::from("rpc-whitelist = 'alice:getblockcount'"),
                1,
                ConfigErrorKind::InvalidType {
                    key: "rpc-whitelist",
                    expected: "array of strings",
                },
            ),
            (
                String::from("rpc-whitelist = ['alice']"),
                1,
                ConfigErrorKind::Setting(SettingError::InvalidRpcWhitelist),
            ),
            (
                String::from("rpc-whitelist = ['alice:notamethod']"),
                1,
                ConfigErrorKind::Setting(SettingError::UnknownRpcWhitelistMethod(String::from(
                    "notamethod",
                ))),
            ),
            (
                too_many_whitelist,
                1,
                ConfigErrorKind::Setting(SettingError::TooManyRpcWhitelist),
            ),
            (
                String::from("rpc-whitelist-default = 'yes'"),
                1,
                ConfigErrorKind::InvalidType {
                    key: "rpc-whitelist-default",
                    expected: "boolean",
                },
            ),
            (
                String::from("prune = '550'"),
                1,
                ConfigErrorKind::InvalidType {
                    key: "prune",
                    expected: "integer",
                },
            ),
            (String::from("prune = -1"), 1, ConfigErrorKind::Syntax),
            (
                String::from("prune = 2"),
                1,
                ConfigErrorKind::Setting(SettingError::InvalidPrune(String::from("2"))),
            ),
            (
                String::from("prune = 549"),
                1,
                ConfigErrorKind::Setting(SettingError::InvalidPrune(String::from("549"))),
            ),
        ] {
            let err = parse(&text).unwrap_err();
            assert_eq!((err.line, err.kind), (Some(line), kind), "{text}");
        }
    }

    #[test]
    fn prune_config_values_roundtrip() {
        for (text, expected) in [
            ("prune = 0\n", crate::storage::PruneMode::Disabled),
            ("prune = 1\n", crate::storage::PruneMode::Manual),
            (
                "prune = 550\n",
                crate::storage::PruneMode::from_mib(550).unwrap(),
            ),
            (
                "prune = 1024\n",
                crate::storage::PruneMode::from_mib(1024).unwrap(),
            ),
        ] {
            let parsed = parse(text).unwrap();
            assert_eq!(parsed.global.prune.map(|s| s.value), Some(expected));
        }
    }

    #[test]
    fn listen_setting_errors_format_and_section_listen_false_suppresses_inherited_keys() {
        struct DisplayAs(SettingError, ErrorStyle);
        impl std::fmt::Display for DisplayAs {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                self.0.fmt_with(self.1, f)
            }
        }

        assert_eq!(
            DisplayAs(SettingError::RequiresListen("port"), ErrorStyle::Cli).to_string(),
            "'--port' requires '--listen' or '--bind'"
        );
        assert_eq!(
            DisplayAs(SettingError::RequiresListen("port"), ErrorStyle::Config).to_string(),
            "'port' requires 'listen' or 'bind'"
        );
        assert_eq!(
            DisplayAs(
                SettingError::RequiresListen("maxconnections"),
                ErrorStyle::Cli
            )
            .to_string(),
            "'--maxconnections' requires '--listen' or '--bind'"
        );
        assert_eq!(
            DisplayAs(
                SettingError::RequiresListen("maxconnections"),
                ErrorStyle::Config
            )
            .to_string(),
            "'maxconnections' requires 'listen' or 'bind'"
        );
        assert_eq!(
            DisplayAs(
                SettingError::MaxConnectionsTooLow { value: 19, min: 20 },
                ErrorStyle::Cli
            )
            .to_string(),
            "'--maxconnections' value 19 leaves no inbound slots (expected 20..=135)"
        );
        assert_eq!(
            DisplayAs(
                SettingError::MaxConnectionsTooLow { value: 8, min: 9 },
                ErrorStyle::Config
            )
            .to_string(),
            "'maxconnections' value 8 leaves no inbound slots (expected 9..=135)"
        );

        let parsed = parse(
            "listen = true\nbind = \"127.0.0.1:8333\"\nport = 8333\nmaxconnections = 64\n\n[regtest]\nlisten = false\n\n[testnet4]\nlisten = true\n\n[signet]\nlisten = false\nbind = \"127.0.0.1:38333\"\nport = 38333\nmaxconnections = 32\n",
        )
        .unwrap();

        let mainnet = parsed.for_network(crate::chainparams::Network::Mainnet);
        assert_eq!(mainnet.listen.map(|s| s.value), Some(true));
        assert_eq!(
            mainnet.bind.map(|s| s.value),
            super::P2pBindAddr::parse("127.0.0.1:8333")
        );
        assert_eq!(mainnet.port.map(|s| s.value.get()), Some(8333));
        assert_eq!(mainnet.maxconnections.map(|s| s.value.get()), Some(64));

        let regtest = parsed.for_network(crate::chainparams::Network::Regtest);
        assert_eq!(regtest.listen.map(|s| s.value), Some(false));
        assert_eq!(regtest.bind, None);
        assert_eq!(regtest.port, None);
        assert_eq!(regtest.maxconnections, None);

        let testnet4 = parsed.for_network(crate::chainparams::Network::Testnet4);
        assert_eq!(testnet4.listen.map(|s| s.value), Some(true));
        assert_eq!(
            testnet4.bind.map(|s| s.value),
            super::P2pBindAddr::parse("127.0.0.1:8333")
        );
        assert_eq!(testnet4.port.map(|s| s.value.get()), Some(8333));
        assert_eq!(testnet4.maxconnections.map(|s| s.value.get()), Some(64));

        let signet = parsed.for_network(crate::chainparams::Network::Signet);
        assert_eq!(signet.listen.map(|s| s.value), Some(false));
        assert_eq!(
            signet.bind.map(|s| s.value),
            super::P2pBindAddr::parse("127.0.0.1:38333")
        );
        assert_eq!(signet.port.map(|s| s.value.get()), Some(38333));
        assert_eq!(signet.maxconnections.map(|s| s.value.get()), Some(32));

        let bind_overrides_global_false = parse(
            "listen = false\n\n[testnet4]\nbind = \"127.0.0.1:48333\"\nmaxconnections = 40\n",
        )
        .unwrap();
        let t4_bind =
            bind_overrides_global_false.for_network(crate::chainparams::Network::Testnet4);
        assert_eq!(t4_bind.listen, None);
        assert_eq!(
            t4_bind.bind.map(|s| s.value),
            super::P2pBindAddr::parse("127.0.0.1:48333")
        );
        assert_eq!(t4_bind.maxconnections.map(|s| s.value.get()), Some(40));
        let main_off =
            bind_overrides_global_false.for_network(crate::chainparams::Network::Mainnet);
        assert_eq!(main_off.listen.map(|s| s.value), Some(false));
        assert_eq!(main_off.bind, None);
    }

    #[test]
    fn utreexobridge_parses_in_top_level_and_network_sections() {
        let parsed = parse(
            "utreexobridge = true\nutreexoproofsfrom = 800000\n[regtest]\nutreexobridge = false\nutreexoproofsfrom = 10\n",
        )
        .unwrap();
        let main_merged = parsed.for_network(crate::chainparams::Network::Mainnet);
        let regtest_merged = parsed.for_network(crate::chainparams::Network::Regtest);
        assert_eq!(
            main_merged.utreexobridge.map(|value| value.value),
            Some(true)
        );
        assert_eq!(
            main_merged.utreexoproofsfrom.map(|value| value.value),
            Some(800_000)
        );
        assert_eq!(
            regtest_merged.utreexobridge.map(|value| value.value),
            Some(false)
        );
        assert_eq!(
            regtest_merged.utreexoproofsfrom.map(|value| value.value),
            Some(10)
        );

        let disabled_section = parse(
            "utreexobridge = true\nutreexoproofsfrom = 800000\n[regtest]\nutreexobridge = false\n",
        )
        .unwrap();
        let disabled_regtest = disabled_section.for_network(crate::chainparams::Network::Regtest);
        assert_eq!(
            disabled_regtest.utreexobridge.map(|value| value.value),
            Some(false)
        );
        assert_eq!(disabled_regtest.utreexoproofsfrom, None);

        let max_valid = parse("utreexoproofsfrom = 4294967295\n").unwrap();
        assert_eq!(
            max_valid.global.utreexoproofsfrom.map(|value| value.value),
            Some(u32::MAX)
        );

        let overflow = parse("utreexoproofsfrom = 4294967296\n").unwrap_err();
        assert_eq!(
            overflow.kind,
            super::ConfigErrorKind::Setting(super::SettingError::InvalidUtreexoProofsFrom(
                "4294967296".to_owned()
            ))
        );
    }

    #[test]
    fn no_metrics_no_rpc_and_no_rpc_cookie_override_global_and_suppress_rpc_dependents() {
        let alice = "alice:salt$6dcbfd927b54a01434d4c56e91fd0ea6e9a9f3122d6cbab322f9858bddd5210e";
        let toml = format!(
            "metrics = 9090\nrpc = 8332\nrpc-cookie = \"/tmp/custom.cookie\"\nrpc-auth = [\"{alice}\"]\nrpc-allowip = [\"10.0.0.1\"]\nrpc-whitelist = [\"alice:getblockcount\", \"__cookie__:getblockchaininfo\"]\nrpc-whitelist-default = false\nrest = true\n\n[regtest]\nno-metrics = true\nno-rpc = true\n\n[testnet4]\nno-rpc-cookie = true\n\n[signet]\nno-rpc = true\nrpc-cookie = \"/tmp/bad.cookie\"\nrpc-auth = [\"{alice}\"]\nrpc-allowip = [\"10.0.0.2\"]\nrpc-whitelist = [\"alice:getblockcount\"]\nrpc-whitelist-default = false\nrest = true\n"
        );
        let parsed = parse(&toml).unwrap();
        super::fuzz::config_toml(toml.as_bytes());

        let main = parsed.for_network(Network::Mainnet);
        assert_eq!(
            main.metrics.map(|s| s.value),
            Some(super::MetricsSetting::Address(std::net::SocketAddr::from(
                ([127, 0, 0, 1], 9090)
            )))
        );
        assert_eq!(
            main.rpc.map(|s| s.value),
            Some(super::RpcSetting::Address(std::net::SocketAddr::from((
                [127, 0, 0, 1],
                8332
            ))))
        );
        assert_eq!(
            main.rpc_cookie.map(|s| s.value),
            Some(super::RpcCookieSetting::Path(
                "/tmp/custom.cookie".to_owned()
            ))
        );
        assert!(main.rpc_auth.is_some());
        assert!(main.rpc_allowip.is_some());
        assert!(main.rpc_whitelist.is_some());
        assert_eq!(main.rpc_whitelist_default.map(|s| s.value), Some(false));
        assert_eq!(main.rest.map(|s| s.value), Some(true));

        let regtest = parsed.for_network(Network::Regtest);
        assert_eq!(
            regtest.metrics.map(|s| s.value),
            Some(super::MetricsSetting::Disabled)
        );
        assert_eq!(
            regtest.rpc.map(|s| s.value),
            Some(super::RpcSetting::Disabled)
        );
        assert_eq!(regtest.rpc_cookie, None);
        assert_eq!(regtest.rpc_auth, None);
        assert_eq!(regtest.rpc_allowip, None);
        assert_eq!(regtest.rpc_whitelist, None);
        assert_eq!(parsed.rpc_whitelist_for(Network::Regtest, None, None), None);
        assert_eq!(regtest.rpc_whitelist_default, None);
        assert_eq!(regtest.rest, None);

        let testnet4 = parsed.for_network(Network::Testnet4);
        assert_eq!(
            testnet4.rpc_cookie.map(|s| s.value),
            Some(super::RpcCookieSetting::Disabled)
        );
        assert_eq!(
            testnet4.rpc.map(|s| s.value),
            Some(super::RpcSetting::Address(std::net::SocketAddr::from((
                [127, 0, 0, 1],
                8332
            ))))
        );
        assert_eq!(
            testnet4.rpc_whitelist,
            Some(Spanned::new(
                vec![crate::rpc::RpcWhitelistEntry::parse("alice:getblockcount").unwrap()],
                6
            ))
        );
        assert_eq!(
            parsed.rpc_whitelist_for(
                Network::Testnet4,
                None,
                Some(super::RpcCookieOverride::Path),
            ),
            Some(Spanned::new(
                vec![
                    crate::rpc::RpcWhitelistEntry::parse("alice:getblockcount").unwrap(),
                    crate::rpc::RpcWhitelistEntry::parse("__cookie__:getblockchaininfo").unwrap(),
                ],
                6
            ))
        );
        assert_eq!(
            parsed.rpc_whitelist_for(
                Network::Testnet4,
                Some(&RpcAuthSetting::Disabled),
                Some(super::RpcCookieOverride::Disabled),
            ),
            Some(Spanned::new(
                vec![crate::rpc::RpcWhitelistEntry::parse("__cookie__:getblockchaininfo").unwrap()],
                6
            ))
        );
        assert_eq!(
            parsed.rpc_whitelist_for(
                Network::Mainnet,
                None,
                Some(super::RpcCookieOverride::Disabled),
            ),
            Some(Spanned::new(
                vec![crate::rpc::RpcWhitelistEntry::parse("alice:getblockcount").unwrap()],
                6
            ))
        );

        let signet = parsed.for_network(Network::Signet);
        assert_eq!(
            signet.rpc.map(|s| s.value),
            Some(super::RpcSetting::Disabled)
        );
        assert_eq!(
            signet.rpc_cookie.map(|s| s.value),
            Some(super::RpcCookieSetting::Path("/tmp/bad.cookie".to_owned()))
        );
        assert!(signet.rpc_auth.is_some());
        assert!(signet.rpc_allowip.is_some());
        assert!(signet.rpc_whitelist.is_some());
        assert!(
            parsed
                .rpc_whitelist_for(Network::Signet, None, None)
                .is_some()
        );
        assert_eq!(signet.rpc_whitelist_default.map(|s| s.value), Some(false));
        assert_eq!(signet.rest.map(|s| s.value), Some(true));

        for (key, positive_line, negative_key) in [
            ("metrics", "metrics = 9090", "no-metrics"),
            ("rpc", "rpc = 8332", "no-rpc"),
            ("rpc-cookie", "rpc-cookie = \"/tmp/c\"", "no-rpc-cookie"),
        ] {
            let err = parse(&format!("{negative_key} = false\n")).unwrap_err();
            assert_eq!(err.line, Some(1));
            assert_eq!(err.kind, ConfigErrorKind::NegationNotTrue(negative_key));

            let err =
                parse(&format!("{negative_key} = true\n{negative_key} = true\n")).unwrap_err();
            assert_eq!(err.line, Some(2));
            assert_eq!(err.kind, ConfigErrorKind::DuplicateKey(negative_key));

            let err = parse(&format!("{positive_line}\n{negative_key} = true\n")).unwrap_err();
            assert_eq!(err.line, Some(2));
            assert_eq!(
                err.kind,
                ConfigErrorKind::ConflictingKeys(key, negative_key)
            );

            let err = parse(&format!("{negative_key} = true\n{positive_line}\n")).unwrap_err();
            assert_eq!(err.line, Some(2));
            assert_eq!(
                err.kind,
                ConfigErrorKind::ConflictingKeys(key, negative_key)
            );
        }

        let cleared_lists = "onlynet = [\"onion\"]\nconnect = [\"127.0.0.1:8333\"]\n\n[testnet4]\nonlynet = []\nconnect = []\n\n[regtest]\nconnect = []\n";
        let lists = parse(cleared_lists).unwrap();
        super::fuzz::config_toml(cleared_lists.as_bytes());
        assert_eq!(
            lists
                .for_network(Network::Testnet4)
                .onlynet
                .map(|s| s.value),
            Some(crate::net::AllowedNetworks::ALL)
        );
        assert_eq!(
            lists
                .for_network(Network::Testnet4)
                .peers
                .unwrap()
                .value
                .into_mode(Network::Testnet4)
                .unwrap(),
            crate::node::PeerMode::Automatic {
                manual_peers: Vec::new(),
            }
        );
        assert_eq!(
            lists
                .for_network(Network::Regtest)
                .peers
                .unwrap()
                .value
                .into_mode(Network::Regtest)
                .unwrap(),
            crate::node::PeerMode::Standalone
        );
    }

    #[test]
    fn whitelist_and_whitebind_parse_inherit_clear_and_validate_bounds() {
        let parsed = parse(
            "whitelist = [\"noban@127.0.0.1\", \"10.0.0.0/8\"]\nwhitebind = [\"download,relay@127.0.0.1:18445\"]\n\n[regtest]\nlisten = false\nwhitelist = []\n\n[testnet4]\nwhitebind = []\nwhitelist = [\"all@::1\"]\n",
        )
        .unwrap();

        let mainnet = parsed.for_network(crate::chainparams::Network::Mainnet);
        assert_eq!(mainnet.whitelist.as_ref().unwrap().value.len(), 2);
        assert_eq!(mainnet.whitebind.as_ref().unwrap().value.len(), 1);

        let regtest = parsed.for_network(crate::chainparams::Network::Regtest);
        assert_eq!(regtest.listen.map(|s| s.value), Some(false));
        assert!(regtest.whitelist.as_ref().unwrap().value.is_empty());
        assert_eq!(regtest.whitebind, None);

        let testnet4 = parsed.for_network(crate::chainparams::Network::Testnet4);
        assert_eq!(testnet4.whitelist.as_ref().unwrap().value.len(), 1);
        assert!(testnet4.whitebind.as_ref().unwrap().value.is_empty());

        let whitebind_overrides_global_false = parse(
            "listen = false\n\n[testnet4]\nwhitebind = [\"noban@127.0.0.1:48335\"]\nmaxconnections = 40\n",
        )
        .unwrap();
        let t4 =
            whitebind_overrides_global_false.for_network(crate::chainparams::Network::Testnet4);
        assert_eq!(t4.listen, None);
        assert_eq!(t4.whitebind.as_ref().unwrap().value.len(), 1);
        assert_eq!(t4.maxconnections.map(|s| s.value.get()), Some(40));

        assert!(parse("whitelist = [\"bogus@127.0.0.1\"]\n").is_err());
        assert!(parse("whitelist = [\"@127.0.0.1\"]\n").is_err());
        assert!(parse("whitelist = [\"not-a-cidr\"]\n").is_err());
        assert!(parse("whitebind = [\"noban@not-an-ip\"]\n").is_err());

        let mut too_many_whitelist = String::from("whitelist = [\n");
        for i in 0..=crate::net_permissions::P2P_WHITELIST_MAX {
            too_many_whitelist.push_str(&format!("  \"10.0.0.{}\",\n", i % 256));
        }
        too_many_whitelist.push_str("]\n");
        assert!(parse(&too_many_whitelist).is_err());

        let mut too_many_whitebind = String::from("whitebind = [\n");
        for i in 0..=crate::net_permissions::P2P_WHITEBIND_MAX {
            too_many_whitebind.push_str(&format!("  \"127.0.0.1:{}\",\n", 20_000 + i));
        }
        too_many_whitebind.push_str("]\n");
        assert!(parse(&too_many_whitebind).is_err());
    }

    #[test]
    fn electrum_tls_and_public_host_keys_parse_and_override_per_network() {
        let text = "\
electrum-tls = 50002
electrum-tls-cert = '/etc/elo/electrum.crt'
electrum-tls-key = '/etc/elo/electrum.key'
electrum-public-host = 'example.org'

[regtest]
no-electrum-tls = true
no-electrum-public-host = true

[signet]
electrum-tls = '0.0.0.0:60602'
electrum-public-host = 'signet.example.org'
";
        let config = parse(text).unwrap();
        let main = config.for_network(Network::Mainnet);
        assert_eq!(
            main.electrum_tls.map(|s| s.value),
            Some(ElectrumSetting::Address("127.0.0.1:50002".parse().unwrap()))
        );
        assert_eq!(
            main.electrum_tls_cert.as_ref().map(|s| s.value.as_str()),
            Some("/etc/elo/electrum.crt")
        );
        assert_eq!(
            main.electrum_tls_key.as_ref().map(|s| s.value.as_str()),
            Some("/etc/elo/electrum.key")
        );
        assert_eq!(
            main.electrum_public_host.map(|s| s.value),
            Some(super::ElectrumPublicHostSetting::Host(
                super::ElectrumPublicHost::new("example.org").unwrap()
            ))
        );

        let regtest = config.for_network(Network::Regtest);
        assert_eq!(
            regtest.electrum_tls.map(|s| s.value),
            Some(ElectrumSetting::Disabled)
        );
        assert_eq!(regtest.electrum_tls_cert, None);
        assert_eq!(regtest.electrum_tls_key, None);
        assert_eq!(
            regtest.electrum_public_host.map(|s| s.value),
            Some(super::ElectrumPublicHostSetting::Disabled)
        );

        let signet = config.for_network(Network::Signet);
        assert_eq!(
            signet.electrum_tls.map(|s| s.value),
            Some(ElectrumSetting::Address("0.0.0.0:60602".parse().unwrap()))
        );
        assert_eq!(
            signet.electrum_public_host.map(|s| s.value),
            Some(super::ElectrumPublicHostSetting::Host(
                super::ElectrumPublicHost::new("signet.example.org").unwrap()
            ))
        );

        let conflict = parse("electrum-tls = 50002\nno-electrum-tls = true\n").unwrap_err();
        assert_eq!(
            conflict.kind,
            ConfigErrorKind::ConflictingKeys("electrum-tls", "no-electrum-tls")
        );
        let bad_neg = parse("no-electrum-tls = false\n").unwrap_err();
        assert_eq!(
            bad_neg.kind,
            ConfigErrorKind::NegationNotTrue("no-electrum-tls")
        );
        for host in [
            "",
            "bad host",
            "example.org:50002",
            "ssl://example.org",
            "[::1]",
        ] {
            let bad_host = parse(&format!("electrum-public-host = '{host}'\n")).unwrap_err();
            assert_eq!(
                bad_host.kind,
                ConfigErrorKind::Setting(SettingError::InvalidElectrumPublicHost(host.to_owned()))
            );
        }
        for host in [
            "example.org",
            "electrum.local",
            "203.0.113.7",
            "2001:db8::7",
        ] {
            assert_eq!(super::ElectrumPublicHost::new(host).unwrap().as_str(), host);
        }
    }

    #[test]
    fn electrum_per_ip_limit_keys_parse_override_and_reject_invalid_values() {
        let text = "\
electrum = 50001
electrum-max-connections-per-ip = 8
electrum-max-subscriptions-per-ip = 10000
electrum-limit-exclude = ['10.0.0.0/24', '::1']

[regtest]
no-electrum = true

[signet]
electrum-max-connections-per-ip = 4
electrum-max-subscriptions-per-ip = 2048
electrum-limit-exclude = []
";
        let config = parse(text).unwrap();

        let main = config.for_network(Network::Mainnet);
        assert_eq!(
            main.electrum_max_connections_per_ip
                .map(|entry| entry.value.get()),
            Some(8)
        );
        assert_eq!(
            main.electrum_max_subscriptions_per_ip
                .map(|entry| entry.value.get()),
            Some(10_000)
        );
        assert_eq!(
            main.electrum_limit_exclude
                .as_ref()
                .map(|entry| entry.value.as_slice()),
            Some(
                &[
                    crate::electrum::ElectrumLimitExclude::parse("10.0.0.0/24").unwrap(),
                    crate::electrum::ElectrumLimitExclude::parse("::1").unwrap(),
                ][..]
            )
        );

        let regtest = config.for_network(Network::Regtest);
        assert_eq!(regtest.electrum_max_connections_per_ip, None);
        assert_eq!(regtest.electrum_max_subscriptions_per_ip, None);
        assert_eq!(regtest.electrum_limit_exclude, None);

        let signet = config.for_network(Network::Signet);
        assert_eq!(
            signet
                .electrum_max_connections_per_ip
                .map(|entry| entry.value.get()),
            Some(4)
        );
        assert_eq!(
            signet
                .electrum_max_subscriptions_per_ip
                .map(|entry| entry.value.get()),
            Some(2_048)
        );
        assert_eq!(
            signet
                .electrum_limit_exclude
                .as_ref()
                .map(|entry| entry.value.len()),
            Some(0)
        );

        assert_eq!(
            parse("electrum-max-connections-per-ip = 0\n")
                .unwrap_err()
                .kind,
            ConfigErrorKind::Setting(SettingError::InvalidElectrumMaxConnectionsPerIp(
                "0".to_owned()
            ))
        );
        assert_eq!(
            parse("electrum-max-connections-per-ip = 65\n")
                .unwrap_err()
                .kind,
            ConfigErrorKind::Setting(SettingError::InvalidElectrumMaxConnectionsPerIp(
                "65".to_owned()
            ))
        );
        assert_eq!(
            parse("electrum-max-subscriptions-per-ip = 0\n")
                .unwrap_err()
                .kind,
            ConfigErrorKind::Setting(SettingError::InvalidElectrumMaxSubscriptionsPerIp(
                "0".to_owned()
            ))
        );
        let too_many_subs = crate::electrum::SUBSCRIPTIONS_PER_IP_MAX_LIMIT + 1;
        assert_eq!(
            parse(&format!(
                "electrum-max-subscriptions-per-ip = {too_many_subs}\n"
            ))
            .unwrap_err()
            .kind,
            ConfigErrorKind::Setting(SettingError::InvalidElectrumMaxSubscriptionsPerIp(
                too_many_subs.to_string()
            ))
        );
        assert_eq!(
            parse("electrum-limit-exclude = ['not-an-ip']\n")
                .unwrap_err()
                .kind,
            ConfigErrorKind::Setting(SettingError::InvalidElectrumLimitExclude(
                "not-an-ip".to_owned()
            ))
        );
        let too_many_excludes = (0..=crate::electrum::LIMIT_EXCLUDE_MAX)
            .map(|i| format!("'10.0.0.{i}'"))
            .collect::<Vec<_>>()
            .join(", ");
        assert_eq!(
            parse(&format!("electrum-limit-exclude = [{too_many_excludes}]\n"))
                .unwrap_err()
                .kind,
            ConfigErrorKind::Setting(SettingError::TooManyElectrumLimitExclude)
        );
    }

    #[test]
    fn blocksonly_parses_inherits_overrides_and_rejects_invalid_values() {
        let config = parse(
            "blocksonly = true\n\
             [regtest]\n\
             blocksonly = false\n",
        )
        .unwrap();
        assert_eq!(
            config
                .for_network(Network::Mainnet)
                .blocksonly
                .map(|s| s.value),
            Some(true)
        );
        assert_eq!(
            config
                .for_network(Network::Regtest)
                .blocksonly
                .map(|s| s.value),
            Some(false)
        );
        assert_eq!(
            config
                .for_network(Network::Signet)
                .blocksonly
                .map(|s| s.value),
            Some(true)
        );

        let section_only = parse("[testnet4]\nblocksonly = true\n").unwrap();
        assert_eq!(section_only.for_network(Network::Mainnet).blocksonly, None);
        assert_eq!(
            section_only
                .for_network(Network::Testnet4)
                .blocksonly
                .map(|s| s.value),
            Some(true)
        );

        let dup = parse("blocksonly = true\nblocksonly = false\n").unwrap_err();
        assert_eq!(dup.kind, ConfigErrorKind::DuplicateKey("blocksonly"));

        let bad_type = parse("blocksonly = 1\n").unwrap_err();
        assert_eq!(
            bad_type.kind,
            ConfigErrorKind::InvalidType {
                key: "blocksonly",
                expected: "boolean",
            }
        );
    }

    #[test]
    fn electrum_ws_and_wss_keys_parse_and_override_per_network() {
        let text = "\
electrum-ws = 50003
electrum-wss = 50004
electrum-wss-cert = '/etc/elo/wss.crt'
electrum-wss-key = '/etc/elo/wss.key'
electrum-public-host = 'ws.example.org'

[regtest]
no-electrum-ws = true
no-electrum-wss = true

[signet]
electrum-ws = '0.0.0.0:60603'
electrum-wss = '0.0.0.0:60604'
";
        let config = parse(text).unwrap();
        let main = config.for_network(Network::Mainnet);
        assert_eq!(
            main.electrum_ws.map(|s| s.value),
            Some(ElectrumSetting::Address("127.0.0.1:50003".parse().unwrap()))
        );
        assert_eq!(
            main.electrum_wss.map(|s| s.value),
            Some(ElectrumSetting::Address("127.0.0.1:50004".parse().unwrap()))
        );
        assert_eq!(
            main.electrum_wss_cert.as_ref().map(|s| s.value.as_str()),
            Some("/etc/elo/wss.crt")
        );
        assert_eq!(
            main.electrum_wss_key.as_ref().map(|s| s.value.as_str()),
            Some("/etc/elo/wss.key")
        );
        assert_eq!(
            main.electrum_public_host.map(|s| s.value),
            Some(super::ElectrumPublicHostSetting::Host(
                super::ElectrumPublicHost::new("ws.example.org").unwrap()
            ))
        );

        let regtest = config.for_network(Network::Regtest);
        assert_eq!(
            regtest.electrum_ws.map(|s| s.value),
            Some(ElectrumSetting::Disabled)
        );
        assert_eq!(
            regtest.electrum_wss.map(|s| s.value),
            Some(ElectrumSetting::Disabled)
        );
        assert_eq!(regtest.electrum_wss_cert, None);
        assert_eq!(regtest.electrum_wss_key, None);
        assert_eq!(regtest.electrum_public_host, None);

        let signet = config.for_network(Network::Signet);
        assert_eq!(
            signet.electrum_ws.map(|s| s.value),
            Some(ElectrumSetting::Address("0.0.0.0:60603".parse().unwrap()))
        );
        assert_eq!(
            signet.electrum_wss.map(|s| s.value),
            Some(ElectrumSetting::Address("0.0.0.0:60604".parse().unwrap()))
        );

        let conflict_ws = parse("electrum-ws = 50003\nno-electrum-ws = true\n").unwrap_err();
        assert_eq!(
            conflict_ws.kind,
            ConfigErrorKind::ConflictingKeys("electrum-ws", "no-electrum-ws")
        );
        let conflict_wss = parse("electrum-wss = 50004\nno-electrum-wss = true\n").unwrap_err();
        assert_eq!(
            conflict_wss.kind,
            ConfigErrorKind::ConflictingKeys("electrum-wss", "no-electrum-wss")
        );
        let bad_neg_ws = parse("no-electrum-ws = false\n").unwrap_err();
        assert_eq!(
            bad_neg_ws.kind,
            ConfigErrorKind::NegationNotTrue("no-electrum-ws")
        );
        let bad_neg_wss = parse("no-electrum-wss = false\n").unwrap_err();
        assert_eq!(
            bad_neg_wss.kind,
            ConfigErrorKind::NegationNotTrue("no-electrum-wss")
        );
    }

    #[test]
    fn parses_tor_control_externalip_and_onion_bind() {
        let onion_host = crate::net::encode_tor_v3_host(&[0x33u8; crate::net::TORV3_PUBKEY_LEN]);
        let input = format!(
            "listen = true\nlistenonion = false\ntorcontrol = \"unix:/run/tor/control\"\ntorpassword = \"secret-pass\"\nbind = \"127.0.0.1:8334=onion\"\nexternalip = [\"8.8.8.8\", \"[2606:4700::1]:8333\", \"{onion_host}\", \"{onion_host}:9333\"]\n"
        );
        let cfg = parse(&input).unwrap();
        assert_eq!(cfg.global.listenonion.map(|s| s.value), Some(false));
        assert_eq!(
            cfg.global.torcontrol.as_ref().map(|s| &s.value),
            Some(&crate::torcontrol::TorControlEndpoint::Unix(
                std::path::PathBuf::from("/run/tor/control")
            ))
        );
        assert_eq!(
            cfg.global.torpassword.as_ref().map(|s| s.value.as_str()),
            Some("secret-pass")
        );
        let bind = cfg.global.bind.unwrap().value;
        assert_eq!(bind.ip, std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST));
        assert_eq!(bind.port, Some(8334));
        assert!(bind.onion);
        let ext = &cfg.global.externalip.unwrap().value;
        assert_eq!(ext.len(), 4);
        assert_eq!(
            ext[0].resolve(std::num::NonZeroU16::new(8333).unwrap()),
            crate::net::NetSocketAddr::from_socket_addr("8.8.8.8:8333".parse().unwrap())
        );
        assert_eq!(
            ext[1].resolve(std::num::NonZeroU16::new(8333).unwrap()),
            crate::net::NetSocketAddr::from_socket_addr("[2606:4700::1]:8333".parse().unwrap())
        );
        assert_eq!(
            ext[2].resolve(std::num::NonZeroU16::new(8333).unwrap()),
            crate::net::NetSocketAddr::tor_v3([0x33u8; crate::net::TORV3_PUBKEY_LEN], 8333)
        );
        assert_eq!(
            ext[3].resolve(std::num::NonZeroU16::new(8333).unwrap()),
            crate::net::NetSocketAddr::tor_v3([0x33u8; crate::net::TORV3_PUBKEY_LEN], 9333)
        );

        assert!(super::P2pBindAddr::parse("127.0.0.1:8334=invalid").is_none());
        for invalid in [
            "0.0.0.0",
            "192.168.0.1",
            "203.0.113.5",
            "[::1]:8333",
            "8.8.8.8:0",
            "not-an-address",
        ] {
            assert_eq!(super::ExternalIpAddr::parse(invalid), None, "{invalid}");
        }
        let bad_ctrl = parse("torcontrol = \"unix:\"\n").unwrap_err();
        assert_eq!(
            bad_ctrl.kind,
            ConfigErrorKind::Setting(SettingError::InvalidTorControl(String::from("unix:")))
        );
        let bad_pass = parse("torpassword = \"\"\n").unwrap_err();
        assert_eq!(
            bad_pass.kind,
            ConfigErrorKind::Setting(SettingError::InvalidTorPassword)
        );
    }

    #[test]
    fn maxuploadtarget_parses_inherits_overrides_and_rejects_invalid_values() {
        let parsed = parse(
            "maxuploadtarget = 5000\n\n[testnet4]\nmaxuploadtarget = 0\n\n[signet]\nmaxuploadtarget = 144\n",
        )
        .unwrap();
        assert_eq!(
            parsed
                .for_network(crate::chainparams::Network::Mainnet)
                .maxuploadtarget
                .map(|entry| entry.value),
            crate::peer_control::UploadTarget::from_mib(5000)
        );
        assert_eq!(
            parsed
                .for_network(crate::chainparams::Network::Testnet4)
                .maxuploadtarget
                .map(|entry| entry.value),
            Some(crate::peer_control::UploadTarget::Unlimited)
        );
        assert_eq!(
            parsed
                .for_network(crate::chainparams::Network::Signet)
                .maxuploadtarget
                .map(|entry| entry.value),
            crate::peer_control::UploadTarget::from_mib(144)
        );
        assert_eq!(
            parsed
                .for_network(crate::chainparams::Network::Regtest)
                .maxuploadtarget
                .map(|entry| entry.value),
            crate::peer_control::UploadTarget::from_mib(5000)
        );

        for invalid in ["1", "143", "17592186044416"] {
            let err = parse(&format!("maxuploadtarget = {invalid}\n")).unwrap_err();
            assert_eq!(
                err.kind,
                ConfigErrorKind::Setting(SettingError::InvalidMaxUploadTarget(invalid.to_owned()))
            );
        }
        assert!(parse("maxuploadtarget = -1\n").is_err());
    }

    #[test]
    fn includeconf_parses_single_and_array_and_rejects_invalid_values() {
        let parsed = parse(
            "includeconf = \"secrets.toml\"\n\
             [main]\n\
             includeconf = [\n\
               \"main-a.toml\",\n\
               'main-b.toml',\n\
             ]\n",
        )
        .unwrap();
        assert_eq!(
            parsed.global.includeconf,
            Some(Spanned::new(
                super::IncludeConfPaths::new(vec![String::from("secrets.toml")]).unwrap(),
                1
            ))
        );
        assert_eq!(
            parsed.main.includeconf,
            Some(Spanned::new(
                super::IncludeConfPaths::new(vec![
                    String::from("main-a.toml"),
                    String::from("main-b.toml"),
                ])
                .unwrap(),
                3
            ))
        );
        assert_eq!(
            parsed.for_network(Network::Mainnet).includeconf,
            parsed.main.includeconf
        );
        assert_eq!(
            parsed.for_network(Network::Testnet4).includeconf,
            parsed.global.includeconf
        );

        let max_entries = (0..super::INCLUDECONF_MAX)
            .map(|i| format!("\"f{i}.toml\""))
            .collect::<Vec<_>>()
            .join(", ");
        let at_limit = parse(&format!("includeconf = [{max_entries}]\n")).unwrap();
        assert_eq!(
            at_limit
                .global
                .includeconf
                .as_ref()
                .unwrap()
                .value
                .as_slice()
                .len(),
            super::INCLUDECONF_MAX
        );

        let too_many_entries = (0..=super::INCLUDECONF_MAX)
            .map(|i| format!("\"f{i}.toml\""))
            .collect::<Vec<_>>()
            .join(", ");
        let too_many = parse(&format!("includeconf = [{too_many_entries}]\n")).unwrap_err();
        assert_eq!(
            (too_many.line, too_many.kind),
            (
                Some(1),
                ConfigErrorKind::Setting(SettingError::TooManyIncludeConf)
            )
        );

        let empty_single = parse("includeconf = \"\"\n").unwrap_err();
        assert_eq!(
            (empty_single.line, empty_single.kind),
            (
                Some(1),
                ConfigErrorKind::Setting(SettingError::EmptyPath("includeconf"))
            )
        );

        let empty_in_array = parse("includeconf = [\n  \"ok.toml\",\n  \"\",\n]\n").unwrap_err();
        assert_eq!(
            (empty_in_array.line, empty_in_array.kind),
            (
                Some(3),
                ConfigErrorKind::Setting(SettingError::EmptyPath("includeconf"))
            )
        );

        for invalid in [
            "includeconf = []\n",
            "includeconf = true\n",
            "includeconf = 42\n",
        ] {
            let err = parse(invalid).unwrap_err();
            assert_eq!(
                (err.line, err.kind),
                (
                    Some(1),
                    ConfigErrorKind::InvalidType {
                        key: "includeconf",
                        expected: "string or non-empty array of strings",
                    }
                )
            );
        }

        let dup = parse("includeconf = \"a.toml\"\nincludeconf = \"b.toml\"\n").unwrap_err();
        assert_eq!(
            (dup.line, dup.kind),
            (Some(2), ConfigErrorKind::DuplicateKey("includeconf"))
        );

        super::fuzz::config_toml(
            b"includeconf = [\"a.toml\", \"b.toml\"]\n[main]\nincludeconf = \"c.toml\"\n",
        );
    }

    #[test]
    fn includeconf_loads_relative_and_absolute_paths_with_precedence_and_section_scoping() {
        let dir = temp_path("includeconf-merge");
        std::fs::create_dir_all(&dir).unwrap();
        let abs_dir = temp_path("includeconf-abs");
        std::fs::create_dir_all(&abs_dir).unwrap();

        let global_first = dir.join("global-first.toml");
        let global_second = abs_dir.join("global-second.toml");
        let main_first = dir.join("main-first.toml");
        let main_second = dir.join("main-second.toml");
        let t4_secret = dir.join("t4-secret.toml");
        let signet_inc = dir.join("signet-inc.toml");
        let primary = dir.join("elo.toml");

        std::fs::write(
            &global_first,
            "v1 = false\n\
             txindex = true\n\
             blocksonly = true\n\
             [main]\n\
             port = 18333\n\
             maxconnections = 50\n",
        )
        .unwrap();
        std::fs::write(
            &global_second,
            "txindex = false\n\
             blockfilterindex = true\n\
             [main]\n\
             port = 19333\n\
             rest = true\n",
        )
        .unwrap();
        std::fs::write(
            &main_first,
            "port = 28333\n\
             maxconnections = 60\n\
             rpc-auth = [\"alice:0011223344556677$0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\"]\n",
        )
        .unwrap();
        std::fs::write(
            &main_second,
            "port = 29333\n\
             blocksonly = false\n",
        )
        .unwrap();
        std::fs::write(
            &t4_secret,
            "rpc-auth = [\"bob:0011223344556677$0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\"]\n",
        )
        .unwrap();
        std::fs::write(
            &signet_inc,
            "signetchallenge = \"51\"\n\
             signetseednode = [\"1.2.3.4:38333\"]\n",
        )
        .unwrap();
        std::fs::write(
            &primary,
            format!(
                "v1 = true\n\
                 includeconf = [\"global-first.toml\", \"{}\"]\n\
                 [main]\n\
                 maxconnections = 70\n\
                 includeconf = [\"main-first.toml\", \"main-second.toml\"]\n\
                 [testnet4]\n\
                 includeconf = \"t4-secret.toml\"\n\
                 [signet]\n\
                 includeconf = \"signet-inc.toml\"\n",
                global_second.to_str().unwrap()
            ),
        )
        .unwrap();

        let loaded_req = super::load_required(&primary).unwrap();
        let loaded_opt = super::load_optional(&primary).unwrap().unwrap();
        assert_eq!(loaded_req, loaded_opt);

        let alice = crate::rpc::RpcAuth::parse(
            "alice:0011223344556677$0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
        )
        .unwrap();
        let bob = crate::rpc::RpcAuth::parse(
            "bob:0011223344556677$0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
        )
        .unwrap();

        let main = loaded_req.for_network(Network::Mainnet);
        assert_eq!(main.v1.map(|s| s.value), Some(true));
        assert_eq!(main.txindex.map(|s| s.value), Some(true));
        assert_eq!(main.blockfilterindex.map(|s| s.value), Some(true));
        assert_eq!(main.blocksonly.map(|s| s.value), Some(false));
        assert_eq!(main.port.map(|s| s.value.get()), Some(28333));
        assert_eq!(main.maxconnections.map(|s| s.value.get()), Some(70));
        assert_eq!(main.rest.map(|s| s.value), Some(true));
        assert_eq!(
            main.rpc_auth.as_ref().map(|s| &s.value),
            Some(&RpcAuthSetting::Users(vec![alice]))
        );

        let t4 = loaded_req.for_network(Network::Testnet4);
        assert_eq!(t4.v1.map(|s| s.value), Some(true));
        assert_eq!(t4.blocksonly.map(|s| s.value), Some(true));
        assert_eq!(t4.port, None);
        assert_eq!(t4.rest, None);
        assert_eq!(
            t4.rpc_auth.as_ref().map(|s| &s.value),
            Some(&RpcAuthSetting::Users(vec![bob]))
        );

        let signet = loaded_req.for_network(Network::Signet);
        assert!(signet.signet.is_some());
        assert_eq!(signet.signet_seed_nodes.as_ref().unwrap().value.len(), 1);
        assert_eq!(signet.rpc_auth, None);

        let regtest = loaded_req.for_network(Network::Regtest);
        assert_eq!(regtest.rpc_auth, None);
        assert_eq!(regtest.port, None);
        assert_eq!(regtest.signet, None);

        std::fs::remove_dir_all(&dir).unwrap();
        std::fs::remove_dir_all(&abs_dir).unwrap();
    }

    #[test]
    fn includeconf_rejects_missing_dir_oversized_utf8_nested_scoped_sections_and_post_merge_errors()
    {
        let dir = temp_path("includeconf-errors");
        std::fs::create_dir_all(&dir).unwrap();

        assert!(matches!(
            super::load_required(&dir),
            Err(LoadError::Io { ref path, .. }) if path == &dir
        ));
        assert!(matches!(
            super::load_optional(&dir),
            Err(LoadError::Io { ref path, .. }) if path == &dir
        ));

        let primary = dir.join("elo.toml");
        let missing = dir.join("does-not-exist.toml");
        std::fs::write(&primary, "includeconf = \"does-not-exist.toml\"\n").unwrap();
        assert!(matches!(
            super::load_required(&primary),
            Err(LoadError::Io { ref path, .. }) if path == &missing
        ));
        assert!(matches!(
            super::load_optional(&primary),
            Err(LoadError::Io { ref path, .. }) if path == &missing
        ));

        let subdir = dir.join("subdir");
        std::fs::create_dir_all(&subdir).unwrap();
        std::fs::write(&primary, "includeconf = \"subdir\"\n").unwrap();
        assert!(matches!(
            super::load_required(&primary),
            Err(LoadError::Io { ref path, .. }) if path == &subdir
        ));

        let oversized = dir.join("oversized.toml");
        std::fs::write(&oversized, vec![b' '; MAX_CONFIG_BYTES + 1]).unwrap();
        std::fs::write(&primary, "includeconf = \"oversized.toml\"\n").unwrap();
        assert_eq!(
            super::load_required(&primary),
            Err(LoadError::Parse(ConfigError {
                path: oversized.clone(),
                line: None,
                kind: ConfigErrorKind::TooLarge,
            }))
        );

        let bad_utf8 = dir.join("bad-utf8.toml");
        std::fs::write(&bad_utf8, [0xff, 0xfe]).unwrap();
        std::fs::write(&primary, "includeconf = \"bad-utf8.toml\"\n").unwrap();
        assert_eq!(
            super::load_required(&primary),
            Err(LoadError::Parse(ConfigError {
                path: bad_utf8.clone(),
                line: None,
                kind: ConfigErrorKind::InvalidUtf8,
            }))
        );

        let nested = dir.join("nested.toml");
        std::fs::write(&nested, "v1 = true\nincludeconf = \"leaf.toml\"\n").unwrap();
        std::fs::write(&primary, "includeconf = \"nested.toml\"\n").unwrap();
        let nested_err = super::load_required(&primary).unwrap_err();
        assert_eq!(
            nested_err,
            LoadError::Parse(ConfigError {
                path: nested.clone(),
                line: Some(2),
                kind: ConfigErrorKind::NestedIncludeConf,
            })
        );
        if let LoadError::Parse(err) = nested_err {
            assert!(
                err.to_string()
                    .contains("'includeconf' is not allowed inside an included configuration file")
            );
        }

        let scoped_nested = dir.join("scoped-nested.toml");
        std::fs::write(&scoped_nested, "includeconf = [\"leaf.toml\"]\n").unwrap();
        std::fs::write(&primary, "[main]\nincludeconf = \"scoped-nested.toml\"\n").unwrap();
        assert_eq!(
            super::load_required(&primary),
            Err(LoadError::Parse(ConfigError {
                path: scoped_nested.clone(),
                line: Some(1),
                kind: ConfigErrorKind::NestedIncludeConf,
            }))
        );

        let leaked_section = dir.join("leaked-section.toml");
        std::fs::write(&leaked_section, "v1 = true\n[testnet4]\nport = 18333\n").unwrap();
        std::fs::write(&primary, "[main]\nincludeconf = \"leaked-section.toml\"\n").unwrap();
        let scoped_err = super::load_required(&primary).unwrap_err();
        assert_eq!(
            scoped_err,
            LoadError::Parse(ConfigError {
                path: leaked_section.clone(),
                line: Some(2),
                kind: ConfigErrorKind::SectionInScopedInclude(String::from("testnet4")),
            })
        );
        if let LoadError::Parse(err) = scoped_err {
            assert!(err.to_string().contains(
                "section '[testnet4]' is not allowed inside a section-scoped included configuration file"
            ));
        }

        let bad_signet = dir.join("bad-signet.toml");
        std::fs::write(&bad_signet, "v1 = true\nsignetchallenge = \"51\"\n").unwrap();
        std::fs::write(&primary, "[main]\nincludeconf = \"bad-signet.toml\"\n").unwrap();
        assert_eq!(
            super::load_required(&primary),
            Err(LoadError::Parse(ConfigError {
                path: bad_signet.clone(),
                line: Some(2),
                kind: ConfigErrorKind::Setting(SettingError::SignetOnly("signetchallenge")),
            }))
        );

        let dup_peers = dir.join("dup-peers.toml");
        std::fs::write(
            &dup_peers,
            "peer = [\n  \"1.2.3.4:8333\",\n  \"1.2.3.4\",\n]\n",
        )
        .unwrap();
        std::fs::write(&primary, "[main]\nincludeconf = \"dup-peers.toml\"\n").unwrap();
        assert_eq!(
            super::load_required(&primary),
            Err(LoadError::Parse(ConfigError {
                path: dup_peers.clone(),
                line: Some(3),
                kind: ConfigErrorKind::Setting(SettingError::DuplicatePeer {
                    setting: "peer",
                    value: String::from("1.2.3.4"),
                }),
            }))
        );

        let limit_err = ConfigError {
            path: std::path::PathBuf::from("/etc/elo/elo.toml"),
            line: Some(5),
            kind: ConfigErrorKind::Setting(SettingError::TooManyIncludeConf),
        };
        assert_eq!(
            limit_err.to_string(),
            format!(
                "/etc/elo/elo.toml:5: expected at most {} entries for 'includeconf'",
                super::INCLUDECONF_MAX
            )
        );

        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn includeconf_enforces_cross_field_suppression_and_tracks_source_spans() {
        assert_eq!(
            super::IncludeConfPaths::new(Vec::new()),
            Err(ConfigErrorKind::InvalidType {
                key: "includeconf",
                expected: "string or non-empty array of strings",
            })
        );
        assert_eq!(
            super::IncludeConfPaths::new(vec![String::new()]),
            Err(ConfigErrorKind::Setting(SettingError::EmptyPath(
                "includeconf"
            )))
        );
        assert_eq!(
            super::IncludeConfPaths::new(
                (0..=super::INCLUDECONF_MAX)
                    .map(|i| format!("f{i}.toml"))
                    .collect()
            ),
            Err(ConfigErrorKind::Setting(SettingError::TooManyIncludeConf))
        );

        let dir = temp_path("includeconf-suppression");
        std::fs::create_dir_all(&dir).unwrap();

        let base = dir.join("base.toml");
        let main_inc = dir.join("main-inc.toml");
        let t4_inc = dir.join("t4-inc.toml");
        let signet_inc = dir.join("signet-inc.toml");
        let primary = dir.join("elo.toml");

        std::fs::write(
            &base,
            "\
rpc = 8332
rpc-auth = [\"alice:0011223344556677$0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\"]
rpc-whitelist = [\"alice:getblockcount\", \"__cookie__:getblockchaininfo\"]
rpc-allowip = [\"127.0.0.1/32\"]
rest = true
listen = true
port = 18333
bind = \"127.0.0.1:18333\"
utreexobridge = true
utreexoproofsfrom = 100
electrum = 50001
electrum-tls = 50002
electrum-tls-cert = \"/etc/elo/cert.pem\"
electrum-tls-key = \"/etc/elo/key.pem\"
electrum-public-host = \"example.org\"
",
        )
        .unwrap();
        std::fs::write(
            &main_inc,
            "\
txindex = true
rpc = 8332
rpc-auth = [\"bob:0011223344556677$0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\"]
rpc-whitelist = [\"bob:getblockcount\", \"__cookie__:getblockchaininfo\"]
rest = true
electrum-tls = 50002
electrum-tls-cert = \"/etc/elo/main-cert.pem\"
electrum-tls-key = \"/etc/elo/main-key.pem\"
electrum-public-host = \"main.example.org\"
",
        )
        .unwrap();
        std::fs::write(
            &t4_inc,
            "\
listen = false
rpc = 18332
rpc-auth = [\"carol:0011223344556677$0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\"]
rpc-whitelist = [\"carol:getblockcount\", \"__cookie__:getblockchaininfo\"]
",
        )
        .unwrap();
        std::fs::write(
            &signet_inc,
            "\
signetchallenge = \"52\"
signetseednode = [\"1.2.3.4:38333\"]
",
        )
        .unwrap();
        std::fs::write(
            &primary,
            "\
includeconf = \"base.toml\"
no-rpc-auth = true
listen = false
utreexobridge = false
no-electrum-tls = true

[main]
includeconf = \"main-inc.toml\"
no-rpc = true
no-electrum-tls = true

[testnet4]
includeconf = \"t4-inc.toml\"
bind = \"127.0.0.1:18333\"
no-rpc-cookie = true

[signet]
includeconf = \"signet-inc.toml\"
signetchallenge = \"51\"
",
        )
        .unwrap();

        let loaded = super::load_required(&primary).unwrap();
        let loaded_paths: Vec<&std::path::Path> = loaded.loaded_paths().collect();
        assert_eq!(
            loaded_paths,
            vec![
                primary.as_path(),
                base.as_path(),
                main_inc.as_path(),
                t4_inc.as_path(),
                signet_inc.as_path(),
            ]
        );

        assert_eq!(loaded.global.port, None);
        assert_eq!(loaded.global.bind, None);
        assert_eq!(loaded.global.utreexoproofsfrom, None);
        assert_eq!(loaded.global.electrum_tls_cert, None);
        assert_eq!(loaded.global.electrum_tls_key, None);
        assert!(loaded.global.electrum_public_host.is_some());
        let global_whitelist = loaded.global.rpc_whitelist.as_ref().unwrap();
        assert_eq!(global_whitelist.value.len(), 1);
        assert_eq!(global_whitelist.value[0].user(), crate::rpc::COOKIE_USER);
        assert_eq!(
            loaded.error(global_whitelist.span(), ConfigErrorKind::Syntax),
            ConfigError {
                path: base.clone(),
                line: Some(3),
                kind: ConfigErrorKind::Syntax,
            }
        );

        let main = loaded.for_network(Network::Mainnet);
        assert_eq!(main.rpc.map(|s| s.value), Some(super::RpcSetting::Disabled));
        assert_eq!(main.rpc_auth, None);
        assert_eq!(main.rpc_whitelist, None);
        assert_eq!(main.rest, None);
        assert_eq!(main.electrum_tls_cert, None);
        assert_eq!(main.electrum_tls_key, None);
        assert_eq!(
            main.electrum_public_host.as_ref().map(|s| &s.value),
            Some(&super::ElectrumPublicHostSetting::Host(
                super::ElectrumPublicHost::new("main.example.org").unwrap()
            ))
        );
        let main_txindex = main.txindex.unwrap();
        assert_eq!(
            loaded.error(
                main_txindex.span(),
                ConfigErrorKind::Setting(SettingError::RequiresDatadir("txindex"))
            ),
            ConfigError {
                path: main_inc.clone(),
                line: Some(1),
                kind: ConfigErrorKind::Setting(SettingError::RequiresDatadir("txindex")),
            }
        );

        let t4 = loaded.for_network(Network::Testnet4);
        assert_eq!(t4.listen, None);
        assert!(t4.bind.is_some());
        let t4_whitelist = t4.rpc_whitelist.as_ref().unwrap();
        assert_eq!(t4_whitelist.value.len(), 1);
        assert_eq!(t4_whitelist.value[0].user(), "carol");

        let signet = loaded.for_network(Network::Signet);
        assert!(signet.signet.is_some());
        assert_eq!(signet.signet_seed_nodes, None);

        std::fs::remove_dir_all(&dir).unwrap();
    }
}
