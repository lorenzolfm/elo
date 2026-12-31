use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt};

pub const DEFAULT_TOR_CONTROL_PORT: u16 = 9051;
pub const MAX_REPLY_LINE_BYTES: usize = 4096;
pub const MAX_REPLY_LINES: usize = 64;
pub const TOR_COOKIE_BYTES: usize = 32;
pub const MAX_PRIVATE_KEY_FILE_BYTES: usize = 256;
pub const RECONNECT_INITIAL_SECS: u64 = 1;
pub const RECONNECT_MAX_SECS: u64 = 60;
pub const IO_TIMEOUT_SECS: u64 = 15;
pub const SHUTDOWN_TIMEOUT_SECS: u64 = 3;

const SAFECOOKIE_SERVER_KEY: &[u8] = b"Tor safe cookie authentication server-to-controller hash";
const SAFECOOKIE_CLIENT_KEY: &[u8] = b"Tor safe cookie authentication controller-to-server hash";
const ED25519_V3_PREFIX: &str = "ED25519-V3:";
const NONCE_BYTES: usize = 32;
const KEY_FILE_MODE: u32 = 0o600;

const _: () = assert!(DEFAULT_TOR_CONTROL_PORT == 9051);
const _: () = assert!(MAX_REPLY_LINE_BYTES == 4096);
const _: () = assert!(MAX_REPLY_LINES == 64);
const _: () = assert!(TOR_COOKIE_BYTES == 32);
const _: () = assert!(MAX_PRIVATE_KEY_FILE_BYTES == 256);
const _: () = assert!(RECONNECT_INITIAL_SECS >= 1);
const _: () = assert!(RECONNECT_INITIAL_SECS <= RECONNECT_MAX_SECS);
const _: () = assert!(RECONNECT_MAX_SECS == 60);
const _: () = assert!(IO_TIMEOUT_SECS >= 1);
const _: () = assert!(SHUTDOWN_TIMEOUT_SECS >= 1);
const _: () = assert!(NONCE_BYTES == 32);

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TorControlEndpoint {
    Tcp(std::net::SocketAddr),
    Unix(std::path::PathBuf),
}

impl TorControlEndpoint {
    pub fn default_tcp() -> Self {
        Self::Tcp(std::net::SocketAddr::new(
            std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
            DEFAULT_TOR_CONTROL_PORT,
        ))
    }

    pub fn parse(text: &str) -> Option<Self> {
        if let Some(path) = text.strip_prefix("unix:") {
            if path.is_empty() || path.contains('\0') {
                return None;
            }
            return Some(Self::Unix(std::path::PathBuf::from(path)));
        }
        if let Ok(addr) = text.parse::<std::net::SocketAddr>() {
            if addr.port() == 0 {
                return None;
            }
            return Some(Self::Tcp(addr));
        }
        if let Some(port_text) = text
            .strip_prefix("localhost:")
            .or_else(|| text.strip_prefix("LOCALHOST:"))
        {
            let port: u16 = port_text.parse().ok()?;
            if port == 0 {
                return None;
            }
            return Some(Self::Tcp(std::net::SocketAddr::new(
                std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
                port,
            )));
        }
        if let Some((host, port_text)) = text.rsplit_once(':')
            && host.eq_ignore_ascii_case("localhost")
        {
            let port: u16 = port_text.parse().ok()?;
            if port == 0 {
                return None;
            }
            return Some(Self::Tcp(std::net::SocketAddr::new(
                std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
                port,
            )));
        }
        None
    }
}

impl Default for TorControlEndpoint {
    fn default() -> Self {
        Self::default_tcp()
    }
}

impl std::fmt::Display for TorControlEndpoint {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Tcp(addr) => write!(f, "{addr}"),
            Self::Unix(path) => write!(f, "unix:{}", path.display()),
        }
    }
}

#[derive(Clone, PartialEq, Eq)]
pub struct TorPassword(String);

impl TorPassword {
    pub fn new(value: String) -> Option<Self> {
        if value.is_empty() || value.contains('\r') || value.contains('\n') || value.contains('\0')
        {
            return None;
        }
        Some(Self(value))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Debug for TorPassword {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("TorPassword(<redacted>)")
    }
}

#[derive(Clone, Debug)]
pub struct TorControlConfig {
    pub endpoint: TorControlEndpoint,
    pub password: Option<TorPassword>,
    pub target: std::net::SocketAddr,
    pub virtual_port: u16,
    pub key_path: Option<std::path::PathBuf>,
    pub local_addresses: crate::net::SharedLocalAddresses,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TorSessionInfo {
    pub service_id: String,
    pub onion_addr: crate::net::NetSocketAddr,
    pub socks_listeners: Vec<std::net::SocketAddr>,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AuthMethods {
    pub null: bool,
    pub cookie: bool,
    pub safecookie: bool,
    pub hashedpassword: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProtocolInfo {
    pub methods: AuthMethods,
    pub cookie_file: Option<std::path::PathBuf>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ControlReply {
    pub code: u16,
    pub lines: Vec<String>,
}

#[derive(Debug)]
pub enum TorError {
    Io(std::io::Error),
    Timeout,
    LineTooLong,
    TooManyLines,
    MalformedReply,
    CommandRejected { code: u16 },
    NoAuthMethod,
    InvalidCookieLength(usize),
    ServerHashMismatch,
    MalformedAuthChallenge,
    InvalidServiceId,
    InvalidPrivateKeyFile,
    Closed,
}

impl std::fmt::Display for TorError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Io(error) => write!(f, "tor control i/o: {error}"),
            Self::Timeout => f.write_str("tor control operation timed out"),
            Self::LineTooLong => f.write_str("tor control reply line exceeded limit"),
            Self::TooManyLines => f.write_str("tor control reply exceeded line limit"),
            Self::MalformedReply => f.write_str("malformed tor control reply"),
            Self::CommandRejected { code } => write!(f, "tor control command rejected ({code})"),
            Self::NoAuthMethod => f.write_str("no supported tor control authentication method"),
            Self::InvalidCookieLength(len) => {
                write!(f, "invalid tor cookie file length ({len} bytes)")
            }
            Self::ServerHashMismatch => f.write_str("tor safecookie server hash mismatch"),
            Self::MalformedAuthChallenge => f.write_str("malformed tor authchallenge reply"),
            Self::InvalidServiceId => f.write_str("invalid onion service id returned by tor"),
            Self::InvalidPrivateKeyFile => f.write_str("invalid onion_v3_private_key file"),
            Self::Closed => f.write_str("tor control connection closed"),
        }
    }
}

impl std::error::Error for TorError {}

impl From<std::io::Error> for TorError {
    fn from(error: std::io::Error) -> Self {
        Self::Io(error)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TorBackoff {
    current_secs: u64,
}

impl TorBackoff {
    pub const fn new() -> Self {
        Self {
            current_secs: RECONNECT_INITIAL_SECS,
        }
    }

    pub fn next_delay(&mut self) -> std::time::Duration {
        let delay = self.current_secs;
        assert!((RECONNECT_INITIAL_SECS..=RECONNECT_MAX_SECS).contains(&delay));
        self.current_secs = self.current_secs.saturating_mul(2).min(RECONNECT_MAX_SECS);
        std::time::Duration::from_secs(delay)
    }

    pub fn reset(&mut self) {
        self.current_secs = RECONNECT_INITIAL_SECS;
    }
}

impl Default for TorBackoff {
    fn default() -> Self {
        Self::new()
    }
}

enum ControlStream {
    Tcp(tokio::io::BufReader<tokio::net::TcpStream>),
    Unix(tokio::io::BufReader<tokio::net::UnixStream>),
}

impl ControlStream {
    async fn connect(endpoint: &TorControlEndpoint) -> Result<Self, TorError> {
        let timeout = std::time::Duration::from_secs(IO_TIMEOUT_SECS);
        match endpoint {
            TorControlEndpoint::Tcp(addr) => {
                let stream = tokio::time::timeout(timeout, tokio::net::TcpStream::connect(addr))
                    .await
                    .map_err(|_| TorError::Timeout)??;
                Ok(Self::Tcp(tokio::io::BufReader::new(stream)))
            }
            TorControlEndpoint::Unix(path) => {
                let stream = tokio::time::timeout(timeout, tokio::net::UnixStream::connect(path))
                    .await
                    .map_err(|_| TorError::Timeout)??;
                Ok(Self::Unix(tokio::io::BufReader::new(stream)))
            }
        }
    }

    async fn write_all(&mut self, data: &[u8]) -> Result<(), TorError> {
        let timeout = std::time::Duration::from_secs(IO_TIMEOUT_SECS);
        match self {
            Self::Tcp(reader) => {
                tokio::time::timeout(timeout, async {
                    reader.get_mut().write_all(data).await?;
                    reader.get_mut().flush().await
                })
                .await
                .map_err(|_| TorError::Timeout)??;
            }
            Self::Unix(reader) => {
                tokio::time::timeout(timeout, async {
                    reader.get_mut().write_all(data).await?;
                    reader.get_mut().flush().await
                })
                .await
                .map_err(|_| TorError::Timeout)??;
            }
        }
        Ok(())
    }

    async fn read_line_bounded(
        &mut self,
        timeout: std::time::Duration,
    ) -> Result<String, TorError> {
        let mut buf = Vec::new();
        let read_fut = async {
            loop {
                let available = match self {
                    Self::Tcp(reader) => reader.fill_buf().await?,
                    Self::Unix(reader) => reader.fill_buf().await?,
                };
                if available.is_empty() {
                    if buf.is_empty() {
                        return Err(TorError::Closed);
                    }
                    return Err(TorError::MalformedReply);
                }
                if let Some(pos) = available.iter().position(|&b| b == b'\n') {
                    let take = pos + 1;
                    if buf.len() + take > MAX_REPLY_LINE_BYTES {
                        return Err(TorError::LineTooLong);
                    }
                    buf.extend_from_slice(&available[..take]);
                    match self {
                        Self::Tcp(reader) => reader.consume(take),
                        Self::Unix(reader) => reader.consume(take),
                    }
                    break;
                }
                let len = available.len();
                if buf.len() + len > MAX_REPLY_LINE_BYTES {
                    return Err(TorError::LineTooLong);
                }
                buf.extend_from_slice(available);
                match self {
                    Self::Tcp(reader) => reader.consume(len),
                    Self::Unix(reader) => reader.consume(len),
                }
            }
            if buf.ends_with(b"\n") {
                buf.pop();
            }
            if buf.ends_with(b"\r") {
                buf.pop();
            }
            String::from_utf8(buf).map_err(|_| TorError::MalformedReply)
        };
        tokio::time::timeout(timeout, read_fut)
            .await
            .map_err(|_| TorError::Timeout)?
    }

    async fn read_reply_with_timeout(
        &mut self,
        timeout: std::time::Duration,
    ) -> Result<ControlReply, TorError> {
        let mut lines = Vec::new();
        let mut expected_code: Option<u16> = None;
        loop {
            if lines.len() >= MAX_REPLY_LINES {
                return Err(TorError::TooManyLines);
            }
            let line = self.read_line_bounded(timeout).await?;
            let bytes = line.as_bytes();
            if bytes.len() < 4
                || !bytes[0].is_ascii_digit()
                || !bytes[1].is_ascii_digit()
                || !bytes[2].is_ascii_digit()
            {
                return Err(TorError::MalformedReply);
            }
            let code = u16::from(bytes[0] - b'0') * 100
                + u16::from(bytes[1] - b'0') * 10
                + u16::from(bytes[2] - b'0');
            if let Some(prev) = expected_code {
                if prev != code {
                    return Err(TorError::MalformedReply);
                }
            } else {
                expected_code = Some(code);
            }
            let sep = bytes[3];
            let body = line[4..].to_owned();
            match sep {
                b' ' => {
                    lines.push(body);
                    assert!(lines.len() <= MAX_REPLY_LINES);
                    return Ok(ControlReply { code, lines });
                }
                b'-' => {
                    lines.push(body);
                }
                b'+' => {
                    let mut data = body;
                    loop {
                        if lines.len() >= MAX_REPLY_LINES {
                            return Err(TorError::TooManyLines);
                        }
                        let data_line = self.read_line_bounded(timeout).await?;
                        if data_line == "." {
                            break;
                        }
                        let unescaped = data_line.strip_prefix('.').unwrap_or(&data_line);
                        if !data.is_empty() {
                            data.push('\n');
                        }
                        data.push_str(unescaped);
                    }
                    lines.push(data);
                }
                _ => return Err(TorError::MalformedReply),
            }
        }
    }

    async fn command(&mut self, cmd: &str) -> Result<ControlReply, TorError> {
        let mut wire = String::with_capacity(cmd.len() + 2);
        wire.push_str(cmd);
        wire.push_str("\r\n");
        self.write_all(wire.as_bytes()).await?;
        let timeout = std::time::Duration::from_secs(IO_TIMEOUT_SECS);
        let reply = self.read_reply_with_timeout(timeout).await?;
        if reply.code != 250 {
            return Err(TorError::CommandRejected { code: reply.code });
        }
        Ok(reply)
    }

    async fn wait_for_disconnect(&mut self) {
        let mut byte = [0u8; 1];
        loop {
            let result = match self {
                Self::Tcp(reader) => reader.read(&mut byte).await,
                Self::Unix(reader) => reader.read(&mut byte).await,
            };
            match result {
                Ok(0) | Err(_) => return,
                Ok(_) => {}
            }
        }
    }
}

pub fn parse_protocol_info(reply: &ControlReply) -> Result<ProtocolInfo, TorError> {
    let mut methods = AuthMethods::default();
    let mut cookie_file = None;
    let mut found_auth = false;
    for line in &reply.lines {
        let Some(rest) = line.strip_prefix("AUTH ") else {
            continue;
        };
        found_auth = true;
        let mut cursor = rest;
        while !cursor.is_empty() {
            cursor = cursor.trim_start_matches(' ');
            if cursor.is_empty() {
                break;
            }
            if let Some(after_methods) = cursor.strip_prefix("METHODS=") {
                let end = after_methods.find(' ').unwrap_or(after_methods.len());
                let list = &after_methods[..end];
                for method in list.split(',') {
                    match method {
                        "NULL" => methods.null = true,
                        "COOKIE" => methods.cookie = true,
                        "SAFECOOKIE" => methods.safecookie = true,
                        "HASHEDPASSWORD" => methods.hashedpassword = true,
                        _ => {}
                    }
                }
                cursor = &after_methods[end..];
            } else if let Some(after_cookie) = cursor.strip_prefix("COOKIEFILE=") {
                let (parsed, remaining) = parse_quoted_or_token(after_cookie)?;
                if !parsed.is_empty() {
                    cookie_file = Some(std::path::PathBuf::from(parsed));
                }
                cursor = remaining;
            } else {
                let end = cursor.find(' ').unwrap_or(cursor.len());
                cursor = &cursor[end..];
            }
        }
    }
    if !found_auth {
        return Err(TorError::MalformedReply);
    }
    Ok(ProtocolInfo {
        methods,
        cookie_file,
    })
}

fn parse_quoted_or_token(input: &str) -> Result<(String, &str), TorError> {
    if let Some(mut rest) = input.strip_prefix('"') {
        let mut out = String::new();
        let mut escaped = false;
        let mut consumed = 0usize;
        for (idx, ch) in rest.char_indices() {
            if escaped {
                match ch {
                    '\\' => out.push('\\'),
                    '"' => out.push('"'),
                    'n' => out.push('\n'),
                    'r' => out.push('\r'),
                    't' => out.push('\t'),
                    other => out.push(other),
                }
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                consumed = idx + 1;
                rest = &rest[consumed..];
                return Ok((out, rest));
            } else {
                out.push(ch);
            }
        }
        let _ = consumed;
        Err(TorError::MalformedReply)
    } else {
        let end = input.find(' ').unwrap_or(input.len());
        Ok((input[..end].to_owned(), &input[end..]))
    }
}

fn hmac_sha256(key: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    use bitcoin_hashes::{Hash, HashEngine};
    let mut engine =
        bitcoin_hashes::hmac::HmacEngine::<bitcoin_hashes::sha256::HashEngine>::new(key);
    for part in parts {
        engine.input(part);
    }
    engine.finalize().to_byte_array()
}

pub fn safecookie_server_hash(
    cookie: &[u8; TOR_COOKIE_BYTES],
    client_nonce: &[u8; NONCE_BYTES],
    server_nonce: &[u8; NONCE_BYTES],
) -> [u8; 32] {
    hmac_sha256(SAFECOOKIE_SERVER_KEY, &[cookie, client_nonce, server_nonce])
}

pub fn safecookie_client_hash(
    cookie: &[u8; TOR_COOKIE_BYTES],
    client_nonce: &[u8; NONCE_BYTES],
    server_nonce: &[u8; NONCE_BYTES],
) -> [u8; 32] {
    hmac_sha256(SAFECOOKIE_CLIENT_KEY, &[cookie, client_nonce, server_nonce])
}

fn ct_eq_32(left: &[u8; 32], right: &[u8; 32]) -> bool {
    let mut diff = 0u8;
    for i in 0..32 {
        diff |= left[i] ^ right[i];
    }
    diff == 0
}

fn encode_hex_upper(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[usize::from(b >> 4)] as char);
        out.push(HEX[usize::from(b & 0x0f)] as char);
    }
    out
}

fn decode_hex_32(hex: &str) -> Option<[u8; 32]> {
    if hex.len() != 64 {
        return None;
    }
    let bytes = hex.as_bytes();
    let mut out = [0u8; 32];
    for i in 0..32 {
        let hi = hex_nibble(bytes[i * 2])?;
        let lo = hex_nibble(bytes[i * 2 + 1])?;
        out[i] = (hi << 4) | lo;
    }
    Some(out)
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

pub fn parse_authchallenge(reply: &ControlReply) -> Result<([u8; 32], [u8; 32]), TorError> {
    let Some(line) = reply.lines.first() else {
        return Err(TorError::MalformedAuthChallenge);
    };
    let rest = line
        .strip_prefix("AUTHCHALLENGE ")
        .ok_or(TorError::MalformedAuthChallenge)?;
    let mut server_hash = None;
    let mut server_nonce = None;
    for token in rest.split_whitespace() {
        if let Some(hex) = token.strip_prefix("SERVERHASH=") {
            server_hash = decode_hex_32(hex);
        } else if let Some(hex) = token.strip_prefix("SERVERNONCE=") {
            server_nonce = decode_hex_32(hex);
        }
    }
    match (server_hash, server_nonce) {
        (Some(hash), Some(nonce)) => Ok((hash, nonce)),
        _ => Err(TorError::MalformedAuthChallenge),
    }
}

pub fn parse_socks_listeners(reply: &ControlReply) -> Vec<std::net::SocketAddr> {
    let mut listeners = Vec::new();
    for line in &reply.lines {
        let Some(mut rest) = line.strip_prefix("net/listeners/socks=") else {
            continue;
        };
        while !rest.is_empty() {
            rest = rest.trim_start_matches(' ');
            if rest.is_empty() {
                break;
            }
            let Ok((token, remaining)) = parse_quoted_or_token(rest) else {
                break;
            };
            rest = remaining;
            if let Ok(addr) = token.parse::<std::net::SocketAddr>()
                && addr.port() != 0
                && !listeners.contains(&addr)
            {
                listeners.push(addr);
            }
        }
    }
    listeners
}

pub fn parse_add_onion(reply: &ControlReply) -> Result<(String, Option<String>), TorError> {
    let mut service_id = None;
    let mut private_key = None;
    for line in &reply.lines {
        if let Some(id) = line.strip_prefix("ServiceID=") {
            service_id = Some(id.trim().to_owned());
        } else if let Some(key) = line.strip_prefix("PrivateKey=") {
            let trimmed = key.trim();
            let blob = trimmed.strip_prefix(ED25519_V3_PREFIX).unwrap_or(trimmed);
            if !blob.is_empty() {
                private_key = Some(blob.to_owned());
            }
        }
    }
    let Some(id) = service_id else {
        return Err(TorError::InvalidServiceId);
    };
    let host = format!("{id}.onion");
    if crate::net::decode_tor_v3_host(&host).is_none() {
        return Err(TorError::InvalidServiceId);
    }
    Ok((id, private_key))
}

fn read_cookie_file(path: &std::path::Path) -> Result<[u8; TOR_COOKIE_BYTES], TorError> {
    use std::io::Read;
    let file = std::fs::File::open(path)?;
    let mut buf = Vec::with_capacity(TOR_COOKIE_BYTES + 1);
    file.take((TOR_COOKIE_BYTES + 1) as u64)
        .read_to_end(&mut buf)?;
    if buf.len() != TOR_COOKIE_BYTES {
        return Err(TorError::InvalidCookieLength(buf.len()));
    }
    let mut out = [0u8; TOR_COOKIE_BYTES];
    out.copy_from_slice(&buf);
    Ok(out)
}

pub fn read_private_key_file(path: &std::path::Path) -> Result<Option<String>, TorError> {
    use std::io::Read;
    let file = match std::fs::File::open(path) {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(TorError::Io(error)),
    };
    let mut buf = Vec::with_capacity(MAX_PRIVATE_KEY_FILE_BYTES + 1);
    file.take((MAX_PRIVATE_KEY_FILE_BYTES + 1) as u64)
        .read_to_end(&mut buf)?;
    if buf.len() > MAX_PRIVATE_KEY_FILE_BYTES {
        return Err(TorError::InvalidPrivateKeyFile);
    }
    let text = String::from_utf8(buf).map_err(|_| TorError::InvalidPrivateKeyFile)?;
    let trimmed = text.trim();
    let blob = trimmed.strip_prefix(ED25519_V3_PREFIX).unwrap_or(trimmed);
    if blob.is_empty()
        || !blob
            .bytes()
            .all(|b| b.is_ascii_graphic() && b != b'"' && b != b'\\')
    {
        return Err(TorError::InvalidPrivateKeyFile);
    }
    Ok(Some(blob.to_owned()))
}

pub fn write_private_key_file(path: &std::path::Path, key_blob: &str) -> Result<(), TorError> {
    use std::io::Write;
    if key_blob.is_empty()
        || key_blob.len() + ED25519_V3_PREFIX.len() + 1 > MAX_PRIVATE_KEY_FILE_BYTES
    {
        return Err(TorError::InvalidPrivateKeyFile);
    }
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent)?;
    }
    let mut tmp_name = path
        .file_name()
        .unwrap_or_else(|| std::ffi::OsStr::new("onion_v3_private_key"))
        .to_os_string();
    tmp_name.push(".tmp");
    let tmp_path = path.with_file_name(tmp_name);
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(KEY_FILE_MODE)
        .open(&tmp_path)?;
    std::fs::set_permissions(&tmp_path, std::fs::Permissions::from_mode(KEY_FILE_MODE))?;
    let mut content = String::with_capacity(ED25519_V3_PREFIX.len() + key_blob.len() + 1);
    content.push_str(ED25519_V3_PREFIX);
    content.push_str(key_blob);
    content.push('\n');
    file.write_all(content.as_bytes())?;
    file.sync_all()?;
    drop(file);
    std::fs::rename(&tmp_path, path)?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(KEY_FILE_MODE))?;
    Ok(())
}

fn random_nonce_32() -> Result<[u8; NONCE_BYTES], TorError> {
    use std::io::Read;
    let mut file = std::fs::File::open("/dev/urandom")?;
    let mut buf = [0u8; NONCE_BYTES];
    file.read_exact(&mut buf)?;
    Ok(buf)
}

fn format_hashed_password_command(password: &TorPassword) -> String {
    format!(
        "AUTHENTICATE {}",
        encode_hex_upper(password.as_str().as_bytes())
    )
}

async fn authenticate(
    stream: &mut ControlStream,
    info: &ProtocolInfo,
    password: Option<&TorPassword>,
) -> Result<(), TorError> {
    if let Some(pass) = password
        && info.methods.hashedpassword
    {
        let cmd = format_hashed_password_command(pass);
        stream.command(&cmd).await?;
        return Ok(());
    }
    if info.methods.safecookie
        && let Some(cookie_path) = &info.cookie_file
    {
        let cookie = read_cookie_file(cookie_path)?;
        let client_nonce = random_nonce_32()?;
        let challenge_cmd = format!(
            "AUTHCHALLENGE SAFECOOKIE {}",
            encode_hex_upper(&client_nonce)
        );
        let challenge_reply = stream.command(&challenge_cmd).await?;
        let (server_hash, server_nonce) = parse_authchallenge(&challenge_reply)?;
        let expected_server_hash = safecookie_server_hash(&cookie, &client_nonce, &server_nonce);
        if !ct_eq_32(&server_hash, &expected_server_hash) {
            return Err(TorError::ServerHashMismatch);
        }
        let client_hash = safecookie_client_hash(&cookie, &client_nonce, &server_nonce);
        let auth_cmd = format!("AUTHENTICATE {}", encode_hex_upper(&client_hash));
        stream.command(&auth_cmd).await?;
        return Ok(());
    }
    if info.methods.cookie
        && let Some(cookie_path) = &info.cookie_file
    {
        let cookie = read_cookie_file(cookie_path)?;
        let auth_cmd = format!("AUTHENTICATE {}", encode_hex_upper(&cookie));
        stream.command(&auth_cmd).await?;
        return Ok(());
    }
    if info.methods.null {
        stream.command("AUTHENTICATE").await?;
        return Ok(());
    }
    if let Some(pass) = password {
        let cmd = format_hashed_password_command(pass);
        stream.command(&cmd).await?;
        return Ok(());
    }
    Err(TorError::NoAuthMethod)
}

async fn establish_session(
    config: &TorControlConfig,
) -> Result<(ControlStream, TorSessionInfo), TorError> {
    let mut stream = ControlStream::connect(&config.endpoint).await?;
    let proto_reply = stream.command("PROTOCOLINFO 1").await?;
    let info = parse_protocol_info(&proto_reply)?;
    authenticate(&mut stream, &info, config.password.as_ref()).await?;
    let socks_listeners = match stream.command("GETINFO net/listeners/socks").await {
        Ok(reply) => parse_socks_listeners(&reply),
        Err(_) => Vec::new(),
    };
    let existing_key = match &config.key_path {
        Some(path) => read_private_key_file(path)?,
        None => None,
    };
    let add_cmd = match &existing_key {
        Some(key_blob) => format!(
            "ADD_ONION {ED25519_V3_PREFIX}{key_blob} Port={},{}",
            config.virtual_port, config.target
        ),
        None => format!(
            "ADD_ONION NEW:ED25519-V3 Port={},{}",
            config.virtual_port, config.target
        ),
    };
    let add_reply = stream.command(&add_cmd).await?;
    let (service_id, returned_key) = parse_add_onion(&add_reply)?;
    if existing_key.is_none()
        && let (Some(path), Some(key_blob)) = (&config.key_path, &returned_key)
    {
        write_private_key_file(path, key_blob)?;
    }
    let host = format!("{service_id}.onion");
    let pubkey = crate::net::decode_tor_v3_host(&host).ok_or(TorError::InvalidServiceId)?;
    let onion_addr = crate::net::NetSocketAddr::tor_v3(pubkey, config.virtual_port);
    Ok((
        stream,
        TorSessionInfo {
            service_id,
            onion_addr,
            socks_listeners,
        },
    ))
}

async fn send_del_onion(stream: &mut ControlStream, service_id: &str) {
    let cmd = format!("DEL_ONION {service_id}\r\n");
    let timeout = std::time::Duration::from_secs(SHUTDOWN_TIMEOUT_SECS);
    if stream.write_all(cmd.as_bytes()).await.is_ok() {
        let _ = stream.read_reply_with_timeout(timeout).await;
    }
}

async fn wait_or_shutdown<F>(future: F, shutdown: &mut tokio::sync::watch::Receiver<bool>) -> bool
where
    F: std::future::Future<Output = ()>,
{
    if *shutdown.borrow() {
        return true;
    }
    let mut main_fut = std::pin::pin!(future);
    let mut shut_fut = std::pin::pin!(shutdown.changed());
    std::future::poll_fn(|cx| {
        if shut_fut.as_mut().poll(cx).is_ready() {
            return std::task::Poll::Ready(true);
        }
        if main_fut.as_mut().poll(cx).is_ready() {
            return std::task::Poll::Ready(false);
        }
        std::task::Poll::Pending
    })
    .await
}

pub struct TorController {
    config: TorControlConfig,
}

impl TorController {
    pub fn new(config: TorControlConfig) -> Self {
        Self { config }
    }

    pub async fn run(self, mut shutdown: tokio::sync::watch::Receiver<bool>) {
        let mut backoff = TorBackoff::new();
        loop {
            if *shutdown.borrow() {
                return;
            }
            let session_result = {
                let mut establish = std::pin::pin!(establish_session(&self.config));
                let mut shut = std::pin::pin!(shutdown.changed());
                std::future::poll_fn(|cx| {
                    if shut.as_mut().poll(cx).is_ready() {
                        return std::task::Poll::Ready(None);
                    }
                    match establish.as_mut().poll(cx) {
                        std::task::Poll::Ready(result) => std::task::Poll::Ready(Some(result)),
                        std::task::Poll::Pending => std::task::Poll::Pending,
                    }
                })
                .await
            };
            let Some(session_result) = session_result else {
                return;
            };
            if let Ok((mut stream, session)) = session_result {
                backoff.reset();
                self.config
                    .local_addresses
                    .insert(session.onion_addr, crate::net::LocalScore::Onion);
                let stopped = wait_or_shutdown(stream.wait_for_disconnect(), &mut shutdown).await;
                if stopped {
                    send_del_onion(&mut stream, &session.service_id).await;
                    self.config.local_addresses.remove(session.onion_addr);
                    return;
                }
                self.config.local_addresses.remove(session.onion_addr);
            }
            let delay = backoff.next_delay();
            if wait_or_shutdown(tokio::time::sleep(delay), &mut shutdown).await {
                return;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    fn sample_onion_id() -> String {
        let pubkey = [0x42u8; crate::net::TORV3_PUBKEY_LEN];
        let host = crate::net::encode_tor_v3_host(&pubkey);
        host.strip_suffix(".onion").unwrap().to_owned()
    }

    fn temp_path(name: &str) -> std::path::PathBuf {
        let pid = std::process::id();
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        std::env::temp_dir().join(format!("elo-torcontrol-{name}-{pid}-{nanos}"))
    }

    #[test]
    fn parse_protocol_info_extracts_methods_and_quoted_cookie_path() {
        let reply = ControlReply {
            code: 250,
            lines: vec![
                String::from("PROTOCOLINFO 1"),
                String::from(
                    r#"AUTH METHODS=COOKIE,SAFECOOKIE,HASHEDPASSWORD COOKIEFILE="/run/tor/control auth \"cookie\"""#,
                ),
                String::from(r#"VERSION Tor="0.4.8.10""#),
                String::from("OK"),
            ],
        };
        let info = parse_protocol_info(&reply).unwrap();
        assert!(!info.methods.null);
        assert!(info.methods.cookie);
        assert!(info.methods.safecookie);
        assert!(info.methods.hashedpassword);
        assert_eq!(
            info.cookie_file,
            Some(std::path::PathBuf::from(
                r#"/run/tor/control auth "cookie""#
            ))
        );
    }

    #[test]
    fn parse_protocol_info_supports_null_auth() {
        let reply = ControlReply {
            code: 250,
            lines: vec![
                String::from("PROTOCOLINFO 1"),
                String::from("AUTH METHODS=NULL"),
                String::from("OK"),
            ],
        };
        let info = parse_protocol_info(&reply).unwrap();
        assert!(info.methods.null);
        assert!(!info.methods.cookie);
        assert!(!info.methods.safecookie);
        assert!(!info.methods.hashedpassword);
        assert_eq!(info.cookie_file, None);
    }

    #[test]
    fn safecookie_hashes_are_deterministic_and_distinct() {
        let cookie = [0x11u8; TOR_COOKIE_BYTES];
        let client_nonce = [0x22u8; NONCE_BYTES];
        let server_nonce = [0x33u8; NONCE_BYTES];
        let server_hash = safecookie_server_hash(&cookie, &client_nonce, &server_nonce);
        let client_hash = safecookie_client_hash(&cookie, &client_nonce, &server_nonce);
        assert_ne!(server_hash, client_hash);
        assert!(ct_eq_32(
            &server_hash,
            &safecookie_server_hash(&cookie, &client_nonce, &server_nonce)
        ));
        let mut wrong = server_hash;
        wrong[0] ^= 1;
        assert!(!ct_eq_32(&server_hash, &wrong));
    }

    #[test]
    fn parse_socks_listeners_parses_quoted_and_unquoted_entries() {
        let reply = ControlReply {
            code: 250,
            lines: vec![
                String::from(r#"net/listeners/socks="127.0.0.1:9050" "[::1]:9150""#),
                String::from("OK"),
            ],
        };
        let addrs = parse_socks_listeners(&reply);
        assert_eq!(
            addrs,
            vec![
                "127.0.0.1:9050".parse::<std::net::SocketAddr>().unwrap(),
                "[::1]:9150".parse::<std::net::SocketAddr>().unwrap(),
            ]
        );
    }

    #[test]
    fn backoff_doubles_and_caps_at_max() {
        let mut backoff = TorBackoff::new();
        let seq: Vec<u64> = (0..8).map(|_| backoff.next_delay().as_secs()).collect();
        assert_eq!(seq, vec![1, 2, 4, 8, 16, 32, 60, 60]);
        backoff.reset();
        assert_eq!(backoff.next_delay().as_secs(), 1);
    }

    #[test]
    fn tor_password_debug_is_redacted() {
        let pass = TorPassword::new(String::from("super-secret-value")).unwrap();
        let rendered = format!("{pass:?}");
        assert!(!rendered.contains("super-secret-value"));
        assert!(rendered.contains("redacted"));
    }

    #[test]
    fn private_key_persistence_sets_0600_and_roundtrips() {
        let dir = temp_path("key-perms");
        let path = dir.join("onion_v3_private_key");
        let blob = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA==";
        write_private_key_file(&path, blob).unwrap();
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        let loaded = read_private_key_file(&path).unwrap();
        assert_eq!(loaded.as_deref(), Some(blob));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn mock_controlport_safecookie_persists_key_and_sends_del_onion() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_io()
            .enable_time()
            .build()
            .unwrap();
        runtime.block_on(async {
        let dir = temp_path("safecookie-e2e");
        std::fs::create_dir_all(&dir).unwrap();
        let cookie_path = dir.join("control.authcookie");
        let cookie = [0xABu8; TOR_COOKIE_BYTES];
        std::fs::write(&cookie_path, cookie).unwrap();
        let key_path = dir.join("onion_v3_private_key");
        let service_id = sample_onion_id();
        let fake_key = "ZmFrZS1lZDI1NTE5LXYzLXByaXZhdGUta2V5LWJsb2I=";

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let control_addr = listener.local_addr().unwrap();
        let (events_tx, mut events_rx) = tokio::sync::mpsc::unbounded_channel::<String>();
        let server_service_id = service_id.clone();
        let server_cookie_path = cookie_path.clone();

        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut reader = tokio::io::BufReader::new(&mut socket);
            let mut line = String::new();
            let mut client_nonce = [0u8; NONCE_BYTES];
            let server_nonce = [0x55u8; NONCE_BYTES];
            loop {
                line.clear();
                let n = reader.read_line(&mut line).await.unwrap();
                if n == 0 {
                    break;
                }
                let trimmed = line.trim();
                let _ = events_tx.send(trimmed.to_owned());
                if trimmed == "PROTOCOLINFO 1" {
                    let resp = format!(
                        "250-PROTOCOLINFO 1\r\n250-AUTH METHODS=SAFECOOKIE COOKIEFILE=\"{}\"\r\n250 OK\r\n",
                        server_cookie_path.display()
                    );
                    reader.get_mut().write_all(resp.as_bytes()).await.unwrap();
                } else if let Some(hex_nonce) = trimmed.strip_prefix("AUTHCHALLENGE SAFECOOKIE ") {
                    client_nonce = decode_hex_32(hex_nonce).unwrap();
                    let shash = safecookie_server_hash(&cookie, &client_nonce, &server_nonce);
                    let resp = format!(
                        "250 AUTHCHALLENGE SERVERHASH={} SERVERNONCE={}\r\n",
                        encode_hex_upper(&shash),
                        encode_hex_upper(&server_nonce)
                    );
                    reader.get_mut().write_all(resp.as_bytes()).await.unwrap();
                } else if let Some(hex_client_hash) = trimmed.strip_prefix("AUTHENTICATE ") {
                    let expected = safecookie_client_hash(&cookie, &client_nonce, &server_nonce);
                    let got = decode_hex_32(hex_client_hash).unwrap();
                    assert_eq!(got, expected);
                    reader.get_mut().write_all(b"250 OK\r\n").await.unwrap();
                } else if trimmed == "GETINFO net/listeners/socks" {
                    reader
                        .get_mut()
                        .write_all(b"250-net/listeners/socks=\"127.0.0.1:9050\"\r\n250 OK\r\n")
                        .await
                        .unwrap();
                } else if trimmed.starts_with("ADD_ONION NEW:ED25519-V3 ") {
                    let resp = format!(
                        "250-ServiceID={server_service_id}\r\n250-PrivateKey=ED25519-V3:{fake_key}\r\n250 OK\r\n"
                    );
                    reader.get_mut().write_all(resp.as_bytes()).await.unwrap();
                } else if trimmed == format!("DEL_ONION {server_service_id}") {
                    reader.get_mut().write_all(b"250 OK\r\n").await.unwrap();
                    break;
                } else {
                    reader
                        .get_mut()
                        .write_all(b"510 Unrecognized command\r\n")
                        .await
                        .unwrap();
                }
            }
        });

        let local_addresses = crate::net::SharedLocalAddresses::new();
        let (shut_tx, shut_rx) = tokio::sync::watch::channel(false);
        let controller = TorController::new(TorControlConfig {
            endpoint: TorControlEndpoint::Tcp(control_addr),
            password: None,
            target: "127.0.0.1:18445".parse().unwrap(),
            virtual_port: 18444,
            key_path: Some(key_path.clone()),
            local_addresses: local_addresses.clone(),
        });

        let handle = tokio::spawn(controller.run(shut_rx));
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
        while local_addresses.is_empty() {
            assert!(tokio::time::Instant::now() < deadline);
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        let entries = local_addresses.snapshot();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].addr.addr().to_string(), format!("{service_id}.onion"));
        assert_eq!(entries[0].addr.port(), 18444);
        assert_eq!(entries[0].score, crate::net::LocalScore::Onion);

        let mode = std::fs::metadata(&key_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        assert_eq!(read_private_key_file(&key_path).unwrap().as_deref(), Some(fake_key));

        let _ = shut_tx.send(true);
        handle.await.unwrap();
        server.await.unwrap();
        assert!(local_addresses.is_empty());

        let mut saw_del = false;
        while let Ok(cmd) = events_rx.try_recv() {
            if cmd == format!("DEL_ONION {service_id}") {
                saw_del = true;
            }
        }
        assert!(saw_del);
        let _ = std::fs::remove_dir_all(&dir);
        });
    }

    #[test]
    fn mock_controlport_reconnects_and_reuses_persisted_key() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_io()
            .enable_time()
            .build()
            .unwrap();
        runtime.block_on(async {
        let dir = temp_path("reconnect");
        std::fs::create_dir_all(&dir).unwrap();
        let key_path = dir.join("onion_v3_private_key");
        let service_id = sample_onion_id();
        let fake_key = "cmVjb25uZWN0LWtleS1ibG9i";

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let control_addr = listener.local_addr().unwrap();
        let (reused_tx, mut reused_rx) = tokio::sync::mpsc::unbounded_channel::<String>();
        let server_service_id = service_id.clone();

        let server = tokio::spawn(async move {
            for attempt in 0..2 {
                let (mut socket, _) = listener.accept().await.unwrap();
                let mut reader = tokio::io::BufReader::new(&mut socket);
                let mut line = String::new();
                loop {
                    line.clear();
                    let n = reader.read_line(&mut line).await.unwrap();
                    if n == 0 {
                        break;
                    }
                    let trimmed = line.trim();
                    if trimmed == "PROTOCOLINFO 1" {
                        reader
                            .get_mut()
                            .write_all(b"250-PROTOCOLINFO 1\r\n250-AUTH METHODS=NULL\r\n250 OK\r\n")
                            .await
                            .unwrap();
                    } else if trimmed == "AUTHENTICATE" {
                        reader.get_mut().write_all(b"250 OK\r\n").await.unwrap();
                    } else if trimmed == "GETINFO net/listeners/socks" {
                        reader
                            .get_mut()
                            .write_all(b"250-net/listeners/socks=\r\n250 OK\r\n")
                            .await
                            .unwrap();
                    } else if trimmed.starts_with("ADD_ONION ") {
                        let _ = reused_tx.send(trimmed.to_owned());
                        let resp = if attempt == 0 {
                            format!(
                                "250-ServiceID={server_service_id}\r\n250-PrivateKey=ED25519-V3:{fake_key}\r\n250 OK\r\n"
                            )
                        } else {
                            format!("250-ServiceID={server_service_id}\r\n250 OK\r\n")
                        };
                        reader.get_mut().write_all(resp.as_bytes()).await.unwrap();
                        if attempt == 0 {
                            break;
                        }
                    } else if trimmed.starts_with("DEL_ONION ") {
                        reader.get_mut().write_all(b"250 OK\r\n").await.unwrap();
                        break;
                    }
                }
            }
        });

        let local_addresses = crate::net::SharedLocalAddresses::new();
        let (shut_tx, shut_rx) = tokio::sync::watch::channel(false);
        let controller = TorController::new(TorControlConfig {
            endpoint: TorControlEndpoint::Tcp(control_addr),
            password: None,
            target: "127.0.0.1:18445".parse().unwrap(),
            virtual_port: 18444,
            key_path: Some(key_path),
            local_addresses: local_addresses.clone(),
        });

        let handle = tokio::spawn(controller.run(shut_rx));
        let first_cmd = tokio::time::timeout(std::time::Duration::from_secs(5), reused_rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert!(first_cmd.starts_with("ADD_ONION NEW:ED25519-V3 "));

        let second_cmd = tokio::time::timeout(std::time::Duration::from_secs(5), reused_rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert!(second_cmd.starts_with(&format!("ADD_ONION ED25519-V3:{fake_key} ")));

        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
        while local_addresses.is_empty() {
            assert!(tokio::time::Instant::now() < deadline);
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }

        let _ = shut_tx.send(true);
        handle.await.unwrap();
        server.await.unwrap();
        let _ = std::fs::remove_dir_all(&dir);
        });
    }
}
