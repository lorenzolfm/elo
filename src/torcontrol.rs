use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt};

const DEFAULT_TOR_CONTROL_PORT: u16 = 9051;
const REPLY_LINE_BYTES_MAX: usize = 4096;
const REPLY_LINES_MAX: usize = 64;
const COOKIE_BYTES: usize = 32;
const COOKIE_FILE_READ_BYTES_MAX: usize = 64;
const NONCE_BYTES: usize = 32;
const HASH_BYTES: usize = 32;
const KEY_FILE_BYTES_MAX: usize = 256;
const RECONNECT_INITIAL_SECS: u64 = 1;
const RECONNECT_MAX_SECS: u64 = 60;
const COMMAND_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(15);
const SHUTDOWN_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(3);

const KEY_FILENAME: &str = "onion_v3_private_key";
const KEY_FILENAME_TMP: &str = "onion_v3_private_key.tmp";
const KEY_PREFIX: &str = "ED25519-V3:";
const ONION_SUFFIX: &str = ".onion";
const REPLY_CODE_OK: u16 = 250;
const REASON_BYTES_MAX: usize = 260;
const COMMAND_VERB_BYTES_MAX: usize = 32;
const REPLY_DETAIL_BYTES_MAX: usize = 160;
const AUTH_METHODS_BYTES_MAX: usize = 128;
const ENDPOINT_BYTES_MAX: usize = 120;
const PATH_BYTES_MAX: usize = 120;
const IO_ERROR_BYTES_MAX: usize = 96;
const TRUNCATION_MARK: &str = "...";
const SAFECOOKIE_SERVER_KEY: &[u8] = b"Tor safe cookie authentication server-to-controller hash";
const SAFECOOKIE_CLIENT_KEY: &[u8] = b"Tor safe cookie authentication controller-to-server hash";

const _: () = assert!(DEFAULT_TOR_CONTROL_PORT != 0);
const _: () = assert!(REPLY_LINE_BYTES_MAX == 4096);
const _: () = assert!(REPLY_LINES_MAX == 64);
const _: () = assert!(COOKIE_FILE_READ_BYTES_MAX > COOKIE_BYTES);
const _: () = assert!(KEY_FILE_BYTES_MAX > KEY_PREFIX.len());
const _: () = assert!(RECONNECT_INITIAL_SECS >= 1);
const _: () = assert!(RECONNECT_INITIAL_SECS <= RECONNECT_MAX_SECS);
const _: () = assert!(SHUTDOWN_TIMEOUT.as_secs() < COMMAND_TIMEOUT.as_secs());
const _: () = assert!(COMMAND_VERB_BYTES_MAX >= TRUNCATION_MARK.len());
const _: () = assert!(REPLY_DETAIL_BYTES_MAX >= TRUNCATION_MARK.len());
const _: () = assert!(AUTH_METHODS_BYTES_MAX >= TRUNCATION_MARK.len());
const _: () = assert!(ENDPOINT_BYTES_MAX >= "unix:".len() + TRUNCATION_MARK.len());
const _: () = assert!(PATH_BYTES_MAX >= TRUNCATION_MARK.len());
const _: () = assert!(IO_ERROR_BYTES_MAX >= TRUNCATION_MARK.len());
const _: () = assert!(
    "control connection ".len() + ENDPOINT_BYTES_MAX + ": ".len() + IO_ERROR_BYTES_MAX
        <= REASON_BYTES_MAX
);
const _: () = assert!(
    "control command ".len()
        + COMMAND_VERB_BYTES_MAX
        + " rejected (999): ".len()
        + REPLY_DETAIL_BYTES_MAX
        <= REASON_BYTES_MAX
);
const _: () = assert!(
    "no supported control authentication method (offered: ".len()
        + AUTH_METHODS_BYTES_MAX
        + ")".len()
        <= REASON_BYTES_MAX
);
const _: () = assert!(
    "control cookie file ".len() + PATH_BYTES_MAX + ": ".len() + IO_ERROR_BYTES_MAX
        <= REASON_BYTES_MAX
);
const _: () = assert!(PATH_BYTES_MAX + ": ".len() + IO_ERROR_BYTES_MAX <= REASON_BYTES_MAX);

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TorControlEndpoint {
    Tcp(std::net::SocketAddr),
    Unix(std::path::PathBuf),
}

impl TorControlEndpoint {
    pub fn default_tcp() -> Self {
        Self::Tcp(std::net::SocketAddr::from((
            std::net::Ipv4Addr::LOCALHOST,
            DEFAULT_TOR_CONTROL_PORT,
        )))
    }

    pub fn parse(text: &str) -> Option<Self> {
        if let Some(path) = text.strip_prefix("unix:") {
            if path.is_empty() || path.contains('\0') {
                return None;
            }
            return Some(Self::Unix(std::path::PathBuf::from(path)));
        }
        let addr = text
            .parse::<std::net::SocketAddr>()
            .ok()
            .or_else(|| crate::config::localhost_address(text))?;
        (addr.port() != 0).then_some(Self::Tcp(addr))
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
        if value.is_empty() || value.contains(['\r', '\n', '\0']) {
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

#[derive(Clone, PartialEq, Eq)]
struct OnionKey(String);

impl OnionKey {
    fn parse(text: &str) -> Option<Self> {
        let blob = text.strip_prefix(KEY_PREFIX)?;
        let is_base64 =
            |byte: u8| byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'/' | b'=');
        if blob.is_empty() || !blob.bytes().all(is_base64) || text.len() >= KEY_FILE_BYTES_MAX {
            return None;
        }
        Some(Self(text.to_owned()))
    }

    fn load(dir: &std::path::Path) -> Result<Option<Self>, TorError> {
        let path = dir.join(KEY_FILENAME);
        let bytes = match crate::peer_file::read_bounded_regular(&path, KEY_FILE_BYTES_MAX)
            .map_err(|error| TorError::KeyFile {
                path: path.clone(),
                error,
            })? {
            crate::peer_file::BoundedRead::Missing => return Ok(None),
            crate::peer_file::BoundedRead::TooLarge => {
                return Err(TorError::MalformedKeyFile { path });
            }
            crate::peer_file::BoundedRead::Loaded(bytes) => bytes,
        };
        let text = std::str::from_utf8(&bytes)
            .map_err(|_| TorError::MalformedKeyFile { path: path.clone() })?;
        Self::parse(text.trim())
            .map(Some)
            .ok_or(TorError::MalformedKeyFile { path })
    }

    fn save(&self, dir: &std::path::Path) -> Result<(), TorError> {
        let path = dir.join(KEY_FILENAME);
        let line = format!("{}\n", self.0);
        assert!(line.len() <= KEY_FILE_BYTES_MAX);
        crate::peer_file::write_private(dir, KEY_FILENAME, KEY_FILENAME_TMP, line.as_bytes())
            .map_err(|error| TorError::KeyFile { path, error })
    }
}

impl std::fmt::Debug for OnionKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("OnionKey(<redacted>)")
    }
}

#[derive(Clone, Debug)]
pub struct TorControlConfig {
    pub endpoint: TorControlEndpoint,
    pub password: Option<TorPassword>,
    pub target: std::net::SocketAddr,
    pub virtual_port: std::num::NonZeroU16,
    pub key_dir: Option<std::path::PathBuf>,
    pub local_addresses: crate::net::SharedLocalAddresses,
}

fn sanitize_single_line(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut pending_space = false;
    for character in text.chars() {
        if character.is_control() || character == ' ' {
            pending_space = !out.is_empty();
        } else {
            if pending_space {
                out.push(' ');
                pending_space = false;
            }
            out.push(character);
        }
    }
    out
}

fn truncate_head(text: &str, max_bytes: usize) -> String {
    assert!(max_bytes >= TRUNCATION_MARK.len());
    let sanitized = sanitize_single_line(text);
    if sanitized.len() <= max_bytes {
        return sanitized;
    }
    let prefix_limit = sanitized.floor_char_boundary(max_bytes - TRUNCATION_MARK.len());
    let prefix = sanitized[..prefix_limit].trim_end_matches(' ');
    let out = format!("{prefix}{TRUNCATION_MARK}");
    assert!(out.len() <= max_bytes);
    out
}

fn truncate_path(path: &std::path::Path, max_bytes: usize) -> String {
    assert!(max_bytes >= TRUNCATION_MARK.len());
    let sanitized = sanitize_single_line(&path.to_string_lossy());
    if sanitized.len() <= max_bytes {
        return sanitized;
    }
    let tail_budget = max_bytes - TRUNCATION_MARK.len();
    let start = sanitized.ceil_char_boundary(sanitized.len() - tail_budget);
    let out = format!("{TRUNCATION_MARK}{}", &sanitized[start..]);
    assert!(out.len() <= max_bytes);
    out
}

fn truncate_endpoint(endpoint: &TorControlEndpoint, max_bytes: usize) -> String {
    match endpoint {
        TorControlEndpoint::Tcp(addr) => truncate_head(&addr.to_string(), max_bytes),
        TorControlEndpoint::Unix(path) => {
            let prefix = "unix:";
            assert!(max_bytes >= prefix.len() + TRUNCATION_MARK.len());
            let out = format!("{prefix}{}", truncate_path(path, max_bytes - prefix.len()));
            assert!(out.len() <= max_bytes);
            out
        }
    }
}

fn command_verb(command: &str) -> String {
    let verb = command.split_ascii_whitespace().next().unwrap_or("");
    truncate_head(verb, COMMAND_VERB_BYTES_MAX)
}

fn first_reply_detail(lines: &[String]) -> String {
    lines
        .iter()
        .find_map(|line| {
            let detail = truncate_head(line, REPLY_DETAIL_BYTES_MAX);
            (!detail.is_empty()).then_some(detail)
        })
        .unwrap_or_default()
}

#[derive(Debug)]
enum TorError {
    Connect {
        endpoint: TorControlEndpoint,
        error: std::io::Error,
    },
    ConnectTimeout {
        endpoint: TorControlEndpoint,
    },
    Io(std::io::Error),
    Timeout {
        verb: String,
    },
    LineTooLong,
    TooManyLines,
    MalformedReply,
    CommandRejected {
        verb: String,
        code: u16,
        detail: String,
    },
    PasswordRequired,
    NoAuthMethod {
        offered: String,
    },
    CookieFile {
        path: std::path::PathBuf,
        error: std::io::Error,
    },
    MalformedCookieFile {
        path: std::path::PathBuf,
    },
    ServerHashMismatch,
    KeyFile {
        path: std::path::PathBuf,
        error: std::io::Error,
    },
    MalformedKeyFile {
        path: std::path::PathBuf,
    },
    Closed,
}

impl std::fmt::Display for TorError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Connect { endpoint, error } => write!(
                f,
                "control connection {}: {}",
                truncate_endpoint(endpoint, ENDPOINT_BYTES_MAX),
                truncate_head(&error.to_string(), IO_ERROR_BYTES_MAX)
            ),
            Self::ConnectTimeout { endpoint } => write!(
                f,
                "control connection {} timed out",
                truncate_endpoint(endpoint, ENDPOINT_BYTES_MAX)
            ),
            Self::Io(error) => write!(
                f,
                "control connection: {}",
                truncate_head(&error.to_string(), IO_ERROR_BYTES_MAX)
            ),
            Self::Timeout { verb } => {
                let verb = truncate_head(verb, COMMAND_VERB_BYTES_MAX);
                if verb.is_empty() {
                    f.write_str("control command timed out")
                } else {
                    write!(f, "control command {verb} timed out")
                }
            }
            Self::LineTooLong => {
                write!(f, "control reply line exceeds {REPLY_LINE_BYTES_MAX} bytes")
            }
            Self::TooManyLines => write!(f, "control reply exceeds {REPLY_LINES_MAX} lines"),
            Self::MalformedReply => f.write_str("malformed control reply"),
            Self::CommandRejected { verb, code, detail } => {
                let verb = truncate_head(verb, COMMAND_VERB_BYTES_MAX);
                let detail = truncate_head(detail, REPLY_DETAIL_BYTES_MAX);
                match (verb.is_empty(), detail.is_empty()) {
                    (true, true) => write!(f, "control command rejected ({code})"),
                    (true, false) => write!(f, "control command rejected ({code}): {detail}"),
                    (false, true) => write!(f, "control command {verb} rejected ({code})"),
                    (false, false) => {
                        write!(f, "control command {verb} rejected ({code}): {detail}")
                    }
                }
            }
            Self::PasswordRequired => {
                f.write_str("control authentication requires password; set --torpassword")
            }
            Self::NoAuthMethod { offered } => {
                let offered = truncate_head(offered, AUTH_METHODS_BYTES_MAX);
                if offered.is_empty() {
                    f.write_str("no supported control authentication method (offered: none)")
                } else {
                    write!(
                        f,
                        "no supported control authentication method (offered: {offered})"
                    )
                }
            }
            Self::CookieFile { path, error } => write!(
                f,
                "control cookie file {}: {}",
                truncate_path(path, PATH_BYTES_MAX),
                truncate_head(&error.to_string(), IO_ERROR_BYTES_MAX)
            ),
            Self::MalformedCookieFile { path } => write!(
                f,
                "control cookie file {} is not {COOKIE_BYTES} bytes",
                truncate_path(path, PATH_BYTES_MAX)
            ),
            Self::ServerHashMismatch => f.write_str("control server does not know the cookie"),
            Self::KeyFile { path, error } => write!(
                f,
                "{}: {}",
                truncate_path(path, PATH_BYTES_MAX),
                truncate_head(&error.to_string(), IO_ERROR_BYTES_MAX)
            ),
            Self::MalformedKeyFile { path } => {
                write!(f, "{}: malformed key", truncate_path(path, PATH_BYTES_MAX))
            }
            Self::Closed => f.write_str("control connection closed"),
        }
    }
}

struct TorBackoff {
    delay_secs: u64,
}

impl TorBackoff {
    const fn new() -> Self {
        Self {
            delay_secs: RECONNECT_INITIAL_SECS,
        }
    }

    fn next_delay(&mut self) -> std::time::Duration {
        let delay_secs = self.delay_secs;
        assert!(delay_secs >= RECONNECT_INITIAL_SECS);
        assert!(delay_secs <= RECONNECT_MAX_SECS);
        self.delay_secs = (delay_secs * 2).min(RECONNECT_MAX_SECS);
        std::time::Duration::from_secs(delay_secs)
    }

    fn reset(&mut self) {
        self.delay_secs = RECONNECT_INITIAL_SECS;
    }
}

#[derive(Debug, PartialEq, Eq)]
struct ControlReply {
    code: u16,
    lines: Vec<String>,
}

enum ReplyLineKind {
    Middle,
    Data,
    End,
}

fn parse_reply_line(line: &str) -> Result<(u16, ReplyLineKind, &str), TorError> {
    let (head, body) = line.split_at_checked(4).ok_or(TorError::MalformedReply)?;
    let &[
        hundreds @ b'0'..=b'9',
        tens @ b'0'..=b'9',
        ones @ b'0'..=b'9',
        separator,
    ] = head.as_bytes()
    else {
        return Err(TorError::MalformedReply);
    };
    let kind = match separator {
        b'-' => ReplyLineKind::Middle,
        b'+' => ReplyLineKind::Data,
        b' ' => ReplyLineKind::End,
        _ => return Err(TorError::MalformedReply),
    };
    let code =
        u16::from(hundreds - b'0') * 100 + u16::from(tens - b'0') * 10 + u16::from(ones - b'0');
    assert!(code <= 999);
    Ok((code, kind, body))
}

trait ControlIo: tokio::io::AsyncRead + tokio::io::AsyncWrite + Send + Unpin {}

impl<T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Send + Unpin> ControlIo for T {}

struct ControlStream(tokio::io::BufReader<Box<dyn ControlIo>>);

impl ControlStream {
    fn new(io: impl ControlIo + 'static) -> Self {
        Self(tokio::io::BufReader::new(Box::new(io)))
    }

    async fn connect(endpoint: &TorControlEndpoint) -> Result<Self, TorError> {
        let connect = async {
            Ok(match endpoint {
                TorControlEndpoint::Tcp(addr) => {
                    Self::new(tokio::net::TcpStream::connect(addr).await?)
                }
                TorControlEndpoint::Unix(path) => {
                    Self::new(tokio::net::UnixStream::connect(path).await?)
                }
            })
        };
        tokio::time::timeout(COMMAND_TIMEOUT, connect)
            .await
            .map_err(|_| TorError::ConnectTimeout {
                endpoint: endpoint.clone(),
            })?
            .map_err(|error| TorError::Connect {
                endpoint: endpoint.clone(),
                error,
            })
    }

    async fn read_line(&mut self) -> Result<String, TorError> {
        let line_bytes_max = u64::try_from(REPLY_LINE_BYTES_MAX).expect("line limit fits in u64");
        let mut line = Vec::new();
        (&mut self.0)
            .take(line_bytes_max)
            .read_until(b'\n', &mut line)
            .await
            .map_err(TorError::Io)?;
        assert!(line.len() <= REPLY_LINE_BYTES_MAX);
        if line.is_empty() {
            return Err(TorError::Closed);
        }
        let Some(body) = line.strip_suffix(b"\n") else {
            return Err(if line.len() == REPLY_LINE_BYTES_MAX {
                TorError::LineTooLong
            } else {
                TorError::Closed
            });
        };
        let body = body.strip_suffix(b"\r").unwrap_or(body);
        String::from_utf8(body.to_vec()).map_err(|_| TorError::MalformedReply)
    }

    async fn read_reply(&mut self) -> Result<ControlReply, TorError> {
        let mut lines = Vec::new();
        let mut reply_code = None;
        let mut data: Option<String> = None;
        for _ in 0..REPLY_LINES_MAX {
            let line = self.read_line().await?;
            if let Some(mut block) = data.take() {
                if line == "." {
                    lines.push(block);
                } else {
                    block.push('\n');
                    block.push_str(line.strip_prefix('.').unwrap_or(&line));
                    data = Some(block);
                }
                continue;
            }
            let (code, kind, body) = parse_reply_line(&line)?;
            if *reply_code.get_or_insert(code) != code {
                return Err(TorError::MalformedReply);
            }
            match kind {
                ReplyLineKind::Middle => lines.push(body.to_owned()),
                ReplyLineKind::Data => data = Some(body.to_owned()),
                ReplyLineKind::End => {
                    lines.push(body.to_owned());
                    return Ok(ControlReply { code, lines });
                }
            }
        }
        Err(TorError::TooManyLines)
    }

    async fn command(&mut self, command: &str) -> Result<ControlReply, TorError> {
        assert!(!command.contains(['\r', '\n']));
        let verb = command_verb(command);
        let exchange = async {
            let io = self.0.get_mut();
            io.write_all(format!("{command}\r\n").as_bytes())
                .await
                .map_err(TorError::Io)?;
            io.flush().await.map_err(TorError::Io)?;
            self.read_reply().await
        };
        let reply = tokio::time::timeout(COMMAND_TIMEOUT, exchange)
            .await
            .map_err(|_| TorError::Timeout { verb: verb.clone() })??;
        if reply.code != REPLY_CODE_OK {
            return Err(TorError::CommandRejected {
                verb,
                code: reply.code,
                detail: first_reply_detail(&reply.lines),
            });
        }
        Ok(reply)
    }

    async fn wait_for_close(&mut self) -> TorError {
        let mut ignored = [0_u8; 256];
        loop {
            match self.0.read(&mut ignored).await {
                Ok(0) => return TorError::Closed,
                Ok(count) => assert!(count <= ignored.len()),
                Err(error) => return TorError::Io(error),
            }
        }
    }
}

#[derive(Debug, Default, PartialEq, Eq)]
struct AuthMethods {
    null: bool,
    hashed_password: bool,
    safe_cookie_file: Option<std::path::PathBuf>,
    offered: String,
}

fn parse_auth_methods(reply: &ControlReply) -> Result<AuthMethods, TorError> {
    use std::os::unix::ffi::OsStringExt;

    let mut rest = reply
        .lines
        .iter()
        .find_map(|line| line.strip_prefix("AUTH "))
        .ok_or(TorError::MalformedReply)?;
    let mut methods = "";
    let mut cookie_file = None;
    while !rest.is_empty() {
        let length_before = rest.len();
        if let Some(value) = rest.strip_prefix("COOKIEFILE=") {
            let (path, after) = parse_value(value)?;
            cookie_file = Some(std::path::PathBuf::from(std::ffi::OsString::from_vec(path)));
            rest = after.trim_start_matches(' ');
        } else {
            let (token, after) = rest.split_once(' ').unwrap_or((rest, ""));
            methods = token.strip_prefix("METHODS=").unwrap_or(methods);
            rest = after;
        }
        assert!(rest.len() < length_before);
    }
    let offers = |name: &str| methods.split(',').any(|method| method == name);
    Ok(AuthMethods {
        null: offers("NULL"),
        hashed_password: offers("HASHEDPASSWORD"),
        safe_cookie_file: cookie_file.filter(|_| offers("SAFECOOKIE")),
        offered: truncate_head(methods, AUTH_METHODS_BYTES_MAX),
    })
}

fn parse_value(input: &str) -> Result<(Vec<u8>, &str), TorError> {
    let Some(quoted) = input.strip_prefix('"') else {
        let (token, _) = input.split_once(' ').unwrap_or((input, ""));
        return Ok((token.as_bytes().to_vec(), &input[token.len()..]));
    };
    let bytes = quoted.as_bytes();
    let mut value = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        match bytes[index] {
            b'"' => return Ok((value, &quoted[index + 1..])),
            b'\\' => {
                let (byte, escape_length) = parse_escape(&bytes[index + 1..])?;
                value.push(byte);
                index += 1 + escape_length;
            }
            byte => {
                value.push(byte);
                index += 1;
            }
        }
    }
    Err(TorError::MalformedReply)
}

fn parse_escape(escape: &[u8]) -> Result<(u8, usize), TorError> {
    match *escape {
        [
            high @ b'0'..=b'3',
            middle @ b'0'..=b'7',
            low @ b'0'..=b'7',
            ..,
        ] => Ok((
            ((high - b'0') << 6) | ((middle - b'0') << 3) | (low - b'0'),
            3,
        )),
        [b'n', ..] => Ok((b'\n', 1)),
        [b'r', ..] => Ok((b'\r', 1)),
        [b't', ..] => Ok((b'\t', 1)),
        [byte, ..] => Ok((byte, 1)),
        [] => Err(TorError::MalformedReply),
    }
}

fn safecookie_hash(
    key: &[u8],
    cookie: &[u8; COOKIE_BYTES],
    client_nonce: &[u8; NONCE_BYTES],
    server_nonce: &[u8; NONCE_BYTES],
) -> [u8; HASH_BYTES] {
    use bitcoin_hashes::{Hash, HashEngine};

    let mut engine =
        bitcoin_hashes::hmac::HmacEngine::<bitcoin_hashes::sha256::HashEngine>::new(key);
    engine.input(cookie);
    engine.input(client_nonce);
    engine.input(server_nonce);
    engine.finalize().to_byte_array()
}

fn constant_time_eq(left: &[u8; HASH_BYTES], right: &[u8; HASH_BYTES]) -> bool {
    let mut difference = 0_u8;
    for (left, right) in left.iter().zip(right) {
        difference |= left ^ right;
    }
    difference == 0
}

fn parse_auth_challenge(
    reply: &ControlReply,
) -> Result<([u8; HASH_BYTES], [u8; NONCE_BYTES]), TorError> {
    fn field<const N: usize>(fields: &str, name: &str) -> Result<[u8; N], TorError> {
        fields
            .split(' ')
            .find_map(|field| field.strip_prefix(name))
            .and_then(crate::descriptor::decode_hex_bytes)
            .and_then(|bytes| bytes.try_into().ok())
            .ok_or(TorError::MalformedReply)
    }

    let fields = reply
        .lines
        .iter()
        .find_map(|line| line.strip_prefix("AUTHCHALLENGE "))
        .ok_or(TorError::MalformedReply)?;
    Ok((
        field(fields, "SERVERHASH=")?,
        field(fields, "SERVERNONCE=")?,
    ))
}

fn parse_socks_listener(reply: &ControlReply) -> Option<std::net::SocketAddr> {
    let mut rest = reply
        .lines
        .iter()
        .find_map(|line| line.strip_prefix("net/listeners/socks="))?;
    while !rest.is_empty() {
        let length_before = rest.len();
        let (listener, after) = parse_value(rest).ok()?;
        if let Some(addr) = std::str::from_utf8(&listener)
            .ok()
            .and_then(|text| text.parse::<std::net::SocketAddr>().ok())
            && addr.port() != 0
        {
            return Some(addr);
        }
        rest = after.strip_prefix(' ').unwrap_or(after);
        assert!(rest.len() < length_before);
    }
    None
}

type OnionPubkey = [u8; crate::net::TORV3_PUBKEY_LEN];

fn parse_add_onion(reply: &ControlReply) -> Result<(OnionPubkey, Option<OnionKey>), TorError> {
    let value = |name: &str| reply.lines.iter().find_map(|line| line.strip_prefix(name));
    let pubkey = value("ServiceID=")
        .and_then(|id| crate::net::decode_tor_v3_host(&format!("{id}{ONION_SUFFIX}")))
        .ok_or(TorError::MalformedReply)?;
    let key = value("PrivateKey=")
        .map(|text| OnionKey::parse(text).ok_or(TorError::MalformedReply))
        .transpose()?;
    Ok((pubkey, key))
}

fn decode_cookie_read(
    path: std::path::PathBuf,
    read: crate::peer_file::BoundedRead,
) -> Result<[u8; COOKIE_BYTES], TorError> {
    match read {
        crate::peer_file::BoundedRead::Loaded(bytes) => bytes
            .try_into()
            .map_err(|_| TorError::MalformedCookieFile { path }),
        crate::peer_file::BoundedRead::Missing => Err(TorError::CookieFile {
            path,
            error: std::io::Error::from(std::io::ErrorKind::NotFound),
        }),
        crate::peer_file::BoundedRead::TooLarge => Err(TorError::MalformedCookieFile { path }),
    }
}

fn read_cookie_file(path: &std::path::Path) -> Result<[u8; COOKIE_BYTES], TorError> {
    let canonical = path.canonicalize().map_err(|error| TorError::CookieFile {
        path: path.to_path_buf(),
        error,
    })?;
    let read = crate::peer_file::read_bounded_regular(&canonical, COOKIE_FILE_READ_BYTES_MAX)
        .map_err(|error| TorError::CookieFile {
            path: canonical.clone(),
            error,
        })?;
    decode_cookie_read(canonical, read)
}

fn random_nonce() -> Result<[u8; NONCE_BYTES], TorError> {
    let mut nonce = [0_u8; NONCE_BYTES];
    std::fs::File::open("/dev/urandom")
        .and_then(|mut source| std::io::Read::read_exact(&mut source, &mut nonce))
        .map_err(TorError::Io)?;
    Ok(nonce)
}

async fn authenticate(
    stream: &mut ControlStream,
    methods: &AuthMethods,
    password: Option<&TorPassword>,
) -> Result<(), TorError> {
    let command = if let Some(password) = password
        && methods.hashed_password
    {
        format!(
            "AUTHENTICATE {}",
            crate::json::hex_lower(password.as_str().as_bytes())
        )
    } else if methods.null {
        String::from("AUTHENTICATE")
    } else if let Some(path) = &methods.safe_cookie_file {
        let proof = prove_cookie(stream, path).await?;
        format!("AUTHENTICATE {}", crate::json::hex_lower(&proof))
    } else if methods.hashed_password {
        return Err(TorError::PasswordRequired);
    } else {
        return Err(TorError::NoAuthMethod {
            offered: methods.offered.clone(),
        });
    };
    stream.command(&command).await?;
    Ok(())
}

async fn prove_cookie(
    stream: &mut ControlStream,
    cookie_file: &std::path::Path,
) -> Result<[u8; HASH_BYTES], TorError> {
    let cookie = read_cookie_file(cookie_file)?;
    let client_nonce = random_nonce()?;
    let reply = stream
        .command(&format!(
            "AUTHCHALLENGE SAFECOOKIE {}",
            crate::json::hex_lower(&client_nonce)
        ))
        .await?;
    let (server_hash, server_nonce) = parse_auth_challenge(&reply)?;
    let expected_hash =
        safecookie_hash(SAFECOOKIE_SERVER_KEY, &cookie, &client_nonce, &server_nonce);
    if !constant_time_eq(&server_hash, &expected_hash) {
        return Err(TorError::ServerHashMismatch);
    }
    Ok(safecookie_hash(
        SAFECOOKIE_CLIENT_KEY,
        &cookie,
        &client_nonce,
        &server_nonce,
    ))
}

fn reachable_target(target: std::net::SocketAddr) -> std::net::SocketAddr {
    assert_ne!(target.port(), 0);
    let ip = match target.ip() {
        std::net::IpAddr::V4(ip) if ip.is_unspecified() => std::net::Ipv4Addr::LOCALHOST.into(),
        std::net::IpAddr::V6(ip) if ip.is_unspecified() => std::net::Ipv6Addr::LOCALHOST.into(),
        ip => ip,
    };
    assert!(!ip.is_unspecified());
    std::net::SocketAddr::new(ip, target.port())
}

struct TorSession {
    stream: ControlStream,
    pubkey: OnionPubkey,
    socks_listener: Option<std::net::SocketAddr>,
}

impl TorSession {
    async fn establish(config: &TorControlConfig) -> Result<Self, TorError> {
        let mut stream = ControlStream::connect(&config.endpoint).await?;
        let methods = parse_auth_methods(&stream.command("PROTOCOLINFO 1").await?)?;
        authenticate(&mut stream, &methods, config.password.as_ref()).await?;
        let socks_listener = match stream.command("GETINFO net/listeners/socks").await {
            Ok(reply) => parse_socks_listener(&reply),
            Err(TorError::CommandRejected { .. }) => None,
            Err(error) => return Err(error),
        };
        let saved_key = match &config.key_dir {
            Some(dir) => OnionKey::load(dir)?,
            None => None,
        };
        let key = saved_key
            .as_ref()
            .map_or("NEW:ED25519-V3", |key| key.0.as_str());
        let reply = stream
            .command(&format!(
                "ADD_ONION {key} Port={},{}",
                config.virtual_port,
                reachable_target(config.target)
            ))
            .await?;
        let (pubkey, new_key) = parse_add_onion(&reply)?;
        if saved_key.is_none()
            && let Some(dir) = &config.key_dir
        {
            new_key.ok_or(TorError::MalformedReply)?.save(dir)?;
        }
        Ok(Self {
            stream,
            pubkey,
            socks_listener,
        })
    }

    async fn remove_service(mut self) {
        let host = crate::net::encode_tor_v3_host(&self.pubkey);
        let service_id = host
            .strip_suffix(ONION_SUFFIX)
            .expect("onion host ends with its suffix");
        let command = format!("DEL_ONION {service_id}");
        let _ = tokio::time::timeout(SHUTDOWN_TIMEOUT, self.stream.command(&command)).await;
    }
}

async fn unless_shutdown<T>(
    shutdown: &mut tokio::sync::watch::Receiver<bool>,
    work: impl Future<Output = T>,
) -> Option<T> {
    let mut stop = std::pin::pin!(shutdown.wait_for(|stop| *stop));
    let mut work = std::pin::pin!(work);
    std::future::poll_fn(|context| {
        if stop.as_mut().poll(context).is_ready() {
            return std::task::Poll::Ready(None);
        }
        work.as_mut().poll(context).map(Some)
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

    pub async fn run(
        self,
        mut shutdown: tokio::sync::watch::Receiver<bool>,
        on_log: impl Fn(&crate::logging::Event<'_>),
    ) {
        let config = &self.config;
        let mut backoff = TorBackoff::new();
        let mut reported = None;
        loop {
            let established = unless_shutdown(&mut shutdown, TorSession::establish(config)).await;
            let error = match established {
                None => return,
                Some(Err(error)) => error,
                Some(Ok(mut session)) => {
                    backoff.reset();
                    reported = None;
                    let address = crate::net::NetSocketAddr::tor_v3(
                        session.pubkey,
                        config.virtual_port.get(),
                    );
                    config
                        .local_addresses
                        .insert(address, crate::net::LocalScore::Onion);
                    on_log(&crate::logging::Event::TorOnion {
                        address,
                        target: config.target,
                        socks: session.socks_listener,
                    });
                    let closed =
                        unless_shutdown(&mut shutdown, session.stream.wait_for_close()).await;
                    config
                        .local_addresses
                        .remove(address, crate::net::LocalScore::Onion);
                    let Some(error) = closed else {
                        session.remove_service().await;
                        return;
                    };
                    error
                }
            };
            let wait = backoff.next_delay();
            let reason = error.to_string();
            if reported.as_ref() != Some(&reason) {
                on_log(&crate::logging::Event::TorFailure {
                    reason: &reason,
                    wait,
                });
                reported = Some(reason);
            }
            if unless_shutdown(&mut shutdown, tokio::time::sleep(wait))
                .await
                .is_none()
            {
                return;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt};

    const PUBKEY: super::OnionPubkey = [0x42; crate::net::TORV3_PUBKEY_LEN];

    fn service_id() -> String {
        crate::net::encode_tor_v3_host(&PUBKEY)
            .strip_suffix(super::ONION_SUFFIX)
            .unwrap()
            .to_owned()
    }

    fn temp_dir(name: &str) -> std::path::PathBuf {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "elo-torcontrol-{name}-{}-{nanos}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn reply(lines: &[&str]) -> super::ControlReply {
        super::ControlReply {
            code: super::REPLY_CODE_OK,
            lines: lines.iter().map(|&line| line.to_owned()).collect(),
        }
    }

    fn block_on<T>(work: impl Future<Output = T>) -> T {
        tokio::runtime::Builder::new_current_thread()
            .enable_io()
            .enable_time()
            .build()
            .unwrap()
            .block_on(work)
    }

    async fn read_served(bytes: &[u8]) -> Result<super::ControlReply, super::TorError> {
        let (client, mut server) = tokio::io::duplex(1 << 20);
        server.write_all(bytes).await.unwrap();
        drop(server);
        super::ControlStream::new(client).read_reply().await
    }

    #[test]
    fn endpoint_parses_tcp_localhost_and_unix_and_rejects_the_rest() {
        let tcp = |text: &str| super::TorControlEndpoint::Tcp(text.parse().unwrap());
        for (text, expected) in [
            ("127.0.0.1:9051", Some(tcp("127.0.0.1:9051"))),
            ("[::1]:9051", Some(tcp("[::1]:9051"))),
            ("LocalHost:9151", Some(tcp("127.0.0.1:9151"))),
            (
                "unix:/run/tor/control",
                Some(super::TorControlEndpoint::Unix("/run/tor/control".into())),
            ),
            ("localhost:0", None),
            ("127.0.0.1:0", None),
            ("127.0.0.1", None),
            ("unix:", None),
            ("tor.example:9051", None),
        ] {
            assert_eq!(super::TorControlEndpoint::parse(text), expected, "{text}");
        }
    }

    #[test]
    fn replies_keep_lines_and_data_blocks_and_reject_malformed_input() {
        block_on(async {
            let ok = read_served(b"250-a=1\r\n250+b=\r\nx\r\n..y\r\n.\r\n250 OK\r\n")
                .await
                .unwrap();
            assert_eq!(ok, reply(&["a=1", "b=\nx\n.y", "OK"]));

            for malformed in [
                "250\r\n",
                "2x0 OK\r\n",
                "250*OK\r\n",
                "250\u{e9}OK\r\n",
                "250-a\r\n251 b\r\n",
            ] {
                assert!(
                    matches!(
                        read_served(malformed.as_bytes()).await,
                        Err(super::TorError::MalformedReply)
                    ),
                    "{malformed:?}"
                );
            }
            for cut in ["", "250 O", "250-a\r\n"] {
                assert!(
                    matches!(
                        read_served(cut.as_bytes()).await,
                        Err(super::TorError::Closed)
                    ),
                    "{cut:?}"
                );
            }
        });
    }

    #[test]
    fn reply_line_and_data_block_sizes_are_bounded() {
        block_on(async {
            let longest = super::REPLY_LINE_BYTES_MAX - "250 \r\n".len();
            let exact = format!("250 {}\r\n", "a".repeat(longest));
            assert_eq!(
                read_served(exact.as_bytes()).await.unwrap().lines[0].len(),
                longest
            );
            let over = format!("250 {}\r\n", "a".repeat(longest + 1));
            assert!(matches!(
                read_served(over.as_bytes()).await,
                Err(super::TorError::LineTooLong)
            ));

            let block =
                |lines: usize| format!("250+x=\r\n{}.\r\n250 OK\r\n", "y\r\n".repeat(lines));
            assert!(
                read_served(block(super::REPLY_LINES_MAX - 3).as_bytes())
                    .await
                    .is_ok()
            );
            assert!(matches!(
                read_served(block(super::REPLY_LINES_MAX - 2).as_bytes()).await,
                Err(super::TorError::TooManyLines)
            ));
        });
    }

    #[test]
    fn auth_methods_unescape_the_cookie_path_and_need_safecookie_for_it() {
        let methods = super::parse_auth_methods(&reply(&[
            "PROTOCOLINFO 1",
            r#"AUTH METHODS=COOKIE,SAFECOOKIE,HASHEDPASSWORD COOKIEFILE="/run/jos\303\251 \"tor\"/METHODS=NULL""#,
            r#"VERSION Tor="0.4.8.10""#,
            "OK",
        ]))
        .unwrap();
        assert_eq!(
            methods,
            super::AuthMethods {
                null: false,
                hashed_password: true,
                safe_cookie_file: Some("/run/jos\u{e9} \"tor\"/METHODS=NULL".into()),
                offered: String::from("COOKIE,SAFECOOKIE,HASHEDPASSWORD"),
            }
        );

        let plain_cookie =
            super::parse_auth_methods(&reply(&[r#"AUTH METHODS=COOKIE COOKIEFILE="/etc/key""#]))
                .unwrap();
        assert_eq!(
            plain_cookie,
            super::AuthMethods {
                offered: String::from("COOKIE"),
                ..super::AuthMethods::default()
            }
        );

        for malformed in ["VERSION", r#"AUTH METHODS=SAFECOOKIE COOKIEFILE="/a"#] {
            assert!(super::parse_auth_methods(&reply(&[malformed])).is_err());
        }
    }

    #[test]
    fn authenticate_never_sends_a_password_or_cookie_that_was_not_asked_for() {
        block_on(async {
            let password = super::TorPassword::new(String::from("s3cr3t")).unwrap();
            let (client, mut server) = tokio::io::duplex(1024);
            let mut stream = super::ControlStream::new(client);
            let refused =
                super::authenticate(&mut stream, &super::AuthMethods::default(), Some(&password))
                    .await;
            assert!(matches!(
                refused,
                Err(super::TorError::NoAuthMethod { offered }) if offered.is_empty()
            ));
            drop(stream);
            let mut sent = Vec::new();
            tokio::io::AsyncReadExt::read_to_end(&mut server, &mut sent)
                .await
                .unwrap();
            assert!(sent.is_empty());
        });
    }

    #[test]
    fn cookie_file_must_be_a_regular_file_of_32_bytes() {
        let dir = temp_dir("cookie");
        let path = dir.join("cookie");
        std::fs::write(&path, [7; super::COOKIE_BYTES]).unwrap();
        assert_eq!(
            super::read_cookie_file(&path).unwrap(),
            [7; super::COOKIE_BYTES]
        );
        for length in [0, super::COOKIE_BYTES - 1, super::COOKIE_BYTES + 1, 4096] {
            std::fs::write(&path, vec![7; length]).unwrap();
            assert!(matches!(
                super::read_cookie_file(&path),
                Err(super::TorError::MalformedCookieFile { .. })
            ));
        }
        for not_a_file in [dir.clone(), dir.join("missing")] {
            assert!(matches!(
                super::read_cookie_file(&not_a_file),
                Err(super::TorError::CookieFile { .. })
            ));
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn onion_key_round_trips_with_0600_and_rejects_malformed_files() {
        use std::os::unix::fs::PermissionsExt;

        let dir = temp_dir("key");
        let path = dir.join(super::KEY_FILENAME);
        assert_eq!(super::OnionKey::load(&dir).unwrap(), None);
        let key = super::OnionKey::parse("ED25519-V3:AAAA+/==").unwrap();
        assert!(!format!("{key:?}").contains("AAAA"));
        key.save(&dir).unwrap();
        assert_eq!(super::OnionKey::load(&dir).unwrap(), Some(key));
        let mode = std::fs::metadata(&path).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);

        let too_long = format!("ED25519-V3:{}", "A".repeat(super::KEY_FILE_BYTES_MAX));
        for malformed in [
            "",
            "ED25519-V3:",
            "RSA1024:AAAA",
            "ED25519-V3:AAAA Port=22,127.0.0.1:22",
            "ED25519-V3:AAAA\r\nDEL_ONION x",
            &too_long,
        ] {
            std::fs::write(&path, malformed).unwrap();
            assert!(
                matches!(
                    super::OnionKey::load(&dir),
                    Err(super::TorError::MalformedKeyFile { .. })
                ),
                "{malformed:?}"
            );
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn socks_listener_is_the_first_tcp_address() {
        for (line, expected) in [
            (
                r#"net/listeners/socks="unix:/run/tor/socks" "127.0.0.1:9050" "[::1]:9150""#,
                Some("127.0.0.1:9050"),
            ),
            ("net/listeners/socks=[::1]:9150", Some("[::1]:9150")),
            ("net/listeners/socks=", None),
            (r#"net/listeners/socks="127.0.0.1:0""#, None),
            (r#"net/listeners/socks="127.0.0.1:9050"#, None),
        ] {
            assert_eq!(
                super::parse_socks_listener(&reply(&[line, "OK"])),
                expected.map(|addr| addr.parse().unwrap()),
                "{line}"
            );
        }
    }

    #[test]
    fn add_onion_reply_needs_a_valid_service_id_and_key() {
        let id = format!("ServiceID={}", service_id());
        let (pubkey, key) = super::parse_add_onion(&reply(&[&id, "OK"])).unwrap();
        assert_eq!(pubkey, PUBKEY);
        assert_eq!(key, None);
        let (_, key) =
            super::parse_add_onion(&reply(&[&id, "PrivateKey=ED25519-V3:AAAA", "OK"])).unwrap();
        assert_eq!(key, super::OnionKey::parse("ED25519-V3:AAAA"));
        assert!(super::parse_add_onion(&reply(&["ServiceID=short", "OK"])).is_err());
        assert!(super::parse_add_onion(&reply(&[&id, "PrivateKey=RSA1024:AAAA"])).is_err());
        assert!(super::parse_add_onion(&reply(&["OK"])).is_err());
    }

    #[test]
    fn tor_reaches_a_listener_on_any_address_over_loopback() {
        for (target, expected) in [
            ("0.0.0.0:8334", "127.0.0.1:8334"),
            ("[::]:8334", "[::1]:8334"),
            ("127.0.0.2:8334", "127.0.0.2:8334"),
            ("10.0.0.5:8334", "10.0.0.5:8334"),
        ] {
            assert_eq!(
                super::reachable_target(target.parse().unwrap()),
                expected.parse::<std::net::SocketAddr>().unwrap()
            );
        }
    }

    #[test]
    fn backoff_doubles_up_to_the_limit() {
        let mut backoff = super::TorBackoff::new();
        let delays: Vec<u64> = (0..8).map(|_| backoff.next_delay().as_secs()).collect();
        assert_eq!(delays, vec![1, 2, 4, 8, 16, 32, 60, 60]);
        backoff.reset();
        assert_eq!(backoff.next_delay().as_secs(), 1);
    }

    #[test]
    fn password_debug_is_redacted() {
        let password = super::TorPassword::new(String::from("super-secret-value")).unwrap();
        assert!(!format!("{password:?}").contains("super-secret-value"));
        for invalid in ["", "a\rb", "a\nb", "a\0b"] {
            assert_eq!(super::TorPassword::new(invalid.to_owned()), None);
        }
    }

    #[test]
    fn controller_reconnects_with_the_saved_key_and_logs_each_new_failure_once() {
        let dir = temp_dir("reconnect");
        let onion = crate::net::NetSocketAddr::tor_v3(PUBKEY, 18444);
        let local_addresses = crate::net::SharedLocalAddresses::new();
        let log = std::cell::RefCell::new(Vec::new());
        block_on(async {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let controller = super::TorController::new(super::TorControlConfig {
                endpoint: super::TorControlEndpoint::Tcp(listener.local_addr().unwrap()),
                password: None,
                target: "127.0.0.1:18445".parse().unwrap(),
                virtual_port: std::num::NonZeroU16::new(18444).unwrap(),
                key_dir: Some(dir.clone()),
                local_addresses: local_addresses.clone(),
            });
            let (stop, stopped) = tokio::sync::watch::channel(false);
            let served_addresses = local_addresses.clone();
            let server = tokio::spawn(async move {
                let mut added = Vec::new();
                for session in 0..4 {
                    let (socket, _) = listener.accept().await.unwrap();
                    assert!(served_addresses.is_empty());
                    let mut socket = tokio::io::BufReader::new(socket);
                    if session < 2 {
                        socket.write_all(b"HTTP/1.1 400\r\n").await.unwrap();
                        continue;
                    }
                    let mut line = String::new();
                    while added.len() < session - 1 {
                        line.clear();
                        assert_ne!(socket.read_line(&mut line).await.unwrap(), 0);
                        let command = line.trim_end().to_owned();
                        let answer = match command.split(' ').next().unwrap() {
                            "PROTOCOLINFO" => String::from("250-AUTH METHODS=NULL\r\n250 OK\r\n"),
                            "GETINFO" => String::from("552 Unrecognized key\r\n"),
                            "ADD_ONION" => {
                                added.push(command);
                                format!(
                                    "250-ServiceID={}\r\n250-PrivateKey=ED25519-V3:AAAA\r\n250 OK\r\n",
                                    service_id()
                                )
                            }
                            _ => String::from("250 OK\r\n"),
                        };
                        socket.write_all(answer.as_bytes()).await.unwrap();
                    }
                    while served_addresses.is_empty() {
                        tokio::time::sleep(std::time::Duration::from_millis(1)).await;
                    }
                    assert_eq!(served_addresses.snapshot()[0].addr, onion);
                    if session == 3 {
                        stop.send(true).unwrap();
                        line.clear();
                        socket.read_line(&mut line).await.unwrap();
                        assert_eq!(line.trim_end(), format!("DEL_ONION {}", service_id()));
                    }
                }
                added
            });
            controller
                .run(stopped, |event| {
                    let mut line = Vec::new();
                    event.write(&mut line).unwrap();
                    log.borrow_mut().push(String::from_utf8(line).unwrap());
                })
                .await;
            let added = server.await.unwrap();
            assert_eq!(
                added,
                [
                    "ADD_ONION NEW:ED25519-V3 Port=18444,127.0.0.1:18445",
                    "ADD_ONION ED25519-V3:AAAA Port=18444,127.0.0.1:18445",
                ]
            );
        });
        assert!(local_addresses.is_empty());
        let ready = format!("level=info event=tor_onion address={onion} target=127.0.0.1:18445\n");
        assert_eq!(
            log.into_inner(),
            [
                "level=warn event=tor_failure reason=\"malformed control reply\" wait_ms=1000\n",
                &ready,
                "level=warn event=tor_failure reason=\"control connection closed\" wait_ms=1000\n",
                &ready,
            ]
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn command_rejected_captures_verb_and_bounded_detail_without_leaking_arguments() {
        block_on(async {
            let (client, server) = tokio::io::duplex(4096);
            let mut stream = super::ControlStream::new(client);
            let responder = tokio::spawn(async move {
                let mut server = tokio::io::BufReader::new(server);
                let mut line = String::new();
                server.read_line(&mut line).await.unwrap();
                server
                    .write_all(
                        b"515-   \r\n515-\tAuthentication\x1b failed: wrong password\r\n515 Second line\r\n",
                    )
                    .await
                    .unwrap();
                line.clear();
                server.read_line(&mut line).await.unwrap();
                let long_detail = "x".repeat(400);
                server
                    .write_all(format!("512 {long_detail}\r\n").as_bytes())
                    .await
                    .unwrap();
            });

            let auth_err = stream
                .command("AUTHENTICATE 733363723374")
                .await
                .unwrap_err();
            let auth_msg = auth_err.to_string();
            assert_eq!(
                auth_msg,
                "control command AUTHENTICATE rejected (515): Authentication failed: wrong password"
            );
            assert!(!auth_msg.contains("733363723374"));
            assert!(!auth_msg.chars().any(char::is_control));

            let onion_err = stream
                .command("ADD_ONION ED25519-V3:TOPSECRETKEY Port=8333,127.0.0.1:8334")
                .await
                .unwrap_err();
            let onion_msg = onion_err.to_string();
            assert!(onion_msg.starts_with("control command ADD_ONION rejected (512): "));
            assert!(onion_msg.ends_with(super::TRUNCATION_MARK));
            assert!(!onion_msg.contains("TOPSECRETKEY"));
            assert!(onion_msg.len() <= super::REASON_BYTES_MAX);

            responder.await.unwrap();
        });
    }

    #[test]
    fn authenticate_distinguishes_password_required_and_offered_methods() {
        block_on(async {
            let hashed_only =
                super::parse_auth_methods(&reply(&["AUTH METHODS=HASHEDPASSWORD"])).unwrap();
            let (client, _server) = tokio::io::duplex(256);
            let mut stream = super::ControlStream::new(client);
            let err = super::authenticate(&mut stream, &hashed_only, None)
                .await
                .unwrap_err();
            assert!(matches!(err, super::TorError::PasswordRequired));
            let msg = err.to_string();
            assert!(msg.contains("--torpassword"), "{msg}");
            assert!(msg.len() <= super::REASON_BYTES_MAX);

            let cookie_only =
                super::parse_auth_methods(&reply(&["AUTH METHODS=COOKIE,CUSTOM"])).unwrap();
            let err = super::authenticate(&mut stream, &cookie_only, None)
                .await
                .unwrap_err();
            assert_eq!(
                err.to_string(),
                "no supported control authentication method (offered: COOKIE,CUSTOM)"
            );

            let long_methods = format!("AUTH METHODS={}", "METHOD,".repeat(60));
            let parsed_long = super::parse_auth_methods(&reply(&[&long_methods])).unwrap();
            assert!(parsed_long.offered.len() <= super::AUTH_METHODS_BYTES_MAX);
            assert!(parsed_long.offered.ends_with(super::TRUNCATION_MARK));
            let err = super::authenticate(&mut stream, &parsed_long, None)
                .await
                .unwrap_err();
            let msg = err.to_string();
            assert!(msg.len() <= super::REASON_BYTES_MAX);
            assert!(msg.contains("offered: "));
        });
    }

    #[test]
    fn cookie_and_key_errors_include_paths_and_map_missing_cookie() {
        let dir = temp_dir("paths");
        let missing_cookie = dir.join("missing.cookie");
        let missing_err = super::read_cookie_file(&missing_cookie).unwrap_err();
        let missing_msg = missing_err.to_string();
        assert!(missing_msg.contains("missing.cookie"), "{missing_msg}");
        assert!(!missing_msg.contains("32 bytes"), "{missing_msg}");

        let decoded_missing = super::decode_cookie_read(
            missing_cookie.clone(),
            crate::peer_file::BoundedRead::Missing,
        )
        .unwrap_err();
        assert!(matches!(
            decoded_missing,
            super::TorError::CookieFile { ref path, ref error }
                if path == &missing_cookie && error.kind() == std::io::ErrorKind::NotFound
        ));
        let decoded_msg = decoded_missing.to_string();
        assert!(decoded_msg.contains("missing.cookie"), "{decoded_msg}");
        assert!(!decoded_msg.contains("32 bytes"), "{decoded_msg}");

        let bad_cookie = dir.join("short.cookie");
        std::fs::write(&bad_cookie, [1_u8; 4]).unwrap();
        let bad_cookie_msg = super::read_cookie_file(&bad_cookie)
            .unwrap_err()
            .to_string();
        assert!(bad_cookie_msg.contains("short.cookie"), "{bad_cookie_msg}");
        assert!(bad_cookie_msg.contains("32 bytes"), "{bad_cookie_msg}");

        let key_path = dir.join(super::KEY_FILENAME);
        std::fs::write(&key_path, "not-a-key").unwrap();
        let bad_key_msg = super::OnionKey::load(&dir).unwrap_err().to_string();
        assert!(
            bad_key_msg.contains(&key_path.display().to_string()),
            "{bad_key_msg}"
        );
        assert!(bad_key_msg.contains("malformed key"), "{bad_key_msg}");

        let missing_dir = dir.join("does-not-exist");
        let key = super::OnionKey::parse("ED25519-V3:AAAA+/==").unwrap();
        let save_err_msg = key.save(&missing_dir).unwrap_err().to_string();
        assert!(
            save_err_msg.contains(&missing_dir.join(super::KEY_FILENAME).display().to_string()),
            "{save_err_msg}"
        );

        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn connect_errors_include_endpoint_and_all_errors_stay_within_log_limit() {
        block_on(async {
            let dir = temp_dir("connect-err");
            let sock_path = dir.join("missing.sock");
            let endpoint = super::TorControlEndpoint::Unix(sock_path.clone());
            let Err(err) = super::ControlStream::connect(&endpoint).await else {
                panic!("expected connect failure");
            };
            let msg = err.to_string();
            assert!(
                msg.contains(&format!("unix:{}", sock_path.display())),
                "{msg}"
            );
            assert!(msg.len() <= super::REASON_BYTES_MAX);
            std::fs::remove_dir_all(&dir).unwrap();
        });

        let long_path = std::path::PathBuf::from(format!(
            "/{}/{}",
            "nested-directory-segment/".repeat(20),
            super::KEY_FILENAME
        ));
        let long_unix = super::TorControlEndpoint::Unix(long_path.clone());
        let long_io = || {
            std::io::Error::other(format!(
                "failure\r\nwith\tcontrol\x1b chars {}",
                "z".repeat(400)
            ))
        };
        let samples = [
            super::TorError::Connect {
                endpoint: long_unix.clone(),
                error: long_io(),
            },
            super::TorError::ConnectTimeout {
                endpoint: long_unix,
            },
            super::TorError::Io(long_io()),
            super::TorError::Timeout {
                verb: "V".repeat(100),
            },
            super::TorError::LineTooLong,
            super::TorError::TooManyLines,
            super::TorError::MalformedReply,
            super::TorError::CommandRejected {
                verb: "AUTHENTICATE".to_owned(),
                code: 515,
                detail: format!("bad\n\t{}", "d".repeat(400)),
            },
            super::TorError::PasswordRequired,
            super::TorError::NoAuthMethod {
                offered: "M,".repeat(200),
            },
            super::TorError::CookieFile {
                path: long_path.clone(),
                error: long_io(),
            },
            super::TorError::MalformedCookieFile {
                path: long_path.clone(),
            },
            super::TorError::ServerHashMismatch,
            super::TorError::KeyFile {
                path: long_path.clone(),
                error: long_io(),
            },
            super::TorError::MalformedKeyFile { path: long_path },
            super::TorError::Closed,
        ];
        for sample in samples {
            let reason = sample.to_string();
            assert!(
                reason.len() <= super::REASON_BYTES_MAX,
                "len {} > {}: {reason}",
                reason.len(),
                super::REASON_BYTES_MAX
            );
            assert!(
                !reason.chars().any(char::is_control),
                "control char in {reason:?}"
            );
            let mut line = Vec::new();
            crate::logging::Event::TorFailure {
                reason: &reason,
                wait: std::time::Duration::from_secs(1),
            }
            .write(&mut line)
            .unwrap();
            let rendered = String::from_utf8(line).unwrap();
            assert!(rendered.contains(&reason), "{rendered}");
        }
    }
}
