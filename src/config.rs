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

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PeerConfig {
    Peer(Vec<String>),
    Connect(Vec<String>),
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Section {
    pub datadir: Option<String>,
    pub blockfilterindex: Option<bool>,
    pub txindex: Option<bool>,
    pub nursery_bytes: Option<String>,
    pub metrics: Option<String>,
    pub rpc: Option<String>,
    pub rpc_cookie: Option<String>,
    pub assumevalid: Option<String>,
    pub v1: Option<bool>,
    pub script_threads: Option<String>,
    pub asmap: Option<AsmapConfig>,
    pub peers: Option<PeerConfig>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Config {
    pub global: Section,
    pub main: Section,
    pub testnet4: Section,
    pub signet: Section,
    pub regtest: Section,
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
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConfigError {
    pub path: std::path::PathBuf,
    pub line: Option<usize>,
    pub kind: ConfigErrorKind,
}

impl std::fmt::Display for ConfigError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self.line {
            Some(line) => write!(f, "{}:{line}: ", self.path.display())?,
            None => write!(f, "{}: ", self.path.display())?,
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
                "unknown section '[{name}]' (expected main, testnet4, signet, or regtest)"
            ),
            ConfigErrorKind::DuplicateSection(name) => write!(f, "duplicate section '[{name}]'"),
            ConfigErrorKind::UnknownKey(key) => write!(f, "unknown key '{key}'"),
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
    Config::parse(&text, path).map_err(LoadError::Parse)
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
    Config::parse(&text, path)
        .map(Some)
        .map_err(LoadError::Parse)
}

fn open_config(path: &std::path::Path) -> std::io::Result<std::fs::File> {
    use std::os::unix::fs::FileTypeExt;

    if path.metadata()?.file_type().is_fifo() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "configuration cannot be a named pipe",
        ));
    }
    std::fs::File::open(path)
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

enum TomlValue {
    String(String),
    Bool(bool),
    Integer(String),
    Array(Vec<String>),
}

impl Config {
    pub fn parse(text: &str, path: &std::path::Path) -> Result<Self, ConfigError> {
        check_size(text.len(), path)?;
        let mut config = Config::default();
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
            let value_text = trim_toml_ws(raw_value);
            let value = if let Some(after_open) = value_text.strip_prefix('[') {
                let items = parse_string_array(after_open, line_number, &mut lines)
                    .map_err(|(err_line, kind)| error(path, err_line, kind))?;
                TomlValue::Array(items)
            } else {
                parse_toml_value(value_text)
                    .ok_or_else(|| error(path, line_number, ConfigErrorKind::Syntax))?
            };
            apply_key(section, key, value).map_err(|kind| error(path, line_number, kind))?;
        }

        Ok(config)
    }

    pub fn for_network(&self, network: crate::chainparams::Network) -> Section {
        use crate::chainparams::Network;
        let specific = match network {
            Network::Mainnet => &self.main,
            Network::Testnet4 => &self.testnet4,
            Network::Signet => &self.signet,
            Network::Regtest => &self.regtest,
        };
        Section {
            datadir: specific
                .datadir
                .clone()
                .or_else(|| self.global.datadir.clone()),
            blockfilterindex: specific.blockfilterindex.or(self.global.blockfilterindex),
            txindex: specific.txindex.or(self.global.txindex),
            nursery_bytes: specific
                .nursery_bytes
                .clone()
                .or_else(|| self.global.nursery_bytes.clone()),
            metrics: specific
                .metrics
                .clone()
                .or_else(|| self.global.metrics.clone()),
            rpc: specific.rpc.clone().or_else(|| self.global.rpc.clone()),
            rpc_cookie: specific
                .rpc_cookie
                .clone()
                .or_else(|| self.global.rpc_cookie.clone()),
            assumevalid: specific
                .assumevalid
                .clone()
                .or_else(|| self.global.assumevalid.clone()),
            v1: specific.v1.or(self.global.v1),
            script_threads: specific
                .script_threads
                .clone()
                .or_else(|| self.global.script_threads.clone()),
            asmap: specific.asmap.clone().or_else(|| self.global.asmap.clone()),
            peers: specific.peers.clone().or_else(|| self.global.peers.clone()),
        }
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
) -> Result<Vec<String>, (usize, ConfigErrorKind)> {
    let mut items = Vec::new();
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
            return Ok(items);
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
        items.push(item);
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
        TomlValue::Bool(_) | TomlValue::Array(_) => Err(ConfigErrorKind::InvalidType {
            key,
            expected: "string or integer",
        }),
    }
}

fn expect_string_array(
    key: &'static str,
    value: TomlValue,
) -> Result<Vec<String>, ConfigErrorKind> {
    match value {
        TomlValue::Array(items) => Ok(items),
        _ => Err(ConfigErrorKind::InvalidType {
            key,
            expected: "array of strings",
        }),
    }
}

fn set_once<T>(slot: &mut Option<T>, key: &'static str, value: T) -> Result<(), ConfigErrorKind> {
    if slot.is_some() {
        return Err(ConfigErrorKind::DuplicateKey(key));
    }
    *slot = Some(value);
    Ok(())
}

fn apply_key(section: &mut Section, key: &str, value: TomlValue) -> Result<(), ConfigErrorKind> {
    match key {
        "datadir" => {
            let text = expect_string("datadir", value)?;
            set_once(&mut section.datadir, "datadir", text)
        }
        "blockfilterindex" => {
            let flag = expect_bool("blockfilterindex", value)?;
            set_once(&mut section.blockfilterindex, "blockfilterindex", flag)
        }
        "txindex" => {
            let flag = expect_bool("txindex", value)?;
            set_once(&mut section.txindex, "txindex", flag)
        }
        "nursery-bytes" => {
            let digits = expect_integer("nursery-bytes", value)?;
            set_once(&mut section.nursery_bytes, "nursery-bytes", digits)
        }
        "metrics" => {
            let text = expect_string_or_integer("metrics", value)?;
            set_once(&mut section.metrics, "metrics", text)
        }
        "rpc" => {
            let text = expect_string_or_integer("rpc", value)?;
            set_once(&mut section.rpc, "rpc", text)
        }
        "rpc-cookie" => {
            let text = expect_string("rpc-cookie", value)?;
            set_once(&mut section.rpc_cookie, "rpc-cookie", text)
        }
        "assumevalid" => {
            let text = expect_string_or_integer("assumevalid", value)?;
            set_once(&mut section.assumevalid, "assumevalid", text)
        }
        "v1" => {
            let flag = expect_bool("v1", value)?;
            set_once(&mut section.v1, "v1", flag)
        }
        "script-threads" => {
            let digits = expect_integer("script-threads", value)?;
            set_once(&mut section.script_threads, "script-threads", digits)
        }
        "asmap" => {
            let text = expect_string("asmap", value)?;
            match section.asmap {
                Some(AsmapConfig::File(_)) => Err(ConfigErrorKind::DuplicateKey("asmap")),
                Some(AsmapConfig::Disabled | AsmapConfig::Embedded) => {
                    Err(ConfigErrorKind::ConflictingKeys("asmap", "no-asmap"))
                }
                None => {
                    section.asmap = Some(AsmapConfig::File(text));
                    Ok(())
                }
            }
        }
        "no-asmap" => {
            let flag = expect_bool("no-asmap", value)?;
            match section.asmap {
                Some(AsmapConfig::Disabled | AsmapConfig::Embedded) => {
                    Err(ConfigErrorKind::DuplicateKey("no-asmap"))
                }
                Some(AsmapConfig::File(_)) => {
                    Err(ConfigErrorKind::ConflictingKeys("asmap", "no-asmap"))
                }
                None => {
                    section.asmap = Some(if flag {
                        AsmapConfig::Disabled
                    } else {
                        AsmapConfig::Embedded
                    });
                    Ok(())
                }
            }
        }
        "peer" => {
            let entries = expect_string_array("peer", value)?;
            match section.peers {
                Some(PeerConfig::Peer(_)) => Err(ConfigErrorKind::DuplicateKey("peer")),
                Some(PeerConfig::Connect(_)) => {
                    Err(ConfigErrorKind::ConflictingKeys("peer", "connect"))
                }
                None => {
                    section.peers = Some(PeerConfig::Peer(entries));
                    Ok(())
                }
            }
        }
        "connect" => {
            let entries = expect_string_array("connect", value)?;
            match section.peers {
                Some(PeerConfig::Connect(_)) => Err(ConfigErrorKind::DuplicateKey("connect")),
                Some(PeerConfig::Peer(_)) => {
                    Err(ConfigErrorKind::ConflictingKeys("peer", "connect"))
                }
                None => {
                    if entries.is_empty() {
                        return Err(ConfigErrorKind::InvalidType {
                            key: "connect",
                            expected: "non-empty array of strings",
                        });
                    }
                    section.peers = Some(PeerConfig::Connect(entries));
                    Ok(())
                }
            }
        }
        _ => Err(ConfigErrorKind::UnknownKey(key.to_owned())),
    }
}

#[cfg(fuzzing)]
#[cfg_attr(false, mutants::skip)]
pub(crate) mod fuzz {
    fn assert_canonical_uint(digits: &str) {
        assert!(!digits.is_empty());
        assert!(digits.bytes().all(|byte| byte.is_ascii_digit()));
        assert!(!(digits.len() > 1 && digits.starts_with('0')));
        let value: i64 = digits.parse().expect("parsed TOML uint must fit in i64");
        assert!(value >= 0);
    }

    fn assert_no_nul(text: &str) {
        assert!(!text.contains('\0'));
    }

    fn assert_section_invariants(section: &super::Section) {
        let super::Section {
            datadir,
            blockfilterindex: _,
            txindex: _,
            nursery_bytes,
            metrics,
            rpc,
            rpc_cookie,
            assumevalid,
            v1: _,
            script_threads,
            asmap,
            peers,
        } = section;
        if let Some(datadir) = datadir {
            assert_no_nul(datadir);
        }
        if let Some(nursery_bytes) = nursery_bytes {
            assert_canonical_uint(nursery_bytes);
        }
        if let Some(metrics) = metrics {
            assert_no_nul(metrics);
        }
        if let Some(rpc) = rpc {
            assert_no_nul(rpc);
        }
        if let Some(rpc_cookie) = rpc_cookie {
            assert_no_nul(rpc_cookie);
        }
        if let Some(assumevalid) = assumevalid {
            assert_no_nul(assumevalid);
        }
        if let Some(script_threads) = script_threads {
            assert_canonical_uint(script_threads);
        }
        if let Some(super::AsmapConfig::File(path)) = asmap {
            assert_no_nul(path);
        }
        match peers {
            Some(super::PeerConfig::Peer(entries)) => {
                for entry in entries {
                    assert_no_nul(entry);
                }
            }
            Some(super::PeerConfig::Connect(entries)) => {
                assert!(!entries.is_empty());
                for entry in entries {
                    assert_no_nul(entry);
                }
            }
            None => {}
        }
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

    fn push_string_array(out: &mut String, key: &str, entries: &[String]) {
        out.push_str(key);
        out.push_str(" = [");
        for (index, entry) in entries.iter().enumerate() {
            if index > 0 {
                out.push_str(", ");
            }
            push_escaped_string(out, entry);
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
                Network::Signet => "signet",
                Network::Regtest => "regtest",
            };
            out.push('[');
            out.push_str(name);
            out.push_str("]\n");
        }
        let super::Section {
            datadir,
            blockfilterindex,
            txindex,
            nursery_bytes,
            metrics,
            rpc,
            rpc_cookie,
            assumevalid,
            v1,
            script_threads,
            asmap,
            peers,
        } = section;
        if let Some(datadir) = datadir {
            out.push_str("datadir = ");
            push_escaped_string(out, datadir);
            out.push('\n');
        }
        if let Some(blockfilterindex) = *blockfilterindex {
            out.push_str(if blockfilterindex {
                "blockfilterindex = true\n"
            } else {
                "blockfilterindex = false\n"
            });
        }
        if let Some(txindex) = *txindex {
            out.push_str(if txindex {
                "txindex = true\n"
            } else {
                "txindex = false\n"
            });
        }
        if let Some(nursery_bytes) = nursery_bytes {
            out.push_str("nursery-bytes = ");
            out.push_str(nursery_bytes);
            out.push('\n');
        }
        if let Some(metrics) = metrics {
            out.push_str("metrics = ");
            push_escaped_string(out, metrics);
            out.push('\n');
        }
        if let Some(rpc) = rpc {
            out.push_str("rpc = ");
            push_escaped_string(out, rpc);
            out.push('\n');
        }
        if let Some(rpc_cookie) = rpc_cookie {
            out.push_str("rpc-cookie = ");
            push_escaped_string(out, rpc_cookie);
            out.push('\n');
        }
        if let Some(assumevalid) = assumevalid {
            out.push_str("assumevalid = ");
            push_escaped_string(out, assumevalid);
            out.push('\n');
        }
        if let Some(v1) = *v1 {
            out.push_str(if v1 { "v1 = true\n" } else { "v1 = false\n" });
        }
        if let Some(script_threads) = script_threads {
            out.push_str("script-threads = ");
            out.push_str(script_threads);
            out.push('\n');
        }
        match asmap {
            Some(super::AsmapConfig::File(path)) => {
                out.push_str("asmap = ");
                push_escaped_string(out, path);
                out.push('\n');
            }
            Some(super::AsmapConfig::Disabled) => out.push_str("no-asmap = true\n"),
            Some(super::AsmapConfig::Embedded) => out.push_str("no-asmap = false\n"),
            None => {}
        }
        match peers {
            Some(super::PeerConfig::Peer(entries)) => push_string_array(out, "peer", entries),
            Some(super::PeerConfig::Connect(entries)) => {
                push_string_array(out, "connect", entries);
            }
            None => {}
        }
        assert!(out.is_empty() || out.ends_with('\n'));
    }

    fn serialize_canonical(config: &super::Config) -> String {
        use crate::chainparams::Network;
        let super::Config {
            global,
            main,
            testnet4,
            signet,
            regtest,
        } = config;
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
                assert_section_invariants(&config.global);
                for (network, specific) in [
                    (crate::chainparams::Network::Mainnet, &config.main),
                    (crate::chainparams::Network::Testnet4, &config.testnet4),
                    (crate::chainparams::Network::Signet, &config.signet),
                    (crate::chainparams::Network::Regtest, &config.regtest),
                ] {
                    assert_section_invariants(specific);
                    let resolved = config.for_network(network);
                    assert_section_invariants(&resolved);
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
                        specific
                            .nursery_bytes
                            .clone()
                            .or_else(|| config.global.nursery_bytes.clone())
                    );
                    assert_eq!(
                        resolved.metrics,
                        specific
                            .metrics
                            .clone()
                            .or_else(|| config.global.metrics.clone())
                    );
                    assert_eq!(
                        resolved.rpc,
                        specific.rpc.clone().or_else(|| config.global.rpc.clone())
                    );
                    assert_eq!(
                        resolved.rpc_cookie,
                        specific
                            .rpc_cookie
                            .clone()
                            .or_else(|| config.global.rpc_cookie.clone())
                    );
                    assert_eq!(
                        resolved.assumevalid,
                        specific
                            .assumevalid
                            .clone()
                            .or_else(|| config.global.assumevalid.clone())
                    );
                    assert_eq!(resolved.v1, specific.v1.or(config.global.v1));
                    assert_eq!(
                        resolved.script_threads,
                        specific
                            .script_threads
                            .clone()
                            .or_else(|| config.global.script_threads.clone())
                    );
                    assert_eq!(
                        resolved.asmap,
                        specific
                            .asmap
                            .clone()
                            .or_else(|| config.global.asmap.clone())
                    );
                    assert_eq!(
                        resolved.peers,
                        specific
                            .peers
                            .clone()
                            .or_else(|| config.global.peers.clone())
                    );
                }
                let canonical = serialize_canonical(&config);
                if canonical.len() <= super::MAX_CONFIG_BYTES {
                    assert_eq!(super::Config::parse(&canonical, path), Ok(config));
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
                assert!(!err.to_string().is_empty());
                let line = err
                    .line
                    .expect("parse error within size limit must carry a line number");
                assert!(line >= 1);
                assert!(line <= text.lines().count());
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
                assert!(!err.to_string().is_empty());
                let lossy = String::from_utf8_lossy(data);
                exercise(&lossy, path);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{
        AsmapConfig, Config, ConfigError, ConfigErrorKind, LoadError, MAX_CONFIG_BYTES, PeerConfig,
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
assumevalid = 0
v1 = true
script-threads = 4
asmap = \"/etc/elo/asmap.dat\"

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
assumevalid = \"0000000000000000000000000000000000000000000000000000000000000001\"
rpc = \"127.0.0.1:38332\"

[regtest]
no-asmap = false
script-threads = 2
";
        let config = parse(toml).unwrap();

        let main = config.for_network(Network::Mainnet);
        assert_eq!(main.datadir.as_deref(), Some("/var/lib/elo"));
        assert_eq!(main.blockfilterindex, Some(true));
        assert_eq!(main.txindex, Some(true));
        assert_eq!(main.nursery_bytes.as_deref(), Some("67108864"));
        assert_eq!(main.metrics.as_deref(), Some("9091"));
        assert_eq!(main.rpc.as_deref(), Some("8332"));
        assert_eq!(main.rpc_cookie.as_deref(), Some("/run/elo/.cookie"));
        assert_eq!(main.assumevalid.as_deref(), Some("0"));
        assert_eq!(main.v1, Some(false));
        assert_eq!(main.script_threads.as_deref(), Some("4"));
        assert_eq!(
            main.asmap,
            Some(AsmapConfig::File("/etc/elo/asmap.dat".to_owned()))
        );

        let t4 = config.for_network(Network::Testnet4);
        assert_eq!(t4.datadir.as_deref(), Some("/var/lib/elo-t4"));
        assert_eq!(t4.blockfilterindex, Some(false));
        assert_eq!(t4.txindex, Some(false));
        assert_eq!(t4.v1, Some(true));
        assert_eq!(t4.asmap, Some(AsmapConfig::Disabled));

        let signet = config.for_network(Network::Signet);
        assert_eq!(signet.nursery_bytes.as_deref(), Some("33554432"));
        assert_eq!(signet.rpc_cookie.as_deref(), Some("/run/elo/signet.cookie"));
        assert_eq!(
            signet.assumevalid.as_deref(),
            Some("0000000000000000000000000000000000000000000000000000000000000001")
        );
        assert_eq!(signet.rpc.as_deref(), Some("127.0.0.1:38332"));

        let regtest = config.for_network(Network::Regtest);
        assert_eq!(regtest.asmap, Some(AsmapConfig::Embedded));
        assert_eq!(regtest.script_threads.as_deref(), Some("2"));
    }

    #[test]
    fn parses_basic_and_literal_strings_with_escapes_hashes_and_equals() {
        let toml = "datadir = \"/tmp/a=b#c\t\\t\\n\\r\\\\\\\"\" # comment\r\nrpc-cookie = '/tmp/raw\\path\t#1=2'\t# comment\r\n";
        let config = parse(toml).unwrap();
        assert_eq!(
            config.global.datadir.as_deref(),
            Some("/tmp/a=b#c\t\t\n\r\\\"")
        );
        assert_eq!(
            config.global.rpc_cookie.as_deref(),
            Some("/tmp/raw\\path\t#1=2")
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

        let err = parse("asmap = \"/a\"\nno-asmap = true\n").unwrap_err();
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
    }

    #[test]
    fn parses_standard_escapes_and_rejects_invalid_unicode() {
        let config = parse(r#"datadir = "\u03BB\U0001f600\b\f""#).unwrap();
        assert_eq!(config.global.datadir.as_deref(), Some("λ😀\x08\x0c"));
        for escape in [r"\u123", r"\ud800", r"\U00110000", r"\u0000", r"\uZZZZ"] {
            let text = format!("datadir = \"{escape}\"");
            assert_eq!(parse(&text).unwrap_err().kind, ConfigErrorKind::Syntax);
        }
    }

    #[test]
    fn direct_parse_enforces_the_file_limit_in_bytes() {
        let text = format!("#{} ", "é".repeat(MAX_CONFIG_BYTES / 2 - 1));
        assert_eq!(text.len(), MAX_CONFIG_BYTES);
        assert_eq!(parse(&text).unwrap(), Config::default());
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
            "assumevalid = 9223372036854775808\n",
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
        assert_eq!(
            parse("assumevalid = true\n").unwrap_err().kind,
            ConfigErrorKind::InvalidType {
                key: "assumevalid",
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

        assert_eq!(
            config.global.peers,
            Some(PeerConfig::Peer(vec![
                "127.0.0.1:8333".to_owned(),
                "[::1]:8333".to_owned(),
                "seed.example.test:8333".to_owned(),
            ]))
        );
        assert_eq!(
            config.for_network(Network::Mainnet).peers,
            Some(PeerConfig::Peer(Vec::new()))
        );
        assert_eq!(
            config.for_network(Network::Testnet4).peers,
            Some(PeerConfig::Connect(vec![
                "127.0.0.1:48333".to_owned(),
                "192.0.2.1:48333".to_owned(),
            ]))
        );
        assert_eq!(
            config.for_network(Network::Signet).peers,
            Some(PeerConfig::Peer(vec![
                "127.0.0.1:38333".to_owned(),
                "127.0.0.2:38333".to_owned(),
            ]))
        );
        assert_eq!(
            config.for_network(Network::Regtest).peers,
            Some(PeerConfig::Connect(vec![
                "127.0.0.1:18444".to_owned(),
                "127.0.0.2:18444".to_owned(),
            ]))
        );

        let special_chars = parse("peer = [\"a,b]c#d\\\"e\", 'x,y]z#w']\n").unwrap();
        assert_eq!(
            special_chars.global.peers,
            Some(PeerConfig::Peer(vec![
                "a,b]c#d\"e".to_owned(),
                "x,y]z#w".to_owned(),
            ]))
        );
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

        let err = parse("connect = []\n").unwrap_err();
        assert_eq!(err.line, Some(1));
        assert_eq!(
            err.kind,
            ConfigErrorKind::InvalidType {
                key: "connect",
                expected: "non-empty array of strings",
            }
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
        assert_eq!(super::load_required(&valid).unwrap().global.v1, Some(true));
        assert_eq!(
            super::load_optional(&valid).unwrap().unwrap().global.v1,
            Some(true)
        );
        assert!(matches!(
            super::load_optional(&valid.join("elo.toml")),
            Err(LoadError::Io { .. })
        ));
        std::fs::remove_file(&valid).unwrap();

        let exact_max = temp_path("exact-max.toml");
        std::fs::write(&exact_max, vec![b' '; MAX_CONFIG_BYTES]).unwrap();
        assert_eq!(super::load_required(&exact_max).unwrap(), Config::default());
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

    #[cfg(fuzzing)]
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
}
