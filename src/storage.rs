use crate::serialize::{Decode, Encode};
use std::os::unix::fs::FileExt;
#[cfg(target_os = "linux")]
use std::os::unix::fs::OpenOptionsExt;

pub(crate) const SECTOR_SIZE: usize = 4096;

const HEADERS_PER_SECTOR: usize = 50;

const HEADER_SECTOR_HEADER_SIZE: usize = 64;

const DIGEST_SIZE: usize = 32;

const _: () = assert!(
    HEADER_SECTOR_HEADER_SIZE + HEADERS_PER_SECTOR * crate::block::BLOCK_HEADER_SIZE + DIGEST_SIZE
        == SECTOR_SIZE
);

const HEADER_SECTOR_MAGIC: [u8; 4] = *b"ELOH";

const SUPERBLOCK_MAGIC: [u8; 4] = *b"ELOS";

const FORMAT_VERSION: u32 = 1;

const SUPERBLOCK_SLOTS_COUNT: usize = 2;

const SUPERBLOCK_MIRRORS_COUNT: usize = 2;

const SUPERBLOCK_COPIES_COUNT: usize = 4;

const _: () = assert!(SUPERBLOCK_COPIES_COUNT == SUPERBLOCK_SLOTS_COUNT * SUPERBLOCK_MIRRORS_COUNT);

const SUPERBLOCK_COPY_SECTORS: u64 = 2;

const SUPERBLOCK_FLAG_CLEAN: u32 = 0;

const SUPERBLOCK_FLAG_PENDING_REORG: u32 = 1;

const SUPERBLOCK_BODY_SIZE: usize = SECTOR_SIZE - DIGEST_SIZE;

const SUPERBLOCK_USED_SIZE: usize = 224;

const _: () = assert!(SUPERBLOCK_USED_SIZE <= SUPERBLOCK_BODY_SIZE);

const _: () = assert!((HEADERS_PER_SECTOR - 1) * crate::block::BLOCK_HEADER_SIZE <= SECTOR_SIZE);

const HEADER_COUNT_MAX: u64 = 4_294_967_250;

const _: () = assert!(HEADER_COUNT_MAX <= u32::MAX as u64);
const _: () = assert!(HEADER_COUNT_MAX.is_multiple_of(HEADERS_PER_SECTOR as u64));

const _: () = assert!(SECTOR_SIZE.is_power_of_two());

#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "x86", target_arch = "riscv64")
))]
const O_DIRECT: i32 = 0o40000;

#[cfg(all(target_os = "linux", any(target_arch = "aarch64", target_arch = "arm")))]
const O_DIRECT: i32 = 0o200000;

#[cfg(target_os = "linux")]
const O_DSYNC: i32 = 0o10000;

#[repr(align(4096))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Sector([u8; SECTOR_SIZE]);

impl Sector {
    pub(crate) const ZERO: Sector = Sector([0; SECTOR_SIZE]);

    pub(crate) fn as_bytes(&self) -> &[u8; SECTOR_SIZE] {
        &self.0
    }

    pub(crate) fn as_bytes_mut(&mut self) -> &mut [u8; SECTOR_SIZE] {
        &mut self.0
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) enum FileId {
    Directory,
    Lock,
    Superblock,
    Headers,
    Reorg,
}

impl FileId {
    const fn name(self) -> &'static str {
        match self {
            FileId::Directory => "datadir",
            FileId::Lock => "lock",
            FileId::Superblock => "superblock",
            FileId::Headers => "headers",
            FileId::Reorg => "reorg",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Operation {
    CreateDir,
    Open,
    Lock,
    Read,
    Write,
    Sync,
    Truncate,
    Metadata,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StorageError {
    file: FileId,
    operation: Operation,
    kind: std::io::ErrorKind,
    os_code: Option<i32>,
}

impl StorageError {
    pub(crate) fn from_io(
        file: FileId,
        operation: Operation,
        error: &std::io::Error,
    ) -> StorageError {
        StorageError {
            file,
            operation,
            kind: error.kind(),
            os_code: error.raw_os_error(),
        }
    }

    pub(crate) fn kind(self) -> std::io::ErrorKind {
        self.kind
    }
}

impl std::fmt::Display for StorageError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let operation = match self.operation {
            Operation::CreateDir => "create directory",
            Operation::Open => "open",
            Operation::Lock => "lock",
            Operation::Read => "read",
            Operation::Write => "write",
            Operation::Sync => "sync",
            Operation::Truncate => "truncate",
            Operation::Metadata => "metadata",
        };
        match self.os_code {
            Some(code) => write!(
                f,
                "{} {operation}: {} (os error {code})",
                self.file.name(),
                self.kind
            ),
            None => write!(f, "{} {operation}: {}", self.file.name(), self.kind),
        }
    }
}

impl std::error::Error for StorageError {}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CorruptReason {
    Superblock,
    HeaderSector,
    HeadersTruncated,
    ReorgStaging,
    GenesisMismatch,
    TipMismatch,
}

impl std::fmt::Display for CorruptReason {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            CorruptReason::Superblock => write!(f, "no valid superblock copy"),
            CorruptReason::HeaderSector => write!(f, "corrupt header sector"),
            CorruptReason::HeadersTruncated => write!(f, "headers file is shorter than superblock"),
            CorruptReason::ReorgStaging => write!(f, "corrupt reorg staging data"),
            CorruptReason::GenesisMismatch => write!(f, "stored genesis does not match network"),
            CorruptReason::TipMismatch => write!(f, "stored tip does not match superblock"),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OpenError {
    Io(StorageError),
    Locked,
    WrongNetwork {
        expected: crate::chainparams::Network,
        found: [u8; crate::chainparams::MAGIC_SIZE],
    },
    Corrupt(CorruptReason),
    InvalidHeader(crate::chain::ExtendError),
}

impl std::fmt::Display for OpenError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            OpenError::Io(error) => write!(f, "{error}"),
            OpenError::Locked => write!(f, "data directory is locked by another process"),
            OpenError::WrongNetwork { expected, found } => write!(
                f,
                "data directory belongs to network {:08x}, not {}",
                u32::from_be_bytes(*found),
                expected.dir_name()
            ),
            OpenError::Corrupt(reason) => write!(f, "corrupt store: {reason}"),
            OpenError::InvalidHeader(error) => write!(f, "stored header failed check: {error}"),
        }
    }
}

impl std::error::Error for OpenError {}

impl From<StorageError> for OpenError {
    fn from(error: StorageError) -> OpenError {
        OpenError::Io(error)
    }
}

pub(crate) trait Storage: std::fmt::Debug {
    fn read_sectors(
        &self,
        file: FileId,
        start_sector: u64,
        out: &mut [Sector],
    ) -> Result<(), StorageError>;

    fn write_sectors(
        &mut self,
        file: FileId,
        start_sector: u64,
        data: &[Sector],
    ) -> Result<(), StorageError>;

    fn sync(&mut self, file: FileId) -> Result<(), StorageError>;

    fn truncate_sectors(&mut self, file: FileId, sector_count: u64) -> Result<(), StorageError>;

    fn file_bytes(&self, file: FileId) -> Result<u64, StorageError>;
}

#[derive(Debug)]
pub(crate) struct PosixStorage {
    _lock: std::fs::File,
    superblock: std::fs::File,
    headers: std::fs::File,
    reorg: std::fs::File,
}

impl PosixStorage {
    pub(crate) fn open(dir: &std::path::Path) -> Result<PosixStorage, OpenError> {
        std::fs::create_dir_all(dir).map_err(|error| {
            StorageError::from_io(FileId::Directory, Operation::CreateDir, &error)
        })?;

        let lock_path = dir.join(FileId::Lock.name());
        let lock = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(&lock_path)
            .map_err(|error| StorageError::from_io(FileId::Lock, Operation::Open, &error))?;
        match lock.try_lock() {
            Ok(()) => {}
            Err(std::fs::TryLockError::WouldBlock) => return Err(OpenError::Locked),
            Err(std::fs::TryLockError::Error(error)) => {
                return Err(OpenError::Io(StorageError::from_io(
                    FileId::Lock,
                    Operation::Lock,
                    &error,
                )));
            }
        }

        let superblock = open_data_file(&dir.join(FileId::Superblock.name()), FileId::Superblock)?;
        let headers = open_data_file(&dir.join(FileId::Headers.name()), FileId::Headers)?;
        let reorg = open_data_file(&dir.join(FileId::Reorg.name()), FileId::Reorg)?;

        let dir_file = std::fs::File::open(dir)
            .map_err(|error| StorageError::from_io(FileId::Directory, Operation::Open, &error))?;
        dir_file
            .sync_all()
            .map_err(|error| StorageError::from_io(FileId::Directory, Operation::Sync, &error))?;

        superblock
            .sync_all()
            .map_err(|error| StorageError::from_io(FileId::Superblock, Operation::Sync, &error))?;
        headers
            .sync_all()
            .map_err(|error| StorageError::from_io(FileId::Headers, Operation::Sync, &error))?;
        reorg
            .sync_all()
            .map_err(|error| StorageError::from_io(FileId::Reorg, Operation::Sync, &error))?;

        Ok(PosixStorage {
            _lock: lock,
            superblock,
            headers,
            reorg,
        })
    }

    fn file(&self, file: FileId) -> &std::fs::File {
        match file {
            FileId::Superblock => &self.superblock,
            FileId::Headers => &self.headers,
            FileId::Reorg => &self.reorg,
            FileId::Directory | FileId::Lock => panic!("not a data file: {file:?}"),
        }
    }
}

#[cfg_attr(false, mutants::skip)]
fn open_data_file(path: &std::path::Path, file: FileId) -> Result<std::fs::File, StorageError> {
    #[cfg(target_os = "linux")]
    {
        let direct = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .custom_flags(O_DIRECT | O_DSYNC)
            .open(path);
        match direct {
            Ok(opened) => Ok(opened),
            Err(error) if error.kind() == std::io::ErrorKind::InvalidInput => {
                std::fs::OpenOptions::new()
                    .read(true)
                    .write(true)
                    .create(true)
                    .truncate(false)
                    .custom_flags(O_DSYNC)
                    .open(path)
                    .map_err(|fallback| StorageError::from_io(file, Operation::Open, &fallback))
            }
            Err(error) => Err(StorageError::from_io(file, Operation::Open, &error)),
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(path)
            .map_err(|error| StorageError::from_io(file, Operation::Open, &error))
    }
}

fn sector_byte_offset(sector: u64) -> u64 {
    let offset = sector.checked_mul(SECTOR_SIZE as u64);
    assert!(offset.is_some());
    offset.unwrap_or(u64::MAX)
}

impl Storage for PosixStorage {
    fn read_sectors(
        &self,
        file: FileId,
        start_sector: u64,
        out: &mut [Sector],
    ) -> Result<(), StorageError> {
        assert!(!out.is_empty());
        let handle = self.file(file);
        for (index, sector) in out.iter_mut().enumerate() {
            let offset = sector_byte_offset(start_sector + index as u64);
            let read = handle
                .read_at(sector.as_bytes_mut(), offset)
                .map_err(|error| StorageError::from_io(file, Operation::Read, &error))?;
            if read != SECTOR_SIZE {
                let eof = std::io::Error::from(std::io::ErrorKind::UnexpectedEof);
                return Err(StorageError::from_io(file, Operation::Read, &eof));
            }
        }
        Ok(())
    }

    fn write_sectors(
        &mut self,
        file: FileId,
        start_sector: u64,
        data: &[Sector],
    ) -> Result<(), StorageError> {
        assert!(!data.is_empty());
        let handle = self.file(file);
        for (index, sector) in data.iter().enumerate() {
            let offset = sector_byte_offset(start_sector + index as u64);
            handle
                .write_all_at(sector.as_bytes(), offset)
                .map_err(|error| StorageError::from_io(file, Operation::Write, &error))?;
        }
        Ok(())
    }

    #[cfg_attr(false, mutants::skip)]
    fn sync(&mut self, file: FileId) -> Result<(), StorageError> {
        self.file(file)
            .sync_all()
            .map_err(|error| StorageError::from_io(file, Operation::Sync, &error))
    }

    fn truncate_sectors(&mut self, file: FileId, sector_count: u64) -> Result<(), StorageError> {
        let byte_len = sector_byte_offset(sector_count);
        self.file(file)
            .set_len(byte_len)
            .map_err(|error| StorageError::from_io(file, Operation::Truncate, &error))
    }

    fn file_bytes(&self, file: FileId) -> Result<u64, StorageError> {
        let metadata = self
            .file(file)
            .metadata()
            .map_err(|error| StorageError::from_io(file, Operation::Metadata, &error))?;
        Ok(metadata.len())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ReorgState {
    Clean,
    Pending {
        start_sector: u64,
        sector_count: u64,
        staging_digest: [u8; DIGEST_SIZE],
    },
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Superblock {
    sequence: u64,
    header_count: u64,
    full_sectors: u64,
    last_sector_digest: [u8; DIGEST_SIZE],
    tip_hash: [u8; 32],
    tip_work: crate::pow::Work,
    reorg: ReorgState,
    tail: Vec<crate::block::BlockHeader>,
}

enum DecodedSuperblock {
    Valid(Box<Superblock>),
    WrongNetwork([u8; crate::chainparams::MAGIC_SIZE]),
    Corrupt,
}

fn sha256_bytes(bytes: &[u8]) -> [u8; DIGEST_SIZE] {
    bitcoin_hashes::sha256::Hash::hash(bytes).to_byte_array()
}

fn encode_tail_sector(tail: &[crate::block::BlockHeader]) -> Sector {
    assert!(tail.len() < HEADERS_PER_SECTOR);
    let mut sector = Sector::ZERO;
    let mut encoded = Vec::with_capacity(crate::block::BLOCK_HEADER_SIZE);
    for (index, header) in tail.iter().enumerate() {
        encoded.clear();
        header.encode(&mut encoded);
        assert_eq!(encoded.len(), crate::block::BLOCK_HEADER_SIZE);
        let start = index * crate::block::BLOCK_HEADER_SIZE;
        sector.0[start..start + crate::block::BLOCK_HEADER_SIZE].copy_from_slice(&encoded);
    }
    sector
}

fn decode_tail_sector(
    sector: &Sector,
    tail_count: usize,
) -> Option<Vec<crate::block::BlockHeader>> {
    assert!(tail_count < HEADERS_PER_SECTOR);
    let used_bytes = tail_count * crate::block::BLOCK_HEADER_SIZE;
    if !sector.0[used_bytes..].iter().all(|&byte| byte == 0) {
        return None;
    }
    let mut headers = Vec::with_capacity(tail_count);
    let mut slice = &sector.0[..used_bytes];
    for _ in 0..tail_count {
        let header = crate::block::BlockHeader::decode(&mut slice).ok()?;
        headers.push(header);
    }
    assert!(slice.is_empty());
    assert_eq!(headers.len(), tail_count);
    Some(headers)
}

fn encode_superblock(
    network: crate::chainparams::Network,
    copy_index: u32,
    superblock: &Superblock,
) -> (Sector, Sector) {
    assert!((copy_index as usize) < SUPERBLOCK_COPIES_COUNT);
    assert!(superblock.sequence >= 1);
    assert!(superblock.header_count >= 1);
    assert_eq!(
        superblock.full_sectors,
        superblock.header_count / HEADERS_PER_SECTOR as u64
    );
    assert_eq!(
        superblock.tail.len() as u64,
        superblock.header_count % HEADERS_PER_SECTOR as u64
    );
    if superblock.full_sectors == 0 {
        assert_eq!(superblock.last_sector_digest, [0; DIGEST_SIZE]);
    }
    let tail_sector = encode_tail_sector(&superblock.tail);
    let tail_digest = sha256_bytes(tail_sector.as_bytes());
    let mut meta = Sector::ZERO;
    meta.0[0..4].copy_from_slice(&SUPERBLOCK_MAGIC);
    meta.0[4..8].copy_from_slice(&FORMAT_VERSION.to_le_bytes());
    meta.0[8..12].copy_from_slice(&network.magic());
    meta.0[12..16].copy_from_slice(&copy_index.to_le_bytes());
    meta.0[16..24].copy_from_slice(&superblock.sequence.to_le_bytes());
    meta.0[24..32].copy_from_slice(&superblock.header_count.to_le_bytes());
    meta.0[32..40].copy_from_slice(&superblock.full_sectors.to_le_bytes());
    let tail_count = u32::try_from(superblock.tail.len()).unwrap_or(u32::MAX);
    meta.0[40..44].copy_from_slice(&tail_count.to_le_bytes());
    let (flags, start_sector, sector_count, staging_digest) = match superblock.reorg {
        ReorgState::Clean => (SUPERBLOCK_FLAG_CLEAN, 0, 0, [0; DIGEST_SIZE]),
        ReorgState::Pending {
            start_sector,
            sector_count,
            staging_digest,
        } => {
            assert!(sector_count >= 1);
            assert_eq!(start_sector + sector_count, superblock.full_sectors);
            assert_eq!(staging_digest, superblock.last_sector_digest);
            (
                SUPERBLOCK_FLAG_PENDING_REORG,
                start_sector,
                sector_count,
                staging_digest,
            )
        }
    };
    meta.0[44..48].copy_from_slice(&flags.to_le_bytes());
    meta.0[48..80].copy_from_slice(&superblock.last_sector_digest);
    meta.0[80..112].copy_from_slice(&superblock.tip_hash);
    meta.0[112..144].copy_from_slice(&superblock.tip_work.to_be_bytes());
    meta.0[144..176].copy_from_slice(&tail_digest);
    meta.0[176..184].copy_from_slice(&start_sector.to_le_bytes());
    meta.0[184..192].copy_from_slice(&sector_count.to_le_bytes());
    meta.0[192..224].copy_from_slice(&staging_digest);
    let digest = sha256_bytes(&meta.0[..SUPERBLOCK_BODY_SIZE]);
    meta.0[SUPERBLOCK_BODY_SIZE..].copy_from_slice(&digest);
    (meta, tail_sector)
}

fn read_array<const N: usize>(bytes: &[u8]) -> [u8; N] {
    assert_eq!(bytes.len(), N);
    let mut out = [0; N];
    out.copy_from_slice(bytes);
    out
}

fn decode_superblock(
    network: crate::chainparams::Network,
    expected_copy_index: u32,
    meta: &Sector,
    tail_sector: &Sector,
) -> DecodedSuperblock {
    assert!((expected_copy_index as usize) < SUPERBLOCK_COPIES_COUNT);
    if meta.0[0..4] != SUPERBLOCK_MAGIC {
        return DecodedSuperblock::Corrupt;
    }
    let version = u32::from_le_bytes(read_array(&meta.0[4..8]));
    if version != FORMAT_VERSION {
        return DecodedSuperblock::Corrupt;
    }
    let stored_digest = read_array::<DIGEST_SIZE>(&meta.0[SUPERBLOCK_BODY_SIZE..]);
    if sha256_bytes(&meta.0[..SUPERBLOCK_BODY_SIZE]) != stored_digest {
        return DecodedSuperblock::Corrupt;
    }
    let copy_index = u32::from_le_bytes(read_array(&meta.0[12..16]));
    if copy_index != expected_copy_index {
        return DecodedSuperblock::Corrupt;
    }
    let network_magic = read_array::<{ crate::chainparams::MAGIC_SIZE }>(&meta.0[8..12]);
    if network_magic != network.magic() {
        return DecodedSuperblock::WrongNetwork(network_magic);
    }
    if !meta.0[SUPERBLOCK_USED_SIZE..SUPERBLOCK_BODY_SIZE]
        .iter()
        .all(|&byte| byte == 0)
    {
        return DecodedSuperblock::Corrupt;
    }
    let sequence = u64::from_le_bytes(read_array(&meta.0[16..24]));
    let header_count = u64::from_le_bytes(read_array(&meta.0[24..32]));
    let full_sectors = u64::from_le_bytes(read_array(&meta.0[32..40]));
    let tail_count = u32::from_le_bytes(read_array(&meta.0[40..44]));
    let flags = u32::from_le_bytes(read_array(&meta.0[44..48]));
    let last_sector_digest = read_array::<DIGEST_SIZE>(&meta.0[48..80]);
    let tip_hash = read_array::<32>(&meta.0[80..112]);
    let tip_work = crate::pow::Work::from_be_bytes(read_array::<32>(&meta.0[112..144]));
    let tail_digest = read_array::<DIGEST_SIZE>(&meta.0[144..176]);
    let reorg_start_sector = u64::from_le_bytes(read_array(&meta.0[176..184]));
    let reorg_sector_count = u64::from_le_bytes(read_array(&meta.0[184..192]));
    let reorg_staging_digest = read_array::<DIGEST_SIZE>(&meta.0[192..224]);

    if sequence == 0 || header_count == 0 || header_count > HEADER_COUNT_MAX {
        return DecodedSuperblock::Corrupt;
    }
    if full_sectors != header_count / HEADERS_PER_SECTOR as u64 {
        return DecodedSuperblock::Corrupt;
    }
    if u64::from(tail_count) != header_count % HEADERS_PER_SECTOR as u64 {
        return DecodedSuperblock::Corrupt;
    }
    if full_sectors == 0 && last_sector_digest != [0; DIGEST_SIZE] {
        return DecodedSuperblock::Corrupt;
    }
    let reorg = match flags {
        SUPERBLOCK_FLAG_CLEAN => {
            if reorg_start_sector != 0
                || reorg_sector_count != 0
                || reorg_staging_digest != [0; DIGEST_SIZE]
            {
                return DecodedSuperblock::Corrupt;
            }
            ReorgState::Clean
        }
        SUPERBLOCK_FLAG_PENDING_REORG => {
            if reorg_sector_count == 0
                || reorg_start_sector.checked_add(reorg_sector_count) != Some(full_sectors)
                || reorg_staging_digest != last_sector_digest
            {
                return DecodedSuperblock::Corrupt;
            }
            ReorgState::Pending {
                start_sector: reorg_start_sector,
                sector_count: reorg_sector_count,
                staging_digest: reorg_staging_digest,
            }
        }
        _ => return DecodedSuperblock::Corrupt,
    };
    if sha256_bytes(tail_sector.as_bytes()) != tail_digest {
        return DecodedSuperblock::Corrupt;
    }
    let Some(tail) = decode_tail_sector(tail_sector, tail_count as usize) else {
        return DecodedSuperblock::Corrupt;
    };
    if let Some(last) = tail.last()
        && *last.hash().as_byte_array() != tip_hash
    {
        return DecodedSuperblock::Corrupt;
    }
    DecodedSuperblock::Valid(Box::new(Superblock {
        sequence,
        header_count,
        full_sectors,
        last_sector_digest,
        tip_hash,
        tip_work,
        reorg,
        tail,
    }))
}

fn encode_header_sector(
    network: crate::chainparams::Network,
    sector_index: u64,
    prev_sector_digest: [u8; DIGEST_SIZE],
    headers: &[crate::block::BlockHeader],
) -> (Sector, [u8; DIGEST_SIZE]) {
    assert_eq!(headers.len(), HEADERS_PER_SECTOR);
    if sector_index == 0 {
        assert_eq!(prev_sector_digest, [0; DIGEST_SIZE]);
    }
    let mut sector = Sector::ZERO;
    sector.0[0..4].copy_from_slice(&HEADER_SECTOR_MAGIC);
    sector.0[4..8].copy_from_slice(&FORMAT_VERSION.to_le_bytes());
    sector.0[8..12].copy_from_slice(&network.magic());
    sector.0[12..16].copy_from_slice(&(HEADERS_PER_SECTOR as u32).to_le_bytes());
    sector.0[16..24].copy_from_slice(&sector_index.to_le_bytes());
    sector.0[24..56].copy_from_slice(&prev_sector_digest);
    let mut encoded = Vec::with_capacity(crate::block::BLOCK_HEADER_SIZE);
    for (index, header) in headers.iter().enumerate() {
        encoded.clear();
        header.encode(&mut encoded);
        assert_eq!(encoded.len(), crate::block::BLOCK_HEADER_SIZE);
        let start = HEADER_SECTOR_HEADER_SIZE + index * crate::block::BLOCK_HEADER_SIZE;
        sector.0[start..start + crate::block::BLOCK_HEADER_SIZE].copy_from_slice(&encoded);
    }
    let body_end = SECTOR_SIZE - DIGEST_SIZE;
    let digest = sha256_bytes(&sector.0[..body_end]);
    sector.0[body_end..].copy_from_slice(&digest);
    (sector, digest)
}

fn decode_header_sector(
    network: crate::chainparams::Network,
    expected_sector_index: u64,
    expected_prev_digest: [u8; DIGEST_SIZE],
    sector: &Sector,
    out_headers: &mut Vec<crate::block::BlockHeader>,
) -> Option<[u8; DIGEST_SIZE]> {
    if sector.0[0..4] != HEADER_SECTOR_MAGIC {
        return None;
    }
    let version = u32::from_le_bytes(read_array(&sector.0[4..8]));
    if version != FORMAT_VERSION {
        return None;
    }
    let network_magic = read_array::<{ crate::chainparams::MAGIC_SIZE }>(&sector.0[8..12]);
    if network_magic != network.magic() {
        return None;
    }
    let count = u32::from_le_bytes(read_array(&sector.0[12..16]));
    if count as usize != HEADERS_PER_SECTOR {
        return None;
    }
    let sector_index = u64::from_le_bytes(read_array(&sector.0[16..24]));
    if sector_index != expected_sector_index {
        return None;
    }
    let prev_digest = read_array::<DIGEST_SIZE>(&sector.0[24..56]);
    if prev_digest != expected_prev_digest {
        return None;
    }
    if !sector.0[56..HEADER_SECTOR_HEADER_SIZE]
        .iter()
        .all(|&byte| byte == 0)
    {
        return None;
    }
    let body_end = SECTOR_SIZE - DIGEST_SIZE;
    let stored_digest = read_array::<DIGEST_SIZE>(&sector.0[body_end..]);
    let computed_digest = sha256_bytes(&sector.0[..body_end]);
    if computed_digest != stored_digest {
        return None;
    }
    let mut slice = &sector.0[HEADER_SECTOR_HEADER_SIZE..body_end];
    for _ in 0..HEADERS_PER_SECTOR {
        let header = crate::block::BlockHeader::decode(&mut slice).ok()?;
        out_headers.push(header);
    }
    assert!(slice.is_empty());
    Some(stored_digest)
}

fn slot_for_sequence(sequence: u64) -> usize {
    assert!(sequence >= 1);
    (sequence % SUPERBLOCK_SLOTS_COUNT as u64) as usize
}

fn copy_start_sector(copy_index: u32) -> u64 {
    assert!((copy_index as usize) < SUPERBLOCK_COPIES_COUNT);
    u64::from(copy_index) * SUPERBLOCK_COPY_SECTORS
}

fn write_superblock_copy(
    storage: &mut dyn Storage,
    network: crate::chainparams::Network,
    copy_index: u32,
    superblock: &Superblock,
) -> Result<(), StorageError> {
    let (meta, tail) = encode_superblock(network, copy_index, superblock);
    let start = copy_start_sector(copy_index);
    storage.write_sectors(FileId::Superblock, start + 1, &[tail])?;
    storage.write_sectors(FileId::Superblock, start, &[meta])?;
    storage.sync(FileId::Superblock)
}

fn write_superblock_slot(
    storage: &mut dyn Storage,
    network: crate::chainparams::Network,
    superblock: &Superblock,
) -> Result<(), StorageError> {
    let slot = slot_for_sequence(superblock.sequence);
    let first_copy = (slot * SUPERBLOCK_MIRRORS_COUNT) as u32;
    for mirror in 0..SUPERBLOCK_MIRRORS_COUNT as u32 {
        write_superblock_copy(storage, network, first_copy + mirror, superblock)?;
    }
    Ok(())
}

fn read_superblock_copy(
    storage: &dyn Storage,
    network: crate::chainparams::Network,
    copy_index: u32,
) -> Result<DecodedSuperblock, StorageError> {
    let mut pair = [Sector::ZERO; 2];
    let start = copy_start_sector(copy_index);
    match storage.read_sectors(FileId::Superblock, start, &mut pair) {
        Ok(()) => Ok(decode_superblock(network, copy_index, &pair[0], &pair[1])),
        Err(error) if error.kind() == std::io::ErrorKind::UnexpectedEof => {
            Ok(DecodedSuperblock::Corrupt)
        }
        Err(error) => Err(error),
    }
}

#[derive(Debug)]
pub(crate) struct LoadedHeaders {
    pub(crate) headers: Vec<crate::block::BlockHeader>,
    pub(crate) tip_hash: bitcoin_hashes::sha256d::Hash,
    pub(crate) tip_work: crate::pow::Work,
}

#[derive(Debug)]
pub(crate) struct HeaderStore {
    storage: Box<dyn Storage>,
    network: crate::chainparams::Network,
    sequence: u64,
    sector_digests: Vec<[u8; DIGEST_SIZE]>,
}

impl HeaderStore {
    pub(crate) fn open(
        mut storage: Box<dyn Storage>,
        network: crate::chainparams::Network,
    ) -> Result<(HeaderStore, LoadedHeaders), OpenError> {
        let mut copies: [Option<Superblock>; SUPERBLOCK_COPIES_COUNT] = [None, None, None, None];
        let mut wrong_network = None;
        for (copy_index, slot) in copies.iter_mut().enumerate() {
            match read_superblock_copy(storage.as_ref(), network, copy_index as u32)? {
                DecodedSuperblock::Valid(superblock) => *slot = Some(*superblock),
                DecodedSuperblock::WrongNetwork(found) => {
                    if wrong_network.is_none() {
                        wrong_network = Some(found);
                    }
                }
                DecodedSuperblock::Corrupt => {}
            }
        }

        let best = copies
            .iter()
            .filter_map(Option::as_ref)
            .max_by_key(|superblock| superblock.sequence)
            .cloned();

        let mut active = match best {
            Some(superblock) => {
                let slot = slot_for_sequence(superblock.sequence);
                let first_copy = slot * SUPERBLOCK_MIRRORS_COUNT;
                for mirror in 0..SUPERBLOCK_MIRRORS_COUNT {
                    let copy_index = first_copy + mirror;
                    let needs_heal = copies[copy_index].as_ref() != Some(&superblock);
                    if needs_heal {
                        write_superblock_copy(
                            storage.as_mut(),
                            network,
                            copy_index as u32,
                            &superblock,
                        )?;
                    }
                }
                superblock
            }
            None => {
                if let Some(found) = wrong_network {
                    return Err(OpenError::WrongNetwork {
                        expected: network,
                        found,
                    });
                }
                let superblock_bytes = storage.file_bytes(FileId::Superblock)?;
                let headers_bytes = storage.file_bytes(FileId::Headers)?;
                let reorg_bytes = storage.file_bytes(FileId::Reorg)?;
                if superblock_bytes != 0 || headers_bytes != 0 || reorg_bytes != 0 {
                    return Err(OpenError::Corrupt(CorruptReason::Superblock));
                }
                let genesis = network.genesis();
                let Some((genesis_hash, genesis_work)) = crate::pow::proven(&genesis, network)
                else {
                    panic!("the genesis of {network:?} has no proof of work");
                };
                let initial = Superblock {
                    sequence: 1,
                    header_count: 1,
                    full_sectors: 0,
                    last_sector_digest: [0; DIGEST_SIZE],
                    tip_hash: *genesis_hash.as_byte_array(),
                    tip_work: genesis_work,
                    reorg: ReorgState::Clean,
                    tail: vec![genesis],
                };
                write_superblock_slot(storage.as_mut(), network, &initial)?;
                initial
            }
        };

        if let ReorgState::Pending {
            start_sector,
            sector_count,
            staging_digest,
        } = active.reorg
        {
            replay_pending_reorg(
                storage.as_mut(),
                network,
                &mut active,
                start_sector,
                sector_count,
                staging_digest,
            )?;
        }

        assert!(active.sequence >= 1);
        assert!(active.header_count >= 1);
        assert!(active.header_count <= u64::from(u32::MAX));
        let required_headers_bytes = sector_byte_offset(active.full_sectors);
        let actual_headers_bytes = storage.file_bytes(FileId::Headers)?;
        if actual_headers_bytes < required_headers_bytes {
            return Err(OpenError::Corrupt(CorruptReason::HeadersTruncated));
        }
        if actual_headers_bytes > required_headers_bytes {
            storage.truncate_sectors(FileId::Headers, active.full_sectors)?;
            storage.sync(FileId::Headers)?;
        }
        if storage.file_bytes(FileId::Reorg)? != 0 {
            storage.truncate_sectors(FileId::Reorg, 0)?;
            storage.sync(FileId::Reorg)?;
        }

        let header_count = active.header_count as usize;
        let full_sectors = active.full_sectors as usize;
        let mut headers = Vec::with_capacity(header_count);
        let mut sector_digests = Vec::with_capacity(full_sectors);
        let mut prev_digest = [0; DIGEST_SIZE];
        let mut sector_buf = [Sector::ZERO; 1];

        for sector_index in 0..active.full_sectors {
            storage.read_sectors(FileId::Headers, sector_index, &mut sector_buf)?;
            let Some(digest) = decode_header_sector(
                network,
                sector_index,
                prev_digest,
                &sector_buf[0],
                &mut headers,
            ) else {
                return Err(OpenError::Corrupt(CorruptReason::HeaderSector));
            };
            sector_digests.push(digest);
            prev_digest = digest;
        }
        if prev_digest != active.last_sector_digest {
            return Err(OpenError::Corrupt(CorruptReason::HeaderSector));
        }
        headers.extend_from_slice(&active.tail);
        assert_eq!(sector_digests.len(), full_sectors);
        assert_eq!(headers.len(), header_count);
        let Some(last) = headers.last() else {
            return Err(OpenError::Corrupt(CorruptReason::Superblock));
        };
        if *last.hash().as_byte_array() != active.tip_hash {
            return Err(OpenError::Corrupt(CorruptReason::TipMismatch));
        }
        let store = HeaderStore {
            storage,
            network,
            sequence: active.sequence,
            sector_digests,
        };
        let loaded = LoadedHeaders {
            headers,
            tip_hash: bitcoin_hashes::sha256d::Hash::from_byte_array(active.tip_hash),
            tip_work: active.tip_work,
        };
        Ok((store, loaded))
    }

    pub(crate) fn commit(
        &mut self,
        fork_height: usize,
        kept_below_tip: &[crate::block::BlockHeader],
        kept_tip: &crate::block::BlockHeader,
        appended: &[crate::block::BlockHeader],
        new_tip_hash: bitcoin_hashes::sha256d::Hash,
        new_tip_work: crate::pow::Work,
    ) -> Result<(), StorageError> {
        let old_full_sectors = self.sector_digests.len() as u64;
        let new_header_count = (fork_height + 1 + appended.len()) as u64;
        assert!(new_header_count >= 1);
        let new_full_sectors = new_header_count / HEADERS_PER_SECTOR as u64;
        let first_dirty_sector = ((fork_height + 1) / HEADERS_PER_SECTOR) as u64;
        let kept_sectors = first_dirty_sector.min(old_full_sectors);
        assert!(new_full_sectors >= kept_sectors);

        let header_at = |height: usize| -> crate::block::BlockHeader {
            if height <= fork_height {
                match kept_below_tip.get(height) {
                    Some(header) => *header,
                    None => {
                        assert_eq!(height, kept_below_tip.len());
                        *kept_tip
                    }
                }
            } else {
                appended[height - fork_height - 1]
            }
        };

        let mut prev_digest = if kept_sectors == 0 {
            [0; DIGEST_SIZE]
        } else {
            self.sector_digests[(kept_sectors - 1) as usize]
        };

        let mut new_sectors = Vec::new();
        let mut new_digests = Vec::new();
        for sector_index in kept_sectors..new_full_sectors {
            let base_height = (sector_index as usize) * HEADERS_PER_SECTOR;
            let mut batch = [kept_tip.to_owned(); HEADERS_PER_SECTOR];
            for (slot, header) in batch.iter_mut().enumerate() {
                *header = header_at(base_height + slot);
            }
            let (sector, digest) =
                encode_header_sector(self.network, sector_index, prev_digest, &batch);
            new_sectors.push(sector);
            new_digests.push(digest);
            prev_digest = digest;
        }

        let tail_start = (new_full_sectors as usize) * HEADERS_PER_SECTOR;
        let tail_len = (new_header_count as usize) - tail_start;
        assert!(tail_len < HEADERS_PER_SECTOR);
        let mut new_tail = Vec::with_capacity(tail_len);
        for offset in 0..tail_len {
            new_tail.push(header_at(tail_start + offset));
        }

        let last_sector_digest = if new_full_sectors == 0 {
            [0; DIGEST_SIZE]
        } else if let Some(&digest) = new_digests.last() {
            digest
        } else {
            self.sector_digests[(new_full_sectors - 1) as usize]
        };

        let make_superblock =
            |sequence: u64, reorg: ReorgState, tail: Vec<crate::block::BlockHeader>| Superblock {
                sequence,
                header_count: new_header_count,
                full_sectors: new_full_sectors,
                last_sector_digest,
                tip_hash: *new_tip_hash.as_byte_array(),
                tip_work: new_tip_work,
                reorg,
                tail,
            };

        let next_sequence;
        if kept_sectors == old_full_sectors {
            if !new_sectors.is_empty() {
                self.storage
                    .write_sectors(FileId::Headers, old_full_sectors, &new_sectors)?;
                self.storage.sync(FileId::Headers)?;
            }
            next_sequence = self.sequence + 1;
            let superblock = make_superblock(next_sequence, ReorgState::Clean, new_tail);
            write_superblock_slot(self.storage.as_mut(), self.network, &superblock)?;
        } else if new_full_sectors == kept_sectors {
            assert!(new_sectors.is_empty());
            next_sequence = self.sequence + 1;
            let superblock = make_superblock(next_sequence, ReorgState::Clean, new_tail);
            write_superblock_slot(self.storage.as_mut(), self.network, &superblock)?;
            self.storage
                .truncate_sectors(FileId::Headers, new_full_sectors)?;
            self.storage.sync(FileId::Headers)?;
        } else {
            assert!(!new_sectors.is_empty());
            self.storage.write_sectors(FileId::Reorg, 0, &new_sectors)?;
            self.storage.sync(FileId::Reorg)?;

            let pending_sequence = self.sequence + 1;
            let pending = make_superblock(
                pending_sequence,
                ReorgState::Pending {
                    start_sector: kept_sectors,
                    sector_count: new_sectors.len() as u64,
                    staging_digest: last_sector_digest,
                },
                new_tail.clone(),
            );
            write_superblock_slot(self.storage.as_mut(), self.network, &pending)?;

            self.storage
                .write_sectors(FileId::Headers, kept_sectors, &new_sectors)?;
            if new_full_sectors < old_full_sectors {
                self.storage
                    .truncate_sectors(FileId::Headers, new_full_sectors)?;
            }
            self.storage.sync(FileId::Headers)?;

            next_sequence = pending_sequence + 1;
            let clean = make_superblock(next_sequence, ReorgState::Clean, new_tail);
            write_superblock_slot(self.storage.as_mut(), self.network, &clean)?;
            self.storage.truncate_sectors(FileId::Reorg, 0)?;
            self.storage.sync(FileId::Reorg)?;
        }

        self.sequence = next_sequence;
        self.sector_digests.truncate(kept_sectors as usize);
        self.sector_digests.extend_from_slice(&new_digests);
        assert_eq!(self.sector_digests.len() as u64, new_full_sectors);
        Ok(())
    }
}

fn replay_pending_reorg(
    storage: &mut dyn Storage,
    network: crate::chainparams::Network,
    active: &mut Superblock,
    start_sector: u64,
    sector_count: u64,
    staging_digest: [u8; DIGEST_SIZE],
) -> Result<(), OpenError> {
    assert!(sector_count >= 1);
    assert_eq!(start_sector + sector_count, active.full_sectors);
    let required_reorg_bytes = sector_byte_offset(sector_count);
    if storage.file_bytes(FileId::Reorg)? < required_reorg_bytes {
        return Err(OpenError::Corrupt(CorruptReason::ReorgStaging));
    }

    let mut prev_digest = if start_sector == 0 {
        [0; DIGEST_SIZE]
    } else {
        let mut prior = [Sector::ZERO; 1];
        match storage.read_sectors(FileId::Headers, start_sector - 1, &mut prior) {
            Ok(()) => {}
            Err(error) if error.kind() == std::io::ErrorKind::UnexpectedEof => {
                return Err(OpenError::Corrupt(CorruptReason::HeadersTruncated));
            }
            Err(error) => return Err(OpenError::Io(error)),
        }
        let body_end = SECTOR_SIZE - DIGEST_SIZE;
        let stored_digest = read_array::<DIGEST_SIZE>(&prior[0].0[body_end..]);
        if sha256_bytes(&prior[0].0[..body_end]) != stored_digest {
            return Err(OpenError::Corrupt(CorruptReason::HeaderSector));
        }
        stored_digest
    };

    assert!(sector_count <= u64::from(u32::MAX));
    let count = sector_count as usize;
    let mut staged = vec![Sector::ZERO; count];
    storage.read_sectors(FileId::Reorg, 0, &mut staged)?;
    let mut scratch_headers = Vec::with_capacity(HEADERS_PER_SECTOR);
    for (index, sector) in staged.iter().enumerate() {
        scratch_headers.clear();
        let Some(digest) = decode_header_sector(
            network,
            start_sector + index as u64,
            prev_digest,
            sector,
            &mut scratch_headers,
        ) else {
            return Err(OpenError::Corrupt(CorruptReason::ReorgStaging));
        };
        prev_digest = digest;
    }
    if prev_digest != staging_digest {
        return Err(OpenError::Corrupt(CorruptReason::ReorgStaging));
    }

    storage.write_sectors(FileId::Headers, start_sector, &staged)?;
    storage.truncate_sectors(FileId::Headers, active.full_sectors)?;
    storage.sync(FileId::Headers)?;

    active.sequence += 1;
    active.reorg = ReorgState::Clean;
    write_superblock_slot(storage, network, active)?;
    storage.truncate_sectors(FileId::Reorg, 0)?;
    storage.sync(FileId::Reorg)?;
    Ok(())
}

#[cfg(test)]
pub(crate) mod test_support {
    use super::Storage;

    #[derive(Clone, Debug)]
    pub(super) enum RecordedOp {
        Write {
            file: super::FileId,
            start_sector: u64,
            data: Vec<super::Sector>,
        },
        Truncate {
            file: super::FileId,
            sector_count: u64,
        },
        Sync {
            file: super::FileId,
        },
    }

    #[derive(Clone, Debug, Default)]
    struct SimFile {
        durable: Vec<u8>,
        pending: Vec<PendingWrite>,
    }

    #[derive(Clone, Debug)]
    enum PendingWrite {
        Write { offset: usize, bytes: Vec<u8> },
        Truncate { byte_len: usize },
    }

    impl SimFile {
        fn materialized(&self) -> Vec<u8> {
            let mut bytes = self.durable.clone();
            for op in &self.pending {
                apply_op(&mut bytes, op);
            }
            bytes
        }

        fn sync(&mut self) {
            for op in self.pending.drain(..) {
                apply_op(&mut self.durable, &op);
            }
        }
    }

    fn apply_op(target: &mut Vec<u8>, op: &PendingWrite) {
        match op {
            PendingWrite::Write { offset, bytes } => {
                let end = offset + bytes.len();
                if target.len() < end {
                    target.resize(end, 0);
                }
                target[*offset..end].copy_from_slice(bytes);
            }
            PendingWrite::Truncate { byte_len } => {
                target.resize(*byte_len, 0);
            }
        }
    }

    #[derive(Clone, Debug)]
    pub(crate) struct SimDisk {
        superblock: SimFile,
        headers: SimFile,
        reorg: SimFile,
        ops: Vec<RecordedOp>,
        fail_at: Option<(usize, std::io::ErrorKind)>,
        op_count: usize,
    }

    impl SimDisk {
        pub(crate) fn new() -> SimDisk {
            SimDisk {
                superblock: SimFile::default(),
                headers: SimFile::default(),
                reorg: SimFile::default(),
                ops: Vec::new(),
                fail_at: None,
                op_count: 0,
            }
        }

        fn file(&self, file: super::FileId) -> &SimFile {
            match file {
                super::FileId::Superblock => &self.superblock,
                super::FileId::Headers => &self.headers,
                super::FileId::Reorg => &self.reorg,
                super::FileId::Directory | super::FileId::Lock => panic!("not a data file"),
            }
        }

        fn file_mut(&mut self, file: super::FileId) -> &mut SimFile {
            match file {
                super::FileId::Superblock => &mut self.superblock,
                super::FileId::Headers => &mut self.headers,
                super::FileId::Reorg => &mut self.reorg,
                super::FileId::Directory | super::FileId::Lock => panic!("not a data file"),
            }
        }

        fn maybe_fail(
            &mut self,
            file: super::FileId,
            operation: super::Operation,
        ) -> Result<(), super::StorageError> {
            let current = self.op_count;
            self.op_count += 1;
            if let Some((target, kind)) = self.fail_at
                && current >= target
            {
                let io = std::io::Error::new(kind, "injected fault");
                return Err(super::StorageError::from_io(file, operation, &io));
            }
            Ok(())
        }

        pub(crate) fn reboot(&self) -> SimDisk {
            SimDisk {
                superblock: SimFile {
                    durable: self.superblock.durable.clone(),
                    pending: Vec::new(),
                },
                headers: SimFile {
                    durable: self.headers.durable.clone(),
                    pending: Vec::new(),
                },
                reorg: SimFile {
                    durable: self.reorg.durable.clone(),
                    pending: Vec::new(),
                },
                ops: Vec::new(),
                fail_at: None,
                op_count: 0,
            }
        }

        pub(super) fn clear_trace(&mut self) {
            self.ops.clear();
        }

        pub(super) fn ops(&self) -> &[RecordedOp] {
            &self.ops
        }

        pub(crate) fn set_fail_at(&mut self, op_index: usize, kind: std::io::ErrorKind) {
            self.fail_at = Some((op_index, kind));
            self.op_count = 0;
        }

        pub(super) fn clear_fail(&mut self) {
            self.fail_at = None;
        }

        pub(super) fn durable_bytes(&self, file: super::FileId) -> &[u8] {
            &self.file(file).durable
        }

        pub(super) fn durable_bytes_mut(&mut self, file: super::FileId) -> &mut Vec<u8> {
            &mut self.file_mut(file).durable
        }

        pub(super) fn corrupt_bit(&mut self, file: super::FileId, byte_offset: usize, bit: u8) {
            let bytes = &mut self.file_mut(file).durable;
            bytes[byte_offset] ^= 1 << bit;
        }

        pub(super) fn copy_sector(&mut self, file: super::FileId, src: u64, dst: u64) {
            let bytes = &mut self.file_mut(file).durable;
            let src_start = (src as usize) * super::SECTOR_SIZE;
            let dst_start = (dst as usize) * super::SECTOR_SIZE;
            let copy = bytes[src_start..src_start + super::SECTOR_SIZE].to_vec();
            bytes[dst_start..dst_start + super::SECTOR_SIZE].copy_from_slice(&copy);
        }

        pub(super) fn apply_recorded_prefix(
            base: &SimDisk,
            ops: &[RecordedOp],
            stop_op: usize,
            torn_bytes: Option<usize>,
        ) -> SimDisk {
            let mut disk = base.reboot();
            for (index, op) in ops.iter().enumerate() {
                if index > stop_op {
                    break;
                }
                if index == stop_op
                    && let Some(limit) = torn_bytes
                {
                    if let RecordedOp::Write {
                        file,
                        start_sector,
                        data,
                    } = op
                    {
                        let mut raw = Vec::with_capacity(data.len() * super::SECTOR_SIZE);
                        for sector in data {
                            raw.extend_from_slice(sector.as_bytes());
                        }
                        let offset = (*start_sector as usize) * super::SECTOR_SIZE;
                        let written = limit.min(raw.len());
                        let target = &mut disk.file_mut(*file).durable;
                        let end = offset + written;
                        if target.len() < end {
                            target.resize(end, 0);
                        }
                        target[offset..end].copy_from_slice(&raw[..written]);
                    }
                    break;
                }
                match op {
                    RecordedOp::Write {
                        file,
                        start_sector,
                        data,
                    } => {
                        let offset = (*start_sector as usize) * super::SECTOR_SIZE;
                        let mut raw = Vec::with_capacity(data.len() * super::SECTOR_SIZE);
                        for sector in data {
                            raw.extend_from_slice(sector.as_bytes());
                        }
                        apply_op(
                            &mut disk.file_mut(*file).durable,
                            &PendingWrite::Write { offset, bytes: raw },
                        );
                    }
                    RecordedOp::Truncate { file, sector_count } => {
                        let byte_len = (*sector_count as usize) * super::SECTOR_SIZE;
                        apply_op(
                            &mut disk.file_mut(*file).durable,
                            &PendingWrite::Truncate { byte_len },
                        );
                    }
                    RecordedOp::Sync { file } => {
                        disk.file_mut(*file).sync();
                    }
                }
            }
            disk
        }
    }

    #[derive(Clone, Debug)]
    pub(crate) struct SharedSimStorage {
        disk: std::sync::Arc<std::sync::Mutex<SimDisk>>,
    }

    impl SharedSimStorage {
        pub(crate) fn new(disk: SimDisk) -> SharedSimStorage {
            SharedSimStorage {
                disk: std::sync::Arc::new(std::sync::Mutex::new(disk)),
            }
        }

        pub(crate) fn disk(&self) -> std::sync::MutexGuard<'_, SimDisk> {
            self.disk.lock().unwrap()
        }
    }

    impl Storage for SharedSimStorage {
        fn read_sectors(
            &self,
            file: super::FileId,
            start_sector: u64,
            out: &mut [super::Sector],
        ) -> Result<(), super::StorageError> {
            let mut disk = self.disk.lock().unwrap();
            disk.maybe_fail(file, super::Operation::Read)?;
            let bytes = disk.file(file).materialized();
            for (index, sector) in out.iter_mut().enumerate() {
                let offset = ((start_sector as usize) + index) * super::SECTOR_SIZE;
                let end = offset + super::SECTOR_SIZE;
                if end > bytes.len() {
                    let io = std::io::Error::new(std::io::ErrorKind::UnexpectedEof, "eof");
                    return Err(super::StorageError::from_io(
                        file,
                        super::Operation::Read,
                        &io,
                    ));
                }
                sector.0.copy_from_slice(&bytes[offset..end]);
            }
            Ok(())
        }

        fn write_sectors(
            &mut self,
            file: super::FileId,
            start_sector: u64,
            data: &[super::Sector],
        ) -> Result<(), super::StorageError> {
            let mut disk = self.disk.lock().unwrap();
            disk.maybe_fail(file, super::Operation::Write)?;
            disk.ops.push(RecordedOp::Write {
                file,
                start_sector,
                data: data.to_vec(),
            });
            let offset = (start_sector as usize) * super::SECTOR_SIZE;
            let mut raw = Vec::with_capacity(data.len() * super::SECTOR_SIZE);
            for sector in data {
                raw.extend_from_slice(sector.as_bytes());
            }
            disk.file_mut(file)
                .pending
                .push(PendingWrite::Write { offset, bytes: raw });
            Ok(())
        }

        fn sync(&mut self, file: super::FileId) -> Result<(), super::StorageError> {
            let mut disk = self.disk.lock().unwrap();
            disk.maybe_fail(file, super::Operation::Sync)?;
            disk.ops.push(RecordedOp::Sync { file });
            disk.file_mut(file).sync();
            Ok(())
        }

        fn truncate_sectors(
            &mut self,
            file: super::FileId,
            sector_count: u64,
        ) -> Result<(), super::StorageError> {
            let mut disk = self.disk.lock().unwrap();
            disk.maybe_fail(file, super::Operation::Truncate)?;
            disk.ops.push(RecordedOp::Truncate { file, sector_count });
            let byte_len = (sector_count as usize) * super::SECTOR_SIZE;
            disk.file_mut(file)
                .pending
                .push(PendingWrite::Truncate { byte_len });
            Ok(())
        }

        fn file_bytes(&self, file: super::FileId) -> Result<u64, super::StorageError> {
            let mut disk = self.disk.lock().unwrap();
            disk.maybe_fail(file, super::Operation::Metadata)?;
            Ok(disk.file(file).materialized().len() as u64)
        }
    }
}

#[cfg(test)]
mod tests {
    fn regtest_chain_headers(count: usize) -> Vec<crate::block::BlockHeader> {
        let mut headers = Vec::with_capacity(count + 1);
        headers.push(crate::chainparams::Network::Regtest.genesis());
        headers.extend(crate::fixtures::headers_on_genesis(count));
        headers
    }

    fn work_of_chain(
        network: crate::chainparams::Network,
        headers: &[crate::block::BlockHeader],
    ) -> crate::pow::Work {
        headers.iter().fold(crate::pow::Work::ZERO, |sum, header| {
            let (_, header_work) = crate::pow::proven(header, network).unwrap();
            sum.saturating_add(header_work)
        })
    }

    fn open_sim(
        disk: super::test_support::SimDisk,
        network: crate::chainparams::Network,
    ) -> Result<
        (
            super::HeaderStore,
            super::LoadedHeaders,
            super::test_support::SharedSimStorage,
        ),
        super::OpenError,
    > {
        let shared = super::test_support::SharedSimStorage::new(disk);
        let (store, loaded) = super::HeaderStore::open(Box::new(shared.clone()), network)?;
        Ok((store, loaded, shared))
    }

    fn resign_superblock_meta(meta: &mut [u8]) {
        let digest = super::sha256_bytes(&meta[..super::SUPERBLOCK_BODY_SIZE]);
        meta[super::SUPERBLOCK_BODY_SIZE..].copy_from_slice(&digest);
    }

    fn resign_header_sector(sector: &mut [u8]) -> [u8; super::DIGEST_SIZE] {
        let body_end = super::SECTOR_SIZE - super::DIGEST_SIZE;
        let digest = super::sha256_bytes(&sector[..body_end]);
        sector[body_end..].copy_from_slice(&digest);
        digest
    }

    #[test]
    fn fresh_store_and_multi_sector_appends_roundtrip_including_exact_boundary() {
        let network = crate::chainparams::Network::Regtest;
        let headers = regtest_chain_headers(120);
        let (mut store, loaded, shared) =
            open_sim(super::test_support::SimDisk::new(), network).unwrap();
        assert_eq!(loaded.headers, vec![headers[0]]);
        assert_eq!(loaded.tip_hash, headers[0].hash());
        assert_eq!(loaded.tip_work, work_of_chain(network, &headers[..1]));

        for &(from, to) in &[(0, 20), (20, 49), (49, 99), (99, 120)] {
            let tip = headers[to];
            let work = work_of_chain(network, &headers[..=to]);
            store
                .commit(
                    from,
                    &headers[..from],
                    &headers[from],
                    &headers[from + 1..=to],
                    tip.hash(),
                    work,
                )
                .unwrap();

            let rebooted = shared.disk().reboot();
            let (_, reloaded, _) = open_sim(rebooted, network).unwrap();
            assert_eq!(reloaded.headers, headers[..=to]);
            assert_eq!(reloaded.tip_hash, tip.hash());
            assert_eq!(reloaded.tip_work, work);
        }
    }

    #[test]
    fn crash_at_every_step_and_torn_byte_during_append_recovers_cleanly() {
        let network = crate::chainparams::Network::Regtest;
        let headers = regtest_chain_headers(120);
        let (mut store, _, shared) =
            open_sim(super::test_support::SimDisk::new(), network).unwrap();

        let first_work = work_of_chain(network, &headers[..=30]);
        store
            .commit(
                0,
                &[],
                &headers[0],
                &headers[1..=30],
                headers[30].hash(),
                first_work,
            )
            .unwrap();

        let before_disk = shared.disk().reboot();
        shared.disk().clear_trace();

        let second_work = work_of_chain(network, &headers[..=120]);
        store
            .commit(
                30,
                &headers[..30],
                &headers[30],
                &headers[31..=120],
                headers[120].hash(),
                second_work,
            )
            .unwrap();

        let ops = shared.disk().ops().to_vec();
        assert!(!ops.is_empty());

        let torn_offsets = [0, 1, 63, 64, 512, 2048, 4063, 4064, 4095, 4096, 5000];
        for (op_index, op) in ops.iter().enumerate() {
            let crashed = super::test_support::SimDisk::apply_recorded_prefix(
                &before_disk,
                &ops,
                op_index,
                None,
            );
            let (_, reloaded, reopened_shared) = open_sim(crashed, network).unwrap();
            assert!(
                reloaded.headers == headers[..=30] || reloaded.headers == headers[..=120],
                "unexpected recovered length {} at op {op_index}",
                reloaded.headers.len()
            );
            assert_eq!(
                reopened_shared
                    .disk()
                    .durable_bytes(super::FileId::Headers)
                    .len(),
                (reloaded.headers.len() / super::HEADERS_PER_SECTOR) * super::SECTOR_SIZE
            );

            if matches!(op, super::test_support::RecordedOp::Write { .. }) {
                for &limit in &torn_offsets {
                    let torn = super::test_support::SimDisk::apply_recorded_prefix(
                        &before_disk,
                        &ops,
                        op_index,
                        Some(limit),
                    );
                    let (_, reloaded, reopened_shared) = open_sim(torn, network).unwrap();
                    assert!(
                        reloaded.headers == headers[..=30] || reloaded.headers == headers[..=120],
                        "torn recovery failed at op {op_index} byte {limit}"
                    );
                    assert_eq!(
                        reopened_shared
                            .disk()
                            .durable_bytes(super::FileId::Headers)
                            .len(),
                        (reloaded.headers.len() / super::HEADERS_PER_SECTOR) * super::SECTOR_SIZE
                    );
                }
            }
        }
    }

    #[test]
    fn shallow_deep_and_shorter_reorgs_are_atomic_across_every_crash_point() {
        let network = crate::chainparams::Network::Regtest;
        let base_headers = regtest_chain_headers(120);

        let deep_fork_at_10 = {
            let mut branch = base_headers[..=10].to_vec();
            branch.extend(crate::fixtures::branch_on(&base_headers[10], 115));
            branch
        };
        let deep_fork_at_60 = {
            let mut branch = base_headers[..=60].to_vec();
            branch.extend(crate::fixtures::branch_on(&base_headers[60], 65));
            branch
        };
        let deep_shorter_sector_fork = {
            let mut branch = base_headers[..=60].to_vec();
            branch.extend(crate::fixtures::branch_on(&base_headers[60], 20));
            branch
        };
        let shallow_fork_at_105 = {
            let mut branch = base_headers[..=105].to_vec();
            branch.extend(crate::fixtures::branch_on(&base_headers[105], 20));
            branch
        };
        let reset_to_genesis = vec![base_headers[0]];

        for (fork_height, new_chain) in [
            (10, deep_fork_at_10),
            (60, deep_fork_at_60),
            (60, deep_shorter_sector_fork),
            (105, shallow_fork_at_105),
            (0, reset_to_genesis),
        ] {
            let (mut store, _, shared) =
                open_sim(super::test_support::SimDisk::new(), network).unwrap();
            let base_work = work_of_chain(network, &base_headers);
            store
                .commit(
                    0,
                    &[],
                    &base_headers[0],
                    &base_headers[1..],
                    base_headers.last().unwrap().hash(),
                    base_work,
                )
                .unwrap();

            let before_disk = shared.disk().reboot();
            shared.disk().clear_trace();

            let new_work = work_of_chain(network, &new_chain);
            store
                .commit(
                    fork_height,
                    &base_headers[..120],
                    &base_headers[120],
                    &new_chain[fork_height + 1..],
                    new_chain.last().unwrap().hash(),
                    new_work,
                )
                .unwrap();

            let ops = shared.disk().ops().to_vec();
            let torn_offsets = [0, 1, 512, 4064, 4095, 4096];
            for (op_index, op) in ops.iter().enumerate() {
                let crashed = super::test_support::SimDisk::apply_recorded_prefix(
                    &before_disk,
                    &ops,
                    op_index,
                    None,
                );
                let (_, reloaded, reopened_shared) = open_sim(crashed, network).unwrap();
                assert!(
                    reloaded.headers == base_headers || reloaded.headers == new_chain,
                    "fork {fork_height} op {op_index}: got {} headers",
                    reloaded.headers.len()
                );
                assert!(
                    reopened_shared
                        .disk()
                        .durable_bytes(super::FileId::Reorg)
                        .is_empty()
                );

                if matches!(op, super::test_support::RecordedOp::Write { .. }) {
                    for &limit in &torn_offsets {
                        let torn = super::test_support::SimDisk::apply_recorded_prefix(
                            &before_disk,
                            &ops,
                            op_index,
                            Some(limit),
                        );
                        let (_, reloaded, reopened_shared) = open_sim(torn, network).unwrap();
                        assert!(
                            reloaded.headers == base_headers || reloaded.headers == new_chain,
                            "fork {fork_height} op {op_index} byte {limit}: got {} headers",
                            reloaded.headers.len()
                        );
                        assert!(
                            reopened_shared
                                .disk()
                                .durable_bytes(super::FileId::Reorg)
                                .is_empty()
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn mirrored_superblock_survives_bitrot_and_heals_damaged_mirror_on_boot() {
        let network = crate::chainparams::Network::Regtest;
        let headers = regtest_chain_headers(60);
        let (mut store, _, shared) =
            open_sim(super::test_support::SimDisk::new(), network).unwrap();
        let w1 = work_of_chain(network, &headers[..=20]);
        store
            .commit(
                0,
                &[],
                &headers[0],
                &headers[1..=20],
                headers[20].hash(),
                w1,
            )
            .unwrap();
        let w2 = work_of_chain(network, &headers[..=60]);
        store
            .commit(
                20,
                &headers[..20],
                &headers[20],
                &headers[21..=60],
                headers[60].hash(),
                w2,
            )
            .unwrap();

        let mut damaged_slot1_m0 = shared.disk().reboot();
        damaged_slot1_m0.corrupt_bit(super::FileId::Superblock, 4 * super::SECTOR_SIZE, 0);
        let (_, reloaded, healed_shared) = open_sim(damaged_slot1_m0, network).unwrap();
        assert_eq!(reloaded.headers, headers);

        let mut verify_slot0_untouched = healed_shared.disk().reboot();
        verify_slot0_untouched.corrupt_bit(super::FileId::Superblock, 4 * super::SECTOR_SIZE, 0);
        verify_slot0_untouched.corrupt_bit(super::FileId::Superblock, 6 * super::SECTOR_SIZE, 0);
        let (_, slot0_still_prev, _) = open_sim(verify_slot0_untouched, network).unwrap();
        assert_eq!(slot0_still_prev.headers, headers[..=20]);

        let mut destroy_slot1_m1 = healed_shared.disk().reboot();
        destroy_slot1_m1.corrupt_bit(super::FileId::Superblock, 6 * super::SECTOR_SIZE, 0);
        let (_, reloaded_from_healed, healed_again) = open_sim(destroy_slot1_m1, network).unwrap();
        assert_eq!(reloaded_from_healed.headers, headers);

        let mut verify_slot0_still_untouched = healed_again.disk().reboot();
        verify_slot0_still_untouched.corrupt_bit(
            super::FileId::Superblock,
            4 * super::SECTOR_SIZE,
            0,
        );
        verify_slot0_still_untouched.corrupt_bit(
            super::FileId::Superblock,
            6 * super::SECTOR_SIZE,
            0,
        );
        let (_, slot0_prev_after_m1_heal, _) =
            open_sim(verify_slot0_still_untouched, network).unwrap();
        assert_eq!(slot0_prev_after_m1_heal.headers, headers[..=20]);

        let mut destroy_slot1_m0_again = healed_again.disk().reboot();
        destroy_slot1_m0_again.corrupt_bit(super::FileId::Superblock, 4 * super::SECTOR_SIZE, 0);
        let (_, reloaded_from_m1, clean_after_heal) =
            open_sim(destroy_slot1_m0_again, network).unwrap();
        assert_eq!(reloaded_from_m1.headers, headers);

        let (_, clean_reopen, clean_shared) =
            open_sim(clean_after_heal.disk().reboot(), network).unwrap();
        assert_eq!(clean_reopen.headers, headers);
        assert!(clean_shared.disk().ops().is_empty());

        let mut damaged_both_active = shared.disk().reboot();
        damaged_both_active.corrupt_bit(super::FileId::Superblock, 4 * super::SECTOR_SIZE, 0);
        damaged_both_active.corrupt_bit(super::FileId::Superblock, 6 * super::SECTOR_SIZE, 0);
        let (_, fell_back, _) = open_sim(damaged_both_active, network).unwrap();
        assert_eq!(fell_back.headers, headers[..=20]);

        let mut damaged_slot0_m0 = shared.disk().reboot();
        damaged_slot0_m0.corrupt_bit(super::FileId::Superblock, 4 * super::SECTOR_SIZE, 0);
        damaged_slot0_m0.corrupt_bit(super::FileId::Superblock, 6 * super::SECTOR_SIZE, 0);
        damaged_slot0_m0.corrupt_bit(super::FileId::Superblock, 0, 0);
        let (_, fell_back_healed, slot0_healed) = open_sim(damaged_slot0_m0, network).unwrap();
        assert_eq!(fell_back_healed.headers, headers[..=20]);
        let mut destroy_slot0_m1 = slot0_healed.disk().reboot();
        destroy_slot0_m1.corrupt_bit(super::FileId::Superblock, 2 * super::SECTOR_SIZE, 0);
        let (_, from_healed_slot0, _) = open_sim(destroy_slot0_m1, network).unwrap();
        assert_eq!(from_healed_slot0.headers, headers[..=20]);
    }

    #[test]
    fn misdirected_writes_wrong_network_and_corruption_are_rejected() {
        let network = crate::chainparams::Network::Regtest;
        let headers = regtest_chain_headers(110);
        let (mut store, _, shared) =
            open_sim(super::test_support::SimDisk::new(), network).unwrap();
        let work = work_of_chain(network, &headers);
        store
            .commit(
                0,
                &[],
                &headers[0],
                &headers[1..],
                headers.last().unwrap().hash(),
                work,
            )
            .unwrap();
        let clean = shared.disk().reboot();

        assert_eq!(
            open_sim(clean.clone(), crate::chainparams::Network::Testnet4).unwrap_err(),
            super::OpenError::WrongNetwork {
                expected: crate::chainparams::Network::Testnet4,
                found: network.magic(),
            }
        );

        let mut misdirected_sb = clean.clone();
        misdirected_sb.copy_sector(super::FileId::Superblock, 0, 2);
        misdirected_sb.corrupt_bit(super::FileId::Superblock, 0, 0);
        let (_, fell_back, _) = open_sim(misdirected_sb, network).unwrap();
        assert_eq!(fell_back.headers.len(), 1);

        let mut io_fail_on_sb = clean.clone();
        io_fail_on_sb.set_fail_at(0, std::io::ErrorKind::PermissionDenied);
        let io_err = open_sim(io_fail_on_sb, network).unwrap_err();
        assert!(matches!(io_err, super::OpenError::Io(_)));
        assert!(io_err.to_string().contains("superblock read:"), "{io_err}");

        let mut misdirected_hdr = clean.clone();
        misdirected_hdr.copy_sector(super::FileId::Headers, 0, 1);
        assert_eq!(
            open_sim(misdirected_hdr, network).unwrap_err(),
            super::OpenError::Corrupt(super::CorruptReason::HeaderSector)
        );

        let mut truncated_hdr = clean.clone();
        truncated_hdr
            .durable_bytes_mut(super::FileId::Headers)
            .truncate(super::SECTOR_SIZE);
        assert_eq!(
            open_sim(truncated_hdr, network).unwrap_err(),
            super::OpenError::Corrupt(super::CorruptReason::HeadersTruncated)
        );

        let mut non_empty_without_sb = super::test_support::SimDisk::new();
        non_empty_without_sb
            .durable_bytes_mut(super::FileId::Headers)
            .extend_from_slice(&[0u8; 64]);
        assert_eq!(
            open_sim(non_empty_without_sb, network).unwrap_err(),
            super::OpenError::Corrupt(super::CorruptReason::Superblock)
        );

        let mut all_corrupt = clean.clone();
        for copy in 0..super::SUPERBLOCK_COPIES_COUNT {
            all_corrupt.corrupt_bit(super::FileId::Superblock, copy * 2 * super::SECTOR_SIZE, 0);
        }
        assert_eq!(
            open_sim(all_corrupt, network).unwrap_err(),
            super::OpenError::Corrupt(super::CorruptReason::Superblock)
        );
    }

    #[test]
    fn decode_superblock_and_header_sector_reject_every_malformed_field() {
        let network = crate::chainparams::Network::Regtest;
        let headers = regtest_chain_headers(105);
        let work = work_of_chain(network, &headers);
        let (sector0, digest0) = super::encode_header_sector(network, 0, [0; 32], &headers[..50]);
        let (sector1, digest1) =
            super::encode_header_sector(network, 1, digest0, &headers[50..100]);

        let valid_sb = super::Superblock {
            sequence: 2,
            header_count: 106,
            full_sectors: 2,
            last_sector_digest: digest1,
            tip_hash: *headers[105].hash().as_byte_array(),
            tip_work: work,
            reorg: super::ReorgState::Clean,
            tail: headers[100..].to_vec(),
        };
        let (valid_meta, valid_tail) = super::encode_superblock(network, 2, &valid_sb);
        assert!(matches!(
            super::decode_superblock(network, 2, &valid_meta, &valid_tail),
            super::DecodedSuperblock::Valid(_)
        ));

        let mut bad_magic = valid_meta;
        bad_magic.0[0] ^= 1;
        assert!(matches!(
            super::decode_superblock(network, 2, &bad_magic, &valid_tail),
            super::DecodedSuperblock::Corrupt
        ));

        let mut bad_version = valid_meta;
        bad_version.0[4..8].copy_from_slice(&2u32.to_le_bytes());
        resign_superblock_meta(&mut bad_version.0);
        assert!(matches!(
            super::decode_superblock(network, 2, &bad_version, &valid_tail),
            super::DecodedSuperblock::Corrupt
        ));

        let mut bad_reserved = valid_meta;
        bad_reserved.0[super::SUPERBLOCK_USED_SIZE] = 1;
        resign_superblock_meta(&mut bad_reserved.0);
        assert!(matches!(
            super::decode_superblock(network, 2, &bad_reserved, &valid_tail),
            super::DecodedSuperblock::Corrupt
        ));

        let mut seq_zero = valid_meta;
        seq_zero.0[16..24].copy_from_slice(&0u64.to_le_bytes());
        resign_superblock_meta(&mut seq_zero.0);
        assert!(matches!(
            super::decode_superblock(network, 2, &seq_zero, &valid_tail),
            super::DecodedSuperblock::Corrupt
        ));

        let mut count_zero = valid_meta;
        count_zero.0[24..32].copy_from_slice(&0u64.to_le_bytes());
        resign_superblock_meta(&mut count_zero.0);
        assert!(matches!(
            super::decode_superblock(network, 2, &count_zero, &valid_tail),
            super::DecodedSuperblock::Corrupt
        ));

        let zero_tail = super::Sector::ZERO;
        let zero_tail_digest = super::sha256_bytes(zero_tail.as_bytes());
        let make_count_meta = |count: u64| {
            let mut meta = valid_meta;
            meta.0[24..32].copy_from_slice(&count.to_le_bytes());
            meta.0[32..40]
                .copy_from_slice(&(count / super::HEADERS_PER_SECTOR as u64).to_le_bytes());
            meta.0[40..44].copy_from_slice(
                &((count % super::HEADERS_PER_SECTOR as u64) as u32).to_le_bytes(),
            );
            meta.0[144..176].copy_from_slice(&zero_tail_digest);
            resign_superblock_meta(&mut meta.0);
            meta
        };
        assert!(matches!(
            super::decode_superblock(
                network,
                2,
                &make_count_meta(super::HEADER_COUNT_MAX),
                &zero_tail,
            ),
            super::DecodedSuperblock::Valid(_)
        ));
        assert!(matches!(
            super::decode_superblock(
                network,
                2,
                &make_count_meta(super::HEADER_COUNT_MAX + 50),
                &zero_tail,
            ),
            super::DecodedSuperblock::Corrupt
        ));
        assert!(matches!(
            super::decode_superblock(
                network,
                2,
                &make_count_meta(super::HEADER_COUNT_MAX + 100),
                &zero_tail,
            ),
            super::DecodedSuperblock::Corrupt
        ));

        let mut wrong_full_sectors = valid_meta;
        wrong_full_sectors.0[32..40].copy_from_slice(&1u64.to_le_bytes());
        resign_superblock_meta(&mut wrong_full_sectors.0);
        assert!(matches!(
            super::decode_superblock(network, 2, &wrong_full_sectors, &valid_tail),
            super::DecodedSuperblock::Corrupt
        ));

        let mut wrong_tail_count = valid_meta;
        wrong_tail_count.0[40..44].copy_from_slice(&5u32.to_le_bytes());
        resign_superblock_meta(&mut wrong_tail_count.0);
        assert!(matches!(
            super::decode_superblock(network, 2, &wrong_tail_count, &valid_tail),
            super::DecodedSuperblock::Corrupt
        ));

        let genesis_sb = super::Superblock {
            sequence: 1,
            header_count: 1,
            full_sectors: 0,
            last_sector_digest: [0; 32],
            tip_hash: *headers[0].hash().as_byte_array(),
            tip_work: work_of_chain(network, &headers[..1]),
            reorg: super::ReorgState::Clean,
            tail: vec![headers[0]],
        };
        let (mut zero_sectors_nonzero_digest, genesis_tail) =
            super::encode_superblock(network, 0, &genesis_sb);
        zero_sectors_nonzero_digest.0[48] = 1;
        resign_superblock_meta(&mut zero_sectors_nonzero_digest.0);
        assert!(matches!(
            super::decode_superblock(network, 0, &zero_sectors_nonzero_digest, &genesis_tail),
            super::DecodedSuperblock::Corrupt
        ));

        let mut clean_with_reorg = valid_meta;
        clean_with_reorg.0[176..184].copy_from_slice(&1u64.to_le_bytes());
        resign_superblock_meta(&mut clean_with_reorg.0);
        assert!(matches!(
            super::decode_superblock(network, 2, &clean_with_reorg, &valid_tail),
            super::DecodedSuperblock::Corrupt
        ));

        let mut clean_with_reorg_count = valid_meta;
        clean_with_reorg_count.0[184..192].copy_from_slice(&1u64.to_le_bytes());
        resign_superblock_meta(&mut clean_with_reorg_count.0);
        assert!(matches!(
            super::decode_superblock(network, 2, &clean_with_reorg_count, &valid_tail),
            super::DecodedSuperblock::Corrupt
        ));

        let mut clean_with_reorg_digest = valid_meta;
        clean_with_reorg_digest.0[192] = 1;
        resign_superblock_meta(&mut clean_with_reorg_digest.0);
        assert!(matches!(
            super::decode_superblock(network, 2, &clean_with_reorg_digest, &valid_tail),
            super::DecodedSuperblock::Corrupt
        ));

        let mut bad_flag = valid_meta;
        bad_flag.0[44..48].copy_from_slice(&99u32.to_le_bytes());
        resign_superblock_meta(&mut bad_flag.0);
        assert!(matches!(
            super::decode_superblock(network, 2, &bad_flag, &valid_tail),
            super::DecodedSuperblock::Corrupt
        ));

        let mut pending_zero_count = valid_meta;
        pending_zero_count.0[44..48]
            .copy_from_slice(&super::SUPERBLOCK_FLAG_PENDING_REORG.to_le_bytes());
        pending_zero_count.0[192..224].copy_from_slice(&digest1);
        resign_superblock_meta(&mut pending_zero_count.0);
        assert!(matches!(
            super::decode_superblock(network, 2, &pending_zero_count, &valid_tail),
            super::DecodedSuperblock::Corrupt
        ));

        let mut pending_bad_sum = valid_meta;
        pending_bad_sum.0[44..48]
            .copy_from_slice(&super::SUPERBLOCK_FLAG_PENDING_REORG.to_le_bytes());
        pending_bad_sum.0[176..184].copy_from_slice(&1u64.to_le_bytes());
        pending_bad_sum.0[184..192].copy_from_slice(&2u64.to_le_bytes());
        pending_bad_sum.0[192..224].copy_from_slice(&digest1);
        resign_superblock_meta(&mut pending_bad_sum.0);
        assert!(matches!(
            super::decode_superblock(network, 2, &pending_bad_sum, &valid_tail),
            super::DecodedSuperblock::Corrupt
        ));

        let mut pending_bad_digest = valid_meta;
        pending_bad_digest.0[44..48]
            .copy_from_slice(&super::SUPERBLOCK_FLAG_PENDING_REORG.to_le_bytes());
        pending_bad_digest.0[176..184].copy_from_slice(&0u64.to_le_bytes());
        pending_bad_digest.0[184..192].copy_from_slice(&2u64.to_le_bytes());
        pending_bad_digest.0[192..224].copy_from_slice(&digest0);
        resign_superblock_meta(&mut pending_bad_digest.0);
        assert!(matches!(
            super::decode_superblock(network, 2, &pending_bad_digest, &valid_tail),
            super::DecodedSuperblock::Corrupt
        ));

        let mut bad_tail_pad = valid_tail;
        bad_tail_pad.0[super::SECTOR_SIZE - 1] = 1;
        let mut meta_for_bad_pad = valid_meta;
        meta_for_bad_pad.0[144..176].copy_from_slice(&super::sha256_bytes(bad_tail_pad.as_bytes()));
        resign_superblock_meta(&mut meta_for_bad_pad.0);
        assert!(matches!(
            super::decode_superblock(network, 2, &meta_for_bad_pad, &bad_tail_pad),
            super::DecodedSuperblock::Corrupt
        ));

        let mut bad_tail_digest = valid_tail;
        bad_tail_digest.0[0] ^= 1;
        assert!(matches!(
            super::decode_superblock(network, 2, &valid_meta, &bad_tail_digest),
            super::DecodedSuperblock::Corrupt
        ));

        let mut bad_tip_hash = valid_meta;
        bad_tip_hash.0[80] ^= 1;
        resign_superblock_meta(&mut bad_tip_hash.0);
        assert!(matches!(
            super::decode_superblock(network, 2, &bad_tip_hash, &valid_tail),
            super::DecodedSuperblock::Corrupt
        ));

        let mut out = Vec::new();
        assert_eq!(
            super::decode_header_sector(network, 0, [0; 32], &sector0, &mut out),
            Some(digest0)
        );
        assert_eq!(
            super::decode_header_sector(network, 1, digest0, &sector1, &mut out),
            Some(digest1)
        );

        let mut bad_hdr = sector1;
        bad_hdr.0[0] ^= 1;
        assert_eq!(
            super::decode_header_sector(network, 1, digest0, &bad_hdr, &mut out),
            None
        );

        let mut bad_hdr = sector1;
        bad_hdr.0[4..8].copy_from_slice(&2u32.to_le_bytes());
        resign_header_sector(&mut bad_hdr.0);
        assert_eq!(
            super::decode_header_sector(network, 1, digest0, &bad_hdr, &mut out),
            None
        );

        let mut bad_hdr = sector1;
        bad_hdr.0[8..12].copy_from_slice(&crate::chainparams::Network::Mainnet.magic());
        resign_header_sector(&mut bad_hdr.0);
        assert_eq!(
            super::decode_header_sector(network, 1, digest0, &bad_hdr, &mut out),
            None
        );

        let mut bad_hdr = sector1;
        bad_hdr.0[12..16].copy_from_slice(&49u32.to_le_bytes());
        resign_header_sector(&mut bad_hdr.0);
        assert_eq!(
            super::decode_header_sector(network, 1, digest0, &bad_hdr, &mut out),
            None
        );

        let mut bad_hdr = sector1;
        bad_hdr.0[56] = 1;
        resign_header_sector(&mut bad_hdr.0);
        assert_eq!(
            super::decode_header_sector(network, 1, digest0, &bad_hdr, &mut out),
            None
        );

        let mut bad_hdr = sector1;
        bad_hdr.0[super::SECTOR_SIZE - 1] ^= 1;
        assert_eq!(
            super::decode_header_sector(network, 1, digest0, &bad_hdr, &mut out),
            None
        );
    }

    #[test]
    fn corrupt_pending_reorg_staging_is_rejected_on_open() {
        let network = crate::chainparams::Network::Regtest;
        let headers = regtest_chain_headers(120);
        let (mut store, _, shared) =
            open_sim(super::test_support::SimDisk::new(), network).unwrap();
        store
            .commit(
                0,
                &[],
                &headers[0],
                &headers[1..],
                headers[120].hash(),
                work_of_chain(network, &headers),
            )
            .unwrap();

        let mut branch = headers[..=60].to_vec();
        branch.extend(crate::fixtures::branch_on(&headers[60], 65));
        let before = shared.disk().reboot();
        shared.disk().clear_trace();
        store
            .commit(
                60,
                &headers[..120],
                &headers[120],
                &branch[61..],
                branch.last().unwrap().hash(),
                work_of_chain(network, &branch),
            )
            .unwrap();
        let ops = shared.disk().ops().to_vec();

        let pending_op = ops
            .iter()
            .enumerate()
            .find_map(|(index, op)| {
                if matches!(
                    op,
                    super::test_support::RecordedOp::Write {
                        file: super::FileId::Headers,
                        ..
                    }
                ) {
                    Some(index.saturating_sub(1))
                } else {
                    None
                }
            })
            .unwrap();
        let pending_disk =
            super::test_support::SimDisk::apply_recorded_prefix(&before, &ops, pending_op, None);

        let mut missing_reorg = pending_disk.clone();
        missing_reorg
            .durable_bytes_mut(super::FileId::Reorg)
            .clear();
        assert_eq!(
            open_sim(missing_reorg, network).unwrap_err(),
            super::OpenError::Corrupt(super::CorruptReason::ReorgStaging)
        );

        let mut corrupt_reorg = pending_disk.clone();
        corrupt_reorg.corrupt_bit(super::FileId::Reorg, 100, 0);
        assert_eq!(
            open_sim(corrupt_reorg, network).unwrap_err(),
            super::OpenError::Corrupt(super::CorruptReason::ReorgStaging)
        );

        let mut corrupt_prior = pending_disk.clone();
        corrupt_prior.corrupt_bit(super::FileId::Headers, 100, 0);
        assert_eq!(
            open_sim(corrupt_prior, network).unwrap_err(),
            super::OpenError::Corrupt(super::CorruptReason::HeaderSector)
        );

        let mut truncated_prior = pending_disk.clone();
        truncated_prior
            .durable_bytes_mut(super::FileId::Headers)
            .clear();
        assert_eq!(
            open_sim(truncated_prior, network).unwrap_err(),
            super::OpenError::Corrupt(super::CorruptReason::HeadersTruncated)
        );

        let mut io_err_prior = pending_disk.clone();
        io_err_prior.set_fail_at(5, std::io::ErrorKind::PermissionDenied);
        assert!(matches!(
            open_sim(io_err_prior, network),
            Err(super::OpenError::Io(_))
        ));

        let (replayed_store, replayed, after_replay) = open_sim(pending_disk, network).unwrap();
        assert_eq!(replayed.headers, branch);
        assert_eq!(replayed_store.sequence, 4);
        let (_, after_second_reboot, second_shared) =
            open_sim(after_replay.disk().reboot(), network).unwrap();
        assert_eq!(after_second_reboot.headers, branch);
        assert!(second_shared.disk().ops().is_empty());
    }

    #[test]
    fn reorg_edge_cases_preserve_slots_boundaries_and_shrink_headers() {
        let network = crate::chainparams::Network::Regtest;
        let headers = regtest_chain_headers(160);
        let (mut store, _, shared) =
            open_sim(super::test_support::SimDisk::new(), network).unwrap();
        store
            .commit(
                0,
                &[],
                &headers[0],
                &headers[1..],
                headers[160].hash(),
                work_of_chain(network, &headers),
            )
            .unwrap();

        let seq_before_deep = store.sequence;
        let mut shrinking_deep = headers[..=10].to_vec();
        shrinking_deep.extend(crate::fixtures::branch_on(&headers[10], 100));
        shared.disk().clear_trace();
        store
            .commit(
                10,
                &headers[..160],
                &headers[160],
                &shrinking_deep[11..],
                shrinking_deep.last().unwrap().hash(),
                work_of_chain(network, &shrinking_deep),
            )
            .unwrap();
        assert_eq!(store.sequence, seq_before_deep + 2);
        assert_eq!(
            shared.disk().durable_bytes(super::FileId::Headers).len(),
            2 * super::SECTOR_SIZE
        );
        let (_, after_shrink, shrink_reopen) = open_sim(shared.disk().reboot(), network).unwrap();
        assert_eq!(after_shrink.headers, shrinking_deep);
        assert!(shrink_reopen.disk().ops().is_empty());

        let mut same_sectors_deep = shrinking_deep[..=10].to_vec();
        same_sectors_deep.extend(crate::fixtures::branch_on(&shrinking_deep[10], 105));
        shared.disk().clear_trace();
        store
            .commit(
                10,
                &shrinking_deep[..110],
                &shrinking_deep[110],
                &same_sectors_deep[11..],
                same_sectors_deep.last().unwrap().hash(),
                work_of_chain(network, &same_sectors_deep),
            )
            .unwrap();
        assert!(!shared.disk().ops().iter().any(|op| matches!(
            op,
            super::test_support::RecordedOp::Truncate {
                file: super::FileId::Headers,
                ..
            }
        )));
        let (_, after_same, same_reopen) = open_sim(shared.disk().reboot(), network).unwrap();
        assert_eq!(after_same.headers, same_sectors_deep);
        assert!(same_reopen.disk().ops().is_empty());

        let (mut boundary_store, _, boundary_shared) =
            open_sim(super::test_support::SimDisk::new(), network).unwrap();
        boundary_store
            .commit(
                0,
                &[],
                &headers[0],
                &headers[1..=60],
                headers[60].hash(),
                work_of_chain(network, &headers[..=60]),
            )
            .unwrap();
        let mut fork_at_49 = headers[..=49].to_vec();
        fork_at_49.extend(crate::fixtures::branch_on(&headers[49], 15));
        boundary_shared.disk().clear_trace();
        boundary_store
            .commit(
                49,
                &headers[..60],
                &headers[60],
                &fork_at_49[50..],
                fork_at_49.last().unwrap().hash(),
                work_of_chain(network, &fork_at_49),
            )
            .unwrap();
        assert!(!boundary_shared.disk().ops().iter().any(|op| matches!(
            op,
            super::test_support::RecordedOp::Write {
                file: super::FileId::Reorg,
                ..
            }
        )));

        let active_slot = super::slot_for_sequence(boundary_store.sequence);
        boundary_store
            .commit(
                0,
                &fork_at_49[..64],
                &fork_at_49[64],
                &[],
                headers[0].hash(),
                work_of_chain(network, &headers[..1]),
            )
            .unwrap();
        let reset_slot = super::slot_for_sequence(boundary_store.sequence);
        assert_ne!(reset_slot, active_slot);
        let mut corrupt_reset = boundary_shared.disk().reboot();
        corrupt_reset.corrupt_bit(
            super::FileId::Superblock,
            (reset_slot * 4) * super::SECTOR_SIZE,
            0,
        );
        corrupt_reset.corrupt_bit(
            super::FileId::Superblock,
            (reset_slot * 4 + 2) * super::SECTOR_SIZE,
            0,
        );
        assert_eq!(
            open_sim(corrupt_reset, network).unwrap_err(),
            super::OpenError::Corrupt(super::CorruptReason::HeadersTruncated)
        );
    }

    #[test]
    fn corrupt_reason_display_is_non_empty() {
        for reason in [
            super::CorruptReason::Superblock,
            super::CorruptReason::HeaderSector,
            super::CorruptReason::HeadersTruncated,
            super::CorruptReason::ReorgStaging,
            super::CorruptReason::GenesisMismatch,
            super::CorruptReason::TipMismatch,
        ] {
            assert!(!reason.to_string().is_empty());
        }
    }

    #[test]
    fn injected_io_errors_propagate_without_corrupting_durable_state() {
        let network = crate::chainparams::Network::Regtest;
        let headers = regtest_chain_headers(60);
        let (mut store, _, shared) =
            open_sim(super::test_support::SimDisk::new(), network).unwrap();
        let w1 = work_of_chain(network, &headers[..=10]);
        store
            .commit(
                0,
                &[],
                &headers[0],
                &headers[1..=10],
                headers[10].hash(),
                w1,
            )
            .unwrap();

        shared
            .disk()
            .set_fail_at(1, std::io::ErrorKind::StorageFull);
        let w2 = work_of_chain(network, &headers);
        let failed = store.commit(
            10,
            &headers[..10],
            &headers[10],
            &headers[11..],
            headers[60].hash(),
            w2,
        );
        assert!(failed.is_err());
        shared.disk().clear_fail();

        let (_, reloaded, _) = open_sim(shared.disk().reboot(), network).unwrap();
        assert_eq!(reloaded.headers, headers[..=10]);
    }

    #[test]
    fn posix_storage_roundtrips_locks_exclusively_and_heals_torn_tail() {
        let network = crate::chainparams::Network::Regtest;
        let dir = std::env::temp_dir().join(format!("elo-storage-posix-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);

        let headers = regtest_chain_headers(110);
        {
            let storage = super::PosixStorage::open(&dir).unwrap();
            assert_eq!(
                super::PosixStorage::open(&dir).unwrap_err(),
                super::OpenError::Locked
            );
            let (mut store, loaded) = super::HeaderStore::open(Box::new(storage), network).unwrap();
            assert_eq!(loaded.headers, vec![headers[0]]);
            store
                .commit(
                    0,
                    &[],
                    &headers[0],
                    &headers[1..],
                    headers[110].hash(),
                    work_of_chain(network, &headers),
                )
                .unwrap();
        }

        let headers_path = dir.join(super::FileId::Headers.name());
        let before_len = std::fs::metadata(&headers_path).unwrap().len();
        assert_eq!(before_len, 2 * super::SECTOR_SIZE as u64);
        {
            let mut file = std::fs::OpenOptions::new()
                .append(true)
                .open(&headers_path)
                .unwrap();
            std::io::Write::write_all(&mut file, &[0xAB; 137]).unwrap();
            file.sync_all().unwrap();
        }
        assert_eq!(
            std::fs::metadata(&headers_path).unwrap().len(),
            before_len + 137
        );

        {
            let storage = super::PosixStorage::open(&dir).unwrap();
            let (mut store, loaded) = super::HeaderStore::open(Box::new(storage), network).unwrap();
            assert_eq!(loaded.headers, headers);
            assert_eq!(std::fs::metadata(&headers_path).unwrap().len(), before_len);

            let mut branch = headers[..=10].to_vec();
            branch.extend(crate::fixtures::branch_on(&headers[10], 105));
            store
                .commit(
                    10,
                    &headers[..110],
                    &headers[110],
                    &branch[11..],
                    branch.last().unwrap().hash(),
                    work_of_chain(network, &branch),
                )
                .unwrap();
        }

        {
            let superblock_path = dir.join(super::FileId::Superblock.name());
            let sb_file = std::fs::OpenOptions::new()
                .write(true)
                .open(&superblock_path)
                .unwrap();
            sb_file
                .set_len(2 * super::SECTOR_SIZE as u64 + 137)
                .unwrap();
            sb_file.sync_all().unwrap();
        }

        {
            let storage = super::PosixStorage::open(&dir).unwrap();
            let (_, loaded) = super::HeaderStore::open(Box::new(storage), network).unwrap();
            assert_eq!(loaded.headers.len(), 116);
            assert_eq!(
                std::fs::metadata(dir.join(super::FileId::Superblock.name()))
                    .unwrap()
                    .len(),
                4 * super::SECTOR_SIZE as u64
            );
        }

        std::fs::remove_dir_all(&dir).unwrap();
    }
}
