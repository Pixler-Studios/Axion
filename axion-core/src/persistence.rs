//! Local player-data persistence for Axion.
//!
//! Records are hand-encoded with `axion-protocol::Writer`/`Cursor`, protected by
//! a magic header, format version, payload length and CRC-32, and committed with
//! [`crate::config::atomic_write`]. The data root is resolved through
//! [`ServerConfig::resolve_data_path`] so no mutable file can escape it.

use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

use axion_protocol::{Cursor, Writer};

use crate::config::atomic_write;
use crate::player::{GameMode, ItemStack, PlayerInventory, TOTAL_SLOTS};
use crate::state::Connection;
use crate::ServerConfig;

/// Magic prefix of a player-data file.
pub const PLAYER_MAGIC: &[u8; 8] = b"AXIONPLR";
/// Version of the hand-encoded player record layout.
pub const PLAYER_FORMAT_VERSION: u32 = 1;
/// Directory inside the data root that holds player records.
pub const PLAYERS_DIR: &str = "worlds/data";

const HEADER_LEN: usize = 8 + 4 + 4 + 4;
const MAX_PLAYER_FILE_LEN: usize = 4 * 1024 * 1024;
const MAX_COMPONENTS_LEN: usize = 64 * 1024;
const MAX_STATS: usize = 1024;

/// One authoritative player snapshot.
#[derive(Clone, Debug, PartialEq)]
pub struct PlayerRecord {
    /// Last known user name.
    pub username: String,
    /// 16-byte big-endian UUID.
    pub uuid: [u8; 16],
    /// Namespaced dimension key.
    pub dimension: String,
    /// Last validated `(x, y, z, yaw, pitch)`.
    pub position: (f64, f64, f64, f32, f32),
    /// Health in `0.0..=20.0`.
    pub health: f32,
    /// Food level in `0..=20`.
    pub food: i32,
    /// Saturation level.
    pub saturation: f32,
    /// Current gamemode.
    pub gamemode: GameMode,
    /// Inventory snapshot.
    pub inventory: PlayerInventory,
    /// Sorted statistic counters.
    pub stats: Vec<(String, i64)>,
    /// Server tick when this snapshot was taken.
    pub last_seen_tick: i64,
}

impl PlayerRecord {
    /// Encodes a versioned, CRC-protected byte buffer.
    pub fn encode(&self) -> Result<Vec<u8>, String> {
        self.validate()?;
        let mut payload = Writer::with_capacity(256);
        payload.write_string(&self.username);
        payload.write_uuid(&self.uuid);
        payload.write_string(&self.dimension);
        payload.write_f64(self.position.0);
        payload.write_f64(self.position.1);
        payload.write_f64(self.position.2);
        payload.write_f32(self.position.3);
        payload.write_f32(self.position.4);
        payload.write_f32(self.health);
        payload.write_i32(self.food);
        payload.write_f32(self.saturation);
        payload.write_u8(gamemode_byte(self.gamemode));
        payload.write_varuint(self.inventory.slots().len() as u32);
        for stack in self.inventory.slots() {
            payload.write_i32(stack.item_id);
            payload.write_u8(stack.count);
            payload.write_option(stack.components.clone(), |writer, bytes| {
                writer.write_byte_array(&bytes)
            });
        }
        payload.write_varuint(self.stats.len() as u32);
        for (name, value) in &self.stats {
            payload.write_string(name);
            payload.write_i64(*value);
        }
        payload.write_i64(self.last_seen_tick);

        let bytes = payload.as_slice();
        let mut out = Writer::with_capacity(HEADER_LEN + bytes.len());
        out.write_bytes(PLAYER_MAGIC);
        out.write_u32(PLAYER_FORMAT_VERSION);
        out.write_u32(bytes.len() as u32);
        out.write_u32(crc32(bytes));
        out.write_bytes(bytes);
        Ok(out.into_inner())
    }

    /// Decodes and validates a player record, rejecting any trailing bytes.
    pub fn decode(bytes: &[u8]) -> Result<Self, String> {
        if bytes.len() < HEADER_LEN {
            return Err("player file is truncated".to_owned());
        }
        if &bytes[..8] != PLAYER_MAGIC {
            return Err("player file has an invalid magic header".to_owned());
        }
        let mut header = Cursor::new(&bytes[8..HEADER_LEN]);
        let version = header
            .read_u32()
            .map_err(|error| format!("player file header: {error}"))?;
        if version != PLAYER_FORMAT_VERSION {
            return Err(format!(
                "player file version {version} is not supported (expected {PLAYER_FORMAT_VERSION})"
            ));
        }
        let payload_len = header
            .read_u32()
            .map_err(|error| format!("player file header: {error}"))?
            as usize;
        if payload_len > MAX_PLAYER_FILE_LEN {
            return Err(format!(
                "player file payload {payload_len} exceeds {MAX_PLAYER_FILE_LEN} bytes"
            ));
        }
        let expected_crc = header
            .read_u32()
            .map_err(|error| format!("player file header: {error}"))?;
        if bytes.len() != HEADER_LEN + payload_len {
            return Err("player file length does not match its header".to_owned());
        }
        let payload = &bytes[HEADER_LEN..];
        if crc32(payload) != expected_crc {
            return Err("player file CRC-32 mismatch".to_owned());
        }

        let mut cursor = Cursor::new(payload);
        let username = cursor
            .read_string()
            .map_err(|error| format!("player username: {error}"))?;
        let uuid = cursor
            .read_uuid()
            .map_err(|error| format!("player uuid: {error}"))?;
        let dimension = cursor
            .read_string()
            .map_err(|error| format!("player dimension: {error}"))?;
        let position = (
            read_f64(&mut cursor, "x")?,
            read_f64(&mut cursor, "y")?,
            read_f64(&mut cursor, "z")?,
            read_f32(&mut cursor, "yaw")?,
            read_f32(&mut cursor, "pitch")?,
        );
        let health = read_f32(&mut cursor, "health")?;
        let food = cursor
            .read_i32()
            .map_err(|error| format!("player food: {error}"))?;
        let saturation = read_f32(&mut cursor, "saturation")?;
        let gamemode = decode_gamemode(
            cursor
                .read_u8()
                .map_err(|error| format!("player gamemode: {error}"))?,
        )?;

        let slot_count = read_count(&mut cursor, "slot")?;
        if slot_count != TOTAL_SLOTS {
            return Err(format!(
                "player file has {slot_count} slots (expected {TOTAL_SLOTS})"
            ));
        }
        let mut slots = Vec::with_capacity(TOTAL_SLOTS);
        for index in 0..TOTAL_SLOTS {
            let item_id = cursor
                .read_i32()
                .map_err(|error| format!("slot {index} item id: {error}"))?;
            let count = cursor
                .read_u8()
                .map_err(|error| format!("slot {index} count: {error}"))?;
            let components = cursor
                .read_option(|reader| reader.read_byte_array())
                .map_err(|error| format!("slot {index} components: {error}"))?;
            if let Some(bytes) = &components {
                if bytes.len() > MAX_COMPONENTS_LEN {
                    return Err(format!("slot {index} components are too large"));
                }
            }
            slots.push(ItemStack {
                item_id,
                count,
                components,
            });
        }

        let stat_count = read_count(&mut cursor, "stat")?;
        if stat_count > MAX_STATS {
            return Err("player file has too many stats".to_owned());
        }
        let mut stats = Vec::with_capacity(stat_count);
        for index in 0..stat_count {
            let name = cursor
                .read_string()
                .map_err(|error| format!("stat {index} name: {error}"))?;
            let value = cursor
                .read_i64()
                .map_err(|error| format!("stat {index} value: {error}"))?;
            stats.push((name, value));
        }
        let last_seen_tick = cursor
            .read_i64()
            .map_err(|error| format!("player last-seen tick: {error}"))?;
        if !cursor.read_rest().is_empty() {
            return Err("player file has trailing bytes".to_owned());
        }

        let mut inventory = PlayerInventory::default();
        for (index, stack) in slots.into_iter().enumerate() {
            inventory
                .set(index, stack)
                .map_err(|error| format!("slot {index}: {error}"))?;
        }
        let record = Self {
            username,
            uuid,
            dimension,
            position,
            health,
            food,
            saturation,
            gamemode,
            inventory,
            stats,
            last_seen_tick,
        };
        record.validate()?;
        Ok(record)
    }

    /// Rejects impossible values before encoding or after decoding.
    pub fn validate(&self) -> Result<(), String> {
        if self.username.is_empty() || self.username.len() > 64 {
            return Err("player name must be 1..=64 bytes".to_owned());
        }
        if self.username.chars().any(|ch| ch.is_control()) {
            return Err("player name contains control characters".to_owned());
        }
        if self.dimension.is_empty() || self.dimension.len() > 128 {
            return Err("player dimension must be 1..=128 bytes".to_owned());
        }
        if !is_finite_position((self.position.0, self.position.1, self.position.2)) {
            return Err("player position must be finite".to_owned());
        }
        if !(-180.0..=180.0).contains(&self.position.3)
            || !(-90.0..=90.0).contains(&self.position.4)
        {
            return Err("player yaw/pitch is out of range".to_owned());
        }
        if !self.health.is_finite() || !(0.0..=20.0).contains(&self.health) {
            return Err("player health is out of range".to_owned());
        }
        if !(0..=20).contains(&self.food) {
            return Err("player food is out of range".to_owned());
        }
        if !self.saturation.is_finite() || !(0.0..=10.0).contains(&self.saturation) {
            return Err("player saturation is out of range".to_owned());
        }
        if self.last_seen_tick < 0 {
            return Err("player last-seen tick cannot be negative".to_owned());
        }
        if self.stats.len() > MAX_STATS {
            return Err("player has too many stats".to_owned());
        }
        self.inventory.validate()?;
        Ok(())
    }
}

/// CRC-32 (IEEE 802.3) used to detect corrupt player files.
pub fn crc32(bytes: &[u8]) -> u32 {
    let mut crc = u32::MAX;
    for byte in bytes {
        crc ^= u32::from(*byte);
        for _ in 0..8 {
            crc = if crc & 1 != 0 {
                0xEDB8_8320 ^ (crc >> 1)
            } else {
                crc >> 1
            };
        }
    }
    !crc
}

/// Lowercase hex file stem for a UUID.
pub fn uuid_file_name(uuid: &[u8; 16]) -> String {
    let mut name = String::with_capacity(32);
    for byte in uuid {
        name.push_str(&format!("{byte:02x}"));
    }
    name
}

/// Path of the player record inside the data root.
pub fn player_path(root: &Path, uuid: &[u8; 16]) -> PathBuf {
    root.join(PLAYERS_DIR)
        .join(format!("{}.bin", uuid_file_name(uuid)))
}

/// Atomically writes a player record with mode `0600` on Unix.
pub fn save_player(root: &Path, record: &PlayerRecord) -> Result<(), String> {
    let bytes = record.encode()?;
    atomic_write(&player_path(root, &record.uuid), &bytes)
        .map_err(|error| format!("could not save player {}: {error}", record.username))
}

/// Loads a player record, returning `None` when no file exists.
///
/// A corrupt or version-mismatched file is returned as an error so callers can
/// quarantine it without affecting other players.
pub fn load_player(root: &Path, uuid: &[u8; 16]) -> Result<Option<PlayerRecord>, String> {
    let path = player_path(root, uuid);
    let metadata = match fs::metadata(&path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(format!("could not inspect {}: {error}", path.display())),
    };
    if metadata.len() as usize > MAX_PLAYER_FILE_LEN {
        return Err(format!("player file {} is too large", path.display()));
    }
    let bytes =
        fs::read(&path).map_err(|error| format!("could not read {}: {error}", path.display()))?;
    PlayerRecord::decode(&bytes).map(Some)
}

/// Creates the mutable data tree under the configured data root.
///
/// Every directory is checked for symlinks before creation and created with
/// mode `0700` on Unix. The vendored `data/26.3/` tree is never touched.
pub fn prepare_data_paths(config: &ServerConfig) -> Result<(), String> {
    if config.data_root.is_absolute()
        || config
            .data_root
            .components()
            .any(|part| matches!(part, Component::ParentDir))
    {
        return Err("data-root must be relative and must not contain `..`".to_owned());
    }
    if is_symlink(&config.data_root) {
        return Err(format!(
            "data root {} is a symlink",
            config.data_root.display()
        ));
    }
    for name in [
        "worlds",
        "worlds/world",
        "worlds/nether",
        "worlds/end",
        "worlds/data",
        PLAYERS_DIR,
        "plugins",
        "logs",
        "backups",
    ] {
        let relative = Path::new(name);
        config.resolve_data_path(relative)?;
        reject_symlinks(&config.data_root, relative)?;
        ensure_directory(&config.data_root.join(relative))?;
    }
    Ok(())
}

/// In-memory cache of player snapshots keyed by UUID.
#[derive(Debug, Default)]
pub struct PlayerStore {
    root: PathBuf,
    records: Mutex<HashMap<[u8; 16], PlayerRecord>>,
}

impl PlayerStore {
    /// Creates a store rooted at `root`.
    pub fn new(root: PathBuf) -> Self {
        Self {
            root,
            records: Mutex::new(HashMap::new()),
        }
    }

    /// Saves a snapshot to disk and caches it.
    pub fn save(&self, record: PlayerRecord) -> Result<(), String> {
        save_player(&self.root, &record)?;
        self.records
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .insert(record.uuid, record);
        Ok(())
    }

    /// Loads and caches a snapshot by UUID.
    pub fn load(&self, uuid: &[u8; 16]) -> Result<Option<PlayerRecord>, String> {
        if let Some(record) = load_player(&self.root, uuid)? {
            self.records
                .lock()
                .unwrap_or_else(|error| error.into_inner())
                .insert(*uuid, record.clone());
            return Ok(Some(record));
        }
        Ok(self
            .records
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .get(uuid)
            .cloned())
    }

    /// Writes all cached snapshots, returning the number saved.
    pub fn flush(&self) -> Result<usize, String> {
        let records = self
            .records
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        let mut errors = Vec::new();
        let mut saved = 0;
        for record in records.values() {
            match save_player(&self.root, record) {
                Ok(()) => saved += 1,
                Err(error) => errors.push(error),
            }
        }
        if errors.is_empty() {
            Ok(saved)
        } else {
            Err(errors.join("; "))
        }
    }
}

/// Directory inside the data root that holds immutable backup snapshots.
pub const BACKUPS_DIR: &str = "backups";
/// Magic first line of a versioned backup manifest.
pub const BACKUP_MAGIC: &str = "AXIONBACKUP1";

const MAX_BACKUP_FILES: usize = 1024;
const MAX_BACKUP_BYTES: u64 = 256 * 1024 * 1024;
static BACKUP_COUNTER: AtomicU64 = AtomicU64::new(0);

/// One file recorded in a backup manifest.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BackupEntry {
    /// Path relative to the data root.
    pub path: String,
    /// File length in bytes at snapshot time.
    pub len: u64,
    /// CRC-32 of the snapshot contents as eight lowercase hex digits.
    pub checksum: String,
}

/// Versioned manifest describing one immutable backup.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BackupManifest {
    /// Filesystem-safe backup identifier.
    pub id: String,
    /// Unix time in milliseconds when the backup was created.
    pub created_ms: i64,
    /// Snapshotted files, sorted by relative path.
    pub entries: Vec<BackupEntry>,
}

impl BackupManifest {
    /// Serializes the manifest as a bounded line-oriented file.
    pub fn encode(&self) -> String {
        let mut out = format!(
            "{BACKUP_MAGIC}\nid {}\ncreated-ms {}\ncount {}\n",
            self.id,
            self.created_ms,
            self.entries.len()
        );
        let mut entries = self.entries.clone();
        entries.sort_by(|left, right| left.path.cmp(&right.path));
        for entry in entries {
            out.push_str(&format!(
                "{} {} {}\n",
                entry.path, entry.len, entry.checksum
            ));
        }
        out
    }

    /// Parses and validates a manifest, rejecting duplicate or unsafe paths.
    pub fn parse(text: &str) -> Result<Self, String> {
        let mut lines = text.lines();
        if lines.next() != Some(BACKUP_MAGIC) {
            return Err("backup manifest has an invalid header".to_owned());
        }
        let id = parse_manifest_field(lines.next(), "id")?;
        validate_backup_id(id)?;
        let created_ms = parse_manifest_field(lines.next(), "created-ms")?
            .parse::<i64>()
            .map_err(|_| "backup manifest has an invalid timestamp".to_owned())?;
        let count = parse_manifest_field(lines.next(), "count")?
            .parse::<usize>()
            .map_err(|_| "backup manifest has an invalid file count".to_owned())?;
        if count > MAX_BACKUP_FILES {
            return Err("backup manifest lists too many files".to_owned());
        }
        let mut entries = Vec::with_capacity(count);
        let mut seen: BTreeMap<String, ()> = BTreeMap::new();
        for line in lines {
            if line.trim().is_empty() {
                continue;
            }
            let parts: Vec<&str> = line.split_whitespace().collect();
            if parts.len() != 3 {
                return Err("backup manifest has a malformed entry".to_owned());
            }
            validate_backup_path(parts[0])?;
            if seen.insert(parts[0].to_owned(), ()).is_some() {
                return Err(format!("backup manifest repeats `{}`", parts[0]));
            }
            let len = parts[1]
                .parse::<u64>()
                .map_err(|_| "backup manifest has an invalid entry length".to_owned())?;
            if parts[2].len() != 8
                || !parts[2]
                    .chars()
                    .all(|ch| ch.is_ascii_hexdigit() && !ch.is_ascii_uppercase())
            {
                return Err("backup manifest has an invalid checksum".to_owned());
            }
            entries.push(BackupEntry {
                path: parts[0].to_owned(),
                len,
                checksum: parts[2].to_owned(),
            });
        }
        if entries.len() != count {
            return Err("backup manifest file count does not match its entries".to_owned());
        }
        Ok(Self {
            id: id.to_owned(),
            created_ms,
            entries,
        })
    }

    /// Verifies every snapshotted file against its recorded length and CRC-32.
    pub fn verify(&self, backup_dir: &Path) -> Result<(), String> {
        for entry in &self.entries {
            let path = backup_dir.join("files").join(&entry.path);
            let bytes = fs::read(&path).map_err(|error| {
                format!("could not read backup file {}: {error}", path.display())
            })?;
            if bytes.len() as u64 != entry.len {
                return Err(format!("backup file `{}` changed length", entry.path));
            }
            if format!("{:08x}", crc32(&bytes)) != entry.checksum {
                return Err(format!("backup file `{}` failed its checksum", entry.path));
            }
        }
        Ok(())
    }
}

/// Summary of one discovered backup.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BackupInfo {
    /// Filesystem-safe backup identifier used by `restore`.
    pub id: String,
    /// Unix time in milliseconds when the backup was created.
    pub created_ms: i64,
    /// Number of snapshotted files.
    pub files: usize,
}

/// Creates, verifies, lists, prunes and restores immutable data-root snapshots.
#[derive(Clone, Debug)]
pub struct BackupStore {
    root: PathBuf,
}

impl BackupStore {
    /// Creates a store rooted at the server data directory.
    pub fn new(root: PathBuf) -> Self {
        Self { root }
    }

    /// Directory containing all backup snapshots.
    pub fn dir(&self) -> PathBuf {
        self.root.join(BACKUPS_DIR)
    }

    /// Directory containing one backup, after validating its identifier.
    pub fn backup_dir(&self, id: &str) -> Result<PathBuf, String> {
        validate_backup_id(id)?;
        Ok(self.dir().join(id))
    }

    /// Creates a hard-linked snapshot, retaining at most `keep` backups.
    ///
    /// Mutable server files are replaced with `atomic_write`, so hard links
    /// remain immutable even after later saves. Copying is used as a fallback
    /// when the filesystem does not support hard links.
    pub fn create(&self, keep: usize) -> Result<BackupInfo, String> {
        let dir = self.dir();
        fs::create_dir_all(&dir).map_err(|error| format!("could not create backups: {error}"))?;
        let files = collect_backup_files(&self.root)?;
        let now_ms = now_millis();
        let sequence = BACKUP_COUNTER.fetch_add(1, Ordering::SeqCst);
        let id = format!("{now_ms:013}-{}-{:08x}", std::process::id(), sequence);
        let backup_dir = dir.join(&id);
        let files_dir = backup_dir.join("files");
        fs::create_dir_all(&files_dir)
            .map_err(|error| format!("could not create backup directory: {error}"))?;
        let mut entries = Vec::with_capacity(files.len());
        for (relative, bytes) in files {
            let target = files_dir.join(&relative);
            if let Some(parent) = target.parent() {
                fs::create_dir_all(parent)
                    .map_err(|error| format!("could not create backup parent: {error}"))?;
            }
            let source = self.root.join(&relative);
            if fs::hard_link(&source, &target).is_err() {
                fs::write(&target, &bytes)
                    .map_err(|error| format!("could not copy backup file {relative}: {error}"))?;
            }
            entries.push(BackupEntry {
                path: relative,
                len: bytes.len() as u64,
                checksum: format!("{:08x}", crc32(&bytes)),
            });
        }
        let manifest = BackupManifest {
            id: id.clone(),
            created_ms: now_ms,
            entries,
        };
        atomic_write(
            &backup_dir.join("manifest.txt"),
            manifest.encode().as_bytes(),
        )
        .map_err(|error| format!("could not write backup manifest: {error}"))?;
        self.prune(keep)?;
        Ok(BackupInfo {
            id,
            created_ms: now_ms,
            files: manifest.entries.len(),
        })
    }

    /// Lists valid backups oldest first.
    pub fn list(&self) -> Result<Vec<BackupInfo>, String> {
        let dir = self.dir();
        let entries = match fs::read_dir(&dir) {
            Ok(entries) => entries,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(error) => return Err(format!("could not list backups: {error}")),
        };
        let mut backups = Vec::new();
        for entry in entries {
            let entry = entry.map_err(|error| format!("could not read backup entry: {error}"))?;
            if !entry.file_type().map(|kind| kind.is_dir()).unwrap_or(false) {
                continue;
            }
            let name = entry.file_name().to_string_lossy().into_owned();
            if validate_backup_id(&name).is_err() {
                continue;
            }
            if let Ok(manifest) = self.manifest(&name) {
                backups.push(BackupInfo {
                    id: manifest.id,
                    created_ms: manifest.created_ms,
                    files: manifest.entries.len(),
                });
            }
        }
        backups.sort_by(|left, right| left.id.cmp(&right.id));
        Ok(backups)
    }

    /// Reads and validates one backup manifest.
    pub fn manifest(&self, id: &str) -> Result<BackupManifest, String> {
        let path = self.backup_dir(id)?.join("manifest.txt");
        let text = fs::read_to_string(&path)
            .map_err(|error| format!("could not read {}: {error}", path.display()))?;
        let manifest = BackupManifest::parse(&text)?;
        if manifest.id != id {
            return Err("backup manifest id does not match its directory".to_owned());
        }
        Ok(manifest)
    }

    /// Returns the newest backup whose manifest and files both verify.
    pub fn newest_valid(&self) -> Option<BackupInfo> {
        let mut backups = self.list().ok()?;
        for backup in backups.drain(..).rev() {
            if let Ok(manifest) = self.manifest(&backup.id) {
                if manifest.verify(&self.dir().join(&backup.id)).is_ok() {
                    return Some(backup);
                }
            }
        }
        None
    }

    /// Restores every file from `id` into the data root atomically.
    ///
    /// The caller must ensure the server is stopped. A manifest whose files
    /// fail verification is rejected before any current file is touched.
    pub fn restore(&self, id: &str) -> Result<usize, String> {
        let dir = self.backup_dir(id)?;
        let manifest = self.manifest(id)?;
        manifest.verify(&dir)?;
        let files_dir = dir.join("files");
        let mut restored = 0;
        for entry in &manifest.entries {
            let bytes = fs::read(files_dir.join(&entry.path))
                .map_err(|error| format!("could not read backup `{}`: {error}", entry.path))?;
            atomic_write(&self.root.join(&entry.path), &bytes)
                .map_err(|error| format!("could not restore `{}`: {error}", entry.path))?;
            restored += 1;
        }
        Ok(restored)
    }

    /// Removes the oldest backups past `keep`.
    pub fn prune(&self, keep: usize) -> Result<usize, String> {
        let dir = self.dir();
        let entries = match fs::read_dir(&dir) {
            Ok(entries) => entries,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(0),
            Err(error) => return Err(format!("could not list backups: {error}")),
        };
        let mut names = Vec::new();
        for entry in entries {
            let entry = entry.map_err(|error| format!("could not read backup entry: {error}"))?;
            let name = entry.file_name().to_string_lossy().into_owned();
            if validate_backup_id(&name).is_ok() {
                names.push(name);
            }
        }
        names.sort();
        let excess = names.len().saturating_sub(keep.max(1));
        for name in names.iter().take(excess) {
            fs::remove_dir_all(dir.join(name))
                .map_err(|error| format!("could not prune backup {name}: {error}"))?;
        }
        Ok(excess)
    }
}

/// Quarantines corrupt data files and restores them from the newest valid backup.
///
/// Returns human-readable warnings. Files with no usable backup are left
/// quarantined so the server can boot on defaults or empty player data.
pub fn recover_corrupt_files(root: &Path, keep: usize) -> Vec<String> {
    let mut warnings = Vec::new();
    let mut corrupt = Vec::new();
    let mut candidates = Vec::new();
    for name in ["server.toml", "permissions.json", "ops.json"] {
        candidates.push(root.join(name));
    }
    if let Ok(entries) = fs::read_dir(root.join(PLAYERS_DIR)) {
        for entry in entries.flatten() {
            let path = entry.path();
            if path.extension().is_some_and(|ext| ext == "bin") && path.is_file() {
                candidates.push(path);
            }
        }
    }
    candidates.sort();
    for path in candidates {
        let bytes = match fs::read(&path) {
            Ok(bytes) => bytes,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
            Err(error) => {
                warnings.push(format!("could not inspect {}: {error}", path.display()));
                continue;
            }
        };
        let relative = path
            .strip_prefix(root)
            .unwrap_or(&path)
            .to_string_lossy()
            .into_owned();
        if validate_snapshot(&relative, &bytes).is_ok() {
            continue;
        }
        let mut name = path
            .file_name()
            .map(ToOwned::to_owned)
            .unwrap_or_else(|| "corrupt".into());
        name.push(format!(".corrupt-{}", now_millis()));
        let quarantine = path.with_file_name(name);
        match fs::rename(&path, &quarantine) {
            Ok(()) => {
                warnings.push(format!(
                    "quarantined corrupt {} as {}",
                    path.display(),
                    quarantine.display()
                ));
                corrupt.push(relative);
            }
            Err(error) => {
                warnings.push(format!("could not quarantine {}: {error}", path.display()))
            }
        }
    }
    if corrupt.is_empty() {
        return warnings;
    }
    let store = BackupStore::new(root.to_path_buf());
    let Some(backup) = store.newest_valid() else {
        warnings.push("no valid backup is available; starting with defaults".to_owned());
        return warnings;
    };
    let Ok(manifest) = store.manifest(&backup.id) else {
        warnings.push("newest backup manifest became unreadable".to_owned());
        return warnings;
    };
    let files_dir = store.dir().join(&backup.id).join("files");
    for relative in corrupt {
        let Some(entry) = manifest.entries.iter().find(|entry| entry.path == relative) else {
            continue;
        };
        match fs::read(files_dir.join(&entry.path)) {
            Ok(bytes) => match atomic_write(&root.join(&relative), &bytes) {
                Ok(()) => {
                    warnings.push(format!("restored `{}` from backup {}", relative, backup.id))
                }
                Err(error) => warnings.push(format!("could not restore `{relative}`: {error}")),
            },
            Err(error) => warnings.push(format!("could not read backup `{relative}`: {error}")),
        }
    }
    let _ = store.prune(keep);
    warnings
}

fn now_millis() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_millis() as i64)
        .unwrap_or(0)
}

fn parse_manifest_field<'a>(line: Option<&'a str>, key: &str) -> Result<&'a str, String> {
    let line = line.ok_or_else(|| format!("backup manifest is missing `{key}`"))?;
    line.strip_prefix(&format!("{key} "))
        .ok_or_else(|| format!("backup manifest has an invalid `{key}` field"))
}

fn validate_backup_id(id: &str) -> Result<(), String> {
    if id.is_empty()
        || id.len() > 64
        || id.starts_with('.')
        || !id
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '-' | '_'))
    {
        return Err(format!("invalid backup id `{id}`"));
    }
    Ok(())
}

fn validate_backup_path(path: &str) -> Result<(), String> {
    let allowed = path == "server.toml"
        || path == "permissions.json"
        || path == "ops.json"
        || path.starts_with("players/")
        || path.starts_with("worlds/");
    let components = Path::new(path)
        .components()
        .all(|part| matches!(part, Component::Normal(_)));
    if !allowed || !components || path.is_empty() || path.len() > 512 || path.contains('\\') {
        return Err(format!("unsafe backup path `{path}`"));
    }
    Ok(())
}

fn safe_file_name(name: &str) -> bool {
    !name.is_empty()
        && name != "."
        && name != ".."
        && name
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '.' | '_' | '-'))
}

fn collect_backup_files(root: &Path) -> Result<BTreeMap<String, Vec<u8>>, String> {
    let mut files = BTreeMap::new();
    let mut total = 0u64;
    for name in ["server.toml", "permissions.json", "ops.json"] {
        let path = root.join(name);
        if path.is_file() {
            add_backup_file(Path::new(name), &path, &mut files, &mut total)?;
        }
    }
    if root.join("worlds").is_dir() {
        walk_backup_dir(root, Path::new("worlds"), &mut files, &mut total, 0)?;
    }
    for directory in [PLAYERS_DIR] {
        let base = root.join(directory);
        if base.is_dir() {
            walk_backup_dir(root, Path::new(directory), &mut files, &mut total, 0)?;
        }
    }
    Ok(files)
}

fn walk_backup_dir(
    root: &Path,
    relative: &Path,
    files: &mut BTreeMap<String, Vec<u8>>,
    total: &mut u64,
    depth: usize,
) -> Result<(), String> {
    if depth > 4 {
        return Err(format!(
            "backup directory {} is too deep",
            relative.display()
        ));
    }
    reject_symlinks(root, relative)?;
    let mut entries = fs::read_dir(root.join(relative))
        .map_err(|error| format!("could not list {}: {error}", relative.display()))?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|error| format!("could not read backup entry: {error}"))?;
    entries.sort_by_key(|entry| entry.file_name());
    for entry in entries {
        let name = entry.file_name().to_string_lossy().into_owned();
        if !safe_file_name(&name) {
            continue;
        }
        let child_relative = relative.join(&name);
        let path = entry.path();
        let metadata = fs::symlink_metadata(&path)
            .map_err(|error| format!("could not inspect {}: {error}", path.display()))?;
        if metadata.file_type().is_symlink() {
            continue;
        }
        if metadata.is_dir() {
            walk_backup_dir(root, &child_relative, files, total, depth + 1)?;
        } else if metadata.is_file() {
            add_backup_file(&child_relative, &path, files, total)?;
        }
    }
    Ok(())
}

fn add_backup_file(
    relative: &Path,
    path: &Path,
    files: &mut BTreeMap<String, Vec<u8>>,
    total: &mut u64,
) -> Result<(), String> {
    let key = relative.to_string_lossy().replace('\\', "/");
    validate_backup_path(&key)?;
    if is_symlink(path) {
        return Err(format!("backup file {} is a symlink", path.display()));
    }
    if files.len() >= MAX_BACKUP_FILES {
        return Err("backup contains too many files".to_owned());
    }
    let bytes =
        fs::read(path).map_err(|error| format!("could not read {}: {error}", path.display()))?;
    *total = total
        .checked_add(bytes.len() as u64)
        .filter(|value| *value <= MAX_BACKUP_BYTES)
        .ok_or_else(|| "backup exceeds the byte budget".to_owned())?;
    files.insert(key, bytes);
    Ok(())
}

fn validate_snapshot(relative: &str, bytes: &[u8]) -> Result<(), String> {
    match relative {
        "server.toml" => {
            let text = std::str::from_utf8(bytes)
                .map_err(|error| format!("server.toml is not UTF-8: {error}"))?;
            ServerConfig::parse_strict(text).map_err(|errors| errors.join("; "))?;
            Ok(())
        }
        "permissions.json" | "ops.json" => {
            let text = std::str::from_utf8(bytes)
                .map_err(|error| format!("{relative} is not UTF-8: {error}"))?;
            let value = crate::permissions::JsonValue::parse(text)?;
            let object = value
                .as_object()
                .ok_or_else(|| format!("{relative} root is not an object"))?;
            let version = object
                .get("version")
                .and_then(crate::permissions::JsonValue::as_u64)
                .ok_or_else(|| format!("{relative} has no version"))?;
            if version != 1 {
                return Err(format!("{relative} has unsupported version {version}"));
            }
            Ok(())
        }
        _ if (relative.starts_with("players/") || relative.starts_with("worlds/data/"))
            && relative.ends_with(".bin") =>
        {
            PlayerRecord::decode(bytes)?;
            Ok(())
        }
        _ => Ok(()),
    }
}

/// Builds a snapshot from the currently wired connection state.
///
/// Health, gamemode and inventory are baseline values until `Connection` owns
/// the full gameplay state from §7.
pub fn record_from_connection(connection: &Connection, tick: u64) -> Option<PlayerRecord> {
    let profile = connection.profile()?;
    let (x, y, z, yaw, pitch) = connection.position();
    Some(PlayerRecord {
        username: profile.username,
        uuid: profile.uuid,
        dimension: "minecraft:overworld".to_owned(),
        position: (x, y, z, yaw, pitch),
        health: 20.0,
        food: 20,
        saturation: 5.0,
        gamemode: GameMode::Survival,
        inventory: PlayerInventory::default(),
        stats: Vec::new(),
        last_seen_tick: tick as i64,
    })
}

fn read_count(cursor: &mut Cursor<'_>, name: &str) -> Result<usize, String> {
    let count = cursor
        .read_varint()
        .map_err(|error| format!("player {name} count: {error}"))?;
    if count < 0 {
        return Err(format!("player {name} count cannot be negative"));
    }
    Ok(count as usize)
}

fn read_f64(cursor: &mut Cursor<'_>, name: &str) -> Result<f64, String> {
    let value = cursor
        .read_f64()
        .map_err(|error| format!("player {name}: {error}"))?;
    if !value.is_finite() {
        return Err(format!("player {name} is not finite"));
    }
    Ok(value)
}

fn read_f32(cursor: &mut Cursor<'_>, name: &str) -> Result<f32, String> {
    let value = cursor
        .read_f32()
        .map_err(|error| format!("player {name}: {error}"))?;
    if !value.is_finite() {
        return Err(format!("player {name} is not finite"));
    }
    Ok(value)
}

fn is_finite_position(position: (f64, f64, f64)) -> bool {
    crate::player::is_finite_position(position)
}

fn gamemode_byte(mode: GameMode) -> u8 {
    match mode {
        GameMode::Survival => 0,
        GameMode::Creative => 1,
        GameMode::Adventure => 2,
        GameMode::Spectator => 3,
    }
}

fn decode_gamemode(byte: u8) -> Result<GameMode, String> {
    match byte {
        0 => Ok(GameMode::Survival),
        1 => Ok(GameMode::Creative),
        2 => Ok(GameMode::Adventure),
        3 => Ok(GameMode::Spectator),
        other => Err(format!("unknown gamemode byte {other}")),
    }
}

fn is_symlink(path: &Path) -> bool {
    fs::symlink_metadata(path)
        .map(|metadata| metadata.file_type().is_symlink())
        .unwrap_or(false)
}

fn reject_symlinks(root: &Path, relative: &Path) -> Result<(), String> {
    let mut prefix = PathBuf::new();
    for part in relative.components() {
        match part {
            Component::Normal(name) => {
                prefix.push(name);
                let path = root.join(&prefix);
                if is_symlink(&path) {
                    return Err(format!("data path {} is a symlink", path.display()));
                }
            }
            Component::CurDir => {}
            other => {
                return Err(format!(
                    "unsupported path component in {}",
                    relative.display().to_string() + "/" + &other.as_os_str().to_string_lossy()
                ))
            }
        }
    }
    Ok(())
}

#[cfg(unix)]
fn apply_directory_mode(path: &Path) -> Result<(), String> {
    use std::os::unix::fs::PermissionsExt;

    fs::set_permissions(path, fs::Permissions::from_mode(0o700))
        .map_err(|error| format!("could not set mode on {}: {error}", path.display()))
}

#[cfg(not(unix))]
fn apply_directory_mode(_path: &Path) -> Result<(), String> {
    Ok(())
}

fn ensure_directory(path: &Path) -> Result<(), String> {
    match fs::symlink_metadata(path) {
        Ok(metadata) if metadata.file_type().is_symlink() => {
            return Err(format!("data path {} is a symlink", path.display()));
        }
        Ok(metadata) if !metadata.is_dir() => {
            return Err(format!("data path {} is not a directory", path.display()));
        }
        Ok(_) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            fs::create_dir_all(path)
                .map_err(|error| format!("could not create {}: {error}", path.display()))?;
        }
        Err(error) => {
            return Err(format!("could not inspect {}: {error}", path.display()));
        }
    }
    apply_directory_mode(path)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::player::ItemStack;

    fn fixture(tick: i64) -> PlayerRecord {
        let mut record = PlayerRecord {
            username: "Notch".to_owned(),
            uuid: [
                0xf8, 0x4c, 0x6a, 0x79, 0x57, 0x95, 0x46, 0x18, 0xb8, 0xa5, 0xc6, 0xf8, 0x38, 0xb1,
                0xf0, 0xd8,
            ],
            dimension: "minecraft:overworld".to_owned(),
            position: (0.5, 64.0, -12.25, -170.0, -30.0),
            health: 17.5,
            food: 14,
            saturation: 3.5,
            gamemode: GameMode::Creative,
            inventory: PlayerInventory::default(),
            stats: vec![
                ("minecraft:walked".to_owned(), 1234),
                ("minecraft:jumps".to_owned(), 7),
            ],
            last_seen_tick: tick,
        };
        record.inventory.set(0, ItemStack::new(1, 12)).unwrap();
        let mut components = record.inventory.get(0).unwrap().clone();
        components.components = Some(vec![1, 2, 3, 4]);
        record.inventory.set(0, components).unwrap();
        record
    }

    #[test]
    fn crc32_matches_known_vector() {
        assert_eq!(crc32(b"123456789"), 0xCBF4_3926);
    }

    #[test]
    fn player_record_roundtrips_all_fields() {
        let record = fixture(4321);
        let bytes = record.encode().unwrap();
        let decoded = PlayerRecord::decode(&bytes).unwrap();
        assert_eq!(decoded, record);
        assert_eq!(
            uuid_file_name(&record.uuid),
            "f84c6a7957954618b8a5c6f838b1f0d8"
        );
    }

    #[test]
    fn corrupted_player_files_are_rejected() {
        let bytes = fixture(1).encode().unwrap();
        let mut truncated = bytes.clone();
        truncated.pop();
        assert!(PlayerRecord::decode(&truncated).is_err());

        let mut bad_magic = bytes.clone();
        bad_magic[0] ^= 0xff;
        assert!(PlayerRecord::decode(&bad_magic).is_err());

        let mut bad_version = bytes.clone();
        bad_version[8] ^= 0xff;
        assert!(PlayerRecord::decode(&bad_version).is_err());

        let mut bad_crc = bytes.clone();
        let crc_index = 8 + 4 + 4;
        bad_crc[crc_index] ^= 0x01;
        assert!(PlayerRecord::decode(&bad_crc).is_err());

        let mut trailing = bytes;
        trailing.push(0);
        assert!(PlayerRecord::decode(&trailing).is_err());
    }

    #[test]
    fn invalid_player_records_are_rejected() {
        let mut record = fixture(1);
        record.position.1 = f64::NAN;
        assert!(record.encode().is_err());
        record = fixture(1);
        record.health = -1.0;
        assert!(record.encode().is_err());
        record = fixture(1);
        record.username.clear();
        assert!(record.encode().is_err());
    }

    #[test]
    fn save_and_load_uses_one_file_per_uuid() {
        let root = std::env::temp_dir().join(format!(
            "axion-player-store-{}-{}",
            std::process::id(),
            crc32(b"save-and-load")
        ));
        fs::create_dir_all(root.join(PLAYERS_DIR)).unwrap();

        let record = fixture(99);
        save_player(&root, &record).unwrap();
        assert_eq!(
            load_player(&root, &record.uuid).unwrap(),
            Some(record.clone())
        );

        let missing = [0u8; 16];
        assert_eq!(load_player(&root, &missing).unwrap(), None);

        let store = PlayerStore::new(root.clone());
        store.save(record).unwrap();
        assert_eq!(store.flush().unwrap(), 1);

        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn prepare_data_paths_creates_a_private_tree() {
        let mut config = ServerConfig::default();
        config.data_root = PathBuf::from(format!(
            "axion-data-tree-{}-{}",
            std::process::id(),
            crc32(b"private-tree")
        ));
        let root = config.data_root.clone();
        let _ = fs::remove_dir_all(&root);
        prepare_data_paths(&config).unwrap();

        for name in [
            "worlds",
            "worlds/world",
            "worlds/nether",
            "worlds/end",
            PLAYERS_DIR,
            "plugins",
            "logs",
            "backups",
        ] {
            let path = root.join(name);
            assert!(path.is_dir());
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
                assert_eq!(mode, 0o700);
            }
        }
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn prepare_data_paths_rejects_absolute_and_symlink_roots() {
        let mut config = ServerConfig::default();
        config.data_root = PathBuf::from("/etc");
        assert!(prepare_data_paths(&config).is_err());

        config.data_root = PathBuf::from(format!(
            "axion-data-symlink-{}-{}",
            std::process::id(),
            crc32(b"symlink-root")
        ));
        let root = config.data_root.clone();
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();

        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            std::fs::create_dir_all(root.join("worlds")).unwrap();
            let link = root.join(PLAYERS_DIR);
            symlink(std::env::temp_dir(), &link).unwrap();
            assert!(prepare_data_paths(&config).is_err());
        }

        std::fs::remove_dir_all(&root).unwrap();
    }

    fn temp_root(tag: &str) -> PathBuf {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        std::env::temp_dir().join(format!("axion-backup-{tag}-{}-{nonce}", std::process::id()))
    }

    fn seeded_root(tag: &str) -> (PathBuf, PlayerRecord) {
        let root = temp_root(tag);
        for directory in [
            "worlds/world",
            "worlds/nether",
            "worlds/end",
            PLAYERS_DIR,
            "plugins",
            "logs",
            "backups",
        ] {
            fs::create_dir_all(root.join(directory)).unwrap();
        }
        fs::write(
            root.join("server.toml"),
            "config-version = 1\nport = 25565\n",
        )
        .unwrap();
        fs::write(
            root.join("permissions.json"),
            "{\"version\":1,\"default\":[]}\n",
        )
        .unwrap();
        let record = fixture(42);
        save_player(&root, &record).unwrap();
        (root, record)
    }

    #[test]
    fn backup_snapshot_survives_atomic_replacement_and_restores() {
        let (root, record) = seeded_root("restore");
        let store = BackupStore::new(root.clone());
        let info = store.create(2).unwrap();
        let manifest = store.manifest(&info.id).unwrap();
        assert!(info.files >= 3);
        manifest.verify(&store.dir().join(&info.id)).unwrap();

        let path = player_path(&root, &record.uuid);
        let original = fs::read(&path).unwrap();
        atomic_write(&path, b"replaced in place").unwrap();
        manifest.verify(&store.dir().join(&info.id)).unwrap();
        assert_eq!(store.restore(&info.id).unwrap(), manifest.entries.len());
        assert_eq!(fs::read(&path).unwrap(), original);
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn restore_rejects_checksum_mismatch_and_prunes_old_backups() {
        let (root, _record) = seeded_root("checksum");
        let store = BackupStore::new(root.clone());
        let first = store.create(2).unwrap();
        let second = store.create(2).unwrap();
        let third = store.create(2).unwrap();
        let backups = store.list().unwrap();
        assert_eq!(backups.len(), 2);
        assert!(backups.iter().all(|backup| backup.id != first.id));
        assert_eq!(backups.last().unwrap().id, third.id);

        let snapshot = store
            .dir()
            .join(&second.id)
            .join("files")
            .join("server.toml");
        if snapshot.exists() {
            let mut bytes = fs::read(&snapshot).unwrap();
            bytes.push(b' ');
            atomic_write(&snapshot, &bytes).unwrap();
            assert!(store.restore(&second.id).is_err());
        }
        assert!(store.restore(&third.id).is_ok());
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn corrupt_player_file_is_quarantined_and_restored() {
        let (root, record) = seeded_root("recovery");
        let store = BackupStore::new(root.clone());
        store.create(3).unwrap();
        let path = player_path(&root, &record.uuid);
        atomic_write(&path, b"not a player record").unwrap();

        let warnings = recover_corrupt_files(&root, 3);
        assert!(warnings
            .iter()
            .any(|warning| warning.contains("quarantined")));
        assert!(warnings.iter().any(|warning| warning.contains("restored")));
        assert_eq!(
            load_player(&root, &record.uuid).unwrap().unwrap().uuid,
            record.uuid
        );
        let quarantined = fs::read_dir(path.parent().unwrap())
            .unwrap()
            .filter_map(Result::ok)
            .any(|entry| entry.file_name().to_string_lossy().contains(".corrupt-"));
        assert!(quarantined);
        fs::remove_dir_all(&root).unwrap();
    }
}
