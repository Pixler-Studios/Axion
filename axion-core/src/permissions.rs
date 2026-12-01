//! Host-enforced permissions, operator storage and privileged-action audit.
//!
//! This module is dependency-free. It implements the small JSON subset needed
//! by `permissions.json`, `ops.json` and `logs/audit.jsonl` directly so the
//! server does not need a serialization crate. The permission graph is
//! evaluated on the host before a command handler runs; clients and plugins
//! cannot grant themselves nodes through command arguments.

use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

#[cfg(unix)]
use std::os::unix::fs::OpenOptionsExt;

use crate::auth::{parse_player_uuid, redact_secrets, sanitize_disconnect_reason};
use crate::console::CommandSource;

const MAX_FILE_BYTES: u64 = 1024 * 1024;
const MAX_JSON_DEPTH: usize = 64;
const MAX_TEXT_CHARS: usize = 512;
const AUDIT_MAX_BYTES: u64 = 1024 * 1024;
const AUDIT_KEEP: usize = 5;

/// Outcome of a permission check.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PermissionDecision {
    /// The console is the root source and is always allowed.
    AllowedAsConsole,
    /// A node was granted by a group, operator preset or explicit rule.
    Allowed,
    /// A matching explicit deny overrode every allowance.
    ExplicitDeny,
    /// No rule granted the node.
    MissingNode,
    /// The source had no verified identity, so only default rules apply.
    Anonymous,
}

impl PermissionDecision {
    /// Whether this decision permits execution.
    pub const fn is_allowed(self) -> bool {
        matches!(self, Self::AllowedAsConsole | Self::Allowed)
    }

    /// Stable lowercase label used in audit records.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::AllowedAsConsole => "allow-console-root",
            Self::Allowed => "allow",
            Self::ExplicitDeny => "deny-explicit",
            Self::MissingNode => "deny-missing-node",
            Self::Anonymous => "deny-anonymous",
        }
    }

    /// Human-readable denial message.
    pub const fn message(self) -> &'static str {
        match self {
            Self::AllowedAsConsole | Self::Allowed => "allowed",
            Self::ExplicitDeny => "denied by an explicit rule",
            Self::MissingNode => "missing required permission",
            Self::Anonymous => "player identity is unavailable",
        }
    }
}

/// One audited command or administrative action.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuditEntry {
    /// Unix time in milliseconds.
    pub timestamp_ms: i64,
    /// Console or player label of the actor.
    pub source: String,
    /// Canonical UUID of the actor, when verified.
    pub uuid: Option<String>,
    /// Display name of the actor.
    pub name: String,
    /// Command name or administrative action.
    pub command: String,
    /// Redacted and bounded command arguments.
    pub args: String,
    /// Permission decision attached to the action.
    pub decision: String,
    /// Stable result label such as `ok`, `denied` or `unknown-command`.
    pub result: String,
}

impl AuditEntry {
    /// Builds an entry with the current wall clock and redacted arguments.
    pub fn new(
        source: &str,
        uuid: Option<String>,
        name: &str,
        command: &str,
        args: &str,
        decision: PermissionDecision,
        result: &str,
    ) -> Self {
        Self {
            timestamp_ms: now_millis(),
            source: safe_text(source),
            uuid,
            name: safe_text(name),
            command: safe_text(command),
            args: redacted_text(args),
            decision: decision.as_str().to_owned(),
            result: safe_text(result),
        }
    }

    /// Serializes one entry as a single JSON line.
    pub fn to_json_line(&self) -> String {
        let mut out = String::with_capacity(256 + self.args.len());
        out.push('{');
        push_json_string(&mut out, "ts");
        out.push(':');
        out.push_str(&self.timestamp_ms.to_string());
        out.push_str(",\"source\":");
        push_json_string(&mut out, &self.source);
        out.push_str(",\"uuid\":");
        match &self.uuid {
            Some(uuid) => push_json_string(&mut out, uuid),
            None => out.push_str("null"),
        }
        out.push_str(",\"name\":");
        push_json_string(&mut out, &self.name);
        out.push_str(",\"command\":");
        push_json_string(&mut out, &self.command);
        out.push_str(",\"args\":");
        push_json_string(&mut out, &self.args);
        out.push_str(",\"decision\":");
        push_json_string(&mut out, &self.decision);
        out.push_str(",\"result\":");
        push_json_string(&mut out, &self.result);
        out.push_str(",\"version\":1}\n");
        out
    }
}

/// Append-only JSON-lines audit log with bounded size-based rotation.
pub struct AuditLog {
    path: Option<PathBuf>,
    max_bytes: u64,
    keep: usize,
    writer: Mutex<Option<File>>,
}

impl AuditLog {
    /// Creates a log at `path`; `None` turns auditing off.
    pub fn new(path: Option<PathBuf>) -> Self {
        Self {
            path,
            max_bytes: AUDIT_MAX_BYTES,
            keep: AUDIT_KEEP,
            writer: Mutex::new(None),
        }
    }

    /// Configures the rotation threshold and number of retained files.
    pub fn with_rotation(mut self, max_bytes: u64, keep: usize) -> Self {
        self.max_bytes = max_bytes.max(1);
        self.keep = keep.max(1);
        self
    }

    /// Whether this audit log writes to disk.
    pub fn enabled(&self) -> bool {
        self.path.is_some()
    }

    /// Configured audit file path.
    pub fn path(&self) -> Option<&Path> {
        self.path.as_deref()
    }

    /// Appends one redacted entry, rotating the file when it grows too large.
    pub fn append(&self, entry: &AuditEntry) -> io::Result<()> {
        let Some(path) = self.path.as_deref() else {
            return Ok(());
        };
        let mut guard = self
            .writer
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        let needs_rotation = match guard.as_ref() {
            Some(file) => file.metadata()?.len() >= self.max_bytes,
            None => fs::metadata(path)
                .map(|meta| meta.len() >= self.max_bytes)
                .unwrap_or(false),
        };
        if needs_rotation {
            *guard = None;
            rotate(path, self.keep)?;
        }
        let file = match guard.as_mut() {
            Some(file) => file,
            None => {
                let mut options = OpenOptions::new();
                options.create(true).append(true);
                #[cfg(unix)]
                options.mode(0o600);
                guard.insert(options.open(path)?)
            }
        };
        file.write_all(entry.to_json_line().as_bytes())?;
        file.flush()
    }
}

fn rotate(path: &Path, keep: usize) -> io::Result<()> {
    for index in (1..keep).rev() {
        let from = numbered_path(path, index);
        if from.exists() {
            let to = numbered_path(path, index + 1);
            if to.exists() {
                fs::remove_file(&to)?;
            }
            fs::rename(from, to)?;
        }
    }
    if path.exists() {
        let first = numbered_path(path, 1);
        if first.exists() {
            fs::remove_file(&first)?;
        }
        fs::rename(path, first)?;
    }
    Ok(())
}

fn numbered_path(path: &Path, index: usize) -> PathBuf {
    let stem = path
        .file_stem()
        .map(|value| value.to_string_lossy().into_owned())
        .unwrap_or_else(|| "audit".to_owned());
    let name = format!("{stem}-{index}.jsonl");
    path.with_file_name(name)
}

/// A loaded and validated permission graph.
#[derive(Clone, Debug)]
pub struct PermissionGraph {
    default_nodes: Vec<String>,
    groups: BTreeMap<String, GroupRules>,
    users: BTreeMap<String, UserRules>,
}

#[derive(Clone, Debug, Default)]
struct GroupRules {
    parents: Vec<String>,
    allows: Vec<String>,
    denies: Vec<String>,
}

#[derive(Clone, Debug, Default)]
struct UserRules {
    groups: Vec<String>,
    allows: Vec<String>,
    denies: Vec<String>,
}

impl Default for PermissionGraph {
    fn default() -> Self {
        let default_nodes = [
            "axion.command.health",
            "axion.command.help",
            "axion.command.list",
            "axion.command.tps",
        ]
        .map(str::to_owned)
        .to_vec();
        Self {
            default_nodes,
            groups: BTreeMap::new(),
            users: BTreeMap::new(),
        }
    }
}

impl PermissionGraph {
    /// Loads `permissions.json`, recovering from `permissions.json.bak` when
    /// the primary file is missing or corrupt.
    pub fn load(path: &Path) -> (Self, Vec<String>) {
        let (value, warnings) = load_json_or_backup(path);
        let Some(value) = value else {
            return (Self::default(), warnings);
        };
        match Self::from_json(&value) {
            Ok(graph) => (graph, warnings),
            Err(error) => {
                let mut warnings = warnings;
                warnings.push(format!("invalid {}: {error}", path.display()));
                (Self::default(), warnings)
            }
        }
    }

    /// Builds a graph from an already parsed JSON value.
    pub fn from_json(value: &JsonValue) -> Result<Self, String> {
        let object = value
            .as_object()
            .ok_or_else(|| "root must be an object".to_owned())?;
        let version = object
            .get("version")
            .and_then(JsonValue::as_u64)
            .ok_or_else(|| "version must be 1".to_owned())?;
        if version != 1 {
            return Err(format!("unsupported version {version}; expected 1"));
        }
        let mut graph = Self::default();
        if let Some(nodes) = object.get("default") {
            graph.default_nodes = parse_node_list(nodes, "default")?;
        }
        if let Some(groups) = object.get("groups") {
            let groups = groups
                .as_object()
                .ok_or_else(|| "groups must be an object".to_owned())?;
            for (name, rule) in groups {
                validate_group_name(name)?;
                let rule = rule
                    .as_object()
                    .ok_or_else(|| format!("group `{name}` must be an object"))?;
                graph.groups.insert(
                    name.clone(),
                    GroupRules {
                        parents: parse_name_list(rule.get("parents"), &format!("group {name}"))?,
                        allows: parse_optional_node_list(
                            rule.get("allows"),
                            &format!("group {name} allows"),
                        )?,
                        denies: parse_optional_node_list(
                            rule.get("denies"),
                            &format!("group {name} denies"),
                        )?,
                    },
                );
            }
        }
        if let Some(users) = object.get("users") {
            let users = users
                .as_object()
                .ok_or_else(|| "users must be an object".to_owned())?;
            for (key, rule) in users {
                let uuid =
                    canonical_uuid(key).ok_or_else(|| format!("user key `{key}` is not a UUID"))?;
                let rule = rule
                    .as_object()
                    .ok_or_else(|| format!("user `{uuid}` must be an object"))?;
                graph.users.insert(
                    uuid,
                    UserRules {
                        groups: parse_name_list(rule.get("groups"), &format!("user {key}"))?,
                        allows: parse_optional_node_list(
                            rule.get("allows"),
                            &format!("user {key} allows"),
                        )?,
                        denies: parse_optional_node_list(
                            rule.get("denies"),
                            &format!("user {key} denies"),
                        )?,
                    },
                );
            }
        }
        graph.validate()?;
        Ok(graph)
    }

    /// Serializes the graph as deterministic, readable JSON.
    pub fn to_json(&self) -> String {
        let mut out = String::with_capacity(512);
        out.push_str("{\n  \"version\": 1,\n  \"default\": ");
        push_string_array(&mut out, &self.default_nodes, 2);
        out.push_str(",\n  \"groups\": {");
        for (index, (name, rules)) in self.groups.iter().enumerate() {
            if index > 0 {
                out.push(',');
            }
            out.push_str("\n    ");
            push_json_string(&mut out, name);
            out.push_str(": { \"parents\": ");
            push_string_array(&mut out, &rules.parents, 4);
            out.push_str(", \"allows\": ");
            push_string_array(&mut out, &rules.allows, 4);
            out.push_str(", \"denies\": ");
            push_string_array(&mut out, &rules.denies, 4);
            out.push_str(" }");
        }
        if !self.groups.is_empty() {
            out.push_str("\n  ");
        }
        out.push_str("},\n  \"users\": {");
        for (index, (uuid, rules)) in self.users.iter().enumerate() {
            if index > 0 {
                out.push(',');
            }
            out.push_str("\n    ");
            push_json_string(&mut out, uuid);
            out.push_str(": { \"groups\": ");
            push_string_array(&mut out, &rules.groups, 4);
            out.push_str(", \"allows\": ");
            push_string_array(&mut out, &rules.allows, 4);
            out.push_str(", \"denies\": ");
            push_string_array(&mut out, &rules.denies, 4);
            out.push_str(" }");
        }
        if !self.users.is_empty() {
            out.push_str("\n  ");
        }
        out.push_str("\n  }\n}\n");
        out
    }

    /// Checks a node for a verified player UUID.
    pub fn check(&self, uuid: Option<[u8; 16]>, node: &str) -> PermissionDecision {
        let Some(uuid) = uuid else {
            return if self
                .default_nodes
                .iter()
                .any(|value| matches_node(value, node))
            {
                PermissionDecision::Allowed
            } else {
                PermissionDecision::Anonymous
            };
        };
        let key = format_uuid(uuid);
        let mut denies = Vec::new();
        let mut allows = self.default_nodes.clone();
        if let Some(user) = self.users.get(&key) {
            denies.extend(user.denies.iter().cloned());
            allows.extend(user.allows.iter().cloned());
            let mut visited = BTreeMap::new();
            for group in &user.groups {
                self.collect_group(group, &mut visited, &mut allows, &mut denies);
            }
        }
        if denies.iter().any(|value| matches_node(value, node)) {
            PermissionDecision::ExplicitDeny
        } else if allows.iter().any(|value| matches_node(value, node)) {
            PermissionDecision::Allowed
        } else {
            PermissionDecision::MissingNode
        }
    }

    fn collect_group(
        &self,
        name: &str,
        visited: &mut BTreeMap<String, bool>,
        allows: &mut Vec<String>,
        denies: &mut Vec<String>,
    ) {
        if visited.insert(name.to_owned(), true).is_some() {
            return;
        }
        let Some(rules) = self.groups.get(name) else {
            return;
        };
        allows.extend(rules.allows.iter().cloned());
        denies.extend(rules.denies.iter().cloned());
        for parent in &rules.parents {
            self.collect_group(parent, visited, allows, denies);
        }
    }

    fn validate(&self) -> Result<(), String> {
        for name in self.groups.keys() {
            let mut visiting = BTreeMap::new();
            let mut done = BTreeMap::new();
            self.validate_group(name, &mut visiting, &mut done)?;
        }
        for (uuid, user) in &self.users {
            for group in &user.groups {
                if group != "default" && !self.groups.contains_key(group) {
                    return Err(format!("user `{uuid}` references unknown group `{group}`"));
                }
            }
        }
        Ok(())
    }

    fn validate_group(
        &self,
        name: &str,
        visiting: &mut BTreeMap<String, bool>,
        done: &mut BTreeMap<String, bool>,
    ) -> Result<(), String> {
        if done.contains_key(name) {
            return Ok(());
        }
        if visiting.insert(name.to_owned(), true).is_some() {
            return Err(format!("permission group cycle at `{name}`"));
        }
        if let Some(rules) = self.groups.get(name) {
            for parent in &rules.parents {
                if parent == "default" {
                    continue;
                }
                if !self.groups.contains_key(parent) {
                    return Err(format!(
                        "group `{name}` references unknown parent `{parent}`"
                    ));
                }
                self.validate_group(parent, visiting, done)?;
            }
        }
        visiting.remove(name);
        done.insert(name.to_owned(), true);
        Ok(())
    }
}

/// One level-derived operator preset.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OperatorEntry {
    /// Canonical UUID of the operator.
    pub uuid: [u8; 16],
    /// Cached player name, updated on later `/op` calls.
    pub name: String,
    /// Operator level in `1..=4`.
    pub level: u8,
}

/// Versioned operator store backed by `ops.json`.
#[derive(Clone, Debug)]
pub struct OperatorStore {
    path: PathBuf,
    entries: BTreeMap<String, OperatorEntry>,
}

impl OperatorStore {
    /// Loads `ops.json`, recovering from `ops.json.bak` on corruption.
    pub fn load(path: PathBuf) -> (Self, Vec<String>) {
        let (value, mut warnings) = load_json_or_backup(&path);
        let mut store = Self {
            path,
            entries: BTreeMap::new(),
        };
        let Some(value) = value else {
            return (store, warnings);
        };
        match Self::from_json(&value) {
            Ok(entries) => store.entries = entries,
            Err(error) => warnings.push(format!("invalid {}: {error}", store.path.display())),
        }
        (store, warnings)
    }

    fn from_json(value: &JsonValue) -> Result<BTreeMap<String, OperatorEntry>, String> {
        let object = value
            .as_object()
            .ok_or_else(|| "root must be an object".to_owned())?;
        let version = object
            .get("version")
            .and_then(JsonValue::as_u64)
            .ok_or_else(|| "version must be 1".to_owned())?;
        if version != 1 {
            return Err(format!("unsupported version {version}; expected 1"));
        }
        let entries = object
            .get("entries")
            .and_then(JsonValue::as_object)
            .ok_or_else(|| "entries must be an object".to_owned())?;
        let mut out = BTreeMap::new();
        for (key, value) in entries {
            let uuid =
                canonical_uuid(key).ok_or_else(|| format!("operator key `{key}` is not a UUID"))?;
            let entry = value
                .as_object()
                .ok_or_else(|| format!("operator `{uuid}` must be an object"))?;
            let name = entry
                .get("name")
                .and_then(JsonValue::as_str)
                .ok_or_else(|| format!("operator `{uuid}` has no name"))?;
            let level = entry
                .get("level")
                .and_then(JsonValue::as_u64)
                .ok_or_else(|| format!("operator `{uuid}` has no level"))?;
            if !(1..=4).contains(&level) {
                return Err(format!("operator `{uuid}` level {level} is outside 1..=4"));
            }
            let parsed = parse_player_uuid(&uuid)
                .ok_or_else(|| format!("operator key `{uuid}` is invalid"))?;
            out.insert(
                uuid,
                OperatorEntry {
                    uuid: parsed,
                    name: safe_text(name),
                    level: level as u8,
                },
            );
        }
        Ok(out)
    }

    /// Returns the operator entry for a UUID.
    pub fn get(&self, uuid: [u8; 16]) -> Option<&OperatorEntry> {
        self.entries.get(&format_uuid(uuid))
    }

    /// Finds a cached operator name, using ASCII case-insensitive matching.
    pub fn uuid_for_name(&self, name: &str) -> Option<[u8; 16]> {
        self.entries
            .values()
            .find(|entry| entry.name.eq_ignore_ascii_case(name))
            .map(|entry| entry.uuid)
    }

    /// All operator entries.
    pub fn entries(&self) -> impl Iterator<Item = &OperatorEntry> {
        self.entries.values()
    }

    /// Adds or updates an operator and atomically persists the store.
    pub fn set(&mut self, uuid: [u8; 16], name: &str, level: u8) -> Result<(), String> {
        if !(1..=4).contains(&level) {
            return Err("operator level must be in 1..=4".to_owned());
        }
        self.entries.insert(
            format_uuid(uuid),
            OperatorEntry {
                uuid,
                name: safe_text(name),
                level,
            },
        );
        self.save()
    }

    /// Removes an operator and atomically persists the store.
    pub fn remove(&mut self, uuid: [u8; 16]) -> Result<bool, String> {
        if self.entries.remove(&format_uuid(uuid)).is_none() {
            return Ok(false);
        }
        self.save()?;
        Ok(true)
    }

    /// Node patterns granted by an operator level.
    pub fn level_nodes(level: u8) -> Vec<&'static str> {
        match level {
            0 => Vec::new(),
            1 => vec![
                "axion.command.health",
                "axion.command.help",
                "axion.command.kick",
                "axion.command.list",
                "axion.command.say",
                "axion.command.tps",
            ],
            2 => vec![
                "axion.command.backup",
                "axion.command.deop",
                "axion.command.reload",
                "axion.command.kick",
                "axion.command.log",
                "axion.command.op",
                "axion.command.say",
                "axion.command.stop",
                "axion.plugin.*",
            ],
            3 => vec!["axion.command.*", "axion.plugin.*"],
            4 => vec!["*"],
            _ => Vec::new(),
        }
    }

    /// Writes the store atomically, retaining the previous file as `.bak`.
    pub fn save(&self) -> Result<(), String> {
        if self.path.exists() {
            let backup = backup_path(&self.path);
            fs::copy(&self.path, &backup)
                .map_err(|error| format!("could not back up {}: {error}", self.path.display()))?;
        }
        crate::atomic_write(&self.path, self.to_json().as_bytes())
            .map_err(|error| format!("could not write {}: {error}", self.path.display()))
    }

    /// Serializes the operator store as deterministic JSON.
    pub fn to_json(&self) -> String {
        let mut out = String::with_capacity(256 + self.entries.len() * 96);
        out.push_str("{\n  \"version\": 1,\n  \"entries\": {");
        for (index, entry) in self.entries.values().enumerate() {
            if index > 0 {
                out.push(',');
            }
            out.push_str("\n    ");
            push_json_string(&mut out, &format_uuid(entry.uuid));
            out.push_str(": { \"name\": ");
            push_json_string(&mut out, &entry.name);
            out.push_str(", \"level\": ");
            out.push_str(&entry.level.to_string());
            out.push_str(" }");
        }
        if !self.entries.is_empty() {
            out.push_str("\n  ");
        }
        out.push_str("\n  }\n}\n");
        out
    }
}

/// Combined graph and operator state used by command dispatch.
#[derive(Clone, Debug)]
pub struct PermissionState {
    graph: PermissionGraph,
    ops: OperatorStore,
}

impl PermissionState {
    /// Loads both permission files from the server data root.
    pub fn load(data_root: &Path) -> (Self, Vec<String>) {
        let (graph, mut warnings) = PermissionGraph::load(&data_root.join("permissions.json"));
        let (ops, ops_warnings) = OperatorStore::load(data_root.join("ops.json"));
        warnings.extend(ops_warnings);
        (Self { graph, ops }, warnings)
    }

    /// Permission graph used for group and explicit-rule checks.
    pub fn graph(&self) -> &PermissionGraph {
        &self.graph
    }

    /// Operator store used for level presets and writes.
    pub fn ops(&self) -> &OperatorStore {
        &self.ops
    }

    /// Checks a node for a command source and verified player UUID.
    pub fn check(
        &self,
        source: &CommandSource,
        node: &str,
        uuid: Option<[u8; 16]>,
    ) -> PermissionDecision {
        if matches!(source, CommandSource::Console) {
            return PermissionDecision::AllowedAsConsole;
        }
        // Operators can do all commands.
        if let Some(uuid) = uuid {
            if self.ops.get(uuid).is_some() {
                return PermissionDecision::Allowed;
            }
        }
        let graph_decision = self.graph.check(uuid, node);
        if graph_decision.is_allowed() || graph_decision == PermissionDecision::ExplicitDeny {
            return graph_decision;
        }
        graph_decision
    }

    /// Adds or updates an operator.
    pub fn set_operator(&mut self, uuid: [u8; 16], name: &str, level: u8) -> Result<(), String> {
        self.ops.set(uuid, name, level)
    }

    /// Removes an operator.
    pub fn remove_operator(&mut self, uuid: [u8; 16]) -> Result<bool, String> {
        self.ops.remove(uuid)
    }
}

/// Minimal JSON value used by the local configuration readers.
#[derive(Clone, Debug, PartialEq)]
pub enum JsonValue {
    /// JSON `null`.
    Null,
    /// JSON boolean.
    Bool(bool),
    /// JSON number, retained as text for exact integer parsing.
    Number(String),
    /// JSON string.
    String(String),
    /// JSON array.
    Array(Vec<JsonValue>),
    /// JSON object.
    Object(BTreeMap<String, JsonValue>),
}

impl JsonValue {
    /// Parses one complete JSON document.
    pub fn parse(text: &str) -> Result<Self, String> {
        let mut parser = JsonParser::new(text.as_bytes());
        let value = parser.parse_value(0)?;
        parser.skip_whitespace();
        if parser.position != parser.bytes.len() {
            return Err(format!("trailing data at byte {}", parser.position));
        }
        Ok(value)
    }

    /// Returns this value as an object reference.
    pub fn as_object(&self) -> Option<&BTreeMap<String, JsonValue>> {
        match self {
            Self::Object(map) => Some(map),
            _ => None,
        }
    }

    /// Returns this value as a string reference.
    pub fn as_str(&self) -> Option<&str> {
        match self {
            Self::String(value) => Some(value),
            _ => None,
        }
    }

    /// Returns this value as an array reference.
    pub fn as_array(&self) -> Option<&[JsonValue]> {
        match self {
            Self::Array(values) => Some(values),
            _ => None,
        }
    }

    /// Returns this value as an unsigned 64-bit integer.
    pub fn as_u64(&self) -> Option<u64> {
        match self {
            Self::Number(value) => value.parse().ok(),
            _ => None,
        }
    }
}

struct JsonParser<'a> {
    bytes: &'a [u8],
    position: usize,
}

impl<'a> JsonParser<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, position: 0 }
    }

    fn skip_whitespace(&mut self) {
        while self.position < self.bytes.len()
            && matches!(self.bytes[self.position], b' ' | b'\n' | b'\r' | b'\t')
        {
            self.position += 1;
        }
    }

    fn parse_value(&mut self, depth: usize) -> Result<JsonValue, String> {
        if depth > MAX_JSON_DEPTH {
            return Err("JSON nesting is too deep".to_owned());
        }
        self.skip_whitespace();
        let byte = *self
            .bytes
            .get(self.position)
            .ok_or_else(|| "unexpected end of JSON".to_owned())?;
        match byte {
            b'n' => {
                self.expect(b"null")?;
                Ok(JsonValue::Null)
            }
            b't' => {
                self.expect(b"true")?;
                Ok(JsonValue::Bool(true))
            }
            b'f' => {
                self.expect(b"false")?;
                Ok(JsonValue::Bool(false))
            }
            b'"' => Ok(JsonValue::String(self.parse_string()?)),
            b'[' => self.parse_array(depth + 1),
            b'{' => self.parse_object(depth + 1),
            b'-' | b'0'..=b'9' => Ok(JsonValue::Number(self.parse_number()?)),
            other => Err(format!("unexpected JSON byte `{}`", other as char)),
        }
    }

    fn expect(&mut self, word: &[u8]) -> Result<(), String> {
        if self.bytes.get(self.position..self.position + word.len()) == Some(word) {
            self.position += word.len();
            Ok(())
        } else {
            Err(format!("expected `{}`", String::from_utf8_lossy(word)))
        }
    }

    fn parse_string(&mut self) -> Result<String, String> {
        if self.bytes.get(self.position) != Some(&b'"') {
            return Err("expected string".to_owned());
        }
        self.position += 1;
        let mut out = String::new();
        while let Some(&byte) = self.bytes.get(self.position) {
            self.position += 1;
            match byte {
                b'"' => return Ok(out),
                b'\\' => {
                    let escape = *self
                        .bytes
                        .get(self.position)
                        .ok_or_else(|| "unterminated escape".to_owned())?;
                    self.position += 1;
                    match escape {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'b' => out.push('\u{0008}'),
                        b'f' => out.push('\u{000C}'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => {
                            let first = self.parse_hex4()?;
                            let scalar = if (0xD800..=0xDBFF).contains(&first) {
                                if self.bytes.get(self.position..self.position + 2) != Some(b"\\u")
                                {
                                    return Err("missing low surrogate".to_owned());
                                }
                                self.position += 2;
                                let second = self.parse_hex4()?;
                                if !(0xDC00..=0xDFFF).contains(&second) {
                                    return Err("invalid low surrogate".to_owned());
                                }
                                0x10000 + ((first as u32 - 0xD800) << 10) + (second as u32 - 0xDC00)
                            } else if (0xDC00..=0xDFFF).contains(&first) {
                                return Err("unexpected low surrogate".to_owned());
                            } else {
                                first as u32
                            };
                            out.push(
                                char::from_u32(scalar)
                                    .ok_or_else(|| "invalid Unicode scalar".to_owned())?,
                            );
                        }
                        other => return Err(format!("invalid escape `{}`", other as char)),
                    }
                }
                0x00..=0x1F => return Err("control character in JSON string".to_owned()),
                _ => {
                    let start = self.position - 1;
                    while self.position < self.bytes.len() && self.bytes[self.position] >= 0x80 {
                        self.position += 1;
                    }
                    let slice = &self.bytes[start..self.position];
                    out.push_str(
                        std::str::from_utf8(slice)
                            .map_err(|error| format!("invalid UTF-8 in JSON: {error}"))?,
                    );
                }
            }
        }
        Err("unterminated JSON string".to_owned())
    }

    fn parse_hex4(&mut self) -> Result<u16, String> {
        let bytes = self
            .bytes
            .get(self.position..self.position + 4)
            .ok_or_else(|| "short Unicode escape".to_owned())?;
        if !bytes.iter().all(u8::is_ascii_hexdigit) {
            return Err("invalid Unicode escape".to_owned());
        }
        self.position += 4;
        let text = std::str::from_utf8(bytes).map_err(|_| "invalid Unicode escape".to_owned())?;
        u16::from_str_radix(text, 16).map_err(|_| "invalid Unicode escape".to_owned())
    }

    fn parse_number(&mut self) -> Result<String, String> {
        let start = self.position;
        if self.bytes.get(self.position) == Some(&b'-') {
            self.position += 1;
        }
        match self.bytes.get(self.position) {
            Some(b'0') => self.position += 1,
            Some(b'1'..=b'9') => {
                self.position += 1;
                while matches!(self.bytes.get(self.position), Some(b'0'..=b'9')) {
                    self.position += 1;
                }
            }
            _ => return Err("invalid JSON number".to_owned()),
        }
        if self.bytes.get(self.position) == Some(&b'.') {
            self.position += 1;
            if !matches!(self.bytes.get(self.position), Some(b'0'..=b'9')) {
                return Err("invalid JSON fraction".to_owned());
            }
            while matches!(self.bytes.get(self.position), Some(b'0'..=b'9')) {
                self.position += 1;
            }
        }
        if matches!(self.bytes.get(self.position), Some(b'e' | b'E')) {
            self.position += 1;
            if matches!(self.bytes.get(self.position), Some(b'+' | b'-')) {
                self.position += 1;
            }
            if !matches!(self.bytes.get(self.position), Some(b'0'..=b'9')) {
                return Err("invalid JSON exponent".to_owned());
            }
            while matches!(self.bytes.get(self.position), Some(b'0'..=b'9')) {
                self.position += 1;
            }
        }
        std::str::from_utf8(&self.bytes[start..self.position])
            .map(str::to_owned)
            .map_err(|error| format!("invalid JSON number: {error}"))
    }

    fn parse_array(&mut self, depth: usize) -> Result<JsonValue, String> {
        self.position += 1;
        let mut values = Vec::new();
        loop {
            self.skip_whitespace();
            match self.bytes.get(self.position) {
                Some(b']') => {
                    self.position += 1;
                    return Ok(JsonValue::Array(values));
                }
                None => return Err("unterminated JSON array".to_owned()),
                _ => {}
            }
            values.push(self.parse_value(depth)?);
            self.skip_whitespace();
            match self.bytes.get(self.position) {
                Some(b',') => self.position += 1,
                Some(b']') => {
                    self.position += 1;
                    return Ok(JsonValue::Array(values));
                }
                _ => return Err("expected `,` or `]`".to_owned()),
            }
        }
    }

    fn parse_object(&mut self, depth: usize) -> Result<JsonValue, String> {
        self.position += 1;
        let mut values = BTreeMap::new();
        loop {
            self.skip_whitespace();
            match self.bytes.get(self.position) {
                Some(b'}') => {
                    self.position += 1;
                    return Ok(JsonValue::Object(values));
                }
                None => return Err("unterminated JSON object".to_owned()),
                _ => {}
            }
            let key = self.parse_string()?;
            if values.contains_key(&key) {
                return Err(format!("duplicate JSON key `{key}`"));
            }
            self.skip_whitespace();
            if self.bytes.get(self.position) != Some(&b':') {
                return Err("expected `:`".to_owned());
            }
            self.position += 1;
            let value = self.parse_value(depth)?;
            values.insert(key, value);
            self.skip_whitespace();
            match self.bytes.get(self.position) {
                Some(b',') => self.position += 1,
                Some(b'}') => {
                    self.position += 1;
                    return Ok(JsonValue::Object(values));
                }
                _ => return Err("expected `,` or `}`".to_owned()),
            }
        }
    }
}

fn parse_optional_node_list(value: Option<&JsonValue>, label: &str) -> Result<Vec<String>, String> {
    match value {
        Some(value) => parse_node_list(value, label),
        None => Ok(Vec::new()),
    }
}

fn parse_node_list(value: &JsonValue, label: &str) -> Result<Vec<String>, String> {
    let array = value
        .as_array()
        .ok_or_else(|| format!("{label} must be an array"))?;
    let mut out = Vec::with_capacity(array.len());
    for item in array {
        let node = item
            .as_str()
            .ok_or_else(|| format!("{label} contains a non-string node"))?;
        if node.is_empty() || node.len() > 128 {
            return Err(format!("{label} contains an invalid node length"));
        }
        if !node
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '.' | '_' | '-' | '*'))
        {
            return Err(format!("{label} contains an invalid node `{node}`"));
        }
        out.push(node.to_owned());
    }
    Ok(out)
}

fn parse_name_list(value: Option<&JsonValue>, label: &str) -> Result<Vec<String>, String> {
    let Some(value) = value else {
        return Ok(Vec::new());
    };
    let array = value
        .as_array()
        .ok_or_else(|| format!("{label} must be an array"))?;
    let mut out = Vec::with_capacity(array.len());
    for item in array {
        let name = item
            .as_str()
            .ok_or_else(|| format!("{label} contains a non-string name"))?;
        validate_group_name(name)?;
        out.push(name.to_owned());
    }
    Ok(out)
}

fn validate_group_name(name: &str) -> Result<(), String> {
    if name.is_empty()
        || name.len() > 64
        || !name
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '_' | '-' | '.'))
    {
        Err(format!("invalid group name `{name}`"))
    } else {
        Ok(())
    }
}

fn matches_node(pattern: &str, node: &str) -> bool {
    if pattern == "*" || pattern == node {
        return true;
    }
    match pattern.strip_suffix(".*") {
        Some(prefix) => node.starts_with(prefix),
        None => false,
    }
}

fn canonical_uuid(text: &str) -> Option<String> {
    parse_player_uuid(text).map(format_uuid)
}

/// Formats a UUID as lowercase hyphenated text.
pub fn format_uuid(uuid: [u8; 16]) -> String {
    let mut out = String::with_capacity(36);
    for (index, byte) in uuid.iter().enumerate() {
        if matches!(index, 4 | 6 | 8 | 10) {
            out.push('-');
        }
        out.push(char::from_digit((byte >> 4) as u32, 16).unwrap_or('0'));
        out.push(char::from_digit((byte & 0x0F) as u32, 16).unwrap_or('0'));
    }
    out
}

fn backup_path(path: &Path) -> PathBuf {
    let mut name = path.as_os_str().to_os_string();
    name.push(".bak");
    PathBuf::from(name)
}

fn load_json_or_backup(path: &Path) -> (Option<JsonValue>, Vec<String>) {
    let backup = backup_path(path);
    let (bytes, mut warnings) = match fs::metadata(path) {
        Ok(meta) if meta.len() > MAX_FILE_BYTES => {
            return (
                None,
                vec![format!("{} is larger than 1 MiB", path.display())],
            );
        }
        Ok(_) => match fs::read(path) {
            Ok(bytes) => (Some(bytes), Vec::new()),
            Err(error) => {
                return (
                    None,
                    vec![format!("could not read {}: {error}", path.display())],
                )
            }
        },
        Err(error) if error.kind() == io::ErrorKind::NotFound => (None, Vec::new()),
        Err(error) => {
            return (
                None,
                vec![format!("could not stat {}: {error}", path.display())],
            );
        }
    };
    if let Some(bytes) = bytes {
        match std::str::from_utf8(&bytes)
            .map_err(|error| error.to_string())
            .and_then(|text| JsonValue::parse(text))
        {
            Ok(value) => return (Some(value), warnings),
            Err(error) => warnings.push(format!("invalid {}: {error}", path.display())),
        }
    }
    let bytes = match fs::metadata(&backup) {
        Ok(meta) if meta.len() > MAX_FILE_BYTES => {
            warnings.push(format!("{} is larger than 1 MiB", backup.display()));
            return (None, warnings);
        }
        Ok(_) => match fs::read(&backup) {
            Ok(bytes) => bytes,
            Err(error) => {
                warnings.push(format!("could not read {}: {error}", backup.display()));
                return (None, warnings);
            }
        },
        Err(error) if error.kind() == io::ErrorKind::NotFound => return (None, warnings),
        Err(error) => {
            warnings.push(format!("could not stat {}: {error}", backup.display()));
            return (None, warnings);
        }
    };
    match std::str::from_utf8(&bytes)
        .map_err(|error| error.to_string())
        .and_then(|text| JsonValue::parse(text))
    {
        Ok(value) => {
            if let Err(error) = crate::atomic_write(path, &bytes) {
                warnings.push(format!(
                    "recovered from {} but could not rewrite {}: {error}",
                    backup.display(),
                    path.display()
                ));
            } else {
                warnings.push(format!(
                    "recovered {} from {}",
                    path.display(),
                    backup.display()
                ));
            }
            (Some(value), warnings)
        }
        Err(error) => {
            warnings.push(format!("invalid {}: {error}", backup.display()));
            (None, warnings)
        }
    }
}

fn now_millis() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_millis() as i64)
        .unwrap_or(0)
}

fn safe_text(input: &str) -> String {
    sanitize_disconnect_reason(input)
}

fn redacted_text(input: &str) -> String {
    let sanitized = safe_text(input);
    let redacted = redact_secrets(&sanitized);
    if redacted.chars().count() <= MAX_TEXT_CHARS {
        redacted
    } else {
        redacted.chars().take(MAX_TEXT_CHARS).collect()
    }
}

fn push_json_string(out: &mut String, value: &str) {
    out.push('"');
    for ch in value.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            ch if ch.is_control() => {
                out.push_str(&format!("\\u{:04x}", ch as u32));
            }
            ch => out.push(ch),
        }
    }
    out.push('"');
}

fn push_string_array(out: &mut String, values: &[String], indent: usize) {
    out.push('[');
    for (index, value) in values.iter().enumerate() {
        if index > 0 {
            out.push_str(", ");
        }
        if index % 8 == 0 && index > 0 {
            out.push_str(&"\n".repeat(1));
            out.push_str(&" ".repeat(indent + 2));
        }
        push_json_string(out, value);
    }
    out.push(']');
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir(tag: &str) -> PathBuf {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        std::env::temp_dir().join(format!(
            "axion-permissions-{tag}-{}-{nonce}",
            std::process::id()
        ))
    }

    #[test]
    fn json_parser_handles_escapes_and_surrogate_pairs() {
        let value = JsonValue::parse(r#"{"a":"line\n\uD83D\uDE00","b":[1,true,null]}"#).unwrap();
        let object = value.as_object().unwrap();
        assert_eq!(object["a"].as_str(), Some("line\n😀"));
        assert_eq!(object["b"].as_array().unwrap().len(), 3);
    }

    #[test]
    fn json_parser_rejects_bad_documents() {
        assert!(JsonValue::parse("{").is_err());
        assert!(JsonValue::parse("{} trailing").is_err());
        assert!(JsonValue::parse("{\"a\":1,\"a\":2}").is_err());
        assert!(JsonValue::parse("\"\\uD800\"").is_err());
    }

    #[test]
    fn graph_allows_inheritance_and_explicit_deny_wins() {
        let text = r#"{
            "version": 1,
            "default": ["axion.command.help"],
            "groups": {
                "member": {"parents": ["default"], "allows": ["axion.command.list"]},
                "admin": {"parents": ["member"], "allows": ["axion.command.*"]},
                "muted": {"parents": ["admin"], "denies": ["axion.command.say"]}
            },
            "users": {"f84c6a7957954618b8a5c6f838b1f0d8": {"groups": ["muted"]}}
        }"#;
        let graph = PermissionGraph::from_json(&JsonValue::parse(text).unwrap()).unwrap();
        let uuid = parse_player_uuid("f84c6a7957954618b8a5c6f838b1f0d8").unwrap();
        assert_eq!(
            graph.check(Some(uuid), "axion.command.list"),
            PermissionDecision::Allowed
        );
        assert_eq!(
            graph.check(Some(uuid), "axion.command.say"),
            PermissionDecision::ExplicitDeny
        );
        assert_eq!(
            graph.check(Some(uuid), "axion.plugin.foo.bar"),
            PermissionDecision::MissingNode
        );
    }

    #[test]
    fn graph_rejects_cycles() {
        let text = r#"{
            "version": 1,
            "groups": {
                "a": {"parents": ["b"]},
                "b": {"parents": ["a"]}
            }
        }"#;
        let error = PermissionGraph::from_json(&JsonValue::parse(text).unwrap()).unwrap_err();
        assert!(error.contains("cycle"));
    }

    #[test]
    fn operator_store_recovers_from_backup_and_renames() {
        let dir = temp_dir("ops");
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("ops.json");
        let backup = backup_path(&path);
        fs::write(
            &backup,
            r#"{"version":1,"entries":{"f84c6a7957954618b8a5c6f838b1f0d8":{"name":"Old","level":1}}}"#,
        )
        .unwrap();
        fs::write(&path, "not json").unwrap();
        let (mut store, warnings) = OperatorStore::load(path.clone());
        assert!(warnings.iter().any(|warning| warning.contains("recovered")));
        let uuid = parse_player_uuid("f84c6a79-5795-4618-b8a5-c6f838b1f0d8").unwrap();
        assert_eq!(store.get(uuid).unwrap().name, "Old");
        store.set(uuid, "New", 2).unwrap();
        let (reloaded, _) = OperatorStore::load(path.clone());
        assert_eq!(reloaded.get(uuid).unwrap().name, "New");
        assert_eq!(reloaded.get(uuid).unwrap().level, 2);
        assert_eq!(reloaded.uuid_for_name("NEW"), Some(uuid));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn permission_state_console_is_root_and_ops_grant_nodes() {
        let dir = temp_dir("state");
        fs::create_dir_all(&dir).unwrap();
        let (mut state, _) = PermissionState::load(&dir);
        let player = CommandSource::Player {
            player: 1,
            name: "Player".to_owned(),
        };
        let uuid = parse_player_uuid("f84c6a79-5795-4618-b8a5-c6f838b1f0d8").unwrap();
        assert_eq!(
            state.check(&player, "axion.command.say", Some(uuid)),
            PermissionDecision::MissingNode
        );
        state.set_operator(uuid, "Player", 1).unwrap();
        assert_eq!(
            state.check(&player, "axion.command.say", Some(uuid)),
            PermissionDecision::Allowed
        );
        assert_eq!(
            state.check(&CommandSource::Console, "axion.secret.node", None),
            PermissionDecision::AllowedAsConsole
        );
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn audit_entries_redact_secrets_and_rotate() {
        let dir = temp_dir("audit");
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("audit.jsonl");
        let audit = AuditLog::new(Some(path.clone())).with_rotation(80, 2);
        let entry = AuditEntry::new(
            "Player",
            None,
            "Player",
            "say",
            "token=abcdefghij hasJoined?x=1",
            PermissionDecision::Allowed,
            "ok",
        );
        assert!(entry.args.contains("<redacted>"));
        audit.append(&entry).unwrap();
        audit.append(&entry).unwrap();
        audit.append(&entry).unwrap();
        assert!(numbered_path(&path, 1).exists());
        assert!(numbered_path(&path, 2).exists());
        let line = fs::read_to_string(&path).unwrap();
        let value = JsonValue::parse(line.trim_end()).unwrap();
        assert_eq!(value.as_object().unwrap()["command"].as_str(), Some("say"));
        fs::remove_dir_all(&dir).unwrap();
    }
}
