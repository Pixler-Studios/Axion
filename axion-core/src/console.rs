//! Console command dispatch, stdin watcher and process signal control.
//!
//! The stdin watcher only reads lines and forwards them to a dedicated
//! `axion-console` thread through a channel. The command loop and chat
//! slash-commands share one [`CommandDispatcher`], so built-ins and future
//! registrations behave identically regardless of input source. Signal
//! handlers here only write atomics; all logging and exit decisions happen on
//! a normal thread.

use std::collections::{BTreeMap, HashMap};
use std::ffi::c_int;
use std::io::{self, BufRead, Write};
use std::sync::atomic::{AtomicBool, AtomicI32, Ordering};
use std::sync::{mpsc, Arc, Mutex};
use std::thread;
use std::time::Duration;

use axion_api::command::{
    parse_command_args, CommandHandle, CommandHandler as PluginCommandHandler, CommandInvocation,
    CommandRegistrar, CommandResult, CommandSource as PluginCommandSource, CommandStatus,
};

use crate::auth::sanitize_disconnect_reason;
use crate::observability::LogLevel;
use crate::permissions::{format_uuid, AuditEntry, PermissionDecision};
use crate::state::{LifecycleState, SharedState};

const RELOAD_SIGNAL: i32 = 1;
#[cfg(unix)]
const SIGHUP: c_int = RELOAD_SIGNAL as c_int;
#[cfg(unix)]
const SIGINT: c_int = 2;
#[cfg(unix)]
const SIGTERM: c_int = 15;

static SHUTDOWN_REQUESTED: AtomicBool = AtomicBool::new(false);
static FORCE_EXIT_REQUESTED: AtomicBool = AtomicBool::new(false);
static RELOAD_REQUESTED: AtomicBool = AtomicBool::new(false);
static LAST_SIGNAL: AtomicI32 = AtomicI32::new(0);

/// Where a command line came from.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CommandSource {
    /// A line read from standard input.
    Console,
    /// A slash-command sent by an online player.
    Player {
        /// Connection handle of the sender.
        player: u64,
        /// Name of the sender, used in command output.
        name: String,
    },
}

impl CommandSource {
    /// Label used in command output.
    pub fn label(&self) -> &str {
        match self {
            Self::Console => "CONSOLE",
            Self::Player { name, .. } => name,
        }
    }
}

/// Result of dispatching one command line.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CommandOutcome {
    /// Whether a registered command handled the line.
    pub handled: bool,
    /// Whether the command requested server shutdown.
    pub stop: bool,
}

impl CommandOutcome {
    /// A command was found and completed normally.
    pub const fn handled() -> Self {
        Self {
            handled: true,
            stop: false,
        }
    }

    /// No command matched the line.
    pub const fn unhandled() -> Self {
        Self {
            handled: false,
            stop: false,
        }
    }

    /// The command requested shutdown.
    pub const fn stop() -> Self {
        Self {
            handled: true,
            stop: true,
        }
    }

    /// Stable label used in audit records.
    pub const fn result_label(self) -> &'static str {
        if self.stop {
            "stop"
        } else if self.handled {
            "ok"
        } else {
            "unhandled"
        }
    }
}

/// Destination for command replies and broadcasts.
///
/// The console implementation logs replies and sends broadcasts to players;
/// the player implementation sends replies privately. Tests can implement this
/// trait to capture output without starting a server.
pub trait CommandSink: Send + Sync {
    /// Sends a reply to the command source.
    fn reply(&self, message: &str);
    /// Sends a message to every online player.
    fn broadcast(&self, message: &str);
}

struct ConsoleSink<'a> {
    shared: &'a SharedState,
}

impl CommandSink for ConsoleSink<'_> {
    fn reply(&self, message: &str) {
        self.shared.log(2, message);
    }

    fn broadcast(&self, message: &str) {
        self.shared.log(2, message);
        self.shared.broadcast_system(message);
    }
}

struct PlayerSink<'a> {
    shared: &'a SharedState,
    player: u64,
}

impl CommandSink for PlayerSink<'_> {
    fn reply(&self, message: &str) {
        self.shared.send_message(self.player, message);
    }

    fn broadcast(&self, message: &str) {
        self.shared.log(2, message);
        self.shared.broadcast_system(message);
    }
}

/// Per-command view passed to handlers.
pub struct CommandContext<'a> {
    dispatcher: &'a CommandDispatcher,
    shared: &'a SharedState,
    source: &'a CommandSource,
    args: &'a str,
    raw_input: &'a str,
    sink: &'a dyn CommandSink,
}

impl<'a> CommandContext<'a> {
    /// Builds a command context.
    pub fn new(
        dispatcher: &'a CommandDispatcher,
        shared: &'a SharedState,
        source: &'a CommandSource,
        args: &'a str,
        raw_input: &'a str,
        sink: &'a dyn CommandSink,
    ) -> Self {
        Self {
            dispatcher,
            shared,
            source,
            args,
            raw_input,
            sink,
        }
    }

    /// Dispatcher handling this command.
    pub fn dispatcher(&self) -> &'a CommandDispatcher {
        self.dispatcher
    }

    /// Shared server state.
    pub fn shared(&self) -> &'a SharedState {
        self.shared
    }

    /// Origin of the command.
    pub fn source(&self) -> &'a CommandSource {
        self.source
    }

    /// Arguments following the command name.
    pub fn args(&self) -> &'a str {
        self.args
    }

    /// Original command line, including any leading `/` and whitespace.
    pub fn raw_input(&self) -> &'a str {
        self.raw_input
    }

    /// Sends a reply to the source.
    pub fn reply(&self, message: &str) {
        self.sink.reply(message);
    }

    /// Broadcasts a message to online players.
    pub fn broadcast(&self, message: &str) {
        self.sink.broadcast(message);
    }
}

type CommandHandler = Arc<dyn Fn(&CommandContext<'_>) -> CommandOutcome + Send + Sync>;

#[derive(Clone)]
struct CommandEntry {
    help: String,
    permission: String,
    handler: CommandHandler,
    plugin_owner: Option<CommandHandle>,
}

#[derive(Default)]
struct CommandRegistry {
    commands: BTreeMap<String, CommandEntry>,
    owners: HashMap<CommandHandle, Vec<String>>,
    next_owner: u64,
}

impl CommandRegistry {
    fn next_owner(&mut self) -> CommandHandle {
        loop {
            self.next_owner = self.next_owner.wrapping_add(1);
            if self.next_owner != 0 {
                return CommandHandle::from_raw(self.next_owner);
            }
        }
    }
}

/// Registry of built-in, embedder-provided and plugin commands.
///
/// Names are case-insensitive, may be prefixed with `/` and are stored in
/// sorted order so help output is stable. Registration uses interior
/// mutability so plugins can add commands while the server is running.
pub struct CommandDispatcher {
    registry: Mutex<CommandRegistry>,
}

impl Default for CommandDispatcher {
    fn default() -> Self {
        Self::new()
    }
}

impl CommandDispatcher {
    /// Creates a dispatcher with the built-in administration commands.
    pub fn new() -> Self {
        let dispatcher = Self {
            registry: Mutex::new(CommandRegistry::default()),
        };
        dispatcher
            .register_permission(
                "help",
                "help [command] - list commands or describe one",
                "axion.command.help",
                |ctx| {
                    let args = ctx.args();
                    if args.is_empty() {
                        let visible = ctx.dispatcher().visible_names(ctx.shared(), ctx.source());
                        ctx.reply(&format!("Commands: {}", visible.join(", ")));
                        ctx.reply("Use help <command> for details.");
                    } else if ctx
                        .dispatcher()
                        .visible_names(ctx.shared(), ctx.source())
                        .iter()
                        .any(|name| name == &normalize_name(args))
                    {
                        ctx.reply(
                            ctx.dispatcher()
                                .help(args)
                                .as_deref()
                                .unwrap_or("No help available"),
                        );
                    } else {
                        ctx.reply(&format!("No help for `{args}`"));
                    }
                    CommandOutcome::handled()
                },
            )
            .expect("help is a built-in command");
        dispatcher
            .register_permission(
                "health",
                "health - report health and core metrics",
                "axion.command.health",
                |ctx| {
                    let snapshot = ctx.shared().health().snapshot();
                    ctx.reply(&format!(
                        "health {} | tick {} | {:.1} TPS | {} players | uptime {} ms",
                        snapshot.health_line(),
                        snapshot.tick,
                        snapshot.tick_rate,
                        snapshot.connected_players,
                        snapshot.uptime_ms
                    ));
                    CommandOutcome::handled()
                },
            )
            .expect("health is a built-in command");
        dispatcher
            .register_permission(
                "log",
                "log [level] - show or change the log level",
                "axion.command.log",
                |ctx| {
                    let args = ctx.args();
                    if args.is_empty() {
                        ctx.reply(&format!(
                            "log level is {}",
                            ctx.shared().log_sink().min_level()
                        ));
                    } else if let Some(level) = LogLevel::parse(args) {
                        ctx.shared().log_sink().set_min_level(level);
                        ctx.reply(&format!("log level set to {level}"));
                    } else {
                        ctx.reply("Usage: log <error|warn|info|debug|trace>");
                    }
                    CommandOutcome::handled()
                },
            )
            .expect("log is a built-in command");
        dispatcher
            .register_permission(
                "list",
                "list - show online players",
                "axion.command.list",
                |ctx| {
                    let players = ctx.shared().players();
                    let mut names: Vec<String> = players
                        .iter()
                        .filter_map(|connection| {
                            connection.profile().map(|profile| profile.username)
                        })
                        .collect();
                    names.sort();
                    let suffix = if names.is_empty() {
                        String::new()
                    } else {
                        format!(": {}", names.join(", "))
                    };
                    ctx.reply(&format!(
                        "There are {}/{} players online{}",
                        names.len(),
                        ctx.shared().config().max_players,
                        suffix
                    ));
                    CommandOutcome::handled()
                },
            )
            .expect("list is a built-in command");
        dispatcher
            .register_permission(
                "say",
                "say <message> - broadcast a message",
                "axion.command.say",
                |ctx| {
                    if ctx.args().is_empty() {
                        ctx.reply("Usage: say <message>");
                    } else {
                        ctx.broadcast(&format!("[{}] {}", ctx.source().label(), ctx.args()));
                    }
                    CommandOutcome::handled()
                },
            )
            .expect("say is a built-in command");
        dispatcher
            .register_permission(
                "stop",
                "stop - save and stop the server gracefully",
                "axion.command.stop",
                |ctx| {
                    ctx.reply("Stopping server");
                    ctx.shared().stop();
                    CommandOutcome::stop()
                },
            )
            .expect("stop is a built-in command");
        dispatcher
            .register_permission(
                "tps",
                "tps - report tick and uptime",
                "axion.command.tps",
                |ctx| {
                    let tick = ctx.shared().tick();
                    let uptime = ctx.shared().uptime_ms();
                    let rate = if uptime == 0 {
                        0.0
                    } else {
                        tick as f64 * 1000.0 / uptime as f64
                    };
                    ctx.reply(&format!(
                        "tick {tick} | {rate:.1} TPS (target 20) | uptime {uptime} ms"
                    ));
                    CommandOutcome::handled()
                },
            )
            .expect("tps is a built-in command");
        dispatcher
            .register_permission(
                "kick",
                "kick <target> [reason] - disconnect a player",
                "axion.command.kick",
                |ctx| {
                    let mut parts = ctx.args().splitn(2, char::is_whitespace);
                    let Some(target) = parts.next().filter(|value| !value.is_empty()) else {
                        ctx.reply("Usage: kick <target> [reason]");
                        return CommandOutcome::handled();
                    };
                    let Some(connection) = ctx.shared().resolve_player(target) else {
                        ctx.reply(&format!("No player matching `{target}`"));
                        return CommandOutcome::handled();
                    };
                    let reason = parts.next().unwrap_or("").trim();
                    let reason = if reason.is_empty() {
                        format!("Kicked by {}", ctx.source().label())
                    } else {
                        sanitize_disconnect_reason(reason)
                    };
                    if ctx.shared().disconnect_player(connection.id, &reason) {
                        ctx.reply(&format!("Kicked {}", connection.id));
                    } else {
                        ctx.reply("Player disconnected before the kick was delivered");
                    }
                    CommandOutcome::handled()
                },
            )
            .expect("kick is a built-in command");
        dispatcher
            .register_permission(
                "op",
                "op <uuid> - grant operator (full permissions)",
                "axion.command.op",
                |ctx| {
                    let mut parts = ctx.args().splitn(2, char::is_whitespace);
                    let Some(uuid_text) = parts.next().filter(|value| !value.is_empty()) else {
                        ctx.reply("Usage: op <uuid>");
                        return CommandOutcome::handled();
                    };
                    let Some(uuid) = crate::auth::parse_player_uuid(uuid_text) else {
                        ctx.reply("Operator target must be a UUID");
                        return CommandOutcome::handled();
                    };
                    let level = 4;
                    let name = player_name_by_uuid(ctx.shared(), uuid)
                        .unwrap_or_else(|| format_uuid(uuid));
                    let result = ctx.shared().with_permissions(|permissions| {
                        permissions.set_operator(uuid, &name, level)
                    });
                    match result {
                        Ok(()) => ctx.reply(&format!("Opped {name}")),
                        Err(error) => ctx.reply(&format!("Could not save operator: {error}")),
                    }
                    CommandOutcome::handled()
                },
            )
            .expect("op is a built-in command");
        dispatcher
            .register_permission(
                "deop",
                "deop <uuid> - remove operator status",
                "axion.command.deop",
                |ctx| {
                    let Some(uuid_text) = ctx.args().split_whitespace().next() else {
                        ctx.reply("Usage: deop <uuid>");
                        return CommandOutcome::handled();
                    };
                    let Some(uuid) = crate::auth::parse_player_uuid(uuid_text) else {
                        ctx.reply("Operator target must be a UUID");
                        return CommandOutcome::handled();
                    };
                    let result = ctx
                        .shared()
                        .with_permissions(|permissions| permissions.remove_operator(uuid));
                    match result {
                        Ok(true) => ctx.reply(&format!("Deopped {}", format_uuid(uuid))),
                        Ok(false) => {
                            ctx.reply(&format!("{} was not an operator", format_uuid(uuid)))
                        }
                        Err(error) => ctx.reply(&format!("Could not save operator store: {error}")),
                    }
                    CommandOutcome::handled()
                },
            )
            .expect("deop is a built-in command");
        dispatcher
            .register_permission(
                "backup",
                "backup [list] - create a snapshot or list backups",
                "axion.command.backup",
                |ctx| {
                    let store = ctx.shared().backup_store();
                    if ctx.args().eq_ignore_ascii_case("list") {
                        match store.list() {
                            Ok(backups) if backups.is_empty() => ctx.reply("No backups found"),
                            Ok(backups) => {
                                let ids: Vec<String> =
                                    backups.iter().map(|backup| backup.id.clone()).collect();
                                ctx.reply(&format!("Backups: {}", ids.join(", ")));
                            }
                            Err(error) => ctx.reply(&format!("Could not list backups: {error}")),
                        }
                    } else if !ctx.args().is_empty() {
                        ctx.reply("Usage: backup [list]");
                    } else {
                        match store.create(ctx.shared().backup_keep()) {
                            Ok(backup) => ctx.reply(&format!(
                                "Backup {} created with {} files",
                                backup.id, backup.files
                            )),
                            Err(error) => ctx.reply(&format!("Could not create backup: {error}")),
                        }
                    }
                    CommandOutcome::handled()
                },
            )
            .expect("backup is a built-in command");
        dispatcher
            .register_permission(
                "restore",
                "restore <id> - restore a backup (server must be stopped)",
                "axion.command.restore",
                |ctx| {
                    let Some(id) = ctx.args().split_whitespace().next() else {
                        ctx.reply("Usage: restore <id>");
                        return CommandOutcome::handled();
                    };
                    let state = ctx.shared().lifecycle_state();
                    if !matches!(state, LifecycleState::Loading | LifecycleState::Stopped) {
                        ctx.reply("Stop the server before restoring a backup");
                        return CommandOutcome::handled();
                    }
                    match ctx.shared().backup_store().restore(id) {
                        Ok(files) => ctx.reply(&format!(
                            "Restored {files} files from {id}; restart to apply"
                        )),
                        Err(error) => ctx.reply(&format!("Could not restore backup: {error}")),
                    }
                    CommandOutcome::handled()
                },
            )
            .expect("restore is a built-in command");
        dispatcher
            .register_permission(
                "reload",
                "reload - apply safe config changes without a restart",
                "axion.command.reload",
                |ctx| {
                    match ctx.shared().reload_config() {
                        Ok(report) => ctx.reply(&report.summary()),
                        Err(error) => ctx.reply(&format!("Could not reload config: {error}")),
                    }
                    CommandOutcome::handled()
                },
            )
            .expect("reload is a built-in command");
        dispatcher
    }

    /// Registers a command with an explicit permission node.
    pub fn register_permission<F>(
        &self,
        name: impl Into<String>,
        help: impl Into<String>,
        permission: impl Into<String>,
        handler: F,
    ) -> Result<(), String>
    where
        F: Fn(&CommandContext<'_>) -> CommandOutcome + Send + Sync + 'static,
    {
        let name = normalize_name(&name.into());
        if name.is_empty() {
            return Err("command name must not be empty".to_owned());
        }
        let mut registry = self
            .registry
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        if registry.commands.contains_key(&name) {
            return Err(format!("command `{name}` is already registered"));
        }
        registry.commands.insert(
            name,
            CommandEntry {
                help: help.into(),
                permission: permission.into(),
                handler: Arc::new(handler),
                plugin_owner: None,
            },
        );
        Ok(())
    }

    /// Registers a new command; empty or duplicate names are rejected.
    ///
    /// Handlers may be registered by embedders after construction. The name is
    /// normalised to lowercase and a leading `/` is ignored.
    pub fn register<F>(
        &self,
        name: impl Into<String>,
        help: impl Into<String>,
        handler: F,
    ) -> Result<(), String>
    where
        F: Fn(&CommandContext<'_>) -> CommandOutcome + Send + Sync + 'static,
    {
        let name = name.into();
        let permission = format!("axion.command.{}", normalize_name(&name));
        self.register_permission(name, help, permission, handler)
    }

    /// Registers a plugin command as `namespace:name` plus a short alias.
    ///
    /// The short alias is rejected when a built-in or another plugin already
    /// owns that name, so plugins cannot shadow unnamespaced built-ins. The
    /// returned handle removes both names via [`Self::unregister_plugin`].
    pub fn register_plugin(
        &self,
        namespace: &str,
        name: &str,
        permission_node: &str,
        handler: PluginCommandHandler,
    ) -> Result<CommandHandle, String> {
        let namespace = validate_command_part(namespace, "namespace")?;
        let short_name = validate_command_part(name, "name")?;
        let permission_node = permission_node.trim();
        if permission_node.is_empty()
            || permission_node.len() > 128
            || permission_node.chars().any(char::is_whitespace)
        {
            return Err("permission node must be a non-empty whitespace-free string".to_owned());
        }
        let canonical = format!("{namespace}:{short_name}");
        let help = format!("{canonical} - plugin command");

        let wrapped: CommandHandler = Arc::new(move |ctx| {
            let invocation = CommandInvocation {
                source: match ctx.source() {
                    CommandSource::Console => PluginCommandSource::Console,
                    CommandSource::Player { player, name } => PluginCommandSource::Player {
                        player: *player,
                        name: name.clone(),
                    },
                },
                args: parse_command_args(ctx.args()),
                raw_input: ctx.raw_input().to_owned(),
            };
            let result: CommandResult = handler(&invocation);
            match result.status {
                CommandStatus::Handled => {
                    if let Some(reply) = result.reply {
                        ctx.reply(&reply);
                    }
                    CommandOutcome::handled()
                }
                CommandStatus::Unhandled => {
                    if let Some(reply) = result.reply {
                        ctx.reply(&reply);
                    }
                    CommandOutcome::unhandled()
                }
                CommandStatus::Error => {
                    ctx.reply(result.reply.as_deref().unwrap_or("Plugin command failed"));
                    ctx.shared()
                        .log(0, "plugin command handler reported an error");
                    CommandOutcome::handled()
                }
            }
        });

        let mut registry = self
            .registry
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        if registry.commands.contains_key(&canonical) {
            return Err(format!("command `{canonical}` is already registered"));
        }
        if registry.commands.contains_key(&short_name) {
            return Err(format!("command `{short_name}` is already registered"));
        }
        let handle = registry.next_owner();
        for name in [canonical.as_str(), short_name.as_str()] {
            registry.commands.insert(
                name.to_owned(),
                CommandEntry {
                    help: help.clone(),
                    permission: permission_node.to_owned(),
                    handler: Arc::clone(&wrapped),
                    plugin_owner: Some(handle),
                },
            );
        }
        registry.owners.insert(handle, vec![canonical, short_name]);
        Ok(handle)
    }

    /// Removes every name registered with [`Self::register_plugin`].
    pub fn unregister_plugin(&self, handle: CommandHandle) -> bool {
        let mut registry = self
            .registry
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        let Some(names) = registry.owners.remove(&handle) else {
            return false;
        };
        let mut removed = false;
        for name in names {
            if registry
                .commands
                .get(&name)
                .is_some_and(|entry| entry.plugin_owner == Some(handle))
            {
                registry.commands.remove(&name);
                removed = true;
            }
        }
        removed
    }

    /// Sorted command names.
    pub fn names(&self) -> Vec<String> {
        self.registry
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .commands
            .keys()
            .cloned()
            .collect()
    }

    /// Sorted command names visible to `source`.
    pub fn visible_names(&self, shared: &SharedState, source: &CommandSource) -> Vec<String> {
        self.registry
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .commands
            .iter()
            .filter(|(_, entry)| {
                shared
                    .has_permission(source, &entry.permission)
                    .is_allowed()
            })
            .map(|(name, _)| name.clone())
            .collect()
    }

    /// Help text for one command, if registered.
    pub fn help(&self, name: &str) -> Option<String> {
        self.registry
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .commands
            .get(&normalize_name(name))
            .map(|entry| entry.help.clone())
    }

    /// Executes a line using the default output destination for `source`.
    pub fn execute(
        &self,
        shared: &SharedState,
        input: &str,
        source: CommandSource,
    ) -> CommandOutcome {
        let sink: Box<dyn CommandSink + '_> = match &source {
            CommandSource::Console => Box::new(ConsoleSink { shared }),
            CommandSource::Player { player, .. } => Box::new(PlayerSink {
                shared,
                player: *player,
            }),
        };
        self.execute_with_sink(shared, input, &source, sink.as_ref())
    }

    /// Executes a line with an explicit output sink.
    pub fn execute_with_sink<'a>(
        &'a self,
        shared: &'a SharedState,
        input: &'a str,
        source: &'a CommandSource,
        sink: &'a dyn CommandSink,
    ) -> CommandOutcome {
        let line = input.trim();
        let line = line.strip_prefix('/').unwrap_or(line).trim_start();
        let (name, args) = match line.find(char::is_whitespace) {
            Some(index) => (&line[..index], line[index..].trim()),
            None => (line, ""),
        };
        if name.is_empty() {
            return CommandOutcome::unhandled();
        }
        let name = normalize_name(name);
        let entry = self
            .registry
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .commands
            .get(&name)
            .cloned();
        let Some(entry) = entry else {
            let context = CommandContext::new(self, shared, source, args, input, sink);
            context.reply(&format!(
                "Unknown command `{name}`. Type `help` for available commands."
            ));
            audit_command(
                shared,
                source,
                &name,
                args,
                PermissionDecision::MissingNode,
                "unknown-command",
            );
            return CommandOutcome::unhandled();
        };
        // The permission check happens before the handler can produce side
        // effects, including for plugin-registered commands.
        let decision = shared.has_permission(source, &entry.permission);
        let context = CommandContext::new(self, shared, source, args, input, sink);
        if !decision.is_allowed() {
            context.reply(&format!(
                "You do not have permission to use `{name}`: {}",
                decision.message()
            ));
            audit_command(shared, source, &name, args, decision, "denied");
            return CommandOutcome::unhandled();
        }
        let outcome = (entry.handler)(&context);
        audit_command(
            shared,
            source,
            &name,
            args,
            decision,
            outcome.result_label(),
        );
        outcome
    }
}

impl CommandRegistrar for CommandDispatcher {
    fn register(
        &self,
        namespace: &str,
        name: &str,
        permission_node: &str,
        handler: PluginCommandHandler,
    ) -> Result<CommandHandle, String> {
        self.register_plugin(namespace, name, permission_node, handler)
    }

    fn unregister(&self, handle: CommandHandle) -> bool {
        self.unregister_plugin(handle)
    }
}

/// Validates a plugin namespace or command name component.
fn validate_command_part(value: &str, label: &str) -> Result<String, String> {
    let value = normalize_name(value);
    if value.is_empty() || value.len() > 64 {
        return Err(format!("{label} must be 1..=64 characters"));
    }
    if !value
        .bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'.' | b'-'))
    {
        return Err(format!("{label} may only contain [a-z0-9_.-]"));
    }
    Ok(value)
}

fn audit_command(
    shared: &SharedState,
    source: &CommandSource,
    command: &str,
    args: &str,
    decision: PermissionDecision,
    result: &str,
) {
    let (uuid, name) = match source {
        CommandSource::Console => (None, "CONSOLE".to_owned()),
        CommandSource::Player { player, name } => {
            (shared.player_uuid(*player).map(format_uuid), name.clone())
        }
    };
    let entry = AuditEntry::new(
        &name_of_source(source),
        uuid,
        &name,
        command,
        args,
        decision,
        result,
    );
    shared.audit_action(&entry);
}

fn name_of_source(source: &CommandSource) -> &'static str {
    match source {
        CommandSource::Console => "console",
        CommandSource::Player { .. } => "player",
    }
}

fn player_name_by_uuid(shared: &SharedState, uuid: [u8; 16]) -> Option<String> {
    shared.players().into_iter().find_map(|connection| {
        connection
            .profile()
            .and_then(|profile| (profile.uuid == uuid).then_some(profile.username))
    })
}

fn normalize_name(name: &str) -> String {
    name.trim().trim_start_matches('/').to_ascii_lowercase()
}

fn forward_lines<R: BufRead>(reader: R, tx: &mpsc::Sender<String>, shared: &SharedState) {
    for line in reader.lines() {
        match line {
            Ok(line) => {
                if tx.send(line).is_err() {
                    break;
                }
            }
            Err(error) => {
                shared.log(1, &format!("console read failed: {error}"));
                break;
            }
        }
    }
    // EOF (for example a redirected or piped stdin) is not a shutdown request.
}

/// Spawns the stdin watcher and the console command loop on separate threads.
pub(crate) fn spawn_console(shared: Arc<SharedState>) {
    let (tx, rx) = mpsc::channel::<String>();
    let watcher_shared = Arc::clone(&shared);
    let _ = thread::Builder::new()
        .name("axion-stdin".to_owned())
        .spawn(move || {
            let stdin = io::stdin();
            forward_lines(stdin.lock(), &tx, &watcher_shared);
        });
    let _ = thread::Builder::new()
        .name("axion-console".to_owned())
        .spawn(move || {
            while let Ok(line) = rx.recv() {
                let outcome = shared.dispatch_command(&line, CommandSource::Console);
                if outcome.stop {
                    break;
                }
            }
        });
}

/// Installs `SIGHUP`, `SIGINT` and `SIGTERM` handlers.
///
/// Handlers only set atomics; a normal `axion-signals` thread performs safe
/// reloads, graceful stops and any forced exit. On non-Unix targets this is a
/// no-op.
pub fn install_signal_handlers() -> io::Result<()> {
    #[cfg(unix)]
    {
        install_one(SIGHUP)?;
        install_one(SIGINT)?;
        install_one(SIGTERM)?;
    }
    Ok(())
}

#[cfg(unix)]
fn install_one(signal_number: c_int) -> io::Result<()> {
    // SAFETY: `signal` installs a plain C ABI function pointer with no captured
    // state; the handler below only performs atomic stores.
    let previous = unsafe { signal(signal_number, signal_handler) };
    if previous == usize::MAX {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

#[cfg(unix)]
extern "C" {
    fn signal(signal_number: c_int, handler: extern "C" fn(c_int)) -> usize;
}

#[cfg(unix)]
extern "C" fn signal_handler(signal_number: c_int) {
    record_signal(signal_number as i32);
}

fn record_signal(signal_number: i32) {
    if signal_number == RELOAD_SIGNAL {
        RELOAD_REQUESTED.store(true, Ordering::SeqCst);
        return;
    }
    LAST_SIGNAL.store(signal_number, Ordering::SeqCst);
    let first = !SHUTDOWN_REQUESTED.swap(true, Ordering::SeqCst);
    if !first {
        FORCE_EXIT_REQUESTED.store(true, Ordering::SeqCst);
    }
}

/// Whether a termination signal requested graceful shutdown.
pub fn shutdown_requested() -> bool {
    SHUTDOWN_REQUESTED.load(Ordering::SeqCst)
}

/// Whether `SIGHUP` requested a safe configuration reload.
pub fn reload_requested() -> bool {
    RELOAD_REQUESTED.load(Ordering::SeqCst)
}

/// Clears a pending reload request and returns whether one was pending.
fn consume_reload_request() -> bool {
    RELOAD_REQUESTED.swap(false, Ordering::SeqCst)
}

/// Whether a second signal requested an immediate exit.
pub fn force_exit_requested() -> bool {
    FORCE_EXIT_REQUESTED.load(Ordering::SeqCst)
}

/// Number of the most recent termination signal, if any.
pub fn last_signal() -> Option<i32> {
    match LAST_SIGNAL.load(Ordering::SeqCst) {
        0 => None,
        number => Some(number),
    }
}

/// Forces process exit if a second signal was recorded.
///
/// Called from the runtime thread so a forced exit is not delayed by the
/// watcher's polling interval. The signal handler itself stays atomic-only.
pub(crate) fn force_exit_if_requested() {
    if force_exit_requested() {
        let number = last_signal().unwrap_or(0);
        eprintln!("[signal] second signal {number}; forcing exit");
        let _ = io::stdout().flush();
        let _ = io::stderr().flush();
        std::process::exit(128 + number);
    }
}

/// Spawns the thread that turns signal flags into server actions.
pub(crate) fn spawn_signal_watcher(shared: Arc<SharedState>) {
    let _ = thread::Builder::new()
        .name("axion-signals".to_owned())
        .spawn(move || loop {
            force_exit_if_requested();
            if consume_reload_request() {
                match shared.reload_config() {
                    Ok(report) => shared.log(2, &format!("[signal] {}", report.summary())),
                    Err(error) => shared.log(0, &format!("[signal] config reload failed: {error}")),
                }
            }
            if shutdown_requested() {
                shared.stop();
            }
            if shared.lifecycle_state() == LifecycleState::Stopped {
                break;
            }
            thread::sleep(Duration::from_millis(10));
        });
}

#[cfg(test)]
fn reset_signal_flags() {
    SHUTDOWN_REQUESTED.store(false, Ordering::SeqCst);
    FORCE_EXIT_REQUESTED.store(false, Ordering::SeqCst);
    RELOAD_REQUESTED.store(false, Ordering::SeqCst);
    LAST_SIGNAL.store(0, Ordering::SeqCst);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::state::{ClientState, Connection, PlayerProfile};
    use axion_api::{EventControl, EventPayload};
    use std::net::{TcpListener, TcpStream};
    use std::sync::Mutex;

    #[derive(Default)]
    struct RecordingSink {
        replies: Arc<Mutex<Vec<String>>>,
        broadcasts: Arc<Mutex<Vec<String>>>,
    }

    impl RecordingSink {
        fn new() -> Self {
            Self::default()
        }

        fn replies(&self) -> Vec<String> {
            self.replies.lock().unwrap().clone()
        }

        fn broadcasts(&self) -> Vec<String> {
            self.broadcasts.lock().unwrap().clone()
        }

        fn clear_replies(&self) {
            self.replies.lock().unwrap().clear();
        }
    }

    impl CommandSink for RecordingSink {
        fn reply(&self, message: &str) {
            self.replies.lock().unwrap().push(message.to_owned());
        }

        fn broadcast(&self, message: &str) {
            self.broadcasts.lock().unwrap().push(message.to_owned());
        }
    }

    fn shared() -> Arc<SharedState> {
        let mut config = crate::ServerConfig::default();
        config.audit_log = false;
        let nonce = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        config.data_root =
            std::env::temp_dir().join(format!("axion-console-test-{}-{nonce}", std::process::id()));
        SharedState::new(config)
    }

    fn tcp_pair() -> (TcpStream, TcpStream) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let peer = TcpStream::connect(address).unwrap();
        let (server, _) = listener.accept().unwrap();
        (server, peer)
    }

    #[test]
    fn builtins_are_registered_and_help_lists_them() {
        let dispatcher = CommandDispatcher::new();
        assert_eq!(
            dispatcher
                .names()
                .iter()
                .map(String::as_str)
                .collect::<Vec<_>>(),
            vec![
                "backup", "deop", "health", "help", "kick", "list", "log", "op", "reload",
                "restore", "say", "stop", "tps",
            ]
        );
        let shared = shared();
        let sink = RecordingSink::new();
        let source = CommandSource::Console;
        let outcome = dispatcher.execute_with_sink(&shared, "help", &source, &sink);
        assert_eq!(outcome, CommandOutcome::handled());
        assert!(sink.replies()[0].contains(
            "backup, deop, health, help, kick, list, log, op, reload, restore, say, stop, tps",
        ));
        assert!(sink.replies()[1].contains("help <command>"));
    }

    #[test]
    fn help_describes_a_single_command() {
        let dispatcher = CommandDispatcher::new();
        let shared = shared();
        let sink = RecordingSink::new();
        let source = CommandSource::Console;
        dispatcher.execute_with_sink(&shared, "help SAY", &source, &sink);
        assert_eq!(
            sink.replies(),
            vec!["say <message> - broadcast a message".to_owned()]
        );
    }

    #[test]
    fn log_command_changes_the_sink_level() {
        let dispatcher = CommandDispatcher::new();
        let shared = shared();
        let sink = RecordingSink::new();
        let source = CommandSource::Console;
        dispatcher.execute_with_sink(&shared, "log", &source, &sink);
        assert_eq!(sink.replies(), vec!["log level is INFO".to_owned()]);
        assert_eq!(
            shared.log_sink().min_level(),
            crate::observability::LogLevel::Info
        );

        sink.clear_replies();
        dispatcher.execute_with_sink(&shared, "/log DEBUG", &source, &sink);
        assert_eq!(sink.replies(), vec!["log level set to DEBUG".to_owned()]);
        assert_eq!(
            shared.log_sink().min_level(),
            crate::observability::LogLevel::Debug
        );
    }

    #[test]
    fn health_command_reports_a_snapshot() {
        let dispatcher = CommandDispatcher::new();
        let shared = shared();
        let sink = RecordingSink::new();
        let source = CommandSource::Console;
        dispatcher.execute_with_sink(&shared, "health", &source, &sink);
        assert_eq!(sink.replies().len(), 1);
        assert!(sink.replies()[0].starts_with("health ok | tick 0"));
    }

    #[test]
    fn say_broadcasts_with_the_source_label() {
        let dispatcher = CommandDispatcher::new();
        let shared = shared();
        let sink = RecordingSink::new();
        let source = CommandSource::Console;
        let outcome = dispatcher.execute_with_sink(&shared, "/say hello world", &source, &sink);
        assert_eq!(outcome, CommandOutcome::handled());
        assert_eq!(sink.broadcasts(), vec!["[CONSOLE] hello world".to_owned()]);
        assert!(sink.replies().is_empty());
    }

    #[test]
    fn player_commands_are_permission_filtered_before_side_effects() {
        let dispatcher = CommandDispatcher::new();
        let shared = shared();
        let sink = RecordingSink::new();
        let source = CommandSource::Player {
            player: 7,
            name: "Alex".to_owned(),
        };
        let outcome = dispatcher.execute_with_sink(&shared, "say hello", &source, &sink);
        assert_eq!(outcome, CommandOutcome::unhandled());
        assert!(sink.broadcasts().is_empty());
        assert!(sink.replies()[0].contains("do not have permission"));

        sink.clear_replies();
        let outcome = dispatcher.execute_with_sink(&shared, "tps", &source, &sink);
        assert_eq!(outcome, CommandOutcome::handled());
        assert!(sink.replies()[0].contains("TPS (target 20)"));
        assert_eq!(
            dispatcher
                .visible_names(&shared, &source)
                .iter()
                .map(String::as_str)
                .collect::<Vec<_>>(),
            vec!["health", "help", "list", "tps"]
        );
    }

    #[test]
    fn op_grants_nodes_and_deop_revokes_them() {
        let dispatcher = CommandDispatcher::new();
        let shared = shared();
        let sink = RecordingSink::new();
        let source = CommandSource::Console;
        let uuid = "f84c6a79-5795-4618-b8a5-c6f838b1f0d8";
        let parsed_uuid = crate::auth::parse_player_uuid(uuid).unwrap();
        let (socket, peer) = tcp_pair();
        let connection =
            Arc::new(Connection::new(socket, "127.0.0.1:2".parse().unwrap(), 1).unwrap());
        connection.set_state(ClientState::Play);
        connection.set_profile(PlayerProfile {
            username: "Alex".to_owned(),
            uuid: parsed_uuid,
            entity_id: 1,
        });
        shared.add_player(Arc::clone(&connection));
        let player = CommandSource::Player {
            player: 1,
            name: "Alex".to_owned(),
        };
        assert_eq!(
            shared.has_permission(&player, "axion.command.say"),
            crate::permissions::PermissionDecision::MissingNode
        );
        dispatcher.execute_with_sink(&shared, &format!("op {uuid} 1"), &source, &sink);
        assert_eq!(
            shared.has_permission(&player, "axion.command.say"),
            crate::permissions::PermissionDecision::Allowed
        );
        let outcome = dispatcher.execute_with_sink(&shared, "say hello", &player, &sink);
        assert_eq!(outcome, CommandOutcome::handled());
        dispatcher.execute_with_sink(&shared, &format!("deop {uuid}"), &source, &sink);
        assert_eq!(
            shared.has_permission(&player, "axion.command.say"),
            crate::permissions::PermissionDecision::MissingNode
        );
        shared.remove_player(1);
        connection.close();
        drop(peer);
    }

    #[test]
    fn list_reports_online_players() {
        let dispatcher = CommandDispatcher::new();
        let shared = shared();
        let (socket, peer) = tcp_pair();
        let connection =
            Arc::new(Connection::new(socket, "127.0.0.1:1".parse().unwrap(), 1).unwrap());
        connection.set_state(ClientState::Play);
        connection.set_profile(PlayerProfile {
            username: "Alex".to_owned(),
            uuid: [1; 16],
            entity_id: 1,
        });
        shared.add_player(Arc::clone(&connection));

        let sink = RecordingSink::new();
        let source = CommandSource::Console;
        dispatcher.execute_with_sink(&shared, "list", &source, &sink);
        assert_eq!(
            sink.replies(),
            vec!["There are 1/20 players online: Alex".to_owned()]
        );

        shared.remove_player(1);
        connection.close();
        drop(peer);
    }

    #[test]
    fn stop_requests_shutdown_and_is_reported_to_the_source() {
        let dispatcher = CommandDispatcher::new();
        let shared = shared();
        shared
            .transition_lifecycle(LifecycleState::Starting)
            .unwrap();
        shared
            .transition_lifecycle(LifecycleState::Running)
            .unwrap();
        let sink = RecordingSink::new();
        let source = CommandSource::Console;
        let outcome = dispatcher.execute_with_sink(&shared, "stop", &source, &sink);
        assert_eq!(outcome, CommandOutcome::stop());
        assert_eq!(sink.replies(), vec!["Stopping server".to_owned()]);
        assert!(!shared.running());
        assert_eq!(shared.lifecycle_state(), LifecycleState::Stopping);
    }

    #[test]
    fn tps_accepts_a_slash_and_mixed_case() {
        let dispatcher = CommandDispatcher::new();
        let shared = shared();
        shared
            .transition_lifecycle(LifecycleState::Starting)
            .unwrap();
        shared
            .transition_lifecycle(LifecycleState::Running)
            .unwrap();
        let sink = RecordingSink::new();
        let source = CommandSource::Console;
        let outcome = dispatcher.execute_with_sink(&shared, "  /TPS  ", &source, &sink);
        assert_eq!(outcome, CommandOutcome::handled());
        assert!(sink.replies()[0].contains("TPS (target 20)"));
    }

    #[test]
    fn backup_and_restore_commands_respect_lifecycle() {
        let dispatcher = CommandDispatcher::new();
        let shared = shared();
        let sink = RecordingSink::new();
        let source = CommandSource::Console;
        let outcome = dispatcher.execute_with_sink(&shared, "backup", &source, &sink);
        assert_eq!(outcome, CommandOutcome::handled());
        assert!(sink.replies()[0].contains("Backup "));

        sink.clear_replies();
        dispatcher.execute_with_sink(&shared, "backup list", &source, &sink);
        assert!(sink.replies()[0].contains("Backups:"));

        let id = shared.backup_store().list().unwrap()[0].id.clone();
        sink.clear_replies();
        dispatcher.execute_with_sink(&shared, &format!("restore {id}"), &source, &sink);
        assert!(sink.replies()[0].contains("Restored 0 files"));

        shared
            .transition_lifecycle(LifecycleState::Starting)
            .unwrap();
        shared
            .transition_lifecycle(LifecycleState::Running)
            .unwrap();
        sink.clear_replies();
        dispatcher.execute_with_sink(&shared, &format!("restore {id}"), &source, &sink);
        assert!(sink.replies()[0].contains("Stop the server"));
    }

    #[test]
    fn reload_command_applies_safe_config() {
        let dispatcher = CommandDispatcher::new();
        let shared = shared();
        let root = shared.config().data_root.clone();
        std::fs::create_dir_all(&root).unwrap();
        let path = root.join("server.toml");
        std::fs::write(&path, "motd = \"Reloaded\"\n").unwrap();
        shared.set_config_path(&path);
        let sink = RecordingSink::new();
        let source = CommandSource::Console;
        let outcome = dispatcher.execute_with_sink(&shared, "reload", &source, &sink);
        assert_eq!(outcome, CommandOutcome::handled());
        assert!(sink.replies()[0].starts_with("configuration reloaded"));
        assert_eq!(shared.motd(), "Reloaded");
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn unknown_commands_are_reported_without_being_handled() {
        let dispatcher = CommandDispatcher::new();
        let shared = shared();
        let sink = RecordingSink::new();
        let source = CommandSource::Console;
        let outcome = dispatcher.execute_with_sink(&shared, "/nope arg", &source, &sink);
        assert_eq!(outcome, CommandOutcome::unhandled());
        assert!(sink.replies()[0].contains("Unknown command `nope`"));
    }

    #[test]
    fn registrations_reject_duplicates_and_use_the_same_dispatcher() {
        let dispatcher = CommandDispatcher::new();
        assert_eq!(
            dispatcher.register("HELP", "duplicate", |_| CommandOutcome::handled()),
            Err("command `help` is already registered".to_owned())
        );
        assert_eq!(
            dispatcher.register("   ", "empty", |_| CommandOutcome::handled()),
            Err("command name must not be empty".to_owned())
        );
        dispatcher
            .register("pingpong", "pingpong - custom", |ctx| {
                ctx.reply("pong");
                CommandOutcome::handled()
            })
            .unwrap();
        let shared = shared();
        let sink = RecordingSink::new();
        let source = CommandSource::Console;
        let outcome = dispatcher.execute_with_sink(&shared, "/PingPong", &source, &sink);
        assert_eq!(outcome, CommandOutcome::handled());
        assert_eq!(sink.replies(), vec!["pong".to_owned()]);
    }

    #[test]
    fn plugin_commands_are_namespaced_and_permission_checked() {
        let dispatcher = CommandDispatcher::new();
        let shared = shared();
        let seen = Arc::new(Mutex::new(Vec::new()));
        let handler_seen = Arc::clone(&seen);
        let handle = dispatcher
            .register_plugin(
                "demo",
                "ping",
                "axion.command.demo.ping",
                Arc::new(move |invocation| {
                    handler_seen.lock().unwrap().push(invocation.clone());
                    CommandResult::handled_with("pong")
                }),
            )
            .unwrap();
        let names = dispatcher.names();
        assert!(names.iter().any(|name| name == "demo:ping"));
        assert!(names.iter().any(|name| name == "ping"));

        let noop = || Arc::new(|_: &CommandInvocation| CommandResult::handled());
        assert!(dispatcher
            .register_plugin("demo", "ping", "axion.command.demo.ping", noop())
            .is_err());
        assert!(dispatcher
            .register_plugin("", "empty-namespace", "axion.command.empty", noop())
            .is_err());
        assert!(dispatcher
            .register_plugin("demo", "help", "axion.command.shadow", noop())
            .is_err());

        let sink = RecordingSink::new();
        let console = CommandSource::Console;
        let raw = "/demo:PING one \"two words\"";
        assert_eq!(
            dispatcher.execute_with_sink(&shared, raw, &console, &sink),
            CommandOutcome::handled()
        );
        assert_eq!(sink.replies(), vec!["pong".to_owned()]);
        let invocations = seen.lock().unwrap();
        assert_eq!(invocations.len(), 1);
        assert_eq!(invocations[0].source, PluginCommandSource::Console);
        assert_eq!(invocations[0].args, ["one", "two words"]);
        assert_eq!(invocations[0].raw_input, raw);
        drop(invocations);

        seen.lock().unwrap().clear();
        sink.clear_replies();
        let guest = CommandSource::Player {
            player: 99,
            name: "Guest".to_owned(),
        };
        assert_eq!(
            dispatcher.execute_with_sink(&shared, "/ping", &guest, &sink),
            CommandOutcome::unhandled()
        );
        assert!(sink.replies()[0].contains("do not have permission"));
        assert!(seen.lock().unwrap().is_empty());

        assert!(dispatcher.unregister_plugin(handle));
        let names = dispatcher.names();
        assert!(!names.iter().any(|name| name == "demo:ping"));
        assert!(!names.iter().any(|name| name == "ping"));
        assert!(!dispatcher.unregister_plugin(handle));
    }

    #[test]
    fn plugin_command_results_map_to_dispatcher_outcomes() {
        let dispatcher = CommandDispatcher::new();
        let shared = shared();
        let sink = RecordingSink::new();
        let source = CommandSource::Console;
        dispatcher
            .register_plugin(
                "status",
                "done",
                "axion.command.status.done",
                Arc::new(|_| CommandResult::handled_with("done")),
            )
            .unwrap();
        dispatcher
            .register_plugin(
                "status",
                "skip",
                "axion.command.status.skip",
                Arc::new(|_| CommandResult::unhandled()),
            )
            .unwrap();
        dispatcher
            .register_plugin(
                "status",
                "fail",
                "axion.command.status.fail",
                Arc::new(|_| CommandResult::error("boom")),
            )
            .unwrap();

        assert_eq!(
            dispatcher.execute_with_sink(&shared, "status:done", &source, &sink),
            CommandOutcome::handled()
        );
        sink.clear_replies();
        assert_eq!(
            dispatcher.execute_with_sink(&shared, "status:skip", &source, &sink),
            CommandOutcome::unhandled()
        );
        sink.clear_replies();
        assert_eq!(
            dispatcher.execute_with_sink(&shared, "status:fail", &source, &sink),
            CommandOutcome::handled()
        );
        assert_eq!(sink.replies(), vec!["boom".to_owned()]);
    }

    #[test]
    fn piped_lines_are_forwarded_to_the_command_loop() {
        let shared = shared();
        let (tx, rx) = mpsc::channel();
        let input = CursorLike("help\nstop\n");
        forward_lines(input, &tx, &shared);
        drop(tx);
        let lines: Vec<String> = rx.into_iter().collect();
        assert_eq!(lines, vec!["help".to_owned(), "stop".to_owned()]);
    }

    // Cursor-like reader without a dependency on `std::io::Cursor` naming.
    struct CursorLike(&'static str);

    impl BufRead for CursorLike {
        fn fill_buf(&mut self) -> io::Result<&[u8]> {
            Ok(self.0.as_bytes())
        }

        fn consume(&mut self, amount: usize) {
            self.0 = &self.0[amount..];
        }
    }

    impl io::Read for CursorLike {
        fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
            let count = buffer.len().min(self.0.len());
            buffer[..count].copy_from_slice(&self.0.as_bytes()[..count]);
            self.0 = &self.0[count..];
            Ok(count)
        }
    }

    #[test]
    fn signal_handler_only_records_atomics() {
        reset_signal_flags();
        record_signal(RELOAD_SIGNAL);
        assert!(reload_requested());
        assert!(!shutdown_requested());
        assert_eq!(last_signal(), None);
        reset_signal_flags();
        record_signal(2);
        assert!(shutdown_requested());
        assert!(!force_exit_requested());
        assert_eq!(last_signal(), Some(2));
        record_signal(15);
        assert!(force_exit_requested());
        assert_eq!(last_signal(), Some(15));
        reset_signal_flags();
        assert!(!shutdown_requested());
        assert!(!force_exit_requested());
        assert!(!reload_requested());
        assert_eq!(last_signal(), None);
    }

    #[test]
    fn lifecycle_errors_can_be_observed_by_event_handlers() {
        let shared = shared();
        let seen = Arc::new(Mutex::new(Vec::new()));
        let sink = Arc::clone(&seen);
        let _subscription = shared.events().subscribe(
            axion_api::EVENT_SERVER_STOPPING,
            0,
            move |_: &EventPayload, _: &mut EventControl| {
                sink.lock().unwrap().push("stopping");
            },
        );
        shared
            .transition_lifecycle(LifecycleState::Starting)
            .unwrap();
        shared
            .transition_lifecycle(LifecycleState::Running)
            .unwrap();
        shared.stop();
        assert_eq!(*seen.lock().unwrap(), vec!["stopping"]);
        assert!(shared
            .lifecycle()
            .transition(LifecycleState::Running)
            .is_err());
    }
}
