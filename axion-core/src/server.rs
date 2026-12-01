//! TCP accept loop, protocol state machine, tick loop and startup diagnostics.

use std::fmt;
use std::fmt::Write as _;
use std::fs::File;
use std::io::{self, Read};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::Path;
use std::sync::Arc;
use std::thread;
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use axion_api::{
    Plugin, EVENT_PACKET_INBOUND, EVENT_PLAYER_JOIN, EVENT_PLAYER_LEAVE, EVENT_TICK_END,
    EVENT_TICK_START,
};
use axion_protocol::crypto::constant_time_eq;
use axion_protocol::nbt::text;
use axion_protocol::packets::{self, LoginProperty, TabEntry};
use axion_protocol::registries::registries;
use axion_protocol::{offline_uuid, pseudo_uuid_v4};

use crate::auth::verify_session;
use crate::config::atomic_write;
use crate::console::{
    force_exit_if_requested, install_signal_handlers, spawn_console, spawn_signal_watcher,
    CommandSource,
};
use crate::metrics_endpoint;
use crate::observability::HealthStatus;
use crate::persistence::{
    load_player, prepare_data_paths as prepare_persistent_paths, record_from_connection,
    save_player, PlayerRecord,
};
use crate::player::{is_finite_position, normalize_yaw, GameMode};
use crate::plugins::PluginManager;
use crate::security::ConnectionPermit;
use crate::state::{
    inbound_kind, sanitize_chat_text, ClientSettings, ClientState, Connection, LifecycleError,
    LifecycleState, ReadOutcome, SharedState,
};
use crate::watchdog::{spawn as spawn_watchdog, ClientTaskPhase, TickPhase, Watchdog};
use crate::world::{ChunkColumn, ChunkKey, Dimension};
use crate::ServerConfig;

const TICK_DURATION: Duration = Duration::from_millis(50);
/// Maximum number of pending connections handled in one accept-loop pass.
///
/// A steady flood can fill this budget every pass, but the run loop still
/// reaches the tick scheduler, reaping and reload checks after each pass.
const MAX_ACCEPTS_PER_PASS: usize = 64;
/// Maximum logical ticks executed in one run-loop pass.
///
/// Larger backlogs are logged and resynchronised instead of being replayed, so
/// a stalled process cannot turn into a long busy-spinning catch-up burst.
const MAX_CATCHUP_TICKS: usize = 4;
/// Minimum spacing between repeated accept/tick warning logs.
const WARNING_LOG_INTERVAL: Duration = Duration::from_secs(1);
const OVERWORLD_SEA_LEVEL: i32 = 63;
const VANILLA_HASHED_SEED: i64 = -2_885_373_439_924_820_622;
const SURVIVAL_GAMEMODE: i8 = 0;
const PREVIOUS_GAMEMODE: u8 = 0;
/// Largest positional change accepted in one tick before resynchronising.
///
/// The bound is intentionally generous: 64 blocks per 50 ms tick leaves ample
/// headroom for vehicles and latency bursts while bounding teleport hacks.
const MAX_MOVEMENT_PER_TICK: f64 = 64.0;

// Configuration-state serverbound packet ids from protocol 777. These stay
// local until the protocol crate's generated mapping is merged; the values are
// pinned by `data/26.3/protocol.json`.
const CONFIG_COOKIE_RESPONSE: u32 = 0x01;
const CONFIG_CUSTOM_PAYLOAD: u32 = 0x02;
const CONFIG_PONG: u32 = 0x05;
const CONFIG_RESOURCE_PACK_RECEIVE: u32 = 0x06;
const CONFIG_CUSTOM_CLICK_ACTION: u32 = 0x08;
const CONFIG_ACCEPT_CODE_OF_CONDUCT: u32 = 0x09;
const PLAY_SETTINGS: u32 = 0x0e;
const LEVEL_CHUNKS_LOAD_START: u8 = 13;

/// Successful process exit.
pub const EXIT_OK: u8 = 0;
/// Generic I/O or lifecycle failure.
pub const EXIT_IO: u8 = 1;
/// Invalid configuration (reserved for the configuration owner in §5).
pub const EXIT_CONFIG: u8 = 2;
/// Listener bind or configuration failure.
pub const EXIT_BIND: u8 = 3;
/// Fatal plugin load failure.
pub const EXIT_PLUGIN: u8 = 4;
/// Missing or unusable data path.
pub const EXIT_DATA: u8 = 5;
/// Smoke/gate failure (reserved for the tooling owner in §4).
pub const EXIT_SMOKE: u8 = 6;

/// Class of a startup failure.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StartupFailure {
    /// Listener could not be bound.
    Bind,
    /// One or more plugins failed to load.
    Plugin,
    /// A required data directory was missing or unusable.
    Data,
    /// Configuration was rejected.
    Config,
    /// Generic I/O or lifecycle failure.
    Io,
}

impl StartupFailure {
    /// Stable process exit code for this failure class.
    pub const fn code(self) -> u8 {
        match self {
            Self::Bind => EXIT_BIND,
            Self::Plugin => EXIT_PLUGIN,
            Self::Data => EXIT_DATA,
            Self::Config => EXIT_CONFIG,
            Self::Io => EXIT_IO,
        }
    }
}

/// Failure returned by [`Server::run`] with an actionable message and a stable
/// exit code for `axion-server`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StartupError {
    /// Process exit code to use.
    pub code: u8,
    /// Failure category.
    pub failure: StartupFailure,
    /// Human-readable diagnostic including a suggested fix.
    pub message: String,
}

impl StartupError {
    /// Builds a bind failure with a hint tailored to the OS error.
    pub fn bind(address: SocketAddr, error: &io::Error) -> Self {
        use io::ErrorKind::*;
        let hint = match error.kind() {
            AddrInUse => format!(
                "port {} is already in use; set another `port` in server.toml or stop the process listening on {address}",
                address.port()
            ),
            PermissionDenied => format!(
                "binding {address} was denied; use a port >= 1024 or grant this process permission"
            ),
            AddrNotAvailable => {
                format!("{address} is not local; fix `bind` in server.toml")
            }
            _ => format!("check `bind` and `port` in server.toml"),
        };
        Self {
            code: EXIT_BIND,
            failure: StartupFailure::Bind,
            message: format!("could not bind {address}: {error}; {hint}"),
        }
    }

    /// Builds a plugin load failure listing every rejected file.
    pub fn plugin(errors: &[String]) -> Self {
        Self {
            code: EXIT_PLUGIN,
            failure: StartupFailure::Plugin,
            message: format!(
                "plugin load failed: {}; fix or remove the failing .so file(s) and restart",
                errors.join("; ")
            ),
        }
    }

    /// Builds a data-path failure with the affected path and suggested fix.
    pub fn data(path: &Path, action: &str, detail: &str) -> Self {
        Self {
            code: EXIT_DATA,
            failure: StartupFailure::Data,
            message: format!(
                "data path {} {action} failed: {detail}; fix `plugins-dir` in server.toml and check directory permissions",
                path.display()
            ),
        }
    }

    /// Wraps an uncategorised I/O error.
    pub fn io(error: &io::Error) -> Self {
        Self {
            code: EXIT_IO,
            failure: StartupFailure::Io,
            message: format!("I/O failure: {error}; check server logs and file permissions"),
        }
    }
}

impl fmt::Display for StartupError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} (axion exit code {})", self.message, self.code)
    }
}

impl std::error::Error for StartupError {}

impl From<io::Error> for StartupError {
    fn from(error: io::Error) -> Self {
        Self::io(&error)
    }
}

impl From<LifecycleError> for StartupError {
    fn from(error: LifecycleError) -> Self {
        Self {
            code: EXIT_IO,
            failure: StartupFailure::Io,
            message: format!("startup aborted: {error}"),
        }
    }
}

/// Join handle and socket for one client task.
struct ClientTaskHandle {
    connection: Arc<Connection>,
    handle: JoinHandle<()>,
}

/// A connection that passed admission but has not been given a task yet.
struct AcceptedClient {
    connection: Arc<Connection>,
    permit: ConnectionPermit,
}

/// Result of one bounded pass over the listener.
#[derive(Default)]
struct AcceptBatch {
    accepted: Vec<AcceptedClient>,
    rejected: usize,
    processed: usize,
}

/// Suppresses repeated warning logs while leaving counters untouched.
#[derive(Debug)]
struct WarningGate {
    last: Option<Instant>,
}

impl WarningGate {
    fn new() -> Self {
        Self { last: None }
    }

    /// Whether a warning may be logged at `now`.
    fn allow(&mut self, now: Instant) -> bool {
        if self
            .last
            .is_some_and(|last| now.saturating_duration_since(last) < WARNING_LOG_INTERVAL)
        {
            return false;
        }
        self.last = Some(now);
        true
    }
}

/// Fixed 20 TPS schedule anchored to a deadline rather than the previous tick's
/// completion time, so short loop delays do not accumulate into clock drift.
#[derive(Debug)]
struct TickSchedule {
    deadline: Instant,
}

impl TickSchedule {
    fn new(now: Instant) -> Self {
        Self {
            deadline: now + TICK_DURATION,
        }
    }

    /// Number of logical ticks whose deadline has passed by `now`.
    fn due(&self, now: Instant) -> u128 {
        Self::due_from(self.deadline, now)
    }

    fn due_from(deadline: Instant, now: Instant) -> u128 {
        if now < deadline {
            return 0;
        }
        (now.saturating_duration_since(deadline).as_nanos() / TICK_DURATION.as_nanos()) + 1
    }

    /// Advances by at most [`MAX_CATCHUP_TICKS`], returning `(ran, dropped)`.
    ///
    /// When even the capped catch-up leaves the deadline in the past, the
    /// schedule resynchronises to `now` so the next loop does not spin through
    /// more ticks immediately.
    fn advance(&mut self, requested: u128, now: Instant) -> (u128, u128) {
        let steps = requested.min(MAX_CATCHUP_TICKS as u128);
        let ticks = u32::try_from(steps).unwrap_or(MAX_CATCHUP_TICKS as u32);
        let span = TICK_DURATION
            .checked_mul(ticks)
            .unwrap_or(TICK_DURATION.saturating_mul(MAX_CATCHUP_TICKS as u32));
        let resync = || now.checked_add(TICK_DURATION).unwrap_or(now);
        match self.deadline.checked_add(span) {
            Some(next) if next > now => {
                self.deadline = next;
                (steps, 0)
            }
            Some(next) => {
                let dropped = Self::due_from(next, now);
                self.deadline = resync();
                (steps, dropped)
            }
            None => {
                self.deadline = resync();
                (steps, steps)
            }
        }
    }
}

/// Bounded, single-line diagnostic for a tick backlog.
fn tick_lag_message(backlog: u128, ran: u128, dropped: u128) -> String {
    if dropped > 0 {
        format!(
            "tick lag: {backlog} tick(s) behind schedule, ran {ran} catch-up tick(s), dropped {dropped}"
        )
    } else {
        format!("tick lag: {backlog} tick(s) behind schedule, running {ran} catch-up tick(s)")
    }
}

/// An Axion server instance.
pub struct Server {
    shared: Arc<SharedState>,
    plugins: PluginManager,
    metrics_handle: Option<JoinHandle<()>>,
    watchdog: Arc<Watchdog>,
    watchdog_handle: Option<JoinHandle<()>>,
    client_handles: Vec<ClientTaskHandle>,
    tick_time_sum_ns: u128,
    tick_time_count: u64,
    tick_time_max_ns: u128,
}

impl Server {
    /// Creates a server with the supplied configuration.
    pub fn new(config: ServerConfig) -> Self {
        let shared = SharedState::new(config);
        let plugins = PluginManager::new(shared.clone());
        Self {
            shared,
            plugins,
            metrics_handle: None,
            watchdog: Arc::new(Watchdog::new()),
            watchdog_handle: None,
            client_handles: Vec::new(),
            tick_time_sum_ns: 0,
            tick_time_count: 0,
            tick_time_max_ns: 0,
        }
    }

    /// Shared state, useful for embedding and tests.
    pub fn shared(&self) -> &Arc<SharedState> {
        &self.shared
    }

    /// Registers an in-process Rust plugin before the server starts.
    pub fn add_plugin(&mut self, plugin: Arc<dyn Plugin>) -> Result<(), String> {
        self.plugins.add_native(plugin)
    }

    /// Runs until shutdown is requested.
    ///
    /// Startup failures are returned as [`StartupError`] after lifecycle
    /// cleanup, so the binary can use the documented stable exit codes.
    pub fn run(&mut self) -> Result<(), StartupError> {
        let address = self.shared.config().listen_addr();
        self.shared.transition_lifecycle(LifecycleState::Starting)?;
        self.shared.log(
            2,
            &format!(
                "starting Axion {} on {address} (Minecraft Java {} / protocol {})",
                crate::VERSION,
                crate::GAME_VERSION,
                crate::PROTOCOL_VERSION
            ),
        );

        let data_start = Instant::now();
        if let Err(error) = prepare_persistent_paths(&self.shared.config()) {
            self.shared.record_timing("data", data_start.elapsed());
            let root = self.shared.config().data_root.clone();
            return self.fail_startup(StartupError::data(&root, "prepare", &error));
        }
        self.shared.record_timing("data", data_start.elapsed());
        let registry_start = Instant::now();
        let _ = registries();
        self.shared
            .record_timing("registries", registry_start.elapsed());
        let plugin_start = Instant::now();
        let plugin_errors = self.plugins.load_dir(&self.shared.config().plugins_dir);
        self.shared.record_timing("plugins", plugin_start.elapsed());
        if !plugin_errors.is_empty() {
            for error in &plugin_errors {
                self.shared.health().metrics().plugin_failures.increment();
                self.shared.log(0, &format!("plugin startup: {error}"));
            }
            return self.fail_startup(StartupError::plugin(&plugin_errors));
        }

        let bind_start = Instant::now();
        let listener = match TcpListener::bind(address) {
            Ok(listener) => listener,
            Err(error) => {
                self.shared.record_timing("bind", bind_start.elapsed());
                return self.fail_startup(StartupError::bind(address, &error));
            }
        };
        if let Err(error) = listener.set_nonblocking(true) {
            self.shared.record_timing("bind", bind_start.elapsed());
            return self.fail_startup(StartupError::bind(address, &error));
        }
        self.shared.record_timing("bind", bind_start.elapsed());
        self.shared.log(2, &format!("listening on {address}"));

        // Unit-test builds do not install process-wide signal handlers: the
        // signal unit tests call the recording helper directly. Production and
        // integration-test binaries take this path.
        if !cfg!(test) {
            if let Err(error) = install_signal_handlers() {
                self.shared
                    .log(1, &format!("signal handlers unavailable: {error}"));
            }
            spawn_signal_watcher(self.shared.clone());
        }
        self.metrics_handle = metrics_endpoint::spawn(self.shared.clone());
        spawn_console(self.shared.clone());
        if let Err(error) = self.shared.transition_lifecycle(LifecycleState::Running) {
            return self.fail_startup(StartupError::from(error));
        }
        let watchdog_ms = self.shared.config().tick_watchdog_ms;
        self.watchdog.beat(TickPhase::Idle);
        self.watchdog_handle =
            spawn_watchdog(self.shared.clone(), self.watchdog.clone(), watchdog_ms);

        let schedule_start = Instant::now();
        let mut schedule = TickSchedule::new(schedule_start);
        let mut last_tick_at = schedule_start;
        let mut accept_warnings = WarningGate::new();
        let mut lag_warnings = WarningGate::new();
        let mut first_tick_recorded = false;
        while self.shared.running() {
            self.check_force_exit();
            self.watchdog.beat(TickPhase::Accept);
            let batch = self.drain_accepts(&listener, &mut accept_warnings);
            for accepted in batch.accepted {
                self.spawn_client(accepted);
            }

            self.reap_client_tasks();
            self.watchdog.beat(TickPhase::Idle);
            self.poll_config_reload();

            let now = Instant::now();
            let due = schedule.due(now);
            if due > 0 {
                let (steps, dropped) = schedule.advance(due, now);
                let backlog = due.saturating_sub(1);
                if backlog > 0 || dropped > 0 {
                    if lag_warnings.allow(now) {
                        self.shared
                            .log(1, &tick_lag_message(backlog, steps, dropped));
                    }
                }
                for index in 0..steps {
                    // The first catch-up tick carries the real delay so the
                    // existing stall detection still sees a long pause; the
                    // rest advance the logical 20 TPS clock.
                    let elapsed_ns = if index == 0 {
                        now.saturating_duration_since(last_tick_at)
                            .as_nanos()
                            .min(u128::from(u64::MAX)) as u64
                    } else {
                        TICK_DURATION.as_nanos() as u64
                    };
                    let tick_start = Instant::now();
                    self.tick(elapsed_ns);
                    if !first_tick_recorded {
                        self.shared
                            .record_timing("first-tick", tick_start.elapsed());
                        first_tick_recorded = true;
                    }
                    last_tick_at = Instant::now();
                }
            }
            thread::sleep(Duration::from_millis(5));
        }

        self.shutdown();
        Ok(())
    }

    /// Gives a second signal priority over graceful shutdown.
    fn check_force_exit(&self) {
        if !cfg!(test) {
            force_exit_if_requested();
        }
    }

    /// Handles at most [`MAX_ACCEPTS_PER_PASS`] pending connections.
    ///
    /// Every accepted socket consumes a slot even when it is rejected, so a
    /// flood cannot keep the run loop inside this function indefinitely.
    fn drain_accepts(&self, listener: &TcpListener, warnings: &mut WarningGate) -> AcceptBatch {
        let mut batch = AcceptBatch::default();
        while batch.processed < MAX_ACCEPTS_PER_PASS {
            match listener.accept() {
                Ok((stream, addr)) => {
                    batch.processed += 1;
                    self.admit_connection(stream, addr, warnings, &mut batch);
                }
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => break,
                Err(error) => {
                    let now = Instant::now();
                    if warnings.allow(now) {
                        self.shared.log(1, &format!("accept failed: {error}"));
                    }
                    // A persistent non-WouldBlock error should not spin the loop.
                    break;
                }
            }
        }
        batch
    }

    /// Applies the raw-connection throttle and the simultaneous-connection
    /// limiter before a client task is created.
    fn admit_connection(
        &self,
        stream: TcpStream,
        addr: SocketAddr,
        warnings: &mut WarningGate,
        batch: &mut AcceptBatch,
    ) {
        let shared = &self.shared;
        {
            let mut throttle = shared
                .accept_throttle()
                .lock()
                .unwrap_or_else(|error| error.into_inner());
            if let Err(decision) = throttle.admit(addr.ip()) {
                batch.rejected += 1;
                shared.health().metrics().rejected_connections.increment();
                let now = Instant::now();
                if warnings.allow(now) {
                    shared.log(
                        1,
                        &format!(
                            "connection rate limit for {addr}; retry in {} s",
                            decision.retry_after().as_secs().max(1)
                        ),
                    );
                }
                drop(stream);
                return;
            }
        }

        let permit = match shared.connection_limiter().acquire(addr.ip()) {
            Ok(permit) => permit,
            Err(limit) => {
                batch.rejected += 1;
                shared.health().metrics().rejected_connections.increment();
                let now = Instant::now();
                if warnings.allow(now) {
                    shared.log(1, &format!("rejected {addr}: {limit}"));
                }
                drop(stream);
                return;
            }
        };

        let id = shared.next_connection_id();
        match Connection::new(stream, addr, id) {
            Ok(connection) => {
                shared.health().metrics().accepted_connections.increment();
                shared.log(2, &format!("connection from {addr} (client {id})"));
                batch.accepted.push(AcceptedClient {
                    connection: Arc::new(connection),
                    permit,
                });
            }
            Err(error) => {
                batch.rejected += 1;
                shared.health().metrics().rejected_connections.increment();
                shared.log(0, &format!("accept from {addr} failed: {error}"));
            }
        }
    }

    /// Starts the client task for an already admitted connection.
    fn spawn_client(&mut self, accepted: AcceptedClient) {
        let AcceptedClient { connection, permit } = accepted;
        let id = connection.id;
        let name = format!("axion-client-{id}");
        let client_shared = self.shared.clone();
        let client_connection = connection.clone();
        let client_watchdog = self.watchdog.clone();
        match thread::Builder::new()
            .name(name)
            .spawn(move || handle_client(client_shared, client_connection, client_watchdog, permit))
        {
            Ok(handle) => self
                .client_handles
                .push(ClientTaskHandle { connection, handle }),
            Err(error) => self
                .shared
                .log(1, &format!("could not spawn client task {id}: {error}")),
        }
    }

    /// Drops join handles for client threads that have already exited.
    fn reap_client_tasks(&mut self) {
        self.client_handles
            .retain(|task| !task.handle.is_finished());
    }

    /// Applies safe configuration changes detected through mtime polling.
    fn poll_config_reload(&self) {
        self.watchdog.beat(TickPhase::ConfigReload);
        if let Some(result) = self.shared.poll_config_reload() {
            match result {
                Ok(report) => self
                    .shared
                    .log(2, &format!("[config] {}", report.summary())),
                Err(error) => self
                    .shared
                    .log(0, &format!("[config] reload failed: {error}")),
            }
        }
    }

    /// Logs a startup diagnostic and moves the lifecycle to `Stopped`.
    fn fail_startup<T>(&mut self, error: StartupError) -> Result<T, StartupError> {
        self.shared.log(0, &format!("startup failed: {error}"));
        self.shutdown();
        Err(error)
    }

    /// Performs one server tick.
    fn tick(&mut self, delta_ns: u64) {
        let tick = self.shared.advance_tick();
        self.tick_time_sum_ns += u128::from(delta_ns);
        self.tick_time_count += 1;
        self.tick_time_max_ns = self.tick_time_max_ns.max(u128::from(delta_ns));
        let health = self.shared.health();
        if delta_ns > (TICK_DURATION * 5).as_nanos() as u64 {
            health.degrade(&format!("tick stalled {} ms", delta_ns / 1_000_000));
        } else if health.status() == HealthStatus::Degraded
            && health.reason().is_some_and(|reason| {
                reason.starts_with("tick stalled") || reason.starts_with("tick watchdog:")
            })
        {
            health.begin_running();
        }
        self.watchdog.beat(TickPhase::TickStart);
        self.shared
            .events()
            .emit_tick(EVENT_TICK_START, tick, delta_ns);
        self.watchdog.beat(TickPhase::Plugins);
        self.plugins.tick(tick);

        if tick % 20 == 0 {
            self.watchdog.beat(TickPhase::Broadcast);
            self.shared.broadcast(
                packets::play::UPDATE_TIME,
                packets::play_update_time(tick as i64),
            );
        }
        if tick % 100 == 0 {
            self.watchdog.beat(TickPhase::KeepAlive);
            for connection in self.shared.players() {
                if connection.state() != ClientState::Play {
                    continue;
                }
                if tick.saturating_sub(connection.last_pong()) > 600 {
                    self.shared
                        .log(1, &format!("{} timed out", connection.addr));
                    disconnect(&connection, &self.shared, "Timed out");
                    continue;
                }
                let id = tick as i64;
                connection.request_keepalive(id);
                self.shared.send(
                    &connection,
                    packets::play::KEEP_ALIVE,
                    packets::keep_alive(id),
                );
            }
        }

        let autosave_ticks = self.shared.config().autosave_ticks;
        if autosave_ticks != 0 && tick % autosave_ticks == 0 {
            self.watchdog.beat(TickPhase::Autosave);
            self.autosave("interval");
        }

        self.watchdog.beat(TickPhase::TickEnd);
        self.shared
            .events()
            .emit_tick(EVENT_TICK_END, tick, delta_ns);
        if tick % 100 == 0 {
            self.watchdog.beat(TickPhase::HealthFiles);
            self.write_health_files();
        }
        self.watchdog.beat(TickPhase::Idle);
    }

    /// Atomically writes `logs/health.txt` and `logs/metrics.txt`.
    fn write_health_files(&self) {
        let config = self.shared.config();
        let logs = match config.resolve_data_path(std::path::Path::new("logs")) {
            Ok(path) => path,
            Err(error) => {
                self.shared
                    .log(1, &format!("health paths unavailable: {error}"));
                return;
            }
        };
        let snapshot = self.shared.health().snapshot();
        let mut metrics = snapshot.prometheus(&config.metrics_prefix);
        let prefix = config
            .metrics_prefix
            .chars()
            .map(|ch| {
                if ch.is_ascii_alphanumeric() || ch == '_' || ch == ':' {
                    ch
                } else {
                    '_'
                }
            })
            .collect::<String>();
        let average = if self.tick_time_count == 0 {
            0
        } else {
            self.tick_time_sum_ns / u128::from(self.tick_time_count)
        };
        let _ = writeln!(metrics, "{prefix}_tick_time_ns_average {average}");
        let _ = writeln!(
            metrics,
            "{prefix}_tick_time_ns_max {}",
            self.tick_time_max_ns
        );
        self.shared.set_metrics_text(&metrics);
        if let Err(error) =
            atomic_write(&logs.join("health.txt"), snapshot.health_line().as_bytes())
        {
            self.shared
                .log(1, &format!("could not write health.txt: {error}"));
        }
        if let Err(error) = atomic_write(&logs.join("metrics.txt"), metrics.as_bytes()) {
            self.shared
                .log(1, &format!("could not write metrics.txt: {error}"));
        }
    }

    /// Creates a bounded pre-autosave snapshot when backups are enabled.
    fn automatic_backup(&self, reason: &str) {
        let keep = self.shared.backup_keep();
        if keep == 0 {
            return;
        }
        match self.shared.backup_store().create(keep) {
            Ok(backup) => self.shared.log(
                3,
                &format!(
                    "automatic backup before {reason}: {} ({} files)",
                    backup.id, backup.files
                ),
            ),
            Err(error) => self.shared.log(
                1,
                &format!("automatic backup before {reason} failed: {error}"),
            ),
        }
    }

    /// Writes a snapshot of every connected player.
    fn autosave(&self, reason: &str) {
        let config = self.shared.config();
        if reason == "shutdown" && !config.save_on_stop {
            return;
        }
        self.automatic_backup(reason);
        let tick = self.shared.tick();
        let mut saved = 0;
        let mut failed = 0;
        for connection in self.shared.players() {
            if connection.state() != ClientState::Play {
                continue;
            }
            let Some(record) = record_from_connection(&connection, tick) else {
                continue;
            };
            match save_player(&config.data_root, &record) {
                Ok(()) => {
                    saved += 1;
                    self.shared.health().metrics().saves.increment();
                }
                Err(error) => {
                    failed += 1;
                    self.shared.log(
                        1,
                        &format!("autosave {reason} failed for {}: {error}", record.username),
                    );
                }
            }
        }
        self.shared.log(
            3,
            &format!("autosave {reason}: saved {saved}, failed {failed}"),
        );
    }

    /// Disconnects players, stops plugins and emits shutdown events.
    fn shutdown(&mut self) {
        self.check_force_exit();
        self.watchdog.beat(TickPhase::Shutdown);
        self.shared.stop();
        if self.shared.config().save_on_stop {
            self.autosave("shutdown");
        }
        let disconnect_start = Instant::now();
        for connection in self.shared.players() {
            disconnect(&connection, &self.shared, "Server stopping");
            self.check_force_exit();
        }
        self.shared
            .record_timing("disconnect", disconnect_start.elapsed());
        // `stop()` emits EVENT_SERVER_STOPPING; completing the lifecycle emits
        // EVENT_SERVER_STOPPED exactly once, including on failed startups.
        let _ = self.shared.transition_lifecycle(LifecycleState::Stopped);

        // Close every socket so client threads blocked in a read can observe
        // the stop flag, then give them a bounded window to exit. Threads that
        // are still running after five seconds are detached with a warning;
        // Rust cannot forcibly terminate a thread that a plugin has blocked.
        let client_shutdown_start = Instant::now();
        for task in &self.client_handles {
            task.connection.close();
        }
        let deadline = Instant::now() + Duration::from_secs(5);
        while self
            .client_handles
            .iter()
            .any(|task| !task.handle.is_finished())
            && Instant::now() < deadline
        {
            thread::sleep(Duration::from_millis(10));
            self.check_force_exit();
        }
        let mut unfinished = 0;
        for task in self.client_handles.drain(..) {
            if task.handle.is_finished() {
                let _ = task.handle.join();
            } else {
                unfinished += 1;
            }
        }
        if unfinished > 0 {
            self.shared.log(
                1,
                &format!("{unfinished} client tasks did not stop within 5 seconds"),
            );
        }
        self.shared
            .record_timing("client-shutdown", client_shutdown_start.elapsed());

        if let Some(handle) = self.metrics_handle.take() {
            let _ = handle.join();
        }
        let plugin_shutdown_start = Instant::now();
        self.plugins.shutdown();
        self.shared
            .record_timing("plugin-shutdown", plugin_shutdown_start.elapsed());
        if let Some(handle) = self.watchdog_handle.take() {
            let _ = handle.join();
        }
        self.check_force_exit();
        self.shared.log(
            2,
            &format!(
                "Axion {} stopped (Minecraft Java {} / protocol {})",
                crate::VERSION,
                crate::GAME_VERSION,
                crate::PROTOCOL_VERSION
            ),
        );
        self.shared.log(
            2,
            &format!("timing: {}", self.shared.timing_summary().line()),
        );
    }
}

fn handle_client(
    shared: Arc<SharedState>,
    connection: Arc<Connection>,
    watchdog: Arc<Watchdog>,
    _permit: ConnectionPermit,
) {
    let mut joined = false;
    watchdog.register_client(connection.id, connection.addr);
    loop {
        if !shared.running() {
            break;
        }
        watchdog.client_beat(connection.id, ClientTaskPhase::Reading);
        match connection.read_packet() {
            Ok(ReadOutcome::Packet(id, body)) => {
                let metrics = shared.health().metrics();
                metrics.packets_in.increment();
                metrics.bytes_in.add(1 + body.len() as u64);
                let state = connection.state();
                shared.debug_packet("C->S", &connection, state, id, &body);
                let kind = inbound_kind(state, id);
                let player = connection.player_handle();
                watchdog.client_beat(connection.id, ClientTaskPhase::PluginEvent);
                let replacement = shared.events().emit_packet(
                    EVENT_PACKET_INBOUND,
                    connection.id,
                    player,
                    kind,
                    0,
                    state.as_u8(),
                    body.clone(),
                );
                let body = match replacement {
                    Some(body) => body,
                    // Plugins may cancel gameplay packets, but cancelling a
                    // handshake/login packet would strand the client.
                    None if state == ClientState::Play => continue,
                    None => body,
                };
                watchdog.client_beat(connection.id, ClientTaskPhase::HandlingPacket);
                if let Err(reason) = handle_packet(&shared, &connection, id, &body) {
                    shared.log(1, &format!("{}: {reason}", connection.addr));
                    watchdog.client_beat(connection.id, ClientTaskPhase::Writing);
                    disconnect(&connection, &shared, &reason);
                    break;
                }
                if connection.state() == ClientState::Play {
                    joined = true;
                }
                watchdog.client_beat(connection.id, ClientTaskPhase::Writing);
                if let Err(error) = connection.flush_outbound() {
                    shared.log(1, &format!("{}: write failed: {error}", connection.addr));
                    break;
                }
            }
            Ok(ReadOutcome::Timeout) => {
                if let Err(error) = connection.flush_outbound() {
                    shared.log(1, &format!("{}: write failed: {error}", connection.addr));
                    break;
                }
                continue;
            }
            Ok(ReadOutcome::Closed) => break,
            Err(error) => {
                shared.log(0, &format!("{}: packet error: {error}", connection.addr));
                watchdog.client_beat(connection.id, ClientTaskPhase::Writing);
                disconnect(&connection, &shared, "Malformed packet");
                break;
            }
        }
    }
    watchdog.client_beat(connection.id, ClientTaskPhase::Cleanup);
    if joined {
        if let Some(profile) = connection.profile() {
            shared.events().emit_player(
                EVENT_PLAYER_LEAVE,
                connection.id,
                &profile.username,
                profile.uuid,
            );
            broadcast_player_remove(&shared, &profile.uuid, Some(connection.id));
            let tick = shared.tick();
            if let Some(record) = record_from_connection(&connection, tick) {
                let root = &shared.config().data_root;
                match save_player(root, &record) {
                    Ok(()) => {
                        shared.health().metrics().saves.increment();
                    }
                    Err(error) => shared.log(
                        1,
                        &format!("could not save player {}: {error}", profile.username),
                    ),
                }
            }
        }
    }
    remove_player_entity(&shared, &connection);
    shared.remove_player(connection.id);
    connection.close();
    watchdog.unregister_client(connection.id);
    shared.log(2, &format!("{} disconnected", connection.addr));
}

/// Builds the configuration `Update Tags` body for vanilla 26.3.
///
/// The six minimum groups are required by default item components, but the
/// captured registry NBT also contains unbound `#minecraft:` references. The
/// client freezes each registry while loading it, before it acknowledges
/// Finish Configuration, so every referenced tag must be defined under the
/// registry type that consumes it. In particular, `DimensionType` has a
/// `HolderSet<Timeline>` field named `timelines`, and the `in_*` tags live in
/// `minecraft:timeline` rather than `minecraft:worldgen/biome`.
fn config_update_tags_body() -> Vec<u8> {
    const GROUPS: &[(&str, &[&str])] = &[
        (
            "minecraft:banner_pattern",
            &[
                "minecraft:pattern_item/bordure_indented",
                "minecraft:pattern_item/creeper",
                "minecraft:pattern_item/field_masoned",
                "minecraft:pattern_item/flow",
                "minecraft:pattern_item/flower",
                "minecraft:pattern_item/globe",
                "minecraft:pattern_item/guster",
                "minecraft:pattern_item/mojang",
                "minecraft:pattern_item/piglin",
                "minecraft:pattern_item/skull",
            ],
        ),
        (
            "minecraft:block",
            &[
                "minecraft:blocks_wind_charge_explosions",
                "minecraft:infiniburn_end",
                "minecraft:infiniburn_nether",
                "minecraft:infiniburn_overworld",
                "minecraft:lightning_rods",
                "minecraft:soul_speed_blocks",
            ],
        ),
        (
            "minecraft:block_transformer",
            &["minecraft:axe", "minecraft:hoe", "minecraft:shovel"],
        ),
        (
            "minecraft:chicken_variant",
            &["minecraft:cold", "minecraft:temperate", "minecraft:warm"],
        ),
        (
            "minecraft:damage_type",
            &[
                "minecraft:bypasses_invulnerability",
                "minecraft:bypasses_shield",
                "minecraft:burn_from_stepping",
                "minecraft:is_explosion",
                "minecraft:is_fall",
                "minecraft:is_fire",
                "minecraft:is_projectile",
            ],
        ),
        (
            "minecraft:dialog",
            &[
                "minecraft:pause_screen_additions",
                "minecraft:quick_actions",
            ],
        ),
        (
            "minecraft:enchantment",
            &[
                "minecraft:exclusive_set/armor",
                "minecraft:exclusive_set/boots",
                "minecraft:exclusive_set/bow",
                "minecraft:exclusive_set/crossbow",
                "minecraft:exclusive_set/damage",
                "minecraft:exclusive_set/mining",
                "minecraft:exclusive_set/riptide",
            ],
        ),
        (
            "minecraft:entity_type",
            &[
                "minecraft:arrows",
                "minecraft:sensitive_to_bane_of_arthropods",
                "minecraft:sensitive_to_impaling",
                "minecraft:sensitive_to_smite",
            ],
        ),
        (
            "minecraft:item",
            &[
                "minecraft:enchantable/armor",
                "minecraft:enchantable/bow",
                "minecraft:enchantable/chest_armor",
                "minecraft:enchantable/crossbow",
                "minecraft:enchantable/durability",
                "minecraft:enchantable/equippable",
                "minecraft:enchantable/fire_aspect",
                "minecraft:enchantable/fishing",
                "minecraft:enchantable/foot_armor",
                "minecraft:enchantable/head_armor",
                "minecraft:enchantable/leg_armor",
                "minecraft:enchantable/lunge",
                "minecraft:enchantable/mace",
                "minecraft:enchantable/melee_weapon",
                "minecraft:enchantable/mining",
                "minecraft:enchantable/mining_loot",
                "minecraft:enchantable/sharp_weapon",
                "minecraft:enchantable/sweeping",
                "minecraft:enchantable/trident",
                "minecraft:enchantable/vanishing",
                "minecraft:enchantable/weapon",
                "minecraft:sulfur_cube_archetype/bouncy",
                "minecraft:sulfur_cube_archetype/explosive",
                "minecraft:sulfur_cube_archetype/fast_flat",
                "minecraft:sulfur_cube_archetype/fast_sliding",
                "minecraft:sulfur_cube_archetype/high_resistance",
                "minecraft:sulfur_cube_archetype/hot",
                "minecraft:sulfur_cube_archetype/light",
                "minecraft:sulfur_cube_archetype/regular",
                "minecraft:sulfur_cube_archetype/slow_bouncy",
                "minecraft:sulfur_cube_archetype/slow_flat",
                "minecraft:sulfur_cube_archetype/slow_sliding",
                "minecraft:sulfur_cube_archetype/sticky",
            ],
        ),
        (
            "minecraft:jukebox_song",
            &[
                "minecraft:11",
                "minecraft:13",
                "minecraft:5",
                "minecraft:blocks",
                "minecraft:bounce",
                "minecraft:cat",
                "minecraft:chirp",
                "minecraft:creator",
                "minecraft:creator_music_box",
                "minecraft:far",
                "minecraft:lava_chicken",
                "minecraft:mall",
                "minecraft:mellohi",
                "minecraft:otherside",
                "minecraft:pigstep",
                "minecraft:precipice",
                "minecraft:relic",
                "minecraft:stal",
                "minecraft:strad",
                "minecraft:tears",
                "minecraft:wait",
                "minecraft:ward",
            ],
        ),
        (
            "minecraft:trim_material",
            &[
                "minecraft:amethyst",
                "minecraft:copper",
                "minecraft:diamond",
                "minecraft:emerald",
                "minecraft:gold",
                "minecraft:iron",
                "minecraft:lapis",
                "minecraft:netherite",
                "minecraft:quartz",
                "minecraft:redstone",
                "minecraft:resin",
            ],
        ),
        (
            "minecraft:timeline",
            &[
                "minecraft:in_end",
                "minecraft:in_nether",
                "minecraft:in_overworld",
            ],
        ),
    ];
    let mut out = axion_protocol::Writer::with_capacity(1024);
    out.write_varint(GROUPS.len() as i32);
    for (registry, tags) in GROUPS {
        out.write_string(registry).write_varint(tags.len() as i32);
        for tag in *tags {
            out.write_string(tag).write_varint(0);
        }
    }
    out.into_inner()
}

/// Builds an `update_light` body with vanilla 26.3 `BitSet` masks.
///
/// The decompiled 26.3 codec (`ByteBufCodecs.BIT_SET`) encodes a `BitSet` as
/// `FriendlyByteBuf.writeByteArray(value.toByteArray())`: a VarInt byte length
/// followed by little-endian words from Java's `BitSet.toByteArray()`. The
/// protocol crate already implements exactly this framing, so the server uses
/// it directly rather than maintaining a second encoder here.
fn play_update_light_body(cx: i32, cz: i32, sections: usize) -> Vec<u8> {
    packets::play_update_light(cx, cz, sections)
}

/// Sends the registry burst after the client answers Clientbound Known Packs.
fn send_configuration_data(shared: &SharedState, connection: &Arc<Connection>) {
    for registry in registries() {
        send(
            shared,
            connection,
            packets::config::REGISTRY_DATA,
            packets::config_registry_data(registry),
        );
    }
    send(
        shared,
        connection,
        packets::config::TAGS,
        config_update_tags_body(),
    );
    send(shared, connection, packets::config::FINISH, Vec::new());
}

fn handle_packet(
    shared: &SharedState,
    connection: &Arc<Connection>,
    id: u32,
    body: &[u8],
) -> Result<(), String> {
    match connection.state() {
        ClientState::Handshake => {
            if id != 0x00 {
                return Err(format!("unexpected handshake packet 0x{id:02x}"));
            }
            let (version, host, port, next) =
                packets::parse_handshake(body).ok_or_else(|| "invalid handshake".to_owned())?;
            connection.set_protocol_version(version);
            let _ = (host, port);
            match next {
                1 => connection.set_state(ClientState::Status),
                2 => {
                    connection.set_state(ClientState::Login);
                    if version != packets::PROTOCOL_VERSION {
                        return Err(format!(
                            "unsupported protocol {version} (expected {})",
                            packets::PROTOCOL_VERSION
                        ));
                    }
                }
                other => return Err(format!("invalid handshake state {other}")),
            }
        }
        ClientState::Status => match id {
            packets::status::REQUEST => {
                send(
                    shared,
                    connection,
                    packets::status::SERVER_INFO,
                    status_server_info(
                        &shared.motd(),
                        shared.config().max_players,
                        shared.player_count(),
                    ),
                );
            }
            packets::status::PING => {
                let time = axion_protocol::Cursor::new(body)
                    .read_i64()
                    .map_err(|error| format!("invalid ping: {error}"))?;
                send(
                    shared,
                    connection,
                    packets::status::PONG,
                    packets::status_pong(time),
                );
            }
            other => return Err(format!("unexpected status packet 0x{other:02x}")),
        },
        ClientState::Login => match id {
            packets::login::START => {
                let (username, client_uuid) = packets::parse_login_start(body)
                    .ok_or_else(|| "invalid login start".to_owned())?;
                if !(1..=16).contains(&username.len())
                    || username.chars().any(|ch| ch.is_control() || ch == '§')
                {
                    return Err("invalid player name".to_owned());
                }
                shared.admit_login(connection.addr.ip())?;
                let uuid = if shared.config().online_mode {
                    client_uuid
                } else {
                    offline_uuid(&username)
                };
                let entity_id = shared.spawn_player_entity(uuid, (0.5, 64.0, 0.5))?;
                connection.set_profile(crate::state::PlayerProfile {
                    username: username.clone(),
                    uuid,
                    entity_id,
                });
                if shared.encryption_enabled() {
                    begin_encryption(shared, connection)?;
                } else {
                    finish_login(shared, connection, &[])?;
                }
            }
            packets::login::ENCRYPTION_BEGIN => {
                finish_encryption(shared, connection, body)?;
            }
            packets::login::ACKNOWLEDGED => {
                connection.set_state(ClientState::Config);
                let mut flags = axion_protocol::Writer::new();
                flags.write_varint(1).write_string("minecraft:vanilla");
                send(
                    shared,
                    connection,
                    packets::config::FEATURE_FLAGS,
                    flags.into_inner(),
                );
                // Empty known packs mean the client must use the registry NBT
                // sent after it answers. Vanilla servers wait for that answer
                // before continuing configuration.
                send(
                    shared,
                    connection,
                    packets::config::KNOWN_PACKS,
                    packets::config_select_known_packs(),
                );
            }
            other => return Err(format!("unexpected login packet 0x{other:02x}")),
        },
        ClientState::Config => match id {
            packets::config::FINISH => {
                enter_play(shared, connection)?;
            }
            packets::config::KEEP_ALIVE => {
                let value = axion_protocol::Cursor::new(body)
                    .read_i64()
                    .map_err(|error| format!("invalid configuration keep-alive: {error}"))?;
                send(
                    shared,
                    connection,
                    packets::config::PING,
                    packets::config_ping(value as i32),
                );
            }
            CONFIG_PONG => {
                let value = axion_protocol::Cursor::new(body)
                    .read_i32()
                    .map_err(|error| format!("invalid configuration pong: {error}"))?;
                connection.acknowledge_keepalive(value as i64, shared.tick());
            }
            CONFIG_CUSTOM_PAYLOAD => {
                // Vanilla sends its brand as a custom payload during
                // configuration. The channel is VarInt-prefixed and the
                // remainder is an opaque rest buffer, so validate the channel
                // and accept the packet without acting on plugin payloads.
                let mut cursor = axion_protocol::Cursor::new(body);
                let channel = cursor
                    .read_string()
                    .map_err(|error| format!("invalid configuration payload channel: {error}"))?;
                if channel.is_empty() || channel.len() > 256 {
                    return Err("invalid configuration payload channel".to_owned());
                }
            }
            packets::config::SETTINGS => {
                let settings = ClientSettings::decode(body)
                    .map_err(|error| format!("invalid configuration settings: {error}"))?;
                connection.set_settings(settings);
            }
            packets::config::SELECT_KNOWN_PACKS => {
                if connection.acknowledge_known_packs() {
                    send_configuration_data(shared, connection);
                }
            }
            CONFIG_COOKIE_RESPONSE
            | CONFIG_RESOURCE_PACK_RECEIVE
            | CONFIG_CUSTOM_CLICK_ACTION
            | CONFIG_ACCEPT_CODE_OF_CONDUCT => {
                // Known vanilla configuration packets that need no server
                // action. Dropping them prevents a vanilla client from being
                // kicked before it can finish configuration.
            }
            other => return Err(format!("unexpected configuration packet 0x{other:02x}")),
        },
        ClientState::Play => handle_play(shared, connection, id, body)?,
    }
    Ok(())
}

fn random_bytes<const N: usize>() -> [u8; N] {
    let mut bytes = [0u8; N];
    let from_urandom = File::open("/dev/urandom")
        .and_then(|mut file| file.read_exact(&mut bytes))
        .is_ok();
    if !from_urandom {
        let mut seed = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|duration| duration.as_nanos() as u64)
            .unwrap_or(0)
            ^ 0x9e37_79b9_7f4a_7c15;
        for chunk in bytes.chunks_mut(8) {
            seed ^= seed >> 12;
            seed ^= seed << 25;
            seed ^= seed >> 27;
            let value = seed.wrapping_mul(0x2545_f491_4f6c_dd1d);
            chunk.copy_from_slice(&value.to_be_bytes()[..chunk.len()]);
        }
    }
    bytes
}

fn begin_encryption(shared: &SharedState, connection: &Arc<Connection>) -> Result<(), String> {
    let key = shared.rsa_key()?;
    let server_id: String = random_bytes::<4>()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    let token = random_bytes::<4>();
    connection.begin_login_verification(server_id.clone(), token);
    send_protocol(
        shared,
        connection,
        packets::login::ENCRYPTION_BEGIN,
        packets::login_encryption_begin(
            &server_id,
            &key.public_der,
            &token,
            shared.config().online_mode,
        ),
    );
    Ok(())
}

fn finish_encryption(
    shared: &SharedState,
    connection: &Arc<Connection>,
    body: &[u8],
) -> Result<(), String> {
    let result = finish_encryption_inner(shared, connection, body);
    if result.is_err() {
        shared.record_auth_failure(connection.addr.ip());
    }
    result
}

fn finish_encryption_inner(
    shared: &SharedState,
    connection: &Arc<Connection>,
    body: &[u8],
) -> Result<(), String> {
    let (encrypted_secret, encrypted_token) = packets::parse_encryption_response(body)
        .ok_or_else(|| "invalid encryption response".to_owned())?;
    let (server_id, expected_token) = connection
        .take_login_verification()
        .ok_or_else(|| "unexpected encryption response".to_owned())?;
    let key = shared.rsa_key()?;
    // Both fields of the Encryption Response are RSA-encrypted with the
    // public key sent in Encryption Begin.
    let secret = key.decrypt(&encrypted_secret)?;
    let token = key.decrypt(&encrypted_token)?;
    if !constant_time_eq(&token, &expected_token) {
        return Err("invalid verify token".to_owned());
    }
    if secret.len() != 16 {
        return Err("invalid shared secret length".to_owned());
    }
    connection
        .enable_encryption(&secret)
        .map_err(|error| format!("could not enable encryption: {error}"))?;

    let mut profile = connection
        .profile()
        .ok_or_else(|| "login profile missing".to_owned())?;
    let mut verified_properties = Vec::new();
    if shared.config().online_mode {
        let verified = verify_session(&profile.username, &server_id, &secret, &key.public_der)
            .map_err(|error| format!("authentication failed: {error}"))?;
        profile.username = verified.username;
        profile.uuid = verified.uuid;
        verified_properties = verified.properties;
        connection.set_profile(profile);
    }
    let properties: Vec<LoginProperty<'_>> = verified_properties
        .iter()
        .map(|property| LoginProperty {
            name: &property.name,
            value: &property.value,
            signature: property.signature.as_deref(),
        })
        .collect();
    finish_login(shared, connection, &properties)
}

fn finish_login(
    shared: &SharedState,
    connection: &Arc<Connection>,
    properties: &[LoginProperty<'_>],
) -> Result<(), String> {
    let threshold = shared.config().compression_threshold;
    if threshold >= 0 {
        send_protocol(
            shared,
            connection,
            packets::login::COMPRESS,
            packets::login_compress(threshold),
        );
        // Set Compression must reach the client before the threshold changes,
        // otherwise later queued frames are compressed too early.
        connection
            .flush_outbound()
            .map_err(|error| format!("could not send Set Compression: {error}"))?;
    }
    connection.enable_compression(threshold);
    let profile = connection
        .profile()
        .ok_or_else(|| "login profile missing".to_owned())?;
    let decision = if shared.config().online_mode {
        shared
            .identity_gate()
            .check(profile.uuid, &profile.username)
    } else {
        shared.identity_gate().check_offline(&profile.username)
    };
    if !decision.is_allowed() {
        return Err(decision.to_string());
    }
    shared.record_auth_success(connection.addr.ip());
    let seed = u64::from_be_bytes(random_bytes::<8>());
    let session_id = pseudo_uuid_v4(seed);
    send_protocol(
        shared,
        connection,
        packets::login::SUCCESS,
        packets::login_success_with_properties(
            &profile.uuid,
            &profile.username,
            properties,
            &session_id,
        ),
    );
    Ok(())
}

fn send(shared: &SharedState, connection: &Connection, id: u32, body: Vec<u8>) {
    shared.send(connection, id, body);
}

/// Sends a packet that the client requires to complete a protocol transition.
fn send_protocol(shared: &SharedState, connection: &Connection, id: u32, body: Vec<u8>) {
    shared.send_protocol(connection, id, body);
}

/// Builds the server list response body with Axion's version constants.
fn status_server_info(motd: &str, max_players: usize, online: usize) -> Vec<u8> {
    let mut out = axion_protocol::Writer::new();
    let json = format!(
        concat!(
            "{{\"version\":{{\"name\":\"{}\",\"protocol\":{}}},",
            "\"players\":{{\"max\":{},\"online\":{},\"sample\":[]}},",
            "\"description\":{{\"text\":\"{}\"}}}}"
        ),
        packets::json_escape(crate::GAME_VERSION),
        crate::PROTOCOL_VERSION,
        max_players,
        online,
        packets::json_escape(motd)
    );
    out.write_string(&json);
    out.into_inner()
}

/// Maps a persisted game mode onto the numeric join-game field.
fn game_mode_id(mode: GameMode) -> i8 {
    match mode {
        GameMode::Survival => 0,
        GameMode::Creative => 1,
        GameMode::Adventure => 2,
        GameMode::Spectator => 3,
    }
}

/// Validates and normalises one client movement update.
fn validated_position(
    connection: &Connection,
    x: f64,
    y: f64,
    z: f64,
    yaw: f32,
    pitch: f32,
) -> Result<(f64, f64, f64, f32, f32), String> {
    if !is_finite_position((x, y, z)) || !yaw.is_finite() || !pitch.is_finite() {
        return Err("movement contained a non-finite value".to_owned());
    }
    let (current_x, current_y, current_z, _, _) = connection.position();
    let delta =
        ((x - current_x).powi(2) + (y - current_y).powi(2) + (z - current_z).powi(2)).sqrt();
    if delta > MAX_MOVEMENT_PER_TICK {
        return Err(format!(
            "movement delta {delta} exceeds {MAX_MOVEMENT_PER_TICK} blocks per tick"
        ));
    }
    Ok((x, y, z, normalize_yaw(yaw), pitch.clamp(-90.0, 90.0)))
}

/// Reissues the client's current position with a fresh teleport id.
fn resync_player(shared: &SharedState, connection: &Connection) {
    let (x, y, z, yaw, pitch) = connection.position();
    let id = connection.issue_teleport();
    send(
        shared,
        connection,
        packets::play::POSITION,
        packets::play_position(id, x, y, z, yaw, pitch, 0),
    );
}

/// Keeps the authoritative entity position in sync with a connection.
fn update_entity_position(shared: &SharedState, connection: &Connection) {
    if let Some(profile) = connection.profile() {
        let (x, y, z, _, _) = connection.position();
        let _ = shared.entities().set_position(profile.entity_id, (x, y, z));
    }
}

/// Removes a player's entity after a rejection, disconnect or leave.
fn remove_player_entity(shared: &SharedState, connection: &Connection) {
    if let Some(profile) = connection.profile() {
        let _ = shared.entities().remove(profile.entity_id);
    }
}

/// Restores a player's last saved position before join packets are sent.
///
/// Corrupt records are reported without blocking the login, so one bad file
/// cannot prevent a player from connecting.
fn restored_player(shared: &SharedState, connection: &Connection) -> Option<PlayerRecord> {
    let profile = connection.profile()?;
    match load_player(&shared.config().data_root, &profile.uuid) {
        Ok(Some(record)) => {
            connection.set_position(
                record.position.0,
                record.position.1,
                record.position.2,
                record.position.3,
                record.position.4,
            );
            update_entity_position(shared, connection);
            shared.log(
                3,
                &format!("restored player {} from disk", profile.username),
            );
            Some(record)
        }
        Ok(None) => None,
        Err(error) => {
            shared.log(
                1,
                &format!("could not restore player {}: {error}", profile.username),
            );
            None
        }
    }
}

const CHUNK_SECTIONS: usize = 24;

/// Generates and encodes one 26.3 overworld column with the installed generator.
fn generated_chunk_body(shared: &SharedState, cx: i32, cz: i32) -> Result<Vec<u8>, String> {
    let column: ChunkColumn =
        shared
            .world_generator()
            .generate(ChunkKey::new(Dimension::Overworld, cx, cz));
    column
        .encode_map_chunk_body()
        .map_err(|error| format!("could not encode chunk ({cx}, {cz}): {error}"))
}

/// World spawn block `(x, y, z)`: the generator's spawn column, with `y` one
/// above its highest non-air block so fresh players land on the ground (or
/// the water surface, if the generator could only offer an ocean).
fn world_spawn(shared: &SharedState) -> (i32, i32, i32) {
    let generator = shared.world_generator();
    let (x, z) = generator.spawn_point();
    let column = generator.generate(ChunkKey::new(Dimension::Overworld, x >> 4, z >> 4));
    let index = ((z & 15) * 16 + (x & 15)) as usize;
    let surface = i32::from(column.heightmaps().world_surface()[index]);
    (x, surface.max(OVERWORLD_SEA_LEVEL) + 1, z)
}

/// Sends one complete `chunk_batch_start`/chunks/`chunk_batch_finished` run.
fn send_chunk_batch(
    shared: &SharedState,
    connection: &Connection,
    chunks: &[(i32, i32)],
) -> Result<(), String> {
    send(
        shared,
        connection,
        packets::play::CHUNK_BATCH_START,
        packets::play_chunk_batch_start(),
    );
    for &(cx, cz) in chunks {
        let chunk = generated_chunk_body(shared, cx, cz)?;
        send(shared, connection, packets::play::MAP_CHUNK, chunk);
        send(
            shared,
            connection,
            packets::play::UPDATE_LIGHT,
            play_update_light_body(cx, cz, CHUNK_SECTIONS),
        );
    }
    send(
        shared,
        connection,
        packets::play::CHUNK_BATCH_FINISHED,
        packets::play_chunk_batch_finished(chunks.len() as i32),
    );
    Ok(())
}

/// Ordered columns around a chunk centre, nearest first and stable.
fn view_chunks(centre_x: i32, centre_z: i32, radius: i32) -> Vec<(i32, i32)> {
    let mut chunks = Vec::new();
    for dz in -radius..=radius {
        for dx in -radius..=radius {
            chunks.push((centre_x + dx, centre_z + dz));
        }
    }
    chunks.sort_by_key(|(cx, cz)| {
        let dx = cx - centre_x;
        let dz = cz - centre_z;
        (dx.abs().max(dz.abs()), dx, dz)
    });
    chunks
}

fn enter_play(shared: &SharedState, connection: &Arc<Connection>) -> Result<(), String> {
    let Some(profile) = connection.profile() else {
        return Err("login profile missing".to_owned());
    };
    let restored = restored_player(shared, connection);
    let (spawn_x, spawn_y, spawn_z) = world_spawn(shared);
    let spawn = (
        f64::from(spawn_x) + 0.5,
        f64::from(spawn_y),
        f64::from(spawn_z) + 0.5,
        0.0,
        0.0,
    );
    // Saves from before terrain existed can hold a player who fell through
    // the empty world; never restore anyone below the world floor.
    let min_y = f64::from(Dimension::Overworld.info().min_y);
    let position = match restored.as_ref() {
        Some(record) if record.position.1 >= min_y => record.position,
        Some(record) => {
            shared.log(
                2,
                &format!(
                    "player {} was saved below the world (y={:.1}); moving to spawn",
                    profile.username, record.position.1
                ),
            );
            spawn
        }
        None => spawn,
    };
    let (health, food, saturation, game_mode) =
        restored
            .as_ref()
            .map_or((20.0, 20, 5.0, SURVIVAL_GAMEMODE), |record| {
                (
                    record.health,
                    record.food,
                    record.saturation,
                    game_mode_id(record.gamemode),
                )
            });
    let previous_game_mode = if restored.is_some() {
        game_mode as u8
    } else {
        PREVIOUS_GAMEMODE
    };
    let dimension = restored
        .as_ref()
        .map(|record| record.dimension.clone())
        .unwrap_or_else(|| "minecraft:overworld".to_owned());
    connection.set_state(ClientState::Play);
    shared.add_player(connection.clone());
    if shared.events().emit_player(
        EVENT_PLAYER_JOIN,
        connection.id,
        &profile.username,
        profile.uuid,
    ) {
        remove_player_entity(shared, connection);
        shared.remove_player(connection.id);
        connection.set_state(ClientState::Config);
        return Err("connection rejected by a plugin".to_owned());
    }

    let config = shared.config();
    // The MVP only streams initially generated columns, so the distance
    // advertised in Login must match the area this connection can fill.
    let view_distance = config.view_distance.clamp(2, 32);
    send(
        shared,
        connection,
        packets::play::LOGIN,
        packets::play_login(
            profile.entity_id,
            false,
            config.max_players as i32,
            view_distance,
            config.simulation_distance,
            0,
            &dimension,
            VANILLA_HASHED_SEED,
            game_mode,
            previous_game_mode,
            false,
            OVERWORLD_SEA_LEVEL,
            shared.config().online_mode,
        ),
    );
    send(
        shared,
        connection,
        packets::play::SPAWN_POSITION,
        packets::play_spawn_position("minecraft:overworld", spawn_x, spawn_y, spawn_z, 0.0, 0.0),
    );
    connection.set_position(position.0, position.1, position.2, position.3, position.4);
    update_entity_position(shared, connection);
    let teleport_id = connection.issue_teleport();
    send(
        shared,
        connection,
        packets::play::POSITION,
        packets::play_position(
            teleport_id,
            position.0,
            position.1,
            position.2,
            position.3,
            position.4,
            0,
        ),
    );
    send(
        shared,
        connection,
        packets::play::UPDATE_HEALTH,
        packets::play_update_health(health, food, saturation),
    );
    send(
        shared,
        connection,
        packets::play::SET_TICKING_STATE,
        packets::play_set_ticking_state(20.0),
    );
    send(
        shared,
        connection,
        packets::play::PLAYERLIST_HEADER,
        packets::play_playerlist_header(&format!("Axion {}", crate::VERSION), "Powered by Rust"),
    );
    send(
        shared,
        connection,
        packets::play::SYSTEM_CHAT,
        packets::play_system_chat("Welcome to Axion!", false),
    );

    send(
        shared,
        connection,
        packets::play::GAME_STATE_CHANGE,
        packets::play_game_state_change(LEVEL_CHUNKS_LOAD_START, 0.0),
    );

    let radius = config.spawn_chunk_radius.clamp(0, view_distance);
    // Floor, not truncate: block -0.5 is in chunk -1, not chunk 0.
    let (chunk_x, chunk_z) = (
        (position.0.floor() as i32) >> 4,
        (position.2.floor() as i32) >> 4,
    );
    let mut ordered = view_chunks(chunk_x, chunk_z, view_distance);
    let initial_count = (2 * radius + 1).pow(2) as usize;
    let initial: Vec<_> = ordered.drain(..initial_count.min(ordered.len())).collect();
    // Vanilla acknowledges each batch with its desired chunks-per-tick rate.
    // Queue the rest so a real client can drain the full view distance
    // instead of waiting forever on the loading screen.
    connection.set_pending_chunks(ordered);
    connection.set_view_position(chunk_x, chunk_z);
    // Vanilla establishes the client's chunk cache window before any columns
    // arrive; otherwise the first batch can be discarded on a non-zero spawn.
    send(
        shared,
        connection,
        packets::play::UPDATE_VIEW_DISTANCE,
        packets::play_update_view_distance(view_distance),
    );
    send(
        shared,
        connection,
        packets::play::UPDATE_VIEW_POSITION,
        packets::play_update_view_position(chunk_x, chunk_z),
    );
    send_chunk_batch(shared, connection, &initial)?;

    broadcast_player_info(shared);
    for other in shared.players() {
        if other.id == connection.id || other.state() != ClientState::Play {
            continue;
        }
        let other_profile = other.profile().expect("online players have profiles");
        let (x, y, z, yaw, pitch) = other.position();
        send(
            shared,
            connection,
            packets::play::SYNC_ENTITY_POSITION,
            packets::play_sync_entity_position(other_profile.entity_id, x, y, z, yaw, pitch, true),
        );
        let (x, y, z, yaw, pitch) = connection.position();
        send(
            shared,
            &other,
            packets::play::SYNC_ENTITY_POSITION,
            packets::play_sync_entity_position(profile.entity_id, x, y, z, yaw, pitch, true),
        );
    }
    shared.log(
        2,
        &format!(
            "{} joined as {} (entity {})",
            connection.addr, profile.username, profile.entity_id
        ),
    );
    Ok(())
}

fn broadcast_player_info(shared: &SharedState) {
    let players = shared.players();
    let owned: Vec<([u8; 16], String)> = players
        .iter()
        .filter_map(|connection| {
            let profile = connection.profile()?;
            Some((profile.uuid, profile.username))
        })
        .collect();
    if owned.is_empty() {
        return;
    }
    let entries: Vec<TabEntry<'_>> = owned
        .iter()
        .map(|(uuid, name)| TabEntry {
            uuid,
            name,
            gamemode: 0,
            latency: 0,
        })
        .collect();
    shared.broadcast(
        packets::play::PLAYER_INFO,
        packets::play_player_info_add(&entries),
    );
}

/// Removes one tab-list entry from every remaining play-state client.
fn broadcast_player_remove(shared: &SharedState, uuid: &[u8; 16], except_id: Option<u64>) {
    let body = packets::play_player_remove(&[uuid]);
    for connection in shared.players() {
        if Some(connection.id) == except_id || connection.state() != ClientState::Play {
            continue;
        }
        send(
            shared,
            &connection,
            packets::play::PLAYER_REMOVE,
            body.clone(),
        );
    }
}

fn handle_play(
    shared: &SharedState,
    connection: &Connection,
    id: u32,
    body: &[u8],
) -> Result<(), String> {
    match id {
        PLAY_SETTINGS => {
            let settings = ClientSettings::decode(body)
                .map_err(|error| format!("invalid settings: {error}"))?;
            connection.set_settings(settings);
        }
        packets::play::TELEPORT_CONFIRM => {
            let Some((teleport_id, x, y, z, y_rot, x_rot)) = packets::parse_teleport_confirm(body)
            else {
                return Err("invalid teleport confirmation".to_owned());
            };
            if !connection.confirm_teleport(teleport_id) {
                shared.log(3, &format!("ignoring stale teleport {teleport_id}"));
                resync_player(shared, connection);
                return Ok(());
            }
            match validated_position(connection, x, y, z, y_rot, x_rot) {
                Ok((x, y, z, yaw, pitch)) => {
                    connection.set_position(x, y, z, yaw, pitch);
                    update_entity_position(shared, connection);
                }
                Err(reason) => {
                    shared.log(3, &format!("rejected teleport position: {reason}"));
                    resync_player(shared, connection);
                }
            }
        }
        packets::play::CHAT_MESSAGE => {
            let raw = packets::parse_chat_message(body)
                .ok_or_else(|| "invalid chat message".to_owned())?;
            let message = sanitize_chat_text(&raw);
            if message.is_empty() {
                return Ok(());
            }
            let profile = connection
                .profile()
                .ok_or_else(|| "profile missing".to_owned())?;
            let Some(message) =
                shared
                    .events()
                    .emit_chat(connection.id, &profile.username, profile.uuid, &message)
            else {
                return Ok(());
            };
            if message.trim_start().starts_with('/') {
                // Slash commands go through the same registry as console input.
                // Replies are sent privately by the dispatcher's player sink.
                shared.dispatch_command(
                    &message,
                    CommandSource::Player {
                        player: connection.id,
                        name: profile.username.clone(),
                    },
                );
                return Ok(());
            }
            if !message.is_empty() {
                shared.broadcast_chat(&profile.username, &message);
            }
        }
        packets::play::CHUNK_BATCH_RECEIVED => {
            let mut cursor = axion_protocol::Cursor::new(body);
            let chunks_per_tick = cursor
                .read_f32()
                .map_err(|error| format!("invalid chunk batch acknowledgement: {error}"))?;
            if cursor.remaining() != 0 {
                return Err("invalid chunk batch acknowledgement".to_owned());
            }
            // Vanilla treats NaN as its minimum rate and clamps finite values
            // to 0.01..=64 chunks per tick; a batch always sends at least one
            // column so the client can acknowledge progress.
            let chunks_per_tick = if chunks_per_tick.is_nan() {
                0.01
            } else {
                chunks_per_tick.clamp(0.01, 64.0)
            };
            let batch_size = chunks_per_tick.max(1.0) as usize;
            let batch = connection.take_chunk_batch(batch_size);
            if !batch.is_empty() {
                send_chunk_batch(shared, connection, &batch)?;
            }
        }
        packets::play::TICK_END | packets::play::PLAYER_LOADED => {}
        packets::play::KEEP_ALIVE_IN => {
            let value = axion_protocol::Cursor::new(body)
                .read_i64()
                .map_err(|error| format!("invalid keep-alive: {error}"))?;
            connection.acknowledge_keepalive(value, shared.tick());
        }
        packets::play::POSITION_IN | packets::play::POSITION_LOOK_IN => {
            let look = id == packets::play::POSITION_LOOK_IN;
            let (x, y, z, yaw, pitch) = packets::parse_position(body, look)
                .ok_or_else(|| "invalid position packet".to_owned())?;
            let (x, y, z, yaw, pitch) = match validated_position(connection, x, y, z, yaw, pitch) {
                Ok(position) => position,
                Err(reason) => {
                    shared.log(
                        3,
                        &format!("rejected movement from {}: {reason}", connection.addr),
                    );
                    resync_player(shared, connection);
                    return Ok(());
                }
            };
            connection.set_position(x, y, z, yaw, pitch);
            update_entity_position(shared, connection);
            let profile = connection
                .profile()
                .ok_or_else(|| "profile missing".to_owned())?;
            for other in shared.players() {
                if other.id == connection.id || other.state() != ClientState::Play {
                    continue;
                }
                send(
                    shared,
                    &other,
                    packets::play::SYNC_ENTITY_POSITION,
                    packets::play_sync_entity_position(
                        profile.entity_id,
                        x,
                        y,
                        z,
                        yaw,
                        pitch,
                        true,
                    ),
                );
            }
        }
        packets::play::PONG_IN => {}
        0x07 => {} // chat command (unsigned)
        0x10 => {} // configuration acknowledged
        other => {
            shared.log(2, &format!("ignoring play packet 0x{other:02x}"));
        }
    }
    Ok(())
}

fn disconnect(connection: &Connection, shared: &SharedState, reason: &str) {
    let state = connection.state();
    let (id, body) = match state {
        ClientState::Login => (
            packets::login::DISCONNECT,
            packets::login_disconnect(reason),
        ),
        ClientState::Config => (packets::config::DISCONNECT, text(reason).to_bytes()),
        ClientState::Play => (packets::play::DISCONNECT, packets::play_disconnect(reason)),
        ClientState::Status | ClientState::Handshake => {
            connection.close();
            return;
        }
    };
    if state == ClientState::Login {
        shared.send_protocol(connection, id, body);
    } else {
        shared.send(connection, id, body);
    }
    // The disconnect frame is queued like any other packet; flush it before
    // closing so the client receives the reason instead of a bare reset.
    let _ = connection.flush_outbound();
    remove_player_entity(shared, connection);
    connection.close();
}

#[cfg(test)]
mod tests {
    use super::*;
    use axion_api::{EVENT_SERVER_STARTING, EVENT_SERVER_STOPPED, EVENT_SERVER_STOPPING};
    use axion_protocol::{FrameDecoder, Writer, MAX_FRAME_LEN};
    use std::io::Write;
    use std::net::{IpAddr, TcpListener, TcpStream};
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering as AtomicOrdering};
    use std::sync::Mutex;

    static TEST_PATH_SEQUENCE: AtomicU64 = AtomicU64::new(0);

    fn tcp_pair() -> (TcpStream, TcpStream) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let peer = TcpStream::connect(address).unwrap();
        let (server, _) = listener.accept().unwrap();
        (server, peer)
    }

    fn next_outbound_frame(peer: &mut TcpStream, decoder: &mut FrameDecoder) -> (u32, Vec<u8>) {
        let mut buffer = [0u8; 512];
        loop {
            if let Some(frame) = decoder.next_frame().unwrap() {
                return frame;
            }
            let count = peer.read(&mut buffer).unwrap();
            assert!(count > 0, "no outbound frame received");
            decoder.push(&buffer[..count]);
        }
    }

    fn movement_body(x: f64, y: f64, z: f64, flags: u8) -> Vec<u8> {
        let mut out = Writer::new();
        out.write_f64(x).write_f64(y).write_f64(z).write_u8(flags);
        out.into_inner()
    }

    fn movement_look_body(x: f64, y: f64, z: f64, yaw: f32, pitch: f32, flags: u8) -> Vec<u8> {
        let mut out = Writer::new();
        out.write_f64(x)
            .write_f64(y)
            .write_f64(z)
            .write_f32(yaw)
            .write_f32(pitch)
            .write_u8(flags);
        out.into_inner()
    }

    fn teleport_confirm_body(id: i32, x: f64, y: f64, z: f64, yaw: f32, pitch: f32) -> Vec<u8> {
        let mut out = Writer::new();
        out.write_varint(id)
            .write_f64(x)
            .write_f64(y)
            .write_f64(z)
            .write_f32(yaw)
            .write_f32(pitch);
        out.into_inner()
    }

    fn settings_body() -> Vec<u8> {
        let mut out = Writer::new();
        out.write_string("en_us")
            .write_u8(8)
            .write_varint(0)
            .write_bool(true)
            .write_u8(0x7f)
            .write_varint(1)
            .write_bool(false)
            .write_bool(true)
            .write_varint(0);
        out.into_inner()
    }

    fn unique_temp_path(tag: &str) -> PathBuf {
        let sequence = TEST_PATH_SEQUENCE.fetch_add(1, AtomicOrdering::SeqCst);
        std::env::temp_dir().join(format!("axion-{tag}-{}-{sequence}", std::process::id()))
    }

    fn accept_test_server(tag: &str, configure: impl FnOnce(&mut ServerConfig)) -> Server {
        let mut config = ServerConfig::default();
        config.data_root = unique_temp_path(tag);
        config.port = 0;
        config.audit_log = false;
        config.save_on_stop = false;
        config.backup_keep = 0;
        configure(&mut config);
        let server = Server::new(config);
        server
            .shared
            .transition_lifecycle(LifecycleState::Starting)
            .unwrap();
        server
            .shared
            .transition_lifecycle(LifecycleState::Running)
            .unwrap();
        server
    }

    fn local_listener() -> (TcpListener, SocketAddr) {
        // Dual-stack loopback listener: IPv4 peers arrive as ::ffff:127.0.0.1
        // and IPv6 peers as ::1, giving two distinct per-IP throttle buckets.
        let listener = TcpListener::bind("[::]:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let address = listener.local_addr().unwrap();
        (listener, address)
    }

    fn loopback_v4(address: SocketAddr) -> SocketAddr {
        format!("127.0.0.1:{}", address.port()).parse().unwrap()
    }

    fn loopback_v6(address: SocketAddr) -> SocketAddr {
        format!("[::1]:{}", address.port()).parse().unwrap()
    }

    fn warning_count(shared: &SharedState, needle: &str) -> usize {
        shared
            .log_sink()
            .history()
            .snapshot()
            .iter()
            .filter(|record| record.message.contains(needle))
            .count()
    }

    #[test]
    fn accept_batch_is_capped_and_rate_limits_a_burst() {
        let server = accept_test_server("accept-flood", |config| {
            config.connection_rate_per_ip = 2;
        });
        let (listener, address) = local_listener();
        let mut peers = Vec::new();
        for _ in 0..(MAX_ACCEPTS_PER_PASS + 6) {
            peers.push(TcpStream::connect(loopback_v4(address)).unwrap());
        }

        let mut warnings = WarningGate::new();
        let first = server.drain_accepts(&listener, &mut warnings);
        assert_eq!(first.processed, MAX_ACCEPTS_PER_PASS);
        assert_eq!(first.accepted.len(), 2);
        assert_eq!(first.rejected, MAX_ACCEPTS_PER_PASS - 2);
        assert_eq!(
            server.shared.health().metrics().accepted_connections.get(),
            2
        );
        assert_eq!(
            server.shared.health().metrics().rejected_connections.get(),
            (MAX_ACCEPTS_PER_PASS - 2) as u64
        );

        // The remaining sockets stay pending for the next pass, after the run
        // loop has had a chance to tick, reap and reload configuration.
        let second = server.drain_accepts(&listener, &mut warnings);
        assert_eq!(second.processed, 6);
        assert!(second.accepted.is_empty());
        assert_eq!(second.rejected, 6);
        assert_eq!(
            warning_count(&server.shared, "connection rate limit for"),
            1
        );

        server.shared.stop();
        let _ = std::fs::remove_dir_all(&server.shared.config().data_root);
    }

    #[test]
    fn rate_limited_flood_does_not_starve_normal_accepts() {
        let server = accept_test_server("accept-fairness", |config| {
            config.connection_rate_per_ip = 2;
        });
        let (listener, address) = local_listener();
        let normal_peer = TcpStream::connect(loopback_v6(address)).unwrap();
        let mut flood_peers = Vec::new();
        for _ in 0..MAX_ACCEPTS_PER_PASS {
            flood_peers.push(TcpStream::connect(loopback_v4(address)).unwrap());
        }

        let mut warnings = WarningGate::new();
        let first = server.drain_accepts(&listener, &mut warnings);
        assert_eq!(first.processed, MAX_ACCEPTS_PER_PASS);
        assert_eq!(first.accepted.len(), 3);
        assert!(first
            .accepted
            .iter()
            .any(|accepted| accepted.connection.addr.ip() == "::1".parse::<IpAddr>().unwrap()));
        assert_eq!(first.rejected, MAX_ACCEPTS_PER_PASS - 3);

        let second = server.drain_accepts(&listener, &mut warnings);
        assert_eq!(second.processed, 1);
        assert!(second.accepted.is_empty());
        assert_eq!(second.rejected, 1);
        assert_eq!(
            server.shared.health().metrics().accepted_connections.get(),
            3
        );

        drop((normal_peer, flood_peers));
        server.shared.stop();
        let _ = std::fs::remove_dir_all(&server.shared.config().data_root);
    }

    #[test]
    fn simultaneous_connection_limit_still_applies_during_accepts() {
        let server = accept_test_server("accept-limiter", |config| {
            config.connection_rate_per_ip = 100;
            config.max_connections_per_ip = 2;
        });
        let (listener, address) = local_listener();
        let peers: Vec<_> = (0..4)
            .map(|_| TcpStream::connect(loopback_v4(address)).unwrap())
            .collect();

        let mut warnings = WarningGate::new();
        let batch = server.drain_accepts(&listener, &mut warnings);
        assert_eq!(batch.processed, 4);
        assert_eq!(batch.accepted.len(), 2);
        assert_eq!(batch.rejected, 2);
        assert_eq!(
            server.shared.health().metrics().rejected_connections.get(),
            2
        );
        assert!(warning_count(&server.shared, "connection limit reached") >= 1);

        drop(peers);
        server.shared.stop();
        let _ = std::fs::remove_dir_all(&server.shared.config().data_root);
    }

    #[test]
    fn tick_schedule_preserves_phase_without_drift() {
        let base = Instant::now();
        let mut schedule = TickSchedule::new(base);
        let mut now = base;
        let mut due_total = 0u128;
        for _ in 0..200 {
            now += Duration::from_millis(5);
            let due = schedule.due(now);
            assert!(due <= 1, "unexpected backlog {due} at {now:?}");
            if due > 0 {
                let (ran, dropped) = schedule.advance(due, now);
                assert_eq!(dropped, 0);
                due_total += ran;
            }
        }
        assert_eq!(due_total, 20);
        // The last simulated loop lands exactly on the 1 s deadline; after
        // running that tick the next deadline is one full period later.
        assert_eq!(schedule.deadline, base + Duration::from_millis(1_050));
        assert_eq!(schedule.due(now), 0);
    }

    #[test]
    fn tick_schedule_catches_up_only_a_bounded_number_of_ticks() {
        let base = Instant::now();
        let mut schedule = TickSchedule::new(base);
        let now = base + Duration::from_millis(1_050);
        let due = schedule.due(now);
        assert_eq!(due, 21);

        let (ran, dropped) = schedule.advance(due, now);
        assert_eq!(ran, MAX_CATCHUP_TICKS as u128);
        assert_eq!(dropped, 17);
        assert_eq!(schedule.deadline, now + TICK_DURATION);
        // Resynchronising prevents a far-behind loop from spinning on the same
        // backlog on its very next iteration.
        assert_eq!(schedule.due(now), 0);
    }

    #[test]
    fn tick_lag_warnings_report_backlog_and_are_rate_limited() {
        let message = tick_lag_message(7, MAX_CATCHUP_TICKS as u128, 3);
        assert!(message.contains("7 tick(s) behind schedule"));
        assert!(message.contains("dropped 3"));
        assert!(message.len() < 160);

        let base = Instant::now();
        let mut warnings = WarningGate::new();
        assert!(warnings.allow(base));
        assert!(!warnings.allow(base + Duration::from_millis(500)));
        assert!(warnings.allow(base + WARNING_LOG_INTERVAL));
    }

    #[test]
    fn tick_stall_degrades_health_and_recovers_on_next_tick() {
        let mut config = ServerConfig::default();
        config.data_root = unique_temp_path("health-stall");
        config.port = 0;
        let mut server = Server::new(config);
        let shared = server.shared.clone();
        shared
            .transition_lifecycle(LifecycleState::Starting)
            .unwrap();
        shared
            .transition_lifecycle(LifecycleState::Running)
            .unwrap();
        server.shared.health().begin_running();
        assert_eq!(shared.health().snapshot().health_line(), "ok");

        let stall_ns = (TICK_DURATION * 6).as_nanos() as u64;
        server.tick(stall_ns);
        let degraded = shared.health().snapshot();
        assert!(!degraded.is_healthy());
        assert_eq!(
            degraded.reason.as_deref(),
            Some(format!("tick stalled {} ms", stall_ns / 1_000_000).as_str())
        );
        server.write_health_files();
        let logs = shared
            .config()
            .resolve_data_path(std::path::Path::new("logs"))
            .unwrap();
        let health_text = std::fs::read_to_string(logs.join("health.txt")).unwrap();
        assert!(health_text.starts_with("degraded: tick stalled"));

        server.tick(TICK_DURATION.as_nanos() as u64);
        assert_eq!(shared.health().snapshot().health_line(), "ok");
        let _ = std::fs::remove_dir_all(&shared.config().data_root);
        shared.stop();
    }

    #[test]
    fn shutdown_joins_client_tasks_after_closing_sockets() {
        let mut config = ServerConfig::default();
        config.data_root = unique_temp_path("client-shutdown");
        config.port = 0;
        let mut server = Server::new(config);
        let shared = server.shared.clone();
        shared
            .transition_lifecycle(LifecycleState::Starting)
            .unwrap();
        shared
            .transition_lifecycle(LifecycleState::Running)
            .unwrap();

        let (socket, peer) = tcp_pair();
        let connection =
            Arc::new(Connection::new(socket, "127.0.0.1:99".parse().unwrap(), 99).unwrap());
        let task_shared = shared.clone();
        let task_connection = connection.clone();
        let handle = thread::Builder::new()
            .name("axion-client-99".to_owned())
            .spawn(move || {
                // Mimic `handle_client`: a blocked read must be released by the
                // shutdown socket close, then the stop flag ends the loop.
                while task_shared.running() {
                    match task_connection.read_packet() {
                        Ok(ReadOutcome::Timeout) | Ok(ReadOutcome::Packet(..)) => {}
                        _ => break,
                    }
                }
            })
            .unwrap();
        server
            .client_handles
            .push(ClientTaskHandle { connection, handle });

        let started = Instant::now();
        server.shutdown();
        assert!(started.elapsed() < Duration::from_secs(5));
        assert!(server.client_handles.is_empty());
        drop(peer);
        let _ = std::fs::remove_dir_all(&shared.config().data_root);
    }

    #[test]
    fn tick_updates_the_watchdog_heartbeat_and_phase() {
        let mut config = ServerConfig::default();
        config.data_root = unique_temp_path("watchdog-phase");
        config.port = 0;
        let mut server = Server::new(config);
        server.watchdog.beat(TickPhase::Accept);
        assert_eq!(server.watchdog.snapshot().phase, TickPhase::Accept);

        server.tick(TICK_DURATION.as_nanos() as u64);
        let snapshot = server.watchdog.snapshot();
        assert_eq!(snapshot.phase, TickPhase::Idle);
        assert!(snapshot.last_beat_ms <= server.watchdog.elapsed_ms());

        let _ = std::fs::remove_dir_all(&server.shared.config().data_root);
    }

    #[test]
    fn autosave_creates_bounded_automatic_backups() {
        let root = unique_temp_path("auto-backup");
        std::fs::create_dir_all(&root).unwrap();
        std::fs::write(root.join("server.toml"), "config-version = 1\n").unwrap();
        let mut config = ServerConfig::default();
        config.data_root = root.clone();
        config.audit_log = false;
        config.autosave_ticks = 0;
        config.backup_keep = 2;
        let server = Server::new(config);
        for _ in 0..4 {
            server.autosave("interval");
            assert!(server.shared().backup_store().list().unwrap().len() <= 2);
        }
        let backups = server.shared().backup_store().list().unwrap();
        assert_eq!(backups.len(), 2);
        drop(server);
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn zero_backup_keep_disables_automatic_backups() {
        let root = unique_temp_path("no-auto-backup");
        std::fs::create_dir_all(&root).unwrap();
        let mut config = ServerConfig::default();
        config.data_root = root.clone();
        config.audit_log = false;
        config.autosave_ticks = 0;
        config.backup_keep = 0;
        let server = Server::new(config);
        server.autosave("interval");
        assert!(server.shared().backup_store().list().unwrap().is_empty());
        drop(server);
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn shutdown_summary_logs_recorded_phases() {
        let root = unique_temp_path("timing-shutdown");
        std::fs::create_dir_all(&root).unwrap();
        let mut config = ServerConfig::default();
        config.data_root = root.clone();
        config.audit_log = false;
        config.autosave_ticks = 0;
        config.save_on_stop = false;
        config.backup_keep = 0;
        let mut server = Server::new(config);
        server
            .shared()
            .record_timing("config", Duration::from_millis(1));
        server.shutdown();

        let summary = server.shared().timing_summary();
        assert_eq!(summary.millis("config"), Some(1));
        assert!(summary.millis("disconnect").is_some());
        assert!(summary.millis("plugin-shutdown").is_some());
        let history = server.shared().log_sink().history().snapshot();
        assert!(
            history.iter().any(|line| {
                line.message.contains("timing: config=") && line.message.contains("disconnect=")
            }),
            "timing line missing from {history:?}"
        );
        drop(server);
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn client_settings_are_stored_in_config_and_play_states() {
        let shared = SharedState::new(ServerConfig::default());
        let (socket, _peer) = tcp_pair();
        let connection =
            Arc::new(Connection::new(socket, "127.0.0.1:42".parse().unwrap(), 42).unwrap());
        connection.set_state(ClientState::Config);
        handle_packet(
            &shared,
            &connection,
            packets::config::SETTINGS,
            &settings_body(),
        )
        .unwrap();
        let settings = connection.settings().unwrap();
        assert_eq!(settings.locale, "en_us");
        assert_eq!(settings.view_distance, 8);
        assert!(settings.chat_colors);
        assert_eq!(settings.skin_parts, 0x7f);
        assert_eq!(settings.main_hand, 1);
        assert!(!settings.text_filtering);
        assert!(settings.server_listing);
        assert_eq!(settings.particle_status, crate::state::ParticleStatus::All);

        connection.set_state(ClientState::Play);
        let mut updated = settings_body();
        updated[0] = 2; // VarInt locale length prefix before "de".
        updated.splice(1..6, b"de".iter().copied());
        handle_packet(&shared, &connection, PLAY_SETTINGS, &updated).unwrap();
        assert_eq!(connection.settings().unwrap().locale, "de");

        assert!(handle_packet(&shared, &connection, PLAY_SETTINGS, &[1, b'x']).is_err());
        connection.close();
    }

    #[test]
    fn vanilla_configuration_packets_are_accepted() {
        let shared = SharedState::new(ServerConfig::default());
        let (socket, _peer) = tcp_pair();
        let connection =
            Arc::new(Connection::new(socket, "127.0.0.1:40".parse().unwrap(), 40).unwrap());
        connection.set_state(ClientState::Config);

        let mut payload = Writer::new();
        payload
            .write_string("minecraft:brand")
            .write_bytes(b"vanilla");
        handle_packet(
            &shared,
            &connection,
            CONFIG_CUSTOM_PAYLOAD,
            &payload.into_inner(),
        )
        .unwrap();

        handle_packet(
            &shared,
            &connection,
            packets::config::SETTINGS,
            &settings_body(),
        )
        .unwrap();
        assert_eq!(connection.settings().unwrap().view_distance, 8);

        for id in [
            packets::config::SELECT_KNOWN_PACKS,
            CONFIG_COOKIE_RESPONSE,
            CONFIG_RESOURCE_PACK_RECEIVE,
            CONFIG_CUSTOM_CLICK_ACTION,
            CONFIG_ACCEPT_CODE_OF_CONDUCT,
        ] {
            handle_packet(&shared, &connection, id, &[]).unwrap();
        }

        connection.request_keepalive(42);
        let mut pong = Writer::new();
        pong.write_i32(42);
        handle_packet(&shared, &connection, CONFIG_PONG, &pong.into_inner()).unwrap();
        assert!(!connection.acknowledge_keepalive(42, shared.tick()));

        assert_eq!(connection.state(), ClientState::Config);
        assert!(!connection.is_closed());
        connection.close();
    }

    #[test]
    fn malformed_configuration_custom_payload_is_rejected() {
        let shared = SharedState::new(ServerConfig::default());
        let (socket, _peer) = tcp_pair();
        let connection =
            Arc::new(Connection::new(socket, "127.0.0.1:41".parse().unwrap(), 41).unwrap());
        connection.set_state(ClientState::Config);
        assert!(handle_packet(&shared, &connection, CONFIG_CUSTOM_PAYLOAD, &[5, b'a']).is_err());
        assert!(handle_packet(&shared, &connection, CONFIG_CUSTOM_PAYLOAD, &[0]).is_err());
        connection.close();
    }

    #[test]
    fn teleport_confirmations_must_match_a_pending_server_id() {
        let (socket, _peer) = tcp_pair();
        let connection = Connection::new(socket, "127.0.0.1:30".parse().unwrap(), 30).unwrap();
        let id = connection.issue_teleport();
        assert!(id > 0);
        assert!(!connection.confirm_teleport(id.wrapping_add(1)));
        assert!(connection.confirm_teleport(id));
        assert!(!connection.confirm_teleport(id));
        connection.close();

        let shared = SharedState::new(ServerConfig::default());
        let (socket, mut peer) = tcp_pair();
        peer.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        let connection =
            Arc::new(Connection::new(socket, "127.0.0.1:33".parse().unwrap(), 33).unwrap());
        connection.set_state(ClientState::Play);
        connection.set_position(0.5, 64.0, 0.5, 0.0, 0.0);
        let pending = connection.issue_teleport();
        let stale = pending.wrapping_add(2);
        let body = teleport_confirm_body(stale, 6.0, 64.0, 7.0, 0.0, 0.0);
        let mut decoder = FrameDecoder::new(MAX_FRAME_LEN);

        assert!(
            handle_packet(&shared, &connection, packets::play::TELEPORT_CONFIRM, &body).is_ok()
        );
        assert_eq!(connection.position(), (0.5, 64.0, 0.5, 0.0, 0.0));
        connection.flush_outbound().unwrap();

        let frame = next_outbound_frame(&mut peer, &mut decoder);
        assert_eq!(frame.0, packets::play::POSITION);
        let fresh = axion_protocol::Cursor::new(&frame.1).read_varint().unwrap();
        assert_ne!(fresh, pending);
        assert_ne!(fresh, stale);
        assert!(!connection.confirm_teleport(stale));
        assert!(connection.confirm_teleport(fresh));
        assert!(!connection.confirm_teleport(fresh));
        shared.remove_player(connection.id);
        connection.close();
    }

    #[test]
    fn movement_validation_normalizes_and_bounds_updates() {
        let shared = SharedState::new(ServerConfig::default());
        let (socket, _peer) = tcp_pair();
        let connection =
            Arc::new(Connection::new(socket, "127.0.0.1:31".parse().unwrap(), 31).unwrap());
        connection.set_profile(crate::state::PlayerProfile {
            username: "Alex".to_owned(),
            uuid: [31; 16],
            entity_id: 31,
        });
        connection.set_state(ClientState::Play);
        connection.set_position(0.0, 64.0, 0.0, 0.0, 0.0);

        let (x, y, z, yaw, pitch) =
            validated_position(&connection, 1.0, 64.0, 2.0, 370.0, 100.0).unwrap();
        assert_eq!((x, y, z), (1.0, 64.0, 2.0));
        assert_eq!(yaw, normalize_yaw(370.0));
        assert_eq!(pitch, 90.0);
        assert!(validated_position(&connection, f64::NAN, 64.0, 0.0, 0.0, 0.0).is_err());
        assert!(validated_position(&connection, f64::INFINITY, 64.0, 0.0, 0.0, 0.0).is_err());
        assert!(validated_position(&connection, 1000.0, 64.0, 0.0, 0.0, 0.0).is_err());

        let plain = movement_body(1.0, 64.0, 2.0, 0);
        assert!(handle_packet(&shared, &connection, packets::play::POSITION_IN, &plain).is_ok());
        assert_eq!(connection.position(), (1.0, 64.0, 2.0, 0.0, 0.0));
        let mut truncated = plain.clone();
        truncated.pop();
        assert!(
            handle_packet(&shared, &connection, packets::play::POSITION_IN, &truncated).is_err()
        );
        assert_eq!(connection.position(), (1.0, 64.0, 2.0, 0.0, 0.0));

        let look = movement_look_body(2.0, 64.0, 3.0, 370.0, 100.0, 0);
        assert!(
            handle_packet(&shared, &connection, packets::play::POSITION_LOOK_IN, &look).is_ok()
        );
        let expected = (2.0, 64.0, 3.0, normalize_yaw(370.0), 90.0);
        assert_eq!(connection.position(), expected);
        let mut truncated = look;
        truncated.pop();
        assert!(handle_packet(
            &shared,
            &connection,
            packets::play::POSITION_LOOK_IN,
            &truncated
        )
        .is_err());
        assert_eq!(connection.position(), expected);
        connection.close();
    }

    #[test]
    fn rejected_movement_resyncs_with_a_fresh_teleport_id() {
        let shared = SharedState::new(ServerConfig::default());
        let (socket, mut peer) = tcp_pair();
        peer.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        let connection =
            Arc::new(Connection::new(socket, "127.0.0.1:32".parse().unwrap(), 32).unwrap());
        connection.set_profile(crate::state::PlayerProfile {
            username: "Steve".to_owned(),
            uuid: [32; 16],
            entity_id: 32,
        });
        connection.set_state(ClientState::Play);
        connection.set_position(0.5, 64.0, 0.5, 0.0, 0.0);

        resync_player(&shared, &connection);
        connection.flush_outbound().unwrap();

        let mut decoder = FrameDecoder::new(MAX_FRAME_LEN);
        let frame = next_outbound_frame(&mut peer, &mut decoder);
        assert_eq!(frame.0, packets::play::POSITION);
        let first = axion_protocol::Cursor::new(&frame.1).read_varint().unwrap();
        assert!(connection.confirm_teleport(first));
        assert!(!connection.confirm_teleport(first));

        let rejected = movement_body(1000.0, 64.0, 0.5, 0);
        assert!(handle_packet(&shared, &connection, packets::play::POSITION_IN, &rejected).is_ok());
        assert_eq!(connection.position(), (0.5, 64.0, 0.5, 0.0, 0.0));
        connection.flush_outbound().unwrap();
        let frame = next_outbound_frame(&mut peer, &mut decoder);
        assert_eq!(frame.0, packets::play::POSITION);
        let second = axion_protocol::Cursor::new(&frame.1).read_varint().unwrap();
        assert!(second > first);
        assert!(connection.confirm_teleport(second));
        assert!(!connection.confirm_teleport(second));
        shared.remove_player(connection.id);
        connection.close();
    }

    #[test]
    fn leave_removes_the_tab_entry_from_remaining_clients() {
        let shared = SharedState::new(ServerConfig::default());
        let (socket_a, mut peer_a) = tcp_pair();
        peer_a
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let player_a =
            Arc::new(Connection::new(socket_a, "127.0.0.1:20".parse().unwrap(), 20).unwrap());
        player_a.set_profile(crate::state::PlayerProfile {
            username: "Alex".to_owned(),
            uuid: [1; 16],
            entity_id: 20,
        });
        player_a.set_state(ClientState::Play);
        shared.add_player(Arc::clone(&player_a));

        let (socket_b, _peer_b) = tcp_pair();
        let player_b =
            Arc::new(Connection::new(socket_b, "127.0.0.1:21".parse().unwrap(), 21).unwrap());
        player_b.set_profile(crate::state::PlayerProfile {
            username: "Steve".to_owned(),
            uuid: [2; 16],
            entity_id: 21,
        });
        player_b.set_state(ClientState::Play);
        shared.add_player(Arc::clone(&player_b));

        broadcast_player_remove(&shared, &[2; 16], Some(player_b.id));
        player_a.flush_outbound().unwrap();

        let mut decoder = FrameDecoder::new(MAX_FRAME_LEN);
        let mut buffer = [0u8; 512];
        let frame = loop {
            if let Some(frame) = decoder.next_frame().unwrap() {
                break frame;
            }
            let count = peer_a.read(&mut buffer).unwrap();
            assert!(count > 0, "no player_remove frame received");
            decoder.push(&buffer[..count]);
        };
        assert_eq!(frame.0, packets::play::PLAYER_REMOVE);
        let mut cursor = axion_protocol::Cursor::new(&frame.1);
        assert_eq!(cursor.read_varint().unwrap(), 1);
        assert_eq!(cursor.read_uuid().unwrap(), [2; 16]);

        shared.remove_player(player_a.id);
        shared.remove_player(player_b.id);
        player_a.close();
        player_b.close();
    }

    #[test]
    fn shared_entity_registry_tracks_players_positions_and_removal() {
        let shared = SharedState::new(ServerConfig::default());
        let uuid = [5u8; 16];
        let id = shared.spawn_player_entity(uuid, (1.0, 64.0, 2.0)).unwrap();
        assert!(id > 0);
        let kind = crate::player::EntityKind::new(crate::player::EntityKind::PLAYER);
        let entity = shared.entities().get(id).unwrap();
        assert_eq!(entity.uuid, Some(uuid));
        assert_eq!(entity.kind, kind);
        assert_eq!(shared.entities().by_kind(&kind).len(), 1);
        assert!(shared.entities().set_position(id, (3.0, 64.0, 4.0)).is_ok());
        assert_eq!(
            shared.entities().get(id).unwrap().position,
            (3.0, 64.0, 4.0)
        );

        let (socket, _peer) = tcp_pair();
        let connection =
            Arc::new(Connection::new(socket, "127.0.0.1:12".parse().unwrap(), 4).unwrap());
        connection.set_profile(crate::state::PlayerProfile {
            username: "Alex".to_owned(),
            uuid,
            entity_id: id,
        });
        connection.set_state(ClientState::Play);
        shared.add_player(Arc::clone(&connection));
        disconnect(&connection, &shared, "test removal");
        shared.remove_player(connection.id);
        assert!(shared.entities().get(id).is_none());
        assert!(shared.players().is_empty());
    }

    #[test]
    fn graceful_stop_saves_before_stopped_event_and_restart_restores_position() {
        let root = unique_temp_path("restart-restore");
        std::fs::create_dir_all(&root).unwrap();
        let uuid = [7u8; 16];
        let position = (123.5, 70.0, -42.25, 1.0, -0.5);
        let mut config = ServerConfig::default();
        config.data_root = root.clone();
        config.audit_log = false;
        config.autosave_ticks = 0;
        config.backup_keep = 0;
        config.spawn_chunk_radius = 0;

        let mut first = Server::new(config.clone());
        let shared = Arc::clone(first.shared());
        let (socket, _peer) = tcp_pair();
        let connection =
            Arc::new(Connection::new(socket, "127.0.0.1:9".parse().unwrap(), 1).unwrap());
        connection.set_profile(crate::state::PlayerProfile {
            username: "Alex".to_owned(),
            uuid,
            entity_id: 1,
        });
        connection.set_state(ClientState::Play);
        connection.set_position(position.0, position.1, position.2, position.3, position.4);
        shared.add_player(Arc::clone(&connection));

        let saved_at_stop = Arc::new(Mutex::new(None));
        let event_root = root.clone();
        let event_saved = Arc::clone(&saved_at_stop);
        let subscription = shared
            .events()
            .subscribe(EVENT_SERVER_STOPPED, 0, move |_, _| {
                match load_player(&event_root, &uuid) {
                    Ok(Some(record)) => *event_saved.lock().unwrap() = Some(record.position),
                    Ok(None) => {}
                    Err(error) => panic!("stopped event saw an unreadable save: {error}"),
                }
            });

        first.shutdown();
        drop(subscription);
        assert_eq!(*saved_at_stop.lock().unwrap(), Some(position));
        drop(first);

        let second = Server::new(config);
        let (socket, _peer) = tcp_pair();
        let rejoined =
            Arc::new(Connection::new(socket, "127.0.0.1:10".parse().unwrap(), 2).unwrap());
        rejoined.set_profile(crate::state::PlayerProfile {
            username: "Alex".to_owned(),
            uuid,
            entity_id: 2,
        });
        enter_play(second.shared(), &rejoined).unwrap();
        assert_eq!(rejoined.position(), position);
        drop(second);
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn shutdown_survives_a_player_save_failure() {
        let root = unique_temp_path("save-failure");
        std::fs::create_dir_all(&root).unwrap();
        let uuid = [9u8; 16];
        let mut config = ServerConfig::default();
        config.data_root = root.clone();
        config.audit_log = false;
        config.autosave_ticks = 0;
        config.backup_keep = 0;
        config.save_on_stop = true;

        let mut server = Server::new(config);
        let (socket, _peer) = tcp_pair();
        let connection =
            Arc::new(Connection::new(socket, "127.0.0.1:11".parse().unwrap(), 3).unwrap());
        connection.set_profile(crate::state::PlayerProfile {
            username: "Alex".to_owned(),
            uuid,
            entity_id: 3,
        });
        connection.set_state(ClientState::Play);
        connection.set_position(1.0, 64.0, 2.0, 0.0, 0.0);
        server.shared().add_player(Arc::clone(&connection));
        std::fs::create_dir_all(crate::persistence::player_path(&root, &uuid)).unwrap();

        server.shutdown();
        assert_eq!(server.shared().lifecycle_state(), LifecycleState::Stopped);
        let history = server.shared().log_sink().history().snapshot();
        assert!(history
            .iter()
            .any(|record| record.message.contains("autosave shutdown failed for Alex")));
        drop(server);
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn startup_exit_codes_are_stable() {
        assert_eq!(EXIT_OK, 0);
        assert_eq!(EXIT_IO, 1);
        assert_eq!(EXIT_CONFIG, 2);
        assert_eq!(EXIT_BIND, 3);
        assert_eq!(EXIT_PLUGIN, 4);
        assert_eq!(EXIT_DATA, 5);
        assert_eq!(EXIT_SMOKE, 6);
        assert_eq!(StartupFailure::Bind.code(), EXIT_BIND);
        assert_eq!(StartupFailure::Plugin.code(), EXIT_PLUGIN);
        assert_eq!(StartupFailure::Data.code(), EXIT_DATA);
    }

    #[test]
    fn bind_errors_are_actionable() {
        let address: SocketAddr = "127.0.0.1:25565".parse().unwrap();
        let in_use = StartupError::bind(address, &io::Error::from(io::ErrorKind::AddrInUse));
        assert_eq!(in_use.code, EXIT_BIND);
        assert_eq!(in_use.failure, StartupFailure::Bind);
        assert!(in_use.message.contains("25565 is already in use"));
        assert!(in_use.message.contains("server.toml"));
        assert!(in_use.to_string().contains("exit code 3"));

        let denied = StartupError::bind(address, &io::Error::from(io::ErrorKind::PermissionDenied));
        assert!(denied.message.contains("port >= 1024"));
    }

    #[test]
    fn plugin_and_data_errors_carry_stable_codes() {
        let plugin = StartupError::plugin(&["plugins/bad.so: incompatible descriptor".to_owned()]);
        assert_eq!(plugin.code, EXIT_PLUGIN);
        assert!(plugin.message.contains("plugins/bad.so"));
        assert!(plugin.message.contains("fix or remove"));

        let data = StartupError::data(Path::new("plugins"), "create", "permission denied");
        assert_eq!(data.code, EXIT_DATA);
        assert_eq!(data.failure, StartupFailure::Data);
        assert!(data.message.contains("plugins"));
        assert!(data.message.contains("permission denied"));
    }

    #[test]
    fn status_server_info_uses_version_constants() {
        let body = status_server_info("Axion test", 20, 3);
        let mut cursor = axion_protocol::Cursor::new(&body);
        let json = cursor.read_string().unwrap();
        assert!(json.contains(&format!("\"name\":\"{}\"", crate::GAME_VERSION)));
        assert!(json.contains(&format!("\"protocol\":{}", crate::PROTOCOL_VERSION)));
        assert!(json.contains("Axion test"));
    }

    #[test]
    fn prepare_data_paths_rejects_a_file_and_creates_missing_directories() {
        use crate::persistence::prepare_data_paths;

        let file = PathBuf::from(format!("axion-data-file-{}-{}", std::process::id(), 1));
        let _ = std::fs::remove_file(&file);
        std::fs::write(&file, b"not a directory").unwrap();
        let mut config = ServerConfig::default();
        config.data_root = file.clone();
        let error = StartupError::data(&file, "prepare", &prepare_data_paths(&config).unwrap_err());
        assert_eq!(error.code, EXIT_DATA);
        assert!(error
            .message
            .to_ascii_lowercase()
            .contains("not a directory"));
        std::fs::remove_file(&file).unwrap();

        let directory = PathBuf::from(format!("axion-data-dir-{}-{}", std::process::id(), 2));
        let mut config = ServerConfig::default();
        config.data_root = directory.clone();
        assert!(prepare_data_paths(&config).is_ok());
        for name in [
            "worlds",
            "worlds/world",
            "worlds/nether",
            "worlds/end",
            "worlds/data",
            "plugins",
            "logs",
            "backups",
        ] {
            assert!(directory.join(name).is_dir());
        }
        std::fs::remove_dir_all(&directory).unwrap();
    }

    #[test]
    fn bind_failure_stops_the_lifecycle_and_emits_events() {
        let holder = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = holder.local_addr().unwrap().port();
        let plugins_dir = unique_temp_path("bind-plugins");
        let data_root = PathBuf::from(format!("axion-bind-data-{}", port));
        let _ = std::fs::remove_dir_all(&data_root);
        let config = ServerConfig {
            bind: "127.0.0.1".parse().unwrap(),
            port,
            data_root: data_root.clone(),
            plugins_dir: plugins_dir.clone(),
            ..ServerConfig::default()
        };
        let mut server = Server::new(config);
        let shared = Arc::clone(server.shared());
        let seen = Arc::new(Mutex::new(Vec::new()));
        let mut subscriptions = Vec::new();
        for event in [
            EVENT_SERVER_STARTING,
            EVENT_SERVER_STOPPING,
            EVENT_SERVER_STOPPED,
        ] {
            let seen = Arc::clone(&seen);
            subscriptions.push(shared.events().subscribe(event, 0, move |_, _| {
                seen.lock().unwrap().push(event);
            }));
        }

        let error = server.run().unwrap_err();
        assert_eq!(error.code, EXIT_BIND);
        let summary = shared.timing_summary();
        for phase in [
            "data",
            "registries",
            "plugins",
            "bind",
            "disconnect",
            "plugin-shutdown",
        ] {
            assert!(
                summary.millis(phase).is_some(),
                "missing timing phase {phase}: {}",
                summary.line()
            );
        }
        assert!(summary.line().starts_with("data="));
        assert_eq!(shared.lifecycle_state(), LifecycleState::Stopped);
        assert!(!shared.running());
        assert_eq!(
            *seen.lock().unwrap(),
            vec![
                EVENT_SERVER_STARTING,
                EVENT_SERVER_STOPPING,
                EVENT_SERVER_STOPPED
            ]
        );

        drop(subscriptions);
        drop(holder);
        std::fs::remove_dir(&plugins_dir).unwrap();
        std::fs::remove_dir_all(&data_root).unwrap();
    }

    #[test]
    fn chat_slash_commands_use_the_shared_dispatcher() {
        let shared = SharedState::new(ServerConfig::default());
        let (socket, mut peer) = tcp_pair();
        peer.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        let connection =
            Arc::new(Connection::new(socket, "127.0.0.1:9".parse().unwrap(), 1).unwrap());
        connection.set_state(ClientState::Play);
        connection.set_profile(crate::state::PlayerProfile {
            username: "Alex".to_owned(),
            uuid: [1; 16],
            entity_id: 1,
        });
        shared.add_player(Arc::clone(&connection));

        let mut chat = Writer::new();
        chat.write_string("/tps")
            .write_i64(0)
            .write_i64(0)
            .write_bool(false)
            .write_varint(0)
            .write_bytes(&[0; 3])
            .write_u8(0);
        handle_play(
            &shared,
            &connection,
            packets::play::CHAT_MESSAGE,
            &chat.into_inner(),
        )
        .unwrap();
        connection.flush_outbound().unwrap();

        let mut decoder = FrameDecoder::new(MAX_FRAME_LEN);
        let mut buffer = [0u8; 2048];
        let frame = loop {
            if let Some(frame) = decoder.next_frame().unwrap() {
                break frame;
            }
            let count = peer.read(&mut buffer).unwrap();
            assert!(count > 0, "no reply from slash command");
            decoder.push(&buffer[..count]);
        };
        assert_eq!(frame.0, packets::play::SYSTEM_CHAT);
        assert!(
            String::from_utf8_lossy(&frame.1).contains("TPS (target 20)"),
            "unexpected reply: {:?}",
            String::from_utf8_lossy(&frame.1)
        );

        shared.remove_player(1);
        connection.close();
    }

    #[test]
    fn server_starts_with_no_plugins() {
        let mut config = ServerConfig::default();
        config.plugins_dir = std::path::PathBuf::from("/nonexistent/axion/plugins");
        let server = Server::new(config);
        assert_eq!(server.plugins.plugin_count(), 0);
        assert_eq!(server.shared().tick(), 0);
        assert!(server.shared().config().online_mode == false);
    }

    #[test]
    fn teleport_and_position_ids_are_distinct() {
        assert_ne!(packets::play::TELEPORT_CONFIRM, packets::play::POSITION_IN);
        assert_ne!(
            packets::play::TELEPORT_CONFIRM,
            packets::play::POSITION_LOOK_IN
        );

        let shared = SharedState::new(ServerConfig::default());
        let (socket, _peer) = tcp_pair();
        let connection =
            Arc::new(Connection::new(socket, "127.0.0.1:34".parse().unwrap(), 34).unwrap());
        connection.set_state(ClientState::Play);
        connection.set_position(0.5, 64.0, 0.5, 0.0, 0.0);
        let pending = connection.issue_teleport();
        let mut truncated = teleport_confirm_body(pending, 1.0, 64.0, 2.0, 0.0, 0.0);
        truncated.pop();

        assert!(handle_packet(
            &shared,
            &connection,
            packets::play::TELEPORT_CONFIRM,
            &truncated
        )
        .is_err());
        assert_eq!(connection.position(), (0.5, 64.0, 0.5, 0.0, 0.0));
        assert!(connection.confirm_teleport(pending));
        assert!(!connection.confirm_teleport(pending));
        shared.remove_player(connection.id);
        connection.close();
    }

    struct ServerThread(Server);

    // Test-only: the server stays on a single thread; the wrapper simply lets
    // it be moved into a spawned thread for the integration handshake below.
    unsafe impl Send for ServerThread {}

    impl ServerThread {
        fn run(&mut self) {
            self.0.run().unwrap();
        }
    }

    struct TestClient {
        stream: std::net::TcpStream,
        cipher: Option<axion_protocol::crypto::CipherStream>,
        threshold: i32,
    }

    impl TestClient {
        fn connect(port: u16) -> Self {
            let deadline = Instant::now() + Duration::from_secs(5);
            loop {
                if let Ok(stream) = std::net::TcpStream::connect(("127.0.0.1", port)) {
                    stream
                        .set_read_timeout(Some(Duration::from_secs(5)))
                        .unwrap();
                    return Self {
                        stream,
                        cipher: None,
                        threshold: -1,
                    };
                }
                assert!(Instant::now() < deadline, "server did not start listening");
                thread::sleep(Duration::from_millis(10));
            }
        }

        fn read_byte(&mut self) -> u8 {
            let mut byte = [0u8];
            self.stream.read_exact(&mut byte).unwrap();
            if let Some(cipher) = self.cipher.as_mut() {
                cipher.decrypt(&mut byte).unwrap();
            }
            byte[0]
        }

        fn read_varint(&mut self) -> i32 {
            let mut value = 0u32;
            for index in 0..5 {
                let byte = self.read_byte();
                value |= u32::from(byte & 0x7f) << (7 * index);
                if byte & 0x80 == 0 {
                    return value as i32;
                }
            }
            panic!("malformed frame length");
        }

        fn read_frame(&mut self) -> (u32, Vec<u8>) {
            let len = self.read_varint();
            assert!(len > 0);
            let mut data = vec![0u8; len as usize];
            self.stream.read_exact(&mut data).unwrap();
            if let Some(cipher) = self.cipher.as_mut() {
                cipher.decrypt(&mut data).unwrap();
            }
            let payload = if self.threshold >= 0 {
                axion_protocol::compression::decode_compressed(&data, axion_protocol::MAX_FRAME_LEN)
                    .unwrap()
            } else {
                data
            };
            let mut cursor = axion_protocol::Cursor::new(&payload);
            let id = cursor.read_varint().unwrap() as u32;
            (id, cursor.read_rest().to_vec())
        }

        fn send(&mut self, id: u32, body: Vec<u8>) {
            let mut frame =
                axion_protocol::compression::frame_packet_compressed(id, &body, self.threshold);
            if let Some(cipher) = self.cipher.as_mut() {
                cipher.encrypt(&mut frame).unwrap();
            }
            self.stream.write_all(&frame).unwrap();
        }
    }

    #[test]
    fn encrypted_and_compressed_login_reaches_play() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        drop(listener);

        let plugins_dir = std::env::temp_dir().join(format!("axion-audit-login-{port}"));
        std::fs::create_dir_all(&plugins_dir).unwrap();
        let data_root = PathBuf::from(format!("axion-audit-login-data-{port}"));
        let _ = std::fs::remove_dir_all(&data_root);
        let config = ServerConfig {
            bind: "127.0.0.1".parse().unwrap(),
            port,
            data_root: data_root.clone(),
            plugins_dir: plugins_dir.clone(),
            encryption: true,
            compression_threshold: 256,
            spawn_chunk_radius: 0,
            ..ServerConfig::default()
        };
        let server = Server::new(config);
        let key = server.shared().rsa_key().unwrap();
        let shared = server.shared().clone();
        let mut server_thread = ServerThread(server);
        let handle = thread::spawn(move || server_thread.run());

        let mut client = TestClient::connect(port);
        let mut handshake = axion_protocol::Writer::new();
        handshake
            .write_varint(packets::PROTOCOL_VERSION)
            .write_string("127.0.0.1")
            .write_u16(port)
            .write_varint(2);
        client.send(0x00, handshake.into_inner());

        let mut login_start = axion_protocol::Writer::new();
        login_start
            .write_string("AuditClient")
            .write_bytes(&[0u8; 16]);
        client.send(0x00, login_start.into_inner());

        let (id, body) = client.read_frame();
        assert_eq!(id, 0x01, "expected Encryption Begin");
        let mut cursor = axion_protocol::Cursor::new(&body);
        cursor.read_string().unwrap();
        assert_eq!(cursor.read_byte_array().unwrap(), key.public_der);
        let token = cursor.read_byte_array().unwrap();
        assert!(!cursor.read_bool().unwrap());

        let secret = [0x5au8; 16];
        let mut response = axion_protocol::Writer::new();
        response
            .write_byte_array(&key.encrypt_public(&secret).unwrap())
            .write_byte_array(&key.encrypt_public(&token).unwrap());
        client.send(0x01, response.into_inner());
        client.cipher = Some(axion_protocol::crypto::CipherStream::new(&secret).unwrap());

        let (id, body) = client.read_frame();
        assert_eq!(id, 0x03, "expected Set Compression");
        let threshold = axion_protocol::Cursor::new(&body).read_varint().unwrap();
        assert_eq!(threshold, 256);
        client.threshold = threshold;

        let (id, body) = client.read_frame();
        assert_eq!(id, 0x02, "expected Login Success");
        let mut success = axion_protocol::Cursor::new(&body);
        assert_eq!(success.read_uuid().unwrap(), offline_uuid("AuditClient"));
        assert_eq!(success.read_string().unwrap(), "AuditClient");
        assert_eq!(success.read_varint().unwrap(), 0);

        client.send(0x03, Vec::new());
        assert_eq!(client.read_frame().0, packets::config::FEATURE_FLAGS);
        assert_eq!(client.read_frame().0, packets::config::KNOWN_PACKS);
        client.send(packets::config::SELECT_KNOWN_PACKS, Vec::new());
        let mut registry_ids = Vec::new();
        let mut tags = false;
        loop {
            let (id, body) = client.read_frame();
            if id == packets::config::REGISTRY_DATA {
                let mut cursor = axion_protocol::Cursor::new(&body);
                registry_ids.push(cursor.read_string().unwrap().to_owned());
            }
            if id == packets::config::TAGS {
                tags = true;
            }
            if id == packets::config::FINISH {
                break;
            }
        }
        let expected_registry_ids: Vec<String> = registries()
            .iter()
            .map(|registry| registry.id.to_owned())
            .collect();
        assert_eq!(registry_ids, expected_registry_ids);
        assert!(tags);

        client.send(packets::config::FINISH, Vec::new());
        let (id, _) = client.read_frame();
        assert_eq!(
            id,
            packets::play::LOGIN,
            "expected Join Game after config finish"
        );

        shared.stop();
        handle.join().unwrap();
        std::fs::remove_dir_all(&plugins_dir).unwrap();
        std::fs::remove_dir_all(&data_root).unwrap();
    }

    #[test]
    fn update_tags_covers_every_captured_reference() {
        let body = config_update_tags_body();
        let mut cursor = axion_protocol::Cursor::new(&body);
        let groups = cursor.read_varint().unwrap() as usize;
        assert!(groups >= 10);
        let mut names = std::collections::BTreeSet::new();
        let mut pairs = std::collections::BTreeSet::new();
        for _ in 0..groups {
            let registry = cursor.read_string().unwrap();
            let tags = cursor.read_varint().unwrap() as usize;
            for _ in 0..tags {
                let tag = cursor.read_string().unwrap();
                assert_eq!(cursor.read_varint().unwrap(), 0);
                pairs.insert((registry.clone(), tag.clone()));
                names.insert(tag);
            }
        }
        assert_eq!(cursor.remaining(), 0);

        let source =
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../data/26.3/loginPacket.json");
        let text = std::fs::read_to_string(&source)
            .unwrap_or_else(|error| panic!("{}: {error}", source.display()));
        for piece in text.split("\"#minecraft:").skip(1) {
            let tag = piece.split('"').next().unwrap();
            let expected = format!("minecraft:{tag}");
            assert!(
                names.contains(&expected),
                "registry data references undefined tag {expected}"
            );
        }

        assert!(pairs.contains(&(
            "minecraft:item".to_owned(),
            "minecraft:enchantable/armor".to_owned()
        )));
        assert!(pairs.contains(&(
            "minecraft:block".to_owned(),
            "minecraft:infiniburn_overworld".to_owned()
        )));
        assert!(pairs.contains(&(
            "minecraft:entity_type".to_owned(),
            "minecraft:arrows".to_owned()
        )));
        assert!(pairs.contains(&(
            "minecraft:damage_type".to_owned(),
            "minecraft:is_fire".to_owned()
        )));
        assert!(pairs.contains(&(
            "minecraft:timeline".to_owned(),
            "minecraft:in_end".to_owned()
        )));
        assert!(!pairs.contains(&(
            "minecraft:worldgen/biome".to_owned(),
            "minecraft:in_end".to_owned()
        )));
        assert!(pairs.contains(&(
            "minecraft:dialog".to_owned(),
            "minecraft:quick_actions".to_owned()
        )));
        assert!(pairs.contains(&(
            "minecraft:enchantment".to_owned(),
            "minecraft:exclusive_set/damage".to_owned()
        )));
    }

    #[test]
    fn update_light_uses_vanilla_bitset_masks() {
        // Vanilla `BitSet.toByteArray()` uses little-endian words. Bits 1..=24
        // are the generated sections, with sentinel sections -1 and 24 at bits
        // 0 and 25 respectively.
        const FULL_MASK: &[u8] = &[0xfe, 0xff, 0xff, 0x01];
        const EMPTY_MASK: &[u8] = &[0x01, 0x00, 0x00, 0x02];

        let body = play_update_light_body(-3, 7, 24);
        let mut cursor = axion_protocol::Cursor::new(&body);
        assert_eq!(cursor.read_varint().unwrap(), -3);
        assert_eq!(cursor.read_varint().unwrap(), 7);

        assert_eq!(cursor.read_byte_array().unwrap(), FULL_MASK);
        assert_eq!(cursor.read_byte_array().unwrap(), FULL_MASK);
        assert_eq!(cursor.read_byte_array().unwrap(), EMPTY_MASK);
        assert_eq!(cursor.read_byte_array().unwrap(), EMPTY_MASK);

        for label in ["sky light", "block light"] {
            assert_eq!(cursor.read_varint().unwrap(), 24, "{label} array count");
            for _ in 0..24 {
                assert_eq!(cursor.read_byte_array().unwrap().len(), 2048);
            }
        }
        assert_eq!(cursor.remaining(), 0);
    }
}
