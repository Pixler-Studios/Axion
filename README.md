# Axion

Axion is an experimental Minecraft Java **26.3** (protocol **777**) server written in Rust. It is designed to be small, fast to start, and extensible from day one through a stable plugin API. See [COMPATIBILITY.md](COMPATIBILITY.md) for the supported-version policy and data provenance.

> **Status: 0.1 / playable skeleton.** Axion implements the networking handshake, status ping, offline and Mojang-authenticated online login, AES-128-CFB8 encryption, zlib packet compression, configuration/registries, spawn chunks, player list, chat broadcast, keep-alive, tick loop, seeded noise terrain generation (overworld), and plugin loading. It does **not** yet implement world persistence, caves/trees/structures, inventories, survival mechanics or dimensions.

## Highlights

- **No crates.io dependencies.** Every crate uses only `std`/`core` plus direct FFI to system zlib, OpenSSL `libcrypto` and libcurl.
- **Version locked.** The wire format and packet ids are vendored for 26.3/777 rather than guessed at runtime.
- **Vanilla login path.** Encryption, compression and online-mode session verification follow the 26.3 login sequence.
- **Vanilla registries.** The 32 captured 26.3 registries are pre-encoded to a binary blob and all 32 are sent during configuration in captured order, matching vanilla's synchronized-registry list.
- **Plugin system from day one.** In-process Rust plugins and dynamically loaded C ABI `cdylib` plugins share the same event model.
- **Small release binary.** `panic = "abort"`, LTO, stripping and a release profile tuned for size/speed.

## Requirements

- Rust **1.100+** (`rustc`, `cargo`)
- Rust and low-level C only; no Python or other interpreted tooling in the supported workflow
- System libraries zlib (`libz`), OpenSSL (`libcrypto`) and libcurl, with development headers for linking; dynamic plugin loading also links libdl
- Linux for dynamic plugin loading via `dlopen` (the test suite itself is portable)

The build does not download or run Mojang software. The block states used by the
built-in generator are a small curated table in `axion-core`; the vendored 26.3
registry blob is already checked in.

Exact link names, example development packages and verification commands are in [CONTRIBUTING.md](CONTRIBUTING.md).

## Quick start

```sh
git clone https://github.com/Pixler-Studios/Axion.git
cd Axion
cargo build --release
./target/release/axion
```

On first launch Axion writes `server.toml` in the working directory if it does not exist. On startup Axion also creates required data directories under the configured `data-root` (including `plugins/`, `worlds/world/`, `worlds/nether/`, `worlds/end/`, `players/`, `logs/`, and `backups/`) if they are missing. Connect a vanilla 26.3 client to `localhost:25565`. Type `stop` in the server console to shut down gracefully.

Useful options:

```sh
axion --help
axion --version
axion --config path/to/server.toml
```

### Configuration

`server.toml` is intentionally a simple `key = value` file (not a full TOML parser):

```toml
bind = 0.0.0.0
port = 25565
motd = "Axion 26.3 - fast, lightweight, extensible"
max-players = 20
view-distance = 8
simulation-distance = 8
spawn-chunk-radius = 2
level-seed = 12345
plugins-dir = plugins
online-mode = false
encryption = false
compression-threshold = 256
```

`encryption = true` enables AES-128-CFB8 for the login session. `online-mode = true` forces encryption on and verifies the session with Mojang; login is offline otherwise. `compression-threshold` defaults to `256` bytes; `-1` disables compression and omits the `Set Compression` packet. See [PROTOCOL.md](PROTOCOL.md) for the wire order.

The `axion` binary uses `ServerConfig::load`, which warns on unknown keys and invalid values; the stricter `load_strict`/`parse_strict` APIs available to embedders reject invalid values and ranges. Field types and semantics are also in Rustdoc (`axion_core::ServerConfig`).

| Key | Type | Default | Valid range / notes |
| --- | --- | --- | --- |
| `config-version` | `u32` | `1` | `0` migrates to `1` with a warning; strict parsing rejects `> 1` |
| `data-root` | path | `.` | Relative, no `..`; root for other mutable paths |
| `bind` / `address` | IP address | `0.0.0.0` | `address` is an accepted alias |
| `port` | `u16` | `25565` | Strict range `1..=65535` |
| `motd` | string | `Axion 26.3 — fast, lightweight, extensible` | Generated `server.toml` writes the ASCII-hyphen variant shown above |
| `max-players` | `usize` | `20` | Strict range `1..=1000` |
| `view-distance` | `i32` | `8` | Strict range `1..=32` |
| `simulation-distance` | `i32` | `8` | Strict range `1..=32` |
| `plugins-dir` | path | `plugins` | Relative to `data-root`, no `..`; one level of `.so` files is loaded |
| `online-mode` | bool | `false` | Forces encryption when `true` |
| `encryption` | bool | `false` | AES-128-CFB8; forced on by online mode |
| `compression-threshold` | `i32` | `256` | Strict range `-1..=1048576`; `-1` disables compression |
| `spawn-chunk-radius` | `i32` | `2` | Strict range `0..=8` |
| `level-seed` | string | empty (seed `0`); new `server.toml` files get a random seed | Integer used as-is; other text hashed like vanilla (`String.hashCode`). Restart required |
| `max-connections-per-ip` | `usize` | `8` | Strict range `1..=1000`; simultaneous connections |
| `connection-rate-window-seconds` | `u64` | `1` | Strict range `1..=3600`; raw accept throttle window |
| `connection-rate-per-ip` | `usize` | `32` | Strict range `1..=1000`; raw accepts per IP per window |

Ready-to-use presets are in [`configs/`](configs/):

- [`configs/offline.toml`](configs/offline.toml) — offline login (`online-mode = false`), no Mojang verification.
- [`configs/online.toml`](configs/online.toml) — Mojang session verification (`online-mode = true`); encryption is forced.
- [`configs/dev.toml`](configs/dev.toml) — loopback-only debugging with `compression-threshold = -1` and `debug-mode = true`.

Each preset uses only keys from the table above and passes strict validation. Select one with the Rust binary:

```sh
cargo run --release -p axion-server -- -c configs/offline.toml
```

### CLI and console commands

`axion [OPTIONS] [CONFIG]` accepts `-h`/`--help`, `-V`/`--version` (prints `Axion 0.1.0 (Minecraft Java 26.3, protocol 777)`) and `-c`/`--config <PATH>` or a positional config path. The default config path is `server.toml`. On the server console, `stop` (case-insensitive) shuts down gracefully and `tps` logs the current tick; EOF on stdin does not stop the server.

## Repository layout

| Crate | Purpose |
| --- | --- |
| `axion-api` | Stable plugin surface: event registry, native `Plugin` trait, frozen C ABI v1, `export_plugin!` |
| `axion-protocol` | VarInt framing, Java NBT, 26.3 packet ids/builders/parsers, vendored registry blob |
| `axion-core` | Server runtime, TCP state machine, tick loop, shared state, plugin managers |
| `axion-worldgen` | Seeded noise terrain generator used by the default server |
| `axion-server` | Thin binary and CLI |
| `axion-tools` | Rust registry generator, end-to-end smoke test and synthetic-client load generator binaries |
| `examples/hello-plugin` | `cdylib` using `export_plugin!` and registering `/helloplugin` |
| `examples/event-plugin` | `cdylib` using the C ABI host table to subscribe to an event |

Supporting files:

- `data/26.3/` — snapshots of the protocol schema and a captured vanilla login packet.
- `axion-tools` owns registry generation, packet-id verification, end-to-end smoke testing and load generation; see [TODO.md](TODO.md) §§4, 11 and 13.
- `axion-tools/configs/loadgen.toml` captures the reproducible `smoke` and `acceptance` client profiles; `axion-tools/configs/loadgen-server.toml` is the matching offline server configuration.
- `CONTRIBUTING.md` — local verification commands and the frozen ABI v1 rules.
- `COMPATIBILITY.md` — supported client version, data provenance and upgrade checklist.
- [TROUBLESHOOTING.md](TROUBLESHOOTING.md) — build/link, bind, wire-frame, auth and plugin failures.
- [SECURITY.md](SECURITY.md) — supported versions, vulnerability reporting and the crypto/auth model.
- [RELEASE_NOTES_TEMPLATE.md](RELEASE_NOTES_TEMPLATE.md) — protocol, auth, config, ABI and library checklist.
- `RESEARCH.md` — `[?]` research items, not implemented features.

See [ARCHITECTURE.md](ARCHITECTURE.md), [PLUGINS.md](PLUGINS.md), [PROTOCOL.md](PROTOCOL.md) and [NOTICE](NOTICE).

## Development

The full contributor workflow, including `cargo fmt --all`, system library link names and ABI v1 freeze rules, is in [CONTRIBUTING.md](CONTRIBUTING.md).

```sh
cargo test --workspace
cargo build --release --workspace
cargo doc --no-deps --workspace
cargo run -p axion-tools --bin gen_registries -- --check
cargo run -p axion-tools --bin packet_ids --
cargo run --release -p axion-tools --bin smoke_test
```

`gen_registries --check` compares the regenerated registry blob byte-for-byte (159,541 bytes, 32 captured registries, 432 entries); `packet_ids` verifies all 49 compiled packet ids against `data/26.3/protocol.json`. Run the smoke test only after the release build: it starts `target/release/axion` and the two release `cdylib`s on ports 25596–25601.

### Load testing

The `axion-loadgen` binary drives real 26.3 frames with dependency-free synthetic clients. Start the matching offline server in an empty directory first, then run the checked-in smoke profile:

```sh
mkdir -p /tmp/axion-loadgen-target/plugins
cp axion-tools/configs/loadgen-server.toml /tmp/axion-loadgen-target/server.toml
(cd /tmp/axion-loadgen-target && /path/to/axion --config server.toml)
cargo run --release -p axion-tools --bin axion-loadgen -- --profile smoke
```

Use `--profile acceptance` for the §11 P0.8 case: 50 clients, 10 clients/s ramp, 60 s of chat/movement traffic per client and keep-alive acknowledgement. A release run on 2026-11-30 completed 50/50 logins and 60 s of traffic with zero unexpected disconnects (600 keep-alive acknowledgements, 3,000 chat messages and roughly 5,980 movement packets); reports are regenerated locally rather than committed. Every client completes handshake, login, configuration, play join and traffic; the tool reports connect successes, sorted disconnect reasons, client-loop ticks, observed server-tick spans and byte counters in text, JSON and Prometheus-style form under `loadgen/results/`. The checked-in config also enables scraping the server's `metrics-port` endpoint so §10 counters can be compared with the client view. `--config` and `--report` override paths; `--help` documents all options. Keep-alive responses can be disabled in the config to exercise the server's 30-second timeout path. `cargo test -p axion-tools --test loadgen` runs the same code against an embedded server with short unencrypted and encrypted+compressed runs.

### Rustdoc API reference

The public Rust API reference is generated from `///` docs in the source; this README and [PLUGINS.md](PLUGINS.md) intentionally do not duplicate signatures. Generate and browse it with `cargo doc --no-deps --workspace --open`, or open `target/doc/axion_api/index.html` for the plugin API, `target/doc/axion_core/index.html` for the runtime, `target/doc/axion_protocol/index.html` for the codec and `target/doc/axion_tools/index.html` for the Rust tooling. C ABI layout and lifecycle rules, which Rustdoc cannot express as Rust signatures, are in [PLUGINS.md](PLUGINS.md); long-tail `[?]` work is in [RESEARCH.md](RESEARCH.md).

Tooling follows the Rust/low-level C-only policy: no Python or other interpreted scripts are part of the supported workflow. The Rust smoke test covers status ping/pong, uncompressed, compressed and encrypted+compressed logins, all 32 synchronized registry packets (with exact ids and order), play join and chat broadcast, dynamic plugin loading, and protocol/state/crypto disconnect paths. The load generator reuses `axion-protocol` framing for synthetic traffic and emits §10-shaped metrics without adding crates.

## Known limitations

Axion 0.1 is a networking/runtime foundation, not a full survival server:

- Generated terrain is not persisted; caves, trees and structures are still missing.
- One overworld dimension and a fixed spawn at `(0.5, 64, 0.5)`.
- Chat is plain-text broadcast; no signed chat, commands or permissions.
- Offline login accepts any username (the UUID is derived from the name) and does not verify identity with Mojang.
- Plugin hot-unload is not supported; v1 dynamic libraries stay resident until process exit.

These are deliberate 0.1 scope choices so the protocol and plugin ABI can be validated before game logic is added.

## License

Licensed under either of Apache License, Version 2.0 or MIT license at your option.
