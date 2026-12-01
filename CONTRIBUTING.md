# Contributing to Axion

Axion targets Minecraft Java **26.3**, protocol **777**. All commands below are run from the
workspace root unless stated otherwise. The public Rust API is Rustdoc, not a hand-written
reference: build it with `cargo doc --no-deps --workspace` and browse
`target/doc/axion_api/index.html`, `target/doc/axion_core/index.html`,
`target/doc/axion_protocol/index.html` or `target/doc/axion_tools/index.html`. The plugin
contract that Rustdoc cannot express as Rust signatures is in [PLUGINS.md](PLUGINS.md); the
version policy is in [COMPATIBILITY.md](COMPATIBILITY.md); research-only work is in
[RESEARCH.md](RESEARCH.md).

## Prerequisites

- Rust **1.100+** (`rustc`, `cargo`); this is the workspace `rust-version` in
  `Cargo.toml`.
- Linux for dynamic plugin loading (`dlopen`). The unit tests themselves do not require Linux.
- System C libraries with development headers/linker names. The exact `#[link(name = ...)]`
  values in the source are:

  | Link name | Library | Used by |
  | --- | --- | --- |
  | `z` | zlib (`libz`) | `axion-protocol/src/compression.rs`: packet zlib framing |
  | `crypto` | OpenSSL `libcrypto` | `axion-protocol/src/crypto.rs` and `axion-tools/src/rsa.rs`: RSA, AES, SHA-1 |
  | `curl` | libcurl | `axion-core/src/auth.rs`: Mojang session check |
  | `dl` | libdl (provided by glibc on current Linux) | `axion-core/src/plugins.rs`: `dlopen` / `dlsym` |

  On Debian/Ubuntu the corresponding development packages are `zlib1g-dev`, `libssl-dev`,
  `libcurl4-openssl-dev` and `libc6-dev`; on Fedora use `zlib-devel`, `openssl-devel`,
  `libcurl-devel` and `glibc-devel`. Package names are examples; the link names above are the
  requirement.

- No crates.io dependencies: `Cargo.lock` contains only the seven local workspace crates. The
  verified build command is `cargo build --release --workspace --locked --offline`.

The supported workflow is Rust and low-level C only. **Do not add Python, JavaScript, shell
scripts or other interpreted tooling to the project**, and do not introduce crates.io
dependencies. System C libraries linked through Rust FFI are allowed. The registry generator,
packet-id checker and end-to-end smoke test are all Rust binaries in `axion-tools`; keep new
tooling in that crate rather than adding a scripting language.

## Crate layout

The workspace members are:

| Path | Crate | Role / Rustdoc index |
| --- | --- | --- |
| `axion-api` | `axion-api` | Stable plugin surface: native `Plugin` trait, event registry, frozen C ABI v1, `export_plugin!`. No dependency on `axion-core` or `axion-protocol`. Rustdoc: `axion_api`. |
| `axion-protocol` | `axion-protocol` | VarInt framing, Java network NBT, compression/crypto FFI, 26.3 packet ids and builders, vendored registry blob. No sockets or server state. Rustdoc: `axion_protocol`. |
| `axion-core` | `axion-core` | Runtime: config parser, Mojang auth, connection state machine, tick loop, shared state, plugin managers. Rustdoc: `axion_core`. |
| `axion-worldgen` | `axion-worldgen` | Seeded noise terrain generator and the default server generator. Rustdoc: `axion_worldgen`. |
| `axion-server` | `axion-server` | Thin CLI binary `axion`. Rustdoc for the binary crate: `axion`. |
| `axion-tools` | `axion-tools` | Rust-only `gen_registries`, `packet_ids` and `smoke_test` binaries plus their library modules. Rustdoc: `axion_tools`. |
| `examples/hello-plugin` | `axion-example-hello-plugin` | Minimal `cdylib` using `export_plugin!`; `cargo build --release --workspace` produces `target/release/libaxion_example_hello_plugin.so`. |
| `examples/event-plugin` | `axion-example-event-plugin` | `cdylib` using the C ABI host table to subscribe to `EVENT_PLAYER_JOIN`; produces `target/release/libaxion_example_event_plugin.so`. |

Supporting, non-crate paths:

- `data/26.3/` — vendored protocol schema and captured login configuration payload.
- `axion-protocol/data/registries-26.3.bin` — checked-in registry blob embedded with
  `include_bytes!`.
- `README.md`, [PROTOCOL.md](PROTOCOL.md), [ARCHITECTURE.md](ARCHITECTURE.md),
  [PLUGINS.md](PLUGINS.md), [COMPATIBILITY.md](COMPATIBILITY.md), [NOTICE](NOTICE),
  [RESEARCH.md](RESEARCH.md) and the roadmap in [TODO.md](TODO.md).

## Verification commands

Run formatting before committing; the preflight check is the same command with `--check`:

```sh
cargo fmt --all
cargo fmt --all -- --check
cargo test --workspace
cargo build --release --workspace
cargo doc --no-deps --workspace
```

The protocol/data checks and their expected current output are:

```sh
cargo run -p axion-tools --bin gen_registries -- --check
# ...registries-26.3.bin verified: 159541 bytes, 32 registries, 432 entries (byte-for-byte match)

cargo run -p axion-tools --bin packet_ids --
# ...protocol.json verified: all 48 packet id constants match protocol.json
```

`gen_registries --check` regenerates the blob into a temporary file and compares bytes; it does
not overwrite the committed blob. Without `--check`, the Rust generator writes to the default
output (`axion-protocol/data/registries-26.3.bin`) or to `--output PATH`, reading `--source PATH`
(default `data/26.3/loginPacket.json`). `packet_ids` exits non-zero with one diagnostic per
drifted constant; its default source is `data/26.3/protocol.json` and `--source PATH` overrides
it. Both resolve default paths relative to the workspace root from `CARGO_MANIFEST_DIR`, so they
do not depend on the caller's current directory.

The Rust smoke test drives a built server over the real wire format:

```sh
cargo build --release --workspace
cargo run --release -p axion-tools --bin smoke_test
```

Run the smoke test after the release build: it always launches `target/release/axion` and copies
the two release `cdylib`s into temporary plugin directories. It binds `127.0.0.1` ports
**25596–25601** and creates/removes temporary directories under the system temp directory. The
checked scenarios are status ping/pong, offline uncompressed login, compressed login,
encrypted+compressed login, 32 synchronized registry packets plus feature flags/known packs, play join and
chat broadcast, dynamic plugin load/event bridge, protocol-version rejection, bad login-state
packet and malformed Encryption Response. Success ends with `all Rust smoke tests passed`.

See [COMPATIBILITY.md](COMPATIBILITY.md) for when to run the protocol checks and for the
upgrade checklist.

## Rust/C-only and documentation policy

- Public Rust APIs are documented with `///` in the source; validate with
  `cargo doc --no-deps --workspace`. Do not maintain a parallel hand-written API reference or
  copy Rust signatures into Markdown: link the generated Rustdoc pages or name the item.
- Markdown in this repository documents policies, wire format and contracts that Rustdoc cannot
  express. Keep it in sync with code changes; avoid restating signatures.
- Tooling is dependency-free Rust (`std` plus existing workspace crates). JSON parsing for the
  generator and verifier is the order-preserving parser in `axion-tools/src/json.rs`; no runtime
  JSON parsing is added to the server.
- System C libraries are used only through direct Rust FFI; keep `unsafe` blocks documented.
- No Python, JavaScript, npm, pip, Perl or other interpreted build/test step may be introduced.
  Native binaries such as `git` and `tar` are not project tooling.

## ABI v1 freeze rules

`AXION_ABI_VERSION` is `1` in `axion-api/src/abi.rs`. The C ABI is frozen for v1; these rules
apply to every change to `axion-api`:

1. Every ABI type is `#[repr(C)]`. Field order, size and alignment are part of the contract.
   `abi::tests::abi_struct_sizes_and_offsets` pins the current layout: `AxionStr` 16,
   `AxionBytes` 16, `AxionEventHeader` 20, `AxionEventContext` 32 (with `host` at offset 16),
   `AxionHostApiV1` 104 (`log` at 16, `free` at 96), `AxionPluginV1` 80 (`name` at 16,
   `on_load` at 48), `AxionServerEvent` 32, `AxionPlayerEvent` 72, `AxionPlayerChatEvent` 88,
   `AxionTickEvent` 40 and `AxionPacketEvent` 64. Do not reorder, remove or resize a field in
   v1, even if the new code could accommodate it.
2. Add functionality through `AxionHostApiV1::get_api` with a new named interface, or define a
   new ABI version and struct (v2). `abi.rs` is the only place to change the version constant;
   the host validates each descriptor's `struct_size`, `version` and `min_host_abi`, and the
   `export_plugin!` load path validates the host table's `struct_size`, `version` and
   `abi_version`.
3. No Rust-native `String`, `Vec`, `Result` or trait object crosses the boundary. ABI strings and
   bytes are borrowed pointers plus `u32` lengths; results are `u32` status codes (`AXION_OK`,
   `AXION_ERR`, `AXION_INVALID_ARG`, `AXION_UNSUPPORTED`, `AXION_VERSION_MISMATCH`,
   `AXION_BUFFER_TOO_SMALL`). Handles are opaque `u64` values and `0` means "no handle".
4. Keep pointers valid for the whole call unless a longer lifetime is explicitly documented.
   Event context and host table pointers are valid only for the callback/load lifetime.
5. Dynamic plugins are opened with `RTLD_NOW | RTLD_LOCAL`. A failed load is closed with
   `dlclose`; a successful v1 library stays resident until process exit. Hot unload/reload needs
   a new ABI version with explicit teardown rules.
6. Event ids and packet-kind constants are covered by `axion_api` tests; handler order is
   ascending priority, then registration order, and cancellation is visible to later handlers.

Run `cargo test --workspace` after any ABI change; the ABI size/offset and constant tests are the
guardrail. For plugin-facing behavior that is not a Rust signature, update
[PLUGINS.md](PLUGINS.md).

## Before opening a pull request

- [ ] `cargo fmt --all -- --check` is clean.
- [ ] `cargo test --workspace` passes.
- [ ] `cargo build --release --workspace` passes.
- [ ] `cargo doc --no-deps --workspace` succeeds; new public items have `///` docs.
- [ ] `gen_registries --check` and `packet_ids` pass if protocol data or packet ids changed.
- [ ] The Rust smoke test passes if runtime, config, plugin or wire behavior changed.
- [ ] Markdown links and the supported-version statement in [README.md](README.md) / [COMPATIBILITY.md](COMPATIBILITY.md)
      still match the code.
- [ ] No interpreter, crates.io dependency or ABI v1 layout change was introduced.
