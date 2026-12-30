# elo

[![Build status](https://garimpo-hooks.lorenzo.sh/badges/elo.svg)](https://github.com/lorenzolfm/elo/commits/main)

An unapologetically opinionated Bitcoin node daemon written from scratch in Rust.

`elo` trades decades of legacy configuration knobs for a small, fast, auditable validating
node with safe modern defaults. It is built in the spirit of **TigerStyle** — safety first,
performance second, developer experience third — on top of a **purpose-built storage engine**
inspired by TigerBeetle rather than a generic embedded key-value store.

> **Status:** Active development, not a drop-in replacement for Bitcoin Core. `elo` syncs
> headers, validates full witness and Taproot blocks into a persistent UTXO set with
> pruning and AssumeUTXO snapshots, accepts inbound P2P connections, relays transactions
> through a fee-ordered mempool, serves mining block templates, Electrum 1.4, ZMQ
> notifications, chain, network, mempool, and submission JSON-RPC, Prometheus metrics,
> and structured logs across `mainnet`, `testnet4`, `signet`, and `regtest`. Standalone
> `regtest` (for example `elo --datadir /tmp/elo-data --rpc 127.0.0.1:18443 regtest`)
> requires `--rpc` or `--listen`/`--bind`, dials no outbound peers, and generates its own
> blocks or accepts inbound peers. Wallet support is
> not built yet.

## Quickstart

Building needs Linux (`x86_64` or `aarch64`). On macOS or Windows, run the published
`linux/amd64` image with Docker instead. On Apple silicon, Docker emulates `amd64`, so it is
slower. This command keeps the chain in memory only:

```sh
docker run --rm --read-only --cap-drop ALL --platform linux/amd64 ghcr.io/lorenzolfm/elo:main signet
```

On Linux, build and run from the repository root:

```sh
nix build
nix flake check
./result/bin/elo --datadir /tmp/elo-data --metrics 127.0.0.1:9332 signet
```

Run `./result/bin/elo --help` for options, pull the rootless OCI image at
`ghcr.io/lorenzolfm/elo:main`, or read [docs/reference.md](docs/reference.md) for the full
CLI, TOML config, RPC, metrics, and build documentation.

## Why elo

### Opinionated Bitcoin node

General-purpose nodes accumulate flags, compatibility shims, and external dependencies over
decades. `elo` starts from a narrow, modern baseline and avoids exposing dials for unsafe
behavior:

- **Modern, safe defaults:** Connections negotiate BIP324 v2 encrypted transport first (with
  automatic v1 fallback unless `--v1` is forced), enforce two-pass anti-DoS header presync
  against low-work floods, and diversify outbound peers across full and block-relay-only
  slots using an embedded ASMap plus optional SOCKS5 / Tor v3 stream isolation.
- **Minimal, auditable attack surface:** `Cargo.toml` has only five direct dependencies
  (`bitcoin_hashes`, `rustls`, `secp256k1`, `tokio`, and `tokio-rustls`, all with `default-features = false`) under
  `#![forbid(unsafe_code)]`. Wire framing, Taproot script execution, HTTP, JSON-RPC, and
  disk storage live in-tree so every byte path can be read and audited.
- **Operational hygiene out of the box:** Loopback-first JSON-RPC with atomic `0600` cookie
  or salted `--rpc-auth` authentication, bounded `logfmt` events on stdout, pull-only
  Prometheus metrics, and a rootless `--read-only` PID 1 container that exits cleanly on `SIGTERM`/`SIGINT`.

### TigerStyle engineering

`elo` follows TigerBeetle's **TigerStyle** priorities: **safety first, performance second,
developer experience third**.

- **Bounded everything:** Channels, block windows, out-of-order buffers, script worker
  queues, RPC request and batch sizes, log line lengths, peer discouragement tables, and
  disk I/O all carry explicit static upper bounds.
- **High assertion density:** Compile-time `const` assertions and runtime preconditions and
  postconditions verify invariants continuously so bugs fail loudly instead of silently
  corrupting state.
- **Deterministic simulation & crash testing:** State machines run under a deterministic
  simulator (`src/sim.rs`) alongside live `SIGKILL` crash-recovery tests against `bitcoind`.
- **Zero comments in source:** An `ast-grep` CI gate (`elo-comments`) forbids comments across
  tracked source and config files. Intent lives in explicit types, narrow visibility,
  assertions, and automated parity tests that cannot rot.

### Purpose-built database inspired by TigerStyle & TigerBeetle

Most nodes bolt Bitcoin onto a general-purpose embedded KV store (LevelDB, RocksDB, SQLite)
and inherit write amplification, unpredictable compaction stalls, and opaque crash semantics.
`elo` implements its own storage engine specifically for Bitcoin's append-heavy, reorg-capable,
UTXO-dominated access patterns:

- **Crash-safe sector storage:** Headers, raw blocks, undo data, and per-height metadata are
  laid out in 4 KiB-aligned, checksummed sectors governed by a mirrored A/B superblock,
  single-process locking, and atomic reorg staging. On restart, `elo` verifies stored
  headers, truncates torn tails, and unwinds corrupted blocks automatically.
- **Persistent UTXO Coin Forest:** Unspent outputs buffer in a bounded in-memory nursery
  (`--nursery-bytes`) and flush into immutable, checksummed, compacted tables built for
  Bitcoin's short-lived UTXO churn and batched prefetching.
- **Copy-on-Write block Grid & sync foundations:** A 64 KiB Copy-on-Write block grid with
  explicit free-set tracking (`src/grid.rs`) backs the UTXO Coin Forest and transaction index,
  alongside an in-tree, fuzzed scrubber and Utreexo / SwiftSync modules.

### Reproducible & verified

Consensus software earns trust through verification, not promises:

- **Byte-for-byte reproducible Nix builds:** `flake.lock` and `rust-toolchain.toml` pin every
  input and compiler version. Rebuilding with `nix build --rebuild .#elo .#elo.cargoArtifacts`
  verifies both the binary and its dependency artifacts and fails if the output differs by a
  single byte.
- **Signed build provenance:** GitHub attests the static site image. Earlier `elo`, fuzz and
  mutation images published by GitHub Actions retain their attestations. New ones published by
  garimpo have no build provenance attestation.
- **Continuous fuzzing & mutation testing:** Each night, Garimpo builds, tests and publishes
  `elo-fuzz-image` and `elo-mutants-image` before the runs that use them.
  A pull request that changes how an image is built also builds it. The fuzz image build runs
  the `elo-fuzz` gate, which replays the committed corpora across the libFuzzer target suite
  (framing, BIP324, scripts, blocks, UTXO forest, storage, grid, RPC, TOML config, cluster
  linearization, transaction graph, mempool, mempool acceptance, the mempool file, the fee
  estimates file, and the simulator). The nightly runs use both images for continuous fuzzing and `cargo-mutants`.

## Architecture at a glance

| Layer | Responsibility |
| --- | --- |
| **P2P & Peers** | 8 full + 2 block-relay-only outbound slots, optional inbound P2P (`--listen`, `--bind`, `--port`, `--maxconnections`), BIP324 v2/v1 transport, BIP152 compact block and BIP157 filter serving, embedded ASMap, Tor v3 / SOCKS5 proxy, persistent `addrman.dat` and `anchors.dat` |
| **Sync & Validation** | Two-pass anti-DoS header sync, parallel block download, full consensus & Taproot script validation of every block (`--script-threads`), AssumeUTXO snapshots (`loadtxoutset`, `dumptxoutset`), atomic reorgs |
| **Mempool & Relay** | Cluster mempool with Bitcoin Core 31.1 policy, fee rate diagram replacement, `wtxid` relay with bounded per-peer queues, block-confirmation fee estimates, mining block templates (`getblocktemplate`) |
| **Storage Engine** | 4 KiB-aligned checksummed sectors, mirrored A/B superblock, persistent UTXO Coin Forest, automatic and manual `--prune`, optional BIP158 `--blockfilterindex`, `--txindex`, and `--electrumindex`, CoW block Grid |
| **Observability & RPC** | Bounded `logfmt` stdout, Prometheus `GET /metrics`, JSON-RPC with a cookie or `--rpc-auth` users (`POST /`), optional read-only REST (`GET /rest/`), Electrum 1.4 (`--electrum`), ZMQ notifications (`--zmqpub*`) |

## Reference

Exhaustive schemas, tables, and operational workflows live in
**[docs/reference.md](docs/reference.md)** and are checked against the binary by automated
parity tests:

- [Protocol behavior & P2P sync](docs/reference.md#protocol)
- [CLI flags, storage & peer selection](docs/reference.md#cli)
- [TOML configuration (`elo.toml`)](docs/reference.md#configuration)
- [Signals & exit codes](docs/reference.md#signals-and-exit-codes)
- [Structured logfmt events](docs/reference.md#log)
- [Prometheus metrics](docs/reference.md#metrics)
- [JSON-RPC methods & authentication](docs/reference.md#rpc)
- [REST interface](docs/reference.md#rest)
- [Electrum 1.4 server](docs/reference.md#electrum)
- [Transaction relay & mempool](docs/reference.md#transaction-relay)
- [Building, CI gates & git hooks](docs/reference.md#build)
- [Container images & attestations](docs/reference.md#image)
- [Fuzzing](docs/reference.md#fuzz)
- [Mutation testing](docs/reference.md#mutants)
- [Sync benchmark](docs/reference.md#sync-benchmark)
- [Reproducibility](docs/reference.md#reproducibility)
