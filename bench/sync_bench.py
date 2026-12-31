from __future__ import annotations

import argparse
import base64
from dataclasses import dataclass
from enum import Enum
import errno
import http.client
import ipaddress
import json
import math
import os
from pathlib import Path
import re
import shutil
import signal
import socket
import stat
import subprocess
import sys
import tempfile
import time
from typing import Any, Sequence, Union


class Network(Enum):
    MAINNET = "mainnet"
    TESTNET4 = "testnet4"
    SIGNET = "signet"
    REGTEST = "regtest"


class NodeSelection(Enum):
    BOTH = "both"
    ELO = "elo"
    BITCOIND = "bitcoind"

    def nodes(self) -> tuple[NodeKind, ...]:
        if self is NodeSelection.BOTH:
            return (NodeKind.ELO, NodeKind.BITCOIND)
        if self is NodeSelection.ELO:
            return (NodeKind.ELO,)
        assert self is NodeSelection.BITCOIND
        return (NodeKind.BITCOIND,)


class NodeKind(Enum):
    ELO = "elo"
    BITCOIND = "bitcoind"


NETWORK_PORTS: dict[Network, int] = {
    Network.MAINNET: 8333,
    Network.TESTNET4: 48333,
    Network.SIGNET: 38333,
    Network.REGTEST: 18444,
}

BITCOIND_NETWORK_FLAGS: dict[Network, tuple[str, ...]] = {
    Network.MAINNET: (),
    Network.TESTNET4: ("-testnet4",),
    Network.SIGNET: ("-signet",),
    Network.REGTEST: ("-regtest",),
}

BITCOIND_SCRIPT_THREADS_MAX = 15
ELO_SCRIPT_THREADS_MAX = 64
PRUNE_MIN_MIB = 550
PRUNE_MAX_MIB = ((1 << 63) - 1) // (1024 * 1024)
MEMORY_LIMIT_MIN_BYTES = 1024 * 1024
MEMORY_LIMIT_MAX_BYTES = (1 << 63) - 1
HEIGHT_MAX = 2_147_483_647
RUNS_MAX = 1_000
TIMEOUT_MAX_SECONDS = 30.0 * 24.0 * 3600.0
WAIT_SLICE_MS = 2_000
RPC_READY_POLL_SECONDS = 0.05
RPC_READY_TIMEOUT_SECONDS = 300.0
SHUTDOWN_POLL_SECONDS = 0.02
SHUTDOWN_TIMEOUT_SECONDS = 600.0
FORCE_STOP_TIMEOUT_SECONDS = 5.0
FORCE_STOP_POLL_SECONDS = 0.05
PEER_SHORT_CHAIN_GRACE_SECONDS = 2.0
RPC_IN_WARMUP = -28
RPC_RESPONSE_BYTES_MAX = 4 * 1024 * 1024
LOG_TAIL_BYTES_MAX = 4096
CGROUP_RMDIR_ATTEMPTS_MAX = 50
CGROUP_RMDIR_DELAY_SECONDS = 0.02
VERSION_TIMEOUT_SECONDS = 15.0
PROBE_TIMEOUT_SECONDS = 15.0
ASSUMEVALID_DISABLED_MARKER = "Disabling script verification at block #"

ASCII_UINT_RE = re.compile(r"^[0-9]+$")
HEX64_RE = re.compile(r"^[0-9a-fA-F]{64}$")
LOWER_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
MEMORY_RE = re.compile(
    r"^([0-9]+)(B|K|KiB|KB|M|MiB|MB|G|GiB|GB|T|TiB|TB)?$", re.IGNORECASE
)
BITCOIND_VERSION_RE = re.compile(r"version\s+(\S+)")

MEMORY_MULTIPLIERS: dict[str, int] = {
    "": 1,
    "b": 1,
    "k": 1024,
    "kib": 1024,
    "kb": 1000,
    "m": 1024**2,
    "mib": 1024**2,
    "mb": 1000**2,
    "g": 1024**3,
    "gib": 1024**3,
    "gb": 1000**3,
    "t": 1024**4,
    "tib": 1024**4,
    "tb": 1000**4,
}

assert set(NETWORK_PORTS) == set(Network)
assert set(BITCOIND_NETWORK_FLAGS) == set(Network)
assert 1 <= BITCOIND_SCRIPT_THREADS_MAX <= ELO_SCRIPT_THREADS_MAX
assert PRUNE_MIN_MIB == 550
assert PRUNE_MIN_MIB <= PRUNE_MAX_MIB
assert MEMORY_LIMIT_MIN_BYTES == 1024 * 1024
assert MEMORY_LIMIT_MIN_BYTES <= MEMORY_LIMIT_MAX_BYTES
assert HEIGHT_MAX == 2_147_483_647
assert RUNS_MAX >= 1
assert TIMEOUT_MAX_SECONDS > 0.0
assert WAIT_SLICE_MS >= 100
assert RPC_READY_TIMEOUT_SECONDS > 0.0
assert SHUTDOWN_TIMEOUT_SECONDS > 0.0
assert FORCE_STOP_TIMEOUT_SECONDS > 0.0
assert RPC_RESPONSE_BYTES_MAX > 0
assert LOG_TAIL_BYTES_MAX > 0
assert CGROUP_RMDIR_ATTEMPTS_MAX >= 1


class UsageError(Exception):
    pass


class BenchError(Exception):
    pass


class SignalInterrupt(Exception):
    def __init__(self, signum: int) -> None:
        assert signum > 0
        super().__init__(f"received signal {signum}")
        self.signum = signum


class RpcError(Exception):
    def __init__(self, code: int, message: str) -> None:
        assert isinstance(code, int)
        assert not isinstance(code, bool)
        assert isinstance(message, str)
        super().__init__(f"RPC error {code}: {message}")
        self.code = code
        self.message = message


def is_valid_assumevalid(value: str) -> bool:
    if value == "0" or value == "default":
        return True
    return LOWER_HEX64_RE.match(value) is not None


@dataclass(frozen=True)
class MemoryLimit:
    limit_bytes: int
    cgroup_dir: Path | None = None

    def __post_init__(self) -> None:
        assert isinstance(self.limit_bytes, int)
        assert not isinstance(self.limit_bytes, bool)
        assert MEMORY_LIMIT_MIN_BYTES <= self.limit_bytes <= MEMORY_LIMIT_MAX_BYTES
        if self.cgroup_dir is not None:
            assert self.cgroup_dir.is_absolute()


@dataclass(frozen=True)
class NoCgroup:
    mode: str = "none"

    def __post_init__(self) -> None:
        assert self.mode == "none"

    @property
    def limit_bytes(self) -> int | None:
        return None


@dataclass(frozen=True)
class SystemdRunCgroup:
    limit_bytes: int
    use_user: bool
    mode: str = "systemd-run"

    def __post_init__(self) -> None:
        assert self.mode == "systemd-run"
        assert MEMORY_LIMIT_MIN_BYTES <= self.limit_bytes <= MEMORY_LIMIT_MAX_BYTES
        assert isinstance(self.use_user, bool)


@dataclass(frozen=True)
class DirectCgroup:
    limit_bytes: int
    parent_dir: Path
    mode: str = "cgroup-v2"

    def __post_init__(self) -> None:
        assert self.mode == "cgroup-v2"
        assert MEMORY_LIMIT_MIN_BYTES <= self.limit_bytes <= MEMORY_LIMIT_MAX_BYTES
        assert self.parent_dir.is_absolute()


CgroupBackend = Union[NoCgroup, SystemdRunCgroup, DirectCgroup]


@dataclass(frozen=True)
class BenchConfig:
    network: Network
    height: int
    peer: str
    prune_mib: int
    memory_limit: MemoryLimit | None
    node: NodeSelection
    runs: int
    script_threads: int
    assumevalid: str
    expected_hash: str | None
    timeout_seconds: float | None
    stall_timeout_seconds: float | None
    work_dir: Path | None
    keep_datadir: bool
    elo_binary: Path | None
    bitcoind_binary: Path | None

    def __post_init__(self) -> None:
        assert isinstance(self.network, Network)
        assert 1 <= self.height <= HEIGHT_MAX
        assert len(self.peer) > 0
        assert self.prune_mib == 0 or PRUNE_MIN_MIB <= self.prune_mib <= PRUNE_MAX_MIB
        assert isinstance(self.node, NodeSelection)
        assert 1 <= self.runs <= RUNS_MAX
        threads_max = (
            ELO_SCRIPT_THREADS_MAX
            if self.node is NodeSelection.ELO
            else BITCOIND_SCRIPT_THREADS_MAX
        )
        assert 1 <= self.script_threads <= threads_max
        assert is_valid_assumevalid(self.assumevalid)
        if self.node is NodeSelection.ELO:
            assert self.assumevalid == "0"
        if self.expected_hash is not None:
            assert LOWER_HEX64_RE.match(self.expected_hash) is not None
        if self.timeout_seconds is not None:
            assert math.isfinite(self.timeout_seconds)
            assert 0.0 < self.timeout_seconds <= TIMEOUT_MAX_SECONDS
        if self.stall_timeout_seconds is not None:
            assert math.isfinite(self.stall_timeout_seconds)
            assert 0.0 < self.stall_timeout_seconds <= TIMEOUT_MAX_SECONDS
        if self.work_dir is not None:
            assert self.work_dir.is_absolute()
        if self.elo_binary is not None:
            assert self.elo_binary.is_absolute()
        if self.bitcoind_binary is not None:
            assert self.bitcoind_binary.is_absolute()

    @property
    def memory_limit_bytes(self) -> int | None:
        return self.memory_limit.limit_bytes if self.memory_limit is not None else None


@dataclass(frozen=True)
class RunResult:
    run: int
    node: NodeKind
    version: str
    network: Network
    height: int
    block_hash: str
    seconds: float
    peak_rss_bytes: int
    read_bytes: int
    write_bytes: int
    datadir_bytes: int
    signatures_skipped: bool
    peer: str
    prune_mib: int
    memory_limit_bytes: int | None
    cgroup: str
    script_threads: int
    assumevalid: str | None

    def __post_init__(self) -> None:
        assert 1 <= self.run <= RUNS_MAX
        assert isinstance(self.node, NodeKind)
        assert len(self.version) > 0
        assert isinstance(self.network, Network)
        assert 1 <= self.height <= HEIGHT_MAX
        assert LOWER_HEX64_RE.match(self.block_hash) is not None
        assert math.isfinite(self.seconds)
        assert self.seconds >= 0.0
        assert self.peak_rss_bytes > 0
        assert self.read_bytes >= 0
        assert self.write_bytes >= 0
        assert self.datadir_bytes > 0
        assert self.prune_mib == 0 or PRUNE_MIN_MIB <= self.prune_mib <= PRUNE_MAX_MIB
        assert self.cgroup in ("none", "systemd-run", "cgroup-v2")
        assert (self.cgroup == "none") == (self.memory_limit_bytes is None)
        if self.memory_limit_bytes is not None:
            assert (
                MEMORY_LIMIT_MIN_BYTES
                <= self.memory_limit_bytes
                <= MEMORY_LIMIT_MAX_BYTES
            )
        threads_max = (
            ELO_SCRIPT_THREADS_MAX
            if self.node is NodeKind.ELO
            else BITCOIND_SCRIPT_THREADS_MAX
        )
        assert 1 <= self.script_threads <= threads_max
        if self.node is NodeKind.ELO:
            assert self.assumevalid is None
            assert not self.signatures_skipped
        else:
            assert self.assumevalid is not None
            assert is_valid_assumevalid(self.assumevalid)
            if self.assumevalid == "0":
                assert not self.signatures_skipped

    def to_dict(self) -> dict[str, Any]:
        payload = {
            "run": self.run,
            "node": self.node.value,
            "version": self.version,
            "network": self.network.value,
            "height": self.height,
            "block_hash": self.block_hash,
            "seconds": round(self.seconds, 6),
            "peak_rss_bytes": self.peak_rss_bytes,
            "read_bytes": self.read_bytes,
            "write_bytes": self.write_bytes,
            "datadir_bytes": self.datadir_bytes,
            "signatures_skipped": self.signatures_skipped,
            "settings": {
                "peer": self.peer,
                "prune_mib": self.prune_mib,
                "memory_limit_bytes": self.memory_limit_bytes,
                "cgroup": self.cgroup,
                "script_threads": self.script_threads,
                "assumevalid": self.assumevalid,
            },
        }
        assert payload["node"] in ("elo", "bitcoind")
        assert payload["settings"]["cgroup"] in ("none", "systemd-run", "cgroup-v2")
        return payload


def parse_optional_int(value: Any) -> int | None:
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    return None


def is_ascii_uint(text: str) -> bool:
    return ASCII_UINT_RE.match(text) is not None


def default_script_threads() -> int:
    cpus = os.cpu_count() or 1
    threads = max(1, min(cpus - 1, BITCOIND_SCRIPT_THREADS_MAX))
    assert 1 <= threads <= BITCOIND_SCRIPT_THREADS_MAX
    return threads


def parse_network(raw: str) -> Network:
    assert isinstance(raw, str)
    try:
        return Network(raw.strip())
    except ValueError as error:
        raise UsageError(f"invalid --network '{raw}'") from error


def parse_node_selection(raw: str) -> NodeSelection:
    assert isinstance(raw, str)
    try:
        return NodeSelection(raw.strip())
    except ValueError as error:
        raise UsageError(f"invalid --node '{raw}'") from error


def parse_memory_limit(raw: str) -> int | None:
    assert isinstance(raw, str)
    text = raw.strip()
    if not text:
        raise UsageError("--memory-limit must not be empty")
    if text.lower() == "none":
        return None
    match = MEMORY_RE.match(text)
    if match is None:
        raise UsageError(
            f"invalid --memory-limit '{raw}': expected 'none' or an integer with optional B/K/KiB/KB/M/MiB/MB/G/GiB/GB/T/TiB/TB suffix"
        )
    amount = int(match.group(1))
    suffix = (match.group(2) or "").lower()
    total = amount * MEMORY_MULTIPLIERS[suffix]
    if total < MEMORY_LIMIT_MIN_BYTES or total > MEMORY_LIMIT_MAX_BYTES:
        raise UsageError(
            f"invalid --memory-limit '{raw}': must be 'none' or in {MEMORY_LIMIT_MIN_BYTES}..={MEMORY_LIMIT_MAX_BYTES} bytes"
        )
    assert MEMORY_LIMIT_MIN_BYTES <= total <= MEMORY_LIMIT_MAX_BYTES
    return total


def parse_prune(raw: str) -> int:
    assert isinstance(raw, str)
    text = raw.strip()
    if not is_ascii_uint(text):
        raise UsageError(
            f"invalid --prune '{raw}': expected 0 or an integer in {PRUNE_MIN_MIB}..={PRUNE_MAX_MIB}"
        )
    value = int(text)
    if value != 0 and (value < PRUNE_MIN_MIB or value > PRUNE_MAX_MIB):
        raise UsageError(
            f"invalid --prune '{raw}': expected 0 (disabled) or {PRUNE_MIN_MIB}..={PRUNE_MAX_MIB} MiB"
        )
    assert value == 0 or PRUNE_MIN_MIB <= value <= PRUNE_MAX_MIB
    return value


def parse_height(raw: str) -> int:
    assert isinstance(raw, str)
    text = raw.strip()
    if not is_ascii_uint(text):
        raise UsageError(
            f"invalid --height '{raw}': expected an integer in 1..={HEIGHT_MAX}"
        )
    value = int(text)
    if value < 1 or value > HEIGHT_MAX:
        raise UsageError(
            f"invalid --height '{raw}': expected an integer in 1..={HEIGHT_MAX}"
        )
    assert 1 <= value <= HEIGHT_MAX
    return value


def parse_runs(raw: str) -> int:
    assert isinstance(raw, str)
    text = raw.strip()
    if not is_ascii_uint(text):
        raise UsageError(
            f"invalid --runs '{raw}': expected an integer in 1..={RUNS_MAX}"
        )
    value = int(text)
    if value < 1 or value > RUNS_MAX:
        raise UsageError(
            f"invalid --runs '{raw}': expected an integer in 1..={RUNS_MAX}"
        )
    assert 1 <= value <= RUNS_MAX
    return value


def parse_script_threads(raw: str, node: str | NodeSelection) -> int:
    assert isinstance(raw, str)
    selection = node if isinstance(node, NodeSelection) else parse_node_selection(node)
    text = raw.strip()
    if not is_ascii_uint(text):
        raise UsageError(f"invalid --script-threads '{raw}': expected a positive integer")
    value = int(text)
    maximum = (
        ELO_SCRIPT_THREADS_MAX
        if selection is NodeSelection.ELO
        else BITCOIND_SCRIPT_THREADS_MAX
    )
    if value < 1 or value > maximum:
        raise UsageError(
            f"invalid --script-threads '{raw}': expected 1..={maximum} for --node {selection.value}"
        )
    assert 1 <= value <= maximum
    return value


def parse_assumevalid(raw: str) -> str:
    assert isinstance(raw, str)
    text = raw.strip()
    if text == "0":
        return "0"
    if text.lower() == "default":
        return "default"
    if HEX64_RE.match(text):
        result = text.lower()
        assert is_valid_assumevalid(result)
        return result
    raise UsageError(
        f"invalid --assumevalid '{raw}': expected '0', 'default', or a 64-character hex block hash"
    )


def parse_expected_hash(raw: str) -> str:
    assert isinstance(raw, str)
    text = raw.strip()
    if not HEX64_RE.match(text):
        raise UsageError(
            f"invalid --expected-hash '{raw}': expected a 64-character hex block hash"
        )
    result = text.lower()
    assert LOWER_HEX64_RE.match(result) is not None
    return result


def parse_optional_timeout_seconds(flag: str, raw: str) -> float | None:
    assert isinstance(flag, str)
    assert isinstance(raw, str)
    try:
        value = float(raw.strip())
    except ValueError as error:
        raise UsageError(f"invalid {flag} '{raw}': expected a non-negative number") from error
    if not math.isfinite(value) or value < 0.0 or value > TIMEOUT_MAX_SECONDS:
        raise UsageError(
            f"invalid {flag} '{raw}': expected 0 (disabled) or a number in 0..={int(TIMEOUT_MAX_SECONDS)}"
        )
    if value == 0.0:
        return None
    assert 0.0 < value <= TIMEOUT_MAX_SECONDS
    return value


def resolve_cli_path(flag: str, raw: str) -> Path:
    assert isinstance(flag, str)
    assert isinstance(raw, str)
    if not raw or "\x00" in raw:
        raise UsageError(f"invalid {flag}: path must be non-empty without NUL bytes")
    try:
        resolved = Path(os.path.abspath(raw))
    except (OSError, ValueError) as error:
        raise UsageError(f"invalid {flag} '{raw}': {error}") from error
    assert resolved.is_absolute()
    return resolved


def normalize_peer(raw: str, network: str | Network) -> str:
    assert isinstance(raw, str)
    net = network if isinstance(network, Network) else parse_network(network)
    text = raw.strip(" \t\r\n")
    if not text or any(ord(ch) <= 32 or ord(ch) >= 127 for ch in text):
        raise UsageError(
            f"invalid --peer '{raw}': must be non-empty printable ASCII without whitespace"
        )
    default_port = NETWORK_PORTS[net]
    assert 1 <= default_port <= 65535

    if text.startswith("["):
        closing = text.find("]")
        if closing == -1:
            raise UsageError(f"invalid --peer '{raw}': missing closing ']'")
        host = text[1:closing]
        remainder = text[closing + 1 :]
        if "%" in host:
            raise UsageError(f"invalid --peer '{raw}': IPv6 zone IDs are not supported")
        try:
            ipaddress.IPv6Address(host)
        except ValueError as error:
            raise UsageError(f"invalid --peer '{raw}': invalid IPv6 address") from error
        if not remainder:
            port = default_port
        elif remainder.startswith(":"):
            port = parse_port(raw, remainder[1:])
        else:
            raise UsageError(f"invalid --peer '{raw}': unexpected trailing characters")
        normalized = f"[{host}]:{port}"
        assert normalized.startswith("[")
        return normalized

    if "%" not in text:
        try:
            ipaddress.IPv6Address(text)
        except ValueError:
            pass
        else:
            return f"[{text}]:{default_port}"

    if ":" in text:
        host, port_text = text.rsplit(":", 1)
        if not host or ":" in host:
            raise UsageError(f"invalid --peer '{raw}': wrap IPv6 addresses in brackets")
        port = parse_port(raw, port_text)
        return f"{host}:{port}"

    return f"{text}:{default_port}"


def parse_port(raw: str, port_text: str) -> int:
    assert isinstance(raw, str)
    assert isinstance(port_text, str)
    if not is_ascii_uint(port_text):
        raise UsageError(f"invalid --peer '{raw}': port must be in 1..=65535")
    port = int(port_text)
    if port < 1 or port > 65535:
        raise UsageError(f"invalid --peer '{raw}': port must be in 1..=65535")
    assert 1 <= port <= 65535
    return port


def parse_elo_version(output: str) -> str:
    assert isinstance(output, str)
    stripped = output.strip()
    first = stripped.splitlines()[0].strip() if stripped else ""
    if not first:
        raise BenchError("elo --version produced empty output")
    if first.startswith("elo "):
        version = first[4:].strip()
        if version:
            assert len(version) > 0
            return version
    assert len(first) > 0
    return first


def parse_bitcoind_version(output: str) -> str:
    assert isinstance(output, str)
    stripped = output.strip()
    first = stripped.splitlines()[0].strip() if stripped else ""
    if not first:
        raise BenchError("bitcoind -version produced empty output")
    match = BITCOIND_VERSION_RE.search(first)
    if match is not None:
        version = match.group(1)
        assert len(version) > 0
        return version
    assert len(first) > 0
    return first


def parse_proc_io(text: str) -> tuple[int, int]:
    assert isinstance(text, str)
    read_bytes: int | None = None
    write_bytes: int | None = None
    for line in text.splitlines():
        if ":" not in line:
            continue
        key, value = line.split(":", 1)
        key = key.strip()
        value = value.strip()
        if key == "read_bytes":
            if not is_ascii_uint(value):
                raise BenchError(f"invalid read_bytes in /proc/<pid>/io: {line}")
            read_bytes = int(value)
        elif key == "write_bytes":
            if not is_ascii_uint(value):
                raise BenchError(f"invalid write_bytes in /proc/<pid>/io: {line}")
            write_bytes = int(value)
    if read_bytes is None or write_bytes is None:
        raise BenchError("missing or invalid read_bytes/write_bytes in /proc/<pid>/io")
    assert read_bytes >= 0
    assert write_bytes >= 0
    return read_bytes, write_bytes


def parse_proc_status_vmhwm(text: str) -> int:
    assert isinstance(text, str)
    for line in text.splitlines():
        if line.startswith("VmHWM:"):
            parts = line.split()
            if len(parts) < 3 or parts[2].lower() != "kb" or not is_ascii_uint(parts[1]):
                raise BenchError(f"unexpected VmHWM format: {line}")
            kib = int(parts[1])
            vmhwm_bytes = kib * 1024
            assert vmhwm_bytes >= 0
            return vmhwm_bytes
    raise BenchError("VmHWM not found in /proc/<pid>/status")


def read_proc_metrics(pid: int) -> tuple[int | None, int | None, int | None]:
    assert pid > 0
    vmhwm_bytes: int | None = None
    read_bytes: int | None = None
    write_bytes: int | None = None
    try:
        status_text = Path(f"/proc/{pid}/status").read_text(encoding="utf-8", errors="replace")
        vmhwm_bytes = parse_proc_status_vmhwm(status_text)
    except (OSError, BenchError):
        vmhwm_bytes = None
    try:
        io_text = Path(f"/proc/{pid}/io").read_text(encoding="utf-8", errors="replace")
        read_bytes, write_bytes = parse_proc_io(io_text)
    except (OSError, BenchError):
        read_bytes = None
        write_bytes = None
    if vmhwm_bytes is not None:
        assert vmhwm_bytes >= 0
    return vmhwm_bytes, read_bytes, write_bytes


def parse_cgroup_v2_path(proc_cgroup_text: str) -> str | None:
    assert isinstance(proc_cgroup_text, str)
    for line in proc_cgroup_text.splitlines():
        if line.startswith("0::"):
            return line[3:].strip()
    return None


def parse_memory_max(text: str) -> int | None:
    assert isinstance(text, str)
    stripped = text.strip()
    if stripped == "max":
        return None
    if is_ascii_uint(stripped):
        value = int(stripped)
        assert value >= 0
        return value
    raise BenchError(f"unexpected memory.max value: '{stripped}'")


def parse_memory_events_oom_kill(text: str) -> int:
    assert isinstance(text, str)
    for line in text.splitlines():
        parts = line.split()
        if len(parts) == 2 and parts[0] == "oom_kill" and is_ascii_uint(parts[1]):
            count = int(parts[1])
            assert count >= 0
            return count
    return 0


def detect_bitcoind_signatures_skipped(debug_log_path: Path, assumevalid: str) -> bool:
    assert is_valid_assumevalid(assumevalid)
    if not debug_log_path.is_file():
        raise BenchError(f"bitcoind debug log missing at {debug_log_path}")
    skipped = False
    try:
        with debug_log_path.open("r", encoding="utf-8", errors="replace") as handle:
            for line in handle:
                if ASSUMEVALID_DISABLED_MARKER in line:
                    skipped = True
                    break
    except OSError as error:
        raise BenchError(f"failed to read bitcoind debug log at {debug_log_path}: {error}") from error
    if assumevalid == "0" and skipped:
        raise BenchError("bitcoind skipped script verification despite -assumevalid=0")
    if assumevalid == "0":
        assert not skipped
    return skipped


def directory_size_bytes(path: Path) -> int:
    assert path.is_dir()
    total_bytes = 0
    seen_inodes: set[tuple[int, int]] = set()
    for root, _, files in os.walk(path, followlinks=False):
        for name in files:
            entry = Path(root) / name
            try:
                stat_result = os.lstat(entry)
            except FileNotFoundError:
                continue
            if not stat.S_ISREG(stat_result.st_mode):
                continue
            inode_key = (stat_result.st_dev, stat_result.st_ino)
            if inode_key in seen_inodes:
                continue
            seen_inodes.add(inode_key)
            assert stat_result.st_size >= 0
            total_bytes += stat_result.st_size
    assert total_bytes >= 0
    return total_bytes


def read_log_tail(paths: Sequence[Path]) -> str:
    chunks: list[str] = []
    for path in paths:
        if not path.is_file():
            continue
        try:
            with path.open("rb") as handle:
                handle.seek(0, os.SEEK_END)
                file_size = handle.tell()
                start_offset = max(0, file_size - LOG_TAIL_BYTES_MAX)
                handle.seek(start_offset, os.SEEK_SET)
                data = handle.read(LOG_TAIL_BYTES_MAX)
        except OSError:
            continue
        assert len(data) <= LOG_TAIL_BYTES_MAX
        if not data:
            continue
        tail = data.decode("utf-8", errors="replace").strip()
        if tail:
            chunks.append(f"--- {path.name} ---\n{tail}")
    return "\n".join(chunks)


def allocate_loopback_port() -> int:
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.bind(("127.0.0.1", 0))
            port = int(sock.getsockname()[1])
    except OSError as error:
        raise BenchError(f"failed to allocate loopback RPC port: {error}") from error
    assert 1 <= port <= 65535
    return port


def verify_cgroup_limit_path(cgroup_dir: Path, memory_limit_bytes: int) -> None:
    assert MEMORY_LIMIT_MIN_BYTES <= memory_limit_bytes <= MEMORY_LIMIT_MAX_BYTES
    memory_max_file = cgroup_dir / "memory.max"
    if not memory_max_file.is_file():
        raise BenchError(f"cgroup memory controller unavailable: missing {memory_max_file}")
    try:
        raw_text = memory_max_file.read_text(encoding="utf-8")
    except OSError as error:
        raise BenchError(f"failed to read {memory_max_file}: {error}") from error
    effective = parse_memory_max(raw_text)
    if effective is None or effective <= 0 or effective > memory_limit_bytes:
        raise BenchError(
            f"cgroup did not enforce memory limit {memory_limit_bytes}: {memory_max_file} is {effective}"
        )
    assert 0 < effective <= memory_limit_bytes


def verify_process_cgroup_limit(pid: int, memory_limit_bytes: int) -> None:
    assert pid > 0
    assert MEMORY_LIMIT_MIN_BYTES <= memory_limit_bytes <= MEMORY_LIMIT_MAX_BYTES
    cgroup_file = Path(f"/proc/{pid}/cgroup")
    try:
        cgroup_text = cgroup_file.read_text(encoding="utf-8")
    except OSError as error:
        raise BenchError(f"failed to read {cgroup_file}: {error}") from error
    relative_path = parse_cgroup_v2_path(cgroup_text)
    if relative_path is None:
        raise BenchError(f"process {pid} is not in a cgroup v2 hierarchy")
    cgroup_dir = Path("/sys/fs/cgroup") / relative_path.lstrip("/")
    verify_cgroup_limit_path(cgroup_dir, memory_limit_bytes)


def write_existing_cgroup_file(path: Path, content: str) -> None:
    data = content.encode("utf-8")
    assert len(data) > 0
    fd = os.open(path, os.O_WRONLY | os.O_TRUNC)
    try:
        written = os.write(fd, data)
    finally:
        os.close(fd)
    if written != len(data):
        raise OSError(f"short write to {path}: wrote {written} of {len(data)} bytes")


class DirectCgroupHandle:
    def __init__(self, parent_dir: Path, name: str, memory_limit_bytes: int) -> None:
        assert len(name) > 0
        assert "/" not in name
        assert MEMORY_LIMIT_MIN_BYTES <= memory_limit_bytes <= MEMORY_LIMIT_MAX_BYTES
        self.path = parent_dir / name
        self.memory_limit_bytes = memory_limit_bytes
        self._active = False

    @classmethod
    def open_created(
        cls, parent_dir: Path, name: str, memory_limit_bytes: int
    ) -> DirectCgroupHandle:
        handle = cls(parent_dir, name, memory_limit_bytes)
        handle.create()
        assert handle._active
        return handle

    def create(self) -> None:
        assert not self._active
        try:
            self.path.mkdir(mode=0o755)
        except OSError as error:
            raise BenchError(
                f"failed to create cgroup directory {self.path}: {error}"
            ) from error
        self._active = True
        try:
            memory_max = self.path / "memory.max"
            procs_file = self.path / "cgroup.procs"
            if not memory_max.is_file() or not procs_file.is_file():
                raise BenchError(
                    f"cgroup directory {self.path.parent} does not expose cgroup v2 memory controls"
                )
            try:
                write_existing_cgroup_file(memory_max, f"{self.memory_limit_bytes}\n")
            except OSError as error:
                raise BenchError(f"failed to write {memory_max}: {error}") from error
            swap_max = self.path / "memory.swap.max"
            if swap_max.is_file():
                self._disable_swap(swap_max)
            verify_cgroup_limit_path(self.path, self.memory_limit_bytes)
        except Exception:
            self.cleanup()
            raise

    def _disable_swap(self, swap_max: Path) -> None:
        assert swap_max.is_file()
        try:
            write_existing_cgroup_file(swap_max, "0\n")
        except OSError as write_error:
            try:
                current = swap_max.read_text(encoding="utf-8").strip()
            except OSError as read_error:
                raise BenchError(
                    f"failed to disable swap via {swap_max}: {write_error}"
                ) from read_error
            if current != "0":
                raise BenchError(
                    f"failed to disable swap via {swap_max} (current value '{current}'): {write_error}"
                ) from write_error

    def attach_current_process(self) -> None:
        assert self._active
        write_existing_cgroup_file(self.path / "cgroup.procs", f"{os.getpid()}\n")

    def verify_contains_pid(self, pid: int) -> None:
        assert self._active
        assert pid > 0
        procs_file = self.path / "cgroup.procs"
        try:
            pids = procs_file.read_text(encoding="utf-8").split()
        except OSError as error:
            raise BenchError(f"failed to read {procs_file}: {error}") from error
        if str(pid) not in pids:
            raise BenchError(f"process {pid} is not attached to cgroup {self.path}")
        verify_cgroup_limit_path(self.path, self.memory_limit_bytes)

    def oom_kill_count(self) -> int:
        if not self._active:
            return 0
        events_path = self.path / "memory.events"
        if not events_path.is_file():
            return 0
        try:
            return parse_memory_events_oom_kill(events_path.read_text(encoding="utf-8"))
        except OSError:
            return 0

    def cleanup(self) -> None:
        if not self._active:
            return
        for _ in range(CGROUP_RMDIR_ATTEMPTS_MAX):
            try:
                self.path.rmdir()
                self._active = False
                return
            except FileNotFoundError:
                self._active = False
                return
            except OSError as error:
                if error.errno != errno.EBUSY:
                    return
                time.sleep(CGROUP_RMDIR_DELAY_SECONDS)


def probe_direct_cgroup(parent_dir: Path, memory_limit_bytes: int) -> None:
    assert MEMORY_LIMIT_MIN_BYTES <= memory_limit_bytes <= MEMORY_LIMIT_MAX_BYTES
    if not parent_dir.is_dir():
        raise BenchError(f"cgroup directory does not exist: {parent_dir}")
    handle = DirectCgroupHandle.open_created(
        parent_dir,
        f"elo-sync-bench-probe-{os.getpid()}-{time.monotonic_ns()}",
        memory_limit_bytes,
    )
    handle.cleanup()


def probe_systemd_run(memory_limit_bytes: int, use_user: bool) -> tuple[bool, str]:
    assert MEMORY_LIMIT_MIN_BYTES <= memory_limit_bytes <= MEMORY_LIMIT_MAX_BYTES
    systemd_run = shutil.which("systemd-run")
    if systemd_run is None:
        return False, "systemd-run not found on PATH"
    probe_code = (
        "import pathlib, sys; "
        "rel = next((l[3:].strip() for l in pathlib.Path('/proc/self/cgroup').read_text().splitlines() if l.startswith('0::')), None); "
        "assert rel is not None, 'no cgroup v2 entry'; "
        "raw = (pathlib.Path('/sys/fs/cgroup') / rel.lstrip('/') / 'memory.max').read_text().strip(); "
        "assert raw.isascii() and raw.isdigit() and 0 < int(raw) <= int(sys.argv[1]), f'memory.max={raw}'"
    )
    command = [systemd_run]
    if use_user:
        command.append("--user")
    command.extend(
        [
            "--scope",
            "--quiet",
            "--collect",
            f"--unit=elo-sync-bench-probe-{os.getpid()}-{time.monotonic_ns()}",
            f"--property=MemoryMax={memory_limit_bytes}",
            "--property=MemorySwapMax=0",
            "--",
            sys.executable,
            "-c",
            probe_code,
            str(memory_limit_bytes),
        ]
    )
    try:
        proc = subprocess.run(
            command,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            check=False,
            timeout=PROBE_TIMEOUT_SECONDS,
        )
    except (OSError, subprocess.TimeoutExpired) as error:
        return False, str(error)
    if proc.returncode == 0:
        return True, ""
    detail = (proc.stderr or proc.stdout).strip() or f"exit code {proc.returncode}"
    return False, detail


def auto_detect_writable_cgroup_dir() -> Path | None:
    try:
        relative_path = parse_cgroup_v2_path(
            Path("/proc/self/cgroup").read_text(encoding="utf-8")
        )
    except OSError:
        return None
    if relative_path is None:
        return None
    candidate = Path("/sys/fs/cgroup") / relative_path.lstrip("/")
    if not candidate.is_dir() or not os.access(candidate, os.W_OK):
        return None
    subtree_control = candidate / "cgroup.subtree_control"
    try:
        controllers = subtree_control.read_text(encoding="utf-8").split()
    except OSError:
        return None
    if "memory" in controllers:
        assert candidate.is_absolute()
        return candidate
    return None


def resolve_cgroup_backend(
    memory_limit: MemoryLimit | None,
) -> CgroupBackend:
    if memory_limit is None:
        return NoCgroup()

    limit_bytes = memory_limit.limit_bytes
    if memory_limit.cgroup_dir is not None:
        probe_direct_cgroup(memory_limit.cgroup_dir, limit_bytes)
        return DirectCgroup(limit_bytes=limit_bytes, parent_dir=memory_limit.cgroup_dir)

    use_user = os.geteuid() != 0
    ok, systemd_reason = probe_systemd_run(limit_bytes, use_user)
    if ok:
        return SystemdRunCgroup(limit_bytes=limit_bytes, use_user=use_user)

    detected_dir = auto_detect_writable_cgroup_dir()
    direct_reason = "no writable cgroup v2 memory subtree found"
    if detected_dir is not None:
        try:
            probe_direct_cgroup(detected_dir, limit_bytes)
            return DirectCgroup(limit_bytes=limit_bytes, parent_dir=detected_dir)
        except (OSError, BenchError) as error:
            direct_reason = f"direct cgroup probe in {detected_dir} failed: {error}"

    raise BenchError(
        "unable to enforce --memory-limit through a cgroup "
        f"(systemd-run failed: {systemd_reason}; {direct_reason}). "
        "Enable systemd cgroup v2 memory delegation, pass a writable --cgroup-dir, "
        "or pass --memory-limit none to run without a cgroup limit."
    )


class RpcClient:
    def __init__(self, host: str, port: int, cookie_path: Path) -> None:
        assert len(host) > 0
        assert 1 <= port <= 65535
        self.host = host
        self.port = port
        self.cookie_path = cookie_path
        self._auth_header: str | None = None
        self._seq = 0

    def _load_auth(self) -> str:
        raw = self.cookie_path.read_text(encoding="utf-8").strip()
        if ":" not in raw:
            raise OSError("RPC cookie file is incomplete")
        user, password = raw.split(":", 1)
        if not user or not password:
            raise OSError("RPC cookie file has empty credentials")
        token = base64.b64encode(raw.encode("utf-8")).decode("ascii")
        self._auth_header = f"Basic {token}"
        assert self._auth_header.startswith("Basic ")
        return self._auth_header

    def call(
        self, method: str, params: list[Any], timeout_seconds: float = 30.0
    ) -> Any:
        assert len(method) > 0
        assert timeout_seconds > 0.0
        auth = self._auth_header or self._load_auth()
        self._seq += 1
        payload = json.dumps(
            {
                "jsonrpc": "2.0",
                "id": self._seq,
                "method": method,
                "params": params,
            }
        ).encode("utf-8")
        headers = {
            "Authorization": auth,
            "Content-Type": "application/json",
            "Connection": "close",
        }
        conn = http.client.HTTPConnection(self.host, self.port, timeout=timeout_seconds)
        try:
            conn.request("POST", "/", body=payload, headers=headers)
            response = conn.getresponse()
            body = response.read(RPC_RESPONSE_BYTES_MAX + 1)
        finally:
            conn.close()

        if len(body) > RPC_RESPONSE_BYTES_MAX:
            raise BenchError(
                f"RPC {method} response exceeded {RPC_RESPONSE_BYTES_MAX} bytes"
            )

        if response.status == 401:
            self._auth_header = None
            raise OSError("RPC authentication rejected")

        try:
            decoded = json.loads(body.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as error:
            raise BenchError(
                f"RPC {method} returned non-JSON HTTP {response.status}: {body[:256]!r}"
            ) from error

        if not isinstance(decoded, dict):
            raise BenchError(
                f"RPC {method} returned non-object JSON HTTP {response.status}: {decoded!r}"
            )

        error_obj = decoded.get("error")
        if error_obj is not None:
            if not isinstance(error_obj, dict):
                raise BenchError(
                    f"RPC {method} returned malformed error object: {error_obj!r}"
                )
            code = parse_optional_int(error_obj.get("code", -1))
            if code is None:
                code = -1
            message = str(error_obj.get("message", "unknown error"))
            raise RpcError(code, message)

        if response.status != 200:
            raise BenchError(f"RPC {method} returned HTTP {response.status}")

        return decoded.get("result")


def build_elo_command(
    binary: Path,
    datadir: Path,
    cookie_path: Path,
    rpc_port: int,
    config: BenchConfig,
) -> list[str]:
    assert 1 <= rpc_port <= 65535
    assert binary.is_absolute()
    assert datadir.is_absolute()
    assert cookie_path.is_absolute()
    return [
        str(binary),
        "--no-conf",
        f"--datadir={datadir}",
        f"--rpc=127.0.0.1:{rpc_port}",
        f"--rpc-cookie={cookie_path}",
        "--no-listen",
        f"--connect={config.peer}",
        f"--script-threads={config.script_threads}",
        f"--prune={config.prune_mib}",
        config.network.value,
    ]


def build_bitcoind_command(
    binary: Path,
    datadir: Path,
    cookie_path: Path,
    debug_log_path: Path,
    rpc_port: int,
    config: BenchConfig,
) -> list[str]:
    assert 1 <= rpc_port <= 65535
    assert binary.is_absolute()
    assert datadir.is_absolute()
    assert cookie_path.is_absolute()
    assert debug_log_path.is_absolute()
    assert 1 <= config.script_threads <= BITCOIND_SCRIPT_THREADS_MAX
    command = [
        str(binary),
        "-noconf",
        *BITCOIND_NETWORK_FLAGS[config.network],
        f"-datadir={datadir}",
        f"-debuglogfile={debug_log_path}",
        f"-rpccookiefile={cookie_path}",
        "-server=1",
        "-rpcbind=127.0.0.1",
        "-rpcallowip=127.0.0.1",
        f"-rpcport={rpc_port}",
        "-listen=0",
        "-listenonion=0",
        "-natpmp=0",
        "-discover=0",
        "-dnsseed=0",
        "-fixedseeds=0",
        "-disablewallet",
        "-printtoconsole=0",
        f"-connect={config.peer}",
        f"-par={config.script_threads}",
        f"-prune={config.prune_mib}",
    ]
    if config.assumevalid != "default":
        command.append(f"-assumevalid={config.assumevalid}")
    return command


def wrap_systemd_run(
    command: list[str],
    unit_name: str,
    cgroup: SystemdRunCgroup,
) -> list[str]:
    assert len(command) > 0
    assert len(unit_name) > 0
    systemd_run = shutil.which("systemd-run")
    if systemd_run is None:
        raise BenchError("systemd-run not found on PATH")
    wrapped = [systemd_run]
    if cgroup.use_user:
        wrapped.append("--user")
    wrapped.extend(
        [
            "--scope",
            "--quiet",
            "--collect",
            f"--unit={unit_name}",
            f"--property=MemoryMax={cgroup.limit_bytes}",
            "--property=MemorySwapMax=0",
            "--",
            *command,
        ]
    )
    return wrapped


def resolve_binary(
    node: NodeKind,
    cli_path: Path | None,
    env_vars: tuple[str, ...],
) -> Path:
    assert isinstance(node, NodeKind)
    assert len(env_vars) > 0
    candidate: str | None = None
    if cli_path is not None:
        assert cli_path.is_absolute()
        candidate = str(cli_path)
    else:
        for var in env_vars:
            value = os.environ.get(var)
            if value:
                candidate = value
                break
        if candidate is None:
            candidate = shutil.which(node.value)
    if candidate is None:
        raise BenchError(
            f"unable to locate '{node.value}' binary; pass --{node.value} <path>"
        )
    if "\x00" in candidate:
        raise BenchError(f"'{node.value}' binary path contains NUL byte")
    resolved = Path(os.path.abspath(candidate))
    if not resolved.is_file() or not os.access(resolved, os.X_OK):
        raise BenchError(f"'{node.value}' binary is not executable: {resolved}")
    assert resolved.is_absolute()
    return resolved


def detect_version(node: NodeKind, binary: Path, temp_home: Path) -> str:
    assert isinstance(node, NodeKind)
    assert binary.is_absolute()
    assert temp_home.is_dir()
    env = dict(os.environ)
    env["HOME"] = str(temp_home)
    flag = "--version" if node is NodeKind.ELO else "-version"
    try:
        proc = subprocess.run(
            [str(binary), flag],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            env=env,
            check=False,
            timeout=VERSION_TIMEOUT_SECONDS,
        )
    except (OSError, subprocess.TimeoutExpired) as error:
        raise BenchError(f"{binary} {flag} failed: {error}") from error
    if proc.returncode != 0:
        detail = (proc.stderr or proc.stdout).strip()
        raise BenchError(
            f"{binary} {flag} failed with exit code {proc.returncode}: {detail}"
        )
    if node is NodeKind.ELO:
        return parse_elo_version(proc.stdout)
    return parse_bitcoind_version(proc.stdout)


def format_with_log_tail(message: str, log_paths: Sequence[Path]) -> str:
    assert len(message) > 0
    tail = read_log_tail(log_paths)
    if not tail:
        return message
    return f"{message}\n{tail}"


def format_exit_reason(
    node: NodeKind,
    returncode: int,
    direct_cgroup: DirectCgroupHandle | None,
    memory_limit_bytes: int | None,
    log_paths: Sequence[Path],
) -> str:
    assert isinstance(node, NodeKind)
    oom_note = ""
    if direct_cgroup is not None and direct_cgroup.oom_kill_count() > 0:
        oom_note = " (killed by cgroup OOM)"
    elif memory_limit_bytes is not None and returncode in (-signal.SIGKILL, 137):
        oom_note = " (SIGKILL; possibly cgroup OOM)"
    return format_with_log_tail(
        f"{node.value} exited with status {returncode}{oom_note}",
        log_paths,
    )


def try_reap_child(proc: subprocess.Popen[bytes]) -> tuple[int, Any] | None:
    assert proc.pid > 0
    if proc.returncode is not None:
        return proc.returncode, None
    try:
        waited_pid, status, rusage = os.wait4(proc.pid, os.WNOHANG)
    except ChildProcessError:
        return None
    if waited_pid == 0:
        return None
    assert waited_pid == proc.pid
    returncode = os.waitstatus_to_exitcode(status)
    proc.returncode = returncode
    return returncode, rusage


def force_stop_child(proc: subprocess.Popen[bytes]) -> None:
    assert proc.pid > 0
    if proc.returncode is not None:
        return
    try:
        proc.terminate()
    except OSError:
        pass
    deadline = time.monotonic() + FORCE_STOP_TIMEOUT_SECONDS
    max_polls = int(FORCE_STOP_TIMEOUT_SECONDS / FORCE_STOP_POLL_SECONDS) + 2
    for _ in range(max_polls):
        if try_reap_child(proc) is not None:
            return
        if time.monotonic() >= deadline:
            break
        time.sleep(FORCE_STOP_POLL_SECONDS)
    try:
        proc.kill()
    except OSError:
        pass
    try:
        _, status, _ = os.wait4(proc.pid, 0)
        proc.returncode = os.waitstatus_to_exitcode(status)
    except ChildProcessError:
        pass


def peer_reported_height(peer: dict[str, Any]) -> int | None:
    assert isinstance(peer, dict)
    version = parse_optional_int(peer.get("version"))
    if version is None or version <= 0:
        return None
    inflight = peer.get("inflight")
    if isinstance(inflight, list) and len(inflight) > 0:
        return None

    has_synced_headers = "synced_headers" in peer
    has_synced_blocks = "synced_blocks" in peer
    synced_headers = parse_optional_int(peer.get("synced_headers"))
    synced_blocks = parse_optional_int(peer.get("synced_blocks"))
    starting_height = parse_optional_int(peer.get("startingheight"))

    if has_synced_headers:
        if synced_headers is None:
            return None
        if synced_headers < 0:
            if starting_height is not None and starting_height == 0:
                return 0
            return None
        if has_synced_blocks:
            if synced_blocks is None:
                return None
            if synced_blocks < 0:
                if synced_headers == 0:
                    if starting_height is not None and starting_height > 0:
                        return None
                    return 0
                return None
            if synced_headers != synced_blocks:
                return None
            if starting_height is not None and starting_height > synced_headers:
                return starting_height
            return synced_headers
        if starting_height is not None and starting_height > synced_headers:
            return starting_height
        return synced_headers

    if starting_height is not None and starting_height >= 0:
        return starting_height
    return None


def peer_chain_too_short(
    peers: Any,
    chain_info: Any,
    current_height: int,
    target_height: int,
) -> int | None:
    assert current_height >= 0
    assert target_height >= 1
    if not isinstance(peers, list) or len(peers) == 0 or not isinstance(chain_info, dict):
        return None
    peer_heights: list[int] = []
    for peer in peers:
        if not isinstance(peer, dict):
            return None
        height = peer_reported_height(peer)
        if height is None or height >= target_height:
            return None
        peer_heights.append(height)
    blocks = parse_optional_int(chain_info.get("blocks", current_height))
    headers = parse_optional_int(chain_info.get("headers", current_height))
    if blocks is None or headers is None or blocks < 0 or headers < 0:
        return None
    max_peer_height = max(peer_heights)
    if blocks == headers and blocks < target_height and blocks >= max_peer_height:
        assert 0 <= max_peer_height < target_height
        return max_peer_height
    return None


def parse_wait_reply_height(node: NodeKind, wait_reply: Any) -> int:
    assert isinstance(node, NodeKind)
    if not isinstance(wait_reply, dict):
        raise BenchError(f"{node.value} waitforblockheight returned non-object: {wait_reply!r}")
    height = parse_optional_int(wait_reply.get("height"))
    if height is None or height < 0:
        raise BenchError(f"{node.value} waitforblockheight returned invalid height: {wait_reply!r}")
    assert height >= 0
    return height


@dataclass
class ProcessMetrics:
    peak_vmhwm_bytes: int = 0
    last_read_bytes: int = 0
    last_write_bytes: int = 0
    io_sampled: bool = False

    def sample(self, pid: int) -> None:
        assert pid > 0
        vmhwm_bytes, read_bytes, write_bytes = read_proc_metrics(pid)
        if vmhwm_bytes is not None and vmhwm_bytes > self.peak_vmhwm_bytes:
            self.peak_vmhwm_bytes = vmhwm_bytes
        if read_bytes is not None and write_bytes is not None:
            self.last_read_bytes = read_bytes
            self.last_write_bytes = write_bytes
            self.io_sampled = True


def compute_rpc_ready_deadline(
    start_time: float,
    overall_deadline: float | None,
    stall_timeout_seconds: float | None,
) -> float:
    assert start_time >= 0.0
    ready_timeout = RPC_READY_TIMEOUT_SECONDS
    if stall_timeout_seconds is not None:
        ready_timeout = min(ready_timeout, stall_timeout_seconds)
    ready_deadline = start_time + ready_timeout
    if overall_deadline is not None:
        ready_deadline = min(ready_deadline, overall_deadline)
    assert ready_deadline >= start_time
    return ready_deadline


def wait_for_rpc_ready(
    node: NodeKind,
    proc: subprocess.Popen[bytes],
    rpc: RpcClient,
    ready_deadline: float,
    direct_cgroup: DirectCgroupHandle | None,
    memory_limit_bytes: int | None,
    log_paths: Sequence[Path],
) -> None:
    assert isinstance(node, NodeKind)
    assert proc.pid > 0
    max_polls = int(RPC_READY_TIMEOUT_SECONDS / RPC_READY_POLL_SECONDS) + 100
    for _ in range(max_polls):
        reaped = try_reap_child(proc)
        if reaped is not None:
            returncode, _ = reaped
            raise BenchError(
                f"{node.value} exited before RPC became ready: "
                + format_exit_reason(
                    node, returncode, direct_cgroup, memory_limit_bytes, log_paths
                )
            )
        if time.monotonic() >= ready_deadline:
            raise BenchError(
                format_with_log_tail(
                    f"{node.value} timed out waiting for RPC readiness",
                    log_paths,
                )
            )
        try:
            rpc.call("getblockcount", [], timeout_seconds=5.0)
            return
        except RpcError as error:
            if error.code != RPC_IN_WARMUP:
                raise BenchError(
                    format_with_log_tail(
                        f"{node.value} RPC failed during startup: {error}",
                        log_paths,
                    )
                ) from error
        except (OSError, http.client.HTTPException):
            pass
        time.sleep(RPC_READY_POLL_SECONDS)
    raise BenchError(
        format_with_log_tail(
            f"{node.value} timed out waiting for RPC readiness",
            log_paths,
        )
    )


def wait_for_target_height(
    node: NodeKind,
    proc: subprocess.Popen[bytes],
    rpc: RpcClient,
    config: BenchConfig,
    start_time: float,
    deadline: float | None,
    metrics: ProcessMetrics,
    direct_cgroup: DirectCgroupHandle | None,
    log_paths: Sequence[Path],
) -> float:
    assert isinstance(node, NodeKind)
    assert proc.pid > 0
    assert 1 <= config.height <= HEIGHT_MAX
    max_seen_height = -1
    last_progress_time = time.monotonic()

    while True:
        assert (
            deadline is not None
            or config.stall_timeout_seconds is not None
            or (config.timeout_seconds is None and config.stall_timeout_seconds is None)
        )
        reaped = try_reap_child(proc)
        if reaped is not None:
            returncode, _ = reaped
            raise BenchError(
                f"{node.value} exited before reaching height {config.height}: "
                + format_exit_reason(
                    node, returncode, direct_cgroup, config.memory_limit_bytes, log_paths
                )
            )

        now = time.monotonic()
        if deadline is not None and now >= deadline:
            raise BenchError(
                format_with_log_tail(
                    f"{node.value} timed out after {config.timeout_seconds}s at height {max(max_seen_height, 0)} (target {config.height})",
                    log_paths,
                )
            )

        slice_ms = WAIT_SLICE_MS
        if deadline is not None:
            remaining_ms = int((deadline - now) * 1000)
            if remaining_ms <= 0:
                raise BenchError(
                    format_with_log_tail(
                        f"{node.value} timed out after {config.timeout_seconds}s at height {max(max_seen_height, 0)} (target {config.height})",
                        log_paths,
                    )
                )
            slice_ms = min(slice_ms, max(100, remaining_ms))

        try:
            wait_reply = rpc.call(
                "waitforblockheight",
                [config.height, slice_ms],
                timeout_seconds=(slice_ms / 1000.0) + 15.0,
            )
        except (OSError, http.client.HTTPException, RpcError) as error:
            reaped = try_reap_child(proc)
            if reaped is not None:
                returncode, _ = reaped
                raise BenchError(
                    f"{node.value} exited before reaching height {config.height}: "
                    + format_exit_reason(
                        node,
                        returncode,
                        direct_cgroup,
                        config.memory_limit_bytes,
                        log_paths,
                    )
                ) from error
            raise BenchError(
                format_with_log_tail(
                    f"{node.value} waitforblockheight RPC failed: {error}",
                    log_paths,
                )
            ) from error

        metrics.sample(proc.pid)
        current_height = parse_wait_reply_height(node, wait_reply)
        if current_height >= config.height:
            elapsed_seconds = time.monotonic() - start_time
            assert elapsed_seconds >= 0.0
            return elapsed_seconds

        now = time.monotonic()
        if current_height > max_seen_height:
            max_seen_height = current_height
            last_progress_time = now

        if (
            config.stall_timeout_seconds is not None
            and now - last_progress_time >= config.stall_timeout_seconds
        ):
            raise BenchError(
                format_with_log_tail(
                    f"{node.value} stalled at height {current_height} for {config.stall_timeout_seconds}s (target {config.height})",
                    log_paths,
                )
            )

        if now - last_progress_time >= PEER_SHORT_CHAIN_GRACE_SECONDS:
            try:
                peers = rpc.call("getpeerinfo", [], timeout_seconds=5.0)
                chain_info = rpc.call("getblockchaininfo", [], timeout_seconds=5.0)
            except (OSError, http.client.HTTPException, RpcError):
                peers = []
                chain_info = {}
            peer_tip = peer_chain_too_short(peers, chain_info, current_height, config.height)
            if peer_tip is not None:
                blocks = parse_optional_int(chain_info.get("blocks", current_height))
                shown_blocks = current_height if blocks is None else blocks
                raise BenchError(
                    format_with_log_tail(
                        f"{node.value} cannot reach height {config.height}: "
                        f"peer tip is {peer_tip} and node stopped at height {shown_blocks}",
                        log_paths,
                    )
                )


def shutdown_and_collect_rusage(
    node: NodeKind,
    proc: subprocess.Popen[bytes],
    rpc: RpcClient,
    metrics: ProcessMetrics,
    direct_cgroup: DirectCgroupHandle | None,
    memory_limit_bytes: int | None,
    log_paths: Sequence[Path],
) -> Any:
    assert isinstance(node, NodeKind)
    assert proc.pid > 0
    try:
        rpc.call("stop", [], timeout_seconds=15.0)
    except (OSError, http.client.HTTPException, RpcError):
        pass

    shutdown_deadline = time.monotonic() + SHUTDOWN_TIMEOUT_SECONDS
    max_polls = int(SHUTDOWN_TIMEOUT_SECONDS / SHUTDOWN_POLL_SECONDS) + 100
    rusage = None
    returncode: int | None = None
    for _ in range(max_polls):
        metrics.sample(proc.pid)
        reaped = try_reap_child(proc)
        if reaped is not None:
            returncode, rusage = reaped
            break
        if time.monotonic() >= shutdown_deadline:
            break
        time.sleep(SHUTDOWN_POLL_SECONDS)

    if returncode is None:
        raise BenchError(
            format_with_log_tail(
                f"{node.value} did not shut down cleanly within {SHUTDOWN_TIMEOUT_SECONDS}s",
                log_paths,
            )
        )
    if returncode != 0:
        raise BenchError(
            f"{node.value} failed during shutdown: "
            + format_exit_reason(
                node, returncode, direct_cgroup, memory_limit_bytes, log_paths
            )
        )
    return rusage


def run_single(
    run_index: int,
    run_seq: int,
    node: NodeKind,
    binary: Path,
    version: str,
    config: BenchConfig,
    cgroup: CgroupBackend,
) -> RunResult:
    assert 1 <= run_index <= config.runs
    assert run_seq >= 1
    assert isinstance(node, NodeKind)
    assert binary.is_absolute()
    assert len(version) > 0

    parent_dir = str(config.work_dir) if config.work_dir is not None else None
    try:
        run_root = Path(
            tempfile.mkdtemp(
                prefix=f"elo-sync-bench-{node.value}-r{run_index}-", dir=parent_dir
            )
        ).resolve()
        datadir = run_root / "datadir"
        datadir.mkdir(mode=0o700)
        home_dir = run_root / "home"
        home_dir.mkdir(mode=0o700)
    except OSError as error:
        raise BenchError(f"failed to prepare run directory: {error}") from error
    assert run_root.is_absolute()

    cookie_path = run_root / "rpc.cookie"
    stdout_log = run_root / "stdout.log"
    stderr_log = run_root / "stderr.log"
    debug_log = run_root / "debug.log"
    log_paths: list[Path] = [stderr_log, stdout_log]
    if node is NodeKind.BITCOIND:
        log_paths.append(debug_log)

    rpc_port = allocate_loopback_port()
    if node is NodeKind.ELO:
        command = build_elo_command(binary, datadir, cookie_path, rpc_port, config)
    else:
        command = build_bitcoind_command(
            binary, datadir, cookie_path, debug_log, rpc_port, config
        )

    direct_cgroup: DirectCgroupHandle | None = None
    preexec_fn = None
    proc: subprocess.Popen[bytes] | None = None
    try:
        if isinstance(cgroup, DirectCgroup):
            direct_cgroup = DirectCgroupHandle.open_created(
                cgroup.parent_dir,
                f"elo-sync-bench-{os.getpid()}-{run_seq}",
                cgroup.limit_bytes,
            )
            preexec_fn = direct_cgroup.attach_current_process
        elif isinstance(cgroup, SystemdRunCgroup):
            command = wrap_systemd_run(
                command,
                f"elo-sync-bench-{os.getpid()}-{run_seq}",
                cgroup,
            )
        else:
            assert isinstance(cgroup, NoCgroup)

        env = dict(os.environ)
        env["HOME"] = str(home_dir)
        metrics = ProcessMetrics()

        try:
            with stdout_log.open("wb") as out_handle, stderr_log.open("wb") as err_handle:
                start_time = time.monotonic()
                proc = subprocess.Popen(
                    command,
                    stdout=out_handle,
                    stderr=err_handle,
                    stdin=subprocess.DEVNULL,
                    env=env,
                    preexec_fn=preexec_fn,
                )
        except (OSError, subprocess.SubprocessError) as error:
            raise BenchError(f"failed to start {node.value}: {error}") from error

        rpc = RpcClient("127.0.0.1", rpc_port, cookie_path)
        deadline = (
            start_time + config.timeout_seconds
            if config.timeout_seconds is not None
            else None
        )
        ready_deadline = compute_rpc_ready_deadline(
            start_time, deadline, config.stall_timeout_seconds
        )

        wait_for_rpc_ready(
            node=node,
            proc=proc,
            rpc=rpc,
            ready_deadline=ready_deadline,
            direct_cgroup=direct_cgroup,
            memory_limit_bytes=cgroup.limit_bytes,
            log_paths=log_paths,
        )

        if isinstance(cgroup, SystemdRunCgroup):
            verify_process_cgroup_limit(proc.pid, cgroup.limit_bytes)
        elif isinstance(cgroup, DirectCgroup):
            assert direct_cgroup is not None
            direct_cgroup.verify_contains_pid(proc.pid)

        metrics.sample(proc.pid)

        elapsed_seconds = wait_for_target_height(
            node=node,
            proc=proc,
            rpc=rpc,
            config=config,
            start_time=start_time,
            deadline=deadline,
            metrics=metrics,
            direct_cgroup=direct_cgroup,
            log_paths=log_paths,
        )

        try:
            raw_hash = rpc.call("getblockhash", [config.height], timeout_seconds=15.0)
        except (OSError, http.client.HTTPException, RpcError) as error:
            reaped = try_reap_child(proc)
            if reaped is not None:
                returncode, _ = reaped
                raise BenchError(
                    f"{node.value} exited before getblockhash({config.height}): "
                    + format_exit_reason(
                        node, returncode, direct_cgroup, cgroup.limit_bytes, log_paths
                    )
                ) from error
            raise BenchError(
                format_with_log_tail(
                    f"{node.value} getblockhash({config.height}) RPC failed: {error}",
                    log_paths,
                )
            ) from error

        if not isinstance(raw_hash, str) or not HEX64_RE.match(raw_hash):
            raise BenchError(
                f"{node.value} getblockhash({config.height}) returned invalid hash: {raw_hash!r}"
            )
        block_hash = raw_hash.lower()
        assert LOWER_HEX64_RE.match(block_hash) is not None

        metrics.sample(proc.pid)

        rusage = shutdown_and_collect_rusage(
            node=node,
            proc=proc,
            rpc=rpc,
            metrics=metrics,
            direct_cgroup=direct_cgroup,
            memory_limit_bytes=cgroup.limit_bytes,
            log_paths=log_paths,
        )

        rusage_rss_bytes = int(rusage.ru_maxrss) * 1024 if rusage is not None else 0
        peak_rss_bytes = max(metrics.peak_vmhwm_bytes, rusage_rss_bytes)
        if peak_rss_bytes <= 0:
            raise BenchError(f"{node.value} peak resident memory could not be measured")
        if not metrics.io_sampled:
            raise BenchError(f"{node.value} /proc/<pid>/io could not be read")

        datadir_bytes = directory_size_bytes(datadir)
        if datadir_bytes <= 0:
            raise BenchError(f"{node.value} datadir size is zero at {datadir}")

        if node is NodeKind.BITCOIND:
            signatures_skipped = detect_bitcoind_signatures_skipped(
                debug_log, config.assumevalid
            )
            assumevalid_out: str | None = config.assumevalid
        else:
            signatures_skipped = False
            assumevalid_out = None

        return RunResult(
            run=run_index,
            node=node,
            version=version,
            network=config.network,
            height=config.height,
            block_hash=block_hash,
            seconds=elapsed_seconds,
            peak_rss_bytes=peak_rss_bytes,
            read_bytes=metrics.last_read_bytes,
            write_bytes=metrics.last_write_bytes,
            datadir_bytes=datadir_bytes,
            signatures_skipped=signatures_skipped,
            peer=config.peer,
            prune_mib=config.prune_mib,
            memory_limit_bytes=cgroup.limit_bytes,
            cgroup=cgroup.mode,
            script_threads=config.script_threads,
            assumevalid=assumevalid_out,
        )
    finally:
        if proc is not None:
            force_stop_child(proc)
        if direct_cgroup is not None:
            direct_cgroup.cleanup()
        if config.keep_datadir:
            print(
                f"sync-bench: kept datadir for {node.value} run {run_index}: {run_root}",
                file=sys.stderr,
            )
        else:
            shutil.rmtree(run_root, ignore_errors=True)


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="sync-bench",
        description="Sync a fresh elo and/or bitcoind node from one local peer and emit JSON lines.",
    )
    parser.add_argument(
        "--network",
        required=True,
        choices=tuple(network.value for network in Network),
        help="Bitcoin network to sync on.",
    )
    parser.add_argument(
        "--height",
        required=True,
        help=f"Fixed target block height to sync to (1..={HEIGHT_MAX}).",
    )
    parser.add_argument(
        "--peer",
        required=True,
        help="Address of the single local bitcoind peer (<host>[:<port>] or [<ipv6>][:<port>]).",
    )
    parser.add_argument(
        "--prune",
        default="0",
        help=f"Prune target in MiB (0 disables pruning; >= {PRUNE_MIN_MIB} enables automatic pruning). Default: 0.",
    )
    parser.add_argument(
        "--memory-limit",
        default="none",
        help="Cgroup memory limit applied equally to both nodes (e.g. 512M, 2G, 4GiB, or 'none'). Default: none.",
    )
    parser.add_argument(
        "--node",
        default="both",
        choices=tuple(selection.value for selection in NodeSelection),
        help="Node(s) to benchmark. Default: both.",
    )
    parser.add_argument(
        "--runs",
        default="1",
        help=f"Number of runs per selected node (1..={RUNS_MAX}). Default: 1.",
    )
    parser.add_argument(
        "--script-threads",
        default=None,
        help=f"Script verification threads for both nodes (1..={BITCOIND_SCRIPT_THREADS_MAX}, or 1..={ELO_SCRIPT_THREADS_MAX} for --node elo). Default: CPUs - 1 clamped to 1..={BITCOIND_SCRIPT_THREADS_MAX}.",
    )
    parser.add_argument(
        "--assumevalid",
        default="0",
        help="Value passed to bitcoind -assumevalid ('0', 'default', or 64-hex hash). Default: 0.",
    )
    parser.add_argument(
        "--expected-hash",
        default=None,
        help="Expected 64-hex block hash at --height; fails on mismatch.",
    )
    parser.add_argument(
        "--timeout",
        default="0",
        help="Overall timeout per node run in seconds (0 disables). Default: 0.",
    )
    parser.add_argument(
        "--stall-timeout",
        default="300",
        help="Fail if block height does not advance for this many seconds (0 disables). Default: 300.",
    )
    parser.add_argument(
        "--work-dir",
        default=None,
        help="Parent directory for per-run temporary datadirs.",
    )
    parser.add_argument(
        "--keep-datadir",
        action="store_true",
        help="Keep per-run temporary datadirs and print their paths to stderr.",
    )
    parser.add_argument(
        "--elo",
        default=None,
        help="Path to elo binary (overrides ELO env var and flake default).",
    )
    parser.add_argument(
        "--bitcoind",
        default=None,
        help="Path to bitcoind binary (overrides BITCOIND env var and flake default).",
    )
    parser.add_argument(
        "--cgroup-dir",
        default=None,
        help="Writable cgroup v2 directory for per-run child cgroups.",
    )
    return parser


def parse_config(argv: Sequence[str]) -> BenchConfig:
    parser = build_arg_parser()
    args = parser.parse_args(argv)

    network = parse_network(args.network)
    height = parse_height(args.height)
    peer = normalize_peer(args.peer, network)
    prune_mib = parse_prune(args.prune)
    memory_limit_bytes = parse_memory_limit(args.memory_limit)
    node = parse_node_selection(args.node)
    runs = parse_runs(args.runs)
    script_threads = (
        parse_script_threads(args.script_threads, node)
        if args.script_threads is not None
        else default_script_threads()
    )
    assumevalid = parse_assumevalid(args.assumevalid)
    if node is NodeSelection.ELO and assumevalid != "0":
        raise UsageError("--assumevalid other than '0' cannot be used with --node elo")
    expected_hash = (
        parse_expected_hash(args.expected_hash)
        if args.expected_hash is not None
        else None
    )
    timeout_seconds = parse_optional_timeout_seconds("--timeout", args.timeout)
    stall_timeout_seconds = parse_optional_timeout_seconds(
        "--stall-timeout", args.stall_timeout
    )
    work_dir = (
        resolve_cli_path("--work-dir", args.work_dir)
        if args.work_dir is not None
        else None
    )
    if work_dir is not None and not work_dir.is_dir():
        raise UsageError(f"--work-dir does not exist or is not a directory: {work_dir}")
    elo_binary = (
        resolve_cli_path("--elo", args.elo) if args.elo is not None else None
    )
    bitcoind_binary = (
        resolve_cli_path("--bitcoind", args.bitcoind)
        if args.bitcoind is not None
        else None
    )
    cgroup_dir = (
        resolve_cli_path("--cgroup-dir", args.cgroup_dir)
        if args.cgroup_dir is not None
        else None
    )
    if memory_limit_bytes is None:
        if cgroup_dir is not None:
            raise UsageError("--cgroup-dir requires --memory-limit to be set (not 'none')")
        memory_limit: MemoryLimit | None = None
    else:
        memory_limit = MemoryLimit(limit_bytes=memory_limit_bytes, cgroup_dir=cgroup_dir)

    return BenchConfig(
        network=network,
        height=height,
        peer=peer,
        prune_mib=prune_mib,
        memory_limit=memory_limit,
        node=node,
        runs=runs,
        script_threads=script_threads,
        assumevalid=assumevalid,
        expected_hash=expected_hash,
        timeout_seconds=timeout_seconds,
        stall_timeout_seconds=stall_timeout_seconds,
        work_dir=work_dir,
        keep_datadir=bool(args.keep_datadir),
        elo_binary=elo_binary,
        bitcoind_binary=bitcoind_binary,
    )


def execute_benchmark(config: BenchConfig, output_stream: Any = None) -> list[RunResult]:
    assert isinstance(config, BenchConfig)
    stream = sys.stdout if output_stream is None else output_stream
    nodes = config.node.nodes()
    assert 1 <= len(nodes) <= 2

    binaries: dict[NodeKind, Path] = {}
    if NodeKind.ELO in nodes:
        binaries[NodeKind.ELO] = resolve_binary(
            NodeKind.ELO, config.elo_binary, ("ELO", "ELO_SYNC_BENCH_ELO")
        )
    if NodeKind.BITCOIND in nodes:
        binaries[NodeKind.BITCOIND] = resolve_binary(
            NodeKind.BITCOIND,
            config.bitcoind_binary,
            ("BITCOIND", "ELO_SYNC_BENCH_BITCOIND"),
        )

    cgroup = resolve_cgroup_backend(config.memory_limit)

    versions: dict[NodeKind, str] = {}
    with tempfile.TemporaryDirectory(prefix="elo-sync-bench-version-") as temp_home:
        temp_home_path = Path(temp_home)
        for node_kind in nodes:
            versions[node_kind] = detect_version(
                node_kind, binaries[node_kind], temp_home_path
            )

    reference_hash = config.expected_hash
    reference_source = "--expected-hash" if reference_hash is not None else ""
    results: list[RunResult] = []
    run_seq = 0

    for run_index in range(1, config.runs + 1):
        for node_kind in nodes:
            run_seq += 1
            result = run_single(
                run_index=run_index,
                run_seq=run_seq,
                node=node_kind,
                binary=binaries[node_kind],
                version=versions[node_kind],
                config=config,
                cgroup=cgroup,
            )
            if reference_hash is None:
                reference_hash = result.block_hash
                reference_source = f"{result.node.value} run {result.run}"
            elif result.block_hash != reference_hash:
                raise BenchError(
                    f"block hash mismatch at height {config.height}: "
                    f"{result.node.value} run {result.run} ended on {result.block_hash}, "
                    f"expected {reference_hash} (from {reference_source})"
                )
            results.append(result)
            stream.write(json.dumps(result.to_dict(), sort_keys=False) + "\n")
            stream.flush()

    assert len(results) == config.runs * len(nodes)
    return results


def main(argv: Sequence[str] | None = None) -> int:
    def handle_signal(signum: int, _frame: Any) -> None:
        raise SignalInterrupt(signum)

    previous_sigterm = signal.signal(signal.SIGTERM, handle_signal)
    previous_sigint = signal.signal(signal.SIGINT, handle_signal)

    try:
        config = parse_config(sys.argv[1:] if argv is None else argv)
        execute_benchmark(config)
        return 0
    except UsageError as error:
        print(f"sync-bench: {error}", file=sys.stderr)
        return 2
    except BenchError as error:
        print(f"sync-bench: {error}", file=sys.stderr)
        return 1
    except SignalInterrupt as error:
        print(f"sync-bench: interrupted ({error})", file=sys.stderr)
        return 128 + error.signum
    except KeyboardInterrupt as error:
        print(f"sync-bench: interrupted ({error})", file=sys.stderr)
        return 130
    finally:
        signal.signal(signal.SIGTERM, previous_sigterm)
        signal.signal(signal.SIGINT, previous_sigint)


if __name__ == "__main__":
    raise SystemExit(main())
