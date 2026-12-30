from __future__ import annotations

import argparse
import base64
from dataclasses import dataclass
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
import subprocess
import sys
import tempfile
import time
from typing import Any, Sequence


NETWORK_PORTS: dict[str, int] = {
    "mainnet": 8333,
    "testnet4": 48333,
    "signet": 38333,
    "regtest": 18444,
}

BITCOIND_NETWORK_FLAGS: dict[str, tuple[str, ...]] = {
    "mainnet": (),
    "testnet4": ("-testnet4",),
    "signet": ("-signet",),
    "regtest": ("-regtest",),
}

BITCOIND_SCRIPT_THREADS_MAX = 15
ELO_SCRIPT_THREADS_MAX = 64
PRUNE_MIN_MIB = 550
MEMORY_LIMIT_MIN_BYTES = 1024 * 1024
HEIGHT_MAX = 2_147_483_647
WAIT_SLICE_MS = 2_000
RPC_READY_POLL_SECONDS = 0.05
SHUTDOWN_POLL_SECONDS = 0.02
SHUTDOWN_TIMEOUT_SECONDS = 600.0
PEER_SHORT_CHAIN_GRACE_SECONDS = 2.0
RPC_IN_WARMUP = -28
LOG_TAIL_BYTES_MAX = 4096
CGROUP_RMDIR_ATTEMPTS = 50
CGROUP_RMDIR_DELAY_SECONDS = 0.02
ASSUMEVALID_DISABLED_MARKER = "Disabling script verification at block #"

HEX64_RE = re.compile(r"^[0-9a-fA-F]{64}$")
MEMORY_RE = re.compile(r"^([0-9]+)(B|K|KiB|KB|M|MiB|MB|G|GiB|GB|T|TiB|TB)?$", re.IGNORECASE)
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


class UsageError(Exception):
    pass


class BenchError(Exception):
    pass


class RpcError(Exception):
    def __init__(self, code: int, message: str) -> None:
        super().__init__(f"RPC error {code}: {message}")
        self.code = code
        self.message = message


@dataclass(frozen=True)
class CgroupBackend:
    mode: str
    cgroup_dir: Path | None
    systemd_user: bool


@dataclass(frozen=True)
class BenchConfig:
    network: str
    height: int
    peer: str
    prune_mib: int
    memory_limit_bytes: int | None
    node: str
    runs: int
    script_threads: int
    assumevalid: str
    expected_hash: str | None
    timeout_seconds: float
    stall_timeout_seconds: float
    work_dir: Path | None
    keep_datadir: bool
    elo_binary: Path | None
    bitcoind_binary: Path | None
    cgroup_dir: Path | None


@dataclass(frozen=True)
class RunResult:
    run: int
    node: str
    version: str
    network: str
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

    def to_dict(self) -> dict[str, Any]:
        return {
            "run": self.run,
            "node": self.node,
            "version": self.version,
            "network": self.network,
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


def default_script_threads() -> int:
    cpus = os.cpu_count() or 1
    return max(1, min(cpus - 1, BITCOIND_SCRIPT_THREADS_MAX))


def parse_memory_limit(raw: str) -> int | None:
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
    if total < MEMORY_LIMIT_MIN_BYTES:
        raise UsageError(
            f"invalid --memory-limit '{raw}': must be 'none' or at least {MEMORY_LIMIT_MIN_BYTES} bytes (1 MiB)"
        )
    return total


def parse_prune(raw: str) -> int:
    text = raw.strip()
    if not text.isdigit():
        raise UsageError(f"invalid --prune '{raw}': expected 0 or an integer >= {PRUNE_MIN_MIB}")
    value = int(text)
    if value != 0 and value < PRUNE_MIN_MIB:
        raise UsageError(
            f"invalid --prune '{raw}': expected 0 (disabled) or >= {PRUNE_MIN_MIB} MiB"
        )
    return value


def parse_height(raw: str) -> int:
    text = raw.strip()
    if not text.isdigit():
        raise UsageError(f"invalid --height '{raw}': expected an integer in 1..={HEIGHT_MAX}")
    value = int(text)
    if value < 1 or value > HEIGHT_MAX:
        raise UsageError(f"invalid --height '{raw}': expected an integer in 1..={HEIGHT_MAX}")
    return value


def parse_runs(raw: str) -> int:
    text = raw.strip()
    if not text.isdigit():
        raise UsageError(f"invalid --runs '{raw}': expected a positive integer")
    value = int(text)
    if value < 1:
        raise UsageError(f"invalid --runs '{raw}': expected a positive integer")
    return value


def parse_script_threads(raw: str, node: str) -> int:
    text = raw.strip()
    if not text.isdigit():
        raise UsageError(f"invalid --script-threads '{raw}': expected a positive integer")
    value = int(text)
    maximum = ELO_SCRIPT_THREADS_MAX if node == "elo" else BITCOIND_SCRIPT_THREADS_MAX
    if value < 1 or value > maximum:
        raise UsageError(
            f"invalid --script-threads '{raw}': expected 1..={maximum} for --node {node}"
        )
    return value


def parse_assumevalid(raw: str) -> str:
    text = raw.strip()
    if text == "0":
        return "0"
    if text.lower() == "default":
        return "default"
    if HEX64_RE.match(text):
        return text.lower()
    raise UsageError(
        f"invalid --assumevalid '{raw}': expected '0', 'default', or a 64-character hex block hash"
    )


def parse_expected_hash(raw: str) -> str:
    text = raw.strip()
    if not HEX64_RE.match(text):
        raise UsageError(f"invalid --expected-hash '{raw}': expected a 64-character hex block hash")
    return text.lower()


def parse_non_negative_float(flag: str, raw: str) -> float:
    try:
        value = float(raw.strip())
    except ValueError as error:
        raise UsageError(f"invalid {flag} '{raw}': expected a non-negative number") from error
    if not math.isfinite(value) or value < 0.0:
        raise UsageError(f"invalid {flag} '{raw}': expected a finite non-negative number")
    return value


def normalize_peer(raw: str, network: str) -> str:
    text = raw.strip()
    if not text or any(ord(ch) <= 32 or ord(ch) == 127 for ch in text):
        raise UsageError(f"invalid --peer '{raw}': must not be empty or contain whitespace")
    default_port = NETWORK_PORTS[network]

    if text.startswith("["):
        closing = text.find("]")
        if closing == -1:
            raise UsageError(f"invalid --peer '{raw}': missing closing ']'")
        host = text[1:closing]
        remainder = text[closing + 1 :]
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
        return f"[{host}]:{port}"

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
    if not port_text.isdigit():
        raise UsageError(f"invalid --peer '{raw}': port must be in 1..=65535")
    port = int(port_text)
    if port < 1 or port > 65535:
        raise UsageError(f"invalid --peer '{raw}': port must be in 1..=65535")
    return port


def parse_elo_version(output: str) -> str:
    first = output.strip().splitlines()[0].strip() if output.strip() else ""
    if not first:
        raise BenchError("elo --version produced empty output")
    if first.startswith("elo "):
        version = first[4:].strip()
        if version:
            return version
    return first


def parse_bitcoind_version(output: str) -> str:
    first = output.strip().splitlines()[0].strip() if output.strip() else ""
    if not first:
        raise BenchError("bitcoind -version produced empty output")
    match = BITCOIND_VERSION_RE.search(first)
    if match is not None:
        return match.group(1)
    return first


def parse_proc_io(text: str) -> tuple[int, int]:
    read_bytes: int | None = None
    write_bytes: int | None = None
    for line in text.splitlines():
        if ":" not in line:
            continue
        key, value = line.split(":", 1)
        key = key.strip()
        value = value.strip()
        if key == "read_bytes":
            read_bytes = int(value)
        elif key == "write_bytes":
            write_bytes = int(value)
    if read_bytes is None or write_bytes is None or read_bytes < 0 or write_bytes < 0:
        raise BenchError("missing or invalid read_bytes/write_bytes in /proc/<pid>/io")
    return read_bytes, write_bytes


def parse_proc_status_vmhwm(text: str) -> int:
    for line in text.splitlines():
        if line.startswith("VmHWM:"):
            parts = line.split()
            if len(parts) < 3 or parts[2].lower() != "kb":
                raise BenchError(f"unexpected VmHWM format: {line}")
            kib = int(parts[1])
            if kib < 0:
                raise BenchError(f"negative VmHWM: {line}")
            return kib * 1024
    raise BenchError("VmHWM not found in /proc/<pid>/status")


def read_proc_metrics(pid: int) -> tuple[int | None, int | None, int | None]:
    vmhwm: int | None = None
    read_bytes: int | None = None
    write_bytes: int | None = None
    try:
        status_text = Path(f"/proc/{pid}/status").read_text(encoding="utf-8", errors="replace")
        vmhwm = parse_proc_status_vmhwm(status_text)
    except (OSError, ValueError, BenchError):
        pass
    try:
        io_text = Path(f"/proc/{pid}/io").read_text(encoding="utf-8", errors="replace")
        read_bytes, write_bytes = parse_proc_io(io_text)
    except (OSError, ValueError, BenchError):
        pass
    return vmhwm, read_bytes, write_bytes


def parse_cgroup_v2_path(proc_cgroup_text: str) -> str | None:
    for line in proc_cgroup_text.splitlines():
        if line.startswith("0::"):
            return line[3:].strip()
    return None


def parse_memory_max(text: str) -> int | None:
    stripped = text.strip()
    if stripped == "max":
        return None
    if stripped.isdigit():
        return int(stripped)
    raise BenchError(f"unexpected memory.max value: '{stripped}'")


def parse_memory_events_oom_kill(text: str) -> int:
    for line in text.splitlines():
        parts = line.split()
        if len(parts) == 2 and parts[0] == "oom_kill" and parts[1].isdigit():
            return int(parts[1])
    return 0


def detect_bitcoind_signatures_skipped(debug_log_path: Path, assumevalid: str) -> bool:
    if not debug_log_path.is_file():
        raise BenchError(f"bitcoind debug log missing at {debug_log_path}")
    skipped = False
    with debug_log_path.open("r", encoding="utf-8", errors="replace") as handle:
        for line in handle:
            if ASSUMEVALID_DISABLED_MARKER in line:
                skipped = True
                break
    if assumevalid == "0" and skipped:
        raise BenchError(
            "bitcoind skipped script verification despite -assumevalid=0"
        )
    return skipped


def directory_size_bytes(path: Path) -> int:
    total = 0
    seen_inodes: set[tuple[int, int]] = set()
    for root, _, files in os.walk(path, followlinks=False):
        for name in files:
            entry = Path(root) / name
            try:
                st = os.lstat(entry)
            except FileNotFoundError:
                continue
            if not os.path.isfile(entry) or os.path.islink(entry):
                continue
            inode_key = (st.st_dev, st.st_ino)
            if inode_key in seen_inodes:
                continue
            seen_inodes.add(inode_key)
            total += st.st_size
    return total


def read_log_tail(paths: Sequence[Path]) -> str:
    chunks: list[str] = []
    for path in paths:
        if not path.is_file():
            continue
        try:
            data = path.read_bytes()
        except OSError:
            continue
        if not data:
            continue
        tail = data[-LOG_TAIL_BYTES_MAX:].decode("utf-8", errors="replace").strip()
        if tail:
            chunks.append(f"--- {path.name} ---\n{tail}")
    return "\n".join(chunks)


def allocate_loopback_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def verify_cgroup_limit_path(cgroup_dir: Path, memory_limit_bytes: int) -> None:
    memory_max_file = cgroup_dir / "memory.max"
    if not memory_max_file.is_file():
        raise BenchError(f"cgroup memory controller unavailable: missing {memory_max_file}")
    effective = parse_memory_max(memory_max_file.read_text(encoding="utf-8"))
    if effective is None or effective > memory_limit_bytes:
        raise BenchError(
            f"cgroup did not enforce memory limit {memory_limit_bytes}: {memory_max_file} is {effective}"
        )


def verify_process_cgroup_limit(pid: int, memory_limit_bytes: int) -> None:
    cgroup_text = Path(f"/proc/{pid}/cgroup").read_text(encoding="utf-8")
    rel_path = parse_cgroup_v2_path(cgroup_text)
    if rel_path is None:
        raise BenchError(f"process {pid} is not in a cgroup v2 hierarchy")
    cgroup_dir = Path("/sys/fs/cgroup") / rel_path.lstrip("/")
    verify_cgroup_limit_path(cgroup_dir, memory_limit_bytes)


def write_existing_cgroup_file(path: Path, content: str) -> None:
    fd = os.open(path, os.O_WRONLY | os.O_TRUNC)
    try:
        os.write(fd, content.encode("utf-8"))
    finally:
        os.close(fd)


class DirectCgroupHandle:
    def __init__(self, parent_dir: Path, name: str, memory_limit_bytes: int) -> None:
        self.path = parent_dir / name
        self.memory_limit_bytes = memory_limit_bytes
        self._created = False

    def create(self) -> None:
        self.path.mkdir(mode=0o755)
        self._created = True
        try:
            memory_max = self.path / "memory.max"
            procs_file = self.path / "cgroup.procs"
            if not memory_max.is_file() or not procs_file.is_file():
                raise BenchError(
                    f"cgroup directory {self.path.parent} does not expose cgroup v2 memory controls"
                )
            write_existing_cgroup_file(memory_max, f"{self.memory_limit_bytes}\n")
            swap_max = self.path / "memory.swap.max"
            if swap_max.is_file():
                try:
                    write_existing_cgroup_file(swap_max, "0\n")
                except OSError:
                    pass
            verify_cgroup_limit_path(self.path, self.memory_limit_bytes)
        except Exception:
            self.cleanup()
            raise

    def attach_current_process(self) -> None:
        write_existing_cgroup_file(self.path / "cgroup.procs", f"{os.getpid()}\n")

    def oom_kill_count(self) -> int:
        events_path = self.path / "memory.events"
        if not events_path.is_file():
            return 0
        try:
            return parse_memory_events_oom_kill(events_path.read_text(encoding="utf-8"))
        except OSError:
            return 0

    def cleanup(self) -> None:
        if not self._created:
            return
        for _ in range(CGROUP_RMDIR_ATTEMPTS):
            try:
                self.path.rmdir()
                self._created = False
                return
            except FileNotFoundError:
                self._created = False
                return
            except OSError as error:
                if error.errno != errno.EBUSY:
                    return
                time.sleep(CGROUP_RMDIR_DELAY_SECONDS)


def probe_direct_cgroup(parent_dir: Path, memory_limit_bytes: int) -> None:
    if not parent_dir.is_dir():
        raise BenchError(f"cgroup directory does not exist: {parent_dir}")
    handle = DirectCgroupHandle(
        parent_dir,
        f"elo-sync-bench-probe-{os.getpid()}-{time.monotonic_ns()}",
        memory_limit_bytes,
    )
    handle.create()
    handle.cleanup()


def probe_systemd_run(memory_limit_bytes: int, use_user: bool) -> tuple[bool, str]:
    systemd_run = shutil.which("systemd-run")
    if systemd_run is None:
        return False, "systemd-run not found on PATH"
    probe_code = (
        "import pathlib, sys; "
        "rel = next((l[3:].strip() for l in pathlib.Path('/proc/self/cgroup').read_text().splitlines() if l.startswith('0::')), None); "
        "assert rel is not None, 'no cgroup v2 entry'; "
        "raw = (pathlib.Path('/sys/fs/cgroup') / rel.lstrip('/') / 'memory.max').read_text().strip(); "
        "assert raw.isdigit() and int(raw) <= int(sys.argv[1]), f'memory.max={raw}'"
    )
    cmd = [systemd_run]
    if use_user:
        cmd.append("--user")
    cmd.extend(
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
    proc = subprocess.run(
        cmd,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        check=False,
        timeout=15,
    )
    if proc.returncode == 0:
        return True, ""
    detail = (proc.stderr or proc.stdout).strip() or f"exit code {proc.returncode}"
    return False, detail


def auto_detect_writable_cgroup_dir() -> Path | None:
    try:
        rel_path = parse_cgroup_v2_path(Path("/proc/self/cgroup").read_text(encoding="utf-8"))
    except OSError:
        return None
    if rel_path is None:
        return None
    candidate = Path("/sys/fs/cgroup") / rel_path.lstrip("/")
    if not candidate.is_dir() or not os.access(candidate, os.W_OK):
        return None
    subtree_control = candidate / "cgroup.subtree_control"
    try:
        controllers = subtree_control.read_text(encoding="utf-8").split()
    except OSError:
        return None
    if "memory" in controllers:
        return candidate
    return None


def resolve_cgroup_backend(
    memory_limit_bytes: int | None,
    cgroup_dir: Path | None,
) -> CgroupBackend:
    if memory_limit_bytes is None:
        if cgroup_dir is not None:
            raise UsageError("--cgroup-dir requires --memory-limit to be set (not 'none')")
        return CgroupBackend(mode="none", cgroup_dir=None, systemd_user=False)

    if cgroup_dir is not None:
        probe_direct_cgroup(cgroup_dir, memory_limit_bytes)
        return CgroupBackend(mode="cgroup-v2", cgroup_dir=cgroup_dir, systemd_user=False)

    use_user = os.geteuid() != 0
    ok, systemd_reason = probe_systemd_run(memory_limit_bytes, use_user)
    if ok:
        return CgroupBackend(mode="systemd-run", cgroup_dir=None, systemd_user=use_user)

    detected_dir = auto_detect_writable_cgroup_dir()
    if detected_dir is not None:
        try:
            probe_direct_cgroup(detected_dir, memory_limit_bytes)
            return CgroupBackend(mode="cgroup-v2", cgroup_dir=detected_dir, systemd_user=False)
        except (OSError, BenchError):
            pass

    raise BenchError(
        "unable to enforce --memory-limit through a cgroup "
        f"(systemd-run failed: {systemd_reason}; no writable cgroup v2 memory subtree found). "
        "Enable systemd cgroup v2 memory delegation, pass a writable --cgroup-dir, "
        "or pass --memory-limit none to run without a cgroup limit."
    )


class RpcClient:
    def __init__(self, host: str, port: int, cookie_path: Path) -> None:
        self.host = host
        self.port = port
        self.cookie_path = cookie_path
        self._auth_header: str | None = None
        self._seq = 0

    def _load_auth(self) -> str:
        raw = self.cookie_path.read_text(encoding="utf-8").strip()
        if ":" not in raw:
            raise OSError("RPC cookie file is incomplete")
        token = base64.b64encode(raw.encode("utf-8")).decode("ascii")
        self._auth_header = f"Basic {token}"
        return self._auth_header

    def call(self, method: str, params: list[Any], timeout: float = 30.0) -> Any:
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
        conn = http.client.HTTPConnection(self.host, self.port, timeout=timeout)
        try:
            conn.request("POST", "/", body=payload, headers=headers)
            response = conn.getresponse()
            body = response.read()
        finally:
            conn.close()

        if response.status == 401:
            self._auth_header = None
            raise OSError("RPC authentication rejected")

        try:
            decoded = json.loads(body.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as error:
            raise BenchError(
                f"RPC {method} returned non-JSON HTTP {response.status}: {body[:256]!r}"
            ) from error

        error_obj = decoded.get("error")
        if error_obj is not None:
            code = int(error_obj.get("code", -1))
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
        config.network,
    ]


def build_bitcoind_command(
    binary: Path,
    datadir: Path,
    cookie_path: Path,
    debug_log_path: Path,
    rpc_port: int,
    config: BenchConfig,
) -> list[str]:
    cmd = [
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
        cmd.append(f"-assumevalid={config.assumevalid}")
    return cmd


def wrap_systemd_run(
    cmd: list[str],
    unit_name: str,
    memory_limit_bytes: int,
    use_user: bool,
) -> list[str]:
    systemd_run = shutil.which("systemd-run")
    if systemd_run is None:
        raise BenchError("systemd-run not found on PATH")
    wrapped = [systemd_run]
    if use_user:
        wrapped.append("--user")
    wrapped.extend(
        [
            "--scope",
            "--quiet",
            "--collect",
            f"--unit={unit_name}",
            f"--property=MemoryMax={memory_limit_bytes}",
            "--property=MemorySwapMax=0",
            "--",
            *cmd,
        ]
    )
    return wrapped


def resolve_binary(
    node: str,
    cli_path: Path | None,
    env_vars: tuple[str, ...],
) -> Path:
    candidates: list[str] = []
    if cli_path is not None:
        candidates.append(str(cli_path))
    else:
        for var in env_vars:
            value = os.environ.get(var)
            if value:
                candidates.append(value)
                break
        if not candidates:
            found = shutil.which(node)
            if found:
                candidates.append(found)
    if not candidates:
        raise BenchError(f"unable to locate '{node}' binary; pass --{node} <path>")
    resolved = Path(candidates[0])
    if not resolved.is_file() or not os.access(resolved, os.X_OK):
        raise BenchError(f"'{node}' binary is not executable: {resolved}")
    return resolved


def detect_version(node: str, binary: Path, temp_home: Path) -> str:
    env = dict(os.environ)
    env["HOME"] = str(temp_home)
    flag = "--version" if node == "elo" else "-version"
    proc = subprocess.run(
        [str(binary), flag],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        env=env,
        check=False,
        timeout=15,
    )
    if proc.returncode != 0:
        detail = (proc.stderr or proc.stdout).strip()
        raise BenchError(f"{binary} {flag} failed with exit code {proc.returncode}: {detail}")
    if node == "elo":
        return parse_elo_version(proc.stdout)
    return parse_bitcoind_version(proc.stdout)


def format_exit_reason(
    node: str,
    returncode: int,
    direct_cgroup: DirectCgroupHandle | None,
    memory_limit_bytes: int | None,
    log_paths: Sequence[Path],
) -> str:
    oom_note = ""
    if direct_cgroup is not None and direct_cgroup.oom_kill_count() > 0:
        oom_note = " (killed by cgroup OOM)"
    elif memory_limit_bytes is not None and returncode in (-signal.SIGKILL, 137):
        oom_note = " (SIGKILL; possibly cgroup OOM)"
    tail = read_log_tail(log_paths)
    suffix = f"\n{tail}" if tail else ""
    return f"{node} exited with status {returncode}{oom_note}{suffix}"


def try_reap_child(proc: subprocess.Popen[bytes]) -> tuple[int, Any] | None:
    if proc.returncode is not None:
        return proc.returncode, None
    try:
        waited_pid, status, rusage = os.wait4(proc.pid, os.WNOHANG)
    except ChildProcessError:
        return None
    if waited_pid == 0:
        return None
    returncode = os.waitstatus_to_exitcode(status)
    proc.returncode = returncode
    return returncode, rusage


def force_stop_child(proc: subprocess.Popen[bytes]) -> None:
    if proc.returncode is not None:
        return
    try:
        proc.terminate()
    except OSError:
        pass
    deadline = time.monotonic() + 5.0
    while time.monotonic() < deadline:
        if try_reap_child(proc) is not None:
            return
        time.sleep(0.05)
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
    if int(peer.get("version", 0)) <= 0:
        return None
    inflight = peer.get("inflight")
    if isinstance(inflight, list) and len(inflight) > 0:
        return None
    if "startingheight" in peer:
        height = int(peer["startingheight"])
        return height if height >= 0 else None
    synced_headers = peer.get("synced_headers")
    synced_blocks = peer.get("synced_blocks")
    if synced_headers is not None and synced_blocks is not None:
        headers_height = int(synced_headers)
        blocks_height = int(synced_blocks)
        if headers_height >= 0 and blocks_height >= 0 and headers_height == blocks_height:
            return headers_height
    return None


def peer_chain_too_short(
    peers: Any,
    chain_info: Any,
    current_height: int,
    target_height: int,
) -> int | None:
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
    blocks = int(chain_info.get("blocks", current_height))
    headers = int(chain_info.get("headers", current_height))
    max_peer_height = max(peer_heights)
    if blocks == headers and blocks < target_height and blocks >= max_peer_height:
        return max_peer_height
    return None


def run_single(
    run_index: int,
    run_seq: int,
    node: str,
    binary: Path,
    version: str,
    config: BenchConfig,
    cgroup: CgroupBackend,
) -> RunResult:
    parent_dir = str(config.work_dir) if config.work_dir is not None else None
    run_root = Path(tempfile.mkdtemp(prefix=f"elo-sync-bench-{node}-r{run_index}-", dir=parent_dir))
    datadir = run_root / "datadir"
    datadir.mkdir(mode=0o700)
    home_dir = run_root / "home"
    home_dir.mkdir(mode=0o700)
    cookie_path = run_root / "rpc.cookie"
    stdout_log = run_root / "stdout.log"
    stderr_log = run_root / "stderr.log"
    debug_log = run_root / "debug.log"
    log_paths: list[Path] = [stderr_log, stdout_log]
    if node == "bitcoind":
        log_paths.append(debug_log)

    rpc_port = allocate_loopback_port()
    if node == "elo":
        cmd = build_elo_command(binary, datadir, cookie_path, rpc_port, config)
    else:
        cmd = build_bitcoind_command(binary, datadir, cookie_path, debug_log, rpc_port, config)

    direct_cgroup: DirectCgroupHandle | None = None
    preexec_fn = None
    if cgroup.mode == "cgroup-v2":
        assert cgroup.cgroup_dir is not None
        assert config.memory_limit_bytes is not None
        direct_cgroup = DirectCgroupHandle(
            cgroup.cgroup_dir,
            f"elo-sync-bench-{os.getpid()}-{run_seq}",
            config.memory_limit_bytes,
        )
        direct_cgroup.create()
        preexec_fn = direct_cgroup.attach_current_process
    elif cgroup.mode == "systemd-run":
        assert config.memory_limit_bytes is not None
        cmd = wrap_systemd_run(
            cmd,
            f"elo-sync-bench-{os.getpid()}-{run_seq}",
            config.memory_limit_bytes,
            cgroup.systemd_user,
        )

    env = dict(os.environ)
    env["HOME"] = str(home_dir)

    proc: subprocess.Popen[bytes] | None = None
    peak_vmhwm_bytes = 0
    last_read_bytes = 0
    last_write_bytes = 0
    io_sampled = False

    def sample_metrics(pid: int) -> None:
        nonlocal peak_vmhwm_bytes, last_read_bytes, last_write_bytes, io_sampled
        vmhwm, read_b, write_b = read_proc_metrics(pid)
        if vmhwm is not None and vmhwm > peak_vmhwm_bytes:
            peak_vmhwm_bytes = vmhwm
        if read_b is not None and write_b is not None:
            last_read_bytes = read_b
            last_write_bytes = write_b
            io_sampled = True

    try:
        with stdout_log.open("wb") as out_handle, stderr_log.open("wb") as err_handle:
            start_time = time.monotonic()
            proc = subprocess.Popen(
                cmd,
                stdout=out_handle,
                stderr=err_handle,
                stdin=subprocess.DEVNULL,
                env=env,
                preexec_fn=preexec_fn,
            )

        rpc = RpcClient("127.0.0.1", rpc_port, cookie_path)
        deadline = (
            start_time + config.timeout_seconds if config.timeout_seconds > 0.0 else None
        )

        while True:
            reaped = try_reap_child(proc)
            if reaped is not None:
                returncode, _ = reaped
                raise BenchError(
                    f"{node} exited before RPC became ready: "
                    + format_exit_reason(
                        node, returncode, direct_cgroup, config.memory_limit_bytes, log_paths
                    )
                )
            sample_metrics(proc.pid)
            if deadline is not None and time.monotonic() >= deadline:
                raise BenchError(
                    f"{node} timed out after {config.timeout_seconds}s waiting for RPC readiness"
                )
            try:
                rpc.call("getblockcount", [], timeout=5.0)
                break
            except RpcError as error:
                if error.code != RPC_IN_WARMUP:
                    raise BenchError(f"{node} RPC failed during startup: {error}") from error
            except (OSError, http.client.HTTPException):
                pass
            time.sleep(RPC_READY_POLL_SECONDS)

        if cgroup.mode == "systemd-run":
            assert config.memory_limit_bytes is not None
            verify_process_cgroup_limit(proc.pid, config.memory_limit_bytes)

        max_seen_height = -1
        last_progress_time = time.monotonic()

        while True:
            reaped = try_reap_child(proc)
            if reaped is not None:
                returncode, _ = reaped
                raise BenchError(
                    f"{node} exited before reaching height {config.height}: "
                    + format_exit_reason(
                        node, returncode, direct_cgroup, config.memory_limit_bytes, log_paths
                    )
                )

            now = time.monotonic()
            if deadline is not None and now >= deadline:
                raise BenchError(
                    f"{node} timed out after {config.timeout_seconds}s at height {max(max_seen_height, 0)} (target {config.height})"
                )

            slice_ms = WAIT_SLICE_MS
            if deadline is not None:
                remaining_ms = int((deadline - now) * 1000)
                if remaining_ms <= 0:
                    raise BenchError(
                        f"{node} timed out after {config.timeout_seconds}s at height {max(max_seen_height, 0)} (target {config.height})"
                    )
                slice_ms = min(slice_ms, max(100, remaining_ms))

            try:
                wait_reply = rpc.call(
                    "waitforblockheight",
                    [config.height, slice_ms],
                    timeout=(slice_ms / 1000.0) + 15.0,
                )
            except (OSError, http.client.HTTPException, RpcError) as error:
                reaped = try_reap_child(proc)
                if reaped is not None:
                    returncode, _ = reaped
                    raise BenchError(
                        f"{node} exited before reaching height {config.height}: "
                        + format_exit_reason(
                            node, returncode, direct_cgroup, config.memory_limit_bytes, log_paths
                        )
                    ) from error
                raise BenchError(f"{node} waitforblockheight RPC failed: {error}") from error

            sample_metrics(proc.pid)

            current_height = int(wait_reply["height"])
            if current_height >= config.height:
                elapsed_seconds = time.monotonic() - start_time
                break

            now = time.monotonic()
            if current_height > max_seen_height:
                max_seen_height = current_height
                last_progress_time = now

            if (
                config.stall_timeout_seconds > 0.0
                and now - last_progress_time >= config.stall_timeout_seconds
            ):
                raise BenchError(
                    f"{node} stalled at height {current_height} for {config.stall_timeout_seconds}s (target {config.height})"
                )

            if now - last_progress_time >= PEER_SHORT_CHAIN_GRACE_SECONDS:
                try:
                    peers = rpc.call("getpeerinfo", [], timeout=5.0)
                    chain_info = rpc.call("getblockchaininfo", [], timeout=5.0)
                except (OSError, http.client.HTTPException, RpcError):
                    peers = []
                    chain_info = {}
                peer_tip = peer_chain_too_short(peers, chain_info, current_height, config.height)
                if peer_tip is not None:
                    blocks = int(chain_info.get("blocks", current_height))
                    raise BenchError(
                        f"{node} cannot reach height {config.height}: "
                        f"peer tip is {peer_tip} and node stopped at height {blocks}"
                    )

        raw_hash = rpc.call("getblockhash", [config.height], timeout=15.0)
        if not isinstance(raw_hash, str) or not HEX64_RE.match(raw_hash):
            raise BenchError(
                f"{node} getblockhash({config.height}) returned invalid hash: {raw_hash!r}"
            )
        block_hash = raw_hash.lower()

        sample_metrics(proc.pid)

        try:
            rpc.call("stop", [], timeout=15.0)
        except (OSError, http.client.HTTPException):
            pass

        shutdown_deadline = time.monotonic() + SHUTDOWN_TIMEOUT_SECONDS
        rusage = None
        returncode: int | None = None
        while time.monotonic() < shutdown_deadline:
            sample_metrics(proc.pid)
            reaped = try_reap_child(proc)
            if reaped is not None:
                returncode, rusage = reaped
                break
            time.sleep(SHUTDOWN_POLL_SECONDS)

        if returncode is None:
            raise BenchError(
                f"{node} did not shut down cleanly within {SHUTDOWN_TIMEOUT_SECONDS}s"
            )
        if returncode != 0:
            raise BenchError(
                f"{node} failed during shutdown: "
                + format_exit_reason(
                    node, returncode, direct_cgroup, config.memory_limit_bytes, log_paths
                )
            )

        rusage_rss_bytes = int(rusage.ru_maxrss) * 1024 if rusage is not None else 0
        peak_rss_bytes = max(peak_vmhwm_bytes, rusage_rss_bytes)
        if peak_rss_bytes <= 0:
            raise BenchError(f"{node} peak resident memory could not be measured")
        if not io_sampled:
            raise BenchError(f"{node} /proc/<pid>/io could not be read")

        datadir_bytes = directory_size_bytes(datadir)
        if datadir_bytes <= 0:
            raise BenchError(f"{node} datadir size is zero at {datadir}")

        if node == "bitcoind":
            signatures_skipped = detect_bitcoind_signatures_skipped(debug_log, config.assumevalid)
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
            read_bytes=last_read_bytes,
            write_bytes=last_write_bytes,
            datadir_bytes=datadir_bytes,
            signatures_skipped=signatures_skipped,
            peer=config.peer,
            prune_mib=config.prune_mib,
            memory_limit_bytes=config.memory_limit_bytes,
            cgroup=cgroup.mode,
            script_threads=config.script_threads,
            assumevalid=assumevalid_out,
        )
    finally:
        if proc is not None:
            force_stop_child(proc)
        if direct_cgroup is not None:
            direct_cgroup.cleanup()
        if not config.keep_datadir:
            shutil.rmtree(run_root, ignore_errors=True)


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="sync-bench",
        description="Sync a fresh elo and/or bitcoind node from one local peer and emit JSON lines.",
    )
    parser.add_argument(
        "--network",
        required=True,
        choices=tuple(NETWORK_PORTS.keys()),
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
        choices=("both", "elo", "bitcoind"),
        help="Node(s) to benchmark. Default: both.",
    )
    parser.add_argument(
        "--runs",
        default="1",
        help="Number of runs per selected node. Default: 1.",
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
        help="Keep per-run temporary datadirs after measuring their size.",
    )
    parser.add_argument(
        "--elo",
        default=None,
        help="Path to elo binary (overrides flake default and ELO env var).",
    )
    parser.add_argument(
        "--bitcoind",
        default=None,
        help="Path to bitcoind binary (overrides flake default and BITCOIND env var).",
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

    network = args.network
    height = parse_height(args.height)
    peer = normalize_peer(args.peer, network)
    prune_mib = parse_prune(args.prune)
    memory_limit_bytes = parse_memory_limit(args.memory_limit)
    node = args.node
    runs = parse_runs(args.runs)
    script_threads = (
        parse_script_threads(args.script_threads, node)
        if args.script_threads is not None
        else default_script_threads()
    )
    assumevalid = parse_assumevalid(args.assumevalid)
    expected_hash = (
        parse_expected_hash(args.expected_hash) if args.expected_hash is not None else None
    )
    timeout_seconds = parse_non_negative_float("--timeout", args.timeout)
    stall_timeout_seconds = parse_non_negative_float("--stall-timeout", args.stall_timeout)
    work_dir = Path(args.work_dir) if args.work_dir is not None else None
    if work_dir is not None and not work_dir.is_dir():
        raise UsageError(f"--work-dir does not exist or is not a directory: {work_dir}")
    elo_binary = Path(args.elo) if args.elo is not None else None
    bitcoind_binary = Path(args.bitcoind) if args.bitcoind is not None else None
    cgroup_dir = Path(args.cgroup_dir) if args.cgroup_dir is not None else None

    return BenchConfig(
        network=network,
        height=height,
        peer=peer,
        prune_mib=prune_mib,
        memory_limit_bytes=memory_limit_bytes,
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
        cgroup_dir=cgroup_dir,
    )


def execute_benchmark(config: BenchConfig, output_stream: Any = None) -> list[RunResult]:
    stream = sys.stdout if output_stream is None else output_stream
    nodes: tuple[str, ...] = ("elo", "bitcoind") if config.node == "both" else (config.node,)

    binaries: dict[str, Path] = {}
    if "elo" in nodes:
        binaries["elo"] = resolve_binary(
            "elo", config.elo_binary, ("ELO_SYNC_BENCH_ELO", "ELO")
        )
    if "bitcoind" in nodes:
        binaries["bitcoind"] = resolve_binary(
            "bitcoind", config.bitcoind_binary, ("ELO_SYNC_BENCH_BITCOIND", "BITCOIND")
        )

    cgroup = resolve_cgroup_backend(config.memory_limit_bytes, config.cgroup_dir)

    versions: dict[str, str] = {}
    with tempfile.TemporaryDirectory(prefix="elo-sync-bench-version-") as temp_home:
        temp_home_path = Path(temp_home)
        for node_name in nodes:
            versions[node_name] = detect_version(node_name, binaries[node_name], temp_home_path)

    reference_hash = config.expected_hash
    reference_source = "--expected-hash" if reference_hash is not None else ""
    results: list[RunResult] = []
    run_seq = 0

    for run_index in range(1, config.runs + 1):
        for node_name in nodes:
            run_seq += 1
            result = run_single(
                run_index=run_index,
                run_seq=run_seq,
                node=node_name,
                binary=binaries[node_name],
                version=versions[node_name],
                config=config,
                cgroup=cgroup,
            )
            if reference_hash is None:
                reference_hash = result.block_hash
                reference_source = f"{result.node} run {result.run}"
            elif result.block_hash != reference_hash:
                raise BenchError(
                    f"block hash mismatch at height {config.height}: "
                    f"{result.node} run {result.run} ended on {result.block_hash}, "
                    f"expected {reference_hash} (from {reference_source})"
                )
            results.append(result)
            stream.write(json.dumps(result.to_dict(), sort_keys=False) + "\n")
            stream.flush()

    return results


def main(argv: Sequence[str] | None = None) -> int:
    def handle_signal(signum: int, _frame: Any) -> None:
        raise KeyboardInterrupt(f"received signal {signum}")

    signal.signal(signal.SIGTERM, handle_signal)
    signal.signal(signal.SIGINT, handle_signal)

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
    except KeyboardInterrupt as error:
        print(f"sync-bench: interrupted ({error})", file=sys.stderr)
        return 130


if __name__ == "__main__":
    raise SystemExit(main())
