from __future__ import annotations

import contextlib
import io
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest import mock

import sync_bench


SAMPLE_HASH_A = "a" * 64
SAMPLE_HASH_B = "b" * 64


class ParsingTests(unittest.TestCase):
    def test_parse_memory_limit(self) -> None:
        self.assertIsNone(sync_bench.parse_memory_limit("none"))
        self.assertIsNone(sync_bench.parse_memory_limit("NONE"))
        self.assertEqual(sync_bench.parse_memory_limit("1048576"), 1048576)
        self.assertEqual(sync_bench.parse_memory_limit("512M"), 512 * 1024**2)
        self.assertEqual(sync_bench.parse_memory_limit("512MiB"), 512 * 1024**2)
        self.assertEqual(sync_bench.parse_memory_limit("512MB"), 512 * 1000**2)
        self.assertEqual(sync_bench.parse_memory_limit("2G"), 2 * 1024**3)
        self.assertEqual(sync_bench.parse_memory_limit("2GiB"), 2 * 1024**3)
        self.assertEqual(sync_bench.parse_memory_limit("2GB"), 2 * 1000**3)
        self.assertEqual(sync_bench.parse_memory_limit("2048K"), 2048 * 1024)
        for bad in (
            "",
            "0",
            "1024",
            "-1G",
            "2X",
            "abc",
            "²M",
            "9999999999999999999999T",
        ):
            with self.assertRaises(sync_bench.UsageError):
                sync_bench.parse_memory_limit(bad)

    def test_parse_prune(self) -> None:
        self.assertEqual(sync_bench.parse_prune("0"), 0)
        self.assertEqual(sync_bench.parse_prune("550"), 550)
        self.assertEqual(sync_bench.parse_prune("2048"), 2048)
        for bad in ("1", "549", "-1", "abc", "²", str(sync_bench.PRUNE_MAX_MIB + 1)):
            with self.assertRaises(sync_bench.UsageError):
                sync_bench.parse_prune(bad)

    def test_parse_height_and_runs(self) -> None:
        self.assertEqual(sync_bench.parse_height("1"), 1)
        self.assertEqual(sync_bench.parse_height("850000"), 850000)
        for bad in ("0", "-1", "2147483648", "abc", "²"):
            with self.assertRaises(sync_bench.UsageError):
                sync_bench.parse_height(bad)
        self.assertEqual(sync_bench.parse_runs("1"), 1)
        self.assertEqual(sync_bench.parse_runs("5"), 5)
        for bad in ("0", "-2", "x", "²", str(sync_bench.RUNS_MAX + 1)):
            with self.assertRaises(sync_bench.UsageError):
                sync_bench.parse_runs(bad)

    def test_parse_script_threads(self) -> None:
        self.assertEqual(sync_bench.parse_script_threads("1", "both"), 1)
        self.assertEqual(sync_bench.parse_script_threads("15", "both"), 15)
        self.assertEqual(sync_bench.parse_script_threads("64", "elo"), 64)
        with self.assertRaises(sync_bench.UsageError):
            sync_bench.parse_script_threads("16", "both")
        with self.assertRaises(sync_bench.UsageError):
            sync_bench.parse_script_threads("16", "bitcoind")
        with self.assertRaises(sync_bench.UsageError):
            sync_bench.parse_script_threads("65", "elo")
        with self.assertRaises(sync_bench.UsageError):
            sync_bench.parse_script_threads("0", "elo")
        with self.assertRaises(sync_bench.UsageError):
            sync_bench.parse_script_threads("²", "elo")

    def test_normalize_peer(self) -> None:
        self.assertEqual(
            sync_bench.normalize_peer("127.0.0.1", "mainnet"), "127.0.0.1:8333"
        )
        self.assertEqual(
            sync_bench.normalize_peer("127.0.0.1", "regtest"), "127.0.0.1:18444"
        )
        self.assertEqual(
            sync_bench.normalize_peer("127.0.0.1:9999", "signet"), "127.0.0.1:9999"
        )
        self.assertEqual(
            sync_bench.normalize_peer("::1", "testnet4"), "[::1]:48333"
        )
        self.assertEqual(
            sync_bench.normalize_peer("[::1]:18444", "regtest"), "[::1]:18444"
        )
        for bad in (
            "",
            "127.0.0.1:0",
            "127.0.0.1:65536",
            "127.0.0.1:abc",
            "127.0.0.1:²",
            "[::1",
            "[fe80::1%eth0]:8333",
            "a b",
            "127.0.0.1\u00a0",
        ):
            with self.assertRaises(sync_bench.UsageError):
                sync_bench.normalize_peer(bad, "regtest")

    def test_parse_assumevalid_and_expected_hash(self) -> None:
        self.assertEqual(sync_bench.parse_assumevalid("0"), "0")
        self.assertEqual(sync_bench.parse_assumevalid("default"), "default")
        self.assertEqual(
            sync_bench.parse_assumevalid(SAMPLE_HASH_A.upper()), SAMPLE_HASH_A
        )
        with self.assertRaises(sync_bench.UsageError):
            sync_bench.parse_assumevalid("1")
        self.assertEqual(
            sync_bench.parse_expected_hash(SAMPLE_HASH_B.upper()), SAMPLE_HASH_B
        )
        with self.assertRaises(sync_bench.UsageError):
            sync_bench.parse_expected_hash("deadbeef")

    def test_parse_optional_timeout_seconds(self) -> None:
        self.assertIsNone(sync_bench.parse_optional_timeout_seconds("--timeout", "0"))
        self.assertEqual(
            sync_bench.parse_optional_timeout_seconds("--timeout", "12.5"), 12.5
        )
        for bad in ("-1", "nan", "inf", "1e300", "abc"):
            with self.assertRaises(sync_bench.UsageError):
                sync_bench.parse_optional_timeout_seconds("--timeout", bad)

    def test_parse_config_rejects_illegal_flag_combinations_and_resolves_paths(
        self,
    ) -> None:
        with self.assertRaises(sync_bench.UsageError):
            sync_bench.parse_config(
                [
                    "--network",
                    "regtest",
                    "--height",
                    "10",
                    "--peer",
                    "127.0.0.1",
                    "--memory-limit",
                    "none",
                    "--cgroup-dir",
                    "/tmp",
                ]
            )

        with self.assertRaises(sync_bench.UsageError):
            sync_bench.parse_config(
                [
                    "--network",
                    "regtest",
                    "--height",
                    "10",
                    "--peer",
                    "127.0.0.1",
                    "--node",
                    "elo",
                    "--assumevalid",
                    "default",
                ]
            )

        with tempfile.TemporaryDirectory() as tmp:
            cwd = os.getcwd()
            try:
                os.chdir(tmp)
                rel_work = Path("rel-work")
                rel_work.mkdir()
                config = sync_bench.parse_config(
                    [
                        "--network",
                        "regtest",
                        "--height",
                        "10",
                        "--peer",
                        "127.0.0.1",
                        "--work-dir",
                        "rel-work",
                        "--elo",
                        "rel-elo",
                        "--bitcoind",
                        "rel-bitcoind",
                    ]
                )
            finally:
                os.chdir(cwd)
            assert config.work_dir is not None
            assert config.elo_binary is not None
            assert config.bitcoind_binary is not None
            self.assertTrue(config.work_dir.is_absolute())
            self.assertTrue(config.elo_binary.is_absolute())
            self.assertTrue(config.bitcoind_binary.is_absolute())
            self.assertIsNone(config.timeout_seconds)
            self.assertEqual(config.stall_timeout_seconds, 300.0)

    def test_parse_versions(self) -> None:
        self.assertEqual(sync_bench.parse_elo_version("elo 0.1.0\n"), "0.1.0")
        self.assertEqual(
            sync_bench.parse_bitcoind_version(
                "Bitcoin Core daemon version v31.1.0 bitcoind\nCopyright (C)\n"
            ),
            "v31.1.0",
        )


class ProcAndLogTests(unittest.TestCase):
    def test_parse_proc_io(self) -> None:
        sample = (
            "rchar: 999999\n"
            "wchar: 888888\n"
            "syscr: 12\n"
            "syscw: 34\n"
            "read_bytes: 4096\n"
            "write_bytes: 16384\n"
            "cancelled_write_bytes: 0\n"
        )
        self.assertEqual(sync_bench.parse_proc_io(sample), (4096, 16384))
        with self.assertRaises(sync_bench.BenchError):
            sync_bench.parse_proc_io("rchar: 10\n")
        with self.assertRaises(sync_bench.BenchError):
            sync_bench.parse_proc_io("read_bytes: ²\nwrite_bytes: 0\n")

    def test_parse_proc_status_vmhwm(self) -> None:
        sample = "Name:\telo\nVmPeak:\t  123456 kB\nVmHWM:\t   40960 kB\n"
        self.assertEqual(sync_bench.parse_proc_status_vmhwm(sample), 40960 * 1024)
        with self.assertRaises(sync_bench.BenchError):
            sync_bench.parse_proc_status_vmhwm("Name:\telo\n")
        with self.assertRaises(sync_bench.BenchError):
            sync_bench.parse_proc_status_vmhwm("VmHWM:\t   ² kB\n")

    def test_detect_bitcoind_signatures_skipped(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            log_path = Path(tmp) / "debug.log"
            log_path.write_text(
                "2026-01-01T00:00:00Z Enabling script verification at block #1 (abc): assumevalid=0 (always verify).\n",
                encoding="utf-8",
            )
            self.assertFalse(
                sync_bench.detect_bitcoind_signatures_skipped(log_path, "0")
            )

            log_path.write_text(
                "2026-01-01T00:00:00Z Disabling script verification at block #1 (abc).\n",
                encoding="utf-8",
            )
            self.assertTrue(
                sync_bench.detect_bitcoind_signatures_skipped(log_path, "default")
            )
            self.assertTrue(
                sync_bench.detect_bitcoind_signatures_skipped(log_path, SAMPLE_HASH_A)
            )
            with self.assertRaises(sync_bench.BenchError):
                sync_bench.detect_bitcoind_signatures_skipped(log_path, "0")

    def test_read_log_tail_is_bounded(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            log_path = Path(tmp) / "large.log"
            prefix = b"A" * (sync_bench.LOG_TAIL_BYTES_MAX * 3)
            suffix = b"TAIL-MARKER-END\n"
            log_path.write_bytes(prefix + suffix)
            tail = sync_bench.read_log_tail([log_path])
            self.assertIn("TAIL-MARKER-END", tail)
            self.assertLessEqual(
                len(tail.encode("utf-8")), sync_bench.LOG_TAIL_BYTES_MAX + 64
            )

    def test_format_with_log_tail_handles_present_empty_and_missing_logs(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            stderr_log = Path(tmp) / "stderr.log"
            empty_log = Path(tmp) / "empty.log"
            missing_log = Path(tmp) / "missing.log"
            empty_log.write_bytes(b"   \n")

            self.assertEqual(
                sync_bench.format_with_log_tail("bare failure", [empty_log, missing_log]),
                "bare failure",
            )

            stderr_log.write_text("peer handshake failed\n", encoding="utf-8")
            formatted = sync_bench.format_with_log_tail(
                "live failure", [stderr_log, missing_log]
            )
            self.assertEqual(
                formatted,
                "live failure\n--- stderr.log ---\npeer handshake failed",
            )

            exit_msg = sync_bench.format_exit_reason(
                sync_bench.NodeKind.ELO, 1, None, None, [stderr_log]
            )
            self.assertEqual(
                exit_msg,
                "elo exited with status 1\n--- stderr.log ---\npeer handshake failed",
            )

    def test_directory_size_deduplicates_hardlinks_and_skips_symlinks(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            a = root / "a.bin"
            b = root / "b.bin"
            a.write_bytes(b"x" * 1000)
            os.link(a, b)
            os.symlink(a, root / "link.bin")
            sub = root / "sub"
            sub.mkdir()
            (sub / "c.bin").write_bytes(b"y" * 250)
            self.assertEqual(sync_bench.directory_size_bytes(root), 1250)

    def test_peer_chain_too_short(self) -> None:
        elo_peers = [{"version": 70016, "startingheight": 27, "inflight": []}]
        btc_peers = [
            {
                "version": 70016,
                "startingheight": 27,
                "synced_headers": 27,
                "synced_blocks": 27,
                "inflight": [],
            }
        ]
        chain = {"blocks": 27, "headers": 27}
        self.assertEqual(sync_bench.peer_chain_too_short(elo_peers, chain, 27, 40), 27)
        self.assertEqual(sync_bench.peer_chain_too_short(btc_peers, chain, 27, 40), 27)
        self.assertIsNone(
            sync_bench.peer_chain_too_short(
                btc_peers, {"blocks": 27, "headers": 50}, 27, 40
            )
        )
        self.assertIsNone(
            sync_bench.peer_chain_too_short(
                [
                    {
                        "version": 70016,
                        "startingheight": 27,
                        "synced_headers": 50,
                        "synced_blocks": 27,
                        "inflight": [],
                    }
                ],
                chain,
                27,
                40,
            )
        )
        self.assertIsNone(
            sync_bench.peer_chain_too_short(
                [
                    {
                        "version": 70016,
                        "startingheight": 20,
                        "synced_headers": 50,
                        "synced_blocks": 50,
                        "inflight": [],
                    }
                ],
                {"blocks": 27, "headers": 27},
                27,
                40,
            )
        )
        self.assertIsNone(
            sync_bench.peer_chain_too_short(
                [
                    {
                        "version": 70016,
                        "startingheight": 27,
                        "synced_headers": -1,
                        "synced_blocks": -1,
                        "inflight": [],
                    }
                ],
                {"blocks": 0, "headers": 0},
                0,
                40,
            )
        )
        self.assertIsNone(
            sync_bench.peer_chain_too_short(
                [
                    {
                        "version": 70016,
                        "synced_headers": -1,
                        "synced_blocks": -1,
                        "inflight": [],
                    }
                ],
                {"blocks": 0, "headers": 0},
                0,
                40,
            )
        )
        self.assertIsNone(
            sync_bench.peer_chain_too_short(
                [
                    {
                        "version": 70016,
                        "synced_headers": 27,
                        "synced_blocks": 27,
                        "inflight": [28],
                    }
                ],
                chain,
                27,
                40,
            )
        )
        self.assertIsNone(
            sync_bench.peer_chain_too_short(
                [{"version": True, "startingheight": 27, "inflight": []}],
                chain,
                27,
                40,
            )
        )


class CgroupTests(unittest.TestCase):
    def test_parse_cgroup_v2_and_memory_max(self) -> None:
        self.assertEqual(
            sync_bench.parse_cgroup_v2_path("0::/user.slice/user-1000.slice/elo.scope\n"),
            "/user.slice/user-1000.slice/elo.scope",
        )
        self.assertIsNone(sync_bench.parse_cgroup_v2_path("1:name=systemd:/foo\n"))
        self.assertIsNone(sync_bench.parse_memory_max("max\n"))
        self.assertEqual(sync_bench.parse_memory_max("2147483648\n"), 2147483648)
        self.assertEqual(
            sync_bench.parse_memory_events_oom_kill("low 0\nhigh 1\noom 2\noom_kill 3\n"),
            3,
        )
        with self.assertRaises(sync_bench.BenchError):
            sync_bench.parse_memory_max("²\n")

    def test_verify_cgroup_limit_rejects_zero_limit(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cgroup_dir = Path(tmp)
            (cgroup_dir / "memory.max").write_text("0\n", encoding="utf-8")
            with self.assertRaises(sync_bench.BenchError):
                sync_bench.verify_cgroup_limit_path(cgroup_dir, 4 * 1024**2)

    def test_direct_cgroup_rejects_plain_directory(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            parent = Path(tmp)
            with self.assertRaises(sync_bench.BenchError):
                sync_bench.probe_direct_cgroup(parent, 2 * 1024**2)
            self.assertEqual(list(parent.iterdir()), [])

    def test_direct_cgroup_handle_with_simulated_cgroupfs(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            parent = Path(tmp)
            real_mkdir = Path.mkdir

            def fake_cgroup_mkdir(
                path_self: Path,
                mode: int = 0o777,
                parents: bool = False,
                exist_ok: bool = False,
            ) -> None:
                real_mkdir(path_self, mode=mode, parents=parents, exist_ok=exist_ok)
                (path_self / "memory.max").write_text("max\n", encoding="utf-8")
                (path_self / "memory.swap.max").write_text("max\n", encoding="utf-8")
                (path_self / "cgroup.procs").write_text("", encoding="utf-8")

            with mock.patch.object(Path, "mkdir", fake_cgroup_mkdir):
                handle = sync_bench.DirectCgroupHandle.open_created(
                    parent, "child-run", 4 * 1024**2
                )
                self.assertEqual(
                    (handle.path / "memory.max").read_text(encoding="utf-8").strip(),
                    str(4 * 1024**2),
                )
                self.assertEqual(
                    (handle.path / "memory.swap.max").read_text(encoding="utf-8").strip(),
                    "0",
                )
                handle.attach_current_process()
                self.assertEqual(
                    (handle.path / "cgroup.procs").read_text(encoding="utf-8").strip(),
                    str(os.getpid()),
                )
                handle.verify_contains_pid(os.getpid())
                for child_file in handle.path.iterdir():
                    child_file.unlink()
                handle.cleanup()
                self.assertFalse(handle.path.exists())

    def test_direct_cgroup_fails_if_swap_disable_fails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            parent = Path(tmp)
            real_mkdir = Path.mkdir

            def fake_cgroup_mkdir(
                path_self: Path,
                mode: int = 0o777,
                parents: bool = False,
                exist_ok: bool = False,
            ) -> None:
                real_mkdir(path_self, mode=mode, parents=parents, exist_ok=exist_ok)
                (path_self / "memory.max").write_text("max\n", encoding="utf-8")
                (path_self / "memory.swap.max").write_text("max\n", encoding="utf-8")
                (path_self / "cgroup.procs").write_text("", encoding="utf-8")

            real_write = sync_bench.write_existing_cgroup_file

            def fail_swap_write(path: Path, content: str) -> None:
                if path.name == "memory.swap.max":
                    raise PermissionError("denied")
                real_write(path, content)

            with (
                mock.patch.object(Path, "mkdir", fake_cgroup_mkdir),
                mock.patch.object(
                    sync_bench, "write_existing_cgroup_file", side_effect=fail_swap_write
                ),
            ):
                with self.assertRaises(sync_bench.BenchError) as ctx:
                    sync_bench.DirectCgroupHandle.open_created(
                        parent, "child-swap-fail", 4 * 1024**2
                    )
            self.assertIn("failed to disable swap", str(ctx.exception))

    def test_resolve_cgroup_backend_fails_loudly_when_unavailable(self) -> None:
        with (
            mock.patch.object(
                sync_bench, "probe_systemd_run", return_value=(False, "no bus")
            ),
            mock.patch.object(
                sync_bench, "auto_detect_writable_cgroup_dir", return_value=None
            ),
        ):
            with self.assertRaises(sync_bench.BenchError):
                sync_bench.resolve_cgroup_backend(
                    sync_bench.MemoryLimit(limit_bytes=512 * 1024**2)
                )

        self.assertIsInstance(
            sync_bench.resolve_cgroup_backend(None), sync_bench.NoCgroup
        )

    def test_compute_rpc_ready_deadline_is_always_bounded(self) -> None:
        self.assertEqual(
            sync_bench.compute_rpc_ready_deadline(100.0, None, None),
            100.0 + sync_bench.RPC_READY_TIMEOUT_SECONDS,
        )
        self.assertEqual(
            sync_bench.compute_rpc_ready_deadline(100.0, None, 45.0),
            145.0,
        )
        self.assertEqual(
            sync_bench.compute_rpc_ready_deadline(100.0, 120.0, 45.0),
            120.0,
        )


class CommandAndExecutionTests(unittest.TestCase):
    def test_rpc_client_rejects_malformed_and_oversized_responses(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cookie = Path(tmp) / "rpc.cookie"
            cookie.write_text("__cookie__:secret\n", encoding="utf-8")
            client = sync_bench.RpcClient("127.0.0.1", 18443, cookie)

            class FakeResponse:
                def __init__(self, status: int, body: bytes) -> None:
                    self.status = status
                    self._body = body

                def read(self, amount: int | None = None) -> bytes:
                    return self._body if amount is None else self._body[:amount]

            class FakeConnection:
                def __init__(self, response: FakeResponse) -> None:
                    self._response = response

                def request(self, *_args: object, **_kwargs: object) -> None:
                    pass

                def getresponse(self) -> FakeResponse:
                    return self._response

                def close(self) -> None:
                    pass

            for bad_body in (
                b"[]",
                b'{"error": "not-an-object"}',
                b"x" * (sync_bench.RPC_RESPONSE_BYTES_MAX + 1),
            ):
                conn = FakeConnection(FakeResponse(200, bad_body))
                with mock.patch.object(
                    sync_bench.http.client, "HTTPConnection", return_value=conn
                ):
                    with self.assertRaises(sync_bench.BenchError):
                        client.call("getblockcount", [])

    def test_resolve_binary_prefers_user_env_over_flake_default(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            user_bin = Path(tmp) / "user-elo"
            flake_bin = Path(tmp) / "flake-elo"
            for binary in (user_bin, flake_bin):
                binary.write_text("", encoding="utf-8")
                binary.chmod(0o755)
            with mock.patch.dict(
                os.environ,
                {
                    "ELO": str(user_bin),
                    "ELO_SYNC_BENCH_ELO": str(flake_bin),
                },
                clear=False,
            ):
                resolved = sync_bench.resolve_binary(
                    sync_bench.NodeKind.ELO,
                    None,
                    ("ELO", "ELO_SYNC_BENCH_ELO"),
                )
            self.assertEqual(resolved, user_bin)

    def test_command_builders_pass_matching_limits(self) -> None:
        config = sync_bench.parse_config(
            [
                "--network",
                "signet",
                "--height",
                "500",
                "--peer",
                "127.0.0.1:38333",
                "--prune",
                "550",
                "--script-threads",
                "4",
                "--assumevalid",
                "0",
            ]
        )
        elo_cmd = sync_bench.build_elo_command(
            Path("/bin/elo"), Path("/tmp/d"), Path("/tmp/c"), 19001, config
        )
        self.assertIn("--prune=550", elo_cmd)
        self.assertIn("--script-threads=4", elo_cmd)
        self.assertIn("--connect=127.0.0.1:38333", elo_cmd)
        self.assertIn("--no-listen", elo_cmd)
        self.assertIn("--no-conf", elo_cmd)
        self.assertEqual(elo_cmd[-1], "signet")

        btc_cmd = sync_bench.build_bitcoind_command(
            Path("/bin/bitcoind"),
            Path("/tmp/d"),
            Path("/tmp/c"),
            Path("/tmp/debug.log"),
            19002,
            config,
        )
        self.assertIn("-signet", btc_cmd)
        self.assertIn("-prune=550", btc_cmd)
        self.assertIn("-par=4", btc_cmd)
        self.assertIn("-assumevalid=0", btc_cmd)
        self.assertIn("-connect=127.0.0.1:38333", btc_cmd)
        self.assertIn("-disablewallet", btc_cmd)
        self.assertIn("-noconf", btc_cmd)

    def test_execute_benchmark_fails_on_cross_node_hash_mismatch(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            fake_elo = Path(tmp) / "elo"
            fake_btc = Path(tmp) / "bitcoind"
            fake_elo.write_text("", encoding="utf-8")
            fake_btc.write_text("", encoding="utf-8")
            fake_elo.chmod(0o755)
            fake_btc.chmod(0o755)

            config = sync_bench.parse_config(
                [
                    "--network",
                    "regtest",
                    "--height",
                    "10",
                    "--peer",
                    "127.0.0.1:18444",
                    "--node",
                    "both",
                    "--runs",
                    "1",
                    "--script-threads",
                    "2",
                    "--elo",
                    str(fake_elo),
                    "--bitcoind",
                    str(fake_btc),
                ]
            )

            def fake_run_single(
                run_index: int,
                run_seq: int,
                node: sync_bench.NodeKind,
                binary: Path,
                version: str,
                config: sync_bench.BenchConfig,
                cgroup: sync_bench.CgroupBackend,
            ) -> sync_bench.RunResult:
                block_hash = (
                    SAMPLE_HASH_A if node is sync_bench.NodeKind.ELO else SAMPLE_HASH_B
                )
                return sync_bench.RunResult(
                    run=run_index,
                    node=node,
                    version=version,
                    network=config.network,
                    height=config.height,
                    block_hash=block_hash,
                    seconds=0.1,
                    peak_rss_bytes=1024 * 1024,
                    read_bytes=0,
                    write_bytes=4096,
                    datadir_bytes=8192,
                    signatures_skipped=False,
                    peer=config.peer,
                    prune_mib=config.prune_mib,
                    memory_limit_bytes=cgroup.limit_bytes,
                    cgroup=cgroup.mode,
                    script_threads=config.script_threads,
                    assumevalid=(
                        None if node is sync_bench.NodeKind.ELO else config.assumevalid
                    ),
                )

            out = io.StringIO()
            with (
                mock.patch.object(sync_bench, "detect_version", return_value="1.0.0"),
                mock.patch.object(sync_bench, "run_single", side_effect=fake_run_single),
            ):
                with self.assertRaises(sync_bench.BenchError) as ctx:
                    sync_bench.execute_benchmark(config, output_stream=out)
            self.assertIn("block hash mismatch", str(ctx.exception))
            lines = out.getvalue().strip().splitlines()
            self.assertEqual(len(lines), 1)
            first = json.loads(lines[0])
            self.assertEqual(first["node"], "elo")
            self.assertEqual(first["block_hash"], SAMPLE_HASH_A)

    def test_wait_for_rpc_ready_attaches_log_tail_on_timeout_and_rpc_error(self) -> None:
        class FakeProc:
            pid = 12345
            returncode = None

        class FailingRpc:
            def call(self, _method: str, _params: object, timeout_seconds: float = 5.0) -> object:
                raise sync_bench.RpcError(-1, "rpc auth rejected")

        with tempfile.TemporaryDirectory() as tmp:
            stderr_log = Path(tmp) / "stderr.log"
            stderr_log.write_text("startup diagnostic line\n", encoding="utf-8")

            with (
                mock.patch.object(sync_bench, "try_reap_child", return_value=None),
                mock.patch.object(sync_bench.time, "monotonic", return_value=100.0),
            ):
                with self.assertRaises(sync_bench.BenchError) as timeout_ctx:
                    sync_bench.wait_for_rpc_ready(
                        node=sync_bench.NodeKind.ELO,
                        proc=FakeProc(),
                        rpc=FailingRpc(),
                        ready_deadline=99.0,
                        direct_cgroup=None,
                        memory_limit_bytes=None,
                        log_paths=[stderr_log],
                    )
            self.assertIn("timed out waiting for RPC readiness", str(timeout_ctx.exception))
            self.assertIn("--- stderr.log ---\nstartup diagnostic line", str(timeout_ctx.exception))

            with (
                mock.patch.object(sync_bench, "try_reap_child", return_value=None),
                mock.patch.object(sync_bench.time, "monotonic", return_value=50.0),
            ):
                with self.assertRaises(sync_bench.BenchError) as rpc_ctx:
                    sync_bench.wait_for_rpc_ready(
                        node=sync_bench.NodeKind.ELO,
                        proc=FakeProc(),
                        rpc=FailingRpc(),
                        ready_deadline=100.0,
                        direct_cgroup=None,
                        memory_limit_bytes=None,
                        log_paths=[stderr_log],
                    )
            self.assertIn("RPC failed during startup", str(rpc_ctx.exception))
            self.assertIn("--- stderr.log ---\nstartup diagnostic line", str(rpc_ctx.exception))

    def test_wait_for_target_height_attaches_log_tail_on_live_failures(self) -> None:
        class FakeProc:
            pid = 12345
            returncode = None

        base_config = sync_bench.parse_config(
            [
                "--network",
                "regtest",
                "--height",
                "10",
                "--peer",
                "127.0.0.1:18444",
                "--timeout",
                "30",
                "--stall-timeout",
                "5",
            ]
        )

        with tempfile.TemporaryDirectory() as tmp:
            stderr_log = Path(tmp) / "stderr.log"
            stderr_log.write_text("sync diagnostic line\n", encoding="utf-8")

            with (
                mock.patch.object(sync_bench, "try_reap_child", return_value=None),
                mock.patch.object(sync_bench.time, "monotonic", side_effect=[0.0, 31.0]),
            ):
                with self.assertRaises(sync_bench.BenchError) as timeout_ctx:
                    sync_bench.wait_for_target_height(
                        node=sync_bench.NodeKind.ELO,
                        proc=FakeProc(),
                        rpc=mock.Mock(),
                        config=base_config,
                        start_time=0.0,
                        deadline=30.0,
                        metrics=sync_bench.ProcessMetrics(),
                        direct_cgroup=None,
                        log_paths=[stderr_log],
                    )
            self.assertIn("timed out after 30.0s", str(timeout_ctx.exception))
            self.assertIn("--- stderr.log ---\nsync diagnostic line", str(timeout_ctx.exception))

            rpc_fail = mock.Mock()
            rpc_fail.call.side_effect = sync_bench.RpcError(-32603, "internal error")
            with (
                mock.patch.object(sync_bench, "try_reap_child", return_value=None),
                mock.patch.object(sync_bench.time, "monotonic", side_effect=[0.0, 1.0]),
            ):
                with self.assertRaises(sync_bench.BenchError) as rpc_ctx:
                    sync_bench.wait_for_target_height(
                        node=sync_bench.NodeKind.ELO,
                        proc=FakeProc(),
                        rpc=rpc_fail,
                        config=base_config,
                        start_time=0.0,
                        deadline=30.0,
                        metrics=sync_bench.ProcessMetrics(),
                        direct_cgroup=None,
                        log_paths=[stderr_log],
                    )
            self.assertIn("waitforblockheight RPC failed", str(rpc_ctx.exception))
            self.assertIn("--- stderr.log ---\nsync diagnostic line", str(rpc_ctx.exception))

            rpc_stall = mock.Mock()
            rpc_stall.call.side_effect = [{"height": 3}, {"height": 3}]
            with (
                mock.patch.object(sync_bench, "try_reap_child", return_value=None),
                mock.patch.object(sync_bench, "read_proc_metrics", return_value=(1024, 0, 0)),
                mock.patch.object(
                    sync_bench.time, "monotonic", side_effect=[0.0, 1.0, 2.0, 3.0, 8.0]
                ),
            ):
                with self.assertRaises(sync_bench.BenchError) as stall_ctx:
                    sync_bench.wait_for_target_height(
                        node=sync_bench.NodeKind.ELO,
                        proc=FakeProc(),
                        rpc=rpc_stall,
                        config=base_config,
                        start_time=0.0,
                        deadline=30.0,
                        metrics=sync_bench.ProcessMetrics(),
                        direct_cgroup=None,
                        log_paths=[stderr_log],
                    )
            self.assertIn("stalled at height 3 for 5.0s", str(stall_ctx.exception))
            self.assertIn("--- stderr.log ---\nsync diagnostic line", str(stall_ctx.exception))

            no_stall_config = sync_bench.parse_config(
                [
                    "--network",
                    "regtest",
                    "--height",
                    "10",
                    "--peer",
                    "127.0.0.1:18444",
                    "--timeout",
                    "30",
                    "--stall-timeout",
                    "0",
                ]
            )
            rpc_short_peer = mock.Mock()
            rpc_short_peer.call.side_effect = [
                {"height": 4},
                {"height": 4},
                [{"version": 70016, "startingheight": 4, "inflight": []}],
                {"blocks": 4, "headers": 4},
            ]
            with (
                mock.patch.object(sync_bench, "try_reap_child", return_value=None),
                mock.patch.object(sync_bench, "read_proc_metrics", return_value=(1024, 0, 0)),
                mock.patch.object(
                    sync_bench.time,
                    "monotonic",
                    side_effect=[
                        0.0,
                        1.0,
                        2.0,
                        3.0,
                        2.0 + sync_bench.PEER_SHORT_CHAIN_GRACE_SECONDS,
                    ],
                ),
            ):
                with self.assertRaises(sync_bench.BenchError) as short_ctx:
                    sync_bench.wait_for_target_height(
                        node=sync_bench.NodeKind.ELO,
                        proc=FakeProc(),
                        rpc=rpc_short_peer,
                        config=no_stall_config,
                        start_time=0.0,
                        deadline=30.0,
                        metrics=sync_bench.ProcessMetrics(),
                        direct_cgroup=None,
                        log_paths=[stderr_log],
                    )
            self.assertIn("cannot reach height 10", str(short_ctx.exception))
            self.assertIn("--- stderr.log ---\nsync diagnostic line", str(short_ctx.exception))

    def test_shutdown_and_collect_rusage_attaches_log_tail_on_timeout(self) -> None:
        class FakeProc:
            pid = 12345
            returncode = None

        with tempfile.TemporaryDirectory() as tmp:
            stderr_log = Path(tmp) / "stderr.log"
            stderr_log.write_text("shutdown stuck flushing db\n", encoding="utf-8")

            with (
                mock.patch.object(sync_bench, "try_reap_child", return_value=None),
                mock.patch.object(sync_bench, "read_proc_metrics", return_value=(1024, 0, 0)),
                mock.patch.object(
                    sync_bench.time,
                    "monotonic",
                    side_effect=[0.0, sync_bench.SHUTDOWN_TIMEOUT_SECONDS + 1.0],
                ),
            ):
                with self.assertRaises(sync_bench.BenchError) as ctx:
                    sync_bench.shutdown_and_collect_rusage(
                        node=sync_bench.NodeKind.ELO,
                        proc=FakeProc(),
                        rpc=mock.Mock(),
                        metrics=sync_bench.ProcessMetrics(),
                        direct_cgroup=None,
                        memory_limit_bytes=None,
                        log_paths=[stderr_log],
                    )
            self.assertIn("did not shut down cleanly", str(ctx.exception))
            self.assertIn("--- stderr.log ---\nshutdown stuck flushing db", str(ctx.exception))

    def test_run_single_attaches_log_tail_on_live_getblockhash_error(self) -> None:
        class FakeProc:
            pid = 12345
            returncode = None

        def fake_popen(*_args: object, **kwargs: object) -> FakeProc:
            err_handle = kwargs["stderr"]
            err_handle.write(b"getblockhash failure log\n")
            err_handle.flush()
            return FakeProc()

        with tempfile.TemporaryDirectory() as tmp:
            work_dir = Path(tmp) / "work"
            work_dir.mkdir()
            fake_elo = Path(tmp) / "elo"
            fake_elo.write_text("", encoding="utf-8")
            fake_elo.chmod(0o755)

            config = sync_bench.parse_config(
                [
                    "--network",
                    "regtest",
                    "--height",
                    "10",
                    "--peer",
                    "127.0.0.1:18444",
                    "--node",
                    "elo",
                    "--work-dir",
                    str(work_dir),
                    "--elo",
                    str(fake_elo),
                ]
            )

            with (
                mock.patch.object(sync_bench.subprocess, "Popen", side_effect=fake_popen),
                mock.patch.object(sync_bench, "wait_for_rpc_ready", return_value=None),
                mock.patch.object(sync_bench, "wait_for_target_height", return_value=0.5),
                mock.patch.object(sync_bench, "read_proc_metrics", return_value=(1024, 10, 20)),
                mock.patch.object(sync_bench, "try_reap_child", return_value=None),
                mock.patch.object(sync_bench, "force_stop_child", return_value=None),
                mock.patch.object(
                    sync_bench.RpcClient,
                    "call",
                    side_effect=sync_bench.RpcError(-8, "block height out of range"),
                ),
            ):
                with self.assertRaises(sync_bench.BenchError) as ctx:
                    sync_bench.run_single(
                        run_index=1,
                        run_seq=1,
                        node=sync_bench.NodeKind.ELO,
                        binary=fake_elo,
                        version="0.1.0",
                        config=config,
                        cgroup=sync_bench.NoCgroup(),
                    )
            self.assertIn("getblockhash(10) RPC failed", str(ctx.exception))
            self.assertIn("--- stderr.log ---\ngetblockhash failure log", str(ctx.exception))
            self.assertEqual(list(work_dir.iterdir()), [])

    def test_keep_datadir_reports_path_to_stderr_on_pass_and_fail_with_clean_stdout(
        self,
    ) -> None:
        class FakeProc:
            pid = 12345
            returncode = 0

        def fake_popen(*_args: object, **_kwargs: object) -> FakeProc:
            return FakeProc()

        with tempfile.TemporaryDirectory() as tmp:
            work_dir = Path(tmp) / "work"
            work_dir.mkdir()
            fake_elo = Path(tmp) / "elo"
            fake_elo.write_text("", encoding="utf-8")
            fake_elo.chmod(0o755)

            config = sync_bench.parse_config(
                [
                    "--network",
                    "regtest",
                    "--height",
                    "10",
                    "--peer",
                    "127.0.0.1:18444",
                    "--node",
                    "elo",
                    "--work-dir",
                    str(work_dir),
                    "--keep-datadir",
                    "--elo",
                    str(fake_elo),
                ]
            )

            stdout_buf = io.StringIO()
            stderr_buf = io.StringIO()
            with (
                mock.patch.object(sync_bench, "detect_version", return_value="0.1.0"),
                mock.patch.object(sync_bench.subprocess, "Popen", side_effect=fake_popen),
                mock.patch.object(sync_bench, "wait_for_rpc_ready", return_value=None),
                mock.patch.object(sync_bench, "wait_for_target_height", return_value=0.25),
                mock.patch.object(sync_bench, "shutdown_and_collect_rusage", return_value=None),
                mock.patch.object(sync_bench, "force_stop_child", return_value=None),
                mock.patch.object(
                    sync_bench, "read_proc_metrics", return_value=(2048, 512, 1024)
                ),
                mock.patch.object(sync_bench, "directory_size_bytes", return_value=4096),
                mock.patch.object(
                    sync_bench.RpcClient, "call", return_value=SAMPLE_HASH_A
                ),
                contextlib.redirect_stderr(stderr_buf),
            ):
                results = sync_bench.execute_benchmark(config, output_stream=stdout_buf)

            self.assertEqual(len(results), 1)
            stdout_lines = stdout_buf.getvalue().strip().splitlines()
            self.assertEqual(len(stdout_lines), 1)
            parsed = json.loads(stdout_lines[0])
            self.assertEqual(parsed["node"], "elo")
            self.assertEqual(parsed["block_hash"], SAMPLE_HASH_A)

            kept_dirs = list(work_dir.iterdir())
            self.assertEqual(len(kept_dirs), 1)
            kept_dir = kept_dirs[0].resolve()
            self.assertIn(
                f"sync-bench: kept datadir for elo run 1: {kept_dir}",
                stderr_buf.getvalue(),
            )
            self.assertNotIn("kept datadir", stdout_buf.getvalue())

            fail_work_dir = Path(tmp) / "fail-work"
            fail_work_dir.mkdir()
            fail_config = sync_bench.parse_config(
                [
                    "--network",
                    "regtest",
                    "--height",
                    "10",
                    "--peer",
                    "127.0.0.1:18444",
                    "--node",
                    "elo",
                    "--work-dir",
                    str(fail_work_dir),
                    "--keep-datadir",
                    "--elo",
                    str(fake_elo),
                ]
            )

            fail_stderr_buf = io.StringIO()
            with (
                mock.patch.object(sync_bench.subprocess, "Popen", side_effect=fake_popen),
                mock.patch.object(
                    sync_bench,
                    "wait_for_rpc_ready",
                    side_effect=sync_bench.BenchError("elo timed out waiting for RPC readiness"),
                ),
                mock.patch.object(sync_bench, "force_stop_child", return_value=None),
                contextlib.redirect_stderr(fail_stderr_buf),
            ):
                with self.assertRaises(sync_bench.BenchError):
                    sync_bench.run_single(
                        run_index=1,
                        run_seq=1,
                        node=sync_bench.NodeKind.ELO,
                        binary=fake_elo,
                        version="0.1.0",
                        config=fail_config,
                        cgroup=sync_bench.NoCgroup(),
                    )

            fail_kept_dirs = list(fail_work_dir.iterdir())
            self.assertEqual(len(fail_kept_dirs), 1)
            fail_kept_dir = fail_kept_dirs[0].resolve()
            self.assertIn(
                f"sync-bench: kept datadir for elo run 1: {fail_kept_dir}",
                fail_stderr_buf.getvalue(),
            )


if __name__ == "__main__":
    unittest.main()
