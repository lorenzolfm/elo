{
  bitcoinCli,
  bitcoind,
  elo,
  pkgs,
  smokeSrc,
  src,
}: let
  inherit (pkgs) lib;

  sync-bench = pkgs.writeShellApplication {
    name = "sync-bench";
    runtimeInputs = [pkgs.python3];
    runtimeEnv = {
      ELO_SYNC_BENCH_ELO = lib.getExe elo;
      ELO_SYNC_BENCH_BITCOIND = bitcoind;
    };
    text = ''
      exec python3 ${src}/bench/sync_bench.py "$@"
    '';
  };

  elo-sync-bench-smoke =
    pkgs.runCommand "elo-sync-bench-smoke" {
      nativeBuildInputs = [pkgs.coreutils pkgs.gnugrep pkgs.python3 sync-bench];
    } ''
      export HOME="$TMPDIR/home"
      mkdir --parents "$HOME" "$TMPDIR/peer" "$TMPDIR/work"

      python3 -m unittest discover --start-directory ${smokeSrc}/bench --verbose

      read -r peer_port peer_rpc_port < <(python3 -c '
      import socket
      s1 = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
      s1.bind(("127.0.0.1", 0))
      s2 = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
      s2.bind(("127.0.0.1", 0))
      print(s1.getsockname()[1], s2.getsockname()[1])
      s1.close()
      s2.close()
      ')

      peer_pid=""
      cleanup() {
        local status=$?
        if [ -n "$peer_pid" ]; then
          ${bitcoinCli} -regtest "-datadir=$TMPDIR/peer" "-rpcport=$peer_rpc_port" stop >/dev/null 2>&1 || true
          wait "$peer_pid" >/dev/null 2>&1 || true
        fi
        exit "$status"
      }
      trap cleanup EXIT

      ${bitcoind} \
        -noconf \
        -regtest \
        "-datadir=$TMPDIR/peer" \
        -listen=1 \
        "-bind=127.0.0.1:$peer_port" \
        -listenonion=0 \
        -natpmp=0 \
        -discover=0 \
        -dnsseed=0 \
        -fixedseeds=0 \
        -disablewallet \
        -server=1 \
        -rpcbind=127.0.0.1 \
        -rpcallowip=127.0.0.1 \
        "-rpcport=$peer_rpc_port" \
        -printtoconsole=0 \
        >"$TMPDIR/peer.stdout" 2>"$TMPDIR/peer.stderr" &
      peer_pid=$!

      for _ in $(seq 1 200); do
        if ${bitcoinCli} -regtest "-datadir=$TMPDIR/peer" "-rpcport=$peer_rpc_port" getblockcount >/dev/null 2>&1; then
          break
        fi
        kill -0 "$peer_pid"
        sleep 0.1
      done

      ${bitcoinCli} -regtest "-datadir=$TMPDIR/peer" "-rpcport=$peer_rpc_port" \
        generatetoaddress 27 bcrt1qw508d6qejxtdg4y5r3zarvary0c5xw7kygt080 >/dev/null
      expected_hash="$(${bitcoinCli} -regtest "-datadir=$TMPDIR/peer" "-rpcport=$peer_rpc_port" getblockhash 25)"

      sync-bench \
        --network regtest \
        --height 25 \
        --peer "127.0.0.1:$peer_port" \
        --node both \
        --runs 1 \
        --script-threads 2 \
        --prune 0 \
        --memory-limit none \
        --timeout 120 \
        --work-dir "$TMPDIR/work" \
        >"$TMPDIR/out.jsonl"

      cat "$TMPDIR/out.jsonl"

      python3 - "$TMPDIR/out.jsonl" "$expected_hash" "127.0.0.1:$peer_port" "$TMPDIR/work" <<'PY'
      import json
      import pathlib
      import sys

      jsonl_path, expected_hash, expected_peer, work_dir = sys.argv[1:]
      lines = pathlib.Path(jsonl_path).read_text(encoding="utf-8").splitlines()
      assert len(lines) == 2, f"expected 2 JSON lines, got {len(lines)}: {lines}"

      rows = [json.loads(line) for line in lines]
      assert [row["node"] for row in rows] == ["elo", "bitcoind"], rows

      required_keys = {
          "run",
          "node",
          "version",
          "network",
          "height",
          "block_hash",
          "seconds",
          "peak_rss_bytes",
          "read_bytes",
          "write_bytes",
          "datadir_bytes",
          "signatures_skipped",
          "settings",
      }
      required_settings = {
          "peer",
          "prune_mib",
          "memory_limit_bytes",
          "cgroup",
          "script_threads",
          "assumevalid",
      }

      for row in rows:
          assert set(row.keys()) == required_keys, row
          assert row["run"] == 1, row
          assert isinstance(row["version"], str) and row["version"], row
          assert row["network"] == "regtest", row
          assert row["height"] == 25, row
          assert row["block_hash"] == expected_hash, row
          assert isinstance(row["seconds"], (int, float)) and row["seconds"] > 0, row
          assert type(row["peak_rss_bytes"]) is int and row["peak_rss_bytes"] > 0, row
          assert type(row["read_bytes"]) is int and row["read_bytes"] >= 0, row
          assert type(row["write_bytes"]) is int and row["write_bytes"] >= 0, row
          assert type(row["datadir_bytes"]) is int and row["datadir_bytes"] > 0, row
          assert row["signatures_skipped"] is False, row

          settings = row["settings"]
          assert isinstance(settings, dict) and set(settings.keys()) == required_settings, row
          assert settings["peer"] == expected_peer, row
          assert settings["prune_mib"] == 0, row
          assert settings["memory_limit_bytes"] is None, row
          assert settings["cgroup"] == "none", row
          assert settings["script_threads"] == 2, row
          if row["node"] == "elo":
              assert settings["assumevalid"] is None, row
          else:
              assert settings["assumevalid"] == "0", row

      assert rows[0]["block_hash"] == rows[1]["block_hash"] == expected_hash
      assert list(pathlib.Path(work_dir).iterdir()) == []
      PY

      for node in elo bitcoind; do
        status=0
        sync-bench \
          --network regtest \
          --height 40 \
          --peer "127.0.0.1:$peer_port" \
          --node "$node" \
          --runs 1 \
          --script-threads 2 \
          --memory-limit none \
          --timeout 30 \
          --work-dir "$TMPDIR/work" \
          >/dev/null 2>"$TMPDIR/unreached-$node.err" || status=$?
        test "$status" -eq 1
        cat "$TMPDIR/unreached-$node.err"
        grep --fixed-strings --quiet "cannot reach height 40" "$TMPDIR/unreached-$node.err"

        status=0
        sync-bench \
          --network regtest \
          --height 25 \
          --peer "127.0.0.1:$peer_port" \
          --node "$node" \
          --runs 1 \
          --script-threads 2 \
          --memory-limit none \
          --expected-hash 0000000000000000000000000000000000000000000000000000000000000000 \
          --timeout 60 \
          --work-dir "$TMPDIR/work" \
          >/dev/null 2>"$TMPDIR/badhash-$node.err" || status=$?
        test "$status" -eq 1
        cat "$TMPDIR/badhash-$node.err"
        grep --fixed-strings --quiet "block hash mismatch at height 25" "$TMPDIR/badhash-$node.err"
      done

      status=0
      sync-bench \
        --network regtest \
        --height 25 \
        --peer "127.0.0.1:$peer_port" \
        --node elo \
        --runs 1 \
        --script-threads 2 \
        --memory-limit 512M \
        --timeout 30 \
        --work-dir "$TMPDIR/work" \
        >/dev/null 2>"$TMPDIR/cgroup-fail.err" || status=$?
      test "$status" -eq 1
      cat "$TMPDIR/cgroup-fail.err"
      grep --fixed-strings --quiet "unable to enforce --memory-limit through a cgroup" "$TMPDIR/cgroup-fail.err"

      touch "$out"
    '';
in {
  inherit elo-sync-bench-smoke sync-bench;
}
