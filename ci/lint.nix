{
  checkComments,
  craneLib,
  pkgs,
  sources,
}: let
  inherit (pkgs) lib;

  checks = {
    elo-ci-lint = {
      tools = [pkgs.actionlint pkgs.findutils pkgs.shellcheck];
      text = ''
        mapfile -d "" all_files < <(find . ! -type d -print0)
        wait $!
        mapfile -d "" workflow_files < <(find .github/workflows ! -type d -print0)
        wait $!
        (( ''${#workflow_files[@]} > 0 ))
        mapfile -d "" hook_files < <(find .githooks ! -type d -print0)
        wait $!
        (( ''${#hook_files[@]} > 0 ))
        mapfile -d "" ci_scripts < <(find ci -mindepth 1 -maxdepth 1 ! -type d -name '*.sh' -print0)
        wait $!
        (( ''${#ci_scripts[@]} > 0 ))
        mapfile -d "" fuzz_scripts < <(find fuzz -mindepth 1 -maxdepth 1 ! -type d -name '*.sh' -print0)
        wait $!
        (( ''${#fuzz_scripts[@]} > 0 ))
        (( ''${#workflow_files[@]} + ''${#hook_files[@]} + ''${#ci_scripts[@]} + ''${#fuzz_scripts[@]} == ''${#all_files[@]} ))
        garimpo_job_run_script="fuzz/garimpo-job-run.sh"
        standard_fuzz_scripts=()
        garimpo_job_run_found=0
        for script in "''${fuzz_scripts[@]}"; do
          if [[ "$script" == "$garimpo_job_run_script" ]]; then
            garimpo_job_run_found=$((garimpo_job_run_found + 1))
          else
            standard_fuzz_scripts+=("$script")
          fi
        done
        (( garimpo_job_run_found == 1 ))
        (( ''${#standard_fuzz_scripts[@]} > 0 ))
        (( ''${#standard_fuzz_scripts[@]} + garimpo_job_run_found == ''${#fuzz_scripts[@]} ))
        actionlint -shellcheck "${lib.getExe pkgs.shellcheck}" -- "''${workflow_files[@]}"
        shellcheck --norc --shell=bash -- "''${hook_files[@]}" "''${ci_scripts[@]}" "''${standard_fuzz_scripts[@]}"
        shellcheck --norc --shell=bash --exclude=SC2329 -- "$garimpo_job_run_script"
      '';
    };

    elo-comments = {
      tools = [checkComments pkgs.findutils];
      text = ''
        mapfile -d "" tree < <(find . -type f -print0)
        wait $!
        elo-check-comments "''${tree[@]}"
      '';
    };

    elo-fmt = {
      tools = [craneLib.cargo craneLib.rustfmt];
      text = ''
        cargo fmt -- --check
        cargo fmt --manifest-path fuzz/Cargo.toml -- --check
      '';
    };

    elo-garimpo = {
      tools = [pkgs.python3];
      text = ''
        python3 - ci.toml fuzz/Cargo.toml garimpo.toml <<'PY'
        import sys
        import tomllib

        ci_path, cargo_path, garimpo_path = sys.argv[1:]
        with open(ci_path, "rb") as f:
            ci = tomllib.load(f)
        with open(cargo_path, "rb") as f:
            cargo = tomllib.load(f)
        with open(garimpo_path, "rb") as f:
            garimpo = tomllib.load(f)

        expected_top = {"project", "triggers", "fuzz_targets", "mutation_targets"}
        assert set(garimpo) == expected_top, f"unexpected top-level keys in garimpo.toml: {sorted(garimpo)}"

        project = garimpo["project"]
        assert set(project) == {"slug", "repo_url", "default_branch", "description"}
        assert project["slug"] == "elo"
        assert project["repo_url"] == "https://github.com/lorenzolfm/elo"
        assert project["default_branch"] == "main"
        assert type(project["description"]) is str and project["description"].strip()

        triggers = garimpo["triggers"]
        assert set(triggers) == {"on_push", "on_pull_request", "branches", "schedules"}
        assert triggers["on_push"] is False
        assert triggers["on_pull_request"] is False
        assert triggers["branches"] == ["main"]
        assert triggers["schedules"] == [
            {"name": "batch-images", "cron": "0 22 * * *", "time_zone": "America/Sao_Paulo"}
        ]

        cargo_bins = [entry["name"] for entry in cargo.get("bin", [])]
        assert cargo_bins, "fuzz/Cargo.toml defines no targets"
        assert len(cargo_bins) == len(set(cargo_bins)), "duplicate targets in fuzz/Cargo.toml"

        fuzz_targets = garimpo["fuzz_targets"]
        garimpo_names = [entry["name"] for entry in fuzz_targets]
        assert len(garimpo_names) == len(set(garimpo_names)), "duplicate fuzz targets in garimpo.toml"

        missing = sorted(set(cargo_bins) - set(garimpo_names))
        assert not missing, f"targets in fuzz/Cargo.toml missing from garimpo.toml: {missing}"
        extra = sorted(set(garimpo_names) - set(cargo_bins))
        assert not extra, f"targets in garimpo.toml missing from fuzz/Cargo.toml: {extra}"

        expected_target = {
            "name",
            "image",
            "binary",
            "nix_flake_attr",
            "seed_corpus_dir",
            "max_len",
            "timeout_seconds",
            "default_duration_seconds",
            "cpu_millicores",
            "memory_mib",
            "idle_eligible",
            "stop_on_crash",
        }
        for entry in fuzz_targets:
            assert set(entry) == expected_target, f"unexpected keys on target {entry.get('name')}: {sorted(entry)}"
            name = entry["name"]
            assert entry["image"] == "ghcr.io/lorenzolfm/elo-fuzz:main", name
            assert entry["binary"] == f"/targets/{name}", name
            assert entry["nix_flake_attr"] == "elo-fuzz-image", name
            assert entry["seed_corpus_dir"] == f"/corpus/{name}", name
            assert type(entry["max_len"]) is int and entry["max_len"] == 4096, name
            assert type(entry["timeout_seconds"]) is int and entry["timeout_seconds"] == 30, name
            assert type(entry["default_duration_seconds"]) is int and 10 <= entry["default_duration_seconds"] <= 86400, name
            assert type(entry["cpu_millicores"]) is int and 100 <= entry["cpu_millicores"] <= 16000, name
            assert type(entry["memory_mib"]) is int and entry["memory_mib"] == 1024, name
            assert type(entry["idle_eligible"]) is bool, name
            assert type(entry["stop_on_crash"]) is bool, name

        mutation_targets = garimpo["mutation_targets"]
        assert mutation_targets, "garimpo.toml defines no mutation_targets"
        mutation_names = [entry["name"] for entry in mutation_targets]
        assert len(mutation_names) == len(set(mutation_names)), "duplicate mutation targets in garimpo.toml"
        assert not (set(garimpo_names) & set(mutation_names)), "overlapping fuzz and mutation target names"

        expected_mutation = {
            "name",
            "image",
            "nix_flake_attr",
            "tool",
            "package",
            "scope",
            "default_duration_seconds",
            "default_overrun_policy",
            "cpu_millicores",
            "memory_mib",
        }
        forbidden_scope = {
            "-o",
            "--output",
            "-i",
            "--in-place",
            "-d",
            "--dir",
            "-t",
            "--timeout",
            "--minimum-test-timeout",
            "--timeout-multiplier",
            "--build-timeout",
            "--build-timeout-multiplier",
            "--cargo-arg",
            "--cargo-test-arg",
            "-C",
            "--manifest-path",
            "--config",
            "--no-config",
            "--test-tool",
            "--baseline",
        }
        forbidden_short_flags = {"o", "i", "d", "t", "C"}
        for entry in mutation_targets:
            assert set(entry) == expected_mutation, f"unexpected keys on mutation target {entry.get('name')}: {sorted(entry)}"
            name = entry["name"]
            assert name == "elo-mutants", name
            assert entry["image"] == "ghcr.io/lorenzolfm/elo-mutants:main", name
            assert entry["nix_flake_attr"] == "elo-mutants-image", name
            assert entry["tool"] == "cargo_mutants", name
            assert entry["package"] == "elo", name
            scope = entry["scope"]
            assert type(scope) is list and 1 <= len(scope) <= 64, name
            for arg in scope:
                assert type(arg) is str and arg and arg == arg.strip() and len(arg) <= 256, (name, arg)
                assert not any(ord(ch) < 32 or ord(ch) == 127 for ch in arg), (name, arg)
                flag = arg.split("=", 1)[0]
                assert flag not in forbidden_scope, (name, arg)
                if arg.startswith("-") and not arg.startswith("--"):
                    rest = arg[1:].lstrip("vVh")
                    assert not (rest and rest[0] in forbidden_short_flags), (name, arg)
            assert type(entry["default_duration_seconds"]) is int and 10 <= entry["default_duration_seconds"] <= 86400, name
            assert entry["default_overrun_policy"] in {"kill_at_end", "allow_overrun", "push_next"}, name
            assert type(entry["cpu_millicores"]) is int and 100 <= entry["cpu_millicores"] <= 16000, name
            assert type(entry["memory_mib"]) is int and 64 <= entry["memory_mib"] <= 16384, name

        steps = {step["name"]: step for step in ci["steps"]}
        assert len(steps) == len(ci["steps"]), "duplicate steps in ci.toml"
        images = {entry["nix_flake_attr"] for entry in fuzz_targets + mutation_targets}
        publishers = {f"publish-{image}": image for image in images}
        with_secrets = {name for name, step in steps.items() if step.get("secrets")}
        expected_secrets = {"deploy", *publishers}
        assert with_secrets == expected_secrets, (
            f"ci.toml steps with secrets are {sorted(with_secrets)}, not {sorted(expected_secrets)}"
        )
        for name, image in publishers.items():
            expected_step = {
                "name": name,
                "when": {"event": ["schedule", "workflow_dispatch"], "branch": ["main"]},
                "arch": "x86_64-linux",
                "timeout_secs": 5400,
                "secrets": ["GHCR_USERNAME", "GHCR_TOKEN"],
                "command": ["nix", "run", "--no-update-lock-file", "--print-build-logs", f".#{image}.publish"],
            }
            assert steps[name] == expected_step, (
                f"{name} in ci.toml must run on schedules and by hand on main, never on a push or a"
                f" pull request, with only the GHCR secrets: {steps[name]} is not {expected_step}"
            )
        PY
      '';
    };

    elo-nix-fmt = {
      tools = [pkgs.alejandra pkgs.findutils];
      text = ''
        mapfile -d "" files < <(find . -type f -name '*.nix' -print0)
        wait $!
        (( ''${#files[@]} > 0 ))
        alejandra --check "''${files[@]}"
      '';
    };
  };

  programOf = name: {
    tools,
    text,
  }:
    lib.getExe (pkgs.writeShellApplication {
      inherit name text;
      runtimeInputs = tools;
      inheritPath = false;
    });

  sideBySide = name: checks:
    pkgs.runCommand name {} ''
      names=()
      pids=()
      start() {
        local work="$NIX_BUILD_TOP/$1"
        mkdir "$work"
        (
          cd "$2"
          HOME="$work" TMPDIR="$work" exec "$3"
        ) < /dev/null > "$work.log" 2>&1 &
        names+=("$1")
        pids+=("$!")
      }
      ${lib.concatMapAttrsStringSep "\n" (check: definition: "start ${check} ${sources.${check}} ${programOf check definition}") checks}
      (( ''${#names[@]} > 0 ))
      failed=()
      for index in "''${!names[@]}"; do
        status=0
        wait "''${pids[index]}" || status=$?
        if (( status == 0 )); then
          echo "''${names[index]} passed"
        else
          echo "''${names[index]} failed with exit code $status"
          failed+=("''${names[index]}")
        fi
      done
      if (( ''${#failed[@]} > 0 )); then
        for name in "''${failed[@]}"; do
          printf '\n%s:\n' "$name"
          cat "$NIX_BUILD_TOP/$name.log"
        done
        printf '\nfailed: %s\n' "''${failed[*]}"
        exit 1
      fi
      touch "$out"
    '';
in {
  elo-lint = sideBySide "elo-lint" checks;
  alone = lib.mapAttrs (name: check: sideBySide name {${name} = check;}) checks;
}
