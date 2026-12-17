{
  description = "elo: a Bitcoin node daemon";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
    flake-parts = {
      url = "github:hercules-ci/flake-parts";
      inputs.nixpkgs-lib.follows = "nixpkgs";
    };
    rust-overlay = {
      url = "github:oxalica/rust-overlay";
      inputs.nixpkgs.follows = "nixpkgs";
    };
    crane.url = "github:ipetkov/crane";
  };

  outputs = inputs @ {
    flake-parts,
    nixpkgs,
    rust-overlay,
    crane,
    ...
  }:
    flake-parts.lib.mkFlake {inherit inputs;} {
      systems = [
        "x86_64-linux"
        "aarch64-linux"
        "aarch64-darwin"
      ];

      perSystem = {
        system,
        pkgs,
        ...
      }: let
        craneLib =
          (crane.mkLib pkgs).overrideToolchain (p:
            p.rust-bin.fromRustupToolchainFile ./rust-toolchain.toml);

        toolchainFile = builtins.fromTOML (builtins.readFile ./rust-toolchain.toml);

        craneLibDev = (crane.mkLib pkgs).overrideToolchain (p:
          (p.rust-bin.fromRustupToolchainFile ./rust-toolchain.toml).override {
            extensions = toolchainFile.toolchain.components ++ ["rust-src"];
          });

        craneLibMutants =
          (crane.mkLib pkgs).overrideToolchain (p:
            p.rust-bin.stable.${toolchainFile.toolchain.channel}.minimal);

        asmapFilter = path: type:
          craneLib.filterCargoSources path type
          || baseNameOf path == "ip_asn.dat"
          || (type == "directory" && baseNameOf path == "data");

        src = pkgs.lib.cleanSourceWith {
          src = ./.;
          filter = asmapFilter;
        };

        testSrc = pkgs.lib.cleanSourceWith {
          src = ./.;
          filter = path: type:
            asmapFilter path type
            || baseNameOf path == "README.md"
            || (type == "directory" && baseNameOf path == "site")
            || pkgs.lib.hasSuffix "/site/index.html" path
            || (type == "directory" && baseNameOf path == "fuzz")
            || pkgs.lib.hasSuffix "/fuzz/Cargo.toml" path
            || pkgs.lib.hasSuffix "/tests/fixtures" path
            || pkgs.lib.hasInfix "/tests/fixtures/" path;
        };

        commonArgs = {
          inherit src;
          strictDeps = true;
        };

        fuzzSrc = pkgs.lib.cleanSourceWith {
          src = ./.;
          filter = path: type:
            asmapFilter path type
            || pkgs.lib.hasInfix "/fuzz/corpus/" path;
        };

        bitcoind = pkgs.lib.getExe' pkgs.bitcoind "bitcoind";
        bitcoinCli = pkgs.lib.getExe' pkgs.bitcoind "bitcoin-cli";

        comments = ./.config/ast-grep/comments;
        commentGlobs = {
          rust = ["*.rs"];
          nix = ["*.nix"];
          bash = ["*.sh" ".envrc" ".gitignore" "pre-commit"];
          yaml = ["*.yml" "*.yaml"];
          toml = ["*.toml"];
          html = ["*.html" "*.svg"];
          css = ["*.css"];
          javascript = ["*.js"];
          dockerfile = ["Dockerfile"];
        };
        commentFree = ["./Cargo.lock" "./fuzz/Cargo.lock" "./flake.lock" "./README.md" "./AGENTS.md" "./fuzz/corpus/*" "./data/ip_asn.dat" "./tests/fixtures/format3/*" "./tests/fixtures/format4/*"];
        commentRead = pkgs.lib.concatStringsSep "|" (
          map (glob:
            if pkgs.lib.hasInfix "/" glob
            then throw "commentGlobs match file names only, so ${glob} matches no file"
            else if pkgs.lib.hasPrefix "*" glob
            then glob
            else "*/${glob}")
          (pkgs.lib.concatLists (builtins.attrValues commentGlobs))
          ++ commentFree
        );
        runBlock = {
          kind = "block_node";
          inside = {
            kind = "block_mapping_pair";
            has = {
              field = "key";
              regex = "^run$";
            };
          };
        };
        commentsConfig = pkgs.writeText "comments.json" (builtins.toJSON {
          ruleDirs = ["${comments}/rules"];
          testConfigs = [{testDir = "${comments}/rule-tests";}];
          customLanguages = {
            toml = {
              libraryPath = "${pkgs.tree-sitter-grammars.tree-sitter-toml}/parser";
              extensions = ["toml"];
            };
            dockerfile = {
              libraryPath = "${pkgs.tree-sitter-grammars.tree-sitter-dockerfile}/parser";
              extensions = ["dockerfile"];
            };
          };
          languageGlobs = commentGlobs;
          languageInjections = [
            {
              hostLanguage = "nix";
              rule = {
                kind = "indented_string_expression";
                pattern = "$CONTENT";
              };
              injected = "bash";
            }
            {
              hostLanguage = "yaml";
              rule = {
                kind = "block_scalar";
                pattern = "$CONTENT";
                inside = runBlock;
              };
              injected = "bash";
            }
          ];
        });

        checkComments = pkgs.writeShellApplication {
          name = "elo-check-comments";
          runtimeInputs = [pkgs.ast-grep pkgs.coreutils pkgs.findutils pkgs.git];
          text = ''
            unread() {
              local file
              for file in "$@"; do
                case "$file" in
                  ${commentRead}) ;;
                  *) echo "$file" ;;
                esac
              done
            }
            test "$(unread ./a.rs ./a/.envrc ./Cargo.lock ./fuzz/corpus/a/b ./a.py ./a/Cargo.lock)" \
              = "$(printf '%s\n' ./a.py ./a/Cargo.lock)"
            if (( $# > 0 )); then
              tree=("$@")
            elif test "$(git rev-parse --is-inside-work-tree 2>/dev/null)" = true; then
              root="$(git rev-parse --show-toplevel)"
              cd "$root"
              mapfile -d "" raw_tree < <(git ls-files -z --cached)
              wait $!
              tree=()
              for path in "''${raw_tree[@]}"; do
                if test -f "$path"; then
                  tree+=("./$path")
                fi
              done
            else
              mapfile -d "" tree < <(find . -type f -print0)
              wait $!
            fi
            (( ''${#tree[@]} > 0 ))
            unread_files="$(unread "''${tree[@]}")"
            if test -n "$unread_files"; then
              echo "elo-comments: no rule reads these files: $unread_files" >&2
              exit 1
            fi
            ast-grep test --config ${commentsConfig} --custom-languages allow
            ast-grep scan --config ${commentsConfig} --custom-languages allow -- "''${tree[@]}"
          '';
        };

        reproducibleDeps = args:
          craneLib.buildDepsOnly (args
            // {
              preBuild = "touch --date=@2 Cargo.lock";
              preInstall = "rm target/.rustc_info.json";
            });

        cargoArtifacts = reproducibleDeps commonArgs;

        devArgs =
          commonArgs
          // {
            CARGO_PROFILE = "dev";
            cargoArtifacts = reproducibleDeps (commonArgs // {CARGO_PROFILE = "dev";});
          };

        elo = craneLib.buildPackage (commonArgs
          // {
            inherit cargoArtifacts;

            doCheck = false;

            meta = {
              description = "A Bitcoin node daemon";
              homepage = "https://github.com/lorenzolfm/elo";
              mainProgram = "elo";
              platforms = pkgs.lib.platforms.unix;
            };
          });

        portableGates = {
          inherit elo;

          elo-clippy = craneLib.cargoClippy (commonArgs
            // {
              inherit cargoArtifacts;
              cargoClippyExtraArgs = "--all-targets -- --deny warnings";
            });

          elo-test = craneLib.cargoNextest (devArgs
            // {
              src = testSrc;
              BITCOIND = bitcoind;
              BITCOIN_CLI = bitcoinCli;
              __darwinAllowLocalNetworking = true;
            });

          elo-fmt = craneLib.cargoFmt {inherit src;};

          elo-nix-fmt = let
            nixFiles = pkgs.lib.fileset.toSource {
              root = ./.;
              fileset = pkgs.lib.fileset.fileFilter (file: file.hasExt "nix") ./.;
            };
          in
            pkgs.runCommand "elo-nix-fmt" {
              nativeBuildInputs = [pkgs.alejandra];
            } ''
              cd ${nixFiles}
              mapfile -d "" files < <(find . -type f -name '*.nix' -print0)
              wait $!
              (( ''${#files[@]} > 0 ))
              alejandra --check "''${files[@]}"
              touch "$out"
            '';

          elo-comments =
            pkgs.runCommand "elo-comments" {
              nativeBuildInputs = [checkComments];
            } ''
              cd ${./.}
              mapfile -d "" tree < <(find . -type f -print0)
              wait $!
              elo-check-comments "''${tree[@]}"
              touch "$out"
            '';

          elo-ci-lint = let
            sources = pkgs.lib.fileset.toSource {
              root = ./.;
              fileset = pkgs.lib.fileset.unions [./.github/workflows ./.githooks ./ci/smoke-site.sh];
            };
          in
            pkgs.runCommand "elo-ci-lint" {
              nativeBuildInputs = [pkgs.actionlint pkgs.shellcheck];
            } ''
              cd ${sources}
              mapfile -d "" workflow_files < <(find .github/workflows ! -type d -print0)
              wait $!
              (( ''${#workflow_files[@]} > 0 ))
              actionlint -shellcheck "${pkgs.lib.getExe pkgs.shellcheck}" -- "''${workflow_files[@]}"
              mapfile -d "" hook_files < <(find .githooks ! -type d -print0)
              wait $!
              (( ''${#hook_files[@]} > 0 ))
              shellcheck --norc --shell=bash -- "''${hook_files[@]}" ci/smoke-site.sh
              touch "$out"
            '';

          elo-garimpo = let
            sources = pkgs.lib.fileset.toSource {
              root = ./.;
              fileset = pkgs.lib.fileset.unions [./garimpo.toml ./fuzz/Cargo.toml];
            };
            mockFuzz = pkgs.writeShellScript "mock-fuzz" ''
              set -euo pipefail
              work_corpus="$1"
              persistent_corpus="$2"
              shift 2
              seed_dir=""
              if [ "$#" -gt 0 ] && [[ "$1" != -* ]]; then
                seed_dir="$1"
                shift
              fi
              artifact_prefix=""
              budget=""
              for arg in "$@"; do
                case "$arg" in
                  -artifact_prefix=*) artifact_prefix="''${arg#-artifact_prefix=}" ;;
                  -max_total_time=*) budget="''${arg#-max_total_time=}" ;;
                esac
              done
              [ -n "$artifact_prefix" ]
              [ -n "$budget" ]
              if [ -n "''${MOCK_EXPECT_SEED:-}" ]; then
                [ "$seed_dir" = "$MOCK_EXPECT_SEED" ]
              fi
              if [ -n "''${MOCK_EXPECT_PERSISTENT:-}" ]; then
                [ -f "$persistent_corpus/$MOCK_EXPECT_PERSISTENT" ]
              fi
              if [ "''${MOCK_MODE:-normal}" = "normal" ]; then
                printf '%s' "''${MOCK_CORPUS_PAYLOAD:-seed-new}" > "$work_corpus/discovered-1"
                exit 0
              fi
              if [ "''${MOCK_MODE:-}" = "crash" ]; then
                printf 'thread main panicked at src/lib.rs:1:1\n'
                printf 'boom-input' > "''${artifact_prefix}crash-1234"
                printf 'kept-on-crash' > "$work_corpus/discovered-crash"
                exit 77
              fi
              if [ "''${MOCK_MODE:-}" = "sigterm" ]; then
                on_term() {
                  printf 'flushed-on-term' > "$work_corpus/discovered-term"
                  exit 143
                }
                trap on_term TERM
                printf 'ready\n' > "$MOCK_READY_FILE"
                for _ in $(seq 1 300); do
                  sleep 0.1
                done
                exit 1
              fi
              if [ "''${MOCK_MODE:-}" = "sigint" ]; then
                on_int() {
                  printf 'flushed-on-int' > "$work_corpus/discovered-int"
                  exit 130
                }
                trap on_int INT
                printf 'ready\n' > "$MOCK_READY_FILE"
                for _ in $(seq 1 300); do
                  sleep 0.1
                done
                exit 1
              fi
              exit 2
            '';
          in
            pkgs.runCommand "elo-garimpo" {
              nativeBuildInputs = [pkgs.coreutils pkgs.findutils pkgs.python3 garimpoJobRun fuzzEntrypoint];
            } ''
              python3 - ${sources}/fuzz/Cargo.toml ${sources}/garimpo.toml <<'PY'
              import sys
              import tomllib

              cargo_path, garimpo_path = sys.argv[1], sys.argv[2]
              with open(cargo_path, "rb") as f:
                  cargo = tomllib.load(f)
              with open(garimpo_path, "rb") as f:
                  garimpo = tomllib.load(f)

              expected_top = {"project", "triggers", "fuzz_targets"}
              assert set(garimpo) == expected_top, f"unexpected top-level keys in garimpo.toml: {sorted(garimpo)}"

              project = garimpo["project"]
              assert set(project) == {"slug", "repo_url", "default_branch", "description"}
              assert project["slug"] == "elo"
              assert project["repo_url"] == "https://github.com/lorenzolfm/elo"
              assert project["default_branch"] == "main"
              assert type(project["description"]) is str and project["description"].strip()

              triggers = garimpo["triggers"]
              assert set(triggers) == {"on_push", "on_pull_request", "branches"}
              assert triggers["on_push"] is False
              assert triggers["on_pull_request"] is False
              assert triggers["branches"] == ["main"]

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
              PY

              root="$(mktemp --directory)"
              data="$root/data"
              tmp="$root/tmp"
              seeds="$root/seeds"
              mkdir --parents "$data" "$tmp" "$seeds"
              printf 'seed-0' > "$seeds/s0"

              TMPDIR="$tmp" \
              GARIMPO_RUN_ID="run-1" \
              GARIMPO_PROJECT="elo" \
              GARIMPO_TARGET="frame" \
              GARIMPO_KIND="fuzz" \
              GARIMPO_COMMIT_SHA="a1b2c3d" \
              GARIMPO_DATA_DIR="$data" \
              GARIMPO_TIME_BUDGET_SECONDS="5" \
              GARIMPO_SEED_CORPUS_DIR="$seeds" \
              MOCK_EXPECT_SEED="$seeds" \
              MOCK_CORPUS_PAYLOAD="corpus-alpha" \
                garimpo-job-run ${mockFuzz} -max_len=4096 -timeout=30

              alpha_sha="$(printf 'corpus-alpha' | sha256sum | cut --delimiter=' ' --fields=1)"
              test -f "$data/projects/elo/corpus/frame/$alpha_sha"

              TMPDIR="$tmp" \
              GARIMPO_RUN_ID="run-2" \
              GARIMPO_PROJECT="elo" \
              GARIMPO_TARGET="frame" \
              GARIMPO_KIND="fuzz" \
              GARIMPO_COMMIT_REF="a1b2c3d" \
              GARIMPO_DATA_DIR="$data" \
              GARIMPO_TIME_BUDGET_SECONDS="5" \
              GARIMPO_SEED_CORPUS_DIR="$seeds" \
              MOCK_EXPECT_PERSISTENT="$alpha_sha" \
              MOCK_CORPUS_PAYLOAD="corpus-beta" \
                garimpo-job-run ${mockFuzz} -max_len=4096 -timeout=30

              beta_sha="$(printf 'corpus-beta' | sha256sum | cut --delimiter=' ' --fields=1)"
              test -f "$data/projects/elo/corpus/frame/$beta_sha"

              crash_status=0
              TMPDIR="$tmp" \
              GARIMPO_RUN_ID="run-crash" \
              GARIMPO_PROJECT="elo" \
              GARIMPO_TARGET="frame" \
              GARIMPO_KIND="fuzz" \
              GARIMPO_COMMIT_SHA="A1B2C3D" \
              GARIMPO_DATA_DIR="$data" \
              GARIMPO_TIME_BUDGET_SECONDS="5" \
              MOCK_MODE="crash" \
                garimpo-job-run ${mockFuzz} -max_len=4096 -timeout=30 || crash_status=$?
              test "$crash_status" -eq 77
              crash_sha="$(printf 'boom-input' | sha256sum | cut --delimiter=' ' --fields=1)"
              test -f "$data/projects/elo/crashes/run-crash/frame-a1b2c3d-panic-$crash_sha"
              kept_sha="$(printf 'kept-on-crash' | sha256sum | cut --delimiter=' ' --fields=1)"
              test -f "$data/projects/elo/corpus/frame/$kept_sha"

              ready_file="$root/ready"
              term_status=0
              TMPDIR="$tmp" \
              GARIMPO_RUN_ID="run-term" \
              GARIMPO_PROJECT="elo" \
              GARIMPO_TARGET="frame" \
              GARIMPO_KIND="fuzz" \
              GARIMPO_COMMIT_SHA="a1b2c3d" \
              GARIMPO_DATA_DIR="$data" \
              GARIMPO_TIME_BUDGET_SECONDS="30" \
              MOCK_MODE="sigterm" \
              MOCK_READY_FILE="$ready_file" \
                garimpo-job-run ${mockFuzz} &
              term_pid=$!
              for _ in $(seq 1 100); do
                test -f "$ready_file" && break
                sleep 0.05
              done
              test -f "$ready_file"
              kill -TERM "$term_pid"
              wait "$term_pid" || term_status=$?
              test "$term_status" -eq 143
              term_sha="$(printf 'flushed-on-term' | sha256sum | cut --delimiter=' ' --fields=1)"
              test -f "$data/projects/elo/corpus/frame/$term_sha"

              int_ready_file="$root/int-ready"
              int_status=0
              TMPDIR="$tmp" \
              GARIMPO_RUN_ID="run-int" \
              GARIMPO_PROJECT="elo" \
              GARIMPO_TARGET="frame" \
              GARIMPO_KIND="fuzz" \
              GARIMPO_COMMIT_SHA="a1b2c3d" \
              GARIMPO_DATA_DIR="$data" \
              GARIMPO_TIME_BUDGET_SECONDS="30" \
              MOCK_MODE="sigint" \
              MOCK_READY_FILE="$int_ready_file" \
                env --default-signal=INT -- garimpo-job-run ${mockFuzz} &
              int_pid=$!
              for _ in $(seq 1 100); do
                test -f "$int_ready_file" && break
                sleep 0.05
              done
              test -f "$int_ready_file"
              kill -INT "$int_pid"
              wait "$int_pid" || int_status=$?
              test "$int_status" -eq 130
              int_sha="$(printf 'flushed-on-int' | sha256sum | cut --delimiter=' ' --fields=1)"
              test -f "$data/projects/elo/corpus/frame/$int_sha"

              TMPDIR="$tmp" \
              GARIMPO_RUN_ID="run-entry" \
              GARIMPO_PROJECT="elo" \
              GARIMPO_TARGET="frame" \
              GARIMPO_KIND="fuzz" \
              GARIMPO_COMMIT_SHA="a1b2c3d" \
              GARIMPO_DATA_DIR="$data" \
              GARIMPO_TIME_BUDGET_SECONDS="5" \
              MOCK_CORPUS_PAYLOAD="corpus-entry" \
                elo-fuzz-entrypoint ${mockFuzz} -max_len=4096 -timeout=30
              entry_sha="$(printf 'corpus-entry' | sha256sum | cut --delimiter=' ' --fields=1)"
              test -f "$data/projects/elo/corpus/frame/$entry_sha"

              bad_data="$root/bad-data"
              mkdir --parents "$bad_data"
              ln --symbolic "$seeds" "$root/seed-link"
              ln --symbolic "$bad_data" "$root/data-link"
              printf 'not-a-dir' > "$root/seed-file"
              bad_status=0
              TMPDIR="$tmp" \
              GARIMPO_RUN_ID="run-bad" \
              GARIMPO_PROJECT="elo" \
              GARIMPO_TARGET="frame" \
              GARIMPO_KIND="fuzz" \
              GARIMPO_COMMIT_SHA="a1b2c3d" \
              GARIMPO_DATA_DIR="$bad_data" \
              GARIMPO_TIME_BUDGET_SECONDS="5" \
              GARIMPO_SEED_CORPUS_DIR="$root/seed-link" \
                garimpo-job-run ${mockFuzz} >/dev/null 2>&1 || bad_status=$?
              test "$bad_status" -eq 64
              data_link_status=0
              TMPDIR="$tmp" \
              GARIMPO_RUN_ID="run-bad" \
              GARIMPO_PROJECT="elo" \
              GARIMPO_TARGET="frame" \
              GARIMPO_KIND="fuzz" \
              GARIMPO_COMMIT_SHA="a1b2c3d" \
              GARIMPO_DATA_DIR="$root/data-link" \
              GARIMPO_TIME_BUDGET_SECONDS="5" \
                garimpo-job-run ${mockFuzz} >/dev/null 2>&1 || data_link_status=$?
              test "$data_link_status" -eq 64
              seed_file_status=0
              TMPDIR="$tmp" \
              GARIMPO_RUN_ID="run-bad" \
              GARIMPO_PROJECT="elo" \
              GARIMPO_TARGET="frame" \
              GARIMPO_KIND="fuzz" \
              GARIMPO_COMMIT_SHA="a1b2c3d" \
              GARIMPO_DATA_DIR="$bad_data" \
              GARIMPO_TIME_BUDGET_SECONDS="5" \
              GARIMPO_SEED_CORPUS_DIR="$root/seed-file" \
                garimpo-job-run ${mockFuzz} >/dev/null 2>&1 || seed_file_status=$?
              test "$seed_file_status" -eq 64
              seed_overlap_status=0
              TMPDIR="$tmp" \
              GARIMPO_RUN_ID="run-bad" \
              GARIMPO_PROJECT="elo" \
              GARIMPO_TARGET="frame" \
              GARIMPO_KIND="fuzz" \
              GARIMPO_COMMIT_SHA="a1b2c3d" \
              GARIMPO_DATA_DIR="$bad_data" \
              GARIMPO_TIME_BUDGET_SECONDS="5" \
              GARIMPO_SEED_CORPUS_DIR="$tmp" \
                garimpo-job-run ${mockFuzz} >/dev/null 2>&1 || seed_overlap_status=$?
              test "$seed_overlap_status" -eq 64
              override_status=0
              TMPDIR="$tmp" \
              GARIMPO_RUN_ID="run-bad" \
              GARIMPO_PROJECT="elo" \
              GARIMPO_TARGET="frame" \
              GARIMPO_KIND="fuzz" \
              GARIMPO_COMMIT_SHA="a1b2c3d" \
              GARIMPO_DATA_DIR="$bad_data" \
              GARIMPO_TIME_BUDGET_SECONDS="5" \
                garimpo-job-run ${mockFuzz} -max_total_time=1 >/dev/null 2>&1 || override_status=$?
              test "$override_status" -eq 64
              test "$(find "$bad_data" -mindepth 1 | wc --lines)" -eq 0

              touch "$out"
            '';
        };

        elo-fuzz = craneLib.mkCargoDerivation (commonArgs
          // {
            src = fuzzSrc;
            pnameSuffix = "-fuzz";
            cargoArtifacts = null;
            doInstallCargoArtifacts = false;
            cargoVendorDir = craneLib.vendorMultipleCargoDeps {
              cargoLockList = [./Cargo.lock ./fuzz/Cargo.lock];
            };
            nativeBuildInputs = [pkgs.cargo-fuzz];
            __darwinAllowLocalNetworking = true;
            buildPhaseCargoCommand = ''
              cargo fmt --manifest-path fuzz/Cargo.toml --check
              RUSTFLAGS="--cfg fuzzing" cargo clippy --locked --all-targets -- --deny warnings
              RUSTFLAGS="--cfg fuzzing" cargo clippy --manifest-path fuzz/Cargo.toml \
                --locked -- --deny warnings

              fail() { echo "elo-fuzz: $1" >&2; exit 1; }

              corpus_size="$(du --summarize --bytes fuzz/corpus | cut --fields=1)"
              test "$corpus_size" -le 1048576 || fail "the corpus is $corpus_size bytes, above 1 MiB"

              long_seeds="$(find fuzz/corpus -type f -size +4096c)"
              test -z "$long_seeds" || fail "these seeds are above 4096 bytes: $long_seeds"

              packages() { sed --quiet '/^name = /{N;s/\n/ /;p}' "$1" | sort; }
              test -n "$(packages Cargo.lock)" || fail "found no packages in Cargo.lock"
              comm -23 <(packages Cargo.lock) <(packages fuzz/Cargo.lock) | tee only-in-root
              test ! -s only-in-root || fail "fuzz/Cargo.lock does not have the packages above"

              targets="$(cargo fuzz list)"
              test -n "$targets" || fail "found no fuzz targets"

              test "$(ls fuzz/corpus | sort)" = "$(sort <<< "$targets")" \
                || fail "the corpus directories are not the targets"
              test "$(ls fuzz/fuzz_targets | sed 's/\.rs$//' | sort)" = "$(sort <<< "$targets")" \
                || fail "the files in fuzz_targets are not the targets"
              manifest="$(packages fuzz/Cargo.toml)"
              for target in $targets; do
                grep --fixed-strings --line-regexp --quiet \
                  "name = \"$target\" path = \"fuzz_targets/$target.rs\"" <<< "$manifest" \
                  || fail "target $target does not build fuzz_targets/$target.rs"
                grep --fixed-strings --quiet "elo::fuzz::$target(data)" "fuzz/fuzz_targets/$target.rs" \
                  || fail "fuzz_targets/$target.rs does not call elo::fuzz::$target"
              done

              for target in $targets; do
                test -n "$(ls --almost-all "fuzz/corpus/$target")" || fail "target $target has no corpus"
                cargo fuzz run --sanitizer none "$target" -- -runs=0
              done

              RUSTFLAGS="--cfg fuzzing" cargo test --locked --lib
            '';
            installPhaseCommand = ''
              mkdir --parents "$out/targets"
              cp --recursive fuzz/corpus "$out/corpus"
              for target in $(cargo fuzz list); do
                cp fuzz/target/*/release/"$target" "$out/targets/"
              done
            '';
          });

        fuzzSession = pkgs.writeShellApplication {
          name = "session";
          runtimeInputs = [pkgs.coreutils pkgs.gnugrep];
          text = builtins.readFile ./fuzz/session.sh;
        };

        garimpoJobRun = pkgs.writeShellApplication {
          name = "garimpo-job-run";
          runtimeInputs = [pkgs.coreutils pkgs.findutils pkgs.gnugrep];
          excludeShellChecks = ["SC2329"];
          text = builtins.readFile ./fuzz/garimpo-job-run.sh;
        };

        fuzzEntrypoint = pkgs.writeShellApplication {
          name = "elo-fuzz-entrypoint";
          runtimeInputs = [fuzzSession garimpoJobRun];
          text = builtins.readFile ./fuzz/entrypoint.sh;
        };

        fuzzTargets = let
          kept = [pkgs.stdenv.cc.libc.out pkgs.stdenv.cc.cc.lib];
        in
          pkgs.runCommand "elo-fuzz-targets" {
            nativeBuildInputs = [pkgs.removeReferencesTo];
            allowedReferences = kept;
          } ''
            cp --recursive --no-preserve=mode ${elo-fuzz} "$out"
            chmod +x "$out"/targets/*
            for path in $(grep --binary-files=text --only-matching --no-filename --extended-regexp \
              "$NIX_STORE/[0-9a-z]{32}-[^/[:cntrl:]]*" "$out"/targets/* | sort --unique); do
              case " ${toString kept} " in
                *" $path "*) ;;
                *) remove-references-to -t "$path" "$out"/targets/* ;;
              esac
            done

            for target in "$out"/targets/*; do
              "$target" -help=1 2>&1 | tail --lines=1
            done
            test -x "$out/targets/compact_size"
            test -x "$out/targets/machines"
          '';

        elo-fuzz-image = pkgs.dockerTools.buildLayeredImage {
          name = "elo-fuzz";
          tag = "local";
          contents = [fuzzTargets fuzzSession garimpoJobRun];
          extraCommands = ''
            rm --recursive --force corpus
            cp --recursive --dereference --no-preserve=mode ${fuzzTargets}/corpus corpus
            mkdir --parents data tmp
            chmod 1777 tmp
          '';
          config = {
            Entrypoint = ["${pkgs.lib.getExe fuzzEntrypoint}"];
            User = "65532:65532";
            Env = [
              "PATH=/bin"
              "ELO_COMMIT=${inputs.self.rev or "dirty"}"
              "RUST_BACKTRACE=1"
            ];
            Labels = {
              "org.opencontainers.image.source" = "https://github.com/lorenzolfm/elo";
              "org.opencontainers.image.revision" = inputs.self.rev or "dirty";
            };
          };
        };

        elo-image = pkgs.dockerTools.buildLayeredImage {
          name = "elo";
          tag = "local";
          config = {
            Entrypoint = ["${pkgs.lib.getExe elo}"];
            User = "65534:65534";
            Env = ["RUST_BACKTRACE=1"];
            Labels = {
              "org.opencontainers.image.source" = "https://github.com/lorenzolfm/elo";
              "org.opencontainers.image.revision" = inputs.self.rev or "dirty";
            };
          };
        };

        prGates =
          portableGates
          // pkgs.lib.optionalAttrs pkgs.stdenv.hostPlatform.isLinux {
            inherit elo-image;
          };
      in {
        _module.args.pkgs = import nixpkgs {
          inherit system;
          overlays = [(import rust-overlay)];
        };

        checks =
          prGates
          // pkgs.lib.optionalAttrs (system == "x86_64-linux") {
            inherit elo-fuzz elo-fuzz-image;
            elo-site = pkgs.callPackage ./ci/site.nix {};
          };

        packages =
          prGates
          // {
            default = elo;
            inherit elo-fuzz;
          }
          // pkgs.lib.optionalAttrs pkgs.stdenv.hostPlatform.isLinux {
            inherit elo-fuzz-image;
          };

        apps.default = {
          type = "app";
          program = "${pkgs.lib.getExe elo}";
          meta.description = "A Bitcoin node daemon";
        };

        devShells.default = craneLibDev.devShell {
          packages = [
            pkgs.actionlint
            pkgs.alejandra
            pkgs.ast-grep
            pkgs.cargo-audit
            pkgs.cargo-fuzz
            pkgs.cargo-mutants
            pkgs.cargo-nextest
            pkgs.shellcheck
            checkComments
          ];
          BITCOIND = bitcoind;
          BITCOIN_CLI = bitcoinCli;
          shellHook = ''
            if [ -z "''${CI:-}" ] && command -v git >/dev/null 2>&1 \
              && [ "$(git rev-parse --is-inside-work-tree 2>/dev/null)" = true ] \
              && [ -x "$(git rev-parse --show-toplevel)/.githooks/pre-commit" ] \
              && [ -z "$(git config core.hooksPath)" ] \
              && [ -z "$(find -L "$(git rev-parse --git-path hooks)" -maxdepth 1 -type f -perm -u+x ! -name '*.sample' 2>/dev/null)" ]; then
              git config --local core.hooksPath .githooks
            fi
          '';
        };

        devShells.mutants = craneLibMutants.devShell {
          packages = [
            pkgs.cargo-mutants
            pkgs.cargo-nextest
          ];
          BITCOIND = bitcoind;
          BITCOIN_CLI = bitcoinCli;
        };

        formatter = pkgs.alejandra;
      };
    };
}
