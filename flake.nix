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

        sources = import ./ci/files.nix {inherit (pkgs) lib;};

        revision = inputs.self.rev or "dirty";
        revisionOfChecks = "0123456789abcdef0123456789abcdef01234567";

        commonArgs = {
          src = sources.elo;
          strictDeps = true;
        };

        bitcoind = pkgs.lib.getExe' pkgs.bitcoind "bitcoind";
        bitcoinCli = pkgs.lib.getExe' pkgs.bitcoind "bitcoin-cli";

        comments = ./.config/ast-grep/comments;
        commentGlobs = {
          rust = ["*.rs"];
          nix = ["*.nix"];
          bash = ["*.sh" ".envrc" ".gitignore" "pre-commit" "default.conf"];
          yaml = ["*.yml" "*.yaml"];
          toml = ["*.toml"];
          html = ["*.html" "*.svg"];
          css = ["*.css"];
          javascript = ["*.js"];
          python = ["*.py"];
          dockerfile = ["Dockerfile"];
        };
        commentFree = ["./Cargo.lock" "./fuzz/Cargo.lock" "./flake.lock" "./README.md" "./AGENTS.md" "./docs/reference.md" "./fuzz/corpus/*" "./data/ip_asn.dat" "./tests/fixtures/format3/*" "./tests/fixtures/format4/*" "./tests/fixtures/format5/*" "./site/fonts/*.woff2" "./site/fonts/*-OFL.txt" "./site/share.jpg" "./site/stills/*.webp"];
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
            test "$(unread ./a.rs ./a/.envrc ./Cargo.lock ./fuzz/corpus/a/b ./a.rb ./a/Cargo.lock)" \
              = "$(printf '%s\n' ./a.rb ./a/Cargo.lock)"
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

        linkDependencies = {
          doInstallCargoArtifacts = false;
          postInstall = ''
            ln --symbolic "$cargoArtifacts" "$out/dependencies"
          '';
        };

        elo = craneLib.buildPackage (commonArgs
          // {
            inherit cargoArtifacts;

            doCheck = false;

            meta = {
              description = "A Bitcoin node daemon";
              homepage = "https://github.com/lorenzolfm/elo";
              mainProgram = "elo";
              platforms = pkgs.lib.platforms.linux;
            };
          });

        testsOfDocsFilter = "binary(=readme) + binary(=site)";

        testsOfCode = craneLib.cargoNextest (devArgs
          // linkDependencies
          // {
            src = sources.elo-test;
            BITCOIND = bitcoind;
            BITCOIN_CLI = bitcoinCli;
            cargoNextestExtraArgs = "--filterset 'not (${testsOfDocsFilter})'";
            preCheck = ''
              minimum=8
              threads="$(nproc)"
              limit="''${NIX_BUILD_CORES:-0}"
              if (( limit > 0 )); then
                limit="$(( limit > minimum ? limit : minimum ))"
                threads="$(( limit < threads ? limit : threads ))"
              fi
              export NEXTEST_TEST_THREADS="$threads"
              echo "elo-test: NIX_BUILD_CORES=''${NIX_BUILD_CORES:-} nproc=$(nproc) test threads=$NEXTEST_TEST_THREADS"
            '';
            postCheck = ''
              cargo nextest archive --cargo-profile "$CARGO_PROFILE" --filterset '${testsOfDocsFilter}' \
                --archive-file "$out/tests-of-docs.tar.zst"
            '';
          });

        inherit
          (import ./ci/lint.nix {
            inherit checkComments craneLib pkgs sources;
          })
          alone
          elo-lint
          ;

        inherit
          (import ./ci/sync-bench.nix {
            inherit bitcoinCli bitcoind elo pkgs;
            smokeSrc = sources.elo-sync-bench-smoke;
            src = sources.sync-bench;
          })
          elo-sync-bench-smoke
          sync-bench
          ;

        prGates = {
          inherit elo-lint elo-sync-bench-smoke;

          elo-clippy = craneLib.cargoClippy (commonArgs
            // linkDependencies
            // {
              src = sources.elo-clippy;
              inherit cargoArtifacts;
              cargoClippyExtraArgs = "--all-targets -- --deny warnings";
            });

          elo-test =
            pkgs.runCommand "elo-test" {
              nativeBuildInputs = [pkgs.cargo-nextest];
              NEXTEST_SHOW_PROGRESS = "counter";
            } ''
              cp --recursive --no-preserve=mode ${sources.elo-test-docs} workspace
              cargo-nextest nextest run --archive-file ${testsOfCode}/tests-of-docs.tar.zst \
                --workspace-remap workspace
              mkdir "$out"
              ln --symbolic ${testsOfCode} "$out/tests-of-code"
            '';

          elo-garimpo-run = let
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
                chmod 0666 "$work_corpus/discovered-crash"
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
            mockMutants = pkgs.writeShellScript "mock-mutants" ''
              set -euo pipefail
              out_dir=""
              expect_output=0
              past_dd=0
              args_seen=""
              for arg in "$@"; do
                if [ "$past_dd" -eq 1 ]; then
                  args_seen="''${args_seen} ''${arg}"
                  continue
                fi
                if [ "$expect_output" -eq 1 ]; then
                  out_dir="$arg"
                  expect_output=0
                  continue
                fi
                case "$arg" in
                  --) past_dd=1; args_seen="''${args_seen} --" ;;
                  --output) expect_output=1 ;;
                  --output=*) out_dir="''${arg#--output=}" ;;
                  *) args_seen="''${args_seen} ''${arg}" ;;
                esac
              done
              [ -n "$out_dir" ]
              if [ -n "''${MOCK_ARGS_LOG:-}" ]; then
                printf 'out=%s\nargs=%s\n' "$out_dir" "$args_seen" > "$MOCK_ARGS_LOG"
              fi
              case "''${MOCK_MODE:-nested}" in
                nested)
                  mkdir --parents "$out_dir/mutants.out/diff/a/b/c"
                  printf 'deep diff\n' > "$out_dir/mutants.out/diff/a/b/c/deep.diff"
                  printf '[{}]\n' > "$out_dir/mutants.out/mutants.json"
                  printf '{"outcomes":[{"scenario":"Baseline","summary":"Success"}]}\n' \
                    > "$out_dir/mutants.out/outcomes.json"
                  printf -- '--- a/src/lib.rs\n+++ b/src/lib.rs\n' \
                    > "$out_dir/mutants.out/diff/0001.diff"
                  printf 'src/lib.rs:10: missed\n' > "$out_dir/mutants.out/missed.txt"
                  chmod 0666 "$out_dir/mutants.out/missed.txt"
                  exit 2
                  ;;
                flat)
                  mkdir --parents "$out_dir/diff"
                  printf '{"outcomes":[]}\n' > "$out_dir/outcomes.json"
                  printf -- '--- flat\n' > "$out_dir/diff/0002.diff"
                  printf -- '--- top\n' > "$out_dir/top.diff"
                  printf -- '--- hidden\n' > "$out_dir/.hidden.diff"
                  exit 0
                  ;;
                symlink)
                  mkdir --parents "$out_dir/mutants.out"
                  ln --symbolic "$MOCK_SYMLINK_TARGET" "$out_dir/mutants.out/outcomes.json"
                  exit 0
                  ;;
                dangling-symlink)
                  mkdir --parents "$out_dir/mutants.out"
                  ln --symbolic "$out_dir/does-not-exist" "$out_dir/mutants.out/outcomes.json"
                  printf '{"outcomes":[]}\n' > "$out_dir/outcomes.json"
                  exit 0
                  ;;
                non-regular)
                  mkdir --parents "$out_dir/mutants.out/outcomes.json"
                  exit 0
                  ;;
                sigterm)
                  on_term() {
                    mkdir --parents "$out_dir/mutants.out"
                    printf '{"outcomes":[{"scenario":"Baseline","summary":"Success"}]}\n' \
                      > "$out_dir/mutants.out/outcomes.json"
                    exit 143
                  }
                  trap on_term TERM
                  printf 'ready\n' > "$MOCK_READY_FILE"
                  for _ in $(seq 1 300); do
                    sleep 0.1
                  done
                  exit 1
                  ;;
                sigint)
                  on_int() {
                    mkdir --parents "$out_dir/mutants.out"
                    printf '{"outcomes":[{"scenario":"Baseline","summary":"Success"}]}\n' \
                      > "$out_dir/mutants.out/outcomes.json"
                    exit 130
                  }
                  trap on_int INT
                  printf 'ready\n' > "$MOCK_READY_FILE"
                  for _ in $(seq 1 300); do
                    sleep 0.1
                  done
                  exit 1
                  ;;
                *)
                  exit 99
                  ;;
              esac
            '';
            mockCargo = pkgs.writeShellScriptBin "cargo" ''
              set -euo pipefail
              if [ "$1" != "mutants" ]; then
                exit 98
              fi
              shift
              exec ${mockMutants} "$@"
            '';
            mockCargoMutants = pkgs.writeShellScriptBin "cargo-mutants" ''
              set -euo pipefail
              if [ "$1" != "mutants" ]; then
                exit 98
              fi
              shift
              exec ${mockMutants} "$@"
            '';
          in
            pkgs.runCommand "elo-garimpo-run" {
              passthru = {inherit mockFuzz mockMutants;};
              nativeBuildInputs = [pkgs.coreutils pkgs.findutils garimpoJobRun fuzzEntrypoint];
            } ''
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

              for invalid_uid in 0 01 1:rwx 4294967295 10000000000; do
                status=0
                TMPDIR="$tmp" GARIMPO_DATA_DIR="$data" GARIMPO_RUN_ID=invalid-uid \
                GARIMPO_PROJECT=elo GARIMPO_TARGET=frame GARIMPO_KIND=fuzz \
                GARIMPO_COMMIT_SHA=a1b2c3d GARIMPO_TIME_BUDGET_SECONDS=5 \
                GARIMPO_WORKER_UID="$invalid_uid" \
                  garimpo-job-run ${mockFuzz} >/dev/null 2>&1 || status=$?
                test "$status" -eq 64
              done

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

              mut_status=0
              mut_args_log="$root/mut-args.log"
              TMPDIR="$tmp" \
              GARIMPO_RUN_ID="mut-1" \
              GARIMPO_PROJECT="elo" \
              GARIMPO_TARGET="elo-mutants" \
              GARIMPO_KIND="mutation" \
              GARIMPO_COMMIT_SHA="main" \
              GARIMPO_DATA_DIR="$data" \
              MOCK_MODE="nested" \
              MOCK_ARGS_LOG="$mut_args_log" \
                garimpo-job-run ${mockCargo}/bin/cargo mutants --package elo --jobs 2 || mut_status=$?
              test "$mut_status" -eq 2
              mapfile -t mut_args_lines < "$mut_args_log"
              test "''${#mut_args_lines[@]}" -eq 2
              case "''${mut_args_lines[0]}" in
                "out=$tmp/garimpo-run."*"/mutants-out") ;;
                *) exit 1 ;;
              esac
              test "''${mut_args_lines[1]}" = "args= --package elo --jobs 2"
              test -f "$data/projects/elo/reports/mut-1/mutants.json"
              test -f "$data/projects/elo/reports/mut-1/outcomes.json"
              test -f "$data/projects/elo/reports/mut-1/missed.txt"
              test -f "$data/projects/elo/reports/mut-1/diff/0001.diff"

              mkdir --parents "$root/outside/b/c" "$data/projects/elo/reports/mut-link/diff"
              ln --symbolic "$root/outside" "$data/projects/elo/reports/mut-link/diff/a"
              status=0
              TMPDIR="$tmp" GARIMPO_DATA_DIR="$data" GARIMPO_RUN_ID=mut-link \
              GARIMPO_PROJECT=elo GARIMPO_TARGET=elo-mutants GARIMPO_KIND=mutation \
              GARIMPO_COMMIT_SHA=main MOCK_MODE=nested \
                garimpo-job-run ${mockMutants} >/dev/null 2>&1 || status=$?
              test "$status" -eq 1
              test ! -e "$root/outside/b/c/deep.diff"

              mut_direct_status=0
              mut_direct_args_log="$root/mut-direct-args.log"
              TMPDIR="$tmp" \
              GARIMPO_RUN_ID="mut-direct" \
              GARIMPO_PROJECT="elo" \
              GARIMPO_TARGET="elo-mutants" \
              GARIMPO_KIND="mutation" \
              GARIMPO_COMMIT_SHA="main" \
              GARIMPO_DATA_DIR="$data" \
              MOCK_MODE="nested" \
              MOCK_ARGS_LOG="$mut_direct_args_log" \
                garimpo-job-run ${mockCargoMutants}/bin/cargo-mutants mutants --package elo --jobs 2 || mut_direct_status=$?
              test "$mut_direct_status" -eq 2
              mapfile -t mut_direct_lines < "$mut_direct_args_log"
              test "''${#mut_direct_lines[@]}" -eq 2
              test "''${mut_direct_lines[1]}" = "args= --package elo --jobs 2"
              test -f "$data/projects/elo/reports/mut-direct/outcomes.json"

              TMPDIR="$tmp" \
              GARIMPO_RUN_ID="mut-flat" \
              GARIMPO_PROJECT="elo" \
              GARIMPO_TARGET="elo-mutants" \
              GARIMPO_KIND="mutation" \
              GARIMPO_COMMIT_SHA="a1b2c3d" \
              GARIMPO_DATA_DIR="$data" \
              MOCK_MODE="flat" \
                garimpo-job-run ${mockMutants} -- --output /ignored-after-dd
              test -f "$data/projects/elo/reports/mut-flat/outcomes.json"
              test -f "$data/projects/elo/reports/mut-flat/diff/0002.diff"
              test -f "$data/projects/elo/reports/mut-flat/top.diff"
              test ! -e "$data/projects/elo/reports/mut-flat/.hidden.diff"

              mut_ready="$root/mut-term-ready"
              mut_term_status=0
              TMPDIR="$tmp" \
              GARIMPO_RUN_ID="mut-term" \
              GARIMPO_PROJECT="elo" \
              GARIMPO_TARGET="elo-mutants" \
              GARIMPO_KIND="mutation" \
              GARIMPO_COMMIT_SHA="a1b2c3d" \
              GARIMPO_DATA_DIR="$data" \
              MOCK_MODE="sigterm" \
              MOCK_READY_FILE="$mut_ready" \
                garimpo-job-run ${mockMutants} &
              mut_term_pid=$!
              for _ in $(seq 1 100); do
                test -f "$mut_ready" && break
                sleep 0.05
              done
              test -f "$mut_ready"
              kill -TERM "$mut_term_pid"
              wait "$mut_term_pid" || mut_term_status=$?
              test "$mut_term_status" -eq 143
              test -f "$data/projects/elo/reports/mut-term/outcomes.json"

              mut_int_ready="$root/mut-int-ready"
              mut_int_status=0
              TMPDIR="$tmp" \
              GARIMPO_RUN_ID="mut-int" \
              GARIMPO_PROJECT="elo" \
              GARIMPO_TARGET="elo-mutants" \
              GARIMPO_KIND="mutation" \
              GARIMPO_COMMIT_SHA="a1b2c3d" \
              GARIMPO_DATA_DIR="$data" \
              MOCK_MODE="sigint" \
              MOCK_READY_FILE="$mut_int_ready" \
                env --default-signal=INT -- garimpo-job-run ${mockMutants} &
              mut_int_pid=$!
              for _ in $(seq 1 100); do
                test -f "$mut_int_ready" && break
                sleep 0.05
              done
              test -f "$mut_int_ready"
              kill -INT "$mut_int_pid"
              wait "$mut_int_pid" || mut_int_status=$?
              test "$mut_int_status" -eq 130
              test -f "$data/projects/elo/reports/mut-int/outcomes.json"

              mut_symlink_status=0
              printf 'secret' > "$root/secret-file"
              TMPDIR="$tmp" \
              GARIMPO_RUN_ID="mut-sym" \
              GARIMPO_PROJECT="elo" \
              GARIMPO_TARGET="elo-mutants" \
              GARIMPO_KIND="mutation" \
              GARIMPO_COMMIT_SHA="a1b2c3d" \
              GARIMPO_DATA_DIR="$data" \
              MOCK_MODE="symlink" \
              MOCK_SYMLINK_TARGET="$root/secret-file" \
                garimpo-job-run ${mockMutants} >/dev/null 2>&1 || mut_symlink_status=$?
              test "$mut_symlink_status" -eq 1
              test ! -e "$data/projects/elo/reports/mut-sym/outcomes.json"

              mut_dangling_status=0
              TMPDIR="$tmp" \
              GARIMPO_RUN_ID="mut-dangling" \
              GARIMPO_PROJECT="elo" \
              GARIMPO_TARGET="elo-mutants" \
              GARIMPO_KIND="mutation" \
              GARIMPO_COMMIT_SHA="a1b2c3d" \
              GARIMPO_DATA_DIR="$data" \
              MOCK_MODE="dangling-symlink" \
                garimpo-job-run ${mockMutants} >/dev/null 2>&1 || mut_dangling_status=$?
              test "$mut_dangling_status" -eq 1
              test ! -e "$data/projects/elo/reports/mut-dangling/outcomes.json"

              mut_nonregular_status=0
              TMPDIR="$tmp" \
              GARIMPO_RUN_ID="mut-nonreg" \
              GARIMPO_PROJECT="elo" \
              GARIMPO_TARGET="elo-mutants" \
              GARIMPO_KIND="mutation" \
              GARIMPO_COMMIT_SHA="a1b2c3d" \
              GARIMPO_DATA_DIR="$data" \
              MOCK_MODE="non-regular" \
                garimpo-job-run ${mockMutants} >/dev/null 2>&1 || mut_nonregular_status=$?
              test "$mut_nonregular_status" -eq 1
              test ! -e "$data/projects/elo/reports/mut-nonreg/outcomes.json"

              mut_override_status=0
              TMPDIR="$tmp" \
              GARIMPO_RUN_ID="run-bad" \
              GARIMPO_PROJECT="elo" \
              GARIMPO_TARGET="elo-mutants" \
              GARIMPO_KIND="mutation" \
              GARIMPO_COMMIT_SHA="a1b2c3d" \
              GARIMPO_DATA_DIR="$bad_data" \
                garimpo-job-run ${mockCargo}/bin/cargo mutants --output /tmp/other >/dev/null 2>&1 || mut_override_status=$?
              test "$mut_override_status" -eq 64
              mut_short_override_status=0
              TMPDIR="$tmp" \
              GARIMPO_RUN_ID="run-bad" \
              GARIMPO_PROJECT="elo" \
              GARIMPO_TARGET="elo-mutants" \
              GARIMPO_KIND="mutation" \
              GARIMPO_COMMIT_SHA="a1b2c3d" \
              GARIMPO_DATA_DIR="$bad_data" \
                garimpo-job-run ${mockMutants} -o /tmp/other >/dev/null 2>&1 || mut_short_override_status=$?
              test "$mut_short_override_status" -eq 64
              mut_combined_override_status=0
              TMPDIR="$tmp" \
              GARIMPO_RUN_ID="run-bad" \
              GARIMPO_PROJECT="elo" \
              GARIMPO_TARGET="elo-mutants" \
              GARIMPO_KIND="mutation" \
              GARIMPO_COMMIT_SHA="a1b2c3d" \
              GARIMPO_DATA_DIR="$bad_data" \
                garimpo-job-run ${mockCargo}/bin/cargo mutants -vo /tmp/other >/dev/null 2>&1 || mut_combined_override_status=$?
              test "$mut_combined_override_status" -eq 64
              bad_kind_status=0
              TMPDIR="$tmp" \
              GARIMPO_RUN_ID="run-bad" \
              GARIMPO_PROJECT="elo" \
              GARIMPO_TARGET="elo-mutants" \
              GARIMPO_KIND="unknown" \
              GARIMPO_COMMIT_SHA="a1b2c3d" \
              GARIMPO_DATA_DIR="$bad_data" \
                garimpo-job-run ${mockMutants} >/dev/null 2>&1 || bad_kind_status=$?
              test "$bad_kind_status" -eq 64
              test "$(find "$bad_data" -mindepth 1 | wc --lines)" -eq 0

              touch "$out"
            '';
        };

        fuzzSession = pkgs.writeShellApplication {
          name = "session";
          runtimeInputs = [pkgs.coreutils pkgs.gnugrep];
          text = builtins.readFile ./fuzz/session.sh;
        };

        garimpoJobRun = pkgs.writeShellApplication {
          name = "garimpo-job-run";
          runtimeInputs = [pkgs.acl pkgs.coreutils pkgs.findutils pkgs.gnugrep];
          excludeShellChecks = ["SC2329"];
          text = builtins.readFile ./fuzz/garimpo-job-run.sh;
        };

        fuzzEntrypoint = pkgs.writeShellApplication {
          name = "elo-fuzz-entrypoint";
          runtimeInputs = [fuzzSession garimpoJobRun];
          text = builtins.readFile ./fuzz/entrypoint.sh;
        };

        batchImage = import ./ci/batch.nix {
          inherit pkgs revision revisionOfChecks;
          inherit (prGates.elo-garimpo-run) mockFuzz mockMutants;
        };

        inherit
          (import ./ci/fuzz.nix {
            inherit batchImage craneLib fuzzEntrypoint fuzzSession garimpoJobRun pkgs;
            src = sources.elo-fuzz;
          })
          elo-fuzz
          elo-fuzz-image
          ;

        elo-mutants-image = import ./ci/mutants.nix {
          inherit batchImage bitcoinCli bitcoind craneLib garimpoJobRun pkgs;
          src = sources.elo-mutants;
        };

        imageOf = revision:
          pkgs.dockerTools.buildLayeredImage {
            name = "elo";
            tag = "local";
            config = {
              Entrypoint = ["${pkgs.lib.getExe elo}"];
              User = "65534:65534";
              Env = ["RUST_BACKTRACE=1"];
              Labels = {
                "org.opencontainers.image.source" = "https://github.com/lorenzolfm/elo";
                "org.opencontainers.image.revision" = revision;
              };
            };
          };

        elo-image = imageOf revision;

        deployOf = image: pkgs.callPackage ./ci/deploy.nix {inherit checks image;};

        platformChecks =
          if system == "x86_64-linux"
          then {
            elo-image-smoke = pkgs.callPackage ./ci/image.nix {
              inherit bitcoind deployOf elo;
              image = imageOf revisionOfChecks;
              revision = revisionOfChecks;
            };
            elo-site = pkgs.callPackage ./ci/site.nix {};
          }
          else {
            inherit elo;
            elo-image = imageOf revisionOfChecks;
          };

        batchImages = [elo-fuzz-image elo-mutants-image];

        checks =
          builtins.deepSeq (map (image: [image.check.drvPath] ++ pkgs.lib.optional (system == "x86_64-linux") image.publish.drvPath) batchImages)
          (prGates // platformChecks);
      in {
        _module.args.pkgs = import nixpkgs {
          inherit system;
          overlays = [(import rust-overlay)];
        };

        inherit checks;

        packages =
          alone
          // prGates
          // {
            inherit elo elo-fuzz elo-fuzz-image elo-image elo-mutants-image sync-bench;
            default = elo;
          }
          // pkgs.lib.optionalAttrs (system == "x86_64-linux") {deploy = deployOf elo-image;};

        apps = {
          default = {
            type = "app";
            program = "${pkgs.lib.getExe elo}";
            meta.description = "A Bitcoin node daemon";
          };
          sync-bench = {
            type = "app";
            program = "${pkgs.lib.getExe sync-bench}";
            meta.description = "Benchmark elo and bitcoind syncing from one local peer";
          };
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
