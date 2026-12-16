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
          contents = [fuzzTargets fuzzSession];
          config = {
            Entrypoint = ["${pkgs.lib.getExe fuzzSession}"];
            User = "65534:65534";
            Env = [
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
