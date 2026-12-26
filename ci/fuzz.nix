{
  craneLib,
  fuzzEntrypoint,
  fuzzSession,
  garimpoJobRun,
  pkgs,
  revision,
  revisionOfChecks,
  src,
}: let
  fuzzVendorDir = craneLib.vendorMultipleCargoDeps {
    cargoLockList = [../Cargo.lock ../fuzz/Cargo.lock];
  };

  fuzzDummySrc = craneLib.mkDummySrc {
    inherit src;
    extraDummyScript = ''
      cp ${pkgs.writeText "fuzz-Cargo.lock" (builtins.readFile ../fuzz/Cargo.lock)} "$out/fuzz/Cargo.lock"
      chmod +w "$out/fuzz/Cargo.toml"
      printf '\n[package.metadata]\ncargo-fuzz = true\n' >> "$out/fuzz/Cargo.toml"
      for target in "$out"/fuzz/fuzz_targets/*.rs; do
        rm --force "$target"
        printf '#![no_main]\nlibfuzzer_sys::fuzz_target!(|_data: &[u8]| {});\n' > "$target"
      done
    '';
  };

  fuzzDeps = craneLib.buildDepsOnly {
    strictDeps = true;
    pname = "elo-fuzz";
    inherit (craneLib.crateNameFromCargoToml {inherit src;}) version;
    dummySrc = fuzzDummySrc;
    cargoVendorDir = fuzzVendorDir;
    nativeBuildInputs = [pkgs.cargo-fuzz];
    doCheck = false;
    preBuild = "touch --date=@2 Cargo.lock fuzz/Cargo.lock";
    buildPhaseCargoCommand = ''
      RUSTFLAGS="--cfg fuzzing" cargo clippy --locked --all-targets -- --deny warnings
      RUSTFLAGS="--cfg fuzzing" cargo clippy --manifest-path fuzz/Cargo.toml \
        --locked -- --deny warnings
      first_target="$(cargo fuzz list | head --lines=1)"
      test -n "$first_target"
      cargo fuzz build --sanitizer none "$first_target"
    '';
    preInstall = ''
      rm target/.rustc_info.json fuzz/target/.rustc_info.json
      find target fuzz/target -path "*/build/*/output" -type f \
        -exec sed --in-place '/^cargo:warning=/d' {} +
    '';
    postInstall = ''
      prepareAndInstallCargoArtifactsDir "$out/fuzz" fuzz/target
    '';
  };

  elo-fuzz = craneLib.mkCargoDerivation {
    inherit src;
    strictDeps = true;
    pnameSuffix = "-fuzz";
    cargoArtifacts = fuzzDeps;
    doInstallCargoArtifacts = false;
    cargoVendorDir = fuzzVendorDir;
    nativeBuildInputs = [pkgs.cargo-fuzz];
    postPatch = ''
      inheritCargoArtifacts "$cargoArtifacts/fuzz" fuzz/target
    '';
    buildPhaseCargoCommand = ''
      cargo fmt --manifest-path fuzz/Cargo.toml --check

      fail() { echo "elo-fuzz: $1" >&2; exit 1; }

      fuzzing_lines="$(grep --recursive --line-number --word-regexp fuzzing src build.rs)"
      only_fuzzing="$(sed --regexp-extended 's/any\((\w+, )*test, fuzzing\)//g' <<< "$fuzzing_lines")"
      if grep --word-regexp fuzzing <<< "$only_fuzzing"; then
        fail "elo-test must build the code of these lines too, so write any(test, fuzzing)"
      fi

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
      done

      lint() {
        RUSTFLAGS="--cfg fuzzing" cargo clippy --locked --all-targets -- --deny warnings
        RUSTFLAGS="--cfg fuzzing" cargo clippy --manifest-path fuzz/Cargo.toml \
          --locked -- --deny warnings
      }
      lint > lint.log 2>&1 &
      lint_pid=$!

      cargo fuzz build --sanitizer none

      release=(fuzz/target/*/release)
      test "''${#release[@]}" -eq 1 || fail "expected one release directory, found: ''${release[*]}"

      replay() {
        local status=0
        "$1/$2" -runs=0 "fuzz/corpus/$2" > "replay-$2.log" 2>&1 || status=$?
        cat "replay-$2.log"
        test "$status" -eq 0 || fail "target $2 failed on its corpus with status $status"
      }
      export -f fail replay
      xargs --max-args=1 --max-procs="$NIX_BUILD_CORES" \
        bash -c 'replay "$@"' replay "''${release[0]}" <<< "$targets" \
        || fail "the targets named above failed on their corpus"

      lint_status=0
      wait "$lint_pid" || lint_status=$?
      cat lint.log
      test "$lint_status" -eq 0 || fail "clippy failed"
    '';
    installPhaseCommand = ''
      mkdir --parents "$out/targets"
      cp --recursive fuzz/corpus "$out/corpus"
      for target in $(cargo fuzz list); do
        cp fuzz/target/*/release/"$target" "$out/targets/"
      done
    '';
  };

  fuzzTargets = let
    kept = [pkgs.stdenv.cc.libc.out pkgs.stdenv.cc.cc.lib];
  in
    pkgs.runCommand "elo-fuzz-targets" {
      allowedReferences = kept;
    } ''
      cp --recursive --no-preserve=mode ${elo-fuzz} "$out"
      chmod +x "$out"/targets/*
      grep --binary-files=text --only-matching --no-filename --extended-regexp \
        "$NIX_STORE/[0-9a-z]{32}-" "$out"/targets/* | sort --unique > references
      for path in ${toString kept}; do
        echo "''${path:0:''${#NIX_STORE}+34}"
      done > kept
      grep --fixed-strings --line-regexp --invert-match --file=kept references \
        | sed "s|^$NIX_STORE/\(.*\)-$|s/\1/eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee/g|" > scrub.sed
      test -s scrub.sed
      printf '%s\0' "$out"/targets/* \
        | xargs --null --max-args=1 --max-procs="$NIX_BUILD_CORES" sed --in-place --file=scrub.sed

      for target in "$out"/targets/*; do
        "$target" -help=1 2>&1 | tail --lines=1
      done
      test -x "$out/targets/compact_size"
      test -x "$out/targets/config_toml"
      test -x "$out/targets/machines"
    '';

  imageOf = revision:
    pkgs.dockerTools.buildLayeredImage {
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
          "ELO_COMMIT=${revision}"
          "RUST_BACKTRACE=1"
        ];
        Labels = {
          "org.opencontainers.image.source" = "https://github.com/lorenzolfm/elo";
          "org.opencontainers.image.revision" = revision;
        };
      };
    };
in {
  inherit elo-fuzz;
  elo-fuzz-image = imageOf revision // {check = imageOf revisionOfChecks;};
}
