{
  bitcoinCli,
  bitcoind,
  craneLib,
  garimpoJobRun,
  pkgs,
  revision,
  revisionOfChecks,
  src,
}: let
  mutantsRust = pkgs.rust-bin.stable.${(pkgs.lib.importTOML ../rust-toolchain.toml).toolchain.channel}.minimal;

  mutantsTools = [
    garimpoJobRun
    mutantsRust
    pkgs.cargo-mutants
    pkgs.cargo-nextest
    pkgs.stdenv.cc
    pkgs.coreutils
    pkgs.bash
    pkgs.procps
  ];

  mutantsVendor = craneLib.vendorCargoDeps {inherit src;};

  mutantsWorkspace =
    pkgs.runCommand "elo-mutants-workspace" {
      nativeBuildInputs = mutantsTools;
    } ''
      mkdir --parents "$out/workspace"
      cd "$out/workspace"
      cp --recursive --no-preserve=mode ${src}/. .
      cp ${mutantsVendor}/config.toml .cargo/config.toml
      export HOME="$TMPDIR" CARGO_NET_OFFLINE=true CARGO_TARGET_DIR="$TMPDIR/target"
      cargo metadata --offline --locked --format-version 1 > /dev/null
      cargo mutants --package elo --list > "$TMPDIR/mutants"
      test -s "$TMPDIR/mutants"
    '';

  imageOf = revision:
    pkgs.dockerTools.buildLayeredImage {
      name = "elo-mutants";
      tag = "local";
      contents = [
        pkgs.dockerTools.binSh
        pkgs.dockerTools.fakeNss
        garimpoJobRun
      ];
      extraCommands = ''
        cp --recursive --no-preserve=mode ${mutantsWorkspace}/workspace workspace
        mkdir --parents data tmp
        chmod 1777 tmp
      '';
      config = {
        Entrypoint = ["${pkgs.lib.getExe garimpoJobRun}"];
        WorkingDir = "/workspace";
        User = "65532:65532";
        Env = [
          "PATH=${pkgs.lib.makeBinPath mutantsTools}"
          "HOME=/tmp"
          "TMPDIR=/tmp"
          "CARGO_NET_OFFLINE=true"
          "CARGO_PROFILE_TEST_DEBUG=0"
          "CARGO_INCREMENTAL=0"
          "BITCOIND=${bitcoind}"
          "BITCOIN_CLI=${bitcoinCli}"
          "NEXTEST_TEST_THREADS=4"
          "RUST_BACKTRACE=1"
        ];
        Labels = {
          "org.opencontainers.image.source" = "https://github.com/lorenzolfm/elo";
          "org.opencontainers.image.revision" = revision;
        };
      };
    };
in
  imageOf revision // {check = imageOf revisionOfChecks;}
