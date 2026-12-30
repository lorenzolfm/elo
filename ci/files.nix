{lib}: let
  inherit (lib) fileset;
  root = ../.;

  manifests = fileset.unions [../Cargo.lock ../Cargo.toml];
  rustOf = directory: fileset.fileFilter (file: file.hasExt "rs") directory;
  topLevelShellOf = directory:
    fileset.unions (
      lib.mapAttrsToList
      (name: _: lib.path.append directory name)
      (lib.filterAttrs
        (name: type: type != "directory" && lib.hasSuffix ".sh" name)
        (builtins.readDir directory))
    );
  program = fileset.unions [manifests ../build.rs ../data ../src];
  compiledTests = fileset.unions [
    program
    (rustOf ../tests)
    ../fuzz/corpus/machines
    ../fuzz/corpus/simulator
  ];

  reads = {
    elo = program;
    elo-ci-lint = fileset.unions [
      ../.githooks
      ../.github/workflows
      (topLevelShellOf ../ci)
      (topLevelShellOf ../fuzz)
    ];
    elo-clippy = compiledTests;
    elo-fmt = fileset.unions [
      manifests
      ../build.rs
      (rustOf ../src)
      (rustOf ../tests)
      ../fuzz/Cargo.toml
      (rustOf ../fuzz/fuzz_targets)
    ];
    elo-fuzz = fileset.unions [
      program
      (rustOf ../tests)
      ../fuzz/Cargo.lock
      ../fuzz/Cargo.toml
      ../fuzz/corpus
      ../fuzz/fuzz_targets
    ];
    elo-garimpo = fileset.unions [../ci.toml ../fuzz/Cargo.toml ../garimpo.toml];
    elo-mutants = fileset.unions [reads.elo-test reads.elo-test-docs ../.cargo/mutants.toml];
    elo-nix-fmt = fileset.fileFilter (file: file.hasExt "nix") root;
    elo-sync-bench-smoke = fileset.unions [
      ../bench/sync_bench.py
      ../bench/test_sync_bench.py
    ];
    elo-test = fileset.unions [
      compiledTests
      ../.config/nextest.toml
      ../fuzz/corpus
      ../tests/fixtures
    ];
    elo-test-docs = fileset.unions [
      program
      ../.config/nextest.toml
      ../README.md
      ../ci.toml
      ../docs
      ../fuzz/Cargo.toml
      ../garimpo.toml
      ../site/app.js
      ../site/index.html
      ../site/styles.css
    ];
    sync-bench = fileset.unions [../bench/sync_bench.py];
  };

  readElsewhere = fileset.unions [
    ../.config/ast-grep
    ../.envrc
    ../.gitignore
    ../AGENTS.md
    ../flake.lock
    ../rust-toolchain.toml
    ../site
  ];
  unclaimed = fileset.toList (
    fileset.difference root (fileset.unions (lib.attrValues reads ++ [readElsewhere]))
  );
  sourceOf = files:
    fileset.toSource {
      inherit root;
      fileset = files;
    };
in
  lib.throwIf (unclaimed != [])
  "ci/files.nix: add each of these files to the checks that read it, or to readElsewhere: ${lib.concatMapStringsSep ", " (lib.path.removePrefix root) unclaimed}"
  (lib.mapAttrs (_: sourceOf) (reads // {elo-comments = root;}))
