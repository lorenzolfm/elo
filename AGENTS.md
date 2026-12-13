# AGENTS.md

Instructions for contributors and coding agents working in `lorenzolfm/elo`.

## Guardrails

- **No comments**: `elo-comments` enforces zero comments across Rust, Nix, Bash, YAML, TOML, HTML, CSS, JavaScript, and Dockerfile files via `ast-grep` rules in `.config/ast-grep/comments/rules/`. Every tracked file must match `commentGlobs` or `commentFree` in `flake.nix`, or `elo-comments` fails. `commentGlobs` entries match file names only (ast-grep `languageGlobs` ignore directories), so an entry with a `/` fails evaluation. Standalone bash scripts (including `.githooks/pre-commit`) must not have a `#!` shebang because `no-bash-comments.yml` forbids `#!` outside Nix indented strings.
- **Zero new flake inputs**: Keep `flake.nix` inputs limited to `nixpkgs`, `flake-parts`, `rust-overlay`, and `crane`.
- **No weakened gates**: Keep all CI gates (`elo-comments`, `elo-fmt`, `elo-clippy`, `elo-test`, `elo-fuzz`) unchanged in strictness.

## Git Hooks

Entering `nix develop` (or `direnv allow`) automatically configures `git config --local core.hooksPath .githooks` inside local git worktrees when `CI` is unset, `core.hooksPath` is unset, and the repository hooks directory has no executable hook. The last two conditions keep existing hooks, such as a `post-checkout` hook in a bare repository, active; run the `git config` command by hand to switch to `.githooks` there.

On `git commit`, `.githooks/pre-commit` runs:

1. `elo-check-comments` (unread-file check + `ast-grep` comment rules)
2. `cargo fmt --check` and `cargo fmt --manifest-path fuzz/Cargo.toml --check`
3. `cargo clippy --all-targets -- --deny warnings`
4. `RUSTFLAGS="--cfg fuzzing" cargo clippy --locked --all-targets -- --deny warnings` and `RUSTFLAGS="--cfg fuzzing" cargo clippy --manifest-path fuzz/Cargo.toml --locked -- --deny warnings` when `src/`, `fuzz/`, `tests/`, `build.rs`, `Cargo.toml`, `Cargo.lock`, `.cargo/`, or `rust-toolchain.toml` changes
5. `alejandra --check` on staged `.nix` files

## Local Verification Commands

Run inside `nix develop` (or with `nix develop --command ...`):

```sh
.githooks/pre-commit
elo-check-comments
cargo fmt --check
cargo fmt --manifest-path fuzz/Cargo.toml --check
cargo clippy --all-targets -- --deny warnings
RUSTFLAGS="--cfg fuzzing" cargo clippy --locked --all-targets -- --deny warnings
RUSTFLAGS="--cfg fuzzing" cargo clippy --manifest-path fuzz/Cargo.toml --locked -- --deny warnings
alejandra --check flake.nix
```

Run full or individual Nix CI gates:

```sh
nix flake check
nix build --no-link .#elo-comments
nix build --no-link .#elo-fmt
nix build --no-link .#elo-clippy
nix build --no-link .#elo-test
nix build --no-link .#elo-fuzz
nix build --no-link .#elo
```

Run mutation testing on changed Rust lines:

```sh
git -c core.quotePath=false diff origin/main... > /tmp/elo.diff
nix develop --command cargo mutants --in-diff /tmp/elo.diff
```
