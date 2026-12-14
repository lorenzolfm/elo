# AGENTS.md

Instructions for contributors and coding agents working in `lorenzolfm/elo`.

## Guardrails & Conventions

- **No comments**: No comments are allowed in tracked source or config files (including `.rs`, `.nix`, `.yaml`, `.yml`, `.sh`, `.toml`, `.html`, `.svg`, `.css`, `.js`, and `Dockerfile`), nor `# shellcheck disable=...` directives or Rust doc attributes. `elo-comments` enforces this via `ast-grep` rules in `.config/ast-grep/comments/rules/`. Every tracked file must match `commentGlobs` or `commentFree` in `flake.nix`, or `elo-comments` fails. `commentGlobs` entries match file names only (ast-grep `languageGlobs` ignore directories), so an entry with a `/` fails evaluation. Standalone bash scripts (including `.githooks/pre-commit`) must not have a `#!` shebang because `no-bash-comments.yml` forbids `#!` outside Nix indented strings.
- **CI workflow linting**: Workflow changes under `.github/workflows/` are checked by `elo-ci-lint` using `actionlint` with `shellcheck`.
- **Zero new flake inputs**: Keep `flake.nix` inputs limited to `nixpkgs`, `flake-parts`, `rust-overlay`, and `crane`.
- **No weakened gates**: Keep all CI gates (`elo-comments`, `elo-ci-lint`, `elo-fmt`, `elo-clippy`, `elo-test`, `elo-fuzz`) unchanged in strictness.

## Git Hooks

Entering `nix develop` (or `direnv allow`) automatically configures `git config --local core.hooksPath .githooks` inside local git worktrees when `CI` is unset, `core.hooksPath` is unset, and the repository hooks directory has no executable hook. The last two conditions keep existing hooks, such as a `post-checkout` hook in a bare repository, active; run the `git config` command by hand to switch to `.githooks` there.

On `git commit`, `.githooks/pre-commit` runs:

1. `elo-check-comments` (unread-file check + `ast-grep` comment rules)
2. `cargo fmt --check` and `cargo fmt --manifest-path fuzz/Cargo.toml --check`
3. `cargo clippy --all-targets -- --deny warnings`
4. `RUSTFLAGS="--cfg fuzzing" cargo clippy --locked --all-targets -- --deny warnings` and `RUSTFLAGS="--cfg fuzzing" cargo clippy --manifest-path fuzz/Cargo.toml --locked -- --deny warnings` when `src/`, `fuzz/`, `tests/`, `build.rs`, `Cargo.toml`, `Cargo.lock`, `.cargo/`, or `rust-toolchain.toml` changes
5. `alejandra --check` on staged `.nix` files

## Verification

Run local checks inside `nix develop` (or with `nix develop --command ...`):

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

Run all or individual flake CI gates locally:

```sh
nix flake check
nix build --no-link --print-build-logs .#elo-comments
nix build --no-link --print-build-logs .#elo-ci-lint
nix build --no-link --print-build-logs .#elo-fmt
nix build --no-link --print-build-logs .#elo-clippy
nix build --no-link --print-build-logs .#elo-test
nix build --no-link --print-build-logs .#elo-fuzz
nix build --no-link --print-build-logs .#elo
```

Build and smoke-test the static site container image locally:

```sh
docker build --file site/Dockerfile --tag elo-site:local site
tmp_dir="$(mktemp --directory)"
cleanup() {
  rc=$?
  if test "$rc" -ne 0; then
    docker logs elo-site || true
  fi
  docker rm --force elo-site >/dev/null 2>&1 || true
  rm -rf "$tmp_dir"
  exit "$rc"
}
trap cleanup EXIT
docker run --detach --name elo-site --read-only --tmpfs /tmp \
  --cap-drop ALL --security-opt no-new-privileges \
  --publish 127.0.0.1::8080 elo-site:local
addr="$(docker port elo-site 8080/tcp)"
addr="${addr%%$'\n'*}"
test -n "$addr"
ready() { curl --silent --fail --max-time 5 --output /dev/null "http://$addr/"; }
for _ in $(seq 30); do
  ready && break
  test "$(docker inspect elo-site --format '{{.State.Running}}')" = true || break
  sleep 1
done
ready
for path in / /styles.css /app.js /favicon.svg; do
  body="$tmp_dir/body"
  status="$(curl --silent --show-error --max-time 5 --output "$body" --write-out '%{http_code}' "http://$addr$path")"
  test "$status" = 200
  test -s "$body"
  if test "$path" = /; then
    cp "$body" "$tmp_dir/index.html"
  fi
done
grep --fixed-strings --quiet '<title>elo — A Bitcoin node daemon written in Rust</title>' "$tmp_dir/index.html"
grep --fixed-strings --quiet 'href="favicon.svg"' "$tmp_dir/index.html"
grep --fixed-strings --quiet 'href="styles.css"' "$tmp_dir/index.html"
grep --fixed-strings --quiet 'src="favicon.svg"' "$tmp_dir/index.html"
grep --fixed-strings --quiet 'src="app.js"' "$tmp_dir/index.html"
missing_status="$(curl --silent --show-error --max-time 5 --output /dev/null --write-out '%{http_code}' "http://$addr/does-not-exist")"
test "$missing_status" = 404
docker stop --timeout 10 elo-site
test "$(docker inspect elo-site --format '{{.State.ExitCode}}')" = 0
```

Run mutation testing on changed Rust lines:

```sh
git -c core.quotePath=false diff origin/main... > /tmp/elo.diff
nix develop --command cargo mutants --in-diff /tmp/elo.diff
```
