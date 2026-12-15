# AGENTS.md

Instructions for contributors and coding agents working in `lorenzolfm/elo`.

## Guardrails & Conventions

- **No comments**: No comments are allowed in tracked source or config files (including `.rs`, `.nix`, `.yaml`, `.yml`, `.sh`, `.toml`, `.html`, `.svg`, `.css`, `.js`, and `Dockerfile`), nor `# shellcheck disable=...` directives or Rust doc attributes. `elo-comments` enforces this via `ast-grep` rules in `.config/ast-grep/comments/rules/`. Every tracked file must match `commentGlobs` or `commentFree` in `flake.nix`, or `elo-comments` fails. `commentGlobs` entries match file names only (ast-grep `languageGlobs` ignore directories), so an entry with a `/` fails evaluation. Standalone bash scripts (including `.githooks/pre-commit`) must not have a `#!` shebang because `no-bash-comments.yml` forbids `#!` outside Nix indented strings.
- **CI workflow and git hook linting**: Workflow changes under `.github/workflows/` are checked by `elo-ci-lint` using `actionlint` with `shellcheck`, and hook scripts under `.githooks/` are checked with `shellcheck --norc --shell=bash`.
- **Zero new flake inputs**: Keep `flake.nix` inputs limited to `nixpkgs`, `flake-parts`, `rust-overlay`, and `crane`.
- **No weakened gates**: Keep all CI gates (`elo-comments`, `elo-ci-lint`, `elo-fmt`, `elo-nix-fmt`, `elo-clippy`, `elo-test`, `elo-fuzz`) unchanged in strictness.

## Git Hooks

Entering `nix develop` (or `direnv allow`) automatically configures `git config --local core.hooksPath .githooks` inside local git worktrees when `CI` is unset, `core.hooksPath` is unset, and the repository hooks directory has no executable hook. The last two conditions keep existing hooks, such as a `post-checkout` hook in a bare repository, active; run the `git config` command by hand to switch to `.githooks` there.

On `git commit`, `.githooks/pre-commit` runs:

1. `elo-check-comments` (unread-file check + `ast-grep` comment rules)
2. `cargo fmt --check` and `cargo fmt --manifest-path fuzz/Cargo.toml --check`
3. `cargo clippy --all-targets -- --deny warnings`
4. `RUSTFLAGS="--cfg fuzzing" cargo clippy --locked --all-targets -- --deny warnings` and `RUSTFLAGS="--cfg fuzzing" cargo clippy --manifest-path fuzz/Cargo.toml --locked -- --deny warnings` when `src/`, `fuzz/`, `tests/`, `build.rs`, `Cargo.toml`, `Cargo.lock`, `.cargo/`, or `rust-toolchain.toml` changes
5. `alejandra --check` on staged `.nix` files
6. `actionlint` with `shellcheck` (with `SHELLCHECK_OPTS` unset) on staged files under `.github/workflows/`
7. `shellcheck --norc --shell=bash` (with `SHELLCHECK_OPTS` unset) on staged files under `.githooks/`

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
actionlint -shellcheck "$(command -v shellcheck)" -- .github/workflows/*
shellcheck --norc --shell=bash -- .githooks/*
```

Run the PR flake checks (`elo`, `elo-image` on Linux, `elo-comments`, `elo-ci-lint`, `elo-fmt`, `elo-nix-fmt`, `elo-clippy`, `elo-test`) or individual flake CI gates locally (`elo-fuzz` and `elo-fuzz-image` stay outside `nix flake check`):

```sh
nix flake check
nix build --no-link --print-build-logs .#elo-comments
nix build --no-link --print-build-logs .#elo-ci-lint
nix build --no-link --print-build-logs .#elo-fmt
nix build --no-link --print-build-logs .#elo-nix-fmt
nix build --no-link --print-build-logs .#elo-clippy
nix build --no-link --print-build-logs .#elo-test
nix build --no-link --print-build-logs .#elo-fuzz
nix build --no-link --print-build-logs .#elo-image
nix build --no-link --print-build-logs .#elo
```

Build and smoke-test the static site container image locally:

```sh
bash -euo pipefail <<'EOF'
docker build --file site/Dockerfile --tag elo-site:local site
readiness_attempts_max=30
request_timeout_s=5
stop_timeout_s=10
temp_dir="$(mktemp --directory)"
test -d "$temp_dir"
container_id=""
cleanup() {
  exit_status=$?
  if test -n "$container_id"; then
    if test "$exit_status" -ne 0; then
      docker logs "$container_id" || true
    fi
    docker rm --force "$container_id" >/dev/null 2>&1 || true
  fi
  if test -d "$temp_dir"; then
    rm --recursive --force "$temp_dir"
  fi
  exit "$exit_status"
}
trap cleanup EXIT
container_id="$(docker run --detach --read-only \
  --tmpfs /tmp:rw,noexec,nosuid,nodev,size=64m \
  --cap-drop ALL --security-opt no-new-privileges \
  --publish 127.0.0.1::8080 elo-site:local)"
[[ $container_id =~ ^[0-9a-f]{12,64}$ ]]
container_user="$(docker inspect "$container_id" --format '{{.Config.User}}')"
case "$container_user" in
  ""|0|0:*|*:0|root|root:*|*:root) exit 1 ;;
esac
endpoint="$(docker port "$container_id" 8080/tcp)"
endpoint="${endpoint%%$'\n'*}"
[[ $endpoint =~ ^127\.0\.0\.1:[0-9]+$ ]]
probe_ready() {
  local target_endpoint="$1"
  [[ $target_endpoint =~ ^127\.0\.0\.1:[0-9]+$ ]]
  curl --silent --fail --noproxy '*' --max-time "$request_timeout_s" \
    --output /dev/null "http://$target_endpoint/"
}
for (( attempt = 1; attempt <= readiness_attempts_max; attempt += 1 )); do
  probe_ready "$endpoint" && break
  test "$(docker inspect "$container_id" --format '{{.State.Running}}')" = true || break
  sleep 1
done
curl --silent --show-error --fail --noproxy '*' --max-time "$request_timeout_s" \
  --output /dev/null "http://$endpoint/"
for asset in \
  /:index.html:text/html \
  /styles.css:styles.css:text/css \
  /app.js:app.js:application/javascript \
  /favicon.svg:favicon.svg:image/svg+xml
do
  IFS=: read -r path source_file expected_type <<< "$asset"
  test -f "site/$source_file"
  body="$temp_dir/body"
  response="$(curl --silent --show-error --noproxy '*' --max-time "$request_timeout_s" \
    --output "$body" --write-out '%{http_code}\t%{content_type}' "http://$endpoint$path")"
  status="${response%%$'\t'*}"
  content_type="${response#*$'\t'}"
  content_type="${content_type%%;*}"
  test "$status" = 200
  test "$content_type" = "$expected_type"
  test -s "$body"
  cmp --silent "$body" "site/$source_file"
  if test "$path" = /; then
    cp "$body" "$temp_dir/index.html"
  fi
done
grep --fixed-strings --quiet '<title>elo — A Bitcoin node daemon written in Rust</title>' "$temp_dir/index.html"
grep --fixed-strings --quiet 'href="favicon.svg"' "$temp_dir/index.html"
grep --fixed-strings --quiet 'href="styles.css"' "$temp_dir/index.html"
grep --fixed-strings --quiet 'src="favicon.svg"' "$temp_dir/index.html"
grep --fixed-strings --quiet 'src="app.js"' "$temp_dir/index.html"
missing_status="$(curl --silent --show-error --noproxy '*' --max-time "$request_timeout_s" \
  --output /dev/null --write-out '%{http_code}' "http://$endpoint/does-not-exist")"
test "$missing_status" = 404
docker stop --timeout "$stop_timeout_s" "$container_id" >/dev/null
test "$(docker inspect "$container_id" --format '{{.State.Running}}')" = false
test "$(docker inspect "$container_id" --format '{{.State.ExitCode}}')" = 0
EOF
```

Run mutation testing on changed Rust lines:

```sh
git -c core.quotePath=false diff origin/main... > /tmp/elo.diff
nix develop --command cargo mutants --in-diff /tmp/elo.diff
```
