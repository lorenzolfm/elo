# AGENTS.md

Instructions for contributors and coding agents working in `lorenzolfm/elo`.

## Guardrails & Conventions

- **No comments**: No comments are allowed in tracked source or config files (including `.rs`, `.nix`, `.yaml`, `.yml`, `.sh`, `.toml`, `.html`, `.svg`, `.css`, `.js`, `.py`, and `Dockerfile`), nor `# shellcheck disable=...` directives or Rust doc attributes. `elo-comments` enforces this via `ast-grep` rules in `.config/ast-grep/comments/rules/`. Every tracked file must match `commentGlobs` or `commentFree` in `flake.nix`, or `elo-comments` fails. `commentGlobs` entries match file names only (ast-grep `languageGlobs` ignore directories), so an entry with a `/` fails evaluation. Standalone bash scripts (including `.githooks/pre-commit`) must not have a `#!` shebang because `no-bash-comments.yml` forbids `#!` outside Nix indented strings.
- **CI workflow and git hook linting**: Workflow changes under `.github/workflows/` are checked by `elo-ci-lint` using `actionlint` with `shellcheck`, and shell scripts under `.githooks/`, `ci/*.sh`, and `fuzz/*.sh` are checked with `shellcheck --norc --shell=bash` (with `--exclude=SC2329` for `fuzz/garimpo-job-run.sh`, matching `flake.nix`).
- **Zero new flake inputs**: Keep `flake.nix` inputs limited to `nixpkgs`, `flake-parts`, `rust-overlay`, and `crane`.
- **No weakened gates**: Keep all CI gates (`elo-comments`, `elo-ci-lint`, `elo-fmt`, `elo-nix-fmt`, `elo-garimpo`, `elo-garimpo-run`, `elo-clippy`, `elo-test`, `elo-sync-bench-smoke`, `elo-fuzz`, `elo-image-smoke`, `elo-site`) unchanged in strictness.
- **One lint check**: `elo-lint` runs `elo-comments`, `elo-ci-lint`, `elo-fmt`, `elo-nix-fmt` and `elo-garimpo` side by side and names each one that fails. Each is also a package, to run it alone. Put a new check that only reads text in `ci/lint.nix`.
- **Checks read only what they need**: `ci/files.nix` lists the files that each check reads. Add each new file to the checks that read it, or to `readElsewhere`; the checks fail to evaluate until you do. Do not put the commit in a check: only the `deploy` package and the published images carry it.
- **Dependencies stay in the cache**: garimpo caches a check's output and what it refers to, so `elo-clippy` and `elo-test` link the dependencies they compiled with (`linkDependencies` in `flake.nix`). Without the link, each worker compiles them again.

## Deploy

To restore GitHub Actions deployments, revert the change that removed the GitHub image and deploy jobs (issue #466) and PR #464 in one pull request.

The worker that deploys has its own Nix store and cleans it. The step has 90 minutes (`timeout_secs`), not garimpo's default 30, because it can have to build everything from scratch. Leave `--cores` unset so the deploy worker's `/etc/nix/nix.conf` controls build parallelism. Once homelab pins the commit, the script links the image under `/nix/var/nix/gcroots/deploy`, so the next deploy starts from that build.

On a push to `main`, garimpo runs the `deploy` step of `ci.toml` (`ci/deploy.sh`) after the checks pass. The step waits only for what its `needs` lists, so add each new x86_64 Linux flake check there. The checks fail to evaluate until `needs` names each of them. `elo-image-smoke` also builds the `deploy` package without the commit, so a pull request that breaks it fails.

Garimpo also fails the evaluation of each pull request when a job that runs on a push to `main` is not in `needs`. Give a step that must not hold back the deploy a reason in its `deploy_gate_exempt`. The steps for the fuzz and mutants images do not run on a push, so they need none.

Do not add `when.paths` to the step. garimpo cancels a pending run when a newer push comes and compares that push only with the previous tip, so a site-only push could hide a code change that was never deployed. `ci/deploy.sh` compares with the commit that homelab pins instead, and leaves the nodes alone when only the site changed.

## Fuzz and Mutants Images

Garimpo publishes `elo-fuzz` and `elo-mutants` to GHCR each night (`batch-images` in `garimpo.toml`) and in a manual run of the branch `main`, with the steps `publish-elo-fuzz-image` and `publish-elo-mutants-image` of `ci.toml`. Nothing else may move their `:main` tags. The steps are apart, so an image that fails does not hold back the other one.

The steps list secrets, so they run on the worker that deploys, one at a time, and a deploy waits while one runs. Keep them to what the images need: a step builds its image, smoke-tests that archive and pushes it. That worker cannot run Docker or a fast VM, so `ci/smoke-batch-image.sh` unpacks the archive and runs it with `proot`.

Do not add `needs` to the steps: the checks of a scheduled run can wait for more than an hour, and the images must be there before the fuzz runs start. `elo-garimpo` fails if a step has another trigger, another secret or `needs`, or if an image that `garimpo.toml` uses has no such step.

## Git Hooks

Entering `nix develop` (or `direnv allow`) automatically configures `git config --local core.hooksPath .githooks` inside local git worktrees when `CI` is unset, `core.hooksPath` is unset, and the repository hooks directory has no executable hook. The last two conditions keep existing hooks, such as a `post-checkout` hook in a bare repository, active; run the `git config` command by hand to switch to `.githooks` there.

On `git commit`, `.githooks/pre-commit` runs:

1. `elo-check-comments` (unread-file check + `ast-grep` comment rules)
2. `cargo fmt --check` and `cargo fmt --manifest-path fuzz/Cargo.toml --check`
3. `cargo clippy --all-targets -- --deny warnings`
4. `RUSTFLAGS="--cfg fuzzing" cargo clippy --locked --all-targets -- --deny warnings` and `RUSTFLAGS="--cfg fuzzing" cargo clippy --manifest-path fuzz/Cargo.toml --locked -- --deny warnings` when `src/`, `fuzz/`, `tests/`, `build.rs`, `Cargo.toml`, `Cargo.lock`, `.cargo/`, or `rust-toolchain.toml` changes
5. `alejandra --check` on staged `.nix` files
6. `actionlint` with `shellcheck` (with `SHELLCHECK_OPTS` unset) on staged files under `.github/workflows/`
7. `shellcheck --norc --shell=bash` (with `SHELLCHECK_OPTS` unset) on staged files under `.githooks/`, `ci/*.sh`, and `fuzz/*.sh` (with `--exclude=SC2329` for `fuzz/garimpo-job-run.sh`, matching `flake.nix`)
8. `nix build --no-link .#elo-garimpo` for staged additions, copies, modifications, or renames to `ci.toml`, `garimpo.toml` or `fuzz/Cargo.toml` (skipped with a stderr warning if `nix` is not on `PATH`)

Steps 5 through 8 read a temporary checkout of the Git index so partial commits check the staged contents.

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
alejandra --check flake.nix ci/*.nix
actionlint -shellcheck "$(command -v shellcheck)" -- .github/workflows/*
shellcheck --norc --shell=bash -- .githooks/* ci/*.sh fuzz/entrypoint.sh fuzz/session.sh
shellcheck --norc --shell=bash --exclude=SC2329 -- fuzz/garimpo-job-run.sh
```

Run the PR flake checks or individual gates locally. On x86_64 Linux, flake checks also smoke-test the elo image and the site container. Pull requests that change a file in the `when.paths` of `elo-fuzz-image` or `elo-mutants-image` in `ci.toml` build and smoke-test that image. When an image starts to use another file to build, add it there. `flake.nix` is not in the lists: each pull request evaluates both images, and the parts that only they use are in `ci/batch.nix`, `ci/fuzz.nix` and `ci/mutants.nix`. `.#elo-fuzz-image.check` and `.#elo-mutants-image.check` smoke-test the same images without the commit. Building the fuzz image runs the full elo-fuzz gate. The gate does not run the unit tests, because `elo-test` runs the same code: `elo-fuzz` fails if `fuzzing` is in a `cfg` of `src/` in any form but `any(test, fuzzing)`.

```sh
nix flake check
nix build --no-link --print-build-logs .#elo-lint
nix build --no-link --print-build-logs .#elo-comments
nix build --no-link --print-build-logs .#elo-ci-lint
nix build --no-link --print-build-logs .#elo-fmt
nix build --no-link --print-build-logs .#elo-nix-fmt
nix build --no-link --print-build-logs .#elo-garimpo
nix build --no-link --print-build-logs .#elo-garimpo-run
nix build --no-link --print-build-logs .#elo-clippy
nix build --no-link --print-build-logs .#elo-test
nix build --no-link --print-build-logs .#elo-sync-bench-smoke
nix build --no-link --print-build-logs .#elo-fuzz
nix build --no-link --print-build-logs .#elo-fuzz-image.check
nix build --no-link --print-build-logs .#elo-mutants-image.check
nix build --no-link --print-build-logs .#checks.x86_64-linux.elo-image-smoke
nix build --no-link --print-build-logs .#checks.x86_64-linux.elo-site
nix build --no-link --print-build-logs .#elo-image
nix build --no-link --print-build-logs .#elo
```

When updating the base image digest in `site/Dockerfile`, run `nix build --keep-going --no-link .#checks.x86_64-linux.elo-site`. Use the hash mismatch for each architecture to update its archive hash in `ci/site.nix`, then rerun the check.

Build and smoke-test the static site container image locally:

```sh
docker build --file site/Dockerfile --tag elo-site:local site
bash ci/smoke-site.sh
```

Run mutation testing on changed Rust lines:

```sh
git -c core.quotePath=false diff origin/main... > /tmp/elo.diff
nix develop --command cargo mutants --in-diff /tmp/elo.diff
```
