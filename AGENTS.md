# Agents

## Verification

Run all flake CI gates locally:

```sh
nix flake check
```

Run individual workflow and comment gates:

```sh
nix build --no-link --print-build-logs .#elo-ci-lint
nix build --no-link --print-build-logs .#elo-comments
```

## Conventions

- No comments are allowed in tracked source or config files (including `.rs`, `.nix`, `.yaml`, `.yml`, `.sh`, and `.toml`), nor `# shellcheck disable=...` directives or Rust doc attributes. `elo-comments` enforces this via `ast-grep`.
- Any tracked file not matched by `commentGlobs` in `flake.nix` must be listed in `commentFree` in `flake.nix`, or `elo-comments` fails.
- Workflow changes under `.github/workflows/` are checked by `elo-ci-lint` using `actionlint` with `shellcheck`.
