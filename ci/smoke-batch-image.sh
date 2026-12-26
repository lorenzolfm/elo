set -euo pipefail
shopt -s inherit_errexit
name="$1"
image="$2"
revision="$3"

proot="$(type -P proot)"
work="$(mktemp --directory)"
archive="$work/archive"
root="$work/root"
mkdir "$archive" "$root"
tar --extract --file "$image" --directory "$archive"

mapfile -t layers < <(jq --raw-output '.[0].Layers[]' "$archive/manifest.json")
wait $!
(( ${#layers[@]} > 0 ))
for layer in "${layers[@]}"; do
  tar --extract --file "$archive/$layer" --directory "$root" --transform 's|^/||S'
  rm "${archive:?}/${layer:?}"
done
find "$root" -type d -exec chmod a-w {} +

config="$archive/$(jq --raw-output '.[0].Config' "$archive/manifest.json")"
label="$(jq --raw-output '.config.Labels["org.opencontainers.image.revision"]' "$config")"
if [[ $label != "$revision" ]]; then
  echo "$name says it was built from $label, not from $revision" >&2
  exit 1
fi
working_directory="$(jq --raw-output '.config.WorkingDir // "/"' "$config")"
mapfile -t environment < <(jq --raw-output '.config.Env[]' "$config")
wait $!
mapfile -t entrypoint < <(jq --raw-output '.config.Entrypoint[]' "$config")
wait $!
(( ${#entrypoint[@]} > 0 ))

in_image() {
  local data="$1" variables=()
  shift
  while [[ $1 == *=* ]]; do
    variables+=("$1")
    shift
  done
  mkdir "$data" "$data-tmp"
  env --ignore-environment "${environment[@]}" "${variables[@]}" \
    "$proot" --kill-on-exit --rootfs="$root" --cwd="$working_directory" \
    --bind=/proc --bind=/dev --bind="$data:/data" --bind="$data-tmp:/tmp" "$@"
}

garimpo=(
  GARIMPO_RUN_ID=smoke-1
  GARIMPO_PROJECT=elo
  "GARIMPO_COMMIT_SHA=$revision"
  GARIMPO_DATA_DIR=/data
  TMPDIR=/tmp
  HOME=/tmp
)

case "$name" in
  elo-fuzz)
    targets=("$root"/targets/*)
    in_image "$work/session" "${entrypoint[@]}" "${#targets[@]}"
    in_image "$work/garimpo" "${garimpo[@]}" \
      GARIMPO_KIND=fuzz \
      GARIMPO_TARGET=frame \
      GARIMPO_TIME_BUDGET_SECONDS=2 \
      GARIMPO_SEED_CORPUS_DIR=/corpus/frame \
      garimpo-job-run /targets/frame -max_len=4096 -timeout=30
    test -n "$(ls --almost-all "$work/garimpo/projects/elo/corpus/frame")"
    ;;
  elo-mutants)
    in_image "$work/garimpo" "${garimpo[@]}" \
      GARIMPO_KIND=mutation \
      GARIMPO_TARGET=elo-mutants \
      garimpo-job-run cargo mutants --package elo --file src/config.rs \
      --re 'replace check_size' -- --lib config::tests
    test -f "$work/garimpo/projects/elo/reports/smoke-1/mutants.json"
    test -f "$work/garimpo/projects/elo/reports/smoke-1/outcomes.json"
    ;;
  *)
    echo "no smoke test for $name" >&2
    exit 1
    ;;
esac
