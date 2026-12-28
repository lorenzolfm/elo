set -euo pipefail
shopt -s inherit_errexit
: "${BATCH_IMAGE:?}" "${BATCH_IMAGE_NAME:?}" "${GHCR_USERNAME:?}" "${GHCR_TOKEN:?}"

repository="ghcr.io/lorenzolfm/$BATCH_IMAGE_NAME"
sha="$(git rev-parse HEAD)"
work="$(mktemp --directory)"
trap 'rm --recursive --force -- "$work"' EXIT
export REGISTRY_AUTH_FILE="$work/auth.json" GIT_TERMINAL_PROMPT=0

retry() {
  local delay status
  for delay in 5 10 20; do
    status=0
    "$@" || status=$?
    if (( status == 0 )); then
      return 0
    fi
    echo "exit code $status, next try in ${delay}s: $*" >&2
    sleep "$delay" || return $?
  done
  "$@"
}

keep_build() {
  local roots=/nix/var/nix/gcroots/deploy
  if [ -d "$roots" ] && [ -w "$roots" ]; then
    ln -sfnT "$BATCH_IMAGE" "$roots/$BATCH_IMAGE_NAME"
  fi
}

registry() {
  skopeo --tmpdir "$work" --command-timeout 20m "$@"
}

login() {
  registry login --username "$GHCR_USERNAME" --password-stdin ghcr.io <<< "$GHCR_TOKEN"
}

copy() {
  registry copy --retry-times 3 --quiet --insecure-policy "$@"
}

built_from() {
  local commit
  commit="$(registry inspect --retry-times 3 --config "$1" \
    | jq --raw-output '.config.Labels["org.opencontainers.image.revision"]')"
  if [[ ! $commit =~ ^[0-9a-f]{40}$ ]]; then
    echo "$1 does not say which commit it was built from: $commit" >&2
    return 1
  fi
  echo "$commit"
}

fetch_main() {
  retry timeout --kill-after=30s 2m git fetch --quiet --no-tags https://github.com/lorenzolfm/elo.git refs/heads/main
}

main_tip() {
  local commit
  fetch_main >&2 || return $?
  commit="$(git rev-parse --verify 'FETCH_HEAD^{commit}')" || return $?
  if [[ ! $commit =~ ^[0-9a-f]{40}$ ]]; then
    echo "main_tip resolved to invalid commit: $commit" >&2
    exit 1
  fi
  echo "$commit"
}

has_commit() {
  local commit="$1" status=0 kind
  if [[ ! $commit =~ ^[0-9a-f]{40}$ ]]; then
    echo "has_commit requires a commit hash: $commit" >&2
    exit 1
  fi
  git cat-file -e "$commit" || status=$?
  if (( status > 1 )); then
    exit "$status"
  fi
  if (( status != 0 )); then
    return 1
  fi
  kind="$(git cat-file -t "$commit")" || exit $?
  [[ $kind == commit ]]
}

is_ancestor() {
  if (( $# != 2 )); then
    echo "is_ancestor requires two commit hashes" >&2
    exit 1
  fi
  local ancestor="$1" descendant="$2" status=0
  if [[ ! $ancestor =~ ^[0-9a-f]{40}$ ]]; then
    echo "is_ancestor requires a commit hash for ancestor: $ancestor" >&2
    exit 1
  fi
  if [[ ! $descendant =~ ^[0-9a-f]{40}$ ]]; then
    echo "is_ancestor requires a commit hash for descendant: $descendant" >&2
    exit 1
  fi
  git merge-base --is-ancestor "$ancestor" "$descendant" || status=$?
  if (( status > 1 )); then
    exit "$status"
  fi
  return "$status"
}

built="$(built_from "docker-archive:$BATCH_IMAGE")"
if [[ $built != "$sha" ]]; then
  echo "$BATCH_IMAGE_NAME was built from $built, not from $sha" >&2
  exit 1
fi
tip="$(main_tip)"
if ! is_ancestor "$sha" "$tip"; then
  echo "$sha is not on main" >&2
  exit 1
fi
unset tip
keep_build

retry login
unset GHCR_USERNAME GHCR_TOKEN

copy --digestfile "$work/digest" "docker-archive:$BATCH_IMAGE" "docker://$repository:sha-$sha"
digest="$(< "$work/digest")"
if [[ ! $digest =~ ^sha256:[0-9a-f]{64}$ ]]; then
  echo "the push of $repository:sha-$sha gave no digest: $digest" >&2
  exit 1
fi
echo "pushed $repository:sha-$sha@$digest"

published="$(built_from "docker://$repository:main")"
tip="$(main_tip)"
if ! is_ancestor "$sha" "$tip"; then
  echo "$sha is not on main" >&2
  exit 1
fi
if ! has_commit "$published"; then
  echo "$repository:main points to $published, which is not a commit in this repository" >&2
  exit 1
fi
if is_ancestor "$published" "$sha"; then
  copy --preserve-digests "docker://$repository@$digest" "docker://$repository:main"
  echo "$repository:main moved from $published to $sha"
else
  if is_ancestor "$sha" "$published"; then
    if is_ancestor "$published" "$tip"; then
      echo "$repository:main keeps $published, which is newer than $sha"
    else
      echo "$repository:main points to $published, which is not on main" >&2
      exit 1
    fi
  else
    echo "$repository:main points to $published, which is not in the history of $sha" >&2
    exit 1
  fi
fi
