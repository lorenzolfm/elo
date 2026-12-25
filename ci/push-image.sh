set -euo pipefail
shopt -s inherit_errexit
: "${GHCR_TOKEN:?}" "${GITHUB_ACTOR:?}" "${GITHUB_OUTPUT:?}" "${GITHUB_SHA:?}"
image="$1"
repository="$2"

retry() {
  local delay status
  for delay in 5 10 20; do
    status=0
    "$@" || status=$?
    if (( status == 0 )); then
      return 0
    fi
    echo "exit code $status, next try in ${delay}s: $*" >&2
    sleep "$delay"
  done
  "$@"
}

login() {
  docker login ghcr.io --username "$GITHUB_ACTOR" --password-stdin <<< "$GHCR_TOKEN"
}

is_ancestor() {
  local status=0
  git merge-base --is-ancestor "$1" "$2" || status=$?
  if (( status > 1 )); then
    exit "$status"
  fi
  return "$status"
}

built_from() {
  retry skopeo inspect --config "docker://$1" \
    | jq --raw-output '.config.Labels["org.opencontainers.image.revision"]'
}

if [[ ! $GITHUB_SHA =~ ^[0-9a-f]{40}$ ]]; then
  echo "GITHUB_SHA is not a commit: $GITHUB_SHA" >&2
  exit 1
fi
retry login
retry git fetch --quiet --no-tags origin refs/heads/main
if ! is_ancestor "$GITHUB_SHA" FETCH_HEAD; then
  echo "$GITHUB_SHA is not on main" >&2
  exit 1
fi
published="$(built_from "$repository:main")"
if [[ ! $published =~ ^[0-9a-f]{40}$ ]]; then
  echo "$repository:main does not say which commit it was built from: $published" >&2
  exit 1
fi
tags=("sha-$GITHUB_SHA")
if is_ancestor "$published" "$GITHUB_SHA"; then
  tags+=("main")
else
  echo "$repository:main keeps $published, which is newer than $GITHUB_SHA"
fi
for tag in "${tags[@]}"; do
  docker tag "$image" "$repository:$tag"
  retry docker push "$repository:$tag"
done
digest="$(retry docker buildx imagetools inspect "$repository:sha-$GITHUB_SHA" \
  --format '{{.Manifest.Digest}}')"
if [[ ! $digest =~ ^sha256:[0-9a-f]{64}$ ]]; then
  echo "$repository:sha-$GITHUB_SHA gave no digest: $digest" >&2
  exit 1
fi
echo "digest=$digest" >> "$GITHUB_OUTPUT"
