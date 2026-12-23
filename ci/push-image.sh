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

[[ $GITHUB_SHA =~ ^[0-9a-f]{40}$ ]]
retry login
head="$(git ls-remote --exit-code origin refs/heads/main)"
head_sha="${head%%[[:space:]]*}"
[[ $head_sha =~ ^[0-9a-f]{40}$ ]]
tags=("sha-$GITHUB_SHA")
if test "$head_sha" = "$GITHUB_SHA"; then
  tags+=("main")
fi
for tag in "${tags[@]}"; do
  docker tag "$image" "$repository:$tag"
  retry docker push "$repository:$tag"
done
digest="$(retry docker buildx imagetools inspect "$repository:sha-$GITHUB_SHA" \
  --format '{{.Manifest.Digest}}')"
[[ $digest =~ ^sha256:[0-9a-f]{64}$ ]]
echo "digest=$digest" >> "$GITHUB_OUTPUT"
