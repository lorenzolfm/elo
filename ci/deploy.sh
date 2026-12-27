set -euo pipefail
shopt -s inherit_errexit
: "${GHCR_USERNAME:?}" "${GHCR_TOKEN:?}" "${HOMELAB_REPO_TOKEN:?}"
homelab_deploy_key="${HOMELAB_DEPLOY_KEY:-}"
unset HOMELAB_DEPLOY_KEY

repository=ghcr.io/lorenzolfm/elo
manifests=(apps/elo/signet.yaml apps/elo/testnet4.yaml)
sha="$(git rev-parse HEAD)"
work="$(mktemp --directory)"
trap 'rm --recursive --force -- "$work"' EXIT
export REGISTRY_AUTH_FILE="$work/auth.json" GIT_TERMINAL_PROMPT=0

retry() {
  if (( $# == 0 )); then
    echo "retry requires an action" >&2
    exit 1
  fi
  local action="$1"
  shift
  local retry_delays_seconds=(5 10 20)
  local attempt_index delay_seconds status
  for (( attempt_index = 0; attempt_index <= ${#retry_delays_seconds[@]}; attempt_index++ )); do
    status=0
    case "$action" in
      login)
        if (( $# != 0 )); then
          echo "login takes no arguments" >&2
          exit 1
        fi
        login || status=$?
        ;;
      fetch_main)
        if (( $# != 0 )); then
          echo "fetch_main takes no arguments" >&2
          exit 1
        fi
        fetch_main || status=$?
        ;;
      clone_homelab)
        if (( $# != 1 )); then
          echo "clone_homelab requires one target path" >&2
          exit 1
        fi
        clone_homelab "$1" || status=$?
        ;;
      *)
        echo "unknown retry action: $action" >&2
        exit 1
        ;;
    esac
    if (( status == 0 )); then
      return 0
    fi
    if (( attempt_index < ${#retry_delays_seconds[@]} )); then
      delay_seconds="${retry_delays_seconds[attempt_index]}"
      echo "exit code $status, next try in ${delay_seconds}s: $action${*:+ $*}" >&2
      sleep "$delay_seconds" || return $?
    else
      return "$status"
    fi
  done
}

keep_build() {
  local roots=/nix/var/nix/gcroots/deploy
  if [ -d "$roots" ] && [ -w "$roots" ]; then
    ln -sfnT "$ELO_IMAGE" "$roots/elo"
  fi
}

registry() {
  skopeo --tmpdir "$work" --command-timeout 5m "$@"
}

login() {
  if [[ -z ${GHCR_USERNAME:-} ]]; then
    echo "login requires GHCR_USERNAME" >&2
    exit 1
  fi
  if [[ -z ${GHCR_TOKEN:-} ]]; then
    echo "login requires GHCR_TOKEN" >&2
    exit 1
  fi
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
  timeout --kill-after=30s 2m git fetch --quiet --no-tags https://github.com/lorenzolfm/elo.git refs/heads/main
}

main_tip() {
  local commit
  retry fetch_main || return $?
  commit="$(git rev-parse --verify 'FETCH_HEAD^{commit}')" || return $?
  if [[ ! $commit =~ ^[0-9a-f]{40}$ ]]; then
    echo "main_tip resolved to invalid commit: $commit" >&2
    exit 1
  fi
  echo "$commit"
}

clone_homelab() {
  if (( $# != 1 )); then
    echo "clone_homelab requires one target path" >&2
    exit 1
  fi
  if [[ -z ${work:-} ]]; then
    echo "clone_homelab requires work directory" >&2
    exit 1
  fi
  if [[ ! -d $work ]]; then
    echo "clone_homelab work directory does not exist: $work" >&2
    exit 1
  fi
  local target="$1"
  if [[ $target != "$work/"* ]]; then
    echo "clone_homelab target must be inside work directory: $target" >&2
    exit 1
  fi
  local name="${target#"$work/"}"
  if [[ ! $name =~ ^homelab-[1-9][0-9]*$ ]]; then
    echo "clone_homelab target must match $work/homelab-<n>: $target" >&2
    exit 1
  fi
  rm --recursive --force -- "$target" \
    && timeout --kill-after=30s 2m git clone --quiet --depth 1 --branch main https://github.com/lorenzolfm/homelab.git "$target" \
    && test -d "$target/.git"
}

is_ancestor() {
  git merge-base --is-ancestor "$1" "$2" 2>/dev/null
}

only_site_changed() {
  git diff --quiet "$1" "$2" -- . ':!site' ':!.github/workflows/site.yml'
}

pinned() {
  local homelab="$1" manifest image revision commit=""
  for manifest in "${manifests[@]}"; do
    image="$(grep --extended-regexp \
      "^[[:space:]]*(-[[:space:]]+)?(image|reference):.*ghcr\.io/lorenzolfm/elo([^-._/a-z0-9]|$)" \
      "$homelab/$manifest" || true)"
    if [[ ! $image =~ ^\ +image:\ ghcr\.io/lorenzolfm/elo:(main|[0-9a-f]{40})@(sha256:[0-9a-f]{64})$ ]]; then
      echo "$manifest must have one elo image tagged main or <commit>; any other tag holds the deploy" >&2
      return 1
    fi
    revision="${BASH_REMATCH[1]}"
    if [[ $revision == main ]]; then
      revision="$(built_from "docker://$repository@${BASH_REMATCH[2]}")"
    fi
    if [[ -n $commit && $revision != "$commit" ]]; then
      echo "homelab pins elo to two commits: $commit and $revision" >&2
      return 1
    fi
    commit="$revision"
  done
  echo "$commit"
}

built="$(built_from "docker-archive:$ELO_IMAGE")"
if [[ $built != "$sha" ]]; then
  echo "the image was built from $built, not from $sha" >&2
  exit 1
fi

retry login
unset GHCR_USERNAME GHCR_TOKEN

copy --digestfile "$work/digest" "docker-archive:$ELO_IMAGE" "docker://$repository:sha-$sha"
digest="$(< "$work/digest")"
if [[ ! $digest =~ ^sha256:[0-9a-f]{64}$ ]]; then
  echo "the push of $sha gave no digest: $digest" >&2
  exit 1
fi
copy --preserve-digests "docker://$repository@$digest" "docker://$repository:$sha"
tip="$(main_tip)"
if [[ $tip == "$sha" ]]; then
  copy --preserve-digests "docker://$repository@$digest" "docker://$repository:main"
fi

export GH_TOKEN="$HOMELAB_REPO_TOKEN"
unset HOMELAB_REPO_TOKEN
export GIT_CONFIG_COUNT=1 GIT_CONFIG_KEY_0=credential.https://github.com.helper
export GIT_CONFIG_VALUE_0='!gh auth git-credential'

for attempt in 1 2 3; do
  homelab="$work/homelab-$attempt"
  retry clone_homelab "$homelab"
  deployed="$(pinned "$homelab")"
  if [[ $deployed == "$sha" ]]; then
    keep_build
    echo "homelab runs $sha"
    exit
  fi
  if ! is_ancestor "$deployed" "$sha"; then
    tip="$(main_tip)"
    if is_ancestor "$sha" "$deployed" && is_ancestor "$deployed" "$tip"; then
      echo "homelab already runs $deployed, which is newer than $sha"
      exit
    fi
    echo "homelab pins $deployed, which is not in the history of $sha: not deploying" >&2
    exit 1
  fi
  if only_site_changed "$deployed" "$sha"; then
    echo "homelab keeps $deployed: only the site changed up to $sha"
    exit
  fi
  if (( attempt == 3 )); then
    break
  fi
  (
    cd "$homelab"
    pins=()
    for manifest in "${manifests[@]}"; do
      pins+=(--pin "$manifest=$repository@$digest")
    done
    HOMELAB_DEPLOY_KEY="$homelab_deploy_key" python3 .github/scripts/image_deploy.py \
      --app elo --source lorenzolfm/elo --sha "$sha" "${pins[@]}"
  )
done
echo "homelab still pins $deployed after two deploys of $sha" >&2
exit 1
