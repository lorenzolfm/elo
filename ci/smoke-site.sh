set -euo pipefail
site_dir="${1:-site}"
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
  test -f "$site_dir/$source_file"
  body="$temp_dir/body"
  response="$(curl --silent --show-error --noproxy '*' --max-time "$request_timeout_s" \
    --output "$body" --write-out '%{http_code}\t%{content_type}' "http://$endpoint$path")"
  status="${response%%$'\t'*}"
  content_type="${response#*$'\t'}"
  content_type="${content_type%%;*}"
  test "$status" = 200
  test "$content_type" = "$expected_type"
  test -s "$body"
  cmp --silent "$body" "$site_dir/$source_file"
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
