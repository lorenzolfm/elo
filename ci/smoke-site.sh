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
    docker rm --force "$container_id" >/dev/null || exit_status=1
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
test "$(docker exec "$container_id" id -u)" -gt 0
test "$(docker exec "$container_id" id -g)" -gt 0
endpoint="$(docker port "$container_id" 8080/tcp)"
[[ $endpoint =~ ^127\.0\.0\.1:[0-9]+$ ]]
for (( attempt = 1; attempt <= readiness_attempts_max; attempt += 1 )); do
  curl --silent --fail --noproxy '*' --max-time "$request_timeout_s" \
    --output /dev/null "http://$endpoint/" && break
  test "$(docker inspect "$container_id" --format '{{.State.Running}}')" = true || break
  sleep 1
done
for asset in \
  /:index.html:text/html \
  /styles.css:styles.css:text/css \
  /app.js:app.js:application/javascript \
  /favicon.svg:favicon.svg:image/svg+xml
do
  IFS=: read -r path source_file expected_type <<< "$asset"
  test -f "$site_dir/$source_file"
  size_bytes="$(stat --format=%s -- "$site_dir/$source_file")"
  test "$size_bytes" -gt 0
  body="$temp_dir/$source_file"
  response="$(curl --silent --show-error --noproxy '*' --max-time "$request_timeout_s" \
    --max-filesize "$size_bytes" --output "$body" \
    --write-out '%{http_code}\t%{content_type}' "http://$endpoint$path")"
  status="${response%%$'\t'*}"
  content_type="${response#*$'\t'}"
  content_type="${content_type%%;*}"
  test "$status" = 200
  test "$content_type" = "$expected_type"
  cmp --silent "$body" "$site_dir/$source_file"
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
