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
revalidated="no-cache"
kept="public, max-age=2592000"
assets=(
  "/|index.html|text/html|$revalidated"
  "/styles.css|styles.css|text/css|$revalidated"
  "/app.js|app.js|application/javascript|$revalidated"
  "/favicon.svg|favicon.svg|image/svg+xml|$revalidated"
  "/share.jpg|share.jpg|image/jpeg|$revalidated"
)
for font in archivo martian-mono; do
  assets+=("/fonts/$font.woff2|fonts/$font.woff2|font/woff2|$kept")
  assets+=("/fonts/$font-OFL.txt|fonts/$font-OFL.txt|text/plain|$revalidated")
done
stills_count=0
for still in "$site_dir"/stills/*.webp; do
  test -f "$still"
  name="${still##*/}"
  assets+=("/stills/$name|stills/$name|image/webp|$kept")
  stills_count=$(( stills_count + 1 ))
done
test "$stills_count" -gt 0
mkdir "$temp_dir/fonts" "$temp_dir/stills"
for asset in "${assets[@]}"; do
  IFS='|' read -r path source_file expected_type expected_cache <<< "$asset"
  test -f "$site_dir/$source_file"
  size_bytes="$(stat --format=%s -- "$site_dir/$source_file")"
  test "$size_bytes" -gt 0
  body="$temp_dir/$source_file"
  response="$(curl --silent --show-error --noproxy '*' --max-time "$request_timeout_s" \
    --max-filesize "$size_bytes" --output "$body" \
    --write-out '%{http_code}\t%{content_type}\t%header{cache-control}' "http://$endpoint$path")"
  IFS=$'\t' read -r status content_type cache_control <<< "$response"
  content_type="${content_type%%;*}"
  test "$status" = 200
  test "$content_type" = "$expected_type"
  test "$cache_control" = "$expected_cache"
  cmp --silent "$body" "$site_dir/$source_file"
done
grep --fixed-strings --quiet '<title>elo, a Bitcoin node written in Rust</title>' "$temp_dir/index.html"
grep --fixed-strings --quiet 'href="favicon.svg"' "$temp_dir/index.html"
grep --fixed-strings --quiet 'href="styles.css"' "$temp_dir/index.html"
grep --fixed-strings --quiet 'href="fonts/archivo.woff2"' "$temp_dir/index.html"
grep --fixed-strings --quiet 'url("fonts/martian-mono.woff2")' "$temp_dir/styles.css"
grep --fixed-strings --quiet 'src="app.js"' "$temp_dir/index.html"
grep --fixed-strings --quiet '<meta property="og:image" content="https://elo.lorenzo.sh/share.jpg">' "$temp_dir/index.html"
grep --fixed-strings --quiet '<meta name="twitter:image" content="https://elo.lorenzo.sh/share.jpg">' "$temp_dir/index.html"
missing_status="$(curl --silent --show-error --noproxy '*' --max-time "$request_timeout_s" \
  --output /dev/null --write-out '%{http_code}' "http://$endpoint/does-not-exist")"
test "$missing_status" = 404
docker stop --timeout "$stop_timeout_s" "$container_id" >/dev/null
test "$(docker inspect "$container_id" --format '{{.State.Running}}')" = false
test "$(docker inspect "$container_id" --format '{{.State.ExitCode}}')" = 0
