set -euo pipefail
image="$1"
revision="$2"
bitcoind="$3"
docker load --input "$image"
label='{{index .Config.Labels "org.opencontainers.image.revision"}}'
test "$(docker inspect elo:local --format "$label")" = "$revision"
datadir="$(mktemp --directory)"
"$bitcoind" -regtest -datadir="$datadir" -daemonwait
docker run --detach --name elo --read-only --cap-drop ALL \
  --security-opt no-new-privileges --network host elo:local --connect 127.0.0.1 regtest
genesis=0f9188f13cb7b2c71f2a335e3a4fc328bf5beb436012afca590b1a11466e2206
tip="level=info event=tip peer=127.0.0.1:18444 height=0"
tip="$tip hash=$genesis work=$(printf '%064x' 2)"
has_tip() { grep --fixed-strings --line-regexp --quiet "$tip" <<< "$(docker logs elo)"; }
for _ in $(seq 60); do
  has_tip && break
  test "$(docker inspect elo --format '{{.State.Running}}')" = true || break
  sleep 1
done
docker logs elo
has_tip
docker stop --timeout 10 elo
test "$(docker inspect elo --format '{{.State.ExitCode}}')" = 0
