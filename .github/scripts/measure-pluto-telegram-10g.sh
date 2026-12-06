#!/usr/bin/env bash
set -euo pipefail

# Exact source and commands from the independently reviewed Telegram lane.
# This is a fixture-signed distribution only; neither assets nor tags publish.
reviewed=fa4a9a14b7a178b0173fc3fd46f5d52ed6ffe28f
receipts="${RUNNER_TEMP:?}/pluto-telegram-10g-receipts"
# The original tests form real UNIX socket names under Go's temp directory.
# Keep their physical path short on the dedicated GitHub-hosted VM.
mountpoint="/mnt/pt"
backing="$RUNNER_TEMP/pluto-telegram-10g.ext4"
cap_bytes=$((10 * 1024 * 1024 * 1024))
mkdir -p "$receipts"
sudo mkdir "$mountpoint"
truncate -s "$cap_bytes" "$backing"
mkfs.ext4 -q -F -m 0 "$backing"
sudo mount -o loop,nosuid,nodev "$backing" "$mountpoint"
sudo chown "$(id -u):$(id -g)" "$mountpoint"
mkdir -p "$mountpoint"/{docker,exec,containerd,containerd-state,run,t,g,go-build,go-mod,go-path,go-bin,docker-config,xdg-cache,xdg-config,xdg-data,xdg-state,tools,host-go}
export TMPDIR="$mountpoint/t"
export GOENV=off GOTOOLCHAIN=local GOTELEMETRY=off
export GOCACHE="$mountpoint/go-build" GOMODCACHE="$mountpoint/go-mod" GOTMPDIR="$mountpoint/g"
export GOPATH="$mountpoint/go-path" GOBIN="$mountpoint/go-bin"
export DOCKER_CONFIG="$mountpoint/docker-config" XDG_CACHE_HOME="$mountpoint/xdg-cache"
export XDG_CONFIG_HOME="$mountpoint/xdg-config" XDG_DATA_HOME="$mountpoint/xdg-data" XDG_STATE_HOME="$mountpoint/xdg-state"
export DOCKER_HOST="unix://$mountpoint/run/docker.sock"
export PATH="$mountpoint/tools:$mountpoint/host-go/bin:$PATH"
race=NOT_RUN
distribution=NOT_RUN
bootstrap=NOT_RUN

sample() {
  local phase="$1"
  printf '%s %s %s\n' "$(date -u +%FT%TZ)" "$phase" \
    "$(df -B1 --output=size,used,avail "$mountpoint" | tail -1 | xargs)" >> "$receipts/filesystem.tsv"
}
sample begin
(while true; do sample poll; sleep 1; done) &
sampler=$!
cleanup() {
  local status=$?
  trap - EXIT
  kill "$sampler" 2>/dev/null || true
  wait "$sampler" 2>/dev/null || true
  cd "$RUNNER_TEMP"
  sample final
  {
    printf 'result_exit=%s\nreviewed_pluto_revision=%s\nscratch_revision=%s\n' "$status" "$reviewed" "$GITHUB_SHA"
    printf 'explicit_cap_bytes=%s\n' "$cap_bytes"
    printf 'race=%s\nfixture_signed_distribution=%s\nisolated_bootstrap=%s\n' "$race" "$distribution" "$bootstrap"
    printf 'publication=NOT_RUN\nnative_bulk=NOT_RUN\nordinary_tests=NOT_RUN\nproduction=NOT_RUN\n'
    awk '$4>max{max=$4} END{printf "peak_sampled_filesystem_used_bytes=%.0f\n",max}' "$receipts/filesystem.tsv"
  } | tee "$receipts/status.txt"
  if [[ -f "$mountpoint/run/docker.pid" ]]; then
    sudo kill "$(cat "$mountpoint/run/docker.pid")" 2>/dev/null || true
  fi
  if [[ -f "$mountpoint/run/containerd.pid" ]]; then
    sudo kill "$(cat "$mountpoint/run/containerd.pid")" 2>/dev/null || true
  fi
  wait "${engine_launch:-0}" 2>/dev/null || true
  wait "${containerd_launch:-0}" 2>/dev/null || true
  local cleanup_status=0
  sudo umount "$mountpoint" || cleanup_status=$?
  printf 'cleanup_exit=%s\n' "$cleanup_status" | tee -a "$receipts/status.txt"
  if [[ "$status" == 0 ]]; then status="$cleanup_status"; fi
  exit "$status"
}
trap cleanup EXIT
findmnt --target "$mountpoint" --noheadings --output SOURCE,TARGET,FSTYPE,OPTIONS > "$receipts/mount.txt"

sudo -- sh -c '
  echo $$ > "$1/run/containerd.pid"
  exec containerd --root "$1/containerd" --state "$1/containerd-state" --address "$1/run/containerd.sock"
' sh "$mountpoint" > "$receipts/containerd.log" 2>&1 &
containerd_launch=$!
sudo dockerd --host "$DOCKER_HOST" --group "$(id -gn)" \
  --data-root "$mountpoint/docker" --exec-root "$mountpoint/exec" \
  --pidfile "$mountpoint/run/docker.pid" --containerd "$mountpoint/run/containerd.sock" \
  --storage-driver overlay2 --iptables=false --ip6tables=false --bridge=none \
  > "$receipts/docker.log" 2>&1 &
engine_launch=$!
for _ in {1..45}; do
  if docker info --format '{{.DockerRootDir}} {{.MemTotal}} {{.Driver}}' > "$receipts/docker.info" 2>/dev/null; then break; fi
  sleep 1
done
read -r actual_root _ < "$receipts/docker.info"
[[ "$actual_root" == "$mountpoint/docker" ]]
test "$(stat -c %d "$actual_root")" = "$(stat -c %d "$mountpoint")"

git init -q "$mountpoint/pluto"
git -C "$mountpoint/pluto" fetch -q --depth=1 "https://github.com/${GITHUB_REPOSITORY:?}.git" "$reviewed"
git -C "$mountpoint/pluto" checkout -q --detach FETCH_HEAD
cd "$mountpoint/pluto"
test "$(git rev-parse HEAD)" = "$reviewed"
test -z "$(git status --porcelain --untracked-files=all)"
go_ref=golang@sha256:957952ae74dc010608717144399a59a2c6e82ea03d63be1c7ff6577c5a135f93
node_ref=node:24-bookworm
docker pull --platform linux/amd64 "$go_ref"
docker pull --platform linux/amd64 "$node_ref"
go_source="$(docker create --network none --read-only --cap-drop ALL --platform linux/amd64 "$go_ref" /bin/true)"
node_source="$(docker create --network none --read-only --cap-drop ALL --platform linux/amd64 "$node_ref" /bin/true)"
docker cp "$go_source:/usr/local/go/." "$mountpoint/host-go"
docker cp "$node_source:/usr/local/bin/node" "$mountpoint/tools/node"
docker rm "$go_source" "$node_source"
test "$(go env GOVERSION)" = go1.26.11
test "$(node -p 'process.versions.node.split(".")[0]')" = 24
{
  go version
  node --version
  docker image inspect --format '{{.Id}} {{.Size}} {{.Os}} {{.Architecture}} {{json .RepoDigests}}' "$go_ref" "$node_ref"
} > "$receipts/toolchain.txt"
sample complete-toolchain

race=FAILED
go test -race ./internal/telegram ./cmd/pluto-telegram | tee "$receipts/race.log"
race=PASS
sample race-passed

distribution=FAILED
(
  set -euo pipefail
  umask 077
  export PLUTO_REPOSITORY="https://github.com/$GITHUB_REPOSITORY"
  export PLUTO_RELEASE_KEY_FILE="$mountpoint/t/pluto-fixture-key.pem"
  trap 'rm -f "$PLUTO_RELEASE_KEY_FILE"' EXIT
  openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:3072 -out "$PLUTO_RELEASE_KEY_FILE"
  node scripts/build-release.mjs
  version="$(tr -d '[:space:]' < .release/pluto.version)"
  GITHUB_SHA="$reviewed" node scripts/verify-release.mjs dist dist/release-public.pem "$version" "$reviewed" "$PLUTO_REPOSITORY"
) | tee "$receipts/distribution.log"
distribution=PASS
du -sb dist > "$receipts/distribution-size.txt"
sample distribution-passed

bootstrap=FAILED
docker run --rm --cpus 1 --memory 768m --network none \
  --env PLUTO_BOOTSTRAP_FIXTURE=1 --env PLUTO_RELEASE_FIXTURE_DIR=/assets \
  -v "$PWD:/source:ro" -v "$PWD/dist:/assets:ro" -w /source \
  node:24-bookworm node --test scripts/telegram-bootstrap.test.mjs | tee "$receipts/bootstrap.log"
bootstrap=PASS
sample bootstrap-passed
