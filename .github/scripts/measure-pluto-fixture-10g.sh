#!/usr/bin/env bash
set -euo pipefail

# This diagnostic builds the immutable backend and runtime inputs. It runs the
# individually admitted native scopes, with no ordinary suite or bulk claim.
saturn_revision=c19f43a7cfa4ddc9429098b6c10c012eb60f90fd
postgres_ref=postgres:18.1-alpine@sha256:aa6eb304ddb6dd26df23d05db4e5cb05af8951cda3e0dc57731b771e0ef4ab29
sftp_ref=atmoz/sftp:alpine@sha256:81fa92512bf8ead4849f33c1c153907b86d32d77704d1c62a9c70b4316ae9e50
node_ref=node:24-alpine@sha256:d32cdf619f63fe0471182d08996dd516c6275bb5fd31ae06e55a570bd9e1ad43
receipts="${RUNNER_TEMP:?}/pluto-fixture-10g-receipts"
mountpoint="/mnt/pluto-fixture-10g-${GITHUB_RUN_ID:?}"
backing="$RUNNER_TEMP/pluto-fixture-10g.ext4"
mkdir -p "$receipts"
sudo mkdir -p "$mountpoint"
cap_bytes=$((10 * 1024 * 1024 * 1024))
truncate -s "$cap_bytes" "$backing"
mkfs.ext4 -q -F -m 0 "$backing"
sudo mount -o loop,nosuid,nodev "$backing" "$mountpoint"
sudo chown "$(id -u):$(id -g)" "$mountpoint"
mkdir -p "$mountpoint"/{docker,exec,containerd,containerd-state,run,tmp}
export TMPDIR="$mountpoint/tmp"
export DOCKER_HOST="unix://$mountpoint/run/docker.sock"
export DOCKER_BUILDKIT=1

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
  sample final
  {
    printf 'result_exit=%s\n' "$status"
    printf 'explicit_cap_bytes=%s\n' "$cap_bytes"
    printf 'saturn_revision=%s\npluto_revision=%s\n' "$saturn_revision" "$GITHUB_SHA"
    printf 'c01=%s\n' "$(cat "$receipts/c01-status.txt" 2>/dev/null || echo NOT_RUN)"
    printf 'prepared=%s\n' "$(cat "$receipts/prepared-status.txt" 2>/dev/null || echo NOT_RUN)"
    printf 'proxy=%s\n' "$(cat "$receipts/proxy-status.txt" 2>/dev/null || echo NOT_RUN)"
    printf 'route=%s\n' "$(cat "$receipts/route-status.txt" 2>/dev/null || echo NOT_RUN)"
    printf 'native_bulk=NOT_RUN\nordinary_tests=NOT_RUN\nproduction=NOT_RUN\n'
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
  sudo umount "$mountpoint"
  exit "$status"
}
trap cleanup EXIT
{
  printf 'Runner memory:\n'
  grep -E '^Mem(Total|Available):' /proc/meminfo
  printf '\nCapped image and mount:\n'
  stat -c '%s %n' "$backing"
  findmnt --target "$mountpoint" --noheadings --output SOURCE,TARGET,FSTYPE,OPTIONS
} > "$receipts/environment.txt"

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

git init -q "$mountpoint/saturn"
git -C "$mountpoint/saturn" fetch -q --depth=1 https://github.com/psewdon1m-exocortex/saturn.git "$saturn_revision"
git -C "$mountpoint/saturn" checkout -q --detach FETCH_HEAD
test "$(git -C "$mountpoint/saturn" rev-parse HEAD)" = "$saturn_revision"
git clone -q --no-local --depth=1 --branch "${GITHUB_REF_NAME:?}" \
  "https://github.com/${GITHUB_REPOSITORY:?}.git" "$mountpoint/pluto"
test "$(git -C "$mountpoint/pluto" rev-parse HEAD)" = "$GITHUB_SHA"
policy="$mountpoint/pluto/scripts/native-fixture/bulk/backend-policy.json"
printf '%s  %s\n' a6f4c16f0c42a7296943e849e6daa9386c3f69e2d1d09d4dd2828d68db32ee22 "$policy" | sha256sum -c -
sample checkouts

docker pull --platform linux/amd64 "$postgres_ref"
docker pull --platform linux/amd64 "$sftp_ref"
sample supporting-images

fixture_dockerfile="$mountpoint/saturn/Dockerfile.pluto-fixture"
cat > "$fixture_dockerfile" <<DOCKERFILE
FROM $node_ref
WORKDIR /workspace
ENV CI=true PNPM_HOME=/opt/pnpm
LABEL org.opencontainers.image.revision=$saturn_revision
COPY --chown=10001:10001 . .
RUN corepack enable && corepack prepare pnpm@11.24.0 --activate \\
 && pnpm install --frozen-lockfile \\
 && pnpm -r --filter @saturn/api... --filter @saturn/protection... build \\
 && pnpm store prune
DOCKERFILE
docker build --platform linux/amd64 --network host \
  -f "$fixture_dockerfile" -t pluto-saturn-fixture:measurement "$mountpoint/saturn"
sample saturn-image

read_image() {
  docker image inspect --format '{{.Id}} {{.Size}} {{.Os}} {{.Architecture}}' "$1"
}
saturn_image="$(read_image pluto-saturn-fixture:measurement)"
postgres_image="$(read_image "$postgres_ref")"
sftp_image="$(read_image "$sftp_ref")"
{
  printf 'saturn %s\n' "$saturn_image"
  printf 'postgres %s\n' "$postgres_image"
  printf 'sftp %s\n' "$sftp_image"
} > "$receipts/images.txt"
node "$mountpoint/pluto/scripts/prepare-bulk-backend-inputs.mjs" \
  --saturn-source "$mountpoint/saturn" --saturn-image "${saturn_image%% *}" \
  --postgres-image "${postgres_image%% *}" --sftp-image "${sftp_image%% *}" \
  --output "$mountpoint/backend-inputs.json" | tee "$receipts/manifest-preparation.json"

cat > "$mountpoint/verify-image.cjs" <<'VERIFY_IMAGE'
const assert = require('node:assert/strict');
const fs = require('node:fs');
const {createHash} = require('node:crypto');
const manifest = JSON.parse(fs.readFileSync('/fixture-inputs.json'));
assert.equal(manifest.files.length, 612);
assert.equal(manifest.images.saturn, process.env.EXACT_SATURN_IMAGE);
assert.equal(createHash('sha256').update(JSON.stringify(manifest.files)).digest('hex'), manifest.sourceCohortSHA256);
let bytes = 0;
for (const file of manifest.files) {
  const path = '/workspace/' + file.path;
  const stats = fs.lstatSync(path);
  assert(stats.isFile() && !stats.isSymbolicLink(), file.path);
  assert.equal(stats.size, file.bytes, file.path);
  assert.equal(createHash('sha256').update(fs.readFileSync(path)).digest('hex'), file.sha256, file.path);
  bytes += stats.size;
}
assert(fs.existsSync('/workspace/apps/api/node_modules/vitest/vitest.mjs'));
assert(fs.existsSync('/workspace/scripts/sync-lifecycle.mts'));
console.log(JSON.stringify({status:'PASS_EXACT_612_IMAGE_FILES', image:manifest.images.saturn,
  sourceCohortSHA256:manifest.sourceCohortSHA256, policySHA256:manifest.policySHA256, files:manifest.files.length, bytes}));
VERIFY_IMAGE
docker run --rm --network none --read-only --cap-drop ALL --memory 512m --pids-limit 32 \
  --user "$(id -u):$(id -g)" --entrypoint node -e "EXACT_SATURN_IMAGE=${saturn_image%% *}" \
  --mount "type=bind,source=$mountpoint/backend-inputs.json,target=/fixture-inputs.json,readonly" \
  --mount "type=bind,source=$mountpoint/verify-image.cjs,target=/verify-image.cjs,readonly" \
  "${saturn_image%% *}" /verify-image.cjs | tee "$receipts/backend-image-verification.json"
cp "$mountpoint/backend-inputs.json" "$receipts/backend-inputs.json"
sample backend-verified

bash "$mountpoint/pluto/.github/scripts/measure-pluto-native-c01.sh" "$mountpoint" "$receipts"
sample native-complete
