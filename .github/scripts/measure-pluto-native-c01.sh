#!/usr/bin/env bash
set -euo pipefail

cap="${1:?owned 10 GiB filesystem}"
receipts="${2:?fixture receipts directory}"
cd "$cap/pluto"
test -z "$(git status --porcelain --untracked-files=all)"

# Use the same immutable toolchain image as Dockerfile.ci. The extracted host
# toolchain, Go caches and the daemon's own copy are all counted by the cap.
go_ref=golang@sha256:957952ae74dc010608717144399a59a2c6e82ea03d63be1c7ff6577c5a135f93
grep -Fx "FROM $go_ref AS qualified_go" scripts/native-fixture/Dockerfile.ci
docker pull --platform linux/amd64 "$go_ref"
compiler_container="$(docker create --network none --read-only --cap-drop ALL \
  --platform linux/amd64 "$go_ref" /bin/true)"
mkdir "$cap/host-go"
docker cp "$compiler_container:/usr/local/go/." "$cap/host-go"
docker rm "$compiler_container"
export PATH="$cap/host-go/bin:$PATH"
export GOENV=off GOTOOLCHAIN=local GOTELEMETRY=off
test "$(go env GOVERSION)" = go1.26.11

export PLUTO_GO_CI_COMPACT_ROOT="$cap"
export PLUTO_GO_CI_BULK_INPUTS="$cap/backend-inputs.json"
export DOCKER_BUILDKIT=0
unset DOCKER_CONTEXT BUILDX_BUILDER
export TMPDIR="$cap/tmp"
export GOCACHE="$cap/go-build-cache" GOMODCACHE="$cap/go-module-cache" GOTMPDIR="$cap/go-temp"
export GOPATH="$cap/go-path" GOBIN="$cap/go-bin"
export DOCKER_CONFIG="$cap/docker-config" XDG_CACHE_HOME="$cap/xdg-cache"
export XDG_CONFIG_HOME="$cap/xdg-config" XDG_DATA_HOME="$cap/xdg-data" XDG_STATE_HOME="$cap/xdg-state"
export PLUTO_GO_CI_EVIDENCE_DIR="$cap/evidence" PLUTO_GO_CI_BULK_PRIVATE_BASE="$cap/private-bulk"
mkdir -m 700 "$GOCACHE" "$GOMODCACHE" "$GOTMPDIR" "$GOPATH" "$GOBIN" \
  "$DOCKER_CONFIG" "$XDG_CACHE_HOME" "$XDG_CONFIG_HOME" "$XDG_DATA_HOME" "$XDG_STATE_HOME" \
  "$PLUTO_GO_CI_EVIDENCE_DIR" "$PLUTO_GO_CI_BULK_PRIVATE_BASE"

{
  grep -E '^Mem(Total|Available):' /proc/meminfo
  go version
  df -B1 --output=size,used,avail "$cap"
} > "$receipts/before-build-admission.txt"
artifacts="$cap/prepared"
trap 'if [[ -f "$artifacts/build-admission.json" ]]; then cp "$artifacts/build-admission.json" "$receipts/build-admission.json"; fi' EXIT
bash scripts/prepare-c01-ci.sh "$artifacts"
cp "$artifacts/test-binaries.json" "$receipts/test-binaries.json"
# The producer's sealed container intentionally has no DAC override. These are
# locally generated public ELF files, like the six test binaries and converter.
for binary in pluto-native-owner pluto-ci; do
  path="$artifacts/$binary"
  test -f "$path" && test ! -L "$path"
  sha256sum "$path" > "$receipts/$binary.sha256"
  chmod 0555 "$path"
  sha256sum -c "$receipts/$binary.sha256"
done
image="$(sed -n 's/^PLUTO_GO_CI_C01_IMAGE=//p' "$artifacts/c01.env")"
[[ "$image" =~ ^sha256:[a-f0-9]{64}$ ]]
docker image inspect --format 'native-runtime {{.Id}} {{.Size}} {{.Os}} {{.Architecture}}' "$image" >> "$receipts/images.txt"

run_native() {
  local label="$1" case_name="$2" output
  output="$PLUTO_GO_CI_EVIDENCE_DIR/$label"
  printf 'FAILED\n' > "$receipts/$label-status.txt"
  local result=0
  python3 -I -B scripts/run-c01-ci.py --case "$case_name" \
    --source-inputs "$artifacts/source-inputs.json" --test-binary "$artifacts/pluto.test" \
    --cli "$artifacts/pluto-ci" --owner "$artifacts/pluto-native-owner" \
    --converter "$artifacts/test2json" --image "$image" --docker-host "$DOCKER_HOST" \
    --output "$output" || result=$?
  for file in admission.json execution.json actual-wait.json producer-result.json; do
    if [[ -f "$output/$file" ]]; then
      cp "$output/$file" "$receipts/$label-$file"
    fi
  done
  if [[ "$result" -ne 0 ]]; then
    for file in producer.stdout.log producer.stderr.log; do
      if [[ -f "$output/$file" ]]; then
        sha256sum "$output/$file" >> "$receipts/$label-log-digests.txt"
        grep -Eai 'fatal|panic|fail|error|unavailable|no space|denied' "$output/$file" \
          | grep -Eavi 'credential|authorization|password|secret|token|bearer|key|https?://' \
          | tail -n 12 | cut -c 1-400 >> "$receipts/$label-redacted-error.txt" || true
      fi
    done
    return "$result"
  fi
  python3 -I -B - "$output/producer-result.json" "$case_name" <<'PROOF'
import json, sys
from pathlib import Path
proof = json.loads(Path(sys.argv[1]).read_bytes())
assert proof['case'] == sys.argv[2] and proof['status'] == 'PASS_REQUIRED_NATIVE_SCOPE'
assert proof['actualAttachedExit'] == proof['converterActualExit'] == 0
assert proof['fullOrdinaryCiGreen'] is False
PROOF
  printf 'PASS_REQUIRED_NATIVE_SCOPE\n' > "$receipts/$label-status.txt"
}

run_native c01 TestStage3C01OrdinaryDaemonRestartBackupSemantics
run_native prepared TestStage3C12NativeReviewedPolicyScopesAndRestart
run_native proxy TestCompletionDaemonProxyReopenRetainsDeletedSourceOriginal
run_native route TestCompletionDaemonRestartsAfterOwnedRouteLossWithoutFileEvent
