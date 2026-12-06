# Pluto

Pluto is the Linux outdoor file-backup agent for Exocortex. It runs independently of Updater and Neptune, has its own terminal UI, and appears separately in Saturn's Neptune fleet. One installation connects to one Pluto pipeline.

[Telegram operator interface](docs/telegram.md) describes the separate optional bot, chat approvals, and the Sindri bridge.

## Operator workflow

1. Install the generated `bootstrap.sh` from a signed Pluto release as root. It creates the `pluto` service account and enables `pluto.service`. Installer prerequisites: systemd, curl, OpenSSL and Python 3. The running agent is a single Go binary with no Python dependency.

   ```sh
   curl -fsSL https://github.com/psewdon1m-exocortex/pluto/releases/download/pluto-v0.1.8/bootstrap.sh | sudo sh
   ```
2. In Kernel Register, configure `services.saturn.sni`, `services.saturn.port` and `repositories.pluto.url`. Follow Kernel's existing Volt reference workflow; these resolved values must be non-secret. The repository is an HTTPS GitHub repository containing Pluto releases.
3. In Kernel Settings → Security → Outdoor service tokens, create a token for this installation. Copy the one-time value into `sudo pluto tui` along with Kernel's HTTPS URL.
4. In TUI, open **Files and folders → Add files or folders** and enter only the new absolute paths, one per line; an empty line saves the additions. Existing sources are preserved and duplicates are ignored. An empty addition cancels. **Remove a source** removes only the selected entry from future copying, including a path that no longer exists; stored backups are kept. Removing the last source disables copying. Source changes are blocked while a copy is running: disable copying and wait for it to stop first. Set the interval (60 seconds to one year); the default is 24 hours. The `pluto` Unix account needs read access to these sources and traversal access to their parent directories. Grant only the required file permissions or ACLs.
5. In Saturn Synchronization, select **Pluto · Linux files and folders**, enter a connection name and create a setup code. There is no Host name field. Paste the code into Pluto TUI within 15 minutes.
6. Enable copying separately in TUI. Enrollment itself leaves copying disabled. TUI also supports **Copy now**, status, interval/source changes, disconnect, release checks and verified updates.

Navigate menus with **↑/↓**, select with **Enter** or **→**, and return with **Esc**, **←** or **q**. Number shortcuts still work. Source lists scroll as the selection moves. Text fields use ordinary line input; outdoor tokens and setup codes are hidden. TUI needs `stty` (coreutils) for interactive arrow navigation and restores the original terminal settings on exit or interruption. Piped input uses numbered menus.

The interactive main menu refreshes daemon status while idle, including completion after **Copy now**. If a status read times out or fails, the screen marks the displayed values as **last known** and retries while preserving the selected menu item. A recovered status replaces those values; the refresh itself sends no control command. Exit and interruption restore the terminal settings.

The menu also shows elapsed time for the current run, checked-file and publication counts, and payload request bytes. Elapsed includes network waiting and survives a TUI reattach within the same daemon process; pause/completion freezes it, and **Copy now** starts a new run. After a daemon restart there is no continuous old clock to display. ETA is an approximate file-check estimate only when the existing enumeration has established a total and a positive completion rate. Otherwise it shows estimating, unknown or unavailable. Request bytes include retries and do not prove stored bytes; a long request with no new counters shows waiting for progress rather than diagnosing a network failure.

After a real source-list change, Pluto clears source failures from the previous list and persists the updated status, so reopening TUI or restarting the daemon does not revive that warning. Last-attempt/last-success timestamps and the previous file count remain historical until a new copy finishes. Unrelated access, network and local persistence/audit errors remain visible. If copying is enabled, the next daemon tick starts a copy of the new list; disabled copying stays disabled. Duplicate additions, removal of an unselected path and rejected changes preserve the previous status. **Copy now** refreshes the result manually; reopening TUI only reads the daemon's existing status.

`/etc/nginx/nginx.conf` is saved as `backups/pluto/<connection name>/etc/nginx/nginx.conf`. Selected directories retain their full path and child hierarchy, including empty directories. File contents are stored directly, without ZIP packaging or an archive passphrase. Unix ownership, permissions and timestamps are not restored as file metadata in this initial version.

Only changed contents create versions. Saturn retains at most **10 active versions per file, including the current file**; older archived bytes are removed. Source deletion does not delete a stored copy. An unreadable source does not block healthy sources; the run reports the partial failure and retries after 60 seconds while the regular interval is longer. Copy now also retries immediately. A verified temporary snapshot prevents transferring a file that changed while it was being read. Pluto checks space for that snapshot plus a 16 MiB reserve. Use completed database dump/backup files for consistent database recovery. Symbolic links to regular files copy the target's bytes at the link's original path, including targets outside the selected directory. Directory links, broken/cyclic links and special files are rejected and reported as partial failures; a file is limited to 256 MiB. A link retargeted during snapshotting is retried rather than uploaded under a stale path. Restored link contents are ordinary files; link metadata is not preserved.

### Let's Encrypt certificates

`/etc/letsencrypt/live/<domain>/*.pem` normally links to files in `/etc/letsencrypt/archive/<domain>`. Selecting `/etc/letsencrypt/live` copies those certificate/key bytes under `etc/letsencrypt/live/<domain>/`, and certificate renewal is picked up on the next copy. This behavior follows the operator's 2026-10-11 amendment to Pluto's source contract.

The daemon runs as **pluto**, even when TUI is launched with `sudo`. It needs traversal permission on the `letsencrypt`, `live`, `archive` and domain directories, directory-read permission for traversed source directories, and read permission on the target PEM files. A root-only private key or directory still produces a partial failure; TUI's **Error** shows the failing path and permission guidance. Apply narrowly scoped ACLs through the certificate deployment process and ensure newly renewed files retain the necessary access. Avoid making private keys world-readable. Pluto stores the selected key bytes as ordinary backup files in the assigned Saturn folder, so its storage access must match that sensitivity.

Saturn **Revoke** requires confirmation, invalidates access and preserves stored files and their retained versions. Pluto stops copying when Saturn rejects its credential. Replacement setup codes rotate the existing pipeline credential and preserve its assigned folder. A revoked pipeline is not automatically reactivated or adopted by a new connection of the same name.

## Trust and local operation

The opt-in indexed daemon, migration commands, policies and negotiated features are described in [Indexed daemon and migration](docs/indexed-daemon.md). Existing installations retain their mode until explicit qualified adoption. Its explicitly selected `scale-transfer-v2` stream can support files up to 2 GiB when the server negotiates that limit; the ordinary enrollment/copy path above retains its 256 MiB limit. The 2026-10-16 local audit and remediation built the implementation for amd64/arm64 and exercised native daemon, recovery and interop scenarios. Later RC01 local checks cover the 2 GiB boundary, retained originals and real Kernel enrollment. Production release qualification remains open; see [current qualification](docs/QUALIFICATION_STATUS_2026-10-16.md).

Outdoor tokens only permit Kernel `POST /api/v1/register/resolve` for the three keys above. They cannot access internal service APIs, Constitution, the full Register, secrets, operator functions or Wyvern enrollment. Rotation and revoke take effect immediately. This credential discovers Saturn; the separate Saturn capability authorizes only the assigned Pluto folder, with read/write access and no delete or move rights.

Configuration is `/etc/pluto/config.json` (0600), state is `/var/lib/pluto`, and administration uses `/run/pluto/control.sock` (0600). Directory permissions are 0700. Status and fleet reports contain no credentials. Bootstrap runs the daemon as the dedicated `pluto` account. Its protected configuration survives restart and updates. Saturn's discovered origin is retained, so a Kernel outage does not prevent already configured copying. A new enrollment or Kernel connection must pass discovery again.

Configuration updates sync the file and its directory before reporting success. Persistence errors appear in status and are retried. Operational actions are recorded in two bounded audit files (512 KiB rotation) with time, actor, outcome and correlation ID; tokens and file contents are excluded.

```sh
sudo pluto tui
sudo pluto status
sudo pluto update
systemctl status pluto.service
journalctl -u pluto.service
```

## Release preparation

The dedicated repository is `psewdon1m-exocortex/pluto`. Release signing requires the externally provisioned `PLUTO_RELEASE_PRIVATE_KEY` GitHub Actions repository secret; it is never generated or stored in this repository.

```sh
export PLUTO_VERSION=0.1.5
export PLUTO_REPOSITORY=https://github.com/OWNER/pluto
export PLUTO_RELEASE_KEY_FILE=/protected/pluto-release-key.pem
node scripts/build-release.mjs
```

Use an RSA key of at least 3072 bits with RSA-PSS-SHA256 and a 32-byte salt. The builder cross-compiles static Linux amd64/arm64 binaries, embeds the pinned public key, creates a SHA-256 manifest with the `exocortex.release-signature.v1` envelope in `pluto-release.json.sig.json` and generates the exact-version bootstrap. The `pluto-v*` GitHub workflow uses the `PLUTO_RELEASE_PRIVATE_KEY` secret. Keep the private key outside this repository.

Publication first stages the six exact assets as a visible prerelease. Anonymous verification checks the complete inventory, resolves the published tag to the tested commit and compares every downloaded byte (including the key and bootstrap) with the locally verified candidate. The final Part 12 gate must pass before attaching the qualification report, verifying it anonymously and promoting to a normal, latest release. Pluto's TUI discovers updates through `/releases/latest`; a failed candidate remains a prerelease and is not offered as an update. Concurrent runs for one tag are serialized, and published assets are never overwritten. A candidate can be reused only if its downloaded assets match exactly; rebuilding different bytes (including randomized signatures) under the same tag fails closed and requires a new qualified candidate. An existing final report is retained only when source/tag, policy identity and all qualification results match. Artifact names/downloads are scoped to the run and attempt. Each retry must rerun prerequisites and produce fresh receipts; rerunning publication alone cannot borrow artifacts from an earlier attempt. Conflicting reports block promotion. Receipts and reports are preserved as CI artifacts, including hidden evidence files, even when qualification fails.

Use Go 1.26.11 (`go.mod` pins this toolchain). A release build requires a Git checkout and records its source revision and toolchain in the signed manifest. CI pins Actions by SHA and blocks source/binary vulnerabilities and incomplete Part 12 evidence. Its plan includes the published 117 requirements and a checksum-bound local INT-16 supplement. The release workflow verifies the published Kernel 0.3.11 and Saturn 0.2.10 bytes against `.release`, installs the pinned Kernel dependency graph without lifecycle scripts, then records fresh receipts from the exact source commits: real Kernel outdoor-token discovery/rotation/revoke, Saturn HTTP and PostgreSQL isolation/retention/revoke, and install/start/status/restart/stop under systemd using the built amd64 candidate. Anonymous final asset verification binds bytes to the tested revision and the local pinned public key. Production key provisioning remains an operator input.

Updates are operator initiated. Pluto verifies the signed manifest, artifact repository/version, checksum, size and executable version before stopping the service. Systemctl commands have a 30-second deadline and version probes a 5-second deadline. Replacement hard-links the old executable and atomically renames the candidate over the installed path; file/parent fsync and a protected `.update-pending` journal preserve recovery intent until health proof. A failed start/health check restores the previous binary. An interrupted update is reconciled on the next `sudo pluto update`; the flock is released automatically on process exit. A leftover `.previous` without a pending journal requires operator reconciliation and is never overwritten silently. Sources, credentials and the enabled state are preserved. Updates require the bootstrap installation at `/usr/local/bin/pluto` and root privileges.

Bootstrap limits bytes while receiving (including responses without Content-Length), uses up to three bounded download attempts, verifies health/version after startup and removes a failed first-install binary/unit. Existing configuration/state and trust roots are retained. Native release qualification also waits up to 30 seconds for both systemd activation and the control socket before checking status, including after restart. These tests do not replace native systemd/power-loss qualification of the final signed amd64 and arm64 releases.

## Development

```sh
go test -race ./...
go vet ./...
go build ./cmd/pluto
```

Ordinary CI and release qualification run `bash scripts/run-go-ci.sh`, which discovers every ordinary test, records the actual Go and output-capture exits, and checks the JSON event stream against discovery before running `go vet`. Any skipped test or subtest, missing result, failed package or incomplete capture fails qualification. Fresh reports and raw events are kept under `.release-evidence/go-ci/`. Native owners, isolated API/storage/mount inputs, genuine predecessor executables and signed release fixtures must be provisioned for their required tests; this runner does not grant further waivers. The separate Linux archival check `TestStage3C03ActualHistoricalWriterRefusesV8` is **WAIVED_BY_OWNER / ARCHIVAL_INPUT_UNAVAILABLE** for current acceptance. The check has no passing result. Compatibility of the historical reader with SQLite schema v8 and the safety of that downgrade remain unverified.

The reporter also accepts the fixed C01 test from a separate native scope with `--c01-shard`, `--c01-runner-exit` and `--c01-capture-exit`. Each scope must finish its own packages and every started subtest. The C01 directory must contain `events.jsonl`, the actual combined Go `stdout.log`, `actual-wait.json`, `joined-streams.json`, `prepared-before-Start.json`, `observed-after-exec.json`, `owner-final.json` and `source-inputs.json`. These are actual native-owner receipts and standard Go `test2json` output. The source record uses schema `pluto.c01-ci-source.v1`, the actual `testBinarySHA256`, and a sorted `inputs` array of `{relative, bytes, sha256}` for the current module Go files, `go.mod`, `go.sum` and embedded runtime notices. Missing receipts, changed source/output, incomplete custody, skipped tests or any nonzero Go/producer/capture exit fail accounting. C01 evidence is bounded to 4 MiB per file; changes to embed inputs require review of the source-record schema.

`run-go-ci.sh` delegates to `scripts/go-ci.py`. With no C01 image configured it runs every ordinary test in the original scope. With `PLUTO_GO_CI_C01_IMAGE` configured (the existing environment name is retained), it runs four separate native scopes: C01, proxy reopen, owned-route loss, and `TestCompletionNativeBulkReadbackPauseRestartNoCopies`. Each producer must return actual exit/capture zero. A fixed manifest with schema `pluto.native-ci-scopes.v1` must contain exactly those four case names, distinct absolute evidence directories, `actualRunnerExit` and `actualCaptureExit`. The reporter validates actual receipts, the exact selector and current compiled source for every scope before the other Go invocation excludes only those four anchored names. All scopes use the same source-bound test ELF. Full discovery and combined reporting still require every ordinary test. A missing backend input, failed producer, incomplete manifest or preflight failure leaves the ordinary runtime `NOT_RUN` and fails the job.

Both workflows prepare the native artifacts through `scripts/prepare-c01-ci.sh`; the release workflow uses the actual signed candidate CLI. The helper requires `PLUTO_GO_CI_BULK_INPUTS` to name an absolute regular backend-input manifest, records Go/module/embed inputs before the builds, builds the native owner, root test ELF and standard Go converter with Go 1.26.11, and prepares the Docker runtime from pinned Go/Python base digests. Preparation requires 14 GiB free host RAM and 85 GiB free disk. The first three native producers require 11 GiB free host and Docker VM RAM; bulk requires 17 GiB on both and 85 GiB free disk. These thresholds include the mandatory 8 GiB RAM reserve. Node 24, Python 3, OpenSSH `ssh-keygen`, a local Docker socket/named pipe and the exact preloaded Linux amd64 images are required. Bulk services share an owned loopback network namespace, publish no host ports and admit only explicitly listed existing workloads. The release job lists its PostgreSQL service CID. Select a sufficiently provisioned runner with `PLUTO_NATIVE_CI_RUNNER`; resource thresholds are not reduced automatically.

The experimental local compact launcher mirrors the `quality` job in
`verify.yml`, including all required native and ordinary tests. A successful
compact run measures disk use for that job. Telegram distribution and release
verification and signing run in their separate workflows. Use an ext4 or XFS
block device capped at 10 GiB. Put the clean Pluto checkout and an empty
dedicated Linux Docker daemon on that filesystem, with
its Unix socket and classic `overlay2` data root there. Preload the existing
qualified OCI inputs into that daemon and place the backend manifest on the
same filesystem. Stream image transfers to avoid storing an extra archive.
Set the daemon's `DOCKER_TMPDIR` inside the filesystem. The host OS and
installed Go, Node and Python are runner prerequisites.

The preparation script gives the two locally built public native executables
read-only executable modes for the restricted test containers. Private fixture
state and an externally supplied release executable keep their original modes.

Run the launcher from that checkout.

```sh
python3 -I -B scripts/compact-native-ci.py --filesystem /absolute/ci-mount \
  --docker-socket /absolute/ci-mount/docker.sock \
  --backend-inputs /absolute/ci-mount/backend-inputs.json
```

The launcher measures the same device for build and module caches, fixture
state, Docker layers and volumes, and qualification evidence. It needs at least
512 MiB of remaining headroom at admission and retains a receipt containing
the device capacity, sampled usage, stage exits, and actual native/ordinary
test accounting. The retained-volume guards in native containers confirm that
their filesystems match the admitted device and still fit the compact budget.
The RAM guards, fixture contents, source/image checks and
release signing workflow retain their existing requirements. Once admitted, a
failed test run produces a failure receipt. This profile leaves the hosted
85 GiB policy in place.

Prepare the bulk backend manifest from the reviewed candidate Saturn source with `node scripts/prepare-bulk-backend-inputs.mjs --saturn-source /absolute/candidate/saturn --saturn-image sha256:<exact-image-id> --postgres-image sha256:<exact-image-id> --sftp-image sha256:<exact-image-id> --output /absolute/backend-inputs.json`. The policy fixes 602 source paths, including all 117 up/down migration pairs. The preparer records bytes and SHA-256; the producer must independently match all 602 files in the exact immutable backend image before starting its fixture. Backend images and dependencies must already exist locally; this command does not build, pull, sign or publish them. Configure `PLUTO_GO_CI_BULK_INPUTS` as a repository variable pointing to that runner-provisioned manifest for the remote workflows.

For local use, export `PLUTO_GO_CI_BULK_INPUTS=/absolute/backend-inputs.json`, run `bash scripts/prepare-c01-ci.sh /absolute/fresh/artifact-directory`, pass the resulting `c01.env` values through the process environment, and invoke `bash scripts/run-go-ci.sh`. The public producer `scripts/run-c01-ci.py` accepts explicit prebuilt artifact paths, an immutable runtime image ID and `--case` for C01, proxy or route. The fourth case uses `node scripts/run-bulk-ci.mjs` with the same artifact options plus `--backend-inputs`; `--private-base` optionally selects a retained private directory outside the uploadable output. The original preparation environment names remain compatible. `python3 -I -B scripts/go-ci.py --native-preflight-only` actually prepares and validates all four scopes but explicitly reports ordinary runtime `NOT_RUN` and full ordinary CI false. `check-go-ci.py --native-shards /absolute/scopes.json --validate-native-shards` validates already completed native receipts with the same limited claim. Full reporting additionally requires actual ordinary events and both exits. Genuine predecessor executables, signed release fixtures and isolated inputs for all other required cases remain mandatory.

Bulk adds `bulk-evidence.json` and nine byte/SHA-bound records to the eight standard native receipts: backend inputs, CI helper source inputs, actual backend-image verification, complete pre-fault checkpoint and graph, independent final native proof, original bulk assertions, final cold graph and product readback. The consumer requires the genuine complete PostgreSQL/SFTP/profile/config/authority restore, actual original backend resume, the reviewed native SIGKILL, 32 unchanged resource identities, all original versions and exactly one new example-file version, and actual normal closure of every container. Its private SQL/state/credentials and retained named volumes stay outside uploaded CI evidence. Missing or contradictory proofs fail qualification. This fixture exercises authenticated capabilities connectivity; production heartbeat persistence/statistics need separate acceptance. Local producer qualification does not establish successful remote workflows or full release acceptance.

The original proxy and owned-route daemon restart tests use the separate `run_network_checkpoint.sh` native entry with an explicit final argument naming exactly one reviewed case. Its manifest writer accepts only `TestCompletionDaemonProxyReopenRetainsDeletedSourceOriginal` or `TestCompletionDaemonRestartsAfterOwnedRouteLossWithoutFileEvent`; each requires a fresh data/checkpoint volume pair and `PLUTO_NETWORK_CHECKPOINT_ROOT=/checkpoint`. The Root receipt is published only after genuine archive restoration, whole SQLite/Store.Backup equality and actual product/TLS readback. The original SIGKILL and assertions remain in those tests. The proxy checkpoint preserves a pending upload; the route checkpoint preserves an already committed upload whose reply was lost. Postfault evidence records the original publication and final paused state. The dispatcher provisions these three reviewed scopes and the separate full-backend bulk scope independently. Their local qualification does not constitute full ordinary CI; provisioning and combined reporting for the other required cases remain open.

With the original archival executable available, run the separate check on Linux:

```sh
STAGE3_C_OLD_READER=/absolute/path/to/old-v6-reader \
  go test -race -count=1 -tags=pluto_archival_reader \
  -run '^TestStage3C03ActualHistoricalWriterRefusesV8$' ./internal/pluto/syncstate
```

The archival check fails before execution if the reader is missing or its SHA-256 differs from the original recorded executable.

Dependencies are pinned in `go.mod`/`go.sum`, including SQLite and Unicode NFC support. Supported development/runtime: Linux amd64/arm64. The API and retention tests reside in Saturn; Kernel tests cover outdoor-token restrictions, rotation and revoke. Unversioned local signing fixtures require `PLUTO_ALLOW_UNVERSIONED_TEST_BUILD=1`; their null source identity cannot qualify a production release.

Copy requests allow up to two minutes for response headers while Saturn waits for a storage lease and commits a file, within a five-minute total request deadline. A timeout is reported separately from an unreachable server; the enabled daemon retries a failed copy on its next attempt without revoking its pipeline or replacing the last committed file with partial bytes.
