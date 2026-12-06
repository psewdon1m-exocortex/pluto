//go:build linux

package telegram

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func unixHTTP(t *testing.T, address string, handler http.Handler) {
	t.Helper()
	listener, err := net.Listen("unix", address)
	if err != nil {
		t.Fatal(err)
	}
	server := &http.Server{Handler: handler}
	t.Cleanup(func() { _ = server.Close() })
	go func() { _ = server.Serve(listener) }()
}

func nativeFixture(t *testing.T) NativeConfig {
	t.Helper()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	return NativeConfig{
		PlutoBinary: "/bin/true", PlutoConfig: filepath.Join(dir, "pluto.json"), PlutoState: dir,
		PlutoSocket: filepath.Join(dir, "p.sock"), SindriBinary: filepath.Join(dir, "sindri"),
		SecretsDir: dir, ProfilesDir: dir,
	}
}

func TestLinuxSocketBridgeAndActualSindriSubprocess(t *testing.T) {
	config := nativeFixture(t)
	fixture := `#!/bin/sh
body=$(cat)
case "$body" in
  *meta.help*) printf '%s\n' '{"status":"success","data":{"version":"0.9.0","commands":[{"action":"system.info","description":"system status"},{"action":"fixture.change","description":"fixture mutation"},{"action":"fixture.params","title":"Fixture settings","inputs":[{"name":"pin","type":"password","required":true}]},{"action":"fixture.oversized","inputs":[{"name":"pin","type":"password","required":true}]},{"action":"unsafe.shell","available":true},{"action":"fixture.disabled","available":false}]}}' ;;
  *fixture.change*) printf '%s\n' '{"type":"progress"}' '{"type":"result","status":"approval_required","approval_id":"fixture","plan_hash":"fixture-digest","plan":"` + strings.Repeat("synthetic step. ", 450) + `End of the native plan."}' ;;
  *fixture.oversized*) printf '%s\n' '{"status":"approval_required","approval_id":"fixture","plan_hash":"fixture-digest","plan":"` + strings.Repeat("X", 90000) + `"}' ;;
  *) printf '%s\n' '{"status":"success","data":{"probe":"fixture"}}' ;;
esac
`
	if err := os.WriteFile(config.SindriBinary, []byte(fixture), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(config.SecretsDir, "only-fixture"), []byte("X"), 0600); err != nil {
		t.Fatal(err)
	}
	unixHTTP(t, config.PlutoSocket, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.URL.Path != "/status" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("X-Pluto-Review-Version", "pluto-fixture")
		_, _ = w.Write([]byte(`{"version":"pluto-fixture","token":"internal-secret"}`))
	}))
	native, err := NewNative(config)
	if err != nil {
		t.Fatal(err)
	}
	helper := filepath.Join(config.PlutoState, "h.sock")
	receipts, err := OpenReceipts(t.Context(), filepath.Join(config.PlutoState, "receipts.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = receipts.Close() })
	unixHTTP(t, helper, HelperHandler(t.Context(), native, receipts))
	client, err := NewLocalExecutor(helper)
	if err != nil {
		t.Fatal(err)
	}
	actions, err := client.Actions(t.Context())
	if err != nil || !slices.ContainsFunc(actions, func(action Action) bool {
		return action.ID == "sindri.fixture.change" && action.Review
	}) {
		t.Fatalf("missing dynamic action: %v, %v", len(actions), err)
	}
	if !slices.ContainsFunc(actions, func(action Action) bool {
		return action.ID == "sindri.fixture.params" && action.Title == "Fixture settings" && len(action.Parameters) == 1 &&
			action.Parameters[0].Required && action.Parameters[0].Secret && slices.Contains(action.SecretKeys, "pin")
	}) {
		t.Fatal("Sindri input metadata was not preserved")
	}
	for _, denied := range []string{"sindri.unsafe.shell", "sindri.fixture.disabled"} {
		result, err := client.Run(t.Context(), Request{ID: "0123456789abcdef0123", AttemptID: randomID(), Action: denied, Inputs: json.RawMessage("{}")})
		if err != nil || !result.Failed {
			t.Fatalf("helper allowed catalog action %s: %+v %v", denied, result, err)
		}
	}
	result, err := client.Run(t.Context(), reviewedRequest(actions, "sindri.fixture.params", "{}"))
	if err != nil || !strings.Contains(result.NeedInput, "pin") {
		t.Fatalf("helper did not request the missing input: %+v %v", result, err)
	}
	for _, item := range []struct{ id, want string }{
		{"pluto.status", "pluto-fixture"}, {"sindri.system.info", "fixture"},
		{"sindri.fixture.change", "End of the native plan."},
	} {
		result, err := client.Run(t.Context(), reviewedRequest(actions, item.id, "{}"))
		if err != nil || !strings.Contains(result.Summary, item.want) || strings.Contains(result.Summary, "internal-secret") {
			t.Fatalf("unexpected socket result: %+v %v", result, err)
		}
	}
	oversized := reviewedRequest(actions, "sindri.fixture.oversized", `{"pin":{"secret_ref":"only-fixture"}}`)
	result, err = client.Run(t.Context(), oversized)
	if err != nil || !result.Failed || result.Approval != nil || !strings.Contains(result.Summary, "превышает") {
		t.Fatalf("executor offered approval for an incomplete review: %+v %v", result, err)
	}
	expired := reviewedRequest(actions, "sindri.fixture.change", "{}")
	past := time.Now().Add(-time.Minute)
	expired.Approval = &Approval{ID: "fixture", PlanHash: "fixture-digest", ExpiresAt: &past}
	result, err = client.Run(t.Context(), expired)
	if err != nil || !result.Failed || result.Approval != nil || !strings.Contains(result.Summary, "истёк") {
		t.Fatalf("executor dispatched an expired approval: %+v %v", result, err)
	}
}

func TestLinuxSignedSindriInstallationAndRollback(t *testing.T) {
	config := nativeFixture(t)
	pub, private, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	versions := map[string][]byte{}
	for _, version := range []string{"1.2.3", "1.2.4"} {
		versions[version] = fmt.Appendf(nil, `#!/bin/sh
cat >/dev/null
printf '%%s\n' '{"status":"success","data":{"version":"%s","commands":[{"action":"meta.help"}]}}'
`, version)
	}
	var mu sync.Mutex
	selected := "1.2.3"
	var server *httptest.Server
	server = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		if r.URL.Path == "/manifest" {
			binary := versions[selected]
			digest := sha256.Sum256(binary)
			payload, _ := json.Marshal(releaseManifest{Version: selected, URL: server.URL + "/binary/" + selected, SHA256: hex.EncodeToString(digest[:]), Bytes: int64(len(binary))})
			sig := ed25519.Sign(private, payload)
			_ = json.NewEncoder(w).Encode(signedManifest{Manifest: payload, Signature: base64.StdEncoding.EncodeToString(sig)})
			return
		}
		version := strings.TrimPrefix(r.URL.Path, "/binary/")
		_, _ = w.Write(versions[version])
	}))
	defer server.Close()
	config.ManagedSindri = &ManagedSindri{
		Directory: config.PlutoState, ManifestURL: server.URL + "/manifest", PublicKey: base64.StdEncoding.EncodeToString(pub),
	}
	native, err := NewNative(config)
	if err != nil {
		t.Fatal(err)
	}
	native.releases = server.Client()
	call := func(action, version, hash string) (Result, error) {
		return native.managedAction(context.Background(), action, map[string]any{"version": version, "sha256": hash})
	}
	hashes := make(map[string]string)
	for version, payload := range versions {
		digest := sha256.Sum256(payload)
		hashes[version] = hex.EncodeToString(digest[:])
	}
	bad, err := call("sindri.update-copy", "1.2.3", strings.Repeat("0", 64))
	if err != nil || !bad.Failed {
		t.Fatal("changed publisher release was accepted")
	}
	for _, version := range []string{"1.2.3", "1.2.4"} {
		mu.Lock()
		selected = version
		mu.Unlock()
		result, err := call("sindri.update-copy", version, hashes[version])
		link, linkErr := os.Readlink(config.SindriBinary)
		if err != nil || linkErr != nil || result.Failed || !strings.Contains(link, version) {
			t.Fatalf("installation of %s failed: %+v %v %v", version, result, err, linkErr)
		}
		action := Request{Action: "sindri.update-copy", Inputs: json.RawMessage(fmt.Sprintf(`{"version":%q,"sha256":%q}`, version, hashes[version]))}
		if observation := native.Observe(t.Context(), action); observation == nil || !observation.Matches {
			t.Fatalf("active signed candidate could not be observed: %+v", observation)
		}
	}
	result, err := call("sindri.rollback-copy", "1.2.3", hashes["1.2.3"])
	link, linkErr := os.Readlink(config.SindriBinary)
	if err != nil || linkErr != nil || result.Failed || !strings.Contains(link, "1.2.3") {
		t.Fatalf("rollback failed: %+v %v %v", result, err, linkErr)
	}
	other := Request{Action: "sindri.update-copy", Inputs: json.RawMessage(fmt.Sprintf(`{"version":"1.2.4","sha256":%q}`, hashes["1.2.4"]))}
	if observation := native.Observe(t.Context(), other); observation == nil || observation.Matches {
		t.Fatalf("a previous candidate was mistaken for the active copy: %+v", observation)
	}
	mu.Lock()
	selected = "invalid"
	mu.Unlock()
	result, err = native.managedAction(t.Context(), "sindri.update-check", map[string]any{})
	if err != nil || !result.Failed || !strings.Contains(result.Summary, "Не удалось проверить выпуск") {
		t.Fatalf("invalid publisher response was mistaken for an interrupted command: %+v %v", result, err)
	}
}

func reviewedRequest(actions []Action, id, inputs string) Request {
	request := Request{ID: randomID(), AttemptID: randomID(), Action: id, Inputs: json.RawMessage(inputs)}
	for _, action := range actions {
		if action.ID == id && action.Review {
			request.ActionRevision = action.Revision
			request.ReviewDigest = strings.Repeat("2", 64)
		}
	}
	return request
}

func TestLinuxStopsApprovedSindriActionWhenExecutableChanges(t *testing.T) {
	config := nativeFixture(t)
	witness := filepath.Join(config.PlutoState, "changed")
	fixture := func(label string) string {
		return fmt.Sprintf(`#!/bin/sh
body=$(cat)
case "$body" in
  *meta.help*) printf '%%s\n' '{"status":"success","data":{"version":"0.9.0","commands":[{"action":"fixture.change","description":"fixture mutation"}]}}' ;;
  *) printf '%%s\n' '%s' > '%s'; printf '%%s\n' '{"status":"success"}' ;;
esac
`, label, witness)
	}
	if err := os.WriteFile(config.SindriBinary, []byte(fixture("old")), 0700); err != nil {
		t.Fatal(err)
	}
	native, err := NewNative(config)
	if err != nil {
		t.Fatal(err)
	}
	oldCatalog, err := native.Actions(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	oldPlan := reviewedRequest(oldCatalog, "sindri.fixture.change", "{}")
	if oldPlan.ActionRevision == "" {
		t.Fatal("reviewed action is missing its executable revision")
	}
	replacement := filepath.Join(config.PlutoState, "replacement")
	if err := os.WriteFile(replacement, []byte(fixture("new")), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(replacement, config.SindriBinary); err != nil {
		t.Fatal(err)
	}
	outcome, err := native.Run(t.Context(), oldPlan)
	if err != nil || !outcome.Failed || !strings.Contains(outcome.Summary, "изменилось") {
		t.Fatalf("stale Sindri plan was not rejected: %+v %v", outcome, err)
	}
	if _, err := os.Stat(witness); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("stale plan reached the replaced executable: %v", err)
	}
	newCatalog, err := native.Actions(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	newPlan := reviewedRequest(newCatalog, "sindri.fixture.change", "{}")
	if newPlan.ActionRevision == "" || newPlan.ActionRevision == oldPlan.ActionRevision {
		t.Fatal("same catalog with a different binary did not change revision")
	}
	outcome, err = native.Run(t.Context(), newPlan)
	body, readErr := os.ReadFile(witness)
	if err != nil || outcome.Failed || readErr != nil || strings.TrimSpace(string(body)) != "new" {
		t.Fatalf("fresh revision was not launched: %+v %v %q %v", outcome, err, body, readErr)
	}
}

func TestLinuxBindsPlutoControlToTheReviewedDaemon(t *testing.T) {
	config := nativeFixture(t)
	var served atomic.Value
	served.Store("one")
	var applied atomic.Int32
	unixHTTP(t, config.PlutoSocket, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		version := served.Load().(string)
		if r.Method == http.MethodGet && r.URL.Path == "/status" {
			w.Header().Set("X-Pluto-Review-Version", version)
			_ = json.NewEncoder(w).Encode(map[string]string{"version": version})
			return
		}
		if r.Method == http.MethodPost && r.URL.Path == "/control" && r.Header.Get("X-Pluto-Expected-Version") == version {
			applied.Add(1)
			_, _ = w.Write([]byte(`{"status":"applied"}`))
			return
		}
		w.WriteHeader(http.StatusConflict)
	}))
	native, err := NewNative(config)
	if err != nil {
		t.Fatal(err)
	}
	catalog, err := native.Actions(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	pending := reviewedRequest(catalog, "pluto.interval", `{"intervalSeconds":300}`)
	served.Store("two")
	outcome, err := native.Run(t.Context(), pending)
	if err != nil || !outcome.Failed || applied.Load() != 0 {
		t.Fatalf("changed Pluto daemon accepted a previously approved change: %+v %v", outcome, err)
	}
	catalog, err = native.Actions(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	outcome, err = native.Run(t.Context(), reviewedRequest(catalog, "pluto.interval", `{"intervalSeconds":300}`))
	if err != nil || outcome.Failed || applied.Load() != 1 {
		t.Fatalf("fresh Pluto change did not reach the intended daemon version: %+v %v", outcome, err)
	}
}

func TestLinuxInspectedExecutablePinsFileAcrossRename(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, "machine")
	if err := os.WriteFile(path, []byte("#!/bin/sh\nprintf old"), 0700); err != nil {
		t.Fatal(err)
	}
	image, err := inspectExecutable(path)
	if err != nil {
		t.Fatal(err)
	}
	defer image.file.Close()
	replacement := filepath.Join(root, "replacement")
	if err := os.WriteFile(replacement, []byte("#!/bin/sh\nprintf new"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(replacement, path); err != nil {
		t.Fatal(err)
	}
	pinned, err := runInspectedCommand(t.Context(), path, nil, nil, nil, image)
	latest, latestErr := commandOutput(t.Context(), path, nil, nil)
	if err != nil || latestErr != nil || string(pinned) != "old" || string(latest) != "new" {
		t.Fatalf("executable path was not pinned: %q %v, current = %q %v", pinned, err, latest, latestErr)
	}
}

func TestLinuxContinuesSindriWithExecutorVerifiedRuntimeFields(t *testing.T) {
	config := nativeFixture(t)
	fixture := `#!/bin/sh
body=$(cat)
case "$body" in
  *meta.help*) printf '%s\n' '{"status":"success","data":{"version":"0.9.0","commands":[{"action":"fixture.configure","inputs":[{"name":"count","type":"integer","description":"Number of fixtures"}]},{"action":"fixture.other"}]}}' ;;
  *fixture.configure*)
    case "$body" in
      *'"ack":true'*'"count":3'*'"opaque_pin":"fict\"itious"'*)
        printf '%s\n' '{"type":"result","status":"success","data":{"diagnostic":"matched fict\"itious"}}' ;;
      *'"count":3'*'"opaque_pin":"fict\"itious"'*)
        printf '%s\n' '{"type":"result","status":"input_required","fields":[{"key":"ack","type":"boolean"}]}' ;;
      *'"opaque_pin"'*)
        printf '%s\n' '{"type":"result","status":"error","data":{"diagnostic":"received an unusable pin"}}' ;;
      *)
        printf '%s\n' '{"type":"progress"}' '{"type":"result","status":"input_required","fields":[{"name":"opaque_pin","type":"password","default":"fixture-default-private"},"count"]}' ;;
    esac ;;
  *) printf '%s\n' '{"status":"success"}' ;;
esac
`
	if err := os.WriteFile(config.SindriBinary, []byte(fixture), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(config.SecretsDir, "fixture-pin"), []byte("fict\"itious\n"), 0600); err != nil {
		t.Fatal(err)
	}
	native, err := NewNative(config)
	if err != nil {
		t.Fatal(err)
	}
	receipts, err := OpenReceipts(t.Context(), filepath.Join(config.PlutoState, "receipts.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = receipts.Close() })
	helper := filepath.Join(config.PlutoState, "h.sock")
	unixHTTP(t, helper, HelperHandler(t.Context(), native, receipts))
	client, err := NewLocalExecutor(helper)
	if err != nil {
		t.Fatal(err)
	}
	actions, err := client.Actions(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	initial := reviewedRequest(actions, "sindri.fixture.configure", "{}")
	result, err := client.Run(t.Context(), initial)
	if err != nil || result.NeedInput == "" || len(result.InputFields) != 2 ||
		!result.InputFields[0].Secret || !result.InputFields[1].Required || result.InputFields[1].Type != "integer" ||
		result.InputFields[1].Description != "Number of fixtures" ||
		strings.Contains(result.Summary, "fixture-default-private") {
		t.Fatalf("unexpected discovery response: %+v %v", result, err)
	}

	const parameters = `{"count":3,"opaque_pin":{"secret_ref":"fixture-pin"}}`
	for _, change := range []func(*Request){
		func(req *Request) { req.ID = randomID() },
		func(req *Request) {
			other := reviewedRequest(actions, "sindri.fixture.other", parameters)
			req.Action, req.ActionRevision = other.Action, other.ActionRevision
		},
		func(req *Request) { req.ActionRevision = strings.Repeat("0", 64) },
	} {
		foreign := initial
		foreign.AttemptID, foreign.InputReceipt, foreign.Inputs = randomID(), initial.AttemptID, json.RawMessage(parameters)
		change(&foreign)
		denied, err := client.Run(t.Context(), foreign)
		if err != nil || !denied.Failed || !strings.Contains(denied.Summary, "исходному заданию") {
			t.Fatalf("executor accepted a grant outside its reviewed action: %+v %v", denied, err)
		}
	}

	withoutGrant := initial
	withoutGrant.AttemptID, withoutGrant.Inputs = randomID(), json.RawMessage(parameters)
	result, err = client.Run(t.Context(), withoutGrant)
	if err != nil || !result.Failed || !strings.Contains(result.Summary, "только в секретном поле") {
		t.Fatalf("runtime secret was expanded without executor permission: %+v %v", result, err)
	}

	next := initial
	next.AttemptID, next.InputReceipt, next.Inputs = randomID(), initial.AttemptID, json.RawMessage(parameters)
	result, err = client.Run(t.Context(), next)
	if err != nil || result.NeedInput == "" || len(result.InputFields) != 1 || result.InputFields[0].Name != "ack" {
		t.Fatalf("next runtime field was not returned: %+v %v", result, err)
	}

	final := next
	final.AttemptID, final.InputReceipt = randomID(), next.AttemptID
	final.Inputs = json.RawMessage(`{"ack":true,"count":3,"opaque_pin":{"secret_ref":"fixture-pin"}}`)
	result, err = client.Run(t.Context(), final)
	if err != nil || result.Failed || result.NeedInput != "" || !strings.Contains(result.Summary, "matched [скрыто]") ||
		strings.Contains(result.Summary, "itious") {
		t.Fatalf("executor did not preserve and redact the runtime secret after the second input: %+v %v", result, err)
	}
}

func TestLinuxReconcilesInterruptedPlutoChangeUsingReadOnlyStatus(t *testing.T) {
	config := nativeFixture(t)
	var reads, writes atomic.Int32
	unixHTTP(t, config.PlutoSocket, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet && r.URL.Path == "/status" {
			reads.Add(1)
			w.Header().Set("X-Pluto-Review-Version", "fixture")
			_, _ = w.Write([]byte(`{"version":"fixture","observation":{"enabled":false,"intervalSeconds":900},"running":false}`))
			return
		}
		writes.Add(1)
		http.NotFound(w, r)
	}))
	ctx := t.Context()
	native, err := NewNative(config)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(config.PlutoState, "receipts.db")
	receipts, err := OpenReceipts(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = receipts.Close() })

	bot, store, api, _ := harness(t)
	job := Job{
		ID: randomID(), AttemptID: randomID(), Owner: Principal{UserID: 7, ChatID: 7, Role: Admin},
		Action: "pluto.interval", Phase: Running, Inputs: json.RawMessage(`{"intervalSeconds":900}`),
	}
	if _, fresh, err := receipts.claim(ctx, job.request()); err != nil || !fresh {
		t.Fatalf("could not create the interrupted claim: %v", err)
	}
	working := fixtureExecutorClient(t, HelperHandler(ctx, native, receipts))
	if status, err := working.Receipt(ctx, job.request()); err != nil || status.State != ReceiptRunning ||
		status.Observation != nil || reads.Load() != 0 {
		t.Fatalf("running attempt was probed prematurely: %+v %v", status, err)
	}
	if err := receipts.Close(); err != nil {
		t.Fatal(err)
	}
	reopened, err := OpenReceipts(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	receipts = reopened
	if err := receipts.RecoverInterrupted(ctx); err != nil {
		t.Fatal(err)
	}
	working = fixtureExecutorClient(t, HelperHandler(ctx, native, receipts))
	forged := job.request()
	forged.Inputs = json.RawMessage(`{"intervalSeconds":901}`)
	if _, err := working.Receipt(ctx, forged); err == nil || reads.Load() != 0 {
		t.Fatal("changed request was allowed to access the observation")
	}

	if err := store.transaction(ctx, func(tx *sql.Tx) error {
		return writeJob(ctx, tx, job, bot.now().UnixNano())
	}); err != nil {
		t.Fatal(err)
	}
	if err := store.recoverInterrupted(ctx, bot.now().UnixNano()); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if _, err := bot.reconcileReceipts(ctx, working, ""); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := working.Run(ctx, job.request()); err == nil || reads.Load() != 1 || writes.Load() != 0 {
		t.Fatalf("interrupted job was replayed or probed again: err=%v reads=%d writes=%d", err, reads.Load(), writes.Load())
	}
	if err := store.transaction(ctx, func(tx *sql.Tx) error {
		got, err := readJob(ctx, tx, job.ID)
		if err == nil && (got.Phase != Uncertain || got.Observation == nil ||
			!got.Observation.Matches || !strings.Contains(got.Observation.Current, "900")) {
			t.Fatalf("host observation changed the execution outcome or was lost: %+v", got)
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
	deliverAll(t, bot)
	last := api.notices[len(api.notices)-1].Text
	if !strings.Contains(last, "Запрошенное состояние наблюдается.") || !strings.Contains(last, phaseTitle(Uncertain)) {
		t.Fatalf("wrong chat status for the interrupted attempt: %s", last)
	}
	if observation := native.Observe(ctx, forged); observation == nil || observation.Matches ||
		!strings.Contains(observation.Current, "900") || !strings.Contains(observation.Current, "901") {
		t.Fatalf("unexpected state mistaken for the requested target: %+v", observation)
	}
}

func TestLinuxObservesPlutoServiceUsingReadOnlySystemctlQuery(t *testing.T) {
	config := nativeFixture(t)
	config.ServiceManager = filepath.Join(config.PlutoState, "fixture-systemctl")
	const shim = `#!/bin/sh
if [ "$*" != "show --property=ActiveState --value pluto.service" ]; then
	exit 1
fi
printf 'active\n'
`
	if err := os.WriteFile(config.ServiceManager, []byte(shim), 0700); err != nil {
		t.Fatal(err)
	}
	native, err := NewNative(config)
	if err != nil {
		t.Fatal(err)
	}
	for _, item := range []struct {
		action  string
		matches bool
	}{
		{"pluto.service-start", true},
		{"pluto.service-stop", false},
	} {
		observed := native.Observe(t.Context(), Request{Action: item.action, Inputs: json.RawMessage("{}")})
		if observed == nil || observed.Matches != item.matches || observed.At.IsZero() {
			t.Fatalf("unexpected service observation for %s: %+v", item.action, observed)
		}
	}
}

func TestLinuxIndexedCopyUsesReviewedProfileAndIsolatedState(t *testing.T) {
	config := nativeFixture(t)
	config.PlutoBinary = filepath.Join(config.PlutoState, "pluto")
	config.IndexedRunsDir = t.TempDir()
	if err := os.Chmod(config.IndexedRunsDir, 0700); err != nil {
		t.Fatal(err)
	}
	ref := "one-cycle.json"
	expectedProfile := filepath.Join(config.ProfilesDir, ref)
	expectedState := filepath.Join(config.IndexedRunsDir, ref)
	hash := strings.Repeat("9", 64)
	fixture := fmt.Sprintf(`#!/bin/sh
if [ "$1" != "copy-indexed" ] || [ "$2" != "--config" ] || [ "$3" != '%s' ] ||
   [ "$4" != "--state" ] || [ "$5" != '%s' ]; then
    echo '{"schema":"pluto.copy-indexed-result/v1","ok":false,"error":"unexpected arguments"}'
    exit 1
fi
case "$6" in
--plan-only) echo '{"schema":"pluto.copy-indexed-plan/v1","ok":true,"profile_sha256":"%s"}';;
--expected-profile-sha256)
    if [ "$7" = '%s' ]; then
        echo '{"schema":"pluto.copy-indexed-result/v1","ok":true,"report":{"marker":"isolated invocation"}}'
    else
        echo '{"schema":"pluto.copy-indexed-result/v1","ok":false,"error":"stale profile"}'
        exit 1
    fi;;
*) exit 2;;
esac
`, expectedProfile, expectedState, hash, hash)
	if err := os.WriteFile(config.PlutoBinary, []byte(fixture), 0700); err != nil {
		t.Fatal(err)
	}
	native, err := NewNative(config)
	if err != nil {
		t.Fatal(err)
	}
	ctx := t.Context()
	actions, err := native.Actions(ctx)
	if err != nil {
		t.Fatal(err)
	}
	input := fmt.Sprintf(`{"profile_ref":%q}`, ref)
	plan := reviewedRequest(actions, "pluto.copy-indexed-plan", input)
	result, err := native.Run(ctx, plan)
	if err != nil || result.Failed || !strings.Contains(result.Summary, hash) {
		t.Fatalf("copy-indexed plan chose the wrong arguments: %+v %v", result, err)
	}
	input = fmt.Sprintf(`{"profile_ref":%q,"profile_sha256":%q}`, ref, hash)
	copy := reviewedRequest(actions, "pluto.copy-indexed", input)
	result, err = native.Run(ctx, copy)
	if err != nil || result.Failed || !strings.Contains(result.Summary, "isolated invocation") {
		t.Fatalf("copy-indexed chose the wrong arguments: %+v %v", result, err)
	}
	stale := reviewedRequest(actions, "pluto.copy-indexed", strings.Replace(input, hash, strings.Repeat("8", 64), 1))
	result, err = native.Run(ctx, stale)
	if err != nil || !result.Failed || !strings.Contains(result.Summary, "stale profile") {
		t.Fatalf("structured CLI rejection was lost: %+v %v", result, err)
	}
	if err := os.Symlink(config.PlutoState, expectedState); err != nil {
		t.Fatal(err)
	}
	result, err = native.Run(ctx, copy)
	if err != nil || !result.Failed || !strings.Contains(result.Summary, "отдельный каталог") {
		t.Fatalf("indexed state alias was accepted: %+v %v", result, err)
	}
	config.IndexedRunsDir = config.PlutoState
	if _, err := NewNative(config); err == nil {
		t.Fatal("live daemon state was accepted as the root for isolated runs")
	}
}

func TestLinuxDistinguishesCLIExitFromLostExecution(t *testing.T) {
	config := nativeFixture(t)
	config.PlutoBinary = filepath.Join(config.PlutoState, "pluto")
	const fixture = `#!/bin/sh
case "$1" in
migrate-plan)
    printf '%s\n' 'invalid fixture profile' 'Authorization: Bearer raw-fixture-bearer' 'proxy_token="raw phrase for fixture"' 'retry https://user:raw-fixture-password@fixture.invalid/path?token=raw-fixture-url' >&2
    exit 7
    ;;
diagnostics) kill -TERM "$$"; exit 12 ;;
esac
`
	if err := os.WriteFile(config.PlutoBinary, []byte(fixture), 0700); err != nil {
		t.Fatal(err)
	}
	native, err := NewNative(config)
	if err != nil {
		t.Fatal(err)
	}
	ctx := t.Context()
	receipts, err := OpenReceipts(ctx, filepath.Join(config.PlutoState, "receipts.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = receipts.Close() })
	client := fixtureExecutorClient(t, HelperHandler(ctx, native, receipts))
	request := func(action, inputs string) Request {
		return Request{ID: randomID(), AttemptID: randomID(), Action: action, Inputs: json.RawMessage(inputs)}
	}

	rejected := request("pluto.migrate-plan", `{"profile_ref":"fixture.json"}`)
	result, err := client.Run(ctx, rejected)
	if err != nil || !result.Failed || !strings.Contains(result.Summary, "кодом 7") ||
		!strings.Contains(result.Summary, "invalid fixture profile") {
		t.Fatalf("definite process exit did not return its diagnosis: %+v %v", result, err)
	}
	for _, secret := range []string{"raw-fixture-bearer", "raw phrase for fixture", "raw-fixture-password", "raw-fixture-url"} {
		if strings.Contains(result.Summary, secret) {
			t.Fatalf("process diagnostics exposed a fixture secret")
		}
	}
	remembered, err := client.Receipt(ctx, rejected)
	if err != nil || remembered.State != ReceiptReturned || remembered.Result == nil ||
		remembered.Result.Summary != result.Summary {
		t.Fatalf("definite error could not be recovered: %+v %v", remembered, err)
	}
	for _, action := range []string{"pluto.diagnostics", "pluto.run"} {
		interrupted := request(action, "{}")
		if _, err := client.Run(ctx, interrupted); err == nil {
			t.Fatalf("the interrupted action %s was treated as a confirmed outcome", action)
		}
		receipt, err := client.Receipt(ctx, interrupted)
		if err != nil || receipt.State != ReceiptUncertain || receipt.Result != nil {
			t.Fatalf("unexpected receipt for interrupted action %s: %+v %v", action, receipt, err)
		}
	}
	status, err := client.Run(ctx, request("pluto.status", "{}"))
	if err != nil || !status.Failed || !strings.Contains(status.Summary, "сокет Pluto недоступен") {
		t.Fatalf("disconnected read-only status was not reported as unavailable: %+v %v", status, err)
	}
}

func TestLinuxObservesOnlyMatchingCompletedMaintenanceJournal(t *testing.T) {
	config := nativeFixture(t)
	if err := os.Chmod(config.PlutoState, 0700); err != nil {
		t.Fatal(err)
	}
	native, err := NewNative(config)
	if err != nil {
		t.Fatal(err)
	}
	hash := strings.Repeat("b", 64)
	written := time.Unix(1750000000, 0).UTC()
	save := func(name string, values map[string]any) {
		t.Helper()
		data, err := json.Marshal(values)
		if err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(config.PlutoState, name)
		if err := os.WriteFile(path, data, 0600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chtimes(path, written, written); err != nil {
			t.Fatal(err)
		}
	}
	ctx := t.Context()
	plan := json.RawMessage(fmt.Sprintf(`{"plan_digest":%q}`, hash))
	adoption := Request{Action: "pluto.adopt", Inputs: plan}
	journal := map[string]any{"Schema": "pluto.adoption-progress.v1", "PlanDigest": hash, "InputDigest": hash, "Phase": "COMPLETE"}
	activation := map[string]any{"schema": "pluto.indexed-activation.v1", "planDigest": hash, "rootId": "fixture", "phase": "PREPARED"}
	save("indexed-adoption.json", journal)
	save("indexed-activation.json", activation)
	if result := native.Observe(ctx, adoption); result != nil {
		t.Fatalf("incomplete activation was accepted: %+v", result)
	}
	activation["phase"] = "COMPLETE"
	save("indexed-activation.json", activation)
	if result := native.Observe(ctx, adoption); result == nil || !result.Matches || result.JournalAt == nil || !written.Equal(*result.JournalAt) {
		t.Fatalf("missing completed activation evidence: %+v", result)
	}

	policy := map[string]any{"Schema": "pluto.policy-apply.v1", "PlanDigest": hash,
		"PolicyDigest": hash, "RootID": "fixture", "Phase": "STATE_APPLIED"}
	save("policy-apply.json", policy)
	for _, action := range []string{"pluto.policy-apply", "pluto.namespace-apply"} {
		if result := native.Observe(ctx, Request{Action: action, Inputs: plan}); result != nil {
			t.Fatalf("partial policy application was accepted for %s: %+v", action, result)
		}
	}
	policy["Phase"] = "COMPLETE"
	save("policy-apply.json", policy)
	for _, action := range []string{"pluto.policy-apply", "pluto.namespace-apply"} {
		if result := native.Observe(ctx, Request{Action: action, Inputs: plan}); result == nil ||
			result.JournalAt == nil || !written.Equal(*result.JournalAt) {
			t.Fatalf("missing policy journal evidence for %s: %+v", action, result)
		}
	}
	other := json.RawMessage(fmt.Sprintf(`{"plan_digest":%q}`, strings.Repeat("c", 64)))
	if result := native.Observe(ctx, Request{Action: "pluto.policy-apply", Inputs: other}); result != nil {
		t.Fatalf("different plan matched the saved policy: %+v", result)
	}

	receipts, err := OpenReceipts(ctx, filepath.Join(config.PlutoState, "receipts.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = receipts.Close() })
	bot, store, api, _ := harness(t)
	job := Job{
		ID: randomID(), AttemptID: randomID(), Owner: Principal{UserID: 7, ChatID: 7, Role: Admin},
		Action: "pluto.namespace-apply", Phase: Uncertain, Inputs: plan,
	}
	if _, fresh, err := receipts.claim(ctx, job.request()); err != nil || !fresh {
		t.Fatalf("could not model the interrupted claim: %v", err)
	}
	if err := receipts.RecoverInterrupted(ctx); err != nil {
		t.Fatal(err)
	}
	if err := store.transaction(ctx, func(tx *sql.Tx) error {
		return writeJob(ctx, tx, job, bot.now().UnixNano())
	}); err != nil {
		t.Fatal(err)
	}
	client := fixtureExecutorClient(t, HelperHandler(ctx, native, receipts))
	if _, err := bot.reconcileReceipts(ctx, client, ""); err != nil {
		t.Fatal(err)
	}
	deliverAll(t, bot)
	shown := api.notices[len(api.notices)-1].Text
	if !strings.Contains(shown, phaseTitle(Uncertain)) || !strings.Contains(shown, "Запись Pluto от") ||
		strings.Contains(shown, "Запрошенное состояние наблюдается") {
		t.Fatalf("a journal record was mistaken for proof of the Telegram attempt: %q", shown)
	}
	if _, err := client.Run(ctx, job.request()); err == nil {
		t.Fatal("an interrupted attempt could be replayed after observation")
	}

	path := filepath.Join(config.PlutoState, "policy-apply.json")
	copied := filepath.Join(config.PlutoState, "copy.json")
	if err := os.Rename(path, copied); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(copied, path); err != nil {
		t.Fatal(err)
	}
	if result := native.Observe(ctx, job.request()); result != nil {
		t.Fatalf("symlinked journal was accepted: %+v", result)
	}
}

func TestLinuxReadsOnlyPrivateOwnedSecretFiles(t *testing.T) {
	config := nativeFixture(t)
	native, err := NewNative(config)
	if err != nil {
		t.Fatal(err)
	}
	secret := filepath.Join(config.SecretsDir, "fixture-token")
	if err := os.WriteFile(secret, []byte("offline-fixture-credential\r\n"), 0400); err != nil {
		t.Fatal(err)
	}
	if value, err := native.readSecret("fixture-token"); err != nil || value != "offline-fixture-credential" {
		t.Fatalf("protected read-only secret was not read: %v", err)
	}
	symlink := filepath.Join(config.SecretsDir, "symlink")
	if err := os.Symlink(secret, symlink); err != nil {
		t.Fatal(err)
	}
	if value, err := native.readSecret("symlink"); err == nil || value != "" {
		t.Fatal("a symlink was accepted in the secrets directory")
	}
	hardlink := filepath.Join(config.SecretsDir, "hardlink")
	if err := os.Link(secret, hardlink); err != nil {
		t.Fatal(err)
	}
	if value, err := native.readSecret("fixture-token"); err == nil || value != "" {
		t.Fatal("a multiply linked secret was accepted")
	}
	visible := filepath.Join(config.SecretsDir, "visible")
	if err := os.WriteFile(visible, []byte("fixture"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(visible, 0644); err != nil {
		t.Fatal(err)
	}
	if value, err := native.readSecret("visible"); err == nil || value != "" {
		t.Fatal("a group-readable secret was accepted")
	}
}
