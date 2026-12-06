package telegram

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type testAPI struct {
	notices []Notice
}

func (a *testAPI) Updates(context.Context, int64) ([]Update, error) { return nil, nil }
func (a *testAPI) Send(_ context.Context, notice Notice) error {
	a.notices = append(a.notices, notice)
	return nil
}
func (a *testAPI) Answer(context.Context, string) error { return nil }

type testExecutor struct {
	history []Request
}

func (e *testExecutor) Actions(context.Context) ([]Action, error) {
	return []Action{
		{ID: "pluto.status"},
		{ID: "pluto.run", RequiresOperator: true},
		{ID: "sindri.docker.up", Review: true},
		{ID: "pluto.enroll", Review: true, SecretKeys: []string{"code"}},
	}, nil
}

func (e *testExecutor) Run(_ context.Context, req Request) (Result, error) {
	e.history = append(e.history, req)
	if req.Action == "sindri.docker.up" && req.Approval == nil {
		return Result{Summary: "reviewed plan", Approval: &Approval{ID: "sindri-plan", PlanHash: "sindri-plan-digest"}}, nil
	}
	return Result{Summary: "done"}, nil
}

func harness(t *testing.T) (*Bot, *Store, *testAPI, *testExecutor) {
	t.Helper()
	store, err := OpenStore(t.Context(), filepath.Join(t.TempDir(), "jobs.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	api := &testAPI{}
	executor := &testExecutor{}
	bot, err := NewBot(api, store, executor, "test-machine", []Principal{
		{UserID: 7, ChatID: 7, Role: Admin}, {UserID: 8, ChatID: 8, Role: Viewer},
	})
	if err != nil {
		t.Fatal(err)
	}
	return bot, store, api, executor
}

func textUpdate(id, user int64, text string) Update {
	return Update{ID: id, Message: &Message{From: Person{ID: user}, Chat: Chat{ID: user, Type: "private"}, Text: text}}
}

func clickUpdate(id, user int64, data string) Update {
	return Update{ID: id, Callback: &Callback{
		ID: "callback", From: Person{ID: user}, Message: Message{Chat: Chat{ID: user, Type: "private"}}, Data: data,
	}}
}

func handle(t *testing.T, bot *Bot, update Update) {
	t.Helper()
	if err := bot.Handle(t.Context(), update); err != nil {
		t.Fatal(err)
	}
}

func deliverAll(t *testing.T, bot *Bot) {
	t.Helper()
	for {
		sent, err := bot.deliver(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		if !sent {
			return
		}
	}
}

func lastApproval(t *testing.T, api *testAPI) string {
	t.Helper()
	for i := len(api.notices) - 1; i >= 0; i-- {
		for _, row := range api.notices[i].Keyboard {
			for _, button := range row {
				if strings.HasPrefix(button.Data, "approve:") {
					return button.Data
				}
			}
		}
	}
	t.Fatal("approval not rendered")
	return ""
}

func runOne(t *testing.T, bot *Bot, expected bool) {
	t.Helper()
	worked, err := bot.runJob(t.Context())
	if err != nil || worked != expected {
		t.Fatalf("runJob worked=%t error=%v, expected worked=%t", worked, err, expected)
	}
}

type installCatalogExecutor struct {
	installed bool
}

func (e *installCatalogExecutor) Actions(context.Context) ([]Action, error) {
	actions := []Action{{ID: "sindri.update-copy", Review: true}}
	if e.installed {
		actions = append(actions, Action{ID: "sindri.system.info"})
	}
	return actions, nil
}

func (e *installCatalogExecutor) Run(_ context.Context, req Request) (Result, error) {
	if req.Action == "sindri.update-copy" {
		e.installed = true
	}
	return Result{Summary: req.Action}, nil
}

func TestReviewedInstallationRefreshesCatalogBeforeReportingCompletion(t *testing.T) {
	bot, _, api, _ := harness(t)
	bot.executor = &installCatalogExecutor{}
	now := bot.now()
	bot.now = func() time.Time { return now }
	handle(t, bot, textUpdate(1, 7, "/run sindri.update-copy"))
	deliverAll(t, bot)
	handle(t, bot, clickUpdate(2, 7, lastApproval(t, api)))
	runOne(t, bot, true)
	deliverAll(t, bot)
	handle(t, bot, textUpdate(3, 7, "/run sindri.system.info"))
	runOne(t, bot, true)
}

type deadlineExecutor struct {
	testExecutor
	deadline time.Time
}

func (e *deadlineExecutor) Run(ctx context.Context, request Request) (Result, error) {
	result, err := e.testExecutor.Run(ctx, request)
	if result.Approval != nil {
		result.Approval.ExpiresAt = &e.deadline
	}
	return result, err
}

func TestNativeApprovalDeadlineSurvivesRestartAndQueueDelay(t *testing.T) {
	for _, approveBeforeExpiry := range []bool{false, true} {
		t.Run(fmt.Sprint(approveBeforeExpiry), func(t *testing.T) {
			bot, store, api, _ := harness(t)
			now := time.Date(2026, 12, 5, 18, 0, 0, 0, time.UTC)
			deadline := now.Add(2 * time.Minute)
			executor := &deadlineExecutor{deadline: deadline}
			bot.now = func() time.Time { return now }
			bot.executor = executor
			handle(t, bot, textUpdate(1, 7, "/run sindri.docker.up"))
			deliverAll(t, bot)
			handle(t, bot, clickUpdate(2, 7, lastApproval(t, api)))
			runOne(t, bot, true)
			deliverAll(t, bot)
			button := lastApproval(t, api)
			notice := api.notices[len(api.notices)-1]
			if !strings.Contains(notice.Text, "18:02:00 UTC") {
				t.Fatalf("displayed approval extended Sindri's expiry: %q", notice.Text)
			}
			owner := Principal{UserID: 7, ChatID: 7, Role: Admin}
			restarted, err := NewBot(api, store, executor, "test-machine", []Principal{owner})
			if err != nil {
				t.Fatal(err)
			}
			bot = restarted
			bot.now = func() time.Time { return now }
			if approveBeforeExpiry {
				handle(t, bot, clickUpdate(3, 7, button))
				now = deadline
				runOne(t, bot, true) // Consumes the expired queued job without dispatch.
			} else {
				now = deadline
				handle(t, bot, clickUpdate(3, 7, button))
				runOne(t, bot, false)
			}
			if len(executor.history) != 1 {
				t.Fatal("expired Sindri approval reached the executor")
			}
		})
	}
}

func TestSindriApprovalDeadlineDecoding(t *testing.T) {
	for _, stamp := range []string{"null", "17", `"not a timestamp"`, `"0001-01-01T00:00:00Z"`} {
		data := `{"status":"approval_required","approval_id":"fixture","plan_hash":"fixture-hash","expires_at":` + stamp + "}"
		reply, err := decodeSindri([]byte(data))
		if err != nil {
			t.Fatal(err)
		}
		if approval, err := reply.approval(); err == nil || approval != nil {
			t.Fatalf("invalid Sindri deadline accepted: %s", stamp)
		}
	}
	reply, err := decodeSindri([]byte(`{"status":"approval_required","approval_id":"fixture","plan_hash":"fixture-hash","expires_at":"2026-12-05T21:02:00.123+03:00"}`))
	if err != nil {
		t.Fatal(err)
	}
	approval, err := reply.approval()
	if err != nil || approval.ExpiresAt == nil || approval.ExpiresAt.Format(time.RFC3339Nano) != "2026-12-05T18:02:00.123Z" {
		t.Fatalf("wrong normalized deadline: %+v %v", approval, err)
	}
}

func TestRenderedOutputKeepsLongPlansAndExactNumbers(t *testing.T) {
	payload := `{"large_number":9007199254740993,"review":"` + strings.Repeat("safe step <tag> and 🌗. ", 370) +
		`Final step uses escaped \"synthetic-secret\".","other":"synthetic-secret-suffix"}`
	rendered, complete := renderOutput([]byte(payload), []string{"synthetic-secret", "synthetic-secret-suffix"})
	for _, fragment := range []string{"9007199254740993", "Final step uses", "<tag>", "[скрыто]"} {
		if !complete || !strings.Contains(rendered, fragment) {
			t.Fatalf("review lost %q, complete=%t", fragment, complete)
		}
	}
	if strings.Contains(rendered, "synthetic-secret") || strings.Contains(rendered, "-suffix") {
		t.Fatal("rendered output disclosed part of a known overlapping secret")
	}
	text, complete := renderOutput([]byte(strings.Repeat("🌗", machineLimit/3)), nil)
	if complete || len(text) > machineLimit || !strings.HasSuffix(text, "Вывод ограничен одним МиБ.") {
		t.Fatal("oversized rendered result was not explicitly and safely limited")
	}
}

func TestRepeatedTelegramDeliveryAndSindriApprovalRunOnce(t *testing.T) {
	bot, store, api, executor := harness(t)
	request := textUpdate(5, 7, `/run sindri.docker.up {"name":"fixture"}`)
	handle(t, bot, request)
	handle(t, bot, request)
	runOne(t, bot, false)
	deliverAll(t, bot)
	first := lastApproval(t, api)

	handle(t, bot, clickUpdate(6, 8, first))
	runOne(t, bot, false)
	handle(t, bot, clickUpdate(7, 7, first))
	runOne(t, bot, true)
	deliverAll(t, bot)
	second := lastApproval(t, api)
	if second == first {
		t.Fatal("Sindri plan did not have a new confirmation")
	}

	handle(t, bot, clickUpdate(8, 7, first))
	runOne(t, bot, false)
	handle(t, bot, clickUpdate(9, 7, second))
	handle(t, bot, clickUpdate(9, 7, second))
	handle(t, bot, clickUpdate(10, 7, second))
	runOne(t, bot, true)
	runOne(t, bot, false)
	if len(executor.history) != 2 || executor.history[0].Approval != nil ||
		executor.history[1].Approval == nil || executor.history[1].Approval.PlanHash != "sindri-plan-digest" {
		t.Fatalf("unexpected calls: %+v", executor.history)
	}
	if offset, err := store.Offset(t.Context()); err != nil || offset != 11 {
		t.Fatalf("unexpected offset %d: %v", offset, err)
	}
}

func TestUnsafeChatExpiredApprovalAndPlainSecretAreRejected(t *testing.T) {
	bot, _, api, executor := harness(t)
	wall := time.Now()
	bot.now = func() time.Time { return wall }
	group := textUpdate(1, 7, "/run pluto.status")
	group.Message.Chat.Type = "group"
	handle(t, bot, group)
	handle(t, bot, textUpdate(2, 11, "/run pluto.status"))
	handle(t, bot, textUpdate(3, 8, "/run pluto.run"))
	handle(t, bot, textUpdate(4, 7, `/run pluto.enroll {"code":"credential-must-not-appear"}`))
	handle(t, bot, textUpdate(5, 7, "/run sindri.docker.up"))
	deliverAll(t, bot)
	approve := lastApproval(t, api)
	wall = wall.Add(jobLifetime + time.Second)
	handle(t, bot, clickUpdate(6, 7, approve))
	runOne(t, bot, false)
	deliverAll(t, bot)
	if len(executor.history) != 0 {
		t.Fatal("unexpected execution")
	}
	for _, notice := range api.notices {
		if strings.Contains(notice.Text, "credential-must-not-appear") {
			t.Fatal("sensitive input was echoed")
		}
	}
}

func TestRecoverRunningJobDoesNotReplayAndOutboxSurvivesReopen(t *testing.T) {
	ctx := t.Context()
	file := filepath.Join(t.TempDir(), "jobs.db")
	store, err := OpenStore(ctx, file)
	if err != nil {
		t.Fatal(err)
	}
	job := Job{ID: "1234", Owner: Principal{UserID: 7, ChatID: 7, Role: Admin}, Action: "sindri.docker.up", Phase: Running}
	stamp := time.Now().UnixNano()
	if err := store.consume(ctx, 42, func(tx *sql.Tx) error { return writeJob(ctx, tx, job, stamp) }); err != nil {
		t.Fatal(err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	store, err = OpenStore(ctx, file)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	for range 2 {
		if err := store.recoverInterrupted(ctx, stamp+1); err != nil {
			t.Fatal(err)
		}
	}
	if err := store.transaction(ctx, func(tx *sql.Tx) error {
		reopened, err := readJob(ctx, tx, job.ID)
		if err != nil {
			return err
		}
		if reopened.Phase != Uncertain {
			return errors.New("running job should become uncertain")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	id, notice, err := store.nextNotice(ctx)
	if err != nil || !strings.Contains(notice.Text, "перезапустился") {
		t.Fatalf("missing durable notice: %+v %v", notice, err)
	}
	if err := store.ackNotice(ctx, id); err != nil {
		t.Fatal(err)
	}
	if _, _, err := store.nextNotice(ctx); !errors.Is(err, sql.ErrNoRows) {
		t.Fatal("recovery produced duplicate notices")
	}
}

func TestTelegramAPIUsesPollingAndKeepsTokenOutOfErrors(t *testing.T) {
	var called string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if called == "" {
			called = r.URL.Path
			_, _ = w.Write([]byte(`{"ok":true,"result":[{"update_id":12}]}`))
			return
		}
		http.Error(w, "body containing bot credential", http.StatusBadGateway)
	}))
	defer server.Close()
	api, err := NewAPI("1234:SYNTHETIC_token")
	if err != nil {
		t.Fatal(err)
	}
	api.base = server.URL
	updates, err := api.Updates(t.Context(), 10)
	if err != nil || len(updates) != 1 || updates[0].ID != 12 || !strings.HasSuffix(called, "/getUpdates") {
		t.Fatalf("could not poll fixture: %v %v", updates, err)
	}
	err = api.Send(t.Context(), Notice{Text: "test", ChatID: 7})
	if err == nil || strings.Contains(err.Error(), api.token) || strings.Contains(err.Error(), "credential") {
		t.Fatalf("bad sanitized error: %v", err)
	}
}

func TestSindriJSONAndNDJSONResult(t *testing.T) {
	for _, output := range []string{
		`{"status":"success","data":{"version":"fixture"}}`,
		`{"type":"progress"}` + "\n" + `{"type":"result","status":"success","data":{"version":"fixture"}}`,
	} {
		result, err := decodeSindri([]byte(output))
		if err != nil || result.Status != "success" || len(result.Data) == 0 {
			t.Fatalf("failed to decode fixture: %+v %v", result, err)
		}
	}
	if _, err := decodeSindri([]byte(`{"type":"progress"}`)); err == nil {
		t.Fatal("progress event accepted as terminal result")
	}
}

func TestSindriConfirmationFieldsAndAudit(t *testing.T) {
	bot, store, api, executor := harness(t)
	handle(t, bot, textUpdate(1, 7, "/run sindri.docker.up"))
	deliverAll(t, bot)
	approval := lastApproval(t, api)
	handle(t, bot, clickUpdate(2, 7, approval))
	runOne(t, bot, true)
	deliverAll(t, bot)
	second := lastApproval(t, api)
	parts := strings.Split(second, ":")
	if len(parts) != 3 {
		t.Fatal("missing job confirmation")
	}
	jobID := parts[1]
	err := store.transaction(t.Context(), func(tx *sql.Tx) error {
		job, err := readJob(t.Context(), tx, jobID)
		if err != nil {
			return err
		}
		job.Approval.RequiredFields = []string{"hostname_confirmation"}
		if err := bot.requireApproval(&job, "confirms exact plan"); err != nil {
			return err
		}
		second = "approve:" + jobID + ":" + job.Nonce
		if err := writeJob(t.Context(), tx, job, bot.now().UnixNano()); err != nil {
			return err
		}
		return bot.announceJob(t.Context(), tx, job)
	})
	if err != nil {
		t.Fatal(err)
	}
	deliverAll(t, bot)
	handle(t, bot, clickUpdate(3, 7, second))
	runOne(t, bot, false)
	handle(t, bot, textUpdate(4, 7, "/confirm "+strings.TrimPrefix(second, "approve:")+` {"hostname_confirmation":"test-machine"}`))
	runOne(t, bot, true)
	if approval := executor.history[1].Approval; approval == nil || approval.HostnameConfirmation != "test-machine" {
		t.Fatalf("missing native confirmation: %+v", approval)
	}
	handle(t, bot, textUpdate(5, 7, "/audit "+jobID))
	deliverAll(t, bot)
	audit := api.notices[len(api.notices)-1].Text
	if !strings.Contains(audit, "Ждёт подтверждения") || !strings.Contains(audit, "Завершено") {
		t.Fatalf("audit did not retain transitions: %s", audit)
	}
}

type revisionFixtureExecutor struct {
	current Action
	calls   []Request
	applied int
}

func (e *revisionFixtureExecutor) Actions(context.Context) ([]Action, error) {
	return []Action{e.current}, nil
}

func (e *revisionFixtureExecutor) Run(_ context.Context, req Request) (Result, error) {
	e.calls = append(e.calls, req)
	if refusal := reviewRefusal(req, e.current); refusal != nil {
		return *refusal, nil
	}
	e.applied++
	return Result{Summary: "reviewed action applied"}, nil
}

func TestChatCarriesReviewedRevisionThroughExecution(t *testing.T) {
	bot, _, api, _ := harness(t)
	action := Action{ID: "sindri.fixture.configure", Review: true}
	executor := &revisionFixtureExecutor{current: withRevision(action, "first")}
	bot.executor = executor
	wall := time.Now()
	bot.now = func() time.Time { return wall }
	handle(t, bot, textUpdate(1, 7, "/run sindri.fixture.configure"))
	deliverAll(t, bot)
	old := lastApproval(t, api)
	oldRevision := executor.current.Revision
	executor.current = withRevision(action, "second")

	handle(t, bot, clickUpdate(2, 7, old))
	runOne(t, bot, true)
	if executor.applied != 0 || len(executor.calls) != 1 ||
		executor.calls[0].ActionRevision != oldRevision || !releaseHash.MatchString(executor.calls[0].ReviewDigest) {
		t.Fatalf("bot did not preserve the reviewed revision in the rejected request: %+v", executor.calls)
	}
	wall = wall.Add(time.Minute)
	handle(t, bot, textUpdate(3, 7, "/run sindri.fixture.configure"))
	deliverAll(t, bot)
	handle(t, bot, clickUpdate(4, 7, lastApproval(t, api)))
	runOne(t, bot, true)
	if executor.applied != 1 || executor.calls[1].ActionRevision != executor.current.Revision {
		t.Fatalf("freshly reviewed revision was not applied: %+v", executor.calls)
	}
}
