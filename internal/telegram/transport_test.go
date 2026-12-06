package telegram

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf16"
)

type telegramFixture struct {
	mu             sync.Mutex
	inbox          []Update
	deliveries     chan Notice
	failNextSend   bool
	rejectDocument bool
	failed         int
}

func (f *telegramFixture) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	f.mu.Lock()
	defer f.mu.Unlock()
	result := any(true)
	switch {
	case strings.HasSuffix(r.URL.Path, "/getUpdates"):
		var request struct {
			Offset int64 `json:"offset"`
		}
		if json.NewDecoder(r.Body).Decode(&request) != nil {
			w.WriteHeader(400)
			return
		}
		updates := []Update{}
		for _, update := range f.inbox {
			// Replay the previous item once alongside the next cursor to exercise
			// local deduplication even when the transport repeats the payload.
			if update.ID >= request.Offset-1 {
				updates = append(updates, update)
			}
		}
		if len(updates) != 0 && updates[len(updates)-1].ID < request.Offset {
			updates = updates[:0]
		}
		result = updates
	case strings.HasSuffix(r.URL.Path, "/sendMessage"):
		var input struct {
			ChatID int64  `json:"chat_id"`
			Text   string `json:"text"`
			Markup struct {
				Keyboard [][]Button `json:"inline_keyboard"`
			} `json:"reply_markup"`
		}
		if json.NewDecoder(r.Body).Decode(&input) != nil {
			w.WriteHeader(400)
			return
		}
		if f.failNextSend {
			f.failNextSend = false
			f.failed++
			w.WriteHeader(503)
			_, _ = w.Write([]byte(`{"ok":false,"error_code":503}`))
			return
		}
		f.deliveries <- Notice{ChatID: input.ChatID, Text: input.Text, Keyboard: input.Markup.Keyboard}
	case strings.HasSuffix(r.URL.Path, "/sendDocument"):
		if f.rejectDocument {
			f.rejectDocument = false
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"ok":false,"error_code":400}`))
			return
		}
		if err := r.ParseMultipartForm(2 * machineLimit); err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		defer r.MultipartForm.RemoveAll()
		file, header, err := r.FormFile("document")
		if err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		data, err := io.ReadAll(file)
		file.Close()
		var markup struct {
			Keyboard [][]Button `json:"inline_keyboard"`
		}
		if err != nil || r.FormValue("chat_id") != "7" || r.FormValue("protect_content") != "true" ||
			json.Unmarshal([]byte(r.FormValue("reply_markup")), &markup) != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		f.deliveries <- Notice{ChatID: 7, Text: r.FormValue("caption"), Keyboard: markup.Keyboard,
			Document: &TextDocument{Name: header.Filename, Text: string(data)}}
	case strings.HasSuffix(r.URL.Path, "/answerCallbackQuery"):
	default:
		w.WriteHeader(404)
		return
	}
	_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "result": result})
}

func (f *telegramFixture) submit(updates ...Update) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.inbox = append(f.inbox, updates...)
}

func (f *telegramFixture) await(t *testing.T, match func(Notice) bool) Notice {
	t.Helper()
	timer := time.NewTimer(8 * time.Second)
	defer timer.Stop()
	for {
		select {
		case notice := <-f.deliveries:
			if match(notice) {
				return notice
			}
		case <-timer.C:
			t.Fatal("Telegram fixture timed out")
		}
	}
}

func approvalButton(notice Notice) string {
	for _, row := range notice.Keyboard {
		for _, button := range row {
			if strings.HasPrefix(button.Data, "approve:") {
				return button.Data
			}
		}
	}
	return ""
}

func TestBotResumesTelegramConversationAfterTransportFailureAndRestart(t *testing.T) {
	transport := &telegramFixture{deliveries: make(chan Notice, 24), failNextSend: true}
	server := httptest.NewTLSServer(transport)
	defer server.Close()
	api, err := NewAPI("1234:SYNTHETIC_token")
	if err != nil {
		t.Fatal(err)
	}
	api.base, api.client = server.URL, server.Client()
	executor := &testExecutor{}
	file := filepath.Join(t.TempDir(), "jobs.db")
	operators := []Principal{{UserID: 7, ChatID: 7, Role: Admin}}

	start := func() (*Store, func()) {
		t.Helper()
		store, err := OpenStore(t.Context(), file)
		if err != nil {
			t.Fatal(err)
		}
		bot, err := NewBot(api, store, executor, "fixture", operators)
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithCancel(t.Context())
		done := make(chan error, 1)
		go func() { done <- bot.Run(ctx, nil) }()
		var once sync.Once
		stop := func() {
			t.Helper()
			once.Do(func() {
				cancel()
				select {
				case err := <-done:
					if err != nil && !errors.Is(err, context.Canceled) {
						t.Error(err)
					}
				case <-time.After(4 * time.Second):
					t.Error("bot failed to stop")
				}
			})
		}
		t.Cleanup(func() {
			stop()
			_ = store.Close()
		})
		return store, stop
	}

	firstStore, stopFirst := start()
	transport.submit(textUpdate(100, 7, `/run sindri.docker.up {"name":"fixture"}`))
	first := approvalButton(transport.await(t, func(n Notice) bool { return approvalButton(n) != "" }))
	stopFirst()
	if err := firstStore.Close(); err != nil {
		t.Fatal(err)
	}

	store, stopSecond := start()
	transport.submit(clickUpdate(101, 7, first), clickUpdate(101, 7, first))
	finalPlan := approvalButton(transport.await(t, func(n Notice) bool {
		return approvalButton(n) != "" && approvalButton(n) != first
	}))
	transport.submit(clickUpdate(102, 7, finalPlan), clickUpdate(103, 7, finalPlan))
	transport.await(t, func(n Notice) bool {
		return strings.Contains(n.Text, "Завершено")
	})
	stopSecond()

	if len(executor.history) != 2 || executor.history[0].ID != executor.history[1].ID ||
		executor.history[1].Approval == nil || executor.history[1].Approval.PlanHash != "sindri-plan-digest" {
		t.Fatalf("expected a single execution of each phase of the same job: %+v", executor.history)
	}
	var jobs int
	if err := store.db.QueryRowContext(t.Context(), "SELECT COUNT(*) FROM jobs").Scan(&jobs); err != nil || jobs != 1 {
		t.Fatalf("expected one durable job, got %d: %v", jobs, err)
	}
	transport.mu.Lock()
	defer transport.mu.Unlock()
	if transport.failed != 1 {
		t.Fatal("did not exercise transport failure")
	}
}

func TestOldTelegramCursorAndLongNotice(t *testing.T) {
	bot, store, _, _ := harness(t)
	ctx := t.Context()
	handle(t, bot, textUpdate(8000, 7, "/menu"))
	current, err := store.pollOffset(ctx, time.Now())
	if err != nil || current != 8001 {
		t.Fatalf("fresh cursor reset: %d %v", current, err)
	}
	stale, err := store.pollOffset(ctx, time.Now().Add(7*24*time.Hour))
	if err != nil || stale != 0 {
		t.Fatalf("stale cursor did not reset: %d %v", stale, err)
	}
	handle(t, bot, textUpdate(20, 7, "/menu"))
	next, err := store.Offset(ctx)
	if err != nil || next != 21 {
		t.Fatalf("new update sequence was not accepted: %d %v", next, err)
	}

	original := strings.Repeat("a🌗", 2400)
	var parts []Notice
	if err := store.transaction(ctx, func(tx *sql.Tx) error {
		if err := writeNotice(ctx, tx, Notice{ChatID: 7, Text: original, Keyboard: [][]Button{inline("План", "/menu")}}); err != nil {
			return err
		}
		rows, err := tx.QueryContext(ctx, "SELECT notice FROM outbox ORDER BY id")
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var payload []byte
			var notice Notice
			if err := rows.Scan(&payload); err != nil {
				return err
			}
			if err := json.Unmarshal(payload, &notice); err != nil {
				return err
			}
			parts = append(parts, notice)
		}
		return rows.Err()
	}); err != nil {
		t.Fatal(err)
	}
	first, second := parts[len(parts)-2], parts[len(parts)-1]
	if first.Text+second.Text != original || len(first.Keyboard) != 0 || len(second.Keyboard) != 1 ||
		len(utf16.Encode([]rune(first.Text))) > 4000 || len(utf16.Encode([]rune(second.Text))) > 4000 {
		t.Fatal("long notice was not split durably with buttons on the last part")
	}
}

type fullPlanExecutor struct {
	testExecutor
	plan string
}

func (e *fullPlanExecutor) Run(_ context.Context, req Request) (Result, error) {
	e.history = append(e.history, req)
	if req.Approval == nil {
		return Result{Summary: e.plan, Approval: &Approval{ID: "large-fixture", PlanHash: "digest-large-fixture"}}, nil
	}
	return Result{Summary: strings.Repeat("Synthetic result line.\n", 400) + "Final result marker."}, nil
}

func TestLongPlanAttachmentMustBeDeliveredBeforeApproval(t *testing.T) {
	bot, store, _, _ := harness(t)
	transport := &telegramFixture{deliveries: make(chan Notice, 16), rejectDocument: true}
	server := httptest.NewTLSServer(transport)
	t.Cleanup(server.Close)
	api, err := NewAPI("123:TEST_document_token")
	if err != nil {
		t.Fatal(err)
	}
	api.base, api.client = server.URL, server.Client()
	executor := &fullPlanExecutor{plan: strings.Repeat("Synthetic step 🌗.\n", 450) + "Final step requires restarting the fixture service."}
	bot.telegram, bot.executor = api, executor
	handle(t, bot, textUpdate(1, 7, `/run sindri.docker.up {"name":"review-fixture"}`))
	deliverAll(t, bot)
	first := transport.await(t, func(n Notice) bool { return approvalButton(n) != "" })
	handle(t, bot, clickUpdate(2, 7, approvalButton(first)))
	deliverAll(t, bot)
	runOne(t, bot, true)

	_, pending, err := store.nextNotice(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	proof := approvalButton(pending)
	parts := strings.Split(proof, ":")
	if len(parts) != 3 {
		t.Fatalf("pending review has no confirmation challenge: %v", pending)
	}
	handle(t, bot, clickUpdate(3, 7, proof))
	runOne(t, bot, false)
	if _, err := bot.deliver(t.Context()); err == nil {
		t.Fatal("expected explicit Telegram document rejection")
	}
	deliverAll(t, bot)
	handle(t, bot, clickUpdate(4, 7, proof))
	runOne(t, bot, false)
	deliverAll(t, bot)

	restarted, err := NewBot(api, store, executor, "test-machine", []Principal{{UserID: 7, ChatID: 7, Role: Admin}})
	if err != nil {
		t.Fatal(err)
	}
	bot = restarted
	handle(t, bot, textUpdate(5, 7, "/job "+parts[1]))
	deliverAll(t, bot)
	sent := transport.await(t, func(n Notice) bool { return n.Document != nil })
	if approvalButton(sent) != proof || sent.Document.Name != "pluto-"+parts[1]+".txt" ||
		!strings.Contains(sent.Document.Text, executor.plan) || !strings.Contains(sent.Document.Text, `{"name":"review-fixture"}`) ||
		!strings.Contains(sent.Document.Text, "digest-large-fixture") {
		t.Fatalf("attachment did not contain the full review and its confirmation button: %q", sent.Text)
	}
	handle(t, bot, clickUpdate(6, 7, proof))
	runOne(t, bot, true)
	runOne(t, bot, false)
	deliverAll(t, bot)
	finished := transport.await(t, func(n Notice) bool { return n.Document != nil })
	if !strings.Contains(finished.Document.Text, "Final result marker.") || approvalButton(finished) != "" ||
		len(executor.history) != 2 || executor.history[1].Approval.PlanHash != "digest-large-fixture" {
		t.Fatalf("expected one execution of the complete plan and its full result: %q", finished.Text)
	}
}

type pendingDeliveryAPI struct {
	testAPI
	visible chan Notice
	confirm chan struct{}
}

func (a *pendingDeliveryAPI) Send(ctx context.Context, notice Notice) error {
	if notice.ReviewJobID != "" {
		a.visible <- notice
		select {
		case <-a.confirm:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	return a.testAPI.Send(ctx, notice)
}

func TestQuickApprovalWaitsForDeliveryCommit(t *testing.T) {
	bot, _, _, executor := harness(t)
	api := &pendingDeliveryAPI{visible: make(chan Notice, 1), confirm: make(chan struct{})}
	bot.telegram = api
	handle(t, bot, textUpdate(1, 7, "/run sindri.docker.up"))
	sent := make(chan error, 1)
	go func() {
		_, err := bot.deliver(t.Context())
		sent <- err
	}()
	var visible Notice
	select {
	case visible = <-api.visible:
	case <-time.After(time.Second):
		t.Fatal("Telegram did not receive the review")
	}
	click := clickUpdate(2, 7, approvalButton(visible))
	handled := make(chan error, 1)
	go func() { handled <- bot.Handle(t.Context(), click) }()
	select {
	case err := <-handled:
		t.Fatalf("callback was consumed before the delivery commit: %v", err)
	case <-time.After(75 * time.Millisecond):
	}
	runOne(t, bot, false)
	close(api.confirm)
	if err := <-sent; err != nil {
		t.Fatal(err)
	}
	if err := <-handled; err != nil {
		t.Fatal(err)
	}
	runOne(t, bot, true)
	if len(executor.history) != 1 {
		t.Fatal("quick confirmation did not launch one reviewed attempt")
	}
}
