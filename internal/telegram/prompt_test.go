package telegram

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
)

type promptsExecutor struct {
	testExecutor
}

func (e *promptsExecutor) Actions(ctx context.Context) ([]Action, error) {
	list, err := e.testExecutor.Actions(ctx)
	return append(list,
		Action{ID: "pluto.interval", Title: "Интервал", Review: true, Parameters: operatorParameters("intervalSeconds")},
		Action{ID: "sindri.fixture.configure", Review: true, Parameters: []Parameter{
			{Name: "port", Type: "integer", Required: true},
			{Name: "api_password", Type: "password", Required: true, Secret: true},
		}, SecretKeys: []string{"api_password"}},
	), err
}

func findButton(t *testing.T, api *testAPI, callback string) string {
	t.Helper()
	for i := len(api.notices) - 1; i >= 0; i-- {
		for _, row := range api.notices[i].Keyboard {
			for _, button := range row {
				if button.Data == callback {
					return button.Data
				}
			}
		}
	}
	t.Fatalf("button %q not rendered", callback)
	return ""
}

func lastPrompt(t *testing.T, api *testAPI) Notice {
	t.Helper()
	for i := len(api.notices) - 1; i >= 0; i-- {
		if api.notices[i].ForceReply {
			return api.notices[i]
		}
	}
	t.Fatal("reply prompt not rendered")
	return Notice{}
}

func answerPrompt(id, user int64, text string, notice Notice) Update {
	update := textUpdate(id, user, text)
	update.Message.ReplyTo = &Message{From: Person{ID: 1005, IsBot: true}, Chat: Chat{ID: notice.ChatID, Type: "private"}, Text: notice.Text}
	return update
}

func TestGuidedPlutoIntervalFromMenuToApprovedChange(t *testing.T) {
	bot, _, api, _ := harness(t)
	executor := &promptsExecutor{}
	bot.executor = executor
	handle(t, bot, textUpdate(1, 7, "/menu"))
	deliverAll(t, bot)
	handle(t, bot, clickUpdate(2, 7, findButton(t, api, "page:pluto:0")))
	deliverAll(t, bot)
	handle(t, bot, clickUpdate(3, 7, findButton(t, api, "select:pluto.interval")))
	deliverAll(t, bot)
	handle(t, bot, clickUpdate(4, 7, findButton(t, api, "/run pluto.interval")))
	deliverAll(t, bot)
	prompt := lastPrompt(t, api)
	if !strings.Contains(prompt.Text, "intervalSeconds") {
		t.Fatalf("wrong input requested: %q", prompt.Text)
	}
	handle(t, bot, answerPrompt(5, 7, "twenty", prompt))
	runOne(t, bot, false)
	handle(t, bot, answerPrompt(6, 8, "1800", prompt))
	runOne(t, bot, false)
	handle(t, bot, answerPrompt(7, 7, "3600", prompt))
	deliverAll(t, bot)
	approve := lastApproval(t, api)
	handle(t, bot, answerPrompt(8, 7, "60", prompt))
	runOne(t, bot, false)
	handle(t, bot, clickUpdate(9, 7, approve))
	runOne(t, bot, true)
	runOne(t, bot, false)
	if len(executor.history) != 1 || string(executor.history[0].Inputs) != `{"intervalSeconds":3600}` {
		t.Fatalf("approved parameters changed: %+v", executor.history)
	}
}

func TestGuidedSindriInputBindsEachFieldAndUsesSecretReference(t *testing.T) {
	bot, store, api, _ := harness(t)
	executor := &promptsExecutor{}
	bot.executor = executor
	handle(t, bot, clickUpdate(1, 7, "/run sindri.fixture.configure"))
	deliverAll(t, bot)
	portPrompt := lastPrompt(t, api)
	handle(t, bot, answerPrompt(2, 7, "443", portPrompt))
	deliverAll(t, bot)
	secretPrompt := lastPrompt(t, api)
	if strings.Contains(portPrompt.Text, "api_password") || !strings.Contains(secretPrompt.Text, "ref:") {
		t.Fatal("expected one field at a time and explicit secret reference")
	}
	restarted, err := NewBot(api, store, executor, "test-machine", []Principal{{UserID: 7, ChatID: 7, Role: Admin}})
	if err != nil {
		t.Fatal(err)
	}
	bot = restarted
	handle(t, bot, answerPrompt(3, 7, "plain-sensitive-value", secretPrompt))
	handle(t, bot, answerPrompt(4, 7, "22", portPrompt))
	runOne(t, bot, false)
	handle(t, bot, answerPrompt(5, 7, "ref:fixture-token", secretPrompt))
	deliverAll(t, bot)
	handle(t, bot, clickUpdate(6, 7, lastApproval(t, api)))
	runOne(t, bot, true)
	if len(executor.history) != 1 {
		t.Fatal("unexpected number of Sindri calls")
	}
	var values struct {
		Port     int               `json:"port"`
		Password map[string]string `json:"api_password"`
	}
	if err := json.Unmarshal(executor.history[0].Inputs, &values); err != nil ||
		values.Port != 443 || values.Password["secret_ref"] != "fixture-token" {
		t.Fatalf("wrong parameters: %+v %v", values, err)
	}
	for _, notice := range api.notices {
		if strings.Contains(notice.Text, "plain-sensitive-value") {
			t.Fatal("rejected value echoed to the chat")
		}
	}
}

type promptConfirmationExecutor struct {
	testExecutor
}

func (e *promptConfirmationExecutor) Run(ctx context.Context, req Request) (Result, error) {
	result, err := e.testExecutor.Run(ctx, req)
	if result.Approval != nil {
		result.Approval.RequiredFields = []string{"hostname_confirmation", "confirmation_phrase"}
	}
	return result, err
}

func TestChatGuidesNativeSindriConfirmationAgainstTheSamePlan(t *testing.T) {
	bot, _, api, _ := harness(t)
	executor := &promptConfirmationExecutor{}
	bot.executor = executor

	handle(t, bot, clickUpdate(1, 7, "/run sindri.docker.up"))
	deliverAll(t, bot)
	handle(t, bot, clickUpdate(2, 7, lastApproval(t, api)))
	runOne(t, bot, true)
	deliverAll(t, bot)
	handle(t, bot, clickUpdate(3, 7, lastApproval(t, api)))
	deliverAll(t, bot)
	host := lastPrompt(t, api)
	if !strings.Contains(host.Text, "hostname_confirmation") {
		t.Fatal("missing hostname confirmation prompt")
	}
	handle(t, bot, answerPrompt(4, 7, "test-machine", host))
	runOne(t, bot, false)
	deliverAll(t, bot)
	phrase := lastPrompt(t, api)
	if !strings.Contains(phrase.Text, "confirmation_phrase") {
		t.Fatal("missing phrase confirmation prompt")
	}
	handle(t, bot, answerPrompt(5, 7, "another-host", host))
	runOne(t, bot, false)
	handle(t, bot, answerPrompt(6, 7, "reviewed fixture phrase", phrase))
	runOne(t, bot, true)
	runOne(t, bot, false)

	if len(executor.history) != 2 || executor.history[0].ID != executor.history[1].ID ||
		executor.history[1].Approval == nil || executor.history[1].Approval.PlanHash != "sindri-plan-digest" ||
		executor.history[1].Approval.HostnameConfirmation != "test-machine" ||
		executor.history[1].Approval.ConfirmationPhrase != "reviewed fixture phrase" {
		t.Fatalf("guided confirmation did not bind the original native plan: %+v", executor.history)
	}
}

func TestTelegramForceReplyWireFormat(t *testing.T) {
	var forceReply atomic.Bool
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/sendMessage") {
			var sent struct {
				ReplyMarkup struct {
					ForceReply bool `json:"force_reply"`
				} `json:"reply_markup"`
			}
			if err := json.NewDecoder(r.Body).Decode(&sent); err == nil {
				forceReply.Store(sent.ReplyMarkup.ForceReply)
			}
			_, _ = w.Write([]byte(`{"ok":true,"result":{}}`))
			return
		}
		_, _ = w.Write([]byte(`{"ok":true,"result":[{"update_id":12,"message":{"text":"3600","from":{"id":7},"chat":{"id":7,"type":"private"},"reply_to_message":{"text":"Введите интервал.\nОтвет для задания 11111111111111111111/22222222222222222222","from":{"id":50,"is_bot":true},"chat":{"id":7,"type":"private"}}}}]}`))
	}))
	defer server.Close()
	api, err := NewAPI("1234:SYNTHETIC_token")
	if err != nil {
		t.Fatal(err)
	}
	api.base, api.client = server.URL, server.Client()
	if err := api.Send(t.Context(), Notice{ChatID: 7, Text: "Введите интервал.", ForceReply: true}); err != nil || !forceReply.Load() {
		t.Fatalf("missing ForceReply markup: %t %v", forceReply.Load(), err)
	}
	updates, err := api.Updates(t.Context(), 1)
	if err != nil || len(updates) != 1 || updates[0].Message == nil {
		t.Fatalf("reply was not decoded: %v %v", updates, err)
	}
	ref := replyPrompt(updates[0].Message)
	if ref.JobID != "11111111111111111111" || ref.Nonce != "22222222222222222222" {
		t.Fatalf("Telegram reply lost its job reference: %+v", ref)
	}
}

type runtimeFieldsExecutor struct {
	requests chan Request
}

func (e runtimeFieldsExecutor) Actions(context.Context) ([]Action, error) {
	return []Action{{ID: "sindri.fixture.configure", Review: true, Revision: strings.Repeat("4", 64)}}, nil
}

func (e runtimeFieldsExecutor) Run(_ context.Context, req Request) (Result, error) {
	e.requests <- req
	switch {
	case req.InputReceipt == "":
		return Result{NeedInput: "more parameters", InputFields: []Parameter{
			{Name: "opaque_pin", Type: "password", Required: true, Secret: true},
			{Name: "port", Type: "integer", Required: true},
		}}, nil
	case req.Approval == nil:
		return Result{Summary: "reviewed plan", Approval: &Approval{ID: "runtime", PlanHash: "runtime-plan"}}, nil
	default:
		return Result{Summary: "runtime command completed"}, nil
	}
}

func TestChatContinuesRuntimeSindriParametersThroughRestartAndApproval(t *testing.T) {
	bot, store, api, _ := harness(t)
	executor := runtimeFieldsExecutor{requests: make(chan Request, 3)}
	path := filepath.Join(t.TempDir(), "executor.db")
	connect := func() (*LocalExecutor, *ReceiptStore) {
		receipts, err := OpenReceipts(t.Context(), path)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = receipts.Close() })
		return fixtureExecutorClient(t, HelperHandler(t.Context(), executor, receipts)), receipts
	}
	call := func() Request {
		t.Helper()
		runOne(t, bot, true)
		select {
		case req := <-executor.requests:
			return req
		default:
			t.Fatal("job did not reach the executor")
			return Request{}
		}
	}

	client, receipts := connect()
	bot.executor = client
	handle(t, bot, textUpdate(1, 7, "/run sindri.fixture.configure"))
	deliverAll(t, bot)
	initialApproval := lastApproval(t, api)
	handle(t, bot, clickUpdate(2, 7, initialApproval))
	initial := call()
	deliverAll(t, bot)
	secret := lastPrompt(t, api)
	if !strings.Contains(secret.Text, "opaque_pin") || !strings.Contains(secret.Text, "ref:") {
		t.Fatalf("unexpected runtime input prompt: %q", secret.Text)
	}
	if err := receipts.Close(); err != nil {
		t.Fatal(err)
	}
	client, _ = connect()
	var err error
	bot, err = NewBot(api, store, client, "test-machine", []Principal{{UserID: 7, ChatID: 7, Role: Admin}})
	if err != nil {
		t.Fatal(err)
	}
	handle(t, bot, answerPrompt(3, 7, "raw-value-must-stay-out", secret))
	runOne(t, bot, false)
	handle(t, bot, answerPrompt(4, 7, "ref:fixture-pin", secret))
	deliverAll(t, bot)
	port := lastPrompt(t, api)
	if !strings.Contains(port.Text, "port") || !strings.Contains(port.Text, "целое число") {
		t.Fatalf("unexpected second runtime input prompt: %q", port.Text)
	}
	handle(t, bot, answerPrompt(5, 7, "443", port))
	deliverAll(t, bot)
	resumedApproval := lastApproval(t, api)
	handle(t, bot, clickUpdate(6, 7, initialApproval))
	runOne(t, bot, false)
	handle(t, bot, clickUpdate(7, 7, resumedApproval))
	planning := call()
	deliverAll(t, bot)
	handle(t, bot, clickUpdate(8, 7, lastApproval(t, api)))
	final := call()
	runOne(t, bot, false)
	deliverAll(t, bot)
	if initial.ID != planning.ID || initial.ID != final.ID || initial.AttemptID == planning.AttemptID ||
		planning.AttemptID == final.AttemptID || planning.InputReceipt != initial.AttemptID || final.InputReceipt != initial.AttemptID ||
		len(final.inputFields) != 2 || !final.inputFields[0].Secret ||
		string(final.Inputs) != `{"opaque_pin":{"secret_ref":"fixture-pin"},"port":443}` ||
		final.Approval == nil || final.Approval.PlanHash != "runtime-plan" {
		t.Fatalf("runtime inputs or approval lost across stages: %+v %+v %+v", initial, planning, final)
	}
	for _, notice := range api.notices {
		if strings.Contains(notice.Text, "raw-value-must-stay-out") {
			t.Fatal("rejected runtime secret echoed to the chat")
		}
	}
}
