package telegram

import (
	"context"
	"database/sql"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

type waitingExecutor struct {
	called chan struct{}
	finish chan struct{}
	count  atomic.Int32
}

func (e *waitingExecutor) Actions(context.Context) ([]Action, error) { return nil, nil }

func (e *waitingExecutor) Run(ctx context.Context, _ Request) (Result, error) {
	e.count.Add(1)
	close(e.called)
	select {
	case <-ctx.Done():
		return Result{}, ctx.Err()
	case <-e.finish:
		return Result{Summary: "durable result after socket failure"}, nil
	}
}

func fixtureExecutorClient(t *testing.T, handler http.Handler) *LocalExecutor {
	t.Helper()
	server := httptest.NewServer(handler)
	t.Cleanup(server.Close)
	client := &http.Client{Timeout: time.Second, Transport: &http.Transport{
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, network, server.Listener.Addr().String())
		},
	}}
	return &LocalExecutor{http: client, base: "http://localhost"}
}

func TestExecutorReceiptSurvivesLostHTTPClientAndDuplicateRequest(t *testing.T) {
	dir := t.TempDir()
	receipts, err := OpenReceipts(t.Context(), filepath.Join(dir, "executor.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = receipts.Close() })
	executor := &waitingExecutor{called: make(chan struct{}), finish: make(chan struct{})}
	client := fixtureExecutorClient(t, HelperHandler(t.Context(), executor, receipts))
	req := Request{ID: randomID(), AttemptID: randomID(), Action: "pluto.pause", Inputs: json.RawMessage("{}")}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	returned := make(chan error, 1)
	go func() {
		_, err := client.Run(ctx, req)
		returned <- err
	}()

	select {
	case <-executor.called:
	case <-time.After(3 * time.Second):
		t.Fatal("executor did not start")
	}
	cancel()
	if err := <-returned; err == nil {
		t.Fatal("expected the original requester to lose the reply")
	}
	pending, err := client.Receipt(t.Context(), req)
	if err != nil || pending.State != ReceiptRunning {
		t.Fatalf("expected a durable claim, got %+v %v", pending, err)
	}
	close(executor.finish)

	var receipt Receipt
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		receipt, err = client.Receipt(t.Context(), req)
		if err == nil && receipt.State == ReceiptReturned {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if err != nil || receipt.State != ReceiptReturned || receipt.Result == nil {
		t.Fatalf("result not recoverable: %+v %v", receipt, err)
	}
	same, err := client.Run(t.Context(), req)
	if err != nil || same.Summary != receipt.Result.Summary || executor.count.Load() != 1 {
		t.Fatalf("duplicate did not return the stored result: %+v %v calls=%d", same, err, executor.count.Load())
	}
	mismatched := req
	mismatched.Inputs = json.RawMessage(`{"changed":true}`)
	if _, err := client.Receipt(t.Context(), mismatched); err == nil {
		t.Fatal("different payload matched an existing receipt")
	}
	if _, err := client.Run(t.Context(), mismatched); err == nil || executor.count.Load() != 1 {
		t.Fatal("different payload reused the attempt ID")
	}
}

func TestBotRecoversPersistedSindriPlanAndLeavesMissingOutcomeUncertain(t *testing.T) {
	bot, store, api, _ := harness(t)
	ctx := t.Context()
	receiptPath := filepath.Join(t.TempDir(), "executor.db")
	receipts, err := OpenReceipts(ctx, receiptPath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = receipts.Close() })
	client := fixtureExecutorClient(t, HelperHandler(ctx, &testExecutor{}, receipts))
	owner := Principal{UserID: 7, ChatID: 7, Role: Admin}
	planned := Job{ID: randomID(), AttemptID: randomID(), Owner: owner, Action: "sindri.docker.up",
		Inputs: json.RawMessage("{}"), Phase: Running, Expires: time.Now().Add(time.Minute)}
	unproved := planned
	unproved.ID, unproved.AttemptID = randomID(), randomID()
	if err := store.transaction(ctx, func(tx *sql.Tx) error {
		for _, job := range []Job{planned, unproved} {
			if err := writeJob(ctx, tx, job, time.Now().UnixNano()); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	result, err := client.Run(ctx, planned.request())
	if err != nil || result.Approval == nil {
		t.Fatalf("fixture did not produce an approval plan: %+v %v", result, err)
	}
	if err := receipts.Close(); err != nil {
		t.Fatal(err)
	}
	resumed, err := OpenReceipts(ctx, receiptPath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = resumed.Close() })
	client = fixtureExecutorClient(t, HelperHandler(ctx, &testExecutor{}, resumed))
	if err := store.recoverInterrupted(ctx, time.Now().UnixNano()); err != nil {
		t.Fatal(err)
	}
	if _, err := bot.reconcileReceipts(ctx, client, ""); err != nil {
		t.Fatal(err)
	}
	if err := store.transaction(ctx, func(tx *sql.Tx) error {
		actual, err := readJob(ctx, tx, planned.ID)
		if err != nil {
			return err
		}
		if actual.Phase != AwaitingApproval || actual.Approval == nil || actual.Approval.PlanHash != result.Approval.PlanHash {
			t.Fatalf("bot lost the exact approval plan: %+v", actual)
		}
		actual, err = readJob(ctx, tx, unproved.ID)
		if err == nil && actual.Phase != Uncertain {
			t.Fatalf("unproved operation acquired terminal status: %+v", actual)
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
	deliverAll(t, bot)
	if button := lastApproval(t, api); !strings.Contains(button, planned.ID) {
		t.Fatal("recovered approval button did not identify the original job")
	}
}

func TestOutboxRechecksOperatorRoleAfterRestart(t *testing.T) {
	bot, store, api, executor := harness(t)
	handle(t, bot, textUpdate(1, 7, "/run sindri.docker.up"))
	restarted, err := NewBot(api, store, executor, "test-machine", []Principal{
		{UserID: 7, ChatID: 7, Role: Viewer},
	})
	if err != nil {
		t.Fatal(err)
	}
	deliverAll(t, restarted)
	if len(api.notices) != 0 {
		t.Fatal("undelivered approval leaked after the original role was revoked")
	}
	handle(t, restarted, textUpdate(2, 7, "/menu"))
	deliverAll(t, restarted)
	if len(api.notices) != 1 {
		t.Fatal("the new role could not access its own menu")
	}
}
