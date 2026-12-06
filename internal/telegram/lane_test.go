package telegram

import (
	"context"
	"encoding/json"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

type busyPlutoExecutor struct {
	started      chan struct{}
	release      chan struct{}
	catalogReads atomic.Int32
	mutations    atomic.Int32
}

func (e *busyPlutoExecutor) Actions(context.Context) ([]Action, error) {
	e.catalogReads.Add(1)
	return []Action{{ID: "pluto.run", RequiresOperator: true}}, nil
}

func (e *busyPlutoExecutor) Run(ctx context.Context, req Request) (Result, error) {
	if isPlutoTelemetry(req.Action) {
		return Result{Summary: "pluto-telemetry-while-occupied"}, nil
	}
	if e.mutations.Add(1) == 1 {
		close(e.started)
		select {
		case <-e.release:
		case <-ctx.Done():
			return Result{}, ctx.Err()
		}
	}
	return Result{Summary: "queued operation finished"}, nil
}

func TestPlutoTelemetryDoesNotWaitForASerializedOperation(t *testing.T) {
	bot, _, api, _ := harness(t)
	receipts, err := OpenReceipts(t.Context(), filepath.Join(t.TempDir(), "executor.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = receipts.Close() })
	executor := &busyPlutoExecutor{started: make(chan struct{}), release: make(chan struct{})}
	client := fixtureExecutorClient(t, HelperHandler(t.Context(), executor, receipts))
	bot.executor = client

	handle(t, bot, textUpdate(1, 7, "/run pluto.run"))
	done := make(chan error, 1)
	go func() {
		_, err := bot.runJob(t.Context())
		done <- err
	}()
	select {
	case <-executor.started:
	case <-time.After(time.Second):
		t.Fatal("first operation did not reach the helper")
	}
	bot.catalogMu.Lock()
	bot.validTill = time.Time{}
	bot.catalogMu.Unlock()
	before := executor.catalogReads.Load()
	handle(t, bot, textUpdate(2, 8, "/run pluto.progress"))
	if after := executor.catalogReads.Load(); before != after {
		t.Fatal("fixed read-only command waited for dynamic catalogue discovery")
	}
	worked, err := bot.runTelemetryJob(t.Context())
	if err != nil || !worked || executor.mutations.Load() != 1 {
		t.Fatalf("telemetry could not proceed independently: %t %v", worked, err)
	}
	deliverAll(t, bot)
	if last := api.notices[len(api.notices)-1]; last.ChatID != 8 || !strings.Contains(last.Text, "pluto-telemetry-while-occupied") {
		t.Fatalf("viewer did not receive the current status: %+v", last)
	}

	queued := Request{Action: "pluto.interval", ID: randomID(), AttemptID: randomID(), Inputs: json.RawMessage("{}")}
	probe, cancel := context.WithTimeout(t.Context(), 40*time.Millisecond)
	if _, err := client.Run(probe, queued); err == nil || executor.mutations.Load() != 1 {
		t.Fatal("a separate changing operation bypassed executor serialization")
	}
	cancel()
	receipt, err := client.Receipt(t.Context(), queued)
	if err != nil || receipt.State != ReceiptMissing {
		t.Fatalf("a request canceled while waiting for execution claimed an attempt: %+v %v", receipt, err)
	}
	close(executor.release)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}
