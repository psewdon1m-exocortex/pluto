package telegram

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"math"
	"sort"
	"strings"
	"sync"
	"time"
)

const jobLifetime = 15 * time.Minute

type Bot struct {
	telegram Telegram
	store    *Store
	executor Executor
	host     string
	allowed  map[int64]Principal
	now      func() time.Time

	catalogMu sync.Mutex
	catalog   []Action
	validTill time.Time
	reviewMu  sync.Mutex
	review    *reviewDelivery
}

type reviewDelivery struct {
	key  string
	done chan struct{}
}

func NewBot(api Telegram, store *Store, executor Executor, host string, operators []Principal) (*Bot, error) {
	if api == nil || store == nil || executor == nil {
		return nil, errors.New("Telegram bot requires API, storage and executor")
	}
	allowed, err := operatorAllowlist(host, operators)
	if err != nil {
		return nil, err
	}
	return &Bot{telegram: api, store: store, executor: executor, host: host, now: time.Now, allowed: allowed}, nil
}

func CheckOperators(host string, operators []Principal) error {
	_, err := operatorAllowlist(host, operators)
	return err
}

func operatorAllowlist(host string, operators []Principal) (map[int64]Principal, error) {
	if strings.TrimSpace(host) == "" || len(host) > 120 {
		return nil, errors.New("Telegram bot requires a host name of at most 120 bytes")
	}
	allowed := make(map[int64]Principal, len(operators))
	for _, operator := range operators {
		if operator.UserID <= 0 || operator.ChatID != operator.UserID ||
			(operator.Role != Viewer && operator.Role != Operator && operator.Role != Admin) {
			return nil, errors.New("operators must use a private chat and a supported role")
		}
		if _, exists := allowed[operator.UserID]; exists {
			return nil, errors.New("duplicate operator")
		}
		allowed[operator.UserID] = operator
	}
	if len(allowed) == 0 {
		return nil, errors.New("at least one operator is required")
	}
	return allowed, nil
}

func (b *Bot) Run(ctx context.Context, report func(error)) error {
	if err := b.store.recoverInterrupted(ctx, b.now().UnixNano()); err != nil {
		return err
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	var group sync.WaitGroup
	for _, step := range []func(context.Context) (bool, error){b.poll, b.runJob, b.runTelemetryJob, b.deliver} {
		group.Go(func() {
			for ctx.Err() == nil {
				worked, err := step(ctx)
				if err != nil && ctx.Err() == nil && report != nil {
					report(err)
				}
				delay := 250 * time.Millisecond
				if err != nil {
					delay = 2 * time.Second
					var apiErr *apiError
					if errors.As(err, &apiErr) && apiErr.retryAfter > 2 && apiErr.retryAfter <= 3600 {
						delay = time.Duration(apiErr.retryAfter) * time.Second
					}
				} else if worked {
					continue
				}
				timer := time.NewTimer(delay)
				select {
				case <-ctx.Done():
				case <-timer.C:
				}
				timer.Stop()
			}
		})
	}
	if reader, ok := b.executor.(ReceiptReader); ok {
		group.Go(func() {
			b.reconcileLoop(ctx, reader, report)
		})
	}
	group.Wait()
	return nil
}

func (b *Bot) poll(ctx context.Context) (bool, error) {
	offset, err := b.store.pollOffset(ctx, b.now())
	if err != nil {
		return false, err
	}
	updates, err := b.telegram.Updates(ctx, offset)
	if err != nil {
		return false, err
	}
	sort.Slice(updates, func(i, j int) bool { return updates[i].ID < updates[j].ID })
	for _, update := range updates {
		if err := b.Handle(ctx, update); err != nil {
			return false, err
		}
	}
	return len(updates) != 0, nil
}

func (b *Bot) deliver(ctx context.Context) (bool, error) {
	id, notice, err := b.store.nextNotice(ctx)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if recipient := b.allowed[notice.ChatID]; recipient.ChatID != notice.ChatID ||
		notice.RecipientRole == "" || recipient.Role != notice.RecipientRole {
		return true, b.store.ackNotice(ctx, id)
	}
	if notice.ReviewJobID != "" {
		finish := b.trackReviewDelivery(notice)
		defer finish()
	}
	if err := b.telegram.Send(ctx, notice); err != nil {
		var apiErr *apiError
		if errors.As(err, &apiErr) && (apiErr.status == 400 || apiErr.status == 403) {
			var storageErr error
			if apiErr.status == 400 && notice.ReviewJobID != "" {
				storageErr = b.store.rejectReviewNotice(ctx, id, notice)
			} else {
				storageErr = b.store.ackNotice(ctx, id)
			}
			if storageErr != nil {
				return false, storageErr
			}
		}
		return false, err
	}
	if notice.ReviewJobID != "" {
		return true, b.store.ackReview(ctx, id, notice, b.now().UnixNano())
	}
	return true, b.store.ackNotice(ctx, id)
}

func (b *Bot) actions(ctx context.Context) ([]Action, error) {
	b.catalogMu.Lock()
	defer b.catalogMu.Unlock()
	if b.now().Before(b.validTill) {
		return b.catalog, nil
	}
	actions, err := b.executor.Actions(ctx)
	if err != nil {
		return nil, err
	}
	b.catalog = actions
	b.validTill = b.now().Add(20 * time.Second)
	return actions, nil
}

func (b *Bot) Handle(ctx context.Context, update Update) error {
	if update.ID <= 0 || update.ID == math.MaxInt64 {
		return errors.New("invalid Telegram update ID")
	}
	message := update.Message
	if update.Callback != nil {
		message = &Message{From: update.Callback.From, Chat: update.Callback.Message.Chat, Text: update.Callback.Data}
	}
	var identity Principal
	if message != nil && message.Chat.Type == "private" && !message.From.IsBot {
		identity = b.allowed[message.From.ID]
	}
	authorized := identity.UserID != 0 && identity.ChatID == message.Chat.ID
	if authorized {
		if err := b.waitForReviewDelivery(ctx, message.Text); err != nil {
			return err
		}
	}
	var prompt replyReference
	if authorized && update.Callback == nil && !isChatCommand(message.Text) {
		prompt = replyPrompt(message)
	}
	var catalog []Action
	var catalogErr error
	if authorized && (prompt.JobID != "" || wantsCatalog(message.Text)) {
		if action := submittedTelemetry(message.Text); action != "" && prompt.JobID == "" {
			// These fixed read-only actions do not depend on the dynamic Sindri catalogue.
			catalog = []Action{{ID: action}}
		} else {
			catalog, catalogErr = b.actions(ctx)
		}
	}
	err := b.store.consume(ctx, update.ID, func(tx *sql.Tx) error {
		if !authorized {
			return nil
		}
		if update.Callback == nil && message.Date != 0 && b.now().Sub(time.Unix(message.Date, 0)) > jobLifetime {
			return writeNotice(ctx, tx, Notice{ChatID: identity.ChatID, RecipientRole: identity.Role, Text: "Срок сообщения истёк. Если действие всё ещё нужно, отправьте его заново."})
		}
		if catalogErr != nil {
			return writeNotice(ctx, tx, Notice{ChatID: identity.ChatID, RecipientRole: identity.Role, Text: "Каталог временно недоступен. Попробуйте ещё раз."})
		}
		if prompt.JobID != "" {
			return b.receivePrompt(ctx, tx, identity, prompt, message.Text, catalog)
		}
		return b.receive(ctx, tx, identity, message.Text, catalog)
	})
	if err == nil && authorized && update.Callback != nil {
		answerContext, cancel := context.WithTimeout(ctx, 3*time.Second)
		defer cancel()
		_ = b.telegram.Answer(answerContext, update.Callback.ID)
	}
	return err
}

func (b *Bot) trackReviewDelivery(notice Notice) func() {
	delivery := &reviewDelivery{key: notice.ReviewJobID + ":" + notice.ReviewNonce, done: make(chan struct{})}
	b.reviewMu.Lock()
	b.review = delivery
	b.reviewMu.Unlock()
	return func() {
		b.reviewMu.Lock()
		if b.review == delivery {
			b.review = nil
		}
		close(delivery.done)
		b.reviewMu.Unlock()
	}
}

func (b *Bot) waitForReviewDelivery(ctx context.Context, command string) error {
	command = strings.TrimSpace(command)
	key, ok := strings.CutPrefix(command, "approve:")
	if !ok {
		rest, ok := strings.CutPrefix(command, "/confirm ")
		if !ok {
			return nil
		}
		key, _, _ = strings.Cut(strings.TrimSpace(rest), " ")
	}
	b.reviewMu.Lock()
	delivery := b.review
	b.reviewMu.Unlock()
	if delivery == nil || delivery.key != key {
		return nil
	}
	// Telegram can expose the inline button before its HTTP response reaches Pluto.
	select {
	case <-delivery.done:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func wantsCatalog(text string) bool {
	text = strings.TrimSpace(text)
	for _, prefix := range []string{"/pluto", "/sindri", "/select ", "/run ", "/input ", "page:", "select:"} {
		if strings.HasPrefix(text, prefix) {
			return true
		}
	}
	return false
}

func (b *Bot) runJob(ctx context.Context) (bool, error) {
	return b.runQueuedJob(ctx, false)
}

func (b *Bot) runTelemetryJob(ctx context.Context) (bool, error) {
	return b.runQueuedJob(ctx, true)
}

func (b *Bot) runQueuedJob(ctx context.Context, telemetry bool) (bool, error) {
	var current Job
	err := b.store.transaction(ctx, func(tx *sql.Tx) error {
		jobs, err := findJobs(ctx, tx, `SELECT data FROM jobs WHERE phase=?
			AND (json_extract(data,'$.Action') IN (?,?))=? ORDER BY updated,id LIMIT 1`,
			Queued, statusAction, progressAction, telemetry)
		if err != nil || len(jobs) == 0 {
			return err
		}
		current = jobs[0]
		if b.allowed[current.Owner.UserID] != current.Owner {
			current.Phase = Rejected
			current.Summary = "Права оператора изменились до запуска задания."
			if err := writeJob(ctx, tx, current, b.now().UnixNano()); err != nil {
				return err
			}
			return writeNotice(ctx, tx, b.jobNotice(current))
		}
		if !b.now().Before(current.Expires) {
			current.Phase = Rejected
			current.Summary = "Истёк срок запуска задания."
			if err := writeJob(ctx, tx, current, b.now().UnixNano()); err != nil {
				return err
			}
			return writeNotice(ctx, tx, b.jobNotice(current))
		}
		current.Phase = Running
		current.Observation = nil
		current.AttemptID = randomID()
		return writeJob(ctx, tx, current, b.now().UnixNano())
	})
	if err != nil || current.ID == "" || current.Phase != Running {
		return current.ID != "", err
	}
	result, runErr := b.executor.Run(ctx, current.request())
	finish, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	return true, b.finishJob(finish, current, result, runErr != nil)
}

func (job Job) request() Request {
	return Request{ID: job.ID, AttemptID: job.AttemptID, Action: job.Action, Inputs: job.Inputs, Approval: job.Approval, ActionRevision: job.ActionRevision, ReviewDigest: job.ReviewDigest, InputReceipt: job.InputReceipt}
}

func (b *Bot) finishJob(ctx context.Context, original Job, result Result, outcomeUnknown bool) error {
	if original.ReviewDigest != "" && (outcomeUnknown || result.Approval == nil && result.NeedInput == "") {
		// Reviewed operations can replace a binary or change the availability of actions.
		b.catalogMu.Lock()
		b.validTill = time.Time{}
		b.catalogMu.Unlock()
	}
	return b.store.transaction(ctx, func(tx *sql.Tx) error {
		current, err := readJob(ctx, tx, original.ID)
		if err != nil {
			return err
		}
		if current.Phase != original.Phase || current.AttemptID != original.AttemptID {
			return nil
		}
		switch {
		case outcomeUnknown:
			current.Phase = Uncertain
			current.Summary = "Ответ исполнителя потерян. Pluto проверит квитанцию и доступное состояние сервера. Выполнение действия не подтверждено."
		case result.Approval != nil:
			current.Approval = result.Approval
			if err := b.requireApproval(&current, result.Summary); err != nil {
				return err
			}
		case result.NeedInput != "":
			if err := b.awaitExecutorInputs(&current, result); err != nil {
				return err
			}
		default:
			current.Phase = Completed
			if result.Failed {
				current.Phase = Failed
			}
			current.Summary = result.Summary
		}
		if err := writeJob(ctx, tx, current, b.now().UnixNano()); err != nil {
			return err
		}
		return b.announceJob(ctx, tx, current)
	})
}

func (b *Bot) reconcileLoop(ctx context.Context, reader ReceiptReader, report func(error)) {
	tick := time.NewTicker(10 * time.Second)
	defer tick.Stop()
	cursor := ""
	for ctx.Err() == nil {
		next, err := b.reconcileReceipts(ctx, reader, cursor)
		if err != nil && ctx.Err() == nil && report != nil {
			report(err)
		}
		cursor = next
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
	}
}

func (b *Bot) reconcileReceipts(ctx context.Context, reader ReceiptReader, after string) (string, error) {
	var pending []Job
	if err := b.store.transaction(ctx, func(tx *sql.Tx) error {
		var err error
		pending, err = findJobs(ctx, tx, `SELECT data FROM jobs
			WHERE phase=? AND id>? AND json_extract(data,'$.Observation') IS NULL ORDER BY id LIMIT 16`, Uncertain, after)
		return err
	}); err != nil {
		return after, err
	}
	var firstError error
	for _, job := range pending {
		if job.AttemptID == "" || b.allowed[job.Owner.UserID] != job.Owner {
			continue
		}
		receipt, err := reader.Receipt(ctx, job.request())
		if err == nil && receipt.State == ReceiptReturned && receipt.Result != nil {
			err = b.finishJob(ctx, job, *receipt.Result, false)
		}
		if err == nil && receipt.State == ReceiptUncertain && receipt.Observation != nil {
			err = b.recordObservation(ctx, job, *receipt.Observation)
		}
		if err != nil && firstError == nil {
			firstError = err
		}
	}
	if len(pending) < 16 {
		return "", firstError
	}
	return pending[len(pending)-1].ID, firstError
}

func (b *Bot) recordObservation(ctx context.Context, job Job, observation HostObservation) error {
	return b.store.transaction(ctx, func(tx *sql.Tx) error {
		current, err := readJob(ctx, tx, job.ID)
		if err != nil {
			return err
		}
		if current.Phase != Uncertain || current.AttemptID != job.AttemptID || current.Observation != nil {
			return nil
		}
		current.Observation = &observation
		if err := writeJob(ctx, tx, current, b.now().UnixNano()); err != nil {
			return err
		}
		return b.announceJob(ctx, tx, current)
	})
}

func inline(text, data string) []Button {
	return []Button{{Text: text, Data: data}}
}

func cleanSnippet(value string, limit int) string {
	return stripControls(cutText(value, limit))
}

func stripControls(value string) string {
	return strings.Map(func(r rune) rune {
		if r < ' ' && r != '\n' && r != '\t' || r == '\u007f' {
			return -1
		}
		return r
	}, value)
}

func cutText(value string, limit int) string {
	points := []rune(value)
	if len(points) <= limit {
		return value
	}
	return string(points[:limit]) + "…"
}

func encodeInputs(inputs map[string]any) (json.RawMessage, error) {
	return json.Marshal(inputs)
}
