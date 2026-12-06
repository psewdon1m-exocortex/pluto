package telegram

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

const pageSize = 8

var identifier = regexp.MustCompile(`^[a-z][a-z0-9_-]*(\.[a-z0-9_-]+)+$`)
var referenceName = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,63}$`)

func (b *Bot) receive(ctx context.Context, tx *sql.Tx, who Principal, raw string, actions []Action) error {
	text := strings.TrimSpace(raw)
	reply := func(message string) error {
		return writeNotice(ctx, tx, Notice{ChatID: who.ChatID, RecipientRole: who.Role, Text: message})
	}
	switch {
	case text == "/start" || text == "/menu":
		return writeNotice(ctx, tx, Notice{ChatID: who.ChatID, RecipientRole: who.Role, Text: b.host, Keyboard: [][]Button{
			inline("Pluto", "page:pluto:0"), inline("Ход копирования", "/run pluto.progress"), inline("Sindri", "page:sindri:0"), inline("Задания", "/jobs"),
		}})
	case text == "/pluto" || text == "/sindri" || strings.HasPrefix(text, "page:"):
		group, page := strings.TrimPrefix(text, "/"), 0
		if strings.HasPrefix(text, "page:") {
			parts := strings.Split(text, ":")
			if len(parts) != 3 {
				return reply("Неверная страница.")
			}
			group = parts[1]
			var err error
			page, err = strconv.Atoi(parts[2])
			if err != nil || page < 0 || page > 1000 {
				return reply("Неверная страница.")
			}
		}
		return writeNotice(ctx, tx, b.menu(who, actions, group, page))
	case text == "/jobs":
		jobs, err := findJobs(ctx, tx, "SELECT data FROM jobs WHERE owner=? ORDER BY updated DESC LIMIT 12", who.UserID)
		if err != nil {
			return err
		}
		notice := Notice{ChatID: who.ChatID, RecipientRole: who.Role, Text: b.host + "\nПоследние задания"}
		for _, job := range jobs {
			notice.Keyboard = append(notice.Keyboard, inline(fmt.Sprintf("%s · %s", cutText(job.Action, 42), phaseTitle(job.Phase)), "job:"+job.ID))
		}
		return writeNotice(ctx, tx, notice)
	case strings.HasPrefix(text, "/audit "):
		id := strings.TrimSpace(strings.TrimPrefix(text, "/audit "))
		rows, err := tx.QueryContext(ctx, "SELECT phase,stamp FROM audit WHERE job=? AND owner=? ORDER BY id LIMIT 25", id, who.UserID)
		if err != nil {
			return err
		}
		defer rows.Close()
		history := []string{b.host + " · " + id}
		for rows.Next() {
			var phase Phase
			var stamp int64
			if err := rows.Scan(&phase, &stamp); err != nil {
				return err
			}
			history = append(history, time.Unix(0, stamp).UTC().Format("2006-01-02 15:04:05 UTC")+" · "+phaseTitle(phase))
		}
		if err := rows.Err(); err != nil {
			return err
		}
		if len(history) == 1 {
			return reply("Задание недоступно.")
		}
		return reply(strings.Join(history, "\n"))
	case strings.HasPrefix(text, "job:") || strings.HasPrefix(text, "/job "):
		id := strings.TrimSpace(strings.TrimPrefix(strings.TrimPrefix(text, "job:"), "/job "))
		job, err := readJob(ctx, tx, id)
		if errors.Is(err, sql.ErrNoRows) || err == nil && job.Owner != who {
			return reply("Задание недоступно.")
		}
		if err != nil {
			return err
		}
		return b.announceJob(ctx, tx, job)
	case strings.HasPrefix(text, "approve:") || strings.HasPrefix(text, "decline:"):
		return b.decide(ctx, tx, who, text, nil)
	case strings.HasPrefix(text, "/confirm "):
		argument, raw, _ := strings.Cut(strings.TrimSpace(strings.TrimPrefix(text, "/confirm ")), " ")
		values, err := parseInputs(raw)
		if err != nil {
			return reply(err.Error())
		}
		return b.decide(ctx, tx, who, "approve:"+argument, values)
	case strings.HasPrefix(text, "select:") || strings.HasPrefix(text, "/select "):
		id := strings.TrimSpace(strings.TrimPrefix(strings.TrimPrefix(text, "select:"), "/select "))
		selected, ok := permitted(actions, id, who.Role)
		if !ok {
			return reply("Действие недоступно.")
		}
		return writeNotice(ctx, tx, Notice{
			ChatID: who.ChatID, RecipientRole: who.Role,
			Text: b.host + "\n" + actionSummary(selected) +
				"\nВыберите «Продолжить», чтобы перейти к заданию.",
			Keyboard: [][]Button{inline("Продолжить", "/run "+selected.ID)},
		})
	case strings.HasPrefix(text, "/run ") || strings.HasPrefix(text, "/input "):
		command, rest, _ := strings.Cut(text, " ")
		id, arguments, _ := strings.Cut(strings.TrimSpace(rest), " ")
		return b.submit(ctx, tx, who, actions, command, id, strings.TrimSpace(arguments))
	default:
		return reply("Откройте /menu. История заданий доступна через /jobs.")
	}
}

func actionSummary(action Action) string {
	var text strings.Builder
	text.WriteString(action.ID)
	if action.Title != "" {
		text.WriteString(" · " + action.Title)
	}
	if action.Description != "" {
		text.WriteString("\n" + action.Description)
	}
	for _, field := range action.Parameters {
		text.WriteString("\n" + field.Name)
		if field.Type != "" {
			text.WriteString(" (" + field.Type + ")")
		}
		if field.Required {
			text.WriteString(" — обязательно")
		}
		if field.Secret {
			text.WriteString(" — ссылка secret_ref")
		}
		if field.Description != "" {
			text.WriteString(" · " + field.Description)
		}
	}
	return cleanSnippet(text.String(), 2400)
}

func permitted(actions []Action, id string, role Role) (Action, bool) {
	for _, action := range actions {
		if action.ID != id {
			continue
		}
		if action.Unavailable || action.Review && role != Admin || action.RequiresOperator && role == Viewer {
			return Action{}, false
		}
		return action, true
	}
	return Action{}, false
}

func (b *Bot) menu(who Principal, actions []Action, group string, page int) Notice {
	notice := Notice{ChatID: who.ChatID, RecipientRole: who.Role, Text: b.host + "\n" + group}
	if group != "pluto" && group != "sindri" {
		notice.Text = "Неизвестный раздел."
		return notice
	}
	var visible []Action
	for _, action := range actions {
		if strings.HasPrefix(action.ID, group+".") {
			if _, ok := permitted(actions, action.ID, who.Role); ok {
				visible = append(visible, action)
			}
		}
	}
	slices.SortFunc(visible, func(a, b Action) int { return strings.Compare(a.ID, b.ID) })
	begin := page * pageSize
	if begin >= len(visible) {
		notice.Text += "\nДоступных действий на этой странице нет."
	}
	for _, action := range visible[min(begin, len(visible)):min(begin+pageSize, len(visible))] {
		label := action.Title
		if label == "" {
			label = action.ID
		}
		notice.Keyboard = append(notice.Keyboard, inline(label, "select:"+action.ID))
	}
	var pages []Button
	if page > 0 {
		pages = append(pages, Button{Text: "Назад", Data: fmt.Sprintf("page:%s:%d", group, page-1)})
	}
	if begin+pageSize < len(visible) {
		pages = append(pages, Button{Text: "Дальше", Data: fmt.Sprintf("page:%s:%d", group, page+1)})
	}
	if len(pages) != 0 {
		notice.Keyboard = append(notice.Keyboard, pages)
	}
	notice.Keyboard = append(notice.Keyboard, inline("Меню", "/menu"))
	return notice
}

func (b *Bot) submit(ctx context.Context, tx *sql.Tx, who Principal, actions []Action, command, id, raw string) error {
	reply := func(message string) error {
		return writeNotice(ctx, tx, Notice{ChatID: who.ChatID, RecipientRole: who.Role, Text: message})
	}
	job := Job{Owner: who, Phase: Queued, Expires: b.now().Add(jobLifetime)}
	if command == "/input" {
		existing, err := readJob(ctx, tx, id)
		if errors.Is(err, sql.ErrNoRows) || err == nil && (existing.Owner != who || existing.Phase != AwaitingInputs || !b.now().Before(existing.Expires)) {
			return reply("Задание не ждёт параметры.")
		}
		if err != nil {
			return err
		}
		job = existing
		job.WaitingFor = ""
	} else {
		job.Action = id
		job.ID = randomID()
	}
	action, ok := permitted(actions, job.Action, who.Role)
	if !ok {
		return reply("Действие недоступно.")
	}
	values, err := parseInputs(raw)
	if err != nil {
		return reply(err.Error())
	}
	return b.saveInputs(ctx, tx, job, action, values)
}

func (b *Bot) saveInputs(ctx context.Context, tx *sql.Tx, job Job, action Action, values map[string]any) error {
	reply := func(message string) error {
		return writeNotice(ctx, tx, Notice{ChatID: job.Owner.ChatID, RecipientRole: job.Owner.Role, Text: message})
	}
	if len(job.Inputs) > 0 {
		previous, err := parseInputs(string(job.Inputs))
		if err != nil {
			return err
		}
		for key, value := range values {
			previous[key] = value
		}
		values = previous
	}
	if job.InputReceipt != "" && job.ActionRevision != action.Revision {
		return reply("Версия действия изменилась после запроса параметров. Откройте действие заново.")
	}
	fields := mergeParameters(action.Parameters, job.RequestedFields)
	if err := validateInputs(values, parameterSecrets(action.SecretKeys, fields)); err != nil {
		return reply(err.Error())
	}
	var err error
	job.Inputs, err = encodeInputs(values)
	if err != nil {
		return err
	}
	if len(job.Inputs) > 3400 {
		return reply("Сводные параметры задания слишком длинные для проверки в чате.")
	}
	job.Expires = b.now().Add(jobLifetime)
	job.WaitingFor = ""
	job.Prompt = nil
	job.Phase = Queued
	job.Summary = ""
	job.ActionRevision = action.Revision
	if missing := nextRequiredField(fields, values); missing != nil {
		job.Phase = AwaitingInputs
		job.WaitingFor = "Нужно поле " + missing.Name
		job.Prompt = &InputPrompt{Nonce: randomID(), Field: *missing}
		job.Summary = actionSummary(action)
		if err := writeJob(ctx, tx, job, b.now().UnixNano()); err != nil {
			return err
		}
		return b.announceJob(ctx, tx, job)
	}
	if action.Review {
		job.Approval = nil
		summary := action.Description
		if summary == "" {
			summary = "Проверьте действие и параметры перед запуском."
		}
		if err := b.requireApproval(&job, summary); err != nil {
			return err
		}
	}
	if err := writeJob(ctx, tx, job, b.now().UnixNano()); err != nil {
		return err
	}
	return b.announceJob(ctx, tx, job)
}

func (b *Bot) requireApproval(job *Job, summary string) error {
	now := b.now()
	job.Phase = AwaitingApproval
	job.Prompt = nil
	job.ConfirmationValues = nil
	job.Summary = summary
	job.ReviewDelivered = false
	job.Nonce = randomID()
	job.Expires = now.Add(jobLifetime)
	if job.Approval != nil && job.Approval.ExpiresAt != nil && job.Approval.ExpiresAt.Before(job.Expires) {
		job.Expires = *job.Approval.ExpiresAt
	}
	if !now.Before(job.Expires) {
		job.Phase = Rejected
		job.Nonce = ""
		job.Summary = "Срок плана Sindri истёк. Откройте действие заново."
	}
	job.ReviewDigest = b.reviewDigest(*job)
	return nil
}

func (b *Bot) reviewDigest(job Job) string {
	fields := []any{b.host, job.ID, job.Owner, job.Action, job.ActionRevision, job.Inputs, job.Approval, job.Expires.Unix(), job.Summary}
	if job.InputReceipt != "" {
		fields = append(fields, job.InputReceipt)
	}
	data, _ := json.Marshal(fields)
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func (b *Bot) announceJob(ctx context.Context, tx *sql.Tx, job Job) error {
	if job.Phase == AwaitingInputs && job.Prompt != nil && b.now().Before(job.Expires) {
		return writeNotice(ctx, tx, b.promptNotice(job))
	}
	if err := writeNotice(ctx, tx, b.jobNotice(job)); err != nil {
		return err
	}
	if job.Phase == AwaitingApproval && job.Prompt != nil && b.now().Before(job.Expires) {
		return writeNotice(ctx, tx, b.promptNotice(job))
	}
	return nil
}

func (b *Bot) decide(ctx context.Context, tx *sql.Tx, who Principal, text string, fields map[string]any) error {
	reply := func(message string) error {
		return writeNotice(ctx, tx, Notice{ChatID: who.ChatID, RecipientRole: who.Role, Text: message})
	}
	parts := strings.Split(text, ":")
	if len(parts) != 3 || who.Role != Admin {
		return reply("Подтверждение недоступно.")
	}
	job, err := readJob(ctx, tx, parts[1])
	if errors.Is(err, sql.ErrNoRows) || err == nil && job.Owner != who {
		return reply("Подтверждение недоступно.")
	}
	if err != nil {
		return err
	}
	if job.Phase != AwaitingApproval || job.Nonce != parts[2] || !b.now().Before(job.Expires) || job.ReviewDigest != b.reviewDigest(job) {
		return writeNotice(ctx, tx, Notice{ChatID: who.ChatID, RecipientRole: who.Role, Text: "Это подтверждение больше не действует. Откройте /jobs для текущего статуса."})
	}
	if parts[0] == "approve" {
		if !job.ReviewDelivered {
			return reply("План ещё не доставлен. Откройте задание, чтобы получить его и подтвердить действие.")
		}
		if fields == nil && job.Approval != nil && len(job.Approval.RequiredFields) > 0 {
			if job.Prompt == nil {
				field, err := nextConfirmationField(job)
				if err != nil {
					return reply(err.Error())
				}
				job.Prompt = &InputPrompt{Nonce: randomID(), Field: field}
				if err := writeJob(ctx, tx, job, b.now().UnixNano()); err != nil {
					return err
				}
			}
			return writeNotice(ctx, tx, b.promptNotice(job))
		}
		if err := fillNativeApproval(job.Approval, fields); err != nil {
			return reply(err.Error())
		}
	}
	job.Nonce = ""
	job.Prompt = nil
	job.ConfirmationValues = nil
	job.Phase = Queued
	job.Summary = "Согласие записано."
	if parts[0] == "decline" {
		job.Phase = Rejected
		job.Summary = "Оператор отклонил план."
	}
	if err := writeJob(ctx, tx, job, b.now().UnixNano()); err != nil {
		return err
	}
	return b.announceJob(ctx, tx, job)
}

func (b *Bot) jobNotice(job Job) Notice {
	phase := phaseTitle(job.Phase)
	if job.Phase == AwaitingApproval && !b.now().Before(job.Expires) {
		phase = "Срок подтверждения истёк"
	}
	if job.Action == "pluto.run" && job.Phase == Completed {
		phase = "Запуск принят"
	}
	header := fmt.Sprintf("%s · %s\n%s · %s", stripControls(b.host), job.Action, job.ID, phase)
	notice := Notice{ChatID: job.Owner.ChatID, RecipientRole: job.Owner.Role, Text: header}
	if job.Summary != "" {
		notice.Text += "\n" + stripControls(job.Summary)
	}
	if observation := job.Observation; observation != nil {
		if observation.JournalAt != nil {
			notice.Text += "\nЗапись Pluto от " + observation.JournalAt.UTC().Format("2006-01-02 15:04:05 UTC") + "\n" + cleanSnippet(observation.Current, 500)
		} else {
			match := "Текущее состояние отличается от запрошенного."
			if observation.Matches {
				match = "Запрошенное состояние наблюдается."
			}
			notice.Text += "\nСверка " + observation.At.UTC().Format("2006-01-02 15:04:05 UTC") + "\n" +
				cleanSnippet(observation.Current, 500) + "\n" + match
		}
	}
	if job.Phase == Completed || job.Phase == Failed || job.Phase == Uncertain || job.Phase == Rejected {
		notice.Keyboard = [][]Button{inline("История задания", "/audit "+job.ID)}
	}
	if job.Phase == Completed {
		switch job.Action {
		case "pluto.run":
			notice.Keyboard = append(notice.Keyboard, inline("Ход копирования", "/run pluto.progress"))
		case "pluto.progress":
			notice.Keyboard = append(notice.Keyboard, inline("Обновить", "/run pluto.progress"))
		}
	}
	if job.Phase == AwaitingInputs {
		notice.Text += "\n" + cleanSnippet(job.WaitingFor, 450) + "\n/input " + job.ID + " {…}"
	}
	if job.Phase == AwaitingApproval && b.now().Before(job.Expires) {
		notice.ReviewJobID, notice.ReviewNonce = job.ID, job.Nonce
		notice.Text += "\nПараметры задания\n" + stripControls(string(job.Inputs))
		notice.Text += "\nДействует до " + job.Expires.UTC().Format("15:04:05 UTC")
		if job.ActionRevision != "" {
			notice.Text += "\nВерсия действия " + cleanSnippet(job.ActionRevision, 16)
		}
		if job.Approval != nil {
			notice.Text += "\nХеш плана: " + cleanSnippet(job.Approval.PlanHash, 128)
		}
		if job.Approval != nil && len(job.Approval.RequiredFields) > 0 {
			notice.Text += "\nSindri требует " + strings.Join(job.Approval.RequiredFields, ", ") +
				"\nПосле нажатия кнопки бот запросит эти данные."
		}
		notice.Keyboard = [][]Button{{
			{Text: "Подтвердить", Data: "approve:" + job.ID + ":" + job.Nonce},
			{Text: "Отклонить", Data: "decline:" + job.ID + ":" + job.Nonce},
		}}
	}
	if !fitsChatMessage(notice.Text) {
		notice.Document = &TextDocument{Name: "pluto-" + job.ID + ".txt", Text: notice.Text}
		notice.Text = header + "\nПодробности во вложении."
		if notice.ReviewJobID != "" {
			notice.Text += " Прочитайте весь план перед подтверждением."
		}
		if job.Phase == AwaitingInputs {
			notice.Text += "\n/input " + job.ID + " {…}"
		}
	}
	return notice
}

func fillNativeApproval(approval *Approval, fields map[string]any) error {
	if approval == nil || len(approval.RequiredFields) == 0 {
		if len(fields) != 0 {
			return errors.New("Для этого подтверждения дополнительные поля не нужны.")
		}
		return nil
	}
	if len(fields) != len(approval.RequiredFields) {
		return errors.New("Укажите все поля, запрошенные Sindri. Формат указан в сообщении с планом.")
	}
	for _, field := range approval.RequiredFields {
		value, ok := fields[field].(string)
		if !ok || value == "" || len(value) > 256 {
			return errors.New("Некорректное поле подтверждения Sindri.")
		}
		switch field {
		case "confirmation_phrase":
			approval.ConfirmationPhrase = value
		case "hostname_confirmation":
			approval.HostnameConfirmation = value
		default:
			return errors.New("Sindri запросил неподдерживаемый способ подтверждения.")
		}
	}
	return nil
}

func phaseTitle(phase Phase) string {
	switch phase {
	case AwaitingInputs:
		return "Требуются параметры"
	case AwaitingApproval:
		return "Ждёт подтверждения"
	case Queued:
		return "В очереди"
	case Running:
		return "Выполняется"
	case Completed:
		return "Завершено"
	case Failed:
		return "Ошибка"
	case Rejected:
		return "Отклонено"
	default:
		return "Исход не подтверждён"
	}
}

func randomID() string {
	var random [10]byte
	rand.Read(random[:])
	return hex.EncodeToString(random[:])
}

func parseInputs(raw string) (map[string]any, error) {
	values := make(map[string]any)
	if raw == "" {
		return values, nil
	}
	decoder := json.NewDecoder(strings.NewReader(raw))
	decoder.UseNumber()
	if len(raw) > 3500 || !strings.HasPrefix(raw, "{") || decoder.Decode(&values) != nil ||
		values == nil || decoder.Decode(new(any)) != io.EOF {
		return nil, errors.New("Параметры должны быть JSON-объектом.")
	}
	return values, nil
}

func validateInputs(values map[string]any, secrets []string) error {
	return validateValue(values, secrets, 0)
}

func validateValue(value any, secrets []string, depth int) error {
	if depth > 8 {
		return errors.New("Слишком глубокая вложенность параметров.")
	}
	switch object := value.(type) {
	case map[string]any:
		if len(object) > 64 {
			return errors.New("Слишком много полей параметров.")
		}
		for key, child := range object {
			if isSecretKey(key) || slices.Contains(secrets, key) {
				ref, ok := child.(map[string]any)
				name, named := ref["secret_ref"].(string)
				if !ok || !named || len(ref) != 1 || !referenceName.MatchString(name) {
					return errors.New("Для секретного поля требуется ссылка secret_ref.")
				}
			}
			if err := validateValue(child, secrets, depth+1); err != nil {
				return err
			}
		}
	case []any:
		for _, child := range object {
			if err := validateValue(child, secrets, depth+1); err != nil {
				return err
			}
		}
	}
	return nil
}

func isSecretKey(key string) bool {
	key = strings.ToLower(strings.NewReplacer("-", "", "_", "").Replace(key))
	for _, token := range []string{"password", "passwd", "passphrase", "secret", "token", "privatekey", "credential", "setupcode"} {
		if strings.Contains(key, token) {
			return key != "secretref"
		}
	}
	return false
}
