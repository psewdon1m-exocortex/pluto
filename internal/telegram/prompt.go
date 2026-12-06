package telegram

import (
	"context"
	"database/sql"
	"errors"
	"slices"
	"strconv"
	"strings"
)

const promptMarker = "Ответ для задания "

type replyReference struct {
	JobID string
	Nonce string
}

func replyPrompt(message *Message) replyReference {
	original := message.ReplyTo
	if original == nil || !original.From.IsBot || original.Chat.ID != message.Chat.ID {
		return replyReference{}
	}
	line := original.Text[strings.LastIndex(original.Text, "\n")+1:]
	tag, ok := strings.CutPrefix(line, promptMarker)
	if !ok {
		return replyReference{}
	}
	job, nonce, ok := strings.Cut(tag, "/")
	if !ok || !requestID.MatchString(job) || !requestID.MatchString(nonce) {
		return replyReference{}
	}
	return replyReference{JobID: job, Nonce: nonce}
}

func isChatCommand(text string) bool {
	fields := strings.Fields(text)
	if len(fields) == 0 {
		return false
	}
	switch fields[0] {
	case "/menu", "/start", "/jobs", "/pluto", "/sindri", "/audit", "/run", "/input", "/job", "/confirm", "/select":
		return true
	default:
		return false
	}
}

func (b *Bot) promptNotice(job Job) Notice {
	field := job.Prompt.Field
	text := b.host + " · " + job.Action + "\n" + "Введите " + field.Name + "."
	if field.Description != "" {
		text += "\n" + field.Description
	}
	switch {
	case field.Secret || isSecretKey(field.Name):
		text += "\nУкажите ссылку ref:имя, настроенную на сервере."
	case field.Type == "paths":
		text += "\nОтправьте по одному пути на строку."
	case field.Type == "boolean" || field.Type == "bool":
		text += "\nОтветьте «да» или «нет»."
	case field.Type == "integer" || field.Type == "int":
		text += "\nВведите целое число."
	case field.Type == "array" || field.Type == "list":
		text += "\nВведите список в формате JSON."
	case field.Type == "object" || field.Type == "map":
		text += "\nВведите объект в формате JSON."
	}
	return Notice{ChatID: job.Owner.ChatID, RecipientRole: job.Owner.Role, ForceReply: true,
		Text: cleanSnippet(text, 1600) + "\n" + promptMarker + job.ID + "/" + job.Prompt.Nonce}
}

func (b *Bot) receivePrompt(ctx context.Context, tx *sql.Tx, who Principal, ref replyReference, input string, actions []Action) error {
	reply := func(text string) error {
		return writeNotice(ctx, tx, Notice{ChatID: who.ChatID, RecipientRole: who.Role, Text: text})
	}
	job, err := readJob(ctx, tx, ref.JobID)
	if errors.Is(err, sql.ErrNoRows) || err == nil && (job.Owner != who || (job.Phase != AwaitingInputs && job.Phase != AwaitingApproval) ||
		job.Prompt == nil || !b.now().Before(job.Expires) || job.Prompt.Nonce != ref.Nonce) {
		return reply("Этот запрос параметра уже недействителен. Откройте задание в меню.")
	}
	if err != nil {
		return err
	}
	action, ok := permitted(actions, job.Action, who.Role)
	if !ok {
		return reply("Действие недоступно.")
	}
	if job.Phase == AwaitingApproval {
		return b.receiveConfirmationField(ctx, tx, job, input)
	}
	prompted := job.Prompt.Field
	fields := mergeParameters(action.Parameters, job.RequestedFields)
	index := slices.IndexFunc(fields, func(field Parameter) bool { return field.Name == prompted.Name })
	if index < 0 || fields[index] != prompted || job.InputReceipt != "" && job.ActionRevision != action.Revision {
		return reply("Описание поля изменилось. Откройте действие заново.")
	}
	value, err := promptedValue(prompted, input)
	if err != nil {
		if err := reply(err.Error()); err != nil {
			return err
		}
		return writeNotice(ctx, tx, b.promptNotice(job))
	}
	return b.saveInputs(ctx, tx, job, action, map[string]any{prompted.Name: value})
}

func nextConfirmationField(job Job) (Parameter, error) {
	for _, field := range job.Approval.RequiredFields {
		if _, exists := job.ConfirmationValues[field]; exists {
			continue
		}
		switch field {
		case "confirmation_phrase":
			return Parameter{Name: field, Type: "string", Description: "Введите фразу подтверждения из плана."}, nil
		case "hostname_confirmation":
			return Parameter{Name: field, Type: "string", Description: "Введите имя сервера из плана."}, nil
		default:
			return Parameter{}, errors.New("Sindri запросил неподдерживаемое поле подтверждения.")
		}
	}
	return Parameter{}, nil
}

func (b *Bot) receiveConfirmationField(ctx context.Context, tx *sql.Tx, job Job, input string) error {
	text := strings.TrimSpace(input)
	if job.Owner.Role != Admin || job.Approval == nil || job.ReviewDigest != b.reviewDigest(job) {
		return writeNotice(ctx, tx, Notice{ChatID: job.Owner.ChatID, RecipientRole: job.Owner.Role, Text: "План изменился. Откройте задание заново."})
	}
	if text == "" || len(text) > 256 {
		if err := writeNotice(ctx, tx, Notice{ChatID: job.Owner.ChatID, RecipientRole: job.Owner.Role, Text: "Введите значение подтверждения длиной до 256 байт."}); err != nil {
			return err
		}
		return writeNotice(ctx, tx, b.promptNotice(job))
	}
	if job.ConfirmationValues == nil {
		job.ConfirmationValues = make(map[string]string)
	}
	job.ConfirmationValues[job.Prompt.Field.Name] = text
	next, err := nextConfirmationField(job)
	if err != nil {
		return writeNotice(ctx, tx, Notice{ChatID: job.Owner.ChatID, RecipientRole: job.Owner.Role, Text: err.Error()})
	}
	if next.Name == "" {
		fields := make(map[string]any, len(job.ConfirmationValues))
		for k, v := range job.ConfirmationValues {
			fields[k] = v
		}
		return b.decide(ctx, tx, job.Owner, "approve:"+job.ID+":"+job.Nonce, fields)
	}
	job.Prompt = &InputPrompt{Nonce: randomID(), Field: next}
	if err := writeJob(ctx, tx, job, b.now().UnixNano()); err != nil {
		return err
	}
	return writeNotice(ctx, tx, b.promptNotice(job))
}

func promptedValue(field Parameter, input string) (any, error) {
	value := strings.TrimSpace(input)
	if value == "" || len(value) > 3200 {
		return nil, errors.New("Поле пустое или значение слишком длинное.")
	}
	if field.Secret || isSecretKey(field.Name) {
		name, ok := strings.CutPrefix(value, "ref:")
		if !ok || !referenceName.MatchString(name) {
			return nil, errors.New("Для этого поля нужна ссылка в формате ref:имя.")
		}
		return map[string]any{"secret_ref": name}, nil
	}
	switch strings.ToLower(field.Type) {
	case "paths":
		var paths []string
		for _, line := range strings.Split(value, "\n") {
			if path := strings.TrimSpace(line); path != "" {
				paths = append(paths, path)
			}
		}
		return paths, nil
	case "integer", "int":
		number, err := strconv.ParseInt(value, 10, 64)
		if err != nil {
			return nil, errors.New("Для этого поля нужно целое число.")
		}
		return number, nil
	case "boolean", "bool":
		switch strings.ToLower(value) {
		case "да", "true":
			return true, nil
		case "нет", "false":
			return false, nil
		default:
			return nil, errors.New("Ответьте «да» или «нет».")
		}
	case "array", "list", "object", "map", "number", "float":
		wrapped, err := parseInputs(`{"value":` + value + "}")
		if err == nil && len(wrapped) == 1 && wrapped["value"] != nil {
			switch strings.ToLower(field.Type) {
			case "array", "list":
				if list, ok := wrapped["value"].([]any); ok {
					return list, nil
				}
			case "object", "map":
				if object, ok := wrapped["value"].(map[string]any); ok {
					return object, nil
				}
			default:
				if _, parseErr := strconv.ParseFloat(value, 64); parseErr == nil {
					return wrapped["value"], nil
				}
			}
		}
		return nil, errors.New("Формат значения не соответствует описанию поля.")
	default:
		return value, nil
	}
}

func operatorParameters(keys ...string) []Parameter {
	parameters := make([]Parameter, 0, len(keys))
	for _, key := range keys {
		field := Parameter{Name: key, Type: "string", Required: true, Secret: isSecretKey(key) || key == "code"}
		switch key {
		case "sources":
			field.Type = "paths"
		case "intervalSeconds":
			field.Type = "integer"
			field.Description = "Интервал между запусками в секундах."
		case "profile_ref":
			field.Description = "Имя подготовленного профиля на сервере."
		case "profile_sha256":
			field.Description = "SHA-256 из результата pluto.copy-indexed-plan."
		}
		parameters = append(parameters, field)
	}
	return parameters
}

func nextRequiredField(fields []Parameter, values map[string]any) *Parameter {
	for _, field := range fields {
		if _, present := values[field.Name]; field.Required && !present {
			return &field
		}
	}
	return nil
}

func (b *Bot) awaitExecutorInputs(job *Job, result Result) error {
	job.Phase = AwaitingInputs
	job.WaitingFor = result.NeedInput
	job.Summary = result.Summary
	job.Approval = nil
	job.Prompt = nil
	job.Expires = b.now().Add(jobLifetime)
	if len(result.InputFields) == 0 {
		return nil
	}
	values, err := parseInputs(string(job.Inputs))
	if err != nil {
		return err
	}
	for _, field := range result.InputFields {
		if field.Required || field.Secret {
			delete(values, field.Name)
		}
	}
	job.Inputs, err = encodeInputs(values)
	if err != nil {
		return err
	}
	job.InputReceipt = job.AttemptID
	job.RequestedFields = mergeParameters(job.RequestedFields, result.InputFields)
	if missing := nextRequiredField(job.RequestedFields, values); missing != nil {
		job.Prompt = &InputPrompt{Nonce: randomID(), Field: *missing}
	}
	return nil
}
