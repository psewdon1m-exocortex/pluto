package telegram

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime/multipart"
	"net/http"
	"regexp"
	"strconv"
	"time"
)

const responseLimit = 2 << 20

var tokenPattern = regexp.MustCompile(`^[0-9]+:[A-Za-z0-9_-]+$`)

type Person struct {
	ID    int64 `json:"id"`
	IsBot bool  `json:"is_bot"`
}

type Chat struct {
	ID   int64  `json:"id"`
	Type string `json:"type"`
}

type Message struct {
	ReplyTo *Message `json:"reply_to_message"`
	Date    int64    `json:"date"`
	From    Person   `json:"from"`
	Chat    Chat     `json:"chat"`
	Text    string   `json:"text"`
}

type Callback struct {
	ID      string  `json:"id"`
	From    Person  `json:"from"`
	Message Message `json:"message"`
	Data    string  `json:"data"`
}

type Update struct {
	ID       int64     `json:"update_id"`
	Message  *Message  `json:"message"`
	Callback *Callback `json:"callback_query"`
}

type Button struct {
	Text string `json:"text"`
	Data string `json:"callback_data"`
}

type Notice struct {
	Document      *TextDocument `json:",omitempty"`
	ReviewJobID   string        `json:",omitempty"`
	ReviewNonce   string        `json:",omitempty"`
	ForceReply    bool
	RecipientRole Role
	ChatID        int64
	Text          string
	Keyboard      [][]Button
}

type TextDocument struct {
	Name string
	Text string
}

type Telegram interface {
	Updates(ctx context.Context, offset int64) ([]Update, error)
	Send(ctx context.Context, notice Notice) error
	Answer(ctx context.Context, callbackID string) error
}

type API struct {
	base   string
	token  string
	client *http.Client
}

func NewAPI(token string) (*API, error) {
	if !tokenPattern.MatchString(token) {
		return nil, errors.New("invalid Telegram bot token")
	}
	return &API{
		base:  "https://api.telegram.org",
		token: token,
		client: &http.Client{
			Timeout: 40 * time.Second,
			CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
	}, nil
}

func (a *API) Updates(ctx context.Context, offset int64) ([]Update, error) {
	var result []Update
	err := a.request(ctx, "getUpdates", map[string]any{
		"offset": offset, "timeout": 25, "limit": 50,
		"allowed_updates": []string{"message", "callback_query"},
	}, &result)
	return result, err
}

func (a *API) CheckPolling(ctx context.Context) error {
	var webhook struct {
		URL *string `json:"url"`
	}
	if err := a.request(ctx, "getWebhookInfo", struct{}{}, &webhook); err != nil {
		return err
	}
	if webhook.URL == nil || *webhook.URL != "" {
		return errors.New("Telegram polling requires a bot without an active webhook")
	}
	return nil
}

func (a *API) Send(ctx context.Context, notice Notice) error {
	if notice.Document != nil {
		return a.sendDocument(ctx, notice)
	}
	input := map[string]any{"chat_id": notice.ChatID, "text": notice.Text, "protect_content": true}
	if notice.ForceReply && len(notice.Keyboard) == 0 {
		input["reply_markup"] = map[string]any{"force_reply": true}
	} else if len(notice.Keyboard) > 0 {
		input["reply_markup"] = map[string]any{"inline_keyboard": notice.Keyboard}
	}
	return a.request(ctx, "sendMessage", input, nil)
}

func (a *API) sendDocument(ctx context.Context, notice Notice) error {
	var body bytes.Buffer
	form := multipart.NewWriter(&body)
	fields := map[string]string{
		"chat_id": strconv.FormatInt(notice.ChatID, 10), "caption": notice.Text,
		"protect_content": "true", "disable_content_type_detection": "true",
	}
	if len(notice.Keyboard) != 0 {
		markup, err := json.Marshal(map[string]any{"inline_keyboard": notice.Keyboard})
		if err != nil {
			return err
		}
		fields["reply_markup"] = string(markup)
	}
	for name, value := range fields {
		if err := form.WriteField(name, value); err != nil {
			return err
		}
	}
	file, err := form.CreateFormFile("document", notice.Document.Name)
	if err != nil {
		return err
	}
	if _, err := io.WriteString(file, notice.Document.Text); err != nil {
		return err
	}
	if err := form.Close(); err != nil {
		return err
	}
	return a.post(ctx, "sendDocument", form.FormDataContentType(), &body, nil)
}

func (a *API) Answer(ctx context.Context, callbackID string) error {
	return a.request(ctx, "answerCallbackQuery", map[string]any{"callback_query_id": callbackID}, nil)
}

func (a *API) request(ctx context.Context, method string, input any, result any) error {
	body, err := json.Marshal(input)
	if err != nil {
		return err
	}
	return a.post(ctx, method, "application/json", bytes.NewReader(body), result)
}

func (a *API) post(ctx context.Context, method, contentType string, body io.Reader, result any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, a.base+"/bot"+a.token+"/"+method, body)
	if err != nil {
		return errors.New("could not construct Telegram request")
	}
	req.Header.Set("Content-Type", contentType)
	resp, err := a.client.Do(req)
	if err != nil {
		// A net/http error can include the URL, which contains the bot token.
		return errors.New("Telegram request failed")
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, responseLimit+1))
	if err != nil || len(data) > responseLimit {
		return errors.New("could not read bounded Telegram response")
	}
	var envelope struct {
		OK         bool            `json:"ok"`
		Result     json.RawMessage `json:"result"`
		ErrorCode  int             `json:"error_code"`
		Parameters struct {
			RetryAfter int `json:"retry_after"`
		} `json:"parameters"`
	}
	if json.Unmarshal(data, &envelope) != nil || resp.StatusCode != http.StatusOK || !envelope.OK {
		return &apiError{status: resp.StatusCode, code: envelope.ErrorCode, retryAfter: envelope.Parameters.RetryAfter}
	}
	if result != nil && json.Unmarshal(envelope.Result, result) != nil {
		return errors.New("invalid Telegram response")
	}
	return nil
}

type apiError struct {
	status     int
	code       int
	retryAfter int
}

func (e *apiError) Error() string {
	return fmt.Sprintf("Telegram request rejected (HTTP %d, code %d)", e.status, e.code)
}

func splitNotice(notice Notice) []Notice {
	if notice.Document != nil {
		return []Notice{notice}
	}
	var parts []Notice
	start, units := 0, 0
	for index, value := range notice.Text {
		width := telegramUnits(value)
		if units+width > maxMessageUnits {
			parts = append(parts, Notice{ChatID: notice.ChatID, RecipientRole: notice.RecipientRole, Text: notice.Text[start:index]})
			start, units = index, 0
		}
		units += width
	}
	notice.Text = notice.Text[start:]
	return append(parts, notice)
}

const maxMessageUnits = 4000

func telegramUnits(value rune) int {
	if value > 0xffff {
		return 2
	}
	return 1
}

func fitsChatMessage(text string) bool {
	units := 0
	for _, char := range text {
		units += telegramUnits(char)
		if units > maxMessageUnits {
			return false
		}
	}
	return true
}
