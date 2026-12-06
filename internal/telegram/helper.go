package telegram

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"path/filepath"
	"regexp"
	"time"
)

type LocalExecutor struct {
	http *http.Client
	base string
}

var requestID = regexp.MustCompile(`^[a-f0-9]{20}$`)

func NewLocalExecutor(socket string) (*LocalExecutor, error) {
	if !filepath.IsAbs(socket) || filepath.Clean(socket) != socket {
		return nil, errors.New("helper socket must be a clean absolute path")
	}
	client := &http.Client{
		Timeout: 31 * time.Minute,
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(ctx, "unix", socket)
			},
			ResponseHeaderTimeout: 31 * time.Minute,
		},
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error { return http.ErrUseLastResponse },
	}
	return &LocalExecutor{http: client, base: "http://localhost"}, nil
}

func (c *LocalExecutor) Actions(ctx context.Context) ([]Action, error) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	var actions []Action
	err := c.request(ctx, http.MethodGet, "/actions", nil, &actions)
	return actions, err
}

func (c *LocalExecutor) Run(ctx context.Context, req Request) (Result, error) {
	var result Result
	err := c.request(ctx, http.MethodPost, "/execute", req, &result)
	return result, err
}

func (c *LocalExecutor) Receipt(ctx context.Context, req Request) (Receipt, error) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	var receipt Receipt
	err := c.request(ctx, http.MethodPost, "/receipt", req, &receipt)
	return receipt, err
}

func (c *LocalExecutor) request(ctx context.Context, method, path string, input, output any) error {
	var body io.Reader
	if input != nil {
		blob, err := json.Marshal(input)
		if err != nil {
			return err
		}
		body = bytes.NewReader(blob)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.base+path, body)
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.http.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return errors.New("local executor did not confirm the request")
	}
	// JSON can expand a complete rendered result by up to six bytes per input byte.
	const replyLimit = 8 * machineLimit
	data, err := io.ReadAll(io.LimitReader(resp.Body, replyLimit+1))
	if err != nil || len(data) > replyLimit {
		return errors.New("local executor reply exceeded its read limit")
	}
	if err := json.Unmarshal(data, output); err != nil {
		return errors.New("invalid reply from local executor")
	}
	return nil
}

// HelperHandler serves the local socket and optional authenticated TLS listener.
// The separate unit can service maintenance jobs while pluto.service is stopped.
func HelperHandler(owner context.Context, executor Executor, receipts *ReceiptStore) http.Handler {
	mux := http.NewServeMux()
	active := make(chan struct{}, 1)
	reads := make(chan struct{}, 1)
	mux.HandleFunc("GET /actions", func(w http.ResponseWriter, r *http.Request) {
		actions, err := executor.Actions(r.Context())
		if err != nil {
			http.Error(w, "catalog unavailable", http.StatusServiceUnavailable)
			return
		}
		writeHelperJSON(w, actions)
	})
	mux.HandleFunc("POST /receipt", func(w http.ResponseWriter, r *http.Request) {
		req, ok := decodeHelperRequest(w, r)
		if !ok {
			return
		}
		receipt, err := receipts.load(r.Context(), req)
		if err != nil {
			http.Error(w, "receipt unavailable", http.StatusConflict)
			return
		}
		if observer, ok := executor.(interface {
			Observe(context.Context, Request) *HostObservation
		}); ok && receipt.State == ReceiptUncertain {
			observe, cancel := context.WithTimeout(r.Context(), 3*time.Second)
			receipt.Observation = observer.Observe(observe, req)
			cancel()
		}
		writeHelperJSON(w, receipt)
	})
	mux.HandleFunc("POST /execute", func(w http.ResponseWriter, r *http.Request) {
		req, ok := decodeHelperRequest(w, r)
		if !ok {
			return
		}
		lane := active
		if isPlutoTelemetry(req.Action) {
			lane = reads
		}
		select {
		case lane <- struct{}{}:
			defer func() { <-lane }()
		case <-r.Context().Done():
			return
		}
		receipt, fresh, err := receipts.claim(r.Context(), req)
		if err != nil {
			http.Error(w, "could not claim execution", http.StatusConflict)
			return
		}
		if !fresh {
			if receipt.State == ReceiptReturned {
				writeHelperJSON(w, receipt.Result)
				return
			}
			http.Error(w, "execution already claimed", http.StatusConflict)
			return
		}
		run, cancel := context.WithTimeout(owner, 31*time.Minute)
		defer cancel()
		fields, err := receipts.inputFields(run, req)
		var returned *Result
		if err != nil {
			returned = &Result{Failed: true, Summary: "Запрос дополнительных полей больше не соответствует исходному заданию."}
		} else {
			req.inputFields = fields
			result, runErr := executor.Run(run, req)
			if runErr == nil {
				returned = &result
			}
		}
		persist, done := context.WithTimeout(context.Background(), 10*time.Second)
		defer done()
		if err := receipts.finish(persist, req, returned); err != nil || returned == nil {
			http.Error(w, "result unavailable", http.StatusServiceUnavailable)
			return
		}
		writeHelperJSON(w, returned)
	})
	return mux
}

func decodeHelperRequest(w http.ResponseWriter, r *http.Request) (Request, bool) {
	var req Request
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 24<<10))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil || dec.Decode(new(any)) != io.EOF ||
		!requestID.MatchString(req.ID) || !requestID.MatchString(req.AttemptID) || req.InputReceipt != "" && !requestID.MatchString(req.InputReceipt) ||
		!identifier.MatchString(req.Action) || len(req.Action) > 56 {
		http.Error(w, "invalid request", http.StatusBadRequest)
		return Request{}, false
	}
	return req, true
}

func writeHelperJSON(w http.ResponseWriter, payload any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(payload)
}
