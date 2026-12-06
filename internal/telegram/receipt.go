package telegram

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"path/filepath"
)

type ReceiptState string

const (
	ReceiptMissing   ReceiptState = "missing"
	ReceiptRunning   ReceiptState = "running"
	ReceiptReturned  ReceiptState = "returned"
	ReceiptUncertain ReceiptState = "uncertain"
)

type Receipt struct {
	State       ReceiptState
	Result      *Result
	Observation *HostObservation `json:",omitempty"`
}

type ReceiptReader interface {
	Receipt(context.Context, Request) (Receipt, error)
}

type ReceiptStore struct {
	store *Store
}

var errReceiptMismatch = errors.New("execution ID was bound to another request")

func OpenReceipts(ctx context.Context, file string) (*ReceiptStore, error) {
	if !filepath.IsAbs(file) {
		return nil, errors.New("executor receipt database path must be absolute")
	}
	db, err := sql.Open("sqlite", file)
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	wrapped := &ReceiptStore{store: &Store{db: db}}
	if _, err := db.ExecContext(ctx, `
		PRAGMA busy_timeout=5000;
		PRAGMA journal_mode=WAL;
		PRAGMA synchronous=FULL;
		CREATE TABLE IF NOT EXISTS execution_receipts (
			attempt TEXT PRIMARY KEY,
			digest TEXT NOT NULL,
			state TEXT NOT NULL,
			result BLOB
		);
		CREATE TABLE IF NOT EXISTS execution_input_grants (
			attempt TEXT PRIMARY KEY,
			job TEXT NOT NULL,
			action TEXT NOT NULL,
			revision TEXT NOT NULL,
			fields BLOB NOT NULL
		);
	`); err != nil {
		db.Close()
		return nil, err
	}
	return wrapped, nil
}

func (s *ReceiptStore) Close() error { return s.store.Close() }

// RecoverInterrupted is called after the helper has acquired exclusive ownership of its state.
func (s *ReceiptStore) RecoverInterrupted(ctx context.Context) error {
	_, err := s.store.db.ExecContext(ctx, "UPDATE execution_receipts SET state=? WHERE state=?", ReceiptUncertain, ReceiptRunning)
	return err
}

func requestDigest(req Request) (string, error) {
	encoded, err := json.Marshal(req)
	if err != nil {
		return "", err
	}
	hash := sha256.Sum256(encoded)
	return hex.EncodeToString(hash[:]), nil
}

func (s *ReceiptStore) claim(ctx context.Context, req Request) (Receipt, bool, error) {
	digest, err := requestDigest(req)
	if err != nil {
		return Receipt{}, false, err
	}
	var existing Receipt
	var inserted bool
	err = s.store.transaction(ctx, func(tx *sql.Tx) error {
		result, err := tx.ExecContext(ctx, `INSERT INTO execution_receipts(attempt,digest,state)
			VALUES(?,?,?) ON CONFLICT(attempt) DO NOTHING`, req.AttemptID, digest, ReceiptRunning)
		if err != nil {
			return err
		}
		count, err := result.RowsAffected()
		if err != nil {
			return err
		}
		inserted = count == 1
		existing, err = loadReceipt(ctx, tx, req.AttemptID, digest)
		return err
	})
	return existing, inserted, err
}

func (s *ReceiptStore) load(ctx context.Context, req Request) (Receipt, error) {
	digest, err := requestDigest(req)
	if err != nil {
		return Receipt{}, err
	}
	return loadReceipt(ctx, s.store.db, req.AttemptID, digest)
}

func loadReceipt(ctx context.Context, db interface {
	QueryRowContext(context.Context, string, ...any) *sql.Row
}, id, digest string) (Receipt, error) {
	var found string
	var status ReceiptState
	var data []byte
	err := db.QueryRowContext(ctx,
		"SELECT digest,state,result FROM execution_receipts WHERE attempt=?", id).Scan(&found, &status, &data)
	if errors.Is(err, sql.ErrNoRows) {
		return Receipt{State: ReceiptMissing}, nil
	}
	if err != nil {
		return Receipt{}, err
	}
	if found != digest {
		return Receipt{}, errReceiptMismatch
	}
	switch status {
	case ReceiptReturned:
		var result Result
		if err := json.Unmarshal(data, &result); err != nil {
			return Receipt{}, err
		}
		return Receipt{State: status, Result: &result}, nil
	case ReceiptRunning, ReceiptUncertain:
		return Receipt{State: status}, nil
	default:
		return Receipt{}, errors.New("invalid executor receipt state")
	}
}

func (s *ReceiptStore) inputFields(ctx context.Context, req Request) ([]Parameter, error) {
	if req.InputReceipt == "" {
		return nil, nil
	}
	var fields []byte
	err := s.store.db.QueryRowContext(ctx,
		"SELECT fields FROM execution_input_grants WHERE attempt=? AND job=? AND action=? AND revision=?",
		req.InputReceipt, req.ID, req.Action, req.ActionRevision).Scan(&fields)
	if err != nil {
		return nil, err
	}
	var policy []Parameter
	if err := json.Unmarshal(fields, &policy); err != nil {
		return nil, err
	}
	return policy, nil
}

func (s *ReceiptStore) finish(ctx context.Context, req Request, result *Result) error {
	digest, err := requestDigest(req)
	if err != nil {
		return err
	}
	status := ReceiptUncertain
	var data []byte
	if result != nil {
		status = ReceiptReturned
		data, err = json.Marshal(result)
		if err != nil {
			return err
		}
	}
	return s.store.transaction(ctx, func(tx *sql.Tx) error {
		row, err := tx.ExecContext(ctx, `UPDATE execution_receipts SET state=?,result=?
            WHERE attempt=? AND digest=? AND state=?`, status, data, req.AttemptID, digest, ReceiptRunning)
		if err != nil {
			return err
		}
		count, err := row.RowsAffected()
		if err != nil {
			return err
		}
		if count != 1 {
			return errors.New("executor receipt could not be committed")
		}
		if result == nil || result.NeedInput == "" || len(result.InputFields) == 0 {
			return nil
		}
		fields, err := json.Marshal(mergeParameters(req.inputFields, result.InputFields))
		if err != nil {
			return err
		}
		_, err = tx.ExecContext(ctx, `INSERT INTO execution_input_grants(attempt,job,action,revision,fields)
            VALUES(?,?,?,?,?)`, req.AttemptID, req.ID, req.Action, req.ActionRevision, fields)
		return err
	})
}
