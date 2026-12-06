package telegram

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"time"

	_ "modernc.org/sqlite"
)

type Store struct {
	db *sql.DB
}

func OpenStore(ctx context.Context, file string) (*Store, error) {
	if !filepath.IsAbs(file) {
		return nil, errors.New("Telegram database path must be absolute")
	}
	db, err := sql.Open("sqlite", file)
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	_, err = db.ExecContext(ctx, `
		PRAGMA busy_timeout=5000;
		PRAGMA journal_mode=WAL;
		PRAGMA synchronous=FULL;
		CREATE TABLE IF NOT EXISTS cursor (id INTEGER PRIMARY KEY CHECK (id=1), next INTEGER NOT NULL);
		        INSERT OR IGNORE INTO cursor (id,next) VALUES (1,0);
        CREATE TABLE IF NOT EXISTS telegram_activity (id INTEGER PRIMARY KEY CHECK (id=1), last_seen INTEGER NOT NULL);
        INSERT OR IGNORE INTO telegram_activity (id,last_seen) VALUES (1,unixepoch());
		CREATE TABLE IF NOT EXISTS endpoint_binding (id INTEGER PRIMARY KEY CHECK (id=1), identity TEXT NOT NULL);
		CREATE TABLE IF NOT EXISTS jobs (
			id TEXT PRIMARY KEY, phase TEXT NOT NULL, owner INTEGER NOT NULL, updated INTEGER NOT NULL, data BLOB NOT NULL
		);
		CREATE INDEX IF NOT EXISTS jobs_phase ON jobs (phase,updated,id);
		CREATE INDEX IF NOT EXISTS jobs_owner ON jobs (owner,updated DESC);
		        CREATE TABLE IF NOT EXISTS outbox (id INTEGER PRIMARY KEY AUTOINCREMENT, notice BLOB NOT NULL);
        CREATE TABLE IF NOT EXISTS audit (
            id INTEGER PRIMARY KEY AUTOINCREMENT, job TEXT NOT NULL, owner INTEGER NOT NULL, action TEXT NOT NULL,
            phase TEXT NOT NULL, stamp INTEGER NOT NULL, digest TEXT NOT NULL, native_digest TEXT NOT NULL
        );
        CREATE INDEX IF NOT EXISTS audit_job ON audit (job,id);
	`)
	if err != nil {
		db.Close()
		return nil, err
	}
	return &Store{db: db}, nil
}

func (s *Store) Close() error { return s.db.Close() }

// BindEndpoint keeps outstanding approvals and Telegram cursors tied to their
// original deployment. A remote backend cannot adopt an unbound active store.
func (s *Store) BindEndpoint(ctx context.Context, identity string, remote bool) error {
	return s.transaction(ctx, func(tx *sql.Tx) error {
		var existing string
		err := tx.QueryRowContext(ctx, "SELECT identity FROM endpoint_binding WHERE id=1").Scan(&existing)
		if err == nil && existing == identity {
			return nil
		}
		if err == nil {
			return errors.New("the job database is bound to a different bot or executor; configure a new database filename")
		}
		if !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		if remote {
			var used bool
			if err := tx.QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM jobs) OR (SELECT next<>0 FROM cursor WHERE id=1)").Scan(&used); err != nil {
				return err
			}
			if used {
				return errors.New("a remote executor requires a fresh job database when migrating an unbound deployment")
			}
		}
		_, err = tx.ExecContext(ctx, "INSERT INTO endpoint_binding(id,identity) VALUES (1,?)", identity)
		return err
	})
}

func (s *Store) Offset(ctx context.Context) (int64, error) {
	var offset int64
	err := s.db.QueryRowContext(ctx, "SELECT next FROM cursor WHERE id=1").Scan(&offset)
	return offset, err
}

// Telegram chooses a new update ID after a week of silence, while queued
// updates expire after 24 hours. Drop the old offset before that boundary.
func (s *Store) pollOffset(ctx context.Context, now time.Time) (int64, error) {
	var offset int64
	err := s.transaction(ctx, func(tx *sql.Tx) error {
		var lastSeen int64
		if err := tx.QueryRowContext(ctx, "SELECT next,last_seen FROM cursor JOIN telegram_activity USING (id) WHERE id=1").Scan(&offset, &lastSeen); err != nil {
			return err
		}
		if offset == 0 || now.Sub(time.Unix(lastSeen, 0)) < 6*24*time.Hour {
			return nil
		}
		offset = 0
		_, err := tx.ExecContext(ctx, "UPDATE cursor SET next=0 WHERE id=1")
		return err
	})
	return offset, err
}

func (s *Store) transaction(ctx context.Context, work func(*sql.Tx) error) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err := work(tx); err != nil {
		return err
	}
	return tx.Commit()
}

// The inbox offset, local job change and any response commit together.
func (s *Store) consume(ctx context.Context, id int64, work func(*sql.Tx) error) error {
	return s.transaction(ctx, func(tx *sql.Tx) error {
		var next int64
		if err := tx.QueryRowContext(ctx, "SELECT next FROM cursor WHERE id=1").Scan(&next); err != nil {
			return err
		}
		if id < next {
			return nil
		}
		if err := work(tx); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, "UPDATE cursor SET next=? WHERE id=1", id+1); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, "UPDATE telegram_activity SET last_seen=unixepoch() WHERE id=1")
		return err
	})
}

func writeJob(ctx context.Context, tx *sql.Tx, job Job, stamp int64) error {
	data, err := json.Marshal(job)
	if err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO jobs (id,phase,owner,updated,data) VALUES(?,?,?,?,?)
		ON CONFLICT(id) DO UPDATE SET phase=excluded.phase, updated=excluded.updated, data=excluded.data`,
		job.ID, job.Phase, job.Owner.UserID, stamp, data)
	if err != nil {
		return err
	}
	nativeDigest := ""
	if job.Approval != nil {
		nativeDigest = job.Approval.PlanHash
	}
	_, err = tx.ExecContext(ctx, "INSERT INTO audit(job,owner,action,phase,stamp,digest,native_digest) VALUES(?,?,?,?,?,?,?)",
		job.ID, job.Owner.UserID, job.Action, job.Phase, stamp, job.ReviewDigest, nativeDigest)
	return err
}

func readJob(ctx context.Context, tx *sql.Tx, id string) (Job, error) {
	var data []byte
	if err := tx.QueryRowContext(ctx, "SELECT data FROM jobs WHERE id=?", id).Scan(&data); err != nil {
		return Job{}, err
	}
	var job Job
	err := json.Unmarshal(data, &job)
	return job, err
}

func findJobs(ctx context.Context, tx *sql.Tx, query string, args ...any) ([]Job, error) {
	rows, err := tx.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var jobs []Job
	for rows.Next() {
		var job Job
		var data []byte
		if err := rows.Scan(&data); err != nil {
			return nil, err
		}
		if err := json.Unmarshal(data, &job); err != nil {
			return nil, err
		}
		jobs = append(jobs, job)
	}
	return jobs, rows.Err()
}

func writeNotice(ctx context.Context, tx *sql.Tx, notice Notice) error {
	for _, part := range splitNotice(notice) {
		body, err := json.Marshal(part)
		if err != nil {
			return err
		}
		if _, err = tx.ExecContext(ctx, "INSERT INTO outbox (notice) VALUES (?)", body); err != nil {
			return err
		}
	}
	return nil
}

func (s *Store) nextNotice(ctx context.Context) (int64, Notice, error) {
	var id int64
	var data []byte
	if err := s.db.QueryRowContext(ctx, "SELECT id,notice FROM outbox ORDER BY id LIMIT 1").Scan(&id, &data); err != nil {
		return 0, Notice{}, err
	}
	var notice Notice
	err := json.Unmarshal(data, &notice)
	return id, notice, err
}

func (s *Store) ackNotice(ctx context.Context, id int64) error {
	_, err := s.db.ExecContext(ctx, "DELETE FROM outbox WHERE id=?", id)
	return err
}

func (s *Store) ackReview(ctx context.Context, id int64, notice Notice, stamp int64) error {
	return s.transaction(ctx, func(tx *sql.Tx) error {
		job, err := readJob(ctx, tx, notice.ReviewJobID)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		if err == nil && job.Phase == AwaitingApproval && job.Nonce == notice.ReviewNonce && !job.ReviewDelivered {
			job.ReviewDelivered = true
			if err := writeJob(ctx, tx, job, stamp); err != nil {
				return err
			}
		}
		_, err = tx.ExecContext(ctx, "DELETE FROM outbox WHERE id=?", id)
		return err
	})
}

func (s *Store) rejectReviewNotice(ctx context.Context, id int64, notice Notice) error {
	return s.transaction(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, "DELETE FROM outbox WHERE id=?", id); err != nil {
			return err
		}
		return writeNotice(ctx, tx, Notice{ChatID: notice.ChatID, RecipientRole: notice.RecipientRole,
			Text: "Telegram отклонил сообщение с планом. Чтобы запросить план снова, откройте /job " + notice.ReviewJobID})
	})
}

func (s *Store) recoverInterrupted(ctx context.Context, stamp int64) error {
	return s.transaction(ctx, func(tx *sql.Tx) error {
		jobs, err := findJobs(ctx, tx, "SELECT data FROM jobs WHERE phase=?", Running)
		if err != nil {
			return err
		}
		for _, job := range jobs {
			job.Phase = Uncertain
			job.Summary = "Бот Pluto перезапустился до записи результата. Выполнение действия не подтверждено."
			if err := writeJob(ctx, tx, job, stamp); err != nil {
				return err
			}
			if err := writeNotice(ctx, tx, Notice{ChatID: job.Owner.ChatID, RecipientRole: job.Owner.Role, Text: fmt.Sprintf("%s · %s\n%s", job.ID, job.Action, job.Summary)}); err != nil {
				return err
			}
		}
		return nil
	})
}
