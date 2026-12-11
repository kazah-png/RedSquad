// Package store persists redsquad engagements to SQLite so history survives
// process restarts and can drive the interactive dashboard charts.
//
// The driver (modernc.org/sqlite) is a pure-Go build, so it works with the
// CGO_ENABLED=0 CI matrix (no cgo, no external sqlite binary).
package store

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"time"

	_ "modernc.org/sqlite" // registers the "sqlite" driver

	"redsquad/internal/types"
)

// Store wraps a SQLite connection and its prepared persistence paths.
type Store struct {
	db *sql.DB
}

// Open creates/opens the database file at path and migrates the schema.
func Open(path string) (*Store, error) {
	db, err := sql.Open("sqlite", path)
	if err != nil {
		return nil, err
	}
	// WAL + a busy timeout keep concurrent agent writers from bouncing.
	if _, err := db.Exec("PRAGMA journal_mode=WAL;"); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("journal_mode: %w", err)
	}
	if _, err := db.Exec("PRAGMA busy_timeout=5000;"); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("busy_timeout: %w", err)
	}
	if err := migrate(db); err != nil {
		_ = db.Close()
		return nil, err
	}
	return &Store{db: db}, nil
}

func migrate(db *sql.DB) error {
	schema := []string{
		`CREATE TABLE IF NOT EXISTS findings (
			id      INTEGER PRIMARY KEY AUTOINCREMENT,
			fid     TEXT NOT NULL,
			agent   TEXT NOT NULL,
			target  TEXT NOT NULL DEFAULT '',
			level   INTEGER NOT NULL,
			title   TEXT NOT NULL,
			detail  TEXT NOT NULL DEFAULT '',
			severity TEXT NOT NULL,
			tech    TEXT NOT NULL DEFAULT '',
			evidence TEXT NOT NULL DEFAULT '',
			at       TEXT NOT NULL
		);`,
		`CREATE INDEX IF NOT EXISTS idx_findings_sev ON findings(severity);`,
		`CREATE INDEX IF NOT EXISTS idx_findings_at ON findings(at);`,
		`CREATE TABLE IF NOT EXISTS events (
			id     INTEGER PRIMARY KEY AUTOINCREMENT,
			at     TEXT NOT NULL,
			agent  TEXT NOT NULL,
			level  INTEGER NOT NULL,
			kind   TEXT NOT NULL,
			target TEXT NOT NULL DEFAULT '',
			message TEXT NOT NULL DEFAULT '',
			severity TEXT NOT NULL DEFAULT ''
		);`,
		`CREATE INDEX IF NOT EXISTS idx_events_kind ON events(kind);`,
		`CREATE INDEX IF NOT EXISTS idx_events_at ON events(at);`,
		`CREATE TABLE IF NOT EXISTS audit (
			id        INTEGER PRIMARY KEY AUTOINCREMENT,
			at        TEXT NOT NULL,
			actor     TEXT NOT NULL,
			action    TEXT NOT NULL,
			target    TEXT NOT NULL DEFAULT '',
			decision  TEXT NOT NULL,  -- allow | deny | pending | kill
			reason    TEXT NOT NULL DEFAULT ''
		);`,
		`CREATE INDEX IF NOT EXISTS idx_audit_at ON audit(at);`,
	}
	for _, stmt := range schema {
		if _, err := db.Exec(stmt); err != nil {
			return err
		}
	}
	return nil
}

// Close releases the database handle.
func (s *Store) Close() error { return s.db.Close() }

// AddFinding persists a finding row. Errors are returned to the caller, which
// may choose to keep the in-memory copy regardless.
func (s *Store) AddFinding(f *types.Finding) error {
	ev, err := json.Marshal(f.Evidence)
	if err != nil {
		return err
	}
	_, err = s.db.Exec(
		`INSERT INTO findings (fid, agent, target, level, title, detail, severity, tech, evidence, at)
		 VALUES (?,?,?,?,?,?,?,?,?,?)`,
		f.ID, f.AgentID, f.Target, f.Level, f.Title, f.Detail,
		string(f.Severity), f.Tech, string(ev), f.At.UTC().Format(time.RFC3339Nano),
	)
	return err
}

// AddEvent persists an event row.
func (s *Store) AddEvent(e types.Event) error {
	_, err := s.db.Exec(
		`INSERT INTO events (at, agent, level, kind, target, message, severity)
		 VALUES (?,?,?,?,?,?,?)`,
		e.At.UTC().Format(time.RFC3339Nano), e.AgentID, e.Level, e.Kind,
		e.Target, e.Message, string(e.Sev),
	)
	return err
}

// Findings returns every stored finding, newest first.
func (s *Store) Findings() ([]types.Finding, error) {
	rows, err := s.db.Query(
		`SELECT id, fid, agent, target, level, title, detail, severity, tech, evidence, at
		 FROM findings ORDER BY at DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []types.Finding{}
	for rows.Next() {
		var f types.Finding
		var rowID int
		var ev, at string
		if err := rows.Scan(&rowID, &f.ID, &f.AgentID, &f.Target, &f.Level, &f.Title,
			&f.Detail, &f.Severity, &f.Tech, &ev, &at); err != nil {
			return nil, err
		}
		var evArr []string
		if e := json.Unmarshal([]byte(ev), &evArr); e == nil {
			f.Evidence = evArr
		}
		if tm, e := time.Parse(time.RFC3339Nano, at); e == nil {
			f.At = tm
		}
		out = append(out, f)
	}
	return out, rows.Err()
}

// AuditEntry is one immutable governance decision/prompt log row.
type AuditEntry struct {
	At       time.Time `json:"at"`
	Actor    string    `json:"actor"`
	Action   string    `json:"action"`
	Target   string    `json:"target"`
	Decision string    `json:"decision"` // allow|deny|pending|kill
	Reason   string    `json:"reason"`
}

// RecordAudit appends an audit row (append-only, WAL).
func (s *Store) RecordAudit(e AuditEntry) error {
	_, err := s.db.Exec(`INSERT INTO audit (at, actor, action, target, decision, reason)
		VALUES (?,?,?,?,?,?)`,
		e.At.UTC().Format(time.RFC3339Nano), e.Actor, e.Action, e.Target, e.Decision, e.Reason)
	return err
}

// Audit returns the full audit trail, oldest first.
func (s *Store) Audit() ([]AuditEntry, error) {
	rows, err := s.db.Query(`SELECT at, actor, action, target, decision, reason FROM audit ORDER BY id ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []AuditEntry{}
	for rows.Next() {
		var e AuditEntry
		var at string
		if err := rows.Scan(&at, &e.Actor, &e.Action, &e.Target, &e.Decision, &e.Reason); err != nil {
			return nil, err
		}
		if tm, err := time.Parse(time.RFC3339Nano, at); err == nil {
			e.At = tm
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

// SevCount is one slice of the severity histogram.
type SevCount struct {
	Severity string `json:"severity"`
	Count    int    `json:"count"`
}

// TechCount ranks findings by technique.
type TechCount struct {
	Tech  string `json:"tech"`
	Count int    `json:"count"`
}

// FindingsByTech returns finding counts grouped by technique, descending.
func (s *Store) FindingsByTech() ([]TechCount, error) {
	rows, err := s.db.Query(`SELECT tech, COUNT(*) FROM findings GROUP BY tech ORDER BY COUNT(*) DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []TechCount{}
	for rows.Next() {
		var tc TechCount
		if err := rows.Scan(&tc.Tech, &tc.Count); err != nil {
			return nil, err
		}
		out = append(out, tc)
	}
	return out, rows.Err()
}

// FindingsBySeverity returns the count of stored findings grouped by severity.
func (s *Store) FindingsBySeverity() ([]SevCount, error) {
	rows, err := s.db.Query(
		`SELECT severity, COUNT(*) FROM findings GROUP BY severity ORDER BY severity`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []SevCount{}
	for rows.Next() {
		var sc SevCount
		if err := rows.Scan(&sc.Severity, &sc.Count); err != nil {
			return nil, err
		}
		out = append(out, sc)
	}
	return out, rows.Err()
}

// TargetCount ranks targets by number of stored findings.
type TargetCount struct {
	Target string `json:"target"`
	Count  int    `json:"count"`
}

// FindingsByTarget returns finding counts grouped per target address.
func (s *Store) FindingsByTarget() ([]TargetCount, error) {
	rows, err := s.db.Query(
		`SELECT target, COUNT(*) FROM findings GROUP BY target ORDER BY COUNT(*) DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []TargetCount{}
	for rows.Next() {
		var tc TargetCount
		if err := rows.Scan(&tc.Target, &tc.Count); err != nil {
			return nil, err
		}
		out = append(out, tc)
	}
	return out, rows.Err()
}

// TimePoint is a one-bucket slice of the escalation timeline (per minute UTC).
type TimePoint struct {
	At    string `json:"at"`    // RFC3339 of the minute bucket
	Count int    `json:"count"` // findings in that minute
}

// Timeline buckets findings per minute so the dashboard can draw escalation.
func (s *Store) Timeline() ([]TimePoint, error) {
	rows, err := s.db.Query(
		`SELECT substr(at,1,16) AS bucket, COUNT(*) FROM findings GROUP BY bucket ORDER BY bucket`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []TimePoint{}
	for rows.Next() {
		var tp TimePoint
		if err := rows.Scan(&tp.At, &tp.Count); err != nil {
			return nil, err
		}
		out = append(out, tp)
	}
	return out, rows.Err()
}
