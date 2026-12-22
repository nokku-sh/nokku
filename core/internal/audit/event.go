package audit

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"
	"uuid"

	nokkuv1 "github.com/nokku-sh/nokku/gen/nokku/v1"

	"github.com/nokku-sh/nokku/core/internal/actor"
	"github.com/nokku-sh/nokku/core/internal/db"
)

const (
	maxExportDays = 90
	maxExportRows = 100_000
)

var (
	// ErrExportLimit means the caller has to narrow the export, not retry it.
	ErrExportLimit = errors.New("export limit")
	// ErrCursor means the cursor is not one a poll gave out.
	ErrCursor = errors.New("unknown cursor")
)

type Event struct {
	ID          string         `json:"id"`
	Timestamp   time.Time      `json:"timestamp"`
	WorkspaceID string         `json:"workspace_id,omitempty"`
	ActorID     string         `json:"actor_id,omitempty"`
	ActorKind   string         `json:"actor_kind,omitempty"`
	ActorName   string         `json:"actor_name,omitempty"`
	Action      string         `json:"action"`
	Target      string         `json:"target,omitempty"`
	OK          bool           `json:"ok"`
	IP          string         `json:"ip,omitempty"`
	UserAgent   string         `json:"user_agent,omitempty"`
	Details     map[string]any `json:"details,omitempty"`

	// written stops the interceptor adding a second row after Commit.
	written bool
}

// Insert is the one way into the audit log, all events go out in one round trip. Several need a transaction to be
// stored all or none. An event that brings an id is stored once, however often it comes.
func Insert(ctx context.Context, q *db.Queries, events ...*Event) error {
	rows := make([]*db.InsertAuditLogsParams, len(events))
	for i, e := range events {
		row, err := auditRow(ctx, e)
		if err != nil {
			return err
		}
		rows[i] = row
	}
	var failed error
	q.InsertAuditLogs(ctx, rows).Exec(func(_ int, err error) {
		if failed == nil {
			failed = err
		}
	})
	return failed
}

func auditRow(ctx context.Context, event *Event) (*db.InsertAuditLogsParams, error) {
	if event.WorkspaceID == "" {
		return nil, errors.New("audit event without a workspace")
	}
	if meta, ok := actor.RequestMetaFromContext(ctx); ok {
		event.IP, event.UserAgent = meta.ClientIP(), meta.UserAgent()
	}
	details, err := json.Marshal(event.Details)
	if err != nil {
		return nil, err
	}
	details = dropNUL(details)
	// marshal(nil) yields "null", the column wants an object.
	if string(details) == "null" {
		details = []byte("{}")
	}
	var id *string
	if event.ID != "" {
		id = &event.ID
	}
	return &db.InsertAuditLogsParams{
		ID:          id,
		WorkspaceID: event.WorkspaceID,
		ActorID:     event.ActorID,
		ActorKind:   event.ActorKind,
		ActorName:   text(event.ActorName),
		Action:      event.Action,
		Target:      text(event.Target),
		Ok:          event.OK,
		Ip:          text(event.IP),
		UserAgent:   text(event.UserAgent),
		Details:     details,
	}, nil
}

func (s *Service) List(ctx context.Context, p *db.ListAuditLogsParams) ([]*Event, int32, error) {
	rows, err := s.conn.Tenant().ListAuditLogs(ctx, p)
	if err != nil {
		return nil, 0, fmt.Errorf("querying events: %w", err)
	}

	events := make([]*Event, 0, len(rows))
	var total int32
	for _, r := range rows {
		total = r.Total
		var details map[string]any
		_ = json.Unmarshal(r.Details, &details)
		events = append(events, &Event{
			ID:          r.ID,
			Timestamp:   r.Timestamp,
			WorkspaceID: r.WorkspaceID,
			ActorID:     r.ActorID,
			ActorKind:   r.ActorKind,
			ActorName:   r.ActorName,
			Action:      r.Action,
			Target:      r.Target,
			OK:          r.Ok,
			IP:          r.Ip,
			UserAgent:   r.UserAgent,
			Details:     details,
		})
	}
	return events, total, nil
}

// Poll reads forward from the cursor, oldest first, for a SIEM that fetches. The cursor names the last event
// read, the same way a stream's does, so a poll skips nothing either.
func (s *Service) Poll(ctx context.Context, cursor string, limit int32) ([]*Event, string, error) {
	ts, id := time.UnixMicro(0), uuid.Nil().String()
	if cursor != "" {
		micros, rest, _ := strings.Cut(cursor, ".")
		n, err := strconv.ParseInt(micros, 10, 64)
		if err != nil {
			return nil, "", ErrCursor
		}
		parsed, err := uuid.Parse(rest)
		if err != nil {
			return nil, "", ErrCursor
		}
		ts, id = time.UnixMicro(n), parsed.String()
	}
	rows, err := s.conn.Tenant().ListAuditLogsAfter(ctx, &db.ListAuditLogsAfterParams{
		WorkspaceID: actor.WorkspaceIDFromContext(ctx),
		CursorTs:    ts,
		CursorID:    id,
		MaxRows:     limit,
	})
	if err != nil {
		return nil, "", fmt.Errorf("querying events: %w", err)
	}
	events := make([]*Event, len(rows))
	for i, r := range rows {
		events[i] = eventFromRow(r)
	}
	if len(rows) > 0 {
		last := rows[len(rows)-1]
		cursor = strconv.FormatInt(last.Timestamp.UnixMicro(), 10) + "." + last.ID
	}
	return events, cursor, nil
}

func (s *Service) Export(
	ctx context.Context,
	p *db.ListAuditLogsParams,
	format nokkuv1.ExportAuditLogsRequest_Format,
) ([]byte, error) {
	if p.StartDate == nil || p.EndDate == nil {
		return nil, fmt.Errorf("%w: start and end date are required", ErrExportLimit)
	}
	if p.EndDate.Sub(*p.StartDate) > maxExportDays*24*time.Hour {
		return nil, fmt.Errorf("%w: the range is longer than %d days", ErrExportLimit, maxExportDays)
	}

	p.Limit, p.Offset = maxExportRows, 0
	events, total, err := s.List(ctx, p)
	if err != nil {
		return nil, err
	}
	if total > maxExportRows {
		return nil, fmt.Errorf(
			"%w: %d events match, at most %d fit, narrow the filters",
			ErrExportLimit,
			total,
			maxExportRows,
		)
	}

	var data []byte
	switch format {
	case nokkuv1.ExportAuditLogsRequest_FORMAT_JSON:
		if data, err = json.Marshal(events); err != nil {
			return nil, err
		}
	case nokkuv1.ExportAuditLogsRequest_FORMAT_CSV:
		if data, err = eventsCSV(events); err != nil {
			return nil, err
		}
	case nokkuv1.ExportAuditLogsRequest_FORMAT_UNSPECIFIED:
		return nil, fmt.Errorf("unsupported export format: %s", format)
	default:
		return nil, fmt.Errorf("unsupported export format: %s", format)
	}

	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	if _, err := gz.Write(data); err != nil {
		return nil, err
	}
	if err := gz.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func eventsCSV(events []*Event) ([]byte, error) {
	var buf bytes.Buffer
	w := csv.NewWriter(&buf)
	_ = w.Write([]string{
		"id", "timestamp", "workspace_id",
		"actor_id", "actor_kind", "actor_name",
		"action", "target", "ok",
		"ip", "user_agent", "details",
	})
	for _, e := range events {
		details := "{}"
		if len(e.Details) > 0 {
			if b, err := json.Marshal(e.Details); err == nil {
				details = string(b)
			}
		}
		_ = w.Write([]string{
			e.ID, e.Timestamp.Format(time.RFC3339Nano), e.WorkspaceID,
			e.ActorID, e.ActorKind, SpreadsheetSafe(e.ActorName),
			e.Action, SpreadsheetSafe(e.Target), strconv.FormatBool(e.OK),
			SpreadsheetSafe(e.IP), SpreadsheetSafe(e.UserAgent), details,
		})
	}
	w.Flush()
	return buf.Bytes(), w.Error()
}

// SpreadsheetSafe stops client values running as formulas in the export.
func SpreadsheetSafe(s string) string {
	if s != "" && strings.ContainsRune("=+-@\t\r", rune(s[0])) {
		return "'" + s
	}
	return s
}

// text is what a Postgres text column takes. Much of a row is the caller's to pick, and a row the database
// refuses is a row the log lacks.
func text(s string) string {
	return strings.ToValidUTF8(strings.ReplaceAll(s, "\x00", ""), "")
}

// dropNUL takes the NUL characters out of marshaled JSON, jsonb holds none. A backslash only starts an escape
// there, so the pair after an escaped backslash is skipped whole.
func dropNUL(doc []byte) []byte {
	const nul = `\u0000`
	if !bytes.Contains(doc, []byte(nul)) {
		return doc
	}
	out := make([]byte, 0, len(doc))
	for i := 0; i < len(doc); i++ {
		switch {
		case bytes.HasPrefix(doc[i:], []byte(nul)):
			i += len(nul) - 1
		case doc[i] == '\\' && i+1 < len(doc):
			out = append(out, doc[i], doc[i+1])
			i++
		default:
			out = append(out, doc[i])
		}
	}
	return out
}
