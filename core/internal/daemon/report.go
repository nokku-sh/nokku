package daemon

import (
	"context"
	"crypto/sha256"
	"fmt"
	"slices"
	"strings"
	"time"
	"uuid"

	"connectrpc.com/connect/v2"
	"golang.org/x/time/rate"

	nokkuv1 "github.com/nokku-sh/nokku/gen/nokku/v1"
	"github.com/nokku-sh/nokku/internal/login"

	"github.com/nokku-sh/nokku/core/internal/actor"
	"github.com/nokku-sh/nokku/core/internal/audit"
	"github.com/nokku-sh/nokku/core/internal/db"
)

const (
	// One daemon's connection events are stored this fast. Past the burst the daemon waits for its ack, so a flood
	// from one server fills that server's spool and not the audit log.
	reportRate      = 20
	reportBurst     = 200
	maxReportEvents = 100
	// A daemon may send any length, the log keeps this much of a field.
	maxReportField  = 256
	maxReportDetail = 1024
	// Well inside the minute the audit stream waits for rows that are stamped but not yet committed.
	reportStoreTimeout = 5 * time.Second

	actionReportsDropped = "ConnectionReportsDropped"
)

// reportedKinds is what a daemon may report: the action it becomes, and what its detail is called there.
var reportedKinds = map[nokkuv1.ConnectionEventKind]struct{ action, detail string }{ //nolint:exhaustive // unspecified is malformed
	nokkuv1.ConnectionEventKind_CONNECTION_EVENT_KIND_OPEN:           {"ConnectionOpen", ""},
	nokkuv1.ConnectionEventKind_CONNECTION_EVENT_KIND_CLOSE:          {"ConnectionClose", ""},
	nokkuv1.ConnectionEventKind_CONNECTION_EVENT_KIND_COMMAND:        {"ConnectionCommand", "command"},
	nokkuv1.ConnectionEventKind_CONNECTION_EVENT_KIND_SHELL:          {"ConnectionShell", ""},
	nokkuv1.ConnectionEventKind_CONNECTION_EVENT_KIND_FILE_TRANSFER:  {"ConnectionFileTransfer", ""},
	nokkuv1.ConnectionEventKind_CONNECTION_EVENT_KIND_FORWARD:        {"ConnectionForward", "address"},
	nokkuv1.ConnectionEventKind_CONNECTION_EVENT_KIND_REMOTE_FORWARD: {"ConnectionRemoteForward", "address"},
	nokkuv1.ConnectionEventKind_CONNECTION_EVENT_KIND_REFUSED:        {"ConnectionRefused", "reason"},
	nokkuv1.ConnectionEventKind_CONNECTION_EVENT_KIND_NOT_RECORDED:   {"ConnectionNotRecorded", "reason"},
}

// reportLimit outlives the stream, or every reconnect would be a new burst.
func (p *Pool) reportLimit(daemonID string) *rate.Limiter {
	p.reportMu.Lock()
	defer p.reportMu.Unlock()
	l := p.reportLimits[daemonID]
	if l == nil {
		l = rate.NewLimiter(reportRate, reportBurst)
		p.reportLimits[daemonID] = l
	}
	return l
}

// Root on a server can make its daemon say anything, so the daemon is the actor and never the person.
func (p *Pool) storeReport(ctx context.Context, daemon *db.GetDaemonRow, report *nokkuv1.ConnectionReport) error {
	sent := report.GetEvents()
	if len(sent) == 0 {
		return nil
	}
	taken := sent[:min(len(sent), maxReportEvents)]
	reported := slices.DeleteFunc(slices.Clone(taken), malformed)
	malformedCount := len(sent) - len(reported)
	if err := p.reportLimit(daemon.Daemon.TargetID).WaitN(ctx, len(taken)); err != nil {
		return err
	}

	event := func(id, action, target string, details map[string]any) *audit.Event {
		return &audit.Event{
			ID:          id,
			WorkspaceID: daemon.Daemon.WorkspaceID,
			ActorID:     daemon.Daemon.TargetID,
			ActorKind:   string(actor.KindDaemon),
			ActorName:   daemon.Name,
			Action:      action,
			Target:      target,
			OK:          true,
			Details:     details,
		}
	}

	var subjects []string
	events := make([]*audit.Event, 0, len(reported)+1)
	for _, r := range reported {
		details := map[string]any{
			"connection_id": r.GetConnectionId(),
			"target":        daemon.Name,
			"key_id":        cutField(r.GetKeyId(), maxReportField),
			"remote":        cutField(r.GetRemoteAddr(), maxReportField),
			"client":        cutField(r.GetClientVersion(), maxReportField),
		}
		if r.GetRelayed() {
			details["relayed"] = true
		}
		// The row's own time is when the core stored it. A daemon that was cut off reports late.
		if r.GetTime().IsValid() {
			details["at"] = r.GetTime().AsTime()
		}
		kind := reportedKinds[r.GetKind()]
		if kind.detail != "" && r.GetDetail() != "" {
			details[kind.detail] = cutField(r.GetDetail(), maxReportDetail)
		}
		parts, ok := login.ParsePrincipal(r.GetPrincipal())
		if ok {
			details["username"] = cutField(parts.Username, maxReportField)
			subjects = append(subjects, parts.SubjectID)
		} else {
			// The core signs no such principal. Kept as sent, so it can be looked into.
			details["principal"] = cutField(r.GetPrincipal(), maxReportField)
		}
		e := event(reportID(daemon.Daemon.TargetID, "event", r.GetId()), kind.action, parts.SubjectID, details)
		if r.GetKind() == nokkuv1.ConnectionEventKind_CONNECTION_EVENT_KIND_REFUSED {
			// The log's denied filter reads the code.
			e.OK, details["code"] = false, connect.CodePermissionDenied.String()
		}
		events = append(events, e)
	}
	if n := int(report.GetDroppedCount()) + malformedCount; n > 0 {
		details := map[string]any{"name": daemon.Name, "count": n}
		if malformedCount > 0 {
			details["malformed"] = malformedCount
		}
		id := uuid.NewV7().String()
		if len(reported) > 0 {
			id = reportID(daemon.Daemon.TargetID, "dropped", reported[0].GetId())
		}
		events = append(events, event(id, actionReportsDropped, daemon.Daemon.TargetID, details))
	}

	ctx, cancel := context.WithTimeout(ctx, reportStoreTimeout)
	defer cancel()
	return p.conn.TenantTx(ctx, func(q *db.Queries) error {
		// The name as of now. An id that names nobody here stays without one.
		names, err := q.GetNames(ctx, subjects)
		if err != nil {
			return err
		}
		named := make(map[string]string, len(subjects))
		for i, id := range subjects {
			named[id] = names[i]
		}
		for _, e := range events {
			if name := named[e.Target]; name != "" {
				e.Details["subject"] = name
			}
			if err := audit.Insert(ctx, q, e); err != nil {
				return err
			}
		}
		return nil
	})
}

// reportID gives an event the same row id every time it is reported, so a report that comes twice is stored once.
// The core makes the id, a daemon cannot pick the row it writes.
func reportID(daemonID, kind, eventID string) string {
	sum := sha256.Sum256(fmt.Appendf(nil, "connection report\n%s\n%s\n%s", daemonID, kind, eventID))
	id := uuid.UUID(sum[:16])
	// Version 8 and the RFC 9562 variant, an id of the application's own making.
	id[6] = id[6]&0x0f | 0x80
	id[8] = id[8]&0x3f | 0x80
	return id.String()
}

func malformed(e *nokkuv1.ConnectionEvent) bool {
	_, known := reportedKinds[e.GetKind()]
	return !known || !login.ValidID(e.GetId()) || !login.ValidID(e.GetConnectionId())
}

func cutField(s string, limit int) string {
	if len(s) > limit {
		s = s[:limit]
	}
	return strings.ToValidUTF8(s, "")
}
