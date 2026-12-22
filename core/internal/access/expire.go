// Package access expires grants and reports who can log in where.
package access

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/nokku-sh/nokku/core/internal/actor"
	"github.com/nokku-sh/nokku/core/internal/audit"
	"github.com/nokku-sh/nokku/core/internal/db"
)

const (
	expireTick = time.Minute
	// The audit rows have to commit within the minute a stream waits before it reads one.
	expireTimeout = 30 * time.Second
	expireBatch   = 1000
)

// Start runs the expiry in the background until ctx ends.
func Start(ctx context.Context, conn *db.Connection) {
	go expireLoop(ctx, conn)
}

func expireLoop(ctx context.Context, conn *db.Connection) {
	ticker := time.NewTicker(expireTick)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
		if err := Expire(ctx, conn); err != nil {
			slog.Error("expire access", "error", err)
		}
	}
}

// Expire needs no lock, a row only returns to the statement that ended it.
func Expire(ctx context.Context, conn *db.Connection) error {
	workspaces, err := conn.Sys().ListWorkspacesWithExpiredAccess(ctx)
	if err != nil {
		return err
	}
	var failed error
	for _, id := range workspaces {
		for more := true; more; {
			var err error
			if more, err = expireIn(ctx, conn, id); err != nil {
				failed = errors.Join(failed, fmt.Errorf("workspace %s: %w", id, err))
			}
		}
	}
	return failed
}

// expireIn commits a batch of one workspace's expiries with their events.
func expireIn(ctx context.Context, conn *db.Connection, workspaceID string) (more bool, err error) {
	ctx, cancel := context.WithTimeout(actor.WithWorkspace(ctx, actor.Workspace{ID: workspaceID}), expireTimeout)
	defer cancel()
	err = conn.TenantTx(ctx, func(q *db.Queries) error {
		grants, err := q.DeleteExpiredGrants(ctx, expireBatch)
		if err != nil {
			return err
		}
		more = len(grants) == expireBatch
		requests, err := q.ExpireAccessRequests(ctx)
		if err != nil {
			return err
		}
		events := make([]*audit.Event, 0, len(grants)+len(requests))
		for _, g := range grants {
			events = append(events, &audit.Event{Action: "GrantExpired", Target: g.AccountID, Details: map[string]any{
				"subject_kind": g.SubjectKind,
				"subject_id":   g.SubjectID,
				"subjects":     []string{g.SubjectName},
				"target":       g.TargetName,
				"username":     g.Username,
				"expires_at":   g.ExpiresAt,
			}})
		}
		for _, id := range requests {
			events = append(events, &audit.Event{Action: "AccessRequestExpired", Target: id})
		}
		for _, e := range events {
			e.WorkspaceID, e.ActorKind, e.OK = workspaceID, "system", true
			if err := audit.Insert(ctx, q, e); err != nil {
				return err
			}
		}
		return nil
	})
	return more && err == nil, err
}
