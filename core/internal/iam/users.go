package iam

import (
	"context"
	"errors"
	"strings"

	nokkuv1 "github.com/nokku-sh/nokku/gen/nokku/v1"

	"github.com/jackc/pgx/v5"

	"github.com/nokku-sh/nokku/core/internal/actor"
	"github.com/nokku-sh/nokku/core/internal/db"
)

// NormalizeEmail matches the schema's email = lower(email) check.
func NormalizeEmail(email string) string {
	return strings.ToLower(strings.TrimSpace(email))
}

func mapUserError(err error) error {
	if db.IsUniqueViolation(err) {
		return ErrEmailTaken
	}
	return err
}

func (s *Service) GetUser(ctx context.Context) (*db.User, error) {
	id := actor.UserIDFromContext(ctx)
	if id == "" {
		return nil, ErrNotFound
	}
	return s.getUser(ctx, id)
}

func (s *Service) getUser(ctx context.Context, id string) (*db.User, error) {
	u, err := s.conn.Tenant().GetUser(ctx, id)
	if err != nil {
		return nil, mapNotFound(err)
	}
	return u, nil
}

func mapNotFound(err error) error {
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrNotFound
	}
	return err
}

func (s *Service) UpdateSelf(ctx context.Context, name *string) (*db.User, error) {
	u, err := s.conn.Tenant().UpdateUser(ctx, &db.UpdateUserParams{
		ID:   actor.UserIDFromContext(ctx),
		Name: name,
	})
	if err != nil {
		return nil, mapNotFound(err)
	}
	return u, nil
}

// DeleteSelf refuses the owner, the workspace would be left without one.
func (s *Service) DeleteSelf(ctx context.Context) error {
	u, err := s.GetUser(ctx)
	if err != nil {
		return err
	}
	if u.Role == nokkuv1.WorkspaceRole_WORKSPACE_ROLE_OWNER {
		return ErrOwner
	}
	return s.conn.TenantTx(ctx, func(q *db.Queries) error {
		if err := q.DeleteUser(ctx, u.ID); err != nil {
			return err
		}
		return recordTx(ctx, q, event{Action: actionUserDeleted, Kind: actor.KindUser, UserID: u.ID, Email: u.Email})
	})
}

// SetUserActive takes a seat when it reactivates an account, like a join.
func (s *Service) SetUserActive(ctx context.Context, q *db.Queries, userID string, active bool) (*db.User, error) {
	u, err := q.GetUser(ctx, userID)
	if err != nil || u.Active == active {
		return u, err
	}
	if active {
		if err := s.checkSeat(ctx, q); err != nil {
			return nil, err
		}
	}
	if err := q.SetUserActive(ctx, &db.SetUserActiveParams{ID: userID, Active: active}); err != nil {
		return nil, err
	}
	return q.GetUser(ctx, userID)
}

// RevokeUser ends every session of a user, for a deactivation.
func (s *Service) RevokeUser(ctx context.Context, q *db.Queries, userID string) error {
	n, err := q.DeleteSubjectTokens(ctx, userID)
	if err != nil || n == 0 {
		return err
	}
	return recordTx(ctx, q, event{Action: actionSessionRevoked, Kind: actor.KindUser, UserID: userID})
}
