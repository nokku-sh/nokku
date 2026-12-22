//go:build integration

package db_test

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/nokku-sh/nokku/core/internal/db"
)

// u holds the account directly and through the team, the report lists both.
func TestAccessReportListsEveryWayIn(t *testing.T) {
	c := testConnection(t)
	f := newStateFixture(t, c)

	var rows []*db.ListAccessReportRow
	asOwner(t, c, f, func(q *db.Queries) (err error) {
		if err := q.TouchAccessUsage(
			t.Context(),
			&db.TouchAccessUsageParams{TargetID: f.target, SubjectID: f.u},
		); err != nil {
			return err
		}
		rows, err = q.ListAccessReport(t.Context(), &db.ListAccessReportParams{MaxRows: 10})
		return err
	})

	require.Len(t, rows, 2, "want the direct grant and the team grant")
	vias := map[string]bool{}
	for _, r := range rows {
		vias[r.Via] = true
		require.Equal(t, f.u, r.SubjectID)
		require.Equal(t, "deploy", r.Username)
		require.Equal(t, "t", r.Target)
		require.NotNil(t, r.LastCertAt, "a certificate just now left no time")
		require.False(t, r.Stale, "a certificate just now counts as stale")
	}
	require.Equal(t, map[string]bool{"": true, "team": true}, vias)
}

func TestAccessReportNarrows(t *testing.T) {
	c := testConnection(t)
	f := newStateFixture(t, c)
	count := func(p db.ListAccessReportParams) (n int) {
		t.Helper()
		if p.MaxRows == 0 {
			p.MaxRows = 10
		}
		asOwner(t, c, f, func(q *db.Queries) error {
			rows, err := q.ListAccessReport(t.Context(), &p)
			n = len(rows)
			return err
		})
		return n
	}
	nobody := "00000000-0000-0000-0000-000000000001"
	require.Equal(t, 2, count(db.ListAccessReportParams{SubjectID: &f.u}))
	require.Equal(t, 1, count(db.ListAccessReportParams{SubjectID: &f.team}), "a team is the access it gives")
	require.Zero(t, count(db.ListAccessReportParams{SubjectID: &nobody}))
	require.Equal(t, 2, count(db.ListAccessReportParams{TargetID: &f.target}))
	require.Zero(t, count(db.ListAccessReportParams{TargetID: &nobody}))
	require.Equal(t, 2, count(db.ListAccessReportParams{Username: new("deploy")}))
	require.Zero(t, count(db.ListAccessReportParams{Username: new("root")}))
	require.Equal(t, 2, count(db.ListAccessReportParams{Tag: new("")}), "no tag is one of its own")
	require.Zero(t, count(db.ListAccessReportParams{Tag: new("prod")}))
	require.Equal(t, 1, count(db.ListAccessReportParams{MaxRows: 1}))
}
