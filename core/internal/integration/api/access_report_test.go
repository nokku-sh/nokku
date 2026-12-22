//go:build integration

package api_test

import (
	"testing"

	"connectrpc.com/connect/v2"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	nokkuv1 "github.com/nokku-sh/nokku/gen/nokku/v1"
	"github.com/nokku-sh/nokku/gen/nokku/v1/nokkuv1connect"
)

// A report too large for memory is refused. Narrowed to one server it goes through.
func TestAHugeAccessReportIsRefused(t *testing.T) {
	f := newPassFixture(t)
	f.exec(t, `BEGIN`)
	f.exec(t, `SET LOCAL nokku.quiet = 'on'`)
	f.exec(t, `INSERT INTO teams (name) VALUES ('huge report')`)
	f.exec(t, `INSERT INTO users (email) SELECT 'report' || i || '@x.test' FROM generate_series(1, 400) i`)
	f.exec(t, `INSERT INTO team_members (user_id, team_id) SELECT u.id, t.id FROM users u, teams t
		WHERE u.email LIKE 'report%@x.test' AND t.name = 'huge report'`)
	f.exec(t, `INSERT INTO targets (name) SELECT 'report' || i FROM generate_series(1, 251) i`)
	f.exec(t, `INSERT INTO target_accounts (target_id, username) SELECT id, 'root' FROM targets
		WHERE name LIKE 'report%'`)
	f.exec(t, `INSERT INTO grants (account_id, team_id) SELECT a.id, t.id
		FROM target_accounts a JOIN targets s ON s.id = a.target_id, teams t
		WHERE s.name LIKE 'report%' AND t.name = 'huge report'`)
	f.exec(t, `COMMIT`)
	// Autovacuum does this on its own, but not right away.
	f.exec(t, `ANALYZE`)
	t.Cleanup(func() {
		f.exec(t, `DELETE FROM targets WHERE name LIKE 'report%'`)
		f.exec(t, `DELETE FROM teams WHERE name = 'huge report'`)
		f.exec(t, `DELETE FROM users WHERE email LIKE 'report%@x.test'`)
	})

	_, srv := enterprise(t)
	views := nokkuv1connect.NewAccessViewServiceClient(clientOn(srv, header("Authorization",
		"Bearer "+seedMember(t, f.cfg, testWorkspace.ID, nokkuv1.WorkspaceRole_WORKSPACE_ROLE_ADMIN))))
	format := new(nokkuv1.ExportAuditLogsRequest_FORMAT_CSV)
	_, err := views.ExportAccessReport(t.Context(), &nokkuv1.ExportAccessReportRequest{Format: format})
	require.Equal(t, connect.CodeFailedPrecondition, connect.CodeOf(err), "got %v", err)

	res, err := views.ExportAccessReport(t.Context(), &nokkuv1.ExportAccessReportRequest{
		Format: format, Filter: &nokkuv1.AccessGraphFilter{TargetId: &f.daemons[0].target},
	})
	require.NoError(t, err)
	assert.Contains(t, string(res.GetData()), f.person.Email)
}
