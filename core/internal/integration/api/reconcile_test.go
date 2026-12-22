//go:build integration

package api_test

import (
	"bytes"
	"context"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/types/known/durationpb"

	nokkuv1 "github.com/nokku-sh/nokku/gen/nokku/v1"
	"github.com/nokku-sh/nokku/gen/nokku/v1/nokkuv1connect"
	nklogin "github.com/nokku-sh/nokku/internal/login"

	"github.com/nokku-sh/nokku/core/internal/app"
	"github.com/nokku-sh/nokku/core/internal/daemon"
	"github.com/nokku-sh/nokku/core/internal/db"
)

// passFixture is two connected servers with one person on each, and a database session as the owner.
type passFixture struct {
	cfg       *app.Config
	admin     nokkuv1connect.TargetAccountServiceClient
	daemons   [2]*fakeDaemon
	stop      [2]context.CancelFunc
	person    *db.User
	principal [2]string
	owner     *pgx.Conn
}

func newPassFixture(t *testing.T) *passFixture {
	t.Helper()
	cfg, srv := newTestAPI(t)
	conn := clientOn(srv, header("Authorization",
		"Bearer "+seedMember(t, cfg, testWorkspace.ID, nokkuv1.WorkspaceRole_WORKSPACE_ROLE_ADMIN)))
	f := &passFixture{
		cfg:    cfg,
		admin:  nokkuv1connect.NewTargetAccountServiceClient(conn),
		person: seedUser(t, cfg, testWorkspace.ID, nokkuv1.WorkspaceRole_WORKSPACE_ROLE_MEMBER),
	}
	var err error
	f.owner, err = pgx.Connect(t.Context(), "")
	require.NoError(t, err)
	t.Cleanup(func() { _ = f.owner.Close(context.WithoutCancel(t.Context())) })
	f.exec(t, `SELECT set_config('nokku.workspace_id', $1, false)`, testWorkspace.ID)

	created, err := nokkuv1connect.NewJoinTokenServiceClient(conn).
		CreateJoinToken(t.Context(), &nokkuv1.CreateJoinTokenRequest{AutoApprove: new(true)})
	require.NoError(t, err)
	fleet := &fakeFleet{cfg: cfg, srv: srv}
	for i := range f.daemons {
		d := &fakeDaemon{fleet: fleet, key: dpopKey(t), source: "10.0.0.1", host: uniq("passserver")}
		require.NoError(t, d.enroll(t.Context(), created.GetSecret()))
		_, err = f.admin.AddTargetAccount(t.Context(),
			&nokkuv1.AddTargetAccountRequest{TargetId: &d.target, Username: new("deploy")})
		require.NoError(t, err)
		grantAccount(t, f.admin, d.target, "deploy", nokkuv1.SubjectKind_SUBJECT_KIND_USER, f.person.ID)
		f.daemons[i], f.principal[i] = d, nklogin.Principal(f.person.ID, d.target, "deploy")
		f.connect(t, i)
	}
	for i, d := range f.daemons {
		require.Eventually(t, func() bool { return d.lets(f.principal[i]) }, 10*time.Second, 10*time.Millisecond)
	}
	// The pass after a connect is over, nothing is on its way.
	time.Sleep(time.Second)
	return f
}

func (f *passFixture) connect(t *testing.T, i int) {
	t.Helper()
	d := f.daemons[i]
	ctx, cancel := context.WithCancel(t.Context())
	require.NoError(t, d.connect(ctx))
	stream := d.stream
	// HTTP/2 only sees a cancel once the body ends, see nokkud's send.
	f.stop[i] = func() {
		cancel()
		_ = stream.CloseSend()
	}
	t.Cleanup(f.stop[i])
}

func (f *passFixture) exec(t *testing.T, sql string, args ...any) {
	t.Helper()
	_, err := f.owner.Exec(context.WithoutCancel(t.Context()), sql, args...)
	require.NoError(t, err)
}

// The first pass read the old state and finds nothing to do. Only another one sees the change.
func TestAChangeDuringAPassStillLands(t *testing.T) {
	f := newPassFixture(t)
	setIdle := func(d time.Duration) {
		inWorkspace(t, f.cfg, testWorkspace.ID, func(q *db.Queries) error {
			ws, err := q.GetWorkspaceForUpdate(t.Context())
			if err != nil {
				return err
			}
			if ws.Settings == nil {
				ws.Settings = &nokkuv1.WorkspaceSettings{}
			}
			ws.Settings.SessionIdleTimeout = durationpb.New(d)
			_, err = q.UpdateWorkspace(t.Context(), &db.UpdateWorkspaceParams{Settings: ws.Settings})
			return err
		})
	}
	defer setIdle(0)

	// The pass reads the workspace first and then waits for the accounts.
	f.exec(t, `BEGIN`)
	f.exec(t, `LOCK TABLE target_accounts IN ACCESS EXCLUSIVE MODE`)
	_, err := f.cfg.Conn.Pool.Exec(wsCtx(t), `SELECT pg_notify('nokku_state', $1)`, testWorkspace.ID)
	require.NoError(t, err)
	require.Eventually(t, func() bool {
		var waiting bool
		require.NoError(t, f.owner.QueryRow(t.Context(),
			`SELECT EXISTS (SELECT 1 FROM pg_locks WHERE relation = 'target_accounts'::regclass AND NOT granted)`,
		).Scan(&waiting))
		return waiting
	}, 5*time.Second, 5*time.Millisecond, "no pass is running")
	setIdle(17 * time.Minute)
	f.exec(t, `COMMIT`)

	for i, d := range f.daemons {
		want, err := daemon.Sync(wsCtx(t), f.cfg.Conn, daemon.SyncInput{DaemonID: d.target})
		require.NoError(t, err)
		assert.Eventually(t, func() bool { return bytes.Equal(want.GetStateHash(), d.holds()) },
			5*time.Second, 10*time.Millisecond, "server %d never heard of the change", i)
	}
}

func TestAReconnectCatchesAMissedRevoke(t *testing.T) {
	f := newPassFixture(t)
	f.stop[0]()
	require.Eventually(t, func() bool { return !f.cfg.Pool.IsConnected(f.daemons[0].target) },
		5*time.Second, 10*time.Millisecond)
	revokeAccount(t, f.admin, f.daemons[0].target, "deploy", f.person.ID)
	time.Sleep(500 * time.Millisecond)
	require.True(t, f.daemons[0].lets(f.principal[0]), "it heard of the revoke while it was away")

	f.connect(t, 0)
	assert.Eventually(t, func() bool { return !f.daemons[0].lets(f.principal[0]) },
		5*time.Second, 10*time.Millisecond, "the revoke was lost")
	assert.True(t, f.daemons[1].lets(f.principal[1]), "the other server lost its person")
}

func TestARevokeOutlivesAFailedPass(t *testing.T) {
	f := newPassFixture(t)
	restore := func() { f.exec(t, `GRANT SELECT ON target_accounts TO nokku_app`) }
	t.Cleanup(restore)
	f.exec(t, `REVOKE SELECT ON target_accounts FROM nokku_app`)
	f.exec(t, `DELETE FROM grants WHERE subject_id = $1`, f.person.ID)
	time.Sleep(time.Second)
	restore()
	for i, d := range f.daemons {
		assert.Eventually(t, func() bool { return !d.lets(f.principal[i]) },
			5*time.Second, 10*time.Millisecond, "server %d never heard of the revoke", i)
	}
}

func TestADeletedServerLosesItsStreamAndNoOther(t *testing.T) {
	f := newPassFixture(t)
	inWorkspace(t, f.cfg, testWorkspace.ID, func(q *db.Queries) error {
		_, err := q.DeleteTarget(t.Context(), f.daemons[0].target)
		return err
	})
	assert.Eventually(t, func() bool { return !f.daemons[0].lets(f.principal[0]) },
		5*time.Second, 10*time.Millisecond, "the deleted server was not told")
	assert.Eventually(t, func() bool { return !f.cfg.Pool.IsConnected(f.daemons[0].target) },
		15*time.Second, 50*time.Millisecond, "the deleted server kept its stream")
	assert.True(t, f.cfg.Pool.IsConnected(f.daemons[1].target), "the other server was cut off")
	assert.True(t, f.daemons[1].lets(f.principal[1]))
}
