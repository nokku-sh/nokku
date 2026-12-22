//go:build integration

package api_test

import (
	"context"
	"maps"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"
	"uuid"

	"connectrpc.com/connect/v2"
	"github.com/jackc/pgx/v5"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/reflect/protoregistry"
	"google.golang.org/protobuf/types/known/timestamppb"

	nokkuv1 "github.com/nokku-sh/nokku/gen/nokku/v1"
	"github.com/nokku-sh/nokku/gen/nokku/v1/nokkuv1connect"

	"github.com/nokku-sh/nokku/core/internal/audit"
	"github.com/nokku-sh/nokku/core/internal/crypto"
	"github.com/nokku-sh/nokku/core/internal/db"
	"github.com/nokku-sh/nokku/core/internal/iam"
)

const (
	signInFlow = "a sign-in flow, it records its own event"
	noAccess   = "changes nobody's access and nothing that gets recorded"
	ownAccess  = "ends only the caller's own way in"
	rowFirst   = "writes its row before the certificate goes out"
	fromDaemon = "a daemon reports what happened already"
)

// unauditedTx are the recorded calls that may go through without their row, each with the reason.
var unauditedTx = map[string]string{
	"AccessRequestService/CancelAccessRequest":   noAccess,
	"AccessRequestService/CreateAccessRequest":   noAccess,
	"AccessViewService/ExportAccessReport":       noAccess,
	"AccountService/RemoveCredential":            ownAccess,
	"AccountService/RemoveSession":               ownAccess,
	"AccountService/RenameCredential":            noAccess,
	"AccountService/RequestEmailChange":          signInFlow,
	"AccountService/UpdateAccount":               noAccess,
	"AuditLogService/ExportAuditLogs":            noAccess,
	"AuditStreamService/CreateAuditStream":       noAccess,
	"AuditStreamService/DeleteAuditStream":       noAccess,
	"AuditStreamService/TestAuditStream":         noAccess,
	"AuditStreamService/UpdateAuditStream":       noAccess,
	"AuthService/CancelEmailChange":              signInFlow,
	"AuthService/ConfirmEmailChange":             signInFlow,
	"AuthService/ConsumeMagicLink":               signInFlow,
	"AuthService/ExchangeWorkloadToken":          signInFlow,
	"AuthService/Logout":                         signInFlow,
	"AuthService/RequestMagicLink":               signInFlow,
	"BillingService/ActivateLicense":             noAccess,
	"CertificateService/SignSSHCertificate":      rowFirst,
	"DaemonControlService/EnrollDaemon":          fromDaemon,
	"DaemonControlService/SignHostCertificate":   rowFirst,
	"DaemonControlService/UnenrollDaemon":        fromDaemon,
	"DaemonControlService/UploadRecording":       fromDaemon,
	"DaemonService/CreateSession":                "the terminal writes the row of its certificate first",
	"InvitationService/AcceptInvitation":         signInFlow,
	"InvitationService/CreateInvitation":         "the mail is out before the invite is stored, accepting it is recorded",
	"ServiceAccountService/UpdateServiceAccount": noAccess,
	"TargetService/RenameTarget":                 noAccess,
	"TargetService/SetTargetEndpoints":           noAccess,
	"TargetService/UpdateTarget":                 noAccess,
	"TeamService/CreateTeam":                     noAccess,
	"TeamService/UpdateTeam":                     noAccess,
	"WorkspaceService/CreateWorkspace":           signInFlow,
	"WorkspaceService/DeleteWorkspace":           "the workspace is gone, and its log with it",
	"WorkspaceService/FindWorkspaces":            noAccess,
	"WorkspaceService/UpdateWorkspace":           noAccess,
}

func try[Req, Res any](ctx context.Context, rpc func(context.Context, *Req) (*Res, error), req *Req) func() error {
	return func() error {
		_, err := rpc(ctx, req)
		return err
	}
}

// Every call that changes who gets in or what gets recorded refuses when the log can't take its row.
func TestAccessChangesNeedTheirAuditRow(t *testing.T) {
	licensed, _ := enterprise(t)
	// This one uses the license for the seat cap too.
	cfg, srv := iamServer(t, licensed, iam.Deps{})
	ctx, ws := t.Context(), testWorkspace.ID
	id := func() *string { return new(uuid.NewV7().String()) }
	owner := seedOwner(t, cfg)
	conn := clientOn(srv, header("Authorization", "Bearer "+sessionFor(t, cfg, owner)))
	person := func() *db.User { return seedUser(t, cfg, ws, nokkuv1.WorkspaceRole_WORKSPACE_ROLE_MEMBER) }

	accounts := nokkuv1connect.NewTargetAccountServiceClient(conn)
	daemons := nokkuv1connect.NewDaemonServiceClient(conn)
	machines := nokkuv1connect.NewServiceAccountServiceClient(conn)
	targets := nokkuv1connect.NewTargetServiceClient(conn)
	teams := nokkuv1connect.NewTeamServiceClient(conn)
	users := nokkuv1connect.NewUserServiceClient(conn)
	requests := nokkuv1connect.NewAccessRequestServiceClient(conn)
	workspaces := nokkuv1connect.NewWorkspaceServiceClient(conn)
	authority := nokkuv1connect.NewCertificateServiceClient(conn)
	joins := nokkuv1connect.NewJoinTokenServiceClient(conn)
	scim := nokkuv1connect.NewSCIMServiceClient(conn)
	sso := nokkuv1connect.NewSSOServiceClient(conn)

	member, off := person(), person()
	leaving := nokkuv1connect.NewAccountServiceClient(
		clientOn(srv, header("Authorization", "Bearer "+sessionFor(t, cfg, person()))))
	target := seedTarget(t, cfg, ws)
	account, err := accounts.AddTargetAccount(ctx, &nokkuv1.AddTargetAccountRequest{
		TargetId: &target, Username: new("deploy"),
	})
	require.NoError(t, err)
	team, err := teams.CreateTeam(ctx, &nokkuv1.CreateTeamRequest{Name: new(uniq("team"))})
	require.NoError(t, err)
	machine, err := machines.CreateServiceAccount(ctx, &nokkuv1.CreateServiceAccountRequest{Name: new(uniq("sa"))})
	require.NoError(t, err)
	saID := machine.GetServiceAccount().Id
	key, err := machines.CreateServiceAccountToken(ctx, &nokkuv1.CreateServiceAccountTokenRequest{
		ServiceAccountId: saID, ExpiresAt: timestamppb.New(time.Now().Add(time.Hour)),
	})
	require.NoError(t, err)
	rule, err := machines.AddServiceAccountFederation(ctx, &nokkuv1.AddServiceAccountFederationRequest{
		ServiceAccountId: saID, Issuer: new("https://ci.example.test"), Claims: map[string]string{"sub": "job"},
	})
	require.NoError(t, err)
	_, pending := enrollTestDaemon(t, cfg, srv, ws, false)
	daemonID := pending.GetTargetId()
	_, err = users.DeactivateUser(ctx, &nokkuv1.DeactivateUserRequest{Id: &off.ID})
	require.NoError(t, err)
	issuer := fakeIssuer(t).URL
	provider := &nokkuv1.PutSSOProviderRequest{
		Id: new(uniq("sso")), Name: new("Lab"), Enabled: new(false), IssuerUrl: &issuer,
		ClientId: new("nokku"), ClientSecret: new("s3cret"),
	}
	_, err = sso.PutSSOProvider(ctx, provider)
	require.NoError(t, err)
	t.Cleanup(func() {
		require.NoError(t, cfg.IAM.DeleteSSOProvider(
			context.WithoutCancel(wsCtx(t)), cfg.Conn.Tenant(), provider.GetId()))
	})
	invited := newMailAddress()
	var asked [2]string
	inWorkspace(t, cfg, ws, func(q *db.Queries) error {
		for i := range asked {
			var err error
			if asked[i], err = q.CreateAccessRequest(ctx, &db.CreateAccessRequestParams{
				RequesterID: person().ID, AccountID: account.GetAccount().GetId(), Duration: time.Hour, Reason: "test",
			}); err != nil {
				return err
			}
		}
		_, hash := crypto.NewToken(crypto.TokenInvite)
		return q.PutInvite(ctx, &db.PutInviteParams{
			TokenHash: hash, Email: invited,
			Role: nokkuv1.WorkspaceRole_WORKSPACE_ROLE_MEMBER, ExpiresAt: time.Now().Add(time.Hour),
		})
	})
	user := &nokkuv1.Subject{Id: &member.ID, Kind: nokkuv1.SubjectKind_SUBJECT_KIND_USER.Enum()}

	calls := map[string]func() error{
		"AccessRequestService/ApproveAccessRequest": try(ctx, requests.ApproveAccessRequest,
			&nokkuv1.ApproveAccessRequestRequest{Id: &asked[0]}),
		"AccessRequestService/DenyAccessRequest": try(ctx, requests.DenyAccessRequest,
			&nokkuv1.DenyAccessRequestRequest{Id: &asked[1]}),
		"AccessRequestService/SetRequestableTags": try(ctx, requests.SetRequestableTags,
			&nokkuv1.SetRequestableTagsRequest{}),
		"AccountService/DeleteAccount": try(ctx, leaving.DeleteAccount, &nokkuv1.DeleteAccountRequest{}),
		"CertificateService/RolloverCertificateAuthority": try(ctx, authority.RolloverCertificateAuthority,
			&nokkuv1.RolloverCertificateAuthorityRequest{}),
		"CertificateService/UpdateCertificateAuthority": try(ctx, authority.UpdateCertificateAuthority,
			masked(&nokkuv1.UpdateCertificateAuthorityRequest{SourceAddress: new("")})),
		"DaemonService/ApproveDaemon": try(ctx, daemons.ApproveDaemon, &nokkuv1.ApproveDaemonRequest{Id: &daemonID}),
		"DaemonService/SetDaemonSafeguards": try(ctx, daemons.SetDaemonSafeguards,
			&nokkuv1.SetDaemonSafeguardsRequest{Id: &daemonID, RecordSessions: new(false)}),
		"DaemonService/UpdateDaemon": try(ctx, daemons.UpdateDaemon, masked(&nokkuv1.UpdateDaemonRequest{
			Id: &daemonID, Config: &nokkuv1.DaemonConfig{GatewayPorts: new(false)},
		})),
		"InvitationService/DeleteInvitation": try(ctx, nokkuv1connect.NewInvitationServiceClient(conn).DeleteInvitation,
			&nokkuv1.DeleteInvitationRequest{Email: &invited}),
		"JoinTokenService/CreateJoinToken": try(ctx, joins.CreateJoinToken, &nokkuv1.CreateJoinTokenRequest{}),
		"JoinTokenService/DeleteJoinToken": try(ctx, joins.DeleteJoinToken,
			&nokkuv1.DeleteJoinTokenRequest{Id: id()}),
		"RecordingService/DeleteRecording": try(ctx, nokkuv1connect.NewRecordingServiceClient(conn).DeleteRecording,
			&nokkuv1.DeleteRecordingRequest{Id: id()}),
		"SCIMService/CreateSCIMToken": try(ctx, scim.CreateSCIMToken,
			&nokkuv1.CreateSCIMTokenRequest{Label: new("okta")}),
		"SCIMService/DeleteSCIMToken": try(ctx, scim.DeleteSCIMToken, &nokkuv1.DeleteSCIMTokenRequest{Id: id()}),
		"SSOService/PutSSOProvider":   try(ctx, sso.PutSSOProvider, provider),
		"SSOService/DeleteSSOProvider": try(ctx, sso.DeleteSSOProvider,
			&nokkuv1.DeleteSSOProviderRequest{Id: provider.Id}),
		"ServiceAccountService/AddServiceAccountFederation": try(ctx, machines.AddServiceAccountFederation,
			&nokkuv1.AddServiceAccountFederationRequest{
				ServiceAccountId: saID,
				Issuer:           new("https://ci.example.test"),
				Claims:           map[string]string{"sub": "other"},
			}),
		"ServiceAccountService/RemoveServiceAccountFederation": try(ctx, machines.RemoveServiceAccountFederation,
			&nokkuv1.RemoveServiceAccountFederationRequest{
				ServiceAccountId: saID, Id: rule.GetFederation().Id,
			}),
		"ServiceAccountService/CreateServiceAccount": try(ctx, machines.CreateServiceAccount,
			&nokkuv1.CreateServiceAccountRequest{Name: new(uniq("sa"))}),
		"ServiceAccountService/CreateServiceAccountToken": try(ctx, machines.CreateServiceAccountToken,
			&nokkuv1.CreateServiceAccountTokenRequest{
				ServiceAccountId: saID, ExpiresAt: timestamppb.New(time.Now().Add(time.Hour)),
			}),
		"ServiceAccountService/RevokeServiceAccountToken": try(ctx, machines.RevokeServiceAccountToken,
			&nokkuv1.RevokeServiceAccountTokenRequest{
				ServiceAccountId: saID, Id: key.GetToken().Id,
			}),
		"ServiceAccountService/SetServiceAccountLimits": try(ctx, machines.SetServiceAccountLimits,
			&nokkuv1.SetServiceAccountLimitsRequest{Id: saID, ForceCommand: new("uptime")}),
		"ServiceAccountService/SetServiceAccountRole": try(ctx, machines.SetServiceAccountRole,
			&nokkuv1.SetServiceAccountRoleRequest{
				Id: saID, Role: nokkuv1.WorkspaceRole_WORKSPACE_ROLE_EDITOR.Enum(),
			}),
		"ServiceAccountService/DeleteServiceAccount": try(ctx, machines.DeleteServiceAccount,
			&nokkuv1.DeleteServiceAccountRequest{Id: saID}),
		"TargetAccountService/Grant": try(ctx, accounts.Grant, &nokkuv1.GrantRequest{Grant: &nokkuv1.GrantSpec{
			Subjects: []*nokkuv1.Subject{user}, Username: new("deploy"), TargetIds: []string{target},
		}}),
		"TargetAccountService/Revoke": try(ctx, accounts.Revoke, &nokkuv1.RevokeRequest{
			Revoke: &nokkuv1.RevokeSpec{Subject: user, AllTargets: new(true)},
		}),
		"TargetAccountService/AddTargetAccount": try(ctx, accounts.AddTargetAccount,
			&nokkuv1.AddTargetAccountRequest{TargetId: &target, Username: new("backup")}),
		"TargetAccountService/RemoveTargetAccount": try(ctx, accounts.RemoveTargetAccount,
			&nokkuv1.RemoveTargetAccountRequest{Id: account.GetAccount().Id}),
		"TargetService/CreateTarget": try(ctx, targets.CreateTarget, &nokkuv1.CreateTargetRequest{
			Name:   new(uniq("web")),
			Grants: []*nokkuv1.JoinTokenGrant{{Username: new("root"), Subjects: []*nokkuv1.Subject{user}}},
		}),
		"TargetService/DeleteTarget": try(ctx, targets.DeleteTarget, &nokkuv1.DeleteTargetRequest{Id: &target}),
		"TargetService/ForgetHostKey": try(ctx, targets.ForgetHostKey,
			&nokkuv1.ForgetHostKeyRequest{TargetId: &target}),
		"TeamService/AddTeamMember": try(ctx, teams.AddTeamMember,
			&nokkuv1.AddTeamMemberRequest{TeamId: team.GetTeam().Id, UserId: &member.ID}),
		"TeamService/RemoveTeamMember": try(ctx, teams.RemoveTeamMember,
			&nokkuv1.RemoveTeamMemberRequest{TeamId: team.GetTeam().Id, UserId: &member.ID}),
		"TeamService/OpenTeamToSCIM": try(ctx, teams.OpenTeamToSCIM,
			&nokkuv1.OpenTeamToSCIMRequest{Id: team.GetTeam().Id}),
		"TeamService/CloseTeamToSCIM": try(ctx, teams.CloseTeamToSCIM,
			&nokkuv1.CloseTeamToSCIMRequest{Id: team.GetTeam().Id}),
		"TeamService/DeleteTeam": try(ctx, teams.DeleteTeam, &nokkuv1.DeleteTeamRequest{Id: team.GetTeam().Id}),
		"UserService/ClearUserIdentities": try(ctx, users.ClearUserIdentities,
			&nokkuv1.ClearUserIdentitiesRequest{Id: &member.ID}),
		"UserService/DeactivateUser": try(ctx, users.DeactivateUser, &nokkuv1.DeactivateUserRequest{Id: &member.ID}),
		"UserService/ReactivateUser": try(ctx, users.ReactivateUser, &nokkuv1.ReactivateUserRequest{Id: &off.ID}),
		"UserService/SetUserRole": try(ctx, users.SetUserRole, &nokkuv1.SetUserRoleRequest{
			Id: &member.ID, Role: nokkuv1.WorkspaceRole_WORKSPACE_ROLE_ADMIN.Enum(),
		}),
		"UserService/TransferOwnership": try(ctx, users.TransferOwnership,
			&nokkuv1.TransferOwnershipRequest{NewOwnerId: &member.ID}),
		"UserService/DeleteUser": try(ctx, users.DeleteUser, &nokkuv1.DeleteUserRequest{Id: &member.ID}),
		"WorkspaceService/SetEnforceSSO": try(ctx, workspaces.SetEnforceSSO,
			&nokkuv1.SetEnforceSSORequest{EnforceSso: new(false)}),
		"WorkspaceService/SetDefaultSafeguards": try(ctx, workspaces.SetDefaultSafeguards,
			&nokkuv1.SetDefaultSafeguardsRequest{}),
		"WorkspaceService/UpdateDaemonDefaults": try(ctx, workspaces.UpdateDaemonDefaults,
			masked(&nokkuv1.UpdateDaemonDefaultsRequest{
				DefaultDaemonConfig: &nokkuv1.DaemonConfig{GatewayPorts: new(false)},
			})),
	}
	// It takes an nk session and the current CA key, TestNKSync has the whole flow.
	covered := append(slices.Collect(maps.Keys(calls)), "TargetService/SyncTargetUsers")
	covered = append(covered, slices.Collect(maps.Keys(unauditedTx))...)
	assert.ElementsMatch(t, recordedCalls(), covered,
		"a recorded call is missing here. Run it through Audit.Tx and add it, or say in unauditedTx why not")

	blockAuditWrites(t)
	for _, name := range slices.Sorted(maps.Keys(calls)) {
		err := calls[name]()
		assert.Equal(t, connect.CodeInternal, connect.CodeOf(err), "%s without its row, got %v", name, err)
	}

	inWorkspace(t, cfg, ws, func(q *db.Queries) error {
		grants, err := q.ListGrantEnds(ctx, &db.ListGrantEndsParams{
			AccountIds: []string{account.GetAccount().GetId()}, SubjectID: member.ID,
		})
		assert.Empty(t, grants, "the grant stayed without its row")
		return err
	})
}

func recordedCalls() (names []string) {
	protoregistry.GlobalFiles.RangeFilesByPackage("nokku.v1", func(fd protoreflect.FileDescriptor) bool {
		for i := range fd.Services().Len() {
			svc := fd.Services().Get(i)
			for j := range svc.Methods().Len() {
				if m := svc.Methods().Get(j); audit.Records(m) {
					names = append(names, string(svc.Name())+"/"+string(m.Name()))
				}
			}
		}
		return true
	})
	return names
}

func TestSCIMChangesNeedTheirAuditRow(t *testing.T) {
	licensed, _ := enterprise(t)
	// This one uses the license for the seat cap too.
	cfg, srv := iamServer(t, licensed, iam.Deps{})
	owner := clientOn(srv, header("Authorization", "Bearer "+sessionFor(t, cfg, seedOwner(t, cfg))))
	token, err := nokkuv1connect.NewSCIMServiceClient(owner).
		CreateSCIMToken(t.Context(), &nokkuv1.CreateSCIMTokenRequest{Label: new("okta")})
	require.NoError(t, err)
	push := func(method, path, body string) int {
		req, err := http.NewRequestWithContext(t.Context(), method, srv.URL+"/scim/v2"+path, strings.NewReader(body))
		require.NoError(t, err)
		req.Header.Set("Authorization", "Bearer "+token.GetToken())
		req.Header.Set("Content-Type", "application/scim+json")
		res, err := srv.Client().Do(req)
		require.NoError(t, err)
		require.NoError(t, res.Body.Close())
		return res.StatusCode
	}
	member := seedUser(t, cfg, testWorkspace.ID, nokkuv1.WorkspaceRole_WORKSPACE_ROLE_MEMBER)
	off := `{"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
		"Operations":[{"op":"replace","path":"active","value":false}]}`
	group := `{"schemas":["urn:ietf:params:scim:schemas:core:2.0:Group"],"displayName":"` + uniq("group") + `",
		"members":[{"value":"` + member.ID + `"}]}`

	restore := blockAuditWrites(t)
	assert.Equal(t, http.StatusInternalServerError, push(http.MethodPatch, "/Users/"+member.ID, off))
	assert.Equal(t, http.StatusInternalServerError, push(http.MethodPost, "/Groups", group))
	inWorkspace(t, cfg, testWorkspace.ID, func(q *db.Queries) error {
		u, err := q.GetUser(t.Context(), member.ID)
		require.NoError(t, err)
		assert.True(t, u.Active, "switched off without a row")
		joined, err := q.ListTeamsForUser(t.Context(), member.ID)
		assert.Empty(t, joined, "joined a team without a row")
		return err
	})
	restore()
	assert.Equal(t, http.StatusOK, push(http.MethodPatch, "/Users/"+member.ID, off))
	assert.Equal(t, http.StatusCreated, push(http.MethodPost, "/Groups", group))
}

// The change is undone and the log says so once, with the failure.
func TestFailedCommitLeavesOneFailedRow(t *testing.T) {
	cfg, srv := newTestAPI(t)
	teams := nokkuv1connect.NewTeamServiceClient(clientOn(srv, header("Authorization",
		"Bearer "+seedMember(t, cfg, testWorkspace.ID, nokkuv1.WorkspaceRole_WORKSPACE_ROLE_ADMIN))))
	team, err := teams.CreateTeam(t.Context(), &nokkuv1.CreateTeamRequest{Name: new(uniq("team"))})
	require.NoError(t, err)
	teamID := team.GetTeam().GetId()

	pg, err := pgx.Connect(t.Context(), "")
	require.NoError(t, err)
	t.Cleanup(func() {
		ctx := context.WithoutCancel(t.Context())
		_, err := pg.Exec(ctx, "DROP FUNCTION IF EXISTS fail_commit CASCADE")
		assert.NoError(t, err)
		_ = pg.Close(ctx)
	})
	_, err = pg.Exec(t.Context(), `
		CREATE FUNCTION fail_commit () RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE 'no commit'; END $$;
		CREATE CONSTRAINT TRIGGER fail_commit AFTER DELETE ON teams DEFERRABLE INITIALLY DEFERRED
		FOR EACH ROW EXECUTE FUNCTION fail_commit ()`)
	require.NoError(t, err)

	_, err = teams.DeleteTeam(t.Context(), &nokkuv1.DeleteTeamRequest{Id: &teamID})
	require.Equal(t, connect.CodeInternal, connect.CodeOf(err), "got %v", err)
	_, err = teams.GetTeam(t.Context(), &nokkuv1.GetTeamRequest{Id: &teamID})
	require.NoError(t, err, "the team is gone")

	var results []bool
	inWorkspace(t, cfg, testWorkspace.ID, func(q *db.Queries) error {
		rows, err := q.ListAuditLogs(t.Context(), &db.ListAuditLogsParams{
			Actions: []string{"DeleteTeam"}, Target: &teamID, Limit: 1000,
		})
		for _, r := range rows {
			results = append(results, r.Ok)
		}
		return err
	})
	assert.Equal(t, []bool{false}, results, "want one row, for the failure")
}
