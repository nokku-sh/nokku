//go:build integration

package api_test

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"
	"uuid"

	"connectrpc.com/connect/v2"
	"connectrpc.com/connect/v2/connectproto"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/types/known/timestamppb"

	nokkuv1 "github.com/nokku-sh/nokku/gen/nokku/v1"
	"github.com/nokku-sh/nokku/gen/nokku/v1/nokkuv1connect"

	"github.com/nokku-sh/nokku/core/internal/actor"
	"github.com/nokku-sh/nokku/core/internal/db"
)

// oldSignIn is past the ten minutes RequireRecentSignIn allows.
const oldSignIn = 11 * time.Minute

// Which routes that add a way in or move ownership refuse old sessions and nk.
func TestFreshSignInMatrix(t *testing.T) {
	// SCIM is a paid feature, so this runs on an Enterprise license.
	base, _ := enterprise(t)
	cfg, srv, _ := mailServer(t, base)
	ws := testWorkspace.ID
	member := seedUser(t, cfg, ws, nokkuv1.WorkspaceRole_WORKSPACE_ROLE_MEMBER)
	admin := seedUser(t, cfg, ws, nokkuv1.WorkspaceRole_WORKSPACE_ROLE_ADMIN)
	owner := seedOwner(t, cfg)
	// SetEnforceSSO writes the shared workspace, which other tests read field by field.
	var original *db.Workspace
	inWorkspace(t, cfg, ws, func(q *db.Queries) (err error) {
		original, err = q.GetWorkspace(t.Context())
		return err
	})
	t.Cleanup(func() { restoreWorkspace(context.WithoutCancel(t.Context()), t, cfg, original) })

	rpc := func(s login) *connect.Client {
		return clientOn(srv, signedIn(t, cfg, s))
	}
	refusedRPC := func(err error) (string, bool) {
		code := connect.CodeOf(err)
		return rpcAnswer(
				err,
			), err != nil &&
				(code == connect.CodeUnauthenticated || code == connect.CodePermissionDenied)
	}

	providerID := uniq("link")
	issuer := fakeIssuer(t).URL + "/" + providerID
	provider := &nokkuv1.PutSSOProviderRequest{
		Id: &providerID, Name: new("Link"), Enabled: new(true), IssuerUrl: &issuer,
		ClientId: new("nokku"), ClientSecret: new("s3cret"),
	}
	_, err := nokkuv1connect.NewSSOServiceClient(rpc(browserSession(t, cfg, owner, 0))).
		PutSSOProvider(t.Context(), provider)
	require.NoError(t, err)
	// The workspace is shared, the login page of later tests must not offer it.
	t.Cleanup(func() {
		ctx := actor.WithWorkspace(context.WithoutCancel(t.Context()), testWorkspace)
		require.NoError(t, cfg.IAM.DeleteSSOProvider(ctx, cfg.Conn.Tenant(), providerID))
	})
	sa, err := nokkuv1connect.NewServiceAccountServiceClient(rpc(browserSession(t, cfg, admin, 0))).
		CreateServiceAccount(t.Context(), &nokkuv1.CreateServiceAccountRequest{Name: new(uniq("sa"))})
	require.NoError(t, err)

	type route struct {
		name    string
		subject *db.User
		probe   func(s login) (string, bool)
	}
	routes := []route{
		{"POST /passkey/register/begin", member, func(s login) (string, bool) {
			r := send(t, srv, http.MethodPost, "/passkey/register/begin", nil, withCookie(s.token))
			return r.String(), r.status == http.StatusUnauthorized || r.status == http.StatusForbidden
		}},
		{"GET /oidc/link", member, func(s login) (string, bool) {
			path := "/oidc/link?" + url.Values{"provider": {providerID}}.Encode()
			r := send(t, srv, http.MethodGet, path, nil, func(h http.Header) {
				withCookie(s.token)(h)
				h.Set("Sec-Fetch-Site", "same-origin")
			})
			if strings.HasPrefix(r.location, issuer+"/authorize?") {
				return r.String() + " to the provider", false
			}
			if r.location == "" {
				return r.String(), r.status == http.StatusUnauthorized || r.status == http.StatusForbidden
			}
			return r.String() + " to " + r.location, strings.Contains(r.location, "error=")
		}},
		{"POST /auth/device/verify", member, func(s login) (string, bool) {
			grant := startDevice(t, srv)
			r := send(t, srv, http.MethodPost, "/auth/device/verify",
				url.Values{"user_code": {grant.UserCode}}, withCookie(s.token))
			return r.String(), r.status == http.StatusUnauthorized || r.status == http.StatusForbidden
		}},
		// No daemon has this id, a call past the fresh check answers not_found.
		{"DaemonService.CreateSession", member, func(s login) (string, bool) {
			_, err := nokkuv1connect.NewDaemonServiceClient(rpc(s)).CreateSession(t.Context(),
				&nokkuv1.CreateSessionRequest{DaemonId: new(uuid.NewV7().String()), Username: new("root")})
			return refusedRPC(err)
		}},
		{"AccountService.RequestEmailChange", member, func(s login) (string, bool) {
			_, err := nokkuv1connect.NewAccountServiceClient(rpc(s)).RequestEmailChange(t.Context(),
				&nokkuv1.RequestEmailChangeRequest{NewEmail: new(newMailAddress())})
			return refusedRPC(err)
		}},
		{"InvitationService.CreateInvitation", admin, func(s login) (string, bool) {
			_, err := nokkuv1connect.NewInvitationServiceClient(rpc(s)).CreateInvitation(t.Context(),
				&nokkuv1.CreateInvitationRequest{Email: new(newMailAddress())})
			return refusedRPC(err)
		}},
		{"CertificateService.RolloverCertificateAuthority", admin, func(s login) (string, bool) {
			_, err := nokkuv1connect.NewCertificateServiceClient(rpc(s)).RolloverCertificateAuthority(t.Context(),
				&nokkuv1.RolloverCertificateAuthorityRequest{})
			return refusedRPC(err)
		}},
		{"CertificateService.UpdateCertificateAuthority", admin, func(s login) (string, bool) {
			_, err := nokkuv1connect.NewCertificateServiceClient(rpc(s)).UpdateCertificateAuthority(t.Context(),
				masked(&nokkuv1.UpdateCertificateAuthorityRequest{SourceAddress: new("")}))
			return refusedRPC(err)
		}},
		{"ServiceAccountService.SetServiceAccountLimits", admin, func(s login) (string, bool) {
			_, err := nokkuv1connect.NewServiceAccountServiceClient(rpc(s)).SetServiceAccountLimits(t.Context(),
				&nokkuv1.SetServiceAccountLimitsRequest{Id: sa.GetServiceAccount().Id, ForceCommand: new("")})
			return refusedRPC(err)
		}},
		{"ServiceAccountService.SetServiceAccountRole", admin, func(s login) (string, bool) {
			_, err := nokkuv1connect.NewServiceAccountServiceClient(rpc(s)).SetServiceAccountRole(t.Context(),
				&nokkuv1.SetServiceAccountRoleRequest{
					Id: sa.GetServiceAccount().Id, Role: nokkuv1.WorkspaceRole_WORKSPACE_ROLE_MEMBER.Enum(),
				})
			return refusedRPC(err)
		}},
		// No user has these ids, a call past the fresh check answers not_found.
		{"WorkspaceService.UpdateUserRole", admin, func(s login) (string, bool) {
			_, err := nokkuv1connect.NewUserServiceClient(rpc(s)).SetUserRole(t.Context(),
				&nokkuv1.SetUserRoleRequest{
					Id: new(uuid.NewV7().String()), Role: nokkuv1.WorkspaceRole_WORKSPACE_ROLE_ADMIN.Enum(),
				})
			return refusedRPC(err)
		}},
		{"WorkspaceService.ReactivateUser", admin, func(s login) (string, bool) {
			_, err := nokkuv1connect.NewUserServiceClient(rpc(s)).ReactivateUser(t.Context(),
				&nokkuv1.ReactivateUserRequest{Id: new(uuid.NewV7().String())})
			return refusedRPC(err)
		}},
		{"DaemonService.SetDaemonSafeguards", admin, func(s login) (string, bool) {
			_, err := nokkuv1connect.NewDaemonServiceClient(rpc(s)).SetDaemonSafeguards(t.Context(),
				&nokkuv1.SetDaemonSafeguardsRequest{Id: new(uuid.NewV7().String()), RecordSessions: new(false)})
			return refusedRPC(err)
		}},
		// An empty request changes nothing in the shared workspace.
		{"WorkspaceService.SetDefaultSafeguards", admin, func(s login) (string, bool) {
			_, err := nokkuv1connect.NewWorkspaceServiceClient(rpc(s)).SetDefaultSafeguards(t.Context(),
				&nokkuv1.SetDefaultSafeguardsRequest{})
			return refusedRPC(err)
		}},
		{"WorkspaceService.SetEnforceSSO off", owner, func(s login) (string, bool) {
			_, err := nokkuv1connect.NewWorkspaceServiceClient(rpc(s)).SetEnforceSSO(t.Context(),
				&nokkuv1.SetEnforceSSORequest{EnforceSso: new(false)})
			return refusedRPC(err)
		}},
		{"WorkspaceService.DeleteUser", admin, func(s login) (string, bool) {
			_, err := nokkuv1connect.NewUserServiceClient(rpc(s)).DeleteUser(t.Context(),
				&nokkuv1.DeleteUserRequest{Id: new(uuid.NewV7().String())})
			return refusedRPC(err)
		}},
		{"TeamService.OpenTeamToSCIM", admin, func(s login) (string, bool) {
			_, err := nokkuv1connect.NewTeamServiceClient(rpc(s)).OpenTeamToSCIM(t.Context(),
				&nokkuv1.OpenTeamToSCIMRequest{Id: new(uuid.NewV7().String())})
			return refusedRPC(err)
		}},
		{"JoinTokenService.CreateJoinToken", admin, func(s login) (string, bool) {
			_, err := nokkuv1connect.NewJoinTokenServiceClient(rpc(s)).CreateJoinToken(t.Context(),
				&nokkuv1.CreateJoinTokenRequest{})
			return refusedRPC(err)
		}},
		{"ServiceAccountService.CreateServiceAccountToken", admin, func(s login) (string, bool) {
			_, err := nokkuv1connect.NewServiceAccountServiceClient(rpc(s)).CreateServiceAccountToken(t.Context(),
				&nokkuv1.CreateServiceAccountTokenRequest{
					ServiceAccountId: new(sa.GetServiceAccount().GetId()),
					ExpiresAt:        timestamppb.New(time.Now().Add(time.Hour)),
				})
			return refusedRPC(err)
		}},
		{"ServiceAccountService.AddServiceAccountFederation", admin, func(s login) (string, bool) {
			_, err := nokkuv1connect.NewServiceAccountServiceClient(rpc(s)).AddServiceAccountFederation(t.Context(),
				&nokkuv1.AddServiceAccountFederationRequest{
					ServiceAccountId: new(sa.GetServiceAccount().GetId()),
					Issuer:           new("https://ci.example.test"),
					Claims:           map[string]string{"sub": "job"},
				})
			return refusedRPC(err)
		}},
		// No rule has this id, a call past the fresh check answers not_found.
		{"ServiceAccountService.RemoveServiceAccountFederation", admin, func(s login) (string, bool) {
			_, err := nokkuv1connect.NewServiceAccountServiceClient(rpc(s)).RemoveServiceAccountFederation(t.Context(),
				&nokkuv1.RemoveServiceAccountFederationRequest{
					ServiceAccountId: new(sa.GetServiceAccount().GetId()),
					Id:               new(uuid.NewV7().String()),
				})
			return refusedRPC(err)
		}},
		{"SCIMService.CreateSCIMToken", owner, func(s login) (string, bool) {
			_, err := nokkuv1connect.NewSCIMServiceClient(rpc(s)).CreateSCIMToken(t.Context(),
				&nokkuv1.CreateSCIMTokenRequest{Label: new("idp")})
			return refusedRPC(err)
		}},
		// No server has this id, a call past the fresh check answers not_found.
		{"TargetService.SetTargetEndpoints", admin, func(s login) (string, bool) {
			_, err := nokkuv1connect.NewTargetServiceClient(rpc(s)).SetTargetEndpoints(t.Context(),
				&nokkuv1.SetTargetEndpointsRequest{Id: new(uuid.NewV7().String()), Endpoints: []string{"10.0.0.9:22"}})
			return refusedRPC(err)
		}},
		{"TargetService.RenameTarget", admin, func(s login) (string, bool) {
			_, err := nokkuv1connect.NewTargetServiceClient(rpc(s)).RenameTarget(t.Context(),
				&nokkuv1.RenameTargetRequest{Id: new(uuid.NewV7().String()), Name: new(uniq("renamed"))})
			return refusedRPC(err)
		}},
		// nk passes the fresh check and answers for the server itself, it deletes only what its person added.
		{"TargetService.DeleteTarget", admin, func(s login) (string, bool) {
			_, err := nokkuv1connect.NewTargetServiceClient(rpc(s)).DeleteTarget(t.Context(),
				&nokkuv1.DeleteTargetRequest{Id: new(uuid.NewV7().String())})
			return refusedRPC(err)
		}},
		{"TargetService.ForgetHostKey", admin, func(s login) (string, bool) {
			_, err := nokkuv1connect.NewTargetServiceClient(rpc(s)).ForgetHostKey(t.Context(),
				&nokkuv1.ForgetHostKeyRequest{TargetId: new(uuid.NewV7().String())})
			return refusedRPC(err)
		}},
		{"SSOService.PutSSOProvider", owner, func(s login) (string, bool) {
			_, err := nokkuv1connect.NewSSOServiceClient(rpc(s)).PutSSOProvider(t.Context(), provider)
			return refusedRPC(err)
		}},
		// The shared owner stays, an unknown new owner answers not_found.
		{"WorkspaceService.TransferOwnership", owner, func(s login) (string, bool) {
			_, err := nokkuv1connect.NewUserServiceClient(rpc(s)).TransferOwnership(t.Context(),
				&nokkuv1.TransferOwnershipRequest{NewOwnerId: new(uuid.NewV7().String())})
			return refusedRPC(err)
		}},
	}
	// Hosted, this deletes the shared workspace. See TestHostedDeleteWorkspace.
	if !hosted {
		routes = append(routes, route{"WorkspaceService.DeleteWorkspace", owner, func(s login) (string, bool) {
			_, err := nokkuv1connect.NewWorkspaceServiceClient(rpc(s)).DeleteWorkspace(t.Context(),
				&nokkuv1.DeleteWorkspaceRequest{})
			return refusedRPC(err)
		}})
	}

	terminals := map[string]login{}
	terminal := func(u *db.User) login {
		if s, ok := terminals[u.ID]; ok {
			return s
		}
		terminals[u.ID] = deviceLogin(t, cfg, srv, u)
		return terminals[u.ID]
	}
	lines := []string{
		"# route | session | session check | answer | session after",
		"# browser sessions are the nokku_session cookie. cli is a device flow session of nk: as the cookie on",
		"# plain HTTP routes, as Authorization: DPoP with a proof on RPCs. old is signed in 11m ago.",
	}
	for _, r := range routes {
		for _, c := range []struct {
			name string
			s    login
		}{
			{"browser fresh", browserSession(t, cfg, r.subject, 0)},
			{"browser old", browserSession(t, cfg, r.subject, oldSignIn)},
			{"cli", terminal(r.subject)},
		} {
			answer, refused := r.probe(c.s)
			verdict := "accepted"
			if refused {
				verdict = "refused"
			}
			lines = append(lines, strings.Join(
				[]string{r.name, c.name, verdict, answer, sessionAfter(t, cfg, c.s.token)}, " | ",
			))
		}
	}
	assertGolden(t, hostedGolden("fresh_signin.golden"), lines)
}

// notFresh is the refusal the web app answers with a step-up in place.
func notFresh(t *testing.T, err error, what string) {
	t.Helper()
	denied(t, err, what)
	refused, ok := errors.AsType[*connect.Error](err)
	require.True(t, ok, "%s: %v", what, err)
	asks := slices.ContainsFunc(refused.Details(), func(d *connect.ErrorDetail) bool {
		msg, err := connectproto.UnmarshalErrorDetail(d)
		_, fresh := msg.(*nokkuv1.FreshSignInRequired)
		return err == nil && fresh
	})
	assert.True(t, asks, "%s: the refusal does not ask for a fresh sign-in", what)
}

// The web app asks for a new sign-in by fresh_for, it must match the check.
func TestSessionsSayHowLongTheyStayFresh(t *testing.T) {
	base, _ := enterprise(t)
	cfg, srv, _ := mailServer(t, base)
	owner := seedOwner(t, cfg)
	freshFor := func(s login) time.Duration {
		t.Helper()
		client := nokkuv1connect.NewAccountServiceClient(
			clientOn(srv, signedIn(t, cfg, s)),
		)
		res, err := client.ListAccountSessions(t.Context(), &nokkuv1.ListAccountSessionsRequest{})
		require.NoError(t, err)
		sessions := res.GetSessions()
		i := slices.IndexFunc(sessions, func(s *nokkuv1.AccountSession) bool { return s.GetCurrent() })
		require.NotEqual(t, -1, i, "the list has no current session")
		return sessions[i].GetFreshFor().AsDuration()
	}

	fresh := freshFor(browserSession(t, cfg, owner, 0))
	assert.Greater(t, fresh, 9*time.Minute)
	assert.LessOrEqual(t, fresh, 10*time.Minute)
	assert.Zero(t, freshFor(browserSession(t, cfg, owner, oldSignIn)))

	nk := nokkuv1connect.NewAccountServiceClient(clientOn(srv, signedIn(t, cfg, deviceLogin(t, cfg, srv, owner))))
	_, err := nk.ListAccountSessions(t.Context(), &nokkuv1.ListAccountSessionsRequest{})
	assert.Equal(t, connect.CodePermissionDenied, connect.CodeOf(err), "nk reached a call it never makes: %v", err)
}

// Deleting an account is for good, so an old browser session may not delete even its own.
func TestAnOldSessionDeletesNoAccount(t *testing.T) {
	cfg, srv := newTestAPI(t)
	member := seedUser(t, cfg, testWorkspace.ID, nokkuv1.WorkspaceRole_WORKSPACE_ROLE_MEMBER)
	old := nokkuv1connect.NewAccountServiceClient(
		clientOn(srv, signedIn(t, cfg, browserSession(t, cfg, member, oldSignIn))),
	)
	_, err := old.DeleteAccount(t.Context(), &nokkuv1.DeleteAccountRequest{})
	notFresh(t, err, "an old session deleted its account")

	fresh := nokkuv1connect.NewAccountServiceClient(clientOn(srv, signedIn(t, cfg, browserSession(t, cfg, member, 0))))
	_, err = fresh.DeleteAccount(t.Context(), &nokkuv1.DeleteAccountRequest{})
	require.NoError(t, err, "a fresh session could not delete its own account")
}
