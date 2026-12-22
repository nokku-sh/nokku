//go:build integration

package iam_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	nokkuv1 "github.com/nokku-sh/nokku/gen/nokku/v1"

	"github.com/jackc/pgx/v5"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/nokku-sh/nokku/core/internal/actor"
	"github.com/nokku-sh/nokku/core/internal/db"
	"github.com/nokku-sh/nokku/core/internal/iam"
	"github.com/nokku-sh/nokku/core/internal/ssh"
)

const (
	terminalAgent    = "nk/1.0.0 (linux/amd64)"
	deviceSessionTTL = 30 * 24 * time.Hour
)

type deviceGrantJSON struct {
	DeviceCode string `json:"device_code"`
	UserCode   string `json:"user_code"`
}

// devicePost sends a device flow form on the workspace's host, as u when given.
func devicePost(
	ws actor.Workspace,
	handler http.HandlerFunc,
	path, remote string,
	form url.Values,
	u *db.User,
) *httptest.ResponseRecorder {
	r := httptest.NewRequest(http.MethodPost, path, strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.Header.Set("User-Agent", terminalAgent)
	r.RemoteAddr = remote
	ctx := anon(r.Context(), ws)
	if u != nil {
		ctx = iam.ContextWithToken(as(ctx, ws, u), db.AccessToken{Method: string(iam.MethodPasskey)})
	}
	w := httptest.NewRecorder()
	handler(w, r.WithContext(ctx))
	return w
}

func beginDevice(t *testing.T, e *testEnv, ws actor.Workspace) deviceGrantJSON {
	t.Helper()
	var grant deviceGrantJSON
	begun := devicePost(ws, e.svc.Device.Begin, "/auth/device", "198.51.100.9:6000", nil, nil)
	require.Equal(t, http.StatusOK, begun.Code)
	require.NoError(t, json.Unmarshal(begun.Body.Bytes(), &grant))
	return grant
}

func pollDevice(
	t *testing.T,
	e *testEnv,
	ws actor.Workspace,
	grant deviceGrantJSON,
	key *ecdsa.PrivateKey,
) *httptest.ResponseRecorder {
	t.Helper()
	const pollPath = "/auth/device/token"
	form := url.Values{
		"device_code":    {grant.DeviceCode},
		"ssh_public_key": {sshKeyOf(t, key)},
	}
	poll := httptest.NewRequest(http.MethodPost, pollPath, strings.NewReader(form.Encode()))
	poll.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	poll.Header.Set("User-Agent", terminalAgent)
	poll.Header.Set("DPoP", signProof(t, key, testBaseURL+pollPath, "", e.svc.DPoP.CurrentNonce(), time.Now()))
	poll.RemoteAddr = "198.51.100.9:6000"
	polled := httptest.NewRecorder()
	// The server puts these on the context of every request.
	ctx := actor.ContextWithRequestMeta(
		anon(poll.Context(), ws),
		actor.RequestMeta{Header: poll.Header, RemoteAddr: poll.RemoteAddr},
	)
	e.svc.Device.Poll(polled, poll.WithContext(ctx))
	return polled
}

// terminalSignIn logs u in from key's machine and returns the session length.
func terminalSignIn(t *testing.T, e *testEnv, ws actor.Workspace, u *db.User, key *ecdsa.PrivateKey) time.Duration {
	t.Helper()
	grant := beginDevice(t, e, ws)
	approved := devicePost(
		ws, e.svc.Device.Verify, "/auth/device/verify", "192.0.2.1:1", url.Values{"user_code": {grant.UserCode}}, u,
	)
	require.Equal(t, http.StatusOK, approved.Code)

	polled := pollDevice(t, e, ws, grant, key)
	require.Equal(t, http.StatusOK, polled.Code, polled.Body.String())
	var token struct {
		ExpiresIn int `json:"expires_in"`
	}
	require.NoError(t, json.Unmarshal(polled.Body.Bytes(), &token))
	return time.Duration(token.ExpiresIn) * time.Second
}

// The approver sees who asked for the code. That gives a phished code away.
func TestDeviceFlowShowsRequester(t *testing.T) {
	e := newTestEnv(t)
	o := e.org(t)
	info := func(userCode string) (int, map[string]any) {
		t.Helper()
		w := httptest.NewRecorder()
		r := httptest.NewRequest(http.MethodGet, "/auth/device/info?user_code="+userCode, nil)
		e.svc.Device.Info(w, r.WithContext(anon(r.Context(), o.ws)))
		var body map[string]any
		if w.Code == http.StatusOK {
			require.NoError(t, json.Unmarshal(w.Body.Bytes(), &body))
		}
		return w.Code, body
	}

	begun := devicePost(o.ws, e.svc.Device.Begin, "/auth/device", "203.0.113.7:5000", nil, nil)
	require.Equal(t, http.StatusOK, begun.Code)
	var grant struct {
		UserCode        string `json:"user_code"`
		VerificationURI string `json:"verification_uri"`
	}
	require.NoError(t, json.Unmarshal(begun.Body.Bytes(), &grant))
	assert.Equal(t, testBaseURL+"/device", grant.VerificationURI)

	status, requester := info(strings.ToLower(grant.UserCode))
	require.Equal(t, http.StatusOK, status)
	assert.Equal(t, map[string]any{"ip": "203.0.113.7", "user_agent": terminalAgent, "loopback": false}, requester)
	status, _ = info("BCDF-GHJK")
	assert.Equal(t, http.StatusNotFound, status, "an unknown code")

	approved := devicePost(
		o.ws, e.svc.Device.Verify, "/auth/device/verify", "192.0.2.1:1", url.Values{"user_code": {grant.UserCode}},
		o.owner,
	)
	require.Equal(t, http.StatusOK, approved.Code)
	status, _ = info(grant.UserCode)
	assert.Equal(t, http.StatusNotFound, status, "a decided code")
}

// A code of one workspace cannot be approved or redeemed on another.
func TestDeviceFlowStaysInItsWorkspace(t *testing.T) {
	e := newTestEnv(t)
	a, b := e.org(t), e.org(t)
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	grant := beginDevice(t, e, a.ws)
	foreign := devicePost(
		b.ws, e.svc.Device.Verify, "/auth/device/verify", "192.0.2.1:1", url.Values{"user_code": {grant.UserCode}},
		b.owner,
	)
	assert.Equal(t, http.StatusBadRequest, foreign.Code, "workspace b approved a code of workspace a")

	approved := devicePost(
		a.ws, e.svc.Device.Verify, "/auth/device/verify", "192.0.2.1:1", url.Values{"user_code": {grant.UserCode}},
		a.owner,
	)
	require.Equal(t, http.StatusOK, approved.Code)
	polled := pollDevice(t, e, b.ws, grant, key)
	assert.Equal(t, http.StatusBadRequest, polled.Code, "workspace b redeemed a code of workspace a")
	assert.Zero(t, e.sessions(t, b.ws, a.owner.ID))

	polled = pollDevice(t, e, a.ws, grant, key)
	assert.Equal(t, http.StatusOK, polled.Code, polled.Body.String())
}

// A terminal is mailed once, when its key is new, so the mail means something.
func TestTerminalSignInMailsOnlyNewKeys(t *testing.T) {
	mailed := make(chan string, 4)
	e := newTestEnvWith(t, iam.Deps{SendNewLogin: func(_ context.Context, userID, _, _, label, ip string) error {
		mailed <- userID + " " + label + " " + ip
		return nil
	}})
	o := e.org(t)
	u := o.owner
	wantMail := func(want bool, msg string) {
		t.Helper()
		select {
		case got := <-mailed:
			require.True(t, want, "%s, but got a mail", msg)
			assert.Equal(t, u.ID+" "+terminalAgent+" 198.51.100.9", got)
		case <-time.After(300 * time.Millisecond):
			require.False(t, want, "%s, but got no mail", msg)
		}
	}

	laptop, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	lasts := terminalSignIn(t, e, o.ws, u, laptop)
	assert.InDelta(t, deviceSessionTTL.Seconds(), lasts.Seconds(), 5, "session lifetime")
	wantMail(true, "the first sign-in of a key is mailed")

	terminalSignIn(t, e, o.ws, u, laptop)
	wantMail(false, "the same key signing in again is not mailed")

	sessions := e.sessionRows(t, o.ws, u.ID)
	require.Len(t, sessions, 2)
	require.NotNil(t, sessions[0].DeviceID, "a terminal session is not tied to its key")
	require.NoError(t, e.svc.DeleteOwnSession(as(t.Context(), o.ws, u), sessions[0].ID))
	terminalSignIn(t, e, o.ws, u, laptop)
	wantMail(true, "a key signed out is mailed again")

	other, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	terminalSignIn(t, e, o.ws, u, other)
	wantMail(true, "another key is mailed")

	// Signing the account out everywhere forgets its terminals too.
	err = e.svc.RevokeUser(anon(t.Context(), o.ws), e.conn.Tenant(), u.ID)
	require.NoError(t, err)
	terminalSignIn(t, e, o.ws, u, laptop)
	wantMail(true, "a forgotten key is mailed again")
}

// Only a workspace's own host can approve a code, so the root host starts none.
func TestDeviceFlowNeedsAWorkspace(t *testing.T) {
	e := newTestEnv(t)
	rec := httptest.NewRecorder()
	e.svc.Device.Begin(rec, httptest.NewRequest(http.MethodPost, "/auth/device", nil))
	assert.Equal(t, http.StatusBadRequest, rec.Code)
	assert.Contains(t, rec.Body.String(), "invalid_request")
}

// A code is decided once, and a decided grant is answered once.
func TestDeviceGrantIsSpent(t *testing.T) {
	e := newTestEnv(t)
	o := e.org(t)
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	grant := beginDevice(t, e, o.ws)
	decide := func(handler http.HandlerFunc) int {
		return devicePost(
			o.ws, handler, "/auth/device/verify", "192.0.2.1:1", url.Values{"user_code": {grant.UserCode}}, o.owner,
		).Code
	}

	require.Equal(t, http.StatusOK, decide(e.svc.Device.Verify))
	assert.Equal(t, http.StatusBadRequest, decide(e.svc.Device.Verify), "a code was approved twice")
	assert.Equal(t, http.StatusBadRequest, decide(e.svc.Device.Deny), "an approved code was denied after")

	require.Equal(t, http.StatusOK, pollDevice(t, e, o.ws, grant, key).Code)
	again := pollDevice(t, e, o.ws, grant, key)
	assert.Equal(t, http.StatusBadRequest, again.Code)
	assert.Contains(t, again.Body.String(), "expired_token", "a grant gave two sessions")
}

// nk retries a 5xx, so a failed issue has to leave the approval in place.
func TestDeviceGrantSurvivesAFailedIssue(t *testing.T) {
	e := newTestEnv(t)
	o := e.org(t)
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	grant := beginDevice(t, e, o.ws)
	approved := devicePost(
		o.ws,
		e.svc.Device.Verify,
		"/auth/device/verify",
		"192.0.2.1:1",
		url.Values{"user_code": {grant.UserCode}},
		o.owner,
	)
	require.Equal(t, http.StatusOK, approved.Code)

	owner, err := pgx.Connect(t.Context(), "")
	require.NoError(t, err)
	restore := func() {
		_, err := owner.Exec(context.WithoutCancel(t.Context()), "GRANT INSERT ON access_tokens TO nokku_app")
		require.NoError(t, err)
	}
	t.Cleanup(func() { restore(); _ = owner.Close(context.WithoutCancel(t.Context())) })
	_, err = owner.Exec(t.Context(), "REVOKE INSERT ON access_tokens FROM nokku_app")
	require.NoError(t, err)

	failed := pollDevice(t, e, o.ws, grant, key)
	assert.Equal(t, http.StatusInternalServerError, failed.Code, failed.Body.String())
	assert.Contains(t, failed.Body.String(), "server_error")

	restore()
	require.Equal(t, http.StatusOK, pollDevice(t, e, o.ws, grant, key).Code, "the failed poll burned the approval")
	again := pollDevice(t, e, o.ws, grant, key)
	assert.Contains(t, again.Body.String(), "expired_token", "a grant gave two sessions")
}

// The CLI session keeps the method of the browser session that approved it.
// Enforcing single sign-on reads it.
func TestCLISessionKeepsTheApproversMethod(t *testing.T) {
	e := newTestEnv(t)
	o := e.org(t)
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	grant := beginDevice(t, e, o.ws)

	r := httptest.NewRequest(http.MethodPost, "/auth/device/verify",
		strings.NewReader(url.Values{"user_code": {grant.UserCode}}.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	ctx := iam.ContextWithToken(as(r.Context(), o.ws, o.owner), db.AccessToken{Method: string(iam.MethodPasskey)})
	approved := httptest.NewRecorder()
	e.svc.Device.Verify(approved, r.WithContext(ctx))
	require.Equal(t, http.StatusOK, approved.Code, approved.Body.String())
	require.Equal(t, http.StatusOK, pollDevice(t, e, o.ws, grant, key).Code)

	var methods, sshKeys []string
	require.NoError(t, e.in(t, o.ws, func(q *db.Queries) error {
		rows, err := q.ListUserSessions(t.Context(), o.owner.ID)
		for _, row := range rows {
			if row.Kind == string(actor.KindCLI) {
				methods = append(methods, row.Method)
				sshKeys = append(sshKeys, row.SshKey)
			}
		}
		return err
	}))
	assert.Equal(t, []string{string(iam.MethodPasskey)}, methods)
	assert.Equal(t, []string{sshKeyOf(t, key)}, sshKeys, "the session keeps the key nk signed in with")
}

// sshKeyOf is a test terminal's SSH key. nk keeps it apart from the DPoP key, a test reuses that.
func sshKeyOf(t *testing.T, key *ecdsa.PrivateKey) string {
	t.Helper()
	line, err := ssh.MarshalPubKey(&key.PublicKey)
	require.NoError(t, err)
	return line
}

// The rules apply when the token is issued. Enforcing SSO after the approval
// must not leave a way past it.
func TestDevicePollHonorsSSOEnforcedAfterTheApproval(t *testing.T) {
	e := newTestEnv(t)
	o := e.org(t)
	member := e.user(t, o.ws, "member@"+testDomain(), nokkuv1.WorkspaceRole_WORKSPACE_ROLE_MEMBER)
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	grant := beginDevice(t, e, o.ws)

	r := httptest.NewRequest(http.MethodPost, "/auth/device/verify",
		strings.NewReader(url.Values{"user_code": {grant.UserCode}}.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	ctx := iam.ContextWithToken(as(r.Context(), o.ws, member), db.AccessToken{Method: string(iam.MethodPasskey)})
	approved := httptest.NewRecorder()
	e.svc.Device.Verify(approved, r.WithContext(ctx))
	require.Equal(t, http.StatusOK, approved.Code, approved.Body.String())

	e.setEnforceSSO(t, o.ws, true)

	poll := pollDevice(t, e, o.ws, grant, key)
	assert.NotEqual(t, http.StatusOK, poll.Code, "the approval outran enforced SSO")
	assert.Contains(t, poll.Body.String(), "access_denied")
	assert.Zero(t, e.sessions(t, o.ws, member.ID), "a poll under enforced SSO left a session")
}

// Signing out everywhere reaches a login approved but not collected yet.
func TestRevokeDropsAnApprovedDeviceGrant(t *testing.T) {
	e := newTestEnv(t)
	o := e.org(t)
	member := e.user(t, o.ws, "member@"+testDomain(), nokkuv1.WorkspaceRole_WORKSPACE_ROLE_MEMBER)
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	grant := beginDevice(t, e, o.ws)

	r := httptest.NewRequest(http.MethodPost, "/auth/device/verify",
		strings.NewReader(url.Values{"user_code": {grant.UserCode}}.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	ctx := iam.ContextWithToken(as(r.Context(), o.ws, member), db.AccessToken{Method: string(iam.MethodOIDC)})
	approved := httptest.NewRecorder()
	e.svc.Device.Verify(approved, r.WithContext(ctx))
	require.Equal(t, http.StatusOK, approved.Code, approved.Body.String())

	err = e.svc.RevokeUser(anon(t.Context(), o.ws), e.conn.Tenant(), member.ID)
	require.NoError(t, err)

	poll := pollDevice(t, e, o.ws, grant, key)
	assert.NotEqual(t, http.StatusOK, poll.Code, "an approval outlived signing out everywhere")
	assert.Zero(t, e.sessions(t, o.ws, member.ID), "the poll left a session")
}
