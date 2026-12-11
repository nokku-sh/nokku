//go:build integration

package iam_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	nokkuv1 "github.com/nokku-sh/nokku/gen/nokku/v1"

	"github.com/descope/virtualwebauthn"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/nokku-sh/nokku/core/internal/actor"
	nkcrypto "github.com/nokku-sh/nokku/core/internal/crypto"
	"github.com/nokku-sh/nokku/core/internal/db"
	"github.com/nokku-sh/nokku/core/internal/iam"
)

// passkeyDevice is a browser with a software authenticator.
type passkeyDevice struct {
	rp   virtualwebauthn.RelyingParty
	auth virtualwebauthn.Authenticator
	cred virtualwebauthn.Credential
}

func newPasskeyDevice() *passkeyDevice {
	return &passkeyDevice{
		rp:   virtualwebauthn.RelyingParty{ID: "nokku.test", Name: "Test", Origin: testBaseURL},
		auth: virtualwebauthn.NewAuthenticator(),
		cred: virtualwebauthn.NewCredential(virtualwebauthn.KeyTypeEC2),
	}
}

// post calls one handler with the cookies the step before left behind.
func post(ctx context.Context, h http.HandlerFunc, body string, cookies []*http.Cookie) *httptest.ResponseRecorder {
	r := httptest.NewRequestWithContext(ctx, http.MethodPost, "/", strings.NewReader(body))
	if strings.HasPrefix(body, "{") {
		r.Header.Set("Content-Type", "application/json")
	} else {
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	for _, c := range cookies {
		r.AddCookie(c)
	}
	rec := httptest.NewRecorder()
	h(rec, r)
	return rec
}

// attest answers a registration the server started.
func (d *passkeyDevice) attest(t *testing.T, begin *httptest.ResponseRecorder) string {
	t.Helper()
	require.Equal(t, http.StatusOK, begin.Code, begin.Body.String())
	options, err := virtualwebauthn.ParseAttestationOptions(begin.Body.String())
	require.NoError(t, err)
	// A passkey hands the account id back at sign-in.
	d.auth.Options.UserHandle = []byte(options.UserID)
	return virtualwebauthn.CreateAttestationResponse(d.rp, d.auth, d.cred, *options)
}

// assertion starts a sign-in on ws and answers it. Cookies carry the ceremony.
func (d *passkeyDevice) assertion(t *testing.T, svc *iam.Service, ws actor.Workspace) (string, []*http.Cookie) {
	t.Helper()
	begin := post(anon(t.Context(), ws), svc.Passkey.BeginLogin, "", nil)
	return d.answer(t, begin), begin.Result().Cookies()
}

func (d *passkeyDevice) answer(t *testing.T, begin *httptest.ResponseRecorder) string {
	t.Helper()
	require.Equal(t, http.StatusOK, begin.Code, begin.Body.String())
	options, err := virtualwebauthn.ParseAssertionOptions(begin.Body.String())
	require.NoError(t, err)
	return virtualwebauthn.CreateAssertionResponse(d.rp, d.auth, d.cred, *options)
}

// enroll makes a member and adds the device's passkey, like the profile page.
func (d *passkeyDevice) enroll(t *testing.T, e *testEnv, ws actor.Workspace, email string) *db.User {
	t.Helper()
	u := e.user(t, ws, email, nokkuv1.WorkspaceRole_WORKSPACE_ROLE_MEMBER)
	ctx := as(t.Context(), ws, u)
	begin := post(ctx, e.svc.Passkey.BeginRegistration, "", nil)
	finish := post(ctx, e.svc.Passkey.FinishRegistration, d.attest(t, begin), begin.Result().Cookies())
	require.Equal(t, http.StatusOK, finish.Code, finish.Body.String())
	return u
}

// A passkey of one workspace is unknown on another, even on the same test host.
func TestPasskeyStaysInItsWorkspace(t *testing.T) {
	e := newTestEnv(t)
	d := newPasskeyDevice()
	a, b := e.org(t), e.org(t)
	u := d.enroll(t, e, a.ws, "p@"+testDomain())

	answer, cookies := d.assertion(t, e.svc, b.ws)
	rec := post(anon(t.Context(), b.ws), e.svc.Passkey.FinishLogin, answer, cookies)
	assert.Equal(t, http.StatusBadRequest, rec.Code, "workspace b accepted a passkey of workspace a")
	assert.Zero(t, e.sessions(t, b.ws, u.ID))
}

// What a phishing page, another ceremony or a guessed key hands in is refused,
// and the real device still gets in.
func TestPasskeyLoginRefusesForgedAnswers(t *testing.T) {
	e := newTestEnv(t)
	d := newPasskeyDevice()
	o := e.org(t)
	ctx := anon(t.Context(), o.ws)
	u := d.enroll(t, e, o.ws, "forged@"+testDomain())
	before := e.sessions(t, o.ws, u.ID)

	otherSite := *d
	otherSite.rp.Origin = "http://nokku.test.evil.example"
	unverified := *d
	unverified.auth.Options.UserNotVerified = true
	// The credential id and the account id are not secret, the key is.
	guessedKey := *d
	guessedKey.cred = virtualwebauthn.NewCredential(virtualwebauthn.KeyTypeEC2)
	guessedKey.cred.ID = d.cred.ID

	for name, device := range map[string]*passkeyDevice{
		"an answer made for another origin":      &otherSite,
		"an answer without a PIN or fingerprint": &unverified,
		"an answer signed by another key":        &guessedKey,
	} {
		answer, cookies := device.assertion(t, e.svc, o.ws)
		rec := post(ctx, e.svc.Passkey.FinishLogin, answer, cookies)
		assert.Equal(t, http.StatusBadRequest, rec.Code, "%s: %s", name, rec.Body.String())
	}

	answer, _ := d.assertion(t, e.svc, o.ws)
	_, cookies := d.assertion(t, e.svc, o.ws)
	rec := post(ctx, e.svc.Passkey.FinishLogin, answer, cookies)
	assert.Equal(t, http.StatusBadRequest, rec.Code, "an answer to another ceremony: %s", rec.Body.String())

	rec = post(ctx, e.svc.Passkey.FinishLogin, answer, nil)
	assert.Equal(t, http.StatusBadRequest, rec.Code, "an answer without its ceremony: %s", rec.Body.String())
	assert.Equal(t, before, e.sessions(t, o.ws, u.ID), "a refused answer opened a session")

	answer, cookies = d.assertion(t, e.svc, o.ws)
	rec = post(ctx, e.svc.Passkey.FinishLogin, answer, cookies)
	assert.Equal(t, http.StatusOK, rec.Code, "the real device: %s", rec.Body.String())
}

// A stolen cookie must not become a passkey. A session from more than a few
// minutes ago confirms it is the person first, and stays.
func TestPasskeyRegistrationNeedsARecentSignIn(t *testing.T) {
	e := newTestEnv(t)
	o := e.org(t)
	alice := e.user(t, o.ws, "alice@"+testDomain(), nokkuv1.WorkspaceRole_WORKSPACE_ROLE_MEMBER)
	sess, _, err := e.svc.IssueSignIn(anon(t.Context(), o.ws), alice, iam.TokenParams{
		Kind: actor.KindUser, Method: iam.MethodPasskey,
	})
	require.NoError(t, err)
	sess.CreatedAt = time.Now().Add(-time.Hour)
	ctx := iam.ContextWithToken(as(t.Context(), o.ws, alice), *sess)

	begin := post(ctx, e.svc.RequireFresh(http.HandlerFunc(e.svc.Passkey.BeginRegistration)).ServeHTTP, "", nil)
	assert.Equal(t, http.StatusForbidden, begin.Code, begin.Body.String())
	assert.Equal(t, 1, e.sessions(t, o.ws, alice.ID), "the old session ended")
}

// A step-up swaps the session for a fresh one, so a copy of the old cookie
// stays stale.
func TestPasskeyStepUpSwapsTheSession(t *testing.T) {
	e := newTestEnv(t)
	d := newPasskeyDevice()
	o := e.org(t)
	alice := d.enroll(t, e, o.ws, "alice@"+testDomain())
	_, old := e.session(t, o.ws, alice, actor.KindUser)
	ctx := as(t.Context(), o.ws, alice)
	cookie := &http.Cookie{Name: sessionCookieName, Value: old}

	begin := post(ctx, e.svc.Passkey.BeginStepUp, "", []*http.Cookie{cookie})
	finish := post(ctx, e.svc.Passkey.FinishStepUp, d.answer(t, begin), append(begin.Result().Cookies(), cookie))
	require.Equal(t, http.StatusOK, finish.Code, finish.Body.String())
	wantSwapped(t, e.svc, o.ws, finish, alice.ID, old)
	assert.Equal(t, 1, e.sessions(t, o.ws, alice.ID))
}

// wantSwapped checks that rec set a fresh session for userID in place of old.
func wantSwapped(
	t *testing.T,
	svc *iam.Service,
	ws actor.Workspace,
	rec *httptest.ResponseRecorder,
	userID, old string,
) {
	t.Helper()
	i := slices.IndexFunc(rec.Result().Cookies(), func(c *http.Cookie) bool {
		return c.Name == sessionCookieName && c.Value != ""
	})
	require.NotEqual(t, -1, i, "the step-up set no session cookie")
	_, tok, err := svc.AuthenticateToken(anon(t.Context(), ws), rec.Result().Cookies()[i].Value, nkcrypto.TokenSession)
	require.NoError(t, err, "the new session does not sign in")
	assert.Equal(t, userID, *tok.SubjectID)
	assert.Positive(t, svc.FreshFor(&tok), "the new session is not fresh")
	_, _, err = svc.AuthenticateToken(anon(t.Context(), ws), old, nkcrypto.TokenSession)
	require.Error(t, err, "the old session still signs in")
}

// Only the signed-in person's own passkey makes their session fresh.
func TestPasskeyStepUpTakesOnlyTheOwnPasskey(t *testing.T) {
	e := newTestEnv(t)
	o := e.org(t)
	alice := newPasskeyDevice().enroll(t, e, o.ws, "alice@"+testDomain())
	bobs := newPasskeyDevice()
	bobs.enroll(t, e, o.ws, "bob@"+testDomain())
	_, old := e.session(t, o.ws, alice, actor.KindUser)
	ctx := as(t.Context(), o.ws, alice)
	cookie := &http.Cookie{Name: sessionCookieName, Value: old}

	begin := post(ctx, e.svc.Passkey.BeginStepUp, "", []*http.Cookie{cookie})
	finish := post(ctx, e.svc.Passkey.FinishStepUp, bobs.answer(t, begin), append(begin.Result().Cookies(), cookie))
	assert.Equal(t, http.StatusBadRequest, finish.Code, finish.Body.String())
	_, _, err := e.svc.AuthenticateToken(anon(t.Context(), o.ws), old, nkcrypto.TokenSession)
	assert.NoError(t, err, "a refused step-up ended the session")
}

// A ceremony belongs to the account that started it, and neither it nor the
// sign-in can be played twice.
func TestPasskeyRegistrationBelongsToItsAccount(t *testing.T) {
	e := newTestEnv(t)
	d := newPasskeyDevice()
	o := e.org(t)
	alice := e.user(t, o.ws, "alice@"+testDomain(), nokkuv1.WorkspaceRole_WORKSPACE_ROLE_MEMBER)
	mallory := e.user(t, o.ws, "mallory@"+testDomain(), nokkuv1.WorkspaceRole_WORKSPACE_ROLE_MEMBER)

	anonymous := post(anon(t.Context(), o.ws), e.svc.Passkey.BeginRegistration, "", nil)
	assert.Equal(t, http.StatusUnauthorized, anonymous.Code, anonymous.Body.String())

	begin := post(as(t.Context(), o.ws, alice), e.svc.Passkey.BeginRegistration, "", nil)
	attestation := d.attest(t, begin)

	stolen := post(
		as(t.Context(), o.ws, mallory),
		e.svc.Passkey.FinishRegistration,
		attestation,
		begin.Result().Cookies(),
	)
	assert.Equal(
		t,
		http.StatusBadRequest,
		stolen.Code,
		"another account finished the ceremony: %s",
		stolen.Body.String(),
	)
	assert.Zero(t, e.passkeys(t, o.ws, mallory.ID))

	finish := post(
		as(t.Context(), o.ws, alice),
		e.svc.Passkey.FinishRegistration,
		attestation,
		begin.Result().Cookies(),
	)
	require.Equal(t, http.StatusOK, finish.Code, finish.Body.String())
	assert.Equal(t, 1, e.passkeys(t, o.ws, alice.ID))
	replay := post(
		as(t.Context(), o.ws, alice),
		e.svc.Passkey.FinishRegistration,
		attestation,
		begin.Result().Cookies(),
	)
	assert.Equal(t, http.StatusBadRequest, replay.Code, "a finished ceremony ran again: %s", replay.Body.String())

	answer, cookies := d.assertion(t, e.svc, o.ws)
	login := post(anon(t.Context(), o.ws), e.svc.Passkey.FinishLogin, answer, cookies)
	require.Equal(t, http.StatusOK, login.Code, login.Body.String())
	signedIn := slices.ContainsFunc(login.Result().Cookies(), func(c *http.Cookie) bool {
		return c.Name == sessionCookieName && c.Value != ""
	})
	assert.True(t, signedIn, "the sign-in set no session cookie")
	assert.Equal(t, 1, e.sessions(t, o.ws, alice.ID))
	assert.Zero(t, e.sessions(t, o.ws, mallory.ID))

	replay = post(anon(t.Context(), o.ws), e.svc.Passkey.FinishLogin, answer, cookies)
	assert.Equal(t, http.StatusBadRequest, replay.Code, "a captured sign-in ran again: %s", replay.Body.String())
	assert.Equal(t, 1, e.sessions(t, o.ws, alice.ID), "the replay opened a session")
}

// Enforced SSO leaves the owner the passkey, to fix a broken provider.
func TestEnforcedSSOLeavesTheOwnerThePasskey(t *testing.T) {
	e := newTestEnv(t)
	o := e.org(t)
	ownerKey, memberKey := newPasskeyDevice(), newPasskeyDevice()
	next := ownerKey.enroll(t, e, o.ws, "next-owner@"+testDomain())
	memberKey.enroll(t, e, o.ws, "member@"+testDomain())
	require.NoError(t, e.in(t, o.ws, func(q *db.Queries) error {
		_, err := q.TransferOwnership(t.Context(), next.ID)
		return err
	}))
	e.setEnforceSSO(t, o.ws, true)
	ctx := anon(t.Context(), o.ws)

	answer, cookies := memberKey.assertion(t, e.svc, o.ws)
	refused := post(ctx, e.svc.Passkey.FinishLogin, answer, cookies)
	assert.Equal(t, http.StatusForbidden, refused.Code, "a member got past enforced SSO: %s", refused.Body.String())

	answer, cookies = ownerKey.assertion(t, e.svc, o.ws)
	login := post(ctx, e.svc.Passkey.FinishLogin, answer, cookies)
	assert.Equal(t, http.StatusOK, login.Code, "the owner is locked out: %s", login.Body.String())
}
