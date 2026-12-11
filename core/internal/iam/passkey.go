package iam

import (
	"cmp"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"time"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"

	"github.com/nokku-sh/nokku/core/internal/actor"
	"github.com/nokku-sh/nokku/core/internal/db"
)

const (
	challengeTTL       = 5 * time.Minute
	ceremonyCookieName = "webauthn_session"
)

type webUser struct {
	user  *db.User
	creds []webauthn.Credential
}

type passkeyFlow struct {
	svc   *Service
	state *sealed[webauthn.SessionData]
}

func (u *webUser) WebAuthnID() []byte                         { return []byte(u.user.ID) }
func (u *webUser) WebAuthnName() string                       { return u.user.Email }
func (u *webUser) WebAuthnDisplayName() string                { return u.user.Name }
func (u *webUser) WebAuthnCredentials() []webauthn.Credential { return u.creds }

func newPasskeyFlow(svc *Service) *passkeyFlow {
	return &passkeyFlow{
		svc: svc,
		state: &sealed[webauthn.SessionData]{
			svc: svc, cookie: ceremonyCookieName, use: "webauthn:session", ttl: challengeTTL,
		},
	}
}

func (f *passkeyFlow) BeginRegistration(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	wa, err := f.rp(ctx)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal error")
		return
	}
	wu, ok := f.sessionUser(ctx, w)
	if !ok {
		return
	}
	creation, session, err := wa.BeginRegistration(wu,
		webauthn.WithExclusions(webauthn.Credentials(wu.creds).CredentialDescriptors()))
	if err != nil {
		writeError(w, http.StatusInternalServerError, "registration failed")
		return
	}
	if _, err := f.state.put(w, *session); err != nil {
		writeError(w, http.StatusInternalServerError, "internal error")
		return
	}
	WriteJSON(w, http.StatusOK, creation)
}

func (f *passkeyFlow) sessionUser(ctx context.Context, w http.ResponseWriter) (*webUser, bool) {
	u, err := f.svc.GetUser(ctx)
	if errors.Is(err, ErrNotFound) {
		writeError(w, http.StatusUnauthorized, "sign in first")
		return nil, false
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal error")
		return nil, false
	}
	wu, err := f.webUserFor(ctx, u)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal error")
		return nil, false
	}
	return wu, true
}

func (f *passkeyFlow) webUserFor(ctx context.Context, u *db.User) (*webUser, error) {
	creds, err := f.svc.conn.Tenant().ListPasskeys(ctx, u.ID)
	if err != nil {
		return nil, err
	}
	out := make([]webauthn.Credential, 0, len(creds))
	for _, c := range creds {
		var wc webauthn.Credential
		if err := json.Unmarshal(c.Data, &wc); err == nil {
			out = append(out, wc)
		}
	}
	return &webUser{user: u, creds: out}, nil
}

func (f *passkeyFlow) FinishRegistration(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	wa, err := f.rp(ctx)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal error")
		return
	}
	session, flowID, err := f.state.take(r)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid or expired ceremony")
		return
	}
	wu, ok := f.sessionUser(ctx, w)
	if !ok {
		return
	}
	cred, err := wa.FinishRegistration(wu, session, r)
	if err != nil {
		writeError(w, http.StatusBadRequest, "registration verification failed")
		return
	}
	var name string
	err = f.svc.conn.TenantTx(ctx, func(q *db.Queries) (err error) {
		name, err = savePasskey(ctx, q, wu.user.ID, cred)
		return err
	})
	if err != nil {
		writeError(w, http.StatusBadRequest, "this passkey cannot be registered")
		return
	}
	f.svc.spendFlow(flowID)
	f.svc.credentialAdded(ctx, r, wu.user, MethodPasskey,
		base64.RawURLEncoding.EncodeToString(cred.ID), fmt.Sprintf("The passkey %q", name))
	http.SetCookie(w, f.clearedCeremonyCookie())
	WriteJSON(w, http.StatusOK, map[string]string{"status": "ok", "name": name})
}

// savePasskey keeps the label. The upsert never moves an id between accounts.
func savePasskey(ctx context.Context, q *db.Queries, userID string, cred *webauthn.Credential) (string, error) {
	data, err := json.Marshal(cred)
	if err != nil {
		return "", err
	}
	return q.SavePasskey(ctx, &db.SavePasskeyParams{
		UserID:       userID,
		CredentialID: base64.RawURLEncoding.EncodeToString(cred.ID),
		Data:         data,
		Label:        authenticatorName(cred),
	})
}

func (f *passkeyFlow) clearedCeremonyCookie() *http.Cookie {
	return f.svc.newCookie(ceremonyCookieName, "", time.Unix(0, 0))
}

func (f *passkeyFlow) BeginLogin(w http.ResponseWriter, r *http.Request) {
	f.beginAssertion(w, r, nil)
}

// BeginStepUp asks only for a passkey of the signed-in person.
func (f *passkeyFlow) BeginStepUp(w http.ResponseWriter, r *http.Request) {
	me, ok := f.sessionUser(r.Context(), w)
	if !ok {
		return
	}
	if len(me.creds) == 0 {
		writeError(w, http.StatusBadRequest, "this account has no passkey")
		return
	}
	f.beginAssertion(w, r, me)
}

// beginAssertion takes any account's passkey when me is nil.
func (f *passkeyFlow) beginAssertion(w http.ResponseWriter, r *http.Request, me *webUser) {
	wa, err := f.rp(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal error")
		return
	}
	uv := webauthn.WithUserVerification(protocol.VerificationRequired)
	var assertion *protocol.CredentialAssertion
	var session *webauthn.SessionData
	if me == nil {
		assertion, session, err = wa.BeginDiscoverableLogin(uv)
	} else {
		assertion, session, err = wa.BeginLogin(me, uv)
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, "login failed")
		return
	}
	if _, err := f.state.put(w, *session); err != nil {
		writeError(w, http.StatusInternalServerError, "internal error")
		return
	}
	WriteJSON(w, http.StatusOK, assertion)
}

func (f *passkeyFlow) FinishLogin(w http.ResponseWriter, r *http.Request) {
	wu, ok := f.finishAssertion(w, r, nil)
	if !ok {
		return
	}
	f.signIn(w, r, wu.user)
}

func (f *passkeyFlow) FinishStepUp(w http.ResponseWriter, r *http.Request) {
	me, ok := f.sessionUser(r.Context(), w)
	if !ok {
		return
	}
	if _, ok := f.finishAssertion(w, r, me); !ok {
		return
	}
	cookie, err := f.svc.stepUp(r.Context(), r.Header, me.user, MethodPasskey)
	if err != nil {
		writeLoginError(w, err)
		return
	}
	http.SetCookie(w, cookie)
	WriteJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

// finishAssertion checks the passkey against the ceremony begin started and
// returns its account.
func (f *passkeyFlow) finishAssertion(w http.ResponseWriter, r *http.Request, me *webUser) (*webUser, bool) {
	ctx := r.Context()
	wa, err := f.rp(ctx)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal error")
		return nil, false
	}
	session, flowID, err := f.state.take(r)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid or expired ceremony")
		return nil, false
	}
	wu := me
	var cred *webauthn.Credential
	if me == nil {
		var found webauthn.User
		found, cred, err = wa.FinishPasskeyLogin(f.discoverableUser(ctx), session, r)
		wu, _ = found.(*webUser)
	} else {
		cred, err = wa.FinishLogin(me, session, r)
	}
	if err != nil || wu == nil {
		writeError(w, http.StatusBadRequest, "login verification failed")
		return nil, false
	}
	err = f.svc.conn.TenantTx(ctx, func(q *db.Queries) (err error) {
		_, err = savePasskey(ctx, q, wu.user.ID, cred)
		return err
	})
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal error")
		return nil, false
	}
	http.SetCookie(w, f.clearedCeremonyCookie())
	f.svc.spendFlow(flowID)
	f.svc.touchPasskey(ctx, base64.RawURLEncoding.EncodeToString(cred.ID))
	return wu, true
}

func (f *passkeyFlow) signIn(w http.ResponseWriter, r *http.Request, u *db.User) {
	ctx := r.Context()
	cookie, err := f.svc.completeLogin(ctx, u, MethodPasskey)
	if err != nil {
		writeLoginError(w, err)
		return
	}
	http.SetCookie(w, cookie)
	if c := f.svc.RememberDevice(ctx, r.Header, r.RemoteAddr, u); c != nil {
		http.SetCookie(w, c)
	}
	WriteJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

func writeLoginError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, ErrInactive):
		writeError(w, http.StatusForbidden, "this account has been deactivated")
	case errors.Is(err, ErrSSORequired):
		writeError(w, http.StatusForbidden, "this workspace requires single sign-on")
	default:
		writeError(w, http.StatusInternalServerError, "internal error")
	}
}

// discoverableUser treats the user handle as the account id.
func (f *passkeyFlow) discoverableUser(ctx context.Context) webauthn.DiscoverableUserHandler {
	return func(_, userHandle []byte) (webauthn.User, error) {
		u, err := f.svc.getUser(ctx, string(userHandle))
		if err != nil {
			return nil, err
		}
		return f.webUserFor(ctx, u)
	}
}

// rp has the host as its id, a passkey never answers for another workspace.
func (f *passkeyFlow) rp(ctx context.Context) (*webauthn.WebAuthn, error) {
	ws, ok := actor.WorkspaceFromContext(ctx)
	if !ok {
		return nil, db.ErrWorkspaceNotPinned
	}
	u, err := url.Parse(ws.BaseURL)
	if err != nil {
		return nil, err
	}
	row, err := f.svc.conn.Tenant().GetWorkspace(ctx)
	if err != nil {
		return nil, err
	}
	return webauthn.New(&webauthn.Config{
		RPDisplayName: cmp.Or(row.Name, "Nokku"),
		RPID:          u.Hostname(),
		RPOrigins:     []string{ws.BaseURL},
		AuthenticatorSelection: protocol.AuthenticatorSelection{
			ResidentKey:      protocol.ResidentKeyRequirementRequired,
			UserVerification: protocol.VerificationRequired,
		},
		AttestationPreference: protocol.PreferNoAttestation,
	})
}
