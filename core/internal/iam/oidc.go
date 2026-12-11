package iam

import (
	"cmp"
	"context"
	"crypto/subtle"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	nokkuv1 "github.com/nokku-sh/nokku/gen/nokku/v1"

	"github.com/coreos/go-oidc/v3/oidc"
	"github.com/jackc/pgx/v5"
	"golang.org/x/oauth2"

	"github.com/nokku-sh/nokku/core/internal/actor"
	"github.com/nokku-sh/nokku/core/internal/cache"
	"github.com/nokku-sh/nokku/core/internal/crypto"
	"github.com/nokku-sh/nokku/core/internal/db"
)

const oidcCallbackPath = "/oidc/callback"

type oidcFlow struct {
	svc       *Service
	state     *sealed[authorizeState]
	providers *cache.TTL[string, *oidc.Provider]
}

type authorizeState struct {
	ProviderID   string `json:"provider_id"`
	Nonce        string `json:"nonce"`
	PKCEVerifier string `json:"pkce_verifier"`
	ReturnTo     string `json:"return_to,omitempty"`
	LinkUserID   string `json:"link_user_id,omitempty"`
	StepUp       bool   `json:"step_up,omitempty"`
}

type oidcIdentity struct {
	ProviderID      string
	Subject         string
	Email           string
	Name            string
	Picture         string
	JITProvisioning bool
	// Both are what the provider said. Entra says neither.
	EmailVerified   bool
	EmailUnverified bool
	// TrustUnverifiedEmail links on an address the provider said nothing about.
	TrustUnverifiedEmail bool
	// LinkUserID skips the email lookup and links to that signed-in user.
	LinkUserID string
}

func newOIDCFlow(svc *Service) *oidcFlow {
	return &oidcFlow{
		svc:       svc,
		state:     &sealed[authorizeState]{svc: svc, cookie: flowCookieName, use: "oidc", ttl: flowStateTTL},
		providers: cache.New[string, *oidc.Provider](providerCacheEntries, providerCacheTTL),
	}
}

// Login signs in. It never links, whatever session the browser holds.
func (h *oidcFlow) Login(w http.ResponseWriter, r *http.Request) {
	h.begin(w, r, authorizeState{})
}

// Link runs on a route that takes only a fresh session from the app itself.
func (h *oidcFlow) Link(w http.ResponseWriter, r *http.Request) {
	userID := actor.UserIDFromContext(r.Context())
	if userID == "" {
		fail(w, r, "link refused")
		return
	}
	h.begin(w, r, authorizeState{LinkUserID: userID})
}

// StepUp makes the session fresh through an identity the person already has.
func (h *oidcFlow) StepUp(w http.ResponseWriter, r *http.Request) {
	h.begin(w, r, authorizeState{StepUp: true})
}

func (h *oidcFlow) begin(w http.ResponseWriter, r *http.Request, st authorizeState) {
	ctx := r.Context()
	cfg, err := h.svc.loginProvider(ctx, r.URL.Query().Get("provider"))
	if err != nil {
		fail(w, r, "provider not configured")
		return
	}
	provider, err := h.discover(ctx, cfg.OIDC.IssuerURL)
	if err != nil {
		slog.Warn("sso login start failed", "error", err, "provider", cfg.ProviderID)
		fail(w, r, "provider unavailable")
		return
	}
	st.ReturnTo = safeReturnTo(r.URL.Query().Get("return_to"))
	h.start(w, r, cfg, provider, st)
}

func (h *oidcFlow) start(
	w http.ResponseWriter,
	r *http.Request,
	cfg *SSOProvider,
	provider *oidc.Provider,
	st authorizeState,
) {
	st.ProviderID = cfg.ProviderID
	st.Nonce = crypto.RandomString(32)
	st.PKCEVerifier = oauth2.GenerateVerifier()
	key, err := h.state.put(w, st)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal error")
		return
	}
	conf := h.oauth2Config(r.Context(), &cfg.OIDC, provider)
	// #nosec G710 -- the provider's own authorization endpoint.
	http.Redirect(
		w, r,
		conf.AuthCodeURL(key, oidc.Nonce(st.Nonce), oauth2.S256ChallengeOption(st.PKCEVerifier)),
		http.StatusTemporaryRedirect,
	)
}

// Callback only takes an answer to the flow this browser started.
func (h *oidcFlow) Callback(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	st, flowID, err := h.state.take(r)
	if err != nil || subtle.ConstantTimeCompare([]byte(flowID), []byte(q.Get("state"))) != 1 {
		if q.Get("error") != "" {
			fail(w, r, "login canceled")
			return
		}
		fail(w, r, "invalid or expired login")
		return
	}
	if q.Get("error") != "" {
		fail(w, r, "login canceled")
		return
	}
	cfg, err := h.svc.loginProvider(r.Context(), st.ProviderID)
	if err != nil {
		fail(w, r, "provider not configured")
		return
	}
	idToken, claims, err := h.verify(r.Context(), q, cfg, st)
	if err != nil {
		slog.Warn("oidc callback failed", "error", err, "provider", cfg.ProviderID)
		fail(w, r, "login failed")
		return
	}

	id := identityFrom(cfg, idToken, claims)
	if st.StepUp {
		cookie, err := h.stepUp(r.Context(), r.Header, id)
		if err != nil {
			slog.Warn("sso step-up rejected", "error", err, "provider", cfg.ProviderID)
			fail(w, r, "wrong account")
			return
		}
		http.SetCookie(w, cookie)
		h.finish(w, r, flowID, st.ReturnTo)
		return
	}
	id.LinkUserID = st.LinkUserID
	u, linked, err := h.resolve(r.Context(), id)
	if err != nil {
		h.svc.record(r.Context(), event{
			Action: actionLoginDenied, Method: MethodOIDC, UserID: id.LinkUserID, Email: id.Email, Detail: err.Error(),
		})
		slog.Warn("sso login rejected", "error", err, "provider", cfg.ProviderID)
		switch {
		case errors.Is(err, errEmailUnverified):
			fail(w, r, "email not verified")
		case errors.Is(err, errOwnerLink):
			fail(w, r, "owner link required")
		case errors.Is(err, errIdentityLinked):
			fail(w, r, "identity linked")
		default:
			fail(w, r, "identity rejected")
		}
		return
	}
	if linked {
		h.svc.credentialAdded(r.Context(), r, u, MethodOIDC, cfg.ProviderID+":"+id.Subject,
			"Your "+cmp.Or(cfg.Name, cfg.ProviderID)+" account")
	}
	// A link keeps its session, a new one would pass the fresh sign-in checks.
	if st.LinkUserID == "" {
		cookie, err := h.svc.completeLogin(r.Context(), u, MethodOIDC)
		if err != nil {
			fail(w, r, "login refused")
			return
		}
		http.SetCookie(w, cookie)
		if c := h.svc.RememberDevice(r.Context(), r.Header, r.RemoteAddr, u); c != nil {
			http.SetCookie(w, c)
		}
	}
	h.finish(w, r, flowID, st.ReturnTo)
}

func (h *oidcFlow) finish(w http.ResponseWriter, r *http.Request, flowID, returnTo string) {
	h.svc.spendFlow(flowID)
	http.SetCookie(w, h.svc.newCookie(flowCookieName, "", time.Unix(0, 0)))
	// Re-sanitize, the value round-tripped through the cookie.
	// #nosec G710 -- safeReturnTo only lets same-origin absolute paths through.
	http.Redirect(w, r, cmp.Or(safeReturnTo(returnTo), "/"), http.StatusSeeOther)
}

// stepUp takes only an identity linked already, it never links one.
func (h *oidcFlow) stepUp(ctx context.Context, header http.Header, id oidcIdentity) (*http.Cookie, error) {
	q := h.svc.conn.Tenant()
	cred, err := q.FindOIDCIdentity(ctx, &db.FindOIDCIdentityParams{ProviderID: id.ProviderID, Subject: id.Subject})
	if err != nil {
		return nil, err
	}
	u, err := q.GetUser(ctx, cred.UserID)
	if err != nil {
		return nil, err
	}
	if err := q.TouchOIDCIdentity(ctx, cred.ID); err != nil {
		return nil, err
	}
	return h.svc.stepUp(ctx, header, u, MethodOIDC)
}

func (h *oidcFlow) verify(
	ctx context.Context,
	q url.Values,
	cfg *SSOProvider,
	st authorizeState,
) (*oidc.IDToken, map[string]any, error) {
	ctx = h.svc.providerContext(ctx)
	provider, err := h.discover(ctx, cfg.OIDC.IssuerURL)
	if err != nil {
		return nil, nil, err
	}
	// RFC 9207 mix-up attack protection.
	if iss := q.Get("iss"); iss != "" &&
		!strings.EqualFold(strings.TrimSuffix(iss, "/"), strings.TrimSuffix(cfg.OIDC.IssuerURL, "/")) {
		return nil, nil, fmt.Errorf("the answer came from issuer %q, not %q", iss, cfg.OIDC.IssuerURL)
	}
	token, err := h.oauth2Config(ctx, &cfg.OIDC, provider).Exchange(
		ctx,
		q.Get("code"),
		oauth2.VerifierOption(st.PKCEVerifier),
	)
	if err != nil {
		return nil, nil, err
	}
	rawIDToken, _ := token.Extra("id_token").(string)
	idToken, err := provider.Verifier(&oidc.Config{ClientID: cfg.OIDC.ClientID}).Verify(ctx, rawIDToken)
	if err != nil {
		return nil, nil, err
	}
	// at_hash is optional in the code flow and some IdPs omit it.
	if idToken.AccessTokenHash != "" {
		if err := idToken.VerifyAccessToken(token.AccessToken); err != nil {
			return nil, nil, err
		}
	}
	var claims map[string]any
	if err := idToken.Claims(&claims); err != nil {
		return nil, nil, err
	}
	nonce, _ := claims["nonce"].(string)
	if subtle.ConstantTimeCompare([]byte(nonce), []byte(st.Nonce)) != 1 {
		return nil, nil, errors.New("the nonce does not match the one this sign-in sent")
	}
	return idToken, claims, nil
}

func identityFrom(cfg *SSOProvider, idToken *oidc.IDToken, claims map[string]any) oidcIdentity {
	return oidcIdentity{
		ProviderID:           cfg.ProviderID,
		Subject:              idToken.Subject,
		Email:                claimString(claims, "email"),
		Name:                 claimString(claims, "name"),
		Picture:              claimString(claims, "picture"),
		JITProvisioning:      cfg.OIDC.JITProvisioning,
		EmailVerified:        claimIsTrue(claims["email_verified"]),
		EmailUnverified:      claimIsFalse(claims["email_verified"]),
		TrustUnverifiedEmail: cfg.OIDC.TrustUnverifiedEmail,
	}
}

// resolve trusts a matching email, as the workspace owner set up the provider.
// The owner is never matched, a provider user could pick that address and take
// the workspace. It reports if an existing account gained an identity.
func (h *oidcFlow) resolve(ctx context.Context, id oidcIdentity) (*db.User, bool, error) {
	var u *db.User
	var created, linked bool
	var before string
	err := h.svc.conn.TenantTx(ctx, func(q *db.Queries) (err error) {
		u, created, linked, err = h.resolveIn(ctx, q, id)
		if err != nil || linked {
			return err
		}
		before = u.Email
		u, err = follow(ctx, q, u, id)
		return err
	})
	if err != nil {
		return nil, false, mapNotFound(err)
	}
	if !linked && before != u.Email {
		h.svc.record(ctx, event{
			Action: actionEmailChanged, Kind: actor.KindUser, Method: MethodOIDC, UserID: u.ID, Email: u.Email,
		})
		h.svc.emailMoved(ctx, u.ID, before, u.Email)
	}
	if created {
		h.svc.record(ctx, event{
			Action: actionUserCreated, Kind: actor.KindUser, Method: MethodOIDC, UserID: u.ID, Email: u.Email,
		})
	}
	return u, linked && !created, nil
}

// follow takes the name and address the provider has now. With SCIM too, an admin's address is a way back in and stays.
func follow(ctx context.Context, q *db.Queries, u *db.User, id oidcIdentity) (*db.User, error) {
	identities, err := q.ListOIDCIdentities(ctx, u.ID)
	if err != nil {
		return nil, err
	}
	// Two providers would each undo the other, and a refused sign-in changes nothing.
	if !u.Active || len(identities) != 1 {
		return u, nil
	}
	if id.Name != "" && id.Name != u.Name {
		if u, err = q.UpdateUser(ctx, &db.UpdateUserParams{ID: u.ID, Name: &id.Name}); err != nil {
			return nil, err
		}
	}
	email := NormalizeEmail(id.Email)
	vouched := id.EmailVerified || (id.TrustUnverifiedEmail && !id.EmailUnverified)
	if email == "" || email == u.Email || !vouched || u.Role >= nokkuv1.WorkspaceRole_WORKSPACE_ROLE_ADMIN {
		return u, nil
	}
	if _, err := q.GetUserByEmail(ctx, email); !errors.Is(err, pgx.ErrNoRows) {
		return u, err
	}
	// A link mailed to the old address must not outlive it.
	if err := q.DeleteAllUserTokens(ctx, u.ID); err != nil {
		return nil, err
	}
	return q.SetUserEmail(ctx, &db.SetUserEmailParams{ID: u.ID, Email: email})
}

// resolveIn returns the user, whether it created it, and whether it linked it.
func (h *oidcFlow) resolveIn(ctx context.Context, q *db.Queries, id oidcIdentity) (*db.User, bool, bool, error) {
	cred, err := q.FindOIDCIdentity(ctx, &db.FindOIDCIdentityParams{ProviderID: id.ProviderID, Subject: id.Subject})
	switch {
	case err == nil:
		if id.LinkUserID != "" && cred.UserID != id.LinkUserID {
			return nil, false, false, errIdentityLinked
		}
		u, err := q.GetUser(ctx, cred.UserID)
		if err != nil {
			return nil, false, false, err
		}
		return u, false, false, q.TouchOIDCIdentity(ctx, cred.ID)
	case !errors.Is(err, pgx.ErrNoRows):
		return nil, false, false, err
	}

	var u *db.User
	created := false
	switch {
	case id.LinkUserID != "":
		u, err = q.GetUser(ctx, id.LinkUserID)
	case id.Email == "":
		return nil, false, false, errIdentityRejected
	case id.EmailUnverified:
		return nil, false, false, errEmailUnverified
	default:
		email := NormalizeEmail(id.Email)
		u, err = q.GetUserByEmail(ctx, email)
		switch {
		case errors.Is(err, pgx.ErrNoRows):
			if !id.JITProvisioning {
				return nil, false, false, errIdentityRejected
			}
			// A new account needs the provider's word too, like a link.
			if !id.EmailVerified && !id.TrustUnverifiedEmail {
				return nil, false, false, errEmailUnverified
			}
			u, err = h.svc.createUser(ctx, q, db.CreateUserWithIDParams{
				Email: email, Name: id.Name, Picture: id.Picture,
			})
			created = err == nil
		case err == nil && u.Role == nokkuv1.WorkspaceRole_WORKSPACE_ROLE_OWNER:
			return nil, false, false, errOwnerLink
		// Unvouched, whoever sets this address would get the account.
		case err == nil && !id.EmailVerified && !id.TrustUnverifiedEmail:
			return nil, false, false, errEmailUnverified
		case err == nil && id.Name != "" && u.Name != id.Name:
			// The provider owns the name.
			u, err = q.UpdateUser(ctx, &db.UpdateUserParams{ID: u.ID, Name: &id.Name})
		}
	}
	if err != nil {
		return nil, false, false, err
	}
	return u, created, true, link(ctx, q, id, u.ID)
}

func link(ctx context.Context, q *db.Queries, id oidcIdentity, userID string) error {
	_, err := q.LinkOIDCIdentity(ctx, &db.LinkOIDCIdentityParams{
		UserID:     userID,
		ProviderID: id.ProviderID,
		Subject:    id.Subject,
	})
	if errors.Is(err, pgx.ErrNoRows) || db.IsUniqueViolation(err) {
		return errIdentityLinked
	}
	return err
}

func (h *oidcFlow) discover(ctx context.Context, issuer string) (*oidc.Provider, error) {
	if p, ok := h.providers.Get(issuer); ok {
		return p, nil
	}
	provider, err := oidc.NewProvider(h.svc.providerContext(ctx), issuer)
	if err != nil {
		return nil, err
	}
	h.providers.Set(issuer, provider)
	return provider, nil
}

func (h *oidcFlow) oauth2Config(ctx context.Context, cfg *OIDCProvider, provider *oidc.Provider) *oauth2.Config {
	scopes := cfg.Scopes
	if len(scopes) == 0 {
		scopes = []string{oidc.ScopeProfile, oidc.ScopeEmail}
	}
	if !slices.Contains(scopes, oidc.ScopeOpenID) {
		scopes = append([]string{oidc.ScopeOpenID}, scopes...)
	}
	return &oauth2.Config{
		ClientID:     cfg.ClientID,
		ClientSecret: cfg.ClientSecret,
		Endpoint:     provider.Endpoint(),
		RedirectURL:  RedirectURI(ctx),
		Scopes:       scopes,
	}
}

func RedirectURI(ctx context.Context) string {
	return baseURL(ctx) + oidcCallbackPath
}
