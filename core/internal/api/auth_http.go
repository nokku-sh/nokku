package api

import (
	"net/http"

	"github.com/nokku-sh/nokku/core/internal/iam"
)

// maxAuthBody fits any WebAuthn answer or form these public routes take.
const maxAuthBody = 64 << 10

func registerAuthRoutes(mux *http.ServeMux, svc *iam.Service) {
	limit := func(h http.Handler) http.Handler { return http.MaxBytesHandler(h, maxAuthBody) }
	public := chain(limit)
	session := chain(limit, svc.Middleware)
	signedIn := chain(limit, svc.Middleware, svc.RequireLogin)
	fromApp := chain(limit, svc.Middleware, svc.RequireLogin, svc.RequireSameOrigin)
	// A route that adds a way in needs a session from the last 10 minutes.
	fresh := chain(limit, svc.Middleware, svc.RequireLogin, svc.RequireSameOrigin, svc.RequireFresh)

	mux.Handle("POST /passkey/login/begin", public(svc.Passkey.BeginLogin))
	mux.Handle("POST /passkey/login/finish", public(svc.Passkey.FinishLogin))
	mux.Handle("POST /passkey/step-up/begin", signedIn(svc.Passkey.BeginStepUp))
	mux.Handle("POST /passkey/step-up/finish", signedIn(svc.Passkey.FinishStepUp))
	mux.Handle("POST /passkey/register/begin", fresh(svc.Passkey.BeginRegistration))
	// Finishing needs the ceremony the fresh begin started.
	mux.Handle("POST /passkey/register/finish", session(svc.Passkey.FinishRegistration))

	// CLI device endpoints are public (RFC 8628), approval needs a session.
	mux.Handle("POST /auth/device", public(svc.Device.Begin))
	mux.Handle("POST /auth/device/token", public(svc.Device.Poll))
	mux.HandleFunc("GET /auth/device/nonce", svc.Device.Nonce)
	mux.Handle("GET /auth/device/info", signedIn(svc.Device.Info))
	mux.Handle("POST /auth/device/verify", fresh(svc.Device.Verify))
	// A stale session can still turn down a code it did not start.
	mux.Handle("POST /auth/device/deny", signedIn(svc.Device.Deny))

	mux.HandleFunc("GET /oidc/login", svc.OIDC.Login)
	mux.Handle("GET /oidc/link", fresh(svc.OIDC.Link))
	mux.Handle("GET /oidc/step-up", fromApp(svc.OIDC.StepUp))
	mux.HandleFunc("GET /oidc/callback", svc.OIDC.Callback)

	// SCIM has no session, the workspace-scoped token is the only gate.
	mux.Handle("/scim/v2", svc.SCIMHandler())
	mux.Handle("/scim/v2/", svc.SCIMHandler())
}
