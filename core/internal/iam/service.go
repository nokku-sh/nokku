// Package iam owns identity, not authz. Calls run in the request's workspace.
package iam

import (
	"context"
	"crypto/cipher"
	"crypto/rand"
	"errors"
	"log/slog"
	"net/http"
	"time"

	"golang.org/x/crypto/chacha20poly1305"

	"github.com/nokku-sh/nokku/internal/dpop"

	"github.com/nokku-sh/nokku/core/internal/actor"
	"github.com/nokku-sh/nokku/core/internal/audit"
	"github.com/nokku-sh/nokku/core/internal/cache"
	"github.com/nokku-sh/nokku/core/internal/crypto/kms"
	"github.com/nokku-sh/nokku/core/internal/db"
	"github.com/nokku-sh/nokku/core/internal/egress"
	"github.com/nokku-sh/nokku/core/internal/realip"
)

const (
	MethodPasskey   Method = "passkey"
	MethodMagicLink Method = "magic_link"
	MethodOIDC      Method = "oidc"
	MethodDevice    Method = "device"
	MethodToken     Method = "token" // a key made by hand, shown once
	MethodSCIM      Method = "scim"
	// MethodFederation is a CI job that traded its platform's token.
	MethodFederation Method = "federation"
)

const (
	actionUserCreated     action = "UserCreated"
	actionUserDeleted     action = "UserDeleted"
	actionUserActivated   action = "UserActivated"
	actionUserDeactivated action = "UserDeactivated"
	actionLoginSucceeded  action = "Login"
	actionLoginDenied     action = "LoginDenied"
	actionSessionIssued   action = "SessionIssued"
	actionSessionRevoked  action = "SessionRevoked"
	actionEmailChanged    action = "EmailChanged"
	actionCredentialAdded action = "CredentialAdded" //nolint:gosec // an audit action name, not a credential
)

// A marker lives three minutes, so this fits about 2,700 proofs a second. Full it takes about 100 MB.
const dpopReplayEntries = 500_000

type Method string

type action string

type event struct {
	Action action
	Kind   actor.Kind
	Method Method
	UserID string
	Email  string
	Detail string
}

type Deps struct {
	Conn *db.Connection
	// Keyset seals the configs of SSO providers.
	Keyset *kms.Keyset
	Audit  *audit.Service
	// Secure marks cookies, true when the server is reached over https.
	Secure bool
	// StrictEmail needs DNS, so it is for SaaS, not air-gapped installs.
	StrictEmail bool
	// Hosted keeps provider fetches to public addresses, see egress.NewClient.
	Hosted bool
	// CanJoin gates new users on the seat cap. used is read in the creating tx.
	CanJoin func(ctx context.Context, workspaceID string, used int64) error
	// HasSCIM gates SCIM writes that let someone in. Unset, every plan has it.
	HasSCIM func(ctx context.Context, workspaceID string) (bool, error)

	// SendMagicLink mails a sign-in link. Unset, the login page offers none.
	SendMagicLink func(ctx context.Context, userID, email, link string, expiry time.Duration) error
	// SendInvite mails an invite. Unset, the admin gets the link to hand over.
	SendInvite   func(ctx context.Context, email, workspace, role, link string, expiry time.Duration) error
	SendNewLogin func(ctx context.Context, userID, email, deviceID, deviceName, ip string) error
	SendNewWayIn func(ctx context.Context, userID, email, credentialID, what, ip string) error
	// SendEmailMoved tells the old address that a provider changed it.
	SendEmailMoved func(ctx context.Context, userID, email, newEmail string) error
}

type Service struct {
	conn    *db.Connection
	keys    *kms.Keyset
	audit   *audit.Service
	secure  bool
	now     func() time.Time
	canJoin func(ctx context.Context, workspaceID string, used int64) error
	hasSCIM func(ctx context.Context, workspaceID string) (bool, error)
	strict  bool
	idp     *http.Client // guarded, see egress.NewClient
	// XChaCha, anyone can start a flow and random nonces must never run out.
	flowAEAD cipher.AEAD
	// spent holds the ids of finished flows, see spendFlow.
	spent *cache.TTL[string, struct{}]

	sendMagicLink  func(ctx context.Context, userID, email, link string, expiry time.Duration) error
	sendInvite     func(ctx context.Context, email, workspace, role, link string, expiry time.Duration) error
	sendNewLogin   func(ctx context.Context, userID, email, deviceID, deviceName, ip string) error
	sendNewWayIn   func(ctx context.Context, userID, email, credentialID, what, ip string) error
	sendEmailMoved func(ctx context.Context, userID, email, newEmail string) error

	DPoP    *dpop.Verifier
	Device  *DeviceFlow
	OIDC    *oidcFlow
	Passkey *passkeyFlow
	SCIM    *SCIMFlow
}

func New(ctx context.Context, d Deps) (*Service, error) {
	if d.Conn == nil || d.Keyset == nil {
		return nil, errors.New("iam: conn and keyset are required")
	}
	s := &Service{
		conn:           d.Conn,
		keys:           d.Keyset,
		audit:          d.Audit,
		secure:         d.Secure,
		now:            time.Now,
		canJoin:        d.CanJoin,
		hasSCIM:        d.HasSCIM,
		strict:         d.StrictEmail,
		idp:            egress.NewClient(providerHTTPTimeout, d.Hosted),
		sendMagicLink:  d.SendMagicLink,
		sendInvite:     d.SendInvite,
		sendNewLogin:   d.SendNewLogin,
		sendNewWayIn:   d.SendNewWayIn,
		sendEmailMoved: d.SendEmailMoved,
	}
	var err error
	// Random per boot, so a restart means a new nonce and a new sign-in flow.
	nonceKey, flowKey := make([]byte, 32), make([]byte, chacha20poly1305.KeySize)
	_, _ = rand.Read(nonceKey)
	_, _ = rand.Read(flowKey)
	if s.flowAEAD, err = chacha20poly1305.NewX(flowKey); err != nil {
		return nil, err
	}
	s.spent = cache.New[string, struct{}](spentFlowEntries, flowStateTTL)
	replay := cache.New[[32]byte, struct{}](dpopReplayEntries, dpop.ReplayWindow)
	s.DPoP = dpop.NewVerifier(nonceKey, func(jti [32]byte) bool { return replay.SetNX(jti, struct{}{}) }, s.now)
	s.Device = &DeviceFlow{svc: s}
	s.OIDC = newOIDCFlow(s)
	s.Passkey = newPasskeyFlow(s)
	s.SCIM = newSCIMFlow(s)

	go s.cleanup(ctx)
	return s, nil
}

func (s *Service) MagicLinkEnabled() bool {
	return s.sendMagicLink != nil
}

func baseURL(ctx context.Context) string {
	ws, _ := actor.WorkspaceFromContext(ctx)
	return ws.BaseURL
}

// credentialAdded mails a new way in, so a stolen session adding one shows up.
func (s *Service) credentialAdded(ctx context.Context, r *http.Request, u *db.User, method Method, id, what string) {
	s.record(
		ctx,
		event{Action: actionCredentialAdded, Kind: actor.KindUser, Method: method, UserID: u.ID, Email: u.Email},
	)
	if s.sendNewWayIn == nil {
		return
	}
	ip := realip.Client(r.Header, r.RemoteAddr)
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), mailTimeout)
	go func() {
		defer cancel()
		if err := s.sendNewWayIn(ctx, u.ID, u.Email, id, what, ip); err != nil {
			slog.Warn("new sign-in method email not sent", "error", err)
		}
	}()
}

// emailMoved warns the old address that a provider moved the account.
func (s *Service) emailMoved(ctx context.Context, userID, oldEmail, newEmail string) {
	if s.sendEmailMoved == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), mailTimeout)
	go func() {
		defer cancel()
		if err := s.sendEmailMoved(ctx, userID, oldEmail, newEmail); err != nil {
			slog.Warn("email moved notice not sent", "error", err)
		}
	}()
}

func (s *Service) record(ctx context.Context, e event) {
	if s.audit != nil {
		s.audit.Record(ctx, e.audited())
	}
}

// recordTx commits the event with the change it is about.
func recordTx(ctx context.Context, q *db.Queries, e event) error {
	return audit.RecordTx(ctx, q, e.audited())
}

func (e event) audited() *audit.Event {
	details := map[string]any{}
	if e.Method != "" {
		details["method"] = string(e.Method)
	}
	if e.Detail != "" {
		details["detail"] = e.Detail
	}
	return &audit.Event{
		Action:    string(e.Action),
		ActorID:   e.UserID,
		ActorKind: string(e.Kind),
		ActorName: e.Email,
		OK:        e.Action != actionLoginDenied,
		Details:   details,
	}
}

func (s *Service) notifyNewDevice(ctx context.Context, u *db.User, deviceID, name, ip string) {
	if s.sendNewLogin == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), mailTimeout)
	go func() {
		defer cancel()
		if err := s.sendNewLogin(ctx, u.ID, u.Email, deviceID, name, ip); err != nil {
			slog.Warn("new login email not sent", "error", err)
		}
	}()
}
