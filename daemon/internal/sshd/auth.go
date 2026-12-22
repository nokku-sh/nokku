package sshd

import (
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"net"
	"slices"
	"strings"
	"time"
	"uuid"

	"golang.org/x/crypto/ssh"

	nokkuv1 "github.com/nokku-sh/nokku/gen/nokku/v1"
	"github.com/nokku-sh/nokku/internal/login"

	"github.com/nokku-sh/nokku/daemon/internal/report"
	"github.com/nokku-sh/nokku/daemon/internal/state"
)

const accountKey = "nokku-account"

// What a client of a stale daemon reads. Anyone who connects sees it, so it names no date and no person.
const staleNotice = "This server lost touch with Nokku and takes no new logins through it until it syncs again. " +
	"Its own sshd on port 22 is the way in.\r\n"

var (
	errNoCertificates = errors.New("sshd: only certificate authentication is supported")
	errStale          = errors.New("sshd: the access list is too old to trust")
)

// access is one sync. It is swapped whole, so a login never sees half of one.
type access struct {
	principals map[string][]string
	policy     policy
	// The CA key in wire form. Empty trusts none.
	ca string
	// When the core last confirmed all of this.
	syncedAt time.Time
}

// stale is true once the core has not confirmed the access for longer than any certificate lives. A CA that was
// rolled over since would still be trusted here, so new logins stop. Open sessions go on.
func (a *access) stale() bool {
	return time.Since(a.syncedAt) > login.MaxCertTTL
}

func (a *access) trusts(wire string) bool {
	return a.ca != "" && wire == a.ca
}

// CheckCert looks at the signature last, so signed makes every check before it pass.
func (a *access) signed(cert *ssh.Certificate) bool {
	if !a.trusts(string(cert.SignatureKey.Marshal())) {
		return false
	}
	checker := ssh.CertChecker{
		Clock:                    func() time.Time { return time.Unix(int64(cert.ValidAfter), 0) }, //nolint:gosec // CheckCert refuses what overflows
		SupportedCriticalOptions: slices.Collect(maps.Keys(cert.CriticalOptions)),
	}
	return checker.CheckCert(firstPrincipal(cert), cert) == nil
}

func firstPrincipal(cert *ssh.Certificate) string {
	if len(cert.ValidPrincipals) == 0 {
		return ""
	}
	return cert.ValidPrincipals[0]
}

// grants is true while some account still lists the principal.
func (a *access) grants(principal string) bool {
	for _, allowed := range a.principals {
		if slices.Contains(allowed, principal) {
			return true
		}
	}
	return false
}

// SetAccess gates new logins, DropRevoked open ones. A CA key that does not parse trusts none.
func (s *Server) SetAccess(sa *state.Access) {
	a := &access{
		principals: sa.Principals,
		policy:     policyFrom(sa.DaemonConfig),
		syncedAt:   sa.SyncedAt,
	}
	a.policy.IdleTimeout = sa.IdleTimeout
	a.policy.CommandText = sa.CommandText
	if sa.UserCA != "" {
		if pub, _, _, _, err := ssh.ParseAuthorizedKey([]byte(sa.UserCA)); err != nil {
			slog.Warn("unreadable CA public key, trusting no CA", "error", err)
		} else {
			a.ca = string(pub.Marshal())
		}
	}
	s.access.Store(a)
}

// A cert principal must match the account's synced list as a whole string.
func (s *Server) publicKeyCallback(
	conn ssh.ConnMetadata,
	key ssh.PublicKey,
) (*ssh.Permissions, error) {
	cert, ok := key.(*ssh.Certificate)
	if !ok {
		// Clients offer agent keys first, so a plain key is no audit event.
		slog.Debug("ignoring plain public key", "user", conn.User(), "remote", conn.RemoteAddr())
		return nil, errNoCertificates
	}
	// CheckCert skips the type, so a host cert from a shared CA could log in.
	if cert.CertType != ssh.UserCert {
		return nil, s.deny(
			conn,
			cert,
			fmt.Errorf("sshd: certificate has type %d, want user certificate", cert.CertType),
		)
	}

	// One sync answers every question of this login.
	a := s.access.Load()
	if a.stale() {
		return nil, s.deny(conn, cert, errStale)
	}
	trusted := func(key ssh.PublicKey) bool { return a.trusts(string(key.Marshal())) }
	if !trusted(cert.SignatureKey) {
		return nil, s.deny(conn, cert, errors.New("sshd: certificate signed by unrecognized authority"))
	}

	allowed := a.principals[conn.User()]
	if len(allowed) == 0 {
		return nil, s.deny(conn, cert, fmt.Errorf("sshd: no access rules for user %q", conn.User()))
	}

	matched := ""
	for _, p := range allowed {
		if slices.Contains(cert.ValidPrincipals, p) {
			matched = p
			break
		}
	}
	if matched == "" {
		return nil, s.deny(
			conn,
			cert,
			fmt.Errorf("sshd: certificate principal not authorized for user %q", conn.User()),
		)
	}

	// Built per auth so a new trust applies at once. CheckCert enforces
	// critical options, validity and signature.
	checker := ssh.CertChecker{
		IsUserAuthority:          trusted,
		SupportedCriticalOptions: []string{"force-command", "source-address"},
	}
	if err := checker.CheckCert(matched, cert); err != nil {
		return nil, s.deny(conn, cert, err)
	}
	// The ssh library checks this again, but its refusal never gets to deny.
	if sources, limited := cert.CriticalOptions["source-address"]; limited && !fromSource(conn.RemoteAddr(), sources) {
		return nil, s.deny(conn, cert, errors.New("sshd: the certificate is not valid from this address"))
	}

	// The stack enforces CriticalOptions, the session Extensions.
	perms := &ssh.Permissions{
		CriticalOptions: maps.Clone(cert.CriticalOptions),
		Extensions:      maps.Clone(cert.Extensions),
	}
	if perms.Extensions == nil {
		perms.Extensions = make(map[string]string, 2)
	}
	perms.Extensions["nokku-principal"] = matched
	// DropRevoked closes the connection once this CA is no longer trusted.
	perms.Extensions["nokku-ca"] = string(cert.SignatureKey.Marshal())
	// The CA signs the key id, so a session can trust it to spot web logins.
	perms.Extensions["nokku-cert-key-id"] = cert.KeyId
	if fc := cert.CriticalOptions["force-command"]; fc != "" {
		perms.Extensions["force-command"] = fc
	}
	return perms, nil
}

func fromSource(addr net.Addr, sources string) bool {
	tcp, ok := addr.(*net.TCPAddr)
	if !ok {
		return false
	}
	return slices.ContainsFunc(strings.Split(sources, ","), func(source string) bool {
		if ip := net.ParseIP(source); ip != nil {
			return ip.Equal(tcp.IP)
		}
		_, network, err := net.ParseCIDR(source)
		return err == nil && network.Contains(tcp.IP)
	})
}

// login runs after key proof. It checks the account here so nologin stops forwards too, then takes a connection
// slot, which leave gives back.
func (s *Server) login(
	conn ssh.ConnMetadata,
	key ssh.PublicKey,
	perms *ssh.Permissions,
) (leave func(), err error) {
	sysUser, err := s.lookupAccount(conn.User())
	if err == nil {
		err = loginAllowed(sysUser, s.nologinFile)
	}
	if err == nil {
		leave, err = s.admit(perms.Extensions["nokku-principal"])
	}
	if err != nil {
		cert, _ := key.(*ssh.Certificate)
		return nil, s.deny(conn, cert, err)
	}
	perms.ExtraData = map[any]any{accountKey: sysUser}

	ev := connEvent(conn, eventAuthSuccess)
	ev.Principal = perms.Extensions["nokku-principal"]
	s.emit(ev)
	return leave, nil
}

// Absent means deny.
func certExt(conn *ssh.ServerConn, name string) bool {
	if conn == nil || conn.Permissions == nil {
		return false
	}
	_, ok := conn.Permissions.Extensions[name]
	return ok
}

// deny tells the core only of certificates its CA signed, or anyone could write to the audit log.
func (s *Server) deny(conn ssh.ConnMetadata, cert *ssh.Certificate, err error) error {
	ev := connEvent(conn, eventAuthFailure)
	ev.Error = err.Error()
	s.emit(ev)
	if s.reports != nil && cert != nil && s.access.Load().signed(cert) {
		s.reports.Add(report.Event{
			ConnectionID: uuid.NewV7().String(),
			Kind:         nokkuv1.ConnectionEventKind_CONNECTION_EVENT_KIND_REFUSED,
			Time:         time.Now(),
			Principal:    firstPrincipal(cert),
			KeyID:        cert.KeyId,
			Remote:       ev.Remote,
			Client:       ev.Client,
			Detail: fmt.Sprintf("certificate presented for %q, %s",
				ev.User, strings.TrimPrefix(ev.Error, "sshd: ")),
		})
	}
	return err
}
