package sshd

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"io"
	"log/slog"
	"maps"
	"path/filepath"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/pkg/sftp"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/ssh"

	nokkuv1 "github.com/nokku-sh/nokku/gen/nokku/v1"

	"github.com/nokku-sh/nokku/daemon/internal/report"
)

type lockedWriter struct {
	mu *sync.Mutex
	w  io.Writer
}

// A valid cert signed with another key, like a copied cert without its key.
type wrongKeySigner struct {
	cert  ssh.PublicKey
	other ssh.Signer
}

type versionLine struct {
	ssh.ConnMetadata

	line string
}

func TestServerAuditEvents(t *testing.T) {
	is := assert.New(t)
	must := require.New(t)
	ca := newTestCA(t)
	log, events := auditLog()
	addr, closeFn := startTestServerOpts(t, ca, withLog(log))
	defer closeFn()

	client, err := dial(t, addr, currentUser(t), userCert(t, ca, testPrincipal))
	must.NoError(err)
	sess, err := client.NewSession()
	must.NoError(err)
	out, err := sess.Output("echo hi")
	must.NoError(err)
	is.Equal("hi\n", string(out))
	_ = sess.Close()
	_ = client.Close()

	_, err = dial(t, addr, currentUser(t), userCert(t, ca, "some-other-principal"))
	must.Error(err, "login with wrong principal unexpectedly succeeded")

	// session_end is logged when the server has torn the session down.
	for _, want := range []eventType{
		eventAuthSuccess,
		eventAuthFailure,
		eventSessionStart,
		eventSessionEnd,
		eventCommand,
	} {
		is.Eventually(func() bool { return slices.Contains(events(), want) },
			5*time.Second, 20*time.Millisecond, "missing audit event %q in %v", want, events())
	}
}

func auditLog() (*slog.Logger, func() []eventType) {
	var mu sync.Mutex
	var buf bytes.Buffer
	log := slog.New(slog.NewJSONHandler(lockedWriter{mu: &mu, w: &buf}, nil))
	return log, func() []eventType {
		mu.Lock()
		defer mu.Unlock()
		var types []eventType
		for line := range bytes.Lines(buf.Bytes()) {
			var rec struct {
				Msg  string    `json:"msg"`
				Type eventType `json:"type"`
			}
			if json.Unmarshal(line, &rec) == nil && rec.Msg == "audit" {
				types = append(types, rec.Type)
			}
		}
		return types
	}
}

func (l lockedWriter) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.w.Write(p)
}

func (w wrongKeySigner) PublicKey() ssh.PublicKey { return w.cert }

func (w wrongKeySigner) Sign(r io.Reader, data []byte) (*ssh.Signature, error) {
	return w.other.Sign(r, data)
}

func TestServerAuditNoSuccessWithoutKey(t *testing.T) {
	must := require.New(t)
	ca := newTestCA(t)
	log, events := auditLog()
	addr, closeFn := startTestServerOpts(t, ca, withLog(log))
	defer closeFn()

	newSigner := func() (ssh.PublicKey, ssh.Signer) {
		_, priv, keyErr := ed25519.GenerateKey(rand.Reader)
		must.NoError(keyErr)
		signer, keyErr := ssh.NewSignerFromKey(priv)
		must.NoError(keyErr)
		return signer.PublicKey(), signer
	}
	pub, _ := newSigner()
	cert := &ssh.Certificate{
		Key:             pub,
		CertType:        ssh.UserCert,
		ValidPrincipals: []string{testPrincipal},
		ValidBefore:     ssh.CertTimeInfinity,
		Extensions:      maps.Clone(defaultExtensions),
	}
	must.NoError(cert.SignCert(rand.Reader, ca.signer))
	_, other := newSigner()

	_, err := dial(t, addr, currentUser(t), ssh.PublicKeys(wrongKeySigner{cert: cert, other: other}))
	must.Error(err, "login without the private key unexpectedly succeeded")

	assert.NotContains(t, events(), eventAuthSuccess)
}

func TestServerAuditFileTransferAndRemoteForward(t *testing.T) {
	must := require.New(t)
	ca := newTestCA(t)
	log, events := auditLog()
	addr, closeFn := startTestServerOpts(t, ca, withLog(log), withPolicy(defaultPolicy))
	defer closeFn()

	client, err := dial(t, addr, currentUser(t), userCert(t, ca, testPrincipal))
	must.NoError(err)
	defer client.Close()

	sc, err := sftp.NewClient(client)
	must.NoError(err)
	_, err = sc.Getwd()
	must.NoError(err)
	_ = sc.Close()

	ln, err := client.Listen("tcp", "127.0.0.1:0")
	must.NoError(err)
	_ = ln.Close()

	_ = client.Close()
	assert.Contains(t, events(), eventSubsystem)
	assert.Contains(t, events(), eventRemoteForward)
}

// Every connection is put down for the core twice, when it opens and when it is gone.
func TestConnectionIsReported(t *testing.T) {
	ca := newTestCA(t)
	spool := report.Open(filepath.Join(t.TempDir(), "connections.jsonl"))
	addr, closeFn := startTestServerOpts(t, ca, func(s *Server) { s.reports = spool })
	defer closeFn()

	var events []report.Event
	client, err := dial(t, addr, currentUser(t), userCert(t, ca, testPrincipal))
	require.NoError(t, err)
	require.Eventually(t, func() bool { events, _ = spool.Next(); return len(events) == 1 },
		5*time.Second, 10*time.Millisecond, "the login was not put down")
	opened := events[0]
	assert.Equal(t, nokkuv1.ConnectionEventKind_CONNECTION_EVENT_KIND_OPEN, opened.Kind)
	assert.Equal(t, testPrincipal, opened.Principal)
	assert.Equal(t, "test-user", opened.KeyID, "the key id the CA signed")
	assert.Equal(t, client.LocalAddr().String(), opened.Remote)
	assert.NotEmpty(t, opened.Client)
	assert.WithinDuration(t, time.Now(), opened.Time, time.Minute)

	require.NoError(t, client.Close())
	require.Eventually(t, func() bool { events, _ = spool.Next(); return len(events) == 2 },
		5*time.Second, 10*time.Millisecond, "the end of the connection was not put down")
	assert.Equal(t, nokkuv1.ConnectionEventKind_CONNECTION_EVENT_KIND_CLOSE, events[1].Kind)
	assert.Equal(t, opened.ConnectionID, events[1].ConnectionID, "both ends go by one id")
}

func reported(t *testing.T, spool *report.Spool, kind nokkuv1.ConnectionEventKind, n int) []report.Event {
	t.Helper()
	var found []report.Event
	require.Eventually(t, func() bool {
		events, _ := spool.Next()
		found = slices.DeleteFunc(events, func(e report.Event) bool { return e.Kind != kind })
		return len(found) >= n
	}, 5*time.Second, 10*time.Millisecond, "%s was not put down", kind)
	return found
}

func TestWhatAConnectionDoesIsReported(t *testing.T) {
	const command = nokkuv1.ConnectionEventKind_CONNECTION_EVENT_KIND_COMMAND
	ca := newTestCA(t)
	spool := report.Open(filepath.Join(t.TempDir(), "connections.jsonl"))
	var srv *Server
	addr, closeFn := startTestServerOpts(t, ca, func(s *Server) { s.reports, srv = spool, s })
	defer closeFn()
	client, err := dial(t, addr, currentUser(t), userCert(t, ca, testPrincipal))
	require.NoError(t, err)
	defer client.Close()
	run := func(cmd string) {
		sess, sessErr := client.NewSession()
		require.NoError(t, sessErr)
		require.NoError(t, sess.Run(cmd))
	}

	run("echo hunter2 >/dev/null")
	ran := reported(t, spool, command, 1)
	assert.Empty(t, ran[0].Detail, "the text left the server though the workspace did not ask for it")
	assert.Equal(t, testPrincipal, ran[0].Principal)
	opened := reported(t, spool, nokkuv1.ConnectionEventKind_CONNECTION_EVENT_KIND_OPEN, 1)
	assert.Equal(t, opened[0].ConnectionID, ran[0].ConnectionID)

	a := testAccess(t, ca)
	a.CommandText = true
	a.DaemonConfig = &nokkuv1.DaemonConfig{RecordSessions: new(false)}
	srv.SetAccess(a)
	run("echo wanted >/dev/null")
	assert.Equal(t, "echo wanted >/dev/null", reported(t, spool, command, 2)[1].Detail)

	sess, err := client.NewSession()
	require.NoError(t, err)
	require.NoError(t, sess.Shell())
	_ = sess.Close()
	assert.Empty(t, reported(t, spool, nokkuv1.ConnectionEventKind_CONNECTION_EVENT_KIND_SHELL, 1)[0].Detail)
	assert.Len(t, reported(t, spool, command, 2), 2, "a shell is no command")

	echo := testEchoServer(t)
	defer echo.Close()
	forward, err := client.Dial("tcp", echo.Addr().String())
	require.NoError(t, err)
	_ = forward.Close()
	out := reported(t, spool, nokkuv1.ConnectionEventKind_CONNECTION_EVENT_KIND_FORWARD, 1)
	assert.Equal(t, echo.Addr().String(), out[0].Detail)

	ln, err := client.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	in := reported(t, spool, nokkuv1.ConnectionEventKind_CONNECTION_EVENT_KIND_REMOTE_FORWARD, 1)
	assert.Equal(t, ln.Addr().String(), in[0].Detail)
	_ = ln.Close()

	sc, err := sftp.NewClient(client)
	require.NoError(t, err)
	_ = sc.Close()
	reported(t, spool, nokkuv1.ConnectionEventKind_CONNECTION_EVENT_KIND_FILE_TRANSFER, 1)
}

// Anyone can present a certificate they made up. Only one the CA signed may reach the workspace's log.
func TestOnlyARefusalOfOurOwnCertificateIsReported(t *testing.T) {
	ca := newTestCA(t)
	spool := report.Open(filepath.Join(t.TempDir(), "connections.jsonl"))
	addr, closeFn := startTestServerOpts(t, ca, func(s *Server) { s.reports = spool })
	defer closeFn()
	refused := func(auth ssh.AuthMethod) {
		t.Helper()
		_, err := dial(t, addr, currentUser(t), auth)
		require.Error(t, err)
	}
	refused(userCert(t, newTestCA(t), testPrincipal))
	// It names our CA, but was changed after the CA signed it.
	var forged *ssh.Certificate
	auth := userCertOpts(t, ca, func(c *ssh.Certificate) { forged = c }, testPrincipal)
	forged.KeyId = "someone-else"
	refused(auth)
	events, _ := spool.Next()
	require.Empty(t, events, "a certificate the CA never signed was reported")

	refused(userCert(t, ca, "some-other-principal"))
	refused(userCertOpts(t, ca, func(c *ssh.Certificate) { c.ValidAfter, c.ValidBefore = 1, 2 }, testPrincipal))
	refused(userCertOpts(t, ca, func(c *ssh.Certificate) {
		c.CriticalOptions = map[string]string{"source-address": "203.0.113.0/24,198.51.100.7"}
	}, testPrincipal))
	got := reported(t, spool, nokkuv1.ConnectionEventKind_CONNECTION_EVENT_KIND_REFUSED, 3)
	assert.Len(t, got, 3)
	assert.Contains(t, got[2].Detail, "not valid from this address")
	assert.Equal(t, "some-other-principal", got[0].Principal)
	assert.Contains(t, got[0].Detail, "certificate presented for")
	assert.Equal(t, "test-user", got[1].KeyID)
	assert.Contains(t, got[1].Detail, "expired")
}

func (v versionLine) ClientVersion() []byte { return []byte(v.line) }

// The client picks its version line, and it goes into the log and the login report.
func TestClientVersionKeepsOnlyWhatPrints(t *testing.T) {
	for in, want := range map[string]string{
		"SSH-2.0-OpenSSH_10.0":        "SSH-2.0-OpenSSH_10.0",
		"SSH-2.0-nul\x00here":         "SSH-2.0-nulhere",
		"SSH-2.0-bad\xffbyte":         "SSH-2.0-badbyte",
		"SSH-2.0-line\nfake=1\x1b[0m": "SSH-2.0-linefake=1[0m",
		"SSH-2.0-Größe":               "SSH-2.0-Größe",
	} {
		assert.Equal(t, want, clientVersion(versionLine{line: in}), "%q", in)
	}
}
