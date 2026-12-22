package sshd

import (
	"context"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"strconv"
	"sync"
	"uuid"

	nokkuv1 "github.com/nokku-sh/nokku/gen/nokku/v1"

	"github.com/nokku-sh/nokku/daemon/internal/safe"

	"golang.org/x/crypto/ssh"
)

// Payload of a direct-tcpip (RFC 4254 7.2) or forwarded-tcpip (7.3) open.
type tcpipChannelData struct {
	DestAddr   string
	DestPort   uint32
	OriginAddr string
	OriginPort uint32
}

type tcpipForwardData struct {
	BindAddr string
	BindPort uint32
}

// Each open channel and each -R listener holds a channel slot.
type connState struct {
	conn *ssh.ServerConn
	user *account
	// The certificate principal auth matched, reported with the recording.
	principal string
	id        string
	relayed   bool
	channels  chan struct{}

	mu       sync.Mutex
	forwards map[string]net.Listener
}

func newConnState(conn *ssh.ServerConn, limit int, relayed bool) *connState {
	sysUser, _ := conn.Permissions.ExtraData[accountKey].(*account)
	return &connState{
		conn:      conn,
		user:      sysUser,
		principal: conn.Permissions.Extensions["nokku-principal"],
		id:        uuid.NewV7().String(),
		relayed:   relayed,
		channels:  make(chan struct{}, limit),
		forwards:  make(map[string]net.Listener),
	}
}

func (st *connState) acquireChannel() bool {
	select {
	case st.channels <- struct{}{}:
		return true
	default:
		return false
	}
}

func (st *connState) releaseChannel() { <-st.channels }

func (st *connState) close() {
	st.mu.Lock()
	defer st.mu.Unlock()
	for _, ln := range st.forwards {
		_ = ln.Close()
	}
	st.forwards = nil
}

func (s *Server) serveDirectTCPIP(ctx context.Context, st *connState, newCh ssh.NewChannel) {
	var d tcpipChannelData
	if err := ssh.Unmarshal(newCh.ExtraData(), &d); err != nil {
		_ = newCh.Reject(ssh.ConnectionFailed, "bad direct-tcpip request")
		return
	}
	if !s.forwardingAllowed(st.conn) {
		_ = newCh.Reject(ssh.Prohibited, "port forwarding is disabled")
		return
	}

	dest := net.JoinHostPort(d.DestAddr, strconv.FormatUint(uint64(d.DestPort), 10))
	dconn, err := s.dialAs(ctx, st, dest)
	if err != nil {
		slog.Debug("direct-tcpip dial failed", "addr", dest, "error", err)
		_ = newCh.Reject(ssh.ConnectionFailed, err.Error())
		return
	}

	ev := connEvent(st.conn, eventForward)
	ev.Target = dest
	s.emit(ev)
	s.report(st, nokkuv1.ConnectionEventKind_CONNECTION_EVENT_KIND_FORWARD, dest)

	ch, reqs, err := newCh.Accept()
	if err != nil {
		_ = dconn.Close()
		return
	}
	proxy(ctx, ch, reqs, dconn)
}

func (s *Server) forwardingAllowed(conn *ssh.ServerConn) bool {
	return s.access.Load().policy.AllowForwarding && certExt(conn, "permit-port-forwarding")
}

func (s *Server) handleGlobalRequests(ctx context.Context, st *connState, reqs <-chan *ssh.Request) {
	// After a panic nothing reads the requests, which would stall the connection.
	defer st.conn.Close()
	for req := range reqs {
		switch req.Type {
		case "tcpip-forward":
			_ = req.Reply(s.tcpipForward(ctx, st, req.Payload))
		case "cancel-tcpip-forward":
			_ = req.Reply(s.cancelTCPIPForward(st, req.Payload), nil)
		case "keepalive@openssh.com":
			_ = req.Reply(true, nil)
		default:
			_ = req.Reply(false, nil)
		}
	}
}

func (s *Server) tcpipForward(ctx context.Context, st *connState, payload []byte) (bool, []byte) {
	var f tcpipForwardData
	if !s.forwardingAllowed(st.conn) || ssh.Unmarshal(payload, &f) != nil || f.BindPort > 65535 {
		return false, nil
	}
	// Like OpenSSH, only root binds below 1024, whatever the kernel allows.
	if f.BindPort != 0 && f.BindPort < 1024 && st.user.UID != 0 {
		return false, nil
	}
	st.mu.Lock()
	defer st.mu.Unlock()
	// Nil means teardown. The slot stops one connection exhausting descriptors.
	if st.forwards == nil || st.forwards[forwardKey(f)] != nil || !st.acquireChannel() {
		return false, nil
	}
	ln, err := s.listenAs(ctx, st, forwardAddr(f, s.access.Load().policy.GatewayPorts))
	if err != nil {
		st.releaseChannel()
		return false, nil
	}
	// The client cancels a port 0 forward by the port it got.
	f.BindPort = uint32(addrPort(ln.Addr()).Port())
	st.forwards[forwardKey(f)] = ln
	ev := connEvent(st.conn, eventRemoteForward)
	ev.Target = ln.Addr().String()
	s.emit(ev)
	s.report(st, nokkuv1.ConnectionEventKind_CONNECTION_EVENT_KIND_REMOTE_FORWARD, ev.Target)
	go safe.Func("remote forward", func() { s.acceptForwarded(ctx, st, ln, f.BindAddr) })()
	return true, ssh.Marshal(struct{ Port uint32 }{f.BindPort})
}

func (s *Server) cancelTCPIPForward(st *connState, payload []byte) bool {
	var f tcpipForwardData
	if ssh.Unmarshal(payload, &f) != nil {
		return false
	}
	st.mu.Lock()
	defer st.mu.Unlock()
	ln, ok := st.forwards[forwardKey(f)]
	if ok {
		delete(st.forwards, forwardKey(f))
		_ = ln.Close()
	}
	return ok
}

// Keyed on the client's request, so a policy change can't strand a forward.
func forwardKey(f tcpipForwardData) string {
	return net.JoinHostPort(f.BindAddr, strconv.FormatUint(uint64(f.BindPort), 10))
}

// Loopback by default, so a user cannot expose a service on the host's network.
func forwardAddr(f tcpipForwardData, gateway bool) string {
	host := "127.0.0.1"
	if gateway {
		host = f.BindAddr
		if host == "" {
			host = "0.0.0.0"
		}
	}
	return net.JoinHostPort(host, strconv.FormatUint(uint64(f.BindPort), 10))
}

// bindAddr is echoed so the client matches its -R forward.
func (s *Server) acceptForwarded(ctx context.Context, st *connState, ln net.Listener, bindAddr string) {
	defer st.releaseChannel()
	// A listener nobody accepts on would hold the port until the connection ends.
	defer ln.Close()
	for {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		if !st.acquireChannel() {
			_ = c.Close()
			continue
		}
		go safe.Func("forwarded connection", func() {
			defer st.releaseChannel()
			origin := addrPort(c.RemoteAddr())
			ch, reqs, openErr := st.conn.OpenChannel("forwarded-tcpip", ssh.Marshal(tcpipChannelData{
				DestAddr:   bindAddr,
				DestPort:   uint32(addrPort(ln.Addr()).Port()),
				OriginAddr: origin.Addr().String(),
				OriginPort: uint32(origin.Port()),
			}))
			if openErr != nil {
				slog.Debug("open forwarded-tcpip channel failed", "error", openErr)
				_ = c.Close()
				return
			}
			proxy(ctx, ch, reqs, c)
		})()
	}
}

// proxy carries a half-close through, both ends close with ctx.
func proxy(ctx context.Context, ch ssh.Channel, reqs <-chan *ssh.Request, c net.Conn) {
	closeBoth := sync.OnceFunc(func() {
		_ = ch.Close()
		_ = c.Close()
	})
	defer closeBoth()
	stop := context.AfterFunc(ctx, safe.Func("forward end", closeBoth))
	defer stop()
	sent := make(chan struct{})
	// A closed channel reads no answer, so the forward ends once its data is out.
	go safe.Func("forward requests", func() {
		ssh.DiscardRequests(reqs)
		<-sent
		closeBoth()
	})()
	var wg sync.WaitGroup
	wg.Go(safe.Func("forward in", func() {
		_, _ = io.Copy(ch, c)
		_ = ch.CloseWrite()
	}))
	wg.Go(safe.Func("forward out", func() {
		_, _ = io.Copy(c, ch)
		if tc, ok := c.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
		close(sent)
	}))
	wg.Wait()
}

func addrPort(a net.Addr) netip.AddrPort {
	ap, _ := netip.ParseAddrPort(a.String())
	return ap
}
