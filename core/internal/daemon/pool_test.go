package daemon

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	nokkuv1 "github.com/nokku-sh/nokku/gen/nokku/v1"

	"github.com/nokku-sh/nokku/core/internal/actor"
	"github.com/nokku-sh/nokku/core/internal/db"
)

type stubConn struct{}

// passConn answers for every slice with err, and notes whose slice it was. No daemon exists in it.
type passConn struct {
	stubConn

	turns  []string
	err    error
	during func()
}

func (stubConn) SysTx(context.Context, func(*db.Queries) error) error {
	return nil
}

func (stubConn) TenantTx(context.Context, func(*db.Queries) error) error {
	return nil
}

func newTestPool(t *testing.T) *Pool {
	t.Helper()
	return newPool(stubConn{}, nil)
}

// waitRelayPending stops registerRelay winning a race the test isn't about.
func waitRelayPending(t *testing.T, p *Pool, relayID string) {
	t.Helper()
	require.Eventually(t, func() bool {
		p.mu.RLock()
		defer p.mu.RUnlock()
		_, ok := p.pendingRelays[relayID]
		return ok
	}, time.Second, time.Millisecond, "relay %s never became pending", relayID)
}

// A reconnect storm: each registration cancels its predecessor's connection.
func TestPool_ReconnectStorm(t *testing.T) {
	p := newTestPool(t)

	const (
		daemonIDs = 16
		wkspIDs   = 4
		rounds    = 100
	)
	var wg sync.WaitGroup
	for i := range daemonIDs {
		id := fmt.Sprintf("d%02d", i%daemonIDs)
		wksp := fmt.Sprintf("w%d", i%wkspIDs)
		for range rounds {
			wg.Go(func() {
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				c := p.registerDaemon(ctx, id, wksp)
				p.unregisterDaemon(id, c)
			})
		}
	}
	wg.Wait()

	p.mu.RLock()
	defer p.mu.RUnlock()
	assert.Empty(t, p.byID, "byID after the storm")
	for wksp, daemons := range p.byWksp {
		assert.Empty(t, daemons, "workspace %s still lists daemons", wksp)
	}
}

func TestPool_ConnectedIn(t *testing.T) {
	p := newTestPool(t)
	p.registerDaemon(t.Context(), "d1", "w1")
	p.registerDaemon(t.Context(), "d2", "w2")
	p.registerDaemon(t.Context(), "d3", "w1")

	assert.ElementsMatch(t, []string{"d1", "d3"}, p.ConnectedIn("w1"))
	assert.Empty(t, p.ConnectedIn("w3"), "a workspace without daemons lists some")
	assert.ElementsMatch(t, []string{"d1", "d2", "d3"}, p.Connected())
}

// Marks, pokes and disconnects from every side at once must not race.
func TestPool_PokeStorm(t *testing.T) {
	p := newTestPool(t)

	const daemons = 32
	for i := range daemons {
		p.registerDaemon(t.Context(), fmt.Sprintf("d%02d", i), "w1")
	}

	var wg sync.WaitGroup
	for i := range daemons {
		id := fmt.Sprintf("d%02d", i)
		wg.Go(func() {
			p.mu.RLock()
			c := p.byID[id]
			p.mu.RUnlock()
			for n := range 200 {
				p.mark("w1")
				c.want([]byte{byte(n)})
				c.heartbeat([]byte{byte(n + 1)})
			}
			p.unregisterDaemon(id, c)
		})
	}
	wg.Wait()
}

// A daemon is woken when what it holds is not what it should, and a burst of changes is one queued update that
// carries the latest.
func TestPool_PokeCoalesces(t *testing.T) {
	p := newTestPool(t)
	c := p.registerDaemon(t.Context(), "d1", "w1")
	defer p.unregisterDaemon("d1", c)
	other := p.registerDaemon(t.Context(), "d2", "w2")
	defer p.unregisterDaemon("d2", other)

	c.want([]byte("a"))
	require.Empty(t, c.state, "woken before a heartbeat said what it holds")
	c.heartbeat([]byte("a"))
	require.Empty(t, c.state, "woken although it holds what it should")

	for n := range 100 {
		c.want([]byte{byte(n)})
	}
	require.Len(t, c.state, 1, "queued state updates")
	<-c.state
	require.Equal(t, []byte{99}, c.update().GetStateUpdate().GetStateHash(), "the update carries an old hash")
	require.Empty(t, other.state, "the other daemon got state updates")

	// The daemon may have synced since its last heartbeat, so a change back to what that one held wakes it too.
	c.want([]byte("a"))
	require.Len(t, c.state, 1, "not woken for a change back to what it last said it holds")
	<-c.state
	c.want([]byte("a"))
	require.Empty(t, c.state, "woken by a pass that changed nothing")
}

// Coalescing state updates never drops a queued control message.
func TestPool_PokeKeepsControlMessages(t *testing.T) {
	p := newTestPool(t)
	c := p.registerDaemon(t.Context(), "d1", "w1")
	defer p.unregisterDaemon("d1", c)

	rid := "r1"
	relayOpen := &nokkuv1.ConnectResponse{
		Msg: &nokkuv1.ConnectResponse_RelayOpen{
			RelayOpen: &nokkuv1.RelayOpen{RelayId: &rid},
		},
	}
	require.NoError(t, p.sendToDaemonWait(t.Context(), "d1", relayOpen, time.Second), "queue relay open")
	c.heartbeat(nil)
	for n := range 10 {
		c.want([]byte{byte(n)})
	}
	select {
	case msg := <-c.send:
		require.NotNil(t, msg.GetRelayOpen(), "state storm replaced a control message")
	default:
		t.Fatal("control message lost after state storm")
	}
}

// The lookup can return a connection a reconnect closes before the send. Its
// buffer may have room, a message there is never read.
func TestPool_SendSkipsAClosedConnection(t *testing.T) {
	p := newTestPool(t)
	c := p.registerDaemon(t.Context(), "d1", "w1")
	c.cancel()
	rid := "r1"
	relayOpen := &nokkuv1.ConnectResponse{
		Msg: &nokkuv1.ConnectResponse_RelayOpen{RelayOpen: &nokkuv1.RelayOpen{RelayId: &rid}},
	}
	for range 20 {
		require.Error(t, p.sendToDaemonWait(t.Context(), "d1", relayOpen, time.Second),
			"a closed connection took the message")
	}
}

// A reconnect while the send waits hands the message to the new connection.
func TestPool_SendFollowsAReconnect(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		p := newTestPool(t)
		old := p.registerDaemon(t.Context(), "d1", "w1")
		for range sendBufferSize {
			old.send <- &nokkuv1.ConnectResponse{}
		}
		rid := "r1"
		relayOpen := &nokkuv1.ConnectResponse{
			Msg: &nokkuv1.ConnectResponse_RelayOpen{RelayOpen: &nokkuv1.RelayOpen{RelayId: &rid}},
		}
		sent := make(chan error, 1)
		go func() { sent <- p.sendToDaemonWait(t.Context(), "d1", relayOpen, 5*time.Second) }()
		synctest.Wait()

		renewed := p.registerDaemon(t.Context(), "d1", "w1")
		require.NoError(t, <-sent, "the send gave up on the reconnect")
		require.NotNil(t, (<-renewed.send).GetRelayOpen(), "the new connection did not get the message")
	})
}

// RequestRelay may time out while registerRelay closes the pending channel.
func TestPool_RelayRequestRace(t *testing.T) {
	p := newTestPool(t)
	p.registerDaemon(t.Context(), "d1", "w1")

	const relays = 128
	var wg sync.WaitGroup
	for i := range relays {
		rid := fmt.Sprintf("r%d", i)
		wg.Add(2)
		go func() {
			defer wg.Done()
			ctx, cancel := context.WithTimeout(t.Context(), 20*time.Millisecond)
			defer cancel()
			if r, err := p.RequestRelay(ctx, "d1", rid, "u1", ""); err == nil {
				r.close()
			}
		}()
		go func() {
			defer wg.Done()
			time.Sleep(time.Duration(i%3) * time.Millisecond)
			if r := p.registerRelay(rid, "d1"); r != nil {
				p.UnregisterRelay(rid)
			}
		}()
	}
	wg.Wait()

	p.mu.RLock()
	defer p.mu.RUnlock()
	assert.Empty(t, p.pendingRelays, "pending relay requests left behind")
	assert.Empty(t, p.relays, "relays left behind")
}

// An over-limit request never reaches the daemon, and released slots come back.
func TestPool_RelayCap(t *testing.T) {
	p := newTestPool(t)
	p.registerDaemon(t.Context(), "d1", "w1")

	var wg sync.WaitGroup
	for i := range maxRelaysPerPrincipal {
		rid := fmt.Sprintf("r%d", i)
		wg.Go(func() {
			ctx, cancel := context.WithTimeout(t.Context(), time.Second)
			defer cancel()
			_, err := p.RequestRelay(ctx, "d1", rid, "u1", "")
			assert.NoError(t, err, "RequestRelay %s", rid)
		})
		waitRelayPending(t, p, rid)
		require.NotNil(t, p.registerRelay(rid, "d1"), "relay %s was not pending", rid)
	}
	wg.Wait()

	_, err := p.RequestRelay(t.Context(), "d1", "over", "u1", "")
	require.ErrorIs(t, err, ErrRelayLimit, "over-cap request")

	// Another principal passes the cap and ends in the pending wait instead.
	ctx, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
	defer cancel()
	_, err = p.RequestRelay(ctx, "d1", "other", "u2", "")
	require.NotErrorIs(t, err, ErrRelayLimit, "u2 must not be blocked by u1's cap")

	for i := range maxRelaysPerPrincipal {
		p.UnregisterRelay(fmt.Sprintf("r%d", i))
	}
	// Reusable. Nothing registers it, so the pending wait needs a bound.
	ctx2, cancel2 := context.WithTimeout(t.Context(), 50*time.Millisecond)
	defer cancel2()
	_, err = p.RequestRelay(ctx2, "d1", "again", "u1", "")
	require.NotErrorIs(t, err, ErrRelayLimit, "released slots must be reusable")
}

// Requests the daemon has not answered yet count toward the cap too.
func TestPool_RelayCapCountsWaitingRequests(t *testing.T) {
	p := newTestPool(t)
	c := p.registerDaemon(t.Context(), "d1", "w1")
	go func() {
		for {
			select {
			case <-c.send:
			case <-t.Context().Done():
				return
			}
		}
	}()

	ctx, cancel := context.WithCancel(t.Context())
	var wg sync.WaitGroup
	for i := range maxRelaysPerPrincipal {
		rid := fmt.Sprintf("r%d", i)
		wg.Go(func() { _, _ = p.RequestRelay(ctx, "d1", rid, "u1", "") })
		waitRelayPending(t, p, rid)
	}
	_, err := p.RequestRelay(t.Context(), "d1", "over", "u1", "")
	require.ErrorIs(t, err, ErrRelayLimit, "waiting requests did not count toward the cap")

	cancel()
	wg.Wait()
	again, cancelAgain := context.WithTimeout(t.Context(), 50*time.Millisecond)
	defer cancelAgain()
	_, err = p.RequestRelay(again, "d1", "again", "u1", "")
	require.NotErrorIs(t, err, ErrRelayLimit, "requests that gave up kept their slots")
}

// A relay is claimed once, and only by the daemon it was asked of.
func TestPool_RelayIsClaimedOnce(t *testing.T) {
	p := newTestPool(t)
	p.registerDaemon(t.Context(), "d1", "w1")
	p.registerDaemon(t.Context(), "d2", "w1")

	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	res := make(chan error, 1)
	go func() {
		_, err := p.RequestRelay(ctx, "d1", "r1", "u1", "")
		res <- err
	}()
	waitRelayPending(t, p, "r1")
	require.Nil(t, p.registerRelay("r1", "d2"), "another daemon claimed the relay")
	require.NotNil(t, p.registerRelay("r1", "d1"), "the asked daemon could not claim it")
	require.NoError(t, <-res, "RequestRelay")
	require.Nil(t, p.registerRelay("r1", "d1"), "a second Ready claimed a bridged relay")
	p.UnregisterRelay("r1")
}

// A request to a stuck daemon ends with its own ctx and leaves nothing held.
func TestPool_RelayRequestEndsWithItsContext(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		p := newTestPool(t)
		c := p.registerDaemon(t.Context(), "d1", "w1")
		for range cap(c.send) {
			c.send <- &nokkuv1.ConnectResponse{}
		}

		ctx, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
		defer cancel()
		start := time.Now()
		_, err := p.RequestRelay(ctx, "d1", "r1", "u1", "")
		require.ErrorIs(t, err, context.DeadlineExceeded)
		assert.Equal(t, 50*time.Millisecond, time.Since(start), "the request outlived its context")

		p.mu.RLock()
		defer p.mu.RUnlock()
		assert.Empty(t, p.pendingRelays, "the pending request was left behind")
	})
}

// A relay through request and register, with bytes in both directions.
func TestPool_RelayBridging(t *testing.T) {
	p := newTestPool(t)
	p.registerDaemon(t.Context(), "d1", "w1")

	type result struct {
		r   *Relay
		err error
	}
	res := make(chan result, 1)
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	go func() {
		r, err := p.RequestRelay(ctx, "d1", "r1", "u1", "")
		res <- result{r, err}
	}()
	waitRelayPending(t, p, "r1")
	relay := p.registerRelay("r1", "d1")
	require.NotNil(t, relay, "relay was not pending")
	got := <-res
	require.NoError(t, got.err, "RequestRelay")

	require.Nil(t, p.registerRelay("ghost", "d1"), "unknown relay id must not register")

	relay.toDaemon <- []byte("ping")
	relay.toUser <- []byte("pong")
	assert.Equal(t, "ping", string(<-relay.toDaemon), "ToDaemon")
	assert.Equal(t, "pong", string(<-relay.toUser), "ToUser")

	select {
	case <-relay.done():
		t.Fatal("relay closed before unregister")
	default:
	}

	p.UnregisterRelay("r1")
	select {
	case <-relay.done():
	default:
		t.Fatal("relay not closed by UnregisterRelay")
	}
	p.UnregisterRelay("r1")

	p.mu.RLock()
	defer p.mu.RUnlock()
	assert.Empty(t, p.relays, "the relay is still held")
}

// A relay runs on its own stream. nokkud keeps it across a control-stream
// reconnect, so the core must not cut it either.
func TestPool_RelayOutlivesTheControlStream(t *testing.T) {
	p := newTestPool(t)
	c := p.registerDaemon(t.Context(), "d1", "w1")

	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	res := make(chan *Relay, 1)
	go func() {
		r, err := p.RequestRelay(ctx, "d1", "r1", "u1", "")
		assert.NoError(t, err, "RequestRelay")
		res <- r
	}()
	waitRelayPending(t, p, "r1")
	require.NotNil(t, p.registerRelay("r1", "d1"), "relay was not pending")
	relay := <-res
	require.NotNil(t, relay)

	again := p.registerDaemon(t.Context(), "d1", "w1")
	p.unregisterDaemon("d1", c)
	p.unregisterDaemon("d1", again)
	select {
	case <-relay.done():
		t.Fatal("the control stream ending closed the relay")
	default:
	}

	p.UnregisterRelay("r1")
	<-relay.done()
}

// A daemon is behind only on what it had a whole heartbeat to reach.
func TestHeartbeatFindsADaemonThatFellBehind(t *testing.T) {
	c := &daemonConn{state: make(chan struct{}, 1)}
	v5, v6, v7, v9 := []byte("5"), []byte("6"), []byte("7"), []byte("9")
	assert.False(t, c.heartbeat(nil), "nothing is wanted yet")
	c.want(v5)
	assert.False(t, c.heartbeat(nil), "the first heartbeat has nothing to compare with")
	c.want(v7)
	assert.False(t, c.heartbeat(v5), "a daemon that reached what the last heartbeat wanted")
	assert.Nil(t, c.behindSince.Load())

	assert.True(t, c.heartbeat(v6), "a daemon still short of what the last heartbeat wanted")
	since := c.behindSince.Load()
	require.NotNil(t, since)
	assert.False(t, c.heartbeat(v6), "falling behind is reported once")
	assert.Equal(t, since, c.behindSince.Load(), "the first moment stays")

	c.want(v9)
	assert.False(t, c.heartbeat(v7), "a daemon that caught up")
	assert.Nil(t, c.behindSince.Load())

	c.want([]byte("11"))
	assert.False(t, c.heartbeat(v6), "flapping back behind right away is not reported again")
	require.NotNil(t, c.behindSince.Load(), "the console still sees it as behind")
}

// The heartbeat is up to 30 s old, so a revoke right after a grant must still wake the daemon.
func TestARevokeRightAfterAGrantWakesTheDaemon(t *testing.T) {
	c := &daemonConn{state: make(chan struct{}, 1)}
	before, granted := []byte("before the grant"), []byte("with the grant")
	woken := func() bool {
		select {
		case <-c.state:
			return true
		default:
			return false
		}
	}

	c.want(before)
	c.heartbeat(before)
	require.False(t, woken(), "a daemon in step was woken")
	c.want(before)
	require.False(t, woken(), "a pass that changed nothing woke the daemon")

	c.want(granted)
	require.True(t, woken(), "the grant did not wake the daemon")
	// The daemon syncs and holds the grant now. Its next heartbeat is up to 30 s away.
	c.want(before)
	assert.True(t, woken(), "the revoke waits for the next heartbeat")
}

// A deleted or rejected daemon that ignores the update still loses its stream.
func TestADaemonThatIsGoneLosesItsStream(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		p := newTestPool(t)
		c := p.registerDaemon(t.Context(), "d1", "w1")
		c.heartbeat([]byte("what it held"))

		// The stub database knows no daemon, so this one reads as deleted.
		require.NoError(t, p.reconcile(t.Context(), "w1", []*daemonConn{c}))
		require.Len(t, c.state, 1, "the daemon was not told")
		require.NoError(t, c.ctx.Err(), "cut before an honest daemon could sync")

		time.Sleep(dropGrace + time.Second)
		synctest.Wait()
		require.Error(t, c.ctx.Err(), "a daemon that is gone kept its stream")
	})
}

func (c *passConn) TenantTx(ctx context.Context, _ func(*db.Queries) error) error {
	c.turns = append(c.turns, actor.WorkspaceIDFromContext(ctx))
	if c.during != nil {
		c.during()
	}
	return c.err
}

func fleetOf(t *testing.T, p *Pool, workspaceID string, n int) []*daemonConn {
	t.Helper()
	conns := make([]*daemonConn, n)
	for i := range conns {
		conns[i] = p.registerDaemon(t.Context(), fmt.Sprintf("%s-%d", workspaceID, i), workspaceID)
	}
	return conns
}

func TestAHugeWorkspaceTakesTurns(t *testing.T) {
	conn := &passConn{}
	p := newPool(conn, nil)
	fleetOf(t, p, "huge", 2*sliceSize+1)
	fleetOf(t, p, "small", 1)
	p.mark("huge")
	p.mark("small")

	assert.Zero(t, p.round(t.Context()), "the rest of the huge one is due at once")
	assert.ElementsMatch(t, []string{"huge", "small"}, conn.turns, "one slice each")
	assert.Zero(t, p.round(t.Context()))
	assert.Positive(t, p.round(t.Context()))
	assert.Equal(t, []string{"huge", "huge"}, conn.turns[2:])
}

// The daemons looked at before the change need another look, the rest sees it anyway.
func TestAChangeDuringAPassReachesEveryDaemon(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		conn := &passConn{}
		p := newPool(conn, nil)
		conns := fleetOf(t, p, "w1", 3*sliceSize)
		p.mark("w1")
		p.round(t.Context())
		joined := p.registerDaemon(t.Context(), "joined", "w1")
		p.join(joined)
		p.round(t.Context())

		p.mark("w1")
		conns = append(conns, joined)
		for _, c := range conns {
			c.wanted = nil
		}
		for range 4 {
			p.round(t.Context())
		}
		for _, c := range conns {
			require.NotNil(t, c.wanted, "%s was not looked at after the change", c.daemonID)
		}
		time.Sleep(mergeWindow)
		p.round(t.Context())
		assert.Len(t, conn.turns, 2+4, "a pass ran for nothing")
	})
}

func TestAJoinCostsNoPass(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		conn := &passConn{}
		p := newPool(conn, nil)
		conns := fleetOf(t, p, "w1", 2*sliceSize)
		p.join(conns[0])
		p.round(t.Context())
		assert.NotNil(t, conns[0].wanted, "the daemon that joined was not looked at")
		assert.Nil(t, conns[1].wanted, "another daemon was looked at")
		time.Sleep(mergeWindow)
		p.round(t.Context())
		assert.Len(t, conn.turns, 1)

		// One that joins while a pass runs does not wait for its end.
		p.mark("w1")
		p.round(t.Context())
		late := p.registerDaemon(t.Context(), "late", "w1")
		conn.during = func() { p.join(conns[1]) }
		p.join(late)
		p.round(t.Context())
		assert.NotNil(t, late.wanted)
		assert.Equal(t, []*daemonConn{conns[1]}, p.passes["w1"].joined, "one that joined during the slice was lost")
	})
}

// A slice that failed says nothing about its daemons. It must not read as if they were deleted.
func TestAFailedSliceIsTriedAgain(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		conn := &passConn{err: errors.New("the database is away")}
		p := newPool(conn, nil)
		c := fleetOf(t, p, "w1", 1)[0]
		p.mark("w1")

		assert.Equal(t, time.Second, p.round(t.Context()))
		p.mark("w1")
		p.round(t.Context())
		require.Len(t, conn.turns, 1, "tried again without a wait")
		time.Sleep(time.Second)
		assert.Equal(t, 2*time.Second, p.round(t.Context()), "the wait does not grow")
		time.Sleep(2 * dropGrace)
		require.NoError(t, c.ctx.Err(), "a failed slice cut a daemon off")
		assert.Nil(t, c.wanted)

		conn.err = nil
		p.round(t.Context())
		assert.NotNil(t, c.wanted, "the failed slice was dropped")
	})
}
