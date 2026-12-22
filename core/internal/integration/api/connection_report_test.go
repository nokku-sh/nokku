//go:build integration

package api_test

import (
	"encoding/json/v2"
	"math"
	"slices"
	"strings"
	"testing"
	"time"
	"uuid"

	"connectrpc.com/connect/v2"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/types/known/timestamppb"

	nokkuv1 "github.com/nokku-sh/nokku/gen/nokku/v1"
	"github.com/nokku-sh/nokku/gen/nokku/v1/nokkuv1connect"
	nklogin "github.com/nokku-sh/nokku/internal/login"

	"github.com/nokku-sh/nokku/core/internal/db"
)

// A daemon reports who logged in. Both ends of a connection land in the audit log, written by the daemon and about
// the person. A report that comes twice is stored once, and a flood from one daemon is held back.
func TestConnectionReport(t *testing.T) {
	cfg, srv := newTestAPI(t)
	ws := testWorkspace.ID
	key, enrolled := enrollTestDaemon(t, cfg, srv, ws, true)
	person := seedUser(t, cfg, ws, nokkuv1.WorkspaceRole_WORKSPACE_ROLE_MEMBER)
	principal := nklogin.Principal(person.ID, enrolled.GetTargetId(), "deploy")

	// A stream takes its headers from the context, the client's interceptors only see unary calls.
	ctx, call := connect.NewClientContext(t.Context())
	call.RequestHeader().Set("Authorization", "DPoP "+enrolled.GetAccessToken())
	call.RequestHeader().Set("DPoP", dpopProof(t, cfg, key,
		nokkuv1connect.DaemonControlServiceConnectProcedure, enrolled.GetAccessToken()))
	stream, err := nokkuv1connect.NewDaemonControlServiceClient(clientOn(srv)).Connect(ctx)
	require.NoError(t, err)
	acks := make(chan struct{}, 8)
	go func() {
		for {
			msg, err := stream.Receive()
			if err != nil {
				return
			}
			if msg.GetConnectionReportAck() != nil {
				acks <- struct{}{}
			}
		}
	}()
	acked := func(within time.Duration) bool {
		select {
		case <-acks:
			return true
		case <-time.After(within):
			return false
		}
	}
	send := func(events ...*nokkuv1.ConnectionEvent) {
		t.Helper()
		require.NoError(t, stream.Send(&nokkuv1.ConnectRequest{Msg: &nokkuv1.ConnectRequest_ConnectionReport{
			ConnectionReport: &nokkuv1.ConnectionReport{Events: events},
		}}))
	}
	const (
		opens   = nokkuv1.ConnectionEventKind_CONNECTION_EVENT_KIND_OPEN
		closes  = nokkuv1.ConnectionEventKind_CONNECTION_EVENT_KIND_CLOSE
		command = nokkuv1.ConnectionEventKind_CONNECTION_EVENT_KIND_COMMAND
		refused = nokkuv1.ConnectionEventKind_CONNECTION_EVENT_KIND_REFUSED
	)
	at := time.Now().Add(-time.Hour).Truncate(time.Second)
	event := func(connectionID string, kind nokkuv1.ConnectionEventKind) *nokkuv1.ConnectionEvent {
		return &nokkuv1.ConnectionEvent{
			Id:            new(uuid.NewV7().String()),
			ConnectionId:  &connectionID,
			Kind:          &kind,
			Time:          timestamppb.New(at),
			Principal:     &principal,
			KeyId:         new("key-1"),
			RemoteAddr:    new("203.0.113.9:5022"),
			ClientVersion: new("SSH-2.0-OpenSSH_10.0"),
		}
	}
	about := func(target string) []*db.ListAuditLogsRow {
		var rows []*db.ListAuditLogsRow
		inWorkspace(t, cfg, ws, func(q *db.Queries) (err error) {
			rows, err = q.ListAuditLogs(t.Context(), &db.ListAuditLogsParams{Target: &target, Limit: 500})
			return err
		})
		return rows
	}

	connection := uuid.NewV7().String()
	report := []*nokkuv1.ConnectionEvent{event(connection, opens), event(connection, closes)}
	send(report...)
	require.True(t, acked(5*time.Second), "the core did not ack the report")
	// As if the ack was lost: the daemon sends the same report again.
	send(report...)
	require.True(t, acked(5*time.Second), "the core did not ack the report it had already")

	rows := about(person.ID)
	require.Len(t, rows, 2, "a report that came twice must be stored once")
	// Newest first, and the close was written after the open.
	closed, opened := rows[0], rows[1]
	assert.Equal(t, "ConnectionClose", closed.Action)
	assert.Equal(t, "ConnectionOpen", opened.Action)
	assert.Equal(t, enrolled.GetTargetId(), opened.ActorID, "the daemon is the one who says so")
	assert.Equal(t, "daemon", opened.ActorKind)
	assert.NotEmpty(t, opened.ActorName, "the daemon goes by its server's name")
	var details struct {
		Username string    `json:"username"`
		Subject  string    `json:"subject"`
		Target   string    `json:"target"`
		KeyID    string    `json:"key_id"`
		Remote   string    `json:"remote"`
		At       time.Time `json:"at"`
	}
	require.NoError(t, json.Unmarshal(opened.Details, &details))
	assert.Equal(t, "deploy", details.Username)
	assert.Equal(t, person.Name, details.Subject, "the person is named as the core knows them")
	assert.Equal(t, opened.ActorName, details.Target)
	assert.Equal(t, "key-1", details.KeyID)
	assert.Equal(t, "203.0.113.9:5022", details.Remote)
	assert.True(t, at.Equal(details.At), "the daemon's time is kept next to the core's")
	assert.WithinDuration(t, time.Now(), opened.Timestamp, time.Minute, "the row's own time is the core's")

	// A principal the core never signed is kept as sent, about nobody.
	forged := event(uuid.NewV7().String(), opens)
	forged.Principal = new("root")
	send(forged)
	require.True(t, acked(5*time.Second))
	assert.Len(t, about(person.ID), 2)

	// A client picks its own version line. One the log cannot hold must not stay first in the daemon's spool.
	crafted := event(uuid.NewV7().String(), opens)
	crafted.ClientVersion = new("SSH-2.0-nul\x00here")
	crafted.KeyId = new("\\u0000 as text")
	send(crafted)
	require.True(t, acked(5*time.Second), "a NUL in a report ended the stream with no ack")
	send(event(uuid.NewV7().String(), opens))
	require.True(t, acked(5*time.Second), "no report got through after the crafted one")
	rows = about(person.ID)
	require.Len(t, rows, 4)
	var kept struct {
		Client string `json:"client"`
		KeyID  string `json:"key_id"`
	}
	require.NoError(t, json.Unmarshal(rows[1].Details, &kept))
	assert.Equal(t, "SSH-2.0-nulhere", kept.Client)
	assert.Equal(t, `\u0000 as text`, kept.KeyID, "text that only reads like a NUL is kept")

	// Two commands of one connection are two rows. A long one is cut.
	first, second := event(connection, command), event(connection, command)
	first.Detail = new("systemctl restart app")
	second.Detail = new(strings.Repeat("x", 300_000))
	turnedAway := event(uuid.NewV7().String(), refused)
	turnedAway.Detail = new("certificate presented for \"root\"")
	send(first, second, turnedAway)
	require.True(t, acked(5*time.Second))
	rows = about(person.ID)
	require.Len(t, rows, 7)
	var said struct {
		Command string `json:"command"`
		Reason  string `json:"reason"`
	}
	assert.Equal(t, "ConnectionRefused", rows[0].Action)
	assert.False(t, rows[0].Ok)
	inWorkspace(t, cfg, ws, func(q *db.Queries) error {
		denied, err := q.ListAuditLogs(t.Context(), &db.ListAuditLogsParams{
			Target: &person.ID, Outcome: new("denied"), Limit: 500,
		})
		assert.Len(t, denied, 1, "the denied filter misses a refused certificate")
		return err
	})
	require.NoError(t, json.Unmarshal(rows[0].Details, &said))
	assert.Equal(t, `certificate presented for "root"`, said.Reason)
	require.NoError(t, json.Unmarshal(rows[1].Details, &said))
	assert.Len(t, said.Command, 1024)
	assert.Equal(t, "ConnectionCommand", rows[2].Action)
	require.NoError(t, json.Unmarshal(rows[2].Details, &said))
	assert.Equal(t, "systemctl restart app", said.Command)

	// What makes no sense is counted. It never ends the stream, revokes come over the same one.
	noID, noKind, badTime := event(connection, command), event(connection, 99), event(connection, command)
	noID.Id = new("not an id")
	badTime.Time = &timestamppb.Timestamp{Seconds: math.MaxInt64}
	oddSubject := event(connection, command)
	oddSubject.Principal = new("urn:uuid:" + person.ID + "@" + enrolled.GetTargetId() + ":root")
	send(noID, noKind, badTime, oddSubject)
	require.True(t, acked(5*time.Second), "a malformed event ended the stream")
	assert.Len(t, about(person.ID), 8, "the event with a bad time is kept without it")
	send(event(connection, nokkuv1.ConnectionEventKind_CONNECTION_EVENT_KIND_SHELL))
	require.True(t, acked(5*time.Second), "the core did not ack a shell")
	assert.Equal(t, "ConnectionShell", about(person.ID)[0].Action)
	send(&nokkuv1.ConnectionEvent{})
	require.True(t, acked(5*time.Second), "an empty event ended the stream")
	lost := slices.DeleteFunc(about(enrolled.GetTargetId()), func(r *db.ListAuditLogsRow) bool {
		return r.Action != "ConnectionReportsDropped"
	})
	require.Len(t, lost, 2)
	var dropped struct {
		Count     int `json:"count"`
		Malformed int `json:"malformed"`
	}
	require.NoError(t, json.Unmarshal(lost[1].Details, &dropped))
	assert.Equal(t, 2, dropped.Count)
	assert.Equal(t, 2, dropped.Malformed)

	// The burst is 200 events. What comes after waits for its ack, at 20 events a second.
	flood := func() []*nokkuv1.ConnectionEvent {
		events := make([]*nokkuv1.ConnectionEvent, 100)
		for i := range events {
			events[i] = event(uuid.NewV7().String(), opens)
		}
		return events
	}
	send(flood()...)
	require.True(t, acked(5*time.Second))
	send(flood()...)
	send(flood()...)
	acked(5 * time.Second)
	assert.False(t, acked(time.Second), "a flood from one daemon went straight into the audit log")
	assert.Less(t, len(about(person.ID)), 8+300)
}

// A database that takes no rows gives no ack and ends the stream, so the daemon keeps its events for the next one.
func TestConnectionReportWaitsForTheDatabase(t *testing.T) {
	f := newPassFixture(t)
	d := f.daemons[0]
	blockAuditWrites(t)
	require.NoError(t, d.stream.Send(&nokkuv1.ConnectRequest{Msg: &nokkuv1.ConnectRequest_ConnectionReport{
		ConnectionReport: &nokkuv1.ConnectionReport{Events: []*nokkuv1.ConnectionEvent{{
			Id: new(uuid.NewV7().String()), ConnectionId: new(uuid.NewV7().String()),
			Kind: new(nokkuv1.ConnectionEventKind_CONNECTION_EVENT_KIND_OPEN), Principal: &f.principal[0],
		}}},
	}}))
	assert.Eventually(t, func() bool { return !f.cfg.Pool.IsConnected(d.target) },
		5*time.Second, 10*time.Millisecond, "the stream went on without the rows")
}
