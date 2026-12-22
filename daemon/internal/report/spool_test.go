package report

import (
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	nokkuv1 "github.com/nokku-sh/nokku/gen/nokku/v1"
)

const (
	opens    = nokkuv1.ConnectionEventKind_CONNECTION_EVENT_KIND_OPEN
	commands = nokkuv1.ConnectionEventKind_CONNECTION_EVENT_KIND_COMMAND
	refusals = nokkuv1.ConnectionEventKind_CONNECTION_EVENT_KIND_REFUSED
)

func event(id string) Event {
	return Event{ConnectionID: id, Kind: opens, Time: time.Now().Truncate(time.Second), Principal: "p"}
}

// What the core has not acked is still there after a restart, in order.
func TestSpoolOutlivesARestart(t *testing.T) {
	path := filepath.Join(t.TempDir(), "reports")
	s := Open(path)
	for _, id := range []string{"a", "b", "c"} {
		s.Add(event(id))
	}
	select {
	case <-s.Ready():
	default:
		t.Fatal("an added event did not wake the sender")
	}
	sent, _ := s.Next()
	require.Len(t, sent, 3)
	again, _ := s.Next()
	assert.Equal(t, sent, again, "events must stay until the core acked them")

	s.Done(2, 0)
	s.Add(event("d"))

	restarted := Open(path)
	left, _ := restarted.Next()
	require.Len(t, left, 2)
	assert.Equal(t, "c", left[0].ConnectionID)
	assert.Equal(t, "d", left[1].ConnectionID)
	assert.True(t, sent[2].Time.Equal(left[0].Time))

	restarted.Done(2, 0)
	left, _ = Open(path).Next()
	assert.Empty(t, left, "acked events came back after a restart")
}

// A core that stays away must not fill the disk. What does not fit is counted, and the count goes with a report.
func TestSpoolDropsWhenFull(t *testing.T) {
	s := Open(filepath.Join(t.TempDir(), "reports"))
	for range maxEvents + 3 {
		s.Add(event("x"))
	}
	events, dropped := s.Next()
	assert.Len(t, events, batch, "one report carries one batch")
	assert.EqualValues(t, 3, dropped)

	s.Done(len(events), dropped)
	_, dropped = s.Next()
	assert.Zero(t, dropped, "a drop was reported twice")
	s.Add(event("y"))
	_, dropped = s.Next()
	assert.Zero(t, dropped, "there is room again")
}

// A loop of commands must not cost the log who connected, and a stream of refusals must cost it neither.
func TestSpoolKeepsRoomForConnections(t *testing.T) {
	s := &Spool{path: filepath.Join(t.TempDir(), "reports"), ready: make(chan struct{}, 1)}
	fill := func(kind nokkuv1.ConnectionEventKind) (added int) {
		before := len(s.events)
		// Straight into memory, 10,000 file writes are slow.
		for len(s.events) < room(kind) {
			s.events = append(s.events, Event{Kind: kind})
		}
		dropped := s.dropped
		s.Add(Event{Kind: kind})
		require.Equal(t, dropped+1, s.dropped, "one past its room got in")
		return len(s.events) - before
	}
	assert.Positive(t, fill(refusals))
	assert.Positive(t, fill(commands), "refusals left no room for commands")
	s.Add(event("who"))
	assert.Equal(t, "who", s.events[len(s.events)-1].ConnectionID, "commands left no room for a connection")
}

// A command can be 256 KB, and a hundred of those fit in no message.
func TestSpoolCutsWhatAClientMakesLong(t *testing.T) {
	path := filepath.Join(t.TempDir(), "reports")
	s := Open(path)
	long := strings.Repeat("ä", 200_000)
	s.Add(Event{Kind: commands, Principal: long, KeyID: long, Remote: long, Client: long, Detail: long})
	s.Add(Event{Kind: commands, Detail: "ls"})
	for _, spool := range []*Spool{s, Open(path)} {
		events, _ := spool.Next()
		require.Len(t, events, 2)
		for _, field := range []string{events[0].Principal, events[0].KeyID, events[0].Remote, events[0].Client} {
			assert.LessOrEqual(t, len(field), maxField)
		}
		assert.LessOrEqual(t, len(events[0].Detail), maxDetail)
		assert.True(t, strings.HasSuffix(events[0].Detail, "ä..."), "a cut command does not say so")
		assert.Equal(t, "ls", events[1].Detail)
	}
}
