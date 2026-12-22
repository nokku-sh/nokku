package audit

import (
	"cmp"
	"context"
	"errors"
	"log/slog"
	"strings"
	"time"
	"uuid"

	"connectrpc.com/connect/v2"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/types/descriptorpb"

	nokkuv1 "github.com/nokku-sh/nokku/gen/nokku/v1"

	"github.com/nokku-sh/nokku/core/internal/actor"
	"github.com/nokku-sh/nokku/core/internal/db"
)

const (
	// maxTarget is stored before the request is validated.
	maxTarget = 256
	// auditWriteTimeout bounds what a slow database adds to a request. Far under
	// the minute a stream waits before it reads a row, see ListAuditLogsAfter.
	auditWriteTimeout = 5 * time.Second
)

var errNoEvent = errors.New("audit: this call has no event")

type eventKey struct{}

// targetStream reads the target at decode, before a handler can override it.
type targetStream struct {
	connect.ServerStream

	e *Event
}

// SetTarget is for requests without an id yet, like a create.
func SetTarget(ctx context.Context, target string) {
	if e, ok := ctx.Value(eventKey{}).(*Event); ok {
		e.Target = target
	}
}

// SetAction names what a call did where the RPC's own name says less, like approving a daemon.
func SetAction(ctx context.Context, action string) {
	if e, ok := ctx.Value(eventKey{}).(*Event); ok {
		e.Action = action
	}
}

// Set adds a detail to the current request's audit event. Never pass secrets.
func Set(ctx context.Context, key string, value any) {
	if e, ok := ctx.Value(eventKey{}).(*Event); ok {
		e.Details[key] = value
	}
}

// Intercept sits outside authorization, so denied calls are recorded too.
func (s *Service) Intercept(next connect.ServerFunc) connect.ServerFunc {
	return func(ctx context.Context, spec connect.Spec, stream connect.ServerStream) error {
		if !Records(spec.Schema) {
			return next(ctx, spec, stream)
		}
		_, method, _ := strings.Cut(strings.TrimPrefix(spec.Procedure, "/"), "/")
		e := &Event{Action: method, Details: map[string]any{}}
		e.WorkspaceID = actor.WorkspaceIDFromContext(ctx)
		// A stream may receive past the handler, only unary names the target.
		if spec.StreamType == connect.StreamTypeUnary {
			stream = &targetStream{ServerStream: stream, e: e}
		}
		err := next(context.WithValue(ctx, eventKey{}, e), spec, stream)
		s.finish(ctx, e, err)
		return err
	}
}

func (t *targetStream) Receive(msg any) error {
	if err := t.ServerStream.Receive(msg); err != nil {
		return err
	}
	// Authorization and validation refuse after this, so a refused dry run is skipped too.
	if d, ok := msg.(interface{ GetDryRun() bool }); ok && d.GetDryRun() {
		t.e.written = true
	}
	if m, ok := msg.(proto.Message); ok {
		t.e.Target = cut(requestTarget(m.ProtoReflect()), maxTarget)
	}
	return nil
}

// Records is false for calls the proto marks read-only or unaudited.
func Records(schema any) bool {
	md, ok := schema.(protoreflect.MethodDescriptor)
	if !ok {
		return true
	}
	if opts, _ := md.Options().(*descriptorpb.MethodOptions); opts.GetIdempotencyLevel() == descriptorpb.MethodOptions_NO_SIDE_EFFECTS {
		return false
	}
	access, _ := proto.GetExtension(md.Options(), nokkuv1.E_Access).(*nokkuv1.Access)
	return !access.GetUnaudited()
}

// Tx runs a change to who gets in or what gets recorded. The change and its event commit together or not at all.
func (s *Service) Tx(ctx context.Context, change func(*db.Queries) error) error {
	e, ok := ctx.Value(eventKey{}).(*Event)
	if !ok {
		return errNoEvent
	}
	// A commit can land and still report an error. The failed row then brings the same id and is ignored.
	e.ID = uuid.NewV7().String()
	err := s.conn.TenantTx(ctx, func(q *db.Queries) error {
		if err := change(q); err != nil || e.written {
			return err
		}
		return LogTx(ctx, q, e)
	})
	if err == nil {
		e.written = true
	}
	return err
}

// LogTx is Log inside the transaction of the change, call it last.
func LogTx(ctx context.Context, q *db.Queries, e *Event) error {
	if e.WorkspaceID == "" {
		e.WorkspaceID = actor.WorkspaceIDFromContext(ctx)
	}
	stamp(ctx, q, e, nil)
	return Insert(ctx, q, e)
}

// Log is for work the interceptor cannot see, like a relay opening.
func (s *Service) Log(ctx context.Context, e *Event) {
	if e.WorkspaceID == "" {
		e.WorkspaceID = actor.WorkspaceIDFromContext(ctx)
	}
	s.finish(ctx, e, nil)
}

// Record is for sign-in flows, which have no principal yet and name the actor.
func (s *Service) Record(ctx context.Context, e *Event) {
	if actor.WorkspaceIDFromContext(ctx) == "" {
		return
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), auditWriteTimeout)
	defer cancel()
	if err := RecordTx(ctx, s.conn.Tenant(), e); err != nil {
		slog.Error("failed to write audit log", "action", e.Action, "error", err)
	}
}

// RecordTx is Record inside the transaction of the change, call it last.
func RecordTx(ctx context.Context, q *db.Queries, e *Event) error {
	e.WorkspaceID = actor.WorkspaceIDFromContext(ctx)
	nameActor(ctx, q, e)
	return Insert(ctx, q, e)
}

// Commit writes the event now, for what leaves no other trace, like a
// certificate. The caller refuses on an error, so nothing goes out unlogged.
func (s *Service) Commit(ctx context.Context) error {
	e, ok := ctx.Value(eventKey{}).(*Event)
	if !ok {
		return errNoEvent
	}
	if err := s.Confirm(ctx, e); err != nil {
		return err
	}
	e.written = true
	return nil
}

// Confirm is Log for a caller that must refuse when the row can't be written.
func (s *Service) Confirm(ctx context.Context, e *Event) error {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), auditWriteTimeout)
	defer cancel()
	return LogTx(ctx, s.conn.Tenant(), e)
}

// finish skips calls with no principal or workspace, sign-in records its own.
func (s *Service) finish(ctx context.Context, e *Event, err error) {
	p, _ := actor.PrincipalFromContext(ctx)
	if p.ID == "" || e.WorkspaceID == "" || e.written {
		return
	}
	stamp(ctx, s.conn.Tenant(), e, err)
	// Runs before the answer, so neither shutdown nor a hang-up loses a row.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), auditWriteTimeout)
	defer cancel()
	if err := Insert(ctx, s.conn.Tenant(), e); err != nil {
		slog.Error("failed to write audit log", "action", e.Action, "error", err)
	}
}

// A call with no principal keeps the actor the caller named.
func stamp(ctx context.Context, q *db.Queries, e *Event, err error) {
	p, _ := actor.PrincipalFromContext(ctx)
	if p.ID != "" {
		e.ActorID, e.ActorKind, e.ActorName = p.ID, string(p.Kind), cmp.Or(p.Email, p.Name)
	}
	e.OK = err == nil
	if err != nil {
		if e.Details == nil {
			e.Details = map[string]any{}
		}
		e.Details["code"] = connect.CodeOf(err).String()
	}

	nameActor(ctx, q, e)
}

// nameActor fills a name the caller had no reason to load. A daemon goes by its server's.
func nameActor(ctx context.Context, q *db.Queries, e *Event) {
	if e.ActorName != "" || e.ActorID == "" {
		return
	}
	switch actor.Kind(e.ActorKind) {
	case actor.KindUser, actor.KindCLI:
		if u, err := q.GetUser(ctx, e.ActorID); err == nil {
			e.ActorName = u.Email
		}
	case actor.KindDaemon:
		if names, err := q.GetNames(ctx, []string{e.ActorID}); err == nil {
			e.ActorName = names[0]
		}
	case actor.KindServiceAccount, actor.KindSCIM:
		// Both principals have their name already, a SCIM token goes by its label.
	}
}

// requestTarget reads only id, name and *_id, so no secret reaches the log.
func requestTarget(msg protoreflect.Message) string {
	fields := msg.Descriptor().Fields()
	for _, name := range []protoreflect.Name{"id", "name"} {
		if v := stringField(msg, fields.ByName(name)); v != "" {
			return v
		}
	}
	for i := range fields.Len() {
		fd := fields.Get(i)
		if fd.Name() != "workspace_id" && strings.HasSuffix(string(fd.Name()), "_id") {
			if v := stringField(msg, fd); v != "" {
				return v
			}
		}
	}
	return ""
}

func cut(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return strings.ToValidUTF8(s[:n], "")
}

func stringField(msg protoreflect.Message, fd protoreflect.FieldDescriptor) string {
	if fd == nil || fd.Kind() != protoreflect.StringKind || fd.IsList() || !msg.Has(fd) {
		return ""
	}
	return msg.Get(fd).String()
}
