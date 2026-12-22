package api

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
	"uuid"

	"connectrpc.com/connect/v2"
	"github.com/jackc/pgx/v5"
	gossh "golang.org/x/crypto/ssh"

	nokkuv1 "github.com/nokku-sh/nokku/gen/nokku/v1"
	"github.com/nokku-sh/nokku/gen/nokku/v1/nokkuv1connect"
	"github.com/nokku-sh/nokku/internal/dpop"
	"github.com/nokku-sh/nokku/internal/login"

	"github.com/nokku-sh/nokku/core/internal/actor"
	"github.com/nokku-sh/nokku/core/internal/app"
	"github.com/nokku-sh/nokku/core/internal/audit"
	nokkudaemon "github.com/nokku-sh/nokku/core/internal/daemon"
	"github.com/nokku-sh/nokku/core/internal/db"
	"github.com/nokku-sh/nokku/core/internal/iam"
	"github.com/nokku-sh/nokku/core/internal/recording"
	"github.com/nokku-sh/nokku/core/internal/ssh"
)

const (
	// nokkud stops at 50 MB, so only a daemon that ignores that gets here.
	maxUploadBytes = 64 << 20

	// Bounds one bad daemon. Over it a try retries, the daemon keeps the file.
	maxOpenUploads = 64

	// One upload's bytes on the way to a bucket, before the storage cap sees
	// them. A live session stays open for hours, so limit bytes, not uploads.
	maxUploadMemory = 26 << 20

	// All uploads together. Over it a try is cut and comes again.
	maxCoreUploadMemory = 2 << 30

	// Keeps one hosted workspace from taking the others' share.
	maxWorkspaceUploadMemory = 512 << 20

	// storeTimeout bounds the commit and each transaction after it, each alone.
	storeTimeout = 30 * time.Second
)

// Connect and DaemonRelay come from the embedded pool.
type daemonControlService struct {
	*nokkudaemon.Pool

	cfg *app.Config

	// syncs has a slot for every sync that may run at once. A change on many servers brings them all here together.
	syncs chan struct{}

	uploadsMu sync.Mutex
	uploads   map[string]int   // open uploads by daemon
	held      map[string]int64 // bytes in core memory by workspace
	heldTotal int64
}

func newDaemonControlService(cfg *app.Config) *daemonControlService {
	return &daemonControlService{
		Pool: cfg.Pool,
		cfg:  cfg,
		// Half the database connections, the rest stays free for people.
		syncs:   make(chan struct{}, max(cfg.Conn.Pool.Config().MaxConns/2, 1)),
		uploads: map[string]int{},
		held:    map[string]int64{},
	}
}

func (s *daemonControlService) EnrollDaemon(
	ctx context.Context,
	req *nokkuv1.EnrollDaemonRequest,
) (*nokkuv1.EnrollDaemonResponse, error) {
	ci, ok := connect.CallInfoForServerContext(ctx)
	if !ok {
		return nil, errInternal
	}
	// Bound to the daemon's DPoP key, so a stolen token is useless alone.
	binding, err := s.enrollBinding(ctx, ci)
	if err != nil {
		return nil, err
	}

	out, err := nokkudaemon.Enroll(ctx, s.cfg.Conn, nokkudaemon.EnrollInput{
		Token:         req.GetToken(),
		KeyThumbprint: binding,
		Version:       daemonVersion(ci.RequestHeader().Get("User-Agent")),
		ReqMetadata:   req.GetMetadata(),
		Connected:     s.cfg.Pool.ConnectedIn(actor.WorkspaceIDFromContext(ctx)),
		Settled:       s.cfg.Pool.Settled(),
		// Not in the guard, only a verified token may spend on the cap.
		CanCreate: func(ctx context.Context, workspaceID string) error {
			return s.cfg.Entitlements.CheckResources(ctx, workspaceID)
		},
	})
	if errors.Is(err, nokkudaemon.ErrEnrollToken) {
		return nil, connect.NewError(connect.CodeNotFound, err.Error())
	}
	if err != nil {
		return nil, err
	}
	token, err := s.cfg.IAM.IssueDaemonSession(ctx, out.DaemonID, binding)
	if err != nil {
		return nil, err
	}
	// The call is public, so the audit interceptor has no actor for it.
	s.cfg.Audit.Record(ctx, &audit.Event{
		Action:    "EnrollDaemon",
		ActorID:   out.DaemonID,
		ActorKind: string(actor.KindDaemon),
		ActorName: out.Name,
		Target:    out.DaemonID,
		OK:        true,
	})

	return &nokkuv1.EnrollDaemonResponse{
		TargetId:    &out.DaemonID,
		Config:      out.Config,
		AccessToken: &token,
	}, nil
}

func (s *daemonControlService) SyncDaemon(
	ctx context.Context,
	req *nokkuv1.SyncDaemonRequest,
) (*nokkuv1.SyncDaemonResponse, error) {
	ci, ok := connect.CallInfoForServerContext(ctx)
	if !ok {
		return nil, errInternal
	}

	select {
	case s.syncs <- struct{}{}:
	case <-ctx.Done():
		// The daemon's next heartbeat has it try again.
		return nil, ctx.Err()
	}
	defer func() { <-s.syncs }()
	return nokkudaemon.Sync(ctx, s.cfg.Conn, nokkudaemon.SyncInput{
		DaemonID:    actor.DaemonIDFromContext(ctx),
		Version:     daemonVersion(ci.RequestHeader().Get("User-Agent")),
		ReqMetadata: req.GetMetadata(),
		Users:       req.GetUsers(),
		PrivateIPs:  req.GetPrivateIps(),
	})
}

// SignHostCertificate signs the daemon's host key for its own target.
func (s *daemonControlService) SignHostCertificate(
	ctx context.Context,
	req *nokkuv1.SignHostCertificateRequest,
) (*nokkuv1.SignHostCertificateResponse, error) {
	daemonID := actor.DaemonIDFromContext(ctx)
	var ca *db.SSHCA
	var signer gossh.Signer
	if err := s.cfg.Conn.TenantTx(ctx, func(q *db.Queries) (err error) {
		ca, signer, err = ssh.CASigner(ctx, q, s.cfg.Keyset, gossh.HostCert)
		return err
	}); err != nil {
		return nil, err
	}
	cert, err := ssh.SignCertificate(
		ca,
		signer,
		req.GetPublicKey(),
		[]string{daemonID},
		"nokku:provision:daemon:"+daemonID,
		0,
		gossh.HostCert,
		ssh.Limits{},
	)
	if err != nil {
		return nil, err
	}

	audit.SetTarget(ctx, ca.WorkspaceID)
	audit.Set(ctx, "serial", strconv.FormatUint(cert.Serial, 10))
	audit.Set(ctx, "key_id", cert.KeyId)
	audit.Set(ctx, "principals", cert.ValidPrincipals)
	audit.Set(ctx, "expires_at", ssh.TimeFromUnix(cert.ValidBefore))
	// The event is the cert's only record, written before anyone holds one.
	if err := s.cfg.Audit.Commit(ctx); err != nil {
		return nil, err
	}
	return &nokkuv1.SignHostCertificateResponse{
		SignedCertificate: new(ssh.MarshalKey(cert)),
	}, nil
}

func (s *daemonControlService) UploadRecording(
	ctx context.Context,
	stream nokkuv1connect.DaemonControlServiceUploadRecordingServerStream,
) (*nokkuv1.UploadRecordingResponse, error) {
	daemonID := actor.DaemonIDFromContext(ctx)
	if daemonID == "" {
		return nil, connect.NewError(connect.CodePermissionDenied, "only daemons can upload recordings")
	}

	first, err := stream.Receive()
	if err != nil {
		return nil, connect.NewError(connect.CodeInvalidArgument, "missing recording metadata")
	}
	meta := first.GetMeta()
	if meta == nil || meta.GetId() == "" {
		return nil, connect.NewError(connect.CodeInvalidArgument, "missing recording metadata")
	}

	release, ok := s.takeUploadSlot(daemonID)
	if !ok {
		return nil, errTooManyUploads
	}
	defer release()

	room := s.cfg.Record.HasRoom(ctx, actor.WorkspaceIDFromContext(ctx))
	rec, err := s.resolveUpload(ctx, daemonID, meta, room)
	if err != nil {
		return nil, err
	}
	audit.SetTarget(ctx, rec.ID)
	if rec.Complete {
		// An earlier try got through and its answer was lost.
		return uploadAnswer(rec), nil
	}
	// What arrived before a daemon died is evidence, the writer outlives ctx.
	wctx, abort := context.WithCancel(context.WithoutCancel(ctx))
	defer abort()
	objectID := uuid.NewV7().String()
	w, err := s.cfg.Record.NewWriter(wctx, rec, objectID)
	if err != nil {
		return nil, fmt.Errorf("start recording %s: %w", rec.ID, err)
	}

	workspaceID := actor.WorkspaceIDFromContext(ctx)
	var held int64
	defer func() { s.releaseUploadMemory(workspaceID, held) }()

	msgs, recvErr := receiveApart(ctx, stream)
	var size int64
	var final *nokkuv1.RecordingFinal
	// ended is the answer for an upload that was not taken whole.
	var ended error
receive:
	for final == nil {
		var msg *nokkuv1.UploadRecordingRequest
		select {
		case msg = <-msgs:
		case err := <-recvErr:
			if !errors.Is(err, io.EOF) {
				ended = connect.NewError(connect.CodeUnknown, "recording stream interrupted")
			}
			break receive
		case <-ctx.Done():
			ended = connect.NewError(connect.CodeUnavailable, "the core is shutting down, the rest goes up later")
			break receive
		}
		switch m := msg.GetMsg().(type) {
		case *nokkuv1.UploadRecordingRequest_Chunk:
			data := m.Chunk
			if len(data) == 0 {
				continue
			}
			if size+int64(len(data)) > maxUploadBytes {
				// The daemon keeps the file, unsent until its next start.
				ended = connect.NewError(connect.CodeInvalidArgument, "recording is too large, the rest is cut")
				break receive
			}
			var ok bool
			if held, ok = s.holdUploadMemory(workspaceID, held, int64(len(data))); !ok {
				ended = errTooManyUploads
				break receive
			}
			if err := w.WriteChunk(data); err != nil {
				ended = fmt.Errorf("recording %s: %w", rec.ID, err)
				break receive
			}
			size += int64(len(data))
		case *nokkuv1.UploadRecordingRequest_Final:
			final = m.Final
		}
	}
	// Complete: nothing cut it and every byte of the daemon's file arrived.
	complete := ended == nil && final != nil && final.GetCutReason() == "" && final.GetSizeBytes() == size
	if reason := final.GetCutReason(); reason != "" {
		audit.Set(ctx, "cut_reason", reason)
	}
	if final != nil && final.GetSizeBytes() != size {
		audit.Set(ctx, "missing_bytes", final.GetSizeBytes()-size)
	}

	if rec, err = s.storeUpload(ctx, rec, w, abort, &db.FinishRecordingUploadParams{
		ID:        rec.ID,
		ObjectID:  &objectID,
		SizeBytes: size,
		Complete:  complete,
		EndedAt:   sessionEnd(final),
	}); err != nil {
		return nil, err
	}
	if ended != nil && !rec.Complete {
		// What was stored is kept as a cut recording.
		return nil, ended
	}
	return uploadAnswer(rec), nil
}

// Only the last message ends the session. Any other stream end is one try.
func sessionEnd(final *nokkuv1.RecordingFinal) *time.Time {
	if final == nil {
		return nil
	}
	if t := final.GetEndedAt(); t.IsValid() {
		return new(t.AsTime())
	}
	return new(time.Now())
}

// A daemon deletes its file on this answer alone, never on an error.
func uploadAnswer(rec *db.Recording) *nokkuv1.UploadRecordingResponse {
	return &nokkuv1.UploadRecordingResponse{
		Id:        &rec.ID,
		SizeBytes: &rec.SizeBytes,
		Complete:  &rec.Complete,
	}
}

func (s *daemonControlService) takeUploadSlot(daemonID string) (release func(), ok bool) {
	s.uploadsMu.Lock()
	defer s.uploadsMu.Unlock()
	if s.uploads[daemonID] >= maxOpenUploads {
		return nil, false
	}
	s.uploads[daemonID]++
	return func() {
		s.uploadsMu.Lock()
		defer s.uploadsMu.Unlock()
		if s.uploads[daemonID]--; s.uploads[daemonID] == 0 {
			delete(s.uploads, daemonID)
		}
	}, true
}

// Charges the core and, if hosted, the workspace. Returns the new hold.
func (s *daemonControlService) holdUploadMemory(workspaceID string, held, n int64) (int64, bool) {
	n = min(n, maxUploadMemory-held)
	if n <= 0 {
		return held, true
	}
	s.uploadsMu.Lock()
	defer s.uploadsMu.Unlock()
	if s.heldTotal+n > maxCoreUploadMemory || (s.cfg.SaaS && s.held[workspaceID]+n > maxWorkspaceUploadMemory) {
		return held, false
	}
	s.heldTotal += n
	s.held[workspaceID] += n
	return held + n, true
}

func (s *daemonControlService) releaseUploadMemory(workspaceID string, n int64) {
	s.uploadsMu.Lock()
	defer s.uploadsMu.Unlock()
	s.heldTotal -= n
	if s.held[workspaceID] -= n; s.held[workspaceID] == 0 {
		delete(s.held, workspaceID)
	}
}

// Receive ignores ctx, and a deploy must not wait out its grace on a quiet
// stream. The handler's return closes the stream, which ends the goroutine.
func receiveApart(
	ctx context.Context,
	stream nokkuv1connect.DaemonControlServiceUploadRecordingServerStream,
) (<-chan *nokkuv1.UploadRecordingRequest, <-chan error) {
	msgs := make(chan *nokkuv1.UploadRecordingRequest)
	recvErr := make(chan error, 1)
	go func() {
		for {
			msg, err := stream.Receive()
			if err != nil {
				recvErr <- err
				return
			}
			select {
			case msgs <- msg:
			case <-ctx.Done():
				return
			}
		}
	}()
	return msgs, recvErr
}

// The commit stays out of the transaction, so a hung bucket holds no row or
// connection. Under the row lock the object is kept if it holds at least what
// is stored, a loser goes to the delete queue.
func (s *daemonControlService) storeUpload(
	ctx context.Context,
	opened *db.Recording,
	w *recording.Writer,
	abort func(),
	upload *db.FinishRecordingUploadParams,
) (*db.Recording, error) {
	stored := upload.SizeBytes > 0
	if !stored {
		abort()
	}
	stop := time.AfterFunc(storeTimeout, abort)
	defer stop.Stop()
	var answer error
	// Only Close cleans up after a writer, after abort it drops the object.
	if err := w.Close(); err != nil && stored {
		// Nothing of this try is stored, what an earlier one left still is.
		stored, answer = false, fmt.Errorf("commit recording %s: %w", opened.ID, err)
	}

	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), storeTimeout)
	defer cancel()
	var rec *db.Recording
	err := s.cfg.Conn.TenantTx(ctx, func(q *db.Queries) error {
		var kept bool
		row, err := q.LockRecording(ctx, opened.ID)
		switch {
		case errors.Is(err, pgx.ErrNoRows):
			answer = err
		case err != nil:
			return err
		case !bytes.Equal(row.Key, opened.Key):
			// Remade, or a rotation resealed it. The daemon resends the file.
			answer = pgx.ErrNoRows
		case row.Complete:
			// Another try finished it, the answer says so.
			rec = row
		default:
			kept = stored && upload.SizeBytes >= row.SizeBytes
			// The larger copy wins, even over a shorter one marked complete.
			next := &db.FinishRecordingUploadParams{ID: row.ID, SizeBytes: row.SizeBytes, EndedAt: upload.EndedAt}
			if kept {
				next = upload
			}
			if rec, err = q.FinishRecordingUpload(ctx, next); err != nil {
				return err
			}
		}
		if stored && !kept {
			return q.QueueLostRecordingObject(ctx, *upload.ObjectID)
		}
		return nil
	})
	if err != nil && stored {
		// A rollback leaves the object in no row. A COMMIT whose answer got
		// lost may have kept it though, so the row decides.
		ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), storeTimeout)
		defer cancel()
		err = errors.Join(err, s.cfg.Conn.TenantTx(ctx, func(q *db.Queries) error {
			row, err := q.LockRecording(ctx, opened.ID)
			if err != nil && !errors.Is(err, pgx.ErrNoRows) {
				return err
			}
			if row != nil && row.ObjectID != nil && *row.ObjectID == *upload.ObjectID {
				return nil
			}
			return q.QueueLostRecordingObject(ctx, *upload.ObjectID)
		}))
	}
	if err != nil {
		return nil, err
	}
	return rec, answer
}

// resolveUpload resumes the recording when the daemon uploads its id again.
func (s *daemonControlService) resolveUpload(
	ctx context.Context,
	daemonID string,
	rm *nokkuv1.RecordingMeta,
	room bool,
) (*db.Recording, error) {
	// The id is in the key's AAD, and Postgres would lowercase a capital one.
	if !login.ValidID(rm.GetId()) {
		return nil, connect.NewError(connect.CodeInvalidArgument, "the recording id must be a lowercase UUID")
	}
	var rec *db.Recording
	if err := s.cfg.Conn.TenantTx(ctx, func(q *db.Queries) error {
		existing, err := q.GetRecording(ctx, rm.GetId())
		if err == nil {
			if existing.DaemonID == nil || *existing.DaemonID != daemonID {
				return connect.NewError(connect.CodeInvalidArgument, "recording belongs to another daemon")
			}
			rec = existing
			return nil
		}
		if !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		if !room {
			return errRecordingStorageFull
		}
		var startedAt *time.Time
		if t := rm.GetStartedAt(); t.IsValid() {
			startedAt = new(t.AsTime())
		}
		// A principal of another target or account misfiles the recording.
		var subjectID *string
		if rm.GetPrincipal() != "" {
			p, ok := login.ParsePrincipal(rm.GetPrincipal())
			if !ok || p.TargetID != daemonID || p.Username != rm.GetUsername() {
				return connect.NewError(connect.CodeInvalidArgument, "the principal does not match the session")
			}
			subjectID = &p.SubjectID
		}
		aad := recording.KeyAAD(actor.WorkspaceIDFromContext(ctx), rm.GetId())
		key, err := s.cfg.Keyset.Seal(aad, recording.NewKey())
		if err != nil {
			return err
		}
		rec, err = q.CreateRecording(ctx, &db.CreateRecordingParams{
			ID:        rm.GetId(),
			DaemonID:  daemonID,
			Username:  rm.GetUsername(),
			SubjectID: subjectID,
			Principal: rm.GetPrincipal(),
			Key:       key,
			StartedAt: startedAt,
		})
		if db.IsUniqueViolation(err) {
			// A race with another upload, the generic answer would not say to retry.
			return connect.NewError(connect.CodeAborted, "another upload of this recording just started, try again")
		}
		return err
	}); err != nil {
		return nil, err
	}
	return rec, nil
}

func (s *daemonControlService) UnenrollDaemon(
	ctx context.Context,
	_ *nokkuv1.UnenrollDaemonRequest,
) (*nokkuv1.UnenrollDaemonResponse, error) {
	daemonID := actor.DaemonIDFromContext(ctx)
	if err := s.cfg.Conn.TenantTx(ctx, func(q *db.Queries) error {
		if err := q.QuietStateChange(ctx); err != nil {
			return err
		}
		if _, err := q.DeleteTarget(ctx, daemonID); err != nil {
			return err
		}
		_, err := q.DeleteSubjectTokens(ctx, daemonID)
		return err
	}); err != nil {
		return nil, err
	}
	return &nokkuv1.UnenrollDaemonResponse{}, nil
}

// enrollBinding returns the DPoP key thumbprint. Daemons must enroll key-bound.
func (s *daemonControlService) enrollBinding(ctx context.Context, ci *connect.CallInfo) (string, error) {
	svc := s.cfg.IAM
	if svc.DPoP == nil {
		return "", connect.NewError(connect.CodeUnimplemented, "DPoP is not configured")
	}

	ws, _ := actor.WorkspaceFromContext(ctx)
	meta, _ := actor.RequestMetaFromContext(ctx)
	proof, err := dpop.ProofFrom(meta.Header)
	if err != nil {
		return "", connect.NewError(connect.CodeInvalidArgument, "invalid DPoP proof")
	}
	binding, err := svc.DPoP.Verify(
		proof,
		"",
		http.MethodPost,
		ws.BaseURL+nokkuv1connect.DaemonControlServiceEnrollDaemonProcedure,
		"",
	)
	if err != nil {
		if errors.Is(err, dpop.ErrNonce) {
			svc.AdvertiseDPoPNonce(ctx, ci.ResponseHeader())
			return "", connect.NewError(connect.CodeUnauthenticated, "stale DPoP nonce")
		}
		if !iam.IsCredentialError(err) {
			return "", err
		}
		return "", connect.NewError(connect.CodeInvalidArgument, "invalid DPoP proof")
	}
	return binding, nil
}

// daemonVersion reads "nokkud/<version> (<os>/<arch>)", anything else gives "".
func daemonVersion(userAgent string) string {
	rest, ok := strings.CutPrefix(userAgent, "nokkud/")
	if !ok {
		return ""
	}
	version, _, _ := strings.Cut(rest, " ")
	if len(version) > 64 {
		return ""
	}
	return version
}
