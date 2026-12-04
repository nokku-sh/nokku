//go:build integration

package storage_test

import (
	"crypto/rand"
	"io"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gocloud.dev/gcerrors"

	"github.com/nokku-sh/nokku/core/internal/integration/testenv"
	"github.com/nokku-sh/nokku/core/internal/storage"
)

// More than one 5 MiB part, so the upload is multipart like a long session's.
func TestS3KeepsARecording(t *testing.T) {
	t.Setenv("NOKKU_STORAGE_URL", testenv.S3(t))
	s, err := storage.New(t.Context())
	require.NoError(t, err, "the core did not start on S3")

	recording := make([]byte, 6<<20)
	_, _ = rand.Read(recording)
	w, err := s.CreateWriter(t.Context(), "ws/one.cast")
	require.NoError(t, err)
	_, err = w.Write(recording)
	require.NoError(t, err)
	require.NoError(t, w.Close(), "the upload did not commit")

	r, err := s.Reader(t.Context(), "ws/one.cast")
	require.NoError(t, err)
	got, err := io.ReadAll(r)
	require.NoError(t, err)
	require.NoError(t, r.Close())
	assert.Equal(t, recording, got, "the recording came back changed")

	require.NoError(t, s.Delete(t.Context(), "ws/one.cast"))
	_, err = s.Reader(t.Context(), "ws/one.cast")
	assert.Equal(t, gcerrors.NotFound, gcerrors.Code(err), "a deleted recording is still there: %v", err)
	assert.NoError(t, s.Delete(t.Context(), "ws/one.cast"), "deleting twice failed")
}

func TestS3WithAWrongKeyStopsTheStart(t *testing.T) {
	t.Setenv("NOKKU_STORAGE_URL", testenv.S3(t))
	t.Setenv("AWS_SECRET_ACCESS_KEY", "wrong")
	_, err := storage.New(t.Context())
	require.ErrorContains(t, err, "storage refused the core")
}
