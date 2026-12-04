//go:build integration

// Package testenv starts what the integration tests run against, each service a
// container on a random port.
package testenv

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/hashicorp/vault/api"
	"github.com/moby/moby/api/types/container"
	"github.com/stretchr/testify/require"
	"github.com/testcontainers/testcontainers-go"
	"github.com/testcontainers/testcontainers-go/wait"

	"github.com/nokku-sh/nokku/core/internal/actor"
	"github.com/nokku-sh/nokku/core/internal/db"
)

// Pinned, a new upstream release must not fail the tests on its own.
// compose.dev.yml runs the same versions.
const (
	postgresImage = "docker.io/postgres:18-alpine"
	keycloakImage = "quay.io/keycloak/keycloak:26.8.0"
	vaultImage    = "docker.io/hashicorp/vault:2.1.2"
	s3Image       = "docker.io/versity/versitygw:v1.11.0"

	// VaultToken is the root token of the server Vault starts.
	VaultToken = "root"

	startAttempts = 4
)

// Postgres starts a server, points the PG* environment at it and migrates it
// the way the server does on start. Call it from TestMain, run stop after.
func Postgres() (stop func()) {
	ctx := context.Background()
	c, err := run(ctx, postgresImage,
		testcontainers.WithEnv(map[string]string{
			"POSTGRES_USER":     "postgres",
			"POSTGRES_PASSWORD": "postgres",
			"POSTGRES_DB":       "nokku",
			"PGDATA":            "/inmemory-db",
		}),
		testcontainers.WithTmpfs(map[string]string{"/inmemory-db": "rw"}),
		testcontainers.WithExposedPorts("5432/tcp"),
		// The image starts the server twice, the first one only runs the init
		// scripts.
		testcontainers.WithWaitStrategy(
			wait.ForLog("database system is ready to accept connections").WithOccurrence(2),
			wait.ForListeningPort("5432/tcp"),
		),
	)
	// The container comes back even when it did not come up.
	stop = func() { _ = testcontainers.TerminateContainer(c) }
	if err == nil {
		err = pointEnvAt(ctx, c)
	}
	if err == nil {
		err = db.Migrate(ctx)
	}
	if err != nil {
		stop()
		// A TestMain has no t to fail.
		fmt.Fprintf(os.Stderr, "testenv: start postgres: %v\n", err)
		os.Exit(1)
	}
	return stop
}

func pointEnvAt(ctx context.Context, c *testcontainers.DockerContainer) error {
	endpoint, err := c.PortEndpoint(ctx, "5432/tcp", "")
	if err != nil {
		return err
	}
	host, port, err := net.SplitHostPort(endpoint)
	if err != nil {
		return err
	}
	// Set, never defaulted. A developer's shell must not send the tests to
	// another server.
	for key, value := range map[string]string{
		"PGHOST":     host,
		"PGPORT":     port,
		"PGUSER":     "postgres",
		"PGPASSWORD": "postgres",
		"PGDATABASE": "nokku",
		"PGSSLMODE":  "disable",
	} {
		_ = os.Setenv(key, value)
	}
	// Nor change what the tests boot, or wrap a test keyset in a KMS.
	for _, key := range []string{
		"GOOGLE_CLIENT_ID",
		"GOOGLE_CLIENT_SECRET",
		"KMS_URI",
		"MICROSOFT_CLIENT_ID",
		"MICROSOFT_CLIENT_SECRET",
		"MICROSOFT_TENANT_ID",
		"NOKKU_ADMIN_EMAIL",
		"NOKKU_ADMIN_NAME",
		"NOKKU_BASE_URL",
		"NOKKU_LICENSE_KEY",
		"NOKKU_SAAS",
		"NOKKU_SECRET",
		"NOKKU_SMTP_HOST",
		"NOKKU_STORAGE_URL",
		"NOKKU_TRUSTED_PROXIES",
		"NOKKU_WORKSPACE_NAME",
		"OTEL_EXPORTER_OTLP_ENDPOINT",
	} {
		_ = os.Unsetenv(key)
	}
	return nil
}

// Keycloak starts a dev server for the test and returns its root URL. The admin
// is admin with the password admin.
func Keycloak(t *testing.T) string {
	t.Helper()
	c, err := run(t.Context(), keycloakImage,
		testcontainers.WithCmd("start-dev"),
		testcontainers.WithEnv(map[string]string{
			"KEYCLOAK_ADMIN":          "admin",
			"KEYCLOAK_ADMIN_PASSWORD": "admin",
		}),
		testcontainers.WithExposedPorts("8080/tcp"),
		testcontainers.WithWaitStrategy(
			wait.ForHTTP("/realms/master").WithPort("8080/tcp").WithStartupTimeout(3*time.Minute),
		),
	)
	testcontainers.CleanupContainer(t, c)
	require.NoError(t, err, "start keycloak")
	root, err := c.PortEndpoint(t.Context(), "8080/tcp", "http")
	require.NoError(t, err)
	return root
}

// S3 starts an S3 server with the bucket rec, sets the AWS_* keys for it and
// returns its NOKKU_STORAGE_URL.
func S3(t *testing.T) string {
	t.Helper()
	c, err := run(t.Context(), s3Image,
		testcontainers.WithEntrypoint("sh", "-c", "mkdir -p /data/rec && exec versitygw posix /data"),
		testcontainers.WithEnv(map[string]string{"ROOT_ACCESS_KEY": "nokku", "ROOT_SECRET_KEY": "nokku-secret"}),
		testcontainers.WithExposedPorts("7070/tcp"),
		testcontainers.WithWaitStrategy(wait.ForListeningPort("7070/tcp")),
	)
	testcontainers.CleanupContainer(t, c)
	require.NoError(t, err, "start the s3 server")
	endpoint, err := c.PortEndpoint(t.Context(), "7070/tcp", "http")
	require.NoError(t, err)
	t.Setenv("AWS_ACCESS_KEY_ID", "nokku")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "nokku-secret")
	return "s3://rec?region=us-east-1&use_path_style=true&endpoint=" + url.QueryEscape(endpoint)
}

// Vault starts a dev server and returns its host and port, and the file of the
// CA its TLS certificate comes from. nokku only talks https to Vault.
func Vault(t *testing.T) (addr, caFile string) {
	t.Helper()
	c, addr, caFile, err := startVault(t.Context(), t.TempDir())
	testcontainers.CleanupContainer(t, c)
	require.NoError(t, err, "start vault")
	return addr, caFile
}

func startVault(ctx context.Context, dir string) (*testcontainers.DockerContainer, string, string, error) {
	c, err := run(ctx, vaultImage,
		testcontainers.WithCmd("server", "-dev", "-dev-tls", "-dev-tls-cert-dir=/tmp"),
		testcontainers.WithEnv(map[string]string{"VAULT_DEV_ROOT_TOKEN_ID": VaultToken}),
		testcontainers.WithHostConfigModifier(func(hc *container.HostConfig) {
			hc.CapAdd = append(hc.CapAdd, "IPC_LOCK")
		}),
		testcontainers.WithExposedPorts("8200/tcp"),
		testcontainers.WithWaitStrategy(
			wait.ForHTTP("/v1/sys/health").WithPort("8200/tcp").WithTLS(true).WithAllowInsecure(true),
		),
	)
	if err != nil {
		return c, "", "", err
	}
	addr, err := c.PortEndpoint(ctx, "8200/tcp", "")
	if err != nil {
		return c, "", "", err
	}
	rc, err := c.CopyFileFromContainer(ctx, "/tmp/vault-ca.pem")
	if err != nil {
		return c, "", "", fmt.Errorf("copy the vault CA: %w", err)
	}
	defer func() { _ = rc.Close() }()
	ca, err := io.ReadAll(rc)
	if err != nil {
		return c, "", "", err
	}
	caFile := filepath.Join(dir, "vault-ca.pem")
	return c, addr, caFile, os.WriteFile(caFile, ca, 0o600)
}

// KMS starts a Vault with one transit key and points the environment at it, the
// way a hosted server starts. Call it from TestMain, run stop after.
func KMS(dir string) (stop func()) {
	ctx := context.Background()
	c, addr, caFile, err := startVault(ctx, dir)
	if err != nil {
		fmt.Fprintf(os.Stderr, "start vault: %v\n", err)
		os.Exit(1)
	}
	stop = func() { _ = testcontainers.TerminateContainer(c) }

	for key, value := range map[string]string{
		"KMS_URI":      "hcvault://" + addr + "/transit/keys/nokku",
		"VAULT_CACERT": caFile,
		"VAULT_TOKEN":  VaultToken,
	} {
		_ = os.Setenv(key, value)
	}
	cfg := api.DefaultConfig()
	cfg.Address = "https://" + addr
	client, err := api.NewClient(cfg)
	if err == nil {
		_, err = client.Logical().WriteWithContext(ctx, "sys/mounts/transit", map[string]any{"type": "transit"})
	}
	if err == nil {
		_, err = client.Logical().WriteWithContext(ctx, "transit/keys/nokku", nil)
	}
	if err != nil {
		stop()
		fmt.Fprintf(os.Stderr, "make the vault key: %v\n", err)
		os.Exit(1)
	}
	return stop
}

// Pinned is a context on one workspace, the way a request sees it.
func Pinned(t *testing.T, workspaceID string) context.Context {
	t.Helper()
	return actor.WithWorkspace(t.Context(), actor.Workspace{ID: workspaceID})
}

// run starts a container, and starts another when the host port of the first
// was taken. Docker picks that port without asking, and a rootless one cannot
// even see what the host has bound. The test binaries of the other packages
// open sockets at the same time, so now and then it picks one of theirs.
func run(
	ctx context.Context,
	image string,
	opts ...testcontainers.ContainerCustomizer,
) (*testcontainers.DockerContainer, error) {
	for attempt := 1; ; attempt++ {
		c, err := testcontainers.Run(ctx, image, opts...)
		if err == nil || attempt == startAttempts || !strings.Contains(err.Error(), "address already in use") {
			return c, err
		}
		// Run hands the container back even when it did not come up.
		_ = testcontainers.TerminateContainer(c)
	}
}
