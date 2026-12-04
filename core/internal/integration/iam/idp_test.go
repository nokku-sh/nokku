//go:build integration

package iam_test

// End-to-end SSO against a real IdP, started for the test.

import (
	"bytes"
	"encoding/json"
	"fmt"
	"html"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/nokku-sh/nokku/core/internal/db"
	"github.com/nokku-sh/nokku/core/internal/iam"
	"github.com/nokku-sh/nokku/core/internal/integration/testenv"
)

const (
	idpRealm     = "nokku-test"
	idpClientID  = "nokku-test"
	idpClientSec = "nokku-test-exchange"
	idpUsername  = "alice"
	idpLogin     = "hunter2-test"
	idpEmail     = "alice@example.com"
)

var reFormAction = regexp.MustCompile(`<form[^>]*action="([^"]+)"`)

type idpBrowser struct {
	c *http.Client
}

// startIDP returns the issuer of a fresh test realm.
func startIDP(t *testing.T) string {
	t.Helper()
	base := testenv.IDP(t) + "/realms/" + idpRealm
	require.NoError(t, idpSetupRealm(base), "set up the idp realm")
	return base
}

func idpSetupRealm(realmBase string) error {
	root := strings.TrimSuffix(realmBase, "/realms/"+idpRealm)

	tokResp, err := http.PostForm(root+"/realms/master/protocol/openid-connect/token", url.Values{
		"grant_type": {"password"},
		"client_id":  {"admin-cli"},
		"username":   {"admin"},
		"password":   {"admin"},
	})
	if err != nil {
		return err
	}
	var tok struct {
		AccessToken string `json:"access_token"`
	}
	err = json.NewDecoder(tokResp.Body).Decode(&tok)
	tokResp.Body.Close()
	if err != nil || tok.AccessToken == "" {
		return fmt.Errorf("idp admin token: %w (%s)", err, tokResp.Status)
	}
	auth := "Bearer " + tok.AccessToken

	admin := func(method, path string, body []byte) (int, error) {
		req, err := http.NewRequest(method, root+path, bytes.NewReader(body))
		if err != nil {
			return 0, err
		}
		req.Header.Set("Authorization", auth)
		req.Header.Set("Content-Type", "application/json")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			return 0, err
		}
		resp.Body.Close()
		return resp.StatusCode, nil
	}
	if code, err := admin(
		http.MethodPost,
		"/admin/realms",
		idpRealmJSON(),
	); err != nil ||
		code != http.StatusCreated {
		return fmt.Errorf("idp: create realm: %d %w", code, err)
	}

	return nil
}

func idpRealmJSON() []byte {
	mapper := func(name, userAttr, claimName string, boolean bool) map[string]any {
		cfg := map[string]any{
			"user.attribute":       userAttr,
			"id.token.claim":       "true",
			"access.token.claim":   "true",
			"userinfo.token.claim": "true",
			"claim.name":           claimName,
			"jsonType.label":       "String",
		}
		if boolean {
			cfg["jsonType.label"] = "boolean"
		}
		return map[string]any{
			"name":           name,
			"protocol":       "openid-connect",
			"protocolMapper": "oidc-usermodel-property-mapper",
			"config":         cfg,
		}
	}

	oidcMappers := []map[string]any{
		mapper("email", "email", "email", false),
		mapper("email verified", "emailVerified", "email_verified", true),
		mapper("name", "firstName", "name", false),
		mapper("preferred username", "username", "preferred_username", false),
	}

	out, err := json.MarshalIndent(map[string]any{
		"realm":       idpRealm,
		"enabled":     true,
		"sslRequired": "none",
		"users": []map[string]any{{
			"username":      idpUsername,
			"email":         idpEmail,
			"firstName":     "Alice",
			"lastName":      "Example",
			"enabled":       true,
			"emailVerified": true,
			"credentials": []map[string]any{{
				"type":      "password",
				"value":     idpLogin,
				"temporary": false,
			}},
		}},
		"clients": []map[string]any{
			{
				"clientId":                  idpClientID,
				"enabled":                   true,
				"protocol":                  "openid-connect",
				"publicClient":              false,
				"secret":                    idpClientSec,
				"standardFlowEnabled":       true,
				"directAccessGrantsEnabled": false,
				"redirectUris":              []string{"http://nokku.test/oidc/callback"},
				"protocolMappers":           oidcMappers,
			},
		},
	}, "", "  ")
	if err != nil {
		panic(err)
	}
	return out
}

func newIDPBrowser() *idpBrowser {
	jar, err := cookiejar.New(nil)
	if err != nil {
		panic(err)
	}
	return &idpBrowser{c: &http.Client{
		Jar:     jar,
		Timeout: 30 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}}
}

func (b *idpBrowser) get(t *testing.T, rawURL string) (*http.Response, string) {
	t.Helper()
	resp, err := b.c.Get(rawURL)
	require.NoError(t, err, "GET %s", rawURL)
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	require.NoError(t, err, "read %s", rawURL)
	return resp, string(body)
}

func (b *idpBrowser) follow(t *testing.T, rawURL string) (*http.Response, string) {
	t.Helper()
	for range 5 {
		resp, page := b.get(t, rawURL)
		if resp.StatusCode < 300 || resp.StatusCode >= 400 {
			return resp, page
		}
		next := resp.Header.Get("Location")
		require.NotEmpty(t, next, "redirect without Location at %s", rawURL)
		rawURL = next
	}
	t.Fatalf("too many redirects starting at %s", rawURL)
	return nil, ""
}

func (b *idpBrowser) postForm(t *testing.T, action string, vals url.Values) (*http.Response, string) {
	t.Helper()
	req, err := http.NewRequest(http.MethodPost, action, strings.NewReader(vals.Encode()))
	require.NoError(t, err, "build POST %s", action)
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := b.c.Do(req)
	require.NoError(t, err, "POST %s", action)
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	require.NoError(t, err, "read %s", action)
	return resp, string(body)
}

func loginFormAction(page string) string {
	for _, m := range reFormAction.FindAllStringSubmatch(page, -1) {
		if strings.Contains(m[1], "login-actions") {
			return html.UnescapeString(m[1])
		}
	}
	return ""
}

func idpAuthenticate(t *testing.T, b *idpBrowser, startURL string) (*http.Response, string) {
	t.Helper()
	_, page := b.follow(t, startURL)
	action := loginFormAction(page)
	require.NotEmpty(t, action, "the idp returned no login form, body: %s", page)
	resp, body := b.postForm(t, action, url.Values{
		"username":     {idpUsername},
		"password":     {idpLogin},
		"credentialId": {""},
		"login":        {"Sign In"},
	})
	return resp, body
}

func TestOIDCFlowAgainstARealIdP(t *testing.T) {
	base := startIDP(t)
	e := newTestEnv(t)
	o := e.org(t)
	e.provider(t, o.ws, iam.SSOProvider{
		ProviderID: "idp",
		Name:       "IdP",
		OIDC: iam.OIDCProvider{
			IssuerURL:       base,
			ClientID:        idpClientID,
			ClientSecret:    idpClientSec,
			JITProvisioning: true,
		},
	})
	svc := e.svc

	login := httptest.NewRequest(http.MethodGet, "/oidc/login?provider=idp", nil)
	loginRec := httptest.NewRecorder()
	svc.OIDC.Login(loginRec, login.WithContext(anon(login.Context(), o.ws)))
	authURL := loginRec.Header().Get("Location")
	require.NotEmpty(t, authURL, "app login did not redirect, code=%d body=%s", loginRec.Code, loginRec.Body.String())

	b := newIDPBrowser()
	resp, _ := idpAuthenticate(t, b, authURL)
	cbURL := resp.Header.Get("Location")
	require.NotEmpty(t, cbURL, "the idp login did not redirect back to the app")

	callback := func() *httptest.ResponseRecorder {
		cb := httptest.NewRequest(http.MethodGet, cbURL, nil)
		for _, c := range loginRec.Result().Cookies() {
			cb.AddCookie(c)
		}
		rec := httptest.NewRecorder()
		svc.OIDC.Callback(rec, cb.WithContext(anon(cb.Context(), o.ws)))
		return rec
	}
	wantSSOSuccess(t, callback())

	u := e.userByEmail(t, o.ws, idpEmail)
	require.NotNil(t, u, "JIT provisioned user missing after the idp login")
	var identities []*db.OidcIdentity
	require.NoError(t, e.in(t, o.ws, func(q *db.Queries) (err error) {
		identities, err = q.ListOIDCIdentities(t.Context(), u.ID)
		return err
	}))
	assert.True(
		t,
		slices.ContainsFunc(identities, func(i *db.OidcIdentity) bool { return i.ProviderID == "idp" }),
		"no idp credential on the user",
	)

	// The consumed state must not survive a replay.
	wantSSOFailure(t, callback())
}
