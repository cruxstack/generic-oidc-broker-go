package e2e

import (
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cruxstack/generic-oidc-broker/e2e/testutil"
	"github.com/cruxstack/generic-oidc-broker/internal/config"
	"github.com/cruxstack/generic-oidc-broker/internal/mockprovider"
)

func TestAuthorize_RedirectsToProvider(t *testing.T) {
	s := testutil.NewServer(t)

	for _, provider := range []string{"twitter", "github", "google"} {
		t.Run(provider, func(t *testing.T) {
			resp := testutil.NewBrowser(t).Authorize(s, provider, s.AuthParams())
			require.Equal(t, http.StatusFound, resp.StatusCode, resp.Text)

			loc := resp.Location()
			query := loc.Query()
			assert.Equal(t, mockprovider.Endpoints[provider].Authorize, loc.Path)
			assert.Equal(t, provider+"-client", query.Get("client_id"))
			assert.Equal(t, s.URL+"/auth/"+provider+"/callback", query.Get("redirect_uri"))
			assert.NotEmpty(t, query.Get("state"))
			assert.NotEqual(t, "client-state", query.Get("state"), "the client's state must not be reused upstream")
			assert.Equal(t, "S256", query.Get("code_challenge_method"))
			assert.NotEmpty(t, query.Get("code_challenge"))
		})
	}
}

// For a provider with several apps, login_hint names the app to sign in
// with. Any other value gets the default app.
func TestAuthorize_SelectsAppByLoginHint(t *testing.T) {
	s := testutil.NewServer(t)

	tests := map[string]string{
		"":                "alpha-client",
		"alpha":           "alpha-client",
		"beta":            "beta-client",
		"BETA":            "alpha-client",
		"ada@example.com": "alpha-client",
	}
	for hint, wantClientID := range tests {
		t.Run(hint, func(t *testing.T) {
			params := s.AuthParams()
			if hint != "" {
				params.Set("login_hint", hint)
			}
			resp := testutil.NewBrowser(t).Authorize(s, "google-apps", params)
			require.Equal(t, http.StatusFound, resp.StatusCode, resp.Text)

			query := resp.Location().Query()
			assert.Equal(t, wantClientID, query.Get("client_id"))
			assert.Equal(t, s.URL+"/auth/google-apps/callback", query.Get("redirect_uri"))
			assert.False(t, query.Has("login_hint"), "login_hint is not passed on to the provider")
		})
	}
}

// A provider with a single client ignores login_hint.
func TestAuthorize_LoginHintWithoutApps(t *testing.T) {
	s := testutil.NewServer(t)
	params := s.AuthParams()
	params.Set("login_hint", "alpha")

	resp := testutil.NewBrowser(t).Authorize(s, "google", params)
	require.Equal(t, http.StatusFound, resp.StatusCode, resp.Text)
	assert.Equal(t, "google-client", resp.Location().Query().Get("client_id"))
}

// Amazon Cognito passes its clients' prompt on to the broker. The broker
// passes on the values the provider accepts.
func TestAuthorize_PassesPromptToProvider(t *testing.T) {
	s := testutil.NewServer(t)

	tests := []struct{ provider, prompt, want string }{
		{"google", "select_account", "select_account"},
		{"google-apps", "login select_account", "select_account"},
		{"google", "", ""},
		{"github", "select_account", ""},
	}
	for _, tt := range tests {
		t.Run(tt.provider+"/"+tt.prompt, func(t *testing.T) {
			params := s.AuthParams()
			if tt.prompt != "" {
				params.Set("prompt", tt.prompt)
			}
			resp := testutil.NewBrowser(t).Authorize(s, tt.provider, params)
			require.Equal(t, http.StatusFound, resp.StatusCode, resp.Text)
			assert.Equal(t, tt.want, resp.Location().Query().Get("prompt"))
		})
	}
}

func TestAuthorize_UnknownProvider(t *testing.T) {
	s := testutil.NewServer(t)

	resp := testutil.NewBrowser(t).Get(s.URL + "/providers/unknown/authorize?" + s.AuthParams().Encode())
	assert.Equal(t, http.StatusNotFound, resp.StatusCode)
}

// Errors are never redirected until the client and redirect URI are known to
// be valid; otherwise the endpoint would be an open redirector.
func TestAuthorize_UntrustedRedirectErrorsAreNotRedirected(t *testing.T) {
	s := testutil.NewServer(t)

	const evil = "https://evil.example/callback"
	tests := map[string]func(url.Values){
		"missing client_id":       func(p url.Values) { p.Del("client_id"); p.Set("redirect_uri", evil) },
		"unknown client_id":       func(p url.Values) { p.Set("client_id", "unknown"); p.Set("redirect_uri", evil) },
		"missing redirect_uri":    func(p url.Values) { p.Del("redirect_uri") },
		"unregistered redirect":   func(p url.Values) { p.Set("redirect_uri", evil) },
		"bad response_type too":   func(p url.Values) { p.Set("redirect_uri", evil); p.Set("response_type", "bogus") },
		"extended registered URI": func(p url.Values) { p.Set("redirect_uri", s.URL+"/callback/extra") },
	}
	for name, mutate := range tests {
		t.Run(name, func(t *testing.T) {
			params := s.AuthParams()
			mutate(params)

			resp := testutil.NewBrowser(t).Authorize(s, "github", params)
			assert.Equal(t, http.StatusBadRequest, resp.StatusCode)
			assert.Empty(t, resp.Header.Get("Location"))
		})
	}
}

func TestAuthorize_ErrorsAreRedirectedToClient(t *testing.T) {
	s := testutil.NewServer(t)

	tests := []struct {
		name      string
		mutate    func(url.Values)
		wantError string
		fragment  bool
	}{
		{"missing response_type", func(p url.Values) { p.Del("response_type") }, "unsupported_response_type", false},
		{"implicit access token", func(p url.Values) { p.Set("response_type", "id_token token") }, "unsupported_response_type", false},
		{"token", func(p url.Values) { p.Set("response_type", "token") }, "unsupported_response_type", false},
		{"missing openid scope", func(p url.Values) { p.Set("scope", "profile email") }, "invalid_scope", false},
		{"id_token without nonce", func(p url.Values) { p.Set("response_type", "id_token"); p.Del("nonce") }, "invalid_request", true},
		{"plain PKCE", func(p url.Values) {
			p.Set("code_challenge", strings.Repeat("a", 43))
			p.Set("code_challenge_method", "plain")
		}, "invalid_request", false},
		{"PKCE method without challenge", func(p url.Values) { p.Set("code_challenge_method", "S256") }, "invalid_request", false},
		{"oversized nonce", func(p url.Values) { p.Set("nonce", strings.Repeat("n", 513)) }, "invalid_request", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			params := s.AuthParams()
			tt.mutate(params)

			resp := testutil.NewBrowser(t).Authorize(s, "github", params)
			require.Equal(t, http.StatusFound, resp.StatusCode, resp.Text)

			loc := resp.Location()
			assert.Equal(t, s.URL+"/callback", loc.Scheme+"://"+loc.Host+loc.Path)
			assert.Equal(t, tt.fragment, loc.Fragment != "", "error must use the response mode of the response type")
			got := testutil.ResponseParams(t, loc)
			assert.Equal(t, tt.wantError, got.Get("error"))
			assert.Equal(t, "client-state", got.Get("state"))
			assert.Equal(t, s.Issuer("github"), got.Get("iss"))
		})
	}
}

func TestAuthorize_ResponseTypeMustBeAllowed(t *testing.T) {
	s := testutil.NewServer(t, func(c *config.Config) { c.Clients[0].ResponseTypes = nil })

	for _, rt := range []string{"id_token", "code id_token"} {
		params := s.AuthParams()
		params.Set("response_type", rt)
		resp := testutil.NewBrowser(t).Authorize(s, "github", params)
		require.Equal(t, http.StatusFound, resp.StatusCode, resp.Text)
		assert.Equal(t, "unauthorized_client", testutil.ResponseParams(t, resp.Location()).Get("error"), rt)
	}

	resp := testutil.NewBrowser(t).Authorize(s, "github", s.AuthParams())
	require.Equal(t, http.StatusFound, resp.StatusCode, resp.Text)
	assert.Empty(t, resp.Location().Query().Get("error"), "code is allowed by default")
}

func TestAuthorize_StateLength(t *testing.T) {
	s := testutil.NewServer(t)

	for length, wantError := range map[int]string{1024: "", 1025: "invalid_request"} {
		params := s.AuthParams()
		params.Set("state", strings.Repeat("s", length))

		resp := testutil.NewBrowser(t).Authorize(s, "github", params)
		require.Equal(t, http.StatusFound, resp.StatusCode, resp.Text)
		got := testutil.ResponseParams(t, resp.Location())
		assert.Equal(t, wantError, got.Get("error"), "state of %d characters", length)
	}
}
