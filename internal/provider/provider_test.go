package provider

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cruxstack/generic-oidc-broker/internal/config"
	"github.com/cruxstack/generic-oidc-broker/internal/token"
)

// fakeUpstream serves a token endpoint and the given JSON responses by path.
func fakeUpstream(t *testing.T, responses map[string]any) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("POST /token", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"access_token":"upstream-token","token_type":"bearer"}`))
	})
	for path, body := range responses {
		mux.HandleFunc("GET "+path, func(w http.ResponseWriter, r *http.Request) {
			if r.Header.Get("Authorization") != "Bearer upstream-token" {
				http.Error(w, "unauthorized", http.StatusUnauthorized)
				return
			}
			if status, ok := body.(int); ok {
				http.Error(w, http.StatusText(status), status)
				return
			}
			_ = json.NewEncoder(w).Encode(body)
		})
	}
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv
}

func newTestProvider(t *testing.T, kind, userPath string, upstream *httptest.Server, prefix bool) *Provider {
	t.Helper()
	p, err := New(config.Provider{
		Name:          "my-" + kind,
		Type:          kind,
		ClientID:      "client",
		ClientSecret:  "secret",
		CallbackURL:   "https://broker.example.com/auth/my-" + kind + "/callback",
		AuthURL:       upstream.URL + "/authorize",
		TokenURL:      upstream.URL + "/token",
		UserURL:       upstream.URL + userPath,
		PrefixSubject: &prefix,
	}, upstream.Client())
	require.NoError(t, err)
	return p
}

func TestAuthenticate(t *testing.T) {
	tests := []struct {
		name      string
		kind      string
		userPath  string
		responses map[string]any
		want      token.Identity
	}{
		{
			name:     "twitter",
			kind:     "twitter",
			userPath: "/2/users/me",
			responses: map[string]any{"/2/users/me": map[string]any{"data": map[string]any{
				"id": "7", "name": "Ada", "username": "ada", "profile_image_url": "https://img/ada",
			}}},
			want: token.Identity{Subject: "my-twitter:7", Name: "Ada", PreferredUsername: "ada", Picture: "https://img/ada"},
		},
		{
			name:     "github with verified primary email",
			kind:     "github",
			userPath: "/user",
			responses: map[string]any{
				"/user": map[string]any{"id": 42, "login": "ada", "name": "Ada", "email": "public@example.com", "avatar_url": "https://img/ada"},
				"/user/emails": []map[string]any{
					{"email": "other@example.com", "primary": false, "verified": true},
					{"email": "ada@example.com", "primary": true, "verified": true},
				},
			},
			want: token.Identity{Subject: "my-github:42", Name: "Ada", PreferredUsername: "ada", Email: "ada@example.com", EmailVerified: true, Picture: "https://img/ada"},
		},
		{
			name:     "github with unverified primary email",
			kind:     "github",
			userPath: "/user",
			responses: map[string]any{
				"/user":        map[string]any{"id": 42, "login": "ada"},
				"/user/emails": []map[string]any{{"email": "ada@example.com", "primary": true, "verified": false}},
			},
			want: token.Identity{Subject: "my-github:42", PreferredUsername: "ada", Email: "ada@example.com"},
		},
		{
			name:     "github without the user:email scope",
			kind:     "github",
			userPath: "/user",
			responses: map[string]any{
				"/user":        map[string]any{"id": 42, "login": "ada", "email": "public@example.com"},
				"/user/emails": http.StatusNotFound,
			},
			// The public profile email is never reported as verified.
			want: token.Identity{Subject: "my-github:42", PreferredUsername: "ada", Email: "public@example.com"},
		},
		{
			name:     "google",
			kind:     "google",
			userPath: "/userinfo",
			responses: map[string]any{"/userinfo": map[string]any{
				"sub": "1234", "name": "Ada", "email": "ada@example.com", "email_verified": true, "picture": "https://img/ada",
			}},
			want: token.Identity{Subject: "my-google:1234", Name: "Ada", Email: "ada@example.com", EmailVerified: true, Picture: "https://img/ada"},
		},
		{
			name:     "facebook",
			kind:     "facebook",
			userPath: "/me",
			responses: map[string]any{"/me": map[string]any{
				"id": "app-scoped-9", "token_for_business": "business-9", "name": "Ada", "email": "ada@example.com",
				"picture": map[string]any{"data": map[string]any{"url": "https://img/ada"}},
			}},
			// The subject is the business-wide ID, and Facebook emails are
			// never reported as verified.
			want: token.Identity{Subject: "my-facebook:business-9", Name: "Ada", Email: "ada@example.com", Picture: "https://img/ada"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p := newTestProvider(t, tt.kind, tt.userPath, fakeUpstream(t, tt.responses), true)
			got, err := p.App("").Authenticate(context.Background(), "code", "verifier", nil)
			require.NoError(t, err)
			assert.Equal(t, tt.want, got)
		})
	}
}

func TestAuthenticate_UnprefixedSubject(t *testing.T) {
	upstream := fakeUpstream(t, map[string]any{"/userinfo": map[string]any{"sub": "1234"}})
	p := newTestProvider(t, "google", "/userinfo", upstream, false)

	got, err := p.App("").Authenticate(context.Background(), "code", "verifier", nil)
	require.NoError(t, err)
	assert.Equal(t, "1234", got.Subject)
}

func TestAuthenticate_FacebookProvesItHoldsTheAppSecret(t *testing.T) {
	var query url.Values
	mux := http.NewServeMux()
	mux.HandleFunc("POST /token", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"access_token":"upstream-token","token_type":"bearer"}`))
	})
	mux.HandleFunc("GET /me", func(w http.ResponseWriter, r *http.Request) {
		query = r.URL.Query()
		_, _ = w.Write([]byte(`{"token_for_business":"business-9"}`))
	})
	upstream := httptest.NewServer(mux)
	t.Cleanup(upstream.Close)
	p := newTestProvider(t, "facebook", "/me", upstream, false)

	got, err := p.App("").Authenticate(context.Background(), "code", "", nil)
	require.NoError(t, err)
	assert.Equal(t, "business-9", got.Subject)

	mac := hmac.New(sha256.New, []byte("secret"))
	mac.Write([]byte("upstream-token"))
	assert.Equal(t, hex.EncodeToString(mac.Sum(nil)), query.Get("appsecret_proof"))
	assert.Contains(t, query.Get("fields"), "token_for_business")
}

func TestAuthenticate_Errors(t *testing.T) {
	tests := map[string]struct {
		kind, userPath string
		responses      map[string]any
		wantErr        string
	}{
		"missing user ID":        {"google", "/userinfo", map[string]any{"/userinfo": map[string]any{"name": "Ada"}}, "without an ID"},
		"missing GitHub user ID": {"github", "/user", map[string]any{"/user": map[string]any{"login": "ada"}, "/user/emails": []any{}}, "without an ID"},
		// The app-scoped ID differs between apps, so it is never a fallback.
		"Facebook without token_for_business": {"facebook", "/me", map[string]any{"/me": map[string]any{"id": "app-scoped-9", "name": "Ada"}}, "without an ID"},
		"Facebook app outside a business":     {"facebook", "/me", map[string]any{"/me": http.StatusBadRequest}, "HTTP status 400"},
		"profile request fails":               {"twitter", "/me", map[string]any{"/me": http.StatusInternalServerError}, "HTTP status 500"},
		"emails request fails":                {"github", "/user", map[string]any{"/user": map[string]any{"id": 1}, "/user/emails": http.StatusInternalServerError}, "HTTP status 500"},
		"malformed profile":                   {"google", "/userinfo", map[string]any{"/userinfo": "not an object"}, "decoding"},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			p := newTestProvider(t, tt.kind, tt.userPath, fakeUpstream(t, tt.responses), true)
			_, err := p.App("").Authenticate(context.Background(), "code", "verifier", nil)
			assert.ErrorContains(t, err, tt.wantErr)
		})
	}
}

func TestAuthenticate_TokenEndpointError(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte(`{"error":"invalid_grant"}`))
	}))
	t.Cleanup(upstream.Close)
	p := newTestProvider(t, "google", "/userinfo", upstream, true)

	_, err := p.App("").Authenticate(context.Background(), "code", "verifier", nil)
	assert.ErrorContains(t, err, "invalid_grant")
}

func TestAuthCodeURL(t *testing.T) {
	upstream := fakeUpstream(t, nil)
	tests := map[string]bool{"twitter": true, "github": true, "google": true, "facebook": true}
	for kind, pkce := range tests {
		t.Run(kind, func(t *testing.T) {
			p := newTestProvider(t, kind, "/user", upstream, true)
			u, err := url.Parse(p.App("").AuthCodeURL("the-state", "the-verifier", ""))
			require.NoError(t, err)

			q := u.Query()
			assert.Equal(t, upstream.URL+"/authorize", u.Scheme+"://"+u.Host+u.Path)
			assert.Equal(t, "the-state", q.Get("state"))
			assert.Equal(t, "client", q.Get("client_id"))
			assert.Equal(t, "https://broker.example.com/auth/my-"+kind+"/callback", q.Get("redirect_uri"))
			assert.Equal(t, pkce, q.Get("code_challenge") != "")
			assert.False(t, q.Has("prompt"))
		})
	}
}

// Only the prompt values a provider accepts are passed on to it.
func TestAuthCodeURL_Prompt(t *testing.T) {
	upstream := fakeUpstream(t, nil)
	tests := []struct{ kind, prompt, want string }{
		{"google", "select_account", "select_account"},
		{"google", "login  select_account consent select_account", "select_account consent"},
		{"google", "none", "none"},
		{"google", "login", ""},
		{"github", "select_account", ""},
		{"facebook", "select_account", ""},
	}
	for _, tt := range tests {
		t.Run(tt.kind+"/"+tt.prompt, func(t *testing.T) {
			p := newTestProvider(t, tt.kind, "/user", upstream, true)
			u, err := url.Parse(p.App("").AuthCodeURL("the-state", "the-verifier", tt.prompt))
			require.NoError(t, err)
			assert.Equal(t, tt.want, u.Query().Get("prompt"))
		})
	}
}

// prompt=login asks providers that support it to reauthenticate the user.
func TestAuthCodeURL_Reauthenticate(t *testing.T) {
	upstream := fakeUpstream(t, nil)
	tests := []struct{ kind, prompt, want string }{
		{"facebook", "login", "reauthenticate"},
		{"facebook", "consent login", "reauthenticate"},
		{"facebook", "", ""},
		{"google", "login", ""},
	}
	for _, tt := range tests {
		t.Run(tt.kind+"/"+tt.prompt, func(t *testing.T) {
			p := newTestProvider(t, tt.kind, "/user", upstream, true)
			u, err := url.Parse(p.App("").AuthCodeURL("the-state", "the-verifier", tt.prompt))
			require.NoError(t, err)
			assert.Equal(t, tt.want, u.Query().Get("auth_type"))
		})
	}
}

func newTestProviderWithApps(t *testing.T, upstream *httptest.Server) *Provider {
	t.Helper()
	p, err := New(config.Provider{
		Name:        "google",
		Type:        "google",
		CallbackURL: "https://broker.example.com/auth/google/callback",
		AuthURL:     upstream.URL + "/authorize",
		TokenURL:    upstream.URL + "/token",
		UserURL:     upstream.URL + "/userinfo",
		Apps: []config.App{
			{Name: "alpha", ClientID: "alpha-client", ClientSecret: "alpha-secret"},
			{Name: "beta", ClientID: "beta-client", ClientSecret: "beta-secret"},
		},
	}, upstream.Client())
	require.NoError(t, err)
	return p
}

func TestApps(t *testing.T) {
	p := newTestProviderWithApps(t, fakeUpstream(t, nil))

	assert.Equal(t, []string{"alpha", "beta"}, p.AppNames())
	assert.Equal(t, "beta", p.AppFor("beta").Name())
	for _, hint := range []string{"", "unknown", "Beta", "ada@example.com"} {
		assert.Equal(t, "alpha", p.AppFor(hint).Name(), "login_hint %q selects the default app", hint)
	}
	assert.Equal(t, "alpha", p.App("").Name())
	assert.Nil(t, p.App("unknown"))

	for name, clientID := range map[string]string{"alpha": "alpha-client", "beta": "beta-client"} {
		u, err := url.Parse(p.App(name).AuthCodeURL("the-state", "the-verifier", ""))
		require.NoError(t, err)
		assert.Equal(t, clientID, u.Query().Get("client_id"))
		assert.Equal(t, "https://broker.example.com/auth/google/callback", u.Query().Get("redirect_uri"))
	}
}

func TestApps_SingleClient(t *testing.T) {
	p := newTestProvider(t, "google", "/userinfo", fakeUpstream(t, nil), true)

	assert.Empty(t, p.AppNames())
	assert.Same(t, p.App(""), p.AppFor("anything"))
	assert.Empty(t, p.App("").Name())
}

// Each app redeems codes with its own credentials, and all of them yield the
// same subject.
func TestApps_Authenticate(t *testing.T) {
	var clientIDs []string
	mux := http.NewServeMux()
	mux.HandleFunc("POST /token", func(w http.ResponseWriter, r *http.Request) {
		clientIDs = append(clientIDs, r.PostFormValue("client_id")+"/"+r.PostFormValue("client_secret"))
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"access_token":"upstream-token","token_type":"bearer"}`))
	})
	mux.HandleFunc("GET /userinfo", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"sub":"1234"}`))
	})
	upstream := httptest.NewServer(mux)
	t.Cleanup(upstream.Close)
	p := newTestProviderWithApps(t, upstream)

	for _, name := range []string{"alpha", "beta"} {
		got, err := p.App(name).Authenticate(context.Background(), "code", "verifier", nil)
		require.NoError(t, err)
		assert.Equal(t, "google:1234", got.Subject)
	}
	assert.Equal(t, []string{"alpha-client/alpha-secret", "beta-client/beta-secret"}, clientIDs)
}

func TestNew_DefaultsAndOverrides(t *testing.T) {
	p, err := New(config.Provider{Name: "gh", Type: "github", ClientID: "id", ClientSecret: "s", CallbackURL: "https://b/cb"}, http.DefaultClient)
	require.NoError(t, err)
	assert.Equal(t, "https://api.github.com/user", p.userURL)
	assert.Equal(t, []string{"read:user", "user:email"}, p.App("").oauth.Scopes)

	p, err = New(config.Provider{Name: "gh", Type: "github", Scopes: []string{"read:user"}, UserURL: "https://ghe/api/v3/user"}, http.DefaultClient)
	require.NoError(t, err)
	assert.Equal(t, "https://ghe/api/v3/user", p.userURL)
	assert.Equal(t, []string{"read:user"}, p.App("").oauth.Scopes)
}

func TestNew_UnknownType(t *testing.T) {
	_, err := New(config.Provider{Name: "x", Type: "myspace"}, http.DefaultClient)
	assert.ErrorContains(t, err, `unknown type "myspace"`)
}

func TestRegistry(t *testing.T) {
	r, err := NewRegistry([]config.Provider{
		{Name: "zeta", Type: "google"},
		{Name: "alpha", Type: "github"},
	}, http.DefaultClient)
	require.NoError(t, err)

	assert.Equal(t, []string{"alpha", "zeta"}, r.Names())
	assert.Equal(t, "zeta", r.Get("zeta").Name())
	assert.Nil(t, r.Get("missing"))
}
