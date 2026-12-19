package handler

import (
	"crypto/rand"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/oauth2"

	"github.com/cruxstack/generic-oidc-broker/internal/config"
	"github.com/cruxstack/generic-oidc-broker/internal/provider"
	"github.com/cruxstack/generic-oidc-broker/internal/store"
	"github.com/cruxstack/generic-oidc-broker/internal/token"
)

func TestParseResponseType(t *testing.T) {
	tests := map[string]struct {
		want responseType
		ok   bool
	}{
		"code":           {responseType{Code: true}, true},
		"id_token":       {responseType{IDToken: true}, true},
		"code id_token":  {responseType{Code: true, IDToken: true}, true},
		"id_token  code": {responseType{Code: true, IDToken: true}, true},
		"":               {responseType{}, false},
		"token":          {responseType{}, false},
		"id_token token": {responseType{}, false},
		"code code":      {responseType{}, false},
		"CODE":           {responseType{}, false},
	}
	for raw, tt := range tests {
		got, ok := parseResponseType(raw)
		assert.Equal(t, tt.ok, ok, raw)
		assert.Equal(t, tt.want, got, raw)
	}
}

func TestNormalizeScope(t *testing.T) {
	tests := map[string]struct {
		want   string
		openid bool
	}{
		"openid":                    {"openid", true},
		"email openid admin openid": {"email openid", true},
		"profile email":             {"profile email", false},
		"":                          {"", false},
	}
	for raw, tt := range tests {
		got, openid := normalizeScope(raw)
		assert.Equal(t, tt.want, got, raw)
		assert.Equal(t, tt.openid, openid, raw)
	}
}

func TestAuthorizationCodeStoresOnlyGrantedClaims(t *testing.T) {
	h := Handler{cfg: &config.Config{}, codes: store.NewMemory()}
	defer h.codes.Close()
	req := authorizationRequest{Provider: "google", ResponseType: responseType{Code: true}, Scope: "openid"}
	params, err := h.authorizationResponse(t.Context(), req, token.Identity{
		Subject: "google:123", Name: "Dana", Email: "dana@example.com", EmailVerified: true,
	})
	require.NoError(t, err)
	code, err := h.codes.Consume(t.Context(), params.Get("code"))
	require.NoError(t, err)
	assert.Equal(t, token.Identity{Subject: "google:123"}, code.Identity)
}

func TestVerifyPKCE(t *testing.T) {
	verifier := oauth2.GenerateVerifier()
	challenge := oauth2.S256ChallengeFromVerifier(verifier)

	assert.True(t, verifyPKCE("", ""), "no PKCE")
	assert.True(t, verifyPKCE(challenge, verifier))
	assert.False(t, verifyPKCE(challenge, ""), "missing verifier")
	assert.False(t, verifyPKCE(challenge, oauth2.GenerateVerifier()), "wrong verifier")
	assert.False(t, verifyPKCE("", verifier), "verifier without challenge (downgrade)")
}

func TestIsS256Challenge(t *testing.T) {
	assert.True(t, isS256Challenge(oauth2.S256ChallengeFromVerifier("v")))
	assert.False(t, isS256Challenge(strings.Repeat("a", 42)))
	assert.False(t, isS256Challenge(strings.Repeat("+", 43)))
}

func TestReadClientCredentials(t *testing.T) {
	tests := []struct {
		name    string
		form    url.Values
		basic   []string
		want    clientCredentials
		wantErr string
	}{
		{"post", url.Values{"client_id": {"app"}, "client_secret": {"s"}}, nil, clientCredentials{id: "app", secret: "s"}, ""},
		{"basic", nil, []string{"app", "s"}, clientCredentials{id: "app", secret: "s", basic: true}, ""},
		{"basic with matching client_id", url.Values{"client_id": {"app"}}, []string{"app", "s"}, clientCredentials{id: "app", secret: "s", basic: true}, ""},
		{"basic with encoded matching client_id", url.Values{"client_id": {"my app"}}, []string{"my+app", "s"}, clientCredentials{id: "my+app", secret: "s", basic: true}, ""},
		{"both methods", url.Values{"client_secret": {"s"}}, []string{"app", "s"}, clientCredentials{}, "not both"},
		{"mismatched client_id", url.Values{"client_id": {"other"}}, []string{"app", "s"}, clientCredentials{}, "does not match"},
		{"none", nil, nil, clientCredentials{}, errNoClientAuth.Error()},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodPost, "/token", strings.NewReader(tt.form.Encode()))
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			if tt.basic != nil {
				req.SetBasicAuth(tt.basic[0], tt.basic[1])
			}
			require.NoError(t, req.ParseForm())

			got, err := readClientCredentials(req)
			if tt.wantErr != "" {
				assert.ErrorContains(t, err, tt.wantErr)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tt.want, got)
		})
	}
}

func TestClientErrorFor(t *testing.T) {
	assert.Equal(t, "access_denied", clientErrorFor("access_denied"))
	assert.Equal(t, "temporarily_unavailable", clientErrorFor("temporarily_unavailable"))
	assert.Equal(t, "login_required", clientErrorFor("login_required"))
	assert.Equal(t, "server_error", clientErrorFor("invalid_client"))
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// Only the app that started a sign-in may redeem the provider's code. If it
// has been removed from the configuration, no other app is tried.
func TestCallback_RejectsSignInStartedWithARemovedApp(t *testing.T) {
	const redirectURI = "https://app.example.com/callback"
	cfg := &config.Config{
		Issuer:        "https://broker.example.com",
		Clients:       []config.Client{{ClientID: "app", ClientSecret: "s", RedirectURIs: []string{redirectURI}}},
		SessionSecret: strings.Repeat("s", config.MinSessionSecretLength),
	}
	upstream := &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
		t.Error("no request may reach the provider")
		return nil, errors.New("blocked")
	})}
	providers, err := provider.NewRegistry([]config.Provider{{
		Name:        "google",
		Type:        "google",
		CallbackURL: "https://broker.example.com/auth/google/callback",
		Apps:        []config.App{{Name: "alpha", ClientID: "id", ClientSecret: "s"}},
	}}, upstream)
	require.NoError(t, err)
	h, err := New(cfg, providers, nil, store.NewMemory(), slog.New(slog.DiscardHandler))
	require.NoError(t, err)

	started := httptest.NewRecorder()
	require.NoError(t, h.flows.add(started, httptest.NewRequest(http.MethodGet, "/", nil), "provider-state", authorizationRequest{
		Provider:     "google",
		App:          "removed",
		ClientID:     "app",
		RedirectURI:  redirectURI,
		ResponseType: responseType{Code: true},
		State:        "client-state",
		CreatedAt:    time.Now(),
	}))

	router := chi.NewRouter()
	router.With(h.WithProvider).Get("/auth/{provider}/callback", h.Callback)
	req := httptest.NewRequest(http.MethodGet, "/auth/google/callback?state=provider-state&code=x", nil)
	for _, c := range started.Result().Cookies() {
		req.AddCookie(c)
	}
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)

	require.Equal(t, http.StatusFound, rec.Code)
	location, err := url.Parse(rec.Header().Get("Location"))
	require.NoError(t, err)
	assert.Equal(t, redirectURI, location.Scheme+"://"+location.Host+location.Path)
	assert.Equal(t, "server_error", location.Query().Get("error"))
	assert.Equal(t, "client-state", location.Query().Get("state"))
}

// requestWithCookies returns a request carrying the cookies rec set.
func requestWithCookies(rec *httptest.ResponseRecorder) *http.Request {
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	for _, c := range rec.Result().Cookies() {
		req.AddCookie(c)
	}
	return req
}

func newTestFlowCookie(t *testing.T) (*flowCookie, *time.Time) {
	t.Helper()
	f, err := newFlowCookie(strings.Repeat("s", 32), true, false)
	require.NoError(t, err)
	now := time.Now()
	f.now = func() time.Time { return now }
	return f, &now
}

func TestFlowCookie_TakeIsOneTime(t *testing.T) {
	f, now := newTestFlowCookie(t)
	rec := httptest.NewRecorder()
	require.NoError(t, f.add(rec, httptest.NewRequest(http.MethodGet, "/", nil), "state-1", authorizationRequest{ClientID: "app", CreatedAt: *now}))

	cookie := rec.Result().Cookies()[0]
	assert.Equal(t, "__Host-oidc_broker_flow", cookie.Name, "only this host can set the cookie")
	assert.Equal(t, "/", cookie.Path)
	assert.Empty(t, cookie.Domain)
	assert.True(t, cookie.HttpOnly)
	assert.True(t, cookie.Secure)
	assert.Equal(t, http.SameSiteLaxMode, cookie.SameSite)
	assert.NotContains(t, cookie.Value, "app", "the cookie is encrypted")

	takeRec := httptest.NewRecorder()
	req, ok, err := f.take(takeRec, requestWithCookies(rec), "state-1")
	require.NoError(t, err)
	require.True(t, ok)
	assert.Equal(t, "app", req.ClientID)

	_, ok, _ = f.take(httptest.NewRecorder(), requestWithCookies(takeRec), "state-1")
	assert.False(t, ok)
}

func TestFlowCookie_KeepsTheNewestFlows(t *testing.T) {
	f, now := newTestFlowCookie(t)
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	for i := range maxPendingFlows + 1 {
		*now = now.Add(time.Second)
		state := string(rune('a' + i))
		require.NoError(t, f.add(rec, req, state, authorizationRequest{CreatedAt: *now}))
		req = requestWithCookies(rec)
		rec = httptest.NewRecorder()
	}

	flows := f.load(req)
	assert.Len(t, flows, maxPendingFlows)
	assert.NotContains(t, flows, "a", "the oldest flow is dropped")
}

// largeRequest returns an authorization request with a state of n characters
// that JSON does not escape.
func largeRequest(createdAt time.Time, n int) authorizationRequest {
	return authorizationRequest{
		Provider:         "twitter",
		ClientID:         "92db6e93-c4b0-46a3-b798-8207866e9f10",
		RedirectURI:      "https://example.auth.us-east-1.amazoncognito.com/oauth2/idpresponse",
		ResponseType:     responseType{Code: true},
		Scope:            "openid email",
		State:            strings.Repeat("s", n),
		ProviderVerifier: oauth2.GenerateVerifier(),
		CreatedAt:        createdAt,
	}
}

func TestFlowCookie_FitsTheLargestAllowedRequest(t *testing.T) {
	f, now := newTestFlowCookie(t)
	req := largeRequest(*now, maxStateLength)
	req.App = strings.Repeat("a", 32) // the longest app name the configuration allows
	req.Nonce = strings.Repeat("n", maxNonceLength)
	req.RedirectURI += "?" + strings.Repeat("q", 200)
	req.CodeChallenge = oauth2.S256ChallengeFromVerifier("v")

	rec := httptest.NewRecorder()
	require.NoError(t, f.add(rec, httptest.NewRequest(http.MethodGet, "/", nil), rand.Text(), req))
	cookie := rec.Result().Cookies()[0]
	assert.LessOrEqual(t, len(cookie.Name)+1+len(cookie.Value), 4096)
}

// Clients such as Amazon Cognito send long state values. When several of
// their sign-ins don't fit in the cookie together, the oldest are dropped.
func TestFlowCookie_DropsOlderFlowsToFit(t *testing.T) {
	f, now := newTestFlowCookie(t)
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	var states []string
	for range maxPendingFlows {
		*now = now.Add(time.Second)
		state := rand.Text()
		states = append(states, state)
		require.NoError(t, f.add(rec, req, state, largeRequest(*now, 900)))
		cookie := rec.Result().Cookies()[0]
		assert.LessOrEqual(t, len(cookie.Name)+1+len(cookie.Value), 4096)
		req = requestWithCookies(rec)
		rec = httptest.NewRecorder()
	}

	flows := f.load(req)
	assert.Less(t, len(flows), maxPendingFlows, "the requests are too large to all fit")
	assert.NotContains(t, flows, states[0], "the oldest flow is dropped")
	require.Contains(t, flows, states[len(states)-1], "the newest flow is kept")
	assert.Len(t, flows[states[len(states)-1]].State, 900)
}

func TestFlowCookie_RejectsRequestsThatCannotFit(t *testing.T) {
	f, now := newTestFlowCookie(t)
	rec := httptest.NewRecorder()
	require.NoError(t, f.add(rec, httptest.NewRequest(http.MethodGet, "/", nil), "kept", authorizationRequest{CreatedAt: *now}))

	// JSON escapes "&" as &, so this state alone overflows the cookie.
	huge := largeRequest(*now, 0)
	huge.State = strings.Repeat("&", maxStateLength)
	tooLargeRec := httptest.NewRecorder()
	err := f.add(tooLargeRec, requestWithCookies(rec), "huge", huge)
	require.ErrorIs(t, err, errFlowTooLarge)
	assert.Empty(t, tooLargeRec.Result().Cookies(), "the existing cookie is left as is")
}

func TestFlowCookie_IgnoresOversizedCookies(t *testing.T) {
	f, _ := newTestFlowCookie(t)
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.AddCookie(&http.Cookie{Name: f.name, Value: strings.Repeat("a", f.maxValueLength()+1)})
	assert.Empty(t, f.load(req))
}

// Browsers reject __Host- cookies that aren't Secure, so plain HTTP, used
// in development, keeps the unprefixed name.
func TestFlowCookie_InsecureName(t *testing.T) {
	f, err := newFlowCookie(strings.Repeat("s", 32), false, false)
	require.NoError(t, err)
	rec := httptest.NewRecorder()
	require.NoError(t, f.add(rec, httptest.NewRequest(http.MethodGet, "/", nil), "s", authorizationRequest{CreatedAt: time.Now()}))

	cookie := rec.Result().Cookies()[0]
	assert.Equal(t, "oidc_broker_flow", cookie.Name)
	assert.False(t, cookie.Secure)
	assert.Len(t, f.load(requestWithCookies(rec)), 1)
}

func TestFlowCookie_IgnoresUntrustedCookies(t *testing.T) {
	f, now := newTestFlowCookie(t)
	rec := httptest.NewRecorder()
	require.NoError(t, f.add(rec, httptest.NewRequest(http.MethodGet, "/", nil), "s", authorizationRequest{CreatedAt: *now}))
	require.Len(t, f.load(requestWithCookies(rec)), 1)

	tampered := httptest.NewRequest(http.MethodGet, "/", nil)
	cookie := rec.Result().Cookies()[0]
	cookie.Value = "x" + cookie.Value[1:]
	tampered.AddCookie(cookie)
	assert.Empty(t, f.load(tampered), "tampered cookie")

	other, err := newFlowCookie(strings.Repeat("o", 32), true, false)
	require.NoError(t, err)
	assert.Empty(t, other.load(requestWithCookies(rec)), "cookie made with another secret")

	*now = now.Add(flowTTL + time.Second)
	assert.Empty(t, f.load(requestWithCookies(rec)), "expired flow")
}
