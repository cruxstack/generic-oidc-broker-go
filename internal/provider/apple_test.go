package provider

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/oauth2"

	"github.com/cruxstack/generic-oidc-broker/internal/config"
	"github.com/cruxstack/generic-oidc-broker/internal/local/jose"
)

// fakeApple is an Apple token endpoint and key set. It returns idToken's
// claims as an ID token signed with signer, which keys publishes.
type fakeApple struct {
	*httptest.Server
	clientKey *ecdsa.PrivateKey

	mu         sync.Mutex
	signer     jose.Key
	keys       []jose.Key
	idToken    map[string]any
	secret     map[string]any
	keyFetches int
}

func newFakeApple(t *testing.T) *fakeApple {
	t.Helper()
	f := &fakeApple{clientKey: ecKey(t), signer: jose.Key{ID: "apple-1", Signer: ecKey(t)}}
	f.keys = []jose.Key{f.signer}
	mux := http.NewServeMux()
	mux.HandleFunc("POST /auth/token", func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		set, err := jose.KeySet(jose.Key{ID: "KEY1234567", Signer: f.clientKey})
		require.NoError(t, err)
		f.secret, err = jose.Verify(r.PostFormValue("client_secret"), set, time.Now())
		if err != nil {
			http.Error(w, `{"error":"invalid_client"}`, http.StatusBadRequest)
			return
		}
		idToken, err := jose.Sign(f.signer, "", f.idToken)
		require.NoError(t, err)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"access_token": "upstream-token", "token_type": "bearer", "id_token": idToken,
		})
	})
	mux.HandleFunc("GET /auth/keys", func(w http.ResponseWriter, _ *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		f.keyFetches++
		set, err := jose.KeySet(f.keys...)
		require.NoError(t, err)
		_ = json.NewEncoder(w).Encode(set)
	})
	f.Server = httptest.NewServer(mux)
	t.Cleanup(f.Close)
	return f
}

// claims returns valid ID token claims for a sign-in with nonce.
func (f *fakeApple) claims(nonce string) map[string]any {
	now := time.Now()
	return map[string]any{
		"iss": "https://appleid.apple.com", "aud": "com.example.web", "sub": "001234.abcdef",
		"iat": now.Unix(), "exp": now.Add(10 * time.Minute).Unix(), "nonce": nonce,
		"email": "alice@privaterelay.appleid.com", "email_verified": "true", "is_private_email": "true",
	}
}

func ecKey(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	return key
}

func (f *fakeApple) provider(t *testing.T) *Provider {
	t.Helper()
	der, err := x509.MarshalPKCS8PrivateKey(f.clientKey)
	require.NoError(t, err)
	p, err := New(config.Provider{
		Name:        "apple",
		Type:        config.AppleType,
		ClientID:    "com.example.web",
		CallbackURL: "https://broker.example.com/auth/apple/callback",
		TeamID:      "TEAM123456",
		KeyID:       "KEY1234567",
		PrivateKey:  string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})),
		TokenURL:    f.URL + "/auth/token",
		UserURL:     f.URL + "/auth/keys",
	}, f.Client())
	require.NoError(t, err)
	return p
}

func (f *fakeApple) authenticate(p *Provider, verifier string, callback url.Values) (string, error) {
	got, err := p.App("").Authenticate(context.Background(), "code", verifier, callback)
	return got.Subject, err
}

func TestApple_AuthCodeURL(t *testing.T) {
	p := newFakeApple(t).provider(t)
	assert.True(t, p.FormPost())

	u, err := url.Parse(p.App("").AuthCodeURL("the-state", "the-verifier", "login"))
	require.NoError(t, err)
	q := u.Query()
	assert.Equal(t, "https://appleid.apple.com/auth/authorize", u.Scheme+"://"+u.Host+u.Path)
	assert.Equal(t, "name email", q.Get("scope"))
	assert.Equal(t, "form_post", q.Get("response_mode"))
	assert.Equal(t, oauth2.S256ChallengeFromVerifier("the-verifier"), q.Get("nonce"))
	assert.False(t, q.Has("code_challenge"), "Apple doesn't support PKCE")
	assert.False(t, q.Has("prompt"))
}

func TestApple_Authenticate(t *testing.T) {
	f := newFakeApple(t)
	p := f.provider(t)
	f.idToken = f.claims(nonceFor("verifier"))

	got, err := p.App("").Authenticate(context.Background(), "code", "verifier", url.Values{
		"user": {`{"name":{"firstName":"Alice","lastName":"Liddell"},"email":"spoofed@example.com"}`},
	})
	require.NoError(t, err)
	assert.Equal(t, "apple:001234.abcdef", got.Subject)
	assert.Equal(t, "Alice Liddell", got.Name)
	assert.Equal(t, "alice@privaterelay.appleid.com", got.Email, "the email comes from the signed ID token")
	assert.True(t, got.EmailVerified)

	assert.Equal(t, "TEAM123456", f.secret["iss"])
	assert.Equal(t, "com.example.web", f.secret["sub"])
	assert.Equal(t, "https://appleid.apple.com", f.secret["aud"])
	assert.LessOrEqual(t, f.secret["exp"].(float64)-f.secret["iat"].(float64), appleSecretLifetime.Seconds())

	t.Run("later sign-ins have no name", func(t *testing.T) {
		got, err := p.App("").Authenticate(context.Background(), "code", "verifier", url.Values{})
		require.NoError(t, err)
		assert.Empty(t, got.Name)
	})
	t.Run("boolean flags", func(t *testing.T) {
		f.idToken["email_verified"] = true
		got, err := p.App("").Authenticate(context.Background(), "code", "verifier", nil)
		require.NoError(t, err)
		assert.True(t, got.EmailVerified)

		f.idToken["email_verified"] = "false"
		got, err = p.App("").Authenticate(context.Background(), "code", "verifier", nil)
		require.NoError(t, err)
		assert.False(t, got.EmailVerified)
	})
}

func TestApple_RejectsBadIDTokens(t *testing.T) {
	tests := map[string]func(f *fakeApple, claims map[string]any){
		"other sign-in's nonce": func(_ *fakeApple, c map[string]any) { c["nonce"] = nonceFor("other") },
		"no nonce":              func(_ *fakeApple, c map[string]any) { delete(c, "nonce") },
		"other audience":        func(_ *fakeApple, c map[string]any) { c["aud"] = "com.example.other" },
		"other issuer":          func(_ *fakeApple, c map[string]any) { c["iss"] = "https://evil.example" },
		"expired":               func(_ *fakeApple, c map[string]any) { c["exp"] = time.Now().Add(-time.Hour).Unix() },
		"no subject":            func(_ *fakeApple, c map[string]any) { delete(c, "sub") },
		"unknown key": func(f *fakeApple, _ map[string]any) {
			f.signer = jose.Key{ID: "apple-1", Signer: ecKey(t)}
		},
	}
	for name, mutate := range tests {
		t.Run(name, func(t *testing.T) {
			f := newFakeApple(t)
			p := f.provider(t)
			f.idToken = f.claims(nonceFor("verifier"))
			mutate(f, f.idToken)
			_, err := f.authenticate(p, "verifier", nil)
			assert.ErrorContains(t, err, "verifying ID token")
		})
	}
}

func TestApple_FetchesRotatedKeys(t *testing.T) {
	f := newFakeApple(t)
	p := f.provider(t)
	now := time.Now()
	p.idTokenKeys.now = func() time.Time { return now }
	f.idToken = f.claims(nonceFor("verifier"))
	_, err := f.authenticate(p, "verifier", nil)
	require.NoError(t, err)
	_, err = f.authenticate(p, "verifier", nil)
	require.NoError(t, err)
	assert.Equal(t, 1, f.keyFetches, "keys are cached")

	now = now.Add(keysRetryInterval)
	f.signer = jose.Key{ID: "apple-2", Signer: ecKey(t)}
	f.keys = append(f.keys, f.signer)
	_, err = f.authenticate(p, "verifier", nil)
	require.NoError(t, err, "a token signed with a new key fetches the keys again")
	assert.Equal(t, 2, f.keyFetches)

	f.signer = jose.Key{ID: "apple-3", Signer: ecKey(t)}
	_, err = f.authenticate(p, "verifier", nil)
	require.Error(t, err)
	assert.Equal(t, 2, f.keyFetches, "unknown keys fetch the keys at most once a minute")
	now = now.Add(keysRetryInterval)
	_, err = f.authenticate(p, "verifier", nil)
	require.Error(t, err)
	assert.Equal(t, 3, f.keyFetches)

	now = now.Add(keysMaxAge + time.Second)
	f.signer = f.keys[0]
	f.idToken["iat"], f.idToken["exp"] = now.Unix(), now.Add(time.Minute).Unix()
	_, err = f.authenticate(p, "verifier", nil)
	require.NoError(t, err)
	assert.Equal(t, 4, f.keyFetches, "old keys are fetched again")
}

func TestApple_RequiresIDToken(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /auth/token", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"access_token":"upstream-token","token_type":"bearer"}`))
	})
	upstream := httptest.NewServer(mux)
	t.Cleanup(upstream.Close)
	f := &fakeApple{Server: upstream, clientKey: ecKey(t)}

	_, err := f.authenticate(f.provider(t), "verifier", nil)
	assert.ErrorContains(t, err, "no ID token")
}

func TestApplePostedName(t *testing.T) {
	tests := map[string]string{
		`{"name":{"firstName":"Alice","lastName":"Liddell"}}`: "Alice Liddell",
		`{"name":{"firstName":"Alice"}}`:                      "Alice",
		`{"email":"alice@example.com"}`:                       "",
		`not json`:                                            "",
		``:                                                    "",
	}
	for posted, want := range tests {
		assert.Equal(t, want, applePostedName(posted), posted)
	}
}
