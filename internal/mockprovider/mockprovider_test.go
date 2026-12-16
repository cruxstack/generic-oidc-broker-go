package mockprovider

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cruxstack/generic-oidc-broker/internal/local/jose"
)

func TestIDs(t *testing.T) {
	alice, bob := Person{Key: "alice"}, Person{Key: "bob"}
	assert.Equal(t, GoogleSub(alice), GoogleSub(Person{Key: "alice", Name: "Renamed"}), "IDs follow from the key alone")
	assert.NotEqual(t, GoogleSub(alice), GoogleSub(bob))
	assert.Regexp(t, `^\d{21}$`, GoogleSub(alice))
	assert.Equal(t, "1001", GoogleSub(Person{Key: "alice", ID: "1001"}))
	assert.Regexp(t, `^\d{19}$`, TwitterID(alice))

	assert.NotEqual(t, FacebookID(alice, "1"), FacebookID(alice, "2"), "each Facebook app has its own app-scoped ID")
	assert.Equal(t, FacebookBusinessToken(alice, "biz"), FacebookBusinessToken(alice, "biz"))
	assert.NotEqual(t, FacebookBusinessToken(alice, "biz"), FacebookBusinessToken(alice, "other"))
	assert.Len(t, FacebookBusinessToken(alice, "biz"), 40)

	assert.Regexp(t, regexp.MustCompile(`^\d{6}\.[0-9a-f]{32}\.\d{4}$`), AppleSub(alice, "TEAM"))
	assert.NotEqual(t, AppleSub(alice, "TEAM"), AppleSub(alice, "OTHER"))
	assert.Regexp(t, `^[0-9a-f]{10}@privaterelay\.appleid\.com$`, AppleRelayEmail(alice, "TEAM"))
}

func TestEmailAt(t *testing.T) {
	p := Person{Email: "a@example.com", Emails: map[string]string{Facebook: "", Apple: "a@icloud.example"}}
	assert.Equal(t, "a@example.com", p.EmailAt(Google))
	assert.Empty(t, p.EmailAt(Facebook))
	assert.Equal(t, "a@icloud.example", p.EmailAt(Apple))
}

// A provider with registered apps refuses others and unregistered redirect
// URIs, as the real one does.
func TestRegisteredApps(t *testing.T) {
	s := New(Options{BaseURL: "https://local/idp", Apps: map[string][]App{
		Google: {{Name: "web", ClientID: "g-1", ClientSecret: "s", RedirectURIs: []string{"https://local/cb"}}},
	}})
	h := s.Handler()
	authorize := func(params url.Values) *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, Endpoints[Google].Authorize+"?"+params.Encode(), nil))
		return rec
	}
	ok := url.Values{"client_id": {"g-1"}, "redirect_uri": {"https://local/cb"}, "response_type": {"code"}, "scope": {"openid"}}
	assert.Equal(t, http.StatusFound, authorize(ok).Code)

	other := url.Values{"client_id": {"g-2"}, "redirect_uri": {"https://local/cb"}, "response_type": {"code"}, "scope": {"openid"}}
	assert.Equal(t, http.StatusBadRequest, authorize(other).Code)
	wrongRedirect := url.Values{"client_id": {"g-1"}, "redirect_uri": {"https://evil.example/cb"}, "response_type": {"code"}, "scope": {"openid"}}
	rec := authorize(wrongRedirect)
	assert.Equal(t, http.StatusBadRequest, rec.Code)
	assert.Contains(t, rec.Body.String(), `data-testid="local-banner"`)
}

func TestAppleClientSecret(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	signing := jose.Key{ID: "KEY1", Signer: key}
	set, err := jose.KeySet(signing)
	require.NoError(t, err)
	app := App{ClientID: "com.example.web", TeamID: "TEAM", KeyID: "KEY1", ClientSecretKeys: set}
	s := New(Options{})

	secret, err := AppleClientSecret(app, signing, time.Now())
	require.NoError(t, err)
	assert.True(t, s.appleClientSecretValid(app, secret))

	other := app
	other.ClientID = "com.example.other"
	forged, err := AppleClientSecret(other, signing, time.Now())
	require.NoError(t, err)
	assert.False(t, s.appleClientSecretValid(app, forged), "the secret names another client")

	stranger, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	unsigned, err := AppleClientSecret(app, jose.Key{ID: "KEY1", Signer: stranger}, time.Now())
	require.NoError(t, err)
	assert.False(t, s.appleClientSecretValid(app, unsigned), "signed with another key")
}

// The sign-in page names the provider once, and Enter in the someone-new
// fields submits someone new, not the first person listed.
func TestLoginPage(t *testing.T) {
	s := New(Options{BaseURL: "https://local/idp", People: []Person{{Key: "alice", Name: "Alice Example", Email: "alice@example.com"}}})
	h := s.Handler()
	for provider, heading := range map[string]string{Google: "<h1>Sign in with Google</h1>", Apple: "<h1>Sign in with Apple</h1>"} {
		params := url.Values{"client_id": {"c"}, "redirect_uri": {"https://local/cb"}, "response_type": {"code"}, "scope": {"openid"}, "response_mode": {"form_post"}}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, Endpoints[provider].Authorize+"?"+params.Encode(), nil))
		require.Equal(t, http.StatusFound, rec.Code, provider)
		loginPath := strings.TrimPrefix(rec.Header().Get("Location"), "https://local/idp")

		rec = httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, loginPath, nil))
		body := rec.Body.String()
		assert.Contains(t, body, heading)
		assert.Contains(t, body, `class="avatar av0" aria-hidden="true">AE</span>`)
		assert.Less(t, strings.Index(body, `value="new"`), strings.Index(body, `data-testid="person-alice"`), provider)
	}
}

func TestInitials(t *testing.T) {
	assert.Equal(t, "AE", initials("Alice Example"))
	assert.Equal(t, "ÉV", initials("élodie van Dijk"))
	assert.Equal(t, "N", initials("New"))
	assert.Empty(t, initials(""))
}
