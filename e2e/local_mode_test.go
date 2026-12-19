package e2e

import (
	"encoding/json"
	"html"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cruxstack/generic-oidc-broker/e2e/testutil"
	"github.com/cruxstack/generic-oidc-broker/internal/config"
	"github.com/cruxstack/generic-oidc-broker/internal/local"
	"github.com/cruxstack/generic-oidc-broker/internal/local/cognito"
	"github.com/cruxstack/generic-oidc-broker/internal/mockprovider"
)

func jwksKids(t *testing.T, l *testutil.Local) []string {
	t.Helper()
	var set struct {
		Keys []struct {
			Kid string `json:"kid"`
		} `json:"keys"`
	}
	resp, err := http.Get(l.PlainURL + "/" + testutil.LocalPool + "/.well-known/jwks.json")
	require.NoError(t, err)
	defer resp.Body.Close()
	require.NoError(t, json.NewDecoder(resp.Body).Decode(&set))
	var kids []string
	for _, k := range set.Keys {
		kids = append(kids, k.Kid)
	}
	return kids
}

func poolUsers(t *testing.T, l *testutil.Local) []map[string]any {
	t.Helper()
	var resp struct {
		Users []map[string]any `json:"users"`
	}
	require.Equal(t, http.StatusOK, l.Admin(http.MethodGet, "/admin/cognito/pools/"+testutil.LocalPool+"/users", nil, &resp))
	return resp.Users
}

// A restart keeps users, sessions, keys and people added at runtime.
func TestLocal_RestartKeepsState(t *testing.T) {
	l := testutil.NewLocal(t)
	tokens := l.SignInTokens("Google", "alice")
	require.Equal(t, http.StatusOK, l.Admin(http.MethodPost, "/admin/people", map[string]string{"key": "henry", "name": "Henry Example", "email": "henry@example.com"}, nil))
	kids := jwksKids(t, l)

	l.Restart()

	assert.Equal(t, kids, jwksKids(t, l))
	l.Verify(tokens.IDToken)
	assert.Len(t, poolUsers(t, l), 1)
	status, refreshed := l.Token(url.Values{"grant_type": {"refresh_token"}, "client_id": {testutil.LocalClient}, "refresh_token": {tokens.RefreshToken}})
	require.Equal(t, http.StatusOK, status, refreshed.Error)
	_, id := l.Verify(l.SignInTokens("Facebook", "henry").IDToken)
	assert.Equal(t, "henry@example.com", id["email"])
}

func TestLocal_InMemoryForgetsOnRestart(t *testing.T) {
	l := testutil.NewLocal(t, testutil.InMemory())
	l.SignInTokens("Google", "alice")
	kids := jwksKids(t, l)
	l.Restart()
	assert.Empty(t, poolUsers(t, l))
	assert.NotEqual(t, kids, jwksKids(t, l))
}

// A reset empties the pool and the people added, and rotates the keys.
func TestLocal_Reset(t *testing.T) {
	l := testutil.NewLocal(t)
	tokens := l.SignInTokens("Google", "alice")
	require.Equal(t, http.StatusOK, l.Admin(http.MethodPost, "/admin/people", map[string]string{"key": "ivy"}, nil))
	kids := jwksKids(t, l)

	require.Equal(t, http.StatusOK, l.Admin(http.MethodPost, "/admin/reset", nil, nil))

	assert.Empty(t, poolUsers(t, l))
	assert.NotEqual(t, kids, jwksKids(t, l))
	var people struct {
		People []struct {
			Key string `json:"key"`
		} `json:"people"`
	}
	l.Admin(http.MethodGet, "/admin/people", nil, &people)
	assert.Len(t, people.People, 3)
	status, _ := l.Token(url.Values{"grant_type": {"refresh_token"}, "client_id": {testutil.LocalClient}, "refresh_token": {tokens.RefreshToken}})
	assert.Equal(t, http.StatusBadRequest, status)
	l.SignInTokens("Twitter", "alice")
}

// Someone new can sign in, as at a real provider's sign-in page.
func TestLocal_SomeoneNew(t *testing.T) {
	l := testutil.NewLocal(t)
	pkce := testutil.NewPKCE()
	resp := l.SignIn(l.Browser(), l.AuthorizeURL("Google", pkce), url.Values{"person": {"new"}, "new_name": {"Jo Example"}, "new_email": {"jo@example.com"}})
	require.Equal(t, http.StatusFound, resp.StatusCode, resp.Text)
	status, tokens := l.Token(url.Values{
		"grant_type": {"authorization_code"}, "client_id": {testutil.LocalClient},
		"code": {resp.Location().Query().Get("code")}, "redirect_uri": {testutil.LocalCallback}, "code_verifier": {pkce.Verifier},
	})
	require.Equal(t, http.StatusOK, status)
	_, id := l.Verify(tokens.IDToken)
	assert.Equal(t, "jo@example.com", id["email"])
	assert.Equal(t, "Jo Example", id["name"])
}

func TestLocal_ProviderFault(t *testing.T) {
	l := testutil.NewLocal(t)
	require.Equal(t, http.StatusOK, l.Admin(http.MethodPut, "/admin/faults", map[string]any{"providers": map[string][]string{"google": {"token"}}}, nil))
	resp := l.SignIn(l.Browser(), l.AuthorizeURL("Google", testutil.NewPKCE()), url.Values{"person": {"alice"}})
	require.Equal(t, http.StatusFound, resp.StatusCode, resp.Text)
	query := resp.Location().Query()
	assert.Equal(t, "invalid_request", query.Get("error"))
	assert.True(t, strings.HasPrefix(query.Get("error_description"), "Google Error - "), query.Get("error_description"))

	assert.Equal(t, http.StatusBadRequest, l.Admin(http.MethodPut, "/admin/faults", map[string]any{"providers": map[string][]string{"google": {"melt"}}}, nil))
}

func TestLocal_OIDCPostUserinfo(t *testing.T) {
	l := testutil.NewLocal(t, func(_ *local.Settings, cfg *local.Config) {
		providers := cfg.Cognito.Pools[0].IdentityProviders
		for i := range providers {
			if providers[i].Name == "Twitter" {
				providers[i].AttributesRequestMethod = http.MethodPost
			}
		}
	})
	_, id := l.Verify(l.SignInTokens("Twitter", "alice").IDToken)
	assert.Equal(t, "alice", id["preferred_username"])
}

// Each Facebook app gives a person its own app-scoped ID, while apps of
// one business share the token_for_business, which the broker uses as the
// subject. A Graph lookup by app-scoped ID returns it.
func TestLocal_FacebookAppsThroughTheBroker(t *testing.T) {
	const clientID, secret = "local-test-app", "local-test-app-secret-of-32-chars-or-more"
	l := testutil.NewLocal(t, func(_ *local.Settings, cfg *local.Config) {
		cfg.Broker.Clients = []config.Client{{ClientID: clientID, ClientSecret: secret, RedirectURIs: []string{testutil.LocalCallback}}}
	})

	subjects := map[string]string{}
	for _, app := range []string{"web", "mobile"} {
		pkce := testutil.NewPKCE()
		params := url.Values{
			"client_id": {clientID}, "redirect_uri": {testutil.LocalCallback}, "response_type": {"code"},
			"scope": {"openid email"}, "state": {"s"}, "login_hint": {app},
			"code_challenge": {pkce.Challenge}, "code_challenge_method": {"S256"},
		}
		resp := l.SignIn(l.Browser(), l.URL+"/providers/facebook/authorize?"+params.Encode(), url.Values{"person": {"alice"}})
		require.Equal(t, http.StatusFound, resp.StatusCode, resp.Text)
		token := l.Browser().PostForm(l.URL+"/providers/facebook/token", url.Values{
			"grant_type": {"authorization_code"}, "code": {resp.Location().Query().Get("code")},
			"redirect_uri": {testutil.LocalCallback}, "client_id": {clientID}, "client_secret": {secret}, "code_verifier": {pkce.Verifier},
		})
		require.Equal(t, http.StatusOK, token.StatusCode, token.Text)
		var body struct {
			IDToken string `json:"id_token"`
		}
		require.NoError(t, json.Unmarshal([]byte(token.Text), &body))
		subjects[app] = testutil.Claims(t, body.IDToken)["sub"].(string)
	}
	assert.Equal(t, subjects["web"], subjects["mobile"])

	var people struct {
		People []struct {
			Key string `json:"key"`
			IDs struct {
				Facebook map[string]struct {
					ID               string `json:"id"`
					TokenForBusiness string `json:"token_for_business"`
				} `json:"facebook"`
			} `json:"ids"`
		} `json:"people"`
	}
	l.Admin(http.MethodGet, "/admin/people", nil, &people)
	alice := people.People[0].IDs.Facebook
	assert.NotEqual(t, alice["web"].ID, alice["mobile"].ID)
	assert.Equal(t, "facebook:"+alice["web"].TokenForBusiness, subjects["web"])

	lookup := l.Browser().Get(l.URL + "/idp/facebook/v27.0/" + alice["mobile"].ID + "?" + url.Values{
		"fields": {"token_for_business"}, "access_token": {"100000000000002|local-facebook-mobile-secret-not-for-production"},
	}.Encode())
	require.Equal(t, http.StatusOK, lookup.StatusCode, lookup.Text)
	assert.Contains(t, lookup.Text, alice["web"].TokenForBusiness)
}

// Sign in with Apple through the broker gives users the ID that Cognito's
// own Apple federation knows them by, so they can move from one to the
// other.
func TestLocal_AppleThroughTheBroker(t *testing.T) {
	const clientID, secret = "local-test-app", "local-test-app-secret-of-32-chars-or-more"
	l := testutil.NewLocal(t, func(_ *local.Settings, cfg *local.Config) {
		cfg.Broker.Clients = []config.Client{{ClientID: clientID, ClientSecret: secret, RedirectURIs: []string{testutil.LocalCallback}}}
	})

	pkce := testutil.NewPKCE()
	params := url.Values{
		"client_id": {clientID}, "redirect_uri": {testutil.LocalCallback}, "response_type": {"code"},
		"scope": {"openid email profile"}, "state": {"s"},
		"code_challenge": {pkce.Challenge}, "code_challenge_method": {"S256"},
	}
	resp := l.SignIn(l.Browser(), l.URL+"/providers/apple/authorize?"+params.Encode(), url.Values{"person": {"alice"}})
	require.Equal(t, http.StatusFound, resp.StatusCode, resp.Text)
	token := l.Browser().PostForm(l.URL+"/providers/apple/token", url.Values{
		"grant_type": {"authorization_code"}, "code": {resp.Location().Query().Get("code")},
		"redirect_uri": {testutil.LocalCallback}, "client_id": {clientID}, "client_secret": {secret}, "code_verifier": {pkce.Verifier},
	})
	require.Equal(t, http.StatusOK, token.StatusCode, token.Text)
	var body struct {
		IDToken string `json:"id_token"`
	}
	require.NoError(t, json.Unmarshal([]byte(token.Text), &body))
	brokered := testutil.Claims(t, body.IDToken)
	assert.NotEmpty(t, brokered["name"])
	assert.NotEmpty(t, brokered["email"])

	_, native := l.Verify(l.SignInTokens("SignInWithApple", "alice").IDToken)
	identities, ok := native["identities"].([]any)
	require.True(t, ok, "identities: %v", native["identities"])
	require.Len(t, identities, 1)
	assert.Equal(t, "apple:"+identities[0].(map[string]any)["userId"].(string), brokered["sub"])
}

// With prefix_subject off, a broker provider passes on the provider's own
// user ID, and Cognito's username for it carries no "name:" prefix.
func TestLocal_BrokerSubjectWithoutPrefix(t *testing.T) {
	l := testutil.NewLocal(t, func(_ *local.Settings, cfg *local.Config) {
		off := false
		for i, p := range cfg.Broker.Providers {
			if p.Name == "twitter" {
				cfg.Broker.Providers[i].PrefixSubject = &off
			}
		}
	})
	id := mockprovider.TwitterID(mockprovider.Person{Key: "alice"})

	_, claims := l.Verify(l.SignInTokens("Twitter", "alice").IDToken)
	assert.Equal(t, "twitter_"+id, claims["cognito:username"])
	identities, ok := claims["identities"].([]any)
	require.True(t, ok, "identities: %v", claims["identities"])
	require.Len(t, identities, 1)
	assert.Equal(t, id, identities[0].(map[string]any)["userId"])
}

// A page on another origin can redeem a code, call the API and read the
// pool's keys, as a browser app does. The admin routes allow no origin.
func TestLocal_CrossOriginRequests(t *testing.T) {
	l := testutil.NewLocal(t)
	do := func(method, path string, header http.Header, body string) *http.Response {
		req, err := http.NewRequest(method, l.PlainURL+path, strings.NewReader(body))
		require.NoError(t, err)
		req.Header = header
		req.Header.Set("Origin", "http://localhost:5173")
		resp, err := http.DefaultClient.Do(req)
		require.NoError(t, err)
		require.NoError(t, resp.Body.Close())
		return resp
	}

	const requested = "content-type,x-amz-target,x-amz-user-agent"
	for _, path := range []string{"/", "/oauth2/token"} {
		preflight := do(http.MethodOptions, path, http.Header{
			"Access-Control-Request-Method":  {http.MethodPost},
			"Access-Control-Request-Headers": {requested},
		}, "")
		assert.Equal(t, http.StatusNoContent, preflight.StatusCode, path)
		assert.Equal(t, "*", preflight.Header.Get("Access-Control-Allow-Origin"), path)
		assert.Equal(t, requested, preflight.Header.Get("Access-Control-Allow-Headers"), path)
	}

	for path, method := range map[string]string{
		"/oauth2/token": http.MethodPost,
		"/" + testutil.LocalPool + "/.well-known/jwks.json": http.MethodGet,
	} {
		resp := do(method, path, http.Header{}, "")
		assert.Equal(t, "*", resp.Header.Get("Access-Control-Allow-Origin"), path)
	}

	api := func(action, body string) *http.Response {
		return do(http.MethodPost, "/", http.Header{
			"X-Amz-Target": {cognito.APITarget + "." + action},
			"Content-Type": {"application/x-amz-json-1.1"},
		}, body)
	}
	sessions := "/admin/cognito/pools/" + testutil.LocalPool + "/sessions"
	require.Equal(t, http.StatusOK, l.Admin(http.MethodPost, sessions, map[string]string{"email": "dana@example.com"}, nil))
	for _, action := range []string{"AdminDisableUser", "AdminGetUser", "ListUsers"} {
		resp := api(action, `{"UserPoolId":"`+testutil.LocalPool+`","Username":"dana@example.com"}`)
		assert.Equal(t, http.StatusForbidden, resp.StatusCode, action)
	}
	signIn := api("InitiateAuth", `{"ClientId":"`+testutil.LocalClient+`","AuthFlow":"USER_AUTH","AuthParameters":{"USERNAME":"dana@example.com"}}`)
	assert.Equal(t, http.StatusOK, signIn.StatusCode)
	assert.Equal(t, "*", signIn.Header.Get("Access-Control-Allow-Origin"))

	admin := do(http.MethodGet, "/admin/people", http.Header{}, "")
	assert.Equal(t, http.StatusOK, admin.StatusCode)
	assert.Empty(t, admin.Header.Get("Access-Control-Allow-Origin"))
	for _, path := range []string{"/admin/reset", "/admin/people", sessions} {
		resp := do(http.MethodPost, path, http.Header{}, "")
		assert.Equal(t, http.StatusForbidden, resp.StatusCode, path)
	}
}

// The broker's debug page signs in through Cognito, which signs in through
// the broker: local mode exercises the whole chain.
func TestLocal_DebugPageThroughCognito(t *testing.T) {
	l := testutil.NewLocal(t)
	b := l.Browser()
	page := b.Get(l.URL + "/debug/login")
	require.Equal(t, http.StatusOK, page.StatusCode)
	start := strings.Index(page.Text, l.URL+"/oauth2/authorize?")
	require.GreaterOrEqual(t, start, 0, page.Text)
	link := page.Text[start : start+strings.Index(page.Text[start:], `"`)]
	link = html.UnescapeString(link)

	chooser := b.Get(link)
	require.Equal(t, http.StatusFound, chooser.StatusCode)
	authorize := chooser.Location()
	query := authorize.Query()
	query.Set("identity_provider", "Twitter")
	authorize.Path, authorize.RawQuery = "/oauth2/authorize", query.Encode()

	resp := l.SignIn(b, authorize.String(), url.Values{"person": {"bob"}})
	require.Equal(t, http.StatusOK, resp.StatusCode, resp.Text)
	assert.Contains(t, resp.Text, "cognito:username")
	assert.Contains(t, resp.Text, "twitter_twitter:")
	assert.Contains(t, resp.Text, `data-testid="local-banner"`)
	assert.NotContains(t, resp.Text, "failed")
}
