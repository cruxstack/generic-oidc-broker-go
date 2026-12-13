package e2e

import (
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cruxstack/generic-oidc-broker/e2e/testutil"
	"github.com/cruxstack/generic-oidc-broker/internal/mockprovider"
)

// Signing in through each identity provider of the default pool gives
// tokens in Cognito's formats, signed with the pool's keys.
func TestLocal_SignInWithEachProvider(t *testing.T) {
	l := testutil.NewLocal(t)
	alice := mockprovider.Person{Key: "alice"}
	cases := []struct {
		idp      string
		username string
		email    string
	}{
		{"Google", "google_" + mockprovider.GoogleSub(alice), "alice@example.com"},
		{"Facebook", "facebook_" + mockprovider.FacebookID(alice, "100000000000001"), "alice@example.com"},
		{"SignInWithApple", "signinwithapple_" + mockprovider.AppleSub(alice, "LOCALTEAM1"), "alice@example.com"},
		{"Twitter", "twitter_twitter:" + mockprovider.TwitterID(alice), ""}, // X shares no email address
	}
	for _, tc := range cases {
		t.Run(tc.idp, func(t *testing.T) {
			tokens := l.SignInTokens(tc.idp, "alice")
			assert.Equal(t, "Bearer", tokens.TokenType)
			assert.Equal(t, 3600, tokens.ExpiresIn)
			assert.NotEmpty(t, tokens.RefreshToken)
			assert.Equal(t, 1, strings.Count(tokens.RefreshToken, "."), "refresh tokens are opaque, not JWTs")

			idHeader, id := l.Verify(tokens.IDToken)
			assert.Equal(t, "id", id["token_use"])
			assert.Equal(t, testutil.LocalClient, id["aud"])
			assert.Equal(t, strings.ToLower(tc.username), id["cognito:username"])
			if tc.email == "" {
				assert.NotContains(t, id, "email")
			} else {
				assert.Equal(t, tc.email, id["email"])
			}
			assert.Equal(t, "client-nonce", id["nonce"])
			assert.NotEmpty(t, id["at_hash"])
			assert.Equal(t, []any{testutil.LocalPool + "_" + tc.idp}, id["cognito:groups"])
			identities, ok := id["identities"].([]any)
			require.True(t, ok, "identities: %v", id["identities"])
			require.Len(t, identities, 1)
			identity := identities[0].(map[string]any)
			assert.Equal(t, tc.idp, identity["providerName"])
			assert.Equal(t, "true", identity["primary"], "Cognito sends primary as a string")
			assert.IsType(t, "", identity["dateCreated"])

			accessHeader, access := l.Verify(tokens.AccessToken)
			assert.Equal(t, "access", access["token_use"])
			assert.Equal(t, testutil.LocalClient, access["client_id"])
			assert.Equal(t, id["cognito:username"], access["username"])
			assert.Equal(t, "openid email profile", access["scope"])
			assert.Equal(t, id["sub"], access["sub"])
			assert.NotEqual(t, idHeader["kid"], accessHeader["kid"], "ID and access tokens are signed with different keys")
		})
	}
}

// Signing in again finds the same user, and every provider identity is its
// own user: nothing is linked by email address.
func TestLocal_OneUserPerProviderIdentity(t *testing.T) {
	l := testutil.NewLocal(t)
	first := l.SignInTokens("Google", "alice")
	again := l.SignInTokens("Google", "alice")
	l.SignInTokens("Facebook", "alice")

	_, a := l.Verify(first.IDToken)
	_, b := l.Verify(again.IDToken)
	assert.Equal(t, a["sub"], b["sub"])

	var users struct {
		Users []map[string]any `json:"users"`
	}
	require.Equal(t, http.StatusOK, l.Admin(http.MethodGet, "/admin/cognito/pools/"+testutil.LocalPool+"/users", nil, &users))
	assert.Len(t, users.Users, 2)
}

func TestLocal_FacebookWithoutEmail(t *testing.T) {
	l := testutil.NewLocal(t)
	tokens := l.SignInTokens("Facebook", "carol")
	_, id := l.Verify(tokens.IDToken)
	assert.NotContains(t, id, "email")
	assert.Equal(t, "Carol Example", id["name"])
}

// Apple sends a person's name on their first sign-in only. The user keeps
// it.
func TestLocal_AppleNameOnFirstSignIn(t *testing.T) {
	l := testutil.NewLocal(t)
	_, first := l.Verify(l.SignInTokens("SignInWithApple", "bob").IDToken)
	assert.Equal(t, "Bob", first["given_name"])
	assert.Equal(t, "Example", first["family_name"])

	_, second := l.Verify(l.SignInTokens("SignInWithApple", "bob").IDToken)
	assert.Equal(t, "Bob", second["given_name"])
}

func TestLocal_WithheldAppleEmailIsARelayAddress(t *testing.T) {
	l := testutil.NewLocal(t)
	pkce := testutil.NewPKCE()
	resp := l.SignIn(l.Browser(), l.AuthorizeURL("SignInWithApple", pkce), url.Values{"person": {"alice"}, "hide_email": {"on"}})
	require.Equal(t, http.StatusFound, resp.StatusCode, resp.Text)
	status, tokens := l.Token(url.Values{
		"grant_type": {"authorization_code"}, "client_id": {testutil.LocalClient},
		"code": {resp.Location().Query().Get("code")}, "redirect_uri": {testutil.LocalCallback}, "code_verifier": {pkce.Verifier},
	})
	require.Equal(t, http.StatusOK, status)
	_, id := l.Verify(tokens.IDToken)
	assert.Equal(t, mockprovider.AppleRelayEmail(mockprovider.Person{Key: "alice"}, "LOCALTEAM1"), id["email"])
}

func TestLocal_CancelAtProvider(t *testing.T) {
	l := testutil.NewLocal(t)
	for _, idp := range []string{"Google", "Facebook", "SignInWithApple", "Twitter"} {
		t.Run(idp, func(t *testing.T) {
			resp := l.SignIn(l.Browser(), l.AuthorizeURL(idp, testutil.NewPKCE()), url.Values{"action": {"cancel"}})
			require.Equal(t, http.StatusFound, resp.StatusCode, resp.Text)
			query := resp.Location().Query()
			assert.Equal(t, "client-state", query.Get("state"))
			assert.NotEmpty(t, query.Get("error"))
			assert.Empty(t, query.Get("code"))
		})
	}
}

func TestLocal_PKCE(t *testing.T) {
	l := testutil.NewLocal(t)
	pkce := testutil.NewPKCE()
	query := l.Callback(l.Browser(), "Google", "alice", pkce)
	form := url.Values{
		"grant_type": {"authorization_code"}, "client_id": {testutil.LocalClient},
		"code": {query.Get("code")}, "redirect_uri": {testutil.LocalCallback}, "code_verifier": {testutil.NewPKCE().Verifier},
	}
	status, tokens := l.Token(form)
	assert.Equal(t, http.StatusBadRequest, status)
	assert.Equal(t, "invalid_grant", tokens.Error)

	form.Set("code_verifier", pkce.Verifier)
	status, tokens = l.Token(form)
	assert.Equal(t, http.StatusBadRequest, status, "a code is redeemed once, even after a failed attempt")
	assert.Equal(t, "invalid_grant", tokens.Error)
}

func TestLocal_RefusesUnregisteredCallback(t *testing.T) {
	l := testutil.NewLocal(t)
	params := url.Values{
		"client_id": {testutil.LocalClient}, "redirect_uri": {"https://app.example.com/callback"},
		"response_type": {"code"}, "identity_provider": {"Google"},
	}
	resp := l.Browser().Get(l.URL + "/oauth2/authorize?" + params.Encode())
	require.Equal(t, http.StatusFound, resp.StatusCode)
	assert.Equal(t, "/error", resp.Location().Path)
	assert.Equal(t, "redirect_mismatch", resp.Location().Query().Get("error"))

	page := l.Browser().Get(resp.Location().String())
	assert.Equal(t, http.StatusBadRequest, page.StatusCode)
	assert.Contains(t, page.Text, `data-testid="local-banner"`)
}

func TestLocal_RefreshToken(t *testing.T) {
	l := testutil.NewLocal(t)
	tokens := l.SignInTokens("Google", "alice")
	status, refreshed := l.Token(url.Values{"grant_type": {"refresh_token"}, "client_id": {testutil.LocalClient}, "refresh_token": {tokens.RefreshToken}})
	require.Equal(t, http.StatusOK, status, refreshed.Error)
	assert.NotEmpty(t, refreshed.IDToken)
	assert.NotEmpty(t, refreshed.AccessToken)
	assert.Empty(t, refreshed.RefreshToken, "a refresh does not rotate the refresh token")

	var out struct {
		AuthenticationResult struct{ AccessToken, IdToken string }
	}
	require.NoError(t, l.API("GetTokensFromRefreshToken", map[string]string{"ClientId": testutil.LocalClient, "RefreshToken": tokens.RefreshToken}, &out))
	assert.NotEmpty(t, out.AuthenticationResult.AccessToken)

	resp := l.Browser().PostForm(l.URL+"/oauth2/revoke", url.Values{"token": {tokens.RefreshToken}, "client_id": {testutil.LocalClient}})
	require.Equal(t, http.StatusOK, resp.StatusCode, resp.Text)
	status, refreshed = l.Token(url.Values{"grant_type": {"refresh_token"}, "client_id": {testutil.LocalClient}, "refresh_token": {tokens.RefreshToken}})
	assert.Equal(t, http.StatusBadRequest, status)
	assert.Equal(t, "invalid_grant", refreshed.Error)

	resp = l.Browser().Get(l.URL + "/oauth2/userInfo")
	assert.Equal(t, http.StatusUnauthorized, resp.StatusCode)
}

func TestLocal_UserInfo(t *testing.T) {
	l := testutil.NewLocal(t)
	tokens := l.SignInTokens("Google", "alice")
	req, err := http.NewRequest(http.MethodGet, l.PlainURL+"/oauth2/userInfo", nil)
	require.NoError(t, err)
	req.Header.Set("Authorization", "Bearer "+tokens.AccessToken)
	resp, err := http.DefaultClient.Do(req)
	require.NoError(t, err)
	defer resp.Body.Close()
	require.Equal(t, http.StatusOK, resp.StatusCode)
	var info map[string]any
	require.NoError(t, json.NewDecoder(resp.Body).Decode(&info))
	assert.Equal(t, "alice@example.com", info["email"])
	assert.Equal(t, "true", info["email_verified"], "userInfo sends verified flags as strings")
	assert.NotEmpty(t, info["username"])
	assert.NotEmpty(t, info["sub"])
}

func TestLocal_DisabledUser(t *testing.T) {
	l := testutil.NewLocal(t)
	tokens := l.SignInTokens("Google", "alice")
	_, id := l.Verify(tokens.IDToken)
	username := id["cognito:username"].(string)

	require.NoError(t, l.API("AdminDisableUser", map[string]string{"UserPoolId": testutil.LocalPool, "Username": username}, nil))

	status, refreshed := l.Token(url.Values{"grant_type": {"refresh_token"}, "client_id": {testutil.LocalClient}, "refresh_token": {tokens.RefreshToken}})
	assert.Equal(t, http.StatusBadRequest, status)
	assert.Equal(t, "invalid_grant", refreshed.Error)

	resp := l.SignIn(l.Browser(), l.AuthorizeURL("Google", testutil.NewPKCE()), url.Values{"person": {"alice"}})
	require.Equal(t, http.StatusFound, resp.StatusCode, resp.Text)
	assert.Equal(t, "invalid_request", resp.Location().Query().Get("error"))
	assert.Equal(t, "User is not enabled", resp.Location().Query().Get("error_description"))

	require.NoError(t, l.API("AdminEnableUser", map[string]string{"UserPoolId": testutil.LocalPool, "Username": username}, nil))
	status, _ = l.Token(url.Values{"grant_type": {"refresh_token"}, "client_id": {testutil.LocalClient}, "refresh_token": {tokens.RefreshToken}})
	assert.Equal(t, http.StatusBadRequest, status, "tokens revoked by disabling stay revoked")
	l.SignInTokens("Google", "alice")
}

func TestLocal_ChooserListsProviders(t *testing.T) {
	l := testutil.NewLocal(t)
	b := l.Browser()
	resp := b.Get(l.AuthorizeURL("", testutil.NewPKCE()))
	require.Equal(t, http.StatusFound, resp.StatusCode)
	assert.Equal(t, "/login", resp.Location().Path)
	page := b.Get(resp.Location().String())
	require.Equal(t, http.StatusOK, page.StatusCode)
	assert.Contains(t, page.Text, `data-testid="local-banner"`)
	for _, idp := range []string{"Google", "Facebook", "SignInWithApple", "Twitter"} {
		assert.Contains(t, page.Text, `data-testid="idp-`+idp+`"`)
	}
	assert.Equal(t, 1, strings.Count(page.Text, `<span class="pill">via broker</span>`), "only Twitter goes through the broker")
}

func TestLocal_Logout(t *testing.T) {
	l := testutil.NewLocal(t)
	params := url.Values{"client_id": {testutil.LocalClient}, "logout_uri": {"http://localhost:3000/signed-out"}}
	resp := l.Browser().Get(l.URL + "/logout?" + params.Encode())
	require.Equal(t, http.StatusFound, resp.StatusCode)
	assert.Equal(t, "http://localhost:3000/signed-out", resp.Location().String())

	params.Set("logout_uri", "https://elsewhere.example.com/")
	resp = l.Browser().Get(l.URL + "/logout?" + params.Encode())
	require.Equal(t, http.StatusFound, resp.StatusCode)
	assert.Equal(t, "/error", resp.Location().Path)
}

func TestLocal_PagesSayTheyAreStandIns(t *testing.T) {
	l := testutil.NewLocal(t)
	b := l.Browser()
	for _, path := range []string{"/", "/debug/login", "/error?error=invalid_request"} {
		resp := b.Get(l.URL + path)
		assert.Contains(t, resp.Text, `data-testid="local-banner"`, path)
	}
	started := b.Get(l.AuthorizeURL("Google", testutil.NewPKCE()))
	standIn := b.Get(started.Location().String())
	signInPage := b.Get(standIn.Location().String())
	assert.Contains(t, signInPage.Text, `data-testid="local-banner"`)
}
