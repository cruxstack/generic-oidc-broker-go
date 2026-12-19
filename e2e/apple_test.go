package e2e

import (
	"net/http"
	"net/url"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cruxstack/generic-oidc-broker/e2e/testutil"
)

// appleCallback signs in at the Apple stand-in with form and returns the
// callback form it posts to the broker, without posting it.
func appleCallback(t *testing.T, s *testutil.Server, browser *testutil.Browser, form url.Values) (string, url.Values) {
	t.Helper()
	page := browser.Choose(browser.Authorize(s, "apple", s.AuthParams()), form)
	require.Equal(t, http.StatusOK, page.StatusCode, "Apple returns users with a form post")
	action, fields := testutil.FormPost(t, page)
	require.Equal(t, s.URL+"/auth/apple/callback", action)
	return action, fields
}

func TestApple_CodeFlow(t *testing.T) {
	s := testutil.NewServer(t)
	browser := testutil.NewBrowser(t)
	signIn := func(form url.Values) map[string]any {
		t.Helper()
		action, fields := appleCallback(t, s, browser, form)
		callback := browser.PostForm(action, fields)
		require.Equal(t, http.StatusFound, callback.StatusCode, callback.Text)
		params := callback.Location().Query()
		assert.Equal(t, "client-state", params.Get("state"))
		assert.Equal(t, s.Issuer("apple"), params.Get("iss"))
		idToken, _ := s.RedeemCode(t, "apple", params.Get("code"))
		return s.VerifyIDToken(t, "apple", idToken)
	}

	claims := signIn(url.Values{"person": {"alice"}})
	assert.Equal(t, "apple:"+testutil.AppleSubject("alice"), claims["sub"])
	assert.Equal(t, "Alice Demo", claims["name"], "Apple sends the name with the first sign-in")
	assert.Equal(t, "alice@example.com", claims["email"])
	assert.Equal(t, true, claims["email_verified"])
	assert.Equal(t, "client-nonce", claims["nonce"])

	claims = signIn(url.Values{"person": {"alice"}})
	assert.Equal(t, "apple:"+testutil.AppleSubject("alice"), claims["sub"])
	assert.NotContains(t, claims, "name", "and only with the first")

	claims = signIn(url.Values{"person": {"bob"}, "hide_email": {"on"}})
	assert.Equal(t, "apple:"+testutil.AppleSubject("bob"), claims["sub"])
	assert.Equal(t, testutil.AppleRelayEmail("bob"), claims["email"])
}

func TestApple_CancelIsAccessDenied(t *testing.T) {
	s := testutil.NewServer(t)
	browser := testutil.NewBrowser(t)
	action, fields := appleCallback(t, s, browser, url.Values{"action": {"cancel"}})
	require.Equal(t, "user_cancelled_authorize", fields.Get("error"))

	callback := browser.PostForm(action, fields)
	require.Equal(t, http.StatusFound, callback.StatusCode, callback.Text)
	assert.Equal(t, "access_denied", callback.Location().Query().Get("error"))
	assert.Equal(t, "client-state", callback.Location().Query().Get("state"))
}

func TestApple_CallbackCannotBeReplayed(t *testing.T) {
	s := testutil.NewServer(t)
	browser := testutil.NewBrowser(t)
	action, fields := appleCallback(t, s, browser, url.Values{"person": {"alice"}})
	copied := browser.Fork(s)

	callback := browser.PostForm(action, fields)
	require.Equal(t, http.StatusFound, callback.StatusCode, callback.Text)
	for name, b := range map[string]*testutil.Browser{"same browser": browser, "copied cookie": copied} {
		replay := b.PostForm(action, fields)
		assert.Equal(t, http.StatusBadRequest, replay.StatusCode, name)
		assert.Empty(t, replay.Header.Get("Location"), name)
	}
}

func TestApple_CallbackRejectsAnotherBrowser(t *testing.T) {
	s := testutil.NewServer(t)
	action, fields := appleCallback(t, s, testutil.NewBrowser(t), url.Values{"person": {"alice"}})

	resp := testutil.NewBrowser(t).PostForm(action, fields)
	assert.Equal(t, http.StatusBadRequest, resp.StatusCode)
}

// The callback of a provider that redirects users back doesn't accept a
// POST, so a cross-site form can't reach it.
func TestCallback_RejectsPostForRedirectProviders(t *testing.T) {
	s := testutil.NewServer(t)
	browser := testutil.NewBrowser(t)
	state := upstreamState(t, s, browser, "github")

	resp := browser.PostForm(s.URL+"/auth/github/callback", url.Values{"code": {"x"}, "state": {state}})
	assert.Equal(t, http.StatusMethodNotAllowed, resp.StatusCode)
	assert.Equal(t, http.MethodGet, resp.Header.Get("Allow"))
}

// Apple's sign-ins are kept in their own cookie, so they don't crowd out
// sign-ins with other providers.
func TestApple_SignInsUseTheirOwnCookie(t *testing.T) {
	s := testutil.NewServer(t)
	browser := testutil.NewBrowser(t)

	authorize := browser.Authorize(s, "apple", s.AuthParams())
	require.Equal(t, http.StatusFound, authorize.StatusCode, authorize.Text)
	var names []string
	for _, c := range authorize.Cookies() {
		names = append(names, c.Name)
	}
	assert.Equal(t, []string{"oidc_broker_post_flow"}, names)
}
