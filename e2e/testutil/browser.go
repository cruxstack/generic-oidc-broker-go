package testutil

import (
	"html"
	"io"
	"maps"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"regexp"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// Browser is a user agent for tests: it keeps cookies like a browser but
// doesn't follow redirects, so that tests can inspect every step.
type Browser struct {
	t      testing.TB
	client *http.Client
}

// Response is an HTTP response whose body has been read.
type Response struct {
	*http.Response
	Text string
}

// Location returns the redirect target, resolved against the request URL.
func (r *Response) Location() *url.URL {
	loc, err := r.Response.Location()
	if err != nil {
		return nil
	}
	return loc
}

// NewBrowser returns a browser with an empty cookie jar.
func NewBrowser(t testing.TB) *Browser {
	jar, err := cookiejar.New(nil)
	require.NoError(t, err)
	return &Browser{
		t: t,
		client: &http.Client{
			Jar:           jar,
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
	}
}

// Fork returns a new browser holding a copy of this browser's cookies for
// s, as an attacker who copied them would.
func (b *Browser) Fork(s *Server) *Browser {
	b.t.Helper()
	u, err := url.Parse(s.URL)
	require.NoError(b.t, err)
	fork := NewBrowser(b.t)
	fork.client.Jar.SetCookies(u, b.client.Jar.Cookies(u))
	return fork
}

// Get requests rawURL.
func (b *Browser) Get(rawURL string) *Response {
	b.t.Helper()
	resp, err := b.client.Get(rawURL)
	require.NoError(b.t, err)
	return read(b.t, resp)
}

// PostForm submits a form to rawURL.
func (b *Browser) PostForm(rawURL string, form url.Values) *Response {
	b.t.Helper()
	resp, err := b.client.PostForm(rawURL, form)
	require.NoError(b.t, err)
	return read(b.t, resp)
}

// Authorize sends an authorization request to a provider of s. On success
// the response redirects to the mock provider.
func (b *Browser) Authorize(s *Server, provider string, params url.Values) *Response {
	b.t.Helper()
	return b.Get(s.Issuer(provider) + "/authorize?" + params.Encode())
}

// SignIn continues from a successful authorization response: it signs in at
// the mock provider as the person with key and returns the response that
// follows, normally the broker's callback redirecting to the client.
func (b *Browser) SignIn(authorize *Response, person string) *Response {
	b.t.Helper()
	return b.Follow(b.Choose(authorize, url.Values{"person": {person}}))
}

// Choose continues from a redirect to a stand-in provider: it opens the
// stand-in's sign-in page and submits form there, with the sign-in's flow
// ID added. form holds "person", or "action": "cancel", and optionally
// "hide_email", "new_name" and "new_email". It returns the stand-in's
// response, a redirect or a page that posts a form.
func (b *Browser) Choose(authorize *Response, form url.Values) *Response {
	b.t.Helper()
	require.Equal(b.t, http.StatusFound, authorize.StatusCode, "authorize response: %s", authorize.Text)

	started := b.Get(authorize.Location().String())
	require.Equal(b.t, http.StatusFound, started.StatusCode, "stand-in: %s", started.Text)
	pageURL := started.Location()
	signInPage := b.Get(pageURL.String())
	require.Equal(b.t, http.StatusOK, signInPage.StatusCode, "sign-in page: %s", signInPage.Text)

	form = maps.Clone(form)
	form.Set("flow", pageURL.Query().Get("flow"))
	pageURL.RawQuery = ""
	chosen := b.PostForm(pageURL.String(), form)
	require.Contains(b.t, []int{http.StatusFound, http.StatusOK}, chosen.StatusCode, "stand-in: %s", chosen.Text)
	return chosen
}

// Follow returns the response that a stand-in's answer leads to: it
// follows a redirect, or submits a page's auto-submitting form.
func (b *Browser) Follow(resp *Response) *Response {
	b.t.Helper()
	if resp.StatusCode == http.StatusFound {
		return b.Get(resp.Location().String())
	}
	action, fields := FormPost(b.t, resp)
	return b.PostForm(action, fields)
}

var (
	formActionPattern = regexp.MustCompile(`<form method="post" action="([^"]*)">`)
	hiddenPattern     = regexp.MustCompile(`<input type="hidden" name="([^"]*)" value="([^"]*)">`)
)

// FormPost returns the target and fields of a page's form_post form.
func FormPost(t testing.TB, resp *Response) (string, url.Values) {
	t.Helper()
	action := formActionPattern.FindStringSubmatch(resp.Text)
	require.NotNil(t, action, "no form in: %s", resp.Text)
	fields := url.Values{}
	for _, m := range hiddenPattern.FindAllStringSubmatch(resp.Text, -1) {
		fields.Add(html.UnescapeString(m[1]), html.UnescapeString(m[2]))
	}
	return html.UnescapeString(action[1]), fields
}

// Login runs a complete sign-in at a provider of s as person and returns the
// broker's redirect to the client.
func (b *Browser) Login(s *Server, provider string, params url.Values, person string) *url.URL {
	b.t.Helper()
	callback := b.SignIn(b.Authorize(s, provider, params), person)
	require.Equal(b.t, http.StatusFound, callback.StatusCode, "callback response: %s", callback.Text)
	return callback.Location()
}

func read(t testing.TB, resp *http.Response) *Response {
	t.Helper()
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	return &Response{Response: resp, Text: strings.TrimSpace(string(body))}
}

// ResponseParams returns the parameters of an authorization response, from
// the fragment if there is one and the query otherwise.
func ResponseParams(t testing.TB, location *url.URL) url.Values {
	t.Helper()
	if location.Fragment != "" {
		params, err := url.ParseQuery(location.EscapedFragment())
		require.NoError(t, err)
		return params
	}
	return location.Query()
}
