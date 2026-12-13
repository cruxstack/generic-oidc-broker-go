package testutil

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/cruxstack/generic-oidc-broker/internal/local"
)

// Local is local mode running for a test. Browsers reach it over HTTPS at
// URL, and the cognito-idp API over plain HTTP at PlainURL, on one port.
type Local struct {
	URL      string
	PlainURL string
	Settings local.Settings
	Config   local.Config

	t    testing.TB
	port int
	stop func()
}

// The default pool and its public client.
const (
	LocalPool   = "us-east-1_LocalPool"
	LocalClient = "local-web-client"
	// LocalCallback is a loopback redirect URI, which every client accepts.
	LocalCallback = "http://localhost:3000/callback"
)

// LocalOption adjusts local mode's settings or config before it starts.
type LocalOption func(*local.Settings, *local.Config)

// InMemory keeps local mode's state in memory.
func InMemory() LocalOption {
	return func(s *local.Settings, _ *local.Config) { s.StateDir = "" }
}

// NewLocal starts local mode with the default config and a state directory
// of its own. It stops when the test ends.
func NewLocal(t testing.TB, opts ...LocalOption) *Local {
	t.Helper()
	cfg := local.DefaultConfig()
	settings := local.Settings{ListenHost: "127.0.0.1", StateDir: t.TempDir(), LogLevel: slog.LevelError}
	for _, opt := range opts {
		opt(&settings, &cfg)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	l := &Local{t: t, port: ln.Addr().(*net.TCPAddr).Port, Config: cfg}
	settings.Port = l.port
	settings.PublicURL = "https://127.0.0.1:" + strconv.Itoa(l.port)
	l.Settings = settings
	l.URL = settings.PublicURL
	l.PlainURL = "http://127.0.0.1:" + strconv.Itoa(l.port)
	l.start(ln)
	t.Cleanup(func() { l.stop() })
	return l
}

func (l *Local) start(ln net.Listener) {
	l.t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	m, err := local.New(ctx, l.Settings, l.Config, slog.New(slog.DiscardHandler))
	require.NoError(l.t, err)
	done := make(chan error, 1)
	go func() { done <- m.Serve(ctx, ln) }()
	l.stop = func() {
		cancel()
		<-done
		_ = m.Close()
	}
}

// Restart stops local mode and starts it again on the same port and state.
func (l *Local) Restart() {
	l.t.Helper()
	l.stop()
	ln, err := net.Listen("tcp", "127.0.0.1:"+strconv.Itoa(l.port))
	require.NoError(l.t, err)
	l.start(ln)
}

// Browser returns a browser that trusts local mode's self-signed
// certificate.
func (l *Local) Browser() *Browser {
	jar, err := cookiejar.New(nil)
	require.NoError(l.t, err)
	return &Browser{t: l.t, client: &http.Client{
		Jar:           jar,
		Transport:     &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}, //nolint:gosec // the test's own self-signed certificate
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}}
}

// PKCE is a code verifier and its S256 challenge.
type PKCE struct{ Verifier, Challenge string }

// NewPKCE returns a random verifier and its challenge.
func NewPKCE() PKCE {
	verifier := rand.Text() + rand.Text()
	sum := sha256.Sum256([]byte(verifier))
	return PKCE{verifier, base64.RawURLEncoding.EncodeToString(sum[:])}
}

// AuthorizeURL returns a managed login authorization request for the
// default client, signing in with idp.
func (l *Local) AuthorizeURL(idp string, pkce PKCE) string {
	params := url.Values{
		"client_id":             {LocalClient},
		"redirect_uri":          {LocalCallback},
		"response_type":         {"code"},
		"scope":                 {"openid email profile"},
		"state":                 {"client-state"},
		"nonce":                 {"client-nonce"},
		"code_challenge":        {pkce.Challenge},
		"code_challenge_method": {"S256"},
	}
	if idp != "" {
		params.Set("identity_provider", idp)
	}
	return l.URL + "/oauth2/authorize?" + params.Encode()
}

func (l *Local) within(u *url.URL) bool {
	return u != nil && u.Scheme+"://"+u.Host == l.URL
}

// SignIn starts at rawURL, follows redirects to a stand-in's sign-in page,
// submits form there (see Browser.Choose), and follows redirects and form
// posts until a response leaves local mode or is not a redirect. That last
// response is returned.
func (l *Local) SignIn(b *Browser, rawURL string, form url.Values) *Response {
	l.t.Helper()
	resp := b.Get(rawURL)
	for resp.StatusCode == http.StatusFound && l.within(resp.Location()) && resp.Location().Path != "/idp/login" {
		resp = b.Get(resp.Location().String())
	}
	require.Equal(l.t, http.StatusFound, resp.StatusCode, "expected a redirect to a stand-in: %s", resp.Text)
	pageURL := resp.Location()
	require.Equal(l.t, "/idp/login", pageURL.Path)
	signInPage := b.Get(pageURL.String())
	require.Equal(l.t, http.StatusOK, signInPage.StatusCode, signInPage.Text)

	posted := url.Values{"flow": {pageURL.Query().Get("flow")}}
	for name, values := range form {
		posted[name] = values
	}
	pageURL.RawQuery = ""
	resp = b.PostForm(pageURL.String(), posted)
	for {
		switch {
		case resp.StatusCode == http.StatusFound && l.within(resp.Location()):
			resp = b.Get(resp.Location().String())
		case resp.StatusCode == http.StatusOK && formActionPattern.MatchString(resp.Text):
			action, fields := FormPost(l.t, resp)
			resp = b.PostForm(action, fields)
		default:
			return resp
		}
	}
}

// Callback signs in as person with idp and returns the query of the
// redirect to LocalCallback.
func (l *Local) Callback(b *Browser, idp, person string, pkce PKCE) url.Values {
	l.t.Helper()
	resp := l.SignIn(b, l.AuthorizeURL(idp, pkce), url.Values{"person": {person}})
	require.Equal(l.t, http.StatusFound, resp.StatusCode, resp.Text)
	loc := resp.Location()
	require.Equal(l.t, LocalCallback, loc.Scheme+"://"+loc.Host+loc.Path)
	return loc.Query()
}

// Tokens is a token endpoint response.
type Tokens struct {
	AccessToken  string `json:"access_token"`
	IDToken      string `json:"id_token"`
	RefreshToken string `json:"refresh_token"`
	TokenType    string `json:"token_type"`
	ExpiresIn    int    `json:"expires_in"`
	Error        string `json:"error"`
}

// Token posts form to the token endpoint and returns the status and body.
func (l *Local) Token(form url.Values) (int, Tokens) {
	l.t.Helper()
	resp := l.Browser().PostForm(l.URL+"/oauth2/token", form)
	var tokens Tokens
	require.NoError(l.t, json.Unmarshal([]byte(resp.Text), &tokens), resp.Text)
	return resp.StatusCode, tokens
}

// SignInTokens signs in as person with idp and redeems the code.
func (l *Local) SignInTokens(idp, person string) Tokens {
	l.t.Helper()
	pkce := NewPKCE()
	query := l.Callback(l.Browser(), idp, person, pkce)
	require.NotEmpty(l.t, query.Get("code"), "callback: %v", query)
	status, tokens := l.Token(url.Values{
		"grant_type":    {"authorization_code"},
		"client_id":     {LocalClient},
		"code":          {query.Get("code")},
		"redirect_uri":  {LocalCallback},
		"code_verifier": {pkce.Verifier},
	})
	require.Equal(l.t, http.StatusOK, status, "token error: %s", tokens.Error)
	return tokens
}

// APIError is a cognito-idp error response.
type APIError struct {
	Type    string `json:"__type"`
	Message string `json:"message"`
}

func (e *APIError) Error() string { return e.Type + ": " + e.Message }

// API calls a cognito-idp action over plain HTTP, decoding the answer into
// out. It returns an *APIError for an error response.
func (l *Local) API(action string, in, out any) error {
	l.t.Helper()
	body, err := json.Marshal(in)
	require.NoError(l.t, err)
	req, err := http.NewRequest(http.MethodPost, l.PlainURL+"/", bytes.NewReader(body))
	require.NoError(l.t, err)
	req.Header.Set("Content-Type", "application/x-amz-json-1.1")
	req.Header.Set("X-Amz-Target", "AWSCognitoIdentityProviderService."+action)
	resp, err := http.DefaultClient.Do(req)
	require.NoError(l.t, err)
	defer resp.Body.Close()
	data, err := io.ReadAll(resp.Body)
	require.NoError(l.t, err)
	if resp.StatusCode != http.StatusOK {
		apiErr := &APIError{}
		require.NoError(l.t, json.Unmarshal(data, apiErr), string(data))
		require.Equal(l.t, apiErr.Type, resp.Header.Get("X-Amzn-Errortype"))
		return apiErr
	}
	if out != nil {
		require.NoError(l.t, json.Unmarshal(data, out), string(data))
	}
	return nil
}

// Admin calls an admin route over plain HTTP and decodes the answer into
// out. It returns the status code.
func (l *Local) Admin(method, path string, in, out any) int {
	l.t.Helper()
	var body io.Reader
	if in != nil {
		data, err := json.Marshal(in)
		require.NoError(l.t, err)
		body = bytes.NewReader(data)
	}
	req, err := http.NewRequest(method, l.PlainURL+path, body)
	require.NoError(l.t, err)
	resp, err := http.DefaultClient.Do(req)
	require.NoError(l.t, err)
	defer resp.Body.Close()
	data, err := io.ReadAll(resp.Body)
	require.NoError(l.t, err)
	if out != nil {
		require.NoError(l.t, json.Unmarshal(data, out), string(data))
	}
	return resp.StatusCode
}

// Code returns the newest emailed code of a pool user.
func (l *Local) Code(user string) string {
	l.t.Helper()
	var resp struct {
		Codes []struct {
			Code    string `json:"code"`
			Purpose string `json:"purpose"`
		} `json:"codes"`
	}
	status := l.Admin(http.MethodGet, "/admin/cognito/pools/"+LocalPool+"/codes?user="+url.QueryEscape(user), nil, &resp)
	require.Equal(l.t, http.StatusOK, status)
	require.NotEmpty(l.t, resp.Codes, "no code for %s", user)
	return resp.Codes[0].Code
}

// IsAPIError reports whether err is a cognito-idp error of type typ.
func IsAPIError(err error, typ string) bool {
	var apiErr *APIError
	return errors.As(err, &apiErr) && apiErr.Type == typ
}

// Verify checks a pool token's RS256 signature against the pool's JWKS,
// fetched over plain HTTP, and its issuer and expiry, with only the
// standard library. It returns the token's header and claims.
func (l *Local) Verify(raw string) (header, claims map[string]any) {
	l.t.Helper()
	resp, err := http.Get(l.PlainURL + "/" + LocalPool + "/.well-known/jwks.json")
	require.NoError(l.t, err)
	defer resp.Body.Close()
	var set struct {
		Keys []struct {
			Kid, Kty, Alg, Use, N, E string
		} `json:"keys"`
	}
	require.NoError(l.t, json.NewDecoder(resp.Body).Decode(&set))

	parts := strings.Split(raw, ".")
	require.Len(l.t, parts, 3)
	decode := func(part string, v any) {
		data, err := base64.RawURLEncoding.DecodeString(part)
		require.NoError(l.t, err)
		require.NoError(l.t, json.Unmarshal(data, v))
	}
	decode(parts[0], &header)
	decode(parts[1], &claims)
	require.Equal(l.t, "RS256", header["alg"])

	i := slices.IndexFunc(set.Keys, func(k struct{ Kid, Kty, Alg, Use, N, E string }) bool { return k.Kid == header["kid"] })
	require.GreaterOrEqual(l.t, i, 0, "no key %v in the JWKS", header["kid"])
	key := set.Keys[i]
	require.Equal(l.t, "RSA", key.Kty)
	n, err := base64.RawURLEncoding.DecodeString(key.N)
	require.NoError(l.t, err)
	e, err := base64.RawURLEncoding.DecodeString(key.E)
	require.NoError(l.t, err)
	public := &rsa.PublicKey{N: new(big.Int).SetBytes(n), E: int(new(big.Int).SetBytes(e).Int64())}
	signature, err := base64.RawURLEncoding.DecodeString(parts[2])
	require.NoError(l.t, err)
	digest := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	require.NoError(l.t, rsa.VerifyPKCS1v15(public, crypto.SHA256, digest[:], signature), "signature")

	require.Equal(l.t, "https://cognito-idp.us-east-1.amazonaws.com/"+LocalPool, claims["iss"])
	exp, ok := claims["exp"].(float64)
	require.True(l.t, ok, "exp")
	require.Greater(l.t, int64(exp), time.Now().Unix(), "expired")
	return header, claims
}
