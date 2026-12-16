package cognito

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"html/template"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/cruxstack/generic-oidc-broker/internal/local/page"
)

// service names what the pages stand in for.
const service = "Amazon Cognito"

const authCodeTTL = 5 * time.Minute

// authorizeRequest is a validated /oauth2/authorize request.
type authorizeRequest struct {
	client        *client
	redirectURI   string
	state         string
	scope         string
	nonce         string
	codeChallenge string
	// extra holds the parameters passed on to OIDC providers.
	extra url.Values
}

// authCode is an authorization code waiting to be redeemed.
type authCode struct {
	request  authorizeRequest
	username string
	expires  time.Time
}

// Handler serves the managed login endpoints, the pools' discovery
// documents and keys.
func (e *Emulator) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /oauth2/authorize", e.authorize)
	mux.HandleFunc("GET /login", e.chooser)
	mux.HandleFunc("GET /oauth2/idpresponse", e.idpResponse)
	mux.HandleFunc("POST /oauth2/idpresponse", e.idpResponse)
	mux.HandleFunc("POST /oauth2/token", e.token)
	mux.HandleFunc("GET /oauth2/userInfo", e.userInfo)
	mux.HandleFunc("POST /oauth2/userInfo", e.userInfo)
	mux.HandleFunc("POST /oauth2/revoke", e.revoke)
	mux.HandleFunc("GET /logout", e.logout)
	mux.HandleFunc("GET /error", e.errorPage)
	mux.HandleFunc("GET /{pool}/.well-known/openid-configuration", e.discoveryDocument)
	mux.HandleFunc("GET /{pool}/.well-known/jwks.json", e.jwks)
	return mux
}

// Routes are the patterns Handler serves, for mounting it.
var Routes = []string{
	"/oauth2/", "/login", "/logout", "/error",
	"GET /{pool}/.well-known/openid-configuration", "GET /{pool}/.well-known/jwks.json",
}

// isLoopback reports whether a redirect URI points at this machine, which
// local mode accepts for every client.
func isLoopback(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Fragment != "" {
		return false
	}
	host := u.Hostname()
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func (c *client) allowsCallback(uri string) bool {
	return slices.Contains(c.CallbackURLs, uri) || isLoopback(uri)
}

func (c *client) allowsLogout(uri string) bool {
	return slices.Contains(c.LogoutURLs, uri) || isLoopback(uri)
}

// errorRedirect is an error sent back to the client's redirect URI.
type errorRedirect struct{ code, description string }

// parseAuthorize validates an authorization request. Until the client and
// redirect URI are known, it renders the error page instead of redirecting.
func (e *Emulator) parseAuthorize(w http.ResponseWriter, r *http.Request) (authorizeRequest, *errorRedirect, bool) {
	query := r.URL.Query()
	c, ok := e.clients[query.Get("client_id")]
	if !ok {
		page.Error(w, http.StatusBadRequest, service, "An error was encountered with the requested page.", "The client_id is missing or unknown.")
		return authorizeRequest{}, nil, false
	}
	redirectURI := query.Get("redirect_uri")
	if !c.allowsCallback(redirectURI) {
		http.Redirect(w, r, "/error?"+url.Values{"error": {"redirect_mismatch"}, "client_id": {c.ClientID}}.Encode(), http.StatusFound)
		return authorizeRequest{}, nil, false
	}
	req := authorizeRequest{
		client:      c,
		redirectURI: redirectURI,
		state:       query.Get("state"),
		nonce:       query.Get("nonce"),
		extra:       url.Values{"login_hint": {query.Get("login_hint")}, "prompt": {query.Get("prompt")}},
	}
	if query.Get("response_type") != "code" {
		return req, &errorRedirect{"unsupported_response_type", "The local stand-in supports response_type=code only."}, true
	}

	allowed := c.scopes()
	scopes := strings.Fields(query.Get("scope"))
	if len(scopes) == 0 {
		scopes = allowed
	}
	for _, scope := range scopes {
		if !slices.Contains(allowed, scope) {
			return req, &errorRedirect{"invalid_scope", "Invalid scope requested: " + scope}, true
		}
	}
	req.scope = strings.Join(scopes, " ")

	challenge, method := query.Get("code_challenge"), query.Get("code_challenge_method")
	switch {
	case challenge == "" && method == "":
	case method != "S256":
		return req, &errorRedirect{"invalid_request", "Invalid code_challenge_method"}, true
	case challenge == "":
		return req, &errorRedirect{"invalid_request", "code_challenge is missing"}, true
	}
	req.codeChallenge = challenge
	return req, nil, true
}

func (req authorizeRequest) fail(w http.ResponseWriter, r *http.Request, failure *errorRedirect) {
	params := url.Values{"error": {failure.code}}
	if failure.description != "" {
		params.Set("error_description", failure.description)
	}
	if req.state != "" {
		params.Set("state", req.state)
	}
	http.Redirect(w, r, withQuery(req.redirectURI, params), http.StatusFound)
}

// authorize handles GET /oauth2/authorize. With identity_provider it sends
// the user to that provider, and otherwise to the sign-in page.
func (e *Emulator) authorize(w http.ResponseWriter, r *http.Request) {
	req, failure, ok := e.parseAuthorize(w, r)
	if !ok {
		return
	}
	if failure != nil {
		req.fail(w, r, failure)
		return
	}
	name := r.URL.Query().Get("identity_provider")
	if name == "" || name == "COGNITO" {
		http.Redirect(w, r, "/login?"+r.URL.RawQuery, http.StatusFound)
		return
	}
	idp, ok := req.client.pool.identityProvider(name)
	if !ok || !slices.Contains(req.client.IdentityProviders, name) {
		req.fail(w, r, &errorRedirect{"invalid_request", "The identity provider " + name + " is not enabled for the client."})
		return
	}
	target, err := e.startFederation(r.Context(), req, idp)
	if err != nil {
		e.logger.Warn("starting a federated sign-in failed", "provider", name, "error", err)
		req.fail(w, r, &errorRedirect{"invalid_request", name + " Error - " + err.Error()})
		return
	}
	e.logger.Info("federated sign-in started", "pool", req.client.pool.cfg.ID, "client", req.client.ClientID, "provider", name)
	http.Redirect(w, r, target, http.StatusFound)
}

var chooserBody = template.Must(template.New("chooser").Parse(`
<h1>Sign in</h1>
<p class="meta">Pool <code>{{.Pool}}</code> · client <code>{{.Client}}</code></p>
<div class="stack">
{{range .Providers}}<a class="choice" data-testid="idp-{{.Name}}" href="{{.URL}}"><span class="tile" aria-hidden="true">{{.Initial}}</span><span>Continue with {{.Name}}</span>{{with .Tag}}<span class="pill">{{.}}</span>{{end}}</a>
{{else}}<p>No identity provider is enabled for this app client.</p>{{end}}
</div>
{{if .Native}}<p class="foot">Native users sign in through the API with an emailed code: <code>InitiateAuth</code> with <code>USER_AUTH</code>.</p>{{end}}
`))

// chooser handles GET /login, the page that lists the client's identity
// providers.
func (e *Emulator) chooser(w http.ResponseWriter, r *http.Request) {
	req, failure, ok := e.parseAuthorize(w, r)
	if !ok {
		return
	}
	if failure != nil {
		req.fail(w, r, failure)
		return
	}
	type choice struct{ Name, Initial, Tag, URL string }
	var choices []choice
	for _, name := range req.client.IdentityProviders {
		idp, ok := req.client.pool.identityProvider(name)
		if !ok {
			continue
		}
		query := r.URL.Query()
		query.Set("identity_provider", name)
		tag := ""
		switch {
		case idp.BrokerProvider != "":
			tag = "via broker"
		case idp.Type != name:
			tag = idp.Type
		}
		initial, _ := utf8.DecodeRuneInString(name)
		choices = append(choices, choice{name, string(unicode.ToUpper(initial)), tag, "/oauth2/authorize?" + query.Encode()})
	}
	page.Render(w, http.StatusOK, service, "Sign in", chooserBody, struct {
		Pool, Client string
		Providers    []choice
		Native       bool
	}{req.client.pool.cfg.ID, req.client.ClientID, choices, slices.Contains(req.client.IdentityProviders, "COGNITO")})
}

// idpResponse handles /oauth2/idpresponse, where identity providers send
// the user back.
func (e *Emulator) idpResponse(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		page.Error(w, http.StatusBadRequest, service, "An error was encountered with the requested page.", "The request could not be read.")
		return
	}
	f, ok := e.takeFederation(r.Form.Get("state"))
	if !ok {
		page.Error(w, http.StatusBadRequest, service, "An error was encountered with the requested page.", "The sign-in is unknown or expired. Start again from the app.")
		return
	}
	req := f.request
	name := f.idp.Name
	if code := r.Form.Get("error"); code != "" {
		e.logger.Info("identity provider refused the sign-in", "provider", name, "error", code)
		if code == "access_denied" {
			req.fail(w, r, &errorRedirect{"access_denied", r.Form.Get("error_description")})
			return
		}
		req.fail(w, r, &errorRedirect{"invalid_request", strings.TrimSpace(name + " Error - " + code + " " + r.Form.Get("error_description"))})
		return
	}

	claims, err := e.finishFederation(r.Context(), f, r.Form)
	var userID string
	var attrs map[string]string
	if err == nil {
		userID, attrs, err = mapAttributes(f.idp, claims)
	}
	if err != nil {
		e.logger.Warn("federated sign-in failed", "provider", name, "error", err)
		var pe *providerError
		if !errors.As(err, &pe) {
			req.fail(w, r, &errorRedirect{"server_error", "An internal error occurred."})
			return
		}
		req.fail(w, r, &errorRedirect{"invalid_request", name + " Error - " + pe.detail})
		return
	}

	e.mu.Lock()
	p := req.client.pool
	u, created := p.upsertFederatedUser(f.idp, userID, attrs, e.now())
	e.save()
	if !u.Enabled {
		e.mu.Unlock()
		req.fail(w, r, &errorRedirect{"invalid_request", "User is not enabled"})
		return
	}
	code := newUUID()
	for key, old := range e.authCodes {
		if e.now().After(old.expires) {
			delete(e.authCodes, key)
		}
	}
	e.authCodes[code] = &authCode{request: req, username: u.Username, expires: e.now().Add(authCodeTTL)}
	e.mu.Unlock()

	e.logger.Info("federated sign-in", "pool", p.cfg.ID, "provider", name, "username", u.Username, "new_user", created)
	params := url.Values{"code": {code}}
	if req.state != "" {
		params.Set("state", req.state)
	}
	w.Header().Set("Cache-Control", "no-store")
	http.Redirect(w, r, withQuery(req.redirectURI, params), http.StatusFound)
}

func tokenError(w http.ResponseWriter, status int, code string) {
	w.Header().Set("Content-Type", "application/json;charset=UTF-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": code})
}

// requestClient returns the client a token or revoke request authenticates
// as, by HTTP Basic or form credentials.
func (e *Emulator) requestClient(r *http.Request) (*client, bool) {
	id, secret := r.PostForm.Get("client_id"), r.PostForm.Get("client_secret")
	if basicID, basicSecret, ok := r.BasicAuth(); ok {
		id, secret = basicID, basicSecret
		if unescaped, err := url.QueryUnescape(basicID); err == nil {
			id = unescaped
		}
		if unescaped, err := url.QueryUnescape(basicSecret); err == nil {
			secret = unescaped
		}
	}
	c, ok := e.clients[id]
	if !ok || c.ClientSecret != "" && !hmac.Equal([]byte(secret), []byte(c.ClientSecret)) {
		return nil, false
	}
	return c, true
}

// token handles POST /oauth2/token for the authorization_code and
// refresh_token grants.
func (e *Emulator) token(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		tokenError(w, http.StatusBadRequest, "invalid_request")
		return
	}
	grant := r.PostForm.Get("grant_type")
	if grant != "authorization_code" && grant != "refresh_token" {
		tokenError(w, http.StatusBadRequest, "unsupported_grant_type")
		return
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	c, ok := e.requestClient(r)
	if !ok {
		tokenError(w, http.StatusBadRequest, "invalid_client")
		return
	}

	var issued tokens
	var err error
	if grant == "refresh_token" {
		issued, err = e.refresh(c, r.PostForm.Get("refresh_token"), nil)
	} else {
		issued, err = e.redeem(c, r.PostForm)
	}
	var apiError *APIError
	switch {
	case errors.As(err, &apiError):
		e.logger.Info("token request refused", "grant", grant, "reason", apiError.Message)
		tokenError(w, http.StatusBadRequest, "invalid_grant")
		return
	case err != nil:
		e.logger.Error("issuing tokens failed", "error", err)
		tokenError(w, http.StatusInternalServerError, "server_error")
		return
	}

	resp := map[string]any{
		"access_token": issued.AccessToken,
		"token_type":   "Bearer",
		"expires_in":   issued.ExpiresIn,
	}
	if issued.IDToken != "" {
		resp["id_token"] = issued.IDToken
	}
	if issued.RefreshToken != "" {
		resp["refresh_token"] = issued.RefreshToken
	}
	w.Header().Set("Content-Type", "application/json;charset=UTF-8")
	w.Header().Set("Cache-Control", "no-store")
	_ = json.NewEncoder(w).Encode(resp)
}

// redeem exchanges an authorization code. e.mu must be held.
func (e *Emulator) redeem(c *client, form url.Values) (tokens, error) {
	invalid := apiErr("NotAuthorizedException", "invalid code")
	code, ok := e.authCodes[form.Get("code")]
	if !ok {
		return tokens{}, invalid
	}
	delete(e.authCodes, form.Get("code"))
	req := code.request
	switch {
	case e.now().After(code.expires), req.client != c:
		return tokens{}, invalid
	case req.redirectURI != form.Get("redirect_uri"):
		return tokens{}, apiErr("NotAuthorizedException", "redirect_uri does not match")
	case req.codeChallenge != "" && !s256Matches(req.codeChallenge, form.Get("code_verifier")):
		return tokens{}, apiErr("NotAuthorizedException", "code_verifier does not match")
	}
	u := c.pool.findUser(code.username)
	if u == nil || !u.Enabled {
		return tokens{}, apiErr("NotAuthorizedException", "User is not enabled")
	}
	return e.startSession(issueRequest{user: u, client: c, scope: req.scope, nonce: req.nonce, oauth: true})
}

func s256Matches(challenge, verifier string) bool {
	sum := sha256.Sum256([]byte(verifier))
	return verifier != "" && hmac.Equal([]byte(challenge), []byte(base64.RawURLEncoding.EncodeToString(sum[:])))
}

// userInfo handles /oauth2/userInfo. It answers only for access tokens
// with the openid scope, and returns the attributes the token's scopes
// allow. Verified flags are strings, as Cognito sends them.
func (e *Emulator) userInfo(w http.ResponseWriter, r *http.Request) {
	raw, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	e.mu.Lock()
	defer e.mu.Unlock()
	var t *accessToken
	var err error
	if ok {
		t, err = e.verifyAccessToken(strings.TrimSpace(raw))
	}
	if !ok || err != nil || !hasScope(t.scope, "openid") {
		w.Header().Set("WWW-Authenticate", `Bearer error="invalid_token", error_description="Access token is expired, disabled, or deleted, or the user has globally signed out."`)
		tokenError(w, http.StatusUnauthorized, "invalid_token")
		return
	}
	all := hasScope(t.scope, adminScope)
	info := map[string]string{"sub": t.user.Attributes["sub"], "username": t.user.Username}
	for name, value := range t.user.Attributes {
		var scope string
		switch name {
		case "email", "email_verified":
			scope = "email"
		case "phone_number", "phone_number_verified":
			scope = "phone"
		default:
			scope = "profile"
		}
		if all || hasScope(t.scope, scope) {
			info[name] = value
		}
	}
	w.Header().Set("Content-Type", "application/json;charset=UTF-8")
	w.Header().Set("Cache-Control", "no-store")
	_ = json.NewEncoder(w).Encode(info)
}

// revoke handles POST /oauth2/revoke. It revokes a refresh token and the
// tokens issued with it, and answers 200 for any token it does not know.
func (e *Emulator) revoke(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		tokenError(w, http.StatusBadRequest, "invalid_request")
		return
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	c, ok := e.requestClient(r)
	switch token := r.PostForm.Get("token"); {
	case !ok:
		tokenError(w, http.StatusUnauthorized, "invalid_client")
	case token == "":
		tokenError(w, http.StatusBadRequest, "invalid_request")
	case strings.Count(token, ".") == 2:
		tokenError(w, http.StatusBadRequest, "unsupported_token_type")
	default:
		hash := tokenHash(token)
		if s, ok := c.pool.data.Sessions[hash]; ok && s.ClientID == c.ClientID {
			c.pool.revokeSession(hash, e.now())
			e.save()
		}
		w.WriteHeader(http.StatusOK)
	}
}

// logout handles GET /logout. The stand-in keeps no sign-in session of its
// own, so it only redirects: to logout_uri, or with redirect_uri back to
// sign-in.
func (e *Emulator) logout(w http.ResponseWriter, r *http.Request) {
	query := r.URL.Query()
	c, ok := e.clients[query.Get("client_id")]
	switch {
	case !ok:
		http.Redirect(w, r, "/error?"+url.Values{"error": {"invalid_request"}, "error_description": {"client_id is missing or unknown"}}.Encode(), http.StatusFound)
	case query.Get("logout_uri") != "":
		if !c.allowsLogout(query.Get("logout_uri")) {
			http.Redirect(w, r, "/error?"+url.Values{"error": {"redirect_mismatch"}, "client_id": {c.ClientID}}.Encode(), http.StatusFound)
			return
		}
		http.Redirect(w, r, query.Get("logout_uri"), http.StatusFound)
	case query.Get("redirect_uri") != "" && query.Get("response_type") != "":
		query.Del("logout_uri")
		http.Redirect(w, r, "/login?"+query.Encode(), http.StatusFound)
	default:
		http.Redirect(w, r, "/error?"+url.Values{"error": {"invalid_request"}, "error_description": {"logout_uri or redirect_uri and response_type are required"}}.Encode(), http.StatusFound)
	}
}

func (e *Emulator) errorPage(w http.ResponseWriter, r *http.Request) {
	detail := r.URL.Query().Get("error_description")
	switch code := r.URL.Query().Get("error"); {
	case code == "redirect_mismatch":
		detail = "The redirect URI is not registered for app client " + r.URL.Query().Get("client_id") + ", and is not a loopback address."
	case detail == "":
		detail = code
	}
	page.Error(w, http.StatusBadRequest, service, "An error was encountered with the requested page.", detail)
}

// discoveryDocument serves a pool's OpenID metadata. The issuer is the
// Cognito one, while the endpoints are local.
func (e *Emulator) discoveryDocument(w http.ResponseWriter, r *http.Request) {
	p, err := e.pool(r.PathValue("pool"))
	if err != nil {
		http.NotFound(w, r)
		return
	}
	writeMetadata(w, map[string]any{
		"issuer":                                p.issuer,
		"authorization_endpoint":                e.publicURL + "/oauth2/authorize",
		"token_endpoint":                        e.publicURL + "/oauth2/token",
		"userinfo_endpoint":                     e.publicURL + "/oauth2/userInfo",
		"revocation_endpoint":                   e.publicURL + "/oauth2/revoke",
		"end_session_endpoint":                  e.publicURL + "/logout",
		"jwks_uri":                              e.publicURL + "/" + p.cfg.ID + "/.well-known/jwks.json",
		"response_types_supported":              []string{"code"},
		"scopes_supported":                      []string{"openid", "email", "phone", "profile"},
		"subject_types_supported":               []string{"public"},
		"id_token_signing_alg_values_supported": []string{"RS256"},
		"token_endpoint_auth_methods_supported": []string{"client_secret_basic", "client_secret_post"},
		"code_challenge_methods_supported":      []string{"S256"},
	})
}

func (e *Emulator) jwks(w http.ResponseWriter, r *http.Request) {
	set, err := e.JWKS(r.PathValue("pool"))
	if err != nil {
		http.NotFound(w, r)
		return
	}
	writeMetadata(w, set)
}

func writeMetadata(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "public, max-age=300")
	_ = json.NewEncoder(w).Encode(v)
}
