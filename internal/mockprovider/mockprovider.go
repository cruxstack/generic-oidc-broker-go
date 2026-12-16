// Package mockprovider stands in for Google, Facebook, X, Sign in with Apple
// and GitHub. Local mode and the end-to-end tests sign in through it.
//
// Each provider's endpoints are under its own path prefix, with the real
// provider's paths below it, such as /google/o/oauth2/v2/auth, and answer in
// that provider's format. A sign-in shows a page to choose who signs in.
//
// A provider with registered apps checks what the real one checks: client
// credentials, redirect URIs and PKCE. A provider with none accepts any
// client, as the broker's end-to-end tests need.
package mockprovider

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/subtle"
	_ "embed"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"html/template"
	"log/slog"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/cruxstack/generic-oidc-broker/internal/local/jose"
	"github.com/cruxstack/generic-oidc-broker/internal/local/page"
	"github.com/lestrrat-go/jwx/v4/jwk"
)

// Provider names, which are also their path prefixes.
const (
	Google   = "google"
	Facebook = "facebook"
	Twitter  = "twitter"
	Apple    = "apple"
	GitHub   = "github"
)

// Providers lists every provider the stand-ins serve.
var Providers = []string{Google, Facebook, Twitter, Apple, GitHub}

var labels = map[string]string{Google: "Google", Facebook: "Facebook", Twitter: "X", Apple: "Sign in with Apple", GitHub: "GitHub"}

// flowTTL bounds how long a sign-in may wait on the choice of person, and
// how long its code stays valid.
const flowTTL = 10 * time.Minute

// App is an app registered at a provider.
type App struct {
	Name         string `json:"name"`
	ClientID     string `json:"client_id"`
	ClientSecret string `json:"client_secret,omitempty"`
	// Business is the Meta business a Facebook app belongs to.
	Business string `json:"business,omitempty"`
	// TeamID and KeyID identify the Apple developer team and the key that
	// signs the app's client secrets.
	TeamID string `json:"team_id,omitempty"`
	KeyID  string `json:"key_id,omitempty"`

	// RedirectURIs are the redirect URIs registered for the app.
	RedirectURIs []string `json:"-"`
	// ClientSecretKeys verify an Apple app's client secret JWT.
	ClientSecretKeys jwk.Set `json:"-"`
}

// Endpoint holds a stand-in's paths, relative to the server's base URL.
type Endpoint struct {
	Authorize, Token, User, JWKS string
}

// Endpoints are the stand-ins' paths by provider.
var Endpoints = map[string]Endpoint{
	Google:   {"/google/o/oauth2/v2/auth", "/google/token", "/google/v1/userinfo", "/google/oauth2/v3/certs"},
	Facebook: {"/facebook/v27.0/dialog/oauth", "/facebook/v27.0/oauth/access_token", "/facebook/v27.0/me", ""},
	Twitter:  {"/twitter/i/oauth2/authorize", "/twitter/2/oauth2/token", "/twitter/2/users/me", ""},
	Apple:    {"/apple/auth/authorize", "/apple/auth/token", "", "/apple/auth/keys"},
	GitHub:   {"/github/login/oauth/authorize", "/github/login/oauth/access_token", "/github/user", ""},
}

// Options configures a Server.
type Options struct {
	// BaseURL is the URL the stand-ins are served at, as browsers see it.
	BaseURL string
	// People are offered on the sign-in page until State replaces them.
	People []Person
	// Apps are the registered apps, by provider name.
	Apps map[string][]App
	// SigningKey signs Google and Apple ID tokens. It defaults to a key made
	// once per process.
	SigningKey jose.Key
	// State restores saved state.
	State *State
	// OnChange is called with the new state after every change.
	OnChange func(State)
	Logger   *slog.Logger
}

// State is what the stand-ins remember.
type State struct {
	People []Person `json:"people"`
	// AppleAuthorized holds "team|client|person" for each Apple sign-in
	// seen, since Apple sends a person's name only on the first.
	AppleAuthorized map[string]bool `json:"apple_authorized,omitempty"`
}

// Server is the stand-ins. It is safe for concurrent use.
type Server struct {
	baseURL  string
	apps     map[string][]App
	onChange func(State)
	logger   *slog.Logger

	mu     sync.Mutex
	key    jose.Key
	state  State
	faults map[string][]string // by provider
	flows  map[string]*flow    // awaiting a choice of person, by flow ID
	codes  map[string]*grant
	tokens map[string]*grant // by access token
}

// flow is an authorization request awaiting a choice of person.
type flow struct {
	provider      string
	app           App
	redirectURI   string
	state         string
	scope         string
	nonce         string
	responseType  string
	responseMode  string
	codeChallenge string
	method        string
	created       time.Time
}

// grant is a completed sign-in: an authorization code, then an access token.
type grant struct {
	*flow
	personKey  string
	shareEmail bool
}

// New returns a Server.
func New(opts Options) *Server {
	s := &Server{
		baseURL:  strings.TrimSuffix(opts.BaseURL, "/"),
		apps:     opts.Apps,
		onChange: opts.OnChange,
		logger:   opts.Logger,
		key:      opts.SigningKey,
		state:    State{People: slices.Clone(opts.People)},
		faults:   map[string][]string{},
		flows:    map[string]*flow{},
		codes:    map[string]*grant{},
		tokens:   map[string]*grant{},
	}
	if s.logger == nil {
		s.logger = slog.New(slog.DiscardHandler)
	}
	if s.key.Signer == nil {
		s.key = defaultKey()
	}
	if opts.State != nil {
		s.state = *opts.State
	}
	return s
}

// defaultKey is a signing key shared by servers given none, since making
// one is slow.
var defaultKey = sync.OnceValue(func() jose.Key {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		panic(err)
	}
	return jose.Key{ID: "mock", Signer: key}
})

// tokenTTL is how long the stand-ins remember access and refresh tokens.
const tokenTTL = 24 * time.Hour

// prune forgets expired sign-ins and tokens. s.mu must be held.
func (s *Server) prune() {
	now := time.Now()
	for id, f := range s.flows {
		if now.Sub(f.created) > flowTTL {
			delete(s.flows, id)
		}
	}
	for code, g := range s.codes {
		if now.Sub(g.created) > flowTTL {
			delete(s.codes, code)
		}
	}
	for token, g := range s.tokens {
		if now.Sub(g.created) > tokenTTL {
			delete(s.tokens, token)
		}
	}
}

// changed reports the state to OnChange. s.mu must be held.
func (s *Server) changed() {
	if s.onChange != nil {
		s.onChange(State{People: slices.Clone(s.state.People), AppleAuthorized: s.state.AppleAuthorized})
	}
}

// People returns everyone who can sign in.
func (s *Server) People() []Person {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.state.People)
}

// ValidatePerson reports a problem with p.
func ValidatePerson(p Person) error {
	if !personKeyPattern.MatchString(p.Key) {
		return fmt.Errorf("key %q must be 1 to 64 letters, digits, '.', '_' or '-'", p.Key)
	}
	for provider := range p.Emails {
		if !slices.Contains(Providers, provider) {
			return fmt.Errorf("emails: unknown provider %q", provider)
		}
	}
	return nil
}

// SavePerson adds p, or replaces the person with p's key.
func (s *Server) SavePerson(p Person) (Person, error) {
	if err := ValidatePerson(p); err != nil {
		return Person{}, err
	}
	if p.Name == "" {
		p.Name = p.Key
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if i := slices.IndexFunc(s.state.People, func(q Person) bool { return q.Key == p.Key }); i >= 0 {
		s.state.People[i] = p
	} else {
		s.state.People = append(s.state.People, p)
	}
	s.changed()
	return p, nil
}

func (s *Server) person(key string) (Person, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	i := slices.IndexFunc(s.state.People, func(p Person) bool { return p.Key == key })
	if i < 0 {
		return Person{}, false
	}
	return s.state.People[i], true
}

// Faults are switches that make a provider fail: "token" makes its token
// endpoint fail, "userinfo" its profile endpoint, and "rate_limit" the
// Facebook Graph lookup answer as if rate limited.
var Faults = []string{"token", "userinfo", "rate_limit"}

// SetFaults replaces the fault switches, by provider name.
func (s *Server) SetFaults(faults map[string][]string) error {
	for provider, names := range faults {
		if !slices.Contains(Providers, provider) {
			return fmt.Errorf("unknown provider %q", provider)
		}
		for _, name := range names {
			if !slices.Contains(Faults, name) {
				return fmt.Errorf("unknown fault %q (use %s)", name, strings.Join(Faults, ", "))
			}
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.faults = map[string][]string{}
	for provider, names := range faults {
		if len(names) > 0 {
			s.faults[provider] = slices.Clone(names)
		}
	}
	return nil
}

// Faults returns the fault switches that are on.
func (s *Server) Faults() map[string][]string {
	s.mu.Lock()
	defer s.mu.Unlock()
	faults := map[string][]string{}
	for provider, names := range s.faults {
		faults[provider] = slices.Clone(names)
	}
	return faults
}

func (s *Server) fault(provider, name string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Contains(s.faults[provider], name)
}

// Handler returns the stand-ins' HTTP handler.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /health", func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("ok")) })
	mux.HandleFunc("GET /login", s.loginPage)
	mux.HandleFunc("POST /login", s.login)
	mux.HandleFunc("GET /pictures/{file}", picture)

	mux.HandleFunc("GET /google/o/oauth2/v2/auth", s.authorize(Google))
	mux.HandleFunc("POST /google/token", s.googleToken)
	mux.HandleFunc("GET /google/v1/userinfo", s.googleUserinfo)
	mux.HandleFunc("POST /google/v1/userinfo", s.googleUserinfo)
	mux.HandleFunc("GET /google/oauth2/v3/certs", s.jwks)

	for _, prefix := range []string{"/facebook", "/facebook/{version}"} {
		mux.HandleFunc("GET "+prefix+"/dialog/oauth", graphVersion(s.authorize(Facebook)))
		mux.HandleFunc("GET "+prefix+"/oauth/access_token", graphVersion(s.facebookToken))
		mux.HandleFunc("POST "+prefix+"/oauth/access_token", graphVersion(s.facebookToken))
		mux.HandleFunc("GET "+prefix+"/me", graphVersion(s.facebookMe))
		mux.HandleFunc("GET "+prefix+"/{id}", graphVersion(s.facebookObject))
	}

	mux.HandleFunc("GET /twitter/i/oauth2/authorize", s.authorize(Twitter))
	mux.HandleFunc("POST /twitter/2/oauth2/token", s.twitterToken)
	mux.HandleFunc("GET /twitter/2/users/me", s.twitterMe)

	mux.HandleFunc("GET /apple/auth/authorize", s.authorize(Apple))
	mux.HandleFunc("POST /apple/auth/token", s.appleToken)
	mux.HandleFunc("GET /apple/auth/keys", s.jwks)

	mux.HandleFunc("GET /github/login/oauth/authorize", s.authorize(GitHub))
	mux.HandleFunc("POST /github/login/oauth/access_token", s.githubToken)
	mux.HandleFunc("GET /github/user", s.githubUser)
	mux.HandleFunc("GET /github/user/emails", s.githubEmails)
	return mux
}

// app returns the app with clientID. A provider with no registered apps
// accepts any client ID.
func (s *Server) app(provider, clientID string) (App, bool) {
	apps := s.apps[provider]
	if len(apps) == 0 {
		return App{Name: clientID, ClientID: clientID}, clientID != ""
	}
	i := slices.IndexFunc(apps, func(a App) bool { return a.ClientID == clientID })
	if i < 0 {
		return App{}, false
	}
	return apps[i], true
}

func (s *Server) registered(provider string) bool {
	return len(s.apps[provider]) > 0
}

// allowsRedirect reports whether uri is registered for app.
func (s *Server) allowsRedirect(provider string, app App, uri string) bool {
	if !s.registered(provider) {
		return uri != ""
	}
	return slices.Contains(app.RedirectURIs, uri)
}

// authorize starts a sign-in and sends the browser to the sign-in page.
func (s *Server) authorize(provider string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		label := labels[provider]
		app, ok := s.app(provider, q.Get("client_id"))
		if !ok {
			page.Error(w, http.StatusBadRequest, label, "invalid_client", fmt.Sprintf("No app with client_id %q is registered.", q.Get("client_id")))
			return
		}
		f := &flow{
			provider:      provider,
			app:           app,
			redirectURI:   q.Get("redirect_uri"),
			state:         q.Get("state"),
			scope:         q.Get("scope"),
			nonce:         q.Get("nonce"),
			responseType:  q.Get("response_type"),
			responseMode:  q.Get("response_mode"),
			codeChallenge: q.Get("code_challenge"),
			method:        q.Get("code_challenge_method"),
			created:       time.Now(),
		}
		if !s.allowsRedirect(provider, app, f.redirectURI) {
			page.Error(w, http.StatusBadRequest, label, "redirect_uri_mismatch", fmt.Sprintf("The redirect URI %q is not registered for this app.", f.redirectURI))
			return
		}
		if problem := checkAuthorization(f); problem != "" {
			page.Error(w, http.StatusBadRequest, label, "invalid_request", problem)
			return
		}

		id := rand.Text()
		s.mu.Lock()
		s.prune()
		s.flows[id] = f
		s.mu.Unlock()
		s.logger.Info("sign-in started", "provider", provider, "client_id", app.ClientID)
		http.Redirect(w, r, s.baseURL+"/login?"+url.Values{"flow": {id}}.Encode(), http.StatusFound)
	}
}

// checkAuthorization returns what is wrong with an authorization request,
// by the rules of the request's provider.
func checkAuthorization(f *flow) string {
	if f.responseType == "" && (f.provider == Facebook || f.provider == GitHub) {
		f.responseType = "code"
	}
	switch {
	case f.provider == Apple && f.responseType != "code" && f.responseType != "code id_token":
		return "response_type must be code or code id_token."
	case f.provider != Apple && f.provider != GitHub && f.responseType != "code":
		return "response_type must be code."
	case f.provider == Apple && f.scope != "" && f.responseMode != "form_post":
		return "response_mode must be form_post when scopes are requested."
	case f.provider == Twitter && f.codeChallenge == "":
		return "code_challenge is required."
	case f.codeChallenge != "" && f.method != "S256" && f.method != "plain" && !(f.method == "" && f.provider != Twitter):
		return "code_challenge_method must be S256 or plain."
	case f.provider == Google && f.scope == "":
		return "scope is required."
	}
	if f.method == "" && f.codeChallenge != "" {
		f.method = "plain"
	}
	return ""
}

//go:embed login.html
var loginHTML string

var loginTemplate = template.Must(template.New("login").Parse(loginHTML))

type loginChoice struct {
	Key, Name, Detail, Initials string
	Color                       int
}

// avatarColors is how many avatar colors the sign-in page's stylesheet has.
const avatarColors = 5

// initials returns the first letters of a name's first two words.
func initials(name string) string {
	var out []rune
	for word := range strings.FieldsSeq(name) {
		r, _ := utf8.DecodeRuneInString(word)
		out = append(out, unicode.ToUpper(r))
		if len(out) == 2 {
			break
		}
	}
	return string(out)
}

func (s *Server) loginPage(w http.ResponseWriter, r *http.Request) {
	id := r.URL.Query().Get("flow")
	s.mu.Lock()
	f, ok := s.flows[id]
	s.mu.Unlock()
	if !ok || time.Since(f.created) > flowTTL {
		page.Error(w, http.StatusBadRequest, "an identity provider", "This sign-in has expired", "Start again from the app.")
		return
	}

	var people []loginChoice
	for i, p := range s.People() {
		detail := p.EmailAt(f.provider)
		switch {
		case f.provider == Twitter:
			detail = "@" + Username(p)
		case detail == "":
			detail = "no email address on this account"
		}
		people = append(people, loginChoice{Key: p.Key, Name: p.Name, Detail: detail, Initials: initials(p.Name), Color: i % avatarColors})
	}
	label := labels[f.provider]
	heading := label
	if !strings.HasPrefix(label, "Sign in with") {
		heading = "Sign in with " + label
	}
	page.Render(w, http.StatusOK, label, label, loginTemplate, map[string]any{
		"Heading":      heading,
		"App":          f.app.Name,
		"ClientID":     f.app.ClientID,
		"Action":       s.baseURL + "/login",
		"Flow":         id,
		"People":       people,
		"CanHideEmail": f.provider == Facebook || f.provider == Apple,
		"HideMeans":    map[string]string{Facebook: "Don't share my email address", Apple: "Hide my email (use a private relay address)"}[f.provider],
	})
}

// login completes the sign-in as the chosen person, or cancels it.
func (s *Server) login(w http.ResponseWriter, r *http.Request) {
	id := r.PostFormValue("flow")
	s.mu.Lock()
	f, ok := s.flows[id]
	delete(s.flows, id)
	s.mu.Unlock()
	if !ok || time.Since(f.created) > flowTTL {
		page.Error(w, http.StatusBadRequest, "an identity provider", "This sign-in has expired", "Start again from the app.")
		return
	}

	if r.PostFormValue("action") == "cancel" {
		s.logger.Info("sign-in cancelled", "provider", f.provider)
		s.finish(w, r, f, cancelled(f))
		return
	}

	var p Person
	if key := r.PostFormValue("person"); key == "new" {
		var err error
		p, err = s.SavePerson(Person{
			Key:   "new-" + strings.ToLower(rand.Text()[:8]),
			Name:  strings.TrimSpace(r.PostFormValue("new_name")),
			Email: strings.TrimSpace(r.PostFormValue("new_email")),
		})
		if err != nil {
			page.Error(w, http.StatusBadRequest, labels[f.provider], "Could not add the person", err.Error())
			return
		}
		if p.Name == p.Key {
			p.Name = "New Person"
			_, _ = s.SavePerson(p)
		}
	} else if p, ok = s.person(key); !ok {
		page.Error(w, http.StatusBadRequest, labels[f.provider], "Unknown person", fmt.Sprintf("Nobody has the key %q.", key))
		return
	}

	g := &grant{flow: f, personKey: p.Key, shareEmail: r.PostFormValue("hide_email") == ""}
	code := rand.Text()
	s.mu.Lock()
	s.codes[code] = g
	s.mu.Unlock()
	s.logger.Info("signed in", "provider", f.provider, "client_id", f.app.ClientID, "person", p.Key)

	params := url.Values{"code": {code}}
	if f.state != "" {
		params.Set("state", f.state)
	}
	if f.provider == Apple {
		s.appleAuthorizationExtras(g, p, code, params)
	}
	s.finish(w, r, f, params)
}

// cancelled returns the parameters a provider sends back when the person
// cancels.
func cancelled(f *flow) url.Values {
	var params url.Values
	switch f.provider {
	case Apple:
		params = url.Values{"error": {"user_cancelled_authorize"}}
	case Facebook:
		params = url.Values{"error": {"access_denied"}, "error_description": {"Permissions error."}, "error_reason": {"user_denied"}}
	case GitHub:
		params = url.Values{
			"error":             {"access_denied"},
			"error_description": {"The user has denied your application access."},
			"error_uri":         {"https://docs.github.com/apps/managing-oauth-apps/troubleshooting-authorization-request-errors/#access-denied"},
		}
	default:
		params = url.Values{"error": {"access_denied"}}
	}
	if f.state != "" {
		params.Set("state", f.state)
	}
	return params
}

var formPostTemplate = template.Must(template.New("form_post").Parse(`<form method="post" action="{{.Action}}">
{{range $name, $values := .Params}}{{range $values}}<input type="hidden" name="{{$name}}" value="{{.}}">
{{end}}{{end}}<noscript><button class="button" type="submit">Continue</button></noscript>
</form>
<script>document.forms[0].submit()</script>`))

// finish returns the browser to the app with params, in the flow's response
// mode.
func (s *Server) finish(w http.ResponseWriter, r *http.Request, f *flow, params url.Values) {
	switch f.responseMode {
	case "form_post":
		page.Render(w, http.StatusOK, labels[f.provider], "Returning to the app", formPostTemplate,
			map[string]any{"Action": f.redirectURI, "Params": params})
	case "fragment":
		http.Redirect(w, r, f.redirectURI+"#"+params.Encode(), http.StatusFound)
	default:
		target, err := url.Parse(f.redirectURI)
		if err != nil {
			page.Error(w, http.StatusBadRequest, labels[f.provider], "invalid_request", "The redirect URI is not a URL.")
			return
		}
		query := target.Query()
		for name, values := range params {
			query[name] = values
		}
		target.RawQuery = query.Encode()
		http.Redirect(w, r, target.String(), http.StatusFound)
	}
}

// tokenRequest is a request to redeem an authorization code.
type tokenRequest struct {
	provider     string
	clientID     string
	clientSecret string
	code         string
	redirectURI  string
	verifier     string
}

// redeemError is why a code could not be redeemed: an invalid client or an
// invalid grant.
type redeemError struct {
	client      bool
	description string
}

// redeem checks a token request and returns its grant with a new access
// token.
func (s *Server) redeem(req tokenRequest) (*grant, string, *redeemError) {
	app, ok := s.app(req.provider, req.clientID)
	switch {
	case !ok:
		return nil, "", &redeemError{client: true, description: "unknown client"}
	case !s.clientAuthenticated(req.provider, app, req.clientSecret):
		return nil, "", &redeemError{client: true, description: "client authentication failed"}
	}

	s.mu.Lock()
	g, ok := s.codes[req.code]
	delete(s.codes, req.code)
	s.mu.Unlock()
	switch {
	case !ok || g.provider != req.provider || time.Since(g.created) > flowTTL:
		return nil, "", &redeemError{description: "the code is unknown, expired or already used"}
	case g.app.ClientID != app.ClientID:
		return nil, "", &redeemError{description: "the code was issued to another client"}
	case g.redirectURI != req.redirectURI:
		return nil, "", &redeemError{description: "redirect_uri does not match the authorization request"}
	case g.codeChallenge != "" && !matchesChallenge(req.verifier, g.codeChallenge, g.method):
		return nil, "", &redeemError{description: "PKCE verification failed"}
	}

	if !s.registered(req.provider) {
		// Remembered for Facebook's appsecret_proof.
		g.app.ClientSecret = req.clientSecret
	}
	accessToken := "local-" + req.provider + "-" + rand.Text()
	s.mu.Lock()
	s.tokens[accessToken] = g
	s.mu.Unlock()
	return g, accessToken, nil
}

func (s *Server) clientAuthenticated(provider string, app App, secret string) bool {
	switch {
	case !s.registered(provider):
		return secret != "" || provider == Twitter
	case provider == Apple:
		return s.appleClientSecretValid(app, secret)
	case provider == Twitter && app.ClientSecret == "":
		return true // a public client
	}
	return subtle.ConstantTimeCompare([]byte(secret), []byte(app.ClientSecret)) == 1
}

func matchesChallenge(verifier, challenge, method string) bool {
	if verifier == "" {
		return false
	}
	computed := verifier
	if method == "S256" {
		sum := sha256.Sum256([]byte(verifier))
		computed = base64.RawURLEncoding.EncodeToString(sum[:])
	}
	return subtle.ConstantTimeCompare([]byte(computed), []byte(challenge)) == 1
}

// session returns the grant and person of an access token from the
// Authorization header or, for Facebook, the access_token parameter.
func (s *Server) session(r *http.Request, provider string) (string, *grant, Person, bool) {
	token, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	if !ok {
		token, _ = strings.CutPrefix(r.Header.Get("Authorization"), "token ")
	}
	if token == "" && provider == Facebook {
		token = r.URL.Query().Get("access_token")
	}
	s.mu.Lock()
	g, ok := s.tokens[token]
	s.mu.Unlock()
	if !ok || g.provider != provider {
		return token, nil, Person{}, false
	}
	p, ok := s.person(g.personKey)
	return token, g, p, ok
}

// email returns the address the person shares with the grant's app, or "".
func (g *grant) email(p Person) string {
	if !g.shareEmail {
		return ""
	}
	return p.EmailAt(g.provider)
}

func (s *Server) pictureURL(p Person) string {
	if p.Picture != "" {
		return p.Picture
	}
	return s.baseURL + "/pictures/" + url.PathEscape(p.Key) + ".png"
}

// picture serves a one-pixel PNG for every profile picture.
func picture(w http.ResponseWriter, _ *http.Request) {
	png, _ := base64.StdEncoding.DecodeString("iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNkYPhfDwAChwGA60e6kgAAAABJRU5ErkJggg==")
	w.Header().Set("Content-Type", "image/png")
	w.Header().Set("Cache-Control", "public, max-age=86400")
	_, _ = w.Write(png)
}

func (s *Server) jwks(w http.ResponseWriter, _ *http.Request) {
	s.mu.Lock()
	key := s.key
	s.mu.Unlock()
	set, err := jose.KeySet(key)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	writeJSON(w, http.StatusOK, set)
}

func (s *Server) signingKey() jose.Key {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.key
}

// appSecretProof is Facebook's appsecret_proof for token.
func appSecretProof(token, secret string) string {
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(token))
	return hex.EncodeToString(mac.Sum(nil))
}

// hasScope reports whether a space- or comma-separated scope list contains
// scope.
func hasScope(scopes, scope string) bool {
	return slices.Contains(strings.FieldsFunc(scopes, func(r rune) bool { return r == ' ' || r == ',' }), scope)
}

// requestCredentials returns the client credentials of a token request from
// HTTP Basic authentication or the form.
func requestCredentials(r *http.Request) (id, secret string) {
	if id, secret, ok := r.BasicAuth(); ok {
		id, _ = url.QueryUnescape(id)
		secret, _ = url.QueryUnescape(secret)
		return id, secret
	}
	return r.Form.Get("client_id"), r.Form.Get("client_secret")
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
