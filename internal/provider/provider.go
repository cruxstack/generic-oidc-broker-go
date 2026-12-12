// Package provider signs users in with upstream OAuth 2.0 identity
// providers (Twitter/X, GitHub, Google and Facebook), whose sign-in the
// broker exposes as OpenID Connect.
package provider

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"

	"golang.org/x/oauth2"

	"github.com/cruxstack/generic-oidc-broker/internal/config"
	"github.com/cruxstack/generic-oidc-broker/internal/token"
)

// user is a profile as returned by an upstream provider.
type user struct {
	ID            string
	Name          string
	Username      string
	Email         string
	EmailVerified bool
	Picture       string
}

// access is what a kind needs to call a provider's API as the signed-in user.
type access struct {
	// client adds the user's access token to every request.
	client *http.Client
	// token is that access token and appSecret the app's client secret, for
	// providers whose requests are signed with both.
	token     string
	appSecret string
}

// fetchUserFunc reads the signed-in user's profile.
type fetchUserFunc func(ctx context.Context, a access, userURL string) (*user, error)

// kind describes a provider type: its default endpoints and scopes, and how
// to read its user profile.
type kind struct {
	endpoint oauth2.Endpoint
	userURL  string
	scopes   []string
	pkce     bool
	// prompts lists the OIDC prompt values the authorization endpoint accepts.
	prompts []string
	// reauthenticate holds the authorization parameters that make the
	// provider ask the user to sign in again, sent for prompt=login.
	reauthenticate map[string]string
	fetchUser      fetchUserFunc
}

var kinds = map[string]kind{
	"twitter":  twitterKind,
	"github":   githubKind,
	"google":   googleKind,
	"facebook": facebookKind,
}

// Provider signs users in with one upstream provider, through one or more
// OAuth 2.0 apps registered there. Every app must identify a user by the same
// ID, because they share the provider's issuer.
type Provider struct {
	name           string
	prefixSubject  bool
	apps           []*App // the first is the default
	pkce           bool
	prompts        []string
	reauthenticate map[string]string
	userURL        string
	fetchUser      fetchUserFunc
	httpClient     *http.Client
}

// App is one of a provider's OAuth 2.0 apps.
type App struct {
	name     string
	provider *Provider
	oauth    oauth2.Config
}

// New creates a provider from its configuration. httpClient is used for all
// requests to the provider.
func New(cfg config.Provider, httpClient *http.Client) (*Provider, error) {
	k, ok := kinds[cfg.Type]
	if !ok {
		return nil, fmt.Errorf("provider %q: unknown type %q (supported: twitter, github, google, facebook)", cfg.Name, cfg.Type)
	}

	endpoint := k.endpoint
	endpoint.AuthURL = cmp.Or(cfg.AuthURL, endpoint.AuthURL)
	endpoint.TokenURL = cmp.Or(cfg.TokenURL, endpoint.TokenURL)
	scopes := k.scopes
	if len(cfg.Scopes) > 0 {
		scopes = cfg.Scopes
	}

	p := &Provider{
		name:           cfg.Name,
		prefixSubject:  cfg.SubjectPrefixed(),
		pkce:           k.pkce,
		prompts:        k.prompts,
		reauthenticate: k.reauthenticate,
		userURL:        cmp.Or(cfg.UserURL, k.userURL),
		fetchUser:      k.fetchUser,
		httpClient:     httpClient,
	}
	apps := cfg.Apps
	if len(apps) == 0 {
		apps = []config.App{{ClientID: cfg.ClientID, ClientSecret: cfg.ClientSecret}}
	}
	for _, app := range apps {
		p.apps = append(p.apps, &App{
			name:     app.Name,
			provider: p,
			oauth: oauth2.Config{
				ClientID:     app.ClientID,
				ClientSecret: app.ClientSecret,
				Endpoint:     endpoint,
				RedirectURL:  cfg.CallbackURL,
				Scopes:       slices.Clone(scopes),
			},
		})
	}
	return p, nil
}

// Name returns the provider's configured name.
func (p *Provider) Name() string {
	return p.name
}

// AppNames returns the names of the provider's apps, the default first. A
// provider configured with a single client ID has none.
func (p *Provider) AppNames() []string {
	var names []string
	for _, app := range p.apps {
		if app.name != "" {
			names = append(names, app.name)
		}
	}
	return names
}

// App returns the named app, or nil if there is none. The empty name is the
// default app.
func (p *Provider) App(name string) *App {
	if name == "" {
		return p.apps[0]
	}
	for _, app := range p.apps {
		if app.name == name {
			return app
		}
	}
	return nil
}

// AppFor returns the app an authorization request's login_hint selects: the
// app of that name, or else the default app.
func (p *Provider) AppFor(loginHint string) *App {
	return cmp.Or(p.App(loginHint), p.apps[0])
}

// Name returns the app's configured name. It is empty for the only app of a
// provider configured with a single client ID.
func (a *App) Name() string {
	return a.name
}

// AuthCodeURL returns the provider URL that starts sign-in with this app.
// verifier is the PKCE code verifier; it is ignored by providers without PKCE
// support. prompt is the client's OIDC prompt parameter, of which the values
// the provider accepts are passed on, and login is translated for providers
// that can be asked to reauthenticate the user.
func (a *App) AuthCodeURL(state, verifier, prompt string) string {
	var opts []oauth2.AuthCodeOption
	if a.provider.pkce {
		opts = append(opts, oauth2.S256ChallengeOption(verifier))
	}
	if accepted := a.provider.acceptedPrompts(prompt); accepted != "" {
		opts = append(opts, oauth2.SetAuthURLParam("prompt", accepted))
	}
	if slices.Contains(strings.Fields(prompt), "login") {
		for name, value := range a.provider.reauthenticate {
			opts = append(opts, oauth2.SetAuthURLParam(name, value))
		}
	}
	return a.oauth.AuthCodeURL(state, opts...)
}

// acceptedPrompts returns the values of a space-separated prompt parameter
// that the provider accepts.
func (p *Provider) acceptedPrompts(prompt string) string {
	var accepted []string
	for value := range strings.FieldsSeq(prompt) {
		if slices.Contains(p.prompts, value) && !slices.Contains(accepted, value) {
			accepted = append(accepted, value)
		}
	}
	return strings.Join(accepted, " ")
}

// Authenticate redeems the authorization code from the provider's callback,
// which must be for a sign-in started with this app, and returns the
// signed-in user's identity.
func (a *App) Authenticate(ctx context.Context, code, verifier string) (token.Identity, error) {
	p := a.provider
	ctx = context.WithValue(ctx, oauth2.HTTPClient, p.httpClient)

	var opts []oauth2.AuthCodeOption
	if p.pkce {
		opts = append(opts, oauth2.VerifierOption(verifier))
	}
	tok, err := a.oauth.Exchange(ctx, code, opts...)
	if err != nil {
		return token.Identity{}, fmt.Errorf("exchanging authorization code: %w", err)
	}

	u, err := p.fetchUser(ctx, access{
		client:    a.oauth.Client(ctx, tok),
		token:     tok.AccessToken,
		appSecret: a.oauth.ClientSecret,
	}, p.userURL)
	if err != nil {
		return token.Identity{}, fmt.Errorf("fetching user profile: %w", err)
	}
	if u.ID == "" {
		return token.Identity{}, errors.New("provider returned a user profile without an ID")
	}

	return token.Identity{
		Subject:           p.subject(u.ID),
		Name:              u.Name,
		PreferredUsername: u.Username,
		Email:             u.Email,
		EmailVerified:     u.EmailVerified,
		Picture:           u.Picture,
	}, nil
}

// subject returns the sub claim for a provider user ID: "name:id", or just
// the ID when prefixing is disabled.
func (p *Provider) subject(userID string) string {
	if p.prefixSubject {
		return p.name + ":" + userID
	}
	return userID
}
