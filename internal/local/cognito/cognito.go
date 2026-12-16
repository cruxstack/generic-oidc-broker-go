// Package cognito emulates Amazon Cognito user pools: the managed login
// (hosted UI) OAuth endpoints, the tokens a pool issues, its signing keys,
// and part of the cognito-idp JSON API.
//
// Every pool shares one origin. Requests name their pool by client ID,
// pool ID or token issuer, as client IDs and pool IDs are unique.
package cognito

import (
	"cmp"
	"crypto"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/cruxstack/generic-oidc-broker/internal/local/jose"
	"github.com/cruxstack/generic-oidc-broker/internal/local/state"
)

// Identity provider types.
const (
	TypeGoogle   = "Google"
	TypeFacebook = "Facebook"
	TypeApple    = "SignInWithApple"
	TypeOIDC     = "OIDC"
)

// APITarget is the X-Amz-Target prefix of the cognito-idp API.
const APITarget = "AWSCognitoIdentityProviderService"

// Pool configures a user pool.
type Pool struct {
	// ID is the pool ID, "<region>_<id>", such as "us-east-1_LocalPool".
	ID string `json:"id"`
	// UsernameAttributes is ["email"] (the default) for a pool where people
	// sign in with their email address. Native users then get a UUID
	// username. [] makes the username itself the sign-in name.
	UsernameAttributes *[]string `json:"username_attributes,omitempty"`
	// CaseSensitive makes usernames case-sensitive. Pools are not by
	// default.
	CaseSensitive bool `json:"case_sensitive,omitempty"`
	// KeepOriginalUntilVerified keeps a user's old email address active
	// until a new one is verified, as AttributesRequireVerificationBeforeUpdate
	// does.
	KeepOriginalUntilVerified bool `json:"keep_original_until_verified,omitempty"`

	Clients           []Client           `json:"clients"`
	IdentityProviders []IdentityProvider `json:"identity_providers"`
}

// Client is a pool's app client.
type Client struct {
	ClientID string `json:"client_id"`
	// ClientSecret makes the client confidential.
	ClientSecret string `json:"client_secret,omitempty"`
	Name         string `json:"name,omitempty"`
	// CallbackURLs and LogoutURLs are allowed besides any loopback URL.
	CallbackURLs []string `json:"callback_urls,omitempty"`
	LogoutURLs   []string `json:"logout_urls,omitempty"`
	// Scopes are the OAuth scopes the client may request.
	Scopes []string `json:"scopes,omitempty"`
	// IdentityProviders names the pool's identity providers the client may
	// use.
	IdentityProviders []string `json:"identity_providers,omitempty"`

	IDTokenMinutes     int `json:"id_token_validity_minutes,omitempty"`
	AccessTokenMinutes int `json:"access_token_validity_minutes,omitempty"`
	RefreshTokenDays   int `json:"refresh_token_validity_days,omitempty"`
}

// DefaultScopes are the scopes a client may request when none are listed.
var DefaultScopes = []string{"openid", "email", "phone", "profile", "aws.cognito.signin.user.admin"}

// adminScope lets an access token call the API as its user.
const adminScope = "aws.cognito.signin.user.admin"

// IdentityProvider is a pool's identity provider.
type IdentityProvider struct {
	Name string `json:"name"`
	Type string `json:"type"`
	// App names the stand-in app a built-in provider signs in with. Local
	// mode resolves it into Upstream.
	App string `json:"app,omitempty"`
	// BrokerProvider names the broker provider an OIDC provider is. Local
	// mode resolves it into Upstream.
	BrokerProvider string `json:"broker_provider,omitempty"`
	// AuthorizeScopes are the scopes requested from the provider.
	AuthorizeScopes string `json:"authorize_scopes,omitempty"`
	// AttributeMapping maps pool attributes to provider claims. "username"
	// names the claim that holds the provider's ID for the person.
	AttributeMapping map[string]string `json:"attribute_mapping,omitempty"`
	// AttributesRequestMethod is GET (the default) or POST, for an OIDC
	// provider's userinfo endpoint.
	AttributesRequestMethod string `json:"attributes_request_method,omitempty"`

	Upstream Upstream `json:"-"`
}

// Upstream is where and how a pool signs in with a provider.
type Upstream struct {
	ClientID     string
	ClientSecret string
	// Issuer is an OIDC provider's issuer; its endpoints are discovered.
	Issuer string
	// AuthorizeURL, TokenURL, UserInfoURL and JWKSURL are the endpoints of
	// a built-in provider.
	AuthorizeURL string
	TokenURL     string
	UserInfoURL  string
	JWKSURL      string
	// TeamID, KeyID and Key make Sign in with Apple client secrets.
	TeamID string
	KeyID  string
	Key    crypto.Signer
}

// Mailer sends email.
type Mailer interface {
	Send(to, subject, body string) error
}

// Options configures an Emulator.
type Options struct {
	// PublicURL is the origin browsers reach the managed login at.
	PublicURL  string
	Pools      []Pool
	HTTPClient *http.Client
	State      *state.Dir
	// Mailer sends codes; without one they are only listed for admins.
	Mailer Mailer
	Logger *slog.Logger
	Now    func() time.Time
}

// Emulator serves user pools. It is safe for concurrent use.
type Emulator struct {
	publicURL string
	http      *http.Client
	saveState func(any) error
	mailer    Mailer
	logger    *slog.Logger
	now       func() time.Time

	pools   []*pool
	clients map[string]*client // by client ID

	mu          sync.Mutex
	federations map[string]*federation // by the state sent to the provider
	authCodes   map[string]*authCode
	sessions    map[string]*authSession // InitiateAuth sessions
	emailCodes  map[string]*EmailCode   // by pool ID and username
	throttled   []string                // actions that answer TooManyRequestsException
	discovery   map[string]*discoveryDoc
}

type pool struct {
	cfg       Pool
	region    string
	issuer    string
	idKey     jose.Key
	accessKey jose.Key
	data      poolData
}

type client struct {
	Client
	pool *pool
}

var (
	poolIDPattern       = regexp.MustCompile(`^([\w-]+)_[0-9a-zA-Z]+$`)
	providerNamePattern = regexp.MustCompile(`^[^_\s][^\s]{1,30}[^_\s]$`)
)

// Validate reports problems with pool configurations.
func Validate(pools []Pool) error {
	var errs []error
	fail := func(format string, args ...any) { errs = append(errs, fmt.Errorf(format, args...)) }
	clientIDs := map[string]bool{}
	poolIDs := map[string]bool{}
	for i, p := range pools {
		where := fmt.Sprintf("cognito.pools[%d]", i)
		if !poolIDPattern.MatchString(p.ID) {
			fail("%s: id %q must look like <region>_<id>, such as us-east-1_LocalPool", where, p.ID)
		}
		if poolIDs[p.ID] {
			fail("%s: duplicate pool id %q", where, p.ID)
		}
		poolIDs[p.ID] = true
		if attrs := p.UsernameAttributes; attrs != nil && len(*attrs) > 0 && !slices.Equal(*attrs, []string{"email"}) {
			fail("%s: username_attributes must be [\"email\"] or []", where)
		}
		providers := map[string]bool{}
		for j, idp := range p.IdentityProviders {
			where := fmt.Sprintf("%s.identity_providers[%d]", where, j)
			if !providerNamePattern.MatchString(idp.Name) {
				fail("%s: name %q must be 3 to 32 characters without spaces, not starting or ending with '_'", where, idp.Name)
			}
			if providers[idp.Name] {
				fail("%s: duplicate name %q", where, idp.Name)
			}
			providers[idp.Name] = true
			if !slices.Contains([]string{TypeGoogle, TypeFacebook, TypeApple, TypeOIDC}, idp.Type) {
				fail("%s: type %q must be Google, Facebook, SignInWithApple or OIDC", where, idp.Type)
			}
			if m := idp.AttributesRequestMethod; m != "" && m != http.MethodGet && m != http.MethodPost {
				fail("%s: attributes_request_method must be GET or POST", where)
			}
		}
		if len(p.Clients) == 0 {
			fail("%s: at least one client is required", where)
		}
		for j, c := range p.Clients {
			where := fmt.Sprintf("%s.clients[%d]", where, j)
			if c.ClientID == "" || clientIDs[c.ClientID] {
				fail("%s: client_id %q must be set and unique across pools", where, c.ClientID)
			}
			clientIDs[c.ClientID] = true
			for _, name := range c.IdentityProviders {
				if !providers[name] && name != "COGNITO" {
					fail("%s: identity provider %q is not one of the pool's", where, name)
				}
			}
		}
	}
	return errors.Join(errs...)
}

// New returns an emulator of pools. Their keys and users come from
// opts.State.
func New(opts Options) (*Emulator, error) {
	if err := Validate(opts.Pools); err != nil {
		return nil, err
	}
	if opts.State == nil {
		opts.State = &state.Dir{}
	}
	e := &Emulator{
		publicURL:   strings.TrimSuffix(opts.PublicURL, "/"),
		http:        opts.HTTPClient,
		saveState:   opts.State.Writer(stateFile),
		mailer:      opts.Mailer,
		logger:      cmp.Or(opts.Logger, slog.New(slog.DiscardHandler)),
		now:         opts.Now,
		clients:     map[string]*client{},
		federations: map[string]*federation{},
		authCodes:   map[string]*authCode{},
		sessions:    map[string]*authSession{},
		emailCodes:  map[string]*EmailCode{},
		discovery:   map[string]*discoveryDoc{},
	}
	if e.now == nil {
		e.now = time.Now
	}
	if e.http == nil {
		e.http = http.DefaultClient
	}

	var saved map[string]poolData
	if _, err := opts.State.Load(stateFile, &saved); err != nil {
		return nil, err
	}
	for _, cfg := range opts.Pools {
		region := poolIDPattern.FindStringSubmatch(cfg.ID)[1]
		p := &pool{
			cfg:    cfg,
			region: region,
			issuer: "https://cognito-idp." + region + ".amazonaws.com/" + cfg.ID,
			data:   saved[cfg.ID],
		}
		p.data.init()
		e.pools = append(e.pools, p)
		for _, c := range cfg.Clients {
			e.clients[c.ClientID] = &client{Client: c, pool: p}
		}
	}
	if err := e.loadKeys(opts.State); err != nil {
		return nil, err
	}
	return e, nil
}

const stateFile = "cognito.json"

func (e *Emulator) loadKeys(dir *state.Dir) error {
	for _, p := range e.pools {
		for _, k := range []struct {
			use string
			dst *jose.Key
		}{{"id", &p.idKey}, {"access", &p.accessKey}} {
			signer, err := dir.Key("cognito-"+p.cfg.ID+"-"+k.use, state.RSA)
			if err != nil {
				return err
			}
			*k.dst = jose.Key{ID: state.KeyID(signer.Public()), Signer: signer}
		}
	}
	return nil
}

// save writes every pool's users and sessions. e.mu must be held.
func (e *Emulator) save() {
	data := map[string]poolData{}
	for _, p := range e.pools {
		data[p.cfg.ID] = p.data
	}
	if err := e.saveState(data); err != nil {
		e.logger.Error("saving the user pools", "error", err)
	}
}

// PoolIDs returns the IDs of the pools, in configuration order.
func (e *Emulator) PoolIDs() []string {
	var ids []string
	for _, p := range e.pools {
		ids = append(ids, p.cfg.ID)
	}
	return ids
}

func (e *Emulator) pool(id string) (*pool, error) {
	for _, p := range e.pools {
		if p.cfg.ID == id {
			return p, nil
		}
	}
	return nil, apiErr("ResourceNotFoundException", fmt.Sprintf("User pool %s does not exist.", id))
}

func (e *Emulator) client(id string) (*client, error) {
	if c, ok := e.clients[id]; ok {
		return c, nil
	}
	return nil, apiErr("ResourceNotFoundException", fmt.Sprintf("User pool client %s does not exist.", id))
}

// SetThrottled makes the named API actions answer TooManyRequestsException.
func (e *Emulator) SetThrottled(actions []string) error {
	for _, name := range actions {
		if _, ok := apiActions[name]; !ok {
			return fmt.Errorf("unknown action %q", name)
		}
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	e.throttled = slices.Clone(actions)
	return nil
}

// Throttled returns the actions that answer TooManyRequestsException.
func (e *Emulator) Throttled() []string {
	e.mu.Lock()
	defer e.mu.Unlock()
	return slices.Clone(e.throttled)
}

func (p *pool) usernameIsEmail() bool {
	return p.cfg.UsernameAttributes == nil || slices.Equal(*p.cfg.UsernameAttributes, []string{"email"})
}

func (p *pool) identityProvider(name string) (IdentityProvider, bool) {
	i := slices.IndexFunc(p.cfg.IdentityProviders, func(idp IdentityProvider) bool { return idp.Name == name })
	if i < 0 {
		return IdentityProvider{}, false
	}
	return p.cfg.IdentityProviders[i], true
}

func (c *client) scopes() []string {
	if len(c.Scopes) > 0 {
		return c.Scopes
	}
	return DefaultScopes
}

func (c *client) lifetimes() (id, access, refresh time.Duration) {
	id = time.Duration(cmp.Or(c.IDTokenMinutes, 60)) * time.Minute
	access = time.Duration(cmp.Or(c.AccessTokenMinutes, 60)) * time.Minute
	refresh = time.Duration(cmp.Or(c.RefreshTokenDays, 30)) * 24 * time.Hour
	return id, access, refresh
}
