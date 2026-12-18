// Package config loads and validates the broker's configuration.
//
// Settings come from environment variables, optionally seeded from .env and
// .env.local files. Environment variables take precedence over both files,
// and .env.local takes precedence over .env.
package config

import (
	"cmp"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

const (
	// MinSessionSecretLength is the minimum length of APP_SESSION_SECRET in
	// bytes.
	MinSessionSecretLength = 32
	// MinClientSecretLength is the minimum length of a client secret in
	// bytes. Failed client authentications are throttled but never lock a
	// client out, so secrets must be too long to guess.
	MinClientSecretLength = 32
)

// responseTypes are the response types a client may be allowed, with their
// values in sorted order.
var responseTypes = []string{"code", "id_token", "code id_token"}

// Config is the complete broker configuration.
type Config struct {
	// ListenHost is the address the server binds. Empty binds every interface.
	ListenHost string
	Port       int
	LogLevel   slog.Level

	// Issuer is the base URL of the broker. Each provider is exposed as its
	// own OIDC issuer at {Issuer}/providers/{name}.
	Issuer    string
	Clients   []Client
	Providers []Provider

	SigningKeyID  string
	SigningKeyPEM []byte
	// PreviousKeyID and PreviousKeyPEM optionally keep a retired signing key
	// published and trusted during a key rotation. The PEM may hold the
	// public or the private key.
	PreviousKeyID  string
	PreviousKeyPEM []byte

	// SessionSecret protects the short-lived cookie that holds in-progress
	// sign-ins.
	SessionSecret       string
	SessionSecureCookie bool

	ClientIP      ClientIP
	AuthCodeStore AuthCodeStore
	Redis         Redis
	Debug         Debug

	// Warnings lists non-fatal problems found while loading, such as
	// unrecognized settings.
	Warnings []string
}

// Client is an OIDC relying party that may use the broker.
type Client struct {
	ClientID     string   `json:"client_id"`
	ClientSecret string   `json:"client_secret"`
	RedirectURIs []string `json:"redirect_uris"`
	// ResponseTypes lists the response types the client may request:
	// "code", "id_token" and "code id_token". It defaults to "code", since
	// the others send an ID token through the browser.
	ResponseTypes []string `json:"response_types"`
}

// AllowsResponseType reports whether the client may request responseType,
// whose values may be in any order.
func (c Client) AllowsResponseType(responseType string) bool {
	allowed := c.ResponseTypes
	if len(allowed) == 0 {
		allowed = []string{"code"}
	}
	want := sortedValues(responseType)
	return slices.ContainsFunc(allowed, func(rt string) bool { return sortedValues(rt) == want })
}

// sortedValues sorts the values of a space-separated parameter.
func sortedValues(param string) string {
	values := strings.Fields(param)
	slices.Sort(values)
	return strings.Join(values, " ")
}

// AllowsRedirectURI reports whether uri exactly matches one of the client's
// registered redirect URIs.
func (c Client) AllowsRedirectURI(uri string) bool {
	return slices.Contains(c.RedirectURIs, uri)
}

// Provider configures an upstream OAuth 2.0 identity provider.
type Provider struct {
	// Name identifies the provider in URLs, for example "google-app1".
	Name string `json:"name"`
	// Type selects the implementation: "twitter", "github", "google",
	// "facebook" or "apple". It defaults to Name.
	Type         string `json:"type"`
	ClientID     string `json:"client_id"`
	ClientSecret string `json:"client_secret"`
	CallbackURL  string `json:"callback_url"`

	// TeamID, KeyID and PrivateKey replace ClientSecret for Sign in with
	// Apple, whose client secrets the broker signs: the developer team's ID,
	// and the ID and PEM private key of a key enabled for Sign in with Apple.
	// Apps inherit them unless they set their own.
	TeamID     string `json:"team_id"`
	KeyID      string `json:"key_id"`
	PrivateKey string `json:"private_key"`

	// Apps replaces ClientID and ClientSecret when users sign in through
	// several OAuth apps of one provider, such as one per brand. The apps
	// share the provider's issuer, callback URL and subjects. An
	// authorization request selects one by name with login_hint; the first
	// is the default.
	Apps []App `json:"apps"`

	// AuthURL, TokenURL, UserURL and Scopes override the type's defaults.
	// For apple, which has no profile endpoint, UserURL is where Apple
	// publishes the keys that sign its ID tokens.
	AuthURL  string   `json:"auth_url"`
	TokenURL string   `json:"token_url"`
	UserURL  string   `json:"user_url"`
	Scopes   []string `json:"scopes"`

	// PrefixSubject controls whether the sub claim is "name:id" (the
	// default) or just the provider's user ID.
	PrefixSubject *bool `json:"prefix_subject"`
}

// App is one of a provider's OAuth apps.
type App struct {
	// Name is the login_hint value that selects the app.
	Name         string `json:"name"`
	ClientID     string `json:"client_id"`
	ClientSecret string `json:"client_secret"`
	// TeamID, KeyID and PrivateKey override the provider's, for apple.
	TeamID     string `json:"team_id"`
	KeyID      string `json:"key_id"`
	PrivateKey string `json:"private_key"`
}

// AppleType is the provider type of Sign in with Apple.
const AppleType = "apple"

// EffectiveApps returns the provider's apps, or a single unnamed app for a
// provider configured with one client ID. Apps inherit the provider's
// TeamID, KeyID and PrivateKey.
func (p Provider) EffectiveApps() []App {
	apps := slices.Clone(p.Apps)
	if len(apps) == 0 {
		apps = []App{{ClientID: p.ClientID, ClientSecret: p.ClientSecret}}
	}
	for i := range apps {
		apps[i].TeamID = cmp.Or(apps[i].TeamID, p.TeamID)
		apps[i].KeyID = cmp.Or(apps[i].KeyID, p.KeyID)
		apps[i].PrivateKey = cmp.Or(apps[i].PrivateKey, p.PrivateKey)
	}
	return apps
}

// SigningKey parses the app's PrivateKey: a PEM-encoded PKCS #8 P-256 key,
// as Apple issues in .p8 files.
func (a App) SigningKey() (*ecdsa.PrivateKey, error) {
	block, _ := pem.Decode([]byte(a.PrivateKey))
	if block == nil {
		return nil, errors.New("not a PEM-encoded key")
	}
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("not a PKCS #8 private key: %w", err)
	}
	key, ok := parsed.(*ecdsa.PrivateKey)
	if !ok || key.Curve != elliptic.P256() {
		return nil, errors.New("not a P-256 EC private key")
	}
	return key, nil
}

// SubjectPrefixed reports whether subjects are prefixed with the provider
// name. Prefixing is on unless explicitly disabled.
func (p Provider) SubjectPrefixed() bool {
	return p.PrefixSubject == nil || *p.PrefixSubject
}

// ClientIP selects how the client's IP address is determined, which matters
// for rate limiting and request logs. With no fields set, the TCP peer
// address is used.
type ClientIP struct {
	// Header is a single-IP header that a trusted reverse proxy sets on every
	// request, such as X-Real-IP or CF-Connecting-IP.
	Header string
	// TrustedProxyCIDRs lists the reverse proxies' address ranges. With
	// Header set, the header is only trusted from these peers; without it,
	// X-Forwarded-For is walked past these proxies.
	TrustedProxyCIDRs []string
	// TrustedProxyCount reads X-Forwarded-For assuming exactly this many
	// reverse proxies, for proxies with dynamic addresses.
	TrustedProxyCount int
}

// AuthCodeStore configures where authorization codes are kept.
type AuthCodeStore struct {
	// UseRedis stores codes in Redis instead of process memory. Required
	// when running more than one broker instance.
	UseRedis bool
	// RedisKeyPrefix is prepended to every Redis key.
	RedisKeyPrefix string
}

// Redis configures the Redis connection.
type Redis struct {
	Enabled  bool
	Host     string
	Port     int
	TLS      bool
	Username string
	Password string
	DB       int
}

// Addr returns the Redis address as host:port.
func (r Redis) Addr() string {
	return fmt.Sprintf("%s:%d", r.Host, r.Port)
}

// Debug configures the built-in test pages at /debug/login and
// /debug/callback. They must not be enabled in production.
type Debug struct {
	Enabled bool
	// BaseURL is the broker URL as seen from the browser. Defaults to Issuer.
	BaseURL string
	// ClientID and ClientSecret are the OIDC client the debug pages use.
	// The client must allow {BaseURL}/debug/callback as a redirect URI.
	ClientID     string
	ClientSecret string
	Cognito      Cognito
}

// Cognito configures an optional Amazon Cognito user pool for the debug
// pages, to test the broker as a Cognito identity provider.
type Cognito struct {
	Enabled      bool
	Domain       string
	ClientID     string
	ClientSecret string
}

// ProviderIssuer returns the OIDC issuer for the named provider.
func (c *Config) ProviderIssuer(providerName string) string {
	return c.Issuer + "/providers/" + providerName
}

// Client returns the client with the given ID.
func (c *Config) Client(clientID string) (Client, bool) {
	for _, client := range c.Clients {
		if client.ClientID == clientID {
			return client, true
		}
	}
	return Client{}, false
}

// LogValue implements slog.LogValuer. Secrets are omitted.
func (c *Config) LogValue() slog.Value {
	providers := make([]string, len(c.Providers))
	for i, p := range c.Providers {
		providers[i] = p.Name + " (" + p.Type + ")"
		if len(p.Apps) > 0 {
			apps := make([]string, len(p.Apps))
			for j, app := range p.Apps {
				apps[j] = app.Name
			}
			providers[i] = p.Name + " (" + p.Type + ": " + strings.Join(apps, ", ") + ")"
		}
	}
	return slog.GroupValue(
		slog.String("listen_host", c.ListenHost),
		slog.Int("port", c.Port),
		slog.String("log_level", c.LogLevel.String()),
		slog.String("issuer", c.Issuer),
		slog.Int("clients", len(c.Clients)),
		slog.Any("providers", providers),
		slog.String("signing_key_id", c.SigningKeyID),
		slog.Bool("session_secure_cookie", c.SessionSecureCookie),
		slog.Bool("auth_code_store_redis", c.AuthCodeStore.UseRedis),
		slog.Bool("debug_enabled", c.Debug.Enabled),
	)
}

var (
	providerNamePattern = regexp.MustCompile(`^[A-Za-z0-9_-]+$`)
	// App names are bounded because they are kept in the sign-in cookie.
	appNamePattern = regexp.MustCompile(`^[A-Za-z0-9._-]{1,32}$`)
)

// ListenAddr is the address the server binds.
func (c *Config) ListenAddr() string {
	return net.JoinHostPort(c.ListenHost, strconv.Itoa(c.Port))
}

// Validate reports every configuration problem it finds.
func (c *Config) Validate() error {
	var errs []error
	fail := func(format string, args ...any) {
		errs = append(errs, fmt.Errorf(format, args...))
	}

	if c.ListenHost != "" && c.ListenHost != "localhost" {
		if _, err := netip.ParseAddr(c.ListenHost); err != nil {
			fail("APP_LISTEN_HOST: %q is not an IP address or localhost", c.ListenHost)
		}
	}
	if c.Port < 1 || c.Port > 65535 {
		fail("PORT: %d is not a valid port", c.Port)
	}
	if err := validateIssuer(c.Issuer); err != nil {
		fail("APP_OIDC_ISSUER: %w", err)
	}
	if c.SigningKeyID == "" {
		fail("APP_KEY_ID is required")
	}
	if len(c.SigningKeyPEM) == 0 {
		fail("a signing key is required: set APP_KEY_PRIVATE_BASE64 or APP_KEY_PRIVATE_PEM_PATH")
	}
	switch {
	case (c.PreviousKeyID == "") != (len(c.PreviousKeyPEM) == 0):
		fail("APP_KEY_PREVIOUS_ID and APP_KEY_PREVIOUS_BASE64 must be set together")
	case c.PreviousKeyID != "" && c.PreviousKeyID == c.SigningKeyID:
		fail("APP_KEY_PREVIOUS_ID must differ from APP_KEY_ID")
	}
	if len(c.SessionSecret) < MinSessionSecretLength {
		fail("APP_SESSION_SECRET must be at least %d characters (generate one with: openssl rand -base64 32)", MinSessionSecretLength)
	}

	errs = append(errs, c.validateClients()...)
	errs = append(errs, c.validateProviders()...)
	errs = append(errs, c.validateClientIP()...)

	if c.AuthCodeStore.UseRedis && !c.Redis.Enabled {
		fail("APP_AUTH_CODE_REDIS_STORE_ENABLED requires APP_REDIS_ENABLED")
	}
	if c.Redis.Enabled {
		if c.Redis.Host == "" {
			fail("APP_REDIS_HOST is required when Redis is enabled")
		}
		if c.Redis.Port < 1 || c.Redis.Port > 65535 {
			fail("APP_REDIS_PORT: %d is not a valid port", c.Redis.Port)
		}
	}

	if c.Debug.Enabled {
		errs = append(errs, c.validateDebug()...)
	}

	return errors.Join(errs...)
}

func (c *Config) validateClients() []error {
	if len(c.Clients) == 0 {
		return []error{errors.New("APP_OIDC_CLIENTS must configure at least one client")}
	}
	var errs []error
	seen := map[string]bool{}
	for i, client := range c.Clients {
		where := fmt.Sprintf("APP_OIDC_CLIENTS[%d]", i)
		switch {
		case client.ClientID == "":
			errs = append(errs, fmt.Errorf("%s: client_id is required", where))
		case seen[client.ClientID]:
			errs = append(errs, fmt.Errorf("%s: duplicate client_id %q", where, client.ClientID))
		}
		seen[client.ClientID] = true
		if len(client.ClientSecret) < MinClientSecretLength {
			errs = append(errs, fmt.Errorf("%s: client_secret must be at least %d characters (generate one with: openssl rand -base64 32)", where, MinClientSecretLength))
		}
		for _, rt := range client.ResponseTypes {
			if !slices.Contains(responseTypes, sortedValues(rt)) {
				errs = append(errs, fmt.Errorf("%s: response type %q must be code, id_token or code id_token", where, rt))
			}
		}
		if len(client.RedirectURIs) == 0 {
			errs = append(errs, fmt.Errorf("%s: at least one redirect_uris entry is required", where))
		}
		for _, uri := range client.RedirectURIs {
			if err := validateRedirectURI(uri); err != nil {
				errs = append(errs, fmt.Errorf("%s: redirect URI %q: %w", where, uri, err))
			}
		}
	}
	return errs
}

func (c *Config) validateProviders() []error {
	if len(c.Providers) == 0 {
		return []error{errors.New("APP_PROVIDERS must configure at least one provider")}
	}
	var errs []error
	seen := map[string]bool{}
	for i, p := range c.Providers {
		where := fmt.Sprintf("APP_PROVIDERS[%d]", i)
		switch {
		case !providerNamePattern.MatchString(p.Name):
			errs = append(errs, fmt.Errorf("%s: name %q must be non-empty and contain only letters, digits, '-' and '_'", where, p.Name))
		case seen[p.Name]:
			errs = append(errs, fmt.Errorf("%s: duplicate name %q", where, p.Name))
		}
		seen[p.Name] = true
		if p.Type == "" {
			errs = append(errs, fmt.Errorf("%s: type is required", where))
		}
		if p.Type == AppleType {
			errs = append(errs, validateApple(where, p)...)
		} else {
			switch {
			case len(p.Apps) == 0 && (p.ClientID == "" || p.ClientSecret == ""):
				errs = append(errs, fmt.Errorf("%s: client_id and client_secret are required", where))
			case len(p.Apps) > 0 && (p.ClientID != "" || p.ClientSecret != ""):
				errs = append(errs, fmt.Errorf("%s: set either client_id and client_secret or apps, not both", where))
			}
			if p.TeamID != "" || p.KeyID != "" || p.PrivateKey != "" {
				errs = append(errs, fmt.Errorf("%s: team_id, key_id and private_key are only for type %s", where, AppleType))
			}
		}
		errs = append(errs, validateApps(where, p.Apps, p.Type == AppleType)...)
		if err := validateAbsoluteURL(p.CallbackURL); err != nil {
			errs = append(errs, fmt.Errorf("%s: callback_url: %w", where, err))
		}
		for _, override := range []struct{ field, value string }{
			{"auth_url", p.AuthURL}, {"token_url", p.TokenURL}, {"user_url", p.UserURL},
		} {
			if override.value == "" {
				continue
			}
			if err := validateAbsoluteURL(override.value); err != nil {
				errs = append(errs, fmt.Errorf("%s: %s: %w", where, override.field, err))
			}
		}
	}
	return errs
}

func validateApps(provider string, apps []App, apple bool) []error {
	var errs []error
	seen := map[string]bool{}
	for i, app := range apps {
		where := fmt.Sprintf("%s.apps[%d]", provider, i)
		switch {
		case !appNamePattern.MatchString(app.Name):
			errs = append(errs, fmt.Errorf("%s: name %q must be 1 to 32 letters, digits, '.', '-' and '_'", where, app.Name))
		case seen[app.Name]:
			errs = append(errs, fmt.Errorf("%s: duplicate name %q", where, app.Name))
		}
		seen[app.Name] = true
		switch {
		case apple && app.ClientID == "":
			errs = append(errs, fmt.Errorf("%s: client_id is required", where))
		case !apple && (app.ClientID == "" || app.ClientSecret == ""):
			errs = append(errs, fmt.Errorf("%s: client_id and client_secret are required", where))
		case !apple && (app.TeamID != "" || app.KeyID != "" || app.PrivateKey != ""):
			errs = append(errs, fmt.Errorf("%s: team_id, key_id and private_key are only for type %s", where, AppleType))
		}
	}
	return errs
}

// validateApple checks a Sign in with Apple provider, whose apps have no
// client secret but a key to sign one with.
func validateApple(where string, p Provider) []error {
	var errs []error
	switch {
	case len(p.Apps) == 0 && p.ClientID == "":
		errs = append(errs, fmt.Errorf("%s: client_id is required", where))
	case len(p.Apps) > 0 && (p.ClientID != "" || p.ClientSecret != ""):
		errs = append(errs, fmt.Errorf("%s: set either client_id or apps, not both", where))
	}
	for i, app := range p.EffectiveApps() {
		at := where
		if len(p.Apps) > 0 {
			at = fmt.Sprintf("%s.apps[%d]", where, i)
		}
		if app.ClientSecret != "" {
			errs = append(errs, fmt.Errorf("%s: %s has no fixed client_secret; set team_id, key_id and private_key", at, AppleType))
		}
		if app.TeamID == "" || app.KeyID == "" || app.PrivateKey == "" {
			errs = append(errs, fmt.Errorf("%s: team_id, key_id and private_key are required", at))
			continue
		}
		if _, err := app.SigningKey(); err != nil {
			errs = append(errs, fmt.Errorf("%s: private_key: %w", at, err))
		}
	}
	return errs
}

func (c *Config) validateClientIP() []error {
	var errs []error
	for _, cidr := range c.ClientIP.TrustedProxyCIDRs {
		if _, err := netip.ParsePrefix(cidr); err != nil {
			errs = append(errs, fmt.Errorf("APP_TRUSTED_PROXY_CIDRS: %q is not a CIDR prefix", cidr))
		}
	}
	if c.ClientIP.TrustedProxyCount < 0 {
		errs = append(errs, errors.New("APP_TRUSTED_PROXY_COUNT must not be negative"))
	}
	if c.ClientIP.TrustedProxyCount > 0 && (c.ClientIP.Header != "" || len(c.ClientIP.TrustedProxyCIDRs) > 0) {
		errs = append(errs, errors.New("APP_TRUSTED_PROXY_COUNT cannot be combined with APP_CLIENT_IP_HEADER or APP_TRUSTED_PROXY_CIDRS"))
	}
	return errs
}

func (c *Config) validateDebug() []error {
	var errs []error
	if err := validateAbsoluteURL(c.Debug.BaseURL); err != nil {
		errs = append(errs, fmt.Errorf("APP_DEBUG_BASE_URL: %w", err))
	}
	client, ok := c.Client(c.Debug.ClientID)
	switch {
	case c.Debug.ClientID == "" || c.Debug.ClientSecret == "":
		errs = append(errs, errors.New("APP_DEBUG_CLIENT_ID and APP_DEBUG_CLIENT_SECRET are required when debug pages are enabled"))
	case !ok:
		errs = append(errs, fmt.Errorf("APP_DEBUG_CLIENT_ID: client %q is not in APP_OIDC_CLIENTS", c.Debug.ClientID))
	case !client.AllowsRedirectURI(c.Debug.BaseURL + "/debug/callback"):
		errs = append(errs, fmt.Errorf("APP_DEBUG_CLIENT_ID: client %q must allow redirect URI %s/debug/callback", c.Debug.ClientID, c.Debug.BaseURL))
	}
	if cognito := c.Debug.Cognito; cognito.Enabled {
		if cognito.ClientID == "" || cognito.ClientSecret == "" {
			errs = append(errs, errors.New("APP_DEBUG_COGNITO_CLIENT_ID and APP_DEBUG_COGNITO_CLIENT_SECRET are required when Cognito debugging is enabled"))
		}
		if err := validateAbsoluteURL(cognito.Domain); err != nil {
			errs = append(errs, fmt.Errorf("APP_DEBUG_COGNITO_DOMAIN: %w", err))
		}
	}
	return errs
}

// validateIssuer checks the rules of OIDC Discovery §3: an https (or, for
// local development, http) URL with no query or fragment. A trailing slash
// is rejected because provider issuers are formed by appending a path.
func validateIssuer(issuer string) error {
	if err := validateAbsoluteURL(issuer); err != nil {
		return err
	}
	u, _ := url.Parse(issuer)
	switch {
	case u.RawQuery != "" || u.Fragment != "":
		return errors.New("must not contain a query or fragment")
	case strings.HasSuffix(issuer, "/"):
		return errors.New("must not end with a slash")
	}
	return nil
}

func validateRedirectURI(uri string) error {
	u, err := url.Parse(uri)
	switch {
	case err != nil || !u.IsAbs() || u.Host == "":
		return errors.New("must be an absolute URL")
	case u.Fragment != "":
		return errors.New("must not contain a fragment")
	}
	return nil
}

func validateAbsoluteURL(raw string) error {
	if raw == "" {
		return errors.New("is required")
	}
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return fmt.Errorf("%q is not an absolute http(s) URL", raw)
	}
	return nil
}
