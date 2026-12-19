package local

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"slices"

	"github.com/cruxstack/generic-oidc-broker/internal/config"
	"github.com/cruxstack/generic-oidc-broker/internal/local/cognito"
	"github.com/cruxstack/generic-oidc-broker/internal/mockprovider"
)

// Config is what local mode emulates. A config file replaces each
// top-level section it sets and keeps the defaults of the others.
type Config struct {
	// People are offered on every stand-in's sign-in page.
	People []mockprovider.Person `json:"people"`
	// Apps are the stand-ins' registered apps, by provider: google,
	// facebook, apple, twitter and github.
	Apps    map[string][]mockprovider.App `json:"apps"`
	Broker  Broker                        `json:"broker"`
	Cognito Cognito                       `json:"cognito"`
}

// Broker configures the broker that local mode runs.
type Broker struct {
	Providers []BrokerProvider `json:"providers"`
	// Clients are added to the built-in ones, for apps that use the broker
	// directly.
	Clients []config.Client `json:"clients,omitempty"`
}

// BrokerProvider is a broker provider backed by a stand-in.
type BrokerProvider struct {
	Name string `json:"name"`
	// Type is twitter, github, google, facebook or apple. It defaults to
	// Name.
	Type string `json:"type,omitempty"`
	// Apps names the stand-in apps to sign in with; the first is the
	// default. It defaults to every app of the type.
	Apps []string `json:"apps,omitempty"`
	// PrefixSubject is the broker's prefix_subject: false makes the sub
	// claim the provider's own user ID instead of "name:id".
	PrefixSubject *bool `json:"prefix_subject,omitempty"`
}

// Cognito configures the Amazon Cognito emulator.
type Cognito struct {
	Pools []cognito.Pool `json:"pools"`
}

// DefaultConfig is what local mode emulates without a config file.
func DefaultConfig() Config {
	return Config{
		People: []mockprovider.Person{
			{Key: "alice", Name: "Alice Example", Email: "alice@example.com"},
			{Key: "bob", Name: "Bob Example", Email: "bob@example.com"},
			{Key: "carol", Name: "Carol Example", Email: "carol@example.com", Emails: map[string]string{mockprovider.Facebook: ""}},
		},
		Apps: map[string][]mockprovider.App{
			mockprovider.Google: {{Name: "web", ClientID: "100000000001-local.apps.googleusercontent.com", ClientSecret: "local-google-secret-not-for-production"}},
			mockprovider.Facebook: {
				{Name: "web", ClientID: "100000000000001", ClientSecret: "local-facebook-web-secret-not-for-production", Business: "example"},
				{Name: "mobile", ClientID: "100000000000002", ClientSecret: "local-facebook-mobile-secret-not-for-production", Business: "example"},
			},
			mockprovider.Apple:   {{Name: "web", ClientID: "com.example.local.web", TeamID: "LOCALTEAM1", KeyID: "LOCALKEY01"}},
			mockprovider.Twitter: {{Name: "web", ClientID: "local-x-client", ClientSecret: "local-twitter-secret-not-for-production"}},
			mockprovider.GitHub:  {{Name: "web", ClientID: "local-github-client", ClientSecret: "local-github-secret-not-for-production"}},
		},
		Broker: Broker{Providers: []BrokerProvider{
			{Name: "twitter"}, {Name: "github"}, {Name: "google"}, {Name: "facebook"}, {Name: "apple"},
		}},
		Cognito: Cognito{Pools: []cognito.Pool{{
			ID: "us-east-1_LocalPool",
			Clients: []cognito.Client{{
				ClientID:          "local-web-client",
				Name:              "web",
				IdentityProviders: []string{"COGNITO", "Google", "Facebook", "SignInWithApple", "Twitter"},
			}},
			IdentityProviders: []cognito.IdentityProvider{
				{Name: "Google", Type: cognito.TypeGoogle},
				{Name: "Facebook", Type: cognito.TypeFacebook},
				{Name: "SignInWithApple", Type: cognito.TypeApple},
				{Name: "Twitter", Type: cognito.TypeOIDC, BrokerProvider: "twitter"},
			},
		}}},
	}
}

// LoadConfig returns the default configuration with the sections of the
// JSON file at path, if path is set.
func LoadConfig(path string) (Config, error) {
	cfg := DefaultConfig()
	if path == "" {
		return cfg, cfg.Validate()
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return Config{}, err
	}
	var sections map[string]json.RawMessage
	if err := json.Unmarshal(data, &sections); err != nil {
		return Config{}, fmt.Errorf("%s: %w", path, err)
	}
	for name, raw := range sections {
		// Decoding into populated maps or slices can retain default entries.
		var target any
		switch name {
		case "people":
			cfg.People = nil
			target = &cfg.People
		case "apps":
			cfg.Apps = nil
			target = &cfg.Apps
		case "broker":
			cfg.Broker = Broker{}
			target = &cfg.Broker
		case "cognito":
			cfg.Cognito = Cognito{}
			target = &cfg.Cognito
		default:
			return Config{}, fmt.Errorf("%s: unknown section %q; sections are people, apps, broker and cognito", path, name)
		}
		dec := json.NewDecoder(bytes.NewReader(raw))
		dec.DisallowUnknownFields()
		if err := dec.Decode(target); err != nil {
			return Config{}, fmt.Errorf("%s: %s: %w", path, name, err)
		}
	}
	if err := cfg.Validate(); err != nil {
		return Config{}, fmt.Errorf("%s: %w", path, err)
	}
	return cfg, nil
}

// cognitoProviderApps is the stand-in a Cognito identity provider type uses.
var cognitoProviderApps = map[string]string{
	cognito.TypeGoogle:   mockprovider.Google,
	cognito.TypeFacebook: mockprovider.Facebook,
	cognito.TypeApple:    mockprovider.Apple,
}

var brokerTypes = []string{mockprovider.Twitter, mockprovider.GitHub, mockprovider.Google, mockprovider.Facebook, mockprovider.Apple}

// Validate reports problems that would stop local mode from starting.
func (c Config) Validate() error {
	var errs []error
	fail := func(format string, args ...any) { errs = append(errs, fmt.Errorf(format, args...)) }

	keys := map[string]bool{}
	for i, p := range c.People {
		if err := mockprovider.ValidatePerson(p); err != nil {
			fail("people[%d]: %w", i, err)
		}
		if keys[p.Key] {
			fail("people[%d]: duplicate key %q", i, p.Key)
		}
		keys[p.Key] = true
	}

	for provider, apps := range c.Apps {
		if !slices.Contains(mockprovider.Providers, provider) {
			fail("apps: unknown provider %q; providers are %v", provider, mockprovider.Providers)
			continue
		}
		names, ids := map[string]bool{}, map[string]bool{}
		for i, app := range apps {
			where := fmt.Sprintf("apps.%s[%d]", provider, i)
			if app.Name == "" || names[app.Name] {
				fail("%s: name %q must be set and unique", where, app.Name)
			}
			if app.ClientID == "" || ids[app.ClientID] {
				fail("%s: client_id %q must be set and unique", where, app.ClientID)
			}
			names[app.Name], ids[app.ClientID] = true, true
			switch {
			case provider == mockprovider.Apple && (app.TeamID == "" || app.KeyID == ""):
				fail("%s: team_id and key_id are required", where)
			case provider != mockprovider.Apple && provider != mockprovider.Twitter && app.ClientSecret == "":
				fail("%s: client_secret is required", where)
			}
		}
	}

	brokerProviders := map[string]bool{}
	for i, p := range c.Broker.Providers {
		where := fmt.Sprintf("broker.providers[%d]", i)
		kind := p.kind()
		if !slices.Contains(brokerTypes, kind) {
			fail("%s: type %q must be one of %v", where, kind, brokerTypes)
		}
		if len(c.Apps[kind]) == 0 {
			fail("%s: apps.%s has no app to sign in with", where, kind)
		}
		names := p.Apps
		if len(names) == 0 {
			for _, a := range c.Apps[kind] {
				names = append(names, a.Name)
			}
		}
		for _, name := range names {
			a, ok := c.app(kind, name)
			switch {
			case !ok:
				fail("%s: apps.%s has no app named %q", where, kind, name)
			case kind != mockprovider.Apple && a.ClientSecret == "":
				fail("%s: the broker needs a client_secret for app %q", where, name)
			}
		}
		brokerProviders[p.Name] = true
	}

	if len(c.Cognito.Pools) == 0 {
		fail("cognito: at least one pool is required")
	}
	if err := cognito.Validate(c.Cognito.Pools); err != nil {
		errs = append(errs, err)
	}
	for i, pool := range c.Cognito.Pools {
		for j, idp := range pool.IdentityProviders {
			where := fmt.Sprintf("cognito.pools[%d].identity_providers[%d]", i, j)
			if idp.Type == cognito.TypeOIDC {
				if !brokerProviders[idp.BrokerProvider] {
					fail("%s: broker_provider %q is not one of broker.providers", where, idp.BrokerProvider)
				}
				continue
			}
			if _, ok := c.app(cognitoProviderApps[idp.Type], idp.App); !ok {
				fail("%s: apps.%s has no app named %q", where, cognitoProviderApps[idp.Type], idp.App)
			}
		}
	}
	return errors.Join(errs...)
}

func (p BrokerProvider) kind() string {
	if p.Type != "" {
		return p.Type
	}
	return p.Name
}

// app returns a stand-in app by name, or the provider's first app when name
// is empty.
func (c Config) app(provider, name string) (mockprovider.App, bool) {
	apps := c.Apps[provider]
	if name == "" && len(apps) > 0 {
		return apps[0], true
	}
	i := slices.IndexFunc(apps, func(a mockprovider.App) bool { return a.Name == name })
	if i < 0 {
		return mockprovider.App{}, false
	}
	return apps[i], true
}
