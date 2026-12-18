package local

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/cruxstack/generic-oidc-broker/internal/app"
	"github.com/cruxstack/generic-oidc-broker/internal/config"
	"github.com/cruxstack/generic-oidc-broker/internal/local/cognito"
	"github.com/cruxstack/generic-oidc-broker/internal/local/jose"
	"github.com/cruxstack/generic-oidc-broker/internal/local/state"
	"github.com/cruxstack/generic-oidc-broker/internal/mockprovider"
)

// Built-in clients. Their secrets are fixed: local mode is for development
// only, and fixed values keep sessions valid across restarts.
const (
	// brokerCognitoClient is the broker client Cognito's OIDC identity
	// providers use.
	brokerCognitoClient = "local-cognito"
	brokerCognitoSecret = "local-cognito-broker-secret-not-for-production"
	// brokerDebugClient is the broker client of the broker's debug pages.
	brokerDebugClient = "local-debug"
	brokerDebugSecret = "local-debug-broker-secret-not-for-production"
	// cognitoDebugClient is added to the first pool for the debug pages.
	cognitoDebugClient = "local-debug-client"
	cognitoDebugSecret = "local-debug-cognito-secret-not-for-production"

	sessionSecret = "local-mode-session-secret-not-for-production"

	standinsFile = "standins.json"
	cognitoFile  = "cognito.json"
)

// upstreamTimeout bounds the in-process calls between the parts.
const upstreamTimeout = 20 * time.Second

// Local is local mode: the broker, the stand-ins and the Cognito emulator
// behind one handler.
type Local struct {
	settings Settings
	cfg      Config
	dir      *state.Dir
	logger   *slog.Logger
	origin   *url.URL
	client   *http.Client
	mailer   cognito.Mailer

	resetMu sync.Mutex
	current atomic.Pointer[stack]
}

// stack is one build of the parts. A reset replaces it.
type stack struct {
	standins *mockprovider.Server
	cognito  *cognito.Emulator
	broker   *app.App
	routes   http.Handler
}

// New builds local mode.
func New(ctx context.Context, settings Settings, cfg Config, logger *slog.Logger) (*Local, error) {
	dir, err := state.Open(settings.StateDir)
	if err != nil {
		return nil, err
	}
	origin, err := url.Parse(settings.PublicURL)
	if err != nil {
		return nil, err
	}
	l := &Local{settings: settings, cfg: cfg, dir: dir, logger: logger, origin: origin}
	l.client = &http.Client{Transport: &inProcess{origin: origin, handler: l.Handler()}, Timeout: upstreamTimeout}
	if settings.SMTPAddr != "" {
		l.mailer = smtpMailer{addr: settings.SMTPAddr, from: settings.SMTPFrom}
	}
	s, err := l.build(ctx)
	if err != nil {
		return nil, err
	}
	l.current.Store(s)
	return l, nil
}

// Handler serves everything local mode serves.
func (l *Local) Handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		l.current.Load().routes.ServeHTTP(w, r)
	})
}

// Close releases the broker's resources.
func (l *Local) Close() error {
	return l.current.Load().broker.Close()
}

// Serve accepts HTTPS and plain HTTP on ln until ctx ends.
func (l *Local) Serve(ctx context.Context, ln net.Listener) error {
	host := l.origin.Hostname()
	tlsCfg, err := tlsConfig(l.settings, l.dir, host)
	if err != nil {
		return fmt.Errorf("preparing TLS: %w", err)
	}
	srv := &http.Server{
		Handler:           l.Handler(),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      45 * time.Second,
		IdleTimeout:       60 * time.Second,
		ErrorLog:          slog.NewLogLogger(l.logger.Handler(), slog.LevelDebug),
	}
	served := make(chan error, 1)
	go func() { served <- srv.Serve(newListener(ln, tlsCfg)) }()
	select {
	case err := <-served:
		return err
	case <-ctx.Done():
	}
	shutdown, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := srv.Shutdown(shutdown); err != nil {
		return err
	}
	if err := <-served; !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}

// Reset empties the pools and the people the stand-ins learned, and
// rotates every signing key. The TLS certificate is kept.
func (l *Local) Reset(ctx context.Context) error {
	l.resetMu.Lock()
	defer l.resetMu.Unlock()
	if err := l.dir.Reset(standinsFile, cognitoFile); err != nil {
		return err
	}
	s, err := l.build(ctx)
	if err != nil {
		return err
	}
	old := l.current.Swap(s)
	l.logger.Info("local mode reset")
	return old.broker.Close()
}

func (l *Local) publicURL() string { return l.settings.PublicURL }

func (l *Local) standinsURL() string { return l.publicURL() + "/idp" }

// build makes the stand-ins, the Cognito emulator and the broker.
func (l *Local) build(ctx context.Context) (*stack, error) {
	standinKey, err := l.key("standins")
	if err != nil {
		return nil, err
	}
	appleKeys := map[string]jose.Key{}
	for _, a := range l.cfg.Apps[mockprovider.Apple] {
		signer, err := l.dir.Key("apple-"+a.Name, state.ECDSA)
		if err != nil {
			return nil, err
		}
		appleKeys[a.Name] = jose.Key{ID: a.KeyID, Signer: signer}
	}

	standins, err := l.buildStandins(standinKey, appleKeys)
	if err != nil {
		return nil, err
	}
	emulator, err := l.buildCognito(appleKeys)
	if err != nil {
		return nil, err
	}
	broker, err := l.buildBroker(ctx, appleKeys)
	if err != nil {
		return nil, err
	}
	s := &stack{standins: standins, cognito: emulator, broker: broker}
	s.routes = l.routes(s)
	return s, nil
}

func (l *Local) key(name string) (jose.Key, error) {
	signer, err := l.dir.Key(name, state.RSA)
	if err != nil {
		return jose.Key{}, err
	}
	return jose.Key{ID: state.KeyID(signer.Public()), Signer: signer}, nil
}

func (l *Local) buildStandins(key jose.Key, appleKeys map[string]jose.Key) (*mockprovider.Server, error) {
	apps := map[string][]mockprovider.App{}
	for provider, list := range l.cfg.Apps {
		for _, a := range list {
			a.RedirectURIs = l.redirectURIs(provider)
			if provider == mockprovider.Apple {
				set, err := jose.KeySet(appleKeys[a.Name])
				if err != nil {
					return nil, err
				}
				a.ClientSecretKeys = set
			}
			apps[provider] = append(apps[provider], a)
		}
	}
	var saved mockprovider.State
	ok, err := l.dir.Load(standinsFile, &saved)
	if err != nil {
		return nil, err
	}
	save := l.dir.Writer(standinsFile)
	opts := mockprovider.Options{
		BaseURL:    l.standinsURL(),
		People:     l.cfg.People,
		Apps:       apps,
		SigningKey: key,
		Logger:     l.logger.With("service", "standins"),
		OnChange: func(s mockprovider.State) {
			if err := save(s); err != nil {
				l.logger.Error("saving the stand-ins' state", "error", err)
			}
		},
	}
	if ok {
		opts.State = &saved
	}
	return mockprovider.New(opts), nil
}

// redirectURIs are where a stand-in app may send people back: Cognito, and
// the broker's callbacks for the provider.
func (l *Local) redirectURIs(provider string) []string {
	uris := []string{l.publicURL() + "/oauth2/idpresponse"}
	for _, p := range l.cfg.Broker.Providers {
		if p.kind() == provider {
			uris = append(uris, l.publicURL()+"/auth/"+p.Name+"/callback")
		}
	}
	return uris
}

func (l *Local) buildCognito(appleKeys map[string]jose.Key) (*cognito.Emulator, error) {
	pools := slices.Clone(l.cfg.Cognito.Pools)
	for i := range pools {
		pool := &pools[i]
		pool.IdentityProviders = slices.Clone(pool.IdentityProviders)
		for j := range pool.IdentityProviders {
			idp := &pool.IdentityProviders[j]
			idp.Upstream = l.upstream(*idp, appleKeys)
		}
	}
	first := &pools[0]
	var names []string
	for _, idp := range first.IdentityProviders {
		names = append(names, idp.Name)
	}
	first.Clients = append(slices.Clone(first.Clients), cognito.Client{
		ClientID:          cognitoDebugClient,
		ClientSecret:      cognitoDebugSecret,
		Name:              "broker debug pages",
		CallbackURLs:      []string{l.publicURL() + "/debug/callback"},
		Scopes:            []string{"openid", "email", "profile"},
		IdentityProviders: names,
	})
	opts := cognito.Options{
		PublicURL:  l.publicURL(),
		Pools:      pools,
		HTTPClient: l.client,
		State:      l.dir,
		Logger:     l.logger.With("service", "cognito"),
	}
	if l.mailer != nil {
		opts.Mailer = l.mailer
	}
	return cognito.New(opts)
}

func (l *Local) upstream(idp cognito.IdentityProvider, appleKeys map[string]jose.Key) cognito.Upstream {
	if idp.Type == cognito.TypeOIDC {
		return cognito.Upstream{
			Issuer:       l.publicURL() + "/providers/" + idp.BrokerProvider,
			ClientID:     brokerCognitoClient,
			ClientSecret: brokerCognitoSecret,
		}
	}
	provider := cognitoProviderApps[idp.Type]
	a, _ := l.cfg.app(provider, idp.App)
	e := mockprovider.Endpoints[provider]
	u := cognito.Upstream{
		ClientID:     a.ClientID,
		ClientSecret: a.ClientSecret,
		AuthorizeURL: l.standinsURL() + e.Authorize,
		TokenURL:     l.standinsURL() + e.Token,
	}
	if e.User != "" {
		u.UserInfoURL = l.standinsURL() + e.User
	}
	if e.JWKS != "" {
		u.JWKSURL = l.standinsURL() + e.JWKS
	}
	if provider == mockprovider.Apple {
		u.TeamID, u.KeyID, u.Key = a.TeamID, a.KeyID, appleKeys[a.Name].Signer
	}
	return u
}

func (l *Local) buildBroker(ctx context.Context, appleKeys map[string]jose.Key) (*app.App, error) {
	signer, err := l.dir.Key("broker", state.RSA)
	if err != nil {
		return nil, err
	}
	base := l.publicURL()
	cfg := &config.Config{
		Issuer: base,
		Port:   l.settings.Port,
		Clients: append([]config.Client{
			{ClientID: brokerCognitoClient, ClientSecret: brokerCognitoSecret, RedirectURIs: []string{base + "/oauth2/idpresponse"}},
			{
				ClientID: brokerDebugClient, ClientSecret: brokerDebugSecret,
				RedirectURIs:  []string{base + "/debug/callback"},
				ResponseTypes: []string{"code", "id_token", "code id_token"},
			},
		}, l.cfg.Broker.Clients...),
		SigningKeyID:        state.KeyID(signer.Public()),
		SigningKeyPEM:       state.PEM(signer),
		SessionSecret:       sessionSecret,
		SessionSecureCookie: l.origin.Scheme == "https",
		LogLevel:            l.settings.LogLevel,
		Debug: config.Debug{
			Enabled:      true,
			BaseURL:      base,
			ClientID:     brokerDebugClient,
			ClientSecret: brokerDebugSecret,
			Cognito: config.Cognito{
				Enabled:      true,
				Domain:       base,
				ClientID:     cognitoDebugClient,
				ClientSecret: cognitoDebugSecret,
			},
		},
	}
	for _, p := range l.cfg.Broker.Providers {
		kind := p.kind()
		e := mockprovider.Endpoints[kind]
		userURL := e.User
		if kind == mockprovider.Apple {
			userURL = e.JWKS
		}
		provider := config.Provider{
			Name:          p.Name,
			Type:          kind,
			CallbackURL:   base + "/auth/" + p.Name + "/callback",
			AuthURL:       l.standinsURL() + e.Authorize,
			TokenURL:      l.standinsURL() + e.Token,
			UserURL:       l.standinsURL() + userURL,
			PrefixSubject: p.PrefixSubject,
		}
		names := p.Apps
		if len(names) == 0 {
			for _, a := range l.cfg.Apps[kind] {
				names = append(names, a.Name)
			}
		}
		for _, name := range names {
			a, _ := l.cfg.app(kind, name)
			app := config.App{Name: a.Name, ClientID: a.ClientID, ClientSecret: a.ClientSecret}
			if kind == mockprovider.Apple {
				app.TeamID, app.KeyID = a.TeamID, a.KeyID
				app.PrivateKey = string(state.PEM(appleKeys[a.Name].Signer))
			}
			provider.Apps = append(provider.Apps, app)
		}
		cfg.Providers = append(cfg.Providers, provider)
	}
	return app.New(ctx, cfg, l.logger.With("service", "broker"), app.WithHTTPClient(l.client))
}
