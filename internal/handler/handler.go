// Package handler implements the broker's HTTP endpoints.
//
// Every configured provider is exposed as its own OIDC issuer at
// /providers/{provider}. A sign-in runs as follows:
//
//  1. The client sends the user to /providers/{provider}/authorize. The
//     request is validated and kept in an encrypted cookie, and the user is
//     redirected to the upstream provider. A provider with several OAuth
//     apps uses the one named by login_hint.
//  2. The provider returns the user to /auth/{provider}/callback. The broker
//     redeems the provider's code for the user's profile and redirects the
//     user back to the client with an authorization code and/or ID token.
//  3. The client redeems its code at /providers/{provider}/token and may call
//     /providers/{provider}/userinfo with the access token.
package handler

import (
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/cruxstack/generic-oidc-broker/internal/config"
	"github.com/cruxstack/generic-oidc-broker/internal/middleware"
	"github.com/cruxstack/generic-oidc-broker/internal/provider"
	"github.com/cruxstack/generic-oidc-broker/internal/store"
	"github.com/cruxstack/generic-oidc-broker/internal/token"
)

const (
	// upstreamTimeout bounds the requests made to an upstream provider while
	// completing a sign-in.
	upstreamTimeout = 20 * time.Second

	// Failed client authentications at the token endpoint, and invalid
	// access tokens at the userinfo endpoint, are limited per client IP.
	// Only failures count, so clients that share an IP address with an
	// attacker, as Amazon Cognito's do, keep working.
	maxClientAuthFailures    = 10
	clientAuthFailureWindow  = 15 * time.Minute
	maxInvalidAccessTokens   = 100
	invalidAccessTokenWindow = 15 * time.Minute
)

// Handler serves the broker's endpoints.
type Handler struct {
	cfg       *config.Config
	providers *provider.Registry
	tokens    *token.Service
	codes     store.AuthCodes
	flows     *flowCookie
	// postFlows keeps sign-ins with providers that POST to the callback.
	postFlows    *flowCookie
	authFailures *middleware.Limiter
	// tokenFailures limits invalid access tokens at the userinfo endpoint.
	tokenFailures *middleware.Limiter
	logger        *slog.Logger

	// debugClient makes the debug pages' requests to the token and userinfo
	// endpoints.
	debugClient *http.Client
}

// Option changes a Handler.
type Option func(*Handler)

// WithHTTPClient makes the debug pages' requests with c.
func WithHTTPClient(c *http.Client) Option {
	return func(h *Handler) { h.debugClient = c }
}

// New returns a Handler. cfg must be valid.
func New(cfg *config.Config, providers *provider.Registry, tokens *token.Service, codes store.AuthCodes, logger *slog.Logger, opts ...Option) (*Handler, error) {
	flows, err := newFlowCookie(cfg.SessionSecret, cfg.SessionSecureCookie, false)
	if err != nil {
		return nil, err
	}
	postFlows, err := newFlowCookie(cfg.SessionSecret, cfg.SessionSecureCookie, true)
	if err != nil {
		return nil, err
	}
	h := &Handler{
		cfg:           cfg,
		providers:     providers,
		tokens:        tokens,
		codes:         codes,
		flows:         flows,
		postFlows:     postFlows,
		authFailures:  middleware.NewLimiter(maxClientAuthFailures, clientAuthFailureWindow),
		tokenFailures: middleware.NewLimiter(maxInvalidAccessTokens, invalidAccessTokenWindow),
		logger:        logger,
		debugClient:   &http.Client{Timeout: 10 * time.Second},
	}
	for _, opt := range opts {
		opt(h)
	}
	return h, nil
}

// flowsFor returns the cookie that keeps sign-ins with p.
func (h *Handler) flowsFor(p *provider.Provider) *flowCookie {
	if p.FormPost() {
		return h.postFlows
	}
	return h.flows
}

// Health handles GET /health.
func (h *Handler) Health(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	_, _ = w.Write([]byte("ok"))
}

type providerContextKey struct{}

// WithProvider resolves the {provider} URL parameter and responds 404 for
// providers that are not configured.
func (h *Handler) WithProvider(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := h.providers.Get(chi.URLParam(r, "provider"))
		if p == nil {
			http.Error(w, "Unknown provider", http.StatusNotFound)
			return
		}
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), providerContextKey{}, p)))
	})
}

// providerFrom returns the provider resolved by WithProvider.
func providerFrom(r *http.Request) *provider.Provider {
	return r.Context().Value(providerContextKey{}).(*provider.Provider)
}

// issuerFor returns the OIDC issuer of the request's provider.
func (h *Handler) issuerFor(r *http.Request) string {
	return h.cfg.ProviderIssuer(providerFrom(r).Name())
}

// writeJSON writes v as a JSON response.
func (h *Handler) writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	if err := json.NewEncoder(w).Encode(v); err != nil {
		h.logger.Error("writing JSON response", "error", err)
	}
}

// renderError shows an error page to the user. It is used when an error
// cannot safely be returned to the client's redirect URI.
func renderError(w http.ResponseWriter, status int, message string) {
	w.Header().Set("Cache-Control", "no-store")
	http.Error(w, message, status)
}
