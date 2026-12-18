package handler

import (
	"context"
	"crypto/rand"
	"fmt"
	"net/http"
	"net/url"

	"github.com/cruxstack/generic-oidc-broker/internal/store"
	"github.com/cruxstack/generic-oidc-broker/internal/token"
)

// maxCallbackBytes bounds the body of a callback that a provider POSTs.
const maxCallbackBytes = 16 << 10

// Callback handles /auth/{provider}/callback, where the provider returns the
// user after sign-in, and completes the client's authorization request.
// Providers redirect there, or with response_mode=form_post POST a form.
func (h *Handler) Callback(w http.ResponseWriter, r *http.Request) {
	p := providerFrom(r)
	query := r.URL.Query()
	if r.Method == http.MethodPost {
		if !p.FormPost() {
			w.Header().Set("Allow", http.MethodGet)
			renderError(w, http.StatusMethodNotAllowed, "This identity provider does not return users with POST.")
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, maxCallbackBytes)
		if err := r.ParseForm(); err != nil {
			renderError(w, http.StatusBadRequest, "The identity provider's response could not be read. Return to the application and try again.")
			return
		}
		query = r.PostForm
	}
	const expired = "This sign-in has expired or was started in another browser. Return to the application and try again."

	state := query.Get("state")
	req, ok, err := h.flowsFor(p).take(w, r, state)
	if err != nil {
		h.logger.Warn("clearing sign-in cookie", "error", err)
	}
	if !ok {
		renderError(w, http.StatusBadRequest, expired)
		return
	}
	// take removes the sign-in from the browser's cookie, but a copy of the
	// old cookie would still hold it.
	unused, err := h.codes.UseState(r.Context(), state, flowTTL)
	if err != nil {
		h.logger.Error("recording sign-in state", "error", err)
		renderError(w, http.StatusInternalServerError, "Could not complete sign-in. Return to the application and try again.")
		return
	}
	if !unused {
		renderError(w, http.StatusBadRequest, expired)
		return
	}
	if req.Provider != p.Name() {
		renderError(w, http.StatusBadRequest, "This sign-in was started with a different identity provider.")
		return
	}
	// The client may have been reconfigured since the sign-in started.
	if client, ok := h.cfg.Client(req.ClientID); !ok || !client.AllowsRedirectURI(req.RedirectURI) {
		renderError(w, http.StatusBadRequest, "The application is no longer allowed to use this redirect URI.")
		return
	}

	reply := authorizationReply{
		redirectURI: req.RedirectURI,
		state:       req.State,
		issuer:      h.cfg.ProviderIssuer(req.Provider),
		fragment:    req.ResponseType.IDToken,
	}

	if providerErr := query.Get("error"); providerErr != "" {
		h.logger.Info("sign-in did not complete at the provider", "provider", p.Name(), "app", req.App, "error", providerErr)
		reply.sendError(w, r, clientErrorFor(providerErr), "sign-in with the identity provider did not complete")
		return
	}
	code := query.Get("code")
	if code == "" {
		h.logger.Warn("provider returned no authorization code", "provider", p.Name(), "app", req.App)
		reply.sendError(w, r, "server_error", "could not sign in with the identity provider")
		return
	}

	// The provider's apps may have been reconfigured since the sign-in
	// started. Only the app that started it can redeem the provider's code.
	app := p.App(req.App)
	if app == nil {
		h.logger.Error("sign-in was started with an app that is no longer configured", "provider", p.Name(), "app", req.App)
		reply.sendError(w, r, "server_error", "could not sign in with the identity provider")
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), upstreamTimeout)
	defer cancel()
	identity, err := app.Authenticate(ctx, code, req.ProviderVerifier, query)
	if err != nil {
		h.logger.Error("provider sign-in failed", "provider", p.Name(), "app", app.Name(), "error", err)
		reply.sendError(w, r, "server_error", "could not sign in with the identity provider")
		return
	}

	params, err := h.authorizationResponse(r.Context(), req, identity)
	if err != nil {
		h.logger.Error("issuing authorization response", "provider", p.Name(), "error", err)
		reply.sendError(w, r, "server_error", "could not complete sign-in")
		return
	}
	reply.send(w, r, params)
}

// authorizationResponse issues the authorization code and/or ID token that
// req asked for.
func (h *Handler) authorizationResponse(ctx context.Context, req authorizationRequest, identity token.Identity) (url.Values, error) {
	issuer := h.cfg.ProviderIssuer(req.Provider)
	params := url.Values{}

	var code string
	if req.ResponseType.Code {
		code = rand.Text()
		err := h.codes.Save(ctx, code, store.AuthCode{
			ClientID:      req.ClientID,
			RedirectURI:   req.RedirectURI,
			Issuer:        issuer,
			Scope:         req.Scope,
			Nonce:         req.Nonce,
			CodeChallenge: req.CodeChallenge,
			Identity:      identity.ForScope(req.Scope),
		})
		if err != nil {
			return nil, fmt.Errorf("saving authorization code: %w", err)
		}
		params.Set("code", code)
	}

	if req.ResponseType.IDToken {
		idToken, err := h.tokens.SignIDToken(token.IDToken{
			Issuer:   issuer,
			ClientID: req.ClientID,
			Scope:    req.Scope,
			Identity: identity,
			Nonce:    req.Nonce,
			Code:     code,
		})
		if err != nil {
			return nil, err
		}
		params.Set("id_token", idToken)
	}
	return params, nil
}

// clientErrorFor maps a provider's authorization error to the error code
// returned to the client. Other provider errors are the broker's problem,
// not the client's, so they become server_error.
func clientErrorFor(providerErr string) string {
	switch providerErr {
	case "user_cancelled_authorize": // Apple's access_denied
		return "access_denied"
	case "access_denied", "temporarily_unavailable",
		// A provider's answers to the client's prompt=none (OIDC Core §3.1.2.6).
		"interaction_required", "login_required", "account_selection_required", "consent_required":
		return providerErr
	default:
		return "server_error"
	}
}
