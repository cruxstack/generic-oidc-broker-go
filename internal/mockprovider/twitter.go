package mockprovider

import (
	"net/http"
	"slices"
	"strings"
)

// X OAuth 2.0 with PKCE and the X API v2.
// https://docs.x.com/resources/fundamentals/authentication/oauth-2-0/authorization-code
// https://docs.x.com/x-api/users/get-my-user

func (s *Server) twitterToken(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil || r.Form.Get("grant_type") != "authorization_code" {
		oauthError(w, http.StatusBadRequest, "invalid_request", "Value passed for the grant type was invalid.")
		return
	}
	if s.fault(Twitter, "token") {
		oauthError(w, http.StatusServiceUnavailable, "server_error", "fault switch: token")
		return
	}
	// Confidential clients authenticate with HTTP Basic; public clients
	// send only client_id.
	id, secret := requestCredentials(r)
	if _, _, basic := r.BasicAuth(); !basic {
		secret = ""
	}
	g, accessToken, rerr := s.redeem(tokenRequest{
		provider: Twitter, clientID: id, clientSecret: secret,
		code: r.Form.Get("code"), redirectURI: r.Form.Get("redirect_uri"), verifier: r.Form.Get("code_verifier"),
	})
	switch {
	case rerr != nil && rerr.client:
		oauthError(w, http.StatusUnauthorized, "unauthorized_client", "Missing valid authorization header")
		return
	case rerr != nil:
		oauthError(w, http.StatusBadRequest, "invalid_request", "Value passed for the authorization code was invalid.")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"token_type":   "bearer",
		"expires_in":   7200,
		"access_token": accessToken,
		"scope":        g.scope,
	})
}

func (s *Server) twitterMe(w http.ResponseWriter, r *http.Request) {
	_, _, p, ok := s.session(r, Twitter)
	if !ok {
		w.Header().Set("Content-Type", "application/problem+json")
		writeJSON(w, http.StatusUnauthorized, map[string]any{"title": "Unauthorized", "type": "about:blank", "status": 401, "detail": "Unauthorized"})
		return
	}
	if s.fault(Twitter, "userinfo") {
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{"title": "Service Unavailable", "type": "about:blank", "status": 503, "detail": "fault switch: userinfo"})
		return
	}
	data := map[string]any{"id": TwitterID(p), "name": p.Name, "username": Username(p)}
	if slices.Contains(strings.Split(r.URL.Query().Get("user.fields"), ","), "profile_image_url") {
		data["profile_image_url"] = s.pictureURL(p)
	}
	writeJSON(w, http.StatusOK, map[string]any{"data": data})
}
