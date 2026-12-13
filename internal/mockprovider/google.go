package mockprovider

import (
	"net/http"
	"strings"
	"time"

	"github.com/cruxstack/generic-oidc-broker/internal/local/jose"
)

// googleIssuer is the iss of Google ID tokens.
// https://developers.google.com/identity/openid-connect/openid-connect
const googleIssuer = "https://accounts.google.com"

func (s *Server) googleToken(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil || r.Form.Get("grant_type") != "authorization_code" {
		oauthError(w, http.StatusBadRequest, "unsupported_grant_type", "grant_type must be authorization_code")
		return
	}
	if s.fault(Google, "token") {
		oauthError(w, http.StatusInternalServerError, "internal_failure", "fault switch: token")
		return
	}
	id, secret := requestCredentials(r)
	g, accessToken, rerr := s.redeem(tokenRequest{
		provider: Google, clientID: id, clientSecret: secret,
		code: r.Form.Get("code"), redirectURI: r.Form.Get("redirect_uri"), verifier: r.Form.Get("code_verifier"),
	})
	if rerr != nil {
		if rerr.client {
			oauthError(w, http.StatusUnauthorized, "invalid_client", rerr.description)
		} else {
			oauthError(w, http.StatusBadRequest, "invalid_grant", rerr.description)
		}
		return
	}
	p, _ := s.person(g.personKey)
	resp := map[string]any{
		"access_token": accessToken,
		"expires_in":   3599,
		"scope":        g.scope,
		"token_type":   "Bearer",
	}
	if hasScope(g.scope, "openid") {
		now := time.Now()
		claims := s.googleClaims(g, p)
		claims["iss"] = googleIssuer
		claims["azp"] = g.app.ClientID
		claims["aud"] = g.app.ClientID
		claims["at_hash"] = jose.HalfHash(accessToken)
		claims["iat"] = now.Unix()
		claims["exp"] = now.Add(time.Hour).Unix()
		if g.nonce != "" {
			claims["nonce"] = g.nonce
		}
		idToken, err := jose.Sign(s.signingKey(), "JWT", claims)
		if err != nil {
			oauthError(w, http.StatusInternalServerError, "internal_failure", err.Error())
			return
		}
		resp["id_token"] = idToken
	}
	writeJSON(w, http.StatusOK, resp)
}

// googleClaims are a person's claims for the grant's scopes.
func (s *Server) googleClaims(g *grant, p Person) map[string]any {
	claims := map[string]any{"sub": GoogleSub(p)}
	if hasScope(g.scope, "profile") {
		claims["name"] = p.Name
		claims["picture"] = s.pictureURL(p)
		given, family, _ := strings.Cut(p.Name, " ")
		claims["given_name"] = given
		if family != "" {
			claims["family_name"] = family
		}
	}
	if email := p.EmailAt(Google); email != "" && hasScope(g.scope, "email") {
		claims["email"] = email
		claims["email_verified"] = p.emailVerified()
	}
	return claims
}

func (s *Server) googleUserinfo(w http.ResponseWriter, r *http.Request) {
	_, g, p, ok := s.session(r, Google)
	if !ok {
		w.Header().Set("WWW-Authenticate", `Bearer error="invalid_token"`)
		writeJSON(w, http.StatusUnauthorized, map[string]any{"error": "invalid_request", "error_description": "Invalid Credentials"})
		return
	}
	if s.fault(Google, "userinfo") {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "internal_failure"})
		return
	}
	writeJSON(w, http.StatusOK, s.googleClaims(g, p))
}

func oauthError(w http.ResponseWriter, status int, code, description string) {
	body := map[string]string{"error": code}
	if description != "" {
		body["error_description"] = description
	}
	writeJSON(w, status, body)
}
