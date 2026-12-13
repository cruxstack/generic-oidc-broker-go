package mockprovider

import (
	"crypto/rand"
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/cruxstack/generic-oidc-broker/internal/local/jose"
)

// Sign in with Apple's REST API.
// https://developer.apple.com/documentation/signinwithapplerestapi
// https://developer.apple.com/documentation/signinwithapple/incorporating-sign-in-with-apple-into-other-platforms

const (
	appleIssuer = "https://appleid.apple.com"
	// appleMaxSecretLifetime is the longest a client secret may be valid.
	appleMaxSecretLifetime = 15777000
)

// appleEmail returns the address Apple gives the grant's app, and whether
// it is a private relay address.
func appleEmail(g *grant, p Person) (string, bool) {
	if email := p.EmailAt(Apple); email != "" && g.shareEmail {
		return email, false
	}
	return AppleRelayEmail(p, g.app.TeamID), true
}

// appleAuthorizationExtras adds what Apple posts besides the code: the ID
// token when asked for, and the user's name and email on the app's first
// sign-in.
func (s *Server) appleAuthorizationExtras(g *grant, p Person, code string, params url.Values) {
	if strings.Contains(g.responseType, "id_token") {
		if idToken, err := s.appleIDToken(g, p, map[string]any{"c_hash": jose.HalfHash(code)}); err == nil {
			params.Set("id_token", idToken)
		}
	}
	if g.scope == "" {
		return
	}
	seen := g.app.TeamID + "|" + g.app.ClientID + "|" + p.Key
	s.mu.Lock()
	first := !s.state.AppleAuthorized[seen]
	if first {
		if s.state.AppleAuthorized == nil {
			s.state.AppleAuthorized = map[string]bool{}
		}
		s.state.AppleAuthorized[seen] = true
		s.changed()
	}
	s.mu.Unlock()
	if !first {
		return
	}
	user := map[string]any{}
	if hasScope(g.scope, "name") {
		first, last, _ := strings.Cut(p.Name, " ")
		user["name"] = map[string]string{"firstName": first, "lastName": last}
	}
	if hasScope(g.scope, "email") {
		user["email"], _ = appleEmail(g, p)
	}
	encoded, _ := json.Marshal(user)
	params.Set("user", string(encoded))
}

func (s *Server) appleIDToken(g *grant, p Person, extra map[string]any) (string, error) {
	now := time.Now()
	claims := map[string]any{
		"iss":             appleIssuer,
		"aud":             g.app.ClientID,
		"exp":             now.Add(time.Hour).Unix(),
		"iat":             now.Unix(),
		"sub":             AppleSub(p, g.app.TeamID),
		"auth_time":       g.created.Unix(),
		"nonce_supported": true,
	}
	if g.nonce != "" {
		claims["nonce"] = g.nonce
	}
	if hasScope(g.scope, "email") {
		email, private := appleEmail(g, p)
		claims["email"] = email
		// Apple sends these as strings or as booleans; the strings are the
		// harder case for a client.
		claims["email_verified"] = "true"
		claims["is_private_email"] = map[bool]string{true: "true", false: "false"}[private]
	}
	for name, value := range extra {
		claims[name] = value
	}
	return jose.Sign(s.signingKey(), "", claims)
}

// appleClientSecretValid checks an app's client secret: a JWT the app signs
// with its key, valid for at most six months.
func (s *Server) appleClientSecretValid(app App, secret string) bool {
	if app.ClientSecretKeys == nil {
		return false
	}
	claims, err := jose.Verify(secret, app.ClientSecretKeys, time.Now())
	if err != nil {
		return false
	}
	iat, _ := claims["iat"].(float64)
	exp, _ := claims["exp"].(float64)
	return claims["iss"] == app.TeamID &&
		claims["sub"] == app.ClientID &&
		claims["aud"] == appleIssuer &&
		iat > 0 && exp-iat <= appleMaxSecretLifetime
}

func (s *Server) appleToken(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_request"})
		return
	}
	if s.fault(Apple, "token") {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "server_error"})
		return
	}
	switch r.Form.Get("grant_type") {
	case "authorization_code":
	case "refresh_token":
		s.appleRefresh(w, r)
		return
	default:
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "unsupported_grant_type"})
		return
	}

	g, accessToken, rerr := s.redeem(tokenRequest{
		provider: Apple, clientID: r.Form.Get("client_id"), clientSecret: r.Form.Get("client_secret"),
		code: r.Form.Get("code"), redirectURI: r.Form.Get("redirect_uri"), verifier: r.Form.Get("code_verifier"),
	})
	switch {
	case rerr != nil && rerr.client:
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_client"})
		return
	case rerr != nil:
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_grant"})
		return
	}
	refreshToken := "local-apple-refresh-" + rand.Text()
	s.mu.Lock()
	s.tokens[refreshToken] = g
	s.mu.Unlock()
	s.writeAppleTokens(w, g, accessToken, refreshToken)
}

func (s *Server) appleRefresh(w http.ResponseWriter, r *http.Request) {
	app, ok := s.app(Apple, r.Form.Get("client_id"))
	if !ok || !s.clientAuthenticated(Apple, app, r.Form.Get("client_secret")) {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_client"})
		return
	}
	token := r.Form.Get("refresh_token")
	s.mu.Lock()
	g, ok := s.tokens[token]
	s.mu.Unlock()
	if !ok || !strings.HasPrefix(token, "local-apple-refresh-") || g.app.ClientID != app.ClientID {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_grant"})
		return
	}
	accessToken := "local-apple-" + rand.Text()
	s.mu.Lock()
	s.tokens[accessToken] = g
	s.mu.Unlock()
	s.writeAppleTokens(w, g, accessToken, "")
}

func (s *Server) writeAppleTokens(w http.ResponseWriter, g *grant, accessToken, refreshToken string) {
	p, _ := s.person(g.personKey)
	idToken, err := s.appleIDToken(g, p, map[string]any{"at_hash": jose.HalfHash(accessToken)})
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "server_error"})
		return
	}
	resp := map[string]any{"access_token": accessToken, "token_type": "Bearer", "expires_in": 3600, "id_token": idToken}
	if refreshToken != "" {
		resp["refresh_token"] = refreshToken
	}
	writeJSON(w, http.StatusOK, resp)
}

// AppleClientSecret returns a client secret for app, signed with key, as
// an app's server makes one.
func AppleClientSecret(app App, key jose.Key, now time.Time) (string, error) {
	return jose.Sign(key, "", map[string]any{
		"iss": app.TeamID,
		"iat": now.Unix(),
		"exp": now.Add(time.Hour).Unix(),
		"aud": appleIssuer,
		"sub": app.ClientID,
	})
}
