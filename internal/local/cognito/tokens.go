package cognito

import (
	"crypto/rand"
	"maps"
	"strconv"
	"strings"
	"time"

	"github.com/lestrrat-go/jwx/v4/jwk"

	"github.com/cruxstack/generic-oidc-broker/internal/local/jose"
)

// tokens are what a sign-in or refresh issues.
type tokens struct {
	IDToken      string
	AccessToken  string
	RefreshToken string
	ExpiresIn    int
}

// issueRequest describes tokens to issue.
type issueRequest struct {
	user   *User
	client *client
	scope  string
	nonce  string
	// oauth marks tokens issued by the OAuth endpoints, whose ID token has
	// an at_hash.
	oauth bool
	// issuedAt backdates the tokens. It defaults to now.
	issuedAt time.Time
}

// startSession issues tokens and a refresh token for a new sign-in. e.mu
// must be held.
func (e *Emulator) startSession(req issueRequest) (tokens, error) {
	if !req.user.Enabled {
		return tokens{}, apiErr("NotAuthorizedException", "User is disabled.")
	}
	if req.issuedAt.IsZero() {
		req.issuedAt = e.now()
	}
	_, _, refreshTTL := req.client.lifetimes()
	s := &session{
		Username:  req.user.Username,
		ClientID:  req.client.ClientID,
		Scope:     req.scope,
		AuthTime:  req.issuedAt.Unix(),
		OriginJTI: newUUID(),
		Expires:   e.now().Add(refreshTTL).Unix(),
		OAuth:     req.oauth,
	}
	refreshToken := strings.ToLower(rand.Text()) + "." + rand.Text() + rand.Text()
	sessions := req.client.pool.data.Sessions
	for hash, old := range sessions {
		if old.Expires < e.now().Unix() {
			delete(sessions, hash)
		}
	}
	sessions[tokenHash(refreshToken)] = s
	t, err := e.sign(req, s)
	if err != nil {
		return tokens{}, err
	}
	t.RefreshToken = refreshToken
	e.save()
	return t, nil
}

// refresh checks InitiateAuth's secret hash against the session user. Other
// endpoints authenticate the client directly and pass nil. e.mu must be held.
func (e *Emulator) refresh(c *client, refreshToken string, secretHash *string) (tokens, error) {
	p := c.pool
	s, ok := p.data.Sessions[tokenHash(refreshToken)]
	if !ok || s.ClientID != c.ClientID {
		return tokens{}, apiErr("NotAuthorizedException", "Invalid Refresh Token")
	}
	if s.Expires < e.now().Unix() {
		return tokens{}, apiErr("NotAuthorizedException", "Refresh Token has expired")
	}
	u := p.findUser(s.Username)
	switch {
	case u == nil:
		return tokens{}, apiErr("NotAuthorizedException", "Invalid Refresh Token")
	case !u.Enabled:
		return tokens{}, apiErr("NotAuthorizedException", "User is disabled.")
	case p.revoked(s.OriginJTI):
		return tokens{}, apiErr("NotAuthorizedException", "Refresh Token has been revoked")
	}
	if secretHash != nil {
		username := u.Username
		if p.usernameIsEmail() {
			username = u.Attributes["sub"]
		}
		if err := checkSecretHash(c, username, *secretHash); err != nil {
			return tokens{}, err
		}
	}
	return e.sign(issueRequest{user: u, client: c, scope: s.Scope, oauth: s.OAuth, issuedAt: e.now()}, s)
}

// revoked reports whether a session's tokens were revoked.
func (p *pool) revoked(originJTI string) bool {
	_, ok := p.data.RevokedOrigins[originJTI]
	return ok
}

// revokeSession revokes the session of a refresh token and every token
// issued from it. Revocations are kept until those tokens have expired.
func (p *pool) revokeSession(hash string, now time.Time) {
	if s, ok := p.data.Sessions[hash]; ok {
		p.data.RevokedOrigins[s.OriginJTI] = now.Add(maxTokenLifetime).Unix()
		delete(p.data.Sessions, hash)
	}
	for jti, until := range p.data.RevokedOrigins {
		if until < now.Unix() {
			delete(p.data.RevokedOrigins, jti)
		}
	}
}

// maxTokenLifetime is the longest an ID or access token can be valid.
const maxTokenLifetime = 24 * time.Hour

// revokeUser revokes every session of u.
func (p *pool) revokeUser(u *User, now time.Time) {
	for hash, s := range p.data.Sessions {
		if p.sameName(s.Username, u.Username) {
			p.revokeSession(hash, now)
		}
	}
}

// sign signs ID and access tokens for a session.
func (e *Emulator) sign(req issueRequest, s *session) (tokens, error) {
	p := req.client.pool
	idTTL, accessTTL, _ := req.client.lifetimes()
	iat := req.issuedAt.Unix()
	shared := map[string]any{
		"sub":        req.user.Attributes["sub"],
		"iss":        p.issuer,
		"origin_jti": s.OriginJTI,
		"event_id":   newUUID(),
		"auth_time":  s.AuthTime,
		"iat":        iat,
	}
	if groups := p.groups(req.user); len(groups) > 0 {
		shared["cognito:groups"] = groups
	}

	access := maps.Clone(shared)
	maps.Copy(access, map[string]any{
		"version":   2,
		"client_id": req.client.ClientID,
		"token_use": "access",
		"scope":     req.scope,
		"exp":       req.issuedAt.Add(accessTTL).Unix(),
		"jti":       newUUID(),
		"username":  req.user.Username,
	})
	accessToken, err := jose.Sign(p.accessKey, "", access)
	if err != nil {
		return tokens{}, err
	}
	t := tokens{AccessToken: accessToken, ExpiresIn: int(accessTTL.Seconds())}

	// The OAuth endpoints issue an ID token only for the openid scope.
	if req.oauth && !hasScope(req.scope, "openid") {
		return t, nil
	}
	id := maps.Clone(shared)
	for name, value := range req.user.Attributes {
		switch name {
		case "sub", "identities":
		case "email_verified", "phone_number_verified":
			id[name] = value == "true"
		default:
			id[name] = value
		}
	}
	maps.Copy(id, map[string]any{
		"aud":              req.client.ClientID,
		"token_use":        "id",
		"cognito:username": req.user.Username,
		"exp":              req.issuedAt.Add(idTTL).Unix(),
		"jti":              newUUID(),
	})
	if identities := req.user.identities(); identities != nil {
		id["identities"] = identities
	}
	if req.nonce != "" {
		id["nonce"] = req.nonce
	}
	if req.oauth {
		id["at_hash"] = jose.HalfHash(accessToken)
	}
	t.IDToken, err = jose.Sign(p.idKey, "", id)
	return t, err
}

// accessToken is a verified access token.
type accessToken struct {
	pool   *pool
	user   *User
	claims map[string]any
	scope  string
}

// verifyAccessToken returns the user of a valid, unrevoked access token.
// e.mu must be held.
func (e *Emulator) verifyAccessToken(raw string) (*accessToken, error) {
	invalid := apiErr("NotAuthorizedException", "Invalid Access Token")
	for _, p := range e.pools {
		set, err := jose.KeySet(p.accessKey)
		if err != nil {
			return nil, err
		}
		claims, err := jose.Verify(raw, set, e.now())
		if err != nil {
			continue
		}
		if claims["iss"] != p.issuer || claims["token_use"] != "access" {
			return nil, invalid
		}
		username, _ := claims["username"].(string)
		u := p.findUser(username)
		if u == nil || u.Attributes["sub"] != claims["sub"] {
			return nil, invalid
		}
		if !u.Enabled {
			return nil, apiErr("NotAuthorizedException", "User is disabled.")
		}
		if origin, _ := claims["origin_jti"].(string); p.revoked(origin) {
			return nil, apiErr("NotAuthorizedException", "Access Token has been revoked")
		}
		scope, _ := claims["scope"].(string)
		return &accessToken{pool: p, user: u, claims: claims, scope: scope}, nil
	}
	return nil, invalid
}

// requireAdminScope checks that an access token may call the API as its
// user.
func (t *accessToken) requireAdminScope() error {
	if !hasScope(t.scope, adminScope) {
		return apiErr("NotAuthorizedException", "Access Token does not have required scopes")
	}
	return nil
}

// JWKS returns a pool's public keys.
func (e *Emulator) JWKS(poolID string) (jwk.Set, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	p, err := e.pool(poolID)
	if err != nil {
		return nil, err
	}
	return jose.KeySet(p.idKey, p.accessKey)
}

func hasScope(scopes, scope string) bool {
	for s := range strings.FieldsSeq(scopes) {
		if s == scope {
			return true
		}
	}
	return false
}

func boolString(b bool) string {
	return strconv.FormatBool(b)
}

func formatInt(n int64) string {
	return strconv.FormatInt(n, 10)
}
