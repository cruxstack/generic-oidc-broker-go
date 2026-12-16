package cognito

import (
	"cmp"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"
)

// Users returns a copy of a pool's users.
func (e *Emulator) Users(poolID string) ([]User, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	p, err := e.pool(poolID)
	if err != nil {
		return nil, err
	}
	users := make([]User, 0, len(p.data.Users))
	for _, u := range p.data.Users {
		user := *u
		user.Attributes = maps.Clone(u.Attributes)
		user.Pending = maps.Clone(u.Pending)
		users = append(users, user)
	}
	return users, nil
}

// MintRequest asks for tokens without a sign-in.
type MintRequest struct {
	PoolID   string `json:"pool_id"`
	ClientID string `json:"client_id"`
	Email    string `json:"email"`
	// Scope defaults to every scope the client may request.
	Scope string `json:"scope"`
	// IssuedAt backdates the tokens, to test expiry.
	IssuedAt time.Time `json:"issued_at"`
}

// Minted is a minted session.
type Minted struct {
	Username     string `json:"username"`
	IDToken      string `json:"id_token"`
	AccessToken  string `json:"access_token"`
	RefreshToken string `json:"refresh_token"`
	ExpiresIn    int    `json:"expires_in"`
}

// Mint signs in the native user with an email address, creating a
// confirmed user when there is none, and returns their tokens.
func (e *Emulator) Mint(req MintRequest) (Minted, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if req.Email == "" || !strings.Contains(req.Email, "@") {
		return Minted{}, fmt.Errorf("email is required")
	}
	var c *client
	if req.ClientID != "" {
		var err error
		if c, err = e.client(req.ClientID); err != nil {
			return Minted{}, err
		}
	} else {
		p, err := e.pool(cmp.Or(req.PoolID, e.pools[0].cfg.ID))
		if err != nil {
			return Minted{}, err
		}
		c = e.clients[p.cfg.Clients[0].ClientID]
	}
	if req.PoolID != "" && req.PoolID != c.pool.cfg.ID {
		return Minted{}, fmt.Errorf("client %s is not in pool %s", c.ClientID, req.PoolID)
	}
	p := c.pool

	u := p.findUser(req.Email)
	if u != nil && u.Status == StatusExternal {
		u = nil
	}
	if u == nil {
		var err error
		attrs := map[string]string{"email": req.Email, "email_verified": "true"}
		if u, err = p.createNativeUser(req.Email, attrs, StatusConfirmed, e.now()); err != nil {
			return Minted{}, err
		}
	}
	scope := req.Scope
	if scope == "" {
		scope = strings.Join(c.scopes(), " ")
	}
	for s := range strings.FieldsSeq(scope) {
		if !slices.Contains(c.scopes(), s) {
			return Minted{}, fmt.Errorf("client %s may not have scope %s", c.ClientID, s)
		}
	}
	t, err := e.startSession(issueRequest{user: u, client: c, scope: scope, oauth: hasScope(scope, "openid"), issuedAt: req.IssuedAt})
	if err != nil {
		return Minted{}, err
	}
	e.logger.Info("session minted", "pool", p.cfg.ID, "username", u.Username)
	return Minted{Username: u.Username, IDToken: t.IDToken, AccessToken: t.AccessToken, RefreshToken: t.RefreshToken, ExpiresIn: t.ExpiresIn}, nil
}
