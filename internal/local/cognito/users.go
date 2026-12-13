package cognito

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"slices"
	"strings"
	"time"
)

// User statuses.
const (
	StatusConfirmed   = "CONFIRMED"
	StatusUnconfirmed = "UNCONFIRMED"
	StatusExternal    = "EXTERNAL_PROVIDER"
)

// User is a user in a pool. Attribute values are strings, as in Cognito.
type User struct {
	Username   string            `json:"username"`
	Status     string            `json:"status"`
	Enabled    bool              `json:"enabled"`
	Created    time.Time         `json:"created"`
	Modified   time.Time         `json:"modified"`
	Attributes map[string]string `json:"attributes"`
	// Pending holds attribute values that apply once verified.
	Pending map[string]string `json:"pending,omitempty"`
}

// session is a refresh token's sign-in.
type session struct {
	Username  string `json:"username"`
	ClientID  string `json:"client_id"`
	Scope     string `json:"scope"`
	AuthTime  int64  `json:"auth_time"`
	OriginJTI string `json:"origin_jti"`
	Expires   int64  `json:"expires"`
	// OAuth marks a session started at the token endpoint.
	OAuth bool `json:"oauth,omitempty"`
}

// poolData is what a pool keeps between restarts.
type poolData struct {
	Users []*User `json:"users"`
	// Sessions are keyed by the SHA-256 hash of their refresh token.
	Sessions map[string]*session `json:"sessions"`
	// RevokedOrigins holds the origin_jti of revoked sessions, until their
	// tokens would have expired anyway.
	RevokedOrigins map[string]int64 `json:"revoked_origins"`
}

func (d *poolData) init() {
	if d.Sessions == nil {
		d.Sessions = map[string]*session{}
	}
	if d.RevokedOrigins == nil {
		d.RevokedOrigins = map[string]int64{}
	}
}

func tokenHash(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

// newUUID returns a random version 4 UUID, the form of a Cognito sub.
func newUUID() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	b[6] = b[6]&0x0f | 0x40
	b[8] = b[8]&0x3f | 0x80
	h := hex.EncodeToString(b[:])
	return h[:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:]
}

// sameName compares usernames as the pool does.
func (p *pool) sameName(a, b string) bool {
	if p.cfg.CaseSensitive {
		return a == b
	}
	return strings.EqualFold(a, b)
}

// findUser returns the user with name as username or, in a pool where
// people sign in with their email address, a native user with name as
// email address. e.mu must be held.
func (p *pool) findUser(name string) *User {
	if name == "" {
		return nil
	}
	for _, u := range p.data.Users {
		if p.sameName(u.Username, name) {
			return u
		}
	}
	if p.usernameIsEmail() {
		for _, u := range p.data.Users {
			if u.Status != StatusExternal && strings.EqualFold(u.Attributes["email"], name) {
				return u
			}
		}
	}
	return nil
}

func (p *pool) requireUser(name string) (*User, error) {
	if u := p.findUser(name); u != nil {
		return u, nil
	}
	return nil, apiErr("UserNotFoundException", "User does not exist.")
}

// createNativeUser adds a user who signs in with the pool itself.
func (p *pool) createNativeUser(username string, attrs map[string]string, status string, now time.Time) (*User, error) {
	if p.usernameIsEmail() {
		if !strings.Contains(username, "@") {
			return nil, apiErr("InvalidParameterException", "Username should be an email.")
		}
		if attrs["email"] == "" {
			attrs["email"] = username
		}
	}
	email := attrs["email"]
	if p.findUser(username) != nil || email != "" && p.usernameIsEmail() && p.findUser(email) != nil {
		return nil, apiErr("UsernameExistsException", "An account with the given email already exists.")
	}
	sub := newUUID()
	if p.usernameIsEmail() {
		username = sub
	} else if !p.cfg.CaseSensitive {
		username = strings.ToLower(username)
	}
	attrs["sub"] = sub
	if email != "" && attrs["email_verified"] == "" {
		attrs["email_verified"] = "false"
	}
	u := &User{Username: username, Status: status, Enabled: true, Created: now, Modified: now, Attributes: attrs}
	p.data.Users = append(p.data.Users, u)
	return u, nil
}

// identity is a federated user's link to their provider, as kept in the
// identities attribute.
type identity struct {
	UserID       string  `json:"userId"`
	ProviderName string  `json:"providerName"`
	ProviderType string  `json:"providerType"`
	Issuer       *string `json:"issuer"`
	Primary      bool    `json:"primary"`
	DateCreated  int64   `json:"dateCreated"`
}

// federatedUsername is the username Cognito gives a federated user:
// "<ProviderName>_<provider's ID>", lowercased in a case-insensitive pool.
func (p *pool) federatedUsername(providerName, userID string) string {
	username := providerName + "_" + userID
	if !p.cfg.CaseSensitive {
		username = strings.ToLower(username)
	}
	return username
}

// upsertFederatedUser creates the user for a provider identity at first
// sign-in, and otherwise overwrites its mapped attributes, as Cognito does.
// Profiles are never linked.
func (p *pool) upsertFederatedUser(idp IdentityProvider, userID string, attrs map[string]string, now time.Time) (*User, bool) {
	username := p.federatedUsername(idp.Name, userID)
	if u := p.findUser(username); u != nil {
		for name, value := range attrs {
			u.Attributes[name] = value
		}
		u.Modified = now
		return u, false
	}
	identities, _ := json.Marshal([]identity{{
		UserID: userID, ProviderName: idp.Name, ProviderType: idp.Type, Primary: true, DateCreated: now.UnixMilli(),
	}})
	attrs["sub"] = newUUID()
	attrs["identities"] = string(identities)
	u := &User{Username: username, Status: StatusExternal, Enabled: true, Created: now, Modified: now, Attributes: attrs}
	p.data.Users = append(p.data.Users, u)
	return u, true
}

// identities returns a federated user's identities in their token form,
// where every value is a string.
func (u *User) identities() []map[string]any {
	var ids []identity
	if json.Unmarshal([]byte(u.Attributes["identities"]), &ids) != nil {
		return nil
	}
	var out []map[string]any
	for _, id := range ids {
		var issuer any
		if id.Issuer != nil {
			issuer = *id.Issuer
		}
		out = append(out, map[string]any{
			"userId": id.UserID, "providerName": id.ProviderName, "providerType": id.ProviderType,
			"issuer": issuer, "primary": boolString(id.Primary), "dateCreated": formatInt(id.DateCreated),
		})
	}
	return out
}

// groups returns the user's groups: a federated user is in the group
// Cognito makes for their provider.
func (p *pool) groups(u *User) []string {
	var groups []string
	for _, id := range u.identities() {
		groups = append(groups, p.cfg.ID+"_"+id["providerName"].(string))
	}
	return groups
}

// attributeType is a Cognito AttributeType.
type attributeType struct {
	Name  string `json:"Name"`
	Value string `json:"Value"`
}

// userType is a Cognito UserType.
type userType struct {
	Username             string          `json:"Username"`
	Attributes           []attributeType `json:"Attributes"`
	UserCreateDate       float64         `json:"UserCreateDate"`
	UserLastModifiedDate float64         `json:"UserLastModifiedDate"`
	Enabled              bool            `json:"Enabled"`
	UserStatus           string          `json:"UserStatus"`
}

func (u *User) attributeList(names []string) []attributeType {
	keys := make([]string, 0, len(u.Attributes))
	for name := range u.Attributes {
		if len(names) == 0 || slices.Contains(names, name) {
			keys = append(keys, name)
		}
	}
	slices.Sort(keys)
	list := make([]attributeType, 0, len(keys))
	for _, name := range keys {
		list = append(list, attributeType{Name: name, Value: u.Attributes[name]})
	}
	return list
}

func (u *User) userType(names []string) userType {
	return userType{
		Username:             u.Username,
		Attributes:           u.attributeList(names),
		UserCreateDate:       epochSeconds(u.Created),
		UserLastModifiedDate: epochSeconds(u.Modified),
		Enabled:              u.Enabled,
		UserStatus:           u.Status,
	}
}

func epochSeconds(t time.Time) float64 {
	return float64(t.UnixMilli()) / 1000
}
