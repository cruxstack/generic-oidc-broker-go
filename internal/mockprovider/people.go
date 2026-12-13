package mockprovider

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"math/big"
	"regexp"
	"strings"
)

// Person is someone who can sign in at the stand-ins. A person's ID at each
// provider follows from their key, so it is the same after a restart and on
// every machine.
type Person struct {
	Key   string `json:"key"`
	Name  string `json:"name"`
	Email string `json:"email,omitempty"`
	// EmailVerified is reported by providers that report it. It defaults to
	// true.
	EmailVerified *bool `json:"email_verified,omitempty"`
	// Emails overrides Email at a provider, by provider name. An empty value
	// means the person has no email address there.
	Emails map[string]string `json:"emails,omitempty"`
	// ID replaces the derived ID at providers that give a person one ID for
	// every app (Google, X and GitHub).
	ID string `json:"id,omitempty"`
	// Username is the X and GitHub handle. It defaults to the key.
	Username string `json:"username,omitempty"`
	// Picture is the profile picture URL. It defaults to a picture the
	// stand-ins serve.
	Picture string `json:"picture,omitempty"`
}

var (
	personKeyPattern = regexp.MustCompile(`^[A-Za-z0-9._-]{1,64}$`)
	nonHandleChars   = regexp.MustCompile(`[^A-Za-z0-9_]`)
)

// EmailAt returns the person's email address at provider, or "".
func (p Person) EmailAt(provider string) string {
	if email, ok := p.Emails[provider]; ok {
		return email
	}
	return p.Email
}

func (p Person) emailVerified() bool {
	return p.EmailVerified == nil || *p.EmailVerified
}

func digest(parts ...string) []byte {
	sum := sha256.Sum256([]byte(strings.Join(parts, "|")))
	return sum[:]
}

// digits returns a decimal ID of length n. It starts with 1, since a
// leading zero would not survive a client that reads the ID as a number.
func digits(n int, parts ...string) string {
	number := new(big.Int).SetBytes(digest(parts...)).String()
	return "1" + number[:n-1]
}

// GoogleSub is the person's Google ID, the same for every client.
func GoogleSub(p Person) string {
	if p.ID != "" {
		return p.ID
	}
	return digits(21, "google", p.Key)
}

// TwitterID is the person's X user ID.
func TwitterID(p Person) string {
	if p.ID != "" {
		return p.ID
	}
	return digits(19, "twitter", p.Key)
}

// GitHubID is the person's numeric GitHub user ID.
func GitHubID(p Person) string {
	if p.ID != "" {
		return p.ID
	}
	return digits(8, "github", p.Key)
}

// Username is the person's X and GitHub handle.
func Username(p Person) string {
	if p.Username != "" {
		return p.Username
	}
	name := nonHandleChars.ReplaceAllString(p.Key, "_")
	return name[:min(len(name), 15)]
}

// FacebookID is the person's app-scoped ID, different in every app.
func FacebookID(p Person, appID string) string {
	return digits(16, "facebook-app", appID, p.Key)
}

// FacebookBusinessToken is the person's token_for_business: the same in
// every app of one business and different between businesses.
func FacebookBusinessToken(p Person, business string) string {
	encoded := new(big.Int).SetBytes(digest("facebook-business", business, p.Key)).Text(62)
	return "Ab" + fmt.Sprintf("%038s", encoded)[:38]
}

// AppleSub is the person's Apple user ID, the same for every app of one
// developer team.
func AppleSub(p Person, teamID string) string {
	return "00" + digits(4, "apple-a", teamID, p.Key) + "." +
		hex.EncodeToString(digest("apple", teamID, p.Key))[:32] + "." +
		digits(4, "apple-b", teamID, p.Key)
}

// AppleRelayEmail is the private relay address Apple gives a team for a
// person who hides their email address.
func AppleRelayEmail(p Person, teamID string) string {
	return hex.EncodeToString(digest("apple-relay", teamID, p.Key))[:10] + "@privaterelay.appleid.com"
}

// Description is a person with their ID at each provider and app.
type Description struct {
	Person
	IDs map[string]any `json:"ids"`
}

// Describe returns p with their ID at each provider and registered app.
func (s *Server) Describe(p Person) Description {
	facebook := map[string]any{}
	for _, app := range s.apps[Facebook] {
		facebook[app.Name] = map[string]string{
			"id":                 FacebookID(p, app.ClientID),
			"token_for_business": FacebookBusinessToken(p, app.Business),
		}
	}
	apple := map[string]any{}
	for _, app := range s.apps[Apple] {
		apple[app.Name] = map[string]string{"sub": AppleSub(p, app.TeamID), "relay_email": AppleRelayEmail(p, app.TeamID)}
	}
	return Description{Person: p, IDs: map[string]any{
		Google:   map[string]string{"sub": GoogleSub(p)},
		Twitter:  map[string]string{"id": TwitterID(p), "username": Username(p)},
		GitHub:   map[string]string{"id": GitHubID(p), "login": Username(p)},
		Facebook: facebook,
		Apple:    apple,
	}}
}
