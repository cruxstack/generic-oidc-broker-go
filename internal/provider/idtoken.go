package provider

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"sync"
	"time"

	"github.com/lestrrat-go/jwx/v4/jwk"
	"github.com/lestrrat-go/jwx/v4/jws"
	"github.com/lestrrat-go/jwx/v4/jwt"
)

const (
	// keysMaxAge is how long a provider's signing keys are used before they
	// are fetched again.
	keysMaxAge = 24 * time.Hour
	// keysRetryInterval bounds how often keys are fetched early: for a token
	// signed with an unknown key, or after a failed fetch.
	keysRetryInterval = time.Minute
	// idTokenSkew is the clock difference allowed when checking an ID
	// token's times.
	idTokenSkew = time.Minute
)

// idTokenKeys fetches and caches the keys that sign a provider's ID tokens.
type idTokenKeys struct {
	url    string
	client *http.Client
	now    func() time.Time

	mu        sync.Mutex
	set       jwk.Set
	fetched   time.Time
	attempted time.Time
}

func newIDTokenKeys(url string, client *http.Client) *idTokenKeys {
	return &idTokenKeys{url: url, client: client, now: time.Now}
}

// get returns the keys, fetching them when there are none, they are old,
// or refresh asks for it. A failed fetch keeps the keys it has. fetched
// reports whether the keys were just fetched.
func (k *idTokenKeys) get(ctx context.Context, refresh bool) (set jwk.Set, fetched bool, err error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	now := k.now()
	stale := refresh || now.Sub(k.fetched) > keysMaxAge
	if k.set != nil && (!stale || now.Sub(k.attempted) < keysRetryInterval) {
		return k.set, false, nil
	}

	k.attempted = now
	var raw json.RawMessage
	err = getJSON(ctx, k.client, k.url, nil, &raw)
	if err == nil {
		set, err = jwk.Parse(raw)
	}
	if err != nil {
		if k.set != nil {
			return k.set, false, nil
		}
		return nil, false, fmt.Errorf("fetching ID token signing keys: %w", err)
	}
	k.set, k.fetched = set, now
	return set, true, nil
}

// verify checks an ID token's signature, issuer, audience and times, and
// that it carries nonce, and returns the token.
func (k *idTokenKeys) verify(ctx context.Context, raw, issuer, audience, nonce string) (jwt.Token, error) {
	set, fetched, err := k.get(ctx, false)
	if err != nil {
		return nil, err
	}
	tok, err := k.parse(raw, set, issuer, audience)
	if err != nil && !fetched {
		// The provider may have rotated its keys since they were fetched.
		if set, fetched, _ = k.get(ctx, true); fetched {
			tok, err = k.parse(raw, set, issuer, audience)
		}
	}
	if err != nil {
		return nil, fmt.Errorf("verifying ID token: %w", err)
	}
	got, _ := jwt.Get[string](tok, "nonce")
	if subtle.ConstantTimeCompare([]byte(got), []byte(nonce)) != 1 {
		return nil, errors.New("verifying ID token: its nonce is not the sign-in's")
	}
	return tok, nil
}

func (k *idTokenKeys) parse(raw string, set jwk.Set, issuer, audience string) (jwt.Token, error) {
	return jwt.Parse([]byte(raw),
		jwt.WithKeySet(set, jws.WithInferAlgorithmFromKey(true)),
		jwt.WithIssuer(issuer),
		jwt.WithAudience(audience),
		jwt.WithRequiredClaim(jwt.SubjectKey),
		jwt.WithRequiredClaim(jwt.ExpirationKey),
		jwt.WithClock(jwt.ClockFunc(k.now)),
		jwt.WithAcceptableSkew(idTokenSkew),
	)
}
