// Package jose signs and verifies the JWTs the local stand-ins exchange.
package jose

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/lestrrat-go/jwx/v4/jwa"
	"github.com/lestrrat-go/jwx/v4/jwk"
	"github.com/lestrrat-go/jwx/v4/jws"
)

// Key is a signing key and its key ID.
type Key struct {
	ID     string
	Signer crypto.Signer
}

func algorithm(key crypto.PublicKey) (jwa.SignatureAlgorithm, error) {
	switch key.(type) {
	case *rsa.PublicKey:
		return jwa.RS256(), nil
	case *ecdsa.PublicKey:
		return jwa.ES256(), nil
	}
	return jwa.SignatureAlgorithm{}, fmt.Errorf("unsupported key type %T", key)
}

// Sign returns claims as a compact JWT signed with key. The header holds
// only alg and kid, plus typ when it is not empty.
func Sign(key Key, typ string, claims any) (string, error) {
	payload, err := json.Marshal(claims)
	if err != nil {
		return "", err
	}
	alg, err := algorithm(key.Signer.Public())
	if err != nil {
		return "", err
	}
	headers := jws.NewHeaders()
	if err := headers.Set(jws.KeyIDKey, key.ID); err != nil {
		return "", err
	}
	if typ != "" {
		if err := headers.Set(jws.TypeKey, typ); err != nil {
			return "", err
		}
	}
	signed, err := jws.Sign(payload, jws.WithKey(alg, key.Signer, jws.WithProtectedHeaders(headers)))
	if err != nil {
		return "", err
	}
	return string(signed), nil
}

// PublicKey returns the public half of key as a JWK.
func PublicKey(key Key) (jwk.Key, error) {
	alg, err := algorithm(key.Signer.Public())
	if err != nil {
		return nil, err
	}
	public, err := jwk.Import[jwk.Key](key.Signer.Public())
	if err != nil {
		return nil, err
	}
	for name, value := range map[string]any{jwk.KeyIDKey: key.ID, jwk.AlgorithmKey: alg, jwk.KeyUsageKey: "sig"} {
		if err := public.Set(name, value); err != nil {
			return nil, err
		}
	}
	return public, nil
}

// KeySet returns the public halves of keys as a JWK set.
func KeySet(keys ...Key) (jwk.Set, error) {
	set := jwk.NewSet()
	for _, key := range keys {
		public, err := PublicKey(key)
		if err != nil {
			return nil, err
		}
		if err := set.AddKey(public); err != nil {
			return nil, err
		}
	}
	return set, nil
}

// ErrInvalid is returned for a JWT that fails verification.
var ErrInvalid = errors.New("invalid JWT")

// Verify checks raw's signature against set, which must hold a key with
// raw's kid, and that it has not expired. It returns the claims.
func Verify(raw string, set jwk.Set, now time.Time) (map[string]any, error) {
	payload, err := jws.Verify([]byte(raw), jws.WithKeySet(set, jws.WithRequireKid(true), jws.WithInferAlgorithmFromKey(true)))
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalid, err)
	}
	var claims map[string]any
	if err := json.Unmarshal(payload, &claims); err != nil {
		return nil, fmt.Errorf("%w: claims are not a JSON object", ErrInvalid)
	}
	if exp, ok := claims["exp"].(float64); !ok || now.After(time.Unix(int64(exp), 0)) {
		return nil, fmt.Errorf("%w: expired or no exp", ErrInvalid)
	}
	return claims, nil
}

// HalfHash is the at_hash and c_hash value of OIDC Core: the base64url
// left half of the SHA-256 hash of value.
func HalfHash(value string) string {
	sum := sha256.Sum256([]byte(value))
	return base64.RawURLEncoding.EncodeToString(sum[:len(sum)/2])
}
