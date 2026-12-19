package provider

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/lestrrat-go/jwx/v4/jwa"
	"github.com/lestrrat-go/jwx/v4/jws"
	"github.com/lestrrat-go/jwx/v4/jwt"
	"golang.org/x/oauth2"

	"github.com/cruxstack/generic-oidc-broker/internal/config"
)

// appleKind is Sign in with Apple. Apple has no profile endpoint: the user
// comes from the token response's ID token, and their name only from the
// callback of their first sign-in with the app. Apple returns users with a
// POST, and supports neither PKCE nor prompt, so a nonce in the ID token
// binds its code to the sign-in instead. Subjects are the same in every app
// of one developer team.
// https://developer.apple.com/documentation/signinwithapplerestapi
// https://developer.apple.com/documentation/signinwithapple/incorporating-sign-in-with-apple-into-other-platforms
var appleKind = kind{
	endpoint: oauth2.Endpoint{
		AuthURL:   "https://appleid.apple.com/auth/authorize",
		TokenURL:  "https://appleid.apple.com/auth/token",
		AuthStyle: oauth2.AuthStyleInParams,
	},
	userURL:       "https://appleid.apple.com/auth/keys",
	scopes:        []string{"name", "email"},
	responseMode:  formPost,
	nonce:         true,
	idTokenIssuer: "https://appleid.apple.com",
	newSecret:     newAppleSecret,
	fetchUser:     appleUser,
}

// appleSecretLifetime is how long a client secret is valid. A new one is
// signed for each token request, so it need not last; Apple allows six
// months.
const appleSecretLifetime = 5 * time.Minute

// newAppleSecret returns a function that signs app's client secrets: JWTs
// from its team to Apple about its client ID, signed with its key.
func newAppleSecret(app config.App) (func(time.Time) (string, error), error) {
	key, err := app.SigningKey()
	if err != nil {
		return nil, err
	}
	headers := jws.NewHeaders()
	if err := headers.Set(jws.KeyIDKey, app.KeyID); err != nil {
		return nil, err
	}
	return func(now time.Time) (string, error) {
		claims, err := json.Marshal(map[string]any{
			"iss": app.TeamID,
			"iat": now.Unix(),
			"exp": now.Add(appleSecretLifetime).Unix(),
			"aud": "https://appleid.apple.com",
			"sub": app.ClientID,
		})
		if err != nil {
			return "", err
		}
		signed, err := jws.Sign(claims, jws.WithKey(jwa.ES256(), key, jws.WithProtectedHeaders(headers)))
		if err != nil {
			return "", fmt.Errorf("signing client secret: %w", err)
		}
		return string(signed), nil
	}, nil
}

func appleUser(_ context.Context, a access, _ string) (*user, error) {
	sub, _ := a.idToken.Subject()
	email, _ := jwt.Get[string](a.idToken, "email")
	return &user{
		ID:            sub,
		Name:          applePostedName(a.callback.Get("user")),
		Email:         email,
		EmailVerified: email != "" && appleFlag(a.idToken, "email_verified"),
	}, nil
}

// appleFlag reads a boolean claim, which Apple sends as a boolean or as the
// string "true" or "false".
func appleFlag(tok jwt.Token, name string) bool {
	value, _ := jwt.Get[any](tok, name)
	return value == true || value == "true"
}

// applePostedName returns the name in the user parameter that Apple posts
// with the first sign-in. Unlike the ID token, it is not signed, so it is
// only used for the name, which users choose freely anyway.
func applePostedName(posted string) string {
	var u struct {
		Name struct {
			FirstName string `json:"firstName"`
			LastName  string `json:"lastName"`
		} `json:"name"`
	}
	if json.Unmarshal([]byte(posted), &u) != nil {
		return ""
	}
	return strings.TrimSpace(u.Name.FirstName + " " + u.Name.LastName)
}
