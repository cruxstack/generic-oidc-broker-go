package provider

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/url"

	"golang.org/x/oauth2"
)

// facebookKind is Facebook Login. The user ID is token_for_business, which
// is the same in every app of one Meta business; the usual user ID is
// different in each app. Every app must therefore belong to a business, and
// all the apps of one provider to the same business.
// https://developers.facebook.com/docs/facebook-login/guides/advanced/manual-flow
// https://developers.facebook.com/docs/facebook-login/guides/map-users
var facebookKind = kind{
	endpoint: oauth2.Endpoint{
		AuthURL:   "https://www.facebook.com/v27.0/dialog/oauth",
		TokenURL:  "https://graph.facebook.com/v27.0/oauth/access_token",
		AuthStyle: oauth2.AuthStyleInParams,
	},
	userURL: "https://graph.facebook.com/v27.0/me",
	scopes:  []string{"public_profile", "email"},
	pkce:    true,
	// https://developers.facebook.com/docs/facebook-login/guides/advanced/re-authentication
	reauthenticate: map[string]string{"auth_type": "reauthenticate"},
	fetchUser:      fetchFacebookUser,
}

func fetchFacebookUser(ctx context.Context, a access, userURL string) (*user, error) {
	u, err := url.Parse(userURL)
	if err != nil {
		return nil, fmt.Errorf("parsing user URL: %w", err)
	}
	query := u.Query()
	query.Set("fields", "token_for_business,name,email,picture.type(large)")
	// Apps can require this proof that the caller holds the app secret.
	// https://developers.facebook.com/docs/graph-api/guides/secure-requests
	query.Set("appsecret_proof", facebookAppSecretProof(a.token, a.appSecret))
	u.RawQuery = query.Encode()

	var profile struct {
		TokenForBusiness string `json:"token_for_business"`
		Name             string `json:"name"`
		Email            string `json:"email"`
		Picture          struct {
			Data struct {
				URL string `json:"url"`
			} `json:"data"`
		} `json:"picture"`
	}
	if err := getJSON(ctx, a.client, u.String(), nil, &profile); err != nil {
		return nil, err
	}
	return &user{
		ID:   profile.TokenForBusiness,
		Name: profile.Name,
		// Facebook doesn't say whether an email address is verified, so it
		// is never reported as verified.
		Email:   profile.Email,
		Picture: profile.Picture.Data.URL,
	}, nil
}

func facebookAppSecretProof(accessToken, appSecret string) string {
	mac := hmac.New(sha256.New, []byte(appSecret))
	mac.Write([]byte(accessToken))
	return hex.EncodeToString(mac.Sum(nil))
}
