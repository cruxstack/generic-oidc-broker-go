package cognito

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/lestrrat-go/jwx/v4/jwk"

	"github.com/cruxstack/generic-oidc-broker/internal/local/jose"
)

// federationTTL bounds a sign-in at an identity provider.
const federationTTL = 15 * time.Minute

// federation is a sign-in waiting for an identity provider's answer.
type federation struct {
	request  authorizeRequest
	idp      IdentityProvider
	nonce    string
	expires  time.Time
	endpoint discoveryDoc
}

// discoveryDoc is the part of an OIDC provider's metadata Cognito uses.
type discoveryDoc struct {
	Issuer                string `json:"issuer"`
	AuthorizationEndpoint string `json:"authorization_endpoint"`
	TokenEndpoint         string `json:"token_endpoint"`
	UserinfoEndpoint      string `json:"userinfo_endpoint"`
	JWKSURI               string `json:"jwks_uri"`
}

// defaultMappings are used for a provider without an attribute mapping.
// "username" names the claim that identifies the person.
var defaultMappings = map[string]map[string]string{
	TypeGoogle: {
		"username": "sub", "email": "email", "email_verified": "email_verified", "name": "name",
		"given_name": "given_name", "family_name": "family_name", "picture": "picture",
	},
	TypeFacebook: {"username": "id", "email": "email", "name": "name", "given_name": "first_name", "family_name": "last_name"},
	TypeApple: {
		"username": "sub", "email": "email", "email_verified": "email_verified", "name": "name",
		"given_name": "firstName", "family_name": "lastName",
	},
	TypeOIDC: {
		"username": "sub", "email": "email", "email_verified": "email_verified", "name": "name",
		"picture": "picture", "preferred_username": "preferred_username",
	},
}

var defaultScopes = map[string]string{
	TypeGoogle:   "openid email profile",
	TypeFacebook: "public_profile,email",
	TypeApple:    "email name",
	TypeOIDC:     "openid email profile",
}

func (idp IdentityProvider) mapping() map[string]string {
	m := maps.Clone(idp.AttributeMapping)
	if len(m) == 0 {
		m = maps.Clone(defaultMappings[idp.Type])
	}
	if m["username"] == "" {
		m["username"] = defaultMappings[idp.Type]["username"]
	}
	return m
}

func (idp IdentityProvider) scopes() string {
	if idp.AuthorizeScopes != "" {
		return idp.AuthorizeScopes
	}
	return defaultScopes[idp.Type]
}

func (e *Emulator) idpResponseURL() string {
	return e.publicURL + "/oauth2/idpresponse"
}

// startFederation returns the URL that signs the user in at idp.
func (e *Emulator) startFederation(ctx context.Context, req authorizeRequest, idp IdentityProvider) (string, error) {
	f := &federation{request: req, idp: idp, nonce: rand.Text(), expires: e.now().Add(federationTTL)}
	u := idp.Upstream
	f.endpoint = discoveryDoc{AuthorizationEndpoint: u.AuthorizeURL, TokenEndpoint: u.TokenURL, UserinfoEndpoint: u.UserInfoURL, JWKSURI: u.JWKSURL}
	if idp.Type == TypeOIDC {
		doc, err := e.discover(ctx, u.Issuer)
		if err != nil {
			return "", err
		}
		f.endpoint = doc
	}

	state := rand.Text()
	params := url.Values{
		"client_id":     {u.ClientID},
		"redirect_uri":  {e.idpResponseURL()},
		"response_type": {"code"},
		"scope":         {idp.scopes()},
		"state":         {state},
	}
	switch idp.Type {
	case TypeApple:
		params.Set("response_mode", "form_post")
	case TypeOIDC:
		params.Set("nonce", f.nonce)
		for _, name := range []string{"login_hint", "prompt"} {
			if value := req.extra.Get(name); value != "" {
				params.Set(name, value)
			}
		}
	}

	e.mu.Lock()
	for key, other := range e.federations {
		if e.now().After(other.expires) {
			delete(e.federations, key)
		}
	}
	e.federations[state] = f
	e.mu.Unlock()
	return withQuery(f.endpoint.AuthorizationEndpoint, params), nil
}

// discover fetches an OIDC provider's metadata, once.
func (e *Emulator) discover(ctx context.Context, issuer string) (discoveryDoc, error) {
	e.mu.Lock()
	doc, ok := e.discovery[issuer]
	e.mu.Unlock()
	if ok {
		return *doc, nil
	}
	var fetched discoveryDoc
	if err := e.getJSON(ctx, strings.TrimSuffix(issuer, "/")+"/.well-known/openid-configuration", "", &fetched); err != nil {
		return discoveryDoc{}, err
	}
	if fetched.Issuer != issuer {
		return discoveryDoc{}, fmt.Errorf("the provider's metadata names issuer %q, not %q", fetched.Issuer, issuer)
	}
	e.mu.Lock()
	e.discovery[issuer] = &fetched
	e.mu.Unlock()
	return fetched, nil
}

// takeFederation returns and ends the sign-in a provider answered.
func (e *Emulator) takeFederation(state string) (*federation, bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	f, ok := e.federations[state]
	delete(e.federations, state)
	if !ok || e.now().After(f.expires) {
		return nil, false
	}
	return f, true
}

// providerError is an error from an identity provider, shown to the client
// as Cognito shows it.
type providerError struct{ detail string }

func (err *providerError) Error() string { return err.detail }

// finishFederation exchanges a provider's code and returns the person's
// claims.
func (e *Emulator) finishFederation(ctx context.Context, f *federation, form url.Values) (map[string]any, error) {
	u := f.idp.Upstream
	exchange := url.Values{
		"grant_type":   {"authorization_code"},
		"code":         {form.Get("code")},
		"redirect_uri": {e.idpResponseURL()},
		"client_id":    {u.ClientID},
	}
	switch f.idp.Type {
	case TypeApple:
		secret, err := appleClientSecret(u, e.now())
		if err != nil {
			return nil, err
		}
		exchange.Set("client_secret", secret)
	default:
		exchange.Set("client_secret", u.ClientSecret)
	}

	var tokens struct {
		AccessToken string `json:"access_token"`
		IDToken     string `json:"id_token"`
	}
	if err := e.postForm(ctx, f.endpoint.TokenEndpoint, exchange, &tokens); err != nil {
		return nil, err
	}

	claims := map[string]any{}
	if f.idp.Type != TypeFacebook {
		if tokens.IDToken == "" {
			return nil, &providerError{"the provider returned no id_token"}
		}
		verified, err := e.verifyIDToken(ctx, f, tokens.IDToken)
		if err != nil {
			return nil, err
		}
		claims = verified
	}

	switch f.idp.Type {
	case TypeFacebook:
		fields := []string{"id"}
		for _, claim := range f.idp.mapping() {
			if !slices.Contains(fields, claim) {
				fields = append(fields, claim)
			}
		}
		slices.Sort(fields)
		me := withQuery(f.endpoint.UserinfoEndpoint, url.Values{"fields": {strings.Join(fields, ",")}})
		if err := e.getJSON(ctx, me, tokens.AccessToken, &claims); err != nil {
			return nil, err
		}
	case TypeApple:
		var user struct {
			Name struct {
				FirstName string `json:"firstName"`
				LastName  string `json:"lastName"`
			} `json:"name"`
		}
		if raw := form.Get("user"); raw != "" && json.Unmarshal([]byte(raw), &user) == nil && user.Name.FirstName+user.Name.LastName != "" {
			claims["firstName"], claims["lastName"] = user.Name.FirstName, user.Name.LastName
			claims["name"] = strings.TrimSpace(user.Name.FirstName + " " + user.Name.LastName)
		}
	default:
		info := map[string]any{}
		var err error
		if f.idp.AttributesRequestMethod == http.MethodPost {
			err = e.postForm(ctx, f.endpoint.UserinfoEndpoint, url.Values{"access_token": {tokens.AccessToken}}, &info)
		} else {
			err = e.getJSON(ctx, f.endpoint.UserinfoEndpoint, tokens.AccessToken, &info)
		}
		if err != nil {
			return nil, err
		}
		if info["sub"] != nil && info["sub"] != claims["sub"] {
			return nil, &providerError{"the userinfo sub does not match the id_token"}
		}
		maps.Copy(claims, info)
	}
	return claims, nil
}

// verifyIDToken checks an ID token's signature, audience and, for an OIDC
// provider, issuer and nonce.
func (e *Emulator) verifyIDToken(ctx context.Context, f *federation, raw string) (map[string]any, error) {
	body, err := e.get(ctx, f.endpoint.JWKSURI, "")
	if err != nil {
		return nil, err
	}
	set, err := jwk.Parse(body)
	if err != nil {
		return nil, &providerError{"the provider's keys could not be read"}
	}
	claims, err := jose.Verify(raw, set, e.now())
	if err != nil {
		return nil, &providerError{"the id_token is invalid: " + err.Error()}
	}
	if !audienceHas(claims["aud"], f.idp.Upstream.ClientID) {
		return nil, &providerError{"the id_token is for another client"}
	}
	if f.idp.Type == TypeOIDC {
		if claims["iss"] != f.endpoint.Issuer {
			return nil, &providerError{"the id_token has the wrong issuer"}
		}
		if claims["nonce"] != f.nonce {
			return nil, &providerError{"the id_token has the wrong nonce"}
		}
	}
	return claims, nil
}

func audienceHas(aud any, clientID string) bool {
	switch aud := aud.(type) {
	case string:
		return aud == clientID
	case []any:
		return slices.Contains(aud, any(clientID))
	}
	return false
}

// mapAttributes returns the provider's ID for the person and the pool
// attributes mapped from claims.
func mapAttributes(idp IdentityProvider, claims map[string]any) (string, map[string]string, error) {
	mapping := idp.mapping()
	userID := claimString(claims[mapping["username"]])
	if userID == "" {
		return "", nil, &providerError{fmt.Sprintf("the provider sent no %s", mapping["username"])}
	}
	attrs := map[string]string{}
	for attr, claim := range mapping {
		if attr == "username" {
			continue
		}
		if value, ok := claims[claim]; ok && value != nil {
			attrs[attr] = claimString(value)
		}
	}
	return userID, attrs, nil
}

// claimString turns a claim into an attribute value. Objects become JSON,
// as Cognito stores them.
func claimString(v any) string {
	switch v := v.(type) {
	case nil:
		return ""
	case string:
		return v
	case bool:
		return strconv.FormatBool(v)
	case float64:
		return strconv.FormatFloat(v, 'f', -1, 64)
	}
	encoded, _ := json.Marshal(v)
	return string(encoded)
}

// appleClientSecret makes the ES256 client secret Cognito signs for Sign in
// with Apple.
func appleClientSecret(u Upstream, now time.Time) (string, error) {
	if u.Key == nil {
		return "", errors.New("the Apple app has no private key")
	}
	return jose.Sign(jose.Key{ID: u.KeyID, Signer: u.Key}, "", map[string]any{
		"iss": u.TeamID,
		"iat": now.Unix(),
		"exp": now.Add(5 * time.Minute).Unix(),
		"aud": "https://appleid.apple.com",
		"sub": u.ClientID,
	})
}

const maxProviderResponse = 1 << 20

func (e *Emulator) get(ctx context.Context, target, bearer string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil {
		return nil, err
	}
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	return e.do(req)
}

func (e *Emulator) getJSON(ctx context.Context, target, bearer string, out any) error {
	body, err := e.get(ctx, target, bearer)
	if err != nil {
		return err
	}
	if err := json.Unmarshal(body, out); err != nil {
		return &providerError{"the provider's response is not JSON"}
	}
	return nil
}

func (e *Emulator) postForm(ctx context.Context, target string, form url.Values, out any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, target, strings.NewReader(form.Encode()))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	body, err := e.do(req)
	if err != nil {
		return err
	}
	if err := json.Unmarshal(body, out); err != nil {
		return &providerError{"the provider's response is not JSON"}
	}
	return nil
}

func (e *Emulator) do(req *http.Request) ([]byte, error) {
	resp, err := e.http.Do(req)
	if err != nil {
		return nil, &providerError{"the provider could not be reached: " + err.Error()}
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxProviderResponse))
	if err != nil {
		return nil, &providerError{"reading the provider's response failed"}
	}
	if resp.StatusCode != http.StatusOK {
		return nil, &providerError{fmt.Sprintf("the provider answered %d: %s", resp.StatusCode, truncate(string(body), 200))}
	}
	return body, nil
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "..."
}

// withQuery adds params to a URL that may already have a query.
func withQuery(target string, params url.Values) string {
	u, err := url.Parse(target)
	if err != nil {
		return target
	}
	query := u.Query()
	for name, values := range params {
		query[name] = values
	}
	u.RawQuery = query.Encode()
	return u.String()
}
