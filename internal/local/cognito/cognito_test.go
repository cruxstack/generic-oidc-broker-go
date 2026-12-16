package cognito

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cruxstack/generic-oidc-broker/internal/local/jose"
)

const testPool = "eu-west-1_TestPool"

func newEmulator(t *testing.T, mutate ...func(*Pool)) *Emulator {
	t.Helper()
	pool := Pool{
		ID:      testPool,
		Clients: []Client{{ClientID: "public-client"}, {ClientID: "secret-client", ClientSecret: "s3cret"}},
		IdentityProviders: []IdentityProvider{
			{Name: "Google", Type: TypeGoogle},
			{Name: "Broker", Type: TypeOIDC},
		},
	}
	for _, m := range mutate {
		m(&pool)
	}
	e, err := New(Options{PublicURL: "https://localhost:9443", Pools: []Pool{pool}})
	require.NoError(t, err)
	return e
}

func call(t *testing.T, e *Emulator, action string, in any) (*httptest.ResponseRecorder, map[string]any) {
	t.Helper()
	body, err := json.Marshal(in)
	require.NoError(t, err)
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/", bytes.NewReader(body))
	e.ServeAPI(rec, req, action)
	var out map[string]any
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &out), rec.Body.String())
	return rec, out
}

func segment(t *testing.T, raw string, i int) map[string]any {
	t.Helper()
	parts := strings.Split(raw, ".")
	require.Len(t, parts, 3)
	data, err := base64.RawURLEncoding.DecodeString(parts[i])
	require.NoError(t, err)
	var v map[string]any
	require.NoError(t, json.Unmarshal(data, &v))
	return v
}

func TestValidate(t *testing.T) {
	err := Validate([]Pool{
		{ID: "nope", Clients: []Client{{ClientID: "a"}}},
		{ID: "us-east-1_Two", Clients: []Client{{ClientID: "a", IdentityProviders: []string{"Missing"}}},
			IdentityProviders: []IdentityProvider{{Name: "X", Type: "Saml"}}},
	})
	require.Error(t, err)
	for _, want := range []string{`id "nope"`, `client_id "a"`, `identity provider "Missing"`, `type "Saml"`, `name "X"`} {
		assert.Contains(t, err.Error(), want)
	}
}

// The API speaks AWS JSON 1.1: errors carry __type, message and the
// x-amzn-ErrorType header.
func TestServeAPI_Protocol(t *testing.T) {
	e := newEmulator(t)
	rec, out := call(t, e, "CreateUserPool", map[string]any{})
	assert.Equal(t, http.StatusBadRequest, rec.Code)
	assert.Equal(t, "UnknownOperationException", out["__type"])
	assert.Equal(t, "UnknownOperationException", rec.Header().Get("X-Amzn-Errortype"))
	assert.Equal(t, "application/x-amz-json-1.1", rec.Header().Get("Content-Type"))
	assert.NotEmpty(t, out["message"])

	rec = httptest.NewRecorder()
	e.ServeAPI(rec, httptest.NewRequest(http.MethodPost, "/", strings.NewReader("{not json")), "ListUsers")
	assert.Equal(t, http.StatusBadRequest, rec.Code)
	assert.Contains(t, rec.Body.String(), "SerializationException")

	rec, out = call(t, e, "AdminGetUser", map[string]string{"UserPoolId": testPool, "Username": "nobody"})
	assert.Equal(t, http.StatusBadRequest, rec.Code)
	assert.Equal(t, "UserNotFoundException", out["__type"])

	rec, out = call(t, e, "ListUsers", map[string]any{"UserPoolId": testPool, "Limit": 61})
	assert.Equal(t, http.StatusBadRequest, rec.Code)
	assert.Equal(t, "InvalidParameterException", out["__type"])

	rec, out = call(t, e, "ListUsers", map[string]any{"UserPoolId": testPool})
	assert.Equal(t, http.StatusOK, rec.Code)
	assert.Equal(t, []any{}, out["Users"])

	require.NoError(t, e.SetThrottled([]string{"ListUsers"}))
	rec, out = call(t, e, "ListUsers", map[string]any{"UserPoolId": testPool})
	assert.Equal(t, http.StatusBadRequest, rec.Code)
	assert.Equal(t, "TooManyRequestsException", out["__type"])
	assert.Error(t, e.SetThrottled([]string{"NoSuchAction"}))
}

func TestActionsAreListed(t *testing.T) {
	assert.Equal(t, []string{
		"AdminDisableUser", "AdminEnableUser", "AdminGetUser", "AdminUpdateUserAttributes",
		"ConfirmSignUp", "GetTokensFromRefreshToken", "GetUser", "GetUserAttributeVerificationCode",
		"GlobalSignOut", "InitiateAuth", "ListUsers", "ResendConfirmationCode",
		"RespondToAuthChallenge", "RevokeToken", "SignUp", "VerifyUserAttribute",
	}, Actions())
}

func TestTokenFormats(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	e := newEmulator(t)
	e.now = func() time.Time { return now }
	e.mu.Lock()
	p := e.pools[0]
	u, _ := p.upsertFederatedUser(IdentityProvider{Name: "Google", Type: TypeGoogle}, "1234", map[string]string{"email": "a@example.com", "email_verified": "true", "name": "A"}, now)
	issued, err := e.startSession(issueRequest{user: u, client: e.clients["public-client"], scope: "openid email", nonce: "n-1", oauth: true})
	e.mu.Unlock()
	require.NoError(t, err)

	idHeader := segment(t, issued.IDToken, 0)
	assert.Equal(t, map[string]any{"alg": "RS256", "kid": p.idKey.ID}, idHeader)
	id := segment(t, issued.IDToken, 1)
	assert.Equal(t, "https://cognito-idp.eu-west-1.amazonaws.com/"+testPool, id["iss"])
	assert.Equal(t, "public-client", id["aud"])
	assert.Equal(t, "id", id["token_use"])
	assert.Equal(t, "google_1234", id["cognito:username"])
	assert.Equal(t, true, id["email_verified"], "the ID token has a boolean email_verified")
	assert.Equal(t, "n-1", id["nonce"])
	assert.Equal(t, jose.HalfHash(issued.AccessToken), id["at_hash"])
	assert.Equal(t, float64(now.Unix()), id["iat"])
	assert.Equal(t, float64(now.Add(time.Hour).Unix()), id["exp"])
	assert.Equal(t, float64(now.Unix()), id["auth_time"])
	assert.Equal(t, []any{testPool + "_Google"}, id["cognito:groups"])
	for _, claim := range []string{"sub", "jti", "origin_jti", "event_id"} {
		assert.NotEmpty(t, id[claim], claim)
	}
	identity := id["identities"].([]any)[0].(map[string]any)
	assert.Equal(t, map[string]any{
		"userId": "1234", "providerName": "Google", "providerType": "Google",
		"issuer": nil, "primary": "true", "dateCreated": "1800000000000",
	}, identity)

	accessHeader := segment(t, issued.AccessToken, 0)
	assert.Equal(t, p.accessKey.ID, accessHeader["kid"])
	assert.NotEqual(t, idHeader["kid"], accessHeader["kid"])
	access := segment(t, issued.AccessToken, 1)
	assert.Equal(t, "access", access["token_use"])
	assert.Equal(t, "public-client", access["client_id"])
	assert.Equal(t, "google_1234", access["username"])
	assert.Equal(t, "openid email", access["scope"])
	assert.Equal(t, float64(2), access["version"])
	assert.NotContains(t, access, "aud")
	assert.Equal(t, id["origin_jti"], access["origin_jti"])
	assert.NotContains(t, access, "email")
}

func TestFederatedUsernames(t *testing.T) {
	insensitive := newEmulator(t)
	assert.Equal(t, "google_abcdef", insensitive.pools[0].federatedUsername("Google", "AbcDef"))
	sensitive := newEmulator(t, func(p *Pool) { p.CaseSensitive = true })
	assert.Equal(t, "Google_AbcDef", sensitive.pools[0].federatedUsername("Google", "AbcDef"))
}

func TestSecretClients(t *testing.T) {
	e := newEmulator(t)
	_, out := call(t, e, "SignUp", map[string]any{"ClientId": "secret-client", "Username": "a@example.com"})
	assert.Equal(t, "NotAuthorizedException", out["__type"])

	rec, _ := call(t, e, "SignUp", map[string]any{
		"ClientId": "secret-client", "Username": "a@example.com", "SecretHash": secretHash("s3cret", "a@example.com", "secret-client"),
	})
	assert.Equal(t, http.StatusOK, rec.Code, rec.Body.String())

	_, out = call(t, e, "RevokeToken", map[string]any{"ClientId": "secret-client", "Token": "x"})
	assert.Equal(t, "NotAuthorizedException", out["__type"])
}

func TestRefreshSecretHashUsesSessionUser(t *testing.T) {
	e := newEmulator(t)
	const clientID = "secret-client"
	minted, err := e.Mint(MintRequest{Email: "a@example.com", ClientID: clientID})
	require.NoError(t, err)
	params := map[string]string{"REFRESH_TOKEN": minted.RefreshToken}
	in := map[string]any{"ClientId": clientID, "AuthFlow": "REFRESH_TOKEN_AUTH", "AuthParameters": params}

	_, out := call(t, e, "InitiateAuth", in)
	assert.Equal(t, "NotAuthorizedException", out["__type"])
	params["USERNAME"] = "other"
	params["SECRET_HASH"] = secretHash("s3cret", "other", clientID)
	_, out = call(t, e, "InitiateAuth", in)
	assert.Equal(t, "NotAuthorizedException", out["__type"])

	delete(params, "USERNAME")
	params["SECRET_HASH"] = secretHash("s3cret", minted.Username, clientID)
	rec, out := call(t, e, "InitiateAuth", in)
	require.Equal(t, http.StatusOK, rec.Code)
	assert.NotEmpty(t, out["AuthenticationResult"])
}

func TestPendingEmailMustStillBeAvailable(t *testing.T) {
	e := newEmulator(t, func(p *Pool) { p.KeepOriginalUntilVerified = true })
	pending := func(email string) *attributeVerificationInput {
		m, err := e.Mint(MintRequest{Email: email})
		require.NoError(t, err)
		rec, _ := call(t, e, "AdminUpdateUserAttributes", map[string]any{
			"UserPoolId": testPool, "Username": m.Username,
			"UserAttributes": []attributeType{{Name: "email", Value: "shared@example.com"}},
		})
		require.Equal(t, http.StatusOK, rec.Code)
		codes, err := e.Codes(testPool, m.Username)
		require.NoError(t, err)
		require.Len(t, codes, 1)
		return &attributeVerificationInput{AttributeName: "email", Code: codes[0].Code, AccessToken: m.AccessToken}
	}
	first, second := pending("a@example.com"), pending("b@example.com")
	before, err := e.Users(testPool)
	require.NoError(t, err)

	rec, _ := call(t, e, "VerifyUserAttribute", first)
	require.Equal(t, http.StatusOK, rec.Code)
	_, out := call(t, e, "VerifyUserAttribute", second)
	assert.Equal(t, "AliasExistsException", out["__type"])

	after, err := e.Users(testPool)
	require.NoError(t, err)
	assert.Equal(t, "shared@example.com", after[0].Attributes["email"])
	assert.Equal(t, "b@example.com", after[1].Attributes["email"])
	assert.Equal(t, "a@example.com", before[0].Attributes["email"], "user snapshots must not change")
	assert.Equal(t, "shared@example.com", before[0].Pending["email"])
}

func TestCaseSensitiveUsersHaveSeparateCodes(t *testing.T) {
	e := newEmulator(t, func(p *Pool) {
		p.UsernameAttributes = &[]string{}
		p.CaseSensitive = true
	})
	for _, name := range []string{"Alex", "alex"} {
		rec, _ := call(t, e, "SignUp", signUpInput{
			ClientId: "public-client", Username: name,
			UserAttributes: []attributeType{{Name: "email", Value: name + "@example.com"}},
		})
		require.Equal(t, http.StatusOK, rec.Code)
	}
	for _, name := range []string{"Alex", "alex"} {
		codes, err := e.Codes(testPool, name)
		require.NoError(t, err)
		require.Len(t, codes, 1)
		rec, _ := call(t, e, "ConfirmSignUp", confirmSignUpInput{
			ClientId: "public-client", Username: name, ConfirmationCode: codes[0].Code,
		})
		assert.Equal(t, http.StatusOK, rec.Code)
	}
}

func TestMapAttributes(t *testing.T) {
	idp := IdentityProvider{Type: TypeFacebook}
	id, attrs, err := mapAttributes(idp, map[string]any{
		"id": "10", "name": "A B", "first_name": "A", "picture": map[string]any{"data": map[string]any{"url": "u"}},
	})
	require.NoError(t, err)
	assert.Equal(t, "10", id)
	assert.Equal(t, map[string]string{"name": "A B", "given_name": "A"}, attrs)

	idp.AttributeMapping = map[string]string{"picture": "picture", "email": "email"}
	_, attrs, err = mapAttributes(idp, map[string]any{"id": "10", "picture": map[string]any{"data": map[string]any{"url": "u"}}})
	require.NoError(t, err)
	assert.Equal(t, `{"data":{"url":"u"}}`, attrs["picture"], "objects are stored as JSON")

	_, _, err = mapAttributes(IdentityProvider{Type: TypeOIDC}, map[string]any{"email": "a@example.com"})
	assert.Error(t, err)
}

func TestLoopbackCallbacks(t *testing.T) {
	for uri, want := range map[string]bool{
		"http://localhost:3000/cb":   true,
		"https://localhost/cb":       true,
		"http://127.0.0.1:8080/":     true,
		"http://[::1]:8080/cb":       true,
		"http://localhost.example/x": false,
		"https://app.example.com/":   false,
		"myapp://callback":           false,
		"http://localhost/cb#frag":   false,
	} {
		assert.Equal(t, want, isLoopback(uri), uri)
	}
}

func TestMaskEmail(t *testing.T) {
	assert.Equal(t, "a***@e***", maskEmail("alice@example.com"))
	assert.Equal(t, "***", maskEmail("nobody"))
}

func TestCodesExpire(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	e := newEmulator(t)
	e.now = func() time.Time { return now }
	_, out := call(t, e, "SignUp", map[string]any{"ClientId": "public-client", "Username": "a@example.com"})
	require.NotEmpty(t, out["UserSub"])
	codes, err := e.Codes(testPool, "a@example.com")
	require.NoError(t, err)
	require.Len(t, codes, 1)

	now = now.Add(25 * time.Hour)
	_, out = call(t, e, "ConfirmSignUp", map[string]any{"ClientId": "public-client", "Username": "a@example.com", "ConfirmationCode": codes[0].Code})
	assert.Equal(t, "ExpiredCodeException", out["__type"])
}

func TestGlobalSignOutNeedsAdminScope(t *testing.T) {
	e := newEmulator(t)
	e.mu.Lock()
	u, err := e.pools[0].createNativeUser("a@example.com", map[string]string{}, StatusConfirmed, e.now())
	require.NoError(t, err)
	issued, err := e.startSession(issueRequest{user: u, client: e.clients["public-client"], scope: "openid", oauth: true})
	e.mu.Unlock()
	require.NoError(t, err)
	_, out := call(t, e, "GlobalSignOut", map[string]string{"AccessToken": issued.AccessToken})
	assert.Equal(t, "NotAuthorizedException", out["__type"])
}

func secretHash(secret, username, clientID string) string {
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(username + clientID))
	return base64.StdEncoding.EncodeToString(mac.Sum(nil))
}
