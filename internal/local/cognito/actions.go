package cognito

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"strings"
	"time"
)

// The cognito-idp actions. Request and response shapes follow the API
// reference: https://docs.aws.amazon.com/cognito-user-identity-pools/latest/APIReference/

type empty struct{}

type poolUserInput struct {
	UserPoolId string `json:"UserPoolId"`
	Username   string `json:"Username"`
}

// poolUser returns the pool and user an admin action names. e.mu must be
// held.
func (e *Emulator) poolUser(in poolUserInput) (*pool, *User, error) {
	p, err := e.pool(in.UserPoolId)
	if err != nil {
		return nil, nil, err
	}
	u, err := p.requireUser(in.Username)
	return p, u, err
}

type listUsersInput struct {
	UserPoolId      string   `json:"UserPoolId"`
	AttributesToGet []string `json:"AttributesToGet"`
	Filter          string   `json:"Filter"`
	Limit           *int     `json:"Limit"`
	PaginationToken string   `json:"PaginationToken"`
}

type listUsersOutput struct {
	Users           []userType `json:"Users"`
	PaginationToken string     `json:"PaginationToken,omitempty"`
}

func (e *Emulator) listUsers(_ context.Context, in *listUsersInput) (*listUsersOutput, error) {
	limit := 60
	if in.Limit != nil && *in.Limit != 0 {
		limit = *in.Limit
	}
	if limit < 0 || limit > 60 {
		return nil, apiErr("InvalidParameterException", "1 validation error detected: Value at 'limit' failed to satisfy constraint: Member must have value less than or equal to 60")
	}
	f, err := parseFilter(in.Filter)
	if err != nil {
		return nil, err
	}

	e.mu.Lock()
	defer e.mu.Unlock()
	p, err := e.pool(in.UserPoolId)
	if err != nil {
		return nil, err
	}
	var matches []*User
	for _, u := range p.data.Users {
		if f.matches(u) {
			matches = append(matches, u)
		}
	}
	start := 0
	if in.PaginationToken != "" {
		raw, err := base64.RawURLEncoding.DecodeString(in.PaginationToken)
		if err != nil || len(raw) != 8 || int(binary.BigEndian.Uint64(raw)) > len(matches) {
			return nil, apiErr("InvalidParameterException", "Invalid pagination token.")
		}
		start = int(binary.BigEndian.Uint64(raw))
	}
	end := min(start+limit, len(matches))
	out := &listUsersOutput{Users: []userType{}}
	for _, u := range matches[start:end] {
		out.Users = append(out.Users, u.userType(in.AttributesToGet))
	}
	if end < len(matches) {
		out.PaginationToken = base64.RawURLEncoding.EncodeToString(binary.BigEndian.AppendUint64(nil, uint64(end)))
	}
	return out, nil
}

type adminGetUserOutput struct {
	Username             string          `json:"Username"`
	UserAttributes       []attributeType `json:"UserAttributes"`
	UserCreateDate       float64         `json:"UserCreateDate"`
	UserLastModifiedDate float64         `json:"UserLastModifiedDate"`
	Enabled              bool            `json:"Enabled"`
	UserStatus           string          `json:"UserStatus"`
}

func (e *Emulator) adminGetUser(_ context.Context, in *poolUserInput) (*adminGetUserOutput, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	_, u, err := e.poolUser(*in)
	if err != nil {
		return nil, err
	}
	t := u.userType(nil)
	return &adminGetUserOutput{
		Username: t.Username, UserAttributes: t.Attributes, UserCreateDate: t.UserCreateDate,
		UserLastModifiedDate: t.UserLastModifiedDate, Enabled: t.Enabled, UserStatus: t.UserStatus,
	}, nil
}

// adminDisableUser disables a user and revokes their tokens. Revoked
// tokens stay revoked if the user is enabled again.
func (e *Emulator) adminDisableUser(_ context.Context, in *poolUserInput) (*empty, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	p, u, err := e.poolUser(*in)
	if err != nil {
		return nil, err
	}
	u.Enabled = false
	u.Modified = e.now()
	p.revokeUser(u, e.now())
	e.save()
	return &empty{}, nil
}

func (e *Emulator) adminEnableUser(_ context.Context, in *poolUserInput) (*empty, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	_, u, err := e.poolUser(*in)
	if err != nil {
		return nil, err
	}
	u.Enabled = true
	u.Modified = e.now()
	e.save()
	return &empty{}, nil
}

type adminUpdateUserAttributesInput struct {
	poolUserInput
	UserAttributes []attributeType `json:"UserAttributes"`
}

func (e *Emulator) adminUpdateUserAttributes(_ context.Context, in *adminUpdateUserAttributesInput) (*empty, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	p, u, err := e.poolUser(in.poolUserInput)
	if err != nil {
		return nil, err
	}
	if err := e.updateAttributes(p, u, in.UserAttributes); err != nil {
		return nil, err
	}
	e.save()
	return &empty{}, nil
}

// updateAttributes changes a user's attributes. A new email address is
// unverified, and a code is sent to it, unless email_verified is set to
// true in the same update. With KeepOriginalUntilVerified the old address
// stays until the new one is verified. e.mu must be held.
func (e *Emulator) updateAttributes(p *pool, u *User, attrs []attributeType) error {
	values := map[string]string{}
	for _, a := range attrs {
		switch {
		case a.Name == "sub" || a.Name == "identities":
			return apiErr("InvalidParameterException", "Cannot modify the attribute "+a.Name+".")
		case a.Name == "email_verified" || a.Name == "phone_number_verified":
			if a.Value != "true" && a.Value != "false" {
				return apiErr("InvalidParameterException", a.Name+" must be true or false.")
			}
		}
		values[a.Name] = a.Value
	}
	newEmail, changesEmail := values["email"]
	changesEmail = changesEmail && !strings.EqualFold(newEmail, u.Attributes["email"])
	if changesEmail {
		if err := p.checkEmail(u, newEmail); err != nil {
			return err
		}
	}
	verifiedNow := values["email_verified"] == "true"

	if changesEmail && !verifiedNow && p.cfg.KeepOriginalUntilVerified {
		delete(values, "email")
		delete(values, "email_verified")
		if u.Pending == nil {
			u.Pending = map[string]string{}
		}
		u.Pending["email"] = newEmail
	} else if changesEmail && !verifiedNow {
		values["email_verified"] = "false"
	}
	for name, value := range values {
		u.Attributes[name] = value
	}
	if changesEmail && verifiedNow {
		delete(u.Pending, "email")
	}
	u.Modified = e.now()
	if changesEmail && !verifiedNow {
		e.sendCode(p, u, newEmail, PurposeVerifyEmail)
	}
	return nil
}

func (p *pool) checkEmail(u *User, email string) error {
	if p.usernameIsEmail() {
		if other := p.findUser(email); other != nil && other != u {
			return apiErr("AliasExistsException", "An account with the given email already exists.")
		}
	}
	return nil
}

type accessTokenInput struct {
	AccessToken string `json:"AccessToken"`
}

// userOf returns the user of an access token that may call the API as
// them. e.mu must be held.
func (e *Emulator) userOf(raw string) (*accessToken, error) {
	t, err := e.verifyAccessToken(raw)
	if err != nil {
		return nil, err
	}
	return t, t.requireAdminScope()
}

type getUserOutput struct {
	Username       string          `json:"Username"`
	UserAttributes []attributeType `json:"UserAttributes"`
}

func (e *Emulator) getUser(_ context.Context, in *accessTokenInput) (*getUserOutput, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	t, err := e.userOf(in.AccessToken)
	if err != nil {
		return nil, err
	}
	return &getUserOutput{Username: t.user.Username, UserAttributes: t.user.attributeList(nil)}, nil
}

type attributeVerificationInput struct {
	AccessToken   string `json:"AccessToken"`
	AttributeName string `json:"AttributeName"`
	Code          string `json:"Code"`
}

type codeDeliveryOutput struct {
	CodeDeliveryDetails codeDelivery `json:"CodeDeliveryDetails"`
}

// getUserAttributeVerificationCode sends a code to the user's email
// address, or to the address waiting for verification.
func (e *Emulator) getUserAttributeVerificationCode(_ context.Context, in *attributeVerificationInput) (*codeDeliveryOutput, error) {
	if in.AttributeName != "email" {
		return nil, apiErr("InvalidParameterException", "The local stand-in verifies only the email attribute.")
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	t, err := e.userOf(in.AccessToken)
	if err != nil {
		return nil, err
	}
	email := t.user.Attributes["email"]
	if pending := t.user.Pending["email"]; pending != "" {
		email = pending
	}
	if email == "" {
		return nil, apiErr("InvalidParameterException", "The user has no email address.")
	}
	return &codeDeliveryOutput{CodeDeliveryDetails: e.sendCode(t.pool, t.user, email, PurposeVerifyEmail)}, nil
}

func (e *Emulator) verifyUserAttribute(_ context.Context, in *attributeVerificationInput) (*empty, error) {
	if in.AttributeName != "email" {
		return nil, apiErr("InvalidParameterException", "The local stand-in verifies only the email attribute.")
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	t, err := e.userOf(in.AccessToken)
	if err != nil {
		return nil, err
	}
	if err := e.takeCode(t.pool, t.user, PurposeVerifyEmail, in.Code); err != nil {
		return nil, err
	}
	if pending := t.user.Pending["email"]; pending != "" {
		if err := t.pool.checkEmail(t.user, pending); err != nil {
			return nil, err
		}
		t.user.Attributes["email"] = pending
		delete(t.user.Pending, "email")
	}
	t.user.Attributes["email_verified"] = "true"
	t.user.Modified = e.now()
	e.save()
	return &empty{}, nil
}

func (e *Emulator) globalSignOut(_ context.Context, in *accessTokenInput) (*empty, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	t, err := e.userOf(in.AccessToken)
	if err != nil {
		return nil, err
	}
	t.pool.revokeUser(t.user, e.now())
	e.save()
	return &empty{}, nil
}

type revokeTokenInput struct {
	Token        string `json:"Token"`
	ClientId     string `json:"ClientId"`
	ClientSecret string `json:"ClientSecret"`
}

func (e *Emulator) revokeToken(_ context.Context, in *revokeTokenInput) (*empty, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	c, err := e.authenticatedClient(in.ClientId, in.ClientSecret)
	if err != nil {
		return nil, err
	}
	hash := tokenHash(in.Token)
	if s, ok := c.pool.data.Sessions[hash]; ok && s.ClientID == c.ClientID {
		c.pool.revokeSession(hash, e.now())
		e.save()
	}
	return &empty{}, nil
}

// authenticatedClient returns a client whose secret, if it has one, is
// secret. e.mu must be held.
func (e *Emulator) authenticatedClient(id, secret string) (*client, error) {
	c, err := e.client(id)
	if err != nil {
		return nil, err
	}
	if c.ClientSecret != "" && !hmac.Equal([]byte(secret), []byte(c.ClientSecret)) {
		return nil, apiErr("NotAuthorizedException", "Client "+id+" is configured with secret but ClientSecret was not received or is wrong.")
	}
	return c, nil
}

// checkSecretHash checks the SECRET_HASH a client with a secret sends.
func checkSecretHash(c *client, username, hash string) error {
	if c.ClientSecret == "" {
		return nil
	}
	if hash == "" {
		return apiErr("NotAuthorizedException", fmt.Sprintf("Client %s is configured with secret but SECRET_HASH was not received", c.ClientID))
	}
	mac := hmac.New(sha256.New, []byte(c.ClientSecret))
	mac.Write([]byte(username + c.ClientID))
	if !hmac.Equal([]byte(hash), []byte(base64.StdEncoding.EncodeToString(mac.Sum(nil)))) {
		return apiErr("NotAuthorizedException", "Unable to verify secret hash for client "+c.ClientID)
	}
	return nil
}

type refreshInput struct {
	ClientId     string `json:"ClientId"`
	ClientSecret string `json:"ClientSecret"`
	RefreshToken string `json:"RefreshToken"`
}

type authenticationResult struct {
	AccessToken  string `json:"AccessToken"`
	ExpiresIn    int    `json:"ExpiresIn"`
	IdToken      string `json:"IdToken,omitempty"`
	RefreshToken string `json:"RefreshToken,omitempty"`
	TokenType    string `json:"TokenType"`
}

func resultOf(t tokens) *authenticationResult {
	return &authenticationResult{AccessToken: t.AccessToken, ExpiresIn: t.ExpiresIn, IdToken: t.IDToken, RefreshToken: t.RefreshToken, TokenType: "Bearer"}
}

type authOutput struct {
	AuthenticationResult *authenticationResult `json:"AuthenticationResult,omitempty"`
	ChallengeName        string                `json:"ChallengeName,omitempty"`
	ChallengeParameters  map[string]string     `json:"ChallengeParameters,omitempty"`
	Session              string                `json:"Session,omitempty"`
	AvailableChallenges  []string              `json:"AvailableChallenges,omitempty"`
}

func (e *Emulator) getTokensFromRefreshToken(_ context.Context, in *refreshInput) (*authOutput, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	c, err := e.authenticatedClient(in.ClientId, in.ClientSecret)
	if err != nil {
		return nil, err
	}
	t, err := e.refresh(c, in.RefreshToken, nil)
	if err != nil {
		return nil, err
	}
	return &authOutput{AuthenticationResult: resultOf(t)}, nil
}

// authSession is a Session value of the sign-up and sign-in actions.
type authSession struct {
	poolID   string
	clientID string
	username string
	// step is what the session may be used for: "confirm" (ConfirmSignUp
	// after SignUp), "sign_in" (InitiateAuth after ConfirmSignUp),
	// "select" (choose a challenge) or "email_otp" (answer one).
	step    string
	expires time.Time
}

// newSession starts an auth session. e.mu must be held.
func (e *Emulator) newSession(c *client, u *User, step string) string {
	id := base64.RawURLEncoding.EncodeToString([]byte(rand.Text() + rand.Text()))
	for key, old := range e.sessions {
		if e.now().After(old.expires) {
			delete(e.sessions, key)
		}
	}
	e.sessions[id] = &authSession{poolID: c.pool.cfg.ID, clientID: c.ClientID, username: u.Username, step: step, expires: e.now().Add(3 * time.Minute)}
	return id
}

// takeSession returns and ends an auth session for step. e.mu must be held.
func (e *Emulator) takeSession(c *client, id, step string) (*authSession, bool) {
	s, ok := e.sessions[id]
	if !ok || s.clientID != c.ClientID || s.step != step || e.now().After(s.expires) {
		return nil, false
	}
	delete(e.sessions, id)
	return s, true
}

type signUpInput struct {
	ClientId       string          `json:"ClientId"`
	SecretHash     string          `json:"SecretHash"`
	Username       string          `json:"Username"`
	Password       string          `json:"Password"`
	UserAttributes []attributeType `json:"UserAttributes"`
}

type signUpOutput struct {
	UserConfirmed       bool         `json:"UserConfirmed"`
	UserSub             string       `json:"UserSub"`
	CodeDeliveryDetails codeDelivery `json:"CodeDeliveryDetails"`
	Session             string       `json:"Session,omitempty"`
}

// signUp adds an unconfirmed user and sends them a confirmation code.
// Passwords are accepted and ignored.
func (e *Emulator) signUp(_ context.Context, in *signUpInput) (*signUpOutput, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	c, err := e.client(in.ClientId)
	if err != nil {
		return nil, err
	}
	if err := checkSecretHash(c, in.Username, in.SecretHash); err != nil {
		return nil, err
	}
	attrs := map[string]string{}
	for _, a := range in.UserAttributes {
		if a.Name == "sub" || a.Name == "identities" || a.Name == "email_verified" {
			continue
		}
		attrs[a.Name] = a.Value
	}
	u, err := c.pool.createNativeUser(in.Username, attrs, StatusUnconfirmed, e.now())
	if err != nil {
		return nil, err
	}
	delivery := e.sendCode(c.pool, u, u.Attributes["email"], PurposeSignUp)
	e.save()
	return &signUpOutput{UserSub: u.Attributes["sub"], CodeDeliveryDetails: delivery, Session: e.newSession(c, u, "confirm")}, nil
}

type confirmSignUpInput struct {
	ClientId         string `json:"ClientId"`
	SecretHash       string `json:"SecretHash"`
	Username         string `json:"Username"`
	ConfirmationCode string `json:"ConfirmationCode"`
	Session          string `json:"Session"`
}

type sessionOutput struct {
	Session string `json:"Session,omitempty"`
}

// confirmSignUp confirms a user with their code. It returns a session that
// signs them in with InitiateAuth without another code.
func (e *Emulator) confirmSignUp(_ context.Context, in *confirmSignUpInput) (*sessionOutput, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	c, err := e.client(in.ClientId)
	if err != nil {
		return nil, err
	}
	if err := checkSecretHash(c, in.Username, in.SecretHash); err != nil {
		return nil, err
	}
	u, err := c.pool.requireUser(in.Username)
	if err != nil {
		return nil, err
	}
	if u.Status != StatusUnconfirmed {
		return nil, apiErr("NotAuthorizedException", "User cannot be confirmed. Current status is "+u.Status)
	}
	if err := e.takeCode(c.pool, u, PurposeSignUp, in.ConfirmationCode); err != nil {
		return nil, err
	}
	u.Status = StatusConfirmed
	u.Attributes["email_verified"] = "true"
	u.Modified = e.now()
	e.save()
	return &sessionOutput{Session: e.newSession(c, u, "sign_in")}, nil
}

type resendInput struct {
	ClientId   string `json:"ClientId"`
	SecretHash string `json:"SecretHash"`
	Username   string `json:"Username"`
}

func (e *Emulator) resendConfirmationCode(_ context.Context, in *resendInput) (*codeDeliveryOutput, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	c, err := e.client(in.ClientId)
	if err != nil {
		return nil, err
	}
	if err := checkSecretHash(c, in.Username, in.SecretHash); err != nil {
		return nil, err
	}
	u, err := c.pool.requireUser(in.Username)
	if err != nil {
		return nil, err
	}
	if u.Status != StatusUnconfirmed {
		return nil, apiErr("InvalidParameterException", "User is already confirmed.")
	}
	return &codeDeliveryOutput{CodeDeliveryDetails: e.sendCode(c.pool, u, u.Attributes["email"], PurposeSignUp)}, nil
}

type initiateAuthInput struct {
	AuthFlow       string            `json:"AuthFlow"`
	ClientId       string            `json:"ClientId"`
	AuthParameters map[string]string `json:"AuthParameters"`
	Session        string            `json:"Session"`
}

// availableChallenges are the first factors the stand-in offers: passwords
// and SMS are not modelled.
var availableChallenges = []string{"EMAIL_OTP"}

func (e *Emulator) initiateAuth(_ context.Context, in *initiateAuthInput) (*authOutput, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	c, err := e.client(in.ClientId)
	if err != nil {
		return nil, err
	}
	params := in.AuthParameters
	switch in.AuthFlow {
	case "REFRESH_TOKEN_AUTH", "REFRESH_TOKEN":
		hash := params["SECRET_HASH"]
		t, err := e.refresh(c, params["REFRESH_TOKEN"], &hash)
		if err != nil {
			return nil, err
		}
		return &authOutput{AuthenticationResult: resultOf(t)}, nil
	case "USER_AUTH":
	default:
		return nil, apiErr("InvalidParameterException", fmt.Sprintf("The local stand-in signs native users in with USER_AUTH and an emailed code only, not %s.", in.AuthFlow))
	}

	if s, ok := e.takeSession(c, in.Session, "sign_in"); ok {
		u, err := c.pool.requireUser(s.username)
		if err != nil {
			return nil, err
		}
		t, err := e.startSession(issueRequest{user: u, client: c, scope: adminScope})
		if err != nil {
			return nil, err
		}
		return &authOutput{AuthenticationResult: resultOf(t)}, nil
	}

	u, err := e.nativeUser(c, params["USERNAME"])
	if err != nil {
		return nil, err
	}
	if err := checkSecretHash(c, params["USERNAME"], params["SECRET_HASH"]); err != nil {
		return nil, err
	}
	if params["PREFERRED_CHALLENGE"] == "EMAIL_OTP" {
		return e.emailOTPChallenge(c, u), nil
	}
	return &authOutput{ChallengeName: "SELECT_CHALLENGE", Session: e.newSession(c, u, "select"), AvailableChallenges: availableChallenges}, nil
}

// nativeUser returns the user who may sign in natively as name. e.mu must
// be held.
func (e *Emulator) nativeUser(c *client, name string) (*User, error) {
	u := c.pool.findUser(name)
	switch {
	case u == nil || u.Status == StatusExternal:
		return nil, apiErr("UserNotFoundException", "User does not exist.")
	case !u.Enabled:
		return nil, apiErr("NotAuthorizedException", "User is disabled.")
	case u.Status == StatusUnconfirmed:
		return nil, apiErr("UserNotConfirmedException", "User is not confirmed.")
	case u.Attributes["email"] == "":
		return nil, apiErr("InvalidParameterException", "The user has no email address to send a code to.")
	}
	return u, nil
}

// emailOTPChallenge sends a sign-in code. e.mu must be held.
func (e *Emulator) emailOTPChallenge(c *client, u *User) *authOutput {
	delivery := e.sendCode(c.pool, u, u.Attributes["email"], PurposeSignIn)
	return &authOutput{
		ChallengeName: "EMAIL_OTP",
		Session:       e.newSession(c, u, "email_otp"),
		ChallengeParameters: map[string]string{
			"CODE_DELIVERY_DELIVERY_MEDIUM": delivery.DeliveryMedium,
			"CODE_DELIVERY_DESTINATION":     delivery.Destination,
		},
		AvailableChallenges: availableChallenges,
	}
}

type respondInput struct {
	ClientId           string            `json:"ClientId"`
	ChallengeName      string            `json:"ChallengeName"`
	Session            string            `json:"Session"`
	ChallengeResponses map[string]string `json:"ChallengeResponses"`
}

func (e *Emulator) respondToAuthChallenge(_ context.Context, in *respondInput) (*authOutput, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	c, err := e.client(in.ClientId)
	if err != nil {
		return nil, err
	}
	invalidSession := apiErr("NotAuthorizedException", "Invalid session for the user.")
	responses := in.ChallengeResponses
	switch in.ChallengeName {
	case "SELECT_CHALLENGE":
		s, ok := e.takeSession(c, in.Session, "select")
		if !ok {
			return nil, invalidSession
		}
		if responses["ANSWER"] != "EMAIL_OTP" {
			return nil, apiErr("InvalidParameterException", "The local stand-in offers only EMAIL_OTP.")
		}
		u, err := e.nativeUser(c, s.username)
		if err != nil {
			return nil, err
		}
		return e.emailOTPChallenge(c, u), nil

	case "EMAIL_OTP":
		s, ok := e.sessions[in.Session]
		if !ok || s.clientID != c.ClientID || s.step != "email_otp" || e.now().After(s.expires) {
			return nil, invalidSession
		}
		u, err := e.nativeUser(c, s.username)
		if err != nil {
			return nil, err
		}
		if err := checkSecretHash(c, responses["USERNAME"], responses["SECRET_HASH"]); err != nil {
			return nil, err
		}
		// A wrong code leaves the session open for another try.
		if err := e.takeCode(c.pool, u, PurposeSignIn, responses["EMAIL_OTP_CODE"]); err != nil {
			return nil, err
		}
		delete(e.sessions, in.Session)
		t, err := e.startSession(issueRequest{user: u, client: c, scope: adminScope})
		if err != nil {
			return nil, err
		}
		return &authOutput{AuthenticationResult: resultOf(t)}, nil
	}
	return nil, apiErr("InvalidParameterException", fmt.Sprintf("The local stand-in does not implement the %s challenge.", in.ChallengeName))
}
