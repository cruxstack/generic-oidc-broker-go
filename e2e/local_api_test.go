package e2e

import (
	"context"
	"errors"
	"net/http"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/credentials"
	cip "github.com/aws/aws-sdk-go-v2/service/cognitoidentityprovider"
	"github.com/aws/aws-sdk-go-v2/service/cognitoidentityprovider/types"
	"github.com/aws/smithy-go"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cruxstack/generic-oidc-broker/e2e/testutil"
)

// sdk returns an AWS SDK client for local mode's cognito-idp API. It signs
// its requests, which local mode accepts unchecked, and does not retry.
func sdk(l *testutil.Local) *cip.Client {
	return cip.New(cip.Options{
		Region:           "us-east-1",
		BaseEndpoint:     aws.String(l.PlainURL),
		Credentials:      credentials.NewStaticCredentialsProvider("local", "local", ""),
		RetryMaxAttempts: 1,
	})
}

func errorCode(err error) string {
	var apiErr smithy.APIError
	if errors.As(err, &apiErr) {
		return apiErr.ErrorCode()
	}
	return ""
}

func attr(attrs []types.AttributeType, name string) string {
	for _, a := range attrs {
		if aws.ToString(a.Name) == name {
			return aws.ToString(a.Value)
		}
	}
	return ""
}

func TestLocalAPI_ListUsers(t *testing.T) {
	l := testutil.NewLocal(t)
	l.SignInTokens("Google", "alice")
	l.SignInTokens("Google", "bob")
	l.SignInTokens("Facebook", "carol")
	ctx, api := context.Background(), sdk(l)

	all, err := api.ListUsers(ctx, &cip.ListUsersInput{UserPoolId: aws.String(testutil.LocalPool)})
	require.NoError(t, err)
	assert.Len(t, all.Users, 3)

	for filter, want := range map[string]int{
		`email = "alice@example.com"`:               1,
		`email = "ALICE@example.com"`:               1,
		`email ^= "b"`:                              1,
		`username ^= "google_"`:                     2,
		`username ^= "Google_"`:                     0,
		`cognito:user_status = "external_provider"`: 3,
		`status = "Enabled"`:                        3,
		`name = "Carol Example"`:                    1,
		`email = "nobody@example.com"`:              0,
	} {
		out, err := api.ListUsers(ctx, &cip.ListUsersInput{UserPoolId: aws.String(testutil.LocalPool), Filter: aws.String(filter)})
		require.NoError(t, err, filter)
		assert.Len(t, out.Users, want, filter)
	}

	page, err := api.ListUsers(ctx, &cip.ListUsersInput{UserPoolId: aws.String(testutil.LocalPool), Limit: aws.Int32(2), AttributesToGet: []string{"email"}})
	require.NoError(t, err)
	require.Len(t, page.Users, 2)
	assert.Len(t, page.Users[0].Attributes, 1)
	require.NotNil(t, page.PaginationToken)
	rest, err := api.ListUsers(ctx, &cip.ListUsersInput{UserPoolId: aws.String(testutil.LocalPool), PaginationToken: page.PaginationToken})
	require.NoError(t, err)
	assert.Len(t, rest.Users, 1)

	_, err = api.ListUsers(ctx, &cip.ListUsersInput{UserPoolId: aws.String(testutil.LocalPool), Filter: aws.String(`custom:team = "x"`)})
	assert.Equal(t, "InvalidParameterException", errorCode(err))
	_, err = api.ListUsers(ctx, &cip.ListUsersInput{UserPoolId: aws.String("us-east-1_Missing")})
	assert.Equal(t, "ResourceNotFoundException", errorCode(err))
}

// A native user signs up, confirms with the emailed code and is signed in
// by the session ConfirmSignUp returns. Later sign-ins use an emailed code.
func TestLocalAPI_SignUpAndEmailOTP(t *testing.T) {
	l := testutil.NewLocal(t)
	ctx, api := context.Background(), sdk(l)
	email := "dana@example.com"

	signUp, err := api.SignUp(ctx, &cip.SignUpInput{
		ClientId:       aws.String(testutil.LocalClient),
		Username:       aws.String(email),
		UserAttributes: []types.AttributeType{{Name: aws.String("name"), Value: aws.String("Dana Example")}},
	})
	require.NoError(t, err)
	assert.False(t, signUp.UserConfirmed)
	assert.Equal(t, "EMAIL", string(signUp.CodeDeliveryDetails.DeliveryMedium))
	assert.Equal(t, "d***@e***", aws.ToString(signUp.CodeDeliveryDetails.Destination))

	_, err = api.InitiateAuth(ctx, &cip.InitiateAuthInput{
		ClientId: aws.String(testutil.LocalClient), AuthFlow: types.AuthFlowTypeUserAuth,
		AuthParameters: map[string]string{"USERNAME": email},
	})
	assert.Equal(t, "UserNotConfirmedException", errorCode(err))

	_, err = api.ConfirmSignUp(ctx, &cip.ConfirmSignUpInput{ClientId: aws.String(testutil.LocalClient), Username: aws.String(email), ConfirmationCode: aws.String("000000x")})
	assert.Equal(t, "CodeMismatchException", errorCode(err))

	confirmed, err := api.ConfirmSignUp(ctx, &cip.ConfirmSignUpInput{
		ClientId: aws.String(testutil.LocalClient), Username: aws.String(email),
		ConfirmationCode: aws.String(l.Code(email)), Session: signUp.Session,
	})
	require.NoError(t, err)
	_, err = api.ResendConfirmationCode(ctx, &cip.ResendConfirmationCodeInput{ClientId: aws.String(testutil.LocalClient), Username: aws.String(email)})
	assert.Equal(t, "InvalidParameterException", errorCode(err))

	auto, err := api.InitiateAuth(ctx, &cip.InitiateAuthInput{
		ClientId: aws.String(testutil.LocalClient), AuthFlow: types.AuthFlowTypeUserAuth,
		AuthParameters: map[string]string{"USERNAME": email}, Session: confirmed.Session,
	})
	require.NoError(t, err)
	require.NotNil(t, auto.AuthenticationResult)
	_, id := l.Verify(aws.ToString(auto.AuthenticationResult.IdToken))
	assert.Equal(t, aws.ToString(signUp.UserSub), id["sub"])
	assert.Equal(t, aws.ToString(signUp.UserSub), id["cognito:username"], "in a pool that signs in by email, the username is the sub")
	assert.Equal(t, true, id["email_verified"])
	assert.NotContains(t, id, "identities")
	_, access := l.Verify(aws.ToString(auto.AuthenticationResult.AccessToken))
	assert.Equal(t, "aws.cognito.signin.user.admin", access["scope"])

	started, err := api.InitiateAuth(ctx, &cip.InitiateAuthInput{
		ClientId: aws.String(testutil.LocalClient), AuthFlow: types.AuthFlowTypeUserAuth,
		AuthParameters: map[string]string{"USERNAME": email},
	})
	require.NoError(t, err)
	assert.Equal(t, types.ChallengeNameTypeSelectChallenge, started.ChallengeName)
	assert.Contains(t, started.AvailableChallenges, types.ChallengeNameTypeEmailOtp)

	challenge, err := api.RespondToAuthChallenge(ctx, &cip.RespondToAuthChallengeInput{
		ClientId: aws.String(testutil.LocalClient), ChallengeName: types.ChallengeNameTypeSelectChallenge, Session: started.Session,
		ChallengeResponses: map[string]string{"USERNAME": email, "ANSWER": "EMAIL_OTP"},
	})
	require.NoError(t, err)
	assert.Equal(t, types.ChallengeNameTypeEmailOtp, challenge.ChallengeName)
	assert.Equal(t, "EMAIL", challenge.ChallengeParameters["CODE_DELIVERY_DELIVERY_MEDIUM"])

	_, err = api.RespondToAuthChallenge(ctx, &cip.RespondToAuthChallengeInput{
		ClientId: aws.String(testutil.LocalClient), ChallengeName: types.ChallengeNameTypeEmailOtp, Session: challenge.Session,
		ChallengeResponses: map[string]string{"USERNAME": email, "EMAIL_OTP_CODE": "wrong"},
	})
	assert.Equal(t, "CodeMismatchException", errorCode(err))

	signedIn, err := api.RespondToAuthChallenge(ctx, &cip.RespondToAuthChallengeInput{
		ClientId: aws.String(testutil.LocalClient), ChallengeName: types.ChallengeNameTypeEmailOtp, Session: challenge.Session,
		ChallengeResponses: map[string]string{"USERNAME": email, "EMAIL_OTP_CODE": l.Code(email)},
	})
	require.NoError(t, err)
	require.NotNil(t, signedIn.AuthenticationResult)

	direct, err := api.InitiateAuth(ctx, &cip.InitiateAuthInput{
		ClientId: aws.String(testutil.LocalClient), AuthFlow: types.AuthFlowTypeUserAuth,
		AuthParameters: map[string]string{"USERNAME": email, "PREFERRED_CHALLENGE": "EMAIL_OTP"},
	})
	require.NoError(t, err)
	assert.Equal(t, types.ChallengeNameTypeEmailOtp, direct.ChallengeName)

	refreshed, err := api.InitiateAuth(ctx, &cip.InitiateAuthInput{
		ClientId: aws.String(testutil.LocalClient), AuthFlow: types.AuthFlowTypeRefreshTokenAuth,
		AuthParameters: map[string]string{"REFRESH_TOKEN": aws.ToString(signedIn.AuthenticationResult.RefreshToken)},
	})
	require.NoError(t, err)
	assert.NotEmpty(t, aws.ToString(refreshed.AuthenticationResult.IdToken))
}

func TestLocalAPI_EmailChangeAndVerification(t *testing.T) {
	l := testutil.NewLocal(t)
	ctx, api := context.Background(), sdk(l)
	var minted struct {
		Username    string `json:"username"`
		AccessToken string `json:"access_token"`
	}
	require.Equal(t, http.StatusOK, l.Admin(http.MethodPost, "/admin/cognito/pools/"+testutil.LocalPool+"/sessions", map[string]string{"email": "erin@example.com"}, &minted))

	_, err := api.AdminUpdateUserAttributes(ctx, &cip.AdminUpdateUserAttributesInput{
		UserPoolId: aws.String(testutil.LocalPool), Username: aws.String(minted.Username),
		UserAttributes: []types.AttributeType{{Name: aws.String("email"), Value: aws.String("erin.new@example.com")}},
	})
	require.NoError(t, err)
	user, err := api.AdminGetUser(ctx, &cip.AdminGetUserInput{UserPoolId: aws.String(testutil.LocalPool), Username: aws.String(minted.Username)})
	require.NoError(t, err)
	assert.Equal(t, "erin.new@example.com", attr(user.UserAttributes, "email"))
	assert.Equal(t, "false", attr(user.UserAttributes, "email_verified"))

	sent, err := api.GetUserAttributeVerificationCode(ctx, &cip.GetUserAttributeVerificationCodeInput{AccessToken: aws.String(minted.AccessToken), AttributeName: aws.String("email")})
	require.NoError(t, err)
	assert.Equal(t, "e***@e***", aws.ToString(sent.CodeDeliveryDetails.Destination))

	_, err = api.VerifyUserAttribute(ctx, &cip.VerifyUserAttributeInput{AccessToken: aws.String(minted.AccessToken), AttributeName: aws.String("email"), Code: aws.String(l.Code(minted.Username))})
	require.NoError(t, err)
	me, err := api.GetUser(ctx, &cip.GetUserInput{AccessToken: aws.String(minted.AccessToken)})
	require.NoError(t, err)
	assert.Equal(t, "erin.new@example.com", attr(me.UserAttributes, "email"))
	assert.Equal(t, "true", attr(me.UserAttributes, "email_verified"))

	_, err = api.AdminUpdateUserAttributes(ctx, &cip.AdminUpdateUserAttributesInput{
		UserPoolId: aws.String(testutil.LocalPool), Username: aws.String(minted.Username),
		UserAttributes: []types.AttributeType{
			{Name: aws.String("email"), Value: aws.String("erin@example.org")},
			{Name: aws.String("email_verified"), Value: aws.String("true")},
		},
	})
	require.NoError(t, err)
	user, err = api.AdminGetUser(ctx, &cip.AdminGetUserInput{UserPoolId: aws.String(testutil.LocalPool), Username: aws.String(minted.Username)})
	require.NoError(t, err)
	assert.Equal(t, "true", attr(user.UserAttributes, "email_verified"), "email_verified=true in the update skips verification")
}

func TestLocalAPI_SignOutAndRevoke(t *testing.T) {
	l := testutil.NewLocal(t)
	ctx, api := context.Background(), sdk(l)
	tokens := l.SignInTokens("Google", "alice")

	_, err := api.GetUser(ctx, &cip.GetUserInput{AccessToken: aws.String(tokens.AccessToken)})
	assert.Equal(t, "NotAuthorizedException", errorCode(err), "a token without aws.cognito.signin.user.admin may not call GetUser")

	var minted struct {
		AccessToken  string `json:"access_token"`
		RefreshToken string `json:"refresh_token"`
	}
	l.Admin(http.MethodPost, "/admin/cognito/pools/"+testutil.LocalPool+"/sessions", map[string]string{"email": "frank@example.com"}, &minted)
	_, err = api.GetUser(ctx, &cip.GetUserInput{AccessToken: aws.String(minted.AccessToken)})
	require.NoError(t, err)

	_, err = api.RevokeToken(ctx, &cip.RevokeTokenInput{ClientId: aws.String(testutil.LocalClient), Token: aws.String(tokens.RefreshToken)})
	require.NoError(t, err)
	_, err = api.GetTokensFromRefreshToken(ctx, &cip.GetTokensFromRefreshTokenInput{ClientId: aws.String(testutil.LocalClient), RefreshToken: aws.String(tokens.RefreshToken)})
	assert.Equal(t, "NotAuthorizedException", errorCode(err))

	_, err = api.GlobalSignOut(ctx, &cip.GlobalSignOutInput{AccessToken: aws.String(minted.AccessToken)})
	require.NoError(t, err)
	_, err = api.GetUser(ctx, &cip.GetUserInput{AccessToken: aws.String(minted.AccessToken)})
	assert.Equal(t, "NotAuthorizedException", errorCode(err))
	_, err = api.GetTokensFromRefreshToken(ctx, &cip.GetTokensFromRefreshTokenInput{ClientId: aws.String(testutil.LocalClient), RefreshToken: aws.String(minted.RefreshToken)})
	assert.Equal(t, "NotAuthorizedException", errorCode(err))
}

func TestLocalAPI_UnknownActionAndThrottling(t *testing.T) {
	l := testutil.NewLocal(t)
	ctx, api := context.Background(), sdk(l)

	_, err := api.CreateGroup(ctx, &cip.CreateGroupInput{UserPoolId: aws.String(testutil.LocalPool), GroupName: aws.String("admins")})
	assert.Equal(t, "UnknownOperationException", errorCode(err))

	require.Equal(t, http.StatusOK, l.Admin(http.MethodPut, "/admin/faults", map[string]any{"cognito": []string{"ListUsers"}}, nil))
	_, err = api.ListUsers(ctx, &cip.ListUsersInput{UserPoolId: aws.String(testutil.LocalPool)})
	var throttled *types.TooManyRequestsException
	assert.ErrorAs(t, err, &throttled)
	_, err = api.AdminGetUser(ctx, &cip.AdminGetUserInput{UserPoolId: aws.String(testutil.LocalPool), Username: aws.String("nobody")})
	var notFound *types.UserNotFoundException
	assert.ErrorAs(t, err, &notFound, "only the switched action is throttled")

	require.Equal(t, http.StatusOK, l.Admin(http.MethodPut, "/admin/faults", map[string]any{"cognito": []string{}}, nil))
	_, err = api.ListUsers(ctx, &cip.ListUsersInput{UserPoolId: aws.String(testutil.LocalPool)})
	require.NoError(t, err)
}

func TestLocal_MintedSession(t *testing.T) {
	l := testutil.NewLocal(t)
	issued := time.Now().Add(-30 * time.Minute).Truncate(time.Second)
	var minted struct {
		Username    string `json:"username"`
		IDToken     string `json:"id_token"`
		AccessToken string `json:"access_token"`
	}
	status := l.Admin(http.MethodPost, "/admin/cognito/pools/"+testutil.LocalPool+"/sessions",
		map[string]any{"email": "gina@example.com", "issued_at": issued}, &minted)
	require.Equal(t, http.StatusOK, status)
	_, id := l.Verify(minted.IDToken)
	assert.Equal(t, float64(issued.Unix()), id["iat"])
	assert.Equal(t, float64(issued.Add(time.Hour).Unix()), id["exp"])
	assert.Equal(t, "gina@example.com", id["email"])

	user, err := sdk(l).AdminGetUser(context.Background(), &cip.AdminGetUserInput{UserPoolId: aws.String(testutil.LocalPool), Username: aws.String("gina@example.com")})
	require.NoError(t, err)
	assert.Equal(t, types.UserStatusTypeConfirmed, user.UserStatus)
	assert.Equal(t, minted.Username, aws.ToString(user.Username))
}
