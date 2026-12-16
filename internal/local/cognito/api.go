package cognito

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"slices"
	"strings"
)

// The cognito-idp API uses the AWS JSON 1.1 protocol: POST / with the
// action in X-Amz-Target and a JSON body. Errors carry their type in __type
// and the x-amzn-ErrorType header. Request signatures are not checked.

// maxAPIBodyBytes bounds an API request body.
const maxAPIBodyBytes = 1 << 20

// APIError is an error the API returns.
type APIError struct {
	Type    string
	Message string
	Status  int
}

func (e *APIError) Error() string {
	return e.Type + ": " + e.Message
}

func apiErr(typ, message string) *APIError {
	return &APIError{Type: typ, Message: message, Status: http.StatusBadRequest}
}

// action runs an API action on a JSON request body.
type action func(e *Emulator, ctx context.Context, body []byte) (any, error)

// op adapts a typed action method.
func op[In, Out any](f func(*Emulator, context.Context, *In) (*Out, error)) action {
	return func(e *Emulator, ctx context.Context, body []byte) (any, error) {
		in := new(In)
		if len(body) > 0 {
			if err := json.Unmarshal(body, in); err != nil {
				return nil, apiErr("SerializationException", "The request body could not be read: "+err.Error())
			}
		}
		return f(e, ctx, in)
	}
}

// apiActions are the implemented actions. Any other answers
// UnknownOperationException. To add one, write a method that takes and
// returns the action's request and response shapes, and list it here.
var apiActions map[string]action

func init() {
	apiActions = map[string]action{
		"AdminDisableUser":                 op((*Emulator).adminDisableUser),
		"AdminEnableUser":                  op((*Emulator).adminEnableUser),
		"AdminGetUser":                     op((*Emulator).adminGetUser),
		"AdminUpdateUserAttributes":        op((*Emulator).adminUpdateUserAttributes),
		"ConfirmSignUp":                    op((*Emulator).confirmSignUp),
		"GetTokensFromRefreshToken":        op((*Emulator).getTokensFromRefreshToken),
		"GetUser":                          op((*Emulator).getUser),
		"GetUserAttributeVerificationCode": op((*Emulator).getUserAttributeVerificationCode),
		"GlobalSignOut":                    op((*Emulator).globalSignOut),
		"InitiateAuth":                     op((*Emulator).initiateAuth),
		"ListUsers":                        op((*Emulator).listUsers),
		"ResendConfirmationCode":           op((*Emulator).resendConfirmationCode),
		"RespondToAuthChallenge":           op((*Emulator).respondToAuthChallenge),
		"RevokeToken":                      op((*Emulator).revokeToken),
		"SignUp":                           op((*Emulator).signUp),
		"VerifyUserAttribute":              op((*Emulator).verifyUserAttribute),
	}
}

// Actions returns the names of the implemented API actions.
func Actions() []string {
	names := make([]string, 0, len(apiActions))
	for name := range apiActions {
		names = append(names, name)
	}
	slices.Sort(names)
	return names
}

// ServeAPI handles a cognito-idp request for the named action.
func (e *Emulator) ServeAPI(w http.ResponseWriter, r *http.Request, name string) {
	run, ok := apiActions[name]
	if !ok {
		e.logger.Info("unknown cognito-idp action", "action", name)
		WriteAPIError(w, &APIError{Type: "UnknownOperationException", Message: "The local Cognito stand-in does not implement " + name + ".", Status: http.StatusBadRequest})
		return
	}
	// Local mode doesn't verify IAM credentials for administrative actions.
	if strings.HasPrefix(name, "Admin") || name == "ListUsers" {
		if err := http.NewCrossOriginProtection().Check(r); err != nil {
			WriteAPIError(w, &APIError{Type: "AccessDeniedException", Message: err.Error(), Status: http.StatusForbidden})
			return
		}
	}
	e.mu.Lock()
	throttled := slices.Contains(e.throttled, name)
	e.mu.Unlock()
	if throttled {
		WriteAPIError(w, apiErr("TooManyRequestsException", "Rate exceeded"))
		return
	}

	body, err := io.ReadAll(io.LimitReader(r.Body, maxAPIBodyBytes))
	if err != nil {
		WriteAPIError(w, apiErr("SerializationException", "The request body could not be read."))
		return
	}
	out, err := run(e, r.Context(), body)
	if err != nil {
		var apiError *APIError
		if !errors.As(err, &apiError) {
			e.logger.Error("cognito-idp action failed", "action", name, "error", err)
			apiError = &APIError{Type: "InternalErrorException", Message: "Internal error", Status: http.StatusInternalServerError}
		}
		e.logger.Info("cognito-idp action refused", "action", name, "type", apiError.Type)
		WriteAPIError(w, apiError)
		return
	}
	e.logger.Info("cognito-idp action", "action", name)
	w.Header().Set("Content-Type", "application/x-amz-json-1.1")
	w.Header().Set("X-Amzn-Requestid", newUUID())
	_ = json.NewEncoder(w).Encode(out)
}

// WriteAPIError writes an error response of the AWS JSON protocol.
func WriteAPIError(w http.ResponseWriter, err *APIError) {
	w.Header().Set("Content-Type", "application/x-amz-json-1.1")
	w.Header().Set("X-Amzn-Errortype", err.Type)
	w.Header().Set("X-Amzn-Requestid", newUUID())
	w.WriteHeader(err.Status)
	_ = json.NewEncoder(w).Encode(map[string]string{"__type": err.Type, "message": err.Message})
}
