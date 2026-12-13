package mockprovider

import (
	"crypto/rand"
	"crypto/subtle"
	"fmt"
	"net/http"
	"regexp"
	"slices"
	"strings"
)

// Facebook Login and the Graph API.
// https://developers.facebook.com/docs/facebook-login/guides/advanced/manual-flow
// https://developers.facebook.com/docs/graph-api/guides/error-handling

var (
	graphVersionPattern = regexp.MustCompile(`^v\d+\.\d+$`)
	graphIDPattern      = regexp.MustCompile(`^\d+$`)
)

// graphVersion answers 404 for a path whose version segment, if any, is
// not a Graph API version such as v27.0.
func graphVersion(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if v := r.PathValue("version"); v != "" && !graphVersionPattern.MatchString(v) {
			http.NotFound(w, r)
			return
		}
		next(w, r)
	}
}

// graphError writes a Graph API error.
func graphError(w http.ResponseWriter, status int, typ string, code, subcode int, message string) {
	body := map[string]any{"message": message, "type": typ, "code": code, "fbtrace_id": rand.Text()[:11]}
	if subcode != 0 {
		body["error_subcode"] = subcode
	}
	writeJSON(w, status, map[string]any{"error": body})
}

func (s *Server) facebookToken(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		graphError(w, http.StatusBadRequest, "OAuthException", 100, 0, "Invalid request")
		return
	}
	if s.fault(Facebook, "token") {
		graphError(w, http.StatusInternalServerError, "OAuthException", 2, 0, "An unexpected error has occurred. Please retry your request later.")
		return
	}
	_, accessToken, rerr := s.redeem(tokenRequest{
		provider: Facebook, clientID: r.Form.Get("client_id"), clientSecret: r.Form.Get("client_secret"),
		code: r.Form.Get("code"), redirectURI: r.Form.Get("redirect_uri"), verifier: r.Form.Get("code_verifier"),
	})
	switch {
	case rerr != nil && rerr.client:
		graphError(w, http.StatusBadRequest, "OAuthException", 1, 0, "Error validating client secret.")
		return
	case rerr != nil:
		graphError(w, http.StatusBadRequest, "OAuthException", 100, 36009, "Invalid verification code format: "+rerr.description)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"access_token": accessToken, "token_type": "bearer", "expires_in": 5183944})
}

// facebookProfile is everything /me can return about p, for app.
func (s *Server) facebookProfile(p Person, app App, email string) map[string]any {
	profile := map[string]any{
		"id":                 FacebookID(p, app.ClientID),
		"name":               p.Name,
		"token_for_business": FacebookBusinessToken(p, app.Business),
		"picture":            map[string]any{"data": map[string]any{"url": s.pictureURL(p), "is_silhouette": p.Picture == ""}},
	}
	if first, last, ok := strings.Cut(p.Name, " "); ok {
		profile["first_name"], profile["last_name"] = first, last
	}
	if email != "" {
		profile["email"] = email
	}
	return profile
}

// pickFields returns the requested fields of profile: id and name when
// none are asked for, and always id.
func pickFields(profile map[string]any, fields string) map[string]any {
	names := []string{"id", "name"}
	if fields != "" {
		names = []string{"id"}
		for field := range strings.SplitSeq(fields, ",") {
			// Drop modifiers and nested selections, as in picture.type(large).
			name := strings.TrimSpace(field)
			if i := strings.IndexAny(name, ".({"); i >= 0 {
				name = name[:i]
			}
			names = append(names, name)
		}
	}
	picked := map[string]any{}
	for _, name := range names {
		if value, ok := profile[name]; ok {
			picked[name] = value
		}
	}
	return picked
}

// facebookMe is the Graph API /me node of the access token's user.
func (s *Server) facebookMe(w http.ResponseWriter, r *http.Request) {
	token, g, p, ok := s.session(r, Facebook)
	if !ok {
		graphError(w, http.StatusBadRequest, "OAuthException", 190, 0, "Invalid OAuth access token - Cannot parse access token")
		return
	}
	if s.fault(Facebook, "userinfo") {
		graphError(w, http.StatusInternalServerError, "OAuthException", 2, 0, "An unexpected error has occurred. Please retry your request later.")
		return
	}
	query := r.URL.Query()
	if query.Has("appsecret_proof") {
		if subtle.ConstantTimeCompare([]byte(query.Get("appsecret_proof")), []byte(appSecretProof(token, g.app.ClientSecret))) != 1 {
			graphError(w, http.StatusBadRequest, "GraphMethodException", 100, 0, "Invalid appsecret_proof provided in the API argument")
			return
		}
	}
	email := ""
	if hasScope(g.scope, "email") {
		email = g.email(p)
	}
	writeJSON(w, http.StatusOK, pickFields(s.facebookProfile(p, g.app, email), query.Get("fields")))
}

// facebookObject looks up a user by app-scoped ID with the app's own access
// token, "{app-id}|{app-secret}".
func (s *Server) facebookObject(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if !graphIDPattern.MatchString(id) {
		http.NotFound(w, r)
		return
	}
	query := r.URL.Query()
	token := query.Get("access_token")
	if bearer, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer "); ok {
		token = bearer
	}
	appID, secret, _ := strings.Cut(token, "|")
	app, ok := s.app(Facebook, appID)
	if !ok || !s.registered(Facebook) || subtle.ConstantTimeCompare([]byte(secret), []byte(app.ClientSecret)) != 1 {
		graphError(w, http.StatusBadRequest, "OAuthException", 190, 0, "Invalid OAuth access token - Cannot parse access token")
		return
	}
	if s.fault(Facebook, "rate_limit") {
		graphError(w, http.StatusBadRequest, "OAuthException", 4, 0, "(#4) Application request limit reached")
		return
	}
	if proof := query.Get("appsecret_proof"); proof != "" &&
		subtle.ConstantTimeCompare([]byte(proof), []byte(appSecretProof(token, app.ClientSecret))) != 1 {
		graphError(w, http.StatusBadRequest, "GraphMethodException", 100, 0, "Invalid appsecret_proof provided in the API argument")
		return
	}
	people := s.People()
	i := slices.IndexFunc(people, func(p Person) bool { return FacebookID(p, app.ClientID) == id })
	if i < 0 {
		graphError(w, http.StatusBadRequest, "GraphMethodException", 100, 33, fmt.Sprintf(
			"Unsupported get request. Object with ID '%s' does not exist, cannot be loaded due to missing permissions, or does not support this operation. Please read the Graph API documentation at https://developers.facebook.com/docs/graph-api", id))
		return
	}
	writeJSON(w, http.StatusOK, pickFields(s.facebookProfile(people[i], app, ""), query.Get("fields")))
}
