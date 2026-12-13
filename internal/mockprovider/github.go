package mockprovider

import (
	"net/http"
	"strconv"
)

// GitHub OAuth apps and the REST API.
// https://docs.github.com/en/apps/oauth-apps/building-oauth-apps/authorizing-oauth-apps

func (s *Server) githubToken(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		oauthError(w, http.StatusBadRequest, "invalid_request", "")
		return
	}
	if s.fault(GitHub, "token") {
		oauthError(w, http.StatusInternalServerError, "server_error", "fault switch: token")
		return
	}
	id, secret := requestCredentials(r)
	g, accessToken, rerr := s.redeem(tokenRequest{
		provider: GitHub, clientID: id, clientSecret: secret,
		code: r.Form.Get("code"), redirectURI: r.Form.Get("redirect_uri"), verifier: r.Form.Get("code_verifier"),
	})
	// GitHub reports token errors with status 200.
	switch {
	case rerr != nil && rerr.client:
		oauthError(w, http.StatusOK, "incorrect_client_credentials", "The client_id and/or client_secret passed are incorrect.")
		return
	case rerr != nil:
		oauthError(w, http.StatusOK, "bad_verification_code", "The code passed is incorrect or expired.")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"access_token": accessToken, "token_type": "bearer", "scope": g.scope})
}

func (s *Server) githubUser(w http.ResponseWriter, r *http.Request) {
	_, _, p, ok := s.session(r, GitHub)
	if !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]any{"message": "Bad credentials", "status": "401"})
		return
	}
	if s.fault(GitHub, "userinfo") {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"message": "fault switch: userinfo"})
		return
	}
	id, _ := strconv.ParseInt(GitHubID(p), 10, 64)
	// The public email is set only for a verified address.
	var email any
	if address := p.EmailAt(GitHub); address != "" && p.emailVerified() {
		email = address
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"id": id, "login": Username(p), "name": p.Name, "avatar_url": s.pictureURL(p), "email": email,
	})
}

func (s *Server) githubEmails(w http.ResponseWriter, r *http.Request) {
	_, _, p, ok := s.session(r, GitHub)
	if !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]any{"message": "Bad credentials", "status": "401"})
		return
	}
	emails := []map[string]any{}
	if address := p.EmailAt(GitHub); address != "" {
		emails = append(emails, map[string]any{"email": address, "primary": true, "verified": p.emailVerified(), "visibility": "public"})
	}
	writeJSON(w, http.StatusOK, emails)
}
