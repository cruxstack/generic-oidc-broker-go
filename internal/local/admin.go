package local

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"

	"github.com/cruxstack/generic-oidc-broker/internal/local/cognito"
	"github.com/cruxstack/generic-oidc-broker/internal/mockprovider"
)

// adminRoutes are listed by GET /admin/.
var adminRoutes = []string{
	"GET /admin/people",
	"POST /admin/people",
	"GET /admin/cognito/pools/{pool}/users",
	"GET /admin/cognito/pools/{pool}/codes?user={username or email}",
	"POST /admin/cognito/pools/{pool}/sessions",
	"GET /admin/faults",
	"PUT /admin/faults",
	"POST /admin/reset",
}

// admin serves JSON routes for tests and developers. They have no
// authentication: local mode listens on loopback by default.
func (l *Local) admin(s *stack) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /admin/{$}", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, map[string]any{"routes": adminRoutes})
	})

	mux.HandleFunc("GET /admin/people", func(w http.ResponseWriter, _ *http.Request) {
		people := []mockprovider.Description{}
		for _, p := range s.standins.People() {
			people = append(people, s.standins.Describe(p))
		}
		writeJSON(w, http.StatusOK, map[string]any{"people": people})
	})
	mux.HandleFunc("POST /admin/people", func(w http.ResponseWriter, r *http.Request) {
		var p mockprovider.Person
		if !readJSON(w, r, &p) {
			return
		}
		saved, err := s.standins.SavePerson(p)
		if err != nil {
			writeError(w, http.StatusBadRequest, err)
			return
		}
		writeJSON(w, http.StatusOK, s.standins.Describe(saved))
	})

	mux.HandleFunc("GET /admin/cognito/pools/{pool}/users", func(w http.ResponseWriter, r *http.Request) {
		users, err := s.cognito.Users(r.PathValue("pool"))
		if err != nil {
			writeError(w, http.StatusNotFound, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"users": users})
	})
	mux.HandleFunc("GET /admin/cognito/pools/{pool}/codes", func(w http.ResponseWriter, r *http.Request) {
		codes, err := s.cognito.Codes(r.PathValue("pool"), r.URL.Query().Get("user"))
		if err != nil {
			writeError(w, http.StatusNotFound, err)
			return
		}
		if codes == nil {
			codes = []cognito.EmailCode{}
		}
		writeJSON(w, http.StatusOK, map[string]any{"codes": codes})
	})
	mux.HandleFunc("POST /admin/cognito/pools/{pool}/sessions", func(w http.ResponseWriter, r *http.Request) {
		var req cognito.MintRequest
		if !readJSON(w, r, &req) {
			return
		}
		req.PoolID = r.PathValue("pool")
		minted, err := s.cognito.Mint(req)
		if err != nil {
			writeError(w, http.StatusBadRequest, err)
			return
		}
		writeJSON(w, http.StatusOK, minted)
	})

	mux.HandleFunc("GET /admin/faults", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, faults{Cognito: s.cognito.Throttled(), Providers: s.standins.Faults()})
	})
	mux.HandleFunc("PUT /admin/faults", func(w http.ResponseWriter, r *http.Request) {
		var f faults
		if !readJSON(w, r, &f) {
			return
		}
		if err := s.standins.SetFaults(f.Providers); err != nil {
			writeError(w, http.StatusBadRequest, err)
			return
		}
		if err := s.cognito.SetThrottled(f.Cognito); err != nil {
			writeError(w, http.StatusBadRequest, err)
			return
		}
		writeJSON(w, http.StatusOK, faults{Cognito: s.cognito.Throttled(), Providers: s.standins.Faults()})
	})

	mux.HandleFunc("POST /admin/reset", func(w http.ResponseWriter, r *http.Request) {
		if err := l.Reset(r.Context()); err != nil {
			writeError(w, http.StatusInternalServerError, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]string{"status": "reset"})
	})
	return mux
}

// faults are the failure switches. Cognito lists API actions that answer
// TooManyRequestsException; Providers lists stand-in faults by provider.
type faults struct {
	Cognito   []string            `json:"cognito"`
	Providers map[string][]string `json:"providers"`
}

const maxAdminBody = 1 << 20

func readJSON(w http.ResponseWriter, r *http.Request, v any) bool {
	dec := json.NewDecoder(io.LimitReader(r.Body, maxAdminBody))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		writeError(w, http.StatusBadRequest, errors.New("the body must be a JSON object: "+err.Error()))
		return false
	}
	return true
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	_ = enc.Encode(v)
}

func writeError(w http.ResponseWriter, status int, err error) {
	writeJSON(w, status, map[string]string{"error": err.Error()})
}
