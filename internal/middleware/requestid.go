package middleware

import (
	"context"
	"crypto/rand"
	"net/http"

	chimw "github.com/go-chi/chi/v5/middleware"
)

// RequestID gives each request a random ID for its log line, readable with
// chi's GetReqID. Unlike chi's RequestID, it ignores the X-Request-Id
// header, which clients could set to forge or merge log entries.
func RequestID(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ctx := context.WithValue(r.Context(), chimw.RequestIDKey, rand.Text())
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}
