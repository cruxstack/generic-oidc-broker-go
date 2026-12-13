package local

import (
	"bytes"
	"fmt"
	"net/http"
	"net/smtp"
	"strings"
	"time"

	"github.com/cruxstack/generic-oidc-broker/internal/local/cognito"
)

// awsService is an emulated AWS service of the AWS JSON protocol, which
// takes POST / with the action in X-Amz-Target. To emulate another service,
// implement ServeAPI and list its target prefix in awsServices.
type awsService interface {
	ServeAPI(w http.ResponseWriter, r *http.Request, action string)
}

func (s *stack) awsServices() map[string]awsService {
	return map[string]awsService{cognito.APITarget: s.cognito}
}

// routes serves one stack. The broker gets every path the others leave.
func (l *Local) routes(s *stack) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /{$}", l.index)
	mux.Handle("POST /{$}", withCORS(http.HandlerFunc(s.serveAWS)))
	mux.Handle("OPTIONS /{$}", withCORS(http.NotFoundHandler()))
	mux.HandleFunc("GET /health", func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("ok")) })

	hostedUI := s.cognito.Handler()
	for _, path := range []string{"/login", "/logout", "/error"} {
		mux.Handle(path, hostedUI)
	}
	mux.Handle("/oauth2/", withCORS(hostedUI))
	for _, id := range s.cognito.PoolIDs() {
		mux.Handle("GET /"+id+"/.well-known/", withCORS(hostedUI))
	}
	mux.Handle("/idp/", http.StripPrefix("/idp", s.standins.Handler()))
	mux.Handle("/admin/", l.admin(s))
	mux.Handle("/", withNotice(s.broker.Handler))
	return mux
}

// withCORS lets a page on any origin call Cognito's endpoints, as a browser
// app does when it redeems a code or calls the API. The admin routes are
// left out, so that no page can read or change local mode's state.
func withCORS(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Origin") == "" {
			next.ServeHTTP(w, r)
			return
		}
		h := w.Header()
		h.Set("Access-Control-Allow-Origin", "*")
		h.Set("Access-Control-Expose-Headers", "x-amzn-RequestId, x-amzn-ErrorType, x-amzn-ErrorMessage, Date")
		if r.Method != http.MethodOptions || r.Header.Get("Access-Control-Request-Method") == "" {
			next.ServeHTTP(w, r)
			return
		}
		h.Set("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
		if requested := r.Header.Get("Access-Control-Request-Headers"); requested != "" {
			h.Set("Access-Control-Allow-Headers", requested)
		}
		h.Set("Access-Control-Max-Age", "600")
		w.WriteHeader(http.StatusNoContent)
	})
}

func (s *stack) serveAWS(w http.ResponseWriter, r *http.Request) {
	target := r.Header.Get("X-Amz-Target")
	prefix, action, _ := strings.Cut(target, ".")
	service, ok := s.awsServices()[prefix]
	if !ok || action == "" {
		cognito.WriteAPIError(w, &cognito.APIError{
			Type:    "UnknownOperationException",
			Message: fmt.Sprintf("Local mode does not emulate X-Amz-Target %q.", target),
			Status:  http.StatusBadRequest,
		})
		return
	}
	service.ServeAPI(w, r, action)
}

// notice is added to the broker's pages, which local mode serves with
// stand-in identity providers.
const notice = "Local mode: the identity providers and Amazon Cognito here are local stand-ins, and nobody here is a real person."

// withNotice adds the local mode notice to the broker's HTML pages and
// plain text errors.
func withNotice(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rec := newRecorder()
		next.ServeHTTP(rec, r)
		body := rec.body.Bytes()
		contentType := rec.header.Get("Content-Type")
		switch {
		case strings.HasPrefix(contentType, "text/html"):
			banner := []byte(`<p data-testid="local-banner"><strong>` + notice + `</strong></p>`)
			if i := bytes.Index(body, []byte("<main>")); i >= 0 {
				body = bytes.Join([][]byte{body[:i+len("<main>")], banner, body[i+len("<main>"):]}, nil)
			}
		case strings.HasPrefix(contentType, "text/plain") && rec.statusCode() >= 400:
			body = append([]byte(notice+"\n\n"), body...)
		}
		for name, values := range rec.header {
			w.Header()[name] = values
		}
		w.Header().Del("Content-Length")
		w.WriteHeader(rec.statusCode())
		_, _ = w.Write(body)
	})
}

// smtpMailer sends codes through an SMTP server without authentication,
// such as a local mail catcher.
type smtpMailer struct {
	addr, from string
}

func (m smtpMailer) Send(to, subject, body string) error {
	msg := "From: " + m.from + "\r\n" +
		"To: " + to + "\r\n" +
		"Subject: " + subject + "\r\n" +
		"Date: " + time.Now().Format(time.RFC1123Z) + "\r\n" +
		"MIME-Version: 1.0\r\n" +
		"Content-Type: text/plain; charset=utf-8\r\n\r\n" + body
	return smtp.SendMail(m.addr, nil, m.from, []string{to}, []byte(msg))
}
