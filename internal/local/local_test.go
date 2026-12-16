package local

import (
	"bufio"
	"crypto/tls"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cruxstack/generic-oidc-broker/internal/local/cognito"
	"github.com/cruxstack/generic-oidc-broker/internal/local/state"
	"github.com/cruxstack/generic-oidc-broker/internal/mockprovider"
)

func env(vars map[string]string) func(string) string {
	return func(name string) string { return vars[name] }
}

func TestLoadSettings(t *testing.T) {
	s, err := LoadSettings(env(nil))
	require.NoError(t, err)
	assert.Equal(t, "https://localhost:9443", s.PublicURL)
	assert.Equal(t, "127.0.0.1:9443", s.ListenAddr())
	assert.Empty(t, s.StateDir)

	s, err = LoadSettings(env(map[string]string{
		"LOCAL_PUBLIC_URL": "https://auth.localhost:8443/", "LOCAL_PORT": "9000", "LOCAL_LISTEN_HOST": "0.0.0.0",
		"LOCAL_SMTP_ADDR": "mail:1025", "LOCAL_LOG_LEVEL": "debug",
	}))
	require.NoError(t, err)
	assert.Equal(t, "https://auth.localhost:8443", s.PublicURL, "the public port may differ from the listen port")
	assert.Equal(t, "0.0.0.0:9000", s.ListenAddr())
	assert.Equal(t, "no-reply@localhost", s.SMTPFrom)

	_, err = LoadSettings(env(map[string]string{
		"LOCAL_PUBLIC_URL": "https://localhost:9443/app", "LOCAL_PORT": "x", "LOCAL_LISTEN_HOST": "example.com",
		"LOCAL_TLS_CERT_FILE": "cert.pem", "LOCAL_SMTP_ADDR": "mail",
	}))
	require.Error(t, err)
	for _, name := range []string{"LOCAL_PUBLIC_URL", "LOCAL_PORT", "LOCAL_LISTEN_HOST", "LOCAL_TLS_KEY_FILE", "LOCAL_SMTP_ADDR"} {
		assert.Contains(t, err.Error(), name)
	}
}

func TestLoadConfig(t *testing.T) {
	def, err := LoadConfig("")
	require.NoError(t, err)
	assert.Len(t, def.People, 3)

	path := filepath.Join(t.TempDir(), "local.json")
	require.NoError(t, os.WriteFile(path, []byte(`{"people": [{"key": "zoe", "name": "Zoe Example"}]}`), 0o600))
	cfg, err := LoadConfig(path)
	require.NoError(t, err)
	assert.Equal(t, "zoe", cfg.People[0].Key, "a section given replaces the default section")
	assert.Empty(t, cfg.People[0].Email)
	assert.Len(t, cfg.People, 1)
	assert.Equal(t, def.Cognito, cfg.Cognito, "sections not given keep their defaults")

	require.NoError(t, os.WriteFile(path, []byte(`{
		"apps": {"github": [{"name":"web","client_id":"gh","client_secret":"secret"}]},
		"broker": {"providers": [{"name":"github"}]},
		"cognito": {"pools": [{"id":"us-east-1_Test","clients":[{"client_id":"custom"}]}]}
	}`), 0o600))
	cfg, err = LoadConfig(path)
	require.NoError(t, err)
	assert.Len(t, cfg.Apps, 1)
	assert.Empty(t, cfg.Cognito.Pools[0].IdentityProviders)
	assert.Empty(t, cfg.Cognito.Pools[0].Clients[0].IdentityProviders)

	require.NoError(t, os.WriteFile(path, []byte(`{"broker": {"providers": [{"name": "twitter", "prefix_subject": false}, {"name": "github"}]}}`), 0o600))
	cfg, err = LoadConfig(path)
	require.NoError(t, err)
	require.NotNil(t, cfg.Broker.Providers[0].PrefixSubject)
	assert.False(t, *cfg.Broker.Providers[0].PrefixSubject)
	assert.Nil(t, cfg.Broker.Providers[1].PrefixSubject, "left out, the broker's default applies")

	for body, want := range map[string]string{
		`{"pools": []}`: `unknown section "pools"`,
		`{"people": [{"key": "a", "nickname": "b"}]}`:   `unknown field "nickname"`,
		`{"broker": {"providers": [{"name": "okta"}]}}`: `type "okta"`,
		`{"cognito": {"pools": [{"id": "us-east-1_P", "clients": [{"client_id": "c"}], "identity_providers": [{"name": "Twitter", "type": "OIDC", "broker_provider": "none"}]}]}}`: `broker_provider "none"`,
		`{"apps": {"google": [{"name": "web", "client_id": "g"}]}}`: `client_secret is required`,
	} {
		require.NoError(t, os.WriteFile(path, []byte(body), 0o600))
		_, err := LoadConfig(path)
		require.Error(t, err, body)
		assert.Contains(t, err.Error(), want, body)
	}
}

func TestResetRetiresPendingWrites(t *testing.T) {
	settings, err := LoadSettings(env(map[string]string{"LOCAL_STATE_DIR": t.TempDir()}))
	require.NoError(t, err)
	cfg := DefaultConfig()
	cfg.People = nil
	start := func() *Local {
		l, err := New(t.Context(), settings, cfg, slog.New(slog.DiscardHandler))
		require.NoError(t, err)
		return l
	}
	save := func(s *stack, name string) {
		_, err := s.standins.SavePerson(mockprovider.Person{Key: name})
		require.NoError(t, err)
		_, err = s.cognito.Mint(cognito.MintRequest{Email: name + "@example.com"})
		require.NoError(t, err)
	}
	l := start()
	old := l.current.Load()
	save(old, "before")
	require.NoError(t, l.Reset(t.Context()))
	save(l.current.Load(), "after")
	save(old, "delayed")
	require.NoError(t, l.Close())

	restarted := start()
	defer restarted.Close()
	s := restarted.current.Load()
	people := s.standins.People()
	require.Len(t, people, 1)
	assert.Equal(t, "after", people[0].Key)
	users, err := s.cognito.Users(cfg.Cognito.Pools[0].ID)
	require.NoError(t, err)
	require.Len(t, users, 1)
	assert.Equal(t, "after@example.com", users[0].Attributes["email"])
}

// One port serves TLS and plain HTTP.
func TestListenerServesTLSAndPlainHTTP(t *testing.T) {
	dir, err := state.Open(t.TempDir())
	require.NoError(t, err)
	cfg, err := tlsConfig(Settings{}, dir, "localhost")
	require.NoError(t, err)

	inner, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	ln := newListener(inner, cfg)
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, map[bool]string{true: "tls", false: "plain"}[r.TLS != nil])
	})}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close() })
	addr := inner.Addr().String()

	get := func(client *http.Client, rawURL string) string {
		resp, err := client.Get(rawURL)
		require.NoError(t, err)
		defer resp.Body.Close()
		body, err := io.ReadAll(resp.Body)
		require.NoError(t, err)
		return string(body)
	}
	assert.Equal(t, "plain", get(http.DefaultClient, "http://"+addr+"/"))
	insecure := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}} //nolint:gosec // a test certificate
	assert.Equal(t, "tls", get(insecure, "https://"+addr+"/"))

	again, err := tlsConfig(Settings{}, dir, "localhost")
	require.NoError(t, err)
	assert.Equal(t, cfg.Certificates[0].Certificate, again.Certificates[0].Certificate, "the certificate is kept in the state directory")
	other, err := tlsConfig(Settings{}, dir, "auth.localhost")
	require.NoError(t, err)
	assert.NoError(t, other.Certificates[0].Leaf.VerifyHostname("auth.localhost"))
}

func TestInProcessRefusesOtherHosts(t *testing.T) {
	origin, _ := url.Parse("https://localhost:9443")
	client := &http.Client{Transport: &inProcess{origin: origin, handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		assert.Equal(t, "localhost:9443", r.Host)
		assert.NotNil(t, r.TLS)
		w.WriteHeader(http.StatusTeapot)
	})}}
	resp, err := client.Get("https://localhost:9443/x")
	require.NoError(t, err)
	resp.Body.Close()
	assert.Equal(t, http.StatusTeapot, resp.StatusCode)

	for _, rawURL := range []string{"https://accounts.google.com/", "http://localhost:9443/", "https://localhost:9444/"} {
		_, err := client.Get(rawURL)
		assert.ErrorContains(t, err, "calls nothing outside the process", rawURL)
	}
}

func TestWithNotice(t *testing.T) {
	h := withNotice(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/page" {
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			_, _ = io.WriteString(w, "<body><main><h1>Hi</h1></main></body>")
			return
		}
		http.Error(w, "nope", http.StatusBadRequest)
	}))
	for path, want := range map[string]string{"/page": `<main><p data-testid="local-banner">`, "/error": notice + "\n\nnope"} {
		rec := newRecorder()
		h.ServeHTTP(rec, &http.Request{Method: http.MethodGet, URL: &url.URL{Path: path}})
		assert.Contains(t, rec.body.String(), want)
	}
}

// Cognito's endpoints answer pages on other origins. A request without an
// Origin passes through untouched, and a preflight never reaches the handler.
func TestWithCORS(t *testing.T) {
	called := 0
	h := withCORS(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		called++
		w.WriteHeader(http.StatusTeapot)
	}))
	send := func(method string, header http.Header) *recorder {
		rec := newRecorder()
		h.ServeHTTP(rec, &http.Request{Method: method, URL: &url.URL{Path: "/"}, Header: header})
		return rec
	}

	rec := send(http.MethodPost, http.Header{})
	assert.Equal(t, http.StatusTeapot, rec.status)
	assert.Empty(t, rec.header.Get("Access-Control-Allow-Origin"))

	rec = send(http.MethodPost, http.Header{"Origin": {"http://localhost:5173"}})
	assert.Equal(t, http.StatusTeapot, rec.status)
	assert.Equal(t, "*", rec.header.Get("Access-Control-Allow-Origin"))
	assert.Contains(t, rec.header.Get("Access-Control-Expose-Headers"), "x-amzn-ErrorType")

	rec = send(http.MethodOptions, http.Header{
		"Origin":                         {"http://localhost:5173"},
		"Access-Control-Request-Method":  {"POST"},
		"Access-Control-Request-Headers": {"content-type,x-amz-target"},
	})
	assert.Equal(t, http.StatusNoContent, rec.status)
	assert.Equal(t, "*", rec.header.Get("Access-Control-Allow-Origin"))
	assert.Contains(t, rec.header.Get("Access-Control-Allow-Methods"), "POST")
	assert.Equal(t, "content-type,x-amz-target", rec.header.Get("Access-Control-Allow-Headers"))
	assert.Equal(t, 2, called)
}

// Codes go to the SMTP server when one is set.
func TestSMTPMailer(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { ln.Close() })
	received := make(chan string, 1)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		r := bufio.NewReader(conn)
		reply := func(line string) { _, _ = io.WriteString(conn, line+"\r\n") }
		reply("220 test")
		var data strings.Builder
		inData := false
		for {
			line, err := r.ReadString('\n')
			if err != nil {
				return
			}
			switch {
			case inData && line == ".\r\n":
				inData = false
				received <- data.String()
				reply("250 ok")
			case inData:
				data.WriteString(line)
			case strings.HasPrefix(line, "EHLO"), strings.HasPrefix(line, "HELO"):
				reply("250 test")
			case strings.HasPrefix(line, "DATA"):
				inData = true
				reply("354 go")
			case strings.HasPrefix(line, "QUIT"):
				reply("221 bye")
				return
			default:
				reply("250 ok")
			}
		}
	}()

	m := smtpMailer{addr: ln.Addr().String(), from: "no-reply@localhost"}
	require.NoError(t, m.Send("a@example.com", "Your code", "Your code is 123456"))
	msg := <-received
	assert.Contains(t, msg, "To: a@example.com")
	assert.Contains(t, msg, "Your code is 123456")
}
