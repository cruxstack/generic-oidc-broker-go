// Package local runs local mode: the broker, stand-ins for the identity
// providers it signs in with, and an Amazon Cognito user pool emulator, all
// in one process on one port. Nothing in it calls out of the process except
// an optional SMTP server.
package local

import (
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
)

// Settings say where and how local mode runs. They come from LOCAL_*
// environment variables.
type Settings struct {
	// PublicURL is the origin browsers use, such as https://localhost:9443.
	// Its port may differ from Port, behind a port mapping.
	PublicURL  string
	ListenHost string
	Port       int
	// ConfigFile is the JSON file with people, apps, broker and Cognito
	// settings. Empty uses the defaults.
	ConfigFile string
	// StateDir keeps users, people and keys across restarts. Empty keeps
	// them in memory.
	StateDir string
	// TLSCertFile and TLSKeyFile serve HTTPS with a mounted certificate,
	// such as one from mkcert. Without them a self-signed one is made.
	TLSCertFile string
	TLSKeyFile  string
	// SMTPAddr is host:port of an SMTP server that receives emailed codes,
	// such as Mailpit. Codes can always be read from the admin routes.
	SMTPAddr string
	SMTPFrom string
	LogLevel slog.Level
}

// DefaultPort is local mode's port.
const DefaultPort = 9443

// LoadSettings reads settings with getenv.
func LoadSettings(getenv func(string) string) (Settings, error) {
	s := Settings{
		PublicURL:   strings.TrimSuffix(getenv("LOCAL_PUBLIC_URL"), "/"),
		ListenHost:  getenv("LOCAL_LISTEN_HOST"),
		Port:        DefaultPort,
		ConfigFile:  getenv("LOCAL_CONFIG_FILE"),
		StateDir:    getenv("LOCAL_STATE_DIR"),
		TLSCertFile: getenv("LOCAL_TLS_CERT_FILE"),
		TLSKeyFile:  getenv("LOCAL_TLS_KEY_FILE"),
		SMTPAddr:    getenv("LOCAL_SMTP_ADDR"),
		SMTPFrom:    getenv("LOCAL_SMTP_FROM"),
	}
	var errs []error
	if raw := getenv("LOCAL_PORT"); raw != "" {
		port, err := strconv.Atoi(raw)
		if err != nil || port < 1 || port > 65535 {
			errs = append(errs, fmt.Errorf("LOCAL_PORT: %q is not a port", raw))
		}
		s.Port = port
	}
	if raw := getenv("LOCAL_LOG_LEVEL"); raw != "" {
		if err := s.LogLevel.UnmarshalText([]byte(raw)); err != nil {
			errs = append(errs, fmt.Errorf("LOCAL_LOG_LEVEL: %q is not debug, info, warn or error", raw))
		}
	}
	if s.ListenHost == "" {
		s.ListenHost = "127.0.0.1"
	}
	if s.ListenHost != "localhost" {
		if _, err := netip.ParseAddr(s.ListenHost); err != nil {
			errs = append(errs, fmt.Errorf("LOCAL_LISTEN_HOST: %q is not an IP address or localhost", s.ListenHost))
		}
	}
	if s.PublicURL == "" {
		s.PublicURL = "https://localhost:" + strconv.Itoa(s.Port)
	}
	if u, err := url.Parse(s.PublicURL); err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || u.Path != "" || u.RawQuery != "" {
		errs = append(errs, fmt.Errorf("LOCAL_PUBLIC_URL: %q must be an http(s) origin, such as https://localhost:%d", s.PublicURL, DefaultPort))
	}
	if (s.TLSCertFile == "") != (s.TLSKeyFile == "") {
		errs = append(errs, errors.New("LOCAL_TLS_CERT_FILE and LOCAL_TLS_KEY_FILE must be set together"))
	}
	if s.SMTPAddr != "" {
		if _, _, err := net.SplitHostPort(s.SMTPAddr); err != nil {
			errs = append(errs, fmt.Errorf("LOCAL_SMTP_ADDR: %q must be host:port", s.SMTPAddr))
		}
		if s.SMTPFrom == "" {
			s.SMTPFrom = "no-reply@localhost"
		}
	}
	return s, errors.Join(errs...)
}

// ListenAddr is the address local mode binds.
func (s Settings) ListenAddr() string {
	return net.JoinHostPort(s.ListenHost, strconv.Itoa(s.Port))
}
