package local

import (
	"bufio"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"net"
	"slices"
	"sync"
	"time"

	"github.com/cruxstack/generic-oidc-broker/internal/local/state"
)

// sniffTimeout bounds the wait for a connection's first byte.
const sniffTimeout = 10 * time.Second

// listener accepts TLS and plain HTTP on one port. A connection whose first
// byte opens a TLS handshake is served over TLS.
type listener struct {
	net.Listener
	tls   *tls.Config
	conns chan net.Conn
	done  chan struct{}
	once  sync.Once

	mu  sync.Mutex
	err error // why accepting stopped
}

func newListener(inner net.Listener, cfg *tls.Config) *listener {
	l := &listener{Listener: inner, tls: cfg, conns: make(chan net.Conn), done: make(chan struct{})}
	go l.acceptLoop()
	return l
}

func (l *listener) acceptLoop() {
	for {
		conn, err := l.Listener.Accept()
		if err != nil {
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				continue
			}
			l.mu.Lock()
			l.err = err
			l.mu.Unlock()
			l.Close()
			return
		}
		go l.sniff(conn)
	}
}

func (l *listener) sniff(conn net.Conn) {
	_ = conn.SetReadDeadline(time.Now().Add(sniffTimeout))
	r := bufio.NewReader(conn)
	first, err := r.Peek(1)
	_ = conn.SetReadDeadline(time.Time{})
	if err != nil {
		conn.Close()
		return
	}
	var c net.Conn = &peekedConn{Conn: conn, r: r}
	if first[0] == 0x16 { // TLS handshake record
		c = tls.Server(c, l.tls)
	}
	select {
	case l.conns <- c:
	case <-l.done:
		c.Close()
	}
}

func (l *listener) Accept() (net.Conn, error) {
	select {
	case c := <-l.conns:
		return c, nil
	case <-l.done:
		l.mu.Lock()
		defer l.mu.Unlock()
		if l.err != nil {
			return nil, l.err
		}
		return nil, net.ErrClosed
	}
}

func (l *listener) Close() error {
	var err error
	l.once.Do(func() {
		close(l.done)
		err = l.Listener.Close()
	})
	return err
}

// peekedConn reads through the reader that peeked at its first byte.
type peekedConn struct {
	net.Conn
	r *bufio.Reader
}

func (c *peekedConn) Read(p []byte) (int, error) {
	return c.r.Read(p)
}

// tlsConfig serves the mounted certificate, or a self-signed one for host
// that is kept in the state directory.
func tlsConfig(settings Settings, dir *state.Dir, host string) (*tls.Config, error) {
	var cert tls.Certificate
	var err error
	if settings.TLSCertFile != "" {
		cert, err = tls.LoadX509KeyPair(settings.TLSCertFile, settings.TLSKeyFile)
	} else {
		cert, err = selfSigned(dir, host)
	}
	if err != nil {
		return nil, err
	}
	return &tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   tls.VersionTLS12,
		NextProtos:   []string{"http/1.1"},
	}, nil
}

const certFile = "tls.json"

type savedCert struct {
	Cert []byte `json:"cert"`
	Key  []byte `json:"key"`
}

// selfSigned returns the saved certificate if it is still good for host,
// and otherwise makes one.
func selfSigned(dir *state.Dir, host string) (tls.Certificate, error) {
	hosts := []string{"localhost", "127.0.0.1", "::1"}
	if !slices.Contains(hosts, host) {
		hosts = append(hosts, host)
	}
	var saved savedCert
	if ok, err := dir.Load(certFile, &saved); err != nil {
		return tls.Certificate{}, err
	} else if ok {
		cert, err := tls.X509KeyPair(saved.Cert, saved.Key)
		if err == nil && cert.Leaf != nil && time.Now().Add(24*time.Hour).Before(cert.Leaf.NotAfter) && cert.Leaf.VerifyHostname(host) == nil {
			return cert, nil
		}
	}

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, err
	}
	serial, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: "Local mode (self-signed)"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().AddDate(1, 0, 0),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	for _, h := range hosts {
		if ip := net.ParseIP(h); ip != nil {
			tmpl.IPAddresses = append(tmpl.IPAddresses, ip)
		} else {
			tmpl.DNSNames = append(tmpl.DNSNames, h)
		}
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	if err != nil {
		return tls.Certificate{}, err
	}
	saved = savedCert{
		Cert: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		Key:  state.PEM(key),
	}
	if err := dir.Save(certFile, saved); err != nil {
		return tls.Certificate{}, err
	}
	return tls.X509KeyPair(saved.Cert, saved.Key)
}
