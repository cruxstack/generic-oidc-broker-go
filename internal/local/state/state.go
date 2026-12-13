// Package state keeps local mode's state: JSON documents and private keys,
// in a directory when one is set and otherwise in memory.
package state

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sync"
)

// Dir is a state directory. The zero value keeps everything in memory.
type Dir struct {
	path string

	mu   sync.Mutex
	keys map[string]crypto.Signer // keys made in memory, by name
}

// Open returns the state directory at path, creating it if needed. An empty
// path keeps state in memory.
func Open(path string) (*Dir, error) {
	if path != "" {
		if err := os.MkdirAll(path, 0o700); err != nil {
			return nil, fmt.Errorf("creating state directory: %w", err)
		}
	}
	return &Dir{path: path}, nil
}

// Path returns the directory's path, or "" when state is kept in memory.
func (d *Dir) Path() string {
	return d.path
}

// Load decodes the JSON document name into v. It reports false, and leaves
// v alone, when there is no such document.
func (d *Dir) Load(name string, v any) (bool, error) {
	if d.path == "" {
		return false, nil
	}
	data, err := os.ReadFile(filepath.Join(d.path, name))
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if err := json.Unmarshal(data, v); err != nil {
		return false, fmt.Errorf("reading %s: %w", name, err)
	}
	return true, nil
}

// Save writes v as the JSON document name. It does nothing in memory.
func (d *Dir) Save(name string, v any) error {
	if d.path == "" {
		return nil
	}
	data, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	return d.write(name, data)
}

// Remove deletes the JSON document name, if there is one.
func (d *Dir) Remove(name string) error {
	if d.path == "" {
		return nil
	}
	if err := os.Remove(filepath.Join(d.path, name)); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	return nil
}

// write replaces the file name atomically.
func (d *Dir) write(name string, data []byte) error {
	path := filepath.Join(d.path, name)
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".tmp-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}

// KeyType is the kind of private key to make.
type KeyType int

const (
	RSA   KeyType = iota // RSA 2048, for RS256
	ECDSA                // P-256, for ES256
)

// Key returns the private key name, making it on first use.
func (d *Dir) Key(name string, kind KeyType) (crypto.Signer, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if key, ok := d.keys[name]; ok {
		return key, nil
	}
	file := filepath.Join("keys", name+".pem")
	if d.path != "" {
		data, err := os.ReadFile(filepath.Join(d.path, file))
		switch {
		case err == nil:
			key, err := parseKey(data)
			if err != nil {
				return nil, fmt.Errorf("reading %s: %w", file, err)
			}
			d.remember(name, key)
			return key, nil
		case !errors.Is(err, fs.ErrNotExist):
			return nil, err
		}
	}

	key, err := newKey(kind)
	if err != nil {
		return nil, err
	}
	if d.path != "" {
		der, err := x509.MarshalPKCS8PrivateKey(key)
		if err != nil {
			return nil, err
		}
		if err := d.write(file, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})); err != nil {
			return nil, err
		}
	}
	d.remember(name, key)
	return key, nil
}

// DeleteKeys forgets every key, so that each is made anew on next use.
func (d *Dir) DeleteKeys() error {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.keys = nil
	if d.path == "" {
		return nil
	}
	return os.RemoveAll(filepath.Join(d.path, "keys"))
}

func (d *Dir) remember(name string, key crypto.Signer) {
	if d.keys == nil {
		d.keys = map[string]crypto.Signer{}
	}
	d.keys[name] = key
}

func newKey(kind KeyType) (crypto.Signer, error) {
	if kind == ECDSA {
		return ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	}
	return rsa.GenerateKey(rand.Reader, 2048)
}

func parseKey(data []byte) (crypto.Signer, error) {
	block, _ := pem.Decode(data)
	if block == nil {
		return nil, errors.New("not PEM encoded")
	}
	key, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, err
	}
	signer, ok := key.(crypto.Signer)
	if !ok {
		return nil, fmt.Errorf("unsupported key type %T", key)
	}
	return signer, nil
}

// KeyID returns a stable key ID for a public key.
func KeyID(public crypto.PublicKey) string {
	der, err := x509.MarshalPKIXPublicKey(public)
	if err != nil {
		panic(err)
	}
	sum := sha256.Sum256(der)
	return base64.RawURLEncoding.EncodeToString(sum[:15])
}

// PEM encodes a private key as PKCS #8 PEM.
func PEM(key crypto.Signer) []byte {
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		panic(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
}
