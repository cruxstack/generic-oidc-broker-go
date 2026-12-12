package store

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/sha256"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/redis/go-redis/v9"

	"github.com/cruxstack/generic-oidc-broker/internal/config"
)

// Redis keeps authorization codes in Redis, so any broker instance can
// redeem a code issued by another. Codes are encrypted with a key derived
// from secret, so that others with access to Redis can neither read users'
// profiles nor forge codes. It requires Redis 6.2 or later (GETDEL).
type Redis struct {
	client *redis.Client
	prefix string
	sealer *sealer
}

// NewRedis connects to Redis and verifies the connection.
func NewRedis(ctx context.Context, cfg config.Redis, keyPrefix, secret string) (*Redis, error) {
	sealer, err := newSealer(secret)
	if err != nil {
		return nil, err
	}
	opts := &redis.Options{
		Addr:         cfg.Addr(),
		Username:     cfg.Username,
		Password:     cfg.Password,
		DB:           cfg.DB,
		DialTimeout:  5 * time.Second,
		ReadTimeout:  3 * time.Second,
		WriteTimeout: 3 * time.Second,
	}
	if cfg.TLS {
		opts.TLSConfig = &tls.Config{MinVersion: tls.VersionTLS12}
	}
	client := redis.NewClient(opts)

	pingCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	if err := client.Ping(pingCtx).Err(); err != nil {
		_ = client.Close()
		return nil, fmt.Errorf("connecting to Redis at %s: %w", cfg.Addr(), err)
	}
	return &Redis{client: client, prefix: keyPrefix, sealer: sealer}, nil
}

// Save stores data under code for AuthCodeTTL.
func (s *Redis) Save(ctx context.Context, code string, data AuthCode) error {
	plaintext, err := json.Marshal(data)
	if err != nil {
		return fmt.Errorf("encoding authorization code: %w", err)
	}
	value := s.sealer.seal(code, plaintext)
	if err := s.client.Set(ctx, s.prefix+code, value, AuthCodeTTL).Err(); err != nil {
		return fmt.Errorf("storing authorization code: %w", err)
	}
	return nil
}

// Consume atomically removes the code and returns its data, or ErrNotFound.
func (s *Redis) Consume(ctx context.Context, code string) (AuthCode, error) {
	value, err := s.client.GetDel(ctx, s.prefix+code).Bytes()
	if errors.Is(err, redis.Nil) {
		return AuthCode{}, ErrNotFound
	}
	if err != nil {
		return AuthCode{}, fmt.Errorf("reading authorization code: %w", err)
	}
	plaintext, err := s.sealer.open(code, value)
	if err != nil {
		return AuthCode{}, fmt.Errorf("decrypting authorization code: %w", err)
	}
	var data AuthCode
	if err := json.Unmarshal(plaintext, &data); err != nil {
		return AuthCode{}, fmt.Errorf("decoding authorization code: %w", err)
	}
	return data, nil
}

// UseState records state as used for ttl and reports whether it was unused.
func (s *Redis) UseState(ctx context.Context, state string, ttl time.Duration) (bool, error) {
	unused, err := s.client.SetNX(ctx, s.prefix+"state:"+state, 1, ttl).Result()
	if err != nil {
		return false, fmt.Errorf("recording sign-in state: %w", err)
	}
	return unused, nil
}

// Close closes the Redis connection.
func (s *Redis) Close() error {
	return s.client.Close()
}

// sealer encrypts and authenticates stored values.
type sealer struct {
	aead cipher.AEAD
}

func newSealer(secret string) (*sealer, error) {
	key, err := hkdf.Key(sha256.New, []byte(secret), nil, "oidc-broker authorization codes", 32)
	if err != nil {
		return nil, fmt.Errorf("deriving authorization code key: %w", err)
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("creating authorization code cipher: %w", err)
	}
	aead, err := cipher.NewGCMWithRandomNonce(block)
	if err != nil {
		return nil, fmt.Errorf("creating authorization code cipher: %w", err)
	}
	return &sealer{aead: aead}, nil
}

// seal encrypts plaintext and binds it to name, so that it can't be moved
// to another key.
func (s *sealer) seal(name string, plaintext []byte) []byte {
	return s.aead.Seal(nil, nil, plaintext, []byte(name))
}

// open decrypts a value sealed for name.
func (s *sealer) open(name string, sealed []byte) ([]byte, error) {
	return s.aead.Open(nil, nil, sealed, []byte(name))
}
