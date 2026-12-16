// Package session provides a concurrency-safe in-memory server-side session
// store for the Turnstile demo playground, keeping OAuth 2.0 tokens, PKCE
// verifiers, and CSRF state values off the browser client (see AGENTS.md).
//
// Session identifiers are generated with [crypto/rand] (192 bits of entropy)
// per Go cryptographic best practices (https://pkg.go.dev/crypto/rand) and
// RFC 6749 section 10.12 CSRF guidance (https://www.rfc-editor.org/rfc/rfc6749#section-10.12).
package session

import (
	"crypto/rand"
	"encoding/base64"
	"sync"
	"time"
)

// Data holds server-side OAuth 2.0 / OIDC state and tokens for a single demo
// playground browser session, including PKCE code_verifier (RFC 7636), CSRF
// state (RFC 6749 section 10.12), OIDC nonce, and active tokens.
type Data struct {
	CodeVerifier       string
	State              string
	Nonce              string
	UsePAR             bool
	ACRValues          string
	MaxAge             string
	Resource           string
	AccessToken        string
	RefreshToken       string
	IDToken            string
	SessionState       string
	TokenType          string
	ExpiresIn          int64
	Scope              string
	DPoPThumbprint     string
	LastDevice         map[string]any
	LastCIBA           map[string]any
	LastTokenResponse  map[string]any
	LastIntrospection  map[string]any
	RegistrationClient map[string]any
	UpdatedAt          time.Time
}

// Store is a concurrency-safe in-memory session store for the demo playground.
// All methods guard internal state with mu and return/store shallow copies of
// [Data] structs.
type Store struct {
	mu   sync.RWMutex
	data map[string]*Data
	ttl  time.Duration
}

// NewStore returns an empty, concurrency-safe [*Store] configured with ttl
// (0 disables expiry sweeps).
func NewStore(ttl time.Duration) *Store {
	return &Store{
		data: make(map[string]*Data),
		ttl:  ttl,
	}
}

// Get returns a copy of the session [Data] for id under mu.RLock, or
// (nil, false) if id is absent.
func (s *Store) Get(id string) (*Data, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	d, ok := s.data[id]
	if !ok || d == nil {
		return nil, false
	}
	cp := *d
	return &cp, true
}

// Put stores a copy of d under id while holding mu.Lock and stamps UpdatedAt
// in UTC. No-ops if id is empty or d is nil.
func (s *Store) Put(id string, d *Data) {
	if id == "" || d == nil {
		return
	}
	d.UpdatedAt = time.Now().UTC()
	s.mu.Lock()
	defer s.mu.Unlock()
	cp := *d
	s.data[id] = &cp
}

// Delete removes session id under mu.Lock.
func (s *Store) Delete(id string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.data, id)
}

// NewID generates a 192-bit (24-byte) cryptographically random, base64url-
// encoded session identifier using [crypto/rand].
func NewID() (string, error) {
	b := make([]byte, 24)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}
