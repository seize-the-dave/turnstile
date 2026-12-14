package session

import (
	"crypto/rand"
	"encoding/base64"
	"sync"
	"time"
)

// Data is the server-side OAuth playground session.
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

// Store is an in-memory session store for the demo.
type Store struct {
	mu   sync.RWMutex
	data map[string]*Data
	ttl  time.Duration
}

// NewStore returns a store with the given TTL (0 = no expiry sweep).
func NewStore(ttl time.Duration) *Store {
	return &Store{
		data: make(map[string]*Data),
		ttl:  ttl,
	}
}

// Get returns session data for id or false.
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

// Put saves session data.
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

// Delete removes a session.
func (s *Store) Delete(id string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.data, id)
}

// NewID returns a random session id.
func NewID() (string, error) {
	b := make([]byte, 24)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}