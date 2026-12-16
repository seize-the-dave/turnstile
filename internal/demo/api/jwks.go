package api

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"sync"

	"go-auth/internal/jwa"
	"go-auth/internal/jwk"
)

// JWKSProvider fetches and caches public signing keys from the authorization
// server's RFC 7517 jwks_uri (https://www.rfc-editor.org/rfc/rfc7517#section-5)
// for RFC 9068 JWT access token verification
// (https://www.rfc-editor.org/rfc/rfc9068). Safe for concurrent use; reads
// acquire mu.RLock and refreshes acquire mu.Lock.
type JWKSProvider struct {
	HTTP   *http.Client
	URI    string
	Issuer string
	mu     sync.RWMutex
	keySet *jwa.KeySet
}

// KeySet returns the cached [*jwa.KeySet] under mu.RLock, calling
// [JWKSProvider.Refresh] on first use or when no key set is cached.
func (p *JWKSProvider) KeySet(ctx context.Context) (*jwa.KeySet, error) {
	p.mu.RLock()
	ks := p.keySet
	p.mu.RUnlock()
	if ks != nil {
		return ks, nil
	}
	return p.Refresh(ctx)
}

// Refresh fetches the JWKS document from p.URI, converts supported public keys
// into a [*jwa.KeySet], and atomically swaps the cached set under mu.Lock.
func (p *JWKSProvider) Refresh(ctx context.Context) (*jwa.KeySet, error) {
	if p.URI == "" {
		return nil, fmt.Errorf("demo: jwks uri is required")
	}
	client := p.HTTP
	if client == nil {
		client = http.DefaultClient
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, p.URI, nil)
	if err != nil {
		return nil, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("jwks fetch: status %d", resp.StatusCode)
	}
	var set jwk.Set
	if err := json.NewDecoder(resp.Body).Decode(&set); err != nil {
		return nil, err
	}
	ks := jwa.NewKeySet()
	for _, jk := range set.Keys {
		pub, err := jk.PublicKey()
		if err != nil {
			continue
		}
		alg := jk.Algorithm
		if alg == "" {
			alg = "RS256"
		}
		if err := ks.Add(jwa.Key{
			ID:        jk.KeyID,
			Algorithm: alg,
			Public:    pub,
		}); err != nil {
			return nil, err
		}
	}
	p.mu.Lock()
	p.keySet = ks
	p.mu.Unlock()
	return ks, nil
}
