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

// JWKSProvider loads and caches AS public keys for JWT access tokens.
type JWKSProvider struct {
	HTTP    *http.Client
	URI     string
	Issuer  string
	mu      sync.RWMutex
	keySet  *jwa.KeySet
}

// KeySet returns the cached key set, refreshing on first use or when nil.
func (p *JWKSProvider) KeySet(ctx context.Context) (*jwa.KeySet, error) {
	p.mu.RLock()
	ks := p.keySet
	p.mu.RUnlock()
	if ks != nil {
		return ks, nil
	}
	return p.Refresh(ctx)
}

// Refresh fetches JWKS from the authorization server.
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