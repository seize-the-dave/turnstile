package jwa

import (
	"crypto/ecdsa"
	"crypto/rsa"
	"fmt"
	"sync"

	"go-auth/internal/jws"
)

// Key is a named signing/verification key bound to a single JOSE algorithm
// (RFC 7517 section 4.4 / 4.5, https://www.rfc-editor.org/rfc/rfc7517#section-4.4;
// RFC 8725 section 3.1, https://www.rfc-editor.org/rfc/rfc8725#section-3.1).
//
// Binding each key to one Algorithm prevents cross-algorithm key confusion
// attacks during verification.
type Key struct {
	// ID is the JOSE "kid" (Key ID) parameter (RFC 7517 section 4.5).
	ID string
	// Algorithm is the single JOSE "alg" value this key may be used with (RFC 8725 section 3.1).
	Algorithm string
	// Private is required for signing (*rsa.PrivateKey or *ecdsa.PrivateKey).
	Private any
	// Public is used for verification; if nil, it is derived from Private on Add.
	Public any
}

// KeySet holds signing and verification keys with zero-downtime rotation hooks
// (RFC 7517 section 5, https://www.rfc-editor.org/rfc/rfc7517#section-5;
// RFC 8725 section 3.1, https://www.rfc-editor.org/rfc/rfc8725#section-3.1).
//
// Every key is indexed by its "kid" and bound to one "alg". All methods on
// KeySet are safe for concurrent use.
type KeySet struct {
	mu         sync.RWMutex
	keys       map[string]*Key
	signingKid string
}

// NewKeySet returns an empty KeySet ready for key registration and rotation.
func NewKeySet() *KeySet {
	return &KeySet{keys: make(map[string]*Key)}
}

// Add registers key for verification (and signing when key.Private is non-nil).
//
// If no active signing key is set yet and key.Private is non-nil, key becomes
// the active signing key. Returns an error if ID or Algorithm is empty,
// Algorithm is unknown, both Private and Public are nil, or Private has an
// unsupported type. Safe for concurrent use.
func (s *KeySet) Add(key Key) error {
	if key.ID == "" {
		return fmt.Errorf("jwa: key id is required")
	}
	if key.Algorithm == "" {
		return fmt.Errorf("jwa: key algorithm is required")
	}
	if _, ok := Algorithm(key.Algorithm); !ok {
		return fmt.Errorf("jwa: unknown algorithm %q", key.Algorithm)
	}
	if key.Private == nil && key.Public == nil {
		return fmt.Errorf("jwa: key material is required")
	}
	pub, err := publicMaterial(key)
	if err != nil {
		return err
	}
	cp := key
	cp.Public = pub

	s.mu.Lock()
	defer s.mu.Unlock()
	s.keys[key.ID] = &cp
	if s.signingKid == "" && key.Private != nil {
		s.signingKid = key.ID
	}
	return nil
}

// UseSigningKey selects the active signing key by kid (key rotation hook).
//
// Returns an error if kid is not registered or has no private key material.
// Safe for concurrent use.
func (s *KeySet) UseSigningKey(kid string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	k, ok := s.keys[kid]
	if !ok {
		return fmt.Errorf("jwa: unknown kid %q", kid)
	}
	if k.Private == nil {
		return fmt.Errorf("jwa: kid %q has no private key", kid)
	}
	s.signingKid = kid
	return nil
}

// Remove deletes the key identified by kid from the set.
//
// Call Remove only after the rotation grace period once verifiers have fetched
// the new key. Returns an error if kid is the active signing key or is not
// found. Safe for concurrent use.
func (s *KeySet) Remove(kid string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if kid == s.signingKid {
		return fmt.Errorf("jwa: cannot remove active signing key %q", kid)
	}
	if _, ok := s.keys[kid]; !ok {
		return fmt.Errorf("jwa: unknown kid %q", kid)
	}
	delete(s.keys, kid)
	return nil
}

// Algorithms returns the distinct JOSE "alg" values currently registered in the set.
// Safe for concurrent use.
func (s *KeySet) Algorithms() []string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	seen := make(map[string]struct{}, len(s.keys))
	out := make([]string, 0, len(s.keys))
	for _, k := range s.keys {
		if _, ok := seen[k.Algorithm]; ok {
			continue
		}
		seen[k.Algorithm] = struct{}{}
		out = append(out, k.Algorithm)
	}
	return out
}

// SigningKey returns a copy of the active signing key.
//
// Returns an error if no signing key is configured or if the active key lacks
// private material. Safe for concurrent use.
func (s *KeySet) SigningKey() (Key, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.signingKid == "" {
		return Key{}, fmt.Errorf("jwa: no signing key configured")
	}
	k, ok := s.keys[s.signingKid]
	if !ok || k.Private == nil {
		return Key{}, fmt.Errorf("jwa: signing key %q unavailable", s.signingKid)
	}
	return *k, nil
}

// Rotate registers next and immediately switches active signing to it.
//
// The previous signing key remains in the set for verification of in-flight
// tokens until Remove is called. Safe for concurrent use.
func (s *KeySet) Rotate(next Key) error {
	if err := s.Add(next); err != nil {
		return err
	}
	return s.UseSigningKey(next.ID)
}

// KeyFunc returns a [jws.KeyFunc] that resolves verification public keys by
// header "kid" and "alg" (RFC 7515 section 4.1.4; RFC 8725 section 3.1,
// https://www.rfc-editor.org/rfc/rfc8725#section-3.1).
//
// RFC 8725 section 3.1:
//
//	"Moreover, each key MUST be used with exactly one algorithm, and this MUST
//	be checked when the cryptographic operation is performed."
//
// When "kid" is omitted, verification succeeds only if exactly one key in the
// set matches the header's "alg". The returned callback is safe for concurrent use.
func (s *KeySet) KeyFunc() jws.KeyFunc {
	return func(header jws.Header) (any, error) {
		s.mu.RLock()
		defer s.mu.RUnlock()
		if header.KeyID != "" {
			k, ok := s.keys[header.KeyID]
			if !ok {
				return nil, fmt.Errorf("unknown kid %q", header.KeyID)
			}
			// RFC 8725 section 3.1: reject any token whose header "alg" does
			// not match the single algorithm bound to this key.
			if k.Algorithm != header.Algorithm {
				return nil, fmt.Errorf("kid %q alg %q does not match header alg %q", header.KeyID, k.Algorithm, header.Algorithm)
			}
			return k.Public, nil
		}
		// No kid: allow a single matching alg key for simple deployments.
		var match *Key
		for _, k := range s.keys {
			if k.Algorithm != header.Algorithm {
				continue
			}
			if match != nil {
				return nil, fmt.Errorf("multiple keys for alg %q; kid required", header.Algorithm)
			}
			match = k
		}
		if match == nil {
			return nil, fmt.Errorf("no key for alg %q", header.Algorithm)
		}
		return match.Public, nil
	}
}

// SignCompact signs payload with the active signing key and returns a compact
// JWS (RFC 7515 section 3.1, https://www.rfc-editor.org/rfc/rfc7515#section-3.1).
//
// header.Algorithm and header.KeyID are overwritten from the active signing key
// so the protected header always matches the key used. Safe for concurrent use.
func (s *KeySet) SignCompact(header jws.Header, payload []byte) (string, error) {
	sk, err := s.SigningKey()
	if err != nil {
		return "", err
	}
	alg, ok := Algorithm(sk.Algorithm)
	if !ok {
		return "", fmt.Errorf("jwa: unknown algorithm %q", sk.Algorithm)
	}
	header.Algorithm = sk.Algorithm
	header.KeyID = sk.ID
	return jws.Sign(header, payload, alg, sk.Private)
}

// VerifyOptions returns [jws.VerifyOptions] bound to this KeySet and
// [AsymmetricRegistry] (RFC 8725 sections 3.1–3.2,
// https://www.rfc-editor.org/rfc/rfc8725#section-3.1).
//
// When allowed is empty, all six asymmetric JWA algorithms (RS256/384/512,
// ES256/384/512) are permitted; HMAC and "none" remain excluded. Safe for
// concurrent use.
func (s *KeySet) VerifyOptions(allowed ...string) jws.VerifyOptions {
	if len(allowed) == 0 {
		allowed = []string{"RS256", "RS384", "RS512", "ES256", "ES384", "ES512"}
	}
	return jws.VerifyOptions{
		KeyFunc:    s.KeyFunc(),
		Algorithms: AsymmetricRegistry(),
		Allowed:    allowed,
	}
}

func publicMaterial(key Key) (any, error) {
	if key.Public != nil {
		return key.Public, nil
	}
	switch k := key.Private.(type) {
	case *rsa.PrivateKey:
		return &k.PublicKey, nil
	case *ecdsa.PrivateKey:
		return &k.PublicKey, nil
	default:
		return nil, fmt.Errorf("jwa: unsupported private key type %T", key.Private)
	}
}
