package jwa

import (
	"fmt"
	"sort"

	"go-auth/internal/jwk"
)

// PublicJWKS returns an RFC 7517 JWK Set (https://www.rfc-editor.org/rfc/rfc7517#section-5)
// containing only public key material for every key currently in the set, suitable
// for publishing at /.well-known/jwks.json.
//
// RFC 7517 section 5:
//
//	"A JWK Set is a JSON object that represents a set of JWKs. The JSON object
//	MUST have a \"keys\" member, with its value being an array of JWKs."
//
// Keys are sorted lexicographically by kid so the serialized document is
// deterministic across requests. Returns an error if any key cannot be converted
// to a public JWK. Safe for concurrent use.
func (s *KeySet) PublicJWKS() (jwk.Set, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	ids := make([]string, 0, len(s.keys))
	for id := range s.keys {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	out := jwk.Set{Keys: make([]jwk.Key, 0, len(ids))}
	for _, id := range ids {
		k := s.keys[id]
		jk, err := jwk.FromPublic(k.Public, k.ID, k.Algorithm, "sig")
		if err != nil {
			return jwk.Set{}, fmt.Errorf("jwa: jwks kid %q: %w", k.ID, err)
		}
		out.Keys = append(out.Keys, jk)
	}
	return out, nil
}
