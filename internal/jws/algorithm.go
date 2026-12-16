package jws

// Algorithm is a JWS digital signature or MAC algorithm identified by an
// RFC 7518 "alg" value (RFC 7515 section 4.1.1; RFC 7518 section 3.1,
// https://www.rfc-editor.org/rfc/rfc7518#section-3.1).
//
// Implementations must be safe for concurrent use. HMAC-SHA2 algorithms live in
// this package; asymmetric RSA/ECDSA algorithms and key sets live in package jwa.
type Algorithm interface {
	// Name returns the case-sensitive JOSE "alg" identifier (e.g. "HS256").
	Name() string
	// Sign computes the raw JWS Signature bytes over signingInput using key.
	Sign(key any, signingInput []byte) ([]byte, error)
	// Verify checks signature over signingInput using key, returning
	// [ErrInvalidSignature] on mismatch or [ErrInvalidKey] on key errors.
	Verify(key any, signingInput, signature []byte) error
}

// Registry maps case-sensitive JOSE "alg" names to [Algorithm] implementations
// (RFC 7515 section 4.1.1; RFC 8725 section 3.1,
// https://www.rfc-editor.org/rfc/rfc8725#section-3.1).
//
// A Registry is safe for concurrent reads once populated; callers must not
// mutate a Registry concurrently with [Verify].
type Registry map[string]Algorithm

// Lookup returns the [Algorithm] registered under name, or (nil, false) if r is
// nil or name is not registered.
func (r Registry) Lookup(name string) (Algorithm, bool) {
	if r == nil {
		return nil, false
	}
	alg, ok := r[name]
	return alg, ok
}

// DefaultRegistry returns a fresh [Registry] containing the HMAC-SHA2
// algorithms (HS256, HS384, HS512) shipped with this package
// (RFC 7518 section 3.2, https://www.rfc-editor.org/rfc/rfc7518#section-3.2).
//
// "none" is intentionally excluded from DefaultRegistry.
func DefaultRegistry() Registry {
	return Registry{
		HS256.Name(): HS256,
		HS384.Name(): HS384,
		HS512.Name(): HS512,
	}
}
