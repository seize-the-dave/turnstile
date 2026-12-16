package jwa

import "go-auth/internal/jws"

// DefaultRegistry returns a fresh [jws.Registry] containing HMAC (HS256/384/512)
// and asymmetric (RS256/384/512, ES256/384/512) algorithms defined in RFC 7518
// section 3 (https://www.rfc-editor.org/rfc/rfc7518#section-3).
//
// Prefer [AsymmetricRegistry] for authorization-server token signing and
// multi-party verification so symmetric secrets are never shared with verifiers
// (RFC 8725 section 3.2, https://www.rfc-editor.org/rfc/rfc8725#section-3.2).
func DefaultRegistry() jws.Registry {
	r := jws.DefaultRegistry()
	for name, alg := range AsymmetricRegistry() {
		r[name] = alg
	}
	return r
}

// AsymmetricRegistry returns a fresh [jws.Registry] containing only RS* and ES*
// algorithms (RFC 7518 sections 3.3–3.4, https://www.rfc-editor.org/rfc/rfc7518#section-3.3).
//
// HMAC algorithms are omitted deliberately to prevent symmetric/asymmetric key
// confusion attacks in multi-party JWT validation (RFC 8725 section 3.1,
// https://www.rfc-editor.org/rfc/rfc8725#section-3.1).
func AsymmetricRegistry() jws.Registry {
	return jws.Registry{
		RS256.Name(): RS256,
		RS384.Name(): RS384,
		RS512.Name(): RS512,
		ES256.Name(): ES256,
		ES384.Name(): ES384,
		ES512.Name(): ES512,
	}
}

// Algorithm returns the registered [jws.Algorithm] for name from [DefaultRegistry],
// or (nil, false) if name is not a supported JWA algorithm (RFC 7518 section 3.1).
func Algorithm(name string) (jws.Algorithm, bool) {
	return DefaultRegistry().Lookup(name)
}
