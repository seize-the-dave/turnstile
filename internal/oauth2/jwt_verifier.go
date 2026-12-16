package oauth2

import "go-auth/internal/jwt"

// JWTVerifier verifies compact JWS/JWT access tokens for token introspection
// and resource-server validation (RFC 7515, https://www.rfc-editor.org/rfc/rfc7515;
// RFC 9068 section 4, https://www.rfc-editor.org/rfc/rfc9068#section-4).
// Implementations must reject alg="none" (RFC 8725) and be safe for concurrent
// use by multiple goroutines.
type JWTVerifier interface {
	// Verify parses, verifies the cryptographic signature of, and validates
	// standard claims on token.
	Verify(token string) (*jwt.Token, error)
}
