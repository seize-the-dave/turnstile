package oauth2

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"fmt"
)

// HashToken returns the SHA-256 digest of a plaintext token or client secret
// so credentials are never stored in cleartext at rest (RFC 6749 section 10.3,
// https://www.rfc-editor.org/rfc/rfc6749#section-10.3; see ARCHITECTURE.md).
func HashToken(plain string) []byte {
	h := sha256.Sum256([]byte(plain))
	return h[:]
}

// SecretEqual compares a plaintext secret or token against its stored SHA-256
// hash using constant-time comparison to prevent timing side-channel leaks
// during client authentication (RFC 6749 section 2.3.1,
// https://www.rfc-editor.org/rfc/rfc6749#section-2.3.1; see ARCHITECTURE.md).
func SecretEqual(plain string, hash []byte) bool {
	if len(hash) == 0 && plain == "" {
		return true
	}
	if plain == "" || len(hash) == 0 {
		return false
	}
	got := HashToken(plain)
	// Constant-time digest comparison mitigates timing attacks on client secrets
	// and registration access tokens (see ARCHITECTURE.md).
	return subtle.ConstantTimeCompare(got, hash) == 1
}

// SecureRandomString returns an unpadded base64url-encoded random string with
// at least minBits of cryptographic entropy from crypto/rand.
//
// RFC 6749 section 10.10 (https://www.rfc-editor.org/rfc/rfc6749#section-10.10):
//
//	"The authorization server MUST prevent attackers from guessing access
//	tokens, authorization codes, refresh tokens, resource owner passwords,
//	and client credentials."
//
// Callers should pass at least 128 bits (the minimum recommended by RFC 6749
// section 10.10, paraphrase).
func SecureRandomString(minBits int) (string, error) {
	n := (minBits + 7) / 8
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "", fmt.Errorf("rand: %w", err)
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

// DefaultTokenGenerator implements TokenGenerator using crypto/rand with 128
// bits of entropy per token (RFC 6749 section 10.10,
// https://www.rfc-editor.org/rfc/rfc6749#section-10.10).
// It is stateless and safe for concurrent use.
type DefaultTokenGenerator struct{}

// AuthorizationCode generates a 128-bit opaque authorization code
// (RFC 6749 section 4.1.2 and section 10.10).
func (DefaultTokenGenerator) AuthorizationCode() (string, error) {
	return SecureRandomString(128)
}

// AccessToken generates a 128-bit opaque access token
// (RFC 6749 section 10.10).
func (DefaultTokenGenerator) AccessToken() (string, error) {
	return SecureRandomString(128)
}

// RefreshToken generates a 128-bit opaque refresh token
// (RFC 6749 section 10.10).
func (DefaultTokenGenerator) RefreshToken() (string, error) {
	return SecureRandomString(128)
}

// DeviceCode generates a 128-bit opaque RFC 8628 device code
// (RFC 8628 section 3.2, https://www.rfc-editor.org/rfc/rfc8628#section-3.2).
func (DefaultTokenGenerator) DeviceCode() (string, error) {
	return SecureRandomString(128)
}
