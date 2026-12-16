package oauth

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
)

// NewCodeVerifier generates a 43-character base64url-encoded PKCE
// code_verifier from 32 bytes (256 bits) of [crypto/rand] entropy per RFC 7636
// section 4.1 (https://www.rfc-editor.org/rfc/rfc7636#section-4.1):
//
//	"code_verifier = high-entropy cryptographic random STRING using the
//	unreserved characters [A-Z] / [a-z] / [0-9] / "-" / "." / "_" / "~"
//	from Section 2.3 of [RFC3986], with a minimum length of 43 characters
//	and a maximum length of 128 characters."
func NewCodeVerifier() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

// S256Challenge derives the S256 PKCE code_challenge from verifier per
// RFC 7636 section 4.2 (https://www.rfc-editor.org/rfc/rfc7636#section-4.2):
//
//	"code_challenge = BASE64URL-ENCODE(SHA256(ASCII(code_verifier)))"
func S256Challenge(verifier string) string {
	sum := sha256.Sum256([]byte(verifier))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

// NewState generates a 128-bit (16-byte) cryptographically random, base64url-
// encoded opaque value for OAuth 2.0 CSRF state binding (RFC 6749 section
// 10.12, https://www.rfc-editor.org/rfc/rfc6749#section-10.12) or OpenID
// Connect nonce replay protection.
func NewState() (string, error) {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}
