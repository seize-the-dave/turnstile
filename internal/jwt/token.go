// Package jwt implements JSON Web Token (JWT) Compact Serialization parsing,
// encoding, signing, and registered-claim validation (RFC 7519), proof-of-possession
// key confirmation ("cnf", RFC 7800), and JWT Best Current Practices (RFC 8725).
//
// Standards implemented:
//   - RFC 7519: JSON Web Token (JWT) (https://www.rfc-editor.org/rfc/rfc7519)
//   - RFC 7800: Proof-of-Possession Key Semantics for JWTs (https://www.rfc-editor.org/rfc/rfc7800)
//   - RFC 8725: JSON Web Token Best Current Practices (https://www.rfc-editor.org/rfc/rfc8725)
//   - RFC 9068: JSON Web Token (JWT) Profile for OAuth 2.0 Access Tokens (https://www.rfc-editor.org/rfc/rfc9068)
//   - RFC 9701: JWT Response for OAuth Token Introspection (https://www.rfc-editor.org/rfc/rfc9701)
//
// # Security notes
//
// [Parse] decodes a compact JWT without verifying its signature. Callers MUST
// use [ParseAndVerify] or [Verifier.Verify] to validate the JWS signature before
// trusting any header parameter or claim (RFC 8725 section 3.3).
package jwt

import (
	"encoding/json"
	"fmt"
	"strings"
)

// Token is a parsed JWT in JWS Compact Serialization (RFC 7519 sections 3 and
// 7.2, https://www.rfc-editor.org/rfc/rfc7519#section-3).
//
// RawHeader, RawPayload, and RawSignature preserve the original base64url
// segments so [Token.SigningInput] reproduces the exact JWS Signing Input.
type Token struct {
	Header    Header
	Claims    Claims
	Signature []byte

	RawHeader    string
	RawPayload   string
	RawSignature string
}

// Encode serializes header, claims, and an optional raw signature into a
// compact JWT string (RFC 7519 section 7.1,
// https://www.rfc-editor.org/rfc/rfc7519#section-7.1).
//
// For signed JWTs prefer [Sign]. For unsecured JWTs pass [AlgorithmNone] and a
// nil/empty signature (RFC 7519 section 6). Returns [ErrInvalidToken] if
// header.Algorithm is empty. Safe for concurrent use.
func Encode(header Header, claims Claims, signature []byte) (string, error) {
	if header.Algorithm == "" {
		return "", fmt.Errorf("%w: missing alg", ErrInvalidToken)
	}
	hb, err := json.Marshal(header)
	if err != nil {
		return "", fmt.Errorf("jwt: encode header: %w", err)
	}
	cb, err := json.Marshal(claims)
	if err != nil {
		return "", fmt.Errorf("jwt: encode claims: %w", err)
	}
	parts := []string{
		EncodeBase64URL(hb),
		EncodeBase64URL(cb),
		EncodeBase64URL(signature),
	}
	return strings.Join(parts, "."), nil
}

// EncodeUnsecured builds an Unsecured JWT with "alg":"none", "typ":"JWT", and
// an empty signature segment (RFC 7519 section 6 and Appendix A.5,
// https://www.rfc-editor.org/rfc/rfc7519#section-6).
//
// Unsecured JWTs provide no cryptographic integrity protection and are rejected
// by default by [Verifier.Verify] (RFC 8725 section 3.2). Safe for concurrent use.
func EncodeUnsecured(claims Claims) (string, error) {
	return Encode(Header{Algorithm: AlgorithmNone, Type: HeaderTypeJWT}, claims, nil)
}

// Parse decodes a compact JWT into a [Token] without verifying its JWS
// signature or validating its claims (RFC 7519 section 7.2,
// https://www.rfc-editor.org/rfc/rfc7519#section-7.2).
//
// Security: callers MUST NOT trust any decoded claims until cryptographic
// verification succeeds via [ParseAndVerify] or [Verifier.Verify]
// (RFC 8725 section 3.3, https://www.rfc-editor.org/rfc/rfc8725#section-3.3):
//
//	"All cryptographic operations used in the JWT MUST be validated and the
//	entire JWT MUST be rejected if any of them fail to validate."
//
// Returns [ErrMalformedToken] for structural or JSON decoding errors, or
// [ErrInvalidToken] if "alg" is missing or "alg":"none" carries a non-empty
// signature. Safe for concurrent use.
func Parse(tokenString string) (*Token, error) {
	if tokenString == "" {
		return nil, fmt.Errorf("%w: empty string", ErrMalformedToken)
	}
	parts := strings.Split(tokenString, ".")
	if len(parts) != 3 {
		return nil, fmt.Errorf("%w: expected 3 segments", ErrMalformedToken)
	}
	headerJSON, err := DecodeBase64URL(parts[0])
	if err != nil {
		return nil, fmt.Errorf("%w: header: %v", ErrMalformedToken, err)
	}
	payloadJSON, err := DecodeBase64URL(parts[1])
	if err != nil {
		return nil, fmt.Errorf("%w: payload: %v", ErrMalformedToken, err)
	}
	sig, err := DecodeBase64URL(parts[2])
	if err != nil {
		return nil, fmt.Errorf("%w: signature: %v", ErrMalformedToken, err)
	}

	var header Header
	if err := json.Unmarshal(headerJSON, &header); err != nil {
		return nil, fmt.Errorf("%w: header json: %v", ErrMalformedToken, err)
	}
	if header.Algorithm == "" {
		return nil, fmt.Errorf("%w: missing alg", ErrInvalidToken)
	}
	var claims Claims
	if err := json.Unmarshal(payloadJSON, &claims); err != nil {
		return nil, fmt.Errorf("%w: claims json: %v", ErrMalformedToken, err)
	}

	// RFC 7518 section 3.6 / RFC 7519 section 6: an unsecured JWT MUST have an
	// empty signature segment.
	if header.Algorithm == AlgorithmNone && len(sig) != 0 {
		return nil, fmt.Errorf("%w: alg none must have empty signature", ErrInvalidToken)
	}

	return &Token{
		Header:       header,
		Claims:       claims,
		Signature:    sig,
		RawHeader:    parts[0],
		RawPayload:   parts[1],
		RawSignature: parts[2],
	}, nil
}

// SigningInput returns the JWS Signing Input (RawHeader + "." + RawPayload)
// for RFC 7515 section 5.2 verification (https://www.rfc-editor.org/rfc/rfc7515#section-5.2).
// Returns "" if t is nil.
func (t *Token) SigningInput() string {
	if t == nil {
		return ""
	}
	return t.RawHeader + "." + t.RawPayload
}
