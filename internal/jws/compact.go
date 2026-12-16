// Package jws implements JSON Web Signature (JWS) Compact Serialization
// parsing, signing, and verification (RFC 7515) with HMAC-SHA2 algorithms
// (RFC 7518) and JWT Best Current Practices algorithm enforcement (RFC 8725).
//
// Standards implemented:
//   - RFC 7515: JSON Web Signature (JWS) (https://www.rfc-editor.org/rfc/rfc7515)
//   - RFC 7518: JSON Web Algorithms (JWA) (https://www.rfc-editor.org/rfc/rfc7518)
//   - RFC 8725: JSON Web Token Best Current Practices (https://www.rfc-editor.org/rfc/rfc8725)
//
// Asymmetric algorithms (RS256/384/512, ES256/384/512) and rotating key sets
// live in package jwa. Unsecured JWSs ("alg":"none") are rejected by default
// during [Verify] unless [VerifyOptions.AllowNone] is explicitly enabled.
package jws

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"strings"
)

// Compact is a parsed JWS in Compact Serialization (RFC 7515 sections 3.1 and
// 7.1, https://www.rfc-editor.org/rfc/rfc7515#section-3.1).
//
// RawHeader, RawPayload, and RawSignature preserve the original base64url
// segments so [Compact.SigningInput] reproduces the exact octets signed by the
// producer without re-encoding JSON.
type Compact struct {
	Header    Header
	Payload   []byte
	Signature []byte

	RawHeader    string
	RawPayload   string
	RawSignature string
}

// SigningInput returns the JWS Signing Input
// ASCII(BASE64URL(UTF8(JWS Protected Header)) || '.' || BASE64URL(JWS Payload))
// (RFC 7515 section 5.1, https://www.rfc-editor.org/rfc/rfc7515#section-5.1).
//
// Returns nil if c is nil.
func (c *Compact) SigningInput() []byte {
	if c == nil {
		return nil
	}
	return []byte(c.RawHeader + "." + c.RawPayload)
}

// LooksLikeCompact reports whether s has three dot-separated segments, the
// structural shape of a JWS Compact Serialization token (RFC 7515 section 3.1;
// RFC 7516 section 9, https://www.rfc-editor.org/rfc/rfc7516#section-9).
//
// This is a fast structural check only; it does not validate base64url encoding,
// header JSON, or signatures.
func LooksLikeCompact(s string) bool {
	if s == "" {
		return false
	}
	parts := strings.Split(s, ".")
	return len(parts) == 3
}

// ParseCompact decodes a JWS Compact Serialization token without verifying its
// signature (RFC 7515 section 7.1, https://www.rfc-editor.org/rfc/rfc7515#section-7.1).
//
// Callers MUST NOT trust Header or Payload until [Verify] succeeds (RFC 8725
// section 3.3, https://www.rfc-editor.org/rfc/rfc8725#section-3.3). Returns
// [ErrMalformed] if the token does not have three valid base64url segments, or
// [ErrInvalidHeader] if the protected header JSON is invalid, missing "alg",
// or specifies "alg":"none" with a non-empty signature.
func ParseCompact(token string) (*Compact, error) {
	if token == "" {
		return nil, fmt.Errorf("%w: empty string", ErrMalformed)
	}
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return nil, fmt.Errorf("%w: expected 3 segments", ErrMalformed)
	}
	headerJSON, err := decodeBase64URL(parts[0])
	if err != nil {
		return nil, fmt.Errorf("%w: header: %v", ErrMalformed, err)
	}
	payload, err := decodeBase64URL(parts[1])
	if err != nil {
		return nil, fmt.Errorf("%w: payload: %v", ErrMalformed, err)
	}
	sig, err := decodeBase64URL(parts[2])
	if err != nil {
		return nil, fmt.Errorf("%w: signature: %v", ErrMalformed, err)
	}
	var header Header
	if err := json.Unmarshal(headerJSON, &header); err != nil {
		return nil, err
	}
	// RFC 7518 section 3.6 (https://www.rfc-editor.org/rfc/rfc7518#section-3.6):
	// "An Unsecured JWS uses the \"alg\" value \"none\" and is formatted
	// identically to other JWSs, but MUST use the empty octet sequence as its
	// JWS Signature value. Recipients MUST verify that the JWS Signature value
	// is the empty octet sequence."
	if header.Algorithm == AlgorithmNone && len(sig) != 0 {
		return nil, fmt.Errorf("%w: alg none must have empty signature", ErrInvalidHeader)
	}
	return &Compact{
		Header:       header,
		Payload:      payload,
		Signature:    sig,
		RawHeader:    parts[0],
		RawPayload:   parts[1],
		RawSignature: parts[2],
	}, nil
}

func encodeBase64URL(data []byte) string {
	return base64.RawURLEncoding.EncodeToString(data)
}

func decodeBase64URL(s string) ([]byte, error) {
	if s == "" {
		return []byte{}, nil
	}
	b, err := base64.RawURLEncoding.DecodeString(s)
	if err == nil {
		return b, nil
	}
	b, err2 := base64.URLEncoding.DecodeString(s)
	if err2 != nil {
		return nil, err
	}
	return b, nil
}
