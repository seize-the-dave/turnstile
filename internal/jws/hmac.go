package jws

import (
	"crypto/hmac"
	"crypto/sha256"
	"crypto/sha512"
	"fmt"
	"hash"
)

// HMAC-SHA2 MAC algorithms (RFC 7518 section 3.2,
// https://www.rfc-editor.org/rfc/rfc7518#section-3.2).
//
// RFC 7518 section 3.2:
//
//	"A key of the same size as the hash output (for instance, 256 bits for
//	\"HS256\") or larger MUST be used with this algorithm."
//
// All implementations are stateless and safe for concurrent use.
var (
	// HS256 implements HMAC using SHA-256 (RFC 7518 section 3.2).
	HS256 Algorithm = hmacAlg{name: "HS256", newHash: sha256.New}

	// HS384 implements HMAC using SHA-384 (RFC 7518 section 3.2).
	HS384 Algorithm = hmacAlg{name: "HS384", newHash: sha512.New384}

	// HS512 implements HMAC using SHA-512 (RFC 7518 section 3.2).
	HS512 Algorithm = hmacAlg{name: "HS512", newHash: sha512.New}
)

type hmacAlg struct {
	name    string
	newHash func() hash.Hash
}

func (a hmacAlg) Name() string { return a.name }

func (a hmacAlg) Sign(key any, signingInput []byte) ([]byte, error) {
	k, err := hmacKey(key)
	if err != nil {
		return nil, err
	}
	mac := hmac.New(a.newHash, k)
	_, _ = mac.Write(signingInput)
	return mac.Sum(nil), nil
}

func (a hmacAlg) Verify(key any, signingInput, signature []byte) error {
	k, err := hmacKey(key)
	if err != nil {
		return err
	}
	mac := hmac.New(a.newHash, k)
	_, _ = mac.Write(signingInput)
	expected := mac.Sum(nil)
	// RFC 7518 section 3.2 (https://www.rfc-editor.org/rfc/rfc7518#section-3.2):
	// "The comparison of the computed HMAC value to the JWS Signature value
	// MUST be done in a constant-time manner to thwart timing attacks."
	if !hmac.Equal(expected, signature) {
		return ErrInvalidSignature
	}
	return nil
}

func hmacKey(key any) ([]byte, error) {
	switch k := key.(type) {
	case []byte:
		if len(k) == 0 {
			return nil, fmt.Errorf("%w: empty HMAC key", ErrInvalidKey)
		}
		return k, nil
	case string:
		if k == "" {
			return nil, fmt.Errorf("%w: empty HMAC key", ErrInvalidKey)
		}
		return []byte(k), nil
	default:
		return nil, fmt.Errorf("%w: HMAC requires []byte or string key", ErrInvalidKey)
	}
}
