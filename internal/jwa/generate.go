package jwa

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"fmt"
)

const minRSABits = 2048

// GenerateRSAKey creates a new RSA private key suitable for RS256, RS384, or RS512
// (RFC 7518 section 3.3, https://www.rfc-editor.org/rfc/rfc7518#section-3.3).
//
// RFC 7518 section 3.3:
//
//	"A key of size 2048 bits or larger MUST be used with these algorithms."
//
// Returns an error if bits is less than 2048 or if cryptographic randomness fails.
// Safe for concurrent use.
func GenerateRSAKey(bits int) (*rsa.PrivateKey, error) {
	// RFC 7518 section 3.3: reject RSA keys smaller than 2048 bits.
	if bits < minRSABits {
		return nil, fmt.Errorf("jwa: RSA key size must be >= %d", minRSABits)
	}
	key, err := rsa.GenerateKey(rand.Reader, bits)
	if err != nil {
		return nil, fmt.Errorf("jwa: generate RSA key: %w", err)
	}
	return key, nil
}

// GenerateECDSAKey creates a new ECDSA private key on the NIST curve paired with
// alg ("ES256" -> P-256, "ES384" -> P-384, "ES512" -> P-521) per RFC 7518 section 3.4
// (https://www.rfc-editor.org/rfc/rfc7518#section-3.4).
//
// Returns an error for unsupported algorithm names or if key generation fails.
// Safe for concurrent use.
func GenerateECDSAKey(alg string) (*ecdsa.PrivateKey, error) {
	var curve elliptic.Curve
	switch alg {
	case "ES256":
		curve = elliptic.P256()
	case "ES384":
		curve = elliptic.P384()
	case "ES512":
		curve = elliptic.P521()
	default:
		return nil, fmt.Errorf("jwa: unsupported ECDSA alg %q", alg)
	}
	key, err := ecdsa.GenerateKey(curve, rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("jwa: generate ECDSA key: %w", err)
	}
	return key, nil
}
