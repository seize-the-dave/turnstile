package sdjwt

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"fmt"
	"hash"
)

const (
	// HashAlgSHA256 is the default SD-JWT hash algorithm identifier when
	// "_sd_alg" is omitted (RFC 9901 section 4.1.1,
	// https://www.rfc-editor.org/rfc/rfc9901#section-4.1.1).
	HashAlgSHA256 = "sha-256"
	// HashAlgSHA384 is the SHA-384 hash algorithm identifier (RFC 9901 section 4.1.1).
	HashAlgSHA384 = "sha-384"
	// HashAlgSHA512 is the SHA-512 hash algorithm identifier (RFC 9901 section 4.1.1).
	HashAlgSHA512 = "sha-512"

	// ClaimSD is the object property name holding selectively disclosable
	// digests (RFC 9901 section 4.2.4, https://www.rfc-editor.org/rfc/rfc9901#section-4.2.4).
	ClaimSD = "_sd"
	// ClaimSDAlg is the top-level claim identifying the hash algorithm used for
	// digests and sd_hash (RFC 9901 section 4.1.1).
	ClaimSDAlg = "_sd_alg"
	// ClaimArrayDigest is the single-key object marker for a selectively
	// disclosable array element (RFC 9901 section 4.2.2).
	ClaimArrayDigest = "..."

	// HeaderTypeKBJWT is the required "typ" header parameter for a Key Binding
	// JWT (RFC 9901 section 4.3, https://www.rfc-editor.org/rfc/rfc9901#section-4.3).
	HeaderTypeKBJWT = "kb+jwt"

	// DefaultSaltBytes provides 128 bits of entropy as recommended by
	// RFC 9901 section 4.2.1 (https://www.rfc-editor.org/rfc/rfc9901#section-4.2.1).
	DefaultSaltBytes = 16
)

// newHash returns a hash.Hash for the given IANA Named Information Hash
// Algorithm name (RFC 9901 section 4.1.1). Empty name defaults to SHA-256.
func newHash(alg string) (hash.Hash, string, error) {
	if alg == "" {
		alg = HashAlgSHA256
	}
	switch alg {
	case HashAlgSHA256:
		return sha256.New(), HashAlgSHA256, nil
	case HashAlgSHA384:
		return sha512.New384(), HashAlgSHA384, nil
	case HashAlgSHA512:
		return sha512.New(), HashAlgSHA512, nil
	default:
		return nil, "", fmt.Errorf("%w: %q", ErrUnsupportedHashAlg, alg)
	}
}

// ComputeDigest computes the base64url-encoded hash digest over the US-ASCII
// bytes of input using the specified "_sd_alg" algorithm (RFC 9901 sections
// 4.2.3 and 4.3.1, https://www.rfc-editor.org/rfc/rfc9901#section-4.2.3).
//
// An empty alg defaults to "sha-256". Returns [ErrUnsupportedHashAlg] if alg is
// not supported. Safe for concurrent use.
func ComputeDigest(alg, input string) (string, error) {
	h, _, err := newHash(alg)
	if err != nil {
		return "", err
	}
	_, _ = h.Write([]byte(input))
	return base64.RawURLEncoding.EncodeToString(h.Sum(nil)), nil
}

// generateSalt returns a cryptographically random, base64url-encoded salt with
// at least 128 bits of entropy (RFC 9901 section 4.2.1).
func generateSalt() (string, error) {
	buf := make([]byte, DefaultSaltBytes)
	if _, err := rand.Read(buf); err != nil {
		return "", fmt.Errorf("sdjwt: generate salt: %w", err)
	}
	return base64.RawURLEncoding.EncodeToString(buf), nil
}

// generateDecoyDigest generates a cryptographically random decoy digest
// matching the output length of alg (RFC 9901 section 4.2.5,
// https://www.rfc-editor.org/rfc/rfc9901#section-4.2.5).
func generateDecoyDigest(alg string) (string, error) {
	salt, err := generateSalt()
	if err != nil {
		return "", err
	}
	return ComputeDigest(alg, salt)
}
