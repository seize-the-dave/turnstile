package jwk

import (
	"crypto/sha256"
	"fmt"
	"hash"
	"strings"
)

// ThumbprintURIPrefix is the URN prefix identifying a JWK Thumbprint URI
// (RFC 9278 section 3, https://www.rfc-editor.org/rfc/rfc9278#section-3).
const ThumbprintURIPrefix = "urn:ietf:params:oauth:jwk-thumbprint"

// HashSHA256 is the IANA Named Information Hash Algorithm Registry identifier
// for SHA-256, which is mandatory to implement for JWK Thumbprint URIs
// (RFC 9278 sections 4–5, https://www.rfc-editor.org/rfc/rfc9278#section-5):
//
//	"To promote interoperability among implementations, the SHA-256 hash
//	algorithm is mandatory to implement."
const HashSHA256 = "sha-256"

// ThumbprintURI represents a parsed JWK Thumbprint URI of the form
// "urn:ietf:params:oauth:jwk-thumbprint:<hash-alg>:<thumbprint>"
// (RFC 9278 section 3, https://www.rfc-editor.org/rfc/rfc9278#section-3).
type ThumbprintURI struct {
	// HashAlg is the IANA Named Information Hash Name String (e.g. "sha-256",
	// RFC 9278 section 4).
	HashAlg string
	// Thumbprint is the unpadded base64url-encoded JWK Thumbprint (RFC 7638).
	Thumbprint string
}

// String returns the canonical URN representation of u (RFC 9278 section 3,
// https://www.rfc-editor.org/rfc/rfc9278#section-3).
func (u ThumbprintURI) String() string {
	return ThumbprintURIPrefix + ":" + u.HashAlg + ":" + u.Thumbprint
}

// ThumbprintURI returns the SHA-256 JWK Thumbprint URI for k
// (RFC 9278 sections 3 and 5, https://www.rfc-editor.org/rfc/rfc9278#section-3).
//
// Safe for concurrent use.
func (k Key) ThumbprintURI() (string, error) {
	return k.ThumbprintURIWith(HashSHA256, sha256.New)
}

// ThumbprintURIWith builds a JWK Thumbprint URI for k using the given IANA
// hash algorithm name and constructor (RFC 9278 section 4,
// https://www.rfc-editor.org/rfc/rfc9278#section-4):
//
//	"Hash algorithm identifiers used in JWK Thumbprint URIs MUST be values
//	from the \"Hash Name String\" column in the IANA \"Named Information
//	Hash Algorithm Registry\" [IANA.Hash.Algorithms]."
//
// Returns an error if hashName is empty or if computing the RFC 7638 thumbprint
// fails. Safe for concurrent use.
func (k Key) ThumbprintURIWith(hashName string, newHash func() hash.Hash) (string, error) {
	if hashName == "" {
		return "", fmt.Errorf("jwk: hash algorithm name is required")
	}
	tp, err := k.Thumbprint(newHash)
	if err != nil {
		return "", err
	}
	return ThumbprintURI{HashAlg: hashName, Thumbprint: tp}.String(), nil
}

// ParseThumbprintURI parses a JWK Thumbprint URI string into its hash algorithm
// identifier and thumbprint value (RFC 9278 section 3,
// https://www.rfc-editor.org/rfc/rfc9278#section-3).
//
// Returns an error if uri does not start with [ThumbprintURIPrefix]+":" or does
// not contain exactly two non-empty colon-separated components after the prefix.
// Callers must additionally verify that HashAlg is an acceptable IANA hash
// identifier for their context (RFC 9278 section 4). Safe for concurrent use.
func ParseThumbprintURI(uri string) (ThumbprintURI, error) {
	prefix := ThumbprintURIPrefix + ":"
	if !strings.HasPrefix(uri, prefix) {
		return ThumbprintURI{}, fmt.Errorf("jwk: not a jwk-thumbprint URI")
	}
	rest := uri[len(prefix):]
	hashAlg, tp, ok := strings.Cut(rest, ":")
	if !ok || hashAlg == "" || tp == "" || strings.Contains(tp, ":") {
		return ThumbprintURI{}, fmt.Errorf("jwk: invalid jwk-thumbprint URI form")
	}
	return ThumbprintURI{HashAlg: hashAlg, Thumbprint: tp}, nil
}
