package jwe

import "errors"

// Sentinel errors returned by JWE parsing, encryption, and decryption
// (RFC 7516 sections 4, 5.1, 5.2, and 7.1, https://www.rfc-editor.org/rfc/rfc7516).
var (
	// ErrMalformed is returned when a compact JWE does not have five valid
	// base64url-encoded segments (RFC 7516 section 7.1).
	ErrMalformed = errors.New("jwe: malformed compact serialization")

	// ErrInvalidHeader is returned when the JWE Protected Header is not valid
	// JSON or is missing a required "alg" or "enc" parameter (RFC 7516 sections
	// 4.1.1 and 4.1.2).
	ErrInvalidHeader = errors.New("jwe: invalid header")

	// ErrAlgorithm is returned when the "alg" or "enc" header parameter names
	// an unsupported or disallowed algorithm (RFC 7516 sections 4.1.1 and 4.1.2).
	ErrAlgorithm = errors.New("jwe: unsupported or disallowed algorithm")

	// ErrInvalidKey is returned when the supplied encryption or decryption key
	// has the wrong type, is nil/empty, or does not match the required CEK length.
	ErrInvalidKey = errors.New("jwe: invalid key")

	// ErrDecrypt is returned when key unwrapping, IV validation, or AEAD
	// authentication tag verification fails (RFC 7516 section 5.2).
	ErrDecrypt = errors.New("jwe: decryption failed")
)
