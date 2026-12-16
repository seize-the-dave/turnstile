package jws

import "errors"

// Sentinel errors returned by JWS parsing, signing, and verification
// (RFC 7515 sections 4, 5.1, 5.2, and 7.1, https://www.rfc-editor.org/rfc/rfc7515).
var (
	// ErrMalformed is returned when a compact JWS does not have three valid
	// base64url-encoded segments (RFC 7515 section 7.1).
	ErrMalformed = errors.New("jws: malformed compact serialization")

	// ErrInvalidHeader is returned when the JWS Protected Header is not valid
	// JSON, is missing the required "alg" parameter (RFC 7515 section 4.1.1),
	// or specifies "alg":"none" with a non-empty signature (RFC 7518 section 3.6).
	ErrInvalidHeader = errors.New("jws: invalid header")

	// ErrAlgorithm is returned when the "alg" value is nil, mismatches the
	// header, is not registered, or is not in [VerifyOptions.Allowed]
	// (RFC 7515 section 4.1.1; RFC 8725 section 3.1).
	ErrAlgorithm = errors.New("jws: unsupported or disallowed algorithm")

	// ErrUnsecured is returned when an unsecured JWS ("alg":"none") is passed
	// to [Sign] or to [Verify] without [VerifyOptions.AllowNone] enabled
	// (RFC 7518 section 3.6; RFC 8725 section 3.2).
	ErrUnsecured = errors.New("jws: unsecured alg none rejected")

	// ErrInvalidSignature is returned when cryptographic signature or MAC
	// validation fails (RFC 7515 section 5.2).
	ErrInvalidSignature = errors.New("jws: invalid signature")

	// ErrInvalidKey is returned when [VerifyOptions.KeyFunc] is nil, returns an
	// error, or provides a key that is nil, empty, or of the wrong type for the
	// selected algorithm.
	ErrInvalidKey = errors.New("jws: invalid key")
)
