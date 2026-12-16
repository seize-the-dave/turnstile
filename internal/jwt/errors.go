package jwt

import "errors"

// Sentinel errors returned by JWT parsing, encoding, and registered-claim
// validation (RFC 7519 sections 4.1, 6, and 7.2,
// https://www.rfc-editor.org/rfc/rfc7519).
var (
	// ErrInvalidToken is returned when a JWT violates structural or semantic
	// invariants (e.g. missing "alg", nil token/verifier, empty "cnf", or
	// non-empty signature with "alg":"none").
	ErrInvalidToken = errors.New("jwt: invalid token")

	// ErrMalformedToken is returned when a compact JWT cannot be split into
	// three valid base64url segments or its header/claims JSON cannot be decoded
	// (RFC 7519 section 7.2).
	ErrMalformedToken = errors.New("jwt: malformed token")

	// ErrTokenExpired is returned when current time is on or after the "exp"
	// claim plus leeway (RFC 7519 section 4.1.4).
	ErrTokenExpired = errors.New("jwt: token has expired")

	// ErrTokenNotYetValid is returned when current time plus leeway is before
	// the "nbf" claim (RFC 7519 section 4.1.5) or before a future "iat" claim
	// (RFC 7519 section 4.1.6).
	ErrTokenNotYetValid = errors.New("jwt: token is not yet valid")

	// ErrInvalidIssuer is returned when the "iss" claim is missing or does not
	// equal [ValidateOptions.ExpectedIssuer] (RFC 7519 section 4.1.1; RFC 8725 section 3.8).
	ErrInvalidIssuer = errors.New("jwt: invalid issuer")

	// ErrInvalidSubject is returned when the "sub" claim is missing or does not
	// equal [ValidateOptions.ExpectedSubject] (RFC 7519 section 4.1.2; RFC 8725 section 3.8).
	ErrInvalidSubject = errors.New("jwt: invalid subject")

	// ErrInvalidAudience is returned when [ValidateOptions.ExpectedAudience] is
	// not present in the "aud" claim (RFC 7519 section 4.1.3; RFC 8725 section 3.9).
	ErrInvalidAudience = errors.New("jwt: invalid audience")

	// ErrMissingExpiration is returned when [ValidateOptions.RequireExpiration]
	// is true and the "exp" claim is absent or zero (RFC 7519 section 4.1.4).
	ErrMissingExpiration = errors.New("jwt: missing exp claim")

	// ErrUnsecuredRejected is returned when a token with "alg":"none" is
	// validated with [ValidateOptions.RejectUnsecured] enabled
	// (RFC 7519 section 6; RFC 8725 section 3.2).
	ErrUnsecuredRejected = errors.New("jwt: unsecured token rejected")
)
