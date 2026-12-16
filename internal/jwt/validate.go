package jwt

import (
	"fmt"
	"time"
)

// ValidateOptions configures registered-claim validation checks
// (RFC 7519 section 4.1, https://www.rfc-editor.org/rfc/rfc7519#section-4.1;
// RFC 8725 sections 3.8–3.9, https://www.rfc-editor.org/rfc/rfc8725#section-3.8).
type ValidateOptions struct {
	// ExpectedIssuer, when non-empty, must match the "iss" claim (RFC 7519 section 4.1.1).
	ExpectedIssuer string
	// ExpectedSubject, when non-empty, must match the "sub" claim (RFC 7519 section 4.1.2).
	ExpectedSubject string
	// ExpectedAudience, when non-empty, must be contained in the "aud" claim (RFC 7519 section 4.1.3).
	ExpectedAudience string
	// RequireExpiration requires a non-zero "exp" claim to be present (RFC 7519 section 4.1.4).
	RequireExpiration bool
	// RejectUnsecured rejects tokens whose header has "alg":"none" when calling [Token.Validate].
	RejectUnsecured bool
	// Leeway is the clock-skew tolerance applied to "exp", "nbf", and "iat" (RFC 7519 sections 4.1.4–4.1.5).
	Leeway time.Duration
	// Now overrides the wall clock for deterministic testing; nil uses time.Now.
	Now func() time.Time
}

// Validate checks registered claim rules on c according to opts
// (RFC 7519 section 4.1, https://www.rfc-editor.org/rfc/rfc7519#section-4.1).
//
// Returns [ErrInvalidIssuer], [ErrInvalidSubject], [ErrInvalidAudience],
// [ErrMissingExpiration], [ErrTokenExpired], or [ErrTokenNotYetValid] on
// failure. Safe for concurrent use.
func (c Claims) Validate(opts ValidateOptions) error {
	now := time.Now
	if opts.Now != nil {
		now = opts.Now
	}
	t := now().UTC()
	leeway := opts.Leeway

	if opts.ExpectedIssuer != "" {
		if c.Issuer == "" || c.Issuer != opts.ExpectedIssuer {
			return fmt.Errorf("%w: got %q want %q", ErrInvalidIssuer, c.Issuer, opts.ExpectedIssuer)
		}
	}
	if opts.ExpectedSubject != "" {
		if c.Subject == "" || c.Subject != opts.ExpectedSubject {
			return fmt.Errorf("%w: got %q want %q", ErrInvalidSubject, c.Subject, opts.ExpectedSubject)
		}
	}
	if opts.ExpectedAudience != "" {
		// RFC 7519 section 4.1.3 (https://www.rfc-editor.org/rfc/rfc7519#section-4.1.3):
		// "If the principal processing the claim does not identify itself with
		// a value in the \"aud\" claim when this claim is present, then the JWT
		// MUST be rejected."
		if !c.Audience.Contains(opts.ExpectedAudience) {
			return fmt.Errorf("%w: missing %q", ErrInvalidAudience, opts.ExpectedAudience)
		}
	}
	if opts.RequireExpiration && (c.ExpiresAt == nil || c.ExpiresAt.IsZero()) {
		return ErrMissingExpiration
	}
	if c.ExpiresAt != nil && !c.ExpiresAt.IsZero() {
		// RFC 7519 section 4.1.4 (https://www.rfc-editor.org/rfc/rfc7519#section-4.1.4):
		// "The processing of the \"exp\" claim requires that the current
		// date/time MUST be before the expiration date/time listed in the
		// \"exp\" claim."
		if !t.Before(c.ExpiresAt.Time.Add(leeway)) {
			return fmt.Errorf("%w", ErrTokenExpired)
		}
	}
	if c.NotBefore != nil && !c.NotBefore.IsZero() {
		// RFC 7519 section 4.1.5 (https://www.rfc-editor.org/rfc/rfc7519#section-4.1.5):
		// "The processing of the \"nbf\" claim requires that the current
		// date/time MUST be after or equal to the not-before date/time listed
		// in the \"nbf\" claim."
		if t.Add(leeway).Before(c.NotBefore.Time) {
			return fmt.Errorf("%w", ErrTokenNotYetValid)
		}
	}
	if c.IssuedAt != nil && !c.IssuedAt.IsZero() {
		// Reject clearly future iat values beyond configured clock-skew leeway.
		if t.Add(leeway).Before(c.IssuedAt.Time) {
			return fmt.Errorf("%w: iat in the future", ErrTokenNotYetValid)
		}
	}
	return nil
}

// Validate enforces optional unsecured-token rejection and registered-claim
// validation on t (RFC 7519 sections 4.1 and 6,
// https://www.rfc-editor.org/rfc/rfc7519#section-4.1).
//
// Returns [ErrInvalidToken] if t is nil, [ErrUnsecuredRejected] if
// opts.RejectUnsecured is true and t.Header.Algorithm is [AlgorithmNone], or
// any error from [Claims.Validate]. Safe for concurrent use.
func (t *Token) Validate(opts ValidateOptions) error {
	if t == nil {
		return ErrInvalidToken
	}
	// RFC 7518 section 3.6 / RFC 8725 section 3.2: reject unsecured alg=none tokens.
	if opts.RejectUnsecured && t.Header.Algorithm == AlgorithmNone {
		return ErrUnsecuredRejected
	}
	return t.Claims.Validate(opts)
}
