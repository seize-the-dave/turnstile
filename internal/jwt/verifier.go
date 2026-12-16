package jwt

import "go-auth/internal/jws"

// Verifier verifies compact JWTs using a fixed verification key, algorithm
// allowlist, and registered-claim policy (RFC 7519 section 7.2,
// https://www.rfc-editor.org/rfc/rfc7519#section-7.2; RFC 8725 sections
// 3.1–3.3, https://www.rfc-editor.org/rfc/rfc8725#section-3.1).
//
// AllowNone defaults to false so production paths reject "alg":"none".
// Safe for concurrent use once configured without further mutation.
type Verifier struct {
	Key               any
	Algorithms        jws.Registry
	AllowedAlgorithms []string
	AllowNone         bool
	Validate          ValidateOptions
}

// Verify checks the JWS signature of tokenString and then validates registered
// claims according to v.Validate (RFC 7519 section 7.2; RFC 8725 sections
// 3.1–3.3, https://www.rfc-editor.org/rfc/rfc8725#section-3.3).
//
// Signature verification always runs before claim validation so unverified
// claims are never trusted. Returns [ErrInvalidToken] if v is nil, or any
// error from [ParseAndVerify] or [Token.Validate]. Safe for concurrent use.
func (v *Verifier) Verify(tokenString string) (*Token, error) {
	if v == nil {
		return nil, ErrInvalidToken
	}
	// RFC 8725 section 3.3: verify JWS signature before evaluating any claims.
	tok, err := ParseAndVerify(tokenString, jws.VerifyOptions{
		KeyFunc:    jws.StaticKey(v.Key),
		Algorithms: v.Algorithms,
		Allowed:    v.AllowedAlgorithms,
		AllowNone:  v.AllowNone,
	})
	if err != nil {
		return nil, err
	}
	opts := v.Validate
	// RFC 7518 section 3.6 / RFC 8725 section 3.2: reject alg=none unless explicitly allowed.
	if !v.AllowNone {
		opts.RejectUnsecured = true
	}
	if err := tok.Validate(opts); err != nil {
		return nil, err
	}
	return tok, nil
}
