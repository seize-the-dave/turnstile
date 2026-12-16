package jws

import (
	"fmt"
)

// KeyFunc resolves the cryptographic verification key for a parsed JWS
// Protected Header (RFC 7515 section 6, https://www.rfc-editor.org/rfc/rfc7515#section-6).
//
// Implementations should bind each key to a single expected algorithm
// (RFC 8725 section 3.1) and MUST NOT trust untrusted remote URLs from header
// parameters such as "jku" or "x5u" without an explicit allowlist.
type KeyFunc func(header Header) (key any, err error)

// VerifyOptions configures compact JWS signature verification
// (RFC 7515 section 5.2, https://www.rfc-editor.org/rfc/rfc7515#section-5.2;
// RFC 8725 sections 3.1–3.2, https://www.rfc-editor.org/rfc/rfc8725#section-3.1).
type VerifyOptions struct {
	// KeyFunc resolves the verification key; required unless AllowNone is true
	// and the token uses "alg":"none".
	KeyFunc KeyFunc
	// Algorithms is the registry of available algorithm implementations; if nil,
	// [DefaultRegistry] is used.
	Algorithms Registry
	// Allowed restricts which "alg" values are accepted (RFC 8725 section 3.1).
	// Empty permits any algorithm in Algorithms. "none" is never accepted unless
	// AllowNone is true, even if listed here.
	Allowed []string
	// AllowNone permits unsecured JWSs ("alg":"none") with an empty signature.
	// Defaults to false per RFC 7518 section 3.6.
	AllowNone bool
}

// Verify parses and cryptographically verifies a JWS Compact Serialization
// token, returning the parsed [Compact] form only if verification succeeds
// (RFC 7515 section 5.2, https://www.rfc-editor.org/rfc/rfc7515#section-5.2).
//
// RFC 8725 section 3.1 (https://www.rfc-editor.org/rfc/rfc8725#section-3.1):
//
//	"Libraries MUST enable the caller to specify a supported set of algorithms
//	and MUST NOT use any other algorithms when performing cryptographic
//	operations."
//
// Returns [ErrMalformed], [ErrInvalidHeader], [ErrUnsecured], [ErrAlgorithm],
// [ErrInvalidKey], or [ErrInvalidSignature] on failure. Safe for concurrent use
// when opts.KeyFunc and opts.Algorithms are safe for concurrent use.
func Verify(token string, opts VerifyOptions) (*Compact, error) {
	c, err := ParseCompact(token)
	if err != nil {
		return nil, err
	}
	if err := verifyCompact(c, opts); err != nil {
		return nil, err
	}
	return c, nil
}

func verifyCompact(c *Compact, opts VerifyOptions) error {
	algName := c.Header.Algorithm
	// RFC 7518 section 3.6 (https://www.rfc-editor.org/rfc/rfc7518#section-3.6):
	// "Implementations MUST NOT accept Unsecured JWSs by default."
	// Reject alg=none before consulting Allowed or Algorithms unless AllowNone is explicitly true.
	if algName == AlgorithmNone {
		if !opts.AllowNone {
			return ErrUnsecured
		}
		if len(c.Signature) != 0 {
			return fmt.Errorf("%w: alg none must have empty signature", ErrInvalidSignature)
		}
		return nil
	}
	// RFC 8725 section 3.1 (https://www.rfc-editor.org/rfc/rfc8725#section-3.1):
	// enforce the caller's explicit algorithm allowlist before looking up or using any key.
	if !algorithmAllowed(algName, opts.Allowed) {
		return fmt.Errorf("%w: %q not allowed", ErrAlgorithm, algName)
	}
	reg := opts.Algorithms
	if reg == nil {
		reg = DefaultRegistry()
	}
	alg, ok := reg.Lookup(algName)
	if !ok {
		return fmt.Errorf("%w: %q", ErrAlgorithm, algName)
	}
	if opts.KeyFunc == nil {
		return fmt.Errorf("%w: KeyFunc is required", ErrInvalidKey)
	}
	key, err := opts.KeyFunc(c.Header)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrInvalidKey, err)
	}
	if err := alg.Verify(key, c.SigningInput(), c.Signature); err != nil {
		return err
	}
	return nil
}

func algorithmAllowed(name string, allowed []string) bool {
	if len(allowed) == 0 {
		return true
	}
	for _, a := range allowed {
		if a == name {
			return true
		}
	}
	return false
}

// StaticKey returns a [KeyFunc] that ignores the JWS header and always returns
// key. Pair with an explicit [VerifyOptions.Allowed] list to prevent
// cross-algorithm key confusion (RFC 8725 section 3.1). Safe for concurrent use.
func StaticKey(key any) KeyFunc {
	return func(Header) (any, error) { return key, nil }
}
