package jwt

import (
	"encoding/json"
	"fmt"

	"go-auth/internal/jws"
)

// Sign marshals claims and builds a JWS-signed compact JWT with "typ":"JWT"
// using alg and key (RFC 7515 section 5.1; RFC 7519 section 7.1,
// https://www.rfc-editor.org/rfc/rfc7519#section-7.1).
//
// Returns [ErrInvalidToken] if alg is nil, or an error from [jws.Sign].
// Safe for concurrent use when alg is safe for concurrent use.
func Sign(claims Claims, alg jws.Algorithm, key any) (string, error) {
	if alg == nil {
		return "", fmt.Errorf("%w: nil algorithm", ErrInvalidToken)
	}
	payload, err := json.Marshal(claims)
	if err != nil {
		return "", fmt.Errorf("jwt: encode claims: %w", err)
	}
	header := jws.Header{Algorithm: alg.Name(), Type: HeaderTypeJWT}
	return jws.Sign(header, payload, alg, key)
}

// ParseAndVerify cryptographically verifies the JWS signature of tokenString
// before unmarshaling its JWT Claims Set (RFC 7515 section 5.2; RFC 7519
// section 7.2, https://www.rfc-editor.org/rfc/rfc7519#section-7.2; RFC 8725
// section 3.3, https://www.rfc-editor.org/rfc/rfc8725#section-3.3).
//
// Registered claim validation is separate; callers should invoke
// [Token.Validate] or [Claims.Validate] (or use [Verifier.Verify]) after this
// function succeeds. Safe for concurrent use when opts is safe for concurrent use.
func ParseAndVerify(tokenString string, opts jws.VerifyOptions) (*Token, error) {
	// RFC 8725 section 3.3: verify the JWS signature BEFORE unmarshaling or
	// trusting any claims in the payload.
	compact, err := jws.Verify(tokenString, opts)
	if err != nil {
		return nil, err
	}
	var claims Claims
	if err := json.Unmarshal(compact.Payload, &claims); err != nil {
		return nil, fmt.Errorf("%w: claims json: %v", ErrMalformedToken, err)
	}
	return &Token{
		Header: Header{
			Algorithm: compact.Header.Algorithm,
			Type:      compact.Header.Type,
			Extra:     mergeHeaderExtra(compact.Header),
		},
		Claims:       claims,
		Signature:    compact.Signature,
		RawHeader:    compact.RawHeader,
		RawPayload:   compact.RawPayload,
		RawSignature: compact.RawSignature,
	}, nil
}

func mergeHeaderExtra(h jws.Header) map[string]any {
	if h.KeyID == "" && len(h.Extra) == 0 {
		return nil
	}
	extra := make(map[string]any, len(h.Extra)+1)
	for k, v := range h.Extra {
		extra[k] = v
	}
	if h.KeyID != "" {
		extra["kid"] = h.KeyID
	}
	return extra
}
