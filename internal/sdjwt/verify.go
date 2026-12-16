package sdjwt

import (
	"crypto/subtle"
	"encoding/json"
	"fmt"
	"time"

	"go-auth/internal/jwk"
	"go-auth/internal/jws"
)

// VerifyOptions configures SD-JWT and optional Key Binding JWT verification
// (RFC 9901 section 7, https://www.rfc-editor.org/rfc/rfc9901#section-7).
type VerifyOptions struct {
	// IssuerVerify configures JWS signature verification of the Issuer-signed JWT.
	IssuerVerify jws.VerifyOptions

	// RequireKeyBinding rejects presentations that do not include a valid
	// Key Binding JWT (RFC 9901 section 7.3).
	RequireKeyBinding bool
	// KeyBindingAlgorithms is the JWS algorithm registry used to verify the
	// KB-JWT; defaults to [jws.DefaultRegistry] when nil.
	KeyBindingAlgorithms jws.Registry
	// KeyBindingAllowed restricts which "alg" values are accepted on the KB-JWT
	// (RFC 8725 section 3.1).
	KeyBindingAllowed []string
	// HolderKeyFunc optionally overrides extracting the Holder's public key from
	// the Issuer-signed JWT's "cnf.jwk" claim.
	HolderKeyFunc func(issuerClaims map[string]any) (any, error)
	// ExpectedAudience, when non-empty, requires the KB-JWT "aud" claim to match.
	ExpectedAudience string
	// ExpectedNonce, when non-empty, requires the KB-JWT "nonce" claim to match.
	ExpectedNonce string
	// MaxKeyBindingAge, when positive, rejects KB-JWTs whose "iat" is older than
	// Now - MaxKeyBindingAge or in the future beyond a small clock skew.
	MaxKeyBindingAge time.Duration
	// Now provides the current time for KB-JWT freshness checks; defaults to time.Now.
	Now func() time.Time
}

// Verified holds the verified Issuer-signed JWT header, reconstructed claims
// with all disclosed values substituted, and optional Key Binding JWT results
// (RFC 9901 section 7, https://www.rfc-editor.org/rfc/rfc9901#section-7).
type Verified struct {
	// Header is the verified JWS Protected Header of the Issuer-signed JWT.
	Header jws.Header
	// Claims is the reconstructed claim set with "_sd" and "_sd_alg" removed and
	// all presented disclosures substituted.
	Claims map[string]any
	// Disclosures are the verified disclosures presented with the token.
	Disclosures []Disclosure
	// KeyBindingVerified is true when a Key Binding JWT was present and passed
	// all verification checks.
	KeyBindingVerified bool
	// KeyBindingClaims holds the verified KB-JWT payload claims when present.
	KeyBindingClaims map[string]any
}

// Verify parses, cryptographically verifies, and reconstructs an SD-JWT or
// SD-JWT+KB presentation according to RFC 9901 section 7
// (https://www.rfc-editor.org/rfc/rfc9901#section-7).
//
// The Issuer-signed JWT signature is verified before trusting any payload
// claims or processing disclosures (RFC 8725 section 3.3). Safe for concurrent
// use when opts is safe for concurrent use.
func Verify(compact string, opts VerifyOptions) (*Verified, error) {
	parsed, err := Parse(compact)
	if err != nil {
		return nil, err
	}

	// RFC 8725 section 3.3 / RFC 9901 section 7.1: verify the Issuer-signed JWT
	// signature before unmarshaling or trusting any payload claims.
	issuerCompact, err := jws.Verify(parsed.IssuerJWT, opts.IssuerVerify)
	if err != nil {
		return nil, err
	}

	var rawPayload map[string]any
	if err := json.Unmarshal(issuerCompact.Payload, &rawPayload); err != nil {
		return nil, fmt.Errorf("%w: issuer jwt payload json: %v", ErrMalformed, err)
	}

	// RFC 9901 section 4.1.1: default "_sd_alg" to "sha-256" when omitted.
	hashAlg := HashAlgSHA256
	if v, ok := rawPayload[ClaimSDAlg]; ok {
		s, ok := v.(string)
		if !ok || s == "" {
			return nil, fmt.Errorf("%w: _sd_alg must be a non-empty string", ErrUnsupportedHashAlg)
		}
		if _, _, err := newHash(s); err != nil {
			return nil, err
		}
		hashAlg = s
	}

	byDigest := make(map[string]Disclosure, len(parsed.Disclosures))
	disclosures := make([]Disclosure, 0, len(parsed.Disclosures))
	for _, enc := range parsed.Disclosures {
		d, err := ParseDisclosure(enc, hashAlg)
		if err != nil {
			return nil, err
		}
		// RFC 9901 section 7.1: duplicate disclosure digests MUST be rejected.
		if _, dup := byDigest[d.Digest]; dup {
			return nil, fmt.Errorf("%w: %s", ErrDuplicateDigest, d.Digest)
		}
		byDigest[d.Digest] = d
		disclosures = append(disclosures, d)
	}

	used := make(map[string]bool, len(byDigest))
	seenDigests := make(map[string]bool)

	reconstructed, err := resolveObject(rawPayload, byDigest, used, seenDigests)
	if err != nil {
		return nil, err
	}
	delete(reconstructed, ClaimSDAlg)

	// RFC 9901 section 7.1: every presented disclosure MUST match a digest in the
	// Issuer-signed JWT or a recursively disclosed claim.
	if len(used) != len(byDigest) {
		return nil, ErrUnusedDisclosure
	}

	res := &Verified{
		Header:      issuerCompact.Header,
		Claims:      reconstructed,
		Disclosures: disclosures,
	}

	if parsed.KeyBindingJWT == "" {
		if opts.RequireKeyBinding {
			return nil, ErrKeyBindingRequired
		}
		return res, nil
	}

	kbClaims, err := verifyKeyBinding(parsed, rawPayload, hashAlg, opts)
	if err != nil {
		return nil, err
	}
	res.KeyBindingVerified = true
	res.KeyBindingClaims = kbClaims
	return res, nil
}

func resolveObject(obj map[string]any, byDigest map[string]Disclosure, used, seenDigests map[string]bool) (map[string]any, error) {
	out := make(map[string]any, len(obj))
	for k, v := range obj {
		if k == ClaimSD {
			continue
		}
		resolved, err := resolveValue(v, byDigest, used, seenDigests)
		if err != nil {
			return nil, err
		}
		out[k] = resolved
	}

	rawSD, hasSD := obj[ClaimSD]
	if !hasSD {
		return out, nil
	}

	sdSlice, ok := rawSD.([]any)
	if !ok {
		return nil, fmt.Errorf("%w: _sd must be an array of strings", ErrMalformed)
	}
	for _, item := range sdSlice {
		digest, ok := item.(string)
		if !ok || digest == "" {
			return nil, fmt.Errorf("%w: _sd entries must be non-empty strings", ErrMalformed)
		}
		if seenDigests[digest] {
			return nil, fmt.Errorf("%w: %s", ErrDuplicateDigest, digest)
		}
		seenDigests[digest] = true

		d, matched := byDigest[digest]
		if !matched {
			continue
		}
		// RFC 9901 section 7.1: an object "_sd" digest MUST NOT match a 2-element
		// array disclosure.
		if d.IsArrayElement {
			return nil, fmt.Errorf("%w: array disclosure referenced from _sd", ErrInvalidDisclosure)
		}
		if _, exists := out[d.ClaimName]; exists {
			return nil, fmt.Errorf("%w: %q", ErrClaimCollision, d.ClaimName)
		}
		used[digest] = true
		resolved, err := resolveValue(d.Value, byDigest, used, seenDigests)
		if err != nil {
			return nil, err
		}
		out[d.ClaimName] = resolved
	}
	return out, nil
}

func resolveValue(v any, byDigest map[string]Disclosure, used, seenDigests map[string]bool) (any, error) {
	switch val := v.(type) {
	case map[string]any:
		return resolveObject(val, byDigest, used, seenDigests)
	case []any:
		out := make([]any, 0, len(val))
		for _, elem := range val {
			if m, ok := elem.(map[string]any); ok && len(m) == 1 {
				if rawDigest, isSD := m[ClaimArrayDigest]; isSD {
					digest, ok := rawDigest.(string)
					if !ok || digest == "" {
						return nil, fmt.Errorf("%w: array disclosure digest must be a non-empty string", ErrMalformed)
					}
					if seenDigests[digest] {
						return nil, fmt.Errorf("%w: %s", ErrDuplicateDigest, digest)
					}
					seenDigests[digest] = true

					d, matched := byDigest[digest]
					if !matched {
						// Undisclosed array element: omit from reconstructed array.
						continue
					}
					if !d.IsArrayElement {
						return nil, fmt.Errorf("%w: object disclosure referenced from array", ErrInvalidDisclosure)
					}
					used[digest] = true
					resolved, err := resolveValue(d.Value, byDigest, used, seenDigests)
					if err != nil {
						return nil, err
					}
					out = append(out, resolved)
					continue
				}
			}
			resolved, err := resolveValue(elem, byDigest, used, seenDigests)
			if err != nil {
				return nil, err
			}
			out = append(out, resolved)
		}
		return out, nil
	default:
		return v, nil
	}
}

func verifyKeyBinding(parsed *SDJWT, issuerClaims map[string]any, hashAlg string, opts VerifyOptions) (map[string]any, error) {
	var holderKey any
	var err error
	if opts.HolderKeyFunc != nil {
		holderKey, err = opts.HolderKeyFunc(issuerClaims)
	} else {
		holderKey, err = extractHolderKeyFromCNF(issuerClaims)
	}
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidKeyBinding, err)
	}

	kbCompact, err := jws.Verify(parsed.KeyBindingJWT, jws.VerifyOptions{
		KeyFunc:    jws.StaticKey(holderKey),
		Algorithms: opts.KeyBindingAlgorithms,
		Allowed:    opts.KeyBindingAllowed,
	})
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidKeyBinding, err)
	}

	// RFC 9901 section 4.3: KB-JWT MUST have "typ": "kb+jwt".
	if kbCompact.Header.Type != HeaderTypeKBJWT {
		return nil, fmt.Errorf("%w: expected typ %q, got %q", ErrInvalidKeyBinding, HeaderTypeKBJWT, kbCompact.Header.Type)
	}

	var kbClaims map[string]any
	if err := json.Unmarshal(kbCompact.Payload, &kbClaims); err != nil {
		return nil, fmt.Errorf("%w: payload json: %v", ErrInvalidKeyBinding, err)
	}

	// RFC 9901 section 4.3.1: verify sd_hash matches hash of "<IssuerJWT>~<D1>~...~<DN>~".
	gotHash, ok := kbClaims["sd_hash"].(string)
	if !ok || gotHash == "" {
		return nil, fmt.Errorf("%w: missing sd_hash", ErrInvalidKeyBinding)
	}
	wantHash, err := ComputeDigest(hashAlg, parsed.SDHashInput())
	if err != nil {
		return nil, err
	}
	if subtle.ConstantTimeCompare([]byte(gotHash), []byte(wantHash)) != 1 {
		return nil, fmt.Errorf("%w: sd_hash mismatch", ErrInvalidKeyBinding)
	}

	aud, ok := kbClaims["aud"].(string)
	if !ok || aud == "" {
		return nil, fmt.Errorf("%w: missing aud", ErrInvalidKeyBinding)
	}
	if opts.ExpectedAudience != "" && aud != opts.ExpectedAudience {
		return nil, fmt.Errorf("%w: aud mismatch", ErrInvalidKeyBinding)
	}

	nonce, ok := kbClaims["nonce"].(string)
	if !ok || nonce == "" {
		return nil, fmt.Errorf("%w: missing nonce", ErrInvalidKeyBinding)
	}
	if opts.ExpectedNonce != "" && nonce != opts.ExpectedNonce {
		return nil, fmt.Errorf("%w: nonce mismatch", ErrInvalidKeyBinding)
	}

	rawIAT, ok := kbClaims["iat"].(float64)
	if !ok {
		return nil, fmt.Errorf("%w: missing iat", ErrInvalidKeyBinding)
	}
	if opts.MaxKeyBindingAge > 0 {
		nowFn := opts.Now
		if nowFn == nil {
			nowFn = time.Now
		}
		now := nowFn()
		iat := time.Unix(int64(rawIAT), 0)
		if now.Sub(iat) > opts.MaxKeyBindingAge {
			return nil, fmt.Errorf("%w: kb-jwt expired", ErrInvalidKeyBinding)
		}
		if iat.Sub(now) > time.Minute {
			return nil, fmt.Errorf("%w: kb-jwt issued in the future", ErrInvalidKeyBinding)
		}
	}

	return kbClaims, nil
}

func extractHolderKeyFromCNF(issuerClaims map[string]any) (any, error) {
	rawCNF, ok := issuerClaims["cnf"].(map[string]any)
	if !ok {
		return nil, fmt.Errorf("missing cnf claim")
	}
	rawJWK, ok := rawCNF["jwk"]
	if !ok {
		return nil, fmt.Errorf("missing cnf.jwk")
	}
	b, err := json.Marshal(rawJWK)
	if err != nil {
		return nil, err
	}
	var key jwk.Key
	if err := json.Unmarshal(b, &key); err != nil {
		return nil, err
	}
	return key.PublicKey()
}
