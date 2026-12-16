package sdjwt

import (
	"encoding/json"
	"fmt"
	"time"

	"go-auth/internal/jws"
)

// KeyBindingOptions configures creation of a Key Binding JWT (KB-JWT) when
// presenting an SD-JWT to a Verifier (RFC 9901 section 4.3,
// https://www.rfc-editor.org/rfc/rfc9901#section-4.3).
type KeyBindingOptions struct {
	// Algorithm is the JWS signing algorithm for the Holder's key (required).
	Algorithm jws.Algorithm
	// SigningKey is the Holder's private key corresponding to "cnf.jwk" (required).
	SigningKey any
	// Audience is the intended Verifier identifier ("aud", required by RFC 9901 section 4.3).
	Audience string
	// Nonce is the Verifier-provided freshness challenge ("nonce", required by RFC 9901 section 4.3).
	Nonce string
	// IssuedAt sets the "iat" claim; defaults to time.Now() when zero.
	IssuedAt time.Time
	// HashAlg is the "_sd_alg" used to compute "sd_hash"; defaults to "sha-256".
	HashAlg string
}

// Present builds a presentation [SDJWT] containing only the selected encoded
// disclosures and, if kb is non-nil, attaches a freshly signed Key Binding JWT
// (RFC 9901 sections 4.3 and 6, https://www.rfc-editor.org/rfc/rfc9901#section-4.3).
//
// Safe for concurrent use when kb.Algorithm is safe for concurrent use.
func Present(issuerJWT string, selectedDisclosures []string, kb *KeyBindingOptions) (*SDJWT, error) {
	if issuerJWT == "" {
		return nil, fmt.Errorf("%w: empty issuer jwt", ErrMalformed)
	}
	copied := make([]string, len(selectedDisclosures))
	copy(copied, selectedDisclosures)

	pres := &SDJWT{
		IssuerJWT:   issuerJWT,
		Disclosures: copied,
	}

	if kb != nil {
		kbJWT, err := signKeyBinding(pres.SDHashInput(), *kb)
		if err != nil {
			return nil, err
		}
		pres.KeyBindingJWT = kbJWT
	}
	return pres, nil
}

// PresentByClaimNames selects disclosures from issued whose ClaimName is in
// claimNames and optionally attaches a Key Binding JWT (RFC 9901 sections 4.3
// and 6).
func PresentByClaimNames(issued *Issued, claimNames []string, kb *KeyBindingOptions) (*SDJWT, error) {
	if issued == nil || issued.Token == nil {
		return nil, fmt.Errorf("%w: nil issued token", ErrMalformed)
	}
	want := make(map[string]struct{}, len(claimNames))
	for _, name := range claimNames {
		want[name] = struct{}{}
	}
	var selected []string
	for _, d := range issued.Disclosures {
		if !d.IsArrayElement {
			if _, ok := want[d.ClaimName]; ok {
				selected = append(selected, d.Encoded)
			}
		}
	}
	return Present(issued.Token.IssuerJWT, selected, kb)
}

func signKeyBinding(sdHashInput string, opts KeyBindingOptions) (string, error) {
	if opts.Algorithm == nil {
		return "", fmt.Errorf("%w: key binding algorithm is required", ErrInvalidKeyBinding)
	}
	if opts.Audience == "" {
		return "", fmt.Errorf("%w: aud is required", ErrInvalidKeyBinding)
	}
	if opts.Nonce == "" {
		return "", fmt.Errorf("%w: nonce is required", ErrInvalidKeyBinding)
	}
	sdHash, err := ComputeDigest(opts.HashAlg, sdHashInput)
	if err != nil {
		return "", err
	}
	iat := opts.IssuedAt
	if iat.IsZero() {
		iat = time.Now()
	}
	payload, err := json.Marshal(map[string]any{
		"iat":     iat.Unix(),
		"aud":     opts.Audience,
		"nonce":   opts.Nonce,
		"sd_hash": sdHash,
	})
	if err != nil {
		return "", fmt.Errorf("sdjwt: marshal kb-jwt payload: %w", err)
	}
	header := jws.Header{
		Algorithm: opts.Algorithm.Name(),
		Type:      HeaderTypeKBJWT,
	}
	kbJWT, err := jws.Sign(header, payload, opts.Algorithm, opts.SigningKey)
	if err != nil {
		return "", fmt.Errorf("sdjwt: sign kb-jwt: %w", err)
	}
	return kbJWT, nil
}
