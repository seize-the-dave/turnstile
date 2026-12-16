package sdjwt

import (
	"fmt"
	"strings"
)

// Separator is the tilde delimiter between the Issuer-signed JWT, Disclosures,
// and optional Key Binding JWT in SD-JWT compact serialization
// (RFC 9901 section 4, https://www.rfc-editor.org/rfc/rfc9901#section-4).
const Separator = "~"

// SDJWT represents a parsed or newly issued Selective Disclosure JWT
// (RFC 9901 section 4, https://www.rfc-editor.org/rfc/rfc9901#section-4).
//
// In compact serialization, an SD-JWT has the form:
//
//	<Issuer-signed JWT>~<Disclosure 1>~...~<Disclosure N>~
//
// When a Key Binding JWT is attached (SD-JWT+KB), it follows the final tilde:
//
//	<Issuer-signed JWT>~<Disclosure 1>~...~<Disclosure N>~<KB-JWT>
type SDJWT struct {
	// IssuerJWT is the compact JWS signed by the Issuer.
	IssuerJWT string
	// Disclosures are the raw base64url-encoded disclosures accompanying the
	// Issuer-signed JWT.
	Disclosures []string
	// KeyBindingJWT is the optional compact JWS signed by the Holder; empty when
	// no Key Binding JWT is attached.
	KeyBindingJWT string
}

// Parse splits a compact SD-JWT or SD-JWT+KB string into its Issuer-signed JWT,
// encoded Disclosures, and optional Key Binding JWT (RFC 9901 section 4,
// https://www.rfc-editor.org/rfc/rfc9901#section-4).
//
// Parse does not verify signatures or decode disclosure contents; use [Verify]
// for full cryptographic and structural verification. Returns [ErrMalformed] if
// the input lacks a tilde separator, has an empty Issuer-signed JWT, or contains
// an empty disclosure segment. Safe for concurrent use.
func Parse(compact string) (*SDJWT, error) {
	parts := strings.Split(compact, Separator)
	if len(parts) < 2 {
		return nil, fmt.Errorf("%w: missing ~ separator", ErrMalformed)
	}
	if parts[0] == "" {
		return nil, fmt.Errorf("%w: empty issuer jwt", ErrMalformed)
	}
	disclosures := make([]string, 0, len(parts)-2)
	for _, d := range parts[1 : len(parts)-1] {
		if d == "" {
			return nil, fmt.Errorf("%w: empty disclosure segment", ErrMalformed)
		}
		disclosures = append(disclosures, d)
	}
	return &SDJWT{
		IssuerJWT:     parts[0],
		Disclosures:   disclosures,
		KeyBindingJWT: parts[len(parts)-1],
	}, nil
}

// SDHashInput returns the exact ASCII string over which the Key Binding JWT
// "sd_hash" digest is computed: "<IssuerJWT>~<D1>~...~<DN>~"
// (RFC 9901 section 4.3.1, https://www.rfc-editor.org/rfc/rfc9901#section-4.3.1).
func (s *SDJWT) SDHashInput() string {
	var b strings.Builder
	b.WriteString(s.IssuerJWT)
	b.WriteString(Separator)
	for _, d := range s.Disclosures {
		b.WriteString(d)
		b.WriteString(Separator)
	}
	return b.String()
}

// Serialize encodes s in SD-JWT or SD-JWT+KB compact serialization
// (RFC 9901 section 4, https://www.rfc-editor.org/rfc/rfc9901#section-4).
func (s *SDJWT) Serialize() string {
	return s.SDHashInput() + s.KeyBindingJWT
}
