package jwt

import (
	"encoding/json"
	"fmt"
)

// Registered JWT claim names (RFC 7519 section 4.1,
// https://www.rfc-editor.org/rfc/rfc7519#section-4.1).
const (
	// ClaimIssuer is the "iss" (Issuer) claim name (RFC 7519 section 4.1.1).
	ClaimIssuer = "iss"
	// ClaimSubject is the "sub" (Subject) claim name (RFC 7519 section 4.1.2).
	ClaimSubject = "sub"
	// ClaimAudience is the "aud" (Audience) claim name (RFC 7519 section 4.1.3).
	ClaimAudience = "aud"
	// ClaimExpiresAt is the "exp" (Expiration Time) claim name (RFC 7519 section 4.1.4).
	ClaimExpiresAt = "exp"
	// ClaimNotBefore is the "nbf" (Not Before) claim name (RFC 7519 section 4.1.5).
	ClaimNotBefore = "nbf"
	// ClaimIssuedAt is the "iat" (Issued At) claim name (RFC 7519 section 4.1.6).
	ClaimIssuedAt = "iat"
	// ClaimID is the "jti" (JWT ID) claim name (RFC 7519 section 4.1.7).
	ClaimID = "jti"
)

// Claims is a JWT Claims Set containing RFC 7519 section 4.1 registered claims,
// optional RFC 7800 proof-of-possession confirmation ("cnf"), and arbitrary
// public or private claims in Private (RFC 7519 section 4,
// https://www.rfc-editor.org/rfc/rfc7519#section-4).
type Claims struct {
	Issuer       string         `json:"iss,omitempty"`
	Subject      string         `json:"sub,omitempty"`
	Audience     Audience       `json:"aud,omitempty"`
	ExpiresAt    *NumericDate   `json:"exp,omitempty"`
	NotBefore    *NumericDate   `json:"nbf,omitempty"`
	IssuedAt     *NumericDate   `json:"iat,omitempty"`
	ID           string         `json:"jti,omitempty"`
	Confirmation *Confirmation  `json:"cnf,omitempty"`
	Private      map[string]any `json:"-"`
}

// MarshalJSON encodes registered and Private claims into a single JSON object
// (RFC 7519 section 4). Entries in Private whose key matches a registered claim
// name are ignored so typed struct fields remain authoritative.
func (c Claims) MarshalJSON() ([]byte, error) {
	m := make(map[string]any, 8+len(c.Private))
	if c.Issuer != "" {
		m[ClaimIssuer] = c.Issuer
	}
	if c.Subject != "" {
		m[ClaimSubject] = c.Subject
	}
	if len(c.Audience) > 0 {
		m[ClaimAudience] = c.Audience
	}
	if c.ExpiresAt != nil && !c.ExpiresAt.IsZero() {
		m[ClaimExpiresAt] = c.ExpiresAt
	}
	if c.NotBefore != nil && !c.NotBefore.IsZero() {
		m[ClaimNotBefore] = c.NotBefore
	}
	if c.IssuedAt != nil && !c.IssuedAt.IsZero() {
		m[ClaimIssuedAt] = c.IssuedAt
	}
	if c.ID != "" {
		m[ClaimID] = c.ID
	}
	if c.Confirmation != nil && !c.Confirmation.Empty() {
		m[ClaimConfirmation] = c.Confirmation
	}
	for k, v := range c.Private {
		if isRegisteredClaim(k) {
			continue
		}
		m[k] = v
	}
	return json.Marshal(m)
}

// UnmarshalJSON decodes a JWT Claims Set JSON object into typed registered
// fields and Private (RFC 7519 section 4).
func (c *Claims) UnmarshalJSON(data []byte) error {
	var m map[string]json.RawMessage
	if err := json.Unmarshal(data, &m); err != nil {
		return fmt.Errorf("jwt: claims: %w", err)
	}
	out := Claims{Private: make(map[string]any)}
	for k, raw := range m {
		switch k {
		case ClaimIssuer:
			if err := json.Unmarshal(raw, &out.Issuer); err != nil {
				return fmt.Errorf("jwt: iss: %w", err)
			}
		case ClaimSubject:
			if err := json.Unmarshal(raw, &out.Subject); err != nil {
				return fmt.Errorf("jwt: sub: %w", err)
			}
		case ClaimAudience:
			if err := json.Unmarshal(raw, &out.Audience); err != nil {
				return fmt.Errorf("jwt: aud: %w", err)
			}
		case ClaimExpiresAt:
			var n NumericDate
			if err := json.Unmarshal(raw, &n); err != nil {
				return fmt.Errorf("jwt: exp: %w", err)
			}
			out.ExpiresAt = &n
		case ClaimNotBefore:
			var n NumericDate
			if err := json.Unmarshal(raw, &n); err != nil {
				return fmt.Errorf("jwt: nbf: %w", err)
			}
			out.NotBefore = &n
		case ClaimIssuedAt:
			var n NumericDate
			if err := json.Unmarshal(raw, &n); err != nil {
				return fmt.Errorf("jwt: iat: %w", err)
			}
			out.IssuedAt = &n
		case ClaimID:
			if err := json.Unmarshal(raw, &out.ID); err != nil {
				return fmt.Errorf("jwt: jti: %w", err)
			}
		case ClaimConfirmation:
			var cnf Confirmation
			if err := json.Unmarshal(raw, &cnf); err != nil {
				return fmt.Errorf("jwt: cnf: %w", err)
			}
			out.Confirmation = &cnf
		default:
			var v any
			if err := json.Unmarshal(raw, &v); err != nil {
				return fmt.Errorf("jwt: claim %q: %w", k, err)
			}
			out.Private[k] = v
		}
	}
	if len(out.Private) == 0 {
		out.Private = nil
	}
	*c = out
	return nil
}

func isRegisteredClaim(name string) bool {
	switch name {
	case ClaimIssuer, ClaimSubject, ClaimAudience, ClaimExpiresAt, ClaimNotBefore, ClaimIssuedAt, ClaimID, ClaimConfirmation:
		return true
	default:
		return false
	}
}
