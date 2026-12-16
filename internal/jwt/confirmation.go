package jwt

import (
	"encoding/json"
	"fmt"
)

// ClaimConfirmation is the "cnf" (Confirmation) JWT claim name
// (RFC 7800 section 3.1, https://www.rfc-editor.org/rfc/rfc7800#section-3.1).
const ClaimConfirmation = "cnf"

// Confirmation holds proof-of-possession key confirmation members for the
// JWT "cnf" claim (RFC 7800 section 3, https://www.rfc-editor.org/rfc/rfc7800#section-3).
//
// RFC 7800 section 3.1:
//
//	"The \"cnf\" claim value MUST represent only a single proof-of-possession
//	key; thus, at most one of the \"jwk\", \"jwe\", and \"jku\" (JWK Set URL)
//	confirmation values defined below may be present."
type Confirmation struct {
	// JWK is an embedded public key (RFC 7800 section 3.2).
	JWK json.RawMessage `json:"jwk,omitempty"`
	// JKT is an unpadded base64url-encoded JWK SHA-256 thumbprint
	// (RFC 7638; RFC 9449 section 6.1 for DPoP-bound tokens).
	JKT string `json:"jkt,omitempty"`
	// Kid identifies the proof-of-possession key by Key ID (RFC 7800 section 3.4).
	Kid string `json:"kid,omitempty"`
	// JKU is a JWK Set URL referencing the proof-of-possession key (RFC 7800 section 3.5).
	JKU string `json:"jku,omitempty"`
	// X5TSHA256 is an X.509 certificate SHA-256 thumbprint for mTLS-bound tokens
	// (RFC 8705 section 3.1, https://www.rfc-editor.org/rfc/rfc8705#section-3.1).
	X5TSHA256 string `json:"x5t#S256,omitempty"`
}

// ConfirmationJKT constructs a [Confirmation] binding a token to a JWK SHA-256
// thumbprint ("jkt", RFC 7638 / RFC 9449 section 6.1).
func ConfirmationJKT(thumbprint string) *Confirmation {
	return &Confirmation{JKT: thumbprint}
}

// Empty reports whether c is nil or has no confirmation members populated.
func (c *Confirmation) Empty() bool {
	return c == nil || (len(c.JWK) == 0 && c.JKT == "" && c.Kid == "" && c.JKU == "" && c.X5TSHA256 == "")
}

// ValidatePresence ensures c contains at least one confirmation member
// (RFC 7800 section 3, https://www.rfc-editor.org/rfc/rfc7800#section-3),
// returning [ErrInvalidToken] if c is nil or empty.
func (c *Confirmation) ValidatePresence() error {
	if c.Empty() {
		return fmt.Errorf("%w: cnf must contain a confirmation member", ErrInvalidToken)
	}
	return nil
}
