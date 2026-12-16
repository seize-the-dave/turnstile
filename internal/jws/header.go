package jws

import (
	"encoding/json"
	"fmt"
)

// AlgorithmNone is the JOSE "alg" value for an Unsecured JWS that provides no
// cryptographic integrity protection (RFC 7515 section 3.6; RFC 7518 section 3.6,
// https://www.rfc-editor.org/rfc/rfc7518#section-3.6).
//
// RFC 7518 section 3.6:
//
//	"Implementations MUST NOT accept Unsecured JWSs by default."
const AlgorithmNone = "none"

// Header is a JWS Protected Header (RFC 7515 section 4,
// https://www.rfc-editor.org/rfc/rfc7515#section-4).
//
// RFC 7515 section 4.1.1 requires "alg" to be present:
//
//	"The \"alg\" value is a case-sensitive ASCII string containing a
//	StringOrURI value. This Header Parameter MUST be present and MUST be
//	understood and processed by implementations."
type Header struct {
	Algorithm string         `json:"alg"`
	Type      string         `json:"typ,omitempty"`
	KeyID     string         `json:"kid,omitempty"`
	Extra     map[string]any `json:"-"`
}

// MarshalJSON encodes the JWS Protected Header as a JSON object, including any
// Extra parameters without overwriting registered struct fields
// (RFC 7515 section 4).
func (h Header) MarshalJSON() ([]byte, error) {
	m := make(map[string]any, 3+len(h.Extra))
	m["alg"] = h.Algorithm
	if h.Type != "" {
		m["typ"] = h.Type
	}
	if h.KeyID != "" {
		m["kid"] = h.KeyID
	}
	for k, v := range h.Extra {
		if k == "alg" || k == "typ" || k == "kid" {
			continue
		}
		m[k] = v
	}
	return json.Marshal(m)
}

// UnmarshalJSON decodes a JWS Protected Header JSON object into known fields
// and Extra (RFC 7515 section 4).
//
// Returns [ErrInvalidHeader] if data is not valid JSON, any registered field
// has the wrong type, or the required "alg" parameter is missing
// (RFC 7515 section 4.1.1).
func (h *Header) UnmarshalJSON(data []byte) error {
	var m map[string]json.RawMessage
	if err := json.Unmarshal(data, &m); err != nil {
		return fmt.Errorf("%w: %v", ErrInvalidHeader, err)
	}
	out := Header{Extra: make(map[string]any)}
	for k, raw := range m {
		switch k {
		case "alg":
			if err := json.Unmarshal(raw, &out.Algorithm); err != nil {
				return fmt.Errorf("%w: alg: %v", ErrInvalidHeader, err)
			}
		case "typ":
			if err := json.Unmarshal(raw, &out.Type); err != nil {
				return fmt.Errorf("%w: typ: %v", ErrInvalidHeader, err)
			}
		case "kid":
			if err := json.Unmarshal(raw, &out.KeyID); err != nil {
				return fmt.Errorf("%w: kid: %v", ErrInvalidHeader, err)
			}
		default:
			var v any
			if err := json.Unmarshal(raw, &v); err != nil {
				return fmt.Errorf("%w: %s: %v", ErrInvalidHeader, k, err)
			}
			out.Extra[k] = v
		}
	}
	if out.Algorithm == "" {
		return fmt.Errorf("%w: missing alg", ErrInvalidHeader)
	}
	if len(out.Extra) == 0 {
		out.Extra = nil
	}
	*h = out
	return nil
}
