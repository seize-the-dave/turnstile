package jwe

import (
	"encoding/json"
	"fmt"
)

// Header is a JWE Protected Header (RFC 7516 section 4,
// https://www.rfc-editor.org/rfc/rfc7516#section-4).
//
// In JWE Compact Serialization, all header parameters live in the single
// protected header and are integrity-protected as AEAD AAD. Both Algorithm
// ("alg", RFC 7516 section 4.1.1) and Encryption ("enc", RFC 7516 section 4.1.2)
// are mandatory:
//
//	"This algorithm MUST be an AEAD algorithm with a specified key length."
//	"This Header Parameter MUST be present and MUST be understood and
//	processed by implementations."
//
// The "zip" compression header parameter (RFC 7516 section 4.1.3) is
// intentionally not modeled or executed per RFC 8725 section 3.6.
type Header struct {
	Algorithm   string         `json:"alg"`
	Encryption  string         `json:"enc"`
	Type        string         `json:"typ,omitempty"`
	ContentType string         `json:"cty,omitempty"`
	KeyID       string         `json:"kid,omitempty"`
	Extra       map[string]any `json:"-"`
}

// MarshalJSON encodes the JWE Protected Header as a JSON object, merging
// Extra parameters without overwriting registered struct fields
// (RFC 7516 section 4).
func (h Header) MarshalJSON() ([]byte, error) {
	m := make(map[string]any, 5+len(h.Extra))
	m["alg"] = h.Algorithm
	m["enc"] = h.Encryption
	if h.Type != "" {
		m["typ"] = h.Type
	}
	if h.ContentType != "" {
		m["cty"] = h.ContentType
	}
	if h.KeyID != "" {
		m["kid"] = h.KeyID
	}
	for k, v := range h.Extra {
		if k == "alg" || k == "enc" || k == "typ" || k == "cty" || k == "kid" {
			continue
		}
		m[k] = v
	}
	return json.Marshal(m)
}

// UnmarshalJSON decodes a JWE Protected Header JSON object into known fields
// and Extra (RFC 7516 section 4).
//
// Returns [ErrInvalidHeader] if data is not valid JSON, any registered field
// has the wrong type, or either "alg" or "enc" is missing.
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
		case "enc":
			if err := json.Unmarshal(raw, &out.Encryption); err != nil {
				return fmt.Errorf("%w: enc: %v", ErrInvalidHeader, err)
			}
		case "typ":
			if err := json.Unmarshal(raw, &out.Type); err != nil {
				return fmt.Errorf("%w: typ: %v", ErrInvalidHeader, err)
			}
		case "cty":
			if err := json.Unmarshal(raw, &out.ContentType); err != nil {
				return fmt.Errorf("%w: cty: %v", ErrInvalidHeader, err)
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
	if out.Encryption == "" {
		return fmt.Errorf("%w: missing enc", ErrInvalidHeader)
	}
	if len(out.Extra) == 0 {
		out.Extra = nil
	}
	*h = out
	return nil
}
