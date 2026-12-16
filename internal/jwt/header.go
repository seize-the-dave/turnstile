package jwt

import (
	"encoding/json"
	"fmt"
)

// AlgorithmNone is the JOSE "alg" value for an Unsecured JWT
// (RFC 7519 section 6 and Appendix A.5, https://www.rfc-editor.org/rfc/rfc7519#section-6).
const AlgorithmNone = "none"

// HeaderTypeJWT is the generic "typ" header value for JWTs
// (RFC 7519 section 5.1, https://www.rfc-editor.org/rfc/rfc7519#section-5.1).
const HeaderTypeJWT = "JWT"

// HeaderTypeAccessToken is the explicit "typ" header value for JWT-encoded
// OAuth 2.0 access tokens (RFC 9068 section 2.1,
// https://www.rfc-editor.org/rfc/rfc9068#section-2.1; RFC 8725 section 3.11,
// https://www.rfc-editor.org/rfc/rfc8725#section-3.11).
const HeaderTypeAccessToken = "at+jwt"

// HeaderTypeTokenIntrospection is the explicit "typ" header value for JWT
// responses from an OAuth 2.0 Token Introspection endpoint (RFC 9701 section 5,
// https://www.rfc-editor.org/rfc/rfc9701#section-5; RFC 8725 section 3.11).
const HeaderTypeTokenIntrospection = "token-introspection+jwt"

// Header is a JOSE Header for JWT compact serialization (RFC 7519 section 5,
// https://www.rfc-editor.org/rfc/rfc7519#section-5).
//
// Explicit typing via Type ("typ") prevents cross-JWT confusion between access
// tokens, ID tokens, and introspection responses (RFC 8725 section 3.11,
// https://www.rfc-editor.org/rfc/rfc8725#section-3.11):
//
//	"Explicit JWT typing is accomplished by using the \"typ\" Header Parameter."
type Header struct {
	Algorithm string         `json:"alg"`
	Type      string         `json:"typ,omitempty"`
	Extra     map[string]any `json:"-"`
}

// MarshalJSON encodes the JOSE Header as a JSON object, merging Extra
// parameters without overwriting Algorithm or Type (RFC 7519 section 5).
func (h Header) MarshalJSON() ([]byte, error) {
	m := make(map[string]any, 2+len(h.Extra))
	m["alg"] = h.Algorithm
	if h.Type != "" {
		m["typ"] = h.Type
	}
	for k, v := range h.Extra {
		if k == "alg" || k == "typ" {
			continue
		}
		m[k] = v
	}
	return json.Marshal(m)
}

// UnmarshalJSON decodes a JOSE Header JSON object into Algorithm, Type, and
// Extra (RFC 7519 section 5).
func (h *Header) UnmarshalJSON(data []byte) error {
	var m map[string]json.RawMessage
	if err := json.Unmarshal(data, &m); err != nil {
		return fmt.Errorf("jwt: header: %w", err)
	}
	out := Header{Extra: make(map[string]any)}
	for k, raw := range m {
		switch k {
		case "alg":
			if err := json.Unmarshal(raw, &out.Algorithm); err != nil {
				return fmt.Errorf("jwt: alg: %w", err)
			}
		case "typ":
			if err := json.Unmarshal(raw, &out.Type); err != nil {
				return fmt.Errorf("jwt: typ: %w", err)
			}
		default:
			var v any
			if err := json.Unmarshal(raw, &v); err != nil {
				return fmt.Errorf("jwt: header %q: %w", k, err)
			}
			out.Extra[k] = v
		}
	}
	if len(out.Extra) == 0 {
		out.Extra = nil
	}
	*h = out
	return nil
}
