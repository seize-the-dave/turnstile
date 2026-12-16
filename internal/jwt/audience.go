package jwt

import (
	"encoding/json"
	"fmt"
)

// Audience represents the JWT "aud" (audience) claim, which may be serialized
// as either a single case-sensitive string or an array of case-sensitive
// strings (RFC 7519 section 4.1.3, https://www.rfc-editor.org/rfc/rfc7519#section-4.1.3):
//
//	"In the general case, the \"aud\" value is an array of case-sensitive
//	strings, each containing a StringOrURI value. In the special case when
//	the JWT has one audience, the \"aud\" value MAY be a single
//	case-sensitive string containing a StringOrURI value."
type Audience []string

// Contains reports whether a contains value using exact case-sensitive
// comparison (RFC 7519 section 4.1.3).
func (a Audience) Contains(value string) bool {
	for _, v := range a {
		if v == value {
			return true
		}
	}
	return false
}

// MarshalJSON encodes a single audience as a JSON string, multiple audiences as
// a JSON array of strings, and an empty Audience as JSON null
// (RFC 7519 section 4.1.3).
func (a Audience) MarshalJSON() ([]byte, error) {
	switch len(a) {
	case 0:
		return []byte("null"), nil
	case 1:
		return json.Marshal(a[0])
	default:
		return json.Marshal([]string(a))
	}
}

// UnmarshalJSON decodes a JSON string, array of strings, or null into a
// (RFC 7519 section 4.1.3).
func (a *Audience) UnmarshalJSON(data []byte) error {
	if string(data) == "null" {
		*a = nil
		return nil
	}
	var single string
	if err := json.Unmarshal(data, &single); err == nil {
		*a = Audience{single}
		return nil
	}
	var many []string
	if err := json.Unmarshal(data, &many); err != nil {
		return fmt.Errorf("jwt: audience: %w", err)
	}
	*a = Audience(many)
	return nil
}
