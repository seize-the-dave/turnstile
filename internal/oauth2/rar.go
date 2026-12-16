package oauth2

import (
	"encoding/json"
	"fmt"
)

// ErrInvalidAuthorizationDetails is the error code returned when an
// authorization_details parameter is malformed, empty, missing a required
// "type", or requests an unauthorized type
// (RFC 9396 section 6, https://www.rfc-editor.org/rfc/rfc9396#section-6).
const ErrInvalidAuthorizationDetails ErrorCode = "invalid_authorization_details"

// AuthorizationDetail represents one JSON object element of the Rich
// Authorization Requests (RAR) authorization_details array
// (RFC 9396 section 2, https://www.rfc-editor.org/rfc/rfc9396#section-2).
//
// RFC 9396 section 2:
//
//	"type: An identifier for the authorization details type as a string. The
//	value of the type field determines the allowable contents of the object
//	that contains it. The value is unique for the described API in the context
//	of the AS. This field is REQUIRED."
type AuthorizationDetail struct {
	// Type is the required RAR type identifier (RFC 9396 section 2).
	Type string `json:"type"`
	// Locations lists target resource server URI strings (RFC 9396 section 2.2).
	Locations []string `json:"locations,omitempty"`
	// Actions lists permitted operations at the resource (RFC 9396 section 2.2).
	Actions []string `json:"actions,omitempty"`
	// Datatypes lists requested data types (RFC 9396 section 2.2).
	Datatypes []string `json:"datatypes,omitempty"`
	// Identifier identifies a specific resource at the RS (RFC 9396 section 2.2).
	Identifier string `json:"identifier,omitempty"`
	// Privileges lists requested privilege levels (RFC 9396 section 2.2).
	Privileges []string `json:"privileges,omitempty"`
	// Extra preserves type-specific extension members not listed above.
	Extra map[string]any `json:"-"`
}

// MarshalJSON encodes d into a JSON object containing its common RFC 9396
// section 2.2 fields and any Extra extension members.
func (d AuthorizationDetail) MarshalJSON() ([]byte, error) {
	m := make(map[string]any, 6+len(d.Extra))
	m["type"] = d.Type
	if len(d.Locations) > 0 {
		m["locations"] = d.Locations
	}
	if len(d.Actions) > 0 {
		m["actions"] = d.Actions
	}
	if len(d.Datatypes) > 0 {
		m["datatypes"] = d.Datatypes
	}
	if d.Identifier != "" {
		m["identifier"] = d.Identifier
	}
	if len(d.Privileges) > 0 {
		m["privileges"] = d.Privileges
	}
	for k, v := range d.Extra {
		if k == "type" || k == "locations" || k == "actions" || k == "datatypes" || k == "identifier" || k == "privileges" {
			continue
		}
		m[k] = v
	}
	return json.Marshal(m)
}

// UnmarshalJSON decodes a JSON object into d, requiring a non-empty "type"
// member (RFC 9396 section 2) and preserving unknown fields in Extra.
func (d *AuthorizationDetail) UnmarshalJSON(data []byte) error {
	var m map[string]json.RawMessage
	if err := json.Unmarshal(data, &m); err != nil {
		return err
	}
	out := AuthorizationDetail{Extra: make(map[string]any)}
	for k, raw := range m {
		switch k {
		case "type":
			if err := json.Unmarshal(raw, &out.Type); err != nil {
				return fmt.Errorf("authorization_details type: %w", err)
			}
		case "locations":
			if err := json.Unmarshal(raw, &out.Locations); err != nil {
				return fmt.Errorf("authorization_details locations: %w", err)
			}
		case "actions":
			if err := json.Unmarshal(raw, &out.Actions); err != nil {
				return fmt.Errorf("authorization_details actions: %w", err)
			}
		case "datatypes":
			if err := json.Unmarshal(raw, &out.Datatypes); err != nil {
				return fmt.Errorf("authorization_details datatypes: %w", err)
			}
		case "identifier":
			if err := json.Unmarshal(raw, &out.Identifier); err != nil {
				return fmt.Errorf("authorization_details identifier: %w", err)
			}
		case "privileges":
			if err := json.Unmarshal(raw, &out.Privileges); err != nil {
				return fmt.Errorf("authorization_details privileges: %w", err)
			}
		default:
			var v any
			if err := json.Unmarshal(raw, &v); err != nil {
				return err
			}
			out.Extra[k] = v
		}
	}
	if out.Type == "" {
		return fmt.Errorf("authorization_details element missing type")
	}
	if len(out.Extra) == 0 {
		out.Extra = nil
	}
	*d = out
	return nil
}

// ParseAuthorizationDetails decodes a JSON-array authorization_details
// parameter and validates that it is non-empty and every object carries a
// non-empty "type" (RFC 9396 section 2 and section 6,
// https://www.rfc-editor.org/rfc/rfc9396#section-2).
// Returns (nil, nil) when raw is empty, or ErrInvalidAuthorizationDetails on error.
func ParseAuthorizationDetails(raw string) ([]AuthorizationDetail, error) {
	if raw == "" {
		return nil, nil
	}
	var details []AuthorizationDetail
	if err := json.Unmarshal([]byte(raw), &details); err != nil {
		return nil, NewError(ErrInvalidAuthorizationDetails, "authorization_details must be a JSON array")
	}
	if len(details) == 0 {
		return nil, NewError(ErrInvalidAuthorizationDetails, "authorization_details must not be empty")
	}
	for i, d := range details {
		if d.Type == "" {
			return nil, NewError(ErrInvalidAuthorizationDetails, fmt.Sprintf("authorization_details[%d] missing type", i))
		}
	}
	return details, nil
}

// CloneAuthorizationDetails returns a deep copy of in so stored codes and
// tokens do not share mutable slice or map backing storage.
func CloneAuthorizationDetails(in []AuthorizationDetail) []AuthorizationDetail {
	if len(in) == 0 {
		return nil
	}
	out := make([]AuthorizationDetail, len(in))
	for i, d := range in {
		out[i] = d
		out[i].Locations = append([]string(nil), d.Locations...)
		out[i].Actions = append([]string(nil), d.Actions...)
		out[i].Datatypes = append([]string(nil), d.Datatypes...)
		out[i].Privileges = append([]string(nil), d.Privileges...)
		if len(d.Extra) > 0 {
			out[i].Extra = make(map[string]any, len(d.Extra))
			for k, v := range d.Extra {
				out[i].Extra[k] = v
			}
		}
	}
	return out
}

// AllowsAuthorizationDetails reports whether every detail's "type" is permitted
// for the client (RFC 9396 section 10, https://www.rfc-editor.org/rfc/rfc9396#section-10).
// When the client has no registered AuthorizationDetailTypes, any type is allowed.
func (c *Client) AllowsAuthorizationDetails(details []AuthorizationDetail) bool {
	if c == nil || len(details) == 0 {
		return true
	}
	if len(c.AuthorizationDetailTypes) == 0 {
		return true
	}
	allowed := make(map[string]struct{}, len(c.AuthorizationDetailTypes))
	for _, t := range c.AuthorizationDetailTypes {
		allowed[t] = struct{}{}
	}
	for _, d := range details {
		if _, ok := allowed[d.Type]; !ok {
			return false
		}
	}
	return true
}

// ValidateAuthorizationDetails parses raw with ParseAuthorizationDetails and
// enforces client.AllowsAuthorizationDetails, returning
// ErrInvalidAuthorizationDetails if parsing or policy validation fails
// (RFC 9396 section 6, https://www.rfc-editor.org/rfc/rfc9396#section-6).
func ValidateAuthorizationDetails(client *Client, raw string) ([]AuthorizationDetail, error) {
	details, err := ParseAuthorizationDetails(raw)
	if err != nil {
		return nil, err
	}
	if !client.AllowsAuthorizationDetails(details) {
		return nil, NewError(ErrInvalidAuthorizationDetails, "authorization_details type not allowed for client")
	}
	return details, nil
}
