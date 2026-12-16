package oauth2

import (
	"fmt"
	"net/url"
	"strings"
)

// ErrInvalidTarget is the error code returned when a requested resource
// indicator is invalid, malformed, unknown, or not authorized for the client
// (RFC 8707 section 2, https://www.rfc-editor.org/rfc/rfc8707#section-2).
//
// RFC 8707 section 2:
//
//	"invalid_target: The requested resource is invalid, missing, unknown, or
//	malformed."
const ErrInvalidTarget ErrorCode = "invalid_target"

// ParseResourceIndicators validates and de-duplicates RFC 8707 "resource"
// parameter values (RFC 8707 section 2, https://www.rfc-editor.org/rfc/rfc8707#section-2).
//
// RFC 8707 section 2:
//
//	"Its value MUST be an absolute URI, as specified by Section 4.3 of
//	[RFC3986]. The URI MUST NOT include a fragment component."
//
// Returns ErrInvalidTarget if any value is empty, non-absolute, or includes a
// fragment component.
func ParseResourceIndicators(values []string) ([]string, error) {
	if len(values) == 0 {
		return nil, nil
	}
	out := make([]string, 0, len(values))
	seen := make(map[string]struct{}, len(values))
	for _, raw := range values {
		v := strings.TrimSpace(raw)
		if v == "" {
			return nil, NewError(ErrInvalidTarget, "resource must not be empty")
		}
		u, err := url.Parse(v)
		if err != nil || u.Scheme == "" || u.Host == "" || !u.IsAbs() {
			return nil, NewError(ErrInvalidTarget, "resource must be an absolute URI")
		}
		if u.Fragment != "" || strings.Contains(v, "#") {
			return nil, NewError(ErrInvalidTarget, "resource must not include a fragment")
		}
		if _, ok := seen[v]; ok {
			continue
		}
		seen[v] = struct{}{}
		out = append(out, v)
	}
	return out, nil
}

// AllowsResources reports whether every requested RFC 8707 resource indicator
// is permitted for c (RFC 8707 section 2, https://www.rfc-editor.org/rfc/rfc8707#section-2).
// When c.Resources is empty, any syntactically valid resource is allowed.
func (c *Client) AllowsResources(requested []string) bool {
	if c == nil || len(requested) == 0 {
		return true
	}
	if len(c.Resources) == 0 {
		return true
	}
	allowed := make(map[string]struct{}, len(c.Resources))
	for _, r := range c.Resources {
		allowed[r] = struct{}{}
	}
	for _, r := range requested {
		if _, ok := allowed[r]; !ok {
			return false
		}
	}
	return true
}

// NarrowResources validates that requested is a subset of previously granted
// RFC 8707 resources on token exchange or refresh
// (RFC 8707 section 2.2, https://www.rfc-editor.org/rfc/rfc8707#section-2.2).
// If requested is empty, granted is returned unchanged. If granted is empty,
// requested is returned (caller must have already authorized requested).
// Returns ErrInvalidTarget if any requested resource was not previously granted.
func NarrowResources(granted, requested []string) ([]string, error) {
	if len(requested) == 0 {
		return append([]string(nil), granted...), nil
	}
	if len(granted) == 0 {
		return append([]string(nil), requested...), nil
	}
	allowed := make(map[string]struct{}, len(granted))
	for _, r := range granted {
		allowed[r] = struct{}{}
	}
	out := make([]string, 0, len(requested))
	for _, r := range requested {
		if _, ok := allowed[r]; !ok {
			return nil, NewError(ErrInvalidTarget, fmt.Sprintf("resource %q was not authorized", r))
		}
		out = append(out, r)
	}
	return out, nil
}
