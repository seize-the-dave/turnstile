package oauth2

import (
	"slices"
	"strings"
)

// Scope is a normalized set of OAuth 2.0 access token scope tokens
// (RFC 6749 section 3.3, https://www.rfc-editor.org/rfc/rfc6749#section-3.3).
type Scope []string

// ParseScope splits a space-delimited scope string into a sorted, de-duplicated
// Scope set (RFC 6749 section 3.3, https://www.rfc-editor.org/rfc/rfc6749#section-3.3).
// Returns nil when s is empty or whitespace-only.
func ParseScope(s string) Scope {
	if strings.TrimSpace(s) == "" {
		return nil
	}
	parts := strings.Fields(s)
	slices.Sort(parts)
	return dedupeSorted(parts)
}

// String formats s as a canonical space-delimited scope string suitable for
// token responses, JWT "scope" claims, and introspection responses
// (RFC 6749 section 3.3, https://www.rfc-editor.org/rfc/rfc6749#section-3.3).
func (s Scope) String() string {
	if len(s) == 0 {
		return ""
	}
	cp := slices.Clone(s)
	slices.Sort(cp)
	return strings.Join(dedupeSorted(cp), " ")
}

// Contains reports whether scope token v is present in s.
func (s Scope) Contains(v string) bool {
	for _, x := range s {
		if x == v {
			return true
		}
	}
	return false
}

// ContainsAll reports whether every scope token in other is present in s
// (used to enforce client scope ceilings and refresh narrowing per RFC 6749
// section 3.3 and section 6).
func (s Scope) ContainsAll(other Scope) bool {
	if len(other) == 0 {
		return true
	}
	set := make(map[string]struct{}, len(s))
	for _, v := range s {
		set[v] = struct{}{}
	}
	for _, v := range other {
		if _, ok := set[v]; !ok {
			return false
		}
	}
	return true
}

// Narrow validates and narrows s to requested during a refresh token or token
// exchange request (RFC 6749 section 6, https://www.rfc-editor.org/rfc/rfc6749#section-6,
// paraphrase: the requested scope must not include any scope not originally
// granted by the resource owner).
// If requested is empty, returns a copy of s and true. Returns (nil, false) if
// requested expands beyond s.
func (s Scope) Narrow(requested Scope) (Scope, bool) {
	if len(requested) == 0 {
		return slices.Clone(s), true
	}
	if !s.ContainsAll(requested) {
		return nil, false
	}
	return slices.Clone(requested), true
}

func dedupeSorted(sorted []string) []string {
	if len(sorted) == 0 {
		return nil
	}
	out := []string{sorted[0]}
	for i := 1; i < len(sorted); i++ {
		if sorted[i] != sorted[i-1] {
			out = append(out, sorted[i])
		}
	}
	return out
}
