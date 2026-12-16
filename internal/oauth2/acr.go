package oauth2

import (
	"strconv"
	"strings"
	"time"
)

// Common Authentication Context Class Reference (ACR) values advertised in
// discovery metadata (acr_values_supported) and evaluated during step-up
// authentication (OpenID Connect Core 1.0 section 2,
// https://openid.net/specs/openid-connect-core-1_0.html#IDToken;
// RFC 9470 section 7, https://www.rfc-editor.org/rfc/rfc9470#section-7).
const (
	// ACRBronze represents the InCommon Bronze assurance level.
	ACRBronze = "urn:mace:incommon:iap:bronze"
	// ACRSilver represents the InCommon Silver assurance level.
	ACRSilver = "urn:mace:incommon:iap:silver"
	// ACRGold represents the InCommon Gold assurance level.
	ACRGold = "urn:mace:incommon:iap:gold"
)

// ErrUnmetAuthenticationRequirements is the authorization error code returned
// when the authorization server cannot satisfy requested acr_values or max_age
// requirements (OpenID Connect Core / RFC 9470 section 5,
// https://www.rfc-editor.org/rfc/rfc9470#section-5).
//
// RFC 9470 section 5:
//
//	"That is, the requested acr value is included in the access token if the
//	authentication operation successfully met its requirements; otherwise, the
//	authorization request fails and returns an
//	unmet_authentication_requirements error as defined in [OIDCUAR]."
const ErrUnmetAuthenticationRequirements ErrorCode = "unmet_authentication_requirements"

// AuthEvent captures the end-user authentication context associated with an
// access token or ID Token for step-up evaluation (RFC 9470 section 6,
// https://www.rfc-editor.org/rfc/rfc9470#section-6).
//
// RFC 9470 section 6.1:
//
//	"It is useful to bear in mind that the values of those two parameters are
//	established at user-authentication time and will not change in the event
//	of access token renewals."
type AuthEvent struct {
	// AuthTime is when the active user authentication event occurred.
	AuthTime time.Time
	// ACR is the Authentication Context Class Reference satisfied.
	ACR string
}

// SupportedACRValues returns the list of ACR values this authorization server
// advertises in acr_values_supported metadata (RFC 9470 section 7,
// https://www.rfc-editor.org/rfc/rfc9470#section-7).
func SupportedACRValues() []string {
	return []string{ACRBronze, ACRSilver, ACRGold}
}

// ParseACRValues splits a space-delimited acr_values parameter into
// de-duplicated values in client preference order
// (OpenID Connect Core 1.0 section 3.1.2.1; RFC 9470 section 3,
// https://www.rfc-editor.org/rfc/rfc9470#section-3).
//
// RFC 9470 section 3:
//
//	"acr_values: A space-separated string listing the authentication context
//	class reference values in order of preference."
func ParseACRValues(raw string) []string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil
	}
	parts := strings.Fields(raw)
	out := make([]string, 0, len(parts))
	seen := make(map[string]struct{}, len(parts))
	for _, p := range parts {
		if _, ok := seen[p]; ok {
			continue
		}
		seen[p] = struct{}{}
		out = append(out, p)
	}
	return out
}

// ACRSatisfies reports whether actual matches one of the requested ACR values
// (RFC 9470 section 5, https://www.rfc-editor.org/rfc/rfc9470#section-5).
// Empty requested always succeeds; empty actual fails when requested is non-empty.
func ACRSatisfies(actual string, requested []string) bool {
	if len(requested) == 0 {
		return true
	}
	actual = strings.TrimSpace(actual)
	// Step-up enforcement (RFC 9470 section 5): an empty or unrecognized ACR
	// must fail so the AS returns unmet_authentication_requirements rather than
	// looping the client with an insufficient token.
	if actual == "" {
		return false
	}
	for _, want := range requested {
		if actual == want {
			return true
		}
	}
	return false
}

// SelectACR picks the authentication context class to emit on issued tokens
// (OIDC Core 1.0 section 5.5.1.1 / RFC 9470 section 5,
// https://www.rfc-editor.org/rfc/rfc9470#section-5).
// When requested values are present, callers must enforce ACRSatisfies first.
// When actual is empty and nothing was requested, returns empty.
func SelectACR(actual string, requested []string) string {
	actual = strings.TrimSpace(actual)
	if actual != "" {
		return actual
	}
	if len(requested) > 0 {
		return requested[0]
	}
	return ""
}

// ParseMaxAge parses the max_age authorization request parameter as a
// non-negative integer number of seconds
// (OpenID Connect Core 1.0 section 3.1.2.1; RFC 9470 section 3,
// https://www.rfc-editor.org/rfc/rfc9470#section-3).
//
// RFC 9470 section 3:
//
//	"max_age: This value indicates the allowable elapsed time in seconds since
//	the last active authentication event associated with the access token."
//
// Returns (0, false, nil) when raw is empty, or ErrInvalidRequest for negative
// or non-integer values.
func ParseMaxAge(raw string) (maxAge int, set bool, err error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return 0, false, nil
	}
	n, err := strconv.Atoi(raw)
	if err != nil || n < 0 {
		return 0, false, NewError(ErrInvalidRequest, "max_age must be a non-negative integer")
	}
	return n, true, nil
}

// AuthAgeOK reports whether authTime satisfies maxAge seconds relative to now
// (OpenID Connect Core 1.0 section 3.1.2.1 / RFC 9470 section 5,
// https://www.rfc-editor.org/rfc/rfc9470#section-5).
// When maxAgeSet is false, always succeeds. A zero or future authTime fails
// when max_age is required.
func AuthAgeOK(authTime, now time.Time, maxAge int, maxAgeSet bool) bool {
	if !maxAgeSet {
		return true
	}
	// Step-up recency check (RFC 9470 section 5): reject missing or stale
	// authentication timestamps when max_age was requested.
	if authTime.IsZero() {
		return false
	}
	age := now.Sub(authTime)
	return age >= 0 && age <= time.Duration(maxAge)*time.Second
}
