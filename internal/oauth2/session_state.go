package oauth2

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"fmt"
	"net/url"
	"strings"
)

// OPBrowserStateCookieName is the cookie read by the OP check_session_iframe
// script to detect login/logout state transitions (OpenID Connect Session
// Management 1.0 section 4.2,
// https://openid.net/specs/openid-connect-session-1_0.html#OPiframe).
//
// Because the OP iframe computes the session_state hash client-side from this
// cookie via document.cookie, the cookie MUST NOT be HttpOnly.
const OPBrowserStateCookieName = "op_browser_state"

// SessionCheckStatus values are the postMessage responses returned by the OP
// check_session_iframe to the RP iframe (OpenID Connect Session Management 1.0
// section 4.2, https://openid.net/specs/openid-connect-session-1_0.html#OPiframe).
const (
	SessionStatusUnchanged = "unchanged"
	SessionStatusChanged   = "changed"
	SessionStatusError     = "error"
)

// OriginFromRedirectURI extracts the RFC 6454 origin (scheme://host[:port],
// omitting default ports 80 for http and 443 for https) from a client's
// redirect_uri so it matches window.origin / MessageEvent.origin in the OP
// check_session_iframe (OpenID Connect Session Management 1.0 section 4.2,
// https://openid.net/specs/openid-connect-session-1_0.html#OPiframe).
func OriginFromRedirectURI(redirectURI string) (string, error) {
	raw := strings.TrimSpace(redirectURI)
	if raw == "" {
		return "", fmt.Errorf("oauth2: redirect_uri is required for session_state origin")
	}
	u, err := url.Parse(raw)
	if err != nil || !u.IsAbs() || u.Scheme == "" || u.Hostname() == "" {
		return "", fmt.Errorf("oauth2: invalid redirect_uri for session_state origin")
	}
	scheme := strings.ToLower(u.Scheme)
	host := strings.ToLower(u.Hostname())
	// Bracket IPv6 literals to match browser MessageEvent.origin formatting.
	if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}
	port := u.Port()
	if port != "" && !isDefaultPort(scheme, port) {
		return fmt.Sprintf("%s://%s:%s", scheme, host, port), nil
	}
	return fmt.Sprintf("%s://%s", scheme, host), nil
}

func isDefaultPort(scheme, port string) bool {
	return (scheme == "http" && port == "80") || (scheme == "https" && port == "443")
}

// ComputeSessionState computes an OpenID Connect Session Management 1.0
// section 4.2 session_state value using SHA-256 over the space-delimited
// client_id, origin, OP browser state, and salt, formatted as "<hex>.<salt>"
// (https://openid.net/specs/openid-connect-session-1_0.html#CreatingUpdatingSessions).
func ComputeSessionState(clientID, origin, opBrowserState, salt string) (string, error) {
	if strings.TrimSpace(clientID) == "" {
		return "", fmt.Errorf("oauth2: client_id is required for session_state")
	}
	if strings.TrimSpace(origin) == "" {
		return "", fmt.Errorf("oauth2: origin is required for session_state")
	}
	if strings.TrimSpace(salt) == "" || strings.ContainsAny(salt, ". ") {
		return "", fmt.Errorf("oauth2: invalid session_state salt")
	}
	sum := sha256.Sum256([]byte(clientID + " " + origin + " " + opBrowserState + " " + salt))
	return hex.EncodeToString(sum[:]) + "." + salt, nil
}

// NewSessionState generates a 128-bit random salt and computes a fresh
// session_state bound to clientID, the origin of redirectURI, and
// opBrowserState (OpenID Connect Session Management 1.0 section 3,
// https://openid.net/specs/openid-connect-session-1_0.html#CreatingUpdatingSessions).
func NewSessionState(clientID, redirectURI, opBrowserState string) (string, error) {
	origin, err := OriginFromRedirectURI(redirectURI)
	if err != nil {
		return "", err
	}
	salt, err := SecureRandomString(128)
	if err != nil {
		return "", fmt.Errorf("oauth2: session_state salt: %w", err)
	}
	return ComputeSessionState(clientID, origin, opBrowserState, salt)
}

// CheckSessionState evaluates a session_state against the current OP browser
// state for (clientID, origin) and returns "unchanged", "changed", or "error"
// per OpenID Connect Session Management 1.0 section 4.2
// (https://openid.net/specs/openid-connect-session-1_0.html#OPiframe).
func CheckSessionState(clientID, origin, opBrowserState, sessionState string) string {
	if strings.TrimSpace(clientID) == "" || strings.TrimSpace(origin) == "" {
		return SessionStatusError
	}
	parts := strings.Split(sessionState, ".")
	if len(parts) != 2 || parts[0] == "" || parts[1] == "" {
		return SessionStatusError
	}
	expected, err := ComputeSessionState(clientID, origin, opBrowserState, parts[1])
	if err != nil {
		return SessionStatusError
	}
	if subtle.ConstantTimeCompare([]byte(sessionState), []byte(expected)) == 1 {
		return SessionStatusUnchanged
	}
	return SessionStatusChanged
}
