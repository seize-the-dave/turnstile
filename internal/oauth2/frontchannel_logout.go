package oauth2

import (
	"fmt"
	"net/url"
	"strings"
)

// ValidateFrontChannelLogoutURI checks a frontchannel_logout_uri at registration time.
// The URI must be absolute without a fragment. Scheme, host, and port must match at least
// one registered redirect_uri (OIDC Front-Channel Logout 1.0 §2).
func ValidateFrontChannelLogoutURI(raw string, redirectURIs []string, clientType ClientType) error {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return fmt.Errorf("frontchannel_logout_uri must not be empty")
	}
	u, err := url.Parse(raw)
	if err != nil || !u.IsAbs() || u.Scheme == "" {
		return fmt.Errorf("frontchannel_logout_uri must be an absolute URI")
	}
	if u.Fragment != "" || strings.Contains(raw, "#") {
		return fmt.Errorf("frontchannel_logout_uri must not include a fragment")
	}
	scheme := strings.ToLower(u.Scheme)
	switch scheme {
	case "https":
		// preferred
	case "http":
		if clientType != ClientConfidential && !isLoopbackHost(u.Hostname()) {
			return fmt.Errorf("frontchannel_logout_uri http is only allowed for confidential clients or loopback hosts")
		}
	default:
		return fmt.Errorf("frontchannel_logout_uri must use https (or http for confidential/loopback)")
	}
	if len(redirectURIs) == 0 {
		return fmt.Errorf("frontchannel_logout_uri requires at least one registered redirect_uri")
	}
	for _, redirect := range redirectURIs {
		ru, err := url.Parse(redirect)
		if err != nil || ru == nil || !ru.IsAbs() {
			continue
		}
		if sameOrigin(u, ru) {
			return nil
		}
	}
	return fmt.Errorf("frontchannel_logout_uri scheme/host/port must match a registered redirect_uri")
}

func sameOrigin(a, b *url.URL) bool {
	if a == nil || b == nil {
		return false
	}
	if !strings.EqualFold(a.Scheme, b.Scheme) {
		return false
	}
	if !strings.EqualFold(a.Hostname(), b.Hostname()) {
		return false
	}
	return effectivePort(a) == effectivePort(b)
}

func effectivePort(u *url.URL) string {
	if p := u.Port(); p != "" {
		return p
	}
	switch strings.ToLower(u.Scheme) {
	case "https":
		return "443"
	case "http":
		return "80"
	default:
		return ""
	}
}

// BuildFrontChannelLogoutURL constructs an RP front-channel logout URL with iss and sid.
// When either iss or sid is included, both MUST be (OIDC Front-Channel Logout 1.0 §2).
func BuildFrontChannelLogoutURL(logoutURI, issuer, sid string) (string, error) {
	logoutURI = strings.TrimSpace(logoutURI)
	if logoutURI == "" {
		return "", fmt.Errorf("frontchannel_logout_uri is empty")
	}
	u, err := url.Parse(logoutURI)
	if err != nil || !u.IsAbs() {
		return "", fmt.Errorf("invalid frontchannel_logout_uri")
	}
	issuer = strings.TrimSpace(issuer)
	sid = strings.TrimSpace(sid)
	if issuer == "" || sid == "" {
		return "", fmt.Errorf("iss and sid are both required when present")
	}
	q := u.Query()
	q.Set("iss", issuer)
	q.Set("sid", sid)
	u.RawQuery = q.Encode()
	return u.String(), nil
}
