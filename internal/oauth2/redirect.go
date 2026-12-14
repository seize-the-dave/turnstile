package oauth2

import (
	"fmt"
	"net"
	"net/url"
	"strings"
)

// ValidateRegisteredRedirectURI checks a redirect URI at client registration time.
// When appType is empty, only absolute URI / no-fragment rules apply (backward compatible).
// When appType is native (RFC 8252), the URI must be a private-use scheme, loopback http,
// or claimed https redirect. When appType is web (RFC 10017), https is required except
// loopback http for local development.
func ValidateRegisteredRedirectURI(raw string, appType ApplicationType) error {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return fmt.Errorf("redirect_uri must not be empty")
	}
	u, err := url.Parse(raw)
	if err != nil || !u.IsAbs() || u.Scheme == "" {
		return fmt.Errorf("redirect_uri must be an absolute URI")
	}
	if u.Fragment != "" || strings.Contains(raw, "#") {
		return fmt.Errorf("redirect_uri must not include a fragment")
	}

	switch appType {
	case "":
		return nil
	case ApplicationTypeNative:
		return validateNativeRedirectURI(u, raw)
	case ApplicationTypeWeb:
		return validateWebRedirectURI(u)
	default:
		return fmt.Errorf("unknown application_type %q", appType)
	}
}

func validateNativeRedirectURI(u *url.URL, raw string) error {
	switch strings.ToLower(u.Scheme) {
	case "https":
		if u.Host == "" {
			return fmt.Errorf("claimed https redirect_uri requires a host")
		}
		return nil
	case "http":
		if !isLoopbackHost(u.Hostname()) {
			return fmt.Errorf("native http redirect_uri must use a loopback host (127.0.0.1, [::1], or localhost)")
		}
		return nil
	default:
		// Private-use URI scheme (RFC 8252 §7.1): reverse-DNS style scheme containing '.'.
		if !strings.Contains(u.Scheme, ".") {
			return fmt.Errorf("private-use redirect URI scheme %q must contain a '.' (reverse-DNS style)", u.Scheme)
		}
		if strings.ContainsAny(u.Scheme, "ABCDEFGHIJKLMNOPQRSTUVWXYZ") {
			// Schemes are case-insensitive; require lowercase registration for exact-match clarity.
			return fmt.Errorf("redirect URI scheme must be lowercase")
		}
		_ = raw
		return nil
	}
}

func validateWebRedirectURI(u *url.URL) error {
	switch strings.ToLower(u.Scheme) {
	case "https":
		if u.Host == "" {
			return fmt.Errorf("web redirect_uri requires a host")
		}
		return nil
	case "http":
		if !isLoopbackHost(u.Hostname()) {
			return fmt.Errorf("web http redirect_uri must use a loopback host for local development")
		}
		return nil
	default:
		return fmt.Errorf("web redirect_uri must use https (or loopback http for local development)")
	}
}

// AllowsRedirectURI returns true if redirectURI is permitted for the client.
// Exact string match is required except for loopback redirects (RFC 8252 §7.3),
// where any port is accepted when scheme, host, path, and query match a registration.
func (c *Client) AllowsRedirectURI(redirectURI string) bool {
	if c == nil {
		return false
	}
	for _, registered := range c.RedirectURIs {
		if registered == redirectURI {
			return true
		}
		if matchLoopbackRedirect(registered, redirectURI) {
			return true
		}
	}
	return false
}

// AllowsPostLogoutRedirectURI returns true if uri is a registered post-logout redirect URI.
// Matching rules mirror AllowsRedirectURI (exact match, loopback any-port).
func (c *Client) AllowsPostLogoutRedirectURI(uri string) bool {
	if c == nil {
		return false
	}
	for _, registered := range c.PostLogoutRedirectURIs {
		if registered == uri {
			return true
		}
		if matchLoopbackRedirect(registered, uri) {
			return true
		}
	}
	return false
}

func matchLoopbackRedirect(registered, requested string) bool {
	reg, err1 := url.Parse(registered)
	req, err2 := url.Parse(requested)
	if err1 != nil || err2 != nil || reg == nil || req == nil {
		return false
	}
	if !isLoopbackHTTPRedirect(reg) || !isLoopbackHTTPRedirect(req) {
		return false
	}
	if !strings.EqualFold(reg.Scheme, req.Scheme) {
		return false
	}
	if !loopbackHostsEqual(reg.Hostname(), req.Hostname()) {
		return false
	}
	if reg.EscapedPath() != req.EscapedPath() {
		return false
	}
	if reg.RawQuery != req.RawQuery {
		return false
	}
	return true
}

func isLoopbackHTTPRedirect(u *url.URL) bool {
	return u != nil && strings.EqualFold(u.Scheme, "http") && isLoopbackHost(u.Hostname())
}

func isLoopbackHost(host string) bool {
	h := strings.ToLower(strings.TrimSpace(host))
	switch h {
	case "localhost", "127.0.0.1", "::1":
		return true
	}
	ip := net.ParseIP(h)
	return ip != nil && ip.IsLoopback()
}

func loopbackHostsEqual(a, b string) bool {
	a = strings.ToLower(strings.TrimSpace(a))
	b = strings.ToLower(strings.TrimSpace(b))
	if a == b {
		return true
	}
	// Treat IPv4 loopback literals as equivalent to each other; keep localhost distinct
	// from IP literals so registrations stay explicit (RFC 8252 prefers 127.0.0.1 over localhost).
	ipa, ipb := net.ParseIP(a), net.ParseIP(b)
	if ipa != nil && ipb != nil && ipa.IsLoopback() && ipb.IsLoopback() && ipa.To4() != nil && ipb.To4() != nil {
		return true
	}
	if ipa != nil && ipb != nil && ipa.IsLoopback() && ipb.IsLoopback() && ipa.To4() == nil && ipb.To4() == nil {
		return true
	}
	return false
}
