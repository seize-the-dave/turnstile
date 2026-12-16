package oauth2

import (
	"fmt"
	"net"
	"net/url"
	"strings"
)

// ValidateRegisteredRedirectURI validates a redirect_uri at client registration
// time against RFC 6749 section 3.1.2, RFC 8252 section 7 (native apps), and
// RFC 10017 (web apps, see ARCHITECTURE.md).
//
// RFC 6749 section 3.1.2 (https://www.rfc-editor.org/rfc/rfc6749#section-3.1.2):
//
//	"The redirection endpoint URI MUST be an absolute URI as defined by
//	[RFC3986] Section 4.3."
//	"The endpoint URI MUST NOT include a fragment component."
//
// When appType is empty, only the absolute-URI and no-fragment rules apply
// (backward compatibility). When appType is ApplicationTypeNative (RFC 8252),
// only reverse-DNS private-use schemes, loopback HTTP, or claimed HTTPS URIs
// are accepted. When appType is ApplicationTypeWeb, HTTPS is required except
// loopback HTTP for local development.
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
		// RFC 8252 section 7.1 and section 8.4 (https://www.rfc-editor.org/rfc/rfc8252#section-8.4):
		//
		//	"At a minimum, any private-use URI scheme that doesn't contain a
		//	period character (\".\") SHOULD be rejected."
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

// AllowsRedirectURI reports whether redirectURI matches a registered redirect
// URI for c.
//
// Security rule: exact string matching is required with no wildcards
// (RFC 6749 section 3.1.2.3; RFC 9700, see ARCHITECTURE.md), with the sole
// exception of RFC 8252 section 7.3 loopback IP redirects where any ephemeral
// port is permitted when scheme, loopback host, path, and query match.
//
// RFC 8252 section 7.3 (https://www.rfc-editor.org/rfc/rfc8252#section-7.3):
//
//	"The authorization server MUST allow any port to be specified at the time
//	of the request for loopback IP redirect URIs, to accommodate clients that
//	obtain an available ephemeral port from the operating system at the time
//	of the request."
func (c *Client) AllowsRedirectURI(redirectURI string) bool {
	if c == nil {
		return false
	}
	// Exact string match (RFC 9700) plus RFC 8252 section 7.3 loopback any-port exception.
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

// AllowsPostLogoutRedirectURI reports whether uri matches a registered
// post_logout_redirect_uri for c (OpenID Connect RP-Initiated Logout 1.0
// section 2, https://openid.net/specs/openid-connect-rpinitiated-1_0.html#RPLogout).
// Uses the same exact-match plus RFC 8252 section 7.3 loopback any-port rule
// as AllowsRedirectURI.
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
