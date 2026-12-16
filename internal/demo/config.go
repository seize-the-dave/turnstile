// Package demo implements the Turnstile OAuth 2.0 / OpenID Connect playground
// server, combining a browser-facing OAuth/OIDC client with a bundled
// protected resource server on a single Go HTTP server (default :9000).
//
// Standards exercised by this package:
//   - RFC 6749: OAuth 2.0 Authorization Framework
//     (https://www.rfc-editor.org/rfc/rfc6749)
//   - RFC 6750: Bearer Token Usage (https://www.rfc-editor.org/rfc/rfc6750)
//   - RFC 7009: Token Revocation (https://www.rfc-editor.org/rfc/rfc7009)
//   - RFC 7591: Dynamic Client Registration
//     (https://www.rfc-editor.org/rfc/rfc7591)
//   - RFC 7636: PKCE (https://www.rfc-editor.org/rfc/rfc7636)
//   - RFC 7662 / RFC 9701: Token Introspection & JWT Introspection Response
//     (https://www.rfc-editor.org/rfc/rfc7662, https://www.rfc-editor.org/rfc/rfc9701)
//   - RFC 8414: Authorization Server Metadata
//     (https://www.rfc-editor.org/rfc/rfc8414)
//   - RFC 8628: Device Authorization Grant
//     (https://www.rfc-editor.org/rfc/rfc8628)
//   - RFC 8693: Token Exchange (https://www.rfc-editor.org/rfc/rfc8693)
//   - RFC 8707: Resource Indicators (https://www.rfc-editor.org/rfc/rfc8707)
//   - RFC 9068: JWT Profile for OAuth 2.0 Access Tokens
//     (https://www.rfc-editor.org/rfc/rfc9068)
//   - RFC 9126: Pushed Authorization Requests (PAR)
//     (https://www.rfc-editor.org/rfc/rfc9126)
//   - RFC 9470: Step-Up Authentication Challenge Protocol
//     (https://www.rfc-editor.org/rfc/rfc9470)
//   - RFC 9728: Protected Resource Metadata
//     (https://www.rfc-editor.org/rfc/rfc9728)
//   - OpenID Connect Core 1.0, Discovery 1.0, RP-Initiated & Front-Channel Logout, CIBA
//   - See AGENTS.md and ARCHITECTURE.md for playground defaults and layout.
package demo

import (
	"net/url"
	"strings"
)

// Config holds startup settings for the Turnstile OAuth playground client and
// its bundled protected resource server (see AGENTS.md "Config sync").
type Config struct {
	ListenAddr         string
	Issuer             string
	ClientID           string
	ClientSecret       string
	RedirectURI        string
	PostLogoutRedirect string
	Resource           string
	PublicBaseURL      string
	DeviceClientID     string
	CIBAClientID       string
	CIBAClientSecret   string
}

// DefaultConfig returns playground defaults aligned with
// configs/clients.example.json and configs/issuers.example.json: port 9000,
// issuer http://localhost:8080, demo-client, and RFC 8707 resource
// https://api.example.com (see AGENTS.md "Config sync").
func DefaultConfig() Config {
	return Config{
		ListenAddr:         ":9000",
		Issuer:             "http://localhost:8080",
		ClientID:           "demo-client",
		ClientSecret:       "demo-secret",
		RedirectURI:        "http://localhost:9000/callback",
		PostLogoutRedirect: "http://localhost:9000/logout",
		Resource:           "https://api.example.com",
		PublicBaseURL:      "http://localhost:9000",
		DeviceClientID:     "tv-device",
		CIBAClientID:       "ciba-client",
		CIBAClientSecret:   "ciba-secret",
	}
}

// Normalize trims trailing slashes and whitespace from Issuer, Resource, and
// PublicBaseURL and verifies that each parses as a valid URL per RFC 3986
// (https://www.rfc-editor.org/rfc/rfc3986).
func (c *Config) Normalize() error {
	c.Issuer = strings.TrimRight(strings.TrimSpace(c.Issuer), "/")
	c.Resource = strings.TrimSpace(c.Resource)
	c.PublicBaseURL = strings.TrimRight(strings.TrimSpace(c.PublicBaseURL), "/")
	if _, err := url.Parse(c.Issuer); err != nil {
		return err
	}
	if _, err := url.Parse(c.Resource); err != nil {
		return err
	}
	if _, err := url.Parse(c.PublicBaseURL); err != nil {
		return err
	}
	return nil
}
