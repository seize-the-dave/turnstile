// Package oauth provides the authorization server HTTP client, OIDC/RFC 8414
// discovery loader, PKCE helpers, and authorize/logout URL builders used by
// the Turnstile demo playground.
//
// Standards implemented:
//   - RFC 6749: OAuth 2.0 Authorization Framework
//     (https://www.rfc-editor.org/rfc/rfc6749)
//   - RFC 7009: Token Revocation (https://www.rfc-editor.org/rfc/rfc7009)
//   - RFC 7517: JSON Web Key (JWK) (https://www.rfc-editor.org/rfc/rfc7517)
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
//   - RFC 9126: Pushed Authorization Requests (PAR)
//     (https://www.rfc-editor.org/rfc/rfc9126)
//   - RFC 9470: Step-Up Authentication Challenge Protocol
//     (https://www.rfc-editor.org/rfc/rfc9470)
//   - OpenID Connect Core 1.0, Discovery 1.0, RP-Initiated Logout 1.0, CIBA Core 1.0
//
// See AGENTS.md for playground client scope.
package oauth

import (
	"net/url"
	"strings"
)

// AuthorizeParams holds query or form parameters for an OAuth 2.0 / OIDC
// authorization request (RFC 6749 section 4.1.1,
// https://www.rfc-editor.org/rfc/rfc6749#section-4.1.1), including PKCE
// (RFC 7636), resource indicators (RFC 8707), step-up parameters (RFC 9470),
// and PAR request_uri (RFC 9126).
type AuthorizeParams struct {
	ClientID            string
	RedirectURI         string
	Scope               string
	State               string
	Nonce               string
	CodeChallenge       string
	CodeChallengeMethod string
	Resource            string
	ACRValues           string
	MaxAge              string
	RequestURI          string // PAR
}

// BuildAuthorizeURL constructs the authorization endpoint redirect URL for
// response_type=code per RFC 6749 section 4.1.1
// (https://www.rfc-editor.org/rfc/rfc6749#section-4.1.1). When p.RequestURI is
// set, only client_id, response_type, and request_uri are placed in the query
// per RFC 9126 section 4 (https://www.rfc-editor.org/rfc/rfc9126#section-4).
func BuildAuthorizeURL(authorizationEndpoint string, p AuthorizeParams) (string, error) {
	u, err := url.Parse(authorizationEndpoint)
	if err != nil {
		return "", err
	}
	q := u.Query()
	q.Set("response_type", "code")
	q.Set("client_id", p.ClientID)
	if p.RequestURI != "" {
		q.Set("request_uri", p.RequestURI)
	} else {
		if p.RedirectURI != "" {
			q.Set("redirect_uri", p.RedirectURI)
		}
		if p.Scope != "" {
			q.Set("scope", p.Scope)
		}
		if p.State != "" {
			q.Set("state", p.State)
		}
		if p.Nonce != "" {
			q.Set("nonce", p.Nonce)
		}
		if p.CodeChallenge != "" {
			q.Set("code_challenge", p.CodeChallenge)
			if p.CodeChallengeMethod != "" {
				q.Set("code_challenge_method", p.CodeChallengeMethod)
			}
		}
		if p.Resource != "" {
			q.Set("resource", p.Resource)
		}
		if p.ACRValues != "" {
			q.Set("acr_values", p.ACRValues)
		}
		if p.MaxAge != "" {
			q.Set("max_age", p.MaxAge)
		}
	}
	u.RawQuery = q.Encode()
	return u.String(), nil
}

// BuildPARForm encodes p as application/x-www-form-urlencoded parameters for
// POST /par per RFC 9126 section 2.1
// (https://www.rfc-editor.org/rfc/rfc9126#section-2.1).
func BuildPARForm(p AuthorizeParams) url.Values {
	v := url.Values{
		"response_type": {"code"},
		"client_id":     {p.ClientID},
	}
	if p.RedirectURI != "" {
		v.Set("redirect_uri", p.RedirectURI)
	}
	if p.Scope != "" {
		v.Set("scope", p.Scope)
	}
	if p.State != "" {
		v.Set("state", p.State)
	}
	if p.Nonce != "" {
		v.Set("nonce", p.Nonce)
	}
	if p.CodeChallenge != "" {
		v.Set("code_challenge", p.CodeChallenge)
		if p.CodeChallengeMethod != "" {
			v.Set("code_challenge_method", p.CodeChallengeMethod)
		}
	}
	if p.Resource != "" {
		v.Set("resource", p.Resource)
	}
	if p.ACRValues != "" {
		v.Set("acr_values", p.ACRValues)
	}
	if p.MaxAge != "" {
		v.Set("max_age", p.MaxAge)
	}
	return v
}

// LogoutURL builds an OpenID Connect RP-Initiated Logout 1.0 URL
// (https://openid.net/specs/openid-connect-rpinitiated-1_0.html#RPLogout)
// targeting endSessionEndpoint with optional id_token_hint,
// post_logout_redirect_uri, and state parameters. Returns "" if
// endSessionEndpoint is empty or invalid.
func LogoutURL(endSessionEndpoint, idTokenHint, postLogoutRedirect, state string) string {
	if endSessionEndpoint == "" {
		return ""
	}
	u, err := url.Parse(endSessionEndpoint)
	if err != nil {
		return ""
	}
	q := u.Query()
	if idTokenHint != "" {
		q.Set("id_token_hint", idTokenHint)
	}
	if postLogoutRedirect != "" {
		q.Set("post_logout_redirect_uri", postLogoutRedirect)
	}
	if state != "" {
		q.Set("state", state)
	}
	u.RawQuery = q.Encode()
	return u.String()
}

// AudienceContains reports whether aud contains an exact match for want per
// RFC 7519 section 4.1.3 (https://www.rfc-editor.org/rfc/rfc7519#section-4.1.3)
// and RFC 8707 resource audience validation.
func AudienceContains(aud []string, want string) bool {
	want = strings.TrimSpace(want)
	for _, a := range aud {
		if a == want {
			return true
		}
	}
	return false
}
