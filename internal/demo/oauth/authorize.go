package oauth

import (
	"net/url"
	"strings"
)

// AuthorizeParams builds query parameters for the authorization endpoint.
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

// BuildAuthorizeURL returns the full authorize URL.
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

// BuildPARForm returns form values for PAR that mirror authorize params.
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

// LogoutURL builds an RP-initiated logout URL when end_session_endpoint is known.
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

// AudienceContains reports whether aud list includes want (exact).
func AudienceContains(aud []string, want string) bool {
	want = strings.TrimSpace(want)
	for _, a := range aud {
		if a == want {
			return true
		}
	}
	return false
}