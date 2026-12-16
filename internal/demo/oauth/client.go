package oauth

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
)

// Client is an HTTP client used by the demo playground to invoke OAuth 2.0 and
// OpenID Connect endpoints discovered in [Metadata].
type Client struct {
	HTTP     *http.Client
	ClientID string
	Secret   string
	Metadata *Metadata
}

// TokenResponse represents a successful JSON response from the OAuth 2.0 token
// endpoint per RFC 6749 section 5.1
// (https://www.rfc-editor.org/rfc/rfc6749#section-5.1), extended with
// id_token (OpenID Connect Core 1.0) and issued_token_type (RFC 8693). Raw
// preserves the full unmarshaled JSON object for playground inspection.
type TokenResponse struct {
	AccessToken     string `json:"access_token"`
	TokenType       string `json:"token_type"`
	ExpiresIn       int64  `json:"expires_in"`
	RefreshToken    string `json:"refresh_token"`
	Scope           string `json:"scope"`
	IDToken         string `json:"id_token"`
	IssuedTokenType string `json:"issued_token_type"`
	Raw             map[string]any
}

// PostForm sends an application/x-www-form-urlencoded HTTP POST request to
// endpoint, attaching HTTP Basic client authentication (RFC 6749 section 2.3.1,
// https://www.rfc-editor.org/rfc/rfc6749#section-2.3.1) when useClientAuth is
// true and c.Secret is non-empty. Response bodies are capped at 1 MiB.
func (c *Client) PostForm(ctx context.Context, endpoint string, form url.Values, useClientAuth bool) ([]byte, int, error) {
	if c.HTTP == nil {
		c.HTTP = http.DefaultClient
	}
	body := form.Encode()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, strings.NewReader(body))
	if err != nil {
		return nil, 0, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	if useClientAuth && c.Secret != "" {
		req.SetBasicAuth(c.ClientID, c.Secret)
	}
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return nil, 0, err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	return b, resp.StatusCode, err
}

// ExchangeAuthorizationCode exchanges an authorization code at the token
// endpoint per RFC 6749 section 4.1.3
// (https://www.rfc-editor.org/rfc/rfc6749#section-4.1.3), optionally including
// a PKCE code_verifier (RFC 7636 section 4.5,
// https://www.rfc-editor.org/rfc/rfc7636#section-4.5) and RFC 8707 resource
// indicator (https://www.rfc-editor.org/rfc/rfc8707#section-2).
func (c *Client) ExchangeAuthorizationCode(ctx context.Context, redirectURI, code, verifier, resource string) (*TokenResponse, []byte, int, error) {
	form := url.Values{
		"grant_type":   {"authorization_code"},
		"code":         {code},
		"redirect_uri": {redirectURI},
	}
	if verifier != "" {
		form.Set("code_verifier", verifier)
	}
	if resource != "" {
		form.Set("resource", resource)
	}
	b, status, err := c.PostForm(ctx, c.Metadata.TokenEndpoint, form, true)
	if err != nil {
		return nil, b, status, err
	}
	if status != http.StatusOK {
		return nil, b, status, fmt.Errorf("token: status %d", status)
	}
	tr, err := parseTokenResponse(b)
	return tr, b, status, err
}

// Refresh exchanges refreshToken for a new token set per RFC 6749 section 6
// (https://www.rfc-editor.org/rfc/rfc6749#section-6), optionally scoped to an
// RFC 8707 resource indicator.
func (c *Client) Refresh(ctx context.Context, refreshToken, resource string) (*TokenResponse, []byte, int, error) {
	form := url.Values{
		"grant_type":    {"refresh_token"},
		"refresh_token": {refreshToken},
	}
	if resource != "" {
		form.Set("resource", resource)
	}
	b, status, err := c.PostForm(ctx, c.Metadata.TokenEndpoint, form, true)
	if err != nil {
		return nil, b, status, err
	}
	if status != http.StatusOK {
		return nil, b, status, fmt.Errorf("refresh: status %d", status)
	}
	tr, err := parseTokenResponse(b)
	return tr, b, status, err
}

// ClientCredentials requests an access token using the client_credentials
// grant per RFC 6749 section 4.4
// (https://www.rfc-editor.org/rfc/rfc6749#section-4.4).
func (c *Client) ClientCredentials(ctx context.Context, scope, resource string) (*TokenResponse, []byte, int, error) {
	form := url.Values{"grant_type": {"client_credentials"}}
	if scope != "" {
		form.Set("scope", scope)
	}
	if resource != "" {
		form.Set("resource", resource)
	}
	b, status, err := c.PostForm(ctx, c.Metadata.TokenEndpoint, form, true)
	if err != nil {
		return nil, b, status, err
	}
	if status != http.StatusOK {
		return nil, b, status, fmt.Errorf("client_credentials: status %d", status)
	}
	tr, err := parseTokenResponse(b)
	return tr, b, status, err
}

// Revoke revokes token at the revocation endpoint per RFC 7009 section 2.1
// (https://www.rfc-editor.org/rfc/rfc7009#section-2.1).
func (c *Client) Revoke(ctx context.Context, token, hint string) ([]byte, int, error) {
	form := url.Values{"token": {token}}
	if hint != "" {
		form.Set("token_type_hint", hint)
	}
	return c.PostForm(ctx, c.Metadata.RevocationEndpoint, form, true)
}

// Introspect introspects token at the introspection endpoint per RFC 7662
// section 2.1 (https://www.rfc-editor.org/rfc/rfc7662#section-2.1). When
// jwtAccept is true, it sends Accept: application/token-introspection+jwt to
// request a signed JWT introspection response per RFC 9701 section 4
// (https://www.rfc-editor.org/rfc/rfc9701#section-4).
func (c *Client) Introspect(ctx context.Context, token string, jwtAccept bool) ([]byte, int, error) {
	form := url.Values{"token": {token}}
	reqBody := form.Encode()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.Metadata.IntrospectionEndpoint, strings.NewReader(reqBody))
	if err != nil {
		return nil, 0, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if jwtAccept {
		req.Header.Set("Accept", "application/token-introspection+jwt")
	} else {
		req.Header.Set("Accept", "application/json")
	}
	req.SetBasicAuth(c.ClientID, c.Secret)
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return nil, 0, err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	return b, resp.StatusCode, err
}

// UserInfo calls the OpenID Connect UserInfo endpoint with a Bearer access
// token per OpenID Connect Core 1.0 section 5.3.1
// (https://openid.net/specs/openid-connect-core-1_0.html#UserInfoRequest) and
// RFC 6750 section 2.1 (https://www.rfc-editor.org/rfc/rfc6750#section-2.1).
func (c *Client) UserInfo(ctx context.Context, accessToken string) ([]byte, int, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.Metadata.UserInfoEndpoint, nil)
	if err != nil {
		return nil, 0, err
	}
	req.Header.Set("Authorization", "Bearer "+accessToken)
	req.Header.Set("Accept", "application/json")
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return nil, 0, err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	return b, resp.StatusCode, err
}

// PushPAR submits a Pushed Authorization Request to the PAR endpoint per
// RFC 9126 section 2.1 (https://www.rfc-editor.org/rfc/rfc9126#section-2.1).
func (c *Client) PushPAR(ctx context.Context, params url.Values) ([]byte, int, error) {
	return c.PostForm(ctx, c.Metadata.PushedAuthorizationRequestEndpoint, params, true)
}

// DeviceAuthorization initiates the OAuth 2.0 Device Authorization Grant per
// RFC 8628 section 3.1 (https://www.rfc-editor.org/rfc/rfc8628#section-3.1) as
// a public client identified by clientID.
func (c *Client) DeviceAuthorization(ctx context.Context, clientID, scope, resource string) ([]byte, int, error) {
	form := url.Values{"client_id": {clientID}}
	if scope != "" {
		form.Set("scope", scope)
	}
	if resource != "" {
		form.Set("resource", resource)
	}
	ep := c.Metadata.DeviceAuthorizationEndpoint
	client := &Client{HTTP: c.HTTP, ClientID: clientID}
	return client.PostForm(ctx, ep, form, false)
}

// DeviceToken polls the token endpoint using the RFC 8628 section 3.4
// device_code grant (https://www.rfc-editor.org/rfc/rfc8628#section-3.4).
func (c *Client) DeviceToken(ctx context.Context, clientID, deviceCode string) (*TokenResponse, []byte, int, error) {
	form := url.Values{
		"grant_type":  {"urn:ietf:params:oauth:grant-type:device_code"},
		"device_code": {deviceCode},
		"client_id":   {clientID},
	}
	cl := &Client{HTTP: c.HTTP, ClientID: clientID}
	b, status, err := cl.PostForm(ctx, c.Metadata.TokenEndpoint, form, false)
	if err != nil {
		return nil, b, status, err
	}
	if status != http.StatusOK {
		return nil, b, status, fmt.Errorf("device token: status %d", status)
	}
	tr, err := parseTokenResponse(b)
	return tr, b, status, err
}

// CIBAAuthorize initiates backchannel authentication per OpenID Connect CIBA
// Core 1.0 section 7.1
// (https://openid.net/specs/openid-client-initiated-backchannel-authentication-core-1_0.html#rfc.section.7.1).
func (c *Client) CIBAAuthorize(ctx context.Context, clientID, secret, loginHint, scope, resource string) ([]byte, int, error) {
	form := url.Values{
		"client_id":  {clientID},
		"login_hint": {loginHint},
	}
	if scope != "" {
		form.Set("scope", scope)
	}
	if resource != "" {
		form.Set("resource", resource)
	}
	cl := &Client{HTTP: c.HTTP, ClientID: clientID, Secret: secret}
	return cl.PostForm(ctx, c.Metadata.BackchannelAuthenticationEndpoint, form, true)
}

// CIBAToken polls the token endpoint using the OpenID Connect CIBA Core 1.0
// section 10.1 poll grant
// (https://openid.net/specs/openid-client-initiated-backchannel-authentication-core-1_0.html#rfc.section.10.1).
func (c *Client) CIBAToken(ctx context.Context, clientID, secret, authReqID string) (*TokenResponse, []byte, int, error) {
	form := url.Values{
		"grant_type":    {"urn:openid:params:grant-type:ciba"},
		"auth_req_id":   {authReqID},
		"client_id":     {clientID},
		"client_secret": {secret},
	}
	cl := &Client{HTTP: c.HTTP, ClientID: clientID, Secret: secret}
	b, status, err := cl.PostForm(ctx, c.Metadata.TokenEndpoint, form, true)
	if err != nil {
		return nil, b, status, err
	}
	if status != http.StatusOK {
		return nil, b, status, fmt.Errorf("ciba token: status %d", status)
	}
	tr, err := parseTokenResponse(b)
	return tr, b, status, err
}

// TokenExchange exchanges subjectToken for a new access token per RFC 8693
// section 2.1 (https://www.rfc-editor.org/rfc/rfc8693#section-2.1).
func (c *Client) TokenExchange(ctx context.Context, subjectToken, subjectType, scope, resource string) (*TokenResponse, []byte, int, error) {
	form := url.Values{
		"grant_type":           {"urn:ietf:params:oauth:grant-type:token-exchange"},
		"subject_token":        {subjectToken},
		"subject_token_type":   {subjectType},
		"requested_token_type": {"urn:ietf:params:oauth:token-type:access_token"},
	}
	if scope != "" {
		form.Set("scope", scope)
	}
	if resource != "" {
		form.Set("resource", resource)
	}
	b, status, err := c.PostForm(ctx, c.Metadata.TokenEndpoint, form, true)
	if err != nil {
		return nil, b, status, err
	}
	if status != http.StatusOK {
		return nil, b, status, fmt.Errorf("token exchange: status %d", status)
	}
	tr, err := parseTokenResponse(b)
	return tr, b, status, err
}

// RegisterDCR submits a JSON client metadata payload to the dynamic client
// registration endpoint per RFC 7591 section 3.1
// (https://www.rfc-editor.org/rfc/rfc7591#section-3.1), attaching an optional
// Bearer initial access token (RFC 7591 section 3.1.1).
func (c *Client) RegisterDCR(ctx context.Context, payload []byte, initialAccessToken string) ([]byte, int, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.Metadata.RegistrationEndpoint, strings.NewReader(string(payload)))
	if err != nil {
		return nil, 0, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	if initialAccessToken != "" {
		req.Header.Set("Authorization", "Bearer "+initialAccessToken)
	}
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return nil, 0, err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	return b, resp.StatusCode, err
}

func parseTokenResponse(b []byte) (*TokenResponse, error) {
	var raw map[string]any
	if err := json.Unmarshal(b, &raw); err != nil {
		return nil, err
	}
	tr := &TokenResponse{Raw: raw}
	if v, ok := raw["access_token"].(string); ok {
		tr.AccessToken = v
	}
	if v, ok := raw["token_type"].(string); ok {
		tr.TokenType = v
	}
	if v, ok := raw["refresh_token"].(string); ok {
		tr.RefreshToken = v
	}
	if v, ok := raw["scope"].(string); ok {
		tr.Scope = v
	}
	if v, ok := raw["id_token"].(string); ok {
		tr.IDToken = v
	}
	if v, ok := raw["issued_token_type"].(string); ok {
		tr.IssuedTokenType = v
	}
	switch exp := raw["expires_in"].(type) {
	case float64:
		tr.ExpiresIn = int64(exp)
	case int64:
		tr.ExpiresIn = exp
	}
	return tr, nil
}
