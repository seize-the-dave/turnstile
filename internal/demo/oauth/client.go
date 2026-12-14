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

// Client calls the authorization server from the demo process.
type Client struct {
	HTTP     *http.Client
	ClientID string
	Secret   string
	Metadata *Metadata
}

// TokenResponse is a successful token endpoint JSON body.
type TokenResponse struct {
	AccessToken      string `json:"access_token"`
	TokenType        string `json:"token_type"`
	ExpiresIn        int64  `json:"expires_in"`
	RefreshToken     string `json:"refresh_token"`
	Scope            string `json:"scope"`
	IDToken          string `json:"id_token"`
	IssuedTokenType  string `json:"issued_token_type"`
	Raw              map[string]any
}

// PostForm posts x-www-form-urlencoded to path relative to token endpoint base host logic.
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

// ExchangeAuthorizationCode exchanges a code at the token endpoint.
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

// Refresh exchanges a refresh token.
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

// ClientCredentials requests an access token with client_credentials.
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

// Revoke revokes a token (RFC 7009).
func (c *Client) Revoke(ctx context.Context, token, hint string) ([]byte, int, error) {
	form := url.Values{"token": {token}}
	if hint != "" {
		form.Set("token_type_hint", hint)
	}
	return c.PostForm(ctx, c.Metadata.RevocationEndpoint, form, true)
}

// Introspect introspects a token (RFC 7662). jwtAccept requests JWT introspection (RFC 9701).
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

// UserInfo calls OIDC userinfo.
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

// PushPAR pushes an authorization request (RFC 9126).
func (c *Client) PushPAR(ctx context.Context, params url.Values) ([]byte, int, error) {
	return c.PostForm(ctx, c.Metadata.PushedAuthorizationRequestEndpoint, params, true)
}

// DeviceAuthorization starts device flow.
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

// DeviceToken polls device_code grant.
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

// CIBAAuthorize starts CIBA backchannel authentication.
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

// CIBAToken polls CIBA grant.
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

// TokenExchange performs RFC 8693 token exchange.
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

// RegisterDCR performs dynamic client registration.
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