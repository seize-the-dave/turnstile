package oauth

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

// Metadata holds the subset of OpenID Connect Discovery 1.0
// (https://openid.net/specs/openid-connect-discovery-1_0.html#ProviderMetadata)
// and RFC 8414 section 2 (https://www.rfc-editor.org/rfc/rfc8414#section-2)
// authorization server metadata consumed by the demo playground.
type Metadata struct {
	Issuer                             string   `json:"issuer"`
	AuthorizationEndpoint              string   `json:"authorization_endpoint"`
	TokenEndpoint                      string   `json:"token_endpoint"`
	JWKSURI                            string   `json:"jwks_uri"`
	RevocationEndpoint                 string   `json:"revocation_endpoint"`
	IntrospectionEndpoint              string   `json:"introspection_endpoint"`
	DeviceAuthorizationEndpoint        string   `json:"device_authorization_endpoint"`
	BackchannelAuthenticationEndpoint  string   `json:"backchannel_authentication_endpoint"`
	PushedAuthorizationRequestEndpoint string   `json:"pushed_authorization_request_endpoint"`
	RegistrationEndpoint               string   `json:"registration_endpoint"`
	EndSessionEndpoint                 string   `json:"end_session_endpoint"`
	CheckSessionIframe                 string   `json:"check_session_iframe"`
	FrontChannelLogoutSupported        bool     `json:"frontchannel_logout_supported"`
	FrontChannelLogoutSessionSupported bool     `json:"frontchannel_logout_session_supported"`
	BackChannelLogoutSupported         bool     `json:"backchannel_logout_supported"`
	BackChannelLogoutSessionSupported  bool     `json:"backchannel_logout_session_supported"`
	UserInfoEndpoint                   string   `json:"userinfo_endpoint"`
	GrantTypesSupported                []string `json:"grant_types_supported"`
	ScopesSupported                    []string `json:"scopes_supported"`
	ACRValuesSupported                 []string `json:"acr_values_supported"`
	ProtectedResources                 []string `json:"protected_resources"`
}

// FetchOpenIDConfiguration fetches and decodes
// <issuer>/.well-known/openid-configuration per OpenID Connect Discovery 1.0
// section 4 (https://openid.net/specs/openid-connect-discovery-1_0.html#ProviderConfig).
func FetchOpenIDConfiguration(ctx context.Context, issuer string, client *http.Client) (*Metadata, error) {
	base := strings.TrimRight(issuer, "/")
	u := base + "/.well-known/openid-configuration"
	return fetchMetadata(ctx, u, client)
}

func fetchMetadata(ctx context.Context, url string, client *http.Client) (*Metadata, error) {
	if client == nil {
		client = http.DefaultClient
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("discovery %s: status %d body %s", url, resp.StatusCode, body)
	}
	var meta Metadata
	if err := json.Unmarshal(body, &meta); err != nil {
		return nil, err
	}
	return &meta, nil
}

// FetchJWKSRaw fetches the raw RFC 7517 JSON Web Key Set document
// (https://www.rfc-editor.org/rfc/rfc7517#section-5) from jwksURI, capping the
// response body at 1 MiB.
func FetchJWKSRaw(ctx context.Context, jwksURI string, client *http.Client) ([]byte, error) {
	if client == nil {
		client = http.DefaultClient
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, jwksURI, nil)
	if err != nil {
		return nil, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("jwks: status %d", resp.StatusCode)
	}
	return body, nil
}

// HTTPTrace captures a single outbound authorization-server HTTP exchange
// (with sensitive headers redacted) for display in the playground UI inspector.
type HTTPTrace struct {
	Method     string            `json:"method"`
	URL        string            `json:"url"`
	Status     int               `json:"status"`
	RequestHdr map[string]string `json:"request_headers,omitempty"`
	Body       string            `json:"body,omitempty"`
	Response   string            `json:"response,omitempty"`
	Duration   string            `json:"duration,omitempty"`
}

// TracedRoundTripper wraps an [http.RoundTripper] to record the most recent
// outbound HTTP exchange in Last, passing request headers through Redact so
// client secrets are never leaked to the browser UI.
type TracedRoundTripper struct {
	Base   http.RoundTripper
	Last   *HTTPTrace
	Redact func(key, value string) string
}

// RoundTrip implements [http.RoundTripper], executing req against Base (or
// [http.DefaultTransport]), capturing up to 64 KiB of the response body for
// UI inspection, and re-buffering the response body for the caller.
func (t *TracedRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	base := t.Base
	if base == nil {
		base = http.DefaultTransport
	}
	start := time.Now()
	resp, err := base.RoundTrip(req)
	trace := &HTTPTrace{
		Method: req.Method,
		URL:    req.URL.String(),
	}
	if req.Body != nil {
		trace.Body = "(form body)"
	}
	if req.Header != nil {
		trace.RequestHdr = map[string]string{}
		for k, v := range req.Header {
			if len(v) == 0 {
				continue
			}
			val := v[0]
			if t.Redact != nil {
				val = t.Redact(k, val)
			}
			trace.RequestHdr[k] = val
		}
	}
	if resp != nil {
		trace.Status = resp.StatusCode
		if resp.Body != nil {
			b, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
			_ = resp.Body.Close()
			trace.Response = string(b)
			resp.Body = io.NopCloser(strings.NewReader(string(b)))
		}
	}
	trace.Duration = time.Since(start).String()
	t.Last = trace
	return resp, err
}
