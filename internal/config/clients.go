// Package config loads and validates authorization server configuration files
// for multi-issuer routing, static OAuth 2.0 clients, and JWA signing keys.
//
// Standards enforced during configuration loading:
//   - RFC 6749 section 2 (https://www.rfc-editor.org/rfc/rfc6749#section-2):
//     client types, grant types, scopes, and redirect URIs
//   - RFC 7517 / RFC 7518 (https://www.rfc-editor.org/rfc/rfc7517,
//     https://www.rfc-editor.org/rfc/rfc7518): JWK/JWA key-algorithm matching
//   - RFC 7591 section 3.1.1 (https://www.rfc-editor.org/rfc/rfc7591#section-3.1.1):
//     open vs. initial-access-token dynamic client registration policy
//   - RFC 8252 (https://www.rfc-editor.org/rfc/rfc8252): native apps must be
//     public clients with validated loopback/private-use/claimed-HTTPS redirects
//   - RFC 8705 (https://www.rfc-editor.org/rfc/rfc8705): mTLS client auth
//     metadata and certificate-bound access tokens
//   - RFC 9068 (https://www.rfc-editor.org/rfc/rfc9068): JWT access token format
//   - RFC 9396 (https://www.rfc-editor.org/rfc/rfc9396): RAR detail types
//   - RFC 8176 (https://www.rfc-editor.org/rfc/rfc8176): required_amr policy
//   - OpenID Connect Front-Channel Logout 1.0 & CIBA Core 1.0
//   - See ARCHITECTURE.md "Multi-issuer (hostname routing)" and "Extension points".
package config

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"

	"go-auth/internal/oauth2"
	"go-auth/internal/store/memory"
)

// ClientsFile is the on-disk JSON schema for static OAuth 2.0 client
// registrations loaded by [LoadClientStore] (see configs/clients.example.json).
type ClientsFile struct {
	Clients []ClientEntry `json:"clients"`
}

// ClientEntry represents a single OAuth 2.0 / OIDC client entry in a static
// clients or issuers configuration file. Fields map to RFC 6749 section 2
// (https://www.rfc-editor.org/rfc/rfc6749#section-2), RFC 8252
// (https://www.rfc-editor.org/rfc/rfc8252), RFC 8705
// (https://www.rfc-editor.org/rfc/rfc8705), RFC 9068
// (https://www.rfc-editor.org/rfc/rfc9068), RFC 9396
// (https://www.rfc-editor.org/rfc/rfc9396), RFC 8176
// (https://www.rfc-editor.org/rfc/rfc8176), and OpenID Connect Logout/CIBA
// metadata. Plaintext ClientSecret values are hashed with SHA-256 on load so
// secrets are never retained in plaintext in memory (ARCHITECTURE.md).
type ClientEntry struct {
	ClientID                          string   `json:"client_id"`
	ClientSecret                      string   `json:"client_secret,omitempty"`
	Type                              string   `json:"type"`
	ApplicationType                   string   `json:"application_type,omitempty"` // native | web (RFC 8252 / RFC 10017)
	RedirectURIs                      []string `json:"redirect_uris"`
	PostLogoutRedirectURIs            []string `json:"post_logout_redirect_uris,omitempty"`
	FrontChannelLogoutURI             string   `json:"frontchannel_logout_uri,omitempty"`
	FrontChannelLogoutSessionRequired bool     `json:"frontchannel_logout_session_required,omitempty"`
	BackChannelLogoutURI              string   `json:"backchannel_logout_uri,omitempty"`
	BackChannelLogoutSessionRequired  bool     `json:"backchannel_logout_session_required,omitempty"`
	GrantTypes                        []string `json:"grant_types"`
	Scopes                            []string `json:"scopes"`
	ScopesString                      string   `json:"scopes_string,omitempty"` // alternative: space-delimited
	AccessTokenFormat                 string   `json:"access_token_format,omitempty"`
	AccessTokenAudiences              []string `json:"access_token_audiences,omitempty"`
	Resources                         []string `json:"resources,omitempty"`
	TokenEndpointAuthMethod           string   `json:"token_endpoint_auth_method,omitempty"`
	TLSClientAuthSubjectDN            string   `json:"tls_client_auth_subject_dn,omitempty"`
	TLSClientAuthSANDNS               string   `json:"tls_client_auth_san_dns,omitempty"`
	TLSClientAuthSANURI               string   `json:"tls_client_auth_san_uri,omitempty"`
	TLSClientAuthSANIP                string   `json:"tls_client_auth_san_ip,omitempty"`
	TLSClientAuthSANEmail             string   `json:"tls_client_auth_san_email,omitempty"`
	TLSClientCertificateThumbprints   []string `json:"tls_client_certificate_thumbprints,omitempty"`
	TLSCertificateBoundAccessTokens   bool     `json:"tls_client_certificate_bound_access_tokens,omitempty"`
	AuthorizationDetailTypes          []string `json:"authorization_details_types,omitempty"`
	RequiredAMR                       []string `json:"required_amr,omitempty"`
	BackchannelTokenDeliveryMode      string   `json:"backchannel_token_delivery_mode,omitempty"` // poll | ping | push
	BackchannelUserCode               bool     `json:"backchannel_user_code,omitempty"`
	FAPICIBA                          bool     `json:"fapi_ciba,omitempty"`
}

// LoadClientStore reads and validates a JSON [ClientsFile] from path and
// returns a populated in-memory [*memory.ClientStore]. Returns an error if the
// file cannot be read, contains no clients, has duplicate client_id values, or
// violates client metadata invariants (such as RFC 8252 native-client rules).
func LoadClientStore(path string) (*memory.ClientStore, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read clients file: %w", err)
	}
	var file ClientsFile
	if err := json.Unmarshal(b, &file); err != nil {
		return nil, fmt.Errorf("parse clients file: %w", err)
	}
	if len(file.Clients) == 0 {
		return nil, fmt.Errorf("clients file: at least one client is required")
	}
	return BuildClientStore(file.Clients, "clients")
}

// BuildClientStore validates and registers entries into a new in-memory
// [*memory.ClientStore], prefixing any validation errors with label. Duplicate
// client_id values are rejected to prevent ambiguous client authentication.
func BuildClientStore(entries []ClientEntry, label string) (*memory.ClientStore, error) {
	if len(entries) == 0 {
		return nil, fmt.Errorf("%s: at least one client is required", label)
	}
	store := memory.NewClientStore()
	seen := make(map[string]struct{}, len(entries))
	for i, entry := range entries {
		client, err := entry.toClient()
		if err != nil {
			return nil, fmt.Errorf("%s[%d]: %w", label, i, err)
		}
		if _, dup := seen[client.ID]; dup {
			return nil, fmt.Errorf("%s[%d]: duplicate client_id %q", label, i, client.ID)
		}
		seen[client.ID] = struct{}{}
		store.Register(client)
	}
	return store, nil
}

func (e *ClientEntry) toClient() (*oauth2.Client, error) {
	if e.ClientID == "" {
		return nil, fmt.Errorf("client_id is required")
	}
	ctype, err := parseClientType(e.Type)
	if err != nil {
		return nil, err
	}
	appType, err := parseApplicationType(e.ApplicationType)
	if err != nil {
		return nil, err
	}
	if appType == oauth2.ApplicationTypeNative && ctype != oauth2.ClientPublic {
		return nil, fmt.Errorf("application_type native requires type public (RFC 8252)")
	}
	grants, err := parseGrantTypes(e.GrantTypes)
	if err != nil {
		return nil, err
	}
	scope := parseScopes(e.Scopes, e.ScopesString)
	if len(scope) == 0 {
		return nil, fmt.Errorf("scopes are required")
	}
	if grants.has(oauth2.GrantAuthorizationCode) && len(e.RedirectURIs) == 0 {
		return nil, fmt.Errorf("redirect_uris required for authorization_code grant")
	}
	for i, uri := range e.RedirectURIs {
		if err := oauth2.ValidateRegisteredRedirectURI(uri, appType); err != nil {
			return nil, fmt.Errorf("redirect_uris[%d]: %w", i, err)
		}
	}
	for i, uri := range e.PostLogoutRedirectURIs {
		if err := oauth2.ValidateRegisteredRedirectURI(uri, appType); err != nil {
			return nil, fmt.Errorf("post_logout_redirect_uris[%d]: %w", i, err)
		}
	}
	frontChannelURI := strings.TrimSpace(e.FrontChannelLogoutURI)
	if frontChannelURI != "" {
		if err := oauth2.ValidateFrontChannelLogoutURI(frontChannelURI, e.RedirectURIs, ctype); err != nil {
			return nil, fmt.Errorf("frontchannel_logout_uri: %w", err)
		}
	}
	backChannelURI := strings.TrimSpace(e.BackChannelLogoutURI)
	if backChannelURI != "" {
		if err := oauth2.ValidateBackChannelLogoutURI(backChannelURI); err != nil {
			return nil, fmt.Errorf("backchannel_logout_uri: %w", err)
		}
	}
	authMethod := strings.TrimSpace(e.TokenEndpointAuthMethod)
	mtlsAuth := authMethod == oauth2.ClientAuthTLSClientAuth || authMethod == oauth2.ClientAuthSelfSignedTLSClientAuth
	var secretHash []byte
	switch ctype {
	case oauth2.ClientConfidential:
		if mtlsAuth {
			if e.ClientSecret != "" {
				return nil, fmt.Errorf("mTLS clients must not have client_secret")
			}
		} else if e.ClientSecret == "" {
			return nil, fmt.Errorf("client_secret is required for confidential clients")
		} else {
			secretHash = oauth2.HashToken(e.ClientSecret)
		}
	case oauth2.ClientPublic:
		if e.ClientSecret != "" {
			return nil, fmt.Errorf("public clients must not have client_secret")
		}
	}
	format, err := parseAccessTokenFormat(e.AccessTokenFormat)
	if err != nil {
		return nil, err
	}
	deliveryMode, err := parseCIBADeliveryMode(e.BackchannelTokenDeliveryMode, grants)
	if err != nil {
		return nil, err
	}
	return &oauth2.Client{
		ID:                                e.ClientID,
		SecretHash:                        secretHash,
		Type:                              ctype,
		ApplicationType:                   appType,
		RedirectURIs:                      append([]string(nil), e.RedirectURIs...),
		PostLogoutRedirectURIs:            append([]string(nil), e.PostLogoutRedirectURIs...),
		FrontChannelLogoutURI:             frontChannelURI,
		FrontChannelLogoutSessionRequired: e.FrontChannelLogoutSessionRequired,
		BackChannelLogoutURI:              backChannelURI,
		BackChannelLogoutSessionRequired:  e.BackChannelLogoutSessionRequired,
		GrantTypes:                        grants,
		Scopes:                            scope,
		AccessTokenFormat:                 format,
		AccessTokenAudiences:              append([]string(nil), e.AccessTokenAudiences...),
		Resources:                         append([]string(nil), e.Resources...),
		TokenEndpointAuthMethod:           authMethod,
		TLSClientAuthSubjectDN:            e.TLSClientAuthSubjectDN,
		TLSClientAuthSANDNS:               e.TLSClientAuthSANDNS,
		TLSClientAuthSANURI:               e.TLSClientAuthSANURI,
		TLSClientAuthSANIP:                e.TLSClientAuthSANIP,
		TLSClientAuthSANEmail:             e.TLSClientAuthSANEmail,
		TLSClientCertificateThumbprints:   append([]string(nil), e.TLSClientCertificateThumbprints...),
		TLSCertificateBoundAccessTokens:   e.TLSCertificateBoundAccessTokens,
		AuthorizationDetailTypes:          append([]string(nil), e.AuthorizationDetailTypes...),
		RequiredAMR:                       oauth2.NormalizeAMR(e.RequiredAMR),
		BackchannelTokenDeliveryMode:      deliveryMode,
		BackchannelUserCode:               e.BackchannelUserCode,
		FAPICIBA:                          e.FAPICIBA,
	}, nil
}

func parseCIBADeliveryMode(raw string, grants grantList) (string, error) {
	mode := strings.TrimSpace(raw)
	hasCIBA := grants.has(oauth2.GrantCIBA)
	if mode == "" {
		if hasCIBA {
			return oauth2.CIBADeliveryPoll, nil
		}
		return "", nil
	}
	switch mode {
	case oauth2.CIBADeliveryPoll:
		return mode, nil
	case oauth2.CIBADeliveryPing, oauth2.CIBADeliveryPush:
		return "", fmt.Errorf("backchannel_token_delivery_mode %q is not supported (poll only)", mode)
	default:
		return "", fmt.Errorf("invalid backchannel_token_delivery_mode %q", mode)
	}
}

func parseAccessTokenFormat(s string) (oauth2.AccessTokenFormat, error) {
	switch strings.TrimSpace(s) {
	case "", string(oauth2.AccessTokenFormatOpaque):
		return oauth2.AccessTokenFormatOpaque, nil
	case string(oauth2.AccessTokenFormatJWT):
		return oauth2.AccessTokenFormatJWT, nil
	default:
		return "", fmt.Errorf("invalid access_token_format %q", s)
	}
}

func parseClientType(s string) (oauth2.ClientType, error) {
	switch oauth2.ClientType(strings.TrimSpace(s)) {
	case oauth2.ClientConfidential:
		return oauth2.ClientConfidential, nil
	case oauth2.ClientPublic:
		return oauth2.ClientPublic, nil
	default:
		return "", fmt.Errorf("invalid type %q", s)
	}
}

func parseApplicationType(s string) (oauth2.ApplicationType, error) {
	switch oauth2.ApplicationType(strings.TrimSpace(s)) {
	case "":
		return "", nil
	case oauth2.ApplicationTypeNative:
		return oauth2.ApplicationTypeNative, nil
	case oauth2.ApplicationTypeWeb:
		return oauth2.ApplicationTypeWeb, nil
	default:
		return "", fmt.Errorf("invalid application_type %q", s)
	}
}

type grantList []oauth2.GrantType

func (g grantList) has(gt oauth2.GrantType) bool {
	for _, x := range g {
		if x == gt {
			return true
		}
	}
	return false
}

func parseGrantTypes(in []string) (grantList, error) {
	if len(in) == 0 {
		return nil, fmt.Errorf("grant_types are required")
	}
	out := make(grantList, 0, len(in))
	for _, raw := range in {
		gt := oauth2.GrantType(strings.TrimSpace(raw))
		switch gt {
		case oauth2.GrantAuthorizationCode, oauth2.GrantClientCredentials, oauth2.GrantRefreshToken, oauth2.GrantDeviceCode, oauth2.GrantCIBA, oauth2.GrantTypeJWTBearer, oauth2.GrantTypeSAML2Bearer, oauth2.GrantTypeTokenExchange:
			out = append(out, gt)
		default:
			return nil, fmt.Errorf("unsupported grant_type %q", raw)
		}
	}
	return out, nil
}

func parseScopes(list []string, spaceDelimited string) oauth2.Scope {
	if len(list) > 0 {
		return oauth2.ParseScope(strings.Join(list, " "))
	}
	return oauth2.ParseScope(spaceDelimited)
}
