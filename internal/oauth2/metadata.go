package oauth2

import (
	"fmt"
	"net/url"
	"strings"
)

// AuthorizationServerMetadata is RFC 8414 authorization server metadata.
type AuthorizationServerMetadata struct {
	Issuer                                     string   `json:"issuer"`
	AuthorizationEndpoint                      string   `json:"authorization_endpoint"`
	TokenEndpoint                              string   `json:"token_endpoint"`
	JWKSURI                                    string   `json:"jwks_uri,omitempty"`
	RevocationEndpoint                         string   `json:"revocation_endpoint,omitempty"`
	IntrospectionEndpoint                      string   `json:"introspection_endpoint,omitempty"`
	DeviceAuthorizationEndpoint                string   `json:"device_authorization_endpoint,omitempty"`
	BackchannelAuthenticationEndpoint                       string   `json:"backchannel_authentication_endpoint,omitempty"`
	BackchannelTokenDeliveryModesSupported                  []string `json:"backchannel_token_delivery_modes_supported,omitempty"`
	BackchannelAuthenticationRequestSigningAlgValuesSupported []string `json:"backchannel_authentication_request_signing_alg_values_supported,omitempty"`
	BackchannelUserCodeParameterSupported                   bool     `json:"backchannel_user_code_parameter_supported,omitempty"`
	PushedAuthorizationRequestEndpoint         string   `json:"pushed_authorization_request_endpoint,omitempty"`
	RegistrationEndpoint                       string   `json:"registration_endpoint,omitempty"`
	RequestObjectSigningAlgValuesSupported     []string `json:"request_object_signing_alg_values_supported,omitempty"`
	AuthorizationDetailsTypesSupported         []string `json:"authorization_details_types_supported,omitempty"`
	ResponseTypesSupported                     []string `json:"response_types_supported"`
	GrantTypesSupported                        []string `json:"grant_types_supported"`
	TokenEndpointAuthMethodsSupported          []string `json:"token_endpoint_auth_methods_supported"`
	CodeChallengeMethodsSupported              []string `json:"code_challenge_methods_supported,omitempty"`
	ScopesSupported                            []string `json:"scopes_supported,omitempty"`
	AuthorizationResponseIssParameterSupported bool     `json:"authorization_response_iss_parameter_supported,omitempty"`
	IntrospectionSigningAlgValuesSupported     []string `json:"introspection_signing_alg_values_supported,omitempty"`
	DPoPSigningAlgValuesSupported              []string `json:"dpop_signing_alg_values_supported,omitempty"`
	TLSClientCertificateBoundAccessTokens      bool     `json:"tls_client_certificate_bound_access_tokens,omitempty"`
	ACRValuesSupported                         []string `json:"acr_values_supported,omitempty"`
	// ProtectedResources lists resource identifiers usable with this AS (RFC 9728 §4).
	ProtectedResources []string `json:"protected_resources,omitempty"`
}

// NormalizeIssuer trims a trailing slash and rejects query/fragment (OIDC Discovery / RFC 8414).
func NormalizeIssuer(issuer string) (string, error) {
	issuer = strings.TrimSpace(issuer)
	if issuer == "" {
		return "", fmt.Errorf("oauth2: issuer is required")
	}
	u, err := url.Parse(issuer)
	if err != nil {
		return "", fmt.Errorf("oauth2: issuer: %w", err)
	}
	if u.Scheme == "" || u.Host == "" {
		return "", fmt.Errorf("oauth2: issuer must be an absolute URL")
	}
	if u.RawQuery != "" || u.Fragment != "" {
		return "", fmt.Errorf("oauth2: issuer must not include query or fragment")
	}
	u.Path = strings.TrimRight(u.Path, "/")
	return strings.TrimRight(u.String(), "/"), nil
}

// BuildAuthorizationServerMetadata constructs metadata for the given issuer URL (no trailing slash).
func BuildAuthorizationServerMetadata(issuer string) AuthorizationServerMetadata {
	base := strings.TrimRight(issuer, "/")
	return AuthorizationServerMetadata{
		Issuer:                             base,
		AuthorizationEndpoint:              base + "/authorize",
		TokenEndpoint:                      base + "/token",
		JWKSURI:                            base + "/.well-known/jwks.json",
		RevocationEndpoint:                 base + "/revoke",
		IntrospectionEndpoint:              base + "/introspect",
		DeviceAuthorizationEndpoint:        base + "/device_authorization",
		BackchannelAuthenticationEndpoint:  base + "/bc_authorize",
		BackchannelTokenDeliveryModesSupported: []string{
			CIBADeliveryPoll,
		},
		BackchannelAuthenticationRequestSigningAlgValuesSupported: []string{
			"RS256", "RS384", "RS512",
			"ES256", "ES384", "ES512",
		},
		BackchannelUserCodeParameterSupported: true,
		PushedAuthorizationRequestEndpoint:    base + "/par",
		RegistrationEndpoint:                  base + "/register",
		ResponseTypesSupported: []string{
			string(ResponseTypeCode),
		},
		GrantTypesSupported: []string{
			string(GrantAuthorizationCode),
			string(GrantClientCredentials),
			string(GrantRefreshToken),
			string(GrantDeviceCode),
			string(GrantCIBA),
			string(GrantTypeJWTBearer),
			string(GrantTypeSAML2Bearer),
			string(GrantTypeTokenExchange),
		},
		TokenEndpointAuthMethodsSupported: []string{
			"client_secret_basic",
			"client_secret_post",
			"none",
			ClientAuthTLSClientAuth,
			ClientAuthSelfSignedTLSClientAuth,
			ClientAuthPrivateKeyJWT,
			ClientAuthClientSecretJWT,
		},
		CodeChallengeMethodsSupported: []string{
			CodeChallengeS256,
			CodeChallengePlain,
		},
		AuthorizationResponseIssParameterSupported: true,
		DPoPSigningAlgValuesSupported: []string{
			"RS256", "RS384", "RS512",
			"ES256", "ES384", "ES512",
		},
		TLSClientCertificateBoundAccessTokens: true,
		ACRValuesSupported:                    SupportedACRValues(),
		RequestObjectSigningAlgValuesSupported: []string{
			"RS256", "RS384", "RS512",
			"ES256", "ES384", "ES512",
		},
		// AS accepts any type unless restricted per-client; advertise common example types.
		AuthorizationDetailsTypesSupported: []string{
			"payment_initiation",
			"account_information",
			"openid_credential",
		},
		ScopesSupported: []string{ScopeOpenID, "profile", "email", "offline_access"},
	}
}

// OpenIDProviderMetadata is OpenID Connect Discovery 1.0 provider metadata.
// Overlapping OAuth AS fields (RFC 8414) are included so a single document covers both.
type OpenIDProviderMetadata struct {
	Issuer                                     string   `json:"issuer"`
	AuthorizationEndpoint                      string   `json:"authorization_endpoint"`
	TokenEndpoint                              string   `json:"token_endpoint"`
	UserInfoEndpoint                           string   `json:"userinfo_endpoint"`
	EndSessionEndpoint                         string   `json:"end_session_endpoint,omitempty"`
	FrontChannelLogoutSupported                bool     `json:"frontchannel_logout_supported,omitempty"`
	FrontChannelLogoutSessionSupported         bool     `json:"frontchannel_logout_session_supported,omitempty"`
	JWKSURI                                    string   `json:"jwks_uri"`
	RevocationEndpoint                         string   `json:"revocation_endpoint,omitempty"`
	IntrospectionEndpoint                      string   `json:"introspection_endpoint,omitempty"`
	DeviceAuthorizationEndpoint                string   `json:"device_authorization_endpoint,omitempty"`
	BackchannelAuthenticationEndpoint                       string   `json:"backchannel_authentication_endpoint,omitempty"`
	BackchannelTokenDeliveryModesSupported                  []string `json:"backchannel_token_delivery_modes_supported,omitempty"`
	BackchannelAuthenticationRequestSigningAlgValuesSupported []string `json:"backchannel_authentication_request_signing_alg_values_supported,omitempty"`
	BackchannelUserCodeParameterSupported                   bool     `json:"backchannel_user_code_parameter_supported,omitempty"`
	PushedAuthorizationRequestEndpoint         string   `json:"pushed_authorization_request_endpoint,omitempty"`
	RegistrationEndpoint                       string   `json:"registration_endpoint,omitempty"`
	ResponseTypesSupported                     []string `json:"response_types_supported"`
	ResponseModesSupported                     []string `json:"response_modes_supported,omitempty"`
	GrantTypesSupported                        []string `json:"grant_types_supported,omitempty"`
	SubjectTypesSupported                      []string `json:"subject_types_supported"`
	IDTokenSigningAlgValuesSupported           []string `json:"id_token_signing_alg_values_supported"`
	ScopesSupported                            []string `json:"scopes_supported"`
	ClaimsSupported                            []string `json:"claims_supported"`
	ClaimTypesSupported                        []string `json:"claim_types_supported,omitempty"`
	TokenEndpointAuthMethodsSupported          []string `json:"token_endpoint_auth_methods_supported"`
	TokenEndpointAuthSigningAlgValuesSupported []string `json:"token_endpoint_auth_signing_alg_values_supported,omitempty"`
	CodeChallengeMethodsSupported              []string `json:"code_challenge_methods_supported,omitempty"`
	RequestObjectSigningAlgValuesSupported     []string `json:"request_object_signing_alg_values_supported,omitempty"`
	RequestParameterSupported                  bool     `json:"request_parameter_supported"`
	RequestURIParameterSupported               bool     `json:"request_uri_parameter_supported"`
	RequireRequestURIRegistration              bool     `json:"require_request_uri_registration"`
	AuthorizationDetailsTypesSupported         []string `json:"authorization_details_types_supported,omitempty"`
	AuthorizationResponseIssParameterSupported bool     `json:"authorization_response_iss_parameter_supported,omitempty"`
	DPoPSigningAlgValuesSupported              []string `json:"dpop_signing_alg_values_supported,omitempty"`
	TLSClientCertificateBoundAccessTokens      bool     `json:"tls_client_certificate_bound_access_tokens,omitempty"`
	ACRValuesSupported                         []string `json:"acr_values_supported,omitempty"`
}

// BuildOpenIDProviderMetadata constructs OIDC Discovery 1.0 metadata for the issuer.
// idTokenAlgs should list algorithms the OP can use to sign ID Tokens; defaults include RS256.
func BuildOpenIDProviderMetadata(issuer string, idTokenAlgs []string) OpenIDProviderMetadata {
	as := BuildAuthorizationServerMetadata(issuer)
	if len(idTokenAlgs) == 0 {
		idTokenAlgs = []string{"RS256", "ES256"}
	}
	signingAlgs := append([]string(nil), as.RequestObjectSigningAlgValuesSupported...)
	return OpenIDProviderMetadata{
		Issuer:                                     as.Issuer,
		AuthorizationEndpoint:                      as.AuthorizationEndpoint,
		TokenEndpoint:                              as.TokenEndpoint,
		UserInfoEndpoint:                           as.Issuer + "/userinfo",
		EndSessionEndpoint:                         as.Issuer + "/logout",
		FrontChannelLogoutSupported:                true,
		FrontChannelLogoutSessionSupported:         true,
		JWKSURI:                                    as.JWKSURI,
		RevocationEndpoint:                         as.RevocationEndpoint,
		IntrospectionEndpoint:                      as.IntrospectionEndpoint,
		DeviceAuthorizationEndpoint:                as.DeviceAuthorizationEndpoint,
		BackchannelAuthenticationEndpoint:          as.BackchannelAuthenticationEndpoint,
		BackchannelTokenDeliveryModesSupported:                    as.BackchannelTokenDeliveryModesSupported,
		BackchannelAuthenticationRequestSigningAlgValuesSupported: as.BackchannelAuthenticationRequestSigningAlgValuesSupported,
		BackchannelUserCodeParameterSupported:                     as.BackchannelUserCodeParameterSupported,
		PushedAuthorizationRequestEndpoint:         as.PushedAuthorizationRequestEndpoint,
		RegistrationEndpoint:                       as.RegistrationEndpoint,
		ResponseTypesSupported:                     as.ResponseTypesSupported,
		ResponseModesSupported:                     []string{"query"},
		GrantTypesSupported:                        as.GrantTypesSupported,
		SubjectTypesSupported:                      []string{"public"},
		IDTokenSigningAlgValuesSupported:           append([]string(nil), idTokenAlgs...),
		ScopesSupported:                            as.ScopesSupported,
		ClaimsSupported:                            []string{"sub", "iss", "aud", "exp", "iat", "auth_time", "nonce", "amr", "acr", "sid"},
		ClaimTypesSupported:                        []string{"normal"},
		TokenEndpointAuthMethodsSupported:          as.TokenEndpointAuthMethodsSupported,
		TokenEndpointAuthSigningAlgValuesSupported: signingAlgs,
		CodeChallengeMethodsSupported:              as.CodeChallengeMethodsSupported,
		RequestObjectSigningAlgValuesSupported:     as.RequestObjectSigningAlgValuesSupported,
		RequestParameterSupported:                  true,
		RequestURIParameterSupported:               true,
		RequireRequestURIRegistration:              false,
		AuthorizationDetailsTypesSupported:         as.AuthorizationDetailsTypesSupported,
		AuthorizationResponseIssParameterSupported: as.AuthorizationResponseIssParameterSupported,
		DPoPSigningAlgValuesSupported:              as.DPoPSigningAlgValuesSupported,
		TLSClientCertificateBoundAccessTokens:      as.TLSClientCertificateBoundAccessTokens,
		ACRValuesSupported:                         as.ACRValuesSupported,
	}
}
