package oauth2

import (
	"fmt"
	"net/url"
	"strings"
)

// AuthorizationServerMetadata is the JSON discovery document served at
// /.well-known/oauth-authorization-server (RFC 8414 section 2,
// https://www.rfc-editor.org/rfc/rfc8414#section-2), extended with metadata
// fields from RFC 7591, RFC 7636, RFC 8628, RFC 8705, RFC 9101, RFC 9126,
// RFC 9207, RFC 9396, RFC 9449, RFC 9470, RFC 9701, RFC 9728, and OpenID CIBA.
type AuthorizationServerMetadata struct {
	// Issuer is the authorization server's issuer identifier URL (RFC 8414 section 2).
	Issuer string `json:"issuer"`
	// AuthorizationEndpoint is the URL of the OAuth 2.0 authorization endpoint (RFC 8414 section 2).
	AuthorizationEndpoint string `json:"authorization_endpoint"`
	// TokenEndpoint is the URL of the OAuth 2.0 token endpoint (RFC 8414 section 2).
	TokenEndpoint string `json:"token_endpoint"`
	// JWKSURI is the URL of the AS JWK Set document (RFC 8414 section 2 / RFC 7517).
	JWKSURI string `json:"jwks_uri,omitempty"`
	// RevocationEndpoint is the URL of the RFC 7009 token revocation endpoint (RFC 8414 section 2).
	RevocationEndpoint string `json:"revocation_endpoint,omitempty"`
	// IntrospectionEndpoint is the URL of the RFC 7662 token introspection endpoint (RFC 8414 section 2).
	IntrospectionEndpoint string `json:"introspection_endpoint,omitempty"`
	// DeviceAuthorizationEndpoint is the URL of the RFC 8628 device authorization endpoint (RFC 8628 section 4).
	DeviceAuthorizationEndpoint string `json:"device_authorization_endpoint,omitempty"`
	// BackchannelAuthenticationEndpoint is the OpenID CIBA backchannel authentication URL (CIBA Core section 4).
	BackchannelAuthenticationEndpoint string `json:"backchannel_authentication_endpoint,omitempty"`
	// BackchannelTokenDeliveryModesSupported lists supported CIBA delivery modes (CIBA Core section 4).
	BackchannelTokenDeliveryModesSupported []string `json:"backchannel_token_delivery_modes_supported,omitempty"`
	// BackchannelAuthenticationRequestSigningAlgValuesSupported lists supported JWS algorithms for signed CIBA requests (CIBA Core section 4).
	BackchannelAuthenticationRequestSigningAlgValuesSupported []string `json:"backchannel_authentication_request_signing_alg_values_supported,omitempty"`
	// BackchannelUserCodeParameterSupported advertises CIBA user_code support (CIBA Core section 4).
	BackchannelUserCodeParameterSupported bool `json:"backchannel_user_code_parameter_supported,omitempty"`
	// PushedAuthorizationRequestEndpoint is the URL of the RFC 9126 PAR endpoint (RFC 9126 section 5).
	PushedAuthorizationRequestEndpoint string `json:"pushed_authorization_request_endpoint,omitempty"`
	// RegistrationEndpoint is the URL of the RFC 7591 dynamic client registration endpoint (RFC 8414 section 2).
	RegistrationEndpoint string `json:"registration_endpoint,omitempty"`
	// RequestObjectSigningAlgValuesSupported lists supported JWS algorithms for JAR request objects (RFC 9101 section 9.2).
	RequestObjectSigningAlgValuesSupported []string `json:"request_object_signing_alg_values_supported,omitempty"`
	// AuthorizationDetailsTypesSupported lists advertised RAR type values (RFC 9396 section 10).
	AuthorizationDetailsTypesSupported []string `json:"authorization_details_types_supported,omitempty"`
	// ResponseTypesSupported lists supported response_type values (RFC 8414 section 2).
	ResponseTypesSupported []string `json:"response_types_supported"`
	// GrantTypesSupported lists supported grant_type values (RFC 8414 section 2).
	GrantTypesSupported []string `json:"grant_types_supported"`
	// TokenEndpointAuthMethodsSupported lists supported token endpoint client authentication methods (RFC 8414 section 2).
	TokenEndpointAuthMethodsSupported []string `json:"token_endpoint_auth_methods_supported"`
	// CodeChallengeMethodsSupported lists supported PKCE methods (RFC 8414 section 2 / RFC 7636).
	CodeChallengeMethodsSupported []string `json:"code_challenge_methods_supported,omitempty"`
	// ScopesSupported lists advertised OAuth 2.0 / OIDC scopes (RFC 8414 section 2).
	ScopesSupported []string `json:"scopes_supported,omitempty"`
	// AuthorizationResponseIssParameterSupported advertises RFC 9207 iss parameter support (RFC 9207 section 3).
	AuthorizationResponseIssParameterSupported bool `json:"authorization_response_iss_parameter_supported,omitempty"`
	// IntrospectionSigningAlgValuesSupported lists JWS algorithms for RFC 9701 JWT introspection responses (RFC 9701 section 6).
	IntrospectionSigningAlgValuesSupported []string `json:"introspection_signing_alg_values_supported,omitempty"`
	// DPoPSigningAlgValuesSupported lists asymmetric JWS algorithms accepted for DPoP proofs (RFC 9449 section 5.1).
	DPoPSigningAlgValuesSupported []string `json:"dpop_signing_alg_values_supported,omitempty"`
	// TLSClientCertificateBoundAccessTokens advertises mTLS certificate-bound access token support (RFC 8705 section 3.3).
	TLSClientCertificateBoundAccessTokens bool `json:"tls_client_certificate_bound_access_tokens,omitempty"`
	// ACRValuesSupported lists ACR values this AS can honor for OIDC / RFC 9470 step-up (RFC 9470 section 7).
	ACRValuesSupported []string `json:"acr_values_supported,omitempty"`
	// ProtectedResources lists protected resource identifiers usable with this AS (RFC 9728 section 4,
	// https://www.rfc-editor.org/rfc/rfc9728#section-4).
	ProtectedResources []string `json:"protected_resources,omitempty"`
}

// NormalizeIssuer validates and normalizes an authorization server issuer
// identifier URL by trimming any trailing slash and rejecting query or fragment
// components (RFC 8414 section 2, https://www.rfc-editor.org/rfc/rfc8414#section-2;
// OpenID Connect Discovery 1.0 section 3,
// https://openid.net/specs/openid-connect-discovery-1_0.html#ProviderMetadata,
// paraphrase: issuer must be an absolute URL with no query or fragment).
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

// BuildAuthorizationServerMetadata constructs the RFC 8414 section 2 metadata
// document for the given issuer URL (trailing slash stripped,
// https://www.rfc-editor.org/rfc/rfc8414#section-2).
func BuildAuthorizationServerMetadata(issuer string) AuthorizationServerMetadata {
	base := strings.TrimRight(issuer, "/")
	return AuthorizationServerMetadata{
		Issuer:                            base,
		AuthorizationEndpoint:             base + "/authorize",
		TokenEndpoint:                     base + "/token",
		JWKSURI:                           base + "/.well-known/jwks.json",
		RevocationEndpoint:                base + "/revoke",
		IntrospectionEndpoint:             base + "/introspect",
		DeviceAuthorizationEndpoint:       base + "/device_authorization",
		BackchannelAuthenticationEndpoint: base + "/bc_authorize",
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

// OpenIDProviderMetadata is the JSON discovery document served at
// /.well-known/openid-configuration (OpenID Connect Discovery 1.0 section 3,
// https://openid.net/specs/openid-connect-discovery-1_0.html#ProviderMetadata).
// Overlapping RFC 8414 OAuth 2.0 AS metadata fields are included so a single
// document serves both OIDC and OAuth 2.0 clients.
type OpenIDProviderMetadata struct {
	Issuer                                                    string   `json:"issuer"`
	AuthorizationEndpoint                                     string   `json:"authorization_endpoint"`
	TokenEndpoint                                             string   `json:"token_endpoint"`
	UserInfoEndpoint                                          string   `json:"userinfo_endpoint"`
	EndSessionEndpoint                                        string   `json:"end_session_endpoint,omitempty"`
	CheckSessionIframe                                        string   `json:"check_session_iframe,omitempty"`
	FrontChannelLogoutSupported                               bool     `json:"frontchannel_logout_supported,omitempty"`
	FrontChannelLogoutSessionSupported                        bool     `json:"frontchannel_logout_session_supported,omitempty"`
	BackChannelLogoutSupported                                bool     `json:"backchannel_logout_supported,omitempty"`
	BackChannelLogoutSessionSupported                         bool     `json:"backchannel_logout_session_supported,omitempty"`
	JWKSURI                                                   string   `json:"jwks_uri"`
	RevocationEndpoint                                        string   `json:"revocation_endpoint,omitempty"`
	IntrospectionEndpoint                                     string   `json:"introspection_endpoint,omitempty"`
	DeviceAuthorizationEndpoint                               string   `json:"device_authorization_endpoint,omitempty"`
	BackchannelAuthenticationEndpoint                         string   `json:"backchannel_authentication_endpoint,omitempty"`
	BackchannelTokenDeliveryModesSupported                    []string `json:"backchannel_token_delivery_modes_supported,omitempty"`
	BackchannelAuthenticationRequestSigningAlgValuesSupported []string `json:"backchannel_authentication_request_signing_alg_values_supported,omitempty"`
	BackchannelUserCodeParameterSupported                     bool     `json:"backchannel_user_code_parameter_supported,omitempty"`
	PushedAuthorizationRequestEndpoint                        string   `json:"pushed_authorization_request_endpoint,omitempty"`
	RegistrationEndpoint                                      string   `json:"registration_endpoint,omitempty"`
	ResponseTypesSupported                                    []string `json:"response_types_supported"`
	ResponseModesSupported                                    []string `json:"response_modes_supported,omitempty"`
	GrantTypesSupported                                       []string `json:"grant_types_supported,omitempty"`
	SubjectTypesSupported                                     []string `json:"subject_types_supported"`
	IDTokenSigningAlgValuesSupported                          []string `json:"id_token_signing_alg_values_supported"`
	ScopesSupported                                           []string `json:"scopes_supported"`
	ClaimsSupported                                           []string `json:"claims_supported"`
	ClaimTypesSupported                                       []string `json:"claim_types_supported,omitempty"`
	TokenEndpointAuthMethodsSupported                         []string `json:"token_endpoint_auth_methods_supported"`
	TokenEndpointAuthSigningAlgValuesSupported                []string `json:"token_endpoint_auth_signing_alg_values_supported,omitempty"`
	CodeChallengeMethodsSupported                             []string `json:"code_challenge_methods_supported,omitempty"`
	RequestObjectSigningAlgValuesSupported                    []string `json:"request_object_signing_alg_values_supported,omitempty"`
	RequestParameterSupported                                 bool     `json:"request_parameter_supported"`
	RequestURIParameterSupported                              bool     `json:"request_uri_parameter_supported"`
	RequireRequestURIRegistration                             bool     `json:"require_request_uri_registration"`
	AuthorizationDetailsTypesSupported                        []string `json:"authorization_details_types_supported,omitempty"`
	AuthorizationResponseIssParameterSupported                bool     `json:"authorization_response_iss_parameter_supported,omitempty"`
	DPoPSigningAlgValuesSupported                             []string `json:"dpop_signing_alg_values_supported,omitempty"`
	TLSClientCertificateBoundAccessTokens                     bool     `json:"tls_client_certificate_bound_access_tokens,omitempty"`
	ACRValuesSupported                                        []string `json:"acr_values_supported,omitempty"`
}

// BuildOpenIDProviderMetadata constructs OpenID Connect Discovery 1.0 section 3
// provider metadata for issuer (https://openid.net/specs/openid-connect-discovery-1_0.html#ProviderMetadata).
// idTokenAlgs lists the JWS algorithms the OP can use to sign ID Tokens; when
// empty it defaults to ["RS256", "ES256"].
func BuildOpenIDProviderMetadata(issuer string, idTokenAlgs []string) OpenIDProviderMetadata {
	as := BuildAuthorizationServerMetadata(issuer)
	if len(idTokenAlgs) == 0 {
		idTokenAlgs = []string{"RS256", "ES256"}
	}
	signingAlgs := append([]string(nil), as.RequestObjectSigningAlgValuesSupported...)
	return OpenIDProviderMetadata{
		Issuer:                                 as.Issuer,
		AuthorizationEndpoint:                  as.AuthorizationEndpoint,
		TokenEndpoint:                          as.TokenEndpoint,
		UserInfoEndpoint:                       as.Issuer + "/userinfo",
		EndSessionEndpoint:                     as.Issuer + "/logout",
		CheckSessionIframe:                     as.Issuer + "/check_session_iframe",
		FrontChannelLogoutSupported:            true,
		FrontChannelLogoutSessionSupported:     true,
		BackChannelLogoutSupported:             true,
		BackChannelLogoutSessionSupported:      true,
		JWKSURI:                                as.JWKSURI,
		RevocationEndpoint:                     as.RevocationEndpoint,
		IntrospectionEndpoint:                  as.IntrospectionEndpoint,
		DeviceAuthorizationEndpoint:            as.DeviceAuthorizationEndpoint,
		BackchannelAuthenticationEndpoint:      as.BackchannelAuthenticationEndpoint,
		BackchannelTokenDeliveryModesSupported: as.BackchannelTokenDeliveryModesSupported,
		BackchannelAuthenticationRequestSigningAlgValuesSupported: as.BackchannelAuthenticationRequestSigningAlgValuesSupported,
		BackchannelUserCodeParameterSupported:                     as.BackchannelUserCodeParameterSupported,
		PushedAuthorizationRequestEndpoint:                        as.PushedAuthorizationRequestEndpoint,
		RegistrationEndpoint:                                      as.RegistrationEndpoint,
		ResponseTypesSupported:                                    as.ResponseTypesSupported,
		ResponseModesSupported:                                    []string{"query"},
		GrantTypesSupported:                                       as.GrantTypesSupported,
		SubjectTypesSupported:                                     []string{"public"},
		IDTokenSigningAlgValuesSupported:                          append([]string(nil), idTokenAlgs...),
		ScopesSupported:                                           as.ScopesSupported,
		ClaimsSupported:                                           []string{"sub", "iss", "aud", "exp", "iat", "auth_time", "nonce", "amr", "acr", "sid"},
		ClaimTypesSupported:                                       []string{"normal"},
		TokenEndpointAuthMethodsSupported:                         as.TokenEndpointAuthMethodsSupported,
		TokenEndpointAuthSigningAlgValuesSupported:                signingAlgs,
		CodeChallengeMethodsSupported:                             as.CodeChallengeMethodsSupported,
		RequestObjectSigningAlgValuesSupported:                    as.RequestObjectSigningAlgValuesSupported,
		RequestParameterSupported:                                 true,
		RequestURIParameterSupported:                              true,
		RequireRequestURIRegistration:                             false,
		AuthorizationDetailsTypesSupported:                        as.AuthorizationDetailsTypesSupported,
		AuthorizationResponseIssParameterSupported:                as.AuthorizationResponseIssParameterSupported,
		DPoPSigningAlgValuesSupported:                             as.DPoPSigningAlgValuesSupported,
		TLSClientCertificateBoundAccessTokens:                     as.TLSClientCertificateBoundAccessTokens,
		ACRValuesSupported:                                        as.ACRValuesSupported,
	}
}
