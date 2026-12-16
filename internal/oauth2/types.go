// Package oauth2 defines domain types, protocol constants, validation helpers,
// and storage/cryptographic interfaces for the Turnstile OAuth 2.0 and OpenID
// Connect authorization server (see ARCHITECTURE.md).
//
// Standards implemented across this package:
//   - RFC 6749: OAuth 2.0 Authorization Framework (https://www.rfc-editor.org/rfc/rfc6749)
//   - RFC 6750: OAuth 2.0 Bearer Token Usage (https://www.rfc-editor.org/rfc/rfc6750)
//   - RFC 7009: OAuth 2.0 Token Revocation (https://www.rfc-editor.org/rfc/rfc7009)
//   - RFC 7515: JSON Web Signature (JWS) (https://www.rfc-editor.org/rfc/rfc7515)
//   - RFC 7519: JSON Web Token (JWT) (https://www.rfc-editor.org/rfc/rfc7519)
//   - RFC 7521: Assertion Framework for OAuth 2.0 (https://www.rfc-editor.org/rfc/rfc7521)
//   - RFC 7522: SAML 2.0 Profile for OAuth 2.0 Client Auth and Grants (https://www.rfc-editor.org/rfc/rfc7522)
//   - RFC 7523: JWT Profile for OAuth 2.0 Client Auth and Grants (https://www.rfc-editor.org/rfc/rfc7523)
//   - RFC 7591: OAuth 2.0 Dynamic Client Registration (https://www.rfc-editor.org/rfc/rfc7591)
//   - RFC 7592: OAuth 2.0 Dynamic Client Registration Management (https://www.rfc-editor.org/rfc/rfc7592)
//   - RFC 7636: Proof Key for Code Exchange (PKCE) (https://www.rfc-editor.org/rfc/rfc7636)
//   - RFC 7662: OAuth 2.0 Token Introspection (https://www.rfc-editor.org/rfc/rfc7662)
//   - RFC 7800: Proof-of-Possession Key Semantics for JWTs (https://www.rfc-editor.org/rfc/rfc7800)
//   - RFC 8176: Authentication Method Reference Values (https://www.rfc-editor.org/rfc/rfc8176)
//   - RFC 8252: OAuth 2.0 for Native Apps (https://www.rfc-editor.org/rfc/rfc8252)
//   - RFC 8414: OAuth 2.0 Authorization Server Metadata (https://www.rfc-editor.org/rfc/rfc8414)
//   - RFC 8628: OAuth 2.0 Device Authorization Grant (https://www.rfc-editor.org/rfc/rfc8628)
//   - RFC 8693: OAuth 2.0 Token Exchange (https://www.rfc-editor.org/rfc/rfc8693)
//   - RFC 8705: OAuth 2.0 Mutual-TLS Client Auth and Certificate-Bound Tokens (https://www.rfc-editor.org/rfc/rfc8705)
//   - RFC 8707: Resource Indicators for OAuth 2.0 (https://www.rfc-editor.org/rfc/rfc8707)
//   - RFC 8725: JSON Web Token Best Current Practices (https://www.rfc-editor.org/rfc/rfc8725)
//   - RFC 9068: JSON Web Token (JWT) Profile for OAuth 2.0 Access Tokens (https://www.rfc-editor.org/rfc/rfc9068)
//   - RFC 9101: OAuth 2.0 JWT-Secured Authorization Request (JAR) (https://www.rfc-editor.org/rfc/rfc9101)
//   - RFC 9126: OAuth 2.0 Pushed Authorization Requests (PAR) (https://www.rfc-editor.org/rfc/rfc9126)
//   - RFC 9207: OAuth 2.0 Authorization Server Issuer Identification (https://www.rfc-editor.org/rfc/rfc9207)
//   - RFC 9396: OAuth 2.0 Rich Authorization Requests (RAR) (https://www.rfc-editor.org/rfc/rfc9396)
//   - RFC 9449: OAuth 2.0 Demonstrating Proof of Possession (DPoP) (https://www.rfc-editor.org/rfc/rfc9449)
//   - RFC 9470: OAuth 2.0 Step-Up Authentication Challenge Protocol (https://www.rfc-editor.org/rfc/rfc9470)
//   - RFC 9700: Best Current Practice for OAuth 2.0 Security (https://www.rfc-editor.org/rfc/rfc9700)
//   - RFC 9701: JWT Response for OAuth Token Introspection (https://www.rfc-editor.org/rfc/rfc9701)
//   - RFC 9728: OAuth 2.0 Protected Resource Metadata (https://www.rfc-editor.org/rfc/rfc9728)
//   - RFC 10017 / RFC 10070: Browser-based apps and assertion audience updates (see ARCHITECTURE.md)
//   - OpenID Connect Core 1.0 (https://openid.net/specs/openid-connect-core-1_0.html)
//   - OpenID Connect Discovery 1.0 (https://openid.net/specs/openid-connect-discovery-1_0.html)
//   - OpenID Connect RP-Initiated Logout 1.0 (https://openid.net/specs/openid-connect-rpinitiated-1_0.html)
//   - OpenID Connect Front-Channel Logout 1.0 (https://openid.net/specs/openid-connect-frontchannel-1_0.html)
//   - OpenID Connect CIBA Core 1.0 (https://openid.net/specs/openid-client-initiated-backchannel-authentication-core-1_0.html)
//   - FAPI CIBA Profile (https://openid.net/specs/openid-financial-api-ciba-ID1.html)
package oauth2

import (
	"crypto/x509"
	"time"

	"go-auth/internal/jwk"
	"go-auth/internal/jwt"
)

// GrantType identifies an OAuth 2.0 authorization grant type
// (RFC 6749 section 1.3 and section 4.5, https://www.rfc-editor.org/rfc/rfc6749#section-4.5).
type GrantType string

const (
	// GrantAuthorizationCode is the authorization code grant type
	// (RFC 6749 section 4.1.3, https://www.rfc-editor.org/rfc/rfc6749#section-4.1.3).
	GrantAuthorizationCode GrantType = "authorization_code"
	// GrantClientCredentials is the client credentials grant type
	// (RFC 6749 section 4.4.2, https://www.rfc-editor.org/rfc/rfc6749#section-4.4.2).
	GrantClientCredentials GrantType = "client_credentials"
	// GrantRefreshToken is the refresh token grant type
	// (RFC 6749 section 6, https://www.rfc-editor.org/rfc/rfc6749#section-6).
	GrantRefreshToken GrantType = "refresh_token"
)

// ResponseType identifies an authorization endpoint response_type parameter value
// (RFC 6749 section 3.1.1, https://www.rfc-editor.org/rfc/rfc6749#section-3.1.1).
type ResponseType string

const (
	// ResponseTypeCode requests an authorization code
	// (RFC 6749 section 4.1.1, https://www.rfc-editor.org/rfc/rfc6749#section-4.1.1).
	// Implicit ("token") is intentionally omitted per RFC 9700 (see ARCHITECTURE.md).
	ResponseTypeCode ResponseType = "code"
)

// ClientType classifies a client as confidential or public based on its ability
// to maintain credential confidentiality
// (RFC 6749 section 2.1, https://www.rfc-editor.org/rfc/rfc6749#section-2.1).
type ClientType string

const (
	// ClientConfidential is a client capable of maintaining the confidentiality
	// of its credentials (RFC 6749 section 2.1, https://www.rfc-editor.org/rfc/rfc6749#section-2.1).
	ClientConfidential ClientType = "confidential"
	// ClientPublic is a client incapable of maintaining the confidentiality of
	// its credentials (RFC 6749 section 2.1, https://www.rfc-editor.org/rfc/rfc6749#section-2.1).
	ClientPublic ClientType = "public"
)

// ApplicationType classifies client deployment for redirect URI and PKCE policy
// enforcement (RFC 8252, https://www.rfc-editor.org/rfc/rfc8252; RFC 10017;
// OpenID Connect Dynamic Client Registration 1.0 section 2,
// https://openid.net/specs/openid-connect-registration-1_0.html#ClientMetadata).
// Empty means unspecified (legacy clients); validation stays backward compatible.
type ApplicationType string

const (
	// ApplicationTypeNative designates a native application installed on a user
	// device (RFC 8252, https://www.rfc-editor.org/rfc/rfc8252).
	ApplicationTypeNative ApplicationType = "native"
	// ApplicationTypeWeb designates a web or browser-based application
	// (RFC 10017 / OIDC Registration 1.0, see ARCHITECTURE.md).
	ApplicationTypeWeb ApplicationType = "web"
)

// AccessTokenFormat selects whether access tokens issued to a client are opaque
// reference strings or RFC 9068 signed JWTs
// (https://www.rfc-editor.org/rfc/rfc9068).
type AccessTokenFormat string

const (
	// AccessTokenFormatOpaque issues random opaque access tokens validated via
	// server-side store lookup or introspection (RFC 6749 / RFC 7662).
	AccessTokenFormatOpaque AccessTokenFormat = "opaque"
	// AccessTokenFormatJWT issues self-contained JWT access tokens with typ="at+jwt"
	// (RFC 9068 section 2.1, https://www.rfc-editor.org/rfc/rfc9068#section-2.1).
	AccessTokenFormatJWT AccessTokenFormat = "jwt"
)

// Client represents a registered OAuth 2.0 / OpenID Connect client
// (RFC 6749 section 2, https://www.rfc-editor.org/rfc/rfc6749#section-2).
// Client values are treated as immutable once stored unless replaced via
// ClientStore.SaveClient.
type Client struct {
	// ID is the client_id identifier (RFC 6749 section 2.2,
	// https://www.rfc-editor.org/rfc/rfc6749#section-2.2).
	ID string
	// SecretHash is the SHA-256 digest of the client_secret for confidential
	// clients; empty for public clients (see ARCHITECTURE.md).
	SecretHash []byte
	// Type distinguishes confidential and public clients (RFC 6749 section 2.1).
	Type ClientType
	// ApplicationType is optional: "native" (RFC 8252) or "web" (RFC 10017).
	ApplicationType ApplicationType
	// RedirectURIs are registered authorization redirection endpoints
	// (RFC 6749 section 3.1.2, https://www.rfc-editor.org/rfc/rfc6749#section-3.1.2).
	RedirectURIs []string
	// PostLogoutRedirectURIs are registered URIs for OpenID Connect RP-Initiated
	// Logout 1.0 (https://openid.net/specs/openid-connect-rpinitiated-1_0.html#ClientMetadata).
	PostLogoutRedirectURIs []string
	// FrontChannelLogoutURI is the RP iframe logout URL (OpenID Connect
	// Front-Channel Logout 1.0 section 2,
	// https://openid.net/specs/openid-connect-frontchannel-1_0.html#RPLogout).
	FrontChannelLogoutURI string
	// FrontChannelLogoutSessionRequired requires iss and sid query parameters on
	// front-channel logout requests (OpenID Connect Front-Channel Logout 1.0 section 2).
	FrontChannelLogoutSessionRequired bool
	// BackChannelLogoutURI is the RP server-to-server logout endpoint URL
	// (OpenID Connect Back-Channel Logout 1.0 section 2.2,
	// https://openid.net/specs/openid-connect-backchannel-1_0.html#BCRegistration).
	BackChannelLogoutURI string
	// BackChannelLogoutSessionRequired requires a sid claim in Back-Channel
	// Logout Tokens sent to this RP (OpenID Connect Back-Channel Logout 1.0 section 2.2).
	BackChannelLogoutSessionRequired bool
	// GrantTypes lists the grant types the client is authorized to use
	// (RFC 7591 section 2, https://www.rfc-editor.org/rfc/rfc7591#section-2).
	GrantTypes []GrantType
	// Scopes is the maximum set of scope values the client may request
	// (RFC 6749 section 3.3, https://www.rfc-editor.org/rfc/rfc6749#section-3.3).
	Scopes Scope
	// AccessTokenFormat defaults to AccessTokenFormatOpaque when empty (RFC 9068).
	AccessTokenFormat AccessTokenFormat
	// AccessTokenAudiences are JWT "aud" values when AccessTokenFormat is jwt
	// (RFC 9068 section 2.2, https://www.rfc-editor.org/rfc/rfc9068#section-2.2).
	// When empty, the authorization server issuer is used as the audience.
	AccessTokenAudiences []string
	// Resources are registered resource indicators (RFC 8707 section 2,
	// https://www.rfc-editor.org/rfc/rfc8707#section-2). Empty allows any valid resource.
	Resources []string
	// TokenEndpointAuthMethod selects client authentication at the token endpoint
	// (RFC 7591 section 2; empty defaults to secret/basic or none by client type).
	TokenEndpointAuthMethod string
	// TLSClientAuthSubjectDN is the expected certificate Subject DN for
	// tls_client_auth (RFC 8705 section 2.1.2, https://www.rfc-editor.org/rfc/rfc8705#section-2.1.2).
	TLSClientAuthSubjectDN string
	// TLSClientAuthSANDNS is the expected dNSName SAN for tls_client_auth
	// (RFC 8705 section 2.1.2, https://www.rfc-editor.org/rfc/rfc8705#section-2.1.2).
	TLSClientAuthSANDNS string
	// TLSClientAuthSANURI is the expected uniformResourceIdentifier SAN for
	// tls_client_auth (RFC 8705 section 2.1.2, https://www.rfc-editor.org/rfc/rfc8705#section-2.1.2).
	TLSClientAuthSANURI string
	// TLSClientAuthSANIP is the expected iPAddress SAN for tls_client_auth
	// (RFC 8705 section 2.1.2, https://www.rfc-editor.org/rfc/rfc8705#section-2.1.2).
	TLSClientAuthSANIP string
	// TLSClientAuthSANEmail is the expected rfc822Name SAN for tls_client_auth
	// (RFC 8705 section 2.1.2, https://www.rfc-editor.org/rfc/rfc8705#section-2.1.2).
	TLSClientAuthSANEmail string
	// TLSClientCertificateThumbprints are base64url SHA-256 certificate thumbprints
	// (x5t#S256) registered for self_signed_tls_client_auth
	// (RFC 8705 section 2.2, https://www.rfc-editor.org/rfc/rfc8705#section-2.2).
	TLSClientCertificateThumbprints []string
	// TLSCertificateBoundAccessTokens requests mTLS certificate-bound access tokens
	// (RFC 8705 section 3.4, https://www.rfc-editor.org/rfc/rfc8705#section-3.4).
	TLSCertificateBoundAccessTokens bool
	// JWKS holds the client's public keys for JAR request-object and
	// private_key_jwt assertion verification (RFC 9101 / RFC 7523).
	JWKS *jwk.Set
	// RequestObjectSigningAlgs lists allowed JWS algorithms for JAR and CIBA
	// request objects (RFC 9101 / OpenID CIBA); empty allows RS*/ES*.
	RequestObjectSigningAlgs []string
	// AuthorizationDetailTypes lists allowed RAR "type" values
	// (RFC 9396 section 10, https://www.rfc-editor.org/rfc/rfc9396#section-10);
	// empty allows any type.
	AuthorizationDetailTypes []string
	// RequiredAMR lists RFC 8176 amr values that authentication must satisfy
	// (all required, https://www.rfc-editor.org/rfc/rfc8176). Empty disables the policy check.
	RequiredAMR []string
	// RegistrationAccessTokenHash stores the SHA-256 digest of the RFC 7591
	// registration_access_token used to authenticate RFC 7592 management calls
	// (https://www.rfc-editor.org/rfc/rfc7592#section-2).
	RegistrationAccessTokenHash []byte
	// ClientIDIssuedAt is the issuance time for dynamically registered clients
	// (RFC 7591 section 3.2.1, https://www.rfc-editor.org/rfc/rfc7591#section-3.2.1).
	ClientIDIssuedAt time.Time
	// ClientName is the human-readable client name retained for RFC 7591/7592.
	ClientName string
	// ClientURI is the URL of the client's home page (RFC 7591 section 2).
	ClientURI string
	// LogoURI is the URL of a logo for the client (RFC 7591 section 2).
	LogoURI string
	// Contacts lists administrator contact strings for the client (RFC 7591 section 2).
	Contacts []string
	// TosURI is the URL of the client's terms of service (RFC 7591 section 2).
	TosURI string
	// PolicyURI is the URL of the client's privacy policy (RFC 7591 section 2).
	PolicyURI string
	// JWKSURI is the URL of the client's JWK Set document (RFC 7591 section 2).
	JWKSURI string
	// SoftwareID is a unique identifier for the client software (RFC 7591 section 2).
	SoftwareID string
	// SoftwareVersion is the version identifier for the client software (RFC 7591 section 2).
	SoftwareVersion string
	// BackchannelTokenDeliveryMode is the OpenID CIBA delivery mode: poll, ping,
	// or push (OpenID CIBA Core 1.0 section 4,
	// https://openid.net/specs/openid-client-initiated-backchannel-authentication-core-1_0.html#registration).
	// Empty defaults to poll when CIBA is enabled.
	BackchannelTokenDeliveryMode string
	// BackchannelUserCode enables the optional user_code parameter on CIBA requests
	// (OpenID CIBA Core 1.0 section 4).
	BackchannelUserCode bool
	// FAPICIBA enforces FAPI CIBA Profile constraints for this client
	// (https://openid.net/specs/openid-financial-api-ciba-ID1.html).
	FAPICIBA bool
}

// UsesJWTAccessTokens reports whether the client should receive RFC 9068 JWT
// access tokens (https://www.rfc-editor.org/rfc/rfc9068).
func (c *Client) UsesJWTAccessTokens() bool {
	return c != nil && c.AccessTokenFormat == AccessTokenFormatJWT
}

// AllowsGrant reports whether the client is registered to use grant type gt
// (RFC 6749 section 4.5 / RFC 7591 section 2, https://www.rfc-editor.org/rfc/rfc7591#section-2).
func (c *Client) AllowsGrant(gt GrantType) bool {
	for _, g := range c.GrantTypes {
		if g == gt {
			return true
		}
	}
	return false
}

// AllowsScope reports whether every requested scope value is permitted for the
// client (RFC 6749 section 3.3, https://www.rfc-editor.org/rfc/rfc6749#section-3.3).
func (c *Client) AllowsScope(requested Scope) bool {
	return c.Scopes.ContainsAll(requested)
}

// AuthorizationCode is a short-lived, single-use authorization code issued by
// the authorization endpoint and exchanged at the token endpoint
// (RFC 6749 section 4.1.2, https://www.rfc-editor.org/rfc/rfc6749#section-4.1.2).
//
// RFC 6749 section 4.1.2:
//
//	"A maximum authorization code lifetime of 10 minutes is RECOMMENDED."
type AuthorizationCode struct {
	// Code is the opaque authorization code value (or hash depending on store).
	Code string
	// ClientID is the client to which the code was issued (RFC 6749 section 4.1.3).
	ClientID string
	// RedirectURI is the exact redirect_uri from the authorization request,
	// verified on token exchange (RFC 6749 section 4.1.3).
	RedirectURI string
	// Scope is the granted scope set (RFC 6749 section 3.3).
	Scope Scope
	// ResourceOwner is the authenticated end-user subject identifier.
	ResourceOwner string
	// Resources are the granted RFC 8707 resource indicators.
	Resources []string
	// ExpiresAt is the instant after which the code must not be exchanged.
	ExpiresAt time.Time
	// PKCE holds the RFC 7636 code_challenge and method; nil when omitted.
	PKCE *PKCE
	// AuthorizationDetails are granted RFC 9396 rich authorization details.
	AuthorizationDetails []AuthorizationDetail
	// Nonce is the OpenID Connect Core 1.0 section 3.1.2.1 nonce bound to the ID Token.
	Nonce string
	// AuthTime is when the end-user authenticated (OIDC Core / RFC 9470 section 6).
	AuthTime time.Time
	// ACR is the Authentication Context Class Reference satisfied (OIDC Core / RFC 9470).
	ACR string
	// MaxAgeSet is true when max_age was present on the authorization request,
	// requiring auth_time in the resulting ID Token (RFC 9470 section 5).
	MaxAgeSet bool
	// AMR are RFC 8176 Authentication Method Reference values from authentication.
	AMR []string
	// SessionID is the OP session identifier (sid) bound at authorization time
	// (OpenID Connect Front-Channel Logout 1.0 section 3).
	SessionID string
}

// AccessToken is the server-side record for an issued access token
// (RFC 6749 section 1.4, https://www.rfc-editor.org/rfc/rfc6749#section-1.4).
// Only the SHA-256 hash of opaque tokens is persisted; the plaintext value is
// returned once to the client.
type AccessToken struct {
	// TokenHash is the SHA-256 digest of the plaintext access token.
	TokenHash []byte
	// ClientID is the client to which the token was issued.
	ClientID string
	// Scope is the granted access scope (RFC 6749 section 3.3).
	Scope Scope
	// ResourceOwner is the end-user subject; empty for client_credentials grants.
	ResourceOwner string
	// Resources are the audience-restricting RFC 8707 resource indicators.
	Resources []string
	// IssuedAt is when the token was minted.
	IssuedAt time.Time
	// ExpiresAt is when the token expires.
	ExpiresAt time.Time
	// RefreshTokenHash links to the companion refresh token when issued together.
	RefreshTokenHash []byte
	// ConfirmationJKT is the SHA-256 JWK thumbprint (cnf.jkt) when the token is
	// DPoP sender-constrained (RFC 9449 section 6.1, https://www.rfc-editor.org/rfc/rfc9449#section-6.1).
	ConfirmationJKT string
	// ConfirmationX5TS256 is the certificate SHA-256 thumbprint (cnf.x5t#S256)
	// for mTLS-bound tokens (RFC 8705 section 3.1, https://www.rfc-editor.org/rfc/rfc8705#section-3.1).
	ConfirmationX5TS256 string
	// AuthorizationDetails are RFC 9396 rich authorization details bound to the token.
	AuthorizationDetails []AuthorizationDetail
	// ActorSubject is the RFC 8693 actor (act.sub) when issued via token exchange
	// (https://www.rfc-editor.org/rfc/rfc8693#section-4.1).
	ActorSubject string
	// AuthTime is when the user authenticated, conveyed for step-up evaluation
	// (RFC 9470 section 6, https://www.rfc-editor.org/rfc/rfc9470#section-6).
	AuthTime time.Time
	// ACR is the authentication context class reference for step-up evaluation
	// (RFC 9470 section 6, https://www.rfc-editor.org/rfc/rfc9470#section-6).
	ACR string
}

// RefreshToken is the server-side record for an issued refresh token
// (RFC 6749 section 1.5 and section 6, https://www.rfc-editor.org/rfc/rfc6749#section-6).
// Refresh tokens are rotated on every use per RFC 9700 (see ARCHITECTURE.md).
type RefreshToken struct {
	// TokenHash is the SHA-256 digest of the plaintext refresh token.
	TokenHash []byte
	// ClientID is the client to which the refresh token is bound.
	ClientID string
	// Scope is the originally granted scope set (RFC 6749 section 6).
	Scope Scope
	// ResourceOwner is the end-user subject.
	ResourceOwner string
	// Resources are the originally granted RFC 8707 resource indicators.
	Resources []string
	// IssuedAt is when the refresh token was minted.
	IssuedAt time.Time
	// ExpiresAt is when the refresh token expires.
	ExpiresAt time.Time
	// ConfirmationJKT binds refresh tokens for public clients using DPoP
	// (RFC 9449 section 5, https://www.rfc-editor.org/rfc/rfc9449#section-5).
	ConfirmationJKT string
	// ConfirmationX5TS256 binds refresh tokens to an mTLS client certificate
	// (RFC 8705 section 4, https://www.rfc-editor.org/rfc/rfc8705#section-4).
	ConfirmationX5TS256 string
	// AuthorizationDetails are RFC 9396 rich authorization details preserved on refresh.
	AuthorizationDetails []AuthorizationDetail
	// AuthTime is preserved across refresh without updating (RFC 9470 section 6.1,
	// https://www.rfc-editor.org/rfc/rfc9470#section-6.1).
	AuthTime time.Time
	// ACR is preserved across refresh without updating (RFC 9470 section 6.1,
	// https://www.rfc-editor.org/rfc/rfc9470#section-6.1).
	ACR string
}

// TokenResponse represents a successful OAuth 2.0 / OpenID Connect token
// endpoint response (RFC 6749 section 5.1, https://www.rfc-editor.org/rfc/rfc6749#section-5.1).
type TokenResponse struct {
	// AccessToken is the issued access token (opaque string or RFC 9068 JWT).
	AccessToken string
	// TokenType is the token scheme, e.g. "Bearer" (RFC 6750) or "DPoP" (RFC 9449).
	TokenType string
	// ExpiresIn is the access token lifetime in seconds (RFC 6749 section 5.1).
	ExpiresIn int64
	// RefreshToken is the optional refresh token (RFC 6749 section 5.1).
	RefreshToken string
	// Scope is the space-delimited granted scope string (RFC 6749 section 5.1).
	Scope string
	// IssuedTokenType is the RFC 8693 section 2.2.1 issued_token_type URN,
	// required for token exchange responses (https://www.rfc-editor.org/rfc/rfc8693#section-2.2.1).
	IssuedTokenType string
	// IDToken is the signed OpenID Connect ID Token issued when scope includes
	// "openid" (OpenID Connect Core 1.0 section 3.1.3.3,
	// https://openid.net/specs/openid-connect-core-1_0.html#TokenResponse).
	IDToken string
}

// AuthorizeRequest holds parsed authorization endpoint parameters
// (RFC 6749 section 4.1.1, https://www.rfc-editor.org/rfc/rfc6749#section-4.1.1)
// along with PKCE, RFC 8707, PAR, JAR, RAR, OIDC, and RFC 9470 extensions.
type AuthorizeRequest struct {
	// ResponseType is the requested response_type (RFC 6749 section 3.1.1).
	ResponseType ResponseType
	// ClientID is the requesting client identifier (RFC 6749 section 4.1.1).
	ClientID string
	// RedirectURI is the client redirection URI (RFC 6749 section 3.1.2).
	RedirectURI string
	// Scope is the requested access scope (RFC 6749 section 3.3).
	Scope Scope
	// State is the opaque CSRF/state value echoed back to the client (RFC 6749 section 4.1.1).
	State string
	// CodeChallenge is the PKCE code_challenge (RFC 7636 section 4.3).
	CodeChallenge string
	// CodeChallengeMethod is the PKCE code_challenge_method (RFC 7636 section 4.3).
	CodeChallengeMethod string
	// Resources are RFC 8707 resource indicators (https://www.rfc-editor.org/rfc/rfc8707#section-2).
	Resources []string
	// RequestURI is an RFC 9126 PAR or RFC 9101 JAR request_uri reference.
	RequestURI string
	// Request is an inline RFC 9101 JAR signed request object JWT.
	Request string
	// AuthorizationDetails are RFC 9396 rich authorization details.
	AuthorizationDetails []AuthorizationDetail
	// Nonce is the OpenID Connect Core 1.0 section 3.1.2.1 nonce parameter.
	Nonce string
	// ACRValues are preference-ordered acr_values (OIDC Core / RFC 9470 section 4).
	ACRValues []string
	// MaxAge is the allowable elapsed time in seconds since last active
	// authentication (OIDC Core / RFC 9470 section 4).
	MaxAge int
	// MaxAgeSet is true when max_age was explicitly present on the request.
	MaxAgeSet bool
}

// AuthorizeResult is returned after successful resource owner authorization
// (RFC 6749 section 4.1.2, https://www.rfc-editor.org/rfc/rfc6749#section-4.1.2).
type AuthorizeResult struct {
	// Code is the newly generated authorization code.
	Code string
	// State is the client's state parameter echoed unchanged.
	State string
	// SessionState is the OpenID Connect Session Management 1.0 section 3
	// session_state parameter returned on OIDC authorization responses
	// (https://openid.net/specs/openid-connect-session-1_0.html#CreatingUpdatingSessions).
	SessionState string
	// SessionID is the OP session identifier ("sid") bound to this authorization
	// so the HTTP transport can set the op_browser_state cookie for the OP iframe.
	SessionID string
}

// TokenTypeHint advises the revocation or introspection endpoint which token
// store to search first (RFC 7009 section 2.1, https://www.rfc-editor.org/rfc/rfc7009#section-2.1;
// RFC 7662 section 2.1, https://www.rfc-editor.org/rfc/rfc7662#section-2.1).
type TokenTypeHint string

const (
	// TokenTypeHintAccessToken hints that the presented token is an access token
	// (RFC 7009 section 2.1 / RFC 7662 section 2.1).
	TokenTypeHintAccessToken TokenTypeHint = "access_token"
	// TokenTypeHintRefreshToken hints that the presented token is a refresh token
	// (RFC 7009 section 2.1 / RFC 7662 section 2.1).
	TokenTypeHintRefreshToken TokenTypeHint = "refresh_token"
)

// RevokeRequest holds token revocation endpoint parameters
// (RFC 7009 section 2.1, https://www.rfc-editor.org/rfc/rfc7009#section-2.1).
type RevokeRequest struct {
	// Token is the access or refresh token to revoke.
	Token string
	// TokenTypeHint is the optional hint about the token type.
	TokenTypeHint TokenTypeHint
	// ClientID is the authenticated client identifier.
	ClientID string
	// ClientSecret is the client secret when using secret authentication.
	ClientSecret string
}

// LogoutRequest holds OpenID Connect RP-Initiated Logout 1.0 parameters
// (https://openid.net/specs/openid-connect-rpinitiated-1_0.html#RPLogout).
type LogoutRequest struct {
	// IDTokenHint is a previously issued ID Token passed as a hint about the
	// user's session (OIDC RP-Initiated Logout 1.0 section 2).
	IDTokenHint string
	// ClientID identifies the Relying Party requesting logout.
	ClientID string
	// PostLogoutRedirectURI is the URL to redirect the user-agent to after logout.
	PostLogoutRedirectURI string
	// State is an opaque value echoed back on PostLogoutRedirectURI.
	State string
}

// LogoutResult is the outcome of RP-Initiated Logout and any associated
// Front-Channel Logout 1.0 notifications
// (https://openid.net/specs/openid-connect-rpinitiated-1_0.html;
// https://openid.net/specs/openid-connect-frontchannel-1_0.html).
type LogoutResult struct {
	// RedirectURI is the validated absolute post-logout redirect URL, if any.
	RedirectURI string
	// Subject is the logged-out end-user subject identifier.
	Subject string
	// ClientID is the initiating Relying Party client identifier.
	ClientID string
	// SessionID is the terminated OP session identifier (sid).
	SessionID string
	// FrontChannelLogoutURLs are RP iframe logout URLs to render on the logout
	// page (OpenID Connect Front-Channel Logout 1.0 section 2).
	FrontChannelLogoutURLs []string
	// BackChannelLogoutResults records the delivery outcome for each RP with a
	// registered backchannel_logout_uri (OpenID Connect Back-Channel Logout 1.0).
	BackChannelLogoutResults []BackChannelLogoutDelivery
}

// IntrospectRequest holds token introspection endpoint parameters
// (RFC 7662 section 2.1, https://www.rfc-editor.org/rfc/rfc7662#section-2.1).
type IntrospectRequest struct {
	// Token is the access or refresh token to introspect.
	Token string
	// TokenTypeHint is the optional hint about the token type.
	TokenTypeHint TokenTypeHint
	// ClientID is the authenticated caller client identifier.
	ClientID string
	// ClientSecret is the caller client secret when using secret authentication.
	ClientSecret string
}

// IntrospectionResult is the token introspection response payload
// (RFC 7662 section 2.2, https://www.rfc-editor.org/rfc/rfc7662#section-2.2).
// When Active is false, serializers must emit only {"active": false}.
type IntrospectionResult struct {
	// Active reports whether the presented token is currently active (RFC 7662 section 2.2).
	Active bool
	// Scope is the space-delimited scope string associated with the token.
	Scope string
	// ClientID is the client identifier for the token.
	ClientID string
	// Username is the human-readable identifier for the resource owner.
	Username string
	// Sub is the subject identifier of the token.
	Sub string
	// Aud lists intended audiences (RFC 7662 / RFC 8707).
	Aud []string
	// TokenType is the token type, e.g. "Bearer" or "DPoP".
	TokenType string
	// Exp is the expiration timestamp in Unix seconds.
	Exp int64
	// Iat is the issuance timestamp in Unix seconds.
	Iat int64
	// AuthTime is seconds since epoch of the authentication event
	// (RFC 9470 section 6.2, https://www.rfc-editor.org/rfc/rfc9470#section-6.2).
	AuthTime int64
	// ACR is the authentication context class reference
	// (RFC 9470 section 6.2, https://www.rfc-editor.org/rfc/rfc9470#section-6.2).
	ACR string
	// Confirmation is the RFC 7800 cnf member (e.g. jkt for DPoP or x5t#S256 for mTLS).
	Confirmation *jwt.Confirmation
	// AuthorizationDetails are RFC 9396 rich authorization details.
	AuthorizationDetails []AuthorizationDetail
	// Act is the RFC 8693 section 4.1 actor claim when present.
	Act map[string]any
}

// TokenRequest holds parsed token endpoint parameters across all supported
// grant types and client authentication methods
// (RFC 6749 section 3.2, https://www.rfc-editor.org/rfc/rfc6749#section-3.2).
type TokenRequest struct {
	// GrantType is the requested grant_type (RFC 6749 section 3.2).
	GrantType GrantType
	// Code is the authorization code for GrantAuthorizationCode (RFC 6749 section 4.1.3).
	Code string
	// RedirectURI is the redirect_uri for GrantAuthorizationCode (RFC 6749 section 4.1.3).
	RedirectURI string
	// RefreshToken is the refresh token for GrantRefreshToken (RFC 6749 section 6).
	RefreshToken string
	// DeviceCode is the device_code for GrantDeviceCode (RFC 8628 section 3.4).
	DeviceCode string
	// AuthReqID is the auth_req_id for GrantCIBA (OpenID CIBA Core 1.0 section 10.1).
	AuthReqID string
	// Scope is the optional requested scope (RFC 6749 section 3.3).
	Scope Scope
	// ClientID is the client_id from Basic auth or form body (RFC 6749 section 2.3).
	ClientID string
	// ClientSecret is the client_secret from Basic auth or form body (RFC 6749 section 2.3).
	ClientSecret string
	// CodeVerifier is the PKCE code_verifier (RFC 7636 section 4.5).
	CodeVerifier string
	// Resources are RFC 8707 resource indicators (https://www.rfc-editor.org/rfc/rfc8707#section-2).
	Resources []string
	// DPoP is an optional verified proof from the DPoP HTTP header
	// (RFC 9449 section 5, https://www.rfc-editor.org/rfc/rfc9449#section-5).
	DPoP *DPoPProof
	// ClientCertificate is the TLS peer certificate presented on the token
	// request connection (RFC 8705 section 2, https://www.rfc-editor.org/rfc/rfc8705#section-2).
	ClientCertificate *x509.Certificate
	// AuthorizationDetails refines or requests RFC 9396 rich authorization details.
	AuthorizationDetails []AuthorizationDetail
	// ClientAssertion is the RFC 7521 section 4.2 client_assertion value.
	ClientAssertion string
	// ClientAssertionType is the RFC 7521 section 4.2 client_assertion_type URN.
	ClientAssertionType string
	// Assertion is the RFC 7521 section 4.1 assertion for JWT/SAML bearer grants.
	Assertion string
	// SubjectToken is the RFC 8693 section 2.1 subject_token for token exchange.
	SubjectToken string
	// SubjectTokenType is the RFC 8693 section 2.1 subject_token_type URN.
	SubjectTokenType string
	// ActorToken is the optional RFC 8693 section 2.1 actor_token.
	ActorToken string
	// ActorTokenType is the RFC 8693 section 2.1 actor_token_type URN.
	ActorTokenType string
	// RequestedTokenType is the optional RFC 8693 section 2.1 requested_token_type URN.
	RequestedTokenType string
	// Audiences are logical target service names from the RFC 8693 section 2.1
	// audience parameter.
	Audiences []string
}
