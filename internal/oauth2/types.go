// Package oauth2 implements RFC 6749 OAuth 2.0 authorization server domain types.
package oauth2

import (
	"crypto/x509"
	"time"

	"go-auth/internal/jwk"
	"go-auth/internal/jwt"
)

// GrantType identifies an OAuth 2.0 grant type (RFC 6749 section 4.5).
type GrantType string

const (
	GrantAuthorizationCode GrantType = "authorization_code"
	GrantClientCredentials GrantType = "client_credentials"
	GrantRefreshToken      GrantType = "refresh_token"
)

// ResponseType identifies an authorization endpoint response type (RFC 6749 section 3.1.1).
type ResponseType string

const (
	ResponseTypeCode ResponseType = "code"
)

// ClientType is confidential or public (RFC 6749 section 2.1).
type ClientType string

const (
	ClientConfidential ClientType = "confidential"
	ClientPublic       ClientType = "public"
)

// ApplicationType classifies client deployment for AS policy (RFC 8252 / RFC 10017).
// Empty means unspecified (legacy clients); validation stays backward compatible.
type ApplicationType string

const (
	ApplicationTypeNative ApplicationType = "native"
	ApplicationTypeWeb    ApplicationType = "web"
)

// AccessTokenFormat selects opaque vs JWT access tokens (RFC 9068).
type AccessTokenFormat string

const (
	AccessTokenFormatOpaque AccessTokenFormat = "opaque"
	AccessTokenFormatJWT    AccessTokenFormat = "jwt"
)

// Client represents a registered OAuth 2.0 client (RFC 6749 section 2).
type Client struct {
	ID         string
	SecretHash []byte // empty for public clients
	Type       ClientType
	// ApplicationType is optional: "native" (RFC 8252) or "web" (RFC 10017).
	ApplicationType ApplicationType
	RedirectURIs    []string
	// PostLogoutRedirectURIs are registered URIs for OIDC RP-Initiated Logout.
	PostLogoutRedirectURIs []string
	// FrontChannelLogoutURI is the RP iframe logout URL (OIDC Front-Channel Logout 1.0).
	FrontChannelLogoutURI string
	// FrontChannelLogoutSessionRequired requires iss+sid on front-channel logout requests.
	FrontChannelLogoutSessionRequired bool
	GrantTypes                        []GrantType
	Scopes                            Scope
	// AccessTokenFormat defaults to opaque when empty.
	AccessTokenFormat AccessTokenFormat
	// AccessTokenAudiences are JWT "aud" values when AccessTokenFormat is jwt.
	// When empty, the authorization server issuer is used as the audience.
	AccessTokenAudiences []string
	// Resources are registered resource indicators (RFC 8707). Empty allows any valid resource.
	Resources []string
	// TokenEndpointAuthMethod selects client authentication (empty = secret/basic/none by client type).
	TokenEndpointAuthMethod string
	// TLS client auth subject indicators (RFC 8705 §2.1); use exactly one for tls_client_auth.
	TLSClientAuthSubjectDN string
	TLSClientAuthSANDNS    string
	TLSClientAuthSANURI    string
	TLSClientAuthSANIP     string
	TLSClientAuthSANEmail  string
	// TLSClientCertificateThumbprints are x5t#S256 values for self_signed_tls_client_auth.
	TLSClientCertificateThumbprints []string
	// TLSCertificateBoundAccessTokens requests certificate-bound access tokens (RFC 8705 §3.4).
	TLSCertificateBoundAccessTokens bool
	// JWKS holds public keys for JAR request-object verification (RFC 9101).
	JWKS *jwk.Set
	// RequestObjectSigningAlgs lists allowed algs for JAR; empty allows RS*/ES*.
	RequestObjectSigningAlgs []string
	// AuthorizationDetailTypes lists allowed RAR type values (RFC 9396); empty allows any.
	AuthorizationDetailTypes []string
	// RequiredAMR lists RFC 8176 amr values that authentication must satisfy (all required).
	// Empty disables the policy check.
	RequiredAMR []string
	// RegistrationAccessTokenHash stores the RFC 7591 registration_access_token digest (RFC 7592).
	RegistrationAccessTokenHash []byte
	// ClientIDIssuedAt is set for dynamically registered clients (RFC 7591 client_id_issued_at).
	ClientIDIssuedAt time.Time
	// Display / registration metadata retained for RFC 7592 read/update responses.
	ClientName      string
	ClientURI       string
	LogoURI         string
	Contacts        []string
	TosURI          string
	PolicyURI       string
	JWKSURI         string
	SoftwareID      string
	SoftwareVersion string
	// BackchannelTokenDeliveryMode is OpenID CIBA poll|ping|push (empty defaults to poll when CIBA is enabled).
	BackchannelTokenDeliveryMode string
	// BackchannelUserCode enables the optional user_code parameter on CIBA requests.
	BackchannelUserCode bool
	// FAPICIBA enforces FAPI CIBA Profile constraints for this client.
	FAPICIBA bool
}

// UsesJWTAccessTokens reports whether the client should receive RFC 9068 JWT access tokens.
func (c *Client) UsesJWTAccessTokens() bool {
	return c != nil && c.AccessTokenFormat == AccessTokenFormatJWT
}

// AllowsGrant returns true if the client is registered for the grant type.
func (c *Client) AllowsGrant(gt GrantType) bool {
	for _, g := range c.GrantTypes {
		if g == gt {
			return true
		}
	}
	return false
}

// AllowsScope returns true if every requested scope is permitted for the client.
func (c *Client) AllowsScope(requested Scope) bool {
	return c.Scopes.ContainsAll(requested)
}

// AuthorizationCode is a short-lived, single-use authorization code (RFC 6749 section 4.1).
type AuthorizationCode struct {
	Code          string
	ClientID      string
	RedirectURI   string
	Scope         Scope
	ResourceOwner string
	Resources     []string // RFC 8707
	ExpiresAt     time.Time
	// PKCE (RFC 7636); nil when authorization request omitted code_challenge.
	PKCE *PKCE
	// AuthorizationDetails are RFC 9396 rich authorization details.
	AuthorizationDetails []AuthorizationDetail
	// Nonce is the OpenID Connect nonce from the authorization request.
	Nonce string
	// AuthTime is when the end-user authenticated (OIDC auth_time / RFC 9470).
	AuthTime time.Time
	// ACR is the Authentication Context Class Reference satisfied (OIDC / RFC 9470).
	ACR string
	// MaxAgeSet is true when the authorization request included max_age (forces auth_time).
	MaxAgeSet bool
	// AMR are RFC 8176 Authentication Method Reference values from authentication.
	AMR []string
	// SessionID is the OP session identifier (OIDC sid) bound at authorization time.
	SessionID string
}

// AccessToken record stored server-side; plain token is returned once to the client.
type AccessToken struct {
	TokenHash        []byte
	ClientID         string
	Scope            Scope
	ResourceOwner    string // empty for client_credentials
	Resources        []string
	IssuedAt         time.Time
	ExpiresAt        time.Time
	RefreshTokenHash []byte // link to refresh token when issued together
	// ConfirmationJKT is the DPoP JWK thumbprint when the token is sender-constrained (RFC 9449).
	ConfirmationJKT string
	// ConfirmationX5TS256 is the certificate thumbprint for mTLS-bound tokens (RFC 8705).
	ConfirmationX5TS256 string
	// AuthorizationDetails are RFC 9396 rich authorization details.
	AuthorizationDetails []AuthorizationDetail
	// ActorSubject is the RFC 8693 actor (act.sub) when issued via token exchange.
	ActorSubject string
	// AuthTime / ACR convey the authentication event for step-up (RFC 9470 §6).
	AuthTime time.Time
	ACR      string
}

// RefreshToken record for refresh grant (RFC 6749 section 6).
type RefreshToken struct {
	TokenHash     []byte
	ClientID      string
	Scope         Scope
	ResourceOwner string
	Resources     []string
	IssuedAt      time.Time
	ExpiresAt     time.Time
	// ConfirmationJKT binds refresh tokens for public clients using DPoP (RFC 9449).
	ConfirmationJKT string
	// ConfirmationX5TS256 binds refresh tokens to an mTLS client certificate (RFC 8705 §4).
	ConfirmationX5TS256 string
	// AuthorizationDetails are RFC 9396 rich authorization details.
	AuthorizationDetails []AuthorizationDetail
	// AuthTime / ACR are preserved across refresh (RFC 9470 §6.1).
	AuthTime time.Time
	ACR      string
}

// TokenResponse is a successful token endpoint response (RFC 6749 section 5.1).
type TokenResponse struct {
	AccessToken  string
	TokenType    string
	ExpiresIn    int64
	RefreshToken string
	Scope        string
	// IssuedTokenType is required for RFC 8693 token exchange responses.
	IssuedTokenType string
	// IDToken is the OpenID Connect ID Token (when scope includes openid).
	IDToken string
}

// AuthorizeRequest holds validated authorization endpoint parameters.
type AuthorizeRequest struct {
	ResponseType         ResponseType
	ClientID             string
	RedirectURI          string
	Scope                Scope
	State                string
	CodeChallenge        string
	CodeChallengeMethod  string
	Resources            []string              // RFC 8707
	RequestURI           string                // RFC 9126 PAR / RFC 9101 JAR
	Request              string                // RFC 9101 JAR request object JWT
	AuthorizationDetails []AuthorizationDetail // RFC 9396
	Nonce                string                // OpenID Connect Core
	ACRValues            []string              // OIDC / RFC 9470 acr_values (preference order)
	MaxAge               int                   // OIDC / RFC 9470 max_age seconds
	MaxAgeSet            bool                  // true when max_age was present on the request
}

// AuthorizeResult is returned after successful resource owner authorization.
type AuthorizeResult struct {
	Code  string
	State string
}

// TokenTypeHint suggests access or refresh token for revocation (RFC 7009 section 2.1).
type TokenTypeHint string

const (
	TokenTypeHintAccessToken  TokenTypeHint = "access_token"
	TokenTypeHintRefreshToken TokenTypeHint = "refresh_token"
)

// RevokeRequest holds token revocation endpoint parameters (RFC 7009).
type RevokeRequest struct {
	Token         string
	TokenTypeHint TokenTypeHint
	ClientID      string
	ClientSecret  string
}

// LogoutRequest holds OpenID Connect RP-Initiated Logout parameters.
type LogoutRequest struct {
	IDTokenHint           string
	ClientID              string
	PostLogoutRedirectURI string
	State                 string
}

// LogoutResult is the outcome of RP-Initiated Logout (and related front-channel side-effects).
type LogoutResult struct {
	// RedirectURI is the absolute URL to redirect the user agent to, if any.
	RedirectURI string
	Subject     string
	ClientID    string
	SessionID   string
	// FrontChannelLogoutURLs are RP iframe targets (OIDC Front-Channel Logout 1.0).
	FrontChannelLogoutURLs []string
}

// IntrospectRequest holds token introspection parameters (RFC 7662).
type IntrospectRequest struct {
	Token         string
	TokenTypeHint TokenTypeHint
	ClientID      string
	ClientSecret  string
}

// IntrospectionResult is the introspection outcome (RFC 7662 section 2).
type IntrospectionResult struct {
	Active    bool
	Scope     string
	ClientID  string
	Username  string
	Sub       string
	Aud       []string
	TokenType string
	Exp       int64
	Iat       int64
	// AuthTime is seconds since epoch of the authentication event (RFC 9470 §6.2).
	AuthTime int64
	// ACR is the authentication context class reference (RFC 9470 §6.2).
	ACR string
	// Confirmation is RFC 7800 cnf (e.g. jkt for DPoP-bound tokens).
	Confirmation *jwt.Confirmation
	// AuthorizationDetails are RFC 9396 rich authorization details.
	AuthorizationDetails []AuthorizationDetail
	// Act is the RFC 8693 actor claim when present.
	Act map[string]any
}

// TokenRequest holds token endpoint parameters after parsing.
type TokenRequest struct {
	GrantType    GrantType
	Code         string
	RedirectURI  string
	RefreshToken string
	DeviceCode   string
	AuthReqID    string // OpenID CIBA auth_req_id
	Scope        Scope
	ClientID     string
	ClientSecret string
	CodeVerifier string
	Resources    []string // RFC 8707
	// DPoP is an optional verified proof from the DPoP header (RFC 9449).
	DPoP *DPoPProof
	// ClientCertificate is the TLS client cert from the token request connection (RFC 8705).
	ClientCertificate *x509.Certificate
	// AuthorizationDetails may refine access on token requests that support it (RFC 9396).
	AuthorizationDetails []AuthorizationDetail
	// ClientAssertion / ClientAssertionType are RFC 7521 client authentication assertions.
	ClientAssertion     string
	ClientAssertionType string
	// Assertion is the RFC 7521 authorization grant assertion (with GrantTypeJWTBearer / SAML).
	Assertion string
	// Token exchange (RFC 8693).
	SubjectToken       string
	SubjectTokenType   string
	ActorToken         string
	ActorTokenType     string
	RequestedTokenType string
	Audiences          []string // logical audience names (RFC 8693 audience parameter)
}
