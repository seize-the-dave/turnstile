package oauth2

// GrantTypeTokenExchange is the token endpoint grant_type URN for OAuth 2.0
// Token Exchange (RFC 8693 section 2.1, https://www.rfc-editor.org/rfc/rfc8693#section-2.1).
const GrantTypeTokenExchange GrantType = "urn:ietf:params:oauth:grant-type:token-exchange"

// Token type identifier URNs used in subject_token_type, actor_token_type,
// requested_token_type, and issued_token_type parameters
// (RFC 8693 section 3, https://www.rfc-editor.org/rfc/rfc8693#section-3).
const (
	// TokenTypeAccessToken identifies an OAuth 2.0 access token (RFC 8693 section 3).
	TokenTypeAccessToken = "urn:ietf:params:oauth:token-type:access_token"
	// TokenTypeRefreshToken identifies an OAuth 2.0 refresh token (RFC 8693 section 3).
	TokenTypeRefreshToken = "urn:ietf:params:oauth:token-type:refresh_token"
	// TokenTypeJWT identifies a JSON Web Token (RFC 8693 section 3).
	TokenTypeJWT = "urn:ietf:params:oauth:token-type:jwt"
	// TokenTypeIDToken identifies an OpenID Connect ID Token (RFC 8693 section 3).
	TokenTypeIDToken = "urn:ietf:params:oauth:token-type:id_token"
	// TokenTypeSAML2 identifies a base64url-encoded SAML 2.0 assertion (RFC 8693 section 3).
	TokenTypeSAML2 = "urn:ietf:params:oauth:token-type:saml2"
)

// SupportedTokenExchangeSubjectTypes returns the RFC 8693 section 3 token type
// URNs that this authorization server accepts for subject_token and actor_token
// (https://www.rfc-editor.org/rfc/rfc8693#section-3).
func SupportedTokenExchangeSubjectTypes() []string {
	return []string{TokenTypeAccessToken, TokenTypeRefreshToken, TokenTypeJWT}
}

// SupportedTokenExchangeRequestedTypes returns the RFC 8693 section 3 token
// type URNs that this authorization server can issue as issued_token_type
// (https://www.rfc-editor.org/rfc/rfc8693#section-3).
func SupportedTokenExchangeRequestedTypes() []string {
	return []string{TokenTypeAccessToken, TokenTypeJWT}
}

// NormalizeRequestedTokenType resolves an omitted requested_token_type to the
// default TokenTypeAccessToken (RFC 8693 section 2.1,
// https://www.rfc-editor.org/rfc/rfc8693#section-2.1).
func NormalizeRequestedTokenType(requested string) string {
	if requested == "" {
		return TokenTypeAccessToken
	}
	return requested
}
