package oauth2

// RFC 7591 Dynamic Client Registration error codes (§3.2.2).
const (
	ErrInvalidRedirectURI          ErrorCode = "invalid_redirect_uri"
	ErrInvalidClientMetadata       ErrorCode = "invalid_client_metadata"
	ErrInvalidSoftwareStatement    ErrorCode = "invalid_software_statement"
	ErrUnapprovedSoftwareStatement ErrorCode = "unapproved_software_statement"
)

// RegistrationRequest is client metadata submitted to POST /register (RFC 7591 §2).
type RegistrationRequest struct {
	RedirectURIs            []string `json:"redirect_uris,omitempty"`
	TokenEndpointAuthMethod string   `json:"token_endpoint_auth_method,omitempty"`
	GrantTypes              []string `json:"grant_types,omitempty"`
	ResponseTypes           []string `json:"response_types,omitempty"`
	ClientName              string   `json:"client_name,omitempty"`
	ClientURI               string   `json:"client_uri,omitempty"`
	LogoURI                 string   `json:"logo_uri,omitempty"`
	Scope                   string   `json:"scope,omitempty"`
	Contacts                []string `json:"contacts,omitempty"`
	TosURI                  string   `json:"tos_uri,omitempty"`
	PolicyURI               string   `json:"policy_uri,omitempty"`
	JWKSURI                 string   `json:"jwks_uri,omitempty"`
	SoftwareID              string   `json:"software_id,omitempty"`
	SoftwareVersion         string   `json:"software_version,omitempty"`
	SoftwareStatement       string   `json:"software_statement,omitempty"`
	// ApplicationType is an OIDC Dynamic Client Registration extension (native|web).
	ApplicationType string `json:"application_type,omitempty"`
	// PostLogoutRedirectURIs is an OIDC RP-Initiated Logout client metadata extension.
	PostLogoutRedirectURIs []string `json:"post_logout_redirect_uris,omitempty"`
	// FrontChannelLogoutURI is an OIDC Front-Channel Logout client metadata extension.
	FrontChannelLogoutURI string `json:"frontchannel_logout_uri,omitempty"`
	// FrontChannelLogoutSessionRequired requests iss+sid on front-channel logout.
	FrontChannelLogoutSessionRequired *bool `json:"frontchannel_logout_session_required,omitempty"`
}

// RegistrationUpdateRequest is the JSON body for PUT /register/{client_id} (RFC 7592 §2.2).
type RegistrationUpdateRequest struct {
	ClientID     string `json:"client_id"`
	ClientSecret string `json:"client_secret,omitempty"`
	RegistrationRequest
}

// RegistrationResponse is returned on successful registration (RFC 7591 §3.2.1).
type RegistrationResponse struct {
	ClientID                string   `json:"client_id"`
	ClientSecret            string   `json:"client_secret,omitempty"`
	ClientIDIssuedAt        int64    `json:"client_id_issued_at,omitempty"`
	ClientSecretExpiresAt   int64    `json:"client_secret_expires_at"`
	RegistrationAccessToken string   `json:"registration_access_token,omitempty"`
	RegistrationClientURI   string   `json:"registration_client_uri,omitempty"`
	RedirectURIs            []string `json:"redirect_uris,omitempty"`
	TokenEndpointAuthMethod string   `json:"token_endpoint_auth_method,omitempty"`
	GrantTypes              []string `json:"grant_types,omitempty"`
	ResponseTypes           []string `json:"response_types,omitempty"`
	ClientName              string   `json:"client_name,omitempty"`
	ClientURI               string   `json:"client_uri,omitempty"`
	LogoURI                 string   `json:"logo_uri,omitempty"`
	Scope                   string   `json:"scope,omitempty"`
	Contacts                []string `json:"contacts,omitempty"`
	TosURI                  string   `json:"tos_uri,omitempty"`
	PolicyURI               string   `json:"policy_uri,omitempty"`
	JWKSURI                 string   `json:"jwks_uri,omitempty"`
	SoftwareID              string   `json:"software_id,omitempty"`
	SoftwareVersion         string   `json:"software_version,omitempty"`
	ApplicationType                       string   `json:"application_type,omitempty"`
	PostLogoutRedirectURIs                []string `json:"post_logout_redirect_uris,omitempty"`
	FrontChannelLogoutURI                 string   `json:"frontchannel_logout_uri,omitempty"`
	FrontChannelLogoutSessionRequired     bool     `json:"frontchannel_logout_session_required,omitempty"`
}

// RegistrationPolicy controls access to the dynamic registration endpoint.
//
// Policy decision (issue #35): open registration is allowed when RequireInitialAccessToken
// is false (default for local demos). Production deployments SHOULD set
// RequireInitialAccessToken and configure InitialAccessTokenHashes (RFC 7591 §3.1.1).
type RegistrationPolicy struct {
	RequireInitialAccessToken bool
	// InitialAccessTokenHashes are SHA-256 digests of accepted initial access tokens.
	InitialAccessTokenHashes [][]byte
}

// AllowsBearer reports whether the given Bearer token satisfies the registration policy.
func (p RegistrationPolicy) AllowsBearer(token string) bool {
	if !p.RequireInitialAccessToken {
		return true
	}
	if token == "" || len(p.InitialAccessTokenHashes) == 0 {
		return false
	}
	for _, hash := range p.InitialAccessTokenHashes {
		if SecretEqual(token, hash) {
			return true
		}
	}
	return false
}
