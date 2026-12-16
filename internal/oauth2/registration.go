package oauth2

// Dynamic Client Registration error codes (RFC 7591 section 3.2.2,
// https://www.rfc-editor.org/rfc/rfc7591#section-3.2.2).
const (
	// ErrInvalidRedirectURI indicates one or more redirect_uris are invalid
	// (RFC 7591 section 3.2.2).
	ErrInvalidRedirectURI ErrorCode = "invalid_redirect_uri"
	// ErrInvalidClientMetadata indicates one or more client metadata fields are
	// invalid or prohibited by AS policy (RFC 7591 section 3.2.2).
	ErrInvalidClientMetadata ErrorCode = "invalid_client_metadata"
	// ErrInvalidSoftwareStatement indicates the presented software_statement is
	// malformed or fails signature verification (RFC 7591 section 3.2.2).
	ErrInvalidSoftwareStatement ErrorCode = "invalid_software_statement"
	// ErrUnapprovedSoftwareStatement indicates the presented software_statement
	// is not approved by the authorization server (RFC 7591 section 3.2.2).
	ErrUnapprovedSoftwareStatement ErrorCode = "unapproved_software_statement"
)

// RegistrationRequest is the client metadata JSON payload submitted to
// POST /register (RFC 7591 section 2 and section 3.1,
// https://www.rfc-editor.org/rfc/rfc7591#section-2), extended with OpenID
// Connect Dynamic Client Registration and Logout metadata fields.
type RegistrationRequest struct {
	// RedirectURIs are the client's redirection endpoint URIs (RFC 7591 section 2).
	RedirectURIs []string `json:"redirect_uris,omitempty"`
	// TokenEndpointAuthMethod is the requested token endpoint authentication method (RFC 7591 section 2).
	TokenEndpointAuthMethod string `json:"token_endpoint_auth_method,omitempty"`
	// GrantTypes are the OAuth 2.0 grant types the client will use (RFC 7591 section 2).
	GrantTypes []string `json:"grant_types,omitempty"`
	// ResponseTypes are the OAuth 2.0 response types the client will use (RFC 7591 section 2).
	ResponseTypes []string `json:"response_types,omitempty"`
	// ClientName is the human-readable name of the client (RFC 7591 section 2).
	ClientName string `json:"client_name,omitempty"`
	// ClientURI is the URL of the client's home page (RFC 7591 section 2).
	ClientURI string `json:"client_uri,omitempty"`
	// LogoURI is the URL of a logo for the client (RFC 7591 section 2).
	LogoURI string `json:"logo_uri,omitempty"`
	// Scope is a space-separated list of scope values the client may request (RFC 7591 section 2).
	Scope string `json:"scope,omitempty"`
	// Contacts lists ways to contact people responsible for the client (RFC 7591 section 2).
	Contacts []string `json:"contacts,omitempty"`
	// TosURI is the URL of the client's terms of service (RFC 7591 section 2).
	TosURI string `json:"tos_uri,omitempty"`
	// PolicyURI is the URL of the client's privacy policy (RFC 7591 section 2).
	PolicyURI string `json:"policy_uri,omitempty"`
	// JWKSURI is the URL of the client's public JWK Set document (RFC 7591 section 2).
	JWKSURI string `json:"jwks_uri,omitempty"`
	// SoftwareID is a unique identifier for the client software (RFC 7591 section 2).
	SoftwareID string `json:"software_id,omitempty"`
	// SoftwareVersion is a version identifier for the client software (RFC 7591 section 2).
	SoftwareVersion string `json:"software_version,omitempty"`
	// SoftwareStatement is an optional signed JWT asserting client metadata (RFC 7591 section 2.3).
	SoftwareStatement string `json:"software_statement,omitempty"`
	// ApplicationType is an OIDC Dynamic Client Registration extension ("native" or "web",
	// https://openid.net/specs/openid-connect-registration-1_0.html#ClientMetadata).
	ApplicationType string `json:"application_type,omitempty"`
	// PostLogoutRedirectURIs is an OIDC RP-Initiated Logout 1.0 client metadata extension.
	PostLogoutRedirectURIs []string `json:"post_logout_redirect_uris,omitempty"`
	// FrontChannelLogoutURI is an OIDC Front-Channel Logout 1.0 client metadata extension.
	FrontChannelLogoutURI string `json:"frontchannel_logout_uri,omitempty"`
	// FrontChannelLogoutSessionRequired requests iss and sid on front-channel logout.
	FrontChannelLogoutSessionRequired *bool `json:"frontchannel_logout_session_required,omitempty"`
	// BackChannelLogoutURI is an OIDC Back-Channel Logout 1.0 client metadata extension.
	BackChannelLogoutURI string `json:"backchannel_logout_uri,omitempty"`
	// BackChannelLogoutSessionRequired requests sid in back-channel logout tokens.
	BackChannelLogoutSessionRequired *bool `json:"backchannel_logout_session_required,omitempty"`
}

// RegistrationUpdateRequest is the JSON request body for updating a dynamically
// registered client via PUT /register/{client_id}
// (RFC 7592 section 2.2, https://www.rfc-editor.org/rfc/rfc7592#section-2.2).
type RegistrationUpdateRequest struct {
	// ClientID must match the client_id in the management URL (RFC 7592 section 2.2).
	ClientID string `json:"client_id"`
	// ClientSecret, if present, must match the client's current secret (RFC 7592 section 2.2).
	ClientSecret string `json:"client_secret,omitempty"`
	RegistrationRequest
}

// RegistrationResponse is the JSON client information response returned on
// registration (RFC 7591 section 3.2.1, https://www.rfc-editor.org/rfc/rfc7591#section-3.2.1)
// and on RFC 7592 management read/update operations
// (RFC 7592 section 3, https://www.rfc-editor.org/rfc/rfc7592#section-3).
type RegistrationResponse struct {
	// ClientID is the issued OAuth 2.0 client identifier.
	ClientID string `json:"client_id"`
	// ClientSecret is the issued client secret for confidential clients.
	ClientSecret string `json:"client_secret,omitempty"`
	// ClientIDIssuedAt is the Unix timestamp when ClientID was issued.
	ClientIDIssuedAt int64 `json:"client_id_issued_at,omitempty"`
	// ClientSecretExpiresAt is the Unix timestamp when ClientSecret expires (0 = never).
	ClientSecretExpiresAt int64 `json:"client_secret_expires_at"`
	// RegistrationAccessToken is the Bearer token for RFC 7592 client management.
	RegistrationAccessToken string `json:"registration_access_token,omitempty"`
	// RegistrationClientURI is the RFC 7592 client configuration endpoint URL.
	RegistrationClientURI             string   `json:"registration_client_uri,omitempty"`
	RedirectURIs                      []string `json:"redirect_uris,omitempty"`
	TokenEndpointAuthMethod           string   `json:"token_endpoint_auth_method,omitempty"`
	GrantTypes                        []string `json:"grant_types,omitempty"`
	ResponseTypes                     []string `json:"response_types,omitempty"`
	ClientName                        string   `json:"client_name,omitempty"`
	ClientURI                         string   `json:"client_uri,omitempty"`
	LogoURI                           string   `json:"logo_uri,omitempty"`
	Scope                             string   `json:"scope,omitempty"`
	Contacts                          []string `json:"contacts,omitempty"`
	TosURI                            string   `json:"tos_uri,omitempty"`
	PolicyURI                         string   `json:"policy_uri,omitempty"`
	JWKSURI                           string   `json:"jwks_uri,omitempty"`
	SoftwareID                        string   `json:"software_id,omitempty"`
	SoftwareVersion                   string   `json:"software_version,omitempty"`
	ApplicationType                   string   `json:"application_type,omitempty"`
	PostLogoutRedirectURIs            []string `json:"post_logout_redirect_uris,omitempty"`
	FrontChannelLogoutURI             string   `json:"frontchannel_logout_uri,omitempty"`
	FrontChannelLogoutSessionRequired bool     `json:"frontchannel_logout_session_required,omitempty"`
	BackChannelLogoutURI              string   `json:"backchannel_logout_uri,omitempty"`
	BackChannelLogoutSessionRequired  bool     `json:"backchannel_logout_session_required,omitempty"`
}

// RegistrationPolicy controls access to the RFC 7591 dynamic client
// registration endpoint (RFC 7591 section 3.1.1,
// https://www.rfc-editor.org/rfc/rfc7591#section-3.1.1; see ARCHITECTURE.md).
//
// Policy decision (issue #35): open registration is allowed when
// RequireInitialAccessToken is false (default for local demos). Production
// deployments SHOULD set RequireInitialAccessToken and configure
// InitialAccessTokenHashes.
type RegistrationPolicy struct {
	// RequireInitialAccessToken gates POST /register behind an RFC 7591 section
	// 3.1.1 Bearer initial access token.
	RequireInitialAccessToken bool
	// InitialAccessTokenHashes are SHA-256 digests of accepted initial access
	// tokens, compared in constant time via SecretEqual.
	InitialAccessTokenHashes [][]byte
}

// AllowsBearer reports whether token satisfies p's initial access token policy
// (RFC 7591 section 3.1.1, https://www.rfc-editor.org/rfc/rfc7591#section-3.1.1).
// Compares against each stored SHA-256 hash using constant-time SecretEqual.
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
