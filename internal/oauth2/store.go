package oauth2

import (
	"context"
	"time"
)

// ClientStore persists registered OAuth 2.0 / OpenID Connect clients
// (RFC 6749 section 2, https://www.rfc-editor.org/rfc/rfc6749#section-2;
// RFC 7591 / RFC 7592, https://www.rfc-editor.org/rfc/rfc7591).
// Implementations must be safe for concurrent use by multiple goroutines.
type ClientStore interface {
	// GetClient looks up a client by client_id. Implementations return (nil, nil)
	// or an error when no client is registered for clientID.
	GetClient(ctx context.Context, clientID string) (*Client, error)
	// SaveClient creates or replaces a client record (RFC 7591 section 3.1 /
	// RFC 7592 section 2.2, https://www.rfc-editor.org/rfc/rfc7592#section-2.2).
	SaveClient(ctx context.Context, client *Client) error
	// DeleteClient removes a client record (RFC 7592 section 2.3,
	// https://www.rfc-editor.org/rfc/rfc7592#section-2.3). Deleting an absent
	// client must not fail.
	DeleteClient(ctx context.Context, clientID string) error
}

// CodeStore persists authorization codes and enforces single-use atomic
// consumption (RFC 6749 section 4.1.2, https://www.rfc-editor.org/rfc/rfc6749#section-4.1.2).
// Implementations must be safe for concurrent use and must ensure ConsumeCode
// returns a given code at most once even under concurrent token requests.
type CodeStore interface {
	// SaveCode stores rec keyed by the hash of plainCode.
	SaveCode(ctx context.Context, plainCode string, rec *AuthorizationCode) error
	// ConsumeCode atomically retrieves and deletes the code for plainCode so a
	// code can never be exchanged twice (RFC 6749 section 4.1.2).
	ConsumeCode(ctx context.Context, plainCode string) (*AuthorizationCode, error)
}

// CodeIssueRecord links a consumed authorization code to the hashes of the
// tokens it produced so that authorization code replay can revoke previously
// issued tokens (RFC 6749 section 4.1.2, https://www.rfc-editor.org/rfc/rfc6749#section-4.1.2;
// see ARCHITECTURE.md).
type CodeIssueRecord struct {
	// AccessTokenHash is the SHA-256 hash of the access token issued for the code.
	AccessTokenHash []byte
	// RefreshTokenHash is the SHA-256 hash of the refresh token issued for the code.
	RefreshTokenHash []byte
}

// TokenStore persists opaque access and refresh tokens (hashed at rest) and
// supports revocation, introspection, and authorization-code reuse tracking
// (RFC 6749, RFC 7009, RFC 7662).
// Implementations must be safe for concurrent use by multiple goroutines.
type TokenStore interface {
	// SaveAccessToken persists rec indexed by the hash of plainToken.
	SaveAccessToken(ctx context.Context, plainToken string, rec *AccessToken) error
	// SaveRefreshToken persists rec indexed by the hash of plainToken.
	SaveRefreshToken(ctx context.Context, plainToken string, rec *RefreshToken) error
	// GetRefreshToken looks up a refresh token by plaintext value.
	GetRefreshToken(ctx context.Context, plainToken string) (*RefreshToken, error)
	// DeleteRefreshToken removes a refresh token during rotation (RFC 9700).
	DeleteRefreshToken(ctx context.Context, plainToken string) error
	// RevokeByAccessTokenHash invalidates an access token by its stored SHA-256 hash.
	RevokeByAccessTokenHash(ctx context.Context, accessHash []byte) error
	// RevokeByRefreshTokenHash invalidates a refresh token by its stored SHA-256 hash.
	RevokeByRefreshTokenHash(ctx context.Context, refreshHash []byte) error
	// MarkCodeIssued records the tokens minted for codePlain so code replay
	// detection can revoke them (RFC 6749 section 4.1.2).
	MarkCodeIssued(ctx context.Context, codePlain string, rec CodeIssueRecord) error
	// GetCodeIssue returns any prior issuance record for codePlain.
	GetCodeIssue(ctx context.Context, codePlain string) (*CodeIssueRecord, bool, error)
	// RevokeToken invalidates plainToken when it exists and belongs to clientID
	// (RFC 7009 section 2.1, https://www.rfc-editor.org/rfc/rfc7009#section-2.1).
	RevokeToken(ctx context.Context, plainToken string, hint TokenTypeHint, clientID string) error
	// IntrospectToken returns metadata for plainToken; Active is false when
	// unknown, revoked, or expired at now
	// (RFC 7662 section 2.2, https://www.rfc-editor.org/rfc/rfc7662#section-2.2).
	IntrospectToken(ctx context.Context, plainToken string, hint TokenTypeHint, now time.Time) (IntrospectionResult, error)
	// RevokeClientTokens invalidates all access and refresh tokens issued to
	// clientID, e.g. on dynamic client deletion (RFC 7592 section 2.3).
	RevokeClientTokens(ctx context.Context, clientID string) error
	// RevokeByResourceOwner invalidates access and refresh tokens for subject
	// (OpenID Connect RP-Initiated Logout 1.0). When clientID is non-empty, only
	// tokens issued to that client are revoked.
	RevokeByResourceOwner(ctx context.Context, subject, clientID string) error
}

// DeviceStore persists pending RFC 8628 device authorization requests and
// enforces client polling intervals
// (RFC 8628 section 3, https://www.rfc-editor.org/rfc/rfc8628#section-3).
// Implementations must be safe for concurrent use by multiple goroutines.
type DeviceStore interface {
	// SaveDevice stores rec keyed by the hash of deviceCodePlain and indexed by
	// normalized UserCode.
	SaveDevice(ctx context.Context, deviceCodePlain string, rec *DeviceAuthorization) error
	// GetByDeviceCode retrieves a device authorization by device_code.
	GetByDeviceCode(ctx context.Context, deviceCodePlain string) (*DeviceAuthorization, error)
	// GetByUserCode looks up a device authorization by normalized user_code.
	GetByUserCode(ctx context.Context, userCode string) (*DeviceAuthorization, string, error)
	// ApproveByUserCode marks the device authorization approved for resourceOwner.
	ApproveByUserCode(ctx context.Context, userCode, resourceOwner string) error
	// DenyByUserCode marks the device authorization denied by the end user.
	DenyByUserCode(ctx context.Context, userCode string) error
	// RecordPoll records a token-endpoint poll at now and reports whether the
	// client polled faster than the required interval (RFC 8628 section 3.5).
	RecordPoll(ctx context.Context, deviceCodePlain string, now time.Time) (pollInterval time.Duration, tooFast bool, err error)
	// ConsumeDevice marks the device authorization consumed after token issuance.
	ConsumeDevice(ctx context.Context, deviceCodePlain string) error
}

// CIBAStore persists pending OpenID CIBA backchannel authentication requests
// and enforces client polling intervals
// (OpenID CIBA Core 1.0 section 7 and section 10,
// https://openid.net/specs/openid-client-initiated-backchannel-authentication-core-1_0.html).
// Implementations must be safe for concurrent use by multiple goroutines.
type CIBAStore interface {
	// SaveAuthReq stores rec keyed by the hash of authReqIDPlain.
	SaveAuthReq(ctx context.Context, authReqIDPlain string, rec *CIBAAuthenticationRequest) error
	// GetByAuthReqID retrieves a pending CIBA request by auth_req_id.
	GetByAuthReqID(ctx context.Context, authReqIDPlain string) (*CIBAAuthenticationRequest, error)
	// ApproveAuthReq marks the CIBA request approved with the authenticated
	// subject and RFC 8176 / RFC 9470 authentication context.
	ApproveAuthReq(ctx context.Context, authReqIDPlain, resourceOwner string, amr []string, acr string, authTime time.Time) error
	// DenyAuthReq marks the CIBA request denied by the end user.
	DenyAuthReq(ctx context.Context, authReqIDPlain string) error
	// RecordPoll records a poll attempt at now and reports whether the client
	// violated the minimum polling interval (OpenID CIBA Core 1.0 section 11).
	RecordPoll(ctx context.Context, authReqIDPlain string, now time.Time) (pollInterval time.Duration, tooFast bool, err error)
	// ConsumeAuthReq marks the CIBA request consumed after token issuance.
	ConsumeAuthReq(ctx context.Context, authReqIDPlain string) error
}

// TokenGenerator produces high-entropy opaque strings for authorization codes,
// access tokens, refresh tokens, and device codes
// (RFC 6749 section 10.10, https://www.rfc-editor.org/rfc/rfc6749#section-10.10).
// Implementations must be safe for concurrent use by multiple goroutines.
type TokenGenerator interface {
	// AuthorizationCode generates a fresh authorization code.
	AuthorizationCode() (string, error)
	// AccessToken generates a fresh opaque access token.
	AccessToken() (string, error)
	// RefreshToken generates a fresh opaque refresh token.
	RefreshToken() (string, error)
	// DeviceCode generates a fresh RFC 8628 device code.
	DeviceCode() (string, error)
}

// AuthenticationRequest carries authorization-time authentication and step-up
// requirements passed to ResourceOwnerAuthenticator
// (OpenID Connect Core 1.0 section 3.1.2.1,
// https://openid.net/specs/openid-connect-core-1_0.html#AuthRequest;
// RFC 9470 section 4, https://www.rfc-editor.org/rfc/rfc9470#section-4).
type AuthenticationRequest struct {
	// ClientID is the requesting OAuth client identifier.
	ClientID string
	// Scope is the requested scope set.
	Scope Scope
	// State is the client's state parameter.
	State string
	// ACRValues lists requested Authentication Context Class References in
	// preference order (OIDC Core / RFC 9470).
	ACRValues []string
	// MaxAge is the maximum allowable seconds since the last active end-user
	// authentication; nil when max_age was omitted.
	MaxAge *int
}

// AuthenticationResult is the outcome of resource-owner authentication and
// consent returned by ResourceOwnerAuthenticator.
type AuthenticationResult struct {
	// Subject is the authenticated end-user identifier ("sub").
	Subject string
	// Denied is true when the resource owner rejected the authorization request
	// (RFC 6749 section 4.1.2.1 access_denied).
	Denied bool
	// AMR are RFC 8176 Authentication Method Reference values used for this
	// authentication event (https://www.rfc-editor.org/rfc/rfc8176).
	AMR []string
	// ACR is the Authentication Context Class Reference satisfied by this
	// authentication event (OIDC Core / RFC 9470 section 5).
	ACR string
	// AuthTime is when the end-user actively authenticated; zero instructs the
	// AS to substitute its own clock.
	AuthTime time.Time
}

// ResourceOwnerAuthenticator performs end-user authentication and consent,
// which RFC 6749 leaves outside protocol scope
// (RFC 6749 section 3.1, https://www.rfc-editor.org/rfc/rfc6749#section-3.1;
// see ARCHITECTURE.md).
// Implementations must be safe for concurrent use by multiple goroutines.
type ResourceOwnerAuthenticator interface {
	// Authenticate authenticates the resource owner and obtains consent for req.
	Authenticate(ctx context.Context, req AuthenticationRequest) (AuthenticationResult, error)
}
