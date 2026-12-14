package oauth2

import (
	"context"
	"time"
)

// ClientStore persists OAuth clients.
type ClientStore interface {
	GetClient(ctx context.Context, clientID string) (*Client, error)
	// SaveClient creates or replaces a client (RFC 7591 dynamic registration).
	SaveClient(ctx context.Context, client *Client) error
	// DeleteClient removes a client (RFC 7592). Missing clients are not an error.
	DeleteClient(ctx context.Context, clientID string) error
}

// CodeStore stores authorization codes with single-use consumption.
type CodeStore interface {
	SaveCode(ctx context.Context, plainCode string, rec *AuthorizationCode) error
	ConsumeCode(ctx context.Context, plainCode string) (*AuthorizationCode, error)
}

// CodeIssueRecord links an authorization code to issued tokens for reuse detection.
type CodeIssueRecord struct {
	AccessTokenHash  []byte
	RefreshTokenHash []byte
}

// TokenStore persists access and refresh tokens.
type TokenStore interface {
	SaveAccessToken(ctx context.Context, plainToken string, rec *AccessToken) error
	SaveRefreshToken(ctx context.Context, plainToken string, rec *RefreshToken) error
	GetRefreshToken(ctx context.Context, plainToken string) (*RefreshToken, error)
	DeleteRefreshToken(ctx context.Context, plainToken string) error
	RevokeByAccessTokenHash(ctx context.Context, accessHash []byte) error
	RevokeByRefreshTokenHash(ctx context.Context, refreshHash []byte) error
	MarkCodeIssued(ctx context.Context, codePlain string, rec CodeIssueRecord) error
	GetCodeIssue(ctx context.Context, codePlain string) (*CodeIssueRecord, bool, error)
	// RevokeToken invalidates the token when it exists and belongs to clientID (RFC 7009).
	RevokeToken(ctx context.Context, plainToken string, hint TokenTypeHint, clientID string) error
	// IntrospectToken returns token metadata; Active is false when unknown or expired (RFC 7662).
	IntrospectToken(ctx context.Context, plainToken string, hint TokenTypeHint, now time.Time) (IntrospectionResult, error)
	// RevokeClientTokens invalidates all access and refresh tokens for clientID (RFC 7592 delete).
	RevokeClientTokens(ctx context.Context, clientID string) error
	// RevokeByResourceOwner invalidates access and refresh tokens for the end-user subject.
	// When clientID is non-empty, only tokens issued to that client are revoked.
	RevokeByResourceOwner(ctx context.Context, subject, clientID string) error
}

// DeviceStore stores RFC 8628 device authorizations.
type DeviceStore interface {
	SaveDevice(ctx context.Context, deviceCodePlain string, rec *DeviceAuthorization) error
	GetByDeviceCode(ctx context.Context, deviceCodePlain string) (*DeviceAuthorization, error)
	GetByUserCode(ctx context.Context, userCode string) (*DeviceAuthorization, string, error)
	ApproveByUserCode(ctx context.Context, userCode, resourceOwner string) error
	DenyByUserCode(ctx context.Context, userCode string) error
	RecordPoll(ctx context.Context, deviceCodePlain string, now time.Time) (pollInterval time.Duration, tooFast bool, err error)
	ConsumeDevice(ctx context.Context, deviceCodePlain string) error
}

// CIBAStore stores OpenID CIBA backchannel authentication requests.
type CIBAStore interface {
	SaveAuthReq(ctx context.Context, authReqIDPlain string, rec *CIBAAuthenticationRequest) error
	GetByAuthReqID(ctx context.Context, authReqIDPlain string) (*CIBAAuthenticationRequest, error)
	ApproveAuthReq(ctx context.Context, authReqIDPlain, resourceOwner string, amr []string, acr string, authTime time.Time) error
	DenyAuthReq(ctx context.Context, authReqIDPlain string) error
	RecordPoll(ctx context.Context, authReqIDPlain string, now time.Time) (pollInterval time.Duration, tooFast bool, err error)
	ConsumeAuthReq(ctx context.Context, authReqIDPlain string) error
}

// TokenGenerator issues opaque random tokens.
type TokenGenerator interface {
	AuthorizationCode() (string, error)
	AccessToken() (string, error)
	RefreshToken() (string, error)
	DeviceCode() (string, error)
}

// AuthenticationRequest carries authorization-time authentication requirements (OIDC / RFC 9470).
type AuthenticationRequest struct {
	ClientID  string
	Scope     Scope
	State     string
	ACRValues []string // preference-ordered acr_values
	MaxAge    *int     // seconds since last active authentication; nil when omitted
}

// AuthenticationResult is the outcome of resource-owner authentication and consent.
type AuthenticationResult struct {
	Subject string
	Denied  bool
	// AMR are RFC 8176 Authentication Method Reference values used for this authentication.
	AMR []string
	// ACR is the Authentication Context Class Reference satisfied by this authentication.
	ACR string
	// AuthTime is when the end-user authenticated; zero means the AS should use its clock.
	AuthTime time.Time
}

// ResourceOwnerAuthenticator performs end-user authentication and consent (out of RFC scope).
type ResourceOwnerAuthenticator interface {
	Authenticate(ctx context.Context, req AuthenticationRequest) (AuthenticationResult, error)
}
