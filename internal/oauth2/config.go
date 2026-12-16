package oauth2

import "time"

// ServerConfig holds authorization server token lifetimes, polling intervals,
// and profile flags (see ARCHITECTURE.md).
type ServerConfig struct {
	// AuthorizationCodeTTL is the lifetime of issued authorization codes.
	// RFC 6749 section 4.1.2 (https://www.rfc-editor.org/rfc/rfc6749#section-4.1.2):
	//
	//	"A maximum authorization code lifetime of 10 minutes is RECOMMENDED."
	AuthorizationCodeTTL time.Duration
	// AccessTokenTTL is the lifetime of issued access tokens (RFC 6749 section 5.1).
	AccessTokenTTL time.Duration
	// RefreshTokenTTL is the lifetime of issued refresh tokens (RFC 6749 section 6).
	RefreshTokenTTL time.Duration
	// DeviceCodeTTL is the lifetime of RFC 8628 device codes
	// (RFC 8628 section 3.2, https://www.rfc-editor.org/rfc/rfc8628#section-3.2).
	DeviceCodeTTL time.Duration
	// DevicePollInterval is the minimum client polling interval for RFC 8628
	// device authorization (default 5s per RFC 8628 section 3.2).
	DevicePollInterval time.Duration
	// CIBAAuthReqTTL is the default lifetime of OpenID CIBA auth_req_id values
	// (OpenID CIBA Core 1.0 section 7.3,
	// https://openid.net/specs/openid-client-initiated-backchannel-authentication-core-1_0.html#successful_authentication_request_acknowlegement).
	CIBAAuthReqTTL time.Duration
	// CIBAPollInterval is the minimum client polling interval for OpenID CIBA
	// poll mode (default 5s per OpenID CIBA Core 1.0 section 7.3).
	CIBAPollInterval time.Duration
	// FAPICIBA enables server-wide FAPI CIBA Profile enforcement
	// (https://openid.net/specs/openid-financial-api-ciba-ID1.html).
	FAPICIBA bool
	// PARTTL is the lifetime of pushed authorization request_uri values
	// (RFC 9126 section 2.2, https://www.rfc-editor.org/rfc/rfc9126#section-2.2).
	PARTTL time.Duration
	// IDTokenTTL is the lifetime of signed OpenID Connect ID Tokens
	// (OpenID Connect Core 1.0 section 2,
	// https://openid.net/specs/openid-connect-core-1_0.html#IDToken).
	IDTokenTTL time.Duration
}

// DefaultConfig returns a ServerConfig populated with spec-aligned default
// lifetimes: 10-minute authorization codes (RFC 6749 section 4.1.2), 1-hour
// access and ID tokens, 30-day refresh tokens, 5-second device/CIBA poll
// intervals (RFC 8628 section 3.2 / OpenID CIBA Core 1.0), and 90-second PAR
// request_uri TTLs (RFC 9126 section 2.2).
func DefaultConfig() ServerConfig {
	return ServerConfig{
		AuthorizationCodeTTL: 10 * time.Minute,
		AccessTokenTTL:       time.Hour,
		RefreshTokenTTL:      24 * time.Hour * 30,
		DeviceCodeTTL:        30 * time.Minute,
		DevicePollInterval:   5 * time.Second,
		CIBAAuthReqTTL:       10 * time.Minute,
		CIBAPollInterval:     5 * time.Second,
		PARTTL:               90 * time.Second,
		IDTokenTTL:           time.Hour,
	}
}
