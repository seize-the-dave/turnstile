package oauth2

import "time"

// GrantCIBA is the token endpoint grant_type URN for OpenID Connect Client
// Initiated Backchannel Authentication (OpenID CIBA Core 1.0 section 10.1,
// https://openid.net/specs/openid-client-initiated-backchannel-authentication-core-1_0.html#token_endpoint).
const GrantCIBA GrantType = "urn:openid:params:grant-type:ciba"

// CIBA token delivery modes defined by OpenID CIBA Core 1.0 section 5
// (https://openid.net/specs/openid-client-initiated-backchannel-authentication-core-1_0.html#delivery_modes).
const (
	// CIBADeliveryPoll instructs the client to poll the token endpoint with auth_req_id.
	CIBADeliveryPoll = "poll"
	// CIBADeliveryPing instructs the OP to notify the client callback before token fetch.
	CIBADeliveryPing = "ping"
	// CIBADeliveryPush instructs the OP to push tokens directly to the client callback.
	CIBADeliveryPush = "push"
)

// CIBAAuthenticationRequest stores state for a pending OpenID CIBA backchannel
// authentication request created at /bc_authorize (OpenID CIBA Core 1.0 section 7,
// https://openid.net/specs/openid-client-initiated-backchannel-authentication-core-1_0.html#auth_request).
type CIBAAuthenticationRequest struct {
	// ClientID is the authenticated client that initiated the request.
	ClientID string
	// Scope is the requested access scope (must include "openid" for OIDC CIBA).
	Scope Scope
	// Resources are optional RFC 8707 resource indicators.
	Resources []string
	// LoginHint identifies the end-user on the authentication device (CIBA Core section 7.1).
	LoginHint string
	// BindingMessage is a human-readable string displayed on both consumption and
	// authentication devices (CIBA Core section 7.1).
	BindingMessage string
	// UserCode is an optional secret code provided by the end-user to authorize
	// initiating backchannel authentication (CIBA Core section 7.1).
	UserCode string
	// ResourceOwner is the authenticated end-user subject populated on approval.
	ResourceOwner string
	// Approved is true once the end-user approves the backchannel request.
	Approved bool
	// Denied is true if the end-user explicitly rejects the backchannel request.
	Denied bool
	// ExpiresAt is when auth_req_id expires (CIBA Core section 7.3).
	ExpiresAt time.Time
	// PollInterval is the minimum interval between token endpoint polls.
	PollInterval time.Duration
	// Consumed is true after the request has been exchanged for tokens.
	Consumed bool
	// Nonce is an optional nonce preserved for ID Token issuance.
	Nonce string
	// AMR are RFC 8176 authentication method references recorded on approval.
	AMR []string
	// ACR is the authentication context class reference recorded on approval.
	ACR string
	// AuthTime is when the end-user completed backchannel authentication.
	AuthTime time.Time
}

// CIBAAuthenticationResponse is returned by the backchannel authentication
// endpoint upon accepting a CIBA request (OpenID CIBA Core 1.0 section 7.3,
// https://openid.net/specs/openid-client-initiated-backchannel-authentication-core-1_0.html#successful_authentication_request_acknowlegement).
type CIBAAuthenticationResponse struct {
	// AuthReqID is the unique identifier for the backchannel authentication request.
	AuthReqID string
	// ExpiresIn is the lifetime of AuthReqID in seconds.
	ExpiresIn int64
	// Interval is the minimum polling interval in seconds for poll mode.
	Interval int64
}

// AllowsCIBADelivery reports whether the client is registered for the given
// OpenID CIBA token delivery mode (OpenID CIBA Core 1.0 section 4,
// https://openid.net/specs/openid-client-initiated-backchannel-authentication-core-1_0.html#registration).
// Clients with no explicit BackchannelTokenDeliveryMode default to poll.
func (c *Client) AllowsCIBADelivery(mode string) bool {
	if c == nil {
		return false
	}
	configured := c.BackchannelTokenDeliveryMode
	if configured == "" {
		configured = CIBADeliveryPoll
	}
	return configured == mode
}
