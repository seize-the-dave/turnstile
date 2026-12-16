package oauth2

import (
	"context"
	"time"
)

// RequestURIPrefix is the URN prefix required for Pushed Authorization Request
// (PAR) request_uri values (RFC 9126 section 2.2,
// https://www.rfc-editor.org/rfc/rfc9126#section-2.2).
const RequestURIPrefix = "urn:ietf:params:oauth:request_uri:"

// PushedAuthorizationRequest stores the validated authorization request
// parameters pushed to POST /par until consumed once at /authorize
// (RFC 9126 section 2, https://www.rfc-editor.org/rfc/rfc9126#section-2).
type PushedAuthorizationRequest struct {
	// ClientID is the authenticated client that pushed the request; must match
	// client_id at the authorization endpoint (RFC 9126 section 4).
	ClientID string
	// ResponseType is the requested response_type (RFC 6749 section 3.1.1).
	ResponseType ResponseType
	// RedirectURI is the validated redirection URI (RFC 6749 section 3.1.2).
	RedirectURI string
	// Scope is the requested access scope (RFC 6749 section 3.3).
	Scope Scope
	// State is the client state parameter (RFC 6749 section 4.1.1).
	State string
	// CodeChallenge is the PKCE code_challenge (RFC 7636 section 4.3).
	CodeChallenge string
	// CodeChallengeMethod is the PKCE code_challenge_method (RFC 7636 section 4.3).
	CodeChallengeMethod string
	// Resources are optional RFC 8707 resource indicators.
	Resources []string
	// AuthorizationDetails are optional RFC 9396 rich authorization details.
	AuthorizationDetails []AuthorizationDetail
	// Nonce is the optional OpenID Connect nonce.
	Nonce string
	// ACRValues are optional preference-ordered acr_values (OIDC / RFC 9470).
	ACRValues []string
	// MaxAge is the optional max_age in seconds (OIDC / RFC 9470).
	MaxAge int
	// MaxAgeSet is true when max_age was present on the pushed request.
	MaxAgeSet bool
	// ExpiresAt is when the request_uri expires (RFC 9126 section 2.2).
	ExpiresAt time.Time
}

// PARResponse is the JSON response returned from POST /par upon successfully
// storing a pushed authorization request (RFC 9126 section 2.2,
// https://www.rfc-editor.org/rfc/rfc9126#section-2.2).
type PARResponse struct {
	// RequestURI is the single-use URN referencing the stored request.
	RequestURI string
	// ExpiresIn is the lifetime of RequestURI in seconds.
	ExpiresIn int64
}

// PARStore persists pushed authorization requests and enforces single-use
// atomic consumption at the authorization endpoint (RFC 9126 section 2.2 and
// section 4, https://www.rfc-editor.org/rfc/rfc9126#section-4).
// Implementations must be safe for concurrent use by multiple goroutines.
type PARStore interface {
	// SavePAR stores rec keyed by requestURI.
	SavePAR(ctx context.Context, requestURI string, rec *PushedAuthorizationRequest) error
	// ConsumePAR atomically retrieves and deletes rec for requestURI so a pushed
	// request cannot be replayed.
	ConsumePAR(ctx context.Context, requestURI string) (*PushedAuthorizationRequest, error)
}
