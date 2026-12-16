package oauth2

import (
	"crypto/rand"
	"fmt"
	"math/big"
	"strings"
	"time"
)

// GrantDeviceCode is the token endpoint grant_type URN for the OAuth 2.0 Device
// Authorization Grant (RFC 8628 section 3.4, https://www.rfc-editor.org/rfc/rfc8628#section-3.4).
const GrantDeviceCode GrantType = "urn:ietf:params:oauth:grant-type:device_code"

// Token endpoint polling error codes defined by RFC 8628 section 3.5
// (https://www.rfc-editor.org/rfc/rfc8628#section-3.5) and reused by OpenID CIBA
// Core 1.0 section 11.
const (
	// ErrAuthorizationPending indicates the end-user has not yet completed
	// authorization and the client should continue polling.
	//
	// RFC 8628 section 3.5:
	//
	//	"The authorization request is still pending as the end user hasn't yet
	//	completed the user-interaction steps (Section 3.3)."
	ErrAuthorizationPending ErrorCode = "authorization_pending"
	// ErrSlowDown indicates the client is polling faster than the permitted
	// interval and must back off.
	//
	// RFC 8628 section 3.5:
	//
	//	"A variant of \"authorization_pending\", the authorization request is
	//	still pending and polling should continue, but the interval MUST be
	//	increased by 5 seconds for this and all subsequent requests."
	ErrSlowDown ErrorCode = "slow_down"
	// ErrExpiredToken indicates the device_code (or CIBA auth_req_id) has expired.
	//
	// RFC 8628 section 3.5:
	//
	//	"The \"device_code\" has expired, and the device authorization session
	//	has concluded."
	ErrExpiredToken ErrorCode = "expired_token"
)

const userCodeAlphabet = "BCDFGHJKLMNPQRSTVWXYZ23456789"

// DeviceAuthorization stores state for a pending RFC 8628 device authorization
// request (RFC 8628 section 3, https://www.rfc-editor.org/rfc/rfc8628#section-3).
type DeviceAuthorization struct {
	// ClientID is the client that initiated the device authorization request.
	ClientID string
	// Scope is the requested access scope.
	Scope Scope
	// Resources are optional RFC 8707 resource indicators.
	Resources []string
	// UserCode is the formatted human-entered verification code (RFC 8628 section 6.1).
	UserCode string
	// ResourceOwner is the authenticated end-user subject set upon approval.
	ResourceOwner string
	// Approved is true once the end-user approves the device at the verification URI.
	Approved bool
	// Denied is true if the end-user denies the device request.
	Denied bool
	// ExpiresAt is when device_code and user_code expire.
	ExpiresAt time.Time
	// PollInterval is the current minimum interval between token endpoint polls.
	PollInterval time.Duration
	// Consumed is true once the device code has been exchanged for tokens.
	Consumed bool
}

// DeviceAuthorizationResponse is returned by the device authorization endpoint
// (RFC 8628 section 3.2, https://www.rfc-editor.org/rfc/rfc8628#section-3.2).
type DeviceAuthorizationResponse struct {
	// DeviceCode is the high-entropy device verification code polled at /token.
	DeviceCode string
	// UserCode is the end-user verification code displayed on the device.
	UserCode string
	// VerificationURI is the end-user verification page URL.
	VerificationURI string
	// VerificationURIComplete is an optional verification URL with user_code pre-filled.
	VerificationURIComplete string
	// ExpiresIn is the lifetime of DeviceCode and UserCode in seconds.
	ExpiresIn int64
	// Interval is the minimum polling interval in seconds.
	Interval int64
}

// NormalizeUserCode uppercases and strips whitespace and hyphens from a
// user-entered RFC 8628 user_code so lookup is resilient to formatting
// differences (RFC 8628 section 6.1, https://www.rfc-editor.org/rfc/rfc8628#section-6.1).
func NormalizeUserCode(code string) string {
	code = strings.ToUpper(strings.TrimSpace(code))
	code = strings.ReplaceAll(code, "-", "")
	return code
}

// FormatUserCode formats an 8-character normalized user_code as "XXXX-XXXX"
// for display on input-constrained devices
// (RFC 8628 section 6.1, https://www.rfc-editor.org/rfc/rfc8628#section-6.1).
func FormatUserCode(normalized string) string {
	n := NormalizeUserCode(normalized)
	if len(n) != 8 {
		return normalized
	}
	return n[:4] + "-" + n[4:]
}

// GenerateUserCode generates a cryptographically random 8-character user_code
// drawn from an unambiguous uppercase consonant/digit charset that avoids
// vowels and look-alike characters (RFC 8628 section 6.1,
// https://www.rfc-editor.org/rfc/rfc8628#section-6.1).
func GenerateUserCode() (string, error) {
	var b strings.Builder
	max := big.NewInt(int64(len(userCodeAlphabet)))
	for i := 0; i < 8; i++ {
		n, err := rand.Int(rand.Reader, max)
		if err != nil {
			return "", fmt.Errorf("user code: %w", err)
		}
		b.WriteByte(userCodeAlphabet[n.Int64()])
	}
	return FormatUserCode(b.String()), nil
}
