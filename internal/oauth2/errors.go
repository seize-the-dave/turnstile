package oauth2

import (
	"errors"
	"fmt"
	"net/http"
)

// ErrorCode is an OAuth 2.0 protocol error code string
// (RFC 6749 sections 4.1.2.1 and 5.2, https://www.rfc-editor.org/rfc/rfc6749#section-5.2).
type ErrorCode string

const (
	// ErrInvalidRequest indicates a missing required parameter, invalid parameter
	// value, duplicate parameter, or otherwise malformed request
	// (RFC 6749 sections 4.1.2.1 and 5.2, https://www.rfc-editor.org/rfc/rfc6749#section-5.2).
	ErrInvalidRequest ErrorCode = "invalid_request"
	// ErrInvalidClient indicates client authentication failed, e.g. unknown client,
	// missing credentials, or unsupported authentication method
	// (RFC 6749 section 5.2, https://www.rfc-editor.org/rfc/rfc6749#section-5.2).
	ErrInvalidClient ErrorCode = "invalid_client"
	// ErrInvalidGrant indicates the authorization code, refresh token, assertion,
	// or PKCE verifier is invalid, expired, revoked, or mismatched
	// (RFC 6749 section 5.2, https://www.rfc-editor.org/rfc/rfc6749#section-5.2).
	ErrInvalidGrant ErrorCode = "invalid_grant"
	// ErrUnauthorizedClient indicates the authenticated client is not authorized
	// to use the requested grant or response type
	// (RFC 6749 sections 4.1.2.1 and 5.2, https://www.rfc-editor.org/rfc/rfc6749#section-5.2).
	ErrUnauthorizedClient ErrorCode = "unauthorized_client"
	// ErrUnsupportedGrantType indicates the authorization grant type is not
	// supported by the authorization server
	// (RFC 6749 section 5.2, https://www.rfc-editor.org/rfc/rfc6749#section-5.2).
	ErrUnsupportedGrantType ErrorCode = "unsupported_grant_type"
	// ErrUnsupportedResponseType indicates the authorization server does not
	// support obtaining an authorization code using this response_type
	// (RFC 6749 section 4.1.2.1, https://www.rfc-editor.org/rfc/rfc6749#section-4.1.2.1).
	ErrUnsupportedResponseType ErrorCode = "unsupported_response_type"
	// ErrInvalidScope indicates the requested scope is invalid, unknown,
	// malformed, or exceeds the scope granted to the client
	// (RFC 6749 sections 4.1.2.1 and 5.2, https://www.rfc-editor.org/rfc/rfc6749#section-5.2).
	ErrInvalidScope ErrorCode = "invalid_scope"
	// ErrAccessDenied indicates the resource owner or authorization server denied
	// the request (RFC 6749 section 4.1.2.1, https://www.rfc-editor.org/rfc/rfc6749#section-4.1.2.1).
	ErrAccessDenied ErrorCode = "access_denied"
	// ErrServerError indicates an unexpected internal condition prevented the
	// authorization server from fulfilling the request
	// (RFC 6749 section 4.1.2.1, https://www.rfc-editor.org/rfc/rfc6749#section-4.1.2.1).
	ErrServerError ErrorCode = "server_error"
	// ErrTemporarilyUnavailable indicates the authorization server is temporarily
	// overloaded or under maintenance
	// (RFC 6749 section 4.1.2.1, https://www.rfc-editor.org/rfc/rfc6749#section-4.1.2.1).
	ErrTemporarilyUnavailable ErrorCode = "temporarily_unavailable"
	// ErrInvalidToken indicates an expired, revoked, malformed, or otherwise
	// invalid bearer access token on a protected resource or UserInfo endpoint
	// (RFC 6750 section 3.1, https://www.rfc-editor.org/rfc/rfc6750#section-3.1;
	// OpenID Connect Core 1.0 section 5.3.3).
	ErrInvalidToken ErrorCode = "invalid_token"
	// ErrInsufficientScope indicates the request requires higher privileges than
	// provided by the access token
	// (RFC 6750 section 3.1, https://www.rfc-editor.org/rfc/rfc6750#section-3.1).
	ErrInsufficientScope ErrorCode = "insufficient_scope"
)

// Error is an RFC 6749 protocol error carrying a machine-readable error code,
// optional human-readable error_description and error_uri, and an optional
// wrapped cause (RFC 6749 sections 4.1.2.1 and 5.2,
// https://www.rfc-editor.org/rfc/rfc6749#section-5.2).
type Error struct {
	// Code is the RFC 6749 "error" parameter value.
	Code ErrorCode
	// Description is the optional RFC 6749 "error_description" parameter.
	Description string
	// URI is the optional RFC 6749 "error_uri" parameter.
	URI string
	// Err is an optional underlying internal cause returned by Unwrap.
	Err error
}

// Error implements the error interface, formatting Code and Description.
func (e *Error) Error() string {
	if e.Description != "" {
		return fmt.Sprintf("%s: %s", e.Code, e.Description)
	}
	return string(e.Code)
}

// Unwrap returns the underlying internal error wrapped by e, if any.
func (e *Error) Unwrap() error {
	return e.Err
}

// HTTPStatus returns the HTTP status code appropriate for e on token,
// registration, and protected-resource error responses
// (RFC 6749 section 5.2, https://www.rfc-editor.org/rfc/rfc6749#section-5.2;
// RFC 6750 section 3.1, https://www.rfc-editor.org/rfc/rfc6750#section-3.1).
func (e *Error) HTTPStatus() int {
	switch e.Code {
	case ErrInvalidClient, ErrInvalidToken:
		return http.StatusUnauthorized
	case ErrInsufficientScope:
		return http.StatusForbidden
	case ErrInvalidGrant, ErrUnauthorizedClient, ErrUnsupportedGrantType, ErrInvalidScope, ErrInvalidTarget, ErrInvalidDPoPProof, ErrUseDPoPNonce, ErrInvalidAuthorizationDetails:
		return http.StatusBadRequest
	case ErrInvalidRequest, ErrUnsupportedResponseType:
		return http.StatusBadRequest
	case ErrInvalidRedirectURI, ErrInvalidClientMetadata, ErrInvalidSoftwareStatement, ErrUnapprovedSoftwareStatement:
		return http.StatusBadRequest
	case ErrAccessDenied, ErrAuthorizationPending, ErrSlowDown, ErrExpiredToken, ErrUnmetAuthenticationRequirements:
		return http.StatusBadRequest
	case ErrTemporarilyUnavailable:
		return http.StatusServiceUnavailable
	default:
		return http.StatusInternalServerError
	}
}

// IsRedirectableAuthorizeError reports whether the authorization endpoint may
// safely redirect the user-agent back to redirect_uri with an error query
// parameter instead of rendering an error directly.
//
// RFC 6749 section 3.1.2.4 (https://www.rfc-editor.org/rfc/rfc6749#section-3.1.2.4):
//
//	"If an authorization request fails validation due to a missing, invalid, or
//	mismatching redirection URI, the authorization server SHOULD inform the
//	resource owner of the error and MUST NOT automatically redirect the
//	user-agent to the invalid redirection URI."
func (e *Error) IsRedirectableAuthorizeError() bool {
	// Never redirect when the client is unknown or redirect_uri failed validation
	// (RFC 6749 section 4.1.2.1, https://www.rfc-editor.org/rfc/rfc6749#section-4.1.2.1).
	switch e.Code {
	case ErrInvalidClient, ErrInvalidRequest:
		if e.Description == "invalid redirect_uri" || e.Description == "unknown client" {
			return false
		}
	}
	switch e.Code {
	case ErrInvalidClient:
		return false
	case ErrInvalidRequest:
		// Missing or invalid redirect_uri cannot be redirected safely (RFC 6749 section 3.1.2.4).
		return e.Description != "redirect_uri is required" && e.Description != "invalid redirect_uri"
	case ErrAccessDenied, ErrUnsupportedResponseType, ErrInvalidScope, ErrInvalidTarget, ErrServerError, ErrTemporarilyUnavailable, ErrUnmetAuthenticationRequirements:
		return true
	default:
		return false
	}
}

// NewError builds a protocol Error with the given RFC 6749 error code and
// human-readable description.
func NewError(code ErrorCode, description string) *Error {
	return &Error{Code: code, Description: description}
}

// AsOAuthError extracts an *Error from err via errors.As, or wraps any
// non-protocol error as ErrServerError so internal failure details are not
// leaked to OAuth clients (RFC 6749 section 4.1.2.1).
func AsOAuthError(err error) *Error {
	var oe *Error
	if errors.As(err, &oe) {
		return oe
	}
	return &Error{Code: ErrServerError, Description: "internal server error", Err: err}
}
