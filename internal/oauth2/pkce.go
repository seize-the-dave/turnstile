package oauth2

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"regexp"
)

// PKCE code_challenge_method values (RFC 7636 section 4.3,
// https://www.rfc-editor.org/rfc/rfc7636#section-4.3).
const (
	// CodeChallengePlain compares code_verifier directly to code_challenge.
	// Retained only for legacy compatibility; rejected for native and web apps
	// (RFC 8252 / RFC 9700, see ARCHITECTURE.md).
	CodeChallengePlain = "plain"
	// CodeChallengeS256 derives code_challenge as BASE64URL(SHA256(ASCII(code_verifier))).
	// Mandatory to implement per RFC 7636 section 4.2.
	CodeChallengeS256 = "S256"
)

// PKCE holds a validated PKCE code_challenge and code_challenge_method bound to
// an authorization code (RFC 7636 section 4.3,
// https://www.rfc-editor.org/rfc/rfc7636#section-4.3).
type PKCE struct {
	// Challenge is the code_challenge parameter from the authorization request.
	Challenge string
	// Method is the normalized code_challenge_method ("S256" or "plain").
	Method string
}

var codeVerifierPattern = regexp.MustCompile(`^[A-Za-z0-9\-._~]{43,128}$`)

// ParsePKCERequest validates the code_challenge and code_challenge_method
// parameters from an authorization request (RFC 7636 section 4.3,
// https://www.rfc-editor.org/rfc/rfc7636#section-4.3).
// When challenge is empty and method is empty, returns (nil, nil).
// When challenge is present and method is omitted, defaults to "plain" per
// RFC 7636 section 4.3 (callers enforce RequirePKCES256 where applicable).
func ParsePKCERequest(challenge, method string) (*PKCE, error) {
	if challenge == "" {
		if method != "" {
			return nil, NewError(ErrInvalidRequest, "code_challenge_method requires code_challenge")
		}
		return nil, nil
	}
	m := method
	if m == "" {
		m = CodeChallengePlain
	}
	if m != CodeChallengePlain && m != CodeChallengeS256 {
		return nil, NewError(ErrInvalidRequest, "unsupported code_challenge_method")
	}
	if !unreservedChallengeFormat(challenge) {
		return nil, NewError(ErrInvalidRequest, "invalid code_challenge")
	}
	if m == CodeChallengePlain && len(challenge) < 43 {
		return nil, NewError(ErrInvalidRequest, "invalid code_challenge")
	}
	return &PKCE{Challenge: challenge, Method: m}, nil
}

// VerifyPKCE checks the token endpoint code_verifier against the stored PKCE
// challenge (RFC 7636 section 4.6, https://www.rfc-editor.org/rfc/rfc7636#section-4.6).
//
// RFC 7636 section 4.6:
//
//	"If the values are equal, the token endpoint MUST continue processing as
//	normal (as defined by OAuth 2.0 [RFC6749]). If the values are not equal,
//	an error response indicating \"invalid_grant\" as described in Section 5.2
//	of [RFC6749] MUST be returned."
func VerifyPKCE(verifier string, pkce *PKCE) error {
	if pkce == nil {
		return nil
	}
	if verifier == "" {
		return NewError(ErrInvalidGrant, "code_verifier is required")
	}
	if !codeVerifierPattern.MatchString(verifier) {
		return NewError(ErrInvalidGrant, "invalid code_verifier")
	}
	var computed string
	switch pkce.Method {
	case CodeChallengeS256:
		computed = ChallengeS256(verifier)
	case CodeChallengePlain:
		computed = verifier
	default:
		return NewError(ErrInvalidGrant, "invalid code_challenge_method")
	}
	// Constant-time comparison prevents timing side channels when checking the
	// derived code_challenge against the stored challenge (RFC 7636 section 4.6).
	if subtle.ConstantTimeCompare([]byte(computed), []byte(pkce.Challenge)) != 1 {
		return NewError(ErrInvalidGrant, "code_verifier mismatch")
	}
	return nil
}

// ChallengeS256 computes the S256 PKCE code_challenge for verifier
// (RFC 7636 section 4.2 and appendix A, https://www.rfc-editor.org/rfc/rfc7636#section-4.2).
//
// RFC 7636 section 4.2:
//
//	"code_challenge = BASE64URL-ENCODE(SHA256(ASCII(code_verifier)))"
func ChallengeS256(verifier string) string {
	sum := sha256.Sum256([]byte(verifier))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

func unreservedChallengeFormat(s string) bool {
	if len(s) < 43 || len(s) > 128 {
		return false
	}
	for _, r := range s {
		switch {
		case r >= 'A' && r <= 'Z', r >= 'a' && r <= 'z', r >= '0' && r <= '9':
		case r == '-', r == '.', r == '_', r == '~':
		default:
			return false
		}
	}
	return true
}

// PKCERequired reports whether the authorization code grant must include PKCE
// for client. Public clients (including native and browser-based public apps)
// always require PKCE to mitigate authorization code interception
// (RFC 7636, https://www.rfc-editor.org/rfc/rfc7636;
// RFC 8252 section 8.1, https://www.rfc-editor.org/rfc/rfc8252#section-8.1;
// RFC 9700 / RFC 10017, see ARCHITECTURE.md).
func PKCERequired(client *Client) bool {
	return client != nil && client.Type == ClientPublic
}

// RequirePKCES256 reports whether "plain" PKCE must be rejected for client in
// favor of S256 (RFC 7636 section 4.2; RFC 8252 section 8.1; RFC 9700 /
// RFC 10017, see ARCHITECTURE.md).
//
// RFC 7636 section 4.2 (https://www.rfc-editor.org/rfc/rfc7636#section-4.2):
//
//	"If the client is capable of using \"S256\", it MUST use \"S256\", as
//	\"S256\" is Mandatory To Implement (MTI) on the server."
func RequirePKCES256(client *Client) bool {
	if client == nil {
		return false
	}
	switch client.ApplicationType {
	case ApplicationTypeNative, ApplicationTypeWeb:
		return true
	default:
		return false
	}
}
