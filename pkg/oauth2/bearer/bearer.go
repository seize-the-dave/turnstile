// Package bearer implements OAuth 2.0 Bearer token extraction, validation, and
// WWW-Authenticate challenge generation for resource servers.
//
// Standards implemented:
//   - RFC 6750 (The OAuth 2.0 Authorization Framework: Bearer Token Usage):
//     https://www.rfc-editor.org/rfc/rfc6750
//   - RFC 9470 (OAuth 2.0 Step Up Authentication Challenge Protocol):
//     https://www.rfc-editor.org/rfc/rfc9470
//   - RFC 9728 (OAuth 2.0 Protected Resource Metadata):
//     https://www.rfc-editor.org/rfc/rfc9728
//   - RFC 9068 (JSON Web Token (JWT) Profile for OAuth 2.0 Access Tokens):
//     https://www.rfc-editor.org/rfc/rfc9068
package bearer

import (
	"context"
	"fmt"
	"net/http"
	"strings"

	"go-auth/internal/jws"
	"go-auth/internal/oauth2"
)

// Bearer challenge error codes defined by RFC 6750 section 3.1
// (https://www.rfc-editor.org/rfc/rfc6750#section-3.1) and extended by
// RFC 9470 section 3 (https://www.rfc-editor.org/rfc/rfc9470#section-3).
const (
	// ErrInvalidRequest indicates a malformed request or invalid token
	// presentation (RFC 6750 section 3.1,
	// https://www.rfc-editor.org/rfc/rfc6750#section-3.1):
	//
	//	"The request is missing a required parameter, includes an unsupported parameter or parameter value, repeats the same parameter, uses more than one method for including an access token, or is otherwise malformed."
	ErrInvalidRequest = "invalid_request"

	// ErrInvalidToken indicates an expired, revoked, malformed, or otherwise
	// rejected access token (RFC 6750 section 3.1,
	// https://www.rfc-editor.org/rfc/rfc6750#section-3.1):
	//
	//	"The access token provided is expired, revoked, malformed, or invalid for other reasons."
	ErrInvalidToken = "invalid_token"

	// ErrInsufficientScope indicates that the token lacks the scope required
	// for the protected resource (RFC 6750 section 3.1,
	// https://www.rfc-editor.org/rfc/rfc6750#section-3.1):
	//
	//	"The request requires higher privileges than provided by the access token."
	ErrInsufficientScope = "insufficient_scope"

	// ErrInsufficientUserAuthentication indicates that step-up authentication
	// is required (RFC 9470 section 3,
	// https://www.rfc-editor.org/rfc/rfc9470#section-3):
	//
	//	"The authentication event associated with the access token presented with the request does not meet the authentication requirements of the protected resource."
	ErrInsufficientUserAuthentication = "insufficient_user_authentication"
)

// Error represents a Bearer authentication failure formatted for the HTTP
// WWW-Authenticate response header (RFC 6750 section 3,
// https://www.rfc-editor.org/rfc/rfc6750#section-3).
//
// In addition to the RFC 6750 attributes (realm, error, error_description,
// scope), Error carries step-up challenge parameters (RFC 9470 section 3,
// https://www.rfc-editor.org/rfc/rfc9470#section-3) and the protected resource
// metadata URL (RFC 9728 section 5.1,
// https://www.rfc-editor.org/rfc/rfc9728#section-5.1).
type Error struct {
	// Code is the machine-readable error code (e.g. ErrInvalidToken,
	// ErrInsufficientUserAuthentication).
	Code string
	// Description is a human-readable explanation for error_description.
	Description string
	// Realm identifies the protection space (RFC 6750 section 3).
	Realm string
	// Scope lists space-delimited scopes required by the resource
	// (RFC 6750 section 3.1).
	Scope string
	// ACRValues is a space-separated list of authentication context class
	// reference values in order of preference (RFC 9470 section 3,
	// https://www.rfc-editor.org/rfc/rfc9470#section-3):
	//
	//	"A space-separated string listing the authentication context class reference values in order of preference."
	ACRValues string
	// MaxAge is the allowable elapsed time in seconds since the last active
	// authentication event (RFC 9470 section 3,
	// https://www.rfc-editor.org/rfc/rfc9470#section-3):
	//
	//	"This value indicates the allowable elapsed time in seconds since the last active authentication event associated with the access token."
	MaxAge *int
	// ResourceMetadata is the URL of the protected resource metadata document
	// (RFC 9728 section 5.1,
	// https://www.rfc-editor.org/rfc/rfc9728#section-5.1):
	//
	//	"The URL of the protected resource metadata."
	ResourceMetadata string
}

// Error implements the error interface, returning "<code>: <description>" when
// Description is non-empty or "<code>" otherwise.
func (e *Error) Error() string {
	if e.Description != "" {
		return fmt.Sprintf("%s: %s", e.Code, e.Description)
	}
	return e.Code
}

// WWWAuthenticate formats the error as an HTTP WWW-Authenticate header value
// using the Bearer authentication scheme (RFC 6750 section 3,
// https://www.rfc-editor.org/rfc/rfc6750#section-3; RFC 9470 section 3,
// https://www.rfc-editor.org/rfc/rfc9470#section-3; RFC 9728 section 5.1,
// https://www.rfc-editor.org/rfc/rfc9728#section-5.1).
//
// RFC 9728 section 5.1 permits combining resource_metadata with other
// challenge parameters:
//
//	"The resource_metadata parameter MAY be combined with other parameters defined in other extensions, such as the max_age parameter defined by [RFC9470]."
func (e *Error) WWWAuthenticate() string {
	var b strings.Builder
	b.WriteString(`Bearer`)
	first := true
	write := func(k, v string) {
		if v == "" {
			return
		}
		if first {
			b.WriteByte(' ')
			first = false
		} else {
			b.WriteString(", ")
		}
		b.WriteString(k)
		b.WriteByte('=')
		b.WriteByte('"')
		b.WriteString(escapeParam(v))
		b.WriteByte('"')
	}
	write("realm", e.Realm)
	write("error", e.Code)
	write("error_description", e.Description)
	write("scope", e.Scope)
	write("acr_values", e.ACRValues)
	if e.MaxAge != nil {
		write("max_age", fmt.Sprintf("%d", *e.MaxAge))
	}
	write("resource_metadata", e.ResourceMetadata)
	return b.String()
}

// StepUpChallenge builds an RFC 9470 insufficient_user_authentication Error
// instructing the client to re-authenticate the user with the requested
// acr_values and/or max_age (RFC 9470 section 3,
// https://www.rfc-editor.org/rfc/rfc9470#section-3):
//
//	"The auth-params max_age and acr_values MAY both occur in the same challenge if the resource server needs to express requirements about both recency and authentication level."
func StepUpChallenge(realm, description, acrValues string, maxAge *int) *Error {
	return &Error{
		Code:        ErrInsufficientUserAuthentication,
		Description: description,
		Realm:       realm,
		ACRValues:   acrValues,
		MaxAge:      maxAge,
	}
}

func escapeParam(s string) string {
	return strings.ReplaceAll(strings.ReplaceAll(s, `\`, `\\`), `"`, `\"`)
}

// TokenFromRequest extracts a Bearer access token from the HTTP Authorization
// request header field (RFC 6750 section 2.1,
// https://www.rfc-editor.org/rfc/rfc6750#section-2.1):
//
//	"When sending the access token in the \"Authorization\" request header field defined by HTTP/1.1 [RFC2617], the client uses the \"Bearer\" authentication scheme to transmit the access token."
//
// Only the Authorization header method is supported; form-encoded body
// parameters (section 2.2) and URI query parameters (section 2.3) are
// intentionally excluded per RFC 9700 security best practices (see
// ARCHITECTURE.md). Returns *Error with ErrInvalidRequest when the header is
// absent, uses another scheme, or contains whitespace inside the token value.
func TokenFromRequest(r *http.Request) (string, error) {
	if r == nil {
		return "", &Error{Code: ErrInvalidRequest, Description: "missing request"}
	}
	h := r.Header.Get("Authorization")
	if h == "" {
		return "", &Error{Code: ErrInvalidRequest, Description: "missing Authorization header"}
	}
	// RFC 6750 section 2.1 requires the Bearer scheme; match case-insensitively
	// per HTTP authentication scheme rules (RFC 9110).
	const prefix = "Bearer "
	if len(h) < len(prefix) || !strings.EqualFold(h[:len(prefix)], prefix) {
		return "", &Error{Code: ErrInvalidRequest, Description: "Authorization scheme must be Bearer"}
	}
	token := strings.TrimSpace(h[len(prefix):])
	if token == "" {
		return "", &Error{Code: ErrInvalidRequest, Description: "bearer token is empty"}
	}
	// Reject embedded whitespace so malformed multi-token headers cannot be
	// misinterpreted downstream (RFC 6750 section 2.1 b64token syntax).
	if strings.ContainsAny(token, " \t") {
		return "", &Error{Code: ErrInvalidRequest, Description: "bearer token must be a single token"}
	}
	return token, nil
}

// WriteUnauthorized writes an HTTP 401 Unauthorized response with a Bearer
// WWW-Authenticate challenge header (RFC 6750 section 3.1,
// https://www.rfc-editor.org/rfc/rfc6750#section-3.1):
//
//	"The resource SHOULD respond with the HTTP 401 (Unauthorized) status code."
//
// If err is not a non-nil *Error, it is wrapped as an ErrInvalidToken
// challenge so internal error details are not leaked to callers.
func WriteUnauthorized(w http.ResponseWriter, err error) {
	be, ok := err.(*Error)
	if !ok || be == nil {
		be = &Error{Code: ErrInvalidToken, Description: "authentication failed"}
	}
	w.Header().Set("WWW-Authenticate", be.WWWAuthenticate())
	http.Error(w, be.Error(), http.StatusUnauthorized)
}

// Validator validates presented Bearer access tokens for a resource server,
// supporting opaque token store introspection and optional RFC 9068 JWT access
// token verification (https://www.rfc-editor.org/rfc/rfc9068).
//
// Validator is safe for concurrent use by multiple goroutines provided its
// Tokens, Clock, and JWT dependencies are safe for concurrent use.
type Validator struct {
	// Tokens is the optional opaque token store used for active token lookup.
	Tokens oauth2.TokenStore
	// Clock supplies the current time for expiration checks.
	Clock oauth2.Clock
	// JWT optionally verifies RFC 9068 JWT access tokens when opaque lookup
	// misses or Tokens is nil.
	JWT oauth2.JWTVerifier
	// Realm is included in WWW-Authenticate challenges (defaults to "resource").
	Realm string
	// ResourceMetadata is included as resource_metadata on WWW-Authenticate
	// challenges (RFC 9728 section 5.1,
	// https://www.rfc-editor.org/rfc/rfc9728#section-5.1).
	ResourceMetadata string
}

// ValidateAccessToken validates a raw access token and returns RFC 7662-style
// introspection metadata (https://www.rfc-editor.org/rfc/rfc7662).
//
// Lookup checks the opaque TokenStore first; if not active and JWT is
// configured and the token has compact JWS structure (RFC 7515), it verifies
// the JWT and projects standard claims (sub, aud, exp, iat, scope, client_id)
// plus step-up claims (acr, auth_time per RFC 9470 section 6). Returns *Error
// enriched with Realm and ResourceMetadata on failure.
func (v *Validator) ValidateAccessToken(ctx context.Context, token string) (oauth2.IntrospectionResult, error) {
	if token == "" {
		return oauth2.IntrospectionResult{}, v.withChallenge(&Error{Code: ErrInvalidRequest, Description: "token is required"})
	}
	now := v.Clock.Now()
	if v.Tokens != nil {
		res, err := v.Tokens.IntrospectToken(ctx, token, oauth2.TokenTypeHintAccessToken, now)
		if err != nil {
			return oauth2.IntrospectionResult{}, v.withChallenge(&Error{Code: ErrInvalidToken, Description: "token validation failed"})
		}
		if res.Active {
			return res, nil
		}
	}
	// Fall back to RFC 9068 JWT access token verification when the token is in
	// compact JWS form; signature, algorithm allowlist, and exp/iss/aud checks
	// are enforced by v.JWT (RFC 8725 / RFC 9068 section 4).
	if v.JWT != nil && jws.LooksLikeCompact(token) {
		tok, err := v.JWT.Verify(token)
		if err != nil {
			return oauth2.IntrospectionResult{}, v.withChallenge(&Error{Code: ErrInvalidToken, Description: "token is invalid or expired"})
		}
		res := oauth2.IntrospectionResult{
			Active:    true,
			Sub:       tok.Claims.Subject,
			Username:  tok.Claims.Subject,
			TokenType: "Bearer",
			Aud:       append([]string(nil), tok.Claims.Audience...),
		}
		if tok.Claims.ExpiresAt != nil {
			res.Exp = tok.Claims.ExpiresAt.Unix()
		}
		if tok.Claims.IssuedAt != nil {
			res.Iat = tok.Claims.IssuedAt.Unix()
		}
		if scope, ok := tok.Claims.Private["scope"].(string); ok {
			res.Scope = scope
		}
		if cid, ok := tok.Claims.Private["client_id"].(string); ok {
			res.ClientID = cid
		}
		if acr, ok := tok.Claims.Private["acr"].(string); ok {
			res.ACR = acr
		}
		switch at := tok.Claims.Private["auth_time"].(type) {
		case float64:
			res.AuthTime = int64(at)
		case int64:
			res.AuthTime = at
		}
		return res, nil
	}
	return oauth2.IntrospectionResult{}, v.withChallenge(&Error{Code: ErrInvalidToken, Description: "token is invalid or expired"})
}

// AuthenticateRequest extracts the Bearer token from r via TokenFromRequest
// (RFC 6750 section 2.1) and validates it via ValidateAccessToken.
func (v *Validator) AuthenticateRequest(ctx context.Context, r *http.Request) (oauth2.IntrospectionResult, error) {
	token, err := TokenFromRequest(r)
	if err != nil {
		return oauth2.IntrospectionResult{}, v.withChallenge(err)
	}
	return v.ValidateAccessToken(ctx, token)
}

// Middleware returns an HTTP middleware that requires a valid Bearer access
// token on every request (RFC 6750). On failure it responds with 401
// Unauthorized and a WWW-Authenticate challenge via WriteUnauthorized; on
// success it stores the IntrospectionResult in the request context for
// retrieval via ResultFromContext.
func (v *Validator) Middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		res, err := v.AuthenticateRequest(r.Context(), r)
		if err != nil {
			WriteUnauthorized(w, err)
			return
		}
		ctx := context.WithValue(r.Context(), resultKey{}, res)
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

type resultKey struct{}

// ResultFromContext returns the oauth2.IntrospectionResult attached to ctx by
// Validator.Middleware, along with a boolean reporting whether one was present.
func ResultFromContext(ctx context.Context) (oauth2.IntrospectionResult, bool) {
	res, ok := ctx.Value(resultKey{}).(oauth2.IntrospectionResult)
	return res, ok
}

func (v *Validator) realm() string {
	if v == nil || v.Realm == "" {
		return "resource"
	}
	return v.Realm
}

func (v *Validator) withChallenge(err error) error {
	be, ok := err.(*Error)
	if !ok || be == nil {
		return err
	}
	if be.Realm == "" {
		be.Realm = v.realm()
	}
	if be.ResourceMetadata == "" && v != nil {
		be.ResourceMetadata = v.ResourceMetadata
	}
	return be
}
